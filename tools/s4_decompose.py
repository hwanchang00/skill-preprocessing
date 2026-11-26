"""S4 sub-skill decomposition (DESIGN §5).

Outline (tools/s4_outline.py, static parse only) -> DeepSeek-V4-Flash (thinking on) returns sub-skill
cards as span-ID bundles -> code checks (span IDs exist, every atom is a normalised substring of its
cited span, cards without atoms dropped, 1-8 cards per skill) -> one repair call with the validator
errors -> drop what is still invalid -> if no valid card is left, one fresh attempt. Evidence text is
pulled by span ID, never copied by the model.

Marks (2026-11-26; nothing is filtered by them): card `span_truncated` = a cited span was cut in the
outline the model saw; record `marks.long_skill` = outline shows >= LONG_CHARS chars (decomposition
quality drops there: PoC 1:1 recall 0.80 vs 0.96 under 15k), `marks.card_cap` = MAX_CARDS cards returned.

    python -m tools.s4_decompose outline <skill_dir>                # print the outline
    python -m tools.s4_decompose run --set final --repair critical_only --concurrency 112 --out data/subskills.jsonl
    python -m tools.s4_decompose run --set pool --after data/gs/security.jsonl --limit 30 --out data/s4/pilot.jsonl
    python -m tools.s4_decompose run --set uids --uids uids.txt --out ...
    python -m tools.s4_decompose stats <out.jsonl>                  # check failure rates

Sets: final = usable rows of data/skills_final.jsonl (gs/g6_final.py); pool = data/final/pool.jsonl restricted by
--after gate files; uids = the listed uids of the pool. Each record has `pkg_dir` (relative to the export root)
next to the absolute `skill_dir`, so the output can be moved to another machine together with data/raw/.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import random
import re
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import tools.llm as llm  # noqa: E402
from tools.llm import Chat, parse_json, run_jsonl  # noqa: E402
from tools.poolio import POOL, load_pool, read_jsonl  # noqa: E402
from tools.s4_outline import build_outline, frontmatter, loose, norm  # noqa: E402

PROMPT = ROOT / "tools" / "prompts" / "s4_decompose_r3.md"   # r3: "every rule" atoms (2026-11-26)
PHASES = {"ingest", "analyze", "decide", "apply", "report", "verify"}
VERIFY = {"value", "file", "judge"}
MAX_CARDS = 8
MAX_TOKENS = 48000   # was 24000; with r3, 24000 cut 19% of first answers in the PoC (r2: 4%)
LONG_CHARS = 30000


def load_prompt(path=PROMPT) -> tuple[str, str]:
    t = Path(path).read_text()
    sys_part = t.split("# System", 1)[1].split("# User", 1)[0].strip()
    user_part = t.split("# User", 1)[1].strip()
    return sys_part, user_part


def render(user_tpl: str, name: str, desc: str, outline: str) -> str:
    return (user_tpl.replace("{{NAME}}", name or "")
            .replace("{{DESCRIPTION}}", (desc or "")[:1500]).replace("{{OUTLINE}}", outline))


# ---------------------------------------------------------------- validation

def _as_list(x):
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


_SPLIT = re.compile(r"\n|;\s|\.\.\.|…|\s[-–—]\s")


def atom_in(txt: str, span_loose: str) -> bool:
    """Atom check: the whole atom is a normalised (whitespace-free) substring of the span; or, when the
    model joined several lines with newline/'; '/'...'/' - ', every fragment is a substring, in order,
    and fragments of >= 4 chars cover >= 80% of the atom."""
    whole = loose(txt)
    if whole and whole in span_loose:
        return True
    frags = [loose(f) for f in _SPLIT.split(txt)]
    frags = [f for f in frags if f]
    if len(frags) < 2:
        return False
    pos, covered = 0, 0
    for f in frags:
        if len(f) < 4:
            continue
        i = span_loose.find(f, pos)
        if i < 0:
            return False
        pos, covered = i + len(f), covered + len(f)
    return covered >= 0.8 * len(whole)


def validate(obj, spans_by_id: dict) -> tuple[list[dict], list[str], Counter]:
    """Returns (cards with per-atom validity marks, error strings for the repair prompt, error counter).
    Small issues are fixed silently (atom found in another span -> span corrected; main flag)."""
    errs, cnt = [], Counter()
    norm_cache = {}

    def ntext(sid):
        if sid not in norm_cache:
            norm_cache[sid] = loose(spans_by_id[sid]["text"])
        return norm_cache[sid]
    if not isinstance(obj, dict) or not isinstance(obj.get("subskills"), list):
        cnt["bad_json_shape"] += 1
        return [], ["The answer must be one JSON object {\"subskills\": [...]}."], cnt
    cards = []
    for k, c in enumerate(obj["subskills"], 1):
        if not isinstance(c, dict):
            cnt["bad_card"] += 1
            errs.append(f"subskills[{k}] is not an object.")
            continue
        nm = str(c.get("name") or f"subskill_{k}")
        tag = f"subskill {k} ({nm})"
        sp = [str(s).strip().strip("[]") for s in _as_list(c.get("spans"))]
        bad = [s for s in sp if s not in spans_by_id]
        if bad:
            cnt["span_missing"] += len(bad)
            errs.append(f"{tag}: span IDs not in the outline: {bad}.")
        sp = [s for s in sp if s in spans_by_id]
        if not sp:
            cnt["card_no_spans"] += 1
            errs.append(f"{tag}: no valid span IDs.")
        ph = str(c.get("phase") or "").strip().lower()
        if ph not in PHASES:
            cnt["bad_phase"] += 1
            errs.append(f"{tag}: phase {ph!r} must be one of {sorted(PHASES)}.")
        vf = str(c.get("verify") or "").strip().lower()
        if vf not in VERIFY:
            cnt["bad_verify"] += 1
            errs.append(f"{tag}: verify {vf!r} must be one of value/file/judge.")
        atoms = []
        for a in _as_list(c.get("atoms")):
            if isinstance(a, str):
                a = {"text": a, "span": sp[0] if sp else ""}
            if not isinstance(a, dict):
                continue
            txt = str(a.get("text") or "").strip()
            sid = str(a.get("span") or "").strip().strip("[]")
            nt = loose(txt)
            ok, fixed = False, False
            if len(nt) < 6:
                cnt["atom_too_short"] += 1
                errs.append(f"{tag}: atom {txt!r} is too short (need an excerpt of 8-250 chars).")
            else:
                if sid in spans_by_id and atom_in(txt, ntext(sid)):
                    ok = True
                else:
                    for alt in sp + [s for s in spans_by_id if s not in sp]:
                        if atom_in(txt, ntext(alt)):
                            ok, fixed, sid = True, True, alt
                            break
                    if not ok:
                        cnt["atom_not_in_span"] += 1
                        errs.append(f"{tag}: atom not found verbatim in {sid or '(no span)'}: {txt[:160]!r}. "
                                    "Copy one exact line/sentence from the span text or drop the atom.")
            if fixed:
                cnt["atom_span_fixed"] += 1
            if ok and sid not in sp:
                sp.append(sid)
            atoms.append({"text": txt, "span": sid, "ok": ok})
        if not any(a["ok"] for a in atoms):
            cnt["card_no_atoms"] += 1
            errs.append(f"{tag}: has no valid atom (needs at least one exact excerpt stating a skill-specific rule).")
        cav = []
        for v in _as_list(c.get("caveats")):
            if isinstance(v, str):
                v = {"text": v, "span": ""}
            if isinstance(v, dict) and v.get("text"):
                s = str(v.get("span") or "").strip().strip("[]")
                cav.append({"text": str(v["text"]), "span": s if s in spans_by_id else ""})
        cards.append({"name": nm, "main": bool(c.get("main")), "spans": sp,
                      "function": str(c.get("function") or ""), "phase": ph, "inputs": _as_list(c.get("inputs")),
                      "outputs": _as_list(c.get("outputs")), "atoms": atoms, "caveats": cav, "verify": vf,
                      "naive": str(c.get("naive") or ""), "deps": [str(d) for d in _as_list(c.get("deps"))]})
    n_valid = sum(1 for c in cards if c["spans"] and any(a["ok"] for a in c["atoms"]))
    if not cards:
        cnt["zero_cards"] += 1
        errs.append("No sub-skills returned; every skill with concrete content has at least one.")
    elif len(cards) > MAX_CARDS:
        cnt["too_many_cards"] += 1
        errs.append(f"{len(cards)} sub-skills; the maximum is {MAX_CARDS}. Merge the least distinct ones.")
    elif n_valid == 0:
        cnt["zero_valid_cards"] += 1
    return cards, errs, cnt


def finalize(cards: list[dict], uid: str, spans_by_id: dict) -> tuple[list[dict], Counter]:
    """Drop invalid atoms, cards without atoms/spans; fix main flag; assign ids."""
    drop = Counter()
    out = []
    for c in cards:
        bad = [a for a in c["atoms"] if not a["ok"]]
        drop["atoms_dropped"] += len(bad)
        c["atoms"] = [{"text": a["text"], "span": a["span"]} for a in c["atoms"] if a["ok"]]
        if not c["spans"] or not c["atoms"]:
            drop["cards_dropped"] += 1
            continue
        out.append(c)
    for c in out:  # enum fallback after the single repair round (rare)
        if c["verify"] not in VERIFY:
            c["verify"] = next((v for v in ("value", "file", "judge") if v in c["verify"]), "judge")
            drop["enum_fixed"] += 1
        if c["phase"] not in PHASES:
            c["phase"] = next((v for v in PHASES if v in c["phase"]), "apply")
            drop["enum_fixed"] += 1
    if out:
        mains = [c for c in out if c["main"]]
        for c in out:
            c["main"] = False
        (mains[0] if mains else out[0])["main"] = True
    for n, c in enumerate(out, 1):
        c["id"] = f"{uid}#{n}"
        c["evidence"] = [{"span": s, "file": spans_by_id[s]["file"], "heading": spans_by_id[s]["heading"],
                          "lines": spans_by_id[s]["lines"]} for s in c["spans"]]
        c["span_truncated"] = any(spans_by_id[s].get("shown", len(spans_by_id[s]["text"]))
                                  < len(spans_by_id[s]["text"]) for s in c["spans"])
    return out, drop


# ---------------------------------------------------------------- worker

class Decomposer:
    def __init__(self, prompt_path=PROMPT, keep_raw: bool = False, budget_chars: int = 60000,
                 repair_policy: str = "always"):
        self.repair_policy = repair_policy
        self.sys_msg, self.user_tpl = load_prompt(prompt_path)
        self.prompt_name = Path(prompt_path).name
        self.chat = None
        self.keep_raw = keep_raw
        self.budget = budget_chars

    async def __call__(self, item: dict) -> dict:
        """One decomposition; if it ends with no valid card (unparsable or cut-off answer even after the repair
        call), one fresh attempt. The record keeps the usage of both attempts and `retried_empty`."""
        rec = await self._once(item)
        if rec["status"] != "fail_empty":
            return rec
        rec2 = await self._once(item)
        for k, v in rec["usage"].items():
            rec2["usage"][k] = rec2["usage"].get(k, 0) + v
        rec2["sec"] = round(rec2["sec"] + rec["sec"], 1)
        rec2["retried_empty"] = {"first_checks": rec["checks"]}
        return rec2

    async def _once(self, item: dict) -> dict:
        if self.chat is None:
            self.chat = Chat()
        t0 = time.time()
        ol = build_outline(item["skill_dir"], self.budget)
        spans_by_id = {s["id"]: s for s in ol["spans"]}
        if not spans_by_id:
            return {"uid": item["uid"], "status": "fail_no_spans", "cards": [], "outline": ol["stats"]}
        fm = frontmatter(item["skill_dir"])
        msgs = [{"role": "system", "content": self.sys_msg},
                {"role": "user", "content": render(self.user_tpl, fm.get("name") or item.get("name", ""),
                                                   fm.get("description", ""), ol["text"])}]
        usage = Counter()
        content, meta = await self.chat.complete(msgs, thinking=True, max_tokens=MAX_TOKENS)
        for k in ("prompt_tokens", "completion_tokens"):
            usage[k] += (meta.get("usage") or {}).get(k, 0)
        usage["calls"] += 1
        raw = [content]
        first = Counter()
        try:
            obj = parse_json(content)
        except ValueError:
            obj = None
            first["parse_error"] += 1
        if meta.get("finish_reason") == "length":
            first["truncated"] += 1
        if obj is not None:
            cards, errs, c1 = validate(obj, spans_by_id)
            first.update(c1)
        else:
            cards, errs = [], ["Your answer was not valid JSON (or was cut off). Return ONLY the JSON object."]
        repaired = False
        if errs and self.repair_policy == "critical_only":
            # repair only if something beyond single atoms would be lost: unparsable answer, a card
            # without spans/atoms, bad enum, card count out of range. Lone bad atoms are just dropped.
            crit = {"bad_json_shape", "bad_card", "card_no_spans", "card_no_atoms", "bad_phase",
                    "bad_verify", "zero_cards", "too_many_cards", "zero_valid_cards", "parse_error"}
            if obj is not None and not (set(first) & crit):
                errs = []
        if errs:
            repaired = True
            fix_msgs = msgs + [{"role": "assistant", "content": content[:40000]},
                               {"role": "user", "content":
                                "The answer failed these checks:\n- " + "\n- ".join(errs[:40]) +
                                "\n\nReturn the full corrected JSON object (all sub-skills, not only the fixed "
                                "ones). Atoms must be exact excerpts of the cited span as shown in the outline."}]
            content2, meta2 = await self.chat.complete(fix_msgs, thinking=True, max_tokens=MAX_TOKENS)
            for k in ("prompt_tokens", "completion_tokens"):
                usage[k] += (meta2.get("usage") or {}).get(k, 0)
            usage["calls"] += 1
            raw.append(content2)
            try:
                obj2 = parse_json(content2)
                cards2, errs2, c2 = validate(obj2, spans_by_id)
                if cards2 or not cards:
                    cards, errs = cards2, errs2
                second = c2
            except ValueError:
                second = Counter({"parse_error": 1})
        else:
            second = Counter()
        final, drop = finalize(cards, item["uid"], spans_by_id)
        status = "ok"
        if not final:
            status = "fail_empty"
        elif len(final) > MAX_CARDS:
            status = "fail_count"
            final = []
        rec = {"uid": item["uid"], "name": fm.get("name") or item.get("name"), "skill_dir": item["skill_dir"],
               "pkg_dir": item.get("pkg_dir"),
               "status": status, "cards": final,
               "checks": {"first": dict(first), "repaired": repaired, "after_repair": dict(second),
                          "dropped": dict(drop)},
               "marks": {"long_skill": ol["stats"]["chars_shown"] >= LONG_CHARS,
                         "card_cap": len(final) == MAX_CARDS},
               "usage": dict(usage), "outline": ol["stats"], "prompt": self.prompt_name,
               "repair_policy": self.repair_policy,
               "sec": round(time.time() - t0, 1)}
        if self.keep_raw:
            rec["raw"] = raw
        return rec


# ---------------------------------------------------------------- items

def pool_items(uids=None, pool=POOL, after=()) -> list[dict]:
    return [{"uid": r["uid"], "name": r.get("slug"), "skill_dir": r["skill_dir"], "pkg_dir": r["pkg_dir"]}
            for r in load_pool(pool, after, uids)]


def final_items(path=None) -> list[dict]:
    """usable rows of data/skills_final.jsonl (S1 keep and S2 pass/no_deps; pkg_dir relative to the export root)."""
    path = path or ROOT / "data" / "skills_final.jsonl"
    return [{"uid": r["uid"], "name": r.get("name") or r.get("slug"), "skill_dir": str((ROOT / r["pkg_dir"]).resolve()),
             "pkg_dir": r["pkg_dir"]} for r in read_jsonl(path) if r.get("usable") is True]


def stats(path) -> dict:
    recs = [json.loads(l) for l in open(path) if l.strip()]
    n = len(recs)
    st = Counter(r["status"] for r in recs)
    first = Counter()
    has_err_first = 0
    rep = 0
    for r in recs:
        f = r.get("checks", {}).get("first", {})
        first.update(f)
        rep += bool(r.get("checks", {}).get("repaired"))
    after = Counter()
    drop = Counter()
    for r in recs:
        after.update(r.get("checks", {}).get("after_repair", {}))
        drop.update(r.get("checks", {}).get("dropped", {}))
    ncards = [len(r["cards"]) for r in recs if r["status"] == "ok"]
    atoms = [len(c["atoms"]) for r in recs for c in r["cards"]]
    pt = sum(r.get("usage", {}).get("prompt_tokens", 0) for r in recs)
    ct = sum(r.get("usage", {}).get("completion_tokens", 0) for r in recs)
    dist = Counter(min(x, 9) for x in ncards)
    return {"skills": n, "status": dict(st), "repair_rate": round(rep / max(n, 1), 3),
            "first_pass_errors": dict(first), "after_repair_errors": dict(after), "dropped": dict(drop),
            "cards_per_skill_mean": round(sum(ncards) / max(len(ncards), 1), 2),
            "cards_per_skill_dist": dict(sorted(dist.items())),
            "atoms_per_card_mean": round(sum(atoms) / max(len(atoms), 1), 2),
            "retried_empty": sum(1 for r in recs if r.get("retried_empty")),
            "marks": {"long_skill": sum(bool(r.get("marks", {}).get("long_skill")) for r in recs),
                      "card_cap": sum(bool(r.get("marks", {}).get("card_cap")) for r in recs),
                      "cards_span_truncated": sum(bool(c.get("span_truncated")) for r in recs for c in r["cards"])},
            "verify": dict(Counter(c["verify"] for r in recs for c in r["cards"])),
            "phase": dict(Counter(c["phase"] for r in recs for c in r["cards"])),
            "tokens_per_skill": {"prompt": round(pt / max(n, 1)), "completion": round(ct / max(n, 1))},
            "sec_mean": round(sum(r.get("sec", 0) for r in recs) / max(n, 1), 1)}


async def amain(args):
    if args.endpoint:
        llm.ENDPOINT = Path(args.endpoint)
    if args.set == "uids":
        items = pool_items([l.strip() for l in open(args.uids) if l.strip()], args.pool)
    elif args.set == "pool":
        items = pool_items(None, args.pool, args.after)
    elif args.set == "final":
        items = final_items(args.final)
    else:
        raise SystemExit("unknown set")
    if args.limit:
        random.Random(args.seed).shuffle(items)
        items = items[:args.limit]
    dec = Decomposer(args.prompt, keep_raw=args.raw, repair_policy=args.repair)
    print(f"[s4] {len(items)} items -> {args.out} (prompt {args.prompt}, conc {args.concurrency})", flush=True)
    st = await run_jsonl(items, dec, args.out, key="uid", concurrency=args.concurrency, progress_every=20)
    print(f"[s4] done {st}", flush=True)
    if dec.chat:
        await dec.chat.close()


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    o = sp.add_parser("outline")
    o.add_argument("skill_dir")
    r = sp.add_parser("run")
    r.add_argument("--set", required=True, choices=["final", "pool", "uids"])
    r.add_argument("--uids")
    r.add_argument("--pool", default=str(POOL))
    r.add_argument("--after", action="append", default=[], help="gate file for --set pool (repeatable)")
    r.add_argument("--final", default=None, help="skills_final.jsonl for --set final")
    r.add_argument("--out", required=True)
    r.add_argument("--prompt", default=str(PROMPT))
    r.add_argument("--limit", type=int, default=0)
    r.add_argument("--seed", type=int, default=0)
    r.add_argument("--concurrency", type=int, default=48)
    r.add_argument("--raw", action="store_true")
    r.add_argument("--repair", default="always", choices=["always", "critical_only"])
    r.add_argument("--endpoint", default="", help="endpoint JSON (default $SPX_ENDPOINT or serving/endpoint.json)")
    s = sp.add_parser("stats")
    s.add_argument("path")
    args = ap.parse_args()
    if args.cmd == "outline":
        print(build_outline(args.skill_dir)["text"])
    elif args.cmd == "run":
        asyncio.run(amain(args))
    else:
        print(json.dumps(stats(args.path), indent=1))


if __name__ == "__main__":
    main()
