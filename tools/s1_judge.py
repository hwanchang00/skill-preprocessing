"""S1 LLM judgment: one skill card per skill, thinking OFF, n samples per skill (self-consistency vote).

    python tools/s1_judge.py --n 3 --concurrency 96 --out data/s1_cards.jsonl \
        --after data/gs/projdep.jsonl --after data/gs/security.jsonl

Input: data/final/pool.jsonl (--pool), restricted to skills that passed every --after gate file (tools/poolio.py).
Output is resumable (tools/llm.run_jsonl, key=uid): rerunning judges only uids not in --out.

Skill packages are untrusted: tools/s1_input.py only reads and statically parses them.
"""
import argparse
import asyncio
import collections as C
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent          # export root
sys.path.insert(0, str(ROOT))

from tools.llm import Chat, parse_json, run_jsonl  # noqa: E402
from tools.poolio import POOL, load_pool  # noqa: E402
from tools.s1_input import build_view_capped  # noqa: E402

PROMPT = ROOT / "tools" / "prompts" / "s1_judge.md"
import os
TAXONOMY = Path(os.environ.get("S1_TAXONOMY") or ROOT / "tools" / "taxonomy.json")

ENUMS = {"procedural": {"yes", "partial", "no"}, "offline_core": {"yes", "partial", "no"},
         "verifiable": {"value", "file", "judge", "none"}}
SAFETY = {"none", "low", "medium", "high"}
QUAL = ("thin", "meta_agent", "persona_only", "template")
RUNTIME_KEYS = ("languages", "python_pkgs", "npm_pkgs", "apt_pkgs", "clis", "data_assets")


# ---------------------------------------------------------------- taxonomy

def _ids(entries) -> list[tuple[str, str]]:
    """Accept list[str] | list[dict] | dict[id -> desc|dict]. Returns [(id, short_desc)]."""
    out = []
    if isinstance(entries, dict):
        entries = [{"id": k, **(v if isinstance(v, dict) else {"desc": v})} for k, v in entries.items()]
    for e in entries or []:
        if isinstance(e, str):
            out.append((e, ""))
        elif isinstance(e, dict):
            i = e.get("id") or e.get("slug") or e.get("name") or e.get("key")
            d = e.get("desc") or e.get("description") or e.get("definition") or ""
            if i:
                out.append((str(i), str(d)))
    return out


def load_taxonomy(path: Path = TAXONOMY) -> dict:
    """taxonomy.json v1 (tools/build_taxonomy.py): domains[], domain_rules[], skill_types[], skill_type_rules[],
    occupations{groups[], skill_only_groups[], rules[]}. Older/simpler shapes (plain lists) also work."""
    t = json.loads(path.read_text())
    def pick(*names):
        for n in names:
            if n in t:
                return t[n]
        raise KeyError(f"taxonomy.json lacks any of {names}; keys={list(t)}")
    occ = pick("occupations", "occupation")
    occ_rules = []
    if isinstance(occ, dict) and "groups" in occ:
        occ_rules = occ.get("rules") or []
        occ = list(occ["groups"]) + list(occ.get("skill_only_groups") or [])
        occ = [{"id": g["id"], "desc": g.get("name") or ""} for g in occ]
    return {"domains": _ids(pick("domains", "domain")),
            "skill_types": _ids(pick("skill_types", "skill_type")),
            "occupations": _ids(occ),
            "domain_rules": t.get("domain_rules") or [],
            "skill_type_rules": t.get("skill_type_rules") or [],
            "occupation_rules": occ_rules,
            "version": t.get("version")}


def render_list(items: list[tuple[str, str]], with_desc: bool, maxlen: int = 800) -> str:
    if not with_desc or not any(d for _, d in items):
        return ", ".join(f"`{i}`" for i, _ in items)
    return "\n" + "\n".join(f"- `{i}`: {d[:maxlen]}" if d else f"- `{i}`" for i, d in items)


def render_rules(rules: list[str]) -> str:
    return ("\nRules:\n" + "\n".join(f"- {r}" for r in rules)) if rules else ""


def system_prompt(tax: dict, prompt_path: Path = PROMPT) -> str:
    p = prompt_path.read_text()
    occ = ", ".join(f"`{i}` ({d})" if d else f"`{i}`" for i, d in tax["occupations"])
    return (p.replace("{{DOMAINS}}", render_list(tax["domains"], True) + render_rules(tax["domain_rules"]))
             .replace("{{SKILL_TYPES}}", render_list(tax["skill_types"], True)
                      + render_rules(tax["skill_type_rules"]))
             .replace("{{OCCUPATIONS}}", occ + render_rules(tax["occupation_rules"])))


# ---------------------------------------------------------------- items

_FM_NAME = re.compile(r"\A\s*---\s*\n(.*?)\n---", re.S)


def skill_name(pkg: Path, fallback: str) -> str:
    try:
        head = (pkg / "SKILL.md").read_text(errors="replace")[:4000]
    except OSError:
        return fallback
    m = _FM_NAME.match(head)
    if m:
        n = re.search(r"(?m)^name:\s*['\"]?([^'\"\n]+)", m.group(1))
        if n:
            return n.group(1).strip()
    return fallback


def items_pool(pool=POOL, after=()) -> list[dict]:
    return [{"uid": r["uid"], "source": r.get("source") or "gitskills", "pkg_dir": r["skill_dir"],
             "slug": r.get("slug") or r["uid"].rsplit("/", 1)[-1]} for r in load_pool(pool, after)]


# ---------------------------------------------------------------- validation + keep rule

def _norm(s) -> str:
    return re.sub(r"[\s_]+", "-", str(s or "").strip().lower())


def _match(v, allowed: list[str]) -> str | None:
    if v in allowed:
        return v
    nv = _norm(v)
    for a in allowed:
        if _norm(a) == nv:
            return a
    return None


def _strlist(x) -> list[str]:
    if isinstance(x, str):
        x = [x] if x.strip() else []
    if not isinstance(x, list):
        return []
    return [str(e).strip() for e in x if str(e).strip()][:30]


def validate(obj, tax: dict) -> tuple[dict, list[str]]:
    """Normalize a raw model object into a card. Returns (card, problems)."""
    probs = []
    if not isinstance(obj, dict):
        return {}, ["not_object"]
    c = {}
    for k, allowed in ENUMS.items():
        v = _norm(obj.get(k))
        if v not in allowed:
            probs.append(k)
        c[k] = v if v in allowed else None
    q = obj.get("quality") if isinstance(obj.get("quality"), dict) else {}
    if not isinstance(obj.get("quality"), dict):
        probs.append("quality")
    c["quality"] = {f: bool(q.get(f, False)) if not isinstance(q.get(f), str)
                    else q.get(f).strip().lower() in {"true", "yes", "1"} for f in QUAL}
    rt = obj.get("runtime") if isinstance(obj.get("runtime"), dict) else {}
    c["runtime"] = {k: _strlist(rt.get(k)) for k in RUNTIME_KEYS}
    ar = obj.get("artifacts") if isinstance(obj.get("artifacts"), dict) else {}
    c["artifacts"] = {k: _strlist(ar.get(k)) for k in ("reads", "writes")}
    doms = [i for i, _ in tax["domains"]]
    sts = [i for i, _ in tax["skill_types"]]
    occs = [i for i, _ in tax["occupations"]]
    c["domain"] = _match(obj.get("domain"), doms)
    if c["domain"] is None:
        probs.append("domain")
    ds = obj.get("domain_secondary")
    c["domain_secondary"] = _match(ds, doms) if ds not in (None, "", "null") else None
    if c["domain_secondary"] == c["domain"]:
        c["domain_secondary"] = None
    st = obj.get("skill_type")
    st_list = _strlist(st)
    stm = [x for x in dict.fromkeys(_match(x, sts) for x in st_list) if x][:2]
    c["skill_type"] = stm
    if not stm:
        probs.append("skill_type")
    oc = [_match(o, occs) for o in _strlist(obj.get("occupations"))]
    c["occupations"] = [o for o in dict.fromkeys(oc) if o][:3]
    if not c["occupations"]:
        probs.append("occupations")
    sf = obj.get("safety") if isinstance(obj.get("safety"), dict) else {}
    lv = _norm(sf.get("level"))
    if lv not in SAFETY:
        probs.append("safety")
    c["safety"] = {"level": lv if lv in SAFETY else None, "reason": str(sf.get("reason") or "")[:300]}
    c["summary"] = str(obj.get("summary") or "")[:300]
    if "core_task" in obj:
        c["core_task"] = str(obj.get("core_task") or "")[:400]
    if "offline_blockers" in obj:
        c["offline_blockers"] = _strlist(obj.get("offline_blockers"))[:10]
    # if domain / skill_type invalid but raw value exists, keep the raw string for inspection
    if c["domain"] is None and obj.get("domain"):
        c["domain_raw"] = str(obj.get("domain"))[:80]
    if not c["skill_type"] and st:
        c["skill_type_raw"] = str(st)[:80]
    return c, probs


def keep_rule(c: dict) -> tuple[bool, list[str]]:
    """DESIGN 4.1: procedural yes|partial, offline_core yes|partial, not thin/meta/persona,
    safety none|low, verifiable != none. Missing (invalid) fields count as failing."""
    r = []
    if c.get("procedural") not in {"yes", "partial"}:
        r.append("procedural_no" if c.get("procedural") == "no" else "procedural_invalid")
    if c.get("offline_core") not in {"yes", "partial"}:
        r.append("offline_no" if c.get("offline_core") == "no" else "offline_invalid")
    q = c.get("quality") or {}
    for f in ("thin", "meta_agent", "persona_only"):
        if q.get(f):
            r.append(f)
    lv = (c.get("safety") or {}).get("level")
    if lv not in {"none", "low"}:
        r.append(f"safety_{lv or 'invalid'}")
    if c.get("verifiable") not in {"value", "file", "judge"}:
        r.append("verifiable_none" if c.get("verifiable") == "none" else "verifiable_invalid")
    return (not r), r


# ---------------------------------------------------------------- worker

ORD = {"procedural": ["no", "partial", "yes"], "offline_core": ["no", "partial", "yes"]}
SAF_ORD = ["none", "low", "medium", "high"]
VOTE_FIELDS = ("procedural", "offline_core", "verifiable", "domain")


def _majority(vals: list, order: list | None = None):
    """Majority value; on a tie, the median by `order` if given, else None (caller falls back)."""
    vals = [v for v in vals if v is not None]
    if not vals:
        return None
    cnt = C.Counter(vals).most_common()
    if len(cnt) == 1 or cnt[0][1] > cnt[1][1]:
        return cnt[0][0]
    if order:
        srt = sorted(vals, key=order.index)
        return srt[len(srt) // 2]
    return None


def aggregate(cards: list[dict]) -> tuple[dict, dict]:
    """Self-consistency vote over n valid sample cards. Enum fields and quality flags by majority,
    safety by median level; free-form fields (runtime, artifacts, summary, skill_type, occupations ...)
    from the medoid sample (the one agreeing most with the voted fields)."""
    if len(cards) == 1:
        return dict(cards[0]), {"n": 1}
    voted = {}
    for f in VOTE_FIELDS:
        voted[f] = _majority([c.get(f) for c in cards], ORD.get(f))
    q = {f: sum(bool((c.get("quality") or {}).get(f)) for c in cards) * 2 > len(cards) for f in QUAL}
    lv = sorted([(c.get("safety") or {}).get("level") or "none" for c in cards], key=SAF_ORD.index)
    voted_lv = lv[len(lv) // 2]

    def score(c):
        return (sum(c.get(f) == voted[f] for f in VOTE_FIELDS if voted[f] is not None)
                + sum(bool((c.get("quality") or {}).get(f)) == q[f] for f in QUAL)
                + ((c.get("safety") or {}).get("level") == voted_lv))
    med = max(cards, key=score)
    out = dict(med)
    for f in VOTE_FIELDS:
        if voted[f] is not None:
            out[f] = voted[f]
    out["quality"] = q
    sreason = next(((c.get("safety") or {}).get("reason", "") for c in cards
                    if (c.get("safety") or {}).get("level") == voted_lv), "")
    out["safety"] = {"level": voted_lv, "reason": sreason}
    votes = {"n": len(cards), "keep": [keep_rule(c)[0] for c in cards],
             "reasons": [keep_rule(c)[1] for c in cards],
             "procedural": [c.get("procedural") for c in cards], "offline_core": [c.get("offline_core") for c in cards],
             "verifiable": [c.get("verifiable") for c in cards],
             "quality": {f: sum(bool((c.get("quality") or {}).get(f)) for c in cards) for f in QUAL},
             "safety": [(c.get("safety") or {}).get("level") for c in cards]}
    return out, votes


def decide(card: dict, votes: dict) -> tuple[bool, list[str]]:
    """Decision-level vote: keep iff a majority of samples pass the keep rule (calibration r3: 78.3% vs
    77.7% for applying the rule to the field-wise voted card). drop_reasons: reasons given by a majority of
    the samples, else all reasons of the dropping samples ordered by frequency."""
    ks = votes.get("keep")
    if not ks:
        return keep_rule(card)
    n = len(ks)
    if sum(ks) * 2 > n:
        return True, []
    cnt = C.Counter(r for rs in votes["reasons"] for r in rs)
    maj = [r for r, k in cnt.most_common() if k * 2 > n]
    return False, maj or [r for r, _ in cnt.most_common()]


class Judge:
    def __init__(self, prompt_path: Path = PROMPT, max_view_tokens: int = 18_000, max_tokens: int = 1500,
                 json_mode: bool = False, n: int = 1):
        self.tax = load_taxonomy()
        self.prompt_path = prompt_path
        self.sys = system_prompt(self.tax, prompt_path)
        self.chat = Chat(timeout=900, retries=6)
        self.max_view_tokens = max_view_tokens
        self.max_tokens = max_tokens
        self.json_mode = json_mode
        self.n = n
        self.prompt_version = prompt_path.stem

    async def _sample(self, msgs: list[dict]) -> tuple[list[str], dict]:
        """One request with n parallel samples (the prompt is prefilled once)."""
        ep = self.chat.ep
        p = {"model": ep["model"], "messages": msgs, "max_tokens": self.max_tokens, "n": self.n,
             **ep["sampling"], **ep["thinking_off"]}
        if self.json_mode:
            p["response_format"] = {"type": "json_object"}
        t = time.time()
        r = await self.chat.post("/chat/completions", p)
        texts = [((ch.get("message") or {}).get("content") or "") for ch in r.get("choices", [])]
        fins = [ch.get("finish_reason") for ch in r.get("choices", [])]
        return texts, {"usage": r.get("usage") or {}, "finish": fins, "sec": round(time.time() - t, 2)}

    async def __call__(self, it: dict) -> dict:
        pkg = Path(it["pkg_dir"])
        view = await asyncio.to_thread(build_view_capped, pkg, self.max_view_tokens)
        name = skill_name(pkg, it.get("slug") or it["uid"])
        user = (f"Skill uid: {it['uid']}\nSkill name: {name}\n\n{view['text']}\n\n"
                "Write the skill card JSON for this package now.")
        msgs = [{"role": "system", "content": self.sys}, {"role": "user", "content": user}]
        usage = {"prompt_tokens": 0, "completion_tokens": 0}
        good, bad_probs, attempts, raw, meta = [], [], 0, "", {}
        need = self.n // 2 + 1
        for attempt in range(2):          # one retry when too few samples parse + validate
            attempts = attempt + 1
            texts, meta = await self._sample(msgs)
            usage["prompt_tokens"] += meta["usage"].get("prompt_tokens") or 0
            usage["completion_tokens"] += meta["usage"].get("completion_tokens") or 0
            for text in texts:
                raw = text
                try:
                    obj = parse_json(text)
                except ValueError:
                    bad_probs.append(["parse_error"])
                    continue
                card, probs = validate(obj, self.tax)
                if probs and ("not_object" in probs or set(probs) & {"procedural", "offline_core", "verifiable"}):
                    bad_probs.append(probs)
                    continue
                good.append((card, probs))
            if len(good) >= need:
                break
        if good:
            card, votes = aggregate([c for c, _ in good])
            probs = sorted({p for _, ps in good for p in ps if p in ("domain", "skill_type", "occupations", "safety")
                            and not card.get(p)})
            keep, reasons = decide(card, votes)
        else:
            card, votes, probs = {}, {}, (bad_probs[-1] if bad_probs else ["no_output"])
            keep, reasons = False, ["judge_error"]
        rec = {"uid": it["uid"], "source": it["source"], "name": name, **card,
               "keep": keep, "drop_reasons": reasons, "invalid_fields": probs,
               "meta": {**usage, "view_tokens": view["stats"].get("tokens"), "view": view["stats"],
                        "attempts": attempts, "n_valid": len(good), "n": self.n, "votes": votes,
                        "finish_reason": meta.get("finish"), "sec": meta.get("sec"),
                        "prompt": self.prompt_version}}
        if not good:
            rec["meta"]["raw_tail"] = raw[-600:]
        return rec


async def main_async(a):
    items = items_pool(a.pool, a.after)
    if a.limit:
        items = items[: a.limit]
    print(f"[s1] {len(items)} skills -> {a.out}", flush=True)
    judge = Judge(Path(a.prompt), a.max_view_tokens, a.max_tokens, a.json_mode, a.n)
    t0 = time.time()
    stats = await run_jsonl(items, judge, a.out, key="uid", concurrency=a.concurrency,
                            progress_every=a.progress_every)
    await judge.chat.close()
    stats["wall_sec"] = round(time.time() - t0, 1)
    print(json.dumps(stats), flush=True)
    log = Path(a.out).with_suffix(".runs.jsonl")
    with log.open("a") as fh:
        fh.write(json.dumps({"t": time.time(), "pool": str(a.pool), "prompt": a.prompt, "concurrency": a.concurrency, "n": a.n,
                             **stats}) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pool", default=str(POOL))
    ap.add_argument("--after", action="append", default=[], help="gate file (repeatable); see tools/poolio.py")
    ap.add_argument("--out", default=str(ROOT / "data" / "s1_cards.jsonl"))
    ap.add_argument("--prompt", default=str(PROMPT))
    ap.add_argument("--concurrency", type=int, default=128)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--max-view-tokens", type=int, default=18_000)
    ap.add_argument("--max-tokens", type=int, default=1500)
    ap.add_argument("--json-mode", action="store_true")
    ap.add_argument("--n", type=int, default=1, help="samples per skill (self-consistency vote)")
    ap.add_argument("--progress-every", type=int, default=200)
    ap.add_argument("--dry", action="store_true", help="print the system prompt + first view, no LLM")
    a = ap.parse_args()
    if a.dry:
        tax = load_taxonomy()
        sp = system_prompt(tax, Path(a.prompt))
        items = items_pool(a.pool, a.after)
        v = build_view_capped(items[0]["pkg_dir"], a.max_view_tokens)
        from tools.s1_input import count_tokens
        print(sp)
        print("---- system tokens:", count_tokens(sp), " first view tokens:", v["stats"]["tokens"],
              " items:", len(items))
        return
    asyncio.run(main_async(a))


if __name__ == "__main__":
    main()
