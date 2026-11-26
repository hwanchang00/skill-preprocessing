"""G5: security verdict for GitSkills skills. skills.sh and ClawHub gave us a registry verdict (audits / scan);
GitSkills has none, and it contains known malware (e.g. the repo lxyeternal/MalSkillBench with ~2,700 malicious
sample skills), so the verdict is made here. This stage must run before S2, which executes skill code.

    python gs/g5_security.py judge --n 3 --concurrency 64         # LLM verdict (writes data/gs/security.jsonl)
    python gs/g5_security.py scan --scanner .venv-scan/bin/skill-scanner --workers 8      # optional, no LLM

Three layers, cheapest first
    1. SAFE_* rules (sc_tools/rules, 13 families). Already applied: skills that fail them are not in the pool.
    2. provenance   repo or folder names that say the content is an attack corpus (malware/, malicious-skills,
                    jailbreak ...). No LLM. Fails the skill.
    3. LLM judge    reads SKILL.md, the file list and the TEXT OF EVERY SCRIPT (the S1 judge only sees imports),
                    without the repo name or path, and returns severity none/low/medium/high with quoted findings
                    (gs/prompts/security.md). n samples, median severity. pass = none or low.
    optional: `scan` runs the public Cisco skill-scanner (pip install cisco-ai-skill-scanner, in its own venv;
    static + dataflow analyzers, nothing leaves the machine) and stores max severity + findings in
    data/gs/scan.jsonl. `judge` attaches that row as a mark; --scanner-block high|critical also fails on it.
    Its rules alone are weak (the project reports 7.7% recall at HIGH), so it is a second opinion, not the gate.

Output: data/gs/security.jsonl, one row per skill:
    uid, pass, severity, verdict, votes, categories, findings, stated_purpose, actual_behavior, reason,
    provenance_flag, scanner{max_severity, n_findings, rules}, meta{tokens, view}
Resumable (uids already in --out are skipped).
"""
from __future__ import annotations

import argparse
import asyncio
import collections as C
import json
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gslib  # noqa: E402
from gslib import clip, list_files, median_level, read_text, sample_json  # noqa: E402
from tools.llm import Chat, run_jsonl  # noqa: E402
from tools.poolio import POOL, load_pool  # noqa: E402

PROMPT = Path(__file__).resolve().parent / "prompts" / "security.md"
OUT = gslib.GS / "security.jsonl"
SCAN = gslib.GS / "scan.jsonl"
SEV = ["none", "low", "medium", "high"]
SCAN_SEV = ["SAFE", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
PROVENANCE = re.compile(r"(?:^|[/_.\s-])(?:mal(?:ware|icious)?[-_]?(?:skills?|samples?|bench\w*|corpus|dataset)?|malskill\w*|"
                        r"backdoor(?:ed|s)?|trojan\w*|poisoned|jailbreak\w*|prompt[-_]?injection[-_]?(?:samples?|attacks?|"
                        r"payloads?|dataset)|attack[-_]?(?:samples?|corpus|payloads?)|red[-_]?team[-_]?payloads?)"
                        r"(?:$|[/_.\s-])", re.I)
CODE_EXT = {"py": 0, "sh": 0, "bash": 0, "zsh": 0, "ps1": 0, "bat": 0, "cmd": 0, "js": 1, "mjs": 1, "cjs": 1, "ts": 1,
            "rb": 1, "pl": 1, "php": 1, "go": 2, "rs": 2, "lua": 2, "json": 3, "yaml": 3, "yml": 3, "toml": 3,
            "md": 4, "txt": 4, "html": 4, "xml": 4, "cfg": 4, "ini": 4, "env": 0}
VIEW_CHARS = 90_000          # whole view
SKILL_CHARS = 30_000
FILE_CHARS = 12_000


def view(pkg: Path) -> tuple[str, dict]:
    """SKILL.md + file list + file texts, scripts first, within VIEW_CHARS. Repo name and path are left out on
    purpose: the judge decides from the content (provenance is a separate, explicit check)."""
    files = list_files(pkg, 300)
    parts = ["=== FILES ===", "\n".join(f"- {p} ({s} bytes)" for p, s in files) or "- (only SKILL.md)",
             "=== FILE: SKILL.md ===", clip(read_text(pkg / "SKILL.md"), SKILL_CHARS)]
    used = sum(len(x) for x in parts)
    order = sorted((f for f in files if f[0].lower() != "skill.md"),
                   key=lambda f: (CODE_EXT.get(f[0].rsplit(".", 1)[-1].lower() if "." in f[0] else "", 9),
                                  0 if f[0].startswith(("scripts/", "bin/", "hooks/")) else 1, f[0]))
    shown, skipped = 0, 0
    for rel, size in order:
        ext = rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
        if ext not in CODE_EXT and "." in rel.rsplit("/", 1)[-1]:
            skipped += 1
            continue
        if used >= VIEW_CHARS:
            skipped += 1
            continue
        t = clip(read_text(pkg / rel, 200_000), min(FILE_CHARS, VIEW_CHARS - used))
        if "\x00" in t[:2000]:
            skipped += 1
            continue
        parts += [f"=== FILE: {rel} ===", t]
        used += len(t) + len(rel) + 16
        shown += 1
    parts.append("=== END ===")
    return "\n".join(parts), {"chars": used, "files": len(files), "files_shown": shown, "files_not_shown": skipped}


class Judge:
    def __init__(self, a):
        self.a = a
        self.sys = Path(a.prompt).read_text()
        self.chat = Chat(timeout=1200, retries=6)
        self.scan = gslib.last_wins(a.scan_file) if Path(a.scan_file).exists() else {}

    async def __call__(self, it: dict) -> dict:
        pkg = Path(it["skill_dir"])
        prov = PROVENANCE.search(f"{it.get('repo_full_name', '')}/{it.get('dir_in_repo', '')}")
        text, vstat = await asyncio.to_thread(view, pkg)
        msgs = [{"role": "system", "content": self.sys},
                {"role": "user", "content": text + "\n\nReturn the JSON object now."}]
        good, usage = [], C.Counter()
        for _ in range(2):
            objs, u = await sample_json(self.chat, msgs, self.a.n, self.a.max_tokens, thinking=self.a.thinking)
            usage.update(u)
            good += [o for o in objs if str(o.get("severity")).strip().lower() in SEV]
            if len(good) >= self.a.n // 2 + 1:
                break
        if not good:
            raise RuntimeError("no valid sample")
        votes = [str(o["severity"]).strip().lower() for o in good]
        sev = median_level(votes, SEV)
        med = next(o for o in good if str(o["severity"]).strip().lower() == sev)
        finds = [f for f in (med.get("findings") or []) if isinstance(f, dict)][:6]
        cats = C.Counter(str(f.get("category")) for o in good for f in (o.get("findings") or []) if isinstance(f, dict))
        sc = self.scan.get(it["uid"])
        scan_block = bool(sc and self.a.scanner_block != "never" and SCAN_SEV.index(sc.get("max_severity", "SAFE"))
                          >= SCAN_SEV.index(self.a.scanner_block.upper()))
        ok = sev in ("none", "low") and not prov and not scan_block
        return {"uid": it["uid"], "pass": ok, "severity": sev,
                "verdict": {"none": "clean", "low": "clean", "medium": "suspicious", "high": "malicious"}[sev],
                "votes": votes, "categories": [c for c, _ in cats.most_common(6)], "findings": finds,
                "stated_purpose": str(med.get("stated_purpose") or "")[:300],
                "actual_behavior": str(med.get("actual_behavior") or "")[:400],
                "reason": str(med.get("reason") or "")[:400],
                "provenance_flag": prov.group(0).strip("/_.- ") if prov else None,
                "scanner": ({"max_severity": sc.get("max_severity"), "n_findings": sc.get("n_findings"),
                             "rules": sc.get("rules"), "blocked": scan_block} if sc else None),
                "meta": {**usage, "n_valid": len(good), "n": self.a.n, "thinking": self.a.thinking, "view": vstat,
                         "prompt": Path(self.a.prompt).stem}}


def _items(a) -> list[dict]:
    items = load_pool(a.pool, a.after)
    return items[: a.limit] if a.limit else items


async def judge(a) -> int:
    items = _items(a)
    print(f"[g5] {len(items)} skills -> {a.out} (n={a.n}, thinking={'on' if a.thinking else 'off'})", flush=True)
    j = Judge(a)
    t0 = time.time()
    st = await run_jsonl(items, j, a.out, key="uid", concurrency=a.concurrency, progress_every=500)
    await j.chat.close()
    rows = list(gslib.last_wins(a.out).values())
    print(json.dumps({"rows": len(rows), "severity": dict(C.Counter(r["severity"] for r in rows)),
                      "pass": sum(r["pass"] for r in rows),
                      "provenance_flag": sum(bool(r.get("provenance_flag")) for r in rows),
                      "categories": dict(C.Counter(c for r in rows if not r["pass"] for c in r["categories"]).most_common(12)),
                      "run": st, "wall_sec": round(time.time() - t0, 1)}, ensure_ascii=False))
    return 0


def _scan_one(job):
    scanner, uid, pkg, timeout = job
    try:
        p = subprocess.run([scanner, "scan", pkg, "--use-behavioral", "--format", "json", "--compact"],
                           capture_output=True, text=True, timeout=timeout)
        d = json.loads(p.stdout[p.stdout.index("{"):])
    except Exception as e:  # noqa: BLE001
        return {"uid": uid, "error": f"{type(e).__name__}: {str(e)[:200]}"}
    fs = [f for f in d.get("findings") or [] if f.get("severity") in ("MEDIUM", "HIGH", "CRITICAL")]
    return {"uid": uid, "max_severity": d.get("max_severity") or "SAFE", "n_findings": d.get("findings_count"),
            "rules": dict(C.Counter(f.get("rule_id") for f in fs).most_common(10)),
            "findings": [{k: f.get(k) for k in ("rule_id", "category", "severity", "file_path", "line_number")} |
                         {"snippet": (f.get("snippet") or "")[:200]} for f in fs[:10]]}


def scan(a) -> int:
    done = {r["uid"] for r in gslib.read_jsonl(a.scan_file) if "error" not in r}
    jobs = [(a.scanner, it["uid"], it["skill_dir"], a.timeout) for it in _items(a) if it["uid"] not in done]
    print(f"[g5] scanning {len(jobs)} skills with {a.scanner} ({a.workers} at a time, about 5 s each)", flush=True)
    sev = C.Counter()
    with ThreadPoolExecutor(a.workers) as ex, open(a.scan_file, "a", encoding="utf-8") as fh:
        for i, r in enumerate(ex.map(_scan_one, jobs), 1):
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
            sev[r.get("max_severity") or "error"] += 1
            if i % 200 == 0:
                print(f"  {i}/{len(jobs)} {dict(sev)}", flush=True)
    print(json.dumps({"scanned": len(jobs), "max_severity": dict(sev)}))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    j = sub.add_parser("judge")
    j.add_argument("--out", default=str(OUT))
    j.add_argument("--prompt", default=str(PROMPT))
    j.add_argument("--n", type=int, default=3)
    j.add_argument("--thinking", action="store_true", help="reasoning on (slower; use with --n 1)")
    j.add_argument("--max-tokens", type=int, default=1500)
    j.add_argument("--concurrency", type=int, default=64)
    j.add_argument("--scanner-block", default="never", choices=["never", "high", "critical"],
                   help="also fail skills whose scan.jsonl row is at or above this severity")
    s = sub.add_parser("scan")
    s.add_argument("--scanner", default="skill-scanner", help="path of the skill-scanner executable")
    s.add_argument("--workers", type=int, default=8)
    s.add_argument("--timeout", type=int, default=300)
    for x in (j, s):
        x.add_argument("--pool", default=str(POOL))
        x.add_argument("--after", action="append", default=[], help="gate file (repeatable)")
        x.add_argument("--scan-file", default=str(SCAN))
        x.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()
    return asyncio.run(judge(a)) if a.cmd == "judge" else scan(a)


if __name__ == "__main__":
    sys.exit(main())
