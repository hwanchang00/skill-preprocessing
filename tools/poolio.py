"""Input convention shared by every stage after the pool is built.

A stage reads the pool (data/final/pool.jsonl: one row per skill, `pkg_dir` relative to the export root) and
zero or more gate files (`--after a.jsonl --after b.jsonl`). A gate file is the JSONL output of an earlier stage:
one row per uid with a boolean verdict in `pass` (g4_projdep, g5_security), `keep` (s1_judge) or `usable`
(g6_final). A skill is processed only if EVERY gate file has a row for it and that row passed. Skills without a
row in a gate file were not judged there yet, so they wait.

Nothing is removed from the earlier files: each stage only marks, and the gates decide what the next stage reads.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POOL = ROOT / "data" / "final" / "pool.jsonl"
VERDICT_KEYS = ("pass", "keep", "usable")


def read_jsonl(path) -> list[dict]:
    out = []
    p = Path(path)
    if not p.exists():
        return out
    with p.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue        # torn last line of an interrupted run
    return out


def verdicts(path) -> dict[str, bool]:
    """uid -> passed (last row per uid wins)."""
    v = {}
    for r in read_jsonl(path):
        if "uid" not in r:
            continue
        for k in VERDICT_KEYS:
            if k in r:
                v[r["uid"]] = r[k] is True
                break
    return v


def load_pool(pool=POOL, after=(), uids=None) -> list[dict]:
    """Pool rows that passed every gate, each with `skill_dir` = absolute package path."""
    for p in (after or ()):
        if not Path(p).exists():
            raise SystemExit(f"gate file {p} does not exist: run that stage first (or drop this --after)")
    gates = [verdicts(p) for p in (after or ())]
    want = set(uids) if uids is not None else None
    out, seen = [], set()
    for r in read_jsonl(pool):
        uid = r.get("uid")
        if not uid or uid in seen or (want is not None and uid not in want):
            continue
        if any(g.get(uid) is not True for g in gates):
            continue
        seen.add(uid)
        out.append({**r, "skill_dir": str(ROOT / r["pkg_dir"])})
    return out
