"""G6: join the pool with every verdict into data/skills_final.jsonl and write the funnel report. No LLM.

    python gs/g6_final.py

Every pool skill gets one row (same shape as syn-task-pipeline's skills_final.jsonl, so S4/S5 read it unchanged):
    uid, source, owner, repo_full_name, slug, name, url, pkg_dir, tier, license_class, cluster_id,
    popularity, marks{...}, projdep{scope, pass, ...}, security{severity, pass, ...}, s1{...}, s2{...}, usable
usable = projdep.pass and security.pass and s1.keep and s2.exec_status in {no_deps, pass}.
A stage that has not judged a skill leaves null there, and `stopped_at` names the first stage that failed or is
missing (order: security, projdep, s1, s2), so the report counts each skill once, safety first.
Outputs: data/skills_final.jsonl, data/skills_final_report.md. Rerunnable at any time.
"""
from __future__ import annotations

import argparse
import collections as C
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gslib  # noqa: E402
from gslib import DATA, last_wins, pct, read_jsonl, write_jsonl  # noqa: E402

KEEP_STATUS = {"no_deps", "pass"}
MARKS = ("complete", "n_missing", "missing_text", "listing_truncated", "root_level", "nested_skills", "in_agent_dir",
         "set_root", "set_size", "location_class", "warn")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pool", default=str(gslib.POOL))
    ap.add_argument("--projdep", default=str(gslib.GS / "projdep.jsonl"))
    ap.add_argument("--security", default=str(gslib.GS / "security.jsonl"))
    ap.add_argument("--s1", default=str(DATA / "s1_cards.jsonl"))
    ap.add_argument("--s2", default=str(DATA / "s2_exec.jsonl"))
    ap.add_argument("--out", default=str(DATA / "skills_final.jsonl"))
    ap.add_argument("--report", default=str(DATA / "skills_final_report.md"))
    a = ap.parse_args()
    pool = list(read_jsonl(a.pool))
    pd, sec, s1, s2 = (last_wins(p) for p in (a.projdep, a.security, a.s1, a.s2))

    rows, stop = [], C.Counter()
    for p in pool:
        uid = p["uid"]
        d, s, c, e = pd.get(uid), sec.get(uid), s1.get(uid), s2.get(uid)
        if s is None:
            st = "security:not_run"
        elif not s["pass"]:
            st = "security:" + (s["severity"] if s["severity"] in ("medium", "high") else "flag")
        elif d is None or d.get("pass") is None:
            st = "projdep:not_run"
        elif not d["pass"]:
            st = "projdep:project_bound"
        elif c is None:
            st = "s1:not_run"
        elif not c.get("keep"):
            st = "s1:drop"
        elif e is None:
            st = "s2:not_run"
        elif e.get("exec_status") not in KEEP_STATUS:
            st = "s2:" + str(e.get("exec_status"))
        else:
            st = None
        stop[st or "usable"] += 1
        votes = ((c or {}).get("meta") or {}).get("votes") or {}
        vk = votes.get("keep") or []
        saf = (c or {}).get("safety") or {}
        rows.append({
            "uid": uid, "origin": "pool", "source": "gitskills", "owner": p.get("owner"),
            "repo_full_name": p.get("repo_full_name"), "slug": p.get("slug"),
            "name": (c or {}).get("name") or p.get("name") or p.get("slug"), "url": p.get("url"),
            "pkg_dir": p["pkg_dir"], "tier": p.get("tier"), "license_class": p.get("license_class"),
            "cluster_id": p.get("cluster_id"), "popularity": p.get("popularity"),
            "marks": {k: p.get(k) for k in MARKS},
            "projdep": None if d is None else {k: d.get(k) for k in ("pass", "scope", "votes", "depends_on", "reason",
                                                                      "standalone_task", "signals")},
            "security": None if s is None else {k: s.get(k) for k in ("pass", "severity", "verdict", "votes",
                                                                       "categories", "findings", "reason",
                                                                       "provenance_flag", "scanner")},
            "s1": None if c is None else {
                "keep": bool(c.get("keep")), "drop_reasons": c.get("drop_reasons") or [],
                "votes_keep": sum(1 for v in vk if v), "votes_n": votes.get("n", len(vk)),
                "procedural": c.get("procedural"), "offline_core": c.get("offline_core"),
                "offline_blockers": c.get("offline_blockers"), "verifiable": c.get("verifiable"),
                "quality": c.get("quality") or {}, "safety": saf.get("level") if isinstance(saf, dict) else saf,
                "domain": c.get("domain"), "domain_secondary": c.get("domain_secondary"),
                "skill_type": c.get("skill_type"), "occupations": c.get("occupations"),
                "summary": c.get("summary"), "runtime": c.get("runtime"), "artifacts": c.get("artifacts")},
            "s2": None if e is None else {k: e.get(k) for k in ("exec_status", "reason", "family", "env_spec",
                                                                 "packages", "smoke", "log")},
            "stopped_at": st, "usable": st is None})
    write_jsonl(a.out, rows)

    n = len(rows)
    groups = [("security", "보안 판정"), ("projdep", "프로젝트 종속"), ("s1", "S1 LLM 판정"), ("s2", "S2 실행 검증")]
    L = ["# 최종 skill 목록 (`data/skills_final.jsonl`)", "",
         "`gs/g6_final.py`가 pool에 보안·프로젝트 종속·S1·S2 결과를 붙여 만든다. 한 skill은 처음 멈춘 단계에서만 센다.",
         "LLM 이전 단계의 깔때기는 `data/final/REPORT.md`에 있다.", "",
         "| 단계 | 사유 | 수 | pool 대비 |", "|---|---|---:|---:|", f"| pool | | {n:,} | |"]
    for key, ko in groups:
        for k, v in sorted(((k, v) for k, v in stop.items() if k.startswith(key + ":")), key=lambda kv: -kv[1]):
            L.append(f"| − {ko} | {k.split(':', 1)[1]} | {v:,} | {pct(v, n)} |")
    L += [f"| **usable** | | **{stop['usable']:,}** | {pct(stop['usable'], n)} |", ""]
    us = [r for r in rows if r["usable"]]
    if us:
        L += ["## usable skill 분포", "",
              "- tier: " + " · ".join(f"{k} {v:,}" for k, v in C.Counter(r["tier"] for r in us).most_common()),
              "- 라이선스: " + " · ".join(f"{k} {v:,}" for k, v in C.Counter(r["license_class"] for r in us).most_common()),
              "- 프로젝트 종속 판정: " + " · ".join(f"{k} {v:,}" for k, v in
                                           C.Counter(r["projdep"]["scope"] for r in us).most_common()),
              "- S2 상태: " + " · ".join(f"{k} {v:,}" for k, v in
                                       C.Counter(r["s2"]["exec_status"] for r in us).most_common()),
              "- 도메인(S1) 상위: " + " · ".join(f"{k} {v:,}" for k, v in
                                           C.Counter(r["s1"]["domain"] for r in us).most_common(12))]
    Path(a.report).write_text("\n".join(L) + "\n", encoding="utf-8")
    print(json.dumps({"rows": n, "usable": stop["usable"], "stopped_at": dict(stop.most_common())}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
