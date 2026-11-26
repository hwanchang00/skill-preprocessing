"""G3: assemble the pool that the LLM stages read, and the funnel report. No LLM.

    python gs/g3_pool.py [--owner-cap 100] [--max-pool 0] [--taint repo]

Inputs:  data/gs/candidates.jsonl (g1), data/stage2/fetched_gitskills.jsonl (g2),
         data/stage3/rules.jsonl (sc_tools/s3_rules.py), data/stage4/dedup.jsonl (sc_tools/s4_dedup.py)
Outputs: data/final/pool.jsonl, variants.jsonl, excluded.jsonl, stats.json, REPORT.md

A skill leaves at the first step that applies (safety first):
    ingest          the package could not be built (g2 status)
    safety_rules    a SAFE_* rule failed, or the folder listing has an executable / archive that the dataset did
                    not store (SAFE_BINARY_LISTED: what s3_rules would have failed had the file been there)
    repo_taint      another package of the same repo (or owner, --taint owner) failed a malicious-intent rule
                    (SAFE_MALWARE_LURE). Covers mirrors of malware corpora.
    sandbox_rules / integrity_lang_rules / quality_rules     SBX_* / INT_*, LANG_* / QUAL_* failures
    license         restricted (NC/ND, source-available, BUSL/SSPL ...) on the skill, its repo, or the most-starred
                    repo that carries the same file. Unknown and copyleft stay, marked in license_class.
    tier            standard tier: a WARN that predicted a reviewer negative in the skills.sh / ClawHub review
                    (thin, meta, persona-only, template, OS-specific, interactive, many sandbox risks). Only strict stays.
    dedup           not the canonical member of its near-duplicate cluster (goes to variants.jsonl)
    owner_cap       more than --owner-cap skills of one GitHub owner (best by max_stars, n_copy_repos, concreteness)
    max_pool        beyond --max-pool (same order); raise it later and rerun, finished LLM rows are reused

Marks carried on every pool row (nothing is dropped because of them):
    tier                    strict | standard (standard = a WARN that predicted a reviewer negative)
    license_class           permissive | copyleft | unknown
    complete, n_missing, missing_text, listing_truncated     files the dataset lists but does not store
    root_level, nested_skills, in_agent_dir, set_root, set_size
    n_copy_repos, n_copy_owners, max_stars, origin_repo
INT_MISSING_REF on a package with missing files may be an ingest artifact: such excluded rows get
`maybe_ingest_artifact: true` (run `g2_ingest.py fetch-missing`, then s3_rules.py --rebuild).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gslib  # noqa: E402
from gslib import ROOT, last_wins, pct, read_jsonl, write_jsonl  # noqa: E402
from license_classify import classify  # noqa: E402  (sc_tools)
from rules.package import OFFICE_ZIP, UNSAFE_EXT  # noqa: E402

STEPS = ["ingest", "missing_stage", "safety_rules", "repo_taint", "sandbox_rules", "integrity_lang_rules",
         "quality_rules", "license", "tier", "dedup", "owner_cap", "max_pool"]
STEP_KO = {"ingest": "패키지를 만들 수 없음", "missing_stage": "규칙 결과 없음", "safety_rules": "SAFE 규칙",
           "repo_taint": "악성 유도 규칙에 걸린 repo의 다른 skill", "sandbox_rules": "SBX 규칙",
           "integrity_lang_rules": "INT·LANG 규칙", "quality_rules": "QUAL·META 규칙", "license": "라이선스(restricted)", "tier": "standard tier",
           "dedup": "중복(대표가 아님)", "owner_cap": "owner 상한", "max_pool": "pool 상한"}
TAINT_RULES = {"SAFE_MALWARE_LURE"}
STRICT_WARNS = {"QUAL_THIN_WARN", "QUAL_META_AGENT_WARN", "QUAL_PERSONA_ONLY_WARN", "QUAL_BOILERPLATE_TEMPLATE_WARN",
                "SBX_OS_SPECIFIC_WARN", "SBX_INTERACTIVE_WARN", "SBX_MULTI_RISK_WARN"}
LISTED_UNSAFE = UNSAFE_EXT - OFFICE_ZIP
_AGENT_DIR = re.compile(r"(^|/)(" + "|".join(re.escape(d) for d in gslib.AGENT_DIRS) + r")(/|$)")
_LICENSE_FILE = re.compile(r"^(licen[sc]e|copying)(\.(txt|md))?$", re.I)


def tier_of(warn) -> str:
    return "standard" if set(warn or ()) & STRICT_WARNS else "strict"


def classify_rule_fail(fails: list[str]) -> str | None:
    if not fails:
        return None
    if any(f.startswith("SAFE_") for f in fails):
        return "safety_rules"
    if any(f.startswith("SBX_") for f in fails):
        return "sandbox_rules"
    if any(f.startswith(("INT_", "LANG_")) for f in fails):
        return "integrity_lang_rules"
    return "quality_rules"


def license_of(c: dict, pkg: Path | None) -> tuple[str, str | None, str]:
    """(class, spdx, where). Restricted anywhere wins; else the first source that says something."""
    found = []
    if pkg is not None and pkg.is_dir():
        for f in sorted(pkg.iterdir()):
            if f.is_file() and _LICENSE_FILE.match(f.name):
                try:
                    found.append((*classify(f.read_text(errors="replace")[:20000]), "skill_folder"))
                except OSError:
                    pass
                break
    for key, where in (("license", "repo"), ("origin_license", "origin_repo")):
        v = c.get(key)
        if v and v != "NOASSERTION":
            found.append((*classify(v), where))
    for cls, spdx, where in found:
        if cls == "restricted":
            return cls, spdx, where
    for cls, spdx, where in found:
        if cls != "unknown":
            return cls, spdx, where
    return "unknown", None, "none"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--owner-cap", type=int, default=100)
    ap.add_argument("--max-pool", type=int, default=0, help="0 = no limit")
    ap.add_argument("--taint", choices=["repo", "owner", "none"], default="repo")
    ap.add_argument("--out-dir", default=str(gslib.FINAL))
    a = ap.parse_args()
    out = Path(a.out_dir)

    cands = last_wins(gslib.CANDIDATES)
    fetched = last_wins(gslib.FETCHED)
    rules = last_wins(gslib.RULES)
    dedup = last_wins(gslib.DEDUP)
    if not cands or not fetched:
        sys.exit("need data/gs/candidates.jsonl and data/stage2/fetched_gitskills.jsonl (g1, g2)")
    have_dedup = bool(dedup)

    def taint_key(c: dict) -> str:
        return (c["repo_full_name"] if a.taint == "repo" else c["owner"]).lower()

    taint: dict[str, dict] = {}
    if a.taint != "none":
        for uid in sorted(rules):
            hit = sorted(set(rules[uid].get("fail") or []) & TAINT_RULES)
            if hit and uid in cands:
                t = taint.setdefault(taint_key(cands[uid]), {"rule": hit[0], "uid": uid, "n": 0, "removed": 0})
                t["n"] += 1

    excluded, variants, pre = [], [], []
    steps = Counter()

    def drop(uid, step, detail, **extra):
        steps[step] += 1
        excluded.append({"uid": uid, "source": "gitskills", "step": step, "detail": detail, **extra})

    for uid, c in cands.items():
        f = fetched.get(uid)
        if f is None or f.get("status") != "ok":
            drop(uid, "ingest", (f or {}).get("status") or "not_ingested")
            continue
        rr = rules.get(uid)
        if rr is None:
            drop(uid, "missing_stage", "no rules row (run sc_tools/s3_rules.py)")
            continue
        fails = rr.get("fail") or []
        listed = sorted(e for e in (f.get("missing_exts") or {}) if e in LISTED_UNSAFE)
        incomplete = (not f.get("complete")) or bool(c.get("composition_truncated"))
        step = classify_rule_fail(fails)
        if step == "safety_rules" or listed:
            det = [x for x in fails if x.startswith("SAFE_")] + [f"SAFE_BINARY_LISTED:.{e}" for e in listed]
            drop(uid, "safety_rules", ",".join(det))
            continue
        t = taint.get(taint_key(c))
        if t:
            t["removed"] += 1
            drop(uid, "repo_taint", f"{t['rule']} in {t['n']} package(s) of this {a.taint}, e.g. {t['uid']}")
            continue
        if step:
            only_ref = step == "integrity_lang_rules" and set(fails) <= {"INT_MISSING_REF"}
            drop(uid, step, ",".join(fails), **({"maybe_ingest_artifact": True} if only_ref and incomplete else {}))
            continue
        lic, spdx, where = license_of(c, ROOT / f["pkg_dir"])
        if lic == "restricted":
            drop(uid, "license", f"{spdx} ({where})")
            continue
        if tier_of(rr.get("warn")) != "strict":
            drop(uid, "tier", ",".join(sorted(set(rr.get("warn") or []) & STRICT_WARNS)))
            continue
        dd = dedup.get(uid) or {}
        if have_dedup and dd and not dd.get("is_canonical", True):
            steps["dedup"] += 1
            variants.append({"uid": uid, "canonical_uid": dd.get("canonical_uid"), "cluster_id": dd.get("cluster_id"),
                             "pkg_dir": f["pkg_dir"]})
            excluded.append({"uid": uid, "source": "gitskills", "step": "dedup", "detail": dd.get("canonical_uid")})
            continue
        pre.append((uid, c, f, rr, dd, (lic, spdx, where)))

    def rank(m):
        uid, c, f, rr, dd, _ = m
        return (-(c.get("max_stars") or 0), -(c.get("n_copy_repos") or 0),
                -((rr.get("features") or {}).get("concreteness") or 0.0), uid)

    by_owner = defaultdict(list)
    for m in pre:
        by_owner[m[1]["owner"].lower()].append(m)
    kept = []
    for owner, items in by_owner.items():
        items.sort(key=rank)
        for m in items[a.owner_cap:] if a.owner_cap else []:
            drop(m[0], "owner_cap", owner)
        kept.extend(items[: a.owner_cap] if a.owner_cap else items)
    kept.sort(key=rank)
    if a.max_pool and len(kept) > a.max_pool:
        for m in kept[a.max_pool:]:
            drop(m[0], "max_pool", f"rank > {a.max_pool}")
        kept = kept[: a.max_pool]

    rows = []
    for uid, c, f, rr, dd, (lic, spdx, where) in kept:
        feats = rr.get("features") or {}
        rows.append({
            "uid": uid, "source": "gitskills", "owner": c["owner"], "repo": c["repo"],
            "repo_full_name": c["repo_full_name"], "slug": c["slug"], "name": c.get("name"), "path": c["path"],
            "dir_in_repo": c["skill_dir"], "file_sha": c["file_sha"], "url": c["url"], "pkg_dir": f["pkg_dir"],
            "license": spdx, "license_class": lic, "license_from": where,
            "popularity": {"max_stars": c.get("max_stars"), "stars": c.get("stars"),
                           "n_copy_repos": c.get("n_copy_repos"), "n_copy_owners": c.get("n_copy_owners"),
                           "origin_repo": c.get("origin_repo")},
            "location_class": c.get("location_class"), "in_agent_dir": bool(_AGENT_DIR.search(c["skill_dir"])),
            "root_level": bool(c.get("root_level")), "nested_skills": f.get("nested_skills", 0),
            "set_root": c.get("set_root"), "set_size": c.get("set_size"),
            "repo_language": c.get("language"), "repo_description": c.get("repo_description"),
            "n_files": f.get("n_files"), "complete": bool(f.get("complete")) and not c.get("composition_truncated"),
            "n_missing": f.get("n_missing", 0), "missing_text": f.get("missing_text", 0),
            "listing_truncated": bool(c.get("composition_truncated")),
            "domain_rule": feats.get("domain_rule"), "concreteness": feats.get("concreteness"),
            "body_chars": feats.get("body_chars"), "warn": rr.get("warn", []), "tier": tier_of(rr.get("warn")),
            "cluster_id": dd.get("cluster_id"), "cluster_size": dd.get("cluster_size"),
            "rules_version": rr.get("rules_version"),
        })
    write_jsonl(out / "pool.jsonl", rows)
    write_jsonl(out / "variants.jsonl", variants)
    write_jsonl(out / "excluded.jsonl", excluded)

    rule_fail = Counter(x for r in rules.values() if r.get("uid") in cands for x in (r.get("fail") or []))
    st = {"candidates": len(cands), "steps": {s: steps.get(s, 0) for s in STEPS}, "final": len(rows),
          "dedup_applied": have_dedup, "owner_cap": a.owner_cap, "max_pool": a.max_pool, "taint": a.taint,
          "final_by_tier": dict(Counter(r["tier"] for r in rows)),
          "final_by_license_class": dict(Counter(r["license_class"] for r in rows)),
          "final_by_location_class": dict(Counter(r["location_class"] for r in rows)),
          "final_marks": {"incomplete": sum(not r["complete"] for r in rows),
                          "missing_text_files": sum(r["missing_text"] > 0 for r in rows),
                          "in_agent_dir": sum(r["in_agent_dir"] for r in rows),
                          "root_level": sum(r["root_level"] for r in rows),
                          "single_repo_only": sum((r["popularity"]["n_copy_repos"] or 1) == 1 for r in rows),
                          "with_other_files": sum((r["n_files"] or 1) > 1 for r in rows)},
          "final_owners": len({r["owner"].lower() for r in rows}),
          "final_repos": len({r["repo_full_name"].lower() for r in rows}),
          "maybe_ingest_artifact": sum(1 for e in excluded if e.get("maybe_ingest_artifact")),
          "tainted": {k: v for k, v in sorted(taint.items(), key=lambda kv: -kv[1]["removed"])[:50]},
          "rule_fail_counts": dict(rule_fail.most_common())}
    gslib.dump(st, out / "stats.json")
    write_report(out / "REPORT.md", st)
    print(json.dumps({k: st[k] for k in ("candidates", "steps", "final", "final_by_tier", "final_by_license_class",
                                         "final_marks")}, indent=1, ensure_ascii=False))
    if not have_dedup:
        print("NOTE: data/stage4/dedup.jsonl not found: near-duplicates were NOT removed (run sc_tools/s4_dedup.py)")
    return 0


def write_report(path: Path, st: dict) -> None:
    n = st["candidates"]
    L = ["# GitSkills pool 깔때기 (`data/final/pool.jsonl`)", "",
         "`gs/g3_pool.py`가 만든다. LLM을 쓰지 않는 단계까지의 결과다. 한 skill은 처음 걸린 단계에서만 센다.", "",
         "| 단계 | 빠진 수 | 후보 대비 |", "|---|---:|---:|", f"| 후보 (g1) | {n:,} | |"]
    for s in STEPS:
        if st["steps"].get(s):
            L.append(f"| − {STEP_KO[s]} | {st['steps'][s]:,} | {pct(st['steps'][s], n)} |")
    L += [f"| **pool** | **{st['final']:,}** | {pct(st['final'], n)} |", "",
          f"- owner {st['final_owners']:,}명, repo {st['final_repos']:,}개"
          f" (owner 상한 {st['owner_cap']}, pool 상한 {st['max_pool'] or '없음'})",
          "- tier: " + " · ".join(f"{k} {v:,}" for k, v in sorted(st["final_by_tier"].items())),
          "- 라이선스: " + " · ".join(f"{k} {v:,}" for k, v in sorted(st["final_by_license_class"].items())),
          "- 표시(빼지 않음): " + " · ".join(f"{k} {v:,}" for k, v in st["final_marks"].items()),
          f"- 파일이 빠진 패키지에서 `INT_MISSING_REF`만으로 떨어진 skill: {st['maybe_ingest_artifact']:,}개"
          " (`g2_ingest.py fetch-missing` 뒤 규칙을 다시 돌리면 일부가 돌아온다)"]
    if not st["dedup_applied"]:
        L.append("- **중복 제거를 하지 않았다** (`data/stage4/dedup.jsonl` 없음)")
    if st["tainted"]:
        L += ["", f"## taint ({st['taint']} 단위)", "", "| 대상 | 규칙 | 걸린 패키지 | 함께 뺀 skill | 예 |", "|---|---|---:|---:|---|"]
        for k, v in st["tainted"].items():
            L.append(f"| {k} | {v['rule']} | {v['n']} | {v['removed']} | `{v['uid']}` |")
    L += ["", "## 규칙별 FAIL 수 (한 skill이 여러 규칙에 걸릴 수 있음)", "", "| 규칙 | 수 |", "|---|---:|"]
    for k, v in list(st["rule_fail_counts"].items())[:40]:
        L.append(f"| {k} | {v:,} |")
    path.write_text("\n".join(L) + "\n", encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
