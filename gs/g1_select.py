"""G1: choose candidate skills from GitSkills metadata. No LLM, no file content, nothing is materialized yet.

    python gs/g1_select.py                                    # representatives with max_stars >= 10 that pass the checks
    python gs/g1_select.py --sample 2000 --seed 1             # pilot: a deterministic random subset of those
    python gs/g1_select.py --where "repo_full_name >= 'y'"    # any SQL predicate over the columns below

GitSkills has one row per SKILL.md occurrence (3.8 M) and marks one representative per distinct content
(`dedup_primary`, 1.88 M). Only representatives carry text and folder contents, so candidates = representatives.
The copies are not thrown away: they are counted per content hash and attached to the representative, because
"how many other repos carry this exact file" is the only popularity / portability signal the dataset has:
    n_copy_repos, n_copy_owners   repos / owners that contain the identical SKILL.md
    max_stars, origin_repo        the most-starred repo among them (the representative's own repo is arbitrary)
    set_root, set_size            folder that holds this skill's folder, and how many skills that folder has in
                                  this repo (the skill set the project uses together)

Structural checks (a candidate must pass all; counts per reason go to data/gs/select_stats.json):
    not_skill_md      file name is not SKILL.md (the dataset keeps every name that matches, e.g. coding-skill.md)
    no_content        text was not fetched
    no_frontmatter    front matter missing or unparsable
    too_short / too_long   body outside [--min-body, --max-body] (the rule stage applies the exact 500-40,000 limit)
    no_file_listing   the folder listing was not fetched, so the package cannot be rebuilt
    below_min_stars   max_stars < --min-stars (default 10): the most-starred repo that carries the file
    dup_dir           a second SKILL.md variant (skill.md) in the same folder

Output: data/gs/candidates.jsonl (one row per candidate, ordered by max_stars, n_copy_repos, uid), select_stats.json.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gslib  # noqa: E402

SKILL_DIR = "case when contains(path, '/') then regexp_replace(path, '/[^/]+$', '') else '' end"
SET_ROOT = ("case when skill_dir = '' then null when contains(skill_dir, '/') "
            "then regexp_replace(skill_dir, '/[^/]+$', '') else '' end")
COLS = ["repo_full_name", "path", "skill_dir", "set_root", "set_size", "file_sha", "location_class", "name",
        "description", "body_chars", "sibling_count", "sibling_bytes", "has_scripts", "has_references",
        "composition_truncated", "content_sha_ok", "first_commit_at", "last_commit_at", "commit_count",
        "discovered_at", "n_occ", "n_copy_repos", "n_copy_owners", "max_stars", "origin_repo", "origin_license",
        "stars", "forks", "is_fork", "language", "license", "repo_description", "repo_created_at", "repo_pushed_at"]


def build(con, a) -> None:
    arts = gslib.parquet_files("artifacts", a.artifact_shards)
    repos = gslib.parquet_files("repos")
    con.execute(f"""create temp table occ as
        select repo_full_name, path, filename, location_class, file_sha, dedup_primary, content_fetched,
               frontmatter_valid, name, description, body_chars, composition_fetched, sibling_count, sibling_bytes,
               has_scripts, has_references, content_sha_ok, composition_truncated, first_commit_at, last_commit_at,
               commit_count, discovered_at, {SKILL_DIR} as skill_dir
        from read_parquet({arts!r})""")
    con.execute(f"""create temp table r as
        select full_name, owner, stars, forks, is_fork, language, nullif(license, '') license,
               description repo_description, created_at repo_created_at, pushed_at repo_pushed_at
        from read_parquet({repos!r})""")
    # copies of each content: counts + the most-starred repo that carries it
    con.execute("""create temp table cp as
        with j as (select o.file_sha, o.repo_full_name, coalesce(r.stars, 0) stars, r.license,
                          row_number() over (partition by o.file_sha order by coalesce(r.stars, 0) desc,
                                             r.repo_created_at asc nulls last, o.repo_full_name asc) rn
                   from occ o left join r on r.full_name = o.repo_full_name)
        select file_sha, count(*) n_occ, count(distinct repo_full_name) n_copy_repos,
               count(distinct split_part(repo_full_name, '/', 1)) n_copy_owners, max(stars) max_stars,
               max(case when rn = 1 then repo_full_name end) origin_repo,
               max(case when rn = 1 then license end) origin_license
        from j group by 1""")
    # skill sets: every SKILL.md occurrence (copies too) under the same parent folder of one repo
    con.execute(f"""create temp table st as
        select repo_full_name, set_root, count(*) set_size
        from (select repo_full_name, {SET_ROOT} as set_root from occ where lower(filename) = 'skill.md')
        where set_root is not null group by 1, 2""")
    stars = f"when coalesce(cp.max_stars, 0) < {int(a.min_stars)} then 'below_min_stars'" if a.min_stars else ""
    where = f"where ({a.where})" if a.where else ""
    con.execute(f"""create temp table reps as select * from (
        with base as (
            select o.*, {SET_ROOT} as set_root,
                   row_number() over (partition by o.repo_full_name, o.skill_dir
                                      order by (o.filename = 'SKILL.md') desc, o.path) dir_rank
            from occ o where o.dedup_primary = 1)
        select b.*, st.set_size, cp.n_occ, cp.n_copy_repos, cp.n_copy_owners, cp.max_stars, cp.origin_repo,
               cp.origin_license, r.stars, r.forks, r.is_fork, r.language, r.license, r.repo_description,
               r.repo_created_at, r.repo_pushed_at,
               case when lower(b.filename) <> 'skill.md' then 'not_skill_md'
                    when b.content_fetched is distinct from 1 then 'no_content'
                    when b.frontmatter_valid is distinct from 1 then 'no_frontmatter'
                    when b.body_chars < {int(a.min_body)} then 'too_short'
                    when b.body_chars > {int(a.max_body)} then 'too_long'
                    when b.composition_fetched is distinct from 1 then 'no_file_listing'
                    when b.dir_rank > 1 then 'dup_dir'
                    {stars}
                    else 'ok' end as status
        from base b
        left join cp on cp.file_sha = b.file_sha
        left join r on r.full_name = b.repo_full_name
        left join st on st.repo_full_name = b.repo_full_name and st.set_root is not distinct from b.set_root
        ) q {where}""")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--artifact-shards", help='only these artifact parts, e.g. "0" (copy counts are then partial)')
    ap.add_argument("--min-body", type=int, default=400)
    ap.add_argument("--max-body", type=int, default=45000)
    ap.add_argument("--min-stars", type=int, default=10, help="on max_stars (best repo that carries the content)")
    ap.add_argument("--where", default="", help="extra SQL predicate over the representative rows")
    ap.add_argument("--max-candidates", type=int, default=0, help="keep the top N by (max_stars, n_copy_repos)")
    ap.add_argument("--sample", type=int, default=0, help="keep a deterministic random N instead (pilot)")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", default=str(gslib.CANDIDATES))
    ap.add_argument("--threads", type=int, default=0)
    ap.add_argument("--memory-limit", default="", help='duckdb memory limit, e.g. "32GB"')
    a = ap.parse_args()

    import duckdb
    gslib.GS.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect()
    con.execute(f"set temp_directory = '{gslib.GS / 'duckdb_tmp'}'")
    if a.threads:
        con.execute(f"set threads = {a.threads}")
    if a.memory_limit:
        con.execute(f"set memory_limit = '{a.memory_limit}'")
    t0 = time.time()
    build(con, a)
    n_occ, n_rep = con.execute("select count(*), sum(dedup_primary) from occ").fetchone()
    by_status = dict(con.execute("select status, count(*) from reps group by 1 order by 2 desc").fetchall())
    print(f"[g1] occurrences {n_occ:,}  representatives {int(n_rep or 0):,}  after --where {sum(by_status.values()):,}"
          f"  ({time.time() - t0:.0f}s)", flush=True)

    order = "max_stars desc nulls last, n_copy_repos desc nulls last, repo_full_name, path"
    limit = ""
    if a.sample:
        order, limit = f"md5(repo_full_name || '/' || path || '{int(a.seed)}')", f"limit {int(a.sample)}"
    elif a.max_candidates:
        limit = f"limit {int(a.max_candidates)}"
    cur = con.execute(f"select {', '.join(COLS)} from reps where status = 'ok' order by {order} {limit}")
    out = Path(a.out)
    tmp = out.with_suffix(out.suffix + ".tmp")
    n = 0
    loc, lic, star_b = Counter(), Counter(), Counter()
    with tmp.open("w", encoding="utf-8") as fh:
        while True:
            rows = cur.fetchmany(20000)
            if not rows:
                break
            for row in rows:
                d = dict(zip(COLS, row))
                repo, path = d.pop("repo_full_name"), d["path"]
                owner, _, repo_name = repo.partition("/")
                uid = gslib.make_uid(repo, path)
                rec = {"uid": uid, "source": "gitskills", "repo_full_name": repo, "owner": owner, "repo": repo_name,
                       "slug": d["skill_dir"].rsplit("/", 1)[-1] or repo_name,
                       "url": f"https://github.com/{repo}/tree/HEAD/{d['skill_dir']}".rstrip("/"),
                       "root_level": d["skill_dir"] == "", **d}
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                n += 1
                loc[d["location_class"]] += 1
                lic[d["license"] or "(none)"] += 1
                s = d["max_stars"] or 0
                star_b["0" if s == 0 else "1-9" if s < 10 else "10-99" if s < 100 else "100+"] += 1
    tmp.replace(out)
    stats = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "args": vars(a),
             "occurrences": n_occ, "representatives": int(n_rep or 0), "by_status": by_status,
             "candidates_written": n, "candidates_by_location_class": dict(loc),
             "candidates_by_max_stars": dict(star_b), "candidates_by_repo_license_top": dict(lic.most_common(12))}
    gslib.dump(stats, gslib.GS / "select_stats.json")
    print(json.dumps({k: stats[k] for k in ("by_status", "candidates_written", "candidates_by_location_class",
                                            "candidates_by_max_stars")}, indent=1))
    print(f"[g1] wrote {n:,} candidates -> {out} ({time.time() - t0:.0f}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
