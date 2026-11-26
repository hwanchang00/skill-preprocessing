"""G2: turn GitSkills rows into skill folders (SKILL.md + the files stored next to it). No LLM, nothing is executed.

    python gs/g2_ingest.py run [--workers 16]         # data/gs/candidates.jsonl -> data/raw/gitskills/..., stage2 rows
    python gs/g2_ingest.py fetch-missing [--limit N]  # optional: get files the dataset lists but did not store

Where the bytes come from
    SKILL.md      `artifacts.content` of the representative row.
    other files   `artifact_siblings`: one row per file under the skill folder (recursive, relative path in
                  `entry_name`). The dataset stores text only for some of them (`content_fetched == 1`): text-like
                  files up to about 100 KB in folders of up to about 100 entries. Images, fonts, archives, larger
                  files and everything in bigger folders are listed with size and git blob sha but without content.
A package is therefore marked, not dropped, when files are missing (mark-don't-filter):
    complete, n_missing, missing_bytes, missing_exts, missing (first 40: path, size, sha)
`fetch-missing` can fill text files from raw.githubusercontent.com; a file is accepted only if its git blob sha
equals the sha in the dataset (same version as the July 2026 snapshot), otherwise it stays missing.

What is left out of a package
    nested skills   a subfolder that has its own SKILL.md is another skill (it has its own row); its files are
                    not copied into the parent (`nested_skills`, `nested_files`).
    plumbing        .git/, node_modules/, __pycache__/, .venv/ entries.
Packages that cannot be used: status too_many_files (> 300 listed files, typically a SKILL.md at the root of a
whole project), too_large (> 20 MB), no_skill_md / siblings_not_found (the row says the skill has text / other
files but they are not in the parquet shards on disk: download all shards).

Output: data/stage2/fetched_gitskills.jsonl, one row per candidate:
    uid, source, status, owner, repo_full_name, pkg_dir (relative to the export root), n_files, bytes, n_listed,
    complete, n_missing, missing_bytes, missing_text, missing_exts, missing, nested_skills, nested_files,
    root_level, skill_sha_ok, n_sha_mismatch
Rerunning rewrites the same files (idempotent); finished shards are skipped unless --force.
"""
from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import os
import shutil
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gslib  # noqa: E402
from gslib import ROOT, safe_relpath, write_untrusted_file  # noqa: E402

WORK = gslib.GS / "ingest"
CAND_PQ = WORK / "cand.parquet"
NESTED = WORK / "nested.json"
MISSING = WORK / "missing.jsonl"
PLUMBING = {".git", "node_modules", "__pycache__", ".venv", "venv", ".DS_Store", ".pytest_cache", ".mypy_cache"}
TEXT_EXT = {"md", "markdown", "mdx", "rst", "txt", "py", "sh", "bash", "zsh", "js", "mjs", "cjs", "ts", "tsx", "jsx",
            "json", "jsonl", "yaml", "yml", "toml", "ini", "cfg", "csv", "tsv", "xml", "html", "htm", "css", "sql",
            "rb", "go", "rs", "java", "kt", "swift", "c", "h", "cpp", "hpp", "cs", "php", "pl", "lua", "r", "ps1",
            "tex", "bib", "j2", "jinja", "tmpl", "tpl", "template", "env", "example", "gitignore", "dockerfile",
            "makefile", "svg", "gradle", "properties", "conf", "lock", "ipynb", "prompt", "patch", "diff"}
FETCH_MAX = 400_000        # bytes; fetch-missing ignores bigger files


def ext_of(name: str) -> str:
    base = name.rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[-1].lower() if "." in base else base.lower()


def _con():
    import duckdb
    con = duckdb.connect()
    con.execute("set threads = 2")
    return con


# ------------------------------------------------------------------------------------------------ workers
def w_nested(shard: str) -> dict:
    """{repo \\t artifact_path: [nested skill dirs]} for candidates in one sibling shard."""
    rows = _con().execute(f"""
        select s.repo_full_name, s.artifact_path, s.entry_name
        from read_parquet('{shard}') s
        semi join read_parquet('{CAND_PQ}') c on c.repo_full_name = s.repo_full_name and c.path = s.artifact_path
        where s.entry_type = 'file' and lower(s.entry_name) like '%/skill.md'""").fetchall()
    out: dict[str, list] = {}
    for repo, apath, name in rows:
        out.setdefault(f"{repo}\t{apath}", []).append(name.rsplit("/", 1)[0])
    return out


def w_skill_md(shard: str) -> dict:
    """Write SKILL.md for candidates found in one artifact shard. {uid: sha_ok}."""
    marker = WORK / f"art_{Path(shard).stem}.json"
    if marker.exists() and not os.environ.get("G2_FORCE"):
        return json.loads(marker.read_text())
    cur = _con().execute(f"""
        select c.uid, c.pkg, a.content, a.file_sha
        from read_parquet('{shard}') a
        join read_parquet('{CAND_PQ}') c on c.repo_full_name = a.repo_full_name and c.path = a.path
        where a.dedup_primary = 1 and a.content is not null""")
    out = {}
    while True:
        rows = cur.fetchmany(2000)
        if not rows:
            break
        for uid, pkg, content, sha in rows:
            data = content.encode("utf-8", "replace")
            write_untrusted_file(ROOT / pkg, Path("SKILL.md"), data)
            out[uid] = gslib.git_blob_sha(data) == sha
    marker.write_text(json.dumps(out))
    return out


def w_siblings(shard: str) -> dict:
    """Write sibling files for candidates in one sibling shard. {uid: stats}; missing files -> a per-shard jsonl."""
    marker = WORK / f"sib_{Path(shard).stem}.json"
    if marker.exists() and not os.environ.get("G2_FORCE"):
        return json.loads(marker.read_text())
    nested = json.loads(NESTED.read_text())
    cur = _con().execute(f"""
        select c.uid, c.pkg, s.repo_full_name, s.artifact_path, s.entry_name, s.entry_type, s.entry_size, s.entry_sha,
               s.content_fetched, case when s.content_fetched = 1 then s.content end as content
        from read_parquet('{shard}') s
        join read_parquet('{CAND_PQ}') c on c.repo_full_name = s.repo_full_name and c.path = s.artifact_path""")
    stats: dict[str, dict] = {}
    miss_path = WORK / f"missing_{Path(shard).stem}.jsonl"
    with miss_path.open("w", encoding="utf-8") as mf:
        while True:
            rows = cur.fetchmany(2000)
            if not rows:
                break
            for uid, pkg, repo, apath, name, etype, size, sha, fetched, content in rows:
                st = stats.setdefault(uid, {"n_files": 0, "bytes": 0, "n_listed": 0, "n_missing": 0, "missing_bytes": 0,
                                            "missing_text": 0, "missing_exts": {}, "missing": [], "nested_files": 0,
                                            "n_sha_mismatch": 0, "unsafe_paths": 0})
                if etype != "file":
                    continue
                rel = safe_relpath(name or "")
                if rel is None:
                    st["unsafe_paths"] += 1
                    continue
                if PLUMBING & set(rel.parts):
                    continue
                if len(rel.parts) == 1 and rel.name.lower() == "skill.md":
                    continue                                   # a case variant of the SKILL.md itself
                roots = nested.get(f"{repo}\t{apath}")
                if roots and any(name == r or name.startswith(r + "/") for r in roots):
                    st["nested_files"] += 1
                    continue
                st["n_listed"] += 1
                size = int(size or 0)
                data = content.encode("utf-8", "replace") if (fetched == 1 and content is not None) else None
                if data is not None and len(data) <= gslib.MAX_FILE_BYTES:
                    try:
                        write_untrusted_file(ROOT / pkg, rel, data)
                    except (ValueError, OSError):
                        st["unsafe_paths"] += 1
                        continue
                    st["n_files"] += 1
                    st["bytes"] += len(data)
                    if sha and gslib.git_blob_sha(data) != sha:
                        st["n_sha_mismatch"] += 1
                else:
                    e = ext_of(name)
                    st["n_missing"] += 1
                    st["missing_bytes"] += size
                    st["missing_exts"][e] = st["missing_exts"].get(e, 0) + 1
                    textlike = e in TEXT_EXT and size <= FETCH_MAX
                    st["missing_text"] += int(textlike)
                    if len(st["missing"]) < 40:
                        st["missing"].append({"path": name, "size": size, "sha": sha})
                    if textlike:
                        mf.write(json.dumps({"uid": uid, "path": name, "size": size, "sha": sha}, ensure_ascii=False) + "\n")
    marker.write_text(json.dumps(stats))
    return stats


# ------------------------------------------------------------------------------------------------ run
def run(a) -> int:
    WORK.mkdir(parents=True, exist_ok=True)
    if a.force:
        os.environ["G2_FORCE"] = "1"
    cands = list(gslib.read_jsonl(a.candidates))
    if a.limit:
        cands = cands[: a.limit]
    if not cands:
        sys.exit(f"no candidates in {a.candidates}: run gs/g1_select.py first")
    import duckdb
    rows = [(c["uid"], c["repo_full_name"], c["path"], gslib.pkg_rel(c["uid"], c["repo_full_name"], c["path"]))
            for c in cands]
    cand_jsonl = WORK / "cand.jsonl"
    with cand_jsonl.open("w", encoding="utf-8") as fh:
        for uid, repo, path, pkg in rows:
            fh.write(json.dumps({"uid": uid, "repo_full_name": repo, "path": path, "pkg": pkg}, ensure_ascii=False) + "\n")
    con = duckdb.connect()
    con.execute(f"""create table cand as select * from read_json('{cand_jsonl}', format='newline_delimited',
                    columns={{'uid': 'varchar', 'repo_full_name': 'varchar', 'path': 'varchar', 'pkg': 'varchar'}})""")
    sig = con.execute("select count(*), md5(string_agg(uid, '' order by uid)) from cand").fetchone()
    sig_file = WORK / "cand.sig"
    if sig_file.exists() and sig_file.read_text() != repr(sig):
        for f in WORK.glob("*_part-*.json"):   # candidate set changed: per-shard results are stale
            f.unlink()
    con.execute(f"copy cand to '{CAND_PQ}' (format parquet)")
    sig_file.write_text(repr(sig))
    cand_jsonl.unlink()
    con.close()

    arts = gslib.parquet_files("artifacts", a.artifact_shards)
    sibs = gslib.parquet_files("artifact_siblings", a.sibling_shards)
    t0 = time.time()
    print(f"[g2] {len(cands):,} candidates, {len(arts)} artifact shards, {len(sibs)} sibling shards, "
          f"{a.workers} workers", flush=True)
    with mp.Pool(a.workers) as pool:
        nested: dict[str, list] = {}
        for d in pool.imap_unordered(w_nested, sibs):
            for k, v in d.items():
                nested.setdefault(k, []).extend(v)
        NESTED.write_text(json.dumps({k: sorted(set(v)) for k, v in nested.items()}))
        print(f"[g2] nested skill folders found under {len(nested):,} candidates ({time.time() - t0:.0f}s)", flush=True)
        sha_ok: dict[str, bool] = {}
        for i, d in enumerate(pool.imap_unordered(w_skill_md, arts), 1):
            sha_ok.update(d)
            print(f"[g2] SKILL.md shard {i}/{len(arts)}: {len(sha_ok):,} written ({time.time() - t0:.0f}s)", flush=True)
        sib: dict[str, dict] = {}
        for i, d in enumerate(pool.imap_unordered(w_siblings, sibs), 1):
            for uid, st in d.items():            # a folder can straddle two shards: add up
                cur = sib.get(uid)
                if cur is None:
                    sib[uid] = st
                    continue
                for k in ("n_files", "bytes", "n_listed", "n_missing", "missing_bytes", "missing_text", "nested_files",
                          "n_sha_mismatch", "unsafe_paths"):
                    cur[k] += st[k]
                for e, n in st["missing_exts"].items():
                    cur["missing_exts"][e] = cur["missing_exts"].get(e, 0) + n
                cur["missing"] = (cur["missing"] + st["missing"])[:40]
            if i % 5 == 0 or i == len(sibs):
                print(f"[g2] sibling shard {i}/{len(sibs)} ({time.time() - t0:.0f}s)", flush=True)
    with MISSING.open("w", encoding="utf-8") as out:
        for f in sorted(WORK.glob("missing_part-*.jsonl")):
            out.write(f.read_text(encoding="utf-8"))

    out_rows, status_n = [], Counter()
    for c, (uid, repo, path, pkg) in zip(cands, rows):
        st = sib.get(uid) or {"n_files": 0, "bytes": 0, "n_listed": 0, "n_missing": 0, "missing_bytes": 0,
                              "missing_text": 0, "missing_exts": {}, "missing": [], "nested_files": 0,
                              "n_sha_mismatch": 0, "unsafe_paths": 0}
        pdir = ROOT / pkg
        status = "ok"
        if uid not in sha_ok:
            status = "no_skill_md"
        elif (c.get("sibling_count") or 0) > 0 and uid not in sib:
            status = "siblings_not_found"      # listed in artifacts, absent from the sibling shards on disk
        elif st["n_listed"] > gslib.MAX_FILES - 1:
            status = "too_many_files"
        elif st["bytes"] > gslib.MAX_PKG_BYTES:
            status = "too_large"
        if status != "ok" and pdir.is_dir():
            shutil.rmtree(pdir, ignore_errors=True)
        status_n[status] += 1
        top_ext = dict(sorted(st["missing_exts"].items(), key=lambda kv: -kv[1])[:12])
        out_rows.append({
            "uid": uid, "source": "gitskills", "status": status, "owner": c["owner"], "repo_full_name": repo,
            "pkg_dir": pkg if status == "ok" else None,
            "n_files": st["n_files"] + (1 if uid in sha_ok else 0), "bytes": st["bytes"], "n_listed": st["n_listed"] + 1,
            "complete": st["n_missing"] == 0, "n_missing": st["n_missing"], "missing_bytes": st["missing_bytes"],
            "missing_text": st["missing_text"], "missing_exts": top_ext, "missing": st["missing"],
            "nested_skills": len(nested.get(f"{repo}\t{path}", [])), "nested_files": st["nested_files"],
            "root_level": bool(c.get("root_level")), "skill_sha_ok": sha_ok.get(uid),
            "n_sha_mismatch": st["n_sha_mismatch"], "unsafe_paths": st["unsafe_paths"]})
    gslib.write_jsonl(a.out, out_rows)
    ok = [r for r in out_rows if r["status"] == "ok"]
    stats = {"candidates": len(cands), "by_status": dict(status_n),
             "ok_complete": sum(r["complete"] for r in ok), "ok_with_missing_files": sum(not r["complete"] for r in ok),
             "ok_with_missing_text_files": sum(r["missing_text"] > 0 for r in ok),
             "ok_with_other_files": sum(r["n_files"] > 1 for r in ok),
             "ok_with_nested_skills": sum(r["nested_skills"] > 0 for r in ok),
             "skill_md_sha_mismatch": sum(r["skill_sha_ok"] is False for r in ok),
             "files_written": sum(r["n_files"] for r in ok), "bytes_written": sum(r["bytes"] for r in ok),
             "sec": round(time.time() - t0, 1)}
    gslib.dump(stats, gslib.GS / "ingest_stats.json")
    print(json.dumps(stats, indent=1))
    print(f"[g2] wrote {len(out_rows):,} rows -> {a.out}")
    return 0


# ------------------------------------------------------------------------------------------------ fetch-missing
def _fetch_one(job):
    repo, skill_dir, pkg, m = job
    rel = safe_relpath(m["path"])
    if rel is None:
        return m, "unsafe_path"
    url = "https://raw.githubusercontent.com/" + urllib.parse.quote(
        f"{repo}/HEAD/{skill_dir + '/' if skill_dir else ''}{m['path']}")
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "skill-preprocessing-research (read-only)"})
            with urllib.request.urlopen(req, timeout=30) as r:
                data = r.read(FETCH_MAX + 1)
            break
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return m, "not_found"
            if e.code in (429, 403):
                time.sleep(20 * (attempt + 1))
            err = f"http_{e.code}"
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            err = type(e).__name__
            time.sleep(3)
    else:
        return m, err
    if len(data) > FETCH_MAX:
        return m, "too_big"
    if gslib.git_blob_sha(data) != m["sha"]:
        return m, "changed_since_snapshot"
    try:
        write_untrusted_file(ROOT / pkg, rel, data)
    except (ValueError, OSError):
        return m, "unsafe_path"
    return m, "ok"


def fetch_missing(a) -> int:
    fetched = gslib.last_wins(a.out)
    cands = gslib.last_wins(a.candidates)
    only = None
    if a.uids:
        only = {x.strip() for x in Path(a.uids).read_text().splitlines() if x.strip()}
    jobs = []
    for m in gslib.read_jsonl(MISSING):
        f, c = fetched.get(m["uid"]), cands.get(m["uid"])
        if not f or not c or f["status"] != "ok" or (only is not None and m["uid"] not in only):
            continue
        if (ROOT / f["pkg_dir"] / m["path"]).is_file():
            continue
        jobs.append((c["repo_full_name"], c["skill_dir"], f["pkg_dir"], m))
    if a.limit:
        jobs = jobs[: a.limit]
    print(f"[g2] fetching {len(jobs):,} missing text files from raw.githubusercontent.com ({a.threads} threads)", flush=True)
    res, got = Counter(), Counter()
    log = WORK / "fetch_missing.jsonl"
    with ThreadPoolExecutor(a.threads) as ex, log.open("a", encoding="utf-8") as lf:
        for i, (m, st) in enumerate(ex.map(_fetch_one, jobs), 1):
            res[st] += 1
            lf.write(json.dumps({"uid": m["uid"], "path": m["path"], "status": st}, ensure_ascii=False) + "\n")
            if st == "ok":
                got[m["uid"]] += 1
            if i % 2000 == 0:
                print(f"  {i}/{len(jobs)} {dict(res)}", flush=True)
    # refresh the counts of the packages that changed
    rows = []
    for uid, f in fetched.items():
        if got.get(uid):
            pdir = ROOT / f["pkg_dir"]
            left = [m for m in f["missing"] if not (pdir / m["path"]).is_file()]
            f = dict(f, n_missing=f["n_missing"] - got[uid], missing_text=max(0, f["missing_text"] - got[uid]),
                     n_files=f["n_files"] + got[uid], missing=left, fetched_from_github=got[uid])
            f["complete"] = f["n_missing"] == 0
        rows.append(f)
    gslib.write_jsonl(a.out, rows)
    print(json.dumps({"requested": len(jobs), "result": dict(res), "packages_updated": len(got)}, indent=1))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--workers", type=int, default=min(16, os.cpu_count() or 4))
    r.add_argument("--artifact-shards")
    r.add_argument("--sibling-shards")
    r.add_argument("--force", action="store_true", help="redo shards that already finished")
    f = sub.add_parser("fetch-missing")
    f.add_argument("--threads", type=int, default=8)
    f.add_argument("--uids", help="only these uids (one per line), e.g. the pool")
    for x in (r, f):
        x.add_argument("--candidates", default=str(gslib.CANDIDATES))
        x.add_argument("--out", default=str(gslib.FETCHED))
        x.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()
    return run(a) if a.cmd == "run" else fetch_missing(a)


if __name__ == "__main__":
    sys.exit(main())
