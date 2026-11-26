"""S3: rule-based verification of fetched packages (SPEC section 4). No LLM, nothing is executed.

Input : data/stage2/fetched_*.jsonl (skillssh, clawhub, clawhub_ext, ...; rows with status == "ok")
Output: data/stage3/rules.jsonl  (one row per uid: uid, pass, fail[], warn[], hits[], features{}, rules_version)

Usage (from anywhere):
  .venv/bin/python -I tools/s3_rules.py --rebuild                 # recompute everything, atomically replace output
  .venv/bin/python -I tools/s3_rules.py --resume                  # append only uids not yet in the output
  .venv/bin/python -I tools/s3_rules.py --limit 200 --out /tmp/x.jsonl --rebuild
  .venv/bin/python -I tools/s3_rules.py --uids-file uids.txt --rebuild --out data/stage3/rules_subset.jsonl
  .venv/bin/python -I tools/s3_rules.py --dir path/to/skill_folder [--dir ...] --out /tmp/x.jsonl --rebuild   # ad hoc folders

Package contents are untrusted data: files are read as bytes, `.py` is only ast.parse'd and `.sh` only `bash -n`'d.
"""
import argparse
import multiprocessing as mp
import os
import signal
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import DATA, ROOT, append_jsonl, done_uids, read_jsonl  # noqa: E402

PLATFORM = {"_meta.json", "skill-card.md"}
TASK_TIMEOUT = 120


def _init():
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import rules  # noqa: F401  (warm imports / compile regexes once per worker)


class _Timeout(Exception):
    pass


def _alarm(signum, frame):
    raise _Timeout()


def work(task):
    uid, pkg_dir, meta = task
    import rules
    signal.signal(signal.SIGALRM, _alarm)
    signal.alarm(TASK_TIMEOUT)
    t0 = time.time()
    try:
        res = rules.analyze_package(pkg_dir, meta)
    except _Timeout:
        res = _error_row("analysis timeout")
    except Exception as e:  # noqa: BLE001
        res = _error_row(f"{type(e).__name__}: {str(e)[:100]}")
    finally:
        signal.alarm(0)
    row = {"uid": uid, **res}
    return row, time.time() - t0


def _error_row(msg):
    import rules
    return {
        "pass": False, "fail": ["S3_ANALYSIS_ERROR"], "warn": [],
        "hits": [{"rule": "S3_ANALYSIS_ERROR", "file": "", "line": 0, "excerpt": msg[:160]}],
        "features": {"body_chars": 0, "n_headings": 0, "n_code_blocks": 0, "n_tables": 0, "n_steps": 0, "n_rule_markers": 0,
                     "concreteness": 0.0, "langs": {"ascii_ratio": 1.0, "cjk_ratio": 0.0}, "script_langs": [], "imports": [],
                     "setup_install": False, "domain_rule": "other"},
        "rules_version": rules.RULES_VERSION,
    }


def load_tasks(args):
    tasks = []
    seen = set()
    if args.dir or args.dirs_file:
        dirs = list(args.dir or [])
        if args.dirs_file:
            dirs += [l.strip() for l in Path(args.dirs_file).read_text().splitlines() if l.strip()]
        for d in dirs:
            p = Path(d).resolve()
            uid = "local:" + str(p)
            if uid not in seen:
                seen.add(uid)
                tasks.append((uid, str(p), {}))
        return tasks
    only = None
    if args.uids_file:
        only = {l.strip() for l in Path(args.uids_file).read_text().splitlines() if l.strip()}
    cands = {}
    import glob as _glob
    for cf in sorted(_glob.glob(str(DATA / "stage1" / "candidates_clawhub*.jsonl"))):
        for r in read_jsonl(cf):
            cands[r["uid"]] = {"summary": r.get("summary"), "topics": r.get("topics")}
    for inp in args.inputs:
        for r in read_jsonl(inp):
            if r.get("status") != "ok" or not r.get("pkg_dir"):
                continue
            uid = r["uid"]
            if uid in seen or (only is not None and uid not in only):
                continue
            pd = ROOT / r["pkg_dir"]
            if not pd.is_dir():
                continue
            seen.add(uid)
            tasks.append((uid, str(pd), {**cands.get(uid, {}), "uid": uid}))
    return tasks


def summarize(rows, label=""):
    n = len(rows)
    if not n:
        print("no rows")
        return
    by_src = Counter()
    pass_src = Counter()
    fails = Counter()
    warns = Counter()
    only_platform = []
    for r in rows:
        src = r["uid"].split(":", 1)[0]
        by_src[src] += 1
        pass_src[src] += bool(r["pass"])
        for f in r["fail"]:
            fails[f] += 1
        for w in r["warn"]:
            warns[w] += 1
        safe_files = {h["file"] for h in r["hits"] if h["rule"].startswith("SAFE_")}
        if safe_files and safe_files <= PLATFORM:
            only_platform.append(r["uid"])
    print(f"== {label} rows={n} pass={sum(pass_src.values())} ({100*sum(pass_src.values())/n:.1f}%)")
    for s in by_src:
        print(f"   {s}: {pass_src[s]}/{by_src[s]} pass ({100*pass_src[s]/by_src[s]:.1f}%)")
    print("-- FAIL counts")
    for k, v in sorted(fails.items(), key=lambda kv: -kv[1]):
        print(f"   {k:28s} {v:6d}  {100*v/n:5.1f}%")
    print("-- WARN counts")
    for k, v in sorted(warns.items(), key=lambda kv: -kv[1]):
        print(f"   {k:28s} {v:6d}  {100*v/n:5.1f}%")
    if only_platform:
        print(f"-- SAFE hits only in platform files (_meta.json / skill-card.md): {len(only_platform)} packages")
        for u in only_platform[:20]:
            print("   ", u)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    import glob as _glob
    ap.add_argument("inputs", nargs="*", default=sorted(_glob.glob(str(DATA / "stage2" / "fetched_*.jsonl"))))
    ap.add_argument("--out", default=str(DATA / "stage3" / "rules.jsonl"))
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--uids-file")
    ap.add_argument("--resume", action="store_true", help="append rows for uids not yet present in --out")
    ap.add_argument("--rebuild", action="store_true", help="recompute everything and atomically replace --out")
    ap.add_argument("--workers", type=int, default=min(96, os.cpu_count() or 8))
    ap.add_argument("--dir", action="append", help="analyse an ad hoc package folder (repeatable); uid=local:<abs path>")
    ap.add_argument("--dirs-file", help="file with one package folder per line")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    out = Path(args.out)
    tasks = load_tasks(args)
    if args.limit:
        tasks = tasks[: args.limit]
    if out.exists() and out.stat().st_size > 0 and not (args.resume or args.rebuild):
        sys.exit(f"{out} exists: pass --resume (append missing uids) or --rebuild (recompute all)")
    if args.resume and not args.rebuild:
        have = done_uids(out)
        tasks = [t for t in tasks if t[0] not in have]
        target = out
        mode = "a"
    else:
        target = out.with_suffix(out.suffix + ".partial")
        mode = "w"
    print(f"s3_rules: {len(tasks)} packages, {args.workers} workers -> {out}", file=sys.stderr)
    out.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    t0 = time.time()
    slow = []
    import json
    with open(target, mode, encoding="utf-8") as fh:
        if tasks:
            with mp.Pool(args.workers, initializer=_init, maxtasksperchild=500) as pool:
                for i, (row, dt) in enumerate(pool.imap_unordered(work, tasks, chunksize=4), 1):
                    fh.write(json.dumps(row, ensure_ascii=False) + "\n")
                    rows.append(row)
                    if dt > 20:
                        slow.append((row["uid"], round(dt, 1)))
                    if not args.quiet and i % 1000 == 0:
                        print(f"  {i}/{len(tasks)}  {time.time()-t0:.0f}s", file=sys.stderr)
    if mode == "w":
        os.replace(target, out)
    print(f"done in {time.time()-t0:.0f}s", file=sys.stderr)
    if slow:
        print("slow packages (>20s):", slow[:10], file=sys.stderr)
    summarize(rows, "this run")


if __name__ == "__main__":
    main()
