"""G4: mark skills that only work inside the repository they came from (project-bound skills).

    python gs/g4_projdep.py --n 3 --concurrency 96                 # LLM verdict + static signals
    python gs/g4_projdep.py --no-llm --out data/gs/projdep_signals.jsonl      # static signals only (no GPU)

Registry skills (skills.sh, ClawHub) were published to be installed elsewhere. GitSkills also has every skill
that a project keeps for its own agent (`.claude/skills/...` of an application repo); many of them read that
repo's files or run its scripts and are useless in a fresh workspace.

What can be known without the repository
    The dataset has the skill folder and repo metadata, not the rest of the repo. So this stage cannot check
    that `docs/adr/` exists; it checks what the SKILL.md ASKS for:
      outside_paths    paths the text mentions that are not in the skill folder (`../x`, `.ai/memory/*`, `src/app/..`)
      repo_mentions    how often the text names the repo or its owner
      project_phrases  "this repo", "our codebase", "the monorepo" ...
      repo_commands    commands bound to the repo's own config (`pnpm --filter`, `make <target>`, `./scripts/x`)
    plus hints the dataset gives for free:
      n_copy_repos     repos that carry the byte-identical SKILL.md (copied elsewhere = people use it elsewhere)
      in_agent_dir, root_level, set_size, location_class
    The signals are marks. The verdict comes from the LLM, which reads the SKILL.md, the folder's file list and
    the signals, and labels the skill portable / adaptable / project_bound (definitions: gs/prompts/projdep.md).

Output: data/gs/projdep.jsonl, one row per skill:
    uid, pass, scope, votes, bound_confirmed, core_task, depends_on (each with quote_found), standalone_task,
    reason, signals{...}, meta{tokens}

Strict removal (we cannot see the rest of the repository, so only plain cases are removed):
    pass = False only if EVERY valid sample says project_bound AND at least one cited dependency of a hard kind
    (repo_file, repo_command, repo_source, internal_service, sibling_skill) has a quote that is really in the skill's
    files (checked by code, whitespace / markdown normalised). Otherwise pass = True; a majority project_bound
    vote that this rule did not confirm stays visible as scope = project_bound, bound_confirmed = false.
With --no-llm: pass is null and `rule_guess` holds a heuristic (bound_likely / portable_likely / unclear); a
gate needs the LLM run. Resumable (uids already in --out are skipped).
"""
from __future__ import annotations

import argparse
import asyncio
import collections as C
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gslib  # noqa: E402
from gslib import ROOT, clip, list_files, median_level, read_text, sample_json  # noqa: E402
from tools.llm import Chat, run_jsonl  # noqa: E402
from tools.poolio import POOL, load_pool  # noqa: E402

PROMPT = Path(__file__).resolve().parent / "prompts" / "projdep.md"
OUT = gslib.GS / "projdep.jsonl"
SCOPES = ["portable", "adaptable", "project_bound"]
HARD_KINDS = {"repo_file", "repo_command", "repo_source", "internal_service", "sibling_skill"}
_NORM = re.compile(r"[`*_>#\[\]()\"'“”‘’]+|\s+")


def _norm(t: str) -> str:
    return _NORM.sub(" ", t).strip().lower()


def quote_found(quote: str, corpus: str) -> bool:
    """The quote (or, for a long one, each of its first two 25+ char pieces) occurs in the normalised skill text."""
    q = _norm(str(quote or "").replace("...", " … ").replace("…", " … "))
    parts = [x.strip() for x in q.split("…") if len(x.strip()) >= 8]
    return bool(parts) and all(x[:200] in corpus for x in parts[:2])
GENERIC_REPO = re.compile(r"^(skills?|agent-?skills?|claude-?(code-?)?skills?|my-?skills?|dotfiles|config|awesome-.*|"
                          r"\.?claude|\.?codex|plugins?|prompts?|tools?|scripts?|docs?|templates?|examples?|test|demo)$", re.I)
_PATHISH = re.compile(r"(?<![\w/.@-])((?:\.{1,2}/|~/|\.[a-z][\w-]*/|[A-Za-z_][\w.-]*/)(?:[\w.*@{}<>\[\]-]+/)*[\w.*@{}<>\[\]-]*)")
_URL = re.compile(r"[a-z][a-z0-9+.-]*://\S+|\bwww\.\S+", re.I)
_PHRASES = re.compile(r"\b(?:this|the|our)\s+(?:repo(?:sitory)?|codebase|monorepo|project(?:'s)?|code\s?base|workspace)\b|"
                      r"\bour\s+(?:team|api|backend|frontend|service|app|platform|convention|stack|infra\w*|pipeline)\b|"
                      r"\bin\s+this\s+(?:repo(?:sitory)?|project|codebase)\b|\binternal(?:ly)?\b", re.I)
_REPO_CMD = re.compile(r"\b(?:pnpm|yarn|npm)\s+(?:--filter\s+\S+|-w\b|workspace\s+\S+|run\s+[\w:.-]+)|\bmake\s+[a-z][\w.-]+|"
                       r"\b(?:nx|turbo)\s+run\s+\S+|\bjust\s+[a-z][\w-]+|\./(?:scripts?|bin|tools|dev)/[\w./-]+|"
                       r"\b(?:\./)?gradlew\s+\S+|\bbazel\s+(?:build|test|run)\s+//\S+|\bbundle\s+exec\s+ra(?:ke|ils)\s+\S+|"
                       r"\bcargo\s+xtask\s+\S+|\bdocker\s+compose\s+(?:-f\s+\S+\s+)?(?:up|run|exec)\b", re.I)
# first path segments that are part of a package's own layout or generic examples, not another place in the repo
_OWN = {"scripts", "references", "reference", "assets", "templates", "examples", "resources", "docs", "data", "rules",
        "lib", "bin", "tools", "tests", "evals", "agents", "prompts", "schemas", "checklists", "workflows", "guides"}


def signals(pkg: Path, row: dict) -> dict:
    text = read_text(pkg / "SKILL.md")
    body = _URL.sub(" ", text)
    files = {p for p, _ in list_files(pkg, 400)}
    dirs = {f.rsplit("/", 1)[0] for f in files if "/" in f}
    dirs |= {d.split("/")[0] for d in dirs}
    outside, inside = C.Counter(), 0
    for m in _PATHISH.finditer(body):
        p = m.group(1).rstrip(".,:;)")
        if len(p) < 4 or p.count("/") == 0 or re.fullmatch(r"[\d./]+", p) or " " in p:
            continue
        norm = p[2:] if p.startswith("./") else p
        first = norm.split("/")[0]
        if norm.rstrip("/") in files or norm.rstrip("/") in dirs or any(f.startswith(norm.rstrip("*").rstrip("/") + "/")
                                                                       for f in files):
            inside += 1
            continue
        if first.lower() in _OWN and not p.startswith(("../", "~/")):
            continue                      # looks like the package's own layout (file may be missing from the dataset)
        if p.startswith("../") or first.startswith(".") or first in {"src", "app", "apps", "packages", "services",
                                                                     "internal", "cmd", "pkg", "backend", "frontend",
                                                                     "server", "client", "infra", "deploy", "config",
                                                                     "migrations", "db", "api", "web", "core", "modules"}:
            outside[p] += 1
    repo = row.get("repo") or ""
    owner = row.get("owner") or ""
    mentions = 0
    if repo and len(repo) >= 4 and not GENERIC_REPO.match(repo):
        mentions = len(re.findall(r"(?<![\w-])" + re.escape(repo).replace(r"\-", r"[-_ ]?") + r"(?![\w-])", body, re.I))
    if owner and len(owner) >= 4:
        mentions += len(re.findall(re.escape(f"{owner}/"), body, re.I))
    pop = row.get("popularity") or {}
    s = {"outside_paths": len(outside), "outside_examples": [p for p, _ in outside.most_common(8)],
         "inside_paths": inside, "repo_mentions": mentions,
         "project_phrases": len(_PHRASES.findall(body)), "repo_commands": len(_REPO_CMD.findall(body)),
         "n_copy_repos": pop.get("n_copy_repos") or 1, "in_agent_dir": bool(row.get("in_agent_dir")),
         "root_level": bool(row.get("root_level")), "set_size": row.get("set_size"),
         "location_class": row.get("location_class")}
    strong = (s["outside_paths"] >= 3) + (s["repo_mentions"] >= 2) + (s["repo_commands"] >= 2) + (s["project_phrases"] >= 3)
    if s["n_copy_repos"] >= 3 and strong == 0:
        s["rule_guess"] = "portable_likely"
    elif strong >= 2 and s["n_copy_repos"] == 1:
        s["rule_guess"] = "bound_likely"
    else:
        s["rule_guess"] = "unclear"
    return s


def view(pkg: Path, row: dict, sig: dict) -> str:
    files = list_files(pkg, 80)
    pop = row.get("popularity") or {}
    head = [f"Repository: {row.get('repo_full_name')}",
            f"Repository description: {(row.get('repo_description') or '(none)')[:300]}",
            f"Repository main language: {row.get('repo_language') or '(unknown)'}",
            f"Skill folder inside the repository: {row.get('dir_in_repo') or '(repository root)'}",
            f"Other skills in the same parent folder of this repository: {max(0, (row.get('set_size') or 1) - 1)}",
            f"Repositories that contain a byte-identical copy of this SKILL.md: {pop.get('n_copy_repos') or 1}"]
    if not row.get("complete", True):
        head.append("Note: the folder listing may be incomplete (some files were not stored in the dataset).")
    fl = "\n".join(f"- {p} ({s} bytes)" for p, s in files) or "- (only SKILL.md)"
    out_paths = "\n".join(f"- {p}" for p in sig["outside_examples"]) or "- (none found by the static scan)"
    return ("=== SKILL METADATA ===\n" + "\n".join(head) + "\n\n=== FILES IN THE SKILL FOLDER ===\n" + fl +
            "\n\n=== PATHS MENTIONED IN SKILL.md THAT ARE NOT IN THE FOLDER (static scan, may be incomplete) ===\n" +
            out_paths + "\n\n=== SKILL.md ===\n" + clip(read_text(pkg / "SKILL.md"), 24000) + "\n=== END ===")


class Judge:
    def __init__(self, a):
        self.a = a
        self.sys = Path(a.prompt).read_text()
        self.chat = None if a.no_llm else Chat(timeout=900, retries=6)

    async def __call__(self, it: dict) -> dict:
        pkg = Path(it["skill_dir"])
        sig = await asyncio.to_thread(signals, pkg, it)
        rec = {"uid": it["uid"], "pass": None, "signals": sig}
        if self.chat is None:
            return rec
        msgs = [{"role": "system", "content": self.sys},
                {"role": "user", "content": view(pkg, it, sig) + "\n\nReturn the JSON object now."}]
        good, usage = [], C.Counter()
        for _ in range(2):                                   # one retry when too few samples are valid
            objs, u = await sample_json(self.chat, msgs, self.a.n, self.a.max_tokens)
            usage.update(u)
            good += [o for o in objs if str(o.get("scope")).strip().lower() in SCOPES]
            if len(good) >= self.a.n // 2 + 1:
                break
        if not good:
            raise RuntimeError("no valid sample")            # run_jsonl logs it and a rerun retries
        votes = [str(o["scope"]).strip().lower() for o in good]
        scope = median_level(votes, SCOPES)
        med = next(o for o in good if str(o["scope"]).strip().lower() == scope) if scope in votes else good[0]
        corpus = await asyncio.to_thread(lambda: _norm(" ".join(read_text(f, 200_000) for f in sorted(pkg.rglob("*"))
                                                               if f.is_file() and not f.is_symlink())))
        deps = []
        for o in good:                     # quotes from every project_bound sample, checked against the files
            if str(o["scope"]).strip().lower() != "project_bound":
                continue
            for d in (o.get("depends_on") or []):
                if isinstance(d, dict) and len(deps) < 8:
                    deps.append({**d, "quote_found": quote_found(d.get("quote"), corpus)})
        confirmed = all(v == "project_bound" for v in votes) and \
            any(d["quote_found"] and str(d.get("kind")) in HARD_KINDS for d in deps)
        rec.update({"pass": not confirmed, "scope": scope, "votes": votes, "bound_confirmed": confirmed,
                    "core_task": str(med.get("core_task") or "")[:300], "depends_on": deps,
                    "standalone_task": str(med.get("standalone_task") or "")[:300],
                    "reason": str(med.get("reason") or "")[:400],
                    "meta": {**usage, "n_valid": len(good), "n": self.a.n, "prompt": Path(self.a.prompt).stem}})
        return rec


async def amain(a) -> int:
    items = load_pool(a.pool, a.after)
    if a.limit:
        items = items[: a.limit]
    print(f"[g4] {len(items)} skills -> {a.out} ({'static signals only' if a.no_llm else f'n={a.n}'})", flush=True)
    j = Judge(a)
    t0 = time.time()
    st = await run_jsonl(items, j, a.out, key="uid", concurrency=a.concurrency, progress_every=500)
    if j.chat:
        await j.chat.close()
    rows = gslib.last_wins(a.out).values()
    summ = {"rows": len(rows), "scope": dict(C.Counter(r.get("scope") for r in rows)),
            "removed": sum(r.get("pass") is False for r in rows),
            "pass": sum(r.get("pass") is True for r in rows),
            "rule_guess": dict(C.Counter(r["signals"]["rule_guess"] for r in rows)),
            "run": st, "wall_sec": round(time.time() - t0, 1)}
    print(json.dumps(summ, ensure_ascii=False))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pool", default=str(POOL))
    ap.add_argument("--after", action="append", default=[], help="gate file (repeatable); see tools/poolio.py")
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("--prompt", default=str(PROMPT))
    ap.add_argument("--n", type=int, default=3, help="samples per skill (majority vote)")
    ap.add_argument("--max-tokens", type=int, default=900)
    ap.add_argument("--concurrency", type=int, default=96)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--no-llm", action="store_true", help="static signals only")
    return asyncio.run(amain(ap.parse_args()))


if __name__ == "__main__":
    sys.exit(main())
