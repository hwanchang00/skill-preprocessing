"""Shared paths and helpers for the GitSkills stages (gs/g*.py). Trusted code.

Everything read from the dataset (SKILL.md text, sibling files, repo descriptions) is UNTRUSTED DATA: it is written
to disk as bytes without exec bits and only read / parsed statically. Nothing here runs it.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
HF_DIR = DATA / "gitskills_hf"                 # snapshot of mvaccargiu/gitskills (data/<config>/*.parquet)
GS = DATA / "gs"                               # outputs of the gs/ stages
RAW = DATA / "raw" / "gitskills"               # materialized skill folders
CANDIDATES = GS / "candidates.jsonl"
FETCHED = DATA / "stage2" / "fetched_gitskills.jsonl"
RULES = DATA / "stage3" / "rules.jsonl"
DEDUP = DATA / "stage4" / "dedup.jsonl"
FINAL = DATA / "final"
POOL = FINAL / "pool.jsonl"
SC_TOOLS = ROOT / "sc_tools"

for _p in (str(ROOT), str(SC_TOOLS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from common import (append_jsonl, read_jsonl, safe_component, safe_relpath, write_jsonl,  # noqa: E402,F401
                    write_untrusted_file)

# Package limits (same as skill-collection)
MAX_FILES = 300
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_PKG_BYTES = 20 * 1024 * 1024

# Directories that hold agent skills inside an ordinary project repo (the skill was written for that project's agent).
AGENT_DIRS = (".claude", ".github", ".cursor", ".codex", ".agents", ".agent", ".gemini", ".opencode", ".kiro",
              ".windsurf", ".roo", ".cline", ".amp", ".continue", ".factory", ".trae", ".qwen", ".copilot")


def parquet_files(config: str, shards: str | None = None) -> list[str]:
    """Local parquet files of one dataset config; `shards` like "0,3-5" keeps only those part numbers."""
    files = sorted((HF_DIR / "data" / config).glob("*.parquet"))
    if not files:
        raise SystemExit(f"no parquet files under {HF_DIR / 'data' / config}: run gs/g0_download.py first")
    if shards:
        want = set()
        for part in shards.split(","):
            a, _, b = part.partition("-")
            want.update(range(int(a), int(b or a) + 1))
        files = [f for f in files if int(re.search(r"(\d+)\.parquet$", f.name).group(1)) in want]
    return [str(f) for f in files]


def skill_dir_of(path: str) -> str:
    """Repo-relative folder of a SKILL.md path ('' for a SKILL.md at the repo root)."""
    return path.rsplit("/", 1)[0] if "/" in path else ""


def make_uid(repo_full_name: str, path: str) -> str:
    d = skill_dir_of(path)
    return f"gitskills:{repo_full_name}/{d if d else '_root'}"


def pkg_rel(uid: str, repo_full_name: str, path: str) -> str:
    """Package folder relative to ROOT: data/raw/gitskills/<3 hex>/<owner>__<repo>__<leaf>__<8 hex>."""
    h = hashlib.sha1(uid.encode()).hexdigest()
    owner, _, repo = repo_full_name.partition("/")
    leaf = skill_dir_of(path).rsplit("/", 1)[-1] or "_root"
    name = "__".join(safe_component(x)[:40] for x in (owner, repo, leaf)) + "__" + h[3:11]
    return str(Path("data") / "raw" / "gitskills" / h[:3] / name)


def git_blob_sha(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def last_wins(path) -> dict[str, dict]:
    d = {}
    for r in read_jsonl(path):
        if "uid" in r:
            d[r["uid"]] = r
    return d


def dump(obj, path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def pct(a: int, b: int) -> str:
    return f"{100 * a / b:.1f}%" if b else "-"


# ---------------------------------------------------------------------------------------------- LLM judges (g4, g5)
def clip(text: str, limit: int) -> str:
    """Head 75% + tail 25% when over the limit."""
    if len(text) <= limit:
        return text
    return text[: int(limit * 0.75)] + "\n[... cut ...]\n" + text[-int(limit * 0.25):]


def read_text(path, limit: int = 400_000) -> str:
    try:
        return Path(path).read_bytes()[:limit].decode("utf-8", "replace")
    except OSError:
        return ""


def list_files(pkg: Path, cap: int = 120) -> list[tuple[str, int]]:
    out = []
    for p in sorted(pkg.rglob("*")):
        if p.is_file() and not p.is_symlink():
            out.append((p.relative_to(pkg).as_posix(), p.stat().st_size))
            if len(out) >= cap:
                break
    return out


async def sample_json(chat, msgs: list[dict], n: int, max_tokens: int, thinking: bool = False) -> tuple[list, dict]:
    """One request with n samples (the prompt is prefilled once). Returns (parsed JSON objects, usage)."""
    from tools.llm import parse_json
    ep = chat.ep
    payload = {"model": ep["model"], "messages": msgs, "max_tokens": max_tokens, "n": n, **ep["sampling"],
               **(ep["thinking_on"] if thinking else ep["thinking_off"])}
    r = await chat.post("/chat/completions", payload)
    objs = []
    for ch in r.get("choices", []):
        try:
            o = parse_json((ch.get("message") or {}).get("content") or "")
            if isinstance(o, dict):
                objs.append(o)
        except ValueError:
            pass
    u = r.get("usage") or {}
    return objs, {"prompt_tokens": u.get("prompt_tokens") or 0, "completion_tokens": u.get("completion_tokens") or 0}


def median_level(levels: list[str], order: list[str]) -> str:
    srt = sorted(levels, key=order.index)
    return srt[len(srt) // 2]
