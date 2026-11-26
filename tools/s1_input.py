"""S1 input builder: turn a skill package directory into a compact, bounded text view for the judge.

Skill packages are UNTRUSTED data. This module only reads bytes and parses statically
(text, regex, Python `ast.parse`). It never executes, imports or sources package files.

View layout (sections in this order, each with its own char budget; total is re-checked in tokens):
  1. SKILL.md full text (head 75% + tail 25% if over budget)
  2. file list (relative path + size), capped
  3. heads of reference docs (references/, docs/, rules/, examples/, templates/ ... text files)
  4. static extraction from scripts: imports + CLI argument definitions, package.json scripts/bin/deps,
     requirements / pyproject dependency lines
"""
from __future__ import annotations

import ast
import warnings
warnings.filterwarnings("ignore", category=SyntaxWarning)
import json
import os
import re
from pathlib import Path

PLATFORM_FILES = {"_meta.json", "skill-card.md"}  # ClawHub platform-generated
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next"}
DOC_EXT = {".md", ".markdown", ".txt", ".rst", ".mdx", ".adoc"}
DATA_EXT = {".json", ".yaml", ".yml", ".toml", ".csv", ".xml", ".ini", ".cfg"}
PY_EXT = {".py"}
SH_EXT = {".sh", ".bash", ".zsh"}
JS_EXT = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts"}
OTHER_CODE_EXT = {".go", ".rs", ".rb", ".php", ".java", ".kt", ".cs", ".swift", ".dart", ".lua",
                  ".r", ".jl", ".pl", ".ps1", ".gd", ".scala", ".c", ".cpp", ".h", ".hpp"}
DEP_FILES = {"requirements.txt", "requirements-dev.txt", "pyproject.toml", "package.json",
             "environment.yml", "environment.yaml", "Gemfile", "go.mod", "Cargo.toml", "Dockerfile",
             "setup.py", "setup.cfg", "Pipfile", "install.sh", "apt.txt", "packages.txt"}

BUDGET = {"skill_md": 48_000, "file_list": 4_000, "refs": 14_000, "ref_each": 1_800,
          "scripts": 10_000, "script_each": 2_500}
MAX_READ = 400_000  # bytes per file
LOCK_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "Cargo.lock",
              "Gemfile.lock", "composer.lock", "bun.lockb", "go.sum", "Pipfile.lock"}
_FLAG_LIT = re.compile(r"""["'`](--?[a-zA-Z][\w-]*)(?:=[^"'`]*)?["'`]""")


def read_text(p: Path, limit: int = MAX_READ) -> str | None:
    try:
        with p.open("rb") as fh:
            b = fh.read(limit)
    except OSError:
        return None
    if b"\x00" in b[:8192]:
        return None
    return b.decode("utf-8", errors="replace")


def clip(s: str, n: int, tail_frac: float = 0.25) -> str:
    if len(s) <= n:
        return s
    t = int(n * tail_frac)
    h = n - t
    return s[:h] + f"\n[... {len(s) - n} chars omitted ...]\n" + (s[-t:] if t else "")


def walk(pkg: Path) -> list[tuple[str, int]]:
    out = []
    for root, dirs, files in os.walk(pkg, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for f in sorted(files):
            p = Path(root) / f
            if p.is_symlink():
                continue
            try:
                sz = p.stat().st_size
            except OSError:
                continue
            out.append((str(p.relative_to(pkg)), sz))
    return out


def find_skill_md(pkg: Path, files: list[tuple[str, int]]) -> str | None:
    names = [r for r, _ in files]
    for cand in ("SKILL.md", "skill.md", "Skill.md"):
        if cand in names:
            return cand
    for r in names:
        if r.lower().endswith("skill.md") and "/" not in r:
            return r
    return None


# ---------------------------------------------------------------- script extraction (static only)

_PY_CLI_CALL = re.compile(r"\b(add_argument|add_parser|add_subparsers|add_mutually_exclusive_group|"
                          r"click\.(option|argument|command|group)|typer\.(Option|Argument)|"
                          r"\.option|\.argument|app\.command)\b")


def py_extract(src: str) -> list[str]:
    lines: list[str] = []
    try:
        tree = ast.parse(src)
    except Exception:  # noqa: BLE001  (syntax error, py2 code, ...): regex fallback
        tree = None
    if tree is not None:
        mods = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                mods += [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                mods.append(node.module)
        if mods:
            seen = list(dict.fromkeys(mods))
            lines.append("imports: " + ", ".join(seen[:60]))
        cli = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = node.func
                name = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
                if name in {"add_argument", "add_parser", "option", "argument", "Option", "Argument",
                            "ArgumentParser", "command"}:
                    seg = ast.get_source_segment(src, node) or ""
                    seg = re.sub(r"\s+", " ", seg)
                    if seg:
                        cli.append(seg[:220])
        if "sys.argv" in src:
            cli += [ln.strip()[:200] for ln in src.splitlines() if "sys.argv" in ln][:6]
        if cli:
            lines.append("cli:")
            lines += ["  " + c for c in list(dict.fromkeys(cli))[:40]]
    else:
        imp = [ln.strip() for ln in src.splitlines() if re.match(r"\s*(import|from)\s+[\w.]+", ln)]
        if imp:
            lines.append("imports(regex): " + "; ".join(dict.fromkeys(imp[:40])))
        cli = [ln.strip()[:200] for ln in src.splitlines() if _PY_CLI_CALL.search(ln) or "sys.argv" in ln]
        if cli:
            lines.append("cli(regex):")
            lines += ["  " + c for c in cli[:30]]
    return lines


_SH_KEEP = re.compile(r"(getopts|\busage\b|Usage:|^\s*-[-\w|]+\)\s*|\$\{?[1-9]\b|\bshift\b.*|"
                      r"\b(pip3?|uv pip|npm|pnpm|yarn|apt(-get)?|brew|cargo|go|gem|conda)\s+(install|add|i)\b|"
                      r"command -v |\bwhich\s+\w)", re.I)


def sh_extract(src: str) -> list[str]:
    keep = []
    for ln in src.splitlines():
        s = ln.strip()
        if not s or s.startswith("#!"):
            continue
        if _SH_KEEP.search(s):
            keep.append(s[:200])
    # top-level command words actually invoked (first token of non-comment lines), coarse runtime hint
    cmds = []
    for ln in src.splitlines():
        s = ln.strip()
        if not s or s.startswith("#") or "=" in s.split(" ")[0]:
            continue
        tok = re.split(r"[\s;|&()]", s)[0]
        if re.fullmatch(r"[a-z][\w.+-]{1,30}", tok) and tok not in {
                "if", "then", "else", "elif", "fi", "for", "do", "done", "while", "case", "esac", "echo",
                "local", "export", "return", "exit", "set", "shift", "function", "read", "printf", "cd",
                "true", "false", "break", "continue", "source", "eval", "trap", "declare", "unset", "in"}:
            cmds.append(tok)
    out = []
    flags = list(dict.fromkeys(m for m in re.findall(r"(?<![\w-])(--[a-zA-Z][\w-]+)", src)))
    if flags:
        out.append("flags: " + " ".join(flags[:40]))
    if cmds:
        out.append("commands: " + ", ".join(list(dict.fromkeys(cmds))[:40]))
    if keep:
        out.append("args/usage/install:")
        out += ["  " + k for k in list(dict.fromkeys(keep))[:30]]
    return out


_JS_IMPORT = re.compile(r"""(?:import\s+(?:[\w*{}\s,]+\s+from\s+)?|require\(\s*|import\(\s*)['"]([^'"]+)['"]""")
_JS_CLI = re.compile(r"(process\.argv|\.option\(|\.requiredOption\(|\.argument\(|\.command\(|yargs|"
                     r"parseArgs\(|minimist|commander|meow\()")


def js_extract(src: str) -> list[str]:
    mods = list(dict.fromkeys(m.group(1) for m in _JS_IMPORT.finditer(src)))
    out = []
    if mods:
        out.append("imports: " + ", ".join(mods[:60]))
    cli = [ln.strip()[:200] for ln in src.splitlines() if _JS_CLI.search(ln)]
    if cli:
        out.append("cli:")
        out += ["  " + c for c in list(dict.fromkeys(cli))[:30]]
    flags = list(dict.fromkeys(_FLAG_LIT.findall(src)))
    if flags:
        out.append("flag literals: " + " ".join(flags[:40]))
    return out


def other_extract(src: str) -> list[str]:
    imp = [ln.strip()[:160] for ln in src.splitlines()
           if re.match(r"\s*(import|use|using|require|#include|library\(|extern crate|from)\b", ln)]
    return ["imports: " + "; ".join(list(dict.fromkeys(imp))[:40])] if imp else []


def pkgjson_extract(src: str) -> list[str]:
    try:
        d = json.loads(src)
    except Exception:  # noqa: BLE001
        return ["(unparseable package.json)"]
    if not isinstance(d, dict):
        return []
    out = []
    for k in ("name", "bin", "scripts", "dependencies", "devDependencies", "peerDependencies", "engines"):
        if k in d:
            out.append(f"{k}: {json.dumps(d[k], ensure_ascii=False)[:800]}")
    return out


def depfile_extract(name: str, src: str) -> list[str]:
    if name == "package.json":
        return pkgjson_extract(src)
    keep = [ln.rstrip() for ln in src.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    return [clip("\n".join(keep), 1500, 0.0)]


def script_kind(rel: str) -> str | None:
    name = rel.rsplit("/", 1)[-1]
    ext = os.path.splitext(name)[1].lower()
    if name in DEP_FILES:
        return "dep"
    if ext in PY_EXT:
        return "py"
    if ext in SH_EXT:
        return "sh"
    if ext in JS_EXT:
        return "js"
    if ext in OTHER_CODE_EXT:
        return "other"
    return None


# ---------------------------------------------------------------- view

REF_DIR_HINT = re.compile(r"^(references?|docs?|rules|examples?|templates?|guides?|resources|patterns|"
                          r"knowledge|prompts|workflows|cheatsheets?)/", re.I)


def build_view(pkg_dir: str | Path, budget: dict | None = None) -> dict:
    """Returns {"text": str, "stats": {...}}. `text` is the user-message body for the judge."""
    B = {**BUDGET, **(budget or {})}
    pkg = Path(pkg_dir)
    files = walk(pkg)
    files_vis = [(r, s) for r, s in files if r.rsplit("/", 1)[-1] not in PLATFORM_FILES]
    skill_rel = find_skill_md(pkg, files)
    skill_md = (read_text(pkg / skill_rel) or "") if skill_rel else ""
    stats = {"n_files": len(files_vis), "skill_md_chars": len(skill_md), "skill_md_clipped": False,
             "n_refs": 0, "refs_shown": 0, "n_scripts": 0, "scripts_shown": 0}

    parts = []
    sm = skill_md
    if len(sm) > B["skill_md"]:
        sm = clip(sm, B["skill_md"])
        stats["skill_md_clipped"] = True
    parts.append(f"=== SKILL.md ({len(skill_md)} chars) ===\n{sm.strip() or '(missing)'}")

    # file list
    fl = []
    for r, s in files_vis:
        fl.append(f"{r}  ({s} B)")
    fl_text = "\n".join(fl)
    if len(fl_text) > B["file_list"]:
        # show first entries, then counts per top-level dir
        shown, acc = [], 0
        for ln in fl:
            if acc + len(ln) + 1 > B["file_list"] - 600:
                break
            shown.append(ln)
            acc += len(ln) + 1
        from collections import Counter
        rest = Counter(r.split("/", 1)[0] if "/" in r else "." for r, _ in files_vis[len(shown):])
        shown.append(f"[... {len(files_vis) - len(shown)} more files; by dir: "
                     + ", ".join(f"{d}/:{n}" for d, n in rest.most_common(15)) + "]")
        fl_text = "\n".join(shown)
    parts.append(f"=== FILES ({len(files_vis)}) ===\n{fl_text}")

    # reference docs: text docs other than SKILL.md, prefer reference-like dirs, then root docs
    docs = []
    for r, s in files_vis:
        if r == skill_rel:
            continue
        name = r.rsplit("/", 1)[-1]
        ext = os.path.splitext(name)[1].lower()
        if name in DEP_FILES or name in LOCK_FILES or script_kind(r):
            continue
        if ext in DOC_EXT or (ext in DATA_EXT and s < 20_000):
            pri = 0 if REF_DIR_HINT.match(r) else (1 if "/" not in r else 2)
            if ext in DATA_EXT:
                pri += 1
            docs.append((pri, r))
    docs.sort()
    stats["n_refs"] = len(docs)
    ref_chunks, used = [], 0
    for _, r in docs:
        room = B["refs"] - used
        if room < 300:
            break
        t = read_text(pkg / r)
        if not t or not t.strip():
            continue
        n = min(B["ref_each"], room)
        chunk = f"--- {r} ({len(t)} chars) ---\n{clip(t.strip(), n, 0.0)}"
        ref_chunks.append(chunk)
        used += len(chunk)
        stats["refs_shown"] += 1
    if ref_chunks:
        parts.append(f"=== REFERENCE DOC HEADS ({stats['refs_shown']}/{len(docs)} docs) ===\n"
                     + "\n".join(ref_chunks))

    # scripts: static extraction only
    scr = [(r, script_kind(r)) for r, _ in files_vis if script_kind(r)]
    scr.sort(key=lambda x: (x[1] != "dep", x[1] == "other", x[0].count("/"), x[0]))
    stats["n_scripts"] = len(scr)
    s_chunks, used = [], 0
    for r, kind in scr:
        room = B["scripts"] - used
        if room < 200:
            break
        t = read_text(pkg / r)
        if t is None:
            continue
        name = r.rsplit("/", 1)[-1]
        ext_lines = {"dep": lambda: depfile_extract(name, t), "py": lambda: py_extract(t),
                     "sh": lambda: sh_extract(t), "js": lambda: js_extract(t),
                     "other": lambda: other_extract(t)}[kind]()
        body = "\n".join(ext_lines) if ext_lines else "(no imports/CLI found)"
        chunk = f"--- {r} [{len(t.splitlines())} lines] ---\n{clip(body, min(B['script_each'], room), 0.0)}"
        s_chunks.append(chunk)
        used += len(chunk)
        stats["scripts_shown"] += 1
    if s_chunks:
        parts.append(f"=== SCRIPTS: static extraction of imports and CLI args ({stats['scripts_shown']}/"
                     f"{len(scr)} files; code bodies not shown) ===\n" + "\n".join(s_chunks))

    text = "\n\n".join(parts)
    stats["chars"] = len(text)
    return {"text": text, "stats": stats}


_TOK = None


def count_tokens(text: str) -> int:
    """Token count with the served model's tokenizer when it is available locally: $SPX_TOKENIZER_JSON, else a
    DeepSeek-V4* tokenizer.json in the HF cache. Otherwise chars/3.5 (only used to cap the view size)."""
    global _TOK
    if _TOK is None:
        try:
            from tokenizers import Tokenizer
            cand = [Path(os.environ["SPX_TOKENIZER_JSON"])] if os.environ.get("SPX_TOKENIZER_JSON") else \
                sorted(Path.home().glob(".cache/huggingface/hub/models--deepseek-ai--DeepSeek-V4*/"
                                        "snapshots/*/tokenizer.json"), reverse=True)
            _TOK = Tokenizer.from_file(str(cand[0]))
        except Exception:  # noqa: BLE001
            _TOK = False
    if _TOK is False:
        return int(len(text) / 3.5)
    return len(_TOK.encode(text, add_special_tokens=False).ids)


def build_view_capped(pkg_dir, max_tokens: int = 18_000) -> dict:
    """build_view, shrinking budgets until the view fits max_tokens."""
    scale = 1.0
    for _ in range(6):
        b = {k: int(v * scale) for k, v in BUDGET.items()}
        v = build_view(pkg_dir, b)
        n = count_tokens(v["text"])
        v["stats"]["tokens"] = n
        if n <= max_tokens:
            return v
        scale *= max(0.35, (max_tokens / n) * 0.92)
    return v
