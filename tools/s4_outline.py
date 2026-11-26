"""S4 span outline builder (DESIGN §5). Static parsing only: skill files are untrusted data and are
never executed or imported. Markdown is split at headings (outside code fences), Python per top-level
function / class (ast.parse), JS/TS/shell per top-level function (regex), other text files are one
span each. Every span gets an ID (s1, s2, ...); the model sees an outline with IDs and capped text,
and code pulls evidence text by span ID.

    from tools.s4_outline import build_outline, norm
    ol = build_outline("/path/to/skill_dir")
    ol["spans"]   # [{id, file, heading, path, kind, lines, text, shown}]
    ol["text"]    # outline shown to the model
"""
from __future__ import annotations

import ast
import os
import re
import unicodedata

SKIP_FILES = re.compile(
    r"^(_meta\.json|skill-card\.md|readme(\.[\w-]+)*\.md|changelog.*|license.*|licence.*|copying.*|"
    r"contributing.*|security\.md|attribution.*|status\.md|code_of_conduct.*|package-lock\.json|"
    r"yarn\.lock|pnpm-lock\.yaml|\.ds_store|\.gitignore|\.npmignore|claw\.json|clawhub\.json|"
    r"skill\.json|metadata\.json|\.env.*)$", re.I)
SKIP_DIRS = {"evals", "evaluations", "eval", "tests", "test", "__tests__", ".git", "node_modules",
             "__pycache__", "agents", ".github", "venv", ".venv", "dist", "build", ".claude"}
MD_EXT = {".md", ".markdown", ".mdx", ".rst"}
PY_EXT = {".py"}
JS_EXT = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
SH_EXT = {".sh", ".bash", ".zsh"}
TEXT_EXT = {".txt", ".json", ".yaml", ".yml", ".toml", ".csv", ".tsv", ".ini", ".cfg", ".xml",
            ".html", ".css", ".sql", ".r", ".rb", ".go", ".java", ".kt", ".rs", ".c", ".h", ".cpp",
            ".cs", ".php", ".lua", ".pl", ".swift", ".dart", ".gd", ".scala", ".jl", ".m", ".tex",
            ".bib", ".j2", ".jinja", ".tmpl", ".template", ".mplstyle", ".ps1", ".bat", ".makefile",
            ".dockerfile", ".graphql", ".proto", ".vue", ".svelte", ".skill", ""}
MAX_FILE_BYTES = 400_000
MAX_SPANS = 220

HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
FENCE_RE = re.compile(r"^\s{0,3}(```|~~~)")


def norm(s: str) -> str:
    """Normalisation for atom/quote matching (superset of benchmark_skill_analysis check_graph.norm)."""
    s = unicodedata.normalize("NFKC", str(s))
    s = (s.replace("‘", "'").replace("’", "'").replace("“", '"').replace("”", '"')
         .replace("–", "-").replace("—", "-").replace("−", "-").replace(" ", " "))
    s = re.sub(r"[*_`]", "", s)
    s = re.sub(r"\\([\\|\[\]()#.+!-])", r"\1", s)  # markdown escapes
    s = re.sub(r"\s+", " ", s)
    return s.strip().lower()


def loose(s: str) -> str:
    """Whitespace-free form for atom matching: drops shell line continuations and layout whitespace
    (models re-flow multi-line commands and pretty-printed JSON when quoting)."""
    s = re.sub(r"\\\s*\n", " ", str(s))
    s = re.sub(r"(?m)^\s*(```|~~~)[\w+-]*\s*$", " ", s)   # code-fence lines
    s = norm(s).replace('"', "'")
    return re.sub(r"[\s|#]+", "", s)


def norm_heading(h: str) -> str:
    h = re.sub(r"^#+\s*", "", h or "")
    h = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", h)          # links -> text
    h = re.sub(r"[^\w\s.\-+/]", " ", norm(h))
    return re.sub(r"\s+", " ", h).strip()


def _read(path: str) -> str | None:
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            with open(path, "rb") as fh:
                raw = fh.read(MAX_FILE_BYTES)
        else:
            with open(path, "rb") as fh:
                raw = fh.read()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace")


def list_files(skill_dir: str) -> list[str]:
    out = []
    for root, dirs, files in os.walk(skill_dir):
        dirs[:] = sorted(d for d in dirs if d.lower() not in SKIP_DIRS and not d.startswith("."))
        for f in sorted(files):
            rel = os.path.relpath(os.path.join(root, f), skill_dir)
            if SKIP_FILES.match(f):
                continue
            ext = os.path.splitext(f)[1].lower()
            if ext in MD_EXT | PY_EXT | JS_EXT | SH_EXT | TEXT_EXT:
                if os.path.islink(os.path.join(root, f)):
                    continue
                out.append(rel)
    # SKILL.md first, then other markdown, then code, then data
    def rank(rel):
        ext = os.path.splitext(rel)[1].lower()
        if rel == "SKILL.md":
            return (0, rel)
        if ext in MD_EXT:
            return (1, rel.count("/"), rel)
        if ext in PY_EXT | JS_EXT | SH_EXT:
            return (2, rel)
        return (3, rel)
    return sorted(out, key=rank)


# ---------------------------------------------------------------- splitters

def split_markdown(text: str, is_skill_md: bool) -> list[dict]:
    lines = text.split("\n")
    spans, i0 = [], 0
    # frontmatter
    if is_skill_md and lines and lines[0].strip() == "---":
        for j in range(1, min(len(lines), 200)):
            if lines[j].strip() == "---":
                spans.append({"heading": "(frontmatter)", "level": 0, "a": 0, "b": j + 1})
                i0 = j + 1
                break
    stack: list[tuple[int, str]] = []
    cur = {"heading": "(preamble)", "level": 0, "a": i0, "path": []}
    in_fence = False
    for k in range(i0, len(lines)):
        ln = lines[k]
        if FENCE_RE.match(ln):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = HEADING_RE.match(ln)
        if not m:
            continue
        lvl, h = len(m.group(1)), m.group(2).strip()
        cur["b"] = k
        spans.append(cur)
        while stack and stack[-1][0] >= lvl:
            stack.pop()
        path = [s[1] for s in stack]
        stack.append((lvl, h))
        cur = {"heading": h, "level": lvl, "a": k, "path": path}
    cur["b"] = len(lines)
    spans.append(cur)
    out = []
    for s in spans:
        body = "\n".join(lines[s["a"]:s["b"]])
        if not body.strip():
            continue
        if s["heading"] == "(preamble)" and len(body.strip()) < 3:
            continue
        out.append({"heading": s["heading"], "path": s.get("path", []), "level": s["level"],
                    "lines": [s["a"] + 1, s["b"]], "text": body.strip("\n")})
    return out


def _merge_small_md(spans: list[dict], max_n: int) -> list[dict]:
    """If a file has too many sections, fold the deepest heading level into its parent."""
    while len(spans) > max_n:
        deepest = max(s["level"] for s in spans)
        if deepest <= 1:
            break
        merged = []
        for s in spans:
            if s["level"] == deepest and merged:
                p = merged[-1]
                p["text"] += "\n" + s["text"]
                p["lines"] = [p["lines"][0], s["lines"][1]]
                p.setdefault("sub", []).append(s["heading"])
            else:
                merged.append(dict(s))
        spans = merged
    return spans


def _collapse(parts: list[dict]) -> dict:
    return {"heading": "(whole file)", "level": 0, "path": [],
            "lines": [parts[0]["lines"][0], parts[-1]["lines"][1]],
            "text": "\n".join(p["text"] for p in parts),
            "sub": [p["heading"] for p in parts if not p["heading"].startswith("(")]}


def split_python(text: str) -> list[dict]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return [{"heading": "(file)", "lines": [1, text.count("\n") + 1], "text": text}]
    lines = text.split("\n")
    subcmds = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "add_parser" and node.args:
            a = node.args[0]
            if isinstance(a, ast.Constant) and isinstance(a.value, str):
                subcmds.append(a.value)
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") in ("command", "group"):
            pass
    out, covered = [], set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            a = (node.decorator_list[0].lineno if node.decorator_list else node.lineno) - 1
            b = node.end_lineno
            kind = "class" if isinstance(node, ast.ClassDef) else "def"
            if kind == "class" and b - a > 120:
                # large class: one span per method + class header
                hdr_end = min([n.lineno - 1 for n in node.body
                               if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))] or [b])
                out.append({"heading": f"class {node.name}", "lines": [a + 1, hdr_end],
                            "text": "\n".join(lines[a:hdr_end])})
                for m in node.body:
                    if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        ma = (m.decorator_list[0].lineno if m.decorator_list else m.lineno) - 1
                        out.append({"heading": f"{node.name}.{m.name}", "lines": [ma + 1, m.end_lineno],
                                    "text": "\n".join(lines[ma:m.end_lineno])})
            else:
                out.append({"heading": f"{kind} {node.name}" if kind == "class" else node.name,
                            "lines": [a + 1, b], "text": "\n".join(lines[a:b])})
            covered.update(range(a, b))
    rest = [i for i in range(len(lines)) if i not in covered]
    rest_text = re.sub(r"\n\s*\n(\s*\n)+", "\n\n", "\n".join(lines[i] for i in rest)).strip("\n")
    if rest_text.strip():
        label = "(module: imports, constants, main)"
        if subcmds:
            label += " CLI subcommands: " + ", ".join(dict.fromkeys(subcmds))
        out.insert(0, {"heading": label, "lines": [1, len(lines)], "text": rest_text})
    return out


JS_FN_RE = re.compile(
    r"^(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(|"
    r"^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?"
    r"(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|[A-Za-z_$][\w$]*\s*=>)|"
    r"^(?:export\s+(?:default\s+)?)?class\s+([A-Za-z_$][\w$]*)")
SH_FN_RE = re.compile(r"^(?:function\s+)?([A-Za-z_][\w:-]*)\s*\(\)\s*\{?|^function\s+([A-Za-z_][\w:-]*)")


def split_by_regex(text: str, rx: re.Pattern) -> list[dict]:
    lines = text.split("\n")
    starts = []
    for i, ln in enumerate(lines):
        m = rx.match(ln)
        if m:
            starts.append((i, next(g for g in m.groups() if g)))
    if not starts:
        return [{"heading": "(file)", "lines": [1, len(lines)], "text": text}]
    out = []
    pre = "\n".join(lines[:starts[0][0]]).strip("\n")
    if pre.strip():
        out.append({"heading": "(module: imports, constants)", "lines": [1, starts[0][0]], "text": pre})
    for k, (i, name) in enumerate(starts):
        j = starts[k + 1][0] if k + 1 < len(starts) else len(lines)
        out.append({"heading": name, "lines": [i + 1, j], "text": "\n".join(lines[i:j]).strip("\n")})
    return out


# ---------------------------------------------------------------- outline

def _kind(rel: str) -> str:
    ext = os.path.splitext(rel)[1].lower()
    if rel == "SKILL.md":
        return "skill"
    if ext in MD_EXT:
        return "doc"
    if ext in PY_EXT | JS_EXT | SH_EXT:
        return "code"
    return "data"


WEIGHT = {"skill": 3.0, "doc": 1.0, "code": 0.8, "data": 0.5}


def build_outline(skill_dir: str, budget_chars: int = 60000, min_cap: int = 160) -> dict:
    spans: list[dict] = []
    files = list_files(skill_dir)
    skipped_files = []
    parsed = []
    for rel in files:
        text = _read(os.path.join(skill_dir, rel))
        if text is None or not text.strip():
            continue
        ext = os.path.splitext(rel)[1].lower()
        if ext in MD_EXT:
            parts = _merge_small_md(split_markdown(text, rel == "SKILL.md"), 60)
        elif ext in PY_EXT:
            parts = split_python(text)
        elif ext in JS_EXT:
            parts = split_by_regex(text, JS_FN_RE)
        elif ext in SH_EXT:
            parts = split_by_regex(text, SH_FN_RE)
        else:
            parts = [{"heading": "(file)", "lines": [1, text.count("\n") + 1], "text": text}]
        parsed.append((rel, ext, parts))
    # too many spans: coarsen non-SKILL.md files first (fold deep headings, then one span per file)
    for k in (30, 15, 8, 4, 2):
        if sum(len(p) for _, _, p in parsed) <= MAX_SPANS:
            break
        parsed = [(r, e, _merge_small_md(p, k) if (e in MD_EXT and r != "SKILL.md") else p)
                  for r, e, p in parsed]
    for idx in range(len(parsed) - 1, 0, -1):
        if sum(len(p) for _, _, p in parsed) <= MAX_SPANS:
            break
        r, e, p = parsed[idx]
        if len(p) > 1:
            parsed[idx] = (r, e, [_collapse(p)])
    for rel, ext, parts in parsed:
        kind = _kind(rel)
        if len(spans) + len(parts) > MAX_SPANS:
            skipped_files.append(rel)
            continue
        for p in parts:
            spans.append({"file": rel, "kind": kind, "heading": p["heading"], "path": p.get("path", []),
                          "lines": p["lines"], "text": p["text"], "sub": p.get("sub", [])})
    for i, s in enumerate(spans, 1):
        s["id"] = f"s{i}"
    # water-filling: cap_i = c * w_i, choose the largest c with sum(min(len_i, cap_i)) <= budget.
    # hi = the c at which every span is shown in full (len_i / w_i). Until 2026-11-26 hi was max(len_i), so a
    # low-weight span (data 0.5, code 0.8) was cut even when the whole skill fit in the budget (14.5% of skills).
    lens = [len(s["text"]) for s in spans]
    ws = [WEIGHT[s["kind"]] for s in spans]

    def used(c):
        return sum(min(n, max(min_cap, c * w)) for n, w in zip(lens, ws))
    lo, hi = 0.0, max([n / w for n, w in zip(lens, ws)] or [1.0])
    if used(hi) <= budget_chars:
        c = hi
    else:
        for _ in range(40):
            mid = (lo + hi) / 2
            if used(mid) <= budget_chars:
                lo = mid
            else:
                hi = mid
        c = lo
    out_lines, shown_total, truncated = [], 0, 0
    cur_file = None
    for s, n, w in zip(spans, lens, ws):
        if s["file"] != cur_file:
            cur_file = s["file"]
            out_lines.append(f"\n===== FILE: {cur_file} =====")
        cap = int(max(min_cap, c * w))
        crumbs = " > ".join([*s["path"], s["heading"]]) if s["path"] else s["heading"]
        sub = f"  (includes subsections: {', '.join(s['sub'][:8])})" if s["sub"] else ""
        out_lines.append(f"[{s['id']}] {s['file']} :: {crumbs}{sub}")
        body = s["text"]
        if n > cap:
            body = body[:cap] + f"\n…[truncated: {n - cap} more chars]"
            truncated += 1
        s["shown"] = min(n, cap)          # chars of this span the model saw (cards mark span_truncated from it)
        shown_total += min(n, cap)
        out_lines.append(body)
        out_lines.append("")
    if skipped_files:
        out_lines.append(f"(files not shown, span limit reached: {', '.join(skipped_files[:30])})")
    return {"spans": spans, "text": "\n".join(out_lines).strip() + "\n",
            "stats": {"n_spans": len(spans), "n_files": len({s['file'] for s in spans}),
                      "chars_total": sum(lens), "chars_shown": shown_total, "n_truncated": truncated,
                      "skipped_files": skipped_files, "cap_factor": round(c, 1)}}


def frontmatter(skill_dir: str) -> dict:
    t = _read(os.path.join(skill_dir, "SKILL.md")) or ""
    m = re.match(r"^---\s*\n(.*?)\n---", t, re.S)
    out = {}
    if m:
        for key in ("name", "description"):
            mm = re.search(rf"^{key}\s*:\s*(.+(?:\n[ \t]+.+)*)", m.group(1), re.M)
            if mm:
                out[key] = re.sub(r"\s+", " ", mm.group(1)).strip().strip("'\"|>").strip()
    return out


if __name__ == "__main__":
    import json
    import sys
    ol = build_outline(sys.argv[1], *(int(x) for x in sys.argv[2:3]))
    if "--stats" in sys.argv:
        print(json.dumps(ol["stats"]))
    else:
        print(ol["text"])
        print(json.dumps(ol["stats"]))
