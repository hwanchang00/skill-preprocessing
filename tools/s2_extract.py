"""S2 step 1a: rule-based dependency extraction from a skill package (STATIC ONLY).

Skill packages are UNTRUSTED. This module only reads text and parses it (regex, ast.parse, json, tomllib).
It never executes, imports or sources package files.

extract(pkg_dir) -> dict with raw signals:
  py_imports      {module: {"files": n, "optional": bool, "src": "script|md"}}
  py_reqs         [{"name","spec","src","line"}]           requirements*.txt / pyproject / setup.cfg / setup.py
  npm_deps        [{"name","spec","src"}]                   package.json dependencies (+dev flagged)
  js_imports      {pkg: n}
  installs        [{"tool","pkgs","line","src","flag"}]     pip/uv/npm/yarn/pnpm/apt/brew/cargo/go/gem/npx/curl|sh lines
  cli_tokens      {token: n}                                first words of shell commands in code blocks + .sh files
  py_m_modules    {module: n}                               `python -m X` in shell lines
  scripts         [{"path","kind","size","referenced"}]     runnable files in the package
  other_lang_files{ext: n}
  local_modules   [..]                                      top-level python module names defined by the package
"""
from __future__ import annotations

import ast
import json
import os
import re
import sys
import tomllib
import warnings
from pathlib import Path

warnings.filterwarnings("ignore", category=SyntaxWarning)

PLATFORM_FILES = {"_meta.json", "skill-card.md"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next", "site-packages"}
MAX_READ = 400_000
PY_EXT = {".py"}
SH_EXT = {".sh", ".bash", ".zsh"}
JS_EXT = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"}
MD_EXT = {".md", ".markdown", ".mdx", ".txt", ".rst"}
OTHER_CODE_EXT = {".go", ".rs", ".rb", ".php", ".java", ".kt", ".cs", ".swift", ".dart", ".lua", ".r", ".jl",
                  ".pl", ".ps1", ".gd", ".scala", ".c", ".cpp", ".h", ".hpp", ".vue", ".svelte", ".ex", ".exs",
                  ".hs", ".clj", ".m", ".sol", ".zig", ".nim", ".cr"}

SHELL_LANGS = {"bash", "sh", "shell", "console", "zsh", "terminal", "shell-session", "shellsession", "cmd", "fish"}
PY_LANGS = {"python", "py", "python3", "ipython", "pycon"}
JS_LANGS = {"javascript", "js", "typescript", "ts", "jsx", "tsx", "mjs", "node", "cjs"}

_FENCE = re.compile(r"^([ \t]*)(```+|~~~+)[ \t]*([\w+#.-]*)[^\n]*\n(.*?)^\1\2[ \t]*$", re.S | re.M)
_JS_IMPORT = re.compile(r"""(?:^|[\s;(=,])(?:import\s+(?:type\s+)?(?:[\w*{}\s,$]+?\s+from\s+)?|"""
                        r"""require\(\s*|import\(\s*)['"]([^'"\n]+)['"]""", re.M)
_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([<>=!~^][^;#]*)?")
_SHELL_SPLIT = re.compile(r"\s*(?:&&|\|\||;|\||\$\(|`)\s*")
_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=\S*$")
PREFIX_WORDS = {"sudo", "time", "nohup", "exec", "env", "command", "xargs", "nice", "stdbuf", "doas", "then",
                "do", "else", "watch", "timeout"}
SH_KEYWORDS = {"if", "then", "else", "elif", "fi", "for", "do", "done", "while", "until", "case", "esac", "echo",
               "local", "export", "return", "exit", "set", "shift", "function", "read", "printf", "cd", "true",
               "false", "break", "continue", "source", "eval", "trap", "declare", "unset", "in", "alias", "test",
               "wait", "pushd", "popd", "let", "readonly", "typeset", "select", "[", "[[", "{", "}", "(", ")",
               "shopt", "umask", "type", "hash", "builtin", "getopts", "ulimit", "exec", ".", ":", "!", "fi;"}

INSTALL_PATTERNS = [
    ("pip", re.compile(r"(?:^|[\s;&|(])(?:sudo\s+)?(?:python3?(?:\.\d+)?\s+-m\s+)?(?:uv\s+)?pip3?\s+install\s+([^\n#;&|`]*)")),
    ("uv_add", re.compile(r"(?:^|[\s;&|(])uv\s+(?:add|tool\s+install)\s+([^\n#;&|`]*)")),
    ("pipx", re.compile(r"(?:^|[\s;&|(])pipx\s+install\s+([^\n#;&|`]*)")),
    ("npm", re.compile(r"(?:^|[\s;&|(])(?:npm|pnpm|bun)\s+(?:install|i|add)\s+([^\n#;&|`]*)")),
    ("yarn", re.compile(r"(?:^|[\s;&|(])yarn\s+(?:global\s+)?add\s+([^\n#;&|`]*)")),
    ("apt", re.compile(r"(?:^|[\s;&|(])(?:sudo\s+)?apt(?:-get)?\s+(?:-\S+\s+)*install\s+([^\n#;&|`]*)")),
    ("brew", re.compile(r"(?:^|[\s;&|(])brew\s+install\s+([^\n#;&|`]*)")),
    ("cargo", re.compile(r"(?:^|[\s;&|(])cargo\s+(?:install|add)\s+([^\n#;&|`]*)")),
    ("go", re.compile(r"(?:^|[\s;&|(])go\s+(?:install|get)\s+([^\n#;&|`]*)")),
    ("gem", re.compile(r"(?:^|[\s;&|(])gem\s+install\s+([^\n#;&|`]*)")),
    ("conda", re.compile(r"(?:^|[\s;&|(])(?:conda|mamba|micromamba)\s+install\s+([^\n#;&|`]*)")),
    ("npx", re.compile(r"(?:^|[\s;&|(])(?:npx|pnpx|bunx)\s+([^\n#;&|`]*)")),
]
CURL_PIPE = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\biwr\b[^\n|]*\|\s*iex", re.I)

# Python stdlib (3.12) + a few always-present / py2-era names
STDLIB = set(sys.stdlib_module_names) | {"__future__", "pkg_resources", "setuptools", "distutils", "pip",
                                         "_typeshed", "typing_extensions_stub"}
PY2ONLY = {"urllib2", "urlparse", "ConfigParser", "StringIO", "cPickle", "Queue", "HTMLParser", "httplib",
           "cookielib", "Tkinter", "commands", "exceptions"}


def read_text(p: Path, limit: int = MAX_READ) -> str | None:
    try:
        with p.open("rb") as fh:
            b = fh.read(limit)
    except OSError:
        return None
    if b"\x00" in b[:8192]:
        return None
    return b.decode("utf-8", errors="replace")


def walk(pkg: Path) -> list[tuple[str, int]]:
    out = []
    for root, dirs, files in os.walk(pkg, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for f in sorted(files):
            p = Path(root) / f
            if p.is_symlink() or f in PLATFORM_FILES:
                continue
            try:
                out.append((str(p.relative_to(pkg)), p.stat().st_size))
            except OSError:
                continue
    return out


def find_skill_md(names: list[str]) -> str | None:
    for cand in ("SKILL.md", "skill.md", "Skill.md"):
        if cand in names:
            return cand
    for r in names:
        if r.lower().endswith("skill.md") and "/" not in r:
            return r
    return None


# ------------------------------------------------------------------ python

def py_imports(src: str) -> tuple[dict[str, bool], bool]:
    """Returns ({top_module: optional}, parsed_ok). optional = only imported inside try/except ImportError."""
    try:
        tree = ast.parse(src)
    except Exception:  # noqa: BLE001
        mods = {}
        for m in re.finditer(r"^\s*(?:import\s+([\w.]+(?:\s*,\s*[\w.]+)*)|from\s+([\w.]+)\s+import\b)", src, re.M):
            names = m.group(1) or m.group(2)
            for n in names.split(","):
                n = n.strip().split(" ")[0]
                if n and not n.startswith("."):
                    mods.setdefault(n.split(".")[0], False)
        return mods, False
    optional_nodes = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Try):
            catches = False
            for h in node.handlers:
                t = h.type
                names = []
                if t is None:
                    catches = True
                elif isinstance(t, ast.Tuple):
                    names = [getattr(e, "id", getattr(e, "attr", "")) for e in t.elts]
                else:
                    names = [getattr(t, "id", getattr(t, "attr", ""))]
                if any(n in {"ImportError", "ModuleNotFoundError", "Exception", "BaseException"} for n in names):
                    catches = True
            if catches:
                for sub in node.body:
                    for n in ast.walk(sub):
                        optional_nodes.add(id(n))
        # imports inside `if TYPE_CHECKING:` are not runtime deps
        if isinstance(node, ast.If) and "TYPE_CHECKING" in ast.unparse(node.test):
            for sub in node.body:
                for n in ast.walk(sub):
                    optional_nodes.add(id(n))
    mods: dict[str, bool] = {}
    for node in ast.walk(tree):
        names = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names = [node.module]
        for n in names:
            top = n.split(".")[0]
            opt = id(node) in optional_nodes
            mods[top] = mods.get(top, True) and opt if top in mods else opt
        # importlib.import_module("x") / __import__("x") with literal
        if isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant) \
                and isinstance(node.args[0].value, str):
            fn = node.func
            fname = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
            if fname in {"import_module", "__import__"}:
                top = node.args[0].value.split(".")[0]
                if re.fullmatch(r"[A-Za-z_]\w*", top):
                    mods.setdefault(top, True)
    return mods, True


def parse_requirements(text: str, src: str) -> tuple[list[dict], list[dict]]:
    reqs, rejected = [], []
    for raw in text.splitlines():
        ln = raw.split(" #")[0].strip()
        if not ln or ln.startswith("#"):
            continue
        if ln.startswith(("-r", "--requirement", "-c", "--index-url", "--extra-index-url", "-i ", "--find-links",
                          "-f ", "--trusted-host", "--no-binary", "--only-binary", "--pre")):
            continue
        if "git+" in ln or ln.startswith(("-e", "--editable")) or re.match(r"^\w+://", ln) or " @ " in ln:
            rejected.append({"line": ln[:200], "src": src, "reason": "vcs_or_url_install"})
            continue
        m = _REQ_LINE.match(ln)
        if m:
            reqs.append({"name": m.group(1), "spec": (m.group(3) or "").strip(), "src": src})
    return reqs, rejected


def parse_pyproject(text: str, src: str) -> tuple[list[dict], list[dict]]:
    try:
        d = tomllib.loads(text)
    except Exception:  # noqa: BLE001
        return [], []
    lines = list((d.get("project") or {}).get("dependencies") or [])
    poetry = ((d.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
    for k, v in poetry.items():
        if k.lower() == "python":
            continue
        if isinstance(v, dict) and ("git" in v or "path" in v or "url" in v):
            lines.append(f"{k} @ git")
        else:
            lines.append(f"{k}{v if isinstance(v, str) and v[:1] in '<>=!~^' else ''}")
    return parse_requirements("\n".join(x for x in lines if isinstance(x, str)), src)


def parse_setup_cfg(text: str, src: str):
    m = re.search(r"install_requires\s*=\s*\n((?:[ \t]+\S.*\n?)+)", text)
    return parse_requirements(m.group(1), src) if m else ([], [])


def parse_setup_py(text: str, src: str):
    try:
        tree = ast.parse(text)
    except Exception:  # noqa: BLE001
        return [], []
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "install_requires" and isinstance(node.value, (ast.List, ast.Tuple)):
            vals = [e.value for e in node.value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            return parse_requirements("\n".join(vals), src)
    return [], []


# ------------------------------------------------------------------ js

NODE_BUILTINS = {"assert", "async_hooks", "buffer", "child_process", "cluster", "console", "constants", "crypto",
                 "dgram", "diagnostics_channel", "dns", "domain", "events", "fs", "http", "http2", "https",
                 "inspector", "module", "net", "os", "path", "perf_hooks", "process", "punycode", "querystring",
                 "readline", "repl", "stream", "string_decoder", "sys", "timers", "tls", "trace_events", "tty",
                 "url", "util", "v8", "vm", "wasi", "worker_threads", "zlib", "test", "sqlite", "sea"}


def js_pkg_name(spec: str) -> str | None:
    s = spec.strip()
    if not s or s.startswith((".", "/", "~", "#", "$", "@/", "http:", "https:", "data:", "virtual:")) or "${" in s:
        return None
    if s.startswith("node:") or s.startswith("bun:") or s.startswith("deno:") or s.startswith("npm:") or s.startswith("jsr:"):
        if s.startswith("npm:"):
            s = s[4:]
        else:
            return None
    parts = s.split("/")
    name = "/".join(parts[:2]) if s.startswith("@") else parts[0]
    if name.split("/")[0] in NODE_BUILTINS and not s.startswith("@"):
        return None
    if not re.fullmatch(r"(@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*", name):
        return None
    return name


def js_imports(src: str) -> list[str]:
    out = []
    for m in _JS_IMPORT.finditer(src):
        n = js_pkg_name(m.group(1))
        if n:
            out.append(n)
    return out


# ------------------------------------------------------------------ shell

def shell_lines_from_block(body: str, lang: str) -> list[str]:
    lines, cont = [], ""
    for raw in body.splitlines():
        ln = raw.rstrip()
        if cont:
            ln = cont + " " + ln.strip()
            cont = ""
        if ln.endswith("\\"):
            cont = ln[:-1]
            continue
        s = ln.strip()
        if lang in {"console", "terminal", "shell-session", "shellsession", ""} or s.startswith(("$ ", "% ", "> ")):
            if s.startswith(("$ ", "% ")):
                s = s[2:]
            elif lang in {"console", "terminal", "shell-session", "shellsession"}:
                continue  # output line
        if s.startswith("#") or not s:
            continue
        lines.append(s)
    return lines


def cmd_words(line: str) -> list[list[str]]:
    """Split a shell line into commands; return the word list of each (prefixes/env assignments stripped)."""
    out = []
    for seg in _SHELL_SPLIT.split(line):
        seg = seg.strip().lstrip("({ ")
        if not seg:
            continue
        words = seg.split()
        while words and (_ENV_ASSIGN.match(words[0]) or words[0] in PREFIX_WORDS or words[0].startswith("-")):
            words = words[1:]
        if words:
            out.append(words)
    return out


_TOKEN_OK = re.compile(r"[A-Za-z][\w.+-]{0,40}|\.{0,2}/?[\w./-]+\.(?:py|sh|js|mjs|cjs|ts|rb|pl)")


def scan_shell(lines: list[str], res: dict, src: str):
    for ln in lines:
        for words in cmd_words(ln):
            w0 = words[0]
            if w0 in SH_KEYWORDS:
                continue
            tok = w0
            if not _TOKEN_OK.fullmatch(tok):
                continue
            res["cli_tokens"][tok] = res["cli_tokens"].get(tok, 0) + 1
            if re.fullmatch(r"python3?(\.\d+)?", w0) and len(words) >= 3 and words[1] == "-m":
                mod = words[2].split(".")[0]
                if re.fullmatch(r"[A-Za-z_]\w*", mod):
                    res["py_m_modules"][mod] = res["py_m_modules"].get(mod, 0) + 1
            # script invocation: python scripts/x.py, node x.js, bash x.sh, ./x.sh
            for w in words[:3]:
                if re.search(r"\.(py|sh|js|mjs|cjs|ts)$", w) and not w.startswith("-"):
                    res["script_refs"].add(w.lstrip("./"))
        for tool, pat in INSTALL_PATTERNS:
            for m in pat.finditer(" " + ln):
                args = m.group(1).strip()
                flag = None
                if tool == "npx":
                    if not re.match(r"(-y|--yes)\b", args) and "npx" in ln:
                        # plain npx: record as cli usage of an npm package (not an install)
                        words = [w for w in args.split() if not w.startswith("-")]
                        if words:
                            n = js_pkg_name(words[0].rsplit("@", 1)[0] if not words[0].startswith("@") or
                                            words[0].count("@") > 1 else words[0])
                            if n:
                                res["npx_pkgs"][n] = res["npx_pkgs"].get(n, 0) + 1
                        continue
                    flag = "npx_y"
                pkgs = []
                for w in args.split():
                    if w.startswith("-") or w in {"install", "add", "i", "global", "--", "&&"}:
                        continue
                    if re.search(r"git\+|://|^\.|^/|\.whl$|\.tar\.gz$|\.tgz$", w):
                        flag = flag or "vcs_or_url_install"
                        pkgs.append(w[:120])
                        continue
                    w = w.strip("'\"`,")
                    if re.fullmatch(r"[@\w][\w@/.\[\],<>=!~^*:+-]*", w):
                        pkgs.append(w)
                if pkgs:
                    res["installs"].append({"tool": tool, "pkgs": pkgs[:30], "line": ln[:200], "src": src,
                                            "flag": flag})
        if CURL_PIPE.search(ln):
            res["installs"].append({"tool": "curl_pipe", "pkgs": [], "line": ln[:200], "src": src,
                                    "flag": "curl_pipe_sh"})


# ------------------------------------------------------------------ main

def extract(pkg_dir: str | Path) -> dict:
    pkg = Path(pkg_dir)
    files = walk(pkg)
    names = [r for r, _ in files]
    skill_md = find_skill_md(names)
    res = {"skill_md": skill_md, "n_files": len(files), "py_imports": {}, "py_reqs": [], "npm_deps": [],
           "js_imports": {}, "installs": [], "rejected": [], "cli_tokens": {}, "py_m_modules": {},
           "npx_pkgs": {}, "scripts": [], "other_lang_files": {}, "local_modules": [], "script_refs": set(),
           "md_code_langs": {}, "py_parse_fail": 0, "js_imports_script": {}, "script_imports": {}}
    local = set()
    for r in names:
        p = Path(r)
        if p.suffix == ".py":
            local.add(p.stem)
            for part in p.parts[:-1]:
                local.add(part)
        if p.suffix in JS_EXT:
            local.add(p.stem)
    res["local_modules"] = sorted(local)

    def add_py(mods: dict[str, bool], kind: str):
        for m, opt in mods.items():
            e = res["py_imports"].setdefault(m, {"files": 0, "optional": True, "src": kind})
            e["files"] += 1
            e["optional"] = e["optional"] and opt
            if kind == "script":
                e["src"] = "script"

    for r, sz in files:
        name = r.rsplit("/", 1)[-1]
        ext = os.path.splitext(name)[1].lower()
        p = pkg / r
        if name.startswith("requirements") and name.endswith((".txt", ".in")):
            t = read_text(p)
            if t:
                a, b = parse_requirements(t, r)
                res["py_reqs"] += a
                res["rejected"] += b
            continue
        if name == "pyproject.toml":
            t = read_text(p)
            if t:
                a, b = parse_pyproject(t, r)
                res["py_reqs"] += a
                res["rejected"] += b
            continue
        if name == "setup.cfg":
            t = read_text(p)
            if t:
                a, b = parse_setup_cfg(t, r)
                res["py_reqs"] += a
                res["rejected"] += b
            continue
        if name == "setup.py":
            t = read_text(p)
            if t:
                a, b = parse_setup_py(t, r)
                res["py_reqs"] += a
                res["rejected"] += b
            # setup.py also counts as a script for imports below? no.
            continue
        if name == "package.json":
            t = read_text(p)
            try:
                d = json.loads(t or "")
            except Exception:  # noqa: BLE001
                d = None
            if isinstance(d, dict):
                for sec, dev in (("dependencies", False), ("peerDependencies", False), ("devDependencies", True)):
                    deps = d.get(sec) or {}
                    if isinstance(deps, dict):
                        for k, v in deps.items():
                            v = str(v)
                            if re.search(r"git\+|github:|://|^file:|^link:|^workspace:", v):
                                res["rejected"].append({"line": f"{k}: {v}"[:200], "src": r,
                                                        "reason": "vcs_or_url_install"})
                                continue
                            res["npm_deps"].append({"name": k, "spec": v, "src": r, "dev": dev})
            continue
        if ext in PY_EXT:
            t = read_text(p)
            if t is None:
                continue
            mods, ok = py_imports(t)
            if not ok:
                res["py_parse_fail"] += 1
            add_py(mods, "script")
            res["script_imports"][r] = sorted(mods)
            res["scripts"].append({"path": r, "kind": "py", "size": sz})
            continue
        if ext in SH_EXT:
            t = read_text(p)
            if t is None:
                continue
            scan_shell(shell_lines_from_block(t, "bash"), res, r)
            res["scripts"].append({"path": r, "kind": "sh", "size": sz})
            continue
        if ext in JS_EXT:
            t = read_text(p)
            if t is None:
                continue
            for n in js_imports(t):
                res["js_imports"][n] = res["js_imports"].get(n, 0) + 1
                res["js_imports_script"][n] = res["js_imports_script"].get(n, 0) + 1
            if ext not in {".tsx", ".jsx"} and not re.search(r"(^|/)(src|components|app|pages|lib|assets|"
                                                             r"templates?|examples?)/", r):
                res["scripts"].append({"path": r, "kind": "ts" if ext in {".ts", ".mts", ".cts"} else "js",
                                       "size": sz})
            continue
        if ext in OTHER_CODE_EXT:
            res["other_lang_files"][ext] = res["other_lang_files"].get(ext, 0) + 1
            continue
        if ext in MD_EXT or name == "SKILL.md":
            t = read_text(p)
            if not t:
                continue
            is_main = (r == skill_md)
            for m in _FENCE.finditer(t):
                lang = (m.group(3) or "").lower()
                body = m.group(4)
                res["md_code_langs"][lang] = res["md_code_langs"].get(lang, 0) + 1
                if lang in SHELL_LANGS or (lang == "" and re.search(r"^\s*(\$ |pip3? install|npm |python3? |"
                                                                     r"node |npx |apt|brew )", body, re.M)):
                    scan_shell(shell_lines_from_block(body, lang if lang in SHELL_LANGS else ""), res,
                               r + ("#main" if is_main else ""))
                elif lang in PY_LANGS:
                    body2 = "\n".join(ln[4:] if ln.startswith((">>> ", "... ")) else ln for ln in body.splitlines())
                    mods, _ = py_imports(body2)
                    add_py(mods, "md")
                elif lang in JS_LANGS:
                    for n in js_imports(body):
                        res["js_imports"][n] = res["js_imports"].get(n, 0) + 1
            # inline `pip install x` in prose
            for m in re.finditer(r"`((?:pip3?|uv pip|npm|apt(?:-get)?|brew) (?:install|i|add) [^`]+)`", t):
                scan_shell([m.group(1)], res, r + "#inline")
    # mark referenced scripts
    smd_text = read_text(pkg / skill_md) if skill_md else ""
    refs = res.pop("script_refs")
    for s in res["scripts"]:
        base = s["path"].rsplit("/", 1)[-1]
        s["referenced"] = bool(smd_text and (s["path"] in smd_text or base in smd_text)) or \
            any(x.endswith(base) for x in refs)
    # drop local modules / stdlib from python imports
    res["py_imports"] = {m: v for m, v in res["py_imports"].items()
                         if m not in STDLIB and m not in local and m not in PY2ONLY and not m.startswith("_")}
    return res


if __name__ == "__main__":
    import pprint
    pprint.pprint(extract(sys.argv[1]), width=140)
