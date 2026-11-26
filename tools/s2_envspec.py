"""S2 step 1b: env spec = S1 runtime  U  rule-extracted deps (tools/s2_extract.py), classified with tools/s2_kb.py.

build_spec(ext, card) -> dict
  py        {dist: {"spec": str, "src": [..]}}     PyPI distributions (normalized names)
  npm       {name: {"spec": str, "src": [..]}}
  apt       {name: {"src": [..]}}                  Debian packages (beyond the family)
  clis      {cli: class}                           class: base|family:<f>|apt:<pkg>|pip:<d>|npm:<n>|unsupported:<r>|network|unknown
  family_needs  set of families whose CLIs are used (docs/media/node)
  unsupported   [{"what","reason","src"}]
  network_tools [..]
  unresolved    [{"import","how","src"}]           script imports with no safe PyPI mapping
  rejected      [{"line","reason","src"}]          git+/url/npx -y/curl|sh installs
  scripts       [{"path","kind","referenced","blocked"}]
  languages     [..]
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from tools import s2_kb as kb  # noqa: E402
from tools.s2_extract import STDLIB, js_pkg_name  # noqa: E402

PIP_SPEC = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*((?:[<>=!~]=?|===)\s*[\w.*+!-]+(?:\s*,\s*(?:[<>=!~]=?)\s*[\w.*+!-]+)*)?$")
NPM_SPEC = re.compile(r"^(@[a-z0-9][\w.-]*/[a-z0-9][\w.-]*|[a-z0-9][\w.-]*)(?:@([\w.^~<>=*|x -]+))?$", re.I)
DEV_ONLY_PY = {"pytest-cov", "pytest-mock", "pytest-asyncio", "pytest-xdist", "pytest-timeout", "coverage",
               "mypy", "black", "ruff", "flake8", "isort", "pylint", "pre-commit", "tox", "nox", "build", "twine",
               "wheel", "setuptools", "pip", "hatchling", "poetry-core", "types-requests", "types-pyyaml",
               "dataclasses", "typing", "asyncio", "pathlib", "argparse", "json", "uuid", "logging", "enum34",
               "futures", "configparser", "sqlite3", "hashlib", "ipykernel"}
DIST_ALIAS = {"opencv-python": "opencv-python-headless", "opencv-contrib-python": "opencv-contrib-python-headless",
              "rdkit-pypi": "rdkit", "psycopg2": "psycopg2-binary", "sklearn": "scikit-learn", "docx": "python-docx",
              "pptx": "python-pptx", "yaml": "pyyaml", "bs4": "beautifulsoup4", "pil": "pillow",
              "beautifulsoup": "beautifulsoup4", "fitz": "pymupdf", "cv2": "opencv-python-headless",
              "dateutil": "python-dateutil", "dotenv": "python-dotenv", "magic": "python-magic",
              "coverage-py": "coverage", "coverage.py": "coverage", "pytorch": "torch", "tensorflow-cpu": "tensorflow"}
S1_PY_IS_APT = {"pandoc": "pandoc", "ffmpeg": "ffmpeg", "tesseract": "tesseract-ocr", "poppler": "poppler-utils",
                "poppler-utils": "poppler-utils", "libreoffice": "libreoffice", "imagemagick": "imagemagick",
                "ghostscript": "ghostscript", "sox": "sox", "exiftool": "libimage-exiftool-perl"}
PKG_MANAGERS_NPM = {"pnpm", "yarn", "npm", "npx", "bun", "corepack", "node", "nodejs"}
BASE_APT = {"sed", "grep", "gawk", "mawk", "coreutils", "findutils", "bash", "tar", "gzip", "python3", "python3-pip",
            "python3-venv", "python3-dev", "python3.12", "nodejs", "npm", "diffutils", "util-linux", "perl", "build-essential",
            "software-properties-common", "apt-transport-https", "gnupg", "lsb-release", "sudo", "ca-certificates"}
PSEUDO_PY = {"requirements.txt", ".", "-r", "pip", "--upgrade", "-u", "e", "-e", "python", "python3"}


def _add(d: dict, name: str, src: str, spec: str = ""):
    if name in PKG_MANAGERS_NPM and src != "s1_py":
        return
    e = d.setdefault(name, {"spec": "", "src": []})
    if spec and not e["spec"]:
        e["spec"] = spec
    if src not in e["src"]:
        e["src"].append(src)


def parse_pip_arg(tok: str) -> tuple[str, str] | None:
    tok = tok.strip().strip("'\"")
    if not tok or tok.startswith("-") or tok in PSEUDO_PY or "/" in tok or tok.endswith((".txt", ".toml")):
        return None
    m = PIP_SPEC.match(tok.replace(" ", ""))
    if not m:
        return None
    n = kb.norm_py(m.group(1))
    return DIST_ALIAS.get(n, n), (m.group(3) or "")


def parse_npm_arg(tok: str) -> tuple[str, str] | None:
    tok = tok.strip().strip("'\"")
    if not tok or tok.startswith("-"):
        return None
    m = NPM_SPEC.match(tok)
    if not m:
        return None
    name, ver = m.group(1).lower(), (m.group(2) or "")
    if ver in {"latest", "next", "canary", "beta", "alpha"}:
        ver = ""
    return name, ver


def classify_cli(c: str) -> str:
    c0 = c.rsplit("/", 1)[-1]
    if c0 in kb.BASE_CLI or re.fullmatch(r"python3(\.\d+)?|pip3(\.\d+)?", c0):
        return "base"
    if c0 in kb.UNSUPPORTED_CLI:
        return "unsupported:" + kb.UNSUPPORTED_CLI[c0]
    if c0 in kb.NETWORK_CLI:
        return "network"
    for table, tag in ((kb.FAMILY_CLI, "family"), (kb.APT_CLI, "apt"), (kb.PIP_CLI, "pip"), (kb.NPM_CLI, "npm")):
        v = table.get(c0)
        if v:          # None entries fall through to the next table
            return f"{tag}:{v}"
    return "unknown"


def build_spec(ext: dict, card: dict | None) -> dict:
    rt = (card or {}).get("runtime") or {}
    py, npm, apt = {}, {}, {}
    clis: dict[str, str] = {}
    clis_src: dict[str, str] = {}
    unsupported, network, unresolved = [], set(), []
    rejected = list(ext.get("rejected") or [])
    langs = [str(x).strip().lower() for x in (rt.get("languages") or []) if str(x).strip()]

    # ---- S1 runtime
    for p in rt.get("python_pkgs") or []:
        raw = str(p).strip()
        base = re.split(r"[\[<>=!~ ]", raw)[0]
        if base.lower() in S1_PY_IS_APT:
            apt.setdefault(S1_PY_IS_APT[base.lower()], {"src": []})["src"].append("s1_py")
            continue
        if base in kb.IMPORT_OVERRIDES and kb.IMPORT_OVERRIDES[base] and kb.norm_py(kb.IMPORT_OVERRIDES[base]) != kb.norm_py(base):
            raw = kb.IMPORT_OVERRIDES[base] + raw[len(base):]      # import name given (docx, sklearn, cv2, yaml ...)
        r = parse_pip_arg(raw)
        if r and r[0] not in DEV_ONLY_PY and r[0] not in STDLIB:
            _add(py, r[0], "s1", r[1])
    for p in rt.get("npm_pkgs") or []:
        r = parse_npm_arg(str(p))
        if r and not r[0].startswith("@types/") and r[0] not in kb.NODE_BUILTINS_SET:
            _add(npm, r[0], "s1", r[1])
    for p in rt.get("apt_pkgs") or []:
        p = str(p).strip().lower()
        if re.fullmatch(r"[a-z0-9][a-z0-9.+-]+", p):
            apt.setdefault(p, {"src": []})["src"].append("s1")
    s1_clis = []
    for c in rt.get("clis") or []:
        c = str(c).strip().split()[0] if str(c).strip() else ""
        if c:
            s1_clis.append(c)

    # ---- rules: requirement files
    for q in ext.get("py_reqs") or []:
        n = kb.norm_py(q["name"])
        n = DIST_ALIAS.get(n, n)
        if n not in DEV_ONLY_PY and n not in STDLIB:
            _add(py, n, "req:" + q["src"], q.get("spec") or "")
    # ---- rules: install commands
    for ins in ext.get("installs") or []:
        tool, src = ins["tool"], "install:" + ins["src"]
        if ins.get("flag") in {"npx_y", "vcs_or_url_install", "curl_pipe_sh"}:
            rejected.append({"line": ins["line"], "reason": ins["flag"], "src": ins["src"]})
            if ins["flag"] != "npx_y":
                continue
        if tool in {"pip", "uv_add", "pipx", "conda"}:
            for t in ins["pkgs"]:
                r = parse_pip_arg(t)
                if r and r[0] not in DEV_ONLY_PY and r[0] not in STDLIB:
                    _add(py, r[0], src, r[1])
        elif tool in {"npm", "yarn", "npx"}:
            for t in ins["pkgs"][:1] if tool == "npx" else ins["pkgs"]:
                r = parse_npm_arg(t)
                if r and not r[0].startswith("@types/"):
                    if tool == "npx":
                        # npx -y <pkg>: install method rejected; the package itself goes through registry checks
                        _add(npm, r[0], "npx_y:" + ins["src"], r[1])
                    else:
                        _add(npm, r[0], src, r[1])
        elif tool == "apt":
            for t in ins["pkgs"]:
                t = t.strip().lower().split("=")[0]
                if re.fullmatch(r"[a-z0-9][a-z0-9.+-]+", t):
                    apt.setdefault(t, {"src": []})["src"].append(src)
        elif tool == "brew":
            for t in ins["pkgs"]:
                t = t.strip().lower().split("@")[0] if not t.startswith("@") else t
                t = t.rsplit("/", 1)[-1]
                if t in kb.BREW_TO_APT:
                    a = kb.BREW_TO_APT[t]
                    if a:
                        apt.setdefault(a, {"src": []})["src"].append("brew:" + ins["src"])
        elif tool in {"cargo", "go", "gem"}:
            reason = {"cargo": "rust", "go": "go", "gem": "other_runtime"}[tool]
            if tool == "gem":
                continue  # ruby gems: rare, recorded via languages instead
            unsupported.append({"what": f"{tool} install", "reason": reason, "src": ins["src"], "weak": True})

    # ---- rules: script imports (python) -> PyPI
    blocked_mods = {}
    for mod, info in (ext.get("py_imports") or {}).items():
        if info.get("src") != "script" or info.get("optional"):
            continue
        if mod in kb.BLOCKED_IMPORT_REASON:
            blocked_mods[mod] = kb.BLOCKED_IMPORT_REASON[mod]
            continue
        d, how = kb.import_to_dist(mod)
        if d:
            if d not in DEV_ONLY_PY:
                _add(py, kb.norm_py(d), f"import:{mod}")
        elif how == "blocked":
            blocked_mods[mod] = "blocked_import"
        else:
            # same-name dist explicitly declared elsewhere? then it's resolved
            if kb.norm_py(mod) in py:
                continue
            unresolved.append({"import": mod, "how": how})
    for mod in (ext.get("py_m_modules") or {}):
        if mod in STDLIB or mod in (ext.get("local_modules") or []):
            continue
        d, how = kb.import_to_dist(mod)
        if d and d not in DEV_ONLY_PY:
            _add(py, kb.norm_py(d), f"python-m:{mod}")
    # ---- rules: package.json deps + script js imports
    for q in ext.get("npm_deps") or []:
        if q.get("dev"):
            continue
        r = parse_npm_arg(q["name"])
        if r and not r[0].startswith("@types/"):
            spec = q.get("spec") or ""
            _add(npm, r[0], "package.json", spec if re.fullmatch(r"[\w.^~<>=*| -]+", spec) else "")
    script_js = ext.get("js_imports_script")
    for n in (script_js if script_js is not None else {}):
        if not n.startswith("@types/"):
            _add(npm, n, "import")
    # npx <pkg> usage (plain npx, not an install): only well-known offline CLIs
    for n in (ext.get("npx_pkgs") or {}):
        c = kb.NPM_CLI.get(n)
        if c:
            _add(npm, c, "npx")

    # ---- CLIs: S1 clis + code-block tokens that we know
    for c in s1_clis:
        cls = classify_cli(c)
        if cls == "unknown" and re.search(r"\.(py|sh|js|mjs|ts)$", c):
            cls = "script"
        clis[c] = cls
        clis_src[c] = "s1"
    for c, n in (ext.get("cli_tokens") or {}).items():
        if c in clis:
            continue
        cls = classify_cli(c)
        if cls == "unknown" or cls.startswith("unsupported") or cls == "network":
            continue  # code-block mentions alone don't make a toolchain/network tool core
        clis[c] = cls
        clis_src[c] = "code"
    fam_needs = set()
    for c, cls in clis.items():
        if cls.startswith("family:"):
            f = cls.split(":", 1)[1]
            if f != "node" or clis_src.get(c) == "s1":
                fam_needs.add(f)
        elif cls.startswith("apt:"):
            apt.setdefault(cls[4:], {"src": []})["src"].append("cli:" + c)
        elif cls.startswith("pip:"):
            _add(py, kb.norm_py(cls[4:]), "cli:" + c)
        elif cls.startswith("npm:"):
            _add(npm, cls[4:], "cli:" + c)
        elif cls.startswith("unsupported:"):
            unsupported.append({"what": c, "reason": cls.split(":", 1)[1], "src": "s1_cli"})
        elif cls == "network":
            network.add(c)

    # ---- languages
    for i, l in enumerate(langs):
        if l in kb.UNSUPPORTED_LANG:
            unsupported.append({"what": l, "reason": kb.UNSUPPORTED_LANG[l], "src": "s1_lang",
                                "weak": i > 0})
        elif kb.LANG_FAMILY.get(l) == "node":
            fam_needs.add("node-lang")

    # ---- scripts
    scripts = []
    imports_by_script = ext.get("script_imports") or {}
    for s in ext.get("scripts") or []:
        mods = imports_by_script.get(s["path"], [])
        blk = sorted({blocked_mods[m] for m in mods if m in blocked_mods})
        scripts.append({**s, "blocked": blk})
    other = ext.get("other_lang_files") or {}
    n_other = sum(v for k, v in other.items() if k in {".go", ".rs", ".java", ".kt", ".cs", ".swift", ".dart",
                                                        ".gd", ".scala"})
    n_ok_scripts = sum(1 for s in scripts if not s["blocked"])
    if scripts and n_ok_scripts == 0 and any(s["blocked"] for s in scripts):
        unsupported.append({"what": "scripts need " + ",".join(sorted(set(blocked_mods))),
                            "reason": sorted(set(blocked_mods.values()))[0], "src": "script_imports"})
    if n_other >= 3 and n_ok_scripts == 0:
        top = max((k for k in other), key=lambda k: other[k])
        r = {".go": "go", ".rs": "rust", ".java": "jvm", ".kt": "jvm", ".scala": "jvm", ".cs": "dotnet",
             ".swift": "mobile_toolchain", ".dart": "mobile_toolchain", ".gd": "game_engine_or_3d_app"}.get(top)
        if r:
            unsupported.append({"what": f"{other[top]} {top} files", "reason": r, "src": "files", "weak": True})
    for d in list(py):
        if d in kb.UNSUPPORTED_PY:
            unsupported.append({"what": d, "reason": kb.UNSUPPORTED_PY[d], "src": ",".join(py[d]["src"])[:80]})
    return {"py": py, "npm": npm, "apt": apt, "clis": clis, "clis_src": clis_src, "family_needs": sorted(fam_needs),
            "unsupported": unsupported, "network_tools": sorted(network), "unresolved": unresolved,
            "rejected": rejected, "scripts": scripts, "languages": langs,
            "data_assets": [str(x) for x in (rt.get("data_assets") or [])][:10],
            "offline_core": (card or {}).get("offline_core")}
