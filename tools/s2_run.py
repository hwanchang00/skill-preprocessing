"""S2 execution check for every S1-kept skill -> data/s2_exec.jsonl. Sandbox = Docker (tools/pod.py).

    python tools/pod.py setup && python tools/pod.py selftest      # once per server
    python tools/images.py build                                   # family images, once
    setsid nohup python tools/s2_run.py --after data/gs/projdep.jsonl --after data/gs/security.jsonl \
        > data/s2_logs/run.log 2>&1 &

Per skill: env spec (S1 runtime U static rules, tools/s2_envspec.py) -> registry checks + pins (tools/s2_registry.py)
-> family choice -> status, or a smoke test: the LLM writes one check per target (extra package / CLI / skill
script), checks are statically screened, then run in ONE container per skill started from the prebuilt family
image: install the skill's extras with the network on, detach the network, run the checks (pod.exec offline=True).
Up to two LLM repair rounds for failed checks. Resumable: uids already in the output are skipped.

Input: skills of data/final/pool.jsonl that have keep == true in --cards (data/s1_cards.jsonl) and passed every
--after gate. The security gate must be one of them: this stage executes skill code.

Skill packages are untrusted: on the host they are only read/parsed statically; execution happens in containers only.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import random
import re
import sys
import time
import traceback
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from tools import images  # noqa: E402
from tools import s2_kb as kb  # noqa: E402
from tools.llm import Chat, parse_json  # noqa: E402
from tools.pod import MAX_PODS, Pod, PodError  # noqa: E402
from tools.poolio import POOL, load_pool  # noqa: E402
from tools.s1_input import js_extract, py_extract, sh_extract, read_text  # noqa: E402
from tools.s2_envspec import BASE_APT, build_spec  # noqa: E402
from tools.s2_extract import extract  # noqa: E402
from tools.s2_families import load as load_families, resolved as fam_resolved  # noqa: E402
from tools.s2_registry import Registry  # noqa: E402

DATA = ROOT / "data"
LOGS = DATA / "s2_logs"
FDIR = ROOT / "tools" / "families"
SMOKE_PROMPT = (ROOT / "tools" / "prompts" / "s2_smoke.md").read_text()
GEN_CACHE = DATA / "s2_cache" / "smoke_gen.jsonl"
FAM_ORDER = ["docs", "media", "node"]
# PyPI packages that need a system program/library at run time -> family or Debian package
PIP_COMPANION = {"diagrams": "graphviz", "graphviz": "graphviz", "pydot": "graphviz", "pygraphviz": "graphviz",
                 "pdf2image": "docs", "pytesseract": "docs", "weasyprint": "docs", "camelot-py": "docs",
                 "ocrmypdf": "docs", "pypandoc": "docs", "markitdown": "docs", "docx2pdf": "docs",
                 "pydub": "media", "moviepy": "media", "ffmpeg-python": "media", "wand": "media", "soundfile": "media",
                 "librosa": "media", "audioread": "media", "cairosvg": "libcairo2", "python-magic": "libmagic1",
                 "pyzbar": "libzbar0", "pdfkit": "wkhtmltopdf", "imgkit": "wkhtmltopdf", "pyvips": "libvips42",
                 "pycairo": "libcairo2", "cairocffi": "libcairo2", "svglib": "libcairo2", "manim": "media",
                 "pyaudio": "libportaudio2", "pytsk3": None, "rawpy": None}
UNSUP_APT = re.compile(r"^(dotnet|openjdk|default-jdk|default-jre|golang|rustc|cargo|maven|gradle|mono-|kotlin|"
                       r"scala|sbt|swift|flutter|android|jbang)")
FORBID = re.compile(r"\b(?:pip3?|uv|python3?\s+-m\s+pip)\s+(?:install|download)\b|\bnpm\s+(?:i|install|ci|add)\b|"
                    r"\bnpx\s+(?:-y|--yes)\b|\byarn\s+add\b|\bpnpm\s+(?:add|install|i)\b|\bapt(?:-get)?\s|\bcurl\s|"
                    r"\bwget\s|\bgit\s+clone\b|\bsudo\b|rm\s+-rf\s+/(?:\s|$)|\bpip\s+show\b|importlib\.metadata")
NET_ERR = re.compile(r"Connection refused|Name or service not known|Temporary failure in name resolution|"
                     r"\bgetaddrinfo\b|\bENOTFOUND\b|\bEAI_AGAIN\b|Network is unreachable|127\.0\.0\.1:9\b|ProxyError|"
                     r"Failed to establish a new connection|\bENETUNREACH\b|nodename nor servname|"
                     r"Could not resolve host|ECONNREFUSED")
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|examples?|fixtures|node_modules|evals?|assets|templates?|"
                       r"benchmarks?|demo)/|(^|/)(test_[^/]*|[^/]*_test"
                       r"|conftest|setup|__init__)\.py$|\.(test|spec)\.[jt]sx?$|(^|/)(vite|webpack|jest|vitest|"
                       r"eslint|tailwind|postcss|next|babel)\.config\.")


def err_line(text: str) -> str:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    pick = [ln for ln in lines if re.search(r"(Error|Exception|error:|ERR!|not found|No such|denied|Traceback|FAIL)", ln)
            and not ln.startswith(("at ", "File ", "Node.js v"))]
    return ((pick or lines or [""])[-1])[:200]


def safe(uid: str) -> str:
    """File-name form of a uid. GitSkills uids are long (repo + path), so the tail is a hash, not a cut."""
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", uid)
    return s if len(s) <= 140 else s[:128] + "_" + hashlib.sha1(uid.encode()).hexdigest()[:10]


def now() -> str:
    return time.strftime("%F %T")


class Log:
    def __init__(self, uid: str):
        self.path = LOGS / "skills" / f"{safe(uid)}.log"
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def w(self, title: str, body=""):
        if not isinstance(body, str):
            body = json.dumps(body, ensure_ascii=False, indent=1)
        with self.path.open("a") as f:
            f.write(f"===== [{now()}] {title}\n{body}\n")


# ---------------------------------------------------------------------------------------------- families

class Families:
    def __init__(self):
        F = load_families()
        self.res = {f: fam_resolved(F, f) for f in F["families"]}
        self.verified = {f: bool(F["families"][f].get("verified")) for f in F["families"]}
        self.pip = {f: {kb.norm_py(k.split("[")[0]) for k in r["pip"]} for f, r in self.res.items()}
        self.lock = {f: {kb.norm_py(x.split("==")[0]) for x in (r.get("lock") or [])} for f, r in self.res.items()}
        self.apt = {f: set(r["apt"]) for f, r in self.res.items()}
        self.npm = {f: set(r["npm_global"]) for f, r in self.res.items()}

    def owner_of_pip(self, n: str) -> str | None:
        if n in self.pip["py-data"]:
            return "py-data"
        for f in FAM_ORDER:
            if n in self.pip[f]:
                return f
        return None

    def owner_of_apt(self, a: str) -> str | None:
        if a in self.apt["py-data"]:
            return "py-data"
        for f in FAM_ORDER:
            if a in self.apt[f]:
                return f
        return None


# ---------------------------------------------------------------------------------------------- planning

def pick_scripts(spec: dict, limit: int = 3) -> list[dict]:
    c = [s for s in spec["scripts"] if not s["blocked"] and not TEST_PATH.search(s["path"])
         and s["kind"] in {"py", "sh", "js", "ts"} and s.get("size", 0) < 400_000]
    c.sort(key=lambda s: (not s.get("referenced"), -s.get("size", 0)))
    return c[:limit]


async def plan_skill(uid: str, pkg_dir: str, card: dict, ext: dict, reg: Registry, fams: Families) -> dict:
    spec = build_spec(ext, card)
    p = {"uid": uid, "pkg_dir": pkg_dir, "spec": spec, "rejected_pkgs": [], "extra": {"pip": {}, "npm": {}, "apt": {}},
         "fam_set": set(), "targets": [], "notes": []}
    uns = [u for u in spec["unsupported"] if not u.get("weak")]
    for a in spec["apt"]:
        if UNSUP_APT.match(a):
            uns.append({"what": a, "reason": "toolchain_apt", "src": "apt"})
    langs = spec["languages"]
    # node need
    node = bool(spec["npm"]) or any(s["kind"] in {"js", "ts"} for s in pick_scripts(spec, 10)) or \
        any(l in {"javascript", "typescript", "js", "ts", "node", "node.js", "jsx", "tsx"} for l in langs) or \
        "node" in spec["family_needs"]
    for f in spec["family_needs"]:
        if f in {"docs", "media"}:
            p["fam_set"].add(f)
    if node:
        p["fam_set"].add("node")

    fatal = []
    # ---- python packages
    for n, info in spec["py"].items():
        if kb.norm_py(n) in kb.UNSUPPORTED_PY:
            continue
        own = fams.owner_of_pip(n)
        if own:
            if own != "py-data":
                p["fam_set"].add(own)
            continue
        r = await reg.pypi_resolve(n, info.get("spec", ""))
        if r["ok"]:
            p["extra"]["pip"][r["name"]] = r["version"]
            if r.get("spec_relaxed"):
                p["notes"].append(f"pip {n}: spec {info['spec']} relaxed to {r['version']}")
        else:
            srcs = info["src"]
            hard = any(s.startswith(("import:", "req:", "python-m:")) for s in srcs) or "typosquat" in r["reason"]
            p["rejected_pkgs"].append({"kind": "pip", "name": n, "reason": r["reason"], "src": srcs[:4], "fatal": hard})
            if hard:
                fatal.append(f"pip:{n}:{r['reason']}")
    for n in list(p["extra"]["pip"]) + [x for x in spec["py"] if fams.owner_of_pip(x)]:
        comp = PIP_COMPANION.get(n)
        if comp:
            if comp in FAM_ORDER:
                p["fam_set"].add(comp)
            elif comp not in spec["apt"]:
                spec["apt"][comp] = {"src": [f"companion:{n}"]}
    # ---- npm packages
    for n, info in spec["npm"].items():
        if n in fams.npm["node"]:
            continue
        r = await reg.npm_resolve(n, info.get("spec", ""))
        if r["ok"]:
            p["extra"]["npm"][n] = r["version"]
            if r.get("spec_relaxed"):
                p["notes"].append(f"npm {n}: spec {info['spec']} relaxed to {r['version']}")
        else:
            srcs = info["src"]
            hard = any(s in {"package.json", "import"} for s in srcs) or "typosquat" in r["reason"]
            p["rejected_pkgs"].append({"kind": "npm", "name": n, "reason": r["reason"], "src": srcs[:4], "fatal": hard})
            if hard:
                fatal.append(f"npm:{n}:{r['reason']}")
    # ---- apt
    apt_todo = []
    for a in spec["apt"]:
        if UNSUP_APT.match(a) or a in BASE_APT:
            continue
        if a in kb.APT_ALIAS_FAMILY:
            if kb.APT_ALIAS_FAMILY[a] != "py-data":
                p["fam_set"].add(kb.APT_ALIAS_FAMILY[a])
            continue
        own = fams.owner_of_apt(a)
        if own:
            if own != "py-data":
                p["fam_set"].add(own)
            continue
        apt_todo.append(a)
    # CLIs named by S1 that no table knows: a file of the package, else an apt package of that name, else unavailable
    files = {}
    for sc in spec["scripts"]:
        b = sc["path"].rsplit("/", 1)[-1]
        files[b] = sc["path"]
        files[b.rsplit(".", 1)[0]] = sc["path"]
    p["unknown_clis"] = []
    for c, cls in spec["clis"].items():
        if spec["clis_src"].get(c) != "s1" or cls not in {"unknown", "script"}:
            continue
        b = c.rsplit("/", 1)[-1]
        if b in files or b.rsplit(".", 1)[0] in files:
            p.setdefault("force_scripts", []).append(files.get(b) or files.get(b.rsplit(".", 1)[0]))
            continue
        if cls == "script":
            continue
        node_ctx = bool(re.search(r"\b(npm|npx|pnpm|yarn|node|nodejs)\b", read_text(Path(pkg_dir) / "SKILL.md") or ""))
        fb = await reg.cli_fallback(b) if node_ctx and re.fullmatch(r"[a-z0-9@][a-z0-9._/+-]{1,60}", b) else None
        if fb:
            p["extra"][fb["kind"]][fb["name"]] = fb["version"]
            p["notes"].append(f"cli {b} -> {fb['kind']} {fb['name']} (same-name package)")
            p.setdefault("fallback_clis", []).append({"cli": b, **fb})
            continue
        if re.fullmatch(r"[a-z0-9][a-z0-9.+-]{1,40}", b):
            apt_todo.append(b)
        p["unknown_clis"].append(b)
    p["apt_todo"] = apt_todo
    p["uns"] = uns
    p["fatal"] = fatal
    return p


def finalize_plan(p: dict, reg: Registry, fams: Families) -> dict:
    """After apt resolution: decide status or smoke targets."""
    spec = p["spec"]
    p["missing_tools"] = []
    for a in p.pop("apt_todo"):
        r = reg.apt.get(a) or {"ok": False, "reason": "apt_check_failed"}
        if r.get("ok"):
            p["extra"]["apt"][a] = r["version"]
        elif a in p.get("unknown_clis", []):
            p["missing_tools"].append(f"cli:{a}")
        else:
            p["rejected_pkgs"].append({"kind": "apt", "name": a, "reason": r.get("reason"),
                                       "src": spec["apt"][a]["src"][:3], "fatal": False})
    for c in p.get("unknown_clis", []):
        if not re.fullmatch(r"[a-z0-9][a-z0-9.+-]{1,40}", c):
            p["missing_tools"].append(f"cli:{c}")
    fam = "+".join(f for f in FAM_ORDER if f in p["fam_set"]) or "py-data"
    p["family"] = fam
    p["fam_set"] = sorted(p["fam_set"])
    # status decisions
    if p["uns"]:
        p["status"], p["reason"] = "unsupported_runtime", "; ".join(sorted({f"{u['reason']}({u['what']})"
                                                                           for u in p["uns"]}))[:300]
        return p
    if p["fatal"] or p["missing_tools"]:
        # a core tool/package that apt, PyPI and npm do not offer (or only as a rejected name) -> unavailable_tool
        items = p["missing_tools"] + [f for f in p["fatal"]]
        p["status"] = "unavailable_tool"
        p["reason"] = "not in apt/PyPI/npm: " + ", ".join(items)[:300]
        return p
    scripts = pick_scripts(spec)
    for fp in p.get("force_scripts", []):
        if fp and not any(x["path"] == fp for x in scripts):
            sc = next((x for x in spec["scripts"] if x["path"] == fp), None)
            if sc and sc["kind"] in {"py", "sh", "js", "ts"} and not sc["blocked"]:
                scripts.append(sc)
    # targets
    t = []
    for n, v in p["extra"]["pip"].items():
        t.append({"id": f"pip:{n}", "kind": "python_package", "name": n, "version": v})
    for n, v in p["extra"]["npm"].items():
        t.append({"id": f"npm:{n}", "kind": "npm_package", "name": n, "version": v})
    fam_all = set(fams.pip.get("py-data", set()))
    for f in p["fam_set"]:
        fam_all |= fams.pip.get(f, set())
    for n in spec["py"]:
        if n not in fam_all and n not in p["extra"]["pip"] and not any(r["name"] == n for r in p["rejected_pkgs"]) \
                and any(n in fams.lock.get(f, set()) for f in ["py-data"] + p["fam_set"]):
            t.append({"id": f"pip:{n}", "kind": "python_package", "name": n, "version": "family-lock"})
    for c, cls in spec["clis"].items():
        if cls.startswith(("apt:", "pip:", "npm:")):
            pkg = cls.split(":", 1)[1]
            ok = (cls.startswith("apt:") and pkg in p["extra"]["apt"]) or \
                 (cls.startswith("pip:") and (kb.norm_py(pkg) in p["extra"]["pip"] or kb.norm_py(pkg) in fam_all)) or \
                 (cls.startswith("npm:") and (pkg in p["extra"]["npm"] or pkg in fams.npm["node"]))
            if ok and spec["clis_src"].get(c) == "s1" or (ok and cls.startswith("apt:")):
                t.append({"id": f"cli:{c}", "kind": "cli", "name": c, "package": pkg})
    for fb in p.get("fallback_clis", []):
        t.append({"id": f"cli:{fb['cli']}", "kind": "cli", "name": fb["cli"], "package": fb["name"]})
    for a in p["extra"]["apt"]:
        if not any(x.get("package") == a for x in t):
            t.append({"id": f"apt:{a}", "kind": "cli", "name": a, "package": a,
                      "note": "Debian package; test its main executable or library"})
    for s in scripts:
        t.append({"id": f"script:{s['path']}", "kind": "script", "path": s["path"], "lang": s["kind"]})
    # cap the number of package targets (keep scripts)
    pk = [x for x in t if x["kind"] != "script"][:10]
    t = pk + [x for x in t if x["kind"] == "script"]
    p["targets"] = t
    online_py = [n for n in spec["py"] if n in kb.ONLINE_PY]
    other_py = [n for n in spec["py"] if n not in kb.ONLINE_PY]
    nonbase_cli = [c for c, cls in spec["clis"].items() if cls not in {"base", "network"}]
    if (online_py or spec["network_tools"]) and not other_py and not spec["npm"] and not nonbase_cli \
            and not p["extra"]["apt"] and not [s for s in scripts if s["kind"] != "sh"] and not scripts:
        p["status"], p["reason"] = "needs_network", "only online tools: " + ", ".join(online_py + spec["network_tools"])[:200]
        return p
    has_any = spec["py"] or spec["npm"] or spec["apt"] or nonbase_cli or scripts or "node" in p["fam_set"]
    if not has_any:
        p["status"], p["reason"] = "no_deps", "docs only; no packages, CLIs or scripts"
        p["family"] = "none"
        return p
    if not t:
        fv = all(fams.verified.get(f, False) for f in ["py-data"] + p["fam_set"])
        p["status"] = "pass" if fv else "fail_smoke"
        p["reason"] = "family_verified" if fv else "family_not_verified"
        return p
    p["status"] = "smoke"
    return p


# ---------------------------------------------------------------------------------------------- LLM smoke gen

def skill_excerpt(pkg: Path, limit: int = 6000) -> str:
    for n in ("SKILL.md", "skill.md", "Skill.md"):
        t = read_text(pkg / n)
        if t:
            return t if len(t) <= limit else t[:int(limit * 0.8)] + "\n[...]\n" + t[-int(limit * 0.2):]
    return "(no SKILL.md)"


def script_info(pkg: Path, rel: str, kind: str, skill_md: str) -> str:
    src = read_text(pkg / rel) or ""
    lines = {"py": py_extract, "sh": sh_extract, "js": js_extract, "ts": js_extract}[kind](src)
    head = "\n".join(src.splitlines()[:25])
    mentions = [ln.strip()[:220] for ln in skill_md.splitlines() if rel.rsplit("/", 1)[-1] in ln][:8]
    out = f"--- script {rel} ({len(src)} chars)\nstatic: " + "\n".join(lines)[:2200]
    out += "\nfirst lines:\n" + head[:1500]
    if mentions:
        out += "\nSKILL.md mentions:\n" + "\n".join(mentions)
    return out


def env_text(p: dict, fams: Families) -> str:
    fam = p["family"]
    lines = [f"family: {fam}. Preinstalled Python packages: " +
             ", ".join(sorted(fams.pip["py-data"] | set().union(*[fams.pip[f] for f in p["fam_set"]] or [set()])))]
    apt = set(fams.apt["py-data"]).union(*[fams.apt[f] for f in p["fam_set"]] or [set()])
    lines.append("Preinstalled Debian packages: " + ", ".join(sorted(apt)))
    if "node" in p["fam_set"]:
        lines.append("Node.js v22 with global typescript (tsc) and tsx.")
    if p["extra"]["pip"]:
        lines.append("Extra PyPI packages (venv): " + ", ".join(f"{k}=={v}" for k, v in p["extra"]["pip"].items()))
    if p["extra"]["npm"]:
        lines.append("Extra npm packages ($W/node_modules): " + ", ".join(f"{k}@{v}" for k, v in p["extra"]["npm"].items()))
    if p["extra"]["apt"]:
        lines.append("Extra Debian packages: " + ", ".join(p["extra"]["apt"]))
    return "\n".join(lines)


def build_prompt(p: dict, fams: Families) -> str:
    pkg = Path(p["pkg_dir"])
    smd = skill_excerpt(pkg)
    parts = [f"Skill uid: {p['uid']}", "=== SKILL.md excerpt ===", smd, "=== Environment ===", env_text(p, fams)]
    sc = [t for t in p["targets"] if t["kind"] == "script"]
    if sc:
        full = read_text(pkg / "SKILL.md") or smd
        parts.append("=== Scripts ===")
        for t in sc:
            parts.append(script_info(pkg, t["path"], t["lang"], full))
    parts.append("=== TARGETS ===")
    for t in p["targets"]:
        parts.append(json.dumps({k: v for k, v in t.items()}, ensure_ascii=False))
    parts.append("Write the JSON now, one check per target.")
    return "\n".join(parts)


_PY_PARSER = re.compile(r"\bargparse\b[\s\S]*\bparse_args\s*\(|@click\.(command|group)|\btyper\.Typer\s*\(|"
                        r"@app\.command")
_JS_PARSER = re.compile(r"""require\(['"](commander|yargs)['"]\)|from\s+['"](commander|yargs)['"]|\bparseArgs\s*\(""")


def deterministic_checks(p: dict) -> dict:
    """Scripts that define a real CLI parser (argparse/click/typer, commander/yargs/parseArgs) get a fixed
    `--help` check (rule: skill scripts may be checked with --help) instead of an LLM-written one."""
    out = {}
    for t in p["targets"]:
        if t["kind"] != "script":
            continue
        src = read_text(Path(p["pkg_dir"]) / t["path"]) or ""
        path = '"$SKILL_DIR/' + t["path"].replace('"', '') + '"'
        if t["lang"] == "py" and _PY_PARSER.search(src) and "__main__" in src:
            out[t["id"]] = (f"python3 {path} --help > help.txt 2>&1 || {{ cat help.txt; exit 1; }}\n"
                            "grep -qi 'usage' help.txt || { cat help.txt; exit 1; }")
        elif t["lang"] in {"js", "ts"} and _JS_PARSER.search(src):
            runner = "node" if t["lang"] == "js" else "tsx"
            out[t["id"]] = (f"{runner} {path} --help > help.txt 2>&1 || {{ cat help.txt; exit 1; }}\n"
                            "grep -qiE 'usage|options' help.txt || { cat help.txt; exit 1; }")
    return out


_CALL = re.compile(r"([A-Za-z_][\w.]*)\s*\(")
_NOT_CALL = {"require", "import", "print", "console.log", "console.error", "process.exit", "exit", "sys.exit", "len",
             "str", "int", "float", "type", "typeof", "isinstance", "hasattr", "getattr", "callable", "assert", "dir",
             "repr", "bool", "list", "dict", "set", "tuple", "Object.keys", "if", "for", "while", "function",
             "__import__", "importlib.import_module", "open", "range", "JSON.stringify", "String", "Number", "Array.isArray"}


def _has_real_call(lines: list[str]) -> bool:
    for ln in lines:
        for m in _CALL.finditer(ln):
            if m.group(1) not in _NOT_CALL and not m.group(1).startswith(("console.", "sys.", "os.", "process.")):
                return True
    return False


def screen_check(t: dict, cmd: str) -> str | None:
    """Static sanity check. Returns a rejection reason or None."""
    if not cmd or not cmd.strip():
        return "empty"
    if len(cmd) > 6000:
        return "too_long"
    if FORBID.search(cmd):
        return "forbidden:" + FORBID.search(cmd).group(0)[:30]
    body = [ln for ln in cmd.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    stripped = [re.sub(r"^\s*cd\s+\S+\s*&&\s*", "", ln) for ln in body]
    meaningful = [ln for ln in stripped if not re.match(r"\s*(import\s+[\w.,\s]+$|from\s+\S+\s+import\s|print\(|echo\s|"
                                                        r"set\s+-|cd\s+\S+\s*$|mkdir\s|"
                                                        r"(const|let|var)\s+[\w{}\s,]+=\s*require\([^)]*\);?\s*$|"
                                                        r"import\s.*\sfrom\s+['\"][^'\"]+['\"];?\s*$)", ln)]
    if t["kind"] in {"python_package", "npm_package"}:
        if not _has_real_call(meaningful):
            return "no_function_call"
        if re.search(r"__version__|\.version\b", cmd) and len(meaningful) <= 2:
            return "version_only"
    if t["kind"] == "cli":
        name = t["name"]
        if re.fullmatch(r"\s*(which|command -v|type)\s+\S+\s*", "\n".join(body)):
            return "which_only"
        uses = [ln for ln in body if re.search(rf"(^|[\s/|;&(]){re.escape(name)}\b", ln)] if name != t.get("package") \
            else body
        if uses and all(re.search(r"\s(--version|-V|-v|--help|-h|version)\s*($|[|;&>])", ln) for ln in uses):
            return "version_or_help_only"
    if t["kind"] == "script":
        base = t["path"].rsplit("/", 1)[-1]
        stem = base.rsplit(".", 1)[0]
        imported = re.search(rf"(^|\n|;)\s*(from\s+[\w.]*\b{re.escape(stem)}\s+import|import\s+[\w.]*\b{re.escape(stem)}\b)"
                             rf"|require\([^)]*{re.escape(stem)}|import\([^)]*{re.escape(stem)}", cmd)
        if base not in cmd and not imported:
            return "script_not_invoked"
    return None


async def gen_smoke(p: dict, fams: Families, chat: Chat, sem: asyncio.Semaphore, log: Log) -> dict:
    key = hashlib.sha1(json.dumps([p["uid"], p["targets"], p["family"], p["extra"]], sort_keys=True).encode()).hexdigest()[:16]
    cached = GEN_CACHE_MAP.get(key)
    if cached:
        log.w("smoke gen (cached)", cached)
        return cached
    user = build_prompt(p, fams)
    msgs = [{"role": "system", "content": SMOKE_PROMPT}, {"role": "user", "content": user}]
    out = {"checks": {}, "rejected": [], "core_online": False, "core_online_reason": "", "attempts": 0, "tokens": 0}
    tids = {t["id"]: t for t in p["targets"]}
    for attempt in range(2):
        out["attempts"] = attempt + 1
        async with sem:
            text, meta = await chat.complete(msgs, thinking=False, max_tokens=4000)
        out["tokens"] += ((meta.get("usage") or {}).get("completion_tokens") or 0)
        try:
            obj = parse_json(text)
        except ValueError:
            msgs = msgs[:2] + [{"role": "assistant", "content": text[:4000]},
                               {"role": "user", "content": "That was not valid JSON. Return only the JSON object."}]
            continue
        out["core_online"] = bool(obj.get("core_online"))
        out["core_online_reason"] = str(obj.get("core_online_reason") or "")[:200]
        problems = []
        for c in obj.get("checks") or []:
            if not isinstance(c, dict):
                continue
            tid, cmd = str(c.get("target") or ""), str(c.get("cmd") or "")
            if tid not in tids or tid in out["checks"]:
                continue
            why = screen_check(tids[tid], cmd)
            if why:
                out["rejected"].append({"target": tid, "why": why, "cmd": cmd[:500]})
                problems.append(f"{tid}: rejected ({why})")
            else:
                out["checks"][tid] = cmd
        missing = [x for x in tids if x not in out["checks"]]
        if not missing:
            break
        problems += [f"{m}: missing" for m in missing if not any(m in pr for pr in problems)]
        msgs = msgs[:2] + [{"role": "assistant", "content": text[:6000]},
                           {"role": "user", "content": "Some checks are missing or were rejected by the static screen:\n"
                            + "\n".join(problems) + "\nReturn the full JSON again with valid checks for ALL targets."}]
    log.w("smoke gen", out)
    rec = {"key": key, **out}
    GEN_CACHE_MAP[key] = rec
    with GEN_CACHE.open("a") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


GEN_CACHE_MAP: dict = {}

REPAIR = """Some smoke checks failed when run (offline). For each failed check decide:
- "test_bug": the check itself is wrong (wrong API/flag usage, wrong assertion, missing input file, wrong interpreter or
  path, a usage message on stderr with non-zero exit) -> give a corrected cmd that follows all the original rules.
- "real_failure": the package/tool/script itself is broken (import error of the installed package, missing system
  library, crash on valid usage, missing dependency, needs network or credentials at its core).
Return only JSON in this form (cmd empty for real_failure):
{"checks": [{"target": "<target id>", "verdict": "test_bug|real_failure", "cmd": "<corrected bash>", "reason": "<short>"}]}

Failed checks:
"""


def script_sources(p: dict, fails: list[dict], limit: int = 6000) -> str:
    out = []
    for f in fails:
        if f["target"].startswith("script:"):
            rel = f["target"][7:]
            src = read_text(Path(p["pkg_dir"]) / rel) or ""
            out.append(f"--- source of {rel} (first {limit} chars)\n" + src[:limit])
    return "\n".join(out)


async def repair(p, fails: list[dict], chat: Chat, sem: asyncio.Semaphore, log: Log, rnd: int = 1) -> dict:
    srcs = script_sources(p, fails)
    user = build_prompt(p, FAMS) + ("\n\n=== Script sources ===\n" + srcs if srcs else "") + "\n\n" + REPAIR + "\n".join(
        json.dumps({"target": f["target"], "cmd": f["cmd"][:2500], "rc": f["rc"], "stdout_tail": f["out"][-1200:],
                    "stderr_tail": f["err"][-1800:]}, ensure_ascii=False) for f in fails)
    msgs = [{"role": "system", "content": SMOKE_PROMPT}, {"role": "user", "content": user}]
    async with sem:
        text, meta = await chat.complete(msgs, thinking=(rnd >= 2), max_tokens=16000 if rnd >= 2 else 5000)
    try:
        obj = parse_json(text)
    except ValueError:
        log.w(f"repair {rnd} unparseable", text[-2000:])
        return {}
    tids = {t["id"]: t for t in p["targets"]}
    res = {}
    items = obj.get("checks") or obj.get("fixes") or []
    if not items:
        log.w("repair empty", text[-2000:])
    for f in items:
        if not isinstance(f, dict) or f.get("target") not in tids:
            continue
        v = f.get("verdict")
        cmd = str(f.get("cmd") or "")
        if v == "test_bug":
            why = screen_check(tids[f["target"]], cmd)
            if why:
                res[f["target"]] = {"verdict": "rejected_fix", "why": why, "reason": f.get("reason")}
                continue
        res[f["target"]] = {"verdict": v, "cmd": cmd, "reason": str(f.get("reason") or "")[:300]}
    log.w(f"repair {rnd}", res)
    return res


# ---------------------------------------------------------------------------------------------- pod work

RUNNER = r'''import json, os, subprocess, sys, time
W = sys.argv[1]; ids = json.load(open(os.path.join(W, "checks", "index.json")))
env = dict(os.environ)
env["W"] = W; env["SKILL_DIR"] = os.path.join(W, "skill")
pre = [os.path.join(W, "venv", "bin"), os.path.join(W, "node_modules", ".bin")]
env["PATH"] = ":".join([d for d in pre if os.path.isdir(d)] + [env.get("PATH", "")])
if os.path.isdir(os.path.join(W, "venv")): env["VIRTUAL_ENV"] = os.path.join(W, "venv")
env["NODE_PATH"] = os.path.join(W, "node_modules"); env["MPLBACKEND"] = "Agg"; env["PYTHONDONTWRITEBYTECODE"] = "1"
for i, tid in ids:
    t = time.time()
    try:
        r = subprocess.run(["bash", "-e", os.path.join(W, "checks", f"{i}.sh")], cwd=os.path.join(W, "tmp"), env=env,
                           capture_output=True, text=True, timeout=90, errors="replace")
        rc, out, err = r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired as e:
        rc, out, err = 124, (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or ""), "TIMEOUT 90s"
    print(json.dumps({"i": i, "target": tid, "rc": rc, "sec": round(time.time() - t, 2), "out": out[-3000:], "err": err[-3000:]}), flush=True)
'''


def install_script(p: dict, w: str) -> str:
    lines = ["set -uo pipefail", f"W={w}", "mkdir -p $W/tmp $W/checks", "export PIP_DISABLE_PIP_VERSION_CHECK=1 "
             "PIP_ROOT_USER_ACTION=ignore DEBIAN_FRONTEND=noninteractive", "fail(){ echo \"INSTALL_FAIL: $1\"; exit 1; }"]
    apt = p["extra"]["apt"]
    if apt:
        lines.append("[ -f /tmp/.apt_updated ] || { apt-get update -qq >/dev/null 2>&1 && touch /tmp/.apt_updated; }")
        lines.append("apt-get install -y -qq --no-install-recommends " + " ".join(apt) +
                     " > $W/apt.log 2>&1 || { tail -20 $W/apt.log; fail apt; }")
    pins = [f"{k}=={v}" for k, v in p["extra"]["pip"].items()]
    if pins:
        names = " ".join(p["extra"]["pip"])
        lines.append("python3 -m venv --system-site-packages $W/venv || fail venv")
        lines.append("$W/venv/bin/python -m pip install -q --no-cache-dir " + " ".join(f"'{x}'" for x in pins) +
                     " > $W/pip.log 2>&1 || { echo PIN_FALLBACK; tail -5 $W/pip.log; $W/venv/bin/python -m pip install -q "
                     "--no-cache-dir " + names + " > $W/pip2.log 2>&1 || { tail -25 $W/pip2.log; fail pip; }; }")
        lines.append("$W/venv/bin/python -m pip check > $W/pipcheck.log 2>&1 || { echo PIP_CHECK_WARN; tail -5 $W/pipcheck.log; }")
    npm = [f"{k}@{v}" for k, v in p["extra"]["npm"].items()]
    if npm:
        lines.append("cd $W && printf '{\"name\":\"s2-skill\",\"version\":\"0.0.0\",\"private\":true}' > package.json")
        lines.append("npm install --no-audit --no-fund --loglevel=error " + " ".join(f"'{x}'" for x in npm) +
                     " > $W/npm.log 2>&1 || { echo NPM_RETRY_LEGACY_PEER; npm install --no-audit --no-fund --loglevel=error "
                     "--legacy-peer-deps " + " ".join(f"'{x}'" for x in npm) + " > $W/npm2.log 2>&1 || "
                     "{ tail -25 $W/npm2.log; fail npm; }; }")
    lines.append("echo INSTALL_OK")
    return "\n".join(lines) + "\n"


async def retry_io(fn, *args, attempts: int = 3):
    """exec streams occasionally fail; file copies are idempotent, so retry them."""
    for k in range(attempts):
        try:
            return await asyncio.to_thread(fn, *args)
        except PodError:
            if k == attempts - 1:
                raise
            await asyncio.sleep(3 + 3 * k)


class Runner:
    def __init__(self, a):
        self.a = a
        self.chat = Chat(timeout=900, retries=6)
        # separate pools so repairs (a pod slot is waiting) never queue behind the backlog of new generations
        self.llm_sem = asyncio.Semaphore(max(1, a.llm // 2))
        self.repair_sem = asyncio.Semaphore(a.llm - max(1, a.llm // 2))
        self.reg = Registry()
        self.out = Path(a.out)
        self.done: set[str] = set()
        if self.out.exists():
            last = {}
            for ln in self.out.open():
                try:
                    last[json.loads(ln)["uid"]] = ln if ln.endswith("\n") else ln + "\n"
                except Exception:  # noqa: BLE001
                    pass
            n_lines = sum(1 for _ in self.out.open())
            if n_lines != len(last):           # compact duplicates (e.g. two runs overlapped): keep the last record
                tmp = self.out.with_suffix(".tmp")
                tmp.write_text("".join(last.values()))
                tmp.replace(self.out)
            self.done = set(last)
        (LOGS / "run.pid").write_text(str(__import__("os").getpid()))
        self.inflight: set[str] = set()
        self.queues: dict[str, list] = defaultdict(list)
        self.wlock = asyncio.Lock()
        self.stats = defaultdict(int)
        self.t0 = time.time()
        self.gen_tasks: set = set()
        self.pod_running = 0
        self.no_more = False

    async def write(self, p: dict, status: str, reason: str, smoke: dict | None = None, extra: dict | None = None):
        spec = p["spec"]
        env_spec = {"py": {k: v["src"][:4] for k, v in spec["py"].items()},
                    "npm": {k: v["src"][:4] for k, v in spec["npm"].items()},
                    "apt": {k: v["src"][:3] for k, v in spec["apt"].items()},
                    "clis": spec["clis"], "languages": spec["languages"], "unsupported": spec["unsupported"],
                    "network_tools": spec["network_tools"], "unresolved": spec["unresolved"],
                    "rejected_installs": spec["rejected"][:10], "scripts": [s["path"] for s in spec["scripts"]][:30],
                    "data_assets": spec["data_assets"], "offline_core": spec["offline_core"]}
        rec = {"uid": p["uid"], "source": p.get("source", "gitskills"),
               "pkg_dir": os.path.relpath(p["pkg_dir"], ROOT),
               "env_spec": env_spec, "family": p.get("family"), "family_scripts": [] if p.get("family") == "none" else
               [f"tools/families/{f}.sh" for f in (list(p.get("fam_set") or []) or ["py-data"])],
               "packages": p["extra"], "rejected_pkgs": p["rejected_pkgs"], "exec_status": status, "reason": reason,
               "notes": p.get("notes", []), "smoke": smoke, "log": str(Log(p["uid"]).path.relative_to(ROOT)),
               "t": now(), **(extra or {})}
        async with self.wlock:
            with self.out.open("a") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            self.done.add(p["uid"])
            self.inflight.discard(p["uid"])
            self.stats[status] += 1
            if status == "pass":
                self.stats["pass:" + reason.split(";")[0]] += 1
        Log(p["uid"]).w(f"RESULT {status}", {"reason": reason, "smoke": smoke})

    # ------------------------------------------------------------------ input
    def load_items(self) -> list[dict]:
        pools = {r["uid"]: {"pkg_dir": r["skill_dir"], "source": r.get("source") or "gitskills"}
                 for r in load_pool(self.a.pool, self.a.after)}
        items = []
        cards_path = Path(self.a.cards)
        if not cards_path.exists():
            return items
        for ln in cards_path.open():
            try:
                c = json.loads(ln)
            except Exception:  # noqa: BLE001
                continue
            if not c.get("keep") or c["uid"] not in pools:
                continue
            if c["uid"] in self.done or c["uid"] in self.inflight:
                continue
            items.append({"uid": c["uid"], "card": c, **pools[c["uid"]]})
        # dedupe (cards may repeat on reruns)
        seen, out = set(), []
        for it in items:
            if it["uid"] not in seen:
                seen.add(it["uid"])
                out.append(it)
        return out

    def s1_complete(self) -> bool:
        """--follow keeps polling the S1 cards until data/S1_DONE exists (touch it when S1 has finished)."""
        return (DATA / "S1_DONE").exists()

    # ------------------------------------------------------------------ planning wave
    async def plan_wave(self, items: list[dict]):
        exts = {}
        cache = {}
        cp = DATA / "s2_cache" / "extract_pool.jsonl"
        if cp.exists() and not getattr(self, "_extract_cache", None):
            for ln in cp.open():
                r = json.loads(ln)
                cache[r["uid"]] = r
            self._extract_cache = cache
        cache = getattr(self, "_extract_cache", {}) or {}
        for it in items:
            e = cache.get(it["uid"])
            if e is None or "error" in e and "skill_md" not in e:
                e = await asyncio.to_thread(extract, it["pkg_dir"])
            exts[it["uid"]] = e
            self.inflight.add(it["uid"])
        plans = []
        for chunk in [items[i:i + 64] for i in range(0, len(items), 64)]:
            res = await asyncio.gather(*(plan_skill(it["uid"], it["pkg_dir"], it["card"], exts[it["uid"]], self.reg, FAMS)
                                         for it in chunk), return_exceptions=True)
            for it, r in zip(chunk, res):
                if isinstance(r, Exception):
                    Log(it["uid"]).w("plan error", "".join(traceback.format_exception(r))[-3000:])
                    self.inflight.discard(it["uid"])
                    self.stats["plan_error"] += 1
                    continue
                r["source"] = it["source"]
                plans.append(r)
        apt_names = sorted({a for p in plans for a in p["apt_todo"]})
        if apt_names:
            await asyncio.to_thread(self.reg.apt_resolve, apt_names)
        self.reg.flush()
        for p in plans:
            finalize_plan(p, self.reg, FAMS)
            log = Log(p["uid"])
            log.w("plan", {k: p[k] for k in ("family", "fam_set", "extra", "rejected_pkgs", "targets", "status",
                                             "notes") if k in p} | {"reason": p.get("reason")})
            if p["status"] != "smoke":
                await self.write(p, p["status"], p["reason"])
            else:
                tk = asyncio.create_task(self.gen_and_queue(p))
                self.gen_tasks.add(tk)
                tk.add_done_callback(self.gen_tasks.discard)

    async def gen_and_queue(self, p: dict):
        log = Log(p["uid"])
        det = deterministic_checks(p)
        rest = [t for t in p["targets"] if t["id"] not in det]
        try:
            if rest:
                q = dict(p)
                q["targets"] = rest
                g = await gen_smoke(q, FAMS, self.chat, self.llm_sem, log)
            else:
                g = {"checks": {}, "rejected": [], "core_online": False, "core_online_reason": "", "attempts": 0,
                     "tokens": 0}
        except Exception as e:  # noqa: BLE001
            log.w("gen error", repr(e)[:1000])
            self.inflight.discard(p["uid"])
            self.stats["gen_error"] += 1
            return
        if det:
            g = {**g, "checks": {**det, **g["checks"]}, "deterministic": sorted(det)}
            log.w("deterministic checks (CLI parser found -> --help)", det)
            self.stats["det_checks"] += len(det)
        p["gen"] = g
        if not g["checks"]:
            await self.write(p, "fail_smoke", "no valid smoke check generated",
                             {"n_checks": 0, "rejected": g["rejected"][:5]})
            return
        p["q_t"] = time.time()
        self.queues[p["family"]].append(p)

    # ------------------------------------------------------------------ pod batches
    def take_batch(self) -> tuple[str, list] | None:
        best = None
        for fam, q in self.queues.items():
            if not q:
                continue
            full = len(q) >= self.a.batch
            # partial batch: nothing more is being generated, or the oldest item waited > 10 min
            flush = not self.gen_tasks or self.no_more_gen() or \
                (time.time() - min(p.get("q_t", time.time()) for p in q) > 600)
            if full or flush:
                if best is None or len(q) > len(self.queues[best]):
                    best = fam
        if best is None:
            return None
        q = self.queues[best]
        # skills without extra apt first (apt installs are global inside the pod)
        q.sort(key=lambda p: bool(p["extra"]["apt"]))
        batch, self.queues[best] = q[:self.a.batch], q[self.a.batch:]
        return best, batch

    def no_more_gen(self) -> bool:
        return self.no_more and not self.gen_tasks

    async def pod_worker(self, wid: int):
        while True:
            tb = self.take_batch()
            if tb is None:
                if self.finished():
                    return
                await asyncio.sleep(3 + random.random() * 2)
                continue
            fam, batch = tb
            self.pod_running += 1
            try:
                await self.run_batch(wid, fam, batch)
            except Exception as e:  # noqa: BLE001
                tb_txt = "".join(traceback.format_exception(e))[-3000:]
                print(f"[{now()}] worker {wid} batch error {fam}: {tb_txt}", flush=True)
                for p in batch:
                    if p["uid"] not in self.done:
                        p.setdefault("pod_errors", 0)
                        p["pod_errors"] += 1
                        if p["pod_errors"] >= 2:
                            await self.write(p, "fail_install", f"pod error: {repr(e)[:200]}")
                        else:
                            self.queues[fam].append(p)
            finally:
                self.pod_running -= 1

    def finished(self) -> bool:
        return self.no_more_gen() and not any(self.queues.values())

    async def run_batch(self, wid: int, fam: str, batch: list):
        fams = fam.split("+")
        # prebuilt family image (built on first use); the family scripts below are then a no-op (marker file)
        image = await asyncio.to_thread(images.ensure, fam)
        t0 = time.time()
        pod = await asyncio.to_thread(Pod.create, f"s2-{wid}-{fams[0]}", image=image, cpu=self.a.cpu,
                                      memory=self.a.memory, labels={"syn-job": "s2"}, deadline=7200,
                                      slot_timeout=7200)
        try:
            print(f"[{now()}] worker {wid}: pod {pod.name} fam={fam} n={len(batch)} start={time.time() - t0:.0f}s",
                  flush=True)
            for f in fams:
                await retry_io(pod.put, str(FDIR / f"{f}.sh"), f"/opt/fam/{f}.sh")
            await retry_io(pod.put_bytes, RUNNER, "/opt/fam/runner.py")
            tf = time.time()
            for f in fams:
                r = await asyncio.to_thread(pod.exec, f"bash /opt/fam/{f}.sh", timeout=1800, attempts=1)
                if r.rc != 0:
                    raise RuntimeError(f"family {f} install failed rc={r.rc}: {(r.stdout + r.stderr)[-500:]}")
            fam_sec = round(time.time() - tf, 1)
            self.stats["fam_install_runs"] += 1
            self.stats["fam_install_sec"] += fam_sec
            psem = asyncio.Semaphore(self.a.per_pod)
            apt_lock = asyncio.Lock()

            async def one(i, p):
                if p["uid"] in self.done:
                    return
                async with psem:
                    try:
                        await self.run_skill(pod, i, p, fam_sec, apt_lock)
                    except Exception as e:  # noqa: BLE001
                        Log(p["uid"]).w("skill error", "".join(traceback.format_exception(e))[-3000:])
                        p["pod_errors"] = p.get("pod_errors", 0) + 1
                        if p["pod_errors"] >= 2:
                            await self.write(p, "fail_install", f"runner error: {repr(e)[:200]}")
                        else:
                            self.queues[fam].append(p)
            await asyncio.gather(*(one(i, p) for i, p in enumerate(batch)))
        finally:
            await asyncio.to_thread(pod.delete)
            print(f"[{now()}] worker {wid}: pod done fam={fam} {time.time() - t0:.0f}s  stats={dict(self.stats)}",
                  flush=True)

    async def run_skill(self, pod: Pod, i: int, p: dict, fam_sec: float, apt_lock: asyncio.Lock):
        log = Log(p["uid"])
        w = f"/w/{i}"
        await asyncio.to_thread(pod.exec, f"rm -rf {w}; mkdir -p {w}/skill {w}/tmp {w}/checks", timeout=60)
        await retry_io(pod.put, p["pkg_dir"], f"{w}/skill")
        await asyncio.to_thread(pod.exec, f"rm -f {w}/skill/_meta.json {w}/skill/skill-card.md", timeout=30)
        if p["extra"]["apt"]:
            async with apt_lock:
                t = time.time()
                inst = await asyncio.to_thread(pod.exec, install_script(p, w), timeout=1200)
        else:
            t = time.time()
            inst = await asyncio.to_thread(pod.exec, install_script(p, w), timeout=1200)
        install_sec = round(time.time() - t, 1)
        log.w(f"install rc={inst.rc} {install_sec}s", (inst.stdout + "\n" + inst.stderr)[-6000:])
        notes = []
        if "PIN_FALLBACK" in inst.stdout:
            notes.append("pip pins failed; installed latest")
        if "NPM_RETRY_LEGACY_PEER" in inst.stdout:
            notes.append("npm --legacy-peer-deps")
        if inst.rc != 0 or "INSTALL_OK" not in inst.stdout:
            m = re.search(r"INSTALL_FAIL: (\w+)", inst.stdout)
            p["notes"] = p.get("notes", []) + notes
            tail = (inst.stdout + inst.stderr)[-300:].replace("\n", " | ")
            st = "needs_network" if False else "fail_install"
            await self.write(p, st, f"{m.group(1) if m else 'install'} failed: {tail}",
                             extra={"install_sec": install_sec, "family_install_sec": fam_sec})
            return
        checks = dict(p["gen"]["checks"])
        results = await self.exec_checks(pod, w, checks)
        log.w("checks run 1", results)
        fails = [r for r in results.values() if r["rc"] != 0]
        repaired = {}
        for rnd in (1, 2):
            if not fails:
                break
            fx = await repair(p, [{**f, "cmd": checks[f["target"]]} for f in fails], self.chat, self.repair_sem, log, rnd)
            to_rerun = {tid: v["cmd"] for tid, v in fx.items() if v.get("verdict") == "test_bug" and v.get("cmd")}
            repaired.update({tid: v.get("verdict") for tid, v in fx.items()})
            if not to_rerun:
                break
            r2 = await self.exec_checks(pod, w, to_rerun)
            log.w(f"checks run {rnd + 1} (repaired)", r2)
            for tid, r in r2.items():
                r["repaired"] = True
                results[tid] = r
                checks[tid] = to_rerun[tid]
            fails = [r for r in results.values() if r["rc"] != 0]
        n = len(results)
        smoke = {"n_checks": n, "n_pass": n - len(fails), "repaired": sum(1 for r in results.values() if r.get("repaired")),
                 "checks": [{"target": tid, "ok": r["rc"] == 0, "rc": r["rc"], "sec": r["sec"],
                             "repaired": bool(r.get("repaired"))} for tid, r in results.items()],
                 "untested": [t["id"] for t in p["targets"] if t["id"] not in results],
                 "core_online": p["gen"]["core_online"], "core_online_reason": p["gen"]["core_online_reason"],
                 "llm_verdicts": repaired, "cmds": {tid: checks[tid][:3000] for tid in results}}
        p["notes"] = p.get("notes", []) + notes
        extra = {"install_sec": install_sec, "family_install_sec": fam_sec}
        offline_core = p["spec"].get("offline_core")
        if fails:
            net = [f["target"] for f in fails if NET_ERR.search(f["err"] + f["out"])]
            if net and len(net) == len(fails):
                await self.write(p, "needs_network", "offline smoke failed with network errors: " + ", ".join(net)[:200],
                                 smoke, extra)
            else:
                f0 = fails[0]
                msg = err_line(f0["err"] + "\n" + f0["out"])
                await self.write(p, "fail_smoke", f"{len(fails)}/{n} checks failed; {f0['target']}: {msg}", smoke, extra)
            return
        if p["gen"]["core_online"] and offline_core == "partial":
            await self.write(p, "needs_network", "core is an online API: " + p["gen"]["core_online_reason"], smoke, extra)
            return
        await self.write(p, "pass", f"smoke {n}/{n}" + (" (repaired)" if smoke["repaired"] else ""), smoke, extra)

    async def exec_checks(self, pod: Pod, w: str, checks: dict) -> dict:
        idx = list(enumerate(checks))
        files = {f"{w}/checks/{i}.sh": checks[tid] + "\n" for i, tid in idx}
        files[f"{w}/checks/index.json"] = json.dumps([[i, tid] for i, tid in idx])
        for path, body in files.items():
            await retry_io(pod.put_bytes, body, path)
        r = await asyncio.to_thread(pod.exec, f"python3 /opt/fam/runner.py {w}", timeout=90 * len(idx) + 120,
                                    offline=True)
        res = {}
        for ln in r.stdout.splitlines():
            try:
                o = json.loads(ln)
                res[o["target"]] = o
            except Exception:  # noqa: BLE001
                pass
        for i, tid in idx:
            if tid not in res:
                res[tid] = {"i": i, "target": tid, "rc": -1, "sec": 0, "out": r.stdout[-500:],
                            "err": ("runner did not report; " + r.stderr[-1500:])}
        return res

    # ------------------------------------------------------------------ main loop
    async def main(self):
        global FAMS
        from concurrent.futures import ThreadPoolExecutor
        # container I/O (docker exec) runs in threads; the default pool (32) serialized hundreds of concurrent skill steps
        asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=self.a.threads))
        FAMS = Families()
        import tools.pod as _podmod
        _podmod._install_handlers()   # from the main thread, so SIGTERM/SIGHUP delete our pods (Pod.create runs in threads)
        if GEN_CACHE.exists():
            for ln in GEN_CACHE.open():
                try:
                    r = json.loads(ln)
                    GEN_CACHE_MAP[r["key"]] = r
                except Exception:  # noqa: BLE001
                    pass
        workers = [asyncio.create_task(self.pod_worker(i)) for i in range(self.a.pods)]
        n_items = 0
        attempts: dict[str, int] = defaultdict(int)

        def pending() -> list[dict]:
            return [it for it in self.load_items() if attempts[it["uid"]] < 3]

        while True:
            items = pending()
            if self.a.limit:
                items = items[:max(0, self.a.limit - n_items)]
            if items:
                n_items += len(items)
                for it in items:
                    attempts[it["uid"]] += 1
                print(f"[{now()}] planning {len(items)} new kept skills (done={len(self.done)})", flush=True)
                for k in range(0, len(items), 400):
                    await self.plan_wave(items[k:k + 400])
            s1_done = self.s1_complete()
            idle = not self.gen_tasks and not any(self.queues.values()) and self.pod_running == 0
            if self.a.limit and n_items >= self.a.limit:
                break
            if (not self.a.follow or s1_done) and idle and not pending():
                break
            print(f"[{now()}] status {dict(self.stats)} queues={ {k: len(v) for k, v in self.queues.items()} } "
                  f"gen={len(self.gen_tasks)} pods={self.pod_running} done={len(self.done)} "
                  f"{time.time() - self.t0:.0f}s", flush=True)
            await asyncio.sleep(self.a.poll if (self.a.follow and not s1_done) else 30)
        self.no_more = True
        while self.gen_tasks:
            await asyncio.sleep(5)
        await asyncio.gather(*workers)
        await self.reg.close()
        await self.chat.close()
        print(f"[{now()}] FINISHED stats={dict(self.stats)} {time.time() - self.t0:.0f}s", flush=True)
        left = self.load_items()
        if self.a.follow and self.s1_complete() and not self.a.limit:
            if left:
                print(f"[{now()}] NOT writing S2_DONE: {len(left)} kept skills without a result "
                      f"(failed 3 attempts): {[x['uid'] for x in left[:10]]}", flush=True)
            else:
                (DATA / "S2_DONE").write_text(now() + "\n")


FAMS: Families | None = None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cards", default=str(DATA / "s1_cards.jsonl"))
    ap.add_argument("--pool", default=str(POOL))
    ap.add_argument("--after", action="append", default=[], help="gate file (repeatable); see tools/poolio.py")
    ap.add_argument("--out", default=str(DATA / "s2_exec.jsonl"))
    ap.add_argument("--pods", type=int, default=MAX_PODS, help="containers running at once (<= SPX_MAX_CONTAINERS)")
    ap.add_argument("--cpu", type=float, default=2)
    ap.add_argument("--memory", default="4Gi")
    ap.add_argument("--llm", type=int, default=24)
    ap.add_argument("--batch", type=int, default=1, help="skills per container; keep 1 (the network switch is per container)")
    ap.add_argument("--threads", type=int, default=160)
    ap.add_argument("--per-pod", type=int, default=1, help="skills processed concurrently inside one container")
    ap.add_argument("--poll", type=int, default=120)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--follow", action="store_true")
    ap.add_argument("--no-security-gate", action="store_true", help="run without a security gate file (not advised)")
    a = ap.parse_args()
    if not any("security" in Path(x).name for x in a.after) and not a.no_security_gate:
        ap.error("this stage runs skill code: pass --after data/gs/security.jsonl (or --no-security-gate)")
    if a.batch != 1 or a.per_pod != 1:
        ap.error("--batch and --per-pod must be 1: the network switch is per container, and a process left by one "
                 "skill's offline check would get the network back when the next skill installs")
    (DATA / "s2_cache").mkdir(parents=True, exist_ok=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    # Fail fast when Docker is not usable: otherwise every skill would end as "fail_install: pod error".
    from tools import pod as _pod
    _pod.ensure_network()
    images.ensure("py-data")
    asyncio.run(Runner(a).main())


if __name__ == "__main__":
    main()
