"""S2 step 3: package checks against PyPI JSON API / npm registry / Debian bookworm apt (apt via a pod).

Results are cached in data/s2_cache/{pypi,npm,apt}.json (name -> record). Host network is used for PyPI/npm only.

pypi_resolve(name, spec)  -> {"ok", "name", "version", "reason", "spec_relaxed"}
npm_resolve(name, spec)   -> {"ok", "name", "version", "reason", "weekly"}
apt_resolve(names)        -> {name: {"ok", "version", "reason"}}   (one pod per batch of unknown names)
Rejections: not_found, typosquat_suspect (close to a popular name but not it, low popularity), no_py312_release,
deprecated (npm), yanked.
"""
from __future__ import annotations

import asyncio
import json
import re
import sys
import threading
import time
from pathlib import Path

import aiohttp
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from tools import s2_kb as kb  # noqa: E402

CACHE = ROOT / "data" / "s2_cache"
PY_VER = Version("3.12.0")
_lock = threading.Lock()

# well-known npm names used for the typosquat distance check (plus every demanded name with >1M weekly downloads)
NPM_POPULAR = set("""react react-dom next vue vite typescript tsx eslint prettier jest vitest zod express lodash axios
three tailwindcss postcss autoprefixer sass less webpack rollup esbuild babel-core @babel/core chalk commander yargs
moment dayjs date-fns uuid nanoid dotenv cors body-parser mongoose sequelize prisma pg mysql2 sqlite3 redis ioredis
socket.io ws node-fetch cross-fetch cheerio puppeteer playwright sharp jimp canvas pdfkit pdf-lib exceljs xlsx
docx pptxgenjs marked markdown-it remark rehype unified gray-matter js-yaml yaml ajv joi yup immer zustand redux
@reduxjs/toolkit mobx rxjs svelte solid-js angular @angular/core preact clsx classnames framer-motion motion gsap
d3 chart.js recharts echarts mermaid katex mathjax highlight.js prismjs shiki jsdom happy-dom supertest msw
nodemon concurrently pm2 typeorm knex drizzle-orm mathjs decimal.js big.js bignumber.js papaparse csv-parse
fast-csv xml2js fast-xml-parser jszip archiver tar glob minimatch fs-extra rimraf mkdirp semver ora inquirer
lucide-react @tanstack/react-query react-router-dom react-hook-form styled-components @emotion/react antd
@mui/material bootstrap jquery underscore ramda luxon numeral validator sanitize-html dompurify""".split())


def _load(name: str) -> dict:
    p = CACHE / f"{name}.json"
    return json.loads(p.read_text()) if p.exists() else {}


def _save(name: str, d: dict):
    with _lock:
        p = CACHE / f"{name}.json"
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(d))
        tmp.replace(p)


def dl1(a: str, b: str) -> bool:
    """Damerau-Levenshtein distance <= 1 (and a != b)."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    s, l = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(s) and s[i] == l[i]:
        i += 1
    return s[i:] == l[i + 1:]


class Registry:
    def __init__(self, concurrency: int = 16):
        self.pypi = _load("pypi")       # norm name -> raw summary {"versions": {...}, "info": {...}} or {"missing": True}
        self.npm = _load("npm")
        self.apt = _load("apt")
        self.sem = asyncio.Semaphore(concurrency)
        self._sess = None
        self._top = kb.top_pypi()
        self._top5k = None
        self._dirty = {"pypi": 0, "npm": 0}

    async def sess(self):
        if self._sess is None or self._sess.closed:
            self._sess = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=60))
        return self._sess

    async def _get_json(self, url: str):
        for attempt in range(4):
            try:
                async with self.sem:
                    s = await self.sess()
                    async with s.get(url) as r:
                        if r.status == 404:
                            return None
                        if r.status == 200:
                            return await r.json(content_type=None)
                        err = r.status
            except (aiohttp.ClientError, asyncio.TimeoutError) as e:
                err = repr(e)
            await asyncio.sleep(2 * (attempt + 1))
        raise RuntimeError(f"GET {url} failed: {err}")

    def flush(self):
        for k, v in list(self.npm.items()):      # compact old-format entries
            if "versions" in v and "vok" not in v:
                v["vok"] = [x for x, m in v["versions"].items() if not m.get("dep")]
                del v["versions"]
        _save("pypi", self.pypi)
        _save("npm", self.npm)
        _save("apt", self.apt)

    async def close(self):
        self.flush()
        if self._sess and not self._sess.closed:
            await self._sess.close()

    # ------------------------------------------------------------ PyPI
    def top5k(self) -> list[str]:
        if self._top5k is None:
            rows = json.loads((CACHE / "top_pypi.json").read_text())["rows"][:5000]
            self._top5k = [kb.norm_py(r["project"]) for r in rows]
        return self._top5k

    async def pypi_raw(self, name: str) -> dict:
        n = kb.norm_py(name)
        if n in self.pypi:
            return self.pypi[n]
        d = await self._get_json(f"https://pypi.org/pypi/{n}/json")
        if d is None:
            rec = {"missing": True}
        else:
            vers = {}
            for v, files in (d.get("releases") or {}).items():
                if not files:
                    continue
                if all(f.get("yanked") for f in files):
                    continue
                rp = next((f.get("requires_python") for f in files if f.get("requires_python")), None)
                py3 = any(("cp312" in f.get("filename", "") or "py3" in f.get("filename", "") or
                           "abi3" in f.get("filename", "") or f.get("packagetype") == "sdist") for f in files)
                vers[v] = {"rp": rp, "py3": py3, "t": (files[0].get("upload_time") or "")[:10]}
            info = d.get("info") or {}
            rec = {"name": info.get("name"), "latest": info.get("version"), "versions": vers,
                   "summary": (info.get("summary") or "")[:160]}
        self.pypi[n] = rec
        self._dirty["pypi"] += 1
        if self._dirty["pypi"] % 300 == 0:
            snap = dict(self.pypi)
            await asyncio.to_thread(_save, "pypi", snap)
        return rec

    async def pypi_resolve(self, name: str, spec: str = "") -> dict:
        n = kb.norm_py(name)
        raw = await self.pypi_raw(n)
        if raw.get("missing"):
            return {"ok": False, "name": n, "reason": "not_found"}
        if n not in self._top:
            close = [t for t in self.top5k() if len(n) >= 4 and dl1(n, t)]
            if close:
                return {"ok": False, "name": n, "reason": f"typosquat_suspect(~{close[0]})"}
        cands = []
        for v, m in raw["versions"].items():
            try:
                V = Version(v)
            except InvalidVersion:
                continue
            if V.is_devrelease or not m.get("py3", True):
                continue
            rp = m.get("rp")
            if rp:
                try:
                    if PY_VER not in SpecifierSet(rp):
                        continue
                except InvalidSpecifier:
                    pass
            cands.append(V)
        if not cands:
            return {"ok": False, "name": n, "reason": "no_py312_release"}
        finals = [v for v in cands if not v.is_prerelease]
        cands = sorted(finals) if finals else sorted(cands)   # prereleases only if nothing else (e.g. mplfinance)
        relaxed = False
        if spec:
            try:
                ss = SpecifierSet(spec.replace(" ", ""))
                ok = [v for v in cands if v in ss]
            except InvalidSpecifier:
                ok = []
            if ok:
                ver = ok[-1]
            else:
                ver, relaxed = cands[-1], True
        else:
            ver = cands[-1]
        return {"ok": True, "name": n, "version": str(ver), "spec_relaxed": relaxed,
                "popular": n in self._top}

    # ------------------------------------------------------------ npm
    async def npm_raw(self, name: str, need_bins: bool = False) -> dict:
        if name in self.npm and (not need_bins or "bins" in self.npm[name] or self.npm[name].get("missing")):
            return self.npm[name]
        enc = name.replace("/", "%2F")
        d = await self._get_json(f"https://registry.npmjs.org/{enc}")
        if d is None or "versions" not in (d or {}):
            rec = {"missing": True}
        else:
            allv = d.get("versions") or {}
            vok = [v for v, m in allv.items() if not m.get("deprecated")]     # compact: non-deprecated versions only
            try:
                wk = await self._get_json(f"https://api.npmjs.org/downloads/point/last-week/{name}")
                weekly = (wk or {}).get("downloads", 0)
            except Exception:  # noqa: BLE001
                weekly = -1
            latest = (d.get("dist-tags") or {}).get("latest")
            b = ((d.get("versions") or {}).get(latest) or {}).get("bin")
            bins = sorted(b) if isinstance(b, dict) else ([name.split("/")[-1]] if isinstance(b, str) else [])
            lm = allv.get(latest) or {}
            rec = {"latest": latest, "vok": vok, "weekly": weekly, "bins": bins,
                   "deprecated": bool(lm.get("deprecated")),
                   "inst_latest": bool((lm.get("scripts") or {}).get("postinstall") or (lm.get("scripts") or {}).get("install"))}
        self.npm[name] = rec
        self._dirty["npm"] += 1
        if self._dirty["npm"] % 300 == 0:
            snap = dict(self.npm)
            await asyncio.to_thread(_save, "npm", snap)
        return rec

    async def npm_resolve(self, name: str, spec: str = "") -> dict:
        raw = await self.npm_raw(name)
        if raw.get("missing"):
            return {"ok": False, "name": name, "reason": "not_found"}
        weekly = raw.get("weekly", -1)
        if 0 <= weekly < 1000:
            close = [p for p in NPM_POPULAR if dl1(name, p)]
            if close:
                return {"ok": False, "name": name, "reason": f"typosquat_suspect(~{close[0]})", "weekly": weekly}
        latest = raw.get("latest")
        vers = []
        vlist = raw["vok"] if "vok" in raw else [v for v, m in raw["versions"].items() if not m.get("dep")]
        for v in vlist:
            try:
                V = Version(v)
            except InvalidVersion:
                continue
            if V.is_prerelease:
                continue
            vers.append(V)
        if not vers:
            return {"ok": False, "name": name, "reason": "deprecated_or_no_release", "weekly": weekly}
        vers.sort()
        ver, relaxed = None, False
        s = (spec or "").strip()
        m = re.match(r"^[\^~]?(\d+)(?:\.(\d+|x))?(?:\.(\d+|x))?", s)
        if m:
            major = int(m.group(1))
            same = [v for v in vers if v.major == major]
            if s.startswith("~") and m.group(2) and m.group(2) != "x":
                same = [v for v in same if v.minor == int(m.group(2))]
            if same:
                ver = same[-1]
            else:
                relaxed = True
        if ver is None:
            try:
                ver = Version(latest) if latest and not Version(latest).is_prerelease else vers[-1]
            except InvalidVersion:
                ver = vers[-1]
        return {"ok": True, "name": name, "version": str(ver), "spec_relaxed": relaxed, "weekly": weekly,
                "install_script": raw.get("inst_latest", False)}

    async def cli_fallback(self, cli: str) -> dict | None:
        """A CLI no table knows: an npm package of the same name whose bin provides it (>=500 weekly downloads),
        (PyPI has no reliable console-script metadata, so no PyPI fallback). Returns {"kind","name","version"} or None."""
        try:
            raw = await self.npm_raw(cli, need_bins=True)
            if not raw.get("missing") and cli in (raw.get("bins") or []) and raw.get("weekly", 0) >= 500:
                r = await self.npm_resolve(cli)
                if r["ok"]:
                    return {"kind": "npm", "name": cli, "version": r["version"]}
        except Exception:  # noqa: BLE001
            pass
        return None

    # ------------------------------------------------------------ apt (pod)
    def apt_resolve(self, names: list[str]) -> dict:
        todo = sorted({n for n in names if n not in self.apt})
        if todo:
            from tools.pod import DEFAULT_IMAGE, pod_session
            with pod_session("s2-aptcheck", image=DEFAULT_IMAGE, cpu=1, memory="1Gi",
                             labels={"syn-job": "s2"}, deadline=1800) as pod:
                r = pod.exec("apt-get update -qq >/dev/null 2>&1; for p in " + " ".join(todo) +
                             "; do v=$(apt-cache policy $p 2>/dev/null | awk '/Candidate:/{print $2}');"
                             " echo \"$p ${v:-none}\"; done", timeout=900)
            got = {}
            for ln in r.stdout.splitlines():
                parts = ln.split()
                if len(parts) == 2:
                    got[parts[0]] = parts[1]
            for n in todo:
                v = got.get(n)
                if v and v not in {"none", "(none)"}:
                    self.apt[n] = {"ok": True, "version": v}
                elif v is None:
                    continue  # pod/exec problem: don't cache
                else:
                    self.apt[n] = {"ok": False, "reason": "not_in_bookworm"}
            _save("apt", self.apt)
        return {n: self.apt.get(n, {"ok": False, "reason": "apt_check_failed"}) for n in names}
