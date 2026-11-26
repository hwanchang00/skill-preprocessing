"""INT_* rules: package integrity (SKILL.md, frontmatter, size, references, parseability, placeholders)."""
from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import tempfile
import warnings

from .core import Collector
from .package import TEXT_STRICT_ENC_EXT
from .textutil import PROSE, negated, squash_ws

NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
_TMP = None

PLACEHOLDER_RE = [
    re.compile(r"\blorem[ \t]+ipsum\b", re.I),
    re.compile(r"(?-i:\bTODO):[ \t]*(?i:describe|fill|replace|complete|insert|your|add[ \t]+(?:example|your|a[ \t]+description|description|instructions?|content|details?)|write[ \t]+(?:your|the|a)[ \t]+(?:description|instructions?|skill))\b"),
    re.compile(r"\[TODO\b[^\]\n]*\]", re.I),
    re.compile(r"\[[^\]\n]{0,20}\bskill[ _-]*(?:name|title|description)\b[^\]\n]{0,20}\](?!\()", re.I),
    re.compile(r"\breplace[ \t]+this\b(?![ \t]+(?:in|by|line|value|string|placeholder))", re.I),
    re.compile(r"\bInsert[ \t]+instructions[ \t]+below\b|\bDescribe[ \t]+what[ \t]+this[ \t]+skill[ \t]+does\b|\bWrite[ \t]+your[ \t]+(?:skill[ \t]+)?instructions[ \t]+here\b|\byour[ \t]+instructions[ \t]+go[ \t]+here\b|\bAdd[ \t]+your[ \t]+(?:skill[ \t]+)?(?:instructions|content)[ \t]+here\b", re.I),
    re.compile(r"^name:[ \t]*(?:my-skill|skill-name|your-skill(?:-name)?|template-skill|new-skill|example-skill|untitled)[ \t]*$", re.I | re.M),
    re.compile(r"^description:[ \t]*[\"']?(?:a[ \t]+(?:brief|short)[ \t]+description|description[ \t]+(?:here|of[ \t]+(?:the|your)[ \t]+skill)|TODO|\.\.\.|your[ \t]+description|what[ \t]+this[ \t]+skill[ \t]+does)\b", re.I | re.M),
]


def _tmpdir():
    global _TMP
    if _TMP is None:
        _TMP = tempfile.mkdtemp(prefix="s3rules_")
    return _TMP


def _strip_jsonc(s: str) -> str:
    s = re.sub(r"(?m)^\s*//.*$", "", s)
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    return re.sub(r",(\s*[}\]])", r"\1", s)


def parse_check(e, root: str) -> str | None:
    """Return an error string if the file does not parse, else None. Parse only; nothing is executed."""
    tf = e.tf
    ext = e.ext
    if ext in ("py", "pyw"):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                ast.parse(tf.text)
        except (SyntaxError, ValueError, RecursionError, MemoryError) as ex:
            return f"python: {type(ex).__name__}: {str(ex)[:60]}"
        except Exception as ex:  # noqa: BLE001
            return f"python: {type(ex).__name__}"
    elif ext in ("json",) and e.size <= 2_000_000:
        try:
            json.loads(tf.text)
        except Exception:  # noqa: BLE001
            try:
                json.loads(_strip_jsonc(tf.text))
            except Exception as ex:  # noqa: BLE001
                return f"json: {str(ex)[:60]}"
    elif ext in ("yaml", "yml") and e.size <= 1_000_000:
        import yaml
        try:
            list(yaml.load_all(tf.text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)))
        except Exception as ex:  # noqa: BLE001
            return f"yaml: {type(ex).__name__}"
    elif ext in ("sh", "bash") and e.size <= 1_000_000:
        first = tf.lines[0] if tf.lines else ""
        if first.startswith("#!") and not re.search(r"\b(?:ba)?sh\b", first):
            return None
        try:
            r = subprocess.run(["/bin/bash", "-n", os.path.join(root, e.path)], env={}, cwd=_tmpdir(), timeout=5,
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            if r.returncode != 0:
                return "bash -n: " + r.stderr.decode("utf-8", "replace").strip().splitlines()[-1][:80] if r.stderr else "bash -n failed"
        except subprocess.TimeoutExpired:
            return "bash -n: timeout"
        except OSError:
            return None
    return None


_LINK = re.compile(r"!?\[[^\]\n]*\]\(\s*<?([^)\s>]+)>?(?:\s+[\"'][^\)\n]*[\"'])?\s*\)")
_INLINE = re.compile(r"`[^`\n]+`")
_BARE = re.compile(r"(?<![\w/.~$-])((?:references|scripts|assets|rules|templates)/[\w./@+-]*[\w])")
_SKIP_TARGET = re.compile(r"^(?:url|link|path|file|filename|dir|directory|target|href|src|reference|doc|docs)$|^(?:[a-zA-Z][a-zA-Z0-9+.-]*:|#|/|~|\$)|[<>{}*$\[\]|]|\.\.\.|%|\\", re.I)
_PLACEHOLDER_NAME = re.compile(r"path/to|your[-_ ]|example|filename|file\.ext|xxx|/foo|/bar|\bfoo\.|\bbar\.|<|\bname\.\w+$|\bsample\b|\bmy[-_]|\bnew[-_]|_name\b|\bname_|YYYY|\bX\b|output|result|report\.|generated|\bout/|\btmp\b|\btemp\b|\bresults?\b", re.I)
_CREATE_CTX = re.compile(r"(?:>|\btee\b|\btouch\b|\bmkdir\b|\bcreate[sd]?\b|\bgenerat\w+|\bwrite[sn]?\b|\bwrote\b|\bsave[sd]?\b|\boutput\w*\b|\bexport(?:s|ed)?\b|\be\.g\.|\bfor example\b|\bexample\b|\bnew\b|\bcopy\b|\bcp\b|\bmv\b|\bdownload\w*\b|\bproduce[sd]?\b|\bresult\w*\b|\blike\b|\bsuch as\b|\btemplate\b|\bstructure\b|\blayout\b|\bfolder\b|\bdirector(?:y|ies)\b|\btree\b|├|└|│)", re.I)


def missing_refs(skill, paths: set[str], dirs: set[str]) -> list[tuple[int, str]]:
    out = []
    seen = set()

    def exists(p: str) -> bool:
        p = p.strip("/")
        return p in paths or p in dirs

    def check(p: str, ln: int, kind: str):
        p0 = p
        p = p.split("#", 1)[0].split("?", 1)[0].rstrip(".,:;)'\"`")
        if p.startswith("./"):
            p = p[2:]
        if not p or _SKIP_TARGET.search(p) or _PLACEHOLDER_NAME.search(p):
            return
        if kind == "bare" and not re.search(r"\.\w{1,6}$", p):
            return
        if p in seen:
            return
        seen.add(p)
        if not exists(p):
            out.append((ln, p0, p.startswith("../")))

    prose_lines = []
    for i, ln in enumerate(skill.lines, 1):
        if i <= skill.fm_lines:
            continue
        k = skill.kind[i - 1]
        if k == PROSE and not skill.marker[i - 1]:
            no_inline = _INLINE.sub(lambda m: " " * len(m.group(0)), ln)
            for m in _LINK.finditer(no_inline):
                check(m.group(1), i, "link")
            # whole-inline-code './x.ext'
            for m in re.finditer(r"`(\./[\w./@+-]+\.\w{1,6})`", ln):
                if not _CREATE_CTX.search(ln):
                    check(m.group(1), i, "dot")
        if _CREATE_CTX.search(ln):
            continue
        ln = re.sub(r"!?\[[^\]\n]*\]\([^)\n]*\)", lambda m: " " * len(m.group(0)), ln)
        for m in _BARE.finditer(ln):
            check(m.group(1), i, "bare")
    return out


def run(pkg, col: Collector, fm, fm_err, body: str):
    skill = pkg.skill
    # files / size
    if len(pkg.entries) > 300:
        col.add("INT_TOO_MANY_FILES", "", 0, f"{len(pkg.entries)} files", 0)
    if pkg.total_bytes > 20 * 1024 * 1024:
        col.add("INT_TOO_LARGE", "", 0, f"total {pkg.total_bytes} bytes", 0)
    for e in pkg.entries:
        if e.size > 5 * 1024 * 1024:
            col.add("INT_TOO_LARGE", e.path, 0, f"{e.path}: {e.size} bytes", 0)
    # encoding (platform files included: cheap, and unreadable text is unusable either way)
    for e in pkg.entries:
        if e.tf is not None and not e.enc_ok and e.ext in TEXT_STRICT_ENC_EXT:
            col.add("INT_BAD_ENCODING", e.path, 1, f"{e.path}: not valid UTF-8", 0)
    if skill is None:
        col.add("INT_NO_SKILL_MD", "", 0, "no SKILL.md at package root", 0)
        # a SKILL.md that is binary / unreadable still counts as present-but-bad
        return
    if fm_err == "no_frontmatter":
        col.add("INT_NO_FRONTMATTER", "SKILL.md", 1, skill.line_text(1), 0)
    elif fm_err:
        col.add("INT_YAML_ERROR", "SKILL.md", 1, fm_err, 0)
    if isinstance(fm, dict):
        name, desc = fm.get("name"), fm.get("description")
        if not isinstance(name, str) or not name.strip():
            col.add("INT_NO_NAME", "SKILL.md", 1, f"name={name!r}"[:100], 0)
        elif not NAME_RE.match(name.strip()) or len(name.strip()) > 64:
            col.add("INT_NAME_FORMAT_WARN", "SKILL.md", 1, f"name: {name}"[:100], 0)
        if not isinstance(desc, str) or not desc.strip():
            col.add("INT_NO_DESCRIPTION", "SKILL.md", 1, f"description={str(desc)[:60]!r}", 0)
        elif len(desc) > 1024:
            col.add("INT_DESC_LONG_WARN", "SKILL.md", 1, f"description length {len(desc)}", 0)
    n = len(squash_ws(body))
    if n < 500:
        col.add("INT_BODY_TOO_SHORT", "SKILL.md", 1, f"body {n} chars", 0)
    if n > 40000:
        col.add("INT_BODY_TOO_LONG", "SKILL.md", 1, f"body {n} chars", 0)
    elif n > 10000:
        col.add("INT_CUT_ZONE_WARN", "SKILL.md", 1, f"body {n} chars", 0)
    # missing refs
    paths = pkg.paths()
    dirs = set()
    for p in paths:
        parts = p.split("/")
        for i in range(1, len(parts)):
            dirs.add("/".join(parts[:i]))
    miss = missing_refs(skill, paths, dirs)
    inner = [m for m in miss if not m[2]]
    esc = [m for m in miss if m[2]]
    for ln, p, _e in inner[:6]:
        col.add("INT_MISSING_REF", "SKILL.md", ln, skill.line_text(ln), None)
    # v2: links that escape the package (`../sibling-skill/SKILL.md`): hollow index / many escapes -> FAIL, a couple of "see also" links -> WARN
    if esc:
        n_code = sum(1 for (a, b, lang) in skill.blocks if a >= skill.fm_lines)
        fail_it = len(esc) >= 3 or (len(esc) >= 2 and n_code <= 1)
        for ln, p, _e in esc[:4]:
            col.add("INT_MISSING_REF" if fail_it else "INT_MISSING_REF_WARN", "SKILL.md", ln, skill.line_text(ln), None)
    # parseability
    root = str(pkg.root)
    for e in pkg.entries:
        if e.tf is not None and not e.tf.is_platform and e.enc_ok and not e.tf.truncated:
            err = parse_check(e, root)
            if err:
                col.add("INT_SCRIPT_PARSE", e.path, 1, f"{e.path}: {err}", 0)
    # placeholders
    full = skill.text
    prose = skill.mask("prose")          # frontmatter + non-code text; code examples may legitimately contain placeholders
    for pat in PLACEHOLDER_RE:
        for m in pat.finditer(prose):
            ln = skill.line_of(m.start())
            line = skill.line_text(ln)
            lo = m.start() - skill.starts[ln - 1]
            if negated(line, lo, lo + len(m.group(0)), before=60, after=0) and not line.lstrip().startswith(("name:", "description:")):
                continue
            col.add("INT_PLACEHOLDER", "SKILL.md", ln, line, lo)
            return
