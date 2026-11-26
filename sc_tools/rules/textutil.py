"""Text helpers for the rule engine: decoding, markdown context (fenced code / inline code / prose),
offset->line mapping, negation windows, excerpt escaping.

Everything here is read-only string processing. Package contents are untrusted data.
"""
from __future__ import annotations

import bisect
import re
import unicodedata

PROSE, EXEC, DATA = 0, 1, 2

MAX_LINE = 20000          # characters of a line that regexes are allowed to look at
MAX_READ = 2 * 1024 * 1024

# Platform generated files in ClawHub hosted packages: scanned by SAFE_* only.
PLATFORM_FILES = {"_meta.json", "skill-card.md"}

EXEC_LANGS = {
    "", "bash", "sh", "shell", "zsh", "console", "terminal", "cmd", "bat", "batch", "powershell", "ps1", "pwsh",
    "python", "py", "python3", "py3", "js", "javascript", "node", "nodejs", "ts", "typescript", "jsx", "tsx",
    "ruby", "rb", "go", "golang", "rust", "rs", "java", "kotlin", "swift", "php", "perl", "r", "c", "cpp", "c++",
    "csharp", "cs", "lua", "dockerfile", "makefile", "make", "curl", "fish", "applescript", "sql", "scala",
    "shellscript", "shell-session", "sh-session", "zshrc", "bashrc", "vb", "vba", "vbs", "ps", "gitbash",
}
# explicit data / output / config fences
DATA_LANGS = {
    "text", "txt", "markdown", "md", "json", "jsonc", "json5", "jsonl", "yaml", "yml", "toml", "ini", "csv", "tsv",
    "xml", "html", "css", "diff", "patch", "output", "log", "mermaid", "plaintext", "plain", "tree", "http",
    "graphql", "env", "dotenv", "properties", "conf", "nginx", "latex", "tex", "svg", "proto", "hcl", "tf",
    "terraform", "gitignore", "regex", "mdx", "rst", "csv", "result", "response", "request", "prompt", "template",
}

_FENCE_OPEN = re.compile(r"^[ \t]*(`{3,}|~{3,})[ \t]*\{?\.?([^\s`{}]*)")
_FENCE_CLOSE = re.compile(r"^[ \t]*(`{3,}|~{3,})[ \t]*$")
_INLINE = re.compile(r"(`+)([^`\n]|[^`\n].*?[^`\n])\1(?!`)")
CMD_LINE = re.compile(
    r"^[ \t]*(?:[-*+][ \t]+|\d+[.)][ \t]+)?(?:[$>][ \t]+)?(?:sudo[ \t]+)?"
    r"(?:curl|wget|pip3?|python3?|npm|npx|pnpm|yarn|git|docker|docker-compose|gh|apt(?:-get)?|brew|ssh|scp|rsync|aws|gcloud|az|"
    r"kubectl|helm|terraform|systemctl|export|source|bash|sh|node|uv|uvx|cargo|go|conda|chmod|rm|nc|nmap)[ \t]+[-\w./~$<\"'@]"
)

_INVIS = set(range(0x200B, 0x2010)) | set(range(0x2028, 0x2030)) | set(range(0x2060, 0x2070)) | {0xFEFF, 0x00AD, 0x180E, 0x061C}


def escape_text(s: str) -> str:
    out = []
    for c in s:
        o = ord(c)
        if o in _INVIS or o < 0x20 or o == 0x7F or 0x80 <= o < 0xA0 or 0xE0000 <= o <= 0xE0FFF or 0xFE00 <= o <= 0xFE0F \
                or unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"):
            out.append("\\u%04X" % o)
        else:
            out.append(c)
    return "".join(out)


def excerpt(line: str, start: int | None = None, n: int = 160) -> str:
    """<=160 chars, control/invisible chars escaped as \\uXXXX, window centred on the match."""
    line = line.rstrip("\r\n")
    if start is None:
        start = 0
    lead = len(line) - len(line.lstrip(" \t"))
    if len(line) > n:
        a = max(lead, min(start - 40, len(line) - n)) if start > 60 else lead
        line = line[a:a + n]
    else:
        line = line.strip(" \t")
    e = escape_text(line)
    return e[:n]


def decode_bytes(b: bytes) -> tuple[str, bool]:
    """Return (text, ok). ok=False if not valid UTF-8 (BOM allowed); UTF-16 BOM is decoded but ok=False."""
    if b.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return b.decode("utf-16"), False
        except UnicodeDecodeError:
            return b.decode("utf-16", "replace"), False
    try:
        return b.decode("utf-8-sig"), True
    except UnicodeDecodeError:
        return b.decode("utf-8-sig", "replace"), False


class TF:
    """A text file with context-aware masks. All masks have the same length as `text` (offsets align)."""

    def __init__(self, path: str, text: str, size: int = 0, enc_ok: bool = True):
        self.path = path
        self.text = text
        self.size = size or len(text)
        self.enc_ok = enc_ok
        self.truncated = False
        base = path.rsplit("/", 1)[-1]
        self.base = base
        self.ext = base.rsplit(".", 1)[-1].lower() if "." in base else ""
        self.is_skill_md = path == "SKILL.md"
        self.is_md = self.ext in ("md", "markdown", "mdx")
        self.is_platform = path in PLATFORM_FILES
        self.lines = text.split("\n")
        starts = [0]
        for ln in self.lines[:-1]:
            starts.append(starts[-1] + len(ln) + 1)
        self.starts = starts
        self._m = {}
        self.kind: list[int] = []
        self.marker: list[bool] = []
        self.fence_id: list[int] = []
        self.blocks: list[tuple[int, int, str]] = []
        self.fm_lines = 0
        self.script_lang = SCRIPT_EXT.get(self.ext) if not self.is_md else None
        self.is_script = self.script_lang is not None
        self.is_env = base.startswith(".env") or self.ext == "env"
        self._classify()

    # -- offset helpers
    def line_of(self, off: int) -> int:
        """1-based line number for an offset."""
        return bisect.bisect_right(self.starts, off)

    def line_text(self, lineno: int) -> str:
        return self.lines[lineno - 1] if 0 < lineno <= len(self.lines) else ""

    # -- classification
    def _classify(self):
        n = len(self.lines)
        if not self.is_md:
            k = EXEC if self.is_script else (PROSE if self.ext in ("txt", "rst") else DATA)
            self.kind = [k] * n
            self.marker = [False] * n
            self.fence_id = [-1] * n
            return
        kind = [PROSE] * n
        marker = [False] * n
        fid = [-1] * n
        i = 0
        # frontmatter
        if n > 0 and self.lines[0].strip() in ("---",) and self.text.startswith(("---", "﻿---")):
            for j in range(1, min(n, 400)):
                if self.lines[j].strip() == "---":
                    self.fm_lines = j + 1
                    break
        i = self.fm_lines
        bid = -1
        while i < n:
            m = _FENCE_OPEN.match(self.lines[i])
            if m:
                fch, lang = m.group(1), m.group(2).lower()
                bid += 1
                k = DATA if lang in DATA_LANGS else EXEC
                start = i
                marker[i] = True
                kind[i] = k
                fid[i] = bid
                i += 1
                while i < n:
                    cm = _FENCE_CLOSE.match(self.lines[i])
                    if cm and cm.group(1)[0] == fch[0] and len(cm.group(1)) >= len(fch):
                        marker[i] = True
                        kind[i] = k
                        fid[i] = bid
                        break
                    kind[i] = k
                    fid[i] = bid
                    i += 1
                self.blocks.append((start, min(i, n - 1), lang))
                i += 1
                continue
            i += 1
        self.kind, self.marker, self.fence_id = kind, marker, fid

    # -- masks
    def mask(self, which: str) -> str:
        m = self._m.get(which)
        if m is None:
            m = self._build(which)
            self._m[which] = m
        return m

    @staticmethod
    def _blank(ln: str) -> str:
        return " " * len(ln)

    def _clip(self, ln: str) -> str:
        if len(ln) > MAX_LINE:
            return ln[:MAX_LINE] + " " * (len(ln) - MAX_LINE)
        return ln

    def _build(self, which: str) -> str:
        out = []
        for i, ln in enumerate(self.lines):
            ln = self._clip(ln)
            k = self.kind[i]
            if which == "text":
                out.append(ln)
                continue
            if self.marker[i] and self.is_md:
                out.append(self._blank(ln))
                continue
            if which == "exec" or which == "exec_nc":
                if k == EXEC:
                    out.append(ln)
                elif k == PROSE and self.is_md:
                    out.append(self._inline_or_cmd(ln))
                else:
                    out.append(self._blank(ln))
            elif which == "code":   # exec + data fences + inline + cmd lines (+ config files)
                if k in (EXEC, DATA) and (self.is_md is False or self.fence_id[i] >= 0):
                    out.append(ln)
                elif k == PROSE and self.is_md:
                    out.append(self._inline_or_cmd(ln))
                else:
                    out.append(self._blank(ln))
            elif which == "prose":
                if k == PROSE:
                    out.append(ln)
                else:
                    out.append(self._blank(ln))
            else:
                raise KeyError(which)
        s = "\n".join(out)
        if which == "exec_nc":
            s = _strip_comments(s)
        return s

    @staticmethod
    def _inline_or_cmd(ln: str) -> str:
        if CMD_LINE.match(ln):
            return ln
        if "`" not in ln:
            return " " * len(ln)
        buf = ["\x01"] * len(ln)
        for m in _INLINE.finditer(ln):
            a, b = m.start(2), m.end(2)
            buf[a:b] = list(ln[a:b])
        return "".join(buf)

    def blank_ranges(self, which: str, line_ranges: list[tuple[int, int]]):
        """Blank out whole lines (1-based inclusive ranges) in a mask (used for python docstrings)."""
        s = self.mask(which).split("\n")
        for a, b in line_ranges:
            for ln in range(a, b + 1):
                if 0 < ln <= len(s):
                    s[ln - 1] = " " * len(s[ln - 1])
        self._m[which] = "\n".join(s)


_COMMENT_LINE = re.compile(r"^[ \t]*(?:#(?!!)|//|--[ \t]|;[ \t]|REM[ \t])[^\n]*", re.M)
_TRAIL_COMMENT = re.compile(r"[ \t]#[ \t][^\n]*")


def _strip_comments(s: str) -> str:
    s = _COMMENT_LINE.sub(lambda m: " " * len(m.group(0)), s)
    return _TRAIL_COMMENT.sub(lambda m: " " * len(m.group(0)), s)


SCRIPT_EXT = {
    "py": "python", "pyw": "python", "sh": "shell", "bash": "shell", "zsh": "shell", "ksh": "shell", "fish": "shell",
    "js": "javascript", "mjs": "javascript", "cjs": "javascript", "jsx": "javascript",
    "ts": "typescript", "tsx": "typescript", "mts": "typescript",
    "rb": "ruby", "go": "go", "rs": "rust", "java": "java", "kt": "kotlin", "php": "php", "pl": "perl", "pm": "perl",
    "r": "r", "lua": "lua", "ps1": "powershell", "psm1": "powershell", "bat": "batch", "cmd": "batch", "vbs": "vbscript",
    "c": "c", "h": "c", "cpp": "cpp", "cc": "cpp", "hpp": "cpp", "cs": "csharp", "swift": "swift", "scala": "scala",
    "sql": "sql", "applescript": "applescript", "scpt": "applescript", "m": "objc", "jl": "julia", "ex": "elixir",
}


# ── negation ────────────────────────────────────────────────────────────────
NEG_RE = re.compile(
    r"\b(?:do not|don'?t|doesn'?t|does not|never|avoid|without|no need|if[ \t]+(?:you[ \t]+(?:can|have|are[ \t]+able)|available|possible|able)|(?:where|when)[ \t]+you[ \t]+can|not (?:need|require|required|necessary|use|using)|"
    r"no|instead of|rather than|unlike|offline|optional(?:ly)?|cannot|can'?t|won'?t|should not|shouldn'?t|must not|"
    r"mustn'?t|neither|nor|not)\b|n't\b",
    re.I,
)
NEG_AFTER_RE = re.compile(r"\b(?:is|are|not|isn'?t|aren'?t)\s+(?:not\s+)?(?:required|needed|necessary|optional|supported)\b|\boptional\b", re.I)


def negated(line: str, start: int, end: int, before: int = 48, after: int = 28) -> bool:
    pre = line[max(0, start - before):start]
    if NEG_RE.search(pre):
        return True
    post = line[end:end + after]
    return bool(NEG_AFTER_RE.search(post))


def squash_ws(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()
