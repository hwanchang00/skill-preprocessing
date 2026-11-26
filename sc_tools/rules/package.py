"""Read a package directory (untrusted) into a Pkg object. Never executes anything."""
from __future__ import annotations

import json
import os
import re
import zipfile
from pathlib import Path

from .textutil import MAX_READ, TF, decode_bytes

SCAN_MAX = 300_000       # per file (except SKILL.md)
SCAN_MIN = 30_000
SCAN_BUDGET = 1_500_000  # per package

BENIGN_BIN_EXT = {
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "tif", "tiff", "heic", "avif", "pdf", "woff", "woff2", "ttf", "otf",
    "eot", "mp3", "mp4", "wav", "ogg", "mov", "webm", "avi", "m4a", "flac", "mkv", "xlsx", "docx", "pptx", "dotx", "xltx",
    "potx", "odt", "ods", "odp", "sqlite", "sqlite3", "db", "npy", "npz", "parquet", "feather", "h5", "hdf5", "glb", "dwg", "shp", "shx", "dbf", "nc", "mat", "psd", "ai", "xls", "doc", "ppt",
    "onnx", "safetensors", "gguf", "las", "laz", "fits", "bam", "bai", "cram",
}
OFFICE_ZIP = {"docx", "xlsx", "pptx", "dotx", "xltx", "potx", "odt", "ods", "odp"}
UNSAFE_EXT = {
    "exe", "dll", "so", "dylib", "bin", "jar", "war", "class", "pyc", "pyo", "wasm", "apk", "ipa", "msi", "dmg", "pkg",
    "zip", "tar", "gz", "tgz", "7z", "rar", "xz", "bz2", "tbz", "tbz2", "txz", "zst", "lz4", "lzma", "z", "cab", "iso",
    "img", "docm", "xlsm", "pptm", "xlsb", "xlam", "dotm", "scr", "com", "lnk", "vbe", "jse", "whl", "egg", "gem",
    "nupkg", "vsix", "crx", "xpi", "deb", "rpm", "node", "o", "a", "lib", "ko", "elf", "appimage", "msp", "sys", "drv",
    "pkl", "pickle", "joblib", "pt", "pth", "ckpt",
}
_SO_RE = re.compile(r"\.so(\.\d+)+$")
TEXT_STRICT_ENC_EXT = {
    "md", "markdown", "py", "sh", "bash", "js", "mjs", "cjs", "ts", "tsx", "jsx", "json", "yaml", "yml", "toml", "ini",
    "cfg", "rb", "go", "rs", "java", "php", "ps1", "bat", "cmd", "txt", "html", "htm", "css", "xml", "sql", "rst", "mdx",
    "ipynb",
}


def sniff_magic(head: bytes, ext: str) -> str | None:
    """Return a description if the leading bytes look like an executable/archive, else None."""
    if head.startswith(b"\x7fELF"):
        return "ELF executable"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "Mach-O executable"
    if head.startswith(b"\xca\xfe\xba\xbe"):
        return "Mach-O fat/Java class"
    if head.startswith(b"MZ") and len(head) >= 64:
        off = int.from_bytes(head[60:64], "little")
        if off < len(head) - 4 and head[off:off + 4] == b"PE\0\0":
            return "PE executable"
        if ext in ("exe", "dll", "sys", "scr", "com"):
            return "PE executable"
    if head.startswith(b"\x00asm"):
        return "WebAssembly"
    if head.startswith(b"dex\n"):
        return "Dalvik executable"
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip archive"
    if head.startswith(b"\x1f\x8b"):
        return "gzip archive"
    if head.startswith(b"BZh") and len(head) > 4 and head[3:4].isdigit():
        return "bzip2 archive"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz archive"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z archive"
    if head.startswith(b"Rar!\x1a\x07"):
        return "rar archive"
    if head.startswith(b"\x28\xb5\x2f\xfd"):
        return "zstd archive"
    if head.startswith(b"MSCF"):
        return "cab archive"
    if head.startswith(b"!<arch>\n"):
        return "ar archive"
    if head.startswith(b"\xed\xab\xee\xdb"):
        return "rpm package"
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "tar archive"
    return None


class FileEntry:
    __slots__ = ("pending", "path", "size", "ext", "binary", "magic", "tf", "enc_ok", "unsafe_reason", "base")

    def __init__(self, path, size, ext, base):
        self.path = path
        self.size = size
        self.ext = ext
        self.base = base
        self.binary = False
        self.magic = None
        self.tf = None
        self.enc_ok = True
        self.unsafe_reason = None
        self.pending = None


def _ipynb_to_text(raw: str) -> str | None:
    try:
        nb = json.loads(raw)
        cells = nb.get("cells") or []
    except Exception:  # noqa: BLE001
        return None
    out = []
    for c in cells:
        if not isinstance(c, dict):
            continue
        src = c.get("source")
        src = "".join(src) if isinstance(src, list) else (src if isinstance(src, str) else "")
        if c.get("cell_type") == "code":
            out.append("```python\n" + src + "\n```")
        else:
            out.append(src)
    return "\n\n".join(out)


class Pkg:
    def __init__(self, root: Path):
        self.root = root
        self.entries: list[FileEntry] = []
        self.total_bytes = 0
        self.skill: TF | None = None
        self.skill_exact = False
        self._walk()
        self._finalize()

    def _walk(self):
        root = str(self.root)
        for dp, dns, fns in os.walk(root, followlinks=False):
            dns.sort()
            for fn in sorted(fns):
                full = os.path.join(dp, fn)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if not os.path.isfile(full) or os.path.islink(full):
                    continue
                rel = os.path.relpath(full, root).replace(os.sep, "/")
                ext = fn.rsplit(".", 1)[-1].lower() if "." in fn else ""
                e = FileEntry(rel, st.st_size, ext, fn)
                self.total_bytes += st.st_size
                self.entries.append(e)
                try:
                    with open(full, "rb") as fh:
                        data = fh.read(MAX_READ + 1)
                except OSError:
                    e.binary = True
                    continue
                self._classify(e, data, full)

    def _classify(self, e: FileEntry, data: bytes, full: str):
        head = data[:4096]
        e.magic = sniff_magic(head, e.ext)
        ext = e.ext
        if (ext in UNSAFE_EXT or _SO_RE.search(e.base.lower())) and not e.base.lower().startswith(("dockerfile", "docker-compose")):
            if ext in OFFICE_ZIP:
                pass
            else:
                e.unsafe_reason = f"extension .{ext}"
        if e.magic and ext not in OFFICE_ZIP and not e.unsafe_reason:
            if not (ext in BENIGN_BIN_EXT and e.magic == "zip archive" and ext in OFFICE_ZIP):
                e.unsafe_reason = f"magic: {e.magic}"
        if ext in OFFICE_ZIP and head.startswith(b"PK"):
            try:
                with zipfile.ZipFile(full) as z:
                    names = z.namelist()
                if any(n.lower().endswith(("vbaproject.bin", ".vba")) or "/macros/" in n.lower() for n in names[:5000]):
                    e.unsafe_reason = "macro-enabled office file (vbaProject)"
            except Exception:  # noqa: BLE001
                pass
        if ext in ("xls", "doc", "ppt") and head.startswith(b"\xd0\xcf\x11\xe0") and (b"_VBA_PROJECT" in data or b"VBA" in data[:1 << 20]):
            e.unsafe_reason = "legacy office file with VBA"
        # binary? (content based: NUL bytes or a recognised signature; extensions only break ties)
        if e.magic or head.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"%PDF", b"RIFF", b"wOFF", b"wOF2", b"OTTO", b"\x00\x01\x00\x00", b"SQLite format 3")):
            e.binary = True
        elif b"\x00" in head and not head.startswith((b"\xff\xfe", b"\xfe\xff")):
            e.binary = True
        if e.binary:
            return
        if ext in BENIGN_BIN_EXT or ext in UNSAFE_EXT:
            t, ok0 = decode_bytes(head)
            if not ok0 and not (len(head) == 4096):  # fully non-utf8 small file with binary-ish ext
                e.binary = True
                return
            if not ok0 or ext in ("png", "jpg", "jpeg", "gif", "pdf", "mp3", "mp4", "wav", "woff", "woff2", "ttf", "otf", "ico", "xlsx", "docx", "pptx"):
                e.binary = True
                return
        text, ok = decode_bytes(data[:MAX_READ])
        e.enc_ok = ok
        if ext == "ipynb":
            t2 = _ipynb_to_text(text)
            if t2 is not None:
                text = t2
        e.pending = text

    def _finalize(self):
        """Build TF objects. Per-package scan budget: bundled/minified/data blobs are scanned head+tail only."""
        budget = SCAN_BUDGET
        for e in sorted((x for x in self.entries if x.pending is not None), key=lambda x: (x.path != "SKILL.md", len(x.pending))):
            text = e.pending
            e.pending = None
            truncated = False
            if e.path != "SKILL.md":
                limit = SCAN_MAX if budget > SCAN_MAX else max(SCAN_MIN, budget)
                if len(text) > limit:
                    h = int(limit * 0.75)
                    text = text[:h] + "\n" + text[-(limit - h):]
                    truncated = True
                budget -= len(text)
            e.tf = TF(e.path, text, e.size, e.enc_ok)
            e.tf.truncated = truncated
            if e.path == "SKILL.md":
                self.skill = e.tf
                self.skill_exact = True

    def text_files(self, include_platform: bool = True):
        for e in self.entries:
            if e.tf is not None and (include_platform or not e.tf.is_platform):
                yield e.tf

    def has(self, rel: str) -> bool:
        return any(e.path == rel for e in self.entries)

    def paths(self) -> set[str]:
        return {e.path for e in self.entries}
