"""Runtime-family images for S2. On k8s the family script ran at every pod start (46-72 s); with Docker each
family (and each combination that shows up, e.g. docs+node) is built once and reused.

    python tools/images.py build              # py-data, docs, media, node (a few minutes, needs network)
    python tools/images.py build docs+node    # one combination (s2_run.py builds missing ones on demand)
    python tools/images.py list

Image tag: <SPX_PREFIX>-fam:<family>-<sig>, sig = hash of the base image name + the family scripts, so editing
families.json / regenerating the scripts (tools/s2_families.py gen) gives a new image and never reuses a stale one.
The scripts are copied to /opt/fam/ in the image and leave their marker under /opt/syn-family/, so running them
again inside a container is a no-op.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from tools import pod as P  # noqa: E402

FDIR = ROOT / "tools" / "families"
BASE = P.DEFAULT_IMAGE
REPO = f"{P.POD_PREFIX}-fam"
FAMILIES = ["py-data", "docs", "media", "node"]
_built: dict[str, str] = {}
_failed: dict[str, str] = {}
_lock = threading.Lock()


def parts(fam: str) -> list[str]:
    fs = [f for f in fam.split("+") if f]
    for f in fs:
        if not (FDIR / f"{f}.sh").is_file():
            raise P.PodError(f"unknown family {f!r} (no {FDIR / (f + '.sh')})")
    return fs


def tag(fam: str) -> str:
    h = hashlib.sha1(BASE.encode())
    for f in parts(fam):
        h.update((FDIR / f"{f}.sh").read_bytes())
    return f"{REPO}:{fam.replace('+', '-')}-{h.hexdigest()[:10]}"


def exists(t: str) -> bool:
    return subprocess.run([P._docker(), "image", "inspect", t], capture_output=True).returncode == 0


def ensure(fam: str, log=print) -> str:
    """Tag of the image for a family combination; builds it if missing (one build at a time per host)."""
    with _lock:
        if fam in _failed:
            raise P.PodError(f"image for {fam} failed to build earlier in this run: {_failed[fam][-300:]}")
        if fam in _built:
            return _built[fam]
        t = tag(fam)
        if not exists(t):
            with open(P.TOOLS / ".image_lock", "a+") as fh:
                fcntl.flock(fh, fcntl.LOCK_EX)
                try:
                    if not exists(t):
                        try:
                            _build(fam, t, log)
                        except P.PodError as e:
                            _failed[fam] = str(e)
                            raise
                finally:
                    fcntl.flock(fh, fcntl.LOCK_UN)
        _built[fam] = t
        return t


def _build(fam: str, t: str, log) -> None:
    fs = parts(fam)
    lines = [f"FROM {BASE}"]
    for f in fs:
        lines += [f"COPY {f}.sh /opt/fam/{f}.sh", f"RUN bash /opt/fam/{f}.sh || {{ cat /tmp/syn-family-{f}.log; exit 1; }}"]
    with tempfile.TemporaryDirectory() as d:
        for f in fs:
            (Path(d) / f"{f}.sh").write_bytes((FDIR / f"{f}.sh").read_bytes())
        (Path(d) / "Dockerfile").write_text("\n".join(lines) + "\n")
        log(f"[images] building {t} (families: {', '.join(fs)}) ...")
        proxy = [x for k, v in P._online_env().items() for x in ("--build-arg", f"{k}={v}")]
        p = subprocess.run([P._docker(), "build", "-t", t, "--label", f"{P.MANAGED_BY_KEY}={P.MANAGED_BY_VALUE}",
                            *proxy, d], capture_output=True, text=True)
    if p.returncode != 0:
        raise P.PodError(f"docker build {t} failed:\n{(p.stdout + p.stderr)[-3000:]}")
    log(f"[images] built {t}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("fams", nargs="*", help="family or combination (default: the four single families)")
    sub.add_parser("list")
    a = ap.parse_args()
    if a.cmd == "build":
        for f in a.fams or FAMILIES:
            print(f, "->", ensure(f))
    else:
        print(subprocess.run([P._docker(), "images", REPO, "--format", "{{.Repository}}:{{.Tag}}\t{{.Size}}\t{{.CreatedSince}}"],
                             capture_output=True, text=True).stdout, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
