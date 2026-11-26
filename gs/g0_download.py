"""G0: download the GitSkills parquet files (https://huggingface.co/datasets/mvaccargiu/gitskills).

    python gs/g0_download.py                                   # artifacts + repos + artifact_siblings, about 13 GB
    python gs/g0_download.py --artifact-shards 0 --sibling-shards 44      # a small slice for a first test

Files land in data/gitskills_hf/data/<config>/part-*.parquet. Rerunning skips files that are already complete.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gslib  # noqa: E402

REPO_ID = "mvaccargiu/gitskills"


def _parts(spec: str | None, config: str) -> list[str]:
    if not spec:
        return [f"data/{config}/*.parquet"]
    out = []
    for part in spec.split(","):
        a, _, b = part.partition("-")
        out += [f"data/{config}/part-{i:05d}.parquet" for i in range(int(a), int(b or a) + 1)]
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--artifact-shards", help='e.g. "0" or "0-3,7" (default: all 27)')
    ap.add_argument("--sibling-shards", help="default: all 45")
    ap.add_argument("--revision", default=None, help="dataset commit to pin (default: latest)")
    ap.add_argument("--workers", type=int, default=8)
    a = ap.parse_args()
    from huggingface_hub import snapshot_download
    patterns = (_parts(a.artifact_shards, "artifacts") + _parts(a.sibling_shards, "artifact_siblings")
                + ["data/repos/*.parquet", "README.md"])
    path = snapshot_download(REPO_ID, repo_type="dataset", revision=a.revision, allow_patterns=patterns,
                             local_dir=str(gslib.HF_DIR), max_workers=a.workers)
    n = sorted(Path(path).glob("data/*/*.parquet"))
    print(f"{len(n)} parquet files, {sum(f.stat().st_size for f in n) / 1e9:.2f} GB under {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
