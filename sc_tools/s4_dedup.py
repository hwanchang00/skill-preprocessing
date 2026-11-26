"""Near-duplicate clustering (from skill-collection/tools/s4_dedup.py; the registry-specific parts were replaced).

GitSkills already keeps one representative per identical file, so exact duplicates are rare here; what this stage
finds are edited copies (word 5-gram MinHash, Jaccard >= 0.7 = one cluster). One canonical member per cluster stays
in the pool, the rest become variants.

Canonical order inside a cluster: passes the rules > well-known publisher > most-starred repo that carries the
content (max_stars) > number of repos with an identical copy (n_copy_repos) > concreteness > uid.

Global computation: rebuilt from scratch each run. By default only packages that passed the rules are clustered
(--all clusters every fetched package; memory grows with the number of packages, about 12 KB each).

Inputs:  data/stage2/fetched_gitskills.jsonl (status == "ok"), data/stage3/rules.jsonl, data/gs/candidates.jsonl
Outputs: data/stage4/dedup.jsonl, stage4_stats.json

Usage: .venv/bin/python -I sc_tools/s4_dedup.py [--workers N] [--near-threshold 0.7] [--all] [--limit N]

Package contents are UNTRUSTED DATA: only read as text, never executed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import multiprocessing as mp
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import numpy as np  # noqa: E402
from common import (CANDIDATES, DATA, FETCHED_FILES, ROOT, normalize_for_hash, now_iso, parse_frontmatter,  # noqa: E402
                    read_jsonl, sha256_bytes, split_frontmatter, write_jsonl)

NUM_PERM = 128
NEAR_THRESHOLD = 0.7      # pool near-dup clusters
# datasketch weights = (false-positive weight, false-negative weight): favour recall; every candidate is
# verified with an exact Jaccard afterwards, so extra candidates only cost time.
LSH_WEIGHTS = (0.2, 0.8)
LSH_SLACK = 0.1           # LSH threshold = verify threshold - slack
GRAM_N = 5
GRAM_N_SHORT = 3
SHORT_TOKENS = 30         # bodies with fewer word tokens use 3-grams (fewer than 3 tokens -> unigrams)

SKILLSSH_OFFICIAL_OWNERS = {
    "anthropics", "openai", "google", "nvidia", "microsoft", "aws", "awslabs", "dotnet", "github", "vercel",
    "vercel-labs", "forcedotcom", "huggingface", "stripe", "cloudflare", "elastic", "hashicorp", "shopify",
    "figma", "mongodb", "supabase",
}


def is_official(owner: str | None) -> bool:
    return bool(owner) and owner.lower() in SKILLSSH_OFFICIAL_OWNERS


# ── text -> shingles / minhash ───────────────────────────────────────────────
_TOK = re.compile(r"\w+", re.U)
_MASK64 = (1 << 64) - 1
_rng = np.random.RandomState(20261106)
_PERM_A = (_rng.randint(1, 2**62, NUM_PERM, dtype=np.uint64) * 2 + 1).astype(np.uint64)   # odd multipliers
_PERM_B = _rng.randint(0, 2**62, NUM_PERM, dtype=np.uint64).astype(np.uint64)
_GRAM_MULT = [np.uint64(c) for c in (0x9E3779B97F4A7C15, 0xC2B2AE3D27D4EB4F, 0x165667B19E3779F9, 0x27D4EB2F165667C5,
                                      0xD6E8FEB86659FD93, 0xFF51AFD7ED558CCD, 0xC4CEB9FE1A85EC53, 0x94D049BB133111EB)]
_tok_cache: dict[str, int] = {}


def _tok_hash(t: str) -> int:
    h = _tok_cache.get(t)
    if h is None:
        h = int.from_bytes(hashlib.blake2b(t.encode("utf-8", "replace"), digest_size=8).digest(), "little")
        if len(_tok_cache) < 2_000_000:
            _tok_cache[t] = h
    return h


def tokens_of(body: str) -> list[str]:
    return _TOK.findall(body.lower())


def shingle_hashes(body: str) -> np.ndarray:
    """Sorted unique uint64 hashes of word 5-grams (3-grams for short bodies, unigrams for tiny)."""
    toks = tokens_of(body)
    nt = len(toks)
    if nt == 0:
        return np.empty(0, dtype=np.uint64)
    n = GRAM_N if nt >= SHORT_TOKENS else GRAM_N_SHORT
    n = min(n, nt)
    th = np.fromiter((_tok_hash(t) for t in toks), dtype=np.uint64, count=nt)
    m = nt - n + 1
    g = np.zeros(m, dtype=np.uint64)
    with np.errstate(over="ignore"):
        for k in range(n):
            g += th[k:k + m] * _GRAM_MULT[k]
        g ^= g >> np.uint64(29)
        g *= np.uint64(0xBF58476D1CE4E5B9)
        g ^= g >> np.uint64(32)
        g += np.uint64(n)                  # n is part of the shingle identity (3-gram never equals 5-gram)
    return np.unique(g)


def minhash_values(sh: np.ndarray) -> np.ndarray:
    """128 x uint32 MinHash signature of a shingle-hash array (multiply-shift permutations)."""
    if sh.size == 0:
        return np.full(NUM_PERM, 0xFFFFFFFF, dtype=np.uint32)
    x = (sh ^ (sh >> np.uint64(32))) & np.uint64(0xFFFFFFFF)
    out = np.empty(NUM_PERM, dtype=np.uint32)
    with np.errstate(over="ignore"):
        for lo in range(0, NUM_PERM, 32):          # chunk to bound memory for large bodies
            a = _PERM_A[lo:lo + 32, None]
            b = _PERM_B[lo:lo + 32, None]
            hv = (a * x[None, :] + b) >> np.uint64(32)
            out[lo:lo + 32] = hv.min(axis=1).astype(np.uint32)
    return out


def jaccard(a: np.ndarray, b: np.ndarray) -> float:
    if a.size == 0 or b.size == 0:
        return 0.0
    inter = np.intersect1d(a, b, assume_unique=True).size
    return inter / (a.size + b.size - inter)


def prepare_text(uid: str, raw: bytes) -> dict:
    """Everything Stage 4 needs from one SKILL.md (bytes)."""
    text = raw.decode("utf-8", "replace")
    fm_text, body = split_frontmatter(text)
    fm_name = None
    if fm_text is not None:
        fm, _, _ = parse_frontmatter(text)
        if fm and fm.get("name") is not None:
            fm_name = str(fm.get("name")).strip().lower() or None
    norm = normalize_for_hash(body)
    sh = shingle_hashes(norm)
    return {"uid": uid, "raw_sha": sha256_bytes(raw), "body_hash": hashlib.sha256(norm.encode("utf-8")).hexdigest(),
            "fm_name": fm_name, "sh": sh, "mh": minhash_values(sh), "body_chars": len(norm)}


def _find_skill_md(pkg: Path) -> Path | None:
    p = pkg / "SKILL.md"
    if p.is_file():
        return p
    try:
        for q in pkg.iterdir():
            if q.name.lower() == "skill.md" and q.is_file():
                return q
    except OSError:
        pass
    return None


def _worker(item: tuple[str, str]) -> dict | None:
    uid, path = item
    try:
        p = Path(path)
        if p.is_dir():
            p = _find_skill_md(p)
        if p is None:
            return None
        return prepare_text(uid, p.read_bytes())
    except OSError:
        return None


def prepare_many(items: list[tuple[str, str]], workers: int) -> list[dict | None]:
    if workers <= 1 or len(items) < 200:
        return [_worker(i) for i in items]
    with mp.Pool(workers) as pool:
        return list(pool.imap(_worker, items, chunksize=32))


# ── LSH + union-find ─────────────────────────────────────────────────────────
def _mk_minhash(hv: np.ndarray):
    from datasketch import MinHash
    return MinHash(num_perm=NUM_PERM, hashvalues=hv, scheme="affine32")


def _mk_lsh(threshold: float):
    from datasketch import MinHashLSH
    return MinHashLSH(threshold=max(0.05, threshold - LSH_SLACK), num_perm=NUM_PERM, weights=LSH_WEIGHTS)


class UnionFind:
    def __init__(self, n: int):
        self.p = list(range(n))

    def find(self, x: int) -> int:
        p = self.p
        while p[x] != x:
            p[x] = p[p[x]]
            x = p[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if ra > rb:
                ra, rb = rb, ra
            self.p[rb] = ra


def build_clusters(docs: list[dict], threshold: float = NEAR_THRESHOLD) -> tuple[list[int], list[int]]:
    """docs need body_hash, sh, mh. Returns (exact_group_id[i], cluster_root[i]) (both = index of a doc).

    Exact groups (same normalized body hash) always share a cluster; near-dup merges use LSH candidates
    verified with exact Jaccard >= threshold.
    """
    n = len(docs)
    uf = UnionFind(n)
    first: dict[str, int] = {}
    egroup = [0] * n
    for i, d in enumerate(docs):
        j = first.setdefault(d["body_hash"], i)
        egroup[i] = j
        if j != i:
            uf.union(j, i)
    reps = sorted(first.values())            # one doc per exact group goes into the LSH
    lsh = _mk_lsh(threshold)
    for i in reps:
        if docs[i]["sh"].size == 0:
            continue
        mh = _mk_minhash(docs[i]["mh"])
        for j in lsh.query(mh):
            if uf.find(i) != uf.find(j) and jaccard(docs[i]["sh"], docs[j]["sh"]) >= threshold:
                uf.union(i, j)
        lsh.insert(i, mh)
    return egroup, [uf.find(i) for i in range(n)]


# ── canonical ordering ───────────────────────────────────────────────────────
def canonical_key(m: dict) -> tuple:
    """Sort key (ascending = better). Missing values rank last."""
    def tri(v):  # pass first, then known-fail, unknown last
        return 0 if v is True else (1 if v is False else 2)
    conc = m.get("concreteness")
    return (tri(m.get("s3_pass")), 0 if m.get("official") else 1, -(m.get("max_stars") or 0),
            -(m.get("n_copy_repos") or 0), -(conc if conc is not None else -1.0), m["uid"])


# ── data loading ─────────────────────────────────────────────────────────────
def last_wins(path: Path) -> dict[str, dict]:
    d = {}
    for r in read_jsonl(path):
        if "uid" in r:
            d[r["uid"]] = r
    return d


def load_inputs(limit: int | None = None, only_pass: bool = True) -> dict:
    fetched: dict[str, dict] = {}
    for fn in FETCHED_FILES:
        for u, r in last_wins(DATA / "stage2" / fn).items():
            fetched[u] = r
    rules = last_wins(DATA / "stage3" / "rules.jsonl")
    ok = {u: r for u, r in fetched.items() if r.get("status") == "ok" and r.get("pkg_dir")}
    if only_pass:
        ok = {u: r for u, r in ok.items() if (rules.get(u) or {}).get("pass") is True}
    uids = sorted(ok)
    if limit:
        uids = uids[:limit]
    cands = {}
    for r in read_jsonl(DATA / "gs" / "candidates.jsonl" if not CANDIDATES.exists() else CANDIDATES):
        if r.get("uid") in ok:
            cands[r["uid"]] = {k: r.get(k) for k in ("owner", "max_stars", "n_copy_repos")}
    return {"fetched": ok, "fetched_all_n": len(fetched), "uids": uids, "cands": cands, "rules": rules}


def member_meta(uid: str, fr: dict, inp: dict) -> dict:
    cand = inp["cands"].get(uid) or {}
    rule = inp["rules"].get(uid)
    owner = fr.get("owner") or cand.get("owner")
    return {"uid": uid, "source": fr.get("source") or "gitskills", "owner": owner,
            "s3_pass": bool(rule.get("pass")) if rule is not None and "pass" in rule else None,
            "concreteness": ((rule or {}).get("features") or {}).get("concreteness"),
            "official": is_official(owner), "max_stars": cand.get("max_stars"),
            "n_copy_repos": cand.get("n_copy_repos")}


# ── main ─────────────────────────────────────────────────────────────────────
def main() -> int:
    global DATA
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=min(64, os.cpu_count() or 4))
    ap.add_argument("--near-threshold", type=float, default=NEAR_THRESHOLD)
    ap.add_argument("--all", action="store_true", help="cluster every fetched package, not only rule-passing ones")
    ap.add_argument("--limit", type=int, default=None, help="debug: only first N uids")
    ap.add_argument("--data-dir", default=str(DATA), help="debug/test: alternate data dir (stage1-3 inputs, stage4 output)")
    ap.add_argument("--out-dir", default=None)
    args = ap.parse_args()
    DATA = Path(args.data_dir)
    out_dir = Path(args.out_dir) if args.out_dir else DATA / "stage4"

    inp = load_inputs(args.limit, only_pass=not args.all)
    uids_all = inp["uids"]
    print(f"[s4] ok packages: {len(uids_all)} (fetched rows total {inp['fetched_all_n']})", flush=True)

    items = [(u, str(ROOT / inp["fetched"][u]["pkg_dir"])) for u in uids_all]
    prepared = prepare_many(items, args.workers)
    docs, uids, missing = [], [], []
    for u, d in zip(uids_all, prepared):
        if d is None:
            missing.append(u)
        else:
            docs.append(d)
            uids.append(u)
    print(f"[s4] read+shingled {len(docs)} (missing SKILL.md: {len(missing)})", flush=True)

    egroup, root = build_clusters(docs, args.near_threshold)
    n = len(docs)
    members = [member_meta(u, inp["fetched"][u], inp) for u in uids]
    by_root: dict[int, list[int]] = defaultdict(list)
    for i, r in enumerate(root):
        by_root[r].append(i)

    # ── canonical + dedup rows
    cluster_id_of = {}
    canon_of = {}
    for r, idxs in by_root.items():
        best = min(idxs, key=lambda i: canonical_key(members[i]))
        cid = "c_" + hashlib.sha1(min(uids[i] for i in idxs).encode()).hexdigest()[:12]
        for i in idxs:
            cluster_id_of[i] = cid
            canon_of[i] = uids[best]
    dedup_rows = []
    for i in range(n):
        dedup_rows.append({"uid": uids[i], "exact_group": "e_" + docs[i]["body_hash"][:16], "cluster_id": cluster_id_of[i],
                           "cluster_size": len(by_root[root[i]]), "canonical_uid": canon_of[i],
                           "is_canonical": canon_of[i] == uids[i]})

    write_jsonl(out_dir / "dedup.jsonl", dedup_rows)

    # ── stats
    sizes = Counter(len(v) for v in by_root.values())
    hist = {"1": sizes.get(1, 0), "2": sizes.get(2, 0), "3-5": 0, "6-10": 0, "11-50": 0, "51+": 0}
    for s, c in sizes.items():
        if 3 <= s <= 5:
            hist["3-5"] += c
        elif 6 <= s <= 10:
            hist["6-10"] += c
        elif 11 <= s <= 50:
            hist["11-50"] += c
        elif s > 50:
            hist["51+"] += c
    cross = sum(1 for idxs in by_root.values() if len({members[i]["source"] for i in idxs}) > 1)
    stats = {
        "generated_at": now_iso(), "n_packages": n, "n_missing_skill_md": len(missing),
        "n_exact_groups": len(set(egroup)), "n_exact_dup_members": n - len(set(egroup)),
        "n_clusters": len(by_root), "n_canonical": sum(r["is_canonical"] for r in dedup_rows),
        "cluster_size_hist": hist, "max_cluster_size": max(sizes) if sizes else 0,
        "cross_source_clusters": cross,
        "canonical_by_source": dict(Counter(members[i]["source"] for i in range(n) if dedup_rows[i]["is_canonical"])),
        "only_rule_passing": not args.all,
    }
    (out_dir / "stage4_stats.json").write_text(json.dumps(stats, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(stats, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
