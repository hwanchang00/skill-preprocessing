#!/usr/bin/env bash
# One entry point per stage, in order. Every stage is resumable: run it again and it continues.
#   ./run.sh <stage> [extra args passed to the stage]
# Stages: download select ingest rules dedup pool | security projdep s1 | docker s2 | final s4
set -euo pipefail
cd "$(dirname "$0")"
PY=${PY:-.venv/bin/python}
G=data/gs
stage=${1:-help}; shift || true
case "$stage" in
  download) $PY gs/g0_download.py "$@" ;;                       # ~13 GB parquet
  select)   $PY gs/g1_select.py "$@" ;;                         # metadata only, ~1 min
  ingest)   $PY gs/g2_ingest.py run "$@" ;;                     # skill folders under data/raw/gitskills
  rules)    $PY -I sc_tools/s3_rules.py --resume "$@" ;;        # CPU heavy: ~0.3 core-s per skill (--workers N)
  dedup)    $PY -I sc_tools/s4_dedup.py "$@" ;;
  pool)     $PY gs/g3_pool.py "$@" ;;                           # -> data/final/pool.jsonl
  security) $PY gs/g5_security.py judge "$@" ;;                 # LLM
  projdep)  $PY gs/g4_projdep.py --after $G/security.jsonl "$@" ;;                              # LLM
  s1)       $PY tools/s1_judge.py --n 3 --after $G/security.jsonl --after $G/projdep.jsonl "$@" ;;   # LLM
  docker)   $PY tools/pod.py setup && $PY tools/pod.py selftest && $PY tools/images.py build ;;
  s2)       mkdir -p data/s2_logs
            $PY tools/s2_run.py --after $G/security.jsonl --after $G/projdep.jsonl "$@" ;;      # LLM + Docker
  final)    $PY gs/g6_final.py "$@" ;;                          # -> data/skills_final.jsonl
  s4)       $PY -m tools.s4_decompose run --set final --repair critical_only --out data/subskills.jsonl "$@" ;;  # LLM
  *) sed -n '2,4p' "$0"; exit 1 ;;
esac
