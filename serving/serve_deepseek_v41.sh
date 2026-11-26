#!/usr/bin/env bash
# Example: serve DeepSeek-V4.1-Flash-1017 with vLLM for this pipeline. Adjust GPUS / TP to the server.
# This is the command we ran on 4 GPUs (143 GB each). The model name the pipeline sends is --served-model-name,
# which must equal "model" in serving/endpoint.json. Bind to 127.0.0.1: S2 containers must not reach the server.
set -euo pipefail
GPUS=${GPUS:-0,1,2,3}
TP=${TP:-4}                      # tensor-parallel size = number of GPUs in $GPUS
PORT=${PORT:-8041}
CUDA_VISIBLE_DEVICES=$GPUS vllm serve deepseek-ai/DeepSeek-V4.1-Flash-1017 \
  --served-model-name deepseek-v4.1-flash \
  --host 127.0.0.1 --port "$PORT" \
  --tensor-parallel-size "$TP" \
  --max-model-len 1048576 \
  --engram-config '{"cpu_offload":true}' --language-model-only \
  --tokenizer-mode deepseek_v41 --reasoning-parser deepseek_v41 \
  --tool-call-parser deepseek_v41 --enable-auto-tool-choice
# Check:  curl -s http://127.0.0.1:$PORT/v1/models
# Optional: add --api-key <key> and put the same key in serving/endpoint.json ("api_key").
