# skill-preprocessing-export: GitSkills 전처리와 sub-skill 분해

GitSkills(https://huggingface.co/datasets/mvaccargiu/gitskills, SKILL.md 380만 개)를 skill pool로 만들고 sub-skill 카드로 분해하는 코드다. 이 디렉터리 하나로 돈다(다른 repo 경로를 읽지 않는다).

- **입력**: GitSkills parquet (HF에서 받음, 약 13 GB)
- **출력**: `data/skills_final.jsonl`(skill별 판정과 usable 여부), `data/subskills.jsonl`(sub-skill 카드), `data/raw/gitskills/`(skill 폴더)
- **필요한 것**: Python 3.11+, Docker, OpenAI 호환 LLM 서버(DeepSeek-V4.1-Flash-1017을 vLLM으로 띄움), 외부 네트워크(HF, Docker Hub, PyPI, npm, Debian)
- 이전 run(2026-11-08, skills.sh·ClawHub skill 대상)에서 쓴 규칙 엔진과 S1·S2·S4 코드를 그대로 가져왔고 입력 경로만 바꿨다. skills.sh·ClawHub 수집 코드는 넣지 않았다. 아래에서 "이전 run"은 이 run을, "우리 서버"는 이 코드를 만든 쪽 서버를 말한다.

## 1. 단계

| 순서 | `./run.sh` | 스크립트 | LLM | 하는 일 | 주 출력 |
|---|---|---|---|---|---|
| 0 | `download` | `gs/g0_download.py` | | parquet 받기 | `data/gitskills_hf/` |
| 1 | `select` | `gs/g1_select.py` | | 메타데이터만으로 후보 고르기 (**repo star 10 이상**), 사본 수·star·skill 세트 붙이기 | `data/gs/candidates.jsonl` |
| 2 | `ingest` | `gs/g2_ingest.py` | | skill 폴더 만들기 (**새 코드**) | `data/raw/gitskills/`, `data/stage2/fetched_gitskills.jsonl` |
| 3 | `rules` | `sc_tools/s3_rules.py` | | 규칙 v3.1 (SAFE·SBX·INT·LANG·QUAL), 실행하지 않음 | `data/stage3/rules.jsonl` |
| 4 | `dedup` | `sc_tools/s4_dedup.py` | | near-dup cluster (MinHash, Jaccard 0.7) | `data/stage4/dedup.jsonl` |
| 5 | `pool` | `gs/g3_pool.py` | | 규칙·라이선스·**strict tier**·중복·owner 상한을 적용해 pool 확정 | `data/final/pool.jsonl`, `REPORT.md` |
| 6 | `security` | `gs/g5_security.py` | O | 보안 판정 (**새 코드**) | `data/gs/security.jsonl` |
| 7 | `projdep` | `gs/g4_projdep.py` | O | 프로젝트 종속 판정 (**새 코드**) | `data/gs/projdep.jsonl` |
| 8 | `s1` | `tools/s1_judge.py` | O | skill card 판정 (3표 투표) | `data/s1_cards.jsonl` |
| 9 | `docker`, `s2` | `tools/s2_run.py` | O | Docker에서 설치 → 오프라인 smoke | `data/s2_exec.jsonl` |
| 10 | `final` | `gs/g6_final.py` | | 전부 합치기, 깔때기 보고서 | `data/skills_final.jsonl`, `skills_final_report.md` |
| 11 | `s4` | `tools/s4_decompose.py` | O | sub-skill 분해 (프롬프트 r3) | `data/subskills.jsonl` |

- 모든 단계는 **이어서 실행**된다. 같은 명령을 다시 주면 끝난 uid는 건너뛴다.
- 단계는 skill을 지우지 않고 **표시만 한다**. 다음 단계는 `--after <앞 단계 출력>`으로 통과한 것만 읽는다(`tools/poolio.py`). 그래서 순서를 바꾸거나 기준을 바꿔도 앞 결과를 다시 쓸 수 있다.
- 보안 판정은 반드시 S2 앞에 둔다. S2는 skill 코드를 실행한다.

## 2. 실행

```bash
uv venv .venv -p 3.12 && uv pip install -p .venv/bin/python -r requirements.txt
#   uv가 없으면: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp serving/endpoint.example.json serving/endpoint.json      # base_url, model을 서버에 맞게 고친다
```

**LLM 서버 (예시)**: `serving/serve_deepseek_v41.sh`. 우리 서버의 GPU 4장(각 143 GB)에서 쓴 명령이다. GPU 수에 맞춰 `GPUS`, `TP`만 바꾸면 된다. `--host 127.0.0.1`로 띄운다(S2 컨테이너에서 닿지 않게).

```bash
GPUS=0,1,2,3 TP=4 PORT=8041 serving/serve_deepseek_v41.sh
curl -s http://127.0.0.1:8041/v1/models
```

**1단계: 시험 실행 (300개).** Docker 경로를 우리 서버에서 돌려 보지 못했으므로, 전체를 돌리기 전에 300개로 끝까지 한 번 돌려 확인한다. 이미지 빌드를 포함해 1시간 안쪽이면 끝난다.

```bash
./run.sh download
./run.sh docker                               # 네트워크 생성 + selftest + family 이미지 빌드 (서버당 한 번)
./run.sh select --sample 300 --seed 1         # 300개만
./run.sh ingest && ./run.sh rules && ./run.sh dedup && ./run.sh pool
./run.sh security && ./run.sh projdep && ./run.sh s1
./run.sh s2 && ./run.sh final && ./run.sh s4
cat data/skills_final_report.md
```

확인할 것:
- `./run.sh docker`의 selftest 출력에 `net_offline: NONET`, `import_offline: true`, `online_ok: true`가 있다.
- `data/skills_final_report.md`에서 usable이 0이 아니고, "S2 상태"에 `no_deps`와 `pass`가 나온다. S2에는 약 30개가 들어가고 그중 절반쯤이 컨테이너를 쓴다. S2 탈락 사유가 거의 전부 `fail_install`이면 Docker 쪽 문제이므로 전체를 돌리지 않는다.
- `data/subskills.jsonl`에 행이 생긴다.

**2단계: 전체 실행.** `--sample` 없이 같은 순서로 돌린다. 시험 실행에서 끝난 skill은 건너뛴다. 병렬 수는 아래 "서버 자원에 맞추기"의 값을 넘긴다.

```bash
./run.sh select
./run.sh ingest && ./run.sh rules && ./run.sh dedup && ./run.sh pool
./run.sh security && ./run.sh projdep
./run.sh s1                                   # S2를 같이 돌리려면 아래 "S1과 S2 겹쳐 돌리기"
./run.sh s2 && ./run.sh final && ./run.sh s4
```

오래 걸리는 단계는 `setsid nohup ./run.sh <단계> > <로그 파일> 2>&1 &`로 띄운다. 중간에 끊겨도 같은 명령을 다시 주면 이어서 한다.

**LLM 전에 규칙으로 줄이는 기준** (기본으로 들어가 있다):

| 기준 | 단계 | 내용 |
|---|---|---|
| repo star 10 이상 | `select` | 같은 SKILL.md를 가진 repo 중 star가 가장 많은 repo(`max_stars`) 기준. 바꾸려면 `--min-stars N` |
| strict tier | `pool` | skills.sh·ClawHub 검수에서 나쁜 skill(thin, meta, persona만, template, OS 전용, 대화형, 실행 위험 여러 개)을 예측했던 경고가 하나도 없는 skill만 남긴다 |

- 후보는 1,560,724개(star 조건 없음, 우리 서버에서 확인)에서 star 10 이상으로 약 49만 개가 된다.
- LLM 입력(pool)은 **약 8만 개**로 추정한다. 4.4만 개 표본의 star 구간별 남는 비율을 곱한 값이고, 전체 규모의 중복 제거와 owner 상한이 더 걸리므로 실제는 이보다 작다.
- star는 품질 신호가 아니다. 규칙 통과율이 star 구간마다 26–32%로 비슷하다. star로 자르는 것은 양을 줄이는 것이다.

비용 감 (star 10 이상 기준. 우리 서버 실측과 이전 run 값으로 환산):

| 단계 | 근거 | star 10 이상 전체 |
|---|---|---|
| select | 전체 30 s | 그대로 |
| ingest | 4.4만 개 27 s (8 worker), 폴더 1.9 GB | 약 5분, 약 22 GB |
| rules | skill당 약 0.31 core·초, 통과 28% | 약 42 core·시간 (32코어면 1.5시간쯤) |
| dedup, pool | 1.2만 개 10 s | 수 분 |
| security, projdep, s1, s2, s4 | pool 1만 개당 약 8–9시간 (GPU 4장, 이전 run 처리량) | pool 8만이면 약 65시간 (GPU 8장이면 아래 참고) |

LLM 단계의 처리량은 이전 run(DeepSeek-V4-Flash) 값이다. V4.1-Flash-1017은 재지 않았으므로 실제 시간은 달라질 수 있다.

### 서버 자원에 맞추기

각 단계의 병렬 수는 기본값이 서버를 모르고 정한 값이다. **아래 표를 보고 서버에 맞게 정해서 넘긴다.** 예시는 **GPU 8장, CPU 128코어** 기준이다. 옵션은 `./run.sh <단계> <옵션>`으로 넘기면 그대로 전달된다.

**CPU 단계** (LLM 없음, 차례로 돈다)

| 단계 | 옵션 | 기본값 | 예시 (128코어) | 메모 |
|---|---|---|---|---|
| select | `--threads` | 모든 코어 | `./run.sh select --threads 32` | 30초 정도라 크게 상관없다 |
| ingest | `--workers` | min(16, 코어 수) | `./run.sh ingest --workers 16` | 디스크 쓰기가 병목이라 늘려도 큰 차이 없다 |
| rules | `--workers` | min(96, 코어 수) | `./run.sh rules --workers 96` | 약 42 core·시간 → 약 30분 |
| dedup | `--workers` | min(64, 코어 수) | `./run.sh dedup --workers 32` | |

**LLM 서버 (GPU 8장)**

`serving/serve_deepseek_v41.sh`는 우리가 쓴 GPU 4장 명령이다(모델 한 벌, TP=4). 8장이면 모델을 두 벌 띄워 처리량을 약 2배로 한다.

- 방법 1: vLLM 하나에 두 벌. endpoint가 하나라 다른 설정은 그대로다. V4.1 빌드(engram `cpu_offload`)에서 이 조합이 되는지는 확인하지 않았다.

  ```bash
  CUDA_VISIBLE_DEVICES=0,1,2,3,4,5,6,7 vllm serve deepseek-ai/DeepSeek-V4.1-Flash-1017 \
    --served-model-name deepseek-v4.1-flash --host 127.0.0.1 --port 8041 \
    --tensor-parallel-size 4 --data-parallel-size 2 \
    --max-model-len 1048576 --engram-config '{"cpu_offload":true}' --language-model-only \
    --tokenizer-mode deepseek_v41 --reasoning-parser deepseek_v41 \
    --tool-call-parser deepseek_v41 --enable-auto-tool-choice
  ```

- 방법 2: 방법 1이 안 되면 서버를 두 개 띄운다(`GPUS=0,1,2,3 PORT=8041`, `GPUS=4,5,6,7 PORT=8042`로 스크립트를 두 번). 두 번째 서버용 endpoint 파일을 만들고, 단계마다 나눠 보낸다(예: S1은 8041, S4는 `SPX_ENDPOINT=serving/endpoint_8042.json ./run.sh s4`).

**LLM 동시 요청 수**

| 단계 | 옵션 | 기본값 | 예시 (GPU 8장, 모델 두 벌) |
|---|---|---:|---:|
| security | `--concurrency` | 64 | 128 |
| projdep | `--concurrency` | 96 | 128 |
| s1 | `--concurrency` | 128 | 128 |
| s2 (검사 명령 생성) | `--llm` | 24 | 32 |
| s4 | `--concurrency` | 48 | 96 |

- security, projdep, s1은 요청 하나에 답 3개(n=3)를 받으므로 서버 안에서는 요청 수의 3배가 돈다.
- 정하는 법: 돌리는 동안 vLLM 대기 요청 수를 본다.

  ```bash
  curl -s http://127.0.0.1:8041/metrics | grep -E "^vllm:num_requests_(running|waiting)\{"
  ```

  waiting이 늘 0이면 동시 수를 올린다. waiting이 계속 쌓이면 더 올려도 빨라지지 않는다.
- 요청 시간 제한은 판정 단계 15–20분, S4 60분이다. 대기열이 너무 길면 시간 제한에 걸려 재시도하며 낭비한다. 로그에 timeout이나 재시도가 보이면 동시 수를 낮춘다.

**S2 (Docker)**

| 설정 | 기본값 (128코어) | 예시 |
|---|---|---|
| `SPX_MAX_CONTAINERS` (동시 컨테이너 수) | min(16, 코어/2) = 16 | 32 |
| `SPX_MAX_CPU` (컨테이너 CPU 합) | 코어의 75% = 96 | 64 |
| `--cpu`, `--memory` (컨테이너 하나) | 2, 4Gi | 2, 4Gi |

```bash
SPX_MAX_CONTAINERS=32 SPX_MAX_CPU=64 ./run.sh s2 --llm 32
```

- 32개 × 4 GB = 메모리 128 GB다. vLLM의 engram `cpu_offload`도 호스트 메모리를 쓰므로 `free -g`로 남는 양을 보고 정한다.
- 컨테이너 CPU 합은 vLLM이 쓸 CPU를 남기고 정한다.

**S1과 S2 겹쳐 돌리기**

S1은 GPU, S2는 주로 CPU(Docker)를 쓰므로 같이 돌릴 수 있다. S2를 `--follow`로 띄우면 S1 카드가 쌓이는 대로 처리한다.

```bash
./run.sh s1 --concurrency 128                                   # 터미널 1
SPX_MAX_CONTAINERS=32 SPX_MAX_CPU=64 ./run.sh s2 --follow --llm 32  # 터미널 2
touch data/S1_DONE        # S1이 끝난 뒤. S2는 남은 skill을 마치고 끝난다
```

**예상 시간 (GPU 8장, CPU 128코어, pool 8만)**: rules 약 30분, LLM 단계 약 33시간(GPU 4장 65시간의 절반. 모델 두 벌이 될 때). V4.1 처리량은 재지 않았으므로 실제 시간은 달라질 수 있다.

## 3. 새로 만든 세 가지

### 3.1 ingest (`gs/g1_select.py`, `gs/g2_ingest.py`)

- GitSkills는 SKILL.md가 나온 곳마다 한 행이고, 같은 내용끼리 대표 하나(`dedup_primary`)에만 본문과 폴더 내용이 있다. 후보는 대표 행이다.
- 사본은 버리지 않고 센다. **같은 파일이 몇 개 repo에 있는가(`n_copy_repos`)** 가 이 데이터에서 얻을 수 있는 유일한 인기도·이식성 신호다. 대표가 있는 repo는 임의라서 star는 사본 중 최대값(`max_stars`)을 쓴다.
- 폴더의 다른 파일은 `artifact_siblings`에서 가져온다. 데이터셋은 텍스트 파일 일부만 내용을 담고 있다(약 100 KB 이하, 항목 약 100개 이하 폴더). 이미지·폰트·큰 파일은 목록과 sha만 있다.
  - 빠진 파일이 있으면 빼지 않고 표시한다: `complete`, `n_missing`, `missing_text`, `missing`.
  - 선택 사항: `.venv/bin/python gs/g2_ingest.py fetch-missing`을 돌리면 빠진 텍스트 파일을 GitHub raw에서 받는다. git blob sha가 데이터셋과 같을 때만 쓴다. 받은 뒤에는 `./run.sh rules --rebuild`부터 다시 돌린다.
- 하위 폴더에 SKILL.md가 따로 있으면 다른 skill이므로 부모 패키지에 넣지 않는다.
- 파일 300개 초과(대개 repo 루트의 SKILL.md)는 `too_many_files`로 뺀다.
- 시험: SKILL.md 43,888개 모두 git blob sha가 데이터셋과 일치했다.

### 3.2 보안 판정 (`gs/g5_security.py`)

registry(skills.sh audit, ClawHub scan)가 주던 판정이 GitSkills에는 없다. 그리고 **GitSkills 안에 악성 skill이 실제로 있다**: `lxyeternal/MalSkillBench`의 malware 표본 2,748개가 후보에 들어온다.

| 층 | 방법 | 위치 |
|---|---|---|
| 1 | SAFE 규칙 13종 (기존) | `rules` 단계. 걸리면 pool에 안 들어온다 |
| 2 | 출처 이름 검사: repo·경로에 `malware`, `malicious-skills`, `jailbreak` 등 | `security` 단계, LLM 없음 |
| 3 | LLM 판정: SKILL.md + **스크립트 전문**을 읽고 severity none/low/medium/high와 인용 근거를 낸다. 3표 중앙값, none·low만 통과 | `security` 단계 |
| 선택 | 공개 scanner(Cisco `skill-scanner`, 정적 분석만): `.venv/bin/python gs/g5_security.py scan --scanner <skill-scanner 경로>` | 표시만 한다. `--scanner-block high`를 주면 탈락에 쓴다 |

- LLM에는 repo 이름과 경로를 주지 않는다. 내용만으로 판정하게 하고, 이름 검사는 2층에서 따로 한다.
- 시험 (MalSkillBench 표본, 2층은 끄고 본 숫자):
  - malware 2,748개 중 SAFE 규칙이 1,390개(51%)를 잡는다. 다른 규칙까지 합쳐도 397개(14%)는 **규칙을 전부 통과**한다.
  - 그 397개에서 30개를 뽑아 LLM에 주면 21개(70%)를 medium 이상으로 본다. 놓친 9개는 실행 코드 없이 문장으로만 agent 행동을 바꾸려는 유형이다.
  - benign 표시 25개 중 1개, 일반 pool 15개 중 1개를 medium으로 봤다.
  - 표본이 30개라 오차가 크다. 전체를 돌리기 전에 MalSkillBench 전체로 다시 재는 것을 권한다(`select --where "repo_full_name = 'lxyeternal/MalSkillBench'"`).
- scanner는 별도 venv에 설치한다(`uv pip install cisco-ai-skill-scanner`, Python 3.11+). 규칙만으로는 재현율이 낮다(프로젝트 자체 측정 HIGH 기준 7.7%). skill당 약 5초.
- `pool` 단계의 taint: `SAFE_MALWARE_LURE`에 걸린 skill이 하나라도 있는 repo는 통째로 뺀다(`--taint repo`). mirror repo 하나에서 770개가 빠진 예가 있으니 `data/final/REPORT.md`의 taint 표를 확인한다.

### 3.3 프로젝트 종속 판정 (`gs/g4_projdep.py`)

프로젝트가 자기 agent용으로 둔 skill(`.claude/skills/...`)은 그 repo의 파일이나 스크립트를 읽어야 동작하는 경우가 많다. 빈 workspace에 skill 폴더만 넣는 우리 용도에는 쓸 수 없다.

- **repo 없이 알 수 있는 것**: 데이터셋에는 skill 폴더와 repo 메타데이터만 있다. 그래서 "그 파일이 repo에 있는지"는 확인하지 못한다. 대신 **SKILL.md가 폴더 밖의 무엇을 요구하는지**를 본다. 폴더 밖 파일을 요구하면 실제 존재 여부와 상관없이 폴더만으로는 못 쓴다.
- 정적 신호(표시용): 폴더에 없는 경로 언급(`outside_paths`), repo 이름 언급, "this repo" 류 표현, repo 전용 명령(`pnpm --filter`, `make <target>`), 사본 repo 수, agent 디렉터리 여부.
- 판정은 LLM이 한다: `portable` / `adaptable`(프로젝트 이름은 나오지만 절차는 일반적) / `project_bound`. 근거 인용(`depends_on`)을 남긴다.
- **엄격하게 뺀다.** 실제 repo를 볼 수 없으므로, skill 자체가 분명히 보여 주는 경우만 뺀다. 둘 다 만족해야 뺀다.
  1. 3표가 **모두** `project_bound`다.
  2. 근거 인용 하나 이상이 아래 다섯 종류 중 하나이고, 그 인용이 skill 파일에 **실제로 있다**(코드가 확인, `quote_found`).
     - `repo_file`: repo의 다른 파일을 읽거나 고치는 것이 일의 본체
     - `repo_command`: 폴더에 없는 repo 스크립트·빌드 타깃 실행
     - `repo_source`: 그 repo의 소스 코드 자체를 고치거나 테스트
     - `internal_service`: 그 팀의 비공개 서비스
     - `sibling_skill`: 폴더에 없는 같은 repo의 다른 skill
- 프로젝트 이름 언급, 예시 경로, 공개 제품·API 의존, 다른 코드베이스에도 적용할 수 있는 규칙·아키텍처 조언, 사용자가 줄 수 있는 입력 파일은 사유가 아니다(프롬프트에 명시).
- 표가 갈렸거나 인용이 확인되지 않으면 남긴다. 다수결이 `project_bound`인데 남은 skill은 `scope = project_bound`, `bound_confirmed = false`로 보인다.
- 시험 (44개): 처음 기준(다수결)은 15개를 뺐고, 엄격 기준은 6개만 뺀다. 빠진 6개는 모두 분명하다.
  - 예: "Run TLC on `docs/tla/ThreadDispatch.tla`", "Edit `packages/app/src/plugin-registry.ts`", "After archiving, MUST run `docs-maintenance`"
  - 처음 기준으로 빠졌던 것 중 공개 제품 홍보(eyebot), 공개 도구(Lens Studio), 코딩 규칙(pytest 가이드) 등은 이제 남는다.
- 정적 신호만으로는 처음 기준의 15개 중 5개만 잡혔다(`rule_guess`). 그래서 정적 신호는 판정에 쓰지 않는다.
- `--no-llm`은 정적 신호만 낸다(게이트로는 못 쓴다).

## 4. Docker (S2)

`tools/pod.py`가 k8s pod 대신 Docker 컨테이너를 쓴다(API는 같다).

- **오프라인**: 설치는 네트워크를 켠 채 하고, 검사 전에 `docker network disconnect`로 컨테이너의 네트워크를 뗀다. 설치된 패키지는 디스크에 있으므로 import와 실행은 그대로 된다. 안 되는 것은 실행 시점에 받아 오는 것(모델, nltk 데이터 등)이고, 그게 바로 걸러내려는 대상이다.
- 떼어졌는지 `docker inspect`로 확인하고, 확인이 안 되면 오류를 낸다. 환경변수만 막고 넘어가는 경로는 없다.
- 네트워크는 컨테이너 단위로 바뀌므로 **컨테이너 하나에 skill 하나**다(`--batch 1 --per-pod 1`).
- family 이미지(py-data, docs, media, node)는 `tools/images.py`가 한 번 빌드한다. 조합(docs+node 등)은 처음 필요할 때 빌드한다.
- 동시 실행 상한: `SPX_MAX_CONTAINERS`(기본 min(16, 코어/2)), `SPX_MAX_CPU`(기본 코어의 75%).

서버에서 확인할 것:

| 항목 | 내용 |
|---|---|
| Docker 권한 | docker 그룹은 root와 같다. rootless podman은 network disconnect가 안 돼서 쓸 수 없다 |
| 외부 네트워크 | Docker Hub, PyPI, npm, Debian mirror, nodejs.org. proxy가 필요하면 `SPX_HTTP_PROXY`, `SPX_HTTPS_PROXY` |
| 설치 단계의 격리 | 온라인인 동안 컨테이너는 호스트가 갈 수 있는 사내망에 닿는다. LLM 서버는 127.0.0.1에 띄우고, 필요하면 `sudo docker/egress_guard.sh`로 사설 대역을 막는다 |
| 커널 공유 | 컨테이너는 VM이 아니다. `--cap-drop NET_RAW`, `no-new-privileges`, CPU·메모리·pid 상한을 건다. 더 강하게 하려면 `SPX_DOCKER_RUNTIME=runsc`(gVisor) |
| 디스크 | family 이미지 4–8개(각 1–3 GB) + skill 폴더 |
| 뒷정리 | 프로세스가 끝나면 컨테이너를 지운다. `kill -9`로 남으면 `python tools/pod.py cleanup --yes` |

**Docker 경로는 우리 서버에 Docker가 없어 실행해 보지 못했다.** 그래서 §2의 1단계(300개 시험 실행)를 먼저 한다. `./run.sh docker`나 시험 실행의 S2에서 오류가 나면 전체를 돌리지 말고 출력을 보내 달라. `./run.sh s2`도 시작할 때 Docker를 확인하고, 안 되면 바로 멈춘다.

## 5. 돌려받을 것

- `data/skills_final.jsonl`, `data/skills_final_report.md`, `data/final/`(pool, excluded, REPORT)
- `data/subskills.jsonl` (`pkg_dir`가 이 디렉터리 기준 상대 경로다)
- `data/raw/gitskills/` 중 usable skill의 폴더
- `data/gs/security.jsonl`, `data/gs/projdep.jsonl`, `data/s1_cards.jsonl`, `data/s2_exec.jsonl`

## 6. 우리 서버에서 확인한 것과 못 한 것

| | 상태 |
|---|---|
| select (전체 380만 행) | 실행함. 후보 1,560,724개 |
| ingest, rules, dedup, pool | 43,888개 표본으로 실행함 (표본은 star 조건 없이 뽑음). pool 7,892개 (strict tier 적용) |
| security, projdep | 70개, 44개 표본으로 실행함 (V4.1-Flash-1017) |
| s1, s4, final | 8개, 3개로 동작만 확인함. 압축을 새 폴더에 풀어 300개 표본으로 select부터 final까지 다시 확인함 |
| s2 (Docker) | **실행하지 못함.** Docker 앞 단계(의존성 분석)와 명령 구성만 확인 |
| 모델 교체 뒤 S1·S4 기준 재확인 | 하지 않음 (프롬프트는 이전 run의 V4-Flash로 보정한 것이다. 우리 쪽에서 할 일이다) |

알려진 한계:
- 라이선스: repo의 55%가 라이선스 표시가 없다. `license_class = unknown`으로 남긴다.
- 대형 mirror repo(한 owner가 3만 개)는 owner 상한 100으로만 줄인다.
- `INT_MISSING_REF`는 데이터셋이 파일을 안 담아서 생길 수도 있다. `excluded.jsonl`에 `maybe_ingest_artifact`로 표시한다.

## 7. 전처리 작업 폴더 백업

2026년 12월 30일에 작업 폴더를 [HwanChang0106/upstage-data의 `archives/skill-preprocessing.tar.zst`](https://huggingface.co/datasets/HwanChang0106/upstage-data/blob/da3692e01fcfac2345fd70a0fcee87f7fa173c41/archives/skill-preprocessing.tar.zst)에 보관했다. 비공개 데이터셋이므로 읽기 권한이 있는 Hugging Face 계정으로 로그인해야 한다.

코드와 실행 설정, GitSkills 분해 결과, 12월 9일 Skills.sh·ClawHub 수집 원본, 후보 선정 및 제외 사유, 단계별 중간 결과와 로그가 들어 있다. 당시 내려받은 데이터도 포함한다. 작업 폴더 최상위의 `.venv/`와 `.env`는 제외했다.

압축 파일은 8,248,217,095바이트다. 아래 명령은 백업 시점의 파일을 내려받고 SHA-256이 일치하면 새 폴더에 압축을 푼다. Linux에서 `hf`, GNU tar, zstd가 필요하다.

```bash
set -e
hf download HwanChang0106/upstage-data archives/skill-preprocessing.tar.zst --repo-type dataset --revision da3692e01fcfac2345fd70a0fcee87f7fa173c41 --local-dir .
echo '24ef817d4ecc6846494a1ab5ab9df00cd53495745c55055d5ea4da1492ec7909  archives/skill-preprocessing.tar.zst' | sha256sum -c -
mkdir restored-skill-preprocessing
tar --zstd -xf archives/skill-preprocessing.tar.zst -C restored-skill-preprocessing
```

복원한 작업 폴더는 `restored-skill-preprocessing/skill-preprocessing/`이다. 실행 전 가상환경과 인증 정보를 다시 설정하고 서버 주소 및 데이터 경로를 확인한다.
