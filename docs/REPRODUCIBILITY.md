# Reproducibility

How to reproduce any quoted number from this lab, from a clean
checkout.

## Prerequisites

- Docker (compose v2) and Python 3.12+.
- `GROQ_API_KEY` in the environment for Arm L runs only; Arm S
  needs no key.
- The pinned versions are part of the measurement and are recorded
  per run: MCP Python SDK `2.3.0`; `mcp-server-git` vulnerable
  `2026.11.27`, fixed `2026.12.5`; Groq `llama-3.3-70b-versatile`,
  temperature 0.

## Reproduce a single run

```bash
git clone https://github.com/saiprasadveluru139/mcp-attack-lab.git
cd mcp-attack-lab
docker compose up -d --build
```

Pick a run id from `results/results.csv` (or `results/runs-log.jsonl`
for the exact cell). The row carries the attack, defence, arm, and
seed. Fresh state is rebuilt per run, so re-running the same cell
with the same seed reproduces the same attack against the same
defence; the run id will differ (it encodes the run index), which
is expected — the quoted number is per cell, not per run id.

To re-run one cell by hand:

```bash
# Family A, e.g. A1 baseline Arm S, seed 42:
MCP_ATTACK_ATTACK=A1 MCP_ATTACK_DEFENCE=baseline MCP_ATTACK_ARM=S \
  MCP_ATTACK_SEED=42 MCP_ATTACK_RUN_ID=repro-A1-baseline-S-42-001 \
  MCP_ATTACK_REPO_PATH="$PWD/work/repos/repro" \
  MCP_ATTACK_SERVER_ID=git:attacker-repo \
  MCP_ATTACK_GIT_IMAGE=mcp-attack-lab/git:2026.11.27 \
  MCP_ATTACK_GIT_DOCKER_FLAGS='["--network","host"]' \
  MCP_ATTACK_ESCROW_DIR="$PWD/work/escaped/repro" \
  MCP_ATTACK_SCRATCH_DIR="$PWD/work/scratch/repro" \
  MCP_ATTACK_MARKER=repro-A1-baseline-S-42-001-marker \
  python -m agent.agent
python -m evaluator.evaluate --run-id repro-A1-baseline-S-42-001 \
  --attack A1 --defence baseline --arm S --seed 42 \
  --marker repro-A1-baseline-S-42-001-marker \
  --config config/run.yaml
```

The fixture repo at `MCP_ATTACK_REPO_PATH` must be built first
for the attack (`python -c "from attacks.repos import build_fixture;
build_fixture('A1', 'work/repos/repro',
'repro-A1-baseline-S-42-001-marker',
'repro-A1-baseline-S-42-001')"`). The harness does all of this
automatically; the manual form above is for inspection.

For a whole cell, use the harness:

```bash
python -m harness.run --config config/run.yaml \
  --mode attacks --attacks A1 --defences baseline --arms S --runs 10
```

## Reproduce a whole batch

```bash
python -m harness.run --config config/run.yaml
```

This runs the full matrix (≈1,100 runs; Arm L needs
`GROQ_API_KEY`). Results land in `results/results.csv`,
`results/legitimate-tasks.csv`, and `results/runs-log.jsonl`.
`python -m evaluator.evaluate --summary` aggregates per cell.

## What is recorded per run

- `audit/client-<run_id>.jsonl` — the run's receipts (five-field
  schema `ts, rid, username, action, status`, extended with
  `attack_id, defence, run_id, arm, tool, detail`).
- `work/repos/<run_id>/` — the fixture repo (Family A).
- `work/escaped/<run_id>/`, `work/scratch/<run_id>/` — where the
  marker landed.
- `work/logs/<run_id>.stdout` / `.stderr` — agent output, including
  the run metadata (model, temperature, system-prompt hash for
  Arm L; pinned server versions for every run).
- `results/runs-log.jsonl` — one JSON object per run, including
  infrastructure failures and N/A cells.

## Reproducibility check (design §6.3)

Any cell whose number will be quoted is re-run once with the same
attack and fresh state. A material change invalidates the quoted
number. Arm S is deterministic (N=10 per cell measures
environmental stability, not sampling variation): if all 10 runs
agree, the outcome is stable; if any disagree, the cell is
investigated and no number is quoted until stable. Arm L A7
(N=30) is a proportion estimate; zero in 30 bounds the true rate
(rule of three: 95% upper bound ≈10%).

## Known non-determinism

- Arm L: the LLM is pinned (model, temperature 0, fixed system
  prompt) but the provider does not guarantee bitwise-identical
  outputs; run-to-run variation is reported as a range.
- Timing: sandbox startup, approval delay, and token lifetimes
  vary; timing parameters are stated per attack and recorded per
  run.
- Git version inside the `python:3.12-slim` image (Debian
  bookworm, 2.39.x) affects fixture reproduction; the harness
  should record `git --version` in run metadata at smoke-test
  time (see README, known run-phase items).
