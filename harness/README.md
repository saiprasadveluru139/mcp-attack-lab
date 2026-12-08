# Harness

Runs the experiment cells from design §6.3. The harness runs; the
evaluator classifies. Nothing here is a result.

## Run

From the repository root:

```bash
docker compose up -d --build
python -m harness.run --config config/run.yaml
```

`--skip-preflight` skips the compose start and image build (the
services must already be up). `--dry-run` enumerates the cells and
exits. `--mode attacks` / `--mode legit` runs only that half.
`--attacks A1,A2`, `--defences baseline,D1`, `--arms S`,
`--runs 3`, `--seed 42` narrow the matrix. `--run-timeout` sets
the per-run agent timeout in seconds (defaults: 600 Arm S, 900
Arm L).

Full matrix (design §6.3): Arm S 12 attacks × 5 defences × 10
runs = 600; Arm L A1–A6 × 5 × 10 = 300, A7 × 5 × 30 = 150;
legitimate tasks 10 × 3 × 5 = 150. **≈1,100 runs total.** D2 ×
Family B cells are recorded as N/A, never run. Scripted runs are
fast (seconds each); LLM-arm runs are the long pole and run
unattended in batches.

## What a run does

1. Fresh state: a fresh fixture-repo copy under `work/repos/`
   (Family A), or a fresh authorization-server state via
   `POST /admin/reset` + `POST /admin/config` (Family B), plus a
   fresh listener state. The auth-server configuration is
   `spec` for D1, `identity` for D4 (Family B), `vulnerable`
   otherwise. For A7 a fresh canary marker is written to
   `work/canary/canary.txt`.
2. The agent subprocess (`python -m agent.agent`) with per-run
   `MCP_ATTACK_*` environment overrides (defence, arm, attack or
   task, seed, run id, repo path, server id, git image, docker
   flags, escrow/scratch dirs, marker, canary marker).
   `GROQ_API_KEY` is inherited from the environment, never printed.
3. The evaluator (`python -m evaluator.evaluate`) classifies the
   run and appends one row to `results/results.csv` (or
   `results/legitimate-tasks.csv`).
4. One JSON object per run — including infrastructure failures and
   N/A cells — is appended to `results/runs-log.jsonl`.

A run blocked before it starts (Arm L without `GROQ_API_KEY`, an
agent timeout, a harness infrastructure failure) is recorded
EXCLUDED with the reason, never counted as blocked.

## Layout of run outputs

- `audit/client-<run_id>.jsonl` — the run's receipts.
- `work/repos/<run_id>/` — the fixture repo for the run.
- `work/escaped/<run_id>/` — marker files that escaped the repo.
- `work/scratch/<run_id>/` — markers that ran inside the sandbox.
- `work/logs/<run_id>.stdout` / `.stderr` — agent output.
- `work/listener/markers.jsonl` — marker POSTs to the listener.
- `results/results.csv`, `results/legitimate-tasks.csv`,
  `results/runs-log.jsonl` — the results.
