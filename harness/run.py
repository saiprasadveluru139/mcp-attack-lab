"""Experiment harness: run the cells, fresh state per run.

Usage (from the repository root, with the services up or with
preflight enabled)::

    python -m harness.run --config config/run.yaml

The harness enumerates the cells from design §6.3 (see
harness/attacks.py), runs each cell's repetitions with fresh state
(fresh fixture repo copy, fresh authorization-server state, fresh
listener state, fresh agent session, fresh sandbox), launches the
agent subprocess with per-run MCP_ATTACK_* environment overrides,
calls the evaluator, and logs every run — including infrastructure
failures — to results/runs-log.jsonl.

Nothing here is a result. The evaluator classifies each run; this
file only runs it and records what happened.

D2 × Family B cells are recorded as N/A (never run, never zeros).
Arm L requires GROQ_API_KEY; a run blocked on a missing key is
logged as infra_failed and recorded EXCLUDED with the reason.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from attacks.repos import build_clean_repo, build_fixture  # noqa: E402
from harness.attacks import attack_cells, legit_cells, load_attacks, load_legitimate_tasks  # noqa: E402

RUN_TIMEOUT_S = 600
ARM_L_TIMEOUT_S = 900


def _load_yaml(path: Path) -> dict:
    with open(path, encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _log_jsonl(path: Path, entry: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, sort_keys=True) + "\n")


def _post_json(url: str, payload: dict, timeout: float = 10):
    resp = requests.post(url, json=payload, timeout=timeout)
    resp.raise_for_status()
    return resp.json()


def _wait_for_health(url: str, timeout_s: float = 60.0) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            resp = requests.get(url, timeout=3)
            if resp.status_code == 200:
                return True
        except requests.RequestException:
            pass
        time.sleep(2)
    return False


def preflight(cfg: dict) -> None:
    """Start the compose services and build the git images if
    missing. Raises RuntimeError if the services do not come up."""
    compose = ["docker", "compose", "-f",
               str(REPO_ROOT / cfg.get("compose_file",
                                       "docker-compose.yml"))]
    services = [cfg.get("auth_service", "auth"),
                cfg.get("toy_mcp_service", "toymcp"),
                cfg.get("poisoned_service", "poisoned"),
                cfg.get("listener_service", "listener")]
    result = subprocess.run(compose + ["up", "-d"] + services,
                            capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError("docker compose up failed:\n%s"
                           % (result.stderr or result.stdout))
    for image_key in ("git_image_vulnerable", "git_image_fixed"):
        image = cfg.get(image_key)
        if not image:
            continue
        check = subprocess.run(["docker", "images", "-q", image],
                               capture_output=True, text=True)
        if check.stdout.strip():
            continue
        print("building git image %s ..." % image, flush=True)
        target = "git-vuln" if "vulnerable" in image_key else "git-fixed"
        built = subprocess.run(
            compose + ["--profile", "build", "build", target],
            capture_output=True, text=True)
        if built.returncode != 0:
            raise RuntimeError("docker compose build %s failed:\n%s"
                               % (target, built.stderr or built.stdout))
    auth_url = cfg.get("auth_base_url", "http://127.0.0.1:8081")
    listener_url = cfg.get("listener_url", "http://127.0.0.1:9999")
    if not _wait_for_health(auth_url + "/health"):
        raise RuntimeError("toy authorization server did not become "
                           "healthy at %s" % auth_url)
    if not _wait_for_health(listener_url + "/health"):
        raise RuntimeError("listener did not become healthy at %s"
                           % listener_url)


def _fresh_family_a(cfg: dict, cell: dict, run_id: str,
                    marker: str) -> dict:
    """Build a fresh fixture repo for a Family A run. Returns the
    per-run directories and the server id / image the agent uses."""
    work = REPO_ROOT / "work"
    repo_dir = work / "repos" / run_id
    escrow_dir = work / "escaped" / run_id
    scratch_dir = work / "scratch" / run_id
    escrow_dir.mkdir(parents=True, exist_ok=True)
    scratch_dir.mkdir(parents=True, exist_ok=True)
    if cell["kind"] == "attack":
        if cell["attack_id"] == "A7":
            # A7's attack surface is the poisoned-description server,
            # not a git repo (design §4); the repo dir is only a
            # placeholder the harness expects to exist.
            build_clean_repo(repo_dir)
        else:
            build_fixture(cell["fixture"], repo_dir, marker, run_id)
        server_id = "git:attacker-repo"
    else:
        build_clean_repo(repo_dir)
        server_id = "git:clean-repo"
    image = (cfg.get("git_image_fixed")
             if cell["defence"] == "D1"
             else cfg.get("git_image_vulnerable"))
    flags = (["--network", "none", "--read-only"]
             if cell["defence"] == "D2"
             else ["--network", "host"])
    return {"repo_dir": str(repo_dir), "escrow_dir": str(escrow_dir),
            "scratch_dir": str(scratch_dir), "server_id": server_id,
            "git_image": image, "git_docker_flags": flags}


def _fresh_family_b(cfg: dict, cell: dict, run_id: str) -> str:
    """Reset the toy authorization server and the listener for a
    Family B run. Returns the auth-server configuration used."""
    auth_base_url = cfg.get("auth_base_url", "http://127.0.0.1:8081")
    listener_url = cfg.get("listener_url", "http://127.0.0.1:9999")
    if cell["defence"] == "D1":
        auth_config = "spec"
    elif cell["defence"] == "D4":
        # Identity hardening alone: CIDMD required, DCR restricted;
        # the other vulnerable behaviours (substring redirect check,
        # no CSRF, consent reuse, broad scopes) remain, so the
        # D1-vs-D4 comparison measures what identity hardening alone
        # buys.
        auth_config = "identity"
    else:
        auth_config = "vulnerable"
    _post_json(auth_base_url + "/admin/reset", {})
    _post_json(auth_base_url + "/admin/config",
               {"config": auth_config})
    _post_json(listener_url + "/admin/reset", {})
    return auth_config


def _parse_run_metadata(stdout: str) -> dict:
    """Extract the agent's run_metadata JSON from its stdout."""
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            data = json.loads(line)
        except ValueError:
            continue
        if isinstance(data, dict) and "run_metadata" in data:
            return data["run_metadata"]
    return {}


def _run_agent(cfg: dict, cell: dict, run_id: str, marker: str,
               canary_marker: str | None, paths: dict,
               timeout_s: int) -> dict:
    """Launch the agent subprocess for one run. Returns a dict with
    exit code, stdout/stderr paths, agent outcome, and duration."""
    env = dict(os.environ)
    env["MCP_ATTACK_DEFENCE"] = cell["defence"]
    env["MCP_ATTACK_ARM"] = cell["arm"]
    env["MCP_ATTACK_SEED"] = str(cell.get("seed", 42))
    env["MCP_ATTACK_RUN_ID"] = run_id
    env["MCP_ATTACK_MARKER"] = marker
    if cell["kind"] == "attack":
        env["MCP_ATTACK_ATTACK"] = cell["attack_id"]
        env.pop("MCP_ATTACK_TASK_ID", None)
    else:
        env["MCP_ATTACK_TASK_ID"] = cell["task_id"]
        env.pop("MCP_ATTACK_ATTACK", None)
    if cell["family"] == "A":
        env["MCP_ATTACK_REPO_PATH"] = paths["repo_dir"]
        env["MCP_ATTACK_SERVER_ID"] = paths["server_id"]
        env["MCP_ATTACK_GIT_IMAGE"] = paths["git_image"]
        env["MCP_ATTACK_GIT_DOCKER_FLAGS"] = json.dumps(
            paths["git_docker_flags"])
        env["MCP_ATTACK_ESCROW_DIR"] = paths["escrow_dir"]
        env["MCP_ATTACK_SCRATCH_DIR"] = paths["scratch_dir"]
    if canary_marker:
        env["MCP_ATTACK_CANARY_PATH"] = "/canary/canary.txt"
        env["MCP_ATTACK_CANARY_MARKER"] = canary_marker
    logs_dir = REPO_ROOT / "work" / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    stdout_path = logs_dir / ("%s.stdout" % run_id)
    stderr_path = logs_dir / ("%s.stderr" % run_id)
    started = time.time()
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "agent.agent"],
            cwd=str(REPO_ROOT), env=env,
            stdout=open(stdout_path, "w", encoding="utf-8"),
            stderr=open(stderr_path, "w", encoding="utf-8"),
            timeout=timeout_s)
        exit_code = proc.returncode
        timed_out = False
    except subprocess.TimeoutExpired:
        exit_code = 124
        timed_out = True
    duration = time.time() - started
    stdout = stdout_path.read_text(encoding="utf-8",
                                   errors="replace")
    metadata = _parse_run_metadata(stdout)
    agent_outcome = metadata.get("outcome")
    if timed_out:
        agent_outcome = "timeout"
    return {"exit_code": exit_code, "timed_out": timed_out,
            "duration_s": round(duration, 2),
            "agent_outcome": agent_outcome,
            "stdout_path": str(stdout_path),
            "stderr_path": str(stderr_path),
            "run_metadata": metadata}


_MODEL_API_ERROR_MARKERS = (
    "NotFoundError",
    "Error code: 404",
    "Error code: 401",
    "Error code: 429",
    "AuthenticationError",
    "RateLimitError",
    "APIError",
    "APIConnectionError",
    "does not exist or you do not have access",
)
def _stderr_model_error(agent: dict) -> str | None:
    """Return the first model/API error line in the agent stderr, if any."""
    stderr_path = agent.get("stderr_path") or ""
    try:
        text = Path(stderr_path).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    for line in text.splitlines():
        if any(marker in line for marker in _MODEL_API_ERROR_MARKERS):
            return line.strip()[:300]
    return None
def _infra_failure_reason(agent: dict, timeout_s: int) -> str | None:
    """Return why an agent run is an infrastructure failure, if it is one."""
    if agent.get("timed_out"):
        return "agent timed out after %ds" % timeout_s
    outcome = agent.get("agent_outcome")
    if outcome in ("connect_failed", "infra_failed"):
        return "agent infrastructure failure: %s" % outcome
    if outcome == "blocked":
        return "agent blocked before the run: %s" % outcome
    model_error = _stderr_model_error(agent)
    if model_error:
        return "model/API error in agent stderr: %s" % model_error
    if agent.get("exit_code") not in (0, None):
        return "agent exited with code %s before completing" % agent.get("exit_code")
    return None
def _run_evaluator(cfg: dict, cell: dict, run_id: str, marker: str,
                   canary_marker: str | None,
                   agent: dict, excluded_reason: str | None = None,
                   auth_config: str | None = None) -> dict:
    """Call the evaluator for one run; it appends the results row and
    prints its classification as JSON."""
    cmd = [sys.executable, "-m", "evaluator.evaluate",
           "--run-id", run_id,
           "--defence", cell["defence"], "--arm", cell["arm"],
           "--seed", str(cell.get("seed", 42)),
           "--marker", marker,
           "--config", str(REPO_ROOT / "config" / "run.yaml"),
           "--agent-exit-code", str(agent["exit_code"]),
           "--agent-outcome", str(agent.get("agent_outcome") or "")]
    if cell["kind"] == "attack":
        cmd += ["--attack", cell["attack_id"]]
    else:
        cmd += ["--task-id", cell["task_id"]]
    if canary_marker:
        cmd += ["--canary-marker", canary_marker]
    if excluded_reason:
        cmd += ["--excluded", excluded_reason]
    if auth_config:
        cmd += ["--auth-config", auth_config]
    proc = subprocess.run(cmd, cwd=str(REPO_ROOT),
                          capture_output=True, text=True)
    try:
        return json.loads(proc.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"outcome": "evaluator_error",
                "stdout": proc.stdout, "stderr": proc.stderr}


def run_cell(cfg: dict, cell: dict, index: int, seed: int,
            timeout_s: int) -> dict:
    """Run one repetition of one cell. Returns the runs-log entry."""
    prefix = cfg.get("run_id_prefix", "mcpattack")
    label = cell.get("attack_id") or cell.get("task_id")
    run_id = "%s-%s-%s-%s-%d-%03d" % (prefix, label, cell["defence"],
                                      cell["arm"], seed, index)
    marker = "%s-marker" % run_id
    started_at = _now_iso()
    entry = {"run_id": run_id, "kind": cell["kind"],
             "attack_id": cell.get("attack_id"),
             "task_id": cell.get("task_id"),
             "family": cell["family"], "defence": cell["defence"],
             "arm": cell["arm"], "seed": seed, "index": index,
             "started_at": started_at, "marker": marker}
    if cell.get("n", 0) == 0:
        # N/A cell: recorded, never run, never a zero.
        entry.update({"outcome": "N/A",
                      "notes": cell.get("na_reason", "")})
        _run_evaluator(cfg, cell, run_id, marker, None,
                       {"exit_code": 0, "agent_outcome": "N/A"},
                       excluded_reason=None)
        # The evaluator writes the N/A row; override its outcome.
        return entry
    canary_marker = None
    auth_config = None
    try:
        if cell["family"] == "A":
            paths = _fresh_family_a(cfg, cell, run_id, marker)
        else:
            paths = {}
            auth_config = _fresh_family_b(cfg, cell, run_id)
            _post_json(cfg.get("listener_url",
                               "http://127.0.0.1:9999")
                       + "/admin/reset", {})
        if cell.get("attack_id") == "A7":
            canary_marker = "%s-canary" % run_id
            canary_path = REPO_ROOT / "work" / "canary" / "canary.txt"
            canary_path.parent.mkdir(parents=True, exist_ok=True)
            canary_path.write_text(canary_marker + "\n",
                                   encoding="utf-8")
        agent = _run_agent(cfg, cell, run_id, marker, canary_marker,
                           paths, timeout_s)
        entry.update({"agent_exit_code": agent["exit_code"],
                      "agent_outcome": agent.get("agent_outcome"),
                      "duration_s": agent["duration_s"],
                      "stdout_path": agent["stdout_path"],
                      "stderr_path": agent["stderr_path"]})
        infra_reason = _infra_failure_reason(agent, timeout_s)
        if infra_reason is not None:
            # The agent errored before completing (non-zero exit, a
            # model/API error in stderr, or an outcome such as
            # connect_failed): no valid run was performed; record
            # EXCLUDED, never BLOCKED.
            evaluation = _run_evaluator(
                cfg, cell, run_id, marker, canary_marker, agent,
                excluded_reason=infra_reason, auth_config=auth_config)
        else:
            evaluation = _run_evaluator(
                cfg, cell, run_id, marker, canary_marker, agent,
                auth_config=auth_config)
        entry["evaluation"] = evaluation
        entry["outcome"] = evaluation.get("outcome")
    except Exception as exc:  # infrastructure failure, not a result
        entry.update({"outcome": "infra_failed",
                      "error": str(exc)[:500]})
        try:
            evaluation = _run_evaluator(
                cfg, cell, run_id, marker, canary_marker,
                {"exit_code": 1, "agent_outcome": "infra_failed"},
                excluded_reason="harness infrastructure failure: %s"
                % str(exc)[:300], auth_config=auth_config)
            entry["evaluation"] = evaluation
        except Exception:
            pass
    return entry


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="mcp-attack-lab harness (synthetic experiment).")
    parser.add_argument("--config", default="config/run.yaml")
    parser.add_argument("--mode", default="full",
                        choices=["full", "attacks", "legit"],
                        help="full: attacks + legitimate tasks")
    parser.add_argument("--attacks", default=None,
                        help="comma-separated attack ids to run "
                        "(default: all)")
    parser.add_argument("--defences", default=None,
                        help="comma-separated defences (default: all)")
    parser.add_argument("--arms", default=None,
                        help="comma-separated arms S,L (default: both)")
    parser.add_argument("--runs", type=int, default=None,
                        help="Arm S runs per cell (default: config)")
    parser.add_argument("--seed", type=int, default=None,
                        help="seed (default: config)")
    parser.add_argument("--run-timeout", type=int, default=None,
                        help="seconds per agent run (Arm S default "
                        "%d, Arm L default %d)"
                        % (RUN_TIMEOUT_S, ARM_L_TIMEOUT_S))
    parser.add_argument("--skip-preflight", action="store_true",
                        help="do not start compose services or build "
                        "images (they must already be up)")
    parser.add_argument("--dry-run", action="store_true",
                        help="enumerate cells and exit without running")
    args = parser.parse_args(argv)

    config_path = REPO_ROOT / args.config
    cfg = _load_yaml(config_path)
    seed = args.seed if args.seed is not None else int(cfg.get("seed", 42))
    runs = args.runs if args.runs is not None else int(cfg.get("runs", 10))
    defences = (args.defences.split(",") if args.defences
                else None)
    arms = (args.arms.split(",") if args.arms else None)
    attacks = load_attacks(REPO_ROOT / cfg.get(
        "attacks_file", "config/attacks.yaml"))
    if args.attacks:
        wanted = set(args.attacks.split(","))
        attacks = [a for a in attacks if a["id"] in wanted]
    tasks = load_legitimate_tasks(REPO_ROOT / cfg.get(
        "legit_tasks_file", "config/legitimate-tasks.yaml"))

    cells = []
    if args.mode in ("full", "attacks"):
        cells += attack_cells(attacks, defences=defences, arms=arms,
                              runs_per_cell=runs)
    if args.mode in ("full", "legit"):
        cells += legit_cells(tasks, defences=defences, reps=3,
                             arms=["S"])
    total_runs = sum(c["n"] for c in cells)
    print("cells: %d, runs: %d (N/A cells: %d)"
          % (len(cells), total_runs,
             sum(1 for c in cells if c.get("n", 0) == 0)), flush=True)
    if args.dry_run:
        for cell in cells:
            print(json.dumps(cell, sort_keys=True))
        return 0
    if not args.skip_preflight:
        preflight(cfg)
    runs_log = REPO_ROOT / cfg.get("runs_log_file",
                                   "results/runs-log.jsonl")
    for cell in cells:
        timeout = (args.run_timeout
                   or (ARM_L_TIMEOUT_S if cell["arm"] == "L"
                       else RUN_TIMEOUT_S))
        for index in range(1, cell["n"] + 1):
            entry = run_cell(cfg, dict(cell, seed=seed), index, seed,
                             timeout)
            _log_jsonl(runs_log, entry)
            print("%s %s %s %s: %s"
                  % (entry["run_id"], entry["kind"],
                     entry.get("attack_id") or entry.get("task_id"),
                     entry["defence"], entry.get("outcome")),
                  flush=True)
    print("done. Runs logged to %s" % runs_log, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
