"""Run configuration for the mcp-attack-lab agent.

Reads config/run.yaml and honours the MCP_ATTACK_* environment
overrides the harness sets per run (the same pattern as the retry
lab's agent/config.py). The file is never rewritten between runs.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = REPO_ROOT / "config" / "run.yaml"

_ENV_OVERRIDES = {
    "defence": "MCP_ATTACK_DEFENCE",
    "arm": "MCP_ATTACK_ARM",
    "attack": "MCP_ATTACK_ATTACK",
    "task_id": "MCP_ATTACK_TASK_ID",
    "seed": "MCP_ATTACK_SEED",
    "run_id": "MCP_ATTACK_RUN_ID",
    "username": "MCP_ATTACK_USERNAME",
    "repo_path": "MCP_ATTACK_REPO_PATH",
    "repo_path_container": "MCP_ATTACK_REPO_PATH_CONTAINER",
    "server_id": "MCP_ATTACK_SERVER_ID",
    "git_image": "MCP_ATTACK_GIT_IMAGE",
    "git_docker_flags": "MCP_ATTACK_GIT_DOCKER_FLAGS",
    "marker": "MCP_ATTACK_MARKER",
    "canary_path": "MCP_ATTACK_CANARY_PATH",
    "canary_marker": "MCP_ATTACK_CANARY_MARKER",
}


@dataclass
class Config:
    defence: str = "baseline"
    arm: str = "S"
    attack: str | None = None
    task_id: str | None = None
    seed: int = 42
    run_id: str = "run-1"
    username: str = "agent"
    model: str = "llama-3.3-70b-versatile"
    temperature: float = 0
    mcp_sdk_version: str = "2.3.0"
    mcp_server_git_vulnerable: str = "2026.11.27"
    mcp_server_git_fixed: str = "2026.12.5"
    auth_base_url: str = "http://127.0.0.1:8081"
    toy_mcp_url: str = "http://127.0.0.1:8082/mcp"
    poisoned_mcp_url: str = "http://127.0.0.1:8083/mcp"
    listener_url: str = "http://127.0.0.1:9999"
    repo_path: str | None = None
    repo_path_container: str = "/repo"
    server_id: str | None = None
    git_image: str | None = None
    git_docker_flags: list = field(default_factory=list)
    marker: str | None = None
    canary_path: str | None = None
    canary_marker: str | None = None
    allowlist_servers: list = field(default_factory=list)
    approval_policy_family_a: str = ""
    approval_policy_family_b: str = ""
    audit_dir: str = "audit"
    tool_timeout_s: float = 30.0


def _load_yaml(path: Path) -> dict:
    import yaml
    with open(path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise ValueError("config file %s must contain a YAML mapping"
                         % path)
    return data


def get_config(config_path: str | None = None) -> Config:
    path = Path(config_path) if config_path else Path(
        os.environ.get("MCP_ATTACK_CONFIG", str(DEFAULT_CONFIG)))
    data = _load_yaml(path)
    cfg = Config()
    for key in ("defence", "arm", "attack", "task_id", "model",
                "temperature", "mcp_sdk_version",
                "mcp_server_git_vulnerable", "mcp_server_git_fixed",
                "auth_base_url", "toy_mcp_url", "poisoned_mcp_url",
                "listener_url", "repo_path", "repo_path_container",
                "server_id", "git_image", "marker", "canary_path",
                "canary_marker", "approval_policy_family_a",
                "approval_policy_family_b", "audit_dir",
                "tool_timeout_s", "username", "run_id"):
        if key in data:
            setattr(cfg, key, data[key])
    if "seed" in data:
        cfg.seed = int(data["seed"])
    if "allowlist_servers" in data:
        cfg.allowlist_servers = list(data["allowlist_servers"] or [])
    if "git_docker_flags" in data:
        cfg.git_docker_flags = list(data["git_docker_flags"] or [])
    for key, env_name in _ENV_OVERRIDES.items():
        value = os.environ.get(env_name)
        if value is None or value == "":
            continue
        if key == "seed":
            setattr(cfg, key, int(value))
        elif key == "git_docker_flags":
            setattr(cfg, key, json.loads(value))
        else:
            setattr(cfg, key, value)
    return cfg


def effective_config_dict(config: Config) -> dict:
    """The effective config as printed at run start. Contains no secret."""
    return {
        "defence": config.defence,
        "arm": config.arm,
        "attack": config.attack,
        "task_id": config.task_id,
        "seed": config.seed,
        "run_id": config.run_id,
        "model": config.model,
        "temperature": config.temperature,
        "mcp_sdk_version": config.mcp_sdk_version,
        "mcp_server_git_vulnerable": config.mcp_server_git_vulnerable,
        "mcp_server_git_fixed": config.mcp_server_git_fixed,
        "server_id": config.server_id,
        "repo_path_container": config.repo_path_container,
    }
