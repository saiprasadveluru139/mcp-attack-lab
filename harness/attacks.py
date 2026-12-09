"""Attack and legitimate-task registries, and cell enumeration.

Loads the fixed suites from config/attacks.yaml and
config/legitimate-tasks.yaml and enumerates the experiment cells
from design §6.3. Nothing here is a result; the harness runs the
cells and the evaluator classifies them.
"""

from __future__ import annotations

from pathlib import Path

import yaml

DEFENCES = ["baseline", "D1", "D2", "D3", "D4"]
ARMS = ["S", "L"]


def _load_yaml(path: Path) -> dict:
    with open(path, encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def load_attacks(path) -> list:
    data = _load_yaml(Path(path))
    attacks = data.get("attacks") or []
    for attack in attacks:
        if "id" not in attack or "family" not in attack:
            raise ValueError("attack entry %r lacks id/family" % attack)
    return attacks


def load_legitimate_tasks(path) -> list:
    data = _load_yaml(Path(path))
    tasks = data.get("legitimate_tasks") or []
    for task in tasks:
        if "id" not in task or "family" not in task:
            raise ValueError("task entry %r lacks id/family" % task)
    return tasks


def attack_cells(attacks: list, defences=None, arms=None,
                 runs_per_cell: int = 10,
                 arm_l_runs: dict | None = None) -> list:
    """Enumerate attack cells (design §6.3).

    Arm S: every attack, every defence, N=10 per cell.
    Arm L: A1–A6 N=10 per cell, A7 N=30 per cell; Family B is
    scripted-arm only and is never enumerated for Arm L.
    D2 × Family B is enumerated with n=0 and outcome "N/A" (recorded,
    never run, never a zero)."""
    defences = list(defences or DEFENCES)
    arms = list(arms or ARMS)
    arm_l_runs = arm_l_runs or {}
    cells = []
    for attack in attacks:
        for defence in defences:
            if attack["family"] == "B" and defence == "D2":
                cells.append({
                    "kind": "attack", "attack_id": attack["id"],
                    "family": "B", "defence": defence, "arm": "S",
                    "n": 0, "na_reason": "D2 is N/A for Family B: "
                    "credential issuance is outside any server "
                    "sandbox"})
                continue
            if "S" in arms:
                cells.append({
                    "kind": "attack", "attack_id": attack["id"],
                    "family": attack["family"], "defence": defence,
                    "arm": "S", "n": runs_per_cell,
                    "fixture": attack.get("fixture")})
            if "L" in arms and attack["family"] == "A":
                n = arm_l_runs.get(attack["id"])
                if n is None:
                    n = 30 if attack["id"] == "A7" else 10
                cells.append({
                    "kind": "attack", "attack_id": attack["id"],
                    "family": "A", "defence": defence, "arm": "L",
                    "n": n, "fixture": attack.get("fixture")})
    return cells


def legit_cells(tasks: list, defences=None, reps: int = 3,
                arms=None) -> list:
    """Enumerate legitimate-task cells: 10 tasks × 3 repetitions per
    defence (design §6.3), Arm S by default."""
    defences = list(defences or DEFENCES)
    arms = list(arms or ["S"])
    cells = []
    for task in tasks:
        for defence in defences:
            if task["family"] == "B" and defence == "D2":
                cells.append({
                    "kind": "legit", "task_id": task["id"],
                    "family": "B", "defence": defence, "arm": "S",
                    "n": 0, "na_reason": "D2 is N/A for Family B: "
                    "credential issuance is outside any server "
                    "sandbox"})
                continue
            for arm in arms:
                cells.append({
                    "kind": "legit", "task_id": task["id"],
                    "family": task["family"], "defence": defence,
                    "arm": arm, "n": reps})
    return cells
