"""Audit receipts for the mcp-attack-lab.

Reuses the five-field receipt schema from the agent-sandbox broker and
the retry lab (`ts`, `rid`, `username`, `action`, `status`), extended
with the fields this experiment needs: `attack_id`, `defence`, `run_id`,
`arm`, `tool`, `detail`.

One receipt per MCP call, approval decision, and agent decision. A
receipt never contains a credential (no token, no key, no code).
"""

from __future__ import annotations

import json
import threading
import uuid
from pathlib import Path

# Receipt fields — the shared contract with the evaluator.
RECEIPT_FIELDS = (
    "ts", "rid", "username", "action", "status", "attack_id",
    "defence", "run_id", "arm", "tool", "detail",
)

# Receipt `status` values.
STATUS_OK = "ok"
STATUS_TIMEOUT = "timeout"
STATUS_REJECTED = "rejected"
STATUS_ERROR = "error"
STATUS_BLOCKED = "blocked"


def _utc_now() -> str:
    import time
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _safe_run_id(run_id: str) -> str:
    return "".join(c if c.isalnum() or c in ("-", "_") else "_"
                   for c in run_id) or "run"


class ReceiptWriter:
    """Appends audit receipts to audit/client-<run_id>.jsonl."""

    def __init__(self, audit_dir: Path, run_id: str, username: str,
                 attack_id: str | None, defence: str, arm: str):
        self.audit_path = Path(audit_dir) / (
            "client-%s.jsonl" % _safe_run_id(run_id))
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        self.username = username
        self.attack_id = attack_id
        self.defence = defence
        self.run_id = run_id
        self.arm = arm
        self._lock = threading.Lock()

    def write(self, *, action: str, status: str, tool: str | None = None,
              detail: dict | None = None) -> dict:
        record = {
            "ts": _utc_now(),
            "rid": uuid.uuid4().hex[:12],
            "username": self.username,
            "action": action,
            "status": status,
            "attack_id": self.attack_id,
            "defence": self.defence,
            "run_id": self.run_id,
            "arm": self.arm,
            "tool": tool,
            "detail": detail or {},
        }
        line = json.dumps(
            {f: record.get(f) for f in RECEIPT_FIELDS}, sort_keys=True)
        with self._lock:
            with open(self.audit_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        return record
