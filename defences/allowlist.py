"""Defence 4, Family A: the server allowlist.

The agent may connect only to MCP servers on a vetted allowlist. A
connection to an unlisted server is refused before any tool call.
The list is a lab list (see config/run.yaml, `allowlist`); it is not
a production allowlist.
"""

from __future__ import annotations

import yaml

DEFAULT_ALLOWLIST = ["git:clean-repo"]


def load_allowlist(path: str) -> list:
    """Load the allowlist from a run.yaml-style config file."""
    with open(path, encoding="utf-8") as handle:
        cfg = yaml.safe_load(handle) or {}
    return list(cfg.get("allowlist") or DEFAULT_ALLOWLIST)


def is_allowed(server_id: str, allowlist) -> bool:
    """Return True iff the server id is on the vetted allowlist."""
    return server_id in set(allowlist or [])
