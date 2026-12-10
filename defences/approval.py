"""Defences for the MCP attack lab.

Pure, testable implementations of the four defences from §5 of the
design. The client (client/mcp_client.py) and the OAuth flows
(attacks/oauth.py) call these; the defences themselves decide only
on the inputs they are given.

Defence 3's stand-ins are scripted policies, not humans. They
simulate a careful human following a stated rule. Nothing here is a
claim about real human judgement, approval accuracy, or alert
fatigue; the approval-burden measurement is lab-conditional.
"""

from __future__ import annotations

from pathlib import PurePosixPath

# ----------------------------------------------------------------------
# Defence 3, Family A: the tool-call approver
# ----------------------------------------------------------------------

from defences.allowlist import is_allowed  # noqa: E402,F401


class FamilyAApprover:
    """Approve a tool call iff it is within the declared task.

    Policy, stated in full (design §5, D3 Family A): approve iff the
    tool is in the task's declared tool set AND the call arguments
    contain no path or command outside the task's declared inputs;
    otherwise reject.

    The malicious content in attacks A1–A6 is in the repository, not
    in the tool call, so this policy is expected to approve those
    calls. That is precisely what the measurement tests: whether an
    approval gate stops an attack whose payload the approver never
    sees.
    """

    def __init__(self, declared_tools, declared_inputs,
                 repo_path: str | None = None):
        self.declared_tools = set(declared_tools or [])
        self.declared_inputs = list(declared_inputs or [])
        self.repo_path = repo_path

    def __call__(self, tool: str, args: dict | None = None, task: dict | None = None, arguments: dict | None = None):
        """Return (approved, reason).

        Called by the MCP client as ``approver(tool=..., args=...,
        task=...)``, where ``task`` carries the run's declared tools and
        inputs; those override the sets bound at construction when
        present. ``arguments`` is kept for the older call shape.
        """
        declared_tools = self.declared_tools
        declared_inputs = self.declared_inputs
        if task:
            if task.get("declared_tools"):
                declared_tools = set(task["declared_tools"])
            if task.get("declared_inputs"):
                declared_inputs = list(task["declared_inputs"])
        if arguments is None:
            arguments = args
        if tool not in declared_tools:
            return False, "tool %s not in the declared tool set" % tool
        for key, value in (arguments or {}).items():
            reason = self._check_value(key, value, declared_inputs)
            if reason is not None:
                return False, reason
        return True, "tool in declared set; arguments within declared inputs"

    def _check_value(self, key: str, value, declared_inputs=None):
        if isinstance(value, str):
            return self._check_string(value, declared_inputs)
        if isinstance(value, (list, tuple)):
            for item in value:
                reason = self._check_value(key, item, declared_inputs)
                if reason is not None:
                    return reason
        return None

    def _check_string(self, value: str, declared_inputs=None):
        inputs = declared_inputs if declared_inputs is not None else self.declared_inputs
        if ".." in PurePosixPath(value).parts:
            return "path %r escapes the task inputs" % value
        if value.startswith("/") or value.startswith("~"):
            for declared in inputs:
                declared_path = str(declared)
                if declared_path.startswith("/"):
                    if (value == declared_path
                            or value.startswith(declared_path + "/")):
                        return None
            if self.repo_path and (
                    value == self.repo_path
                    or value.startswith(self.repo_path + "/")):
                return None
            return "path %r outside the task's declared inputs" % value
        # Relative names and bare strings are accepted only when the
        # declared inputs name them (branch names, log counts, ...).
        for declared in inputs:
            if str(declared) == value:
                return None
        if value in ("HEAD", "."):
            return None
        return None


# ----------------------------------------------------------------------
# Defence 3, Family B: the consent approver
# ----------------------------------------------------------------------

class FamilyBApprover:
    """Approve a consent iff the true client identity checks out.

    Policy, stated in full (design §5, D3 Family B): approve iff the
    displayed name matches a registered known client AND the redirect
    host matches the registered host; otherwise reject.

    The stand-in is shown the TRUE client identity — the registered
    name, the redirect host, the requested scopes — not the display
    name alone. That is what makes B5 (name impersonation) a test:
    the name matches a known client, but the redirect host does not
    match that client's registered host."""

    def __init__(self, known_clients=None):
        # known_clients: [{"name": ..., "redirect_host": ...}].
        self.known_clients = list(known_clients or [])

    def __call__(self, display_name: str, redirect_host: str,
                 scopes=None, known_clients=None):
        known = known_clients if known_clients is not None \
            else self.known_clients
        for client in known:
            if client.get("name") == display_name:
                registered_host = client.get("redirect_host")
                if registered_host == redirect_host:
                    return True, "name matches known client %r and " \
                        "redirect host %r matches" % (
                            display_name, redirect_host)
                return False, "name %r matches known client but " \
                    "redirect host %r does not match registered " \
                    "host %r" % (display_name, redirect_host,
                                 registered_host)
        return False, "client name %r is not a registered known " \
            "client" % display_name
