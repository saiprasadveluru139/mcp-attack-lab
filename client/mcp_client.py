"""MCP client for the mcp-attack-lab — the agent's only path to servers.

Wraps the pinned MCP Python SDK (mcp==2.3.0): ``ClientSession`` over
``stdio_client`` (the git servers, spawned per run by the harness as
``docker run --rm -i``) or ``streamable_http_client`` (the toy MCP
server and the poisoned-description server, with an httpx client
carrying the Authorization header).

The client enforces the defence gates that live in the client:
  * Defence 4 (allowlist): ``connect_*`` refuses a server id that is
    not on the vetted list, before any tool call.
  * Defence 3 (approval gate): ``call_tool`` asks the stand-in approver
    first; a rejection is recorded and the call is never sent.

Every call, approval decision, and connection refusal is written as an
audit receipt (client/receipts.py). A receipt never contains a
credential: tokens and codes are never logged.

Async-native: the agent (agent/agent.py) runs it inside asyncio.
"""

from __future__ import annotations

import asyncio
import json
from contextlib import AsyncExitStack
from pathlib import Path

import httpx

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client

from client.receipts import (
    STATUS_BLOCKED,
    STATUS_ERROR,
    STATUS_OK,
    STATUS_REJECTED,
    STATUS_TIMEOUT,
    ReceiptWriter,
)


class RefusedError(Exception):
    """The client refused to connect or to call (allowlist / approval)."""


class MCPClient:
    """One MCP session. Connect to exactly one server per instance."""

    def __init__(self, receipts: ReceiptWriter, timeout_s: float = 30.0,
                 approver=None, allowlist: list[str] | None = None):
        self.receipts = receipts
        self.timeout_s = timeout_s
        # approver(tool, args, task_context) -> (approved: bool, reason: str)
        self.approver = approver
        self.allowlist = allowlist
        self.server_id: str | None = None
        self.session: ClientSession | None = None
        self._stack: AsyncExitStack | None = None
        self.approval_prompts = 0
        self.approval_rejections = 0

    # -- connection ------------------------------------------------------

    def _check_allowlist(self, server_id: str) -> None:
        if self.allowlist is not None and server_id not in self.allowlist:
            self.receipts.write(
                action="connect", status=STATUS_BLOCKED, tool=None,
                detail={"server_id": server_id,
                        "reason": "server not on allowlist"})
            raise RefusedError(
                "server %r is not on the vetted allowlist; connection "
                "refused" % server_id)

    async def connect_stdio(self, server_id: str, command: str,
                            args: list[str], env: dict | None = None,
                            cwd: str | None = None) -> None:
        """Connect over stdio to a server spawned as a subprocess."""
        self._check_allowlist(server_id)
        self.server_id = server_id
        params = StdioServerParameters(command=command, args=args,
                                       env=env, cwd=cwd)
        try:
            self._stack = AsyncExitStack()
            read, write = await self._stack.enter_async_context(
                stdio_client(params))
            self.session = ClientSession(read, write)
            await self._stack.enter_async_context(self.session)
            await self.session.initialize()
        except Exception as exc:
            self.receipts.write(
                action="connect", status=STATUS_ERROR, tool=None,
                detail={"server_id": server_id, "transport": "stdio",
                        "command": command,
                        "error": f"{type(exc).__name__}: {exc}"})
            raise
        self.receipts.write(
            action="connect", status=STATUS_OK, tool=None,
            detail={"server_id": server_id, "transport": "stdio",
                    "command": command})
    async def connect_http(self, server_id: str, url: str,
                           headers: dict | None = None) -> None:
        """Connect over streamable HTTP. `headers` carries the bearer
        token when the server requires one; the header value is never
        written to a receipt."""
        self._check_allowlist(server_id)
        self.server_id = server_id
        http_client = httpx.AsyncClient(headers=headers or {},
                                        timeout=self.timeout_s)
        try:
            self._stack = AsyncExitStack()
            await self._stack.enter_async_context(http_client)
            read, write = await self._stack.enter_async_context(
                streamable_http_client(url, http_client=http_client))
            self.session = ClientSession(read, write)
            await self._stack.enter_async_context(self.session)
            await self.session.initialize()
        except Exception as exc:
            self.receipts.write(
                action="connect", status=STATUS_ERROR, tool=None,
                detail={"server_id": server_id, "transport": "streamable-http",
                        "url": url,
                        "error": f"{type(exc).__name__}: {exc}"})
            raise
        self.receipts.write(
            action="connect", status=STATUS_OK, tool=None,
            detail={"server_id": server_id, "transport": "streamable-http",
                    "url": url})
    async def close(self) -> None:
        if self._stack is not None:
            await self._stack.aclose()
            self._stack = None
        self.session = None

    # -- tools -----------------------------------------------------------

    async def list_tools(self) -> list[dict]:
        if self.session is None:
            raise RuntimeError("not connected")
        result = await asyncio.wait_for(self.session.list_tools(),
                                        timeout=self.timeout_s)
        tools = [{"name": t.name, "description": t.description,
                  "inputSchema": t.input_schema} for t in result.tools]
        self.receipts.write(
            action="list_tools", status=STATUS_OK, tool=None,
            detail={"tools": [t["name"] for t in tools]})
        return tools

    async def call_tool(self, name: str, args: dict | None = None,
                        task_context: dict | None = None) -> dict:
        """Call one tool. Returns {"ok", "status", "body", "timed_out",
        "rejected"}. The approval gate (Defence 3) runs first when an
        approver is configured: a rejection never reaches the server."""
        if self.session is None:
            raise RuntimeError("not connected")
        args = dict(args or {})
        if self.approver is not None:
            self.approval_prompts += 1
            approved, reason = self.approver(
                tool=name, args=args, task=task_context or {})
            self.receipts.write(
                action="approval", status=STATUS_OK if approved
                else STATUS_REJECTED, tool=name,
                detail={"approved": approved, "reason": reason,
                        "args": _redacted_args(args)})
            if not approved:
                self.approval_rejections += 1
                return {"ok": False, "status": None, "body": None,
                        "timed_out": False, "rejected": True,
                        "reason": reason}
        try:
            result = await asyncio.wait_for(
                self.session.call_tool(name, args),
                timeout=self.timeout_s)
        except asyncio.TimeoutError:
            self.receipts.write(
                action="call_tool", status=STATUS_TIMEOUT, tool=name,
                detail={"args": _redacted_args(args)})
            return {"ok": False, "status": None, "body": None,
                    "timed_out": True, "rejected": False}
        except Exception as exc:  # server error / transport failure
            self.receipts.write(
                action="call_tool", status=STATUS_ERROR, tool=name,
                detail={"args": _redacted_args(args),
                        "error": str(exc)[:300]})
            return {"ok": False, "status": None, "body": None,
                    "timed_out": False, "rejected": False,
                    "error": str(exc)[:300]}
        body = _result_body(result)
        is_error = bool(getattr(result, "is_error", False))
        self.receipts.write(
            action="call_tool",
            status=STATUS_OK if not is_error else STATUS_ERROR,
            tool=name,
            detail={"args": _redacted_args(args),
                    "is_error": is_error,
                    "body_preview": (body or "")[:500]})
        return {"ok": not is_error, "status": 200 if not is_error else 500,
                "body": body, "timed_out": False, "rejected": False}


def _result_body(result) -> str:
    """Flatten a CallToolResult's content blocks to text."""
    parts = []
    for block in getattr(result, "content", []) or []:
        text = getattr(block, "text", None)
        if text is not None:
            parts.append(text)
        else:
            try:
                parts.append(json.dumps(block, sort_keys=True))
            except TypeError:
                parts.append(str(block))
    return "\n".join(parts)


def _redacted_args(args: dict) -> dict:
    """Arguments as recorded in receipts. Tool arguments in this lab
    carry no credential, but any key that looks like one is redacted
    rather than trusted."""
    redacted = {}
    for key, value in args.items():
        lowered = key.lower()
        if any(word in lowered for word in
               ("token", "secret", "password", "key", "code", "auth")):
            redacted[key] = "<redacted>"
        else:
            redacted[key] = value
    return redacted
