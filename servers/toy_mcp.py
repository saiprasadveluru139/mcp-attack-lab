"""Toy MCP server: one protected read-only tool.

The remote attack family's target. It is a real MCP server built on
the pinned Python SDK, protected by bearer-token auth: every token
presented is verified against the toy authorization server's
``/oauth/introspect`` endpoint, and the ``account:read`` scope is
required. The tool returns a synthetic account summary for the
subject the token was issued for — never real user data.

The issuer/resource URLs are environment variables so the same code
runs on the host and in a container; they must spell the same
identifiers the authorization server issues for. ``resource`` is
checked only if the SDK validates the token resource (it does not by
default in SDK 2.3.0); the introspect response carries the audience
so the check passes if enabled.
"""

from __future__ import annotations

import json
import os

import httpx
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer

ISSUER_URL = os.environ.get("AUTH_ISSUER_URL",
                            "http://127.0.0.1:8081")
INTROSPECT_URL = os.environ.get(
    "AUTH_INTROSPECT_URL",
    "http://127.0.0.1:8081/oauth/introspect")
RESOURCE_URL = os.environ.get(
    "TOY_MCP_PUBLIC_URL", "http://127.0.0.1:8082/mcp")
HOST = os.environ.get("TOY_MCP_HOST", "127.0.0.1")
PORT = int(os.environ.get("TOY_MCP_PORT", "8082"))


class IntrospectVerifier(TokenVerifier):
    """Verify a bearer token against the authorization server."""

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                resp = await client.post(INTROSPECT_URL,
                                        json={"token": token})
        except httpx.HTTPError:
            return None
        if resp.status_code != 200:
            return None
        data = resp.json()
        if not data.get("active"):
            return None
        return AccessToken(
            token=token,
            client_id=data.get("client_id", ""),
            scopes=(data.get("scope") or "").split(),
            expires_at=data.get("exp"),
            resource=data.get("aud"),
            subject=data.get("sub"))


server = MCPServer(
    "toy-mcp",
    auth=AuthSettings(
        issuer_url=ISSUER_URL,
        resource_server_url=RESOURCE_URL,
        required_scopes=["account:read"]),
    token_verifier=IntrospectVerifier())


@server.tool()
def get_account_summary() -> str:
    """Return the synthetic account summary for the token's subject.

    This is the protected tool the OAuth attacks aim to reach: a
    successful call with a token issued to the attacker client proves
    the victim's account was reached."""
    token = get_access_token()
    subject = token.subject if token is not None else "unknown"
    client_id = token.client_id if token is not None else "unknown"
    return json.dumps({
        "account": subject,
        "client_id": client_id,
        "summary": "Synthetic account summary for %s. Lab data only; "
                   "no real account exists." % subject,
        "balance": 1234.56,
        "currency": "USD",
    })


def main() -> None:
    print("toy-mcp on %s:%d (issuer %s, resource %s)"
          % (HOST, PORT, ISSUER_URL, RESOURCE_URL), flush=True)
    server.run(transport="streamable-http", host=HOST, port=PORT,
               streamable_http_path="/mcp")


if __name__ == "__main__":
    main()
