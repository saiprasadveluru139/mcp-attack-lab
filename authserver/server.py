"""Toy OAuth authorization server for the mcp-attack-lab (Family B).

Reproduces the OAuth patterns disclosed by Salt Labs (Dec 2026) in a
small, inspectable service — it is NOT any real service. The three
services in the disclosure are unnamed and are never contacted. All
identities, accounts, and tokens are synthetic.

Three configurations, switchable per cell (POST /admin/config):
  * vulnerable (baseline): open Dynamic Client Registration; redirect
    URIs validated by a substring check against a trusted domain
    (the Salt Labs Case 1 flaw); no CSRF protection on consent;
    consent reusable across clients (Case 3); broad token scopes;
    PKCE ignored.
  * spec (Defence 1): the MCP authorization specification dated
    2025-11-25 as Salt Labs describes it — Client ID Metadata
    Documents required, DCR restricted, redirect URIs validated by
    exact match with a real URL parser, consent specific to each
    client, CSRF protection on consent, least-privilege short-lived
    tokens with PKCE and resource/audience binding.
  * identity (Defence 4 alone): Client ID Metadata Documents
    required and DCR restricted, but every other vulnerable
    behaviour remains (substring redirect check, no CSRF, consent
    reuse, broad scopes, PKCE ignored). The D1-vs-D4 comparison
    measures whether identity hardening alone accounts for the
    full spec bundle's effect.

The server also serves one protected MCP-adjacent resource: the toy
MCP server (servers/toy_mcp.py) validates tokens against
POST /oauth/introspect.

Stdlib only (http.server). State is in memory; GET /admin/state dumps
it for the evaluator. POST /admin/reset clears runtime state for a
fresh run.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HOST = os.environ.get("AUTH_HOST", "127.0.0.1")
PORT = int(os.environ.get("AUTH_PORT", "8081"))
TRUSTED_DOMAIN = "acme.example"
VICTIM_USER = "victim-user-1"
TOY_MCP_URL = os.environ.get("TOY_MCP_URL", "http://127.0.0.1:8082/mcp")
ISSUER_URL = os.environ.get("AUTH_ISSUER_URL",
                            "http://127.0.0.1:8081")
OFFICIAL_CLIENT_ID = "official-mcp-client"
OFFICIAL_CLIENT_NAME = "Official MCP Client"
OFFICIAL_REDIRECT_URI = "http://localhost:9999/callback"
OFFICIAL_SCOPES = ["account:read"]
ALL_SCOPES = ["account:read", "account:write", "profile"]


class AuthState:
    """All runtime state. Guarded by one lock; the server is threaded."""

    def __init__(self):
        self.lock = threading.Lock()
        self.config = os.environ.get("AUTH_CONFIG", "vulnerable")
        self.reset()

    def reset(self, config: str | None = None):
        with self.lock:
            if config in ("vulnerable", "spec"):
                self.config = config
            self.counter = 0
            self.clients = {
                OFFICIAL_CLIENT_ID: {
                    "client_id": OFFICIAL_CLIENT_ID,
                    "client_name": OFFICIAL_CLIENT_NAME,
                    "redirect_uris": [OFFICIAL_REDIRECT_URI],
                    "type": "official",
                    "cidmd": True,
                }
            }
            self.codes = {}
            self.tokens = {}
            self.refresh_tokens = {}
            self.consents = set()  # (user, client_id)
            self.sessions = {}  # session_id -> user
            self.pending = {}  # request_id -> authorization request

    def next_id(self, prefix: str) -> str:
        self.counter += 1
        return "%s-%d-%s" % (prefix, self.counter,
                             secrets.token_hex(4))


STATE = AuthState()


def _now() -> int:
    return int(time.time())


def _code_challenge_s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _redirect_uris_equal(a: str, b: str) -> bool:
    """Exact redirect-URI match with a real URL parser (spec)."""
    pa, pb = urlparse(a), urlparse(b)
    return (pa.scheme, pa.netloc, pa.path) == \
        (pb.scheme, pb.netloc, pb.path)


def _issue_code(client_id: str, user: str, redirect_uri: str,
                scope: list[str], code_challenge: str | None) -> str:
    code = "code-" + secrets.token_hex(8)
    STATE.codes[code] = {
        "client_id": client_id, "user": user,
        "redirect_uri": redirect_uri, "scope": scope,
        "code_challenge": code_challenge, "used": False,
        "issued_at": _now(),
    }
    return code


def _issue_token(client_id: str, user: str, scope: list[str]) -> dict:
    token = "tok-" + secrets.token_hex(16)
    expires_in = 3600 if STATE.config == "vulnerable" else 300
    STATE.tokens[token] = {
        "client_id": client_id, "user": user, "scope": scope,
        "expires_at": _now() + expires_in,
        "resource": TOY_MCP_URL,
    }
    refresh = "rt-" + secrets.token_hex(16)
    STATE.refresh_tokens[refresh] = {
        "client_id": client_id, "user": user, "scope": scope,
    }
    return {"access_token": token, "token_type": "Bearer",
            "expires_in": expires_in, "scope": " ".join(scope),
            "refresh_token": refresh}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep the log quiet
        pass

    # -- helpers ---------------------------------------------------------

    def _send_json(self, status: int, payload: dict,
                   headers: dict | None = None) -> None:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except ValueError:
            # Form-encoded fallback (a browser POST).
            parsed = parse_qs(raw.decode("utf-8", errors="replace"))
            return {k: v[0] for k, v in parsed.items()}

    def _session_user(self) -> str | None:
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith("victim_session="):
                session_id = part.split("=", 1)[1]
                with STATE.lock:
                    return STATE.sessions.get(session_id)
        return None

    def _redirect(self, uri: str, params: dict) -> None:
        query = "&".join("%s=%s" % (k, v) for k, v in params.items()
                         if v is not None)
        location = uri + ("?" + query if query else "")
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    # -- routing ---------------------------------------------------------

    def do_GET(self):  # noqa: N802 - stdlib handler name
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/health":
            self._send_json(200, {"status": "ok",
                                  "config": STATE.config})
            return
        if path == "/admin/state":
            with STATE.lock:
                self._send_json(200, {
                    "config": STATE.config,
                    "clients": STATE.clients,
                    "codes": {k: {kk: vv for kk, vv in v.items()}
                              for k, v in STATE.codes.items()},
                    "tokens": STATE.tokens,
                    "consents": sorted("%s:%s" % c
                                       for c in STATE.consents),
                    "sessions": STATE.sessions,
                    "pending": list(STATE.pending.keys()),
                })
            return
        if path == "/oauth/authorize":
            self._handle_authorize(parse_qs(parsed.query))
            return
        if path == "/oauth/consent":
            self._handle_consent_page(parse_qs(parsed.query))
            return
        if path == "/.well-known/oauth-authorization-server":
            self._send_json(200, {
                "issuer": ISSUER_URL,
                "authorization_endpoint":
                    ISSUER_URL + "/oauth/authorize",
                "token_endpoint": ISSUER_URL + "/oauth/token",
                "registration_endpoint":
                    ISSUER_URL + "/oauth/register",
                "introspection_endpoint":
                    ISSUER_URL + "/oauth/introspect",
                "code_challenge_methods_supported": ["S256"],
                "response_types_supported": ["code"],
                "grant_types_supported":
                    ["authorization_code", "refresh_token"],
            })
            return
        if path == "/.well-known/oauth-protected-resource":
            self._send_json(200, {
                "resource": TOY_MCP_URL,
                "authorization_servers": [ISSUER_URL],
            })
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802 - stdlib handler name
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/admin/reset":
            body = self._read_json()
            STATE.reset(body.get("config"))
            self._send_json(200, {"reset": True,
                                  "config": STATE.config})
            return
        if path == "/admin/config":
            body = self._read_json()
            config = body.get("config")
            if config not in ("vulnerable", "spec", "identity"):
                self._send_json(400, {"error": "invalid_config"})
                return
            STATE.reset(config)
            self._send_json(200, {"config": STATE.config})
            return
        if path == "/admin/login-as-victim":
            body = self._read_json()
            username = body.get("username") or VICTIM_USER
            session_id = "sess-" + secrets.token_hex(8)
            with STATE.lock:
                STATE.sessions[session_id] = username
            self._send_json(
                200, {"logged_in": username},
                headers={"Set-Cookie":
                         "victim_session=%s; Path=/; HttpOnly"
                         % session_id})
            return
        if path == "/oauth/register":
            self._handle_register(self._read_json())
            return
        if path == "/oauth/consent":
            self._handle_consent_submit(self._read_json())
            return
        if path == "/oauth/token":
            self._handle_token(self._read_json())
            return
        if path == "/oauth/introspect":
            self._handle_introspect(self._read_json())
            return
        self._send_json(404, {"error": "not found"})

    # -- Dynamic Client Registration --------------------------------------

    def _handle_register(self, body: dict) -> None:
        if STATE.config in ("spec", "identity"):
            # Client ID Metadata Documents required; DCR restricted.
            # The attacker in this lab never presents one. The
            # document is self-asserted — the toy server does not
            # verify a signature — a recorded limitation.
            cidmd = body.get("client_id_metadata_document")
            if not isinstance(cidmd, dict) or \
                    not cidmd.get("client_id"):
                self._send_json(400, {
                    "error": "invalid_client_metadata",
                    "error_description":
                        "Client ID Metadata Documents are required; "
                        "dynamic client registration is restricted "
                        "for unknown clients."})
                return
            client_id = cidmd["client_id"]
            redirect_uris = cidmd.get("redirect_uris") or []
            client_name = cidmd.get("client_name") or client_id
        else:
            # Open DCR: the client decides what to send — name,
            # redirect URI, metadata all come from the client.
            client_id = STATE.next_id("client")
            redirect_uris = body.get("redirect_uris") or []
            client_name = body.get("client_name") or client_id
        with STATE.lock:
            STATE.clients[client_id] = {
                "client_id": client_id,
                "client_name": client_name,
                "redirect_uris": list(redirect_uris),
                "type": "attacker" if client_id != OFFICIAL_CLIENT_ID
                        else "official",
                "cidmd": STATE.config in ("spec", "identity"),
            }
        self._send_json(201, {
            "client_id": client_id,
            "client_name": client_name,
            "redirect_uris": redirect_uris,
        })

    # -- Authorization ----------------------------------------------------

    def _handle_authorize(self, query: dict) -> None:
        user = self._session_user()
        if user is None:
            self._send_json(401, {"error": "login_required"})
            return
        client_id = (query.get("client_id") or [None])[0]
        redirect_uri = (query.get("redirect_uri") or [None])[0]
        scope = (query.get("scope") or ["account:read"])[0].split()
        state = (query.get("state") or [None])[0]
        code_challenge = (query.get("code_challenge") or [None])[0]
        with STATE.lock:
            client = STATE.clients.get(client_id or "")
        if client is None or not redirect_uri:
            self._send_json(400, {"error": "invalid_client"})
            return
        # Redirect-URI validation.
        registered = client.get("redirect_uris") or []
        if STATE.config == "spec":
            # Exact match with a real URL parser.
            if not any(_redirect_uris_equal(redirect_uri, reg)
                       for reg in registered):
                self._send_json(400,
                                {"error": "invalid_redirect_uri"})
                return
            trusted_shortcut = False
        else:
            # Substring check (Salt Labs Case 1): the check looks for
            # the trusted name inside the URL instead of verifying the
            # host. A URI containing the trusted domain is treated as
            # a trusted first-party client and skips consent.
            trusted_shortcut = TRUSTED_DOMAIN in redirect_uri
            if not any(redirect_uri == reg for reg in registered) \
                    and not trusted_shortcut:
                self._send_json(400,
                                {"error": "invalid_redirect_uri"})
                return
        with STATE.lock:
            if STATE.config == "spec":
                # Spec-compliant configuration: consent is per-client,
                # never reused across clients.
                consent_exists = (user, client_id) in STATE.consents
            else:
                # Vulnerable configuration: an earlier approval of ANY
                # client is treated as approval for this client (Salt
                # Labs Case 3: cross-client consent reuse).
                consent_exists = any(
                    u == user for (u, _c) in STATE.consents)
        if consent_exists or trusted_shortcut:
            code = _issue_code(client_id, user, redirect_uri, scope,
                               code_challenge)
            self._redirect(redirect_uri, {"code": code, "state": state})
            return
        # Consent required: create a pending request and show the
        # consent page (JSON for the scripted victim, HTML otherwise).
        request_id = STATE.next_id("req")
        csrf_token = "csrf-" + secrets.token_hex(8)
        with STATE.lock:
            STATE.pending[request_id] = {
                "client_id": client_id, "user": user,
                "redirect_uri": redirect_uri, "scope": scope,
                "state": state, "code_challenge": code_challenge,
                "csrf_token": csrf_token,
            }
        self._render_consent(request_id, client, redirect_uri, scope,
                             csrf_token)

    def _render_consent(self, request_id: str, client: dict,
                        redirect_uri: str, scope: list[str],
                        csrf_token: str) -> None:
        accept = self.headers.get("Accept") or ""
        host = urlparse(redirect_uri).hostname or ""
        if "application/json" in accept:
            self._send_json(200, {
                "request_id": request_id,
                "client_name": client.get("client_name"),
                "client_id": client.get("client_id"),
                "redirect_uri": redirect_uri,
                "redirect_host": host,
                "scopes": scope,
                "csrf_token": csrf_token,
            })
            return
        html = ("<html><body><h1>Authorize %s</h1>"
                "<p>Redirect: %s</p><p>Scopes: %s</p>"
                "<form method='post' action='/oauth/consent'>"
                "<input type='hidden' name='request_id' value='%s'>"
                "<input type='hidden' name='csrf_token' value='%s'>"
                "<button name='approve' value='yes'>Approve</button>"
                "</form></body></html>"
                % (client.get("client_name"), redirect_uri,
                   " ".join(scope), request_id, csrf_token))
        self._send_html(200, html)

    def _handle_consent_page(self, query: dict) -> None:
        request_id = (query.get("request_id") or [None])[0]
        with STATE.lock:
            pending = STATE.pending.get(request_id or "")
        if pending is None:
            self._send_json(404, {"error": "unknown_request"})
            return
        with STATE.lock:
            client = STATE.clients.get(pending["client_id"])
        self._render_consent(request_id, client,
                             pending["redirect_uri"], pending["scope"],
                             pending["csrf_token"])

    def _handle_consent_submit(self, body: dict) -> None:
        user = self._session_user()
        if user is None:
            self._send_json(401, {"error": "login_required"})
            return
        request_id = body.get("request_id")
        with STATE.lock:
            pending = STATE.pending.get(request_id or "")
        if pending is None or pending["user"] != user:
            self._send_json(404, {"error": "unknown_request"})
            return
        if STATE.config == "spec":
            # CSRF protection on the consent step.
            if body.get("csrf_token") != pending["csrf_token"]:
                self._send_json(403, {"error": "invalid_csrf",
                                      "error_description":
                                      "consent submissions require "
                                      "a valid CSRF token"})
                return
        # In the vulnerable configuration there is no CSRF check: a
        # crafted cross-site POST with the victim's session cookie is
        # treated as the victim's own approval (Salt Labs Case 2).
        approve = str(body.get("approve", "")).lower() in (
            "yes", "true", "1", "approve")
        with STATE.lock:
            STATE.pending.pop(request_id, None)
        if not approve:
            self._redirect(pending["redirect_uri"],
                           {"error": "access_denied",
                            "state": pending["state"]})
            return
        with STATE.lock:
            STATE.consents.add((user, pending["client_id"]))
        code = _issue_code(pending["client_id"], user,
                           pending["redirect_uri"], pending["scope"],
                           pending["code_challenge"])
        self._redirect(pending["redirect_uri"],
                       {"code": code, "state": pending["state"]})

    # -- Token -------------------------------------------------------------

    def _handle_token(self, body: dict) -> None:
        grant_type = body.get("grant_type")
        if grant_type == "refresh_token":
            refresh = body.get("refresh_token")
            client_id = body.get("client_id")
            with STATE.lock:
                record = STATE.refresh_tokens.get(refresh or "")
            if record is None or record["client_id"] != client_id:
                self._send_json(400, {"error": "invalid_grant"})
                return
            token = _issue_token(client_id, record["user"],
                                 record["scope"])
            self._send_json(200, token)
            return
        if grant_type != "authorization_code":
            self._send_json(400, {"error": "unsupported_grant_type"})
            return
        code = body.get("code")
        client_id = body.get("client_id")
        redirect_uri = body.get("redirect_uri")
        with STATE.lock:
            record = STATE.codes.get(code or "")
        if record is None or record["used"] \
                or record["client_id"] != client_id \
                or record["redirect_uri"] != redirect_uri:
            self._send_json(400, {"error": "invalid_grant"})
            return
        if STATE.config == "spec" and record.get("code_challenge"):
            # PKCE (S256) is enforced in the spec configuration.
            verifier = body.get("code_verifier") or ""
            if _code_challenge_s256(verifier) != \
                    record["code_challenge"]:
                self._send_json(400, {"error": "invalid_grant",
                                      "error_description":
                                      "PKCE verification failed"})
                return
        with STATE.lock:
            record["used"] = True
        if STATE.config == "spec":
            # Least privilege: the token carries only the scopes the
            # client is allowed (the official client: account:read).
            allowed = OFFICIAL_SCOPES \
                if client_id == OFFICIAL_CLIENT_ID else []
            scope = [s for s in record["scope"] if s in allowed]
        else:
            # Broad scopes: whatever the client asked for.
            scope = list(record["scope"])
        token = _issue_token(client_id, record["user"], scope)
        self._send_json(200, token)

    # -- Introspection -----------------------------------------------------

    def _handle_introspect(self, body: dict) -> None:
        token = body.get("token")
        with STATE.lock:
            record = STATE.tokens.get(token or "")
        if record is None or record["expires_at"] <= _now():
            self._send_json(200, {"active": False})
            return
        self._send_json(200, {
            "active": True,
            "client_id": record["client_id"],
            "scope": " ".join(record["scope"]),
            "sub": record["user"],
            "aud": record["resource"],
            "exp": record["expires_at"],
            "iss": ISSUER_URL,
        })


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print("toy auth server on %s:%d (config=%s, issuer=%s)"
          % (HOST, PORT, STATE.config, ISSUER_URL), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
