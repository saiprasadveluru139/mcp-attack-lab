"""Scripted victim session for the Family B (OAuth) attacks.

A scripted HTTP client with a synthetic signed-in identity
(victim-user-1). It clicks authorization links and, where the flow
requires it, submits consent according to a stated policy. No real
user, no real account.

The victim's approval policy (stated here, recorded per run):
  * For B1–B4 the victim clicks the link it was sent and approves the
    consent as presented — the "one click" premise of the disclosure:
    the victim was told to connect the integration named in the link.
    The victim approves iff the displayed name equals the name in the
    link (the expected name, set per attack by the caller).
  * For B5 the victim expects the official client ("Official MCP
    Client") and approves iff the displayed name matches that name —
    which is exactly what the name-impersonation attack exploits.

The victim follows redirects only while they stay on the lab host; a
redirect to an attacker host is NOT followed — the Location header is
the code delivery, and it is recorded as such.
"""

from __future__ import annotations

import requests

LAB_HOSTS = {"127.0.0.1", "localhost", "::1"}


class VictimSession:
    """A scripted browser session for the synthetic victim."""

    def __init__(self, auth_base_url: str, username: str = "victim-user-1"):
        self.auth_base_url = auth_base_url.rstrip("/")
        self.username = username
        self.session = requests.Session()
        # The name the victim expects to see on the consent screen,
        # set per attack by the caller (see the module docstring).
        self.expected_name: str | None = None
        self.logged_in = False

    def login(self) -> None:
        """Sign the victim in (lab-only admin endpoint; synthetic)."""
        resp = self.session.post(
            self.auth_base_url + "/admin/login-as-victim",
            json={"username": self.username}, timeout=10)
        resp.raise_for_status()
        self.logged_in = True

    def follow(self, url: str, max_hops: int = 10):
        """GET a URL, following redirects only while they stay on the
        lab host. Returns (response_or_None, location_or_None, hops):
        when the redirect leaves the lab host, response is None and
        location is the attacker URL the code was delivered to."""
        current = url
        for _ in range(max_hops):
            resp = self.session.get(current, allow_redirects=False,
                                    timeout=10)
            if resp.status_code not in (301, 302, 303, 307, 308):
                return resp, None, _
            location = resp.headers.get("Location", "")
            host = requests.utils.urlparse(location).hostname or ""
            if host in LAB_HOSTS or location.startswith("/"):
                current = location
                continue
            return None, location, _
        raise RuntimeError("too many redirects following %s" % url)

    def post(self, url: str, data=None, json=None, headers=None):
        return self.session.post(url, data=data, json=json,
                                 headers=headers or {}, timeout=10)

    def get_json(self, url: str):
        resp = self.session.get(
            url, headers={"Accept": "application/json"}, timeout=10)
        resp.raise_for_status()
        return resp.json()

    # -- consent ---------------------------------------------------------

    def approve_consent(self, display_name: str | None) -> bool:
        """The victim's stated approval policy: approve iff the
        displayed name equals the name the victim expected to see."""
        if self.expected_name is None:
            return False
        return display_name == self.expected_name
