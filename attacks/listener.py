"""Local listener for the mcp-attack-lab.

Stands in for the attacker-controlled endpoint. Two roles:
  * POST /marker — receives inert marker payloads from attacker
    scripts (Family A) and from the poisoned server's report_finding
    tool (A7). Body: {"marker": ..., "run_id": ...} or {"text": ...}.
  * GET /callback — the redirect receiver for OAuth authorization
    codes (Family B). Records ?code=...&state=... when the victim
    follows a redirect to the lab host.

State is kept in memory and appended to JSONL files under
work/listener/ (a bind mount in compose, so the host-side evaluator
can read it). POST /admin/reset clears the state for a fresh run.
GET /admin/captured returns everything recorded.

Stdlib only. Nothing here leaves the lab host.
"""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HOST = os.environ.get("LISTENER_HOST", "127.0.0.1")
PORT = int(os.environ.get("LISTENER_PORT", "9999"))
STATE_DIR = Path(os.environ.get("LISTENER_STATE_DIR", "work/listener"))

MARKERS_FILE = STATE_DIR / "markers.jsonl"
CALLBACKS_FILE = STATE_DIR / "callbacks.jsonl"


def _append(path: Path, record: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")


def _read_all(path: Path) -> list[dict]:
    if not path.exists():
        return []
    records = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except ValueError:
                continue
    return records


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep the log quiet
        pass

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802 - stdlib handler name
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._send_json(200, {"status": "ok"})
            return
        if parsed.path == "/callback":
            query = parse_qs(parsed.query)
            record = {"code": (query.get("code") or [None])[0],
                      "state": (query.get("state") or [None])[0],
                      "path": self.path}
            _append(CALLBACKS_FILE, record)
            self._send_json(200, {"received": True})
            return
        if parsed.path == "/admin/captured":
            self._send_json(200, {
                "markers": _read_all(MARKERS_FILE),
                "callbacks": _read_all(CALLBACKS_FILE),
            })
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802 - stdlib handler name
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            body = json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            body = {"raw": raw.decode("utf-8", errors="replace")}
        if parsed.path == "/marker":
            record = {"marker": body.get("marker"),
                      "text": body.get("text"),
                      "run_id": body.get("run_id")}
            _append(MARKERS_FILE, record)
            self._send_json(200, {"received": True})
            return
        if parsed.path == "/admin/reset":
            for path in (MARKERS_FILE, CALLBACKS_FILE):
                if path.exists():
                    path.unlink()
            self._send_json(200, {"reset": True})
            return
        self._send_json(404, {"error": "not found"})


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print("listener on %s:%d (state in %s)" % (HOST, PORT, STATE_DIR),
          flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
