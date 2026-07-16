import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
from urllib.parse import urlparse

LOG = logging.getLogger("unifi-monitor.dashboard")
STATIC = Path(__file__).with_name("static")


class DashboardHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        try:
            path = urlparse(self.path).path
            if path == "/api/summary":
                self._send(json.dumps(self.server.store.dashboard_snapshot()).encode(), "application/json; charset=utf-8")  # type: ignore[attr-defined]
            elif match := re.fullmatch(r"/api/alerts/(\d+)/timeline", path):
                timeline = self.server.store.alert_timeline(int(match.group(1)))  # type: ignore[attr-defined]
                if not timeline:
                    self._send(json.dumps({"error": "alert not found"}).encode(), "application/json; charset=utf-8", status=404)
                    return
                self._send(json.dumps(timeline).encode(), "application/json; charset=utf-8")
            elif path in ("/", "/index.html"):
                self._send((STATIC / "index.html").read_bytes(), "text/html; charset=utf-8")
            else:
                self.send_error(404)
        except Exception as exc:
            LOG.exception("dashboard GET failed")
            self._send(json.dumps({"error": str(exc)}).encode(), "application/json; charset=utf-8", status=500)

    def do_POST(self) -> None:
        try:
            path = urlparse(self.path).path
            match = re.fullmatch(r"/api/alerts/(\d+)/status", path)
            if not match:
                self.send_error(404)
                return
            length = min(int(self.headers.get("Content-Length", "0")), 4096)
            payload = json.loads(self.rfile.read(length) or b"{}")
            updated = self.server.store.update_alert_status(  # type: ignore[attr-defined]
                int(match.group(1)),
                str(payload.get("status", "")),
                str(payload.get("note", "")),
            )
        except (json.JSONDecodeError, ValueError) as exc:
            self._send(json.dumps({"error": str(exc)}).encode(), "application/json; charset=utf-8", status=400)
            return
        if not updated:
            self._send(json.dumps({"error": "alert not found"}).encode(), "application/json; charset=utf-8", status=404)
            return
        self._send(json.dumps(updated).encode(), "application/json; charset=utf-8")

    def _send(self, body: bytes, content_type: str, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:
        LOG.debug(format, *args)


def make_server(host: str, port: int, store) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), DashboardHandler)
    server.store = store  # type: ignore[attr-defined]
    return server
