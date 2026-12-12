"""Stand-in HTTP service for the Traefik integration tests (stdlib only, runs in a plain python image).

Two listeners:
  :8000  the routed service. Every request is recorded and answered with a JSON echo (service name, raw
         request target, headers as received). With `--auth`, `/auth/verify` answers with the scripted response.
  :8001  control, for the test only (never routed by Traefik):
         GET  /__ctl/ping    readiness
         GET  /__ctl/log     the recorded requests, oldest first
         POST /__ctl/reset   forget the log
         POST /__ctl/script  {"status": 302, "headers": {"Location": "..."}} answer for /auth/verify
         POST /__ctl/fetch   {"host": "traefik", "port": 8443, "method": "GET", "target": "/x",
                              "headers": [["Host", "a"]]}: make one raw HTTPS request from this container
                              (no redirects, certificate not verified, request target sent exactly as given)
                              and return {"status", "headers", "body"}. Used as the guest-side client, so
                              Traefik sees this container's real address."""

from __future__ import annotations

import http.client
import json
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICE = sys.argv[1]
SERVE_AUTH = "--auth" in sys.argv[2:]
LOG: list[dict] = []
SCRIPT: dict = {"status": 200, "headers": {}}
LOCK = threading.Lock()


class Routed(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def handle_any(self):
        # http.server collapses a leading "//" in .path; the request line is what Traefik really sent.
        target = self.requestline.split(" ")[1]
        entry = {"service": SERVICE, "method": self.command, "target": target, "headers": list(self.headers.items())}
        with LOCK:
            LOG.append(entry)
            script = dict(SCRIPT)
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        if SERVE_AUTH and target.startswith("/auth/verify"):
            status, headers, body = script["status"], script["headers"], b"auth\n"
        else:
            status, headers, body = 200, {"Content-Type": "application/json"}, json.dumps(entry).encode()
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = do_OPTIONS = handle_any


class Control(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def reply(self, payload):
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        with LOCK:
            self.reply(LOG if self.path == "/__ctl/log" else {"ok": True})

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path == "/__ctl/reset":
            with LOCK:
                LOG.clear()
                SCRIPT.update(status=200, headers={})
            return self.reply({"ok": True})
        if self.path == "/__ctl/script":
            with LOCK:
                SCRIPT.update(status=data["status"], headers=data.get("headers", {}))
            return self.reply({"ok": True})
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(data["host"], data["port"], timeout=15, context=context)
        try:
            conn.putrequest(data.get("method", "GET"), data["target"], skip_host=True, skip_accept_encoding=True)
            for name, value in data.get("headers", []):
                conn.putheader(name, value)
            conn.endheaders()
            response = conn.getresponse()
            self.reply(
                {"status": response.status, "headers": response.getheaders(), "body": response.read().decode("utf-8", "replace")}
            )
        except Exception as exc:  # noqa: BLE001 - reported to the test, which decides what it means
            self.reply({"status": 0, "headers": [], "body": "", "error": repr(exc)})
        finally:
            conn.close()


for port, handler in ((8001, Control), (8000, Routed)):
    server = ThreadingHTTPServer(("0.0.0.0", port), handler)
    server.daemon_threads = True
    if port == 8000:
        server.serve_forever()
    else:
        threading.Thread(target=server.serve_forever, daemon=True).start()
