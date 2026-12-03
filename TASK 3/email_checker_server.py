"""Serve a local web interface for the email safety checker."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from email_safety_checker import analyze_email


HOST = "127.0.0.1"
PORT = 8001
MAX_REQUEST_SIZE = 1_048_576
PAGE = Path(__file__).with_name("index.html")


class EmailCheckerHandler(BaseHTTPRequestHandler):
    def send_json(self, status_code: int, data: dict[str, object]) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if urlparse(self.path).path != "/":
            self.send_json(404, {"error": "Not found"})
            return

        body = PAGE.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        if urlparse(self.path).path != "/api/analyze":
            self.send_json(404, {"error": "Not found"})
            return

        try:
            request_size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.send_json(400, {"error": "A valid Content-Length header is required."})
            return

        if request_size < 0:
            self.send_json(400, {"error": "Invalid request size."})
            return
        if request_size > MAX_REQUEST_SIZE:
            self.send_json(413, {"error": "Email text must be 1 MB or smaller."})
            return

        try:
            payload = json.loads(self.rfile.read(request_size))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_json(400, {"error": "Request body must be valid JSON."})
            return

        if not isinstance(payload, dict) or not isinstance(payload.get("email"), str):
            self.send_json(400, {"error": "Request must include email text."})
            return

        trusted_domains = payload.get("trusted_domains", [])
        if not isinstance(trusted_domains, list) or not all(
            isinstance(domain, str) for domain in trusted_domains
        ):
            self.send_json(400, {"error": "Trusted domains must be a list of text values."})
            return

        warnings = analyze_email(payload["email"], trusted_domains)
        self.send_json(200, {"flagged": bool(warnings), "warnings": warnings})


if __name__ == "__main__":
    print(f"Open http://{HOST}:{PORT} in your browser. Press Ctrl+C to stop.")
    with ThreadingHTTPServer((HOST, PORT), EmailCheckerHandler) as server:
        server.serve_forever()
