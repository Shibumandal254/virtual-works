"""Serve a local web interface for checking one TCP port at a time."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from port_checker import check_port


HOST = "127.0.0.1"
PORT = 8000
PAGE = Path(__file__).with_name("index.html")


class PortCheckerHandler(BaseHTTPRequestHandler):
    def send_json(self, status_code: int, data: dict[str, str]) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed_url = urlparse(self.path)
        if parsed_url.path == "/":
            body = PAGE.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed_url.path != "/api/check":
            self.send_json(404, {"error": "Not found"})
            return

        value = parse_qs(parsed_url.query).get("port", [""])[0]
        if not value.isdecimal() or not 1 <= int(value) <= 65535:
            self.send_json(400, {"error": "Enter a port number from 1 to 65535."})
            return

        port = int(value)
        try:
            status = check_port("127.0.0.1", port)
        except OSError as exc:
            self.send_json(502, {"error": f"Could not check the port: {exc}"})
            return

        self.send_json(200, {"port": str(port), "status": status})


if __name__ == "__main__":
    print(f"Open http://{HOST}:{PORT} in your browser. Press Ctrl+C to stop.")
    with ThreadingHTTPServer((HOST, PORT), PortCheckerHandler) as server:
        server.serve_forever()
