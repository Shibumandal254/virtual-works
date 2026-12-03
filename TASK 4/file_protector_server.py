"""Serve the local, browser-based file protector."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse


HOST = "127.0.0.1"
PORT = 8003
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/file_crypto.mjs": ("file_crypto.mjs", "text/javascript; charset=utf-8"),
}
DIRECTORY = Path(__file__).parent


class FileProtectorHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        resource = FILES.get(urlparse(self.path).path)
        if resource is None:
            self.send_error(404, "Not found")
            return

        filename, content_type = resource
        body = (DIRECTORY / filename).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'",
        )
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    print(f"Open http://{HOST}:{PORT} in your browser. Press Ctrl+C to stop.")
    with ThreadingHTTPServer((HOST, PORT), FileProtectorHandler) as server:
        server.serve_forever()
