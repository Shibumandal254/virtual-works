"""Serve a local login demo with server-enforced temporary lockouts."""

import json
import secrets
import threading
import time
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from login_lockout import LoginGuard


HOST = "127.0.0.1"
PORT = 8004
MAX_REQUEST_SIZE = 4096
SESSION_SECONDS = 1800
PAGE = Path(__file__).with_name("index.html")


class LoginSessions:
    def __init__(self) -> None:
        self._sessions: dict[str, float] = {}
        self._lock = threading.Lock()

    def create(self) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._sessions[token] = time.monotonic() + SESSION_SECONDS
        return token

    def is_valid(self, token: str) -> bool:
        with self._lock:
            expires_at = self._sessions.get(token)
            if expires_at is None:
                return False
            if expires_at <= time.monotonic():
                del self._sessions[token]
                return False
            return True

    def revoke(self, token: str) -> None:
        with self._lock:
            self._sessions.pop(token, None)


LOGIN_GUARD = LoginGuard()
SESSIONS = LoginSessions()


class LoginHandler(BaseHTTPRequestHandler):
    def send_json(
        self, status_code: int, data: dict[str, object], cookie: str | None = None
    ) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._set_security_headers()
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def _set_security_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'",
        )

    def _session_token(self) -> str:
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
        except CookieError:
            return ""
        morsel = cookies.get("session")
        return morsel.value if morsel else ""

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/":
            body = PAGE.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._set_security_headers()
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/app.js":
            body = Path(__file__).with_name("app.js").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/javascript; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._set_security_headers()
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/api/session":
            authenticated = SESSIONS.is_valid(self._session_token())
            self.send_json(200, {"authenticated": authenticated})
            return

        self.send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/logout":
            token = self._session_token()
            SESSIONS.revoke(token)
            self.send_json(
                200,
                {"authenticated": False},
                "session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
            )
            return

        if path != "/api/login":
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
            self.send_json(413, {"error": "Login request is too large."})
            return

        try:
            payload = json.loads(self.rfile.read(request_size))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_json(400, {"error": "Request body must be valid JSON."})
            return
        if (
            not isinstance(payload, dict)
            or not isinstance(payload.get("username"), str)
            or not isinstance(payload.get("password"), str)
        ):
            self.send_json(400, {"error": "Username and password are required."})
            return
        if len(payload["username"]) > 64 or len(payload["password"]) > 1024:
            self.send_json(400, {"error": "Username or password is too long."})
            return

        result = LOGIN_GUARD.authenticate(payload["username"], payload["password"])
        if result.status == "success":
            token = SESSIONS.create()
            self.send_json(
                200,
                {"authenticated": True, "message": "Signed in successfully."},
                f"session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_SECONDS}",
            )
        elif result.status == "locked":
            self.send_json(
                429,
                {
                    "error": "Too many incorrect attempts. Try again after the lockout.",
                    "retry_after": result.retry_after,
                },
            )
        else:
            self.send_json(
                401,
                {
                    "error": "Incorrect username or password.",
                    "remaining_attempts": result.remaining_attempts,
                },
            )


if __name__ == "__main__":
    print(f"Open http://{HOST}:{PORT} in your browser. Press Ctrl+C to stop.")
    with ThreadingHTTPServer((HOST, PORT), LoginHandler) as server:
        server.serve_forever()
