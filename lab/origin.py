"""Local test application. Submit synthetic data only."""
import argparse
import json
import hmac
import math
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

class DemoLogin:
    """Bounded, in-memory login protection for the two synthetic lab accounts."""

    ACCOUNTS = {"demo": b"fixture-only", "demo-two": b"fixture-only"}

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.failures = {name: deque(maxlen=3) for name in self.ACCOUNTS}
        self.lock = threading.Lock()

    def check(self, username, password):
        account = username.strip().casefold()
        expected = self.ACCOUNTS.get(account)
        matches = hmac.compare_digest(password.encode("utf-8"), expected or b"fixture-only")
        if expected is None:
            return 401, None
        with self.lock:
            attempts = self.failures[account]
            now = self.clock()
            while attempts and now - attempts[0] >= 60:
                attempts.popleft()
            if len(attempts) == 3:
                return 429, math.ceil(60 - (now - attempts[0]))
            if matches:
                attempts.clear()
                return 200, None
            attempts.append(now)
            return 401, None


class DemoHandler(BaseHTTPRequestHandler):
    login = DemoLogin()

    def respond(self, status, data, retry_after=None):
        payload = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        if retry_after is not None:
            self.send_header("Retry-After", str(retry_after))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ("/", "/health", "/api/status"):
            self.respond(200, {"status": "ok"})
        else:
            self.respond(404, {"error": "unknown route"})

    def do_POST(self):
        route = urlsplit(self.path).path
        if route not in ("/login", "/register"):
            self.respond(404, {"error": "unknown route"})
            return
        if self.headers.get_content_type() != "application/json":
            self.respond(415, {"error": "JSON required"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 4096:
                self.respond(400, {"error": "invalid body length"})
                return
            data = json.loads(self.rfile.read(length))
            valid = isinstance(data, dict) and all(
                isinstance(data.get(key), str) and data[key] for key in ("username", "password")
            )
        except (ValueError, OSError):
            valid = False
        if valid and route == "/login":
            try:
                status, wait = self.login.check(data["username"], data["password"])
            except UnicodeEncodeError:
                self.respond(400, {"error": "invalid input"})
                return
            if status != 200:
                message = "try again later" if status == 429 else "invalid credentials"
                self.respond(status, {"error": message}, retry_after=wait)
                return
        if valid:
            self.respond(200, {"accepted": True, "fixture": route.lstrip("/")})
        else:
            self.respond(400, {"error": "invalid input"})

    def log_message(self, fmt, *args):
        pass

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", default=8000, type=int)
    args = parser.parse_args()
    with ThreadingHTTPServer((args.bind, args.port), DemoHandler) as server:
        server.serve_forever()
