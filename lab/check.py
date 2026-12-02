"""Check benign flows through the local origin or Docker proxy."""
import argparse
import json
from urllib.error import HTTPError
from urllib.request import Request, urlopen

parser = argparse.ArgumentParser()
parser.add_argument("--port", type=int, default=8088)
args = parser.parse_args()
fixtures = [
    ("/", None, 200),
    ("/health", None, 200),
    ("/api/status", None, 200),
    ("/login", {"username": "demo", "password": "fixture-only"}, 200),
    ("/register", {"username": "demo", "password": "fixture-only"}, 200),
    ("/login", {}, 400),
    ("/unknown", None, 404),
]
for path, data, expected in fixtures:
    target = f"http://127.0.0.1:{args.port}{path}"
    request = Request(target) if data is None else Request(
        target, json.dumps(data).encode(), {"Content-Type": "application/json"}
    )
    try:
        with urlopen(request, timeout=5) as response:
            status = response.status
    except HTTPError as error:
        status = error.code
        error.close()
    if status != expected:
        raise SystemExit(f"{request.get_method()} {path}: expected {expected}, got {status}")
    print(f"{request.get_method()} {path}: {status}")
