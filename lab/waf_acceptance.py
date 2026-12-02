"""Run deterministic defensive checks against the local Gate Docker lab."""
import argparse
import json
import ssl
import subprocess
import time
import uuid
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

CASES = [
    ("home", "GET", "/", None, 200),
    ("health", "GET", "/health", None, 200),
    ("api", "GET", "/api/status", None, 200),
    ("login", "POST", "/login", {"username": "demo", "password": "fixture-only"}, 200),
    ("registration", "POST", "/register", {"username": "demo", "password": "fixture-only"}, 200),
    ("invalid login", "POST", "/login", {}, 400),
    ("unknown route", "GET", "/unknown", None, 404),
    ("disallowed method", "PROPFIND", "/health", None, 403),
]

def matching_audit(marker):
    result = subprocess.run(
        ["docker", "compose", "logs", "--since", "2m", "--no-color", "--no-log-prefix", "waf"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
    )
    if result.returncode:
        raise RuntimeError("Docker could not read the WAF logs.")
    for line in result.stdout.splitlines():
        if not line.lstrip().startswith('{"transaction":'):
            continue
        try:
            tx = json.loads(line)["transaction"]
        except (ValueError, KeyError):
            continue
        request = tx.get("request", {})
        headers = {key.lower(): value for key, value in request.get("headers", {}).items()}
        if headers.get("user-agent") == marker and request.get("method") == "PROPFIND":
            return {
                "event_id": tx.get("unique_id"),
                "interrupted": tx.get("is_interrupted") is True,
                "status": tx.get("response", {}).get("http_code"),
                "rules": [m.get("details", {}).get("ruleId") for m in tx.get("messages", [])],
            }
    return None

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8444)
    parser.add_argument("--ca", type=Path, default=Path("certs/localhost.crt"))
    parser.add_argument("--report", type=Path, default=Path("waf-acceptance.json"))
    args = parser.parse_args()
    context = ssl.create_default_context(cafile=str(args.ca))
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))
    marker = "GateLabAcceptance/" + uuid.uuid4().hex
    rows = []
    for name, method, path, body, expected in CASES:
        headers = {"User-Agent": marker}
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = Request(f"https://localhost:{args.port}{path}",
                      data=json.dumps(body).encode() if body is not None else None,
                      headers=headers, method=method)
        row = dict(case=name, method=method, path=path, expected=expected, actual=None)
        try:
            with opener.open(req, timeout=5) as response:
                row["actual"] = response.status
        except HTTPError as error:
            row["actual"] = error.code
            error.close()
        except OSError as error:
            row["error"] = str(error)
        row["passed"] = row["actual"] == expected
        rows.append(row)
    if rows[-1]["passed"]:
        try:
            audit = None
            for _ in range(4):
                audit = matching_audit(marker)
                if audit:
                    break
                time.sleep(0.5)
            rows[-1]["audit"] = audit
            rows[-1]["passed"] = bool(audit and audit["interrupted"] and audit["status"] == 403
                                      and "911100" in audit["rules"] and "949110" in audit["rules"])
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
            rows[-1]["passed"] = False
            rows[-1]["audit_error"] = str(error)
    args.report.write_text(json.dumps({"cases": rows}, indent=2) + "\n", encoding="utf-8")
    for row in rows:
        print(f"{'PASS' if row['passed'] else 'FAIL'} {row['case']}: expected {row['expected']}, got {row['actual']}")
    print(f"Report: {args.report}")
    return 0 if all(row["passed"] for row in rows) else 1

if __name__ == "__main__":
    raise SystemExit(main())
