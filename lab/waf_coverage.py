"""Summarize defensive WAF evidence. This tool sends no HTTP requests."""
import argparse
import json
from pathlib import Path

CATEGORIES = (
    "method enforcement", "sql injection", "xss", "path traversal",
    "command injection", "ssrf", "local file inclusion", "remote file inclusion",
    "malicious uploads", "brute force", "bots", "api abuse",
)

def read_events(path):
    rows = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            if line.strip():
                row = json.loads(line)
                rows[row["id"]] = row
    return rows

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=Path, help="Optional labeled observations as a JSON array")
    args = parser.parse_args()
    baseline = json.loads(Path("waf-acceptance.json").read_text(encoding="utf-8-sig"))
    cases = baseline["cases"]
    audit = next((r.get("audit") for r in cases if r["case"] == "disallowed method"), None)
    events = read_events(Path("crs-events.jsonl"))
    results = {name: [] for name in CATEGORIES}
    if audit and audit.get("interrupted") is True and audit.get("status") == 403 and {"911100", "949110"} <= set(audit.get("rules", [])):
        results["method enforcement"].append({"result": "verified block", "audit": audit})
    if args.cases:
        for case in json.loads(args.cases.read_text(encoding="utf-8-sig")):
            expected, actual = case["expected"], case["actual"]
            if expected not in {"allow", "block"} or type(actual) is not int:
                parser.error("expected must be allow or block, actual must be a numeric HTTP status")
            event = events.get(case.get("event_id"))
            rule = case.get("rule_id")
            confirmed = bool(event and actual == 403 and event["status"] == 403 and rule
                             and str(rule) in {str(item) for item in event.get("rules", [])})
            if confirmed:
                outcome = "verified block" if expected == "block" else "false positive"
            elif actual == 403:
                outcome = "403 without matching rule evidence"
            else:
                outcome = "expected response" if actual == case.get("expected_status") else "unexpected response"
            results[case["category"]].append(dict(case, result=outcome, audit=event))
    report = {"baseline": cases, "categories": [
        {"category": name, "findings": rows, "status": "evidence recorded" if rows else "unverified"}
        for name, rows in results.items()
    ]}
    Path("waf-coverage.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for row in report["categories"]:
        print(row["category"], "-", row["status"])
    print("Report: waf-coverage.json")

if __name__ == "__main__":
    main()
