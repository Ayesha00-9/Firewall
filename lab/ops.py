"""Offline policy review and operator-triggered SMTP summary."""
import argparse
import json
import os
import smtplib
import ssl
from collections import Counter
from email.message import EmailMessage
from pathlib import Path
from gateway import Policy

def compare(events, candidate):
    for event in events:
        if not {"source", "method", "recent"} <= event.keys():
            continue
        status, rule = candidate.decide(event["source"], event["path"], event["method"], event["recent"])
        if status != event["status"]:
            yield {"path": event["path"], "method": event["method"],
                   "before": event["status"], "after": status, "rule": rule}

def summary(events):
    counts = Counter(event["rule"] for event in events if event.get("score", 0) > 0)
    return "\n".join(f"{rule}: {count}" for rule, count in counts.most_common())

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("events", type=Path, help="saved dashboard events JSON")
    commands = parser.add_subparsers(dest="mode", required=True)
    replay = commands.add_parser("replay")
    replay.add_argument("candidate", type=Path)
    alert = commands.add_parser("alert")
    alert.add_argument("--to", required=True)
    args = parser.parse_args()
    events = json.loads(args.events.read_text())["events"]
    if args.mode == "replay":
        policy = Policy(json.loads(args.candidate.read_text()))
        print(json.dumps(list(compare(events, policy)), indent=2))
    else:
        body = summary(events)
        if not body:
            print("No scored events")
            return
        message = EmailMessage()
        message["From"] = os.environ["GATE_SMTP_FROM"]
        message["To"] = args.to
        message["Subject"] = "Gate security summary"
        message.set_content(body)
        with smtplib.SMTP_SSL(os.environ["GATE_SMTP_HOST"], int(os.getenv("GATE_SMTP_PORT", "465")),
                              context=ssl.create_default_context(), timeout=10) as smtp:
            if user := os.getenv("GATE_SMTP_USER"):
                smtp.login(user, os.environ["GATE_SMTP_PASSWORD"])
            smtp.send_message(message)

if __name__ == "__main__":
    main()
