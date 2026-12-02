"""Send alerts for new local CRS blocks and record SMTP acceptance."""
import argparse
import json
import os
import smtplib
import ssl
import time
from email.message import EmailMessage
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVENTS = ROOT / "crs-events.jsonl"
RECEIPTS = ROOT / "crs-alert-receipts.jsonl"


def records(path):
    with path.open(encoding="utf-8-sig") as source:
        for line in source:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(event, dict) and isinstance(event.get("id"), str) and event["id"]:
                yield event


def smtp_settings():
    mode = os.getenv("GATE_SMTP_MODE", "mailpit").lower()
    if mode == "mailpit":
        return mode, "127.0.0.1", 1025, "gate@lab.test", "operator@lab.test", "", ""
    if mode not in {"starttls", "tls"}:
        raise ValueError("GATE_SMTP_MODE must be mailpit, starttls, or tls")
    host, sender, recipient, user, password = (
        os.getenv("GATE_SMTP_" + name, "")
        for name in ("HOST", "FROM", "TO", "USER", "PASSWORD")
    )
    if not all((host, sender, recipient, user, password)):
        raise ValueError("Set GATE_SMTP_HOST, FROM, TO, USER and PASSWORD for external SMTP")
    default_port = "587" if mode == "starttls" else "465"
    port = int(os.getenv("GATE_SMTP_PORT", default_port))
    if not 1 <= port <= 65535:
        raise ValueError("Invalid SMTP port")
    return mode, host, port, sender, recipient, user, password


def send_alert(event):
    mode, host, port, sender, recipient, user, password = smtp_settings()
    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = f"Gate WAF blocked request [{event['id']}]"
    message.set_content(
        f"Event ID: {event['id']}\n"
        f"Request: {event.get('method')} {event.get('path')}\n"
        f"HTTP status: {event['status']}\n"
        f"CRS rules: {', '.join(map(str, event.get('rules', [])))}\n"
    )
    context = ssl.create_default_context() if mode != "mailpit" else None
    if mode == "tls":
        connection = smtplib.SMTP_SSL(host, port, timeout=10, context=context)
    else:
        connection = smtplib.SMTP(host, port, timeout=10)
    with connection as smtp:
        if mode == "starttls":
            smtp.starttls(context=context)
        if mode != "mailpit":
            smtp.login(user, password)
        smtp.send_message(message)


def record_acceptance(event_id):
    with RECEIPTS.open("a", encoding="utf-8") as output:
        output.write(json.dumps({"id": event_id, "accepted": True}) + "\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--smoke-test", action="store_true", help="send one synthetic test message")
    args = parser.parse_args()
    try:
        smtp_settings()
        if args.smoke_test:
            send_alert({"id": "smtp-smoke-test", "method": "TEST", "path": "/health",
                        "status": 400, "rules": []})
            print("SMTP server accepted the test message. Check the recipient inbox.")
            return
    except (ValueError, OSError, smtplib.SMTPException) as error:
        parser.exit(1, f"SMTP setup or delivery failed: {error}\n")
    seen = {event["id"] for event in records(EVENTS)}
    print("Watching for new CRS blocks...", flush=True)
    while True:
        for event in records(EVENTS):
            event_id = event["id"]
            if event_id in seen or event.get("status") not in (400, 403):
                continue
            try:
                send_alert(event)
            except (OSError, smtplib.SMTPException) as error:
                print(f"SMTP failed for {event_id}: {error}. Retrying.", flush=True)
                break
            seen.add(event_id)
            try:
                record_acceptance(event_id)
            except OSError as error:
                print(f"SMTP accepted {event_id}, but receipt write failed: {error}", flush=True)
            else:
                print(f"Alert sent for {event_id}", flush=True)
        time.sleep(3)


if __name__ == "__main__":
    main()
