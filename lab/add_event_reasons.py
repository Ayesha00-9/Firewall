"""Add readable labels to the Gate WAF dashboard and its events API."""
from pathlib import Path
import shutil

LABELS = {
    "200002": "Malformed request body",
    "911100": "Disallowed HTTP method",
    "920350": "Numeric Host header",
    "920420": "Unsupported content type",
}
HELPER = '''def classify_waf_event(rules):
    labels = {labels}
    contributing = [str(rule) for rule in rules if str(rule) != "949110"]
    reasons = [labels.get(rule, "Unclassified rule " + rule) for rule in contributing]
    return ", ".join(dict.fromkeys(reasons)) or "Inbound anomaly threshold reached" if rules else "No rule details"


'''.replace("{labels}", repr(LABELS))
HELPER = HELPER.replace('    return ", ".join(dict.fromkeys(reasons)) or "Inbound anomaly threshold reached" if rules else "No rule details"', '''    if reasons:
        return ", ".join(dict.fromkeys(reasons))
    return "Inbound anomaly threshold reached" if rules else "No rule details"''')

def upgrade(source):
    if "def classify_waf_event(" in source:
        return source
    replacements = (
        ("def read_crs_events(", HELPER + "def read_crs_events("),
        ('    return list(events.values())', '''    for event in events.values():
        event["reason"] = classify_waf_event(event.get("rules") or [])
    return list(events.values())'''),
        ('<th scope="col">CRS rules</th>', '<th scope="col">CRS rules</th><th scope="col">Reason</th>'),
        ('event.status, rules, event.alert_status', 'event.status, rules, event.reason, event.alert_status'),
        ('Path, method, or rule ID', 'Path, method, rule, or reason'),
    )
    for before, after in replacements:
        if source.count(before) != 1:
            raise ValueError("Dashboard layout differs. Gateway was not modified.")
        source = source.replace(before, after, 1)
    return source

if __name__ == "__main__":
    path = Path(__file__).with_name("gateway.py")
    source = path.read_text(encoding="utf-8-sig")
    updated = upgrade(source)
    if updated == source:
        print("Event reasons already installed.")
    else:
        compile(updated, str(path), "exec")
        backup = path.with_name("gateway.before-reasons.py")
        if not backup.exists():
            shutil.copyfile(path, backup)
        staged = path.with_suffix(".py.tmp")
        staged.write_text(updated, encoding="utf-8")
        staged.replace(path)
        print("Event reasons installed.")
