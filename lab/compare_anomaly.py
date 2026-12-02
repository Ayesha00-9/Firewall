"""Compare baseline and sustained-burst detection with offline traffic replay."""
import json
from pathlib import Path

from apply_sustained_burst import OLD, NEW, upgrade
import evaluate_anomaly as baseline

HELD_OUT = (
    ("normal browsing", False, [1.9, 2.7, 1.6]),
    ("parallel page load", False, [0.08, 0.17, 1.9]),
    ("short fast burst", True, [0.09, 0.14, 0.17]),
    ("long fast burst", True, [0.21, 0.28, 0.19, 0.22, 0.27]),
    ("moderate burst", True, [0.44, 0.5, 0.62]),
    ("three parallel requests after idle", False, [3, 0.1, 0.15]),
    ("four parallel requests after idle", False, [3, 0.1, 0.15, 0.11]),
)

def load_gateway(source):
    namespace = {"__name__": "replay_gateway"}
    exec(compile(source, "gateway.py", "exec"), namespace)
    return type("Gateway", (), namespace)

def replay(gateway):
    from unittest.mock import patch
    rows = []
    now = 0.0
    with patch.object(gateway.time, "monotonic", side_effect=lambda: now):
        for index, (name, expected, gaps) in enumerate(HELD_OUT, 1):
            state = gateway.State(gateway.Policy({}), None, 60, False)
            for _ in range(10):
                now += 2
                state.evaluate(f"192.0.2.{index}", "/health", "GET")
            elapsed = 0.0
            first_alert = None
            blocks = 0
            for ordinal, gap in enumerate(gaps):
                now += gap
                if ordinal:
                    elapsed += gap
                state.events.clear()
                blocks += state.evaluate(f"192.0.2.{index}", "/health", "GET") != 0
                if first_alert is None and any(row["rule"] == "connection-burst" for row in state.events):
                    first_alert = round(elapsed, 3)
            rows.append(dict(scenario=name, expected_alert=expected, observed_alert=first_alert is not None,
                             first_alert_seconds=first_alert, unexpected_blocks=blocks))
    tp = sum(r["expected_alert"] and r["observed_alert"] for r in rows)
    fp = sum(not r["expected_alert"] and r["observed_alert"] for r in rows)
    tn = sum(not r["expected_alert"] and not r["observed_alert"] for r in rows)
    fn = sum(r["expected_alert"] and not r["observed_alert"] for r in rows)
    return dict(confusion_matrix=dict(tp=tp, fp=fp, tn=tn, fn=fn),
                precision=baseline.ratio(tp,tp+fp), recall=baseline.ratio(tp,tp+fn),
                false_positive_rate=baseline.ratio(fp,fp+tn), scenarios=rows)

def main():
    source = Path(__file__).with_name("gateway.py").read_text(encoding="utf-8-sig")
    legacy = source.replace(NEW, OLD, 1)
    report = {}
    for name, code in (("legacy", legacy), ("sustained", upgrade(legacy))):
        gateway = load_gateway(code)
        baseline.gateway = gateway
        report[name] = dict(original_requests=baseline.evaluate(), held_out_scenarios=replay(gateway))
    path = Path("waf-anomaly-comparison.json")
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for name, result in report.items():
        print(name, result["original_requests"]["confusion_matrix"], result["held_out_scenarios"]["confusion_matrix"])
    print(f"Report: {path}")

if __name__ == "__main__":
    main()
