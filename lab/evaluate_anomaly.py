"""Replay labeled synthetic traffic through the installed gateway, offline."""
import json
from pathlib import Path
from unittest.mock import patch

import gateway

def ratio(numerator, denominator):
    return round(numerator / denominator, 4) if denominator else None

def evaluate():
    state = gateway.State(gateway.Policy({}), None, 60, False)
    paths = ("/", "/health", "/api/status")
    now = [0.0]
    rows = []
    matrix = dict(tp=0, fp=0, tn=0, fn=0)
    scenarios = {
        "normal browsing": [(2.0, False), (2.5, False), (1.8, False)],
        "normal parallel page loads": [(0.10, False), (0.18, False), (2.0, False)],
        "fast burst": [(0.07, True), (0.10, True), (0.15, True)],
        "moderate burst": [(0.50, True), (0.60, True), (0.75, True)],
    }
    with patch.object(gateway.time, "monotonic", side_effect=lambda: now[0]):
        for index, (scenario, samples) in enumerate(scenarios.items(), 1):
            source = f"192.0.2.{index}"
            for step in range(10):
                now[0] += 2.0
                state.evaluate(source, paths[step % len(paths)], "GET")
            onset = None
            first_detection = None
            for gap, expected in samples:
                now[0] += gap
                if expected and onset is None:
                    onset = now[0]
                state.events.clear()
                decision = state.evaluate(source, "/health", "GET")
                detected = any(event["rule"] == "connection-burst" for event in state.events)
                if detected and expected and first_detection is None:
                    first_detection = round(now[0] - onset, 3)
                key = ("tp" if detected else "fn") if expected else ("fp" if detected else "tn")
                matrix[key] += 1
                rows.append(dict(scenario=scenario, gap_seconds=gap, expected_alert=expected,
                                 observed_alert=detected, gateway_decision=decision))
            if onset is not None:
                rows[-1]["first_detection_seconds_from_first_burst_request"] = first_detection
    tp, fp, tn, fn = (matrix[key] for key in ("tp", "fp", "tn", "fn"))
    return {
        "dataset": "Synthetic. Ten normal warm-up requests per source, excluded from scoring.",
        "method": "Replay into the existing per-source timing heuristic using a simulated clock.",
        "confusion_matrix": matrix,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
        "unexpected_blocks": sum(row["gateway_decision"] != 0 for row in rows),
        "observations": rows,
    }

if __name__ == "__main__":
    report = evaluate()
    destination = Path("waf-anomaly-evaluation.json")
    destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in report.items() if key != "observations"}, indent=2))
    print(f"Report: {destination}")
