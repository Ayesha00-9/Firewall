"""Local HTTP policy gateway behind the CRS proxy."""
import argparse
import csv
import hmac
import io
import json
import os
import ssl
import threading
import time
from collections import Counter, OrderedDict, deque
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address, ip_network
from pathlib import Path
from urllib.parse import urlsplit

class Policy:
    def __init__(self, config):
        self.denied = [ip_network(net) for net in config.get("deny_networks", [])]
        self.trusted = [ip_network(net) for net in config.get("allow_networks", [])]
        self.paths = frozenset(config.get("deny_paths", []))
        self.reputation = {ip_address(address) for address in config.get("reputation_denies", [])}
        self.login_limit = config.get("login_requests_per_minute", 10)
        if type(self.login_limit) is not int or not 1 <= self.login_limit <= 1000:
            raise ValueError("login limit must be between 1 and 1000")

    def decide(self, source, path, method, recent):
        addr = ip_address(source)
        trusted = any(addr in net for net in self.trusted)
        if not trusted and any(addr in net for net in self.denied):
            return 403, "network-deny"
        if not trusted and addr in self.reputation:
            return 403, "reputation-deny"
        if path in self.paths:
            return 403, "custom-path-deny"
        if method == "POST" and path == "/login" and recent > self.login_limit:
            return 429, "login-rate"
        return 0, "allowed"

class State:
    def __init__(self, base, candidate, seconds, observe):
        self.base, self.candidate = base, candidate
        self.observe = observe
        self.deadline = time.monotonic() + seconds
        self.regressions = deque(maxlen=3)
        self.requests = OrderedDict()
        self.baselines = OrderedDict()
        self.burst_streaks = OrderedDict()
        self.events = deque(maxlen=1000)
        self.lock = threading.Lock()

    def record(self, path, status, rule, score=0):
        self.events.append({"time": int(time.time()), "path": path, "status": status,
                            "rule": rule, "score": score})

    def evaluate(self, source, path, method):
        with self.lock:
            now = time.monotonic()
            if self.candidate and now >= self.deadline:
                self.candidate = None
                self.record("-", 0, "trial-expired")
            last, average, samples = self.baselines.pop(source, (now, 0, 0))
            gap = now - last
            fast = samples >= 8 and gap * 5 < average
            streak = self.burst_streaks.pop(source, deque(maxlen=3))
            while streak and now - streak[0] > 1.2:
                streak.popleft()
            if fast:
                streak.append(now)
                if len(streak) == 3:
                    self.record(path, 0, "connection-burst", 3)
                self.burst_streaks[source] = streak
                if len(self.burst_streaks) > 4096:
                    self.burst_streaks.popitem(last=False)
            elif source in self.requests:
                average = 0.8 * average + 0.2 * gap if samples else gap
                samples += 1
            self.baselines[source] = (now, average, samples)
            if len(self.baselines) > 4096:
                self.baselines.popitem(last=False)
            recent = self.requests.pop(source, deque(maxlen=1001))
            if method == "POST" and path == "/login":
                recent.append(now)
            while recent and now - recent[0] >= 60:
                recent.popleft()
            self.requests[source] = recent
            if len(self.requests) > 4096:
                self.requests.popitem(last=False)
            base_status, base_rule = self.base.decide(source, path, method, len(recent))
            status, rule = base_status, base_rule
            if self.candidate:
                status, rule = self.candidate.decide(source, path, method, len(recent))
                if status and not base_status and path in {"/health", "/login", "/register", "/api/status"} and source == self.probe:
                    while self.regressions and now - self.regressions[0] >= 15:
                        self.regressions.popleft()
                    self.regressions.append(now)
                    if len(self.regressions) == 3:
                        self.candidate = None
                        self.record(path, status, "critical-traffic-rollback")
                if self.observe:
                    self.record(path, status, "shadow-" + rule, 5 if status else 0)
                    status, rule = base_status, base_rule
            elif self.observe and status:
                rule, status = "observe-" + rule, 0
            score = 5 if status or rule.startswith("observe-") else 0
            self.record(path, status, rule, score)
            self.events[-1].update(source=source, method=method, recent=len(recent))
            return status

DASHBOARD = b"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Gate WAF | Security activity</title>
<style>
:root{color-scheme:dark;font-family:"Segoe UI",system-ui,sans-serif;background:#0d1421;color:#edf3fa}
*{box-sizing:border-box}main{max-width:1120px;margin:auto;padding:clamp(16px,5vw,48px)}
header,.toolbar,.cards{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}
.brand,a{color:#72e0c5}h1{margin:4px 0 0;font-size:clamp(28px,5vw,42px)}h2{margin:0;font-size:19px}
.cards{margin:24px 0}.card,.panel{background:#151f30;border:1px solid #29374c;border-radius:14px}
.card{flex:1;min-width:210px;padding:18px}.card strong{display:block;margin-top:6px;font-size:26px}
.muted,label{color:#a8b6c9}.toolbar,td,th{padding:13px 16px}
input{padding:8px;border-radius:6px;border:1px solid #43536a;font:inherit;background:#0d1421;color:inherit}
.scroll{overflow:auto}table{width:100%;border-collapse:collapse;text-align:left}td,th{border-top:1px solid #29374c}
.badge{color:#ffc7d4;background:#492537;border-radius:6px;padding:3px 8px}#message{margin:0;padding:0 16px 12px}#message:empty{display:none}
</style>
<main>
<header><div><strong class="brand">Gate WAF</strong><h1>Security activity</h1></div><a href="/report.csv">Download gateway CSV</a></header>
<section class="cards" aria-label="Summary">
<div class="card"><span class="muted">Recent CRS blocks</span><strong id="blocked">--</strong></div>
<div class="card"><span class="muted">Last successful refresh</span><strong id="refresh">--</strong></div>
</section>
<section class="panel">
<div class="toolbar"><h2>Blocked requests</h2><label>Search <input id="search" type="search" placeholder="Path, method, or rule ID"></label></div>
<p id="message" class="muted" role="status">Loading events...</p>
<div class="scroll"><table><thead><tr><th scope="col">Audit time</th><th scope="col">Method</th><th scope="col">Path</th><th scope="col">Status</th><th scope="col">CRS rules</th><th scope="col">Email alert</th></tr></thead><tbody id="rows"></tbody></table></div>
</section>
<section class="panel" style="margin-top:24px;padding:18px">
  <h2>Anomaly alerts</h2>
  <p id="anomaly-status" class="muted" role="status">Loading alerts...</p>
  <div class="scroll">
    <table aria-label="Recent anomaly alerts">
      <thead><tr><th scope="col">Local time</th><th scope="col">Path</th><th scope="col">Alert</th><th scope="col">Score</th></tr></thead>
      <tbody id="anomaly-rows"></tbody>
    </table>
  </div>
</section>
</main>
<script>
const byId = id => document.getElementById(id);
let events = [];
let loaded = false;
let failed = false;

function render() {
  const query = byId("search").value.trim().toLowerCase();
  const rows = document.createDocumentFragment();
  for (const event of events) {
    const rules = Array.isArray(event.rules) ? event.rules.join(", ") : "";
    const values = [event.time, event.method, event.path, event.status, rules, event.alert_status];
    if (!values.join(" ").toLowerCase().includes(query)) continue;
    const row = document.createElement("tr");
    values.forEach((value, index) => {
      const cell = row.insertCell();
      const content = document.createElement(index === 2 || index === 4 ? "code" : "span");
      if (index === 3) content.className = "badge";
      content.textContent = value ?? "";
      cell.append(content);
    });
    rows.append(row);
  }
  const hasMatches = rows.hasChildNodes();
  byId("rows").replaceChildren(rows);
  byId("message").textContent = failed
    ? (loaded ? "Refresh failed. Showing last loaded events." : "Could not load events. Retrying...")
    : hasMatches ? "" : query ? "No matching requests." : "No blocked requests recorded.";
}

async function refresh() {
  try {
    const response = await fetch("/events", {cache: "no-store"});
    if (!response.ok) throw new Error("Events unavailable");
    const data = await response.json();
    const anomalies = (Array.isArray(data.events) ? data.events : [])
      .filter(event => event.rule === "connection-burst").reverse();
    const anomalyRows = document.createDocumentFragment();
    for (const event of anomalies) {
      const row = document.createElement("tr");
      const time = Number.isFinite(event.time)
        ? new Date(event.time * 1000).toLocaleString() : "Unavailable";
      for (const value of [time, event.path, "Sustained burst", event.score]) {
        row.insertCell().textContent = value ?? "-";
      }
      anomalyRows.append(row);
    }
    document.getElementById("anomaly-rows").replaceChildren(anomalyRows);
    document.getElementById("anomaly-status").textContent = anomalies.length
      ? anomalies.length + " alerts in recent gateway events" : "No recent anomaly alerts.";

    events = (Array.isArray(data.crs_events) ? data.crs_events : []).slice().reverse();
    byId("blocked").textContent = data.counts?.["crs-block"] ?? events.length;
    byId("refresh").textContent = new Date().toLocaleTimeString();
    loaded = true;
    failed = false;
  } catch {
    failed = true;
  }
  render();
  setTimeout(refresh, 3000);
}

byId("search").addEventListener("input", render);
refresh();
</script></html>"""

class ResponseHandler(BaseHTTPRequestHandler):
    def reply(self, status, data, mime="application/json", **headers):
        if not isinstance(data, bytes):
            data = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        pass

def read_crs_events(path=None):
    if path is None:
        path = Path(__file__).with_name("crs-events.jsonl")
    events = OrderedDict()
    try:
        with path.open(encoding="utf-8-sig") as source:
            for line in source:
                try:
                    event = json.loads(line)
                    event_id = event["id"]
                    if not isinstance(event_id, str) or not event_id or event["status"] not in (400, 403):
                        continue
                    events[event_id] = {
                        key: event[key]
                        for key in ("id", "time", "method", "path", "status", "rules")
                    }
                    events.move_to_end(event_id)
                    if len(events) > 50:
                        events.popitem(last=False)
                except (ValueError, KeyError, TypeError):
                    continue
    except FileNotFoundError:
        pass
    for event in events.values():
        event["alert_status"] = "No receipt"
    if events:
        receipts = Path(__file__).with_name("crs-alert-receipts.jsonl")
        try:
            with receipts.open(encoding="utf-8-sig") as source:
                for line in source:
                    try:
                        receipt = json.loads(line)
                        event = events.get(receipt["id"])
                        if event and receipt["accepted"] is True:
                            event["alert_status"] = "Alert sent"
                    except (ValueError, KeyError, TypeError):
                        continue
        except FileNotFoundError:
            pass
    return list(events.values())


class Dashboard(ResponseHandler):
    def do_GET(self):
        identity = self.headers.get("Authorization", "").encode()
        role = next((role for token, role in self.server.tokens if hmac.compare_digest(token, identity)), None)
        if role is None:
            return self.reply(401, {"error": "authentication required"}, **{"WWW-Authenticate": 'Basic realm="Gate"'})
        with self.server.state.lock:
            events = list(self.server.state.events)
        if self.path == "/":
            return self.reply(200, DASHBOARD, "text/html; charset=utf-8")
        if self.path == "/events":
            crs_events = read_crs_events()
            counts = Counter(e["rule"] for e in events)
            counts["crs-block"] = len(crs_events)
            return self.reply(200, {
                "counts": dict(counts),
                "events": events[-50:],
                "crs_events": crs_events,
            })
        if self.path == "/report.csv":
            if role != "admin":
                return self.reply(403, {"error": "administrator required"})
            output = io.StringIO()
            writer = csv.DictWriter(output, fieldnames=("time", "path", "status", "rule", "score"), extrasaction="ignore")
            writer.writeheader()
            writer.writerows(events)
            return self.reply(200, output.getvalue().encode(), "text/csv", **{
                "Content-Disposition": 'attachment; filename="gate-events.csv"'})
        self.reply(404, {"error": "unknown route"})

class Proxy(ResponseHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def handle_request(self):
        try:
            target = urlsplit(self.path)
        except ValueError:
            return self.reply(400, {"error": "invalid target"})
        if target.netloc or target.scheme or target.fragment or not target.path.startswith("/"):
            return self.reply(400, {"error": "invalid target"})
        path = target.path
        known = {"/", "/health", "/api/status", "/login", "/register"}
        if path == "/gate-decoy":
            with self.server.state.lock:
                self.server.state.record(path, 404, "web-decoy", 5)
            return self.reply(404, {"error": "unknown route"})
        if path not in known:
            return self.reply(404, {"error": "unknown route"})
        if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) > 1:
            return self.reply(400, {"error": "unsupported request framing"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 <= length <= 4096:
                return self.reply(413, {"error": "body limit"})
            if self.command == "GET" and length:
                return self.reply(400, {"error": "unexpected body"})
        except ValueError:
            return self.reply(400, {"error": "invalid length"})
        if self.command == "POST":
            if path not in {"/login", "/register"}:
                return self.reply(405, {"error": "method not allowed"})
            if self.headers.get_content_type() != "application/json":
                return self.reply(415, {"error": "JSON required"})
        elif path in {"/login", "/register"}:
            return self.reply(405, {"error": "method not allowed"})
        status = self.server.state.evaluate(self.client_address[0], path, self.command)
        if status:
            return self.reply(status, {"error": "request denied"})
        backend = HTTPConnection(self.server.origin, timeout=5)
        try:
            body = self.rfile.read(length) if length else None
            backend.request(self.command, self.path, body, {"Content-Type": "application/json"})
            response = backend.getresponse()
            data = response.read(65537)
            if len(data) > 65536:
                raise ValueError("origin response too large")
            self.reply(response.status, data)
        except (OSError, HTTPException, ValueError):
            self.reply(502, {"error": "origin unavailable"})
        finally:
            backend.close()

    do_GET = do_POST = handle_request

def main():
    from base64 import b64encode
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8088)
    parser.add_argument("--origin", default="127.0.0.1:8000")
    parser.add_argument("--dashboard-bind", default="127.0.0.1")
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--trial", type=Path)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--probe", default="127.0.0.1")
    parser.add_argument("--observe", action="store_true")
    parser.add_argument("--cert")
    parser.add_argument("--key")
    args = parser.parse_args()
    if bool(args.cert) != bool(args.key) or args.seconds <= 0:
        parser.error("provide both TLS files and a positive trial duration")
    base = Policy(json.loads(args.policy.read_text()) if args.policy else {})
    candidate = Policy(json.loads(args.trial.read_text())) if args.trial else None
    state = State(base, candidate, args.seconds, args.observe)
    state.probe = str(ip_address(args.probe))
    with ThreadingHTTPServer((args.bind, args.port), Proxy) as proxy:
        proxy.origin, proxy.state = args.origin, state
        if args.cert:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(args.cert, args.key)
            proxy.socket = context.wrap_socket(proxy.socket, server_side=True)
        with ThreadingHTTPServer((args.dashboard_bind, 8090), Dashboard) as dashboard:
            dashboard.state = state
            dashboard.tokens = [
                (b"Basic " + b64encode(f"{role}:{password}".encode()), role)
                for role in ("admin", "viewer")
                if (password := os.getenv(f"GATE_{role.upper()}_PASSWORD"))
            ]
            worker = threading.Thread(target=dashboard.serve_forever, daemon=True)
            worker.start()
            try:
                proxy.serve_forever()
            finally:
                dashboard.shutdown()

if __name__ == "__main__":
    main()
