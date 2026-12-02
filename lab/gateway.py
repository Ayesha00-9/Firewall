"""Local HTTP policy gateway behind the CRS proxy."""
from base64 import b64encode
import argparse
import csv
from contextlib import closing
import hmac
import io
import ipaddress
import json
import math
import os
import secrets
import ssl
import sqlite3
import threading
import time
from collections import Counter, OrderedDict, deque
from http.cookies import CookieError, SimpleCookie
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address, ip_network
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen

class AdaptiveLoginLimit:
    """Pace retries for each account after two upstream authentication failures."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.accounts = OrderedDict()
        self.lock = threading.Lock()

    def retry_after(self, account):
        with self.lock:
            now = self.clock()
            count, expires, next_attempt = self.accounts.get(account, (0, 0, 0))
            if expires <= now:
                self.accounts.pop(account, None)
                return 0
            if count < 2:
                return 0
            if next_attempt > now:
                return max(1, math.ceil(min(next_attempt, expires) - now))
            self.accounts[account] = (count, expires, now + 15)
            return 0

    def record_failure(self, account):
        with self.lock:
            now = self.clock()
            count, expires, next_attempt = self.accounts.pop(account, (0, 0, 0))
            if expires <= now:
                count, expires, next_attempt = 0, now + 60, 0
            self.accounts[account] = (min(count + 1, 2), expires, next_attempt)
            if len(self.accounts) > 4096:
                self.accounts.popitem(last=False)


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
        self.adaptive_login = AdaptiveLoginLimit()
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

SIGN_IN = b"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in | Gate WAF</title>
<style>
:root{color-scheme:dark;background:#0a1220;color:#e6edf7;font:16px system-ui}
main{max-width:23rem;margin:12vh auto;padding:1.5rem;background:#151f30;border-radius:12px}
label,input{display:block}input{box-sizing:border-box;width:100%;padding:.65rem;margin:.4rem 0 1rem}
button{padding:.6rem 1rem}p{min-height:1.5em}
</style>
<main><h1>Gate WAF</h1><form id="sign-in" method="post">
<label>Username <input name="username" autocomplete="username" required></label>
<label>Password <input name="password" type="password" autocomplete="current-password" required></label>
<button>Sign in</button><p id="sign-in-status" role="status"></p></form></main>
<script>
document.getElementById("sign-in").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector("button");
  const status = document.getElementById("sign-in-status");
  button.disabled = true;
  try {
    const response = await fetch("/session/login", {
      method: "POST", headers: {"Content-Type": "application/json", "X-Gate-Session": "1"},
      body: JSON.stringify(Object.fromEntries(new FormData(form)))
    });
    if (response.ok) return location.replace("/");
    status.textContent = response.status === 401 ? "Invalid username or password." : "Could not sign in.";
  } catch {
    status.textContent = "Could not reach the gateway.";
  } finally {
    form.elements.password.value = "";
    button.disabled = false;
  }
});
</script></html>"""


class DashboardSessions:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.sessions = OrderedDict()
        self.lock = threading.Lock()

    def create(self, role, previous):
        token = secrets.token_urlsafe(32)
        with self.lock:
            now = self.clock()
            self.sessions.pop(previous, None)
            self.sessions[token] = (role, now + 300, now + 28800)
            if len(self.sessions) > 1024:
                self.sessions.popitem(last=False)
        return token

    def role(self, token, touch=False):
        with self.lock:
            session = self.sessions.get(token)
            if session is None:
                return None
            role, idle, absolute = session
            now = self.clock()
            if now >= min(idle, absolute):
                del self.sessions[token]
                return None
            if touch:
                self.sessions[token] = (role, now + 300, absolute)
                self.sessions.move_to_end(token)
            return role

    def revoke(self, token):
        with self.lock:
            self.sessions.pop(token, None)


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
.event-filters{display:flex;flex-wrap:wrap;align-items:end;gap:12px;padding:0 16px 14px}
.event-filters label{display:grid;gap:5px}.event-filters input{max-width:200px}
.event-filters select,.event-filters button{padding:8px;border:1px solid #43536a;border-radius:6px;font:inherit;color:inherit;background:#0d1421}
.event-filters button:enabled{cursor:pointer}.event-filters button:disabled{opacity:.5}
.event-filters button:focus-visible,.event-filters select:focus-visible{outline:2px solid #72e0c5;outline-offset:2px}
#filter-status{margin:0;padding:0 16px 12px}#filter-status:empty{display:none}
.scroll{overflow:auto}table{width:100%;border-collapse:collapse;text-align:left}td,th{border-top:1px solid #29374c}
.badge{color:#ffc7d4;background:#492537;border-radius:6px;padding:3px 8px}#message{margin:0;padding:0 16px 12px}#message:empty{display:none}

.overview{margin-bottom:24px;padding:18px;background:radial-gradient(ellipse at top right,#173c48,transparent 65%),#151f30}
.overview .toolbar{padding:0}.overview p{margin:10px 0}
.overview select,.overview button{font:inherit;color:inherit;background:#0d1828;border:1px solid #496079;border-radius:8px;padding:6px 10px}
.overview select:focus-visible,.overview button:focus-visible{outline:2px solid #72e0c5;outline-offset:2px}
.overview-grid{display:grid;grid-template-columns:minmax(0,2fr) minmax(0,1fr);gap:18px}
.overview-grid section{min-width:0;padding:14px;background:#101b2b;border:1px solid #33465b;border-radius:10px}
.overview h3{font-size:15px;margin:0 0 12px}.rankings{display:grid;gap:12px}
.overview ol{margin:0;padding-left:24px;overflow-wrap:anywhere}.overview li{padding:2px}
.trend{display:grid;grid-auto-flow:column;grid-auto-columns:minmax(34px,1fr);gap:5px;overflow:auto;padding:5px}
.trend button{display:grid;grid-template-rows:1fr auto;align-items:end;gap:5px;padding:4px;min-width:0}
.trend button[aria-pressed="true"]{border-color:#72e0c5;background:#214653}
.trend .bar-track{height:95px;display:flex;align-items:end}
.trend .bar{width:100%;min-height:2px;background:linear-gradient(#7cebd4,#277981);border-radius:4px 4px 0 0}
.trend small{color:#c6d6e8;white-space:nowrap}
@media(max-width:740px){.overview-grid{grid-template-columns:1fr}}
</style>
<main>
<header><div><strong class="brand">Gate WAF</strong><h1>Security activity</h1></div><span><a href="/report.csv">Download gateway CSV</a><span class="waf-export-controls">
<button type="button" id="waf-csv" disabled>Download WAF CSV</button>
<button type="button" id="waf-print" disabled>Print / Save PDF</button>
</span> <button type="button" id="sign-out">Sign out</button><span id="session-status" role="status"></span></span></header>
<section class="cards" aria-label="Summary">
<div class="card"><span class="muted">Recent CRS blocks</span><strong id="blocked">--</strong></div>
<div class="card"><span class="muted">Last successful refresh</span><strong id="refresh">--</strong></div>
</section>
<section class="panel overview" aria-labelledby="overview-heading">
<div class="toolbar"><h2 id="overview-heading">Live overview</h2>
<label>Time range <select id="overview-range"><option value="0">All recent</option><option value="1">Last 1 hour</option><option value="24">Last 24 hours</option><option value="168">Last 7 days</option></select></label></div>
<p class="muted">Based on the latest 50 recorded CRS blocks. Chart times are local.</p>
<div class="overview-grid">
<section><h3>Blocked requests over time</h3><div id="overview-trend" class="trend" aria-label="Time buckets"></div>
<p id="overview-selection" class="muted" role="status"></p><button type="button" id="overview-clear" hidden>Clear time bucket</button></section>
<div class="rankings"><section><h3>Top CRS rules</h3><ol id="overview-rules"></ol></section>
<section><h3>Most targeted routes</h3><ol id="overview-routes"></ol></section></div>
</div></section>
<section class="panel">
<div class="toolbar"><h2>Blocked requests</h2><label>Search <input id="search" type="search" placeholder="Path, method, rule, or reason"></label></div>
<div class="event-filters" role="group" aria-label="Investigation filters">
<label>Source IP <input id="source-filter" type="search" placeholder="Exact IP address"></label>
<label>Email alert <select id="alert-filter"><option value="">All</option><option>Alert sent</option><option>No receipt</option></select></label>
<label>Saved filters <select id="saved-filter"><option value="">Choose a filter</option></select></label>
<button type="button" id="save-filter">Save current filter</button>
<button type="button" id="delete-filter" disabled>Delete saved filter</button>
<button type="button" id="clear-filters">Clear filters</button>
</div>
<p id="filter-status" class="muted" role="status"></p>
<p id="message" class="muted" role="status">Loading events...</p>
<div class="scroll"><table><thead><tr><th scope="col">Audit time</th><th scope="col">Method</th><th scope="col">Path</th><th scope="col">Status</th><th scope="col">CRS rules</th><th scope="col">Reason</th><th scope="col">Email alert</th><th scope="col">Review</th></tr></thead><tbody id="rows"></tbody></table></div>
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
<style>
#investigation{position:fixed;inset:0 0 0 auto;margin:0;width:min(100%,480px);height:100%;max-height:none;max-width:none;overflow:auto;padding:24px;color:inherit;background:#111d2d;border:0;border-left:1px solid #43536a}
#investigation::backdrop{background:#070e19b8}
#investigation header{border-bottom:1px solid #33465b;padding-bottom:16px}
#investigation dl{display:grid;grid-template-columns:minmax(105px,1fr) 2fr;gap:12px;margin:20px 0}
#investigation dt{color:#a8b6c9}#investigation dd{margin:0;overflow-wrap:anywhere}
#investigation-location{padding:14px;margin:18px 0;border:1px solid #33465b;border-radius:10px;background:#142437}
#investigation-location p{margin:8px 0;overflow-wrap:anywhere}
#investigation-location iframe{width:100%;height:240px;margin-top:12px;border:1px solid #496079;border-radius:8px}
#block-audit-empty[hidden]{display:none}
#investigation ol{padding-left:22px}#investigation li{padding:5px 0;overflow-wrap:anywhere}
.inspect-button,#investigation button{font:inherit;background:#132b38;color:#9af0dc;border:1px solid #496079;border-radius:6px;padding:4px 8px;cursor:pointer}
#rows tr:hover{background:#1b2c40;cursor:pointer}
</style>
<section class="panel" id="block-list-panel" hidden>
<div class="toolbar"><h2>IP blocklist</h2></div>
<p class="toolbar muted" id="block-state"></p>
<ul id="block-list"></ul><p id="block-result" class="toolbar muted" role="status"></p>
<div class="toolbar"><h3>IP block audit history</h3></div>
<p id="block-audit-empty" class="toolbar muted">No block or unblock actions recorded.</p>
<div class="scroll"><table aria-label="IP block audit history">
<thead><tr><th>Time</th><th>IP address</th><th>Action</th><th>Admin</th><th>Reason</th><th>Event ID</th></tr></thead>
<tbody id="block-audit-rows"></tbody></table></div>
</section>
<dialog id="investigation" aria-labelledby="investigation-title">
<header><h2 id="investigation-title">Event investigation</h2>
<form method="dialog"><button autofocus>Close</button></form></header>
<dl id="investigation-details"></dl>
<button type="button" id="ip-history" hidden>View IP history</button>
<button type="button" id="block-source" hidden>Block IP</button>
<section id="investigation-location" aria-labelledby="location-title">
<h2 id="location-title">IP location</h2>
<p id="location-status" class="muted" role="status"></p>
<div id="location-result"></div>
</section>
<h2>IP reputation</h2>
<p id="reputation-status"></p>
<p id="reputation-evidence" class="muted"></p>
<h2>Related events</h2>
<p class="muted" id="investigation-context"></p>
<ol id="investigation-related"></ol>
<section id="investigation-history-section" hidden>
<h2>Review history</h2><ol id="investigation-history"></ol>
</section>
</dialog>
<dialog id="review-dialog" style="color:inherit;background:#151f30;border:1px solid #43536a;border-radius:12px">
  <form id="review-form">
    <h2>Review blocked request</h2>
    <p><label>Status <select name="status"><option>Expected block</option><option>False positive</option><option>Needs investigation</option></select></label></p>
    <p><label>Note <textarea name="note" required maxlength="500"></textarea></label></p>
    <details><summary>Review history (latest 50)</summary>
      <p id="review-history-empty">No history recorded yet.</p>
      <ol id="review-history" style="max-height:220px;overflow:auto"></ol>
    </details>
    <p id="review-result" role="status"></p>
    <button type="submit">Save review</button>
    <button type="button" id="review-close">Cancel</button>
  </form>
</dialog>
<section id="waf-print-report" aria-hidden="true"></section>
<style>
#waf-print-report { display: none; }
@media print {
  body { background: white !important; color: black !important; }
  main > :not(#waf-print-report) { display: none !important; }
  #waf-print-report { display: block; font-size: 10pt; }
  #waf-print-report table { width: 100%; table-layout: fixed; }
  #waf-print-report th, #waf-print-report td { padding: 4px; color: black; white-space: normal; overflow-wrap: anywhere; }
  #waf-print-report tr { break-inside: avoid; }
  #waf-print-report thead { display: table-header-group; }
}
</style>
</main>
<script>
const byId = id => document.getElementById(id);
let events = [];
let exportEvents = [];
const reportHeaders = ["Audit time", "Method", "Path", "Source IP", "Status", "Rules", "Block reason", "Email alert", "Review", "Review note"];
function reportValues(event) {
  return [event.time, event.method, event.path, event.source, event.status, (event.rules || []).join(", "),
    event.reason, event.alert_status, event.review?.status || "Unreviewed", event.review?.note];
}
function csvCell(value) {
  let text = String(value ?? "");
  if (/^\\s*[=+@-]|^[\\r\\n\\t]/.test(text)) text = "'" + text;
  return '"' + text.replaceAll('"', '""') + '"';
}
byId("waf-csv").onclick = () => {
  const csv = [reportHeaders, ...exportEvents.map(reportValues)]
    .map(row => row.map(csvCell).join(",")).join("\\r\\n");
  const url = URL.createObjectURL(new Blob(["\\ufeff", csv], {type: "text/csv;charset=utf-8"}));
  const link = document.createElement("a");
  link.href = url;
  link.download = "gate-waf-events.csv";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
};
byId("waf-print").onclick = () => {
  const report = byId("waf-print-report");
  const heading = document.createElement("h1");
  heading.textContent = "Gate WAF block summary";
  const context = document.createElement("p");
  const query = byId("search").value.trim();
  context.textContent = new Date().toLocaleString() + " | " + exportEvents.length
    + " matching events | " + byId("overview-range").selectedOptions[0].textContent
    + (selectedBucket ? " | " + selectedBucket.label : "") + (query ? " | Search: " + query : "")
    + " | IP: " + (byId("source-filter").value.trim() || "All")
    + " | Email alert: " + (byId("alert-filter").value || "All");
  const table = document.createElement("table");
  const head = table.createTHead().insertRow();
  for (const title of reportHeaders) {
    const cell = document.createElement("th");
    cell.textContent = title;
    head.append(cell);
  }
  const body = table.createTBody();
  for (const event of exportEvents) {
    const row = body.insertRow();
    for (const item of reportValues(event)) row.insertCell().textContent = item ?? "";
  }
  report.replaceChildren(heading, context, table);
  window.print();
};

let canReview = false;
let reviewId;
function openReview(event) {
  reviewId = event.id;
  const form = byId("review-form");
  form.elements.status.value = event.review?.status || "Expected block";
  form.elements.note.value = event.review?.note || "";
  byId("review-result").textContent = "";
  const history = byId("review-history");
  history.replaceChildren();
  for (const item of event.review_history || []) {
    const line = document.createElement("li");
    const when = new Date(item.reviewed_at * 1000).toLocaleString();
    line.textContent = when + " | " + item.actor + " | " + item.status + " | " + item.note;
    history.append(line);
  }
  byId("review-history-empty").hidden = history.childElementCount > 0;
  byId("review-dialog").showModal();
}
byId("review-close").onclick = () => byId("review-dialog").close();
byId("review-form").onsubmit = async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector('[type="submit"]');
  button.disabled = true;
  try {
    const response = await fetch("/event-review", {
      method: "POST", headers: {"Content-Type":"application/json","X-Gate-Review":"1"},
      body: JSON.stringify({id:reviewId,status:form.elements.status.value,note:form.elements.note.value})
    });
    const data = await response.json();
    if (!response.ok) throw Error(data.error);
    byId("review-dialog").close();
  } catch (error) {
    byId("review-result").textContent = error.message || "Unable to save review";
  } finally {
    button.disabled = false;
  }
};

let loaded = false;
let failed = false;

const hour = 3600000;
const months = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(" ");
let selectedBucket = null;

function auditTime(value) {
  const parts = typeof value === "string" && value.trim().split(/\\s+/);
  if (!parts || parts.length !== 5) return NaN;
  const [, month, day, clock, year] = parts;
  const monthNumber = months.indexOf(month);
  if (monthNumber < 0 || !/^\\d{1,2}$/.test(day) || !/^\\d{4}$/.test(year)
    || !/^\\d{2}:\\d{2}:\\d{2}$/.test(clock)) return NaN;
  return Date.parse(year + "-" + String(monthNumber + 1).padStart(2, "0")
    + "-" + day.padStart(2, "0") + "T" + clock + "Z");
}

function timeFilter() {
  const hours = Number(byId("overview-range").value);
  const now = Date.now();
  const start = hours ? now - hours * hour : -Infinity;
  return {hours, now, start, visible: event => !hours ||
    (event.auditTime >= start && event.auditTime <= now)};
}

function rank(target, items) {
  const counts = new Map();
  for (const item of items) counts.set(item, (counts.get(item) || 0) + 1);
  const rows = [...counts].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0]))).slice(0, 5);
  byId(target).replaceChildren(...(rows.length ? rows : [["No events", null]]).map(([name, count]) => {
    const item = document.createElement("li");
    item.textContent = count === null ? name : name + " (" + count + ")";
    return item;
  }));
}

function renderOverview({hours, now, start, visible}) {
  const inRange = events.filter(visible);
  const dated = inRange.filter(event => Number.isFinite(event.auditTime));
  const width = hours === 1 ? hour / 6 : hours === 24 ? 2 * hour : 24 * hour;
  const buckets = new Map();
  if (hours) {
    for (let time = Math.floor(start / width) * width; time <= now; time += width) buckets.set(time, 0);
  }
  for (const event of dated) {
    const bucket = Math.floor(event.auditTime / width) * width;
    buckets.set(bucket, (buckets.get(bucket) || 0) + 1);
  }

  const trend = byId("overview-trend");
  const focused = trend.contains(document.activeElement) ? document.activeElement.dataset.bucket : null;
  const max = Math.max(1, ...buckets.values());
  const fragment = document.createDocumentFragment();
  let nextFocus;
  for (const [bucket, count] of [...buckets].sort((a, b) => a[0] - b[0])) {
    const date = new Date(bucket);
    const label = date.toLocaleString() + " to " + new Date(bucket + width).toLocaleString();
    const button = document.createElement("button");
    button.type = "button";
    button.dataset.bucket = String(bucket);
    if (button.dataset.bucket === focused) nextFocus = button;
    button.title = label + " | " + count + " blocked requests";
    button.setAttribute("aria-label", button.title);
    button.setAttribute("aria-pressed", String(selectedBucket?.start === bucket));
    const track = document.createElement("span");
    track.className = "bar-track";
    const bar = document.createElement("span");
    bar.className = "bar";
    bar.style.height = (100 * count / max) + "%";
    track.append(bar);
    const caption = document.createElement("small");
    caption.textContent = String(count);
    button.append(track, caption);
    button.onclick = () => {
      selectedBucket = selectedBucket?.start === bucket ? null : {start: bucket, end: bucket + width, label};
      render();
    };
    fragment.append(button);
  }
  if (selectedBucket && !buckets.has(selectedBucket.start)) selectedBucket = null;
  if (!buckets.size) fragment.append("No dated events to chart.");
  trend.replaceChildren(fragment);
  nextFocus?.focus({preventScroll: true});
  byId("overview-clear").hidden = !selectedBucket;
  byId("overview-selection").textContent = selectedBucket ? selectedBucket.label
    : (dated.length ? "Select a bar to filter the requests below." : "No blocks with a valid time in this range.");
  rank("overview-rules", inRange.flatMap(event => [...new Set(event.rules || [])]));
  rank("overview-routes", inRange.map(event => String(event.path || "/").split("?")[0]));
}

byId("overview-range").onchange = () => {
  selectedBucket = null;
  render();
};
byId("overview-clear").onclick = () => {
  selectedBucket = null;
  render();
  byId("overview-range").focus();
};

let locationRequest;
byId("investigation").addEventListener("close", () => locationRequest?.abort());

function showLocation(event) {
  locationRequest?.abort();
  const status = byId("location-status");
  const result = byId("location-result");
  result.replaceChildren();
  if (event.source_scope !== "public") {
    status.textContent = event.source_scope === "local" ? "Local network"
      : event.source_scope === "reserved" ? "Reserved or non-public address" : "Source IP unavailable";
    return;
  }
  status.textContent = "Look up the recorded public IP with IPWhois.";
  const lookup = document.createElement("button");
  lookup.type = "button";
  lookup.textContent = "Look up IP location";
  result.append(lookup);
  lookup.onclick = async () => {
    const request = new AbortController();
    locationRequest = request;
    lookup.disabled = true;
    status.textContent = "Looking up approximate location...";
    try {
      const response = await fetch("/event-location?id=" + encodeURIComponent(event.id), {
        cache: "no-store", headers: {"X-Gate-Location": "1"}, signal: request.signal
      });
      if (!response.ok) throw Error("Lookup failed");
      const data = await response.json();
      if (request.signal.aborted) return;
      const {latitude, longitude} = data;
      status.textContent = "Approximate network location";
      const place = document.createElement("p");
      place.textContent = [data.city, data.country].filter(Boolean).join(", ") || "City and country unavailable";
      const network = document.createElement("p");
      network.textContent = "Network provider: " + (data.provider || "Unavailable");
      const coordinates = document.createElement("p");
      coordinates.textContent = latitude.toFixed(3) + ", " + longitude.toFixed(3);
      const map = document.createElement("iframe");
      const url = new URL("https://www.openstreetmap.org/export/embed.html");
      url.searchParams.set("bbox", [
        Math.max(-180, longitude - 0.5), Math.max(-85, latitude - 0.4),
        Math.min(180, longitude + 0.5), Math.min(85, latitude + 0.4)
      ].join(","));
      url.searchParams.set("layer", "mapnik");
      url.searchParams.set("marker", latitude + "," + longitude);
      map.title = "Approximate source IP location";
      map.referrerPolicy = "no-referrer";
      map.src = url.href;
      result.replaceChildren(place, network, coordinates, map);
    } catch {
      if (request.signal.aborted) return;
      status.textContent = "Location lookup unavailable. Check gateway internet access or try again.";
      lookup.disabled = false;
    }
  };
}

let blockEnabled = false;
let blockedIps = [];
let blockHistory = [];
let protectedIps = [];
let activeInvestigation;
let blockRequestPending = false;

function renderBlocks() {
  byId("block-list-panel").hidden = !canReview;
  byId("block-state").textContent = blockEnabled ? "Enforcement enabled"
    : "Enforcement disabled. Configure the trusted WAF proxy and protected administrator IP before enabling.";
  const list = byId("block-list");
  list.replaceChildren(...blockedIps.map(ip => {
    const item = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = "Unblock IP";
    button.disabled = blockRequestPending;
    button.onclick = () => updateBlock("unblock", ip);
    item.append(ip + " ", button);
    return item;
  }));
  if (!blockedIps.length) {
    const item = document.createElement("li");
    item.textContent = "No IPs blocked.";
    list.append(item);
  }
  const audit = document.createDocumentFragment();
  for (const item of blockHistory) {
    const row = document.createElement("tr");
    for (const value of [new Date(item.time * 1000).toLocaleString(), item.ip,
      item.action === "block" ? "Blocked" : "Unblocked", item.actor, item.reason]) {
      row.insertCell().textContent = value;
    }
    const eventCell = row.insertCell();
    const event = item.event_id && events.find(event => event.id === item.event_id);
    if (event) {
      const open = document.createElement("button");
      open.type = "button";
      open.textContent = item.event_id;
      open.onclick = () => openInvestigation(event);
      eventCell.append(open);
    } else {
      eventCell.textContent = item.event_id || "Unavailable";
    }
    audit.append(row);
  }
  byId("block-audit-rows").replaceChildren(audit);
  byId("block-audit-empty").hidden = blockHistory.length > 0;
  const button = byId("block-source");
  const event = activeInvestigation;
  button.hidden = !canReview || !event;
  const blocked = blockedIps.includes(event?.block_ip);
  const protectedIp = protectedIps.includes(event?.block_ip);
  button.disabled = blockRequestPending || (!blocked && (!blockEnabled || protectedIp || event?.source_scope !== "public"));
  button.textContent = blocked ? "Unblock IP" : "Block IP";
  button.title = protectedIp ? "Protected administrator IP" : event?.source_scope !== "public" ? "Only public source IPs can be blocked" :
    !blockEnabled ? "Enforcement disabled" : "";
  button.onclick = () => updateBlock(blocked ? "unblock" : "block", event.block_ip, event.id);
}

async function updateBlock(action, ip, id) {
  if (blockRequestPending) return;
  const reason = window.prompt((action === "block" ? "Block " : "Unblock ") + ip + ". Enter a reason (1-300 characters):")?.trim();
  if (reason === undefined) return;
  if (!reason || reason.length > 300) {
    if (byId("investigation").open) window.alert("Enter a reason of 1-300 characters.");
    else byId("block-result").textContent = "Enter a reason of 1-300 characters.";
    return;
  }
  blockRequestPending = true;
  renderBlocks();
  const result = byId("block-result");
  try {
    const response = await fetch("/ip-blocks", {
      method: "POST", headers: {"Content-Type": "application/json", "X-Gate-Block": "1"},
      body: JSON.stringify({action, ip, id, reason})
    });
    const data = await response.json();
    if (!response.ok) throw Error(data.error);
    blockedIps = data.ips;
    blockHistory = data.history;
    result.textContent = ip + (action === "block" ? " blocked." : " unblocked.");
  } catch (error) {
    result.textContent = error.message || "Unable to update the blocklist.";
  } finally {
    blockRequestPending = false;
    const open = byId("investigation").open;
    if (open) byId("investigation").close();
    renderBlocks();
    byId("block-list-panel").scrollIntoView({block: "nearest"});
  }
}

function describeReputation(event, recentEvents) {
  const scope = event.source_scope;
  if (!event.source) return ["Unknown source", "No source address was recorded for this event."];
  if (scope === "local") return ["Local network", "Public IP reputation does not apply to this address."];
  if (scope !== "public" || !event.block_ip) {
    return ["Unavailable", "A valid public IP address is required."];
  }

  const matches = recentEvents.filter(item => item.block_ip === event.block_ip);
  const blocks = matches.filter(item => item.status === 403).length;
  const badRequests = matches.filter(item => item.status === 400).length;
  const status = blocks >= 3 ? "Repeated WAF blocks" : blocks ? "WAF block observed" : "No WAF blocks in recent feed";
  return [status, blocks + " blocked (403), " + badRequests
    + " rejected (400) for this IP in the latest " + recentEvents.length
    + " CRS events. Evidence source: this gateway."];
}

function openInvestigation(event) {
  const [reputation, evidence] = describeReputation(event, events);
  byId("reputation-status").textContent = reputation;
  byId("reputation-evidence").textContent = evidence;
  activeInvestigation = event;
  renderBlocks();
  showLocation(event);
  const historyButton = byId("ip-history");
  historyButton.hidden = !event.source;
  historyButton.onclick = () => {
    applyFilters({range: "0", query: "", source: event.source, alert: ""});
    byId("investigation").close();
    byId("source-filter").focus();
  };
  const details = byId("investigation-details");
  details.replaceChildren();
  const fields = [
    ["Event ID", event.id], ["Audit time", event.time], ["Source IP", event.source],
    ["Request", event.method + " " + event.path], ["HTTP status", event.status],
    ["Matched rules", (event.rules || []).join(", ")], ["Block reason", event.reason],
    ["Anomaly score", event.anomaly_score], ["Email alert", event.alert_status],
    ["Review", event.review?.status || "Unreviewed"], ["Review note", event.review?.note],
  ];
  for (const [name, value] of fields) {
    const label = document.createElement("dt");
    label.textContent = name;
    const detail = document.createElement("dd");
    detail.textContent = value == null || value === "" ? "Unavailable" : value;
    details.append(label, detail);
  }
  const related = events.filter(item => item.id !== event.id &&
    (event.source ? item.source === event.source : item.path === event.path)).slice(0, 10);
  byId("investigation-context").textContent = (event.source ? "Same source IP" : "Same route")
    + " in the recent event feed" + (related.length ? "" : " | No related events");
  byId("investigation-related").replaceChildren(...related.map(item => {
    const entry = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = [item.time, item.method, item.path, item.status].join(" | ");
    button.onclick = () => {
      openInvestigation(item);
      byId("investigation").querySelector("header button").focus();
    };
    entry.append(button);
    return entry;
  }));
  byId("investigation-history-section").hidden = !canReview;
  const history = (event.review_history || []).map(item => {
    const entry = document.createElement("li");
    entry.textContent = [new Date(item.reviewed_at * 1000).toLocaleString(),
      item.actor, item.status, item.note].join(" | ");
    return entry;
  });
  byId("investigation-history").replaceChildren(...history);
  if (!history.length) {
    const empty = document.createElement("li");
    empty.textContent = "No review history recorded.";
    byId("investigation-history").append(empty);
  }
  if (!byId("investigation").open) byId("investigation").showModal();
}

const filterKey = "gate-waf-investigation-filters";
const filterStatus = byId("filter-status");
const savedFilter = byId("saved-filter");
const deleteFilter = byId("delete-filter");
let savedFilters = new Map();
try {
  const stored = JSON.parse(localStorage.getItem(filterKey) || "[]");
  if (Array.isArray(stored)) {
    for (const entry of stored) {
      if (Array.isArray(entry) && typeof entry[0] === "string" && entry[1]
        && ["range", "query", "source", "alert"].every(key => typeof entry[1][key] === "string")) {
        savedFilters.set(entry[0], entry[1]);
      }
    }
  }
} catch {
  filterStatus.textContent = "Saved filters could not be loaded from this browser.";
}

function listSavedFilters(name = "") {
  savedFilter.replaceChildren(new Option("Choose a filter", ""));
  for (const title of savedFilters.keys()) savedFilter.add(new Option(title, title));
  savedFilter.value = name;
  deleteFilter.disabled = !name;
}

function applyFilters({range, query, source, alert}, name = "") {
  byId("overview-range").value = ["0", "1", "24", "168"].includes(range) ? range : "0";
  byId("search").value = query;
  byId("source-filter").value = source;
  byId("alert-filter").value = ["Alert sent", "No receipt"].includes(alert) ? alert : "";
  selectedBucket = null;
  listSavedFilters(name);
  filterStatus.textContent = "";
  render();
}

function writeSavedFilters(updated, name, message) {
  try {
    localStorage.setItem(filterKey, JSON.stringify([...updated]));
    savedFilters = updated;
    listSavedFilters(name);
    filterStatus.textContent = message;
  } catch {
    filterStatus.textContent = "This browser could not save the change.";
  }
}

listSavedFilters();
savedFilter.onchange = () => {
  const name = savedFilter.value;
  deleteFilter.disabled = !name;
  if (name) applyFilters(savedFilters.get(name), name);
};
byId("save-filter").onclick = () => {
  const name = window.prompt("Name this filter (time range, search, IP and email alert):", savedFilter.value)?.trim();
  if (!name) return;
  if (name.length > 60) {
    filterStatus.textContent = "Use a filter name of 60 characters or fewer.";
    return;
  }
  if (savedFilters.has(name) && !window.confirm("Replace the saved filter " + name + "?")) return;
  const values = {
    range: byId("overview-range").value,
    query: byId("search").value.trim(),
    source: byId("source-filter").value.trim(),
    alert: byId("alert-filter").value,
  };
  writeSavedFilters(new Map(savedFilters).set(name, values), name, "Filter saved in this browser.");
};
deleteFilter.onclick = () => {
  const updated = new Map(savedFilters);
  updated.delete(savedFilter.value);
  writeSavedFilters(updated, "", "Saved filter deleted.");
};
byId("clear-filters").onclick = () => applyFilters({range: "0", query: "", source: "", alert: ""});
byId("source-filter").oninput = render;
byId("alert-filter").onchange = render;

function matchesInvestigationFilters(event, source, alert) {
  return (!source || String(event.source || "").toLowerCase() === source)
    && (!alert || (event.alert_status || "No receipt") === alert);
}

function render() {
  const filter = timeFilter();
  renderOverview(filter);
  const query = byId("search").value.trim().toLowerCase();
  const source = byId("source-filter").value.trim().toLowerCase();
  const alert = byId("alert-filter").value;
  exportEvents = [];
  const rows = document.createDocumentFragment();
  for (const event of events) {
    if (!filter.visible(event) || (selectedBucket &&
      !(event.auditTime >= selectedBucket.start && event.auditTime < selectedBucket.end))) continue;
    if (!matchesInvestigationFilters(event, source, alert)) continue;
    const rules = Array.isArray(event.rules) ? event.rules.join(", ") : "";
    const values = [event.time, event.method, event.path, event.status, rules, event.reason, event.alert_status];
    if (!values.join(" ").toLowerCase().includes(query)) continue;
    exportEvents.push(event);
    const row = document.createElement("tr");
    values.forEach((value, index) => {
      const cell = row.insertCell();
      const content = document.createElement(index === 2 || index === 4 ? "code" : "span");
      if (index === 3) content.className = "badge";
      content.textContent = value ?? "";
      cell.append(content);
    });
    const route = row.cells[2];
    const inspect = document.createElement("button");
    inspect.type = "button";
    inspect.className = "inspect-button";
    inspect.textContent = event.path;
    inspect.setAttribute("aria-label", "Investigate " + event.method + " " + event.path);
    inspect.onclick = () => openInvestigation(event);
    route.replaceChildren(inspect);
    row.onclick = click => {
      if (!click.target.closest("button")) openInvestigation(event);
    };
    const reviewCell = row.insertCell();
    reviewCell.textContent = event.review
      ? event.review.status + " - " + event.review.note : "Unreviewed";
    if (canReview) {
      const button = document.createElement("button");
      button.textContent = "Review";
      button.style.marginLeft = "8px";
      button.onclick = () => openReview(event);
      reviewCell.append(button);
    }
    rows.append(row);
  }
  const hasMatches = rows.hasChildNodes();
  byId("rows").replaceChildren(rows);
  byId("waf-csv").disabled = byId("waf-print").disabled = !exportEvents.length;
  byId("message").textContent = failed
    ? (loaded ? "Refresh failed. Showing last loaded events." : "Could not load events. Retrying...")
    : hasMatches ? "" : (query || source || alert || filter.hours || selectedBucket) ? "No matching requests." : "No blocked requests recorded.";
}

let lastActivity = -Infinity;
function sessionPost(action) {
  return fetch("/session/" + action, {method: "POST", headers: {"X-Gate-Session": "1"}});
}
byId("sign-out").onclick = async () => {
  try {
    const response = await sessionPost("logout");
    if (response.ok || response.status === 401) return location.replace("/");
    throw Error("Sign out failed.");
  } catch {
    byId("session-status").textContent = "Sign out failed. Try again.";
  }
};
function refreshActivity(event) {
  if (!event.isTrusted || performance.now() - lastActivity < 15000) return;
  lastActivity = performance.now();
  sessionPost("touch").then(response => {
    if (response.status === 401) location.replace("/");
  }).catch(() => {});
}
window.addEventListener("pointerdown", refreshActivity);
window.addEventListener("keydown", refreshActivity);
window.addEventListener("wheel", refreshActivity, {passive: true});

async function refresh() {
  try {
    const response = await fetch("/events", {cache: "no-store"});
    if (response.status === 401) return location.replace("/");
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

    canReview = data.can_review === true;
    blockEnabled = data.ip_blocking === true;
    protectedIps = data.protected_ips || [];
    if (!blockRequestPending) {
      blockedIps = data.blocked_ips || [];
      blockHistory = data.block_history || [];
    }
    events = (Array.isArray(data.crs_events) ? data.crs_events : []).slice().reverse()
      .map(event => ({...event, auditTime: auditTime(event.time)}));
    renderBlocks();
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

def classify_waf_event(rules):
    labels = {'200002': 'Malformed request body', '911100': 'Disallowed HTTP method', '920350': 'Numeric Host header', '920420': 'Unsupported content type'}
    contributing = [str(rule) for rule in rules if str(rule) != "949110"]
    reasons = [labels.get(rule, "Unclassified rule " + rule) for rule in contributing]
    if reasons:
        return ", ".join(dict.fromkeys(reasons))
    return "Inbound anomaly threshold reached" if rules else "No rule details"


def source_address(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None, "unavailable"
    address = getattr(address, "ipv4_mapped", None) or address
    if address.is_loopback or address.is_link_local or (
        address.is_private and not (address.is_reserved or address.is_unspecified)
    ):
        return address, "local"
    if not address.is_global or address.is_multicast or address.is_reserved:
        return address, "reserved"
    return address, "public"


def block_store():
    directory = Path(os.getenv("GATE_REVIEW_DIR", "gate-reviews"))
    directory.mkdir(parents=True, exist_ok=True)
    return closing(sqlite3.connect(directory / "ip-blocks.sqlite", timeout=2))


def list_blocked_ips(db):
    db.execute("CREATE TABLE IF NOT EXISTS blocked_ips (ip TEXT PRIMARY KEY)")
    return [row[0] for row in db.execute("SELECT ip FROM blocked_ips ORDER BY ip")]


def read_block_history(db):
    db.execute(
        "CREATE TABLE IF NOT EXISTS block_history ("
        "id INTEGER PRIMARY KEY, ip TEXT NOT NULL, action TEXT NOT NULL, "
        "actor TEXT NOT NULL, time INTEGER NOT NULL, reason TEXT NOT NULL, event_id TEXT)"
    )
    columns = ("ip", "action", "actor", "time", "reason", "event_id")
    rows = db.execute(
        "SELECT ip, action, actor, time, reason, event_id FROM block_history ORDER BY id DESC LIMIT 50"
    )
    return [dict(zip(columns, row)) for row in rows]


def trusted_client_ip(peer, trusted_peer, headers):
    if not trusted_peer or peer != trusted_peer or len(headers) != 1:
        return None
    address, scope = source_address(headers[0])
    return str(address) if scope == "public" and "%" not in str(address) else None


def lookup_location(address):
    with urlopen(f"https://ipwho.is/{address}", timeout=4) as response:
        result = json.loads(response.read(32768))
    if not isinstance(result, dict) or result.get("success") is not True:
        raise ValueError("Location unavailable")
    latitude, longitude = result.get("latitude"), result.get("longitude")
    if (type(latitude) not in (int, float) or type(longitude) not in (int, float)
            or not (-85 <= latitude <= 85 and -180 <= longitude <= 180)):
        raise ValueError("Coordinates unavailable")
    connection = result.get("connection")
    if not isinstance(connection, dict):
        connection = {}
    return {
        "city": result.get("city"),
        "country": result.get("country"),
        "provider": connection.get("isp") or connection.get("org"),
        "latitude": latitude,
        "longitude": longitude,
    }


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
                    source_ip = event.get("source") or event.get("source_ip") or event.get("client_ip")
                    if isinstance(source_ip, str) and source_ip.strip():
                        events[event_id]["source"] = source_ip.strip()
                        address, scope = source_address(source_ip.strip())
                        events[event_id]["source_scope"] = scope
                        if scope == "public":
                            events[event_id]["block_ip"] = str(address)
                    score = event.get("anomaly_score")
                    if type(score) is int and score >= 0:
                        events[event_id]["anomaly_score"] = score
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
    for event in events.values():
        event["reason"] = classify_waf_event(event.get("rules") or [])
    return list(events.values())


def create_review_history(db):
    db.execute("""CREATE TABLE IF NOT EXISTS review_history (
        revision INTEGER PRIMARY KEY,
        event_id TEXT NOT NULL,
        actor TEXT NOT NULL,
        status TEXT NOT NULL,
        note TEXT NOT NULL,
        reviewed_at INTEGER NOT NULL
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS review_history_event ON review_history(event_id, revision)")


class Dashboard(ResponseHandler):
    def review_store(self):
        import sqlite3
        from contextlib import closing
        directory = Path(os.getenv("GATE_REVIEW_DIR", "gate-reviews"))
        directory.mkdir(parents=True, exist_ok=True)
        return closing(sqlite3.connect(directory / "reviews.sqlite", isolation_level=None))

    def session_token(self):
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get("gate_session")
        except CookieError:
            return None
        return cookie.value if cookie else None

    def session_role(self):
        return self.server.sessions.role(self.session_token())

    def handle_session(self):
        origin = self.headers.get("Origin")
        if (self.headers.get("X-Gate-Session") != "1"
                or origin and origin != "http://" + self.headers.get("Host", "")):
            return self.reply(403, {"error": "Invalid session request"})
        token = self.session_token()
        if self.path == "/session/logout":
            self.server.sessions.revoke(token)
            return self.reply(200, {"signed_out": True}, **{
                "Set-Cookie": "gate_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
            })
        if self.path == "/session/touch":
            if not self.server.sessions.role(token, touch=True):
                return self.reply(401, {"error": "Session expired"})
            return self.reply(200, {"active": True})
        if self.headers.get_content_type() != "application/json":
            return self.reply(415, {"error": "JSON required"})
        self.connection.settimeout(5)
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 8192:
                raise ValueError()
            data = json.loads(self.rfile.read(length))
            username, password = data["username"], data["password"]
            if not isinstance(username, str) or not isinstance(password, str):
                raise ValueError()
            identity = b"Basic " + b64encode(f"{username}:{password}".encode())
        except (ValueError, KeyError, TypeError, OSError):
            return self.reply(400, {"error": "Invalid sign-in request"})
        role = next((role for expected, role in self.server.tokens
                     if hmac.compare_digest(expected, identity)), None)
        if role is None:
            return self.reply(401, {"error": "Invalid credentials"})
        new_token = self.server.sessions.create(role, token)
        return self.reply(200, {"signed_in": True}, **{
            "Set-Cookie": f"gate_session={new_token}; Path=/; HttpOnly; SameSite=Strict"
        })

    def update_ip_blocks(self):
        origin = self.headers.get("Origin")
        if (self.session_role() != "admin"
                or (origin and origin != "http://" + self.headers.get("Host", ""))
                or self.headers.get("X-Gate-Block") != "1"
                or self.headers.get_content_type() != "application/json"):
            return self.reply(403, {"error": "Invalid administrator request"})
        self.connection.settimeout(5)
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 8192:
                raise ValueError()
            data = json.loads(self.rfile.read(length))
            action, raw = data["action"], data["ip"]
            reason = data["reason"]
            if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 300:
                raise ValueError()
            reason = reason.strip()
            if action not in ("block", "unblock") or not isinstance(raw, str):
                raise ValueError()
            address, scope = source_address(raw)
            if scope != "public" or "%" in str(address):
                raise ValueError()
            ip = str(address)
        except (ValueError, TypeError, KeyError, OSError):
            return self.reply(400, {"error": "A valid public IP, action and reason of 1-300 characters are required"})
        if action == "block":
            if ip in self.server.protected_ips:
                return self.reply(403, {"error": "This administrator IP is protected"})
            if not self.server.trusted_waf or not self.server.protected_ips:
                return self.reply(409, {"error": "IP enforcement is disabled"})
            if not any(item["id"] == data.get("id") and item.get("block_ip") == ip
                       for item in read_crs_events()):
                return self.reply(404, {"error": "Recent source event unavailable"})
        try:
            with block_store() as db, db:
                list_blocked_ips(db)
                db.execute("BEGIN IMMEDIATE")
                if action == "block":
                    change = db.execute("INSERT OR IGNORE INTO blocked_ips VALUES (?)", (ip,))
                else:
                    change = db.execute("DELETE FROM blocked_ips WHERE ip=?", (ip,))
                history = read_block_history(db)
                if change.rowcount:
                    db.execute(
                        "INSERT INTO block_history (ip, action, actor, time, reason, event_id) VALUES (?, ?, ?, ?, ?, ?)",
                        (ip, action, "admin", int(time.time()), reason, data["id"] if action == "block" else None),
                    )
                    history = read_block_history(db)
                ips = list_blocked_ips(db)
        except (OSError, sqlite3.Error):
            return self.reply(503, {"error": "Blocklist storage unavailable"})
        return self.reply(200, {"ips": ips, "history": history})

    def do_POST(self):
        if self.path in {"/session/login", "/session/logout", "/session/touch"}:
            return self.handle_session()
        if self.path == "/ip-blocks":
            return self.update_ip_blocks()
        if self.path != "/event-review":
            return self.reply(404, {"error": "Unknown route"})
        if self.session_role() != "admin":
            return self.reply(403, {"error": "Administrator required"})
        origin = self.headers.get("Origin")
        if (origin and origin != "http://" + self.headers.get("Host", "")
                or self.headers.get("X-Gate-Review") != "1"
                or self.headers.get_content_type() != "application/json"):
            return self.reply(403, {"error": "Invalid review request"})
        self.connection.settimeout(5)
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 8192:
                raise ValueError()
            data = json.loads(self.rfile.read(length))
            event_id, status, note = (data[key] for key in ("id", "status", "note"))
            if status not in ("Expected block", "False positive", "Needs investigation"):
                raise ValueError()
            if not isinstance(note, str) or not 1 <= len(note.strip()) <= 500:
                raise ValueError()
        except (ValueError, KeyError, TypeError, OSError):
            return self.reply(400, {"error": "Choose a status and enter a note of 1-500 characters"})
        if not any(e["id"] == event_id for e in read_crs_events()):
            return self.reply(404, {"error": "Event is outside the recent review window"})
        try:
            with self.review_store() as db:
                db.execute("CREATE TABLE IF NOT EXISTS reviews (id TEXT PRIMARY KEY, status TEXT, note TEXT, reviewed_at INTEGER)")
                db.execute("BEGIN IMMEDIATE")
                create_review_history(db)
                reviewed_at = int(time.time())
                db.execute("INSERT INTO review_history(event_id, actor, status, note, reviewed_at) VALUES (?, ?, ?, ?, ?)",
                           (event_id, "admin", status, note.strip(), reviewed_at))
                db.execute("INSERT OR REPLACE INTO reviews VALUES (?, ?, ?, ?)",
                           (event_id, status, note.strip(), reviewed_at))
                db.commit()
        except (OSError, sqlite3.Error):
            return self.reply(503, {"error": "Review storage unavailable"})
        return self.reply(200, {"saved": True})

    def do_GET(self):
        role = self.session_role()
        if role is None:
            if self.path == "/":
                return self.reply(200, SIGN_IN, "text/html; charset=utf-8")
            return self.reply(401, {"error": "authentication required"})
        with self.server.state.lock:
            events = list(self.server.state.events)
        if self.path == "/":
            return self.reply(200, DASHBOARD, "text/html; charset=utf-8")
        if urlsplit(self.path).path == "/event-location":
            if self.headers.get("X-Gate-Location") != "1":
                return self.reply(403, {"error": "lookup header required"})
            ids = parse_qs(urlsplit(self.path).query).get("id", [])
            if len(ids) != 1:
                return self.reply(400, {"error": "event ID required"})
            event = next((item for item in read_crs_events() if item["id"] == ids[0]), None)
            if event is None:
                return self.reply(404, {"error": "event unavailable"})
            address, scope = source_address(event.get("source"))
            if scope != "public":
                return self.reply(422, {"error": "public source address required"})
            try:
                location = lookup_location(address)
            except (OSError, ValueError, OverflowError):
                return self.reply(502, {"error": "location lookup unavailable"})
            return self.reply(200, location, **{"Cache-Control": "no-store"})
        if self.path == "/events":
            crs_events = read_crs_events()
            try:
                with self.review_store() as db:
                    db.execute("CREATE TABLE IF NOT EXISTS reviews (id TEXT PRIMARY KEY, status TEXT, note TEXT, reviewed_at INTEGER)")
                    if role == 'admin':
                        create_review_history(db)
                    for event in crs_events:
                        review = db.execute("SELECT status, note, reviewed_at FROM reviews WHERE id=?",
                                            (event["id"],)).fetchone()
                        if review:
                            event["review"] = dict(zip(("status", "note", "reviewed_at"), review))
                        if role == "admin":
                            records = db.execute(
                                "SELECT actor, status, note, reviewed_at FROM review_history "
                                "WHERE event_id=? ORDER BY revision DESC LIMIT 50",
                                (event["id"],),
                            )
                            event["review_history"] = [
                                dict(zip(("actor", "status", "note", "reviewed_at"), record))
                                for record in records
                            ]
            except (OSError, sqlite3.Error):
                return self.reply(503, {"error": "Review storage unavailable"})
            counts = Counter(e["rule"] for e in events)
            counts["crs-block"] = len(crs_events)
            blocked_ips = []
            block_history = []
            if role == "admin":
                try:
                    with block_store() as db:
                        blocked_ips = list_blocked_ips(db)
                        block_history = read_block_history(db)
                except (OSError, sqlite3.Error):
                    return self.reply(503, {"error": "Blocklist storage unavailable"})
            return self.reply(200, {
                "counts": dict(counts),
                "events": events[-50:],
                "crs_events": crs_events,
                "can_review": role == "admin",
                "ip_blocking": role == "admin" and bool(self.server.trusted_waf and self.server.protected_ips),
                "protected_ips": sorted(self.server.protected_ips) if role == "admin" else [],
                "blocked_ips": blocked_ips,
                "block_history": block_history,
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
        ip = trusted_client_ip(self.client_address[0], self.server.trusted_waf,
                               self.headers.get_all("X-Real-IP", []))
        if ip and self.server.protected_ips and ip not in self.server.protected_ips:
            try:
                with block_store() as db:
                    list_blocked_ips(db)
                    blocked = db.execute("SELECT 1 FROM blocked_ips WHERE ip=?", (ip,)).fetchone()
            except (OSError, sqlite3.Error):
                return self.reply(503, {"error": "Blocklist storage unavailable"})
            if blocked:
                return self.reply(403, {"error": "source IP blocked"})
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
            account = None
            if path == "/login" and body and not self.server.state.observe:
                try:
                    credentials = json.loads(body)
                    if isinstance(credentials, dict):
                        username = credentials.get("username")
                        if isinstance(username, str) and username.strip():
                            account = username.strip().casefold()
                except ValueError:
                    pass
            if account is not None:
                retry = self.server.state.adaptive_login.retry_after(account)
                if retry:
                    with self.server.state.lock:
                        self.server.state.record(path, 429, "adaptive-login-rate", 5)
                    return self.reply(429, {"error": "Too many login attempts"},
                                      **{"Retry-After": str(retry)})
            backend.request(self.command, self.path, body, {"Content-Type": "application/json"})
            response = backend.getresponse()
            data = response.read(65537)
            if len(data) > 65536:
                raise ValueError("origin response too large")
            if account is not None and response.status == 401:
                self.server.state.adaptive_login.record_failure(account)
            self.reply(response.status, data)
        except (OSError, HTTPException, ValueError):
            self.reply(502, {"error": "origin unavailable"})
        finally:
            backend.close()

    do_GET = do_POST = handle_request

def main():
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
    trusted_waf = os.getenv("GATE_TRUSTED_WAF_IP", "").strip()
    if trusted_waf:
        try:
            trusted_waf = str(ip_address(trusted_waf))
        except ValueError:
            parser.error("GATE_TRUSTED_WAF_IP must be a single WAF peer address")
        with block_store() as db:
            list_blocked_ips(db)
    protected_ips = set()
    for value in os.getenv("GATE_PROTECTED_IPS", "").split(","):
        if not value.strip():
            continue
        address, scope = source_address(value.strip())
        if scope not in ("public", "local") or "%" in str(address):
            parser.error("GATE_PROTECTED_IPS must contain comma-separated public or local IP addresses")
        protected_ips.add(str(address))
    with ThreadingHTTPServer((args.bind, args.port), Proxy) as proxy:
        proxy.trusted_waf = trusted_waf
        proxy.protected_ips = protected_ips
        proxy.origin, proxy.state = args.origin, state
        if args.cert:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(args.cert, args.key)
            proxy.socket = context.wrap_socket(proxy.socket, server_side=True)
        with ThreadingHTTPServer((args.dashboard_bind, 8090), Dashboard) as dashboard:
            dashboard.state = state
            dashboard.trusted_waf = trusted_waf
            dashboard.protected_ips = protected_ips
            dashboard.sessions = DashboardSessions()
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
