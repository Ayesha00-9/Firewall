"""Add filtered WAF CSV and printable PDF summary to the Gate dashboard."""
from pathlib import Path

CONTROLS = '''<span class="waf-export-controls">
<button type="button" id="waf-csv" disabled>Download WAF CSV</button>
<button type="button" id="waf-print" disabled>Print / Save PDF</button>
</span>'''
PRINT = '''<section id="waf-print-report" aria-hidden="true"></section>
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
'''
SCRIPT = r'''let exportEvents = [];
const reportHeaders = ["Audit time", "Method", "Path", "Status", "Rules", "Block reason", "Email alert", "Review", "Review note"];
function reportValues(event) {
  return [event.time, event.method, event.path, event.status, (event.rules || []).join(", "),
    event.reason, event.alert_status, event.review?.status || "Unreviewed", event.review?.note];
}
function csvCell(value) {
  let text = String(value ?? "");
  if (/^\s*[=+@-]|^[\r\n\t]/.test(text)) text = "'" + text;
  return '"' + text.replaceAll('"', '""') + '"';
}
byId("waf-csv").onclick = () => {
  const csv = [reportHeaders, ...exportEvents.map(reportValues)]
    .map(row => row.map(csvCell).join(",")).join("\r\n");
  const url = URL.createObjectURL(new Blob(["\ufeff", csv], {type: "text/csv;charset=utf-8"}));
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
    + " matching events | Filter: " + (query || "All recent events");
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
'''

def upgrade(source):
    if 'id="waf-csv"' in source:
        return source
    gateway_csv = '<a href="/report.csv">Download gateway CSV</a>'
    replacements = (
        (gateway_csv, "<span>" + gateway_csv + CONTROLS + "</span>"),
        ("</main>", PRINT + "</main>"),
        ("let events = [];", "let events = [];\n" + SCRIPT),
        ('  const rows = document.createDocumentFragment();', '  exportEvents = [];\n  const rows = document.createDocumentFragment();'),
        ('    if (!values.join(" ").toLowerCase().includes(query)) continue;', '    if (!values.join(" ").toLowerCase().includes(query)) continue;\n    exportEvents.push(event);'),
        ('  byId("rows").replaceChildren(rows);', '  byId("rows").replaceChildren(rows);\n  byId("waf-csv").disabled = byId("waf-print").disabled = !exportEvents.length;'),
    )
    for before, after in replacements:
        if source.count(before) != 1:
            raise ValueError("Unsupported dashboard layout. Gateway was not changed.")
        source = source.replace(before, after, 1)
    # Keep the embedded JavaScript escapes in Python's bytes literal.
    if 'DASHBOARD = b"""' in source:
        source = source.replace(SCRIPT, SCRIPT.replace("\\", "\\\\"), 1)
    return source

if __name__ == "__main__":
    path = Path(__file__).with_name("gateway.py")
    source = path.read_text(encoding="utf-8-sig")
    updated = upgrade(source)
    if updated != source:
        compile(updated, str(path), "exec")
        backup = path.with_name("gateway.py.before-waf-exports")
        if not backup.exists():
            backup.write_bytes(path.read_bytes())
        stage = path.with_suffix(".py.tmp")
        stage.write_text(updated, encoding="utf-8")
        stage.replace(path)
    print("WAF exports installed.")
