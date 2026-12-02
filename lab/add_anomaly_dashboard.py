"""Add the live anomaly panel to the lab dashboard in place."""
from pathlib import Path
import shutil

def upgrade(source):
    if 'id="anomaly-rows"' in source:
        return source
    for anchor in ('</main>', '    const data = await response.json();'):
        if source.count(anchor) != 1:
            raise ValueError("Dashboard layout differs. Gateway was not modified.")
    panel = '''<section class="panel" style="margin-top:24px;padding:18px">
  <h2>Anomaly alerts</h2>
  <p id="anomaly-status" class="muted" role="status">Loading alerts...</p>
  <div class="scroll">
    <table aria-label="Recent anomaly alerts">
      <thead><tr><th scope="col">Local time</th><th scope="col">Path</th><th scope="col">Alert</th><th scope="col">Score</th></tr></thead>
      <tbody id="anomaly-rows"></tbody>
    </table>
  </div>
</section>
'''
    render = '''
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
'''
    return source.replace('</main>', panel + '</main>', 1).replace(
        '    const data = await response.json();',
        '    const data = await response.json();' + render, 1
    )

if __name__ == "__main__":
    path = Path(__file__).with_name("gateway.py")
    source = path.read_text(encoding="utf-8-sig")
    updated = upgrade(source)
    if updated == source:
        print("Anomaly panel already installed.")
    else:
        compile(updated, str(path), "exec")
        backup = path.with_name("gateway.before-anomaly-panel.py")
        if not backup.exists():
            shutil.copyfile(path, backup)
        staged = path.with_suffix(".py.tmp")
        staged.write_text(updated, encoding="utf-8")
        staged.replace(path)
        print("Anomaly panel installed.")
