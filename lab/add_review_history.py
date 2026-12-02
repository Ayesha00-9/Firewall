"""Install admin-only history for Gate event reviews."""
from pathlib import Path

OLD = '''                db.execute("INSERT OR REPLACE INTO reviews VALUES (?, ?, ?, ?)",
                           (event_id, status, note.strip(), int(time.time())))'''
NEW = '''                db.execute("BEGIN IMMEDIATE")
                create_review_history(db)
                reviewed_at = int(time.time())
                db.execute("INSERT INTO review_history(event_id, actor, status, note, reviewed_at) VALUES (?, ?, ?, ?, ?)",
                           (event_id, "admin", status, note.strip(), reviewed_at))
                db.execute("INSERT OR REPLACE INTO reviews VALUES (?, ?, ?, ?)",
                           (event_id, status, note.strip(), reviewed_at))
                db.commit()'''
SCHEMA = '''def create_review_history(db):
    db.execute("""CREATE TABLE IF NOT EXISTS review_history (
        revision INTEGER PRIMARY KEY,
        event_id TEXT NOT NULL,
        actor TEXT NOT NULL,
        status TEXT NOT NULL,
        note TEXT NOT NULL,
        reviewed_at INTEGER NOT NULL
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS review_history_event ON review_history(event_id, revision)")


'''
READ = '''                        if role == "admin":
                            records = db.execute(
                                "SELECT actor, status, note, reviewed_at FROM review_history "
                                "WHERE event_id=? ORDER BY revision DESC LIMIT 50",
                                (event["id"],),
                            )
                            event["review_history"] = [
                                dict(zip(("actor", "status", "note", "reviewed_at"), record))
                                for record in records
                            ]
'''
UI = '''  const history = byId("review-history");
  history.replaceChildren();
  for (const item of event.review_history || []) {
    const line = document.createElement("li");
    const when = new Date(item.reviewed_at * 1000).toLocaleString();
    line.textContent = when + " | " + item.actor + " | " + item.status + " | " + item.note;
    history.append(line);
  }
  byId("review-history-empty").hidden = history.childElementCount > 0;
'''
def upgrade(source):
    if "def create_review_history(" in source:
        return source
    for before, after in (
        ("class Dashboard(ResponseHandler):", SCHEMA + "class Dashboard(ResponseHandler):"),
        (OLD, NEW),
        ("                    for event in crs_events:", "                    if role == 'admin':\n                        create_review_history(db)\n                    for event in crs_events:"),
        ('                            event["review"] = dict(zip(("status", "note", "reviewed_at"), review))\n',
         '                            event["review"] = dict(zip(("status", "note", "reviewed_at"), review))\n' + READ),
        ('  byId("review-dialog").showModal();', UI + '  byId("review-dialog").showModal();'),
        ('    <p id="review-result" role="status"></p>',
         '    <details><summary>Review history (latest 50)</summary>\n'
         '      <p id="review-history-empty">No history recorded yet.</p>\n'
         '      <ol id="review-history" style="max-height:220px;overflow:auto"></ol>\n'
         '    </details>\n    <p id="review-result" role="status"></p>'),
    ):
        if source.count(before) != 1:
            raise ValueError("Install the existing event review patch first. Gateway was not changed.")
        source = source.replace(before, after, 1)
    return source

if __name__ == "__main__":
    path = Path(__file__).with_name("gateway.py")
    source = path.read_text(encoding="utf-8-sig")
    updated = upgrade(source)
    if updated == source:
        print("Review history already installed.")
    else:
        compile(updated, str(path), "exec")
        backup = path.with_name("gateway.py.before-review-history")
        if not backup.exists():
            backup.write_bytes(path.read_bytes())
        stage = path.with_name("gateway.py.review-history-tmp")
        stage.write_text(updated, encoding="utf-8")
        stage.replace(path)
        print("Review history installed.")
