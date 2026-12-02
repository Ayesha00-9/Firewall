"""Install persistent event reviews in the standard Gate dashboard."""
from pathlib import Path

BACKEND = '''    def review_store(self):
        import sqlite3
        from contextlib import closing
        directory = Path(os.getenv("GATE_REVIEW_DIR", "gate-reviews"))
        directory.mkdir(parents=True, exist_ok=True)
        return closing(sqlite3.connect(directory / "reviews.sqlite", isolation_level=None))

    def do_POST(self):
        if self.path != "/event-review":
            return self.reply(404, {"error": "Unknown route"})
        identity = self.headers.get("Authorization", "").encode()
        if not any(role == "admin" and hmac.compare_digest(token, identity)
                   for token, role in self.server.tokens):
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
                db.execute("INSERT OR REPLACE INTO reviews VALUES (?, ?, ?, ?)",
                           (event_id, status, note.strip(), int(time.time())))
        except (OSError, __import__("sqlite3").Error):
            return self.reply(503, {"error": "Review storage unavailable"})
        return self.reply(200, {"saved": True})

'''
READ = '''            try:
                with self.review_store() as db:
                    db.execute("CREATE TABLE IF NOT EXISTS reviews (id TEXT PRIMARY KEY, status TEXT, note TEXT, reviewed_at INTEGER)")
                    for event in crs_events:
                        review = db.execute("SELECT status, note, reviewed_at FROM reviews WHERE id=?",
                                            (event["id"],)).fetchone()
                        if review:
                            event["review"] = dict(zip(("status", "note", "reviewed_at"), review))
            except (OSError, __import__("sqlite3").Error):
                return self.reply(503, {"error": "Review storage unavailable"})
'''
FORM = '''<dialog id="review-dialog" style="color:inherit;background:#151f30;border:1px solid #43536a;border-radius:12px">
  <form id="review-form">
    <h2>Review blocked request</h2>
    <p><label>Status <select name="status"><option>Expected block</option><option>False positive</option><option>Needs investigation</option></select></label></p>
    <p><label>Note <textarea name="note" required maxlength="500"></textarea></label></p>
    <p id="review-result" role="status"></p>
    <button type="submit">Save review</button>
    <button type="button" id="review-close">Cancel</button>
  </form>
</dialog>
'''
JS = '''let canReview = false;
let reviewId;
function openReview(event) {
  reviewId = event.id;
  const form = byId("review-form");
  form.elements.status.value = event.review?.status || "Expected block";
  form.elements.note.value = event.review?.note || "";
  byId("review-result").textContent = "";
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
'''
CELL = '''    const reviewCell = row.insertCell();
    reviewCell.textContent = event.review
      ? event.review.status + " - " + event.review.note : "Unreviewed";
    if (canReview) {
      const button = document.createElement("button");
      button.textContent = "Review";
      button.style.marginLeft = "8px";
      button.onclick = () => openReview(event);
      reviewCell.append(button);
    }
'''
def upgrade(source):
    if 'id="review-dialog"' in source:
        return source
    for before, after in (
        ("import ssl", "import ssl\nimport sqlite3"),
        ("class Dashboard(ResponseHandler):\n", "class Dashboard(ResponseHandler):\n" + BACKEND),
        ("            crs_events = read_crs_events()\n", "            crs_events = read_crs_events()\n" + READ),
        ('                "crs_events": crs_events,', '                "crs_events": crs_events,\n                "can_review": role == "admin",'),
        ('<th scope="col">Email alert</th>', '<th scope="col">Email alert</th><th scope="col">Review</th>'),
        ("</main>", FORM + "</main>"),
        ("let events = [];", "let events = [];\n" + JS),
        ("    rows.append(row);", CELL + "    rows.append(row);"),
        ("    const data = await response.json();\n    events =", "    const data = await response.json();\n    canReview = data.can_review === true;\n    events ="),
    ):
        if before not in source and before.endswith("    events ="):
            before = "    events = (Array.isArray"
            after = "    canReview = data.can_review === true;\n" + before
        if source.count(before) != 1:
            raise ValueError("Unsupported dashboard layout. No changes made.")
        source = source.replace(before, after, 1)
    return source.replace('__import__("sqlite3").Error', 'sqlite3.Error')

def main():
    path = Path(__file__).with_name("gateway.py")
    compose = path.parent.parent / "compose.yaml"
    source = path.read_text(encoding="utf-8-sig")
    config = compose.read_text(encoding="utf-8-sig")
    updated = upgrade(source)
    compile(updated, str(path), "exec")
    mount = "      - ./gate-reviews:/lab/gate-reviews"
    anchor = "      - ./crs-events.jsonl:/lab/crs-events.jsonl:ro"
    if mount not in config:
        if config.count(anchor) != 1:
            raise ValueError("Expected CRS mount missing. No changes made.")
        config = config.replace(anchor, anchor + "\n" + mount, 1)
    (compose.parent / "gate-reviews").mkdir(exist_ok=True)
    for file, content in ((path, updated), (compose, config)):
        if file.read_text(encoding="utf-8-sig") == content:
            continue
        backup = file.with_name(file.name + ".before-reviews")
        if not backup.exists():
            backup.write_bytes(file.read_bytes())
        staged = file.with_name(file.name + ".review-tmp")
        staged.write_text(content, encoding="utf-8")
        staged.replace(file)
    print("Event reviews installed.")

if __name__ == "__main__":
    main()
