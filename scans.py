"""Pages and endpoints for the scanners, history, alerts, reports and assistant."""

import csv
import io
import json

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from database import get_db, save_scan, utc_now
from security import assistant
from security.dependency_scanner import InvalidManifest, scan_dependencies
from security.file_scanner import MAX_FILE_SIZE, scan_file
from security.net import FetchError
from security.reputation import InvalidIndicator, scan_indicator
from security.results import VERDICTS
from security.site_scanner import scan_site
from security.url_features import InvalidUrl
from security.url_scanner import scan_url

bp = Blueprint("scans", __name__)

# Fields that carry material to analyse (or a password) and so must not be blocked as an attack.
ANALYSIS_FIELDS = {
    "login": {"password"},
    "test_lab": {"custom_text"},
    "scans.url": {"target"},
    "scans.website": {"target"},
    "scans.dependencies": {"manifest"},
    "scans.assistant_page": {"question"},
}
UPLOAD_LIMITS = {
    "scans.file": MAX_FILE_SIZE + 64 * 1024,
    "scans.dependencies": 2 * 1024 * 1024,
}
KINDS = {
    "url": ("URL and phishing", "scans.url"),
    "file": ("File analysis", "scans.file"),
    "website": ("Website scan", "scans.website"),
    "reputation": ("IP and domain", "scans.reputation"),
    "dependencies": ("Dependencies", "scans.dependencies"),
}
PAGE_SIZE = 25


@bp.before_request
def require_user():
    if "user_id" in session:
        return None
    if request.path.startswith("/api/"):
        return jsonify({"error": "Authentication required."}), 401
    if request.method == "GET":
        return redirect(url_for("login"))
    abort(401)


@bp.context_processor
def scan_names():
    return {"kinds": KINDS}


def _within_scan_limit():
    """Count by user, or by address when a visitor could reset the count by clearing cookies."""
    by_address = current_app.config["SEPARATE_VISITORS"]
    key = request.remote_addr or "unknown" if by_address else session["user_id"]
    return current_app.extensions["scan_limiter"].allow(key)


def unread_alerts(user_id):
    return get_db().execute(
        "SELECT COUNT(*) FROM alerts WHERE user_id = ? AND read_at IS NULL", (user_id,)
    ).fetchone()[0]


def _recent(kind=None, limit=8):
    query = "SELECT * FROM scans WHERE user_id = ?"
    values = [session["user_id"]]
    if kind:
        query += " AND kind = ?"
        values.append(kind)
    return get_db().execute(query + " ORDER BY id DESC LIMIT ?", (*values, limit)).fetchall()


def _form(kind, status=200, **values):
    return render_template(f"scan_{kind}.html", kind=kind, recent=_recent(kind), **values), status


def _run(kind, scan, **values):
    """Run a scan, save it, and show it. Errors return to the form with the input kept."""
    if not _within_scan_limit():
        flash("You have started many scans in the last minute. Wait a moment and try again.", "error")
        return _form(kind, 429, **values)
    try:
        result = scan()
    except (InvalidUrl, InvalidManifest, InvalidIndicator, FetchError) as error:
        flash(str(error), "error")
        return _form(kind, 400, **values)
    g.event_type = f"{kind}_scan"
    g.detection_reason = f"{KINDS[kind][0]} finished with the verdict: {result.verdict}."
    return redirect(url_for("scans.detail", scan_id=save_scan(session["user_id"], result)))


@bp.route("/scan/url", methods=["GET", "POST"])
def url():
    if request.method == "GET":
        return _form("url", target="", visit=True)
    target, visit = request.form.get("target", ""), "visit" in request.form
    return _run(
        "url",
        lambda: scan_url(
            target, current_app.extensions["url_model"], current_app.extensions["threat_feeds"],
            visit=visit, allow_private=current_app.config["ALLOW_PRIVATE_TARGETS"],
        ),
        target=target, visit=visit,
    )


@bp.route("/scan/file", methods=["GET", "POST"])
def file():
    if request.method == "GET":
        return _form("file")
    upload = request.files.get("file")
    if upload is None or not upload.filename:
        flash("Choose a file to analyse.", "error")
        return _form("file", 400)
    data = upload.read(MAX_FILE_SIZE + 1)
    if not data or len(data) > MAX_FILE_SIZE:
        flash("The file must have between 1 byte and 10 MB.", "error")
        return _form("file", 400)
    return _run("file", lambda: scan_file(
        upload.filename, data, current_app.extensions["url_model"],
        current_app.extensions["threat_feeds"], current_app.config["VIRUSTOTAL_API_KEY"],
    ))


@bp.route("/scan/website", methods=["GET", "POST"])
def website():
    if request.method == "GET":
        return _form("website", target="")
    target = request.form.get("target", "")
    if "authorised" not in request.form:
        flash("Confirm that you are allowed to test this website.", "error")
        return _form("website", 400, target=target)
    return _run("website", lambda: scan_site(
        target, allow_private=current_app.config["ALLOW_PRIVATE_TARGETS"]), target=target)


@bp.route("/scan/reputation", methods=["GET", "POST"])
def reputation():
    if request.method == "GET":
        return _form("reputation", target="")
    target = request.form.get("target", "")
    return _run("reputation", lambda: scan_indicator(
        target, current_app.extensions["threat_feeds"], current_app.config["VIRUSTOTAL_API_KEY"],
        current_app.config["ABUSEIPDB_API_KEY"]), target=target)


@bp.route("/scan/dependencies", methods=["GET", "POST"])
def dependencies():
    if request.method == "GET":
        return _form("dependencies", manifest="")
    manifest = request.form.get("manifest", "")
    return _run("dependencies", lambda: scan_dependencies(manifest), manifest=manifest)


@bp.get("/scans")
def history():
    kind = request.args.get("kind", "")
    verdict = request.args.get("verdict", "")
    page = max(1, min(request.args.get("page", 1, type=int), 10000))
    where, values = "user_id = ?", [session["user_id"]]
    if kind in KINDS:
        where += " AND kind = ?"
        values.append(kind)
    if verdict in VERDICTS:
        where += " AND verdict = ?"
        values.append(verdict)
    total = get_db().execute(f"SELECT COUNT(*) FROM scans WHERE {where}", values).fetchone()[0]
    rows = get_db().execute(
        f"SELECT * FROM scans WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?",
        (*values, PAGE_SIZE, (page - 1) * PAGE_SIZE),
    ).fetchall()
    return render_template(
        "scans.html", scans=rows, kind=kind, verdict=verdict, verdicts=VERDICTS, total=total,
        page=page, pages=max(1, -(-total // PAGE_SIZE)),
    )


def _owned(scan_id):
    row = get_db().execute(
        "SELECT * FROM scans WHERE id = ? AND user_id = ?", (scan_id, session["user_id"])
    ).fetchone()
    return row or abort(404)


@bp.get("/scans/<int:scan_id>")
def detail(scan_id):
    row = _owned(scan_id)
    get_db().execute(
        "UPDATE alerts SET read_at = ? WHERE scan_id = ? AND user_id = ? AND read_at IS NULL",
        (utc_now(), scan_id, session["user_id"]),
    )
    get_db().commit()
    return render_template("scan_detail.html", scan=row, result=json.loads(row["result_json"]))


@bp.get("/scans/<int:scan_id>/export.json")
def export_json(scan_id):
    row = _owned(scan_id)
    report = {"id": row["id"], "created_at": row["created_at"], **json.loads(row["result_json"])}
    return Response(json.dumps(report, indent=2), mimetype="application/json", headers={
        "Content-Disposition": f"attachment; filename=cybershield-scan-{scan_id}.json"})


@bp.post("/scans/<int:scan_id>/delete")
def delete(scan_id):
    _owned(scan_id)
    get_db().execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    get_db().commit()
    flash("The scan was deleted.", "success")
    return redirect(url_for("scans.history"))


def _csv_safe(value):
    """Stop spreadsheet programs from treating scanned text as a formula."""
    text = str(value)
    return "'" + text if text[:1] in {"=", "+", "-", "@", "\t", "\r"} else text


@bp.get("/scans.csv")
def export_csv():
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "time_utc", "type", "target", "verdict", "risk_score", "findings", "summary"])
    rows = get_db().execute(
        "SELECT * FROM scans WHERE user_id = ? ORDER BY id DESC", (session["user_id"],))
    for row in rows:
        result = json.loads(row["result_json"])
        writer.writerow([row["id"], row["created_at"], row["kind"], _csv_safe(row["target"]),
                         row["verdict"], row["score"], len(result["findings"]),
                         _csv_safe(result["summary"])])
    return Response(output.getvalue(), mimetype="text/csv", headers={
        "Content-Disposition": "attachment; filename=cybershield-scans.csv"})


@bp.get("/reports")
def reports():
    user = session["user_id"]
    counts = {(row["kind"], row["verdict"]): row["n"] for row in get_db().execute(
        "SELECT kind, verdict, COUNT(*) AS n FROM scans WHERE user_id = ? GROUP BY kind, verdict",
        (user,))}
    by_kind = [
        {"kind": kind, "name": name, "total": sum(counts.get((kind, v), 0) for v in VERDICTS),
         "verdicts": {v: counts.get((kind, v), 0) for v in VERDICTS}}
        for kind, (name, _) in KINDS.items()
    ]
    issues = {}
    for row in get_db().execute(
        "SELECT id, target, result_json FROM scans WHERE user_id = ? ORDER BY id DESC LIMIT 200",
        (user,)):
        for item in json.loads(row["result_json"])["findings"]:
            if item["severity"] == "info":
                continue
            entry = issues.setdefault((item["severity"], item["title"]),
                                      {"severity": item["severity"], "title": item["title"],
                                       "count": 0, "scan_id": row["id"], "target": row["target"]})
            entry["count"] += 1
    order = ("critical", "high", "medium", "low")
    top = sorted(issues.values(), key=lambda i: (order.index(i["severity"]), -i["count"]))[:12]
    return render_template(
        "reports.html", by_kind=by_kind, top=top, total=sum(counts.values()),
        verdict_totals={v: sum(n for (_, verdict), n in counts.items() if verdict == v)
                        for v in VERDICTS})


@bp.get("/intelligence")
def intelligence():
    config = current_app.config
    return render_template(
        "intelligence.html", feeds=current_app.extensions["threat_feeds"].status(),
        feeds_enabled=config["THREAT_FEEDS"], card=current_app.extensions["url_model"].card,
        services=[
            ("VirusTotal", bool(config["VIRUSTOTAL_API_KEY"]), "VIRUSTOTAL_API_KEY",
             "File hashes, IPs and domains checked by about 70 engines"),
            ("AbuseIPDB", bool(config["ABUSEIPDB_API_KEY"]), "ABUSEIPDB_API_KEY",
             "Abuse reports for IP addresses"),
            ("Claude", config["ASSISTANT_USES_CLAUDE"], "ANTHROPIC_API_KEY",
             "Answers in the assistant"),
        ])


@bp.post("/intelligence/refresh")
def refresh_feeds():
    if not _within_scan_limit():
        flash("You have sent many requests in the last minute. Wait a moment and try again.", "error")
        return redirect(url_for("scans.intelligence"))
    outcome = current_app.extensions["threat_feeds"].refresh_all()
    if all(outcome.values()):
        flash("Both threat lists are up to date.", "success")
    else:
        flash("At least one list could not be downloaded. The saved copy stays in use.", "error")
    return redirect(url_for("scans.intelligence"))


@bp.get("/alerts")
def alerts():
    rows = get_db().execute(
        "SELECT * FROM alerts WHERE user_id = ? ORDER BY id DESC LIMIT 100", (session["user_id"],)
    ).fetchall()
    return render_template("alerts.html", alerts=rows)


@bp.post("/alerts/read")
def read_alerts():
    get_db().execute("UPDATE alerts SET read_at = ? WHERE user_id = ? AND read_at IS NULL",
                     (utc_now(), session["user_id"]))
    get_db().commit()
    return redirect(url_for("scans.alerts"))


@bp.get("/api/alerts")
def alerts_data():
    after = request.args.get("after", 0, type=int)
    rows = get_db().execute(
        "SELECT id, scan_id, severity, title, detail FROM alerts "
        "WHERE user_id = ? AND id > ? AND read_at IS NULL ORDER BY id LIMIT 5",
        (session["user_id"], after)).fetchall()
    newest = get_db().execute("SELECT COALESCE(MAX(id), 0) FROM alerts WHERE user_id = ?",
                              (session["user_id"],)).fetchone()[0]
    return jsonify({"unread": unread_alerts(session["user_id"]), "newest": newest,
                    "alerts": [dict(row) for row in rows]})


@bp.route("/assistant", methods=["GET", "POST"])
def assistant_page():
    user, db = session["user_id"], get_db()
    uses_claude = current_app.config["ASSISTANT_USES_CLAUDE"]

    def messages():
        rows = db.execute("SELECT * FROM assistant_messages WHERE user_id = ? ORDER BY id DESC "
                          "LIMIT 40", (user,)).fetchall()
        return rows[::-1]

    if request.method == "GET":
        return render_template("assistant.html", messages=messages(), uses_claude=uses_claude,
                               question="")
    question = request.form.get("question", "").strip()
    error = None
    if not question or len(question) > assistant.MAX_QUESTION:
        error = f"Enter a question of up to {assistant.MAX_QUESTION} characters."
    elif not _within_scan_limit():
        error = "You have sent many requests in the last minute. Wait a moment and try again."
    if error is None:
        recent = _recent(limit=5)
        if uses_claude:
            past = [row for row in messages() if row["source"] == "claude"][-10:]
            answer, error = assistant.claude_answer(
                question, past, recent, current_app.config["ASSISTANT_MODEL"])
        else:
            answer = assistant.offline_answer(question, recent)
    if error:
        flash(error, "error")
        return render_template("assistant.html", messages=messages(), uses_claude=uses_claude,
                               question=question[: assistant.MAX_QUESTION]), 400
    source = "claude" if uses_claude else "guide"
    db.executemany(
        "INSERT INTO assistant_messages (user_id, role, source, content, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        [(user, "user", source, question, utc_now()), (user, "assistant", source, answer, utc_now())])
    db.commit()
    return redirect(url_for("scans.assistant_page") + "#latest")


@bp.post("/assistant/clear")
def clear_assistant():
    get_db().execute("DELETE FROM assistant_messages WHERE user_id = ?", (session["user_id"],))
    get_db().commit()
    return redirect(url_for("scans.assistant_page"))
