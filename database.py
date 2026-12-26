import json
import sqlite3
from datetime import datetime, timedelta, timezone

from flask import current_app, g
from werkzeug.security import generate_password_hash

from security.results import verdict_label


DEMO_USERS = (
    ("demo", "CyberShield-Demo-2026!"),
    ("analyst", "LocalLab-Analyst-2026!"),
)

VISITOR_PREFIX = "guest-"

DEMO_DOCUMENTS = (
    ("Security basics", "Use unique passwords and keep software up to date."),
    ("Incident response", "Record evidence, assess impact, and follow a response plan."),
    ("Web safety", "Validate inputs and encode output for its display context."),
    ("Local lab notes", "This fictional dataset exists only for the local demonstration."),
)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def init_db():
    db = get_db()
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS demo_documents (
            id INTEGER PRIMARY KEY,
            title TEXT NOT NULL,
            content TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY,
            event_type TEXT NOT NULL,
            occurred_at TEXT NOT NULL,
            risk_level TEXT NOT NULL CHECK (risk_level IN ('low', 'medium', 'high')),
            detection_reason TEXT NOT NULL,
            action_taken TEXT NOT NULL,
            request_summary TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_security_events_occurred
            ON security_events(occurred_at);
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            kind TEXT NOT NULL,
            target TEXT NOT NULL,
            verdict TEXT NOT NULL,
            score INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            result_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_scans_user ON scans(user_id, id);
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY,
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            detail TEXT NOT NULL,
            created_at TEXT NOT NULL,
            read_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_alerts_user ON alerts(user_id, id);
        CREATE TABLE IF NOT EXISTS assistant_messages (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            role TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
            source TEXT NOT NULL,
            content TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )
    if current_app.config.get("DEMO_ACCOUNTS", True):
        existing = {row["username"] for row in db.execute("SELECT username FROM users")}
        for username, password in DEMO_USERS:
            if username not in existing:
                db.execute(
                    "INSERT OR IGNORE INTO users (username, password_hash) VALUES (?, ?)",
                    (username, generate_password_hash(password)),
                )
    db.executemany(
        "INSERT INTO demo_documents (title, content) "
        "SELECT ?, ? WHERE NOT EXISTS "
        "(SELECT 1 FROM demo_documents WHERE title = ?)",
        ((title, content, title) for title, content in DEMO_DOCUMENTS),
    )
    db.commit()


def readable_event(event_type):
    words = event_type.replace("_", " ")
    words = words.replace("sql ", "SQL ").replace("xss ", "XSS ").replace("csrf ", "CSRF ").replace("url ", "URL ")
    return words[:1].upper() + words[1:]


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def set_password(username, password):
    """Create an account, or change the password of an existing one."""
    db = get_db()
    db.execute(
        "INSERT INTO users (username, password_hash) VALUES (?, ?) "
        "ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash",
        (username, generate_password_hash(password)),
    )
    db.commit()


def find_visitor(name):
    """Return the id of a visitor without an account, or 0."""
    row = get_db().execute("SELECT id FROM users WHERE username = ?", (name,)).fetchone()
    return row["id"] if row else 0


def add_visitor(name, keep):
    """Save a visitor, who cannot sign in, and drop the oldest visitors with their scans."""
    db = get_db()
    db.execute("INSERT OR IGNORE INTO users (username, password_hash) VALUES (?, '')", (name,))
    db.execute(
        "DELETE FROM users WHERE username LIKE ? AND id NOT IN "
        "(SELECT id FROM users WHERE username LIKE ? ORDER BY id DESC LIMIT ?)",
        (VISITOR_PREFIX + "%", VISITOR_PREFIX + "%", keep),
    )
    db.commit()
    return find_visitor(name)


def save_scan(user_id, result):
    """Store a scan and raise an alert when it found a threat. Returns the scan id."""
    db = get_db()
    data = result.to_dict()
    scan_id = db.execute(
        "INSERT INTO scans (user_id, kind, target, verdict, score, created_at, result_json) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (user_id, result.kind, result.target[:500], result.verdict, result.score, utc_now(),
         json.dumps(data, ensure_ascii=True)),
    ).lastrowid
    if result.verdict in {"malicious", "suspicious"}:
        add_alert(user_id, "critical" if result.verdict == "malicious" else "high",
                  f"{verdict_label(result.verdict, result.kind)}: {result.target[:120]}", result.summary, scan_id)
    db.commit()
    return scan_id


def add_alert(user_id, severity, title, detail, scan_id=None):
    get_db().execute(
        "INSERT INTO alerts (user_id, scan_id, severity, title, detail, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (user_id, scan_id, severity, title, detail, utc_now()),
    )


def alert_for_event(event_type, reason):
    """Tell every user about an attack on this application, at most once per 10 minutes."""
    db = get_db()
    title = f"Attack blocked: {readable_event(event_type)}"
    since = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat(timespec="seconds")
    if db.execute("SELECT 1 FROM alerts WHERE title = ? AND created_at > ? LIMIT 1",
                  (title, since)).fetchone():
        return
    for row in db.execute("SELECT id FROM users").fetchall():
        add_alert(row["id"], "high", title, reason)


def log_event(event_type, risk_level, detection_reason, action_taken, request_summary):
    db = get_db()
    db.execute(
        """
        INSERT INTO security_events
            (event_type, occurred_at, risk_level, detection_reason, action_taken, request_summary)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            event_type,
            utc_now(),
            risk_level,
            detection_reason[:240],
            action_taken,
            json.dumps(request_summary, ensure_ascii=True, separators=(",", ":")),
        ),
    )
    db.execute(
        "DELETE FROM security_events WHERE id <= (SELECT MAX(id) FROM security_events) - ?",
        (current_app.config.get("MAX_EVENTS", 10000),),
    )
    if risk_level == "high":
        alert_for_event(event_type, detection_reason[:240])
    db.commit()
