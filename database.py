import sqlite3
from datetime import datetime, timezone

from flask import current_app, g, has_request_context, session
from werkzeug.security import check_password_hash, generate_password_hash

from migrations import migrate_database
from repositories import get_membership
from security.event_service import record_event


DEMO_USERS = (
    ("demo", "CyberShield-Demo-2026!"),
    ("analyst", "LocalLab-Analyst-2026!"),
)

DEMO_DOCUMENTS = (
    ("Security basics", "Use unique passwords and keep software up to date."),
    ("Incident response", "Record evidence, assess impact, and follow a response plan."),
    ("Web safety", "Validate inputs and encode output for its display context."),
    ("Local lab notes", "This fictional dataset exists only for the local demonstration."),
)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(
            current_app.config["DATABASE"],
            timeout=current_app.config["SQLITE_BUSY_TIMEOUT_SECONDS"],
        )
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def init_db():
    db = get_db()
    seed_data = (
        _seed_demo_data if current_app.config["DEMO_MODE"] else _seed_demo_documents
    )
    migrate_database(db, seed_data)
    seed_data(db)
    if not current_app.config["DEMO_MODE"]:
        _disable_unmodified_demo_accounts(db)
    db.commit()


def _seed_demo_data(db):
    db.executemany(
        "INSERT OR IGNORE INTO users (username, password_hash) VALUES (?, ?)",
        ((username, generate_password_hash(password)) for username, password in DEMO_USERS),
    )

    _seed_demo_documents(db)
    tenant_schema_exists = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'memberships'"
    ).fetchone()
    if tenant_schema_exists:
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        db.execute(
            """
            INSERT OR IGNORE INTO memberships
                (organization_id, user_id, role, audience, created_at)
            SELECT o.id, u.id,
                   CASE u.username WHEN 'demo' THEN 'owner' ELSE 'admin' END,
                   'small_business', ?
            FROM organizations AS o
            JOIN users AS u ON u.username IN ('demo', 'analyst')
            WHERE o.name = 'Demo Workspace'
            """,
            (now,),
        )


def _seed_demo_documents(db):
    db.executemany(
        "INSERT INTO demo_documents (title, content) "
        "SELECT ?, ? WHERE NOT EXISTS "
        "(SELECT 1 FROM demo_documents WHERE title = ?)",
        ((title, content, title) for title, content in DEMO_DOCUMENTS),
    )


def _disable_unmodified_demo_accounts(db):
    disabled_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for username, demo_password in DEMO_USERS:
        user = db.execute(
            "SELECT id, password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        if user is None:
            continue
        try:
            is_seeded_password = check_password_hash(
                user["password_hash"], demo_password
            )
        except ValueError:
            is_seeded_password = False
        if is_seeded_password:
            db.execute(
                "UPDATE users SET disabled_at = COALESCE(disabled_at, ?) WHERE id = ?",
                (disabled_at, user["id"]),
            )


def log_event(
    event_type,
    risk_level,
    detection_reason,
    action_taken,
    request_summary,
    organization_id=None,
    *,
    membership=None,
    user_id=None,
    occurred_at=None,
    source="flask_app",
    rule_version=None,
    provenance=None,
):
    db = get_db()
    if user_id is None and has_request_context():
        user_id = session.get("user_id")
    if user_id is None and membership is not None:
        user_id = membership["user_id"]
    if membership is None and organization_id is not None:
        if user_id is None:
            raise ValueError("Workspace attribution requires an authenticated user.")
        membership = get_membership(db, user_id, organization_id)
        if membership is None:
            raise ValueError("Workspace membership is not authorized.")
    if membership is not None and organization_id is not None:
        if membership["organization_id"] != organization_id:
            raise ValueError("Workspace attribution does not match membership.")
    return record_event(
        db,
        event_type=event_type,
        risk_level=risk_level,
        detection_reason=detection_reason,
        action_taken=action_taken,
        metadata=request_summary,
        membership=membership,
        user_id=user_id,
        occurred_at=occurred_at,
        source=source,
        rule_version=rule_version,
        provenance=provenance,
    )
