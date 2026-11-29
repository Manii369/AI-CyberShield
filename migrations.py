from datetime import datetime, timezone
import uuid


LATEST_SCHEMA_VERSION = 7


def migrate_database(db, seed_demo_data):
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
        )
        """
    )
    db.commit()

    applied = {
        row["version"]
        for row in db.execute("SELECT version FROM schema_migrations")
    }
    if not applied and _has_legacy_schema(db):
        _record_legacy_baseline(db)
        applied.add(1)

    current_version = max(applied, default=0)
    if applied and applied != set(range(1, current_version + 1)):
        raise RuntimeError("Database schema migration history has a version gap.")
    if current_version > LATEST_SCHEMA_VERSION:
        raise RuntimeError(
            f"Database schema version {current_version} is newer than this application."
        )

    for version in range(current_version + 1, LATEST_SCHEMA_VERSION + 1):
        if version == 2:
            seed_demo_data(db)
            db.commit()
        name, migration = MIGRATIONS[version]
        db.execute("BEGIN IMMEDIATE")
        try:
            migration(db)
            db.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) "
                "VALUES (?, ?, ?)",
                (version, name, datetime.now(timezone.utc).isoformat(timespec="seconds")),
            )
            db.commit()
        except Exception:
            db.rollback()
            raise


def _create_initial_schema(db):
    db.execute(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE TABLE demo_documents (
            id INTEGER PRIMARY KEY,
            title TEXT NOT NULL,
            content TEXT NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE TABLE security_events (
            id INTEGER PRIMARY KEY,
            event_type TEXT NOT NULL,
            occurred_at TEXT NOT NULL,
            risk_level TEXT NOT NULL CHECK (risk_level IN ('low', 'medium', 'high')),
            detection_reason TEXT NOT NULL,
            action_taken TEXT NOT NULL,
            request_summary TEXT NOT NULL
        )
        """
    )
    db.execute(
        "CREATE INDEX idx_security_events_occurred ON security_events(occurred_at)"
    )


def _create_tenant_schema(db):
    db.execute(
        """
        CREATE TABLE organizations (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 80),
            created_at TEXT NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE TABLE memberships (
            id INTEGER PRIMARY KEY,
            organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'viewer')),
            audience TEXT NOT NULL DEFAULT 'small_business'
                CHECK (audience IN ('small_business', 'developer')),
            created_at TEXT NOT NULL,
            UNIQUE (organization_id, user_id)
        )
        """
    )

    event_columns = {
        row["name"] for row in db.execute("PRAGMA table_info(security_events)")
    }
    if "organization_id" not in event_columns:
        db.execute(
            "ALTER TABLE security_events ADD COLUMN organization_id INTEGER "
            "REFERENCES organizations(id) ON DELETE SET NULL"
        )

    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    db.execute(
        "INSERT INTO organizations (name, created_at) VALUES (?, ?)",
        ("Demo Workspace", now),
    )
    organization_id = db.execute(
        "SELECT id FROM organizations WHERE name = ? ORDER BY id LIMIT 1",
        ("Demo Workspace",),
    ).fetchone()["id"]
    db.execute(
        """
        INSERT INTO memberships (organization_id, user_id, role, audience, created_at)
        SELECT ?, id,
               CASE username
                   WHEN 'demo' THEN 'owner'
                   WHEN 'analyst' THEN 'admin'
                   ELSE 'member'
               END,
               'small_business', ?
        FROM users
        """,
        (organization_id, now),
    )
    db.execute(
        "UPDATE security_events SET organization_id = ? WHERE organization_id IS NULL",
        (organization_id,),
    )
    db.execute(
        "CREATE INDEX idx_security_events_org_time "
        "ON security_events(organization_id, occurred_at)"
    )
    db.execute(
        "CREATE INDEX idx_memberships_user_org "
        "ON memberships(user_id, organization_id)"
    )


def _create_event_finding_schema(db):
    event_columns = {
        row["name"] for row in db.execute("PRAGMA table_info(security_events)")
    }
    if "source" not in event_columns:
        db.execute(
            "ALTER TABLE security_events ADD COLUMN source TEXT NOT NULL "
            "DEFAULT 'flask_app'"
        )
    if "rule_version" not in event_columns:
        db.execute("ALTER TABLE security_events ADD COLUMN rule_version TEXT")
    if "provenance" not in event_columns:
        db.execute(
            "ALTER TABLE security_events ADD COLUMN provenance TEXT NOT NULL "
            "DEFAULT '{}'"
        )

    db.execute(
        "CREATE UNIQUE INDEX idx_security_events_id_org "
        "ON security_events(id, organization_id)"
    )
    db.execute(
        """
        CREATE TABLE findings (
            id INTEGER PRIMARY KEY,
            public_id TEXT NOT NULL UNIQUE,
            organization_id INTEGER NOT NULL
                REFERENCES organizations(id) ON DELETE CASCADE,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
            detection_source TEXT NOT NULL,
            detection_explanation TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'open'
                CHECK (status IN ('open', 'acknowledged', 'resolved')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE (organization_id, fingerprint),
            UNIQUE (id, organization_id)
        )
        """
    )
    db.execute(
        """
        CREATE TABLE finding_evidence (
            finding_id INTEGER NOT NULL,
            event_id INTEGER NOT NULL,
            organization_id INTEGER NOT NULL,
            linked_at TEXT NOT NULL,
            PRIMARY KEY (finding_id, event_id),
            FOREIGN KEY (finding_id, organization_id)
                REFERENCES findings(id, organization_id) ON DELETE CASCADE,
            FOREIGN KEY (event_id, organization_id)
                REFERENCES security_events(id, organization_id) ON DELETE RESTRICT
        )
        """
    )
    db.execute(
        """
        CREATE TABLE finding_status_history (
            id INTEGER PRIMARY KEY,
            finding_id INTEGER NOT NULL
                REFERENCES findings(id) ON DELETE CASCADE,
            actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            from_status TEXT CHECK (
                from_status IS NULL OR from_status IN ('open', 'acknowledged', 'resolved')
            ),
            to_status TEXT NOT NULL
                CHECK (to_status IN ('open', 'acknowledged', 'resolved')),
            changed_at TEXT NOT NULL
        )
        """
    )
    db.execute(
        "CREATE INDEX idx_findings_org_status_updated "
        "ON findings(organization_id, status, updated_at)"
    )
    db.execute(
        "CREATE INDEX idx_finding_evidence_event ON finding_evidence(event_id)"
    )


def _create_api_ingestion_schema(db):
    db.execute(
        """
        CREATE TABLE api_credentials (
            id INTEGER PRIMARY KEY,
            public_id TEXT NOT NULL UNIQUE,
            organization_id INTEGER NOT NULL
                REFERENCES organizations(id) ON DELETE CASCADE,
            created_by_user_id INTEGER NOT NULL
                REFERENCES users(id) ON DELETE CASCADE,
            name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 80),
            token_prefix TEXT NOT NULL UNIQUE,
            token_hash TEXT NOT NULL UNIQUE,
            scopes TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            revoked_at TEXT,
            UNIQUE (id, organization_id)
        )
        """
    )
    db.execute(
        """
        CREATE TABLE event_ingestion_idempotency (
            id INTEGER PRIMARY KEY,
            credential_id INTEGER NOT NULL,
            organization_id INTEGER NOT NULL,
            key_hash TEXT NOT NULL,
            payload_hash TEXT NOT NULL,
            event_id INTEGER,
            created_at TEXT NOT NULL,
            UNIQUE (credential_id, key_hash),
            FOREIGN KEY (credential_id, organization_id)
                REFERENCES api_credentials(id, organization_id) ON DELETE CASCADE,
            FOREIGN KEY (event_id, organization_id)
                REFERENCES security_events(id, organization_id) ON DELETE RESTRICT
        )
        """
    )
    db.execute(
        "CREATE INDEX idx_api_credentials_org ON api_credentials(organization_id, revoked_at)"
    )


def _create_integration_management_schema(db):
    db.execute(
        """
        CREATE TABLE integrations (
            id INTEGER PRIMARY KEY,
            public_id TEXT NOT NULL UNIQUE,
            organization_id INTEGER NOT NULL
                REFERENCES organizations(id) ON DELETE CASCADE,
            credential_id INTEGER NOT NULL UNIQUE,
            integration_type TEXT NOT NULL
                CHECK (integration_type IN ('python_sdk')),
            name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 80),
            created_at TEXT NOT NULL,
            FOREIGN KEY (credential_id, organization_id)
                REFERENCES api_credentials(id, organization_id) ON DELETE CASCADE
        )
        """
    )
    credentials = db.execute(
        """
        SELECT id, organization_id, name, created_at
        FROM api_credentials ORDER BY id
        """
    ).fetchall()
    db.executemany(
        """
        INSERT INTO integrations
            (public_id, organization_id, credential_id, integration_type, name, created_at)
        VALUES (?, ?, ?, 'python_sdk', ?, ?)
        """,
        (
            (
                str(uuid.uuid4()),
                credential["organization_id"],
                credential["id"],
                credential["name"],
                credential["created_at"],
            )
            for credential in credentials
        ),
    )
    db.execute(
        "CREATE INDEX idx_integrations_org_created "
        "ON integrations(organization_id, created_at)"
    )


def _expand_supported_integration_types(db):
    db.execute("DROP INDEX idx_integrations_org_created")
    db.execute(
        """
        CREATE TABLE integrations_expanded (
            id INTEGER PRIMARY KEY,
            public_id TEXT NOT NULL UNIQUE,
            organization_id INTEGER NOT NULL
                REFERENCES organizations(id) ON DELETE CASCADE,
            credential_id INTEGER NOT NULL UNIQUE,
            integration_type TEXT NOT NULL
                CHECK (integration_type IN (
                    'python_sdk', 'fastapi', 'node_express', 'nextjs'
                )),
            name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 80),
            created_at TEXT NOT NULL,
            FOREIGN KEY (credential_id, organization_id)
                REFERENCES api_credentials(id, organization_id) ON DELETE CASCADE
        )
        """
    )
    db.execute(
        """
        INSERT INTO integrations_expanded
            (id, public_id, organization_id, credential_id,
             integration_type, name, created_at)
        SELECT id, public_id, organization_id, credential_id,
               integration_type, name, created_at
        FROM integrations
        """
    )
    db.execute("DROP TABLE integrations")
    db.execute("ALTER TABLE integrations_expanded RENAME TO integrations")
    db.execute(
        "CREATE INDEX idx_integrations_org_created "
        "ON integrations(organization_id, created_at)"
    )


def _create_identity_management_schema(db):
    user_columns = {
        row["name"] for row in db.execute("PRAGMA table_info(users)")
    }
    if "email" not in user_columns:
        db.execute("ALTER TABLE users ADD COLUMN email TEXT")
    if "session_version" not in user_columns:
        db.execute(
            "ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0"
        )
    if "disabled_at" not in user_columns:
        db.execute("ALTER TABLE users ADD COLUMN disabled_at TEXT")
    db.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique "
        "ON users(lower(email)) WHERE email IS NOT NULL AND email <> ''"
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS invitations (
            id INTEGER PRIMARY KEY,
            organization_id INTEGER NOT NULL
                REFERENCES organizations(id) ON DELETE CASCADE,
            invited_by_user_id INTEGER NOT NULL REFERENCES users(id),
            email TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('admin', 'member', 'viewer')),
            token_hash TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending', 'accepted', 'revoked', 'expired')),
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            accepted_at TEXT
        )
        """
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_invitations_org_status "
        "ON invitations(organization_id, status, created_at)"
    )
    db.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_invitations_pending_email "
        "ON invitations(lower(email)) WHERE status = 'pending'"
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS password_reset_tokens (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            token_hash TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used_at TEXT
        )
        """
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_password_reset_user_created "
        "ON password_reset_tokens(user_id, created_at)"
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS workspace_audit_log (
            id INTEGER PRIMARY KEY,
            organization_id INTEGER NOT NULL
                REFERENCES organizations(id) ON DELETE RESTRICT,
            actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            subject_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            action TEXT NOT NULL,
            details TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        )
        """
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_workspace_audit_org_created "
        "ON workspace_audit_log(organization_id, created_at)"
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS system_state (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """
    )
    db.execute(
        """
        INSERT OR IGNORE INTO system_state (key, value)
        SELECT 'initial_owner_provisioned',
               CASE WHEN EXISTS (
                   SELECT 1 FROM memberships WHERE role = 'owner'
               ) THEN '1' ELSE '0' END
        """
    )



def _has_legacy_schema(db):
    required_columns = {
        "users": {"id", "username", "password_hash"},
        "demo_documents": {"id", "title", "content"},
        "security_events": {
            "id",
            "event_type",
            "occurred_at",
            "risk_level",
            "detection_reason",
            "action_taken",
            "request_summary",
        },
    }
    tables = {
        row["name"]
        for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
    }
    present = tables.intersection(required_columns)
    if not present:
        return False
    if present != set(required_columns):
        raise RuntimeError(
            "Unversioned database has an incomplete legacy schema; "
            "back it up and resolve the schema before migrating."
        )
    for table, expected_columns in required_columns.items():
        actual_columns = {
            row["name"] for row in db.execute(f"PRAGMA table_info({table})")
        }
        if not expected_columns.issubset(actual_columns):
            raise RuntimeError(
                f"Unversioned database table {table!r} has an incompatible schema."
            )
    return True


def _record_legacy_baseline(db):
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
            (
                1,
                "initial_schema",
                datetime.now(timezone.utc).isoformat(timespec="seconds"),
            ),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise


MIGRATIONS = {
    1: ("initial_schema", _create_initial_schema),
    2: ("organization_memberships", _create_tenant_schema),
    3: ("security_event_pipeline_and_findings", _create_event_finding_schema),
    4: ("workspace_api_credentials_and_ingestion_idempotency", _create_api_ingestion_schema),
    5: ("workspace_integrations_and_event_history", _create_integration_management_schema),
    6: ("expand_supported_integration_types", _expand_supported_integration_types),
    7: ("secure_customer_identity_management", _create_identity_management_schema),
}
