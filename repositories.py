import json
import sqlite3
from datetime import datetime, timezone


FINDING_STATUS_TRANSITIONS = {
    "open": frozenset({"acknowledged", "resolved"}),
    "acknowledged": frozenset({"open", "resolved"}),
    "resolved": frozenset({"open"}),
}


def list_organizations_for_user(db, user_id):
    return db.execute(
        """
        SELECT o.id AS organization_id, o.name AS organization_name,
               m.role, m.audience, m.created_at
        FROM memberships AS m
        JOIN organizations AS o ON o.id = m.organization_id
        WHERE m.user_id = ?
        ORDER BY m.created_at, o.id
        """,
        (user_id,),
    ).fetchall()


def get_membership(db, user_id, organization_id):
    return db.execute(
        """
        SELECT o.id AS organization_id, o.name AS organization_name,
               m.user_id, m.role, m.audience
        FROM memberships AS m
        JOIN organizations AS o ON o.id = m.organization_id
        WHERE m.user_id = ? AND m.organization_id = ?
        """,
        (user_id, organization_id),
    ).fetchone()


def list_organization_members(db, organization_id):
    return db.execute(
        """
        SELECT u.id AS user_id, u.username, m.role, m.audience, m.created_at
        FROM memberships AS m
        JOIN users AS u ON u.id = m.user_id
        WHERE m.organization_id = ?
        ORDER BY CASE m.role
            WHEN 'owner' THEN 0
            WHEN 'admin' THEN 1
            WHEN 'member' THEN 2
            ELSE 3
        END, u.username
        """,
        (organization_id,),
    ).fetchall()


def create_organization(db, name, user_id, audience):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with db:
        cursor = db.execute(
            "INSERT INTO organizations (name, created_at) VALUES (?, ?)",
            (name, now),
        )
        organization_id = cursor.lastrowid
        db.execute(
            """
            INSERT INTO memberships
                (organization_id, user_id, role, audience, created_at)
            VALUES (?, ?, 'owner', ?, ?)
            """,
            (organization_id, user_id, audience, now),
        )
        _write_workspace_audit(
            db, organization_id, user_id, user_id, "workspace_created", {}
        )
    return organization_id


def add_organization_member(
    db, organization_id, username, role, actor_user_id=None
):
    if role not in {"admin", "member", "viewer"}:
        return False
    user = db.execute(
        "SELECT id FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    if user is None:
        return False
    existing = db.execute(
        "SELECT 1 FROM memberships WHERE organization_id = ? AND user_id = ?",
        (organization_id, user["id"]),
    ).fetchone()
    if existing is not None:
        return False
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        with db:
            db.execute(
                """
                INSERT INTO memberships
                    (organization_id, user_id, role, audience, created_at)
                VALUES (?, ?, ?, 'small_business', ?)
                """,
                (organization_id, user["id"], role, now),
            )
            _write_workspace_audit(
                db,
                organization_id,
                actor_user_id,
                user["id"],
                "member_added",
                {"role": role},
            )
    except sqlite3.IntegrityError:
        return False
    return True


def _write_workspace_audit(
    db, organization_id, actor_user_id, subject_user_id, action, details
):
    db.execute(
        """
        INSERT INTO workspace_audit_log
            (organization_id, actor_user_id, subject_user_id, action, details, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            organization_id,
            actor_user_id,
            subject_user_id,
            action,
            json.dumps(details, sort_keys=True),
            datetime.now(timezone.utc).isoformat(timespec="seconds"),
        ),
    )


def write_workspace_audit(
    db, organization_id, actor_user_id, subject_user_id, action, details=None
):
    with db:
        _write_workspace_audit(
            db,
            organization_id,
            actor_user_id,
            subject_user_id,
            action,
            details or {},
        )


def update_organization_member_role(
    db, organization_id, user_id, role, actor_user_id
):
    if role not in {"admin", "member", "viewer"}:
        return False
    with db:
        member = db.execute(
            "SELECT role FROM memberships WHERE organization_id = ? AND user_id = ?",
            (organization_id, user_id),
        ).fetchone()
        if member is None or member["role"] == "owner":
            return False
        db.execute(
            "UPDATE memberships SET role = ? "
            "WHERE organization_id = ? AND user_id = ?",
            (role, organization_id, user_id),
        )
        _write_workspace_audit(
            db,
            organization_id,
            actor_user_id,
            user_id,
            "member_role_changed",
            {"role": role},
        )
    return True


def remove_organization_member(db, organization_id, user_id, actor_user_id):
    with db:
        member = db.execute(
            "SELECT role FROM memberships WHERE organization_id = ? AND user_id = ?",
            (organization_id, user_id),
        ).fetchone()
        if member is None or member["role"] == "owner":
            return False
        db.execute(
            "DELETE FROM memberships WHERE organization_id = ? AND user_id = ?",
            (organization_id, user_id),
        )
        _write_workspace_audit(
            db,
            organization_id,
            actor_user_id,
            user_id,
            "member_removed",
            {"role": member["role"]},
        )
    return True


def create_workspace_invitation(
    db,
    organization_id,
    invited_by_user_id,
    email,
    role,
    token_hash,
    created_at,
    expires_at,
):
    if role not in {"admin", "member", "viewer"}:
        raise ValueError("Unsupported invitation role.")
    with db:
        db.execute(
            "UPDATE invitations SET status = 'expired' "
            "WHERE status = 'pending' AND expires_at <= ?",
            (created_at,),
        )
        cursor = db.execute(
            """
            INSERT INTO invitations
                (organization_id, invited_by_user_id, email, role, token_hash,
                 status, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
            """,
            (
                organization_id,
                invited_by_user_id,
                email,
                role,
                token_hash,
                created_at,
                expires_at,
            ),
        )
        _write_workspace_audit(
            db,
            organization_id,
            invited_by_user_id,
            None,
            "invitation_created",
            {"role": role},
        )
        return cursor.lastrowid


def list_workspace_invitations(db, organization_id):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    db.execute(
        "UPDATE invitations SET status = 'expired' "
        "WHERE organization_id = ? AND status = 'pending' AND expires_at <= ?",
        (organization_id, now),
    )
    db.commit()
    return db.execute(
        """
        SELECT id, email, role, status, created_at, expires_at, accepted_at
        FROM invitations
        WHERE organization_id = ?
        ORDER BY created_at DESC, id DESC
        LIMIT 20
        """,
        (organization_id,),
    ).fetchall()


def list_workspace_audit(db, organization_id):
    return db.execute(
        """
        SELECT a.action, a.details, a.created_at,
               actor.username AS actor_username,
               subject.username AS subject_username
        FROM workspace_audit_log AS a
        LEFT JOIN users AS actor ON actor.id = a.actor_user_id
        LEFT JOIN users AS subject ON subject.id = a.subject_user_id
        WHERE a.organization_id = ?
        ORDER BY a.created_at DESC, a.id DESC
        LIMIT 20
        """,
        (organization_id,),
    ).fetchall()


def revoke_workspace_invitation(db, organization_id, invitation_id, actor_user_id):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with db:
        cursor = db.execute(
            """
            UPDATE invitations SET status = 'revoked'
            WHERE id = ? AND organization_id = ? AND status = 'pending'
            """,
            (invitation_id, organization_id),
        )
        if cursor.rowcount:
            _write_workspace_audit(
                db,
                organization_id,
                actor_user_id,
                None,
                "invitation_revoked",
                {},
            )
    return cursor.rowcount == 1


def accept_workspace_invitation(
    db, token_hash, username, password_hash, now
):
    db.execute("BEGIN IMMEDIATE")
    try:
        invitation = db.execute(
            """
            SELECT id, organization_id, email, role, expires_at
            FROM invitations
            WHERE token_hash = ? AND status = 'pending'
            """,
            (token_hash,),
        ).fetchone()
        if invitation is None or invitation["expires_at"] <= now:
            if invitation is not None:
                db.execute(
                    "UPDATE invitations SET status = 'expired' WHERE id = ?",
                    (invitation["id"],),
                )
            db.commit()
            return None
        cursor = db.execute(
            "INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)",
            (username, password_hash, invitation["email"]),
        )
        user_id = cursor.lastrowid
        db.execute(
            """
            INSERT INTO memberships
                (organization_id, user_id, role, audience, created_at)
            VALUES (?, ?, ?, 'small_business', ?)
            """,
            (invitation["organization_id"], user_id, invitation["role"], now),
        )
        db.execute(
            """
            UPDATE invitations
            SET status = 'accepted', accepted_at = ?
            WHERE id = ? AND status = 'pending'
            """,
            (now, invitation["id"]),
        )
        _write_workspace_audit(
            db,
            invitation["organization_id"],
            user_id,
            user_id,
            "invitation_accepted",
            {"role": invitation["role"]},
        )
        db.commit()
        return {
            "user_id": user_id,
            "organization_id": invitation["organization_id"],
        }
    except Exception:
        db.rollback()
        raise


def set_membership_audience(db, user_id, organization_id, audience):
    cursor = db.execute(
        """
        UPDATE memberships SET audience = ?
        WHERE user_id = ? AND organization_id = ?
        """,
        (audience, user_id, organization_id),
    )
    db.commit()
    return cursor.rowcount == 1


def create_api_credential(
    db,
    *,
    public_id,
    organization_id,
    created_by_user_id,
    name,
    token_prefix,
    token_hash,
    scopes,
    created_at,
    expires_at,
    integration_public_id,
    integration_type,
):
    with db:
        cursor = db.execute(
            """
            INSERT INTO api_credentials
                (public_id, organization_id, created_by_user_id, name,
                 token_prefix, token_hash, scopes, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                public_id,
                organization_id,
                created_by_user_id,
                name,
                token_prefix,
                token_hash,
                scopes,
                created_at,
                expires_at,
            ),
        )
        db.execute(
            """
            INSERT INTO integrations
                (public_id, organization_id, credential_id, integration_type, name, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                integration_public_id,
                organization_id,
                cursor.lastrowid,
                integration_type,
                name,
                created_at,
            ),
        )
        return cursor.lastrowid


def list_api_credentials(db, organization_id):
    return db.execute(
        """
        SELECT public_id, name, token_prefix, scopes, created_at, expires_at,
               revoked_at
        FROM api_credentials
        WHERE organization_id = ?
        ORDER BY created_at DESC, id DESC
        """,
        (organization_id,),
    ).fetchall()


def _integration_query():
    return """
        SELECT i.public_id, i.organization_id, i.integration_type, i.name,
               i.created_at, c.expires_at, c.revoked_at,
               (
                   SELECT MAX(ii.created_at)
                   FROM event_ingestion_idempotency AS ii
                   WHERE ii.credential_id = c.id
                     AND ii.organization_id = i.organization_id
                     AND ii.event_id IS NOT NULL
               ) AS last_event_received_at
        FROM integrations AS i
        JOIN api_credentials AS c
          ON c.id = i.credential_id
         AND c.organization_id = i.organization_id
    """


def _present_integration(row):
    integration = dict(row)
    if integration["revoked_at"] is not None:
        integration["status"] = "revoked"
    else:
        try:
            expires_at = datetime.fromisoformat(integration["expires_at"])
        except (TypeError, ValueError):
            integration["status"] = "invalid"
        else:
            if (
                expires_at.tzinfo is None
                or expires_at.utcoffset() is None
                or expires_at <= datetime.now(timezone.utc)
            ):
                integration["status"] = "expired"
            elif integration["last_event_received_at"] is None:
                integration["status"] = "pending"
            else:
                integration["status"] = "connected"
    integration.pop("revoked_at")
    return integration


def list_integrations(db, organization_id):
    rows = db.execute(
        _integration_query()
        + """
        WHERE i.organization_id = ?
        ORDER BY i.created_at DESC, i.id DESC
        """,
        (organization_id,),
    ).fetchall()
    return [_present_integration(row) for row in rows]


def get_integration(db, organization_id, public_id):
    row = db.execute(
        _integration_query()
        + """
        WHERE i.organization_id = ? AND i.public_id = ?
        """,
        (organization_id, public_id),
    ).fetchone()
    return _present_integration(row) if row is not None else None


def revoke_integration_credential(db, organization_id, public_id, revoked_at):
    cursor = db.execute(
        """
        UPDATE api_credentials SET revoked_at = ?
        WHERE organization_id = ?
          AND revoked_at IS NULL
          AND id = (
              SELECT credential_id FROM integrations
              WHERE organization_id = ? AND public_id = ?
          )
        """,
        (revoked_at, organization_id, organization_id, public_id),
    )
    db.commit()
    return cursor.rowcount == 1


def list_integration_events(db, organization_id, public_id, limit=50):
    rows = db.execute(
        """
        SELECT e.id, e.event_type, e.occurred_at, e.risk_level,
               e.action_taken, e.detection_reason, e.request_summary,
               ii.created_at AS received_at,
               CASE WHEN e.event_type = 'integration_test' THEN 1 ELSE 0 END
                   AS is_test
        FROM integrations AS i
        JOIN api_credentials AS c
          ON c.id = i.credential_id
         AND c.organization_id = i.organization_id
        JOIN event_ingestion_idempotency AS ii
          ON ii.credential_id = c.id
         AND ii.organization_id = i.organization_id
         AND ii.event_id IS NOT NULL
        JOIN security_events AS e
          ON e.id = ii.event_id
         AND e.organization_id = ii.organization_id
        WHERE i.organization_id = ? AND i.public_id = ?
        ORDER BY ii.created_at DESC, e.id DESC
        LIMIT ?
        """,
        (organization_id, public_id, limit),
    ).fetchall()
    safe_keys = {"method", "path", "route", "parameter_count", "status"}
    events = []
    for row in rows:
        event = dict(row)
        metadata = json.loads(event.pop("request_summary"))
        event["request_details"] = {
            key: metadata[key] for key in safe_keys if key in metadata
        }
        events.append(event)
    return events


def get_api_credential_by_prefix(db, token_prefix):
    return db.execute(
        """
        SELECT id, public_id, organization_id, created_by_user_id, token_hash,
               scopes, expires_at, revoked_at
        FROM api_credentials
        WHERE token_prefix = ?
        """,
        (token_prefix,),
    ).fetchone()


def revoke_api_credential(db, organization_id, public_id, revoked_at):
    cursor = db.execute(
        """
        UPDATE api_credentials SET revoked_at = ?
        WHERE organization_id = ? AND public_id = ? AND revoked_at IS NULL
        """,
        (revoked_at, organization_id, public_id),
    )
    db.commit()
    return cursor.rowcount == 1


def query_dashboard_data(db, organization_id):
    totals = db.execute(
        """
        SELECT COUNT(*) AS total,
               COALESCE(SUM(CASE WHEN risk_level != 'low' THEN 1 ELSE 0 END), 0)
                   AS suspicious,
               COALESCE(SUM(CASE WHEN action_taken IN ('blocked', 'rejected')
                                 THEN 1 ELSE 0 END), 0) AS blocked
        FROM security_events
        WHERE organization_id = ?
        """,
        (organization_id,),
    ).fetchone()
    risk_rows = db.execute(
        """
        SELECT risk_level, COUNT(*) AS count
        FROM security_events
        WHERE organization_id = ?
        GROUP BY risk_level
        """,
        (organization_id,),
    ).fetchall()
    risk_counts = {row["risk_level"]: row["count"] for row in risk_rows}
    events = db.execute(
        """
        SELECT e.event_type, e.occurred_at, e.risk_level, e.detection_reason,
               e.action_taken, e.source, e.rule_version,
               (
                   SELECT f.status
                   FROM finding_evidence AS fe
                   JOIN findings AS f
                     ON f.id = fe.finding_id
                    AND f.organization_id = fe.organization_id
                   WHERE fe.event_id = e.id
                     AND fe.organization_id = e.organization_id
                   LIMIT 1
               ) AS finding_status
        FROM security_events AS e
        WHERE e.organization_id = ?
        ORDER BY e.id DESC LIMIT 12
        """,
        (organization_id,),
    ).fetchall()
    event_list = [dict(event) for event in events]
    open_finding_counts = count_open_findings_by_severity(db, organization_id)
    return {
        "totals": {
            "total": totals["total"],
            "suspicious": totals["suspicious"],
            "blocked": totals["blocked"],
        },
        "risk_counts": {
            level: risk_counts.get(level, 0) for level in ("low", "medium", "high")
        },
        "events": event_list,
        "latest_event": event_list[0] if event_list else None,
        "open_findings": open_finding_counts,
    }


def count_open_findings_by_severity(db, organization_id):
    rows = db.execute(
        """
        SELECT severity, COUNT(*) AS count
        FROM findings
        WHERE organization_id = ? AND status = 'open'
        GROUP BY severity
        """,
        (organization_id,),
    ).fetchall()
    counts = {row["severity"]: row["count"] for row in rows}
    result = {level: counts.get(level, 0) for level in ("high", "medium", "low")}
    result["total"] = sum(result.values())
    return result


def list_findings(db, organization_id, status=None, severity=None):
    if status is not None and (
        not isinstance(status, str) or status not in {"open", "acknowledged", "resolved"}
    ):
        raise ValueError("Finding status filter is invalid.")
    if severity is not None and (
        not isinstance(severity, str) or severity not in {"low", "medium", "high"}
    ):
        raise ValueError("Finding severity filter is invalid.")
    conditions = ["f.organization_id = ?"]
    parameters = [organization_id]
    if status is not None:
        conditions.append("f.status = ?")
        parameters.append(status)
    if severity is not None:
        conditions.append("f.severity = ?")
        parameters.append(severity)
    rows = db.execute(
        f"""
        SELECT f.public_id, f.event_type, f.severity, f.detection_source,
               f.detection_explanation, f.status, f.created_at, f.updated_at,
               COUNT(fe.event_id) AS evidence_count,
               MAX(e.occurred_at) AS last_observed_at,
               MAX(e.rule_version) AS rule_version
        FROM findings AS f
        LEFT JOIN finding_evidence AS fe
            ON fe.finding_id = f.id AND fe.organization_id = f.organization_id
        LEFT JOIN security_events AS e
            ON e.id = fe.event_id AND e.organization_id = fe.organization_id
        WHERE {" AND ".join(conditions)}
        GROUP BY f.id
        ORDER BY CASE f.status
            WHEN 'open' THEN 0
            WHEN 'acknowledged' THEN 1
            ELSE 2
        END, f.updated_at DESC
        """,
        parameters,
    ).fetchall()
    return [dict(row) for row in rows]


def list_finding_evidence(db, organization_id, public_id):
    rows = db.execute(
        """
        SELECT e.id, e.occurred_at, e.event_type, e.risk_level, e.detection_reason,
               e.action_taken, e.source, e.rule_version, e.request_summary
        FROM findings AS f
        JOIN finding_evidence AS fe
            ON fe.finding_id = f.id AND fe.organization_id = f.organization_id
        JOIN security_events AS e
            ON e.id = fe.event_id AND e.organization_id = fe.organization_id
        WHERE f.organization_id = ? AND f.public_id = ?
        ORDER BY e.id DESC
        """,
        (organization_id, public_id),
    ).fetchall()
    safe_keys = {"method", "path", "parameter_count", "status"}
    evidence = []
    for row in rows:
        item = dict(row)
        metadata = json.loads(item.pop("request_summary"))
        item["request_details"] = {
            key: metadata[key] for key in safe_keys if key in metadata
        }
        evidence.append(item)
    return evidence


def list_finding_history(db, organization_id, public_id):
    return db.execute(
        """
        SELECT h.from_status, h.to_status, h.changed_at
        FROM finding_status_history AS h
        JOIN findings AS f ON f.id = h.finding_id
        WHERE f.organization_id = ? AND f.public_id = ?
        ORDER BY h.id
        """,
        (organization_id, public_id),
    ).fetchall()


def update_finding_status(db, organization_id, public_id, status, user_id):
    if not isinstance(status, str) or status not in FINDING_STATUS_TRANSITIONS:
        raise ValueError("Finding status is invalid.")
    with db:
        finding = db.execute(
            """
            SELECT id, status FROM findings
            WHERE organization_id = ? AND public_id = ?
            """,
            (organization_id, public_id),
        ).fetchone()
        if finding is None:
            return None
        current_status = finding["status"]
        if status == current_status:
            return dict(finding)
        if status not in FINDING_STATUS_TRANSITIONS[current_status]:
            raise ValueError(
                f"Finding cannot transition from {current_status} to {status}."
            )

        changed_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        cursor = db.execute(
            """
            UPDATE findings SET status = ?, updated_at = ?
            WHERE id = ? AND organization_id = ? AND status = ?
            """,
            (status, changed_at, finding["id"], organization_id, current_status),
        )
        if cursor.rowcount != 1:
            raise ValueError("Finding status changed concurrently.")
        db.execute(
            """
            INSERT INTO finding_status_history
                (finding_id, actor_user_id, from_status, to_status, changed_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (finding["id"], user_id, current_status, status, changed_at),
        )
    return {"id": finding["id"], "status": status}
