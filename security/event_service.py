import hashlib
import hmac
import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from repositories import get_membership
from security.detection import RULE_VERSION


EVENT_TYPE_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
RISK_LEVELS = frozenset({"low", "medium", "high"})
EVENT_SOURCES = frozenset(
    {"flask_app", "deterministic_rules", "ml_advisory", "external_integration"}
)
EVENT_ACTIONS = frozenset({"allowed", "blocked", "rejected"})
FINDING_EVENT_TYPES = frozenset({"sql_injection_attempt", "xss_attempt"})
MAX_METADATA_BYTES = 4096
MAX_PROVENANCE_BYTES = 1024
MAX_JSON_DEPTH = 8
MAX_JSON_ITEMS = 256

_REDACTED = "[REDACTED]"
_SENSITIVE_KEY_PARTS = (
    "password",
    "passwd",
    "cookie",
    "token",
    "secret",
    "authorization",
    "csrf",
    "session",
    "credential",
    "apikey",
    "username",
    "email",
    "phone",
    "organizationid",
    "workspaceid",
    "tenantid",
    "orgid",
    "eventtype",
    "risklevel",
    "actiontaken",
    "detectionsource",
    "ruleversion",
    "provenance",
    "fingerprint",
)
_SENSITIVE_VALUE_PATTERN = re.compile(
    r"(?i)\b(password|passwd|cookie|set-cookie|authorization|access[_-]?token|"
    r"refresh[_-]?token|csrf[_-]?token|secret|api[_-]?key)\b"
    r"(\s*[:=]\s*)(?:Bearer\s+[A-Za-z0-9._~+/-]+=*|"
    r"\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_BEARER_PATTERN = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")


@dataclass(frozen=True)
class RecordedEvent:
    event_id: int
    organization_id: int | None
    finding_id: int | None
    duplicate: bool = False


class IdempotencyConflictError(ValueError):
    pass


def _sanitize(value, depth=0, count=None):
    if count is None:
        count = [0]
    count[0] += 1
    if count[0] > MAX_JSON_ITEMS or depth > MAX_JSON_DEPTH:
        raise ValueError("Event metadata exceeds structural limits.")
    if isinstance(value, dict):
        sanitized = {}
        for key, child in value.items():
            if not isinstance(key, str):
                raise ValueError("Event metadata keys must be strings.")
            if any(part in re.sub(r"[^a-z0-9]", "", key.lower()) for part in _SENSITIVE_KEY_PARTS):
                sanitized[key[:80]] = _REDACTED
            else:
                sanitized[key[:80]] = _sanitize(child, depth + 1, count)
        return sanitized
    if isinstance(value, (list, tuple)):
        return [_sanitize(child, depth + 1, count) for child in value]
    if isinstance(value, str):
        redacted = _SENSITIVE_VALUE_PATTERN.sub(
            lambda match: f"{match.group(1)}{match.group(2)}{_REDACTED}",
            value,
        )
        return _BEARER_PATTERN.sub(f"Bearer {_REDACTED}", redacted)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    raise ValueError("Event metadata contains an unsupported value.")


def _serialize_payload(value, max_bytes, label):
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be an object.")
    sanitized = _sanitize(value)
    try:
        serialized = json.dumps(
            sanitized,
            ensure_ascii=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as error:
        raise ValueError(f"{label} must contain valid JSON values.") from error
    if len(serialized.encode("utf-8")) > max_bytes:
        raise ValueError(f"{label} exceeds the {max_bytes}-byte limit.")
    return serialized


def _normalize_timestamp(value):
    if value is None:
        timestamp = datetime.now(timezone.utc)
    elif isinstance(value, datetime):
        timestamp = value
    elif isinstance(value, str):
        try:
            timestamp = datetime.fromisoformat(value)
        except ValueError as error:
            raise ValueError("Event timestamp must be ISO-8601.") from error
    else:
        raise ValueError("Event timestamp must be ISO-8601.")
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("Event timestamp must include a timezone.")
    return timestamp.astimezone(timezone.utc).isoformat(timespec="seconds")


def record_event(
    db,
    *,
    event_type,
    risk_level,
    detection_reason,
    action_taken,
    metadata,
    membership=None,
    user_id=None,
    occurred_at=None,
    source="flask_app",
    rule_version=None,
    provenance=None,
    idempotency=None,
):
    if not isinstance(event_type, str) or not EVENT_TYPE_PATTERN.fullmatch(event_type):
        raise ValueError("Event type is invalid.")
    if not isinstance(risk_level, str) or risk_level not in RISK_LEVELS:
        raise ValueError("Event risk level is invalid.")
    if not isinstance(action_taken, str) or action_taken not in EVENT_ACTIONS:
        raise ValueError("Event action is invalid.")
    if not isinstance(detection_reason, str) or not detection_reason.strip():
        raise ValueError("Event detection reason is required.")
    detection_reason = _sanitize(detection_reason)
    if len(detection_reason) > 240:
        raise ValueError("Event detection reason exceeds the 240-character limit.")
    if not isinstance(source, str) or source not in EVENT_SOURCES:
        raise ValueError("Event source is invalid.")
    if source == "deterministic_rules":
        if rule_version != RULE_VERSION:
            raise ValueError("Deterministic events require the current rule version.")
    elif rule_version is not None:
        raise ValueError("Rule versions are only valid for deterministic events.")
    if idempotency is not None and (
        not isinstance(idempotency, dict)
        or set(idempotency) != {"credential_id", "key_hash", "payload_hash"}
        or not isinstance(idempotency["credential_id"], int)
        or isinstance(idempotency["credential_id"], bool)
        or any(
            not isinstance(idempotency[key], str)
            or not re.fullmatch(r"[a-f0-9]{64}", idempotency[key])
            for key in ("key_hash", "payload_hash")
        )
    ):
        raise ValueError("Event idempotency data is invalid.")

    timestamp = _normalize_timestamp(occurred_at)
    metadata_json = _serialize_payload(metadata, MAX_METADATA_BYTES, "Event metadata")
    provenance_json = _serialize_payload(
        {} if provenance is None else provenance,
        MAX_PROVENANCE_BYTES,
        "Event provenance",
    )

    organization_id = None
    if membership is not None:
        if user_id is None:
            raise ValueError("A user identity is required for workspace attribution.")
        try:
            claimed_organization_id = membership["organization_id"]
        except (KeyError, TypeError) as error:
            raise ValueError("Workspace membership is invalid.") from error
        verified_membership = get_membership(db, user_id, claimed_organization_id)
        if verified_membership is None:
            raise ValueError("Workspace membership is not authorized.")
        organization_id = verified_membership["organization_id"]

    finding_fingerprint = None
    if (
        organization_id is not None
        and source in {"deterministic_rules", "external_integration"}
        and event_type in FINDING_EVENT_TYPES
    ):
        metadata_values = json.loads(metadata_json)
        route = metadata_values.get("path", metadata_values.get("route", ""))
        fingerprint_source = "\0".join(
            (
                str(organization_id),
                event_type,
                source,
                rule_version or "",
                str(route),
                detection_reason,
            )
        )
        finding_fingerprint = hashlib.sha256(
            fingerprint_source.encode("utf-8")
        ).hexdigest()

    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    finding_id = None
    with db:
        if idempotency is not None:
            idempotency_insert = db.execute(
                """
                INSERT OR IGNORE INTO event_ingestion_idempotency
                    (credential_id, organization_id, key_hash, payload_hash,
                     event_id, created_at)
                VALUES (?, ?, ?, ?, NULL, ?)
                """,
                (
                    idempotency["credential_id"],
                    organization_id,
                    idempotency["key_hash"],
                    idempotency["payload_hash"],
                    now,
                ),
            )
            if idempotency_insert.rowcount == 0:
                previous = db.execute(
                    """
                    SELECT payload_hash, event_id
                    FROM event_ingestion_idempotency
                    WHERE credential_id = ? AND key_hash = ?
                    """,
                    (idempotency["credential_id"], idempotency["key_hash"]),
                ).fetchone()
                if previous is None or previous["event_id"] is None:
                    raise RuntimeError("Event idempotency record is inconsistent.")
                if not hmac.compare_digest(
                    previous["payload_hash"], idempotency["payload_hash"]
                ):
                    raise IdempotencyConflictError(
                        "Idempotency key was already used for a different event."
                    )
                return RecordedEvent(
                    previous["event_id"], organization_id, None, duplicate=True
                )

        cursor = db.execute(
            """
            INSERT INTO security_events
                (event_type, occurred_at, risk_level, detection_reason, action_taken,
                 request_summary, organization_id, source, rule_version, provenance)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_type,
                timestamp,
                risk_level,
                detection_reason,
                action_taken,
                metadata_json,
                organization_id,
                source,
                rule_version,
                provenance_json,
            ),
        )
        event_id = cursor.lastrowid

        if finding_fingerprint is not None:
            public_id = str(uuid.uuid4())
            db.execute(
                """
                INSERT INTO findings
                    (public_id, organization_id, event_type, severity,
                     detection_source, detection_explanation, fingerprint,
                     status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)
                ON CONFLICT (organization_id, fingerprint) DO NOTHING
                """,
                (
                    public_id,
                    organization_id,
                    event_type,
                    risk_level,
                    source,
                    detection_reason,
                    finding_fingerprint,
                    now,
                    now,
                ),
            )
            finding = db.execute(
                """
                SELECT id FROM findings
                WHERE organization_id = ? AND fingerprint = ?
                """,
                (organization_id, finding_fingerprint),
            ).fetchone()
            finding_id = finding["id"]
            db.execute(
                """
                INSERT INTO finding_evidence (finding_id, event_id, organization_id, linked_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT (finding_id, event_id) DO NOTHING
                """,
                (finding_id, event_id, organization_id, now),
            )
            db.execute(
                "UPDATE findings SET updated_at = ? WHERE id = ? AND organization_id = ?",
                (now, finding_id, organization_id),
            )
            db.execute(
                """
                INSERT INTO finding_status_history
                    (finding_id, actor_user_id, from_status, to_status, changed_at)
                SELECT ?, ?, NULL, 'open', ?
                WHERE NOT EXISTS (
                    SELECT 1 FROM finding_status_history WHERE finding_id = ?
                )
                """,
                (finding_id, user_id, now, finding_id),
            )

        if idempotency is not None:
            db.execute(
                """
                UPDATE event_ingestion_idempotency SET event_id = ?
                WHERE credential_id = ? AND key_hash = ? AND organization_id = ?
                """,
                (
                    event_id,
                    idempotency["credential_id"],
                    idempotency["key_hash"],
                    organization_id,
                ),
            )

    return RecordedEvent(event_id, organization_id, finding_id)
