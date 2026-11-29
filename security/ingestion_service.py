import hashlib
import json
import re
from datetime import datetime

from repositories import get_membership
from security.event_service import (
    EVENT_ACTIONS,
    EVENT_TYPE_PATTERN,
    RISK_LEVELS,
    IdempotencyConflictError,
    record_event,
)


MAX_IDEMPOTENCY_KEY_LENGTH = 128
IDEMPOTENCY_KEY_PATTERN = re.compile(r"^[A-Za-z0-9._~-]{8,128}$")
ALLOWED_EVENT_FIELDS = frozenset(
    {"event_type", "risk_level", "action_taken", "occurred_at", "metadata"}
)
REQUIRED_EVENT_FIELDS = frozenset({"event_type", "risk_level", "action_taken"})
ALLOWED_METADATA_FIELDS = frozenset(
    {"method", "route", "status", "parameter_count"}
)
HTTP_METHODS = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}
)
ROUTE_LABEL_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,127}$")


class IngestionValidationError(ValueError):
    pass


class IngestionAuthorizationError(ValueError):
    pass


def _validate_metadata(metadata):
    if not isinstance(metadata, dict):
        raise IngestionValidationError("metadata must be an object.")
    if set(metadata) - ALLOWED_METADATA_FIELDS:
        raise IngestionValidationError("metadata contains unsupported fields.")

    safe_metadata = dict(metadata)
    if "method" in safe_metadata and (
        not isinstance(safe_metadata["method"], str)
        or safe_metadata["method"] not in HTTP_METHODS
    ):
        raise IngestionValidationError("metadata.method is invalid.")
    if "route" in safe_metadata and (
        not isinstance(safe_metadata["route"], str)
        or not ROUTE_LABEL_PATTERN.fullmatch(safe_metadata["route"])
    ):
        raise IngestionValidationError(
            "metadata.route must be a route label, not a URL or request path."
        )
    for key, minimum, maximum in (
        ("status", 100, 599),
        ("parameter_count", 0, 1000),
    ):
        if key in safe_metadata and (
            isinstance(safe_metadata[key], bool)
            or not isinstance(safe_metadata[key], int)
            or not minimum <= safe_metadata[key] <= maximum
        ):
            raise IngestionValidationError(f"metadata.{key} is invalid.")
    return safe_metadata


def normalize_external_event(payload):
    if not isinstance(payload, dict):
        raise IngestionValidationError("Request JSON must be an object.")
    if set(payload) - ALLOWED_EVENT_FIELDS:
        raise IngestionValidationError("Event contains unsupported fields.")
    if not REQUIRED_EVENT_FIELDS.issubset(payload):
        raise IngestionValidationError("Event is missing required fields.")

    event_type = payload["event_type"]
    if (
        not isinstance(event_type, str)
        or not EVENT_TYPE_PATTERN.fullmatch(event_type)
    ):
        raise IngestionValidationError("event_type is invalid.")
    risk_level = payload["risk_level"]
    if not isinstance(risk_level, str) or risk_level not in RISK_LEVELS:
        raise IngestionValidationError("risk_level is invalid.")
    action_taken = payload["action_taken"]
    if not isinstance(action_taken, str) or action_taken not in EVENT_ACTIONS:
        raise IngestionValidationError("action_taken is invalid.")

    occurred_at = payload.get("occurred_at")
    if occurred_at is not None:
        if not isinstance(occurred_at, str):
            raise IngestionValidationError("occurred_at must be an ISO-8601 string.")
        try:
            parsed_timestamp = datetime.fromisoformat(occurred_at)
        except ValueError as error:
            raise IngestionValidationError(
                "occurred_at must be an ISO-8601 string."
            ) from error
        if parsed_timestamp.tzinfo is None or parsed_timestamp.utcoffset() is None:
            raise IngestionValidationError("occurred_at must include a timezone.")

    metadata = _validate_metadata(payload.get("metadata", {}))
    return {
        "event_type": event_type,
        "risk_level": risk_level,
        "action_taken": action_taken,
        "occurred_at": occurred_at,
        "metadata": metadata,
    }


def ingest_external_event(db, credential, payload, idempotency_key):
    if (
        not isinstance(idempotency_key, str)
        or len(idempotency_key) > MAX_IDEMPOTENCY_KEY_LENGTH
        or not IDEMPOTENCY_KEY_PATTERN.fullmatch(idempotency_key)
    ):
        raise IngestionValidationError(
            "Idempotency-Key must be 8-128 URL-safe characters."
        )
    event = normalize_external_event(payload)
    membership = get_membership(
        db, credential["created_by_user_id"], credential["organization_id"]
    )
    if membership is None:
        raise IngestionAuthorizationError(
            "Credential is no longer associated with an active workspace member."
        )

    canonical_payload = json.dumps(
        event, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
    )
    test_event = event["event_type"] == "integration_test"
    idempotency = {
        "credential_id": credential["id"],
        "key_hash": hashlib.sha256(idempotency_key.encode("ascii")).hexdigest(),
        "payload_hash": hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest(),
    }
    return record_event(
        db,
        event_type=event["event_type"],
        risk_level=event["risk_level"],
        detection_reason=(
            "Integration verification test event received; it does not represent "
            "a security finding."
            if test_event
            else (
                "External application reported "
                f"{event['event_type'].replace('_', ' ')}; raw request data was not sent."
            )
        ),
        action_taken=event["action_taken"],
        metadata=event["metadata"],
        membership=membership,
        user_id=credential["created_by_user_id"],
        occurred_at=event["occurred_at"],
        source="external_integration",
        provenance={"component": "api_ingestion", "test_event": test_event},
        idempotency=idempotency,
    )


__all__ = [
    "IngestionAuthorizationError",
    "IngestionValidationError",
    "IdempotencyConflictError",
    "ingest_external_event",
    "normalize_external_event",
]
