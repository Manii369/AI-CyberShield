import hashlib
import hmac
import json
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from repositories import create_api_credential, get_api_credential_by_prefix


TOKEN_PATTERN = re.compile(r"^cs_live_([0-9a-f]{12})\.([A-Za-z0-9_-]{43})$")
BEARER_PATTERN = re.compile(r"(?i)^Bearer ([^\s]+)$")
SUPPORTED_SCOPES = frozenset({"events:write"})
SUPPORTED_INTEGRATION_TYPES = frozenset(
    {"python_sdk", "fastapi", "node_express", "nextjs"}
)
MAX_EXPIRY_DAYS = 365


class CredentialError(Exception):
    def __init__(self, code, status_code):
        self.code = code
        self.status_code = status_code
        super().__init__(code)


def issue_api_credential(
    db,
    *,
    organization_id,
    user_id,
    name,
    expires_in_days,
    integration_type="python_sdk",
):
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 80:
        raise ValueError("Credential name must be between 1 and 80 characters.")
    if (
        isinstance(expires_in_days, bool)
        or not isinstance(expires_in_days, int)
        or not 1 <= expires_in_days <= MAX_EXPIRY_DAYS
    ):
        raise ValueError(f"Expiry must be between 1 and {MAX_EXPIRY_DAYS} days.")
    if (
        not isinstance(integration_type, str)
        or integration_type not in SUPPORTED_INTEGRATION_TYPES
    ):
        raise ValueError("Integration type is not supported.")

    now = datetime.now(timezone.utc)
    created_at = now.isoformat(timespec="seconds")
    expires_at = (now + timedelta(days=expires_in_days)).isoformat(
        timespec="seconds"
    )
    token_prefix = secrets.token_hex(6)
    token_secret = secrets.token_urlsafe(32)
    token = f"cs_live_{token_prefix}.{token_secret}"
    public_id = str(uuid.uuid4())
    integration_public_id = str(uuid.uuid4())
    scopes = json.dumps(["events:write"], separators=(",", ":"))
    create_api_credential(
        db,
        public_id=public_id,
        organization_id=organization_id,
        created_by_user_id=user_id,
        name=name.strip(),
        token_prefix=token_prefix,
        token_hash=hashlib.sha256(token_secret.encode("ascii")).hexdigest(),
        scopes=scopes,
        created_at=created_at,
        expires_at=expires_at,
        integration_public_id=integration_public_id,
        integration_type=integration_type,
    )
    return {
        "public_id": public_id,
        "integration_public_id": integration_public_id,
        "integration_type": integration_type,
        "name": name.strip(),
        "token_prefix": token_prefix,
        "scopes": scopes,
        "created_at": created_at,
        "expires_at": expires_at,
        "revoked_at": None,
    }, token


def authenticate_bearer_credential(db, authorization_header, required_scope):
    if not isinstance(authorization_header, str):
        raise CredentialError("invalid_token", 401)
    match = BEARER_PATTERN.fullmatch(authorization_header.strip())
    if match is None:
        raise CredentialError("invalid_token", 401)
    token_match = TOKEN_PATTERN.fullmatch(match.group(1))
    if token_match is None:
        raise CredentialError("invalid_token", 401)

    token_prefix, token_secret = token_match.groups()
    credential = get_api_credential_by_prefix(db, token_prefix)
    if credential is None:
        raise CredentialError("invalid_token", 401)
    expected_hash = hashlib.sha256(token_secret.encode("ascii")).hexdigest()
    if not hmac.compare_digest(credential["token_hash"], expected_hash):
        raise CredentialError("invalid_token", 401)
    if credential["revoked_at"] is not None:
        raise CredentialError("invalid_token", 401)
    try:
        expires_at = datetime.fromisoformat(credential["expires_at"])
    except (TypeError, ValueError):
        raise CredentialError("invalid_token", 401) from None
    if expires_at.tzinfo is None or expires_at <= datetime.now(timezone.utc):
        raise CredentialError("invalid_token", 401)
    try:
        scopes = json.loads(credential["scopes"])
    except (TypeError, json.JSONDecodeError):
        raise CredentialError("invalid_token", 401) from None
    if (
        not isinstance(scopes, list)
        or any(
            not isinstance(scope, str) or scope not in SUPPORTED_SCOPES
            for scope in scopes
        )
    ):
        raise CredentialError("invalid_token", 401)
    if required_scope not in scopes:
        raise CredentialError("insufficient_scope", 403)
    return credential
