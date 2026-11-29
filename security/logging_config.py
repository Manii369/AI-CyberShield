import json
import logging
import re
from datetime import datetime, timezone

from flask import g, has_request_context, request
from flask.logging import default_handler


_SECRET_ASSIGNMENT = re.compile(
    r"""(?ix)
    (["']?(?:authorization|api[-_ ]?token|access[-_ ]?token|session[-_ ]?token|
    csrf[-_ ]?token|token|password|secret(?:[-_ ]?key)?|smtp[-_ ]?password|
    redis[-_ ]?url|cybershield_[a-z0-9_]*(?:token|secret|password|key|url))
    ["']?\s*[:=]\s*["']?)(?:bearer\s+)?([^"' \t\r\n,;}]+)
    """
)
_BEARER_TOKEN = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]+=*")
_CYBERSHIELD_TOKEN = re.compile(r"\bcs_(?:live|test)_[A-Za-z0-9._-]{8,}")
_REDIS_URL = re.compile(r"(?i)\brediss?://[^@\s]+@")


def redact_secrets(value):
    value = _SECRET_ASSIGNMENT.sub(r"\1[REDACTED]", value)
    value = _BEARER_TOKEN.sub("Bearer [REDACTED]", value)
    value = _CYBERSHIELD_TOKEN.sub("[REDACTED_TOKEN]", value)
    return _REDIS_URL.sub("redis://[REDACTED]@", value)


class JsonLogFormatter(logging.Formatter):
    def format(self, record):
        message = redact_secrets(record.getMessage())
        payload = {
            "timestamp": datetime.fromtimestamp(
                record.created, timezone.utc
            ).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": message,
        }
        if has_request_context():
            payload.update(
                {
                    "request_id": getattr(g, "request_id", None),
                    "method": request.method,
                    "path": request.path,
                }
            )
        if record.exc_info:
            payload["exception"] = redact_secrets(
                self.formatException(record.exc_info)
            )
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=True)


def configure_app_logging(app):
    logger = app.logger
    logger.removeHandler(default_handler)
    if not any(getattr(handler, "_cybershield_json", False) for handler in logger.handlers):
        handler = logging.StreamHandler()
        handler.setFormatter(JsonLogFormatter())
        handler._cybershield_json = True
        logger.addHandler(handler)
    logger.setLevel(app.config["LOG_LEVEL"])
    logger.propagate = False
