import math
import os
import secrets
from ipaddress import ip_network
from pathlib import Path
from urllib.parse import urlsplit


def _environment_bool(name, default):
    value = os.environ.get(name, default).strip().lower()
    if value not in {"true", "false"}:
        raise ValueError(f"{name} must be true or false.")
    return value == "true"


class Config:
    ENVIRONMENT = os.environ.get("CYBERSHIELD_ENV", "development").strip().lower()
    if ENVIRONMENT not in {"development", "test", "production"}:
        raise ValueError("CYBERSHIELD_ENV must be development, test, or production.")
    SECRET_KEY_CONFIGURED = bool(os.environ.get("CYBERSHIELD_SECRET_KEY"))
    SECRET_KEY = os.environ.get("CYBERSHIELD_SECRET_KEY") or secrets.token_hex(32)
    INSTANCE_DIR = Path(os.environ.get("CYBERSHIELD_INSTANCE_DIR", "instance"))
    DATABASE = os.environ.get(
        "CYBERSHIELD_DATABASE", str(INSTANCE_DIR / "cybershield.sqlite3")
    )
    ML_MODEL_PATH = os.environ.get(
        "CYBERSHIELD_MODEL_PATH", str(INSTANCE_DIR / "cybershield-model.joblib")
    )
    HOST = os.environ.get("CYBERSHIELD_HOST", "127.0.0.1")
    PORT = int(os.environ.get("CYBERSHIELD_PORT", "5000"))
    DEBUG = _environment_bool("CYBERSHIELD_DEBUG", "false")
    TRUSTED_HOSTS = [
        host.strip()
        for host in os.environ.get("CYBERSHIELD_TRUSTED_HOSTS", "").split(",")
        if host.strip()
    ] or None
    TRUSTED_PROXY_HOPS = int(os.environ.get("CYBERSHIELD_TRUSTED_PROXY_HOPS", "0"))
    TRUSTED_PROXY_CIDRS = [
        cidr.strip()
        for cidr in os.environ.get("CYBERSHIELD_TRUSTED_PROXY_CIDRS", "").split(",")
        if cidr.strip()
    ]
    LOG_LEVEL = os.environ.get("CYBERSHIELD_LOG_LEVEL", "INFO").strip().upper()
    SQLITE_BUSY_TIMEOUT_SECONDS = float(
        os.environ.get("CYBERSHIELD_SQLITE_BUSY_TIMEOUT_SECONDS", "5")
    )
    MAX_CONTENT_LENGTH = 16 * 1024
    RATE_LIMIT = int(os.environ.get("CYBERSHIELD_RATE_LIMIT", "120"))
    RATE_LIMIT_WINDOW = int(os.environ.get("CYBERSHIELD_RATE_WINDOW", "60"))
    INGEST_RATE_LIMIT = int(os.environ.get("CYBERSHIELD_INGEST_RATE_LIMIT", "60"))
    INGEST_RATE_WINDOW = int(os.environ.get("CYBERSHIELD_INGEST_RATE_WINDOW", "60"))
    INGEST_MAX_BODY_BYTES = 8 * 1024
    FAILED_LOGIN_LIMIT = int(os.environ.get("CYBERSHIELD_FAILED_LOGIN_LIMIT", "5"))
    FAILED_LOGIN_WINDOW = int(os.environ.get("CYBERSHIELD_FAILED_LOGIN_WINDOW", "300"))
    RATE_LIMIT_BACKEND = os.environ.get(
        "CYBERSHIELD_RATE_LIMIT_BACKEND", "memory"
    ).strip().lower()
    REDIS_URL = os.environ.get("CYBERSHIELD_REDIS_URL")
    REDIS_KEY_PREFIX = os.environ.get("CYBERSHIELD_REDIS_KEY_PREFIX", "ai-cybershield")
    REDIS_SOCKET_TIMEOUT = float(
        os.environ.get("CYBERSHIELD_REDIS_SOCKET_TIMEOUT", "1.0")
    )
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _environment_bool("CYBERSHIELD_COOKIE_SECURE", "false")
    DEMO_MODE = _environment_bool("CYBERSHIELD_DEMO_MODE", "false")
    EMAIL_PROVIDER = os.environ.get(
        "CYBERSHIELD_EMAIL_PROVIDER",
        "development_file" if DEMO_MODE else "none",
    ).strip().lower()
    EMAIL_FROM = os.environ.get("CYBERSHIELD_EMAIL_FROM", "")
    EMAIL_OUTBOX_DIR = os.environ.get(
        "CYBERSHIELD_EMAIL_OUTBOX_DIR", str(INSTANCE_DIR / "development-mail")
    )
    SMTP_HOST = os.environ.get("CYBERSHIELD_SMTP_HOST", "")
    SMTP_PORT = int(os.environ.get("CYBERSHIELD_SMTP_PORT", "587"))
    SMTP_USERNAME = os.environ.get("CYBERSHIELD_SMTP_USERNAME", "")
    SMTP_PASSWORD = os.environ.get("CYBERSHIELD_SMTP_PASSWORD", "")
    SMTP_USE_TLS = _environment_bool("CYBERSHIELD_SMTP_USE_TLS", "true")
    PUBLIC_BASE_URL = os.environ.get("CYBERSHIELD_PUBLIC_BASE_URL", "").rstrip("/")
    PASSWORD_RESET_RATE_LIMIT = int(
        os.environ.get("CYBERSHIELD_PASSWORD_RESET_RATE_LIMIT", "5")
    )
    PASSWORD_RESET_RATE_WINDOW = int(
        os.environ.get("CYBERSHIELD_PASSWORD_RESET_RATE_WINDOW", "300")
    )


def validate_production_config(config):
    if config["ENVIRONMENT"] != "production":
        return

    try:
        public_url = urlsplit(config.get("PUBLIC_BASE_URL") or "")
        valid_public_url = (
            public_url.scheme == "https"
            and bool(public_url.hostname)
            and not public_url.username
            and not public_url.password
            and not public_url.query
            and not public_url.fragment
        )
    except ValueError:
        valid_public_url = False

    try:
        proxy_cidrs = [
            ip_network(cidr, strict=False)
            for cidr in config.get("TRUSTED_PROXY_CIDRS", [])
        ]
        valid_proxy_cidrs = (
            config.get("TRUSTED_PROXY_HOPS", 0) == 0
            or bool(proxy_cidrs)
            and all(network.prefixlen > 0 for network in proxy_cidrs)
        )
    except ValueError:
        valid_proxy_cidrs = False

    requirements = (
        (config.get("SECRET_KEY_CONFIGURED"), "CYBERSHIELD_SECRET_KEY must be set."),
        (
            isinstance(config.get("SECRET_KEY"), str)
            and len(config["SECRET_KEY"]) >= 32,
            "CYBERSHIELD_SECRET_KEY must contain at least 32 characters.",
        ),
        (not config["DEBUG"], "Debug mode must be disabled in production."),
        (not config.get("DEMO_MODE", False), "Demo mode must be disabled in production."),
        (
            config["SESSION_COOKIE_SECURE"],
            "Secure session cookies must be enabled in production.",
        ),
        (
            bool(config.get("TRUSTED_HOSTS")),
            "CYBERSHIELD_TRUSTED_HOSTS must be set in production.",
        ),
        (
            "*" not in (config.get("TRUSTED_HOSTS") or []),
            "Wildcard trusted hosts are not allowed in production.",
        ),
        (
            config["RATE_LIMIT_BACKEND"] == "redis" and bool(config.get("REDIS_URL")),
            "A Redis rate-limit backend is required in production.",
        ),
        (
            config.get("EMAIL_PROVIDER") == "smtp"
            and bool(config.get("SMTP_HOST"))
            and bool(config.get("EMAIL_FROM"))
            and config.get("SMTP_USE_TLS") is True
            and 1 <= config.get("SMTP_PORT", 0) <= 65535,
            "Production requires a TLS-enabled SMTP provider and sender address.",
        ),
        (
            valid_public_url,
            "CYBERSHIELD_PUBLIC_BASE_URL must use HTTPS in production.",
        ),
        (
            config.get("TRUSTED_PROXY_HOPS", -1) >= 0,
            "CYBERSHIELD_TRUSTED_PROXY_HOPS cannot be negative.",
        ),
        (
            valid_proxy_cidrs,
            "Trusted proxy hops require valid CYBERSHIELD_TRUSTED_PROXY_CIDRS.",
        ),
        (
            config.get("LOG_LEVEL", "INFO") in {"INFO", "WARNING", "ERROR"},
            "Production log level must be INFO, WARNING, or ERROR.",
        ),
        (
            math.isfinite(config.get("SQLITE_BUSY_TIMEOUT_SECONDS", 5))
            and config.get("SQLITE_BUSY_TIMEOUT_SECONDS", 5) > 0,
            "CYBERSHIELD_SQLITE_BUSY_TIMEOUT_SECONDS must be positive.",
        ),
    )
    for valid, message in requirements:
        if not valid:
            raise RuntimeError(message)

    try:
        redis_url = urlsplit(config["REDIS_URL"])
        secure_redis_transport = (
            redis_url.scheme == "rediss"
            or (
                redis_url.scheme == "redis"
                and redis_url.hostname in {"localhost", "127.0.0.1", "::1"}
            )
        )
    except ValueError:
        secure_redis_transport = False
    if not secure_redis_transport:
        raise RuntimeError(
            "Production Redis must use TLS unless it is bound to loopback."
        )
