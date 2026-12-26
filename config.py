import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent
load_dotenv(PROJECT_ROOT / ".env")


def _flag(name, default):
    return os.environ.get(name, default).lower() == "true"


def _secret_key(instance_dir):
    """Use the configured key, or create one that survives restarts and is readable only by us."""
    configured = os.environ.get("CYBERSHIELD_SECRET_KEY")
    if configured:
        return configured
    path = instance_dir / "secret_key"
    try:
        instance_dir.mkdir(parents=True, exist_ok=True)
        try:
            handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            saved = path.read_text(encoding="ascii").strip()
            return saved if len(saved) >= 32 else secrets.token_hex(32)
        with os.fdopen(handle, "w", encoding="ascii") as output:
            key = secrets.token_hex(32)
            output.write(key)
        return key
    except (OSError, ValueError):
        return secrets.token_hex(32)


class Config:
    INSTANCE_DIR = Path(os.environ.get("CYBERSHIELD_INSTANCE_DIR", PROJECT_ROOT / "instance"))
    SECRET_KEY = _secret_key(INSTANCE_DIR)
    DATABASE = os.environ.get(
        "CYBERSHIELD_DATABASE", str(INSTANCE_DIR / "cybershield.sqlite3")
    )
    ML_MODEL_PATH = os.environ.get(
        "CYBERSHIELD_MODEL_PATH", str(INSTANCE_DIR / "cybershield-model.joblib")
    )
    ML_AUTO_TRAIN = True
    HOST = os.environ.get("CYBERSHIELD_HOST", "127.0.0.1")
    PORT = int(os.environ.get("CYBERSHIELD_PORT", "5000"))
    DEBUG = _flag("CYBERSHIELD_DEBUG", "false")
    MAX_CONTENT_LENGTH = 16 * 1024
    RATE_LIMIT = int(os.environ.get("CYBERSHIELD_RATE_LIMIT", "120"))
    RATE_LIMIT_WINDOW = int(os.environ.get("CYBERSHIELD_RATE_WINDOW", "60"))
    SCAN_LIMIT = int(os.environ.get("CYBERSHIELD_SCAN_LIMIT", "20"))
    FAILED_LOGIN_LIMIT = int(os.environ.get("CYBERSHIELD_FAILED_LOGIN_LIMIT", "5"))
    FAILED_LOGIN_WINDOW = int(os.environ.get("CYBERSHIELD_FAILED_LOGIN_WINDOW", "300"))
    MAX_EVENTS = 10000
    # Off: the app opens straight on the dashboard as the local demo user.
    REQUIRE_LOGIN = _flag("CYBERSHIELD_REQUIRE_LOGIN", "false")
    # Set by wsgi.py when sign-in is off in public: every browser then gets its own private history.
    SEPARATE_VISITORS = False
    MAX_VISITORS = 2000
    DEMO_ACCOUNTS = _flag("CYBERSHIELD_DEMO_ACCOUNTS", "true")
    # Lets you scan an application on your own machine or network. Off by default.
    ALLOW_PRIVATE_TARGETS = _flag("CYBERSHIELD_ALLOW_PRIVATE_TARGETS", "false")
    THREAT_FEEDS = _flag("CYBERSHIELD_THREAT_FEEDS", "true")
    VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "")
    ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")
    ASSISTANT_USES_CLAUDE = bool(
        os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")
    ) or _flag("CYBERSHIELD_USE_CLAUDE", "false")
    ASSISTANT_MODEL = os.environ.get("CYBERSHIELD_ASSISTANT_MODEL", "claude-opus-5-6")
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _flag("CYBERSHIELD_COOKIE_SECURE", "false")
