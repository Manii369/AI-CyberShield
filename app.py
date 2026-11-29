import click
import hmac
import json
import math
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import (
    Flask,
    abort,
    current_app,
    g,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from security.identity import (
    EmailDeliveryError,
    hash_token,
    new_token,
    normalize_email,
    send_email,
    valid_username,
    validate_password,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

from config import Config, validate_production_config
from database import DEMO_USERS, get_db, init_db, log_event
from migrations import LATEST_SCHEMA_VERSION
from repositories import (
    add_organization_member,
    create_organization,
    count_open_findings_by_severity,
    get_integration,
    get_membership,
    list_finding_evidence,
    list_finding_history,
    list_findings,
    list_integration_events,
    list_integrations,
    list_organization_members,
    list_organizations_for_user,
    list_workspace_audit,
    list_workspace_invitations,
    accept_workspace_invitation,
    create_workspace_invitation,
    remove_organization_member,
    revoke_workspace_invitation,
    query_dashboard_data,
    revoke_api_credential,
    revoke_integration_credential,
    set_membership_audience,
    update_organization_member_role,
    update_finding_status as save_finding_status,
    write_workspace_audit,
)
from security.authorization import (
    GRANTABLE_ROLES,
    get_active_membership,
    require_login,
    require_organization_permission,
)
from security.detection import RULE_VERSION, inspect_request, inspect_text
from security.ml_classifier import get_demo_samples, load_classifier
from security.api_credentials import (
    CredentialError,
    authenticate_bearer_credential,
    issue_api_credential,
)
from security.rate_limiter import (
    RateLimitUnavailable,
    create_rate_limit_backends,
)
from security.ingestion_service import (
    IdempotencyConflictError,
    IngestionAuthorizationError,
    IngestionValidationError,
    ingest_external_event,
)
from security.proxy import TrustedProxyHeadersMiddleware
from security.logging_config import configure_app_logging
from security.sqlite_backup import (
    backup_sqlite_database,
    restore_sqlite_database,
)


EVENT_SOURCE_LABELS = {
    "flask_app": "Application demo",
    "deterministic_rules": "Local deterministic rule",
    "ml_advisory": "Test Lab advisory",
    "external_integration": "External application",
}

INTEGRATION_SETUP_GUIDES = {
    "python_sdk": {
        "label": "Python SDK",
        "install_command": "python -m pip install ./sdk",
        "instructions": "sdk/README.md",
        "security_note": "Call the client only from trusted server-side code.",
        "code_example": """import os

from cybershield_sdk import CyberShieldClient

client = CyberShieldClient(
    os.environ["CYBERSHIELD_API_URL"],
    os.environ["CYBERSHIELD_API_TOKEN"],
    timeout=5.0,
)

result = client.submit_event({
    "event_type": "integration_test",
    "risk_level": "low",
    "action_taken": "allowed",
    "metadata": {"method": "POST", "route": "integration_check", "status": 200},
})
print("Test event received:", result["data"]["event_id"])
""",
    },
    "fastapi": {
        "label": "FastAPI",
        "install_command": (
            "python -m pip install -e ../../sdk && "
            "python -m pip install -r requirements.txt"
        ),
        "instructions": "integrations/fastapi/README.md",
        "security_note": "The example test route uses a separate trigger secret; protect deployed routes with your application's authentication.",
        "code_example": """import os
from hmac import compare_digest

from fastapi import FastAPI, Header, HTTPException
from cybershield_sdk import CyberShieldClient, CyberShieldError

app = FastAPI()
client = CyberShieldClient(
    os.environ["CYBERSHIELD_API_URL"],
    os.environ["CYBERSHIELD_API_TOKEN"],
    timeout=5.0,
)

@app.post("/integration-test")
def verify_integration(authorization: str = Header(default="")):
    trigger = os.environ.get("INTEGRATION_TEST_TRIGGER_TOKEN", "")
    if not trigger or not compare_digest(authorization, f"Bearer {trigger}"):
        raise HTTPException(status_code=401, detail="Unauthorized")
    try:
        return client.submit_event({
            "event_type": "integration_test",
            "risk_level": "low",
            "action_taken": "allowed",
            "metadata": {"method": "POST", "route": "integration_check", "status": 200},
        })
    except CyberShieldError:
        raise HTTPException(status_code=502, detail="Event submission failed") from None
""",
    },
    "node_express": {
        "label": "Node.js / Express",
        "install_command": "npm install",
        "instructions": "integrations/express/README.md",
        "security_note": "The example test route uses a separate trigger secret; protect deployed routes with your application's authentication.",
        "code_example": """const {
  CyberShieldClient,
  CyberShieldError,
} = require("@ai-cybershield/node-sdk");

const client = new CyberShieldClient(
  process.env.CYBERSHIELD_API_URL,
  process.env.CYBERSHIELD_API_TOKEN,
  { timeoutMs: 5000 },
);

async function submitTestEvent() {
  try {
    const result = await client.submitEvent({
      event_type: "integration_test",
      risk_level: "low",
      action_taken: "allowed",
      metadata: { method: "POST", route: "integration_check", status: 200 },
    });
    return {
      eventId: result.data.event_id,
      testEvent: result.data.test_event,
    };
  } catch (error) {
    if (error instanceof CyberShieldError) {
      throw new Error("AI CyberShield event submission failed.");
    }
    throw error;
  }
}
""",
    },
    "nextjs": {
        "label": "Next.js (server-side)",
        "install_command": "npm install",
        "instructions": "integrations/nextjs/README.md",
        "security_note": "This helper is server-only. Call it only after your own route or server-action authorization succeeds.",
        "code_example": """import "server-only";
import {
  CyberShieldClient,
  CyberShieldError,
} from "@ai-cybershield/node-sdk";

const client = new CyberShieldClient(
  process.env.CYBERSHIELD_API_URL,
  process.env.CYBERSHIELD_API_TOKEN,
  { timeoutMs: 5000 },
);

export async function submitTestEvent() {
  try {
    const result = await client.submitEvent({
      event_type: "integration_test",
      risk_level: "low",
      action_taken: "allowed",
      metadata: { method: "POST", route: "integration_check", status: 200 },
    });
    return {
      eventId: result.data.event_id,
      testEvent: result.data.test_event,
    };
  } catch (error) {
    if (error instanceof CyberShieldError) {
      throw new Error("AI CyberShield event submission failed.");
    }
    throw error;
  }
}
""",
    },
}

INTEGRATION_TYPE_LABELS = {
    integration_type: guide["label"]
    for integration_type, guide in INTEGRATION_SETUP_GUIDES.items()
}
INTEGRATION_TYPE_CHOICES = tuple(INTEGRATION_TYPE_LABELS.items())


def build_business_recommendations(findings):
    guidance = {
        "sql_injection_attempt": (
            "Review the recorded local event and confirm the request was expected. "
            "Keep database queries parameterized."
        ),
        "xss_attempt": (
            "Review the recorded local event and confirm the affected output remains "
            "contextually escaped."
        ),
    }
    return [
        {
            "event_type": finding["event_type"],
            "public_id": finding["public_id"],
            "message": guidance.get(
                finding["event_type"],
                "Review the linked application event and decide whether follow-up is needed.",
            ),
        }
        for finding in findings
    ]


def build_test_lab_comparison_rows(model):
    return [
        {
            "sample": sample,
            "rule_finding": inspect_text(sample.text),
            "prediction": model.predict(sample.text),
        }
        for sample in get_demo_samples()
    ]


def api_error(code, message, status_code):
    response = jsonify({"error": {"code": code, "message": message}})
    if status_code == 401:
        response.headers["WWW-Authenticate"] = "Bearer"
    return response, status_code


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)
        if test_config.get("TESTING") and "DEMO_MODE" not in test_config:
            app.config["DEMO_MODE"] = True
        if (
            app.config["DEMO_MODE"]
            and "EMAIL_PROVIDER" not in test_config
            and app.config["EMAIL_PROVIDER"] == "none"
        ):
            app.config["EMAIL_PROVIDER"] = "development_file"

    validate_production_config(app.config)
    if app.config["LOG_LEVEL"] not in {
        "DEBUG",
        "INFO",
        "WARNING",
        "ERROR",
        "CRITICAL",
    }:
        raise ValueError("CYBERSHIELD_LOG_LEVEL is not a supported log level.")
    configure_app_logging(app)
    if app.config["EMAIL_PROVIDER"] not in {"none", "development_file", "smtp"}:
        raise ValueError("CYBERSHIELD_EMAIL_PROVIDER is not supported.")
    if not 1 <= app.config["SMTP_PORT"] <= 65535:
        raise ValueError("CYBERSHIELD_SMTP_PORT must be between 1 and 65535.")
    if (
        app.config["PASSWORD_RESET_RATE_LIMIT"] < 1
        or app.config["PASSWORD_RESET_RATE_WINDOW"] < 1
    ):
        raise ValueError("Password reset rate-limit values must be positive.")
    if (
        not math.isfinite(app.config["SQLITE_BUSY_TIMEOUT_SECONDS"])
        or app.config["SQLITE_BUSY_TIMEOUT_SECONDS"] <= 0
    ):
        raise ValueError("CYBERSHIELD_SQLITE_BUSY_TIMEOUT_SECONDS must be positive.")
    if not 1 <= app.config["PORT"] <= 65535:
        raise ValueError("CYBERSHIELD_PORT must be between 1 and 65535.")
    if app.config["TRUSTED_PROXY_HOPS"] < 0:
        raise ValueError("CYBERSHIELD_TRUSTED_PROXY_HOPS cannot be negative.")
    if app.config["TRUSTED_PROXY_HOPS"]:
        if not app.config["TRUSTED_PROXY_CIDRS"]:
            raise ValueError(
                "Trusted proxy hops require CYBERSHIELD_TRUSTED_PROXY_CIDRS."
            )
        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=app.config["TRUSTED_PROXY_HOPS"],
            x_proto=app.config["TRUSTED_PROXY_HOPS"],
        )
        app.wsgi_app = TrustedProxyHeadersMiddleware(
            app.wsgi_app, app.config["TRUSTED_PROXY_CIDRS"]
        )

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    (
        app.extensions["rate_limiter"],
        app.extensions["ingest_rate_limiter"],
        app.extensions["failed_login_monitor"],
        app.extensions["password_reset_rate_limiter"],
    ) = create_rate_limit_backends(app.config)
    app.extensions["ml_classifier"] = load_classifier(
        Path(app.config["ML_MODEL_PATH"])
    )

    @app.context_processor
    def inject_csrf_token():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        organizations = []
        active_organization = None
        if "user_id" in session:
            active_organization = get_active_membership()
            organizations = list_organizations_for_user(
                get_db(), session["user_id"]
            )
        return {
            "csrf_token": session["csrf_token"],
            "organizations": organizations,
            "active_organization": active_organization,
        }

    def render_organizations(
        new_api_token=None, new_integration_id=None, new_organization_id=None
    ):
        memberships = list_organizations_for_user(get_db(), session["user_id"])
        organization_members = {}
        organization_invitations = {}
        organization_audit = {}
        integrations = {}
        for membership in memberships:
            organization_id = membership["organization_id"]
            integrations[organization_id] = list_integrations(
                get_db(), organization_id
            )
            if membership["role"] in {"owner", "admin"}:
                organization_members[organization_id] = list_organization_members(
                    get_db(), organization_id
                )
                organization_invitations[organization_id] = (
                    list_workspace_invitations(get_db(), organization_id)
                )
                organization_audit[organization_id] = list_workspace_audit(
                    get_db(), organization_id
                )
        return render_template(
            "organizations.html",
            organization_members=organization_members,
            organization_invitations=organization_invitations,
            organization_audit=organization_audit,
            integrations=integrations,
            integration_type_labels=INTEGRATION_TYPE_LABELS,
            integration_types=INTEGRATION_TYPE_CHOICES,
            new_api_token=new_api_token,
            new_integration_id=new_integration_id,
            new_organization_id=new_organization_id,
        )

    def account_link(endpoint, token):
        base_url = app.config["PUBLIC_BASE_URL"]
        if not base_url:
            if not app.config["DEMO_MODE"]:
                raise EmailDeliveryError("Public account URL is not configured.")
            base_url = f"http://127.0.0.1:{app.config['PORT']}"
        return f"{base_url}{url_for(endpoint)}#{token}"

    @app.before_request
    def protect_request():
        g.request_id = secrets.token_hex(16)
        if (
            current_app.config["ENVIRONMENT"] == "production"
            and request.environ.get("SERVER_SOFTWARE", "").lower().startswith(
                "werkzeug/"
            )
        ):
            g.event_logged = True
            return render_template(
                "error.html",
                code=503,
                message="The Flask development server is disabled in production.",
            ), 503

        if session.get("user_id") is not None:
            authenticated_user = get_db().execute(
                "SELECT session_version FROM users "
                "WHERE id = ? AND disabled_at IS NULL",
                (session["user_id"],),
            ).fetchone()
            if (
                authenticated_user is None
                or session.get("session_version", 0)
                != authenticated_user["session_version"]
            ):
                session.clear()

        g.event_logged = False
        g.event_type = "request"
        g.risk_level = "low"
        g.detection_reason = "No suspicious patterns detected."
        g.action_taken = "allowed"
        g.event_source = "flask_app"
        g.event_rule_version = None
        g.event_metadata = {}
        g.event_provenance = {}
        g.event_membership = (
            get_active_membership() if session.get("user_id") is not None else None
        )

        if request.endpoint in {"static", "health_live", "health_ready"}:
            return None

        detected = inspect_request(request)
        if detected:
            g.event_type, g.risk_level, g.detection_reason = detected
            g.action_taken = "blocked"
            g.event_source = "deterministic_rules"
            g.event_rule_version = RULE_VERSION
            g.event_provenance = {"component": "request_guard"}
            record_current_request(400)
            return render_template(
                "error.html",
                code=400,
                message="Request rejected by the local protection rules.",
            ), 400

        limiter = current_app.extensions["rate_limiter"]
        if not limiter.allow(request.remote_addr or "unknown"):
            if request.endpoint == "ingest_events":
                response, status_code = api_error(
                    "rate_limited",
                    "The request rate limit was exceeded.",
                    429,
                )
                response.headers["Retry-After"] = str(
                    current_app.config["RATE_LIMIT_WINDOW"]
                )
                return response, status_code
            g.event_type = "rate_limit_exceeded"
            g.risk_level = "medium"
            g.detection_reason = "Configured request rate limit exceeded."
            g.action_taken = "rejected"
            record_current_request(429)
            return render_template(
                "error.html",
                code=429,
                message="Too many requests. Please wait and try again.",
            ), 429

        if request.endpoint in {"dashboard", "search"} or (
            request.endpoint == "login" and request.method == "POST"
        ):
            if "user_id" not in session and request.endpoint != "login":
                return redirect(url_for("login"))

        if request.method == "POST" and request.endpoint != "ingest_events":
            supplied_token = request.form.get("csrf_token", "")
            expected_token = session.get("csrf_token", "")
            if not expected_token or not hmac.compare_digest(
                supplied_token, expected_token
            ):
                g.event_type = "csrf_rejected"
                g.risk_level = "medium"
                g.detection_reason = "Missing or invalid CSRF token."
                g.action_taken = "rejected"
                record_current_request(400)
                return render_template(
                    "error.html",
                    code=400,
                    message="Request could not be verified. Reload the page and try again.",
                ), 400

        if request.endpoint == "login" and request.method == "POST":
            monitor = current_app.extensions["failed_login_monitor"]
            if monitor.is_locked(request.remote_addr or "unknown"):
                g.event_type = "repeated_failed_logins"
                g.risk_level = "high"
                g.detection_reason = (
                    "Repeated failed login attempts exceeded the configured threshold."
                )
                g.action_taken = "blocked"
                record_current_request(429)
                return render_template(
                    "error.html",
                    code=429,
                    message="Sign-in temporarily blocked after repeated failed attempts.",
                ), 429
        return None

    @app.after_request
    def add_security_headers(response):
        if (
            response.status_code < 500
            and not getattr(g, "event_logged", False)
            and request.endpoint
            not in {
                "static",
                "dashboard_data",
                "ingest_events",
                "health_live",
                "health_ready",
            }
        ):
            record_current_request(response.status_code)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; object-src 'none'; base-uri 'none'; "
            "frame-ancestors 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Request-ID"] = getattr(g, "request_id", "")
        if (
            current_app.config["ENVIRONMENT"] == "production"
            and request.is_secure
        ):
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.cli.command("init-db")
    def initialize_database():
        """Create or upgrade the schema; demo accounts require explicit demo mode."""
        init_db()
        print(f"Initialized database at {app.config['DATABASE']}")

    @app.cli.command("backup-db")
    @click.argument("destination", type=click.Path())
    def backup_database_command(destination):
        """Create a validated SQLite backup without overwriting a file."""
        try:
            result = backup_sqlite_database(
                app.config["DATABASE"], destination
            )
        except (OSError, sqlite3.Error, ValueError) as error:
            raise click.ClickException(str(error)) from None
        print(f"Validated backup created at {result}")

    @app.cli.command("restore-db")
    @click.argument("backup", type=click.Path(exists=True, dir_okay=False))
    @click.option(
        "--destination",
        default=app.config["DATABASE"],
        show_default=True,
        type=click.Path(),
    )
    def restore_database_command(backup, destination):
        """Restore a validated backup to a new SQLite file."""
        try:
            result = restore_sqlite_database(backup, destination)
        except (OSError, sqlite3.Error, ValueError) as error:
            raise click.ClickException(str(error)) from None
        print(
            f"Validated database restored at {result}. "
            "Run init-db before starting the application."
        )

    @app.cli.command("provision-owner")
    def provision_initial_owner():
        """Create the first platform owner from a controlled local command."""
        username = click.prompt("Owner username").strip()
        email = normalize_email(click.prompt("Owner email"))
        if not valid_username(username):
            raise click.ClickException(
                "Username must be 3-32 letters, numbers, dots, underscores or hyphens."
            )
        if email is None:
            raise click.ClickException("Enter a valid email address.")
        password = click.prompt(
            "Owner password", hide_input=True, confirmation_prompt=True
        )
        if not validate_password(password):
            raise click.ClickException(
                "Password must be 12–256 characters and use at least three character types."
            )

        db = get_db()
        try:
            db.execute("BEGIN IMMEDIATE")
            state = db.execute(
                "SELECT value FROM system_state "
                "WHERE key = 'initial_owner_provisioned'"
            ).fetchone()
            if state is None:
                raise click.ClickException("Initialize the database before provisioning.")
            existing_users = db.execute(
                "SELECT username, password_hash, disabled_at FROM users"
            ).fetchall()
            only_disabled_seed_accounts = bool(existing_users) and all(
                user["disabled_at"] is not None
                and any(
                    user["username"] == demo_username
                    and check_password_hash(user["password_hash"], demo_password)
                    for demo_username, demo_password in DEMO_USERS
                )
                for user in existing_users
            )
            if state["value"] != "0" and not only_disabled_seed_accounts:
                raise click.ClickException(
                    "Initial owner provisioning is unavailable or has already completed."
                )
            if existing_users and not only_disabled_seed_accounts:
                raise click.ClickException(
                    "This database already contains accounts; provisioning cannot take it over."
                )

            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            cursor = db.execute(
                "INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)",
                (username, generate_password_hash(password), email),
            )
            owner_id = cursor.lastrowid
            org_cursor = db.execute(
                "INSERT INTO organizations (name, created_at) VALUES (?, ?)",
                ("Primary Workspace", now),
            )
            organization_id = org_cursor.lastrowid
            db.execute(
                """
                INSERT INTO memberships
                    (organization_id, user_id, role, audience, created_at)
                VALUES (?, ?, 'owner', 'developer', ?)
                """,
                (organization_id, owner_id, now),
            )
            db.execute(
                "UPDATE system_state SET value = '1' "
                "WHERE key = 'initial_owner_provisioned'"
            )
            write_workspace_audit(
                db,
                organization_id,
                owner_id,
                owner_id,
                "initial_owner_provisioned",
            )
            db.commit()
        except click.ClickException:
            db.rollback()
            raise
        except sqlite3.IntegrityError:
            db.rollback()
            raise click.ClickException(
                "The username or email address is already in use."
            ) from None
        except Exception:
            db.rollback()
            raise
        print("Initial owner provisioned. Sign in with the username and password you entered.")

    @app.cli.command("set-account-email")
    @click.argument("username")
    def set_account_email(username):
        """Set a recovery email after the operator verifies account ownership."""
        email = normalize_email(click.prompt("Verified account email"))
        if email is None:
            raise click.ClickException("Enter a valid email address.")
        db = get_db()
        try:
            with db:
                user = db.execute(
                    "SELECT id FROM users WHERE username = ? AND disabled_at IS NULL",
                    (username,),
                ).fetchone()
                if user is None:
                    raise click.ClickException("No active account has that username.")
                db.execute(
                    "UPDATE users SET email = ?, session_version = session_version + 1 "
                    "WHERE id = ?",
                    (email, user["id"]),
                )
                db.execute(
                    "UPDATE password_reset_tokens SET used_at = ? "
                    "WHERE user_id = ? AND used_at IS NULL",
                    (
                        datetime.now(timezone.utc).isoformat(timespec="seconds"),
                        user["id"],
                    ),
                )
        except sqlite3.IntegrityError:
            raise click.ClickException(
                "That email address is already associated with another account."
            ) from None
        print("Recovery email updated. Existing sessions have been invalidated.")

    @app.get("/")
    def index():
        if "user_id" in session:
            return redirect(url_for("dashboard"))
        return render_template("home.html")

    @app.get("/health/live")
    def health_live():
        return jsonify({"status": "ok"})

    @app.get("/health/ready")
    def health_ready():
        database_ready = False
        if Path(current_app.config["DATABASE"]).is_file():
            try:
                versions = {
                    row["version"]
                    for row in get_db().execute(
                        "SELECT version FROM schema_migrations"
                    ).fetchall()
                }
                database_ready = versions == set(
                    range(1, LATEST_SCHEMA_VERSION + 1)
                )
            except sqlite3.Error:
                database_ready = False

        redis_ready = True
        if current_app.config["RATE_LIMIT_BACKEND"] == "redis":
            limiter = current_app.extensions["rate_limiter"]
            client = getattr(limiter, "_client", None)
            if client is None:
                redis_ready = False
            else:
                try:
                    import redis

                    client.ping()
                except ImportError:
                    redis_ready = False
                except redis.exceptions.RedisError:
                    redis_ready = False

        if not database_ready or not redis_ready:
            current_app.logger.error("Readiness check failed.")
            return jsonify({"status": "not_ready"}), 503
        return jsonify({"status": "ready"})

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            if (
                not username
                or len(username) > 80
                or not password
                or len(password) > 256
            ):
                g.event_type = "invalid_login_input"
                g.risk_level = "low"
                g.detection_reason = "Login fields were empty or exceeded allowed lengths."
                g.action_taken = "rejected"
                flash("Enter a valid username and password.", "error")
                return render_template("login.html"), 400

            user = get_db().execute(
                "SELECT id, username, password_hash, session_version "
                "FROM users WHERE username = ? AND disabled_at IS NULL",
                (username,),
            ).fetchone()
            if user is None or not check_password_hash(user["password_hash"], password):
                failed_count = current_app.extensions["failed_login_monitor"].record_failure(
                    request.remote_addr or "unknown"
                )
                if failed_count >= current_app.config["FAILED_LOGIN_LIMIT"]:
                    g.event_type = "repeated_failed_logins"
                    g.risk_level = "high"
                    g.detection_reason = (
                        "Repeated failed login attempts reached the configured threshold."
                    )
                else:
                    g.event_type = "authentication_failure"
                    g.risk_level = "medium"
                    g.detection_reason = (
                        "Login credentials did not match an active account."
                    )
                g.action_taken = "rejected"
                flash("Invalid username or password.", "error")
                return render_template("login.html"), 401

            current_app.extensions["failed_login_monitor"].clear(
                request.remote_addr or "unknown"
            )
            organizations = list_organizations_for_user(get_db(), user["id"])
            if not organizations:
                abort(403)
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["session_version"] = user["session_version"]
            session["csrf_token"] = secrets.token_urlsafe(32)
            session["active_organization_id"] = organizations[0]["organization_id"]
            g.event_membership = get_membership(
                get_db(), user["id"], organizations[0]["organization_id"]
            )
            g.event_type = "authentication_success"
            g.detection_reason = "Account authenticated successfully."
            return redirect(url_for("dashboard"))
        return render_template("login.html")

    @app.route("/password-reset", methods=["GET", "POST"])
    def request_password_reset():
        if request.method == "POST":
            email = normalize_email(request.form.get("email", ""))
            limiter = current_app.extensions["password_reset_rate_limiter"]
            address = request.remote_addr or "unknown"
            allowed = limiter.allow(f"ip:{address}")
            if email is not None:
                allowed = allowed and limiter.allow(
                    f"email:{hash_token(email)}"
                )
            if not allowed:
                flash("Too many reset attempts. Wait and try again.", "error")
                return render_template("password_reset_request.html"), 429

            if email is not None:
                user = get_db().execute(
                    "SELECT id FROM users WHERE lower(email) = ? "
                    "AND disabled_at IS NULL",
                    (email,),
                ).fetchone()
                if user is not None:
                    token, token_hash = new_token()
                    now = datetime.now(timezone.utc)
                    now_text = now.isoformat(timespec="seconds")
                    expires_at = (now + timedelta(hours=1)).isoformat(
                        timespec="seconds"
                    )
                    with get_db():
                        get_db().execute(
                            "UPDATE password_reset_tokens SET used_at = ? "
                            "WHERE user_id = ? AND used_at IS NULL",
                            (now_text, user["id"]),
                        )
                        get_db().execute(
                            """
                            INSERT INTO password_reset_tokens
                                (user_id, token_hash, created_at, expires_at)
                            VALUES (?, ?, ?, ?)
                            """,
                            (user["id"], token_hash, now_text, expires_at),
                        )
                    try:
                        send_email(
                            email,
                            "Reset your AI CyberShield password",
                            "Use this one-time link within one hour to reset your "
                            "password:\n\n"
                            + account_link("complete_password_reset", token)
                            + "\n\nIf you did not request this, ignore this message.",
                        )
                    except EmailDeliveryError:
                        get_db().execute(
                            "UPDATE password_reset_tokens SET used_at = ? "
                            "WHERE token_hash = ? AND used_at IS NULL",
                            (now_text, token_hash),
                        )
                        get_db().commit()
                        current_app.logger.error(
                            "Password reset email delivery failed."
                        )
            flash(
                "If an active account uses that email, password reset instructions will be sent.",
                "success",
            )
            return redirect(url_for("request_password_reset"))
        return render_template("password_reset_request.html")

    @app.route("/password-reset/complete", methods=["GET", "POST"])
    def complete_password_reset():
        if request.method == "POST":
            token = request.form.get("token", "")
            password = request.form.get("password", "")
            confirmation = request.form.get("password_confirmation", "")
            if not token or len(token) > 256:
                flash("This password reset link is invalid or expired.", "error")
                return render_template("password_reset_complete.html"), 400
            if password != confirmation or not validate_password(password):
                flash(
                    "Use matching passwords that meet the displayed strength requirements.",
                    "error",
                )
                return render_template("password_reset_complete.html"), 400

            db = get_db()
            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            try:
                db.execute("BEGIN IMMEDIATE")
                reset = db.execute(
                    """
                    SELECT id, user_id FROM password_reset_tokens
                    WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
                    """,
                    (hash_token(token), now),
                ).fetchone()
                if reset is None:
                    db.commit()
                    flash("This password reset link is invalid or expired.", "error")
                    return render_template("password_reset_complete.html"), 400
                db.execute(
                    "UPDATE users SET password_hash = ?, "
                    "session_version = session_version + 1 WHERE id = ?",
                    (generate_password_hash(password), reset["user_id"]),
                )
                db.execute(
                    "UPDATE password_reset_tokens SET used_at = ? "
                    "WHERE id = ? AND used_at IS NULL",
                    (now, reset["id"]),
                )
                db.commit()
            except Exception:
                db.rollback()
                raise
            session.clear()
            flash("Password updated. Sign in with your new password.", "success")
            return redirect(url_for("login"))
        return render_template("password_reset_complete.html")

    @app.route("/accept-invitation", methods=["GET", "POST"])
    def accept_invitation():
        if request.method == "POST":
            token = request.form.get("token", "")
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            confirmation = request.form.get("password_confirmation", "")
            if (
                not token
                or len(token) > 256
                or not valid_username(username)
                or password != confirmation
                or not validate_password(password)
            ):
                flash(
                    "The invitation is invalid, expired or already used, or the account details are not valid.",
                    "error",
                )
                return render_template("accept_invitation.html"), 400
            try:
                accepted = accept_workspace_invitation(
                    get_db(),
                    hash_token(token),
                    username,
                    generate_password_hash(password),
                    datetime.now(timezone.utc).isoformat(timespec="seconds"),
                )
            except sqlite3.IntegrityError:
                accepted = None
            if accepted is None:
                flash(
                    "The invitation is invalid, expired or already used, or the account details are not available.",
                    "error",
                )
                return render_template("accept_invitation.html"), 400

            user = get_db().execute(
                "SELECT username, session_version FROM users WHERE id = ?",
                (accepted["user_id"],),
            ).fetchone()
            session.clear()
            session["user_id"] = accepted["user_id"]
            session["username"] = user["username"]
            session["session_version"] = user["session_version"]
            session["active_organization_id"] = accepted["organization_id"]
            session["csrf_token"] = secrets.token_urlsafe(32)
            g.event_membership = get_membership(
                get_db(), accepted["user_id"], accepted["organization_id"]
            )
            flash("Your account is ready and you joined the workspace.", "success")
            return redirect(url_for("dashboard"))
        return render_template("accept_invitation.html")

    @app.post("/logout")
    def logout():
        if "user_id" in session and "active_organization_id" in session:
            membership = get_membership(
                get_db(),
                session["user_id"],
                session["active_organization_id"],
            )
            if membership is not None:
                g.event_membership = membership
        session.clear()
        flash("You have been signed out.", "success")
        return redirect(url_for("login"))

    @app.get("/dashboard")
    def dashboard():
        membership = require_login("read")
        db = get_db()
        dashboard_data = query_dashboard_data(db, membership["organization_id"])
        if membership["audience"] == "small_business":
            open_findings = list_findings(
                db, membership["organization_id"], status="open"
            )
            return render_template(
                "business_dashboard.html",
                dashboard_data=dashboard_data,
                totals=dashboard_data["totals"],
                risk_counts=dashboard_data["risk_counts"],
                events=dashboard_data["events"],
                open_findings=open_findings,
                recommendations=build_business_recommendations(open_findings),
                source_labels=EVENT_SOURCE_LABELS,
            )
        developer_findings = list_findings(db, membership["organization_id"])
        model = current_app.extensions["ml_classifier"]
        return render_template(
            "dashboard.html",
            totals=dashboard_data["totals"],
            risk_counts=dashboard_data["risk_counts"],
            events=dashboard_data["events"],
            dashboard_data=dashboard_data,
            findings=developer_findings,
            test_lab_comparisons=build_test_lab_comparison_rows(model),
            model_status=model.status,
            rule_version=RULE_VERSION,
            source_labels=EVENT_SOURCE_LABELS,
        )

    @app.get("/api/dashboard-data")
    def dashboard_data():
        if "user_id" not in session:
            return jsonify({"error": "Authentication required."}), 401
        membership = require_login("read")
        return jsonify(query_dashboard_data(get_db(), membership["organization_id"]))

    @app.post("/api/v1/ingest/events")
    def ingest_events():
        try:
            credential = authenticate_bearer_credential(
                get_db(), request.headers.get("Authorization"), "events:write"
            )
        except CredentialError as error:
            return api_error(
                error.code,
                "The bearer credential is invalid or does not have the required scope.",
                error.status_code,
            )

        if not request.is_json:
            return api_error(
                "unsupported_media_type",
                "Content-Type must be application/json.",
                415,
            )
        try:
            body = request.get_data(cache=True)
        except RequestEntityTooLarge:
            return api_error(
                "payload_too_large",
                "The event payload exceeds the configured size limit.",
                413,
            )
        if len(body) > current_app.config["INGEST_MAX_BODY_BYTES"]:
            return api_error(
                "payload_too_large",
                "The event payload exceeds the configured size limit.",
                413,
            )
        try:
            payload = json.loads(body)
        except (UnicodeDecodeError, ValueError):
            return api_error("invalid_json", "Request body must be valid JSON.", 400)

        limiter = current_app.extensions["ingest_rate_limiter"]
        if not limiter.allow(f"credential:{credential['id']}"):
            response, status_code = api_error(
                "rate_limited",
                "The credential's event ingestion rate limit was exceeded.",
                429,
            )
            response.headers["Retry-After"] = str(
                current_app.config["INGEST_RATE_WINDOW"]
            )
            return response, status_code

        try:
            recorded = ingest_external_event(
                get_db(),
                credential,
                payload,
                request.headers.get("Idempotency-Key"),
            )
        except IngestionValidationError as error:
            return api_error("invalid_event", str(error), 400)
        except IdempotencyConflictError:
            return api_error(
                "idempotency_conflict",
                "The idempotency key was already used for a different event.",
                409,
            )
        except IngestionAuthorizationError:
            return api_error(
                "credential_workspace_unavailable",
                "The credential is no longer associated with an active workspace member.",
                403,
            )

        return jsonify(
            {
                "data": {
                    "event_id": recorded.event_id,
                    "duplicate": recorded.duplicate,
                    "finding_linked": recorded.finding_id is not None,
                    "test_event": payload.get("event_type") == "integration_test",
                }
            }
        ), 200 if recorded.duplicate else 201

    @app.get("/findings")
    def findings():
        membership = require_login("read")
        db = get_db()
        if membership["audience"] == "developer":
            status_filter = request.args.get("status", "") or None
            severity_filter = request.args.get("severity", "") or None
            if status_filter not in {None, "open", "acknowledged", "resolved"}:
                abort(400)
            if severity_filter not in {None, "low", "medium", "high"}:
                abort(400)
        else:
            status_filter = None
            severity_filter = None
        scoped_findings = list_findings(
            db,
            membership["organization_id"],
            status=status_filter,
            severity=severity_filter,
        )
        finding_details = {
            finding["public_id"]: {
                "evidence": list_finding_evidence(
                    db, membership["organization_id"], finding["public_id"]
                ),
                "history": list_finding_history(
                    db, membership["organization_id"], finding["public_id"]
                ),
            }
            for finding in scoped_findings
        }
        if membership["audience"] == "developer":
            return render_template(
                "developer_findings.html",
                findings=scoped_findings,
                finding_details=finding_details,
                status_filter=status_filter or "",
                severity_filter=severity_filter or "",
                source_labels=EVENT_SOURCE_LABELS,
            )
        return render_template(
            "findings.html",
            findings=scoped_findings,
            finding_details=finding_details,
            open_finding_counts=count_open_findings_by_severity(
                db, membership["organization_id"]
            ),
            recommendations=build_business_recommendations(
                [
                    finding
                    for finding in list_findings(
                        db, membership["organization_id"], status="open"
                    )
                ]
            ),
        )

    @app.post("/findings/<string:public_id>/status")
    def update_finding(public_id):
        membership = require_login("write")
        status = request.form.get("status", "")
        try:
            updated = save_finding_status(
                get_db(),
                membership["organization_id"],
                public_id,
                status,
                session["user_id"],
            )
        except ValueError:
            abort(400)
        if updated is None:
            abort(404)
        flash("Finding status updated.", "success")
        return redirect(url_for("findings"))

    @app.route("/organizations", methods=["GET", "POST"])
    def organizations():
        require_login("read")
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            audience = request.form.get("audience", "")
            if not name or len(name) > 80:
                flash("Workspace name must be between 1 and 80 characters.", "error")
                return redirect(url_for("organizations"))
            if audience not in {"small_business", "developer"}:
                flash("Choose a supported audience view.", "error")
                return redirect(url_for("organizations"))
            organization_id = create_organization(
                get_db(), name, session["user_id"], audience
            )
            session["active_organization_id"] = organization_id
            g.event_membership = get_membership(
                get_db(), session["user_id"], organization_id
            )
            flash("Workspace created.", "success")
            return redirect(url_for("organizations"))

        return render_organizations()

    @app.post("/organizations/active")
    def switch_organization():
        require_login("read")
        requested_id = request.form.get("organization_id", "")
        try:
            organization_id = int(requested_id)
        except (TypeError, ValueError):
            abort(400)
        membership = get_membership(get_db(), session["user_id"], organization_id)
        if membership is None:
            abort(404)
        session["active_organization_id"] = organization_id
        g.event_membership = membership
        flash("Active workspace changed.", "success")
        return redirect(url_for("dashboard"))

    @app.post("/organizations/<int:organization_id>/members")
    def add_member(organization_id):
        manager = require_organization_permission(
            organization_id, "manage_members"
        )
        g.event_membership = manager
        role = request.form.get("role", "")
        if role not in GRANTABLE_ROLES[manager["role"]]:
            abort(403)
        username = request.form.get("username", "").strip()
        if not username or len(username) > 80:
            flash("Unable to add account. Check the username and workspace role.", "error")
            return redirect(url_for("organizations"))
        added = add_organization_member(
            get_db(), organization_id, username, role, session["user_id"]
        )
        if added:
            flash("Account added to the workspace.", "success")
        else:
            flash("Unable to add account. Check the username and workspace role.", "error")
        return redirect(url_for("organizations"))

    @app.post("/organizations/<int:organization_id>/invitations")
    def invite_workspace_member(organization_id):
        manager = require_organization_permission(
            organization_id, "manage_members"
        )
        g.event_membership = manager
        role = request.form.get("role", "")
        if role not in GRANTABLE_ROLES[manager["role"]]:
            abort(403)
        email = normalize_email(request.form.get("email", ""))
        if email is None:
            flash("Enter a valid email address and workspace role.", "error")
            return redirect(url_for("organizations"))
        existing_user = get_db().execute(
            "SELECT 1 FROM users WHERE lower(email) = ?", (email,)
        ).fetchone()
        if existing_user is not None:
            flash("That address already has an account. Add its username instead.", "error")
            return redirect(url_for("organizations"))

        token, token_hash = new_token()
        now = datetime.now(timezone.utc)
        created_at = now.isoformat(timespec="seconds")
        expires_at = (now + timedelta(hours=48)).isoformat(timespec="seconds")
        try:
            invitation_id = create_workspace_invitation(
                get_db(),
                organization_id,
                session["user_id"],
                email,
                role,
                token_hash,
                created_at,
                expires_at,
            )
        except sqlite3.IntegrityError:
            flash("An invitation for that address is already pending.", "error")
            return redirect(url_for("organizations"))
        try:
            send_email(
                email,
                "You are invited to AI CyberShield",
                "Create your account and join the workspace within 48 hours:\n\n"
                + account_link("accept_invitation", token),
            )
        except EmailDeliveryError:
            revoke_workspace_invitation(
                get_db(), organization_id, invitation_id, session["user_id"]
            )
            current_app.logger.error("Workspace invitation email delivery failed.")
            flash("The invitation could not be delivered. Check email settings and retry.", "error")
            return redirect(url_for("organizations"))
        flash("Invitation sent. The one-time link expires in 48 hours.", "success")
        return redirect(url_for("organizations"))

    @app.post(
        "/organizations/<int:organization_id>/invitations/<int:invitation_id>/revoke"
    )
    def revoke_workspace_member_invitation(organization_id, invitation_id):
        manager = require_organization_permission(
            organization_id, "manage_members"
        )
        g.event_membership = manager
        if not revoke_workspace_invitation(
            get_db(), organization_id, invitation_id, session["user_id"]
        ):
            abort(404)
        flash("Invitation revoked.", "success")
        return redirect(url_for("organizations"))

    @app.post(
        "/organizations/<int:organization_id>/members/<int:user_id>/role"
    )
    def change_workspace_member_role(organization_id, user_id):
        manager = require_organization_permission(
            organization_id, "manage_members"
        )
        g.event_membership = manager
        target = get_membership(get_db(), user_id, organization_id)
        if target is None:
            abort(404)
        if target["role"] not in GRANTABLE_ROLES[manager["role"]]:
            abort(403)
        role = request.form.get("role", "")
        if role not in GRANTABLE_ROLES[manager["role"]]:
            abort(403)
        if not update_organization_member_role(
            get_db(), organization_id, user_id, role, session["user_id"]
        ):
            abort(400)
        flash("Workspace role updated.", "success")
        return redirect(url_for("organizations"))

    @app.post(
        "/organizations/<int:organization_id>/members/<int:user_id>/remove"
    )
    def remove_workspace_member(organization_id, user_id):
        manager = require_organization_permission(
            organization_id, "manage_members"
        )
        g.event_membership = manager
        target = get_membership(get_db(), user_id, organization_id)
        if target is None:
            abort(404)
        if target["role"] not in GRANTABLE_ROLES[manager["role"]]:
            abort(403)
        if not remove_organization_member(
            get_db(), organization_id, user_id, session["user_id"]
        ):
            abort(400)
        flash("Member removed from the workspace.", "success")
        return redirect(url_for("organizations"))

    @app.post("/organizations/<int:organization_id>/audience")
    def update_audience(organization_id):
        membership = require_organization_permission(organization_id, "read")
        g.event_membership = membership
        audience = request.form.get("audience", "")
        if audience not in {"small_business", "developer"}:
            abort(400)
        if not set_membership_audience(
            get_db(), session["user_id"], organization_id, audience
        ):
            abort(404)
        flash("Audience preference updated.", "success")
        return redirect(url_for("organizations"))

    @app.post("/organizations/<int:organization_id>/api-credentials")
    def create_workspace_api_credential(organization_id):
        membership = require_organization_permission(
            organization_id, "manage_workspace"
        )
        g.event_membership = membership
        name = request.form.get("name", "")
        try:
            expires_in_days = int(request.form.get("expires_in_days", ""))
            integration_type = request.form.get("integration_type", "python_sdk")
            credential, token = issue_api_credential(
                get_db(),
                organization_id=organization_id,
                user_id=session["user_id"],
                name=name,
                expires_in_days=expires_in_days,
                integration_type=integration_type,
            )
        except (TypeError, ValueError):
            abort(400)
        write_workspace_audit(
            get_db(),
            organization_id,
            session["user_id"],
            None,
            "integration_credential_created",
            {"integration": credential["integration_public_id"]},
        )
        return render_organizations(
            new_api_token=token,
            new_integration_id=credential["integration_public_id"],
            new_organization_id=organization_id,
        )

    @app.get(
        "/organizations/<int:organization_id>/integrations/<string:public_id>"
    )
    def integration_setup(organization_id, public_id):
        membership = require_organization_permission(organization_id, "read")
        g.event_membership = membership
        integration = get_integration(
            get_db(), organization_id, public_id
        )
        if integration is None:
            abort(404)
        events = list_integration_events(
            get_db(), organization_id, public_id
        )
        setup_guide = INTEGRATION_SETUP_GUIDES[integration["integration_type"]]
        return render_template(
            "integration_setup.html",
            integration=integration,
            events=events,
            membership=membership,
            setup_guide=setup_guide,
            integration_type_label=setup_guide["label"],
        )

    @app.post(
        "/organizations/<int:organization_id>/integrations/<string:public_id>/revoke"
    )
    def revoke_integration(organization_id, public_id):
        membership = require_organization_permission(
            organization_id, "manage_workspace"
        )
        g.event_membership = membership
        revoked = revoke_integration_credential(
            get_db(),
            organization_id,
            public_id,
            datetime.now(timezone.utc).isoformat(timespec="seconds"),
        )
        if not revoked:
            abort(404)
        write_workspace_audit(
            get_db(),
            organization_id,
            session["user_id"],
            None,
            "integration_credential_revoked",
            {"integration": public_id},
        )
        flash("Application connection revoked.", "success")
        return redirect(url_for("organizations"))

    @app.post(
        "/organizations/<int:organization_id>/api-credentials/<string:public_id>/revoke"
    )
    def revoke_workspace_api_credential(organization_id, public_id):
        membership = require_organization_permission(
            organization_id, "manage_workspace"
        )
        g.event_membership = membership
        revoked = revoke_api_credential(
            get_db(),
            organization_id,
            public_id,
            datetime.now(timezone.utc).isoformat(timespec="seconds"),
        )
        if not revoked:
            abort(404)
        write_workspace_audit(
            get_db(),
            organization_id,
            session["user_id"],
            None,
            "api_credential_revoked",
            {"credential": public_id},
        )
        flash("API credential revoked.", "success")
        return redirect(url_for("organizations"))

    @app.route("/search", methods=["GET", "POST"])
    def search():
        require_login("write" if request.method == "POST" else "read")
        results = []
        query = ""
        if request.method == "POST":
            query = request.form.get("query", "").strip()
            if len(query) > 100:
                g.event_type = "invalid_search_input"
                g.risk_level = "low"
                g.detection_reason = "Search query exceeded the 100-character limit."
                g.action_taken = "rejected"
                flash("Search is limited to 100 characters.", "error")
                return render_template("search.html", query="", results=[]), 400
            if query:
                results = get_db().execute(
                    """
                    SELECT title, content FROM demo_documents
                    WHERE title LIKE ? OR content LIKE ?
                    ORDER BY title LIMIT 20
                    """,
                    (f"%{query}%", f"%{query}%"),
                ).fetchall()
        return render_template("search.html", query=query, results=results)

    @app.route("/test-lab", methods=["GET", "POST"])
    def test_lab():
        require_login("write" if request.method == "POST" else "read")
        demo_samples = get_demo_samples()
        model = current_app.extensions["ml_classifier"]
        comparison_rows = build_test_lab_comparison_rows(model)
        prediction = None
        rule_finding = None
        selected_sample = None

        if request.method == "POST":
            sample_id = request.form.get("sample_id", "")
            selected_sample = next(
                (sample for sample in demo_samples if sample.sample_id == sample_id),
                None,
            )
            if selected_sample is None:
                flash("Choose one of the built-in synthetic examples.", "error")
                return render_template(
                    "test_lab.html",
                    model_status=model.status,
                    demo_samples=demo_samples,
                    comparison_rows=comparison_rows,
                ), 400
            prediction = model.predict(selected_sample.text)
            rule_finding = inspect_text(selected_sample.text)
            g.event_type = "ml_advisory_prediction"
            g.risk_level = "low"
            g.detection_reason = (
                "Local model output is advisory only and does not determine enforcement."
            )
            g.action_taken = "allowed"
            g.event_source = "ml_advisory"
            g.event_metadata = {
                "sample_id": selected_sample.sample_id,
                "model_available": prediction.available,
                "predicted_class": prediction.predicted_class,
            }
            g.event_provenance = {
                "component": "test_lab",
                "model_role": "advisory_only",
            }

        return render_template(
            "test_lab.html",
            model_status=model.status,
            demo_samples=demo_samples,
            comparison_rows=comparison_rows,
            prediction=prediction,
            rule_finding=rule_finding,
            selected_sample=selected_sample,
        )

    @app.errorhandler(413)
    def request_too_large(_error):
        if request.path == "/api/v1/ingest/events":
            return api_error(
                "payload_too_large",
                "The event payload exceeds the configured size limit.",
                413,
            )
        g.event_type = "request_too_large"
        g.risk_level = "medium"
        g.detection_reason = "Request exceeded the configured maximum body size."
        g.action_taken = "rejected"
        return render_template(
            "error.html", code=413, message="The submitted request is too large."
        ), 413

    @app.errorhandler(405)
    def method_not_allowed(error):
        if request.path == "/api/v1/ingest/events":
            return api_error(
                "method_not_allowed",
                "Only POST is supported for this endpoint.",
                405,
            )
        return error

    @app.errorhandler(500)
    def internal_server_error(_error):
        return render_template(
            "error.html",
            code=500,
            message="An unexpected error occurred. Please try again later.",
        ), 500

    @app.errorhandler(RateLimitUnavailable)
    def rate_limit_unavailable(_error):
        app.logger.error("Configured rate-limiting service is unavailable.")
        if request.path == "/api/v1/ingest/events":
            return api_error(
                "rate_limit_unavailable",
                "Event ingestion is temporarily unavailable.",
                503,
            )
        return render_template(
            "error.html",
            code=503,
            message="This request is temporarily unavailable. Please try again.",
        ), 503

    @app.teardown_appcontext
    def close_db(_error=None):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    return app


def record_current_request(status_code=None):
    if getattr(g, "event_logged", False):
        return
    path = request.url_rule.rule if request.url_rule else "<unmatched>"
    parameter_count = len(set(request.args.keys()) | set(request.form.keys()))
    summary = {
        "method": request.method,
        "path": path,
        "parameter_count": parameter_count,
        "status": status_code,
    }
    for key, value in getattr(g, "event_metadata", {}).items():
        if key not in summary:
            summary[key] = value
    user_id = session.get("user_id")
    membership = getattr(g, "event_membership", None)
    if membership is None and user_id is not None:
        membership = get_active_membership()
    log_event(
        event_type=getattr(g, "event_type", "request"),
        risk_level=getattr(g, "risk_level", "low"),
        detection_reason=getattr(g, "detection_reason", "Request processed."),
        action_taken=getattr(g, "action_taken", "allowed"),
        request_summary=summary,
        membership=membership,
        user_id=user_id,
        source=getattr(g, "event_source", "flask_app"),
        rule_version=getattr(g, "event_rule_version", None),
        provenance={
            "component": "flask_application",
            "endpoint": request.endpoint or "unmatched",
            "details": getattr(g, "event_provenance", {}),
        },
    )
    g.event_logged = True


app = create_app()


if __name__ == "__main__":
    if app.config["ENVIRONMENT"] == "production":
        raise SystemExit(
            "The Flask development server is disabled in production; use a WSGI server."
        )
    app.run(
        host=app.config["HOST"],
        port=app.config["PORT"],
        debug=app.config["DEBUG"],
    )
