import hmac
import os
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, flash, g, redirect, render_template, request, session, url_for

from cybershield_sdk import (
    CyberShieldAPIError,
    CyberShieldClient,
    CyberShieldError,
)


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("CUSTOMER_DEMO_SECRET_KEY") or secrets.token_hex(32),
        CUSTOMER_APP_DATABASE=str(
            Path(__file__).parent / "instance" / "customer_demo.sqlite3"
        ),
        CYBERSHIELD_API_URL=os.environ.get(
            "CYBERSHIELD_API_URL", "http://127.0.0.1:5000"
        ),
        CYBERSHIELD_API_TOKEN=os.environ.get("CYBERSHIELD_API_TOKEN", ""),
        CYBERSHIELD_API_TIMEOUT=5.0,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if test_config:
        app.config.update(test_config)

    database_path = Path(app.config["CUSTOMER_APP_DATABASE"])
    platform_database = os.environ.get("CYBERSHIELD_DATABASE")
    if (
        platform_database
        and database_path.resolve() == Path(platform_database).resolve()
    ):
        raise ValueError(
            "The customer demo database must be separate from the platform database."
        )
    database_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(database_path)) as db:
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS customer_demo_events (
                id INTEGER PRIMARY KEY,
                event_id INTEGER,
                event_type TEXT NOT NULL,
                result TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )

    @app.before_request
    def set_csrf_token():
        session.setdefault("csrf_token", secrets.token_urlsafe(32))

    @app.teardown_appcontext
    def close_db(_error=None):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["CUSTOMER_APP_DATABASE"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.get("/")
    def index():
        events = get_db().execute(
            "SELECT event_id, event_type, result, created_at "
            "FROM customer_demo_events ORDER BY id DESC LIMIT 10"
        ).fetchall()
        return render_template("index.html", events=events)

    @app.post("/report-event")
    def report_event():
        supplied_token = request.form.get("csrf_token", "")
        expected_token = session.get("csrf_token", "")
        if not expected_token or not hmac.compare_digest(
            supplied_token, expected_token
        ):
            return "Request could not be verified.", 400

        api_token = app.config["CYBERSHIELD_API_TOKEN"]
        if not api_token:
            flash(
                "Set CYBERSHIELD_API_TOKEN to a workspace event-ingestion token.",
                "error",
            )
            return redirect(url_for("index"))

        event = {
            "event_type": "integration_test",
            "risk_level": "low",
            "action_taken": "allowed",
            "metadata": {
                "method": "POST",
                "route": "integration_check",
                "status": 200,
                "parameter_count": 0,
            },
        }
        try:
            result = CyberShieldClient(
                app.config["CYBERSHIELD_API_URL"],
                api_token,
                timeout=app.config["CYBERSHIELD_API_TIMEOUT"],
            ).submit_event(event)
            data = result.get("data", {})
            event_id = data.get("event_id") if isinstance(data, dict) else None
            result_code = "submitted"
            flash("Integration test event received by AI CyberShield.", "success")
        except CyberShieldAPIError as error:
            event_id = None
            result_code = f"api_error_{error.status_code}"
            flash(
                "AI CyberShield rejected the test event. Check the token and event configuration.",
                "error",
            )
        except CyberShieldError:
            event_id = None
            result_code = "connection_error"
            flash(
                "AI CyberShield could not be reached. Check the API URL and try again.",
                "error",
            )

        with get_db():
            get_db().execute(
                """
                INSERT INTO customer_demo_events
                    (event_id, event_type, result, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    event_id,
                    event["event_type"],
                    result_code,
                    datetime.now(timezone.utc).isoformat(timespec="seconds"),
                ),
            )
        return redirect(url_for("index"))

    return app


if __name__ == "__main__":
    app = create_app()
    app.run(
        host=os.environ.get("CUSTOMER_DEMO_HOST", "127.0.0.1"),
        port=int(os.environ.get("CUSTOMER_DEMO_PORT", "5001")),
        debug=False,
    )
