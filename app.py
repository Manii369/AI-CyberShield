import hmac
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

import click
from flask import (
    Flask,
    abort,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.security import check_password_hash, generate_password_hash

from config import Config
from database import (
    DEMO_USERS,
    VISITOR_PREFIX,
    add_visitor,
    find_visitor,
    get_db,
    init_db,
    log_event,
    readable_event,
    set_password,
)
from security.detection import inspect_request, inspect_text
from security.failed_logins import FailedLoginMonitor
from security.ml_classifier import get_demo_samples, load_classifier, load_or_train
from security.rate_limiter import RateLimiter
from security.results import ScanResult, verdict_label
from security.threat_feeds import ThreatFeeds
from security.url_features import parse_url
from security.url_model import load_url_model
from security.url_scanner import add_rule_findings, anatomy, percent
from scans import ANALYSIS_FIELDS, UPLOAD_LIMITS, bp as scans_blueprint, unread_alerts

# These pages poll in the background, so they are not recorded as visitor activity.
BACKGROUND_ENDPOINTS = {"static", "dashboard_data", "scans.alerts_data"}


UNKNOWN_USER_HASH = generate_password_hash(secrets.token_hex(16))


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    app.extensions["rate_limiter"] = RateLimiter(
        app.config["RATE_LIMIT"], app.config["RATE_LIMIT_WINDOW"]
    )
    app.extensions["failed_login_monitor"] = FailedLoginMonitor(
        app.config["FAILED_LOGIN_LIMIT"], app.config["FAILED_LOGIN_WINDOW"]
    )
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    model_path = Path(app.config["ML_MODEL_PATH"])
    auto_train = app.config["ML_AUTO_TRAIN"] and not app.config.get("TESTING")
    app.extensions["ml_classifier"] = (
        load_or_train(model_path) if auto_train else load_classifier(model_path)
    )
    app.extensions["url_model"] = load_url_model()
    app.jinja_env.globals["login_example"] = login_example(app.extensions["url_model"])
    app.extensions["threat_feeds"] = ThreatFeeds(
        Path(app.config["INSTANCE_DIR"]) / "feeds",
        enabled=app.config["THREAT_FEEDS"] and not app.config.get("TESTING"),
    )
    app.extensions["scan_limiter"] = RateLimiter(app.config["SCAN_LIMIT"], 60)
    app.register_blueprint(scans_blueprint)
    with app.app_context():
        init_db()

    @app.context_processor
    def inject_page_data():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        unread = unread_alerts(session["user_id"]) if "user_id" in session else 0
        return {"csrf_token": session["csrf_token"], "unread_alerts": unread}

    app.jinja_env.filters["percent"] = percent
    app.jinja_env.globals["verdict_label"] = verdict_label
    app.jinja_env.filters["readable_event"] = readable_event

    @app.template_filter("friendly_time")
    def friendly_time(value):
        try:
            return datetime.fromisoformat(value).strftime("%d %b %Y, %H:%M UTC")
        except (TypeError, ValueError):
            return value

    @app.before_request
    def protect_request():
        g.event_logged = False
        g.event_type = "request"
        g.risk_level = "low"
        g.detection_reason = "No suspicious patterns detected."
        g.action_taken = "allowed"

        if request.endpoint == "static":
            return None

        limits = UPLOAD_LIMITS.get(request.endpoint)
        if limits:
            request.max_content_length = request.max_form_memory_size = limits

        if not current_app.config["REQUIRE_LOGIN"]:
            if current_app.config["SEPARATE_VISITORS"]:
                open_visitor_session()
            else:
                open_local_session()

        detected = inspect_request(request, ANALYSIS_FIELDS.get(request.endpoint, ()))
        if detected:
            g.event_type, g.risk_level, g.detection_reason = detected
            g.action_taken = "blocked"
            record_current_request(400)
            return render_template(
                "error.html",
                code=400,
                message="Request rejected by the local protection rules.",
            ), 400

        limiter = current_app.extensions["rate_limiter"]
        if not limiter.allow(request.remote_addr or "unknown"):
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

        if request.method == "POST":
            if not csrf_token_matches():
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
            not getattr(g, "event_logged", False)
            and request.endpoint not in BACKGROUND_ENDPOINTS
        ):
            record_current_request(response.status_code)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "font-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; "
            "frame-ancestors 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if request.endpoint == "static":
            response.headers["Cache-Control"] = "no-cache"
        else:
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.cli.command("init-db")
    def initialize_database():
        """Create the local schema and seed fictional demonstration records."""
        init_db()
        print(f"Initialized database at {app.config['DATABASE']}")

    @app.cli.command("set-password")
    @click.argument("username")
    @click.password_option()
    def change_password(username, password):
        """Create a user, or change an existing user's password."""
        if not username.strip() or len(username) > 80:
            raise click.ClickException("The user name must have 1 to 80 characters.")
        if not 12 <= len(password) <= 256:
            raise click.ClickException("The password must have 12 to 256 characters.")
        set_password(username.strip(), password)
        print(f"Password saved for {username.strip()}")

    @app.get("/")
    def index():
        if "user_id" in session:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if not current_app.config["REQUIRE_LOGIN"]:
            return redirect(url_for("dashboard"))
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
                "SELECT id, username, password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            # Always hash, so response time does not reveal which user names exist.
            stored = user["password_hash"] if user else UNKNOWN_USER_HASH
            valid = check_password_hash(stored, password) and user is not None
            if not current_app.config["DEMO_ACCOUNTS"] and (username, password) in DEMO_USERS:
                valid = False  # The published passwords stop working once demo accounts are off.
            if not valid:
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
                        "Login credentials did not match a demo account."
                    )
                g.action_taken = "rejected"
                flash("Invalid username or password.", "error")
                return render_template("login.html"), 401

            current_app.extensions["failed_login_monitor"].clear(
                request.remote_addr or "unknown"
            )
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["csrf_token"] = secrets.token_urlsafe(32)
            g.event_type = "authentication_success"
            g.detection_reason = "Demo account authenticated successfully."
            return redirect(url_for("dashboard"))
        return render_template("login.html")

    @app.post("/logout")
    def logout():
        session.clear()
        flash("You have been signed out.", "success")
        return redirect(url_for("login"))

    @app.get("/dashboard")
    def dashboard():
        require_login()
        dashboard_data = query_dashboard_data(get_db())
        return render_template(
            "dashboard.html",
            totals=dashboard_data["totals"],
            risk_counts=dashboard_data["risk_counts"],
            events=dashboard_data["events"],
            activity=dashboard_data["activity"],
            recent_scans=get_db().execute(
                "SELECT id, kind, target, verdict, score, created_at FROM scans "
                "WHERE user_id = ? ORDER BY id DESC LIMIT 6",
                (session["user_id"],),
            ).fetchall(),
            model_status=current_app.extensions["ml_classifier"].status,
        )

    @app.get("/api/dashboard-data")
    def dashboard_data():
        if "user_id" not in session:
            return jsonify({"error": "Authentication required."}), 401
        return jsonify(query_dashboard_data(get_db()))

    @app.route("/search", methods=["GET", "POST"])
    def search():
        require_login()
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
        require_login()
        demo_samples = get_demo_samples()
        model = current_app.extensions["ml_classifier"]
        comparison_rows = [
            {
                "sample": sample,
                "rule_finding": inspect_text(sample.text),
                "prediction": model.predict(sample.text),
            }
            for sample in demo_samples
        ]
        prediction = None
        rule_finding = None
        selected_sample = None
        custom_text = request.form.get("custom_text", "").strip()

        if request.method == "POST" and "custom_text" in request.form:
            if not custom_text or len(custom_text) > 512:
                flash("Enter 1 to 512 characters to classify.", "error")
                custom_text = ""
            else:
                prediction = model.predict(custom_text)
                rule_finding = inspect_text(custom_text)
        elif request.method == "POST":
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

        return render_template(
            "test_lab.html",
            model_status=model.status,
            demo_samples=demo_samples,
            comparison_rows=comparison_rows,
            prediction=prediction,
            rule_finding=rule_finding,
            selected_sample=selected_sample,
            custom_text=custom_text,
        )

    @app.errorhandler(401)
    def sign_in_required(_error):
        return render_template(
            "error.html", code=401, message="Sign in to open this page."
        ), 401

    @app.errorhandler(404)
    @app.errorhandler(405)
    def page_not_found(error):
        return render_template(
            "error.html", code=error.code, message="This page does not exist."
        ), error.code

    @app.errorhandler(500)
    def unexpected_error(_error):
        return render_template(
            "error.html", code=500,
            message="Something went wrong on our side. The details are in the server log.",
        ), 500

    @app.errorhandler(413)
    def request_too_large(_error):
        g.event_type = "request_too_large"
        g.risk_level = "medium"
        g.detection_reason = "Request exceeded the configured maximum body size."
        g.action_taken = "rejected"
        return render_template(
            "error.html", code=413, message="The submitted request is too large."
        ), 413

    @app.teardown_appcontext
    def close_db(_error=None):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    return app


def login_example(model):
    """Analyse one made-up address with the real model, for the sign-in page."""
    parsed = parse_url("https://paypa1-secure-login.xyz/verify?id=4821")
    result = ScanResult(kind="url", target=parsed.url)
    add_rule_findings(result, parsed)
    return {
        "anatomy": anatomy(parsed),
        "findings": [item["title"] for item in result.findings],
        "probability": model.predict(parsed).get("probability"),
    }


def open_local_session():
    """Use the local demo user for every visitor, because sign-in is switched off."""
    username = DEMO_USERS[0][0]
    user = get_db().execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if session.get("user_id") != user["id"]:
        session["user_id"] = user["id"]
        session["username"] = username


def csrf_token_matches():
    supplied = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    return bool(expected) and hmac.compare_digest(
        supplied.encode("utf-8", "surrogatepass"), expected.encode()
    )


def open_visitor_session():
    """Give each browser its own history, because everyone can open the app without sign-in.

    The random name in the signed cookie identifies the visitor. The number alone would not do:
    a free host erases the database, and the same number then belongs to somebody else.
    Visitors who only look around are user 0, who owns nothing. The first form creates the user.
    """
    name = session.get("username", "")
    if not name.startswith(VISITOR_PREFIX):
        name = session["username"] = VISITOR_PREFIX + secrets.token_hex(16)
    user_id = find_visitor(name)
    if user_id == 0 and request.method == "POST" and csrf_token_matches():
        user_id = add_visitor(name, current_app.config["MAX_VISITORS"])
    if session.get("user_id") != user_id:
        session["user_id"] = user_id


def require_login():
    if "user_id" not in session:
        abort(401)


def query_dashboard_data(db):
    totals = db.execute(
        """
        SELECT COUNT(*) AS total,
               COALESCE(SUM(CASE WHEN risk_level != 'low' THEN 1 ELSE 0 END), 0)
                   AS suspicious,
               COALESCE(SUM(CASE WHEN action_taken IN ('blocked', 'rejected')
                                 THEN 1 ELSE 0 END), 0) AS blocked
        FROM security_events
        """
    ).fetchone()
    risk_rows = db.execute(
        "SELECT risk_level, COUNT(*) AS count FROM security_events GROUP BY risk_level"
    ).fetchall()
    risk_counts = {row["risk_level"]: row["count"] for row in risk_rows}
    events = db.execute(
        """
        SELECT event_type, occurred_at, risk_level, detection_reason, action_taken
        FROM security_events WHERE event_type != 'request' ORDER BY id DESC LIMIT 12
        """
    ).fetchall()
    return {
        "totals": {
            "total": totals["total"],
            "suspicious": totals["suspicious"],
            "blocked": totals["blocked"],
        },
        "risk_counts": {
            level: risk_counts.get(level, 0) for level in ("low", "medium", "high")
        },
        "events": [dict(event) for event in events],
        "activity": daily_activity(db),
    }


def daily_activity(db, days=14):
    """Threats refused by this application on each of the last days, oldest first."""
    today = datetime.now(timezone.utc).date()
    dates = [(today - timedelta(days=offset)).isoformat() for offset in range(days - 1, -1, -1)]
    counts = {date: {"date": date, "high": 0, "medium": 0} for date in dates}
    for row in db.execute(
        """
        SELECT substr(occurred_at, 1, 10) AS day, risk_level, COUNT(*) AS count
        FROM security_events WHERE occurred_at >= ? AND risk_level != 'low'
        GROUP BY day, risk_level
        """,
        (dates[0],),
    ):
        if row["day"] in counts:
            counts[row["day"]][row["risk_level"]] = row["count"]
    return list(counts.values())


def record_current_request(status_code=None):
    if getattr(g, "event_logged", False):
        return
    path = request.url_rule.rule if request.url_rule else "<unmatched>"
    try:
        form_names = set(request.form.keys())
    except RequestEntityTooLarge:
        form_names = set()
    parameter_count = len(set(request.args.keys()) | form_names)
    summary = {
        "method": request.method,
        "path": path,
        "parameter_count": parameter_count,
        "status": status_code,
    }
    log_event(
        event_type=getattr(g, "event_type", "request"),
        risk_level=getattr(g, "risk_level", "low"),
        detection_reason=getattr(g, "detection_reason", "Request processed."),
        action_taken=getattr(g, "action_taken", "allowed"),
        request_summary=summary,
    )
    g.event_logged = True


app = create_app()


if __name__ == "__main__":
    local_only = app.config["HOST"] in {"127.0.0.1", "localhost", "::1"}
    if not app.config["REQUIRE_LOGIN"] and not local_only:
        raise SystemExit(
            "Refusing to start: sign-in is off, so the app only listens on this computer. "
            "Set CYBERSHIELD_REQUIRE_LOGIN=true to use it on a network."
        )
    if app.config["DEMO_ACCOUNTS"] and not local_only:
        raise SystemExit(
            "Refusing to start: the demo passwords are public, so the app only listens on this "
            "computer. Create your own user with 'flask --app app set-password NAME', then set "
            "CYBERSHIELD_DEMO_ACCOUNTS=false, which switches the demo passwords off."
        )
    app.run(
        host=app.config["HOST"],
        port=app.config["PORT"],
        debug=app.config["DEBUG"],
    )
