"""Entry point for public hosting: ``gunicorn wsgi:app``. On your own computer use ``python app.py``.

Run exactly one worker process. Rate limits and sign-in lockouts are kept in memory, so a second
process would count separately.
"""

import os

from config import Config

ADMIN_USER = os.environ.get("CYBERSHIELD_ADMIN_USER", "").strip()
ADMIN_PASSWORD = os.environ.get("CYBERSHIELD_ADMIN_PASSWORD", "")

if Config.DEMO_ACCOUNTS:
    raise SystemExit(
        "Refusing to start: the demo passwords are public. Set CYBERSHIELD_DEMO_ACCOUNTS=false."
    )
if Config.DEBUG:
    raise SystemExit("Refusing to start: debug mode is unsafe in public. Remove CYBERSHIELD_DEBUG.")
if not os.environ.get("CYBERSHIELD_SECRET_KEY"):
    raise SystemExit("Refusing to start: set CYBERSHIELD_SECRET_KEY to a long random value.")
if Config.REQUIRE_LOGIN and not (
    1 <= len(ADMIN_USER) <= 80 and 12 <= len(ADMIN_PASSWORD) <= 256
):
    raise SystemExit(
        "Refusing to start: set CYBERSHIELD_ADMIN_USER, and CYBERSHIELD_ADMIN_PASSWORD "
        "with 12 to 256 characters."
    )

from app import app  # noqa: E402  (the checks above must run before the database is created)
from database import DEMO_USERS, set_password  # noqa: E402

if any(ADMIN_PASSWORD == password for _, password in DEMO_USERS):
    raise SystemExit("Refusing to start: choose a password that is not printed in the README.")


class ClientAddress:
    """Use the visitor's address, which the host's proxy sends in a header, for rate limits.

    Set CYBERSHIELD_CLIENT_IP_HEADER only to a header that the proxy always overwrites.
    Otherwise a visitor could invent an address and avoid the limits.
    """

    def __init__(self, wsgi_app, header):
        self.wsgi_app = wsgi_app
        self.key = "HTTP_" + header.upper().replace("-", "_")

    def __call__(self, environ, start_response):
        address = environ.get(self.key, "").strip()
        if address:
            environ["REMOTE_ADDR"] = address
        return self.wsgi_app(environ, start_response)


# Hosting always uses HTTPS, so browsers may send the session cookie over HTTPS only.
app.config["SESSION_COOKIE_SECURE"] = True


@app.after_request
def require_https(response):
    response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


client_ip_header = os.environ.get("CYBERSHIELD_CLIENT_IP_HEADER", "").strip()
if client_ip_header:
    app.wsgi_app = ClientAddress(app.wsgi_app, client_ip_header)

if app.config["REQUIRE_LOGIN"]:
    # Free hosts erase the database on every restart, so save the account again on each start.
    with app.app_context():
        set_password(ADMIN_USER, ADMIN_PASSWORD)
else:
    app.config["SEPARATE_VISITORS"] = True
    # Claude is paid per use, and without sign-in strangers would spend the owner's money.
    app.config["ASSISTANT_USES_CLAUDE"] = False
