import hashlib
import os
import re
import secrets
import smtplib
from email.message import EmailMessage
from email.utils import parseaddr
from pathlib import Path

from flask import current_app


_EMAIL_PATTERN = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
_USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


class EmailDeliveryError(Exception):
    pass


def new_token():
    token = secrets.token_urlsafe(32)
    return token, hash_token(token)


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def normalize_email(email):
    if not isinstance(email, str):
        return None
    normalized = email.strip().lower()
    if len(normalized) > 254 or not _EMAIL_PATTERN.fullmatch(normalized):
        return None
    local, domain = normalized.rsplit("@", 1)
    if len(local) > 64 or ".." in local:
        return None
    return normalized


def valid_username(username):
    return isinstance(username, str) and _USERNAME_PATTERN.fullmatch(username) is not None


def validate_password(password):
    if not isinstance(password, str) or not 12 <= len(password) <= 256:
        return False
    groups = (
        any(character.islower() for character in password),
        any(character.isupper() for character in password),
        any(character.isdigit() for character in password),
        any(not character.isalnum() for character in password),
    )
    return sum(groups) >= 3


def send_email(recipient, subject, body):
    provider = current_app.config["EMAIL_PROVIDER"]
    sender = current_app.config["EMAIL_FROM"] or "AI CyberShield <noreply@localhost>"
    if "\r" in sender or "\n" in sender or not parseaddr(sender)[1]:
        raise EmailDeliveryError("Email sender configuration is invalid.")
    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = subject
    message.set_content(body)

    if provider == "development_file":
        if not current_app.config["DEMO_MODE"]:
            raise EmailDeliveryError("Development email delivery is disabled.")
        outbox = Path(current_app.config["EMAIL_OUTBOX_DIR"])
        outbox.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(outbox, 0o700)
        path = outbox / f"{secrets.token_hex(16)}.eml"
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(message.as_bytes())
        except OSError:
            path.unlink(missing_ok=True)
            raise EmailDeliveryError("Development email could not be written.") from None
        return

    if provider != "smtp" or not current_app.config["SMTP_HOST"]:
        raise EmailDeliveryError("Email delivery is not configured.")

    try:
        with smtplib.SMTP(
            current_app.config["SMTP_HOST"],
            current_app.config["SMTP_PORT"],
            timeout=5,
        ) as server:
            server.ehlo()
            if current_app.config["SMTP_USE_TLS"]:
                server.starttls()
                server.ehlo()
            username = current_app.config["SMTP_USERNAME"]
            if username:
                server.login(username, current_app.config["SMTP_PASSWORD"])
            server.send_message(message)
    except (OSError, smtplib.SMTPException):
        raise EmailDeliveryError("Email provider delivery failed.") from None
