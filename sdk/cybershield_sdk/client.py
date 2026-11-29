import json
import math
import re
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    Request,
    build_opener,
)


_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9._~-]{8,128}$")
_ERROR_CODE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_MAX_RESPONSE_BYTES = 64 * 1024


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


def _open_without_redirects(request, timeout):
    return build_opener(_NoRedirectHandler).open(request, timeout=timeout)


class CyberShieldError(Exception):
    """Base class for SDK errors."""


class CyberShieldAPIError(CyberShieldError):
    def __init__(self, status_code, code, message):
        self.status_code = status_code
        self.code = code
        self.message = message
        super().__init__(f"AI CyberShield API error ({status_code}, {code}): {message}")


class CyberShieldTransportError(CyberShieldError):
    """The API could not be reached or the request timed out."""


class CyberShieldResponseError(CyberShieldError):
    """The API response was not valid JSON in the expected shape."""


class CyberShieldClient:
    __slots__ = ("_api_token", "base_url", "timeout")

    def __init__(self, base_url, api_token, timeout=5.0):
        if not isinstance(base_url, str):
            raise ValueError("base_url must be an HTTPS URL.")
        parsed_url = urlsplit(base_url.strip())
        if (
            parsed_url.scheme not in {"https", "http"}
            or not parsed_url.netloc
            or parsed_url.username is not None
            or parsed_url.password is not None
            or parsed_url.query
            or parsed_url.fragment
            or (
                parsed_url.scheme != "https"
                and parsed_url.hostname not in _LOCAL_HOSTS
            )
        ):
            raise ValueError("base_url must use HTTPS, except for localhost testing.")
        if not isinstance(api_token, str) or not api_token or any(
            character.isspace() for character in api_token
        ):
            raise ValueError("api_token must be a non-empty bearer token.")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise ValueError("timeout must be a positive number.")
        try:
            timeout_value = float(timeout)
        except OverflowError:
            raise ValueError("timeout must be a positive number.") from None
        if not math.isfinite(timeout_value) or timeout_value <= 0:
            raise ValueError("timeout must be a positive number.")

        self.base_url = base_url.strip().rstrip("/")
        self._api_token = api_token
        self.timeout = timeout_value

    def __repr__(self):
        return (
            f"{type(self).__name__}(base_url={self.base_url!r}, "
            "api_token='[REDACTED]', "
            f"timeout={self.timeout!r})"
        )

    def submit_event(self, event, idempotency_key=None):
        if not isinstance(event, dict):
            raise ValueError("event must be a dictionary.")
        if idempotency_key is None:
            idempotency_key = str(uuid.uuid4())
        if (
            not isinstance(idempotency_key, str)
            or not _IDEMPOTENCY_KEY.fullmatch(idempotency_key)
        ):
            raise ValueError("idempotency_key must be 8-128 URL-safe characters.")
        try:
            body = json.dumps(
                event, ensure_ascii=True, separators=(",", ":"), allow_nan=False
            ).encode("utf-8")
        except (TypeError, ValueError) as error:
            raise ValueError("event must contain JSON-compatible values.") from error

        request = Request(
            f"{self.base_url}/api/v1/ingest/events",
            data=body,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {self._api_token}",
                "Content-Type": "application/json",
                "Idempotency-Key": idempotency_key,
            },
            method="POST",
        )
        try:
            with _open_without_redirects(request, self.timeout) as response:
                response_body = response.read(_MAX_RESPONSE_BYTES + 1)
        except HTTPError as error:
            with error:
                response_body = error.read(_MAX_RESPONSE_BYTES + 1)
            self._raise_api_error(error.code, response_body)
        except (URLError, TimeoutError, OSError):
            raise CyberShieldTransportError(
                "Could not reach AI CyberShield or the request timed out."
            ) from None

        if len(response_body) > _MAX_RESPONSE_BYTES:
            raise CyberShieldResponseError(
                "AI CyberShield returned an oversized response."
            )
        try:
            result = json.loads(response_body)
        except (UnicodeDecodeError, ValueError):
            raise CyberShieldResponseError(
                "AI CyberShield returned an invalid JSON response."
            ) from None
        if not isinstance(result, dict):
            raise CyberShieldResponseError(
                "AI CyberShield returned an unexpected response."
            )
        return result

    def _raise_api_error(self, status_code, response_body):
        code = "request_failed"
        message = "The event could not be submitted."
        try:
            result = json.loads(response_body)
            error = result.get("error", {}) if isinstance(result, dict) else {}
            if isinstance(error, dict):
                candidate_code = error.get("code")
                candidate_message = error.get("message")
                if isinstance(candidate_code, str) and _ERROR_CODE.fullmatch(
                    candidate_code
                ):
                    code = candidate_code
                if isinstance(candidate_message, str):
                    message = candidate_message[:240].replace(
                        self._api_token, "[REDACTED]"
                    )
        except (UnicodeDecodeError, ValueError):
            pass
        raise CyberShieldAPIError(status_code, code, message) from None
