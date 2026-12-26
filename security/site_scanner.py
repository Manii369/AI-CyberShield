"""Website configuration scan. Sends a handful of ordinary requests; it never attacks a site."""

import re
from urllib.parse import urljoin

from security.dependency_scanner import fixed_versions, query_osv, severity_of, OSV_VULN
from security.net import BlockedTarget, FetchError, fetch, service_json
from security.page_inspector import library_versions, parse_page
from security.results import ScanResult
from security.url_features import parse_url

SENSITIVE_FILES = (
    ("/.git/HEAD", re.compile(r"\Aref: refs/|\A[0-9a-f]{40}\s*\Z"), "critical",
     "Source code repository is public", "Anyone can download the site's code and its history.",
     "Block access to the .git folder in the web server."),
    ("/.env", re.compile(r"^[A-Z][A-Z0-9_]{2,}\s*=", re.M), "critical",
     "Settings file with secrets is public", "The .env file usually holds passwords and API keys.",
     "Remove the file from the public folder and change every secret in it."),
)


def check_headers(result, response, https):
    source = "Response headers"
    policy = response.header("Content-Security-Policy") or ""
    if https and not response.header("Strict-Transport-Security"):
        result.find("medium", "HTTPS is not enforced for return visits",
                    "The Strict-Transport-Security header is missing.", source,
                    "Send: Strict-Transport-Security: max-age=31536000; includeSubDomains")
    if not policy:
        result.find("medium", "No content security policy",
                    "Injected scripts would run without restriction.", source,
                    "Start with: Content-Security-Policy: default-src 'self'")
    elif re.search(r"script-src[^;]*'unsafe-inline'", policy) and not re.search(
        r"'(?:nonce-|sha\d{3}-|strict-dynamic)", policy
    ):
        result.find("low", "Content security policy allows inline scripts",
                    "'unsafe-inline' weakens protection against injected scripts.", source,
                    "Move scripts to files, or use nonces.")
    if not response.header("X-Frame-Options") and "frame-ancestors" not in policy:
        result.find("medium", "Page can be framed by other sites",
                    "Attackers could overlay it to trick people into clicking.", source,
                    "Send: X-Frame-Options: DENY")
    if (response.header("X-Content-Type-Options") or "").lower() != "nosniff":
        result.find("low", "Browser may guess file types",
                    "The X-Content-Type-Options header is missing.", source,
                    "Send: X-Content-Type-Options: nosniff")
    if not response.header("Referrer-Policy"):
        result.find("info", "No referrer policy", "Page addresses may be shared with other sites.",
                    source, "Send: Referrer-Policy: strict-origin-when-cross-origin")
    for name in ("Server", "X-Powered-By"):
        value = response.header(name)
        if value and re.search(r"\d+\.\d+", value):
            result.find("low", "Software version is visible",
                        f"The {name} header says “{value[:80]}”.", source,
                        "Hide version numbers in the server configuration.")
    if (response.header("Access-Control-Allow-Origin") == "https://cors-check.invalid"
            and (response.header("Access-Control-Allow-Credentials") or "").lower() == "true"):
        result.find("high", "Any website can read private responses",
                    "The server accepts every origin together with cookies.", source,
                    "Allow only a fixed list of trusted origins.")
    for cookie in response.header_list("Set-Cookie"):
        name = cookie.split("=", 1)[0].strip()[:60]
        flags = {part.strip().split("=")[0].lower() for part in cookie.split(";")[1:]}
        missing = [label for key, label in (("secure", "Secure"), ("httponly", "HttpOnly"),
                                            ("samesite", "SameSite")) if key not in flags]
        if missing and not (missing == ["Secure"] and not https):
            session = bool(re.search(r"sess|auth|token|sid", name, re.I))
            result.find("medium" if session else "low", f"Cookie “{name}” lacks protection",
                        f"Missing: {', '.join(missing)}.", "Cookies",
                        "Set Secure, HttpOnly and SameSite on cookies.")
    result.check("Response headers and cookies", "done")


def check_page(result, response, https, caller):
    page = parse_page(response.text)
    if https:
        insecure = [r for r in page.resources if r.strip().lower().startswith("http://")]
        if insecure:
            result.find("medium", "Secure page loads insecure content",
                        f"{len(insecure)} resources use plain HTTP.", "Page content",
                        "Load every resource over HTTPS.")
    if not https and (page.loose_password or any(form["password"] for form in page.forms)):
        result.find("high", "Password form on an unencrypted page",
                    "Passwords typed here can be read on the network.", "Page content",
                    "Serve the whole site over HTTPS.")
    result.check("Page content", "done")
    libraries = library_versions(page)
    if not libraries:
        result.check("JavaScript libraries", "done", "No versioned libraries recognised")
        return
    result.facts["Libraries"] = ", ".join(f"{n} {v}" for n, v in libraries.items())
    try:
        for name, version, identifiers in query_osv("npm", list(libraries.items()), caller):
            if not identifiers:
                continue
            worst, fixes = "low", []
            order = ("critical", "high", "medium", "low")
            for identifier in identifiers[:8]:
                _, record = caller(OSV_VULN + identifier)
                severity = severity_of(record or {}) or "medium"
                worst = min(worst, severity, key=order.index)
                fixes += fixed_versions(record or {}, name)
            result.find("high" if worst == "critical" else worst,
                        f"Outdated library: {name} {version}",
                        f"{len(identifiers)} known vulnerabilities in the OSV database.", "OSV",
                        f"Update {name}. Fixes were released in {', '.join(dict.fromkeys(fixes))}."
                        if fixes else f"Update {name}.")
        result.check("JavaScript libraries", "done", f"{len(libraries)} checked")
    except FetchError as error:
        result.check("JavaScript libraries", "failed", str(error))


def check_exposed_files(result, origin, options):
    answered = 0
    for path, pattern, severity, title, detail, fix in SENSITIVE_FILES:
        try:
            reply = options["fetcher"](origin + path, max_redirects=0, max_body=4096,
                                       allow_private=options["allow_private"],
                                       ssl_context=options["ssl_context"])
        except FetchError:
            continue
        answered += 1
        if reply.status == 200 and "html" not in (reply.header("Content-Type") or "").lower() \
                and pattern.search(reply.text):
            result.find(severity, title, detail, f"Request to {path}", fix)
    result.check("Exposed files", "done" if answered else "failed", f"{answered} of 2 answered")


def scan_site(raw, allow_private=False, fetcher=fetch, caller=service_json, ssl_context=None):
    parsed = parse_url(raw)
    explicit_http = raw.strip().lower().startswith("http://")
    port = f":{parsed.port}" if parsed.port else ""
    host = f"[{parsed.host}]" if ":" in parsed.host else parsed.host
    result = ScanResult(kind="website", target=parsed.host + port)
    options = {"allow_private": allow_private, "fetcher": fetcher, "ssl_context": ssl_context}
    headers = {"Origin": "https://cors-check.invalid"}
    response, tls_error = None, None
    if not (explicit_http and parsed.port):
        try:
            response = fetcher(f"https://{host}{port}{parsed.path or '/'}", headers=headers,
                               allow_private=allow_private, ssl_context=ssl_context)
        except BlockedTarget:
            raise
        except FetchError as error:
            tls_error = str(error)
    if response is None:
        # Failing here means that nothing could be scanned, so let the error reach the user.
        response = fetcher(f"http://{host}{port}{parsed.path or '/'}", headers=headers,
                           allow_private=allow_private, ssl_context=ssl_context)
        if response.url.startswith("http://"):
            result.find("high", "Site is not served over HTTPS",
                        tls_error or "The address uses plain HTTP.", "Connection",
                        "Install a certificate, for example a free one from Let's Encrypt.")
        elif tls_error:
            result.find("medium", "HTTPS address does not work directly", tls_error, "Connection",
                        "Fix the certificate for this host name.")
    https = response.url.startswith("https://")
    result.facts.update({"Final address": response.url, "Status": f"HTTP {response.status}",
                         "Server address": response.ip})
    if response.tls:
        tls = response.tls
        result.facts["TLS"] = f"{tls['version']}, {tls['cipher']}"
        result.facts["Certificate"] = f"Issued by {tls['issuer']}"
        if tls["days_left"] is not None:
            result.facts["Certificate expires"] = f"In {tls['days_left']} days"
            if tls["days_left"] < 14:
                result.find("medium", "Certificate expires soon",
                            f"{tls['days_left']} days are left.", "Connection", "Renew it now.")
        result.check("TLS certificate", "done", tls["version"])
    else:
        result.check("TLS certificate", "skipped" if explicit_http and parsed.port else "failed",
                     tls_error or "Plain HTTP was requested")
    if https and not parsed.port:
        try:
            plain = fetcher(f"http://{host}/", max_redirects=3, allow_private=allow_private,
                            ssl_context=ssl_context)
            if plain.url.startswith("http://"):
                result.find("medium", "Plain HTTP is still available",
                            "Visitors who type the address without https stay unencrypted.",
                            "Connection", "Redirect every HTTP request to HTTPS.")
            result.check("Redirect to HTTPS", "done")
        except FetchError:
            result.check("Redirect to HTTPS", "done", "Plain HTTP is closed")
    if response.status >= 400:
        result.find("info", "Page returned an error",
                    f"HTTP {response.status}. The results describe the error page.", "Connection")
    check_headers(result, response, https)
    if "html" in (response.header("Content-Type") or "html").lower():
        check_page(result, response, https, caller)
    check_exposed_files(result, urljoin(response.url, "/").rstrip("/"), options)
    _grade(result)
    return result


def _grade(result):
    weights = {"critical": 45, "high": 25, "medium": 10, "low": 4, "info": 0}
    lost = sum(weights[item["severity"]] for item in result.findings)
    health = max(0, 100 - lost)
    result.score = 100 - health
    grade = next(letter for limit, letter in ((90, "A"), (75, "B"), (60, "C"), (45, "D"), (0, "F"))
                 if health >= limit)
    result.extra["grade"] = grade
    problems = sum(item["severity"] != "info" for item in result.findings)
    if result.has("critical", "high"):
        result.verdict = "suspicious"
        result.summary = f"Grade {grade}. At least one serious weakness needs fixing."
    elif problems:
        result.verdict = "caution"
        noun = "setting" if problems == 1 else "settings"
        result.summary = f"Grade {grade}. {problems} {noun} can be improved."
    else:
        result.verdict = "clear"
        result.summary = f"Grade {grade}. No weaknesses were found in the settings that were checked."
