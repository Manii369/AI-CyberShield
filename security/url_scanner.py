"""URL and phishing analysis: trained model, lexical rules, live feed, and the page itself."""

from security.net import FetchError, fetch
from security.page_inspector import inspect_page
from security.results import ScanResult
from security.url_features import (
    HIGH_ABUSE_TLDS,
    OFFICIAL_DOMAINS,
    URL_SHORTENERS,
    brand_label,
    impersonated_brand,
    parse_url,
)

# Suffixes only given to verified institutions.
RESTRICTED_SUFFIXES = (
    ".gov", ".edu", ".mil", ".gov.in", ".nic.in", ".ac.in", ".edu.in", ".gov.uk", ".ac.uk",
    ".gov.au", ".edu.au",
)


def anatomy(parsed):
    """Split a URL into labelled parts for display."""
    parts = [{"text": parsed.scheme + "://", "role": "scheme"}]
    if parsed.has_userinfo:
        parts.append({"text": "…@", "role": "userinfo"})
    if parsed.subdomain:
        parts.append({"text": parsed.subdomain + ".", "role": "subdomain"})
    parts.append({"text": parsed.registered_domain, "role": "domain"})
    if parsed.port:
        parts.append({"text": f":{parsed.port}", "role": "port"})
    if parsed.path and parsed.path != "/":
        parts.append({"text": parsed.path[:200], "role": "path"})
    if parsed.query:
        parts.append({"text": "?" + parsed.query[:200], "role": "query"})
    return parts


def percent(probability):
    """A statistical model is never completely certain, so never print 0% or 100%."""
    return "over 99%" if probability > 0.99 else "under 1%" if probability < 0.01 else f"{probability:.0%}"


def add_rule_findings(result, parsed):
    brand = impersonated_brand(parsed)
    if brand:
        result.find("high", f"Uses the name {brand_label(brand)} on an unrelated domain",
                    f"{parsed.registered_domain} is not a domain that {brand_label(brand)} uses.",
                    "URL rules")
    if parsed.has_userinfo:
        result.find("high", "Text before an @ sign hides the real host",
                    f"The browser ignores it and opens {parsed.host}.", "URL rules")
    if parsed.is_ip:
        result.find("medium", "Raw IP address instead of a name",
                    "Public services rarely ask people to open a numeric address.", "URL rules")
    if "xn--" in parsed.host:
        result.find("medium", "Host uses look-alike characters",
                    f"The name contains non-Latin characters. Its encoded form is {parsed.host}.",
                    "URL rules")
    if parsed.host in URL_SHORTENERS:
        result.find("low", "Shortened link", "The real destination is hidden until it is opened.",
                    "URL rules")
    if parsed.host.rsplit(".", 1)[-1] in HIGH_ABUSE_TLDS:
        result.find("low", "Domain ending is often abused",
                    f".{parsed.host.rsplit('.', 1)[-1]} names are cheap and common in phishing.",
                    "URL rules")
    if parsed.port not in (None, 80, 443):
        result.find("low", "Unusual port", f"The address uses port {parsed.port}.", "URL rules")
    if parsed.subdomain.count(".") >= 3:
        result.find("low", "Many subdomains",
                    "Long chains of subdomains can hide the real domain on small screens.",
                    "URL rules")
    if parsed.scheme == "http":
        result.find("info", "Address does not use HTTPS",
                    "Anything sent to it can be read on the way.", "URL rules")


def decide(result, parsed, listed, probability):
    """Combine evidence. The model alone can never produce a 'malicious' verdict."""
    trusted = parsed.registered_domain in OFFICIAL_DOMAINS
    restricted = parsed.host.endswith(RESTRICTED_SUFFIXES)
    strong = sum(item["severity"] in {"high", "critical"} for item in result.findings)
    minor = sum(item["severity"] in {"medium", "low"} for item in result.findings)
    model_score = 0 if probability is None else round(probability * 100)
    if trusted or restricted:
        model_score = min(model_score, 20)
    score = min(100, max(model_score * 0.6, 0) + strong * 35 + minor * 8)
    if listed == "url":
        result.verdict, score = "malicious", 100
        result.summary = "This exact address is on a live phishing list. Do not open it."
    elif strong >= 2 or (strong and model_score >= 80) or (listed == "host" and model_score >= 80):
        result.verdict, score = "malicious", min(max(score, 85), 95)
        result.summary = "Several independent signs match phishing. Do not enter any details."
    elif strong or listed == "host" or (model_score >= 90 and minor):
        result.verdict, score = "suspicious", min(max(score, 60), 84)
        result.summary = "There are real warning signs. Avoid it unless you can confirm the owner."
    elif model_score >= 70 or minor >= 2:
        result.verdict, score = "caution", min(max(score, 35), 59)
        result.summary = "Some patterns are common in phishing, but there is no direct evidence."
    else:
        result.verdict, score = "clear", min(score, 34)
        result.summary = "No threats were found by the checks that ran."
    if trusted and result.verdict == "clear":
        result.summary = (
            f"{parsed.registered_domain} is a known official domain and no threats were found."
        )
    if probability is None and result.verdict == "clear":
        result.verdict = "unknown"
        result.summary = "The model was not available, so this result is incomplete."
    result.score = round(score)


def scan_url(raw, model, feeds, visit=False, allow_private=False, fetcher=fetch):
    parsed = parse_url(raw)
    result = ScanResult(kind="url", target=parsed.url)
    result.extra["anatomy"] = anatomy(parsed)
    result.facts["Domain"] = parsed.registered_domain
    add_rule_findings(result, parsed)
    result.check("URL rules", "done", "10 structural checks")

    prediction = model.predict(parsed)
    probability = prediction.get("probability")
    if prediction["available"]:
        result.extra["model"] = prediction
        result.check("Phishing model", "done", f"{percent(probability)} phishing-like")
    else:
        result.check("Phishing model", "failed", prediction["reason"])

    final = parsed
    if visit:
        try:
            response = fetcher(parsed.url, allow_private=allow_private)
        except FetchError as error:
            result.check("Page inspection", "failed", str(error))
        else:
            result.check("Page inspection", "done", f"HTTP {response.status} from {response.ip}")
            result.facts["Server address"] = response.ip
            result.facts["Redirects"] = len(response.redirects)
            if response.redirects:
                final = parse_url(response.url)
                result.facts["Final address"] = final.url
                if final.registered_domain != parsed.registered_domain:
                    result.find("low", "Leads to a different site",
                                f"The link ends at {final.registered_domain}.", "Page content")
            kind = (response.header("Content-Type") or "").lower()
            if "html" in kind or not kind:
                inspect_page(result, response.url, response.text)
            else:
                result.facts["Content type"] = kind[:80]
    else:
        result.check("Page inspection", "skipped", "Not requested")

    listed = feeds.match_url(parsed)
    if final is not parsed and listed in {None, "unavailable"}:
        listed = feeds.match_url(final)
    if listed == "unavailable":
        result.check("Live phishing list", "failed", "The list could not be downloaded")
        listed = None
    else:
        result.check("Live phishing list", "done", "Listed" if listed else "Not listed")
    if listed == "url":
        result.find("critical", "On a live phishing list",
                    "OpenPhish currently lists this exact address.", "OpenPhish")
    elif listed == "host":
        result.find("medium", "Host appears on a live phishing list",
                    "OpenPhish lists another page on this host. Shared hosts can be listed "
                    "because of one bad customer.", "OpenPhish")
    decide(result, parsed, listed, probability)
    return result
