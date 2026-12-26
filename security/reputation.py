"""IP and domain reputation from DNS, registration data, public lists and optional services."""

import ipaddress
import re
from datetime import datetime, timezone
from urllib.parse import quote

import dns.exception
import dns.resolver
import dns.reversename

from security.net import FetchError, is_public_ip, service_json
from security.results import ScanResult
from security.url_features import InvalidUrl, brand_label, impersonated_brand, parse_url

VT = "https://www.virustotal.com/api/v3/"


class InvalidIndicator(ValueError):
    pass


def lookup(name, record):
    """Return DNS answers, [] when there are none, or None when the lookup failed."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4
    try:
        return [answer.to_text() for answer in resolver.resolve(name, record)]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.exception.DNSException, OSError):
        return None


def _vt(path, key, caller):
    status, data = caller(VT + path, headers={"x-apikey": key})
    if status == 404:
        return None
    if status == 429:
        raise FetchError("The VirusTotal quota is used up. Try again later.")
    if status in {401, 403}:
        raise FetchError("VirusTotal rejected the API key.")
    if status != 200:
        raise FetchError(f"VirusTotal answered with HTTP {status}.")
    return data["data"]["attributes"]["last_analysis_stats"]


def _virustotal(path, key, result, caller):
    if not key:
        result.check("VirusTotal", "skipped", "Needs a free API key")
        return 0
    try:
        stats = _vt(path, key, caller)
    except (FetchError, KeyError, TypeError) as error:
        result.check("VirusTotal", "failed",
                     str(error) if isinstance(error, FetchError) else "Unexpected answer")
        return 0
    if stats is None:
        result.check("VirusTotal", "done", "Not seen before")
        return 0
    bad, total = int(stats.get("malicious", 0)), sum(int(v) for v in stats.values())
    result.check("VirusTotal", "done", f"{bad} of {total} engines flag it")
    if bad:
        result.find("critical" if bad >= 5 else "medium", "Flagged on VirusTotal",
                    f"{bad} of {total} security engines report it as malicious.", "VirusTotal")
    return bad


def virustotal_file(digest, key, result, caller=service_json):
    """Look up a hash. The file itself is never uploaded."""
    return _virustotal(f"files/{digest}", key, result, caller)


def rdap(kind, value, caller=service_json):
    status, data = caller(f"https://rdap.org/{kind}/{quote(value)}", timeout=10)
    if status == 404:
        return None
    if status != 200 or not isinstance(data, dict):
        raise FetchError(f"Registration service answered with HTTP {status}.")
    return data


def _entity_name(data, role):
    for entity in data.get("entities", []):
        if role in entity.get("roles", []):
            for item in (entity.get("vcardArray") or [None, []])[1]:
                if item[0] == "fn":
                    return str(item[3])[:120]
    return None


def scan_indicator(raw, feeds, vt_key=None, abuse_key=None, caller=service_json, resolver=lookup):
    text = (raw or "").strip().lower().rstrip(".")
    if not text or len(text) > 253:
        raise InvalidIndicator("Enter an IP address or a domain name.")
    try:
        address = str(ipaddress.ip_address(text.strip("[]")))
    except ValueError:
        try:
            parsed = parse_url(text)
        except InvalidUrl as error:
            raise InvalidIndicator("Enter a valid IP address or domain name.") from error
        if parsed.is_ip:
            address = parsed.host
        else:
            return _scan_domain(parsed, feeds, vt_key, caller, resolver)
    if not is_public_ip(address):
        raise InvalidIndicator("This address is private or reserved, so it has no public reputation.")
    return _scan_ip(address, feeds, vt_key, abuse_key, caller, resolver)


def _check_list(result, feeds, address, label="Address"):
    listed = feeds.match_ip(address)
    if listed == "unavailable":
        return None
    if listed:
        result.find("high", f"{label} is on an attack blocklist",
                    f"{address} is inside {listed}, listed by FireHOL level 1.", "FireHOL")
    return bool(listed)


def _scan_ip(address, feeds, vt_key, abuse_key, caller, resolver):
    result = ScanResult(kind="reputation", target=address)
    result.facts["Type"] = f"IPv{ipaddress.ip_address(address).version} address"
    listed = _check_list(result, feeds, address)
    result.check("Attack blocklist", "failed" if listed is None else "done",
                 "The list could not be downloaded" if listed is None
                 else "Listed" if listed else "Not listed")
    names = resolver(str(dns.reversename.from_address(address)), "PTR")
    result.check("Reverse DNS", "failed" if names is None else "done",
                 "Lookup failed" if names is None else "")
    result.facts["Reverse DNS"] = ", ".join(n.rstrip(".") for n in names or []) or "None"
    try:
        data = rdap("ip", address, caller)
        if data:
            result.facts["Network"] = str(data.get("name") or "Unknown")
            result.facts["Country"] = str(data.get("country") or "Not stated")
            result.facts["Owner"] = _entity_name(data, "registrant") or "Not stated"
        result.check("Registration data", "done")
    except FetchError as error:
        result.check("Registration data", "failed", str(error))
    _virustotal(f"ip_addresses/{address}", vt_key, result, caller)
    if not abuse_key:
        result.check("AbuseIPDB", "skipped", "Needs a free API key")
    else:
        try:
            status, data = caller(
                f"https://api.abuseipdb.com/api/v2/check?ipAddress={quote(address)}&maxAgeInDays=90",
                headers={"Key": abuse_key, "Accept": "application/json"})
            if status != 200:
                raise FetchError(f"AbuseIPDB answered with HTTP {status}.")
            confidence = int(data["data"]["abuseConfidenceScore"])
            reports = int(data["data"]["totalReports"])
            result.check("AbuseIPDB", "done", f"{confidence}% abuse confidence")
            if confidence >= 25:
                result.find("high" if confidence >= 75 else "medium", "Reported for abuse",
                            f"{reports} reports in 90 days, {confidence}% confidence.", "AbuseIPDB")
        except (FetchError, KeyError, TypeError, ValueError) as error:
            result.check("AbuseIPDB", "failed",
                         str(error) if isinstance(error, FetchError) else "Unexpected answer")
    _decide(result)
    return result


def _scan_domain(parsed, feeds, vt_key, caller, resolver):
    host, domain = parsed.host, parsed.registered_domain
    result = ScanResult(kind="reputation", target=host)
    result.facts["Type"] = "Domain"
    brand = impersonated_brand(parsed)
    if brand:
        result.find("high", f"Uses the name {brand_label(brand)} on an unrelated domain",
                    f"{domain} is not a domain that {brand_label(brand)} uses.", "Name rules")
    result.check("Name rules", "done")

    records = {kind: resolver(host, kind) for kind in ("A", "AAAA")}
    records.update({kind: resolver(domain, kind) for kind in ("MX", "NS", "TXT")})
    policy = resolver(f"_dmarc.{domain}", "TXT")
    if all(value is None for value in records.values()):
        result.check("DNS records", "failed", "Lookups failed")
    else:
        addresses = (records["A"] or []) + (records["AAAA"] or [])
        # Every working domain has name servers. Without them the resolver is filtering answers or
        # the domain does not exist, so an empty answer for another record proves nothing.
        complete = bool(records["NS"])
        count = f"{len(addresses)} address{'' if len(addresses) == 1 else 'es'}"
        result.check("DNS records", "done" if complete else "failed",
                     count if complete else "Incomplete answers, or the domain does not exist")
        missing = "None" if complete else "Not available"
        result.facts["Addresses"] = ", ".join(addresses[:6]) or missing
        result.facts["Name servers"] = ", ".join(n.rstrip(".") for n in (records["NS"] or [])[:4]) or missing
        result.facts["Mail servers"] = ", ".join(
            m.split()[-1].rstrip(".") for m in (records["MX"] or [])[:3]) or missing
        if complete and not addresses and None not in (records["A"], records["AAAA"]):
            result.find("low", "Domain has no address", "It does not currently point to a server.", "DNS")
        if complete and records["TXT"] is not None and policy is not None:
            sender_policy = any("v=spf1" in text.lower() for text in records["TXT"])
            dmarc = next((text for text in policy if "v=dmarc1" in text.lower()), None)
            enforced = bool(dmarc and re.search(r"\bp=(?:reject|quarantine)", dmarc, re.I))
            result.facts["Email protection"] = (
                f"SPF {'present' if sender_policy else 'missing'}, DMARC "
                f"{'enforced' if enforced else 'monitor only' if dmarc else 'missing'}")
            if not dmarc:
                result.find("low", "Email from this domain is easy to forge",
                            "There is no DMARC policy.", "DNS",
                            "Publish a DMARC record at _dmarc." + domain + ".")
        listed = [_check_list(result, feeds, a, "Server address") for a in addresses[:4]
                  if is_public_ip(a)]
        if listed:
            result.check("Attack blocklist", "failed" if None in listed else "done",
                         "The list could not be downloaded" if None in listed
                         else "Listed" if any(listed) else "Not listed")
    match = feeds.match_url(parsed)
    result.check("Live phishing list", "failed" if match == "unavailable" else "done",
                 "The list could not be downloaded" if match == "unavailable"
                 else "Listed" if match else "Not listed")
    if match in {"url", "host"}:
        result.find("high", "Host appears on a live phishing list",
                    "OpenPhish currently lists a page on this host.", "OpenPhish")
    try:
        data = rdap("domain", domain, caller)
        if data is None:
            result.check("Registration data", "done", "No record found")
        else:
            created = next((event.get("eventDate") for event in data.get("events", [])
                            if event.get("eventAction") == "registration"), None)
            result.facts["Registrar"] = _entity_name(data, "registrar") or "Not stated"
            if created:
                moment = datetime.fromisoformat(created.replace("Z", "+00:00"))
                if moment.tzinfo is None:
                    moment = moment.replace(tzinfo=timezone.utc)
                age = (datetime.now(timezone.utc) - moment).days
                result.facts["Registered"] = f"{moment:%Y-%m-%d} ({age:,} days ago)"
                if age < 90:
                    result.find("high" if age < 30 else "medium", "Domain is very new",
                                f"It was registered {age} days ago. Most phishing domains are new.",
                                "Registration data")
            result.check("Registration data", "done")
    except (FetchError, ValueError) as error:
        result.check("Registration data", "failed",
                     str(error) if isinstance(error, FetchError) else "Unreadable date")
    _virustotal(f"domains/{domain}", vt_key, result, caller)
    _decide(result)
    return result


def _decide(result):
    high = sum(item["severity"] == "high" for item in result.findings)
    medium = sum(item["severity"] == "medium" for item in result.findings)
    low = sum(item["severity"] == "low" for item in result.findings)
    result.score = min(100, high * 45 + medium * 20 + low * 5)
    if result.has("critical") or high >= 2:
        result.verdict, result.score = "malicious", max(result.score, 85)
        result.summary = "Several sources point to abuse. Block or avoid it."
    elif high:
        result.verdict, result.score = "suspicious", max(result.score, 60)
        result.summary = "There is a strong warning sign. Treat it with care."
    elif medium:
        result.verdict, result.score = "caution", max(result.score, 35)
        result.summary = "Something needs a closer look, but nothing proves abuse."
    elif not any(c["status"] == "done" for c in result.checks if c["name"] in
                 {"Attack blocklist", "Live phishing list", "VirusTotal", "AbuseIPDB"}):
        result.verdict = "unknown"
        result.summary = "No reputation source could be reached, so there is no verdict."
    else:
        result.verdict = "clear"
        result.summary = "No reputation source that answered reports abuse."
