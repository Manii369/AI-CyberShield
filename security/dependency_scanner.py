"""Known-vulnerability lookup for project dependencies using the public OSV database."""

import json
import re

from security.net import FetchError, service_json
from security.results import ScanResult

MAX_PACKAGES = 100
MAX_DETAILS = 60
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"


class InvalidManifest(ValueError):
    pass


def parse_manifest(text):
    """Return (ecosystem, [(name, version)], skipped_count)."""
    text = text.strip()
    if not text:
        raise InvalidManifest("Paste the contents of requirements.txt or package.json.")
    if text.startswith("{"):
        return _parse_package_json(text)
    packages, skipped = [], 0
    for line in text.splitlines():
        line = line.split(" #")[0].split(";")[0].strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(
            r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*={2,3}\s*([A-Za-z0-9.!+_-]+)", line)
        if match:
            packages.append((re.sub(r"[-_.]+", "-", match.group(1)).lower(), match.group(2)))
        else:
            skipped += 1
    if not packages:
        raise InvalidManifest(
            "No exact versions were found. Use lines such as flask==3.0.0 (pip freeze writes them)."
        )
    return "PyPI", packages, skipped


def _parse_package_json(text):
    try:
        data = json.loads(text)
    except ValueError as error:
        raise InvalidManifest("This looks like JSON but could not be read.") from error
    packages, skipped = [], 0
    locked = data.get("packages")
    if isinstance(locked, dict):
        for path, entry in locked.items():
            if path and isinstance(entry, dict) and isinstance(entry.get("version"), str):
                packages.append((path.split("node_modules/")[-1], entry["version"]))
        return "npm", list(dict.fromkeys(packages)), 0
    for section in ("dependencies", "devDependencies"):
        entries = data.get(section)
        if not isinstance(entries, dict):
            continue
        for name, spec in entries.items():
            match = re.fullmatch(r"[\^~=v]*(\d+\.\d+\.\d+(?:-[\w.]+)?)", str(spec).strip())
            if match:
                packages.append((name, match.group(1)))
            else:
                skipped += 1
    if not packages:
        raise InvalidManifest("No dependencies with a full version number were found.")
    return "npm", packages, skipped


def severity_of(vulnerability):
    label = str((vulnerability.get("database_specific") or {}).get("severity", "")).upper()
    return {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium",
            "LOW": "low"}.get(label)


def fixed_versions(vulnerability, name):
    fixes = []
    for affected in vulnerability.get("affected", []):
        if str(affected.get("package", {}).get("name", "")).lower() != name.lower():
            continue
        for span in affected.get("ranges", []):
            if span.get("type") == "GIT":
                continue
            fixes += [event["fixed"] for event in span.get("events", []) if "fixed" in event]
    return list(dict.fromkeys(fixes))


def query_osv(ecosystem, packages, caller=service_json):
    """Return [(name, version, [vulnerability ids])]."""
    queries = [{"package": {"name": name, "ecosystem": ecosystem}, "version": version}
               for name, version in packages]
    status, data = caller(OSV_BATCH, payload={"queries": queries}, timeout=15)
    if status != 200 or not data:
        raise FetchError("The OSV database did not accept the request.")
    return [(name, version, [item["id"] for item in (entry or {}).get("vulns", [])])
            for (name, version), entry in zip(packages, data.get("results", []))]


def scan_dependencies(text, caller=service_json):
    ecosystem, packages, skipped = parse_manifest(text)
    packages = list(dict.fromkeys(packages))
    omitted = max(0, len(packages) - MAX_PACKAGES)
    packages = packages[:MAX_PACKAGES]
    result = ScanResult(kind="dependencies", target=f"{len(packages)} {ecosystem} "
                        f"{'package' if len(packages) == 1 else 'packages'}")
    result.facts.update({"Ecosystem": ecosystem, "Packages checked": len(packages)})
    if skipped or omitted:
        result.facts["Packages not checked"] = skipped + omitted
        result.check("Version parsing", "done", f"{skipped + omitted} without an exact version "
                     f"or over the {MAX_PACKAGES}-package limit")
    try:
        matches = query_osv(ecosystem, packages, caller)
    except FetchError as error:
        result.check("OSV database", "failed", str(error))
        result.summary = "The vulnerability database could not be reached, so nothing was checked."
        return result
    lookups, details_missing = 0, 0
    vulnerable = set()
    for name, version, identifiers in matches:
        for identifier in identifiers:
            vulnerable.add(name)
            record = {}
            if lookups < MAX_DETAILS:
                lookups += 1
                try:
                    _, record = caller(OSV_VULN + identifier)
                    record = record or {}
                except FetchError:
                    record = {}
            severity = severity_of(record)
            if severity is None:
                details_missing += 1
            aliases = [a for a in record.get("aliases", []) if a.startswith("CVE-")]
            # PYSEC records repeat GHSA records for the same CVE.
            key = aliases[0] if aliases else identifier
            if any(item.get("key") == key and item.get("package") == name
                   for item in result.findings):
                existing = next(i for i in result.findings
                                if i.get("key") == key and i.get("package") == name)
                if severity and existing["severity"] == "medium" and existing.get("unrated"):
                    existing["severity"], existing["unrated"] = severity, False
                    details_missing -= 1
                continue
            fixes = fixed_versions(record, name)
            result.find(severity or "medium", f"{name} {version}: {key}",
                        (record.get("summary") or record.get("details")
                         or "No description was available.")[:300], "OSV",
                        f"Fixed in {', '.join(fixes[:4])}." if fixes else None)
            result.findings[-1].update({"key": key, "package": name, "unrated": severity is None,
                                        "link": f"https://osv.dev/vulnerability/{identifier}"})
    unrated = sum(1 for item in result.findings if item.get("unrated"))
    result.check("OSV database", "done", f"{len(result.findings)} known "
                 f"{'vulnerability' if len(result.findings) == 1 else 'vulnerabilities'}"
                 + (f", {unrated} without a severity rating (shown as medium)" if unrated else ""))
    result.facts["Vulnerable packages"] = len(vulnerable)
    weights = {"critical": 40, "high": 25, "medium": 10, "low": 4, "info": 0}
    result.score = min(100, sum(weights[item["severity"]] for item in result.findings))
    subject = "1 package has" if len(vulnerable) == 1 else f"{len(vulnerable)} packages have"
    if result.has("critical", "high"):
        result.verdict = "suspicious"
        result.summary = f"{subject} known vulnerabilities, some of them serious."
    elif result.findings:
        result.verdict = "caution"
        result.summary = f"{subject} known vulnerabilities."
    else:
        result.verdict = "clear"
        result.summary = "No known vulnerabilities are listed for these versions."
    return result
