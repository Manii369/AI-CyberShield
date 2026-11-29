import re


RULE_VERSION = "web-rules-v1"


SQLI_PATTERNS = (
    re.compile(
        r"(?:'|%27)\s*(?:or|and)\s+(?:'[^']*'?|[\w-]+)\s*=\s*(?:'[^']*'?|[\w-]+)",
        re.I,
    ),
    re.compile(r"\bunion\s+(?:all\s+)?select\b", re.I),
    re.compile(r"\b(?:drop|alter|truncate)\s+table\b", re.I),
    re.compile(r"(?:--|/\*|\*/|;)\s*(?:select|drop|insert|update|delete)\b", re.I),
    re.compile(r"\b(?:sleep|benchmark)\s*\(", re.I),
)

XSS_PATTERNS = (
    re.compile(r"<\s*script\b", re.I),
    re.compile(r"\bon\w+\s*=", re.I),
    re.compile(r"(?:javascript|vbscript)\s*:", re.I),
    re.compile(r"<\s*(?:iframe|object|embed|svg)\b", re.I),
)


def inspect_request(request):
    for value in request.args.values():
        finding = inspect_text(value)
        if finding:
            return finding
    for value in request.form.values():
        finding = inspect_text(value)
        if finding:
            return finding
    return None


def inspect_text(value):
    if not isinstance(value, str):
        return None
    sample = value[:4096]
    if any(pattern.search(sample) for pattern in SQLI_PATTERNS):
        return (
            "sql_injection_attempt",
            "high",
            "Input matched a simulated SQL injection signature; no query was executed.",
        )
    if any(pattern.search(sample) for pattern in XSS_PATTERNS):
        return (
            "xss_attempt",
            "high",
            "Input matched a simulated XSS signature; it was not rendered or executed.",
        )
    return None
