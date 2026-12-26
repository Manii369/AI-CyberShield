import re
from urllib.parse import unquote_plus

SQLI_PATTERNS = (
    re.compile(
        r"(?:'|%27)\s*(?:or|and)\s+(?:'[^']*'?|[\w-]+)\s*=\s*(?:'[^']*'?|[\w-]+)",
        re.I,
    ),
    # A condition that compares a value with itself, such as 1=1 or 'a'='a'.
    re.compile(r"\b(?:or|and)\s+(['\"]?)(\w+)\1\s*=\s*(['\"]?)\2\b", re.I),
    # A closing quote or bracket, then a SQL keyword and an operator.
    re.compile(
        r"['\")]\s*(?:or|and|having|group\s+by)\b[^\n]{0,80}?(?:[=<>(]|\blike\b)", re.I
    ),
    re.compile(r"\d\s+(?:or|and)\s+\d+\s*=\s*\d", re.I),
    re.compile(r"'\s*\|\|\s*'", re.I),
    re.compile(r"(?:\w'|\d)\s*(?:--|/\*)\s*$|\w'\s*#\s*$"),
    re.compile(r"\border\s+by\s+\d+\s*(?:--|#)", re.I),
    re.compile(r"\bunion\s+all\s+select\b", re.I),
    re.compile(r"\bxp_cmdshell\b|\binformation_schema\.|\b(?:extractvalue|updatexml)\s*\(", re.I),
    re.compile(r"(?:\d|['\")])\s*union\s+(?:all\s+)?select\b", re.I),
    re.compile(
        r"\bunion\s+(?:all\s+)?select\s+(?:null\b|\*|\d|@@|[\w.]+\s*(?:,|\(|from\b))", re.I
    ),
    re.compile(r"\b(?:drop|alter|truncate)\s+table\b", re.I),
    re.compile(r"(?:--|/\*|\*/|;)\s*(?:select|drop|insert|update|delete)\b", re.I),
    re.compile(r"\b(?:sleep|benchmark|pg_sleep)\s*\(", re.I),
    re.compile(r"\bwaitfor\s+delay\s+['\"]", re.I),
)

XSS_PATTERNS = (
    re.compile(r"<\s*script\b", re.I),
    re.compile(
        r"(?:<[^>]*|[\"'/\s])\bon(?:abort|animation\w+|begin|blur|change|click|copy|dblclick|drag\w*"
        r"|drop|error|focus\w*|hashchange|input|key\w+|load\w*|message|mouse\w+|page\w+|paste"
        r"|pointer\w+|resize|scroll|start|submit|toggle|touch\w+|transition\w+|unload|wheel)\s*=",
        re.I,
    ),
    re.compile(r"(?:javascript|vbscript)\s*:", re.I),
    re.compile(r"<\s*(?:iframe|object|embed|svg)\b", re.I),
)


def inspect_request(request, skip_fields=()):
    """Check every part of a request that a visitor controls.

    ``skip_fields`` names form fields that hold data to analyse, or a password. The route
    treats those as plain data.
    """
    finding = inspect_text(request.path) or inspect_text(request.user_agent.string)
    if finding:
        return finding
    for source, skipped in ((request.args, ()), (request.form, skip_fields)):
        for name, value in source.items(multi=True):
            finding = inspect_text(name)
            if not finding and name not in skipped:
                finding = inspect_text(value)
            if finding:
                return finding
    if request.is_json:
        return _inspect_json(request.get_json(silent=True))
    return None


def _inspect_json(value, depth=0):
    if depth > 8:
        return None
    if isinstance(value, str):
        return inspect_text(value)
    children = ()
    if isinstance(value, dict):
        children = [*value.keys(), *value.values()]
    elif isinstance(value, list):
        children = value
    for child in children:
        finding = _inspect_json(child, depth + 1)
        if finding:
            return finding
    return None


def inspect_text(value):
    if not isinstance(value, str):
        return None
    sample = value[:4096]
    # Attackers often encode input once more than the framework decodes it.
    samples = {sample, unquote_plus(sample)}
    if any(pattern.search(text) for pattern in SQLI_PATTERNS for text in samples):
        return (
            "sql_injection_attempt",
            "high",
            "Input matched a SQL injection signature; no query was executed.",
        )
    if any(pattern.search(text) for pattern in XSS_PATTERNS for text in samples):
        return (
            "xss_attempt",
            "high",
            "Input matched an XSS signature; it was not rendered or executed.",
        )
    return None
