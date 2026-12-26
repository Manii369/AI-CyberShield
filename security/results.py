"""Shared result format for every scanner."""

from dataclasses import asdict, dataclass, field

VERDICTS = ("clear", "caution", "suspicious", "malicious", "unknown")
# Website and dependency scans find weaknesses rather than threats, so they use other words.
WEAKNESS_LABELS = {"clear": "No issues found", "caution": "Needs attention", "suspicious": "At risk"}
SEVERITIES = ("critical", "high", "medium", "low", "info")


def verdict_label(verdict, kind=None):
    if kind in {"website", "dependencies"} and verdict in WEAKNESS_LABELS:
        return WEAKNESS_LABELS[verdict]
    return "No threat found" if verdict == "clear" else verdict.title()


@dataclass
class ScanResult:
    kind: str
    target: str
    verdict: str = "unknown"
    score: int = 0
    summary: str = ""
    findings: list = field(default_factory=list)
    checks: list = field(default_factory=list)
    facts: dict = field(default_factory=dict)
    extra: dict = field(default_factory=dict)

    def find(self, severity, title, detail, source, fix=None):
        if severity not in SEVERITIES:
            raise ValueError(severity)
        self.findings.append(
            {"severity": severity, "title": title, "detail": detail, "source": source, "fix": fix}
        )

    def check(self, name, status, note=""):
        """Record what was actually done: 'done', 'skipped' or 'failed'."""
        if status not in {"done", "skipped", "failed"}:
            raise ValueError(status)
        self.checks.append({"name": name, "status": status, "note": note})

    def sort_findings(self):
        self.findings.sort(key=lambda item: SEVERITIES.index(item["severity"]))

    def has(self, *severities):
        return any(item["severity"] in severities for item in self.findings)

    def to_dict(self):
        self.sort_findings()
        return asdict(self)
