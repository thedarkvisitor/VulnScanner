import csv
from typing import List

from ..models import Finding, Severity, Category


_SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


# PingCastle CSV structures can vary. We try to map common columns.

def parse_pingcastle_csv(path: str) -> List[Finding]:
    findings: List[Finding] = []
    with open(path, newline='', encoding='utf-8', errors='ignore') as f:
        reader = csv.DictReader(f)
        for row in reader:
            title = row.get("Title") or row.get("RuleTitle") or row.get("ShortName") or "AD Risk"
            description = row.get("Description") or row.get("Technical Explanation") or ""
            host = row.get("ComputerName") or row.get("Target") or None
            risk_str = (
                row.get("RiskLevel")
                or row.get("Severity")
                or row.get("Risk")
                or "Medium"
            )
            severity = _SEVERITY_MAP.get(str(risk_str).strip().lower(), Severity.MEDIUM)

            findings.append(
                Finding(
                    source="pingcastle",
                    title=title,
                    description=description,
                    severity=severity,
                    category=Category.ACTIVE_DIRECTORY,
                    host=host,
                )
            )
    return findings