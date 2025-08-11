import csv
from typing import List

from ..models import Finding, Severity, Category


_RISK_MAP = {
    "Critical": Severity.CRITICAL,
    "High": Severity.HIGH,
    "Medium": Severity.MEDIUM,
    "Low": Severity.LOW,
    "Info": Severity.INFO,
    "None": Severity.INFO,
}


_DEF_HEADERS = {
    "Plugin ID": "plugin_id",
    "CVE": "cve",
    "Risk": "risk",
    "Host": "host",
    "Protocol": "protocol",
    "Port": "port",
    "Name": "name",
    "Description": "description",
    "Solution": "solution",
}


def parse_nessus_csv(path: str) -> List[Finding]:
    findings: List[Finding] = []
    with open(path, newline='', encoding='utf-8', errors='ignore') as f:
        reader = csv.DictReader(f)
        for row in reader:
            risk = row.get("Risk") or row.get("Severity") or "Info"
            severity = _RISK_MAP.get(risk, Severity.INFO)
            name = row.get("Name") or row.get("Plugin Name") or "Finding"
            desc = row.get("Description") or ""
            host = row.get("Host") or row.get("IP Address") or None
            protocol = row.get("Protocol") or None
            port = row.get("Port") or None
            cve = (row.get("CVE") or "").split(',')[0].strip() or None

            # Heuristics to determine category
            category = Category.NETWORK
            title_lower = (name or "").lower()
            if any(k in title_lower for k in ["sql injection", "xss", "csrf", "ssti", "ssrf", "open redirect", "path traversal", "rce", "deserialization", "lfi", "rfi"]):
                category = Category.WEB_APPLICATION

            findings.append(
                Finding(
                    source="nessus",
                    title=name,
                    description=desc,
                    severity=severity,
                    category=category,
                    host=host,
                    port=port,
                    protocol=protocol,
                    cve=cve,
                )
            )
    return findings