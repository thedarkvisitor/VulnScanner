from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Dict, List

from .models import Finding, Severity, Category


@dataclass
class AggregatedSummary:
    total_findings: int
    by_severity: Dict[Severity, int]
    by_category: Dict[Category, int]


def aggregate_findings(findings: List[Finding]) -> AggregatedSummary:
    severity_counts: Counter = Counter()
    category_counts: Counter = Counter()

    for f in findings:
        severity_counts[f.severity] += 1
        category_counts[f.category] += 1

    # Ensure all keys present
    for s in Severity:
        _ = severity_counts[s]
    for c in Category:
        _ = category_counts[c]

    return AggregatedSummary(
        total_findings=len(findings),
        by_severity=dict(severity_counts),
        by_category=dict(category_counts),
    )


def group_findings_by_host(findings: List[Finding]) -> Dict[str, List[Finding]]:
    grouped = defaultdict(list)
    for f in findings:
        key = f.host or "(no host)"
        grouped[key].append(f)
    return dict(grouped)