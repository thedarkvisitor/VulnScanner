import argparse
import glob
import os
from typing import Iterable, List

from .models import Finding
from .parsers.nmap_parser import parse_nmap_xml
from .parsers.nessus_parser import parse_nessus_csv
from .parsers.pingcastle_parser import parse_pingcastle_csv
from .report.builder import ReportBuilder


def iter_files(paths: Iterable[str]) -> Iterable[str]:
    for p in paths:
        if os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                for fn in files:
                    yield os.path.join(root, fn)
        else:
            # Expand globs
            matched = glob.glob(p)
            if matched:
                for m in matched:
                    yield m
            else:
                yield p


def collect_findings_from_paths(paths: Iterable[str]) -> List[Finding]:
    findings: List[Finding] = []
    for path in iter_files(paths):
        lower = path.lower()
        try:
            if lower.endswith(".xml") and ("nmap" in lower or "_nmap" in lower):
                findings.extend(parse_nmap_xml(path))
            elif lower.endswith(".csv") and ("nessus" in lower or "tenable" in lower):
                findings.extend(parse_nessus_csv(path))
            elif lower.endswith(".csv") and ("pingcastle" in lower or "ad" in lower):
                findings.extend(parse_pingcastle_csv(path))
            else:
                # Heuristic: try parsers by extension
                if lower.endswith(".xml"):
                    findings.extend(parse_nmap_xml(path))
                elif lower.endswith(".csv"):
                    # Try Nessus then PingCastle
                    found_before = len(findings)
                    findings.extend(parse_nessus_csv(path))
                    if len(findings) == found_before:
                        findings.extend(parse_pingcastle_csv(path))
        except Exception:
            # Continue on parser errors; robust batch processing
            continue
    return findings


def main():
    parser = argparse.ArgumentParser(description="Vulnerability report aggregator (AD, Web, Network)")
    parser.add_argument("--nmap", nargs="*", default=[], help="Nmap XML file(s) or directory")
    parser.add_argument("--nessus", nargs="*", default=[], help="Nessus CSV file(s) or directory")
    parser.add_argument("--pingcastle", nargs="*", default=[], help="PingCastle CSV file(s) or directory")
    parser.add_argument("--input-dir", nargs="*", default=[], help="Directory with mixed inputs")
    parser.add_argument("--output", required=True, help="Output Word report path (.docx)")
    parser.add_argument("--title", default="Vulnerability Assessment Report", help="Report title")

    args = parser.parse_args()

    paths: List[str] = []
    paths.extend(args.nmap)
    paths.extend(args.nessus)
    paths.extend(args.pingcastle)
    paths.extend(args.input_dir)

    findings = collect_findings_from_paths(paths)
    builder = ReportBuilder(title=args.title)
    builder.build(findings, args.output)
    print(f"Report written to {args.output} with {len(findings)} findings")


if __name__ == "__main__":
    main()