# Vulnerability Report Aggregator (AD, Web, Network)

This tool aggregates results from authorized scanners (Nmap XML, Nessus CSV, PingCastle CSV) and generates a Word report (.docx) containing summary tables and charts. It does not perform any active scanning.

## Features
- Parse and normalize findings from:
  - Nmap XML (network ports, optional script results)
  - Nessus CSV (web/app/network vulnerabilities)
  - PingCastle CSV (Active Directory risks)
- Severity and category breakdown
- Word report with tables and graphics

## Install
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage
```
python -m vuln_reporter.cli \
  --nmap sample_data/nmap_sample.xml \
  --nessus sample_data/nessus_sample.csv \
  --pingcastle sample_data/pingcastle_sample.csv \
  --output report.docx
```

You can pass multiple files by repeating flags or by giving directories:
```
python -m vuln_reporter.cli --input-dir sample_data --output report.docx
```

## Notes
- Ensure you only process data you are authorized to access.
- The tool focuses on reporting; it does not execute scans. 
