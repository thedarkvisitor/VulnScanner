import os
import tempfile
from datetime import datetime
from typing import List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from docx import Document
from docx.shared import Inches

from ..aggregator import aggregate_findings, group_findings_by_host
from ..models import Finding, Severity, Category


class ReportBuilder:
    def __init__(self, title: str = "Vulnerability Assessment Report"):
        self.title = title

    def _plot_severity_pie(self, findings: List[Finding], out_dir: str) -> str:
        summary = aggregate_findings(findings)
        labels = [s.value for s in Severity]
        sizes = [summary.by_severity.get(s, 0) for s in Severity]
        colors = ["#7f0000", "#d7301f", "#fc8d59", "#fdcc8a", "#cccccc"]
        fig, ax = plt.subplots(figsize=(5, 5))
        total = sum(sizes)
        if total <= 0:
            ax.text(0.5, 0.5, "No findings", ha='center', va='center', fontsize=14)
            ax.axis('off')
        else:
            ax.pie(sizes, labels=labels, autopct='%1.0f', startangle=140, colors=colors)
            ax.axis('equal')
        out_path = os.path.join(out_dir, "severity_pie.png")
        plt.tight_layout()
        fig.savefig(out_path)
        plt.close(fig)
        return out_path

    def _plot_category_bar(self, findings: List[Finding], out_dir: str) -> str:
        summary = aggregate_findings(findings)
        labels = [c.value for c in Category]
        sizes = [summary.by_category.get(c, 0) for c in Category]
        colors = ["#377eb8", "#4daf4a", "#984ea3", "#ff7f00"]
        fig, ax = plt.subplots(figsize=(6, 4))
        if sum(sizes) <= 0:
            ax.text(0.5, 0.5, "No findings", ha='center', va='center', fontsize=14)
            ax.axis('off')
        else:
            ax.bar(labels, sizes, color=colors)
            ax.set_ylabel("Count")
            ax.set_title("Findings by Category")
        out_path = os.path.join(out_dir, "category_bar.png")
        plt.tight_layout()
        fig.savefig(out_path)
        plt.close(fig)
        return out_path

    def build(self, findings: List[Finding], output_path: str) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        doc = Document()

        # Title
        doc.add_heading(self.title, 0)
        doc.add_paragraph(f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}")
        doc.add_paragraph(f"Total findings: {len(findings)}")

        # Charts
        with tempfile.TemporaryDirectory() as tmpdir:
            pie_path = self._plot_severity_pie(findings, tmpdir)
            bar_path = self._plot_category_bar(findings, tmpdir)
            doc.add_heading("Overview Charts", level=1)
            doc.add_picture(pie_path, width=Inches(5.5))
            doc.add_picture(bar_path, width=Inches(5.5))

        # Summary tables
        summary = aggregate_findings(findings)
        doc.add_heading("Summary", level=1)

        # Severity table
        table = doc.add_table(rows=1, cols=2)
        hdr_cells = table.rows[0].cells
        hdr_cells[0].text = "Severity"
        hdr_cells[1].text = "Count"
        for s in Severity:
            row_cells = table.add_row().cells
            row_cells[0].text = s.value
            row_cells[1].text = str(summary.by_severity.get(s, 0))

        doc.add_paragraph("")

        # Category table
        table2 = doc.add_table(rows=1, cols=2)
        hdr2 = table2.rows[0].cells
        hdr2[0].text = "Category"
        hdr2[1].text = "Count"
        for c in Category:
            row_cells = table2.add_row().cells
            row_cells[0].text = c.value
            row_cells[1].text = str(summary.by_category.get(c, 0))

        # Detailed section grouped by host
        doc.add_heading("Detailed Findings", level=1)
        grouped = group_findings_by_host(findings)
        for host, host_findings in sorted(grouped.items(), key=lambda kv: kv[0]):
            doc.add_heading(host, level=2)
            for f in host_findings:
                p = doc.add_paragraph()
                p.add_run(f"[{f.severity.value}] {f.title}\n").bold = True
                details = f"Category: {f.category.value}\nSource: {f.source}\n"
                if f.port or f.protocol:
                    details += f"Service: {f.port or ''}/{f.protocol or ''}\n"
                if f.cve:
                    details += f"CVE: {f.cve}\n"
                doc.add_paragraph(details)
                doc.add_paragraph(f.description)

        doc.save(output_path)