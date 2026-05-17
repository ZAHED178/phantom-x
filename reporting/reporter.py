"""
PHANTOM-X Report Generator
Generates HTML, JSON, and Markdown reports from scan results
"""
import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape
from loguru import logger

from config.settings import REPORTS_DIR
from core.models import ScanResult, Severity


SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


def _risk_level(score: float) -> str:
    if score >= 8.0:
        return "critical"
    elif score >= 6.0:
        return "high"
    elif score >= 4.0:
        return "medium"
    elif score >= 2.0:
        return "low"
    return "info"


class ReportGenerator:
    """Generates multi-format security reports."""

    def __init__(self, result: ScanResult):
        self.result = result
        self.scan_id = result.scan_id[:8]
        self.domain = result.target.domain.replace(".", "_")
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)

        template_dir = Path(__file__).parent / "templates"
        self.env = Environment(
            loader=FileSystemLoader(str(template_dir)),
            autoescape=select_autoescape(["html"]),
        )

    def generate_all(self) -> dict:
        """Generate all report formats. Returns paths dict."""
        paths = {}
        paths["html"] = self.generate_html()
        paths["json"] = self.generate_json()
        paths["markdown"] = self.generate_markdown()
        logger.info(f"Reports generated: {list(paths.values())}")
        return paths

    def generate_html(self) -> str:
        """Generate HTML report."""
        vuln_counts = defaultdict(int)
        for v in self.result.vulnerabilities:
            vuln_counts[v.severity.value] += 1

        template = self.env.get_template("report.html.j2")
        html = template.render(
            result=self.result,
            vuln_counts=dict(vuln_counts),
            risk_level=_risk_level(self.result.risk_score),
            generated_at=datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
        )

        path = REPORTS_DIR / f"phantom_x_{self.domain}_{self.scan_id}.html"
        path.write_text(html, encoding="utf-8")
        return str(path)

    def generate_json(self) -> str:
        """Generate machine-readable JSON report."""
        report = {
            "report_meta": {
                "tool": "PHANTOM-X",
                "version": "1.0.0",
                "generated_at": datetime.utcnow().isoformat(),
            },
            "scan": self.result.to_summary(),
            "vulnerabilities": [v.to_dict() for v in self.result.vulnerabilities],
            "subdomains": [s.to_dict() for s in self.result.subdomains],
            "endpoints": [e.to_dict() for e in self.result.endpoints[:500]],
            "technologies": [t.to_dict() for t in self.result.technologies],
            "js_findings": [j.to_dict() for j in self.result.js_findings],
            "stats": self.result.stats,
        }

        path = REPORTS_DIR / f"phantom_x_{self.domain}_{self.scan_id}.json"
        path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        return str(path)

    def generate_markdown(self) -> str:
        """Generate Markdown report."""
        r = self.result
        lines = [
            "# PHANTOM-X Security Assessment Report",
            "",
            f"**Target:** `{r.target.domain}`  ",
            f"**Scan ID:** `{r.scan_id}`  ",
            f"**Date:** {r.started_at.strftime('%Y-%m-%d %H:%M UTC') if r.started_at else 'N/A'}  ",
            f"**Duration:** {f'{r.duration:.0f}s' if r.duration else 'N/A'}  ",
            f"**Risk Score:** {r.risk_score:.1f}/10  ",
            "",
            "---",
            "",
            "## Executive Summary",
            "",
            f"| Metric | Count |",
            f"|--------|-------|",
            f"| Subdomains | {len(r.subdomains)} |",
            f"| Endpoints | {len(r.endpoints)} |",
            f"| Technologies | {len(r.technologies)} |",
            f"| Vulnerabilities | {len(r.vulnerabilities)} |",
            f"| JS Findings | {len(r.js_findings)} |",
            "",
            "## Vulnerability Summary",
            "",
            "| Severity | Count |",
            "|----------|-------|",
        ]

        vuln_counts = defaultdict(int)
        for v in r.vulnerabilities:
            vuln_counts[v.severity.value] += 1

        for sev in ["critical", "high", "medium", "low", "info"]:
            lines.append(f"| {sev.upper()} | {vuln_counts.get(sev, 0)} |")

        lines += ["", "---", "", "## Vulnerabilities", ""]

        for vuln in r.vulnerabilities:
            lines += [
                f"### [{vuln.severity.value.upper()}] {vuln.title}",
                "",
                f"**URL:** `{vuln.url}`  ",
                f"**CVSS:** {vuln.cvss_score:.1f}  ",
                f"**Source:** {vuln.source}  ",
                "",
                f"**Description:** {vuln.description}",
                "",
            ]
            if vuln.evidence:
                lines += [f"**Evidence:** `{vuln.evidence[:200]}`", ""]
            if vuln.remediation:
                lines += [f"**Remediation:** {vuln.remediation}", ""]
            if vuln.tags:
                lines += [f"**Tags:** {', '.join(f'`{t}`' for t in vuln.tags)}", ""]
            lines.append("---")
            lines.append("")

        if r.technologies:
            lines += ["## Technology Stack", ""]
            lines += ["| Technology | Version | Category |",
                      "|-----------|---------|----------|"]
            for t in r.technologies:
                lines.append(f"| {t.name} | {t.version or 'unknown'} | {t.category} |")
            lines.append("")

        if r.subdomains:
            lines += ["## Subdomains", ""]
            lines += ["| Domain | Status | IPs |",
                      "|--------|--------|-----|"]
            for s in r.subdomains[:100]:
                ips = ", ".join(s.ip_addresses[:2]) if s.ip_addresses else "—"
                status = "✅ ALIVE" if s.is_alive else "❌ DEAD"
                lines.append(f"| `{s.domain}` | {status} | {ips} |")
            lines.append("")

        lines += [
            "---",
            "",
            "*Generated by PHANTOM-X — Advanced Attack Surface Discovery & Security Intelligence Framework*",
            "*For authorized penetration testing and security research only.*",
        ]

        path = REPORTS_DIR / f"phantom_x_{self.domain}_{self.scan_id}.md"
        path.write_text("\n".join(lines), encoding="utf-8")
        return str(path)
