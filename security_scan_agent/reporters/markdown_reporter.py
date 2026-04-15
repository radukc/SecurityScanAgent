from __future__ import annotations

from pathlib import Path
from typing import List

from ..models.enums import Severity
from ..models.findings import Finding, Report
from .base import BaseReporter

_SEV_BADGE = {
    Severity.CRITICAL: "![CRITICAL](https://img.shields.io/badge/CRITICAL-red)",
    Severity.HIGH: "![HIGH](https://img.shields.io/badge/HIGH-orange)",
    Severity.MEDIUM: "![MEDIUM](https://img.shields.io/badge/MEDIUM-yellow)",
    Severity.LOW: "![LOW](https://img.shields.io/badge/LOW-blue)",
    Severity.INFO: "![INFO](https://img.shields.io/badge/INFO-lightgrey)",
}

_LANG_FENCE = {
    "python": "python",
    "javascript": "javascript",
    "typescript": "typescript",
    "java": "java",
}


class MarkdownReporter(BaseReporter):
    def render(self, report: Report) -> None:
        lines: List[str] = []
        s = report.summary

        lines += [
            "# SecurityScan Report",
            "",
            f"**Target:** `{report.target_path}`  ",
            f"**Scan ID:** `{report.scan_id}`  ",
            f"**Date:** {report.scan_started_at.strftime('%Y-%m-%d %H:%M UTC')}  ",
            f"**Duration:** {s.scan_duration_seconds:.1f}s",
            "",
            "## Summary",
            "",
            "| Metric | Value |",
            "|--------|-------|",
            f"| Files scanned | {s.total_files_scanned} |",
            f"| Raw findings | {s.total_raw_findings} |",
            f"| Confirmed findings | **{s.confirmed_findings}** |",
            f"| False positives filtered | {s.false_positives_filtered} |",
            f"| Dependency vulnerabilities | {s.dependency_vulnerabilities} |",
        ]

        if s.ai_calls_made:
            lines.append(f"| AI API calls | {s.ai_calls_made} |")
            lines.append(f"| AI tokens used | {s.ai_tokens_used:,} |")

        lines += ["", "### Findings by Severity", ""]
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            count = s.findings_by_severity.get(sev.value, 0)
            if count:
                lines.append(f"- **{sev.value.upper()}**: {count}")

        # ── Confirmed findings ────────────────────────────────────────────────
        confirmed = [f for f in report.findings if f.is_confirmed]
        if confirmed:
            lines += ["", "---", "", "## Findings", ""]
            for finding in sorted(confirmed, key=lambda f: -f.final_severity.numeric()):
                lines += self._finding_section(finding)
        else:
            lines += ["", "## Findings", "", "> No confirmed findings."]

        # ── Dependency vulnerabilities ────────────────────────────────────────
        if report.dependency_vulnerabilities:
            lines += ["", "---", "", "## Dependency Vulnerabilities", "",
                      "| Package | Version | Ecosystem | Severity | OSV ID | Summary |",
                      "|---------|---------|-----------|----------|--------|---------|"]
            for dv in sorted(
                report.dependency_vulnerabilities, key=lambda d: -d.severity.numeric()
            ):
                aliases = ", ".join(dv.aliases[:2]) if dv.aliases else dv.osv_id
                lines.append(
                    f"| `{dv.package_name}` | {dv.installed_version} | {dv.ecosystem} "
                    f"| **{dv.severity.value.upper()}** | {aliases} | {dv.summary[:80]} |"
                )

        out_path = self.output_dir / f"report_{report.scan_id[:8]}.md"
        out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        from .terminal import _utf8_console
        _utf8_console(stderr=True).print(f"[green]Markdown report:[/] {out_path}")

    def _finding_section(self, finding: Finding) -> List[str]:
        r = finding.raw
        ai = finding.ai_analysis
        lang = _LANG_FENCE.get(r.language.value, "text")
        badge = _SEV_BADGE[finding.final_severity]

        lines = [
            f"### {badge} {r.rule_name}",
            "",
            f"- **File:** `{r.relative_path}` line {r.line_number}",
            f"- **Rule:** `{r.rule_id}`",
            f"- **Type:** {r.finding_type.value.replace('_', ' ').title()}",
        ]

        if ai:
            lines += [
                f"- **Exploitability:** {ai.exploitability}",
                f"- **Confidence:** {ai.confidence:.0%}",
            ]
            if ai.cwe_ids:
                lines.append(f"- **CWE:** {', '.join(ai.cwe_ids)}")
            if ai.cvss_estimate is not None:
                lines.append(f"- **CVSS:** {ai.cvss_estimate:.1f}")

        lines += [
            "",
            "**Code:**",
            "",
            f"```{lang}",
            r.code_snippet.rstrip(),
            "```",
        ]

        if ai:
            lines += [
                "",
                f"**Analysis:** {ai.reasoning}",
                "",
                f"**Fix:** {ai.fix_suggestion}",
            ]

        lines.append("")
        return lines
