from __future__ import annotations

import io
import sys
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.syntax import Syntax
from rich.table import Table
from rich import box

from ..models.enums import Severity
from ..models.findings import Finding, Report
from .base import BaseReporter


def _utf8_console(stderr: bool = False) -> Console:
    """Return a Rich Console that always writes UTF-8, even on Windows.

    Uses closefd=False so the underlying fd is not closed when the wrapper
    is garbage collected (important when called multiple times).
    """
    try:
        fd = sys.stderr.fileno() if stderr else sys.stdout.fileno()
        f = io.open(fd, mode="w", encoding="utf-8", errors="replace", closefd=False)
    except (AttributeError, io.UnsupportedOperation):
        f = sys.stderr if stderr else sys.stdout
    return Console(file=f, legacy_windows=False, highlight=False)

_SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

_SEVERITY_BADGES = {
    Severity.CRITICAL: "[bold red]CRITICAL[/]",
    Severity.HIGH: "[red]HIGH[/]",
    Severity.MEDIUM: "[yellow]MEDIUM[/]",
    Severity.LOW: "[cyan]LOW[/]",
    Severity.INFO: "[dim]INFO[/]",
}


class TerminalReporter(BaseReporter):
    def __init__(self, output_dir: Path) -> None:
        super().__init__(output_dir)
        self.console = _utf8_console(stderr=False)

    def render(self, report: Report) -> None:
        c = self.console

        # ── Header ────────────────────────────────────────────────────────────
        c.print()
        c.print(
            Panel.fit(
                f"[bold]SecurityScan Report[/]\n"
                f"Target: [cyan]{report.target_path}[/]\n"
                f"Scan ID: [dim]{report.scan_id}[/]\n"
                f"Started: {report.scan_started_at.strftime('%Y-%m-%d %H:%M:%S UTC')}",
                title="[bold green]AI Security Scanner[/]",
                border_style="green",
            )
        )

        # ── Summary table ─────────────────────────────────────────────────────
        s = report.summary
        summary_table = Table(box=box.ROUNDED, show_header=False, padding=(0, 1))
        summary_table.add_column("Key", style="bold")
        summary_table.add_column("Value")

        summary_table.add_row("Files scanned", str(s.total_files_scanned))
        summary_table.add_row("Raw findings", str(s.total_raw_findings))
        summary_table.add_row("Confirmed findings", f"[bold]{s.confirmed_findings}[/]")
        summary_table.add_row("False positives filtered", str(s.false_positives_filtered))
        summary_table.add_row("Dep. vulnerabilities", str(s.dependency_vulnerabilities))
        summary_table.add_row("Scan duration", f"{s.scan_duration_seconds:.1f}s")
        if s.ai_calls_made:
            summary_table.add_row("AI API calls", str(s.ai_calls_made))
            summary_table.add_row("AI tokens used", f"{s.ai_tokens_used:,}")

        c.print(Panel(summary_table, title="Summary", border_style="blue"))

        # ── Severity breakdown ────────────────────────────────────────────────
        sev_table = Table(box=box.SIMPLE, show_header=True, padding=(0, 1))
        sev_table.add_column("Severity")
        sev_table.add_column("Count", justify="right")
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            count = s.findings_by_severity.get(sev.value, 0)
            if count:
                sev_table.add_row(_SEVERITY_BADGES[sev], str(count))
        if sev_table.row_count:
            c.print(sev_table)

        # ── Findings ──────────────────────────────────────────────────────────
        confirmed = [f for f in report.findings if f.is_confirmed]
        fps = [f for f in report.findings if not f.is_confirmed]

        if confirmed:
            c.print(Rule("[bold]Confirmed Findings[/]"))
            for finding in sorted(confirmed, key=lambda f: -f.final_severity.numeric()):
                self._render_finding(finding)
        else:
            c.print("[bold green]No confirmed findings.[/]")

        if fps:
            c.print(Rule("[dim]False Positives (filtered)[/]"))
            for finding in fps:
                badge = _SEVERITY_BADGES[finding.final_severity]
                c.print(
                    f"  {badge} [dim]{finding.raw.relative_path}:{finding.raw.line_number}[/]"
                    f" — {finding.raw.rule_name}"
                )

        # ── Dependency vulnerabilities ────────────────────────────────────────
        if report.dependency_vulnerabilities:
            c.print(Rule("[bold]Dependency Vulnerabilities[/]"))
            dep_table = Table(box=box.ROUNDED, show_header=True, padding=(0, 1))
            dep_table.add_column("Package")
            dep_table.add_column("Version")
            dep_table.add_column("Ecosystem")
            dep_table.add_column("Severity")
            dep_table.add_column("OSV ID")
            dep_table.add_column("Summary")

            for dv in sorted(
                report.dependency_vulnerabilities, key=lambda d: -d.severity.numeric()
            ):
                dep_table.add_row(
                    dv.package_name,
                    dv.installed_version,
                    dv.ecosystem,
                    _SEVERITY_BADGES[dv.severity],
                    dv.osv_id,
                    dv.summary[:60] + ("…" if len(dv.summary) > 60 else ""),
                )
            c.print(dep_table)

        c.print()

    def _render_finding(self, finding: Finding) -> None:
        c = self.console
        r = finding.raw
        ai = finding.ai_analysis
        badge = _SEVERITY_BADGES[finding.final_severity]
        color = _SEVERITY_COLORS[finding.final_severity]

        header = (
            f"{badge}  [bold]{r.rule_name}[/]\n"
            f"[dim]File:[/] {r.relative_path}:{r.line_number}  "
            f"[dim]Rule:[/] {r.rule_id}"
        )

        body_lines = []
        if ai:
            body_lines.append(f"[bold]Reasoning:[/] {ai.reasoning}")
            body_lines.append(f"[bold]Fix:[/] {ai.fix_suggestion}")
            if ai.cwe_ids:
                body_lines.append(f"[dim]CWE:[/] {', '.join(ai.cwe_ids)}")
            if ai.cvss_estimate is not None:
                body_lines.append(f"[dim]CVSS:[/] {ai.cvss_estimate:.1f}")

        body = "\n".join(body_lines)

        # Syntax-highlighted code snippet
        lang_map = {"python": "python", "javascript": "javascript",
                    "typescript": "typescript", "java": "java"}
        lang = lang_map.get(r.language.value, "text")
        syntax = Syntax(r.code_snippet, lang, theme="monokai", line_numbers=False)

        from rich.console import Group
        content = Group(
            f"{header}\n\n{body}\n",
            syntax,
        )

        c.print(
            Panel(
                content,
                border_style=color,
                expand=False,
            )
        )
        c.print()
