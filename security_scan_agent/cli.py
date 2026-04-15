from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import List, Optional

import click
from dotenv import load_dotenv
from rich.console import Console

load_dotenv(override=True)


def _utf8_console(stderr: bool = False) -> Console:
    import io
    try:
        fd = sys.stderr.fileno() if stderr else sys.stdout.fileno()
        f = io.open(fd, mode="w", encoding="utf-8", errors="replace", closefd=False)
    except (AttributeError, io.UnsupportedOperation):
        f = sys.stderr if stderr else sys.stdout
    return Console(file=f, legacy_windows=False, highlight=False)


console = _utf8_console(stderr=True)

VALID_FORMATS = {"terminal", "json", "html", "markdown"}


def _parse_formats(value: str) -> List[str]:
    if value.strip().lower() == "all":
        return ["terminal", "json", "html", "markdown"]
    parts = [p.strip().lower() for p in value.split(",")]
    invalid = [p for p in parts if p not in VALID_FORMATS]
    if invalid:
        raise click.BadParameter(
            f"Unknown format(s): {', '.join(invalid)}. "
            f"Valid: {', '.join(sorted(VALID_FORMATS))} or 'all'."
        )
    return parts


@click.group()
@click.version_option(version="1.0.0", prog_name="securityscan")
def cli() -> None:
    """AI-powered security scanner for Python, JavaScript, and Java projects."""


@cli.command()
@click.argument("target")
@click.option(
    "--format",
    "-f",
    "fmt",
    default="all",
    show_default=True,
    help="Output format(s): terminal, json, html, markdown, or 'all'. Comma-separated.",
)
@click.option(
    "--severity",
    "-s",
    type=click.Choice(
        ["info", "low", "medium", "high", "critical"], case_sensitive=False
    ),
    default="info",
    show_default=True,
    help="Minimum severity level to include in output.",
)
@click.option(
    "--no-ai",
    is_flag=True,
    default=False,
    help="Skip AI reasoning step (fast mode, no Claude API calls).",
)
@click.option(
    "--no-deps",
    is_flag=True,
    default=False,
    help="Skip dependency vulnerability scanning.",
)
@click.option(
    "--output-dir",
    "-o",
    default="./reports",
    show_default=True,
    type=click.Path(file_okay=False, path_type=Path),
    help="Directory to write report files.",
)
@click.option(
    "--model",
    default="claude-sonnet-4-6",
    show_default=True,
    help="Claude model to use for AI reasoning.",
)
def scan(
    target: str,
    fmt: str,
    severity: str,
    no_ai: bool,
    no_deps: bool,
    output_dir: Path,
    model: str,
) -> None:
    """Scan TARGET (local path or GitHub URL) for security vulnerabilities."""
    from .agent import ScanConfig, SecurityScanAgent
    from .models.enums import Severity
    from .reporters.html_reporter import HtmlReporter
    from .reporters.json_reporter import JsonReporter
    from .reporters.markdown_reporter import MarkdownReporter
    from .reporters.terminal import TerminalReporter
    from .utils.git_utils import cleanup_clone, clone_repo, is_remote_url

    formats = _parse_formats(fmt)
    min_severity = Severity(severity.lower())

    # API key
    api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not no_ai and not api_key:
        console.print(
            "[bold red]Error:[/] ANTHROPIC_API_KEY not set. "
            "Set it in your environment or .env file, or use --no-ai.",
            highlight=False,
        )
        sys.exit(1)

    # Handle GitHub / remote URL
    is_github = False
    github_url: Optional[str] = None
    temp_clone: Optional[Path] = None

    if is_remote_url(target):
        is_github = True
        github_url = target
        console.print(f"[cyan]Cloning[/] {target} …")
        try:
            temp_clone = clone_repo(target)
            scan_root = temp_clone
        except RuntimeError as exc:
            console.print(f"[bold red]Clone failed:[/] {exc}")
            sys.exit(1)
    else:
        scan_root = Path(target).expanduser().resolve()
        if not scan_root.is_dir():
            console.print(f"[bold red]Error:[/] '{target}' is not a directory.")
            sys.exit(1)

    output_dir.mkdir(parents=True, exist_ok=True)

    config = ScanConfig(
        scan_root=scan_root,
        target_path=target,
        is_github_repo=is_github,
        github_url=github_url,
        formats=formats,
        min_severity=min_severity,
        no_ai=no_ai,
        no_deps=no_deps,
        output_dir=output_dir,
        api_key=api_key,
        model=model,
    )

    console.print(f"[bold green]Scanning[/] {target} ...")

    agent = SecurityScanAgent(config)
    try:
        report = agent.run()
    finally:
        if temp_clone is not None:
            cleanup_clone(temp_clone)

    # ── Render reports ────────────────────────────────────────────────────────
    reporter_map = {
        "terminal": TerminalReporter,
        "json": JsonReporter,
        "html": HtmlReporter,
        "markdown": MarkdownReporter,
    }

    for fmt_name in formats:
        reporter = reporter_map[fmt_name](output_dir=output_dir)
        reporter.render(report)

    # Exit with non-zero if any confirmed high/critical findings
    has_critical = any(
        f.is_confirmed and f.final_severity.numeric() >= Severity.HIGH.numeric()
        for f in report.findings
    )
    if has_critical:
        sys.exit(2)


if __name__ == "__main__":
    cli()
