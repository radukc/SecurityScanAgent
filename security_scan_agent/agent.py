from __future__ import annotations

import time
import uuid
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .ai.claude_client import ClaudeClient
from .models.enums import Severity
from .models.findings import (
    DependencyVulnerability,
    Finding,
    RawFinding,
    Report,
    ScanSummary,
)
from .scanners.dependency_scanner import DependencyScanner
from .scanners.java_scanner import JavaScanner
from .scanners.javascript_scanner import JavaScriptScanner
from .scanners.python_scanner import PythonScanner
from .utils.file_utils import discover_files
from .utils.heuristics import apply_heuristics


@dataclass
class ScanConfig:
    scan_root: Path
    target_path: str
    is_github_repo: bool = False
    github_url: Optional[str] = None
    formats: List[str] = field(default_factory=lambda: ["terminal", "json", "html", "markdown"])
    min_severity: Severity = Severity.INFO
    no_ai: bool = False
    no_deps: bool = False
    output_dir: Path = Path("./reports")
    api_key: str = ""
    model: str = "claude-sonnet-4-6"
    extra: Dict[str, Any] = field(default_factory=dict)


class SecurityScanAgent:
    def __init__(self, config: ScanConfig) -> None:
        self.config = config
        self.scanners = [
            PythonScanner(config.scan_root),
            JavaScriptScanner(config.scan_root),
            JavaScanner(config.scan_root),
        ]
        self.dep_scanner = DependencyScanner()
        self.claude: Optional[ClaudeClient] = (
            ClaudeClient(config.api_key, config.model) if not config.no_ai else None
        )

    def run(self) -> Report:
        started_at = datetime.now(tz=timezone.utc)
        t0 = time.monotonic()

        # Phase 1 — File discovery
        source_files, manifest_files = discover_files(self.config.scan_root)

        # Phase 2 — Static scanning (parallelized)
        raw_findings = self._run_scanners(source_files)

        # Phase 3 — Heuristic pre-filtering
        raw_findings = [apply_heuristics(f) for f in raw_findings]

        # Phase 4 — Dependency scanning
        dep_vulns: List[DependencyVulnerability] = []
        if not self.config.no_deps and manifest_files:
            dep_vulns = self.dep_scanner.scan(manifest_files)

        # Phase 5 — AI reasoning
        findings = self._run_ai_reasoning(raw_findings)

        # Phase 6 — Severity filter
        findings = [
            f
            for f in findings
            if f.final_severity.numeric() >= self.config.min_severity.numeric()
        ]

        # Phase 7 — Build report
        elapsed = time.monotonic() - t0
        finished_at = datetime.now(tz=timezone.utc)

        ai_calls = self.claude.total_calls if self.claude else 0
        ai_tokens = self.claude.total_tokens_used if self.claude else 0

        sev_counts: Dict[str, int] = defaultdict(int)
        type_counts: Dict[str, int] = defaultdict(int)
        fp_count = sum(
            1 for f in findings if f.ai_analysis and f.ai_analysis.is_false_positive
        )

        for f in findings:
            sev_counts[f.final_severity.value] += 1
            type_counts[f.raw.finding_type.value] += 1

        summary = ScanSummary(
            total_files_scanned=len(source_files),
            total_raw_findings=len(raw_findings),
            confirmed_findings=len(findings) - fp_count,
            false_positives_filtered=fp_count,
            findings_by_severity=dict(sev_counts),
            findings_by_type=dict(type_counts),
            dependency_vulnerabilities=len(dep_vulns),
            scan_duration_seconds=round(elapsed, 2),
            ai_calls_made=ai_calls,
            ai_tokens_used=ai_tokens,
        )

        return Report(
            scan_id=str(uuid.uuid4()),
            target_path=self.config.target_path,
            scanned_root=str(self.config.scan_root),
            is_github_repo=self.config.is_github_repo,
            github_url=self.config.github_url,
            scan_started_at=started_at,
            scan_finished_at=finished_at,
            summary=summary,
            findings=findings,
            dependency_vulnerabilities=dep_vulns,
            scan_config={
                "formats": self.config.formats,
                "min_severity": self.config.min_severity.value,
                "no_ai": self.config.no_ai,
                "no_deps": self.config.no_deps,
                "model": self.config.model,
            },
        )

    # ── Private helpers ───────────────────────────────────────────────────────

    def _run_scanners(self, files: List[Path]) -> List[RawFinding]:
        raw: List[RawFinding] = []
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = {}
            for f in files:
                for scanner in self.scanners:
                    if scanner.can_scan(f):
                        futures[pool.submit(scanner.scan_file, f)] = f
                        break  # one scanner per file
            for future in as_completed(futures):
                try:
                    raw.extend(future.result())
                except Exception:
                    pass  # individual file errors are non-fatal
        return raw

    def _run_ai_reasoning(self, raw: List[RawFinding]) -> List[Finding]:
        if not self.claude:
            return [
                Finding(
                    raw=r,
                    ai_analysis=None,
                    final_severity=r.raw_severity,
                    is_confirmed=True,
                    display_title=f"[{r.rule_id}] {r.rule_name}",
                )
                for r in raw
            ]

        analyses = self.claude.analyze_findings(raw)
        id_to_analysis = {a.finding_id: a for a in analyses}

        findings: List[Finding] = []
        for r in raw:
            ai = id_to_analysis.get(r.id)
            if ai:
                final_sev = ai.severity_assessment
                confirmed = not ai.is_false_positive
            else:
                final_sev = r.raw_severity
                confirmed = True
            findings.append(
                Finding(
                    raw=r,
                    ai_analysis=ai,
                    final_severity=final_sev,
                    is_confirmed=confirmed,
                    display_title=f"[{r.rule_id}] {r.rule_name}",
                )
            )
        return findings
