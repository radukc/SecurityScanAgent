from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from .enums import FindingType, Language, Severity


@dataclass
class RawFinding:
    """Produced by static scanners before AI reasoning."""

    id: str
    file_path: str
    relative_path: str
    line_number: int
    column_number: int
    finding_type: FindingType
    language: Language
    rule_id: str
    rule_name: str
    matched_text: str
    code_snippet: str
    context_lines_before: List[str]
    context_lines_after: List[str]
    raw_severity: Severity
    heuristic_adjusted: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AIAnalysis:
    """Claude's structured reasoning for a single finding."""

    finding_id: str
    is_false_positive: bool
    confidence: float
    exploitability: str  # "none" | "low" | "medium" | "high"
    severity_assessment: Severity
    reasoning: str
    fix_suggestion: str
    cwe_ids: List[str]
    cvss_estimate: Optional[float] = None


@dataclass
class Finding:
    """Final enriched finding after AI reasoning."""

    raw: RawFinding
    ai_analysis: Optional[AIAnalysis]
    final_severity: Severity
    is_confirmed: bool
    display_title: str


@dataclass
class DependencyVulnerability:
    """Vulnerability found via OSV.dev for a declared dependency."""

    package_name: str
    installed_version: str
    ecosystem: str
    osv_id: str
    aliases: List[str]
    summary: str
    severity: Severity
    fixed_versions: List[str]
    cvss_score: Optional[float]
    reference_urls: List[str]


@dataclass
class ScanSummary:
    total_files_scanned: int
    total_raw_findings: int
    confirmed_findings: int
    false_positives_filtered: int
    findings_by_severity: Dict[str, int]
    findings_by_type: Dict[str, int]
    dependency_vulnerabilities: int
    scan_duration_seconds: float
    ai_calls_made: int
    ai_tokens_used: int


@dataclass
class Report:
    scan_id: str
    target_path: str
    scanned_root: str
    is_github_repo: bool
    github_url: Optional[str]
    scan_started_at: datetime
    scan_finished_at: datetime
    summary: ScanSummary
    findings: List[Finding]
    dependency_vulnerabilities: List[DependencyVulnerability]
    scan_config: Dict[str, Any]
