from __future__ import annotations

import time
from collections import defaultdict
from typing import Dict, List

import anthropic

from ..models.enums import Severity
from ..models.findings import AIAnalysis, RawFinding
from .prompts import SYSTEM_PROMPT, build_user_message
from .tool_schema import ANALYZE_FINDINGS_TOOL

DEFAULT_MODEL = "claude-sonnet-4-6"
MAX_BATCH_SIZE = 3    # findings per API call (kept small for free-tier rate limits)
INTER_CALL_DELAY = 12 # seconds between API calls (~5 calls/min, safe for 30k tpm)
MAX_RETRIES = 4       # max retries on rate limit errors
RETRY_BASE_DELAY = 30  # seconds to wait on first rate limit hit


class ClaudeClient:
    def __init__(self, api_key: str, model: str = DEFAULT_MODEL) -> None:
        self.client = anthropic.Anthropic(api_key=api_key)
        self.model = model
        self.total_tokens_used: int = 0
        self.total_calls: int = 0

    def analyze_findings(self, findings: List[RawFinding]) -> List[AIAnalysis]:
        """Group findings by file, then analyze each group in batches.

        Returns AIAnalysis objects in the same order as *findings*.
        """
        if not findings:
            return []

        # Group by file path so findings sharing a file get the same API call
        by_file: Dict[str, List[RawFinding]] = defaultdict(list)
        for f in findings:
            by_file[f.file_path].append(f)

        id_to_analysis: Dict[str, AIAnalysis] = {}
        is_first_call = True

        for file_findings in by_file.values():
            for batch in _chunk(file_findings, MAX_BATCH_SIZE):
                # Pace calls to stay within rate limits
                if not is_first_call:
                    time.sleep(INTER_CALL_DELAY)
                is_first_call = False

                analyses = self._call_claude_with_retry(batch)
                for a in analyses:
                    id_to_analysis[a.finding_id] = a

        # Return in original order; fall back to a default if Claude missed one
        result: List[AIAnalysis] = []
        for f in findings:
            if f.id in id_to_analysis:
                result.append(id_to_analysis[f.id])
            else:
                result.append(_fallback_analysis(f))
        return result

    def _call_claude_with_retry(self, findings: List[RawFinding]) -> List[AIAnalysis]:
        """Call Claude with exponential backoff on rate limit errors."""
        delay = RETRY_BASE_DELAY
        for attempt in range(MAX_RETRIES):
            try:
                return self._call_claude(findings)
            except anthropic.RateLimitError:
                if attempt == MAX_RETRIES - 1:
                    # Final attempt failed — return fallbacks
                    print(f"\n[warn] Rate limit hit, skipping batch after {MAX_RETRIES} retries.")
                    return [_fallback_analysis(f) for f in findings]
                print(f"\n[rate limit] Waiting {delay}s before retry {attempt + 1}/{MAX_RETRIES - 1}...")
                time.sleep(delay)
                delay *= 2  # exponential backoff
            except anthropic.APIError as exc:
                print(f"\n[error] API error: {exc}. Skipping batch.")
                return [_fallback_analysis(f) for f in findings]
        return [_fallback_analysis(f) for f in findings]

    def _call_claude(self, findings: List[RawFinding]) -> List[AIAnalysis]:
        user_message = build_user_message(findings)

        response = self.client.messages.create(
            model=self.model,
            max_tokens=4096,
            system=SYSTEM_PROMPT,
            tools=[ANALYZE_FINDINGS_TOOL],
            tool_choice={"type": "any"},
            messages=[{"role": "user", "content": user_message}],
        )

        self.total_calls += 1
        self.total_tokens_used += (
            response.usage.input_tokens + response.usage.output_tokens
        )

        # Extract the first tool_use block
        tool_block = next(
            (b for b in response.content if b.type == "tool_use"),
            None,
        )
        if tool_block is None:
            return [_fallback_analysis(f) for f in findings]

        raw_analyses = tool_block.input.get("analyses", [])
        return [_parse_analysis(a) for a in raw_analyses]


# ── Helpers ───────────────────────────────────────────────────────────────────

def _chunk(items: list, size: int):
    for i in range(0, len(items), size):
        yield items[i : i + size]


def _parse_analysis(raw: dict) -> AIAnalysis:
    sev_str = raw.get("severity_assessment", "medium")
    try:
        severity = Severity(sev_str)
    except ValueError:
        severity = Severity.MEDIUM

    return AIAnalysis(
        finding_id=raw.get("finding_id", ""),
        is_false_positive=bool(raw.get("is_false_positive", False)),
        confidence=float(raw.get("confidence", 0.5)),
        exploitability=raw.get("exploitability", "medium"),
        severity_assessment=severity,
        reasoning=raw.get("reasoning", ""),
        fix_suggestion=raw.get("fix_suggestion", ""),
        cwe_ids=raw.get("cwe_ids", []),
        cvss_estimate=raw.get("cvss_estimate"),
    )


def _fallback_analysis(finding: RawFinding) -> AIAnalysis:
    """Used when Claude's response did not include a given finding_id."""
    return AIAnalysis(
        finding_id=finding.id,
        is_false_positive=False,
        confidence=0.3,
        exploitability="medium",
        severity_assessment=finding.raw_severity,
        reasoning="AI analysis not available for this finding.",
        fix_suggestion="Review the flagged code manually.",
        cwe_ids=[],
        cvss_estimate=None,
    )
