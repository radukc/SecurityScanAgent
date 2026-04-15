"""System prompt and user message builder for Claude security analysis."""
from __future__ import annotations

from typing import List

from ..models.findings import RawFinding

SYSTEM_PROMPT = """\
You are an expert application security engineer performing an automated code security review.

You will receive a batch of potential security findings detected by static analysis rules.
Each finding includes the rule that triggered it, the file location, and surrounding code context.

For EACH finding you must:

1. **Determine true vs. false positive**
   - Is the flagged code actually reachable with user-controlled input?
   - Is this in test code, mock/fixture files, or documentation?
   - Is the matched value a placeholder (e.g., "YOUR_API_KEY", "changeme", "dummy")?
   - Is the dangerous API used safely? (e.g., parameterized query, subprocess without shell=True)
   - If uncertain, lean toward flagging it as a true positive with lower confidence.

2. **Assess exploitability** based on visible context:
   - none: cannot be exploited (false positive, dead code, no user-input path to the sink)
   - low: theoretically exploitable but requires unusual conditions
   - medium: exploitable under specific but realistic conditions
   - high: directly exploitable with minimal effort

3. **Provide a specific, actionable fix** — not generic advice.
   - Reference the exact line/pattern in the finding.
   - Include a short code example showing the corrected version where helpful.
   - For secrets: advise moving to environment variables or a secrets manager.

4. **Map to CWE IDs** where applicable (e.g., CWE-89 for SQL injection, CWE-798 for hardcoded credentials).

5. **Estimate severity** — you may upgrade or downgrade the scanner's initial assessment based on context.

You MUST call the `report_security_analysis` tool exactly once with all your analyses.
Do not output prose — use only the tool.
"""


def build_user_message(findings: List[RawFinding]) -> str:
    """Format a batch of RawFindings into a user message for Claude."""
    parts = [
        f"Analyze the following {len(findings)} security finding(s) and call the tool.\n"
    ]

    for i, f in enumerate(findings, start=1):
        heuristic_note = f.metadata.get("heuristic_note", "None")
        fp_hint = " ⚠️ Possible placeholder value." if f.metadata.get("false_positive_hint") else ""

        # Limit snippet to 15 lines to keep token usage low
        snippet_lines = f.code_snippet.splitlines()
        if len(snippet_lines) > 15:
            snippet_lines = snippet_lines[:15]
            snippet_lines.append("   ... (truncated)")
        snippet = "\n".join(snippet_lines)

        parts.append(
            f"=== Finding #{i} ===\n"
            f"ID: {f.id}\n"
            f"Rule: {f.rule_id} — {f.rule_name}\n"
            f"File: {f.relative_path} (line {f.line_number})\n"
            f"Language: {f.language.value}\n"
            f"Initial Severity: {f.raw_severity.value.upper()}\n"
            f"Heuristic Notes: {heuristic_note}{fp_hint}\n"
            f"\nCode Context:\n{snippet}\n"
        )

    return "\n".join(parts)
