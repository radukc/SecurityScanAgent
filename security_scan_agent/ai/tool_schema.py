"""Claude tool_use schema for structured security analysis output."""
from __future__ import annotations

ANALYZE_FINDINGS_TOOL: dict = {
    "name": "report_security_analysis",
    "description": (
        "Report the security analysis results for a batch of potential code findings. "
        "Call this tool exactly once with ALL findings analyzed — one entry per finding_id."
    ),
    "input_schema": {
        "type": "object",
        "required": ["analyses"],
        "properties": {
            "analyses": {
                "type": "array",
                "description": "One analysis object per finding in the batch.",
                "items": {
                    "type": "object",
                    "required": [
                        "finding_id",
                        "is_false_positive",
                        "confidence",
                        "exploitability",
                        "severity_assessment",
                        "reasoning",
                        "fix_suggestion",
                        "cwe_ids",
                    ],
                    "properties": {
                        "finding_id": {
                            "type": "string",
                            "description": "The id field of the finding being analyzed.",
                        },
                        "is_false_positive": {
                            "type": "boolean",
                            "description": (
                                "True if this finding is a false positive "
                                "(e.g., placeholder value, test mock, no user-input path to sink)."
                            ),
                        },
                        "confidence": {
                            "type": "number",
                            "minimum": 0.0,
                            "maximum": 1.0,
                            "description": "Confidence in your assessment (0 = very uncertain, 1 = certain).",
                        },
                        "exploitability": {
                            "type": "string",
                            "enum": ["none", "low", "medium", "high"],
                            "description": (
                                "none=FP or not exploitable; "
                                "low=theoretical; "
                                "medium=exploitable under specific conditions; "
                                "high=directly exploitable."
                            ),
                        },
                        "severity_assessment": {
                            "type": "string",
                            "enum": ["info", "low", "medium", "high", "critical"],
                            "description": "Your severity assessment of this finding.",
                        },
                        "reasoning": {
                            "type": "string",
                            "maxLength": 600,
                            "description": (
                                "Concise explanation of why this is or is not a real vulnerability. "
                                "Reference the specific code context."
                            ),
                        },
                        "fix_suggestion": {
                            "type": "string",
                            "maxLength": 800,
                            "description": (
                                "Specific, actionable fix for this finding. "
                                "Reference the exact line/pattern. "
                                "Include a short code example where helpful."
                            ),
                        },
                        "cwe_ids": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Applicable CWE IDs, e.g. ['CWE-89', 'CWE-943'].",
                        },
                        "cvss_estimate": {
                            "type": ["number", "null"],
                            "minimum": 0.0,
                            "maximum": 10.0,
                            "description": "Optional CVSS 3.1 base score estimate. Null if unknown.",
                        },
                    },
                },
            }
        },
    },
}
