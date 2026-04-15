from __future__ import annotations

import re
from typing import List, Tuple

from ..models.findings import RawFinding

# Each rule: (name, path_patterns, value_patterns, action)
# action: "downgrade_one" | "set_info" | "set_false_positive_hint" | "skip"
_HEURISTIC_RULES: List[Tuple[str, List[str], List[str], str]] = [
    (
        "test_file",
        [
            r"(?:^|[/\\])tests?[/\\]",
            r"(?:^|[/\\])spec[/\\]",
            r"(?:^|[/\\])__tests__[/\\]",
            r"test_[^/\\]+\.[a-z]+$",
            r"[^/\\]+\.test\.[jt]sx?$",
            r"[^/\\]+\.spec\.[jt]sx?$",
        ],
        [],
        "downgrade_one",
    ),
    (
        "fixture_file",
        [
            r"(?:^|[/\\])fixtures?[/\\]",
            r"(?:^|[/\\])mocks?[/\\]",
            r"(?:^|[/\\])examples?[/\\]",
            r"(?:^|[/\\])samples?[/\\]",
            r"example[^/\\]*\.[a-z]+$",
            r"sample[^/\\]*\.[a-z]+$",
        ],
        [],
        "set_info",
    ),
    (
        "documentation_file",
        [
            r"README",
            r"\.md$",
            r"\.rst$",
            r"\.ipynb$",
            r"(?:^|[/\\])docs?[/\\]",
        ],
        [],
        "set_info",
    ),
    (
        "placeholder_value",
        [],
        [
            r"^(?:your[_-]?api[_-]?key|YOUR_API_KEY|<api[_\-]?key>|REPLACE_ME|"
            r"TODO|xxx+|000+|example|placeholder|changeme|dummy|fake|mock|test|"
            r"abc123|password123|secret|insert[_-]?here|fill[_-]?in)$",
        ],
        "set_false_positive_hint",
    ),
]

_COMPILED_RULES = [
    (
        name,
        [re.compile(p, re.IGNORECASE) for p in path_pats],
        [re.compile(p, re.IGNORECASE) for p in val_pats],
        action,
    )
    for name, path_pats, val_pats, action in _HEURISTIC_RULES
]


def apply_heuristics(finding: RawFinding) -> RawFinding:
    """Adjust a RawFinding's severity based on path and value heuristics.

    Returns the (possibly mutated) finding. The original object is modified
    in place to avoid copies — callers should treat the return value as
    the canonical version.
    """
    from ..models.enums import Severity

    path = finding.relative_path.replace("\\", "/")
    value = finding.matched_text.strip()

    for name, path_patterns, val_patterns, action in _COMPILED_RULES:
        matched = any(p.search(path) for p in path_patterns) or any(
            p.match(value) for p in val_patterns
        )
        if not matched:
            continue

        if action == "downgrade_one":
            new_sev = finding.raw_severity.next_lower()
            if new_sev != finding.raw_severity:
                finding.raw_severity = new_sev
                finding.heuristic_adjusted = True
                finding.metadata["heuristic_note"] = (
                    f"Severity downgraded by heuristic '{name}'"
                )

        elif action == "set_info":
            if finding.raw_severity != Severity.INFO:
                finding.raw_severity = Severity.INFO
                finding.heuristic_adjusted = True
                finding.metadata["heuristic_note"] = (
                    f"Severity set to INFO by heuristic '{name}'"
                )

        elif action == "set_false_positive_hint":
            finding.heuristic_adjusted = True
            finding.metadata["false_positive_hint"] = True
            finding.metadata["heuristic_note"] = (
                f"Possible placeholder/dummy value detected by heuristic '{name}'"
            )

        break  # Apply at most one heuristic rule (first match wins)

    return finding
