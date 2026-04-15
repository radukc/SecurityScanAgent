from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from pathlib import Path
from typing import List, Tuple

from ..models.enums import Language
from ..models.findings import RawFinding


class BaseScanner(ABC):
    SUPPORTED_EXTENSIONS: List[str] = []
    LANGUAGE: Language = Language.UNKNOWN

    def __init__(self, scan_root: Path) -> None:
        self.scan_root = scan_root

    @abstractmethod
    def scan_file(self, file_path: Path) -> List[RawFinding]:
        """Scan a single file and return zero or more raw findings."""
        ...

    def can_scan(self, file_path: Path) -> bool:
        return file_path.suffix.lower() in self.SUPPORTED_EXTENSIONS

    def _extract_context(
        self, lines: List[str], lineno: int, window: int = 5
    ) -> Tuple[List[str], List[str], str]:
        """Return (before_lines, after_lines, formatted_snippet).

        lineno is 1-based.
        """
        total = len(lines)
        start = max(0, lineno - 1 - window)
        end = min(total, lineno + window)

        before = lines[start : lineno - 1]
        after = lines[lineno:end]

        snippet_parts: List[str] = []
        for i in range(start, end):
            marker = ">>>" if i == lineno - 1 else "   "
            snippet_parts.append(f"{marker} {i + 1:4d} | {lines[i]}")
        snippet = "".join(snippet_parts)

        return before, after, snippet

    def _make_finding(self, **kwargs) -> RawFinding:
        """Factory that fills in id and relative_path automatically."""
        kwargs.setdefault("id", str(uuid.uuid4()))
        file_path = kwargs.get("file_path", "")
        try:
            rel = str(Path(file_path).relative_to(self.scan_root))
        except ValueError:
            rel = file_path
        kwargs.setdefault("relative_path", rel)
        kwargs.setdefault("heuristic_adjusted", False)
        kwargs.setdefault("metadata", {})
        kwargs.setdefault("column_number", 0)
        kwargs.setdefault("context_lines_before", [])
        kwargs.setdefault("context_lines_after", [])
        kwargs.setdefault("code_snippet", "")
        return RawFinding(**kwargs)
