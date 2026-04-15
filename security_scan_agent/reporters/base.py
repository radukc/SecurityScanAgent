from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from ..models.findings import Report


class BaseReporter(ABC):
    def __init__(self, output_dir: Path) -> None:
        self.output_dir = output_dir

    @abstractmethod
    def render(self, report: Report) -> None:
        """Render *report* to the appropriate output (stdout or file)."""
        ...
