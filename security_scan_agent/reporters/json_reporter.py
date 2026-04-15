from __future__ import annotations

import dataclasses
import json
from datetime import datetime
from enum import Enum
from pathlib import Path

from ..models.findings import Report
from .base import BaseReporter


class _Encoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, datetime):
            return obj.isoformat()
        if isinstance(obj, Enum):
            return obj.value
        if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
            return dataclasses.asdict(obj)
        return super().default(obj)


class JsonReporter(BaseReporter):
    def render(self, report: Report) -> None:
        out_path = self.output_dir / f"report_{report.scan_id[:8]}.json"
        data = dataclasses.asdict(report)
        out_path.write_text(
            json.dumps(data, cls=_Encoder, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        from .terminal import _utf8_console
        _utf8_console(stderr=True).print(f"[green]JSON report:[/] {out_path}")
