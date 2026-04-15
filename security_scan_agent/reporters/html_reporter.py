from __future__ import annotations

from pathlib import Path
from typing import List

from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import get_lexer_by_name, TextLexer

from ..models.enums import Severity
from ..models.findings import Finding, Report
from .base import BaseReporter

_SEV_COLOR = {
    Severity.CRITICAL: "#e74c3c",
    Severity.HIGH: "#e67e22",
    Severity.MEDIUM: "#f1c40f",
    Severity.LOW: "#3498db",
    Severity.INFO: "#95a5a6",
}

_PYGMENTS_STYLE = "monokai"
_CSS = HtmlFormatter(style=_PYGMENTS_STYLE).get_style_defs(".highlight")


def _highlight_code(code: str, language: str) -> str:
    lang_map = {"python": "python", "javascript": "javascript",
                "typescript": "typescript", "java": "java"}
    lexer_name = lang_map.get(language, "text")
    try:
        lexer = get_lexer_by_name(lexer_name)
    except Exception:
        lexer = TextLexer()
    formatter = HtmlFormatter(style=_PYGMENTS_STYLE, nowrap=False, cssclass="highlight")
    return highlight(code, lexer, formatter)


def _sev_badge(sev: Severity) -> str:
    color = _SEV_COLOR[sev]
    return (
        f'<span class="badge" style="background:{color}">'
        f'{sev.value.upper()}</span>'
    )


class HtmlReporter(BaseReporter):
    def render(self, report: Report) -> None:
        s = report.summary
        confirmed = [f for f in report.findings if f.is_confirmed]
        fps = [f for f in report.findings if not f.is_confirmed]

        finding_html = "\n".join(
            self._finding_card(f)
            for f in sorted(confirmed, key=lambda f: -f.final_severity.numeric())
        )

        fp_html = ""
        if fps:
            fp_rows = "".join(
                f"<tr><td>{_sev_badge(f.final_severity)}</td>"
                f"<td><code>{f.raw.relative_path}:{f.raw.line_number}</code></td>"
                f"<td>{f.raw.rule_name}</td></tr>"
                for f in fps
            )
            fp_html = f"""
            <h2>False Positives (filtered by AI)</h2>
            <table><thead><tr><th>Severity</th><th>Location</th><th>Rule</th></tr></thead>
            <tbody>{fp_rows}</tbody></table>
            """

        dep_html = ""
        if report.dependency_vulnerabilities:
            dep_rows = "".join(
                f"<tr>"
                f"<td><code>{dv.package_name}</code></td>"
                f"<td>{dv.installed_version}</td>"
                f"<td>{dv.ecosystem}</td>"
                f"<td>{_sev_badge(dv.severity)}</td>"
                f"<td>{dv.osv_id}</td>"
                f"<td>{dv.summary[:100]}</td>"
                f"<td>{', '.join(dv.fixed_versions[:2]) or '—'}</td>"
                f"</tr>"
                for dv in sorted(
                    report.dependency_vulnerabilities, key=lambda d: -d.severity.numeric()
                )
            )
            dep_html = f"""
            <h2>Dependency Vulnerabilities</h2>
            <table>
              <thead><tr>
                <th>Package</th><th>Version</th><th>Ecosystem</th>
                <th>Severity</th><th>OSV ID</th><th>Summary</th><th>Fixed In</th>
              </tr></thead>
              <tbody>{dep_rows}</tbody>
            </table>
            """

        sev_breakdown = " &nbsp; ".join(
            f'{_sev_badge(sev)} <strong>{s.findings_by_severity.get(sev.value, 0)}</strong>'
            for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
            if s.findings_by_severity.get(sev.value, 0)
        )

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SecurityScan Report — {report.target_path}</title>
<style>
  :root {{
    --bg: #1a1a2e; --card: #16213e; --border: #0f3460;
    --text: #e0e0e0; --muted: #888; --accent: #00d4aa;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, sans-serif;
          font-size: 14px; line-height: 1.6; padding: 2rem; }}
  h1 {{ color: var(--accent); margin-bottom: .5rem; }}
  h2 {{ color: var(--accent); margin: 2rem 0 1rem; border-bottom: 1px solid var(--border); padding-bottom: .5rem; }}
  .meta {{ color: var(--muted); font-size: 12px; margin-bottom: 2rem; }}
  .summary-grid {{ display: flex; gap: 1rem; flex-wrap: wrap; margin-bottom: 2rem; }}
  .stat-card {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px;
               padding: 1rem 1.5rem; min-width: 150px; }}
  .stat-card .value {{ font-size: 2rem; font-weight: bold; color: var(--accent); }}
  .stat-card .label {{ color: var(--muted); font-size: 12px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px;
            font-weight: bold; color: #fff; text-transform: uppercase; }}
  .finding-card {{ background: var(--card); border: 1px solid var(--border);
                  border-left: 4px solid #555; border-radius: 8px; margin-bottom: 1rem; }}
  .finding-header {{ padding: .75rem 1rem; cursor: pointer; display: flex;
                    align-items: center; gap: .75rem; }}
  .finding-header:hover {{ background: rgba(255,255,255,.04); }}
  .finding-body {{ padding: 1rem; border-top: 1px solid var(--border); }}
  .finding-body pre {{ background: #272822; border-radius: 6px; padding: 1rem;
                       overflow-x: auto; font-size: 12px; }}
  .label-val {{ margin-bottom: .5rem; }}
  .label-val strong {{ color: var(--muted); min-width: 120px; display: inline-block; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--card); border-radius: 8px;
           overflow: hidden; }}
  th {{ background: var(--border); padding: .6rem 1rem; text-align: left; color: var(--accent); }}
  td {{ padding: .5rem 1rem; border-bottom: 1px solid var(--border); }}
  tr:last-child td {{ border-bottom: none; }}
  .filter-bar {{ margin-bottom: 1rem; display: flex; gap: .5rem; flex-wrap: wrap; }}
  .filter-btn {{ background: var(--card); border: 1px solid var(--border); color: var(--text);
                padding: 4px 12px; border-radius: 4px; cursor: pointer; font-size: 12px; }}
  .filter-btn.active {{ border-color: var(--accent); color: var(--accent); }}
  {_CSS}
</style>
</head>
<body>
<h1>SecurityScan Report</h1>
<p class="meta">
  Target: <code>{report.target_path}</code> &nbsp;|&nbsp;
  Scan ID: <code>{report.scan_id[:8]}</code> &nbsp;|&nbsp;
  {report.scan_started_at.strftime('%Y-%m-%d %H:%M UTC')} &nbsp;|&nbsp;
  {s.scan_duration_seconds:.1f}s
</p>

<div class="summary-grid">
  <div class="stat-card"><div class="value">{s.total_files_scanned}</div><div class="label">Files Scanned</div></div>
  <div class="stat-card"><div class="value">{s.confirmed_findings}</div><div class="label">Confirmed Findings</div></div>
  <div class="stat-card"><div class="value">{s.false_positives_filtered}</div><div class="label">False Positives Filtered</div></div>
  <div class="stat-card"><div class="value">{s.dependency_vulnerabilities}</div><div class="label">Dep. Vulnerabilities</div></div>
</div>

<div style="margin-bottom:2rem">{sev_breakdown}</div>

<h2>Findings</h2>
<div class="filter-bar" id="filter-bar">
  <button class="filter-btn active" onclick="filterFindings('all')">All</button>
  <button class="filter-btn" onclick="filterFindings('critical')">Critical</button>
  <button class="filter-btn" onclick="filterFindings('high')">High</button>
  <button class="filter-btn" onclick="filterFindings('medium')">Medium</button>
  <button class="filter-btn" onclick="filterFindings('low')">Low</button>
</div>
<div id="findings-container">
{finding_html or '<p style="color:var(--muted)">No confirmed findings.</p>'}
</div>

{fp_html}
{dep_html}

<script>
function filterFindings(sev) {{
  document.querySelectorAll('#filter-bar .filter-btn').forEach(b => b.classList.remove('active'));
  event.target.classList.add('active');
  document.querySelectorAll('.finding-card').forEach(card => {{
    card.style.display = (sev === 'all' || card.dataset.severity === sev) ? '' : 'none';
  }});
}}
document.querySelectorAll('.finding-header').forEach(h => {{
  h.addEventListener('click', () => {{
    const body = h.nextElementSibling;
    body.style.display = body.style.display === 'none' ? '' : 'none';
  }});
}});
</script>
</body>
</html>"""

        out_path = self.output_dir / f"report_{report.scan_id[:8]}.html"
        out_path.write_text(html, encoding="utf-8")

        from .terminal import _utf8_console
        _utf8_console(stderr=True).print(f"[green]HTML report:[/] {out_path}")

    def _finding_card(self, finding: Finding) -> str:
        r = finding.raw
        ai = finding.ai_analysis
        sev = finding.final_severity
        color = _SEV_COLOR[sev]
        code_html = _highlight_code(r.code_snippet, r.language.value)

        ai_section = ""
        if ai:
            cwes = ", ".join(ai.cwe_ids) if ai.cwe_ids else "—"
            cvss = f"{ai.cvss_estimate:.1f}" if ai.cvss_estimate is not None else "—"
            ai_section = f"""
            <div class="label-val"><strong>Analysis:</strong> {ai.reasoning}</div>
            <div class="label-val"><strong>Fix:</strong> {ai.fix_suggestion}</div>
            <div class="label-val"><strong>Exploitability:</strong> {ai.exploitability}
              &nbsp; <strong>Confidence:</strong> {ai.confidence:.0%}
              &nbsp; <strong>CWE:</strong> {cwes}
              &nbsp; <strong>CVSS:</strong> {cvss}
            </div>"""

        return f"""
<div class="finding-card" data-severity="{sev.value}"
     style="border-left-color:{color}">
  <div class="finding-header">
    {_sev_badge(sev)}
    <strong>{r.rule_name}</strong>
    <span style="color:var(--muted);font-size:12px;margin-left:auto">
      {r.relative_path}:{r.line_number} &nbsp; <code>{r.rule_id}</code>
    </span>
  </div>
  <div class="finding-body">
    {ai_section}
    <div style="margin-top:.75rem">{code_html}</div>
  </div>
</div>"""
