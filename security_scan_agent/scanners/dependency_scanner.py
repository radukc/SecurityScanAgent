from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import httpx

from ..models.enums import Severity
from ..models.findings import DependencyVulnerability

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_BATCH_SIZE = 1000  # OSV.dev hard limit per request

_REQUIREMENTS_RE = re.compile(
    r"^\s*([A-Za-z0-9_\-\.]+)\s*[>=<!~^]{1,3}\s*([^\s#;,]+)"
)

_PYPROJECT_DEP_RE = re.compile(
    r'"([A-Za-z0-9_\-\.]+)\s*[>=<!~^]{1,3}\s*([^\s",]+)"'
)


# ── Manifest parsers ──────────────────────────────────────────────────────────

def _parse_requirements_txt(path: Path) -> List[Tuple[str, str]]:
    """Return list of (name, version) from a requirements.txt-style file."""
    packages = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "-", "http", "git+")):
            continue
        m = _REQUIREMENTS_RE.match(line)
        if m:
            packages.append((m.group(1), m.group(2)))
    return packages


def _parse_package_json(path: Path) -> List[Tuple[str, str]]:
    """Return (name, version) pairs from package.json dependencies."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return []

    packages = []
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        for name, ver in data.get(section, {}).items():
            # Strip semver range operators to get a bare version
            clean = re.sub(r"^[\^~>=<\s]+", "", ver).split(" ")[0]
            if clean:
                packages.append((name, clean))
    return packages


def _parse_pom_xml(path: Path) -> List[Tuple[str, str]]:
    """Return (groupId:artifactId, version) pairs from pom.xml."""
    try:
        tree = ET.parse(path)
    except ET.ParseError:
        return []

    root = tree.getroot()
    ns_match = re.match(r"\{[^}]+\}", root.tag)
    ns = ns_match.group(0) if ns_match else ""

    packages = []
    for dep in root.iter(f"{ns}dependency"):
        group = dep.findtext(f"{ns}groupId", "")
        artifact = dep.findtext(f"{ns}artifactId", "")
        version = dep.findtext(f"{ns}version", "")
        if group and artifact and version and not version.startswith("$"):
            packages.append((f"{group}:{artifact}", version))
    return packages


_MANIFEST_PARSERS = {
    "requirements.txt": ("PyPI", _parse_requirements_txt),
    "requirements-dev.txt": ("PyPI", _parse_requirements_txt),
    "requirements-test.txt": ("PyPI", _parse_requirements_txt),
    "requirements-prod.txt": ("PyPI", _parse_requirements_txt),
    "package.json": ("npm", _parse_package_json),
    "pom.xml": ("Maven", _parse_pom_xml),
    "Pipfile": ("PyPI", _parse_requirements_txt),
}


# ── OSV.dev client ────────────────────────────────────────────────────────────

def _osv_severity(vuln: dict) -> Severity:
    """Best-effort severity from OSV severity array or CVSS score."""
    for sev_entry in vuln.get("severity", []):
        score_str = sev_entry.get("score", "")
        # CVSS:3.x/4.x vector strings carry a base score
        cvss_match = re.search(r"/(\d+\.\d+)$", score_str)
        if cvss_match:
            score = float(cvss_match.group(1))
            if score >= 9.0:
                return Severity.CRITICAL
            if score >= 7.0:
                return Severity.HIGH
            if score >= 4.0:
                return Severity.MEDIUM
            return Severity.LOW
        # Textual ratings
        rating = sev_entry.get("type", "").upper()
        if "CRITICAL" in rating:
            return Severity.CRITICAL
        if "HIGH" in rating:
            return Severity.HIGH
        if "MEDIUM" in rating or "MODERATE" in rating:
            return Severity.MEDIUM
        if "LOW" in rating:
            return Severity.LOW
    return Severity.MEDIUM  # fallback


def _osv_cvss_score(vuln: dict) -> Optional[float]:
    for sev_entry in vuln.get("severity", []):
        score_str = sev_entry.get("score", "")
        m = re.search(r"/(\d+\.\d+)$", score_str)
        if m:
            return float(m.group(1))
    return None


def _osv_fixed_versions(vuln: dict, ecosystem: str) -> List[str]:
    fixed = []
    for affected in vuln.get("affected", []):
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event:
                    fixed.append(event["fixed"])
    return list(dict.fromkeys(fixed))  # deduplicate, preserve order


def _query_osv_batch(
    packages: List[Tuple[str, str, str]],  # (name, version, ecosystem)
) -> List[List[dict]]:
    """Query OSV.dev in chunks. Returns a list-of-lists matching input order."""
    results: List[List[dict]] = [[] for _ in packages]

    for chunk_start in range(0, len(packages), OSV_BATCH_SIZE):
        chunk = packages[chunk_start : chunk_start + OSV_BATCH_SIZE]
        payload = {
            "queries": [
                {
                    "version": ver,
                    "package": {"name": name, "ecosystem": eco},
                }
                for name, ver, eco in chunk
            ]
        }
        try:
            resp = httpx.post(OSV_BATCH_URL, json=payload, timeout=30)
            resp.raise_for_status()
            batch_results = resp.json().get("results", [])
        except (httpx.HTTPError, json.JSONDecodeError):
            batch_results = [{}] * len(chunk)

        for i, result in enumerate(batch_results):
            results[chunk_start + i] = result.get("vulns", [])

    return results


# ── Public interface ──────────────────────────────────────────────────────────

class DependencyScanner:
    def scan(self, manifest_files: List[Path]) -> List[DependencyVulnerability]:
        """Scan all manifest files and return dependency vulnerabilities."""
        # Collect all packages with their ecosystem
        all_packages: List[Tuple[str, str, str]] = []  # (name, version, ecosystem)
        package_origins: List[Tuple[Path, str]] = []   # (manifest_path, ecosystem)

        for manifest in manifest_files:
            parser_info = _MANIFEST_PARSERS.get(manifest.name)
            if not parser_info:
                continue
            ecosystem, parser_fn = parser_info
            for name, version in parser_fn(manifest):
                all_packages.append((name, version, ecosystem))
                package_origins.append((manifest, ecosystem))

        if not all_packages:
            return []

        osv_results = _query_osv_batch(all_packages)

        vulnerabilities: List[DependencyVulnerability] = []
        for (name, version, ecosystem), vulns in zip(all_packages, osv_results):
            for vuln in vulns:
                aliases = vuln.get("aliases", [])
                summary = vuln.get("summary", vuln.get("details", "No description available."))
                if len(summary) > 200:
                    summary = summary[:197] + "..."

                refs = [r["url"] for r in vuln.get("references", []) if "url" in r]

                vulnerabilities.append(
                    DependencyVulnerability(
                        package_name=name,
                        installed_version=version,
                        ecosystem=ecosystem,
                        osv_id=vuln.get("id", "UNKNOWN"),
                        aliases=aliases,
                        summary=summary,
                        severity=_osv_severity(vuln),
                        fixed_versions=_osv_fixed_versions(vuln, ecosystem),
                        cvss_score=_osv_cvss_score(vuln),
                        reference_urls=refs[:5],
                    )
                )

        return vulnerabilities
