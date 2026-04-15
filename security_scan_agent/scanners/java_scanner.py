from __future__ import annotations

import re
from pathlib import Path
from typing import List

from ..models.enums import FindingType, Language, Severity
from ..models.findings import RawFinding
from .base import BaseScanner

RULES = [
    # ── Secrets ──────────────────────────────────────────────────────────────
    {
        "id": "JAVA-SECRET-AWS-KEY",
        "name": "AWS Access Key ID",
        "type": FindingType.HARDCODED_SECRET,
        "severity": Severity.CRITICAL,
        "pattern": re.compile(
            r"(?:AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}",
        ),
    },
    {
        "id": "JAVA-SECRET-PASSWORD",
        "name": "Hardcoded Password",
        "type": FindingType.HARDCODED_SECRET,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r'(?:password|passwd|pwd)\s*=\s*"[^"]{4,}"',
            re.IGNORECASE,
        ),
    },
    {
        "id": "JAVA-SECRET-PRIVATE-KEY",
        "name": "Private Key Material",
        "type": FindingType.HARDCODED_SECRET,
        "severity": Severity.CRITICAL,
        "pattern": re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        ),
    },
    {
        "id": "JAVA-SECRET-JDBC-CREDS",
        "name": "JDBC Connection String with Credentials",
        "type": FindingType.HARDCODED_SECRET,
        "severity": Severity.CRITICAL,
        "pattern": re.compile(
            r'jdbc:[a-z]+://[^:@\s]+:[^@\s]+@[^\s"]+',
            re.IGNORECASE,
        ),
    },
    # ── SQL Injection ─────────────────────────────────────────────────────────
    {
        "id": "JAVA-SQLI-STATEMENT",
        "name": "SQL Injection via Statement.execute (string concat)",
        "type": FindingType.SQL_INJECTION,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r'(?:executeQuery|executeUpdate|execute)\s*\(\s*".*?(?:SELECT|INSERT|UPDATE|DELETE|WHERE).*?"\s*\+',
            re.IGNORECASE,
        ),
    },
    {
        "id": "JAVA-SQLI-STRING-FORMAT",
        "name": "SQL Injection via String.format",
        "type": FindingType.SQL_INJECTION,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r'String\.format\s*\(\s*".*?(?:SELECT|INSERT|UPDATE|DELETE|WHERE)',
            re.IGNORECASE,
        ),
    },
    # ── Command Injection ─────────────────────────────────────────────────────
    {
        "id": "JAVA-CMDI-RUNTIME",
        "name": "Command Injection via Runtime.exec",
        "type": FindingType.COMMAND_INJECTION,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r"Runtime\.getRuntime\(\)\.exec\s*\([^)]*(?:request|getParameter|getHeader|input)",
            re.IGNORECASE,
        ),
    },
    {
        "id": "JAVA-CMDI-PROCESSBUILDER",
        "name": "Command Injection via ProcessBuilder",
        "type": FindingType.COMMAND_INJECTION,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r"new\s+ProcessBuilder\s*\([^)]*(?:request|getParameter|getHeader|input)",
            re.IGNORECASE,
        ),
    },
    # ── Path Traversal ────────────────────────────────────────────────────────
    {
        "id": "JAVA-PATH-FILE",
        "name": "Path Traversal via new File() with user input",
        "type": FindingType.PATH_TRAVERSAL,
        "severity": Severity.MEDIUM,
        "pattern": re.compile(
            r"new\s+File\s*\([^)]*(?:getParameter|getHeader|request\.|input)",
            re.IGNORECASE,
        ),
    },
    {
        "id": "JAVA-PATH-PATHS",
        "name": "Path Traversal via Paths.get() with user input",
        "type": FindingType.PATH_TRAVERSAL,
        "severity": Severity.MEDIUM,
        "pattern": re.compile(
            r"Paths\.get\s*\([^)]*(?:getParameter|getHeader|request\.|input)",
            re.IGNORECASE,
        ),
    },
    # ── Insecure Config ───────────────────────────────────────────────────────
    {
        "id": "JAVA-CONFIG-MD5",
        "name": "Weak Cryptography (MD5)",
        "type": FindingType.INSECURE_CONFIG,
        "severity": Severity.MEDIUM,
        "pattern": re.compile(
            r'MessageDigest\.getInstance\s*\(\s*"MD5"',
            re.IGNORECASE,
        ),
    },
    {
        "id": "JAVA-CONFIG-SHA1",
        "name": "Weak Cryptography (SHA-1)",
        "type": FindingType.INSECURE_CONFIG,
        "severity": Severity.LOW,
        "pattern": re.compile(
            r'MessageDigest\.getInstance\s*\(\s*"SHA-?1"',
            re.IGNORECASE,
        ),
    },
    {
        "id": "JAVA-CONFIG-SSL-TRUST-ALL",
        "name": "Trust All SSL Certificates",
        "type": FindingType.INSECURE_CONFIG,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r"TrustAllCerts|X509TrustManager|checkClientTrusted|checkServerTrusted.*return",
            re.IGNORECASE,
        ),
    },
    {
        "id": "JAVA-CONFIG-HTTP",
        "name": "Insecure HTTP URL (non-local)",
        "type": FindingType.INSECURE_CONFIG,
        "severity": Severity.LOW,
        "pattern": re.compile(
            r'http://(?!localhost|127\.0\.0\.1)[a-zA-Z0-9]',
            re.IGNORECASE,
        ),
    },
]

_SECRET_RULES = {
    "JAVA-SECRET-AWS-KEY",
    "JAVA-SECRET-PASSWORD",
    "JAVA-SECRET-JDBC-CREDS",
}


class JavaScanner(BaseScanner):
    SUPPORTED_EXTENSIONS = [".java"]
    LANGUAGE = Language.JAVA

    def scan_file(self, file_path: Path) -> List[RawFinding]:
        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []

        lines = text.splitlines(keepends=True)
        findings: List[RawFinding] = []

        for rule in RULES:
            for lineno, line in enumerate(lines, start=1):
                match = rule["pattern"].search(line)
                if not match:
                    continue

                matched_text = match.group(0)
                if rule["id"] in _SECRET_RULES:
                    matched_text = matched_text[:6] + "***REDACTED***"

                before, after, snippet = self._extract_context(lines, lineno)

                findings.append(
                    self._make_finding(
                        file_path=str(file_path),
                        line_number=lineno,
                        column_number=match.start(),
                        finding_type=rule["type"],
                        language=self.LANGUAGE,
                        rule_id=rule["id"],
                        rule_name=rule["name"],
                        matched_text=matched_text,
                        code_snippet=snippet,
                        context_lines_before=before,
                        context_lines_after=after,
                        raw_severity=rule["severity"],
                    )
                )

        return findings
