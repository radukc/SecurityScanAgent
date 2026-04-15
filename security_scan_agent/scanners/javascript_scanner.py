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
        "id": "JS-SECRET-AWS-KEY",
        "name": "AWS Access Key ID",
        "type": FindingType.HARDCODED_SECRET,
        "severity": Severity.CRITICAL,
        "pattern": re.compile(
            r"(?:AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}",
        ),
    },
    {
        "id": "JS-SECRET-GENERIC-API",
        "name": "Generic API Key / Token",
        "type": FindingType.HARDCODED_SECRET,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r'(?:apiKey|api_key|apiToken|authToken|secretKey|accessToken)\s*[=:]\s*["\`][A-Za-z0-9_\-\.]{16,}["\`]',
            re.IGNORECASE,
        ),
    },
    {
        "id": "JS-SECRET-PASSWORD",
        "name": "Hardcoded Password",
        "type": FindingType.HARDCODED_SECRET,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r'(?:password|passwd|pwd)\s*[=:]\s*["\`][^"\`]{4,}["\`]',
            re.IGNORECASE,
        ),
    },
    {
        "id": "JS-SECRET-PRIVATE-KEY",
        "name": "Private Key Material",
        "type": FindingType.HARDCODED_SECRET,
        "severity": Severity.CRITICAL,
        "pattern": re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        ),
    },
    {
        "id": "JS-SECRET-JWT",
        "name": "JWT Token",
        "type": FindingType.HARDCODED_SECRET,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        ),
    },
    {
        "id": "JS-SECRET-DB-CONN",
        "name": "Database Connection String with Credentials",
        "type": FindingType.HARDCODED_SECRET,
        "severity": Severity.CRITICAL,
        "pattern": re.compile(
            r"(?:postgresql|mysql|mongodb|redis|mssql)://[^:@\s]+:[^@\s]+@[^\s\"'`]+",
            re.IGNORECASE,
        ),
    },
    # ── SQL Injection ─────────────────────────────────────────────────────────
    {
        "id": "JS-SQLI-TEMPLATE",
        "name": "SQL Injection via template literal",
        "type": FindingType.SQL_INJECTION,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r"(?:query|execute|db\.run|db\.get|db\.all|pool\.query)\s*\(\s*`[^`]*(?:SELECT|INSERT|UPDATE|DELETE|WHERE)[^`]*\$\{",
            re.IGNORECASE,
        ),
    },
    {
        "id": "JS-SQLI-CONCAT",
        "name": "SQL Injection via string concatenation",
        "type": FindingType.SQL_INJECTION,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r'(?:query|execute|db\.run|db\.get|db\.all|pool\.query)\s*\(\s*["\'].*?(?:SELECT|INSERT|UPDATE|DELETE|WHERE).*?["\'\)]\s*\+',
            re.IGNORECASE,
        ),
    },
    # ── Command Injection ─────────────────────────────────────────────────────
    {
        "id": "JS-CMDI-EXEC",
        "name": "Command Injection via child_process.exec",
        "type": FindingType.COMMAND_INJECTION,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r"(?:exec|execSync|spawn|spawnSync)\s*\([^)]*(?:req\.|request\.|params\.|query\.|body\.)",
            re.IGNORECASE,
        ),
    },
    {
        "id": "JS-CMDI-EVAL",
        "name": "Code Injection via eval()",
        "type": FindingType.COMMAND_INJECTION,
        "severity": Severity.CRITICAL,
        "pattern": re.compile(
            r"\beval\s*\([^)]*(?:req\.|request\.|params\.|query\.|body\.|input)",
            re.IGNORECASE,
        ),
    },
    {
        "id": "JS-CMDI-NEW-FUNCTION",
        "name": "Code Injection via new Function()",
        "type": FindingType.COMMAND_INJECTION,
        "severity": Severity.CRITICAL,
        "pattern": re.compile(
            r"new\s+Function\s*\([^)]*(?:req\.|request\.|params\.|query\.|body\.|input)",
            re.IGNORECASE,
        ),
    },
    # ── Path Traversal ────────────────────────────────────────────────────────
    {
        "id": "JS-PATH-READFILE",
        "name": "Path Traversal via fs.readFile / readFileSync",
        "type": FindingType.PATH_TRAVERSAL,
        "severity": Severity.MEDIUM,
        "pattern": re.compile(
            r"(?:readFile|readFileSync|createReadStream)\s*\([^)]*(?:req\.|request\.|params\.|query\.|body\.)",
            re.IGNORECASE,
        ),
    },
    {
        "id": "JS-PATH-SENDFILE",
        "name": "Path Traversal via res.sendFile",
        "type": FindingType.PATH_TRAVERSAL,
        "severity": Severity.MEDIUM,
        "pattern": re.compile(
            r"(?:res\.sendFile|res\.download)\s*\([^)]*(?:req\.|request\.|params\.|query\.|body\.)",
            re.IGNORECASE,
        ),
    },
    # ── Insecure Config ───────────────────────────────────────────────────────
    {
        "id": "JS-CONFIG-DEBUG",
        "name": "Debug Mode Enabled",
        "type": FindingType.INSECURE_CONFIG,
        "severity": Severity.MEDIUM,
        "pattern": re.compile(r"\bdebug\s*[=:]\s*true\b", re.IGNORECASE),
    },
    {
        "id": "JS-CONFIG-SSL-REJECT",
        "name": "SSL Certificate Validation Disabled",
        "type": FindingType.INSECURE_CONFIG,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r"rejectUnauthorized\s*[=:]\s*false",
            re.IGNORECASE,
        ),
    },
    {
        "id": "JS-CONFIG-WEAK-CRYPTO",
        "name": "Weak Cryptography (MD5/SHA1)",
        "type": FindingType.INSECURE_CONFIG,
        "severity": Severity.MEDIUM,
        "pattern": re.compile(
            r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]",
            re.IGNORECASE,
        ),
    },
    {
        "id": "JS-CONFIG-HTTP",
        "name": "Insecure HTTP URL (non-local)",
        "type": FindingType.INSECURE_CONFIG,
        "severity": Severity.LOW,
        "pattern": re.compile(
            r'http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)[a-zA-Z0-9]',
            re.IGNORECASE,
        ),
    },
]

_SECRET_RULES = {
    "JS-SECRET-AWS-KEY",
    "JS-SECRET-GENERIC-API",
    "JS-SECRET-PASSWORD",
    "JS-SECRET-JWT",
    "JS-SECRET-DB-CONN",
}


class JavaScriptScanner(BaseScanner):
    SUPPORTED_EXTENSIONS = [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"]
    LANGUAGE = Language.JAVASCRIPT

    def scan_file(self, file_path: Path) -> List[RawFinding]:
        if file_path.suffix.lower() in (".ts", ".tsx"):
            language = Language.TYPESCRIPT
        else:
            language = Language.JAVASCRIPT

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
                        language=language,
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
