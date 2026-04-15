from __future__ import annotations

import re
from pathlib import Path
from typing import List

from ..models.enums import FindingType, Language, Severity
from ..models.findings import RawFinding
from .base import BaseScanner

RULES = [
    {
        "id": "PY-SECRET-AWS-KEY",
        "name": "AWS Access Key ID",
        "type": FindingType.HARDCODED_SECRET,
        "severity": Severity.CRITICAL,
        "pattern": re.compile(
            r"(?:AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}",
        ),
    },
    {
        "id": "PY-SECRET-AWS-SECRET",
        "name": "AWS Secret Access Key",
        "type": FindingType.HARDCODED_SECRET,
        "severity": Severity.CRITICAL,
        "pattern": re.compile(
            r'(?:aws_secret|aws_secret_access_key)\s*[=:]\s*["\'][A-Za-z0-9/+=]{40}["\']',
            re.IGNORECASE,
        ),
    },
    {
        "id": "PY-SECRET-GENERIC-API",
        "name": "Generic API Key / Token",
        "type": FindingType.HARDCODED_SECRET,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r'(?:api_key|apikey|api_token|auth_token|secret_key|access_token)\s*[=:]\s*["\'][A-Za-z0-9_\-\.]{16,}["\']',
            re.IGNORECASE,
        ),
    },
    {
        "id": "PY-SECRET-PASSWORD",
        "name": "Hardcoded Password",
        "type": FindingType.HARDCODED_SECRET,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r'(?:password|passwd|pwd)\s*[=:]\s*["\'][^"\']{4,}["\']',
            re.IGNORECASE,
        ),
    },
    {
        "id": "PY-SECRET-PRIVATE-KEY",
        "name": "Private Key Material",
        "type": FindingType.HARDCODED_SECRET,
        "severity": Severity.CRITICAL,
        "pattern": re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        ),
    },
    {
        "id": "PY-SECRET-JWT",
        "name": "JWT Token",
        "type": FindingType.HARDCODED_SECRET,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        ),
    },
    {
        "id": "PY-SECRET-DB-CONN",
        "name": "Database Connection String with Credentials",
        "type": FindingType.HARDCODED_SECRET,
        "severity": Severity.CRITICAL,
        "pattern": re.compile(
            r"(?:postgresql|mysql|mongodb|redis|mssql|oracle)://[^:@\s]+:[^@\s]+@[^\s\"']+",
            re.IGNORECASE,
        ),
    },
    {
        "id": "PY-SQLI-FSTRING",
        "name": "SQL Injection via f-string",
        "type": FindingType.SQL_INJECTION,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r'(?:execute|executemany|raw|query)\s*\(\s*f["\'].*?(?:SELECT|INSERT|UPDATE|DELETE|DROP|WHERE)',
            re.IGNORECASE,
        ),
    },
    {
        "id": "PY-SQLI-FORMAT",
        "name": "SQL Injection via string formatting",
        "type": FindingType.SQL_INJECTION,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r'(?:execute|executemany|raw|query)\s*\(\s*["\'].*?(?:SELECT|INSERT|UPDATE|DELETE|WHERE).*?["\'].*?(?:%\s*\(|\.format\s*\()',
            re.IGNORECASE,
        ),
    },
    {
        "id": "PY-SQLI-CONCAT",
        "name": "SQL Injection via string concatenation",
        "type": FindingType.SQL_INJECTION,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r'(?:execute|executemany|raw|query)\s*\(\s*["\'].*?(?:SELECT|INSERT|UPDATE|DELETE|WHERE).*?["\'\)]\s*\+',
            re.IGNORECASE,
        ),
    },
    {
        "id": "PY-CMDI-SYSTEM",
        "name": "Command Injection via os.system",
        "type": FindingType.COMMAND_INJECTION,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r"os\.system\s*\([^)]*(?:request|input|param|argv|environ|get\()",
            re.IGNORECASE,
        ),
    },
    {
        "id": "PY-CMDI-SUBPROCESS-SHELL",
        "name": "Command Injection via subprocess with shell=True",
        "type": FindingType.COMMAND_INJECTION,
        "severity": Severity.HIGH,
        "pattern": re.compile(
            r"subprocess\.\w+\s*\(.*?shell\s*=\s*True",
            re.IGNORECASE,
        ),
    },
    {
        "id": "PY-CMDI-EVAL",
        "name": "Code Injection via eval()",
        "type": FindingType.COMMAND_INJECTION,
        "severity": Severity.CRITICAL,
        "pattern": re.compile(
            r"eval\s*\([^)]*(?:request|input|param|argv|environ|get\()",
            re.IGNORECASE,
        ),
    },
    {
        "id": "PY-CMDI-EXEC",
        "name": "Code Injection via exec()",
        "type": FindingType.COMMAND_INJECTION,
        "severity": Severity.CRITICAL,
        "pattern": re.compile(
            r"exec\s*\([^)]*(?:request|input|param|argv|environ|get\()",
            re.IGNORECASE,
        ),
    },
    {
        "id": "PY-PATH-OPEN",
        "name": "Path Traversal via open()",
        "type": FindingType.PATH_TRAVERSAL,
        "severity": Severity.MEDIUM,
        "pattern": re.compile(
            r"open\s*\([^)]*(?:request|input|param|argv|environ|get\()[^)]*\)",
            re.IGNORECASE,
        ),
    },
    {
        "id": "PY-CONFIG-DEBUG",
        "name": "DEBUG Mode Enabled",
        "type": FindingType.INSECURE_CONFIG,
        "severity": Severity.MEDIUM,
        "pattern": re.compile(r"\bDEBUG\s*=\s*True\b"),
    },
    {
        "id": "PY-CONFIG-SSL-VERIFY",
        "name": "SSL Verification Disabled",
        "type": FindingType.INSECURE_CONFIG,
        "severity": Severity.HIGH,
        "pattern": re.compile(r"\bverify\s*=\s*False\b", re.IGNORECASE),
    },
    {
        "id": "PY-CONFIG-MD5",
        "name": "Weak Cryptography (MD5)",
        "type": FindingType.INSECURE_CONFIG,
        "severity": Severity.MEDIUM,
        "pattern": re.compile(r"hashlib\.md5\s*\(|MD5\s*\(", re.IGNORECASE),
    },
    {
        "id": "PY-CONFIG-SHA1",
        "name": "Weak Cryptography (SHA-1)",
        "type": FindingType.INSECURE_CONFIG,
        "severity": Severity.LOW,
        "pattern": re.compile(r"hashlib\.sha1\s*\(|SHA1\s*\(", re.IGNORECASE),
    },
    {
        "id": "PY-CONFIG-HTTP",
        "name": "Insecure HTTP URL (non-local)",
        "type": FindingType.INSECURE_CONFIG,
        "severity": Severity.LOW,
        "pattern": re.compile(
            r'http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)[a-zA-Z0-9]',
            re.IGNORECASE,
        ),
    },
]

# Redact secrets from matched text before storing
_SECRET_RULES = {
    "PY-SECRET-AWS-KEY",
    "PY-SECRET-AWS-SECRET",
    "PY-SECRET-GENERIC-API",
    "PY-SECRET-PASSWORD",
    "PY-SECRET-JWT",
    "PY-SECRET-DB-CONN",
}


class PythonScanner(BaseScanner):
    SUPPORTED_EXTENSIONS = [".py"]
    LANGUAGE = Language.PYTHON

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
