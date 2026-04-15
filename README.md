# SecurityScanAgent

An AI-powered security scanner for Python, JavaScript/TypeScript, and Java projects. It detects common vulnerabilities using static analysis rules, checks dependencies against a live vulnerability database, and uses the Claude AI to reason about whether flagged patterns are real vulnerabilities or false positives.

---

## Initial Requirements

### Core functionality
- Static analysis scanner for Python, JavaScript/TypeScript, and Java code
- Detect OWASP Top 10 patterns: hardcoded secrets, SQL injection, command injection, path traversal, insecure configuration
- Dependency vulnerability scanning against OSV.dev (no API key required)
- AI reasoning via Claude API to distinguish true positives from false positives, assess exploitability, and suggest fixes

### Output
- Multiple report formats: terminal (colored), JSON, HTML (self-contained), Markdown
- Severity levels: `critical`, `high`, `medium`, `low`, `info`
- Filter output by minimum severity

### CLI interface
- `scan <TARGET>` as the primary command
- Support local directory paths and GitHub repo URLs (auto-clone + cleanup)
- Flags: `--format`, `--severity`, `--no-ai`, `--no-deps`, `--output-dir`, `--model`

### Quality / pipeline
- Exit code `2` when confirmed high/critical findings exist (CI integration)
- Heuristics layer before AI to reduce noise (downgrade test/fixture/docs files)
- Group findings by file to minimize Claude API calls (batch up to 20 per call)

---

## Features

- **Static analysis** — detects hardcoded secrets, SQL injection, command injection, path traversal, and insecure configurations across Python, JS/TS, and Java
- **Dependency scanning** — checks `requirements.txt`, `package.json`, and `pom.xml` against the [OSV.dev](https://osv.dev) vulnerability database (no API key required)
- **AI reasoning** — uses Claude to determine if a finding is a real vulnerability or a false positive, assess exploitability, and suggest a specific fix
- **Multiple output formats** — terminal (colored), JSON, HTML (self-contained), and Markdown
- **GitHub URL support** — pass a GitHub repo URL and it clones + scans automatically

---

## Installation

```bash
# Clone the repo
git clone https://github.com/your-username/SecurityScanAgent.git
cd SecurityScanAgent

# Install dependencies
pip install -e .
```

### API Key setup

Create a `.env` file in the project root:

```
ANTHROPIC_API_KEY=sk-ant-api03-...your-key-here...
```

Get your key from [console.anthropic.com](https://console.anthropic.com) → API Keys.

---

## Usage

```
python -m security_scan_agent.cli scan TARGET [OPTIONS]
```

### Arguments

| Argument | Description |
|----------|-------------|
| `TARGET` | Local directory path or GitHub repo URL to scan |

### Options

| Option | Default | Description |
|--------|---------|-------------|
| `-f`, `--format` | `all` | Output format(s). See [Formats](#output-formats) below. |
| `-s`, `--severity` | `info` | Minimum severity to include in output. See [Severity Levels](#severity-levels). |
| `--no-ai` | off | Skip Claude AI reasoning (fast mode, no API calls). |
| `--no-deps` | off | Skip dependency vulnerability scanning. |
| `-o`, `--output-dir` | `./reports` | Directory to write report files. |
| `--model` | `claude-sonnet-4-6` | Claude model to use for AI reasoning. |
| `--version` | | Show version and exit. |

---

## Examples

### Basic scan (all defaults, AI enabled)

```bash
python -m security_scan_agent.cli scan ./my-project
```

Scans the project, runs AI reasoning on all findings, and writes all 4 report formats to `./reports/`.

### Fast scan without AI

```bash
python -m security_scan_agent.cli scan ./my-project --no-ai
```

Runs only static analysis rules. Much faster — useful for a quick first pass to see how many findings exist before committing to a full AI scan.

### Filter by minimum severity

```bash
python -m security_scan_agent.cli scan ./my-project --severity medium
```

Only shows `medium`, `high`, and `critical` findings. Reduces noise for large projects.

### Terminal output only

```bash
python -m security_scan_agent.cli scan ./my-project --format terminal
```

Prints results to the console without writing any files.

### Multiple specific formats

```bash
python -m security_scan_agent.cli scan ./my-project --format json,html
```

Writes only a JSON file and an HTML file — no terminal output, no Markdown.

### Custom output directory

```bash
python -m security_scan_agent.cli scan ./my-project --output-dir ./security-reports
```

### Scan a GitHub repository

```bash
python -m security_scan_agent.cli scan https://github.com/owner/repo
```

Clones the repository with `--depth=1` into a temporary directory, scans it, then cleans up automatically.

### Skip dependency scanning

```bash
python -m security_scan_agent.cli scan ./my-project --no-deps
```

### High-severity only, terminal + JSON

```bash
python -m security_scan_agent.cli scan ./my-project --severity high --format terminal,json
```

### Combining options

```bash
python -m security_scan_agent.cli scan https://github.com/owner/repo \
  --severity medium \
  --format html,markdown \
  --output-dir ./audit \
  --no-deps
```

---

## Output Formats

| Format | Output | Description |
|--------|--------|-------------|
| `terminal` | stdout | Color-coded findings with syntax-highlighted code snippets. Uses Rich for formatting. |
| `json` | `reports/report_<id>.json` | Machine-readable structured output. Useful for CI pipelines or downstream tooling. |
| `html` | `reports/report_<id>.html` | Self-contained HTML file with a dark-themed interface, collapsible findings, and severity filter buttons. No external dependencies. |
| `markdown` | `reports/report_<id>.md` | GitHub-flavored Markdown. Suitable for pasting into GitHub issues, wikis, or PR comments. |

Use `--format all` (the default) to generate all four simultaneously.

---

## Severity Levels

Findings are classified into five severity levels:

| Level | Color | When used |
|-------|-------|-----------|
| `critical` | Red | Direct exploit, no user interaction required (e.g., exposed AWS key, remote code execution) |
| `high` | Orange | Easily exploitable under common conditions (e.g., SQL injection, command injection) |
| `medium` | Yellow | Exploitable under specific conditions (e.g., path traversal, weak crypto, SSL disabled) |
| `low` | Blue | Low risk or hard to exploit (e.g., SHA-1 usage, HTTP URLs) |
| `info` | Grey | Informational only — often auto-downgraded by heuristics (e.g., findings in test files) |

The `--severity` flag filters by **minimum** level. For example, `--severity medium` shows `medium`, `high`, and `critical` only.

---

## How AI Reasoning Works

When AI is enabled (default), Claude is called after static analysis to evaluate each flagged finding:

1. **True vs. false positive** — Is the flagged code actually reachable? Is it in test/mock/fixture code? Is the value a placeholder like `YOUR_API_KEY`?
2. **Exploitability** — `none` / `low` / `medium` / `high`
3. **Severity reassessment** — Claude may upgrade or downgrade the scanner's initial severity
4. **Specific fix suggestion** — References the exact line/pattern and includes a corrected code example
5. **CWE mapping** — Maps to the relevant Common Weakness Enumeration ID(s)

Findings confirmed as false positives are shown separately in the report (not counted in the confirmed findings total).

**API calls are minimized** by grouping all findings from the same file into a single Claude call (up to 20 findings per call).

---

## Heuristics (Pre-AI Filtering)

Before Claude is called, simple heuristics automatically adjust severity to reduce noise:

| Trigger | Action |
|---------|--------|
| File is in `tests/`, `spec/`, `__tests__/`, `*.test.ts`, etc. | Severity downgraded one level |
| File is in `fixtures/`, `mocks/`, `examples/`, `samples/` | Severity set to `info` |
| File is a README, `.md`, `.rst`, or in `docs/` | Severity set to `info` |
| Matched value is a placeholder (`YOUR_API_KEY`, `changeme`, `dummy`, etc.) | Flagged as likely false positive |
| File is in `node_modules/`, `venv/`, `site-packages/` | Excluded entirely from scanning |

This means a real project scan will correctly flag production code at full severity, while test files and documentation are treated as lower risk.

---

## What Gets Scanned

### Vulnerability categories (OWASP Top 10 aligned)

| Category | Examples detected |
|----------|-------------------|
| **Hardcoded Secrets** | AWS keys, API tokens, passwords, JWT tokens, private key headers, database connection strings with credentials |
| **SQL Injection** | f-string/template literal interpolation in queries, string concatenation, `String.format` in SQL |
| **Command Injection** | `os.system`, `subprocess` with `shell=True`, `eval()`, `exec()`, `child_process.exec`, `Runtime.exec` |
| **Path Traversal** | `open()`, `fs.readFile`, `new File()` with user-controlled input |
| **Insecure Configuration** | `DEBUG=True`, SSL verification disabled, weak crypto (MD5/SHA-1), plain HTTP URLs |
| **Insecure Dependencies** | Known CVEs in `requirements.txt`, `package.json`, `pom.xml` via OSV.dev |

### Supported languages

| Language | Extensions |
|----------|-----------|
| Python | `.py` |
| JavaScript | `.js`, `.jsx`, `.mjs`, `.cjs` |
| TypeScript | `.ts`, `.tsx` |
| Java | `.java` |

### Dependency manifests parsed

- `requirements.txt`, `requirements-dev.txt`, `requirements-prod.txt`
- `package.json` (dependencies + devDependencies)
- `pom.xml` (Maven)
- `Pipfile`, `pyproject.toml`, `setup.py`

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Scan completed, no confirmed high/critical findings |
| `1` | Error (bad arguments, directory not found, clone failed, etc.) |
| `2` | Scan completed, but confirmed **high** or **critical** findings were found |

Exit code `2` is useful in CI pipelines — you can treat it as a build failure signal.

---

## Performance

| Phase | Typical time |
|-------|-------------|
| File discovery + static scanning | 1–3 seconds |
| Dependency check (OSV.dev API) | 1–3 seconds |
| AI reasoning (Claude API) | ~3–5s per file with findings |

For a project with findings spread across 10 files, expect roughly **1–3 minutes** total with AI enabled.

**Tips to speed things up:**
- Use `--no-ai` for a quick first pass
- Use `--severity medium` to reduce the number of findings sent to Claude
- Use `--no-deps` to skip the OSV.dev network call
