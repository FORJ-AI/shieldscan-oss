# ShieldScan

**Scan your code for security issues in 30 seconds.**

ShieldScan finds hardcoded secrets, SQL injection, XSS, command injection, and 35+ other security issues in your code. Zero config. Zero dependencies. Just run it.

## Quick Start

```bash
pip install shieldscan
shieldscan scan .
```

That's it. You'll see something like:

```
ShieldScan v0.1.0

Scanning 142 files...

!!CRITICAL: Hardcoded AWS Access Key
   src/config.py:42 -- AKIA... detected
   Fix: Move to environment variable

! HIGH: SQL String Concatenation
   src/db.py:89 -- f-string in SQL query
   Fix: Use parameterized queries

==================================================
  2 issue(s): 1 critical, 1 high
  Score: D
```

## Add to CI (30 seconds)

Copy this to `.github/workflows/shieldscan.yml`:

```yaml
name: Security Scan
on: [pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pip install shieldscan
      - run: shieldscan scan . --format sarif > results.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

Security issues will appear directly in your GitHub pull request as code annotations.

## What It Finds

| Category | Rules | Examples |
|----------|-------|---------|
| Secrets | 10 | AWS keys, API tokens, private keys, passwords, Stripe/GitHub/Slack tokens |
| Injection | 8 | SQL injection, command injection, XSS, SSRF, eval/exec |
| Config | 6 | Debug mode, CORS wildcard, SSL disabled, weak sessions |
| Dependencies | 6 | Known vulnerable versions of lodash, axios, Django, Flask, requests |
| Crypto | 4 | Weak hashing (MD5/SHA1), insecure random, hardcoded IVs, weak password hashing |
| Auth | 3 | Hardcoded credentials, internal IPs, security TODOs |
| Misc | 3 | Insecure deserialization (pickle, YAML), localhost in prod |

**40 rules total** -- all based on real-world vulnerabilities (CWE-mapped).

## Usage

```bash
# Scan current directory
shieldscan scan .

# Scan a specific project
shieldscan scan /path/to/project

# Only show high and critical issues
shieldscan scan . --severity high

# Exclude test directories
shieldscan scan . --exclude tests/ --exclude vendor/

# JSON output (for scripting)
shieldscan scan . --format json

# SARIF output (for GitHub Code Scanning)
shieldscan scan . --format sarif > results.sarif

# Markdown output (for PR comments)
shieldscan scan . --format markdown

# Show version
shieldscan version
```

## Output Formats

| Format | Flag | Use Case |
|--------|------|----------|
| Text | `--format text` (default) | Colored terminal output with severity badges |
| JSON | `--format json` | Structured data for scripts and integrations |
| SARIF | `--format sarif` | GitHub Code Scanning, VS Code SARIF Viewer |
| Markdown | `--format markdown` | PR comments, reports, documentation |

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | No critical or high severity issues found |
| 1 | Critical or high severity issues found |
| 2 | Invalid arguments or path not found |

This makes ShieldScan work as a CI gate -- your pipeline fails if serious issues are found.

## How It Works

ShieldScan uses pattern matching with false-positive suppression to find security issues:

1. **Walks your directory tree** (skips `node_modules`, `.git`, `__pycache__`, etc.)
2. **Applies 36 rules** with regex patterns, file-type filters, and negative patterns
3. **Suppresses false positives** (test files, example values, environment variable usage)
4. **Grades your code** A+ through F based on finding severity

No AI, no cloud, no API calls. Everything runs locally on your machine.

## Python API

```python
from shieldscan import SecurityScanner, scan_directory, scan_file

# Quick scan
findings = scan_directory("/path/to/project")
for f in findings:
    print(f"{f.severity.value}: {f.title} at {f.file}:{f.line}")

# With options
findings = scan_directory(
    "/path/to/project",
    exclude=["tests", "docs"],
    severity_filter="high",
)

# Scan a single file
findings = scan_file("app.py")

# Full control
scanner = SecurityScanner()
print(f"Loaded {scanner.rule_count} rules")
findings = scanner.scan_directory("/path/to/project", exclude=["tests"])
```

## Why ShieldScan?

- **Zero config** -- works out of the box on any Python, JavaScript, Go, Ruby, Java, or PHP project
- **Zero dependencies** -- pure Python standard library, nothing extra to install
- **Fast** -- scans 1000+ files in under 5 seconds
- **CI-ready** -- SARIF output plugs directly into GitHub Code Scanning
- **CWE-mapped** -- every finding links to its CWE identifier
- **Low false positives** -- negative patterns suppress common false matches
- **Free and open source** -- MIT license, use it anywhere

## Requirements

- Python 3.9 or later
- No external packages required

## Contributing

Issues and pull requests welcome at [github.com/shieldscan/shieldscan](https://github.com/shieldscan/shieldscan).

## Pro Features

Need more? [ShieldScan Pro](https://shieldscan.io) adds:

- Live website scanning (SSL, headers, OWASP Top 10)
- Compliance reports (SOC 2, PCI DSS, HIPAA)
- AI-powered remediation suggestions
- Team dashboard and trend tracking

---

Made by the ShieldScan team | [shieldscan.io](https://shieldscan.io)
