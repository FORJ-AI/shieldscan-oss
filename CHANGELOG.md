# Changelog

## 0.1.0 (2026-04-12)

### Added
- Initial release
- 40 security rules across 7 categories (Secrets, Injection, XSS, Config, Dependencies, Crypto, Auth)
- CLI with text, JSON, SARIF, and Markdown output formats
- Colored terminal output with severity badges and letter grading
- SARIF 2.1.0 output for GitHub Code Scanning integration
- Markdown output for PR comments
- Severity filtering (`--severity high`)
- Directory exclusion (`--exclude tests/`)
- GitHub Actions workflow template
- Zero external dependencies — pure Python stdlib
- Python 3.9+ support
