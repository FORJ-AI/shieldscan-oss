"""
ShieldScan Output Formatters
Supports text (colored terminal), JSON, SARIF 2.1.0, and Markdown output.
Zero external dependencies.
"""

import json
import sys
from typing import List, Dict, Any

from shieldscan.scanner import Finding, Severity


# ---------------------------------------------------------------------------
# Grading
# ---------------------------------------------------------------------------
def compute_grade(findings: List[Finding]) -> str:
    """Compute a letter grade based on findings."""
    if not findings:
        return "A+"

    critical = sum(1 for f in findings if f.severity == Severity.CRITICAL)
    high = sum(1 for f in findings if f.severity == Severity.HIGH)
    medium = sum(1 for f in findings if f.severity == Severity.MEDIUM)

    score = 100 - (critical * 25) - (high * 10) - (medium * 3)

    if score >= 95:
        return "A"
    elif score >= 85:
        return "B"
    elif score >= 70:
        return "C"
    elif score >= 50:
        return "D"
    else:
        return "F"


def severity_counts(findings: List[Finding]) -> Dict[str, int]:
    """Count findings by severity."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f.severity.value] += 1
    return counts


# ---------------------------------------------------------------------------
# Text formatter (colored terminal output)
# ---------------------------------------------------------------------------
def format_text(
    findings: List[Finding],
    file_count: int = 0,
    version: str = "0.1.0",
) -> str:
    """Format findings as colored terminal text."""
    lines: List[str] = []
    is_tty = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()

    # Colors (only if terminal)
    if is_tty:
        BOLD = "\033[1m"
        RED = "\033[91m"
        YELLOW = "\033[93m"
        ORANGE = "\033[33m"
        CYAN = "\033[36m"
        GREEN = "\033[92m"
        DIM = "\033[2m"
        RESET = "\033[0m"
    else:
        BOLD = RED = YELLOW = ORANGE = CYAN = GREEN = DIM = RESET = ""

    severity_badge = {
        "critical": f"{RED}CRITICAL{RESET}",
        "high": f"{YELLOW}HIGH{RESET}",
        "medium": f"{ORANGE}MEDIUM{RESET}",
        "low": f"{CYAN}LOW{RESET}",
    }

    severity_icon = {
        "critical": "!!",
        "high": "! ",
        "medium": "- ",
        "low": "  ",
    }

    lines.append("")
    lines.append(f"{BOLD}ShieldScan v{version}{RESET}")
    lines.append("")

    if file_count:
        lines.append(f"Scanned {file_count} files...")
        lines.append("")

    if not findings:
        lines.append(f"{GREEN}No security issues found.{RESET}")
        lines.append("")
        lines.append(f"{GREEN}Score: A+ (clean){RESET}")
        return "\n".join(lines)

    for f in findings:
        sev = f.severity.value
        badge = severity_badge.get(sev, sev.upper())
        icon = severity_icon.get(sev, "  ")

        lines.append(f"{icon}{badge}: {BOLD}{f.title}{RESET}")
        lines.append(f"   {f.file}:{f.line} {DIM}-- {f.matched_text[:80]}{RESET}")
        lines.append(f"   Fix: {f.fix}")
        lines.append("")

    # Summary
    counts = severity_counts(findings)
    grade = compute_grade(findings)
    total = len(findings)

    grade_color = GREEN if grade in ("A+", "A") else YELLOW if grade in ("B", "C") else RED

    lines.append(f"{BOLD}{'='*50}{RESET}")

    parts: List[str] = []
    if counts["critical"]:
        parts.append(f"{RED}{counts['critical']} critical{RESET}")
    if counts["high"]:
        parts.append(f"{YELLOW}{counts['high']} high{RESET}")
    if counts["medium"]:
        parts.append(f"{ORANGE}{counts['medium']} medium{RESET}")
    if counts["low"]:
        parts.append(f"{CYAN}{counts['low']} low{RESET}")

    lines.append(f"  {total} issue(s): {', '.join(parts)}")
    lines.append(f"  {grade_color}Score: {grade}{RESET}")
    lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# JSON formatter
# ---------------------------------------------------------------------------
def format_json(findings: List[Finding]) -> str:
    """Format findings as a JSON array."""
    data = {
        "findings": [f.to_dict() for f in findings],
        "summary": {
            "total": len(findings),
            "counts": severity_counts(findings),
            "grade": compute_grade(findings),
        },
    }
    return json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# SARIF 2.1.0 formatter (GitHub Code Scanning compatible)
# ---------------------------------------------------------------------------
def format_sarif(findings: List[Finding], version: str = "0.1.0") -> str:
    """Format findings as SARIF 2.1.0 JSON for GitHub Code Scanning."""

    severity_to_sarif = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
    }

    severity_to_security = {
        "critical": "9.5",
        "high": "7.5",
        "medium": "5.0",
        "low": "2.5",
    }

    # Build unique rules list
    seen_rules: Dict[str, int] = {}
    rule_defs: List[Dict[str, Any]] = []
    for f in findings:
        if f.rule_id not in seen_rules:
            seen_rules[f.rule_id] = len(rule_defs)
            rule_defs.append({
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "helpUri": f"https://cwe.mitre.org/data/definitions/{f.cwe.split('-')[1]}.html",
                "help": {
                    "text": f"{f.description}\n\nFix: {f.fix}",
                    "markdown": f"**{f.description}**\n\n**Fix:** {f.fix}",
                },
                "properties": {
                    "tags": ["security"],
                    "security-severity": severity_to_security.get(f.severity.value, "5.0"),
                },
            })

    results: List[Dict[str, Any]] = []
    for f in findings:
        result: Dict[str, Any] = {
            "ruleId": f.rule_id,
            "ruleIndex": seen_rules[f.rule_id],
            "level": severity_to_sarif.get(f.severity.value, "warning"),
            "message": {
                "text": f"{f.title}: {f.description} Fix: {f.fix}",
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f.file,
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {
                            "startLine": max(f.line, 1),
                            "startColumn": 1,
                        },
                    },
                }
            ],
        }
        if f.matched_text:
            result["fingerprints"] = {
                "matchedText": f.matched_text[:120],
            }
        results.append(result)

    sarif: Dict[str, Any] = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ShieldScan",
                        "version": version,
                        "informationUri": "https://github.com/shieldscan/shieldscan",
                        "rules": rule_defs,
                    },
                },
                "results": results,
            }
        ],
    }

    return json.dumps(sarif, indent=2)


# ---------------------------------------------------------------------------
# Markdown formatter (PR comment ready)
# ---------------------------------------------------------------------------
def format_markdown(
    findings: List[Finding],
    file_count: int = 0,
    version: str = "0.1.0",
) -> str:
    """Format findings as a branded Markdown report for PR comments."""
    lines: List[str] = []

    grade = compute_grade(findings)
    counts = severity_counts(findings)
    total = len(findings)

    grade_emoji = {
        "A+": "A+",
        "A": "A",
        "B": "B",
        "C": "C",
        "D": "D",
        "F": "F",
    }

    severity_icon = {
        "critical": "[CRITICAL]",
        "high": "[HIGH]",
        "medium": "[MEDIUM]",
        "low": "[LOW]",
    }

    lines.append("## ShieldScan Security Report")
    lines.append("")

    if file_count:
        lines.append(f"Scanned **{file_count}** files | Grade: **{grade_emoji.get(grade, grade)}** | {total} issue(s)")
    else:
        lines.append(f"Grade: **{grade_emoji.get(grade, grade)}** | {total} issue(s)")
    lines.append("")

    if not findings:
        lines.append("No security issues found. Clean scan.")
        lines.append("")
        lines.append("---")
        lines.append(f"*ShieldScan v{version}*")
        return "\n".join(lines)

    # Group by severity
    for sev_name in ("critical", "high", "medium", "low"):
        sev_findings = [f for f in findings if f.severity.value == sev_name]
        if not sev_findings:
            continue

        icon = severity_icon[sev_name]
        lines.append(f"### {icon} {sev_name.title()} ({len(sev_findings)})")
        lines.append("")

        for f in sev_findings:
            lines.append(f"- **{f.title}** — `{f.file}:{f.line}`")
            lines.append(f"  - {f.description}")
            lines.append(f"  - Fix: {f.fix}")
            if f.matched_text:
                safe_match = f.matched_text[:80].replace("`", "'")
                lines.append(f"  - `{safe_match}`")
            lines.append("")

    # Summary table
    lines.append("### Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for sev_name in ("critical", "high", "medium", "low"):
        if counts[sev_name]:
            lines.append(f"| {sev_name.title()} | {counts[sev_name]} |")
    lines.append("")

    lines.append("---")
    lines.append(f"*ShieldScan v{version}*")

    return "\n".join(lines)
