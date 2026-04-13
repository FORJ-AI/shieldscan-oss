"""
ShieldScan CLI
Usage:
    shieldscan scan .                    # Scan current directory
    shieldscan scan /path/to/project     # Scan specific path
    shieldscan scan . --format json      # JSON output
    shieldscan scan . --format sarif     # SARIF for GitHub Code Scanning
    shieldscan scan . --format markdown  # Markdown for PR comments
    shieldscan scan . --severity high    # Only high+ severity
    shieldscan scan . --exclude tests/   # Exclude directories
    shieldscan version                   # Show version
"""

import argparse
import os
import sys

from shieldscan import __version__
from shieldscan.scanner import SecurityScanner, Severity
from shieldscan.formatters import format_text, format_json, format_sarif, format_markdown


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shieldscan",
        description="Scan your code for security issues in 30 seconds.",
    )
    subparsers = parser.add_subparsers(dest="command")

    # --- scan ---
    scan_parser = subparsers.add_parser("scan", help="Scan a directory or file for security issues")
    scan_parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Directory or file to scan (default: current directory)",
    )
    scan_parser.add_argument(
        "--format", "-f",
        choices=["text", "json", "sarif", "markdown"],
        default="text",
        dest="output_format",
        help="Output format (default: text)",
    )
    scan_parser.add_argument(
        "--severity", "-s",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Minimum severity to report (e.g. --severity high shows only high and critical)",
    )
    scan_parser.add_argument(
        "--exclude", "-e",
        action="append",
        default=[],
        help="Directory to exclude (can be repeated: --exclude tests/ --exclude docs/)",
    )
    scan_parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )

    # --- version ---
    subparsers.add_parser("version", help="Show ShieldScan version")

    return parser


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()

    if args.command == "version" or (not args.command and ("--version" in sys.argv or "-V" in sys.argv)):
        print(f"ShieldScan v{__version__}")
        sys.exit(0)

    if args.command != "scan":
        parser.print_help()
        sys.exit(0)

    target = os.path.abspath(args.path)

    if not os.path.exists(target):
        print(f"Error: path '{args.path}' does not exist.", file=sys.stderr)
        sys.exit(2)

    scanner = SecurityScanner()

    # Handle --no-color by removing TTY detection
    if args.no_color:
        # Monkey-patch stdout to report non-tty
        sys.stdout.isatty = lambda: False  # type: ignore[attr-defined]

    # Clean up exclude paths (strip trailing slashes)
    excludes = [e.rstrip("/").rstrip(os.sep) for e in args.exclude]

    # Scan
    if os.path.isfile(target):
        findings = scanner.scan_file(target)
        file_count = 1
        if args.severity:
            min_order = Severity(args.severity).sort_order
            findings = [f for f in findings if f.severity.sort_order <= min_order]
        findings.sort(key=lambda f: (f.severity.sort_order, f.file, f.line))
    else:
        # Count files for the report
        file_count = 0
        all_files = scanner._collect_files(target, set(excludes))
        file_count = len(all_files)

        findings = scanner.scan_directory(target, exclude=excludes, severity_filter=args.severity)

    # Format output
    if args.output_format == "json":
        output = format_json(findings)
    elif args.output_format == "sarif":
        output = format_sarif(findings, version=__version__)
    elif args.output_format == "markdown":
        output = format_markdown(findings, file_count=file_count, version=__version__)
    else:
        output = format_text(findings, file_count=file_count, version=__version__)

    print(output)

    # Exit code: 1 if critical or high findings
    has_serious = any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in findings)
    sys.exit(1 if has_serious else 0)


if __name__ == "__main__":
    main()
