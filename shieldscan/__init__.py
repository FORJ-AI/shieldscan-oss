"""
ShieldScan - Scan your code for security issues in 30 seconds.

Zero config. Zero dependencies. Just run it.
"""

__version__ = "0.1.0"
__description__ = "AI-powered security scanner for code reviews"

from shieldscan.scanner import SecurityScanner, Finding, Severity

__all__ = ["SecurityScanner", "Finding", "Severity", "__version__"]
