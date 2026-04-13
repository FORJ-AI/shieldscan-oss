"""
ShieldScan Code Security Scanner
Standalone scanner that checks source files for common security vulnerabilities.
Works without any external infrastructure -- just point it at a directory.

36 rules across 6 categories: Secrets, Injection, XSS, Config, Dependencies, Crypto.
Zero external dependencies -- pure Python stdlib.
"""

import os
import re
from dataclasses import dataclass, field, asdict
from enum import Enum
from pathlib import Path
from typing import Optional, List, Dict, Any


# ---------------------------------------------------------------------------
# Severity enum
# ---------------------------------------------------------------------------
class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def sort_order(self) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3}[self.value]


# ---------------------------------------------------------------------------
# Finding dataclass
# ---------------------------------------------------------------------------
@dataclass
class Finding:
    file: str
    line: int
    severity: Severity
    title: str
    description: str
    cwe: str
    fix: str
    matched_text: str = ""
    rule_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


# ---------------------------------------------------------------------------
# Rule dataclass
# ---------------------------------------------------------------------------
@dataclass
class Rule:
    id: str
    title: str
    severity: Severity
    cwe: str
    description: str
    fix: str
    pattern: re.Pattern
    file_patterns: List[str] = field(default_factory=list)
    negative_patterns: List[re.Pattern] = field(default_factory=list)
    context_pattern: Optional[re.Pattern] = None


# ---------------------------------------------------------------------------
# Default directories and files to skip
# ---------------------------------------------------------------------------
DEFAULT_SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn",
    "node_modules", "vendor", "__pycache__", "venv", ".venv",
    "dist", "build", ".tox", ".eggs", "egg-info",
    ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "site-packages",
})

# Extensions we actually scan (source code + config)
SCANNABLE_EXTENSIONS = frozenset({
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php",
    ".c", ".cpp", ".cs", ".rs", ".swift", ".kt", ".scala",
    ".html", ".htm", ".xml",
    ".yml", ".yaml", ".toml", ".json", ".ini", ".cfg",
    ".sh", ".bash", ".zsh",
    ".env", ".env.production",
    ".txt",  # requirements.txt etc.
})


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------
class SecurityScanner:
    """Scans source code files for security vulnerabilities."""

    def __init__(self) -> None:
        self.rules = self._build_rules()

    @property
    def rule_count(self) -> int:
        return len(self.rules)

    # -------------------------------------------------------------------
    # Public API
    # -------------------------------------------------------------------
    def scan_directory(
        self,
        root: str,
        exclude: Optional[List[str]] = None,
        severity_filter: Optional[str] = None,
    ) -> List[Finding]:
        """Scan all source files in a directory tree.

        Args:
            root: Directory path to scan.
            exclude: List of directory names or relative paths to skip.
            severity_filter: Minimum severity to report ("critical", "high", "medium", "low").

        Returns:
            Sorted list of Finding objects (critical first).
        """
        root = os.path.abspath(root)
        exclude_set = set(exclude) if exclude else set()

        all_files = self._collect_files(root, exclude_set)
        findings: List[Finding] = []
        for relpath in all_files:
            fullpath = os.path.join(root, relpath)
            file_findings = self.scan_file(fullpath, relpath)
            findings.extend(file_findings)

        # Apply severity filter
        if severity_filter:
            min_order = Severity(severity_filter.lower()).sort_order
            findings = [f for f in findings if f.severity.sort_order <= min_order]

        findings.sort(key=lambda f: (f.severity.sort_order, f.file, f.line))
        return findings

    def scan_file(self, filepath: str, display_path: str = "") -> List[Finding]:
        """Scan a single file. Returns list of findings."""
        display_path = display_path or filepath
        findings: List[Finding] = []

        # Check filename-level rules first
        findings.extend(self._check_filename_rules(filepath, display_path))

        # Read file content
        try:
            with open(filepath, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except (OSError, UnicodeDecodeError):
            return findings

        ext = Path(filepath).suffix.lower()
        basename = os.path.basename(filepath).lower()

        for rule in self.rules:
            # Check file extension filter
            if rule.file_patterns and not self._matches_file(ext, basename, rule.file_patterns):
                continue

            for i, line_text in enumerate(lines, start=1):
                stripped = line_text.strip()

                # Skip comments (simple heuristic)
                if self._is_comment(stripped, ext):
                    continue

                match = rule.pattern.search(line_text)
                if not match:
                    continue

                # Check negative patterns (false-positive suppression)
                suppressed = False
                for neg in rule.negative_patterns:
                    if neg.search(line_text):
                        suppressed = True
                        break
                if suppressed:
                    continue

                # Check context pattern (multi-line)
                if rule.context_pattern:
                    start = max(0, i - 3)
                    end = min(len(lines), i + 3)
                    context = "".join(lines[start:end])
                    if not rule.context_pattern.search(context):
                        continue

                findings.append(Finding(
                    file=display_path,
                    line=i,
                    severity=rule.severity,
                    title=rule.title,
                    description=rule.description,
                    cwe=rule.cwe,
                    fix=rule.fix,
                    matched_text=stripped[:120],
                    rule_id=rule.id,
                ))

        # Deduplicate: same rule + same file + same line
        seen: set = set()
        deduped: List[Finding] = []
        for f in findings:
            key = (f.rule_id, f.file, f.line)
            if key not in seen:
                seen.add(key)
                deduped.append(f)

        return deduped

    # -------------------------------------------------------------------
    # File collection
    # -------------------------------------------------------------------
    def _collect_files(self, root: str, exclude: set) -> List[str]:
        """Walk directory tree and collect scannable files."""
        all_files: List[str] = []
        for dirpath, dirs, filenames in os.walk(root):
            # Prune skip directories in-place
            dirs[:] = [
                d for d in dirs
                if d not in DEFAULT_SKIP_DIRS
                and not d.startswith(".")
                and d not in exclude
            ]

            # Also check if the relative dir path matches an exclude pattern
            rel_dir = os.path.relpath(dirpath, root)
            if any(rel_dir == ex or rel_dir.startswith(ex + os.sep) for ex in exclude):
                dirs.clear()
                continue

            for fname in filenames:
                ext = Path(fname).suffix.lower()
                basename = fname.lower()

                # Include files with scannable extensions or special filenames
                if ext in SCANNABLE_EXTENSIONS or basename in (
                    ".env", ".env.production", ".env.staging",
                    "dockerfile", "docker-compose.yml", "docker-compose.yaml",
                    "makefile", "gemfile", "pipfile",
                    "package.json", "requirements.txt", "pyproject.toml",
                ):
                    relpath = os.path.relpath(os.path.join(dirpath, fname), root)
                    # Skip very large files (likely generated / vendored)
                    fullpath = os.path.join(dirpath, fname)
                    try:
                        if os.path.getsize(fullpath) > 500 * 1024:  # 500 KB
                            continue
                    except OSError:
                        continue
                    all_files.append(relpath)

        return all_files

    # -------------------------------------------------------------------
    # Filename-level checks
    # -------------------------------------------------------------------
    def _check_filename_rules(self, filepath: str, display_path: str) -> List[Finding]:
        findings: List[Finding] = []
        basename = os.path.basename(filepath).lower()

        # .env files being committed
        if basename == ".env" or (
            basename.startswith(".env.")
            and basename not in (".env.example", ".env.template", ".env.sample")
        ):
            findings.append(Finding(
                file=display_path,
                line=0,
                severity=Severity.CRITICAL,
                title="Environment File Committed",
                description="A .env file with potential secrets is being committed to the repository.",
                cwe="CWE-312",
                fix="Add .env to .gitignore and use .env.example for templates.",
                rule_id="ENV_FILE_COMMITTED",
            ))

        # Private key files
        if basename in ("id_rsa", "id_ed25519", "id_ecdsa") or basename.endswith(".pem"):
            try:
                with open(filepath, "r", errors="replace") as f:
                    head = f.read(100)
                if "PRIVATE KEY" in head:
                    findings.append(Finding(
                        file=display_path,
                        line=1,
                        severity=Severity.CRITICAL,
                        title="Private Key File Committed",
                        description="A private key file is being committed to the repository.",
                        cwe="CWE-321",
                        fix="Remove the key file and add it to .gitignore. Rotate the compromised key.",
                        rule_id="PRIVATE_KEY_FILE",
                    ))
            except OSError:
                pass

        return findings

    # -------------------------------------------------------------------
    # Helper: file matching
    # -------------------------------------------------------------------
    @staticmethod
    def _matches_file(ext: str, basename: str, patterns: List[str]) -> bool:
        for p in patterns:
            if p.startswith(".") and ext == p:
                return True
            if p == basename:
                return True
            if p == "*":
                return True
        return False

    # -------------------------------------------------------------------
    # Helper: comment detection
    # -------------------------------------------------------------------
    @staticmethod
    def _is_comment(stripped: str, ext: str) -> bool:
        if ext in (".py", ".rb", ".sh", ".bash", ".yml", ".yaml", ".toml"):
            return stripped.startswith("#")
        if ext in (
            ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".c", ".cpp",
            ".cs", ".rs", ".swift", ".kt", ".scala", ".php",
        ):
            return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
        return False

    # -------------------------------------------------------------------
    # Rule definitions — 36 rules across 6 categories
    # -------------------------------------------------------------------
    def _build_rules(self) -> List[Rule]:
        rules: List[Rule] = []

        # ============================================================
        # SECRETS & CREDENTIALS (10 rules)
        # ============================================================
        rules.append(Rule(
            id="AWS_KEY",
            title="AWS Access Key Detected",
            severity=Severity.CRITICAL,
            cwe="CWE-798",
            description="Found what appears to be a hardcoded AWS access key.",
            fix="Move to environment variables: `os.getenv('AWS_ACCESS_KEY_ID')`",
            pattern=re.compile(r"""(?:"|')?(AKIA[0-9A-Z]{16})(?:"|')?"""),
            negative_patterns=[
                re.compile(r"example|placeholder|dummy|test|fake|xxxx", re.I),
            ],
        ))

        rules.append(Rule(
            id="AWS_SECRET",
            title="AWS Secret Key Detected",
            severity=Severity.CRITICAL,
            cwe="CWE-798",
            description="Found what appears to be a hardcoded AWS secret access key.",
            fix="Move to environment variables: `os.getenv('AWS_SECRET_ACCESS_KEY')`",
            pattern=re.compile(
                r"""(?:aws_secret_access_key|aws_secret|secret_key)\s*[=:]\s*(?:"|')?([A-Za-z0-9/+=]{40})(?:"|')?""",
                re.I,
            ),
            negative_patterns=[
                re.compile(r"example|placeholder|dummy|test|fake|xxxx|<your", re.I),
            ],
        ))

        rules.append(Rule(
            id="GENERIC_API_KEY",
            title="Hardcoded API Key / Token",
            severity=Severity.HIGH,
            cwe="CWE-798",
            description="Found a potential hardcoded API key or token assigned to a variable.",
            fix="Move secrets to environment variables and load via `os.getenv()` or a secrets manager.",
            pattern=re.compile(
                r"""(?:api_key|apikey|api_secret|api_token|auth_token|access_token|secret_key|private_key|client_secret)\s*[=:]\s*(?:"|')([a-zA-Z0-9_\-]{20,})(?:"|')""",
                re.I,
            ),
            negative_patterns=[
                re.compile(r"os\.(?:getenv|environ)|process\.env|ENV\[|getenv\(|example|placeholder|dummy|test_|fake|xxxx|<your|\{\{|\$\{", re.I),
            ],
        ))

        rules.append(Rule(
            id="GENERIC_PASSWORD",
            title="Hardcoded Password",
            severity=Severity.HIGH,
            cwe="CWE-798",
            description="Found a potential hardcoded password.",
            fix="Load passwords from environment variables or a vault.",
            pattern=re.compile(
                r"""(?:password|passwd|pwd)\s*[=:]\s*(?:"|')([^"']{8,})(?:"|')""",
                re.I,
            ),
            negative_patterns=[
                re.compile(r"os\.(?:getenv|environ)|process\.env|ENV\[|getenv\(|example|placeholder|dummy|test|fake|xxxx|<your|\{\{|\$\{|input|prompt|argv|args|argparse|click\.|getpass|None|True|False", re.I),
            ],
        ))

        rules.append(Rule(
            id="JWT_TOKEN",
            title="Hardcoded JWT Token",
            severity=Severity.HIGH,
            cwe="CWE-798",
            description="Found what appears to be a hardcoded JWT token.",
            fix="Never hardcode tokens. Use runtime auth flows to obtain tokens.",
            pattern=re.compile(r"""(?:"|')eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+(?:"|')"""),
            negative_patterns=[
                re.compile(r"example|test|mock|fake|placeholder", re.I),
            ],
        ))

        rules.append(Rule(
            id="PRIVATE_KEY_INLINE",
            title="Private Key in Source Code",
            severity=Severity.CRITICAL,
            cwe="CWE-321",
            description="A private key (RSA, EC, PGP, SSH) is embedded directly in source code.",
            fix="Store private keys in files outside the repo or use a secrets manager.",
            pattern=re.compile(r"-----BEGIN\s+(?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        ))

        rules.append(Rule(
            id="GITHUB_TOKEN",
            title="GitHub Token Detected",
            severity=Severity.CRITICAL,
            cwe="CWE-798",
            description="Found a hardcoded GitHub personal access token or app token.",
            fix="Use `GITHUB_TOKEN` env var or GitHub App installation tokens.",
            pattern=re.compile(r"""(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}"""),
            negative_patterns=[
                re.compile(r"example|placeholder|dummy|fake|test|xxxx", re.I),
            ],
        ))

        rules.append(Rule(
            id="SLACK_TOKEN",
            title="Slack Token Detected",
            severity=Severity.HIGH,
            cwe="CWE-798",
            description="Found a hardcoded Slack token.",
            fix="Use environment variables for Slack tokens.",
            pattern=re.compile(r"""xox[bporas]-[0-9]{10,}-[a-zA-Z0-9-]+"""),
        ))

        rules.append(Rule(
            id="STRIPE_KEY",
            title="Stripe Secret Key Detected",
            severity=Severity.CRITICAL,
            cwe="CWE-798",
            description="Found a hardcoded Stripe secret key. This grants full access to your Stripe account.",
            fix="Use environment variables: `os.getenv('STRIPE_SECRET_KEY')`",
            pattern=re.compile(r"""(?:sk_live|rk_live)_[a-zA-Z0-9]{20,}"""),
        ))

        rules.append(Rule(
            id="GOOGLE_API_KEY",
            title="Google API Key Detected",
            severity=Severity.HIGH,
            cwe="CWE-798",
            description="Found a potential Google API key.",
            fix="Use environment variables and restrict the key in Google Cloud Console.",
            pattern=re.compile(r"""AIza[0-9A-Za-z_-]{35}"""),
            negative_patterns=[
                re.compile(r"example|placeholder|dummy|test|fake", re.I),
            ],
        ))

        # ============================================================
        # INJECTION (8 rules)
        # ============================================================
        rules.append(Rule(
            id="SQL_FSTRING",
            title="SQL Injection -- f-string / format() in Query",
            severity=Severity.HIGH,
            cwe="CWE-89",
            description="SQL query built with f-string or .format() interpolation, allowing injection.",
            fix="Use parameterized queries: `cursor.execute('SELECT * FROM t WHERE id = %s', (user_id,))`",
            pattern=re.compile(
                r"""(?:execute|query|raw|cursor\.execute)\s*\(\s*f["\']|\.format\s*\(.*\)\s*\)""",
                re.I,
            ),
            file_patterns=[".py", ".rb", ".php", ".java", ".js", ".ts"],
        ))

        rules.append(Rule(
            id="SQL_CONCAT",
            title="SQL Injection -- String Concatenation in Query",
            severity=Severity.HIGH,
            cwe="CWE-89",
            description="SQL query built via string concatenation, which is vulnerable to injection.",
            fix="Use parameterized queries instead of string concatenation.",
            pattern=re.compile(
                r"""(?:SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER)\s+.*["']\s*\+\s*\w+""",
                re.I,
            ),
            file_patterns=[".py", ".rb", ".php", ".java", ".js", ".ts"],
            negative_patterns=[
                re.compile(r"test_|_test\.py|spec\.rb|\.test\.|mock|fixture", re.I),
            ],
        ))

        rules.append(Rule(
            id="XSS_INNERHTML",
            title="Potential XSS -- innerHTML Assignment",
            severity=Severity.MEDIUM,
            cwe="CWE-79",
            description="Direct innerHTML assignment can execute injected scripts.",
            fix="Use `textContent` for plain text, or sanitize HTML with DOMPurify.",
            pattern=re.compile(r"""\.innerHTML\s*=\s*(?!['"]<(?:br|hr|p)\s*/?>['"])"""),
            file_patterns=[".js", ".ts", ".jsx", ".tsx", ".html", ".htm"],
        ))

        rules.append(Rule(
            id="XSS_DANGEROUSLY",
            title="Potential XSS -- dangerouslySetInnerHTML",
            severity=Severity.MEDIUM,
            cwe="CWE-79",
            description="dangerouslySetInnerHTML bypasses React's XSS protections.",
            fix="Avoid if possible. If required, sanitize input with DOMPurify first.",
            pattern=re.compile(r"""dangerouslySetInnerHTML"""),
            file_patterns=[".js", ".ts", ".jsx", ".tsx"],
        ))

        rules.append(Rule(
            id="XSS_DOC_WRITE",
            title="Potential XSS -- document.write()",
            severity=Severity.MEDIUM,
            cwe="CWE-79",
            description="document.write() can inject unsanitized content into the DOM.",
            fix="Use DOM APIs (createElement, appendChild) instead.",
            pattern=re.compile(r"""document\.write\s*\("""),
            file_patterns=[".js", ".ts", ".jsx", ".tsx", ".html", ".htm"],
        ))

        rules.append(Rule(
            id="CMD_INJECTION_PY",
            title="Command Injection Risk -- os.system / subprocess with shell",
            severity=Severity.HIGH,
            cwe="CWE-78",
            description="Using os.system() or subprocess with shell=True can allow command injection.",
            fix="Use subprocess.run() with a list of arguments (shell=False).",
            pattern=re.compile(
                r"""(?:os\.system\s*\(|os\.popen\s*\(|subprocess\.(?:call|run|Popen)\s*\(.*shell\s*=\s*True)""",
            ),
            file_patterns=[".py"],
            negative_patterns=[
                re.compile(r"#\s*nosec|#\s*noqa|test_|_test\.py|conftest", re.I),
            ],
        ))

        rules.append(Rule(
            id="CMD_INJECTION_EVAL",
            title="Code Injection -- eval() / exec()",
            severity=Severity.HIGH,
            cwe="CWE-95",
            description="eval() and exec() execute arbitrary code, which is dangerous with user input.",
            fix="Avoid eval/exec. Use ast.literal_eval() for safe expression parsing.",
            pattern=re.compile(r"""\b(?:eval|exec)\s*\("""),
            file_patterns=[".py", ".js", ".ts", ".rb", ".php"],
            negative_patterns=[
                re.compile(r"ast\.literal_eval|json\.loads|test_|_test\.|spec\.", re.I),
            ],
        ))

        rules.append(Rule(
            id="SSRF_USER_URL",
            title="Potential SSRF -- User Input in URL Fetch",
            severity=Severity.HIGH,
            cwe="CWE-918",
            description="User-controlled input appears to be used in a URL fetch operation.",
            fix="Validate and allowlist URLs. Block internal IPs (127.0.0.0/8, 10.0.0.0/8, etc.).",
            pattern=re.compile(
                r"""(?:requests\.(?:get|post|put|delete|patch|head)\s*\(\s*(?:f["\']|[a-z_]+\s*\+|.*\.format)|httpx\.(?:get|post|put|delete|patch|head)\s*\(\s*(?:f["\']|[a-z_]+\s*\+|.*\.format)|urllib\.request\.urlopen\s*\(\s*(?:f["\']|[a-z_]+))""",
                re.I,
            ),
            file_patterns=[".py"],
        ))

        # ============================================================
        # SSRF (JS) — 1 rule
        # ============================================================
        rules.append(Rule(
            id="SSRF_FETCH_JS",
            title="Potential SSRF -- User Input in fetch()",
            severity=Severity.MEDIUM,
            cwe="CWE-918",
            description="User-controlled input may flow into a fetch() call.",
            fix="Validate and allowlist URLs before fetching.",
            pattern=re.compile(
                r"""fetch\s*\(\s*(?:`\$\{|[a-z_]+\s*\+)""",
                re.I,
            ),
            file_patterns=[".js", ".ts", ".jsx", ".tsx"],
        ))

        # ============================================================
        # DESERIALIZATION (2 rules)
        # ============================================================
        rules.append(Rule(
            id="DESER_PICKLE",
            title="Insecure Deserialization -- pickle.loads()",
            severity=Severity.HIGH,
            cwe="CWE-502",
            description="pickle.loads() can execute arbitrary code during deserialization.",
            fix="Avoid pickle with untrusted data. Use JSON or a safe serialization format.",
            pattern=re.compile(r"""pickle\.(?:loads?|Unpickler)\s*\("""),
            file_patterns=[".py"],
        ))

        rules.append(Rule(
            id="DESER_YAML",
            title="Insecure Deserialization -- yaml.load() without SafeLoader",
            severity=Severity.MEDIUM,
            cwe="CWE-502",
            description="yaml.load() without Loader=SafeLoader can execute arbitrary Python objects.",
            fix="Use `yaml.safe_load()` or `yaml.load(data, Loader=yaml.SafeLoader)`.",
            pattern=re.compile(r"""yaml\.load\s*\([^)]*\)"""),
            file_patterns=[".py"],
            negative_patterns=[
                re.compile(r"SafeLoader|safe_load|Loader\s*=\s*yaml\.SafeLoader|CSafeLoader", re.I),
            ],
        ))

        # ============================================================
        # CONFIG / DEBUG (6 rules)
        # ============================================================
        rules.append(Rule(
            id="DEBUG_DJANGO",
            title="Debug Mode Enabled (Django)",
            severity=Severity.MEDIUM,
            cwe="CWE-215",
            description="Django DEBUG=True exposes stack traces and internal data in production.",
            fix="Set `DEBUG = False` in production and use environment variables.",
            pattern=re.compile(r"""^\s*DEBUG\s*=\s*True"""),
            file_patterns=["settings.py", ".py"],
            negative_patterns=[
                re.compile(r"test|dev|local|development|_test", re.I),
            ],
        ))

        rules.append(Rule(
            id="DEBUG_FLASK",
            title="Debug Mode Enabled (Flask)",
            severity=Severity.MEDIUM,
            cwe="CWE-215",
            description="Flask debug mode enables the interactive debugger in production.",
            fix="Set `debug=False` and use environment variables for configuration.",
            pattern=re.compile(r"""app\.run\s*\(.*debug\s*=\s*True"""),
            file_patterns=[".py"],
        ))

        rules.append(Rule(
            id="DEBUG_NODE",
            title="Debug / Verbose Logging in Production",
            severity=Severity.LOW,
            cwe="CWE-215",
            description="NODE_ENV is not set to 'production', which may enable debug features.",
            fix="Ensure NODE_ENV=production in production deployments.",
            pattern=re.compile(r"""NODE_ENV\s*[=:]\s*(?:"|')?(?:development|dev|test)(?:"|')?"""),
            file_patterns=[".env", ".env.production", ".yml", ".yaml", "docker-compose.yml"],
        ))

        rules.append(Rule(
            id="CORS_WILDCARD",
            title="Overly Permissive CORS -- Wildcard Origin",
            severity=Severity.MEDIUM,
            cwe="CWE-346",
            description="Access-Control-Allow-Origin set to * allows any site to make requests.",
            fix="Restrict to specific trusted origins.",
            pattern=re.compile(
                r"""(?:Access-Control-Allow-Origin|allow_origins|cors_origins|allowedOrigins)\s*[=:]\s*(?:"|')?\*(?:"|')?""",
                re.I,
            ),
        ))

        rules.append(Rule(
            id="DISABLE_SSL_VERIFY",
            title="SSL Certificate Verification Disabled",
            severity=Severity.HIGH,
            cwe="CWE-295",
            description="SSL/TLS certificate verification is disabled, enabling MITM attacks.",
            fix="Always verify certificates. Remove `verify=False` / `rejectUnauthorized: false`.",
            pattern=re.compile(
                r"""verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|CURLOPT_SSL_VERIFYPEER\s*.*false""",
                re.I,
            ),
            negative_patterns=[
                re.compile(r"test_|_test\.|conftest|mock|spec\.", re.I),
            ],
        ))

        rules.append(Rule(
            id="HARDCODED_LOCALHOST_PROD",
            title="Localhost URL in Non-Dev File",
            severity=Severity.LOW,
            cwe="CWE-547",
            description="A localhost/127.0.0.1 URL was found, which may cause issues in production.",
            fix="Use environment variables for service URLs.",
            pattern=re.compile(
                r"""(?:https?://(?:localhost|127\.0\.0\.1):\d+)""",
            ),
            file_patterns=[".env.production", "docker-compose.yml", "docker-compose.prod.yml"],
        ))

        # ============================================================
        # DEPENDENCIES (5 rules)
        # ============================================================
        rules.append(Rule(
            id="DEP_LODASH_OLD",
            title="Vulnerable Dependency -- lodash < 4.17.21",
            severity=Severity.MEDIUM,
            cwe="CWE-1395",
            description="lodash versions before 4.17.21 have prototype pollution vulnerabilities.",
            fix="Upgrade to lodash@^4.17.21 or later.",
            pattern=re.compile(r""""lodash"\s*:\s*"[~^]?[0-3]\.|"lodash"\s*:\s*"[~^]?4\.(?:0|1[0-6]|17\.(?:1\d|20))\b"""),
            file_patterns=["package.json"],
        ))

        rules.append(Rule(
            id="DEP_AXIOS_OLD",
            title="Vulnerable Dependency -- axios < 1.6.0",
            severity=Severity.MEDIUM,
            cwe="CWE-1395",
            description="axios versions before 1.6.0 have SSRF and cookie exposure vulnerabilities.",
            fix="Upgrade to axios@^1.6.0 or later.",
            pattern=re.compile(r""""axios"\s*:\s*"[~^]?0\.|"axios"\s*:\s*"[~^]?1\.[0-5]\."""),
            file_patterns=["package.json"],
        ))

        rules.append(Rule(
            id="DEP_JSONWEBTOKEN_OLD",
            title="Vulnerable Dependency -- jsonwebtoken < 9.0.0",
            severity=Severity.HIGH,
            cwe="CWE-1395",
            description="jsonwebtoken < 9.0.0 has algorithm confusion and key injection vulnerabilities.",
            fix="Upgrade to jsonwebtoken@^9.0.0 or later.",
            pattern=re.compile(r""""jsonwebtoken"\s*:\s*"[~^]?[0-8]\."""),
            file_patterns=["package.json"],
        ))

        rules.append(Rule(
            id="DEP_DJANGO_OLD",
            title="Vulnerable Dependency -- Django < 4.2",
            severity=Severity.HIGH,
            cwe="CWE-1395",
            description="Django versions before 4.2 have multiple known CVEs.",
            fix="Upgrade to Django>=4.2 (LTS) or later.",
            pattern=re.compile(r"""[Dd]jango\s*[=<>!~]+\s*[0-3]\.|[Dd]jango\s*==\s*4\.[01]\."""),
            file_patterns=["requirements.txt", "Pipfile", "pyproject.toml"],
        ))

        rules.append(Rule(
            id="DEP_FLASK_OLD",
            title="Vulnerable Dependency -- Flask < 2.3.0",
            severity=Severity.MEDIUM,
            cwe="CWE-1395",
            description="Flask versions before 2.3.0 have security fixes you may be missing.",
            fix="Upgrade to Flask>=2.3.0 or later.",
            pattern=re.compile(r"""[Ff]lask\s*==\s*[01]\.|[Ff]lask\s*==\s*2\.[0-2]\."""),
            file_patterns=["requirements.txt", "Pipfile", "pyproject.toml"],
        ))

        rules.append(Rule(
            id="DEP_REQUESTS_OLD",
            title="Vulnerable Dependency -- requests < 2.31.0",
            severity=Severity.MEDIUM,
            cwe="CWE-1395",
            description="requests < 2.31.0 has a Proxy-Authorization header leak vulnerability.",
            fix="Upgrade to requests>=2.31.0.",
            pattern=re.compile(r"""requests\s*==\s*2\.(?:[0-2]\d|30)\."""),
            file_patterns=["requirements.txt", "Pipfile", "pyproject.toml"],
        ))

        # ============================================================
        # CRYPTO (4 rules — weak hashing + insecure random)
        # ============================================================
        rules.append(Rule(
            id="WEAK_CRYPTO",
            title="Weak Cryptographic Algorithm",
            severity=Severity.MEDIUM,
            cwe="CWE-327",
            description="Using MD5 or SHA1 for hashing is cryptographically weak.",
            fix="Use SHA-256 or stronger. For passwords, use bcrypt/argon2/scrypt.",
            pattern=re.compile(
                r"""(?:hashlib\.md5|hashlib\.sha1|MD5\.new|SHA\.new|createHash\s*\(\s*['"](?:md5|sha1)['"])""",
                re.I,
            ),
            negative_patterns=[
                re.compile(r"checksum|fingerprint|etag|cache_key|test_|hmac", re.I),
            ],
        ))

        rules.append(Rule(
            id="INSECURE_RANDOM",
            title="Insecure Random Number Generator",
            severity=Severity.MEDIUM,
            cwe="CWE-330",
            description="Using Math.random() or random.random() for security-sensitive operations is predictable.",
            fix="Use `secrets` module (Python) or `crypto.getRandomValues()` (JavaScript).",
            pattern=re.compile(
                r"""(?:Math\.random\s*\(\)|random\.random\s*\(\)|random\.randint\s*\()""",
            ),
            context_pattern=re.compile(r"token|password|secret|key|session|nonce|salt|csrf|otp", re.I),
        ))

        rules.append(Rule(
            id="WEAK_HASH_PASSWORD",
            title="Weak Password Hashing",
            severity=Severity.HIGH,
            cwe="CWE-916",
            description="Using MD5/SHA1/SHA256 directly for password hashing is vulnerable to brute force.",
            fix="Use bcrypt, argon2, or scrypt for password hashing.",
            pattern=re.compile(
                r"""(?:md5|sha1|sha256|sha512)\s*\(.*(?:password|passwd|pwd)""",
                re.I,
            ),
            file_patterns=[".py", ".js", ".ts", ".rb", ".php", ".java"],
        ))

        rules.append(Rule(
            id="HARDCODED_IV",
            title="Hardcoded Initialization Vector (IV)",
            severity=Severity.MEDIUM,
            cwe="CWE-329",
            description="Using a hardcoded IV for encryption defeats the purpose of the IV.",
            fix="Generate a random IV for each encryption operation.",
            pattern=re.compile(
                r"""(?:iv|initialization_vector|init_vector)\s*[=:]\s*(?:b?"|b?')[a-zA-Z0-9+/=]{8,}(?:"|')""",
                re.I,
            ),
            file_patterns=[".py", ".js", ".ts", ".java", ".go"],
        ))

        # ============================================================
        # AUTH (3 rules)
        # ============================================================
        rules.append(Rule(
            id="HARDCODED_IP",
            title="Hardcoded Internal IP Address",
            severity=Severity.LOW,
            cwe="CWE-547",
            description="Hardcoded internal IP address found, which may leak infrastructure details.",
            fix="Use configuration or environment variables for hostnames.",
            pattern=re.compile(
                r"""(?:"|')(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?:"|')""",
            ),
            negative_patterns=[
                re.compile(r"test|mock|example|localhost|0\.0\.0\.0|127\.0\.0\.", re.I),
            ],
        ))

        rules.append(Rule(
            id="TODO_SECURITY",
            title="Security TODO / FIXME / HACK",
            severity=Severity.LOW,
            cwe="CWE-546",
            description="A TODO/FIXME/HACK comment related to security was found.",
            fix="Address the security concern before merging.",
            pattern=re.compile(
                r"""(?:TODO|FIXME|HACK|XXX)\s*[:\-]?\s*.*(?:security|auth|password|token|secret|vuln|inject|xss|csrf|ssrf|sanitize)""",
                re.I,
            ),
        ))

        rules.append(Rule(
            id="WEAK_SESSION",
            title="Weak Session Configuration",
            severity=Severity.MEDIUM,
            cwe="CWE-614",
            description="Session cookies should be secure, httpOnly, and sameSite.",
            fix="Set `secure=True`, `httponly=True`, `samesite='Lax'` on session cookies.",
            pattern=re.compile(
                r"""(?:SESSION_COOKIE_SECURE\s*=\s*False|SESSION_COOKIE_HTTPONLY\s*=\s*False|cookie\s*:\s*\{[^}]*secure\s*:\s*false)""",
                re.I,
            ),
            file_patterns=[".py", ".js", ".ts"],
        ))

        return rules


# ---------------------------------------------------------------------------
# Convenience functions (public API)
# ---------------------------------------------------------------------------
def scan_directory(
    path: str,
    exclude: Optional[List[str]] = None,
    severity_filter: Optional[str] = None,
) -> List[Finding]:
    """Scan a directory for security issues. Convenience wrapper."""
    scanner = SecurityScanner()
    return scanner.scan_directory(path, exclude=exclude, severity_filter=severity_filter)


def scan_file(path: str) -> List[Finding]:
    """Scan a single file for security issues. Convenience wrapper."""
    scanner = SecurityScanner()
    return scanner.scan_file(path)
