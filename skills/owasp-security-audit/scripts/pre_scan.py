from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import sys
from typing import Dict, Iterable, List, Optional, Pattern, Tuple

VALID_EDITIONS = ("all", "2025", "2021", "2017", "2013", "2010", "2007", "2004")

EXCLUDED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".next",
    ".nuxt",
    "vendor",
    "coverage",
}

MAX_FILE_BYTES = 1_048_576


@dataclass(frozen=True)
class ScanRule:
    rule_id: str
    title: str
    owasp_id: str
    owasp_editions: Dict[str, str]
    cwe_id: str
    severity_hint: str
    confidence: str
    extensions: Tuple[str, ...]
    pattern: Pattern[str]
    triage_note: str


@dataclass
class CandidateFinding:
    rule_id: str
    title: str
    owasp_id: str
    owasp_editions: Dict[str, str]
    cwe_id: str
    severity_hint: str
    confidence: str
    file: str
    line: int
    snippet: str
    triage_note: str
    selected_owasp_id: Optional[str] = None


RULES: Tuple[ScanRule, ...] = (
    ScanRule(
        rule_id="A01-SSRF-DYNAMIC-URL",
        title="Potential SSRF via user-controlled outbound request URL",
        owasp_id="A01:2025",
        owasp_editions={"2025": "A01:2025", "2021": "A10:2021"},
        cwe_id="CWE-918",
        severity_hint="High",
        confidence="Medium",
        extensions=(".ts", ".tsx", ".js", ".jsx", ".py", ".go"),
        pattern=re.compile(
            r"\b(?:fetch|axios\.(?:get|post|request)|requests\.(?:get|post|request)|http\.Get)\s*\(\s*"
            r"(?:req\.(?:query|body|params)\.[A-Za-z0-9_]+|request\.(?:args|form|json|GET|POST)\b[^)\n]*|r\.URL\.Query\(\)\.Get\([^)\n]*\))",
            re.MULTILINE,
        ),
        triage_note="Verify scheme allowlist, hostname validation, redirect handling, and private IP blocking.",
    ),
    ScanRule(
        rule_id="A01-OPEN-REDIRECT",
        title="Potential open redirect from request parameter",
        owasp_id="A01:2025",
        owasp_editions={
            "2025": "A01:2025",
            "2021": "A01:2021",
            "2017": "A5:2017",
            "2013": "A10:2013",
            "2010": "A10:2010",
        },
        cwe_id="CWE-601",
        severity_hint="Medium",
        confidence="Medium",
        extensions=(".ts", ".tsx", ".js", ".jsx", ".py", ".go", ".java"),
        pattern=re.compile(
            r"\b(?:res\.redirect|RedirectResponse|http\.Redirect|sendRedirect)\s*\([^)\n]*"
            r"(?:req\.(?:query|body|params)|request\.(?:args|GET|POST)|r\.URL\.Query\(\))",
            re.MULTILINE,
        ),
        triage_note="Verify redirect target is constrained to relative paths or an explicit domain allowlist.",
    ),
    ScanRule(
        rule_id="A02-CORS-WILDCARD-CREDS",
        title="Permissive CORS configuration with credentials enabled",
        owasp_id="A02:2025",
        owasp_editions={
            "2025": "A02:2025",
            "2021": "A05:2021",
            "2017": "A6:2017",
            "2013": "A5:2013",
            "2010": "A6:2010",
            "2004": "A10:2004",
        },
        cwe_id="CWE-942",
        severity_hint="High",
        confidence="High",
        extensions=(".ts", ".tsx", ".js", ".jsx", ".py", ".go", ".java"),
        pattern=re.compile(
            r"(?:origin\s*:\s*(?:true|['\"]\*['\"])[^\n}]{0,120}credentials\s*:\s*true"
            r"|allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\][^\n)]{0,120}allow_credentials\s*=\s*True)",
            re.MULTILINE | re.DOTALL,
        ),
        triage_note="Verify explicit origin allowlist is used whenever credentialed cross-origin requests are enabled.",
    ),
    ScanRule(
        rule_id="A02-DEBUG-ENABLED",
        title="Debug mode enabled in application configuration",
        owasp_id="A02:2025",
        owasp_editions={
            "2025": "A02:2025",
            "2021": "A05:2021",
            "2017": "A6:2017",
            "2013": "A5:2013",
            "2010": "A6:2010",
            "2007": "A6:2007",
            "2004": "A10:2004",
        },
        cwe_id="CWE-215",
        severity_hint="Medium",
        confidence="Medium",
        extensions=(".py", ".ts", ".js", ".yml", ".yaml"),
        pattern=re.compile(r"\b(?:app\.run\([^)\n]*debug\s*=\s*True|DEBUG\s*=\s*True)\b"),
        triage_note="Verify debug mode cannot be enabled in production environments.",
    ),
    ScanRule(
        rule_id="A02-XXE-UNSAFE-PARSER",
        title="XML parser instantiated without verified XXE hardening",
        owasp_id="A02:2025",
        owasp_editions={
            "2025": "A02:2025",
            "2021": "A05:2021",
            "2017": "A4:2017",
            "2013": "A5:2013",
        },
        cwe_id="CWE-611",
        severity_hint="High",
        confidence="Medium",
        extensions=(".java", ".py"),
        pattern=re.compile(
            r"(?:DocumentBuilderFactory\.newInstance\s*\(\)|SAXParserFactory\.newInstance\s*\(\)"
            r"|XMLParser\s*\([^)\n]*resolve_entities\s*=\s*True)"
        ),
        triage_note="Verify disallow-doctype-decl and external entity protections are configured on the parser.",
    ),
    ScanRule(
        rule_id="A04-TLS-VERIFY-DISABLED",
        title="TLS certificate verification disabled",
        owasp_id="A04:2025",
        owasp_editions={
            "2025": "A04:2025",
            "2021": "A02:2021",
            "2017": "A3:2017",
            "2013": "A6:2013",
            "2010": "A9:2010",
            "2007": "A9:2007",
        },
        cwe_id="CWE-295",
        severity_hint="High",
        confidence="High",
        extensions=(".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".java"),
        pattern=re.compile(
            r"(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false"
            r"|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?"
            r"|InsecureSkipVerify\s*:\s*true)"
        ),
        triage_note="Confirm TLS certificate validation is enabled for all non-local network calls.",
    ),
    ScanRule(
        rule_id="A04-WEAK-CRYPTO-ALGO",
        title="Weak or broken cryptographic hash or cipher algorithm",
        owasp_id="A04:2025",
        owasp_editions={
            "2025": "A04:2025",
            "2021": "A02:2021",
            "2017": "A3:2017",
            "2013": "A6:2013",
            "2010": "A7:2010",
            "2007": "A8:2007",
            "2004": "A8:2004",
        },
        cwe_id="CWE-327",
        severity_hint="High",
        confidence="Medium",
        extensions=(".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".java"),
        pattern=re.compile(
            r"(?:hashlib\.(?:md5|sha1)\s*\(|createHash\s*\(\s*['\"](?:md5|sha1)['\"]"
            r"|createCipheriv\s*\(\s*['\"][^'\"]*(?:ecb|des|rc4)[^'\"]*['\"]"
            r"|Cipher\.getInstance\s*\(\s*['\"][^'\"]*(?:ECB|DES|RC4)[^'\"]*['\"]"
            r"|MessageDigest\.getInstance\s*\(\s*['\"](?:MD5|SHA-?1)['\"])",
            re.IGNORECASE,
        ),
        triage_note="Check whether this primitive protects passwords, signatures, tokens, or sensitive data.",
    ),
    ScanRule(
        rule_id="A05-SQLI-INTERPOLATION",
        title="Potential SQL injection via dynamic string interpolation",
        owasp_id="A05:2025",
        owasp_editions={
            "2025": "A05:2025",
            "2021": "A03:2021",
            "2017": "A1:2017",
            "2013": "A1:2013",
            "2010": "A1:2010",
            "2007": "A2:2007",
            "2004": "A6:2004",
        },
        cwe_id="CWE-89",
        severity_hint="Critical",
        confidence="High",
        extensions=(".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".java"),
        pattern=re.compile(
            r"(?:(?:execute|query|executeQuery|raw|\$queryRawUnsafe)\s*\(\s*f['\"][^)\n]*(?:SELECT|INSERT|UPDATE|DELETE)[^)\n]*\{"
            r"|(?:execute|query|executeQuery|raw|\$queryRawUnsafe)\s*\(\s*`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{"
            r"|(?:execute|query|executeQuery)\s*\(\s*\"[^\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"]*\"\s*\+"
            r"|(?:execute|query|executeQuery)\s*\(\s*'[^']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^']*'\s*\+"
            r"|fmt\.Sprintf\s*\(\s*\"[^\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"]*%[sv])",
            re.IGNORECASE,
        ),
        triage_note="Trace interpolated expression to verify whether untrusted input reaches SQL without parameterization.",
    ),
    ScanRule(
        rule_id="A05-CMD-INJECTION",
        title="Potential OS command injection via shell execution",
        owasp_id="A05:2025",
        owasp_editions={
            "2025": "A05:2025",
            "2021": "A03:2021",
            "2017": "A1:2017",
            "2013": "A1:2013",
            "2010": "A1:2010",
            "2007": "A2:2007",
            "2004": "A6:2004",
        },
        cwe_id="CWE-78",
        severity_hint="Critical",
        confidence="High",
        extensions=(".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".java"),
        pattern=re.compile(
            r"(?:subprocess\.(?:run|Popen|call|check_output)\s*\([^)\n]*shell\s*=\s*True"
            r"|os\.system\s*\("
            r"|child_process\.(?:exec|execSync)\s*\("
            r"|\bexecSync\s*\("
            r"|Runtime\.getRuntime\(\)\.exec\s*\("
            r"|exec\.Command\s*\(\s*['\"](?:sh|bash|cmd)['\"])"
        ),
        triage_note="Verify whether user input reaches command arguments and replace shell execution with argument arrays.",
    ),
    ScanRule(
        rule_id="A05-CODE-EVAL",
        title="Dynamic code evaluation sink detected",
        owasp_id="A05:2025",
        owasp_editions={
            "2025": "A05:2025",
            "2021": "A03:2021",
            "2017": "A1:2017",
            "2013": "A1:2013",
            "2010": "A1:2010",
            "2007": "A3:2007",
            "2004": "A1:2004",
        },
        cwe_id="CWE-94",
        severity_hint="High",
        confidence="Medium",
        extensions=(".py", ".ts", ".tsx", ".js", ".jsx"),
        pattern=re.compile(r"(?:\beval\s*\(|\bnew\s+Function\s*\()"),
        triage_note="Verify whether untrusted data reaches eval or Function constructor.",
    ),
    ScanRule(
        rule_id="A05-XSS-UNSAFE-HTML",
        title="Potential Cross-Site Scripting via raw HTML sink",
        owasp_id="A05:2025",
        owasp_editions={
            "2025": "A05:2025",
            "2021": "A03:2021",
            "2017": "A7:2017",
            "2013": "A3:2013",
            "2010": "A2:2010",
            "2007": "A1:2007",
            "2004": "A4:2004",
        },
        cwe_id="CWE-79",
        severity_hint="High",
        confidence="Medium",
        extensions=(".ts", ".tsx", ".js", ".jsx", ".html", ".vue"),
        pattern=re.compile(r"(?:dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\(|v-html\s*=)"),
        triage_note="Verify HTML content is sanitized with DOMPurify or comes strictly from static trusted templates.",
    ),
    ScanRule(
        rule_id="A07-JWT-NO-VERIFY",
        title="JWT decoded without cryptographic signature verification",
        owasp_id="A07:2025",
        owasp_editions={
            "2025": "A07:2025",
            "2021": "A07:2021",
            "2017": "A2:2017",
            "2013": "A2:2013",
            "2010": "A3:2010",
            "2007": "A7:2007",
            "2004": "A3:2004",
        },
        cwe_id="CWE-347",
        severity_hint="Critical",
        confidence="High",
        extensions=(".py", ".ts", ".tsx", ".js", ".jsx", ".java"),
        pattern=re.compile(
            r"(?:jwt\.decode\s*\([^)\n]*verify_signature['\"]?\s*:\s*False"
            r"|\bjwt\.decode\s*\("
            r"|parseClaimsJwt\s*\()"
        ),
        triage_note="Verify token signature and pinned algorithm are checked via jwt.verify or parseClaimsJws.",
    ),
    ScanRule(
        rule_id="A07-HARDCODED-SECRET",
        title="Potential hardcoded secret, API key, or fallback signing key",
        owasp_id="A07:2025",
        owasp_editions={
            "2025": "A07:2025",
            "2021": "A07:2021",
            "2017": "A2:2017",
            "2013": "A2:2013",
            "2010": "A3:2010",
            "2007": "A7:2007",
            "2004": "A3:2004",
        },
        cwe_id="CWE-798",
        severity_hint="High",
        confidence="Medium",
        extensions=(".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".java", ".yml", ".yaml"),
        pattern=re.compile(
            r"\b(?:JWT_SECRET|API_KEY|SECRET_KEY|DB_PASSWORD|PRIVATE_KEY|AUTH_SECRET)\s*(?::=|=|:|\|\|)\s*['\"][A-Za-z0-9_\-]{12,}['\"]"
        ),
        triage_note="Confirm secret is loaded from a secret manager or environment variable with no production default.",
    ),
    ScanRule(
        rule_id="A08-INSECURE-DESERIALIZATION",
        title="Insecure deserialization of potentially untrusted data",
        owasp_id="A08:2025",
        owasp_editions={"2025": "A08:2025", "2021": "A08:2021", "2017": "A8:2017"},
        cwe_id="CWE-502",
        severity_hint="Critical",
        confidence="High",
        extensions=(".py", ".java", ".ts", ".js"),
        pattern=re.compile(
            r"(?:pickle\.(?:loads|load)\s*\("
            r"|yaml\.(?:unsafe_load|load)\s*\((?![^)\n]*SafeLoader)"
            r"|ObjectInputStream\s*\("
            r"|enableDefaultTyping\s*\()"
        ),
        triage_note="Verify whether untrusted bytes reach this deserializer; prefer JSON or safe loaders.",
    ),
    ScanRule(
        rule_id="A09-SENSITIVE-LOG",
        title="Potential logging of sensitive credentials or tokens",
        owasp_id="A09:2025",
        owasp_editions={"2025": "A09:2025", "2021": "A09:2021", "2017": "A10:2017"},
        cwe_id="CWE-532",
        severity_hint="Medium",
        confidence="Medium",
        extensions=(".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".java"),
        pattern=re.compile(
            r"\b(?:console\.log|logger\.(?:info|debug|warn|error)|log\.(?:Printf|Println|info|debug)|logging\.(?:info|debug|warning|error))\s*\([^\n)]*"
            r"(?:password|passwd|api_token|apiKey|authorization|secret|cvv|private_key)",
            re.IGNORECASE,
        ),
        triage_note="Verify sensitive fields are redacted before log emission.",
    ),
    ScanRule(
        rule_id="A10-SWALLOWED-EXCEPTION",
        title="Empty or swallowed exception handler may fail open",
        owasp_id="A10:2025",
        owasp_editions={"2025": "A10:2025", "2007": "A6:2007", "2004": "A7:2004"},
        cwe_id="CWE-390",
        severity_hint="Medium",
        confidence="Medium",
        extensions=(".py", ".ts", ".tsx", ".js", ".jsx", ".java"),
        pattern=re.compile(
            r"(?:except(?:\s+[A-Za-z0-9_.,\s\(\)]+)?\s*:\s*\n\s*pass\b"
            r"|catch\s*\([^)]*\)\s*\{\s*\})"
        ),
        triage_note="Verify this handler does not bypass security checks or leave partial state corrupted.",
    ),
    ScanRule(
        rule_id="A10-IGNORED-GO-AUTH-ERROR",
        title="Ignored Go error return on security-sensitive call",
        owasp_id="A10:2025",
        owasp_editions={"2025": "A10:2025", "2007": "A6:2007", "2004": "A7:2004"},
        cwe_id="CWE-391",
        severity_hint="High",
        confidence="Medium",
        extensions=(".go",),
        pattern=re.compile(
            r"_\s*=\s*[A-Za-z0-9_.]*(?:Auth|Verify|Check|Validate|Authorize|Signature|Token|Permission)[A-Za-z0-9_]*\s*\(",
            re.IGNORECASE,
        ),
        triage_note="Confirm security check errors fail closed and immediately abort request processing.",
    ),
)


def iter_target_files(target: Path) -> Iterable[Path]:
    if target.is_file():
        yield target
        return
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS)
        for name in sorted(files):
            if name.endswith((".min.js", ".min.css")):
                continue
            path = Path(root) / name
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield path


def scan_file(path: Path, base_dir: Path, edition: str) -> List[CandidateFinding]:
    suffix = path.suffix.lower()
    applicable_rules = [rule for rule in RULES if suffix in rule.extensions]
    if not applicable_rules:
        return []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    lines = text.splitlines()
    try:
        rel_path = path.relative_to(base_dir).as_posix()
    except ValueError:
        rel_path = path.as_posix()

    findings: List[CandidateFinding] = []
    for rule in applicable_rules:
        if edition != "all" and edition not in rule.owasp_editions:
            continue
        for match in rule.pattern.finditer(text):
            line_num = text.count("\n", 0, match.start()) + 1
            snippet = lines[line_num - 1].strip() if 0 <= line_num - 1 < len(lines) else ""
            selected = rule.owasp_editions.get(edition) if edition != "all" else rule.owasp_id
            findings.append(
                CandidateFinding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    owasp_id=rule.owasp_id,
                    owasp_editions=dict(rule.owasp_editions),
                    cwe_id=rule.cwe_id,
                    severity_hint=rule.severity_hint,
                    confidence=rule.confidence,
                    file=rel_path,
                    line=line_num,
                    snippet=snippet[:200],
                    triage_note=rule.triage_note,
                    selected_owasp_id=selected,
                )
            )
    return findings


def run_scan(target: Path, edition: str = "all") -> Dict[str, object]:
    if edition not in VALID_EDITIONS:
        raise ValueError(f"Unsupported edition: {edition}")
    base_dir = target.parent if target.is_file() else target
    candidates: List[CandidateFinding] = []
    scanned_files = 0
    for file_path in iter_target_files(target):
        scanned_files += 1
        candidates.extend(scan_file(file_path, base_dir, edition))
    return {
        "scanner": "security-josjis/pre_scan",
        "target": target.as_posix(),
        "edition": edition,
        "scanned_files": scanned_files,
        "candidate_count": len(candidates),
        "candidates": [asdict(item) for item in candidates],
    }


def format_text(report: Dict[str, object]) -> str:
    lines = [
        f"Target: {report['target']} (edition={report['edition']})",
        f"Scanned files: {report['scanned_files']} | Candidates: {report['candidate_count']}",
    ]
    for item in report["candidates"]:
        editions = ", ".join(f"{yr}:{code}" for yr, code in item["owasp_editions"].items())
        lines.append(
            f"[{item['severity_hint']}] {item['file']}:{item['line']} {item['rule_id']} "
            f"({item['cwe_id']} | {editions}) - {item['title']}"
        )
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Heuristic OWASP Top 10 (2004-2025) pre-scanner")
    parser.add_argument("target", help="Target file or directory to scan")
    parser.add_argument("--format", choices=("json", "text"), default="json")
    parser.add_argument("--edition", choices=VALID_EDITIONS, default="all")
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        sys.stderr.write(f"Target path does not exist: {target}\n")
        return 1

    report = run_scan(target, edition=args.edition)
    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(format_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
