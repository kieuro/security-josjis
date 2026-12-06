from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import sys
from typing import Dict, Iterable, List, Optional

VALID_EDITIONS = ("all", "2025", "2021", "2017", "2013", "2010", "2007", "2004")

EXCLUDED_DIRS = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    "target",
    "vendor",
}

A03_EDITIONS = {
    "2025": "A03:2025",
    "2021": "A06:2021",
    "2017": "A9:2017",
    "2013": "A9:2013",
}

A02_EDITIONS = {
    "2025": "A02:2025",
    "2021": "A05:2021",
    "2017": "A6:2017",
    "2013": "A5:2013",
    "2010": "A6:2010",
    "2004": "A10:2004",
}

A08_EDITIONS = {
    "2025": "A08:2025",
    "2021": "A08:2021",
}

PIPE_TO_SHELL_RE = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh|pwsh|powershell)\b", re.IGNORECASE)
GH_USES_RE = re.compile(r"^\s*-?\s*uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#]+)")
SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
DOCKER_FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)", re.IGNORECASE)
DOCKER_USER_RE = re.compile(r"^\s*USER\s+([^\s]+)", re.IGNORECASE)
HTML_SCRIPT_RE = re.compile(r"<script\b[^>]*\bsrc\s*=\s*['\"]https?://[^'\"]+['\"][^>]*>", re.IGNORECASE)
REQ_PINNED_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]]+\s*==\s*[^\s]+")
LIFECYCLE_EXEC_RE = re.compile(r"\b(?:curl|wget|bash|sh|powershell|pwsh|nc|python\s+-c)\b", re.IGNORECASE)


@dataclass
class SupplyChainFinding:
    rule_id: str
    title: str
    owasp_id: str
    owasp_editions: Dict[str, str]
    cwe_id: str
    severity_hint: str
    file: str
    line: int
    snippet: str
    triage_note: str


def relative_posix(path: Path, base_dir: Path) -> str:
    try:
        return path.relative_to(base_dir).as_posix()
    except ValueError:
        return path.as_posix()


def inspect_package_json(path: Path, base_dir: Path) -> List[SupplyChainFinding]:
    findings: List[SupplyChainFinding] = []
    rel = relative_posix(path, base_dir)
    try:
        raw = path.read_text(encoding="utf-8", errors="ignore")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        return findings

    lockfiles = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock")
    if not any((path.parent / lf).exists() for lf in lockfiles):
        findings.append(
            SupplyChainFinding(
                rule_id="A03-MISSING-NODE-LOCKFILE",
                title="package.json present without a committed lockfile",
                owasp_id="A03:2025",
                owasp_editions=dict(A03_EDITIONS),
                cwe_id="CWE-1395",
                severity_hint="Medium",
                file=rel,
                line=1,
                snippet="package.json",
                triage_note="Commit a lockfile and install with frozen lockfile mode in CI.",
            )
        )

    lines = raw.splitlines()
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for pkg, spec in deps.items():
            if isinstance(spec, str) and spec.strip() in {"*", "latest", "next"}:
                line_num = find_line(lines, f'"{pkg}"')
                findings.append(
                    SupplyChainFinding(
                        rule_id="A03-FLOATING-NPM-VERSION",
                        title=f"Floating dependency specifier for {pkg}",
                        owasp_id="A03:2025",
                        owasp_editions=dict(A03_EDITIONS),
                        cwe_id="CWE-1104",
                        severity_hint="Medium",
                        file=rel,
                        line=line_num,
                        snippet=f'"{pkg}": "{spec}"',
                        triage_note="Pin dependencies to explicit semver ranges backed by a lockfile.",
                    )
                )

    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for hook in ("preinstall", "install", "postinstall"):
            cmd = scripts.get(hook)
            if isinstance(cmd, str) and LIFECYCLE_EXEC_RE.search(cmd):
                line_num = find_line(lines, f'"{hook}"')
                findings.append(
                    SupplyChainFinding(
                        rule_id="A03-SUSPICIOUS-LIFECYCLE-HOOK",
                        title=f"Suspicious command in npm {hook} lifecycle hook",
                        owasp_id="A03:2025",
                        owasp_editions=dict(A03_EDITIONS),
                        cwe_id="CWE-829",
                        severity_hint="High",
                        file=rel,
                        line=line_num,
                        snippet=cmd[:180],
                        triage_note="Verify lifecycle script integrity and avoid remote download-and-execute commands.",
                    )
                )
    return findings


def inspect_requirements(path: Path, base_dir: Path) -> List[SupplyChainFinding]:
    findings: List[SupplyChainFinding] = []
    rel = relative_posix(path, base_dir)
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return findings

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("--extra-index-url"):
            severity = "High" if "http://" in stripped else "Medium"
            findings.append(
                SupplyChainFinding(
                    rule_id="A03-PIP-EXTRA-INDEX-URL",
                    title="pip --extra-index-url introduces dependency confusion risk",
                    owasp_id="A03:2025",
                    owasp_editions=dict(A03_EDITIONS),
                    cwe_id="CWE-829",
                    severity_hint=severity,
                    file=rel,
                    line=idx,
                    snippet=stripped[:180],
                    triage_note="Prefer a single trusted private index proxy over --extra-index-url and require HTTPS.",
                )
            )
            continue
        if stripped.startswith("-"):
            continue
        if not REQ_PINNED_RE.match(stripped):
            findings.append(
                SupplyChainFinding(
                    rule_id="A03-UNPINNED-PYTHON-DEP",
                    title="Unpinned Python dependency in requirements file",
                    owasp_id="A03:2025",
                    owasp_editions=dict(A03_EDITIONS),
                    cwe_id="CWE-1395",
                    severity_hint="Low",
                    file=rel,
                    line=idx,
                    snippet=stripped[:180],
                    triage_note="Pin exact versions (and hashes where practical) for reproducible builds.",
                )
            )
    return findings


def inspect_dockerfile(path: Path, base_dir: Path) -> List[SupplyChainFinding]:
    findings: List[SupplyChainFinding] = []
    rel = relative_posix(path, base_dir)
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return findings

    non_root_user_seen = False
    last_from_line = 1
    for idx, line in enumerate(lines, start=1):
        from_match = DOCKER_FROM_RE.match(line)
        if from_match:
            last_from_line = idx
            image = from_match.group(1)
            if image.lower() != "scratch" and "@sha256:" not in image:
                if ":" not in image or image.endswith(":latest"):
                    findings.append(
                        SupplyChainFinding(
                            rule_id="A03-DOCKER-UNPINNED-BASE",
                            title="Dockerfile base image uses floating or latest tag",
                            owasp_id="A03:2025",
                            owasp_editions=dict(A03_EDITIONS),
                            cwe_id="CWE-1329",
                            severity_hint="Medium",
                            file=rel,
                            line=idx,
                            snippet=line.strip()[:180],
                            triage_note="Pin base images to an explicit version tag and SHA-256 digest.",
                        )
                    )
        user_match = DOCKER_USER_RE.match(line)
        if user_match:
            user_val = user_match.group(1).strip().lower()
            if user_val not in {"root", "0", "0:0"}:
                non_root_user_seen = True
        if PIPE_TO_SHELL_RE.search(line):
            findings.append(
                SupplyChainFinding(
                    rule_id="A08-PIPE-TO-SHELL",
                    title="Remote script downloaded and piped directly to shell",
                    owasp_id="A08:2025",
                    owasp_editions=dict(A08_EDITIONS),
                    cwe_id="CWE-494",
                    severity_hint="High",
                    file=rel,
                    line=idx,
                    snippet=line.strip()[:180],
                    triage_note="Download artifact, verify SHA-256 checksum or signature, then execute.",
                )
            )

    if not non_root_user_seen and lines:
        findings.append(
            SupplyChainFinding(
                rule_id="A02-DOCKER-ROOT-USER",
                title="Dockerfile does not switch to a non-root USER",
                owasp_id="A02:2025",
                owasp_editions=dict(A02_EDITIONS),
                cwe_id="CWE-250",
                severity_hint="Medium",
                file=rel,
                line=last_from_line,
                snippet="Missing non-root USER instruction",
                triage_note="Add a dedicated least-privilege USER instruction before ENTRYPOINT/CMD.",
            )
        )
    return findings


def inspect_workflow(path: Path, base_dir: Path) -> List[SupplyChainFinding]:
    findings: List[SupplyChainFinding] = []
    rel = relative_posix(path, base_dir)
    try:
        raw = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings

    if "jobs:" not in raw and "uses:" not in raw:
        return findings

    lines = raw.splitlines()
    has_pr_target = "pull_request_target" in raw
    for idx, line in enumerate(lines, start=1):
        uses_match = GH_USES_RE.match(line)
        if uses_match:
            action_name, ref = uses_match.group(1), uses_match.group(2)
            if not SHA40_RE.match(ref):
                findings.append(
                    SupplyChainFinding(
                        rule_id="A03-UNPINNED-GITHUB-ACTION",
                        title=f"GitHub Action {action_name} is not pinned to a full commit SHA",
                        owasp_id="A03:2025",
                        owasp_editions=dict(A03_EDITIONS),
                        cwe_id="CWE-829",
                        severity_hint="Medium",
                        file=rel,
                        line=idx,
                        snippet=line.strip()[:180],
                        triage_note="Pin third-party GitHub Actions to immutable 40-character commit SHAs.",
                    )
                )
        if has_pr_target and "github.event.pull_request.head" in line:
            findings.append(
                SupplyChainFinding(
                    rule_id="A08-PR-TARGET-HEAD-CHECKOUT",
                    title="pull_request_target workflow checks out untrusted PR head ref",
                    owasp_id="A08:2025",
                    owasp_editions=dict(A08_EDITIONS),
                    cwe_id="CWE-829",
                    severity_hint="Critical",
                    file=rel,
                    line=idx,
                    snippet=line.strip()[:180],
                    triage_note="Never execute untrusted PR head code inside a privileged pull_request_target workflow.",
                )
            )
        if PIPE_TO_SHELL_RE.search(line):
            findings.append(
                SupplyChainFinding(
                    rule_id="A08-CI-PIPE-TO-SHELL",
                    title="CI step pipes remote download directly into shell",
                    owasp_id="A08:2025",
                    owasp_editions=dict(A08_EDITIONS),
                    cwe_id="CWE-494",
                    severity_hint="High",
                    file=rel,
                    line=idx,
                    snippet=line.strip()[:180],
                    triage_note="Verify cryptographic checksums before executing downloaded scripts in CI.",
                )
            )
    return findings


def inspect_html(path: Path, base_dir: Path) -> List[SupplyChainFinding]:
    findings: List[SupplyChainFinding] = []
    rel = relative_posix(path, base_dir)
    try:
        raw = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings

    for match in HTML_SCRIPT_RE.finditer(raw):
        tag = match.group(0)
        if "integrity=" not in tag.lower():
            line_num = raw.count("\n", 0, match.start()) + 1
            findings.append(
                SupplyChainFinding(
                    rule_id="A08-MISSING-SRI",
                    title="External script tag missing Subresource Integrity (SRI) attribute",
                    owasp_id="A08:2025",
                    owasp_editions=dict(A08_EDITIONS),
                    cwe_id="CWE-353",
                    severity_hint="Medium",
                    file=rel,
                    line=line_num,
                    snippet=tag[:180],
                    triage_note="Add integrity='sha384-...' and crossorigin='anonymous' or self-host the script.",
                )
            )
    return findings


def find_line(lines: List[str], token: str) -> int:
    for idx, line in enumerate(lines, start=1):
        if token in line:
            return idx
    return 1


def iter_files(target: Path) -> Iterable[Path]:
    if target.is_file():
        yield target
        return
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS)
        for name in sorted(files):
            yield Path(root) / name


def run_check(target: Path, edition: str = "all") -> Dict[str, object]:
    if edition not in VALID_EDITIONS:
        raise ValueError(f"Unsupported edition: {edition}")
    base_dir = target.parent if target.is_file() else target
    findings: List[SupplyChainFinding] = []
    inspected = 0

    for path in iter_files(target):
        name = path.name
        lower_name = name.lower()
        if lower_name == "package.json":
            inspected += 1
            findings.extend(inspect_package_json(path, base_dir))
        elif lower_name.startswith("requirements") and lower_name.endswith(".txt"):
            inspected += 1
            findings.extend(inspect_requirements(path, base_dir))
        elif lower_name == "dockerfile" or lower_name.startswith("dockerfile."):
            inspected += 1
            findings.extend(inspect_dockerfile(path, base_dir))
        elif path.suffix.lower() in {".yml", ".yaml"} and (
            ".github" in path.parts or "workflow" in lower_name or "ci" in lower_name
        ):
            inspected += 1
            findings.extend(inspect_workflow(path, base_dir))
        elif path.suffix.lower() in {".html", ".htm"}:
            inspected += 1
            findings.extend(inspect_html(path, base_dir))

    if edition != "all":
        findings = [item for item in findings if edition in item.owasp_editions]

    return {
        "scanner": "security-josjis/supply_chain_check",
        "target": target.as_posix(),
        "edition": edition,
        "inspected_files": inspected,
        "finding_count": len(findings),
        "findings": [asdict(item) for item in findings],
    }


def format_text(report: Dict[str, object]) -> str:
    lines = [
        f"Target: {report['target']} (edition={report['edition']})",
        f"Inspected supply-chain files: {report['inspected_files']} | Findings: {report['finding_count']}",
    ]
    for item in report["findings"]:
        editions = ", ".join(f"{yr}:{code}" for yr, code in item["owasp_editions"].items())
        lines.append(
            f"[{item['severity_hint']}] {item['file']}:{item['line']} {item['rule_id']} "
            f"({item['cwe_id']} | {editions}) - {item['title']}"
        )
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="OWASP A03/A08 supply-chain and integrity analyzer")
    parser.add_argument("target", help="Target file or directory to inspect")
    parser.add_argument("--format", choices=("json", "text"), default="json")
    parser.add_argument("--edition", choices=VALID_EDITIONS, default="all")
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        sys.stderr.write(f"Target path does not exist: {target}\n")
        return 1

    report = run_check(target, edition=args.edition)
    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(format_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
