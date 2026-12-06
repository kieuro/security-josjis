from __future__ import annotations

import argparse
from datetime import date
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Tuple

VALID_EDITIONS = ("all", "2025", "2021", "2017", "2013", "2010", "2007", "2004")
EDITION_ORDER = ("2025", "2021", "2017", "2013", "2010", "2007", "2004")
VALID_SEVERITIES = ("Critical", "High", "Medium", "Low")
OWASP_2025_RE = re.compile(r"^A(0[1-9]|10):2025$")
CWE_RE = re.compile(r"^CWE-[0-9]+$")

REQUIRED_FINDING_FIELDS = (
    "id",
    "title",
    "severity",
    "owasp_id",
    "cwe_id",
    "file",
    "line",
    "evidence_trace",
    "impact",
    "remediation",
)

OWASP_2025_TITLES: Dict[str, str] = {
    "A01:2025": "Broken Access Control",
    "A02:2025": "Security Misconfiguration",
    "A03:2025": "Software Supply Chain Failures",
    "A04:2025": "Cryptographic Failures",
    "A05:2025": "Injection",
    "A06:2025": "Insecure Design",
    "A07:2025": "Authentication Failures",
    "A08:2025": "Software or Data Integrity Failures",
    "A09:2025": "Security Logging and Alerting Failures",
    "A10:2025": "Mishandling of Exceptional Conditions",
}

CANONICAL_CROSSWALK: Dict[str, Dict[str, str]] = {
    "A01:2025": {
        "2025": "A01:2025",
        "2021": "A01:2021",
        "2017": "A5:2017",
        "2013": "A7:2013",
        "2010": "A8:2010",
        "2007": "A10:2007",
        "2004": "A2:2004",
    },
    "A02:2025": {
        "2025": "A02:2025",
        "2021": "A05:2021",
        "2017": "A6:2017",
        "2013": "A5:2013",
        "2010": "A6:2010",
        "2007": "A6:2007",
        "2004": "A10:2004",
    },
    "A03:2025": {
        "2025": "A03:2025",
        "2021": "A06:2021",
        "2017": "A9:2017",
        "2013": "A9:2013",
    },
    "A04:2025": {
        "2025": "A04:2025",
        "2021": "A02:2021",
        "2017": "A3:2017",
        "2013": "A6:2013",
        "2010": "A7:2010",
        "2007": "A8:2007",
        "2004": "A8:2004",
    },
    "A05:2025": {
        "2025": "A05:2025",
        "2021": "A03:2021",
        "2017": "A1:2017",
        "2013": "A1:2013",
        "2010": "A1:2010",
        "2007": "A2:2007",
        "2004": "A6:2004",
    },
    "A06:2025": {
        "2025": "A06:2025",
        "2021": "A04:2021",
    },
    "A07:2025": {
        "2025": "A07:2025",
        "2021": "A07:2021",
        "2017": "A2:2017",
        "2013": "A2:2013",
        "2010": "A3:2010",
        "2007": "A7:2007",
        "2004": "A3:2004",
    },
    "A08:2025": {
        "2025": "A08:2025",
        "2021": "A08:2021",
    },
    "A09:2025": {
        "2025": "A09:2025",
        "2021": "A09:2021",
        "2017": "A10:2017",
    },
    "A10:2025": {
        "2025": "A10:2025",
        "2007": "A6:2007",
        "2004": "A7:2004",
    },
}

CWE_SPECIFIC_CROSSWALK: Dict[str, Dict[str, str]] = {
    "CWE-918": {"2025": "A01:2025", "2021": "A10:2021"},
    "CWE-639": {
        "2025": "A01:2025",
        "2021": "A01:2021",
        "2017": "A5:2017",
        "2013": "A4:2013",
        "2010": "A4:2010",
        "2007": "A4:2007",
        "2004": "A2:2004",
    },
    "CWE-352": {
        "2025": "A01:2025",
        "2021": "A01:2021",
        "2017": "A5:2017",
        "2013": "A8:2013",
        "2010": "A5:2010",
        "2007": "A5:2007",
        "2004": "A2:2004",
    },
    "CWE-601": {
        "2025": "A01:2025",
        "2021": "A01:2021",
        "2017": "A5:2017",
        "2013": "A10:2013",
        "2010": "A10:2010",
    },
    "CWE-611": {
        "2025": "A02:2025",
        "2021": "A05:2021",
        "2017": "A4:2017",
        "2013": "A5:2013",
    },
    "CWE-295": {
        "2025": "A04:2025",
        "2021": "A02:2021",
        "2017": "A3:2017",
        "2013": "A6:2013",
        "2010": "A9:2010",
        "2007": "A9:2007",
    },
    "CWE-79": {
        "2025": "A05:2025",
        "2021": "A03:2021",
        "2017": "A7:2017",
        "2013": "A3:2013",
        "2010": "A2:2010",
        "2007": "A1:2007",
        "2004": "A4:2004",
    },
    "CWE-98": {
        "2025": "A05:2025",
        "2021": "A03:2021",
        "2017": "A1:2017",
        "2013": "A1:2013",
        "2010": "A1:2010",
        "2007": "A3:2007",
        "2004": "A1:2004",
    },
    "CWE-120": {
        "2025": "A05:2025",
        "2021": "A03:2021",
        "2017": "A1:2017",
        "2013": "A1:2013",
        "2010": "A1:2010",
        "2007": "A2:2007",
        "2004": "A5:2004",
    },
    "CWE-400": {
        "2025": "A06:2025",
        "2021": "A04:2021",
        "2004": "A9:2004",
    },
    "CWE-502": {
        "2025": "A08:2025",
        "2021": "A08:2021",
        "2017": "A8:2017",
    },
}

SARIF_LEVEL_MAP: Dict[str, str] = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
}

SARIF_SECURITY_SCORE_MAP: Dict[str, str] = {
    "Critical": "9.5",
    "High": "8.0",
    "Medium": "5.5",
    "Low": "3.0",
}


def resolve_editions(owasp_id: str, cwe_id: str, provided: Optional[Dict[str, str]]) -> Dict[str, str]:
    merged: Dict[str, str] = {}
    if cwe_id in CWE_SPECIFIC_CROSSWALK:
        merged.update(CWE_SPECIFIC_CROSSWALK[cwe_id])
    elif owasp_id in CANONICAL_CROSSWALK:
        merged.update(CANONICAL_CROSSWALK[owasp_id])
    else:
        merged["2025"] = owasp_id
    if isinstance(provided, dict):
        for yr, code in provided.items():
            if yr in EDITION_ORDER and isinstance(code, str) and code.strip():
                merged[yr] = code.strip()
    return {yr: merged[yr] for yr in EDITION_ORDER if yr in merged}


def validate_payload(payload: Any) -> Tuple[List[str], Dict[str, Any]]:
    errors: List[str] = []
    if not isinstance(payload, dict):
        return ["Top-level JSON payload must be an object."], {}

    target = payload.get("target")
    if not isinstance(target, str) or not target.strip():
        errors.append("Field 'target' must be a non-empty string.")

    raw_findings = payload.get("findings")
    if not isinstance(raw_findings, list):
        errors.append("Field 'findings' must be a list.")
        return errors, {}

    normalized_findings: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_findings):
        prefix = f"findings[{idx}]"
        if not isinstance(item, dict):
            errors.append(f"{prefix} must be an object.")
            continue
        for field in REQUIRED_FINDING_FIELDS:
            if field not in item:
                errors.append(f"{prefix} missing required field '{field}'.")
        if any(field not in item for field in REQUIRED_FINDING_FIELDS):
            continue

        if not isinstance(item["id"], str) or not item["id"].strip():
            errors.append(f"{prefix}.id must be a non-empty string.")
        if not isinstance(item["title"], str) or len(item["title"].strip()) < 3:
            errors.append(f"{prefix}.title must be at least 3 characters.")
        if item["severity"] not in VALID_SEVERITIES:
            errors.append(f"{prefix}.severity must be one of {VALID_SEVERITIES}.")
        if not isinstance(item["owasp_id"], str) or not OWASP_2025_RE.match(item["owasp_id"]):
            errors.append(f"{prefix}.owasp_id must match A01:2025..A10:2025.")
        if not isinstance(item["cwe_id"], str) or not CWE_RE.match(item["cwe_id"]):
            errors.append(f"{prefix}.cwe_id must match CWE-<digits>.")
        if not isinstance(item["file"], str) or not item["file"].strip():
            errors.append(f"{prefix}.file must be a non-empty string.")
        if not isinstance(item["line"], int) or isinstance(item["line"], bool) or item["line"] < 1:
            errors.append(f"{prefix}.line must be a positive integer.")
        for text_field in ("evidence_trace", "impact", "remediation"):
            val = item[text_field]
            if not isinstance(val, str) or len(val.strip()) < 10:
                errors.append(f"{prefix}.{text_field} must be at least 10 characters.")

        if not errors:
            normalized = dict(item)
            normalized["owasp_editions"] = resolve_editions(
                item["owasp_id"],
                item["cwe_id"],
                item.get("owasp_editions"),
            )
            normalized_findings.append(normalized)

    if errors:
        return errors, {}

    normalized_payload = {
        "target": target.strip(),
        "audit_date": str(payload.get("audit_date") or date.today().isoformat()),
        "scope": str(payload.get("scope") or "Full repository"),
        "findings": normalized_findings,
    }
    return [], normalized_payload


def filter_by_edition(findings: List[Dict[str, Any]], edition: str) -> List[Dict[str, Any]]:
    if edition == "all":
        return findings
    return [item for item in findings if edition in item["owasp_editions"]]


def format_owasp_badge(editions: Dict[str, str], edition: str) -> str:
    if edition != "all":
        return editions.get(edition, "N/A")
    return " | ".join(editions[yr] for yr in EDITION_ORDER if yr in editions)


def render_markdown(payload: Dict[str, Any], edition: str) -> str:
    findings = filter_by_edition(payload["findings"], edition)
    severity_rank = {sev: idx for idx, sev in enumerate(VALID_SEVERITIES)}
    sorted_findings = sorted(findings, key=lambda f: (severity_rank[f["severity"]], f["file"], f["line"]))
    counts = {sev: sum(1 for f in sorted_findings if f["severity"] == sev) for sev in VALID_SEVERITIES}
    owasp_counts = {code: sum(1 for f in sorted_findings if f["owasp_id"] == code) for code in OWASP_2025_TITLES}

    edition_label = "All Editions (2004-2025)" if edition == "all" else f"OWASP Top 10:{edition}"
    lines = [
        "# OWASP Top 10 Security Audit Report",
        "",
        f"- **Target**: `{payload['target']}`",
        f"- **Audit Date**: `{payload['audit_date']}`",
        f"- **OWASP Edition View**: `{edition_label}`",
        f"- **Scope**: {payload['scope']}",
        "",
        "## Severity Summary",
        "",
        "| Severity | Count |",
        "| :--- | :---: |",
    ]
    for sev in VALID_SEVERITIES:
        lines.append(f"| {sev} | {counts[sev]} |")
    lines.append(f"| **Total** | **{len(sorted_findings)}** |")
    lines.extend(
        [
            "",
            "## OWASP Top 10 Domain Distribution",
            "",
            "| Canonical Domain (2025) | Findings |",
            "| :--- | :---: |",
        ]
    )
    for code, title in OWASP_2025_TITLES.items():
        lines.append(f"| {code} {title} | {owasp_counts[code]} |")

    lines.extend(["", "## Detailed Findings", ""])
    if not sorted_findings:
        lines.append("No verified findings match the selected edition filter.")
        return "\n".join(lines) + "\n"

    for item in sorted_findings:
        badge = format_owasp_badge(item["owasp_editions"], edition)
        lines.extend(
            [
                f"### [{item['id']}] {item['title']}",
                "",
                f"- **Severity**: `{item['severity']}`",
                f"- **OWASP Mapping**: `{badge}`",
                f"- **CWE**: `{item['cwe_id']}`",
                f"- **Location**: `{item['file']}:{item['line']}`",
                "",
                "**Evidence & Attack Trace**",
                item["evidence_trace"],
                "",
                "**Impact**",
                item["impact"],
                "",
                "**Remediation**",
                item["remediation"],
                "",
            ]
        )
    return "\n".join(lines)


def render_sarif(payload: Dict[str, Any], edition: str) -> Dict[str, Any]:
    findings = filter_by_edition(payload["findings"], edition)
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for item in findings:
        rule_id = f"{item['owasp_id']}/{item['cwe_id']}"
        edition_tags = [f"owasp/{code}" for code in item["owasp_editions"].values()]
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": OWASP_2025_TITLES.get(item["owasp_id"], item["owasp_id"]).replace(" ", ""),
                "shortDescription": {"text": f"{item['owasp_id']} ({item['cwe_id']})"},
                "properties": {
                    "tags": ["security", f"external/cwe/{item['cwe_id'].lower()}", *edition_tags],
                    "security-severity": SARIF_SECURITY_SCORE_MAP[item["severity"]],
                },
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": SARIF_LEVEL_MAP[item["severity"]],
                "message": {
                    "text": (
                        f"{item['title']} | Trace: {item['evidence_trace']} | "
                        f"Remediation: {item['remediation']}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": item["file"]},
                            "region": {"startLine": item["line"]},
                        }
                    }
                ],
                "properties": {
                    "finding_id": item["id"],
                    "severity": item["severity"],
                    "owasp_id": item["owasp_id"],
                    "owasp_editions": item["owasp_editions"],
                    "cwe_id": item["cwe_id"],
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "security-josjis",
                        "version": "1.0.0",
                        "informationUri": "https://owasp.org/www-project-top-ten/",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Validate OWASP findings and export Markdown, SARIF 2.1.0, or JSON")
    parser.add_argument("--input", required=True, help="Path to findings JSON file")
    parser.add_argument("--format", choices=("markdown", "sarif", "json"), default="markdown")
    parser.add_argument("--edition", choices=VALID_EDITIONS, default="all")
    parser.add_argument("--output", help="Optional output file path")
    args = parser.parse_args(argv)

    input_path = Path(args.input)
    if not input_path.exists():
        sys.stderr.write(f"Input file not found: {input_path}\n")
        return 1

    try:
        raw_payload = json.loads(input_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"Failed to parse JSON input: {exc}\n")
        return 1

    errors, normalized = validate_payload(raw_payload)
    if errors:
        for err in errors:
            sys.stderr.write(f"Validation error: {err}\n")
        return 1

    if args.format == "markdown":
        rendered = render_markdown(normalized, args.edition)
    elif args.format == "sarif":
        rendered = json.dumps(render_sarif(normalized, args.edition), indent=2) + "\n"
    else:
        filtered = dict(normalized)
        filtered["edition"] = args.edition
        filtered["findings"] = filter_by_edition(normalized["findings"], args.edition)
        rendered = json.dumps(filtered, indent=2) + "\n"

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
