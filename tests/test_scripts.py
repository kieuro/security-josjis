from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "skills" / "owasp-security-audit" / "scripts"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"

sys.path.insert(0, str(SCRIPTS_DIR))
import pre_scan
import report_builder
import supply_chain_check


class TestPreScanScript(unittest.TestCase):
    def test_detects_polyglot_vulnerabilities_across_all_editions(self) -> None:
        report = pre_scan.run_scan(FIXTURES_DIR, edition="all")
        rule_ids = {item["rule_id"] for item in report["candidates"]}
        expected_rules = {
            "A01-SSRF-DYNAMIC-URL",
            "A01-OPEN-REDIRECT",
            "A02-CORS-WILDCARD-CREDS",
            "A02-DEBUG-ENABLED",
            "A02-XXE-UNSAFE-PARSER",
            "A04-TLS-VERIFY-DISABLED",
            "A04-WEAK-CRYPTO-ALGO",
            "A05-SQLI-INTERPOLATION",
            "A05-CMD-INJECTION",
            "A05-CODE-EVAL",
            "A05-XSS-UNSAFE-HTML",
            "A07-JWT-NO-VERIFY",
            "A07-HARDCODED-SECRET",
            "A08-INSECURE-DESERIALIZATION",
            "A09-SENSITIVE-LOG",
            "A10-SWALLOWED-EXCEPTION",
            "A10-IGNORED-GO-AUTH-ERROR",
        }
        self.assertTrue(expected_rules.issubset(rule_ids), f"Missing rules: {expected_rules - rule_ids}")
        sqli_files = {
            item["file"] for item in report["candidates"] if item["rule_id"] == "A05-SQLI-INTERPOLATION"
        }
        self.assertEqual(sqli_files, {"vuln_app.py", "vuln_api.ts", "vuln_server.go", "VulnController.java"})

    def test_edition_filtering_preserves_historical_mappings(self) -> None:
        report_2021 = pre_scan.run_scan(FIXTURES_DIR, edition="2021")
        ssrf_hits = [c for c in report_2021["candidates"] if c["rule_id"] == "A01-SSRF-DYNAMIC-URL"]
        self.assertGreaterEqual(len(ssrf_hits), 1)
        self.assertEqual(ssrf_hits[0]["selected_owasp_id"], "A10:2021")

        report_2017 = pre_scan.run_scan(FIXTURES_DIR, edition="2017")
        by_rule_2017 = {c["rule_id"]: c["selected_owasp_id"] for c in report_2017["candidates"]}
        self.assertEqual(by_rule_2017["A02-XXE-UNSAFE-PARSER"], "A4:2017")
        self.assertEqual(by_rule_2017["A05-XSS-UNSAFE-HTML"], "A7:2017")
        self.assertEqual(by_rule_2017["A08-INSECURE-DESERIALIZATION"], "A8:2017")

        report_2004 = pre_scan.run_scan(FIXTURES_DIR, edition="2004")
        by_rule_2004 = {c["rule_id"]: c["selected_owasp_id"] for c in report_2004["candidates"]}
        self.assertEqual(by_rule_2004["A10-SWALLOWED-EXCEPTION"], "A7:2004")
        self.assertEqual(by_rule_2004["A05-SQLI-INTERPOLATION"], "A6:2004")

    def test_zero_false_positives_on_safe_fixture(self) -> None:
        report = pre_scan.run_scan(FIXTURES_DIR / "safe_app.py", edition="all")
        self.assertEqual(report["candidate_count"], 0, f"Unexpected hits: {report['candidates']}")


class TestSupplyChainCheckScript(unittest.TestCase):
    def test_detects_all_supply_chain_and_integrity_issues(self) -> None:
        report = supply_chain_check.run_check(FIXTURES_DIR / "supply_chain", edition="all")
        rule_ids = {item["rule_id"] for item in report["findings"]}
        expected = {
            "A03-MISSING-NODE-LOCKFILE",
            "A03-FLOATING-NPM-VERSION",
            "A03-SUSPICIOUS-LIFECYCLE-HOOK",
            "A03-PIP-EXTRA-INDEX-URL",
            "A03-UNPINNED-PYTHON-DEP",
            "A03-DOCKER-UNPINNED-BASE",
            "A02-DOCKER-ROOT-USER",
            "A08-PIPE-TO-SHELL",
            "A03-UNPINNED-GITHUB-ACTION",
            "A08-PR-TARGET-HEAD-CHECKOUT",
            "A08-CI-PIPE-TO-SHELL",
            "A08-MISSING-SRI",
        }
        self.assertTrue(expected.issubset(rule_ids), f"Missing supply chain rules: {expected - rule_ids}")


class TestReportBuilderScript(unittest.TestCase):
    def sample_payload(self) -> dict:
        return {
            "target": "demo-service",
            "audit_date": "2026-12-06",
            "scope": "API routes and worker services",
            "findings": [
                {
                    "id": "FINDING-001",
                    "title": "SSRF via unvalidated webhook preview URL",
                    "severity": "High",
                    "owasp_id": "A01:2025",
                    "cwe_id": "CWE-918",
                    "file": "src/preview.ts",
                    "line": 14,
                    "evidence_trace": "req.query.url flows directly into fetch() without scheme or IP validation.",
                    "impact": "Attacker can query internal cloud metadata endpoints and private services.",
                    "remediation": "Enforce HTTPS host allowlist, resolve DNS, block private IPs, disable redirects.",
                },
                {
                    "id": "FINDING-002",
                    "title": "SQL injection in user lookup",
                    "severity": "Critical",
                    "owasp_id": "A05:2025",
                    "cwe_id": "CWE-89",
                    "file": "src/users.py",
                    "line": 22,
                    "evidence_trace": "Untrusted query parameter user_id is interpolated via f-string into cursor.execute().",
                    "impact": "Unauthenticated attacker can extract or modify arbitrary database records.",
                    "remediation": "Use bound SQL parameters cursor.execute('SELECT ... WHERE id = %s', (user_id,)).",
                },
            ],
        }

    def test_rejects_incomplete_evidence_payload(self) -> None:
        broken = {
            "target": "demo-service",
            "findings": [
                {
                    "id": "BAD-1",
                    "title": "Missing trace",
                    "severity": "High",
                    "owasp_id": "A05:2025",
                    "cwe_id": "CWE-89",
                    "file": "app.py",
                    "line": 10,
                }
            ],
        }
        errors, normalized = report_builder.validate_payload(broken)
        self.assertGreaterEqual(len(errors), 3)
        self.assertEqual(normalized, {})

    def test_renders_multi_edition_markdown_and_sarif_210(self) -> None:
        errors, normalized = report_builder.validate_payload(self.sample_payload())
        self.assertEqual(errors, [])

        md_all = report_builder.render_markdown(normalized, edition="all")
        self.assertIn("A01:2025 | A10:2021", md_all)
        self.assertIn("A05:2025 | A03:2021 | A1:2017 | A1:2013 | A1:2010 | A2:2007 | A6:2004", md_all)

        md_2017 = report_builder.render_markdown(normalized, edition="2017")
        self.assertIn("FINDING-002", md_2017)
        self.assertNotIn("FINDING-001", md_2017)

        sarif = report_builder.render_sarif(normalized, edition="all")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "security-josjis")
        self.assertEqual(len(sarif["runs"][0]["results"]), 2)
        self.assertEqual(sarif["runs"][0]["results"][0]["properties"]["owasp_editions"]["2021"], "A10:2021")

    def test_cli_end_to_end_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            in_file = tmp_path / "findings.json"
            sarif_file = tmp_path / "out.sarif"
            md_file = tmp_path / "out.md"
            in_file.write_text(json.dumps(self.sample_payload()), encoding="utf-8")

            proc_md = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "report_builder.py"),
                    "--input",
                    str(in_file),
                    "--format",
                    "markdown",
                    "--edition",
                    "all",
                    "--output",
                    str(md_file),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_md.returncode, 0, proc_md.stderr)
            self.assertTrue(md_file.exists())

            proc_sarif = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "report_builder.py"),
                    "--input",
                    str(in_file),
                    "--format",
                    "sarif",
                    "--edition",
                    "all",
                    "--output",
                    str(sarif_file),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_sarif.returncode, 0, proc_sarif.stderr)
            parsed_sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
            self.assertEqual(parsed_sarif["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
