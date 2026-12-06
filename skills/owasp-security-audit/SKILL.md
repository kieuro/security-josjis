---
name: owasp-security-audit
description: >-
  Conducts evidence-backed security audits of web applications, APIs, and
  repositories against all OWASP Top 10 editions (2004, 2007, 2010, 2013, 2017,
  2021, and 2025). Use this skill when the user asks to audit a codebase for
  security vulnerabilities, run an OWASP compliance review, hunt for security
  flaws, or generate a Markdown or SARIF security audit report.
---

# OWASP Top 10 Security Audit (All Editions: 2004–2025)

Perform a rigorous, low-false-positive static security audit mapped across all OWASP Top 10 Web editions (`2025`, `2021`, `2017`, `2013`, `2010`, `2007`, `2004`). Every reported vulnerability must be proven with a concrete source-to-sink trace or verified configuration flaw.

## Step 1: Scope, Stack & Edition Target

1. Confirm the audit target directory or module scope.
2. Identify the technology stack: languages (TypeScript/JS, Python, Go, Java, SQL, etc.), web frameworks, authentication layer, database/ORM layer, outbound HTTP clients, file/XML/YAML parsers, container files (`Dockerfile`, Compose, K8s), and CI/CD pipelines.
3. Determine the target OWASP reporting edition:
   - Default: `all` (maps every finding to its canonical `2025` ID plus all applicable historical IDs from `2021`, `2017`, `2013`, `2010`, `2007`, and `2004`).
   - Specific compliance baseline: `2025`, `2021`, `2017`, `2013`, `2010`, `2007`, or `2004`.
   - Consult [owasp-editions-crosswalk.md](./references/owasp-editions-crosswalk.md) whenever mapping legacy categories or historical requirements.

## Step 2: Run Heuristic Pre-Scan & Supply-Chain Checks

Run the bundled zero-dependency Python 3 scripts to rapidly surface high-signal hotspots:

1. Heuristic sink, secret, misconfiguration, and fail-open pre-scanner:
   ```bash
   python ./scripts/pre_scan.py <target_dir> --format json --edition all
   ```
   Script reference: [pre_scan.py](./scripts/pre_scan.py)
2. Software supply-chain and integrity hygiene analyzer:
   ```bash
   python ./scripts/supply_chain_check.py <target_dir> --format json
   ```
   Script reference: [supply_chain_check.py](./scripts/supply_chain_check.py)
3. Optional external scanners: check whether local tools (`semgrep`, `gitleaks`, `trivy`, `npm audit`, `pip-audit`, `govulncheck`) are available and follow [scanner-integration.md](./references/scanner-integration.md) to run and triage them. Never fail the audit if external CLIs are absent.

Treat all automated scanner hits strictly as **candidates**, never as confirmed vulnerabilities.

## Step 3: Progressive-Disclosure OWASP Deep Dive

Read only the domain references relevant to the discovered stack, entry points, and pre-scan candidates:

| Domain | Reference Guide | Key Cross-Year Coverage |
| :--- | :--- | :--- |
| **A01** | [A01-broken-access-control.md](./references/A01-broken-access-control.md) | Access control, IDOR (`A4:2013`), function access (`A7:2013`), CSRF (`A8:2013`), open redirects (`A10:2013`), SSRF (`A10:2021`) |
| **A02** | [A02-security-misconfiguration.md](./references/A02-security-misconfiguration.md) | Defaults, CORS, debug mode, headers, cookies, Docker/K8s, XXE (`A4:2017`), info leakage (`A6:2007`) |
| **A03** | [A03-supply-chain-failures.md](./references/A03-supply-chain-failures.md) | Supply chain (`A03:2025`), vulnerable/outdated components (`A06:2021`, `A9:2017`, `A9:2013`), CI/CD & lockfiles |
| **A04** | [A04-cryptographic-failures.md](./references/A04-cryptographic-failures.md) | Weak ciphers/hashes, cleartext data (`A3:2017`, `A6:2013`), TLS bypass (`A9:2010`), hardcoded keys, weak PRNG |
| **A05** | [A05-injection.md](./references/A05-injection.md) | SQLi, NoSQLi, OS command injection, XSS (`A7:2017`, `A3:2013`), SSTI, malicious file execution (`A3:2007`), unvalidated input (`A1:2004`), memory safety (`A5:2004`) |
| **A06** | [A06-insecure-design.md](./references/A06-insecure-design.md) | Business logic, TOCTOU/races, mass assignment, path traversal, App DoS / ReDoS (`A9:2004`), rate limits |
| **A07** | [A07-authentication-failures.md](./references/A07-authentication-failures.md) | Authn/session management (`A2:2017`, `A2:2013`), JWT flaws, password hashing, hardcoded credentials |
| **A08** | [A08-integrity-failures.md](./references/A08-integrity-failures.md) | Insecure deserialization (`A8:2017`), unsigned artifacts/webhooks, prototype pollution, missing SRI |
| **A09** | [A09-logging-alerting-failures.md](./references/A09-logging-alerting-failures.md) | Missing security audit logs (`A10:2017`), CRLF log injection, secrets/PII written to logs |
| **A10** | [A10-exceptional-conditions.md](./references/A10-exceptional-conditions.md) | Fail-open error handlers (`A10:2025`), improper error handling (`A6:2007`, `A7:2004`), ignored errors, partial state |

For every high-risk route, controller, middleware, query builder, parser, and config file, read the full surrounding implementation—not just isolated lines.

## Step 4: Verify Exploitability & Eliminate False Positives

Apply [severity-and-cwe.md](./references/severity-and-cwe.md) to every candidate:

1. Trace the complete path: **untrusted source or broken boundary → missing/bypassable control → vulnerable sink or security impact**.
2. Discard candidates that are:
   - Properly parameterized, encoded, or constrained by framework middleware higher in the call chain.
   - Unreachable dead code or test-only fixtures/mocks clearly isolated from production execution.
   - Generic best-practice nits without concrete security impact.
3. Assign severity (`Critical`, `High`, `Medium`, `Low`) using exploitability and blast radius, map the exact primary `cwe_id`, canonical `owasp_id`, and cross-edition OWASP tags.

## Step 5: Build Validated Markdown & SARIF Reports

1. Write verified findings to a JSON file matching [findings-schema.json](./resources/findings-schema.json).
2. Validate and render the final report with [report_builder.py](./scripts/report_builder.py):
   ```bash
   python ./scripts/report_builder.py --input findings.json --format markdown --edition all --output audit-report.md
   python ./scripts/report_builder.py --input findings.json --format sarif --edition all --output results.sarif
   ```
3. Verify the command exits with code `0` (zero schema validation errors) and review the generated report against [audit-report-template.md](./resources/audit-report-template.md).
4. Present an executive summary to the user highlighting Critical/High findings first, affected `file:line` locations, and concrete next steps (offering remediation via `owasp-remediation`).
