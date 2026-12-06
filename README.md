# security-josjis

Cross-agent AI security skills and Antigravity plugin anchored to **all official OWASP Top 10 Web Application editions (2004, 2007, 2010, 2013, 2017, 2021, and 2025)**.

Equips AI coding agents with the complete application security lifecycle: **Audit → Remediate → Verify → Threat Model**, backed by progressive-disclosure OWASP references, zero-dependency Python 3 helper scripts, and evidence-verified Markdown & SARIF 2.1.0 reporting.

## Included Skills

| Skill | Purpose | Key Artifacts |
| :--- | :--- | :--- |
| `owasp-security-audit` | Full-codebase & module vulnerability audit across all OWASP Top 10 editions | A01–A10 guides, 2004–2025 crosswalk, `pre_scan.py`, `supply_chain_check.py`, `report_builder.py`, Markdown & SARIF templates |
| `owasp-remediation` | Root-cause secure fixes, framework-native patterns, and security regression tests | Polyglot secure pattern guides (TS/JS, Python, Go, Java) and regression testing playbook |
| `owasp-threat-model` | Architecture & design review combining STRIDE with OWASP Insecure Design & Exceptional Conditions | STRIDE × OWASP matrix, A06/A10 design checklist, Mermaid DFD threat model template |
| `owasp-pr-review` | Fast, high-signal security review scoped to git diffs and pull requests | Diff-surface OWASP checklist and concise PR security review template |

## OWASP Top 10 Editions Covered

Every finding, rule, and reference maps cleanly across all seven OWASP Top 10 Web editions using the 2025 A01–A10 taxonomy as the unified backbone while preserving every historical category (including SSRF `A10:2021`, XXE `A4:2017`, XSS `A7:2017`/`A3:2013`, Insecure Deserialization `A8:2017`, CSRF `A8:2013`, Unvalidated Redirects `A10:2013`, Malicious File Execution `A3:2007`, Application DoS `A9:2004`, and Buffer Overflow / Memory Safety `A5:2004`).

See [owasp-editions-crosswalk.md](./skills/owasp-security-audit/references/owasp-editions-crosswalk.md) for the complete cross-year matrix.

## Installation

### Antigravity (Plugin)
Copy or clone this repository into your Antigravity plugins directory:
- **Global**: `~/.gemini/config/plugins/security-josjis/`
- **Workspace**: `<project>/.agents/plugins/security-josjis/`

Antigravity discovers `plugin.json` and loads all four skills automatically.

### Antigravity (Workspace Skills Only)
Copy the folders inside `skills/` into `<project>/.agents/skills/`.

### Claude Code
Copy the folders inside `skills/` into `.claude/skills/` (project) or `~/.claude/skills/` (global).

### Cursor / Codex / Generic Agent Skills
Copy the folders inside `skills/` into `.cursor/skills/`, `.agents/skills/`, or your agent's configured skills directory. Each skill folder is self-contained.

## Helper Scripts CLI

All scripts require only Python 3.9+ standard library (zero external dependencies).

```bash
python skills/owasp-security-audit/scripts/pre_scan.py <target_dir> --format json --edition all
python skills/owasp-security-audit/scripts/supply_chain_check.py <target_dir> --format json
python skills/owasp-security-audit/scripts/report_builder.py --input findings.json --format markdown --edition all --output audit-report.md
python skills/owasp-security-audit/scripts/report_builder.py --input findings.json --format sarif --edition all --output results.sarif
```

Supported `--edition` values: `all` (default), `2025`, `2021`, `2017`, `2013`, `2010`, `2007`, `2004`.

## Running Automated Tests

```bash
python -m unittest discover -s tests -v
```
