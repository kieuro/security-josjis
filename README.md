# security-josjis

Cross-agent security skills and an Antigravity plugin mapped to all seven official OWASP Top 10 Web Application editions (2004, 2007, 2010, 2013, 2017, 2021, and 2025).

The bundle covers six workflows: auditing codebases, running authorized non-destructive black-box website pentest assessments, reviewing pull request diffs, fixing vulnerabilities with regression tests, threat modeling system designs, and enforcing per-language code style with comment hygiene. It includes always-on plugin rules (`rules/AGENTS.md`), progressive-disclosure OWASP and language syntax guides, zero-dependency Python 3 helper scripts, and validated Markdown and SARIF 2.1.0 reporting.

## Tutorials

- New users: follow [docs/getting-started.md](./docs/getting-started.md) for copy-paste install commands (macOS, Linux, and Windows) across Antigravity, Claude Code, Cursor, and Codex, plus your first prompts.
- Advanced users: follow [docs/advanced-setup.md](./docs/advanced-setup.md) for single-skill installs, Antigravity `plugins.json` and `skills.json` registration, symlinks, direct CLI execution with `--edition` flags, optional external scanners, GitHub Actions SARIF uploads, and troubleshooting.
- Black-box website pentest: follow [docs/pentest-guide.md](./docs/pentest-guide.md) to plan, document, report, and retest authorized black-box website assessments using `owasp-pentest` and the sibling skills.

## Included skills

| Skill | Purpose | Key artifacts |
| :--- | :--- | :--- |
| `owasp-security-audit` | Full-codebase and module audit across all OWASP Top 10 editions | A01 to A10 guides, 2004 to 2025 crosswalk, `pre_scan.py`, `supply_chain_check.py`, `report_builder.py`, Markdown and SARIF templates |
| `owasp-remediation` | Root-cause secure fixes, framework-native patterns, and security regression tests | Polyglot secure pattern guides (TS/JS, Python, Go, Java) and regression testing playbook |
| `owasp-threat-model` | Architecture and design review combining STRIDE with OWASP Insecure Design and Exceptional Conditions | STRIDE x OWASP matrix, A06/A10 design checklist, Mermaid DFD threat model template |
| `owasp-pr-review` | Fast security review scoped to git diffs and pull requests | Diff-surface OWASP checklist and concise PR security review template |
| `owasp-pentest` | Authorized, non-destructive black-box website WSTG assessment, finding triage, and patch retesting | Website-only WSTG checklist, Rules of Engagement/chaining/retest guide, and pentest report template orchestrating the sibling skills |
| `code-style-syntax` | Per-language idiomatic syntax, formatting baselines, and comment hygiene | Eight language guides (TS/JS, Python, Go, Java/Kotlin, PHP/Laravel, C#/.NET, Rust, SQL/Shell/Configs) paired with `rules/AGENTS.md` |

## OWASP Top 10 editions covered

Every finding, scanner rule, and reference guide uses the 2025 A01 to A10 taxonomy as its backbone while preserving every historical category from earlier editions: SSRF (`A10:2021`), XXE (`A4:2017`), XSS (`A7:2017`, `A3:2013`, `A2:2010`, `A1:2007`, `A4:2004`), Insecure Deserialization (`A8:2017`), CSRF (`A8:2013`), Unvalidated Redirects (`A10:2013`), Malicious File Execution (`A3:2007`), Application DoS (`A9:2004`), and Buffer Overflow / Memory Safety (`A5:2004`).

See [owasp-editions-crosswalk.md](./skills/owasp-security-audit/references/owasp-editions-crosswalk.md) for the full cross-year table.

## Quick install

| Agent | Global path | Project path | What to copy |
| :--- | :--- | :--- | :--- |
| Antigravity (plugin) | `~/.gemini/config/plugins/security-josjis/` | `<project>/.agents/plugins/security-josjis/` | Full repository |
| Antigravity (skills only) | `~/.gemini/config/skills/` | `<project>/.agents/skills/` | Folders inside `skills/` |
| Claude Code | `~/.claude/skills/` | `<project>/.claude/skills/` | Folders inside `skills/` |
| Cursor | `~/.cursor/skills/` | `<project>/.cursor/skills/` | Folders inside `skills/` |
| Codex | `~/.agents/skills/` | `<project>/.agents/skills/` | Folders inside `skills/` |

Restart or open a new agent session after installing. For exact macOS/Linux and Windows PowerShell commands, see [docs/getting-started.md](./docs/getting-started.md).

## Helper scripts CLI

All scripts run with Python 3.9+ standard library only.

```bash
python skills/owasp-security-audit/scripts/pre_scan.py <target_dir> --format json --edition all
python skills/owasp-security-audit/scripts/supply_chain_check.py <target_dir> --format json
python skills/owasp-pentest/scripts/web_posture_check.py --url http://localhost:3000 --format findings-json --output findings.json
python skills/owasp-security-audit/scripts/report_builder.py --input findings.json --format markdown --edition all --output audit-report.md
python skills/owasp-security-audit/scripts/report_builder.py --input findings.json --format sarif --edition all --output results.sarif
```

Supported `--edition` values: `all` (default), `2025`, `2021`, `2017`, `2013`, `2010`, `2007`, `2004`.

## Running automated tests

```bash
python -m unittest discover -s tests -v
```
