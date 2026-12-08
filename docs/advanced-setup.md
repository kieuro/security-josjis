# Advanced setup and workflows

This guide covers selective skill installs, symlink and JSON config registration, direct CLI execution, OWASP edition filtering, optional scanner integration, GitHub Actions SARIF uploads, and maintenance.

For a first-time install, see [getting-started.md](./getting-started.md). For authorized black-box website pentest workflows, see [pentest-guide.md](./pentest-guide.md).

## Cherry-pick individual skills

Each folder inside `skills/` works on its own. Copy only the folders you want into your agent's skills directory if you want a smaller skill catalog:

- Copy `skills/owasp-pr-review` alone if you only want diff-scoped pull request reviews.
- Copy `skills/owasp-threat-model` alone for architecture and RFC reviews.
- Copy `skills/owasp-remediation` alone for secure code refactoring and regression test patterns.
- Install `skills/owasp-pentest` together with the sibling `owasp-*` skills because it orchestrates `owasp-threat-model`, `owasp-security-audit`, `owasp-remediation`, `owasp-pr-review`, and `code-style-syntax`.
- Copy `skills/code-style-syntax` alone (optionally alongside `rules/AGENTS.md` copied as your project `AGENTS.md`) for per-language syntax and comment hygiene rules.
- Include `skills/owasp-security-audit` whenever you want the ten A01 to A10 deep reference guides, the 2004 to 2025 crosswalk, and the Python helper scripts (`pre_scan.py`, `supply_chain_check.py`, `report_builder.py`).

Example installing only `owasp-pr-review` into a project for Claude Code:

macOS and Linux (Bash):

```bash
mkdir -p "<project>/.claude/skills"
cp -R "<security-josjis>/skills/owasp-pr-review" "<project>/.claude/skills/"
```

Windows (PowerShell):

```powershell
New-Item -ItemType Directory -Force -Path "<project>\.claude\skills" | Out-Null
Copy-Item -Recurse -Force "<security-josjis>\skills\owasp-pr-review" "<project>\.claude\skills\"
```

## Register skills without copying files (Antigravity)

Instead of copying folders into every repository, Antigravity supports `plugins.json` and `skills.json` inside `<project>/.agents/` or `~/.gemini/config/`. Each entry scans one level deep.

### Register the full plugin via `plugins.json`

Point `entries` to the parent directory that contains `security-josjis` and restrict loading with `include_only`:

```json
{
  "entries": [
    {
      "path": "/path/to/parent-of-security-josjis",
      "include_only": ["security-josjis"]
    }
  ]
}
```

### Register selected skills via `skills.json`

Point `entries` directly to `<security-josjis>/skills` and use `include_only` or `exclude` to pick exact skills:

```json
{
  "entries": [
    {
      "path": "~/tools/security-josjis/skills",
      "include_only": ["owasp-security-audit", "owasp-pr-review"]
    }
  ]
}
```

### Share a central team config in git

Commit `security-josjis` (or add it as a git submodule) at `tools/security-josjis` in your repository, then commit `.agents/skills.json` with a workspace-relative path:

```json
{
  "entries": [
    {
      "path": "tools/security-josjis/skills"
    }
  ]
}
```

When teammates clone the repository, Antigravity walks up from the working directory to the repository root, reads `.agents/skills.json`, and loads the skills automatically.

### Symlink instead of copying (Claude Code, Cursor, Codex)

If you pull updates to one local checkout of `security-josjis` and want every agent to pick them up immediately, symlink the skill folders.

macOS and Linux (Bash):

```bash
mkdir -p ~/.claude/skills
for dir in "<security-josjis>/skills/"*; do
  ln -sfn "$dir" "$HOME/.claude/skills/$(basename "$dir")"
done
```

Windows (PowerShell, using directory junctions so elevation is not required):

```powershell
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.claude\skills" | Out-Null
Get-ChildItem -Directory "<security-josjis>\skills" | ForEach-Object {
  New-Item -ItemType Junction -Path "$env:USERPROFILE\.claude\skills\$($_.Name)" -Target $_.FullName -Force | Out-Null
}
```

Swap `.claude/skills` for `.cursor/skills` or `.agents/skills` for Cursor or Codex.

## Run helper scripts directly and filter OWASP editions

All three scripts in `skills/owasp-security-audit/scripts/` run standalone with Python 3.9+ and zero third-party packages.

### Pre-scan source code

```bash
python skills/owasp-security-audit/scripts/pre_scan.py <target_dir> --format json --edition all
```

Filter to a single compliance baseline when auditing against an older standard (`2025`, `2021`, `2017`, `2013`, `2010`, `2007`, or `2004`):

```bash
python skills/owasp-security-audit/scripts/pre_scan.py <target_dir> --format text --edition 2021
python skills/owasp-security-audit/scripts/pre_scan.py <target_dir> --format text --edition 2017
```

Under `--edition 2021`, SSRF hits map to `A10:2021`. Under `--edition 2017`, XXE maps to `A4:2017`, XSS to `A7:2017`, and insecure deserialization to `A8:2017`.

### Check supply chain and CI hygiene

```bash
python skills/owasp-security-audit/scripts/supply_chain_check.py <target_dir> --format json --edition all
```

This checks `package.json` lockfile presence, floating npm versions, `preinstall` or `postinstall` hooks, unpinned `requirements.txt` lines, `--extra-index-url`, unpinned `Dockerfile` base images, missing non-root `USER`, unpinned GitHub Actions, `pull_request_target` head checkouts, pipe-to-shell downloads, and external HTML `<script>` tags missing Subresource Integrity (`integrity=`).

### Validate verified findings and export Markdown or SARIF 2.1.0

`report_builder.py` validates every finding against `skills/owasp-security-audit/resources/findings-schema.json` and exits with code `1` if required fields (`id`, `title`, `severity`, `owasp_id`, `cwe_id`, `file`, `line`, `evidence_trace`, `impact`, `remediation`) are missing.

```bash
python skills/owasp-security-audit/scripts/report_builder.py --input findings.json --format markdown --edition all --output audit-report.md
python skills/owasp-security-audit/scripts/report_builder.py --input findings.json --format sarif --edition all --output results.sarif
python skills/owasp-security-audit/scripts/report_builder.py --input findings.json --format json --edition 2021 --output findings-2021.json
```

## Pair with optional local scanners

`owasp-security-audit` works on its own, and it also instructs the agent to run local security CLIs when they are installed on your machine. Installing any of these gives deeper CVE and AST coverage:

| Tool | What it adds |
| :--- | :--- |
| `semgrep` | AST-level polyglot SAST rules beyond regex heuristics |
| `gitleaks` | Entropy and signature secret detection across files and git history |
| `trivy` | Dependency CVEs, container image checks, and IaC misconfiguration scans |
| `npm audit`, `pip-audit`, `govulncheck` | Ecosystem-native dependency CVE databases |
| `bandit` | Python AST security checks |

See [scanner-integration.md](../skills/owasp-security-audit/references/scanner-integration.md) for the exact read-only commands and triage rules the agent follows.

## Upload SARIF 2.1.0 reports in GitHub Actions

Once an audit or automated pipeline produces a verified `findings.json` file, convert it to SARIF 2.1.0 and upload it to GitHub Code Scanning. Pin third-party actions to full 40-character commit SHAs in production workflows.

```yaml
name: Security Report Upload
on:
  workflow_dispatch:
permissions:
  contents: read
  security-events: write
jobs:
  upload-sarif:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<commit-sha>
      - uses: actions/setup-python@<commit-sha>
        with:
          python-version: "3.11"
      - run: |
          python tools/security-josjis/skills/owasp-security-audit/scripts/report_builder.py \
            --input findings.json \
            --format sarif \
            --edition all \
            --output results.sarif
      - uses: github/codeql-action/upload-sarif@<commit-sha>
        with:
          sarif_file: results.sarif
```

## Update or uninstall

### Update

If you symlinked or registered `<security-josjis>` via `plugins.json` or `skills.json`, pull the latest commits in your checkout and start a new agent session.

If you copied files into an agent folder, overwrite the destination with the updated copy and restart your session. Verify the repository passes its linter and unit tests before copying:

```bash
python -m unittest discover -s tests -v
```

### Uninstall

Delete the copied folder or symlink from the scope you installed into, then start a new session:

- Antigravity plugin: remove `~/.gemini/config/plugins/security-josjis` or `<project>/.agents/plugins/security-josjis` (or remove the entry from `plugins.json`).
- Claude Code: remove the five `owasp-*` directories and `code-style-syntax` from `~/.claude/skills/` or `<project>/.claude/skills/`.
- Cursor: remove the five `owasp-*` directories and `code-style-syntax` from `~/.cursor/skills/` or `<project>/.cursor/skills/`.
- Codex: remove the five `owasp-*` directories and `code-style-syntax` from `~/.agents/skills/` or `<project>/.agents/skills/`.

## Troubleshooting

### The agent does not list the skills after copying

- Start a brand-new chat session. Agents discover skills at session start, so an open session will not see newly copied files.
- Check the folder depth. Each skill folder must sit directly inside the `skills/` directory with `SKILL.md` one level inside it (for example `.claude/skills/owasp-security-audit/SKILL.md`, not `.claude/skills/skills/owasp-security-audit/SKILL.md`).
- For Antigravity plugins, confirm `plugin.json` is directly inside `plugins/security-josjis/plugin.json` and that no other installed plugin already uses `"name": "security-josjis"`. Duplicate plugin names collide silently.

### Helper scripts fail to run on Windows or macOS

- Confirm Python 3.9+ is on your `PATH` (`python --version`, or `python3 --version` on macOS/Linux).
- On systems where only `python3` exists, call `python3` in place of `python`.

### `report_builder.py` exits with code 1

`report_builder.py` rejects findings that omit proof fields so unverified scanner noise never enters a final report. Read the `Validation error:` lines printed to stderr and ensure every finding includes non-empty `id`, `title`, `severity` (`Critical`, `High`, `Medium`, `Low`), `owasp_id` (`A01:2025` through `A10:2025`), `cwe_id` (`CWE-<digits>`), `file`, positive integer `line`, and at least 10 characters each for `evidence_trace`, `impact`, and `remediation`.

### Relative links break after copying one skill

Each skill's own `./references/` and `./resources/` links stay intact when you copy that single skill directory. Cross-skill helpers (`pre_scan.py`, `supply_chain_check.py`, `report_builder.py`) live inside `owasp-security-audit/scripts/`, so keep `owasp-security-audit` installed alongside `owasp-pr-review` or `owasp-remediation` if you want those workflows to run the Python scripts too.
