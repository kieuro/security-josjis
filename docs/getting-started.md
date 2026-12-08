# Getting started with security-josjis

Add the six skills (five OWASP Top 10 security workflows plus multi-language code style rules) from `security-josjis` to your AI coding agent and run your first check in a few minutes.

For single-skill installs, `plugins.json` or `skills.json` registration, direct CLI usage, and GitHub Actions SARIF uploads, see [advanced-setup.md](./advanced-setup.md). For black-box website pentest workflows, see [pentest-guide.md](./pentest-guide.md).

## What you need first

- A local copy of this repository on disk (referred to below as `<security-josjis>`).
- Python 3.9 or newer on your `PATH` if you want the agent to run the bundled helper scripts (`pre_scan.py`, `supply_chain_check.py`, and `report_builder.py`). The scripts use only the Python standard library and require no `pip install`.
- One of the supported coding agents: Antigravity, Claude Code, Cursor, or Codex.

Verify Python is available before you install the skills:

```bash
python --version
```

## Choose global or project scope

Every agent supports two installation scopes:

| Scope | Where files go | When to pick it |
| :--- | :--- | :--- |
| Global | Your user home directory | You want the security skills active across every repository you open on this machine. |
| Project | Inside one repository | You want to share the exact same skills with teammates through git or keep them isolated to one repo. |

New users usually start with a global install so the skills work right away in any folder.

## Install into your AI agent

Run the command block for your agent and operating system. Replace `<security-josjis>` with the folder where you cloned or downloaded this repository, and replace `<project>` with your target codebase when doing a project install.

### Antigravity

Antigravity reads `plugin.json` at the root of this repository and loads all six skills plus the always-on `rules/AGENTS.md` coding style rules as one plugin bundle.

macOS and Linux (Bash):

```bash
mkdir -p ~/.gemini/config/plugins
cp -R "<security-josjis>" ~/.gemini/config/plugins/security-josjis
```

For a single project instead of a global install:

```bash
mkdir -p "<project>/.agents/plugins"
cp -R "<security-josjis>" "<project>/.agents/plugins/security-josjis"
```

Windows (PowerShell):

```powershell
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.gemini\config\plugins" | Out-Null
Copy-Item -Recurse -Force "<security-josjis>" "$env:USERPROFILE\.gemini\config\plugins\security-josjis"
```

For a single project on Windows:

```powershell
New-Item -ItemType Directory -Force -Path "<project>\.agents\plugins" | Out-Null
Copy-Item -Recurse -Force "<security-josjis>" "<project>\.agents\plugins\security-josjis"
```

### Claude Code

Claude Code discovers skill folders inside `~/.claude/skills/` globally or `<project>/.claude/skills/` per repository.

macOS and Linux (Bash):

```bash
mkdir -p ~/.claude/skills
cp -R "<security-josjis>/skills/"* ~/.claude/skills/
```

For a single project:

```bash
mkdir -p "<project>/.claude/skills"
cp -R "<security-josjis>/skills/"* "<project>/.claude/skills/"
```

Windows (PowerShell):

```powershell
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.claude\skills" | Out-Null
Copy-Item -Recurse -Force "<security-josjis>\skills\*" "$env:USERPROFILE\.claude\skills\"
```

For a single project on Windows:

```powershell
New-Item -ItemType Directory -Force -Path "<project>\.claude\skills" | Out-Null
Copy-Item -Recurse -Force "<security-josjis>\skills\*" "<project>\.claude\skills\"
```

### Cursor

Cursor discovers skill folders inside `~/.cursor/skills/` globally or `<project>/.cursor/skills/` per repository.

macOS and Linux (Bash):

```bash
mkdir -p ~/.cursor/skills
cp -R "<security-josjis>/skills/"* ~/.cursor/skills/
```

For a single project:

```bash
mkdir -p "<project>/.cursor/skills"
cp -R "<security-josjis>/skills/"* "<project>/.cursor/skills/"
```

Windows (PowerShell):

```powershell
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.cursor\skills" | Out-Null
Copy-Item -Recurse -Force "<security-josjis>\skills\*" "$env:USERPROFILE\.cursor\skills\"
```

For a single project on Windows:

```powershell
New-Item -ItemType Directory -Force -Path "<project>\.cursor\skills" | Out-Null
Copy-Item -Recurse -Force "<security-josjis>\skills\*" "<project>\.cursor\skills\"
```

### Codex

Codex reads Agent Skills from `~/.agents/skills/` globally or `<project>/.agents/skills/` inside a repository.

macOS and Linux (Bash):

```bash
mkdir -p ~/.agents/skills
cp -R "<security-josjis>/skills/"* ~/.agents/skills/
```

For a single project:

```bash
mkdir -p "<project>/.agents/skills"
cp -R "<security-josjis>/skills/"* "<project>/.agents/skills/"
```

Windows (PowerShell):

```powershell
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.agents\skills" | Out-Null
Copy-Item -Recurse -Force "<security-josjis>\skills\*" "$env:USERPROFILE\.agents\skills\"
```

For a single project on Windows:

```powershell
New-Item -ItemType Directory -Force -Path "<project>\.agents\skills" | Out-Null
Copy-Item -Recurse -Force "<security-josjis>\skills\*" "<project>\.agents\skills\"
```

## Restart and verify the skills loaded

Agents scan skill directories when a new session starts. After copying the files, open a fresh chat session in your codebase and ask:

```text
Which OWASP security skills do you have available right now?
```

The agent should list six skills:

- `owasp-security-audit`
- `owasp-remediation`
- `owasp-threat-model`
- `owasp-pr-review`
- `owasp-pentest`
- `code-style-syntax`

If none of them appear, check the path rules in the troubleshooting section of [advanced-setup.md](./advanced-setup.md).

## Run your first security prompt

Each skill matches a specific job. Start with plain requests like these in a target repository:

1. Audit a folder or full repo (`owasp-security-audit`):
   ```text
   Run an OWASP Top 10 security audit on src/ and give me a Markdown report with verified file and line references.
   ```
2. Check your staged changes before opening a PR (`owasp-pr-review`):
   ```text
   Review my staged git diff for OWASP Top 10 security regressions.
   ```
3. Fix a reported finding and prove the fix holds (`owasp-remediation`):
   ```text
   Fix the SQL injection finding in src/users.py and add a regression test that verifies the payload is rejected.
   ```
4. Review an upcoming feature design before writing code (`owasp-threat-model`):
   ```text
   Build a STRIDE and OWASP threat model for our webhook ingestion flow, including fail-open failure cases.
   ```
5. Plan and document a non-destructive black-box website assessment (`owasp-pentest`, full walkthrough in [pentest-guide.md](./pentest-guide.md)):
   ```text
   Use owasp-pentest to build an authorized black-box website assessment plan and OWASP WSTG checklist for https://staging.example.invalid and format verified findings with report_builder.py.
   ```
6. Apply language syntax conventions and clean up noisy comments (`code-style-syntax`):
   ```text
   Refactor src/orders.ts to match our TypeScript style guide and strip any redundant comments without changing behavior.
   ```

## Practice safely against the bundled fixtures

If you want to watch the audit skill work before pointing it at production code, open this repository itself and ask the agent to scan `tests/fixtures/`. Those files contain synthetic vulnerable samples in Python, TypeScript, Go, Java, Docker, and GitHub Actions with dummy placeholder tokens, plus `tests/fixtures/safe_app.py` to test clean code.

You can also run the built-in test suite from the root of this repository to confirm the scripts and skill manifests work on your machine:

```bash
python -m unittest discover -s tests -v
```
