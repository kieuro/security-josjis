# SQL, Shell (Bash and PowerShell), and Config Syntax and Style

## SQL

Baseline: Uppercase SQL keywords, `snake_case` table and column names, explicit column lists (avoid `SELECT *` in application queries), trailing semicolons, bound parameters only.

- Name primary keys `id` and foreign keys `<referenced_table>_id` consistently.
- Indent multi-line `SELECT`, `FROM`, `JOIN`, `WHERE`, and `ORDER BY` clauses cleanly with one column or condition per line in complex queries.
- Always include explicit tenant or owner predicates (`AND tenant_id = $2`) on multi-tenant reads, updates, and deletes.
- Wrap multi-step state transitions in explicit transactions (`BEGIN` ... `COMMIT`) and use atomic guarded updates (`WHERE balance_cents >= $1`).

```sql
SELECT
    i.id,
    i.status,
    i.amount_cents
FROM invoices AS i
WHERE i.id = $1
  AND i.tenant_id = $2;
```

## Bash / POSIX Shell

Baseline: `shellcheck` clean, 2-space indent, `#!/usr/bin/env bash` with `set -euo pipefail`.

- Quote every variable expansion (`"$var"`, `"${items[@]}"`) to prevent word splitting and globbing injection.
- Use `[[ ... ]]` in Bash (or `[ ... ]` when targeting strict `#!/bin/sh`) and `$(command)` instead of backticks.
- Use `local` for variables inside functions and `readonly` for constants.
- Never pipe unverified remote URLs directly into a shell (`curl ... | sh`); download to a temporary file, verify a SHA-256 checksum, then execute.

```bash
#!/usr/bin/env bash
set -euo pipefail

readonly TARGET_DIR="${1:?target directory required}"

run_check() {
  local dir="$1"
  if [[ ! -d "$dir" ]]; then
    printf 'Missing directory: %s\n' "$dir" >&2
    return 1
  fi
  python3 -m unittest discover -s "$dir" -v
}

run_check "$TARGET_DIR"
```

## PowerShell

Baseline: PSScriptAnalyzer clean, 4-space indent, `Verb-Noun` function names (using approved PowerShell verbs), `PascalCase` parameters.

- Set `$ErrorActionPreference = 'Stop'` and `Set-StrictMode -Version Latest` at the top of scripts so errors fail closed instead of continuing silently.
- Use `[CmdletBinding()]` and typed `param(...)` blocks instead of positional `$args`.
- Use splatting (`@params`) for commands with three or more parameters instead of backtick line continuations.
- Never pass untrusted strings to `Invoke-Expression`.

```powershell
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-TargetPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Path does not exist: $Path"
    }
    Get-Item -LiteralPath $Path
}
```

## YAML, JSON, and Dockerfiles

- Use 2-space indentation in YAML and JSON; never use tabs in YAML.
- Quote YAML strings that look like booleans, numbers, or versions (`"3.11"`, `"on"`, `"yes"`).
- In GitHub Actions workflows, declare minimal `permissions:` at the workflow or job level and pin third-party actions to full 40-character commit SHAs.
- In Dockerfiles, pin base images to explicit versions and digests (`FROM python:3.11-slim@sha256:...`), keep layers minimal, and switch to a non-root `USER` before `CMD`/`ENTRYPOINT`.
