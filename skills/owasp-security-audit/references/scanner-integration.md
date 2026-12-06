# Optional External Security Scanner Integration

Use external scanners as accelerators alongside manual source-to-sink code review. Check availability first and skip gracefully if a tool is not installed.

## Availability Check

Run a non-failing probe for installed tools:

- **PowerShell**:
  ```powershell
  foreach ($cmd in @("semgrep","gitleaks","trivy","npm","pip-audit","govulncheck","bandit")) {
    if (Get-Command $cmd -ErrorAction SilentlyContinue) { "$cmd : available" }
  }
  ```
- **Bash**:
  ```bash
  for cmd in semgrep gitleaks trivy npm pip-audit govulncheck bandit; do
    command -v "$cmd" >/dev/null 2>&1 && echo "$cmd: available"
  done
  ```

## Recommended Read-Only Commands

| Scanner | Focus (OWASP Domains) | Command |
| :--- | :--- | :--- |
| **Semgrep** | Polyglot SAST (`A01`, `A02`, `A04`, `A05`, `A07`, `A08`, `A10`) | `semgrep scan --config auto --json --output semgrep.json <target>` |
| **Gitleaks** | Secrets in code & git history (`A04`, `A07`) | `gitleaks detect --source <target> --no-git --report-format json --report-path gitleaks.json` |
| **Trivy** | Dependency CVEs, Dockerfiles, IaC (`A02`, `A03`) | `trivy fs --scanners vuln,misconfig,secret --format json --output trivy.json <target>` |
| **npm audit** | Node.js lockfile CVEs (`A03`) | `npm audit --json` |
| **pip-audit** | Python dependency CVEs (`A03`) | `pip-audit --format json` |
| **govulncheck** | Reachable Go dependency CVEs (`A03`) | `govulncheck -json ./...` |
| **Bandit** | Python SAST (`A04`, `A05`, `A08`, `A10`) | `bandit -r <target> -f json -o bandit.json` |

## Triage Protocol

1. Deduplicate scanner hits against `pre_scan.py` and `supply_chain_check.py` candidates.
2. For dependency CVEs (`trivy`, `npm audit`, `pip-audit`, `govulncheck`), check whether the vulnerable package is runtime-reachable vs dev-only, and verify whether a patched version exists.
3. For SAST and secret hits, inspect the actual file lines and apply the false-positive elimination rules in [severity-and-cwe.md](./severity-and-cwe.md) before including in the verified findings JSON.
4. Remove any temporary raw scanner JSON files from the workspace when done unless the user asked to keep them.
