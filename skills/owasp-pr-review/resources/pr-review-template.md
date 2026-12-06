# PR Security Review

- **Verdict**: `Approve | Approve with Minor Notes | Request Changes`
- **Touched Surfaces**: `<e.g., Auth routes, SQL queries, Dockerfile>`
- **OWASP Scope**: `All Editions (2004–2025)`

## Blocking Findings (Critical / High)

### 1. `[High]` `<Short Finding Title>` — `<file>:<line>`
- **OWASP**: `A01:2025 | A10:2021` · **CWE**: `CWE-918`
- **Why**: Concise source-to-sink trace explaining how untrusted input triggers the vulnerability.
- **Suggested Fix**: Concrete minimal code or config patch.

## Non-Blocking Hardening Notes (Medium / Low)

- `<file>:<line>` (`A09:2025` / `CWE-532`): Concise hardening note.

## Verified Safe Changes

- Briefly note sensitive surfaces inspected and confirmed properly defended (e.g., parameterized SQL, verified JWT middleware).
