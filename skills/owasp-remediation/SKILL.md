---
name: owasp-remediation
description: >-
  Guides root-cause remediation, framework-native secure refactoring, and
  security regression testing for OWASP Top 10 vulnerabilities across all
  editions (2004-2025). Use this skill when the user asks to fix security
  findings, harden vulnerable code, refactor insecure patterns, or add security
  regression tests.
---

# OWASP Security Remediation & Verification

Remediate OWASP Top 10 vulnerabilities at their structural root cause rather than adding brittle blocklists or superficial regexes, then prove the fix holds with deterministic regression tests.

## Step 1: Confirm Root Cause & Trust Boundary

1. Read the full vulnerable function, callers, middleware, and schema/config context before editing.
2. Identify the exact vulnerability class (CWE and OWASP category across applicable 2004–2025 editions) and its root cause:
   - Missing authorization or tenant boundary (`A01` / SSRF / IDOR / CSRF / Open Redirect)
   - Unsafe defaults, headers, CORS, or XML parser (`A02` / XXE)
   - Unpinned or vulnerable dependency / CI workflow (`A03`)
   - Weak cryptography, TLS bypass, or cleartext secret (`A04`)
   - Unparameterized interpreter or unencoded output (`A05` / XSS / SQLi / CMDi)
   - Client-trusted invariant, mass assignment, race condition, or missing rate limit (`A06` / DoS)
   - Weak authn, unverified JWT, or hardcoded credential (`A07`)
   - Unsafe deserialization, prototype pollution, or unverified integrity (`A08`)
   - Sensitive data in logs or missing audit trail (`A09`)
   - Fail-open error handling or swallowed exception (`A10`)
3. Check whether the same vulnerable pattern repeats in sibling controllers, queries, or services so systemic flaws are fixed together or explicitly flagged.

## Step 2: Select Framework-Native Structural Defenses

Load the matching language pattern reference before writing code:

- TypeScript / JavaScript (Express, Fastify, Next.js, Node.js, React, Prisma): [secure-patterns-ts-js.md](./references/secure-patterns-ts-js.md)
- Python (FastAPI, Django, Flask, SQLAlchemy, stdlib): [secure-patterns-python.md](./references/secure-patterns-python.md)
- Go & Java (`net/http`, Gin, `database/sql`, Spring Boot, JPA): [secure-patterns-go-java.md](./references/secure-patterns-go-java.md)

Core remediation rules:
- Prefer **parameterized queries** over escaping strings.
- Prefer **strict allowlists** over denylists (URLs, redirect hosts, sort columns, file extensions, deserialization classes, DTO fields).
- Enforce **authorization and tenant ownership inside data access or centralized guards**, never trusting client-supplied IDs or roles.
- Enforce **fail-closed defaults** in all error handlers and security middleware (`A10`).
- Never introduce hardcoded fallback secrets (`process.env.KEY || "dev"`). Fail fast at startup if required secrets are missing.

## Step 3: Apply Minimal, Safe Patch

1. Edit only the files necessary to eliminate the root cause cleanly.
2. Preserve public API contracts and existing behavior for valid inputs. If a fix requires a breaking change (such as dropping insecure `alg: none` tokens, tightening CORS, or requiring auth on a previously open route), clearly flag the impact to the user.
3. Verify the patch does not introduce secondary vulnerabilities:
   - No secrets or PII leaked into new error logs (`A09`).
   - No swallowed exceptions or fail-open fallbacks (`A10`).
   - No new unpinned packages added unnecessarily (`A03`).

## Step 4: Add Security Regression Tests

Read [security-regression-testing.md](./references/security-regression-testing.md) and write targeted automated tests that verify:
1. **Attack Rejection**: The original exploit payload, cross-tenant ID, internal SSRF IP, malformed token, or injected error condition is deterministically blocked.
2. **Legitimate Functionality**: Valid authorized requests continue to succeed with expected responses.

## Step 5: Verify the Fix

1. Run the project's test suite and new security regression tests; confirm all pass.
2. If `owasp-security-audit` helper scripts are available in the workspace/plugin, re-run `pre_scan.py` (or `supply_chain_check.py`) on the modified files to confirm the candidate warning is resolved.
3. Review `git diff` to verify minimal scope, clean formatting, and zero leftover debug code.
