# Severity Rubric, Evidence Proof & False-Positive Elimination

## Mandatory Evidence Bar

Never report a finding based solely on a regex hit or suspicious function name. Every reported finding **must** document all five elements:

1. **Exact Location**: Relative file path and concrete line number (`file`, `line`).
2. **Source / Trust Boundary**: Where untrusted input enters (HTTP params, headers, cookies, request body, webhook payload, uploaded file, DB record controlled by another tenant, CI PR payload) or which security boundary is misconfigured.
3. **Missing or Bypassable Control**: Proof after reading surrounding code and middleware that authentication, authorization, parameterization, allowlisting, or validation is absent or flawed.
4. **Reachable Sink / Impact**: Concrete consequence (arbitrary SQL execution, cross-tenant data leak, RCE, SSRF to cloud metadata, auth bypass, fail-open privilege grant).
5. **Actionable Remediation**: Specific code or configuration fix targeting the root cause.

## False-Positive Elimination Checklist

Discard or downgrade a candidate if any of the following hold:

- **Parameterized / Escaped Safely**: Query uses bound parameters (`?`, `$1`, `:param`, ORM builder without raw interpolation), HTML output uses safe auto-escaping templates, or command uses argument arrays without shell invocation.
- **Enforced Upstream**: Global router middleware, API gateway, or dependency injection guard (e.g., `@RequireRole`, FastAPI `Depends(require_admin)`, Express auth middleware mounted on the parent router) already enforces the required check.
- **Controlled Constant Input**: The sink receives strictly static constants, compile-time enums, or server-generated IDs with no attacker influence.
- **Non-Production Isolation**: Code exists solely inside test files, local dev seeders, or build-time scripts not reachable at runtime (unless it affects CI/CD supply chain security under A03/A08).
- **Placeholder Secrets**: Obvious dummy values (`changeme`, `EXAMPLE_`, `test-key`) used only in tests or documentation examples (still verify production config does not fall back to them).

## Severity Classification Matrix

| Severity | Criteria | Representative Examples |
| :--- | :--- | :--- |
| **Critical** | Remotely exploitable with no or low privileges; direct RCE, full auth bypass, arbitrary SQLi with data/write access, cloud credential SSRF, or hardcoded production admin/signing keys | Unauthenticated SQLi, `pickle.loads` on user input, JWT `alg: none` bypass, OS command injection on public route, SSRF reaching `169.254.169.254` |
| **High** | Significant confidentiality/integrity compromise or privilege escalation requiring standard user auth or realistic user interaction | Cross-tenant IDOR, stored XSS, XXE reading local files, weak password hashing (`MD5`/`SHA1`), CORS wildcard with `credentials: true`, fail-open auth catch block |
| **Medium** | Exploitable under specific conditions, partial data leak, weaker defense-in-depth, or moderate operational risk | Reflected XSS with CSP friction, open redirect, missing CSRF on state-changing endpoint, unpinned GitHub Actions tags, missing `HttpOnly`/`Secure` on session cookies, sensitive tokens written to logs |
| **Low** | Hardening gaps, minimal direct impact, or requires chaining with other flaws | Missing non-critical security headers (`Permissions-Policy`), overly verbose non-sensitive error hints, minor rate-limit omissions on low-cost endpoints |

## CWE Mapping Rules

- Always pick the **most specific CWE** representing the root cause (e.g., `CWE-89` for SQLi instead of generic `CWE-74`; `CWE-639` for IDOR instead of generic `CWE-284`).
- Map every finding to its canonical `owasp_id` (`A01:2025`–`A10:2025`) and let `report_builder.py` (or explicit `owasp_editions`) attach all matching historical edition tags (`2004`–`2025`).
