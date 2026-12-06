# PR Diff Security Triage Checklist (OWASP Top 10: 2004–2025)

Match changed code areas in the diff directly to targeted checks:

| Changed Surface in Diff | OWASP Mapping | Targeted Checks |
| :--- | :--- | :--- |
| **New/modified API routes & resolvers** | `A01:2025`, `A07:2025`, `A06:2025` (`A01/A04/A07:2021`, `A4/A7:2013`) | Auth middleware attached? Role/permission checked? Object/tenant ownership enforced in DB query? Rate limit & strict input DTO applied? |
| **Database queries & ORM calls** | `A05:2025` (`A03:2021`, `A1:2017/2013`) | Any string interpolation, raw SQL, dynamic `ORDER BY`, or raw `req.body` passed to NoSQL query? |
| **Frontend templates / React / DOM** | `A05:2025` (`A03:2021`, `A7:2017`, `A3:2013`, `A1:2007`) | Any `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `|safe`, or unvalidated `href`/`src` accepting `javascript:`? |
| **Outbound HTTP / redirects / file paths** | `A01:2025`, `A06:2025` (`A10:2021`, `A10:2013`) | User-controlled URL in `fetch`/`requests`/`http.Get` without allowlist & private-IP block? Unvalidated redirect target? Unconstrained `path.join`? |
| **Auth, JWT, cookies & crypto** | `A07:2025`, `A04:2025`, `A02:2025` | `jwt.verify` with pinned algorithms? No hardcoded/fallback secrets? `HttpOnly`/`Secure`/`SameSite` set? No `MD5`/`SHA1`/`ECB`/`verify=False`? |
| **Parsers, webhooks & merges** | `A08:2025`, `A02:2025` (`A8/A4:2017`) | No `pickle`/`yaml.load`/`ObjectInputStream` on untrusted data? XML DTD/XXE disabled? Webhook HMAC verified? `__proto__` blocked in deep merges? |
| **Dependencies, Docker & CI workflows** | `A03:2025`, `A02:2025`, `A08:2025` (`A06:2021`, `A9:2017/2013`) | Lockfile updated? No `*`/`latest` deps or base images? Non-root `USER` in Dockerfile? GitHub Actions SHA-pinned? No `pull_request_target` head checkout? |
| **Logging & error handling** | `A09:2025`, `A10:2025` (`A09:2021`, `A10:2017`, `A6:2007`, `A7:2004`) | No passwords/tokens/headers logged? Security events audited? No empty `catch`/`except: pass` or ignored Go errors causing fail-open? No stack traces in HTTP responses? |
