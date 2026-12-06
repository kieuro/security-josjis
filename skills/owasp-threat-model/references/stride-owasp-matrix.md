# STRIDE × OWASP Top 10 (2004–2025) Threat Matrix

Use this matrix at every trust boundary in the system DFD to ensure no architectural threat class is overlooked.

| STRIDE Category | Security Property | Mapped OWASP Top 10 Domains (2025 & Key Historical) | Architectural Questions to Ask |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Authentication | `A07:2025` (`A07:2021`, `A2:2017/2013`, `A3:2010/2004`) | Can an attacker forge a JWT, replay a session, hijack an OAuth callback, or impersonate an internal webhook/service? |
| **Tampering** | Integrity | `A05:2025` (`A03:2021`, `A1/A7:2017`), `A08:2025` (`A08:2021`, `A8:2017`), `A03:2025` (`A06:2021`, `A9:2017/2013`) | Can untrusted input alter queries, templates, serialized state, client-trusted fields, CI artifacts, or third-party dependencies? |
| **Repudiation** | Non-repudiation & Auditability | `A09:2025` (`A09:2021`, `A10:2017`) | Are auth failures, privilege escalations, financial mutations, and admin exports logged with actor ID, tenant ID, timestamp, and alerting hooks? |
| **Information Disclosure** | Confidentiality | `A01:2025` (`A01/A10:2021`, `A4:2013`), `A02:2025` (`A4/A6:2017`, `A6:2007`), `A04:2025` (`A02:2021`, `A3:2017`, `A6:2013`, `A7/A9:2010`) | Can callers read another tenant's records (IDOR), extract internal files/metadata (SSRF/XXE), intercept cleartext data, or trigger stack-trace/log secret leaks? |
| **Denial of Service** | Availability | `A06:2025` (`A04:2021`, `A9:2004`), `A10:2025` (`A6:2007`, `A7:2004`) | Can unauthenticated or low-cost requests exhaust CPU/DB/memory via unbounded pagination, GraphQL depth, ReDoS, zip bombs, missing rate limits, or unhandled exceptions? |
| **Elevation of Privilege** | Authorization | `A01:2025` (`A01:2021`, `A5:2017`, `A7/A8:2013`), `A06:2025`, `A10:2025` | Can a standard user invoke admin actions, escalate role via mass assignment, bypass state-machine invariants, or exploit a fail-open catch block? |
