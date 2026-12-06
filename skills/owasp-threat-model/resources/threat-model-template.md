# Threat Model: `<System or Feature Name>`

- **Date**: `<YYYY-MM-DD>`
- **Scope**: `<Services, APIs, data flows covered>`
- **Framework**: `STRIDE × OWASP Top 10 (All Editions: 2004–2025)`

## 1. Architecture & Trust Boundaries

```mermaid
flowchart LR
    User["External User"] -->|HTTPS| Edge["API Gateway / Edge"]
    subgraph TrustedApp["Application Trust Boundary"]
        Edge --> API["Web / API Service"]
        API --> Auth["Auth & Policy Service"]
    end
    subgraph DataZone["Data Trust Boundary"]
        API --> DB["Primary Database"]
        API --> Cache["Session / Rate-Limit Cache"]
    end
    API -->|Allowlisted HTTPS| Partner["External Partner API"]
```

## 2. Critical Assets & Security Invariants

| Asset | Sensitivity | Mandatory Security Invariant |
| :--- | :--- | :--- |
| Tenant Business Records | High | Strict tenant isolation enforced on every read/write query |
| Auth Tokens & Keys | Critical | Signed with rotated server-only secrets; verified on every request |
| Financial / Quota State | Critical | Atomic transitions with idempotency; never negative or double-spent |

## 3. Threat Register

| ID | Trust Boundary | STRIDE | OWASP Mapping | Threat / Abuse Scenario | Priority | Architectural Mitigation | Verification Criteria |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| TM-01 | User → API | Elevation of Privilege | A01:2025 / A01:2021 / A4:2013 | Cross-tenant IDOR on resource endpoints | High | Derive `tenant_id` from verified JWT and scope all DB queries | Cross-tenant negative test returns `404` |
| TM-02 | API → Partner | Information Disclosure | A01:2025 / A10:2021 | SSRF via user-supplied webhook URL to cloud metadata | High | Strict HTTPS host allowlist + DNS IP validation + no redirects | Request to `169.254.169.254` blocked in unit test |
| TM-03 | API → Auth | Elevation of Privilege | A10:2025 / A6:2007 / A7:2004 | Policy service timeout causes authz check to fail open | High | Catch errors and return `503`; never call `next()` on error | Timeout mock test asserts access denied |

## 4. Residual Risks & Open Decisions

- Document any accepted risks, compensating controls, or architectural trade-offs requiring team sign-off.
