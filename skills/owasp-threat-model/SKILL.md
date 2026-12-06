---
name: owasp-threat-model
description: >-
  Performs architecture and design-phase threat modeling combining STRIDE with
  all OWASP Top 10 editions (2004-2025), emphasizing A06 Insecure Design, A01
  Access Control and SSRF boundaries, Application DoS, and A10 Mishandling of
  Exceptional Conditions. Use this skill when designing a new feature, reviewing
  an RFC or system architecture, or identifying abuse cases before writing code.
---

# OWASP & STRIDE Threat Modeling

Identify architectural, business-logic, and failure-mode security flaws before or during implementation by mapping trust boundaries against STRIDE and all OWASP Top 10 editions (`2004`–`2025`).

## Step 1: Decompose the System & Trust Boundaries

1. Gather context from architecture docs, API specs, routes, database schemas, IaC/Docker files, or user descriptions.
2. Inventory:
   - **Actors**: anonymous users, authenticated tenants, admins, service accounts, third-party webhooks, CI runners.
   - **Entry Points**: HTTP/GraphQL/gRPC endpoints, file uploads, queues, scheduled jobs, webhooks, OAuth callbacks.
   - **Assets & Secrets**: PII, credentials, signing keys, financial balances, multi-tenant records, internal metadata/services.
   - **Trust Boundaries**: Internet → Edge/API Gateway, User → Tenant Partition, App → DB/Cache, App → External/Internal Network (SSRF boundary), Build Pipeline → Production Artifacts.
3. Draw a clear Mermaid `flowchart LR` Data-Flow Diagram (DFD) grouping nodes inside trust-boundary subgraphs.

## Step 2: Enumerate Threats (STRIDE × OWASP Top 10)

Read [stride-owasp-matrix.md](./references/stride-owasp-matrix.md) and walk each trust boundary systematically across Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service (`A06:2025` / `A9:2004`), and Elevation of Privilege.

## Step 3: Probe A06 Design Flaws & A10 Failure Modes

Read [insecure-design-and-fail-open.md](./references/insecure-design-and-fail-open.md) and stress-test:
1. **Business-Logic Abuse Cases**: Price/discount tampering, workflow step skipping, coupon/quota race conditions (TOCTOU), mass assignment, cross-tenant data bleed.
2. **Exceptional & Degraded Conditions (`A10:2025` / `A6:2007` / `A7:2004`)**: What happens when the identity provider times out, the ACL cache drops, a payment webhook arrives twice, or step 2 of a 3-step mutation throws? Confirm every security-critical path **fails closed**.
3. **Supply Chain & Integrity (`A03` / `A08`)**: How are third-party integrations, webhooks, container images, and CI deployments authenticated and pinned?

## Step 4: Output Prioritized Threat Model

Use [threat-model-template.md](./resources/threat-model-template.md) to deliver:
1. System overview & Mermaid trust-boundary DFD.
2. Asset & security invariant table.
3. Prioritized Threat Register (`High` / `Medium` / `Low`) with STRIDE class, cross-edition OWASP mapping, abuse scenario, concrete architectural control, and verification test criteria.
4. Explicit residual risks and open design decisions requiring stakeholder sign-off.
