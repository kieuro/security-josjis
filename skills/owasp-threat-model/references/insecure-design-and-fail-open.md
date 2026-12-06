# A06 Insecure Design & A10 Fail-Open Architecture Checklist

## A06: Insecure Design Stress Tests

### 1. Security Invariants & State Machines
- Are all prices, discounts, entitlements, roles, and workflow transitions computed strictly server-side from authoritative state?
- Can step 3 of a multi-step flow (checkout, MFA enrollment, onboarding, payout) be invoked directly without completing steps 1 and 2?

### 2. Multi-Tenancy & Resource Isolation
- Is `tenant_id` derived exclusively from verified auth context rather than request body/headers?
- Are cache keys, S3/blob storage prefixes, search indices, and background job payloads strictly partitioned by `tenant_id`?

### 3. Concurrency, Idempotency & Race Conditions (TOCTOU)
- What happens if an attacker sends 20 concurrent requests for balance withdrawal, coupon redemption, seat reservation, or invite acceptance?
- Are mutations protected by atomic conditional updates (`WHERE balance >= $1`), row locks (`FOR UPDATE`), or unique idempotency keys?

### 4. Abuse Prevention & Application DoS (`A9:2004`)
- Are per-IP and per-account rate limits defined for login, OTP, password reset, registration, search, export, and expensive compute endpoints?
- Are payload sizes, upload dimensions, archive expansion ratios, pagination `limit` caps, and outbound HTTP timeouts strictly bounded?

---

## A10: Exceptional Conditions & Fail-Closed Stress Tests

### 1. Security-Control Failure Behavior
- If the policy engine, Redis rate-limiter, token revocation list, or IdP JWKS endpoint is unreachable or times out, does the system **deny** (`403`/`503`) or accidentally **allow** (fail open)?
- If an authorization middleware catches an unexpected exception, does it abort the request or fall through to `next()`?

### 2. Partial Execution & Rollback Integrity
- If step 2 of a multi-step write (debit account → create order → issue license) throws an error, does the database transaction roll back cleanly or leave orphaned credits/privileges?
- Are file handles, DB connections, and distributed locks guaranteed to release in `finally`/`defer`/`try-with-resources` blocks?

### 3. Error Sanitization & Observability
- Does a global error boundary guarantee raw SQL errors, stack traces, internal hostnames, and secrets never reach client responses while still logging structured correlation IDs server-side?
- Are repeated unexpected failures on auth/payment/policy paths routed to security alerting (`A09`)?
