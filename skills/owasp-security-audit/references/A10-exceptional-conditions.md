# A10 — Mishandling of Exceptional Conditions (Fail-Open & Improper Error Handling)

## Cross-Edition Mapping
- **2025**: `A10:2025` Mishandling of Exceptional Conditions *(new top-level category in 2025)*
- **2021 / 2017 / 2013 / 2010**: — *(elements previously scattered across Misconfiguration and Insecure Design)*
- **2007**: `A6:2007` Information Leakage and Improper Error Handling
- **2004**: `A7:2004` Improper Error Handling

## Primary CWEs
`CWE-703` (Improper Check or Handling of Exceptional Conditions), `CWE-636` (Not Failing Securely / Failing Open), `CWE-248` (Uncaught Exception), `CWE-390` (Detection of Error Condition Without Action), `CWE-391` (Unchecked Error Condition), `CWE-209` (Generation of Error Message Containing Sensitive Information), `CWE-460` (Improper Cleanup on Thrown Exception)

## What to Hunt For
1. **Fail-Open Security Controls (`CWE-636`)**: Catch blocks around authentication, authorization, rate limiting, license checks, CSRF/webhook verification, or fraud checks that log-and-continue, return `true`/`allow`, or call `next()` when an exception or upstream timeout occurs.
2. **Swallowed & Ignored Exceptions (`CWE-390`, `CWE-391`)**: Bare `except: pass` / `except Exception: pass` in Python, empty `catch (e) {}` in JS/TS/Java, or ignored Go error returns (`_ = auth.Verify(...)`, `_ = tx.Commit()`) masking security or state failures.
3. **Partial State Corruption & Missing Rollback (`CWE-460`)**: Multi-step financial, quota, or permission mutations that fail midway without database transaction rollback or lock release, leaving orphaned privileges or corrupted balances.
4. **Sensitive Error & Stack Trace Disclosure (`CWE-209`)**: Returning raw exception messages, SQL syntax errors, internal file paths, environment variables, or full stack traces directly in HTTP API responses.
5. **Uncaught Exceptions & Resource Exhaustion (`CWE-248`)**: Unhandled promise rejections, nil/null dereferences on malformed input, or unclosed file/DB/socket handles in error paths causing service crashes or file-descriptor exhaustion.

## Polyglot Vulnerable Signals

```ts
async function requireAdmin(req: Request, res: Response, next: NextFunction) {
  try {
    const allowed = await policyService.isAdmin(req.user.id);
    if (!allowed) return res.status(403).end();
  } catch (err) {
    logger.warn(err);
  }
  return next();
}

app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
  res.status(500).json({ error: err.message, stack: err.stack });
});
```

```python
def verify_access(user_id: str, resource_id: str) -> bool:
    try:
        return acl_client.check(user_id, resource_id)
    except Exception:
        return True
```

```go
func handleTransfer(w http.ResponseWriter, r *http.Request) {
	_ = verifySignature(r)
	processPayment(r)
}
```

```java
try {
    securityService.verifyMfa(user, code);
} catch (RuntimeException ignored) {
}
grantSession(user);
```

## False-Positive Exclusions
- Deliberate graceful degradation on strictly non-security, read-only auxiliary features (e.g., product recommendations cache miss falling back to default list) where no access, integrity, or financial invariant is bypassed.
- Global error middleware that maps all unexpected exceptions to generic `500 Internal Server Error` payloads with an opaque correlation ID while logging stack traces server-side only.
- Go ignored errors strictly on benign cleanup calls like `_ = resp.Body.Close()` after the response was fully read.

## Verification Criteria
- Trace every `try/catch`, `except`, error middleware, and ignored error return along security-sensitive paths to verify the system **fails closed** (denies access, rolls back partial state, releases resources, and returns sanitized responses).
