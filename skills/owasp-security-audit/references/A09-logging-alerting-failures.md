# A09 — Security Logging and Alerting Failures

## Cross-Edition Mapping
- **2025**: `A09:2025` Security Logging and Alerting Failures
- **2021**: `A09:2021` Security Logging and Monitoring Failures
- **2017**: `A10:2017` Insufficient Logging & Monitoring
- **2013 / 2010 / 2007 / 2004**: — *(introduced in 2017 and updated to emphasize alerting in 2025)*

## Primary CWEs
`CWE-778` (Insufficient Logging), `CWE-532` (Insertion of Sensitive Information into Log File), `CWE-117` (Improper Output Neutralization for Logs / Log Injection), `CWE-223` (Omission of Security-Relevant Information), `CWE-779` (Logging of Excessive Data)

## What to Hunt For
1. **Secrets, Credentials & PII Written to Logs (`CWE-532`)**: Logging entire request headers (`Authorization`, `Cookie`), request bodies containing `password`, `token`, `apiKey`, `secret`, credit card numbers, SSNs, or session IDs via `console.log`, `logger.info`, `fmt.Printf`, or `log.info`.
2. **Missing Security Audit Trail (`CWE-778`, `CWE-223`)**: Silent handling of high-value security events without structured audit logs:
   - Failed and successful logins, MFA bypasses/resets, password/email changes
   - Authorization denials (`403`), role/permission escalations, API key creation/revocation
   - Admin data exports, bulk deletions, webhook signature failures
3. **Log Injection / Forging (`CWE-117`)**: Interpolating raw unsanitized user input containing `\r` / `\n` into line-delimited plain-text logs, enabling attackers to forge log entries or break log parsers.
4. **Missing Alerting Context & Tamper Resilience**: Logs missing actor ID, tenant ID, correlation/request ID, source IP, action outcome, or timestamp needed to trigger SIEM alerts and investigate incidents.

## Polyglot Vulnerable Signals

```ts
app.post('/login', (req, res) => {
  console.log('Login attempt:', req.body, req.headers.authorization);
});
```

```python
logger.info(f"Auth failed for user={username} password={password} token={api_token}")
```

```go
log.Printf("user=%s action=%s", r.Header.Get("X-User"), r.URL.Query().Get("note"))
```

```java
logger.info("Processing payment with card=" + req.getCardNumber() + " cvv=" + req.getCvv());
```

## False-Positive Exclusions
- Structured JSON loggers (`pino`, `winston`, `structlog`, `slog`, `logback-logstash`) configured with verified redaction lists (`redact: ['req.headers.authorization', '*.password']`) that strip sensitive keys before emission.
- Log injection neutralized automatically by JSON serialization escaping control characters (`\n` -> `\\n`).
- Audit events emitted centrally via verified HTTP middleware or database audit triggers rather than inside individual route handlers.

## Verification Criteria
- Inspect logger configuration for redaction policies and structured output.
- Verify that sensitive fields are never serialized into error/debug logs and that auth/authz failures emit structured, alertable security events.
