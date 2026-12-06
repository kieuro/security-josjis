# A06 — Insecure Design (Including Business Logic, Path Traversal & Application DoS)

## Cross-Edition Mapping
- **2025**: `A06:2025` Insecure Design
- **2021**: `A04:2021` Insecure Design
- **2017 / 2013 / 2010 / 2007**: — *(introduced as a dedicated category in 2021)*
- **2004**: `A9:2004` Application Denial of Service

## Primary CWEs
`CWE-73` (External Control of File Name or Path), `CWE-250` (Execution with Unnecessary Privileges), `CWE-362` (Race Condition / TOCTOU), `CWE-400` (Uncontrolled Resource Consumption / DoS), `CWE-799` (Improper Control of Interaction Frequency), `CWE-915` (Mass Assignment), `CWE-840` (Business Logic Errors), `CWE-419` (Unprotected Primary Channel)

## What to Hunt For
1. **Business Logic & State-Machine Bypass**: Client-trusted prices, discounts, roles, or workflow step flags (`isPaid`, `role`, `discountAmount`) accepted directly from request payloads; skipping mandatory multi-step approval/payment verification.
2. **Race Conditions & TOCTOU**: Non-atomic read-then-write balance transfers, coupon redemptions, seat bookings, or quota checks executed without database row locks (`SELECT ... FOR UPDATE`), atomic compare-and-swap, or idempotency keys.
3. **Mass Assignment**: Spreading raw request bodies directly into ORM models (`User.create(req.body)`, `Model(**payload)`, Spring `@ModelAttribute` without allowlisted DTOs) allowing callers to overwrite `role`, `isAdmin`, `verified`, or `tenantId`.
4. **Path Traversal & Unsafe Uploads**: Joining untrusted filenames directly with `path.join`/`os.path.join`/`filepath.Join` without resolving canonical paths and asserting `resolved.startsWith(baseDir)`, or accepting unbounded/executable file uploads.
5. **Application Denial of Service (`A9:2004` / `CWE-400`)**: Missing rate limiting on expensive endpoints (auth, search, exports, PDF/image rendering, password reset), unbounded pagination (`limit=9999999`), GraphQL unbounded query depth/batching, zip bombs, and catastrophic backtracking regexes (ReDoS).

## Polyglot Vulnerable Signals

```ts
app.post('/api/users', async (req, res) => {
  const user = await db.user.create({ data: req.body });
  return res.json(user);
});

app.get('/files', (req, res) => {
  const target = path.join('/srv/uploads', String(req.query.name));
  return res.sendFile(target);
});
```

```python
@app.post("/redeem")
def redeem(coupon: str, user_id: int):
    if not db.coupon_used(coupon, user_id):
        db.credit_balance(user_id, 50)
        db.mark_coupon_used(coupon, user_id)
```

```go
func download(w http.ResponseWriter, r *http.Request) {
	file := filepath.Join("/data/reports", r.URL.Query().Get("file"))
	http.ServeFile(w, r, file)
}
```

```java
@PostMapping("/profile")
public User updateProfile(@RequestBody User user) {
    return userRepository.save(user);
}
```

## False-Positive Exclusions
- Request DTOs validated by strict schemas (`zod`, `pydantic`, `class-validator`, Java records) that strip unknown fields before persistence.
- Financial/quota mutations wrapped inside serializable DB transactions or `UPDATE ... WHERE balance >= :amount` atomic guards with unique idempotency constraints.
- Rate limits explicitly enforced at an upstream API gateway/WAF documented in repository infrastructure config.

## Verification Criteria
- Inspect whether critical invariants (ownership, pricing, balance, workflow state, file boundary, resource caps) are enforced server-side and atomically rather than trusted from clients.
