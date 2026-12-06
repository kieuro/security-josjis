# A01 — Broken Access Control (Including SSRF, IDOR, CSRF & Open Redirects)

## Cross-Edition Mapping
- **2025**: `A01:2025` Broken Access Control *(absorbs SSRF)*
- **2021**: `A01:2021` Broken Access Control, `A10:2021` Server-Side Request Forgery (SSRF)
- **2017**: `A5:2017` Broken Access Control
- **2013**: `A4:2013` IDOR, `A7:2013` Missing Function Level Access Control, `A8:2013` CSRF, `A10:2013` Unvalidated Redirects and Forwards
- **2010**: `A4:2010` IDOR, `A5:2010` CSRF, `A8:2010` Failure to Restrict URL Access, `A10:2010` Unvalidated Redirects and Forwards
- **2007**: `A4:2007` IDOR, `A5:2007` CSRF, `A10:2007` Failure to Restrict URL Access
- **2004**: `A2:2004` Broken Access Control

## Primary CWEs
`CWE-862` (Missing Authorization), `CWE-863` (Incorrect Authorization), `CWE-639` (IDOR), `CWE-352` (CSRF), `CWE-601` (Open Redirect), `CWE-918` (SSRF), `CWE-200` (Sensitive Info Exposure to Unauthorized Actor), `CWE-22` (Path Traversal)

## What to Hunt For
1. **Missing Function-Level Access Control**: Admin, billing, export, or internal endpoints missing role/permission guards (`@PreAuthorize`, `requireRole`, `Depends(require_admin)`).
2. **Horizontal/Vertical IDOR (BOLA)**: Fetching, updating, or deleting resources by user-supplied `id`/`accountId`/`tenantId` without filtering by `currentUser.id` or `currentUser.tenantId` in the query or ownership check.
3. **SSRF (`A01:2025` / `A10:2021`)**: Passing user-controlled URLs, hostnames, webhook targets, image/PDF fetch URLs, or redirect-following clients (`fetch`, `axios`, `requests.get`, `http.Get`, `RestTemplate`) without scheme allowlist (`https://`), hostname/DNS resolution check, and private/link-local IP blocking (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `::1`, `fc00::/7`).
4. **CSRF**: Cookie-authenticated state-changing endpoints (`POST`, `PUT`, `PATCH`, `DELETE`) lacking CSRF token validation and relying on `SameSite=None` or custom-header-less requests.
5. **Open Redirects**: Redirecting directly to user-supplied `next`, `returnUrl`, or `redirect_uri` without enforcing relative paths or strict host allowlists.
6. **CORS Access Bypass**: Reflecting arbitrary `Origin` headers alongside `Access-Control-Allow-Credentials: true`.

## Polyglot Vulnerable Signals

```ts
app.get('/api/invoices/:id', authMiddleware, async (req, res) => {
  const invoice = await db.invoice.findUnique({ where: { id: req.params.id } });
  return res.json(invoice);
});

app.post('/api/preview', async (req, res) => {
  const upstream = await fetch(req.body.url);
  return res.send(await upstream.text());
});
```

```python
@app.get("/download")
def download(url: str):
    return requests.get(url, timeout=5).text

@app.get("/redirect")
def go(next_url: str):
    return RedirectResponse(url=next_url)
```

```go
func handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	_ = repo.DeleteUser(r.Context(), id)
}
```

```java
@GetMapping("/orders/{id}")
public Order getOrder(@PathVariable Long id) {
    return orderRepository.findById(id).orElseThrow();
}
```

## False-Positive Exclusions
- Ownership or tenant filtering enforced automatically by database Row-Level Security (RLS) or a verified repository wrapper that injects `tenant_id = ctx.tenant_id`.
- Stateless `Authorization: Bearer <token>` APIs that never accept session cookies (not vulnerable to classic cookie-based CSRF).
- Outbound HTTP requests constructed strictly from hardcoded base URLs and validated allowlisted path segments (with redirects disabled or re-validated).

## Verification Criteria
- Confirm the route's middleware chain from router registration to handler.
- Prove whether an unauthenticated caller or a second-tenant user can read, modify, delete, or trigger outbound requests to internal metadata/services.
