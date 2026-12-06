# A07 — Authentication Failures (Including Session Management & Hardcoded Credentials)

## Cross-Edition Mapping
- **2025**: `A07:2025` Authentication Failures
- **2021**: `A07:2021` Identification and Authentication Failures
- **2017**: `A2:2017` Broken Authentication
- **2013**: `A2:2013` Broken Authentication and Session Management
- **2010**: `A3:2010` Broken Authentication and Session Management
- **2007**: `A7:2007` Broken Authentication and Session Management
- **2004**: `A3:2004` Broken Authentication and Session Management

## Primary CWEs
`CWE-287` (Improper Authentication), `CWE-798` (Use of Hard-coded Credentials), `CWE-384` (Session Fixation), `CWE-613` (Insufficient Session Expiration), `CWE-307` (Improper Restriction of Excessive Authentication Attempts), `CWE-521` (Weak Password Requirements), `CWE-347` (Improper Verification of Cryptographic Signature), `CWE-208` (Timing Attack)

## What to Hunt For
1. **JWT Verification Flaws**: Calling `jwt.decode()` instead of `jwt.verify()`, allowing `alg: "none"`, mixing RS256/HS256 without explicit `algorithms: ['RS256']`, omitting `exp`/`iss`/`aud` validation, or signing with weak/hardcoded secrets (`"secret"`, `"changeme"`).
2. **Weak Password Storage & Comparison**: Storing plaintext passwords, hashing passwords with unsalted `MD5`/`SHA1`/`SHA256` instead of `Argon2id`/`scrypt`/`bcrypt`, or comparing tokens/secrets with non-constant-time `==`/`===`.
3. **Hardcoded Credentials & Backdoors**: Embedded default admin accounts, hardcoded API keys/service passwords, or fallback secrets (`process.env.JWT_SECRET || "dev-secret"`) active in production.
4. **Broken Session Management**: Not regenerating session ID on login (session fixation), sessions never expiring or not invalidated on logout/password change, tokens leaked in URL query strings (`?token=...`).
5. **Brute-Force & Account Takeover Weaknesses**: Missing login/OTP rate limiting or lockout, predictable password-reset tokens, user enumeration leaking sensitive account states on sensitive flows, or missing OAuth `state`/`PKCE` validation.

## Polyglot Vulnerable Signals

```ts
const JWT_SECRET = process.env.JWT_SECRET || 'fallback-secret-key';
const payload = jwt.decode(req.headers.authorization?.split(' ')[1] || '');
```

```python
def verify_password(plain: str, stored: str) -> bool:
    return hashlib.sha256(plain.encode()).hexdigest() == stored

payload = jwt.decode(token, options={"verify_signature": False})
```

```go
if r.Header.Get("X-API-Key") == "hardcoded-prod-key-9912" {
	next.ServeHTTP(w, r)
}
```

```java
Claims claims = Jwts.parser().parseClaimsJwt(token).getBody();
```

## False-Positive Exclusions
- Delegated authentication verified by a trusted OIDC/OAuth2 library enforcing JWKS signature, algorithm pinning, `iss`, `aud`, and `exp` claims.
- `jwt.decode` used strictly to inspect `kid` header before looking up the key and immediately calling `jwt.verify` with pinned algorithms.
- Dummy credentials strictly isolated inside unit test files or `.env.example` templates without production fallback paths.

## Verification Criteria
- Trace login, token issuance, token verification, session rotation, password reset, and logout end-to-end.
- Confirm every protected endpoint relies on verified cryptographic identity rather than decodable headers or fallback secrets.
