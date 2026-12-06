# A04 — Cryptographic Failures (Including Sensitive Data Exposure & Transport Security)

## Cross-Edition Mapping
- **2025**: `A04:2025` Cryptographic Failures
- **2021**: `A02:2021` Cryptographic Failures
- **2017**: `A3:2017` Sensitive Data Exposure
- **2013**: `A6:2013` Sensitive Data Exposure
- **2010**: `A7:2010` Insecure Cryptographic Storage, `A9:2010` Insufficient Transport Layer Protection
- **2007**: `A8:2007` Insecure Cryptographic Storage, `A9:2007` Insecure Communications
- **2004**: `A8:2004` Insecure Storage

## Primary CWEs
`CWE-327` (Broken/Risky Cryptographic Algorithm), `CWE-328` (Weak Hash), `CWE-319` (Cleartext Transmission), `CWE-312` (Cleartext Storage of Sensitive Info), `CWE-321` (Hard-coded Cryptographic Key), `CWE-295` (Improper Certificate Validation), `CWE-330` (Insufficiently Random Values), `CWE-329` (Static IV)

## What to Hunt For
1. **Broken or Obsolete Cryptography**: `DES`, `3DES`, `RC4`, `Blowfish`, `AES-ECB`, `MD5`, `SHA1` used for encryption, signatures, integrity, or password storage.
2. **Insecure Encryption Modes & Nonces**: Static or hardcoded IVs/nonces in AES-GCM or AES-CBC; CBC encryption without authenticate-then-encrypt HMAC (padding oracle risk); reusing GCM nonces with the same key.
3. **TLS Verification Bypass & Cleartext Transport**: `verify=False` (Python `requests`), `rejectUnauthorized: false` / `NODE_TLS_REJECT_UNAUTHORIZED=0` (Node.js), `InsecureSkipVerify: true` (Go), custom `TrustAllCerts` `X509TrustManager` (Java), or transmitting credentials/PII/tokens over plain `http://`.
4. **Hardcoded Keys & Secrets**: Private keys, AES keys, HMAC secrets, API keys, or cloud credentials committed directly into source code or config files.
5. **Non-Cryptographic Randomness for Security Tokens**: Using `Math.random()`, Python `random.*`, Go `math/rand`, or Java `java.util.Random` to generate session IDs, password reset tokens, API keys, CSRF tokens, or OTPs.
6. **Unencrypted Sensitive Storage**: Storing PII, payment data, refresh tokens, or API secrets in plaintext in databases, `localStorage`, unencrypted caches, or client-side bundles.

## Polyglot Vulnerable Signals

```ts
const token = Math.random().toString(36).slice(2);
const cipher = crypto.createCipheriv('aes-128-ecb', Buffer.from('1234567890123456'), null);
const agent = new https.Agent({ rejectUnauthorized: false });
```

```python
digest = hashlib.md5(secret.encode()).hexdigest()
resp = requests.get("https://api.internal/secrets", verify=False)
reset_code = "".join(random.choices("0123456789", k=6))
```

```go
tr := &http.Transport{
	TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
}
```

```java
Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
MessageDigest md = MessageDigest.getInstance("SHA-1");
```

## False-Positive Exclusions
- `MD5`/`SHA1` used strictly for non-security cache keys, ETag generation, or deduplicating non-adversarial content (never for auth, passwords, signatures, or tamper detection).
- `Math.random()` / `random` used for UI animations, jitter, or non-security sampling.
- `http://` strictly for loopback/in-cluster traffic inside an authenticated mTLS service mesh (document assumption explicitly).

## Verification Criteria
- Trace the exact data sensitivity (password, token, PII, financial record, signing key) flowing through the cryptographic primitive or transport channel.
- Verify key provenance (environment/KMS vs hardcoded constant) and confirm constant-time comparison (`crypto.timingSafeEqual`, `hmac.compare_digest`, `subtle.ConstantTimeCompare`, `MessageDigest.isEqual`) is used for MAC/token verification.
