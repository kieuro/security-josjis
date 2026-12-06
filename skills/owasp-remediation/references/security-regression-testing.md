# Security Regression Testing Playbook

Every security fix must be backed by deterministic automated tests that prove the exploit is blocked while valid behavior remains intact.

## Required Test Pair per Vulnerability Class

| OWASP Domain | Negative Security Test (Must Reject) | Positive Functional Test (Must Pass) |
| :--- | :--- | :--- |
| **A01 IDOR / Authz** | User B requests User A's resource ID and receives `403` or `404` with zero data leakage | User A requests own resource ID and receives `200` |
| **A01 / A10:2021 SSRF** | Request with `http://169.254.169.254/latest/meta-data/`, `http://127.0.0.1`, or `file:///etc/passwd` is rejected before outbound socket connects | Allowlisted `https://` partner URL succeeds |
| **A01 Open Redirect** | `next=https://evil.example` or `next=//evil.example` is rejected or falls back to `/` | Relative path `next=/dashboard` redirects normally |
| **A02 XXE** | XML payload containing `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` raises parser error | Standard well-formed XML without DOCTYPE parses cleanly |
| **A04 Crypto / TLS** | Weak algorithm or tampered AEAD tag fails decryption; forged MAC fails constant-time check | Freshly encrypted payload decrypts identically |
| **A05 SQLi / CMDi / XSS** | Payloads like `' OR '1'='1`, `; id`, `<img src=x onerror=alert(1)>` are treated strictly as literal data or sanitized | Benign inputs containing quotes or punctuation work properly |
| **A06 Path Traversal / Mass Assignment** | `../../etc/passwd` rejected; submitting `{"role": "admin"}` does not escalate user privileges | Valid filename inside upload root succeeds; allowed profile fields update |
| **A07 Auth / JWT** | `alg: none` token, tampered signature, expired `exp`, or wrong `aud` returns `401` | Valid signed token with matching `iss`/`aud` succeeds |
| **A08 Deserialization / Proto Pollution** | `{"__proto__": {"polluted": true}}` leaves `({}).polluted === undefined`; invalid webhook HMAC returns `401` | Valid JSON payload and HMAC-signed webhook succeed |
| **A09 Logging** | Trigger auth failure and assert captured log records do NOT contain plaintext password/token/secret | Assert structured audit event IS emitted with actor and outcome |
| **A10 Fail-Open** | Mock ACL/auth/DB dependency to throw an exception and assert endpoint returns `403`/`500`/`503` (never grants access or commits partial state) | Healthy dependency path succeeds normally |

## Example Negative & Positive Regression Test (Python `unittest`)

```python
import unittest
from unittest.mock import MagicMock

class TestFailClosedAccess(unittest.TestCase):
    def test_denies_when_acl_raises(self):
        acl = MagicMock()
        acl.check.side_effect = TimeoutError("acl timeout")
        self.assertFalse(check_access(acl, "user-1", "doc-9"))

    def test_allows_when_acl_approves(self):
        acl = MagicMock()
        acl.check.return_value = True
        self.assertTrue(check_access(acl, "user-1", "doc-9"))
```
