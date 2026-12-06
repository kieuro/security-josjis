# Secure Remediation Patterns — Python

## A01: Ownership Check & SSRF Guard
```python
import ipaddress
import socket
from urllib.parse import urlparse
import requests

ALLOWED_HOSTS = {"api.partner.example"}

def safe_get(raw_url: str) -> requests.Response:
    parsed = urlparse(raw_url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("Blocked destination")
    for info in socket.getaddrinfo(parsed.hostname, None):
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            raise ValueError("Blocked internal IP")
    return requests.get(raw_url, timeout=5, allow_redirects=False)
```

## A02: Safe XML Parsing (XXE Prevention)
```python
from defusedxml import ElementTree as SafeET

def parse_xml_document(raw_xml: bytes):
    return SafeET.fromstring(raw_xml)
```

## A04 & A07: Password Hashing, Constant-Time Comparison & Strict JWT
```python
import hashlib
import hmac
import os
import secrets
import jwt

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"{salt.hex()}:{derived.hex()}"

def verify_password(password: str, stored: str) -> bool:
    salt_hex, expected_hex = stored.split(":", 1)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1, dklen=32)
    return hmac.compare_digest(derived.hex(), expected_hex)

def verify_jwt_token(token: str) -> dict:
    secret = os.environ["JWT_SECRET"]
    return jwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        audience="api.example.com",
        issuer="auth.example.com",
    )
```

## A05: Parameterized SQL & Shell-Free Subprocess
```python
import subprocess

def find_account(cursor, account_id: int):
    cursor.execute("SELECT id, email FROM accounts WHERE id = %s", (account_id,))
    return cursor.fetchone()

def archive_folder(safe_dir: str, output_file: str) -> None:
    subprocess.run(["tar", "-czf", output_file, "--", safe_dir], shell=False, check=True)
```

## A06: Path Containment & Atomic Balance Mutation
```python
from pathlib import Path

def resolve_upload(base_dir: Path, filename: str) -> Path:
    root = base_dir.resolve()
    target = (root / filename).resolve()
    target.relative_to(root)
    return target

def debit_balance(cursor, user_id: int, amount: int) -> bool:
    cursor.execute(
        "UPDATE wallets SET balance = balance - %s WHERE user_id = %s AND balance >= %s",
        (amount, user_id, amount),
    )
    return cursor.rowcount == 1
```

## A08: Safe Deserialization
```python
import json
import yaml

def load_session(raw_bytes: bytes) -> dict:
    return json.loads(raw_bytes.decode("utf-8"))

def load_config(raw_yaml: str) -> dict:
    return yaml.safe_load(raw_yaml) or {}
```

## A09 & A10: Sanitized Logging & Fail-Closed Authorization
```python
import logging

logger = logging.getLogger("security.audit")

def check_access(acl_client, user_id: str, resource_id: str) -> bool:
    try:
        allowed = bool(acl_client.check(user_id, resource_id))
    except Exception:
        logger.error("acl_check_failed", extra={"user_id": user_id, "resource_id": resource_id})
        return False
    if not allowed:
        logger.warning("acl_denied", extra={"user_id": user_id, "resource_id": resource_id})
    return allowed
```
