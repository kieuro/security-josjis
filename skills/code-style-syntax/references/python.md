# Python Syntax and Style

Baseline: PEP 8, Ruff / Black formatting (4-space indent, 88 to 100 char lines), strict type hints (`mypy` / `pyright`).

## Naming and structure

| Construct | Convention | Example |
| :--- | :--- | :--- |
| Modules, packages, functions, variables | `snake_case` | `token_store.py`, `verify_token` |
| Classes, exceptions, `TypeVar` | `PascalCase` | `AccessDeniedError`, `AuditReport` |
| Module-level constants | `UPPER_SNAKE_CASE` | `DEFAULT_TIMEOUT_SECONDS` |
| Internal helpers | Leading underscore `_snake_case` | `_normalize_host` |

## Idiomatic syntax rules

- Add `from __future__ import annotations` when supporting Python 3.9+ modern union syntax, and annotate all public function parameters and return types.
- Group imports in standard order: standard library, third-party, local application. Avoid wildcard `from module import *`.
- Never use mutable default arguments (`def f(items=[]):`); default to `None` and initialize inside the body.
- Use `pathlib.Path` over `os.path` string manipulation, and use `with` context managers for files, locks, sockets, and database cursors.
- Prefer `@dataclass(frozen=True)` or Pydantic models for structured data over untyped nested `dict` payloads.
- Catch specific exception classes (`ValueError`, `OSError`, `KeyError`). Never write bare `except:` or silent `except Exception: pass`.
- Use `is None` / `is not None` for `None` checks and guard clauses to keep indentation flat.

## Security-first syntax

- Always pass SQL parameters separately (`cursor.execute("SELECT ... WHERE id = %s", (user_id,))`), never via `f-strings` or `%` formatting.
- Call `subprocess.run(["cmd", arg], shell=False, check=True)` with argument lists; never pass user input with `shell=True` or `os.system`.
- Use `secrets.token_urlsafe()` for tokens, `hmac.compare_digest()` for secret comparison, `hashlib.scrypt()` or Argon2 for passwords, and `yaml.safe_load()` / `json.loads()` instead of `pickle` or `yaml.load`.
- Keep TLS verification enabled (`verify=True`) and set explicit timeouts on every outbound HTTP request.

## Preferred example

```python
from __future__ import annotations

from dataclasses import dataclass
import hmac
from pathlib import Path
import secrets


@dataclass(frozen=True)
class ApiToken:
    token_id: str
    digest: str


def resolve_safe_upload(base_dir: Path, filename: str) -> Path:
    root = base_dir.resolve()
    candidate = (root / filename).resolve()
    candidate.relative_to(root)
    return candidate


def generate_token(length_bytes: int = 32) -> str:
    if length_bytes < 16:
        raise ValueError("length_bytes must be at least 16")
    return secrets.token_urlsafe(length_bytes)


def verify_digest(provided: str, expected: str) -> bool:
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))
```
