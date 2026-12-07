# Rust Syntax and Style

Baseline: `rustfmt` (4-space indent, Rust 2021/2024 edition), `cargo clippy -- -D warnings`.

## Naming and structure

| Construct | Convention | Example |
| :--- | :--- | :--- |
| Crates, modules, functions, variables, fields | `snake_case` | `token_store`, `verify_signature` |
| Types, traits, enums, enum variants | `PascalCase` | `AuthError`, `AccessDecision::Denied` |
| Constants and statics | `UPPER_SNAKE_CASE` | `MAX_PAYLOAD_BYTES` |
| Lifetimes | Short lowercase | `'a`, `'req` |

## Idiomatic syntax rules

- Keep bindings immutable by default (`let`); add `mut` only where mutation is required.
- Propagate recoverable errors with `Result<T, E>` and the `?` operator. Avoid `.unwrap()` and `.expect()` in production request paths (reserve them for tests or proven compile-time invariants).
- Prefer borrowing (`&str`, `&[T]`, `&Path`) in function parameters over forcing callers to allocate (`String`, `Vec<T>`, `PathBuf`).
- Model domain states and error variants with `enum` and exhaustive `match` rather than string error codes or sentinel booleans.
- Avoid `unsafe` blocks unless strictly needed for FFI or verified low-level primitives; every `unsafe` block must carry a one-line `// SAFETY:` comment stating the upheld invariant.
- Keep `clone()` deliberate; refactor ownership or pass references before cloning large buffers in hot paths.

## Security-first syntax

- Use checked arithmetic (`checked_add`, `checked_sub`, `saturating_sub`) for balances, quotas, and buffer sizes to avoid integer overflow or underflow.
- Use constant-time comparison crates (`subtle::ConstantTimeEq`) for MACs/tokens and OS-backed CSPRNGs (`rand::rngs::OsRng` / `getrandom`) for secrets.
- Canonicalize file paths and check `starts_with(&canonical_root)` before reading user-requested paths.
- Use compile-time checked or parameterized SQL (`sqlx::query!` / bound `$1` args), never `format!` SQL strings.

## Preferred example

```rust
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub enum PathError {
    InvalidRoot,
    OutsideRoot,
    Io(std::io::Error),
}

pub fn resolve_safe_path(base_dir: &Path, relative_name: &str) -> Result<PathBuf, PathError> {
    let root = base_dir.canonicalize().map_err(|_| PathError::InvalidRoot)?;
    let candidate = root.join(relative_name).canonicalize().map_err(PathError::Io)?;
    if !candidate.starts_with(&root) {
        return Err(PathError::OutsideRoot);
    }
    Ok(candidate)
}

pub fn debit_balance(balance: u64, amount: u64) -> Option<u64> {
    if amount == 0 {
        return None;
    }
    balance.checked_sub(amount)
}
```
