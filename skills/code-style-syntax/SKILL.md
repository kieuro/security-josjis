---
name: code-style-syntax
description: >-
  Applies official per-language code style, idiomatic syntax, security-first
  coding habits, and antislop-code comment hygiene across TypeScript/JavaScript,
  Python, Go, Java/Kotlin, PHP/Laravel, C#/.NET, Rust, SQL, Shell, and Config
  files. Use this skill when writing new code, refactoring syntax, enforcing
  language conventions, or cleaning up code style and comments.
---

# Code Style and Language Syntax Guide

Write clean, idiomatic, security-first code tailored to each language's official ecosystem standards while keeping comments concise and free of AI clutter.

## Step 1: Check Repository Formatting Config First

Before applying formatting rules, inspect the project root for existing style configs (`.editorconfig`, `.prettierrc*`, `eslint.config.*`, `pyproject.toml`, `ruff.toml`, `.golangci.yml`, `rustfmt.toml`, `.php-cs-fixer*`, `.editorconfig`, `checkstyle.xml`).

- If the repository defines formatting rules (indentation, quotes, semicolons, line width), follow the repository's config.
- Always enforce security-first syntax habits and comment hygiene regardless of formatter settings.

## Step 2: Load Only the Relevant Language Reference

Read only the reference file matching the files you are editing or reviewing:

| Language / Ecosystem | Reference Guide | Ecosystem Baseline |
| :--- | :--- | :--- |
| TypeScript & JavaScript (Node.js, React, Next.js) | [typescript-javascript.md](./references/typescript-javascript.md) | Strict TS, Prettier, ESLint |
| Python | [python.md](./references/python.md) | PEP 8, Ruff / Black, strict typing |
| Go | [go.md](./references/go.md) | `gofmt`, Effective Go |
| Java & Kotlin | [java-kotlin.md](./references/java-kotlin.md) | Google Java Style, Official Kotlin |
| PHP & Laravel | [php-laravel.md](./references/php-laravel.md) | PSR-12 / PER Coding Style, strict types |
| C# & .NET | [csharp-dotnet.md](./references/csharp-dotnet.md) | .NET C# Conventions, nullable enabled |
| Rust | [rust.md](./references/rust.md) | `rustfmt`, Clippy |
| SQL, Shell (Bash / PowerShell) & Configs | [sql-shell-configs.md](./references/sql-shell-configs.md) | Uppercase SQL, strict Bash/PowerShell, pinned YAML/Docker |

## Step 3: Apply Core Cross-Language Syntax Standards

1. **Control Flow**: Use guard clauses and early returns to keep nesting shallow (prefer at most 2 to 3 levels).
2. **Types & Mutability**: Prefer immutable bindings and explicit public function signatures; avoid untyped catch-alls (`any`, raw `dict`, `Object`, `dynamic`).
3. **Error Handling**: Catch specific errors, wrap context without leaking secrets to callers, and fail closed on auth, validation, or state-change failures.
4. **Security by Default**: Parameterize queries, pass process args as arrays without shell interpolation, validate external input at boundaries, and use CSPRNGs for tokens.

## Step 4: Enforce Comment Hygiene (`antislop-code`)

Review every comment in code you write or touch:
- Delete decorative banners, box headers, ALL CAPS labels, emojis, block end markers, step-by-step narration, obvious line restatements, signature-echo docblocks, and vague TODOs.
- Keep a comment only when it explains *why* a non-obvious constraint, security invariant, protocol detail, or workaround exists.
- Limit kept comments to one concise sentence-case line (two lines only if the second adds a distinct fact).
- When running a comment-only cleanup pass on existing code, never change executable code, imports, or control flow.

## Step 5: Verify Formatting and Tests

Run the project's formatter, linter, type-checker, or test command (for example `ruff check`, `tsc --noEmit`, `gofmt -l .`, `cargo clippy`, `dotnet build`, or `php -l`) when available to confirm clean syntax before finishing.
