# security-josjis Coding Style and Comment Rules

These rules apply whenever you write, edit, or review source code while `security-josjis` is enabled.

## Project formatter precedence

- Follow the repository's existing formatter and linter configuration (`.editorconfig`, `.prettierrc`, `eslint.config.*`, `pyproject.toml`, `ruff.toml`, `.golangci.yml`, `rustfmt.toml`, `checkstyle.xml`, `.php-cs-fixer.php`, `.clang-format`) for whitespace, quotes, line width, and import order.
- When no project formatter exists, apply the language's official ecosystem convention from the `code-style-syntax` skill.

## Cross-language syntax habits

- Prefer early returns and guard clauses over deeply nested `if`/`else` blocks.
- Use explicit types, strict equality (`===`, `!==`), and immutable bindings (`const`, `final`, `readonly`, `val`, default `let` in Rust) whenever the language supports them.
- Handle errors explicitly and fail closed on security boundaries. Never swallow exceptions or ignore error returns on authentication, authorization, validation, or I/O paths.
- Keep functions focused on one clear job with descriptive names instead of compensating for unclear structure with comments.
- Prefer parameterized queries, argument arrays (`shell: false`), allowlists, and standard cryptographic APIs over string interpolation or dynamic code execution (`eval`, `exec`, `shell=True`).

## Code comment hygiene (antislop-code)

- Ban decorative comment banners (`// ===== AUTH =====`, `# ----- HELPERS -----`), ALL CAPS labels, decorative emojis (`// ✅ Done`), and block end markers (`} // end if`).
- Ban comments that restate the next line, narrate steps (`// Step 1: Validate`), repeat function signatures, or leave vague placeholders (`// TODO: improve later`).
- Keep comments only when they record a non-obvious constraint, security invariant, protocol quirk, concurrency assumption, workaround, or legal notice that the code itself cannot show.
- Keep every kept comment to one short sentence-case line (two lines at most when the second carries a separate fact).
- When cleaning comments in existing code, modify comments only and leave executable logic untouched.

## Language-specific syntax lookup

When authoring, refactoring, or reviewing code in a specific language, load the `code-style-syntax` skill and read the matching language reference (`typescript-javascript`, `python`, `go`, `java-kotlin`, `php-laravel`, `csharp-dotnet`, `rust`, or `sql-shell-configs`).
