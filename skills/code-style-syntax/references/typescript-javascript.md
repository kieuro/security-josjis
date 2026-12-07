# TypeScript and JavaScript Syntax and Style

Baseline: TypeScript `strict: true`, Prettier (2-space indent, trailing commas), ESLint recommended rules.

## Naming and structure

| Construct | Convention | Example |
| :--- | :--- | :--- |
| Variables, functions, methods | `camelCase` | `fetchInvoice`, `maxRetries` |
| Classes, interfaces, type aliases, React components | `PascalCase` | `InvoiceService`, `OrderSummary` |
| True module-level constants | `UPPER_SNAKE_CASE` | `MAX_UPLOAD_BYTES` |
| Files (modules / React components) | `kebab-case.ts` or match project (`PascalCase.tsx`) | `auth-guard.ts`, `UserMenu.tsx` |

## Idiomatic syntax rules

- Default to `const`; use `let` only when reassignment is required; never use `var`.
- Always use strict equality (`===`, `!==`) and explicit boolean checks.
- Prefer `unknown` over `any` for untrusted data (API bodies, parsed JSON, `catch (err: unknown)`), and narrow with runtime validators (`zod`, type guards) before use.
- Annotate exported function parameters and return types explicitly; let TypeScript infer obvious local variable types.
- Use `async`/`await` with `try`/`catch` instead of nested `.then()` chains, and always handle rejected promises.
- Prefer `import type { ... }` for type-only imports and `node:` prefixes for Node.js built-ins (`node:crypto`, `node:path`).
- Use early returns and optional chaining (`?.`) / nullish coalescing (`??`) instead of `||` when `0`, `""`, or `false` are valid values.
- In React/Next.js, keep components small, use stable unique keys (never array indices for reorderable lists), avoid mutating props or state directly, and validate Server Action inputs server-side.

## Security-first syntax

- Never use `eval()`, `new Function()`, or string arguments to `setTimeout`/`setInterval`.
- Use parameterized SQL or ORM query builders; never interpolate variables into SQL template literals.
- Block `__proto__`, `constructor`, and `prototype` keys when merging objects dynamically, or use `Map` / `Object.create(null)`.
- Use `crypto.randomBytes()` for tokens and `crypto.timingSafeEqual()` for secret comparisons.
- Avoid `dangerouslySetInnerHTML` unless sanitized with `DOMPurify.sanitize()`.

## Preferred example

```ts
import crypto from 'node:crypto';

interface SessionRecord {
  readonly id: string;
  readonly tenantId: string;
}

export function verifyWebhookSignature(payload: Buffer, headerSig: string, secret: string): boolean {
  if (!headerSig || !secret) {
    return false;
  }
  const expected = crypto.createHmac('sha256', secret).update(payload).digest();
  const provided = Buffer.from(headerSig, 'hex');
  if (expected.length !== provided.length) {
    return false;
  }
  return crypto.timingSafeEqual(expected, provided);
}

export async function getTenantSession(
  repo: { findById(id: string, tenantId: string): Promise<SessionRecord | null> },
  id: string,
  tenantId: string,
): Promise<SessionRecord | null> {
  if (!id || !tenantId) {
    return null;
  }
  return repo.findById(id, tenantId);
}
```
