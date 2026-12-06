# Secure Remediation Patterns — TypeScript & JavaScript

## A01: IDOR & Missing Ownership Check
```ts
app.get('/api/invoices/:id', authMiddleware, async (req, res) => {
  const invoice = await db.invoice.findFirst({
    where: { id: req.params.id, tenantId: req.user.tenantId },
  });
  if (!invoice) {
    return res.status(404).json({ error: 'Not found' });
  }
  return res.json(invoice);
});
```

## A01 / A10:2021: SSRF Protection
```ts
import { lookup } from 'node:dns/promises';
import net from 'node:net';

const ALLOWED_HOSTS = new Set(['api.partner.example']);

function isPrivateIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return (
      a === 10 ||
      a === 127 ||
      a === 0 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168)
    );
  }
  const normalized = ip.toLowerCase();
  return normalized === '::1' || normalized.startsWith('fc') || normalized.startsWith('fd') || normalized.startsWith('fe80');
}

async function safeFetch(rawUrl: string): Promise<Response> {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:' || !ALLOWED_HOSTS.has(parsed.hostname)) {
    throw new Error('Blocked destination');
  }
  const records = await lookup(parsed.hostname, { all: true });
  if (records.some((r) => isPrivateIp(r.address))) {
    throw new Error('Blocked internal address');
  }
  return fetch(parsed.toString(), { redirect: 'error' });
}
```

## A02: CORS & Cookie Hardening
```ts
const allowedOrigins = new Set(['https://app.example.com']);
app.use(
  cors({
    origin: (origin, cb) => cb(null, Boolean(origin && allowedOrigins.has(origin))),
    credentials: true,
  }),
);

res.cookie('sid', sessionToken, {
  httpOnly: true,
  secure: true,
  sameSite: 'lax',
  path: '/',
});
```

## A04: Cryptographic Randomness & Authenticated Encryption
```ts
import crypto from 'node:crypto';

function generateToken(): string {
  return crypto.randomBytes(32).toString('base64url');
}

function encryptAesGcm(plaintext: Buffer, key: Buffer): { iv: Buffer; tag: Buffer; data: Buffer } {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { iv, tag: cipher.getAuthTag(), data };
}
```

## A05: Parameterized SQL, Safe Process Execution & XSS Defense
```ts
const result = await db.query('SELECT id, email FROM users WHERE email = $1', [email]);

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
const execFileAsync = promisify(execFile);
await execFileAsync('convert', [safeInputPath, 'output.png'], { shell: false });

import DOMPurify from 'dompurify';
const cleanHtml = DOMPurify.sanitize(userBio, { ALLOWED_TAGS: ['b', 'i', 'p', 'a'], ALLOWED_ATTR: ['href'] });
```

## A06: Path Traversal & Mass Assignment Prevention
```ts
import path from 'node:path';

function resolveSafePath(baseDir: string, userFilename: string): string {
  const resolvedBase = path.resolve(baseDir);
  const candidate = path.resolve(resolvedBase, userFilename);
  if (!candidate.startsWith(resolvedBase + path.sep)) {
    throw new Error('Invalid file path');
  }
  return candidate;
}

const { displayName, bio } = profileSchema.parse(req.body);
await db.user.update({ where: { id: req.user.id }, data: { displayName, bio } });
```

## A07: Strict JWT Verification
```ts
const jwtSecret = process.env.JWT_SECRET;
if (!jwtSecret || jwtSecret.length < 32) {
  throw new Error('JWT_SECRET must be configured with at least 32 bytes');
}
const payload = jwt.verify(token, jwtSecret, {
  algorithms: ['HS256'],
  issuer: 'auth.example.com',
  audience: 'api.example.com',
});
```

## A08: Prototype Pollution Prevention
```ts
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function safeAssign(target: Record<string, unknown>, source: Record<string, unknown>): Record<string, unknown> {
  for (const [key, value] of Object.entries(source)) {
    if (FORBIDDEN_KEYS.has(key)) {
      continue;
    }
    target[key] = value;
  }
  return target;
}
```

## A09 & A10: Redacted Logging & Fail-Closed Error Middleware
```ts
async function requireAdmin(req: Request, res: Response, next: NextFunction) {
  try {
    const allowed = await policyService.isAdmin(req.user.id);
    if (!allowed) {
      auditLogger.warn({ event: 'authz_denied', actorId: req.user.id, path: req.path });
      return res.status(403).json({ error: 'Forbidden' });
    }
    return next();
  } catch (err) {
    logger.error({ event: 'authz_check_error', actorId: req.user.id, requestId: req.id });
    return res.status(503).json({ error: 'Service unavailable' });
  }
}
```
