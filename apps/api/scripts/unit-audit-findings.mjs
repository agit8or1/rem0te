#!/usr/bin/env node
// Behavioural checks for historical security-review findings that had none
// (0.164, §155; docs/SECURITY-AUDIT.md's evidence table). Run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-audit-findings.mjs
//
// No database, no network. Each block names its finding:
//   - first review: ENCRYPTION_KEY zero default; placeholder secrets; cookies
//     not Secure in production;
//   - 0.13.0 M3 / 0.18.22 M1: the sign-in returnTo open redirect, both the
//     console's own check (apps/web/app/(auth)/login/page.tsx) and the API's
//     (auth/cookies.ts, used by SSO);
//   - 0.13.0 M4: /download matched as a prefix (apps/web/middleware.ts, apps/web/proxy.ts from 0.177);
//   - 0.13.0 L4: AES-GCM with a 16-byte nonce (common/secret-box.ts).

import { join, dirname } from 'node:path';
import { fileURLToPath, URL } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..', '..', '..');
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const read = (p) => readFileSync(join(root, p), 'utf8');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };

// ── First review: ENCRYPTION_KEY and placeholder secrets ─────────────────────
{
  const { validateConfig } = dist('config', 'configuration.js');
  const good = {
    DATABASE_URL: 'postgresql://x@127.0.0.1/x_test',
    JWT_SECRET: randomBytes(32).toString('hex'),
    LAUNCHER_TOKEN_SECRET: randomBytes(16).toString('hex'),
    ENCRYPTION_KEY: randomBytes(32).toString('hex'),
  };
  const refuses = (over) => { try { validateConfig({ ...good, ...over }); return false; } catch { return true; } };
  check('a valid configuration is accepted', !refuses({}));
  check('ENCRYPTION_KEY missing is refused', refuses({ ENCRYPTION_KEY: undefined }));
  check('ENCRYPTION_KEY of 64 zeros is refused', refuses({ ENCRYPTION_KEY: '0'.repeat(64) }));
  check('ENCRYPTION_KEY shorter than 32 bytes is refused', refuses({ ENCRYPTION_KEY: 'ab'.repeat(31) }));
  check('ENCRYPTION_KEY that is not hex is refused', refuses({ ENCRYPTION_KEY: 'g'.repeat(64) }));
  check('JWT_SECRET "change_me" is refused', refuses({ JWT_SECRET: 'change_me' }));
  check('JWT_SECRET "changeme…" (32+ characters) is refused', refuses({ JWT_SECRET: 'changeme-changeme-changeme-changeme' }));
  check('JWT_SECRET under 32 characters is refused', refuses({ JWT_SECRET: 'x'.repeat(31) }));
  check('LAUNCHER_TOKEN_SECRET "change_me" is refused', refuses({ LAUNCHER_TOKEN_SECRET: 'change_me' }));
  check('LAUNCHER_TOKEN_SECRET "ChangeMe…" is refused', refuses({ LAUNCHER_TOKEN_SECRET: 'ChangeMePlease1234' }));
}

// ── First review: cookies are Secure in production whatever COOKIE_SECURE says
{
  const cookies = dist('auth', 'cookies.js');
  const capture = () => { const set = []; return { set, res: { cookie: (name, value, opts) => set.push({ name, opts }) } }; };
  const run = (nodeEnv, cookieSecure) => {
    const saved = { NODE_ENV: process.env.NODE_ENV, COOKIE_SECURE: process.env.COOKIE_SECURE };
    process.env.NODE_ENV = nodeEnv;
    if (cookieSecure === undefined) delete process.env.COOKIE_SECURE; else process.env.COOKIE_SECURE = cookieSecure;
    const c = capture();
    cookies.setAccessCookie(c.res, 't'); cookies.setPartialCookie(c.res, 't'); cookies.setSsoStateCookie(c.res, 's');
    for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
    return c.set;
  };
  const prod = run('production', undefined);
  check('production: every session cookie is Secure with COOKIE_SECURE unset', prod.length === 3 && prod.every((c) => c.opts.secure === true), JSON.stringify(prod));
  const prodFalse = run('production', 'false');
  check('production: COOKIE_SECURE=false cannot switch Secure off', prodFalse.every((c) => c.opts.secure === true));
  check('every session cookie is HttpOnly', prod.every((c) => c.opts.httpOnly === true));
  check('access and partial tokens are SameSite=Strict', prod.filter((c) => c.name !== 'sso_state').every((c) => c.opts.sameSite === 'strict'));
  check('development without COOKIE_SECURE: not Secure (plain-HTTP dev servers keep working)', run('development', undefined).every((c) => c.opts.secure === false));
}

// ── 0.13.0 M3 / 0.18.22 M1: returnTo ─────────────────────────────────────────
const HOSTILE = [
  '//evil.example', '/\\evil.example', '\\\\evil.example', 'https://evil.example', 'javascript:alert(1)',
  '/\t/evil.example', '/\n/evil.example', '/..//evil.example', '/./..//evil.example', '', 'dashboard',
];
{
  const { safeReturnTo } = dist('auth', 'cookies.js');
  for (const h of HOSTILE.filter((h) => !h.startsWith('/..') && !h.startsWith('/./'))) {
    check(`API safeReturnTo refuses ${JSON.stringify(h)}`, safeReturnTo(h) === '/dashboard', safeReturnTo(h));
  }
  check('API safeReturnTo refuses a non-string and an over-long value', safeReturnTo(undefined) === '/dashboard' && safeReturnTo(`/${'a'.repeat(400)}`) === '/dashboard');
  check('API safeReturnTo keeps a same-site path with its query', safeReturnTo('/devices?q=1') === '/devices?q=1');
}
{
  // The console's own check, evaluated as written, in a window on one origin.
  const src = read('apps/web/app/(auth)/login/page.tsx');
  const start = src.indexOf('function safeReturnTo(requested: string): string {');
  const end = src.indexOf('\n}\n', start);
  check('the sign-in page defines safeReturnTo', start > 0 && end > start);
  const body = src.slice(start, end + 2).replace('(requested: string): string', '(requested)');
  const ORIGIN = 'https://portal.example.com';
  const fn = new Function('window', 'URL', `${body}; return safeReturnTo;`)({ location: { origin: ORIGIN } }, URL);
  for (const h of HOSTILE) check(`console safeReturnTo refuses ${JSON.stringify(h)}`, fn(h) === '/dashboard', fn(h));
  check('console safeReturnTo keeps a same-site path, query and hash', fn('/trmm?host=PC1#x') === '/trmm?host=PC1#x', fn('/trmm?host=PC1#x'));
  // Whatever it returns must resolve on this origin, never to another host.
  for (const h of [...HOSTILE, '/%2F%2Fevil.example', '/%5Cevil.example', '/a/../../evil']) {
    const out = fn(h);
    const resolved = new URL(out, ORIGIN);
    check(`console safeReturnTo(${JSON.stringify(h)}) stays on this origin and is not protocol-relative`, resolved.origin === ORIGIN && !/^\/[/\\]/.test(out), out);
  }
}

// ── 0.13.0 M4: /download is matched exactly, never as a prefix ───────────────
{
  const src = read('apps/web/proxy.ts');
  const arr = (name) => {
    const m = src.match(new RegExp(`const ${name} = (\\[[^\\]]*\\]);`));
    return m ? JSON.parse(m[1].replace(/'/g, '"')) : null;
  };
  const EXACT = arr('PUBLIC_EXACT'), PREFIXES = arr('PUBLIC_PREFIXES');
  check('the middleware has its two public lists', Array.isArray(EXACT) && Array.isArray(PREFIXES));
  check('the middleware decides by exact match or prefix, nothing else',
    /if \(PUBLIC_EXACT\.includes\(pathname\) \|\| PUBLIC_PREFIXES\.some\(\(p\) => pathname\.startsWith\(p\)\)\) \{/.test(src));
  const isPublic = (p) => EXACT.includes(p) || PREFIXES.some((x) => p.startsWith(x));
  for (const p of ['/download', '/quick', '/verify-email', '/login', '/support/abc']) check(`${p} is public`, isPublic(p));
  for (const p of ['/downloads', '/download/windows', '/downloadx', '/quick-connect', '/quickstart', '/verify-emails', '/dashboard', '/supports'])
    check(`${p} needs a session`, !isPublic(p));
  check('every prefix-matched entry ends in a slash or is a file, so it cannot swallow a sibling page',
    PREFIXES.every((p) => p.endsWith('/') || /\.[a-z]+$/.test(p) || p === '/login' || p === '/mfa'), JSON.stringify(PREFIXES));
}

// ── 0.13.0 L4: AES-GCM uses a 12-byte nonce ──────────────────────────────────
{
  const { sealSecret, openSecret } = dist('common', 'secret-box.js');
  const key = randomBytes(32).toString('hex');
  const sealed = sealSecret(key, 'rem0te-ai-key-v1', 'hello');
  const [iv, tag] = sealed.split(':');
  check('a sealed value carries a 12-byte nonce and a 16-byte tag', Buffer.from(iv, 'hex').length === 12 && Buffer.from(tag, 'hex').length === 16, sealed);
  check('two seals of the same text never share a nonce', sealSecret(key, 'rem0te-ai-key-v1', 'hello').split(':')[0] !== iv);
  check('it opens again', openSecret(key, 'rem0te-ai-key-v1', sealed) === 'hello');
  let tampered = false;
  try { openSecret(key, 'rem0te-ai-key-v1', `${iv}:${'0'.repeat(32)}:${sealed.split(':')[2]}`); } catch { tampered = true; }
  check('a changed tag is refused (the tag is verified)', tampered);
}

if (failures.length) {
  console.error(`\n${failures.length} FAILED (${passed} passed):`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`unit-audit-findings: ${passed} passed`);
