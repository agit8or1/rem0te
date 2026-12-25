#!/usr/bin/env node
/**
 * 0.298.1 (perf.capabilities-pause-batch): ticket-rmm-v1's GET /capabilities
 * reads every mapped business's containment pauses in ONE query, whatever the
 * number of organizations, with exactly the answers the per-kind reads gave.
 *
 * R16's capacity run (2026-12-25) found the revision-3 capabilities call
 * asking activePause five times per mapped organization, one after another:
 * 305 queries at 60 organizations, 1,257 at 250, 2,507 at 500 (p50 3.2 s).
 * containment/pause.ts pausedKindsByCustomer replaces that loop. Against a
 * scratch database, with random GLOBAL and BUSINESS pauses (some cleared,
 * some listing no kind it knows, some of a business not asked about):
 *
 *   - for 0, 1, 7, 60, 250 and 500 businesses, the answer for every business
 *     equals KINDS.filter((k) => activePause(db, k, id)), in KINDS order;
 *   - it makes exactly one query for any non-empty list (none for an empty
 *     one), counted from Prisma's own query events; the per-kind reads it
 *     replaces make 5 per business, counted the same way.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-capabilities-pauses.mjs
 *
 * Database only: no API, no network. Writes its own businesses and pauses
 * (tagged) and removes them.
 */
import { PrismaClient } from '@prisma/client';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const P = require(path.join(here, '..', 'dist', 'containment', 'pause.js'));
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }

const prisma = new PrismaClient({ log: [{ emit: 'event', level: 'query' }] });
let queries = 0;
prisma.$on('query', () => { queries++; });
const counted = async (fn) => { const q0 = queries; const r = await fn(); return { r, n: queries - q0 }; };

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  ✓ ${n}`); } else { fail++; failures.push(n); console.log(`  ✗ ${n}\n      ${String(d).slice(0, 600)}`); } };
const TAG = `capq-${randomBytes(3).toString('hex')}`;
// A fixed seed: the same pauses every run, so a failure is reproducible.
let seed = 20261225;
const rnd = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648; };
const pick = (l) => l.filter(() => rnd() < 0.35);

async function main() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const N = 500;
  const custs = [];
  for (let i = 0; i < N + 20; i += 100) {
    const batch = Array.from({ length: Math.min(100, N + 20 - i) }, (_, k) => ({ tenantId: tenant.id, name: `${TAG} ${i + k}` }));
    await prisma.customer.createMany({ data: batch });
  }
  custs.push(...(await prisma.customer.findMany({ where: { name: { startsWith: TAG } }, select: { id: true }, orderBy: { name: 'asc' } })).map((c) => c.id));
  const kinds = [...P.KINDS];
  const rows = [];
  for (const id of custs) {
    const r = rnd();
    if (r < 0.3) rows.push({ scope: 'BUSINESS', customerId: id, kinds: pick(kinds) });
    if (r < 0.1) rows.push({ scope: 'BUSINESS', customerId: id, kinds: pick(kinds), clearedAt: new Date() });
    if (r > 0.95) rows.push({ scope: 'BUSINESS', customerId: id, kinds: ['not-a-kind'] });
  }
  await prisma.containmentPause.createMany({ data: rows.map((x) => ({ ...x, reason: TAG, setById: TAG, setBy: 'msp' })) });
  const asked = custs.slice(0, N);
  const reference = async (ids) => {
    const out = new Map();
    for (const id of ids) { const l = []; for (const k of P.KINDS) if (await P.activePause(prisma, k, id)) l.push(k); out.set(id, l); }
    return out;
  };
  const sizes = [0, 1, 7, 60, 250, 500];
  const run = async (label) => {
    console.log(`\n${label}`);
    for (const n of sizes) {
      const ids = asked.slice(0, n);
      const got = await counted(() => P.pausedKindsByCustomer(prisma, ids));
      const want = await counted(() => reference(ids));
      const diff = ids.filter((id) => JSON.stringify(got.r.get(id)) !== JSON.stringify(want.r.get(id)));
      check(got.r.size === ids.length && diff.length === 0, `${n} businesses: every answer equals activePause per kind, in KINDS order`, diff.slice(0, 3).map((id) => `${id}: ${JSON.stringify(got.r.get(id))} vs ${JSON.stringify(want.r.get(id))}`).join('; '));
      check(got.n === (n ? 1 : 0) && want.n === 5 * n, `${n} businesses: ${got.n} quer${got.n === 1 ? 'y' : 'ies'} (the per-kind reads: ${want.n})`, JSON.stringify({ got: got.n, want: want.n }));
      if (n === 500) console.log(`      R16's capabilities path at 500 organizations: pause reads ${want.n} → ${got.n}`);
    }
    const dup = await counted(() => P.pausedKindsByCustomer(prisma, [asked[0], asked[0], asked[1]]));
    check(dup.n === 1 && dup.r.size === 2, 'a business named twice is answered once, still one query');
  };
  await run('Business pauses only (some cleared, some listing no known kind, some of businesses not asked about)');
  const g1 = await prisma.containmentPause.create({ data: { scope: 'GLOBAL', kinds: ['notifications'], reason: TAG, setById: TAG, setBy: 'msp' } });
  const g2 = await prisma.containmentPause.create({ data: { scope: 'GLOBAL', kinds: ['actions', 'remote'], reason: TAG, setById: TAG, setBy: 'msp', clearedAt: new Date() } });
  await run('With a GLOBAL pause in force (and a cleared one that is not)');
  const all = await P.pausedKindsByCustomer(prisma, asked);
  check([...all.values()].every((l) => l.includes('notifications')) && ![...all.values()].some((l) => l.includes('not-a-kind')), 'a GLOBAL pause reaches every business; an unknown kind never appears');
  await prisma.containmentPause.deleteMany({ where: { id: { in: [g1.id, g2.id] } } });
}

try {
  await main();
} catch (e) {
  fail++; failures.push(String(e?.stack ?? e)); console.error(e);
} finally {
  await prisma.containmentPause.deleteMany({ where: { reason: TAG } }).catch(() => {});
  await prisma.customer.deleteMany({ where: { name: { startsWith: TAG } } }).catch(() => {});
  await prisma.$disconnect();
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
