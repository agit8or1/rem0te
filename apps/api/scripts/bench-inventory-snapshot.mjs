#!/usr/bin/env node
/**
 * Inventory snapshots at scale (0.285, §292, dm.inventory-snapshots). Manual,
 * not CI: it writes thousands of synthetic devices into a scratch database.
 *
 * For each size "<customers>/<endpoints>" it seeds that many customers and
 * devices (spread evenly; a mix of active, offline, stale, retired, pending and
 * excluded), starts its own API from dist/ with the monitoring sweep every 2 s
 * and the inventory snapshot step on, and measures:
 *
 *   - the daily pass: wall time from the API's first tick until every seeded
 *     customer has today's daily snapshot, and the snapshots per second;
 *   - one on-demand snapshot of the largest customer (POST, a Platform Admin),
 *     its time end to end;
 *   - reading that snapshot back through the public API page by page (1,000
 *     members a page, a computers:read key) and re-computing the digest: the
 *     time, and that it matches;
 *   - the tables' size on disk after the pass (pg_total_relation_size of
 *     InventorySnapshot and InventorySnapshotMember) and bytes per member;
 *   - the API's peak resident memory while it ran.
 *
 * MemAvailable is read every second; below 1.5 GB (lib/capacity.mjs) the size
 * is ABORTED, its API stopped, and the larger sizes are NOT RUN. Fixtures are
 * removed after each size (the snapshots go with their customers).
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name with scratch> node scripts/bench-inventory-snapshot.mjs 60/1200 250/5000 500/10000
 *
 * Port: SNAP_BENCH_PORT (default 5311). Refuses a database whose name lacks
 * "scratch" and the production ports.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { clearInterval, setInterval } from 'node:timers';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { belowFloor, parseMeminfo } from './lib/capacity.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch/.test(dbName)) { console.error(`Refusing database "${dbName}": its name must contain "scratch".`); process.exit(2); }
const PORT = Number(process.env.SNAP_BENCH_PORT ?? 5311);
if ([3000, 3001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sha = (s) => createHash('sha256').update(s).digest('hex');
const mem = () => parseMeminfo(readFileSync('/proc/meminfo', 'utf8')).availableMb;
const sizes = process.argv.slice(2).map((a) => { const [c, e] = a.split('/').map(Number); return { customers: c, endpoints: e }; }).filter((s) => s.customers > 0 && s.endpoints > 0);
if (!sizes.length) { console.error('usage: bench-inventory-snapshot.mjs <customers>/<endpoints> …'); process.exit(2); }

let api = null;
function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], {
    env: {
      ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB, JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
      ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
      AUDIT_SEALER: 'off', STALE_SWEEP: 'off', DEVICE_DUPLICATE_SWEEP: 'off', NETWORK_MONITOR_SWEEP: 'off', MONITOR_SWEEP: 'on', MONITOR_SWEEP_SECONDS: '2',
      MONITOR_OFFLINE_HOLD_SECONDS: '86400', INVENTORY_SNAPSHOT_SWEEP: 'on', VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  api.log = ''; api.stdout.on('data', (d) => { api.log = (api.log + d).slice(-20000); }); api.stderr.on('data', (d) => { api.log = (api.log + d).slice(-20000); });
}
async function stopApi() { if (api && api.exitCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); api = null; }
async function waitUp() {
  for (let i = 0; i < 200; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
const rssMb = () => { try { return Math.round(Number(/^VmRSS:\s+(\d+)/m.exec(readFileSync(`/proc/${api.pid}/status`, 'utf8'))?.[1] ?? 0) / 1024); } catch { return 0; } };

async function one(size, tenant, roles) {
  const tag = `SB${randomBytes(3).toString('hex')}`;
  const out = { ...size, status: 'RUN' };
  const ids = [];
  let aborted = false, peak = 0;
  const watch = setInterval(() => { if (belowFloor(mem())) aborted = true; if (api) peak = Math.max(peak, rssMb()); }, 1000);
  try {
    const now = Date.now();
    for (let c = 0; c < size.customers; c++) ids.push((await prisma.customer.create({ data: { tenantId: tenant.id, name: `${tag} C${c}` } })).id);
    const per = Math.floor(size.endpoints / size.customers), extra = size.endpoints - per * size.customers;
    const big = ids[0];
    for (let c = 0; c < size.customers; c++) {
      const n = per + (c === 0 ? extra : 0);
      const rows = Array.from({ length: n }, (_, i) => {
        const k = i % 20;
        return {
          tenantId: tenant.id, customerId: ids[c], name: `${tag}-${c}-${i}`, platform: k % 5 === 4 ? 'linux' : 'Windows', deviceClass: k % 7 === 0 ? 'SERVER' : 'WORKSTATION',
          status: k === 19 ? 'ARCHIVED' : k === 18 ? 'PENDING_ENROLLMENT' : 'ACTIVE', retiredReason: k === 19 ? 'decommissioned' : null,
          isOnline: k < 15, lastSeenAt: new Date(k === 17 ? now - 30 * 86_400_000 : now - (k < 15 ? 60_000 : 3 * 3_600_000)),
          billingExclusion: k === 3 ? 'lab' : 'none', billingExclusionAt: k === 3 ? new Date(now) : null, agentVersion: '0.285.0', updateChannel: 'signed', accessMode: 'COMPANY_WIDE', isManaged: true,
        };
      });
      for (let i = 0; i < rows.length; i += 2000) await prisma.endpoint.createMany({ data: rows.slice(i, i + 2000) });
    }
    if (aborted) throw new Error('ABORTED: memory below the floor while seeding');

    const admin = await prisma.user.create({ data: { email: `sb-admin-${tag.toLowerCase()}@test.invalid`, passwordHash: await argon2.hash('snap-bench-password-1', { type: argon2.argon2id }), firstName: 'SB', lastName: 'Admin', status: 'ACTIVE', isPlatformAdmin: true } });
    const owner = await prisma.user.create({ data: { email: `sb-owner-${tag.toLowerCase()}@test.invalid`, passwordHash: 'x', firstName: 'SB', lastName: 'Owner', status: 'ACTIVE' } });
    await prisma.membership.create({ data: { userId: owner.id, tenantId: tenant.id, customerId: big, roleId: roles.owner.id } });
    const raw = `rk_${randomBytes(24).toString('hex')}`;
    await prisma.apiKey.create({ data: { tenantId: tenant.id, customerId: big, createdById: owner.id, name: `sb ${tag}`, keyHash: sha(raw), keyPrefix: raw.slice(0, 12), scopes: ['computers:read'] } });

    const t0 = Date.now();
    startApi();
    await waitUp();
    const up = Date.now();
    let done = 0;
    for (;;) {
      if (aborted) throw new Error('ABORTED: memory below the floor during the daily pass');
      done = await prisma.inventorySnapshot.count({ where: { customerId: { in: ids }, trigger: 'daily' } });
      if (done >= ids.length) break;
      if (Date.now() - up > 30 * 60_000) throw new Error(`daily pass incomplete after 30 minutes (${done}/${ids.length})`);
      await sleep(500);
    }
    out.dailyPassSeconds = Math.round((Date.now() - up) / 100) / 10;
    out.snapshotsPerSecond = Math.round((ids.length / Math.max(0.1, out.dailyPassSeconds)) * 10) / 10;
    out.apiStartSeconds = Math.round((up - t0) / 100) / 10;

    const login = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': '10.250.0.1' }, body: JSON.stringify({ email: admin.email, password: 'snap-bench-password-1' }) });
    const cookie = `access_token=${(login.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/)?.[1]}`;
    const t1 = Date.now();
    const pr = await fetch(`${API}/inventory/snapshots`, { method: 'POST', headers: { 'content-type': 'application/json', cookie, 'x-forwarded-for': '10.250.0.2' }, body: JSON.stringify({ businessId: big }) });
    const pj = await pr.json();
    out.onDemandLargestMs = Date.now() - t1;
    out.largestMembers = pj?.data?.member_count ?? null;
    if (pr.status !== 201) throw new Error(`on-demand snapshot: HTTP ${pr.status} ${JSON.stringify(pj).slice(0, 200)}`);

    const t2 = Date.now();
    const members = []; let cursor = null; let pages = 0;
    for (;;) {
      const r = await fetch(`${API}/pub/v1/inventory/snapshots/${pj.data.snapshot_id}?limit=1000${cursor ? `&cursor=${cursor}` : ''}`, { headers: { authorization: `Bearer ${raw}`, 'x-forwarded-for': '10.250.0.3' } });
      const j = await r.json();
      if (r.status !== 200) throw new Error(`read: HTTP ${r.status}`);
      members.push(...j.data.members); pages++;
      cursor = j.data.nextCursor;
      if (!cursor) break;
    }
    out.readAndVerifyMs = Date.now() - t2;
    out.readPages = pages;
    out.digestMatches = sha(JSON.stringify(members)) === pj.data.digest && members.length === pj.data.member_count;

    const [sz] = await prisma.$queryRaw`SELECT pg_total_relation_size('"InventorySnapshot"')::bigint AS s, pg_total_relation_size('"InventorySnapshotMember"')::bigint AS m`;
    const memberRows = await prisma.inventorySnapshotMember.count();
    out.snapshotTableKb = Math.round(Number(sz.s) / 1024);
    out.memberTableKb = Math.round(Number(sz.m) / 1024);
    out.memberRows = memberRows;
    out.bytesPerMember = memberRows ? Math.round(Number(sz.m) / memberRows) : null;
    out.apiPeakRssMb = peak;
    out.minAvailableMb = mem();
  } catch (e) {
    out.status = /ABORTED/.test(String(e.message)) ? 'ABORTED' : 'FAILED';
    out.error = String(e.message).slice(-400);
  } finally {
    clearInterval(watch);
    await stopApi();
    // The snapshots go with their customers (0232's guard allows exactly that).
    await prisma.apiKey.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } });
    await prisma.user.deleteMany({ where: { email: { startsWith: 'sb-', endsWith: `${tag.toLowerCase()}@test.invalid` } } }).catch(() => {});
  }
  return out;
}

const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
const roles = { owner: await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } }) };
const results = [];
let stop = false;
for (const s of sizes) {
  if (stop) { results.push({ ...s, status: 'NOT RUN', error: 'a smaller size was aborted or failed' }); continue; }
  if (belowFloor(mem())) { results.push({ ...s, status: 'NOT RUN', error: `MemAvailable ${mem()} MB is below the floor` }); stop = true; continue; }
  console.error(`size ${s.customers}/${s.endpoints}…`);
  const r = await one(s, tenant, roles);
  results.push(r);
  console.error(JSON.stringify(r));
  if (r.status !== 'RUN') stop = true;
}
console.log(JSON.stringify({ basis: 'simulated: synthetic devices on a scratch database on this shared host', results }, null, 2));
await prisma.$disconnect();
