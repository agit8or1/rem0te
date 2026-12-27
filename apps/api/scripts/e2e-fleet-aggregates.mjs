#!/usr/bin/env node
/**
 * End-to-end proof that the dashboard overview and the device reports count
 * in the database what they counted in memory (v0.150,
 * ux.large-fleet-aggregates, §142; docs/server-sizing.md):
 *
 *   - a varied synthetic fleet (online, agent silent, offline, never seen;
 *     Windows, Linux, macOS, no platform; no inventory, a standard agent's
 *     scan fresh, stale or never, a signed agent's posture fresh or stale,
 *     updates pending or not, a restart pending or not or unknown; disks
 *     full, low, critical, unknown; warranty dates expired, within 30, 60
 *     and 90 days, later and unknown, with makers, serials good, padded,
 *     placeholder and missing; signed, standard and no agent, a device
 *     secret bound, empty or no RustDesk record; open, acknowledged and
 *     resolved alerts; an inactive computer that is never counted);
 *   - the reference is the 0.149 in-memory algorithm, written out below over
 *     the same reads and the API's own pure rules from dist
 *     (deviceCompliance, tally, connectivityOf, warrantyState, warrantyGap,
 *     endpointHealth, agentVersionView), over the computers the person may
 *     see;
 *   - the API's answer is compared with it field by field, for a Platform
 *     Admin (everything, and one business), a Business Owner (the business,
 *     and one site) and a technician whose grant names some of the
 *     business's computers and does not carry monitoring:alerts;
 *   - §49: online is counted from the heartbeat window, never from isOnline
 *     (a computer RustDesk reaches with its agent silent is agentSilent);
 *   - the patch report's list, the health report's list and the agent
 *     report's three lists are the same rows in the same order, and the
 *     health reasons with equal counts come in endpointHealth's own order.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-fleet-aggregates.mjs
 *
 * The benchmark (FLEET_BENCH=5000) seeds that many more computers in one
 * business of their own and times, for an owner of it, the 0.149 reads and
 * judgements (the reference) against the API's answer, median of five, and
 * checks the figures still agree. It writes only to that business and
 * removes it afterwards.
 *
 *   A schedule at a tenant's level (sec.reports-schedule-tenant-level, §142)
 *   - a Platform Admin schedules the Center's findings, device scores or PDF
 *     for one tenant: it is stored with the tenant, no customer and no site,
 *     and listed under that tenant with may.create; anyone else naming a
 *     tenant is a 404 (create and list), a tenant with a customer, another
 *     report or an unknown tenant is refused, a schedule never moves to or
 *     from a tenant, and 0139 refuses the shape written past the API;
 *   - the sweep sends the Center's own export as the owner rebuilt from the
 *     database, to the platform-wide confirmed list: only that tenant's
 *     computers, REPORT_EXPORTED with filters.tenantId and the schedule; an
 *     owner who is no longer a Platform Admin sends nothing and the schedule
 *     switches off (§42).
 *
 * Port 4441 (the API) and 4442 (an SMTP sink); 4443 is reserved for this
 * suite. Every sweep but the scheduled reports' is off, so the seeded rows
 * stay as written.
 *
 * INTEGRATION, not a real fleet: the rows are written the way the inventory
 * and heartbeat services write them.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { URLSearchParams, fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import { createSmtpSink } from './lib/smtp-sink.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.FLEET_AGGREGATES_API_PORT ?? 4441);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const BENCH = Number(process.env.FLEET_BENCH ?? 0);
if (BENCH && !(BENCH >= 100 && BENCH <= 20_000)) { console.error('FLEET_BENCH is 100–20000'); process.exit(2); }

const require = createRequire(import.meta.url);
const { deviceCompliance, tally, PATCH_INVENTORY_SELECT } = require(path.join(dist, 'patching', 'compliance.js'));
const { STALE_AFTER_MS } = require(path.join(dist, 'patching', 'summary.js'));
const { connectivityOf, HEARTBEAT_STALE_MS } = require(path.join(dist, 'common', 'connectivity.js'));
const { warrantyState, warrantyGap } = require(path.join(dist, 'warranty', 'vendors.js'));
const { endpointHealth, HEALTH_STATES } = require(path.join(dist, 'reports', 'endpoint-health.js'));
const { agentVersionView } = require(path.join(dist, 'common', 'agent-version-view.js'));

const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'fleet-aggregates-e2e-password-123';
const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR;

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);

// ── A deterministic fleet ───────────────────────────────────────────────────
let seed = 0x5eed150;
const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff; };
const pick = (xs) => xs[Math.floor(rnd() * xs.length) % xs.length];
const GUID = () => `${randomBytes(4).toString('hex')}-${randomBytes(2).toString('hex')}-${randomBytes(2).toString('hex')}-${randomBytes(2).toString('hex')}-${randomBytes(6).toString('hex')}`;
const SECURITY = '0fa1201d-4330-4fa8-8ae9-b877473b6441';
const postureUpdate = (i) => ({ updateId: GUID(), revision: 1, kb: `KB50${String(10000 + i)}`, title: `Fixture update ${i}`, classification: SECURITY, downloaded: rnd() < 0.5, rebootBehavior: 1, userInput: false, eulaAccepted: true, browseOnly: false, sizeBytes: 1000 + i });
const posture = (scannedAt, n, reboot) => ({
  schema: 'rem0te-patch-posture/1', scannedAt: scannedAt.toISOString(), updates: Array.from({ length: n }, (_, i) => postureUpdate(i)), history: [],
  reboot: { pending: reboot, sources: reboot ? ['windows_update'] : [] }, managers: [], autoUpdate: 'enabled',
});

/** One computer's columns and inventory, chosen by the PRNG. `now` is the seeding time. */
function fleetDevice(now, i, tag) {
  const seen = pick(['recent', 'recent', 'recent', 'silent', 'old', 'never']);
  const lastSeenAt = seen === 'recent' ? new Date(now - (1 + i % 25) * MIN - i) : seen === 'silent' ? new Date(now - 40 * MIN - i * 1000) : seen === 'old' ? new Date(now - (2 + i % 20) * DAY - i) : null;
  const isOnline = seen === 'never' ? rnd() < 0.2 : rnd() < 0.75;
  const platform = pick(['Windows 11 Pro', 'Windows 10 Pro', 'Windows Server 2022', 'Ubuntu 24.04', 'macOS 15.1', null]);
  const ch = pick(['signed', 'signed', 'standard', 'standard', 'none']);
  const agent = ch === 'signed' ? { updateChannel: 'signed', agentVersion: pick(['0.149.0', '0.148.0', '0.150.0']), agentSha256: pick([null, 'a'.repeat(64), 'b'.repeat(64)]), signedSeenAt: pick([new Date(now - DAY), new Date(now - 9 * DAY)]) }
    : ch === 'standard' ? { updateChannel: pick([null, 'legacy']), agentVersion: pick(['0.140.0', '0.149.0', '']), agentSha256: null, signedSeenAt: pick([null, null, new Date(now - 2 * DAY), new Date(now - 30 * DAY)]) }
      : { updateChannel: null, agentVersion: null, agentSha256: null, signedSeenAt: null };
  const wEnd = pick([null, null, -5, 10, 45, 80, 200]);
  const maker = pick([['Dell Inc.', 'Latitude 7440'], ['LENOVO', '21HD'], ['HP', 'EliteBook 840 G10'], ['Apple Inc.', 'MacBookPro18,1'], ['Microsoft Corporation', 'Surface Laptop 5'], ['VMware, Inc.', 'VMware Virtual Platform'], ['Acme Systems', 'Box 1'], [null, null]]);
  const serial = pick(['5CG1234XYZ', '  ABCD-1234  ', 'To Be Filled By O.E.M.', 'Default string', '0000000000', 'AB', null, 'Serial Number 1', `SN${i}${tag}`, ' PF3XYZ12　']);
  const inv = pick(['none', 'basic_fresh', 'basic_stale', 'basic_never', 'posture_fresh', 'posture_stale', 'posture_fresh']);
  const pendingN = pick([0, 0, 1, 3]);
  const inventory = inv === 'none' ? null : {
    manufacturer: maker[0], model: maker[1], serialNumber: serial,
    systemDiskTotalMb: pick([null, 250_000, 500_000, 1_000_000, 0]), systemDiskFreeMb: pick([null, 2_000, 30_000, 60_000, 400_000]),
    collectedAt: pick([null, new Date(now - HOUR)]),
    ...(inv.startsWith('basic') ? {
      updatesCheckedAt: inv === 'basic_fresh' ? new Date(now - (2 + i % 30) * HOUR) : inv === 'basic_stale' ? new Date(now - STALE_AFTER_MS - (1 + i % 50) * HOUR) : null,
      pendingUpdates: pick([Array.from({ length: pendingN }, (_, k) => ({ title: `Update ${k}`, kb: `KB${5000000 + k}`, severity: 'Important' })), null, { not: 'an array' }]),
      rebootRequired: pick([true, false, null]),
    } : {}),
    ...(inv.startsWith('posture') ? (() => {
      const at = inv === 'posture_fresh' ? new Date(now - (1 + i % 20) * HOUR) : new Date(now - STALE_AFTER_MS - (2 + i % 40) * HOUR);
      return {
        patchPosture: posture(at, pendingN, rnd() < 0.3), patchScannedAt: at,
        // A signed computer also carries the standard columns; the posture wins.
        updatesCheckedAt: pick([null, new Date(now - 100 * DAY)]), rebootRequired: pick([null, true]), pendingUpdates: pick([null, [{ title: 'old', kb: null, severity: null }]]),
      };
    })() : {}),
  };
  const node = pick(['bound', 'bound', 'empty', 'none']);
  return {
    hostname: `FA-${tag}-${String(i).padStart(5, '0')}`, lastSeenAt, isOnline, platform, ...agent,
    warrantyEndsAt: wEnd === null ? null : new Date(now + wEnd * DAY + i * 1000), serialNumber: pick([null, 'EPSERIAL01', '1234567']),
    warrantyLookupAt: pick([null, new Date(now - DAY)]), warrantyLookupResult: pick([null, 'NOT_FOUND', 'VENDOR_AUTH_FAILED', 'OK', 'TIMEOUT']),
    inventory, node,
  };
}

async function seedFleet(tenant, customer, sites, n, tag, now) {
  const rows = Array.from({ length: n }, (_, i) => fleetDevice(now, i, tag));
  const eps = [];
  for (let k = 0; k < rows.length; k += 500) {
    const part = rows.slice(k, k + 500);
    const made = await prisma.endpoint.createManyAndReturn({
      data: part.map((r, j) => ({
        tenantId: tenant.id, customerId: customer.id, siteId: pick([...sites.map((s) => s.id), null]), name: `fa-${tag}-${k + j}`, hostname: r.hostname,
        platform: r.platform, status: (k + j) % 97 === 13 ? 'ARCHIVED' : 'ACTIVE', isOnline: r.isOnline, lastSeenAt: r.lastSeenAt, isManaged: true, accessMode: 'ASSIGNED_USERS',
        agentVersion: r.agentVersion, updateChannel: r.updateChannel, agentSha256: r.agentSha256, signedSeenAt: r.signedSeenAt,
        warrantyEndsAt: r.warrantyEndsAt, warrantySource: r.warrantyEndsAt ? 'manual' : null, serialNumber: r.serialNumber, warrantyLookupAt: r.warrantyLookupAt, warrantyLookupResult: r.warrantyLookupResult,
      })),
      select: { id: true, hostname: true },
    });
    const byHost = new Map(made.map((m) => [m.hostname, m.id]));
    const inv = part.filter((r) => r.inventory).map((r) => ({ endpointId: byHost.get(r.hostname), ...r.inventory }));
    if (inv.length) await prisma.endpointInventory.createMany({ data: inv });
    const nodes = part.filter((r) => r.node !== 'none').map((r) => ({ endpointId: byHost.get(r.hostname), rustdeskId: String(100_000_000 + Math.floor(rnd() * 899_999_999)) + randomBytes(2).toString('hex').replace(/\D/g, ''), agentSecretHash: r.node === 'bound' ? randomBytes(32).toString('hex') : null }));
    if (nodes.length) await prisma.rustdeskNode.createMany({ data: nodes, skipDuplicates: true });
    eps.push(...made);
  }
  return eps;
}

/** Alerts on a share of the given computers, 1–3 each, every severity and state, some suppressed; the alert copies the computer's business and site. Returns how many. */
async function seedAlerts(eps, share) {
  const where = await prisma.endpoint.findMany({ where: { id: { in: eps.map((e) => e.id) } }, select: { id: true, customerId: true, siteId: true } });
  const at = new Map(where.map((x) => [x.id, x]));
  const rows = [];
  for (const e of eps) {
    if (rnd() >= share) continue;
    const ep = at.get(e.id);
    const k = 1 + Math.floor(rnd() * 3);
    for (let j = 0; j < k; j++) rows.push({ tenantId: tenant.id, customerId: ep.customerId, siteId: ep.siteId, endpointId: e.id, ruleKey: `fa-${sfx}`, kind: 'SERVICE_STOPPED', dedupKey: `fa-${sfx}-${e.id}-${j}`, severity: pick(['CRITICAL', 'WARNING', 'INFO']), title: 'Fixture', detail: {}, state: pick(['OPEN', 'OPEN', 'ACKNOWLEDGED', 'RESOLVED']), suppressed: rnd() < 0.15 });
  }
  for (let k = 0; k < rows.length; k += 1000) await prisma.monitorAlert.createMany({ data: rows.slice(k, k + 1000) });
  return rows.length;
}

/** 0.149's open alert read for the health report: a Prisma groupBy under the given alert where, counted per computer in memory. */
async function refAlertCounts(alertWhere, eps) {
  const g = await prisma.monitorAlert.groupBy({ by: ['endpointId', 'severity'], where: { AND: [alertWhere, { endpointId: { in: eps.map((e) => e.id) } }, { state: { in: ['OPEN', 'ACKNOWLEDGED'] } }] }, _count: { _all: true } });
  const m = new Map();
  for (const x of g) { const c = m.get(x.endpointId) ?? { critical: 0, warning: 0, info: 0 }; if (x.severity === 'CRITICAL') c.critical += x._count._all; else if (x.severity === 'WARNING') c.warning += x._count._all; else c.info += x._count._all; m.set(x.endpointId, c); }
  return m;
}

// ── The 0.149 algorithms (the reference) ────────────────────────────────────
const iso = (d) => (d ? d.toISOString() : null);
const label = (e) => e.hostname || e.name;
const byName = (a, b) => (a?.name ?? '￿').localeCompare(b?.name ?? '￿');
const agentType = (e) => (e.updateChannel === 'signed' ? 'signed' : e.agentVersion ? 'standard' : 'none');
const isWindows = (p) => !!p && /windows/i.test(p);
const RANK = { needs_updates: 0, stale_scan: 1, no_scan: 2, up_to_date: 3 };

/** The rows the 0.149 reports read: the visible computers with business, site, inventory and node. */
async function rowsOf(where) {
  const eps = await prisma.endpoint.findMany({ where });
  const ids = eps.map((e) => e.id);
  const [inv, nodes, custs, sites] = await Promise.all([
    prisma.endpointInventory.findMany({ where: { endpointId: { in: ids } } }),
    prisma.rustdeskNode.findMany({ where: { endpointId: { in: ids } }, select: { endpointId: true, agentSecretHash: true } }),
    prisma.customer.findMany({ where: { id: { in: [...new Set(eps.map((e) => e.customerId).filter(Boolean))] } }, select: { id: true, name: true } }),
    prisma.site.findMany({ where: { id: { in: [...new Set(eps.map((e) => e.siteId).filter(Boolean))] } }, select: { id: true, name: true } }),
  ]);
  const I = new Map(inv.map((x) => [x.endpointId, x])), N = new Map(nodes.map((x) => [x.endpointId, x]));
  const C = new Map(custs.map((x) => [x.id, x])), S = new Map(sites.map((x) => [x.id, x]));
  return eps.map((e) => ({ ...e, inventory: I.get(e.id) ?? null, rustdeskNode: N.get(e.id) ?? null, customer: e.customerId ? C.get(e.customerId) ?? null : null, site: e.siteId ? S.get(e.siteId) ?? null : null }));
}
const pickInv = (inv, sel) => (inv ? Object.fromEntries(Object.keys(sel).map((k) => [k, inv[k]])) : null);

function refPatch(eps, now) {
  const rows = eps.map((e) => ({
    device: { id: e.id, name: label(e) }, business: e.customer, site: e.site, platform: e.platform, windows: isWindows(e.platform), isOnline: e.isOnline, lastSeenAt: e.lastSeenAt,
    c: deviceCompliance(pickInv(e.inventory, PATCH_INVENTORY_SELECT), e, now),
  }));
  const summarise = (list) => {
    const fresh = list.filter((r) => r.c.freshness === 'fresh');
    return { ...tally(list.map((r) => r.c)), noScanNotWindows: list.filter((r) => r.c.state === 'no_scan' && !r.windows).length, restartPending: fresh.filter((r) => r.c.rebootRequired === true).length, pendingUpdates: fresh.reduce((n, r) => n + r.c.pendingCount, 0) };
  };
  const group = (key, make) => { const m = new Map(); for (const r of rows) { const k = key(r); const l = m.get(k) ?? []; l.push(r); m.set(k, l); } return [...m.values()].map((l) => ({ ...make(l[0]), ...summarise(l) })); };
  const attention = rows.filter((r) => r.c.state !== 'up_to_date').sort((a, b) => RANK[a.c.state] - RANK[b.c.state] || b.c.pendingCount - a.c.pendingCount || a.device.name.localeCompare(b.device.name));
  const scans = rows.map((r) => r.c.scanAt).filter(Boolean).sort((a, b) => a - b);
  const view = (r) => ({ device: r.device, business: r.business, site: r.site, platform: r.platform, windows: r.windows, state: r.c.state, source: r.c.source, scanAt: iso(r.c.scanAt), pendingCount: r.c.freshness === 'none' ? null : r.c.pendingCount, rebootRequired: r.c.rebootRequired, isOnline: r.isOnline, lastSeenAt: iso(r.lastSeenAt) });
  return {
    totals: summarise(rows), oldestScanAt: iso(scans[0]), newestScanAt: iso(scans[scans.length - 1]),
    byBusiness: group((r) => r.business?.id ?? '', (r) => ({ business: r.business })).sort((a, b) => byName(a.business, b.business)),
    bySite: group((r) => `${r.business?.id ?? ''}|${r.site?.id ?? ''}`, (r) => ({ business: r.business, site: r.site })).sort((a, b) => byName(a.business, b.business) || byName(a.site, b.site)),
    devices: attention.slice(0, 200).map(view), devicesTotal: attention.length,
  };
}

function refHealth(eps, now, silentDays, alertCounts) {
  const seeAlerts = !!alertCounts;
  const rows = eps.map((e) => {
    const c = deviceCompliance(pickInv(e.inventory, PATCH_INVENTORY_SELECT), e, now);
    const inv = e.inventory;
    const diskFreePercent = inv?.systemDiskTotalMb && inv.systemDiskFreeMb !== null && inv.systemDiskFreeMb !== undefined ? Math.round((1000 * inv.systemDiskFreeMb) / inv.systemDiskTotalMb) / 10 : null;
    const facts = {
      sinceSeenMs: e.lastSeenAt ? Math.max(0, now.getTime() - e.lastSeenAt.getTime()) : null, agent: agentType(e), windows: isWindows(e.platform),
      patch: c.state, pendingCount: c.freshness === 'none' ? 0 : c.pendingCount, rebootRequired: c.rebootRequired, diskFreePercent,
      alerts: seeAlerts ? alertCounts.get(e.id) ?? { critical: 0, warning: 0, info: 0 } : null,
    };
    return { device: { id: e.id, name: label(e) }, business: e.customer, site: e.site, platform: e.platform, lastSeenAt: e.lastSeenAt, facts, health: endpointHealth(facts, { reportingMs: HEARTBEAT_STALE_MS, silentDays }) };
  });
  const RANK_H = { unhealthy: 0, attention: 1, unknown: 2, healthy: 3 };
  const summarise = (l) => ({ total: l.length, ...Object.fromEntries(HEALTH_STATES.map((s) => [s, l.filter((r) => r.health.state === s).length])) });
  const sites = new Map();
  for (const r of rows) { const k = `${r.business?.id ?? ''}|${r.site?.id ?? ''}`; const l = sites.get(k) ?? []; l.push(r); sites.set(k, l); }
  const reasons = new Map();
  for (const r of rows) for (const x of r.health.reasons) { const v = reasons.get(x.code) ?? { code: x.code, level: x.level, count: 0 }; v.count++; reasons.set(x.code, v); }
  const notHealthy = rows.filter((r) => r.health.state !== 'healthy').sort((a, b) => RANK_H[a.health.state] - RANK_H[b.health.state] || b.health.reasons.length - a.health.reasons.length || a.device.name.localeCompare(b.device.name));
  const view = (r) => ({ device: r.device, business: r.business, site: r.site, platform: r.platform, lastSeenAt: iso(r.lastSeenAt), state: r.health.state, reasons: r.health.reasons.map((x) => ({ code: x.code, level: x.level, text: x.text })), agent: r.facts.agent, patch: r.facts.windows ? r.facts.patch : null, diskFreePercent: r.facts.diskFreePercent, alerts: r.facts.alerts });
  return {
    alertsVisible: seeAlerts, totals: summarise(rows),
    // Ties are compared modulo order: 0.149 listed equal counts in the order the rows were read.
    reasons: [...reasons.values()].sort((a, b) => RANK_H[a.level] - RANK_H[b.level] || b.count - a.count),
    bySite: [...sites.values()].map((l) => ({ business: l[0].business, site: l[0].site, ...summarise(l) })).sort((a, b) => byName(a.business, b.business) || byName(a.site, b.site)),
    devices: notHealthy.slice(0, 200).map(view), devicesTotal: notHealthy.length,
  };
}

function refAgents(eps, now, silentDays) {
  const silentBefore = now.getTime() - silentDays * DAY;
  const rows = eps.map((e) => ({
    device: { id: e.id, name: label(e) }, business: e.customer, site: e.site, platform: e.platform, windows: isWindows(e.platform), isOnline: e.isOnline, lastSeenAt: e.lastSeenAt,
    agent: { type: agentType(e), version: e.agentVersion, versionView: agentVersionView(e, null) },
    secret: !e.rustdeskNode ? 'no_rustdesk_record' : e.rustdeskNode.agentSecretHash ? 'bound' : 'none',
    inventoryAt: e.inventory?.collectedAt ?? null,
  }));
  const silent = (r) => !r.lastSeenAt || r.lastSeenAt.getTime() < silentBefore;
  const noSecret = (r) => r.secret !== 'bound';
  const nonWinNoInv = (r) => !r.windows && !r.inventoryAt;
  const summarise = (l) => ({ total: l.length, signed: l.filter((r) => r.agent.type === 'signed').length, standard: l.filter((r) => r.agent.type === 'standard').length, none: l.filter((r) => r.agent.type === 'none').length, noDeviceSecret: l.filter(noSecret).length, silent: l.filter(silent).length, nonWindowsNoInventory: l.filter(nonWinNoInv).length });
  const versions = new Map();
  for (const r of rows) {
    const shown = r.agent.versionView.label;
    const k = `${r.agent.type}|${shown ?? ''}|${r.agent.versionView.current}`;
    const v = versions.get(k) ?? { type: r.agent.type, version: shown, current: r.agent.versionView.current, recorded: [], count: 0 };
    if (r.agent.version && !v.recorded.includes(r.agent.version)) v.recorded.push(r.agent.version);
    v.count++; versions.set(k, v);
  }
  for (const v of versions.values()) v.recorded.sort((a, b) => b.localeCompare(a, undefined, { numeric: true }));
  const TYPE_ORDER = { signed: 0, standard: 1, none: 2 };
  const sites = new Map();
  for (const r of rows) { const k = `${r.business?.id ?? ''}|${r.site?.id ?? ''}`; const l = sites.get(k) ?? []; l.push(r); sites.set(k, l); }
  const view = (r) => ({ device: r.device, business: r.business, site: r.site, platform: r.platform, agent: r.agent, secret: r.secret, lastSeenAt: iso(r.lastSeenAt), isOnline: r.isOnline, inventoryAt: iso(r.inventoryAt) });
  const list = (pred, order) => { const l = rows.filter(pred).sort(order); return { total: l.length, rows: l.slice(0, 200).map(view) }; };
  const byLastSeen = (a, b) => (a.lastSeenAt?.getTime() ?? 0) - (b.lastSeenAt?.getTime() ?? 0) || a.device.name.localeCompare(b.device.name);
  const byDevice = (a, b) => a.device.name.localeCompare(b.device.name);
  return {
    totals: summarise(rows),
    versions: [...versions.values()].sort((a, b) => TYPE_ORDER[a.type] - TYPE_ORDER[b.type] || (b.version ?? '').localeCompare(a.version ?? '', undefined, { numeric: true }) || b.count - a.count),
    bySite: [...sites.values()].map((l) => ({ business: l[0].business, site: l[0].site, ...summarise(l) })).sort((a, b) => byName(a.business, b.business) || byName(a.site, b.site)),
    noDeviceSecret: list(noSecret, byDevice), silent: list(silent, byLastSeen), nonWindowsNoInventory: list(nonWinNoInv, byDevice),
  };
}

/** The overview's device figures, 0.149's loop. Alerts on the computers are passed in as 0.149 grouped them. */
function refOverview(eps, now, lookupsOn, alertByDevice) {
  const att = new Map();
  const flag = (e, score, reason) => {
    let a = att.get(e.id);
    if (!a) { a = { device: { id: e.id, name: label(e) }, business: e.customer, score: 0, reasons: [], isOnline: e.isOnline, connectivity: connectivityOf(e.isOnline, e.lastSeenAt, now.getTime()), lastSeenAt: iso(e.lastSeenAt) }; att.set(e.id, a); }
    a.score += score; a.reasons.push(reason);
  };
  const patch = { total: 0, fresh: 0, upToDate: 0, needsUpdates: 0, stale: 0, noScan: 0, newestScanAt: null, oldestFreshScanAt: null };
  const restart = [];
  const offline = [];
  const offlineByBiz = new Map();
  let online = 0, agentSilent = 0;
  for (const e of eps) {
    const c = connectivityOf(e.isOnline, e.lastSeenAt, now.getTime());
    if (c === 'online') online++;
    else if (c === 'agent_silent') { agentSilent++; flag(e, 1, 'silent'); }
    else { offline.push({ id: e.id, name: label(e), business: e.customer, lastSeenAt: iso(e.lastSeenAt) }); if (e.customer) offlineByBiz.set(e.customer.id, (offlineByBiz.get(e.customer.id) ?? 0) + 1); flag(e, 2, 'offline'); }
    const s = deviceCompliance(pickInv(e.inventory, PATCH_INVENTORY_SELECT), e, now);
    patch.total++;
    const at = s.scanAt;
    if (s.freshness === 'none') patch.noScan++;
    else if (s.freshness === 'stale') patch.stale++;
    else { patch.fresh++; if (s.state === 'up_to_date') patch.upToDate++; else patch.needsUpdates++; if (at && (!patch.oldestFreshScanAt || at < patch.oldestFreshScanAt)) patch.oldestFreshScanAt = at; }
    if (at && (!patch.newestScanAt || at > patch.newestScanAt)) patch.newestScanAt = at;
    // 0.165 added the device's site to each restart row; 0.179 brought the reference up to date.
    if (s.rebootRequired) { const stale = s.freshness !== 'fresh'; restart.push({ device: { id: e.id, name: label(e) }, business: e.customer, site: e.site, source: 'scan', evidenceAt: iso(at), stale }); flag(e, 1, 'restart'); }
  }
  for (const g of alertByDevice) { const e = eps.find((x) => x.id === g.endpointId); const w = g.severity === 'CRITICAL' ? 4 : g.severity === 'WARNING' ? 2 : 0; if (e && w) flag(e, w * g.count, 'alert'); }
  offline.sort((a, b) => (b.lastSeenAt ?? '').localeCompare(a.lastSeenAt ?? ''));
  const warranty = { expired: 0, within30: 0, within90: 0, unknown: 0, unknownFixable: 0 };
  for (const e of eps) {
    const w = warrantyState(e.warrantyEndsAt, now);
    if (w === 'expired') warranty.expired++;
    else if (w === 'unknown') {
      warranty.unknown++;
      const g = warrantyGap({ hasInventory: !!e.inventory, manufacturer: e.inventory?.manufacturer, model: e.inventory?.model, serial: e.inventory?.serialNumber ?? e.serialNumber, enabled: lookupsOn, lookupResult: e.warrantyLookupResult, lookupAt: e.warrantyLookupAt });
      if (g.settings) warranty.unknownFixable++;
    }
    if (w === 'expiring_30') warranty.within30++;
    if (w === 'expiring_30' || w === 'expiring_60' || w === 'expiring_90') warranty.within90++;
  }
  return {
    devices: { total: eps.length, online, agentSilent, reachable: online + agentSilent, offline: eps.length - online - agentSilent },
    offline, offlineByBiz, restart, warranty: { ...warranty, total: eps.length },
    patch: { total: patch.total, fresh: patch.fresh, upToDate: patch.upToDate, needsUpdates: patch.needsUpdates, stale: patch.stale, noScan: patch.noScan, newestScanAt: iso(patch.newestScanAt), oldestFreshScanAt: iso(patch.oldestFreshScanAt) },
    attention: [...att.values()].sort((a, b) => b.score - a.score || a.device.name.localeCompare(b.device.name)),
  };
}

// ── The API ─────────────────────────────────────────────────────────────────
const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), FRONTEND_URL: 'https://rmm.example.test', UPDATE_REPO_DIR: '/nonexistent-r150',
  MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off',
  AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', ENDPOINT_STALE_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off', RETENTION_SWEEP: 'off',
  WARRANTY_SWEEP: 'off', TRAY_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off',
  SMTP_ALLOW_LOCAL_RELAY: 'loopback', REPORT_SCHEDULE_SWEEP: BENCH ? 'off' : 'on', REPORT_SCHEDULE_SWEEP_SECONDS: '2',
};
const SINK_PORT = PORT + 1;
if ([3000, 3001, 4000, 4001, 443, 25, 465, 587].includes(SINK_PORT)) { console.error(`Refusing port ${SINK_PORT}`); process.exit(2); }
const { server: sinkServer, waitMail } = createSmtpSink();
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body } = {}) {
  await sleep(30);
  const h = { 'x-forwarded-for': s?.ip ?? ip(), 'content-type': 'application/json' };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  const r = await fetch(`${BASE}${p}`, { method, headers: h, body: body ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${BASE}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
async function stepUp(s) {
  const r = await fetch(`${BASE}/auth/step-up`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip, cookie: s.cookie }, body: J({ password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/step_up=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`step-up: ${r.status} ${await r.text()}`);
  return { ...s, stepUp: mm[1] };
}
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;

/** The first difference between two values, as a path, or null. */
function diff(a, b, p = '') {
  if (a === b) return null;
  if (typeof a !== typeof b || a === null || b === null || typeof a !== 'object') return `${p}: ${J(a)?.slice(0, 160)} ≠ ${J(b)?.slice(0, 160)}`;
  if (Array.isArray(a) !== Array.isArray(b)) return `${p}: array vs object`;
  const keys = [...new Set([...Object.keys(a), ...Object.keys(b)])];
  for (const k of keys) { const d = diff(a[k], b[k], `${p}.${k}`); if (d) return d; }
  return null;
}
const pickKeys = (o, keys) => Object.fromEntries(keys.map((k) => [k, o?.[k]]));
const ref = (x) => (x ? { id: x.id, name: x.name } : null);
const norm = (o) => JSON.parse(JSON.stringify(o, (k, v) => (v instanceof Date ? v.toISOString() : (k === 'business' || k === 'site') && v && typeof v === 'object' ? ref(v) : v)));
/** Equal-count reasons compared modulo order: 0.149 listed ties in the order rows were read. */
const reasonKey = (l) => [...l].sort((a, b) => a.level.localeCompare(b.level) || a.code.localeCompare(b.code));

const created = { businesses: [], users: [], alerts: [], tenants: [], recipients: [] };
let tenant;

async function compareFor(who, s, where, q, { alertsVisible, alertWhere }) {
  const now = new Date();
  const eps = await rowsOf(where);
  const qs = new URLSearchParams(q).toString();
  section(`${who}: ${eps.length} visible computers${qs ? ` (${qs})` : ''}`);
  const alertCounts = alertsVisible ? await refAlertCounts(alertWhere, eps) : null;

  // Patch compliance.
  let r = await req('GET', `/reports/patch-compliance${qs ? `?${qs}` : ''}`, { s });
  let want = norm(refPatch(eps, now));
  let got = norm(pickKeys(r.data, Object.keys(want)));
  check(r.status === 200 && !diff(got, want), `patch compliance: totals, customers, sites, scans and the list (${want.devicesTotal} not up to date) equal 0.149's`, r.status === 200 ? diff(got, want) : msg(r));

  // Endpoint health.
  r = await req('GET', `/reports/endpoint-health${qs ? `?${qs}${q.silentDays ? '' : ''}` : ''}`, { s });
  want = norm(refHealth(eps, now, Number(q.silentDays ?? 7), alertCounts));
  got = norm(pickKeys(r.data, Object.keys(want)));
  const wReasons = reasonKey(want.reasons), gReasons = reasonKey(got.reasons ?? []);
  delete want.reasons; const gotReasons = got.reasons; delete got.reasons;
  check(r.status === 200 && !diff(got, want), `endpoint health: totals, sites, the ${want.devicesTotal} not healthy listed equal 0.149's${alertsVisible ? ' (alerts counted)' : ' (alerts hidden)'}`, r.status === 200 ? diff(got, want) : msg(r));
  check(!diff(gReasons, wReasons), 'endpoint health: every reason with its count', `${diff(gReasons, wReasons)}\n      got  ${J(gReasons.map((x) => `${x.code}:${x.count}`))}\n      want ${J(wReasons.map((x) => `${x.code}:${x.count}`))}`);
  const ORDER = require(path.join(dist, 'reports', 'fleet-sql.js')).HEALTH_REASON_ORDER;
  const LV = { unhealthy: 0, attention: 1, unknown: 2 };
  check((gotReasons ?? []).every((x, i, l) => i === 0 || LV[l[i - 1].level] < LV[x.level] || (l[i - 1].level === x.level && (l[i - 1].count > x.count || (l[i - 1].count === x.count && ORDER.indexOf(l[i - 1].code) < ORDER.indexOf(x.code))))),
    'endpoint health: reasons by level, then count, equal counts in endpointHealth\'s own order', J(gotReasons));

  // Agent coverage.
  r = await req('GET', `/reports/agent-coverage${qs ? `?${qs}` : ''}`, { s });
  want = norm(refAgents(eps, now, Number(q.silentDays ?? 7)));
  got = norm(pickKeys(r.data, Object.keys(want)));
  // A recorded version of '' and none share one group (the key reads both as ''), labelled by whichever
  // row 0.149 happened to read first; compared as the same.
  for (const v of [...(want.versions ?? []), ...(got.versions ?? [])]) v.version = v.version || null;
  check(r.status === 200 && !diff(got, want), `agent coverage: totals, versions, sites and the three lists equal 0.149's (${want.noDeviceSecret.total} without a device secret, ${want.silent.total} silent)`, r.status === 200 ? diff(got, want) : msg(r));

  // The dashboard (whole-business views only: the overview has no site filter).
  if (q.siteId) return;
  r = await req('GET', `/dashboard/overview${q.businessId ? `?businessId=${q.businessId}` : ''}`, { s });
  const lookupsOn = (await prisma.warrantyVendor.findMany({ where: { enabled: true, secretEnc: { not: null } }, select: { vendor: true } })).map((v) => v.vendor);
  const abd = alertsVisible ? (await prisma.monitorAlert.groupBy({ by: ['endpointId', 'severity'], where: { AND: [alertWhere, { state: { in: ['OPEN', 'ACKNOWLEDGED'] } }, { suppressed: false }, { endpointId: { in: eps.map((e) => e.id) } }] }, _count: true })).map((g) => ({ endpointId: g.endpointId, severity: g.severity, count: g._count })) : [];
  const o = refOverview(eps, now, lookupsOn, abd);
  const d = r.data;
  check(r.status === 200 && !diff(pickKeys(d?.devices, ['total', 'online', 'agentSilent', 'reachable', 'offline']), o.devices),
    `dashboard: ${o.devices.total} computers, ${o.devices.online} online by the heartbeat window, ${o.devices.agentSilent} reachable with the agent silent (§49)`, r.status === 200 ? diff(pickKeys(d?.devices, ['total', 'online', 'agentSilent', 'reachable', 'offline']), o.devices) : msg(r));
  check(!diff(norm(d?.patch && pickKeys(d.patch, Object.keys(o.patch))), norm(o.patch)), 'dashboard: patch compliance (fresh, up to date, behind, stale, no scan, newest and oldest fresh scan)', diff(norm(d?.patch && pickKeys(d.patch, Object.keys(o.patch))), norm(o.patch)));
  check(!diff(d?.warranty, o.warranty), 'dashboard: warranty (expired, within 30 and 90 days, unknown, of those a lookup could answer)', diff(d?.warranty, o.warranty));
  // The offline list is the eight most recently seen; equal times (never seen) compared modulo order.
  const offKey = (l) => l.map((x) => `${x.lastSeenAt}|${x.id}`).sort();
  const ol = d?.devices?.offlineList ?? [];
  const lastW = o.offline[Math.min(7, o.offline.length - 1)]?.lastSeenAt ?? null;
  const sure = (l) => l.filter((x) => (x.lastSeenAt ?? '') > (lastW ?? ''));
  check(ol.length === Math.min(8, o.offline.length) && !diff(offKey(sure(ol)), offKey(sure(o.offline.slice(0, 8)))) && ol.every((x) => o.offline.some((y) => y.id === x.id && y.lastSeenAt === x.lastSeenAt)), 'dashboard: the offline list, most recently seen first', `${J(ol.map((x) => x.id))} vs ${J(o.offline.slice(0, 8).map((x) => x.id))}`);
  const rs = d?.restart;
  check(rs?.devices === o.restart.length && (rs?.list ?? []).every((x) => o.restart.some((y) => !diff(norm(x), norm(y)))), `dashboard: ${o.restart.length} restarts pending, each as 0.149 listed it`, J({ got: rs?.devices, want: o.restart.length }));
  // The attention queue: the device and alert flags (no action targets in this suite's businesses).
  const mine = (d?.attention ?? []).filter((a) => eps.some((e) => e.id === a.device.id));
  const strip = (a) => ({ id: a.device.id, name: a.device.name, score: a.score, n: a.reasons.length, connectivity: a.connectivity, lastSeenAt: a.lastSeenAt, isOnline: a.isOnline, business: a.business?.id ?? null });
  const wantAtt = o.attention.slice(0, 100).map(strip);
  check(!diff(mine.map(strip), wantAtt.slice(0, mine.length)) && mine.length === Math.min(100, o.attention.length), `dashboard: the attention queue (${Math.min(100, o.attention.length)} computers), scores and order as 0.149`, diff(mine.map(strip), wantAtt.slice(0, mine.length)));
}

async function benchmark(admin) {
  section(`Benchmark: ${BENCH} computers in one business`);
  const now0 = Date.now();
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const Bz = await prisma.customer.create({ data: { tenantId: tenant.id, name: `FA Bench ${sfx}` } });
  created.businesses.push(Bz.id);
  const sites = await Promise.all([1, 2, 3, 4].map((k) => prisma.site.create({ data: { tenantId: tenant.id, customerId: Bz.id, name: `Bench ${k} ${sfx}` } })));
  const t0 = performance.now();
  const benchEps = await seedFleet(tenant, Bz, sites, BENCH, `B${sfx}`, now0);
  // 0.152: open, acknowledged and resolved alerts on about a third of them, so the health report's alert count is measured.
  const benchAlerts = await seedAlerts(benchEps, 0.35);
  console.log(`  seeded ${BENCH} computers and ${benchAlerts} alerts in ${((performance.now() - t0) / 1000).toFixed(1)} s`);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const u = await prisma.user.create({ data: { email: `fa-bench-${sfx}@test.invalid`, passwordHash: hash, firstName: 'FA', lastName: 'bench', status: 'ACTIVE' } });
  created.users.push(u.id);
  await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: Bz.id, roleId: roleOwner.id } });
  const s = await login(u.email);
  const where = { customerId: Bz.id, status: 'ACTIVE' };
  const med = (xs) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];
  const time = async (f) => { const xs = []; for (let i = 0; i < 5; i++) { const t = performance.now(); await f(); xs.push(performance.now() - t); } return med(xs); };
  const lines = [];
  for (const [name, path_, refFn] of [
    ['dashboard', `/dashboard/overview?businessId=${Bz.id}`, async () => refOverview(await rowsOf(where), new Date(), [], [])],
    ['patch compliance', '/reports/patch-compliance', async () => refPatch(await rowsOf(where), new Date())],
    ['endpoint health', '/reports/endpoint-health', async () => { const eps = await rowsOf(where); return refHealth(eps, new Date(), 7, await refAlertCounts({ customerId: Bz.id }, eps)); }],
    ['agent coverage', '/reports/agent-coverage', async () => refAgents(await rowsOf(where), new Date(), 7)],
  ]) {
    await req('GET', path_, { s });
    const apiMs = await time(() => req('GET', path_, { s }));
    const refMs = await time(refFn);
    lines.push(`${name}: API ${apiMs.toFixed(0)} ms, the 0.149 reads and judgements ${refMs.toFixed(0)} ms (median of five, ${BENCH} computers)`);
    check(apiMs > 0, lines[lines.length - 1]);
  }
  {
    // The alert read alone: 0.151's Prisma groupBy over every visible id (the reference) and 0.152's count in the database.
    const fs2 = require(path.join(dist, 'reports', 'fleet-sql.js'));
    const ids = (await prisma.endpoint.findMany({ where, select: { id: true } })).map((e) => e.id);
    const oldMs = await time(() => refAlertCounts({ customerId: Bz.id }, ids.map((id) => ({ id }))));
    const newMs = await time(() => fs2.openAlertCounts(prisma, ids, { customerId: Bz.id, endpointIds: null, siteId: null }));
    const a = await refAlertCounts({ customerId: Bz.id }, ids.map((id) => ({ id })));
    const b = await fs2.openAlertCounts(prisma, ids, { customerId: Bz.id, endpointIds: null, siteId: null });
    lines.push(`open alert read alone: 0.151's groupBy ${oldMs.toFixed(0)} ms, 0.152's count in the database ${newMs.toFixed(0)} ms (median of five)`);
    check(a.size === b.size && [...a].every(([k, v]) => !diff(v, b.get(k))), lines[lines.length - 1], `${a.size} vs ${b.size}`);
  }
  await compareFor('Benchmark owner', s, where, {}, { alertsVisible: true, alertWhere: { customerId: Bz.id } });
  // The API process's memory after the reads (its resident set, from /proc).
  try {
    const { readFileSync } = await import('node:fs');
    const rss = Number(readFileSync(`/proc/${api.pid}/status`, 'utf8').match(/VmHWM:\s+(\d+)/)?.[1] ?? 0) / 1024;
    console.log(`  API peak resident set: ${rss.toFixed(0)} MB`);
  } catch { /* not Linux */ }
  console.log(`\n${lines.join('\n')}`);
}

async function all() {
  if (!BENCH) await new Promise((r, j) => { sinkServer.once('error', j); sinkServer.listen(SINK_PORT, '127.0.0.1', r); });
  tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const now0 = Date.now();

  section('Fixtures (synthetic): two businesses, three sites, a varied fleet, alerts');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `FA Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `FA Bravo ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const sitesA = [await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `North ${sfx}` } }), await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `South ${sfx}` } })];
  const sitesB = [await prisma.site.create({ data: { tenantId: tenant.id, customerId: B.id, name: `East ${sfx}` } })];
  const epsA = await seedFleet(tenant, A, sitesA, 260, `A${sfx}`, now0);
  const epsB = await seedFleet(tenant, B, sitesB, 90, `B${sfx}`, now0);
  check(epsA.length === 260 && epsB.length === 90, `${epsA.length + epsB.length} computers seeded (a few ARCHIVED, never counted)`);
  const nAlerts = await seedAlerts([...epsA, ...epsB], 0.3);
  check(nAlerts > 20, `${nAlerts} alerts on the computers (open, acknowledged, resolved, some suppressed)`);

  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, admin = false) => {
    const u = await prisma.user.create({ data: { email: `fa-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'FA', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    return u;
  };
  const admin = await mkUser('admin', true);
  const ownerA = await mkUser('owner-a');
  await prisma.membership.create({ data: { userId: ownerA.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id } });
  const tech = await mkUser('tech');
  const granted = epsA.filter((_, i) => i % 3 === 0).map((e) => e.id);
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: tech.id, capabilities: ['computers:view', 'reports:view'], endpointIds: granted } });

  // 0.152 (ux.health-report-alert-counts, §144): actors whose alert rule is not their computer rule.
  //   techAl: computers:view on the same third, monitoring:alerts on a different half (two assignments);
  //   techAll: both on the whole business; user: a Business User with monitoring:alerts and a quarter of the computers.
  const techAl = await mkUser('tech-alerts');
  const alertGranted = epsA.filter((_, i) => i % 2 === 0).map((e) => e.id);
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techAl.id, capabilities: ['computers:view'], endpointIds: granted } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techAl.id, capabilities: ['monitoring:alerts'], endpointIds: alertGranted } });
  const techAll = await mkUser('tech-all');
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techAll.id, capabilities: ['computers:view', 'monitoring:alerts'], endpointIds: [] } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  const user = await mkUser('user');
  await prisma.membership.create({ data: { userId: user.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view', 'monitoring:alerts'] } });
  const userEps = epsA.filter((_, i) => i % 4 === 1).map((e) => e.id);
  await prisma.computerAccess.createMany({ data: userEps.map((endpointId) => ({ tenantId: tenant.id, endpointId, userId: user.id })) });
  // Alerts whose own business or site is not the computer's (raised before the computer moved, or site-wide
  // copies): the report counts them by the alert's columns, as alertsWhere does, never by the computer's.
  const drift = [];
  for (const [i, e] of epsA.entries()) {
    if (i % 7 !== 0) continue;
    const ep = await prisma.endpoint.findUnique({ where: { id: e.id }, select: { siteId: true } });
    const other = sitesA.find((x) => x.id !== ep.siteId) ?? sitesA[0];
    drift.push({ tenantId: tenant.id, customerId: i % 21 === 0 ? B.id : A.id, siteId: i % 2 ? other.id : null, endpointId: e.id, ruleKey: `fa-${sfx}`, kind: 'SERVICE_STOPPED', dedupKey: `fa-${sfx}-drift-${e.id}`, severity: pick(['CRITICAL', 'WARNING']), title: 'Fixture (moved)', detail: {}, state: 'OPEN' });
  }
  await prisma.monitorAlert.createMany({ data: drift });
  check(drift.length > 10, `${drift.length} open alerts whose own business or site is not their computer's`);

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = { admin: await login(admin.email), ownerA: await login(ownerA.email), tech: await login(tech.email), techAl: await login(techAl.email), techAll: await login(techAll.email), user: await login(user.email) };
  const active = { status: 'ACTIVE' };

  if (BENCH) return benchmark(admin);

  await compareFor('Platform Admin, every business', s.admin, active, {}, { alertsVisible: true, alertWhere: {} });
  await compareFor('Platform Admin, one business', s.admin, { ...active, customerId: B.id }, { businessId: B.id }, { alertsVisible: true, alertWhere: { customerId: B.id } });
  await compareFor('Business Owner', s.ownerA, { ...active, customerId: A.id }, {}, { alertsVisible: true, alertWhere: { customerId: A.id } });
  await compareFor('Business Owner, one site, silent after 3 days', s.ownerA, { ...active, customerId: A.id, siteId: sitesA[0].id }, { siteId: sitesA[0].id, silentDays: '3' }, { alertsVisible: true, alertWhere: { customerId: A.id, siteId: sitesA[0].id } });
  const r = await req('GET', '/reports/endpoint-health', { s: s.tech });
  if (r.status === 403) {
    check(true, 'the technician\'s grant carries no reports capability here: the reports are refused, the dashboard is compared');
  } else {
    await compareFor('Technician with a grant naming a third of the computers, no monitoring:alerts', s.tech, { ...active, customerId: A.id, id: { in: granted } }, { businessId: A.id }, { alertsVisible: false });
  }
  if (r.status === 403) {
    const now = new Date();
    const eps = await rowsOf({ ...active, customerId: A.id, id: { in: granted } });
    const o = refOverview(eps, now, [], []);
    const d = (await req('GET', `/dashboard/overview?businessId=${A.id}`, { s: s.tech })).data;
    check(!diff(pickKeys(d?.devices, ['total', 'online', 'agentSilent', 'reachable', 'offline']), o.devices) && !diff(d?.warranty, o.warranty), `technician: the dashboard counts only the ${eps.length} computers the grant names`, J({ got: d?.devices, want: o.devices }));
  }

  // 0.152 (§144): the open alerts counted in the database, under each actor's own alert rule.
  await compareFor('Technician: computers:view on a third, monitoring:alerts on a different half', s.techAl, { ...active, customerId: A.id, id: { in: granted } }, { businessId: A.id }, { alertsVisible: true, alertWhere: { customerId: A.id, endpointId: { in: alertGranted } } });
  await compareFor('Technician: both on the whole business', s.techAll, { ...active, customerId: A.id }, { businessId: A.id }, { alertsVisible: true, alertWhere: { customerId: A.id } });
  await compareFor('Technician: both on the whole business, one site', s.techAll, { ...active, customerId: A.id, siteId: sitesA[1].id }, { businessId: A.id, siteId: sitesA[1].id }, { alertsVisible: true, alertWhere: { customerId: A.id, siteId: sitesA[1].id } });
  const userWhere = { computerAccess: { some: { userId: user.id } } };
  await compareFor('Business User with monitoring:alerts and a quarter of the computers', s.user, { ...active, customerId: A.id, ...userWhere }, {}, { alertsVisible: true, alertWhere: { customerId: A.id, endpoint: userWhere } });
  await compareFor('Business User, one site', s.user, { ...active, customerId: A.id, siteId: sitesA[0].id, ...userWhere }, { siteId: sitesA[0].id }, { alertsVisible: true, alertWhere: { customerId: A.id, siteId: sitesA[0].id, endpoint: userWhere } });
  {
    // The rule is the alert's own columns: a drifted alert is counted only where its own business and site say.
    const dist2 = require(path.join(dist, 'reports', 'fleet-sql.js'));
    const ids = epsA.map((e) => e.id);
    const all = await dist2.openAlertCounts(prisma, ids, { customerId: null, endpointIds: null, siteId: null });
    const asA = await dist2.openAlertCounts(prisma, ids, { customerId: A.id, endpointIds: null, siteId: null });
    const asB = await dist2.openAlertCounts(prisma, ids, { customerId: B.id, endpointIds: null, siteId: null });
    const none = await dist2.openAlertCounts(prisma, ids, { customerId: null, endpointIds: [], siteId: null });
    const sum = (m) => [...m.values()].reduce((n, c) => n + c.critical + c.warning + c.info, 0);
    const want = async (w) => prisma.monitorAlert.count({ where: { AND: [w, { endpointId: { in: ids } }, { state: { in: ['OPEN', 'ACKNOWLEDGED'] } }] } });
    check(sum(all) === await want({}) && sum(asA) === await want({ customerId: A.id }) && sum(asB) === await want({ customerId: B.id }) && sum(asB) > 0 && sum(none) === 0,
      'openAlertCounts: every open alert, by the alert\'s own business (B\'s copies on A\'s computers too), and an empty grant counts none', J({ all: sum(all), A: sum(asA), B: sum(asB), none: sum(none) }));
    const r = await req('GET', `/reports/endpoint-health?businessId=${A.id}`, { s: s.tech });
    check(r.status === 200 && r.data?.alertsVisible === false && (r.data?.devices ?? []).every((d) => d.alerts === null) && !(r.data?.reasons ?? []).some((x) => x.code === 'critical_alert' || x.code === 'warning_alert'),
      'without monitoring:alerts: alerts hidden (never zero), no alert reason counted', msg(r));
  }

  section('§49: online is the heartbeat window, never isOnline');
  const probe = epsA.find((_, i) => i % 3 === 1);
  const before = (await req('GET', `/dashboard/overview?businessId=${A.id}`, { s: s.ownerA })).data.devices;
  await prisma.endpoint.update({ where: { id: probe.id }, data: { isOnline: true, lastSeenAt: new Date(Date.now() - HEARTBEAT_STALE_MS - 5 * MIN) } });
  const mid = (await req('GET', `/dashboard/overview?businessId=${A.id}`, { s: s.ownerA })).data.devices;
  await prisma.endpoint.update({ where: { id: probe.id }, data: { isOnline: true, lastSeenAt: new Date(Date.now() - 5 * MIN) } });
  const after = (await req('GET', `/dashboard/overview?businessId=${A.id}`, { s: s.ownerA })).data.devices;
  check(mid.online + mid.agentSilent + mid.offline === before.total && after.online === mid.online + 1 && after.agentSilent === mid.agentSilent - 1,
    'a reachable computer whose last heartbeat is outside the window is agent silent; inside it, online', J({ before, mid, after }));

  await inventoryStateTwin(s, A, B, granted);
  await servicesRollup(s, A, B, admin, userWhere, granted);
  await tenantSchedules(s, A, admin);
}

/**
 * 0.279 (§286, dm.inventory-state): the inventory state is one rule, written
 * twice — common/inventory-state.ts inventoryStateOf and fleet-sql.ts
 * inventoryStateSql — and the two agree row by row: over the whole seeded
 * fleet (archived, online, agent silent, offline, never seen, seen 2–21 days
 * ago across the 14-day threshold), over boundary computers at exactly the
 * cutoff and a millisecond either side, and under three thresholds. Then
 * through the API: the device list's inventory filter (the SQL twin) and its
 * rows (the TypeScript rule) agree for each state and each actor, the states
 * partition what the actor sees, and no actor's state list holds another
 * business's computer.
 */
async function inventoryStateTwin(s, A, B, granted) {
  section('§286: the inventory state — inventoryStateOf and its SQL twin agree');
  const INV = require(path.join(dist, 'common', 'inventory-state.js'));
  const FS = require(path.join(dist, 'reports', 'fleet-sql.js'));
  const Z = await prisma.customer.create({ data: { tenantId: tenant.id, name: `FA Boundary ${sfx}` } });
  created.businesses.push(Z.id);
  const nowB = new Date(Date.now() + 60_000);
  const staleMs = INV.inventoryStaleMs(14);
  const mk = (name, o) => prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: Z.id, name: `fa-z-${name}-${sfx}`, isManaged: true, ...o }, select: { id: true } });
  const old = new Date(nowB.getTime() - 400 * DAY);
  const at = (ms) => new Date(nowB.getTime() - ms);
  await mk('cut', { status: 'ACTIVE', isOnline: false, lastSeenAt: at(staleMs), createdAt: old });
  await mk('cut-1', { status: 'ACTIVE', isOnline: false, lastSeenAt: at(staleMs + 1), createdAt: old });
  await mk('cut+1', { status: 'ACTIVE', isOnline: true, lastSeenAt: at(staleMs - 1), createdAt: old });
  await mk('never-old', { status: 'ACTIVE', isOnline: true, lastSeenAt: null, createdAt: old });
  await mk('never-new', { status: 'ACTIVE', isOnline: false, lastSeenAt: null, createdAt: at(DAY) });
  await mk('never-cut', { status: 'ACTIVE', isOnline: false, lastSeenAt: null, createdAt: at(staleMs) });
  await mk('pending', { status: 'PENDING_ENROLLMENT', isOnline: false, lastSeenAt: null, createdAt: old });
  await mk('dead-offline', { status: 'OFFLINE', isOnline: false, lastSeenAt: at(HOUR), createdAt: old });
  await mk('archived-fresh', { status: 'ARCHIVED', isOnline: true, lastSeenAt: at(MIN), createdAt: old });
  const rows = await prisma.endpoint.findMany({ where: { customerId: { in: [A.id, B.id, Z.id] } }, select: { id: true, status: true, isOnline: true, lastSeenAt: true, createdAt: true } });
  const ids = rows.map((e) => e.id);
  for (const days of [14, 3, 1]) {
    const ms = INV.inventoryStaleMs(days);
    const sql = await FS.inventoryStates(prisma, ids, nowB, ms);
    const bad = rows.filter((e) => INV.inventoryStateOf(e, ms, nowB.getTime()) !== sql.get(e.id));
    const seen = new Set(rows.map((e) => sql.get(e.id)));
    check(bad.length === 0 && sql.size === rows.length && INV.INVENTORY_STATES.every((x) => seen.has(x)),
      `${rows.length} computers, ${days}-day threshold: the SQL twin classifies every one as inventoryStateOf does, and all five states occur`, J(bad.slice(0, 3).map((e) => ({ id: e.id, ts: INV.inventoryStateOf(e, ms, nowB.getTime()), sql: sql.get(e.id) }))));
  }
  const byName = new Map((await prisma.endpoint.findMany({ where: { customerId: Z.id }, select: { id: true, name: true } })).map((e) => [e.name.replace(`fa-z-`, '').replace(`-${sfx}`, ''), e.id]));
  const z = await FS.inventoryStates(prisma, [...byName.values()], nowB, staleMs);
  const want = { cut: 'offline', 'cut-1': 'stale', 'cut+1': 'active', 'never-old': 'stale', 'never-new': 'offline', 'never-cut': 'offline', pending: 'pending', 'dead-offline': 'offline', 'archived-fresh': 'retired' };
  const zBad = Object.entries(want).filter(([k, v]) => z.get(byName.get(k)) !== v);
  check(zBad.length === 0, 'the boundary: a heartbeat at the cutoff is current, a millisecond older is stale; never seen counts from creation; pending and retired win', J(zBad.map(([k, v]) => `${k}: ${z.get(byName.get(k))} ≠ ${v}`)));

  section('§286: the device list\'s inventory filter (SQL) and its rows (TypeScript) agree, per actor');
  const listAll = async (sess, q) => {
    const out = [];
    for (let page = 1; page < 50; page++) {
      const r = await req('GET', `/endpoints/list?${new URLSearchParams({ ...q, status: 'all', pageSize: '200', page: String(page) })}`, { s: sess });
      if (r.status !== 200) return { status: r.status, rows: out, r };
      out.push(...r.data.rows);
      if (page >= r.data.pages) break;
    }
    return { status: 200, rows: out };
  };
  for (const [who, sess, q, mine] of [
    ['Business Owner of A', s.ownerA, {}, (id) => rows.some((e) => e.id === id)],
    ['Platform Admin, business B', s.admin, { businessId: B.id }, null],
    ['Technician with a third of A', s.tech, { businessId: A.id }, (id) => granted.includes(id)],
  ]) {
    const every = await listAll(sess, q);
    const seenIds = new Set(every.rows.map((r) => r.id));
    let agree = true, partition = 0;
    const where = [];
    for (const st of INV.INVENTORY_STATES) {
      const part = await listAll(sess, { ...q, inventory: st });
      partition += part.rows.length;
      if (part.status !== 200 || !part.rows.every((r) => r.inventory?.state === st && seenIds.has(r.id))) { agree = false; where.push(st); }
    }
    check(every.status === 200 && agree && partition === every.rows.length && every.rows.length > 0,
      `${who}: each state filter returns only rows the TypeScript rule calls that state, and the five partition the ${every.rows.length} visible computers`, J({ status: every.status, where, partition, total: every.rows.length }));
    const foreign = every.rows.filter((r) => (q.businessId ? r.business?.id !== q.businessId : r.business?.id !== A.id) || (mine && !mine(r.id)));
    check(foreign.length === 0, `${who}: no computer outside the actor's own scope in any state`, J(foreign.slice(0, 3).map((r) => r.id)));
  }
  const offline = await listAll(s.ownerA, { inventory: 'offline' }), stale = await listAll(s.ownerA, { inventory: 'stale' });
  check(offline.rows.length > 0 && stale.rows.length > 0 && !offline.rows.some((r) => stale.rows.some((x) => x.id === r.id)), `offline (${offline.rows.length}) and stale (${stale.rows.length}) are both present and disjoint`);
  const retired = await listAll(s.ownerA, { inventory: 'retired' });
  check(retired.rows.length > 0 && retired.rows.every((r) => r.status === 'ARCHIVED' && r.inventory.retiredReason === 'archived' && r.inventory.retiredAt), `the ${retired.rows.length} archived fixtures are retired, with the reason archived and a time (0226's trigger on a direct write)`);
}

/**
 * 0.286 (§293, rep.services-rollup): the agent coverage report's services by
 * customer, against a reference read row by row with Prisma over the same
 * visible computers: agent type, signed actions, patch policy, linked
 * backups, LAPS escrow per computer; monitor rules, MDM, session recording,
 * LAPS policy and auto-remediation per customer. Never another customer's.
 */
// 0.297.1 (§305): the customer-level flags (monitor rules, MDM, session recording, LAPS policy, remediation) only for a
// reader who sees every computer of the customer; otherwise null, and customerLevel 'withheld'.
const CUSTOMER_LEVEL = ['monitorRules', 'mdm', 'sessionRecording', 'lapsPolicy', 'remediation'];
async function refServices(where, whole = true) {
  const eps = await prisma.endpoint.findMany({ where, select: { id: true, customerId: true, updateChannel: true, agentVersion: true, agentActions: true, linuxWorkerActions: true, patchPolicyMode: true } });
  const ids = eps.map((e) => e.id);
  const [live, assets, escrows, globalRules] = await Promise.all([
    prisma.patchPolicyComputer.findMany({ where: { endpointId: { in: ids }, live: true }, select: { endpointId: true } }),
    prisma.backupProtectedAsset.findMany({ where: { endpointId: { in: ids } }, select: { endpointId: true } }),
    prisma.localAdminEscrow.findMany({ where: { endpointId: { in: ids }, state: 'current' }, select: { endpointId: true } }),
    prisma.monitorRule.count({ where: { enabled: true, scopeKey: 'global' } }),
  ]);
  const has = (l) => new Set(l.map((x) => x.endpointId));
  const L = has(live), BK = has(assets), ES = has(escrows);
  const plat = await prisma.platformSettings.findUnique({ where: { id: 'singleton' }, select: { sessionRecordingMode: true } });
  const by = new Map();
  for (const e of eps) {
    const g = by.get(e.customerId) ?? { business: e.customerId, computers: 0, agent: { signed: 0, standard: 0, none: 0 }, signedActions: 0, patch: { covered: 0, excluded: 0 }, backupsLinked: 0, lapsEscrowed: 0 };
    g.computers++;
    g.agent[e.updateChannel === 'signed' ? 'signed' : e.agentVersion ? 'standard' : 'none']++;
    if (e.agentActions.length || e.linuxWorkerActions.length) g.signedActions++;
    if (L.has(e.id)) g.patch.covered++;
    if (e.patchPolicyMode === 'exclude') g.patch.excluded++;
    if (BK.has(e.id)) g.backupsLinked++;
    if (ES.has(e.id)) g.lapsEscrowed++;
    by.set(e.customerId, g);
  }
  const out = [];
  for (const g of by.values()) {
    const c = g.business;
    const [own, mdm, mobile, rec, laps, rem, rules] = await Promise.all([
      prisma.monitorRule.count({ where: { enabled: true, customerId: c } }),
      prisma.mdmConnector.count({ where: { enabled: true, customerId: c } }),
      prisma.mobileDevice.count({ where: { customerId: c } }),
      c ? prisma.sessionRecordingSetting.findUnique({ where: { customerId: c } }) : null,
      c ? prisma.localAdminPolicy.findUnique({ where: { customerId: c } }) : null,
      c ? prisma.autoRemediationSetting.findUnique({ where: { customerId: c } }) : null,
      prisma.autoRemediationRule.count({ where: { customerId: c, status: 'ACTIVE' } }),
    ]);
    out.push({ ...g, monitorRules: { customer: c ? own : 0, global: globalRules }, mdm: { connectors: c ? mdm : 0, mobileDevices: c ? mobile : 0 },
      sessionRecording: rec ? { mode: rec.mode, source: 'customer' } : { mode: plat?.sessionRecordingMode ?? 'off', source: 'default' },
      lapsPolicy: !laps ? 'not_configured' : laps.enabled ? 'on' : 'off',
      remediation: { state: !rem ? 'not_configured' : rem.enabled ? 'on' : 'off', activeRules: c ? rules : 0 } });
  }
  for (const g of out) {
    g.customerLevel = whole ? 'shown' : 'withheld';
    if (!whole) for (const k of CUSTOMER_LEVEL) g[k] = null;
  }
  return out.sort((a, b) => String(a.business).localeCompare(String(b.business)));
}

async function servicesRollup(s, A, B, admin, userWhere, granted) {
  section('0.286 (§293): services by customer on the agent coverage report, equal to a row-by-row reference');
  const epsA = await prisma.endpoint.findMany({ where: { customerId: A.id, status: 'ACTIVE' }, select: { id: true }, orderBy: { id: 'asc' } });
  const epsB = await prisma.endpoint.findMany({ where: { customerId: B.id, status: 'ACTIVE' }, select: { id: true }, orderBy: { id: 'asc' } });
  await prisma.endpoint.updateMany({ where: { id: { in: epsA.filter((_, i) => i % 5 === 0).map((e) => e.id) } }, data: { agentActions: ['windows.service.restart@1'] } });
  await prisma.endpoint.updateMany({ where: { id: { in: epsB.filter((_, i) => i % 4 === 0).map((e) => e.id) } }, data: { linuxWorkerActions: ['linux.reboot@1'] } });
  await prisma.endpoint.updateMany({ where: { id: { in: epsA.filter((_, i) => i % 9 === 0).map((e) => e.id) } }, data: { patchPolicyMode: 'exclude' } });
  await prisma.monitorRule.create({ data: { scopeKey: `b:${A.id}`, customerId: A.id, key: `fa-svc-${sfx}`, kind: 'OFFLINE', name: 'FA offline', enabled: true, params: { minutes: 15 }, createdById: admin.id } });
  await prisma.localAdminPolicy.create({ data: { customerId: A.id, tenantId: tenant.id, enabled: true, accountName: 'rem0te-admin', updatedById: admin.id } });
  await prisma.autoRemediationSetting.create({ data: { customerId: B.id, tenantId: tenant.id, enabled: false, updatedById: admin.id } });
  await prisma.sessionRecordingSetting.create({ data: { customerId: B.id, tenantId: tenant.id, mode: 'unattended', retentionDays: 90, fps: 1 } });
  await prisma.mdmConnector.create({ data: { tenantId: tenant.id, customerId: A.id, provider: 'intune', externalTenantId: '00000000-0000-0000-0000-00000000fa01', enabled: true } }).catch(() => undefined);
  const active = { status: 'ACTIVE' };
  const pick = (l) => (l ?? []).map((x) => ({ ...x, business: x.business?.id ?? null })).sort((a, b) => String(a.business).localeCompare(String(b.business)));
  // 0.297.1 (§305, the owner's decision of 2026-12-24): `whole` is whether the reader sees every computer of A.
  // A site filter narrows what a whole-customer reader looks at, never what they may see: the flags stay.
  const siteA = (await prisma.site.findFirst({ where: { customerId: A.id }, orderBy: { id: 'asc' }, select: { id: true } })).id;
  for (const [who, sess, where, q, whole] of [
    ['Platform Admin, every business', s.admin, active, '', true],
    ['Platform Admin, one business', s.admin, { ...active, customerId: B.id }, `?businessId=${B.id}`, true],
    ['Business Owner of A', s.ownerA, { ...active, customerId: A.id }, '', true],
    ['Business Owner of A, one site', s.ownerA, { ...active, customerId: A.id, siteId: siteA }, `?siteId=${siteA}`, true],
    ['Business User, a quarter of A', s.user, { ...active, customerId: A.id, ...userWhere }, '', false],
    ['Technician, both on the whole of A', s.techAll, { ...active, customerId: A.id }, `?businessId=${A.id}`, true],
    ['Technician, a third of A', s.tech, { ...active, customerId: A.id, id: { in: granted } }, `?businessId=${A.id}`, false],
  ]) {
    const r = await req('GET', `/reports/agent-coverage${q}`, { s: sess });
    const got = pick(r.data?.services?.byCustomer);
    const want = await refServices(where, whole);
    check(r.status === 200 && !diff(got, want), `${who}: services by customer equal the reference (${want.length} customer${want.length === 1 ? '' : 's'}; customer-level flags ${whole ? 'shown' : 'withheld'})`, r.status === 200 ? diff(got, want) : msg(r));
    if (sess !== s.admin) check(got.every((x) => x.business === A.id), `${who}: only A appears`, J(got.map((x) => x.business)));
    check(r.status === 200 && !!r.data?.services?.definitions?.withheld === !whole && got.every((x) => x.customerLevel === (whole ? 'shown' : 'withheld') && CUSTOMER_LEVEL.every((k) => (x[k] === null) === !whole)),
      `${who}: ${whole ? 'every customer-level flag shown, no withheld note' : 'every customer-level flag null (never off or zero) with the withheld note; the per-device counts are their own computers\''}`, J({ def: r.data?.services?.definitions?.withheld ?? null, rows: got.map((x) => [x.customerLevel, x.lapsPolicy, x.mdm]) }));
  }
  const r = await req('GET', '/reports/agent-coverage', { s: s.admin });
  const a = r.data?.services?.byCustomer?.find((x) => x.business?.id === A.id);
  const b = r.data?.services?.byCustomer?.find((x) => x.business?.id === B.id);
  check(a?.lapsPolicy === 'on' && a?.remediation.state === 'not_configured' && b?.remediation.state === 'off' && b?.sessionRecording.mode === 'unattended' && b?.sessionRecording.source === 'customer' && a?.sessionRecording.source === 'default',
    'a setting with no row is "not configured", never off; an inherited recording mode says it is the default', J({ a, b }));
  check(!/price|invoice|eligib/i.test(J(r.data?.services?.byCustomer ?? [])), 'no price, invoice or eligibility figure in the roll-up');
}

async function tenantSchedules(s, A, admin) {
  section('A schedule at a tenant\'s level: a Platform Admin\'s, the Center\'s three reports, no customer');
  const T2 = await prisma.tenant.create({ data: { name: `FA Tenant ${sfx}`, slug: `fa-tenant-${sfx}` } });
  created.tenants.push(T2.id);
  const C2 = await prisma.customer.create({ data: { tenantId: T2.id, name: `FA Tango ${sfx}` } });
  created.businesses.push(C2.id);
  const t2eps = [];
  for (const k of [1, 2, 3]) {
    t2eps.push(await prisma.endpoint.create({ data: { tenantId: T2.id, customerId: C2.id, name: `fa-t2-${k}`, hostname: `FA-T2-${k}-${sfx}`, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, lastSeenAt: new Date(), isManaged: true, accessMode: 'ASSIGNED_USERS' } }));
  }
  const up = { admin: await stepUp(s.admin), ownerA: await stepUp(s.ownerA) };
  let r = await req('PUT', '/email/settings', { s: up.admin, body: { enabled: true, host: '127.0.0.1', port: SINK_PORT, tlsMode: 'none', username: `relay-${sfx}`, password: `Relay-${randomBytes(6).toString('hex')}`, fromAddress: `reports-${sfx}@example.test`, fromName: 'rem0te reports' } });
  check(r.status === 200, 'the relay is this test\'s loopback sink', msg(r));
  const noc = `noc-${sfx}@msp.example`;
  const rec = await prisma.emailRecipient.create({ data: { scopeKey: 'global', customerId: null, address: noc, verifiedAt: new Date(), addedById: admin.id } });
  created.recipients.push(rec.id);
  const body = (o = {}) => ({ report: 'security-devices', format: 'json', tenantId: T2.id, frequency: 'weekly', dayOfWeek: 1, time: '08:00', timeZone: 'UTC', attachCsv: true, recipientIds: [rec.id], ...o });

  r = await req('POST', '/reports/schedules', { s: up.ownerA, body: body() });
  check(r.status === 404, 'a Business Owner naming a tenant: 404, nothing said about it', msg(r));
  r = await req('GET', `/reports/schedules?tenantId=${T2.id}`, { s: s.ownerA });
  check(r.status === 404, 'and listing a tenant\'s schedules: 404', msg(r));
  r = await req('POST', '/reports/schedules', { s: up.admin, body: body({ businessId: A.id }) });
  check(r.status === 400, 'a tenant and a customer together are refused', msg(r));
  r = await req('POST', '/reports/schedules', { s: up.admin, body: body({ report: 'patch-compliance', format: 'csv' }) });
  check(r.status === 400 && code(r) === 'REPORT_NOT_AT_TENANT', 'a report that reads no tenant is refused (REPORT_NOT_AT_TENANT)', msg(r));
  r = await req('POST', '/reports/schedules', { s: up.admin, body: body({ report: 'security-vulnerable-devices' }) });
  check(r.status === 400 && code(r) === 'REPORT_NOT_AT_TENANT', 'and so is a vulnerability export (the vulnerability reads take no tenant)', msg(r));
  r = await req('POST', '/reports/schedules', { s: up.admin, body: body({ tenantId: 'cmnotatenant000000000000' }) });
  check(r.status === 404, 'an unknown tenant: 404', msg(r));
  r = await req('POST', '/reports/schedules', { s: up.admin, body: body() });
  const sch = r.data;
  check(r.status === 201 && sch?.tenantId === T2.id && sch.businessId === null && sch.siteId === null && sch.format === 'json', 'a Platform Admin schedules the tenant\'s device scores as JSON', msg(r));
  const row = await prisma.reportSchedule.findUnique({ where: { id: sch.id } });
  check(row?.reportTenantId === T2.id && row.tenantId === T2.id && row.customerId === null, 'stored with the tenant, no customer, tenantId the same tenant', J({ reportTenantId: row?.reportTenantId, tenantId: row?.tenantId, customerId: row?.customerId }));
  const aud0 = await prisma.activityLog.findFirst({ where: { action: 'REPORT_SCHEDULE_CHANGED', resourceId: sch.id } });
  check(aud0?.metadata?.reportTenantId === T2.id, 'the creation is audited with the tenant', J(aud0?.metadata));
  r = await req('GET', `/reports/schedules?tenantId=${T2.id}`, { s: s.admin });
  check(r.status === 200 && r.data?.may?.create === true && r.data.schedules.length === 1 && r.data.schedules[0].id === sch.id && r.data.tenants?.some((t) => t.id === T2.id),
    'listed under that tenant, may.create, with the tenants a Platform Admin may name', msg(r));
  r = await req('GET', `/reports/schedules?businessId=${A.id}`, { s: s.admin });
  check(r.status === 200 && !r.data.schedules.some((x) => x.id === sch.id), 'and not under a customer', msg(r));
  r = await req('GET', '/reports/schedules', { s: s.ownerA });
  check(r.status === 200 && (r.data.tenants ?? []).length === 0, 'a Business Owner is offered no tenant', J(r.data?.tenants));
  r = await req('PATCH', `/reports/schedules/${sch.id}`, { s: up.admin, body: { tenantId: null } });
  check(r.status === 400, 'a tenant\'s schedule never moves off the tenant', msg(r));
  r = await req('PATCH', `/reports/schedules/${sch.id}`, { s: up.admin, body: { report: 'patch-compliance', format: 'csv' } });
  check(r.status === 400 && code(r) === 'REPORT_NOT_AT_TENANT', 'nor to a report that reads no tenant', msg(r));
  r = await req('PATCH', `/reports/schedules/${sch.id}`, { s: up.admin, body: { report: 'security-findings', format: 'csv', filters: { status: 'fail' } } });
  check(r.status === 200 && r.data?.tenantId === T2.id && r.data.report === 'security-findings', 'an edit within the Center\'s reports keeps the tenant', msg(r));
  r = await req('PATCH', `/reports/schedules/${sch.id}`, { s: up.admin, body: { report: 'security-devices', format: 'json', filters: null } });
  check(r.status === 200 && r.data?.report === 'security-devices', 'and back', msg(r));
  let refused = false;
  try { await prisma.reportSchedule.update({ where: { id: sch.id }, data: { customerId: A.id } }); } catch { refused = true; }
  check(refused, '0139 refuses a tenant\'s schedule that names a customer (written past the API)');
  refused = false;
  try { await prisma.reportSchedule.update({ where: { id: sch.id }, data: { report: 'patch-compliance', format: 'csv' } }); } catch { refused = true; }
  check(refused, '0139 refuses a tenant\'s schedule of a report that reads no tenant');
  refused = false;
  try { await prisma.reportSchedule.update({ where: { id: sch.id }, data: { tenantId: tenant.id } }); } catch { refused = true; }
  check(refused, '0139 refuses a tenant\'s schedule whose tenantId is another tenant');

  section('The sweep sends the tenant\'s export, as the owner rebuilt, to the platform-wide list');
  const makeDue = (id) => prisma.reportSchedule.update({ where: { id }, data: { createdAt: new Date(Date.now() - 3 * DAY), nextRunAt: new Date(Date.now() - 30_000), dayOfWeek: new Date(Date.now() - 60_000).getUTCDay(), time: new Date(Date.now() - 60_000).toISOString().slice(11, 16) } });
  const waitDelivery = async (id, ms = 30_000) => { const t = Date.now(); while (Date.now() - t < ms) { const d = (await prisma.reportDelivery.findMany({ where: { scheduleId: id } })).find((x) => x.status !== 'sending'); if (d) return d; await sleep(300); } return null; };
  await makeDue(sch.id);
  const d = await waitDelivery(sch.id);
  const m = await waitMail((x) => x.to.includes(noc) && /Security device scores report/.test(x.subject), 30_000);
  let doc = null; try { doc = JSON.parse(m?.attachments?.[0]?.bytes?.toString('utf8') ?? ''); } catch { /* checked below */ }
  const text = J(doc ?? {});
  check(d?.status === 'sent' && d.rows === 3 && doc?.rows?.length === 3, 'sent once: the tenant\'s three computers', J({ d, rows: doc?.rows?.length }));
  check(t2eps.every((e) => text.includes(e.id) || text.includes(e.hostname)) && !text.includes(`FA-A${sfx}`) && !text.includes(A.name), 'only that tenant\'s computers, nothing of the other tenant', text.slice(0, 300));
  check(/tenantId=/.test(m?.text ?? '') && (m?.text ?? '').includes(T2.id) && (m?.subject ?? '').includes(T2.name), 'the mail names the tenant and links to the Center at its level', `${m?.subject} ${m?.text?.slice(0, 300)}`);
  const aud = await prisma.activityLog.findFirst({ where: { action: 'REPORT_EXPORTED', resourceId: 'security-devices', metadata: { path: ['scheduleId'], equals: sch.id } } });
  check(aud?.actorId === admin.id && aud.metadata?.filters?.tenantId === T2.id && aud.metadata.filters.customerId === null && aud.metadata.via === 'schedule' && aud.metadata.rows === 3 && aud.metadata.recipients === 1,
    'REPORT_EXPORTED as the owner, filters.tenantId the tenant, the schedule and its recipient count', J(aud?.metadata));
  check(!/FA-T2|Tango|FA Tenant/.test(J(aud?.metadata)), 'no name or device in the audit meta', J(aud?.metadata));

  // 0.303 (sec.app-lifecycle-exports-tenant-schedule; the owner's decision of 2026-12-27, §142): the end-of-support exports too.
  r = await req('POST', '/reports/schedules', { s: up.ownerA, body: body({ report: 'security-app-lifecycle-devices', dayOfWeek: 3 }) });
  check(r.status === 404, '0.303: an end-of-support export at a tenant\'s level is still a Platform Admin\'s (404 for a Business Owner)', msg(r));
  r = await req('POST', '/reports/schedules', { s: up.admin, body: body({ report: 'security-app-lifecycle-devices', dayOfWeek: 3 }) });
  const sch3 = r.data;
  check(r.status === 201 && sch3?.tenantId === T2.id && sch3.businessId === null && sch3.report === 'security-app-lifecycle-devices', '0.303: a Platform Admin schedules the tenant\'s end-of-support devices export', msg(r));
  let refusedLc = false;
  try { await prisma.reportSchedule.update({ where: { id: sch3.id }, data: { customerId: A.id } }); } catch { refusedLc = true; }
  check(refusedLc, '0.303: 0245 still refuses a tenant\'s schedule that names a customer');
  await makeDue(sch3.id);
  const d3 = await waitDelivery(sch3.id);
  const m3 = await waitMail((x) => x.to.includes(noc) && /end of support/i.test(x.subject), 30_000);
  let doc3 = null; try { doc3 = JSON.parse(m3?.attachments?.[0]?.bytes?.toString('utf8') ?? ''); } catch { /* checked below */ }
  const ids3 = (doc3?.rows ?? []).map((x) => x.device?.id).sort();
  check(d3?.status === 'sent' && d3.rows === 3 && J(ids3) === J(t2eps.map((e) => e.id).sort()), '0.303: sent once: the tenant\'s three computers and nothing of the other tenant', J({ d3, ids3, subject: m3?.subject }));
  const aud3 = await prisma.activityLog.findFirst({ where: { action: 'REPORT_EXPORTED', resourceId: 'security-app-lifecycle-devices', metadata: { path: ['scheduleId'], equals: sch3.id } } });
  check(aud3?.actorId === admin.id && aud3.metadata?.filters?.tenantId === T2.id && aud3.metadata.filters.customerId === null && aud3.metadata.via === 'schedule', '0.303: REPORT_EXPORTED as the owner, filters.tenantId the tenant', J(aud3?.metadata));

  r = await req('POST', '/reports/schedules', { s: up.admin, body: body({ report: 'security-summary', format: 'pdf', dayOfWeek: 2 }) });
  const sch2 = r.data;
  check(r.status === 201 && sch2?.tenantId === T2.id && sch2.format === 'pdf', 'the tenant\'s PDF report too', msg(r));
  await prisma.user.update({ where: { id: admin.id }, data: { isPlatformAdmin: false } });
  await makeDue(sch2.id);
  const t0 = Date.now();
  let off = null;
  while (Date.now() - t0 < 30_000) { off = await prisma.reportSchedule.findUnique({ where: { id: sch2.id } }); if (!off?.enabled) break; await sleep(300); }
  check(off && !off.enabled && /Platform Admin/.test(off.disabledReason ?? ''), 'an owner who is no longer a Platform Admin sends nothing; the schedule switches off', J({ enabled: off?.enabled, why: off?.disabledReason }));
  check((await prisma.activityLog.count({ where: { action: 'REPORT_EXPORTED', metadata: { path: ['scheduleId'], equals: sch2.id } } })) === 0, 'and nothing was exported');
  await prisma.user.update({ where: { id: admin.id }, data: { isPlatformAdmin: true } });
  await prisma.reportSchedule.deleteMany({ where: { reportTenantId: T2.id } });
}

try {
  await all();
} catch (e) {
  fail++; failures.push(String(e?.stack ?? e)); console.error(e);
  if (api?.log) console.error(api.log.slice(-2000));
} finally {
  await stopApi();
  await new Promise((r) => sinkServer.close(() => r())).catch(() => {});
  try {
    await prisma.reportSchedule.deleteMany({ where: { OR: [{ reportTenantId: { in: created.tenants } }, { customerId: { in: created.businesses } }, { ownerId: { in: created.users } }] } });
    await prisma.emailRecipient.deleteMany({ where: { id: { in: created.recipients } } });
    await prisma.smtpSettings.deleteMany({ where: { id: 'singleton' } });
    await prisma.monitorAlert.deleteMany({ where: { ruleKey: `fa-${sfx}` } });
    await prisma.sessionRecordingSetting.deleteMany({ where: { customerId: { in: created.businesses } } });
    for (const b of created.businesses) {
      await prisma.technicianAssignment.deleteMany({ where: { customerId: b } });
      await prisma.membership.deleteMany({ where: { customerId: b } });
      await prisma.endpoint.deleteMany({ where: { customerId: b } });
      await prisma.site.deleteMany({ where: { customerId: b } });
      await prisma.customer.delete({ where: { id: b } }).catch(() => {});
    }
    await prisma.user.deleteMany({ where: { id: { in: created.users } } });
    for (const t of created.tenants) await prisma.tenant.delete({ where: { id: t } }).catch((e) => console.error('tenant cleanup:', e?.message));
  } catch (e) { console.error('cleanup:', e?.message ?? e); }
  await prisma.$disconnect();
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
