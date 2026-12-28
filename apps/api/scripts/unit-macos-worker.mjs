#!/usr/bin/env node
/**
 * The macOS management worker, portal half (0.310, macos.management-worker,
 * the owner's decision of 2026-12-28):
 *
 *   - its signed targets, the portal's and the worker's the same;
 *   - what the computer page says about it: nothing for a computer that is
 *     not a Mac or whose worker never polled; not checking in, no published
 *     build, out of date or current, each in words;
 *   - migration 0300 keeps a Mac's report in its own columns, the digest is
 *     a credential column no computer answer carries.
 *
 * No database, no agent. Needs `nest build` (reads dist/).
 */
import path from 'node:path';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const ROOT = path.join(here, '..', '..', '..');
const cat = require(path.join(dist, 'actions/catalog.js'));
const mw = require(path.join(dist, 'actions/macos-worker.js'));
const cc = require(path.join(dist, 'endpoints/credential-columns.js'));
const goWorker = readFileSync(path.join(ROOT, 'tools/windows-installer/internal/action/worker.go'), 'utf8');

let passed = 0; const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const H = 'a'.repeat(64), H2 = 'b'.repeat(64);

// ── Targets ────────────────────────────────────────────────────────────────
check('the macOS targets, the same in the portal and the worker',
  cat.MACOS_WORKER_TARGETS.amd64 === 'macos/amd64/rem0te-macos-worker' && cat.MACOS_WORKER_TARGETS.arm64 === 'macos/arm64/rem0te-macos-worker'
    && goWorker.includes('"amd64": "macos/amd64/rem0te-macos-worker"') && goWorker.includes('"arm64": "macos/arm64/rem0te-macos-worker"'));
check('the Linux targets are unchanged', cat.LINUX_WORKER_TARGETS.amd64 === 'linux/amd64/rem0te-linux-worker');

// ── The computer page ──────────────────────────────────────────────────────
const now = new Date('2026-12-28T12:00:00Z');
const facts = (o = {}) => ({ platform: 'macos', macosWorkerVersion: '0.310.0', macosWorkerSha256: H, macosWorkerArch: 'arm64', macosWorkerSeenAt: new Date(now.getTime() - 60_000), macosWorkerUpdate: null, ...o });
const served = (a) => (a === 'arm64' ? { sha256: H } : null);
check('not a Mac: nothing', mw.macosWorkerView(facts({ platform: 'linux' }), served, now) === null && mw.macosWorkerView(facts({ platform: 'windows' }), served, now) === null);
check('a Mac whose worker never polled: nothing (no worker, nothing drawn)', mw.macosWorkerView(facts({ macosWorkerSeenAt: null }), served, now) === null);
check('current', mw.macosWorkerView(facts(), served, now)?.state === 'current');
check('another build: out of date, and it says how it updates', (() => { const v = mw.macosWorkerView(facts({ macosWorkerSha256: H2 }), served, now); return v?.state === 'outdated' && /Client updates/.test(v.detail); })());
check('no published build for its architecture', mw.macosWorkerView(facts({ macosWorkerArch: 'amd64' }), served, now)?.state === 'no_build'
  && mw.macosWorkerView(facts({ macosWorkerArch: 'ppc' }), served, now)?.state === 'no_build');
check('silent for longer than the fresh window: not checking in, before anything else',
  mw.macosWorkerView(facts({ macosWorkerSeenAt: new Date(now.getTime() - mw.MACOS_WORKER_FRESH_MS - 1), macosWorkerSha256: H2 }), served, now)?.state === 'stale'
    && mw.macosWorkerView(facts({ macosWorkerSeenAt: new Date(now.getTime() - mw.MACOS_WORKER_FRESH_MS) }), served, now)?.state === 'current');
check('the view carries no digest', !JSON.stringify(mw.macosWorkerView(facts(), served, now)).includes(H));

// ── Storage ────────────────────────────────────────────────────────────────
const mig = readFileSync(path.join(ROOT, 'apps/api/prisma/migrations/0300_macos_worker/migration.sql'), 'utf8');
check('migration 0300: its own columns, digest, architecture and report constrained',
  /ADD COLUMN "macosWorkerSeenAt" TIMESTAMP\(3\)/.test(mig) && /"macosWorkerSha256" ~ '\^\[0-9a-f\]\{64\}\$'/.test(mig)
    && /"macosWorkerArch" IN \('amd64', 'arm64'\)/.test(mig) && /"macosWorkerUpdate" ~ '\^\(installed\|committed\|rolled_back\|refused\|failed\) /.test(mig) && !/linuxWorker/.test(mig.replace(/^--.*$/gm, '')));
check('the digest is a credential column no computer answer carries', cc.ENDPOINT_CREDENTIAL_COLUMNS.includes('macosWorkerSha256')
  && !('macosWorkerSha256' in cc.stripEndpointCredentials({ macosWorkerSha256: H, macosWorkerVersion: '1' })));

if (failures.length) { console.error(`unit-macos-worker: ${failures.length} failed of ${passed + failures.length}`); for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
console.log(`unit-macos-worker: ${passed} passed`);
