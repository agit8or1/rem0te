#!/usr/bin/env node
// Tests for the Linux patching overview, report and notices (0.277, §283,
// §284; pm.linux-dashboard, pm.linux-compliance-report, pm.linux-notices),
// run against dist:
//
//   node apps/api/scripts/unit-linux-overview.mjs
//
// What opens, keeps and closes a notice; when a required reboot is overdue
// and when its clock starts; the report's columns and cells (unknown said,
// never blank or compliant). No database, no portal, no network.

import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const L = require(join(here, '..', 'dist', 'linux-overview', 'linux-overview.js'));
const N = require(join(here, '..', 'dist', 'linux-overview', 'linux-notices.service.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = JSON.stringify;
const H = 3_600_000;
const now = new Date('2026-12-23T12:00:00Z');

// ── Notices: open, keep, close ──────────────────────────────────────────────
{
  const c = (kind, subjectKey, customerId = 'c1') => ({ customerId, tenantId: null, kind, subjectKey, title: 't', detail: 'd' });
  const r = L.reconcile([{ kind: 'rollout_halted', subjectKey: 'pve_rollout:a', customerId: 'c1' }, { kind: 'reboot_overdue', subjectKey: 'endpoint:x', customerId: 'c1' }],
    [c('rollout_halted', 'pve_rollout:a'), c('backup_stale', 'pve_cluster:k'), c('rollout_halted', 'pve_rollout:a', 'c2')]);
  check('a condition already open is kept, never opened (or mailed) twice', r.toKeep.length === 1 && r.toKeep[0].subjectKey === 'pve_rollout:a' && r.toKeep[0].customerId === 'c1');
  check('a new condition opens; the same subject of another customer is its own', j(r.toOpen.map((x) => `${x.customerId}:${x.kind}`).sort()) === j(['c1:backup_stale', 'c2:rollout_halted']));
  check('an open notice whose condition is gone closes', r.toClose.length === 1 && r.toClose[0].kind === 'reboot_overdue');
  const dup = L.reconcile([], [c('step_failed', 'linux_txn:1'), c('step_failed', 'linux_txn:1')]);
  check('the same condition found twice opens once', dup.toOpen.length === 1);
  check('the five kinds, each with its words', j(L.NOTICE_KINDS) === j(['rollout_halted', 'ring_halted', 'step_failed', 'backup_stale', 'reboot_overdue']) && L.NOTICE_KINDS.every((k) => typeof L.NOTICE_WORDS[k] === 'string'));
}

// ── Reboots: overdue, and when the clock starts ─────────────────────────────
{
  check('required for 73 h: overdue', L.rebootOverdue({ rebootRequired: true, rebootRequiredSince: new Date(now - 73 * H) }, now) === true);
  check('required for 71 h: not yet', L.rebootOverdue({ rebootRequired: true, rebootRequiredSince: new Date(now - 71 * H) }, now) === false);
  check('not known: never overdue (it is counted as not known)', L.rebootOverdue({ rebootRequired: null, rebootRequiredSince: null }, now) === false && L.rebootOverdue(null, now) === false);
  check('required with no start recorded: not overdue', L.rebootOverdue({ rebootRequired: true, rebootRequiredSince: null }, now) === false);
  const t1 = new Date('2026-12-20T00:00:00Z'), t2 = new Date('2026-12-22T00:00:00Z');
  check('the clock starts at the scan that first says required', L.rebootRequiredSince({ rebootRequired: false, rebootRequiredSince: null }, true, t2).getTime() === t2.getTime());
  check('and is kept while it stays required', L.rebootRequiredSince({ rebootRequired: true, rebootRequiredSince: t1 }, true, t2).getTime() === t1.getTime());
  check('not required, or not known: no clock', L.rebootRequiredSince({ rebootRequired: true, rebootRequiredSince: t1 }, false, t2) === null && L.rebootRequiredSince({ rebootRequired: true, rebootRequiredSince: t1 }, null, t2) === null);
  check('the threshold is 72 h', L.REBOOT_OVERDUE_HOURS === 72);
  // 0.301 (pm.linux-overdue-threshold-setting): a customer's own bound.
  check('a customer\'s bound: required for 30 h is overdue past 24 h, not past the default', L.rebootOverdue({ rebootRequired: true, rebootRequiredSince: new Date(now - 30 * H) }, now, 24) === true && L.rebootOverdue({ rebootRequired: true, rebootRequiredSince: new Date(now - 30 * H) }, now) === false);
  check('overdueHoursOf: the policy\'s bound, or 72 with none, none set, or one out of bounds',
    L.overdueHoursOf({ overdueHours: 24 }) === 24 && L.overdueHoursOf(null) === 72 && L.overdueHoursOf({}) === 72 && L.overdueHoursOf({ overdueHours: 5 }) === 72 && L.overdueHoursOf({ overdueHours: 721 }) === 72 && L.overdueHoursOf({ overdueHours: 24.5 }) === 72);
  check('the bounds are 12 and 720 h', L.REBOOT_OVERDUE_MIN_HOURS === 12 && L.REBOOT_OVERDUE_MAX_HOURS === 720);
}

// ── The report ──────────────────────────────────────────────────────────────
{
  const row = { customer: 'Acme', site: null, device: '=cmd', distribution: null, packageManager: null, kernelRunning: null, kernelNewest: null, lastScan: null, source: null,
    compliance: L.complianceWord('unknown'), reasons: '', updates: 0, securityUpdates: 0, securityUnknown: 0, rebootRequired: null, rebootRequiredSince: null, proxmox: null };
  const cells = L.reportCells(row);
  check('one cell per column', cells.length === L.REPORT_COLUMNS.length);
  check('unknown is written as Not known or Never, never blank', cells[3] === 'Not known' && cells[4] === 'Not known' && cells[7] === 'Never' && cells[14] === 'Not known');
  check('unknown compliance is counted as not compliant in words', /Not known \(counted as not compliant\)/.test(cells[9]) && L.complianceWord('compliant') === 'Compliant' && L.complianceWord('weird') === L.complianceWord('unknown'));
  check('the statement says unknown is not compliant and nothing is lab-validated', /unknown as not compliant/.test(L.REPORT_STATEMENT) && /no real Linux computer/.test(L.REPORT_STATEMENT));
  check('failed install outcomes include uncertain and unknown: never success', j(L.FAILED_TXN_STATUSES) === j(['failed', 'uncertain', 'unknown']));
}

// ── The sweep's period ──────────────────────────────────────────────────────
{
  check('five minutes in production; a shorter period only under NODE_ENV=test, never below two seconds',
    N.sweepMs({}) === 300_000 && N.sweepMs({ LINUX_NOTICE_SWEEP_MS: '2000' }) === 300_000 && N.sweepMs({ NODE_ENV: 'production', LINUX_NOTICE_SWEEP_MS: '2000' }) === 300_000
      && N.sweepMs({ NODE_ENV: 'test', LINUX_NOTICE_SWEEP_MS: '2000' }) === 2000 && N.sweepMs({ NODE_ENV: 'test', LINUX_NOTICE_SWEEP_MS: '500' }) === 300_000);
}

console.log(`unit-linux-overview: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
