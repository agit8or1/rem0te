#!/usr/bin/env node
// Monitoring profiles (0.109, UX P1-14): apps/api/src/monitoring/monitor-profiles.ts,
// run against dist (npx nest build first).
//
//   node scripts/unit-monitor-profiles.mjs
//
// Every rule in every profile is a valid monitor (its key, kind and params
// pass the same checks createRule runs), only reads (no warranty or backup
// provider kind, no action), shares the recommended set's meaning where it
// shares a key, and fits a scope; a role service raises nothing where the
// role is absent; planning never adds a key that exists and says when an
// existing one differs; and the service adds only through createRule, only
// what was confirmed.

import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const P = require(join(here, '..', 'dist', 'monitoring', 'monitor-profiles.js'));
const E = require(join(here, '..', 'dist', 'monitoring', 'engine.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) { passed++; console.log(`  ✓ ${name}`); } else { failures.push(name); console.log(`  ✗ ${name}${detail ? ` — ${detail}` : ''}`); } };

const READ_ONLY_KINDS = ['OFFLINE', 'DISK_FREE', 'CPU_HIGH', 'MEMORY_HIGH', 'SERVICE_STOPPED', 'EVENT_MATCH', 'REBOOT_PENDING', 'AGENT_SILENT', 'DRIVE_FREE', 'UPTIME_LONG', 'UPDATES_MISSING', 'UPDATE_FAILED'];

check('three profiles, in order', JSON.stringify(P.MONITOR_PROFILES.map((p) => p.id)) === JSON.stringify(['workstation', 'server', 'critical']));
check('PROFILE_IDS agrees', JSON.stringify(P.PROFILE_IDS) === JSON.stringify(P.MONITOR_PROFILES.map((p) => p.id)));
const rec = new Map(E.RECOMMENDED.map((r) => [r.key, r]));
for (const p of P.MONITOR_PROFILES) {
  check(`${p.id}: a label, who it is for and where`, !!p.label && p.forWhat.length > 20 && p.where.length > 10);
  const keys = p.rules.map((r) => r.key);
  check(`${p.id}: keys are unique`, new Set(keys).size === keys.length);
  check(`${p.id}: fits one scope (${keys.length} ≤ ${E.LIMITS.rulesPerScope})`, keys.length <= E.LIMITS.rulesPerScope);
  check(`${p.id}: at most ${E.LIMITS.services} service monitors and ${E.LIMITS.events} event monitors`, p.rules.filter((r) => r.kind === 'SERVICE_STOPPED').length <= E.LIMITS.services && p.rules.filter((r) => r.kind === 'EVENT_MATCH').length <= E.LIMITS.events);
  for (const r of p.rules) {
    check(`${p.id}/${r.key}: a valid key`, E.RULE_KEY.test(r.key));
    check(`${p.id}/${r.key}: a read-only kind`, READ_ONLY_KINDS.includes(r.kind) && E.MONITOR_KINDS.includes(r.kind), r.kind);
    check(`${p.id}/${r.key}: a known severity`, E.SEVERITIES.includes(r.severity));
    const parsed = E.parseParams(r.kind, r.params);
    check(`${p.id}/${r.key}: params pass createRule's own check`, parsed.ok, parsed.ok ? '' : parsed.error);
    check(`${p.id}/${r.key}: input passes RuleInput`, E.RuleInput.safeParse({ scope: 'business', businessId: 'abcdefghij', key: r.key, kind: r.kind, name: r.name, severity: r.severity, params: r.params }).success);
    check(`${p.id}/${r.key}: says why`, typeof r.why === 'string' && r.why.length > 10);
    const same = rec.get(r.key);
    if (same) check(`${p.id}/${r.key}: the recommended set's kind for that key`, same.kind === r.kind, `${same.kind} vs ${r.kind}`);
    if (r.kind === 'SERVICE_STOPPED') check(`${p.id}/${r.key}: raises nothing where the role is absent`, r.params.alertIfMissing === false && r.params.ignoreDisabled === true);
  }
}
const crit = P.MONITOR_PROFILES.find((p) => p.id === 'critical');
check('critical infrastructure watches exactly NTDS, DNS, DHCPServer and vmms', JSON.stringify(crit.rules.filter((r) => r.kind === 'SERVICE_STOPPED').map((r) => r.params.service)) === JSON.stringify(['NTDS', 'DNS', 'DHCPServer', 'vmms']));
const thr = (id, key) => P.MONITOR_PROFILES.find((p) => p.id === id).rules.find((r) => r.key === key).params;
check('offline tightens from workstation to server', thr('workstation', 'offline').minutes > thr('server', 'offline').minutes);
check('updates are expected sooner on critical infrastructure', thr('critical', 'updates-missing').days < thr('server', 'updates-missing').days && thr('server', 'updates-missing').days < thr('workstation', 'updates-missing').days);
check('the disk-error monitor is the recommended one, byte for byte', P.MONITOR_PROFILES.every((p) => JSON.stringify(p.rules.find((r) => r.key === 'disk-errors').params) === JSON.stringify(E.DISK_ERRORS_PARAMS)));

// ── planProfile ────────────────────────────────────────────────────────────
const ws = P.MONITOR_PROFILES[0];
let plan = P.planProfile(ws, []);
check('nothing at the scope: every rule is added, none kept', plan.add.length === ws.rules.length && plan.keep.length === 0);
check('planKeys is sorted and names exactly the added keys', JSON.stringify(P.planKeys(plan)) === JSON.stringify(ws.rules.map((r) => r.key).sort()));
const off = ws.rules.find((r) => r.key === 'offline');
plan = P.planProfile(ws, [{ key: 'offline', kind: 'OFFLINE', name: 'Mine', severity: 'WARNING', enabled: true, params: { minutes: 30 } }, { key: 'spooler', kind: 'SERVICE_STOPPED', name: 'x', severity: 'INFO', enabled: true, params: {} }]);
check('an existing key is kept, never added', !plan.add.some((r) => r.key === 'offline') && plan.keep.length === 1 && plan.keep[0].key === 'offline');
check('a kept key that differs says so', plan.keep[0].same === false && plan.keep[0].existing.params.minutes === 30 && plan.keep[0].profile.params.minutes === off.params.minutes);
check('a key the profile does not have is not mentioned', !plan.keep.some((k) => k.key === 'spooler') && !plan.add.some((r) => r.key === 'spooler'));
plan = P.planProfile(ws, [{ key: 'offline', kind: 'OFFLINE', name: 'x', severity: off.severity, enabled: true, params: { ...off.params } }]);
check('a kept key with the same values is "the same"', plan.keep[0].same === true);
plan = P.planProfile(ws, [{ key: 'offline', kind: 'OFFLINE', name: 'x', severity: off.severity, enabled: false, params: { ...off.params } }]);
check('switched off is not "the same"', plan.keep[0].same === false);
plan = P.planProfile(ws, [{ key: 'updates-missing', kind: 'UPDATES_MISSING', name: 'x', severity: 'WARNING', enabled: true, params: { classes: ['security', 'critical'], days: 30 } }]);
check('"the same" ignores the order of fields', plan.keep[0].same === true);
check('planProfile does not change what it is given', JSON.stringify(ws.rules.find((r) => r.key === 'offline').params) === JSON.stringify(off.params));

// ── The service: preview reads, add writes only what was confirmed ─────────
const src = readFileSync(join(here, '..', 'src', 'monitoring', 'monitoring-admin.service.ts'), 'utf8');
const body = (name) => (src.match(new RegExp(`  (?:private )?async ${name}\\([\\s\\S]*?\\n  \\}\\n`)) ?? [''])[0];
const plan_ = body('profilePlan'), prev = body('previewProfile'), add = body('addProfile');
check('the plan checks the scope first (scopeFor) and only reads', /this\.scopeFor\(a, t\)/.test(plan_) && !/\.(create|update|upsert|delete)(Many)?\(/.test(plan_));
check('preview writes nothing', prev.length > 0 && !/\.(create|update|upsert|delete)(Many)?\(|createRule/.test(prev));
check('add refuses anything but the confirmed keys before writing', /PROFILE_CHANGED/.test(add) && add.indexOf('PROFILE_CHANGED') < add.indexOf('this.createRule('));
check('add refuses a taken priority before writing', add.indexOf('priorityTaken(') > 0 && add.indexOf('priorityTaken(') < add.indexOf('this.createRule('));
check('add writes only through createRule', /this\.createRule\(a, /.test(add) && !/monitorRule\.(create|update|upsert|delete)/.test(add));
check('add never updates an existing monitor', !/updateRule|monitorRule\.update/.test(add));
const mod = readFileSync(join(here, '..', 'src', 'monitoring', 'monitor-profiles.ts'), 'utf8');
check('monitor-profiles.ts is pure (imports only ./engine, reads no clock)', [...mod.matchAll(/from '([^']+)'/g)].every((m) => m[1] === './engine') && !/Date\.now|new Date|prisma|fetch\(/.test(mod));

console.log(`\nunit-monitor-profiles: ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
