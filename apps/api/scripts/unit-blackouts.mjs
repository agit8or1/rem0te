#!/usr/bin/env node
/**
 * Patch blackout windows (0.117, pm.lifecycle, §111): the pure module
 * (blackouts/blackout.ts) against the compiled code, plus the static rules
 * the request, delivery and sweeps keep.
 *
 *   node apps/api/scripts/unit-blackouts.mjs   (after `npx nest build`)
 */
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const src = (f) => readFileSync(join(here, '..', 'src', f), 'utf8');
const B = require(join(here, '..', 'dist', 'blackouts', 'blackout.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };

// ── what is held ────────────────────────────────────────────────────────────
check('an update install is held, whatever asked for it', B.heldPlan({ actionId: 'windows.update.install' }));
check('a software deployment ring is held', B.heldPlan({ actionId: 'windows.software.install', softwareDeployment: true }));
check('a patch deployment ring is held', B.heldPlan({ actionId: 'windows.update.install', deployment: true }));
// 0.303 (pm.pve-blackout-delivery-hold; the owner's decision of 2026-12-27): a rolling Proxmox VE maintenance step's plans.
check('0.303: a rolling Proxmox VE maintenance step is held, whatever its action', ['linux.pve.node.maintenance', 'linux.pve.node.reboot', 'linux.packages.install', 'linux.packages.scan'].every((a) => B.heldPlan({ actionId: a, pveRollout: true })) && !B.heldPlan({ actionId: 'linux.pve.node.reboot' }));
check('anything under an approved schedule is held (patch policy, automation, restart window)',
  B.heldPlan({ actionId: 'windows.reboot.schedule', underPolicy: true }) && B.heldPlan({ actionId: 'windows.script.run', underPolicy: true }));
for (const a of ['windows.service.restart', 'windows.reboot.schedule', 'windows.logs.collect', 'windows.software.install', 'windows.script.run', 'windows.process.stop'])
  check(`a person's own ${a} is not held`, !B.heldPlan({ actionId: a }));

// ── in force ────────────────────────────────────────────────────────────────
const t = (s) => new Date(s);
const row = (o) => ({ id: 'b', customerId: 'c1', name: 'n', startsAt: t('2026-12-10T00:00:00Z'), endsAt: t('2026-12-12T00:00:00Z'), endedAt: null, ...o });
check('in force from its start', B.inForce(row({}), t('2026-12-10T00:00:00Z')));
check('not in force at its end (half-open)', !B.inForce(row({}), t('2026-12-12T00:00:00Z')));
check('not in force before it starts', !B.inForce(row({}), t('2026-12-09T23:59:59Z')));
check('not in force once ended early', !B.inForce(row({ endedAt: t('2026-12-11T00:00:00Z') }), t('2026-12-11T01:00:00Z')));
const at = t('2026-12-11T00:00:00Z');
check('a customer\'s own holds it', B.activeBlackout([row({})], 'c1', at)?.id === 'b');
check('another customer\'s does not', B.activeBlackout([row({})], 'c2', at) === null);
check('every customer\'s holds every customer', B.activeBlackout([row({ customerId: null })], 'c2', at) !== null);
check('the one ending last is named', B.activeBlackout([row({ id: 'x' }), row({ id: 'y', customerId: null, endsAt: t('2026-12-20T00:00:00Z') })], 'c1', at)?.id === 'y');

// ── parsing ─────────────────────────────────────────────────────────────────
const now = t('2026-12-02T00:00:00Z');
const ok = (o) => B.parseBlackout({ name: 'Year end', startsAt: '2026-12-20T00:00:00Z', endsAt: '2026-12-31T00:00:00Z', ...o }, now);
check('a good blackout parses', ok({}).ok === true && ok({}).value.name === 'Year end');
check('businessId is allowed alongside', ok({ businessId: 'c1' }).ok === true);
check('an unknown field is refused', ok({ extra: 1 }).ok === false);
check('an empty name is refused', ok({ name: '  ' }).code === 'BAD_BLACKOUT_NAME');
check('a name over 120 is refused', ok({ name: 'x'.repeat(121) }).code === 'BAD_BLACKOUT_NAME');
check('a control character is refused', ok({ name: 'a\u0007b' }).code === 'BAD_BLACKOUT_NAME');
check('a bidi override is refused', ok({ name: 'a‮b' }).code === 'BAD_BLACKOUT_NAME');
check('a line separator is refused', ok({ name: 'a b' }).code === 'BAD_BLACKOUT_NAME');
check('a time without a zone is refused', ok({ startsAt: '2026-12-20T00:00:00' }).code === 'BAD_BLACKOUT_TIME');
check('an offset is accepted', ok({ startsAt: '2026-12-20T00:00:00+02:00' }).ok === true);
check('end before start is refused', ok({ endsAt: '2026-12-19T00:00:00Z' }).code === 'BAD_BLACKOUT_TIME');
check('over 31 days is refused', ok({ endsAt: '2027-01-21T00:00:01Z' }).code === 'BLACKOUT_TOO_LONG');
check('exactly 31 days is accepted', ok({ endsAt: '2027-01-20T00:00:00Z' }).ok === true);
check('one already over is refused', ok({ startsAt: '2026-11-01T00:00:00Z', endsAt: '2026-11-02T00:00:00Z' }).code === 'BAD_BLACKOUT_TIME');
check('one started but not over is accepted', ok({ startsAt: '2026-12-01T00:00:00Z', endsAt: '2026-12-03T00:00:00Z' }).ok === true);
check('starting more than 400 days ahead is refused', ok({ startsAt: '2028-01-20T00:00:00Z', endsAt: '2028-01-21T00:00:00Z' }).code === 'BAD_BLACKOUT_TIME');
check('not an object is refused', B.parseBlackout(null, now).ok === false && B.parseBlackout([], now).ok === false);
check('bounds', B.MAX_BLACKOUT_DAYS === 31 && B.MAX_AHEAD_DAYS === 400 && B.NAME_MAX === 120 && B.MAX_OPEN_PER_SCOPE === 50);

// ── the static rules ────────────────────────────────────────────────────────
const pure = src('blackouts/blackout.ts');
check('blackout.ts imports nothing', !/^import /m.test(pure) && !/require\(/.test(pure));
check('blackout.ts reads no clock', !/Date\.now\(|new Date\(\)/.test(pure));
const svc = src('blackouts/blackout.service.ts');
check('only BlackoutService writes PatchBlackout', (() => {
  const { readdirSync, statSync } = require('node:fs');
  const walk = (d) => readdirSync(d).flatMap((f) => { const p = join(d, f); return statSync(p).isDirectory() ? walk(p) : p.endsWith('.ts') ? [p] : []; });
  return walk(join(here, '..', 'src')).filter((p) => /patchBlackout\.(create|update|updateMany|upsert|delete|deleteMany)\(/.test(readFileSync(p, 'utf8'))).map((p) => p.split('/src/')[1]).join(',') === 'blackouts/blackout.service.ts';
})());
check('nothing deletes a blackout', !/patchBlackout\.delete/.test(svc));
check('ending asks patching.blackout; setting never asks', (svc.match(/assertFresh\(/g) ?? []).length === 1 && /assertFresh\(freshMethod, \{ action: 'patching\.blackout'/.test(svc.slice(svc.indexOf('async end('))) && !/assertFresh/.test(svc.slice(svc.indexOf('async create('), svc.indexOf('async end('))));
check('ending is one conditional write from open', /patchBlackout\.updateMany\(\{ where: \{ id, endedAt: null \}/.test(svc));
check('both are audited', /'PATCH_BLACKOUT_SET'/.test(svc) && /'PATCH_BLACKOUT_ENDED'/.test(svc));
check('every customer\'s blackout is a Platform Admin\'s', /if \(customerId === null\) return a\.isPlatformAdmin \? null/.test(svc));
const acts = src('actions/actions.service.ts');
check('createPlan refuses a held plan during a blackout (BLACKOUT_ACTIVE)', /const blackoutHeld = heldPlan\(/.test(acts) && /code: 'BLACKOUT_ACTIVE'/.test(acts));
check('the decision is stored on the job', /retryAttempt: r\.retryOf\?\.attempt \?\? null, blackoutHeld,/.test(acts));
check('delivery holds only a PENDING target\'s first delivery', /if \(t\.status === 'PENDING'\) \{\n\s+if \(held\) continue;\n\s+\/\/[^\n]*\n\s+if \(job\.blackoutHeld && await this\.blackouts\.activeFor\(job\.customerId, now\)\) continue;/.test(acts));
check('the retry sweep waits out a blackout', /'BLACKOUT_ACTIVE'\]\)/.test(src('actions/action-retry.service.ts')));
for (const f of ['patching/policies.service.ts', 'restart-windows/restart-windows.service.ts', 'automation/automation.service.ts'])
  check(`${f} checks for a blackout`, /this\.blackouts\.activeFor\(/.test(src(f)));
const cat = src('security-controls/confirm-catalog.ts');
check('patching.blackout is a catalog key, default off', /key: 'patching\.blackout', group: '[^']+', label: '[^']+', default: 'off'/.test(cat));

if (failures.length) { console.error(`unit-blackouts: ${failures.length} failed, ${passed} passed`); for (const f of failures) console.error('  ✗ ' + f); process.exit(1); }
console.log(`unit-blackouts: ${passed} checks passed`);
