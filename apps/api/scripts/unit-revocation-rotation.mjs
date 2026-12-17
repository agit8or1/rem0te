#!/usr/bin/env node
// Unit proof (0.207, §201) for rotation after access is revoked:
//
//   node apps/api/scripts/unit-revocation-rotation.mjs     (after `npx nest build`)
//
// - offboarding/revocation-rotation.ts is pure: planRevocationRotation stages
//   only a computer disclosed to the person, not acknowledged since, that
//   they no longer reach, that the server can rotate, with none pending; the
//   order of the answers is fixed;
// - rotationStatusText says "confirmed" only for a confirmed row and always
//   names the agent; a pending or failed row says the old password still
//   works; nothing says "terminated" or "done";
// - the Legacy session warning says Rem0te cannot end one and that it
//   continues until it ends;
// - every path that takes access away emits the event with its trigger (from
//   0.230 also every path that narrows it, each only on a real narrowing:
//   reachCapabilitiesLost is empty for a widening, a no-op or a loss reach
//   does not depend on), and
//   the listeners are wired (rotation in OffboardingModule, MSA in
//   MsaSessionService inside the MSA module, which still exports nothing);
// - the staging is audited with logOrFail and taken back if that fails; the
//   launcher's redemption is audited with logOrFail before it answers; a
//   refused device confirmation is recorded; 0173 adds both actions.
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, '..', '..', '..');
const require = createRequire(import.meta.url);
const P = require(join(here, '..', 'dist', 'offboarding', 'revocation-rotation.js'));
const E = require(join(here, '..', 'dist', 'offboarding', 'access-revocation-events.js'));
const L = require(join(here, '..', 'dist', 'offboarding', 'access-loss.js'));
const read = (...p) => readFileSync(join(ROOT, ...p), 'utf8');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const J = JSON.stringify;

// ── planRevocationRotation ───────────────────────────────────────────────────
{
  const t0 = new Date('2026-12-15T10:00:00Z');
  const base = {
    disclosedToPersonAt: t0, archived: false, unassigned: false, hasDeviceSecret: true, msaManaged: false,
    readOnlyOs: false, standardReadOnly: false, pendingPasswordAt: null, rotationAckAt: null, stillReaches: false,
  };
  const plan = (o) => P.planRevocationRotation({ ...base, ...o });
  check('a disclosed, unrotated, unreachable, rotatable computer is staged', plan({}).action === 'stage', J(plan({})));
  check('an acknowledgement after the disclosure → rotated_since', plan({ rotationAckAt: new Date(t0.getTime() + 1) }).action === 'rotated_since');
  check('an acknowledgement at the same instant counts as since', plan({ rotationAckAt: t0 }).action === 'rotated_since');
  check('an acknowledgement BEFORE the disclosure does not count', plan({ rotationAckAt: new Date(t0.getTime() - 1) }).action === 'stage');
  check('still reaching it another way → still_has_access', plan({ stillReaches: true }).action === 'still_has_access');
  for (const [k, reason] of [['archived', 'archived'], ['unassigned', 'unassigned'], ['msaManaged', 'msa_managed'], ['readOnlyOs', 'read_only_agent'], ['standardReadOnly', 'standard_agent_read_only']]) {
    const d = plan({ [k]: true });
    check(`${k} → not_rotatable (${reason})`, d.action === 'not_rotatable' && d.reason === reason, J(d));
  }
  const ns = plan({ hasDeviceSecret: false });
  check('no device secret → not_rotatable (no_device_secret)', ns.action === 'not_rotatable' && ns.reason === 'no_device_secret', J(ns));
  const pend = plan({ pendingPasswordAt: new Date(t0.getTime() - 5000) });
  check('a rotation already pending → already_pending, never a second staging', pend.action === 'already_pending' && pend.stagedAt === new Date(t0.getTime() - 5000).toISOString(), J(pend));
  check('rotated_since wins over everything (nothing to do)', plan({ rotationAckAt: t0, msaManaged: true, stillReaches: true }).action === 'rotated_since');
  check('still_has_access wins over not_rotatable', plan({ stillReaches: true, msaManaged: true }).action === 'still_has_access');
  check('MSA wins over pending (its password is the agent\'s)', plan({ msaManaged: true, pendingPasswordAt: t0 }).action === 'not_rotatable');
  check('every not-rotatable reason has words', Object.keys(P.NOT_ROTATABLE_TEXT).length === 6 && Object.values(P.NOT_ROTATABLE_TEXT).every((s) => typeof s === 'string' && s.length > 20));
}

// ── rotationStatusText ───────────────────────────────────────────────────────
{
  const at = '2026-12-15T11:00:00.000Z';
  const pending = P.rotationStatusText({ state: 'pending', stagedAt: at, online: true });
  const offline = P.rotationStatusText({ state: 'pending', stagedAt: at, deliveredAt: at, online: false, overdue: true });
  const conf = P.rotationStatusText({ state: 'confirmed', stagedAt: at, confirmedAt: at });
  const devFail = P.rotationStatusText({ state: 'failed', stagedAt: at, failedAt: at, failReason: 'digest_mismatch' });
  const stageFail = P.rotationStatusText({ state: 'failed', stagedAt: null, error: 'the audit log could not be written, so nothing was staged' });
  const notStaged = P.rotationStatusText({ state: 'not_staged', stagedAt: null, notStagedText: P.NOT_ROTATABLE_TEXT.msa_managed });
  check('pending: staged, not confirmed by the agent, old password still works', /^Staged at /.test(pending) && /not yet handed/.test(pending) && /old password keeps working/.test(pending) && !/Confirmed/i.test(pending), pending);
  check('pending offline: delivered is not done, offline called out, overdue named', /handed to the device at .* not yet confirmed by the agent/.test(offline) && /offline/.test(offline) && /Overdue/.test(offline), offline);
  check('confirmed: by the agent, at the time', conf.startsWith(`Confirmed by the agent at ${at}`), conf);
  check('a device-reported failure names the time and the reason, and that it is offered again', /^Failed: the device reported/.test(devFail) && devFail.includes(at) && /digest_mismatch/.test(devFail) && /offered again/.test(devFail), devFail);
  check('a staging failure says the old password still works', /^Failed: the audit log could not be written/.test(stageFail) && /old password still works/.test(stageFail), stageFail);
  check('not staged carries the reason', /^Not staged\. .*Managed Secure Access/.test(notStaged), notStaged);
  const all = [pending, offline, conf, devFail, stageFail, notStaged].join(' ');
  check('no status ever says terminated, ended or done', !/terminat|\bended\b|\bdone\b/i.test(all), all);
  check('the Legacy warning: Rem0te cannot end one, it continues until it ends', /cannot end one/.test(P.LEGACY_SESSION_WARNING) && /continues until it ends/.test(P.LEGACY_SESSION_WARNING) && /Unlock remote desktop/.test(P.LEGACY_SESSION_WARNING));
  check('the managed note: ended only when the agent reports it', /only when the agent reports that it ended/.test(P.MANAGED_SESSION_NOTE));
}

// ── The event and its emitters ───────────────────────────────────────────────
{
  check('the triggers are the ten of 0.207 and the twelve narrowing ones of 0.230', E.REVOCATION_TRIGGERS.length === 22 && new Set(E.REVOCATION_TRIGGERS).size === 22, J(E.REVOCATION_TRIGGERS));
  // 0.230: a narrowing emits only when a capability reach depends on is lost.
  const V = 'computers:view', C = 'computers:connect', ED = 'computers:edit';
  check('reach capabilities are view, connect and edit', J(L.REACH_CAPABILITIES) === J([V, C, ED]));
  check('a widening loses nothing', J(L.reachCapabilitiesLost([V], [V, C, 'alerts:view'])) === '[]');
  check('a no-op loses nothing', J(L.reachCapabilitiesLost([V, C], [C, V])) === '[]');
  check('losing a capability reach does not depend on loses nothing', J(L.reachCapabilitiesLost([V, C, 'alerts:view', 'reports:view'], [V, C])) === '[]');
  check('losing connect is a loss', J(L.reachCapabilitiesLost([V, C, 'alerts:view'], [V, 'alerts:view'])) === J([C]));
  check('losing everything names each reach capability once', J(L.reachCapabilitiesLost([ED, C, V, C], [])) === J([V, C, ED]));
  const bus = new E.AccessRevocationEvents();
  let heard = 0;
  bus.on('boom', async () => { throw new Error('listener failed'); });
  bus.on('ok', async () => { heard++; });
  await bus.emit({ userId: 'u', customerId: null, trigger: 'user_suspended', actorId: null });
  check('a failing listener neither throws to the caller nor stops the next one', heard === 1);

  const emits = [
    ['apps/api/src/users/users.service.ts', 'user_suspended'], ['apps/api/src/users/users.service.ts', 'user_removed'], ['apps/api/src/users/users.service.ts', 'user_moved'],
    ['apps/api/src/businesses/businesses.service.ts', 'membership_suspended'], ['apps/api/src/businesses/businesses.service.ts', 'user_removed'],
    ['apps/api/src/technicians/technicians.service.ts', 'assignment_revoked'], ['apps/api/src/technicians/technicians.service.ts', 'group_member_removed'],
    ['apps/api/src/rbac/technician-access.service.ts', 'assignment_expired'], ['apps/api/src/rbac/technician-access.service.ts', 'computer_access_expired'],
    ['apps/api/src/endpoints/endpoints.service.ts', 'computer_access_revoked'], ['apps/api/src/offboarding/offboarding.service.ts', 'offboarding'],
  ];
  for (const [f, trig] of emits) {
    const src = read(...f.split('/'));
    check(`${f.split('/').pop()} emits ${trig}`, new RegExp(`emit\\(\\{[^}]*trigger: '${trig}'`, 's').test(src));
  }
  // 0.230: the narrowing paths, each behind its own narrowing condition.
  const narrowing = [
    ['apps/api/src/technicians/technicians.service.ts', 'group_deleted'], ['apps/api/src/technicians/technicians.service.ts', 'group_narrowed'],
    ['apps/api/src/users/users.service.ts', 'capabilities_narrowed'], ['apps/api/src/users/users.service.ts', 'owner_demoted'], ['apps/api/src/users/users.service.ts', 'platform_admin_removed'],
    ['apps/api/src/businesses/businesses.service.ts', 'capabilities_narrowed'], ['apps/api/src/businesses/businesses.service.ts', 'access_reset'],
    ['apps/api/src/businesses/businesses.service.ts', 'business_disabled'], ['apps/api/src/businesses/businesses.service.ts', 'business_archived'],
    ['apps/api/src/endpoints/endpoints.service.ts', 'access_mode_restricted'], ['apps/api/src/endpoints/endpoints.service.ts', 'computer_access_narrowed'], ['apps/api/src/endpoints/endpoints.service.ts', 'computer_archived'],
    ['apps/api/src/security-controls/policy-admin.service.ts', 'preset_narrowed'], ['apps/api/src/security-controls/trust-change.service.ts', 'preset_narrowed'],
  ];
  for (const [f, trig] of narrowing) {
    const src = read(...f.split('/'));
    check(`${f.split('/').pop()} emits ${trig}`, new RegExp(`(emit\\(\\{[^}]*trigger: [^}]*'${trig}'|emitLosses\\([^;]*'${trig}')`, 's').test(src));
  }
  const usersSrc = read('apps', 'api', 'src', 'users', 'users.service.ts');
  check('demotion is owner → not owner; a level reset emits only on a reach loss', /const demoted = isOwnerRole\(membership\.role\.type\) && !isOwnerRole\(updated\.role\.type\);/.test(usersSrc) && /if \(demoted \|\| lost\.length\)/.test(usersSrc));
  check('Platform Admin removal emits only for one who was', /if \(user\.isPlatformAdmin && !enabled\)/.test(usersSrc));
  const bizSrc = read('apps', 'api', 'src', 'businesses', 'businesses.service.ts');
  check('disabling or archiving emits only for a customer that was active', (bizSrc.match(/if \(existing\.isActive && !existing\.isArchived\)/g) ?? []).length === 2);
  const epSrc = read('apps', 'api', 'src', 'endpoints', 'endpoints.service.ts');
  check('access mode emits only company-wide → assigned users', /endpoint\.accessMode === 'COMPANY_WIDE' && updated\.accessMode === 'ASSIGNED_USERS'/.test(epSrc));
  check('a re-grant emits only when the old window held now and the new one does not', /computerAccessActive\(prior, now\) && !computerAccessActive\(row, now\)/.test(epSrc));
  check('archiving a computer emits only when it was not archived', /existing\.status !== 'ARCHIVED' && existing\.customerId/.test(epSrc));
  const sesSrc = read('apps', 'api', 'src', 'msa', 'msa-sessions.service.ts');
  const reach = sesSrc.slice(sesSrc.indexOf('private async personStillReaches('), sesSrc.indexOf('private assertEnabled('));
  check('a managed session is kept only where the person could still start one (archived: nobody; member: view and connect; technician: a session-capable grant)',
    /if \(!ep\.tenantId \|\| ep\.status === 'ARCHIVED'\) return false;/.test(reach) && /!this\.acl\.can\(actor, CAP\.COMPUTERS_VIEW\) \|\| !this\.acl\.can\(actor, CAP\.COMPUTERS_CONNECT\)/.test(reach)
      && /!!s\.presetPolicy \|\| \(!s\.presetId && \(s\.capabilities as string\[\]\)\.includes\(CAP\.COMPUTERS_CONNECT\)\)/.test(reach));
  const rot = read('apps', 'api', 'src', 'offboarding', 'revocation-rotation.service.ts');
  check('rotation listens and skips offboarding (which calls stageFor itself)', /this\.events\?\.on\('rotation'/.test(rot) && /e\.trigger === 'offboarding'\) return/.test(rot));
  check('rotation stages only through stageRotationAfterRevocation', /this\.endpoints\.stageRotationAfterRevocation\(/.test(rot) && !/rustdeskNode\.update(Many)?\(\{[^)]*pendingPassword:/.test(rot));
  check('disclosures are the person\'s own non-denied ENDPOINT_PASSWORD_REVEALED rows', /actorId: userId, action: 'ENDPOINT_PASSWORD_REVEALED'/.test(rot) && /denied\) continue/.test(rot));
  check('a remote pause holds it', /containment\.blocking\('remote'/.test(rot));
  const mod = read('apps', 'api', 'src', 'offboarding', 'offboarding.module.ts');
  check('RevocationRotationService is provided by OffboardingModule', /RevocationRotationService\]/.test(mod));
  const msaMod = read('apps', 'api', 'src', 'msa', 'msa-grants.module.ts');
  const ses = read('apps', 'api', 'src', 'msa', 'msa-sessions.service.ts');
  const lost = ses.slice(ses.indexOf('async revokeForLostAccess('), ses.indexOf('private async personStillReaches('));
  check('managed sessions are revoked inside the MSA module (which exports nothing), only with MSA_GRANTS on, reason technician',
    !/exports:/.test(msaMod) && /this\.revocations\?\.on\('msa', \(e\) => this\.revokeForLostAccess\(e\)\)/.test(ses)
      && /if \(!msaGrantsEnabled\(\)\) return/.test(lost) && /this\.grants\.revoke\(null, r\.endpointId, \{ technicianId: e\.userId, reason: 'technician', cause \}\)/.test(lost)
      // 0.228: the cause is the event's own trigger, person and actor (e2e-msa-revocation.mjs proves the audit row).
      && /const cause = \{ trigger: e\.trigger, subjectUserId: e\.userId, causedById: e\.actorId \?\? null \};/.test(lost));
  const app = read('apps', 'api', 'src', 'app.module.ts');
  check('AccessRevocationEventsModule is imported by the app', /AccessRevocationEventsModule,/.test(app));
}

// ── Audit before release, and the records ────────────────────────────────────
{
  const eps = read('apps', 'api', 'src', 'endpoints', 'endpoints.service.ts');
  const i = eps.indexOf('async stageRotationAfterRevocation(');
  const body = eps.slice(i, eps.indexOf('\n  }\n', i));
  check('the staging is conditional and audited with logOrFail', /updateMany\(\{\s*where: \{[^]*pendingPassword: null[^]*agentSecretHash: \{ not: null \}/.test(body) && /audit\.logOrFail\(/.test(body) && /source: 'access_revoked'/.test(body));
  check('…and taken back when the audit row cannot be written', /catch \(e\) \{[^]*pendingPassword: sealed[^]*pendingPassword: null[^]*throw e;/.test(body));
  check('no password in the audit meta', !/meta: \{[^}]*(sealed|password)/i.test(body.replace(/pendingPassword/g, '')));
  const lau = read('apps', 'api', 'src', 'launcher', 'launcher.service.ts');
  check('the launcher\'s redemption is audited with logOrFail before it answers', /audit\.logOrFail\(\{[^}]*action: 'LAUNCHER_TOKEN_USED'/s.test(lau) && lau.indexOf("action: 'LAUNCHER_TOKEN_USED'") < lau.indexOf('reportToken,\n'));
  const enr = read('apps', 'api', 'src', 'enrollment', 'enrollment.service.ts');
  check('a refused device confirmation is recorded with its reason only', /action: 'ENDPOINT_CREDENTIAL_ROTATION_FAILED'[^]*meta: \{ reason \}/.test(enr) && /return refuse\('digest_mismatch'\)/.test(enr));
  const mig = read('apps', 'api', 'prisma', 'migrations', '0173_access_revocation_rotation', 'migration.sql');
  check('0173 adds both audit actions', /ADD VALUE IF NOT EXISTS 'ENDPOINT_CREDENTIAL_ROTATION_FAILED'/.test(mig) && /ADD VALUE IF NOT EXISTS 'ACCESS_REVOCATION_ROTATIONS'/.test(mig));
  const off = read('apps', 'api', 'src', 'offboarding', 'offboarding.service.ts');
  check('the case reads confirmation from the device and failure from its record', /ENDPOINT_CREDENTIAL_ROTATED/.test(off) && /ENDPOINT_CREDENTIAL_ROTATION_FAILED/.test(off) && /rotationAckAt/.test(off));
  check('a managed session is "ended" only from the agent\'s endedAt', /g\.endedAt \? 'ended_confirmed'/.test(off));
}

console.log(`${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
