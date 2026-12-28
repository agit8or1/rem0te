#!/usr/bin/env node
// 0.235 (§229, sec.live-session-policy-narrowing), run against dist:
//
//   node apps/api/scripts/unit-msa-live-terms.mjs
//
// The decision behind re-checking a live Managed Secure Access session when
// the launch policy narrows: which sessions exceed the terms a fresh launch
// would now get (msa/live-terms.ts), and which policy changes are a
// narrowing at all (security-controls/session-narrowing.ts), so a widening
// never touches a live session.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const L = require(join(here, '..', 'dist', 'msa', 'live-terms.js'));
const T = require(join(here, '..', 'dist', 'msa', 'connect-terms.js'));
const N = require(join(here, '..', 'dist', 'security-controls', 'session-narrowing.js'));
const P = require(join(here, '..', 'dist', 'security-controls', 'presets.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const J = JSON.stringify;

const controls = (over = {}) => ({ attendedConsent: 'not_required', clipboard: 'request', fileTransfer: 'request', maxSessionMinutes: 60, ...over });
const terms = (i) => T.managedGrantTerms({ presetClipboard: false, presetFiles: false, maxSessionMinutes: null, ...i, controls: controls(i.controls) });
const asLive = (t) => ({ mode: t.mode, permissions: t.permissions, consent: t.consent, maxMinutes: t.maxMinutes });

// ── A session that fits ─────────────────────────────────────────────────────
{
  for (const mode of ['view_only', 'control', 'unattended']) {
    for (const path of ['member', 'legacy_assignment', 'preset']) {
      const t = terms({ mode, path, maxSessionMinutes: path === 'preset' ? 60 : null });
      const v = L.liveTermsVerdict(asLive(t), { ok: true, terms: t });
      check(`${mode} on the ${path} path: the same terms again fit`, v.exceeds === false && v.leftAlone === null, J(v));
    }
  }
  // Narrower than the policy now allows (a widening since): still fits.
  const narrow = terms({ mode: 'control', path: 'member', controls: { clipboard: 'off', fileTransfer: 'off', maxSessionMinutes: 30 } });
  const wide = terms({ mode: 'control', path: 'member', controls: { maxSessionMinutes: 120 } });
  check('a session narrower than a fresh launch would be (the policy widened) fits', L.liveTermsVerdict(asLive(narrow), { ok: true, terms: wide }).exceeds === false);
  const consented = terms({ mode: 'control', path: 'preset', maxSessionMinutes: 60, controls: { attendedConsent: 'required' } });
  const noConsent = terms({ mode: 'control', path: 'preset', maxSessionMinutes: 60 });
  check('a session with consent where a fresh one would need none fits', L.liveTermsVerdict(asLive(consented), { ok: true, terms: noConsent }).exceeds === false);
}

// ── A session that exceeds ─────────────────────────────────────────────────
{
  const live = terms({ mode: 'control', path: 'member' });
  const v1 = L.liveTermsVerdict(asLive(live), { ok: true, terms: terms({ mode: 'control', path: 'member', controls: { clipboard: 'off' } }) });
  check('clipboard turned off: exceeds, naming clipboard', v1.exceeds === true && J(v1.why) === J(['clipboard: allowed → off']), J(v1));
  const v2 = L.liveTermsVerdict(asLive(live), { ok: true, terms: terms({ mode: 'control', path: 'member', controls: { fileTransfer: 'off' } }) });
  check('file transfer turned off: exceeds, naming files', v2.exceeds === true && J(v2.why) === J(['files: allowed → off']), J(v2));
  const pre = terms({ mode: 'control', path: 'preset', maxSessionMinutes: 60 });
  const v3 = L.liveTermsVerdict(asLive(pre), { ok: true, terms: terms({ mode: 'control', path: 'preset', maxSessionMinutes: 60, controls: { attendedConsent: 'required' } }) });
  check('consent now required for a preset session that ran without it: exceeds', v3.exceeds === true && v3.why.includes('consent: not required → required'), J(v3));
  const v4 = L.liveTermsVerdict(asLive(pre), { ok: true, terms: terms({ mode: 'control', path: 'preset', maxSessionMinutes: 30 }) });
  check('a shorter session limit: exceeds, naming it', v4.exceeds === true && J(v4.why) === J(['maxMinutes: 60 → 30']), J(v4));
  const v5 = L.liveTermsVerdict(asLive(live), { ok: true, terms: terms({ mode: 'view_only', path: 'member' }) });
  check('control where a fresh launch would be view: exceeds (mode and audio)', v5.exceeds === true && v5.why.includes('mode: control → view') && v5.why.includes('audio: allowed → off'), J(v5));
  const odd = { ...asLive(live), permissions: { ...live.permissions, somethingNew: true } };
  check('a permission the terms no longer name at all: exceeds', L.liveTermsVerdict(odd, { ok: true, terms: live }).exceeds === true);
  check('malformed stored permissions are read as none (fit, never a crash)', L.termsExceeded({ ...asLive(terms({ mode: 'view_only', path: 'member' })), permissions: null }, terms({ mode: 'view_only', path: 'member' })).length === 0);
  // 0.303 (§201, the owner's decision of 2026-12-27): which terms, as closed names, for the audit row.
  check('0.303: the exceeded terms are closed names, one per kind of term', J(L.EXCEEDED_TERMS) === J(['control', 'clipboard', 'files', 'audio', 'tunnel', 'restart', 'other_permission', 'consent', 'session_limit', 'launch_refused']));
  check('0.303: clipboard off names clipboard; file transfer off names files', J(v1.terms) === J(['clipboard']) && J(v2.terms) === J(['files']) && v1.launchRefusal === null, J([v1.terms, v2.terms]));
  check('0.303: consent now required names consent; a shorter limit names session_limit', v3.terms.includes('consent') && J(v4.terms) === J(['session_limit']), J([v3.terms, v4.terms]));
  check('0.303: control where it would be view names control (and audio), in the list\'s order', J(v5.terms.slice(0, 1)) === J(['control']) && v5.terms.includes('audio') && J(v5.terms) === J(L.EXCEEDED_TERMS.filter((t) => v5.terms.includes(t))), J(v5.terms));
  check('0.303: a permission the terms no longer name is other_permission, never its own name', J(L.liveTermsVerdict(odd, { ok: true, terms: live }).terms) === J(['other_permission']));
  check('0.303: a session that fits carries no terms', !('terms' in L.liveTermsVerdict(asLive(live), { ok: true, terms: live })));
}

// ── A fresh launch refused ──────────────────────────────────────────────────
{
  const live = asLive(terms({ mode: 'control', path: 'preset', maxSessionMinutes: 60 }));
  for (const reason of ['temporary_grant_required', 'control_not_granted', 'view_only_not_granted', 'protected_device_class', 'protected_requires_managed_workstation',
    'unattended_off', 'trusted_workstation_required', 'endpoint_cannot_enforce_consent', 'something_added_later']) {
    const v = L.liveTermsVerdict(live, { ok: false, reason });
    check(`refused (${reason}): exceeds`, v.exceeds === true && J(v.why) === J([`launch refused: ${reason}`]), J(v));
    check(`0.303: refused (${reason}): launch_refused, with its code`, J(v.terms) === J(['launch_refused']) && v.launchRefusal === reason, J(v));
  }
  check('0.303: a refusal that is not a code is recorded as unrecognised, never as text', L.liveTermsVerdict(live, { ok: false, reason: 'Not Allowed; see <x>' }).launchRefusal === 'unrecognised');
  for (const reason of ['identity_paused', 'contained', 'outside_technician_assignment']) {
    const v = L.liveTermsVerdict(live, { ok: false, reason });
    check(`refused (${reason}): left alone, with its reason (another path owns it)`, v.exceeds === false && v.leftAlone === reason, J(v));
  }
  check('exactly three refusals are left alone', J(L.RECHECK_LEFT_ALONE) === J(['identity_paused', 'contained', 'outside_technician_assignment']));
}

// ── Which preset changes narrow a session ──────────────────────────────────
{
  const l2 = P.BUILT_IN_PRESETS.find((p) => p.key === 'l2-technician').policy;
  const l3 = P.BUILT_IN_PRESETS.find((p) => p.key === 'l3-senior').policy;
  check('the same preset: nothing', N.presetSessionNarrowing(l2, l2).length === 0);
  check('control request → off narrows', J(N.presetSessionNarrowing(l2, { ...l2, remoteControl: 'off' })) === J(['remoteControl: request → off']));
  check('view-only allowed → off narrows', J(N.presetSessionNarrowing(l2, { ...l2, remoteViewOnly: 'off' })) === J(['remoteViewOnly: allowed → off']));
  check('a shorter session narrows', J(N.presetSessionNarrowing(l2, { ...l2, maxSessionMinutes: 30 })) === J(['maxSessionMinutes: 60 → 30']));
  check('standard workstations only, newly, narrows', J(N.presetSessionNarrowing(l3, { ...l3, standardWorkstationsOnly: true })) === J(['standardWorkstationsOnly: false → true']));
  check('a widening narrows nothing', N.presetSessionNarrowing(l2, l3).length === 0 && N.presetSessionNarrowing(l2, { ...l2, maxSessionMinutes: 120, remoteViewOnly: 'allowed' }).length === 0);
  check('a change no session depends on narrows nothing (event logs, inventory view, fix requests, elevation)',
    N.presetSessionNarrowing(l3, { ...l3, eventLogs: 'off', inventoryView: 'off', fixRequests: 'off', elevation: 'off', diagnostics: 'off' }).length === 0);
  check('a mixed change names only its narrowing', J(N.presetSessionNarrowing(l2, { ...l2, eventLogs: 'allowed', maxSessionMinutes: 45 })) === J(['maxSessionMinutes: 60 → 45']));
}

// ── Which access-policy changes narrow a session ───────────────────────────
{
  const d = P.DEFAULT_CONTROLS;
  const loose = { ...d, attendedConsent: 'not_required', unattendedAccess: 'request', clipboard: 'request', fileTransfer: 'request', maxSessionMinutes: 120 };
  check('the same policy: nothing', N.controlsSessionNarrowing(d, d).length === 0);
  check('every widening narrows nothing', N.controlsSessionNarrowing(d, loose).length === 0);
  check('consent required, unattended off, clipboard off, file transfer off, a shorter session: each named',
    J(N.controlsSessionNarrowing(loose, d)) === J(['attendedConsent: not_required → required', 'unattendedAccess: request → off', 'clipboard: request → off', 'fileTransfer: request → off', 'maxSessionMinutes: 120 → 60']), J(N.controlsSessionNarrowing(loose, d)));
  check('trusted workstations for all narrows', J(N.controlsSessionNarrowing(d, { ...d, trustedWorkstations: 'required_for_all' })) === J(['trustedWorkstations: required_for_protected → required_for_all']));
  check('a class newly protected narrows; one removed does not', J(N.controlsSessionNarrowing(d, { ...d, protectedClasses: [...d.protectedClasses, 'SERVER'] })) === J(['protectedClasses added: SERVER'])
    && N.controlsSessionNarrowing({ ...d, protectedClasses: [...d.protectedClasses, 'SERVER'] }, d).length === 0);
  check('thresholds, alert contacts, the window and maintenance exceptions narrow no session',
    N.controlsSessionNarrowing(d, { ...d, windowMinutes: 1440, maintenanceExceptions: 'off', thresholds: { ...d.thresholds, L2: { devices: 1, businesses: 1, launches: 1, writes: 0 } }, alertDestinations: [] }).length === 0);
  check('the triggers are the six documented ones', J(N.SESSION_NARROWING_TRIGGERS) === J(['temporary_grant_revoked', 'temporary_grant_expired', 'preset_session_narrowed', 'access_policy_narrowed', 'business_policy_narrowed', 'device_class_protected']));
}

// ── The event bus never lets a listener's failure reach the narrowing ───────
{
  const bus = new N.SessionTermsEvents();
  const heard = [];
  bus.on('a', async () => { throw new Error('boom'); });
  bus.on('b', async (e) => { heard.push(e.trigger); });
  let threw = false;
  try { await bus.emit({ trigger: 'access_policy_narrowed', customerId: null, actorId: null }); } catch { threw = true; }
  check('a failing listener is contained and the next one still hears it', !threw && J(heard) === J(['access_policy_narrowed']));
}

console.log(`unit-msa-live-terms: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
