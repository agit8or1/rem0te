#!/usr/bin/env node
/**
 * KB holds, the effective patch policy and per-device patch states (0.169,
 * patch.kb-hold, patch.effective-policy, patch.device-states,
 * patch.external-exclusion-proof, §159): the three pure modules against the
 * compiled code, their web copies, and the static rules the request path,
 * the sweep and the service keep.
 *
 *   node apps/api/scripts/unit-kb-holds.mjs   (after `npx nest build`)
 */
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const src = (f) => readFileSync(join(here, '..', 'src', f), 'utf8');
const web = (f) => readFileSync(join(here, '..', '..', 'web', f), 'utf8');
const K = require(join(here, '..', 'dist', 'kb-holds', 'kb-hold.js'));
const S = require(join(here, '..', 'dist', 'patching', 'device-state.js'));
const E = require(join(here, '..', 'dist', 'patching', 'effective-policy.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const t = (s) => new Date(s);

// ── parsing ────────────────────────────────────────────────────────────────
const good = { businessId: 'cust_00000001', scope: 'customer', targetId: null, kb: ' kb5034441 ', reason: 'Breaks printing', expiresInDays: 30 };
const p = K.parseKbHold(good);
check('a good hold parses, the KB trimmed and upper-cased', p.ok && p.value.kb === 'KB5034441', JSON.stringify(p));
check('an unknown key is refused', K.parseKbHold({ ...good, allow: [] }).code === 'BAD_KB_HOLD');
check('a malformed KB is refused', K.parseKbHold({ ...good, kb: 'KB12' }).code === 'BAD_KB' && K.parseKbHold({ ...good, kb: 'KB5034441;' }).code === 'BAD_KB');
check('an unknown scope is refused', K.parseKbHold({ ...good, scope: 'tenant' }).code === 'BAD_KB_HOLD_SCOPE');
check('a customer hold names no target, the others one', K.parseKbHold({ ...good, targetId: 'grp_00000001' }).ok === false && K.parseKbHold({ ...good, scope: 'group' }).ok === false && K.parseKbHold({ ...good, scope: 'group', targetId: 'grp_00000001' }).ok);
check('a reason under 3 or over 500 characters is refused', K.parseKbHold({ ...good, reason: 'ab' }).code === 'BAD_KB_HOLD_REASON' && K.parseKbHold({ ...good, reason: 'x'.repeat(501) }).code === 'BAD_KB_HOLD_REASON');
check('a reason with a control or bidi character is refused', K.parseKbHold({ ...good, reason: 'ok‮hidden' }).ok === false && K.parseKbHold({ ...good, reason: 'a\nb c' }).ok === false);
for (const d of [0, 91, 1.5, '30', -1]) check(`an expiry of ${JSON.stringify(d)} days is refused`, K.parseKbHold({ ...good, expiresInDays: d }).code === 'BAD_KB_HOLD_EXPIRY');
check('1 and 90 days are allowed', K.parseKbHold({ ...good, expiresInDays: 1 }).ok && K.parseKbHold({ ...good, expiresInDays: 90 }).ok);
check('the limits are 3–500 and 1–90', K.REASON_MIN === 3 && K.REASON_MAX === 500 && K.EXPIRY_MIN_DAYS === 1 && K.EXPIRY_MAX_DAYS === 90);
check('KB_RE is references.ts\'s', K.KB_RE.source === require(join(here, '..', 'dist', 'patching', 'references.js')).KB_RE.source);

// ── coverage ───────────────────────────────────────────────────────────────
const hold = (o) => ({ id: 'h1', customerId: 'c1', scope: 'customer', endpointId: null, groupId: null, siteId: null, kb: 'KB5034441', expiresAt: t('2026-12-20T00:00:00Z'), endedAt: null, ...o });
const pc = (o) => ({ id: 'e1', customerId: 'c1', siteId: 's1', groups: new Set(['g1']), ...o });
const at = t('2026-12-10T00:00:00Z');
check('a customer hold covers its own customer\'s device', K.holdCovers(hold({}), pc({})));
check('never another business\'s device, whatever the scope', ['customer', 'site', 'group', 'endpoint'].every((s) => !K.holdCovers(hold({ scope: s, endpointId: 'e1', siteId: 's1', groupId: 'g1' }), pc({ customerId: 'c2' }))));
check('a pooled device (no customer) is never covered', !K.holdCovers(hold({}), pc({ customerId: null })));
check('one device: only that device', K.holdCovers(hold({ scope: 'endpoint', endpointId: 'e1' }), pc({})) && !K.holdCovers(hold({ scope: 'endpoint', endpointId: 'e2' }), pc({})));
check('a site: only devices at it', K.holdCovers(hold({ scope: 'site', siteId: 's1' }), pc({})) && !K.holdCovers(hold({ scope: 'site', siteId: 's2' }), pc({})));
check('a group: only members', K.holdCovers(hold({ scope: 'group', groupId: 'g1' }), pc({})) && !K.holdCovers(hold({ scope: 'group', groupId: 'g2' }), pc({})));
check('an unknown scope covers nothing', !K.holdCovers(hold({ scope: 'tenant' }), pc({})));
check('in force until its expiry (half-open)', K.holdInForce(hold({}), at) && !K.holdInForce(hold({}), t('2026-12-20T00:00:00Z')));
check('not in force once ended', !K.holdInForce(hold({ endedAt: t('2026-12-09T00:00:00Z') }), at));
const many = K.heldKbs([hold({ id: 'a', expiresAt: t('2026-12-15T00:00:00Z') }), hold({ id: 'b', scope: 'site', siteId: 's1' }), hold({ id: 'c', kb: 'KB1111111', endedAt: at })], pc({}), at);
check('heldKbs keeps the hold ending last per KB, and drops ended ones', many.size === 1 && many.get('KB5034441').id === 'b');
check('holdState: in force, expired, ended early', K.holdState(hold({}), at) === 'in_force' && K.holdState(hold({}), t('2026-12-21T00:00:00Z')) === 'expired'
  && K.holdState(hold({ endedAt: at, endReason: 'revoked' }), at) === 'revoked' && K.holdState(hold({ endedAt: at, endReason: 'expired' }), at) === 'expired');

// ── a plan ─────────────────────────────────────────────────────────────────
const named = [{ updateId: 'u1', revision: 1 }, { updateId: 'u2', revision: 1 }, { updateId: 'u3', revision: 1 }];
const kbOf = (u) => ({ u1: 'KB5034441', u2: 'KB5000001', u3: null })[u.updateId];
const conf = K.heldInPlan(named, kbOf, new Map([['KB5034441', { id: 'h1', expiresAt: t('2026-12-20T00:00:00Z') }]]));
check('heldInPlan names exactly the held update', conf.length === 1 && conf[0].updateId === 'u1' && conf[0].holdId === 'h1');
check('an update with no KB known is not held', K.heldInPlan([{ updateId: 'u3', revision: 1 }], kbOf, new Map([['KB5034441', { id: 'h', expiresAt: at }]])).length === 0);
const cut = K.withoutHeldKbs([{ kb: 'KB5034441' }, { kb: 'KB5000001' }, { kb: null }], new Set(['KB5034441']));
check('the sweep leaves held KBs out and keeps the rest', cut.keep.length === 2 && cut.held.join() === 'KB5034441');
check('the sweep never adds an update', K.withoutHeldKbs([{ kb: 'KB1' }], new Set()).keep.length === 1);

// ── device states ──────────────────────────────────────────────────────────
const now = t('2026-12-10T12:00:00Z');
const base = { jobStatus: 'SIGNED', updates: [], scan: { scannedAt: '2026-12-10T11:00:00Z', rebootPending: false, managers: [] }, lastSeenAt: t('2026-12-10T11:55:00Z'), staleMs: 30 * 60_000 };
const st = (o) => S.devicePatchState({ ...base, ...o }, now).state;
const tg = (o) => ({ status: 'SUCCEEDED', statusReason: null, result: { outcome: 'succeeded' }, resultAt: now, ...o });
check('verified only when a later scan no longer offers the updates', st({ target: tg({}), updates: [{ state: 'effective' }] }) === 'verified');
check('an install answer alone is never verified', st({ target: tg({}), updates: [{ state: 'installed' }] }) === 'installed_unverified');
check('installed and Windows reports a restart: reboot pending', st({ target: tg({}), updates: [{ state: 'installed' }], scan: { ...base.scan, rebootPending: true } }) === 'reboot_pending'
  && st({ target: tg({}), updates: [{ state: 'restart_required' }] }) === 'reboot_pending');
check('a failed update: failed', st({ target: tg({}), updates: [{ state: 'effective' }, { state: 'failed', detail: '0x80070005' }] }) === 'failed');
check('refused by the device: failed', st({ target: tg({ status: 'REFUSED_BY_ENDPOINT', result: { outcome: 'refused', reason: 'bad_plan' } }) }) === 'failed');
check('the agent\'s managed_elsewhere refusal: managed elsewhere', st({ target: tg({ status: 'REFUSED_BY_ENDPOINT', result: { outcome: 'refused', reason: 'managed_elsewhere' } }) }) === 'managed_elsewhere');
check('not in the plan, and another tool manages it: managed elsewhere', st({ target: null, scan: { ...base.scan, managers: ['Intune'] } }) === 'managed_elsewhere');
check('not in the plan otherwise: not planned', st({ target: null }) === 'not_planned');
check('waiting while silent: offline', st({ target: tg({ status: 'PENDING', result: null }), lastSeenAt: t('2026-12-10T10:00:00Z') }) === 'offline' && st({ target: tg({ status: 'PENDING', result: null }), lastSeenAt: null }) === 'offline');
check('waiting while reporting: in progress', st({ target: tg({ status: 'DISPATCHED', result: null }) }) === 'in_progress');
check('held by a blackout before hand-over: deferred', st({ target: tg({ status: 'PENDING', result: null }), heldBy: 'the blackout' }) === 'deferred');
check('window closed and silent: offline; reporting: deferred', st({ target: tg({ status: 'CANCELED', statusReason: 'window_closed', result: null }), lastSeenAt: null }) === 'offline'
  && st({ target: tg({ status: 'CANCELED', statusReason: 'window_closed', result: null }) }) === 'deferred');
check('a RustDesk session or a closed window on the device: deferred', st({ target: tg({ status: 'NOT_EXECUTED', statusReason: 'remote_session_open', result: null }) }) === 'deferred');
check('not executed for any other reason: failed', st({ target: tg({ status: 'NOT_EXECUTED', statusReason: 'bad_signature', result: null }) }) === 'failed');
check('awaiting approval', st({ target: tg({ status: 'PENDING', result: null }), jobStatus: 'AWAITING_APPROVAL' }) === 'awaiting_approval');
check('an uncertain outcome is unknown, never a pass', st({ target: tg({ status: 'UNKNOWN', result: null }) }) === 'unknown' && st({ target: tg({}), updates: [{ state: 'unknown' }] }) === 'unknown');
check('a deferred restart with a restart pending: deferred', st({ target: tg({ result: { outcome: 'succeeded', restart: { state: 'restart_deferred', reason: 'remote_session_open' } } }), updates: [{ state: 'installed' }], scan: { ...base.scan, rebootPending: true } }) === 'deferred');
check('none offered: nothing applied', st({ target: tg({}), updates: [{ state: 'not_applicable' }] }) === 'nothing_applied');
check('every state has a sentence', S.DEVICE_PATCH_STATES.every((x) => typeof x === 'string') && typeof S.devicePatchState({ ...base, target: null }, now).words === 'string');
check('tally counts by state', JSON.stringify(S.tallyDeviceStates(['verified', 'offline', 'verified'])) === JSON.stringify([{ state: 'verified', count: 2 }, { state: 'offline', count: 1 }]));

// ── the web copies agree ───────────────────────────────────────────────────
const webStates = web('lib/patch-device-states.ts');
const listOf = (s, name) => (s.match(new RegExp(`${name} = \\[([^\\]]+)\\]`)) ?? [])[1]?.match(/'[a-z_]+'/g)?.map((x) => x.slice(1, -1)) ?? [];
check('the console\'s device states are the API\'s, in order', JSON.stringify(listOf(webStates, 'DEVICE_PATCH_STATES')) === JSON.stringify([...S.DEVICE_PATCH_STATES]));
check('the console\'s hold scopes are the API\'s, in order', JSON.stringify(listOf(webStates, 'HOLD_SCOPES')) === JSON.stringify([...K.HOLD_SCOPES]));
check('the console labels Verified and never decides it', /verified: \{ label: 'Verified'/.test(webStates) && !/effective/.test(webStates.replace(/\/\*[\s\S]*?\*\//g, '')));

// ── effective policy ───────────────────────────────────────────────────────
const won = (i) => E.effectiveCandidates(i).find((c) => c.won).kind;
check('Exclude on the device wins over everything', won({ mode: 'exclude', named: null, handMade: { name: 'h' }, companyWide: { name: 'c' } }) === 'device_setting');
check('a named active policy wins', won({ mode: 'policy', named: { name: 'p', active: true }, handMade: null, companyWide: { name: 'c' } }) === 'device_setting');
check('a named retired policy patches nothing (never silently inherits)', won({ mode: 'policy', named: { name: 'p', active: false }, handMade: null, companyWide: { name: 'c' } }) === 'none');
check('inherit: a hand-made policy before the company-wide one', won({ mode: 'inherit', named: null, handMade: { name: 'h' }, companyWide: { name: 'c' } }) === 'hand_made');
check('inherit: company-wide when nothing else', won({ mode: 'inherit', named: null, handMade: null, companyWide: { name: 'c' } }) === 'company_wide');
check('inherit and nothing: no automatic patching', won({ mode: 'inherit', named: null, handMade: null, companyWide: null }) === 'none');
// 0.304 (pm.patch-policy-group-assignment): a group, tag or site policy after a hand-made one, before the company-wide one.
check('inherit: a group, tag or site policy before the company-wide one, after a hand-made one', won({ mode: 'inherit', named: null, handMade: null, companyWide: { name: 'c' }, target: { name: 't', scope: 'group' } }) === 'target'
  && won({ mode: 'inherit', named: null, handMade: { name: 'h' }, companyWide: { name: 'c' }, target: { name: 't', scope: 'group' } }) === 'hand_made'
  && won({ mode: 'exclude', named: null, handMade: null, companyWide: null, target: { name: 't', scope: 'site' } }) === 'device_setting');
check('exactly one source wins, each with a reason', [{ mode: 'inherit', named: null, handMade: null, companyWide: { name: 'c' } }].every((i) => { const l = E.effectiveCandidates(i); return l.filter((c) => c.won).length === 1 && l.every((c) => c.why.length > 0); }));
const occ = [{ start: t('2026-12-12T02:00:00Z'), end: t('2026-12-12T04:00:00Z') }, { start: t('2026-12-19T02:00:00Z'), end: t('2026-12-19T04:00:00Z') }];
const bo = (o) => ({ name: 'Freeze', startsAt: t('2026-12-11T00:00:00Z'), endsAt: t('2026-12-13T00:00:00Z'), endedAt: null, ...o });
check('no blackout: the next occurrence', E.nextEligibleWindow(occ, [], now).start.getTime() === occ[0].start.getTime());
const skip = E.nextEligibleWindow(occ, [bo({})], now);
check('a window wholly inside a blackout is skipped', skip.start.getTime() === occ[1].start.getTime() && skip.skipped === 1 && skip.delayedBy.join() === 'Freeze');
const late = E.nextEligibleWindow(occ, [bo({ endsAt: t('2026-12-12T03:00:00Z') })], now);
check('a blackout ending inside a window delays its start', late.start.getTime() === t('2026-12-12T03:00:00Z').getTime() && late.end.getTime() === occ[0].end.getTime());
const early = E.nextEligibleWindow(occ, [bo({ startsAt: t('2026-12-12T03:00:00Z'), endsAt: t('2026-12-12T05:00:00Z') })], now);
check('a blackout starting inside a window cuts its end', early.start.getTime() === occ[0].start.getTime() && early.end.getTime() === t('2026-12-12T03:00:00Z').getTime());
check('an ended blackout holds nothing', E.nextEligibleWindow(occ, [bo({ endedAt: now })], now).start.getTime() === occ[0].start.getTime());
check('nothing eligible: null', E.nextEligibleWindow(occ, [bo({ endsAt: t('2026-12-30T00:00:00Z') })], now) === null);

// ── static rules ───────────────────────────────────────────────────────────
const asvc = src('actions/actions.service.ts');
const cp = asvc.slice(asvc.indexOf('async createPlan(actor: ActorContext, r: PlanRequest)'));
check('createPlan refuses held updates before the signer is asked', cp.indexOf('this.refuseHeldUpdates(eps, r)') > 0 && cp.indexOf('this.refuseHeldUpdates(eps, r)') < cp.indexOf('this.signer.submit('));
check('it refuses MANAGED_ELSEWHERE before KB_HELD, only for an update install', /if \(action\.id === UPDATE_INSTALL\.id\) await this\.refuseHeldUpdates\(eps, r\);/.test(asvc)
  && asvc.indexOf("code: 'MANAGED_ELSEWHERE'") < asvc.indexOf("code: 'KB_HELD'"));
const svc = src('kb-holds/kb-hold.service.ts');
const create = svc.slice(svc.indexOf('async create('), svc.indexOf('async create(') + 4000);
check('create: refusal, then assertFresh naming patching.kbhold, then logOrFail, then the insert',
  create.indexOf('this.refusal(') < create.indexOf("action: 'patching.kbhold'") && create.indexOf("action: 'patching.kbhold'") < create.indexOf('logOrFail(') && create.indexOf('logOrFail(') < create.indexOf('patchKbHold.create('));
const revoke = svc.slice(svc.indexOf('async revoke('), svc.indexOf('async revoke(') + 1500);
check('ending early never asks', !/assertFresh/.test(revoke));
check('every end is a conditional updateMany with its audit row in one transaction', /\$transaction\([\s\S]{0,400}patchKbHold\.updateMany\(\{ where: \{ id: h\.id, endedAt: null \}/.test(svc) && /PATCH_KB_HOLD_ENDED/.test(svc));
check('the policy sweep records expiry first and leaves held KBs out', /await this\.kbHolds\.expire\(now\);/.test(src('patching/policies.service.ts')) && /withoutHeldKbs\(/.test(src('patching/policies.service.ts')));
check('nothing about a hold reaches the signed policy document', !/kbHold|kb-hold|KB_HELD/i.test(src('actions/patch-policy.ts')));

console.log(`\nunit-kb-holds: ${passed} passed, ${failures.length} failed`);
for (const f of failures) console.log(`  ✗ ${f}`);
process.exit(failures.length ? 1 : 0);
