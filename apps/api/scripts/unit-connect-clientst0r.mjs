#!/usr/bin/env node
// Agit8or Connect rem0te-clientst0r/1, unit tests (0.274, §277, K4), against dist/ (run `npx nest build` first):
// the profile as the trusted catalog defines it (routes, schemas, the kit's candidate routes), the alert and
// health items (exactly the schema's fields, only device and patch conditions, stable data for an unchanged
// alert or state, no credential), the ticket status handler on a recording transaction (a link and a history
// line, nothing else: never an alert's state, never an endpoint, a resolved or closed ticket included), the
// extension advertised, and the source rules around it (no device-action import, ticket-rmm-v1's guard).
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const K = require(join(dist, 'connect', 'connect-clientst0r.js'));
const R = require(join(dist, 'connect', 'connect-sync-registry.js'));
const C = require(join(dist, 'connect', 'connect-catalog.js'));
const P = require(join(dist, 'connect', 'connect-protocol.js'));
const POL = require(join(dist, 'connect', 'connect-sync-policy.js'));
const S = require(join(dist, 'connect', 'vendor', 'agit8or-connect', 'src', 'index.js'));

let pass = 0, fail = 0;
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  ✓ ${n}`); } else { fail++; console.log(`  ✗ ${n}${d ? `\n      ${d}` : ''}`); } };
const section = (t) => console.log(`\n${t}`);
const acode = async (fn) => { try { await fn(); return null; } catch (e) { return e.code ?? e.message; } };

const t = C.trustedCatalog();
check(!('error' in t), 'the vendored catalog passes its trust anchor', JSON.stringify(t.error ?? ''));
const cat = t.catalog;
const valid = (type, data) => cat.validateEventData(K.PROFILE_ID, type, { ...data, revision: 1 });

section('The profile, as the trusted catalog and the kit define it');
const doc = cat.profiles[K.PROFILE_ID];
check(doc?.extension.name === 'rem0te-clientst0r' && doc.extension.version === 1, 'rem0te-clientst0r/1 is in the pinned catalog');
const types = (doc?.events ?? []).map((e) => `${e.sender}>${e.receiver}:${e.type}:${e.data_schema}`).sort().join('|');
check(types === 'clientst0r>rem0te:clientst0r.ticket.status:msp.ticket-1|rem0te>clientst0r:alert.raised:rem0te.alert-1|rem0te>clientst0r:alert.resolved:rem0te.alert-1|rem0te>clientst0r:alert.updated:rem0te.alert-1|rem0te>clientst0r:rem0te.device.health:rem0te.device.health-1',
  'its five events: three alerts and device health out, ticket status in', types);
const cand = (t.host.candidate_routes?.clientst0r ?? []).filter((r) => r.profile === K.PROFILE_ID).map((r) => `${r.direction}:${r.type}`).sort().join();
check(cand === 'in:clientst0r.ticket.status,out:alert.raised,out:alert.resolved,out:alert.updated,out:rem0te.device.health', 'the kit lists all five as candidate routes for the hub', cand);
check(P.OUR_EXTENSIONS['rem0te-clientst0r']?.[0] === 1 && P.EXT_REM0TE_CLIENTST0R === 'rem0te-clientst0r', 'rem0te-clientst0r/1 is advertised now that it is implemented');
check(S.negotiateExtensions({ 'rem0te-clientst0r': [1] }, P.OUR_EXTENSIONS)['rem0te-clientst0r'] === 1 && !('rem0te-clientst0r' in S.negotiateExtensions({}, P.OUR_EXTENSIONS)), 'negotiated only when the hub advertises it too');
check(JSON.stringify(Object.fromEntries(Object.entries(K.clientst0rProfile.outbound).map(([k, v]) => [k, v.cadence]))) === '{"alert.raised":"realtime","alert.updated":"realtime","alert.resolved":"realtime","rem0te.device.health":"health"}'
  && Object.keys(K.clientst0rProfile.inbound).join() === 'clientst0r.ticket.status' && typeof K.clientst0rProfile.snapshot === 'function' && !K.clientst0rProfile.testOnly,
  'cadences: alerts realtime, device health on the health schedule; one inbound handler; a real (not test-only) profile');

section('Registration and usable routes');
R.resetSyncProfiles();
check(R.usableRoutes('clientst0r', { 'rem0te-clientst0r': 1 }).length === 0, 'nothing is usable before the profile is registered');
K.registerClientst0rProfile();
const routes = R.usableRoutes('clientst0r', { 'rem0te-clientst0r': 1 }).map((r) => `${r.direction}:${r.type}`).sort().join();
check(routes === 'in:clientst0r.ticket.status,out:alert.raised,out:alert.resolved,out:alert.updated,out:rem0te.device.health', 'registered and negotiated: the five routes', routes);
check(R.usableRoutes('clientst0r', {}).length === 0 && R.usableRoutes('opnmgr', { 'rem0te-clientst0r': 1 }).length === 0 && R.usableRoutes(null, { 'rem0te-clientst0r': 1 }).length === 0,
  'not negotiated, another application, or no peer: no route');
check(R.syncProfile(K.PROFILE_ID) === K.clientst0rProfile, 'the registry returns it outside a test process too');

section('Alerts: rem0te.alert/1, device and patch conditions only');
const at = new Date('2026-12-20T10:00:00Z');
const base = { id: 'cmalert0000001', kind: 'OFFLINE', severity: 'CRITICAL', state: 'OPEN', endpointId: 'cmendpt0000001', firstSeenAt: at, resolvedAt: null };
const raised = K.alertItem(base, 'alert.raised');
check(raised && raised.objectId === base.id && JSON.stringify(Object.keys(raised.data).sort()) === '["asset_id","condition","incident_id","observed_at","schema","severity"]', 'an offline alert carries exactly the schema\'s fields (no name, no title, no address)', JSON.stringify(raised));
check(raised.data.condition === 'device_offline' && raised.data.severity === 'critical' && raised.data.incident_id === base.id && raised.data.asset_id === base.endpointId && raised.data.observed_at === Math.floor(at.getTime() / 1000),
  'incident id = the alert id, asset id = the computer id, condition device_offline', JSON.stringify(raised.data));
check(valid('alert.raised', raised.data).length === 0 && valid('alert.updated', raised.data).length === 0, 'it validates against rem0te.alert/1 (sender side, strict)', JSON.stringify(valid('alert.raised', raised.data)));
const patch = K.alertItem({ ...base, kind: 'UPDATES_MISSING', severity: 'WARNING' }, 'alert.raised');
check(patch?.data.condition === 'patch_overdue' && patch.data.severity === 'warning' && valid('alert.raised', patch.data).length === 0, 'security updates missing → patch_overdue');
const notCarried = ['CPU_HIGH', 'MEMORY_HIGH', 'DISK_FREE', 'SERVICE_STOPPED', 'EVENT_MATCH', 'REBOOT_PENDING', 'AGENT_SILENT', 'BACKUP_FAILED', 'SECURITY_POLICY_DRIFT', 'CREDENTIAL_ROTATION', 'SITE_OUTAGE', 'UPDATE_FAILED'];
check(notCarried.every((k) => K.alertItem({ ...base, kind: k }, 'alert.raised') === null) && JSON.stringify(Object.keys(K.CARRIED_CONDITIONS).sort()) === '["OFFLINE","UPDATES_MISSING"]',
  'every other kind is not carried (MSP_INTEROP.md: device or patch only); AGENT_SILENT is not "offline" (the computer is reachable)');
check(K.alertItem({ ...base, endpointId: null }, 'alert.raised') === null && K.alertItem({ ...base, id: 'bad id!' }, 'alert.raised') === null && K.alertItem({ ...base, severity: 'BOGUS' }, 'alert.raised') === null,
  'no computer, an id the contract cannot carry, or an unknown severity: not carried');
const upd = K.alertItem({ ...base, lastSeenAt: new Date() }, 'alert.updated');
check(JSON.stringify(upd.data) === JSON.stringify(raised.data), 'the same alert in the same state is the same data (observed_at = first seen), so repeats never become changes');
const res = K.alertItem({ ...base, state: 'RESOLVED', resolvedAt: new Date('2026-12-20T11:00:00Z') }, 'alert.resolved');
check(res.data.observed_at === Math.floor(Date.parse('2026-12-20T11:00:00Z') / 1000) && valid('alert.resolved', res.data).length === 0, 'resolved: observed_at is when rem0te resolved it');
check([raised, patch, res].every((i) => POL.secretFindings(i.data).length === 0), 'no item looks like a credential to the outbox');
check(valid('alert.raised', { ...raised.data, title: 'Server down' }).length > 0 && valid('alert.raised', { ...raised.data, condition: 'cpu_high' }).length > 0,
  'the contract refuses an extra field or another condition (the outbox would refuse it: never sent silently)');

section('Device health: rem0te.device.health/1, measured here only');
check(K.healthState({ isOnline: true, lastSeenAt: new Date() }) === 'online' && K.healthState({ isOnline: false, lastSeenAt: new Date() }) === 'offline' && K.healthState({ isOnline: true, lastSeenAt: null }) === 'unknown',
  'online / offline from the stale sweep\'s isOnline; never reported in: unknown');
check(K.healthState.length === 1 && !/ticket/i.test(K.healthState.toString()), 'its only input is the computer\'s own state: a ticket is never an input');
const h = K.healthItem('cmendpt0000001', 'offline', at);
check(h && JSON.stringify(Object.keys(h.data).sort()) === '["device_id","observed_at","schema","state"]' && valid('rem0te.device.health', h.data).length === 0 && h.type === 'rem0te.device.health',
  'a health item is exactly the schema\'s fields and validates', JSON.stringify(h));
check(JSON.stringify(K.healthItem('cmendpt0000001', 'offline', at).data) === JSON.stringify(h.data) && K.healthItem('bad id!', 'online', at) === null, 'the same state since the same time is the same data; an id the contract cannot carry is skipped');

section('Ticket status in: msp.ticket/1, a view only');
const ex = JSON.parse(readFileSync(join(dist, 'connect', 'vendor', 'agit8or-connect', 'catalog', 'examples', 'rem0te-clientst0r-1', 'valid', 'clientst0r.json'), 'utf8')).envelope;
const recv = cat.receiveEventData(K.PROFILE_ID, ex.type, { ...ex.data, action: 'reboot', script: 'format c:', password: 'hunter2' });
check(recv.errors.length === 0 && !('action' in recv.data) && !('script' in recv.data) && !('password' in recv.data), 'the receiver drops unknown fields (an "action", a "script", a "password") and validates the rest', JSON.stringify(recv));

/** A transaction that records every model and method used, and answers what the handler reads. */
function recordingTx({ alert = null, link = null } = {}) {
  const calls = [];
  const model = (name, impl) => new Proxy({}, { get: (_, m) => async (arg) => { calls.push(`${name}.${String(m)}`); const f = impl[m]; return f ? f(arg) : null; } });
  const tx = new Proxy({}, {
    get: (_, name) => {
      if (name === 'monitorAlert') return model('monitorAlert', { findFirst: (a) => (alert && a.where.id === alert.id && a.where.customerId === alert.customerId ? { id: alert.id, endpointId: alert.endpointId } : null) });
      if (name === 'connectTicketLink') return model('connectTicketLink', { findUnique: () => link, update: (a) => a, create: (a) => a });
      if (name === 'monitorAlertEvent') return model('monitorAlertEvent', { create: (a) => a });
      return model(String(name), {});
    },
  });
  return { tx, calls };
}
const ctx = { tenantId: 'tenant1', customerId: 'cust1', connectionId: '11111111-1111-4111-8111-111111111111', grantId: 'g', eventId: 'e', publish: async () => { throw new Error('a ticket status never publishes'); } };
const change = (state, incident = 'cmalert0000001', ticket = 'T-1024') => ({ profile: K.PROFILE_ID, type: 'clientst0r.ticket.status', revision: 2, data: { schema: 'msp.ticket/1', revision: 2, observed_at: 1767225600, incident_id: incident, ticket_id: ticket, state } });
const myAlert = { id: 'cmalert0000001', customerId: 'cust1', endpointId: 'cmendpt0000001' };
for (const state of ['open', 'acknowledged', 'resolved', 'closed']) {
  const { tx, calls } = recordingTx({ alert: myAlert });
  const out = await K.applyTicketStatus(tx, change(state), ctx);
  const writes = calls.filter((c) => !/\.(findFirst|findUnique|findMany|count)$/.test(c));
  check(out === 'linked' && writes.join() === 'connectTicketLink.create,monitorAlertEvent.create',
    `"${state}": one ticket link and one history line; no alert update, no endpoint, no publish`, calls.join());
}
{
  const { tx, calls } = recordingTx({ alert: myAlert, link: { id: 'l1', ticketId: 'T-0001' } });
  await K.applyTicketStatus(tx, change('closed'), ctx);
  check(calls.filter((c) => !/\.(findFirst|findUnique)$/.test(c)).join() === 'connectTicketLink.update,monitorAlertEvent.create', 'a newer revision updates the link (the previous ticket id kept in the history line)', calls.join());
}
{
  const { tx, calls } = recordingTx({ alert: { ...myAlert, customerId: 'another-business' } });
  const out = await K.applyTicketStatus(tx, change('resolved'), ctx);
  check(out === 'uncorrelated' && calls.join() === 'monitorAlert.findFirst', 'an incident that is not an alert of the granted business: nothing stored (correlated only within the grant\'s business)', calls.join());
}
check(await acode(() => K.applyTicketStatus(recordingTx().tx, change('reopened'), ctx)) !== null && await acode(() => K.applyTicketStatus(recordingTx().tx, change('open', 'bad id!'), ctx)) !== null,
  'a state or id outside the contract throws (the engine quarantines it after rollback)');

section('Source rules');
const strip = (x) => x.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
const src = strip(readFileSync(join(here, '..', 'src', 'connect', 'connect-clientst0r.ts'), 'utf8'));
check(!/ActionsService|ScriptRun|RemoteAccess|PatchPolicy|createPlan|DeviceControl|containment|SecurityPolicy|from '\.\.\/(actions|scripts|patching|remote|containment|security)/i.test(src),
  'the profile imports and names no action, script, patch, remote-access, containment or policy service');
const handler = src.slice(src.indexOf('export async function applyTicketStatus('), src.indexOf('async function snapshot('));
check(handler.length > 200 && !/monitorAlert\.(update|updateMany|upsert|delete)|endpoint\.|state: '(ACKNOWLEDGED|RESOLVED|OPEN)'|resolvedAt|acknowledgedAt|isOnline|ctx\.publish/.test(handler),
  'the handler never writes an alert, an endpoint, a resolution or an acknowledgement, and never publishes');
const ae = strip(readFileSync(join(here, '..', 'src', 'monitoring', 'alert-events.service.ts'), 'utf8'));
// 0.292 (§298): the Connect path is asked when an owed event is delivered (drain), before deliver's own guard.
const emit = ae.slice(ae.indexOf('private async drain('), ae.indexOf('private async patchFor('));
check(emit.indexOf('path = await this.connect.emit(alertId, o.type as AlertEventType);') > 0 && emit.indexOf('path = await this.connect.emit(alertId, o.type as AlertEventType);') < emit.indexOf('const r = await this.deliver(')
  && /if \(path === 'connect'\) \{ await this\.prisma\.alertEventIntent\.deleteMany\(\{ where: \{ id: o\.id \} \}\); continue; \}/.test(emit)
  && /if \(type === 'alert\.raised' && !\(await legacyMayRaise\(tx, m\.customerId, alertId\)\)\) return false;/.test(emit) && emit.indexOf('legacyMayRaise(') < emit.indexOf('signAlertEvent('),
  'ticket-rmm-v1: the Connect path is asked first, and its own raise is refused under the route lock for an alert pinned to Connect, before anything is signed');

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
