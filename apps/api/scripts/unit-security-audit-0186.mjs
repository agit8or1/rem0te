#!/usr/bin/env node
/**
 * Unit proof of 0.186 (§176): R01 (every capability on the target computer,
 * from one grant), R07 (outbound revalidation, permanent refusals, stable
 * event ids) and R08 (no empty-secret fallback, boot refusal, one key per
 * purpose, step-up proofs bound to the session).
 *
 *   cd apps/api && npx nest build && node scripts/unit-security-audit-0186.mjs
 *
 * Reads the compiled `dist`; touches no database, network or clock beyond
 * Date.now().
 */
import { createRequire } from 'node:module';
import { createHmac, randomBytes } from 'node:crypto';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = (...p) => require(path.join(here, '..', 'dist', ...p));
const srcDir = path.join(here, '..', 'src');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };

// ── R01: one grant, every capability, this computer ─────────────────────────
{
  const { technicianGrantAllowsAll, AccessControlService } = dist('rbac', 'access-control.service.js');
  const src = (caps, endpointIds) => ({ assignmentId: randomBytes(4).toString('hex'), via: 'DIRECT', temporary: false, groupId: null, groupName: null, capabilities: caps, endpointIds, startsAt: null, expiresAt: null, schedule: null });
  // The R01 shape: security:view everywhere, computers:edit only on SRV.
  const tech = { businessId: 'biz', businessName: 'B', capabilities: ['security:view', 'computers:view', 'computers:edit'], endpointIds: null,
    sources: [src(['security:view', 'computers:view'], null), src(['computers:edit', 'computers:view'], ['SRV'])] };
  const NEED = ['security:view', 'computers:edit'];
  check('R01: view-everywhere + edit-on-SRV does not give both on PC', technicianGrantAllowsAll(tech, NEED, 'PC') === false);
  check('R01: nor on SRV (no single grant carries both)', technicianGrantAllowsAll(tech, NEED, 'SRV') === false);
  const both = { ...tech, sources: [...tech.sources, src(['security:view', 'computers:edit'], ['SRV'])] };
  check('R01: a grant carrying both on SRV allows SRV', technicianGrantAllowsAll(both, NEED, 'SRV') === true);
  check('R01: and still not PC', technicianGrantAllowsAll(both, NEED, 'PC') === false);
  check('R01: an empty capability list needs only reach', technicianGrantAllowsAll(tech, [], 'SRV') === true && technicianGrantAllowsAll({ ...tech, sources: [src(['x'], ['A'])] }, [], 'B') === false);

  const acl = new AccessControlService({});
  const base = { userId: 'u', email: 'e', tenantId: 't', businessId: 'biz', isPlatformAdmin: false, roleType: null, capabilities: ['security:view', 'computers:edit'] };
  check('canOnEndpoint: a technician is judged per grant, never on the union', acl.canOnEndpoint({ ...base, technician: tech }, 'PC', NEED) === false && acl.canOnEndpoint({ ...base, technician: both }, 'SRV', NEED) === true);
  check('canOnEndpoint: a Platform Admin passes', acl.canOnEndpoint({ ...base, isPlatformAdmin: true, capabilities: [] }, 'PC', NEED) === true);
  check('canOnEndpoint: a Business User needs every capability on the membership', acl.canOnEndpoint(base, 'PC', NEED) === true && acl.canOnEndpoint({ ...base, capabilities: ['security:view'] }, 'PC', NEED) === false);

  // assertEndpointCapabilities: 404 for unseen, 403 NO_CAPABILITY only for seen.
  const ep = { id: 'PC', customerId: 'biz', tenantId: 't', status: 'ACTIVE', accessMode: 'COMPANY_WIDE', name: 'PC' };
  const fakePrisma = { endpoint: { findUnique: async ({ where }) => (where.id === 'PC' || where.id === 'SRV' ? { ...ep, id: where.id } : where.id === 'OTHER' ? { ...ep, id: 'OTHER', customerId: 'other' } : null), count: async () => 1 } };
  const acl2 = new AccessControlService(fakePrisma);
  const statusOf = async (p) => { try { await p; return 200; } catch (e) { return `${e.getStatus?.() ?? 'x'}:${e.getResponse?.()?.code ?? ''}`; } };
  const t = { ...base, technician: tech };
  check('assertEndpointCapabilities: another business\'s computer is 404', (await statusOf(acl2.assertEndpointCapabilities(t, 'OTHER', NEED))).startsWith('404'));
  check('assertEndpointCapabilities: an unknown id is the same 404', (await statusOf(acl2.assertEndpointCapabilities(t, 'NOPE', NEED))).startsWith('404'));
  const onlySrv = { ...base, technician: { ...tech, sources: [src(['computers:edit'], ['SRV'])] } };
  check('assertEndpointCapabilities: a computer no grant reaches is 404, not 403', (await statusOf(acl2.assertEndpointCapabilities(onlySrv, 'PC', NEED))).startsWith('404'));
  check('assertEndpointCapabilities: a visible computer missing a capability is 403 NO_CAPABILITY', (await statusOf(acl2.assertEndpointCapabilities(t, 'PC', NEED))) === '403:NO_CAPABILITY');
  check('assertEndpointCapabilities: one grant with both passes', (await statusOf(acl2.assertEndpointCapabilities({ ...base, technician: both }, 'SRV', NEED))) === 200);
}

// ── R07: outbound decision, permanent refusals, stable ids ───────────────────
{
  const G = dist('integration', 'outbound-guard.js');
  const ok = { peerConfigured: true, mappingCustomerId: 'A', expectedCustomerId: 'A', deviceCustomerId: 'A', requesterAllowed: true, paused: false };
  check('R07: everything still true → send', G.outboundDecision(ok).action === 'send');
  check('R07: peer removed → withheld', G.outboundDecision({ ...ok, peerConfigured: false }).reason === 'PEER_REMOVED');
  check('R07: mapping revoked → withheld', G.outboundDecision({ ...ok, mappingCustomerId: null }).reason === 'NOT_MAPPED');
  check('R07: mapping now another customer → withheld', G.outboundDecision({ ...ok, mappingCustomerId: 'B' }).reason === 'MAPPING_CHANGED');
  check('R07: device moved to another customer → withheld, never sent to either', G.outboundDecision({ ...ok, deviceCustomerId: 'B' }).reason === 'DEVICE_MOVED');
  check('R07: device deleted → withheld', G.outboundDecision({ ...ok, deviceCustomerId: null }).reason === 'DEVICE_MOVED');
  check('R07: no device named → not a device check', G.outboundDecision({ ...ok, deviceCustomerId: undefined }).action === 'send');
  check('R07: requester lost the permission → withheld', G.outboundDecision({ ...ok, requesterAllowed: false }).reason === 'REQUESTER_REVOKED');
  check('R07: a pause holds (no attempt spent), never withholds', G.outboundDecision({ ...ok, paused: true }).action === 'hold');
  check('R07: a moved device under a pause is still withheld (move wins)', G.outboundDecision({ ...ok, paused: true, deviceCustomerId: 'B' }).action === 'withhold');
  check('R07: 401 and 403 are permanent; 429, 500, 503 and 404 are not', G.isPermanentRefusal(401) && G.isPermanentRefusal(403) && ![429, 500, 503, 404, 200].some(G.isPermanentRefusal));
  const d = createHmac('sha256', 'k').update('x').digest('hex');
  const id = G.stableEventId(d);
  check('R07: a stable event id is a UUID (v5 nibble, RFC variant)', /^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(id), id);
  check('R07: the same input gives the same id; another gives another', G.stableEventId(d) === id && G.stableEventId(createHmac('sha256', 'k').update('y').digest('hex')) !== id);
  const { SecuritySnapshotEvent, TicketCreateRequestEvent } = dist('integration', 'contract.js');
  check('R07: the contract accepts the stable id (no contract change)', SecuritySnapshotEvent.shape.event_id.safeParse(id).success && TicketCreateRequestEvent.shape.event_id.safeParse(id).success);
  const T = dist('integration', 'ticket-request.client.js');
  const peer = { id: 'p' };
  const tk = { subject: 's', body: 'b', endpointId: 'e', computerName: 'c', sourceRef: 'alert:1' };
  check('R07: a ticket request\'s id is stable for the same ticket', T.ticketRequestEventId(peer, 'org', tk) === T.ticketRequestEventId(peer, 'org', tk));
  check('R07: and differs for other words, another device, organization or source', new Set([
    T.ticketRequestEventId(peer, 'org', tk), T.ticketRequestEventId(peer, 'org', { ...tk, body: 'b2' }), T.ticketRequestEventId(peer, 'org', { ...tk, endpointId: 'e2' }),
    T.ticketRequestEventId(peer, 'org2', tk), T.ticketRequestEventId(peer, 'org', { ...tk, sourceRef: 'alert:2' }),
  ]).size === 5);
  let threw = false; try { G.stableEventId('nothex'); } catch { threw = true; }
  check('R07: stableEventId refuses anything but a SHA-256 hex digest', threw);
}

// ── R08: keys per purpose, no empty fallback ────────────────────────────────
{
  const K = dist('common', 'purpose-keys.js');
  const s = randomBytes(32).toString('hex');
  const keys = Object.keys(K.KEY_PURPOSES).map((p) => K.purposeKeyHex(p === 'launcher-token' ? s : s, p));
  check('R08: every purpose has its own key, none equal to the secret', new Set(keys).size === keys.length && !keys.includes(s));
  for (const bad of [undefined, null, '', 'x'.repeat(31)]) {
    let threw = false; try { K.purposeKey(bad, 'step-up'); } catch { threw = true; }
    check(`R08: purposeKey refuses ${bad === undefined ? 'a missing' : bad === null ? 'a null' : bad === '' ? 'an empty' : 'a 31-character'} secret`, threw);
  }
  const SB = dist('common', 'secret-box.js');
  let threw = false; try { SB.encryptionKeyBytes(undefined); } catch { threw = true; }
  check('R08: encryptionKeyBytes refuses a missing ENCRYPTION_KEY (no empty key)', threw && SB.encryptionKeyBytes('ab'.repeat(32)).length === 32);

  // Static: no `?? ''` / `|| ''` fallback on a secret anywhere in the API source.
  const files = [];
  const walk = (d) => { for (const n of readdirSync(d)) { const p = path.join(d, n); if (statSync(p).isDirectory()) walk(p); else if (p.endsWith('.ts')) files.push(p); } };
  walk(srcDir);
  const fallback = /(get<string>\('[A-Z_]*(SECRET|KEY|TOKEN)'\)|process\.env\.[A-Z_]*(SECRET|_KEY|TOKEN)|encKey|SECRET|ENCRYPTION_KEY)\s*(\?\?|\|\|)\s*['"`]{2}/;
  const code = (f) => readFileSync(f, 'utf8').split('\n').filter((l) => !/^\s*(\*|\/\/|\/\*)/.test(l)).join('\n');
  const hits = files.filter((f) => fallback.test(code(f))).map((f) => path.relative(srcDir, f));
  check('R08: no empty-string fallback for a secret or key in apps/api/src', hits.length === 0, hits.join(', '));
  const read = (p) => readFileSync(path.join(srcDir, p), 'utf8');
  check('R08: the session JWT is signed and verified under the derived session key',
    /purposeKeyHex\(config\.get<string>\('JWT_SECRET'\), 'session-jwt'\)/.test(read('auth/auth.module.ts')) && /purposeKeyHex\(config\.get<string>\('JWT_SECRET'\), 'session-jwt'\)/.test(read('auth/strategies/jwt.strategy.ts')));
  check('R08: the launcher token under the derived launcher key (sign and verify)', (read('launcher/launcher.service.ts').match(/purposeKeyHex\(this\.config\.get<string>\('LAUNCHER_TOKEN_SECRET'\), 'launcher-token'\)/g) ?? []).length === 2);
}

// ── R08: boot refuses a missing or weak secret ──────────────────────────────
{
  const { validateConfig } = dist('config', 'configuration.js');
  const good = { DATABASE_URL: 'postgresql://x@127.0.0.1/x_test', JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'), ENCRYPTION_KEY: randomBytes(32).toString('hex') };
  const why = (over) => { try { validateConfig({ ...good, ...over }); return null; } catch (e) { return e.message; } };
  check('boot: a good configuration is accepted', why({}) === null, why({}));
  check('boot: JWT_SECRET missing is refused', !!why({ JWT_SECRET: undefined }));
  check('boot: LAUNCHER_TOKEN_SECRET missing is refused', !!why({ LAUNCHER_TOKEN_SECRET: undefined }));
  check('boot: ENCRYPTION_KEY missing is refused', !!why({ ENCRYPTION_KEY: undefined }));
  check('boot: a 31-character LAUNCHER_TOKEN_SECRET is refused (minimum now 32)', /LAUNCHER_TOKEN_SECRET/.test(why({ LAUNCHER_TOKEN_SECRET: randomBytes(16).toString('hex').slice(0, 31) }) ?? ''));
  check('boot: a 32-character random LAUNCHER_TOKEN_SECRET is accepted', why({ LAUNCHER_TOKEN_SECRET: randomBytes(16).toString('hex') }) === null);
  check('boot: a repetitive JWT_SECRET ("a" × 64) is refused', /JWT_SECRET/.test(why({ JWT_SECRET: 'a'.repeat(64) }) ?? ''));
  check('boot: a repetitive LAUNCHER_TOKEN_SECRET is refused', /LAUNCHER_TOKEN_SECRET/.test(why({ LAUNCHER_TOKEN_SECRET: 'ab'.repeat(32) }) ?? ''));
  check('boot: a repetitive ENCRYPTION_KEY ("ab" × 32) is refused', /ENCRYPTION_KEY/.test(why({ ENCRYPTION_KEY: 'ab'.repeat(32) }) ?? ''));
  check('boot: LAUNCHER_TOKEN_SECRET equal to JWT_SECRET is refused (0.183, kept)', /LAUNCHER_TOKEN_SECRET/.test(why({ LAUNCHER_TOKEN_SECRET: good.JWT_SECRET }) ?? ''));
  check('boot: ENCRYPTION_KEY equal to JWT_SECRET is refused', /ENCRYPTION_KEY/.test(why({ JWT_SECRET: good.ENCRYPTION_KEY }) ?? ''));
  check('boot: a short HEALTH_TOKEN, when set, is refused', /HEALTH_TOKEN/.test(why({ HEALTH_TOKEN: 'short' }) ?? ''));
  check('boot: an AUDIT_EXPORT_TOKEN reusing JWT_SECRET is refused', /AUDIT_EXPORT_TOKEN/.test(why({ AUDIT_EXPORT_TOKEN: good.JWT_SECRET }) ?? ''));
  check('boot: a good HEALTH_TOKEN is accepted; unset is fine', why({ HEALTH_TOKEN: randomBytes(16).toString('hex') }) === null);
  const msg = why({ JWT_SECRET: 'a'.repeat(64) }) ?? '';
  check('boot: the refusal never echoes the secret', !msg.includes('a'.repeat(32)));
}

// ── R08: step-up proofs bound to the session ────────────────────────────────
{
  const { StepUpService, STEP_UP_COOKIE, STEP_UP_TTL_MS } = dist('auth', 'step-up.service.js');
  const K = dist('common', 'purpose-keys.js');
  const { MACHINE_KIND } = dist('apikeys', 'machine-principal.js');
  const JWT = randomBytes(32).toString('hex');
  const svc = new StepUpService({ get: (k) => (k === 'JWT_SECRET' ? JWT : undefined) }, {});
  const mint = (sub, iat, sid, method = 'password') => {
    let tok = null;
    svc.issue({ cookie: (n, v) => { if (n === STEP_UP_COOKIE) tok = v; } }, sub, iat, method, sid);
    return tok;
  };
  const reqFor = (user, tok, extra = {}) => ({ user, cookies: tok ? { [STEP_UP_COOKIE]: tok } : {}, headers: {}, ...extra });
  const IAT = Math.floor(Date.now() / 1000) - 5;
  const S1 = { sub: 'u1', iat: IAT, sid: 'sid-one-aaaaaaaaaaaa', validAfterMs: null };
  const tok = mint('u1', IAT, S1.sid);
  check('step-up: a proof is honoured in its own session', !!svc.read(reqFor(S1, tok), 'u1', IAT));
  check('step-up: invalid (garbage) is refused', svc.read(reqFor(S1, 'garbage'), 'u1', IAT) === null);
  const [b, m] = tok.split('.');
  check('step-up: a tampered body is refused', svc.read(reqFor(S1, `${b}x.${m}`), 'u1', IAT) === null);
  check('step-up: an extra segment is refused', svc.read(reqFor(S1, `${tok}.x`), 'u1', IAT) === null);
  check('step-up: cross-session (same user, same second, another sid) is refused', svc.read(reqFor({ ...S1, sid: 'sid-two-bbbbbbbbbbbb' }, tok), 'u1', IAT) === null);
  check('step-up: cross-session (another iat) is refused', svc.read(reqFor({ ...S1, iat: IAT + 1 }, tok), 'u1', IAT + 1) === null);
  check('step-up: cross-user is refused', svc.read(reqFor({ ...S1, sub: 'u2' }, tok), 'u2', IAT) === null);
  check('step-up: a session with no sid cannot use one', svc.read(reqFor({ ...S1, sid: undefined }, tok), 'u1', IAT) === null);
  check('step-up: after sign-out / password change / suspension (revocation point after issue) it is refused', svc.read(reqFor({ ...S1, validAfterMs: Date.now() + 1000 }, tok), 'u1', IAT) === null);
  check('step-up: a revocation point before issue leaves it valid', !!svc.read(reqFor({ ...S1, validAfterMs: Date.now() - 60_000 }, tok), 'u1', IAT));
  check('step-up: an API key (machine principal) never presents one', svc.read(reqFor({ ...S1, machine: { kind: MACHINE_KIND, keyId: 'k' } }, tok), 'u1', IAT) === null);
  check('step-up: an integration peer request never presents one', svc.read(reqFor(S1, tok, { integrationPeer: { id: 'p' } }), 'u1', IAT) === null);
  const key = K.purposeKey(JWT, 'step-up');
  const forge = (payload, k = key) => { const body = Buffer.from(JSON.stringify(payload)).toString('base64url'); return `${body}.${createHmac('sha256', k).update(body).digest('base64url')}`; };
  const now = Date.now();
  check('step-up: expired is refused', svc.read(reqFor(S1, forge({ v: 2, sub: 'u1', sid: IAT, ssid: S1.sid, at: now - STEP_UP_TTL_MS - 5, exp: now - 5, m: 'password' })), 'u1', IAT) === null);
  check('step-up: a lifetime longer than the TTL is refused', svc.read(reqFor(S1, forge({ v: 2, sub: 'u1', sid: IAT, ssid: S1.sid, at: now, exp: now + STEP_UP_TTL_MS + 60_000, m: 'password' })), 'u1', IAT) === null);
  check('step-up: issued in the future is refused', svc.read(reqFor(S1, forge({ v: 2, sub: 'u1', sid: IAT, ssid: S1.sid, at: now + 3_600_000, exp: now + 3_600_000 + 1000, m: 'password' })), 'u1', IAT) === null);
  check('step-up: the pre-0.186 shape (no v, no sid binding) is refused', svc.read(reqFor(S1, forge({ sub: 'u1', sid: IAT, exp: now + 60_000, m: 'password' })), 'u1', IAT) === null);
  const oldKey = createHmac('sha256', JWT).update('rem0te-step-up-v1').digest();
  check('step-up: a proof under the old (non-derived) key is refused', svc.read(reqFor(S1, forge({ v: 2, sub: 'u1', sid: IAT, ssid: S1.sid, at: now, exp: now + 60_000, m: 'password' }, oldKey)), 'u1', IAT) === null);
  check('step-up: a proof under the session JWT key is refused', svc.read(reqFor(S1, forge({ v: 2, sub: 'u1', sid: IAT, ssid: S1.sid, at: now, exp: now + 60_000, m: 'password' }, K.purposeKey(JWT, 'session-jwt'))), 'u1', IAT) === null);
  let threw = false; try { mint('u1', IAT, undefined); } catch (e) { threw = e.getResponse?.()?.code === 'STEP_UP_SESSION_UNBOUND'; }
  check('step-up: a session with no sid cannot be issued one', threw);
  const noSecret = new StepUpService({ get: () => undefined }, {});
  threw = false; try { noSecret.issue({ cookie() {} }, 'u1', IAT, 'password', S1.sid); } catch { threw = true; }
  check('step-up: with JWT_SECRET missing nothing is signed (no empty-key fallback)', threw);
  check('step-up: and reading is a refusal, not a pass', noSecret.read(reqFor(S1, tok), 'u1', IAT) === null);
}

console.log(`unit-security-audit-0186: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
