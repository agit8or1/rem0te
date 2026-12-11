#!/usr/bin/env node
/**
 * End-to-end proof of 0.189 (§179): R06 RustDesk and remote access, the
 * agent review's server-side fixes, and ClientSt0r's proposed features
 * switched off until both peers ship them.
 *
 *   - ClientSt0r: a REFERENCE peer on loopback advertises every proposed
 *     feature (device_timeline_v1, ticket_create_request_v1,
 *     security_findings_v1) and an unknown one. With this server's switch
 *     off, and with it naming only an unknown word, the device summary,
 *     the security share and the ClientSt0r PSA connector all say the
 *     feature is switched off, the peer's capabilities document is never
 *     fetched, and nothing reaches its events URL. Switched on, the same peer
 *     makes the security share available: the switch is what decides.
 *   - The launcher refuses an ad-hoc RustDesk ID that is not an ID (a leading
 *     "-", a space-separated injection, too short) at issue, and refuses at
 *     redemption a stored token whose target is not an ID.
 *   - The Linux and macOS installers download into a private mktemp folder
 *     and verify the package's SHA-256 before installing; no fixed /tmp name.
 *   - The Connect script never puts the password on the clipboard and checks
 *     the client it downloads.
 *
 * The peer is a reference peer, not ClientSt0r.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=…/reboot_remote_r189_test node scripts/e2e-security-audit-0189.mjs
 *
 * API on R189_API_PORT (4644), the reference peer on 4645, 4646–4649 reserved
 * (4641–4643 are e2e-remote-access's).
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { createHash, createHmac, generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const C = require(path.join(dist, 'integration/crypto.js'));

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.R189_API_PORT ?? 4644);
const PEER_PORT = Number(process.env.R189_PEER_PORT ?? 4645);
for (const p of [PORT, PEER_PORT]) if ([3000, 3001, 443, 4000, 4001].includes(p)) { console.error(`Refusing port ${p}: that is a production port.`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'r189-e2e-password-1';
const TAG = `R189${sfx}`;
const LTS = randomBytes(32).toString('hex');

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);

// ── The reference peer: advertises every proposal and an unknown feature ───
const tmp = mkdtempSync(path.join(tmpdir(), 'rem0te-r189-'));
const pair = () => generateKeyPairSync('ed25519');
const pem = (k) => k.export({ type: 'spki', format: 'pem' }).toString();
const self = pair(), peerReq = pair(), peerDel = pair();
writeFileSync(path.join(tmp, 'self.pem'), self.privateKey.export({ type: 'pkcs8', format: 'pem' }));
const PEER_AUD = 'clientst0r:r189', PEER = 'clientst0r-r189';
const peer = { capsRequests: 0, events: 0, other: 0 };
function readBody(req) { return new Promise((r) => { const c = []; req.on('data', (d) => c.push(d)); req.on('end', () => r(Buffer.concat(c))); }); }
function reply(res, req, status, obj) {
  const text = J(obj);
  const sig = C.signEd25519(peerReq.privateKey, C.responseSigningString(req.headers['rem0te-nonce'], C.sha256Hex(Buffer.from(text))));
  res.writeHead(status, { 'content-type': 'application/json', 'rem0te-key-id': `${PEER}/req-1`, 'rem0te-response-signature': sig }).end(text);
}
const fake = createServer(async (req, res) => {
  await readBody(req);
  if (req.method === 'GET' && req.url === '/api/integration/v1/capabilities') {
    peer.capsRequests++;
    reply(res, req, 200, {
      contract: 'ticket-rmm-v1', peer_id: PEER,
      inference_tasks: [{ task: 'ticket_triage_v1', model_profiles: ['triage-fast'] }, { task: 'device_timeline_v1', model_profiles: ['triage-fast'] }],
      features: ['ticket_create_request_v1', 'security_findings_v1', 'something_unknown_v9'], clientst0r_version: 'reference',
    });
    return;
  }
  if (req.url === '/api/integration/v1/events') { peer.events++; res.writeHead(500).end(); return; }
  peer.other++; res.writeHead(404).end();
});
await new Promise((r) => fake.listen(PEER_PORT, '127.0.0.1', r));
const FAKE = `http://127.0.0.1:${PEER_PORT}`;
const peersFile = path.join(tmp, 'peers.json');
writeFileSync(peersFile, J({
  self: { keyId: 'rem0te-r189-1', privateKeyFile: path.join(tmp, 'self.pem') },
  peers: [{
    id: PEER, audience: 'rem0te:r189', peerAudience: PEER_AUD,
    requestKeys: [{ kid: 'req-1', publicKeyPem: pem(peerReq.publicKey) }],
    delegationKeys: [{ kid: 'del-1', publicKeyPem: pem(peerDel.publicKey) }],
    inferenceUrl: `${FAKE}/api/integration/v1/inference`, eventsUrl: `${FAKE}/api/integration/v1/events`,
    capabilitiesUrl: `${FAKE}/api/integration/v1/capabilities`, modelProfiles: ['triage-fast'],
  }],
}));

// ── API ─────────────────────────────────────────────────────────────────────
const baseEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: LTS,
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  HBBS_PRESENCE_HOST: '127.0.0.2', MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', CLIENT_UPDATE_SWEEP: 'off', SCORE_SWEEP: 'off',
  PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off', VULN_FEED_SWEEP: 'off', INTEGRATION_CAPABILITIES_TTL_MS: '0',
  INTEGRATION_PEERS_FILE: peersFile,
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
delete baseEnv.CLIENTST0R_PROPOSED_FEATURES;
let api;
function startApi(extra) {
  const env = { ...baseEnv, ...extra };
  for (const [k, v] of Object.entries(env)) if (v === undefined) delete env[k];
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function stopApi() { if (!api || api.exitCode !== null || api.signalCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, s, body, headers = {}) {
  const h = { 'x-forwarded-for': ip(), ...headers };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  if (body) h['content-type'] = 'application/json';
  await sleep(40);
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text, setCookie: r.headers.get('set-cookie') ?? '' };
}
// A database another suite left with "confirm it is you" on asks for it; this
// suite confirms once per sign-in rather than depending on what it finds.
async function stepUp(s) {
  const r = await req('POST', '/auth/step-up', s, { password: PW });
  const mm = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`step-up: ${r.status} ${J(r.body)}`);
  return { ...s, stepUp: mm[1] };
}
async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { email, cookie: `access_token=${mm[1]}` };
}
const msg = (r) => `HTTP ${r.status} ${J(r.body).slice(0, 300)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.data?.code;
const created = { businesses: [], users: [], endpoints: [], tokens: [] };
const b64u = (b) => Buffer.from(b).toString('base64url');
// 0.186 (§176, R08): launcher tokens are signed with the key derived for that
// purpose, never LAUNCHER_TOKEN_SECRET itself. Signing the stored tokens below
// with the raw secret made the API refuse them as invalid before it reached
// the target check this suite proves, so they are signed as the API signs.
const { purposeKeyHex } = require(path.join(dist, 'common/purpose-keys.js'));
const LAUNCHER_KEY = purposeKeyHex(LTS, 'launcher-token');
const hs256 = (payload) => {
  const h = b64u(J({ alg: 'HS256', typ: 'JWT' })), p = b64u(J(payload));
  return `${h}.${p}.${createHmac('sha256', LAUNCHER_KEY).update(`${h}.${p}`).digest('base64url')}`;
};

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const ts = await prisma.tenantSettings.findFirst();
  if (ts && (!ts.rustdeskRelayHost || !ts.rustdeskPublicKey)) {
    await prisma.tenantSettings.update({ where: { id: ts.id }, data: { rustdeskRelayHost: ts.rustdeskRelayHost || 'relay.scratch.example.com', rustdeskPublicKey: ts.rustdeskPublicKey || randomBytes(32).toString('base64') } });
  }
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic): one business mapped to the reference peer');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Acme` } });
  created.businesses.push(A.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const owner = await prisma.user.create({ data: { email: `r189-owner-${sfx}@test.invalid`, passwordHash: hash, firstName: 'R189', lastName: 'Owner', status: 'ACTIVE' } });
  created.users.push(owner.id);
  await prisma.membership.create({ data: { userId: owner.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id } });
  const ep = await prisma.endpoint.create({ data: {
    tenantId: tenant.id, customerId: A.id, name: `${TAG}-PC`, platform: 'Windows', status: 'ACTIVE', isOnline: true, isManaged: true,
    accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(Date.now() - 60_000), agentVersion: '0.189.0',
  } });
  created.endpoints.push(ep.id);
  await prisma.integrationOrgMapping.create({ data: { peerId: PEER, externalOrgId: `org-${sfx}`, customerId: A.id, tenantId: tenant.id, createdById: 'r189' } });
  check(true, `business ${A.id}, computer ${ep.id}`);

  const busy = await fetch(`${API}/health`).then(() => true, () => false);
  if (busy) throw new Error(`port ${PORT} is already in use; set R189_API_PORT to a free port`);

  // Both shapes of "not switched on": absent, and a word that names nothing.
  for (const [label, sw] of [['absent', undefined], ['naming only an unknown word', 'something_unknown_v9,on,true']]) {
    section(`ClientSt0r proposed features with the switch ${label}`);
    startApi({ CLIENTST0R_PROPOSED_FEATURES: sw }); await waitUp();
    const S = await stepUp(await login(owner.email));
    peer.capsRequests = 0; peer.events = 0;
    const tl = await req('GET', `/endpoints/${ep.id}/timeline`, S);
    check(tl.status === 200 && tl.data?.available === false && tl.data?.code === 'PEER_UNSUPPORTED' && /switched off on this server/.test(tl.data?.message ?? ''), 'device summary: switched off on this server', msg(tl));
    const gen = await req('POST', `/endpoints/${ep.id}/timeline/generate`, S);
    check(gen.status >= 400 && gen.status < 500, 'device summary: a request is refused', msg(gen));
    const sh = await req('GET', `/endpoints/${ep.id}/security-share`, S);
    check(sh.status === 200 && sh.data?.available === false && sh.data?.code === 'PEER_UNSUPPORTED' && /switched off on this server/.test(sh.data?.message ?? ''), 'security share: switched off on this server', msg(sh));
    const send = await req('POST', `/endpoints/${ep.id}/security-share`, S);
    check(send.status === 409 && code(send) === 'PEER_UNSUPPORTED', 'security share: a send is 409 PEER_UNSUPPORTED', msg(send));
    const conn = await req('PUT', '/psa/connectors', S, { scope: 'business', businessId: A.id, kind: 'clientst0r', enabled: true });
    check(conn.status === 200 || conn.status === 201, 'the ClientSt0r PSA connector can still be saved (it is the peer, not the feature)', msg(conn));
    const tk = await req('GET', `/endpoints/${ep.id}/tickets`, S);
    check(tk.status === 200 && tk.data?.available === false && /ticket_create_request_v1 is a proposed ClientSt0r feature/.test(tk.data?.reason ?? ''), 'Create ticket in ClientSt0r: switched off on this server', msg(tk));
    check(peer.capsRequests === 0, `the peer's capabilities document was never fetched (${peer.capsRequests})`);
    check(peer.events === 0 && peer.other === 0, 'nothing reached the peer');
    await stopApi();
  }

  section('Switched on for security_findings_v1 only: the same peer is now asked');
  startApi({ CLIENTST0R_PROPOSED_FEATURES: 'security_findings_v1' }); await waitUp();
  {
    const S = await stepUp(await login(owner.email));
    peer.capsRequests = 0;
    const sh = await req('GET', `/endpoints/${ep.id}/security-share`, S);
    check(sh.status === 200 && sh.data?.available === true && sh.data?.code === 'READY', 'security share: available once switched on and listed by the peer', msg(sh));
    check(peer.capsRequests >= 1, `the capabilities document was asked for (${peer.capsRequests})`);
    const tl = await req('GET', `/endpoints/${ep.id}/timeline`, S);
    check(tl.status === 200 && tl.data?.available === false && /switched off on this server/.test(tl.data?.message ?? ''), 'device summary stays off: the switch names only security_findings_v1', msg(tl));

    section('R06: the launcher takes only a RustDesk ID');
    for (const bad of ['--config', '-123456789', '- -config', '123456789;calc', '123456789&x', '12345', '_abcdef', 'a'.repeat(40)]) {
      const r = await req('POST', '/launcher/token', S, { adHocRustdeskId: bad });
      check(r.status === 400 && (code(r) === 'BAD_RUSTDESK_ID' || /RustDesk ID|adHocRustdeskId/.test(J(r.body))), `refused at issue: ${J(bad).slice(0, 30)}`, msg(r));
    }
    {
      // Spaces between digit groups are dropped, and what is left is one ID:
      // not refused as an ID (Quick Connect is off on this server, so it stops there).
      const r = await req('POST', '/launcher/token', S, { adHocRustdeskId: '123 456 789' });
      check(code(r) !== 'BAD_RUSTDESK_ID' && r.status !== 400, 'a digit-grouped ID is an ID (refused only by Quick Connect being off)', msg(r));
    }
    // A stored token naming something that is not an ID is never redeemed.
    for (const target of ['--config', '-1234567']) {
      const raw = hs256({ sub: owner.id, tenantId: tenant.id, type: 'launcher', targetRustdeskId: target, iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 120 });
      const row = await prisma.launcherToken.create({ data: { tenantId: tenant.id, userId: owner.id, token: createHash('sha256').update(raw).digest('hex'), expiresAt: new Date(Date.now() + 120_000), targetRustdeskId: target } });
      created.tokens.push(row.id);
      const v = await req('GET', '/launcher/validate', null, null, { authorization: `Bearer ${raw}` });
      check(v.status === 401 && /does not name a RustDesk ID/.test(J(v.body)), `refused at redemption: ${target}`, msg(v));
      const after = await prisma.launcherToken.findUnique({ where: { id: row.id } });
      check(after.usedAt === null, 'and the token was not marked used');
    }

    section('Agent review: the Linux and macOS installers verify what they install');
    const mint = await req('POST', '/enrollment/tokens', S, { businessId: A.id });
    const tok = mint.data?.token;
    check((mint.status === 200 || mint.status === 201) && !!tok, 'an enrolment token', msg(mint));
    for (const [os, file, install] of [['linux', 'TMP_DEB', 'dpkg -i "${TMP_DEB}"'], ['mac', 'TMP_DMG', 'hdiutil attach "${TMP_DMG}"']]) {
      const r = await req('GET', `/public/install/${os}/${tok}`, null);
      const s = r.text ?? '';
      check(r.status === 200 && s.startsWith('#!/usr/bin/env bash'), `${os}: served`, msg(r));
      check(!/\/tmp\/rustdesk(-install\.deb|\.dmg)/.test(s), `${os}: no fixed download name in /tmp`);
      check(/REM0TE_DL_DIR=\$\(mktemp -d /.test(s) && s.includes('chmod 700 "${REM0TE_DL_DIR}"'), `${os}: a private mktemp folder`);
      const shaX = /REM0TE_RD_SHA_x86_64="([^"]*)"/.exec(s)?.[1], shaA = /REM0TE_RD_SHA_aarch64="([^"]*)"/.exec(s)?.[1];
      check([shaX, shaA].every((v) => v === '' || /^[0-9a-f]{64}$/.test(v)), `${os}: each digest is GitHub's or empty (x86_64 ${shaX ? 'pinned' : 'unknown'}, aarch64 ${shaA ? 'pinned' : 'unknown'})`);
      const v = s.indexOf(`rem0te_verify "\${${file}}"`), i = s.indexOf(install);
      check(v > 0 && i > v, `${os}: the checksum is checked before the package is installed`);
    }

    section('R06: the Connect script');
    const cmdR = await req('GET', '/downloads/rustdesk/setup.cmd', S);
    const cmd = cmdR.text ?? '';
    check(cmdR.status === 200 && cmd.includes('$rdVerify') && cmd.includes('Get-AuthenticodeSignature'), 'the setup script checks the client it downloads', msg(cmdR));
    check(!/Set-Clipboard/.test(cmd), 'and touches no clipboard');
  }
  await stopApi();
}

async function cleanup() {
  await stopApi();
  fake.close();
  try {
    await prisma.launcherToken.deleteMany({ where: { id: { in: created.tokens } } });
    await prisma.deviceClaimToken.deleteMany({ where: { customerId: { in: created.businesses } } }).catch(() => {});
    await prisma.integrationOrgMapping.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.psaConnector.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } });
    await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => { /* audit rows may keep the user; scratch database */ });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } }).catch(() => { /* scratch database */ });
  } catch (e) { console.error('cleanup failed:', e.message); }
  await prisma.$disconnect();
  rmSync(tmp, { recursive: true, force: true });
}

try {
  await all();
} catch (e) {
  fail++; failures.push(`run: ${e.stack ?? e}`);
  console.error(e);
  if (api?.log) console.error(api.log.slice(-3000));
} finally {
  await cleanup();
}
console.log(`\ne2e-security-audit-0189: ${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
