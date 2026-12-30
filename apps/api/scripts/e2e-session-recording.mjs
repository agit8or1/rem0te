#!/usr/bin/env node
/**
 * End-to-end proof of session recording (0.262, §265, rec.*), over the real
 * routes, the real database and the real encrypted store, with a simulated
 * signed agent that uploads synthetic segments exactly as the Go tray host
 * does (tools/windows-installer/internal/recording):
 *
 *   - the setting: off by default (nothing is asked to record), a customer's
 *     own setting by its Business Owner, the MSP's default by a Platform
 *     Admin, a Business User refused, every change audited; the tray status
 *     names the mode to the signed agent only;
 *   - the computer: the device secret on the signed channel only; the start
 *     statement must name the computer; the first key is pinned (audited);
 *     segments must verify under the recording's key, agree with their
 *     bodies and continue the chain; a retried upload is acknowledged; the
 *     end decides COMPLETE only when everything agrees;
 *   - incomplete, never complete: a gap, a tampered body, another key, a
 *     changed device key, an early end, the notice unavailable, a size limit;
 *   - unattended only: a launch from a support request is not recorded, an
 *     unattributed session is;
 *   - the console: scope (another customer's recording is a 404; a Business
 *     User sees only granted computers and only with the capability), every
 *     playback and download a grant with its audit row, segments only with
 *     a live grant of one's own, the evidence bundle, deletion by the
 *     Platform Admin only with a reason;
 *   - the sweep: a silent recording becomes incomplete (no_end); an expired
 *     one is deleted from disk and audited; forgetting the pinned key.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-session-recording.mjs
 *
 * Self-starting: its own API from dist/ on SESSION_RECORDING_API_PORT (5781,
 * 5782 reserved), its store in a temporary directory removed at the end.
 * INTEGRATION, not Windows: no Windows computer captured anything here; the
 * frames are synthetic and the statements are signed with test keys.
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import { deviceKey, signStatement } from './lib/device-sign.mjs';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SESSION_RECORDING_API_PORT ?? 5781);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'session-recording-e2e-password-1';
const PREFIX = { start: 'rem0te-device-recording-start-v1\n', segment: 'rem0te-device-recording-segment-v1\n', end: 'rem0te-device-recording-end-v1\n' };
const STORE = mkdtempSync(path.join(process.env.E2E_TMP ?? tmpdir(), 'rec-e2e-'));

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const hex = (n) => randomBytes(n).toString('hex');
const secret = () => randomBytes(24).toString('base64url');

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: hex(32), LAUNCHER_TOKEN_SECRET: hex(32),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? hex(32), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off',
  CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', RETENTION_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', STALE_SWEEP: 'off',
  SESSION_RECORDING_DIR: STORE, SESSION_RECORDING_KEY: hex(32), SESSION_RECORDING_MAX_BYTES: '20000',
  SESSION_RECORDING_SWEEP: 'on', SESSION_RECORDING_SWEEP_SECONDS: '5',
};
let api;
function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: apiEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function stopApi() { if (!api || api.exitCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
const pace = () => new Promise((res) => setTimeout(res, 40));
async function req(method, p, { s, body, raw, headers = {} } = {}) {
  await pace();
  const h = { 'x-forwarded-for': s?.ip ?? ip(), ...headers };
  if (body !== undefined) h['content-type'] = 'application/json';
  if (s?.cookie) h.cookie = s.cookie;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: raw ?? (body !== undefined ? JSON.stringify(body) : undefined) });
  const buf = Buffer.from(await r.arrayBuffer());
  let j; try { j = JSON.parse(buf.toString('utf8')); } catch { j = null; }
  return { status: r.status, body: j, data: j?.data, buf, headers: r.headers };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
const code = (r) => r.body?.code ?? r.body?.message?.code;
// Only the status and code of a response are logged.
const msg = (r) => `HTTP ${r.status} ${String(code(r) ?? '').replace(/[^A-Za-z_]/g, '')}`;
const audited = async (action, resourceId, since) => !!(await prisma.activityLog.findFirst({ where: { action, resourceId, createdAt: { gte: since } } }));

// ── The simulated agent ─────────────────────────────────────────────────────

const jpeg = (tag, n = 120) => { const b = Buffer.alloc(n, tag); b[0] = 0xff; b[1] = 0xd8; b[n - 2] = 0xff; b[n - 1] = 0xd9; return b; };
function segmentBody(frames) {
  const parts = [Buffer.from('R0SEG1\n', 'latin1')];
  for (const [off, j] of frames) { const h = Buffer.alloc(8); h.writeUInt32BE(off, 0); h.writeUInt32BE(j.length, 4); parts.push(h, j); }
  return Buffer.concat(parts);
}
const signed = (k, kind, st, over = {}) => signStatement(k, 'scan', st, { prefix: PREFIX[kind], ...over });

class Agent {
  constructor(ep, key) { this.ep = ep; this.key = key; }
  startStatement(over = {}) {
    return { schema: 'rem0te-recording-start/1', rustdeskId: this.ep.rid, deviceSecretSha256: sha(this.ep.secret), nonce: hex(16), startedAt: new Date().toISOString(), remoteSessions: 1, agentVersion: '0.262.0', ...over };
  }
  async start(over = {}, { key, secretOverride } = {}) {
    const st = this.startStatement(over);
    const env = signed(key ?? this.key, 'start', st);
    const r = await req('POST', '/tray/recordings/start', { body: { rustdeskId: this.ep.rid, agentSecret: secretOverride ?? this.ep.secret, signed: env } });
    if (r.status === 200 && r.data?.record) { this.rec = r.data.recordingId; this.seq = 0; this.prev = sha(Buffer.from(env.statement, 'base64')); this.frames = 0; this.useKey = key ?? this.key; }
    return r;
  }
  segment(nFrames = 3, { seq, prev, body, key, bodyOverride, statementOver = {}, rec } = {}) {
    const startMs = (this.seq ?? 0) * 30_000;
    const b = body ?? segmentBody(Array.from({ length: nFrames }, (_, i) => [startMs + i * 1000, jpeg((this.seq * 10 + i) & 0xff)]));
    const st = { schema: 'rem0te-recording-segment/1', recordingId: rec ?? this.rec, seq: seq ?? this.seq, sha256: sha(b), prevSha256: prev ?? this.prev, bytes: b.length, frames: nFrames, startMs, endMs: startMs + (nFrames - 1) * 1000, ...statementOver };
    return { body: bodyOverride ?? b, st, env: signed(key ?? this.useKey, 'segment', st) };
  }
  async upload(seg, { ep } = {}) {
    const e = ep ?? this.ep;
    return req('POST', '/tray/recordings/segment', {
      raw: seg.body,
      headers: {
        'content-type': 'application/x-rem0te-recording-segment', 'x-rustdesk-id': e.rid, 'x-agent-secret': e.secret,
        'x-recording-id': seg.st.recordingId, 'x-recording-statement': Buffer.from(JSON.stringify(seg.env)).toString('base64'),
      },
    });
  }
  async next(nFrames = 3) {
    const seg = this.segment(nFrames);
    const r = await this.upload(seg);
    if (r.status === 200 && r.data?.stored) { this.seq++; this.prev = seg.st.sha256; this.frames += nFrames; }
    return { r, seg };
  }
  async end(reason = 'session_ended', over = {}, { key } = {}) {
    const st = { schema: 'rem0te-recording-end/1', recordingId: this.rec, segments: this.seq, lastSha256: this.prev, endedAt: new Date().toISOString(), durationMs: 60_000, reason, frames: this.frames, dropped: 0, ...over };
    const env = signed(key ?? this.useKey, 'end', st);
    return req('POST', '/tray/recordings/end', { body: { rustdeskId: this.ep.rid, agentSecret: this.ep.secret, recordingId: this.rec, signed: env } });
  }
}

const created = { businesses: [], users: [], endpoints: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  const t0 = new Date();

  section('Fixtures (synthetic): Acme and Birch, owners, two Business Users, a Platform Admin, signed and standard computers');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `Acme Rec ${sfx}` } });
  const birch = await prisma.customer.create({ data: { tenantId: tenant.id, name: `Birch Rec ${sfx}` } });
  created.businesses.push(acme.id, birch.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `rec-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: tag, lastName: 'Rec', status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen'), vic = await mkUser('vic'), rita = await mkUser('rita'), bea = await mkUser('bea'), admin = await mkUser('admin', { isPlatformAdmin: true });
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: vic.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  await prisma.membership.create({ data: { userId: rita.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view', 'sessions:recordings:view'] } });
  await prisma.membership.create({ data: { userId: bea.id, tenantId: tenant.id, customerId: birch.id, roleId: roleOwner.id } });
  const mkEp = async (biz, name, signedAgent = true) => {
    const e = await prisma.endpoint.create({ data: {
      tenantId: tenant.id, customerId: biz.id, name, hostname: name, platform: 'Windows', status: 'ACTIVE', isOnline: true, isManaged: true,
      accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', updateChannel: signedAgent ? 'signed' : 'legacy', signedSeenAt: signedAgent ? new Date() : null,
    } });
    created.endpoints.push(e.id);
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const s = secret();
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(s) } });
    return { id: e.id, rid, secret: s, name };
  };
  const a1 = await mkEp(acme, `ACME-PC1-${sfx}`), a2 = await mkEp(acme, `ACME-PC2-${sfx}`), aStd = await mkEp(acme, `ACME-STD-${sfx}`, false), b1 = await mkEp(birch, `BIRCH-PC1-${sfx}`);
  for (const ep of [a1]) await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: ep.id, userId: rita.id } });
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: a1.id, userId: vic.id } });
  const k1 = deviceKey(), k2 = deviceKey(), kOther = deviceKey(), kB = deviceKey();
  const A1 = new Agent(a1, k1), A2 = new Agent(a2, k2), B1 = new Agent(b1, kB), AStd = new Agent(aStd, deviceKey());

  startApi();
  await waitUp();
  const S = { owen: await login(owen.email), vic: await login(vic.email), rita: await login(rita.email), bea: await login(bea.email), admin: await login(admin.email) };
  let r;

  section('The setting: off by default; the owner sets their customer, the MSP the default; audited');
  r = await A1.start();
  check(r.status === 200 && r.data.record === false && r.data.reason === 'off', 'recording is off by default: the computer is not asked to record', msg(r));
  r = await req('POST', '/tray/status', { body: { rustdeskId: a1.rid, agentSecret: a1.secret, localUser: 'PC\\carol' } });
  check(r.status === 200 && r.data.sessionRecording?.mode === 'off', 'the tray status names the mode (off)', msg(r));
  r = await req('GET', `/session-recording-settings?businessId=${acme.id}`, { s: S.owen });
  check(r.status === 200 && r.data.storage.available === true && r.data.default.mode === 'off' && r.data.default.retentionDays === 90 && r.data.business.canChange === true, 'the owner reads the setting: storage available, default off, 90 days', msg(r));
  r = await req('PUT', '/session-recording-settings', { s: S.rita, body: { businessId: acme.id, setting: { mode: 'all', retentionDays: 30, fps: 2 } } });
  check(r.status === 403, 'a Business User cannot change it', msg(r));
  r = await req('PUT', '/session-recording-settings', { s: S.owen, body: { businessId: acme.id, setting: { mode: 'all', retentionDays: 3, fps: 2 } } });
  check(r.status === 400, 'retention under 7 days is refused', msg(r));
  r = await req('PUT', '/session-recording-settings', { s: S.owen, body: { businessId: birch.id, setting: { mode: 'all', retentionDays: 30, fps: 2 } } });
  check(r.status === 403, 'Acme\'s owner cannot set Birch\'s', msg(r));
  r = await req('PUT', '/session-recording-settings/default', { s: S.owen, body: { mode: 'all', retentionDays: 30, fps: 1 } });
  check(r.status === 403, 'only a Platform Admin sets the MSP default', msg(r));
  r = await req('PUT', '/session-recording-settings', { s: S.owen, body: { businessId: acme.id, setting: { mode: 'all', retentionDays: 30, fps: 2 } } });
  check(r.status === 200 && r.data.business.effective.mode === 'all' && r.data.business.effective.retentionDays === 30, 'the owner turns it on for Acme: all sessions, 30 days, 2 fps', msg(r));
  check(await audited('SESSION_RECORDING_SETTING_CHANGED', acme.id, t0), 'the change is audited (SESSION_RECORDING_SETTING_CHANGED)');
  r = await req('PUT', '/session-recording-settings/default', { s: S.admin, body: { mode: 'unattended', retentionDays: 90, fps: 1 } });
  check(r.status === 200 && r.data.default.mode === 'unattended', 'the Platform Admin sets the MSP default (unattended)', msg(r));
  r = await req('POST', '/tray/status', { body: { rustdeskId: a1.rid, agentSecret: a1.secret, localUser: 'PC\\carol' } });
  check(r.status === 200 && r.data.sessionRecording?.mode === 'all', 'the tray status now says all', msg(r));

  section('The computer: authenticated, signed channel, its own statement; the key pinned');
  r = await A1.start({}, { secretOverride: secret() });
  check(r.status === 401, 'a wrong device secret: refused', msg(r));
  r = await AStd.start();
  check(r.status === 403 && code(r) === 'SIGNED_AGENT_REQUIRED', 'a standard agent records nothing', msg(r));
  r = await A1.start({ rustdeskId: b1.rid });
  check(r.status === 400 && code(r) === 'recording_wrong_device', 'a start naming another computer: refused', msg(r));
  r = await A1.start({ startedAt: new Date(Date.now() - 3_600_000).toISOString() });
  check(r.status === 400 && code(r) === 'recording_stale', 'a start an hour old: refused', msg(r));
  r = await req('POST', '/tray/recordings/start', { body: { rustdeskId: a1.rid, agentSecret: a1.secret, signed: signStatement(k1, 'scan', A1.startStatement()) } });
  check(r.status === 400 && /recording_signature_invalid/.test(code(r)), 'a start signed under the scan prefix: refused (domain separation)', msg(r));
  r = await A1.start();
  check(r.status === 200 && r.data.record === true && /^[a-z0-9]{20,40}$/.test(r.data.recordingId) && r.data.fps === 2 && r.data.segmentSeconds === 30, 'a genuine start: recording, at the customer\'s 2 fps', msg(r));
  const rec1 = A1.rec;
  check(await audited('SESSION_RECORDING_STARTED', rec1, t0) && await audited('SESSION_RECORDING_KEY_PINNED', a1.id, t0), 'the start and the key pin are audited');

  section('Segments: verified, agreeing, chained; a retried upload acknowledged');
  let x = await A1.next(3);
  check(x.r.status === 200 && x.r.data.stored === true && x.r.data.seq === 0, 'segment 0 stored', msg(x.r));
  const seg0Body = x.seg.body;
  x = await A1.next(2);
  check(x.r.status === 200 && x.r.data.stored === true, 'segment 1 stored, chained to segment 0', msg(x.r));
  r = await A1.upload(x.seg);
  check(r.status === 200 && r.data.stored === false, 'the same segment again (a retry): acknowledged, not stored twice', msg(r));
  const files = readdirSync(path.join(STORE, rec1));
  check(files.length === 2 && files.every((f) => /^[0-9]+-[0-9a-f]{16}\.seg$/.test(f)), 'two encrypted files on disk', files.join(','));
  r = await B1.upload(A1.segment(2), { ep: b1 });
  check(r.status === 404, 'Birch\'s computer cannot upload into Acme\'s recording', msg(r));
  r = await A1.end('session_ended');
  check(r.status === 200 && r.data.state === 'COMPLETE', 'the end agrees: COMPLETE', msg(r));
  let row = await prisma.sessionRecording.findUnique({ where: { id: rec1 } });
  check(row.state === 'COMPLETE' && row.endVerified && row.segmentCount === 2 && row.frameCount === 5 && row.retentionDays === 30, 'two segments, five frames, the end verified, retention 30 days');
  check(await audited('SESSION_RECORDING_ENDED', rec1, t0), 'the end is audited (SESSION_RECORDING_ENDED)');
  r = await A1.segment(2);
  r = await A1.upload(r);
  check(r.status === 409 && code(r) === 'RECORDING_CLOSED', 'a segment after the end: refused', msg(r));

  section('Incomplete, never complete');
  await A1.start(); await A1.next(2);
  r = await A1.upload(A1.segment(2, { seq: 2 }));
  check(r.status === 409 && code(r) === 'RECORDING_CHAIN_BROKEN', 'a gap (segment 2 after 0): refused', msg(r));
  await A1.end('session_ended');
  row = await prisma.sessionRecording.findUnique({ where: { id: A1.rec } });
  check(row.state === 'INCOMPLETE' && row.incompleteReason === 'gap' && row.endVerified, 'the gap makes it INCOMPLETE (gap), and a later good end does not change that', `${row.state} ${row.incompleteReason}`);
  const recGap = A1.rec;

  await A1.start();
  const tampered = A1.segment(3); tampered.body = Buffer.from(tampered.body); tampered.body[tampered.body.length - 5] ^= 0xff;
  r = await A1.upload(tampered);
  check(r.status === 400 && code(r) === 'recording_segment_mismatch', 'a body that is not the one signed: refused', msg(r));
  check((await prisma.sessionRecording.findUnique({ where: { id: A1.rec } })).incompleteReason === 'verification_failed', 'INCOMPLETE (verification_failed)');
  check(await audited('SESSION_RECORDING_REFUSED', A1.rec, t0), 'the refusal is audited (SESSION_RECORDING_REFUSED)');

  await A1.start();
  r = await A1.upload(A1.segment(2, { key: kOther }));
  check(r.status === 400 && code(r) === 'recording_wrong_key', 'a segment signed by another key: refused', msg(r));

  await A1.start();
  r = await A1.upload(A1.segment(2, { prev: 'e'.repeat(64) }));
  check(r.status === 409 && (await prisma.sessionRecording.findUnique({ where: { id: A1.rec } })).incompleteReason === 'chain_broken', 'segment 0 not chained to the start statement: chain_broken', msg(r));

  await A1.start(); await A1.next(2);
  r = await A1.end('notice_lost');
  check(r.status === 200 && r.data.state === 'INCOMPLETE' && r.data.incompleteReason === 'notice_lost', 'the notice went away: INCOMPLETE (notice_lost)', msg(r));

  await A1.start();
  r = await A1.end('notice_unavailable');
  check(r.status === 200 && r.data.incompleteReason === 'notice_unavailable', 'no notice, no recording: INCOMPLETE (notice_unavailable), nothing stored', msg(r));

  await A1.start(); await A1.next(2);
  r = await A1.end('session_ended', { segments: 3 });
  check(r.status === 200 && r.data.incompleteReason === 'end_mismatch', 'an end naming a segment that never came: end_mismatch', msg(r));

  await A1.start();
  const big = A1.segment(1, { body: segmentBody([[0, jpeg(9, 25_000)]]) });
  r = await A1.upload(big);
  check(r.status === 413 && (await prisma.sessionRecording.findUnique({ where: { id: A1.rec } })).incompleteReason === 'size_limit', 'past the recording size limit: refused, not cut (size_limit)', msg(r));

  // A start under another key than the pinned one: kept, never complete.
  r = await A1.start({}, { key: kOther });
  check(r.status === 200 && r.data.record === true, 'a start under a new device key is still recorded', msg(r));
  const recKey = A1.rec;
  await A1.next(2);
  r = await A1.end('session_ended');
  check(r.status === 200 && r.data.incompleteReason === 'device_key_changed', '… and is INCOMPLETE (device_key_changed)', msg(r));

  section('Unattended only: a launch from a support request is not recorded; an unattributed one is');
  r = await req('PUT', '/session-recording-settings', { s: S.owen, body: { businessId: acme.id, setting: { mode: 'unattended', retentionDays: 30, fps: 1 } } });
  check(r.status === 200, 'Acme: unattended sessions only', msg(r));
  const sr = await prisma.supportRequest.create({ data: { tenantId: tenant.id, customerId: acme.id, origin: 'PORTAL', description: 'synthetic', statusTokenHash: hex(32), statusExpiresAt: new Date(Date.now() + 86_400_000) } });
  const ss = await prisma.supportSession.create({ data: { tenantId: tenant.id, customerId: acme.id, technicianId: owen.id, endpointId: a2.id, status: 'LAUNCH_REQUESTED', launchRequestedAt: new Date(), supportRequestId: sr.id } });
  r = await A2.start();
  check(r.status === 200 && r.data.record === false && r.data.reason === 'attended', 'a session launched from the person\'s support request: not recorded', msg(r));
  await prisma.supportSession.update({ where: { id: ss.id }, data: { status: 'CANCELED' } });
  r = await A2.start();
  check(r.status === 200 && r.data.record === true, 'no launch explains it: recorded (the notice is shown either way)', msg(r));
  row = await prisma.sessionRecording.findUnique({ where: { id: A2.rec } });
  check(row.attribution === 'none' && row.attended === false && row.mode === 'unattended', 'its attribution is recorded (none, unattended mode)');
  await A2.next(3); await A2.end('session_ended');
  const recA2 = A2.rec;
  // Birch: a recording of its own, for the scope checks.
  await req('PUT', '/session-recording-settings', { s: S.bea, body: { businessId: birch.id, setting: { mode: 'all', retentionDays: 30, fps: 1 } } });
  r = await B1.start(); await B1.next(2); await B1.end('session_ended');
  check(r.status === 200 && r.data.record, 'Birch records its own session', msg(r));
  const recB = B1.rec;

  section('The console: scope, the capability, and every playback audited');
  r = await req('GET', `/session-recordings?businessId=${acme.id}`, { s: S.owen });
  const ids = r.data?.recordings?.map((x) => x.id) ?? [];
  check(r.status === 200 && ids.includes(rec1) && ids.includes(recA2) && !ids.includes(recB), 'the owner lists Acme\'s recordings, not Birch\'s', msg(r));
  const r1 = r.data.recordings.find((x) => x.id === rec1);
  check(r1.state === 'COMPLETE' && /Complete/.test(r1.stateWords) && r1.endpointName === a1.name && r1.playable === true, 'a row names the state in words, the computer, and that it plays');
  check(r.data.recordings.find((x) => x.id === recGap).stateWords.includes('missing'), 'an incomplete one says why in words');
  r = await req('GET', `/session-recordings/${recB}`, { s: S.owen });
  check(r.status === 404, 'Birch\'s recording is a 404 to Acme\'s owner', msg(r));
  r = await req('GET', `/session-recordings/${rec1}`, { s: S.bea });
  check(r.status === 404, 'and Acme\'s to Birch\'s owner', msg(r));
  r = await req('GET', '/session-recordings', { s: S.vic });
  check(r.status === 403, 'a Business User without View session recordings: refused', msg(r));
  r = await req('GET', `/session-recordings/${rec1}`, { s: S.vic });
  check(r.status === 403 || r.status === 404, 'and cannot open one', msg(r));
  r = await req('GET', '/session-recordings', { s: S.rita });
  const rids = r.data?.recordings?.map((x) => x.id) ?? [];
  check(r.status === 200 && rids.includes(rec1) && !rids.includes(recA2), 'a Business User with it sees only the computers granted to them', msg(r));
  r = await req('GET', `/session-recordings/${recA2}`, { s: S.rita });
  check(r.status === 404, 'another Acme computer\'s recording is a 404 to them', msg(r));
  r = await req('GET', `/session-recordings?endpointId=${a1.id}`, { s: S.owen });
  check(r.status === 200 && r.data.recordings.every((x) => x.endpointId === a1.id), 'the device page lists that computer\'s recordings', msg(r));
  r = await req('GET', `/session-recordings/${rec1}`, { s: S.owen });
  check(r.status === 200 && r.data.segmentList.length === 2 && r.data.segmentList[1].prevSha256 === r.data.segmentList[0].sha256 && r.data.endVerified && r.data.canDelete === false, 'the detail shows the chain; the owner cannot delete', msg(r));

  r = await req('GET', `/session-recordings/${rec1}/segments/0`, { s: S.owen });
  check(r.status === 403 && code(r) === 'RECORDING_ACCESS_REQUIRED', 'no segment without a playback grant', msg(r));
  const before = await prisma.activityLog.count({ where: { action: 'SESSION_RECORDING_VIEWED', resourceId: rec1 } });
  r = await req('POST', `/session-recordings/${rec1}/playback`, { s: S.owen, body: { kind: 'view' } });
  const grant = r.data?.accessId;
  check(r.status === 200 && /^[a-z0-9]{20,40}$/.test(grant ?? ''), 'opening the player is a grant', msg(r));
  check(await prisma.activityLog.count({ where: { action: 'SESSION_RECORDING_VIEWED', resourceId: rec1 } }) === before + 1, 'and is audited (SESSION_RECORDING_VIEWED), before a byte is read');
  r = await req('GET', `/session-recordings/${rec1}/segments/0?access=${grant}`, { s: S.owen });
  check(r.status === 200 && r.buf.equals(seg0Body) && r.headers.get('cache-control') === 'no-store', 'segment 0 streams back exactly as uploaded, decrypted, not cached', msg(r));
  r = await req('GET', `/session-recordings/${rec1}/segments/0?access=${grant}`, { s: S.rita });
  check(r.status === 403, 'another person cannot use the owner\'s grant', msg(r));
  r = await req('GET', `/session-recordings/${rec1}/download?access=${grant}`, { s: S.owen });
  check(r.status === 403, 'a view grant does not download', msg(r));
  r = await req('POST', `/session-recordings/${rec1}/playback`, { s: S.owen, body: { kind: 'download' } });
  const dl = r.data?.accessId;
  check(r.status === 200 && await audited('SESSION_RECORDING_DOWNLOADED', rec1, t0), 'a download grant is audited (SESSION_RECORDING_DOWNLOADED)', msg(r));
  r = await req('GET', `/session-recordings/${rec1}/download?access=${dl}`, { s: S.owen });
  const bundle = r.body;
  check(r.status === 200 && bundle?.schema === 'rem0te-recording-bundle/1' && bundle.segments.length === 2 && Buffer.from(bundle.segments[0].body, 'base64').equals(seg0Body) && bundle.start?.sig && bundle.end?.sig, 'the evidence bundle carries the signed start, segments and end', msg(r));
  r = await req('POST', `/session-recordings/${recB}/playback`, { s: S.owen, body: { kind: 'view' } });
  check(r.status === 404, 'no grant for another customer\'s recording', msg(r));

  section('Deleting early: the Platform Admin only, with a reason, audited');
  r = await req('DELETE', `/session-recordings/${recA2}`, { s: S.owen, body: { reason: 'testing deletion by an owner' } });
  check(r.status === 403, 'a Business Owner cannot delete a recording', msg(r));
  r = await req('DELETE', `/session-recordings/${recA2}`, { s: S.admin, body: { reason: 'short' } });
  check(r.status === 400, 'a reason is required', msg(r));
  r = await req('DELETE', `/session-recordings/${recA2}`, { s: S.admin, body: { reason: 'synthetic recording removed by the e2e suite' } });
  row = await prisma.sessionRecording.findUnique({ where: { id: recA2 } });
  check(r.status === 200 && row.state === 'DELETED' && row.deleteReason && !existsSync(path.join(STORE, recA2)), 'the Platform Admin deletes it: DELETED, the files gone', msg(r));
  check(await audited('SESSION_RECORDING_DELETED', recA2, t0), 'audited (SESSION_RECORDING_DELETED)');

  section('Changing the key (rec.key-rotation): recordings stay readable, the sweep re-encrypts them, the previous key retires');
  const kid = (h) => createHash('sha256').update('rem0te session-recording key id v1\n').update(Buffer.from(h, 'hex')).digest().subarray(0, 8).toString('hex');
  const oldKey = apiEnv.SESSION_RECORDING_KEY;
  let segs = await prisma.sessionRecordingSegment.findMany({ where: { recordingId: rec1 }, orderBy: { seq: 'asc' } });
  check(segs.length === 2 && segs.every((x) => x.keyId === kid(oldKey)), 'each stored segment records the id of the key it was written under', JSON.stringify(segs.map((x) => x.keyId)));
  // One segment as 0.262–0.301 left it: not yet looked at (its file is R0ENC2 here; the store's unit test covers R0ENC1 files).
  await prisma.sessionRecordingSegment.update({ where: { id: segs[1].id }, data: { keyId: null } });
  await stopApi();
  apiEnv.SESSION_RECORDING_KEY = hex(32);
  apiEnv.SESSION_RECORDING_KEY_PREVIOUS = oldKey;
  const tRekey = new Date();
  startApi(); await waitUp();
  let rekeyed = false;
  for (let i = 0; i < 40 && !rekeyed; i++) {
    await sleep(500);
    segs = await prisma.sessionRecordingSegment.findMany({ where: { recordingId: rec1 }, orderBy: { seq: 'asc' } });
    rekeyed = segs.every((x) => x.keyId === kid(apiEnv.SESSION_RECORDING_KEY));
  }
  check(rekeyed, 'with the new key and the old one as SESSION_RECORDING_KEY_PREVIOUS, the sweep re-encrypts every segment under the new key', JSON.stringify(segs.map((x) => x.keyId)));
  const rfiles = readdirSync(path.join(STORE, rec1)).filter((f) => f.endsWith('.seg'));
  check(readdirSync(path.join(STORE, rec1)).length === 2 && rfiles.length === 2 && rfiles.every((f) => readFileSync(path.join(STORE, rec1, f)).subarray(0, 6).toString() === 'R0ENC2' && readFileSync(path.join(STORE, rec1, f)).subarray(6, 14).toString('hex') === kid(apiEnv.SESSION_RECORDING_KEY)), 'the files on disk name the new key, with no temporary file left', rfiles.join(','));
  const rk = await prisma.activityLog.findFirst({ where: { action: 'SESSION_RECORDING_REKEYED', createdAt: { gte: tRekey } } });
  check(!!rk && rk.metadata?.toKeyId === kid(apiEnv.SESSION_RECORDING_KEY) && rk.metadata?.rewrapped >= 2 && rk.metadata?.failed === 0 && !JSON.stringify(rk.metadata).includes(oldKey) && !JSON.stringify(rk.metadata).includes(apiEnv.SESSION_RECORDING_KEY), 'audited (SESSION_RECORDING_REKEYED) with counts and key ids, never a key', JSON.stringify(rk?.metadata));
  r = await req('GET', `/session-recording-settings?businessId=${acme.id}`, { s: S.owen });
  check(r.status === 200 && r.data.storage.keys === null, 'a Business Owner is not shown the server\'s key state (it is the operator\'s)', msg(r));
  r = await req('GET', `/session-recording-settings?businessId=${acme.id}`, { s: S.admin });
  check(r.status === 200 && r.data.storage.keys?.previousKeys === 1 && r.data.storage.keys?.pendingSegments === 0 && r.data.storage.keys?.unreadableSegments === 0 && !JSON.stringify(r.body).includes(oldKey), 'a Platform Admin\'s settings card says one previous key is configured and nothing is left under it', msg(r));
  await stopApi();
  delete apiEnv.SESSION_RECORDING_KEY_PREVIOUS;
  startApi(); await waitUp();
  r = await req('POST', `/session-recordings/${rec1}/playback`, { s: S.owen, body: { kind: 'view' } });
  const g2 = r.data?.accessId;
  r = await req('GET', `/session-recordings/${rec1}/segments/0?access=${g2}`, { s: S.owen });
  check(r.status === 200 && r.buf.equals(seg0Body), 'with the previous key removed, the recording still plays exactly as uploaded', msg(r));

  section('The sweep: silent recordings incomplete, expired ones deleted and audited');
  await A1.start({}, { key: kOther });
  const recSilent = A1.rec;
  await prisma.sessionRecording.update({ where: { id: recSilent }, data: { lastActivityAt: new Date(Date.now() - 20 * 60_000) } });
  await prisma.sessionRecording.update({ where: { id: rec1 }, data: { expiresAt: new Date(Date.now() - 1000) } });
  let swept = false;
  for (let i = 0; i < 40 && !swept; i++) {
    await sleep(500);
    const [s1, s2] = await Promise.all([prisma.sessionRecording.findUnique({ where: { id: recSilent } }), prisma.sessionRecording.findUnique({ where: { id: rec1 } })]);
    swept = s1.state === 'INCOMPLETE' && s2.state === 'EXPIRED' && !existsSync(path.join(STORE, rec1));
  }
  row = await prisma.sessionRecording.findUnique({ where: { id: recSilent } });
  check(row.state === 'INCOMPLETE' && row.incompleteReason === 'no_end', 'a recording silent for 20 minutes: INCOMPLETE (no_end)', `${row.state} ${row.incompleteReason}`);
  row = await prisma.sessionRecording.findUnique({ where: { id: rec1 } });
  check(row.state === 'EXPIRED' && !existsSync(path.join(STORE, rec1)), 'the expired recording: EXPIRED, its files removed', row.state);
  check(await audited('SESSION_RECORDING_EXPIRED', rec1, t0), 'audited (SESSION_RECORDING_EXPIRED)');
  r = await req('GET', `/session-recordings/${rec1}/segments/0?access=${grant}`, { s: S.owen });
  check(r.status === 404, 'an expired recording plays nothing', msg(r));
  check(!!(await prisma.sessionRecording.findUnique({ where: { id: recKey } })), 'turning recording off deletes nothing already recorded (rows and files stay until their retention)');

  section('Forgetting the pinned key');
  r = await req('GET', `/session-recordings/devices/${a1.id}/key`, { s: S.owen });
  check(r.status === 200 && r.data.pinned?.keyFingerprint && r.data.canForget === true, 'the owner sees the pinned key and may forget it', msg(r));
  r = await req('POST', `/session-recordings/devices/${a1.id}/forget-key`, { s: S.rita });
  check(r.status === 403, 'a Business User cannot forget it', msg(r));
  r = await req('POST', `/session-recordings/devices/${b1.id}/forget-key`, { s: S.owen });
  check(r.status === 404, 'nor can Acme\'s owner forget Birch\'s', msg(r));
  r = await req('POST', `/session-recordings/devices/${a1.id}/forget-key`, { s: S.owen });
  check(r.status === 200 && await audited('SESSION_RECORDING_KEY_FORGOTTEN', a1.id, t0), 'the owner forgets it (SESSION_RECORDING_KEY_FORGOTTEN)', msg(r));
  await req('PUT', '/session-recording-settings', { s: S.owen, body: { businessId: acme.id, setting: { mode: 'all', retentionDays: 30, fps: 1 } } });
  r = await A1.start({}, { key: kOther });
  row = await prisma.sessionRecording.findUnique({ where: { id: A1.rec } });
  check(r.status === 200 && row.keyChanged === false && (await prisma.sessionRecordingDeviceKey.findUnique({ where: { endpointId: a1.id } })).key === kOther.key, 'the next start pins the key it is signed with');
}

let exitCode = 0;
try {
  await all();
} catch (e) {
  fail++; failures.push(`threw: ${e?.stack ?? e}`); console.error(e);
} finally {
  await stopApi();
  const recs = await prisma.sessionRecording.findMany({ where: { endpointId: { in: created.endpoints } }, select: { id: true } });
  await prisma.sessionRecording.deleteMany({ where: { id: { in: recs.map((x) => x.id) } } }).catch(() => {});
  await prisma.sessionRecordingDeviceKey.deleteMany({ where: { endpointId: { in: created.endpoints } } }).catch(() => {});
  await prisma.sessionRecordingSetting.deleteMany({ where: { customerId: { in: created.businesses } } }).catch(() => {});
  await prisma.platformSettings.updateMany({ data: { sessionRecordingMode: 'off', sessionRecordingRetentionDays: 90, sessionRecordingFps: 1 } }).catch(() => {});
  await prisma.supportSession.deleteMany({ where: { endpointId: { in: created.endpoints } } }).catch(() => {});
  await prisma.supportRequest.deleteMany({ where: { customerId: { in: created.businesses } } }).catch(() => {});
  await prisma.computerAccess.deleteMany({ where: { endpointId: { in: created.endpoints } } }).catch(() => {});
  await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: created.endpoints } } }).catch(() => {});
  await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } }).catch(() => {});
  await prisma.membership.deleteMany({ where: { userId: { in: created.users } } }).catch(() => {});
  await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => {});
  await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } }).catch(() => {});
  await prisma.$disconnect();
  rmSync(STORE, { recursive: true, force: true });
  console.log(`\n${pass} passed, ${fail} failed`);
  if (fail) { for (const f of failures) console.log(`  ✗ ${f}`); exitCode = 1; }
}
process.exit(exitCode);
