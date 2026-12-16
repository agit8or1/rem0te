#!/usr/bin/env node
/**
 * End-to-end proof of 0.206 (§200): independent review for high-risk
 * scripts (the owner's decision of 2026-12-15) and the automatic proposal
 * queue (sec.script-proposal-queue), against a scratch database and a
 * loopback approval signer (dist/approval-signer, in this process, on
 * ephemeral ports, in direct mode). Nothing runs on a computer here.
 *
 *   - a high-risk save waits In review; low and medium are still approved
 *     on save;
 *   - no contributor approves it: not the author, not as a Platform Admin,
 *     not from another business or technician context, not in direct mode;
 *   - an approval binds the hash the reviewer saw; an edit is a new version
 *     that needs its own; lowering the risk, or re-saving high-risk bytes as
 *     low, needs a second person too;
 *   - the database refuses what the service would;
 *   - direct mode proposes no unreviewed high-risk version: not the sweep,
 *     not a person (INDEPENDENT_REVIEW_REQUIRED), and the signer itself
 *     refuses one (independent_review_required);
 *   - an older automatic approval of a high-risk version is not revoked: it
 *     keeps its live entry and its runs (the signer still admits a run of
 *     it), it is shown as not independently reviewed, and a countersignature
 *     makes it proposable;
 *   - 0.213 (§208): the independent review is signed with the reviewer's
 *     passkey on the signer's page (synthetic passkeys, the signer's real
 *     WebAuthn verification); no passkey, or no signature, no approval; the
 *     signer refuses a forged, replayed or other-hash attestation, and a
 *     reviewer not enrolled on its roster cannot sign; the portal lists the
 *     signer's entries it never recorded, for a Platform Admin, and revokes
 *     one through the one-way revocation;
 *   - 0.216 (§211): content with a danger finding needs an independent
 *     review (and its passkey attestation) whatever its label; older such
 *     versions are raised at start-up, nothing revoked, their runs kept;
 *     the signer refuses high-risk bytes relabelled low (it remembers them)
 *     and bytes it classifies high itself, without the review;
 *   - 600+ superseded, backing-off and ineligible versions ahead of an
 *     eligible one do not starve it; two sweeps at once make one entry; a
 *     proposal the signer stored before the portal recorded it is recovered,
 *     not duplicated; refusals back off and give up, recorded and audited;
 *     /healthz reports the queue.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-script-high-risk.mjs
 *
 * Its own API from dist on port 4896 (SCRIPT_REVIEW_API_PORT to change it).
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import { syntheticPasskey } from './lib/synthetic-passkey.mjs';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SCRIPT_REVIEW_API_PORT ?? 4896);
if ([3000, 3001, 3201, 3202, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'script-high-risk-e2e-password-123';
const HEALTH_TOKEN = randomBytes(24).toString('hex');
const AUTO = 'rem0te-auto-approval', PROPOSER = 'rem0te-auto-propose';

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(Buffer.from(b, 'utf8')).digest('hex');

// ── The loopback approval signer, from dist, in this process ────────────────
const signerDir = mkdtempSync(path.join(tmpdir(), 'rem0te-high-risk-signer-'));
const signerCli = (args) => spawnSync(process.execPath, [path.join(dist, 'approval-signer', 'main.js'), ...args], { encoding: 'utf8', env: { PATH: process.env.PATH, APPROVAL_SIGNER_DIR: signerDir } });
{ const kg = signerCli(['keygen']); if (kg.status !== 0) throw new Error(`signer keygen: ${kg.stderr}`); }
{ const d = signerCli(['policy', 'set', '--business', 'default', '--approval', 'direct']); if (d.status !== 0) throw new Error(`signer policy: ${d.stderr}`); }
const { startSigner } = require(path.join(dist, 'approval-signer', 'server.js'));
const core = require(path.join(dist, 'approval-signer', 'core.js'));
const { SignerStore } = require(path.join(dist, 'approval-signer', 'store.js'));
const SIGNER_ORIGIN = 'http://127.0.0.1:1';
const signer = startSigner({ dir: signerDir, origin: SIGNER_ORIGIN, rpId: '127.0.0.1', publicPort: 0, internalPort: 0 });
await Promise.all([signer.internal, signer.pub].map((x) => new Promise((r) => (x.listening ? r() : x.once('listening', r)))));
const SIGNER_URL = `http://127.0.0.1:${signer.internal.address().port}`;
const SIGNER_PUB = `http://127.0.0.1:${signer.pub.address().port}`;
process.env.APPROVAL_SIGNER_INTERNAL_URL = SIGNER_URL; // for the in-process sweeps below
const store = new SignerStore(signerDir);
const signerEntries = () => readdirSync(path.join(signerDir, 'scripts')).filter((f) => /^[a-f0-9]{32}\.json$/.test(f)).map((f) => JSON.parse(readFileSync(path.join(signerDir, 'scripts', f), 'utf8')));
const signerPost = async (p, body) => { const r = await fetch(`${SIGNER_URL}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }); return { status: r.status, body: await r.json().catch(() => null) }; };

// ── The API ─────────────────────────────────────────────────────────────────
const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', SCRIPT_OUTPUT_SWEEP: 'off',
  // The sweeps are driven from this process (two "instances" below), so their timing is the test's.
  SCRIPT_AUTO_PROPOSE: 'off', APPROVAL_SIGNER_INTERNAL_URL: SIGNER_URL, HEALTH_TOKEN,
};
delete apiEnv.INTEGRATION_PEERS_FILE;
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
async function req(method, p, { s, body, business } = {}) {
  const h = { 'content-type': 'application/json', 'x-forwarded-for': ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  if (business) h['x-rem0te-business'] = business;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, setCookie: r.headers.get('set-cookie') ?? '' };
}
async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: JSON.stringify({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { cookie: `access_token=${m[1]}` };
}
async function stepUp(s) {
  const r = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const m = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status} ${JSON.stringify(r.body)}`);
  return { ...s, stepUp: m[1] };
}
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
// 0.213 (§208): the reviewer's page on the signer (its origin is SIGNER_ORIGIN; the test calls its listener directly).
const signerPub = async (p, body) => { const r = await fetch(`${SIGNER_PUB}${p}`, { method: 'POST', headers: { 'content-type': 'application/json', origin: SIGNER_ORIGIN }, body: JSON.stringify(body) }); return { status: r.status, body: await r.json().catch(() => null) }; };
/** Ask the portal for a review attestation, sign it on the signer's page with `key`, and record it in the portal. */
async function signReview(sess, versionId, key, { record = true } = {}) {
  const start = await req('POST', `/script-runs/versions/${versionId}/review-attestation`, { s: sess });
  if (start.status !== 200) return { start };
  if (start.data.status === 'ATTESTED') return { start, recorded: start };
  const id = start.data.attestUrl.split('/').pop();
  const c = await signerPub(`/attest/script/${id}/challenge`, { decision: 'approve' });
  const d = c.status === 200 ? await signerPub(`/attest/script/${id}/decide`, { challengeId: c.body.challengeId, assertion: key.assert(c.body.options, { origin: SIGNER_ORIGIN }) }) : c;
  const recorded = record ? await req('POST', `/script-runs/versions/${versionId}/review-attestation/record`, { s: sess }) : null;
  return { start, id, c, d, recorded };
}
const enrolPasskey = async (u, key) => prisma.userMfaMethod.create({ data: { userId: u.id, type: 'WEBAUTHN', isActive: true, credentialId: key.credentialId, publicKey: Buffer.from(key.publicKey, 'base64url'), signCount: 0, name: 'e2e synthetic passkey' } });
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 400)}`;
const refused = async (what, fn, re) => { let e = null; try { await fn(); } catch (x) { e = x; } check(!!e && re.test(String(e.message)), what, e ? String(e.message).slice(-200) : 'it was accepted'); };

const created = { businesses: [], users: [], scripts: [] };
const HIGH = 'param([string]$Path = "C:\\\\Temp\\\\old")\r\nRemove-Item -LiteralPath $Path -Recurse -Force\r\n';
const { hashVersion } = require(path.join(dist, 'script-library', 'definition.js'));
const { scriptBlockOf } = require(path.join(dist, 'actions', 'script-run.js'));
const vRow = (scriptId, version) => prisma.scriptVersion.findUnique({ where: { scriptId_version: { scriptId, version } } });

/** A version written as before 0.206: approved automatically whatever its risk (0172's guard off for the one write). */
async function legacyAutoApproved(scriptId, version, risk, content, authorId) {
  await prisma.$executeRawUnsafe('ALTER TABLE "ScriptVersion" DISABLE TRIGGER "ScriptVersion_review_required"');
  try {
    const h = hashVersion({ language: 'powershell', targetOs: 'windows', risk, parameters: [], content });
    const v = await prisma.scriptVersion.create({ data: { scriptId, version, description: 'Written before 0.206.', language: 'powershell', targetOs: 'windows', risk, content, ...h, authorId, contributorIds: [authorId] } });
    await prisma.scriptVersion.update({ where: { id: v.id }, data: { status: 'IN_REVIEW', submittedAt: new Date() } });
    await prisma.scriptVersion.update({ where: { id: v.id }, data: { status: 'APPROVED', decidedById: AUTO, decidedAt: new Date(), decisionNote: 'Approved automatically when saved (owner\'s decision, 2026-12-13). Nobody reviewed it.', approvedSha256: v.contentSha256, autoApproved: true } });
  } finally {
    await prisma.$executeRawUnsafe('ALTER TABLE "ScriptVersion" ENABLE TRIGGER "ScriptVersion_review_required"');
  }
  // What 0172's backfill would have said of it.
  await prisma.$executeRawUnsafe('ALTER TABLE "ScriptVersion" DISABLE TRIGGER "ScriptVersion_review_required"');
  try {
    await prisma.$executeRaw`UPDATE "ScriptVersion" SET "reviewRequired" = rem0te_script_review_required("id", "scriptId", "version", "risk", "contentSha256") WHERE "scriptId" = ${scriptId} AND "version" = ${version}`;
  } finally {
    await prisma.$executeRawUnsafe('ALTER TABLE "ScriptVersion" ENABLE TRIGGER "ScriptVersion_review_required"');
  }
  return vRow(scriptId, version);
}

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): Acme and Birch; authors, reviewers, a technician, two Platform Admins; a signer in direct mode');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `HR Acme ${sfx}` } });
  const birch = await prisma.customer.create({ data: { tenantId: tenant.id, name: `HR Birch ${sfx}` } });
  created.businesses.push(acme.id, birch.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `hr-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'HR', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const member = (u, biz, capabilities) => prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: biz.id, roleId: roleUser.id, capabilities } });
  const admin1 = await mkUser('admin1', { isPlatformAdmin: true }), admin2 = await mkUser('admin2', { isPlatformAdmin: true });
  const abe = await mkUser('abe-author'), rae = await mkUser('rae-reviewer'), tess = await mkUser('tess-tech');
  await member(abe, acme, ['computers:view', 'scripts:author']);
  await member(rae, acme, ['computers:view', 'scripts:review', 'scripts:enable']);
  // Tess: a technician for Acme (author and reviewer) who is also a reviewer in Birch: two account contexts, one person.
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: acme.id, userId: tess.id, capabilities: ['computers:view', 'scripts:author', 'scripts:review'] } });
  await member(tess, birch, ['computers:view', 'scripts:review']);
  check(signerCli(['policy', 'show']).stdout.includes('direct'), 'the loopback signer\'s default policy is direct mode', signerCli(['policy', 'show']).stdout.slice(0, 200));

  startApi();
  await waitUp();
  const S = {};
  for (const [k, u] of Object.entries({ admin1, admin2, abe, rae, tess })) S[k] = await login(u.email);
  const F = {};
  for (const k of Object.keys(S)) F[k] = await stepUp(S[k]);

  // 0.213 (§208): the reviewers' passkeys (synthetic), registered in the portal
  // and enrolled on the signer's roster by its operator CLI with the fingerprint
  // ceremony. Una has a portal passkey the signer's operator never enrolled;
  // Nora is a reviewer with no passkey at all.
  const K = { rae: syntheticPasskey({ userId: rae.id, name: 'HR rae-reviewer' }), admin2: syntheticPasskey({ userId: admin2.id, name: 'HR admin2' }), abe: syntheticPasskey({ userId: abe.id, name: 'HR abe-author' }) };
  for (const [k, u] of [['rae', rae], ['admin2', admin2], ['abe', abe]]) {
    await enrolPasskey(u, K[k]);
    const fp = core.fingerprint({ credentialId: K[k].credentialId, publicKey: K[k].publicKey });
    const o = signerCli(['roster', 'add', '--export', K[k].export(), '--approve', '*', '--confirm-fingerprint', fp]);
    if (o.status !== 0) throw new Error(`roster add ${k}: ${o.stderr}`);
  }
  const una = await mkUser('una-unenrolled'), nora = await mkUser('nora-no-passkey');
  await member(una, acme, ['computers:view', 'scripts:review']);
  await member(nora, acme, ['computers:view', 'scripts:review']);
  K.una = syntheticPasskey({ userId: una.id, name: 'HR una' });
  await enrolPasskey(una, K.una);
  S.una = await login(una.email); F.una = await stepUp(S.una);
  S.nora = await login(nora.email); F.nora = await stepUp(S.nora);
  check(signerCli(['roster', 'list']).stdout.includes(K.rae.name) && !signerCli(['roster', 'list']).stdout.includes('una'), '(the signer\'s roster holds the reviewers\' passkeys, enrolled with the fingerprint ceremony; not Una\'s)');

  // The sweeps: two service instances on this database and signer, as two API processes would be.
  const { ScriptRunService } = require(path.join(dist, 'script-run', 'script-run.service.js'));
  const { SignerClient } = require(path.join(dist, 'actions', 'signer.client.js'));
  const { AuditService } = require(path.join(dist, 'audit', 'audit.service.js'));
  const { PrismaService } = require(path.join(dist, 'prisma', 'prisma.service.js'));
  const pA = new PrismaService(), pB = new PrismaService();
  const relay = { invalidated: 0, invalidate() { this.invalidated++; } };
  const svcA = new ScriptRunService(pA, new AuditService(pA), null, null, new SignerClient(), relay);
  const svcB = new ScriptRunService(pB, new AuditService(pB), null, null, new SignerClient(), relay);
  created.svc = [pA, pB];

  section('A high-risk save waits for a second person; low and medium are approved on save');
  let r = await req('POST', '/scripts', { s: F.abe, body: { scope: 'business', name: `Clean temp ${sfx}`, description: 'Deletes a folder, recursively.', risk: 'high', parameters: [{ name: 'Path', type: 'string', required: false, charset: 'safe_text', maxLength: 200 }], content: HIGH } });
  const sH = r.data?.id; if (sH) created.scripts.push(sH);
  check(r.status === 201 && r.data.status === 'IN_REVIEW' && r.data.reviewRequired === true && /high risk/.test(r.data.reason ?? ''), 'a high-risk script is saved In review, waiting for a second person, and says why', msg(r));
  let h1 = await vRow(sH, 1);
  check(h1?.status === 'IN_REVIEW' && h1.reviewRequired && !h1.autoApproved && !h1.decidedById && !h1.approvedSha256, 'stored In review, needing review, approved by nobody', JSON.stringify({ s: h1?.status, rr: h1?.reviewRequired, auto: h1?.autoApproved }));
  const held = await prisma.activityLog.findFirst({ where: { action: 'SCRIPT_VERSION_HELD_FOR_REVIEW', resourceId: h1.id } });
  check(held?.actorId === abe.id && held.metadata?.contentSha256 === sha(HIGH) && held.metadata?.risk === 'high', 'held for review is audited: who saved it, the hash, the risk', JSON.stringify(held?.metadata));
  for (const risk of ['low', 'medium']) {
    r = await req('POST', '/scripts', { s: F.abe, body: { scope: 'business', name: `Uptime ${risk} ${sfx}`, description: 'Shows the uptime.', risk, parameters: [], content: `(Get-Date) - (gcim Win32_OperatingSystem).LastBootUpTime # ${risk} ${sfx}\n` } });
    if (r.data?.id) created.scripts.push(r.data.id);
    const row = r.data?.id ? await vRow(r.data.id, 1) : null;
    check(r.status === 201 && r.data.status === 'APPROVED' && row?.autoApproved === true && row.reviewRequired === false, `a ${risk}-risk script is still approved automatically on save (0.197, unchanged)`, msg(r));
  }
  r = await req('GET', `/scripts/${sH}/versions/1`, { s: S.abe });
  check(r.status === 200 && r.data.review?.waitingForSecondPerson === true && r.data.review.required === true && r.data.you.canReview === false, 'the version page says it waits for a second person', JSON.stringify(r.data?.review));
  r = await req('GET', '/scripts', { s: S.rae });
  check(r.status === 200 && r.data.scripts.find((x) => x.id === sH)?.waitingForSecondPerson === 1, 'the list counts it as waiting for a second person', msg(r));
  r = await req('GET', '/approvals/pending', { s: S.rae });
  const pendingItem = r.data?.groups?.find((g) => g.kind === 'script_review')?.items?.find((i) => i.id === h1.id);
  check(r.status === 200 && /waiting for a second person/.test(pendingItem?.detail ?? ''), 'pending approvals lists it for an Acme reviewer, saying it waits for a second person', msg(r));
  r = await req('GET', '/approvals/pending', { s: S.abe });
  check(!(r.data?.groups ?? []).some((g) => (g.items ?? []).some((i) => i.id === h1.id)), 'but never for its author', msg(r));

  section('No contributor approves it: not the author, a Platform Admin, another context, or direct mode');
  r = await req('POST', `/scripts/${sH}/versions/1/review`, { s: F.abe, body: { decision: 'approve', expectedSha256: sha(HIGH), note: 'my own' } });
  check(r.status === 403, 'the author (no review right) cannot approve it', msg(r));
  r = await req('POST', '/scripts', { s: F.tess, business: acme.id, body: { scope: 'business', name: `Tess high ${sfx}`, description: 'A technician\'s high-risk script.', risk: 'high', parameters: [], content: `Stop-Service -Name Spooler -Force # ${sfx}\n` } });
  const sT = r.data?.id; if (sT) created.scripts.push(sT);
  check(r.status === 201 && r.data.status === 'IN_REVIEW', 'a technician with Write and Review scripts saves a high-risk script: In review', msg(r));
  const tContent = `Stop-Service -Name Spooler -Force # ${sfx}\n`;
  for (const [what, extra] of [['in her technician context for Acme', { business: acme.id }], ['with no business named', {}], ['naming Birch, where she is a reviewer', { business: birch.id }]]) {
    r = await req('POST', `/scripts/${sT}/versions/1/review`, { s: F.tess, ...extra, body: { decision: 'approve', expectedSha256: sha(tContent), note: 'looks fine to me' } });
    check([403, 404].includes(r.status) && (r.status === 404 || code(r) === 'SAME_PERSON'), `she cannot approve her own, ${what} (${r.status === 404 ? 'not even visible there' : 'SAME_PERSON'}), and the signer is in direct mode`, msg(r));
  }
  r = await req('GET', `/scripts/${sT}/versions/1`, { s: S.tess, business: acme.id });
  check(r.data?.you?.canReview === false && r.data?.you?.selfReview === false && /independent review/.test(r.data?.you?.cannotReviewBecause ?? ''), 'the page offers her no review, and no direct-mode self-review, and says why', JSON.stringify(r.data?.you));
  r = await req('POST', '/scripts', { s: F.admin1, body: { scope: 'global', name: `Global wipe ${sfx}`, description: 'A Platform Admin\'s high-risk global script.', risk: 'high', parameters: [], content: `Clear-RecycleBin -Force # ${sfx}\n` } });
  const sG = r.data?.id; if (sG) created.scripts.push(sG);
  const gContent = `Clear-RecycleBin -Force # ${sfx}\n`;
  check(r.status === 201 && r.data.status === 'IN_REVIEW', 'a Platform Admin\'s high-risk global script waits too', msg(r));
  for (const extra of [{}, { business: acme.id }]) {
    r = await req('POST', `/scripts/${sG}/versions/1/review`, { s: F.admin1, ...extra, body: { decision: 'approve', expectedSha256: sha(gContent), note: 'I am an admin' } });
    check(r.status === 403 && code(r) === 'SAME_PERSON', `the Platform Admin who wrote it cannot approve it${extra.business ? ', acting in a business context' : ''} (direct mode or not)`, msg(r));
  }
  const refusals = await prisma.activityLog.count({ where: { action: 'SCRIPT_REVIEW_REFUSED', resourceId: { in: [(await vRow(sT, 1)).id, (await vRow(sG, 1)).id] }, metadata: { path: ['reason'], equals: 'same_person_review_required' } } });
  check(refusals >= 3, 'each refusal is audited (same_person_review_required)', `${refusals}`);

  section('An independent approval binds the hash the reviewer saw');
  r = await req('POST', `/scripts/${sH}/versions/1/review`, { s: F.rae, body: { decision: 'approve', expectedSha256: sha('something else'), note: 'checked it' } });
  check(r.status === 409 && code(r) === 'HASH_MISMATCH', 'a reviewer naming another hash: HASH_MISMATCH', msg(r));

  section('0.213 (§208): the independent approval is signed with the reviewer\'s passkey on the approval signer first');
  r = await req('POST', `/scripts/${sH}/versions/1/review`, { s: F.rae, body: { decision: 'approve', expectedSha256: sha(HIGH), note: 'checked it' } });
  check(r.status === 409 && code(r) === 'REVIEW_ATTESTATION_REQUIRED' && (await vRow(sH, 1)).status === 'IN_REVIEW', 'Rae, with a passkey but no signature yet: 409 REVIEW_ATTESTATION_REQUIRED, nothing approved', msg(r));
  check(!!(await prisma.activityLog.findFirst({ where: { action: 'SCRIPT_REVIEW_REFUSED', resourceId: h1.id, metadata: { path: ['reason'], equals: 'review_not_attested' } } })), 'the refusal is audited (review_not_attested)');
  r = await req('GET', `/scripts/${sH}/versions/1`, { s: S.nora });
  check(r.status === 200 && r.data.you.canReview === false && r.data.you.needsPasskey === true && /no passkey/.test(r.data.you.cannotReviewBecause ?? ''), 'Nora, a reviewer with no passkey: the page says so, and offers no review', JSON.stringify(r.data?.you));
  r = await req('POST', `/scripts/${sH}/versions/1/review`, { s: F.nora, body: { decision: 'approve', expectedSha256: sha(HIGH), note: 'checked it' } });
  check(r.status === 409 && code(r) === 'PASSKEY_REQUIRED', 'and her approval is refused: 409 PASSKEY_REQUIRED (no fallback to an unsigned review)', msg(r));
  r = await req('POST', `/script-runs/versions/${h1.id}/review-attestation`, { s: S.nora });
  check(r.status === 409 && code(r) === 'PASSKEY_REQUIRED', 'nor can she start a signature without one', msg(r));
  r = await req('POST', `/script-runs/versions/${h1.id}/review-attestation`, { s: S.abe });
  check([403, 404].includes(r.status), 'the author cannot ask to sign a review of their own script', msg(r));
  let x = await signReview(S.una, h1.id, K.una);
  check(x.start.status === 200 && x.d.status === 403 && x.d.body?.error === 'not_authorized' && x.recorded.status === 409 && code(x.recorded) === 'REVIEW_NOT_SIGNED', 'Una has a portal passkey the signer never enrolled: the signer\'s page refuses it (not_authorized) and nothing is recorded', JSON.stringify({ d: x.d?.body, rec: x.recorded?.body }));
  r = await req('POST', `/scripts/${sH}/versions/1/review`, { s: F.una, body: { decision: 'approve', expectedSha256: sha(HIGH), note: 'checked it' } });
  check(r.status === 409 && code(r) === 'REVIEW_ATTESTATION_REQUIRED', 'so she cannot approve it either', msg(r));
  x = await signReview(S.rae, h1.id, K.rae, { record: false });
  r = await req('GET', `/scripts/${sH}/versions/1`, { s: S.rae });
  check(x.d.status === 200 && x.d.body.status === 'ATTESTED' && r.data?.review?.attestation?.mine?.status === 'PENDING', 'Rae signs on the signer\'s page (her enrolled passkey); until the portal reads it back it is pending', JSON.stringify({ d: x.d?.body, att: r.data?.review?.attestation }));
  r = await req('POST', `/script-runs/versions/${h1.id}/review-attestation/record`, { s: S.rae });
  const att1 = await prisma.scriptReviewAttestation.findUnique({ where: { scriptVersionId_reviewerId: { scriptVersionId: h1.id, reviewerId: rae.id } } });
  check(r.status === 200 && r.data.status === 'ATTESTED' && att1?.status === 'ATTESTED' && att1.contentSha256 === sha(HIGH) && att1.evidence?.credentialId === K.rae.credentialId, 'the portal keeps the assertion with the review: hers, over this hash', msg(r));
  check(!!(await prisma.activityLog.findFirst({ where: { action: 'SCRIPT_REVIEW_ATTESTED', resourceId: h1.id, actorId: rae.id } })) && !!(await prisma.activityLog.findFirst({ where: { action: 'SCRIPT_REVIEW_ATTESTATION_REQUESTED', resourceId: h1.id, actorId: rae.id } })), 'asking and signing are audited');
  await refused('the database refuses changing an attested review', () => prisma.scriptReviewAttestation.update({ where: { id: att1.id }, data: { evidence: { forged: true } } }), /cannot be changed/);
  await refused('…or an attestation by the author', () => prisma.scriptReviewAttestation.create({ data: { scriptVersionId: h1.id, reviewerId: abe.id, contentSha256: sha(HIGH), requestId: 'e'.repeat(32), attestUrl: 'http://x' } }), /contributed none/);
  await refused('…or one over another hash', () => prisma.scriptReviewAttestation.create({ data: { scriptVersionId: h1.id, reviewerId: admin2.id, contentSha256: sha('x'), requestId: 'f'.repeat(32), attestUrl: 'http://x' } }), /own content hash/);
  // 0.213: the signature is asked for before the fresh sign-in, so this is checked once it is signed.
  r = await req('POST', `/scripts/${sH}/versions/1/review`, { s: S.rae, body: { decision: 'approve', expectedSha256: sha(HIGH), note: 'checked it' } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'without a fresh sign-in: STEP_UP_REQUIRED', msg(r));
  r = await req('POST', `/scripts/${sH}/versions/1/review`, { s: F.rae, body: { decision: 'approve', expectedSha256: sha(HIGH), note: 'Read every line; the path is a parameter with a safe charset.' } });
  h1 = await vRow(sH, 1);
  check(r.status === 200 && h1.status === 'APPROVED' && h1.decidedById === rae.id && h1.approvedSha256 === sha(HIGH) && !h1.autoApproved && !h1.selfReviewed, 'Rae, who wrote none of it, approves it: her id, over the exact hash, neither automatic nor self-reviewed', JSON.stringify({ by: h1.decidedById, sha: h1.approvedSha256 }));
  const appr = await prisma.activityLog.findFirst({ where: { action: 'SCRIPT_VERSION_APPROVED', resourceId: h1.id } });
  check(appr?.actorId === rae.id && appr.metadata?.approvedSha256 === sha(HIGH) && appr.metadata?.reviewRequired === true, 'audited: who, the approved hash, that it needed review', JSON.stringify(appr?.metadata));
  x = await signReview(S.admin2, (await vRow(sG, 1)).id, K.admin2);
  check(x.recorded?.status === 200, '(the second Platform Admin signs his review of the global script)', JSON.stringify(x.recorded?.body ?? x.start?.body));
  r = await req('POST', `/scripts/${sG}/versions/1/review`, { s: F.admin2, body: { decision: 'approve', expectedSha256: sha(gContent), note: 'A second Platform Admin read it.' } });
  check(r.status === 200, 'a second Platform Admin approves the first one\'s global script', msg(r));

  section('Any change is a new version that needs its own approval; lowering the risk does not dodge it');
  const HIGH2 = HIGH + '# v2\r\n';
  r = await req('POST', `/scripts/${sH}/versions`, { s: F.admin1, body: { basedOnVersion: 1, description: 'Deletes a folder, recursively (v2).', risk: 'high', parameters: [], content: HIGH2 } });
  check(r.status === 201 && r.data.version === 2 && r.data.status === 'IN_REVIEW', 'an edit of the approved high-risk version is version 2, In review', msg(r));
  check((await vRow(sH, 1)).status === 'APPROVED', 'version 1 stays approved: its hash, and anything enabled from it, are unchanged');
  r = await req('POST', `/scripts/${sH}/versions`, { s: F.admin1, body: { basedOnVersion: 2, description: 'The same, now said to be low risk.', risk: 'low', parameters: [], content: HIGH2 + '# relabelled\r\n' } });
  const h3 = await vRow(sH, 3);
  check(r.status === 201 && r.data.status === 'IN_REVIEW' && h3.reviewRequired && /lowers the script/.test(r.data.reason ?? ''), 'editing it down to low risk (new bytes) still waits: lowering a script\'s risk from high takes a second person', msg(r));
  check(h3.contributorIds.includes(admin1.id), 'its contributors include the admin who wrote the unapproved high-risk base');
  r = await req('POST', `/scripts/${sH}/versions/3/review`, { s: F.admin1, body: { decision: 'approve', expectedSha256: h3.contentSha256, note: 'it is low now' } });
  check(r.status === 403 && code(r) === 'SAME_PERSON', 'and he cannot approve his own downgrade', msg(r));
  r = await req('POST', '/scripts', { s: F.abe, body: { scope: 'business', name: `Relabelled ${sfx}`, description: 'The high-risk bytes, saved again as low.', risk: 'low', parameters: [], content: HIGH } });
  if (r.data?.id) created.scripts.push(r.data.id);
  check(r.status === 201 && r.data.status === 'IN_REVIEW' && /declared high risk/.test(r.data.reason ?? ''), 'the same bytes saved as a new low-risk script wait too (the content was declared high)', msg(r));
  x = await signReview(S.rae, h3.id, K.rae);
  check(x.recorded?.status === 200, '(Rae signs her review of the downgrade: it needs one, being a risk lowered from high)', JSON.stringify(x.recorded?.body));
  r = await req('POST', `/scripts/${sH}/versions/3/review`, { s: F.rae, body: { decision: 'approve', expectedSha256: h3.contentSha256, note: 'Agreed: low risk.' } });
  check(r.status === 200, 'Rae approves the downgrade', msg(r));
  r = await req('POST', `/scripts/${sH}/versions`, { s: F.admin1, body: { basedOnVersion: 3, description: 'A low-risk tweak after the reviewed downgrade.', risk: 'low', parameters: [], content: 'Get-ChildItem C:\\Temp\n' } });
  check(r.status === 201 && r.data.status === 'APPROVED', 'after an independently reviewed downgrade, a low-risk edit is approved on save again', msg(r));

  section('The database refuses what the service would (0172)');
  const q = await prisma.scriptVersion.create({ data: { scriptId: sH, version: 90, description: 'queued', language: 'powershell', targetOs: 'windows', risk: 'high', content: 'Get-Volume\n', contentBytes: 11, contentSha256: sha('Get-Volume\n'), definitionSha256: sha('q90'), authorId: abe.id, contributorIds: [abe.id], reviewRequired: true } });
  await prisma.scriptVersion.update({ where: { id: q.id }, data: { status: 'IN_REVIEW', submittedAt: new Date() } });
  await refused('approving a version that needs review automatically', () => prisma.scriptVersion.update({ where: { id: q.id }, data: { status: 'APPROVED', decidedById: AUTO, decidedAt: new Date(), decisionNote: 'x', approvedSha256: q.contentSha256, autoApproved: true } }), /needs an independent review/);
  await refused('self-reviewing it as in direct mode', () => prisma.scriptVersion.update({ where: { id: q.id }, data: { status: 'APPROVED', decidedById: abe.id, decidedAt: new Date(), decisionNote: 'x', approvedSha256: q.contentSha256, selfReviewed: true } }), /needs an independent review/);
  await refused('clearing its review requirement', () => prisma.scriptVersion.update({ where: { id: q.id }, data: { reviewRequired: false } }), /fixed when it is written/);
  await refused('writing a high-risk version that says it needs no review', () => prisma.scriptVersion.create({ data: { scriptId: sH, version: 91, description: 'planted', language: 'powershell', targetOs: 'windows', risk: 'high', content: 'Get-Date\n', contentBytes: 9, contentSha256: sha('Get-Date\n'), definitionSha256: sha('p91'), authorId: abe.id, contributorIds: [abe.id] } }), /needs an independent review/);
  await refused('…or one with high-risk content relabelled low', () => prisma.scriptVersion.create({ data: { scriptId: sH, version: 92, description: 'planted', language: 'powershell', targetOs: 'windows', risk: 'low', content: HIGH, contentBytes: Buffer.byteLength(HIGH), contentSha256: sha(HIGH), definitionSha256: sha('p92'), authorId: abe.id, contributorIds: [abe.id] } }), /needs an independent review/);
  await prisma.scriptVersion.delete({ where: { id: q.id } });

  section('Direct mode proposes no unreviewed high-risk version: not the sweep, not a person, not the signer');
  // Before 0.206: a high-risk version approved automatically, never reviewed, with no entry.
  const sL = (await prisma.script.create({ data: { scope: 'BUSINESS', tenantId: tenant.id, customerId: acme.id, name: `Legacy high ${sfx}`, createdById: abe.id } })).id;
  created.scripts.push(sL);
  const LEG = `Remove-Item C:\\Windows\\Temp\\* -Recurse -Force # legacy ${sfx}\n`;
  const legacy = await legacyAutoApproved(sL, 1, 'high', LEG, abe.id);
  check(legacy.status === 'APPROVED' && legacy.autoApproved && legacy.reviewRequired, '(a version approved automatically before 0.206, now marked as needing review)');
  let sweep = await svcA.autoPropose();
  const entryOf = (vid) => prisma.scriptAllowlistEntry.findMany({ where: { scriptVersionId: vid } });
  check((await entryOf(legacy.id)).length === 0 && !signerEntries().some((e) => e.proposal.versionId === legacy.id), 'the sweep does not propose it, though the signer is in direct mode', JSON.stringify(sweep));
  const hv2 = await vRow(sH, 2);
  check((await entryOf(hv2.id)).length === 0 && !signerEntries().some((e) => e.proposal.versionId === hv2.id), 'nor a high-risk version still In review');
  const e1 = (await entryOf((await vRow(sH, 4)).id))[0];
  check(!!e1 && e1.status === 'ACTIVE' && e1.proposedById === PROPOSER, 'it does propose the newest approved version of a reviewed script (direct: ACTIVE at once)', JSON.stringify(e1));
  {
    // 0.221 (§216): only v4 (low, approved automatically) reached the signer; v3, the downgrade, never did.
    // The signer admits v4 on the review Rae signed on its page for v3, which it remembered then.
    const v3id = (await vRow(sH, 3)).id, v4id = (await vRow(sH, 4)).id;
    const se = signerEntries().find((e) => e.proposal.versionId === v4id);
    check(!!se && se.riskLowered?.coveredBy?.versionId === v3id && !signerEntries().some((e) => e.proposal.versionId === v3id), '0.221 (§216): the signer admits it as covered by the downgrade review it verified on its own page (v3 itself was never proposed)', JSON.stringify(se?.riskLowered));
  }
  const eg = (await entryOf((await vRow(sG, 1)).id))[0];
  const sgEntry = eg ? store.scriptEntry(eg.id) : null;
  check(!!eg && eg.reviewedById === admin2.id && sgEntry?.proposal.reviewedBy.userId === admin2.id && sgEntry.proposal.risk === 'high' && sgEntry.reviewAttestedBy?.userId === admin2.id, 'and the independently approved high-risk global script, naming its reviewer to the signer with his verified passkey attestation', JSON.stringify({ e: eg?.reviewedById, s: sgEntry?.proposal.reviewedBy }));
  r = await req('POST', `/script-runs/versions/${legacy.id}/allowlist`, { s: F.rae });
  check(r.status === 409 && code(r) === 'INDEPENDENT_REVIEW_REQUIRED' && (await entryOf(legacy.id)).length === 0, 'a person proposing it by hand: 409 INDEPENDENT_REVIEW_REQUIRED, before the signer is asked', msg(r));
  r = await req('POST', `/script-runs/versions/${legacy.id}/allowlist`, { s: F.admin1 });
  check(r.status === 409 && code(r) === 'INDEPENDENT_REVIEW_REQUIRED', 'a Platform Admin too, with a fresh sign-in', msg(r));
  r = await req('GET', `/script-runs/versions/${legacy.id}`, { s: S.rae });
  check(r.status === 200 && r.data.you.canPropose === false && r.data.review?.proposable === false && /independent review/.test(r.data.review?.why ?? ''), 'the Run panel offers no Enable, and says why', JSON.stringify(r.data?.review));
  const direct = { allowlistId: randomBytes(16).toString('hex'), scriptId: sL, versionId: legacy.id, name: 'Legacy high', version: 1, description: 'x', businessId: acme.id, businessName: 'Acme', language: 'powershell', targetOs: 'windows', risk: 'high', parameters: [], content: LEG, contentSha256: sha(LEG), contributors: [{ userId: abe.id, name: 'Abe' }], reviewedBy: { userId: AUTO, name: 'Rem0te: approved automatically, not reviewed', at: new Date().toISOString() }, proposedBy: { userId: PROPOSER, name: 'Rem0te: proposed automatically' } };
  r = await signerPost('/internal/v1/scripts', { proposal: direct });
  check(r.status === 409 && r.body?.error === 'independent_review_required', 'asked directly, the signer in direct mode refuses it itself (independent_review_required)', JSON.stringify(r));
  r = await signerPost('/internal/v1/scripts', { proposal: { ...direct, allowlistId: randomBytes(16).toString('hex'), reviewedBy: { userId: abe.id, name: 'Abe', at: new Date().toISOString() } } });
  check(r.status === 409 && r.body?.error === 'independent_review_required', 'and with its author named as reviewer', JSON.stringify(r));
  check(!signerEntries().some((e) => e.proposal.versionId === legacy.id), 'the signer holds no entry for it');

  section('An older automatic approval is surfaced, not revoked; a countersignature makes it proposable');
  r = await req('GET', `/scripts/${sL}/versions/1`, { s: S.rae });
  check(r.status === 200 && r.data.review?.notIndependentlyReviewed === true && r.data.status === 'APPROVED' && r.data.you.canReview === true, 'its page says approved without an independent review, and offers Rae a review', JSON.stringify(r.data?.review));
  r = await req('GET', '/scripts', { s: S.rae });
  check(r.data?.scripts?.find((x) => x.id === sL)?.approved?.notIndependentlyReviewed === true, 'the list marks it not independently reviewed');
  r = await req('GET', '/approvals/pending', { s: S.rae });
  check((r.data?.groups ?? []).some((g) => g.kind === 'script_review' && g.items.some((i) => i.id === legacy.id && /not independently reviewed/.test(i.detail ?? ''))), 'pending approvals lists it for review', msg(r));
  r = await fetch(`${API}/healthz`, { headers: { 'x-rem0te-health-token': HEALTH_TOKEN } }).then((x) => x.json());
  check(r.scripts?.notIndependentlyReviewed >= 1, '/healthz counts it as not independently reviewed', JSON.stringify(r.scripts));
  r = await req('POST', `/scripts/${sL}/versions/1/review`, { s: F.rae, body: { decision: 'reject', expectedSha256: sha(LEG), note: 'not like this' } });
  check(r.status === 409 && code(r) === 'APPROVE_ONLY', 'an approved version cannot be rejected (flag it instead)', msg(r));
  r = await req('POST', `/scripts/${sL}/versions/1/review`, { s: F.rae, body: { decision: 'approve', expectedSha256: sha('other'), note: 'checked it' } });
  check(r.status === 409 && code(r) === 'HASH_MISMATCH', 'a countersignature binds the hash too', msg(r));
  r = await req('POST', `/scripts/${sL}/versions/1/review`, { s: F.rae, body: { decision: 'approve', expectedSha256: sha(LEG), note: 'Read it: it clears Windows Temp only.' } });
  check(r.status === 409 && code(r) === 'REVIEW_ATTESTATION_REQUIRED', '0.213: a countersignature is signed with the passkey first too', msg(r));
  x = await signReview(S.rae, legacy.id, K.rae);
  check(x.recorded?.status === 200, '(Rae signs her countersignature on the signer\'s page)', JSON.stringify(x.recorded?.body));
  r = await req('POST', `/scripts/${sL}/versions/1/review`, { s: F.rae, body: { decision: 'approve', expectedSha256: sha(LEG), note: 'Read it: it clears Windows Temp only.' } });
  const cs = await prisma.scriptCountersign.findUnique({ where: { scriptVersionId: legacy.id } });
  check(r.status === 200 && r.data.countersigned === true && cs?.reviewerId === rae.id && cs.reviewedSha256 === sha(LEG), 'Rae countersigns it: her id, its hash, her note', msg(r));
  check((await vRow(sL, 1)).decidedById === AUTO, 'the original automatic approval is kept as it was (APPROVED is final)');
  const ca = await prisma.activityLog.findFirst({ where: { action: 'SCRIPT_VERSION_COUNTERSIGNED', resourceId: legacy.id } });
  check(ca?.actorId === rae.id && ca.metadata?.reviewedSha256 === sha(LEG) && ca.metadata?.previously === 'approved automatically', 'audited: who, the hash, what it was before', JSON.stringify(ca?.metadata));
  r = await req('POST', `/scripts/${sL}/versions/1/review`, { s: F.admin1, body: { decision: 'approve', expectedSha256: sha(LEG), note: 'me too' } });
  check(r.status === 409 && code(r) === 'ALREADY_REVIEWED', 'a second countersignature: ALREADY_REVIEWED', msg(r));
  const tv1 = await vRow(sT, 1);
  await refused('the database refuses a countersignature on a version still In review (that is a review)', () => prisma.scriptCountersign.create({ data: { scriptVersionId: tv1.id, reviewerId: rae.id, reviewedSha256: tv1.contentSha256, note: 'early' } }), /only a version that needs/);
  await refused('…and changing or deleting one', () => prisma.scriptCountersign.update({ where: { scriptVersionId: legacy.id }, data: { note: 'rewritten' } }), /cannot be changed/);
  await svcA.autoPropose();
  const le = (await entryOf(legacy.id))[0];
  check(!!le && le.status === 'ACTIVE' && le.reviewedById === rae.id && store.scriptEntry(le.id)?.proposal.reviewedBy.userId === rae.id && store.scriptEntry(le.id)?.reviewAttestedBy?.userId === rae.id, 'the next sweep proposes it, naming Rae as its reviewer, with her attestation; the signer verified it and admits it', JSON.stringify(le));

  section('What already runs keeps running: an older high-risk entry is not revoked, and its runs are still admitted');
  const sK = (await prisma.script.create({ data: { scope: 'BUSINESS', tenantId: tenant.id, customerId: acme.id, name: `Kept running ${sfx}`, createdById: abe.id } })).id;
  created.scripts.push(sK);
  const KEPT = `Restart-Service -Name W32Time -Force # kept ${sfx}\n`;
  const kept = await legacyAutoApproved(sK, 1, 'high', KEPT, abe.id);
  // Its entry, as a pre-0.206 signer admitted it (in direct mode).
  const keptId = randomBytes(16).toString('hex');
  const keptRec = core.admitScriptProposal({ ...direct, allowlistId: keptId, scriptId: sK, versionId: kept.id, name: `Kept running ${sfx}`, content: KEPT, contentSha256: sha(KEPT), risk: 'medium' }, new Date(), true);
  // (admitted as medium, then given its real risk: this signer would refuse the high-risk one now, which is the point)
  keptRec.proposal.risk = 'high';
  keptRec.definitionSha256 = scriptBlockOf(keptRec.proposal).definitionSha256;
  store.saveScriptEntry(keptRec);
  await prisma.scriptAllowlistEntry.create({ data: { id: keptId, scriptVersionId: kept.id, customerId: acme.id, contentSha256: sha(KEPT), status: 'ACTIVE', approvalUrl: `http://127.0.0.1:1/approve/script/${keptId}`, proposedById: PROPOSER } });
  await refused('the database refuses a countersignature by its author', () => prisma.scriptCountersign.create({ data: { scriptVersionId: kept.id, reviewerId: abe.id, reviewedSha256: kept.contentSha256, note: 'mine' } }), /contributed none/);
  await refused('…or one over another hash', () => prisma.scriptCountersign.create({ data: { scriptVersionId: kept.id, reviewerId: rae.id, reviewedSha256: sha('x'), note: 'other' } }), /own content hash/);
  await svcA.autoPropose(); await svcB.autoPropose();
  check((await prisma.scriptAllowlistEntry.findUnique({ where: { id: keptId } })).status === 'ACTIVE' && !store.scriptEntry(keptId).revokedAt, 'the sweeps leave its ACTIVE entry alone, here and on the signer');
  check((await svcA.automationScriptProblem(keptId)) === null, 'an automation schedule using it still finds it allowlisted (automationScriptProblem: none)');
  const adminActor = { userId: admin1.id, isPlatformAdmin: true, platformPermissions: [], capabilities: [], businessId: acme.id, tenantId: tenant.id };
  const task = await svcA.automationTask(adminActor, kept.id, {}, 5, acme.id);
  let admitted;
  try { core.assertScriptAllowed({ script: task.block, params: task.params }, (id) => store.scriptEntry(id)); admitted = true; } catch (e) { admitted = e.code ?? e.message; }
  check(task.block.allowlistId === keptId && task.block.reviewedBy === AUTO && admitted === true, 'a scheduled run of it is built as before, and the signer\'s own check admits it (assertScriptAllowed)', String(admitted));
  const ctask = await svcA.automationTask(adminActor, legacy.id, {}, 5, acme.id);
  let cAdmitted;
  try { core.assertScriptAllowed({ script: ctask.block, params: ctask.params }, (id) => store.scriptEntry(id)); cAdmitted = true; } catch (e) { cAdmitted = e.code ?? e.message; }
  check(ctask.block.reviewedBy === rae.id && cAdmitted === true, 'a run of the countersigned version names the reviewer its entry names, and is admitted', String(cAdmitted));

  section('The queue: 600+ superseded, backing-off and ineligible versions ahead do not starve an eligible one');
  const bulk = async (prefix, n, make) => {
    const ids = Array.from({ length: n }, (_, i) => `${prefix}${sfx}${String(i).padStart(5, '0')}`);
    await prisma.script.createMany({ data: ids.map((id) => ({ id, scope: 'BUSINESS', tenantId: tenant.id, customerId: acme.id, name: `Bulk ${id}`, createdById: abe.id })) });
    created.scripts.push(...ids);
    for (const id of ids) await make(id);
    return ids;
  };
  const approveAll = async (where) => {
    await prisma.$executeRawUnsafe(`UPDATE "ScriptVersion" SET "status" = 'IN_REVIEW', "submittedAt" = now() WHERE ${where} AND "status" = 'DRAFT'`);
    await prisma.$executeRawUnsafe(`UPDATE "ScriptVersion" SET "status" = 'APPROVED', "decidedById" = '${AUTO}', "decidedAt" = now(), "decisionNote" = 'bulk', "approvedSha256" = "contentSha256", "autoApproved" = true WHERE ${where} AND "status" = 'IN_REVIEW'`);
  };
  const mkVer = (scriptId, version, content, risk = 'low', extra = {}) => ({ scriptId, version, description: 'bulk', language: 'powershell', targetOs: 'windows', risk, content, contentBytes: Buffer.byteLength(content), contentSha256: sha(content), definitionSha256: sha(`${scriptId}${version}`), authorId: abe.id, contributorIds: [abe.id], ...extra });
  const t0 = Date.now();
  // 1. 210 scripts whose newest approved version is on the allowlist; their superseded version 1 has none (the old query's first 200).
  const sup = await bulk('0a', 210, async () => {});
  await prisma.scriptVersion.createMany({ data: sup.flatMap((id) => [mkVer(id, 1, `Write-Output "${id} 1"\n`), mkVer(id, 2, `Write-Output "${id} 2"\n`)]) });
  await approveAll(`"scriptId" LIKE '0a${sfx}%'`);
  const v2s = await prisma.scriptVersion.findMany({ where: { scriptId: { in: sup }, version: 2 }, select: { id: true, scriptId: true, contentSha256: true } });
  await prisma.scriptAllowlistEntry.createMany({ data: v2s.map((v) => ({ id: randomBytes(16).toString('hex'), scriptVersionId: v.id, customerId: acme.id, contentSha256: v.contentSha256, status: 'ACTIVE', approvalUrl: 'http://127.0.0.1:1/x', proposedById: PROPOSER })) });
  // 2. 210 whose proposal was refused and is backing off.
  const back = await bulk('0b', 210, async () => {});
  await prisma.scriptVersion.createMany({ data: back.map((id) => mkVer(id, 1, `Write-Output "${id}"\n`)) });
  await approveAll(`"scriptId" LIKE '0b${sfx}%'`);
  const bvs = await prisma.scriptVersion.findMany({ where: { scriptId: { in: back } }, select: { id: true } });
  await prisma.scriptProposalState.createMany({ data: bvs.map((v) => ({ scriptVersionId: v.id, allowlistId: randomBytes(16).toString('hex'), proposal: {}, proposedById: PROPOSER, attempts: 3, nextAttemptAt: new Date(Date.now() + 3600_000), lastError: 'paused' })) });
  // 3. 210 approved automatically before 0.206 at high risk: never proposed automatically.
  await prisma.$executeRawUnsafe('ALTER TABLE "ScriptVersion" DISABLE TRIGGER "ScriptVersion_review_required"');
  let inel;
  try {
    inel = await bulk('0c', 210, async () => {});
    await prisma.scriptVersion.createMany({ data: inel.map((id) => mkVer(id, 1, `Remove-Item "${id}"\n`, 'high', { reviewRequired: true })) });
    await approveAll(`"scriptId" LIKE '0c${sfx}%'`);
  } finally { await prisma.$executeRawUnsafe('ALTER TABLE "ScriptVersion" ENABLE TRIGGER "ScriptVersion_review_required"'); }
  // 4. The eligible one, last in script id order.
  const [eligibleId] = await bulk('zz', 1, async () => {});
  await prisma.scriptVersion.create({ data: mkVer(eligibleId, 1, `Write-Output "eligible ${sfx}"\n`) });
  await approveAll(`"scriptId" = '${eligibleId}'`);
  const eligible = await vRow(eligibleId, 1);
  check(true, `630 versions ahead of it, written in ${Date.now() - t0} ms`);
  // The query before 0.206, for the record: the eligible version is not among its 200.
  const old = await prisma.scriptVersion.findMany({ where: { status: 'APPROVED', allowlistEntries: { none: {} }, script: { deletedAt: null } }, orderBy: [{ scriptId: 'asc' }, { version: 'desc' }], take: 200, select: { id: true } });
  check(!old.some((x) => x.id === eligible.id), 'the 0.197 query (take 200, superseded versions included) never reaches it: the starvation was real');
  await prisma.scriptSweepCursor.deleteMany({});
  sweep = await svcA.autoPropose();
  const ee = await entryOf(eligible.id);
  check(ee.length === 1 && ee[0].status === 'ACTIVE', 'one pass of the new sweep proposes it', JSON.stringify(sweep));
  check((await prisma.scriptAllowlistEntry.count({ where: { scriptVersion: { scriptId: { in: inel } } } })) === 0 && (await prisma.scriptAllowlistEntry.count({ where: { scriptVersion: { scriptId: { in: back } } } })) === 0 && (await prisma.scriptAllowlistEntry.count({ where: { scriptVersion: { scriptId: { in: sup }, version: 1 } } })) === 0,
    'and none of the 630: not the superseded, not the backing-off, not the unreviewed high-risk ones');

  section('Fair walking: more eligible versions than a batch are all proposed, in turn');
  const many = await bulk('m', 120, async () => {});
  await prisma.scriptVersion.createMany({ data: many.map((id) => mkVer(id, 1, `Write-Output "many ${id}"\n`)) });
  await approveAll(`"scriptId" LIKE 'm${sfx}%'`);
  const passes = [];
  for (let i = 0; i < 4; i++) passes.push((await svcA.autoPropose()).proposed);
  const mv = await prisma.scriptVersion.findMany({ where: { scriptId: { in: many } }, select: { id: true } });
  const mEntries = await prisma.scriptAllowlistEntry.count({ where: { scriptVersionId: { in: mv.map((v) => v.id) } } });
  check(mEntries === 120 && passes[0] <= 50, `120 eligible versions, at most 50 a pass, all proposed within a few passes (${passes.join(', ')})`, `${mEntries}`);

  section('Two sweeps at once create one entry per version');
  const conc = await bulk('n', 8, async () => {});
  await prisma.scriptVersion.createMany({ data: conc.map((id) => mkVer(id, 1, `Write-Output "concurrent ${id}"\n`)) });
  await approveAll(`"scriptId" LIKE 'n${sfx}%'`);
  const cv = await prisma.scriptVersion.findMany({ where: { scriptId: { in: conc } }, select: { id: true } });
  for (let i = 0; i < 3; i++) await Promise.all([svcA.autoPropose(), svcB.autoPropose()]);
  const perVersion = await Promise.all(cv.map(async (v) => ({ portal: (await entryOf(v.id)).length, signer: signerEntries().filter((e) => e.proposal.versionId === v.id).length })));
  check(perVersion.every((x) => x.portal === 1 && x.signer === 1), 'each of 8 versions has exactly one entry, in the portal and on the signer', JSON.stringify(perVersion));

  section('An interrupted proposal is recovered, not duplicated');
  const [intId] = await bulk('p', 1, async () => {});
  await prisma.scriptVersion.create({ data: mkVer(intId, 1, `Write-Output "interrupted ${sfx}"\n`) });
  await approveAll(`"scriptId" = '${intId}'`);
  const iv = await prisma.scriptVersion.findUnique({ where: { scriptId_version: { scriptId: intId, version: 1 } }, include: { script: { include: { customer: { select: { name: true } } } } } });
  // Instance A claims it and the signer stores it; A dies before writing the entry.
  const st = await svcA.claim(iv, { userId: PROPOSER }, { userId: AUTO, at: iv.decidedAt });
  r = await signerPost('/internal/v1/scripts', { proposal: st.proposal });
  check(r.status === 201 && r.body?.id === st.allowlistId, '(the signer stored it under the claimed id; the portal never recorded it)', JSON.stringify(r));
  check((await entryOf(iv.id)).length === 0, '(no portal entry)');
  await svcB.autoPropose();
  check((await entryOf(iv.id)).length === 0, 'another instance leaves it while A\'s lease is live');
  await prisma.scriptProposalState.update({ where: { scriptVersionId: iv.id }, data: { leaseUntil: new Date(Date.now() - 1000) } });
  await svcB.autoPropose();
  const ie = await entryOf(iv.id);
  check(ie.length === 1 && ie[0].id === st.allowlistId && signerEntries().filter((e) => e.proposal.versionId === iv.id).length === 1, 'once the lease lapses, B resends the same bytes and records the signer\'s one entry: no duplicate', JSON.stringify(ie.map((e) => e.id)));
  const ia = await prisma.activityLog.findFirst({ where: { action: 'SCRIPT_ALLOWLIST_PROPOSED', resourceId: iv.id } });
  check(ia?.metadata?.recovered === true && ia.metadata.allowlistId === st.allowlistId, 'audited as recovered', JSON.stringify(ia?.metadata));

  section('Refusals back off, give up, and are recorded and reported');
  const [downId] = await bulk('q', 1, async () => {});
  await prisma.scriptVersion.create({ data: mkVer(downId, 1, `Write-Output "unreachable ${sfx}"\n`) });
  await approveAll(`"scriptId" = '${downId}'`);
  const dv = await vRow(downId, 1);
  process.env.APPROVAL_SIGNER_INTERNAL_URL = 'http://127.0.0.1:9'; // nothing listens
  await svcA.autoPropose();
  process.env.APPROVAL_SIGNER_INTERNAL_URL = SIGNER_URL;
  let ds = await prisma.scriptProposalState.findUnique({ where: { scriptVersionId: dv.id } });
  check(ds?.status === 'PENDING' && ds.attempts === 1 && /did not answer/.test(ds.lastError ?? '') && ds.nextAttemptAt > new Date() && !ds.leaseOwner, 'an unreachable signer: attempt 1 recorded with its error and a backoff, the lease released', JSON.stringify(ds));
  await svcA.autoPropose();
  check((await prisma.scriptProposalState.findUnique({ where: { scriptVersionId: dv.id } })).attempts === 1 && (await entryOf(dv.id)).length === 0, 'during the backoff it is not tried again');
  await prisma.scriptProposalState.update({ where: { scriptVersionId: dv.id }, data: { nextAttemptAt: new Date(Date.now() - 1000) } });
  await svcA.autoPropose();
  check((await entryOf(dv.id)).length === 1, 'once due, it is resent and recorded');
  // Content revoked on the signer: asking again cannot help, so it gives up at once.
  const REV = `Write-Output "revoked ${sfx}"\n`;
  // 0.221 (§216): `direct` is a script the signer has seen high, so a low version of it with new bytes,
  // approved automatically, is a lowering it refuses; the revoked fixture is a script of its own.
  r = await signerPost('/internal/v1/scripts', { proposal: { ...direct, allowlistId: randomBytes(16).toString('hex'), risk: 'low', content: REV, contentSha256: sha(REV) } });
  check(r.status === 409 && r.body?.error === 'independent_review_required' && /lowers a script's risk from high/.test(r.body.message ?? ''), '0.221 (§216): a low version of a script the signer saw high, with new bytes, approved automatically and sent straight to the signer: refused', JSON.stringify(r));
  r = await signerPost('/internal/v1/scripts', { proposal: { ...direct, scriptId: `rev_${sfx}_script`, allowlistId: randomBytes(16).toString('hex'), risk: 'low', content: REV, contentSha256: sha(REV) } });
  const revId = r.body?.id;
  r = await signerPost(`/internal/v1/scripts/${revId}/revoke`, { reason: 'bad content' });
  check(r.status === 200, '(that content revoked on the signer)', JSON.stringify(r));
  const [rvId] = await bulk('r', 1, async () => {});
  await prisma.scriptVersion.create({ data: mkVer(rvId, 1, REV) });
  await approveAll(`"scriptId" = '${rvId}'`);
  const rv = await vRow(rvId, 1);
  await svcA.autoPropose();
  ds = await prisma.scriptProposalState.findUnique({ where: { scriptVersionId: rv.id } });
  check(ds?.status === 'FAILED' && ds.attempts === 1 && /revoked/.test(ds.lastError ?? ''), 'the signer refuses revoked content: given up at once (FAILED), with the error', JSON.stringify(ds));
  const fa = await prisma.activityLog.findFirst({ where: { action: 'SCRIPT_ALLOWLIST_PROPOSAL_FAILED', resourceId: rv.id } });
  check(fa?.metadata?.signerCode === 'script_revoked' && fa.metadata.attempts === 1, 'giving up is audited, with the signer\'s code', JSON.stringify(fa?.metadata));
  await svcA.autoPropose();
  check((await prisma.scriptProposalState.findUnique({ where: { scriptVersionId: rv.id } })).attempts === 1, 'and the sweep does not ask again');
  r = await req('GET', `/script-runs/versions/${rv.id}`, { s: S.rae });
  check(r.data?.proposal?.status === 'FAILED' && /revoked/.test(r.data.proposal.lastError ?? ''), 'the Run panel shows it gave up, and why', JSON.stringify(r.data?.proposal));
  r = await fetch(`${API}/healthz`, { headers: { 'x-rem0te-health-token': HEALTH_TOKEN } }).then((x) => x.json());
  check(r.scripts?.failed >= 1 && typeof r.scripts.waiting === 'number' && 'oldestWaitingSeconds' in r.scripts && 'revocationsPending' in r.scripts, '/healthz reports the queue: waiting, retrying, failed, oldest, revocations pending', JSON.stringify(r.scripts));
  const anon = await fetch(`${API}/healthz`).then((x) => x.json());
  check(!('scripts' in anon), 'and only with its token', JSON.stringify(anon));

  section('Deleted scripts: the revocation sweep walks its own cursor');
  r = await req('POST', `/scripts/${eligibleId}/delete`, { s: F.admin1, body: { reason: 'Proving the revocation sweep' } });
  check(r.status === 200, '(a Platform Admin deletes the eligible script)', msg(r));
  await svcB.autoPropose();
  const gone = await prisma.scriptAllowlistEntry.findFirst({ where: { scriptVersionId: eligible.id } });
  check(gone?.status === 'REVOKED' && !!store.scriptEntry(gone.id)?.revokedAt && relay.invalidated >= 1, 'its entry is revoked on the signer and agents are told', JSON.stringify(gone));

  section('0.213 (§208): a review made before 0.213 without a signature waits until its reviewer signs it');
  const mkHigh = async (label) => {
    const c = `Remove-Item -LiteralPath C:\\Temp\\${label} -Recurse -Force # ${sfx}\n`;
    const rr = await req('POST', '/scripts', { s: F.abe, body: { scope: 'business', name: `Pre-0.213 ${label} ${sfx}`, description: 'High risk, reviewed before 0.213.', risk: 'high', parameters: [], content: c } });
    created.scripts.push(rr.data.id);
    const v = await vRow(rr.data.id, 1);
    // Approved by Rae as 0.206–0.212 recorded it: an independent review, no signature.
    await prisma.scriptVersion.update({ where: { id: v.id }, data: { status: 'APPROVED', decidedById: rae.id, decidedAt: new Date(), decisionNote: 'Reviewed before 0.213.', approvedSha256: v.contentSha256 } });
    return { id: rr.data.id, v: await vRow(rr.data.id, 1), content: c };
  };
  const pre = await mkHigh('pre');
  await prisma.scriptSweepCursor.deleteMany({});
  await svcA.autoPropose();
  check((await entryOf(pre.v.id)).length === 0 && !signerEntries().some((e) => e.proposal.versionId === pre.v.id), 'the sweep does not propose it: the signer in direct mode would refuse it without the attestation');
  r = await req('GET', `/script-runs/versions/${pre.v.id}`, { s: S.rae });
  check(r.data?.review?.attested === false && r.data.review.proposable === false && /passkey/.test(r.data.review.why ?? '') && r.data.you.canPropose === false, 'the Run panel says its review is not signed with the reviewer\'s passkey, and offers no Enable', JSON.stringify(r.data?.review));
  r = await req('POST', `/script-runs/versions/${pre.v.id}/allowlist`, { s: F.admin1 });
  check(r.status === 409 && code(r) === 'REVIEW_ATTESTATION_REQUIRED', 'a person proposing it: 409 REVIEW_ATTESTATION_REQUIRED, before the signer is asked', msg(r));
  r = await fetch(`${API}/healthz`, { headers: { 'x-rem0te-health-token': HEALTH_TOKEN } }).then((x) => x.json());
  check(r.scripts?.reviewNotAttested >= 1, '/healthz counts reviews not signed with a passkey', JSON.stringify(r.scripts));
  r = await req('GET', `/scripts/${pre.id}/versions/1`, { s: S.rae });
  check(r.data?.you?.canSignReview === true && r.data.review?.attestation?.reviewer?.attested === false, 'its page offers Rae, its reviewer, to sign it now', JSON.stringify(r.data?.you));
  r = await req('POST', `/script-runs/versions/${pre.v.id}/review-attestation`, { s: S.admin2 });
  check(r.status === 409 && code(r) === 'NOT_IN_REVIEW', 'nobody else can sign it in her place', msg(r));
  x = await signReview(S.rae, pre.v.id, K.rae);
  await svcA.autoPropose();
  const preE = (await entryOf(pre.v.id))[0];
  check(x.recorded?.status === 200 && !!preE && preE.status === 'ACTIVE' && store.scriptEntry(preE.id)?.reviewAttestedBy?.userId === rae.id, 'once she signs it, the next sweep proposes it with her attestation, and the signer admits it', JSON.stringify({ rec: x.recorded?.body, preE }));

  section('0.213 (§208): a database that lies about the attestation gets nothing from the signer');
  const lie = await mkHigh('lie');
  // An attestation planted in the database: Rae's real one for another version, copied onto this one.
  const real = await prisma.scriptReviewAttestation.findUnique({ where: { scriptVersionId_reviewerId: { scriptVersionId: h1.id, reviewerId: rae.id } } });
  await prisma.scriptReviewAttestation.create({ data: { scriptVersionId: lie.v.id, reviewerId: rae.id, contentSha256: lie.v.contentSha256, requestId: randomBytes(16).toString('hex'), attestUrl: 'http://127.0.0.1:1/attest/script/x', status: 'ATTESTED', evidence: real.evidence, credentialFingerprint: 'planted', attestedAt: new Date() } });
  await svcA.autoPropose();
  let ls = await prisma.scriptProposalState.findUnique({ where: { scriptVersionId: lie.v.id } });
  check((await entryOf(lie.v.id)).length === 0 && !signerEntries().some((e) => e.proposal.versionId === lie.v.id) && ls?.status === 'FAILED' && /another version or other content/.test(ls.lastError ?? ''), 'an attestation for another version: the signer refuses it (review_attestation_invalid) and the proposal is given up', JSON.stringify(ls));
  // A forged signature on this version's own request: the signer's roster key decides.
  const lie2 = await mkHigh('forged');
  const sig = await signReview(S.rae, lie2.v.id, K.rae, { record: false });
  const signed = (await signerPub(`/attest/script/${sig.id}/state`, {})).status; // (POST to /state is refused; read it below)
  const view = await fetch(`${SIGNER_URL}/internal/v1/script-reviews/${sig.id}`).then((y) => y.json());
  const ev = { ...view.attestation }; delete ev.userId; delete ev.at; delete ev.credential;
  const sigBytes = Buffer.from(ev.signature, 'base64url'); sigBytes[sigBytes.length - 1] ^= 1;
  await prisma.scriptReviewAttestation.update({ where: { scriptVersionId_reviewerId: { scriptVersionId: lie2.v.id, reviewerId: rae.id } }, data: { status: 'ATTESTED', evidence: { ...ev, signature: sigBytes.toString('base64url') }, credentialFingerprint: 'forged', attestedAt: new Date() } });
  await svcA.autoPropose();
  ls = await prisma.scriptProposalState.findUnique({ where: { scriptVersionId: lie2.v.id } });
  check(signed === 405 && view.status === 'ATTESTED' && (await entryOf(lie2.v.id)).length === 0 && ls?.status === 'FAILED' && /does not verify/.test(ls.lastError ?? ''), 'a signature altered in the database: the signer\'s verification against the roster key refuses it', JSON.stringify(ls));
  // Replaying a real attestation in a second proposal for the same version, straight to the signer.
  const preEntry = store.scriptEntry(preE.id);
  r = await signerPost('/internal/v1/scripts', { proposal: { ...preEntry.proposal, allowlistId: randomBytes(16).toString('hex') } });
  check(r.status === 409 && r.body?.error === 'review_attestation_replayed', 'a real attestation replayed in a second proposal is refused (review_attestation_replayed)', JSON.stringify(r));
  const noAtt = { ...preEntry.proposal, allowlistId: randomBytes(16).toString('hex') }; delete noAtt.reviewAttestation;
  r = await signerPost('/internal/v1/scripts', { proposal: noAtt });
  check(r.status === 409 && r.body?.error === 'review_attestation_required', 'and the same proposal without it is refused in direct mode (review_attestation_required)', JSON.stringify(r));

  section('0.213 (§208, sec.script-proposal-orphans): signer entries the portal never recorded');
  // As the old bug left them: stored by the signer, never recorded by the portal.
  const ORPH = `Write-Output "orphan ${sfx}"\n`;
  // 0.221 (§216): a script of its own (`direct`'s script was seen high: a low version of it is a lowering).
  const orphan = { ...direct, scriptId: `orph_${sfx}_script`, allowlistId: randomBytes(16).toString('hex'), risk: 'low', content: ORPH, contentSha256: sha(ORPH), name: `Orphan ${sfx}` };
  r = await signerPost('/internal/v1/scripts', { proposal: orphan });
  check(r.status === 201 && r.body.status === 'ACTIVE', '(an entry the signer holds and the portal never recorded)', JSON.stringify(r));
  r = await req('GET', '/script-runs/allowlist/orphans', { s: S.rae });
  check(r.status === 403, 'only a Platform Admin may list them', msg(r));
  r = await req('GET', '/script-runs/allowlist/orphans', { s: S.admin1 });
  const recordedIds = new Set((await prisma.scriptAllowlistEntry.findMany({ select: { id: true } })).map((e) => e.id));
  const listedOrphan = r.data?.entries?.find((e) => e.id === orphan.allowlistId);
  check(r.status === 200 && r.data.supported === true && r.data.checked === signerEntries().length && !!listedOrphan && listedOrphan.revocable === true && listedOrphan.portalVersion?.sameContent === false
    && r.data.entries.every((e) => !recordedIds.has(e.id)) && r.data.entries.some((e) => e.id === revId && e.status === 'REVOKED' && !e.revocable),
    'a Platform Admin sees exactly the signer\'s entries the portal has no record of (live ones revocable, revoked ones shown as such)', JSON.stringify(r.data).slice(0, 600));
  check(!JSON.stringify(r.data).includes(ORPH.trim()), 'the listing carries no script content');
  check(store.scriptEntry(orphan.allowlistId)?.status === 'ACTIVE' && !store.scriptEntry(orphan.allowlistId)?.revokedAt, 'listing changes nothing on the signer');
  r = await req('POST', `/script-runs/allowlist/orphans/${orphan.allowlistId}/revoke`, { s: S.rae, body: { reason: 'Orphan from before 0.206' } });
  check(r.status === 403, 'a non-admin cannot revoke one', msg(r));
  r = await req('POST', `/script-runs/allowlist/orphans/${orphan.allowlistId}/revoke`, { s: S.admin1, body: {} });
  check(r.status === 400, 'revoking needs a reason', msg(r));
  r = await req('POST', `/script-runs/allowlist/orphans/${preE.id}/revoke`, { s: S.admin1, body: { reason: 'not an orphan' } });
  check(r.status === 409 && code(r) === 'NOT_AN_ORPHAN' && store.scriptEntry(preE.id)?.status === 'ACTIVE' && !store.scriptEntry(preE.id)?.revokedAt, 'an entry the portal recorded is not revoked from here (its Run panel does that)', msg(r));
  r = await req('POST', `/script-runs/allowlist/orphans/${orphan.allowlistId}/revoke`, { s: S.admin1, body: { reason: 'Orphan from before 0.206' } });
  const orphAudit = await prisma.activityLog.findFirst({ where: { action: 'SCRIPT_ALLOWLIST_ORPHAN_REVOKED', resourceId: orphan.allowlistId } });
  check(r.status === 200 && r.data.status === 'REVOKED' && !!store.scriptEntry(orphan.allowlistId)?.revokedAt && orphAudit?.actorId === admin1.id && orphAudit.metadata?.contentSha256 === sha(ORPH), 'a Platform Admin revokes it through the signer\'s one-way revocation, with a reason, audited', msg(r));
  const st2 = await fetch(`${SIGNER_URL}/internal/v1/revocations`).then((y) => y.json());
  check(JSON.parse(Buffer.from(st2.statement, 'base64').toString('utf8')).scripts.includes(sha(ORPH)), 'its content is in the signed revocation statement agents check');
  r = await req('POST', `/script-runs/allowlist/orphans/${orphan.allowlistId}/revoke`, { s: S.admin1, body: { reason: 'again' } });
  check(r.status === 409 && code(r) === 'NOT_LIVE', 'revoking it again: NOT_LIVE', msg(r));

  section('0.216 (§211): the library asks for a review of content with high-risk patterns, whatever its label');
  const IEXC = `$cmd = "Get-Date"\r\nInvoke-Expression $cmd # ${sfx}\r\n`;
  r = await req('POST', '/scripts', { s: F.abe, body: { scope: 'business', name: `Patterns low ${sfx}`, description: 'Declared low, but runs a string as code.', risk: 'low', parameters: [], content: IEXC } });
  const sP = r.data?.id; if (sP) created.scripts.push(sP);
  const p1 = sP ? await vRow(sP, 1) : null;
  check(r.status === 201 && r.data.status === 'IN_REVIEW' && p1?.reviewRequired === true && !p1.autoApproved && /high-risk patterns/.test(r.data.reason ?? ''), 'a script declared low whose content has a danger finding (Invoke-Expression) waits for a second person, and says why', msg(r));
  await svcA.autoPropose();
  check(!!p1 && (await entryOf(p1.id)).length === 0 && !signerEntries().some((e) => e.proposal.versionId === p1.id), 'the sweep does not propose it while it waits');
  r = await req('POST', `/scripts/${sP}/versions/1/review`, { s: F.rae, body: { decision: 'approve', expectedSha256: sha(IEXC), note: 'Read it: the string is a constant.' } });
  check(r.status === 409 && code(r) === 'REVIEW_ATTESTATION_REQUIRED', 'its reviewer must sign with her passkey first, as for a high-risk version', msg(r));
  x = await signReview(S.rae, p1.id, K.rae);
  r = await req('POST', `/scripts/${sP}/versions/1/review`, { s: F.rae, body: { decision: 'approve', expectedSha256: sha(IEXC), note: 'Read it: the string is a constant.' } });
  check(x.recorded?.status === 200 && r.status === 200, 'Rae signs her review on the signer\'s page and approves it', msg(r));
  await svcA.autoPropose();
  const pe = (await entryOf(p1.id))[0];
  const pse = pe ? store.scriptEntry(pe.id) : null;
  check(!!pe && pe.status === 'ACTIVE' && pse?.proposal.risk === 'low' && pse.signerHighRisk?.basis === 'classified' && pse.signerHighRisk.rules.includes('invoke_expression') && pse.reviewAttestedBy?.userId === rae.id,
    'the sweep proposes it with her attestation; the signer classifies it high itself, verifies the attestation, admits it and records why', JSON.stringify({ pe, risk: pse?.signerHighRisk }));
  const LOWC = `Get-Date # genuinely low ${sfx}\r\n`;
  r = await req('POST', '/scripts', { s: F.abe, body: { scope: 'business', name: `Genuinely low ${sfx}`, description: 'Shows the date.', risk: 'low', parameters: [], content: LOWC } });
  if (r.data?.id) created.scripts.push(r.data.id);
  const lowV = r.data?.id ? await vRow(r.data.id, 1) : null;
  await svcA.autoPropose();
  const lowE = lowV ? (await entryOf(lowV.id))[0] : null;
  check(r.status === 201 && r.data.status === 'APPROVED' && lowV?.autoApproved === true && !!lowE && lowE.status === 'ACTIVE' && !store.scriptEntry(lowE.id)?.signerHighRisk && !store.scriptEntry(lowE.id)?.reviewAttestedBy,
    'a genuinely low-risk script is still approved on save and added by the sweep in direct mode with no attestation (0.197 unchanged)', JSON.stringify({ r: r.data?.status, lowE }));

  section('0.216 (§211): a portal that relabels gets nothing from the signer');
  const at = new Date().toISOString();
  const autoRev = { userId: AUTO, name: 'Rem0te: approved automatically, not reviewed', at }, raeRev = { userId: rae.id, name: 'HR rae-reviewer', at };
  const forged = (content, risk, reviewedBy) => ({ allowlistId: randomBytes(16).toString('hex'), scriptId: sH, versionId: `vlie${randomBytes(6).toString('hex')}`, name: 'Relabelled', version: 1, description: 'x', businessId: acme.id, businessName: 'Acme', language: 'powershell', targetOs: 'windows', risk, parameters: [], content, contentSha256: sha(content), contributors: [{ userId: abe.id, name: 'Abe' }], reviewedBy, proposedBy: { userId: PROPOSER, name: 'Rem0te: proposed automatically' } });
  check(!!store.highRiskContent(sha(HIGH)) && store.highRiskContent(sha(HIGH)).basis === 'declared', '(the signer remembers the high-risk bytes: it was asked to have them reviewed as high risk)');
  r = await signerPost('/internal/v1/scripts', { proposal: forged(HIGH, 'low', autoRev) });
  check(r.status === 409 && r.body?.error === 'independent_review_required' && /seen this exact content/.test(r.body.message ?? ''), 'the high-risk bytes relabelled low and approved automatically, sent straight to the signer: refused (it remembers them)', JSON.stringify(r));
  r = await signerPost('/internal/v1/scripts', { proposal: forged(HIGH, 'medium', raeRev) });
  check(r.status === 409 && r.body?.error === 'review_attestation_required', '…relabelled medium naming an independent reviewer, without her attestation: refused (review_attestation_required)', JSON.stringify(r));
  const NEVER = `Set-ExecutionPolicy Bypass -Scope Process -Force # never declared ${sfx}\r\n`;
  r = await signerPost('/internal/v1/scripts', { proposal: forged(NEVER, 'low', autoRev) });
  check(r.status === 409 && r.body?.error === 'independent_review_required' && /execution_policy/.test(r.body.message ?? ''), 'bytes never declared high that the signer classifies high, labelled low: refused, naming the rule', JSON.stringify(r));
  r = await signerPost('/internal/v1/scripts', { proposal: forged(NEVER, 'low', raeRev) });
  check(r.status === 409 && r.body?.error === 'review_attestation_required', '…and with an independent reviewer but no attestation: refused', JSON.stringify(r));
  check(!signerEntries().some((e) => [sha(HIGH), sha(NEVER)].includes(e.contentSha256) && e.proposal.risk !== 'high'), 'none of them reached the allowlist');

  section('0.216 (§211): versions written before the rule are raised at start-up, nothing revoked');
  const sR = (await prisma.script.create({ data: { scope: 'BUSINESS', tenantId: tenant.id, customerId: acme.id, name: `Legacy patterns ${sfx}`, createdById: abe.id } })).id;
  const sR2 = (await prisma.script.create({ data: { scope: 'BUSINESS', tenantId: tenant.id, customerId: acme.id, name: `Legacy patterns live ${sfx}`, createdById: abe.id } })).id;
  created.scripts.push(sR, sR2);
  const RAISE = `Set-MpPreference -DisableRealtimeMonitoring $true # ${sfx}\n`;
  const RAISE2 = `vssadmin delete shadows /all /quiet # ${sfx}\n`;
  const lr = await legacyAutoApproved(sR, 1, 'medium', RAISE, abe.id);
  const lr2 = await legacyAutoApproved(sR2, 1, 'low', RAISE2, abe.id);
  check(!lr.reviewRequired && lr.autoApproved && !lr2.reviewRequired, '(two versions approved automatically before 0.216 as medium and low; their content has danger findings; 0172\'s rule did not mark them)');
  // lr2's entry, as a pre-0.216 signer admitted it in direct mode (built from harmless bytes, then given its real content: this signer would refuse it now, which is the point).
  const liveId = randomBytes(16).toString('hex');
  const liveRec = core.admitScriptProposal({ ...direct, allowlistId: liveId, scriptId: sR2, versionId: lr2.id, name: `Legacy patterns live ${sfx}`, risk: 'low', content: 'Get-Date\n', contentSha256: sha('Get-Date\n') }, new Date(), true);
  liveRec.proposal.content = RAISE2; liveRec.proposal.contentSha256 = sha(RAISE2); liveRec.contentSha256 = sha(RAISE2);
  liveRec.definitionSha256 = scriptBlockOf(liveRec.proposal).definitionSha256;
  store.saveScriptEntry(liveRec);
  await prisma.scriptAllowlistEntry.create({ data: { id: liveId, scriptVersionId: lr2.id, customerId: acme.id, contentSha256: sha(RAISE2), status: 'ACTIVE', approvalUrl: `http://127.0.0.1:1/approve/script/${liveId}`, proposedById: PROPOSER } });
  await stopApi(); startApi(); await waitUp();
  let lrA = await vRow(sR, 1), lr2A = await vRow(sR2, 1);
  for (let i = 0; i < 50 && !(lrA.reviewRequired && lr2A.reviewRequired); i++) { await sleep(200); lrA = await vRow(sR, 1); lr2A = await vRow(sR2, 1); }
  check(lrA.reviewRequired && lr2A.reviewRequired && lrA.status === 'APPROVED' && lr2A.status === 'APPROVED' && lrA.decidedById === AUTO, 'at start-up both are raised to need an independent review; neither is unapproved', JSON.stringify({ a: lrA.reviewRequired, b: lr2A.reviewRequired }));
  const raised = await prisma.activityLog.findMany({ where: { action: 'SCRIPT_VERSION_REVIEW_RAISED', resourceId: { in: [lrA.id, lr2A.id] } } });
  check(raised.length === 2 && raised.some((a) => a.resourceId === lrA.id && a.metadata?.rules?.includes('defender_disabled') && a.metadata?.contentSha256 === sha(RAISE) && a.customerId === acme.id), 'each raise is audited (SCRIPT_VERSION_REVIEW_RAISED, the rules, the hash, the business)', JSON.stringify(raised.map((a) => a.metadata)));
  r = await req('GET', `/scripts/${sR}/versions/1`, { s: S.rae });
  check(r.status === 200 && r.data.review?.notIndependentlyReviewed === true && /high-risk patterns/.test(r.data.review?.reason ?? '') && r.data.you.canReview === true, 'its page says approved without an independent review, why, and offers Rae a countersignature', JSON.stringify(r.data?.review));
  await svcA.autoPropose();
  check((await entryOf(lrA.id)).length === 0 && !signerEntries().some((e) => e.proposal.versionId === lrA.id), 'the sweep does not propose the raised version');
  check((await prisma.scriptAllowlistEntry.findUnique({ where: { id: liveId } })).status === 'ACTIVE' && !store.scriptEntry(liveId).revokedAt && (await svcA.automationScriptProblem(liveId)) === null, 'the raised version with a live entry keeps it, here and on the signer, and a schedule still finds it allowlisted');
  {
    const t = await svcA.automationTask(adminActor, lr2A.id, {}, 5, acme.id);
    let ok;
    try { core.assertScriptAllowed({ script: t.block, params: t.params }, (id) => store.scriptEntry(id)); ok = true; } catch (e) { ok = e.code ?? e.message; }
    check(t.block.allowlistId === liveId && ok === true, 'and a run of it is still admitted by the signer\'s own check (runs are unchanged)', String(ok));
  }
  await refused('the database still refuses lowering it again', () => prisma.scriptVersion.update({ where: { id: lrA.id }, data: { reviewRequired: false } }), /fixed when it is written/);
  x = await signReview(S.rae, lrA.id, K.rae);
  r = await req('POST', `/scripts/${sR}/versions/1/review`, { s: F.rae, body: { decision: 'approve', expectedSha256: sha(RAISE), note: 'Read it: a lab machine only.' } });
  await svcA.autoPropose();
  const lrE = (await entryOf(lrA.id))[0];
  check(x.recorded?.status === 200 && r.status === 200 && r.data.countersigned === true && !!lrE && lrE.status === 'ACTIVE' && store.scriptEntry(lrE.id)?.reviewAttestedBy?.userId === rae.id && store.scriptEntry(lrE.id)?.signerHighRisk?.basis === 'classified',
    'Rae countersigns it with her passkey attestation; the next sweep proposes it and the signer admits it', JSON.stringify({ rec: x.recorded?.body, r: r.body, lrE }));
  await stopApi(); startApi(); await waitUp();
  await sleep(1500);
  check((await prisma.activityLog.count({ where: { action: 'SCRIPT_VERSION_REVIEW_RAISED', resourceId: { in: [lrA.id, lr2A.id] } } })) === 2, 'a second start-up raises nothing again (idempotent)');
}

async function cleanup() {
  await stopApi();
  try {
    for (const p of created.svc ?? []) await p.$disconnect();
    if (created.scripts.length) {
      await prisma.scriptAllowlistEntry.deleteMany({ where: { scriptVersion: { scriptId: { in: created.scripts } } } });
      for (let i = 0; i < created.scripts.length; i += 500) await prisma.script.deleteMany({ where: { id: { in: created.scripts.slice(i, i + 500) } } });
    }
    await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
    await prisma.scriptSweepCursor.deleteMany({});
  } catch (e) { console.error('cleanup:', e.message); }
  await signer.close().catch(() => {});
  rmSync(signerDir, { recursive: true, force: true });
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 6000 characters)\n${api.log.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
