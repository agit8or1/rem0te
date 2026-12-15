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
const signer = startSigner({ dir: signerDir, origin: 'http://127.0.0.1:1', rpId: '127.0.0.1', publicPort: 0, internalPort: 0 });
await new Promise((r) => (signer.internal.listening ? r() : signer.internal.once('listening', r)));
const SIGNER_URL = `http://127.0.0.1:${signer.internal.address().port}`;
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
  r = await req('POST', `/scripts/${sH}/versions/1/review`, { s: S.rae, body: { decision: 'approve', expectedSha256: sha(HIGH), note: 'checked it' } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'without a fresh sign-in: STEP_UP_REQUIRED', msg(r));
  r = await req('POST', `/scripts/${sH}/versions/1/review`, { s: F.rae, body: { decision: 'approve', expectedSha256: sha(HIGH), note: 'Read every line; the path is a parameter with a safe charset.' } });
  h1 = await vRow(sH, 1);
  check(r.status === 200 && h1.status === 'APPROVED' && h1.decidedById === rae.id && h1.approvedSha256 === sha(HIGH) && !h1.autoApproved && !h1.selfReviewed, 'Rae, who wrote none of it, approves it: her id, over the exact hash, neither automatic nor self-reviewed', JSON.stringify({ by: h1.decidedById, sha: h1.approvedSha256 }));
  const appr = await prisma.activityLog.findFirst({ where: { action: 'SCRIPT_VERSION_APPROVED', resourceId: h1.id } });
  check(appr?.actorId === rae.id && appr.metadata?.approvedSha256 === sha(HIGH) && appr.metadata?.reviewRequired === true, 'audited: who, the approved hash, that it needed review', JSON.stringify(appr?.metadata));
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
  const eg = (await entryOf((await vRow(sG, 1)).id))[0];
  const sgEntry = eg ? store.scriptEntry(eg.id) : null;
  check(!!eg && eg.reviewedById === admin2.id && sgEntry?.proposal.reviewedBy.userId === admin2.id && sgEntry.proposal.risk === 'high', 'and the independently approved high-risk global script, naming its reviewer to the signer', JSON.stringify({ e: eg?.reviewedById, s: sgEntry?.proposal.reviewedBy }));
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
  check(!!le && le.status === 'ACTIVE' && le.reviewedById === rae.id && store.scriptEntry(le.id)?.proposal.reviewedBy.userId === rae.id, 'the next sweep proposes it, naming Rae as its reviewer; the signer admits it', JSON.stringify(le));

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
  r = await signerPost('/internal/v1/scripts', { proposal: { ...direct, allowlistId: randomBytes(16).toString('hex'), risk: 'low', content: REV, contentSha256: sha(REV) } });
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
