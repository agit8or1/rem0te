#!/usr/bin/env node
/**
 * End-to-end proof of the script library (review only; nothing runs):
 *   - who may see, write and review, per business and globally, including
 *     technicians (whole-business grants only) and independent reviewers;
 *   - another business's script is indistinguishable from a missing one,
 *     whatever business header or body field is sent;
 *   - versions are immutable, hashed, and an edit is a new draft;
 *   - Draft → In review → Approved / Rejected, final; withdraw back to draft;
 *   - SAME_PERSON: an author never approves their own content — not through
 *     an owner role, a Platform Admin role, a technician context, or by
 *     having someone else make a trivial edit (contributors);
 *   - approval binds the hash the reviewer saw, and needs fresh authentication;
 *   - the database refuses what the service would: content or hash changes,
 *     illegal status moves, an approver who is the author, a script moved
 *     between businesses;
 *   - there is no run route, and no action job is ever created;
 *   - everything is audited, refusals included.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-script-library.mjs
 *
 * Its own API from dist on port 3231 (SCRIPTS_API_PORT to change it).
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SCRIPTS_API_PORT ?? 3231);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
// 0.64: every confirmation defaults to off. This suite proves step-ups, so it
// asks for them all before its API reads the policy.
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'script-library-e2e-password-123';

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(Buffer.from(b, 'utf8')).digest('hex');

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off',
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

async function req(method, p, { s, body, business } = {}) {
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  if (business) h['x-rem0te-business'] = business;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, setCookie: r.headers.get('set-cookie') ?? '' };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
async function stepUp(s) {
  const r = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const m = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status} ${JSON.stringify(r.body)}`);
  return { ...s, stepUp: m[1] };
}
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 400)}`;

const created = { businesses: [], users: [], scripts: [] };

const SPOOLER = 'param([string]$Service = "Spooler")\r\n$s = Get-Service -Name $Service\r\nif ($s.Status -ne "Running") { Start-Service -Name $Service }\r\nStart-Process -FilePath sc.exe -ArgumentList "query $Service" -NoNewWindow -Wait\r\n';
// 0.216 (§211): line 4 was Invoke-Expression, a danger finding, which now holds a version for an independent
// review whatever its declared risk; this suite is about the low-risk path, so its script has a caution finding
// instead, and the danger case is checked on its own below.
const IEX_LOW = 'Invoke-Expression "Get-Date"\r\n';
const body = (extra = {}) => ({ scope: 'business', name: `Restart spooler ${sfx}`, description: 'Starts the print spooler if it is stopped.', risk: 'medium',
  parameters: [{ name: 'Service', type: 'string', required: false, charset: 'identifier', maxLength: 64, description: 'Service name' }], content: SPOOLER, ...extra });

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): Acme and Birch; owners, users, technicians, admins, an independent reviewer');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SL Acme ${sfx}` } });
  const birch = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SL Birch ${sfx}` } });
  created.businesses.push(acme.id, birch.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `sl-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'SL', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const member = (u, biz, role, capabilities = []) => prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: biz.id, roleId: role.id, capabilities } });
  const admin1 = await mkUser('admin1', { isPlatformAdmin: true }), admin2 = await mkUser('admin2', { isPlatformAdmin: true });
  const rita = await mkUser('rita-reviewer', { platformPermissions: ['approvals:review'] });
  const owen = await mkUser('owen-owner-acme'), olga = await mkUser('olga-owner2-acme'), bea = await mkUser('bea-owner-birch');
  const abe = await mkUser('abe-author-acme'), rae = await mkUser('rae-reviewer-acme'), vic = await mkUser('vic-viewer-acme');
  const tess = await mkUser('tess-tech'), tom = await mkUser('tom-tech-named');
  await member(owen, acme, roleOwner); await member(olga, acme, roleOwner); await member(bea, birch, roleOwner);
  await member(abe, acme, roleUser, ['computers:view', 'scripts:author']);
  await member(rae, acme, roleUser, ['computers:view', 'scripts:review']);
  await member(vic, acme, roleUser, ['computers:view', 'computers:connect']);
  const ep = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: acme.id, name: 'FRONTDESK', hostname: 'FRONTDESK', platform: 'Windows', status: 'ACTIVE', isManaged: true, accessMode: 'ASSIGNED_USERS', deviceClass: 'WORKSTATION' } });
  // tess: a whole-business grant with both library capabilities. tom: the same capabilities, on one named computer only.
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: acme.id, userId: tess.id, capabilities: ['computers:view', 'scripts:author', 'scripts:review'] } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: acme.id, userId: tom.id, capabilities: ['computers:view', 'scripts:author', 'scripts:review'], endpointIds: [ep.id] } });
  const actionJobsBefore = await prisma.actionJob.count();
  // 0.197: one version waiting in review and one draft, from before automatic approval.
  const waitS = await prisma.script.create({ data: { scope: 'BUSINESS', tenantId: tenant.id, customerId: acme.id, name: `Waiting ${sfx}`, createdById: abe.id } });
  created.scripts.push(waitS.id);
  const mkV = (version, content) => prisma.scriptVersion.create({ data: { scriptId: waitS.id, version, description: 'Old review queue', language: 'powershell', targetOs: 'windows', risk: 'low', content, contentBytes: Buffer.byteLength(content), contentSha256: sha(content), definitionSha256: sha(`def${version}`), authorId: abe.id, contributorIds: [abe.id] } });
  const waitV = await mkV(1, 'Get-Date\n');
  await prisma.scriptVersion.update({ where: { id: waitV.id }, data: { status: 'IN_REVIEW', submittedAt: new Date() } });
  const draftV = await mkV(2, 'Get-Date -Format o\n');
  const waitingId = waitV.id, draftId = draftV.id;

  startApi();
  await waitUp();
  const S = {};
  for (const [k, u] of Object.entries({ admin1, admin2, rita, owen, olga, bea, abe, rae, vic, tess, tom })) S[k] = await login(u.email);

  section('Who may open the library');
  let r = await req('GET', '/scripts');
  check(r.status === 401, 'anonymous: 401', msg(r));
  r = await req('GET', '/scripts', { s: S.vic });
  check(r.status === 403, 'a user with only view and connect: 403', msg(r));
  r = await req('GET', '/scripts', { s: S.tom });
  check(r.status === 403, 'a technician whose grant names computers gets no library rights, even with the capabilities', msg(r));
  for (const k of ['abe', 'rae', 'owen', 'tess', 'rita', 'admin1']) {
    r = await req('GET', '/scripts', { s: S[k] });
    check(r.status === 200 && Array.isArray(r.data?.scripts) && r.data.execution?.available === true && /signed/.test(r.data.execution.how ?? '') && /real Windows/.test(r.data.execution.proven ?? ''), `${k}: 200, and the response says how scripts run (signed) and what is not proven`, msg(r));
  }

  section('Writing: scope, refusals before anything is stored');
  const before = await prisma.scriptVersion.count();
  r = await req('POST', '/scripts', { s: S.rae, body: body() });
  check(r.status === 403, 'a reviewer without the Write scripts permission cannot add one', msg(r));
  r = await req('POST', '/scripts', { s: S.abe, body: body({ businessId: birch.id }) });
  check(r.status === 403, 'Acme\'s author cannot add a script to Birch by naming it in the body', msg(r));
  r = await req('POST', '/scripts', { s: S.abe, business: birch.id, body: body() });
  const birchRows = await prisma.script.count({ where: { customerId: birch.id } });
  check(birchRows === 0, 'nor by sending Birch as the active business (it lands in Acme, if anywhere)', `birch scripts: ${birchRows}`);
  if (r.status === 201) await prisma.script.delete({ where: { id: r.data.id } });
  for (const [what, b] of [
    ['an authorId', body({ authorId: rae.id })], ['a status', body({ status: 'APPROVED' })], ['a content hash', body({ contentSha256: 'a'.repeat(64) })],
    ['a NUL in the content', body({ content: 'Get-Service\u0000' })], ['empty content', body({ content: '' })], ['content over 64 KiB', body({ content: 'a'.repeat(65_537) })],
    ['another language', body({ language: 'bash' })], ['another OS', body({ targetOs: 'linux' })], ['a parameter without a charset', body({ parameters: [{ name: 'X', type: 'string', required: true, maxLength: 5 }] })],
    ['a parameter with a regex', body({ parameters: [{ name: 'X', type: 'string', required: true, charset: 'identifier', maxLength: 5, pattern: '.*' }] })],
  ]) {
    r = await req('POST', '/scripts', { s: S.abe, body: b });
    check(r.status === 400, `refused: ${what}`, msg(r));
  }
  r = await req('POST', '/scripts', { s: S.owen, body: body({ scope: 'global' }) });
  check(r.status === 403, 'a Business Owner cannot write a global script', msg(r));
  check((await prisma.scriptVersion.count()) === before, 'none of those stored anything');

  // 0.197 (§187): saving approves it, so saving asks for a fresh sign-in.
  const F = {};
  for (const k of ['admin1', 'admin2', 'abe', 'owen', 'bea', 'tess']) F[k] = await stepUp(S[k]);
  const admin1F = F.admin1;
  r = await req('POST', '/scripts', { s: S.abe, body: body() });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED' && (await prisma.scriptVersion.count()) === before, 'saving without a fresh sign-in: STEP_UP_REQUIRED, nothing stored', msg(r));
  r = await req('POST', '/scripts', { s: F.abe, body: body() });
  const sA = r.data?.id;
  if (sA) created.scripts.push(sA);
  check(r.status === 201 && r.data.version === 1 && r.data.status === 'APPROVED' && r.data.contentSha256 === sha(SPOOLER), 'Acme\'s author adds a script: version 1, approved on save, hashed over the exact bytes', msg(r));
  {
    const ri = await req('POST', '/scripts', { s: F.abe, body: { ...body(), name: `Iex low ${Date.now()}`, content: IEX_LOW } });
    if (ri.data?.id) created.scripts.push(ri.data.id);
    check(ri.status === 201 && ri.data.status === 'IN_REVIEW' && ri.data.reviewRequired === true, '0.216 (§211): a script declared low with a danger finding (Invoke-Expression) is not approved on save: it waits for an independent review', msg(ri));
  }
  const row = await prisma.script.findUnique({ where: { id: sA }, include: { versions: true } });
  check(row.customerId === acme.id && row.scope === 'BUSINESS' && row.versions[0].authorId === abe.id && JSON.stringify(row.versions[0].contributorIds) === JSON.stringify([abe.id]),
    'stored in Acme, authored by abe, abe its only contributor');
  const a1 = row.versions[0];
  check(a1.status === 'APPROVED' && a1.autoApproved === true && a1.decidedById === 'rem0te-auto-approval' && a1.approvedSha256 === a1.contentSha256 && !a1.selfReviewed && /Nobody reviewed it/.test(a1.decisionNote ?? ''),
    'recorded as an automatic approval (the system approver, the flag, the hash, "Nobody reviewed it"), never as a review', JSON.stringify({ s: a1.status, auto: a1.autoApproved, by: a1.decidedById }));
  r = await req('POST', '/scripts', { s: F.owen, body: body() });
  check(r.status === 409 && code(r) === 'NAME_TAKEN', 'a second script with the same name in Acme: NAME_TAKEN', msg(r));
  r = await req('POST', '/scripts', { s: F.bea, body: body() });
  check(r.status === 201, 'the same name in Birch is another business\'s script', msg(r));
  const sB = r.data?.id; if (sB) created.scripts.push(sB);

  section('Business isolation');
  for (const [who, extra] of [['bea', {}], ['bea', { business: acme.id }]]) {
    r = await req('GET', `/scripts/${sA}`, { s: S[who], ...extra });
    check(r.status === 404, `Birch's owner cannot read Acme's script${extra.business ? ' even naming Acme as the active business' : ''} (404, as for a missing one)`, msg(r));
  }
  r = await req('GET', `/scripts/${sA}/versions/1`, { s: S.bea });
  check(r.status === 404, 'nor its version', msg(r));
  r = await req('GET', `/scripts/${sA}/diff?from=1&to=1`, { s: S.bea });
  check(r.status === 404, 'nor a diff of it', msg(r));
  r = await req('POST', `/scripts/${sA}/versions`, { s: S.bea, body: { basedOnVersion: 1, description: 'mine now', risk: 'low', content: 'Get-Date' } });
  check(r.status === 404, 'nor edit it', msg(r));
  r = await req('POST', `/scripts/${sA}/versions/1/review`, { s: await stepUp(S.bea), body: { decision: 'approve', expectedSha256: sha(SPOOLER), note: 'looks fine' } });
  check(r.status === 404, 'nor approve it, with fresh authentication', msg(r));
  r = await req('GET', '/scripts', { s: S.bea });
  check(r.status === 200 && !r.data.scripts.some((x) => x.id === sA) && r.data.scripts.some((x) => x.id === sB), 'Birch\'s list has Birch\'s script and not Acme\'s', msg(r));
  r = await req('GET', '/scripts', { s: S.bea, business: acme.id });
  check(r.status === 200 && !r.data.scripts.some((x) => x.id === sA), 'still not with Acme as the active business');
  r = await req('GET', `/scripts?businessId=${acme.id}`, { s: S.bea });
  check(r.status === 403, 'a businessId query naming Acme is a 403', msg(r));
  r = await req('GET', `/scripts/${sA}`, { s: S.vic });
  check(r.status === 404, 'an Acme user without library rights cannot read it', msg(r));
  r = await req('GET', `/scripts/${sA}`, { s: S.tom });
  check(r.status === 404, 'nor can the named-computer technician', msg(r));
  r = await req('GET', `/scripts/${sA}`, { s: S.tess });
  check(r.status === 200 && r.data.you.canAuthor === false && r.data.you.canEdit === false && r.data.you.canDelete === false && r.data.you.canFlag === true, 'the whole-business technician can read it and flag it, but not edit or delete it (0.197: Platform Admins only)', msg(r));
  r = await req('GET', `/scripts/${sA}`, { s: S.rita });
  check(r.status === 404, 'an independent reviewer has no business scripts (only global ones)', msg(r));
  r = await req('GET', '/scripts/not-an-id!', { s: S.owen });
  check(r.status === 404, 'a malformed id is a 404', msg(r));

  section('The version, with its static checks');
  r = await req('GET', `/scripts/${sA}/versions/1`, { s: S.rae });
  const v1 = r.data;
  check(r.status === 200 && v1.content === SPOOLER && v1.contentSha256 === sha(SPOOLER) && /^[0-9a-f]{64}$/.test(v1.definitionSha256) && v1.contentBytes === Buffer.byteLength(SPOOLER), 'content, both hashes and the byte count', msg(r));
  check(v1.staticChecks?.findings?.some((f) => f.rule === 'dynamic_code' && f.line === 4 && f.severity === 'caution') && /not thereby safe/.test(v1.staticChecks.disclaimer), 'Start-Process is flagged on line 4, with the disclaimer that no findings is not safe', JSON.stringify(v1.staticChecks));
  check(v1.status === 'APPROVED' && v1.decision?.autoApproved === true && v1.decision?.by?.name === 'Rem0te: approved automatically, not reviewed' && v1.you.canSubmit === false && v1.you.canReview === false,
    'approved automatically, and says so by name; nothing to submit or review', JSON.stringify(v1.decision));
  const keysOf = (o) => (o && typeof o === 'object' ? Object.entries(o).flatMap(([k, x]) => [k, ...keysOf(x)]) : []);
  check(!keysOf(r.body).some((k) => /^(run|runs|execute|exec|dispatch|endpoints?|endpointIds|targets|schedule)$/i.test(k)) && Object.keys(v1.you).every((k) => /^(canSubmit|canWithdraw|canReview|canSignReview|needsPasskey|selfReview|cannotReviewBecause|canEdit|canEnable)$/.test(k)), 'the response offers nothing to run: no run, target or endpoint field, and only review permissions (and, 0.111, whether you may enable, which is the Run panel\'s; 0.213, whether you may sign a review and whether you need a passkey for it)', keysOf(r.body).join(','));

  section('Editing: Platform Admins only, each edit a new version approved automatically');
  for (const k of ['abe', 'owen', 'tess']) {
    r = await req('POST', `/scripts/${sA}/versions`, { s: F[k], body: { basedOnVersion: 1, description: 'An edit.', risk: 'low', content: 'Get-Date\n' } });
    check(r.status === 403 && code(r) === 'NOT_ALLOWED', `${k} cannot edit it, even with a fresh sign-in`, msg(r));
  }
  r = await req('POST', `/scripts/${sA}/versions`, { s: S.admin1, body: { basedOnVersion: 1, description: 'Starts the spooler, without Invoke-Expression.', risk: 'low', content: 'Get-Service -Name Spooler\n' } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'a Platform Admin without a fresh sign-in: STEP_UP_REQUIRED', msg(r));
  r = await req('POST', `/scripts/${sA}/versions`, { s: F.admin1, body: { basedOnVersion: 1, description: 'Starts the spooler, without Invoke-Expression.', risk: 'low', content: 'Get-Service -Name Spooler\n' } });
  check(r.status === 201 && r.data.version === 2 && r.data.status === 'APPROVED', 'a Platform Admin edits it: version 2, approved on save', msg(r));
  const a2 = await prisma.scriptVersion.findUnique({ where: { scriptId_version: { scriptId: sA, version: 2 } } });
  check(a2?.autoApproved === true && a2.authorId === admin1.id && JSON.stringify([...a2.contributorIds].sort()) === JSON.stringify([admin1.id].sort()), 'version 2 is the admin\'s, approved automatically; version 1 stays approved', JSON.stringify(a2?.contributorIds));
  r = await req('POST', `/scripts/${sA}/versions/1/submit`, { s: F.abe });
  check(r.status === 403, 'there is nothing to submit: the author of an approved version cannot move it', msg(r));

  section('Flagging: anyone who can see it, with a reason');
  r = await req('POST', `/scripts/${sA}/flags`, { s: S.vic, body: { reason: 'I cannot even see it' } });
  check(r.status === 404, 'a user without library rights cannot flag it (404, as for a missing one)', msg(r));
  r = await req('POST', `/scripts/${sA}/flags`, { s: S.bea, body: { reason: 'Another business' } });
  check(r.status === 404, 'nor can Birch\'s owner', msg(r));
  r = await req('POST', `/scripts/${sA}/flags`, { s: S.tess, body: { reason: 'x' } });
  check(r.status === 400, 'a reason under 3 characters is refused', msg(r));
  r = await req('POST', `/scripts/${sA}/flags`, { s: S.tess, body: { reason: 'It stopped the spooler on FRONTDESK and left it stopped.', version: 2 } });
  check(r.status === 201 && !!r.data?.id, 'the technician flags version 2 with a reason, without a fresh sign-in', msg(r));
  const flagTess = r.data?.id;
  r = await req('POST', `/scripts/${sA}/flags`, { s: S.tess, body: { reason: 'Version 9 does not exist', version: 9 } });
  check(r.status === 404, 'flagging a version that does not exist: 404', msg(r));
  r = await req('POST', `/scripts/${sA}/flags`, { s: S.abe, body: { reason: 'The description no longer matches what it does.' } });
  check(r.status === 201, 'the author flags it too', msg(r));
  r = await req('GET', `/scripts/${sA}`, { s: S.tess });
  check(r.status === 200 && r.data.flags?.open === 2 && r.data.flags.items.length === 1 && r.data.flags.items[0].mine === true && /spooler on FRONTDESK/.test(r.data.flags.items[0].reason),
    'a technician sees how many are open, and only their own reason', JSON.stringify(r.data?.flags));
  r = await req('GET', `/scripts/${sA}`, { s: S.admin1 });
  check(r.status === 200 && r.data.flags?.open === 2 && r.data.flags.items.length === 2 && r.data.flags.items.every((f) => f.reason && f.by?.name) && r.data.you.canResolveFlags === true,
    'a Platform Admin reads every reason and who gave it', JSON.stringify(r.data?.flags));
  r = await req('GET', '/scripts', { s: S.admin1, business: acme.id });
  check(r.status === 200 && r.data.scripts.find((x) => x.id === sA)?.openFlags === 2, 'the list counts the open flags', msg(r));
  r = await req('POST', `/scripts/${sA}/flags/${flagTess}/resolve`, { s: S.tess, body: { resolution: 'I fixed it myself' } });
  check(r.status === 403, 'a technician cannot resolve a flag', msg(r));
  r = await req('POST', `/scripts/${sA}/flags/${flagTess}/resolve`, { s: S.admin1, body: { resolution: 'no' } });
  check(r.status === 400, 'a resolution under 3 characters is refused', msg(r));
  r = await req('POST', `/scripts/${sA}/flags/${flagTess}/resolve`, { s: S.admin1, body: { resolution: 'Version 3 starts the spooler again afterwards.' } });
  check(r.status === 200, 'a Platform Admin resolves it with what was done', msg(r));
  r = await req('POST', `/scripts/${sA}/flags/${flagTess}/resolve`, { s: S.admin1, body: { resolution: 'Again.' } });
  check(r.status === 404, 'a resolved flag cannot be resolved again', msg(r));
  r = await req('GET', `/scripts/${sA}`, { s: S.admin1 });
  check(r.data?.flags?.open === 1, 'one flag stays open', JSON.stringify(r.data?.flags));

  section('Deleting: Platform Admins only, with a reason; one-way, and found nowhere afterwards');
  r = await req('POST', '/scripts', { s: F.abe, body: body({ name: `Delete me ${sfx}` }) });
  const sD = r.data?.id; if (sD) created.scripts.push(sD);
  check(r.status === 201, 'a second Acme script to delete', msg(r));
  for (const k of ['abe', 'owen', 'tess']) {
    r = await req('POST', `/scripts/${sD}/delete`, { s: F[k], body: { reason: 'Not needed any more' } });
    check(r.status === 403 && code(r) === 'NOT_ALLOWED', `${k} cannot delete it`, msg(r));
  }
  r = await req('POST', `/scripts/${sD}/delete`, { s: S.admin1, body: { reason: 'Not needed any more' } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'a Platform Admin without a fresh sign-in: STEP_UP_REQUIRED', msg(r));
  r = await req('POST', `/scripts/${sD}/delete`, { s: F.admin1, body: { reason: 'x' } });
  check(r.status === 400, 'a reason under 3 characters is refused', msg(r));
  r = await req('POST', `/scripts/${sD}/delete`, { s: F.admin1, body: { reason: 'Replaced by the master catalog version' } });
  check(r.status === 200 && r.data?.deleted === true, 'a Platform Admin deletes it, with a reason', msg(r));
  const dRow = await prisma.script.findUnique({ where: { id: sD }, include: { versions: true } });
  check(!!dRow.deletedAt && dRow.deletedById === admin1.id && dRow.deleteReason === 'Replaced by the master catalog version' && /\(deleted /.test(dRow.name) && dRow.versions.length === 1,
    'the row stays, marked deleted with who and why; its versions stay; its name is freed', dRow.name);
  for (const [who, s2] of [['admin1', S.admin1], ['abe', S.abe]]) {
    r = await req('GET', `/scripts/${sD}`, { s: s2 });
    check(r.status === 404, `${who}: a deleted script is a 404`, msg(r));
    r = await req('GET', '/scripts', { s: s2, business: acme.id });
    check(r.status === 200 && !r.data.scripts.some((x) => x.id === sD), `${who}: and not in the list`, msg(r));
  }
  r = await req('POST', `/scripts/${sD}/flags`, { s: S.abe, body: { reason: 'Flagging a deleted script' } });
  check(r.status === 404, 'a deleted script cannot be flagged', msg(r));
  r = await req('POST', `/scripts/${sD}/delete`, { s: F.admin1, body: { reason: 'Twice' } });
  check(r.status === 404, 'nor deleted twice', msg(r));
  r = await req('POST', '/scripts', { s: F.abe, body: body({ name: `Delete me ${sfx}` }) });
  if (r.data?.id) created.scripts.push(r.data.id);
  check(r.status === 201, 'its old name can be used again', msg(r));

  section('Global scripts: Platform Admins write them, approved automatically; customers see and flag them');
  r = await req('POST', '/scripts', { s: F.admin1, body: { scope: 'global', name: `Global events ${sfx}`, description: 'Lists recent System event log errors.', risk: 'low', parameters: [], content: 'Get-WinEvent -LogName System -MaxEvents 20\n' } });
  const sG = r.data?.id; if (sG) created.scripts.push(sG);
  check(r.status === 201 && r.data.status === 'APPROVED', 'a Platform Admin adds a global script: approved on save', msg(r));
  r = await req('GET', '/scripts', { s: S.abe });
  check(r.status === 200 && r.data.scripts.find((x) => x.id === sG)?.view === 'approved_only', 'Acme\'s author sees it at once, read-only', msg(r));
  r = await req('POST', `/scripts/${sG}/flags`, { s: S.abe, body: { reason: 'It reads more than it needs to.' } });
  check(r.status === 201, 'and may flag it', msg(r));
  r = await req('POST', `/scripts/${sG}/versions`, { s: F.owen, body: { basedOnVersion: 1, description: 'Mine.', risk: 'low', content: 'Get-Date\n' } });
  check(r.status === 403, 'a Business Owner cannot edit a global script', msg(r));

  section('The master catalog\'s starter set: seeded and approved automatically; versions waiting in review approved once at start');
  {
    const { createRequire } = await import('node:module');
    const cat = createRequire(import.meta.url)(path.join(dist, 'script-library', 'starter-catalog.js'));
    const names = cat.STARTER_SCRIPTS.map((x) => x.name);
    let rows = [];
    for (let i = 0; i < 40; i++) {
      rows = await prisma.script.findMany({ where: { scope: 'GLOBAL', name: { in: names } }, include: { versions: true } });
      // 0.206 (§200): a high-risk starter script waits In review for a second person instead.
      if (rows.length === names.length && rows.every((x) => x.versions.some((v) => v.status === 'APPROVED' || (v.status === 'IN_REVIEW' && v.reviewRequired)))) break;
      await new Promise((res) => setTimeout(res, 250));
    }
    check(names.length >= 26 && rows.length === names.length, `every starter script is in the master catalog once (${rows.length}/${names.length})`);
    const ours = rows.filter((x) => x.createdById === cat.STARTER_AUTHOR_ID);
    check(ours.every((x) => x.versions.find((v) => v.version === 1)?.authorId === cat.STARTER_AUTHOR_ID && x.versions.every((v) => v.decidedById !== cat.STARTER_AUTHOR_ID)),
      'each starter version 1 is written by the starter catalog, which approves nothing itself');
    const risk = new Map(cat.STARTER_SCRIPTS.map((x) => [x.name, x.risk]));
    check(ours.filter((x) => risk.get(x.name) !== 'high').every((x) => x.versions.some((v) => v.status === 'APPROVED' && v.autoApproved && v.decidedById === 'rem0te-auto-approval')), 'each low- and medium-risk one is approved automatically, recorded as such');
    // 0.206 (§200, the owner's decision of 2026-12-15): high risk waits for a second person, even from the starter catalog.
    const highs = ours.filter((x) => risk.get(x.name) === 'high');
    // (No starter script is high risk today; the rule is proven on saved scripts in e2e-script-high-risk.mjs.)
    check(highs.every((x) => x.versions.every((v) => v.status === 'IN_REVIEW' && v.reviewRequired && !v.autoApproved && !v.decidedById)), `any high-risk one waits In review for an independent reviewer, approved by nobody (${highs.length} today)`, JSON.stringify(highs.map((x) => x.versions.map((v) => v.status))));
    check((await prisma.scriptAllowlistEntry.count({ where: { scriptVersionId: { in: ours.flatMap((x) => x.versions.map((v) => v.id)) } } })) === 0, 'no approval signer is configured here, so nothing was proposed');
    const audits = await prisma.activityLog.count({ where: { action: 'SCRIPT_CREATED', resourceId: { in: ours.map((x) => x.id) }, actorId: null } });
    check(audits === ours.length, 'each starter script was audited when it was added, with no actor', `${audits}/${ours.length}`);
    const w = await prisma.scriptVersion.findUnique({ where: { id: waitingId } });
    check(w.status === 'APPROVED' && w.autoApproved && w.decidedById === 'rem0te-auto-approval', 'a version left In review before 0.197 was approved automatically at start', JSON.stringify({ s: w.status, auto: w.autoApproved }));
    const wa = await prisma.activityLog.findFirst({ where: { action: 'SCRIPT_VERSION_AUTO_APPROVED', resourceId: waitingId } });
    check(wa?.actorId === null && wa?.metadata?.by === 'backlog', 'audited as the backlog, with no actor', JSON.stringify(wa?.metadata));
    const draft = await prisma.scriptVersion.findUnique({ where: { id: draftId } });
    check(draft.status === 'DRAFT', 'a draft was left a draft: nobody asked for it to be used');
  }

  section('No way to run anything');
  for (const [m, p] of [['POST', `/scripts/${sA}/versions/1/run`], ['POST', `/scripts/${sA}/run`], ['POST', `/scripts/${sA}/versions/1/execute`], ['POST', `/scripts/${sA}/versions/1/dispatch`], ['POST', `/endpoints/${ep.id}/scripts`], ['POST', `/scripts/${sA}/versions/1/approve`]]) {
    r = await req(m, p, { s: admin1F, body: { endpointIds: [ep.id] } });
    check(r.status === 404, `${m} ${p.replace(sA, ':id').replace(ep.id, ':endpoint')} does not exist`, msg(r));
  }
  r = await req('POST', '/endpoints/' + ep.id + '/actions', { s: admin1F, body: { actionId: 'script.run', version: 1, params: { scriptId: sA, version: 1 }, reason: 'run the approved script' } });
  check(r.status === 400 && code(r) === 'ACTION_NOT_IN_CATALOG', 'asking the actions API for a script run: ACTION_NOT_IN_CATALOG', msg(r));
  check((await prisma.actionJob.count()) === actionJobsBefore, 'no action job was created by anything in this suite');

  section('The database refuses what the service would');
  const refused = async (what, fn, re) => { let e = null; try { await fn(); } catch (x) { e = x; } check(!!e && re.test(String(e.message)), what, e ? String(e.message).slice(-200) : 'it was accepted'); };
  const ap = await prisma.scriptVersion.findUnique({ where: { scriptId_version: { scriptId: sA, version: 1 } } });
  await refused('changing an approved version\'s content', () => prisma.scriptVersion.update({ where: { id: ap.id }, data: { content: 'Remove-Item C:\\ -Recurse' } }), /immutable/);
  await refused('changing its content and hash together', () => prisma.scriptVersion.update({ where: { id: ap.id }, data: { content: 'Get-Date', contentSha256: sha('Get-Date'), contentBytes: 8 } }), /immutable/);
  await refused('changing its parameters', () => prisma.scriptVersion.update({ where: { id: ap.id }, data: { parameters: [] } }), /immutable/);
  await refused('changing its risk', () => prisma.scriptVersion.update({ where: { id: ap.id }, data: { risk: 'high' } }), /immutable/);
  await refused('changing its author', () => prisma.scriptVersion.update({ where: { id: ap.id }, data: { authorId: owen.id } }), /immutable/);
  await refused('moving it back to draft', () => prisma.scriptVersion.update({ where: { id: ap.id }, data: { status: 'DRAFT', decidedById: null, decidedAt: null, approvedSha256: null, autoApproved: false } }), /cannot go from APPROVED to DRAFT|automatic approval/);
  await refused('changing who approved it', () => prisma.scriptVersion.update({ where: { id: ap.id }, data: { decidedById: abe.id } }), /review fields change only with its status|ScriptVersion_auto_approved_by_system/);
  await refused('taking away its automatic-approval mark (0.197)', () => prisma.scriptVersion.update({ where: { id: ap.id }, data: { autoApproved: false } }), /automatic approval is recorded only by the approval itself|ScriptVersion_auto_approved_by_system/);
  await refused('inserting a version as already approved', () => prisma.scriptVersion.create({ data: { scriptId: sA, version: 50, description: 'planted', language: 'powershell', targetOs: 'windows', risk: 'low', content: 'Get-Date', contentBytes: 8, contentSha256: sha('Get-Date'), definitionSha256: sha('x'), authorId: abe.id, contributorIds: [abe.id], status: 'APPROVED', decidedById: 'rem0te-auto-approval', decidedAt: new Date(), approvedSha256: sha('Get-Date'), autoApproved: true } }), /written as a draft|not written as approved/);
  // A version in review, approved straight in the database: by a person marked
  // automatic, by the system id unmarked, and by its own author.
  const q = await prisma.scriptVersion.create({ data: { scriptId: sA, version: 60, description: 'queued', language: 'powershell', targetOs: 'windows', risk: 'low', content: 'Get-Volume\n', contentBytes: 11, contentSha256: sha('Get-Volume\n'), definitionSha256: sha('q60'), authorId: abe.id, contributorIds: [abe.id] } });
  await prisma.scriptVersion.update({ where: { id: q.id }, data: { status: 'IN_REVIEW', submittedAt: new Date() } });
  const approveAs = (extra) => () => prisma.scriptVersion.update({ where: { id: q.id }, data: { status: 'APPROVED', decidedAt: new Date(), decisionNote: 'x', approvedSha256: q.contentSha256, ...extra } });
  await refused('an approval by a person marked automatic', approveAs({ decidedById: owen.id, autoApproved: true }), /ScriptVersion_auto_approved_by_system/);
  await refused('the automatic approver without the mark', approveAs({ decidedById: 'rem0te-auto-approval' }), /ScriptVersion_auto_approved_by_system/);
  await refused('an approval by its own author, unmarked', approveAs({ decidedById: abe.id }), /ScriptVersion_approver_independent/);
  check((await prisma.scriptVersion.findUnique({ where: { id: q.id } })).status === 'IN_REVIEW', 'after all that, it is still in review');
  await refused('moving a script to another business', () => prisma.script.update({ where: { id: sA }, data: { customerId: birch.id } }), /cannot be changed/);
  await refused('renaming a script without deleting it', () => prisma.script.update({ where: { id: sA }, data: { name: 'Something else' } }), /cannot be changed/);
  await refused('deleting a script with no reason', () => prisma.script.update({ where: { id: sA }, data: { deletedAt: new Date(), deletedById: admin1.id } }), /Script_deletion_complete/);
  const rv = await prisma.scriptFlag.create({ data: { scriptId: sA, flaggedById: tess.id, reason: 'one more' } });
  await refused('resolving a flag with no resolution', () => prisma.scriptFlag.update({ where: { id: rv.id }, data: { resolvedAt: new Date(), resolvedById: admin1.id } }), /ScriptFlag_resolution_complete/);
  await refused('undeleting a deleted script', () => prisma.script.update({ where: { id: sD }, data: { deletedAt: null, deletedById: null, deleteReason: null } }), /cannot be changed/);
  const openFlag = await prisma.scriptFlag.findFirst({ where: { scriptId: sA, resolvedAt: null } });
  await refused('rewriting a flag\'s reason', () => prisma.scriptFlag.update({ where: { id: openFlag.id }, data: { reason: 'nothing to see' } }), /only resolved, once/);
  await refused('deleting a flag on its own', () => prisma.scriptFlag.delete({ where: { id: openFlag.id } }), /is kept/);
  await refused('a business script with no business', () => prisma.script.create({ data: { scope: 'BUSINESS', name: `Orphan ${sfx}`, createdById: abe.id } }), /Script_scope_business/);
  await refused('a second global script with the same name', () => prisma.script.create({ data: { scope: 'GLOBAL', name: `Global events ${sfx}`, createdById: admin2.id } }), /Unique constraint|Script_global_name_key/);

  section('Audit');
  const ids = [...created.scripts, ...(await prisma.scriptVersion.findMany({ where: { scriptId: { in: created.scripts } }, select: { id: true } })).map((v) => v.id)];
  const audit = await prisma.activityLog.findMany({ where: { resourceId: { in: ids } }, orderBy: { createdAt: 'asc' } });
  const by = (a, res) => audit.filter((x) => x.action === a && (!res || x.resourceId === res || x.metadata?.scriptId === res));
  check(by('SCRIPT_CREATED', sA).length === 1 && by('SCRIPT_CREATED', sA)[0].customerId === acme.id && by('SCRIPT_CREATED', sA)[0].metadata.contentSha256 === sha(SPOOLER) && by('SCRIPT_CREATED', sA)[0].metadata.findings.includes('dynamic_code'),
    'creation is audited against Acme, with the hash and the static-check findings', JSON.stringify(by('SCRIPT_CREATED', sA)[0]?.metadata));
  const autoA = by('SCRIPT_VERSION_AUTO_APPROVED', sA);
  check(autoA.length === 2 && autoA.every((x) => x.metadata.automatic === true && x.metadata.approvedSha256 === x.metadata.contentSha256) && autoA[0].actorId === abe.id && autoA[1].actorId === admin1.id,
    'each automatic approval is audited, with the person who saved it and the approved hash', JSON.stringify(autoA.map((x) => [x.actorId, x.metadata.version])));
  check(by('SCRIPT_VERSION_APPROVED').length === 0 && by('SCRIPT_REVIEW_REFUSED').length === 0, 'no review was recorded, because none happened');
  const flagged = by('SCRIPT_FLAGGED');
  check(flagged.length === 3 && flagged.some((x) => x.actorId === tess.id && /spooler on FRONTDESK/.test(x.metadata.reason)), 'every flag is audited with who and why', JSON.stringify(flagged.map((x) => x.metadata.reason)));
  check(by('SCRIPT_FLAG_RESOLVED').length === 1 && by('SCRIPT_FLAG_RESOLVED')[0].actorId === admin1.id, 'the resolution is audited');
  const del = by('SCRIPT_DELETED', sD);
  check(del.length === 1 && del[0].actorId === admin1.id && del[0].metadata.reason === 'Replaced by the master catalog version' && del[0].metadata.scriptName === `Delete me ${sfx}`, 'the deletion is audited with who, why and the old name', JSON.stringify(del[0]?.metadata));
  check(!audit.some((a) => JSON.stringify(a.metadata).includes('Start-Service')), 'no script content in the audit trail, only hashes');
}

async function cleanup() {
  await stopApi();
  try {
    // Global scripts have no business to cascade from.
    if (created.scripts.length) await prisma.script.deleteMany({ where: { id: { in: created.scripts } } });
    await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.endpoint.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 6000 characters)\n${api.log.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
