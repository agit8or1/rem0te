#!/usr/bin/env node
/**
 * End-to-end proof of 0.214 (§209, sec.route-object-scope-requests): every
 * parameterised session route whose declared object scope says it is scoped
 * refuses another business's record.
 *
 * Driven by docs/route-inventory.json, not by a chosen sample. A route is in
 * the set when its principal is `session`, one of its paths has a parameter,
 * and its `objectScope` names `endpoint`, `customer`, `user`, `filtered` or
 * `owner`. For each such route, every path parameter is filled from a fixture
 * of business B (by the path's prefix for `:id`, by name for the rest), and the
 * request is made by three principals of business A:
 *
 *   - ownerA: a Business Owner of A;
 *   - userA: a Business User of A carrying every business capability, given
 *     one computer of A (ComputerAccess);
 *   - tech: a technician with no membership, assigned to A for that one
 *     computer only, carrying every business capability.
 *
 * Each is stepped up with its password first, so a route's step-up does not
 * answer for its scope. The answer must be 404 or 403, never 2xx and never a
 * 400 (a 400 means validation ran before the lookup and the route was not
 * asked; the suite then supplies a valid body in BODY). No response may carry
 * a marker of B's records (every B fixture's name carries RSB-<suffix>), B's
 * computer's RustDesk ID or its password. Mutations are made with a valid or
 * harmless body, and after the run every B fixture row, read back from the
 * database, must be exactly as it was.
 *
 * A route whose parameter cannot be filled from a fixture is in UNASKED with
 * its reason, and counted. A scoped parameterised route that is neither asked
 * nor in UNASKED (a new route) fails the suite, as does an UNASKED entry naming
 * no route. Positive controls: B's own Business Owner GETs every scoped GET
 * route with the same fixtures and must reach 2xx (or be in NO_POSITIVE with
 * its reason), so a 404 to A is a refusal and not a broken fixture.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name with scratch or test> node scripts/e2e-route-object-scope.mjs
 *
 * Port 4912 (4913 reserved). INTEGRATION: the real API and a scratch database.
 * It refuses any database whose name lacks "scratch" or "test", and removes
 * what it created.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createCipheriv, createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.ROUTE_SCOPE_API_PORT ?? 4912);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
const require = createRequire(import.meta.url);
const { ALL_BUSINESS_CAPABILITIES } = require(join(dist, 'rbac', 'capabilities.js'));
const sfx = randomBytes(3).toString('hex');
const MARK = `RSB-${sfx}`;
const API = `http://127.0.0.1:${PORT}`;
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? String(v) : v));
const sha = (b) => createHash('sha256').update(b).digest('hex');
const hex = (n) => randomBytes(n).toString('hex');
const PW = 'route-object-scope-e2e-pw-214';
const ENC = randomBytes(32).toString('hex');

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; if (!process.env.QUIET) console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let ipN = 0;
const blk = randomBytes(2).readUInt16BE(0);
// A fresh address per request: the throttlers are keyed by client address, and
// some routes allow ten a minute.
const freshIp = () => { const n = blk + ipN++; return `10.${(n >> 16) & 255}.${(n >> 8) & 255}.${(n & 255) || 1}`; };

const env = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: ENC, TRUSTED_PROXIES: 'loopback', AGENT_AUTO_UPDATE: 'off',
  HBBS_PRESENCE_HOST: '127.0.0.2', GEOIP_DB_PATH: join(here, '.no-geoip.mmdb'),
  VERSION_FILE: resolve(here, '..', '..', '..', 'version.json'), FRONTEND_URL: 'http://scratch.example.com:3100',
  PUBLIC_API_URL: `http://scratch.example.com:${PORT}`,
  // The Managed Secure Access routes answer MSA_NOT_ENABLED before any lookup without it; a scratch API only (CLAUDE.md: never in production).
  MSA_GRANTS: 'on',
};
for (const k of Object.keys(env)) if (/(_SWEEP|_SEALER)$/.test(k)) delete env[k];
for (const k of ['MONITOR_SWEEP', 'RETENTION_SWEEP', 'SCORE_SWEEP', 'SECURITY_SWEEP', 'SNAPSHOT_SWEEP', 'STALE_SWEEP', 'TRAY_SWEEP', 'CHAT_RETENTION_SWEEP', 'WARRANTY_SWEEP', 'MDM_SWEEP', 'BACKUP_SYNC_SWEEP', 'VULN_FEED_SWEEP', 'SECURITY_WEBHOOK_SWEEP', 'SECURITY_POLICY_SWEEP', 'REPORT_SCHEDULE_SWEEP', 'AUTOMATION_SWEEP', 'RESTART_WINDOW_SWEEP', 'ACTION_RETRY_SWEEP', 'TERMINAL_SWEEP', 'PATCH_POLICY_SWEEP', 'AUTO_MIGRATION_SWEEP', 'WINGET_INDEX_SWEEP', 'SSO_SESSION_SWEEP', 'SCRIPT_OUTPUT_SWEEP', 'METRIC_SWEEP', 'CLIENT_UPDATE_SWEEP', 'AUDIT_SEALER']) env[k] = 'off';
delete env.UPDATE_REPO_DIR; delete env.APPROVAL_SIGNER_INTERNAL_URL; delete env.INTEGRATION_PEERS_FILE;

// ── The inventory ───────────────────────────────────────────────────────────
const INVENTORY = JSON.parse(readFileSync(resolve(here, '..', '..', '..', 'docs', 'route-inventory.json'), 'utf8')).inventory;
const SCOPED_KINDS = new Set(['endpoint', 'customer', 'user', 'filtered', 'owner']);
const PARAMETERISED = INVENTORY.filter((r) => r.principal === 'session' && r.paths.some((p) => p.includes('/:')));
const SCOPED = PARAMETERISED.filter((r) => r.objectScope.some((k) => SCOPED_KINDS.has(k)));
const routeKey = (r) => `${r.method} ${r.paths[0]}`;

/**
 * Scoped parameterised routes that are not asked, each with the reason. Every
 * entry must name a route in the inventory, and every scoped route must be
 * asked or named here.
 */
const UNASKED = {
};

/**
 * Scoped GET routes whose positive control (B's own owner) does not reach
 * 2xx, with the reason. The refusal to A is still asked and checked.
 */
const PLATFORM_CAP = 'needs computers:files_download or computers:terminal, Platform-Admin-only capabilities (PLATFORM_CAP, 0.77/0.78) no Business Owner holds';
const NO_POSITIVE = {
  'GET /api/v1/endpoints/:id/files/:tid/chunks/:seq': PLATFORM_CAP,
  'GET /api/v1/endpoints/:id/terminal/sessions/:sid': PLATFORM_CAP,
  'GET /api/v1/endpoints/:id/terminal/sessions/:sid/transcript': PLATFORM_CAP,
  'GET /api/v1/automation/schedules/:id/preview': 'the fixture is a restart schedule, which a preview refuses by design (RESTART_WINDOW: restart windows are decided per device); the schedule is reached by GET /automation/schedules/:id',
  'GET /api/v1/msa/sessions/grants/:grantId/connect.cmd': 'a grant\'s launch file needs a verified Managed Secure Access device (MSA_NOT_MANAGED), which needs a real agent\'s cutover; the grant is reached by GET /msa/sessions/grants/:grantId',
  'GET /api/v1/security/policies/:id/revisions/:number/export': 'the fixture revision\'s document is not a parseable settings document (it is written directly, not through the policy editor); its policy is reached by GET /security/policies/:id',
  // 0.262 (§265): segments and the bundle are read only with a playback grant of the reader's own (RECORDING_ACCESS_REQUIRED); the recording is reached by GET /session-recordings/:id.
  'GET /api/v1/session-recordings/:id/segments/:seq': 'needs a live playback grant of the caller\'s own (POST /session-recordings/:id/playback, audited); the recording is reached by GET /session-recordings/:id',
  'GET /api/v1/session-recordings/:id/download': 'needs a live download grant of the caller\'s own (POST /session-recordings/:id/playback, audited); the recording is reached by GET /session-recordings/:id',
};

/**
 * Routes whose parameter is not a record of a business: the answer is a list
 * filtered to the caller, so 200 is expected and the check is that nothing of
 * B's is in it.
 */
const FILTERED_LIST = {
  'GET /api/v1/security/compliance/vulnerabilities/cve/:cve': 'the parameter is a CVE identifier, not a record of a business; the answer is the caller\'s own business\'s exposure to it',
  'DELETE /api/v1/me/navigation/favorites/:id': 'removes the id from the caller\'s own list only (where userId is the caller); another person\'s favourite is left alone and the answer is the caller\'s own list',
  'POST /api/v1/monitoring/endpoints/:endpointId/alerts/clear': 'resolves the open alerts of that computer that the caller\'s alert filter reaches (alertWhere); for another business\'s computer that is none, so it answers cleared: 0 and changes nothing',
};

/** A valid (or at least validation-passing) body per mutating route, so the request reaches the scope lookup. */
const REASON = 'route object scope e2e';
/** A valid rem0te-linux-maintenance/1 schedule with nothing scheduled (0.260). */
const LINUX_SCHEDULE = {
  schema: 'rem0te-linux-maintenance/1', timezone: null, scan: null, download: null, install: null, reboot: null,
  excludedWeekdays: [], deadlineDays: null, retry: { maxAttempts: 2, backoffMinutes: 15 }, jitterMinutes: 0,
  maxConcurrent: null, maxConcurrentPerSite: null, bandwidthKBps: null,
};
const BODY = {
  // 0.279 (§286, dm.billing-exclusion): a valid body, so the lookup answers and not the validation.
  'PUT /api/v1/endpoints/:id/billing-exclusion': { exclusion: 'lab' },
  'PATCH /api/v1/endpoints/:id/archive': { reason: 'decommissioned' },
  // 0.259–0.261 (Linux package actions, maintenance schedules, reboots and rings).
  'POST /api/v1/endpoints/:id/linux-packages/scan': { reason: REASON },
  'POST /api/v1/endpoints/:id/linux-packages/refresh': { reason: REASON },
  'POST /api/v1/endpoints/:id/linux-packages/preview': { reason: REASON, downloadOnly: false, select: 'all_eligible' },
  'POST /api/v1/linux-packages/transactions/:id/install': { reason: REASON },
  'POST /api/v1/linux-packages/transactions/:id/download': { reason: REASON },
  'POST /api/v1/linux-packages/transactions/:id/verify': { reason: REASON },
  'POST /api/v1/linux-packages/transactions/:id/retry': { reason: REASON },
  'PUT /api/v1/linux-maintenance/policies/:id': { name: 'Route scope policy', schedule: LINUX_SCHEDULE, revision: 1 },
  'POST /api/v1/linux-maintenance/policies/:id/delete': { revision: 1 },
  'POST /api/v1/linux-updates/deployments/:id/pause': { reason: REASON },
  'POST /api/v1/linux-updates/deployments/:id/resume': { reason: REASON },
  'POST /api/v1/linux-updates/deployments/:id/cancel': { reason: REASON },
  'POST /api/v1/linux-updates/reboots/:id/resolve': { note: REASON },
  // 0.264 (third-party patching); the customer-wide update's body is filled from the fixtures below.
  'POST /api/v1/endpoints/:id/software/third-party/:curatedId/update': { version: '1.0.0', reason: REASON },
  // 0.266 (automatic remediation).
  'POST /api/v1/automation/remediation-rules/:id/mode': { mode: 'dry_run' },
  'POST /api/v1/automation/remediation-rules/:id/revoke': { reason: REASON },
  // 0.268 (§271, local administrator passwords).
  'POST /api/v1/endpoints/:id/local-admin/rotate': { reason: REASON },
  'POST /api/v1/endpoints/:id/local-admin/reveal': { reason: REASON },
  // 0.269 (§272, application control).
  'POST /api/v1/endpoints/:id/application-control/apply': { reason: REASON },
  'POST /api/v1/endpoints/:id/application-control/audit-mode': { reason: REASON },
  'POST /api/v1/endpoints/:id/application-control/review': { note: REASON, auditedSha256: 'a'.repeat(64) },
  'POST /api/v1/endpoints/:id/application-control/enforce': { collections: ['Exe'], reason: REASON, acknowledge: true },
  'PUT /api/v1/businesses/:id/local-admin-policy': { enabled: false, accountName: 'rem0te-admin', createIfMissing: false, passwordLength: 20, charset: 'alnum_symbols', rotationDays: 30, rotateAfterReveal: true, revealRotationHours: 24 },
  // 0.275 (§278–§280): Proxmox VE discovery, rolling maintenance and LXC Method B.
  'POST /api/v1/endpoints/:id/proxmox/discover': { reason: REASON },
  'POST /api/v1/proxmox/clusters/:id/rollouts': { reason: REASON, policy: { schema: 'rem0te-pve-rollout/1', order: ['n1'], vmPolicy: 'operator', ctPolicy: 'operator', downtime: false, reboot: 'never', graceMinutes: 5, soakMinutes: 0, install: false } },
  'POST /api/v1/proxmox/rollouts/:id/advance': {},
  'POST /api/v1/proxmox/rollouts/:id/resume': { note: REASON },
  'POST /api/v1/proxmox/rollouts/:id/cancel': { note: REASON },
  'POST /api/v1/proxmox/guests/:id/scan': { reason: REASON },
  'POST /api/v1/proxmox/guests/:id/preview': { reason: REASON },
  'POST /api/v1/proxmox/guests/:id/restart': { reason: REASON },
  'POST /api/v1/proxmox/guests/:id/link': { endpointId: null },
  'POST /api/v1/proxmox/ct-txns/:id/install': { reason: REASON },
  // 0.276 (§281, §282): a cluster's backup policy, and a snapshot of a guest.
  'POST /api/v1/proxmox/clusters/:id/backup-policy': { reason: REASON, policy: { schema: 'rem0te-pve-backup-policy/1', maxAgeHours: 24, requireVerified: false, rollouts: true, guestInstalls: true, snapshotHours: null } },
  'POST /api/v1/proxmox/guests/:id/snapshot': { reason: REASON },
  // 0.311.4 (§317) and 0.315.0 (§324): a container's rule (cleared), and installing a package; valid bodies, so the
  // refusal answered is the scope's, not the body's (0.325.1).
  'POST /api/v1/proxmox/guests/:id/ct-policy': { policy: null, reason: REASON },
  // 0.325.3 (§350): the access mode is now a validated body (SetAccessModeDto), as the console sends it.
  'PATCH /api/v1/endpoints/:id/access-mode': { accessMode: 'COMPANY_WIDE' },
  'POST /api/v1/endpoints/:id/linux-packages/software': { name: 'htop', edition: '3.3.0-4', operation: 'install', reason: REASON },
  'POST /api/v1/actions/:id/reconcile': { found: 'running', note: REASON },
  'POST /api/v1/automation/schedules/:id/pause': { reason: REASON },
  'POST /api/v1/automation/schedules/:id/revoke': { reason: REASON },
  'POST /api/v1/automation/schedules/:id/resume': { reason: REASON },
  'PUT /api/v1/backups/assets/:id/link': { link: 'none' },
  'POST /api/v1/businesses/:businessId/sites': { name: 'RS intruder site' },
  'PATCH /api/v1/businesses/:businessId/sites/:id': { name: 'RS intruder site' },
  'POST /api/v1/businesses/:id/users': { email: 'rs-intruder@test.invalid', level: 'BUSINESS_USER', firstName: 'RS', lastName: 'Intruder' },
  'PATCH /api/v1/businesses/:id': { name: 'RS intruder rename' },
  'PATCH /api/v1/businesses/:id/users/:userId/active': { active: false },
  'PATCH /api/v1/businesses/:id/users/:userId/capabilities': { capabilities: ['computers:view'] },
  'POST /api/v1/containment/pauses/:id/clear': { reason: REASON },
  'POST /api/v1/endpoints/:id/access': { userId: 'cmxxxxxxxxxxxxxxxxxxxxxxx' },
  'POST /api/v1/endpoints/:id/actions': { actionId: 'windows.service.control', version: 1, params: {}, reason: REASON },
  'POST /api/v1/endpoints/:id/agent-removal': { rustdesk: 'keep', reason: REASON },
  'POST /api/v1/endpoints/:id/aliases': { alias: 'rs-intruder-alias' },
  'POST /api/v1/endpoints/:id/chat/conversations/:cid/ack': { ids: [] },
  'POST /api/v1/endpoints/:id/chat/conversations/:cid/messages': { text: 'RS intruder message' },
  'POST /api/v1/endpoints/:id/diagnostics/runs': { key: 'disk_space' },
  'POST /api/v1/endpoints/:id/patches/install': { updates: [{ updateId: '11111111-2222-3333-4444-555555555555', revision: 1 }], reason: REASON },
  'POST /api/v1/endpoints/:id/processes/stop': { pid: 4242, name: 'notepad.exe', startedAt: '2026-12-15T00:00:00.000Z', reason: REASON },
  'POST /api/v1/endpoints/:id/services/control': { service: 'Spooler', displayName: 'Print Spooler', op: 'restart', reason: REASON },
  'POST /api/v1/endpoints/:id/software/:entryId/:operation': { reason: REASON },
  'POST /api/v1/endpoints/:id/software/remove-program': { key: 'RsIntruder', view: '64', displayName: 'RS Intruder', reason: REASON },
  'POST /api/v1/endpoints/:id/software/winget-install': { packageId: 'Rsb.Intruder', reason: REASON },
  'POST /api/v1/endpoints/:id/tags': { tag: 'rsintruder' },
  'POST /api/v1/monitoring/alerts/:id/false-positive': { reason: 'known_harmless' },
  'POST /api/v1/monitoring/alerts/:id/resolve': { note: REASON },
  'POST /api/v1/monitoring/quality/recommendations/:id/dismiss': { note: REASON },
  'PATCH /api/v1/monitoring/quality/rules/:id': { revision: 1 },
  'POST /api/v1/monitoring/quality/rules/:id/approve': { revision: 1 },
  'POST /api/v1/monitoring/quality/rules/:id/reject': { note: REASON },
  'POST /api/v1/monitoring/quality/rules/:id/rollback': { note: REASON },
  'POST /api/v1/notes/:id/comments': { content: 'RS intruder comment' },
  // 0.278 (§285): handoff notes and their versions, on a device and on an alert (presence's heartbeat takes {}).
  // 0.282 (§289): answering an ambiguous computer ↔ mobile device match (a well-formed device id; the scope check refuses first).
  'POST /api/v1/endpoints/:id/mdm-correlation/:matchId/confirm': { mobileDeviceId: 'rsintruderdevice' },
  'POST /api/v1/endpoints/:id/mdm-correlation/:matchId/dismiss': {},
  'POST /api/v1/endpoints/:id/handoff-notes': { body: 'RS intruder handoff note' },
  'POST /api/v1/endpoints/:id/handoff-notes/:noteId/revisions': { body: 'RS intruder version' },
  'POST /api/v1/monitoring/alerts/:id/handoff-notes': { body: 'RS intruder alert note' },
  'POST /api/v1/monitoring/alerts/:id/handoff-notes/:noteId/revisions': { body: 'RS intruder alert version' },
  'PATCH /api/v1/notes/:id': { content: 'RS intruder edit' },
  'PUT /api/v1/onboarding/:businessId/dismissed': { value: true },
  'PUT /api/v1/onboarding/:businessId/steps/:step/skipped': { value: true },
  'POST /api/v1/patching/deployments/:id/cancel': { reason: REASON },
  'POST /api/v1/patching/deployments/:id/pause': { reason: REASON },
  'POST /api/v1/patching/deployments/:id/resume': { reason: REASON },
  'POST /api/v1/patching/deployments/:id/rings/:ring/request': { reason: REASON },
  'POST /api/v1/patching/policies/:id/revoke': { reason: REASON },
  'POST /api/v1/patching/series/:id/retire': { reason: REASON },
  'POST /api/v1/security-controls/maintenance-exceptions/:id/decision': { decision: 'DENY' },
  'POST /api/v1/security-controls/temporary-access/:id/decision': { decision: 'DENY' },
  'POST /api/v1/security-controls/trust-changes/:id/decision': { decision: 'DENY' },
  'POST /api/v1/sessions/:id/events': { event: 'note' },
  // 0.253 and 0.255 routes that had no body here, so they answered 400 before the scope lookup.
  'POST /api/v1/endpoints/:id/software/curated-install': { curatedId: 'rs-intruder', reason: REASON },
  'PUT /api/v1/patching/policies/:id/user-notice': { userNotice: null },
  // 0.262: session recordings.
  'POST /api/v1/session-recordings/:id/playback': { kind: 'view' },
  'DELETE /api/v1/session-recordings/:id': { reason: REASON },
  'POST /api/v1/software/deployments/:id/cancel': { reason: REASON },
  'POST /api/v1/software/deployments/:id/pause': { reason: REASON },
  'POST /api/v1/software/deployments/:id/resume': { reason: REASON },
  'POST /api/v1/software/deployments/:id/rings/:ring/request': { reason: REASON },
  'POST /api/v1/support-requests/:id/cancel': { version: 0 },
  'POST /api/v1/support-requests/:id/claim': { version: 0 },
  'POST /api/v1/support-requests/:id/complete': { version: 0 },
  'POST /api/v1/support-requests/:id/handoff': { version: 0, toUserId: 'cmxxxxxxxxxxxxxxxxxxxxxxx' },
  'POST /api/v1/support-requests/:id/release': { version: 0 },
  'POST /api/v1/technicians/approvals/:id': { decision: 'DENY' },
  'PATCH /api/v1/technicians/businesses/:businessId/approval-required': { required: true },
  'POST /api/v1/technicians/groups/:id/members': { userId: 'cmxxxxxxxxxxxxxxxxxxxxxxx' },
  'PATCH /api/v1/technicians/people/:userId/platform-permissions': { permissions: [] },
  'PATCH /api/v1/users/:userId/capabilities': { capabilities: ['computers:view'] },
  'PATCH /api/v1/users/:userId/level': { level: 'BUSINESS_OWNER' },
  'PATCH /api/v1/users/:userId/platform-admin': { enabled: true },
  'POST /api/v1/users/:userId/reset-password': { password: 'Rs-Intruder-Password-214!' },
  'PATCH /api/v1/users/:userId': { firstName: 'RS intruder' },
};

/** A query string a GET needs before it reaches its lookup. */
const QUERY = {
  'GET /api/v1/scripts/:id/diff': '?from=1&to=1',
};

let api = null;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/api/v1/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function call(method, p, { s, body } = {}) {
  const h = { 'x-forwarded-for': freshIp() };
  if (s) h.cookie = s.cookie;
  if (body !== undefined && method !== 'GET' && method !== 'DELETE') h['content-type'] = 'application/json';
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body !== undefined && method !== 'GET' && method !== 'DELETE' ? J(body) : undefined, redirect: 'manual' });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, text };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 240)}`;
async function login(email) {
  const r = await fetch(`${API}/api/v1/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': freshIp() }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  const s = { cookie: `access_token=${mm[1]}` };
  const u = await fetch(`${API}/api/v1/auth/step-up`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': freshIp(), cookie: s.cookie }, body: J({ password: PW }) });
  const st = (u.headers.get('set-cookie') ?? '').match(/step_up=([^;]+)/);
  if (u.status !== 200 || !st) throw new Error(`step-up ${email}: ${u.status} ${await u.text()}`);
  s.cookie = `${s.cookie}; step_up=${st[1]}`;
  return s;
}
function encPw(text) {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', Buffer.from(ENC, 'hex'), iv);
  const enc = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return `${iv.toString('hex')}:${c.getAuthTag().toString('hex')}:${enc.toString('hex')}`;
}

const created = { businesses: [], users: [], endpoints: [] };
/** [model, id-field, id] of every B fixture, read back before and after the refusals. */
const tracked = [];
const fixtureErrors = [];

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const T = tenant.id;
  const roleOwner = await prisma.role.findFirst({ where: { tenantId: T, type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { tenantId: T, type: 'BUSINESS_USER' } });
  const CAPS = [...ALL_BUSINESS_CAPABILITIES];

  section(`Inventory: ${PARAMETERISED.length} parameterised session routes, ${SCOPED.length} declared scoped`);

  section('Fixtures (synthetic): customers A and B; X in A; Z and one of every record type in B');
  const A = await prisma.customer.create({ data: { tenantId: T, name: `RSA Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: T, name: `${MARK} Other` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, capabilities = []) => {
    const u = await prisma.user.create({ data: { email: `rs-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: tag === 'user-b' ? MARK : 'RS', lastName: tag, status: 'ACTIVE' } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: T, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerB = await mkUser('owner-b', B, roleOwner);
  const userA = await mkUser('user-a', A, roleUser, CAPS);
  const userB = await mkUser('user-b', B, roleUser, ['computers:view']);
  const tech = await mkUser('tech', null, null);
  const mkEp = async (tag, customer) => {
    const hostname = tag === 'Z' ? `${MARK}-Z` : `RS-${tag}-${sfx}`;
    const e = await prisma.endpoint.create({ data: { tenantId: T, customerId: customer.id, name: hostname, hostname, platform: 'windows', osVersion: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', updateChannel: 'signed', agentVersion: '0.214.0' } });
    created.endpoints.push(e.id);
    const password = `RsPw-${tag}-${hex(6)}`;
    const rustdeskId = String(700000000 + Math.floor(Math.random() * 99999999));
    await prisma.rustdeskNode.create({ data: { tenantId: T, endpointId: e.id, rustdeskId, permanentPassword: encPw(password), agentSecretHash: sha(hex(16)) } });
    return { ...e, password, rustdeskId };
  };
  const X = await mkEp('X', A), Z = await mkEp('Z', B);
  // 0.283 (§290): a second computer of B, so B has a suggested duplicate pair (Z older, Z2 newer).
  const Z2 = await mkEp('Z2', B);
  await prisma.computerAccess.create({ data: { tenantId: T, endpointId: X.id, userId: userA.id, grantedBy: ownerA.id } });
  await prisma.technicianAssignment.create({ data: { tenantId: T, customerId: A.id, userId: tech.id, capabilities: CAPS, endpointIds: [X.id] } });
  await prisma.computerAccess.create({ data: { tenantId: T, endpointId: Z.id, userId: userB.id, grantedBy: ownerB.id } });
  const SECRETS = [Z.password, Z.rustdeskId, X.password];

  /** F[name] = id; a fixture that fails to build is recorded, and its routes fail as unfilled. */
  const F = { B: B.id, Z: Z.id, userB: userB.id, ownerB: ownerB.id };
  const fx = async (name, model, fn, idField = 'id') => {
    try {
      const row = await fn();
      F[name] = row[idField];
      if (model) tracked.push([model, idField, row[idField], name]);
      return row;
    } catch (e) { fixtureErrors.push(`${name}: ${String(e.message).split('\n').filter(Boolean).slice(-2).join(' ').slice(0, 300)}`); return null; }
  };
  const t = (model, id, name) => tracked.push([model, 'id', id, name]);
  t('customer', B.id, 'B'); t('endpoint', Z.id, 'Z'); t('user', userB.id, 'userB');
  const now = Date.now();
  const inHour = new Date(now + 3_600_000), inWeek = new Date(now + 7 * 86_400_000);

  await fx('dupSuggestion', 'deviceDuplicateSuggestion', () => prisma.deviceDuplicateSuggestion.create({ data: { tenantId: T, customerId: B.id, olderEndpointId: Z.id, newerEndpointId: Z2.id, basis: 'serial', matchKey: `RSB${sfx}`.toUpperCase() } }));
  // 0.285 (§292): an inventory snapshot of business B (no members; immutable, it goes with B).
  await fx('invSnapshot', 'inventorySnapshot', () => prisma.inventorySnapshot.create({ data: { tenantId: T, customerId: B.id, takenAt: new Date(), trigger: 'on_demand', ruleVersion: 1, staleAfterDays: 14, memberCount: 0, counts: [], totals: { active: 0, offline: 0, stale: 0, retired: 0, pending: 0 }, digest: createHash('sha256').update('[]').digest('hex'), changes: { previous_snapshot_id: null, added: 0, removed: 0, retired: 0, moved: 0, added_ids: [], removed_ids: [], retired_ids: [], moves: [], truncated: false } } }));
  await fx('site', 'site', () => prisma.site.create({ data: { customerId: B.id, tenantId: T, name: `${MARK} site` } }));
  await fx('group', 'endpointGroup', () => prisma.endpointGroup.create({ data: { tenantId: T, customerId: B.id, name: `${MARK} group` } }));
  // 0.319 (§331): an installation-health exception scoped to business B, owned by B's owner.
  await fx('ihException', 'installationHealthException', () => prisma.installationHealthException.create({ data: { id: randomBytes(16).toString('hex'), customerId: B.id, checkId: 'identity.mfa_coverage', reason: `${MARK} exception`, ownerId: ownerB.id, expiresAt: new Date(Date.now() + 7 * 86_400_000), createdById: ownerB.id } }));
  await fx('view', 'savedView', () => prisma.savedView.create({ data: { tenantId: T, customerId: B.id, userId: ownerB.id, name: `${MARK} view`, resource: 'devices', shared: true, filters: {} } }));
  await fx('apiKey', 'apiKey', () => prisma.apiKey.create({ data: { tenantId: T, customerId: B.id, createdById: ownerB.id, name: `${MARK} key`, keyHash: sha(hex(24)), keyPrefix: `rk_${hex(4)}`, scopes: ['computers:read'] } }));
  await fx('token', 'deviceClaimToken', () => prisma.deviceClaimToken.create({ data: { tenantId: T, token: sha(hex(16)), expiresAt: inHour, customerName: B.name, customerId: B.id, accessMode: 'COMPANY_WIDE', assignedUserIds: [], createdById: ownerB.id } }));
  await fx('recipient', 'emailRecipient', () => prisma.emailRecipient.create({ data: { scopeKey: `b:${B.id}`, customerId: B.id, address: `rsb-${sfx}@test.invalid`, addedById: ownerB.id } }));
  await fx('launcher', 'launcherToken', () => prisma.launcherToken.create({ data: { tenantId: T, userId: ownerB.id, token: sha(hex(16)), expiresAt: inHour } }));
  await fx('favorite', 'userNavItem', () => prisma.userNavItem.create({ data: { userId: ownerB.id, list: 'favorite', kind: 'device', ref: Z.id } }));
  await fx('note', 'note', () => prisma.note.create({ data: { tenantId: T, authorId: ownerB.id, endpointId: Z.id, content: `${MARK} note` } }));
  await fx('alert', 'monitorAlert', () => prisma.monitorAlert.create({ data: { tenantId: T, customerId: B.id, endpointId: Z.id, ruleKey: 'rs', kind: 'CPU', dedupKey: `rs-${Z.id}`, severity: 'WARNING', title: `${MARK} alert`, detail: {} } }));
  // 0.278 (§285): a handoff note on Z and one on B's alert, each with its first version, and B's owner present on Z.
  const mkHandoff = (subject) => prisma.handoffNote.create({ data: { tenantId: T, customerId: B.id, ...subject, authorId: ownerB.id, kind: 'note', revisions: { create: { revision: 1, body: `${MARK} handoff note`, authorId: ownerB.id } } } });
  await fx('handoffNoteZ', 'handoffNote', () => mkHandoff({ endpointId: Z.id }));
  if (F.alert) await fx('handoffNoteAlert', 'handoffNote', () => mkHandoff({ alertId: F.alert }));
  await fx('presenceZ', null, () => prisma.devicePresence.create({ data: { userId: ownerB.id, endpointId: Z.id, tenantId: T, customerId: B.id, lastSeenAt: new Date() } }), 'userId');
  await fx('monitorRule', 'monitorRule', () => prisma.monitorRule.create({ data: { scopeKey: `b:${B.id}`, customerId: B.id, key: `rs-${sfx}`, kind: 'CPU_HIGH', name: `${MARK} rule`, params: { threshold: 95, minutes: 10 }, createdById: ownerB.id } }));
  // 0.270 (§273): a network monitor, off, so the scratch API's network sweep never probes or changes it.
  await fx('networkMonitor', 'networkMonitor', () => prisma.networkMonitor.create({ data: { tenantId: T, customerId: B.id, name: `${MARK} netmon`, kind: 'TCP', host: '127.0.0.1', port: 9, params: {}, enabled: false, probeOwnerId: ownerB.id, createdById: ownerB.id } }));
  await fx('suppression', 'monitorSuppression', () => prisma.monitorSuppression.create({ data: { scopeKey: `b:${B.id}`, customerId: B.id, reason: `${MARK} window`, startsAt: new Date(now), endsAt: inHour, createdById: ownerB.id } }));
  await fx('pause', 'containmentPause', () => prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: B.id, reason: `${MARK} pause`, setById: ownerB.id, setBy: 'customer' } }));

  // ── Records reached through Z ──
  await fx('alias', 'endpointAlias', () => prisma.endpointAlias.create({ data: { endpointId: Z.id, alias: `${MARK}-alias` } }));
  await fx('tag', null, () => prisma.endpointTag.create({ data: { endpointId: Z.id, tag: `rsb${sfx}` } }), 'tag');
  await fx('command', 'endpointCommand', () => prisma.endpointCommand.create({ data: { endpointId: Z.id, type: 'INVENTORY_REFRESH', expiresAt: inHour } }));
  await fx('diagRun', 'diagnosticRun', () => prisma.diagnosticRun.create({ data: { endpointId: Z.id, key: 'disk_space', requestedById: ownerB.id, expiresAt: inHour } }));
  const conv = await fx('conversation', 'chatConversation', () => prisma.chatConversation.create({ data: { tenantId: T, customerId: B.id, startedById: ownerB.id, endpointId: Z.id, technicianName: `${MARK} tech`, businessName: B.name } }));
  if (conv) {
    const m = await fx('chatMessage', 'chatMessage', () => prisma.chatMessage.create({ data: { conversationId: conv.id, sender: 'END_USER', authorName: `${MARK} user`, body: `${MARK} message` } }));
    if (m) await fx('chatAttachment', 'chatAttachment', () => prisma.chatAttachment.create({ data: { conversationId: conv.id, messageId: m.id, sender: 'END_USER', fileName: `${MARK}.txt`, kind: 'file', contentType: 'application/octet-stream', sizeBytes: 3, sha256: sha('abc'), bytes: Buffer.from('abc') } }));
  }
  await fx('transfer', 'fileTransfer', () => prisma.fileTransfer.create({ data: { id: hex(16), endpointId: Z.id, businessId: B.id, technicianId: ownerB.id, direction: 'from_computer', path: `C:\\Temp\\${MARK}.txt`, reason: 'route scope e2e', maxBytes: 1024n, notAfter: inHour } }));
  await fx('terminal', 'terminalSession', () => prisma.terminalSession.create({ data: { id: hex(16), endpointId: Z.id, businessId: B.id, technicianId: ownerB.id, shell: 'powershell', reason: `${MARK} terminal`, notAfter: new Date(now + 30 * 60_000) } }));
  await fx('psaTicket', 'psaTicket', () => prisma.psaTicket.create({ data: { endpointId: Z.id, tenantId: T, customerId: B.id, sourceRef: `${MARK}-T1`, fingerprint: hex(16), connectorKind: 'standin', connectorScope: 'business', createdById: ownerB.id } }));
  await fx('ticketLink', 'ticketSubjectLink', () => prisma.ticketSubjectLink.create({ data: { tenantId: T, customerId: B.id, endpointId: Z.id, ticketSource: 'psa', psaTicketId: F.psaTicket, subjectKind: 'device', observedStatus: 'offline', linkedById: ownerB.id } }));
  await fx('supportSession', 'supportSession', () => prisma.supportSession.create({ data: { tenantId: T, technicianId: ownerB.id, customerId: B.id, endpointId: Z.id, notes: `${MARK} session` } }));
  await fx('assist', 'assistSession', () => prisma.assistSession.create({ data: { tokenHash: sha(hex(16)), endpointId: Z.id, via: 'signed', expiresAt: inHour } }));
  const sr = await fx('supportRequest', 'supportRequest', () => prisma.supportRequest.create({ data: { tenantId: T, customerId: B.id, endpointId: Z.id, statusTokenHash: sha(hex(16)), statusExpiresAt: inWeek, contactName: `${MARK} contact`, description: `${MARK} request` } }));
  if (sr) await fx('srAttachment', 'supportRequestAttachment', () => prisma.supportRequestAttachment.create({ data: { requestId: sr.id, kind: 'screenshot', contentType: 'image/png', sizeBytes: 3, bytes: Buffer.from('abc') } }));
  // 0.241 (§237): a used support invitation of B's, made by B's owner (connect and revoke are the scoped routes).
  await fx('supportInvitation', 'supportInvitation', () => prisma.supportInvitation.create({ data: { tenantId: T, customerId: B.id, createdById: ownerB.id, tokenHash: sha(hex(16)), status: 'USED', usedAt: new Date(now), rustdeskId: '987654321', contactName: `${MARK} invitee`, createdAt: new Date(now), expiresAt: inHour } }));
  // 0.273 (§276): Agit8or Connect connections are Platform Admin routes (PlatformAdminGuard); the K1 routes that also
  // declare `owner` (connections/:id/grant, connections/:id/quick-connect) are asked with a connection of B's operator
  // tenant, and every principal of A is refused before anything else. K3's customer routes declare `platform` only.
  // 0.274 (§277): K4's alerts routes declare `platform` only (PlatformAdminGuard and the operator tenant's connection).
  await fx('connectConn', 'connectConnection', () => prisma.connectConnection.create({ data: { id: randomUUID(), tenantId: T, name: `${MARK} hub`, role: 'initiator', flow: 'code', state: 'pending_pairing' } }));

  // ── Actions, scripts, automation, software, patching ──
  await fx('action', 'actionJob', () => prisma.actionJob.create({ data: { id: hex(16), customerId: B.id, endpointId: Z.id, actionId: 'windows.service.control', actionVersion: 1, params: {}, reason: `${MARK} action`, origin: 'portal', via: 'portal', requestedById: ownerB.id, risk: 'low', approvalsRequired: 1, customerSignoff: false, notBefore: new Date(now), notAfter: inHour, plan: {}, digest: sha(hex(8)), approvalUrl: 'https://signer.example.com/x', targets: { create: [{ endpointId: Z.id }] } } }));
  // 0.214 (§209): a job naming no computer, which every caller could read before the job's own customer was checked.
  await fx('actionBare', 'actionJob', () => prisma.actionJob.create({ data: { id: hex(16), customerId: B.id, endpointId: Z.id, actionId: 'windows.service.control', actionVersion: 1, params: {}, reason: `${MARK} bare action`, origin: 'portal', via: 'portal', requestedById: ownerB.id, risk: 'low', approvalsRequired: 1, customerSignoff: false, notBefore: new Date(now), notAfter: inHour, plan: {}, digest: sha(hex(8)), approvalUrl: 'https://signer.example.com/x' } }));
  const script = await fx('script', 'script', () => prisma.script.create({ data: { scope: 'BUSINESS', tenantId: T, customerId: B.id, name: `${MARK} script`, createdById: ownerB.id } }));
  if (script) {
    const content = `Write-Output '${MARK}'`;
    await fx('scriptVersion', 'scriptVersion', async () => {
      const v = await prisma.scriptVersion.create({ data: { scriptId: script.id, version: 1, description: `${MARK}`, language: 'powershell', targetOs: 'windows', risk: 'low', parameters: [], content, contentBytes: Buffer.byteLength(content), contentSha256: sha(content), definitionSha256: sha(`def-${content}`), authorId: ownerB.id, contributorIds: [ownerB.id] } });
      return v;
    });
    await fx('scriptFlag', 'scriptFlag', () => prisma.scriptFlag.create({ data: { scriptId: script.id, flaggedById: ownerB.id, reason: `${MARK} flag` } }));
  }
  await fx('automation', 'automationPolicy', () => prisma.automationPolicy.create({ data: { id: hex(16), customerId: B.id, name: `${MARK} schedule`, taskKind: 'script', document: { businessId: B.id, businessName: B.name, rings: [[{ endpointId: Z.id, hostname: Z.name }]], expiry: 'never', task: { kind: 'restart', rule: 'if_required' }, offline: { mode: 'run_when_online' }, recurrence: { days: ['sun'], start: '02:00', end: '04:00', timezone: 'UTC' }, targets: { kind: 'computers', computers: [{ endpointId: Z.id }] } }, digest: sha(hex(8)), approvalUrl: 'https://signer.example.com/x', createdById: ownerB.id } }));
  await fx('catalog', 'softwareCatalogEntry', () => prisma.softwareCatalogEntry.create({ data: { scope: 'BUSINESS', customerId: B.id, tenantId: T, packageId: `Rsb.Pkg${sfx}`, name: `${MARK} package`, version: '1.0.0', installerSha256: sha('x'), hashSource: 'ADMIN_PASTED', detection: {}, createdById: ownerB.id, updatedById: ownerB.id } }));
  await fx('softwareDeployment', 'softwareDeployment', () => prisma.softwareDeployment.create({ data: { customerId: B.id, tenantId: T, entryId: F.catalog ?? undefined, entryRevision: 1, operation: 'install', params: {}, display: {}, name: `${MARK} deployment`, rings: [{ endpointIds: [Z.id] }], createdById: ownerB.id } }));
  await fx('patchDeployment', 'patchDeployment', () => prisma.patchDeployment.create({ data: { customerId: B.id, tenantId: T, name: `${MARK} patches`, updates: [], rings: [{ endpointIds: [Z.id] }], createdById: ownerB.id } }));
  // 0.214 (§209): the same three record types naming no computer; their scope loop used to pass vacuously.
  await fx('softwareDeploymentBare', 'softwareDeployment', () => prisma.softwareDeployment.create({ data: { customerId: B.id, tenantId: T, entryId: F.catalog ?? undefined, entryRevision: 1, operation: 'install', params: {}, display: {}, name: `${MARK} bare deployment`, rings: [], createdById: ownerB.id } }));
  await fx('patchDeploymentBare', 'patchDeployment', () => prisma.patchDeployment.create({ data: { customerId: B.id, tenantId: T, name: `${MARK} bare patches`, updates: [], rings: [], createdById: ownerB.id } }));
  // 0.259–0.261: B's Linux maintenance policy and assignment, package transaction, Linux ring deployment and reboot record.
  await fx('linuxPolicy', 'linuxMaintenancePolicy', () => prisma.linuxMaintenancePolicy.create({ data: { tenantId: T, customerId: B.id, name: `${MARK} linux policy`, schedule: LINUX_SCHEDULE, createdById: ownerB.id, updatedById: ownerB.id } }));
  await fx('linuxAssignment', 'linuxMaintenanceAssignment', () => prisma.linuxMaintenanceAssignment.create({ data: { tenantId: T, customerId: B.id, policyId: F.linuxPolicy, targetKind: 'endpoint', targetId: Z.id, mode: 'assign', createdById: ownerB.id } }));
  await fx('linuxTxn', 'linuxPackageTxn', () => prisma.linuxPackageTxn.create({ data: { tenantId: T, customerId: B.id, endpointId: Z.id, jobId: `rsb-linux-txn-${sfx}`, kind: 'preview', status: 'succeeded', requestedById: ownerB.id, requestReason: REASON, packages: [] } }));
  await fx('linuxDeployment', 'patchDeployment', () => prisma.patchDeployment.create({ data: { customerId: B.id, tenantId: T, name: `${MARK} linux ring`, updates: [], rings: [{ endpointIds: [Z.id] }], staging: 'none', windowHours: 8, reboot: 'never', createdById: ownerB.id, platform: 'linux',
    linux: { schema: 'rem0te-linux-rings/1', kinds: [{ kind: 'production', name: null }], siteConcurrency: 1, redundancyGroups: [], requireHealthCheck: false, ringsOpenedAt: [new Date().toISOString()] } } }));
  await fx('linuxReboot', 'linuxReboot', () => prisma.linuxReboot.create({ data: { tenantId: T, customerId: B.id, endpointId: Z.id, basis: 'authorized', trigger: 'person', state: 'failed', requestedById: ownerB.id, graceMinutes: 5 } }));
  // 0.264: B's third-party deferral; the customer-wide update names B and its computer.
  await fx('thirdPartyDeferral', 'thirdPartyDeferral', () => prisma.thirdPartyDeferral.create({ data: { tenantId: T, customerId: B.id, endpointId: Z.id, curatedId: 'google-chrome', until: new Date(Date.now() + 86_400_000), reason: REASON, createdById: ownerB.id } }));
  BODY['POST /api/v1/software/third-party/:curatedId/update'] = { businessId: B.id, endpointIds: [Z.id], version: '1.0.0', reason: REASON };
  // 0.269: B's application-control rule (a hash rule; DELETE /security/application-control/rules/:ruleId).
  await fx('appControlRule', 'appControlRule', () => prisma.appControlRule.create({ data: { tenantId: T, customerId: B.id, kind: 'hash', collection: 'Exe', action: 'Deny', row: { kind: 'hash', collection: 'Exe', action: 'Deny', who: 'everyone', name: 'route scope', hash: 'b'.repeat(64), fileName: 'x.exe', fileLength: 1 }, contentKey: sha(`route-scope-acr-${sfx}`), createdById: ownerB.id } }));
  // 0.266: B's remediation rule (awaiting approval, dry run) and one dry-run attempt on B's alert.
  const ruleId = sha(`rsb-rule-${sfx}`).slice(0, 32);
  const ruleDoc = { schema: 'rem0te-remediation-rule/1', ruleId, name: `${MARK} remediation`, businessId: B.id, businessName: 'B', trigger: { monitorKey: null, kinds: ['CPU'], minSeverity: 'WARNING' },
    scope: { kind: 'business' }, workstationsOnly: false, task: { kind: 'spooler_start', params: { service: 'Spooler' } },
    limits: { cooldownMinutes: 60, maxAttemptsPerAlert: 2, maxPerHour: 4, maxPerDevicePerDay: 3 }, verifyMinutes: 10,
    createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 30 * 86_400_000).toISOString(), createdBy: { userId: ownerB.id, name: 'B owner' }, reason: REASON };
  await fx('remediationRule', 'autoRemediationRule', () => prisma.autoRemediationRule.create({ data: { id: ruleId, tenantId: T, customerId: B.id, name: ruleDoc.name, taskKind: 'spooler_start', monitorKey: null,
    document: ruleDoc, digest: sha(JSON.stringify(ruleDoc)), approvalUrl: 'https://signer.example.test/remediation', expiresAt: new Date(ruleDoc.expiresAt), createdById: ownerB.id } }));
  if (F.alert && F.remediationRule) await fx('remediationAttempt', 'autoRemediationAttempt', () => prisma.autoRemediationAttempt.create({ data: { ruleId: F.remediationRule, customerId: B.id, endpointId: Z.id, alertId: F.alert, attempt: 0, state: 'dry_run', code: 'DRY_RUN', message: REASON } }));
  // 0.275: B's Proxmox VE cluster with Z as its node, a container on it, a finished rollout and a container request.
  await fx('pveCluster', 'pveCluster', () => prisma.pveCluster.create({ data: { tenantId: T, customerId: B.id, key: `cluster:rsb${sfx}`, name: `${MARK} cluster`, standalone: false, discovery: {}, discoveredAt: new Date(now - 3_600_000), sourceEndpointId: Z.id } }));
  await fx('pveNode', 'pveNode', () => prisma.pveNode.create({ data: { tenantId: T, customerId: B.id, clusterId: F.pveCluster, name: 'n1', endpointId: Z.id, discoveredAt: new Date(now - 3_600_000) } }));
  await fx('pveGuest', 'pveGuest', () => prisma.pveGuest.create({ data: { tenantId: T, customerId: B.id, clusterId: F.pveCluster, kind: 'lxc', vmid: 200, node: 'n1', name: `${MARK} ct`, status: 'running', lastSeenAt: new Date(now - 3_600_000), fingerprint: 'a'.repeat(64) } }));
  await fx('pveRollout', 'pveRollout', () => prisma.pveRollout.create({ data: { tenantId: T, customerId: B.id, clusterId: F.pveCluster, state: 'halted', policy: { schema: 'rem0te-pve-rollout/1', order: ['n1'] }, step: 'enter', haltCode: 'CEPH_NOT_HEALTHY', haltReason: `${MARK} halted`, requestedById: ownerB.id, reason: REASON } }));
  await fx('pveCtTxn', 'pveCtTxn', () => prisma.pveCtTxn.create({ data: { tenantId: T, customerId: B.id, guestId: F.pveGuest, endpointId: Z.id, containerId: '200', fingerprint: 'a'.repeat(64), kind: 'preview', status: 'succeeded', jobId: `rsb-pve-${sfx}`, requestedById: ownerB.id, reason: REASON, completedAt: new Date(now - 60_000) } }));
  await fx('patchPolicyBare', 'patchPolicy', () => prisma.patchPolicy.create({ data: { id: hex(16), customerId: B.id, tenantId: T, name: `${MARK} bare policy`, document: { businessId: B.id, businessName: B.name, rings: [], expiry: 'never' }, digest: sha(hex(8)), approvalUrl: 'https://signer.example.com/x', createdById: ownerB.id } }));
  await fx('patchPolicy', 'patchPolicy', () => prisma.patchPolicy.create({ data: { id: hex(16), customerId: B.id, tenantId: T, name: `${MARK} policy`, document: { businessId: B.id, businessName: B.name, rings: [[{ endpointId: Z.id, hostname: Z.name }]], expiry: 'never', window: { days: ['sun'], start: '02:00', end: '04:00', timezone: 'UTC' } }, digest: sha(hex(8)), approvalUrl: 'https://signer.example.com/x', createdById: ownerB.id } }));
  await fx('series', 'patchPolicySeries', () => prisma.patchPolicySeries.create({ data: { customerId: B.id, tenantId: T, scope: 'assigned', name: `${MARK} series`, settings: {}, createdById: ownerB.id } }));
  await fx('blackout', 'patchBlackout', () => prisma.patchBlackout.create({ data: { customerId: B.id, tenantId: T, name: `${MARK} blackout`, startsAt: new Date(now), endsAt: inWeek, createdById: ownerB.id } }));
  await fx('kbHold', 'patchKbHold', () => prisma.patchKbHold.create({ data: { tenantId: T, customerId: B.id, scope: 'customer', kb: 'KB5000001', reason: `${MARK} hold`, expiresAt: inWeek, createdById: ownerB.id } }));
  await fx('restartWindow', 'restartWindowSetting', () => prisma.restartWindowSetting.create({ data: { customerId: B.id, tenantId: T, scope: 'computer', endpointId: Z.id, mode: 'off', updatedById: ownerB.id } }));

  // ── Security ──
  const pol = await fx('securityPolicy', 'securityPolicy', () => prisma.securityPolicy.create({ data: { id: `rspol_${sfx}`, tenantId: T, customerId: B.id, name: `${MARK} security policy`, createdById: ownerB.id } }));
  if (pol) {
    await fx('policyRevision', 'securityPolicyRevision', () => prisma.securityPolicyRevision.create({ data: { id: `rsrev_${sfx}`, policyId: pol.id, number: 1, document: {}, digest: sha('rev'), reason: `${MARK}`, createdById: ownerB.id } }));
    await fx('policyAssignment', 'securityPolicyAssignment', () => prisma.securityPolicyAssignment.create({ data: { id: `rsasg_${sfx}`, policyId: pol.id, tenantId: T, scopeKind: 'customer', customerId: B.id, startedAt: new Date(now), createdById: ownerB.id } }));
    await fx('rollout', 'securityPolicyRollout', () => prisma.securityPolicyRollout.create({ data: { id: `rsrol_${sfx}`, policyId: pol.id, tenantId: T, customerId: B.id, proposedAt: new Date(now), kind: 'revision', change: {}, reason: `${MARK}`, baseRevision: 1, prediction: {}, needsApproval: true, state: 'pending_approval', proposedById: ownerB.id, expiresAt: new Date(now + 7 * 86_400_000) } }));
  }
  await fx('securityException', 'securityException', () => prisma.securityException.create({ data: { id: `rsexc_${sfx}`, tenantId: T, customerId: B.id, controlId: 'firewall.enabled', scopeKind: 'customer', fingerprint: sha(`exc-${sfx}`), reason: `${MARK} exception`, expiresAt: inWeek, createdById: ownerB.id } }));
  await fx('vulnException', 'vulnException', () => prisma.vulnException.create({ data: { id: `rsvex_${sfx}`, tenantId: T, customerId: B.id, cveId: 'CVE-2024-0001', source: 'windows_update', scopeKind: 'customer', fingerprint: sha(`vex-${sfx}`), kevAtGrant: 'not_listed', kevAcknowledged: false, reason: `${MARK} vuln exception`, expiresAt: inWeek, createdById: ownerB.id } }));
  await fx('remediation', 'securityRemediationRequest', () => prisma.securityRemediationRequest.create({ data: { id: hex(16), tenantId: T, customerId: B.id, endpointId: Z.id, findingId: `rsfind${sfx}`, controlId: 'firewall.enabled', apiKeyId: `k${sfx}` } }));
  const hook = await fx('webhook', 'securityWebhook', () => prisma.securityWebhook.create({ data: { id: `rswh_${sfx}`, tenantId: T, customerId: B.id, host: 'hooks.example.com', url: `https://hooks.example.com/${MARK}`, events: ['finding.status_changed'], enabled: false, secretEnc: `${hex(12)}:${hex(16)}:${hex(16)}`, createdById: ownerB.id } }));
  if (hook) await fx('delivery', 'securityWebhookDelivery', () => prisma.securityWebhookDelivery.create({ data: { id: `rsdel_${sfx}`, webhookId: hook.id, tenantId: T, customerId: B.id, type: 'finding.status_changed', sequence: 1, sourceKey: `finding:rsb${sfx}xx`, body: `{"m":"${MARK}"}` } }));
  await fx('remotePolicy', 'remoteAccessPolicy', () => prisma.remoteAccessPolicy.create({ data: { scope: 'business', tenantId: T, customerId: B.id, passwordFallback: 'allowed', rotateAfterUseHours: 0 } }));

  // ── Reports, people, peers, MDM, backups, MSA ──
  await fx('savedFilter', 'savedReportFilter', () => prisma.savedReportFilter.create({ data: { tenantId: T, customerId: B.id, ownerId: ownerB.id, scope: 'business', report: 'patch-compliance', name: `${MARK} filter` } }));
  if (F.recipient) await fx('reportSchedule', 'reportSchedule', () => prisma.reportSchedule.create({ data: { tenantId: T, customerId: B.id, report: 'patch-compliance', frequency: 'weekly', dayOfWeek: 1, time: '08:00', timeZone: 'UTC', format: 'csv', ownerId: ownerB.id, recipientIds: [F.recipient], params: { mark: MARK } } }));
  await fx('offboarding', 'offboardingCase', () => prisma.offboardingCase.create({ data: { tenantId: T, customerId: B.id, subjectUserId: userB.id, startedById: ownerB.id, steps: [] } }));
  await fx('assignmentB', 'technicianAssignment', () => prisma.technicianAssignment.create({ data: { tenantId: T, customerId: B.id, userId: ownerB.id, capabilities: ['computers:view'], endpointIds: [Z.id] } }));
  await fx('techGroup', 'technicianGroup', () => prisma.technicianGroup.create({ data: { tenantId: T, name: `${MARK} technicians` } }));
  await fx('temporary', 'temporaryAccessRequest', () => prisma.temporaryAccessRequest.create({ data: { userId: userB.id, customerId: B.id, endpointId: Z.id, mode: 'view', reason: `${MARK} temporary`, durationMinutes: 30 } }));
  await fx('trustChange', 'trustChangeRequest', () => prisma.trustChangeRequest.create({ data: { kind: 'device.trust', target: Z.id, before: {}, after: {}, payload: {}, requestedById: ownerB.id } }));
  await fx('maintenance', 'maintenanceException', () => prisma.maintenanceException.create({ data: { identity: `user:${ownerB.id}`, reason: `${MARK} maintenance`, requestedById: ownerB.id, expiresAt: inHour, endpointIds: [Z.id] } }));
  await fx('launch', 'integrationRequest', () => prisma.integrationRequest.create({ data: { peerId: 'clientst0r', kind: 'launch', requestId: hex(8), idempotencyKey: hex(8), payloadSha256: sha(hex(8)), tenantId: T, customerId: B.id, actorUserId: ownerB.id, externalOrgId: 'org', externalTechnicianId: 'tech', endpointId: Z.id, ticketId: 't1', ticketRef: `${MARK}-T`, state: 'issued', expiresAt: new Date(now + 10 * 60_000) } }));
  const conn = await fx('mdmConnector', 'mdmConnector', () => prisma.mdmConnector.create({ data: { tenantId: T, customerId: B.id, provider: 'standin', externalTenantId: `rsb-${sfx}` } }));
  if (conn) await fx('mobile', 'mobileDevice', () => prisma.mobileDevice.create({ data: { tenantId: T, customerId: B.id, connectorId: conn.id, provider: 'standin', providerDeviceId: `rsb-${sfx}`, platform: 'ios', ownership: 'corporate', managementScope: 'device', enrollmentState: 'enrolled', complianceState: 'unknown', name: `${MARK} phone` } }));
  // 0.282 (§289): an ambiguous match of Z, pending review, between B's phone and another B device id.
  if (F.mobile) await fx('mdmLink', 'endpointMdmLink', () => prisma.endpointMdmLink.create({ data: { tenantId: T, customerId: B.id, endpointId: Z.id, match: 'ambiguous', reason: 'several_devices', review: 'pending', serial: 'RSB12345', candidates: [{ id: F.mobile, label: `${MARK} phone (ios)` }], candidateKey: `${F.mobile}|` } }));
  const bconn = await fx('backupConnection', 'backupConnection', () => prisma.backupConnection.create({ data: { customerId: B.id, kind: 'standin', transport: 'pull', createdById: ownerB.id } }));
  if (bconn) await fx('backupAsset', 'backupProtectedAsset', () => prisma.backupProtectedAsset.create({ data: { customerId: B.id, connectionId: bconn.id, externalId: `rsb-${sfx}`, name: `${MARK} asset`, assetType: 'computer' } }));
  const key = await fx('msaKey', null, async () => { const ex = await prisma.msaGrantKey.findFirst({ where: { retiredAt: null } }); if (ex) return ex; const k = await prisma.msaGrantKey.create({ data: { keyId: hex(8), publicKey: `${randomBytes(32).toString('base64')}`, privateKeyEnc: `${hex(12)}:${hex(16)}:${hex(32)}` } }); created.msaKey = k.keyId; return k; }, 'keyId');
  if (key) await fx('msaGrant', 'msaGrant', () => prisma.msaGrant.create({ data: { id: hex(16), endpointId: Z.id, businessId: B.id, technicianId: ownerB.id, keyId: key.keyId, mode: 'view', permissions: { clipboard: false, files: false, audio: false, tunnel: false, restart: false }, consent: 'required', notBefore: new Date(now), notAfter: new Date(now + 4 * 60_000), maxMinutes: 30, idleMinutes: 10, envelopeEnc: `${hex(12)}:${hex(16)}:${hex(8)}`, passwordEnc: `${hex(12)}:${hex(16)}:${hex(8)}`, source: 'connect', launchMode: 'view_only' } }));
  await fx('cutover', 'msaCutoverRun', () => prisma.msaCutoverRun.create({ data: { scope: 'business', businessId: B.id, canaryEndpointId: Z.id, createdById: ownerB.id } }));
  await fx('recommendation', 'alertRuleRecommendation', () => prisma.alertRuleRecommendation.create({ data: { tenantId: T, customerId: B.id, ruleKey: `rs-${sfx}`, facts: { kind: 'CPU_HIGH', monitorSeverity: 'WARNING', monitorName: `${MARK} monitor`, level: null, eventId: null }, reporters: [], reasons: {}, endpointIds: [Z.id] } }));
  await fx('qualityRule', 'alertQualityRule', () => prisma.alertQualityRule.create({ data: { tenantId: T, customerId: B.id, scopeKind: 'business', scopeKey: `b:${B.id}`, name: `${MARK} quality rule`, description: 'x', justification: 'route scope e2e', ruleKey: 'rs', match: {}, matchKey: hex(16), behaviour: {}, behaviourKind: 'suppress', temporary: false, reviewAt: inWeek, risk: 'normal', riskReasons: [], createdById: ownerB.id } }));

  // 0.262 (§265): a session recording of B's computer, with one segment row (no file: the routes asked never read one).
  await fx('sessionRecording', 'sessionRecording', () => prisma.sessionRecording.create({ data: {
    tenantId: T, customerId: B.id, endpointId: Z.id, mode: 'all', attended: false, attribution: 'none', deviceKey: Buffer.alloc(32, 7).toString('base64'),
    startStatementSha256: hex(32), startStatement: '{}', startedAt: new Date(now - 60_000), lastSha256: hex(32), fps: 1, retentionDays: 90,
    expiresAt: new Date(now + 90 * 86_400_000), state: 'INCOMPLETE', incompleteReason: 'no_end', segmentCount: 1, frameCount: 1, bytes: 100,
    segments: { create: [{ seq: 0, sha256: hex(32), prevSha256: hex(32), bytes: 100, frames: 1, startMs: 0, endMs: 0, statement: '{}' }] },
  } }));
  for (const e of fixtureErrors) console.log(`  \x1b[33m!\x1b[0m fixture ${e}`);

  // ── Filling a route's parameters ─────────────────────────────────────────
  // `:id` by the path before it (other parameters in it written as *), the rest by name, or by `<first segment>:<name>`.
  const BY_PREFIX = {
    'actions': 'action', 'apikeys': 'apiKey', 'automation/schedules': 'automation', 'backups/assets': 'backupAsset',
    'businesses/*/sites': 'site', 'customers/*/sites': 'site', 'businesses': 'B', 'customers': 'B',
    'containment/pauses': 'pause', 'device-groups': 'group', 'device-views': 'view', 'email/recipients': 'recipient',
    'endpoints': 'Z', 'enrollment/tokens': 'token', 'integration-launches': 'launch', 'launcher/token': 'launcher',
    'me/navigation/favorites': 'favorite', 'mobile-devices': 'mobile', 'monitoring/alerts': 'alert', 'monitoring/endpoints': 'Z',
    'monitoring/quality/recommendations': 'recommendation', 'monitoring/quality/rules': 'qualityRule', 'monitoring/rules': 'monitorRule',
    'monitoring/suppressions': 'suppression', 'network-monitors': 'networkMonitor', 'notes': 'note', 'offboarding': 'offboarding', 'patching/blackouts': 'blackout',
    'patching/deployments': 'patchDeployment', 'patching/kb-holds': 'kbHold', 'patching/policies': 'patchPolicy', 'patching/series': 'series',
    'policy-reviews/*': 'patchPolicy', 'quick-connect/sessions': 'assist', 'remote-access/policy': 'remotePolicy', 'reports/saved-filters': 'savedFilter',
    'reports/schedules': 'reportSchedule', 'scripts': 'script', 'security-controls/maintenance-exceptions': 'maintenance',
    'security-controls/pauses': 'pause', 'security-controls/temporary-access': 'temporary', 'security-controls/trust-changes': 'trustChange',
    'security/exceptions': 'securityException', 'security/policies': 'securityPolicy', 'security/policy-rollouts': 'rollout',
    'security/remediation-requests': 'remediation', 'security/vulnerability-exceptions': 'vulnException', 'security/webhooks': 'webhook',
    'sessions': 'supportSession', 'session-recordings': 'sessionRecording', 'sites': 'site', 'software/catalog': 'catalog', 'software/deployments': 'softwareDeployment',
    'support-requests': 'supportRequest', 'support-invitations': 'supportInvitation', 'technicians/approvals': 'assignmentB', 'technicians/assignments': 'assignmentB',
    'technicians/groups': 'techGroup',
    'linux-maintenance/policies': 'linuxPolicy', 'linux-maintenance/assignments': 'linuxAssignment',
    'linux-packages/transactions': 'linuxTxn', 'linux-updates/deployments': 'linuxDeployment', 'linux-updates/reboots': 'linuxReboot',
    'software/third-party/deferrals': 'thirdPartyDeferral', 'automation/remediation-rules': 'remediationRule',
    'admin/connect/connections': 'connectConn',
    'proxmox/clusters': 'pveCluster', 'proxmox/rollouts': 'pveRollout', 'proxmox/guests': 'pveGuest', 'proxmox/ct-txns': 'pveCtTxn',
    // 0.283 (§290).
    'device-duplicates': 'dupSuggestion',
    // 0.285 (§292).
    'inventory/snapshots': 'invSnapshot',
    // 0.319 (§331): an installation-health exception of business B.
    'security/compliance/installation-health/exceptions': 'ihException',
  };
  const BY_NAME = {
    businessId: 'B', customerId: 'B', endpointId: 'Z', userId: 'userB', alertId: 'alert', groupId: 'group', siteId: 'site', versionId: 'scriptVersion',
    grantId: 'msaGrant', runId: 'cutover', cid: 'conversation', tid: 'transfer', sid: 'terminal', commandId: 'command', aliasId: 'alias',
    'security:ruleId': 'appControlRule', linkId: 'ticketLink', flagId: 'scriptFlag', assignmentId: 'policyAssignment', deliveryId: 'delivery', tag: 'tag',
    'endpoints:aid': 'chatAttachment', 'support-requests:aid': 'srAttachment', 'endpoints:runId': 'diagRun',
    'endpoints:noteId': 'handoffNoteZ', 'monitoring:noteId': 'handoffNoteAlert',
    matchId: 'mdmLink',
  };
  const LITERAL = { curatedId: 'google-chrome', seq: '0', key: 'process_list', version: '1', number: '1', ring: '0', step: 'site', kind: 'patch_policy', entryId: 'Rsb.Pkg', operation: 'install', cve: 'CVE-2024-0001' };
  F.tag = `rsb${sfx}`;
  F.Z = Z.id; F.B = B.id;
  /** Fill a path; returns { url, missing } with the parameter names no fixture filled. */
  function fill(path) {
    const rel = path.replace(/^\/api\/v1\//, '');
    const segs = rel.split('/');
    const first = segs[0];
    const missing = [];
    const out = segs.map((s, i) => {
      if (!s.startsWith(':')) return s;
      const name = s.slice(1);
      let ref;
      if (name === 'id') ref = BY_PREFIX[segs.slice(0, i).map((x) => (x.startsWith(':') ? '*' : x)).join('/')];
      else ref = BY_NAME[`${first}:${name}`] ?? BY_NAME[name];
      if (ref) { if (F[ref] === undefined) { missing.push(`${name} (fixture ${ref} not built)`); return s; } return encodeURIComponent(F[ref]); }
      if (LITERAL[name] !== undefined) return LITERAL[name];
      missing.push(name);
      return s;
    });
    return { url: `/api/v1/${out.join('/')}`, missing };
  }

  api = spawn(process.execPath, [join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const S = { ownerA: await login(ownerA.email), userA: await login(userA.email), tech: await login(tech.email), ownerB: await login(ownerB.email) };

  section('The inventory is covered: every scoped parameterised route is asked or listed with its reason');
  const plan = [];
  const unfilled = [];
  for (const r of SCOPED) {
    const k = routeKey(r);
    if (UNASKED[k]) continue;
    const filled = r.paths.map(fill);
    const miss = filled.flatMap((f) => f.missing);
    if (miss.length) { unfilled.push(`${k} (${[...new Set(miss)].join(', ')})`); continue; }
    plan.push({ r, k, urls: filled.map((f) => f.url + (QUERY[k] ?? '')) });
  }
  check(unfilled.length === 0, `every scoped route's parameters are filled from fixtures or the route is in UNASKED (${unfilled.length} not)`, unfilled.join('\n      '));
  const stale = Object.keys(UNASKED).filter((k) => !SCOPED.some((r) => routeKey(r) === k));
  check(stale.length === 0, 'every UNASKED entry names a scoped parameterised route of the inventory', stale.join(', '));
  for (const k of [...Object.keys(BODY), ...Object.keys(NO_POSITIVE), ...Object.keys(FILTERED_LIST), ...Object.keys(QUERY)]) {
    if (!SCOPED.some((r) => routeKey(r) === k)) check(false, `table entry ${k} names a scoped route`, 'stale entry');
  }
  check(Object.values(UNASKED).every((v) => typeof v === 'string' && v.length > 20), 'every UNASKED entry gives a reason');

  section(`Positive controls: B's own Business Owner reaches B's records on the scoped GET routes`);
  const posMiss = [];
  let posOk = 0;
  for (const { r, k, urls } of plan) {
    if (r.method !== 'GET') continue;
    const x = await call('GET', urls[0], { s: S.ownerB });
    if (x.status >= 200 && x.status < 400) posOk++;
    else if (!NO_POSITIVE[k]) posMiss.push(`${k} → ${msg(x).slice(0, 160)}`);
  }
  const getCount = plan.filter((p) => p.r.method === 'GET').length;
  console.log(`  ${posOk} of ${getCount} scoped GET routes reached with 2xx by B's owner; ${Object.keys(NO_POSITIVE).length} listed in NO_POSITIVE with their reason`);
  check(posMiss.length === 0, `${posOk} of ${getCount} scoped GET routes answer B's owner with B's record; the rest are in NO_POSITIVE with their reason`, posMiss.join('\n      '));

  // Read after the positive controls (a GET may stamp a read time), before the refusals.
  const before = await snapshot();
  section('A\'s Business Owner, Business User and one-computer technician ask for B\'s record on every route');
  const codes = {};
  const outcomes = [];
  for (const who of ['ownerA', 'userA', 'tech']) {
    let ok = 0;
    for (const { r, k, urls } of plan) {
      for (const url of urls) {
        const x = await call(r.method, url, { s: S[who], body: BODY[k] ?? (r.method === 'GET' || r.method === 'DELETE' ? undefined : {}) });
        const leak = x.text.includes(MARK) || SECRETS.some((s) => x.text.includes(s));
        let good;
        if (FILTERED_LIST[k]) good = x.status < 500 && !leak;
        else good = (x.status === 404 || x.status === 403) && !leak;
        const code = x.status === 403 ? `403 ${x.body?.code ?? (String(x.body?.message ?? '').slice(0, 40) || '')}` : String(x.status);
        codes[code] = (codes[code] ?? 0) + 1;
        outcomes.push({ who, k, status: x.status });
        if (good) { ok++; pass++; } else {
          check(false, `${who}: ${r.method} ${url.replace(/[a-z0-9_]{20,}/g, ':x')}`, `${leak ? 'B\'s DATA IN THE RESPONSE; ' : ''}${msg(x)}`);
        }
      }
    }
    console.log(`  ${who}: ${ok} of ${plan.reduce((n, p) => n + p.urls.length, 0)} requests refused (404 or 403) with nothing of B's in the answer`);
  }
  console.log(`  answers: ${Object.entries(codes).sort((a, b) => b[1] - a[1]).map(([c, n]) => `${c}×${n}`).join(', ')}`);

  section('Records of B that name no computer (the 0.214 fix): refused by their own customer, not passed by an empty loop');
  for (const [label, ref, path] of [['action job', 'actionBare', '/api/v1/actions/'], ['patch deployment', 'patchDeploymentBare', '/api/v1/patching/deployments/'], ['software deployment', 'softwareDeploymentBare', '/api/v1/software/deployments/'], ['patch policy', 'patchPolicyBare', '/api/v1/patching/policies/']]) {
    if (!F[ref]) { check(false, `fixture ${ref} built`, 'not built'); continue; }
    for (const who of ['ownerA', 'userA', 'tech']) {
      const x = await call('GET', path + F[ref], { s: S[who] });
      check(x.status === 404 && !x.text.includes(MARK), `${who}: B's ${label} naming no computer → 404`, msg(x));
    }
    const own = await call('GET', path + F[ref], { s: S.ownerB });
    check(own.status !== 404 && own.status !== 403, `ownerB: B's own ${label} naming no computer is not refused by scope (${own.status})`, msg(own));
  }

  section('Nothing of B\'s changed');
  const after = await snapshot();
  const changed = Object.keys(before).filter((k) => before[k] !== after[k]);
  check(changed.length === 0, `${Object.keys(before).length} B records read back unchanged after ${outcomes.length} refused requests`, changed.map((c) => `${c}: ${before[c].slice(0, 200)} → ${after[c].slice(0, 200)}`).join('\n      '));
  const counts = await childCounts(B.id, Z.id);
  check(J(counts) === before.__counts, 'no row was added to or removed from B or Z', Object.entries(counts).filter(([k, v]) => J(v) !== J(JSON.parse(before.__counts)[k])).map(([k, v]) => `${k}: ${J(JSON.parse(before.__counts)[k]).slice(0, 300)} → ${J(v).slice(0, 300)}`).join('; '));

  section('Coverage');
  const asked = plan.length;
  console.log(`  parameterised session routes in the inventory: ${PARAMETERISED.length}`);
  console.log(`  declared scoped (endpoint, customer, user, filtered, owner): ${SCOPED.length}`);
  console.log(`  asked: ${asked} (${plan.reduce((n, p) => n + p.urls.length, 0)} paths × 3 principals = ${outcomes.length} requests)`);
  console.log(`  listed with a reason, not asked: ${Object.keys(UNASKED).length}`);
  console.log(`  not scoped by declaration (platform, own-account, credential, peer, none only): ${PARAMETERISED.length - SCOPED.length}`);
  check(asked + Object.keys(UNASKED).length === SCOPED.length, `asked ${asked} + listed ${Object.keys(UNASKED).length} = the inventory's ${SCOPED.length} scoped parameterised routes`);
  check(!api.log.includes(Z.password) && !api.log.includes(PW), 'the API printed no password');
  if (/\b5\d\d\b/.test(J(codes)) || posMiss.some((m) => / 5\d\d /.test(m))) console.log(`  the API's errors:\n${api.log.split('\n').filter((l) => /Error|ERROR| {4}at /.test(l)).slice(-40).join('\n')}`);
}

async function snapshot() {
  const out = {};
  for (const [model, idField, id, name] of tracked) {
    const row = await prisma[model].findUnique({ where: { [idField]: id } });
    out[`${name} (${model})`] = J(row);
  }
  out.__counts = J(await childCounts(created.businesses[1], created.endpoints[1]));
  return out;
}
async function childCounts(b, z) {
  const q = async (fn) => { try { return await fn(); } catch { return -1; } };
  return {
    sites: await q(() => prisma.site.count({ where: { customerId: b } })),
    memberships: await q(() => prisma.membership.count({ where: { customerId: b } })),
    tags: await q(() => prisma.endpointTag.count({ where: { endpointId: z } })),
    aliases: await q(() => prisma.endpointAlias.count({ where: { endpointId: z } })),
    notes: await q(() => prisma.note.count({ where: { endpointId: z } })),
    noteComments: await q(() => prisma.noteComment.count({ where: { note: { endpointId: z } } })),
    // 0.278 (§285): handoff notes on Z and on B's alerts, their versions and mentions, and who is present on Z.
    handoffNotes: await q(() => prisma.handoffNote.count({ where: { customerId: b } })),
    handoffRevisions: await q(() => prisma.handoffNoteRevision.count({ where: { note: { customerId: b } } })),
    handoffMentions: await q(() => prisma.handoffMention.count({ where: { note: { customerId: b } } })),
    presence: await q(async () => J(await prisma.devicePresence.findMany({ where: { endpointId: z }, orderBy: { userId: 'asc' } }))),
    commands: await q(() => prisma.endpointCommand.count({ where: { endpointId: z } })),
    diagRuns: await q(() => prisma.diagnosticRun.count({ where: { endpointId: z } })),
    actions: await q(() => prisma.actionJob.count({ where: { customerId: b } })),
    transfers: await q(() => prisma.fileTransfer.count({ where: { endpointId: z } })),
    terminals: await q(() => prisma.terminalSession.count({ where: { endpointId: z } })),
    chats: await q(() => prisma.chatConversation.count({ where: { endpointId: z } })),
    chatMessages: await q(() => prisma.chatMessage.count({ where: { conversation: { endpointId: z } } })),
    ticketLinks: await q(() => prisma.ticketSubjectLink.count({ where: { endpointId: z } })),
    access: await q(() => prisma.computerAccess.count({ where: { endpointId: z } })),
    scripts: await q(() => prisma.script.count({ where: { customerId: b } })),
    scriptVersions: await q(() => prisma.scriptVersion.count({ where: { script: { customerId: b } } })),
    policies: await q(() => prisma.securityPolicy.count({ where: { customerId: b } })),
    revisions: await q(() => prisma.securityPolicyRevision.count({ where: { policy: { customerId: b } } })),
    assignments: await q(() => prisma.securityPolicyAssignment.count({ where: { policy: { customerId: b } } })),
    webhookDeliveries: await q(() => prisma.securityWebhookDelivery.count({ where: { customerId: b } })),
    sessions: await q(() => prisma.supportSession.count({ where: { customerId: b } })),
    recordingAccesses: await q(() => prisma.sessionRecordingAccess.count({ where: { recording: { customerId: b } } })),
    recordingKeys: await q(() => prisma.sessionRecordingDeviceKey.count({ where: { endpointId: z } })),
    mdmCommands: await q(() => prisma.mdmCommand.count({ where: { customerId: b } })),
    // 0.282 (§289): Z's correlation rows and their audit, unchanged by every intruder.
    mdmLinks: await q(async () => J(await prisma.endpointMdmLink.findMany({ where: { customerId: b }, orderBy: { id: 'asc' } }))),
    rustdesk: await q(async () => J(await prisma.rustdeskNode.findUnique({ where: { endpointId: z } }))),
    restartWindows: await q(() => prisma.restartWindowSetting.count({ where: { customerId: b } })),
    clientUpdatePolicy: await q(() => prisma.clientUpdatePolicy.count({ where: { customerId: b } })),
    technicianAssignments: await q(() => prisma.technicianAssignment.count({ where: { customerId: b } })),
    msaGrants: await q(() => prisma.msaGrant.count({ where: { businessId: b } })),
  };
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.businesses;
    const del = async (label, fn) => { try { await fn(); } catch (e) { console.error(`cleanup ${label}:`, String(e.message).slice(-200)); } };
    await del('allowlist', () => prisma.scriptAllowlistEntry.deleteMany({ where: { scriptVersion: { script: { customerId: { in: ids } } } } }));
    await del('scripts', () => prisma.script.deleteMany({ where: { customerId: { in: ids } } }));
    await del('connect', () => prisma.connectConnection.deleteMany({ where: { name: { startsWith: MARK } } }));
    await del('msa grants', () => prisma.msaGrant.deleteMany({ where: { businessId: { in: ids } } }));
    if (created.msaKey) await del('msa key', () => prisma.msaGrantKey.deleteMany({ where: { keyId: created.msaKey } }));
    await del('msa runs', () => prisma.msaCutoverRun.deleteMany({ where: { businessId: { in: ids } } }));
    await del('file transfers', () => prisma.fileTransfer.deleteMany({ where: { endpointId: { in: created.endpoints } } }));
    await del('terminals', () => prisma.terminalSession.deleteMany({ where: { endpointId: { in: created.endpoints } } }));
    await del('session recordings', () => prisma.sessionRecording.deleteMany({ where: { customerId: { in: ids } } }));
    await del('alerts', () => prisma.monitorAlert.deleteMany({ where: { customerId: { in: ids } } }));
    await del('tokens', () => prisma.deviceClaimToken.deleteMany({ where: { customerId: { in: ids } } }));
    await del('api keys', () => prisma.apiKey.deleteMany({ where: { customerId: { in: ids } } }));
    await del('assignments', () => prisma.technicianAssignment.deleteMany({ where: { customerId: { in: ids } } }));
    await del('support sessions', () => prisma.supportSession.deleteMany({ where: { customerId: { in: ids } } }));
    await del('notes', () => prisma.note.deleteMany({ where: { endpointId: { in: created.endpoints } } }));
    await del('tech groups', () => prisma.technicianGroup.deleteMany({ where: { name: { contains: MARK } } }));
    await del('trust changes', () => prisma.trustChangeRequest.deleteMany({ where: { requestedById: { in: created.users } } }));
    await del('maintenance', () => prisma.maintenanceException.deleteMany({ where: { requestedById: { in: created.users } } }));
    await del('temporary', () => prisma.temporaryAccessRequest.deleteMany({ where: { customerId: { in: ids } } }));
    await del('launchers', () => prisma.launcherToken.deleteMany({ where: { userId: { in: created.users } } }));
    await del('nav', () => prisma.userNavItem.deleteMany({ where: { userId: { in: created.users } } }));
    await del('offboarding', () => prisma.offboardingCase.deleteMany({ where: { subjectUserId: { in: created.users } } }));
    await del('integration requests', () => prisma.integrationRequest.deleteMany({ where: { customerId: { in: ids } } }));
    await del('endpoints', () => prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } }));
    await del('sites', () => prisma.site.deleteMany({ where: { customerId: { in: ids } } }));
    await del('memberships', () => prisma.membership.deleteMany({ where: { customerId: { in: ids } } }));
    await del('customers', () => prisma.customer.deleteMany({ where: { id: { in: ids } } }));
    await del('audit actors', () => prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }));
    await del('users', () => prisma.user.deleteMany({ where: { id: { in: created.users } } }));
  } catch (e) { console.error('cleanup:', e.message); fail++; failures.push(`cleanup: ${e.message}`); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures.slice(0, 400)) console.log(`  - ${f}`); process.exit(1); }
    process.exit(0);
  });
