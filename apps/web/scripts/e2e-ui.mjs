#!/usr/bin/env node
/**
 * The console in a real browser, self-contained enough for CI (0.34).
 *
 * It needs no docs stack. It starts its own API from apps/api/dist on
 * UI_API_PORT (3502) against DATABASE_URL, copies the web standalone build
 * (building it first if there is none), points the COPY's baked-in API
 * rewrite at that API, serves it on UI_WEB_PORT (3501), seeds its own
 * fixtures and removes them afterwards.
 *
 * At desktop (1440 × 900) and phone width (375 × 812), in the light and dark
 * themes — set the way the app sets them, through localStorage.theme — it
 * covers: sign-in; the menu drawer (focus trap, Esc, closes on navigation,
 * accessible name) and the desktop sidebar; Devices list → a device → every
 * workspace tab; saving and reopening a view; bulk selection; the search
 * palette (Ctrl+K); Add Device through the step-up dialog, cancelled and then
 * confirmed; API keys create through step-up, cancelled and then confirmed;
 * the Reports pages; the System status cards; and (0.35, snapshotAutoUpdate)
 * a Processes tab that updates itself, without a reload, when a simulated
 * device completes a run — after Refresh, and on its periodic re-read. At 375 px no page may
 * scroll sideways: a wide table scrolls inside its own container.
 *
 * 0.241: support invitations (supportInvitationsUi): made on the Quick
 * Connect page through step-up, the person's signed-out page by its link,
 * the ID sent, the link refused on a second visit, and the list saying Used.
 *
 * 0.278: technician collaboration (collaborationUi): the presence bar, the
 * device's and an alert's handoff notes (mention, redaction, reply, edit
 * through the confirmation), a viewer offered no form; axe on each.
 *
 * 0.282: computer ↔ MDM device correlation (mdmCorrelationUi): the device
 * page's Entra and MDM identity card (a stale read labelled, an exact match
 * with its device), an ambiguous match confirmed through the confirmation,
 * and the Mobile devices page's "Devices to match" list dismissed through
 * its confirmation; axe on each.
 *
 * 0.244: the agent removed at the computer (agentRemovedUi): the list's
 * marker, the device page's notice, Archive device… through the console's
 * confirmation, and a view-only user offered nothing.
 *
 * 0.283: suggested duplicates (duplicatesUi): Devices → Possible duplicates
 * (a Platform Admin's Run a scan finds a re-imaged machine's pair inside one
 * business), the device page's "Possible duplicate of …" notice, Retire older
 * as replaced… through the console's confirmation (the older retired as
 * replaced and linked; the pages say Replaced by / Replaces), Not a duplicate
 * (dismissed for good), a view-only user offered neither; axe on each page
 * and dialog.
 *
 * 0.279: inventory state and billing exclusion (inventoryStateUi): the
 * device page's Inventory and Billing rows (StatusBadge words), the exclusion
 * dialog (computers:edit, audited), Archive asking why (the reason stored and
 * shown as Retired), the list's Inventory column and filters, the Settings
 * card, axe on each page and dialog; a view-only user is offered no edit.
 *
 * 0.247: feature upgrades (featureUpgradesUi): the server's sentence that
 * nothing is installed on every policy shown, each status a word, the nine
 * checks per device, proposing through the console's confirmation and
 * step-up to the server's refusal, and a view-only user offered no form.
 *
 * 0.249: reason prompts (reasonPromptsUi): a deployment's Pause, Resume and
 * Cancel, a patch policy's Revoke and an assignable policy's Retire ask for
 * their reason in the console's confirmation dialog, never window.prompt:
 * the field is labelled, axe finds nothing on the open dialog, the confirm
 * button waits for 3 characters, the reason sent is the one typed (trimmed),
 * Cancel, Revoke and Retire are marked destructive, and a refusal (the record
 * changed behind the page) is shown in the server's words.
 *
 * 0.253.1: end of support (appLifecycleUi): the Vulnerabilities page's End
 * of support view by product and by device, its four exports downloaded and
 * read back (Unknown blank in CSV and null in JSON, each audited), Schedule
 * this export into the schedule form's end-of-support state with nothing
 * saved, the device card, and axe on each.
 *
 * 0.255.1: notices to the person at the device (userNoticesUi), in a business
 * of its own: the policy form's notice fields with their bounds, the policy
 * page's card (the setting in words, its notices, Change through the
 * console's confirmation, cancelled and then saved through step-up, audited
 * before and after), and a device's Notices and deferrals with seeded
 * deferrals, each state a StatusBadge; axe on each.
 *
 * 0.259: the Linux package actions (linuxPackagesUi), on the same customer.
 * 0.260: Linux maintenance schedules (linuxMaintenanceUi): the device's
 * schedule card, the policy editor with the owner's template, and the
 * maintenance calendar, with axe in every combination.
 *
 * 0.264: third-party application patching (thirdPartyUi): a Windows device's
 * Third-party applications card (update available, current, unknown in words,
 * no Update button without an approval signer) and Patching → Third-party
 * updates with its devices and setting editor, with axe in every combination.
 * 0.270: Settings → Monitoring → Network monitors (networkMonitorsUi): status
 * words with reasons, no secret on the page, the add form per check, the
 * allowlist card for a Platform Admin only, delete through the console's
 * dialog; axe on each.
 * 0.272: a connection's Synchronization card (connectSyncUi, §275): queue
 * depth, a failed delivery, the review list, Sync now and Retry failed (which
 * asks first), Mark reviewed; axe on the page and the confirmation.
 *
 * 0.287: the kill switch, a connection's live diagnostics and rotation, Asset
 * links and recorded conflicts (connectLocalUi, §294): asking first, nothing
 * drawn that cannot work while the switch is engaged; axe on each.
 *
 * 0.274: a connection's Alerts and tickets (connectTicketsUi, §277): the card,
 * the page with each business's alert path, Switch asking first (nothing sent
 * on cancel), a business that cannot switch says why, and the linked ClientSt0r
 * ticket on the alert, the computer's Monitoring tab and the business; axe on
 * each.
 *
 * 0.273: a connection's customer directory (connectDirectoryUi, §276): the
 * Customers card, the wizard's six options, a stubbed preview (no hub is
 * contacted) whose rows start at Skip, Commit and Unlink asking first; axe on
 * every tab and dialog.
 *
 * 0.271: Connected Applications (connectUi, §274): the Integrations card, the
 * list, an active connection's page (exactly Test, Pause, Rotate keys,
 * Disconnect, Revoke; no sync control), a pending one's verification code and
 * approval form (nothing selected by default), and the review page with no
 * invitation; axe on each.
 *
 * 0.261: Linux reboots, restarts, rings and the reboot policy (linuxRebootsUi;
 * renamed at integration from linuxMaintenanceUi, which 0.260 also named).
 * 0.266 (§269): remediation rules (autoRemediationUi): Automation → Remediation
 * rules with the customer's switch and a rule, no New rule while the approval
 * signer cannot take one, the rule's page with its attempts in words, and the
 * alert detail's Automatic remediation section; axe on each.
 * 0.275: Patching → Proxmox VE (proxmoxUi): a cluster, its guests, a halted
 * (0.276: and the cluster's backups, its backup policy and a guest's snapshots)
 * rolling maintenance and a container, with axe on each.
 * 0.277: Patching → Linux overview and the report's print view (linuxOverviewUi).
 * 0.258: the Linux update inventory (linuxUpdatesUi), in a customer of its
 * own: the device's Patches tab (versions, size, repository, severity, CVEs
 * as possible matches, advisories, badges, unknowns in words, no install or
 * scan button), a read-only device, approving through the console's dialog
 * with a reason (cancelled, then sent once), Patching → Linux patching's
 * pending approvals and the rule editor's template; axe on each.
 *
 * 0.64: the sidebar's "Add device" link under Devices (desktop and the phone
 * drawer, hidden from a Business User without Add computers), and step 3's
 * "Download .exe" button and Command tab for the link just made. Every
 * confirmation now defaults to off, so this suite writes an `ask` row per
 * function (api/scripts/lib/confirm-asks.mjs) before its API starts.
 *
 * 0.35 drives the 0.34 screens that had only been built: the Chat tab (start
 * a chat, send, and watch sent → delivered → shown → read as a simulated
 * computer acknowledges over the real device routes, apps/api/scripts/lib/
 * chat-device.mjs); the Run panel on approved versions with no approval
 * signer; adding a software catalog entry through step-up and the software
 * compliance report; Email settings saved through step-up and a test email to
 * a loopback SMTP sink (lib/smtp-sink.mjs, UI_SMTP_PORT 3503); creating a
 * scheduled report; the Agent card and Agent migrations (and, 0.37, the
 * Full agent page it links to); the History tab's AI
 * summary against a reference ClientSt0r peer that does not advertise
 * device_timeline_v1 (UI_PEER_PORT 3504); and the Data retention card.
 *
 * 0.35 adds: every swept page has its side padding (the heading never sits
 * against the menu or the screen edge); the device page lists the static and
 * rule groups a computer is in, each opening the device list filtered by it;
 * a Linux computer's update and restart wording is Linux's, on the device
 * page and the dashboard; the drawer's close button and the brand header
 * reach 4.5:1 on a pale and on a dark branding accent; "Schedule this
 * report" on each schedulable report opens Scheduled reports prefilled with
 * its filters, for a Platform Admin and a Business Owner, and is not offered
 * to a Business User; and at 375 px the device-list filters sit behind a
 * "Filters (n)" button that opens a sheet, while desktop keeps them inline.
 *
 * 0.36 adds: the login page's brand band and the public Quick Connect page's
 * step numbers and download buttons reach 4.5:1 on a pale, a dark and the
 * default accent; with a containment banner showing, the dashboard still fits
 * its window without scrolling (1440 × 900 until 0.101, 1920 × 1080 since); and the dashboard map draws an agent-silent
 * computer's marker amber, beside a green (online) and a grey (offline) one,
 * with a Business Owner seeing only their own business's markers. The map
 * resolves addresses through the API's own GeoipService against a fixture
 * database this suite writes (apps/api/scripts/lib/mmdb-fixture.mjs) holding
 * only RFC 5737 documentation networks — never the production GeoIP file.
 *
 * 0.37 adds the agent's buttons in the computer page's header, beside
 * Connect, at both widths and in both themes: "Upgrade to full agent" on a
 * standard Windows agent is a real <button disabled> with its reason, the fix
 * and a Devices → Full agent link beside it while no signed release is
 * published, and enabled once one is; it opens the same dialog as the Agent
 * card (and so does the "Agent out of date" chip); a request goes through
 * step-up and both the header ("Upgrade requested — waiting for check-in")
 * and the card follow it; a signed agent shows "Full agent" and no upgrade;
 * Linux shows the command to copy; a Business User (computers:view only) is
 * offered none of it. The published release is a real signed repository made
 * with the offline release tool (RELEASE_BIN, which CI's e2e job builds),
 * served to this suite's API through UPDATE_REPO_DIR and switched on only for
 * those checks — otherwise its timestamp is moved aside, which the API reads
 * as "no signed release" (the Full agent page's step 1 stays "not done").
 *
 * 0.36 also adds the tray's chat window, /assist, at the size the tray opens it
 * and smaller, in the light and dark schemes (UI_COMBOS=assist runs only it):
 * the one-time code leaving the address bar, the cookie, starting a chat,
 * a technician's reply drawn as text, receipts, Enter to send, ending, and
 * the used-link page on going back.
 *
 * 0.53 adds the patch policy editor's maintenance window: Weekly by default,
 * then Monthly — "second Tuesday + 2" previews the next openings the signer's
 * own occurrence function gives, and a day of the month is held at 28 — at
 * both widths and in both themes, cancelled before anything is proposed.
 *
 * Any console error, uncaught exception, or unexpected failed request on a
 * page fails that page's check. The only failures expected are the 403
 * STEP_UP_REQUIRED answers the step-up flows provoke on purpose.
 *
 * Finally it runs scripts/e2e-search-palette.mjs against the same stack
 * (UI_SKIP_PALETTE=1 skips it).
 *
 * Refuses: a database whose name lacks "test" or "scratch"; https; ports
 * 3000, 3001, 443, 4000 and 4001 (production, and the docs stack).
 *
 *   DATABASE_URL=postgresql://…/rem0te_ui_test node apps/web/scripts/e2e-ui.mjs
 *
 * Needs a built API (apps/api/dist) and `npx playwright install
 * chromium-headless-shell`. UI_REBUILD=1 rebuilds the web app first; without
 * it an existing apps/web/.next/standalone is used as it is, so rebuild after
 * changing the web app. Screenshots go to OUT_DIR (default: a temp directory).
 */
import { chromium } from 'playwright';
import { keptDashboardPage } from './lib/dashboard-refresh.mjs';
import { securityDeviceLinks } from './lib/security-device-link.mjs';
import { createRequire } from 'module';
import { createCipheriv, createHash, generateKeyPairSync, randomBytes, randomUUID } from 'crypto';
import { createServer } from 'http';
import { execFileSync, spawn, spawnSync } from 'child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'fs';
import { mkdtemp } from 'fs/promises';
import { tmpdir } from 'os';
import { fileURLToPath, pathToFileURL } from 'url';
import path from 'path';
import { scanPage, compare, routeKey, loadBaseline, writeBaseline, TOLERANCE } from './lib/a11y.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(HERE, '..');
const ROOT = path.resolve(WEB_DIR, '../..');
// 0.87: the URLs the pre-0.87 menu linked to, from the migration table's URL column.
const OLD_ROUTES = [...readFileSync(path.join(ROOT, 'docs/NAVIGATION_MIGRATION.md'), 'utf8').matchAll(/^\| [^|]+\| [^|]+\| `(\/[^`?#]*)` \|/gm)].map((m) => m[1]);
const API_DIR = path.join(ROOT, 'apps/api');

// ── Refusals, before anything is started or written ────────────────────────
const FORBIDDEN_PORTS = [3000, 3001, 443, 4000, 4001];
const WEB_PORT = Number(process.env.UI_WEB_PORT ?? 3501);
const API_PORT = Number(process.env.UI_API_PORT ?? 3502);
// 0.35: a loopback SMTP sink (Email settings) and a reference ClientSt0r peer (the AI summary's state).
const SMTP_PORT = Number(process.env.UI_SMTP_PORT ?? 3503);
const PEER_PORT = Number(process.env.UI_PEER_PORT ?? 3504);
for (const p of [WEB_PORT, API_PORT, SMTP_PORT, PEER_PORT]) {
  if (!Number.isInteger(p) || FORBIDDEN_PORTS.includes(p)) throw new Error(`Refusing port ${p}: 3000/3001/443 are production and 4000/4001 the docs stack`);
}
const WEB = `http://127.0.0.1:${WEB_PORT}`;
// 0.278 (§285, technician collaboration): the device page's presence heartbeat is a deliberate, bounded write: a
// POST every 30 s while the page is visible records who is looking (one row per person and device, expiring after 75 s) and a DELETE
// on leaving removes it. It changes nothing about the device, its policies or its jobs, so the "looking writes
// nothing" collectors below leave out exactly those two requests on exactly that route, and nothing else under
// /endpoints/:id. Every collector that uses this runs as the Platform Admin fixture (f.admin); none is a
// read-only or view-only role check. A check change, disclosed in the 0.278.0 changelog for the owner's review.
const PRESENCE_RE = /^\/api\/v1\/endpoints\/[^/]+\/presence$/;
const isPresenceBeat = (req) => (req.method() === 'POST' || req.method() === 'DELETE') && PRESENCE_RE.test(new URL(req.url()).pathname);
const API_ORIGIN = `http://127.0.0.1:${API_PORT}`;
if (/:(3000|443)\b/.test(WEB) || /^https:\/\//.test(WEB) || /:(4000|4001)\b/.test(WEB)) {
  throw new Error(`Refusing to test against ${WEB} — the UI suite runs only against the stack it starts`);
}
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/test|scratch/.test(dbName)) throw new Error(`Refusing to run: database "${dbName}" is not a test or scratch database`);

const apiRequire = createRequire(path.join(API_DIR, 'package.json'));
const { PrismaClient, Prisma } = apiRequire('@prisma/client');
const argon2 = apiRequire('argon2');

const OUT_DIR = process.env.OUT_DIR ?? await mkdtemp(path.join(tmpdir(), 'rem0te-ui-'));
// 0.35: the loopback SMTP sink and the device side of chat, shared with the API suites.
const { createSmtpSink } = await import(path.join(API_DIR, 'scripts/lib/smtp-sink.mjs'));
const { chatDevice } = await import(path.join(API_DIR, 'scripts/lib/chat-device.mjs'));
const prisma = new PrismaClient();
// 0.64: every confirmation defaults to off. This suite proves the step-up
// dialog, so it asks for them all before its API reads the policy.
// 0.268: one ENCRYPTION_KEY for the whole suite, so the local administrator escrow it seeds is one its API can open.
process.env.ENCRYPTION_KEY ??= randomBytes(32).toString('hex');
const { confirmEverythingAsks } = await import(path.join(API_DIR, 'scripts/lib/confirm-asks.mjs'));
await confirmEverythingAsks(prisma);
// 0.162 (§153): the permanent-password fallback is off without a policy; the
// Connect flows here use it, so it is allowed server-wide on this test database.
const { allowPasswordFallback } = await import(path.join(API_DIR, 'scripts/lib/password-fallback.mjs'));
await allowPasswordFallback(prisma);
// 0.193: the update-trust mode is a choice. This suite turns its signed
// repository on for the upgrade checks and drives legacy computers, so it
// chooses legacy_allowed, as every database read before.
const { chooseLegacyAllowed } = await import(path.join(API_DIR, 'scripts/lib/update-trust-legacy.mjs'));
await chooseLegacyAllowed(prisma);

// 0.36: a GeoIP database of three documentation networks, one per connectivity
// state, written here and handed to the API as GEOIP_DB_PATH. Without it the
// API would read whatever is at the default path — on this host, production's.
const { writeCityMmdb } = await import(path.join(API_DIR, 'scripts/lib/mmdb-fixture.mjs'));
const GEO_DIR = mkdtempSync(path.join(tmpdir(), 'rem0te-ui-geo-'));
const GEO = {
  online: { cidr: '192.0.2.0/24', ip: '192.0.2.10', city: 'Online Town', lat: 47.6, lon: -122.3 },
  silent: { cidr: '198.51.100.0/24', ip: '198.51.100.7', city: 'Silent Town', lat: 45.5, lon: -117.0 },
  offline: { cidr: '203.0.113.0/24', ip: '203.0.113.7', city: 'Offline Town', lat: 43.6, lon: -110.2 },
};
const GEOIP_FILE = writeCityMmdb(path.join(GEO_DIR, 'fixture-city.mmdb'),
  Object.values(GEO).map((g) => ({ ...g, region: 'Fixture', regionCode: 'FX', country: 'US', countryName: 'United States' })));

// 0.37: a signed update repository with a signed agent in it, made with the
// offline release tool, for "Upgrade to full agent" to be offered. Its
// timestamp is kept aside (`.off`) except while signedRelease(true) — then the
// API, which reads the repository from disk on every request, sees a release.
/** The release label the suite's signed agent target is published under (0.70.1). */
const SIGNED_AGENT_LABEL = '0.70.1';
const SIGNED = (() => {
  const bin = process.env.RELEASE_BIN;
  if (!bin) return null;
  const work = mkdtempSync(path.join(tmpdir(), 'rem0te-ui-signed-'));
  const keys = path.join(work, 'keys'); const repo = path.join(work, 'repo'); const files = path.join(work, 'files');
  mkdirSync(keys); mkdirSync(files);
  const rel = (...a) => execFileSync(bin, a, { encoding: 'utf8' });
  for (const k of ['r1', 'r2', 'r3', 'targets', 'snapshot', 'timestamp']) rel('keygen', '-out', path.join(keys, `${k}.pem`));
  rel('init', '-repo', repo, '-root-key', path.join(keys, 'r1.pem'), '-root-key', path.join(keys, 'r2.pem'), '-root-key', path.join(keys, 'r3.pem'),
    '-root-threshold', '2', '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'));
  execFileSync(process.execPath, [path.join(API_DIR, 'scripts/build-signed-installer.mjs'), '--out', path.join(files, 'install.ps1')]);
  const agent = Buffer.concat([Buffer.from('MZ fake signed agent for the UI suite '), randomBytes(64), Buffer.from('REM0TE_INST_URL:'), Buffer.alloc(240)]);
  writeFileSync(path.join(files, 'rem0te-agent.exe'), agent);
  rel('release', '-repo', repo, '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'),
    '-add', `windows/install.ps1=${path.join(files, 'install.ps1')}`, '-add', `windows/rem0te-agent.exe=${path.join(files, 'rem0te-agent.exe')}`,
    // 0.70.1: the release label the console shows for a signed agent on this build.
    '-custom', `windows/rem0te-agent.exe=${JSON.stringify({ version: SIGNED_AGENT_LABEL })}`);
  const ts = path.join(repo, 'metadata', 'timestamp.json');
  renameSync(ts, `${ts}.off`);
  return { work, repo, ts, agentSha256: createHash('sha256').update(agent).digest('hex') };
})();
function signedRelease(on) {
  if (!SIGNED) return false;
  const { ts } = SIGNED;
  if (on && existsSync(`${ts}.off`)) renameSync(`${ts}.off`, ts);
  if (!on && existsSync(ts)) renameSync(ts, `${ts}.off`);
  return true;
}

let pass = 0, fail = 0; const failures = [];
const check = (c, m, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${m}`); } else { fail++; failures.push(`${m}${d ? ` — ${String(d).slice(0, 400)}` : ''}`); console.log(`  \x1b[31m✗\x1b[0m ${m}${d ? `\n      ${String(d).slice(0, 1500)}` : ''}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;

// ── The stack ───────────────────────────────────────────────────────────────
const procs = [];
function start(name, cmd, args, opts) {
  const p = spawn(cmd, args, { ...opts, stdio: ['ignore', 'pipe', 'pipe'] });
  p.log = ''; const keep = (d) => { p.log = (p.log + d).slice(-200_000); };
  p.stdout.on('data', keep); p.stderr.on('data', keep);
  p.label = name; procs.push(p);
  return p;
}
async function stopAll() {
  for (const p of procs) {
    if (p.exitCode !== null || p.signalCode) continue;
    await new Promise((r) => { const t = setTimeout(() => { p.kill('SIGKILL'); r(); }, 8000); p.once('exit', () => { clearTimeout(t); r(); }); p.kill('SIGTERM'); });
  }
}
async function waitHttp(url, p, okStatus = (s) => s < 500, tries = 200) {
  for (let i = 0; i < tries; i++) {
    if (p.exitCode !== null) throw new Error(`${p.label} exited (${p.exitCode}):\n${p.log.slice(-3000)}`);
    try { const r = await fetch(url, { headers: { 'x-forwarded-for': ip() } }); if (okStatus(r.status)) return; } catch { /* not yet */ }
    await sleep(300);
  }
  throw new Error(`${p.label} did not come up at ${url}:\n${p.log.slice(-3000)}`);
}

function migrateAndSeed() {
  const env = { ...process.env, DATABASE_URL: DB };
  const m = spawnSync('npx', ['prisma', 'migrate', 'deploy'], { cwd: API_DIR, env, encoding: 'utf8' });
  if (m.status !== 0) throw new Error(`prisma migrate deploy failed:\n${m.stdout}\n${m.stderr}`);
}
async function ensureSeeded() {
  migrateAndSeed();
  if (await prisma.tenant.count()) return;
  const s = spawnSync('npx', ['prisma', 'db', 'seed'], {
    cwd: API_DIR, encoding: 'utf8',
    env: { ...process.env, DATABASE_URL: DB, SEED_ADMIN_EMAIL: `ui-seed-${randomBytes(3).toString('hex')}@test.invalid`, SEED_ADMIN_PASSWORD: randomBytes(18).toString('base64') },
  });
  if (s.status !== 0) throw new Error(`prisma db seed failed:\n${s.stdout}\n${s.stderr}`);
}

function startApi({ standalone = false } = {}) {
  const env = {
    ...process.env, NODE_ENV: 'test', PORT: String(API_PORT), DATABASE_URL: DB,
    // 0.202 (§194): this suite drives standard computers, so it keeps a stored
    // legacy_allowed with the test switch (NODE_ENV=test only).
    LEGACY_AGENT_CODE_TEST: 'on',
    // 0.189 (§179): the proposed ClientSt0r features this suite drives are off unless switched on.
    CLIENTST0R_PROPOSED_FEATURES: 'device_timeline_v1,ticket_create_request_v1,security_findings_v1',
    JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
    ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
    HBBS_PRESENCE_HOST: '127.0.0.2', I_KNOW_THIS_IS_NOT_PRODUCTION: '1',
    // Nothing in the background acts on this database while the browser looks at it.
    MONITOR_SWEEP: 'off', NETWORK_MONITOR_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', AUDIT_SEALER: 'off',
    RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', WINGET_INDEX_SWEEP: 'off', WARRANTY_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off', AUTOMATION_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off',
    // 0.264: the third-party patching sweep.
    THIRD_PARTY_SWEEP: 'off',
    // 0.116: the bounded-retry sweep.
    ACTION_RETRY_SWEEP: 'off',
    INTEGRATION_REQUEST_SWEEP: 'off',
    // 0.59: the SSO session safety-net.
    SSO_SESSION_SWEEP: 'off',
    // 0.77: the terminal sweep (expiry and transcript pruning).
    TERMINAL_SWEEP: 'off',
    // 0.272 (§275): the Agit8or Connect sync worker. connectSyncUi reads queue,
    // review and state rows this suite writes; nothing delivers them.
    CONNECT_SYNC_SWEEP: 'off',
    // 0.283 (§290): duplicatesUi runs the pass through Run a scan.
    DEVICE_DUPLICATE_SWEEP: 'off',
    // 0.285 (§292): inventoryCountsUi takes its snapshot through Take a snapshot now.
    INVENTORY_SNAPSHOT_SWEEP: 'off',
    // 0.80: the MDM sync. The Mobile devices page reads rows this suite writes;
    // the stand-in address makes its connector "ready" (loopback, NODE_ENV=test)
    // and nothing listens there, because nothing syncs.
    MDM_SWEEP: 'off', MDM_TEST_BASE_URL: 'http://127.0.0.1:3509',
    // 0.72: Managed Secure Access is off, as in production; the suite checks
    // the console asks no gated /msa/managed or /msa/grants route.
    MSA_GRANTS: 'off',
    // 0.271 (§274): Agit8or Connect on, so connectUi can draw Connected
    // Applications; no peer exists and nothing is contacted (no source is allowed).
    // 0.272 (§275): with the synthetic TEST sync profile (NODE_ENV=test only), so connectSyncUi can draw the
    // Synchronization card for a connection that negotiated it; the sync worker is off (CONNECT_SYNC_SWEEP above).
    ...(standalone ? {} : { AGIT8OR_CONNECT: 'on', CONNECT_MASTER_KEY: randomBytes(32).toString('hex'), CONNECT_PUBLIC_BASE: 'https://rem0te.test/api/v1/connect', CONNECT_EGRESS: '198.51.100.5', CONNECT_SYNC_TEST_PROFILE: 'on' }),
    // 0.35: the agent-silent fixture is reachable (isOnline) with an old heartbeat; with no hbbs here the stale sweep would take it offline within a minute.
    STALE_SWEEP: 'off',
    // 0.35 automatic snapshots: the fixtures' snapshots are the only ones, and
    // snapshotAutoUpdate() below drives its device by hand.
    SNAPSHOT_SWEEP: 'off',
    // 0.268: the local administrator schedule; the suite's escrow rows are written by hand and no rotation is asked for.
    LOCAL_ADMIN_SWEEP: 'off',
    SECURITY_SWEEP: 'off',
    // 0.122: the daily score rows; the Security tab computes its scores live.
    SCORE_SWEEP: 'off',
    // 0.125: the vulnerability feeds; the suite's feed rows are written by hand and nothing is fetched.
    VULN_FEED_SWEEP: 'off',
    // 0.132: security webhooks; the suite adds one against no receiver and nothing is sent.
    SECURITY_WEBHOOK_SWEEP: 'off',
    // 0.142: the security policy schedule sweep (records scheduled starts and expiries).
    SECURITY_POLICY_SWEEP: 'off',
    // 0.194: rotate after use (stages a rotation hours after a password release).
    ROTATE_AFTER_USE_SWEEP: 'off',
    // 0.262 (§265): session recordings — no expiry or silence sweep; segments are kept
    // under this run's own directory, encrypted with a key made for this run.
    SESSION_RECORDING_SWEEP: 'off', SESSION_RECORDING_DIR: REC_DIR, SESSION_RECORDING_KEY: REC_KEY,
    AGENT_AUTO_UPDATE: 'off',
    FRONTEND_URL: WEB, PUBLIC_API_URL: WEB,
    VERSION_FILE: path.join(ROOT, 'version.json'),
    // 0.35: the relay is this suite's SMTP sink on loopback, and the ClientSt0r peer its reference peer.
    SMTP_ALLOW_LOCAL_RELAY: 'loopback', INTEGRATION_PEERS_FILE: peer.file, INTEGRATION_CAPABILITIES_TTL_MS: '0',
    // 0.36: the map's fixture GeoIP database (documentation networks only).
    GEOIP_DB_PATH: GEOIP_FILE,
    // 0.74: Admin → Security reads a fixture host, never the runner's own (and never changes it).
    SECURITY_HOST_FIXTURE: path.join(API_DIR, 'scripts', 'fixtures', 'host-security.json'),
    // 0.37: the suite's own signed repository (see SIGNED), never a real one.
    ...(SIGNED ? { UPDATE_REPO_DIR: SIGNED.repo } : { UPDATE_REPO_DIR: '' }),
  };
  // 0.102 (UX P0-5): the standalone walk restarts the API with no peers file at all.
  if (standalone) delete env.INTEGRATION_PEERS_FILE;
  return start(standalone ? 'api (standalone)' : 'api', process.execPath, [path.join(API_DIR, 'dist', 'main.js')], { cwd: API_DIR, env });
}

/**
 * `output: 'standalone'` bakes the rewrite destination in at build time
 * (CLAUDE.md), so INTERNAL_API_URL at runtime is ignored. The build is
 * copied and the COPY is patched; the build itself is never written. The
 * patch is verified: if the old destination survived anywhere, requests from
 * this browser would reach whatever API the build was made for — production,
 * on this host — so that is a hard stop.
 */
function prepareWeb() {
  const next = path.join(WEB_DIR, '.next');
  const standalone = path.join(next, 'standalone');
  if (process.env.UI_REBUILD === '1' || !existsSync(path.join(standalone, 'apps/web/server.js'))) {
    console.log('  building the web app (next build)…');
    // INTERNAL_API_URL is left out, not set to '': next.config.js reads it with
    // `??`, so '' baked in a bare `/api/:path*` destination with no origin and
    // the patch below had nothing to replace. Unset, the build gets the same
    // default destination CI's build has, and the copy is patched from that.
    const { INTERNAL_API_URL: _unused, ...buildEnv } = process.env;
    const b = spawnSync('npx', ['next', 'build'], { cwd: WEB_DIR, encoding: 'utf8', env: { ...buildEnv, NEXT_TELEMETRY_DISABLED: '1' } });
    if (b.status !== 0) throw new Error(`next build failed:\n${b.stdout.slice(-4000)}\n${b.stderr.slice(-4000)}`);
  }
  console.log(`  web build from ${new Date(statSync(path.join(standalone, 'apps/web/server.js')).mtimeMs).toISOString()}`);
  const COPY = mkdtempSync(path.join(tmpdir(), 'rem0te-ui-web-'));
  cpSync(standalone, COPY, { recursive: true, verbatimSymlinks: true });
  cpSync(path.join(next, 'static'), path.join(COPY, 'apps/web/.next/static'), { recursive: true });
  cpSync(path.join(WEB_DIR, 'public'), path.join(COPY, 'apps/web/public'), { recursive: true });
  const routesManifest = path.join(COPY, 'apps/web/.next/routes-manifest.json');
  const manifest = JSON.parse(readFileSync(routesManifest, 'utf8'));
  const rewrites = [manifest.rewrites].flat().concat(Object.values(manifest.rewrites ?? {}).flat()).filter((r) => r && r.source === '/api/:path*');
  const dest = rewrites[0]?.destination;
  const origin = dest?.replace(/\/api\/:path\*$/, '');
  if (!origin || !/^https?:\/\/[^/]+$/.test(origin)) throw new Error(`no /api rewrite found in the build's routes-manifest.json (${dest})`);
  // 0.168: Next 16.5 no longer copies the rewrites into server.js's inlined
  // config or required-server-files.json; routes-manifest.json is the one
  // place a 16.5 build carries the destination. Every one of the three that
  // carries it is patched and checked; routes-manifest.json always does (the
  // destination was read from it). A file that never carried it has nothing to
  // patch, and requiring the new origin there would fail a correct copy.
  const files = ['apps/web/server.js', 'apps/web/.next/routes-manifest.json', 'apps/web/.next/required-server-files.json'].map((f) => path.join(COPY, f))
    .filter((f) => f === routesManifest || readFileSync(f, 'utf8').includes(`${origin}/api/`));
  for (const f of files) {
    const before = readFileSync(f, 'utf8');
    writeFileSync(f, before.split(`${origin}/api/`).join(`${API_ORIGIN}/api/`));
  }
  for (const f of files) {
    const after = readFileSync(f, 'utf8');
    if (after.includes(`${origin}/api/`) || !after.includes(`${API_ORIGIN}/api/`)) throw new Error(`patching ${f} failed: the build's rewrite to ${origin} is still there`);
  }
  console.log(`  rewrite ${origin}/api → ${API_ORIGIN}/api (in a copy: ${COPY})`);
  return COPY;
}

function startWeb(copy) {
  return start('web', process.execPath, ['server.js'], {
    cwd: path.join(copy, 'apps/web'),
    env: { ...process.env, PORT: String(WEB_PORT), HOSTNAME: '127.0.0.1', NODE_ENV: 'production', NEXT_TELEMETRY_DISABLED: '1' },
  });
}

// ── Fixtures ────────────────────────────────────────────────────────────────
const sfx = randomBytes(3).toString('hex');
// 0.262 (§265): where this run's API keeps session recording segments, and their key (never a real one).
const REC_DIR = mkdtempSync(path.join(tmpdir(), 'rem0te-ui-rec-'));
const REC_KEY = randomBytes(32).toString('hex');
const TAG = `UI${sfx}`;
const PW = `ui-e2e-${randomBytes(9).toString('hex')}`;
const created = { businesses: [], users: [], rollouts: [] };

async function seed() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Acme` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Birch` } });
  created.businesses.push(A.id, B.id);
  const site = await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `${TAG} HQ` } });
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mk = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `ui-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'UI', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const admin = await mk('admin', { isPlatformAdmin: true });
  const owner = await mk('owner');
  await prisma.membership.create({ data: { userId: owner.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id } });
  // 0.35: a Business User (computers:view only), to whom "Schedule this report" is not offered.
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  const member = await mk('member');
  await prisma.membership.create({ data: { userId: member.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view'] } });

  const now = Date.now();
  const ep = (biz, name, extra = {}) => prisma.endpoint.create({ data: {
    tenantId: tenant.id, customerId: biz.id, name, hostname: `${name.toLowerCase()}.corp.example.com`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(now - 60_000), deviceClass: 'WORKSTATION',
    agentVersion: '0.33.0', ipAddress: '10.20.0.5', ...extra,
  } });
  // A long name on purpose: the phone-width checks are only as good as the
  // widest thing a real list holds.
  const main = await ep(A, `${TAG}-WS-01`, { siteId: site.id, description: 'Front desk workstation with a deliberately long description that must wrap rather than widen the page' });
  const others = [];
  // 0.36: the offline one is the map's grey marker (Offline Town, in A).
  for (let i = 2; i <= 5; i++) others.push(await ep(A, `${TAG}-WS-0${i}`, { siteId: i % 2 ? site.id : null, isOnline: i !== 4, lastSeenAt: new Date(now - (i === 4 ? 3 * 86400_000 : 120_000)), ...(i === 4 ? { ipAddress: GEO.offline.ip } : {}) }));
  const linux = await ep(A, `${TAG}-LNX-01`, { platform: 'Linux', osVersion: 'Ubuntu 24.04', agentVersion: '0.33.0' });
  const birch = await ep(B, `${TAG}-BIRCH-ONLY`, { ipAddress: GEO.online.ip }); // 0.36: the map's green marker (Online Town, in B)
  // 0.35: the Linux computer reports, from its package manager, a pending restart (fresh scan).
  await prisma.endpointInventory.create({ data: { endpointId: linux.id, osCaption: 'Ubuntu 24.04 LTS', updatesCheckedAt: new Date(now - 3600_000), pendingUpdates: [], pendingUpdateCount: 0, rebootRequired: true } });
  // 0.35: a static group holding the main device, and a rule group (online computers) in A; B has a same-named rule group.
  const front = await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: A.id, name: `${TAG} Front desk`, members: { create: [{ endpointId: main.id }] } } });
  const onlineRule = await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: A.id, name: `${TAG} Online`, kind: 'RULE', rule: { online: 'online' } } });
  await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: B.id, name: `${TAG} Online`, kind: 'RULE', rule: { online: 'online' } } });
  void birch;
  // 0.35 (item 7): reachable through RustDesk (isOnline) with an agent silent for twelve days — in B, so A's counts are untouched.
  // 0.36: alone at Silent Town on the map, so that marker must be amber.
  const silent = await ep(B, `${TAG}-BIRCH-SILENT`, { lastSeenAt: new Date(now - 12 * 86400_000 - 3600_000), ipAddress: GEO.silent.ip });
  // 0.35: a draft library script of A, so the script page itself is swept for its padding.
  const body = 'Get-Date';
  const script = await prisma.script.create({ data: { scope: 'BUSINESS', tenantId: tenant.id, customerId: A.id, name: `${TAG} Clock`, createdById: admin.id,
    versions: { create: [{ version: 1, description: 'Prints the date', language: 'powershell', targetOs: 'windows', risk: 'low', content: body, contentBytes: Buffer.byteLength(body),
      contentSha256: createHash('sha256').update(body).digest('hex'), definitionSha256: createHash('sha256').update(`def:${body}`).digest('hex'), authorId: admin.id, contributorIds: [admin.id] }] } } });

  await prisma.endpointInventory.create({ data: {
    endpointId: main.id, manufacturer: 'Contoso', model: 'Workstation 9000', serialNumber: `SN${TAG}`, osCaption: 'Microsoft Windows 11 Pro', osBuild: '26100',
    osArch: '64-bit', cpuModel: 'Intel(R) Core(TM) i7-1365U', cpuCores: 10, cpuThreads: 12,
  } }).catch((e) => console.log(`  (inventory fixture: ${e.message.split('\n').pop()})`));
  // A day of metric samples, every 10 minutes, and the hourly roll-ups the Performance tab reads for longer ranges.
  const samples = [];
  for (let t = now - 24 * 3600_000; t < now; t += 10 * 60_000) {
    const k = (t / 3600_000) % 24;
    samples.push({ endpointId: main.id, at: new Date(t), cpu: 20 + 15 * Math.sin(k / 3), memory: 55 + 5 * Math.cos(k / 4), disk: 61.5 });
  }
  await prisma.endpointMetricSample.createMany({ data: samples });
  const hours = [];
  for (let h = 1; h <= 7 * 24; h++) {
    const hour = new Date(Math.floor((now - h * 3600_000) / 3600_000) * 3600_000);
    hours.push({ endpointId: main.id, hour, samples: 6, cpuMin: 5, cpuAvg: 22, cpuMax: 70, memoryMin: 50, memoryAvg: 56, memoryMax: 63, diskMin: 61, diskAvg: 61.5, diskMax: 62 });
  }
  await prisma.endpointMetricHourly.createMany({ data: hours, skipDuplicates: true });

  // The three 0.33 snapshots, as the server stores them after sanitising.
  const done = new Date(now - 30 * 60_000);
  const run = (key, result) => prisma.diagnosticRun.create({ data: {
    endpointId: main.id, tenantId: tenant.id, customerId: A.id, key, status: 'COMPLETED', requestedById: admin.id,
    requestedAt: new Date(done.getTime() - 120_000), deliveredAt: done, startedAt: done, completedAt: done, expiresAt: new Date(now + 3600_000),
    result, resultBytes: JSON.stringify(result).length,
  } });
  await run('process_list', { processCount: 3, userNamesRead: true, processes: [
    { name: 'explorer', pid: 4242, cpuSeconds: 312.5, workingSetBytes: 182_000_000, user: 'CORP\\frontdesk', startedAt: new Date(now - 5 * 3600_000).toISOString() },
    { name: 'OUTLOOK', pid: 5120, cpuSeconds: 98.1, workingSetBytes: 410_000_000, user: 'CORP\\frontdesk', startedAt: new Date(now - 4 * 3600_000).toISOString() },
    { name: 'svchost', pid: 812, cpuSeconds: 12.0, workingSetBytes: 22_000_000, user: 'NT AUTHORITY\\SYSTEM', startedAt: new Date(now - 9 * 3600_000).toISOString() },
  ] });
  await run('service_list', { serviceCount: 2, services: [
    { name: 'Spooler', displayName: 'Print Spooler', state: 'Running', startMode: 'Automatic', account: 'LocalSystem' },
    { name: 'wuauserv', displayName: 'Windows Update', state: 'Stopped', startMode: 'Manual', account: 'LocalSystem' },
  ] });
  await run('network_adapters', { adapters: [
    { name: 'Intel(R) Ethernet Connection I219-LM', connectionId: 'Ethernet', status: 'Connected', up: true, mac: '00-11-22-AA-BB-CC', speedBps: 1e9,
      ipv4: ['10.20.0.5'], ipv6: ['fe80::1'], gateway: ['10.20.0.1'], dnsServers: ['10.20.0.1'], dnsSuffix: 'corp.example.com', dhcpEnabled: true, dhcpServer: '10.20.0.1' },
  ] });
  return { tenant, A, B, site, admin, owner, member, main, others, linux, front, onlineRule, script, silent };
}

// The branding accent is the platform's own (one row per tenant), so the
// drawer checks set it and put it back exactly as it was — or remove the row
// if there was none.
let brandingBefore; // undefined: not touched
async function setAccent(tenantId, accentColor) {
  if (brandingBefore === undefined) {
    const b = await prisma.tenantBranding.findUnique({ where: { tenantId } });
    brandingBefore = b ? { tenantId, accentColor: b.accentColor } : { tenantId, none: true };
  }
  await prisma.tenantBranding.upsert({ where: { tenantId }, create: { tenantId, accentColor }, update: { accentColor } });
}
async function restoreBranding() {
  const b = brandingBefore;
  if (!b) return;
  brandingBefore = undefined;
  if (b.none) await prisma.tenantBranding.deleteMany({ where: { tenantId: b.tenantId } });
  else await prisma.tenantBranding.update({ where: { tenantId: b.tenantId }, data: { accentColor: b.accentColor } });
}

async function cleanup() {
  const ids = created.businesses;
  const steps = [
    ['saved views', () => prisma.savedView.deleteMany({ where: { OR: [{ customerId: { in: ids } }, { userId: { in: created.users } }] } })],
    ['api keys', () => prisma.apiKey.deleteMany({ where: { customerId: { in: ids } } })],
    ['enrolment tokens', () => prisma.deviceClaimToken.deleteMany({ where: { customerId: { in: ids } } })],
    ['endpoints', async () => {
      const eps = (await prisma.endpoint.findMany({ where: { customerId: { in: ids } }, select: { id: true } })).map((e) => e.id);
      await prisma.endpointCommand.deleteMany({ where: { endpointId: { in: eps } } }).catch(() => {});
      await prisma.endpointGroupMember.deleteMany({ where: { endpointId: { in: eps } } }).catch(() => {});
      await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: eps } } }).catch(() => {});
      return prisma.endpoint.deleteMany({ where: { id: { in: eps } } });
    }],
    // 0.262: session recordings (sessionRecordingsUi); segments and grants go with them (cascade).
    ['session recordings', async () => {
      await prisma.sessionRecordingDeviceKey.deleteMany({ where: { endpointId: { in: (await prisma.endpoint.findMany({ where: { customerId: { in: ids } }, select: { id: true } })).map((e) => e.id) } } });
      await prisma.sessionRecordingSetting.deleteMany({ where: { customerId: { in: ids } } });
      return prisma.sessionRecording.deleteMany({ where: { customerId: { in: ids } } });
    }],
    ['device groups', () => prisma.endpointGroup.deleteMany({ where: { customerId: { in: ids } } })],
    ['backups', () => prisma.backupConnection.deleteMany({ where: { customerId: { in: ids } } })],
    ['scripts', () => prisma.script.deleteMany({ where: { customerId: { in: ids } } })],
    ['branding', restoreBranding],
    ['record-page fixtures', async () => {
      // 0.153: the signed-document pages' records (seedSignedRecords).
      await prisma.automationPolicy.deleteMany({ where: { customerId: { in: ids } } });
      await prisma.patchPolicy.deleteMany({ where: { customerId: { in: ids } } });
      if (created.rollouts.length) await prisma.updateRollout.deleteMany({ where: { id: { in: created.rollouts } } });
      await prisma.softwareDeployment.deleteMany({ where: { customerId: { in: ids } } });
      await prisma.patchDeployment.deleteMany({ where: { customerId: { in: ids } } });
      await prisma.softwareCatalogEntry.deleteMany({ where: { customerId: { in: ids } } });
      return prisma.offboardingCase.deleteMany({ where: { customerId: { in: ids } } });
    }],
    ['sites', () => prisma.site.deleteMany({ where: { customerId: { in: ids } } })],
    ['MDM connectors', () => prisma.mdmConnector.deleteMany({ where: { customerId: { in: ids } } })],
    // 0.166: the accept-invite page's invitations (acceptInviteUi).
    ['invitations', () => prisma.invitation.deleteMany({ where: { invitedById: { in: created.users } } })],
    ['memberships', () => prisma.membership.deleteMany({ where: { OR: [{ customerId: { in: ids } }, { userId: { in: created.users } }] } })],
    ['businesses', () => prisma.customer.deleteMany({ where: { id: { in: ids } } })],
    ['users', () => prisma.user.deleteMany({ where: { id: { in: created.users } } })],
  ];
  for (const [what, fn] of steps) {
    try { await fn(); } catch (e) { console.error(`  cleanup (${what}): ${e.message.split('\n').filter(Boolean).pop()}`); }
  }
}

// ── Browser helpers ─────────────────────────────────────────────────────────
const VIEWPORTS = {
  desktop: { viewport: { width: 1440, height: 900 } },
  phone: { viewport: { width: 375, height: 812 }, hasTouch: true, isMobile: true, deviceScaleFactor: 2 },
};

/**
 * Everything a page reports that a person would never see: console errors,
 * uncaught exceptions, and failed same-origin requests. "Failed to load
 * resource" console lines are the browser's echo of a failed request, and
 * the request itself is what is judged (with its status and code), so only
 * the echo is dropped.
 */
// 0.72: this suite's API runs with MSA_GRANTS unset (off). The console must
// then make no request at all to a gated Managed Secure Access route — each
// would be a 404 on every device page view. 0.73 adds /msa/sessions and
// /msa/cutover-runs, and Devices → Managed sessions is visited below.
const msaGated = [];
let msaReadinessReads = 0;
function instrument(page) {
  page.problems = [];
  page.on('request', (r) => {
    if (!r.url().startsWith(WEB)) return;
    const u = r.url().slice(WEB.length);
    if (/\/api\/v1\/msa\/(managed|grants|sessions|cutover-runs)(\/|\?|$)/.test(u)) msaGated.push(`${r.method()} ${u}`);
    if (/\/api\/v1\/msa\/readiness\//.test(u)) msaReadinessReads++;
  });
  page.on('console', (m) => {
    if (m.type() !== 'error') return;
    const t = m.text();
    if (/^Failed to load resource:/.test(t)) return;
    page.problems.push({ kind: 'console', text: t });
  });
  page.on('pageerror', (e) => page.problems.push({ kind: 'uncaught', text: e.stack ?? e.message }));
  page.on('response', async (r) => {
    if (!r.url().startsWith(WEB) || r.status() < 400) return;
    const entry = { kind: 'http', status: r.status(), method: r.request().method(), url: r.url().slice(WEB.length) };
    page.problems.push(entry);
    try { entry.code = (await r.json())?.code; } catch { /* not JSON */ }
  });
  page.on('requestfailed', (r) => {
    // A navigation away aborts in-flight requests; that is not a fault.
    if (!r.url().startsWith(WEB) || /ERR_ABORTED/.test(r.failure()?.errorText ?? '')) return;
    page.problems.push({ kind: 'network', text: `${r.method()} ${r.url().slice(WEB.length)} ${r.failure()?.errorText}` });
  });
}
/** The problems since the last call, minus the ones this step provokes on purpose. */
function takeProblems(page, allow = () => false) {
  const all = page.problems.splice(0);
  return all.filter((p) => !allow(p));
}
const stepUp403 = (p) => p.kind === 'http' && p.status === 403 && p.code === 'STEP_UP_REQUIRED';
const fmtProblems = (ps) => ps.map((p) => (p.kind === 'http' ? `${p.method} ${p.url} → ${p.status}${p.code ? ` ${p.code}` : ''}` : `${p.kind}: ${p.text.split('\n').slice(0, 3).join(' | ')}`)).join('\n      ');

async function cleanCheck(page, label, allow) {
  await sleep(150);
  const ps = takeProblems(page, allow);
  check(ps.length === 0, `${label}: no console errors, exceptions or failed requests`, fmtProblems(ps));
}

async function hydrated(page) {
  await page.waitForFunction(() => document.documentElement.dataset.hydrated === '1', null, { timeout: 30_000 });
}
/** Network quiet and no "Loading…" left in the page. */
async function settled(page, timeout = 20_000) {
  await page.waitForLoadState('networkidle', { timeout }).catch(() => {});
  await page.waitForFunction(() => !/Loading…|Loading\.\.\.|Opening…/.test(document.querySelector('main')?.innerText ?? ''), null, { timeout }).catch(() => {});
}
async function go(page, href) {
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await page.goto(`${WEB}${href}`, { waitUntil: 'domcontentloaded', timeout: 30_000 });
  await hydrated(page);
  await settled(page);
  await a11yScan(page);
}

// ── Accessibility baseline (0.98, UX P0-8) ──────────────────────────────────
// axe once per page (by route), viewport and theme this suite visits through
// go(), compared with a11y-baseline.json (scripts/lib/a11y.mjs). A11Y=off skips
// it for a debugging run (and fails the run); A11Y_BASELINE=write rewrites the
// baseline from what this run found.
const A11Y_OFF = process.env.A11Y === 'off';
const A11Y_WRITE = process.env.A11Y_BASELINE === 'write';
const a11yBase = loadBaseline();
const a11yObserved = {};
const a11yLower = [];
let a11yScans = 0;
async function a11yScan(page) {
  if (A11Y_OFF) return;
  if (page.context().a11yCombo === null) return; // a width walk that axe does not cover (keyboardPass)
  const combo = page.context().a11yCombo ?? 'other';
  const key = `${combo} ${routeKey(page.url())}`;
  if (key in a11yObserved) return;
  a11yObserved[key] = {};
  let found;
  try { found = await scanPage(page); } catch (e) { check(false, `axe: ${key} could be scanned`, e.message); return; }
  a11yScans++;
  for (const v of found) a11yObserved[key][v.id] = v.nodes;
  if (A11Y_WRITE) return;
  const { problems, lower } = compare(key, found, a11yBase);
  check(problems.length === 0, `axe: ${key} has no violation beyond the baseline`, problems.join('\n      '));
  for (const l of lower) a11yLower.push(`${key}: ${l}`);
}
function a11yReport() {
  if (A11Y_OFF) { fail++; failures.push('A11Y=off: the accessibility scan was skipped'); return; }
  check(a11yScans >= 40, `axe scanned ${a11yScans} page views`);
  const total = (o) => Object.values(o).reduce((n, r) => n + Object.values(r).reduce((a, b) => a + b, 0), 0);
  console.log(`\n  axe: ${a11yScans} page views, ${total(a11yObserved)} violation nodes (baseline ${total(a11yBase)}; tolerance ${TOLERANCE(10)} on 10)`);
  if (A11Y_WRITE) { const t = writeBaseline(a11yObserved, a11yBase); console.log(`  axe: baseline written — ${JSON.stringify(t)}`); return; }
  if (a11yLower.length) console.log(`  axe: ${a11yLower.length} below the baseline (lower it with A11Y_BASELINE=write):\n    ${a11yLower.slice(0, 40).join('\n    ')}`);
}

/**
 * Sideways scroll: the document and <main> must not be wider than the
 * screen. The culprit is the outermost element that pokes out with no
 * scrolling container between it and <main>.
 */
async function overflow(page) {
  return page.evaluate(() => {
    const de = document.documentElement;
    const main = document.querySelector('main');
    const res = { doc: de.scrollWidth - de.clientWidth, main: main ? main.scrollWidth - main.clientWidth : 0, culprit: null };
    if ((res.doc > 1 || res.main > 1) && main) {
      const limit = Math.min(main.getBoundingClientRect().right, de.clientWidth) + 1;
      for (const el of main.querySelectorAll('*')) {
        const r = el.getBoundingClientRect();
        if (r.width === 0 || r.right <= limit) continue;
        if (getComputedStyle(el).position === 'fixed') continue;
        let a = el.parentElement, contained = false;
        while (a && a !== main) { if (/(auto|scroll|hidden|clip)/.test(getComputedStyle(a).overflowX)) { contained = true; break; } a = a.parentElement; }
        if (contained) continue;
        res.culprit = `<${el.tagName.toLowerCase()} class="${String(el.className).slice(0, 120)}"> right=${Math.round(r.right)} text="${(el.textContent ?? '').trim().slice(0, 60)}"`;
        break;
      }
      // Content spilling out of a box that is itself narrow enough (a long
      // unbreakable word): the deepest element whose content is wider than it.
      if (!res.culprit) {
        const spill = [...main.querySelectorAll('*')].filter((el) => el.scrollWidth > el.clientWidth + 1 && el.clientWidth > 0 && getComputedStyle(el).overflowX === 'visible').pop();
        if (spill) res.culprit = `content wider than <${spill.tagName.toLowerCase()} class="${String(spill.className).slice(0, 120)}"> (${spill.scrollWidth} > ${spill.clientWidth}) text="${(spill.textContent ?? '').trim().slice(0, 60)}"`;
      }
    }
    return res;
  });
}
async function noSideScroll(page, label) {
  const o = await overflow(page);
  check(o.doc <= 1 && o.main <= 1, `${label}: no sideways page scroll`, JSON.stringify(o));
}
/** WCAG 2.x contrast of two computed CSS colours ("rgb(…)"/"rgba(…)", opaque). */
const rgbOf = (c) => (c.match(/\d+(\.\d+)?/g) ?? ['0', '0', '0']).slice(0, 3).map(Number);
const relLum = (c) => { const [r, g, b] = rgbOf(c).map((v) => { const x = v / 255; return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4; }); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
const contrast = (a, b) => { const [x, y] = [relLum(a), relLum(b)].sort((m, n) => n - m); return (x + 0.05) / (y + 0.05); };
const lum = (rgb) => { const m = rgb.match(/\d+(\.\d+)?/g)?.map(Number) ?? [0, 0, 0]; return (0.2126 * m[0] + 0.7152 * m[1] + 0.0722 * m[2]) / 255; };
async function themeCheck(page, theme, label) {
  const { dark, bg } = await page.evaluate(() => ({ dark: document.documentElement.classList.contains('dark'), bg: getComputedStyle(document.body).backgroundColor }));
  check(dark === (theme === 'dark') && (theme === 'dark' ? lum(bg) < 0.25 : lum(bg) > 0.8), `${label}: the ${theme} theme from localStorage.theme`, `html.dark=${dark} body=${bg}`);
}
/** The device list's search is debounced: wait for the rows to match, not for the first row to appear. */
async function rowsSettle(page, n, not = false) {
  await page.waitForFunction(([k, neg]) => (document.querySelectorAll('tbody tr input[type=checkbox]').length === k) !== neg, [n, not], { timeout: 15_000 }).catch(() => {});
  await settled(page);
  return page.locator('tbody tr input[type=checkbox]').count();
}
const shot = (page, name) => page.screenshot({ path: path.join(OUT_DIR, `${name.replace(/\//g, '-')}.png`) }).catch(() => {});

async function newContext(browser, vp, theme) {
  const ctx = await browser.newContext({ ...VIEWPORTS[vp], extraHTTPHeaders: { 'x-forwarded-for': ip() } });
  ctx.a11yCombo = `${vp}/${theme}`;
  // The application's own theme store, set before any of its scripts run.
  await ctx.addInitScript((t) => { try { localStorage.setItem('theme', t); } catch { /* storage unavailable */ } }, theme);
  return ctx;
}

async function signIn(ctx, email, label, theme) {
  const page = await ctx.newPage();
  instrument(page);
  await go(page, '/login');
  // The detector itself, before it is trusted to report a clean page.
  await page.evaluate(() => { console.error('e2e-ui self-test'); setTimeout(() => { throw new Error('e2e-ui self-test'); }, 0); });
  await sleep(200);
  const self = takeProblems(page);
  check(self.some((p) => p.kind === 'console') && self.some((p) => p.kind === 'uncaught'), `${label}: a console error and an uncaught exception are both caught`, fmtProblems(self));
  await themeCheck(page, theme, `${label} sign-in page`);
  await noSideScroll(page, `${label} sign-in page`);
  await page.fill('input[type=email]', email);
  await page.fill('input[type=password]', PW);
  await Promise.all([page.waitForURL((u) => !u.pathname.startsWith('/login'), { timeout: 30_000 }), page.click('button[type=submit]')]);
  await hydrated(page);
  await settled(page);
  check(!new URL(page.url()).pathname.startsWith('/login') && await page.locator('[data-testid="top-bar"]').isVisible(), `${label} signs in and lands in the console`, page.url());
  // A signed-out visitor's /auth/me (and the like) answer 401 before sign-in: that is the sign-in page working.
  await cleanCheck(page, `${label} sign-in`, (p) => p.kind === 'http' && p.status === 401 && /^\/api\/v1\/auth\//.test(p.url));
  return page;
}

// ── The checks ──────────────────────────────────────────────────────────────

async function shellChecks(page, vp, label) {
  const trigger = page.locator('[data-testid="nav-drawer-trigger"]');
  const desktopNav = page.locator('nav[aria-label="Main"]').first();
  if (vp === 'desktop') {
    check(!(await trigger.isVisible()) && await desktopNav.isVisible(), `${label}: the sidebar sits beside the page and there is no menu button`);
    await addDeviceShortcut(page, desktopNav, label);
    return;
  }
  check(await trigger.isVisible() && !(await desktopNav.isVisible()), `${label}: no sidebar beside the page; a menu button in the top bar`);
  check(await trigger.getAttribute('aria-expanded') === 'false' && await trigger.getAttribute('aria-label') === 'Open menu', `${label}: the menu button is labelled and reports it is closed`);
  const drawer = page.locator('[data-testid="nav-drawer"]');
  await trigger.click();
  await drawer.waitFor({ state: 'visible', timeout: 10_000 });
  const a11y = await drawer.evaluate((el) => {
    const lab = el.getAttribute('aria-labelledby');
    return { role: el.getAttribute('role'), modal: el.getAttribute('aria-modal'), name: lab ? document.getElementById(lab)?.textContent : el.getAttribute('aria-label') };
  });
  check(a11y.role === 'dialog' && a11y.modal === 'true' && a11y.name === 'Main menu', `${label}: the drawer is a modal dialog named "Main menu"`, JSON.stringify(a11y));
  check(await trigger.getAttribute('aria-expanded') === 'true', `${label}: the menu button reports it is open`);
  const box = await drawer.boundingBox();
  check(box && box.x >= 0 && box.width <= 375 && box.height >= 700, `${label}: the drawer fits the screen`, JSON.stringify(box));
  check(await drawer.locator('nav[aria-label="Main"] [data-nav]').count() >= 3, `${label}: it holds the main menu`);
  {
    // 0.64: Add device is in the drawer too, inside its width (0.87: inside the Devices group).
    await openNavGroup(drawer, 'devices');
    const sc = drawer.locator('[data-testid="nav-shortcut-devices"]');
    const b = await sc.boundingBox().catch(() => null);
    check(await sc.isVisible() && await sc.getAttribute('href') === '/endpoints/enroll' && /Add device/.test(await sc.innerText()) && b && box && b.x >= box.x && b.x + b.width <= box.x + box.width + 0.5,
      `${label}: the drawer has an "Add device" link under Devices, inside the drawer`, JSON.stringify(b));
  }
  await shot(page, `${label}-drawer`);
  // Focus is inside and stays inside, both ways round.
  let escaped = 0;
  for (let i = 0; i < 40; i++) { await page.keyboard.press('Tab'); if (!(await drawer.evaluate((el) => el.contains(document.activeElement)))) escaped++; }
  for (let i = 0; i < 8; i++) { await page.keyboard.press('Shift+Tab'); if (!(await drawer.evaluate((el) => el.contains(document.activeElement)))) escaped++; }
  check(escaped === 0, `${label}: Tab and Shift+Tab keep focus inside the open drawer`, `${escaped} presses left it`);
  await page.keyboard.press('Escape');
  await drawer.waitFor({ state: 'hidden', timeout: 5_000 }).catch(() => {});
  check(!(await drawer.isVisible()) && await trigger.evaluate((el) => el === document.activeElement), `${label}: Esc closes it and focus returns to the menu button`);
  // A tap outside closes it.
  await trigger.click();
  await drawer.waitFor({ state: 'visible' });
  // Radix's DismissableLayer attaches its outside-pointerdown listener in a
  // setTimeout(0) after the dialog mounts, so a tap sent the instant the
  // drawer is visible can land before anything is listening — which is what
  // failed on a CI runner. Let a few tasks and two frames pass first.
  await page.evaluate(() => new Promise((r) => setTimeout(() => requestAnimationFrame(() => requestAnimationFrame(r)), 50)));
  await page.mouse.click(360, 600);
  await drawer.waitFor({ state: 'hidden', timeout: 5_000 }).catch(() => {});
  check(!(await drawer.isVisible()), `${label}: a tap outside closes it`);
  // Navigation closes it — to another page, and to the page already open.
  await trigger.click();
  await drawer.waitFor({ state: 'visible' });
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await openNavGroup(drawer, 'devices');
  await drawer.locator('[data-nav-item="/endpoints"]').click();
  await page.waitForURL((u) => u.pathname === '/endpoints', { timeout: 15_000 }).catch(() => {});
  await drawer.waitFor({ state: 'hidden', timeout: 5_000 }).catch(() => {});
  check(new URL(page.url()).pathname === '/endpoints' && !(await drawer.isVisible()), `${label}: following a menu link navigates and closes the drawer`, page.url());
  await settled(page);
  await trigger.click();
  await drawer.waitFor({ state: 'visible' });
  await openNavGroup(drawer, 'devices');
  await drawer.locator('[data-nav-item="/endpoints"]').click();
  await drawer.waitFor({ state: 'hidden', timeout: 5_000 }).catch(() => {});
  check(!(await drawer.isVisible()), `${label}: a link to the page already open closes it too`);
}

/** 0.87: menu groups are buttons that open; a page is a [data-nav-item] link inside one. */
async function openNavGroup(scope, id) {
  const g = scope.locator(`button[data-nav="${id}"]`).first();
  if (await g.count() && await g.getAttribute('aria-expanded') === 'false') await g.click();
}
async function openAllNavGroups(scope) {
  for (let i = 0; i < 12; i++) {
    const closed = scope.locator('button[data-nav][aria-expanded="false"]');
    if (!(await closed.count())) return;
    await closed.first().click();
  }
}
/** 0.87: device tabs sit in groups; open the group that holds a tab before clicking it. */
async function openTab(page, id) {
  const tab = page.locator(`[data-testid="tab-${id}"]`);
  if (!(await tab.isVisible().catch(() => false))) {
    const g = page.locator(`[data-testid="workspace-groups"] [data-tabs~="${id}"]`).first();
    if (await g.count()) await g.click();
    await tab.waitFor({ timeout: 10_000 }).catch(() => {});
  }
  await tab.click();
}

/**
 * 0.64: "Add device" is a link of its own in the sidebar, under Devices (until
 * now it was only a tab on the Devices pages). It opens the flow, and is the
 * highlighted row there instead of Devices.
 */
async function addDeviceShortcut(page, nav, label) {
  await openNavGroup(nav, 'devices');
  const sc = nav.locator('[data-testid="nav-shortcut-devices"]');
  const devices = nav.locator('[data-nav-item="/endpoints"]');
  const sb = await sc.boundingBox().catch(() => null), db = await devices.boundingBox().catch(() => null);
  check(await sc.isVisible() && await sc.getAttribute('href') === '/endpoints/enroll' && (await sc.innerText()).trim() === 'Add device',
    `${label}: the sidebar has an "Add device" link`, await sc.innerText().catch(() => 'missing'));
  check(sb && db && sb.y > db.y && Math.abs(sb.x - db.x) <= 1, `${label}: it sits in the Devices group, under All devices`, JSON.stringify({ sb, db }));
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await sc.click();
  await page.waitForURL((u) => u.pathname === '/endpoints/enroll', { timeout: 15_000 }).catch(() => {});
  await page.locator('[data-testid="add-device-flow"]').waitFor({ timeout: 15_000 }).catch(() => {});
  check(new URL(page.url()).pathname === '/endpoints/enroll' && await page.locator('[data-testid="add-device-flow"]').isVisible(), `${label}: it opens Add device`, page.url());
  check(await sc.getAttribute('aria-current') === 'page' && await devices.getAttribute('aria-current') !== 'page',
    `${label}: there it is the highlighted row, not All devices`, await devices.getAttribute('aria-current').catch(() => ''));
  await settled(page);
}

async function mainPagesSweep(page, f, vp, label) {
  // The pages a person reaches from the menu, plus the hub tabs: taken from
  // the menu itself, so a page added to it is swept without editing this.
  let hrefs;
  if (vp === 'phone') {
    await page.locator('[data-testid="nav-drawer-trigger"]').click();
    const drawer = page.locator('[data-testid="nav-drawer"]');
    await drawer.waitFor({ state: 'visible' });
    await openAllNavGroups(drawer);
    hrefs = await drawer.locator('a[href^="/"]').evaluateAll((els) => els.map((e) => e.getAttribute('href')));
    await page.keyboard.press('Escape');
    await drawer.waitFor({ state: 'hidden' });
  } else {
    await openAllNavGroups(page.locator('nav[aria-label="Main"]').first());
    hrefs = await page.locator('aside a[href^="/"]').evaluateAll((els) => els.map((e) => e.getAttribute('href')));
  }
  const extra = ['/my-computers', '/sessions', '/quick-connect', '/patching', '/endpoints/enroll', '/endpoints/new', '/settings/api-keys', '/settings/monitoring', '/settings/client-updates', '/reports/agent-coverage', '/reports/offline-time', '/reports/patch-compliance', '/reports/alert-frequency',
    // 0.35: the pages that had no side padding, and a page under each.
    '/automation/scripts', `/automation/scripts/${f.script.id}`, '/automation/software', '/reports/schedules',
    // 0.87: every pre-0.87 menu URL (docs/NAVIGATION_MIGRATION.md's table) still opens.
    ...OLD_ROUTES];
  const all = [...new Set([...hrefs, ...extra])].filter((h) => !/^\/(docs|help)\//.test(h));
  check(all.length >= 15, `${label}: ${all.length} main pages to sweep`);
  const bad = [], noisy = [], unpadded = [], noHeading = [];
  // 0.35: the page's own heading must sit inside a side gutter — p-4 is 16 px,
  // p-6 24 px; the Patching and Script library pages had none (0 px), their
  // title against the menu on desktop and the screen edge on a phone.
  const minPad = 12;
  for (const href of all) {
    await go(page, href);
    const o = await overflow(page);
    if (o.doc > 1 || o.main > 1) bad.push(`${href}: ${JSON.stringify(o)}`);
    const pad = await page.evaluate(() => {
      const main = document.querySelector('main');
      const h = main?.querySelector('h1');
      if (!main || !h) return null;
      const m = main.getBoundingClientRect(), r = h.getBoundingClientRect();
      return { left: Math.round(r.left - m.left), right: Math.round(m.right - r.right) };
    });
    if (pad === null) noHeading.push(href);
    else if (pad.left < minPad) unpadded.push(`${href}: heading ${pad.left} px from the left of the page`);
    const ps = takeProblems(page);
    if (ps.length) noisy.push(`${href}: ${fmtProblems(ps)}`);
  }
  check(bad.length === 0, `${label}: none of them scrolls sideways`, bad.join('\n      '));
  check(unpadded.length === 0, `${label}: every page's heading sits inside the side padding (${all.length - noHeading.length} measured${noHeading.length ? `; no h1 on ${noHeading.join(', ')}` : ''})`, unpadded.join('\n      '));
  check(noisy.length === 0, `${label}: none of them logs an error or fails a request`, noisy.join('\n      '));
}

async function devicesAndWorkspace(page, f, vp, label) {
  await go(page, '/endpoints');
  const search = page.locator('input[aria-label="Search devices"]');
  await search.fill(`${TAG}-WS`);
  const row = page.locator(`table a[href="/endpoints/${f.main.id}"]`);
  const rows = await rowsSettle(page, 5);
  check(rows === 5, `${label}: the device list finds the five ${TAG}-WS devices`, `rows ${rows}`);
  // 0.68: Health in words, never "None".
  const health = await page.locator('table [data-health]').evaluateAll((els) => els.map((e) => e.getAttribute('data-health')));
  check(health.length === 5 && health.every((h) => ['healthy', 'warning', 'issues', 'unknown'].includes(h)), `${label}: Health says healthy, warning, issues or unknown for each`, health.join(','));
  // 0.70: each Health label opens that computer's Monitoring tab.
  const healthLinks = await page.locator('table a[data-testid="health-link"]').evaluateAll((els) => els.map((e) => e.getAttribute('href')));
  check(healthLinks.length === 5 && healthLinks.every((h) => /^\/endpoints\/[^/?]+\?tab=monitoring$/.test(h ?? '')), `${label}: every Health label links to its computer's Monitoring tab`, healthLinks.join(','));
  const flagged = health.filter((h) => h === 'warning' || h === 'issues').length;
  const clears = await page.locator('table [data-testid="clear-alerts"]').count();
  check(clears === flagged, `${label}: Clear is offered beside each Warning or Issues label and nowhere else`, `clear ${clears}, flagged ${flagged}`);
  if (vp === 'phone') {
    const table = await page.locator('table').first().evaluate((t) => ({ table: t.scrollWidth, box: t.parentElement.clientWidth, scrolls: getComputedStyle(t.parentElement).overflowX }));
    check(table.table > table.box && /auto|scroll/.test(table.scrolls), `${label}: the wide table scrolls inside its own container`, JSON.stringify(table));
  }
  await noSideScroll(page, `${label} device list`);
  await shot(page, `${label}-devices`);
  await cleanCheck(page, `${label} device list`);

  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await row.click();
  await page.waitForURL((u) => u.pathname === `/endpoints/${f.main.id}`, { timeout: 15_000 });
  await page.locator('[data-testid="workspace-tabs"]').waitFor({ timeout: 20_000 });
  await settled(page);
  check(await page.locator('main').innerText().then((t) => t.includes(`${TAG}-WS-01`)), `${label}: the device opens on its workspace`);
  // 0.87: the tabs are in groups; the group row lists every tab (data-tabs), the tab list only the open group's.
  const tabs = (await page.locator('[data-testid="workspace-groups"] [data-tabs]').evaluateAll((els) => els.map((e) => e.getAttribute('data-tabs')))).join(' ').split(' ').filter(Boolean);
  const expected = ['overview', 'performance', 'monitoring', 'security', 'software', 'processes', 'services', 'network', 'patches', 'events', 'diagnostics', 'actions', 'history'];
  check(expected.every((t) => tabs.includes(t)), `${label}: all thirteen workspace tabs for a Windows agent (0.122 added Security)`, tabs.join(','));
  // 0.191.4: the tab strips fit their own height. The open section's strip
  // was h-9 (36 px) holding 40 px of tabs, and as an overflow-x box it then
  // scrolled vertically too, drawing both scroll bars under the sections.
  const strips = await page.evaluate(() => ['[data-testid="workspace-groups"]', '[data-testid="workspace-tabs"]', '[data-testid="workspace-tabs"]'].map((sel, i) => {
    const e = i === 2 ? document.querySelector(sel)?.parentElement : document.querySelector(sel);
    return e ? { sel: i === 2 ? 'tabs wrapper' : sel, h: e.clientHeight, sh: e.scrollHeight, w: e.clientWidth, sw: e.scrollWidth } : null;
  }));
  const wide = (page.viewportSize()?.width ?? 0) >= 1200;
  check(strips.every((x) => x && x.sh <= x.h && (!wide || x.sw <= x.w)), `${label}: the section and tab strips never scroll vertically${wide ? ', nor sideways at this width' : ''}`, JSON.stringify(strips));
  // 0.88 (P1-2): the compact header, checked by what it changed rather than
  // by a total that a device's own messages and agent buttons legitimately
  // lengthen: the identity row (name, status, customer, site, last seen) is
  // at most two lines on a desktop and a few on a phone; Connect, Terminal,
  // Tools and More are one row at both widths; and on a phone the attention
  // chips are one row that scrolls sideways instead of stacking.
  const geo = await page.evaluate(() => {
    const h = (sel) => Math.round(document.querySelector(sel)?.getBoundingClientRect().height ?? 0);
    const btns = [...document.querySelectorAll('[data-testid="device-actions"] :is([data-testid="action-connect"], [data-testid="action-terminal"], [data-testid="action-tools"], [data-testid="action-more"])')]
      .filter((e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; })
      .map((e) => Math.round(e.getBoundingClientRect().top));
    const chips = [...document.querySelectorAll('[data-testid="attention-strip"] > *')].map((e) => Math.round(e.getBoundingClientRect().top));
    return { identity: h('[data-testid="device-identity"]'), rows: new Set(btns).size, buttons: btns.length, chipRows: new Set(chips).size, chips: chips.length };
  });
  // Two lines on a desktop: a long status ("Reachable (RustDesk) · agent silent 57 min" with its
  // stale mark) wraps the facts under the name, which is fine.
  const identityMax = vp === 'phone' ? 150 : 64;
  check(geo.identity > 0 && geo.identity <= identityMax, `${label}: the identity row (name, status, customer, site, last seen) takes at most ${identityMax} px (compact header, 0.88)`, JSON.stringify(geo));
  check(geo.buttons >= 3 && geo.rows === 1, `${label}: Connect, Terminal, Tools and More are one row${vp === 'phone' ? '; Diagnose, Run action and Patch are in More' : ''}`, JSON.stringify(geo));
  if (vp === 'phone') check(geo.chips > 0 && geo.chipRows === 1, `${label}: on a phone the attention chips are one row that scrolls, not a stack`, JSON.stringify(geo));
  check(await page.locator('[data-testid="device-actions"] [data-testid="header-full-agent"]').count() === 0, `${label}: no green "Full agent" chip in the header`);
  await cleanCheck(page, `${label} workspace`);
  // What each tab must show from the fixtures, so "renders" means rendered.
  const proof = {
    overview: (t) => t.includes('Contoso') || t.includes('Windows 11'),
    performance: async () => (await page.locator('[data-testid="performance-tab"] svg').count()) > 0,
    // 0.122: both scores, each a number or "Not enough evidence", with a band in words, and the findings card.
    security: async () => (await page.locator('[data-testid="score-posture-band"]').count()) === 1 && (await page.locator('[data-testid="score-health-band"]').count()) === 1
      && (await page.locator('[data-testid="security-tab"]').innerText()).includes('Security findings'),
    processes: (t) => t.includes('explorer') && t.includes('OUTLOOK'),
    services: (t) => t.includes('Print Spooler'),
    network: (t) => t.includes('Intel(R) Ethernet Connection I219-LM'),
  };
  for (const t of tabs) {
    await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
    await openTab(page, t);
    const panel = page.locator('[role="tabpanel"][data-state="active"]');
    await panel.waitFor({ timeout: 10_000 });
    await settled(page, 12_000);
    const text = (await panel.innerText().catch(() => '')).trim();
    const p = proof[t];
    const ok = p ? await p(text) : text.length > 0;
    check(ok && await page.locator(`[data-testid="tab-${t}"]`).getAttribute('aria-selected') === 'true', `${label}: the ${t} tab renders${p ? ' the fixture data' : ''}`, text.slice(0, 200));
    // 0.88: every tab showing reported state says how old it is, in one place;
    // the others (request lists, live views) say nothing there.
    const FRESH = { overview: 'Inventory collected', software: 'Inventory collected', performance: 'Last check-in', monitoring: 'Last monitoring report', patches: 'Update scan', processes: 'Snapshot taken', services: 'Snapshot taken', network: 'Snapshot taken' };
    const fl = page.locator('[data-testid="freshness"]');
    if (FRESH[t]) {
      await fl.first().waitFor({ timeout: 10_000 }).catch(() => {});
      const ft = await fl.first().innerText().catch(() => '');
      const verdict = await fl.first().getAttribute('data-verdict').catch(() => null);
      check(await fl.count() === 1 && ft.includes(FRESH[t]) && ['fresh', 'stale', 'none', 'unknown'].includes(verdict ?? '') && (verdict === 'unknown' ? /not reported yet/.test(ft) : /ago|just now/.test(ft)),
        `${label}: the ${t} tab says how old its data is (${FRESH[t]})`, `${ft} [${verdict}]`);
    } else {
      check(await fl.count() === 0, `${label}: the ${t} tab has no freshness line (its rows carry their own times)`);
    }
    if (vp === 'phone') await noSideScroll(page, `${label} ${t} tab`);
    if (['performance', 'processes', 'network'].includes(t)) await shot(page, `${label}-tab-${t}`);
    await cleanCheck(page, `${label} ${t} tab`);
  }
  if (vp === 'desktop' && !namingChecked) { namingChecked = true; await deviceNaming(page, f, label); }
}

// 0.68: Rename, aliases and notes on the device page, once, then put back.
let namingChecked = false;
async function deviceNaming(page, f, label) {
  const before = await prisma.endpoint.findUnique({ where: { id: f.main.id }, select: { name: true, description: true } });
  await openTab(page, 'overview');
  await settled(page);
  await page.locator('[data-testid="rename-device"]').click();
  const dlg = page.locator('[data-testid="rename-dialog"]');
  await dlg.waitFor({ timeout: 10_000 });
  check(await page.locator('[data-testid="rename-name"]').inputValue() === before.name, `${label}: Rename opens with the current name`);
  const nick = `${TAG} Front desk`;
  await page.locator('[data-testid="rename-name"]').fill(nick);
  await page.locator('[data-testid="rename-description"]').fill('Reception, by the window');
  await page.locator('[data-testid="rename-save"]').click();
  await dlg.waitFor({ state: 'hidden', timeout: 10_000 }).catch(() => {});
  // Wait for the new text, not just the element: the old description is already on the page, so
  // waiting for the element alone read the header before it refreshed (seen once in CI after 0.85.1).
  await page.waitForFunction((n) => {
    const h = document.querySelector('[data-testid="device-header"] h1');
    const d = document.querySelector('[data-testid="device-description"]');
    return h?.textContent?.trim() === n && d?.textContent?.trim() === 'Reception, by the window';
  }, nick, { timeout: 15_000 }).catch(() => {});
  const h1 = await page.locator('[data-testid="device-header"] h1').innerText().catch(() => '');
  const desc = await page.locator('[data-testid="device-description"]').innerText().catch(() => '');
  check(h1 === nick && desc === 'Reception, by the window', `${label}: the new name and description show in the header`, JSON.stringify({ h1, desc }));
  const audit = await prisma.activityLog.findFirst({ where: { action: 'ENDPOINT_UPDATED', resourceId: f.main.id }, orderBy: { createdAt: 'desc' } });
  check(audit?.metadata?.renamed?.before === before.name && audit?.metadata?.renamed?.after === nick && audit?.metadata?.descriptionChanged === true
    && !JSON.stringify(audit?.metadata).includes('Reception'), `${label}: the rename is audited, before and after, without the description's text`, JSON.stringify(audit?.metadata));

  // settled() waits for the page's first load only; after a click, wait for what the click must produce.
  const shows = (sel, text) => page.locator(sel, { hasText: text }).first().waitFor({ timeout: 15_000 }).then(() => true, () => false);
  await page.locator('[data-testid="alias-add"]').click();
  await page.locator('[data-testid="alias-input"]').fill('FRONT-PC');
  await page.locator('[data-testid="alias-input"]').press('Enter');
  check(await shows('[data-testid="device-aliases"]', 'FRONT-PC'), `${label}: an alias is added in place`);
  await page.locator('[data-testid="alias-add"]').click();
  await page.locator('[data-testid="alias-input"]').fill('front-pc');
  await page.locator('[data-testid="alias-input"]').press('Enter');
  check(await shows('[data-testid="device-aliases"]', 'already has the alias'), `${label}: the same alias in another case is refused, with the reason`);
  await page.locator('button[aria-label="Remove alias FRONT-PC"]').click();
  const gone = await page.locator('button[aria-label="Remove alias FRONT-PC"]').waitFor({ state: 'detached', timeout: 15_000 }).then(() => true, () => false);
  check(gone && (await prisma.endpointAlias.count({ where: { endpointId: f.main.id, alias: 'FRONT-PC' } })) === 0, `${label}: and removed`);

  await page.locator('[data-testid="overview-note-input"]').fill(`${TAG} replaced the dock`);
  await page.locator('[data-testid="overview-note-add"]').click();
  check(await shows('[data-testid="overview-notes"]', `${TAG} replaced the dock`), `${label}: a note is added from the Overview`);
  // The refused duplicate alias is the one failed request this section causes, on purpose.
  await cleanCheck(page, `${label} device naming`, (p) => (p.kind === 'http' && p.status === 409 && p.code === 'ALIAS_EXISTS') || (p.kind !== 'http' && /409/.test(p.text ?? '')));
  await prisma.endpoint.update({ where: { id: f.main.id }, data: { name: before.name, description: before.description } });
  await page.reload();
  await page.locator('[data-testid="workspace-tabs"]').waitFor({ timeout: 20_000 });
}

async function savedViewAndBulk(page, f, vp, label) {
  await go(page, '/endpoints');
  const search = page.locator('input[aria-label="Search devices"]');
  await search.fill(`${TAG}-WS-0`);
  await rowsSettle(page, 5);
  // Save it.
  const name = `${TAG} ${label}`.slice(0, 60);
  await page.getByRole('button', { name: /^Views$/ }).click();
  await page.getByRole('menuitem', { name: 'Save current view…' }).click();
  const dlg = page.getByRole('dialog', { name: 'Save this view' });
  await dlg.waitFor();
  const dbox = await dlg.boundingBox();
  check(dbox && dbox.x >= 0 && dbox.x + dbox.width <= VIEWPORTS[vp].viewport.width + 0.5, `${label}: the save-view dialog fits the screen`, JSON.stringify(dbox));
  await dlg.locator('input:not([type=checkbox])').fill(name);
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await dlg.getByRole('button', { name: 'Save' }).click();
  await dlg.waitFor({ state: 'hidden', timeout: 10_000 }).catch(() => {});
  let saved = null;
  for (let i = 0; i < 20 && !saved; i++) { saved = await prisma.savedView.findFirst({ where: { userId: f.admin.id, name } }); if (!saved) await sleep(250); }
  check(!!saved && JSON.stringify(saved.filters).includes(`${TAG}-WS-0`), `${label}: saving a view stores the filters under its name`, JSON.stringify(saved?.filters));
  // Clear, then open it again.
  await search.fill('');
  await rowsSettle(page, 5, true);
  await page.getByRole('button', { name: new RegExp(`^(Views|${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')})$`) }).click();
  await page.getByRole('menuitem').filter({ has: page.getByRole('button', { name: `Delete view ${name}` }) }).click();
  const n = await rowsSettle(page, 5);
  check(await search.inputValue() === `${TAG}-WS-0` && n === 5, `${label}: opening the view restores its search and rows`, await search.inputValue());
  await cleanCheck(page, `${label} saved view`);

  // Bulk selection.
  await page.getByRole('checkbox', { name: `Select ${TAG}-WS-01` }).check();
  await page.getByRole('checkbox', { name: `Select ${TAG}-WS-02` }).check();
  const bar = page.getByRole('region', { name: 'Bulk actions' });
  await bar.waitFor({ timeout: 5_000 });
  check((await bar.innerText()).includes('2 selected'), `${label}: two rows selected shows the bulk bar with the count`);
  if (vp === 'phone') { const b = await bar.boundingBox(); check(b && b.x + b.width <= 375.5, `${label}: the bulk bar wraps within the screen`, JSON.stringify(b)); }
  await noSideScroll(page, `${label} bulk bar`);
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await bar.getByRole('button', { name: /Refresh inventory/ }).click();
  const result = page.getByRole('dialog').filter({ hasText: /of 2 done/ });
  await result.waitFor({ timeout: 15_000 }).catch(() => {});
  check(await result.isVisible() && /2 of 2 done/.test(await result.innerText()), `${label}: Refresh inventory reports what the server did with each`, await result.innerText().catch(() => ''));
  await shot(page, `${label}-bulk-result`);
  await page.keyboard.press('Escape');
  await result.waitFor({ state: 'hidden' }).catch(() => {});
  // 0.54: Schedule restart… — the options, the RustDesk exception never ticked by default, the signed-in note. Cancelled: nothing is requested.
  const restartBtn = bar.locator('[data-testid="bulk-restart"]');
  if (await restartBtn.isVisible().catch(() => false)) {
    await restartBtn.click();
    const rd = page.getByRole('dialog').filter({ has: page.locator('[data-testid="restart-options"]') });
    await rd.waitFor({ timeout: 10_000 }).catch(() => {});
    const exc = rd.locator('[data-testid="restart-ignore-remote-session"]');
    check(await rd.isVisible() && !(await exc.isChecked()) && !(await rd.locator('[data-testid="restart-only-if-required"]').isChecked())
      && /Restart even if a technician is connected through RustDesk \(their session is dropped\)/.test(await rd.innerText())
      && /A signed-in user does not stop the restart\. They see the 15-minute warning, and unsaved work is lost\./.test(await rd.innerText()),
      `${label}: bulk Schedule restart offers the RustDesk exception unticked, and says a signed-in user does not stop it`, (await rd.innerText().catch(() => '')).slice(0, 300));
    await rd.locator('[data-testid="schedule-later"]').check();
    check(await rd.locator('[data-testid="schedule-at"]').isVisible() && await rd.locator('[data-testid="restart-when-note"]').isVisible(), `${label}: a restart can be given a date, time and zone`);
    await exc.check();
    check(/do(es)? not stop it either|the warning still shows/.test(await rd.locator('[data-testid="restart-signed-in-note"]').innerText()), `${label}: ticking the exception says the warning still shows`);
    check(await rd.locator('[data-testid="bulk-restart-submit"]').isDisabled(), `${label}: no restart is requested without a reason`);
    if (vp === 'phone') { const b = await rd.boundingBox(); check(b && b.x >= 0 && b.x + b.width <= 375.5, `${label}: the restart dialog fits the screen`, JSON.stringify(b)); }
    await shot(page, `${label}-bulk-restart`);
    await rd.getByRole('button', { name: 'Cancel' }).click();
    await rd.waitFor({ state: 'hidden', timeout: 5_000 }).catch(() => {});
  } else check(false, `${label}: the bulk bar offers Schedule restart… to someone who can edit computers`);
  await page.getByRole('checkbox', { name: 'Select every device on this page' }).check();
  check((await bar.innerText()).includes('5 selected'), `${label}: the header checkbox selects every device on the page`);
  await bar.getByRole('button', { name: /Clear selection/ }).click();
  await bar.waitFor({ state: 'hidden', timeout: 5_000 }).catch(() => {});
  check(!(await bar.isVisible()), `${label}: Clear selection removes the bar`);
  await cleanCheck(page, `${label} bulk selection`);
}

async function palette(page, f, vp, label) {
  await go(page, '/dashboard');
  const pal = page.locator('[data-testid="global-search"]');
  if (vp === 'desktop') await page.keyboard.press('Control+k');
  else await page.locator('[data-testid="global-search-trigger"]').click();
  await pal.waitFor({ timeout: 5_000 });
  check(await page.locator('[data-testid="global-search-input"]').evaluate((el) => el === document.activeElement), `${label}: ${vp === 'desktop' ? 'Ctrl+K' : 'the search button'} opens the palette with the input focused`);
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await page.locator('[data-testid="global-search-input"]').pressSequentially(`${TAG}-WS-01`, { delay: 20 });
  const opt = page.locator('[data-group="computers"] [role="option"]');
  await opt.first().waitFor({ timeout: 15_000 }).catch(() => {});
  check(await opt.count() === 1, `${label}: the palette finds the device`, `options ${await opt.count()}`);
  const b = await pal.boundingBox();
  const vw = VIEWPORTS[vp].viewport;
  check(b && b.x >= 0 && b.x + b.width <= vw.width + 0.5 && b.y + b.height <= vw.height + 0.5, `${label}: the palette fits the screen`, JSON.stringify(b));
  await shot(page, `${label}-palette`);
  await page.keyboard.press('Enter');
  await page.waitForURL((u) => u.pathname === `/endpoints/${f.main.id}`, { timeout: 15_000 }).catch(() => {});
  check(new URL(page.url()).pathname === `/endpoints/${f.main.id}` && !(await pal.isVisible()), `${label}: Enter opens the device and closes the palette`, page.url());
  await settled(page);
  await page.keyboard.press('Control+k');
  await pal.waitFor({ timeout: 5_000 }).catch(() => {});
  await page.keyboard.press('Escape');
  await pal.waitFor({ state: 'hidden', timeout: 5_000 }).catch(() => {});
  check(!(await pal.isVisible()), `${label}: Esc closes the palette`);
  await cleanCheck(page, `${label} search palette`);
}

const stepUpDialog = (page) => page.getByRole('dialog').filter({ hasText: 'Confirm it’s you' }).or(page.getByRole('dialog').filter({ hasText: "Confirm it's you" }));

// 0.208 (§202): a Windows install link made while the server publishes no
// signed agent shows the reason in step 3 and no .exe, .msi or command.
async function windowsWithoutSignedAgent(page, f, label) {
  await go(page, '/endpoints/enroll');
  await page.locator('#ad-business').selectOption(f.A.id);
  await page.getByRole('radio', { name: /Everyone at the customer/ }).check();
  await page.locator('[data-testid="place-next"]').click();
  await page.getByRole('radio', { name: /Windows/ }).first().check();
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await page.locator('[data-testid="make-link"]').click();
  const dlg = stepUpDialog(page);
  if (await dlg.waitFor({ timeout: 5_000 }).then(() => true).catch(() => false)) {
    await dlg.locator('#stepup-value').fill(PW);
    await dlg.getByRole('button', { name: 'Confirm' }).click();
    await dlg.waitFor({ state: 'hidden', timeout: 10_000 }).catch(() => {});
  }
  const cmd = page.locator('[data-testid="step-command"][data-step-state="active"]');
  await cmd.locator('[data-testid="windows-needs-signed-agent"]').waitFor({ timeout: 15_000 }).catch(() => {});
  check(await cmd.locator('[data-testid="windows-needs-signed-agent"]').isVisible() && !(await cmd.locator('[data-testid="download-installer"]').isVisible())
    && !(await cmd.locator('[data-testid="download-msi"]').isVisible()) && !(await cmd.locator('[data-testid="copy-command"]').isVisible()),
  `${label}: with no signed agent published, a Windows link offers no .exe, .msi or command, and says why (0.208)`);
}

async function addDevice(page, f, vp, label) {
  // 0.208 (§202, sec.legacy-enrollment-closed): Add device draws no Windows
  // command unless the server publishes the signed agent, so the Windows
  // checks below run with the suite's own signed release switched on.
  // Without RELEASE_BIN there is none: the page must say why (the note), and
  // the download checks are not run, which fails under CI as the other
  // signed-release checks do.
  const signedOn = signedRelease(true);
  if (!signedOn) {
    await windowsWithoutSignedAgent(page, f, label);
    // Not run is not passed: under CI it fails; elsewhere it is reported as not run.
    if (process.env.CI) check(false, `${label}: the Windows download checks need a signed release: set RELEASE_BIN to the rem0te-release tool (CI's e2e job builds it)`);
    else console.log(`  - ${label}: NOT RUN: the Windows download checks need RELEASE_BIN`);
    return;
  }
  await go(page, '/endpoints/enroll');
  await noSideScroll(page, `${label} Add device`);
  await page.locator('#ad-business').selectOption(f.A.id);
  await page.getByRole('radio', { name: /Everyone at the customer/ }).check();
  await page.locator('[data-testid="place-next"]').click();
  await page.getByRole('radio', { name: /Windows/ }).first().check();
  const before = await prisma.deviceClaimToken.count({ where: { customerId: f.A.id } });
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await page.locator('[data-testid="make-link"]').click();
  const dlg = stepUpDialog(page);
  await dlg.waitFor({ timeout: 10_000 }).catch(() => {});
  check(await dlg.isVisible() && /make an install link/.test(await dlg.innerText()), `${label}: making an install link asks to confirm it's you, and says why`, await dlg.innerText().catch(() => ''));
  if (vp === 'phone') { const b = await dlg.boundingBox(); check(b && b.x >= 0 && b.x + b.width <= 375.5, `${label}: the step-up dialog fits the screen`, JSON.stringify(b)); }
  await shot(page, `${label}-stepup`);
  await page.keyboard.press('Escape');
  await dlg.waitFor({ state: 'hidden', timeout: 5_000 }).catch(() => {});
  await page.locator('[data-testid="create-stepup-cancelled"]').waitFor({ timeout: 10_000 }).catch(() => {});
  check(await page.locator('[data-testid="create-stepup-cancelled"]').isVisible() && await prisma.deviceClaimToken.count({ where: { customerId: f.A.id } }) === before,
    `${label}: cancelling makes no link and says so, keeping the choices`);
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await page.locator('[data-testid="make-link"]').click();
  await dlg.waitFor({ timeout: 10_000 });
  await dlg.locator('#stepup-value').fill(PW);
  await dlg.getByRole('button', { name: 'Confirm' }).click();
  await dlg.waitFor({ state: 'hidden', timeout: 10_000 }).catch(() => {});
  const cmd = page.locator('[data-testid="step-command"][data-step-state="active"]');
  await cmd.waitFor({ timeout: 15_000 }).catch(() => {});
  check(await cmd.isVisible() && await prisma.deviceClaimToken.count({ where: { customerId: f.A.id } }) === before + 1, `${label}: confirming makes exactly one link and shows the install command`);
  // 0.64: the installer is a real download, and the command is its own tab.
  const dl = cmd.locator('[data-testid="download-installer"]');
  const href = await dl.getAttribute('href').catch(() => null);
  check(await dl.isVisible() && /Download \.exe/.test(await dl.innerText()) && /\/api\/v1\/public\/install\/windows\.exe\?token=[0-9a-f]{64}$/.test(href ?? '') && await dl.getAttribute('download') === 'install-reboot-remote.exe',
    `${label}: Windows opens on a "Download .exe" button for the link just made`, href ?? 'no button');
  check(await cmd.locator('[data-testid="copy-link"]').innerText().catch(() => '') === href, `${label}: the same link is there to copy and send`);
  // 0.65: Download .msi beside it, the silent msiexec line with this link's
  // token, and the honest note. The button fetches; a server that cannot
  // build one says so in the page instead of saving an error as a file.
  const token = (href ?? '').split('token=')[1] ?? '\0';
  const note = await cmd.locator('[data-testid="msi-note"]').innerText().catch(() => '');
  check(await cmd.locator('[data-testid="download-msi"]').isVisible() && /Download \.msi/.test(await cmd.locator('[data-testid="download-msi"]').innerText()),
    `${label}: a "Download .msi" button sits next to Download .exe`);
  check(await cmd.locator('[data-testid="copy-msiexec"]').innerText().catch(() => '') === `msiexec /i rem0te.msi TOKEN=${token} /qn`,
    `${label}: the silent install line is msiexec /i rem0te.msi TOKEN=<this link's token> /qn, ready to copy`);
  check(/has not yet been run on real Windows/.test(note) && /never the agent/.test(note) && /deployment key/.test(note),
    `${label}: the note says the .msi has not run on real Windows, that uninstalling it leaves the agent, and points to deployment keys`, note);
  if (vp === 'desktop') {
    const haveTools = existsSync('/usr/bin/wixl') && existsSync('/usr/bin/msibuild');
    if (haveTools) {
      const [dlEvent] = await Promise.all([page.waitForEvent('download', { timeout: 30_000 }).catch(() => null), cmd.locator('[data-testid="download-msi"]').click()]);
      check(dlEvent?.suggestedFilename() === 'rem0te.msi' && !(await cmd.locator('[data-testid="msi-error"]').isVisible()),
        `${label}: with a signed agent published, Download .msi saves rem0te.msi`, dlEvent?.suggestedFilename() ?? 'no download');
      if (dlEvent) await dlEvent.delete().catch(() => {});
    } else {
      await cmd.locator('[data-testid="download-msi"]').click();
      await page.waitForFunction(() => /msitools/.test(document.querySelector('[data-testid="msi-error"]')?.textContent ?? ''), null, { timeout: 15_000 }).catch(() => {});
      check(!process.env.CI && /msitools/.test(await cmd.locator('[data-testid="msi-error"]').innerText().catch(() => '')),
        `${label}: without msitools on the server the page says so (under CI msitools must be installed)`);
    }
  }
  const dlBox = await dl.boundingBox();
  if (vp === 'phone') check(dlBox && dlBox.x >= 0 && dlBox.x + dlBox.width <= 375.5, `${label}: the download button fits the screen`, JSON.stringify(dlBox));
  await cmd.locator('[data-testid="tab-command"]').click();
  const cmdText = await cmd.locator('[data-testid="copy-command"]').innerText().catch(() => '');
  check(/^irm \S+\/api\/v1\/public\/install\/win\/[0-9a-f]{64} \| iex$/.test(cmdText) && cmdText.includes((href ?? '').split('token=')[1] ?? '\0') && !(await dl.isVisible()),
    `${label}: the Command tab shows the PowerShell command, for the same token`, cmdText);
  if (vp === 'phone') await noSideScroll(page, `${label} install command`);
  await shot(page, `${label}-add-device`);
  // 0.208: with the signed agent withdrawn, Windows offers no install (no .exe,
  // no .msi, no command) and says why. This replaces 0.65's "the .msi needs the
  // signed agent" error, which a page that draws no Windows command can no
  // longer reach.
  signedRelease(false);
  if (vp === 'desktop') await windowsWithoutSignedAgent(page, f, label);
  await cleanCheck(page, `${label} Add device`, (p) => stepUp403(p) || (p.kind === 'http' && p.status === 503 && ['MSI_NEEDS_SIGNED_AGENT', 'MSI_BUILDER_UNAVAILABLE'].includes(p.code)));
}

// ── One read per load (0.108, UX P1-16, F-20) ───────────────────────────────
// The audit's walker found /auth/me fetched under two query keys on Settings,
// About and the business page, and /platform/:id twice on Settings. A full
// load of each page below may ask the API for any URL once, from navigation
// until the page settles; a second identical GET is a shared read under two
// keys (or two observers that disagree), never a poll this early. A repeat
// is counted only within SAME_READ_MS of the one before it: two keys for one
// read fire together, while the shell's own polls (the chat inbox, every 10 s)
// repeat when a slow runner takes longer than that to settle a page (0.119.1:
// /about on CI, the inbox asked twice, 10 s apart).
const SAME_READ_MS = 5_000;
async function requestsOnce(page, f, label) {
  const pages = ['/dashboard', '/endpoints', `/endpoints/${f.main.id}`, `/businesses/${f.A.id}`, '/settings', '/settings/branding', '/about', '/account', '/quickstart', '/automation/tasks', '/alerts', '/reports'];
  for (const href of pages) {
    const seen = new Map(); // url -> { n: repeats within SAME_READ_MS, at: last request }
    const onReq = (r) => {
      if (r.method() !== 'GET' || !r.url().startsWith(`${WEB}/api/v1/`)) return;
      const u = r.url().slice(WEB.length);
      const now = Date.now();
      const prev = seen.get(u);
      seen.set(u, { n: (prev?.n ?? 0) + (!prev || now - prev.at < SAME_READ_MS ? 1 : 0), at: now });
    };
    page.on('request', onReq);
    try { await go(page, href); } finally { page.off('request', onReq); }
    const twice = [...seen].filter(([, v]) => v.n > 1).map(([u, v]) => `${u} ×${v.n}`);
    check(twice.length === 0, `${label}: ${href} asks the API for each URL once per load (${seen.size} reads)`, twice.join('\n      '));
  }
  await cleanCheck(page, `${label}: one read per load`);
}

async function reports(page, label, vp) {
  await go(page, '/reports');
  await page.waitForURL((u) => u.pathname !== '/reports', { timeout: 15_000 }).catch(() => {});
  check(/^\/reports\/[a-z-]+$/.test(new URL(page.url()).pathname), `${label}: /reports opens the first report`, page.url());
  // 0.106 (B10): Reports opens Device health, and its CSV is one click from there.
  check(new URL(page.url()).pathname === '/reports/endpoint-health', `${label}: Reports opens Device health (B10)`, page.url());
  await page.locator('[data-testid="health-totals"]').waitFor({ timeout: 15_000 }).catch(() => {});
  check(await page.locator('[data-testid="health-totals"]').isVisible().catch(() => false)
    && await page.getByRole('button', { name: /Export CSV/ }).isEnabled().catch(() => false), `${label}: endpoint health shows its totals, and Export CSV is one click away`);
  const healthStates = await page.locator('[data-testid="health-state"]').evaluateAll((els) => els.map((e) => [e.getAttribute('data-state'), e.textContent]));
  const HW = { unhealthy: 'Unhealthy', attention: 'Needs attention', unknown: 'Unknown' };
  check(healthStates.every(([st, t]) => HW[st] === t), `${label}: every listed device's health reads as its word, and none listed is healthy`, JSON.stringify(healthStates.slice(0, 4)));
  await cleanCheck(page, `${label} /reports`);
  for (const r of ['endpoint-health', 'agent-coverage', 'offline-time', 'patch-compliance', 'alert-frequency']) {
    await go(page, `/reports/${r}`);
    const h1 = (await page.locator('main h1').first().innerText().catch(() => '')).trim();
    check(h1.length > 0 && !/could not|failed/i.test(await page.locator('main').innerText()), `${label}: the ${r} report renders`, h1);
    if (r === 'agent-coverage') {
      // 0.286 (§293, rep.services-rollup): services by customer, counts and settings only.
      await page.getByRole('heading', { name: 'Services by customer' }).waitFor({ timeout: 15_000 }).catch(() => {});
      const noDevices = /No active devices in this view/.test(await page.locator('main').innerText().catch(() => ''));
      check(noDevices || await page.getByRole('heading', { name: 'Services by customer' }).isVisible().catch(() => false), `${label}: agent coverage lists services by customer (0.286)`);
    }
    if (vp === 'phone') await noSideScroll(page, `${label} ${r}`);
    await cleanCheck(page, `${label} ${r} report`);
  }
  await shot(page, `${label}-report`);
}

async function systemStatus(page, label, vp) {
  await go(page, '/admin/status');
  const text = await page.locator('main').innerText();
  const want = ['Uptime', 'CPU Load', 'Memory', 'Disk', 'Services'];
  check(want.every((w) => text.includes(w)), `${label}: System status shows its cards`, want.filter((w) => !text.includes(w)).join(', '));
  // The Data retention card (0.34) where this build has one: it must list its tables, not an error.
  if (text.includes('Data retention')) {
    await page.locator('[data-testid^="retention-"]').first().waitFor({ timeout: 10_000 }).catch(() => {});
    check(await page.locator('[data-testid^="retention-"]').count() > 0, `${label}: the Data retention card lists its tables`);
  }
  if (vp === 'phone') await noSideScroll(page, `${label} System status`);
  await shot(page, `${label}-status`);
  await cleanCheck(page, `${label} System status`);
}

/**
 * 0.74: Admin → Security against the fixture host. Every tab renders its
 * content (not an error card); a finding whose source could not be read says
 * Unknown and never OK; nothing on the page shows OK for an unknown status.
 */
async function serverSecurity(page, label, vp) {
  await go(page, '/admin/security');
  const score = page.locator('[data-testid="security-score"]');
  await score.waitFor({ timeout: 30_000 }).catch(() => {});
  check(await score.isVisible() && (await score.getAttribute('data-grade')) === 'poor', `${label}: Security overview shows a score (poor: the fixture host fails a critical check)`, await page.locator('main').innerText().catch(() => ''));
  const root = page.locator('[data-testid="finding-host.ssh.root_login"]');
  check(await root.count() === 1 && (await root.getAttribute('data-status')) === 'unknown' && /Unknown/.test(await root.innerText()) && !/\bOK\b/.test(await root.innerText()),
    `${label}: SSH root login behind an unreadable include is Unknown, not OK`, await root.innerText().catch(() => '(missing)'));
  await page.locator('[data-testid="findings-all"]').click();
  const unknownOk = await page.locator('[data-status="unknown"]').evaluateAll((els) => els.filter((e) => /(^|\s)OK(\s|$)/.test(e.querySelector('span')?.innerText ?? '')).length);
  check(unknownOk === 0 && await page.locator('[data-status="unknown"]').count() > 0, `${label}: no Unknown finding is labelled OK`, `${unknownOk} labelled OK`);
  if (vp === 'phone') await noSideScroll(page, `${label} Security overview`);
  await shot(page, `${label}-security`);
  await acceptRiskDialog(page, label, vp);
  const tabs = [
    ['access-rules', '[data-testid="unenforced-rules"]'],
    ['fail2ban', '[data-testid="jail-sshd"]'],
    ['tls', '[data-testid="cert-remote.example.com"]'],
    ['os-updates', '[data-testid="os-updates-state"][data-state="ok"]'],
    ['dependencies', '[data-testid="deps-state"][data-state="ok"]'],
    // 0.87: not `main li`: the header's breadcrumb list is inside <main> and hidden on a phone, so .first() waited on it.
    ['features', '[role="tabpanel"] table'],
  ];
  for (const [tab, sel] of tabs) {
    await page.locator(`[data-testid="security-tab-${tab}"]`).click();
    const ok = await page.locator(sel).first().waitFor({ timeout: 60_000 }).then(() => true).catch(() => false);
    const err = await page.locator('[data-testid="security-error"]').count();
    check(ok && err === 0, `${label}: Security → ${tab} renders`, ok ? 'an error card is shown' : (await page.locator('main').innerText()).slice(-600));
    if (vp === 'phone') await noSideScroll(page, `${label} Security ${tab}`);
  }
  await page.locator('[data-testid="security-tab-tls"]').click();
  const failing = page.locator('[data-testid="cert-approve.example.com"]');
  check(await failing.count() === 1 && (await failing.getAttribute('data-status')) === 'fail', `${label}: the certificate with under 20 days is not shown as valid`);
  await cleanCheck(page, `${label} Security`);
}

/**
 * 0.75.1: accepting a finding as a risk. A never-acceptable finding (the
 * Platform Admin without MFA) offers no Accept and says why; the listener
 * finding's Accept… opens a dialog that refuses a reason under 3 characters,
 * asks to confirm it is you (server.security asks in this suite), and moves
 * the finding to a collapsed Accepted risks section labelled Accepted, never
 * OK; Re-open puts it back. Every combination leaves it open again.
 */
async function acceptRiskDialog(page, label, vp) {
  await page.locator('[data-testid="findings-attention"]').click();
  const id = 'network.listeners';
  const row = page.locator(`[data-testid="finding-${id}"]`);
  check(await row.count() === 1 && await page.locator(`[data-testid="accept-${id}"]`).isVisible(), `${label}: a failing listener finding offers Accept…`);
  const mfa = page.locator('[data-testid="finding-portal.mfa.admins"]');
  check(await mfa.count() === 1 && await mfa.locator('[data-testid^="accept-"]').count() === 0 && /Cannot be accepted/.test(await mfa.innerText()),
    `${label}: a Platform Admin without MFA cannot be accepted, and the row says why`, await mfa.innerText().catch(() => '(missing)'));
  await page.locator(`[data-testid="accept-${id}"]`).click();
  const dlg = page.locator('[data-testid="accept-dialog"]');
  await dlg.waitFor({ timeout: 10_000 }).catch(() => {});
  check(await dlg.isVisible(), `${label}: Accept… opens the dialog`);
  if (vp === 'phone') { const b = await dlg.boundingBox(); check(b && b.x >= 0 && b.x + b.width <= 375.5, `${label}: the accept dialog fits the screen`, JSON.stringify(b)); }
  await dlg.locator('[data-testid="accept-reason"]').fill('ab');
  check(await dlg.locator('[data-testid="accept-confirm"]').isDisabled(), `${label}: a reason under 3 characters cannot be submitted`);
  await dlg.locator('[data-testid="accept-reason"]').fill('udp/5353 and tcp/8080 are closed at the hardware firewall');
  await dlg.locator('[data-testid="accept-expiry"]').selectOption('90');
  await shot(page, `${label}-security-accept`);
  await forgetStepUp(page);
  await dlg.locator('[data-testid="accept-confirm"]').click();
  await confirmStepUp(page, label, 'accepting a security finding');
  await dlg.waitFor({ state: 'hidden', timeout: 15_000 }).catch(() => {});
  check(!(await dlg.isVisible()), `${label}: the dialog closes once accepted`, await dlg.innerText().catch(() => ''));
  await page.locator('[data-testid="accepted-risks"]').waitFor({ timeout: 15_000 }).catch(() => {});
  check(await row.count() === 0, `${label}: the accepted finding leaves the Needs attention list`);
  await page.locator('[data-testid="accepted-risks-toggle"]').click();
  const acc = page.locator(`[data-testid="accepted-${id}"]`);
  await acc.waitFor({ timeout: 10_000 }).catch(() => {});
  const accText = await acc.innerText().catch(() => '');
  check(/Accepted/.test(accText) && !/(^|\s)OK(\s|$)/.test(accText) && /closed at the hardware firewall/.test(accText) && /Re-opens/.test(accText) && (await acc.getAttribute('data-status')) === 'fail',
    `${label}: Accepted risks shows it as Accepted (never OK) with who, why and the expiry`, accText);
  const score = await page.locator('[data-testid="security-score"]').innerText();
  check(/1 accepted/.test(score), `${label}: the summary counts it as accepted`, score);
  if (vp === 'phone') await noSideScroll(page, `${label} Accepted risks`);
  await shot(page, `${label}-security-accepted`);
  await acc.locator(`[data-testid="reopen-${id}"]`).click();
  await row.waitFor({ timeout: 15_000 }).catch(() => {});
  check(await row.count() === 1 && await page.locator('[data-testid="accepted-risks"]').count() === 0, `${label}: Re-open puts it back under Needs attention (and asks nothing)`);
  await cleanCheck(page, `${label} Security accept`, stepUp403);
}

// ── 0.35 ────────────────────────────────────────────────────────────────────

/** The drawer's close button and the brand header on a pale and a dark accent, and the default one. */
async function drawerContrast(page, f, label) {
  const trigger = page.locator('[data-testid="nav-drawer-trigger"]');
  const drawer = page.locator('[data-testid="nav-drawer"]');
  for (const accent of ['#FDE68A', '#1E3A8A', '#3B82F6']) {
    await setAccent(f.tenant.id, accent);
    await go(page, '/dashboard');
    await trigger.click();
    await drawer.waitFor({ state: 'visible', timeout: 10_000 });
    const header = drawer.locator('[data-testid="brand-header"]');
    // The branding query lands after the drawer opens: wait for the accent itself.
    await page.waitForFunction((el) => getComputedStyle(el).backgroundColor !== 'rgba(0, 0, 0, 0)', await header.elementHandle(), { timeout: 10_000 }).catch(() => {});
    const c = await drawer.evaluate((el) => {
      const h = el.querySelector('[data-testid="brand-header"]'), b = el.querySelector('[data-testid="nav-drawer-close"]');
      const hr = h.getBoundingClientRect(), br = b.getBoundingClientRect();
      return { bg: getComputedStyle(h).backgroundColor, button: getComputedStyle(b).color, title: getComputedStyle(h.querySelector('.font-semibold') ?? h).color, onHeader: br.top >= hr.top && br.bottom <= hr.bottom + 1 };
    });
    const rb = contrast(c.button, c.bg), rt = contrast(c.title, c.bg);
    check(c.onHeader && rb >= 4.5, `${label}: on accent ${accent} the drawer's close button is ${rb.toFixed(2)}:1 (WCAG AA is 4.5:1)`, JSON.stringify(c));
    check(rt >= 4.5, `${label}: and the portal title on it is ${rt.toFixed(2)}:1`, JSON.stringify(c));
    if (accent === '#FDE68A') await shot(page, `${label}-drawer-pale-accent`);
    await page.keyboard.press('Escape');
    await drawer.waitFor({ state: 'hidden', timeout: 5_000 }).catch(() => {});
  }
  await restoreBranding();
  await cleanCheck(page, `${label} drawer on branding accents`);
}

/** Groups on the device page, and a Linux computer's own wording there. */
async function devicePageGroups(page, f, vp, label) {
  await go(page, `/endpoints/${f.main.id}`);
  const box = page.locator('[data-testid="device-groups"]');
  await box.waitFor({ timeout: 15_000 });
  const links = await box.locator('a').evaluateAll((els) => els.map((a) => ({ text: a.textContent.trim(), kind: a.getAttribute('data-group-kind'), href: a.getAttribute('href') })));
  const want = [{ text: `${TAG} Front desk`, kind: 'static', id: f.front.id }, { text: `${TAG} Online · rule`, kind: 'rule', id: f.onlineRule.id }];
  check(links.length === 2 && want.every((w) => links.some((l) => l.text === w.text && l.kind === w.kind && new URL(l.href, WEB).searchParams.get('groupId') === w.id)),
    `${label}: the device page lists its static group and the rule group it matches (not Business B's same-named one), each linking to the list filtered by it`, JSON.stringify(links));
  if (vp === 'phone') await noSideScroll(page, `${label} device groups`);
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await box.locator('a[data-group-kind="rule"]').click();
  await page.waitForURL((u) => u.pathname === '/endpoints' && u.searchParams.get('groupId') === f.onlineRule.id, { timeout: 15_000 }).catch(() => {});
  // A's online computers: WS-01, 02, 03, 05 and LNX-01 (WS-04 is offline),
  // and the chat computer seed035() adds (signed agent, heartbeat now). Named,
  // not only counted: when the two 0.35 branches met, the count moved from 5
  // to 6 and only a name says which computer joined.
  // From the second combination on, the two online Windows computers
  // seedFeatureUpgrades() (0.247) adds to A once, and keeps for the run, are
  // online members too (0.253.2): named, so a combination that has them
  // expects eight and one that has not yet seeded them expects six.
  const members = [`${TAG}-WS-01`, `${TAG}-WS-02`, `${TAG}-WS-03`, `${TAG}-WS-05`, `${TAG}-LNX-01`, `${TAG}-CHAT`,
    ...(f.fu ? [f.fu.ready.name, f.fu.onTarget.name] : [])];
  const n = await rowsSettle(page, members.length);
  const body = await page.locator('tbody').innerText().catch(() => '');
  check(new URL(page.url()).searchParams.get('groupId') === f.onlineRule.id && n === members.length && members.every((m) => body.includes(m)) && !body.includes(`${TAG}-WS-04`),
    `${label}: following the rule group lists its ${members.length} online members, by name (and not the offline WS-04)`, `${page.url()} rows ${n}: ${members.filter((m) => !body.includes(m)).join(', ') || 'all named'}`);
  await cleanCheck(page, `${label} device groups`);

  // A Linux computer: its package manager, not Windows Update.
  await go(page, `/endpoints/${f.linux.id}`);
  await page.locator('[data-testid="workspace-tabs"]').waitFor({ timeout: 20_000 });
  await settled(page);
  let text = await page.locator('main').innerText();
  check(text.includes('Package updates') && !/Windows Update|Windows is/.test(text), `${label}: a Linux computer's Overview names its package updates, never Windows Update`, text.match(/.{0,60}Windows.{0,60}/)?.[0] ?? '');
  await openTab(page, 'patches');
  const panel = page.locator('[role="tabpanel"][data-state="active"]');
  await panel.waitFor({ timeout: 10_000 });
  await settled(page, 12_000);
  text = await panel.innerText();
  check(/Package updates/.test(text) && /package manager/.test(text) && !/Windows Update|Windows is|from Windows/.test(text) && /A restart is pending/.test(text) && /deployments are Windows only/.test(text),
    `${label}: its Patches tab says the package manager reports a pending restart, never Windows Update, and that deployments are Windows only`, text.match(/.{0,80}Windows.{0,80}/)?.[0] ?? text.slice(0, 400));
  if (vp === 'phone') await noSideScroll(page, `${label} Linux patches tab`);
  await cleanCheck(page, `${label} Linux device page`);
}

/**
 * 0.35: the dashboard fits the screen. 0.101 (F-6) limited that to tall
 * windows and let shorter ones scroll. 0.129 (Lookout, ux.dashboard-work-queue)
 * fits it again from 1280 × 720 up, by measuring the shell rather than
 * squeezing: every list shows only the whole rows that fit, with "Showing a–b
 * of N" paging, and the padding tightens first. At 1920 × 1080, 1440 × 900,
 * 1366 × 768 and 1280 × 720: neither the document nor <main> scrolls, nothing
 * overflows sideways, no panel scrolls inside itself, every row drawn is
 * whole inside its card, and no two summary labels overlap. A phone (390 ×
 * 844) and 200% zoom (720 × 450) flow and reach everything by scrolling.
 */
const DASH_MEASURE = () => {
  const main = document.querySelector('main');
  const vis = (el) => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
  const scrolling = [...document.querySelectorAll('[data-panel-body], [data-testid="dashboard-bottom"] [role="tabpanel"], [data-list]')].filter(vis)
    .filter((el) => el.scrollHeight > el.clientHeight + 1).map((el) => `${el.getAttribute('data-list') ?? el.getAttribute('aria-label') ?? el.getAttribute('data-testid')} ${el.scrollHeight}/${el.clientHeight}`);
  const rowsOut = [];
  for (const list of document.querySelectorAll('[data-list]')) {
    const box = (list.closest('[data-panel]') ?? list.closest('[role="tabpanel"]') ?? list).getBoundingClientRect();
    for (const r of list.querySelectorAll('[data-row]')) { const b = r.getBoundingClientRect(); if (b.top < box.top - 0.5 || b.bottom > box.bottom + 0.5 || b.right > box.right + 0.5) rowsOut.push(list.getAttribute('data-list')); }
  }
  const labels = [...document.querySelectorAll('[data-testid="dashboard-tiles"] [data-summary-label]')].map((el) => el.getBoundingClientRect()).filter((r) => r.width > 0);
  let overlaps = 0;
  for (let a = 0; a < labels.length; a++) for (let b = a + 1; b < labels.length; b++) { const x = labels[a], y = labels[b]; if (x.left < y.right - 0.5 && y.left < x.right - 0.5 && x.top < y.bottom - 0.5 && y.top < x.bottom - 0.5) overlaps++; }
  return { doc: document.scrollingElement.scrollHeight, vh: innerHeight, docW: document.scrollingElement.scrollWidth, vw: innerWidth, mainScroll: main.scrollHeight, mainClient: main.clientHeight,
    fitted: document.querySelector('[data-testid="dashboard"]')?.getAttribute('data-fitted'), scrolling, rowsOut, overlaps, labels: labels.length,
    lists: [...document.querySelectorAll('[data-list]')].map((l) => ({ id: l.getAttribute('data-list'), per: Number(l.getAttribute('data-per-page')), total: Number(l.getAttribute('data-total')) })) };
};
async function dashOpen(page) {
  await go(page, '/dashboard');
  await page.locator('[data-testid="dashboard-grid"]').waitFor({ timeout: 20_000 });
  await settled(page);
  await page.waitForTimeout(300); // one more ResizeObserver pass after the last data
}
/** Opens the Locations tab (0.129: the map is a bottom tab) and waits for the map. */
async function openLocations(page) {
  const tab = page.locator('[data-testid="dashboard-tab-locations"]');
  if (await tab.count()) await tab.click();
  await page.locator('[data-testid="dashboard-map"]').waitFor({ timeout: 20_000 });
}
async function dashboardFit(browser, f, vp, theme, label) {
  if (vp === 'phone') {
    // A phone flows: stacked and scrolled down, never sideways.
    const ctx = await newContext(browser, vp, theme);
    try {
      const page = await signIn(ctx, f.admin.email, label, theme);
      await dashOpen(page);
      await noSideScroll(page, `${label} dashboard`);
      const m = await page.evaluate(() => document.querySelector('main').scrollHeight > innerHeight);
      check(m, `${label}: the dashboard stacks and scrolls down at phone width`);
      // 0.167 (ux.home-mobile-rows): each queue row stacks its facts: the name and priority, the issue, the reason, and where, whose and how old.
      const mob = await page.evaluate(() => [...document.querySelectorAll('[data-list="queue"] [data-mobile-row]')].map((r) => {
        const b = r.getBoundingClientRect();
        return { inside: b.left >= -0.5 && b.right <= innerWidth + 0.5, badge: !!r.querySelector('[data-tone]'), reason: (r.querySelector('[data-reason]')?.textContent ?? '').length > 0,
          where: (r.querySelector('[data-customer]')?.textContent ?? '').length > 0, toggle: !!r.querySelector('[data-testid="queue-preview-toggle"]') };
      }));
      check(mob.length >= 1 && mob.every((x) => x.inside && x.badge && x.reason && x.where && x.toggle),
        `${label}: Work on next's phone rows stack the priority word, the reason, and where and whose, inside the screen`, JSON.stringify(mob.slice(0, 4)));
      const t0 = page.locator('[data-list="queue"] [data-testid="queue-preview-toggle"]').first();
      if (await t0.count()) {
        await t0.click();
        const pv = page.locator('[data-testid="dashboard-preview"]');
        await pv.waitFor({ timeout: 5_000 }).catch(() => {});
        check(await pv.count() === 1 && await pv.getAttribute('data-pinned') === 'true', `${label}: a phone row opens its preview below the list`);
        await noSideScroll(page, `${label} dashboard with the preview open`);
        await page.screenshot({ path: path.join(OUT_DIR, `home-phone-${theme}-preview.png`), fullPage: true });
      }
    } finally { await ctx.close(); }
    return;
  }
  // The interactions (paging, refresh, tab, scope, Locations) and the flowing
  // sizes once, in the light theme: each costs a sign-in or a 30-second
  // refresh, and the suite's fixtures are only fresh for 30 minutes.
  const once = theme === 'light';
  const sizes = [[1920, 1080], [1440, 900], [1366, 768], [1280, 720], ...(once ? [[390, 844], [720, 450]] : [])];
  for (const size of sizes) {
    const ctx = await browser.newContext({ viewport: { width: size[0], height: size[1] }, extraHTTPHeaders: { 'x-forwarded-for': ip() } });
    await ctx.addInitScript((t) => { try { localStorage.setItem('theme', t); } catch { /* */ } }, theme);
    const tag = `${label} ${size[0]}×${size[1]}`;
    try {
      const page = await signIn(ctx, f.admin.email, tag, theme);
      await dashOpen(page);
      const m = await page.evaluate(DASH_MEASURE);
      if (size[0] < 1024 || size[1] < 520) {
        // Too narrow or too short to fit (a phone, 200% zoom): the page scrolls, and everything is reachable.
        check(m.fitted === 'false' && m.docW <= m.vw, `${tag}: the dashboard flows (no fitted layout) and nothing overflows sideways`, JSON.stringify({ fitted: m.fitted, docW: m.docW, vw: m.vw }));
        const reach = await page.evaluate(async () => {
          const out = {};
          for (const id of ['dashboard-tiles', 'dashboard-queue', 'dashboard-patch', 'dashboard-in-progress', 'dashboard-bottom']) {
            const el = document.querySelector(`[data-testid="${id}"]`);
            if (!el) { out[id] = 'absent'; continue; }
            el.scrollIntoView({ block: 'start' });
            await new Promise((r) => requestAnimationFrame(() => r()));
            const r = el.getBoundingClientRect();
            out[id] = r.top >= -1 && r.top < innerHeight ? 'reached' : `top ${Math.round(r.top)}`;
          }
          return out;
        });
        check(Object.values(reach).every((v) => v === 'reached'), `${tag}: the figures, Work on next, Patch status, Being worked on and the tabs are all reached by scrolling`, JSON.stringify(reach));
        check(m.mainScroll > m.mainClient, `${tag}: the page scrolls rather than squeezing its panels`, `${m.mainScroll}/${m.mainClient}`);
        await cleanCheck(page, `${tag} dashboard`);
        continue;
      }
      check(m.fitted === 'true', `${tag}: the dashboard takes the fitted layout`, String(m.fitted));
      check(m.doc <= m.vh && m.mainScroll <= m.mainClient + 1, `${tag}: the dashboard fits — the document (${m.doc} ≤ ${m.vh}) and the page (${m.mainScroll} ≤ ${m.mainClient}) do not scroll`, JSON.stringify(m));
      check(m.docW <= m.vw, `${tag}: nothing overflows sideways`, `${m.docW}/${m.vw}`);
      check(m.scrolling.length === 0, `${tag}: no panel scrolls inside itself (scrollHeight ≤ clientHeight)`, m.scrolling.join(', '));
      check(m.rowsOut.length === 0, `${tag}: every row drawn is whole inside its card`, m.rowsOut.join(', '));
      check(m.labels >= 8 && m.overlaps === 0, `${tag}: no two summary labels overlap`, `${m.overlaps} overlaps among ${m.labels}`);
      check(m.lists.some((l) => l.id === 'queue') && m.lists.every((l) => l.per >= 1 || l.total === 0), `${tag}: Work on next and every list show at least one whole row`, JSON.stringify(m.lists));
      // 0.167 (§158): from 1366 × 768 up, Work on next shows five whole rows, or all of them when there are fewer
      // (dashboardHome proves five against a queue of more than five, for three roles).
      if (size[0] >= 1366 && size[1] >= 768) {
        const q = m.lists.find((l) => l.id === 'queue');
        check(!!q && q.per >= Math.min(5, q.total), `${tag}: Work on next shows at least five whole rows (or all ${q?.total ?? 0})`, JSON.stringify(q));
      }
      await page.screenshot({ path: path.join(OUT_DIR, `dashboard-${size[0]}x${size[1]}-${theme}.png`) });

      if (once && size[0] === 1280) {
        // Paging reaches the last record: the first list with more than fits.
        const l = m.lists.find((x) => x.total > x.per && x.per > 0);
        check(!!l, `${tag}: at least one list has more than fits, so it pages`, JSON.stringify(m.lists));
        if (l) {
          const lbl = page.locator(`[data-testid="paging-${l.id}-label"]`);
          check(/^Showing 1–\d+ of \d+$/.test((await lbl.innerText()).trim()), `${tag}: ${l.id} says "Showing 1–n of N"`, await lbl.innerText());
          const next = page.locator(`[data-testid="paging-${l.id}-next"]`);
          for (let i = 0; i < 200 && await next.isEnabled(); i++) await next.click();
          const last = (await lbl.innerText()).trim();
          const mm = last.match(/^Showing (\d+)–(\d+) of (\d+)$/);
          check(!!mm && mm[2] === mm[3] && await page.locator(`[data-list="${l.id}"] [data-row]`).count() === Number(mm[2]) - Number(mm[1]) + 1,
            `${tag}: paging ${l.id} forward reaches its last record, whole rows only`, last);
          const after = await page.evaluate(DASH_MEASURE);
          check(after.scrolling.length === 0 && after.rowsOut.length === 0, `${tag}: the last page still fits`, JSON.stringify(after.scrolling.concat(after.rowsOut)));
          // A live refresh keeps the page and the keyboard focus.
          const prev = page.locator(`[data-testid="paging-${l.id}-prev"]`);
          await prev.focus();
          await prev.press('Enter');
          const before = (await lbl.innerText()).trim();
          // 0.132: Previous onto the first page disables it; focus must move to Next, never drop to the body.
          const want = await prev.isDisabled() ? `paging-${l.id}-next` : `paging-${l.id}-prev`;
          const focusBefore = await page.evaluate(() => document.activeElement?.getAttribute('data-testid'));
          check(focusBefore === want, `${tag}: after Previous, focus is on ${want === `paging-${l.id}-next` ? 'Next (Previous is disabled on the first page)' : 'Previous'}, not the page body`, String(focusBefore));
          const refreshed = await page.waitForResponse((r) => /\/dashboard\/overview/.test(r.url()) && r.status() === 200, { timeout: 40_000 }).catch(() => null);
          check(!!refreshed, `${tag}: the dashboard refreshes itself within 30 s`);
          await page.waitForTimeout(500);
          const focus = await page.evaluate(() => document.activeElement?.getAttribute('data-testid'));
          const overview = refreshed && l.id === 'queue' ? (await refreshed.json()).data : null;
          const list = page.locator(`[data-list="${l.id}"]`);
          const current = (await lbl.innerText()).trim();
          const rows = await list.locator('[data-row]').count();
          const total = Number(await list.getAttribute('data-total'));
          check(keptDashboardPage({ list: l.id, before, after: current, focus, want, rows, total, overview }),
            `${tag}: a live refresh keeps the page (${before}) and the focus`, `${current} / ${focus} / ${rows} rows / ${total} total`);
        }
      }

      if (once && size[0] === 1440) {
        // The tab: Activity first; a choice survives a refresh and a reload.
        const bottom = page.locator('[data-testid="dashboard-bottom"]');
        check(await bottom.getAttribute('data-mode') === 'tabs' && await bottom.getAttribute('data-tab') === 'activity'
          && await page.locator('[data-testid="dashboard-bottom"] [role="tablist"]').count() === 1 && await page.locator('[data-testid="dashboard-bottom"] [role="tab"]').count() >= 3,
          `${tag}: the bottom is a tablist, Activity first`, String(await bottom.getAttribute('data-tab')));
        await page.locator('[data-testid="dashboard-tab-activity"]').focus();
        await page.keyboard.press('ArrowRight');
        await page.waitForFunction(() => document.querySelector('[data-testid="dashboard-bottom"]')?.getAttribute('data-tab') === 'alerts', null, { timeout: 5_000 }).catch(() => {});
        check(await bottom.getAttribute('data-tab') === 'alerts', `${tag}: the arrow key moves to the next tab`, String(await bottom.getAttribute('data-tab')));
        await page.waitForResponse((r) => /\/dashboard\/overview/.test(r.url()) && r.status() === 200, { timeout: 40_000 }).catch(() => null);
        await page.waitForTimeout(300);
        check(await bottom.getAttribute('data-tab') === 'alerts', `${tag}: the chosen tab survives a live refresh`);
        await page.reload();
        await hydrated(page); await settled(page);
        await page.locator('[data-testid="dashboard-bottom"]').waitFor({ timeout: 20_000 });
        check(await page.locator('[data-testid="dashboard-bottom"]').getAttribute('data-tab') === 'alerts', `${tag}: the chosen tab survives a reload`);

        // Locations fits the scoped devices inside the map.
        await openLocations(page);
        await page.locator('[data-testid="dashboard-map"] circle[data-place]').first().waitFor({ timeout: 20_000 }).catch(() => {});
        const fitM = await page.evaluate(() => {
          const svg = document.querySelector('[data-testid="dashboard-map"] svg');
          const b = svg?.getBoundingClientRect();
          const cs = [...document.querySelectorAll('[data-testid="dashboard-map"] circle[data-place]')].map((c) => c.getBoundingClientRect());
          return { n: cs.length, inside: cs.filter((c) => b && c.left >= b.left - 1 && c.right <= b.right + 1 && c.top >= b.top - 1 && c.bottom <= b.bottom + 1).length,
            attribution: /DB-IP/.test(document.querySelector('[data-testid="dashboard-map"]')?.textContent ?? '') };
        });
        check(fitM.n > 0 && fitM.inside === fitM.n && fitM.attribution, `${tag}: Locations fits every marker inside the map, with its attribution`, JSON.stringify(fitM));
        const afterMap = await page.evaluate(DASH_MEASURE);
        check(afterMap.doc <= afterMap.vh && afterMap.mainScroll <= afterMap.mainClient + 1, `${tag}: with Locations open the dashboard still fits`, JSON.stringify(afterMap));

        // A scope change moves the counts, the queue, the jobs and the map together.
        const scopeSel = page.locator('[data-testid="dashboard-scope"]');
        check(await scopeSel.count() === 1, `${tag}: a Platform Admin can scope the dashboard to one customer`);
        const ov = page.waitForResponse((r) => /\/dashboard\/overview\?.*businessId=/.test(r.url()) && r.status() === 200, { timeout: 20_000 }).catch(() => null);
        const mp = page.waitForResponse((r) => /\/dashboard\/map\?.*businessId=/.test(r.url()) && r.status() === 200, { timeout: 20_000 }).catch(() => null);
        await scopeSel.click();
        await page.getByRole('option', { name: f.A.name, exact: true }).click();
        const ovR = await ov;
        const mpR = await mp;
        await settled(page);
        await page.waitForTimeout(300);
        const body = ovR ? (await ovR.json()).data : null;
        const tileTxt = (await page.locator('[data-testid="tile-devices"]').innerText().catch(() => '')).replace(/\s+/g, ' ');
        const cust = await page.locator('[data-list="queue"] [data-row] [data-customer]').allInnerTexts().catch(() => []);
        const jobs = await page.locator('[data-list="in-progress"]').count() ? Number(await page.locator('[data-list="in-progress"]').getAttribute('data-total')) : (await page.locator('[data-testid="in-progress-empty"]').count() ? 0 : NaN);
        const expectJobs = body ? (body.actions?.inFlight?.length ?? 0) + (body.patchDeployments?.length ?? 0) + (body.sessions?.live?.length ?? 0) + (body.acknowledged?.length ?? 0) : -1;
        check(!!body && body.scope === 'business' && new URL(page.url()).searchParams.get('customer') === f.A.id
          && tileTxt.includes(`${body.devices.online} / ${body.devices.total}`) && cust.every((c) => c.trim() === f.A.name || c.trim().startsWith(`${f.A.name} · `)) && !!mpR,
          `${tag}: choosing ${f.A.name} re-reads the figures, the queue and the map for it together`, JSON.stringify({ scope: body?.scope, tileTxt, cust: [...new Set(cust)], map: !!mpR }));
        check(await page.locator('[data-testid="dashboard-map"]').count() === 1 && await page.locator('[data-testid="dashboard"]').getAttribute('data-scope') === f.A.id && jobs === expectJobs,
          `${tag}: the open Locations tab, the queue and Being worked on follow the scope`, JSON.stringify({ jobs, expectJobs }));
        await scopeSel.click();
        await page.getByRole('option', { name: 'All permitted customers' }).click();
        await settled(page);
        // Put the default tab back for the other checks.
        await page.locator('[data-testid="dashboard-tab-activity"]').click();
      }
      await cleanCheck(page, `${tag} dashboard`);
    } finally { await ctx.close(); }
  }
}

/**
 * 0.167 (§158, ux.home-*): the technician home at 1366 × 768 and 100% zoom.
 * Six open alerts on six devices of A make Work on next hold more than five
 * rows (they are removed afterwards, so the other sections see the suite's
 * own fixtures). For a Platform Admin, a Business Owner of A and a
 * technician restricted to one computer of A, each in turn:
 *   - the customer scope (the selector, or the owner's and technician's label)
 *     and at least five whole queue rows are inside the window without
 *     scrolling (the technician, who may see one computer, sees exactly its
 *     rows and no other device or customer);
 *   - every row names its customer and nothing of another the person may not see.
 * The administrator also: selects a row and keeps keyboard focus on it, and
 * both survive the 30-second refresh with the preview still pinned; My
 * devices narrows to their one favourite; the site filter narrows to the HQ
 * site and its devices figure links to the device list with that site.
 */
const HOME_MEASURE = () => {
  const vis = (el) => { if (!el) return false; const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0 && r.top >= 0 && r.bottom <= innerHeight + 0.5 && r.left >= 0 && r.right <= innerWidth + 0.5; };
  const rows = [...document.querySelectorAll('[data-list="queue"] [data-row]')];
  const scope = document.querySelector('[data-testid="dashboard-scope"]') ?? document.querySelector('[data-testid="dashboard-scope-label"]');
  const list = document.querySelector('[data-list="queue"]');
  return {
    rowsVisible: rows.filter(vis).length, rows: rows.length,
    // A row is clear when nothing lies over its middle (the preview sits over the side column, never a row).
    rowsClear: rows.filter(vis).filter((r) => { const b = r.getBoundingClientRect(); return r.contains(document.elementFromPoint(b.left + b.width / 2, b.top + b.height / 2)); }).length, per: Number(list?.getAttribute('data-per-page') ?? 0), total: Number(list?.getAttribute('data-total') ?? 0),
    scope: vis(scope), scopeText: scope?.textContent?.trim() ?? null, doc: document.scrollingElement.scrollHeight, vh: innerHeight,
    mainScroll: document.querySelector('main').scrollHeight, mainClient: document.querySelector('main').clientHeight,
    keys: [...document.querySelectorAll('[data-list="queue"] [data-work-row]')].map((e) => e.getAttribute('data-work-row')),
    customers: [...document.querySelectorAll('[data-list="queue"] [data-customer]')].map((e) => e.textContent.trim()),
    bottom: document.querySelector('[data-testid="dashboard-bottom"]')?.getAttribute('data-mode') ?? null,
  };
};
async function dashboardHome(browser, f, theme, label) {
  const tenant = f.tenant;
  const alertIds = [];
  const devices = [f.main, ...f.others];
  for (const [n, e] of devices.entries()) {
    const a = await prisma.monitorAlert.create({ data: {
      tenantId: tenant.id, customerId: f.A.id, endpointId: e.id, siteId: e.siteId ?? null, ruleKey: 'home-fixture', kind: 'SERVICE_STOPPED', dedupKey: `home-fixture:${TAG}:${e.id}`,
      severity: n % 2 ? 'WARNING' : 'CRITICAL', title: `${e.name}: Print Spooler stopped`, detail: { service: 'Spooler' }, firstSeenAt: new Date(Date.now() - (n + 1) * 3600_000), lastSeenAt: new Date(),
    } });
    alertIds.push(a.id);
  }
  // A sixth device of A's, so even after the restricted technician's checks there are more than five rows.
  const extra = await prisma.endpoint.create({ data: {
    tenantId: tenant.id, customerId: f.A.id, siteId: f.site.id, name: `${TAG}-WS-06`, hostname: `${TAG.toLowerCase()}-ws-06.corp.example.com`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: '0.33.0',
  } });
  alertIds.push((await prisma.monitorAlert.create({ data: {
    tenantId: tenant.id, customerId: f.A.id, endpointId: extra.id, siteId: f.site.id, ruleKey: 'home-fixture', kind: 'SERVICE_STOPPED', dedupKey: `home-fixture:${TAG}:${extra.id}`,
    severity: 'WARNING', title: `${extra.name}: Print Spooler stopped`, detail: { service: 'Spooler' }, firstSeenAt: new Date(Date.now() - 7 * 3600_000), lastSeenAt: new Date(),
  } })).id);
  const fav = await prisma.userNavItem.create({ data: { userId: f.admin.id, list: 'favorite', kind: 'device', ref: f.main.id } });
  const tech = await prisma.user.create({ data: { email: `ui-tech-${TAG.toLowerCase()}-${theme}@test.invalid`, passwordHash: await argon2.hash(PW, { type: argon2.argon2id }), firstName: 'UI', lastName: 'tech', status: 'ACTIVE' } });
  created.users.push(tech.id);
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: f.A.id, userId: tech.id, capabilities: ['computers:view', 'monitoring:alerts'], endpointIds: [f.main.id] } });
  const size = { width: 1366, height: 768 };
  const open = async (email, who) => {
    const ctx = await browser.newContext({ viewport: size, extraHTTPHeaders: { 'x-forwarded-for': ip() } });
    ctx.a11yCombo = `desktop/${theme}`;
    await ctx.addInitScript((t) => { try { localStorage.setItem('theme', t); } catch { /* */ } }, theme);
    const page = await signIn(ctx, email, `${label} 1366×768 ${who}`, theme);
    await dashOpen(page);
    return { ctx, page };
  };
  try {
    // ── Platform Admin ─────────────────────────────────────────────────────
    {
      const tag = `${label} 1366×768 administrator`;
      const { ctx, page } = await open(f.admin.email, 'administrator');
      try {
        const m = await page.evaluate(HOME_MEASURE);
        check(m.doc <= m.vh && m.mainScroll <= m.mainClient + 1, `${tag}: nothing scrolls`, JSON.stringify(m));
        check(m.scope && m.total >= 5 && m.rowsVisible >= 5 && m.per >= 5,
          `${tag}: the customer scope and ${m.rowsVisible} whole Work on next rows (at least five of ${m.total}) are visible without scrolling`, JSON.stringify({ ...m, keys: m.keys.length, customers: undefined }));
        await page.screenshot({ path: path.join(OUT_DIR, `home-1366x768-${theme}-admin.png`) });
        // Select the second row and keep focus on its preview button; a live refresh keeps both.
        const toggle = page.locator('[data-list="queue"] [data-testid="queue-preview-toggle"]').nth(1);
        const name = await toggle.getAttribute('aria-label');
        await toggle.focus();
        await page.keyboard.press('Enter');
        await page.locator('[data-testid="dashboard-preview"][data-pinned="true"]').waitFor({ timeout: 5_000 }).catch(() => {});
        const before = await page.evaluate(() => ({ focus: document.activeElement?.getAttribute('aria-label'), expanded: document.activeElement?.getAttribute('aria-expanded'),
          preview: document.querySelector('[data-testid="dashboard-preview"]')?.getAttribute('aria-label') ?? null, issues: document.querySelectorAll('[data-preview-issue]').length }));
        check(before.focus === name && before.expanded === 'true' && !!before.preview && before.issues >= 1,
          `${tag}: Enter on a row's preview button selects it and shows its compact preview, focus staying on the button`, JSON.stringify(before));
        const pm = await page.evaluate(HOME_MEASURE);
        check(pm.rowsVisible >= 5 && pm.rowsClear === pm.rowsVisible, `${tag}: the open preview covers no queue row (${pm.rowsClear} of ${pm.rowsVisible} clear)`, JSON.stringify({ rowsVisible: pm.rowsVisible, rowsClear: pm.rowsClear }));
        const refreshed = await page.waitForResponse((r) => /\/dashboard\/overview/.test(r.url()) && r.status() === 200, { timeout: 40_000 }).catch(() => null);
        await page.waitForTimeout(500);
        const after = await page.evaluate(() => ({ focus: document.activeElement?.getAttribute('aria-label'), expanded: document.activeElement?.getAttribute('aria-expanded'),
          preview: document.querySelector('[data-testid="dashboard-preview"]')?.getAttribute('aria-label') ?? null,
          pinned: document.querySelector('[data-testid="dashboard-preview"]')?.getAttribute('data-pinned') ?? null }));
        check(!!refreshed && after.focus === name && after.expanded === 'true' && after.preview === before.preview && after.pinned === 'true',
          `${tag}: a live refresh keeps the selected row, its preview and the keyboard focus`, JSON.stringify({ refreshed: !!refreshed, before, after }));
        await page.keyboard.press('Escape');
        check(await page.locator('[data-testid="dashboard-preview"][data-pinned="true"]').count() === 0, `${tag}: Escape closes the pinned preview`);
        await page.screenshot({ path: path.join(OUT_DIR, `home-1366x768-${theme}-admin-preview.png`) });
        // My devices: the one favourite.
        const viewSel = page.locator('[data-testid="dashboard-view"]');
        const ovMine = page.waitForResponse((r) => /\/dashboard\/overview\?.*view=mine/.test(r.url()) && r.status() === 200, { timeout: 20_000 }).catch(() => null);
        await viewSel.click();
        await page.locator('[data-testid="dashboard-view-mine"]').click();
        const mineR = await ovMine;
        await settled(page); await page.waitForTimeout(300);
        const mm = await page.evaluate(HOME_MEASURE);
        const devKeys = mm.keys.filter((k) => k.startsWith('device:'));
        check(!!mineR && new URL(page.url()).searchParams.get('view') === 'mine' && devKeys.length >= 1 && devKeys.every((k) => k === `device:${f.main.id}`),
          `${tag}: My devices shows only the favourite device's rows, and the view is in the URL`, JSON.stringify({ url: page.url(), keys: mm.keys }));
        const devHref = await page.locator('[data-testid="tile-devices"] a').first().getAttribute('href');
        check(/mine=favorite/.test(devHref ?? ''), `${tag}: under My devices the devices figure opens the device list filtered to the favourites`, String(devHref));
        await page.reload(); await hydrated(page); await settled(page);
        await page.locator('[data-testid="dashboard-grid"]').waitFor({ timeout: 20_000 });
        check((await page.locator('[data-testid="dashboard-view"]').innerText()).includes('My devices'), `${tag}: the view survives a reload`);
        await viewSel.click();
        await page.locator('[data-testid="dashboard-view-all"]').click();
        await settled(page);
        // The site filter: HQ.
        const siteSel = page.locator('[data-testid="dashboard-site"]');
        check(await siteSel.count() === 1, `${tag}: a site filter is offered`);
        const ovSite = page.waitForResponse((r) => /\/dashboard\/overview\?.*siteId=/.test(r.url()) && r.status() === 200, { timeout: 20_000 }).catch(() => null);
        await siteSel.click();
        await page.getByRole('option', { name: new RegExp(`^${f.site.name}`) }).click();
        const siteR = await ovSite;
        await settled(page); await page.waitForTimeout(300);
        const body = siteR ? (await siteR.json()).data : null;
        const hq = new Set([f.main.id, extra.id, ...f.others.filter((e) => e.siteId === f.site.id).map((e) => e.id)]);
        const sm = await page.evaluate(HOME_MEASURE);
        const siteKeys = sm.keys.filter((k) => k.startsWith('device:'));
        check(!!body && body.filters?.siteId === f.site.id && siteKeys.length >= 1 && siteKeys.every((k) => hq.has(k.slice(7))),
          `${tag}: the site filter narrows Work on next to the HQ site's devices`, JSON.stringify({ keys: sm.keys, filters: body?.filters?.siteId }));
        const siteHref = await page.locator('[data-testid="tile-devices"] a').first().getAttribute('href');
        check(new URLSearchParams((siteHref ?? '').split('?')[1] ?? '').get('siteId') === f.site.id, `${tag}: the devices figure keeps the site in its link`, String(siteHref));
        await cleanCheck(page, `${tag} dashboard`);
      } finally { await ctx.close(); }
    }
    // ── Business Owner of A ────────────────────────────────────────────────
    {
      const tag = `${label} 1366×768 Business Owner`;
      const { ctx, page } = await open(f.owner.email, 'Business Owner');
      try {
        const m = await page.evaluate(HOME_MEASURE);
        check(m.scope && m.scopeText === f.A.name && m.rowsVisible >= 5 && m.total >= 5,
          `${tag}: their customer's name and ${m.rowsVisible} whole rows are visible without scrolling`, JSON.stringify({ ...m, keys: m.keys.length }));
        check(m.customers.length >= 5 && m.customers.every((c) => c.startsWith(f.A.name) || c === '—') && !m.customers.some((c) => c.includes(f.B.name)),
          `${tag}: every row is their own customer's, none of ${f.B.name}`, JSON.stringify([...new Set(m.customers)]));
        check(await page.locator('[data-testid="dashboard-scope"]').count() === 0, `${tag}: no customer selector (they have one customer)`);
        await page.screenshot({ path: path.join(OUT_DIR, `home-1366x768-${theme}-owner.png`) });
        await cleanCheck(page, `${tag} dashboard`);
      } finally { await ctx.close(); }
    }
    // ── A technician restricted to one computer of A ───────────────────────
    {
      const tag = `${label} 1366×768 restricted technician`;
      const { ctx, page } = await open(tech.email, 'restricted technician');
      try {
        const m = await page.evaluate(HOME_MEASURE);
        const tile = (await page.locator('[data-testid="tile-devices"]').innerText().catch(() => '')).replace(/\s+/g, ' ');
        check(m.scope && m.keys.length >= 1 && m.keys.every((k) => k === `device:${f.main.id}`) && / \/ 1\b/.test(tile),
          `${tag}: the scope is visible and they see exactly their one computer's row and count`, JSON.stringify({ keys: m.keys, tile, scope: m.scopeText }));
        check(!m.customers.some((c) => c.includes(f.B.name)), `${tag}: nothing of ${f.B.name}`);
        await page.screenshot({ path: path.join(OUT_DIR, `home-1366x768-${theme}-technician.png`) });
        await cleanCheck(page, `${tag} dashboard`);
      } finally { await ctx.close(); }
    }
  } finally {
    await prisma.monitorAlert.deleteMany({ where: { id: { in: alertIds } } }).catch(() => {});
    await prisma.userNavItem.deleteMany({ where: { id: fav.id } }).catch(() => {});
    await prisma.technicianAssignment.deleteMany({ where: { userId: tech.id } }).catch(() => {});
    await prisma.endpoint.deleteMany({ where: { id: extra.id } }).catch(() => {});
  }
}

/**
 * 0.101 (UX P0-6): every figure and panel says what it counts and links to
 * its records; which panels show is the person's own stored choice
 * (technician, owner, or ticked one by one), it survives a reload, and the
 * page puts it back to the role's set afterwards.
 */
async function dashboardPanelsUi(page, vp, label) {
  await go(page, '/dashboard');
  await page.locator('[data-testid="dashboard-grid"]').waitFor({ timeout: 20_000 });
  await settled(page);
  // 0.129: four figures and four counters; Work on next, Patch status and
  // Being worked on in the grid; the open bottom tab carries its own.
  const tiles = await page.locator('[data-testid^="tile-"]').count();
  const tileDefs = await page.locator('[data-testid^="tile-"] [data-testid^="definition-"]').count();
  const panels = await page.locator('[data-testid="dashboard-grid"] [data-panel]').count();
  const panelDefs = await page.locator('[data-testid="dashboard-grid"] [data-panel] [data-testid^="definition-"]').count();
  const tabDef = await page.locator('[data-testid="dashboard-bottom"] [data-testid^="definition-"]').count();
  check(tiles === 8 && tileDefs === tiles && panels >= 3 && panelDefs === panels && tabDef === 1, `${label}: every dashboard figure, counter, panel and the open tab has a "what this counts" button`, `${tileDefs}/${tiles} tiles, ${panelDefs}/${panels} panels, ${tabDef} tab`);
  await page.locator('[data-testid="definition-devices"]').click();
  const def = page.locator('[data-testid="definition-devices-content"]');
  await def.waitFor({ timeout: 5_000 }).catch(() => {});
  const defText = (await def.innerText().catch(() => '')).replace(/\s+/g, ' ');
  const defHref = await def.getByRole('menuitem').getAttribute('href').catch(() => null);
  check(/Online means the agent checked in within 30 minutes/.test(defText) && defHref === '/endpoints', `${label}: the Devices figure says what it counts and links to the devices`, `${defText.slice(0, 120)} | ${defHref}`);
  await page.keyboard.press('Escape');
  check(!(await def.isVisible().catch(() => false)), `${label}: Escape closes the definition`);
  const name = await page.locator('[data-testid="definition-queue"]').getAttribute('aria-label');
  check(name === 'What Work on next counts', `${label}: a panel's definition button is named for the panel`, String(name));
  // 0.165 (ux.queue-row-fields, ux.queue-links): every Work on next row names an owner ("Unassigned"
  // when unknown) and its evidence in words, and the figures link where the server said.
  const rows = await page.locator('[data-testid="dashboard-queue"] [data-work-row]').evaluateAll((els) => els.map((e) => ({
    owner: e.getAttribute('data-owner'), evidence: e.getAttribute('data-evidence'), word: e.querySelector('[data-evidence-text]')?.textContent?.trim() ?? null,
  })));
  check(rows.every((x) => x.owner && ['fresh', 'stale', 'unknown'].includes(x.evidence ?? '') && ['Current', 'Stale', 'Unknown'].includes(x.word ?? '')),
    `${label}: every Work on next row names its owner and its evidence in words`, JSON.stringify(rows.slice(0, 4)));
  const tileHrefs = await page.locator('[data-testid^="tile-"] a[href]').evaluateAll((els) => els.map((e) => e.getAttribute('href')));
  check(tileHrefs.some((h) => /^\/alerts\?state=open&severity=critical/.test(h ?? '')), `${label}: the critical alerts figure links to the filtered alerts list`, JSON.stringify(tileHrefs));

  const saved = () => page.waitForResponse((r) => /\/me\/navigation\/preferences$/.test(r.url()) && r.request().method() === 'PUT', { timeout: 10_000 }).catch(() => null);
  try {
    await page.locator('[data-testid="dashboard-panels-trigger"]').click();
    let put = saved();
    await page.locator('[data-testid="dashboard-layout-owner"]').click();
    const r1 = await put;
    check(r1?.status() === 200, `${label}: choosing the owner panels is saved with the navigation preferences`, String(r1?.status()));
    await page.keyboard.press('Escape');
    await page.reload();
    await page.locator('[data-testid="dashboard-grid"]').waitFor({ timeout: 20_000 });
    await settled(page);
    // 0.129: the owner set's "Devices needing attention" is the same merged
    // panel, named for what it shows them; Being worked on is left out.
    const qTitle = (await page.locator('[data-testid="dashboard-queue"] h2').first().innerText().catch(() => '')).trim();
    const ip = await page.locator('[data-testid="dashboard-in-progress"]').count();
    check(qTitle === 'Devices needing attention' && ip === 0, `${label}: after a reload the owner set still shows: devices needing attention, nothing being worked on`, `queue "${qTitle}", in-progress ${ip}`);
    await page.locator('[data-testid="dashboard-panels-trigger"]').click();
    put = saved();
    await page.locator('[data-testid="dashboard-panel-in-progress"]').click();
    const r2 = await put;
    const body = r2 ? JSON.parse(r2.request().postData() ?? '{}') : {};
    check(body.dashboardLayout === 'custom' && JSON.stringify(body.dashboardPanels) === JSON.stringify(['attention', 'customers', 'in-progress', 'patch', 'recent-alerts', 'activity', 'map']),
      `${label}: ticking a panel makes the set "My choice", in reading order`, JSON.stringify(body));
    await page.keyboard.press('Escape');
    check(await page.locator('[data-testid="dashboard-in-progress"]').count() === 1, `${label}: the ticked panel appears without a reload`);
  } finally {
    await page.locator('[data-testid="dashboard-panels-trigger"]').click().catch(() => {});
    const put = saved();
    await page.locator('[data-testid="dashboard-layout-role"]').click().catch(() => {});
    await put;
    await page.keyboard.press('Escape').catch(() => {});
  }
  check(await page.locator('[data-testid="dashboard-in-progress"]').count() === 1 && (await page.locator('[data-testid="dashboard-queue"] h2').first().innerText().catch(() => '')).trim() === 'Work on next',
    `${label}: back on the role's set, every panel shows again`);
  if (vp === 'desktop') await cleanCheck(page, `${label} dashboard panels`);
}

/** 0.35: reachable with a silent agent is amber and says so — never a green "Online". */
async function agentSilentUi(page, f, label) {
  await go(page, `/endpoints?search=${encodeURIComponent(`${TAG}-BIRCH-SILENT`)}`);
  await rowsSettle(page, 1);
  const dot = page.locator('table [data-connectivity]').first();
  const cell = page.locator('[data-testid="last-seen-cell"]').first();
  const cellText = (await cell.innerText().catch(() => '')).trim();
  check(await dot.getAttribute('data-connectivity').catch(() => null) === 'agent_silent' && /agent silent 12 d/.test(cellText) && !/^Online/.test(cellText),
    `${label}: the device list draws a twelve-day-silent, RustDesk-reachable computer amber, "agent silent 12 d", not Online`, `${await dot.getAttribute('data-connectivity').catch(() => null)} / ${cellText}`);
  await go(page, `/endpoints/${f.silent.id}`);
  const st = page.locator('[data-testid="device-status"]');
  await st.waitFor({ timeout: 20_000 });
  const stText = (await st.innerText()).trim();
  const hint = await st.locator('dd').getAttribute('title');
  const dotCls = await st.locator('span[aria-hidden="true"]').getAttribute('class');
  check(stText.includes('Reachable (RustDesk) · agent silent 12 d') && /bg-status-warning-base/.test(dotCls ?? '') && /remote control should work/.test(hint ?? '') && /Update agent/.test(hint ?? ''),
    `${label}: its device page header says "Reachable (RustDesk) · agent silent 12 d" in amber, with a tooltip naming what still works and Update agent`, `${stText} | ${dotCls} | ${hint}`);
  // 0.37.2: Remote Support lists every reachable computer; a silent agent's card is amber, never the green "Online" it used to hard-code.
  await go(page, '/sessions');
  await settled(page);
  const card = page.locator('[data-status]', { hasText: `${TAG}-BIRCH-SILENT` }).first();
  await card.waitFor({ timeout: 20_000 }).catch(() => {});
  const cardTone = await card.getAttribute('data-status').catch(() => null);
  const cardDot = await card.locator('span[title]').first().getAttribute('class').catch(() => null);
  const cardText = (await card.innerText().catch(() => '')).trim();
  const counts = (await page.locator('[data-testid="reachable-counts"]').innerText().catch(() => '')).trim();
  check(cardTone === 'degraded' && /bg-status-warning-base/.test(cardDot ?? '') && !/bg-status-success-base/.test(cardDot ?? '') && /agent silent 12 d/.test(cardText) && /Agent last checked in 12d ago/.test(cardText) && /\d+ agent silent/.test(counts),
    `${label}: Remote Support draws the agent-silent computer amber with "agent silent 12 d" and counts it apart from online ones`, `${cardTone} | ${cardDot} | ${cardText.replace(/\s+/g, ' ')} | ${counts}`);
  await go(page, '/dashboard');
  await settled(page);
  const dash = await page.locator('main').innerText();
  // 0.129: "online / total", then "N agent silent · N offline" under it.
  check(/\d+ \/ \d+\s+\d+ agent silent · \d+ offline/.test(dash), `${label}: the dashboard's Devices figure counts agent-silent computers apart from online ones`, dash.match(/.{0,40}agent silent.{0,60}/)?.[0] ?? '');
  await cleanCheck(page, `${label} agent silent`);
}

/**
 * 0.66: an alert explains itself. The DS-HOME1 fixture: the five sections, the
 * honest "cannot be ruled out", the row's "partly checked" badge, the raw
 * event, the monitor rule and similar alerts — no console error, no side scroll.
 */
async function alertExplanation(page, f, vp, label) {
  const al = f.c.dsAlert;
  await go(page, `/alerts?alert=${al.id}`);
  const box = page.getByTestId('alert-explanation').first();
  await box.waitFor({ timeout: 20_000 }).catch(() => {});
  const t = await box.innerText().catch(() => '');
  // 0.92 (UX P1-6): the eight questions come first; the explanation box keeps why it was raised and how it was classified.
  const qs = page.getByTestId('alert-questions').first();
  await qs.waitFor({ timeout: 20_000 }).catch(() => {});
  const qt = await qs.innerText().catch(() => '');
  const answers = await qs.locator('[data-question]').evaluateAll((els) => els.map((e) => [e.getAttribute('data-question'), e.getAttribute('data-status')]));
  const ak = answers.map((x) => x[0]);
  check(['What happened?', 'Which customer and device are affected?', 'When was it observed?', 'How fresh is the evidence?', 'Why does it matter?', 'What can I safely do?', 'Was it verified as resolved?'].every((h) => qt.includes(h))
    && /shadow copy/i.test(qt) && /cannot be ruled out/.test(qt),
    `${label}: the alert answers the eight questions (what, who, when, how fresh, why it matters, what to do, verified)`, qt.replace(/\s+/g, ' ').slice(0, 400));
  check(JSON.stringify(ak.filter((k) => k !== 'ticket')) === JSON.stringify(['what', 'who', 'when', 'fresh', 'why', 'act', 'resolved'])
    && ['fresh', 'stale', 'unknown'].includes(answers.find((x) => x[0] === 'fresh')?.[1] ?? '') && answers.find((x) => x[0] === 'resolved')?.[1] === 'open',
    `${label}: in order, with the evidence's freshness and "not yet" resolved`, JSON.stringify(answers));
  check(/change nothing on the device/.test(qt) && /no ticket is needed/.test(qt), `${label}: and says acknowledging and resolving change nothing on the device and need no ticket`);
  check(['Why was this alert generated?', 'Classification details'].every((h) => t.includes(h)) && !t.includes('Recommended action') && /Partly seen/.test(t),
    `${label}: the explanation box keeps why it was raised and how sure Rem0te is, without repeating the answers`, t.replace(/\s+/g, ' ').slice(0, 300));
  check(await page.getByTestId('alert-investigate').first().innerText().catch(() => '') === 'Investigate on the device: Event log', `${label}: an event alert links to the device's Event log`);
  const badge = await page.locator('[data-testid="alerts-list"] [data-testid="alert-class"]').first().innerText().catch(() => '');
  check(/partly checked/.test(badge), `${label}: the alert row says it was only partly checked`, badge);
  const views = page.getByTestId('alert-views').first();
  await views.getByRole('button', { name: 'View raw event' }).click();
  const raw = await page.getByTestId('alert-raw').first().innerText().catch(() => '');
  check(/HarddiskVolumeShadowCopy59/.test(raw) && /0xC00000A2/.test(raw), `${label}: View raw event shows the event as the agent sent it`, raw.slice(0, 200));
  await views.getByRole('button', { name: 'View matching monitor rule' }).click();
  const rule = await page.getByTestId('alert-rule').first().innerText().catch(() => '');
  check(/disk-errors/.test(rule) && /"levels"/.test(rule), `${label}: View matching monitor rule names the monitor and its parameters`, rule.slice(0, 200));
  await views.getByRole('button', { name: /View similar alerts/ }).click();
  const sim = await page.getByTestId('alert-similar').first().innerText().catch(() => '');
  check(/No other alert you can see has the same event fingerprint/.test(sim), `${label}: View similar alerts says when there are none`, sim.slice(0, 200));
  if (vp === 'phone') await noSideScroll(page, `${label} alert explanation`);
  await cleanCheck(page, `${label} alert explanation`);
}

/**
 * 0.281 (mon.alert-evidence, §288): what the monitor measured and how the
 * alert ended. A resolved disk alert (its evidence as the monitor writes it,
 * observed long enough ago to read stale) and an open one read a minute ago
 * (current): the reading and the line, what it was about, when and from
 * where, current or stale in words, and the recovery by the monitor with its
 * reading. Every state is a word; axe on both.
 */
async function alertEvidenceUi(page, f, vp, label) {
  const ep = f.c?.dsAlert?.endpointId ?? null;
  const at = (ms) => new Date(Date.now() - ms).toISOString();
  const ev = (observedMs, windowMs, freshness) => ({ metric: 'volume.free_percent', value: 4.2, threshold: 10, unit: 'percent', subject: 'D:', observed_at: at(observedMs), source: 'inventory', freshness, stale_after: at(observedMs - windowMs) });
  const tag = `${vp[0]}${Math.random().toString(36).slice(2, 8)}`;
  const resolved = await prisma.monitorAlert.create({ data: {
    tenantId: f.tenant.id, customerId: f.A.id, endpointId: ep, ruleKey: `ui-ev-${tag}`, kind: 'DRIVE_FREE', dedupKey: `ui-ev-${tag}:r`, severity: 'WARNING', state: 'RESOLVED',
    title: `UI-EV-${tag}: drive D: 4.2% free`, resolvedAt: new Date(), resolveNote: 'Cleared: drive D: has room again.',
    detail: { drive: 'D:', freePercent: 4.2, minFreePercent: 10, evidence: ev(3 * 86_400_000, 48 * 3_600_000, 'fresh'), recovery: { observed_at: at(60_000), value: 31.5, by: 'monitor', basis: 'reading' } },
  } });
  const open = await prisma.monitorAlert.create({ data: {
    tenantId: f.tenant.id, customerId: f.A.id, endpointId: ep, ruleKey: `ui-ev-${tag}`, kind: 'DRIVE_FREE', dedupKey: `ui-ev-${tag}:o`, severity: 'WARNING',
    title: `UI-EV-${tag}: drive D: 4.2% free`, detail: { drive: 'D:', freePercent: 4.2, minFreePercent: 10, evidence: ev(60_000, 48 * 3_600_000, 'fresh') },
    notifyFrom: new Date(Date.now() + 86_400_000), nextCheckAt: new Date(Date.now() + 86_400_000),
  } });
  try {
    await go(page, `/alerts?state=all&alert=${resolved.id}`);
    const box = page.getByTestId('alert-evidence').first();
    await box.waitFor({ timeout: 20_000 }).catch(() => {});
    const t = (await box.innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(/What the monitor measured/.test(t) && /Free space/.test(t) && /4\.2% \(line: 10%\)/.test(t) && /About D:/.test(t) && /from the inventory pass/.test(t),
      `${label}: the alert says what the monitor measured: 4.2% free against 10% on D:, from the inventory pass`, t.slice(0, 300));
    const fresh = await box.getByTestId('alert-evidence-fresh').innerText().catch(() => '');
    check(/^stale since /.test(fresh.trim()), `${label}: a reading three days old past its 48-hour window says "stale since …" in words`, fresh);
    const rec = (await page.getByTestId('alert-recovery').first().innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(/Recovery:/.test(rec) && /by the monitor/.test(rec) && /the monitor read normal again/.test(rec) && /31\.5%/.test(rec), `${label}: the recovery says the monitor read normal again, with its reading`, rec);
    const raw = await page.getByTestId('alert-detail').first().locator('dl').last().innerText().catch(() => '');
    check(!/\bevidence\b|\brecovery\b/i.test(raw) || /What the monitor measured/.test(raw), `${label}: the evidence is not repeated as raw key/value pairs`, raw.slice(0, 200));
    await cleanCheck(page, `${label} alert evidence (resolved)`);
    await go(page, `/alerts?alert=${open.id}`);
    const box2 = page.getByTestId('alert-evidence').first();
    await box2.waitFor({ timeout: 20_000 }).catch(() => {});
    const fresh2 = await box2.getByTestId('alert-evidence-fresh').innerText().catch(() => '');
    check(fresh2.trim() === 'current' && !(await page.getByTestId('alert-recovery').count()), `${label}: an open alert read a minute ago says "current", with no recovery yet`, fresh2);
    if (vp === 'phone') await noSideScroll(page, `${label} alert evidence`);
    await cleanCheck(page, `${label} alert evidence (open)`);
  } finally {
    await prisma.monitorAlert.deleteMany({ where: { id: { in: [resolved.id, open.id] } } });
  }
}

/**
 * 0.67: Report false positive and the False positives & rules page. The
 * first desktop run reports DS-HOME1's alert (recommending prevention, not
 * resolving it, so the 0.66 checks still hold on later runs), proposes a rule
 * from the recommendation, tests it and opens the approval dialog — which it
 * cancels, so nothing is approved and the alert is unchanged. Every run checks
 * the modal and the page draw without a console error or a side scroll.
 */
let fpReported = false;
async function falsePositiveUi(page, f, vp, label) {
  const al = f.c.dsAlert;
  await go(page, `/alerts?alert=${al.id}`);
  const open = page.getByTestId('fp-open').first();
  await open.waitFor({ timeout: 20_000 }).catch(() => {});
  await open.click();
  const dlg = page.getByTestId('fp-dialog');
  await dlg.getByTestId('fp-alert').waitFor({ timeout: 20_000 }).catch(() => {});
  const t = await dlg.innerText().catch(() => '');
  check(/does not turn off the monitor/.test(t) && /disk-errors/.test(t) && /Similar alerts/.test(t),
    `${label}: Report false positive shows the alert, its monitor and similar alerts, and says it does not turn the monitor off`, t.replace(/\s+/g, ' ').slice(0, 300));
  if (!fpReported) {
    const reasons = await dlg.getByTestId('fp-reasons').locator('input[type="radio"]').count();
    check(reasons === 8, `${label}: the dialog offers the eight reasons`, String(reasons));
    check(await dlg.getByTestId('fp-submit').isDisabled(), `${label}: Report waits for a reason`);
    await dlg.getByLabel('Known harmless event').check();
    await dlg.getByTestId('fp-recommend').check();
    const proposed = await dlg.getByTestId('fp-proposed').innerText().catch(() => '');
    check(/a suggestion/.test(proposed), `${label}: recommending prevention shows the proposed handling as a suggestion`, proposed.slice(0, 200));
    if (vp === 'phone') await noSideScroll(page, `${label} false-positive dialog`);
    await dlg.getByTestId('fp-submit').click();
    await dlg.waitFor({ state: 'detached', timeout: 20_000 }).catch(() => {});
    fpReported = true;
    const badge = page.getByTestId('alert-fp-count').first();
    await badge.waitFor({ timeout: 20_000 }).catch(() => {});
    check(/×1/.test(await badge.innerText().catch(() => '')), `${label}: the alert now says it was reported as a false positive once`);
    const st = await prisma.monitorAlert.findUnique({ where: { id: al.id }, select: { state: true, severity: true } });
    check(st?.state !== 'RESOLVED' && st?.severity === al.severity, `${label}: reporting without "Also resolve" left the alert open and unchanged`, JSON.stringify(st));
  } else {
    check(await dlg.getByTestId('fp-already').count() === 1, `${label}: a second look says you already reported it`);
    if (vp === 'phone') await noSideScroll(page, `${label} false-positive dialog`);
    await page.keyboard.press('Escape');
  }
  await cleanCheck(page, `${label} false-positive dialog`);

  await go(page, '/alerts/quality');
  await page.getByTestId('q-totals').waitFor({ timeout: 20_000 }).catch(() => {});
  const totals = await page.getByTestId('q-totals').innerText().catch(() => '');
  check(/False-positive reports/.test(totals) && /Rules pending approval/.test(totals), `${label}: False Positives & Rule Improvements shows its totals`, totals.replace(/\s+/g, ' ').slice(0, 200));
  if (fpProposed) {
    // Proposing converted the recommendation; the rule waits in the rules list, unapproved.
    const row = page.getByTestId('q-rule-row').filter({ hasText: 'disk-errors' }).first();
    await row.waitFor({ timeout: 20_000 }).catch(() => {});
    check(/pending/.test(await row.innerText().catch(() => '')), `${label}: the proposed rule is listed as pending, not applied`);
  }
  const rec = page.locator('[data-testid="q-rec"][data-monitor="disk-errors"]').first();
  if (!fpProposed) {
    await rec.waitFor({ timeout: 20_000 }).catch(() => {});
    check(/never approve anything/.test(await rec.innerText().catch(() => '')), `${label}: the recommendation card says reports never approve anything`);
  }
  if (vp === 'desktop' && !fpProposed) {
    fpProposed = true;
    await rec.getByTestId('q-rec-propose').click();
    const ed = page.getByTestId('q-editor');
    await ed.waitFor({ timeout: 10_000 });
    await ed.getByTestId('q-editor-save').click();
    const detail = page.getByTestId('q-rule-detail').first();
    await detail.waitFor({ timeout: 20_000 }).catch(() => {});
    check(/Not tested yet/.test(await detail.innerText().catch(() => '')) && await detail.getByTestId('q-approve').isDisabled(), `${label}: a proposed rule cannot be approved before it is tested`);
    await detail.getByRole('button', { name: /Test proposed rule/ }).click();
    await detail.getByTestId('q-sim').waitFor({ timeout: 30_000 }).catch(() => {});
    const sim = await detail.getByTestId('q-sim').innerText().catch(() => '');
    check(/Over the last \d+ days/.test(sim), `${label}: Test proposed rule shows what it would have done to stored alerts`, sim.slice(0, 200));
    await detail.getByTestId('q-approve').click();
    const ad = page.getByTestId('q-approve-dialog');
    await ad.waitFor({ timeout: 10_000 }).catch(() => {});
    check(/roll it back/.test(await ad.innerText().catch(() => '')), `${label}: the approval dialog says what the rule will do and that it can be rolled back`);
    await ad.getByRole('button', { name: 'Cancel' }).click();
    const row = await prisma.alertQualityRule.findFirst({ where: { customerId: f.B.id }, orderBy: { createdAt: 'desc' }, select: { status: true } });
    check(row?.status === 'pending', `${label}: cancelling leaves the rule awaiting approval`, JSON.stringify(row));
    const st = await prisma.monitorAlert.findUnique({ where: { id: al.id }, select: { state: true, severity: true } });
    check(st?.state !== 'RESOLVED' && st?.severity === al.severity, `${label}: an unapproved rule did not touch the alert`, JSON.stringify(st));
  }
  if (vp === 'phone') await noSideScroll(page, `${label} false positives page`);
  await cleanCheck(page, `${label} false positives page`);
}
let fpProposed = false;

// ── 0.36 ────────────────────────────────────────────────────────────────────

// 0.100: the markers take the status base colours, which differ by theme, so
// the expected fills are read from the page through the same classes.
const FILL_CLASS = { online: 'fill-status-success-base', agent_silent: 'fill-status-warning-base', offline: 'fill-slate-500' };
async function expectedFills(page) {
  return page.evaluate((classes) => {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    document.body.appendChild(svg);
    const out = {};
    for (const [k, c] of Object.entries(classes)) {
      const el = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
      el.setAttribute('class', c); svg.appendChild(el); out[k] = getComputedStyle(el).fill;
    }
    svg.remove();
    return out;
  }, FILL_CLASS);
}
/** The marker drawn for a fixture place, or null: its state, its computed fill, and whether it is on screen. */
async function marker(page, city) {
  const m = page.locator(`[data-testid="dashboard-map"] circle[data-place="${city}"]`);
  if (!(await m.count())) return null;
  return m.first().evaluate((el) => { const r = el.getBoundingClientRect(); return { state: el.getAttribute('data-connectivity'), fill: getComputedStyle(el).fill, w: r.width, x: r.x, y: r.y }; });
}

/**
 * The dashboard map's markers, resolved through the API's GeoipService from
 * the fixture database: an agent-silent computer alone at a place is amber,
 * never green; the online and offline ones beside it are green and grey; the
 * tooltip says "agent silent". Then a Business Owner of A sees A's marker and
 * none of B's.
 */
async function mapMarkers(page, label) {
  await go(page, '/dashboard');
  await openLocations(page);
  await page.locator(`[data-testid="dashboard-map"] circle[data-place="${GEO.silent.city}"]`).waitFor({ timeout: 20_000 }).catch(() => {});
  const [s, o, x] = [await marker(page, GEO.silent.city), await marker(page, GEO.online.city), await marker(page, GEO.offline.city)];
  const FILL = await expectedFills(page);
  check(new Set(Object.values(FILL)).size === 3, `${label}: the three marker colours differ`, JSON.stringify(FILL));
  check(s?.state === 'agent_silent' && s.fill === FILL.agent_silent && s.w > 0,
    `${label}: the map draws the agent-silent computer's marker (${GEO.silent.city}) amber, not green`, JSON.stringify(s));
  check(o?.state === 'online' && o.fill === FILL.online && x?.state === 'offline' && x.fill === FILL.offline,
    `${label}: beside it the online computer's marker is green and the offline one's grey`, JSON.stringify({ o, x }));
  // The tooltip, from hovering the amber marker itself.
  await page.locator(`[data-testid="dashboard-map"] circle[data-place="${GEO.silent.city}"]`).hover({ force: true }).catch(() => {});
  const tip = page.locator('[data-testid="dashboard-map"] .bg-popover');
  await tip.waitFor({ timeout: 5_000 }).catch(() => {});
  const tipText = (await tip.innerText().catch(() => '')).replace(/\s+/g, ' ');
  check(tipText.includes(GEO.silent.city) && /1 device · 0 online · 1 agent silent/.test(tipText),
    `${label}: hovering it says "1 computer · 0 online · 1 agent silent"`, tipText);
  await cleanCheck(page, `${label} map markers`);
}
async function mapMarkersOwner(page, label) {
  await go(page, '/dashboard');
  await openLocations(page);
  await page.locator(`[data-testid="dashboard-map"] circle[data-place="${GEO.offline.city}"]`).waitFor({ timeout: 20_000 }).catch(() => {});
  const [s, o, x] = [await marker(page, GEO.silent.city), await marker(page, GEO.online.city), await marker(page, GEO.offline.city)];
  check(x?.state === 'offline' && s === null && o === null,
    `${label}: a Business Owner of A sees A's marker (${GEO.offline.city}) and neither of B's`, JSON.stringify({ s, o, x }));
  // Put the default tab back: the choice is remembered per person.
  await page.locator('[data-testid="dashboard-tab-activity"]').click().catch(() => {});
}

/**
 * With a containment banner showing, the dashboard still fits 1920 × 1080
 * (0.101: the one-screen layout starts at 1280 × 1000; it was 1440 × 900):
 * it is sized to the viewport less the top bar AND the banner
 * (--containment-banner-h), so neither the document nor <main> scrolls and
 * every panel stays inside the window. The pause is on business B and lives
 * only for this check.
 */
async function dashboardBanner(browser, f, theme, label) {
  const pause = await prisma.containmentPause.create({ data: {
    scope: 'BUSINESS', customerId: f.B.id, kinds: ['updates'], reason: `UI suite ${TAG}: dashboard layout under a banner`, setById: f.admin.id, setBy: 'msp',
  } });
  const ctx = await browser.newContext({ viewport: { width: 1920, height: 1080 }, extraHTTPHeaders: { 'x-forwarded-for': ip() } });
  await ctx.addInitScript((t) => { try { localStorage.setItem('theme', t); } catch { /* */ } }, theme);
  try {
    const tag = `${label} 1920×1080 with a containment banner`;
    const page = await signIn(ctx, f.admin.email, tag, theme);
    await go(page, '/dashboard');
    const banner = page.locator('[data-testid="containment-banner"]');
    await banner.waitFor({ timeout: 20_000 });
    await page.locator('[data-testid="dashboard-grid"]').waitFor({ timeout: 20_000 });
    await settled(page);
    await page.waitForTimeout(300);
    const m = await page.evaluate(() => {
      const main = document.querySelector('main');
      const b = document.querySelector('[data-testid="containment-banner"]').getBoundingClientRect();
      const panels = [...document.querySelectorAll('[data-testid="dashboard-grid"] [data-panel], [data-testid="dashboard-bottom"]')].map((el) => { const r = el.getBoundingClientRect(); return { id: el.getAttribute('data-testid'), bottom: Math.round(r.bottom) }; });
      return { doc: document.documentElement.scrollHeight, vh: innerHeight, mainScroll: main.scrollHeight, mainClient: main.clientHeight, banner: Math.round(b.height),
        varH: getComputedStyle(document.documentElement).getPropertyValue('--containment-banner-h').trim(), panels };
    });
    check(m.banner > 0 && Math.abs(parseFloat(m.varH) - m.banner) <= 1, `${tag}: the banner (${m.banner} px) publishes its height as --containment-banner-h (${m.varH})`, JSON.stringify(m));
    check(m.doc <= m.vh && m.mainScroll <= m.mainClient + 1, `${tag}: the dashboard still fits — the document (${m.doc} ≤ ${m.vh}) and the page (${m.mainScroll} ≤ ${m.mainClient}) do not scroll`, JSON.stringify(m));
    check(m.panels.length >= 4 && m.panels.every((p) => p.bottom <= m.vh + 1), `${tag}: all ${m.panels.length} panels and the tabs are inside the viewport`, JSON.stringify(m.panels));
    await page.screenshot({ path: path.join(OUT_DIR, `dashboard-banner-1920x1080-${theme}.png`) });
    await cleanCheck(page, `${tag} dashboard`);
  } finally {
    await ctx.close();
    await prisma.containmentPause.delete({ where: { id: pause.id } }).catch(() => {});
  }
}

/**
 * Support invitations (0.241, §237): a Business Owner makes one on the Quick
 * Connect page through the step-up dialog, and the link is shown once; the
 * person's page, signed out in its own context, names the technician, says
 * they must accept on their own screen and can disconnect at any time, takes
 * the token out of the address bar, and takes their RustDesk ID; the link
 * then refuses a second visit; the technician's list says Used. axe runs on
 * both pages (go()). Quick Connect is switched on for the check and put back.
 */
async function supportInvitationsUi(browser, f, vp, theme, label) {
  const qc = await prisma.platformSettings.findUnique({ where: { id: 'singleton' }, select: { quickConnectEnabled: true } });
  await prisma.platformSettings.upsert({ where: { id: 'singleton' }, create: { id: 'singleton', quickConnectEnabled: true }, update: { quickConnectEnabled: true } });
  await prisma.customer.update({ where: { id: f.A.id }, data: { quickConnectEnabled: true } });
  const ctx = await newContext(browser, vp, theme);
  const pctx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.owner.email, `${label} (owner, invitations)`, theme);
    await go(page, '/quick-connect');
    const card = page.getByTestId('support-invitations');
    await card.waitFor({ timeout: 15_000 }).catch(() => {});
    check(await card.isVisible(), `${label}: the Quick Connect page has a Support invitations card`);
    await forgetStepUp(page);
    await card.getByRole('button', { name: /Make an invitation/ }).click();
    await confirmStepUp(page, label, 'making a support invitation');
    const box = page.getByTestId('invitation-link');
    await box.waitFor({ timeout: 15_000 }).catch(() => {});
    const link = await page.locator('#inv-link').inputValue().catch(() => '');
    check(/\/support\/invite#[A-Za-z0-9_-]{43}$/.test(link), `${label}: the link is shown once, with its token in the fragment`, link);
    await cleanCheck(page, `${label} make a support invitation`, stepUp403);

    const pub = await pctx.newPage();
    instrument(pub);
    const u = new URL(link || `${WEB}/support/invite`);
    await go(pub, `${u.pathname}${u.hash}`);
    const main = (await pub.locator('main').innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(/Remote support from UI owner/.test(main) && /accept/i.test(main) && /disconnect at any time/i.test(main), `${label}: the person's page names the technician, and says they must accept and can disconnect at any time`, main.slice(0, 300));
    check(new URL(pub.url()).hash === '', `${label}: the token is taken out of the address bar`, pub.url());
    await noSideScroll(pub, `${label} support invitation page`);
    await pub.locator('#inv-id').fill('123 456 789');
    await pub.locator('#inv-ack').check();
    await pub.getByRole('button', { name: 'Send my ID' }).click();
    await pub.getByTestId('invitation-sent').waitFor({ timeout: 15_000 }).catch(() => {});
    check(await pub.getByTestId('invitation-sent').isVisible(), `${label}: sending the ID says what happens next`);
    await shot(pub, `${label}-support-invitation-sent`);
    await cleanCheck(pub, `${label} support invitation page`);
    // A second visit is a fresh page: in the same one only the fragment would change, and nothing reloads.
    const again = await pctx.newPage();
    instrument(again);
    await go(again, `${u.pathname}${u.hash}`);
    await again.getByTestId('invitation-not-valid').waitFor({ timeout: 15_000 }).catch(() => {});
    check(await again.getByTestId('invitation-not-valid').isVisible(), `${label}: the used link answers "not valid" on a second visit`);
    await cleanCheck(again, `${label} used support invitation`, (p) => p.kind === 'http' && p.status === 410 && /support-invitations\/open/.test(p.url));

    await go(page, '/quick-connect');
    const used = page.locator('[data-invitation-status="USED"]').first();
    await used.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await used.isVisible() && /Used/.test(await used.innerText()) && /123456789/.test(await used.innerText()), `${label}: the technician's list says Used, with the ID`, await used.innerText().catch(() => ''));
    await cleanCheck(page, `${label} support invitations list`);

    // 0.246.1 (§245): revoked from the list (asked with useConfirm), the
    // reason, who and when under the badge; one revoked by the system (an
    // expired assignment, written as the listener writes it) says so.
    const now = new Date();
    await prisma.supportInvitation.create({ data: {
      tenantId: f.tenant.id, customerId: f.A.id, createdById: f.owner.id, tokenHash: createHash('sha256').update(randomBytes(32)).digest('hex'),
      createdAt: now, expiresAt: new Date(now.getTime() + 30 * 60_000), status: 'REVOKED', revokedAt: now, revokedById: null,
      revokeReason: 'access_lost', revokeTrigger: 'assignment_expired',
    } });
    const ask = page.getByRole('alertdialog').or(page.getByRole('dialog')).first();
    await used.getByRole('button', { name: 'Revoke' }).click().catch(() => {});
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    check(/Revoke this invitation\?/.test(await ask.innerText().catch(() => '')), `${label}: Revoke asks first, in a dialog`);
    await ask.getByRole('button', { name: 'Revoke' }).click().catch(() => {});
    await ask.waitFor({ state: 'detached', timeout: 5_000 }).catch(() => {});
    const manual = page.locator('[data-revoke-reason="manual"]').first();
    await manual.waitFor({ timeout: 20_000 }).catch(() => {});
    const mw = (await manual.innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(/Revoked from the invitations list\./.test(mw) && /By you, /.test(mw), `${label}: the revoked row says why and that you did it, with when`, mw);
    const sys = page.locator('[data-revoke-reason="access_lost"]').first();
    const sw = (await sys.innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(/lost access: their technician assignment expired\./.test(sw) && /By the system, /.test(sw), `${label}: one revoked by the system says so, and why`, sw);
    await noSideScroll(page, `${label} support invitations, revoked`);
    await shot(page, `${label}-support-invitations-revoked`);
    await cleanCheck(page, `${label} revoked support invitations`);
  } finally {
    await ctx.close(); await pctx.close();
    await prisma.supportInvitation.deleteMany({ where: { customerId: f.A.id } }).catch(() => {});
    await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { quickConnectEnabled: qc?.quickConnectEnabled ?? false } }).catch(() => {});
  }
}

/**
 * The agent removed at the computer (0.244, §240): a computer whose agent
 * reported `rem0te-agent.exe uninstall` (its AGENT_REMOVED_AT_DEVICE audit
 * row, written here as the report writes it). The device list marks the row
 * "Agent removed"; the device page says when and by whom and offers Archive
 * device…, which asks with the console's confirmation (axe on the open
 * dialog), is cancelled once and then archives through the existing route
 * and returns to the list. A Business User with computers:view only sees the
 * notice and no Archive button. A fresh computer per combination.
 */
async function agentRemovedUi(browser, f, vp, theme, label) {
  const name = `${TAG}-GONE-${vp[0]}${theme[0]}`;
  const gone = await prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: f.A.id, name, hostname: `${name.toLowerCase()}.corp.example.com`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: false, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(Date.now() - 2 * 3600_000), deviceClass: 'WORKSTATION', updateChannel: 'signed',
  } });
  await prisma.activityLog.create({ data: {
    action: 'AGENT_REMOVED_AT_DEVICE', tenantId: f.tenant.id, customerId: f.A.id, resource: 'endpoint', resourceId: gone.id,
    metadata: { rustdeskId: null, hostname: gone.hostname, reportedBy: 'device', operator: 'CONTOSO\\admin', rustdesk: 'kept', leftovers: 0, failed: 0 },
  } });
  const ctx = await newContext(browser, vp, theme);
  const mctx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.owner.email, `${label} (owner, agent removed)`, theme);
    await go(page, `/endpoints?search=${encodeURIComponent(name)}`);
    const mark = page.getByTestId('row-agent-removed').first();
    await mark.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await mark.isVisible() && (await mark.innerText()).trim() === 'Agent removed', `${label}: the device list marks the row "Agent removed"`, await mark.innerText().catch(() => '(missing)'));
    await cleanCheck(page, `${label} device list, agent removed`);

    await go(page, `/endpoints/${gone.id}`);
    const notice = page.getByTestId('agent-removed-notice');
    await notice.waitFor({ timeout: 20_000 }).catch(() => {});
    const words = (await notice.innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(await notice.isVisible() && /Agent removed/.test(words) && /removed at this device/.test(words) && /CONTOSO\\admin/.test(words) && /RustDesk was kept/.test(words),
      `${label}: the device page says the agent was removed at the device, when, by which account, and that RustDesk was kept`, words.slice(0, 400));
    await noSideScroll(page, `${label} device page, agent removed`);
    await shot(page, `${label}-agent-removed`);
    const ask = page.getByRole('alertdialog').or(page.getByRole('dialog')).first();
    await page.getByTestId('agent-removed-archive').click().catch(() => {});
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    const q = await ask.innerText().catch(() => '');
    check(/Archive this device\?/.test(q) && /nobody can connect/.test(q) && /history is kept/.test(q), `${label}: Archive device… asks first, in the archive's own words`, q.slice(0, 300));
    const found = await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}` }]);
    check(found.length === 0, `${label}: axe finds nothing on the archive confirmation`, found.map((v) => `${v.id} (${v.sample})`).join('; '));
    await ask.getByRole('button', { name: 'Cancel' }).click().catch(() => {});
    await ask.waitFor({ state: 'detached', timeout: 5_000 }).catch(() => {});
    check((await prisma.endpoint.findUnique({ where: { id: gone.id } })).status === 'ACTIVE', `${label}: cancelled, nothing is archived`);
    await page.getByTestId('agent-removed-archive').click().catch(() => {});
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    await ask.getByRole('button', { name: 'Archive device' }).click().catch(() => {});
    if (await stepUpDialog(page).isVisible().catch(() => false)) await confirmStepUp(page, label, 'archiving a device');
    await page.waitForURL((u) => u.pathname === '/endpoints', { timeout: 15_000 }).catch(() => {});
    const archivedRow = await prisma.endpoint.findUnique({ where: { id: gone.id } });
    check(archivedRow.status === 'ARCHIVED' && new URL(page.url()).pathname === '/endpoints',
      `${label}: confirmed, it is archived through the existing route and the list opens`, page.url());
    // 0.303 (§240, the owner's decision of 2026-12-27): with the retired reason Agent removed.
    check(archivedRow.retiredReason === 'agent_removed', `${label}: 0.303: recorded with the retired reason Agent removed`, String(archivedRow.retiredReason));
    await cleanCheck(page, `${label} archive from the agent-removed notice`, stepUp403);

    // computers:view only: told, offered nothing (restored first, so it is in their list).
    await prisma.endpoint.update({ where: { id: gone.id }, data: { status: 'ACTIVE', retiredAt: null, retiredReason: null } });
    const mp = await signIn(mctx, f.member.email, `${label} (member, agent removed)`, theme);
    await go(mp, `/endpoints/${gone.id}`);
    const mn = mp.getByTestId('agent-removed-notice');
    await mn.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await mn.isVisible() && await mp.getByTestId('agent-removed-archive').count() === 0 && await mp.getByTestId('agent-removed-reinstall').count() === 0,
      `${label}: a Business User with computers:view sees the notice and no Archive or Reinstall`);
    await cleanCheck(mp, `${label} member device page, agent removed`);
  } finally {
    await ctx.close(); await mctx.close();
  }
}

/**
 * 0.279 (§286; dm.inventory-state, dm.billing-exclusion). Two computers of A,
 * one offline for 3 days (offline) and one silent for 20 (stale). The owner
 * sets a billing exclusion through the dialog (stored redacted, audited,
 * nothing else changed), archives the stale one choosing Decommissioned (the
 * reason stored, the page says Retired · Decommissioned, the list's Retired
 * filter finds it), and restores it. The Platform Admin's Settings card shows
 * the threshold. A Business User with View devices sees the rows, no edit.
 */
async function inventoryStateUi(browser, f, vp, theme, label) {
  const sfxI = `${vp[0]}${theme[0]}`;
  const mkI = (name, ago, online) => prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: f.A.id, name: `${TAG}-INV-${name}-${sfxI}`, hostname: `${TAG.toLowerCase()}-inv-${name.toLowerCase()}-${sfxI}.corp.example.com`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: online, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(Date.now() - ago), deviceClass: 'WORKSTATION',
  } });
  const off = await mkI('OFF', 3 * 86400_000, false);
  const stale = await mkI('STALE', 20 * 86400_000, false);
  const ctx = await newContext(browser, vp, theme);
  const mctx = await newContext(browser, vp, theme);
  const actx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.owner.email, `${label} (owner, inventory state)`, theme);
    await go(page, `/endpoints/${off.id}`);
    const st = page.getByTestId('device-inventory-state');
    await st.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await st.getAttribute('data-state').catch(() => null) === 'offline' && /Offline/.test(await st.innerText().catch(() => '')), `${label}: the device page says Offline (a word, not a colour) for 3 days without a report`);
    const bx = page.getByTestId('device-billing-exclusion');
    check(await bx.getAttribute('data-exclusion').catch(() => null) === 'none' && /Not excluded/.test(await bx.innerText().catch(() => '')), `${label}: Billing says Not excluded`);
    await page.getByTestId('billing-exclusion-edit').click().catch(() => {});
    const dlg = page.getByTestId('billing-exclusion-dialog');
    await dlg.waitFor({ timeout: 10_000 }).catch(() => {});
    check(/changes nothing about how this\s+device is managed/.test((await dlg.innerText().catch(() => '')).replace(/\s+/g, ' ')) || /changes nothing about how this device is managed/.test((await dlg.innerText().catch(() => '')).replace(/\s+/g, ' ')),
      `${label}: the exclusion dialog says it changes nothing about management and deletes nothing`);
    await page.getByTestId('billing-exclusion-select').selectOption('spare').catch(() => {});
    await page.getByTestId('billing-exclusion-note').fill('kept in the cupboard, password is hunter2').catch(() => {});
    let found = await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}` }]);
    check(found.length === 0, `${label}: axe finds nothing on the billing exclusion dialog`, found.map((v) => `${v.id} (${v.sample})`).join('; '));
    await page.getByTestId('billing-exclusion-save').click().catch(() => {});
    await dlg.waitFor({ state: 'detached', timeout: 10_000 }).catch(() => {});
    let row = null;
    for (let i = 0; i < 20; i++) { row = await prisma.endpoint.findUnique({ where: { id: off.id } }); if (row?.billingExclusion === 'spare') break; await sleep(250); }
    const audit = await prisma.activityLog.findFirst({ where: { action: 'ENDPOINT_BILLING_EXCLUSION_CHANGED', resourceId: off.id } });
    check(row?.billingExclusion === 'spare' && /cupboard/.test(row?.billingExclusionNote ?? '') && !/hunter2/.test(row?.billingExclusionNote ?? '') && row?.status === 'ACTIVE' && row?.isManaged === true && audit?.metadata?.after === 'spare',
      `${label}: saved as Spare, the note stored redacted, audited, the device still active and managed`, JSON.stringify({ e: row?.billingExclusion, n: row?.billingExclusionNote }));
    await page.getByTestId('device-billing-note').waitFor({ timeout: 10_000 }).catch(() => {});
    check(/Excluded: Spare/.test(await bx.innerText().catch(() => '')), `${label}: the page now says Excluded: Spare with the redacted note`);
    await cleanCheck(page, `${label} device page, billing exclusion`);

    // Archive asks why; Decommissioned is stored and shown.
    await go(page, `/endpoints/${stale.id}`);
    await st.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await st.getAttribute('data-state').catch(() => null) === 'stale' && /Stale/.test(await st.innerText().catch(() => '')), `${label}: 20 days without a report is Stale, not Offline`);
    await page.getByTestId('action-more').click().catch(() => {});
    await page.getByRole('menuitem', { name: /Archive device/ }).click().catch(() => {});
    const ask = page.getByTestId('confirm-dialog');
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    const sel = page.getByTestId('archive-reason-select');
    check(await sel.isVisible().catch(() => false) && await sel.inputValue().catch(() => '') === 'archived', `${label}: Archive device… asks why it is leaving, Archived chosen by default`);
    found = await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}` }]);
    check(found.length === 0, `${label}: axe finds nothing on the archive confirmation with its reason`, found.map((v) => `${v.id} (${v.sample})`).join('; '));
    await sel.selectOption('decommissioned').catch(() => {});
    await ask.getByRole('button', { name: 'Archive device' }).click().catch(() => {});
    if (await stepUpDialog(page).isVisible().catch(() => false)) await confirmStepUp(page, label, 'archiving a device');
    await page.waitForURL((u) => u.pathname === '/endpoints', { timeout: 15_000 }).catch(() => {});
    const gone = await prisma.endpoint.findUnique({ where: { id: stale.id } });
    check(gone?.status === 'ARCHIVED' && gone?.retiredReason === 'decommissioned' && gone?.retiredAt, `${label}: archived as Decommissioned, with the time`, JSON.stringify({ s: gone?.status, r: gone?.retiredReason }));
    await cleanCheck(page, `${label} archive with a reason`, stepUp403);

    // The list: the Retired filter finds it with its reason, in the Inventory column.
    await go(page, `/endpoints?inventory=retired&status=archived&search=${encodeURIComponent(`${TAG}-INV-STALE-${sfxI}`)}`);
    if (vp === 'desktop') {
      // The Columns menu is a desktop control (hidden under 640 px).
      await page.getByRole('button', { name: /Columns/ }).first().click().catch(() => {});
      await page.getByRole('menuitem', { name: /^Inventory/ }).click().catch(() => {});
      await page.keyboard.press('Escape').catch(() => {});
      const cell = page.getByTestId('inventory-cell').first();
      await cell.waitFor({ timeout: 15_000 }).catch(() => {});
      check(await cell.getAttribute('data-state').catch(() => null) === 'retired' && /Retired/.test(await cell.innerText().catch(() => '')) && /Decommissioned/.test(await cell.innerText().catch(() => '')),
        `${label}: the list's Retired filter finds it, and the Inventory column says Retired · Decommissioned`, await cell.innerText().catch(() => '(no cell)'));
    } else {
      await page.getByText(`${TAG}-INV-STALE-${sfxI}`).first().waitFor({ timeout: 15_000 }).catch(() => {});
      check(await page.getByText(`${TAG}-INV-STALE-${sfxI}`).first().isVisible().catch(() => false), `${label}: the list's Retired filter finds it`);
    }
    await noSideScroll(page, `${label} device list, inventory column`);
    await shot(page, `${label}-inventory-list`);
    await cleanCheck(page, `${label} device list, inventory`);

    // Restored: the reason goes, and the page says Stale again.
    await go(page, `/endpoints/${stale.id}`);
    await page.getByTestId('action-more').click().catch(() => {});
    await page.getByRole('menuitem', { name: /Restore device/ }).click().catch(() => {});
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    check(await page.getByTestId('archive-reason-select').count() === 0, `${label}: Restore asks no reason`);
    await ask.getByRole('button', { name: 'Restore device' }).click().catch(() => {});
    let back = null;
    for (let i = 0; i < 20; i++) { back = await prisma.endpoint.findUnique({ where: { id: stale.id } }); if (back?.status === 'ACTIVE') break; await sleep(250); }
    check(back?.status === 'ACTIVE' && back?.retiredReason === null && back?.retiredAt === null, `${label}: restored, the reason and time cleared`);
    // The archived device's page was opened to restore it: the console's recent-visit record is refused for an
    // archived device by design (lib/navigation.ts: "a refused visit is simply not recorded"), a 404 and nothing else.
    const archivedVisit = (p) => stepUp403(p) || (p.kind === 'http' && p.status === 404 && p.method === 'POST' && /\/me\/navigation\/recent$/.test(p.url));
    await cleanCheck(page, `${label} restore`, archivedVisit);

    // View devices only: the rows, no edit.
    const mp = await signIn(mctx, f.member.email, `${label} (member, inventory state)`, theme);
    await go(mp, `/endpoints/${off.id}`);
    await mp.getByTestId('device-billing-exclusion').waitFor({ timeout: 20_000 }).catch(() => {});
    check(await mp.getByTestId('device-inventory-state').isVisible().catch(() => false) && await mp.getByTestId('billing-exclusion-edit').count() === 0,
      `${label}: a Business User with View devices sees the state and the exclusion, and no edit`);
    await cleanCheck(mp, `${label} member device page, inventory`);

    // The Platform Admin's Settings card.
    const ap = await signIn(actx, f.admin.email, `${label} (admin, inventory settings)`, theme);
    await go(ap, '/settings?tab=monitoring');
    const card = ap.getByTestId('inventory-state-card');
    await card.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await ap.getByTestId('inventory-stale-days').inputValue().catch(() => '') === '14' && /Offline means not\s+reachable right now/.test((await card.innerText().catch(() => '')).replace(/\s+/g, ' ')),
      `${label}: Settings → Monitoring & API → Inventory state shows 14 days and says offline is not stale`);
    await cleanCheck(ap, `${label} settings, inventory state`);
  } finally {
    await ctx.close(); await mctx.close(); await actx.close();
    // stack-1236: archive this combination's two offline computers, so later sections (the dashboard's queue, A's
    // rule groups) see business A as it was, as ops.e2e-ui-feature-upgrade-fixture-leak asks of every fixture.
    await prisma.endpoint.updateMany({ where: { id: { in: [off.id, stale.id] } }, data: { status: 'ARCHIVED' } }).catch(() => {});
  }
}

/**
 * 0.283 (§290; dm.duplicate-detection, dm.reenrol-lineage). Two computers of
 * A that report the same serial (one machine re-installed and enrolled again)
 * and a second pair. The Platform Admin runs a scan from Devices → Possible
 * duplicates; the owner confirms the first pair from the newer device's notice
 * (the older is retired as replaced and linked; both pages say so) and
 * dismisses the second from the review list (it stays dismissed). A Business
 * User with View devices sees the notice and no control.
 */
async function duplicatesUi(browser, f, vp, theme, label) {
  const sfxD = `${vp[0]}${theme[0]}${Math.random().toString(36).slice(2, 6)}`.toUpperCase();
  const made = [];
  const mkD = async (name, serialNumber, ageDays) => {
    const e = await prisma.endpoint.create({ data: {
      tenantId: f.tenant.id, customerId: f.A.id, name: `${TAG}-DUP-${name}-${sfxD}`, hostname: `${TAG.toLowerCase()}-dup-${name.toLowerCase()}-${sfxD.toLowerCase()}.corp.example.com`, platform: 'Windows', osVersion: 'Windows 11 Pro',
      status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', createdAt: new Date(Date.now() - ageDays * 86400_000),
    } });
    await prisma.endpointInventory.create({ data: { endpointId: e.id, serialNumber, collectedAt: new Date() } });
    made.push(e.id);
    return e;
  };
  const old1 = await mkD('OLD', `SN-${sfxD}-1`, 300), new1 = await mkD('NEW', `SN-${sfxD}-1`, 1);
  const keep1 = await mkD('KEEP-A', `SN-${sfxD}-2`, 200), keep2 = await mkD('KEEP-B', `SN-${sfxD}-2`, 2);
  const ctx = await newContext(browser, vp, theme);
  const mctx = await newContext(browser, vp, theme);
  const actx = await newContext(browser, vp, theme);
  try {
    // The Platform Admin's scan, from the review page.
    const ap = await signIn(actx, f.admin.email, `${label} (admin, duplicates)`, theme);
    await go(ap, '/endpoints/duplicates');
    await ap.getByTestId('duplicates-scan').click().catch(() => {});
    let sugg = [];
    for (let i = 0; i < 40; i++) { sugg = await prisma.deviceDuplicateSuggestion.findMany({ where: { OR: [{ olderEndpointId: old1.id }, { olderEndpointId: keep1.id }] } }); if (sugg.length === 2) break; await sleep(250); }
    check(sugg.length === 2 && sugg.every((x) => x.state === 'open' && x.customerId === f.A.id), `${label}: Run a scan suggests both pairs, inside the business`, JSON.stringify(sugg.map((x) => x.state)));
    await ap.locator(`[data-suggestion="${sugg.find((x) => x.olderEndpointId === old1.id)?.id}"]`).waitFor({ timeout: 15_000 }).catch(() => {});
    check(await ap.locator(`[data-suggestion="${sugg.find((x) => x.olderEndpointId === old1.id)?.id}"]`).isVisible().catch(() => false), `${label}: the review list shows the pair with its words`);
    await noSideScroll(ap, `${label} possible duplicates`);
    await shot(ap, `${label}-possible-duplicates`);
    await cleanCheck(ap, `${label} possible duplicates, scan`);

    // The owner confirms from the newer device's notice.
    const page = await signIn(ctx, f.owner.email, `${label} (owner, duplicates)`, theme);
    await go(page, `/endpoints/${new1.id}`);
    const notice = page.getByTestId('duplicate-notice');
    await notice.waitFor({ timeout: 20_000 }).catch(() => {});
    check(/Possible duplicate of/.test(await notice.innerText().catch(() => '')) && (await notice.innerText().catch(() => '')).includes(old1.name), `${label}: the newer device's page says "Possible duplicate of" the older, by name`);
    await notice.getByTestId('duplicate-confirm').click().catch(() => {});
    const ask = page.getByTestId('confirm-dialog');
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    check(/Nothing is merged or deleted/.test((await ask.innerText().catch(() => '')).replace(/\s+/g, ' ')), `${label}: the confirmation says the older is retired as replaced and nothing is merged or deleted`);
    let found = await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}` }]);
    check(found.length === 0, `${label}: axe finds nothing on the duplicate confirmation`, found.map((v) => `${v.id} (${v.sample})`).join('; '));
    await ask.getByRole('button', { name: 'Retire as replaced' }).click().catch(() => {});
    let o = null;
    for (let i = 0; i < 40; i++) { o = await prisma.endpoint.findUnique({ where: { id: old1.id } }); if (o?.status === 'ARCHIVED') break; await sleep(250); }
    const au = await prisma.activityLog.findFirst({ where: { action: 'DEVICE_DUPLICATE_CONFIRMED', resourceId: old1.id } });
    check(o?.status === 'ARCHIVED' && o?.retiredReason === 'replaced' && o?.replacedById === new1.id && au?.actorId === f.owner.id, `${label}: the older is retired as replaced, linked to the newer, audited`, JSON.stringify({ s: o?.status, r: o?.retiredReason }));
    await page.getByTestId('duplicate-replaces').waitFor({ timeout: 15_000 }).catch(() => {});
    check((await page.getByTestId('duplicate-replaces').innerText().catch(() => '')).includes(old1.name), `${label}: the newer device now says it replaces the older`);
    await cleanCheck(page, `${label} device page, duplicate confirmed`);
    await go(page, `/endpoints/${old1.id}`);
    await page.getByTestId('duplicate-replaced-by').waitFor({ timeout: 15_000 }).catch(() => {});
    check((await page.getByTestId('duplicate-replaced-by').innerText().catch(() => '')).includes(new1.name), `${label}: the retired device says Replaced by the newer, by name`);
    // An archived device's recent-visit record is refused by design (see inventoryStateUi).
    const archivedVisit = (p) => p.kind === 'http' && p.status === 404 && p.method === 'POST' && /\/me\/navigation\/recent$/.test(p.url);
    await cleanCheck(page, `${label} retired device page, replaced by`, archivedVisit);

    // Not a duplicate, from the review list: dismissed for good.
    const sk = sugg.find((x) => x.olderEndpointId === keep1.id);
    await go(page, '/endpoints/duplicates');
    const row = page.locator(`[data-suggestion="${sk?.id}"]`);
    await row.waitFor({ timeout: 15_000 }).catch(() => {});
    await row.getByTestId('duplicate-dismiss').click().catch(() => {});
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    found = await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}` }]);
    check(found.length === 0, `${label}: axe finds nothing on the dismiss confirmation`, found.map((v) => `${v.id} (${v.sample})`).join('; '));
    await ask.getByRole('button', { name: 'Dismiss' }).click().catch(() => {});
    let d = null;
    for (let i = 0; i < 40; i++) { d = await prisma.deviceDuplicateSuggestion.findUnique({ where: { id: sk.id } }); if (d?.state === 'dismissed') break; await sleep(250); }
    const k1 = await prisma.endpoint.findUnique({ where: { id: keep1.id } });
    check(d?.state === 'dismissed' && k1?.status === 'ACTIVE', `${label}: Not a duplicate dismisses it, both devices unchanged`, JSON.stringify({ s: d?.state }));
    await page.getByTestId('duplicate-state-filter').selectOption('dismissed').catch(() => {});
    await page.locator(`[data-suggestion="${sk.id}"][data-state="dismissed"]`).waitFor({ timeout: 15_000 }).catch(() => {});
    check(await page.locator(`[data-suggestion="${sk.id}"][data-state="dismissed"]`).isVisible().catch(() => false), `${label}: it is listed under Dismissed`);
    await cleanCheck(page, `${label} possible duplicates, dismissed`);

    // View devices only: the notice, and no control.
    const third = await mkD('VIEW', `SN-${sfxD}-3`, 100), fourth = await mkD('VIEW-B', `SN-${sfxD}-3`, 3);
    await prisma.deviceDuplicateSuggestion.create({ data: { tenantId: f.tenant.id, customerId: f.A.id, olderEndpointId: third.id, newerEndpointId: fourth.id, matchKey: `SN-${sfxD}-3` } });
    const mp = await signIn(mctx, f.member.email, `${label} (member, duplicates)`, theme);
    await go(mp, `/endpoints/${fourth.id}`);
    await mp.getByTestId('duplicate-notice').waitFor({ timeout: 20_000 }).catch(() => {});
    check(await mp.getByTestId('duplicate-notice').isVisible().catch(() => false) && await mp.getByTestId('duplicate-confirm').count() === 0 && await mp.getByTestId('duplicate-dismiss').count() === 0,
      `${label}: a Business User with View devices sees the notice, and neither control`);
    await cleanCheck(mp, `${label} member device page, duplicates`);
  } finally {
    await ctx.close(); await mctx.close(); await actx.close();
    // stack-1236: archive this combination's online computers, so A's Online rule group (devicePageGroups) and the
    // dashboard see business A as it was in the next combination (ops.e2e-ui-feature-upgrade-fixture-leak).
    await prisma.endpoint.updateMany({ where: { id: { in: made } }, data: { status: 'ARCHIVED' } }).catch(() => {});
  }
}

/**
 * 0.301 (rep.period-summary-view): Reports → Period summary, read-only. A
 * Business Owner reads their own customer's last 30 days with no customer
 * to choose: four headline tiles, the two per-day charts (each with a legend
 * in words, a readout on hover and on the arrow keys, and a table), and all
 * twelve figures with source, completeness and unknowns. The JSON export is
 * audited. A Platform Admin is asked for a customer first. axe on the page
 * (go()) and again with the readout and the tables open. Availability rows
 * for three past days are fixtures (written here, removed after).
 */
async function periodSummaryUi(browser, f, vp, theme, label) {
  const L = `${label} period summary`;
  const ep = await prisma.endpoint.findFirst({ where: { customerId: f.A.id, status: 'ACTIVE' }, orderBy: { createdAt: 'asc' } });
  const D = 86_400_000, today = Math.floor(Date.now() / D) * D;
  const days = [2, 3, 4].map((n) => new Date(today - n * D));
  const made = ep ? (await prisma.endpointAvailabilityDaily.createMany({ data: days.map((day) => ({ endpointId: ep.id, tenantId: ep.tenantId, customerId: f.A.id, day, onlineMinutes: 1200, agentSilentMinutes: 60, offlineMinutes: 180, coverageMinutes: 1440, firstObservedAt: day, lastObservedAt: new Date(day.getTime() + 1439 * 60_000) })), skipDuplicates: true })).count : 0;
  const ctx = await newContext(browser, vp, theme);
  const actx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.owner.email, `${label} (owner, period summary)`, theme);
    await go(page, '/reports/period-summary');
    await page.getByTestId('period-summary-headline').waitFor({ timeout: 20_000 }).catch(() => {});
    check(await page.getByTestId('period-summary-business').count() === 0 && await page.getByTestId('period-summary-headline').isVisible().catch(() => false),
      `${L}: a Business Owner reads their own customer, with no customer to choose`);
    const head = (await page.getByTestId('period-summary-headline').innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(/Active devices now/.test(head) && /Online, of observed minutes/.test(head) && /Compliant, of known days/.test(head), `${L}: the headline tiles say what each figure is a share of`, head.slice(0, 300));
    const figs = page.locator('[data-testid^="period-figure-"]');
    check(await figs.count() === 12, `${L}: all twelve figures are drawn`, String(await figs.count()));
    const avf = (await page.getByTestId('period-figure-availability_minutes').innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(/% complete/.test(avf) && /unknown/.test(avf) && /Staleness sweep/.test(avf), `${L}: a figure names its source, completeness and unknowns`, avf.slice(0, 300));
    const chart = page.getByTestId('period-chart-availability');
    check(await chart.isVisible().catch(() => false) && /Online/.test(await page.locator('section', { has: chart }).innerText().catch(() => '')) && /Unobserved \(unknown\)/.test(await page.locator('section', { has: chart }).innerText().catch(() => '')),
      `${L}: the availability chart has a legend in words, unobserved named as unknown`);
    const cols = chart.locator('svg g[data-day]');
    const n = await cols.count();
    check(n >= 28 && n <= 31, `${L}: one column a day of the last 30 days`, String(n));
    const seeded = days[0].toISOString().slice(0, 10);
    await chart.locator(`svg g[data-day="${seeded}"]`).hover().catch(() => {});
    const read = await page.getByTestId('period-chart-availability-readout').innerText().catch(() => '');
    check(ep && made >= 0 && /Online 1,?200/.test(read) && /Unobserved \(unknown\)/.test(read), `${L}: pointing at a day reads its numbers`, read);
    await chart.focus().catch(() => {});
    await page.keyboard.press('ArrowRight').catch(() => {});
    const kread = await page.getByTestId('period-chart-availability-readout').innerText().catch(() => '');
    check(/: .*of [0-9,]+ expected minutes|nothing expected/.test(kread), `${L}: the arrow keys read a day too`, kread);
    for (const sum of await page.locator('details > summary').all()) await sum.click().catch(() => {});
    check(await page.locator('details[open] table').count() >= 2, `${L}: each chart has its table`);
    if (!A11Y_OFF) {
      const found = await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing with the readout and the tables open`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    }
    const before = await prisma.activityLog.count({ where: { action: 'REPORT_EXPORTED', resourceId: 'period-summary', actorId: f.owner.id } });
    const [download] = await Promise.all([page.waitForEvent('download', { timeout: 15_000 }).catch(() => null), page.getByTestId('period-summary-export').click().catch(() => {})]);
    let after = before;
    for (let i = 0; i < 40 && after === before; i++) { after = await prisma.activityLog.count({ where: { action: 'REPORT_EXPORTED', resourceId: 'period-summary', actorId: f.owner.id } }); if (after === before) await sleep(250); }
    check(!!download && after === before + 1, `${L}: Export JSON downloads the summary, audited`);
    if (vp === 'phone') await noSideScroll(page, L);
    await shot(page, `${label}-period-summary`);
    await cleanCheck(page, L);

    const ap = await signIn(actx, f.admin.email, `${label} (admin, period summary)`, theme);
    await go(ap, '/reports/period-summary');
    await ap.getByTestId('period-summary-business').waitFor({ timeout: 15_000 }).catch(() => {});
    check(await ap.getByTestId('period-summary-business').isVisible().catch(() => false) && /Choose a customer/.test(await ap.locator('main').innerText().catch(() => '')) && await ap.getByTestId('period-summary-headline').count() === 0,
      `${L}: a Platform Admin chooses the customer first (a summary is one customer's)`);
    await ap.getByTestId('period-summary-business').selectOption(f.A.id).catch(() => {});
    await ap.getByTestId('period-summary-headline').waitFor({ timeout: 20_000 }).catch(() => {});
    check(await ap.locator('[data-testid^="period-figure-"]').count() === 12, `${L}: then it reads that customer's summary`);
    await cleanCheck(ap, `${L} (admin)`);
  } finally {
    await ctx.close(); await actx.close();
    if (ep) await prisma.endpointAvailabilityDaily.deleteMany({ where: { endpointId: ep.id, day: { in: days } } });
  }
}

/**
 * 0.301 (sw.third-party-catalog-browser-test): the Curated applications
 * section on Automation → Software catalog and on a device's Software tab.
 * Every shipped entry is listed, Untested in words, with the signer the
 * device checks, how it is detected and whether it can go back; the catalog
 * page offers no Install. On the device tab the server's own answer decides
 * whether Install is drawn (this stack has no approval signer, so it is
 * not); then the tab's answer is rewritten in the browser to say an install
 * is possible (route.fetch + fulfill, nothing else changed), to open the
 * install dialog and its note, and the older-version form, each with axe.
 * Nothing is sent: every dialog is cancelled, and no curated-install request
 * leaves the browser.
 */
async function curatedAppsUi(browser, f, vp, theme, label) {
  const L = `${label} curated apps`;
  const shipped = JSON.parse(readFileSync(path.join(API_DIR, 'src/software/curated-apps.json'), 'utf8'));
  const ctx = await newContext(browser, vp, theme);
  const page = await signIn(ctx, f.admin.email, `${label} (admin, curated applications)`, theme);
  const sent = [];
  page.on('request', (q) => { if (/\/software\/curated-install$/.test(q.url())) sent.push(q.url()); });
  const axe = async (what) => {
    if (A11Y_OFF) return;
    const found = await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}`, nodes: 0, sample: '' }]);
    check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
  };
  const swUrl = `**/api/v1/endpoints/${f.main.id}/software/catalog`;
  const possible = async (route) => {
    const res = await route.fetch();
    const body = await res.json().catch(() => ({}));
    await route.fulfill({ response: res, json: { ...body, data: { ...(body.data ?? {}), install: { possible: true, reason: null, fix: null, warning: null } } } });
  };
  try {
    await go(page, '/automation/software');
    await page.getByTestId('curated-apps').scrollIntoViewIfNeeded().catch(() => {});
    const sec = page.getByTestId('curated-apps');
    await sec.locator('[data-curated-list]').waitFor({ timeout: 20_000 }).catch(() => {});
    const apps = sec.locator('[data-curated-app]');
    check(await apps.count() === shipped.entries.length, `${L}: the catalog page lists every shipped curated application`, `${await apps.count()} of ${shipped.entries.length}`);
    check(await sec.locator('[data-curated-state="untested"]').count() === shipped.entries.length && /every one is shown as untested/.test(await sec.innerText().catch(() => '')),
      `${L}: each is Untested, as a badge with the word, and the section says why`);
    const ff = (await sec.locator('[data-curated-app="mozilla-firefox"]').innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(/Mozilla\.Firefox/.test(ff) && /Publisher checked on the device: “Mozilla Corporation”/.test(ff) && /Detected by:/.test(ff) && /an older version can be installed/.test(ff), `${L}: an entry names its winget id, the signer the device checks, its detection and going back`, ff.slice(0, 300));
    check(/no vendor rollback/.test(await sec.locator('[data-curated-app="google-chrome"]').innerText().catch(() => '')), `${L}: an entry with no vendor rollback says so`);
    check(await sec.locator('[data-curated-install]').count() === 0 && !(await sec.getByRole('button', { name: /older version/ }).count()), `${L}: the catalog page offers no Install (installs are per device)`);
    await cleanCheck(page, `${L} catalog page`);

    await go(page, `/endpoints/${f.main.id}?tab=software`);
    const dev = page.getByTestId('curated-apps');
    await dev.locator('[data-curated-list]').waitFor({ timeout: 20_000 }).catch(() => {});
    const real = await page.request.get(`${WEB}/api/v1/endpoints/${f.main.id}/software/catalog`, { headers: { 'x-forwarded-for': ip() } }).then((r) => r.json()).catch(() => null);
    const can = real?.data?.install?.possible === true;
    check(await dev.locator('[data-curated-app]').count() === shipped.entries.length && (await dev.locator('[data-curated-install]').count() > 0) === can,
      `${L}: the device's Software tab lists them, with Install drawn exactly when the server says an install is possible here (${can ? 'it is' : 'it is not, on this stack'})`);
    await cleanCheck(page, `${L} device tab`);

    await page.route(swUrl, possible);
    await page.reload({ waitUntil: 'domcontentloaded' });
    await hydrated(page); await settled(page);
    await dev.locator('[data-curated-install="mozilla-firefox"]').click({ timeout: 15_000 }).catch(() => {});
    const dlg = page.getByRole('dialog');
    await dlg.waitFor({ timeout: 10_000 }).catch(() => {});
    const dt = (await dlg.innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(/Install Mozilla Firefox/.test(dt) && /not been run on a real|untested|Untested/i.test(dt) && /“Mozilla Corporation”/.test(dt) && /winget-pkgs/.test(dt) && /Authenticode/.test(dt),
      `${L}: Install opens the dialog, whose note says it is untested and the signer the device will require`, dt.slice(0, 400));
    await axe('the curated install dialog');
    const closeDialog = async () => {
      await dlg.getByRole('button', { name: 'Cancel' }).click({ timeout: 5_000 }).catch(() => {});
      if (await dlg.isVisible().catch(() => false)) await page.keyboard.press('Escape').catch(() => {});
      await dlg.waitFor({ state: 'hidden', timeout: 10_000 }).catch(() => {});
    };
    await closeDialog();
    check(!(await dlg.isVisible().catch(() => false)), `${L}: Cancel closes the dialog`);
    const row = dev.locator('[data-curated-app="mozilla-firefox"]');
    await row.getByRole('button', { name: 'Install an older version…' }).click({ timeout: 10_000 }).catch((e) => console.log(`      (older-version click: ${String(e.message).split('\n')[0]})`));
    const input = page.getByLabel('Older version (as winget-pkgs names it)');
    check(await input.isVisible().catch(() => false), `${L}: "Install an older version…" opens a labelled version field`);
    const go2 = row.getByRole('button', { name: 'Install this version' });
    check(await go2.isDisabled().catch(() => false), `${L}: with no version typed, it cannot be sent`);
    await input.fill('128.0').catch(() => {});
    check(await go2.isEnabled().catch(() => false), `${L}: a version as winget-pkgs names it can`);
    await axe('the older-version form');
    await go2.click().catch(() => {});
    await dlg.waitFor({ timeout: 10_000 }).catch(() => {});
    const ot = (await dlg.innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(/Mozilla Firefox 128\.0 \(an older version\)/.test(ot) && /uninstall the newer one first/.test(ot), `${L}: the dialog names the older version and says to uninstall the newer one first`, ot.slice(0, 400));
    await closeDialog();
    check(!(await dev.locator('[data-curated-app="google-chrome"]').getByRole('button', { name: /older version/ }).count()), `${L}: an application with no vendor rollback offers no older version`);
    check(sent.length === 0, `${L}: nothing was sent (every dialog cancelled)`, sent.join(', '));
    if (vp === 'phone') await noSideScroll(page, `${L} device tab`);
    await shot(page, `${label}-curated-apps`);
  } finally {
    await page.unroute(swUrl, possible).catch(() => {});
    await ctx.close();
  }
}

/**
 * 0.285 (§292, dm.inventory-snapshots): Reports → Inventory counts. The owner
 * takes a snapshot from the page; it is listed with its counts, the detail
 * shows the database's own digest, Verify re-hashes the stored devices and
 * says so in words, and the CSV export is audited. axe on the page (go()).
 * A Business User with View devices only (who does not see every device of
 * the business) is told why by the server and offered no button.
 */
async function inventoryCountsUi(browser, f, vp, theme, label) {
  const ctx = await newContext(browser, vp, theme);
  const mctx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.owner.email, `${label} (owner, inventory counts)`, theme);
    await go(page, '/reports/inventory-counts');
    const before = await prisma.inventorySnapshot.count({ where: { customerId: f.A.id } });
    await page.getByTestId('inventory-counts-take').click().catch(() => {});
    let snap = null;
    for (let i = 0; i < 60; i++) { snap = await prisma.inventorySnapshot.findFirst({ where: { customerId: f.A.id }, orderBy: { takenAt: 'desc' } }); if (snap && (await prisma.inventorySnapshot.count({ where: { customerId: f.A.id } })) > before) break; await sleep(250); }
    const au = snap ? await prisma.activityLog.findFirst({ where: { action: 'INVENTORY_SNAPSHOT_TAKEN', resourceId: snap.id } }) : null;
    check(!!snap && snap.trigger === 'on_demand' && au?.actorId === f.owner.id, `${label}: Take a snapshot now takes one, audited`, JSON.stringify({ n: before, id: snap?.id }));
    await page.locator(`[data-snapshot="${snap?.id}"]`).first().waitFor({ timeout: 15_000 }).catch(() => {});
    check(await page.locator(`tr[data-snapshot="${snap?.id}"]`).isVisible().catch(() => false), `${label}: it is listed, newest first`);
    const digest = await page.getByTestId('inventory-snapshot-digest').innerText().catch(() => '');
    check(digest.trim() === snap?.digest, `${label}: the detail shows the snapshot's own digest`, digest);
    const changes = await page.getByTestId('inventory-snapshot-changes').innerText().catch(() => '');
    check(/Since the previous snapshot/.test(changes), `${label}: the changes since the previous snapshot are shown in words`, changes.slice(0, 120));
    await page.getByTestId('inventory-snapshot-verify').click().catch(() => {});
    await page.locator('[data-testid="inventory-snapshot-verified"][data-ok="yes"]').waitFor({ timeout: 15_000 }).catch(() => {});
    check(/Verified/.test(await page.getByTestId('inventory-snapshot-verified').innerText().catch(() => '')), `${label}: Verify says, in words, that the stored devices give this digest`);
    const [download] = await Promise.all([page.waitForEvent('download', { timeout: 15_000 }).catch(() => null), page.getByTestId('inventory-snapshot-export').click().catch(() => {})]);
    let ex = null;
    for (let i = 0; i < 40; i++) { ex = await prisma.activityLog.findFirst({ where: { action: 'REPORT_EXPORTED', resourceId: 'inventory-snapshot', actorId: f.owner.id, metadata: { path: ['snapshotId'], equals: snap?.id ?? '' } } }); if (ex) break; await sleep(250); }
    check(!!download && ex?.metadata?.rows === snap?.memberCount, `${label}: Export devices downloads the CSV, audited with its row count`, JSON.stringify(ex?.metadata));
    await noSideScroll(page, `${label} inventory counts`);
    await shot(page, `${label}-inventory-counts`);
    await cleanCheck(page, `${label} inventory counts`);

    const mp = await signIn(mctx, f.member.email, `${label} (member, inventory counts)`, theme);
    await go(mp, '/reports/inventory-counts');
    await mp.getByRole('alert').first().waitFor({ timeout: 15_000 }).catch(() => {});
    check(/every device of the business/.test(await mp.getByRole('alert').first().innerText().catch(() => '')) && await mp.getByTestId('inventory-counts-take').count() === 0,
      `${label}: a Business User who does not see every device is told why by the server, and offered no button`);
    const refusal = (p) => p.kind === 'http' && p.status === 403 && /\/inventory\/snapshots/.test(p.url);
    await cleanCheck(mp, `${label} member inventory counts`, refusal);
  } finally {
    await ctx.close(); await mctx.close();
  }
}

/**
 * 0.247 (§246, pm.feature-upgrade-console): the Feature upgrades page, over
 * the 0.245 routes. The server's own sentence that nothing is installed
 * (FEATURE_UPGRADE_UNVALIDATED, read here from the API source, never typed
 * in) is on the page, on every policy row, in the form, in the confirmation
 * and on a policy's own page; each status is a word; a window's outcome is
 * the server's code and message; the nine checks are Pass, Fail or Unknown
 * per device; only an eligible device can be ticked and a group adds only
 * eligible members; proposing asks first (useConfirm), then step-up, and this
 * stack's refusal (no approval signer) is shown in the server's words with
 * nothing created; no text claims an upgrade ran; a Business User with View
 * devices only sees it all and is offered no form.
 */
const FU_UNVALIDATED = /export const FEATURE_UPGRADE_UNVALIDATED = '([^']+)';/.exec(readFileSync(path.join(ROOT, 'apps/api/src/actions/patch-policy.ts'), 'utf8'))?.[1] ?? '(FEATURE_UPGRADE_UNVALIDATED not found)';
const FU_CLAIMS = /\b(upgraded|upgrade (?:is )?(?:complete|completed|succeeded|installed|done)|now (?:runs|on) Windows 11|will (?:be )?upgrade|start(?:s|ing)? the upgrade|install(?:s|ing)? (?:the )?(?:feature update|upgrade))\b/i;
async function seedFeatureUpgrades(f) {
  if (f.fu) return f.fu;
  const now = Date.now();
  const ready = await prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: f.A.id, name: `${TAG}-W10-READY`, hostname: `${TAG.toLowerCase()}-w10-ready.corp.example.com`, platform: 'Windows', osVersion: 'Windows 10 Pro',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(now - 60_000), deviceClass: 'WORKSTATION', agentVersion: '0.33.0', ipAddress: '10.20.0.9',
  } });
  const posture = { schema: 'rem0te-patch-posture/1', scannedAt: new Date(now - 3600_000).toISOString(), history: [], reboot: { pending: false, sources: [] }, managers: [], autoUpdate: 'enabled',
    updates: [{ updateId: '5a1b2c3d-0000-4000-8000-000000000247', revision: 1, title: 'Feature update to Windows 11, version 24H2', classification: '3689bdc8-b205-4af4-8d4a-a63924c5e9d5', className: 'Upgrades',
      downloaded: false, rebootBehavior: 1, userInput: false, eulaAccepted: true, browseOnly: false, sizeBytes: 4000 * 1048576 }] };
  await prisma.endpointInventory.create({ data: { endpointId: ready.id, osCaption: 'Microsoft Windows 10 Pro', osBuild: '19045', osArch: '64-bit', cpuCores: 4, cpuMhz: 2800, collectedAt: new Date(now - 3600_000),
    memoryTotalMb: 16000, systemDiskTotalMb: 476000, systemDiskFreeMb: 120000, liveSampledAt: new Date(now - 600_000), patchPosture: posture } });
  await prisma.diagnosticRun.create({ data: { endpointId: ready.id, tenantId: f.tenant.id, customerId: f.A.id, key: 'secure_boot_tpm', status: 'COMPLETED', requestedById: f.admin.id,
    requestedAt: new Date(now - 3700_000), completedAt: new Date(now - 3600_000), expiresAt: new Date(now + 3600_000),
    result: { secureBoot: 'on', secureBootError: null, tpm: { read: true, present: true, ready: true, enabled: true, activated: true, manufacturer: 'IFX', specVersion: '2.0, 0, 1.59' } } } });
  // A device already on the target (fresh inventory, Windows 11 24H2): its Windows release check fails, the facts it never reported are unknown.
  const onTarget = await prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: f.A.id, name: `${TAG}-W11-24H2`, hostname: `${TAG.toLowerCase()}-w11-24h2.corp.example.com`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(now - 60_000), deviceClass: 'WORKSTATION', agentVersion: '0.33.0', ipAddress: '10.20.0.10',
  } });
  await prisma.endpointInventory.create({ data: { endpointId: onTarget.id, osCaption: 'Microsoft Windows 11 Pro', osBuild: '26100', osArch: '64-bit', collectedAt: new Date(now - 3600_000) } });
  // Four policies, one per status the page names, as the 0.245 service stores them. PATCH_POLICY_SWEEP is off here, so none is judged again.
  const window = { days: ['sat'], start: '22:00', end: '23:59', timezone: 'UTC' };
  const mk = async (name, status, extra = {}) => {
    const id = randomBytes(16).toString('hex');
    const doc = { schema: 'rem0te-patch-policy/1', policyId: id, name, businessId: f.A.id, businessName: f.A.name,
      rings: [[{ endpointId: ready.id, hostname: ready.hostname, rustdeskId: '123456789', deviceSecretSha256: 'a'.repeat(64) }]], staging: 'none',
      allow: { classifications: ['3689bdc8-b205-4af4-8d4a-a63924c5e9d5'] }, soakHours: 0, failureThreshold: 0, window, reboot: 'never',
      featureUpgrade: { version: 1, product: 'windows11', release: '24H2' }, createdAt: new Date(now - 86400_000).toISOString(), expiresAt: new Date(now + 29 * 86400_000).toISOString(),
      createdBy: { userId: f.owner.id, name: 'UI owner' }, reason: 'Windows 10 is out of servicing' };
    await prisma.patchPolicy.create({ data: { id, tenantId: f.tenant.id, customerId: f.A.id, name, document: doc, digest: 'b'.repeat(64), status, approvalUrl: 'http://127.0.0.1:9/approve',
      expiresAt: status === 'EXPIRED' ? new Date(now - 3600_000) : new Date(now + 29 * 86400_000), createdById: f.owner.id, kind: 'feature_upgrade', ...extra } });
    return id;
  };
  const lastProposal = { at: new Date(now - 7200_000).toISOString(), windowKey: new Date(now - 7200_000).toISOString(), ok: false, code: 'feature_upgrade_unvalidated',
    message: `1 of 1 computer(s) eligible for Windows 11, version 24H2. Nothing is proposed: ${FU_UNVALIDATED}`,
    featureUpgrade: { release: '24H2', computers: [{ endpointId: ready.id, hostname: ready.hostname, eligible: true, reasons: [], outOfServicing: null }] } };
  const active = await mk(`${TAG} FU approved`, 'ACTIVE', { lastProposal, approvals: [{ name: 'Olivia', role: 'approver', at: new Date(now - 80_000_000).toISOString() }] });
  await mk(`${TAG} FU awaiting`, 'AWAITING_APPROVAL');
  await mk(`${TAG} FU expired`, 'EXPIRED');
  await mk(`${TAG} FU revoked`, 'REVOKED', { revokedAt: new Date(now - 3600_000), revokedById: f.owner.id, revokeReason: 'e2e: no longer needed' });
  f.fu = { ready, onTarget, active };
  return f.fu;
}

/**
 * 0.265 (mon.event-log-search, §268): Monitoring → Event log search as the
 * owner of business A. Stored records only: two events a monitor received on
 * A's main device and one on a B device (never shown to A's owner). Proves
 * the server's statement is drawn as sent, the rows, a filter by event id,
 * the level drawn as a StatusBadge word, the device link, and axe on the page
 * with results. Reads only; the export buttons are not pressed here (the API
 * suite proves the export and its audit).
 */
async function seedEventLogSearch(f) {
  if (f.els) return f.els;
  const now = Date.now();
  const bDev = await prisma.endpoint.findFirst({ where: { customerId: f.B.id }, select: { id: true } });
  const mk = (endpointId, customerId, o) => prisma.monitorEventFingerprint.create({ data: {
    endpointId, customerId, tenantId: f.tenant.id, ruleKey: 'event-log-errors', fingerprint: createHash('md5').update(`${TAG}-els-${o.eventId}-${endpointId}`).digest('hex'),
    log: o.log, provider: o.provider, eventId: o.eventId, level: o.level, class: 'UNKNOWN', basis: 'level', classifierVersion: 1,
    sample: { eventId: o.eventId, level: o.level, provider: o.provider, message: o.message, at: new Date(now - 3600_000).toISOString() },
    firstSeenAt: new Date(now - 86_400_000), lastSeenAt: new Date(now - 3600_000), seen: o.seen ?? 1,
  } });
  await mk(f.main.id, f.A.id, { log: 'System', provider: 'disk', eventId: 7, level: 2, message: `${TAG} The device has a bad block`, seen: 4 });
  await mk(f.main.id, f.A.id, { log: 'Application', provider: 'Application Error', eventId: 1000, level: 3, message: `${TAG} Faulting application name: app.exe` });
  if (bDev) await mk(bDev.id, f.B.id, { log: 'System', provider: 'birch-only', eventId: 6008, level: 2, message: `${TAG} Birch only event` });
  f.els = { bDev };
  return f.els;
}

async function eventLogSearchUi(browser, f, vp, theme, label) {
  await seedEventLogSearch(f);
  const ctx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.owner.email, `${label} (owner, event log search)`, theme);
    await go(page, '/event-logs');
    const st = page.getByTestId('els-statement');
    await st.waitFor({ timeout: 20_000 }).catch(() => {});
    check(/cannot be found here/.test(await st.innerText().catch(() => '')), `${label}: the page draws the server's statement of what is (and is not) searched`, await st.innerText().catch(() => '(missing)'));
    // 0.316 (§327): the customer's event log collection card sits above the search; the owner has the form.
    const elc = page.getByTestId('elc');
    await elc.waitFor({ timeout: 15_000 }).catch(() => {});
    check(/Event log collection for/.test(await elc.innerText().catch(() => '')) && await page.getByTestId('elc-save').count() === 1 && await page.getByTestId('elc-stats').count() === 1,
      `${label}: the customer's event log collection card is drawn with its numbers and the owner's form`, (await elc.innerText().catch(() => '(missing)')).slice(0, 300));
    const rows = page.getByTestId('els-row');
    await rows.first().waitFor({ timeout: 15_000 }).catch(() => {});
    const seen = await rows.evaluateAll((els) => els.map((el) => ({ ep: el.dataset.endpoint, id: el.dataset.eventId, src: el.dataset.source, text: el.textContent })));
    const mine = seen.filter((r) => r.text.includes(TAG));
    check(mine.length === 2 && mine.every((r) => r.ep === f.main.id && r.src === 'monitored') && !seen.some((r) => /Birch only event/.test(r.text)),
      `${label}: the owner sees A's two stored events and never B's`, JSON.stringify(mine.map((r) => [r.ep === f.main.id, r.id, r.src])));
    const bad = page.locator(`[data-testid="els-row"][data-event-id="7"]`).filter({ hasText: TAG });
    check(/Error/.test(await bad.innerText().catch(() => '')) && /Seen 4 times/.test(await bad.innerText().catch(() => '')) && await bad.getByRole('link').count() === 1,
      `${label}: a row says its level in a word, how often the monitor saw it, and links its device`, (await bad.innerText().catch(() => '')).slice(0, 300));
    await page.getByLabel('Event ID').fill('1000');
    await page.getByTestId('els-run').click();
    await page.waitForFunction((t) => { const r = [...document.querySelectorAll('[data-testid="els-row"]')].filter((x) => x.textContent.includes(t)); return r.length === 1 && r[0].dataset.eventId === '1000'; }, TAG, { timeout: 15_000 }).catch(() => {});
    const after = await rows.evaluateAll((els, t) => els.filter((el) => el.textContent.includes(t)).map((el) => el.dataset.eventId), TAG);
    check(JSON.stringify(after) === JSON.stringify(['1000']), `${label}: filtering by event id 1000 leaves that event alone`, JSON.stringify(after));
    check(await page.getByTestId('els-export').getByRole('button').count() === 2, `${label}: CSV and JSON export are offered`);
    await page.mouse.move(0, 0).catch(() => {});
    const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}` }]);
    check(found.length === 0, `${label}: axe finds nothing on the event log search with results`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    if (vp === 'phone') await noSideScroll(page, `${label} event log search`);
    await shot(page, `${label}-event-log-search`);
    await cleanCheck(page, `${label} event log search`);
  } finally { await ctx.close(); }
}

async function featureUpgradesUi(browser, f, vp, theme, label) {
  const { ready, onTarget, active } = await seedFeatureUpgrades(f);
  const ctx = await newContext(browser, vp, theme);
  const mctx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.owner.email, `${label} (owner, feature upgrades)`, theme);
    await go(page, '/patching/feature-upgrades');
    const top = page.getByTestId('fu-unvalidated').first();
    await top.waitFor({ timeout: 20_000 }).catch(() => {});
    check((await top.innerText().catch(() => '')).trim() === FU_UNVALIDATED, `${label}: the page says, in the server's own words, that nothing is installed`, await top.innerText().catch(() => '(missing)'));
    const rows = page.getByTestId('fu-row');
    await rows.first().waitFor({ timeout: 15_000 }).catch(() => {});
    const seen = await rows.evaluateAll((els) => els.map((el) => ({ status: el.dataset.status, word: el.querySelector('[data-testid="fu-status"]')?.textContent?.trim(), tone: el.querySelector('[data-testid="fu-status"]')?.dataset.tone, note: el.querySelector('[data-testid="fu-row-unvalidated"]')?.textContent?.trim() })));
    const want = { AWAITING_APPROVAL: 'Awaiting approval', ACTIVE: 'Approved', EXPIRED: 'Expired', REVOKED: 'Revoked' };
    check(seen.length === 4 && Object.entries(want).every(([s, w]) => seen.some((r) => r.status === s && r.word === w && !!r.tone)),
      `${label}: each of the four statuses is a StatusBadge with its word (awaiting approval, approved, expired, revoked)`, JSON.stringify(seen));
    check(seen.length === 4 && seen.every((r) => r.note === FU_UNVALIDATED), `${label}: every policy shown carries the server's sentence`, JSON.stringify(seen.map((r) => r.note?.slice(0, 40))));
    const last = page.locator(`[data-testid="fu-row"][data-status="ACTIVE"] [data-testid="fu-last-window"]`);
    const lastText = (await last.innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(await last.getAttribute('data-code').catch(() => null) === 'feature_upgrade_unvalidated' && lastText.includes('feature_upgrade_unvalidated') && lastText.includes(FU_UNVALIDATED) && lastText.includes(ready.hostname) && /Eligible/.test(lastText),
      `${label}: the approved policy's last window is the server's code and message, with each device judged`, lastText.slice(0, 400));

    // Eligibility: the ready device passes all nine; one already on Windows 11 24H2 fails one and the rest are unknown.
    const el = page.locator(`[data-testid="fu-elig-device"][data-endpoint="${ready.id}"]`);
    await el.locator('summary').click().catch(() => {});
    const rc = await el.locator('[data-testid="fu-check"]').evaluateAll((els) => els.map((x) => [x.dataset.check, x.dataset.state, x.textContent]));
    check(await el.getAttribute('data-eligible').catch(() => null) === 'yes' && rc.length === 9 && rc.every((x) => x[1] === 'pass' && /Pass/.test(x[2])),
      `${label}: a device that reported every fact is Eligible, its nine checks each "Pass" with the reason`, JSON.stringify(rc.map((x) => x.slice(0, 2))));
    const em = page.locator(`[data-testid="fu-elig-device"][data-endpoint="${onTarget.id}"]`);
    await em.locator('summary').click().catch(() => {});
    const mc = await em.locator('[data-testid="fu-check"]').evaluateAll((els) => els.map((x) => [x.dataset.check, x.dataset.state, x.textContent]));
    const win = mc.find((x) => x[0] === 'windows');
    check(await em.getAttribute('data-eligible').catch(() => null) === 'no' && mc.length === 9 && win?.[1] === 'fail' && /Fail/.test(win[2]) && /already runs build 26100/.test(win[2])
      && mc.some((x) => x[1] === 'unknown' && /Unknown/.test(x[2])) && !mc.some((x) => x[1] === 'unknown' && /Pass/.test(x[2])),
      `${label}: a device already on the target is Not eligible: Windows release "Fail" with the server's reason, unreported facts "Unknown", never "Pass"`, JSON.stringify(mc.map((x) => [x[0], x[1]])));
    check(!FU_CLAIMS.test(await page.locator('main').innerText()), `${label}: no text on the page claims an upgrade ran or will run`, (FU_CLAIMS.exec(await page.locator('main').innerText()) ?? [''])[0]);
    await noSideScroll(page, `${label} feature upgrades`);
    await shot(page, `${label}-feature-upgrades`);

    // The form: only eligible devices can be ticked; a group adds only eligible members.
    await page.getByTestId('fu-new').click();
    const form = page.getByTestId('fu-form');
    await form.waitFor({ timeout: 10_000 }).catch(() => {});
    check((await form.getByTestId('fu-form-unvalidated').innerText().catch(() => '')).trim() === FU_UNVALIDATED, `${label}: the form carries the server's sentence too`);
    check(await form.getByTestId(`fu-pick-${ready.id}`).count() === 1 && await form.getByTestId(`fu-pick-${onTarget.id}`).count() === 0 && await form.getByTestId(`fu-pick-${f.main.id}`).count() === 0,
      `${label}: the eligible device can be ticked, the ineligible one is not offered`);
    await form.locator('#fu-group').selectOption(f.front.id).catch(() => {});
    await form.getByRole('button', { name: 'Add from group' }).click().catch(() => {});
    const note = form.getByTestId('fu-group-note');
    await note.waitFor({ timeout: 10_000 }).catch(() => {});
    check(/Added 0 eligible devices from the group; 1 not eligible for this release, left out\./.test(await note.innerText().catch(() => '')),
      `${label}: a group whose only member is not eligible adds nothing and says so`, await note.innerText().catch(() => '(missing)'));
    await form.getByTestId('fu-name').fill(`${TAG} FU via the console ${vp[0]}${theme[0]}`);
    await form.getByTestId('fu-reason').fill('e2e: proposed from the console');
    await form.getByTestId(`fu-pick-${ready.id}`).check();
    const before = await prisma.patchPolicy.count({ where: { customerId: f.A.id, kind: 'feature_upgrade' } });
    const ask = page.getByRole('alertdialog').or(page.getByRole('dialog')).first();
    await form.getByTestId('fu-submit').click();
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    const q = (await ask.innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(/Propose this feature upgrade policy\?/.test(q) && q.includes(FU_UNVALIDATED) && /Two approvers then approve it/.test(q), `${label}: proposing asks first, quoting the server's sentence`, q.slice(0, 400));
    const found = await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}` }]);
    check(found.length === 0, `${label}: axe finds nothing on the proposal confirmation`, found.map((v) => `${v.id} (${v.sample})`).join('; '));
    await ask.getByRole('button', { name: 'Cancel' }).click().catch(() => {});
    await ask.waitFor({ state: 'detached', timeout: 5_000 }).catch(() => {});
    check(await prisma.patchPolicy.count({ where: { customerId: f.A.id, kind: 'feature_upgrade' } }) === before && await form.getByTestId('fu-refusal').count() === 0, `${label}: cancelled, nothing is sent`);
    await form.getByTestId('fu-submit').click();
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    await ask.getByRole('button', { name: 'Propose for approval' }).click().catch(() => {});
    if (await stepUpDialog(page).waitFor({ timeout: 8_000 }).then(() => true).catch(() => false)) await confirmStepUp(page, label, 'proposing a feature upgrade policy');
    const refusal = form.getByTestId('fu-refusal');
    await refusal.waitFor({ timeout: 15_000 }).catch(() => {});
    const rt = (await refusal.innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(/APPROVAL_SIGNER_NOT_CONFIGURED/.test(rt) && /Patch policies need the approval signer/.test(rt), `${label}: with no approval signer the server's code and words are shown`, rt.slice(0, 300));
    check(await prisma.patchPolicy.count({ where: { customerId: f.A.id, kind: 'feature_upgrade' } }) === before, `${label}: and nothing was created`);
    await cleanCheck(page, `${label} feature upgrades`, (p) => stepUp403(p) || (p.kind === 'http' && p.status === 503 && /\/patching\/feature-upgrades(\?|$)/.test(String(p.url))) || (p.kind === 'console' && /503/.test(p.text)));

    // A policy's own page: its target, the sentence, the window's outcome; nothing that reads as installing.
    await go(page, `/patching/policies/${active}`);
    const pol = page.getByTestId('fu-policy');
    await pol.waitFor({ timeout: 15_000 }).catch(() => {});
    const pt = (await pol.innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(await pol.getByTestId('fu-unvalidated').innerText().catch(() => '') === FU_UNVALIDATED && (await pol.getByTestId('fu-target').innerText().catch(() => '')) === 'Windows 11, version 24H2'
      && (await pol.getByTestId('fu-status').innerText().catch(() => '')) === 'Approved' && pt.includes('feature_upgrade_unvalidated') && !/Deployments under it|Classes|Staging/.test(pt) && !FU_CLAIMS.test(pt),
      `${label}: a feature upgrade policy's page says its target, the server's sentence and its last window, with no class, staging or deployment rows`, pt.slice(0, 500));
    await noSideScroll(page, `${label} feature upgrade policy`);
    await cleanCheck(page, `${label} feature upgrade policy page`);

    // View devices only: everything is shown, no form is drawn.
    const mp = await signIn(mctx, f.member.email, `${label} (member, feature upgrades)`, theme);
    await go(mp, '/patching/feature-upgrades');
    await mp.getByTestId('fu-row').first().waitFor({ timeout: 15_000 }).catch(() => {});
    check(await mp.getByTestId('fu-row').count() === 4 && (await mp.getByTestId('fu-unvalidated').first().innerText().catch(() => '')).trim() === FU_UNVALIDATED && await mp.getByTestId('fu-new').count() === 0 && await mp.getByTestId('fu-form').count() === 0,
      `${label}: a Business User with View devices only sees the policies and the sentence, and is offered no form`);
    await cleanCheck(mp, `${label} member feature upgrades`);
  } finally {
    await ctx.close(); await mctx.close();
  }
}

/**
 * 0.249 (§250, ux.patching-reason-prompts): the five patching actions that
 * need a reason ask for it in the console's confirmation dialog (useConfirm
 * with a reason field), not window.prompt. For each: the dialog opens with a
 * labelled field, axe finds nothing on it, the confirm button stays disabled
 * under three characters, Cancel sends nothing, and the reason sent is the
 * one typed, trimmed. Pause and Resume go through; Cancel, Revoke and Retire
 * are marked destructive and, with the record changed behind the page, the
 * server's refusal is shown in its own words. Fresh records each combination,
 * made by the Business Owner who acts on them.
 */
async function seedReasonPrompts(f, label) {
  const pp = apiRequire(path.join(API_DIR, 'dist/actions/patch-policy.js'));
  const now = new Date();
  const tag = `${TAG} reasons ${label}`;
  const deployment = await prisma.patchDeployment.create({ data: {
    tenantId: f.tenant.id, customerId: f.A.id, name: `${tag} deployment`, status: 'ACTIVE', staging: 'none',
    updates: [{ updateId: '5a1b2c3d-0000-4000-8000-000000000249', revision: 201, kb: 'KB5044284', title: '2026-11 Cumulative Update for Windows 11 (KB5044284)' }],
    rings: [{ endpointIds: [f.main.id] }], soakHours: 0, failureThreshold: 0, windowHours: 8, createdById: f.owner.id,
  } });
  const window = { days: ['sat'], start: '22:00', end: '23:59', timezone: 'UTC' };
  const doc = {
    schema: pp.POLICY_SCHEMA, policyId: randomBytes(16).toString('hex'), name: `${tag} policy`, businessId: f.A.id, businessName: f.A.name,
    rings: [[{ endpointId: f.main.id, hostname: String(f.main.hostname ?? 'ui-main').slice(0, 64), rustdeskId: '123456789', deviceSecretSha256: 'a'.repeat(64) }]],
    staging: 'none', allow: { classifications: ['0fa1201d-4330-4fa8-8ae9-b877473b6441'] }, soakHours: 0, failureThreshold: 0, window, reboot: 'never',
    createdAt: now.toISOString(), expiry: 'never', createdBy: { userId: f.owner.id, name: 'UI owner' }, reason: 'e2e: a policy to revoke',
  };
  const parsed = pp.PolicyDoc.parse(doc);
  const policy = await prisma.patchPolicy.create({ data: {
    id: doc.policyId, tenantId: f.tenant.id, customerId: f.A.id, name: doc.name, document: parsed, digest: pp.policyDigest(parsed),
    status: 'ACTIVE', approvalUrl: `https://approve.example.com/p/${doc.policyId}`, expiresAt: null, createdById: f.owner.id,
  } });
  const series = await prisma.patchPolicySeries.create({ data: {
    tenantId: f.tenant.id, customerId: f.A.id, scope: 'assigned', name: `${tag} series`, createdById: f.owner.id,
    settings: { allow: { classifications: ['0fa1201d-4330-4fa8-8ae9-b877473b6441'] }, soakHours: 0, failureThreshold: 0, window, reboot: 'never', reason: 'e2e: a policy to retire', staging: 'none' },
  } });
  return { deployment: deployment.id, policy: policy.id, series: series.id, seriesName: series.name };
}

async function reasonPromptsUi(browser, f, vp, theme, label) {
  const r = await seedReasonPrompts(f, label);
  const ctx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.owner.email, `${label} (owner, reason prompts)`, theme);
    let prompted = 0;
    page.on('dialog', (d) => { prompted++; d.dismiss().catch(() => {}); });
    const sent = [];
    page.on('request', (q) => {
      if (q.method() === 'POST' && /\/api\/v1\/patching\/(deployments\/[^/]+\/(pause|resume|cancel)|policies\/[^/]+\/revoke|series\/[^/]+\/retire)$/.test(q.url())) {
        let body = null; try { body = q.postDataJSON(); } catch { body = '(unreadable)'; }
        sent.push({ url: q.url(), body });
      }
    });
    const ask = page.getByRole('dialog').filter({ has: page.getByTestId('confirm-reason') });
    const toasts = page.locator('[role="region"][aria-label^="Notifications"]').first();
    const toastSays = async (re) => {
      await page.waitForFunction((src) => new RegExp(src).test(document.querySelector('[role="region"][aria-label^="Notifications"]')?.textContent ?? ''), re.source, { timeout: 15_000 }).catch(() => {});
      return (await toasts.innerText().catch(() => '')).replace(/\s+/g, ' ');
    };
    const refusals = (p) => stepUp403(p) || (p.kind === 'http' && p.status === 409 && /\/patching\/(deployments|policies|series)\//.test(String(p.url))) || (p.kind === 'console' && /409/.test(p.text));

    /** Open the dialog from `button`, check it, and leave a valid reason typed. Returns the reason typed. */
    const open = async (button, what, { title, field, confirm, destructive }) => {
      await button.click();
      await ask.waitFor({ timeout: 10_000 }).catch(() => {});
      const text = (await ask.innerText().catch(() => '')).replace(/\s+/g, ' ');
      const box = ask.getByRole('textbox', { name: field });
      const go_ = ask.getByRole('button', { name: confirm, exact: true });
      check(text.includes(title) && await box.count() === 1, `${label}: ${what} opens the console's dialog with "${title}" and a field labelled "${field}"`, text.slice(0, 200));
      check(await ask.getAttribute('data-destructive').catch(() => null) === (destructive ? 'yes' : 'no')
        && (await go_.getAttribute('class').catch(() => '') ?? '').includes('destructive') === destructive,
        `${label}: ${what} is ${destructive ? '' : 'not '}marked destructive`);
      check(await box.getAttribute('maxlength').catch(() => null) === '300' && await box.getAttribute('aria-required').catch(() => null) === 'true',
        `${label}: ${what}'s field is required and takes at most 300 characters, as the API`);
      check(await go_.isDisabled().catch(() => false), `${label}: ${what} cannot be sent with no reason`);
      await box.fill('ab');
      check(await go_.isDisabled().catch(() => false) && /At least 3 characters\./.test(await ask.innerText().catch(() => '')), `${label}: ${what} cannot be sent with two characters, and says why`);
      const found = await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}`, sample: '' }]);
      check(found.length === 0, `${label}: axe finds nothing on the ${what} dialog`, found.map((v) => `${v.id} (${v.sample})`).join('; '));
      const why = `  e2e: ${what} from the console ${label}  `;
      await box.fill(why);
      check(await go_.isEnabled().catch(() => false), `${label}: ${what} can be sent once the reason has 3 characters`);
      return { why: why.trim(), send: go_ };
    };
    const lastSent = (re) => [...sent].reverse().find((x) => re.test(x.url));

    // ── A deployment: Pause (cancelled first, then sent), Resume, then Cancel refused ──
    await go(page, `/patching/${r.deployment}`);
    const main = page.locator('main');
    const btn = (name) => main.getByRole('button', { name, exact: true }).first();
    await btn('Pause').waitFor({ timeout: 15_000 }).catch(() => {});
    const pause = { title: 'Pause this deployment?', field: 'Why pause it?', confirm: 'Pause', destructive: false };
    await open(btn('Pause'), 'Pause', pause);
    await ask.getByRole('button', { name: 'Cancel', exact: true }).click().catch(() => {});
    await ask.waitFor({ state: 'detached', timeout: 5_000 }).catch(() => {});
    await sleep(300);
    check(sent.length === 0 && (await prisma.patchDeployment.findUnique({ where: { id: r.deployment } }))?.status === 'ACTIVE', `${label}: Pause cancelled sends nothing`);
    let o = await open(btn('Pause'), 'Pause', pause);
    await o.send.click();
    await main.getByText(`Paused: ${o.why}`).waitFor({ timeout: 15_000 }).catch(() => {});
    const paused = await prisma.patchDeployment.findUnique({ where: { id: r.deployment } });
    check(paused?.status === 'PAUSED' && paused.pausedReason === o.why && lastSent(/\/pause$/)?.body?.reason === o.why,
      `${label}: Pause sends the reason typed, trimmed; the deployment is paused with it and the page says so`, JSON.stringify({ status: paused?.status, reason: paused?.pausedReason, sent: lastSent(/\/pause$/)?.body }));
    await btn('Resume').waitFor({ timeout: 15_000 }).catch(() => {});
    o = await open(btn('Resume'), 'Resume', { title: 'Resume this deployment?', field: 'Why resume it?', confirm: 'Resume', destructive: false });
    await o.send.click();
    await btn('Pause').waitFor({ timeout: 15_000 }).catch(() => {});
    check((await prisma.patchDeployment.findUnique({ where: { id: r.deployment } }))?.status === 'ACTIVE' && lastSent(/\/resume$/)?.body?.reason === o.why,
      `${label}: Resume sends its reason and the deployment is active again`);
    const audited = await prisma.activityLog.count({ where: { action: 'PATCH_DEPLOYMENT_UPDATED', resourceId: r.deployment } });
    check(audited === 2, `${label}: pause and resume each wrote their audit row`, String(audited));
    o = await open(btn('Cancel'), 'Cancel', { title: 'Cancel this deployment?', field: 'Why cancel it?', confirm: 'Cancel deployment', destructive: true });
    await prisma.patchDeployment.update({ where: { id: r.deployment }, data: { status: 'CANCELED' } }); // behind the page
    await o.send.click();
    const t1 = await toastSays(/The deployment is canceled\./);
    check(/Not changed/.test(t1) && /The deployment is canceled\./.test(t1) && lastSent(/\/cancel$/)?.body?.reason === o.why,
      `${label}: Cancel sends its reason and, the deployment already cancelled, the server's refusal is shown in its words`, t1.slice(0, 300));
    await noSideScroll(page, `${label} deployment reasons`);
    await cleanCheck(page, `${label} deployment reasons`, refusals);

    // ── A patch policy: Revoke, refused (revoked behind the page) ──
    await forgetStepUp(page);
    await go(page, `/patching/policies/${r.policy}`);
    await btn('Revoke').waitFor({ timeout: 15_000 }).catch(() => {});
    o = await open(btn('Revoke'), 'Revoke', { title: 'Revoke this policy?', field: 'Why revoke it?', confirm: 'Revoke policy', destructive: true });
    await prisma.patchPolicy.update({ where: { id: r.policy }, data: { status: 'REVOKED', revokedAt: new Date(), revokedById: f.owner.id, revokeReason: 'e2e: revoked behind the page' } });
    await o.send.click();
    if (await stepUpDialog(page).waitFor({ timeout: 8_000 }).then(() => true).catch(() => false)) await confirmStepUp(page, label, 'revoking a patch policy');
    const t2 = await toastSays(/The policy is already revoked\./);
    const rev = await prisma.patchPolicy.findUnique({ where: { id: r.policy } });
    check(/Not revoked/.test(t2) && /The policy is already revoked\./.test(t2) && lastSent(/\/revoke$/)?.body?.reason === o.why && rev?.revokeReason === 'e2e: revoked behind the page',
      `${label}: Revoke sends its reason and, already revoked, the server's refusal is shown in its words; the record keeps its own reason`, t2.slice(0, 300));
    await cleanCheck(page, `${label} policy revoke reason`, refusals);

    // ── An assignable policy: Retire, refused (retired behind the page) ──
    await forgetStepUp(page);
    await go(page, '/patching');
    const card = page.getByTestId('company-policies');
    const row = card.locator('div.rounded-md.border', { hasText: r.seriesName }).first();
    await row.waitFor({ timeout: 20_000 }).catch(() => {});
    o = await open(row.getByRole('button', { name: 'Retire', exact: true }), 'Retire', { title: `Retire “${r.seriesName}”?`, field: 'Why retire it?', confirm: 'Retire policy', destructive: true });
    await prisma.patchPolicySeries.update({ where: { id: r.series }, data: { status: 'retired', retiredAt: new Date(), retiredById: f.owner.id, retireReason: 'e2e: retired behind the page' } });
    await o.send.click();
    if (await stepUpDialog(page).waitFor({ timeout: 8_000 }).then(() => true).catch(() => false)) await confirmStepUp(page, label, 'retiring a patch policy');
    const t3 = await toastSays(/The policy is already retired\./);
    check(/Not retired/.test(t3) && /The policy is already retired\./.test(t3) && lastSent(/\/retire$/)?.body?.reason === o.why,
      `${label}: Retire sends its reason and, already retired, the server's refusal is shown in its words`, t3.slice(0, 300));
    await cleanCheck(page, `${label} policy retire reason`, refusals);
    check(prompted === 0, `${label}: no browser dialog (prompt, confirm or alert) was opened`, String(prompted));
  } finally {
    await ctx.close();
  }
}

/**
 * 0.253.1 (sec.app-lifecycle-browser-test): the Vulnerabilities page's End
 * of support view (0.242, §238) and the device card, with the exports and
 * "Schedule this export" 0.251 (§252) added, in a real browser. Their own
 * business (EOS, no TAG, so no other screen's counts or searches meet it):
 * a Windows device past end of support (Office 2016 and Python 3.9, Chrome
 * not in the table), one whose inventory is 72 hours old (Unknown, its match
 * unconfirmed), one with no inventory (Unknown) and a Linux one (Not
 * assessed). The page must say what the API says; each export is a real
 * download whose file keeps Unknown Unknown (blank in CSV, null in JSON) and
 * writes its audit row; the schedule link carries the view's state and the
 * form opens in its end-of-support state with nothing saved; axe finds
 * nothing on either grouping, the form or the card. Seeded once in main(),
 * before any combination, so no count moves mid-run.
 */
/**
 * 0.268 (§271, sec.local-admin-passwords): the device's Local administrator
 * password card and the customer's policy card, in a business of its own. One
 * Windows device with a confirmed escrow (sealed here exactly as the agent and
 * the portal would: X25519, HKDF-SHA256, AES-256-GCM, then secret-box), one a
 * security check read Windows LAPS on, one Linux device (no card). The suite's
 * stack has no approval signer, so no rotation form is drawn; the reveal is
 * driven through the console with its reason and confirmation, and shows the
 * password once, masked until Show, with Copy.
 */
async function seedLocalAdmin(f) {
  const { createPublicKey, createCipheriv, diffieHellman, generateKeyPairSync: gk, hkdfSync } = await import('node:crypto');
  const B = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `LAU ${sfx} Local admin` } });
  created.businesses.push(B.id);
  await prisma.localAdminPolicy.create({ data: { customerId: B.id, tenantId: f.tenant.id, enabled: true, accountName: 'rem0te-admin', updatedById: f.admin.id } });
  const ACTIONS = ['windows.update.uninstall@1', 'windows.localadmin.rotate@1'];
  const mk = (tag, extra = {}) => prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: B.id, name: `LAU-${sfx}-${tag}`, hostname: `lau-${tag.toLowerCase()}-${sfx}`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION',
    updateChannel: 'signed', signedSeenAt: new Date(), agentActions: ACTIONS, agentVersion: '0.268.0', ...extra,
  } });
  const held = await mk('HELD'), laps = await mk('LAPS'), linux = await mk('LNX', { platform: 'Linux', osVersion: 'Ubuntu 24.04', updateChannel: null, agentActions: [] });
  const box = apiRequire(path.join(API_DIR, 'dist', 'common', 'secret-box.js'));
  const esc = apiRequire(path.join(API_DIR, 'dist', 'local-admin', 'escrow.js'));
  const key = esc.newEscrowKey();
  await prisma.localAdminEscrowKey.deleteMany({ where: { retiredAt: null } });
  await prisma.localAdminEscrowKey.create({ data: { keyId: key.kid, publicKey: key.publicKey, privateKeyEnc: box.sealSecret(process.env.ENCRYPTION_KEY, 'rem0te-laps-escrow-key-v1', key.privateKey) } });
  const password = 'Ui#Escrowed-Pass42';
  const jobId = randomBytes(16).toString('hex');
  // Sealed as localadmin.go SealToEscrow seals it.
  const eph = gk('x25519');
  const epk = eph.publicKey.export({ format: 'jwk' }).x;
  const shared = diffieHellman({ privateKey: eph.privateKey, publicKey: createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: key.publicKey }, format: 'jwk' }) });
  const k = Buffer.from(hkdfSync('sha256', shared, Buffer.concat([Buffer.from(epk, 'base64url'), Buffer.from(key.publicKey, 'base64url')]), esc.ESCROW_INFO, 32));
  const nonce = randomBytes(12), salt = randomBytes(16);
  const c = createCipheriv('aes-256-gcm', k, nonce); c.setAAD(esc.escrowAad(jobId, held.id, 'rem0te-admin', key.kid));
  const ct = Buffer.concat([c.update(password, 'utf8'), c.final(), c.getAuthTag()]);
  const envelope = { schema: esc.ESCROW_SCHEMA, kid: key.kid, epk, nonce: nonce.toString('base64url'), ct: ct.toString('base64url'), commitSalt: salt.toString('hex'), commitment: esc.commitment(salt, Buffer.from(password)) };
  await prisma.localAdminEscrow.create({ data: {
    tenantId: f.tenant.id, customerId: B.id, endpointId: held.id, jobId, accountName: 'rem0te-admin', keyId: key.kid,
    sealed: box.sealSecret(process.env.ENCRYPTION_KEY, 'rem0te-laps-escrow-sealed-v1', JSON.stringify(envelope)),
    ciphertextSha256: esc.ciphertextSha256(envelope), commitment: envelope.commitment, state: 'current', confirmedAt: new Date(Date.now() - 3 * 86400_000),
  } });
  const at = new Date();
  await prisma.diagnosticRun.create({ data: { endpointId: laps.id, tenantId: f.tenant.id, customerId: B.id, key: 'security_baseline', status: 'COMPLETED', requestedById: null, expiresAt: at, completedAt: at,
    result: { laps: { reported: true, values: { cspBackupDirectory: { state: 'nokey', value: null }, gpoBackupDirectory: { state: 'set', value: 2 }, localBackupDirectory: { state: 'nokey', value: null }, legacyAdmPwdEnabled: { state: 'nokey', value: null } } } } } });
  return { business: B, held, laps, linux, password };
}

async function localAdminUi(browser, f, vp, theme, label) {
  const r = f.lau;
  const ctx = await newContext(browser, vp, theme);
  const L = `${label} local admin`;
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, local admin)`, theme);
    const writes = [];
    page.on('request', (q) => { if (q.method() !== 'GET' && /\/api\/v1\//.test(q.url()) && !isPresenceBeat(q) && !/\/api\/v1\/me\/navigation\//.test(q.url()) && !/\/auth\/step-up/.test(q.url())) writes.push(`${q.method()} ${new URL(q.url()).pathname}`); });
    const apiGet = async (p) => { const x = await page.request.get(`${WEB}/api/v1${p}`, { headers: { 'x-forwarded-for': ip() } }); return x.ok() ? (await x.json())?.data : null; };
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((x) => [{ id: `scan failed: ${x.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    await go(page, `/endpoints/${r.held.id}?tab=security`);
    const card = page.getByTestId('local-admin');
    await card.getByTestId('local-admin-escrow').waitFor({ timeout: 20_000 }).catch(() => {});
    await settled(page);
    const api = await apiGet(`/endpoints/${r.held.id}/local-admin`);
    check(await card.getByTestId('local-admin-escrow').getAttribute('data-state').catch(() => null) === 'current' && api?.escrow?.current && api.canReveal === true,
      `${L}: the card shows the escrowed password's state, and the admin may reveal`, JSON.stringify({ e: api?.escrow, c: api?.canReveal }));
    const text = (await card.innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(/Escrowed/.test(text) && /rem0te-admin/.test(text) && /two approvers/.test(text) && !text.includes(r.password), `${L}: in words, and the password is nowhere on the page before a reveal`, text.slice(0, 300));
    const blocked = card.getByTestId('local-admin-blocked');
    check(api?.offered === true && api.possible === false && await blocked.isVisible().catch(() => false) && await card.getByTestId('local-admin-rotate-form').count() === 0,
      `${L}: no approval signer here: Rotate is not possible, says why, and no form is drawn`, JSON.stringify({ p: api?.possible, r: api?.reason }));
    await axe('the device\'s Local administrator password card');
    // The reveal: a reason, the app's confirm dialog, then confirm it is you (localadmin.reveal asks in this suite).
    await card.getByTestId('local-admin-reveal-reason').fill('browser suite: checking the reveal');
    await card.getByTestId('local-admin-reveal').click();
    const dlg = page.getByRole('alertdialog').or(page.getByRole('dialog')).filter({ hasText: 'Reveal the local administrator password?' });
    await dlg.waitFor({ timeout: 10_000 }).catch(() => {});
    check(/shown to you once/.test(await dlg.innerText().catch(() => '')), `${L}: the app's own dialog says it is shown once and audited`);
    await dlg.getByRole('button', { name: 'Reveal' }).click();
    await confirmStepUp(page, L, 'revealing a local administrator password');
    const shown = card.getByTestId('local-admin-revealed');
    await shown.waitFor({ timeout: 15_000 }).catch(() => {});
    const masked = await card.getByTestId('local-admin-current-value').innerText().catch(() => '');
    check(await shown.isVisible().catch(() => false) && !masked.includes(r.password) && /•/.test(masked), `${L}: revealed, masked until Show`, masked);
    await axe('a revealed (masked) password');
    await card.getByTestId('local-admin-current-toggle').click();
    check((await card.getByTestId('local-admin-current-value').innerText().catch(() => '')) === r.password && await card.getByTestId('local-admin-current-copy').isVisible().catch(() => false),
      `${L}: Show gives exactly the escrowed password, with a Copy button`);
    check(/hidden again in \d+ s/.test(await shown.innerText().catch(() => '')), `${L}: and says when it is hidden again`);
    await axe('a shown password');
    if (vp === 'phone') await noSideScroll(page, `${L} card`);
    await card.getByTestId('local-admin-hide').click();
    check(await card.getByTestId('local-admin-revealed').count() === 0 && !(await page.content()).includes(r.password), `${L}: Hide now removes it from the page`);
    const a = await prisma.activityLog.findFirst({ where: { action: 'LOCAL_ADMIN_PASSWORD_REVEALED', resourceId: r.held.id }, orderBy: { createdAt: 'desc' } });
    check(a?.metadata?.reason === 'browser suite: checking the reveal' && !JSON.stringify(a.metadata).includes(r.password), `${L}: audited with the reason, without the password`);
    // The reveal's first POST is answered 403 STEP_UP_REQUIRED on purpose (the step-up flow), then retried.
    await cleanCheck(page, `${L} card`, stepUp403);

    await go(page, `/endpoints/${r.laps.id}?tab=security`);
    const lc = page.getByTestId('local-admin-laps');
    await lc.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await lc.getAttribute('data-state').catch(() => null) === 'windows_laps' && /Active Directory/.test(await lc.innerText().catch(() => '')) && await page.getByTestId('local-admin-reveal-form').count() === 0,
      `${L}: a device Windows LAPS manages says so, and offers no reveal (nothing escrowed)`);
    await axe('a Windows LAPS device\'s card');

    await go(page, `/endpoints/${r.linux.id}?tab=security`);
    await settled(page);
    check(await page.getByTestId('local-admin').count() === 0, `${L}: a Linux device has no card`);

    await go(page, `/businesses/${r.business.id}`);
    const pc = page.getByTestId('local-admin-policy-card');
    await pc.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await pc.getByTestId('local-admin-policy-enabled').isChecked().catch(() => false) && /Off by default/.test(await pc.innerText().catch(() => '')), `${L}: the customer's policy card, on and saying it is off by default`);
    await axe('the customer\'s Local administrator passwords card');
    check(writes.length === 2 && writes.every((w) => /\/local-admin\/reveal$/.test(w)), `${L}: the only writes were the reveal (asked, then retried after confirming it is you)`, writes.join(', '));
  } finally {
    await ctx.close();
  }
}

async function seedAppLifecycle(f) {
  const E = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `EOS ${sfx} Lifecycle` } });
  created.businesses.push(E.id);
  const P = (name, version, publisher = '') => ({ name, version, publisher, installedOn: '2024-01-01' });
  const mk = (tag, { platform = 'Windows', osVersion = 'Windows 11 Pro', software, at = new Date() } = {}) => prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: E.id, name: `EOS-${sfx}-${tag}`, hostname: `eos-${tag.toLowerCase()}-${sfx}`, platform, osVersion,
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: '0.33.0', ipAddress: '10.20.0.7',
    ...(software ? { inventory: { create: { software, softwareCount: software.length, collectedAt: at } } } : {}),
  } });
  const OFFICE16 = P('Microsoft Office Professional Plus 2016', '16.0.4266.1001', 'Microsoft Corporation');
  const PY39 = P('Python 3.9.13 (64-bit)', '3.9.13150.0', 'Python Software Foundation');
  const CHROME = P('Google Chrome', '131.0.6778.140', 'Google LLC');
  const old = await mk('OLD', { software: [OFFICE16, PY39, CHROME] });
  const stale = await mk('STALE', { software: [OFFICE16], at: new Date(Date.now() - 72 * 3600_000) });
  const noinv = await mk('NOINV');
  const linux = await mk('LNX', { platform: 'Linux', osVersion: 'Ubuntu 24.04', software: [P('python3', '3.10.12-1~22.04')] });
  return { business: E, old, stale, noinv, linux };
}

async function appLifecycleUi(browser, f, vp, theme, label) {
  const e = f.eos;
  const ctx = await newContext(browser, vp, theme);
  const L = `${label} end of support`;
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, end of support)`, theme);
    const writes = [];
    page.on('request', (q) => { if (q.method() !== 'GET' && /\/api\/v1\//.test(q.url()) && !isPresenceBeat(q) && !/\/api\/v1\/me\/navigation\//.test(q.url())) writes.push(`${q.method()} ${new URL(q.url()).pathname}`); });
    const apiGet = async (p) => { const r = await page.request.get(`${WEB}/api/v1${p}`, { headers: { 'x-forwarded-for': ip() } }); return r.ok() ? (await r.json())?.data : null; };
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((x) => [{ id: `scan failed: ${x.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    const exported = () => prisma.activityLog.count({ where: { action: 'REPORT_EXPORTED', actorId: f.admin.id, resourceId: { in: ['security-app-lifecycle', 'security-app-lifecycle-devices'] } } });
    /** Click an export button, wait for the browser's download, return its name and text. */
    const download = async (scope, name) => {
      const [dl] = await Promise.all([page.waitForEvent('download', { timeout: 20_000 }), scope.getByRole('button', { name, exact: true }).click()]);
      const file = await dl.path().catch(() => null);
      return { name: dl.suggestedFilename(), text: file ? readFileSync(file, 'utf8').replace(/^﻿/, '') : '' };
    };
    const csvRows = (text) => {
      const rows = []; let row = [], cell = '', q = false;
      for (let i = 0; i < text.length; i++) {
        const ch = text[i];
        if (q) { if (ch === '"' && text[i + 1] === '"') { cell += '"'; i++; } else if (ch === '"') q = false; else cell += ch; continue; }
        if (ch === '"') q = true; else if (ch === ',') { row.push(cell); cell = ''; } else if (ch === '\r') { /* CRLF */ } else if (ch === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; } else cell += ch;
      }
      if (cell || row.length) { row.push(cell); rows.push(row); }
      return rows;
    };
    const toastSays = async (re) => {
      await page.waitForFunction((src) => new RegExp(src).test(document.querySelector('[role="region"][aria-label^="Notifications"]')?.textContent ?? ''), re.source, { timeout: 15_000 }).catch(() => {});
      return (await page.locator('[role="region"][aria-label^="Notifications"]').first().innerText().catch(() => '')).replace(/\s+/g, ' ');
    };
    const sorted = (o) => JSON.stringify(Object.fromEntries(Object.entries(o).sort(([a], [b]) => a.localeCompare(b))));
    const hrefQuery = async (loc) => Object.fromEntries(new URLSearchParams(((await loc.getAttribute('href').catch(() => '')) ?? '').split('?')[1] ?? ''));

    // ── By product ──
    await go(page, `/security/compliance/vulnerabilities?customerId=${e.business.id}`);
    const tab = page.getByRole('button', { name: 'End of support', exact: true });
    await tab.waitFor({ timeout: 20_000 }).catch(() => {});
    await tab.click().catch(() => {});
    const view = page.getByTestId('app-lifecycle');
    await view.getByTestId('app-lifecycle-summary').waitFor({ timeout: 20_000 }).catch(() => {});
    await settled(page);
    const want = await apiGet(`/security/compliance/application-lifecycle?customerId=${e.business.id}&view=products&page=1&pageSize=50`);
    const s = want?.summary;
    check(await tab.getAttribute('aria-pressed').catch(() => null) === 'true' && !!s && s.devices === 4 && s.ended === 1 && s.ending === 0 && s.noneFound === 0 && s.unknown === 2 && s.notAssessed === 1,
      `${L}: the view opens; the API counts the four fixtures as one past end of support, two Unknown, one Not assessed`, JSON.stringify(s));
    const badges = (await view.getByTestId('app-lifecycle-summary').locator('li').allInnerTexts().catch(() => [])).map((t) => t.replace(/\s+/g, ' ').trim());
    const wantBadges = s ? [`Past end of support: ${s.ended}`, `Ending within ${want.soonDays} days: ${s.ending}`, `None found: ${s.noneFound}`, `Unknown: ${s.unknown}`, `Not assessed: ${s.notAssessed}`] : [];
    check(JSON.stringify(badges) === JSON.stringify(wantBadges), `${L}: the page's counts are the API's, each a word and a number`, JSON.stringify(badges));
    check((await view.getByTestId('app-lifecycle-statement').innerText().catch(() => '')).trim() === want?.statement, `${L}: the page shows the API's statement of what this is not`);
    const prods = await view.getByTestId('app-lifecycle-product').evaluateAll((els) => els.map((el) => el.textContent.trim())).catch(() => []);
    const apiProds = (want?.products ?? []).map((p) => p.label);
    check(JSON.stringify([...prods].sort()) === JSON.stringify(['Office 2016', 'Python 3.9']) && JSON.stringify(prods) === JSON.stringify(apiProds),
      `${L}: by product it lists Office 2016 and Python 3.9 in the API's order (the stale device's Office not counted, Chrome never listed)`, JSON.stringify({ prods, apiProds }));
    const links = await view.locator('table a', { hasText: 'Vendor page' }).evaluateAll((els) => els.map((a) => ({ href: a.getAttribute('href'), target: a.getAttribute('target'), rel: a.getAttribute('rel') }))).catch(() => []);
    check(links.length === 2 && links.every((x) => /^https:\/\//.test(x.href ?? '') && x.target === '_blank' && /noopener/.test(x.rel ?? '')), `${L}: each product line links its vendor's https page in a new tab, noopener`, JSON.stringify(links));
    const pBtns = view.getByTestId('app-lifecycle-export');
    check(await pBtns.getByRole('button', { name: 'Export CSV', exact: true }).isEnabled().catch(() => false) && await pBtns.getByRole('button', { name: 'Export JSON', exact: true }).isEnabled().catch(() => false),
      `${L}: Export CSV and Export JSON are offered for the product lines`);
    const pLink = view.getByTestId('app-lifecycle-schedule');
    await pLink.waitFor({ timeout: 15_000 }).catch(() => {});
    check(sorted(await hrefQuery(pLink)) === sorted({ report: 'security-app-lifecycle', businessId: e.business.id, format: 'csv', from: 'export' }),
      `${L}: Schedule this export carries the product report, the customer and a format, and nothing else`, JSON.stringify(await hrefQuery(pLink)));
    await axe('the End of support view by product');
    if (vp === 'phone') await noSideScroll(page, `${L} by product`);
    await shot(page, `${label}-end-of-support`);

    let before = await exported();
    const pc = await download(pBtns, 'Export CSV');
    const pRows = csvRows(pc.text);
    const pHead = pRows[0] ?? [];
    const pCol = (r, h) => r[pHead.indexOf(h)];
    check(/^security-app-lifecycle-[\d-]+\.csv$/.test(pc.name) && pHead.includes('Product line') && pHead.includes('Vendor source')
      && JSON.stringify(pRows.slice(1).map((r) => pCol(r, 'Product line')).sort()) === JSON.stringify(['Office 2016', 'Python 3.9'])
      && pRows.slice(1).every((r) => /^https:\/\//.test(pCol(r, 'Vendor source')) && pCol(r, 'Devices') === '1'),
      `${L}: Export CSV downloads the product lines the page shows, each with one device and its https vendor page`, `${pc.name} ${pc.text.slice(0, 400)}`);
    const t1 = await toastSays(/Exported 2 rows/);
    check(/Exported 2 rows/.test(t1) && /recorded in the audit log/.test(t1), `${L}: the page says how many rows left and that it is audited`, t1.slice(0, 200));
    check(await exported() === before + 1, `${L}: the CSV export wrote its REPORT_EXPORTED row`);
    before = await exported();
    const pj = await download(pBtns, 'Export JSON');
    let pJson = null; try { pJson = JSON.parse(pj.text); } catch { /* checked below */ }
    check(/\.json$/.test(pj.name) && pJson?.report === 'security-app-lifecycle' && pJson.summary?.unknown === 2 && pJson.rows?.length === 2 && /not vulnerability management/.test(pJson.reporting ?? ''),
      `${L}: Export JSON downloads the same view, with its summary and the lifecycle-reporting sentence`, pj.text.slice(0, 300));
    check(await exported() === before + 1, `${L}: the JSON export wrote its REPORT_EXPORTED row`);

    // ── By device, then Unknown only ──
    await view.getByRole('button', { name: 'By device', exact: true }).click().catch(() => {});
    await view.getByTestId('app-lifecycle-device-state').first().waitFor({ timeout: 15_000 }).catch(() => {});
    await settled(page);
    const states = await view.getByTestId('app-lifecycle-device-state').evaluateAll((els) => els.map((el) => el.getAttribute('data-state'))).catch(() => []);
    check(JSON.stringify([...states].sort()) === JSON.stringify(['ended', 'not_assessed', 'unknown', 'unknown']), `${L}: by device it lists the four devices with their states`, JSON.stringify(states));
    const dBtns = view.getByTestId('app-lifecycle-devices-export');
    check(await dBtns.getByRole('button', { name: 'Export CSV', exact: true }).isEnabled().catch(() => false), `${L}: the device grouping has its own export buttons`);
    await axe('the End of support view by device');
    if (vp === 'phone') await noSideScroll(page, `${L} by device`);
    before = await exported();
    const dc = await download(dBtns, 'Export CSV');
    const dRows = csvRows(dc.text);
    const dHead = dRows[0] ?? [];
    const dRow = (host) => dRows.find((r) => r[dHead.indexOf('Device')] === host) ?? [];
    const dCol = (host, h) => dRow(host)[dHead.indexOf(h)];
    check(/^security-app-lifecycle-devices-[\d-]+\.csv$/.test(dc.name) && dRows.length === 5
      && dCol(e.old.hostname, 'Past end of support') === '2' && dCol(e.old.hostname, 'State') === 'Has applications past end of support'
      && dCol(e.stale.hostname, 'State') === 'Unknown' && dCol(e.stale.hostname, 'Past end of support') === '' && dCol(e.stale.hostname, 'Ending soon') === '' && /\(unconfirmed\)/.test(dCol(e.stale.hostname, 'Applications (state, end of support, vendor source)') ?? '')
      && dCol(e.noinv.hostname, 'State') === 'Unknown' && dCol(e.noinv.hostname, 'Past end of support') === '' && dCol(e.noinv.hostname, 'Programs') === ''
      && dCol(e.linux.hostname, 'State') === 'Not assessed' && dCol(e.linux.hostname, 'Past end of support') === '',
      `${L}: the device CSV keeps Unknown Unknown: no count, never 0, for the stale, the uninventoried and the Linux device; the stale one's match unconfirmed`,
      JSON.stringify({ name: dc.name, rows: dRows.length, old: dRow(e.old.hostname).slice(4, 12), stale: dRow(e.stale.hostname).slice(4, 13), noinv: dRow(e.noinv.hostname).slice(4, 12), linux: dRow(e.linux.hostname).slice(4, 12) }));
    check(await exported() === before + 1, `${L}: the device CSV export wrote its REPORT_EXPORTED row`);

    await view.getByTestId('app-lifecycle-state').selectOption('unknown').catch(() => {});
    await page.waitForFunction(() => document.querySelectorAll('[data-testid="app-lifecycle-device-state"]').length === 2, null, { timeout: 15_000 }).catch(() => {});
    await settled(page);
    const uStates = await view.getByTestId('app-lifecycle-device-state').evaluateAll((els) => els.map((el) => el.getAttribute('data-state'))).catch(() => []);
    check(JSON.stringify(uStates) === JSON.stringify(['unknown', 'unknown']), `${L}: the state filter shows the two Unknown devices only`, JSON.stringify(uStates));
    before = await exported();
    const dj = await download(dBtns, 'Export JSON');
    let dJson = null; try { dJson = JSON.parse(dj.text); } catch { /* checked below */ }
    check(dJson?.report === 'security-app-lifecycle-devices' && dJson.filters?.state === 'unknown' && dJson.rows?.length === 2
      && dJson.rows.every((r) => r.state === 'unknown' && r.ended === null && r.ending === null),
      `${L}: Export JSON takes the view's state; each Unknown row's counts are null, never 0`, dj.text.slice(0, 500));
    const aud = await prisma.activityLog.findFirst({ where: { action: 'REPORT_EXPORTED', actorId: f.admin.id, resourceId: 'security-app-lifecycle-devices' }, orderBy: { createdAt: 'desc' } });
    check(await exported() === before + 1 && aud?.metadata?.format === 'json' && aud.metadata.rows === 2 && aud.metadata.filters?.state === 'unknown' && aud.metadata.filters?.customerId === e.business.id,
      `${L}: its audit row names the format, the row count and the filters`, JSON.stringify(aud?.metadata));
    const dLink = view.getByTestId('app-lifecycle-devices-schedule');
    await dLink.waitFor({ timeout: 15_000 }).catch(() => {});
    check(sorted(await hrefQuery(dLink)) === sorted({ report: 'security-app-lifecycle-devices', businessId: e.business.id, state: 'unknown', format: 'csv', from: 'export' }),
      `${L}: Schedule this export carries the device report, the customer and the Unknown state`, JSON.stringify(await hrefQuery(dLink)));
    await cleanCheck(page, `${L} view and exports`);

    // ── The schedule form, opened from the view, in its end-of-support state ──
    await dLink.click().catch(() => {});
    await page.waitForURL((u) => u.pathname === '/reports/schedules', { timeout: 15_000 }).catch(() => {});
    await hydrated(page); await settled(page);
    const form = page.locator('[data-testid="report-schedule-form"]');
    await form.waitFor({ timeout: 15_000 }).catch(() => {});
    const val = async (sel) => form.locator(sel).inputValue().catch(() => null);
    // The customer list is read after the form is drawn: the picker holds the prefilled customer once its option exists.
    await page.waitForFunction((id) => [...document.querySelectorAll('#sched-business option')].some((o) => o.value === id), e.business.id, { timeout: 15_000 }).catch(() => {});
    const got = { business: await page.locator('#sched-business').inputValue().catch(() => null), report: await val('#sf-report'), format: await val('[data-testid="schedule-format"]'), state: await val('[data-testid="schedule-lifecycle-state"]') };
    check(sorted(got) === sorted({ business: e.business.id, report: 'security-app-lifecycle-devices', format: 'csv', state: 'unknown' }),
      `${L}: the schedule form opens with the device report, CSV and the Unknown state`, JSON.stringify(got));
    const opts = await form.locator('[data-testid="schedule-lifecycle-state"] option').evaluateAll((els) => els.map((x) => x.value)).catch(() => []);
    const fmts = await form.locator('[data-testid="schedule-format"] option').evaluateAll((els) => els.map((x) => x.value)).catch(() => []);
    check(JSON.stringify(opts) === JSON.stringify(['', 'ended', 'ending', 'none_found', 'unknown', 'not_assessed']) && JSON.stringify([...fmts].sort()) === JSON.stringify(['csv', 'json']),
      `${L}: the form offers every device and the five states (never "supported"), CSV or JSON`, JSON.stringify({ opts, fmts }));
    check(/lifecycle reporting, not vulnerability management/.test(await form.getByTestId('schedule-lifecycle-note').innerText().catch(() => '')) && await page.locator('[data-testid="schedule-prefill"]').isVisible().catch(() => false),
      `${L}: the form says it is lifecycle reporting and that it was prefilled`);
    await form.locator('#sf-report').selectOption('security-app-lifecycle').catch(() => {});
    check(await form.getByTestId('schedule-lifecycle-state').count() === 0 && await form.getByTestId('schedule-lifecycle-note').isVisible().catch(() => false),
      `${L}: the product report has no state filter and keeps the note`);
    await axe('the schedule form in its end-of-support state');
    if (vp === 'phone') await noSideScroll(page, `${L} schedule form`);
    check(writes.length === 0 && await prisma.reportSchedule.count({ where: { customerId: e.business.id } }) === 0, `${L}: exporting and opening the schedule form saved nothing`, writes.join(', '));
    await cleanCheck(page, `${L} schedule form`);

    // ── The device card ──
    const card = async (ep, what) => {
      await go(page, `/endpoints/${ep.id}?tab=security`);
      const c = page.getByTestId('device-app-lifecycle');
      await c.getByTestId('device-app-lifecycle-line').waitFor({ timeout: 20_000 }).catch(() => {});
      const badge = c.getByTestId('device-app-lifecycle-state');
      const api = await apiGet(`/endpoints/${ep.id}/application-lifecycle`);
      const matches = await c.getByTestId('device-app-lifecycle-match').evaluateAll((els) => els.map((el) => ({ product: el.getAttribute('data-product'), state: el.getAttribute('data-state'), text: el.textContent }))).catch(() => []);
      return { c, api, state: await badge.getAttribute('data-state').catch(() => null), reason: await badge.getAttribute('data-reason').catch(() => null), line: (await c.getByTestId('device-app-lifecycle-line').innerText().catch(() => '')).trim(), matches, what };
    };
    let d = await card(e.old, 'past end of support');
    const srcs = await d.c.locator('a', { hasText: 'Source' }).evaluateAll((els) => els.map((a) => a.getAttribute('href'))).catch(() => []);
    check(d.state === 'ended' && d.api?.state === 'ended' && JSON.stringify(d.matches.map((m) => `${m.product}:${m.state}`).sort()) === JSON.stringify(['microsoft-office:ended', 'python:ended'])
      && !d.matches.some((m) => /Chrome/.test(m.text)) && srcs.length === 2 && srcs.every((h) => /^https:\/\//.test(h ?? '')),
      `${L}: the device card says Past end of support, lists Office 2016 and Python 3.9 with their https sources, and never Chrome`, JSON.stringify({ state: d.state, matches: d.matches.map((m) => m.product), srcs }));
    await axe('the device card');
    if (vp === 'phone') await noSideScroll(page, `${L} device card`);
    await shot(page, `${label}-device-end-of-support`);
    await cleanCheck(page, `${L} device card`);
    d = await card(e.stale, 'stale');
    check(d.state === 'unknown' && d.reason === 'stale_inventory' && d.matches.length === 1 && /\(unconfirmed\)/.test(d.matches[0].text),
      `${L}: a stale inventory is Unknown, its match shown as unconfirmed`, JSON.stringify({ state: d.state, reason: d.reason, m: d.matches.map((m) => m.text.slice(0, 80)) }));
    await cleanCheck(page, `${L} stale device card`);
    d = await card(e.noinv, 'no inventory');
    check(d.state === 'unknown' && d.reason === 'no_inventory' && d.api?.state === 'unknown' && d.matches.length === 0 && d.line.length > 0,
      `${L}: no inventory is Unknown with nothing listed`, JSON.stringify({ state: d.state, reason: d.reason, line: d.line }));
    await cleanCheck(page, `${L} uninventoried device card`);
  } finally {
    await ctx.close();
  }
}

/**
 * 0.267 (§270, sec.removable-storage): the device's Removable storage card,
 * in a business of its own so no other section's counts move. One Windows
 * device whose newest security check read Deny_Write set by something other
 * than Rem0te (read-only) under a policy requiring block (not compliant); one
 * Windows device never read (unknown, never "allowed"); one Linux device (no
 * card). The suite's stack has no approval signer, so the card says why it
 * cannot be asked for and draws no request form; nothing is written.
 */
async function seedRemovableStorage(f) {
  const B = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `RSU ${sfx} Removable` } });
  created.businesses.push(B.id);
  const ACTIONS = ['windows.update.uninstall@1', 'windows.storage.removable@1'];
  const mk = (tag, extra = {}) => prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: B.id, name: `RSU-${sfx}-${tag}`, hostname: `rsu-${tag.toLowerCase()}-${sfx}`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION',
    updateChannel: 'signed', signedSeenAt: new Date(), agentActions: ACTIONS, agentVersion: '0.267.0', ...extra,
  } });
  const read = await mk('READ'), unread = await mk('UNREAD'), linux = await mk('LNX', { platform: 'Linux', osVersion: 'Ubuntu 24.04', updateChannel: null, agentActions: [] });
  const set = (value) => ({ state: 'set', value });
  const ids = ['denyAll', 'removableDisksRead', 'removableDisksWrite', 'removableDisksExecute', 'cdDvdRead', 'cdDvdWrite', 'cdDvdExecute', 'wpdRead', 'wpdWrite', 'tapeRead', 'tapeWrite', 'tapeExecute', 'floppyRead', 'floppyWrite', 'floppyExecute', 'mdmRemovableDiskDenyWrite', 'usbstorStart'];
  const rs = { ...Object.fromEntries(ids.map((id) => [id, { state: 'nokey' }])), usbstorStart: set(3), removableDisksWrite: set(1) };
  await prisma.diagnosticRun.create({ data: { endpointId: read.id, tenantId: f.tenant.id, customerId: B.id, key: 'security_baseline', status: 'COMPLETED', requestedById: null, expiresAt: new Date(), completedAt: new Date(),
    result: { deviceControl: { reported: true, removableStorage: rs, appLocker: { read: false, collections: [], error: null }, appIdService: { read: false, status: null, startType: null, error: null }, codeIntegrity: { read: false, kernel: null, usermode: null, error: null } } } } });
  const P = apiRequire(path.join(API_DIR, 'dist', 'security-center', 'policies.js'));
  const doc = P.parseRevision({ schema: 1, settings: [{ control: 'win.removable_storage.blocked', value: 'required' }] }).doc;
  const pol = await prisma.securityPolicy.create({ data: { id: randomBytes(12).toString('hex'), tenantId: f.tenant.id, customerId: B.id, name: `RSU block ${sfx}`, createdById: f.admin.id } });
  await prisma.securityPolicyRevision.create({ data: { id: randomBytes(12).toString('hex'), policyId: pol.id, number: 1, document: doc, digest: P.digestOf(doc), reason: 'no USB drives here', createdById: f.admin.id } });
  await prisma.securityPolicyAssignment.create({ data: { id: randomBytes(12).toString('hex'), policyId: pol.id, tenantId: f.tenant.id, customerId: B.id, scopeKind: 'customer', startedAt: new Date(), createdById: f.admin.id } });
  return { business: B, read, unread, linux, policy: pol };
}

async function removableStorageUi(browser, f, vp, theme, label) {
  const r = f.rsu;
  const ctx = await newContext(browser, vp, theme);
  const L = `${label} removable storage`;
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, removable storage)`, theme);
    const writes = [];
    page.on('request', (q) => { if (q.method() !== 'GET' && /\/api\/v1\//.test(q.url()) && !isPresenceBeat(q) && !/\/api\/v1\/me\/navigation\//.test(q.url())) writes.push(`${q.method()} ${new URL(q.url()).pathname}`); });
    const apiGet = async (p) => { const x = await page.request.get(`${WEB}/api/v1${p}`, { headers: { 'x-forwarded-for': ip() } }); return x.ok() ? (await x.json())?.data : null; };
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((x) => [{ id: `scan failed: ${x.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    await go(page, `/endpoints/${r.read.id}?tab=security`);
    const card = page.getByTestId('removable-storage');
    await card.getByTestId('removable-storage-state').waitFor({ timeout: 20_000 }).catch(() => {});
    await settled(page);
    const api = await apiGet(`/endpoints/${r.read.id}/removable-storage`);
    const state = card.getByTestId('removable-storage-state');
    check(await state.getAttribute('data-mode').catch(() => null) === 'read_only' && await state.getAttribute('data-managed').catch(() => null) === 'other' && api?.report?.mode === 'read_only',
      `${L}: the card shows what the API read: read-only, set by something other than Rem0te`, JSON.stringify(api?.report));
    const text = (await card.innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(/Now: Read-only/.test(text) && /Set by something other than Rem0te/.test(text) && /Removable disks \(USB drives, memory cards\): read Not set, write Denied/.test(text), `${L}: in words: the mode, who set it and each class`, text.slice(0, 400));
    const pol = card.getByTestId('removable-storage-policy');
    check(await pol.getAttribute('data-compliance').catch(() => null) === 'not_compliant' && /requires Block/.test(await pol.innerText().catch(() => '')) && /never applied on its own/.test(await pol.innerText().catch(() => '')),
      `${L}: the policy's requirement and Not compliant, and that a policy is never applied on its own`, await pol.innerText().catch(() => ''));
    const blocked = card.getByTestId('removable-storage-blocked');
    check(api?.offered === true && api.possible === false && await blocked.isVisible().catch(() => false) && (await blocked.innerText().catch(() => '')).includes(api.reason ?? '\u0000'),
      `${L}: offered but not possible here, with the server's own reason`, JSON.stringify({ possible: api?.possible, reason: api?.reason }));
    check(await card.getByTestId('removable-storage-form').count() === 0 && await card.getByTestId('removable-storage-apply-policy').count() === 0 && await card.getByTestId('removable-storage-restore').count() === 0,
      `${L}: nothing is drawn that cannot work: no form, no apply, no restore`);
    await axe('the device\'s Removable storage card');
    if (vp === 'phone') await noSideScroll(page, `${L} card`);
    await shot(page, `${label}-removable-storage`);
    await cleanCheck(page, `${L} card`);

    await go(page, `/endpoints/${r.unread.id}?tab=security`);
    await page.getByTestId('removable-storage-unread').waitFor({ timeout: 20_000 }).catch(() => {});
    check(/never assumed allowed/.test(await page.getByTestId('removable-storage-unread').innerText().catch(() => '')) && await page.getByTestId('removable-storage-state').count() === 0,
      `${L}: a device never read says unknown, never allowed`);
    await axe('an unread device\'s Removable storage card');

    await go(page, `/endpoints/${r.linux.id}?tab=security`);
    await settled(page);
    check(await page.getByTestId('removable-storage').count() === 0, `${L}: a Linux device has no card`);
    check(writes.length === 0, `${L}: looking writes nothing`, writes.join(', '));
  } finally {
    await ctx.close();
  }
}

/**
 * 0.269 (§272, sec.application-control): Security → Application control and
 * the device's Application control card, in a business of its own so no other
 * section's counts move. A rule set (Exe and Msi, one publisher rule); one
 * Windows device whose newest audit read shows nothing set and two
 * would-have-been-blocked files; one Windows device never read (unknown, never
 * compliant); one Linux device (no card). The suite's stack has no approval
 * signer, so the card says why nothing can be applied and draws no request;
 * looking writes nothing.
 */
async function seedAppControl(f) {
  const B = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `ACU ${sfx} AppControl` } });
  created.businesses.push(B.id);
  const ACTIONS = ['windows.update.uninstall@1', 'windows.applocker.apply@1', 'windows.applocker.enforce@1'];
  const mk = (tag, extra = {}) => prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: B.id, name: `ACU-${sfx}-${tag}`, hostname: `acu-${tag.toLowerCase()}-${sfx}`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION',
    updateChannel: 'signed', signedSeenAt: new Date(), agentActions: ACTIONS, agentVersion: '0.269.0', ...extra,
  } });
  const read = await mk('READ'), unread = await mk('UNREAD'), linux = await mk('LNX', { platform: 'Linux', osVersion: 'Ubuntu 24.04', updateChannel: null, agentActions: [] });
  const row = { kind: 'publisher', collection: 'Exe', action: 'Allow', principal: 'everyone', name: 'Line-of-business app', publisher: 'O=ACU CORP, C=US', product: 'ACU LOB', binary: '*', versionLow: '1.0.0.0', versionHigh: '*' };
  await prisma.appControlRuleSet.create({ data: { customerId: B.id, tenantId: f.tenant.id, collections: ['Exe', 'Msi'], auditDays: 14, updatedById: f.admin.id } });
  const key = createHash('sha256').update(JSON.stringify(Object.entries({ kind: row.kind, collection: row.collection, action: row.action, principal: row.principal, publisher: row.publisher, product: row.product, binary: row.binary, versionLow: row.versionLow, versionHigh: row.versionHigh }).sort(([a], [b]) => a.localeCompare(b)))).digest('hex');
  await prisma.appControlRule.create({ data: { customerId: B.id, tenantId: f.tenant.id, kind: 'publisher', collection: 'Exe', action: 'Allow', row, contentKey: key, createdById: f.admin.id } });
  const now = new Date();
  await prisma.diagnosticRun.create({ data: { endpointId: read.id, tenantId: f.tenant.id, customerId: B.id, key: 'app_control_audit', status: 'COMPLETED', requestedById: f.admin.id, expiresAt: now, completedAt: now,
    result: {
      appLockerAvailable: true, local: { read: true, collections: [], error: null }, effective: { read: true, collections: [], error: null },
      appIdService: { read: true, status: 'Stopped', startType: 'Manual', error: null }, mdm: { read: true, groupings: 0, error: null }, domainGpo: { read: true, domain: 0, error: null },
      events: { read: true, error: null, sinceDays: 30, scanned: 9, capped: false, groups: [
        { eventId: 8003, collection: 'EXE', filePath: '%OSDRIVE%\\USERS\\%USERNAME%\\DOWNLOADS\\TOOL.EXE', fqbn: 'O=CONTOSO LTD, C=US\\CONTOSO TOOL\\TOOL.EXE\\2.1.0.0', fileHash: `0x${'CD'.repeat(32)}`, count: 7, firstAt: now.toISOString(), lastAt: now.toISOString() },
        { eventId: 8003, collection: 'EXE', filePath: '%OSDRIVE%\\USERS\\%USERNAME%\\APPDATA\\LOCAL\\X\\HELPER.EXE', fqbn: null, fileHash: `0x${'EF'.repeat(32)}`, count: 2, firstAt: now.toISOString(), lastAt: now.toISOString() },
      ] },
    } } });
  return { business: B, read, unread, linux };
}

async function appControlUi(browser, f, vp, theme, label) {
  const r = f.acu;
  const ctx = await newContext(browser, vp, theme);
  const L = `${label} application control`;
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, application control)`, theme);
    const writes = [];
    page.on('request', (q) => { if (q.method() !== 'GET' && /\/api\/v1\//.test(q.url()) && !isPresenceBeat(q) && !/\/api\/v1\/me\/navigation\//.test(q.url())) writes.push(`${q.method()} ${new URL(q.url()).pathname}`); });
    const apiGet = async (p) => { const x = await page.request.get(`${WEB}/api/v1${p}`, { headers: { 'x-forwarded-for': ip() } }); return x.ok() ? (await x.json())?.data : null; };
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((x) => [{ id: `scan failed: ${x.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    await go(page, `/security/compliance/application-control?customerId=${r.business.id}`);
    await page.getByTestId('app-control-rule-set').waitFor({ timeout: 20_000 }).catch(() => {});
    await settled(page);
    const ov = await apiGet(`/security/application-control?customerId=${r.business.id}`);
    check(await page.getByTestId('app-control-rule-set').getAttribute('data-present').catch(() => null) === 'yes' && await page.getByTestId('app-control-rule').count() === 1 && ov?.ruleSet?.rows?.length === 1,
      `${L}: the page shows the rule set the API holds, one rule`, JSON.stringify(ov?.ruleSet?.set));
    const devs = page.getByTestId('app-control-device');
    check(await devs.count() === 2 && ov?.devices?.length === 2, `${L}: the two Windows devices are listed (not the Linux one)`, String(await devs.count()));
    const states = await devs.evaluateAll((els) => els.map((e) => [e.textContent, e.getAttribute('data-readiness'), e.getAttribute('data-managed')]));
    check(states.some(([n, rd, m]) => /acu-unread-/i.test(n) && m === 'unknown' && rd === 'not_applied') && states.some(([n, , m]) => /acu-read-/i.test(n) && m === 'none'),
      `${L}: an unread device is Unknown, the read one Not set`, JSON.stringify(states));
    const text = (await page.innerText('main').catch(() => '')).replace(/\s+/g, ' ');
    check(/Enforcement can block software/.test(text) && /Rem0te writes the AppLocker policy itself/.test(text), `${L}: the page warns that enforcement can block software, and that nobody writes XML`, text.slice(0, 300));
    check(await page.getByTestId('app-control-customer-event').count() === 2, `${L}: the two would-have-been-blocked files across the customer`);
    check(await page.getByTestId('app-control-add').count() === 1 && await page.getByTestId('app-control-save').count() === 1, `${L}: the editor is drawn for someone who may configure it`);
    await axe('Security → Application control');
    if (vp === 'phone') await noSideScroll(page, `${L} page`);
    await shot(page, `${label}-application-control`);
    await cleanCheck(page, `${L} page`);

    await go(page, `/endpoints/${r.read.id}?tab=security`);
    const card = page.getByTestId('app-control');
    await card.getByTestId('app-control-state').waitFor({ timeout: 20_000 }).catch(() => {});
    await settled(page);
    const api = await apiGet(`/endpoints/${r.read.id}/application-control`);
    const st = card.getByTestId('app-control-state');
    check(await st.getAttribute('data-managed').catch(() => null) === 'none' && api?.state?.managedBy === 'none' && await card.getByTestId('app-control-readiness').getAttribute('data-state').catch(() => null) === 'not_applied',
      `${L}: the card shows what the API read: nothing set, not applied`, JSON.stringify(api?.state?.managedBy));
    check(await card.getByTestId('app-control-event').count() === 2 && await card.getByTestId('app-control-allow-publisher').count() === 1 && await card.getByTestId('app-control-allow-hash').count() === 2,
      `${L}: two events; the signed one can become a publisher or hash rule, the unsigned one a hash rule`);
    const blocked = card.getByTestId('app-control-blocked');
    check(api?.apply?.offered === true && api.apply.possible === false && (await blocked.innerText().catch(() => '')).includes(api.apply.reason ?? '\u0000'),
      `${L}: apply is offered but not possible here, with the server's own reason`, JSON.stringify(api?.apply));
    check(await card.getByTestId('app-control-apply').count() === 0 && await card.getByTestId('app-control-enforce').count() === 0 && await card.getByTestId('app-control-review').count() === 0,
      `${L}: nothing is drawn that cannot work: no apply, review or enforce`);
    await axe('the device\'s Application control card');
    if (vp === 'phone') await noSideScroll(page, `${L} card`);
    await cleanCheck(page, `${L} card`);

    await go(page, `/endpoints/${r.unread.id}?tab=security`);
    await page.getByTestId('app-control-unread').waitFor({ timeout: 20_000 }).catch(() => {});
    check(/never assumed compliant/.test(await page.getByTestId('app-control-unread').innerText().catch(() => '')), `${L}: a device never read says unknown, never compliant`);
    await axe('an unread device\'s Application control card');

    await go(page, `/endpoints/${r.linux.id}?tab=security`);
    await settled(page);
    check(await page.getByTestId('app-control').count() === 0, `${L}: a Linux device has no card`);
    check(writes.length === 0, `${L}: looking writes nothing`, writes.join(', '));
  } finally {
    await ctx.close();
  }
}

/**
 * 0.255.1 (pm.user-deferral-browser-test): notices to the person at the
 * device and their deferrals (0.253, §254), in a business of its own so no
 * other section's counts move. One device with three notices from one
 * policy (deferred once, forced at the deadline after two deferrals, and not
 * notified), and one device no policy has notified. The policy's setting is
 * put back to the seeded one at the start of each combination.
 */
// Postgres keeps a jsonb object's keys in its own order.
const canon = (o) => JSON.stringify(o && typeof o === 'object' ? Object.fromEntries(Object.entries(o).sort(([x], [y]) => x.localeCompare(y))) : o);
const UN_SETTING = { install: true, restart: true, maxDeferrals: 2, deferralMinutes: 240, deadlineHours: 48, whenNotNotified: 'proceed' };
async function seedUserNotices(f) {
  const pp = apiRequire(path.join(API_DIR, 'dist/actions/patch-policy.js'));
  const N = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `UN ${sfx} Notices` } });
  created.businesses.push(N.id);
  const mk = (tag) => prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: N.id, name: `UN-${sfx}-${tag}`, hostname: `un-${tag.toLowerCase()}-${sfx}`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: '0.253.0', ipAddress: '10.20.0.8',
  } });
  const told = await mk('TOLD'), quiet = await mk('QUIET');
  const now = Date.now();
  const window = { days: ['sat'], start: '22:00', end: '23:59', timezone: 'UTC' };
  const doc = {
    schema: pp.POLICY_SCHEMA, policyId: randomBytes(16).toString('hex'), name: `UN ${sfx} weekly, the person is asked first`, businessId: N.id, businessName: N.name,
    rings: [[{ endpointId: told.id, hostname: told.hostname, rustdeskId: '123456780', deviceSecretSha256: 'c'.repeat(64) }], [{ endpointId: quiet.id, hostname: quiet.hostname, rustdeskId: '123456781', deviceSecretSha256: 'd'.repeat(64) }]],
    staging: 'canary', allow: { classifications: ['0fa1201d-4330-4fa8-8ae9-b877473b6441'] }, soakHours: 0, failureThreshold: 0, window, reboot: 'never',
    createdAt: new Date(now).toISOString(), expiry: 'never', createdBy: { userId: f.admin.id, name: 'UI admin' }, reason: 'e2e: notices to the person at the device',
  };
  const parsed = pp.PolicyDoc.parse(doc);
  const policy = await prisma.patchPolicy.create({ data: {
    id: doc.policyId, tenantId: f.tenant.id, customerId: N.id, name: doc.name, document: parsed, digest: pp.policyDigest(parsed),
    status: 'ACTIVE', approvalUrl: `https://approve.example.com/p/${doc.policyId}`, expiresAt: null, createdById: f.admin.id, userNotice: UN_SETTING,
  } });
  const h = (x) => new Date(now + x * 3600_000);
  // 0.301 (pm.user-deferral-closed-notice-limit): each notice carries the rule it was issued under, as UserNoticeService.gate writes it.
  const base = { endpointId: told.id, customerId: N.id, tenantId: f.tenant.id, policyId: policy.id, issuedMaxDeferrals: UN_SETTING.maxDeferrals, issuedDeadlineHours: UN_SETTING.deadlineHours, issuedWhenNotNotified: UN_SETTING.whenNotNotified };
  // Deferred once by alice, until three hours from now (one of two left).
  const deferred = await prisma.patchUserNotice.create({ data: { ...base, kind: 'install', issuedAt: h(-2), roundStartedAt: h(3), deadlineAt: h(46), deferrals: 1, deferredUntil: h(3) } });
  await prisma.patchUserDeferral.create({ data: { noticeId: deferred.id, endpointId: told.id, customerId: N.id, number: 1, localUser: 'UNOTICE\\alice', at: h(-1), until: h(3) } });
  // A restart deferred twice by bob, then forced at the deadline.
  const forced = await prisma.patchUserNotice.create({ data: { ...base, kind: 'restart', issuedAt: h(-50), roundStartedAt: h(-6), deadlineAt: h(-2), deferrals: 2, deferredUntil: h(-6), resolvedAt: h(-1.9), resolution: 'deadline' } });
  await prisma.patchUserDeferral.create({ data: { noticeId: forced.id, endpointId: told.id, customerId: N.id, number: 1, localUser: 'UNOTICE\\bob', at: h(-49), until: h(-45) } });
  await prisma.patchUserDeferral.create({ data: { noticeId: forced.id, endpointId: told.id, customerId: N.id, number: 2, localUser: 'UNOTICE\\bob', at: h(-10), until: h(-6) } });
  // The next restart: no tray showed it, so it is recorded "not notified" and still open.
  const reason = 'Not notified: no tray in a signed-in session showed the notice within 15 minutes (no one signed in, or the tray is not running).';
  const notNotified = await prisma.patchUserNotice.create({ data: { ...base, kind: 'restart', issuedAt: h(-1), roundStartedAt: h(-1), deadlineAt: h(47), notNotifiedAt: h(-0.7), notNotifiedReason: reason } });
  return { business: N, told, quiet, policy, notices: { deferred, forced, notNotified }, reason };
}

async function userNoticesUi(browser, f, vp, theme, label) {
  const u = f.un;
  const ud = apiRequire(path.join(API_DIR, 'dist/patching/user-deferral.js'));
  await prisma.patchPolicy.update({ where: { id: u.policy.id }, data: { userNotice: UN_SETTING } });
  const ctx = await newContext(browser, vp, theme);
  const L = `${label} notices`;
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, notices and deferrals)`, theme);
    const puts = [];
    page.on('request', (q) => { if (q.method() === 'PUT' && /\/api\/v1\/patching\/policies\/[^/]+\/user-notice$/.test(q.url())) { let b = null; try { b = q.postDataJSON(); } catch { b = '(unreadable)'; } puts.push(b); } });
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((x) => [{ id: `scan failed: ${x.message}`, nodes: 0, sample: '' }]);
      const all = found.length ? await page.evaluate(async (tags) => (await window.axe.run(document, { runOnly: { type: 'tag', values: tags }, resultTypes: ['violations'] })).violations.flatMap((v) => v.nodes.map((n) => `${v.id}: ${n.target.join(' ')}`)), ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).catch(() => []) : [];
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, all.join(' | ') || found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    const text = async (loc) => (await loc.innerText().catch(() => '')).replace(/\s+/g, ' ').trim();

    // ── The policy form's fields ─────────────────────────────────────────────
    await go(page, '/patching');
    await page.locator('main select').first().selectOption(u.business.id);
    await settled(page);
    await page.getByRole('button', { name: 'New policy' }).click();
    const ed = page.locator('[data-testid="pol-user-notice"]');
    await ed.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await ed.isVisible() && !(await page.getByTestId('pol-notice-install').isChecked()) && !(await page.getByTestId('pol-notice-restart').isChecked()) && !(await page.getByTestId('pol-max-deferrals').isVisible()),
      `${L}: a new policy notifies no one: both boxes unticked, no deferral fields`);
    check(/^Off: no notice and no deferral/.test(await text(page.getByTestId('pol-notice-explained'))), `${L}: and says so in words`, await text(page.getByTestId('pol-notice-explained')));
    await page.getByLabel('Before installing updates').check();
    await page.getByTestId('pol-max-deferrals').waitFor({ timeout: 5_000 }).catch(() => {});
    const fields = {
      max: await page.getByLabel('Times the person may put it off').inputValue().catch(() => null),
      len: await page.getByLabel('Each time, for').inputValue().catch(() => null),
      deadline: await page.getByLabel('Deadline, hours after the first notice (1 to 336)').inputValue().catch(() => null),
      nn: await page.getByLabel('If no one could be notified').inputValue().catch(() => null),
    };
    check(fields.max === '2' && fields.len === '240' && fields.deadline === '48' && fields.nn === 'proceed',
      `${L}: ticking "Before installing updates" shows four labelled fields with their defaults (2 deferrals of 4 hours, 48-hour deadline, go ahead)`, JSON.stringify(fields));
    const bounds = { max: [await page.getByTestId('pol-max-deferrals').getAttribute('min'), await page.getByTestId('pol-max-deferrals').getAttribute('max')], dl: [await page.getByTestId('pol-deadline').getAttribute('min'), await page.getByTestId('pol-deadline').getAttribute('max')] };
    const lengths = await page.getByTestId('pol-deferral-length').locator('option').evaluateAll((os) => os.map((o) => Number(o.value)));
    check(JSON.stringify(bounds) === JSON.stringify({ max: ['0', String(ud.MAX_DEFERRALS)], dl: [String(ud.MIN_DEADLINE_HOURS), String(ud.MAX_DEADLINE_HOURS)] }) && lengths[0] === ud.MIN_DEFERRAL_MINUTES && lengths[lengths.length - 1] === ud.MAX_DEFERRAL_MINUTES,
      `${L}: the fields carry the API's bounds (0-${ud.MAX_DEFERRALS} deferrals, ${ud.MIN_DEFERRAL_MINUTES} minutes to ${ud.MAX_DEFERRAL_MINUTES / 1440} days, 1-${ud.MAX_DEADLINE_HOURS} hours)`, JSON.stringify({ bounds, lengths }));
    check(/never as notified/.test(await text(page.getByTestId('pol-notice-explained'))) && /has not run on a real Windows device/.test(await text(page.getByTestId('pol-notice-explained'))),
      `${L}: on, it says a device no tray told is "not notified", never notified, and that it has not run on real Windows`);
    await page.getByLabel('If no one could be notified').selectOption('hold_until_deadline');
    await axe('the policy form with the notice fields open');
    if (vp === 'phone') await noSideScroll(page, `${L} policy form`);
    await shot(page, `${label}-policy-form-notices`);
    await page.getByRole('button', { name: 'Cancel' }).first().click();
    await cleanCheck(page, `${L} policy form`);

    // ── The policy page's card: the setting in words, its notices, Change ────
    await go(page, `/patching/policies/${u.policy.id}`);
    const card = page.getByTestId('policy-user-notice');
    await card.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await text(card.getByTestId('policy-user-notice-words')) === ud.settingsInWords(UN_SETTING), `${L}: the policy page says the setting in the server's words`, await text(card.getByTestId('policy-user-notice-words')));
    const rows = await card.getByTestId('user-notice-row').evaluateAll((els) => els.map((el) => ({ badge: el.querySelector('[data-tone]')?.textContent?.trim() ?? el.firstElementChild?.firstElementChild?.textContent?.trim(), text: el.textContent.replace(/\s+/g, ' ') })));
    const has = (re) => rows.some((r) => re.test(r.text));
    check(rows.length === 3 && has(/Deferred.*Install.*Deferred 1 of 2; 1 remain\. Deferred until/) && has(/Forced at deadline.*Restart.*Deferred 2 of 2; none remain \(closed\)\. Went ahead at the deadline/) && has(/Not notified.*Restart.*Deferred 0 of 2; 2 remain/),
      `${L}: its three notices, each a badge with a word: Deferred (1 of 2, until), Forced at deadline (2 of 2), Not notified`, JSON.stringify(rows.map((r) => r.text.slice(0, 160))));
    check(rows.every((r) => r.text.includes(u.told.hostname)) && has(/Deferral 1 by UNOTICE\\alice/) && has(/Deferral 2 by UNOTICE\\bob/) && rows.some((r) => r.text.includes(u.reason)),
      `${L}: each names the device, who deferred and when, and the not-notified reason`);
    await axe('the policy page with its notices');
    // Change: cancelled in the confirmation first, then saved through it and step-up.
    await card.getByTestId('policy-user-notice-edit').click();
    await card.getByTestId('pun-max-deferrals').waitFor({ timeout: 10_000 }).catch(() => {});
    check(await card.getByTestId('pun-notice-install').isChecked() && await card.getByTestId('pun-notice-restart').isChecked() && await card.getByLabel('Times the person may put it off').inputValue() === '2',
      `${L}: Change opens the fields with the policy's own setting`);
    await card.getByLabel('Times the person may put it off').fill('3');
    await card.getByLabel('If no one could be notified').selectOption('hold_until_deadline');
    await card.getByLabel('Deadline, hours after the first notice (1 to 336)').fill('400');
    check(await card.getByTestId('policy-user-notice-save').isDisabled(), `${L}: a deadline past 336 hours cannot be saved`);
    await card.getByLabel('Deadline, hours after the first notice (1 to 336)').fill('72');
    await axe('the policy page with the notice fields open');
    const ask = page.getByRole('dialog').filter({ hasText: 'Notify and allow deferral?' });
    await card.getByTestId('policy-user-notice-save').click();
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    check(/up to 3 time\(s\), never past 72 hours after the first notice/.test(await text(ask)), `${L}: Save asks first, in the console's dialog, saying what it allows`, await text(ask));
    await axe('the notice confirmation');
    await ask.getByRole('button', { name: 'Cancel', exact: true }).click();
    await ask.waitFor({ state: 'detached', timeout: 5_000 }).catch(() => {});
    await sleep(300);
    check(puts.length === 0 && canon((await prisma.patchPolicy.findUnique({ where: { id: u.policy.id } }))?.userNotice) === canon(UN_SETTING), `${L}: cancelled, nothing is sent and the setting is unchanged`);
    await forgetStepUp(page);
    await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
    await card.getByTestId('policy-user-notice-save').click();
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    await ask.getByRole('button', { name: 'Save', exact: true }).click();
    await confirmStepUp(page, L, 'saving the notice setting');
    const want = { ...UN_SETTING, maxDeferrals: 3, deadlineHours: 72, whenNotNotified: 'hold_until_deadline' };
    await page.waitForFunction((w) => document.querySelector('[data-testid="policy-user-notice-words"]')?.textContent?.trim() === w, ud.settingsInWords(want), { timeout: 15_000 }).catch(() => {});
    const row = await prisma.patchPolicy.findUnique({ where: { id: u.policy.id } });
    check(canon(row?.userNotice) === canon(want) && canon(puts[puts.length - 1]?.userNotice) === canon(want),
      `${L}: confirmed and past step-up, the setting sent is the one chosen and the policy holds it`, JSON.stringify({ row: row?.userNotice, sent: puts }));
    check(await text(card.getByTestId('policy-user-notice-words')) === ud.settingsInWords(want) && !(await card.getByTestId('pun-max-deferrals').isVisible().catch(() => false)),
      `${L}: the card closes its fields and says the new setting in words`, await text(card.getByTestId('policy-user-notice-words')));
    const audit = await prisma.activityLog.findFirst({ where: { action: 'PATCH_USER_NOTICE_SETTINGS_CHANGED', resourceId: u.policy.id, actorId: f.admin.id }, orderBy: { createdAt: 'desc' } });
    check(canon(audit?.metadata?.before) === canon(UN_SETTING) && canon(audit?.metadata?.after) === canon(want), `${L}: audited with the setting before and after`, JSON.stringify(audit?.metadata));
    if (vp === 'phone') await noSideScroll(page, `${L} policy page`);
    await shot(page, `${label}-policy-notices`);
    await cleanCheck(page, `${L} policy page`, stepUp403);

    // ── The device page: Notices and deferrals ──────────────────────────────
    await go(page, `/endpoints/${u.told.id}?tab=patches`);
    const dev = page.getByTestId('device-user-notices');
    await dev.waitFor({ timeout: 20_000 }).catch(() => {});
    const drows = await dev.getByTestId('user-notice-row').allInnerTexts().catch(() => []);
    const dtext = drows.join(' | ').replace(/\s+/g, ' ');
    check(await dev.isVisible() && /Notices and deferrals/.test(await text(dev)) && drows.length === 3, `${L}: the device's Patches tab has "Notices and deferrals" with its three notices`, dtext.slice(0, 400));
    // The setting was changed to 3 deferrals above: every open notice is read against the policy's setting now; 0.301
    // (pm.user-deferral-closed-notice-limit): the closed one keeps the limit it was issued under (2), and says so.
    check(/Deferred 1 of 3; 2 remain/.test(dtext) && /Deferred 2 of 2; none remain \(closed\)\. Went ahead at the deadline[^|]*The limit is the one it was issued under\./.test(dtext) && /Deferral 1 by UNOTICE\\alice/.test(dtext) && /Deferral 2 by UNOTICE\\bob/.test(dtext) && /Forced at deadline/.test(dtext) && /Not notified/.test(dtext) && dtext.includes(u.reason) && dtext.includes(u.policy.name),
      `${L}: who deferred, when and until when, how many remain under the setting as changed (a closed notice: under the limit it was issued under), how each ended, and the policy`, dtext.slice(0, 600));
    const tones = await dev.locator('[data-testid="user-notice-row"] [data-tone]').evaluateAll((els) => els.map((el) => el.getAttribute('data-tone')));
    check(tones.length === 3 && tones.every(Boolean), `${L}: each state is a StatusBadge`, JSON.stringify(tones));
    await axe('the device\'s Notices and deferrals');
    if (vp === 'phone') await noSideScroll(page, `${L} device page`);
    await shot(page, `${label}-device-notices`);
    await go(page, `/endpoints/${u.quiet.id}?tab=patches`);
    await sleep(800);
    check(!(await page.getByTestId('device-user-notices').isVisible().catch(() => false)), `${L}: a device no policy has notified draws no card`);
    await cleanCheck(page, `${L} device page`);
  } finally { await ctx.close(); }
}

/**
 * 0.258 (§260): the Linux update inventory, pending Linux approvals and the
 * rule editor, in a customer of its own. Seeded once; the approvals and rules
 * are put back at the start of each combination, so every combination sees
 * the same state.
 */
/**
 * 0.264 (§267): third-party application patching. One customer (TP) with
 * third-party patching on (Firefox manual, Chrome excluded, a weekly
 * window), a Windows device with Firefox 128.0 and Chrome 131.0.1, and one
 * whose inventory is 20 days old. The winget index rows (Firefox 130.0,
 * Chrome 131.0.1) are put in and taken out by each combination. This stack
 * has no approval signer, so no Update button may be drawn: the device card
 * must say why in words instead.
 */
async function seedThirdParty(f) {
  const T = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `TP ${sfx} Apps` } });
  created.businesses.push(T.id);
  const mk = async (tag, software, at) => {
    const e = await prisma.endpoint.create({ data: {
      tenantId: f.tenant.id, customerId: T.id, name: `TP-${sfx}-${tag}`, hostname: `tp-${tag.toLowerCase()}-${sfx}`, platform: 'Windows', osVersion: 'Windows 11 Pro',
      status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', ipAddress: '10.40.0.8', agentVersion: '0.264.0',
    } });
    await prisma.endpointInventory.create({ data: { endpointId: e.id, collectedAt: at, osArch: '64-bit', software, softwareCount: software.length } });
    return e;
  };
  const sw = (name, version, key) => ({ name, version, publisher: null, key, view: '64' });
  const win = await mk('WIN', [sw('Mozilla Firefox (x64 en-US)', '128.0', 'Mozilla Firefox 128.0 (x64 en-US)'), sw('Google Chrome', '131.0.1', 'Google Chrome')], new Date());
  const stale = await mk('STALE', [sw('Mozilla Firefox (x64 en-US)', '128.0', 'Mozilla Firefox 128.0 (x64 en-US)')], new Date(Date.now() - 20 * 86_400_000));
  await prisma.thirdPartyPatchSetting.create({ data: {
    customerId: T.id, tenantId: f.tenant.id, enabled: true, defaultMode: 'manual', apps: { 'google-chrome': { mode: 'excluded' } }, ringDays: 0,
    window: { days: ['sat'], start: '22:00', end: '04:00', timezone: 'UTC' }, updatedById: f.admin.id,
  } });
  return { business: T, win, stale };
}

async function thirdPartyUi(browser, f, vp, theme, label) {
  const x = f.tp;
  const L = `${label} third-party`;
  const rows = [{ packageId: 'Mozilla.Firefox', name: 'Mozilla Firefox', publisher: 'mozilla', moniker: 'firefox', latestVersion: '130.0' },
    { packageId: 'Google.Chrome', name: 'Google Chrome', publisher: 'google', moniker: 'chrome', latestVersion: '131.0.1' }];
  const had = new Set((await prisma.wingetPackage.findMany({ where: { packageId: { in: rows.map((r) => r.packageId) } }, select: { packageId: true } })).map((r) => r.packageId));
  const seeded = rows.filter((r) => !had.has(r.packageId));
  await prisma.wingetPackage.createMany({ data: seeded });
  const stateBefore = await prisma.wingetIndexState.findUnique({ where: { id: 1 } });
  await prisma.wingetIndexState.upsert({ where: { id: 1 }, create: { id: 1, refreshedAt: new Date(), packages: 2 }, update: { refreshedAt: new Date() } });
  const ctx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, third-party updates)`, theme);
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    const text = async (loc) => (await loc.innerText().catch(() => '')).replace(/\s+/g, ' ').trim();

    await go(page, `/endpoints/${x.win.id}?tab=patches`);
    const card = page.getByTestId('third-party-device');
    await card.waitFor({ timeout: 20_000 }).catch(() => {});
    const ff = card.locator('[data-testid="tp-device-app"][data-app="mozilla-firefox"]');
    const ch = card.locator('[data-testid="tp-device-app"][data-app="google-chrome"]');
    const ft = await text(ff), ct = await text(ch);
    check(await ff.getAttribute('data-state') === 'update_available' && /128\.0/.test(ft) && /130\.0/.test(ft) && /Update available/.test(ft), `${L}: Firefox 128.0 against 130.0 is "Update available", in words`, ft.slice(0, 300));
    check(await ch.getAttribute('data-state') === 'current' && /Current/.test(ct) && /Excluded/.test(ct), `${L}: Chrome is current, and its rule says excluded`, ct.slice(0, 300));
    const buttons = (await card.getByRole('button').allInnerTexts()).map((b) => b.trim());
    check(!buttons.includes('Update') && !buttons.includes('Update in the window'), `${L}: with no approval signer on this server, no Update button is drawn`, JSON.stringify(buttons));
    const why = await text(ff.getByTestId('tp-why-not'));
    check(why.length > 20 && !/undefined|null/.test(why), `${L}: the row says why it cannot be updated, in words`, why);
    const counts = await text(card.getByTestId('tp-device-counts'));
    check(/1 update available/.test(counts) && /1 current/.test(counts) && /0 unknown/.test(counts), `${L}: the counts keep unknown apart`, counts);
    await axe('the device\'s third-party applications');
    await shot(page, `${label}-third-party-device`);
    await cleanCheck(page, `${L} device`);

    await go(page, `/endpoints/${x.stale.id}?tab=patches`);
    const sc = page.getByTestId('third-party-device');
    await sc.waitFor({ timeout: 20_000 }).catch(() => {});
    const sf = sc.locator('[data-testid="tp-device-app"][data-app="mozilla-firefox"]');
    const st = await text(sf);
    check(await sf.getAttribute('data-state') === 'unknown' && /Unknown/.test(st) && /more than 14 days old/.test(st), `${L}: a 20-day-old inventory is Unknown, and says why`, st.slice(0, 300));
    check(/0 current/.test(await text(sc.getByTestId('tp-device-counts'))), `${L}: unknown is never counted current`);
    await axe('an unknown device\'s third-party applications');

    await go(page, '/patching/third-party');
    await page.locator('#tp-customer-pick').selectOption(x.business.id).catch(() => {});
    await settled(page);
    const cust = page.getByTestId('tp-customer');
    await cust.waitFor({ timeout: 20_000 }).catch(() => {});
    const state = await text(cust.getByTestId('tp-setting-state'));
    check(/^On\./.test(state) && /Maintenance window/.test(state), `${L}: Patching → Third-party updates says the customer is on, with its window`, state);
    const totals = await text(cust.getByTestId('tp-totals'));
    check(/1 update available/.test(totals) && /1 current/.test(totals) && /1 unknown/.test(totals), `${L}: the customer's totals keep unknown apart`, totals);
    const app = cust.locator('[data-testid="tp-app"][data-app="mozilla-firefox"]');
    await app.getByRole('button', { name: 'Devices' }).click().catch(() => {});
    const devs = cust.getByTestId('tp-app-devices');
    await devs.waitFor({ timeout: 10_000 }).catch(() => {});
    const dt = await text(devs);
    check(/tp-win-/.test(dt) && /tp-stale-/.test(dt) && /Update available/.test(dt) && /Unknown/.test(dt), `${L}: Firefox's devices list each one's state`, dt.slice(0, 400));
    check(!(await devs.getByTestId('tp-update-selected').isVisible().catch(() => false)) && (await text(devs.getByTestId('tp-device-problem').first())).length > 20, `${L}: no device here can take a plan, so Update selected is not drawn and the device says why`, await text(devs));
    if (vp === 'phone') await noSideScroll(page, `${L} page before the editor`);
    await axe('the customer\'s third-party updates');
    await cust.getByTestId('tp-edit').click().catch(() => {});
    const form = cust.getByTestId('tp-settings-form');
    await form.waitFor({ timeout: 10_000 }).catch(() => {});
    check(await form.isVisible().catch(() => false) && await form.getByTestId('tp-enabled').isChecked().catch(() => false) && (await form.getByTestId('tp-rule-google-chrome').inputValue().catch(() => '')) === 'excluded',
      `${L}: Change opens the setting as stored (on, Chrome excluded)`);
    check(await form.getByTestId('tp-save').isDisabled().catch(() => false), `${L}: Save needs a reason`);
    await axe('the third-party setting editor');
    if (vp === 'phone') await noSideScroll(page, `${L} page`);
    await shot(page, `${label}-third-party-customer`);
    await cleanCheck(page, `${L} page`);
  } finally {
    await ctx.close();
    if (seeded.length) await prisma.wingetPackage.deleteMany({ where: { packageId: { in: seeded.map((r) => r.packageId) } } });
    if (stateBefore) await prisma.wingetIndexState.update({ where: { id: 1 }, data: { refreshedAt: stateBefore.refreshedAt, packages: stateBefore.packages } });
    else await prisma.wingetIndexState.deleteMany({ where: { id: 1 } });
  }
}

async function seedLinuxUpdates(f) {
  const L = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `LX ${sfx} Linux` } });
  created.businesses.push(L.id);
  const mk = (tag) => prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: L.id, name: `LX-${sfx}-${tag}`, hostname: `lx-${tag.toLowerCase()}-${sfx}`, platform: 'Linux', osVersion: 'Ubuntu 22.04.4 LTS',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'SERVER', ipAddress: '10.30.0.8',
  } });
  const web = await mk('WEB'), old = await mk('OLD');
  const now = new Date();
  await prisma.linuxUpdateInventory.create({ data: {
    endpointId: web.id, tenantId: f.tenant.id, customerId: L.id, source: 'worker_signed', scannedAt: now, receivedAt: now,
    statementSha256: 'a'.repeat(64), resultKey: Buffer.alloc(32, 7).toString('base64'), keyIdentity: 'b'.repeat(64), keyPinnedAt: now,
    os: { id: 'ubuntu', pretty: 'Ubuntu 22.04.4 LTS' }, arch: 'amd64', kernelRunning: '5.15.0-105-generic', kernelNewest: '5.15.0-105-generic',
    pmKind: 'apt', pmVersion: '2.4.12', pmCaps: { security: 'full' }, securityCoverage: 'partial', refreshAt: now, refreshOk: true,
    holds: [{ name: 'nginx', kind: 'apt-mark' }], rebootRequired: null, restartServices: Prisma.DbNull, autoUpdaters: [{ name: 'unattended-upgrades', enabled: true, active: null }],
    errors: [], scanOk: true, updateCount: 5,
  } });
  const row = (o) => ({ endpointId: web.id, customerId: L.id, arch: 'amd64', origin: 'Ubuntu', source: 'worker_signed', firstSeenAt: now, lastSeenAt: now, advisories: [], cves: [], ...o });
  await prisma.linuxPackageUpdate.createMany({ data: [
    row({ name: 'openssl', installed: '3.0.2-0ubuntu1.15', candidate: '3.0.2-0ubuntu1.18', repo: 'jammy-security', sizeBytes: 1_234_567n, security: true, severity: 'important', cves: ['CVE-2024-0727'], advisories: [{ id: 'USN-6622-1', url: 'https://ubuntu.com/security/notices/USN-6622-1' }] }),
    row({ name: 'curl', installed: '7.81.0-1ubuntu1.15', candidate: '7.81.0-1ubuntu1.16', repo: 'jammy-security', sizeBytes: 200_000n, security: true, severity: 'moderate' }),
    row({ name: 'linux-image-generic', installed: '5.15.0.105.105', candidate: '5.15.0.107.107', repo: 'jammy-security', security: true, severity: 'critical', kernel: true }),
    row({ name: 'nginx', installed: '1.18.0-6ubuntu14.4', candidate: '1.18.0-6ubuntu14.5', repo: 'jammy-updates', security: false, severity: 'none', held: true }),
    row({ name: 'libfoo', installed: '1.0-1', candidate: '1.0-2', repo: 'ppa:example/foo', origin: null, security: null, severity: null }),
  ] });
  await prisma.linuxUpdateInventory.create({ data: {
    endpointId: old.id, tenantId: f.tenant.id, customerId: L.id, source: 'readonly_agent', scannedAt: now, receivedAt: now, rebootRequired: true, scanOk: true, updateCount: 1,
  } });
  await prisma.linuxPackageUpdate.create({ data: { endpointId: old.id, customerId: L.id, name: 'zsh', arch: 'unknown', installed: '5.8-6', candidate: '5.8.1-1', repo: 'unknown', source: 'readonly_agent', firstSeenAt: now, lastSeenAt: now } });
  return { business: L, web, old };
}

async function linuxUpdatesUi(browser, f, vp, theme, label) {
  const x = f.lx;
  // The same state in every combination: no rules, and curl requested by someone else.
  await prisma.linuxPackageApproval.deleteMany({ where: { customerId: x.business.id } });
  await prisma.linuxApprovalRuleSet.deleteMany({ where: { customerId: x.business.id } });
  await prisma.linuxPackageApproval.create({ data: { tenantId: f.tenant.id, customerId: x.business.id, endpointId: x.web.id, name: 'curl', arch: 'amd64', version: '7.81.0-1ubuntu1.16', repo: 'jammy-security', kind: 'package', status: 'requested', requestedById: f.owner.id, requestedAt: new Date(), requestReason: 'monthly maintenance' } });
  const ctx = await newContext(browser, vp, theme);
  const L = `${label} linux`;
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, Linux updates)`, theme);
    const decisions = [];
    page.on('request', (q) => { if (q.method() === 'POST' && /\/api\/v1\/linux-updates\/decisions$/.test(q.url())) { let b = null; try { b = q.postDataJSON(); } catch { b = '(unreadable)'; } decisions.push(b); } });
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    const text = async (loc) => (await loc.innerText().catch(() => '')).replace(/\s+/g, ' ').trim();

    // ── The device's Patches tab ─────────────────────────────────────────────
    await go(page, `/endpoints/${x.web.id}?tab=patches`);
    const card = page.getByTestId('linux-updates');
    await card.waitFor({ timeout: 20_000 }).catch(() => {});
    const t = await text(card);
    check(await card.isVisible() && /Linux updates/.test(t) && /Signed by the management worker/.test(t), `${L}: the device's Patches tab shows the Linux update inventory and its source`, t.slice(0, 300));
    check(/Unknown: not compliant/.test(t) && /Whether this device needs a restart is not known/.test(t) && /Restart required: Not known/.test(t) && /Services to restart: Not known/.test(t),
      `${L}: an unknown restart and unknown service restarts are said in words, and the device is not compliant`, t.slice(0, 600));
    check(/3\.0\.2-0ubuntu1\.15 → 3\.0\.2-0ubuntu1\.18/.test(t) && /1\.2 MB/.test(t) && /jammy-security/.test(t) && /Security, important/.test(t) && /CVE-2024-0727 \(possible\)/.test(t) && /USN-6622-1/.test(t),
      `${L}: installed and available version, size, repository, severity, a CVE as a possible match and the advisory`);
    check(/Security not known/.test(t) && /size not known/.test(t), `${L}: unknown security and size are said in words`);
    const badges = await card.locator('[data-tone]').allInnerTexts();
    check(['Kernel', 'Held'].every((b) => badges.includes(b)) && badges.includes('Pending approval') && badges.includes('Needs approval') && badges.includes('Held on the device'),
      `${L}: kernel and held badges, and each decision a StatusBadge with a word`, JSON.stringify(badges));
    const buttons = await card.getByRole('button').allInnerTexts();
    check(!buttons.some((b) => /install|download|scan|refresh|reboot|restart/i.test(b)), `${L}: no install, download, scan, refresh or restart button is drawn`, JSON.stringify(buttons));
    check(buttons.includes('Approve') && buttons.includes('Deny') && buttons.includes('Request approval'), `${L}: request and decision controls for the selected updates`, JSON.stringify(buttons));
    check(!(await card.getByRole('checkbox', { name: 'Select nginx' }).isVisible().catch(() => false)), `${L}: a package held on the device cannot be selected`);
    await axe('the Linux update inventory');
    // Approve the requested curl, cancelled first: nothing is sent.
    await card.getByRole('checkbox', { name: 'Select curl' }).check();
    await card.getByRole('button', { name: 'Approve', exact: true }).click();
    const ask = page.getByRole('dialog');
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    check(/Approve: 1 update\(s\)\?/.test(await text(ask)) && /exact version/.test(await text(ask)), `${L}: approving asks in the console's dialog, with a reason, and says it binds the version`, await text(ask));
    await axe('the approval dialog');
    await ask.getByRole('button', { name: 'Cancel', exact: true }).click();
    await ask.waitFor({ state: 'detached', timeout: 5_000 }).catch(() => {});
    check(decisions.length === 0, `${L}: cancelled, nothing is sent`);
    // Mixing a kernel update with another cannot be approved together.
    await card.getByRole('checkbox', { name: 'Select linux-image-generic' }).check();
    check(await card.getByRole('button', { name: 'Approve', exact: true }).isDisabled() && /Kernel updates are approved on their own/.test(await text(card)), `${L}: a kernel update selected with another cannot be approved together`);
    await card.getByRole('checkbox', { name: 'Select linux-image-generic' }).uncheck();
    if (vp === 'desktop' && theme === 'light') {
      await card.getByRole('button', { name: 'Approve', exact: true }).click();
      await ask.waitFor({ timeout: 10_000 }).catch(() => {});
      await ask.getByLabel('Reason').fill('tested in staging');
      await ask.getByRole('button', { name: 'Approve', exact: true }).click();
      await page.waitForFunction(() => /Approved by a person/.test(document.querySelector('[data-testid="linux-updates"]')?.textContent ?? ''), null, { timeout: 15_000 }).catch(() => {});
      const rec = await prisma.linuxPackageApproval.findFirst({ where: { endpointId: x.web.id, name: 'curl', status: 'approved' } });
      check(rec?.decidedById === f.admin.id && rec.version === '7.81.0-1ubuntu1.16' && decisions[0]?.items?.[0]?.version === '7.81.0-1ubuntu1.16' && decisions[0]?.reason === 'tested in staging',
        `${L}: confirmed with a reason, the exact version is approved by someone other than the requester`, JSON.stringify(decisions));
    }
    if (vp === 'phone') await noSideScroll(page, `${L} device page`);
    await shot(page, `${label}-linux-updates`);
    await cleanCheck(page, `${L} device page`);

    // ── A read-only device ───────────────────────────────────────────────────
    await go(page, `/endpoints/${x.old.id}?tab=patches`);
    const oc = page.getByTestId('linux-updates');
    await oc.waitFor({ timeout: 20_000 }).catch(() => {});
    const ot = await text(oc);
    check(/Read-only agent: security not known/.test(ot) && /Not managed/.test(ot) && /Security not known/.test(ot) && (await oc.getByRole('checkbox').count()) === 0,
      `${L}: a read-only device: the source said, security not known, rows not managed and not selectable`, ot.slice(0, 400));
    await axe('a read-only device\'s Linux updates');
    await cleanCheck(page, `${L} read-only device`);

    // ── Patching → Linux patching: pending approvals and the rules ──────────
    await go(page, '/patching/linux');
    await page.locator('#linux-customer').selectOption(x.business.id);
    await settled(page);
    const pend = page.getByTestId('linux-pending');
    await pend.waitFor({ timeout: 20_000 }).catch(() => {});
    const pt = await text(pend);
    check(/linux-image-generic/.test(pt) && /libfoo/.test(pt) && !/nginx/.test(pt) && !/zsh/.test(pt), `${L}: pending approvals list what waits for a person, never held or read-only rows`, pt.slice(0, 500));
    if (!(vp === 'desktop' && theme === 'light')) check(/Requested by .*monthly maintenance/.test(pt), `${L}: a request names who made it and why`, pt.slice(0, 500));
    await axe('pending Linux approvals');
    const rules = page.getByTestId('linux-rules');
    check(/No rules are set: a person approves every Linux update/.test(await text(rules)), `${L}: no rules is said in words (templates are not defaults)`);
    await rules.getByLabel('Start from').selectOption('balanced');
    await rules.getByTestId('linux-rules-edit').click();
    const form = rules.getByTestId('linux-rules-form');
    await form.waitFor({ timeout: 10_000 }).catch(() => {});
    check(await form.getByLabel('Critical security updates').inputValue() === '24' && await form.getByLabel('Other security updates').inputValue() === '72' && await form.getByLabel('Ordinary updates').inputValue() === '7',
      `${L}: the template loads into labelled fields: 24 hours, 72 hours, 7 days`);
    await axe('the rule editor');
    await form.getByRole('button', { name: 'Cancel', exact: true }).click();
    check(!(await prisma.linuxApprovalRuleSet.findUnique({ where: { customerId: x.business.id } })), `${L}: cancelled, no rules are saved`);
    if (vp === 'phone') await noSideScroll(page, `${L} Linux patching`);
    await shot(page, `${label}-linux-patching`);
    await cleanCheck(page, `${L} Linux patching`);
  } finally { await ctx.close(); }
}

/**
 * 0.259 (§261): the Linux management worker's package actions. Seeded once
 * on f.lx's devices: WEB has no worker (every control says why), WKR has a
 * worker that reports the four actions but no signed worker build is
 * published here, so every control again says why in words; and WEB carries
 * five transactions, each with its ActionJob: a preview awaiting nothing, an
 * install refused because the transaction changed, an install verified
 * against the package database, an install whose verification failed (with
 * its recovery procedure) and an install awaiting approval.
 */
async function seedLinuxPackages(f) {
  const x = f.lx;
  const wkr = await prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: x.business.id, name: `LX-${sfx}-WKR`, hostname: `lx-wkr-${sfx}`, platform: 'linux', osVersion: 'Debian 12',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'SERVER', ipAddress: '10.30.0.9',
    linuxWorkerSha256: 'c'.repeat(64), linuxWorkerArch: 'amd64', linuxWorkerSeenAt: new Date(),
    linuxWorkerActions: ['linux.health.check@1', 'linux.packages.scan@1', 'linux.packages.refresh@1', 'linux.packages.download@1', 'linux.packages.install@1'],
  } });
  const now = Date.now();
  const sha = (c) => c.repeat(64);
  const manifest = (s, downloadOnly = false) => ({
    schema: 'rem0te-linux-txn/1', endpointId: x.web.id, identity: 'b'.repeat(64), pm: 'apt', os: { id: 'ubuntu', versionId: '22.04' }, arch: 'amd64',
    repos: [{ id: 'jammy-security', origin: 'Ubuntu', signed: true }],
    ops: [
      { op: 'upgrade', name: 'curl', arch: 'amd64', from: '7.81.0-1ubuntu1.15', to: '7.81.0-1ubuntu1.16' },
      { op: 'install', name: 'libcurl-extra', arch: 'amd64', from: null, to: '7.81.0-1ubuntu1.16' },
    ],
    removals: [], kernel: false, downloadOnly, simulatedAt: new Date(now - 3_600_000).toISOString().replace(/\.\d{3}Z$/, 'Z'), manifestSha256: s,
  });
  const empty = { scan: null, refresh: null, manifest: null, manifestSha256: null, downloadBytes: null, changes: [], preflight: [], before: [], after: [], packages: [],
    verified: null, verifiedBy: null, rebootRequired: null, restartServices: null, recovery: null, bandwidth: null, lockWaitedSec: null };
  let n = 0;
  const txn = async (o) => {
    n++;
    const id = `uilx${sfx}${n}`.replace(/[^A-Za-z0-9]/g, '').slice(0, 30).padEnd(32, '0');
    await prisma.actionJob.create({ data: {
      id, tenantId: f.tenant.id, customerId: x.business.id, endpointId: x.web.id, actionId: `linux.packages.${o.kind === 'preview' || o.kind === 'verify' ? 'scan' : o.kind}`, actionVersion: 1, params: {},
      reason: o.requestReason, origin: 'technician', via: 'portal', requestedById: f.owner.id, status: o.jobStatus, risk: o.kind === 'install' ? 'high' : 'low', approvalsRequired: o.kind === 'install' ? 2 : 1, customerSignoff: false,
      notBefore: new Date(now - 3_600_000), notAfter: new Date(now + 3_600_000), plan: {}, digest: 'a'.repeat(64), approvalUrl: o.jobStatus === 'AWAITING_APPROVAL' ? 'https://signer.example.com/approve/ui' : '',
      ...(o.status !== 'requested' ? { outcome: o.status, resultAt: new Date(now - 600_000) } : {}),
      targets: { create: [{ endpointId: x.web.id, status: o.targetStatus, ...(o.status !== 'requested' ? { outcome: o.status, resultAt: new Date(now - 600_000) } : {}) }] },
    } });
    const t = await prisma.linuxPackageTxn.create({ data: {
      tenantId: f.tenant.id, customerId: x.business.id, endpointId: x.web.id, jobId: id, kind: o.kind, status: o.status, reason: o.reason ?? null, detail: o.detail ?? null,
      requestedById: f.owner.id, requestReason: o.requestReason, previewOfId: o.previewOfId ?? null, downloadOnly: false,
      manifestSha256: o.manifest?.manifestSha256 ?? null, manifest: o.manifest ?? Prisma.DbNull,
      packages: [{ name: 'curl', arch: 'amd64', version: '7.81.0-1ubuntu1.16' }], downloadBytes: o.manifest ? 400_000n : null, kernel: false,
      result: o.result ? { ...empty, kind: o.kind, ...o.result } : Prisma.DbNull, createdAt: new Date(now - (10 - n) * 60_000),
      ...(o.status !== 'requested' ? { completedAt: new Date(now - 600_000) } : {}),
    } });
    if (o.items) await prisma.linuxPackageTxnItem.createMany({ data: o.items.map((i) => ({ txnId: t.id, endpointId: x.web.id, customerId: x.business.id, ...i })) });
    return t;
  };
  const pv = await txn({ kind: 'preview', status: 'succeeded', jobStatus: 'SUCCEEDED', targetStatus: 'SUCCEEDED', requestReason: 'UI preview of curl', manifest: manifest(sha('d')),
    result: { manifest: manifest(sha('d')), manifestSha256: sha('d'), downloadBytes: 400_000 },
    items: [{ name: 'curl', arch: 'amd64', op: 'upgrade', fromVersion: '7.81.0-1ubuntu1.15', toVersion: '7.81.0-1ubuntu1.16', outcome: 'planned' }] });
  await txn({ kind: 'install', status: 'refused', jobStatus: 'REFUSED_BY_ENDPOINT', targetStatus: 'REFUSED_BY_ENDPOINT', reason: 'transaction_changed', detail: 'the re-simulation differs from the approved transaction', requestReason: 'UI install that changed',
    previewOfId: pv.id, manifest: manifest(sha('e')), result: { manifestSha256: sha('e'), changes: ['op changed: upgrade curl.amd64 7.81.0-1ubuntu1.15 -> 7.81.0-1ubuntu1.16 => upgrade curl.amd64 7.81.0-1ubuntu1.15 -> 7.81.0-1ubuntu1.17'] } });
  await txn({ kind: 'install', status: 'succeeded', jobStatus: 'SUCCEEDED', targetStatus: 'SUCCEEDED', requestReason: 'UI install verified', previewOfId: pv.id, manifest: manifest(sha('f')),
    result: { manifestSha256: sha('f'), verified: true, verifiedBy: 'package-db', rebootRequired: false, restartServices: ['nginx.service'],
      before: [{ name: 'curl', arch: 'amd64', version: '7.81.0-1ubuntu1.15' }], after: [{ name: 'curl', arch: 'amd64', version: '7.81.0-1ubuntu1.16' }],
      packages: [{ name: 'curl', arch: 'amd64', want: '7.81.0-1ubuntu1.16', installed: '7.81.0-1ubuntu1.16', ok: true }] },
    items: [{ name: 'curl', arch: 'amd64', op: 'upgrade', fromVersion: '7.81.0-1ubuntu1.15', toVersion: '7.81.0-1ubuntu1.16', outcome: 'installed', installedAfter: '7.81.0-1ubuntu1.16' }] });
  await txn({ kind: 'install', status: 'failed', jobStatus: 'FAILED', targetStatus: 'FAILED', reason: 'verification_failed', requestReason: 'UI install not verified', previewOfId: pv.id, manifest: manifest(sha('9')),
    result: { manifestSha256: sha('9'), verified: false, verifiedBy: 'package-db', recovery: { state: 'failed', procedure: 'docs/linux-updates.md#recovery-apt' },
      packages: [{ name: 'curl', arch: 'amd64', want: '7.81.0-1ubuntu1.16', installed: '7.81.0-1ubuntu1.15', ok: false }] } });
  await txn({ kind: 'install', status: 'requested', jobStatus: 'AWAITING_APPROVAL', targetStatus: 'PENDING', requestReason: 'UI install waiting', previewOfId: pv.id, manifest: manifest(sha('8')) });
  return { wkr };
}

async function linuxPackagesUi(browser, f, vp, theme, label) {
  const x = f.lx;
  const ctx = await newContext(browser, vp, theme);
  const L = `${label} linux packages`;
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, Linux package actions)`, theme);
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    const text = async (loc) => (await loc.innerText().catch(() => '')).replace(/\s+/g, ' ').trim();
    const actionWord = /^(Scan now|Refresh repositories|Preview updates|Install selected|Install all eligible|Download|Request installation)$/;

    for (const [dev, who] of [[x.web, 'a device with no worker'], [f.lxp.wkr, 'a device whose worker build is not the published one']]) {
      await go(page, `/endpoints/${dev.id}?tab=patches`);
      const card = page.getByTestId('linux-package-actions');
      await card.waitFor({ timeout: 20_000 }).catch(() => {});
      const t = await text(card);
      const buttons = await card.getByRole('button').allInnerTexts();
      check(await card.isVisible() && !buttons.some((b) => /^(Scan now|Refresh repositories|Install all eligible|Install selected)$/.test(b.trim())), `${L}: ${who}: no scan, refresh or install button is drawn`, JSON.stringify(buttons));
      const why = await card.getByTestId('linux-package-unavailable').innerText().catch(() => '');
      check(['Scan now:', 'Refresh repositories:', 'Preview updates:', 'Download:', 'Install:'].every((w) => why.includes(w)) && why.split('\n').every((l) => l.replace(/^[^:]*:/, '').trim().length > 10),
        `${L}: ${who}: each unavailable action says why in words`, why.slice(0, 600));
      check(!/%/.test(t), `${L}: ${who}: no percentage anywhere`, t.slice(0, 300));
      if (dev === x.web) {
        const rows = card.getByTestId('linux-txn');
        check(await rows.count() === 5, `${L}: the device's five package actions are listed`, String(await rows.count()));
        const statuses = await card.locator('[data-testid="linux-txn"] > div:first-child [data-tone]').allInnerTexts();
        check(['Succeeded', 'Refused by the device', 'Failed', 'Awaiting approval'].every((w) => statuses.includes(w)), `${L}: each status is a StatusBadge with a word`, JSON.stringify(statuses));
        const changed = card.locator('[data-testid="linux-txn"][data-status="refused"]');
        const ct = await text(changed);
        check(/changed since it was approved/.test(ct) && /new approval/.test(ct) && /1\.17/.test(ct), `${L}: a transaction_changed install shows what changed and that a new approval is needed`, ct.slice(0, 400));
        const ok = card.locator('[data-testid="linux-txn"][data-status="succeeded"][data-kind="install"]');
        const ot = await text(ok);
        check(/Verified against the package database: yes/.test(ot) && /7\.81\.0-1ubuntu1\.16/.test(ot) && /Installed/.test(ot) && /nginx\.service/.test(ot), `${L}: a verified install shows each package's approved and installed version and the services to restart`, ot.slice(0, 400));
        const bad = card.locator('[data-testid="linux-txn"][data-status="failed"]');
        const link = bad.getByRole('link', { name: 'recovery procedure' });
        check(await link.isVisible().catch(() => false) && (await link.getAttribute('href')) === '/docs/linux-updates#recovery-apt' && /Not installed/.test(await text(bad)),
          `${L}: a failed verification links the technician's recovery procedure`, await text(bad));
        const wait = card.locator('[data-testid="linux-txn"][data-status="awaiting_approval"]');
        check(await wait.getByRole('link', { name: 'Open on the approval signer' }).isVisible().catch(() => false), `${L}: an install awaiting approval links the approval signer`);
        const pv = card.locator('[data-testid="linux-txn"][data-kind="preview"]');
        const pt = await text(pv);
        check(/New dependency/.test(pt) && /jammy-security \(signed\)/.test(pt) && /dddddddddddddddd/.test(pt), `${L}: a preview lists its operations, the new dependency, its repositories and the transaction`, pt.slice(0, 500));
        const pvButtons = await pv.getByRole('button').allInnerTexts();
        const pvWhy = await text(pv);
        check(pvButtons.some((b) => actionWord.test(b.trim())) || /Request installation:/.test(pvWhy), `${L}: a preview either offers its installation or says why not`, JSON.stringify(pvButtons) + pvWhy.slice(-300));
        await axe('the device\'s package actions');
        await shot(page, `${label}-linux-package-actions`);
      }
      await cleanCheck(page, `${L} ${who}`);
    }
    await go(page, '/patching/linux');
    await page.locator('#linux-customer').selectOption(x.business.id).catch(() => {});
    await settled(page);
    const cust = page.getByTestId('linux-package-customer');
    await cust.waitFor({ timeout: 20_000 }).catch(() => {});
    const ctt = await text(cust);
    check(/Install all eligible/.test(ctt) && (await cust.getByTestId('linux-txn').count()) >= 5 && /Awaiting approval/.test(ctt), `${L}: Patching → Linux lists the customer's package actions and offers Install all eligible for chosen devices`, ctt.slice(0, 400));
    check((await cust.getByRole('button', { name: 'Install all eligible' }).isDisabled()), `${L}: Install all eligible needs a chosen device`);
    await axe('the customer\'s package actions');
    if (vp === 'phone') await noSideScroll(page, `${L} Linux patching`);
    await cleanCheck(page, `${L} Linux patching`);
  } finally { await ctx.close(); }
}

/**
 * 0.260 (§262): Linux maintenance schedules, in the Linux customer of
 * seedLinuxUpdates. A policy from the owner's template is put back at the
 * start of each combination and assigned to the customer, so every
 * combination sees the same state: the device's schedule card with its next
 * runs in New York time, the policy list, the editor loading the template
 * (cancelled, then, at desktop light, saved through the console's dialog),
 * and the maintenance calendar, each with axe.
 */
async function linuxMaintenanceUi(browser, f, vp, theme, label) {
  const x = f.lx;
  await prisma.linuxMaintenanceAssignment.deleteMany({ where: { customerId: x.business.id } });
  await prisma.linuxMaintenancePolicy.deleteMany({ where: { customerId: x.business.id } });
  await prisma.customer.update({ where: { id: x.business.id }, data: { timezone: null } });
  const tplSchedule = {
    schema: 'rem0te-linux-maintenance/1', timezone: 'America/New_York', scan: { kind: 'daily', start: '03:00', end: '04:00' }, download: null,
    install: { kind: 'weekly', days: ['sat'], start: '22:00', end: '02:00' }, reboot: { kind: 'weekly', days: ['sun'], start: '02:00', end: '03:00' },
    excludedWeekdays: ['mon'], deadlineDays: null, retry: { maxAttempts: 2, backoffMinutes: 15 }, jitterMinutes: 30, maxConcurrent: null, maxConcurrentPerSite: null, bandwidthKBps: 256,
  };
  const pol = await prisma.linuxMaintenancePolicy.create({ data: { tenantId: f.tenant.id, customerId: x.business.id, name: 'Weekend nights', schedule: tplSchedule, createdById: f.admin.id, updatedById: f.admin.id } });
  await prisma.linuxMaintenanceAssignment.create({ data: { tenantId: f.tenant.id, customerId: x.business.id, policyId: pol.id, targetKind: 'customer', targetId: x.business.id, mode: 'assign', createdById: f.admin.id } });
  const ctx = await newContext(browser, vp, theme);
  const L = `${label} linux schedule`;
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, Linux schedules)`, theme);
    const writes = [];
    page.on('request', (q) => { if (q.method() !== 'GET' && /\/api\/v1\/linux-maintenance\//.test(q.url())) writes.push(q.url()); });
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    const text = async (loc) => (await loc.innerText().catch(() => '')).replace(/\s+/g, ' ').trim();

    // ── The device's schedule card ───────────────────────────────────────────
    await go(page, `/endpoints/${x.web.id}?tab=patches`);
    const card = page.getByTestId('linux-schedule');
    await card.waitFor({ timeout: 20_000 }).catch(() => {});
    const t = await text(card);
    check(await card.isVisible() && /Policy: Weekend nights/.test(t) && /Times in America\/New_York \(from the policy\)/.test(t), `${L}: the device's Patches tab names its effective policy and its zone`, t.slice(0, 300));
    check(/Install/.test(t) && /Saturdays, 22:00–02:00 \(ends the next day\)/.test(t) && /Next: Sat \d{4}-\d\d-\d\d 22:00 America\/New_York to Sun \d{4}-\d\d-\d\d 0[23]:00 America\/New_York/.test(t),
      `${L}: the next install window in the device's own zone, across midnight`, t.slice(0, 900));
    check(/only if the device reports a restart is required \(never on unknown\)/.test(t) && /Download.*None scheduled/.test(t), `${L}: reboot only when required; an unscheduled phase says so`);
    check(!/Not run by this release/.test(t) && /256 KB\/s \(APT Acquire::http::Dl-Limit\)/.test(t) && /No install or reboot on Monday/.test(t), `${L}: every phase is run (batch 11 integration, so no "Not run by this release"), the bandwidth limit and the excluded day, in words`);
    const btns = await card.getByRole('button').allInnerTexts();
    check(!btns.some((b) => /install|download|scan|reboot|restart|run now/i.test(b)), `${L}: the schedule card draws no install, scan or reboot control`, JSON.stringify(btns));
    await axe('the device\'s maintenance schedule');
    await cleanCheck(page, `${L} device page`);

    // ── Patching → Linux patching: policies, the editor, the calendar ────────
    await go(page, '/patching/linux');
    await page.locator('#linux-customer').selectOption(x.business.id);
    await settled(page);
    const box = page.getByTestId('linux-maintenance');
    await box.waitFor({ timeout: 20_000 }).catch(() => {});
    const bt = await text(box);
    check(/Weekend nights/.test(bt) && /Install: Saturdays, 22:00–02:00 \(ends the next day\)/.test(bt) && /No install or reboot on Monday/.test(bt) && /Customer: /.test(bt),
      `${L}: the policy list says each phase's window in words, and its assignment`, bt.slice(0, 600));
    check(!/Not yet run by this release/.test(bt), `${L}: every phase is run (batch 11 integration): the page no longer says a phase is not run by this release`, bt.slice(0, 600));
    await axe('the maintenance policies');
    await box.getByTestId('linux-maint-new').click();
    const form = box.getByTestId('linux-maint-form');
    await form.waitFor({ timeout: 10_000 }).catch(() => {});
    check(await form.getByLabel('Install schedule').inputValue() === '' && await form.getByLabel('Time zone (blank: the device\'s site, then the customer\'s)').inputValue() === '', `${L}: a new policy starts empty (the template is not a default)`);
    await form.getByLabel('Start from a template (optional)').selectOption('weekend-nights-new-york');
    await form.getByTestId('linux-maint-apply-template').click();
    check(await form.getByLabel('Install schedule').inputValue() === 'weekly' && await form.getByLabel('Reboot when required schedule').inputValue() === 'weekly'
      && await form.locator('#lm-install-start').inputValue() === '22:00' && await form.locator('#lm-install-end').inputValue() === '02:00'
      && await form.getByLabel('Time zone (blank: the device\'s site, then the customer\'s)').inputValue() === 'America/New_York'
      && await form.getByRole('group', { name: 'No install or reboot on' }).getByLabel('Monday').isChecked(),
      `${L}: the template loads into labelled, editable fields: Saturday 22:00–02:00, New York, no Mondays`);
    check(/Closes the next day \(across midnight\)/.test(await text(form)), `${L}: a window across midnight is said`);
    await axe('the maintenance policy editor');
    await form.getByRole('button', { name: 'Cancel', exact: true }).click();
    check(writes.length === 0 && (await prisma.linuxMaintenancePolicy.count({ where: { customerId: x.business.id } })) === 1, `${L}: cancelled, nothing is written`, JSON.stringify(writes));
    if (vp === 'desktop' && theme === 'light') {
      await box.getByTestId('linux-maint-new').click();
      await form.getByLabel('Start from a template (optional)').selectOption('weekend-nights-new-york');
      await form.getByTestId('linux-maint-apply-template').click();
      await form.getByLabel('Name', { exact: true }).fill(`UI ${sfx}`);
      await form.getByRole('button', { name: 'Save policy', exact: true }).click();
      const ask = page.getByRole('dialog');
      await ask.waitFor({ timeout: 10_000 }).catch(() => {});
      check(/Create this maintenance policy\?/.test(await text(ask)), `${L}: saving asks in the console's dialog`, await text(ask));
      await axe('the save dialog');
      await ask.getByRole('button', { name: 'Save policy', exact: true }).click();
      let saved = null;
      for (let i = 0; i < 40 && !saved; i++) { saved = await prisma.linuxMaintenancePolicy.findFirst({ where: { customerId: x.business.id, name: `UI ${sfx}` } }); if (!saved) await new Promise((r) => setTimeout(r, 250)); }
      check(saved?.schedule?.install?.start === '22:00' && saved.schedule.timezone === 'America/New_York' && saved.createdById === f.admin.id, `${L}: confirmed, the policy is saved as edited`, JSON.stringify(saved?.schedule ?? null));
    }
    const cal = page.getByTestId('linux-maint-calendar');
    await cal.waitFor({ timeout: 20_000 }).catch(() => {});
    const ct = await text(cal);
    const rows = await cal.getByTestId('linux-maint-calendar-entry').count();
    check(rows > 0 && /Install/.test(ct) && /Reboot when required/.test(ct) && /Scan/.test(ct) && /America\/New_York/.test(ct), `${L}: the calendar lists the coming scans, installs and reboots in the policy's zone`, ct.slice(0, 500));
    check(/need a restart/.test(ct) && /not known/.test(ct), `${L}: a reboot entry counts devices needing a restart and says how many are not known`);
    await cal.getByLabel('Show the next').selectOption('7');
    await settled(page);
    await axe('the maintenance calendar');
    if (vp === 'phone') await noSideScroll(page, `${L} Linux patching`);
    await shot(page, `${label}-linux-maintenance`);
    await cleanCheck(page, `${L} Linux patching`);
  } finally { await ctx.close(); }
}

/**
 * 0.270 (§273, mon.snmp-network): Settings → Monitoring → Network monitors.
 * Seeded monitors on IP literals only (no name is ever looked up) with the
 * next check a day away, so the suite's API never changes what is checked
 * here: the status in words (never colour alone) with its reason, no secret
 * on the page (only whether one is set), the add form's fields per check,
 * the allowlist card for a Platform Admin only, the delete asked in the
 * console's dialog, axe on each.
 */
async function networkMonitorsUi(browser, f, vp, theme, label) {
  if (!f.nm) {
    const day = new Date(Date.now() + 86_400_000);
    const base = { tenantId: f.tenant.id, customerId: f.A.id, probeOwnerId: f.admin.id, createdById: f.admin.id, nextRunAt: day, lastCheckedAt: new Date() };
    const sw = await prisma.networkMonitor.create({ data: { ...base, name: `${TAG} Core switch`, kind: 'SNMP', host: '10.0.0.2', port: 161, params: { version: '2c', checks: [{ oid: '1.3.6.1.2.1.2.2.1.8.1', label: 'uplink', op: 'eq', value: 1 }] }, secretEnc: 'sealed-in-db-only', lastStatus: 'down', lastReason: 'threshold', consecutiveFailures: 3 } });
    const web = await prisma.networkMonitor.create({ data: { ...base, name: `${TAG} Intranet`, kind: 'HTTP', host: '10.0.0.3', port: 443, params: { scheme: 'https', path: '/health', statusMin: 200, statusMax: 399, keyword: null, keywordMode: 'present', certDays: 14 }, lastStatus: 'up', lastReason: 'ok', lastLatencyMs: 12 } });
    const old = await prisma.networkMonitor.create({ data: { ...base, name: `${TAG} Old check`, kind: 'PING', host: '10.0.0.9', port: null, params: {}, enabled: false } });
    const pr = await prisma.networkMonitor.create({ data: { ...base, name: `${TAG} Printer port`, kind: 'TCP', host: '127.0.0.1', port: 9100, params: {}, lastStatus: 'unknown', lastReason: 'not_allowlisted' } });
    f.nm = { sw, web, pr, old };
  }
  const ctx = await newContext(browser, vp, theme);
  const L = `${label} network monitors`;
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, network monitors)`, theme);
    const writes = [];
    page.on('request', (q) => { if (q.method() !== 'GET' && /\/api\/v1\/network-monitors/.test(q.url())) writes.push(`${q.method()} ${q.url()}`); });
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    const text = async (loc) => (await loc.innerText().catch(() => '')).replace(/\s+/g, ' ').trim();
    await go(page, `/settings/monitoring/network?businessId=${f.A.id}`);
    const table = page.getByRole('table');
    await table.waitFor({ timeout: 20_000 }).catch(() => {});
    const row = (n) => page.locator(`tr[data-monitor="${n}"]`);
    const sw = await text(row(`${TAG} Core switch`)), web = await text(row(`${TAG} Intranet`)), pr = await text(row(`${TAG} Printer port`));
    check(/Down \(3 in a row\)/.test(sw) && /An SNMP value is outside its threshold/.test(sw) && /10\.0\.0\.2:161 · v2c · 1 OID/.test(sw), `${L}: a down SNMP monitor says so in words, with its reason and target`, sw);
    check(/\bUp\b/.test(web) && /https:\/\/10\.0\.0\.3\/health/.test(web) && /12 ms/.test(web), `${L}: an up HTTP monitor, its URL and latency`, web);
    check(/Unknown/.test(pr) && /not on|outside the server allowlist/.test(pr) && /This server/.test(pr), `${L}: unknown is its own word, with why (never up)`, pr);
    check(!(await page.content()).includes('sealed-in-db-only'), `${L}: no stored secret reaches the page`);
    check(await page.getByText('Server allowlist (Platform Admin)').isVisible(), `${L}: a Platform Admin sees the allowlist card`);
    await axe('the network monitor list');
    await page.getByRole('button', { name: 'Add a monitor' }).click();
    await page.locator('#nm-kind').selectOption('SNMP');
    check(await page.locator('#nm-community').isVisible() && (await page.locator('#nm-community').getAttribute('type')) === 'password' && await page.getByLabel('OID 1', { exact: true }).isVisible(), `${L}: SNMP asks for a community in a password field and OIDs`);
    await page.locator('#nm-version').selectOption('3');
    check(await page.locator('#nm-authkey').isVisible() && await page.locator('#nm-privkey').isVisible() && !(await page.locator('#nm-community').isVisible()), `${L}: v3 asks for the two passphrases instead`);
    check(!(await page.locator('#nm-probe').isVisible()), `${L}: no agent choice for SNMP, and none drawn where it cannot work`);
    // 0.286 (§293): a site and dependent computers, for someone who may configure.
    check(await page.getByTestId('nm-placement').isVisible() && await page.locator('#nm-site').isVisible(), `${L}: the form offers a site and dependent computers (0.286)`);
    await axe('the add form');
    await page.getByRole('button', { name: 'Cancel', exact: true }).click();
    check(writes.length === 0, `${L}: browsing and cancelling write nothing`, JSON.stringify(writes));
    if (vp === 'desktop' && theme === 'light') {
      await row(`${TAG} Old check`).getByRole('button', { name: `Delete ${TAG} Old check` }).click();
      const ask = page.getByRole('dialog');
      await ask.waitFor({ timeout: 10_000 }).catch(() => {});
      check(/Delete “.*Old check”\?/.test(await text(ask)), `${L}: deleting asks in the console's dialog`, await text(ask));
      await axe('the delete dialog');
      await ask.getByRole('button', { name: 'Delete', exact: true }).click();
      let gone = false;
      for (let i = 0; i < 40 && !gone; i++) { gone = !(await prisma.networkMonitor.findUnique({ where: { id: f.nm.old.id } })); if (!gone) await new Promise((r) => setTimeout(r, 250)); }
      check(gone, `${L}: confirmed, the monitor is deleted`);
      const own = await signIn(await newContext(browser, vp, theme), f.owner.email, `${label} (owner, network monitors)`, theme);
      await go(own, `/settings/monitoring/network`);
      await own.getByRole('table').waitFor({ timeout: 20_000 }).catch(() => {});
      check(await own.locator(`tr[data-monitor="${TAG} Core switch"]`).isVisible() && !(await own.getByText('Server allowlist (Platform Admin)').isVisible()), `${L}: the owner sees their customer's monitors and no allowlist card`);
      await own.context().close();
    }
    if (vp === 'phone') await noSideScroll(page, `${L}`);
    await shot(page, `${label}-network-monitors`);
    await cleanCheck(page, `${L}`);
  } finally { await ctx.close(); }
}

/**
 * 0.261 (§263): Linux reboots, service restarts, the reboot policy and Linux
 * deployment rings, in the Linux customer above. The device's Reboot and
 * Restart services controls are drawn with the server's reason when they
 * cannot work (this device's worker has never checked in); the history says
 * each reboot's verification in words; the Linux patching page shows a ring
 * with its gate and soak, upcoming reboots and the policy editor. axe on each.
 */
async function connectUi(browser, f, vp, theme, label) {
  const L = `${label} connected applications`;
  const uid = () => randomUUID();
  await prisma.connectConnection.deleteMany({ where: { tenantId: f.tenant.id, name: { startsWith: 'UI Hub' } } });
  const now = Math.floor(Date.now() / 1000);
  const active = await prisma.connectConnection.create({ data: {
    id: uid(), tenantId: f.tenant.id, name: 'UI Hub live', role: 'initiator', flow: 'qc-bootstrap/1', state: 'active', health: 'connected',
    remoteInstallationId: uid(), remoteAppType: 'clientst0r', remoteDisplayName: 'Example PSA', remoteAppVersion: '9.9.9', remoteBase: 'https://psa.example.com',
    protocolVersion: '1', revision: '1.1', negotiatedExtensions: { 'qc-bootstrap': 1, 'qc-source-binding': 1, 'qc-diagnostics': 1 }, compatibility: { ok: true, code: null, notes: [] },
    inboundScopes: ['connection:read'], outboundScopes: ['connection:read'], lastSuccessAt: new Date(), hostConfirmedAt: new Date(), warnings: ['certificate_expiring'],
    certificate: { subject: 'CN=psa.example.com', issuer: 'CN=Example CA', sans: ['psa.example.com'], not_after: now + 10 * 86400 },
    lastTest: { at: now, passed: true, steps: [{ id: 'discovery', name: 'Discovery, identity and protocol', status: 'pass', code: null, at: now }, { id: 'probe', name: 'Reverse connectivity (qc_probe)', status: 'not_tested', code: null, at: now }] },
    createdById: f.admin.id,
  } });
  const pending = await prisma.connectConnection.create({ data: {
    id: uid(), tenantId: f.tenant.id, name: 'UI Hub pending', role: 'responder', flow: 'code', state: 'awaiting_local_approval', remoteInstallationId: uid(),
    remoteAppType: 'clientst0r', remoteDisplayName: 'Example PSA 2', sas: '1234-5678', identityVerifiedAt: new Date(), peerRequestedScopes: ['connection:read', 'events:publish', 'tickets:write'],
    remoteCapabilities: [{ name: 'connection:read', risk: 'read', available: true }, { name: 'remote_actions:execute', risk: 'high_risk', available: true }], peerEgress: ['203.0.113.10/32'], createdById: f.admin.id,
  } });
  const ctx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, connected applications)`, theme);
    const writes = [];
    page.on('request', (q) => { if (q.method() !== 'GET' && /\/api\/v1\/admin\/connect\//.test(q.url())) writes.push(q.url()); });
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    const text = async (loc) => (await loc.innerText().catch(() => '')).replace(/\s+/g, ' ').trim();

    await go(page, '/settings/integrations');
    const card = page.getByTestId('integrations-connect');
    await card.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await card.isVisible() && /2 connections, 1 connected\./.test(await text(card)), `${L}: the Integrations page draws the Connect card when the server says it is on`, await text(card));
    await axe('Settings → Integrations with Connect on');

    await go(page, '/settings/integrations/connected-applications');
    const list = page.getByTestId('connect-list');
    await list.waitFor({ timeout: 20_000 }).catch(() => {});
    const lt = await text(list);
    check(/UI Hub live/.test(lt) && /Connected/.test(lt) && /UI Hub pending/.test(lt) && /Awaiting Approval/.test(lt), `${L}: each connection with its status in words`, lt.slice(0, 400));
    check(/Declared \(CONNECT_EGRESS\)/.test(await text(page.getByTestId('connect-installation'))) && /None allowed/.test(await text(page.getByTestId('connect-installation'))), `${L}: the installation card says what api.env declares, including that no source is allowed`);
    await axe('the connected applications list');
    await cleanCheck(page, `${L} list`);

    await go(page, `/settings/integrations/connected-applications/${active.id}`);
    await page.getByTestId('connect-actions').waitFor({ timeout: 20_000 }).catch(() => {});
    const btns = (await page.getByTestId('connect-actions').getByRole('button').allInnerTexts()).map((b) => b.trim());
    check(JSON.stringify(btns) === JSON.stringify(['Test connection', 'Pause', 'Rotate keys', 'Disconnect', 'Revoke']), `${L}: an active connection offers exactly Test, Pause, Rotate keys, Disconnect, Revoke`, JSON.stringify(btns));
    const body = await text(page.locator('main'));
    check(!/Sync now|Retry failed|Queue depth|Conflicts|Mapped businesses|Mapped devices/i.test(body), `${L}: nothing K2–K4 will build is drawn (no sync, retry, queue, conflicts or mappings)`);
    check(/expires within 21 days/.test(await text(page.getByTestId('connect-conn-warnings'))) && ['qc-bootstrap/1', 'qc-source-binding/1', 'qc-diagnostics/1'].every((x) => body.includes(x)) && /Not tested/.test(await text(page.getByTestId('connect-diagnostics'))),
      `${L}: the certificate warning, the negotiated extensions and the diagnostics in words`);
    check(!/a8ck1\.|BEGIN|privateKey/.test(body), `${L}: no key material on the page`);
    await axe('an active connection');
    await page.getByTestId('connect-action-revoke').click();
    const dlg = page.getByRole('alertdialog').or(page.getByRole('dialog'));
    await dlg.first().waitFor({ timeout: 10_000 }).catch(() => {});
    check(await dlg.first().isVisible(), `${L}: Revoke asks first (useConfirm)`);
    await page.keyboard.press('Escape');
    await sleep(300);
    check(writes.length === 0 && (await prisma.connectConnection.findUnique({ where: { id: active.id } })).state === 'active', `${L}: cancelling sends nothing`, JSON.stringify(writes));
    await cleanCheck(page, `${L} active connection`);

    await go(page, `/settings/integrations/connected-applications/${pending.id}`);
    const sas = page.getByTestId('connect-sas');
    await sas.waitFor({ timeout: 20_000 }).catch(() => {});
    check(/1234-5678/.test(await text(sas)) && (await sas.locator('[aria-label^="Verification code 1 2 3 4"]').count()) === 1, `${L}: the verification code, large, read digit by digit to a screen reader`);
    const ap = page.getByTestId('connect-approve');
    const boxes = ap.locator('input[type=checkbox]');
    const checked = [];
    for (let i = 0; i < await boxes.count(); i++) checked.push(await boxes.nth(i).isChecked());
    check(checked.length >= 2 && checked.every((c) => !c), `${L}: nothing is selected by default (no scope, and the codes-match box unticked)`, JSON.stringify(checked));
    check(await ap.getByTestId('connect-approve-submit').isDisabled(), `${L}: Approve stays disabled until the codes are confirmed to match`);
    const at = await text(ap);
    // 0.273 (§276): events:publish is available now (offered, unticked); a scope this host does not know is still said to be refused.
    check(/tickets:write \(unknown\)/.test(at) && /events:publish \(can change data\)/.test(at) && !/remote_actions:execute/.test(at), `${L}: what will not be granted is said; an elevated scope is never offered`, at.slice(0, 400));
    await axe('a connection awaiting approval');
    await cleanCheck(page, `${L} pending connection`);

    await go(page, '/settings/integrations/connected-applications/authorize');
    await page.getByTestId('connect-authorize-none').waitFor({ timeout: 20_000 }).catch(() => {});
    check(await page.getByTestId('connect-authorize-none').isVisible(), `${L}: the review page with no invitation says so and offers nothing`);
    await axe('the Quick Connect review page');
    await cleanCheck(page, `${L} authorize`);
  } finally {
    await ctx.close();
    await prisma.connectConnection.deleteMany({ where: { id: { in: [active.id, pending.id] } } });
  }
}

/**
 * 0.272 (§275): the Synchronization card on a connection that negotiated the
 * synthetic test profile (CONNECT_SYNC_TEST_PROFILE=on, NODE_ENV=test): last
 * synchronization, queue depth, a failed delivery, the conflicts review list,
 * and exactly Sync now and Retry failed beside K1's controls. Retry failed
 * asks first; Mark reviewed works. Rows written here; the worker is off.
 */
async function connectSyncUi(browser, f, vp, theme, label) {
  const L = `${label} connection sync`;
  const uid = () => randomUUID();
  await prisma.connectConnection.deleteMany({ where: { tenantId: f.tenant.id, name: 'UI Hub sync' } });
  const now = Math.floor(Date.now() / 1000);
  const c = await prisma.connectConnection.create({ data: {
    id: uid(), tenantId: f.tenant.id, name: 'UI Hub sync', role: 'initiator', flow: 'code', state: 'active', health: 'connected',
    remoteInstallationId: uid(), remoteAppType: 'clientst0r', remoteDisplayName: 'Example PSA', remoteAppVersion: '9.9.9', remoteBase: 'https://psa.example.com',
    protocolVersion: '1', revision: '1.1', negotiatedExtensions: { 'rem0te-sync-test': 1 }, compatibility: { ok: true, code: null, notes: [] },
    inboundScopes: ['connection:read', 'events:publish'], outboundScopes: ['connection:read', 'events:publish'], lastSuccessAt: new Date(), hostConfirmedAt: new Date(), createdById: f.admin.id,
  } });
  const cust = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `UI sync customer ${uid().slice(0, 6)}` } });
  // 0.273 (§276): an active grant needs the administrator's link to the same remote id (the database refuses one without).
  await prisma.connectCustomerLink.create({ data: { id: uid(), tenantId: f.tenant.id, connectionId: c.id, customerId: cust.id, peerInstallation: c.remoteInstallationId, remoteId: 'org-ui', linkKey: randomBytes(32).toString('hex'), lastLabel: cust.name, createdById: f.admin.id } });
  await prisma.connectTenantGrant.create({ data: { id: uid(), tenantId: f.tenant.id, connectionId: c.id, customerId: cust.id, localRef: cust.id, remoteTenant: 'org-ui', inboundEvents: ['synthetic.widget.remote'], outboundEvents: ['synthetic.widget.changed'] } });
  const deadId = uid();
  const q = (id, seq, status, err) => prisma.$executeRawUnsafe(`INSERT INTO connect_event_queue (event_id, connection_id, seq, event_type, tenant, body, created_at, status, attempts, reached_attempts, next_attempt_at, last_error, owner_tenant)
    VALUES ($1, $2, $3, 'synthetic.widget.changed', $4, 'a8cq1.ui.x.y.z', $5, $6, 1, 1, $5, $7, '')`, id, c.id, seq, cust.id, now - 600, status, err);
  await q(deadId, 1, 'dead', 'invalid_request');
  await q(uid(), 2, 'pending', null);
  const issue = uid();
  await prisma.connectSyncIssue.create({ data: { id: issue, tenantId: f.tenant.id, connectionId: c.id, kind: 'conflict', profile: 'rem0te-sync-test/1', eventType: 'synthetic.widget.remote', revision: 3n, localHash: 'a'.repeat(64), incomingHash: 'b'.repeat(64) } });
  await prisma.connectSyncIssue.create({ data: { id: uid(), tenantId: f.tenant.id, connectionId: c.id, kind: 'quarantined', eventType: 'synthetic.widget.remote', errorCode: 'apply_failed' } });
  await prisma.connectSyncState.create({ data: { connectionId: c.id, tenantId: f.tenant.id, lastSyncAt: new Date(), lastDeliveryAt: new Date(), lastReconcileAt: new Date(), overflowAt: new Date(), overflowCount: 3 } });
  const ctx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, connection sync)`, theme);
    const writes = [];
    page.on('request', (r) => { if (r.method() !== 'GET' && /\/api\/v1\/admin\/connect\//.test(r.url())) writes.push(r.url()); });
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    const text = async (loc) => (await loc.innerText().catch(() => '')).replace(/\s+/g, ' ').trim();
    await go(page, `/settings/integrations/connected-applications/${c.id}`);
    const card = page.getByTestId('connect-sync');
    await card.waitFor({ timeout: 20_000 }).catch(() => {});
    const ct = await text(card);
    check(await card.isVisible() && /Queue depth 1 waiting/.test(ct) && /Failed deliveries 1/.test(ct) && /Customers granted 1/.test(ct) && /health every 5 min, inventory every 15 min, full reconciliation every 24 h/.test(ct),
      `${L}: the Synchronization card in words: queue depth, failed deliveries, grants and the schedule`, ct.slice(0, 500));
    check(new RegExp(deadId.slice(0, 8)).test(await text(page.getByTestId('connect-sync-failed'))) && /invalid_request/.test(await text(page.getByTestId('connect-sync-failed'))), `${L}: the failed delivery is listed with its last error`);
    const it = await text(page.getByTestId('connect-sync-issues'));
    check(/Conflict/.test(it) && /nothing here was changed/.test(it) && /Not applied/.test(it), `${L}: the review list says what a conflict and a change not applied mean`, it.slice(0, 300));
    check(/reached its limit/.test(await text(page.getByTestId('connect-sync-overflow'))), `${L}: the queue limit is said, with what happens next`);
    const btns = (await page.getByTestId('connect-actions').getByRole('button').allInnerTexts()).map((b) => b.trim());
    check(JSON.stringify(btns) === JSON.stringify(['Test connection', 'Sync now', 'Retry failed', 'Pause', 'Rotate keys', 'Disconnect', 'Revoke']), `${L}: Sync now and Retry failed join exactly K1's controls`, JSON.stringify(btns));
    await axe('a connection with synchronization');
    await page.getByTestId('connect-action-retry_failed').click();
    const dlg = page.getByRole('alertdialog').or(page.getByRole('dialog'));
    await dlg.first().waitFor({ timeout: 10_000 }).catch(() => {});
    check(await dlg.first().isVisible() && /original id/.test(await text(dlg.first())), `${L}: Retry failed asks first and says it keeps the original id`);
    await axe('the Retry failed confirmation');
    await page.keyboard.press('Escape');
    await sleep(300);
    check(writes.length === 0, `${L}: cancelling sends nothing`, JSON.stringify(writes));
    await page.getByTestId('connect-sync-review').first().click();
    const reviewed = await (async () => { for (let i = 0; i < 40; i++) { if ((await prisma.connectSyncIssue.count({ where: { connectionId: c.id, status: 'open' } })) === 1) return true; await sleep(250); } return false; })();
    check(reviewed, `${L}: Mark reviewed takes an item off the review list`);
    await cleanCheck(page, `${L} connection`);
  } finally {
    await ctx.close();
    await prisma.connectConnection.deleteMany({ where: { id: c.id } });
    await prisma.customer.deleteMany({ where: { id: cust.id } }).catch(() => {});
  }
}

/**
 * 0.273 (§276): the customer-directory/1 wizard of one connection. The fixture
 * is an active connection that negotiated customer-directory/1, two links (one
 * with operational access) and an offer; no hub exists, so the preview is
 * answered in the browser by a stubbed route (nothing leaves the machine) and
 * never committed. Every tab is drawn and scanned with axe; Commit and Unlink
 * ask first, and cancelling sends nothing.
 */
async function connectDirectoryUi(browser, f, vp, theme, label) {
  const L = `${label} connection customers`;
  const uid = () => randomUUID();
  await prisma.connectConnection.deleteMany({ where: { tenantId: f.tenant.id, name: 'UI Hub directory' } });
  const c = await prisma.connectConnection.create({ data: {
    id: uid(), tenantId: f.tenant.id, name: 'UI Hub directory', role: 'initiator', flow: 'code', state: 'active', health: 'connected',
    remoteInstallationId: uid(), remoteAppType: 'clientst0r', remoteDisplayName: 'Example PSA', remoteAppVersion: '9.9.9', remoteBase: 'https://psa.example.com',
    protocolVersion: '1', revision: '1.1', negotiatedExtensions: { 'customer-directory': 1, 'rem0te-sync-test': 1 }, compatibility: { ok: true, code: null, notes: [] },
    inboundScopes: ['connection:read', 'customers:discover', 'events:publish'], outboundScopes: ['connection:read', 'customers:discover', 'events:publish'],
    peerRequestedScopes: ['connection:read', 'customers:discover', 'events:publish'], lastSuccessAt: new Date(), hostConfirmedAt: new Date(), createdById: f.admin.id,
  } });
  const tag = uid().slice(0, 6);
  const linked = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `UI linked ${tag}` } });
  const granted = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `UI granted ${tag}` } });
  const offered = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `UI offered ${tag}` } });
  const link = (customerId, remoteId, name) => prisma.connectCustomerLink.create({ data: { id: uid(), tenantId: f.tenant.id, connectionId: c.id, customerId, peerInstallation: c.remoteInstallationId, remoteId, linkKey: randomBytes(32).toString('hex'), lastLabel: name, createdById: f.admin.id } });
  await link(linked.id, 'org-ui-1', linked.name);
  await link(granted.id, 'org-ui-2', granted.name);
  await prisma.connectTenantGrant.create({ data: { id: uid(), tenantId: f.tenant.id, connectionId: c.id, customerId: granted.id, localRef: granted.id, remoteTenant: 'org-ui-2', inboundEvents: ['synthetic.widget.remote'], outboundEvents: [] } });
  await prisma.connectDirectoryOffer.create({ data: { connectionId: c.id, customerId: offered.id, tenantId: f.tenant.id, createdById: f.admin.id } });
  const R64 = 'c'.repeat(64);
  const stub = { success: true, data: {
    previewId: uid(), expiresAt: new Date(Date.now() + 1800_000).toISOString(), counts: { total: 3, new: 2, unchanged: 1, rename: 0, conflict: 0, missing: 0 },
    rows: [
      { remoteId: 'org-ui-3', label: `UI hub only ${tag}`, review: R64, state: 'new', localId: null, localName: null, lastLabel: null, authority: null, lastSyncedAt: null, confidence: 'none', candidates: [], conflicts: [], proposed: 'skip', allowed: ['skip', 'create', 'link'] },
      { remoteId: 'org-ui-4', label: offered.name, review: R64, state: 'new', localId: null, localName: null, lastLabel: null, authority: null, lastSyncedAt: null, confidence: 'name_only', candidates: [{ id: offered.id, name: offered.name }], conflicts: ['same_name_local'], proposed: 'skip', allowed: ['skip', 'create', 'link'] },
      { remoteId: 'org-ui-1', label: linked.name, review: R64, state: 'unchanged', localId: linked.id, localName: linked.name, lastLabel: linked.name, authority: 'peer', lastSyncedAt: new Date().toISOString(), confidence: 'linked', candidates: [], conflicts: [], proposed: 'skip', allowed: ['skip'] },
    ],
    missing: [],
  } };
  const ctx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, connection customers)`, theme);
    const writes = [];
    page.on('request', (r) => { if (r.method() !== 'GET' && /\/api\/v1\/admin\/connect\//.test(r.url()) && !/\/customers\/preview$/.test(r.url())) writes.push(r.url()); });
    // No hub exists here: the preview is answered in the browser, so nothing is contacted.
    await page.route('**/api/v1/admin/connect/connections/*/customers/preview', (route) => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(stub) }));
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    const text = async (loc) => (await loc.innerText().catch(() => '')).replace(/\s+/g, ' ').trim();
    await go(page, `/settings/integrations/connected-applications/${c.id}`);
    const card = page.getByTestId('connect-directory');
    await card.waitFor({ timeout: 20_000 }).catch(() => {});
    const ct = await text(card);
    check(await card.isVisible() && /2 linked customers; 1 offered/.test(ct), `${L}: the connection page has a Customers card with the links and offers`, ct.slice(0, 300));
    await page.getByTestId('connect-directory-open').click();
    await page.getByTestId('connect-dir-tab-import').waitFor({ timeout: 20_000 }).catch(() => {});
    const tabs = (await page.getByRole('tab').allInnerTexts()).map((x) => x.trim());
    check(tabs.length === 6 && /Import from ClientSt0r/.test(tabs[0]) && /Populate ClientSt0r/.test(tabs[1]) && /Ongoing synchronization/.test(tabs[5]), `${L}: the wizard's six options`, JSON.stringify(tabs));
    await axe('the customer directory wizard (import, before a preview)');
    await page.getByTestId('connect-dir-preview').click();
    await page.getByTestId('connect-dir-table').waitFor({ timeout: 10_000 }).catch(() => {});
    const rowsTxt = await text(page.getByTestId('connect-dir-table'));
    const actions = await page.getByTestId('connect-dir-action').evaluateAll((els) => els.map((e) => e.value));
    check(/Same name only \(unconfirmed\)/.test(rowsTxt) && /nothing is merged by name/.test(rowsTxt) && actions.length === 2 && actions.every((v) => v === 'skip'),
      `${L}: a same-name match is a suggestion, and every row starts at Skip (unchanged rows hidden)`, `${rowsTxt.slice(0, 300)} ${JSON.stringify(actions)}`);
    await page.getByTestId('connect-dir-action').first().selectOption('create');
    await axe('the import table with a decision');
    await page.getByTestId('connect-dir-review').click();
    const ch = await text(page.getByTestId('connect-dir-changes'));
    check(/1 new customer/.test(ch) && /1 skipped/.test(ch) && /not granted here/.test(ch), `${L}: Preview changes says what Commit would write, and that no access is granted`, ch);
    await axe('the changes before commit');
    await page.getByTestId('connect-dir-commit').click();
    const dlg = page.getByRole('alertdialog').or(page.getByRole('dialog'));
    await dlg.first().waitFor({ timeout: 10_000 }).catch(() => {});
    check(await dlg.first().isVisible() && /written together, or nothing is/.test(await text(dlg.first())), `${L}: Commit asks first and says the batch is all or nothing`);
    await page.keyboard.press('Escape');
    await sleep(300);
    check(writes.length === 0, `${L}: cancelling the commit sends nothing`, JSON.stringify(writes));
    await page.getByTestId('connect-dir-tab-populate').click();
    await page.getByTestId('connect-dir-populate').waitFor({ timeout: 10_000 }).catch(() => {});
    const pt = await text(page.getByTestId('connect-dir-populate'));
    check(/Nothing is offered by default/.test(pt) && new RegExp(`UI offered ${tag}`).test(pt), `${L}: Populate lists the businesses, the offered one ticked`, pt.slice(0, 300));
    await axe('Populate');
    await page.getByTestId('connect-dir-tab-unmapped').click();
    await axe('Unmapped');
    await page.getByTestId('connect-dir-tab-conflicts').click();
    await axe('Conflicts');
    await page.getByTestId('connect-dir-tab-ongoing').click();
    await page.getByTestId('connect-dir-links').waitFor({ timeout: 10_000 }).catch(() => {});
    const lt = await text(page.getByTestId('connect-dir-links'));
    check(/receives synthetic\.widget\.remote/.test(lt) && /Operational access: none/.test(lt), `${L}: each link says its name authority and its operational access`, lt.slice(0, 400));
    check(await page.getByTestId('connect-dir-permissions').isVisible() && await page.getByTestId('connect-dir-settings').isVisible(), `${L}: Permissions and Scheduled previews are drawn (they work here)`);
    await axe('Ongoing synchronization');
    await page.getByTestId('connect-dir-unlink').first().click();
    await dlg.first().waitFor({ timeout: 10_000 }).catch(() => {});
    check(/the customer, its devices and its history stay/.test(await text(dlg.first())), `${L}: Unlink asks first and says what stays`);
    await axe('the Unlink confirmation');
    await page.keyboard.press('Escape');
    await sleep(300);
    check(writes.length === 0 && (await prisma.connectCustomerLink.count({ where: { connectionId: c.id } })) === 2, `${L}: cancelling sends nothing`, JSON.stringify(writes));
    await cleanCheck(page, `${L} wizard`);
  } finally {
    await ctx.close();
    await prisma.connectConnection.deleteMany({ where: { id: c.id } });
    await prisma.customer.deleteMany({ where: { id: { in: [linked.id, granted.id, offered.id] } } }).catch(() => {});
  }
}

/**
 * 0.274 (§277, K4): Alerts and tickets of a connection (rem0te-clientst0r/1).
 * A connection row and its links, grants and a correlated ticket written
 * straight into the database (no hub exists here); nothing is sent.
 */
async function connectTicketsUi(browser, f, vp, theme, label) {
  const L = `${label} connection alerts and tickets`;
  const uid = () => randomUUID();
  await prisma.connectConnection.deleteMany({ where: { tenantId: f.tenant.id, name: 'UI Hub tickets' } });
  const c = await prisma.connectConnection.create({ data: {
    id: uid(), tenantId: f.tenant.id, name: 'UI Hub tickets', role: 'initiator', flow: 'code', state: 'active', health: 'connected',
    remoteInstallationId: uid(), remoteAppType: 'clientst0r', remoteDisplayName: 'Example PSA', remoteAppVersion: '9.9.9', remoteBase: 'https://psa.example.com',
    protocolVersion: '1', revision: '1.1', negotiatedExtensions: { 'customer-directory': 1, 'rem0te-clientst0r': 1 }, compatibility: { ok: true, code: null, notes: [] },
    inboundScopes: ['connection:read', 'customers:discover', 'events:publish'], outboundScopes: ['connection:read', 'customers:discover', 'events:publish'],
    peerRequestedScopes: ['connection:read', 'customers:discover', 'events:publish'], lastSuccessAt: new Date(), hostConfirmedAt: new Date(), createdById: f.admin.id,
  } });
  const tag = uid().slice(0, 6);
  const ready = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `UI tickets ready ${tag}` } });
  const bare = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `UI tickets no access ${tag}` } });
  const link = (customerId, remoteId, name) => prisma.connectCustomerLink.create({ data: { id: uid(), tenantId: f.tenant.id, connectionId: c.id, customerId, peerInstallation: c.remoteInstallationId, remoteId, linkKey: randomBytes(32).toString('hex'), lastLabel: name, createdById: f.admin.id } });
  await link(ready.id, 'org-tk-1', ready.name);
  await link(bare.id, 'org-tk-2', bare.name);
  await prisma.connectTenantGrant.create({ data: { id: uid(), tenantId: f.tenant.id, connectionId: c.id, customerId: ready.id, localRef: ready.id, remoteTenant: 'org-tk-1',
    inboundEvents: ['clientst0r.ticket.status'], outboundEvents: ['alert.raised', 'alert.resolved', 'alert.updated', 'rem0te.device.health'] } });
  const ep = await prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: ready.id, name: `UI-TK-${tag}`.toUpperCase(), hostname: `ui-tk-${tag}.corp.example.com`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: false, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(Date.now() - 3_600_000), deviceClass: 'WORKSTATION', agentVersion: '0.33.0',
  } });
  const now = new Date();
  const al = await prisma.monitorAlert.create({ data: { tenantId: f.tenant.id, customerId: ready.id, endpointId: ep.id, ruleKey: `ui-tk-${tag}`, kind: 'OFFLINE', dedupKey: `ui-tk-${tag}:${ep.id}`, severity: 'CRITICAL', title: `UI-TK-${tag} is offline`, detail: {}, firstSeenAt: now, lastSeenAt: now, notifyFrom: new Date(now.getTime() + 86_400_000), nextCheckAt: new Date(now.getTime() + 86_400_000) } });
  await prisma.connectTicketLink.create({ data: { id: uid(), tenantId: f.tenant.id, customerId: ready.id, connectionId: c.id, incidentId: al.id, alertId: al.id, endpointId: ep.id, ticketId: 'T-4242', state: 'resolved', observedAt: now, revision: 2n } });
  const ctx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, alerts and tickets)`, theme);
    const writes = [];
    page.on('request', (r) => { if (r.method() !== 'GET' && /\/api\/v1\/admin\/connect\//.test(r.url())) writes.push(r.url()); });
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    const text = async (loc) => (await loc.innerText().catch(() => '')).replace(/\s+/g, ' ').trim();
    await go(page, `/settings/integrations/connected-applications/${c.id}`);
    const card = page.getByTestId('connect-tickets');
    await card.waitFor({ timeout: 20_000 }).catch(() => {});
    const ct = await text(card);
    check(await card.isVisible() && /1 ClientSt0r ticket correlated/.test(ct) && /Alerts and device health can be sent/.test(ct), `${L}: the connection page has an Alerts and tickets card`, ct.slice(0, 300));
    await page.getByTestId('connect-tickets-open').click();
    await page.getByTestId('connect-alerts-routes').waitFor({ timeout: 20_000 }).catch(() => {});
    const rows = page.getByTestId('connect-alerts-row');
    const rt = (await rows.allInnerTexts()).map((x) => x.replace(/\s+/g, ' '));
    const rr = rt.find((x) => x.includes(ready.name)) ?? '';
    const rb = rt.find((x) => x.includes(bare.name)) ?? '';
    check(/Alerts over ticket-rmm-v1/.test(rr) && /Switch to Agit8or Connect/.test(rr) && /No operational access is approved/.test(rb) && !/Switch to Agit8or Connect/.test(rb),
      `${L}: each business says where its alerts go; only the one with operational access can switch, the other says why`, `${rr} | ${rb}`);
    const tt = await text(page.getByTestId('connect-alerts-tickets'));
    check(/T-4242/.test(tt) && /Ticket resolved/.test(tt), `${L}: the correlated ticket is listed with the hub's word for its state`, tt.slice(0, 300));
    await axe('the Alerts and tickets page');
    await page.getByRole('button', { name: `Switch to Agit8or Connect: ${ready.name}` }).click();
    const dlg = page.getByRole('alertdialog').or(page.getByRole('dialog'));
    await dlg.first().waitFor({ timeout: 10_000 }).catch(() => {});
    check(await dlg.first().isVisible() && /never over both/.test(await text(dlg.first())), `${L}: Switch asks first and says an alert never goes over both`);
    await axe('the Switch confirmation');
    await page.keyboard.press('Escape');
    await sleep(300);
    check(writes.length === 0 && (await prisma.connectAlertRoute.count({ where: { customerId: ready.id } })) === 0, `${L}: cancelling sends nothing`, JSON.stringify(writes));
    await go(page, `/alerts?alert=${al.id}`);
    const at = page.getByTestId('alert-connect-tickets').first();
    await at.waitFor({ timeout: 20_000 }).catch(() => {});
    const atx = await text(at);
    check(/T-4242/.test(atx) && /never resolves this alert/.test(atx), `${L}: the alert shows its ClientSt0r ticket, and that it never resolves the alert`, atx.slice(0, 300));
    await axe('the alert with a linked ticket');
    await go(page, `/endpoints/${ep.id}?tab=monitoring`);
    const ec = page.getByTestId('connect-linked-tickets-card');
    await ec.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await ec.isVisible() && /T-4242/.test(await text(ec)), `${L}: the computer's Monitoring tab lists the ticket`);
    await axe('the computer\'s Monitoring tab with a linked ticket');
    await go(page, `/businesses/${ready.id}`);
    const bc = page.getByTestId('connect-linked-tickets-card');
    await bc.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await bc.isVisible() && /T-4242/.test(await text(bc)), `${L}: the business lists the ticket`);
    await axe('the business with a linked ticket');
    await go(page, `/businesses/${bare.id}`);
    await sleep(1500);
    check(!(await page.getByTestId('connect-linked-tickets-card').isVisible().catch(() => false)), `${L}: a business with no correlated ticket draws no card`);
    await cleanCheck(page, `${L} pages`);
  } finally {
    await ctx.close();
    await prisma.connectConnection.deleteMany({ where: { id: c.id } });
    await prisma.monitorAlert.deleteMany({ where: { id: al.id } }).catch(() => {});
    await prisma.endpoint.deleteMany({ where: { id: ep.id } }).catch(() => {});
    await prisma.customer.deleteMany({ where: { id: { in: [ready.id, bare.id] } } }).catch(() => {});
  }
}

/**
 * 0.287 (§294, R11): the kill switch card (asks first, engaged says nothing was deleted, release asks first),
 * the connection page while engaged (the line, no Test or Rotate keys, the live diagnostics), the rotation row,
 * the Asset links card (only when a suggestion exists; Link asks first), and the recorded conflict on the
 * Customers page's Conflicts tab with both choices; axe on each. Nothing contacts a hub.
 */
async function connectLocalUi(browser, f, vp, theme, label) {
  const L = `${label} connect kill switch, conflicts, asset links`;
  const uid = () => randomUUID();
  await prisma.connectConnection.deleteMany({ where: { tenantId: f.tenant.id, name: 'UI Hub local' } });
  await prisma.connectKillSwitch.deleteMany({ where: { tenantId: f.tenant.id } });
  const c = await prisma.connectConnection.create({ data: {
    id: uid(), tenantId: f.tenant.id, name: 'UI Hub local', role: 'initiator', flow: 'code', state: 'active', health: 'connected',
    remoteInstallationId: uid(), remoteAppType: 'clientst0r', remoteDisplayName: 'Example PSA', remoteAppVersion: '9.9.9', remoteBase: 'https://psa.example.com',
    protocolVersion: '1', revision: '1.1', negotiatedExtensions: { 'customer-directory': 1 }, compatibility: { ok: true, code: null, notes: [] },
    remoteCapabilities: [{ name: 'connection:read', risk: 'read', available: true }, { name: 'customers:discover', risk: 'read', available: true }],
    inboundScopes: ['connection:read', 'customers:discover'], outboundScopes: ['connection:read', 'customers:discover'], peerRequestedScopes: ['connection:read', 'customers:discover'],
    lastSuccessAt: new Date(), hostConfirmedAt: new Date(), createdById: f.admin.id, nextRotationAt: new Date(Date.now() + 5 * 86_400_000),
  } });
  const tag = uid().slice(0, 6);
  const biz = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `UI local ${tag}` } });
  const lk = await prisma.connectCustomerLink.create({ data: { id: uid(), tenantId: f.tenant.id, connectionId: c.id, customerId: biz.id, peerInstallation: c.remoteInstallationId, remoteId: 'org-ui-1', linkKey: randomBytes(32).toString('hex'), lastLabel: `UI local base ${tag}`, createdById: f.admin.id } });
  await prisma.connectSyncConflict.create({ data: { id: uid(), tenantId: f.tenant.id, connectionId: c.id, customerId: biz.id, linkId: lk.id, profile: 'customer-directory/1', field: 'name', remoteId: 'org-ui-1', baseValue: `UI local base ${tag}`, localValue: biz.name, remoteValue: `UI there ${tag}`, review: randomBytes(32).toString('hex') } });
  const ep = await prisma.endpoint.create({ data: { tenantId: f.tenant.id, customerId: biz.id, name: `UI-AL-${tag}`.toUpperCase(), hostname: `ui-al-${tag}.corp.example.com`, serialNumber: `UISER${tag}`, platform: 'Windows', status: 'ACTIVE', accessMode: 'COMPANY_WIDE' } });
  const al = await prisma.connectAssetLink.create({ data: { id: uid(), tenantId: f.tenant.id, connectionId: c.id, customerId: biz.id, endpointId: ep.id, peerInstallation: c.remoteInstallationId, remoteAssetId: 'asset-ui-1', basis: ['serial', 'hostname'] } });
  const ctx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, connect local)`, theme);
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    const text = async (loc) => (await loc.innerText().catch(() => '')).replace(/\s+/g, ' ').trim();
    const dlg = page.getByRole('alertdialog').or(page.getByRole('dialog')).first();
    await go(page, '/settings/integrations/connected-applications');
    const card = page.getByTestId('connect-kill-switch');
    await card.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await card.isVisible() && /deletes nothing/.test(await text(card)), `${L}: the Kill switch card says it deletes nothing`, (await text(card)).slice(0, 200));
    await axe('Connected applications with the kill switch card');
    await page.getByTestId('connect-kill-engage').click();
    await dlg.waitFor({ timeout: 10_000 }).catch(() => {});
    check(await dlg.isVisible() && /Nothing is deleted/.test(await text(dlg)), `${L}: stopping asks first and says nothing is deleted`);
    await axe('the kill switch confirmation');
    await page.keyboard.press('Escape');
    await sleep(300);
    check(!(await prisma.connectKillSwitch.findUnique({ where: { tenantId: f.tenant.id } }))?.engaged, `${L}: cancelling engages nothing`);
    await page.getByTestId('connect-kill-engage').click();
    await dlg.waitFor({ timeout: 10_000 }).catch(() => {});
    await dlg.getByRole('button', { name: 'Stop all traffic' }).click().catch(() => {});
    await page.getByTestId('connect-kill-engaged').waitFor({ timeout: 15_000 }).catch(() => {});
    check(await page.getByTestId('connect-kill-engaged').isVisible() && (await prisma.connectKillSwitch.findUnique({ where: { tenantId: f.tenant.id } }))?.engaged === true, `${L}: engaged, and the card says all traffic is stopped`);
    await axe('Connected applications with the kill switch engaged');
    await go(page, `/settings/integrations/connected-applications/${c.id}`);
    await page.getByTestId('connect-diag-live').waitFor({ timeout: 20_000 }).catch(() => {});
    const killed = await text(page.getByTestId('connect-conn-killed'));
    const dg = await text(page.getByTestId('connect-diag-live'));
    check(/nothing is sent to or accepted/.test(killed) && !(await page.getByTestId('connect-action-test').isVisible().catch(() => false)) && !(await page.getByTestId('connect-action-rotate_keys').isVisible().catch(() => false))
      && (await page.getByTestId('connect-action-revoke').isVisible().catch(() => false)), `${L}: the connection says the switch is engaged; no Test or Rotate keys; Revoke stays`, killed.slice(0, 200));
    check(/Last send/.test(dg) && /Last receive/.test(dg) && !/Queue depth/.test(dg) && /customers:discover \(read\)/.test(dg) && /Engaged/.test(dg), `${L}: the live diagnostics: last send and receive, what the other side offers, the switch; no queue drawn where nothing can synchronize`, dg.slice(0, 400));
    check(/Due within 14 days/.test(await text(page.getByTestId('connect-rotation'))), `${L}: the key rotation says it is due`);
    const ac = page.getByTestId('connect-assets');
    await ac.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await ac.isVisible() && /serial number/.test(await text(ac)) && /never a host name or address alone/.test(await text(ac)), `${L}: the Asset links card shows the suggestion and what it rests on`, (await text(ac)).slice(0, 300));
    await axe('the connection page with the kill switch engaged and an asset suggestion');
    await ac.getByRole('button', { name: `Link ${ep.name}` }).click().catch(() => {});
    await dlg.waitFor({ timeout: 10_000 }).catch(() => {});
    check(await dlg.isVisible() && /nothing on the device changes/.test(await text(dlg)), `${L}: Link asks first`);
    await axe('the Link confirmation');
    await dlg.getByRole('button', { name: 'Link' }).click().catch(() => {});
    const linked = await (async () => { for (let i = 0; i < 40; i++) { const r = await prisma.connectAssetLink.findUnique({ where: { id: al.id } }); if (r?.status === 'confirmed') return r; await sleep(250); } return null; })();
    check(linked?.decidedById === f.admin.id, `${L}: a person linked it (and the switch does not stop local work)`);
    await go(page, `/settings/integrations/connected-applications/${c.id}/customers`);
    await page.getByTestId('connect-dir-tab-conflicts').click().catch(() => {});
    const rc = page.getByTestId('connect-dir-recorded-conflicts');
    await rc.waitFor({ timeout: 20_000 }).catch(() => {});
    const rct = await text(rc);
    check(rct.includes(biz.name) && rct.includes(`UI there ${tag}`) && !(await rc.getByTestId('connect-dir-resolve-source').isVisible().catch(() => false)),
      `${L}: the recorded conflict is listed with both names; with the switch engaged no resolve control is drawn`, rct.slice(0, 300));
    await axe('the Conflicts tab with a recorded conflict');
    await go(page, '/settings/integrations/connected-applications');
    // 0.297 (§304): releasing asks to confirm it is you (connect.killswitch.release, on by default), and says so.
    const relBtn = page.getByTestId('connect-kill-release');
    await relBtn.waitFor({ timeout: 15_000 }).catch(() => {});
    check(/\(re-authenticate\)/.test(await text(relBtn)), `${L}: the release button says it asks to confirm it is you`, await text(relBtn));
    await relBtn.click().catch(() => {});
    await dlg.waitFor({ timeout: 10_000 }).catch(() => {});
    check(/confirm it is you/.test(await text(dlg)), `${L}: the release confirmation says you will be asked to confirm it is you`, (await text(dlg)).slice(0, 300));
    await dlg.getByRole('button', { name: 'Release' }).click().catch(() => {});
    const su = stepUpDialog(page);
    const asked = await su.waitFor({ timeout: 10_000 }).then(() => true).catch(() => false);
    check(asked && (await prisma.connectKillSwitch.findUnique({ where: { tenantId: f.tenant.id } }))?.engaged === true, `${L}: releasing opens the step-up dialog, and nothing is released before it`);
    await axe('the step-up dialog for releasing the kill switch');
    if (asked) {
      await su.locator('#stepup-value').fill(PW);
      await su.getByRole('button', { name: 'Confirm' }).click();
      await su.waitFor({ state: 'hidden', timeout: 10_000 }).catch(() => {});
    }
    await page.getByTestId('connect-kill-engage').waitFor({ timeout: 15_000 }).catch(() => {});
    check((await prisma.connectKillSwitch.findUnique({ where: { tenantId: f.tenant.id } }))?.engaged === false && (await prisma.connectConnection.count({ where: { id: c.id } })) === 1, `${L}: released after confirming it is you; the connection is still there`);
    await go(page, `/settings/integrations/connected-applications/${c.id}/customers`);
    await page.getByTestId('connect-dir-tab-conflicts').click().catch(() => {});
    await page.getByTestId('connect-dir-recorded-conflicts').waitFor({ timeout: 20_000 }).catch(() => {});
    const rc2 = page.getByTestId('connect-dir-recorded-conflicts');
    check(await rc2.getByTestId('connect-dir-resolve-source').isVisible().catch(() => false) && await rc2.getByTestId('connect-dir-resolve-local').isVisible().catch(() => false), `${L}: released, both choices are drawn: take the other side's name, keep this one`);
    await axe('the Conflicts tab with its choices');
    // 0.297 (§304): the release's first POST is answered 403 STEP_UP_REQUIRED on purpose (the step-up flow), then retried.
    await cleanCheck(page, `${L} pages`, stepUp403);
  } finally {
    await ctx.close();
    await prisma.connectKillSwitch.deleteMany({ where: { tenantId: f.tenant.id } });
    await prisma.connectConnection.deleteMany({ where: { id: c.id } });
    await prisma.endpoint.deleteMany({ where: { id: ep.id } }).catch(() => {});
    await prisma.customer.deleteMany({ where: { id: biz.id } }).catch(() => {});
  }
}

async function linuxRebootsUi(browser, f, vp, theme, label) {
  const x = f.lx;
  await prisma.linuxReboot.deleteMany({ where: { customerId: x.business.id } });
  await prisma.linuxRebootPolicy.deleteMany({ where: { customerId: x.business.id } });
  await prisma.patchDeployment.deleteMany({ where: { customerId: x.business.id } });
  const now = Date.now();
  await prisma.linuxReboot.createMany({ data: [
    { tenantId: f.tenant.id, customerId: x.business.id, endpointId: x.web.id, basis: 'required', trigger: 'person', state: 'verified', reason: 'kernel update', requestedById: f.owner.id, graceMinutes: 10, rebootRequired: true, kernelRunning: '5.15.0-105-generic', expectedKernel: '5.15.0-107-generic', bootIdBefore: '0d6d3f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6', scheduledFor: new Date(now - 86_400_000), checkedAt: new Date(now - 86_000_000), check: { kernelRunning: '5.15.0-107-generic' }, createdAt: new Date(now - 90_000_000) },
    { tenantId: f.tenant.id, customerId: x.business.id, endpointId: x.web.id, basis: 'authorized', trigger: 'person', state: 'failed', reason: 'maintenance', requestedById: f.owner.id, graceMinutes: 10, rebootRequired: null, kernelRunning: '5.15.0-107-generic', bootIdBefore: '7c1e2d3f-4a5b-4c6d-9e8f-0a1b2c3d4e5f', scheduledFor: new Date(now - 7_200_000), failures: ['boot_id_unchanged'], createdAt: new Date(now - 7_300_000) },
  ] });
  await prisma.patchDeployment.create({ data: {
    tenantId: f.tenant.id, customerId: x.business.id, name: `LX ${sfx} web tier`, updates: [], rings: [{ endpointIds: [x.web.id] }, { endpointIds: [x.old.id] }], staging: 'canary', soakHours: 24, failureThreshold: 0, windowHours: 8, reboot: 'never',
    createdById: f.admin.id, platform: 'linux',
    linux: { schema: 'rem0te-linux-rings/1', kinds: [{ kind: 'canary', name: null }, { kind: 'production', name: null }], siteConcurrency: 1, redundancyGroups: [], requireHealthCheck: true, ringsOpenedAt: [new Date(now).toISOString(), null] },
    // Integration: opened now, not an hour ago, so 0.259's fixture installs on this device (made at setup, some
    // failed on purpose) are before the ring and not its evidence.
  } });
  const ctx = await newContext(browser, vp, theme);
  const L = `${label} linux maintenance`;
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, Linux maintenance)`, theme);
    const posts = [];
    page.on('request', (q) => { if (q.method() === 'POST' && /\/api\/v1\/endpoints\/[^/]+\/(linux-reboot|linux-services\/restart)$/.test(q.url())) posts.push(q.url()); });
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    const text = async (loc) => (await loc.innerText().catch(() => '')).replace(/\s+/g, ' ').trim();

    await go(page, `/endpoints/${x.web.id}?tab=patches`);
    const card = page.getByTestId('linux-reboot');
    await card.waitFor({ timeout: 20_000 }).catch(() => {});
    const t = await text(card);
    check(await card.isVisible() && /Reboot and services/.test(t) && /Reboot requirement not known/.test(t), `${L}: the device's Patches tab shows the reboot card, an unknown requirement in words`, t.slice(0, 300));
    const req = card.getByTestId('linux-reboot-required');
    check(await req.isVisible() && await req.isDisabled() && /management worker has not checked in|approval signer is not set up/.test(await text(card.getByTestId('linux-reboot-required-why'))), `${L}: Reboot is drawn but cannot be pressed here, and says why in the server's words`, await text(card.getByTestId('linux-reboot-required-why')));
    check(/latest scan could not tell which services need a restart|management worker has not checked in|approval signer is not set up/.test(await text(card.getByTestId('linux-restart-why'))), `${L}: Restart services says why it cannot be asked for`, await text(card.getByTestId('linux-restart-why')));
    check(/Verified after reboot/.test(t) && /running 5\.15\.0-107-generic/.test(t) && /Failed reboot/.test(t) && /did not reboot/.test(t), `${L}: the history says each reboot's verification in words`, t.slice(0, 800));
    check((await card.getByRole('button', { name: 'Record recovery' }).count()) === 1, `${L}: a failed reboot offers Record recovery, and nothing that runs anything`);
    await axe('the reboot card');
    check(posts.length === 0, `${L}: nothing was asked for`);
    await cleanCheck(page, `${L} device page`);

    await go(page, '/patching/linux');
    await page.locator('#linux-customer').selectOption(x.business.id);
    await settled(page);
    const rings = page.getByTestId('linux-rings');
    await rings.waitFor({ timeout: 20_000 }).catch(() => {});
    check(/web tier/.test(await text(rings)) && /1 of 2 ring\(s\) open/.test(await text(rings)), `${L}: the Linux deployment is listed with its rings open`, (await text(rings)).slice(0, 300));
    await rings.getByRole('button', { name: new RegExp(`LX ${sfx} web tier`) }).click();
    const dep = page.getByTestId('linux-deployment');
    await dep.waitFor({ timeout: 15_000 }).catch(() => {});
    const dt = await text(dep);
    check(/Canary/.test(dt) && /In progress/.test(dt) && /0 of 1 verified/.test(dt) && /Ring 1 cannot open yet/.test(dt), `${L}: a ring with its gate and progress, and why the next cannot open`, dt.slice(0, 500));
    await axe('a Linux deployment');
    const rb = page.getByTestId('linux-reboots');
    check(/Needs a person/.test(await text(rb)) && /Failed reboot/.test(await text(rb)), `${L}: reboots that need a person are listed`, (await text(rb)).slice(0, 300));
    const pol = page.getByTestId('linux-reboot-policy');
    check(/No policy is set: nothing reboots on its own/.test(await text(pol)), `${L}: no reboot policy is said in words (templates are not defaults)`);
    await pol.getByLabel('Start from a template').selectOption('owner-sunday');
    check(await pol.getByLabel('Time zone').inputValue() === 'America/New_York' && await pol.getByLabel('Starts').inputValue() === '02:00', `${L}: the owner's template loads into labelled fields`);
    await axe('the reboot policy editor');
    await pol.getByRole('button', { name: 'Discard' }).click();
    check(!(await prisma.linuxRebootPolicy.findUnique({ where: { customerId: x.business.id } })), `${L}: discarded, no policy is saved`);
    if (vp === 'phone') await noSideScroll(page, `${L} Linux patching`);
    await shot(page, `${label}-linux-maintenance`);
    await cleanCheck(page, `${L} Linux patching`);
  } finally { await ctx.close(); }
}

/**
 * 0.262 (§265): session recording in the console (sessionRecordingsUi), in a
 * customer of its own. Seeded once, on the first combination: a complete
 * recording of two real segments (JPEG frames this browser draws, wrapped in
 * the "R0SEG1" container and encrypted under this run's SESSION_RECORDING_KEY
 * exactly as the API's RecordingStore writes them), an incomplete one whose
 * segment file is missing on the server, an expired one with nothing kept,
 * and the device's pinned key. Checks: Settings → General → Session
 * recording (the format, the notice, nothing deleted when it is turned off;
 * a customer's own setting saved and cleared, audited), Remote support →
 * Session recordings (each state a word), the device's History tab
 * (recordings, the key, Forget key asked and cancelled), the player (an
 * audited grant, frames decoded and played, the timeline, Download evidence
 * with its own audit row), the unreadable segment said in words, and an
 * expired recording offering nothing to play. axe on each.
 */
async function seedSessionRecordings(page, f) {
  const R = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `REC ${sfx} Recordings` } });
  created.businesses.push(R.id);
  const ep = await prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: R.id, name: `REC-${sfx}-WS`, hostname: `rec-ws-${sfx}`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: '0.262.0', ipAddress: '10.40.0.8',
  } });
  // Real JPEGs, drawn by the browser: four frames, each a different colour and label.
  const jpegs = (await page.evaluate(() => ['#1d4ed8', '#15803d', '#b91c1c', '#6d28d9'].map((c, i) => {
    const cv = document.createElement('canvas'); cv.width = 320; cv.height = 180;
    const g = cv.getContext('2d'); g.fillStyle = c; g.fillRect(0, 0, 320, 180); g.fillStyle = '#fff'; g.font = '32px sans-serif'; g.fillText(`Frame ${i}`, 90, 100);
    return cv.toDataURL('image/jpeg', 0.8).split(',')[1];
  }))).map((b) => Buffer.from(b, 'base64'));
  const container = (frames) => Buffer.concat([Buffer.from('R0SEG1\n', 'latin1'), ...frames.map(([off, j]) => { const h = Buffer.alloc(8); h.writeUInt32BE(off, 0); h.writeUInt32BE(j.length, 4); return Buffer.concat([h, j]); })]);
  const sha = (b) => createHash('sha256').update(b).digest('hex');
  const store = (id, seq, body) => {
    const h = sha(body);
    const nonce = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', Buffer.from(REC_KEY, 'hex'), nonce);
    c.setAAD(Buffer.from(`${id}:${seq}:${h}`, 'utf8'));
    const out = Buffer.concat([Buffer.from('R0ENC1', 'latin1'), nonce, c.update(body), c.final(), c.getAuthTag()]);
    mkdirSync(path.join(REC_DIR, id), { recursive: true, mode: 0o700 });
    writeFileSync(path.join(REC_DIR, id, `${seq}-${h.slice(0, 16)}.seg`), out, { mode: 0o600 });
  };
  const deviceKey = Buffer.alloc(32, 11).toString('base64');
  const now = Date.now();
  const startSha = 'e'.repeat(64);
  const base = (o) => ({
    tenantId: f.tenant.id, customerId: R.id, endpointId: ep.id, mode: 'all', attended: false, attribution: 'none', deviceKey, startStatementSha256: randomBytes(32).toString('hex'),
    startStatement: '{}', fps: 2, retentionDays: 90, lastSha256: startSha, ...o,
  });
  const segs = [container([[0, jpegs[0]], [1000, jpegs[1]]]), container([[2000, jpegs[2]], [3500, jpegs[3]]])];
  const complete = await prisma.sessionRecording.create({ data: base({
    state: 'COMPLETE', startedAt: new Date(now - 3_600_000), endedAt: new Date(now - 3_600_000 + 4_000), endReason: 'session_ended', endVerified: true, endStatement: '{}',
    segmentCount: 2, frameCount: 4, bytes: BigInt(segs[0].length + segs[1].length), lastSha256: sha(segs[1]), expiresAt: new Date(now + 89 * 86_400_000), agentVersion: '0.262.0',
  }) });
  let prev = startSha;
  for (const [seq, body] of segs.entries()) {
    store(complete.id, seq, body);
    await prisma.sessionRecordingSegment.create({ data: { recordingId: complete.id, seq, sha256: sha(body), prevSha256: prev, bytes: body.length, frames: 2, startMs: seq === 0 ? 0 : 2000, endMs: seq === 0 ? 1000 : 3500, statement: '{}' } });
    prev = sha(body);
  }
  // Its one segment's row says stored, but the file is not on the server: the player must say so.
  const lost = container([[0, jpegs[0]]]);
  const broken = await prisma.sessionRecording.create({ data: base({
    state: 'INCOMPLETE', incompleteReason: 'gap', startedAt: new Date(now - 7_200_000), endedAt: new Date(now - 7_200_000 + 2_000), endReason: 'session_ended', endVerified: true, endStatement: '{}',
    segmentCount: 1, frameCount: 1, bytes: BigInt(lost.length), lastSha256: sha(lost), expiresAt: new Date(now + 89 * 86_400_000),
  }) });
  await prisma.sessionRecordingSegment.create({ data: { recordingId: broken.id, seq: 0, sha256: sha(lost), prevSha256: startSha, bytes: lost.length, frames: 1, startMs: 0, endMs: 0, statement: '{}' } });
  const expired = await prisma.sessionRecording.create({ data: base({
    state: 'EXPIRED', startedAt: new Date(now - 100 * 86_400_000), endedAt: new Date(now - 100 * 86_400_000 + 60_000), endReason: 'session_ended', endVerified: true, endStatement: '{}',
    segmentCount: 0, frameCount: 0, expiresAt: new Date(now - 10 * 86_400_000),
  }) });
  await prisma.sessionRecordingDeviceKey.create({ data: { endpointId: ep.id, key: deviceKey, recordingId: complete.id } });
  const fingerprint = createHash('sha256').update(Buffer.from(deviceKey, 'base64')).digest('hex').slice(0, 16).replace(/(.{4})(?!$)/g, '$1-');
  return { business: R, ep, complete, broken, expired, fingerprint };
}

async function sessionRecordingsUi(browser, f, vp, theme, label) {
  const ctx = await newContext(browser, vp, theme);
  const L = `${label} recordings`;
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, session recordings)`, theme);
    if (!f.rec) f.rec = await seedSessionRecordings(page, f);
    const x = f.rec;
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    const text = async (loc) => (await loc.innerText().catch(() => '')).replace(/\s+/g, ' ').trim();
    const audits = (action, id) => prisma.activityLog.count({ where: { action, resourceId: id } });

    // ── Settings → General → Session recording ─────────────────────────────
    await go(page, '/settings');
    const card = page.getByTestId('session-recording-card');
    await card.waitFor({ timeout: 20_000 }).catch(() => {});
    const ct = await text(card);
    check(/timed JPEG still frames \(1–5 a second\), not video; no audio/.test(ct) && /“This session is being recorded”/.test(ct) && /If the notice cannot be shown, nothing is recorded/.test(ct)
      && /deletes nothing already recorded/.test(ct), `${L}: the card says the format, the notice, and that turning it off deletes nothing`, ct.slice(0, 600));
    check(!(await page.getByTestId('session-recording-storage').isVisible().catch(() => false)), `${L}: storage is configured on this API, so no storage notice`);
    check(await page.getByTestId('session-recording-default-form').isVisible(), `${L}: a Platform Admin is offered the MSP default`);
    await card.getByLabel('Customer').selectOption(x.business.id);
    const biz = page.getByTestId('session-recording-business');
    await biz.waitFor({ timeout: 15_000 }).catch(() => {});
    check(/Sessions are not recorded\. \(The MSP default\.\)/.test(await text(biz)), `${L}: a customer with no setting of its own follows the MSP default (off)`, await text(biz));
    await axe('the Session recording card');
    if (vp === 'desktop' && theme === 'light') {
      const form = page.getByTestId('session-recording-customer-form');
      await form.getByLabel('Set for this customer').check();
      await form.getByLabel(/^Unattended sessions only/).check();
      check(/Every session except one started from a support request the person at the device opened/.test(await text(form)), `${L}: unattended is explained`);
      await form.getByLabel('Keep recordings for (days)').fill('30');
      await form.getByLabel('Frames a second').selectOption('2');
      await axe('the customer form, filled');
      await form.getByRole('button', { name: 'Save', exact: true }).click();
      await page.waitForFunction(() => document.querySelector('[data-testid="session-recording-business"]')?.getAttribute('data-mode') === 'unattended', null, { timeout: 15_000 }).catch(() => {});
      const row = await prisma.sessionRecordingSetting.findUnique({ where: { customerId: x.business.id } });
      check(row?.mode === 'unattended' && row.retentionDays === 30 && row.fps === 2 && await audits('SESSION_RECORDING_SETTING_CHANGED', x.business.id) === 1,
        `${L}: saved for the customer (unattended, 30 days, 2 a second) and audited`, JSON.stringify(row));
      await page.getByTestId('session-recording-customer-form').getByLabel('Use the MSP default').check();
      await page.getByTestId('session-recording-customer-form').getByRole('button', { name: 'Save', exact: true }).click();
      await page.waitForFunction(() => document.querySelector('[data-testid="session-recording-business"]')?.getAttribute('data-mode') === 'off', null, { timeout: 15_000 }).catch(() => {});
      check(!(await prisma.sessionRecordingSetting.findUnique({ where: { customerId: x.business.id } })) && await audits('SESSION_RECORDING_SETTING_CHANGED', x.business.id) === 2,
        `${L}: "Use the MSP default" clears the customer's own setting, audited`);
    }
    if (vp === 'phone') await noSideScroll(page, `${L} settings`);
    await cleanCheck(page, `${L} settings`);

    // ── Remote support → Session recordings ─────────────────────────────────
    await go(page, '/sessions/recordings');
    await page.locator('#recordings-customer').selectOption(x.business.id);
    await settled(page);
    const table = page.getByTestId('recordings-table');
    await table.waitFor({ timeout: 15_000 }).catch(() => {});
    const states = await table.getByTestId('recording-state').allInnerTexts();
    const clean = states.map((s) => s.split('.')[0].trim());
    check(clean.length === 3 && ['Complete', 'Incomplete — segment missing', 'Expired'].every((w) => clean.includes(w)), `${L}: the list shows each state as a word`, JSON.stringify(clean));
    check(/REC-.*-WS/.test(await text(table)) && new RegExp(`REC ${sfx} Recordings`).test(await text(table)), `${L}: each row names its device and customer`);
    await axe('the recordings list');
    if (vp === 'phone') await noSideScroll(page, `${L} list`);
    await shot(page, `${label}-recordings-list`);
    await cleanCheck(page, `${L} list`);

    // ── The device's History tab ─────────────────────────────────────────────
    await go(page, `/endpoints/${x.ep.id}?tab=history`);
    const sec = page.getByTestId('device-recordings');
    await sec.waitFor({ timeout: 20_000 }).catch(() => {});
    await settled(page);
    check(await sec.getByTestId('recording-row').count() === 3, `${L}: the device's History tab lists its three recordings`);
    check((await text(page.getByTestId('device-recording-key-fingerprint'))) === x.fingerprint, `${L}: the pinned recording key's fingerprint is shown`, await text(page.getByTestId('device-recording-key-fingerprint')));
    await axe('the device\'s recordings section');
    await page.getByTestId('device-recording-forget-key').click();
    const ask = page.getByRole('dialog');
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    check(/Forget this device’s recording key\?/.test(await text(ask)), `${L}: Forget key asks in the console's dialog`, await text(ask));
    await axe('the Forget key dialog');
    await ask.getByRole('button', { name: 'Cancel', exact: true }).click();
    await ask.waitFor({ state: 'detached', timeout: 5_000 }).catch(() => {});
    check(!!(await prisma.sessionRecordingDeviceKey.findUnique({ where: { endpointId: x.ep.id } })), `${L}: cancelled, the key stays pinned`);
    if (vp === 'phone') await noSideScroll(page, `${L} device`);
    await cleanCheck(page, `${L} device`);

    // ── The player ───────────────────────────────────────────────────────────
    const viewed = await audits('SESSION_RECORDING_VIEWED', x.complete.id);
    await go(page, `/sessions/recordings/${x.complete.id}`);
    const img = page.getByTestId('recording-frame');
    await img.waitFor({ timeout: 20_000 }).catch(() => {});
    await page.waitForFunction(() => /2 read\./.test(document.querySelector('[data-testid="recording-load-state"]')?.textContent ?? ''), null, { timeout: 20_000 }).catch(() => {});
    const decoded = await img.evaluate((el) => el.complete && el.naturalWidth === 320).catch(() => false);
    check(decoded, `${L}: the first frame is decoded from the segment and shown`);
    check(await audits('SESSION_RECORDING_VIEWED', x.complete.id) === viewed + 1, `${L}: opening the player wrote exactly one audited grant`);
    const pt = await text(page.getByTestId('session-recording-page'));
    check(/Frames recorded at 2 per second; not video; no audio/.test(pt) && /Complete: every segment verified/.test(pt) && /The list reads as one unbroken chain/.test(pt) && /Received and verified/.test(pt) && pt.includes(x.fingerprint),
      `${L}: the player says the format, the state's words and the chain's facts`, pt.slice(0, 800));
    check(await page.locator('[data-testid="recording-segments-bar"] [data-status="ok"]').count() === 2 && /0:00 \/ 0:04/.test(await text(page.getByTestId('recording-time'))),
      `${L}: the timeline marks both segments and gives the whole length`, await text(page.getByTestId('recording-time')));
    await page.getByTestId('recording-play').click();
    await page.waitForFunction(() => Number(document.querySelector('[data-testid="recording-frame"]')?.getAttribute('data-offset')) >= 1000, null, { timeout: 10_000 }).catch(() => {});
    check(Number(await img.getAttribute('data-offset')) >= 1000, `${L}: Play moves through the frames at their offsets`);
    await page.getByTestId('recording-scrubber').fill('3600');
    check(await img.getAttribute('data-offset') === '3500', `${L}: the scrubber shows the frame at that time`, await img.getAttribute('data-offset'));
    await axe('the player');
    if (vp === 'desktop' && theme === 'light') {
      const [dl] = await Promise.all([page.waitForEvent('download', { timeout: 20_000 }), page.getByTestId('recording-download').click()]);
      const file = await dl.path().catch(() => null);
      let bundle = null;
      try { bundle = JSON.parse(readFileSync(file, 'utf8')); } catch { /* checked below */ }
      check(bundle?.schema === 'rem0te-recording-bundle/1' && bundle.segments?.length === 2 && await audits('SESSION_RECORDING_DOWNLOADED', x.complete.id) === 1,
        `${L}: Download evidence fetches the bundle (two segments) with its own audited grant`, JSON.stringify(bundle)?.slice(0, 200));
    }
    if (vp === 'phone') await noSideScroll(page, `${L} player`);
    await shot(page, `${label}-recording-player`);
    await cleanCheck(page, `${L} player`);

    // A segment the server cannot read: said in words, never half-played.
    await go(page, `/sessions/recordings/${x.broken.id}`);
    const errs = page.getByTestId('recording-segment-errors');
    await errs.waitFor({ timeout: 20_000 }).catch(() => {});
    check(/Segment 0 could not be read\./.test(await text(errs)) && /None of this recording’s segments could be read/.test(await text(page.getByTestId('recording-player'))) && /Incomplete — segment missing/.test(await text(page.getByTestId('session-recording-page'))),
      `${L}: an unreadable segment is said in words, with the incomplete state`, await text(page.getByTestId('recording-player')));
    await axe('a recording that cannot be read');
    await cleanCheck(page, `${L} unreadable segment`, (p) => p.kind === 'http' && p.status === 503 && p.code === 'RECORDING_UNREADABLE' && /\/segments\/0\?/.test(p.url));

    // An expired recording: its state, and nothing to play or download.
    const grants = await prisma.sessionRecordingAccess.count({ where: { recordingId: x.expired.id } });
    await go(page, `/sessions/recordings/${x.expired.id}`);
    await page.getByTestId('recording-not-playable').waitFor({ timeout: 20_000 }).catch(() => {});
    check(await page.getByTestId('recording-not-playable').isVisible() && !(await page.getByTestId('recording-player').count()) && !(await page.getByTestId('recording-download').count())
      && await prisma.sessionRecordingAccess.count({ where: { recordingId: x.expired.id } }) === grants && /Expired: deleted at the end of its retention/.test(await text(page.getByTestId('session-recording-page'))),
    `${L}: an expired recording shows its state only: no player, no download, no grant asked`);
    await axe('an expired recording');
    await cleanCheck(page, `${L} expired`);
  } finally { await ctx.close(); }
}

/**
 * 0.266 (§269): remediation rules. A rule and an alert with its attempts are
 * written directly (this suite's API has no approval signer, so nothing can be
 * proposed or approved here; e2e-auto-remediation proves that path). The list
 * shows the customer's switch and the rule; New rule is not drawn while the
 * signer cannot take one, and the page says why; the rule's page lists every
 * attempt in words; the alert's detail shows its attempts. Nothing is asked of
 * the server that changes anything. axe on each.
 */
async function autoRemediationUi(browser, f, vp, theme, label) {
  const ruleId = randomBytes(16).toString('hex');
  const now = Date.now();
  await prisma.autoRemediationRule.deleteMany({ where: { customerId: f.A.id } });
  await prisma.monitorAlert.deleteMany({ where: { endpointId: f.main.id, ruleKey: 'svc-spooler-ui' } });
  const doc = {
    schema: 'rem0te-remediation-rule/1', ruleId, name: `${TAG} Restart the spooler`, businessId: f.A.id, businessName: f.A.name,
    trigger: { monitorKey: 'svc-spooler-ui', kinds: [], minSeverity: 'WARNING' }, scope: { kind: 'business' }, workstationsOnly: false,
    task: { kind: 'service', params: { service: 'Spooler', displayName: 'Print Spooler', op: 'restart' } },
    limits: { cooldownMinutes: 30, maxAttemptsPerAlert: 2, maxPerHour: 5, maxPerDevicePerDay: 4 }, verifyMinutes: 10,
    createdAt: new Date(now - 3_600_000).toISOString(), expiresAt: new Date(now + 29 * 86_400_000).toISOString(),
    createdBy: { userId: f.owner.id, name: 'UI owner' }, reason: 'The spooler stops after driver updates',
  };
  await prisma.autoRemediationRule.create({ data: {
    id: ruleId, tenantId: f.tenant.id, customerId: f.A.id, name: doc.name, taskKind: 'service', monitorKey: 'svc-spooler-ui', document: doc, digest: 'd'.repeat(64),
    status: 'ACTIVE', mode: 'live', approvalUrl: 'http://127.0.0.1:9/approve/remediation/none', approvals: [{ name: 'Olivia', role: 'approver', at: new Date(now - 3_000_000).toISOString() }, { name: 'Quinn', role: 'approver', at: new Date(now - 2_900_000).toISOString() }],
    expiresAt: new Date(doc.expiresAt), createdById: f.owner.id,
  } });
  const alert = await prisma.monitorAlert.create({ data: {
    tenantId: f.tenant.id, customerId: f.A.id, endpointId: f.main.id, ruleKey: 'svc-spooler-ui', kind: 'SERVICE_STOPPED', dedupKey: `svc-spooler-ui|${f.main.id}|${sfx}`, severity: 'WARNING',
    state: 'OPEN', title: `${f.main.name}: service Spooler is stopped`, detail: { service: 'Spooler', status: 'Stopped' }, firstSeenAt: new Date(now - 1_800_000), lastSeenAt: new Date(now - 60_000),
  } });
  const jobA = randomBytes(16).toString('hex'), jobB = randomBytes(16).toString('hex');
  await prisma.autoRemediationAttempt.createMany({ data: [
    { ruleId, customerId: f.A.id, endpointId: f.main.id, alertId: alert.id, attempt: 0, state: 'dry_run', code: 'would_run', message: `Dry run: would restart the Windows service Spooler ("Print Spooler") on ${f.main.name} (attempt 1 of 2). Nothing was run.`, createdAt: new Date(now - 1_700_000) },
    { ruleId, customerId: f.A.id, endpointId: f.main.id, alertId: alert.id, attempt: 1, state: 'not_cleared', code: 'still_open', message: 'Remediation did not clear the alert: the monitor still reported the problem 10 minute(s) after the action.', jobId: jobA, resultAt: new Date(now - 1_500_000), verifyBy: new Date(now - 900_000), finishedAt: new Date(now - 890_000), createdAt: new Date(now - 1_600_000) },
    { ruleId, customerId: f.A.id, endpointId: f.main.id, alertId: alert.id, attempt: 2, state: 'not_cleared', code: 'still_open', message: 'Remediation did not clear the alert: the monitor still reported the problem 10 minute(s) after the action.', jobId: jobB, resultAt: new Date(now - 600_000), verifyBy: new Date(now - 60_000), finishedAt: new Date(now - 50_000), createdAt: new Date(now - 700_000) },
    { ruleId, customerId: f.A.id, endpointId: f.main.id, alertId: alert.id, attempt: 0, state: 'escalated', code: 'escalated', message: `Automatic remediation tried 2 time(s) on ${f.main.name} and did not clear the alert. It is left for a person.`, createdAt: new Date(now - 40_000) },
  ] });
  const ctx = await newContext(browser, vp, theme);
  const L = `${label} remediation`;
  try {
    const page = await signIn(ctx, f.owner.email, `${label} (owner, remediation)`, theme);
    const writes = [];
    page.on('request', (q) => { if (q.method() === 'POST' && /\/api\/v1\/automation\/remediation/.test(q.url())) writes.push(q.url()); });
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    const text = async (loc) => (await loc.innerText().catch(() => '')).replace(/\s+/g, ' ').trim();

    await go(page, '/automation/remediation');
    const list = page.getByTestId('remediation-list');
    await list.waitFor({ timeout: 20_000 }).catch(() => {});
    const lt = await text(list);
    check(lt.includes(`${TAG} Restart the spooler`) && /Approved/.test(lt) && /Live/.test(lt) && /0 cleared · 2 did not · 1 dry run/.test(lt), `${L}: the rule is listed with its standing, its mode and its attempts in words`, lt.slice(0, 400));
    const sw = page.getByTestId('remediation-switch');
    check(await sw.isVisible() && await sw.getAttribute('data-enabled') === '0' && /Off by default/.test(await text(sw)) && await page.getByTestId('remediation-turn-on').isVisible(), `${L}: the customer's switch says Off, off by default, and the owner may turn it on`, await text(sw));
    check(await page.getByTestId('remediation-not-ready').isVisible() && (await page.getByTestId('remediation-new').count()) === 0, `${L}: with no approval signer, New rule is not drawn and the page says why`, await text(page.getByTestId('remediation-not-ready')));
    await axe('the remediation rules list');
    if (vp === 'phone') await noSideScroll(page, `${L} list`);
    await cleanCheck(page, `${L} list`);

    await go(page, `/automation/remediation/${ruleId}`);
    const det = page.getByTestId('remediation-rule');
    await det.waitFor({ timeout: 20_000 }).catch(() => {});
    const dt = await text(det);
    check(/Restart the Windows service Spooler/.test(dt) && /When the monitor "svc-spooler-ui" is open at warning severity or above/.test(dt) && /approved by Olivia, Quinn/.test(dt), `${L}: the rule's page says when, what and who approved it`, dt.slice(0, 500));
    check(/remediation is off for/.test(await text(page.getByTestId('remediation-business-off'))), `${L}: it says the customer has automatic remediation off, so the rule does nothing`);
    const at = await text(page.getByTestId('remediation-attempts'));
    check(/Dry run: would have run/.test(at) && (at.match(/Did not clear the alert/g) ?? []).length === 2 && /Left for a person/.test(at) && /#1/.test(at) && /#2/.test(at), `${L}: every attempt is listed, each state a word`, at.slice(0, 600));
    check(await page.getByTestId('remediation-dry-run').isVisible() && await page.getByTestId('remediation-revoke').isVisible(), `${L}: the owner may switch it back to a dry run or revoke it`);
    await axe('a remediation rule');
    await page.getByTestId('remediation-revoke').click();
    check(await page.getByTestId('remediation-revoke-confirm').isDisabled(), `${L}: revoking needs a reason first`);
    await axe('the revoke prompt');
    await page.getByRole('button', { name: 'Cancel' }).click();
    if (vp === 'phone') await noSideScroll(page, `${L} rule`);
    await cleanCheck(page, `${L} rule`);

    await go(page, `/alerts?alert=${alert.id}`);
    const sect = page.getByTestId('alert-remediation');
    await sect.waitFor({ timeout: 20_000 }).catch(() => {});
    const st = await text(sect);
    check(/Automatic remediation/.test(st) && /Left for a person/.test(st) && /never because the action finished/.test(st) && st.includes(`${TAG} Restart the spooler`), `${L}: the alert's detail lists its attempts and the rule`, st.slice(0, 400));
    await axe('the alert\'s automatic remediation');
    check(writes.length === 0, `${L}: nothing was asked of the server`, writes.join(', '));
    await shot(page, `${label}-remediation`);
    await cleanCheck(page, `${L} alert`);
  } finally {
    await ctx.close();
    await prisma.autoRemediationRule.deleteMany({ where: { id: ruleId } });
    await prisma.monitorAlert.deleteMany({ where: { id: alert.id } });
  }
}

/**
 * 0.277 (§283, §284): Patching → Linux overview and the report's print view.
 * The Linux customer's row (compliance with unknown counted apart), the
 * notices and the calendar, the export buttons, then the print view, whose
 * one read the server records in the audit log (REPORT_EXPORTED, format
 * print). Nothing is asked for. Axe on each.
 */
async function linuxOverviewUi(browser, f, vp, theme, label) {
  const x = f.lx;
  const linuxDevices = await prisma.endpoint.count({ where: { customerId: x.business.id, status: { not: 'ARCHIVED' }, platform: { startsWith: 'linux', mode: 'insensitive' } } });
  const ctx = await newContext(browser, vp, theme);
  const L = `${label} Linux overview`;
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, Linux overview)`, theme);
    const posts = [];
    page.on('request', (q) => { if (q.method() !== 'GET' && /\/api\/v1\/linux-overview\//.test(q.url())) posts.push(q.url()); });
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    const text = async (loc) => (await loc.innerText().catch(() => '')).replace(/\s+/g, ' ').trim();
    await go(page, '/patching/linux/overview');
    await page.locator('#linux-overview-customer').selectOption(x.business.id);
    await settled(page);
    const sum = page.getByTestId('linux-overview-summary');
    await sum.waitFor({ timeout: 20_000 }).catch(() => {});
    const row = sum.getByTestId('linux-overview-row').first();
    await row.waitFor({ timeout: 15_000 }).catch(() => {});
    const rt = await text(row);
    check(rt.includes(x.business.name) && new RegExp(`of ${linuxDevices} compliant`).test(rt) && /Linux device\(s\)/.test(rt), `${L}: the customer's row says how many of its ${linuxDevices} Linux devices are compliant`, rt.slice(0, 400));
    check(/counted as not compliant/.test(await text(page.getByTestId('linux-overview-totals'))) && /transcribed|CI containers/.test(await text(page.getByTestId('linux-overview-unproven'))), `${L}: unknown is counted as not compliant, and the page says what is not proven`);
    check(await page.getByTestId('linux-overview-notices').count() === 1 && await page.getByTestId('linux-overview-calendar').count() === 1, `${L}: the notices and the maintenance calendar are drawn`);
    check(await page.getByTestId('linux-overview-export').getByRole('button', { name: 'Export CSV' }).count() === 1 && await page.getByTestId('linux-overview-print-link').count() === 1, `${L}: the CSV export and the print view are offered`);
    await axe('the overview');
    const before = await prisma.activityLog.count({ where: { action: 'REPORT_EXPORTED', resourceId: 'linux-patching' } });
    await page.getByTestId('linux-overview-print-link').click();
    await page.waitForURL(/\/patching\/linux\/report/, { timeout: 15_000 }).catch(() => {});
    await settled(page);
    const tbl = page.getByTestId('linux-report-table');
    await tbl.waitFor({ timeout: 20_000 }).catch(() => {});
    const rows = await page.getByTestId('linux-report-row').count();
    check(rows === linuxDevices && /recorded in the audit log/.test(await text(page.getByTestId('linux-report-print'))), `${L}: the print view lists every Linux device of the customer and says it is recorded`, `${rows} of ${linuxDevices}`);
    const after = await prisma.activityLog.findMany({ where: { action: 'REPORT_EXPORTED', resourceId: 'linux-patching' }, orderBy: { createdAt: 'desc' }, take: 1 });
    const wrote = (await prisma.activityLog.count({ where: { action: 'REPORT_EXPORTED', resourceId: 'linux-patching' } })) - before;
    check(wrote === 1 && after[0]?.metadata?.format === 'print', `${L}: opening the print view wrote one audit row (format print)`, `${wrote} row(s), format ${after[0]?.metadata?.format}`);
    await axe('the print view');
    check(posts.length === 0, `${L}: nothing but reads`, posts.join(', '));
    if (vp === 'phone') await noSideScroll(page, `${L} print view`);
    await shot(page, `${label}-linux-report`);
    await cleanCheck(page, `${L} print view`);
  } finally {
    await ctx.close();
  }
}

/**
 * 0.275 (§278–§280): Patching → Proxmox VE. A cluster discovered from the
 * worker's own reading of the transcribed three-node fixture (golden.json),
 * pve1 linked to the Linux customer's WEB device, its guests, and a halted
 * rolling maintenance. The cluster card says quorum, QDevice, HA and Ceph in
 * words and what entering maintenance would meet now; the panel shows the
 * halt and Resume; a container says its method and what it can do. Nothing
 * is asked for. Axe on each.
 */
async function proxmoxUi(browser, f, vp, theme, label) {
  const x = f.lx;
  await prisma.pveCluster.deleteMany({ where: { customerId: x.business.id } });
  const golden = JSON.parse(readFileSync(path.join(ROOT, 'tools/windows-installer/internal/pve/testdata/golden.json'), 'utf8'));
  const d = golden.find((g) => g.scenario === 'cluster3').discovery;
  const now = new Date();
  const disc = { ...d, endpointId: x.web.id, discoveredAt: now.toISOString() };
  // 0.276 (§281): with a backup policy, graded against the transcribed backups (2026-12-21: old by the real clock).
  const c = await prisma.pveCluster.create({ data: { tenantId: f.tenant.id, customerId: x.business.id, key: 'cluster:lab', name: 'lab', standalone: false, discovery: disc, discoveredAt: now, sourceEndpointId: x.web.id,
    backupPolicy: { schema: 'rem0te-pve-backup-policy/1', maxAgeHours: 24, requireVerified: false, rollouts: true, guestInstalls: true, snapshotHours: null } } });
  for (const n of d.nodes) await prisma.pveNode.create({ data: { tenantId: f.tenant.id, customerId: x.business.id, clusterId: c.id, name: n.name, endpointId: n.name === 'pve1' ? x.web.id : null, discoveredAt: n.name === 'pve1' ? now : null } });
  for (const g of d.guests) {
    await prisma.pveGuest.create({ data: { tenantId: f.tenant.id, customerId: x.business.id, clusterId: c.id, kind: g.kind, vmid: g.vmid, node: g.node, name: g.name, status: g.status, template: g.template, lock: g.lock, haState: g.haState,
      unprivileged: g.detail?.unprivileged ?? null, ostype: g.detail?.ostype ?? null, hwaddrs: g.detail?.hwaddrs ?? [], lastSeenAt: now, ...(g.vmid === 200 ? { fingerprint: 'c'.repeat(64) } : {}) } });
  }
  await prisma.pveRollout.create({ data: { tenantId: f.tenant.id, customerId: x.business.id, clusterId: c.id, state: 'halted', current: 1, step: 'enter',
    policy: { schema: 'rem0te-pve-rollout/1', order: ['pve1', 'pve2', 'pve3'], vmPolicy: 'migrate', ctPolicy: 'operator', downtime: false, reboot: 'if_required', graceMinutes: 5, soakMinutes: 30, install: true },
    haltCode: 'CEPH_NOT_HEALTHY', haltReason: 'Enter maintenance (evacuate) on pve2: refused — Ceph reports HEALTH_WARN (OSD_DOWN)', haltedAt: now, requestedById: f.admin.id, reason: 'December maintenance',
    events: [{ at: new Date(now - 3_600_000).toISOString(), node: null, step: null, kind: 'created', detail: 'order pve1 → pve2 → pve3' }, { at: now.toISOString(), node: 'pve2', step: 'enter', kind: 'halted', detail: 'CEPH_NOT_HEALTHY: Ceph reports HEALTH_WARN' }] } });
  const ctx = await newContext(browser, vp, theme);
  const L = `${label} Proxmox VE`;
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, Proxmox VE)`, theme);
    const posts = [];
    page.on('request', (q) => { if (q.method() === 'POST' && /\/api\/v1\/(proxmox|endpoints\/[^/]+\/proxmox)\//.test(q.url())) posts.push(q.url()); });
    const axe = async (what) => {
      const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}`, nodes: 0, sample: '' }]);
      check(found.length === 0, `${L}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    const text = async (loc) => (await loc.innerText().catch(() => '')).replace(/\s+/g, ' ').trim();
    await go(page, '/patching/proxmox');
    await page.locator('#proxmox-customer').selectOption(x.business.id);
    await settled(page);
    const card = page.getByTestId('proxmox-cluster');
    await card.first().waitFor({ timeout: 20_000 }).catch(() => {});
    const t = await text(card.first());
    check(/Cluster lab/.test(t) && /Quorate/.test(t) && /No QDevice/.test(t) && /Ceph healthy/.test(t) && /HA quorum OK/.test(t) && /Halted: needs a person/.test(t), `${L}: the cluster card says quorum, QDevice, Ceph, HA and the halted maintenance in words`, t.slice(0, 400));
    check(/Every safety rule passes/.test(await text(card.first().getByTestId('proxmox-node-safety').first())) && (await card.first().getByRole('button', { name: 'Discover' }).count()) === 1,
      `${L}: pve1 could enter maintenance now, and only the node with a worker offers Discover`, await text(card.first()));
    check(/No worker on this node/.test(t), `${L}: a node without a worker says so, with no button`);
    check(/transcribed/.test(await text(page.getByTestId('proxmox-unproven'))) && /real PVE lab/.test(await text(page.getByTestId('proxmox-unproven'))), `${L}: the page says it is simulated and what it needs`);
    await axe('the cluster card');
    await card.first().getByRole('button', { name: 'Guests and maintenance' }).click();
    const ro = page.getByTestId('proxmox-rollout');
    await ro.waitFor({ timeout: 15_000 }).catch(() => {});
    const rt = await text(ro);
    check(/Halted/.test(rt) && /ceph not healthy/.test(rt) && /pve1 \(done\) → pve2 \(now\) → pve3/.test(rt) && (await ro.getByRole('button', { name: 'Resume' }).count()) === 1,
      `${L}: the halted maintenance shows where and why it stopped, and offers Resume`, rt.slice(0, 400));
    const guests = page.getByTestId('proxmox-guests');
    const gt = await text(guests);
    check(/Container 200/.test(gt) && /Method B: from its node/.test(gt) && /Template/.test(gt) && /The worker inside the VM/.test(gt), `${L}: the guests say how each is patched, templates included`, gt.slice(0, 400));
    await axe('the guests and the halted maintenance');
    // 0.276 (§281): the cluster's backups and its policy, a snapshot, a backup and a verified backup apart, unknown said.
    const bk = page.getByTestId('proxmox-backups');
    const bt = await text(bk);
    check(/0 recent, 4 too old, 1 with none found, 0 not verified, 0 not known/.test(bt) && /No backup job covers: 102/.test(bt) && /pbs \(pbs, shared/.test(bt)
      && /Required: a backup at most 24 h old/.test(bt) && /never restores/.test(bt) && /mp0/.test(bt) && (await bk.getByRole('button', { name: 'Save backup policy' }).count()) === 1,
      `${L}: the Backups card grades every guest against the policy, names the guest no job covers and the volume left out, says nothing is a tested restore, and offers the policy to an approver`, bt.slice(0, 500));
    await axe('the cluster\'s backups and its policy');
    await guests.getByRole('button', { name: 'Open container 200' }).click();
    const gp = page.getByTestId('proxmox-guest-panel');
    await gp.waitFor({ timeout: 15_000 }).catch(() => {});
    const pt = await text(gp);
    check(/Container 200 dns/.test(pt) && /unprivileged/.test(pt) && /Not scanned from its node yet/.test(pt), `${L}: the container panel says its identity, privilege and that it has no scan`, pt.slice(0, 300));
    check((await gp.getByRole('button', { name: 'Snapshot', exact: true }).count()) === 1 && /Snapshots taken by Rem0te/.test(pt) && /None yet/.test(pt), `${L}: the container offers Snapshot (0.276) and lists none taken yet`, pt.slice(0, 400));
    await axe('a container');
    check(posts.length === 0, `${L}: nothing was asked for`, posts.join(', '));
    if (vp === 'phone') await noSideScroll(page, `${L} Proxmox VE`);
    await shot(page, `${label}-proxmox`);
    await cleanCheck(page, `${L} Proxmox VE`);
  } finally {
    await ctx.close();
    await prisma.pveCluster.deleteMany({ where: { customerId: x.business.id } }).catch(() => {});
  }
}

/**
 * The signed-out pages drawn on the branding accent — the login page's brand
 * band and the public Quick Connect page's step numbers (and download
 * buttons, when a client is configured) — pick black or white by luminance:
 * 4.5:1 on a pale, a dark and the default accent. Quick Connect is switched
 * on for the check and put back.
 */
async function accentPages(browser, f, theme, label) {
  const qc = await prisma.platformSettings.findUnique({ where: { id: 'singleton' }, select: { quickConnectEnabled: true } });
  await prisma.platformSettings.upsert({ where: { id: 'singleton' }, create: { id: 'singleton', quickConnectEnabled: true }, update: { quickConnectEnabled: true } });
  const ctx = await newContext(browser, 'desktop', theme);
  const page = await ctx.newPage();
  instrument(page);
  try {
    for (const accent of ['#FDE68A', '#1E3A8A', '#3B82F6']) {
      await setAccent(f.tenant.id, accent);
      const want = `rgb(${parseInt(accent.slice(1, 3), 16)}, ${parseInt(accent.slice(3, 5), 16)}, ${parseInt(accent.slice(5, 7), 16)})`;
      await go(page, '/login');
      const band = page.locator('[data-accent-band]');
      await band.waitFor({ timeout: 15_000 }).catch(() => {});
      const b = await band.evaluate((el) => ({ bg: getComputedStyle(el).backgroundColor, title: getComputedStyle(el.querySelector('.font-semibold') ?? el).color, icon: getComputedStyle(el.querySelector('svg') ?? el).color })).catch(() => null);
      const rt = b ? contrast(b.title, b.bg) : 0, ri = b ? contrast(b.icon, b.bg) : 0;
      check(b?.bg === want && rt >= 4.5 && ri >= 4.5, `${label}: on accent ${accent} the login page's brand band title is ${rt.toFixed(2)}:1 and its mark ${ri.toFixed(2)}:1 (WCAG AA is 4.5:1)`, JSON.stringify(b));
      await go(page, '/quick');
      const inks = page.locator('[data-accent-ink]');
      await inks.first().waitFor({ timeout: 15_000 }).catch(() => {});
      const q = await inks.evaluateAll((els) => els.map((el) => ({ bg: getComputedStyle(el).backgroundColor, ink: getComputedStyle(el).color, text: el.textContent.trim().slice(0, 30) })));
      const worst = q.length ? Math.min(...q.map((x) => contrast(x.ink, x.bg))) : 0;
      check(q.length >= 4 && q.every((x) => x.bg === want) && worst >= 4.5,
        `${label}: on accent ${accent} Quick Connect's ${q.length} step numbers and buttons are at least ${worst.toFixed(2)}:1`, JSON.stringify(q));
      if (accent === '#FDE68A') await shot(page, `${label}-quick-pale-accent`);
    }
    await cleanCheck(page, `${label} login and Quick Connect on branding accents`);
  } finally {
    await ctx.close();
    await restoreBranding();
    await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { quickConnectEnabled: qc?.quickConnectEnabled ?? false } }).catch(() => {});
  }
}

/**
 * 0.89 (UX P1-3): the device list. Two devices with one name in two customers
 * each say which customer and site they are, at every width; on a phone every
 * row does, the toolbar is one row and no name hides under the sticky Connect
 * column; the built-in views set the server's own filters; a star from the row
 * menu puts a device in "My favourites" and taking it off takes it out; the
 * density control is a toggle named for what it does.
 */
async function deviceListP13(page, f, vp, label) {
  const twin = `${TAG}-TWIN-${label.replace('/', '-').toUpperCase()}`;
  const mkTwin = (biz) => prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: biz.id, name: twin, hostname: `${twin.toLowerCase()}.corp.example.com`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: false, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(Date.now() - 86400_000), deviceClass: 'WORKSTATION', agentVersion: '0.33.0',
  } });
  const twins = [await mkTwin(f.A), await mkTwin(f.B)];
  try {
    await go(page, '/endpoints');
    const search = page.locator('input[aria-label="Search devices"]');
    await search.fill(twin);
    const n = await rowsSettle(page, 2);
    const where = await page.locator('[data-testid="device-where"]').evaluateAll((els) => els.map((e) => ({ text: e.textContent ?? '', shared: e.getAttribute('data-shared'), shown: e.getBoundingClientRect().height > 0 })));
    check(n === 2 && where.length === 2 && where.every((w) => w.shared === 'true' && w.shown)
      && where.some((w) => w.text.includes(`${TAG} Acme`)) && where.some((w) => w.text.includes(`${TAG} Birch`)),
    `${label}: two devices named alike each show their customer (and site) under the name (directive §9)`, JSON.stringify(where));
    const links = await page.locator(`table a[data-testid="device-name"]`).evaluateAll((els) => els.map((e) => e.getAttribute('href')));
    check(new Set(links).size === 2 && twins.every((t) => links.includes(`/endpoints/${t.id}`)), `${label}: …and each still opens by its own id`, links.join(', '));

    await search.fill(`${TAG}-WS`);
    await rowsSettle(page, 5);
    const ws = await page.locator('[data-testid="device-where"]').evaluateAll((els) => els.map((e) => ({ shared: e.getAttribute('data-shared'), shown: e.getBoundingClientRect().height > 0 })));
    if (vp === 'phone') {
      check(ws.length === 5 && ws.every((w) => w.shown), `${label}: on a phone every row names its customer under the device (the Customer column is hidden)`, JSON.stringify(ws));
      const geo = await page.evaluate(() => {
        const tb = document.querySelector('[data-testid="device-toolbar"]');
        const vis = [...tb.querySelectorAll('button, input')].filter((e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; });
        let covered = 0;
        for (const tr of document.querySelectorAll('tbody tr')) {
          const a = tr.querySelector('[data-testid="device-name"]')?.getBoundingClientRect(); const c = tr.lastElementChild?.getBoundingClientRect();
          if (a && c && a.right > c.left + 1) covered++;
        }
        return { rows: new Set(vis.map((e) => Math.round(e.getBoundingClientRect().top))).size, controls: vis.length, covered };
      });
      check(geo.rows === 1 && geo.controls === 4, `${label}: the toolbar is one row — search, Filters, Views and a menu (F-21)`, JSON.stringify(geo));
      check(geo.covered === 0, `${label}: no device name hides under the sticky Connect column`, JSON.stringify(geo));
    } else {
      check(ws.length === 5 && ws.every((w) => !w.shown), `${label}: on a desktop a name nobody else has needs no customer line (the Customer column says it)`, JSON.stringify(ws));
      const dens = page.locator('[data-testid="density-toggle"]');
      const before = await dens.getAttribute('aria-pressed');
      await dens.click();
      const after = await dens.getAttribute('aria-pressed');
      check((await dens.innerText()).trim() === 'Compact rows' && before !== after, `${label}: density is a toggle named "Compact rows", its state in aria-pressed (F-21)`, `${before} → ${after}`);
      await dens.click();
    }

    // Built-in views: the server's own filters, in the address bar.
    const views = page.locator('[data-testid="views-menu"]');
    // Wait for the view to be applied (it empties the search box) before typing a search, or the reset wipes what was typed.
    const openBuiltin = async (id) => {
      await views.click();
      const item = page.locator(`[role="menu"] [data-testid="builtin-${id}"]`);
      const name = (await item.innerText()).trim();
      await item.click();
      await page.waitForFunction((n) => document.querySelector('[data-testid="views-menu"]')?.getAttribute('aria-label') === n
        && (document.querySelector('input[aria-label="Search devices"]')?.value ?? '') === '', name, { timeout: 10_000 }).catch(() => {});
      await settled(page);
    };
    await views.click();
    const offered = await page.locator('[role="menu"] [data-testid^="builtin-"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-testid')));
    const notOffered = await page.locator('[role="menu"] [data-testid="builtin-not-offered"]').innerText().catch(() => '');
    await page.keyboard.press('Escape');
    check(['favorites', 'recent', 'critical', 'offline', 'windows-servers', 'windows-workstations', 'linux', 'macos', 'restart', 'critical-updates', 'agent-outdated', 'warranty'].every((id) => offered.includes(`builtin-${id}`))
      && /failed automation/.test(notOffered) && /aging hardware/.test(notOffered) && /backup failures/.test(notOffered),
    `${label}: the Views menu offers the built-in views and says which of §9's are not offered yet, and why`, `${offered.join(',')} | ${notOffered}`);
    await openBuiltin('windows-workstations');
    const q = new URL(page.url()).searchParams;
    check(q.get('platform') === 'windows' && q.get('windowsRole') === 'workstation' && await page.locator('[data-testid="builtin-view"]').isVisible()
      && await views.getAttribute('aria-label') === 'Windows workstations',
    `${label}: "Windows workstations" sets platform=windows&windowsRole=workstation, names itself and says what it shows`, page.url());
    // Type only once the view's own rows are on screen, then wait for the search to reach the address bar.
    await rowsSettle(page, 5, true);
    await search.fill(`${TAG}-WS`);
    await page.waitForURL((u) => u.searchParams.get('search') === `${TAG}-WS` && u.searchParams.get('windowsRole') === 'workstation', { timeout: 10_000 }).catch(() => {});
    const wsN = await rowsSettle(page, 5);
    check(wsN === 5, `${label}: the five Windows 11 Pro fixtures are workstations`,
      `rows ${wsN}; url ${page.url()}; box "${await search.inputValue()}"; names ${(await page.locator('[data-testid="device-name"]').allInnerTexts()).slice(0, 6).join(', ')}`);
    await openBuiltin('windows-servers');
    await search.fill(`${TAG}-WS`);
    await page.waitForURL((u) => u.searchParams.get('search') === `${TAG}-WS` && u.searchParams.get('windowsRole') === 'server', { timeout: 10_000 }).catch(() => {});
    const srvN = await rowsSettle(page, 0);
    check(srvN === 0, `${label}: …and none of them is a server`, `rows ${srvN}`);

    // Favourites from the row menu, and "My favourites". Start from "not a
    // favourite" (whatever an earlier section left), and put it back after.
    const favWhere = { userId: f.admin.id, list: 'favorite', kind: 'device', ref: f.main.id };
    const priorFav = await prisma.userNavItem.findFirst({ where: favWhere });
    await prisma.userNavItem.deleteMany({ where: favWhere });
    try {
      await go(page, '/endpoints');
      await search.fill(f.main.name);
      await rowsSettle(page, 1);
      await page.getByRole('button', { name: `More for ${f.main.name}` }).click();
      const toggle = page.locator('[role="menu"] [data-testid="row-toggle-favorite"]');
      check((await toggle.innerText()).includes('Add to favourites'), `${label}: the row menu offers "Add to favourites"`, await toggle.innerText());
      await toggle.click();
      const starRow = page.locator(`tbody tr:has(a[href="/endpoints/${f.main.id}"]) [data-testid="row-favorite"]`);
      await starRow.waitFor({ timeout: 10_000 }).catch(() => {});
      check(await starRow.count() === 1, `${label}: …and the row then shows a star`);
      await openBuiltin('favorites');
      await search.fill(f.main.name);
      const favN = await rowsSettle(page, 1);
      check(favN === 1 && new URL(page.url()).searchParams.get('mine') === 'favorite', `${label}: "My favourites" (mine=favorite) lists it`, `rows ${favN}, ${page.url()}`);
      await page.getByRole('button', { name: `More for ${f.main.name}` }).click();
      await page.locator('[role="menu"] [data-testid="row-toggle-favorite"]').click();
      const gone = await rowsSettle(page, 0);
      check(gone === 0, `${label}: taking the star off takes it out of "My favourites" without a reload`, `rows ${gone}`);
    } finally {
      await prisma.userNavItem.deleteMany({ where: favWhere });
      if (priorFav) await prisma.userNavItem.create({ data: priorFav });
    }
    await go(page, '/endpoints');
    await noSideScroll(page, `${label} device list (0.89)`);
    await shot(page, `${label}-device-list-favourites`);
    await cleanCheck(page, `${label} device list (0.89)`);
  } finally {
    await prisma.endpoint.deleteMany({ where: { id: { in: twins.map((t) => t.id) } } });
  }
}

/** At 375 px the filters are behind "Filters (n)" in a sheet; on desktop they stay inline. */
async function filtersSheet(page, vp, label) {
  await go(page, '/endpoints');
  const trigger = page.locator('[data-testid="filters-sheet-trigger"]');
  const inlineOnline = page.getByRole('combobox', { name: 'Online' });
  await page.locator('input[aria-label="Search devices"]').fill(`${TAG}-WS`);
  await rowsSettle(page, 5);
  if (vp === 'desktop') {
    check(!(await trigger.isVisible()) && await inlineOnline.isVisible(), `${label}: the filters sit inline beside the search, with no Filters button`);
    return;
  }
  // 0.89: an icon button named "Filters" (with the count when some are set), so the toolbar is one row.
  check(await trigger.isVisible() && !(await inlineOnline.isVisible()) && await trigger.getAttribute('aria-label') === 'Filters', `${label}: the filters are behind a "Filters" button, not stacked above the table`, String(await trigger.getAttribute('aria-label')));
  const table = await page.locator('table').first().boundingBox();
  const search = await page.locator('input[aria-label="Search devices"]').boundingBox();
  check(table && search && table.y - (search.y + search.height) < 200, `${label}: the table starts within 200 px of the search box`, `search bottom ${search && Math.round(search.y + search.height)}, table top ${table && Math.round(table.y)}`);
  await trigger.click();
  const sheet = page.locator('[data-testid="filters-sheet"]');
  await sheet.waitFor({ timeout: 5_000 });
  const b = await sheet.boundingBox();
  check(b && b.x >= 0 && b.x + b.width <= 375.5 && b.y + b.height <= 812.5, `${label}: the sheet fits the screen`, JSON.stringify(b));
  await shot(page, `${label}-filters-sheet`);
  await sheet.getByRole('combobox', { name: 'Online' }).click();
  await page.getByRole('option', { name: 'Online (agent checking in)', exact: true }).click();
  const n = await rowsSettle(page, 4);
  check(n === 4, `${label}: Online, chosen in the sheet, applies at once (four of the five are online)`, `rows ${n}`);
  await sheet.locator('[data-testid="filters-sheet-done"]').click();
  await sheet.waitFor({ state: 'hidden', timeout: 5_000 }).catch(() => {});
  check(!(await sheet.isVisible()) && await trigger.getAttribute('aria-label') === 'Filters, 1 set' && (await trigger.innerText()).trim() === '1', `${label}: closing it leaves the count on the button ("Filters, 1 set")`, `${await trigger.getAttribute('aria-label')} / ${await trigger.innerText()}`);
  await noSideScroll(page, `${label} filters sheet`);
  await trigger.click();
  await sheet.waitFor({ timeout: 5_000 });
  await sheet.getByRole('combobox', { name: 'Online' }).click();
  await page.getByRole('option', { name: 'Online: all' }).click();
  await rowsSettle(page, 5);
  await page.keyboard.press('Escape');
  await sheet.waitFor({ state: 'hidden', timeout: 5_000 }).catch(() => {});
  check(await trigger.getAttribute('aria-label') === 'Filters' && (await trigger.innerText()).trim() === '', `${label}: and clearing it there takes the count off`, `${await trigger.getAttribute('aria-label')} / ${await trigger.innerText()}`);
  await cleanCheck(page, `${label} filters sheet`);
}

/** "Schedule this report": offered where a schedule can be made, and it carries the filters. */
async function scheduleLinks(page, f, label) {
  const link = page.locator('[data-testid="schedule-report"]');
  for (const r of ['patch-compliance', 'agent-coverage', 'alert-frequency', 'offline-time']) {
    await go(page, `/reports/${r}`);
    check(await link.isVisible() && new URL(await link.getAttribute('href'), WEB).searchParams.get('report') === r, `${label}: ${r} offers "Schedule this report"`);
  }
  await go(page, '/reports/software-compliance');
  check(!(await link.isVisible()), `${label}: software compliance, which cannot be scheduled, does not`);

  // Agent coverage, for Business A, not heard from in 14 days.
  await go(page, `/reports/agent-coverage?businessId=${f.A.id}&silentDays=14`);
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await link.click();
  await page.waitForURL((u) => u.pathname === '/reports/schedules', { timeout: 15_000 });
  await hydrated(page); await settled(page);
  const form = page.locator('[data-testid="report-schedule-form"]');
  await form.waitFor({ timeout: 15_000 }).catch(() => {});
  const u = new URL(page.url());
  const v = async (sel) => page.locator(sel).inputValue().catch(() => null);
  check(u.searchParams.get('businessId') === f.A.id && u.searchParams.get('silentDays') === '14', `${label}: the link carries the report's business and silent-days filter`, page.url());
  check(await v('#sched-business') === f.A.id && await v('#sf-report') === 'agent-coverage' && await v('#sf-silent') === '14' && await page.locator('[data-testid="schedule-prefill"]').isVisible(),
    `${label}: Scheduled reports opens on that business with the form prefilled (report, 14 days) and says so`, `${await v('#sched-business')} ${await v('#sf-report')} ${await v('#sf-silent')}`);
  await cleanCheck(page, `${label} schedule from agent coverage`);

  // Offline time on 30 days → monthly; on 90 days → weekly, and the page says why.
  await go(page, `/reports/schedules?report=offline-time&businessId=${f.A.id}&days=30`);
  await form.waitFor({ timeout: 15_000 }).catch(() => {});
  check(await v('#sf-report') === 'offline-time' && await v('#sf-freq') === 'monthly', `${label}: a 30-day report is prefilled as monthly`, `${await v('#sf-report')} ${await v('#sf-freq')}`);
  await go(page, `/reports/alert-frequency?businessId=${f.A.id}&days=90`);
  await link.click();
  await page.waitForURL((x) => x.pathname === '/reports/schedules', { timeout: 15_000 });
  await hydrated(page); await settled(page);
  await form.waitFor({ timeout: 15_000 }).catch(() => {});
  const note = await page.locator('[data-testid="schedule-prefill"]').innerText().catch(() => '');
  check(await v('#sf-report') === 'alert-frequency' && await v('#sf-freq') === 'weekly' && /90 days/.test(note) && /7 days \(weekly\) or 30 days \(monthly\)/.test(note),
    `${label}: a 90-day report is prefilled weekly, and the page says a schedule covers 7 or 30 days`, note);
  await cleanCheck(page, `${label} schedule from alert frequency`);
}

/**
 * 0.284 (§291, rep.period-summary): the period summary is offered as a schedule only once a customer is
 * chosen (it is one customer's), JSON only, with no site picker, and the form says what it holds and that a
 * day nobody observed is unknown. axe on the form.
 */
async function periodSummarySchedule(page, f, label) {
  const opts = async () => page.locator('#sf-report option').evaluateAll((os) => os.map((o) => o.value)).catch(() => []);
  const form = page.locator('[data-testid="report-schedule-form"]');
  await go(page, '/reports/schedules');
  await form.waitFor({ timeout: 15_000 }).catch(() => {});
  const every = await opts();
  check(every.length > 0 && !every.includes('period-summary'), `${label}: with every customer chosen, the period summary is not offered (it is one customer's)`, every.join(','));
  await go(page, `/reports/schedules?businessId=${f.A.id}`);
  await form.waitFor({ timeout: 15_000 }).catch(() => {});
  if ((await page.locator('#sched-business').inputValue().catch(() => '')) !== f.A.id) await page.locator('#sched-business').selectOption(f.A.id).catch(() => {});
  await settled(page);
  await page.locator('#sf-report option[value="period-summary"]').waitFor({ state: 'attached', timeout: 15_000 }).catch(() => {});
  check((await opts()).includes('period-summary'), `${label}: with a customer chosen, "Period summary (JSON)" is offered`, (await opts()).join(','));
  await page.locator('#sf-report').selectOption('period-summary');
  await settled(page);
  const note = await page.locator('[data-testid="schedule-period-summary-note"]').innerText().catch(() => '');
  check(/JSON file/.test(note) && /unknown, never available or compliant/.test(note), `${label}: the form says what the summary holds and that an unobserved day is unknown`, note);
  check(!(await page.locator('#sf-site').isVisible()) && !(await page.locator('#sf-format').isVisible()), `${label}: no site picker and no format choice for a period summary`);
  await cleanCheck(page, `${label} period summary schedule form`);
}

/** A Business User may not own a schedule: no link on any report, and the API refuses them too. */
async function memberChecks(browser, f, vp, theme, label) {
  const ctx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.member.email, `${label} (Business User)`, theme);
    // 0.64: the Add device link is shown only with Add computers.
    if (vp === 'desktop') await openNavGroup(page.locator('nav[aria-label="Main"]').first(), 'devices');
    if (vp === 'desktop') check(await page.locator('nav[aria-label="Main"] [data-nav-item="/endpoints"]').first().isVisible() && await page.locator('[data-testid="nav-shortcut-devices"]').count() === 0,
      `${label}: a Business User without Add computers has no "Add device" link in the sidebar`);
    await go(page, '/reports/agent-coverage');
    check(await page.locator('main h1').first().isVisible() && !(await page.locator('[data-testid="schedule-report"]').isVisible()), `${label}: a Business User sees the report without "Schedule this report"`);
    const r = await page.request.get(`${WEB}/api/v1/reports/schedules`, { headers: { 'x-forwarded-for': ip() } });
    check(r.status() === 403, `${label}: and the API refuses them a schedule list (HTTP ${r.status()}), as the link's rule says`);
    await cleanCheck(page, `${label} Business User report`);
    // 0.37: computers:view only — the header offers no agent buttons; the card's upgrade is not offered to them either.
    await go(page, `/endpoints/${f.main.id}`);
    await page.locator('[data-testid="agent-card"] [data-testid="agent-migrate"]').waitFor({ timeout: 15_000 }).catch(() => {});
    const hdr = page.locator('[data-testid="device-actions"]');
    const offered = await hdr.locator('[data-testid="header-upgrade-full-agent"], [data-testid="header-update-agent"], [data-testid="header-agent-command"], [data-testid="header-full-agent"]').count();
    const cardBtn = page.locator('[data-testid="agent-card"] [data-testid="agent-migrate"]');
    check(await hdr.isVisible() && offered === 0 && await cardBtn.count() === 1 && await cardBtn.isDisabled(),
      `${label}: a Business User (computers:view) gets no agent buttons in the header, and the card's Upgrade to full agent is disabled`, `header buttons ${offered}, card button ${await cardBtn.count()}`);
    await cleanCheck(page, `${label} Business User device header`);
    // 0.75: Tools for a Business User (computers:view only): no action can be
    // requested and the Security log is not theirs — shown, disabled, saying why.
    const st = await openTools(page, f.main.id);
    const notMine = [...ACTION_TOOLS, 'security-log'].filter((t) => st[t] !== 'not_permitted');
    check(notMine.length === 0 && st['test-connection'] === 'available' && st['patch-scan'] === 'available',
      `${label}: a Business User's Tools say Not permitted for every action and the Security log, and still offer the read-only ones`, notMine.join(', ') || JSON.stringify(st));
    check(await page.getByTestId('tool-restart-schedule').getAttribute('data-disabled') === 'true' && await page.getByTestId('tool-restart-schedule').locator('button').count() === 0,
      `${label}: a tool the Business User may not use has no button (it would 403)`);
    await closeTools(page);
    await cleanCheck(page, `${label} Business User Tools`);
    // 0.80: no View mobile devices — no nav entry, and the API refuses the list.
    const mr = await page.request.get(`${WEB}/api/v1/mobile-devices`, { headers: { 'x-forwarded-for': ip() } });
    check(mr.status() === 403 && await page.locator('a[href="/mobile-devices"]').count() === 0,
      `${label}: a Business User without View mobile devices has no Mobile devices link, and the API refuses the list (HTTP ${mr.status()})`);
  } finally { await ctx.close(); }
}

async function apiKeys(browser, f, vp, theme, label) {
  const ctx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.owner.email, `${label} (Business Owner)`, theme);
    await go(page, '/settings/api-keys');
    await noSideScroll(page, `${label} API keys`);
    const keyName = `${TAG} ${vp} ${theme}`;
    const count = () => prisma.apiKey.count({ where: { customerId: f.A.id, name: keyName } });
    await page.locator('#ak-name').fill(keyName);
    await page.locator('label').filter({ hasText: 'enrollment:write' }).locator('input[type=checkbox]').check();
    // 0.288 (sec.integration-key-scopes, §295): ticking enrollment:write says an integration never needs it.
    check(await page.getByTestId('apikey-credential-scope-hint').isVisible() && /Never give it to ClientSt0r/.test(await page.getByTestId('apikey-credential-scope-hint').innerText()),
      `${label}: ticking enrollment:write says never to give it to ClientSt0r or another integration`);
    await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
    await page.getByRole('button', { name: 'Create key' }).click();
    const dlg = stepUpDialog(page);
    await dlg.waitFor({ timeout: 10_000 }).catch(() => {});
    // 0.34 (§34): every API key needs a fresh sign-in, not only one with enrollment:write.
    check(await dlg.isVisible() && /To create an API key, confirm your identity/.test(await dlg.innerText()), `${label}: creating a key (here with enrollment:write) asks to confirm it's you, and says why`, await dlg.innerText().catch(() => ''));
    await dlg.getByRole('button', { name: 'Close' }).click();
    await dlg.waitFor({ state: 'hidden', timeout: 5_000 }).catch(() => {});
    await sleep(500);
    check(await count() === 0 && !(await page.locator('[data-testid="apikey-created"]').isVisible()), `${label}: cancelling the step-up creates no key`);
    check(await page.locator('#ak-name').inputValue() === keyName, `${label}: the form keeps what was typed`);
    await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
    await page.getByRole('button', { name: 'Create key' }).click();
    await dlg.waitFor({ timeout: 10_000 });
    await dlg.locator('#stepup-value').fill(PW);
    await dlg.getByRole('button', { name: 'Confirm' }).click();
    const createdCard = page.locator('[data-testid="apikey-created"]');
    await createdCard.waitFor({ timeout: 15_000 }).catch(() => {});
    check(await createdCard.isVisible() && await count() === 1, `${label}: confirming creates the key and shows it once`);
    // The list refetches after the create: wait for the row, not for a table that may already be there.
    await page.locator('[data-testid="apikey-list"] tr').filter({ hasText: keyName }).waitFor({ timeout: 15_000 }).catch(() => {});
    check((await page.locator('[data-testid="apikey-list"]').innerText()).includes(keyName), `${label}: the new key is listed`);
    if (vp === 'phone') await noSideScroll(page, `${label} API keys list`);
    await shot(page, `${label}-api-keys`);
    await createdCard.getByRole('button', { name: 'I have saved it' }).click();
    await cleanCheck(page, `${label} API keys`, stepUp403);

    // 0.288 (sec.integration-key-scopes, §295): the warning is the server's,
    // only for a live enrollment:write key in a customer mapped to ClientSt0r.
    // Not mapped: nothing is drawn. Mapped: the banner and the key's own line.
    const mapped = await prisma.integrationOrgMapping.count({ where: { customerId: f.A.id, revokedAt: null } });
    if (mapped === 0) {
      check(await page.getByTestId('apikey-integration-warning').count() === 0 && await page.getByTestId('apikey-row-warning').count() === 0,
        `${label}: a customer not connected to ClientSt0r gets no integration warning`);
    }
    const org = mapped === 0 ? await prisma.integrationOrgMapping.create({ data: { peerId: `ui-vault-${TAG}`.slice(0, 60), externalOrgId: `ui-${vp}-${theme}-${Date.now()}`, customerId: f.A.id, tenantId: f.A.tenantId, createdById: 'e2e-ui' } }) : null;
    try {
      await page.reload();
      await page.getByTestId('apikey-integration-warning').waitFor({ timeout: 15_000 }).catch(() => {});
      const row = page.locator('[data-testid="apikey-list"] tr').filter({ hasText: keyName });
      check(await page.getByTestId('apikey-integration-warning').isVisible() && /ClientSt0r \(ticket-rmm-v1\)/.test(await row.getByTestId('apikey-row-warning').innerText().catch(() => '')),
        `${label}: in a customer mapped to ClientSt0r the enrollment:write key is marked, with the channel named`);
      if (vp === 'phone') await noSideScroll(page, `${label} API keys warning`);
      await shot(page, `${label}-api-keys-integration-warning`);
      await cleanCheck(page, `${label} API keys integration warning`, stepUp403);
    } finally {
      if (org) await prisma.integrationOrgMapping.delete({ where: { id: org.id } }).catch(() => {});
    }

    // 0.35: the Business Owner's dashboard words the Linux computer's restart as Linux's.
    // 0.101 (P0-6): an owner's default panels leave out the technician's work
    // in hand. 0.129: their "Devices needing attention" is the merged queue
    // panel under that name; the owner picks the technician set, then goes back.
    await go(page, '/dashboard');
    check((await page.locator('[data-testid="dashboard-queue"] h2').first().innerText().catch(() => '')).trim() === 'Devices needing attention' && await page.locator('[data-testid="dashboard-in-progress"]').count() === 0,
      `${label}: a Business Owner's dashboard shows the owner panels by default, without the technician's work in hand`);
    const pick = async (id) => {
      await page.locator('[data-testid="dashboard-panels-trigger"]').click();
      const put = page.waitForResponse((r) => /\/me\/navigation\/preferences$/.test(r.url()) && r.request().method() === 'PUT', { timeout: 10_000 }).catch(() => null);
      await page.locator(`[data-testid="dashboard-layout-${id}"]`).click();
      await put;
      await page.keyboard.press('Escape');
    };
    await pick('technician');
    await page.locator('[data-testid="dashboard-queue"]').waitFor({ timeout: 10_000 }).catch(() => {});
    await settled(page);
    const dash = await page.locator('main').innerText();
    await pick('role');
    check(/Linux is waiting for a restart/.test(dash) && !/Windows is waiting for a restart/.test(dash), `${label}: the dashboard says "Linux is waiting for a restart" for the Linux computer`, dash.match(/.{0,80}waiting for a restart.{0,40}/)?.[0] ?? '(no restart line)');
    if (vp === 'desktop') await mapMarkersOwner(page, label);
    await go(page, '/reports/patch-compliance');
    check(await page.locator('[data-testid="schedule-report"]').isVisible(), `${label}: a Business Owner is offered "Schedule this report"`);
    // 0.174 (rep.drilldowns, rep.saved-filters): a figure links to the device list with the report's own rule, and saved filters are offered.
    await page.locator('[data-testid="figure-drill"]').first().waitFor({ timeout: 15_000 }).catch(() => {});
    const drillHref = await page.locator('[data-testid="figure-drill"]').first().getAttribute('href').catch(() => null);
    check(/^\/endpoints\?(?:.*&)?drill=patch\.[a-z_]+$/.test(drillHref ?? ''), `${label}: a patch compliance figure links to the device list with its drill`, String(drillHref));
    check(await page.locator('[data-testid="saved-filter-save"]').isVisible().catch(() => false), `${label}: the report offers Save filter`);
    if (drillHref) {
      await go(page, drillHref);
      await page.locator('[data-testid="drill-banner"]').waitFor({ timeout: 15_000 }).catch(() => {});
      check(/From a report:/.test(await page.locator('[data-testid="drill-banner"]').innerText().catch(() => '')), `${label}: the device list says which figure it shows`);
      await cleanCheck(page, `${label} drilled device list`);
      await page.locator('[data-testid="drill-clear"]').click().catch(() => {});
      await page.waitForFunction(() => !document.querySelector('[data-testid="drill-banner"]') && !/drill=/.test(window.location.search), null, { timeout: 10_000 }).catch(() => {});
      check(await page.locator('[data-testid="drill-banner"]').count() === 0, `${label}: Show every device clears the drill`);
    }
    // 0.182 (rep.drilldowns-health): device health's figures link too, with the report's silent period.
    await go(page, '/reports/endpoint-health');
    await page.locator('[data-testid="figure-drill"]').first().waitFor({ timeout: 15_000 }).catch(() => {});
    const healthHref = await page.locator('[data-testid="figure-drill"]').first().getAttribute('href').catch(() => null);
    check(/^\/endpoints\?(?:.*&)?drill=health\.[a-z_]+&drillDays=\d+$/.test(healthHref ?? ''), `${label}: a device health figure links to the device list with its drill and silent period`, String(healthHref));
    if (healthHref) {
      await go(page, healthHref);
      await page.locator('[data-testid="drill-banner"]').waitFor({ timeout: 15_000 }).catch(() => {});
      check(/From a report: Device health: .*\(silent after \d+ days?\)/.test(await page.locator('[data-testid="drill-banner"]').innerText().catch(() => '')), `${label}: the device list names the health figure and its window`);
      await cleanCheck(page, `${label} health-drilled device list`);
    }
    await cleanCheck(page, `${label} owner dashboard and report`);
  } finally { await ctx.close(); }
}

// ── 0.87 Compass: the shell ─────────────────────────────────────────────────
// As Business A's owner, in a context of its own: the sidebar collapses and
// stays collapsed after a reload with the browser's copy cleared (so the
// server kept it), a collapsed group opens a flyout, Ctrl+K never shows
// Business B, a favourite made on a device page is in the header's menu and
// opens it, the profile menu offers System, and no app switcher is drawn.
// The owner's navigation rows are deleted at the end.
async function navShell(browser, f, vp, theme, label) {
  const ctx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.owner.email, `${label} (owner, shell)`, theme);
    const sidebar = page.locator('aside [data-testid="sidebar"], [data-testid="sidebar"]').first();
    if (vp === 'desktop') {
      const toggle = page.locator('[data-testid="sidebar-toggle"]');
      check(await sidebar.getAttribute('data-collapsed') === 'false' && (await sidebar.boundingBox())?.width >= 220 && (await sidebar.boundingBox())?.width <= 240,
        `${label}: the sidebar starts expanded, 220–240 px`, JSON.stringify(await sidebar.boundingBox()));
      await toggle.click();
      await page.waitForFunction(() => document.querySelector('[data-testid="sidebar"]')?.getAttribute('data-collapsed') === 'true', null, { timeout: 5_000 }).catch(() => {});
      await page.waitForTimeout(400); // the width animates for 150 ms
      const w = (await sidebar.boundingBox())?.width ?? 0;
      check(w >= 56 && w <= 64 && await toggle.getAttribute('aria-pressed') === 'true', `${label}: the toggle collapses it to 56–64 px and says so`, String(w));
      for (let i = 0; i < 20; i++) { const r = await prisma.userNavPreference.findUnique({ where: { userId: f.owner.id } }); if (r?.sidebarCollapsed) break; await new Promise((x) => setTimeout(x, 250)); }
      check((await prisma.userNavPreference.findUnique({ where: { userId: f.owner.id } }))?.sidebarCollapsed === true, `${label}: the server keeps it`);
      await page.evaluate(() => { try { localStorage.removeItem('nav.prefs'); } catch { /* */ } });
      await page.reload();
      await settled(page);
      await page.waitForFunction(() => document.querySelector('[data-testid="sidebar"]')?.getAttribute('data-collapsed') === 'true', null, { timeout: 10_000 }).catch(() => {});
      check(await sidebar.getAttribute('data-collapsed') === 'true', `${label}: after a reload with the browser's copy cleared, it is still collapsed`);
      await page.locator('button[data-nav="devices"]').first().click();
      const fly = page.locator('[data-testid="nav-flyout-devices"]');
      await fly.waitFor({ timeout: 5_000 }).catch(() => {});
      check(await fly.isVisible() && await fly.locator('a[href="/endpoints"]').count() === 1, `${label}: a collapsed group opens a flyout with its pages`);
      await shot(page, `${label}-nav-collapsed-flyout`);
      await page.keyboard.press('Escape');
      await toggle.click();
      await page.waitForFunction(() => document.querySelector('[data-testid="sidebar"]')?.getAttribute('data-collapsed') === 'false', null, { timeout: 5_000 }).catch(() => {});
      check(await sidebar.getAttribute('data-collapsed') === 'false', `${label}: and expands again`);
      check(await page.locator('[data-testid="breadcrumbs"]').isVisible(), `${label}: the header shows breadcrumbs`);
      // 0.96.1: the documentation is always in the menu.
      const docs = page.locator('[data-testid="sidebar"] [data-testid="nav-docs"]');
      check(await docs.isVisible().catch(() => false) && await docs.getAttribute('href') === '/docs', `${label}: Documentation is in the menu`);
      await docs.click().catch(() => {});
      await page.waitForURL(/\/docs$/, { timeout: 10_000 }).catch(() => {});
      check(/\/docs$/.test(page.url()) && await docs.getAttribute('aria-current') === 'page', `${label}: it opens the documentation and marks itself current`, page.url());

      // 0.112 (UX P0-4): the menu's "Find a page" box filters the menu's own entries.
      const find = page.locator('[data-testid="nav-find"]');
      await find.fill('users');
      const results = page.locator('[data-testid="nav-find-results"] a');
      await results.first().waitFor({ timeout: 5_000 }).catch(() => {});
      const hrefs = await results.evaluateAll((els) => els.map((e) => e.getAttribute('href')));
      check(hrefs.includes('/users'), `${label}: Find a page lists Users for "users"`, hrefs.join(', '));
      await find.fill('zzzz-no-such-page');
      check(await page.locator('[data-testid="nav-find-none"]').isVisible().catch(() => false), `${label}: and says when nothing matches`);
      await find.press('Escape');
      check(await find.inputValue() === '' && await page.locator('[data-testid="sidebar"] [data-group], [data-testid="sidebar"] [data-nav]').count() > 0, `${label}: Esc clears it and the groups come back`);

      // 0.112: the hub tabs stay on one row (no sideways scroll bar); the rest go under More.
      await go(page, '/settings');
      await page.waitForTimeout(500);
      const row = await page.evaluate(() => {
        const nav = document.querySelector('[data-section-tabs]');
        const r = nav?.querySelector(':scope > div:not([data-tabs-measure])');
        return r ? { scroll: r.scrollWidth, client: r.clientWidth, height: r.getBoundingClientRect().height, links: r.querySelectorAll('a').length, current: !!r.querySelector('a[aria-current="page"]') } : null;
      });
      check(!!row && row.scroll <= row.client + 1 && row.height < 60 && row.current, `${label}: the Settings tabs are one row, nothing scrolls sideways, the current page is shown`, JSON.stringify(row));
      const more = page.locator('[data-testid="section-tabs-more"]');
      if (await more.count()) {
        await more.click();
        const menu = page.locator('[data-testid="section-tabs-more-menu"]');
        await menu.waitFor({ timeout: 5_000 }).catch(() => {});
        check(await menu.locator('a').count() > 0, `${label}: More lists the tabs left out`);
        await page.keyboard.press('Escape');
      }

      // 0.114 (ux.settings-owner-split): a Business Owner is shown only what they can use on Settings.
      const tabs = await page.locator('main [role="tab"]').allInnerTexts();
      check(tabs.length > 0 && !tabs.some((t) => /RustDesk|Branding|Network/.test(t)), `${label}: an owner's Settings has no RustDesk, Branding or Network tab`, tabs.join(','));
      const body = await page.locator('main').innerText();
      check(!/Platform name|Show Download Client link/.test(body), `${label}: nor the platform's name or download-page switch`);
      await go(page, '/settings?tab=rustdesk');
      check(await page.locator('main [role="tab"][data-state="active"]').innerText().catch(() => '') === 'General', `${label}: ?tab=rustdesk opens General for an owner`);
      for (const t of ['Security pages', 'Quick Connect']) {
        await page.locator('main [role="tab"]', { hasText: t }).click().catch(() => {}); await settled(page);
        const txt = await page.locator('main').innerText();
        check(!/Require MFA for all users|master switch/.test(txt), `${label}: the ${t} tab has no platform-wide setting for an owner`);
      }
      await go(page, '/settings/branding');
      check(await page.getByTestId('branding-admin-only').isVisible().catch(() => false), `${label}: Branding says it is a Platform Admin's`);
      await go(page, '/quickstart');
      check(await page.getByTestId('quickstart-server-admin').isVisible().catch(() => false), `${label}: Quick start says the server settings are a Platform Admin's, not "Not set"`);
      await cleanCheck(page, `${label} owner settings`);

      // 0.112: the pending-approvals indicator is drawn exactly when the API says something waits.
      const pending = await page.evaluate(() => fetch('/api/v1/approvals/pending', { credentials: 'include' }).then((r) => r.json()).then((j) => j?.data?.total ?? null).catch(() => null));
      const trigger = page.locator('[data-testid="pending-approvals-trigger"]');
      await page.waitForTimeout(1500);
      check(pending !== null && (pending > 0) === (await trigger.count() > 0), `${label}: the pending-approvals indicator shows only when something waits`, `total ${pending}, drawn ${await trigger.count()}`);
      if (pending > 0) {
        await trigger.click();
        const menu = page.locator('[data-testid="pending-approvals-menu"]');
        await menu.waitFor({ timeout: 5_000 }).catch(() => {});
        check(await menu.isVisible() && !(await menu.locator('button:has-text("Approve")').count()), `${label}: it lists what waits and offers no Approve button`);
        await page.keyboard.press('Escape');
      }
    }

    // The palette: Business B is never offered to Business A's owner.
    await go(page, '/dashboard');
    const pal = page.locator('[data-testid="global-search"]');
    if (vp === 'desktop') await page.keyboard.press('Control+k');
    else await page.locator('[data-testid="global-search-trigger"]').click();
    await pal.waitFor({ timeout: 5_000 });
    const quick = await pal.locator('[data-group="quick"] [role="option"], [data-group="pages"] [role="option"]').count();
    check(quick > 0, `${label}: before anything is typed, the palette offers pages and quick actions`, String(quick));
    const answered = page.waitForResponse((r) => r.url().includes('/search?q=') && r.url().includes('BIRCH'), { timeout: 15_000 }).catch(() => null);
    await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
    await page.locator('[data-testid="global-search-input"]').pressSequentially(`${TAG}-BIRCH`, { delay: 15 });
    const res = await answered;
    await page.waitForTimeout(400);
    const opts = await pal.locator('[role="option"]').allInnerTexts();
    check(res && res.status() === 200 && !opts.some((t) => /BIRCH|Birch/.test(t)), `${label}: searching for Business B's computer finds nothing of Business B`, opts.join(' | ').slice(0, 300));
    await page.locator('[data-testid="global-search-input"]').fill('');
    await page.locator('[data-testid="global-search-input"]').pressSequentially(`${TAG} Birch`, { delay: 15 });
    await page.waitForTimeout(1200);
    check(!(await pal.locator('[role="option"]').allInnerTexts()).some((t) => /Birch/.test(t)), `${label}: nor Business B itself`);
    await page.keyboard.press('Escape');

    // A favourite, from the device page to the header's menu and back.
    await go(page, `/endpoints/${f.main.id}`);
    const star = page.locator('[data-testid="record-favorite"]');
    await star.waitFor({ timeout: 15_000 });
    await page.waitForFunction(() => !document.querySelector('[data-testid="record-favorite"]')?.hasAttribute('disabled'), null, { timeout: 10_000 }).catch(() => {});
    if (await star.getAttribute('aria-pressed') !== 'true') await star.click();
    await page.waitForFunction(() => document.querySelector('[data-testid="record-favorite"]')?.getAttribute('aria-pressed') === 'true', null, { timeout: 10_000 }).catch(() => {});
    check(await star.getAttribute('aria-pressed') === 'true', `${label}: the star on a device page makes it a favourite`);
    check(await prisma.userNavItem.count({ where: { userId: f.owner.id, list: 'favorite', kind: 'device', ref: f.main.id } }) === 1, `${label}: kept on the server as a kind and an id`);
    await go(page, '/dashboard');
    await page.locator('[data-testid="favorites-trigger"]').click();
    const item = page.locator('[data-testid="favorite-item"]').filter({ hasText: `${TAG}-WS-01` });
    await item.first().waitFor({ timeout: 5_000 }).catch(() => {});
    check(await item.count() === 1, `${label}: it is in the header's favourites, named`);
    if (theme === 'light') await shot(page, `${label}-favorites`);
    await item.first().click();
    await page.waitForURL((u) => u.pathname === `/endpoints/${f.main.id}`, { timeout: 15_000 }).catch(() => {});
    check(new URL(page.url()).pathname === `/endpoints/${f.main.id}`, `${label}: and opens the device`, page.url());
    await settled(page);

    // The profile menu: theme with System, density and mode; no app switcher.
    await page.locator('[data-testid="profile-menu-trigger"]').click();
    const menu = page.locator('[data-testid="profile-menu"]');
    await menu.waitFor({ timeout: 5_000 }).catch(() => {});
    check(await menu.locator('[data-testid="theme-system"]').count() === 1 && await menu.locator('[data-testid="mode-advanced"]').count() === 1 && await menu.locator('[data-testid="density-compact"]').count() === 1,
      `${label}: the profile menu offers Light, Dark and System, density and mode`);
    check(!/Support Rem0te/.test(await menu.innerText().catch(() => '')), `${label}: a Business Owner is not offered "Support Rem0te" (staff only)`);
    await page.keyboard.press('Escape');
    check(await page.locator('[data-testid="app-switcher"]').count() === 0 && await page.locator('header a[href*="clientst0r" i], header a[href*="agit8or" i]').count() === 0,
      `${label}: standalone: no app switcher and no link to another product in the header`);
    check(await page.locator('[data-testid="skip-link"]').count() === 1 && await page.locator('main#main-content').count() === 1, `${label}: a skip link to the main content`);
    await workspaceModes(page, f, vp, label);
    await cleanCheck(page, `${label} shell`);
  } finally {
    await ctx.close();
    await prisma.userNavItem.deleteMany({ where: { userId: f.owner.id } });
    await prisma.userNavPreference.deleteMany({ where: { userId: f.owner.id } });
  }
}

/**
 * 0.90 (UX P1-4, directive §11): technician workspaces are a menu, never a
 * permission. L1 narrows the sidebar to its pages and reorders the device
 * page's tab groups; every other page is still in Ctrl+K and opens by URL.
 */
async function workspaceModes(page, f, vp, label) {
  const savedAs = async (w) => {
    for (let i = 0; i < 20; i++) { if ((await prisma.userNavPreference.findUnique({ where: { userId: f.owner.id } }))?.workspace === w) return true; await new Promise((x) => setTimeout(x, 250)); }
    return false;
  };
  await go(page, '/dashboard');
  await page.locator('[data-testid="profile-menu-trigger"]').click();
  const menu = page.locator('[data-testid="profile-menu"]');
  await menu.waitFor({ timeout: 5_000 }).catch(() => {});
  check(await menu.locator('[data-testid^="workspace-"][role="menuitemradio"]').count() === 4 && /changes the menu, not what you may do/.test(await menu.locator('[data-testid="workspace-note"]').innerText().catch(() => '')),
    `${label}: the profile menu offers four workspaces and says a workspace is not a permission`);
  await menu.locator('[data-testid="workspace-l1"]').click();
  check(await savedAs('l1'), `${label}: choosing L1 support is kept on the server`);
  await page.keyboard.press('Escape').catch(() => {});
  if (vp === 'desktop') {
    const side = page.locator('[data-testid="sidebar"]').first();
    await page.locator('[data-testid="nav-workspace"]').waitFor({ timeout: 5_000 }).catch(() => {});
    check(/L1 support/.test(await page.locator('[data-testid="nav-workspace"]').innerText().catch(() => '')), `${label}: the sidebar names the workspace at its foot`);
    check(await side.locator('[data-nav="patching"], [data-nav-item="/patching"]').count() === 0 && await side.locator('[data-nav="admin"], [data-nav-item="/settings"]').count() === 0,
      `${label}: in L1, Patching and Administration leave the sidebar`);
    // Devices has several L1 pages, so it is a group (closed on the dashboard); Monitoring has one, Alerts, so it is a link.
    check(await side.locator('[data-nav-item="/alerts"]').count() >= 1 && await side.locator('[data-nav="devices"]').count() >= 1,
      `${label}: and Alerts and the Devices group stay`);
  }
  // Not a permission: Ctrl+K still offers a page outside the workspace, and its URL opens.
  if (vp === 'desktop') await page.keyboard.press('Control+k');
  else await page.locator('[data-testid="global-search-trigger"]').click();
  const pal = page.locator('[data-testid="global-search"]');
  await pal.waitFor({ timeout: 5_000 }).catch(() => {});
  await page.locator('[data-testid="global-search-input"]').pressSequentially('Patch management', { delay: 15 });
  await page.waitForTimeout(600);
  check((await pal.locator('[data-group="pages"] [role="option"]').allInnerTexts()).some((t) => /Patch management/.test(t)), `${label}: in L1, Ctrl+K still offers Patch management`);
  await page.keyboard.press('Escape');
  await go(page, '/patching');
  check(new URL(page.url()).pathname === '/patching' && !/not allowed|forbidden/i.test(await page.locator('main').innerText().catch(() => '')), `${label}: and /patching opens as before`, page.url());
  // The device page: L1 puts Health and Tools before Software and System.
  await go(page, `/endpoints/${f.main.id}`);
  await page.locator('[data-testid="workspace-groups"] [data-tabs]').first().waitFor({ timeout: 15_000 }).catch(() => {});
  const order = await page.locator('[data-testid="workspace-groups"] [data-tabs]').evaluateAll((els) => els.map((e) => e.getAttribute('data-tabs') ?? ''));
  const at = (tab) => order.findIndex((t) => t.split(' ').includes(tab));
  check(at('overview') === 0 && at('diagnostics') > -1 && at('diagnostics') < at('processes') && at('monitoring') < at('software'),
    `${label}: in L1 the device page shows Health and Tools before Software and System, every group still there`, order.join(' | '));
  // Back to every page.
  if (vp === 'desktop') {
    await page.locator('[data-testid="nav-workspace-all"]').click();
  } else {
    await page.locator('[data-testid="profile-menu-trigger"]').click();
    await page.locator('[data-testid="profile-menu"] [data-testid="workspace-all"]').click();
    await page.keyboard.press('Escape').catch(() => {});
  }
  check(await savedAs('all'), `${label}: "All pages" is kept on the server`);
  if (vp === 'desktop') {
    await page.locator('[data-testid="nav-workspace"]').waitFor({ state: 'detached', timeout: 5_000 }).catch(() => {});
    check(await page.locator('[data-testid="nav-workspace"]').count() === 0 && await page.locator('[data-testid="sidebar"] [data-nav="patching"], [data-testid="sidebar"] [data-nav-item="/patching"]').count() >= 1,
      `${label}: "Show every page" brings Patching back and drops the workspace line`);
  }
  await go(page, `/endpoints/${f.main.id}`);
  await page.locator('[data-testid="workspace-groups"] [data-tabs]').first().waitFor({ timeout: 15_000 }).catch(() => {});
  const back = await page.locator('[data-testid="workspace-groups"] [data-tabs]').evaluateAll((els) => els.map((e) => e.getAttribute('data-tabs') ?? ''));
  const atB = (tab) => back.findIndex((t) => t.split(' ').includes(tab));
  check(atB('software') < atB('diagnostics'), `${label}: and the device page's own order returns`, back.join(' | '));
}

/**
 * The Tools computers stand for agents that are checking in. They are seeded
 * once, and a full run outlasts the 30-minute heartbeat window
 * (HEARTBEAT_STALE_MS) before the last combination reaches the Tools panel
 * and the terminal, which then read them as offline. Each combination starts
 * with their check-in moved to now, as a heartbeat would; the offline one is
 * left three days old.
 */
async function toolsCheckIn(f) {
  const T = f.tools;
  const now = new Date();
  await prisma.endpoint.updateMany({ where: { id: { in: [T.signed.id, T.standard.id, T.linux.id, T.mac.id] } }, data: { lastSeenAt: now } });
  await prisma.endpoint.update({ where: { id: T.signed.id }, data: { signedSeenAt: now } });
  // 0.167: the same for the run's other reporting fixtures (seeded a minute or two old and online),
  // which a slow host's full run also outlasted: the Business User's Tools read offline and the
  // Linux computer's restart row fell behind offline rows. Silent and offline ones (days old) stay.
  await prisma.endpoint.updateMany({ where: { name: { startsWith: TAG }, isOnline: true, lastSeenAt: { gt: new Date(now.getTime() - 2 * 3600_000) } }, data: { lastSeenAt: new Date(now.getTime() - 60_000) } });
}

async function combo(browser, f, vp, theme) {
  const label = `${vp}/${theme}`;
  await toolsCheckIn(f);
  section(`${vp === 'desktop' ? 'Desktop 1440 × 900' : 'Phone 375 × 812'}, ${theme} theme`);
  // UI_SECTIONS=permissions (debugging, 0.172): only 0.172's sections; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'permissions') {
    const c = await newContext(browser, vp, theme);
    try {
      const page = await signIn(c, f.admin.email, label, theme);
      await effectivePermissionsUi(page, f, vp, theme, label);
      await installDetectUi(page, f, vp, theme, label);
      await localAiUi(page, f, vp, theme, label);
    } finally { await c.close(); }
    return;
  }
  // UI_SECTIONS=dashboard (debugging, 0.167): only the dashboard's sections; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'dashboard') {
    const c = await newContext(browser, vp, theme);
    try {
      const page = await signIn(c, f.admin.email, label, theme);
      await dashboardPanelsUi(page, vp, label);
      if (vp === 'desktop') await mapMarkers(page, label);
    } finally { await c.close(); }
    await dashboardFit(browser, f, vp, theme, label);
    if (vp === 'desktop') { await dashboardHome(browser, f, theme, label); await dashboardBanner(browser, f, theme, label); }
    return;
  }
  // UI_SECTIONS=invitations (debugging, 0.241): only support invitations; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'invitations') { await supportInvitationsUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=agent-removed (debugging, 0.244): only the agent-removed notice and marker; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'agent-removed') { await agentRemovedUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=alert-evidence (debugging, 0.281): only an alert's evidence and recovery; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'alert-evidence') {
    const c = await newContext(browser, vp, theme);
    try { await alertEvidenceUi(await signIn(c, f.admin.email, label, theme), f, vp, label); } finally { await c.close(); }
    return;
  }
  // UI_SECTIONS=collaboration (debugging, 0.278): only presence and handoff notes; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'collaboration') { await collaborationUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=inventory-state (debugging, 0.279): only the inventory state and billing exclusion; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'inventory-state') { await inventoryStateUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=mdm-correlation (debugging, 0.282): only the computer ↔ MDM device correlation; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'mdm-correlation') { await mdmCorrelationUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=duplicates (debugging, 0.283): only suggested duplicates; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'duplicates') { await duplicatesUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=period-summary (debugging, 0.284): only the period summary's schedule form; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'period-summary') {
    const c = await newContext(browser, vp, theme);
    try { await periodSummarySchedule(await signIn(c, f.admin.email, `${label} (admin, period summary)`, theme), f, label); } finally { await c.close(); }
    return;
  }
  // UI_SECTIONS=inventory-counts (debugging, 0.285): only Reports → Inventory counts; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'inventory-counts') { await inventoryCountsUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=period-summary-view / curated-apps (debugging, 0.301): only that section; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'period-summary-view') { await periodSummaryUi(browser, f, vp, theme, label); return; }
  if (process.env.UI_SECTIONS === 'curated-apps') { await curatedAppsUi(browser, f, vp, theme, label); return; }
  // 0.288 (sec.integration-key-scopes): the API keys page alone, with its integration warning.
  if (process.env.UI_SECTIONS === 'api-keys') { await apiKeys(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=feature-upgrades (debugging, 0.247): only the Feature upgrades page; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'feature-upgrades') { await featureUpgradesUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=event-logs (debugging, 0.265): only Monitoring → Event log search; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'event-logs') { await eventLogSearchUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=reason-prompts (debugging, 0.249): only the patching reason dialogs; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'reason-prompts') { await reasonPromptsUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=end-of-support (debugging, 0.253.1): only the End of support view, its exports, the schedule form and the device card; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'end-of-support') { await appLifecycleUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=removable-storage (debugging, 0.267): only the device's Removable storage card; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'removable-storage') { await removableStorageUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=local-admin (debugging, 0.268): only the Local administrator password and policy cards; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'local-admin') { await localAdminUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=app-control (debugging, 0.269): only Security → Application control and the device's card; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'app-control') { await appControlUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=notices (debugging, 0.255.1): only the notice fields, the policy page's notice card and the device's Notices and deferrals; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'notices') { await userNoticesUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=linux (debugging, 0.258): only the Linux update inventory, pending Linux approvals and the rule editor; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'linux') { await linuxUpdatesUi(browser, f, vp, theme, label); await linuxPackagesUi(browser, f, vp, theme, label); await linuxRebootsUi(browser, f, vp, theme, label); await proxmoxUi(browser, f, vp, theme, label); await linuxOverviewUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=proxmox (debugging, 0.275): only Patching → Proxmox VE; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'proxmox') { await proxmoxUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=linux-overview (debugging, 0.277): only the Linux overview and its print view; partial, so the run fails.
  if (process.env.UI_SECTIONS === 'linux-overview') { await linuxOverviewUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=linux-maintenance (debugging, 0.260): only the Linux schedule card, the policy editor and the calendar; the run counts as partial and fails.
  // UI_SECTIONS=network (debugging, 0.270): only the network monitors page; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'network') { await networkMonitorsUi(browser, f, vp, theme, label); return; }
  if (process.env.UI_SECTIONS === 'linux-maintenance') { await linuxMaintenanceUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=recordings (debugging, 0.262): only session recording's settings card, list, device section and player; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'recordings') { await sessionRecordingsUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=third-party (debugging, 0.264): only the device's third-party card and Patching → Third-party updates; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'third-party') { await thirdPartyUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=remediation (debugging, 0.266): only the remediation rules pages and the alert's attempts; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'remediation') { await autoRemediationUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=connect (debugging, 0.271): only Connected Applications; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'connect') { await connectUi(browser, f, vp, theme, label); await connectSyncUi(browser, f, vp, theme, label); await connectDirectoryUi(browser, f, vp, theme, label); await connectTicketsUi(browser, f, vp, theme, label); await connectLocalUi(browser, f, vp, theme, label); return; }
  // UI_SECTIONS=mfa (debugging, 0.178): only enrolment at sign-in; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'mfa') { await mfaEnrolUi(browser, vp, theme, label); return; }
  // UI_SECTIONS=automation (debugging, 0.183): the schedule list, editor and a schedule's detail; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'automation') {
    const c = await newContext(browser, vp, theme);
    try {
      const page = await signIn(c, f.admin.email, label, theme);
      await automationSchedules(page, f, vp, label);
      // The empty list is checked first in every combination, so the
      // schedule is seeded only in the last (phone) one.
      if (vp === 'phone') {
        if (!f.records) f.records = await seedRecordPages(f);
        if (!f.records.signed) f.records.signed = await seedSignedRecords(f);
        await go(page, `/automation/schedules/${f.records.signed.schedule}`);
        check(/On:/.test(await page.locator('main').innerText()) && !/more you cannot see/.test(await page.locator('main').innerText()), `${label}: a schedule's detail names its computers; a Platform Admin is told of none hidden`);
        await cleanCheck(page, `${label} schedule detail`);
      }
    } finally { await c.close(); }
    return;
  }
  // UI_SECTIONS=reports (debugging, 0.190): the schedule form's link, prefill and hovered button; the run counts as partial and fails.
  // UI_SECTIONS=report-pages (debugging, 0.286): only the five device reports (agent coverage's services by customer); the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'report-pages') {
    const c = await newContext(browser, vp, theme);
    try { await reports(await signIn(c, f.admin.email, label, theme), label, vp); } finally { await c.close(); }
    return;
  }
  if (process.env.UI_SECTIONS === 'reports') {
    const c = await newContext(browser, vp, theme);
    try {
      const page = await signIn(c, f.admin.email, label, theme);
      await scheduleExportLinkUi(page, f, vp, label);
    } finally { await c.close(); }
    return;
  }
  // UI_SECTIONS=about (debugging, 0.231): only the About page's updates and Security & Code Quality sections; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'about') {
    const c = await newContext(browser, vp, theme);
    try {
      const page = await signIn(c, f.admin.email, label, theme);
      await updatesPageUi(page, f, vp, theme, label);
    } finally { await c.close(); }
    return;
  }
  // UI_SECTIONS=remote (debugging, 0.171): only the remote support sections; the run counts as partial and fails.
  if (process.env.UI_SECTIONS === 'remote') {
    const c = await newContext(browser, vp, theme);
    try {
      const page = await signIn(c, f.admin.email, label, theme);
      await agentSilentUi(page, f, label);
      await remoteStatesUi(page, f, vp, label);
      await remoteHealthUi(page, f, vp, label);
    } finally { await c.close(); }
    return;
  }
  const ctx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.admin.email, label, theme);
    await themeCheck(page, theme, `${label} console`);
    await shot(page, `${label}-dashboard`);
    await shellChecks(page, vp, label);
    await cleanCheck(page, `${label} menu`);
    if (vp === 'phone') await drawerContrast(page, f, label);
    await devicesAndWorkspace(page, f, vp, label);
    await devicePageGroups(page, f, vp, label);
    await filtersSheet(page, vp, label);
    await deviceListP13(page, f, vp, label);
    await agentSilentUi(page, f, label);
    await dashboardPanelsUi(page, vp, label);
    await alertExplanation(page, f, vp, label);
    await alertEvidenceUi(page, f, vp, label);
    await falsePositiveUi(page, f, vp, label);
    if (vp === 'desktop') await mapMarkers(page, label);
    await savedViewAndBulk(page, f, vp, label);
    await palette(page, f, vp, label);
    await addDevice(page, f, vp, label);
    await reports(page, label, vp);
    await scheduleLinks(page, f, label);
    await periodSummarySchedule(page, f, label);
    await systemStatus(page, label, vp);
    await serverSecurity(page, label, vp);
    await coverage035(page, f, vp, label);
    await centerNoRefusalFlash(page, label);
    await acceptInviteUi(browser, f, vp, theme, label);
    await supportInvitationsUi(browser, f, vp, theme, label);
    await agentRemovedUi(browser, f, vp, theme, label);
    await collaborationUi(browser, f, vp, theme, label);
    await inventoryStateUi(browser, f, vp, theme, label);
    await mdmCorrelationUi(browser, f, vp, theme, label);
    await duplicatesUi(browser, f, vp, theme, label);
    await inventoryCountsUi(browser, f, vp, theme, label);
    await periodSummaryUi(browser, f, vp, theme, label);
    await curatedAppsUi(browser, f, vp, theme, label);
    await featureUpgradesUi(browser, f, vp, theme, label);
    await eventLogSearchUi(browser, f, vp, theme, label);
    await reasonPromptsUi(browser, f, vp, theme, label);
    await appLifecycleUi(browser, f, vp, theme, label);
    await removableStorageUi(browser, f, vp, theme, label);
    await localAdminUi(browser, f, vp, theme, label);
    await appControlUi(browser, f, vp, theme, label);
    await userNoticesUi(browser, f, vp, theme, label);
    await linuxUpdatesUi(browser, f, vp, theme, label);
    await linuxPackagesUi(browser, f, vp, theme, label);
    await linuxMaintenanceUi(browser, f, vp, theme, label);
    await linuxRebootsUi(browser, f, vp, theme, label);
    await sessionRecordingsUi(browser, f, vp, theme, label);
    await thirdPartyUi(browser, f, vp, theme, label);
    await autoRemediationUi(browser, f, vp, theme, label);
    await networkMonitorsUi(browser, f, vp, theme, label);
    await connectUi(browser, f, vp, theme, label);
    await connectSyncUi(browser, f, vp, theme, label);
    await connectDirectoryUi(browser, f, vp, theme, label);
    await connectTicketsUi(browser, f, vp, theme, label);
    await connectLocalUi(browser, f, vp, theme, label);
    await proxmoxUi(browser, f, vp, theme, label);
    await linuxOverviewUi(browser, f, vp, theme, label);
    await mfaEnrolUi(browser, vp, theme, label);
    await fullAgentPage(page, f, vp, theme, label);
    await msaReadinessUi(page, f, vp, theme, label);
    await remoteStatesUi(page, f, vp, label);
    await remoteHealthUi(page, f, vp, label);
    await headerAgentUpgrade(page, f, vp, theme, label);
    await toolsPanel(page, f, vp, theme, label);
    await unlockRemoteDesktopUi(page, f, vp, theme, label);
    await rollbackDisplays(page, f, vp, theme, label);
    await diagnosticsPaletteUi(page, f, vp, theme, label);
    await terminalPanel(page, f, vp, theme, label);
    await filesPanel(page, f, vp, theme, label);
    await mobileDevicesUi(page, f, vp, theme, label);
    await backupsUi(page, f, vp, theme, label);
    await backupSettingsUi(page, f, vp, theme, label);
    await mdmSettingsUi(page, f, vp, theme, label);
    await integrationsUi(page, f, vp, theme, label);
    await remoteAccessUi(page, f, vp, theme, label);
    await effectivePermissionsUi(page, f, vp, theme, label);
    await installDetectUi(page, f, vp, theme, label);
    await localAiUi(page, f, vp, theme, label);
    await updatesPageUi(page, f, vp, theme, label);
    if (theme === 'light') await mainPagesSweep(page, f, vp, label);
    if (theme === 'light' && vp === 'desktop') await requestsOnce(page, f, label);
  } finally { await ctx.close(); }
  await navShell(browser, f, vp, theme, label);
  await mobileRequiresSetup(browser, f, vp, theme, label);
  await apiKeys(browser, f, vp, theme, label);
  if (theme === 'light') await memberChecks(browser, f, vp, theme, label);
  await dashboardFit(browser, f, vp, theme, label);
  if (vp === 'desktop') {
    await dashboardHome(browser, f, theme, label);
    await dashboardBanner(browser, f, theme, label);
    await accentPages(browser, f, theme, label);
  }
}

// ── 0.35: the 0.34 screens, driven ──────────────────────────────────────────
// Everything in this section was typechecked and built in 0.34 but never
// driven in a browser. Each screen gets its own function; seed035() adds
// their fixtures and cleanup035() removes what it added outside the two
// businesses (which cascade).

const sha256 = (b) => createHash('sha256').update(b).digest('hex');

/** The loopback SMTP sink the Email settings page is pointed at. */
const smtp = createSmtpSink();

/**
 * A reference ClientSt0r peer that serves only its signed capabilities
 * document, advertising ticket triage and NOT device_timeline_v1: the state
 * the History tab's AI summary has to describe until ClientSt0r ships it.
 * The request and response signatures are the integration's own
 * (dist/integration/crypto.js); everything else answers 404.
 */
const peer = (() => {
  const C = apiRequire(path.join(API_DIR, 'dist/integration/crypto.js'));
  const dir = mkdtempSync(path.join(tmpdir(), 'rem0te-ui-peer-'));
  const self = generateKeyPairSync('ed25519'), req = generateKeyPairSync('ed25519'), del = generateKeyPairSync('ed25519');
  const ID = 'clientst0r-ui', AUD = 'clientst0r:ui', ORIGIN = `http://127.0.0.1:${PEER_PORT}`;
  const pem = (k) => k.export({ type: 'spki', format: 'pem' }).toString();
  writeFileSync(path.join(dir, 'self.pem'), self.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  const file = path.join(dir, 'peers.json');
  writeFileSync(file, JSON.stringify({
    self: { keyId: 'rem0te-ui-1', privateKeyFile: path.join(dir, 'self.pem') },
    peers: [{
      id: ID, audience: 'rem0te:ui', peerAudience: AUD,
      requestKeys: [{ kid: 'req-1', publicKeyPem: pem(req.publicKey) }], delegationKeys: [{ kid: 'del-1', publicKeyPem: pem(del.publicKey) }],
      inferenceUrl: `${ORIGIN}/api/integration/v1/inference`, eventsUrl: `${ORIGIN}/api/integration/v1/events`,
      capabilitiesUrl: `${ORIGIN}/api/integration/v1/capabilities`, modelProfiles: ['triage-fast', 'summary-fast'],
    }],
  }));
  // 0.102: `stall` holds every request open without an answer (a peer that
  // accepts and never replies), for the P-3 check; `release()` drops them.
  const state = { capsRequests: 0, badSignatures: 0, other: 0, stall: false, held: [] };
  const release = () => { state.stall = false; for (const r of state.held.splice(0)) r.destroy(); };
  const server = createServer((rq, res) => {
    if (state.stall) { state.held.push(res); return; }
    const chunks = []; rq.on('data', (d) => chunks.push(d));
    rq.on('end', () => {
      const body = Buffer.concat(chunks);
      const signed = rq.headers['rem0te-key-id'] === 'rem0te/rem0te-ui-1' && C.verifyEd25519(self.publicKey, C.requestSigningString({
        audience: AUD, method: rq.method, pathWithQuery: rq.url, timestamp: rq.headers['rem0te-timestamp'], nonce: rq.headers['rem0te-nonce'], bodySha256: C.sha256Hex(body),
      }), rq.headers['rem0te-signature']);
      if (!signed) { state.badSignatures++; res.writeHead(401).end(); return; }
      if (rq.method !== 'GET' || rq.url !== '/api/integration/v1/capabilities') { state.other++; res.writeHead(404).end(); return; }
      state.capsRequests++;
      const text = JSON.stringify({ contract: 'ticket-rmm-v1', peer_id: ID, inference_tasks: [{ task: 'ticket_triage_v1', model_profiles: ['triage-fast'] }], clientst0r_version: 'reference' });
      const sig = C.signEd25519(req.privateKey, C.responseSigningString(rq.headers['rem0te-nonce'], C.sha256Hex(Buffer.from(text))));
      res.writeHead(200, { 'content-type': 'application/json', 'rem0te-key-id': `${ID}/req-1`, 'rem0te-response-signature': sig }).end(text);
    });
  });
  return { ID, dir, file, server, state, release };
})();

/** Requests from the simulated computer straight to the suite's API, paced under the burst throttler. */
async function deviceReq(method, p, { body } = {}) {
  await sleep(60);
  const r = await fetch(`${API_ORIGIN}/api/v1${p}`, { method, headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data };
}
const device = chatDevice(deviceReq);

const smtpBefore = { row: undefined };
const relayBefore = { row: undefined };
async function seed035(f) {
  const { tenant, A, admin, owner, main } = f;
  // A signed Windows agent that speaks chat protocol 1, bound to a device secret.
  const chat = await prisma.endpoint.create({ data: {
    tenantId: tenant.id, customerId: A.id, name: `${TAG}-CHAT`, hostname: `${TAG.toLowerCase()}-chat.corp.example.com`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION',
    updateChannel: 'signed', chatProtocol: 1, agentVersion: '0.34.0',
  } });
  const rid = String(100000000 + ((Math.random() * 899999999) | 0));
  const secret = randomBytes(24).toString('hex');
  await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: chat.id, rustdeskId: rid, agentSecretHash: sha256(secret) } });

  // Two approved scripts in Acme's library: one never proposed, one whose
  // allowlist entry the portal last mirrored as ACTIVE. The suite runs no
  // approval signer, so the Run panel has to say so for both.
  const { hashVersion } = apiRequire(path.join(API_DIR, 'dist/script-library/definition.js'));
  const mkScript = async (name, content) => {
    const sc = await prisma.script.create({ data: { scope: 'BUSINESS', tenantId: tenant.id, customerId: A.id, name, createdById: owner.id } });
    const def = { language: 'powershell', targetOs: 'windows', risk: 'low', parameters: [], content };
    let v = await prisma.scriptVersion.create({ data: { scriptId: sc.id, version: 1, description: `${name}: a read-only report for the UI suite.`, ...def, ...hashVersion(def), authorId: owner.id, contributorIds: [owner.id] } });
    v = await prisma.scriptVersion.update({ where: { id: v.id }, data: { status: 'IN_REVIEW', submittedAt: new Date() } });
    v = await prisma.scriptVersion.update({ where: { id: v.id }, data: { status: 'APPROVED', decidedById: admin.id, decidedAt: new Date(), decisionNote: 'Reads only.', approvedSha256: v.contentSha256 } });
    return { script: sc, version: v };
  };
  const unproposed = await mkScript(`${TAG} Spooler status`, "Get-Service -Name 'Spooler' | Select-Object Name, Status\n");
  const listed = await mkScript(`${TAG} Disk report`, "Get-PSDrive -PSProvider FileSystem | Select-Object Name, Used, Free\n");
  const entryId = randomBytes(16).toString('hex');
  await prisma.scriptAllowlistEntry.create({ data: { id: entryId, scriptVersionId: listed.version.id, customerId: A.id, contentSha256: listed.version.contentSha256, status: 'ACTIVE', approvalUrl: `${WEB}/approve/script/${entryId}`, proposedById: admin.id } });

  // A confirmed address in Acme, for a scheduled report to go to.
  const recipient = await prisma.emailRecipient.create({ data: { scopeKey: `b:${A.id}`, customerId: A.id, address: `ui-reports-${sfx}@test.invalid`, label: 'UI suite', verifiedAt: new Date(), addedById: owner.id } });
  // Acme is mapped to the reference ClientSt0r peer.
  await prisma.integrationOrgMapping.create({ data: { peerId: peer.ID, externalOrgId: `org-ui-${sfx}`, customerId: A.id, tenantId: tenant.id, createdById: 'e2e-ui' } });
  // A migration to the signed agent requested for the main computer, so the status page has a row.
  await prisma.agentMigration.create({ data: { endpointId: main.id, tenantId: tenant.id, customerId: A.id, nonce: `mig_${randomBytes(30).toString('base64url')}`, reason: `${TAG} pilot machine`, requestedById: admin.id } });
  // 0.37: a standard Windows agent in Birch with a device secret and an old
  // agent (so "Agent out of date"), for the header's Upgrade to full agent.
  // In B so that A's rule-group members and counts are unchanged.
  const upg = await prisma.endpoint.create({ data: {
    tenantId: tenant.id, customerId: f.B.id, name: `${TAG}-UPGRADE`, hostname: `${TAG.toLowerCase()}-upgrade.corp.example.com`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: '0.19.0', ipAddress: '10.20.0.9',
  } });
  await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: upg.id, rustdeskId: String(100000000 + ((Math.random() * 899999999) | 0)), agentSecretHash: sha256(randomBytes(24).toString('hex')) } });
  // 0.66: an event alert as DS-HOME1's was after reclassification — the
  // known-harmless shadow-copy event, one of two counted events unseen — on a
  // computer of its own in Birch, under a monitor on that computer only.
  const cl = apiRequire(path.join(API_DIR, 'dist/monitoring/classify.js'));
  const eng = apiRequire(path.join(API_DIR, 'dist/monitoring/engine.js'));
  const ds = await prisma.endpoint.create({ data: {
    tenantId: tenant.id, customerId: f.B.id, name: `${TAG}-DSHOME1`, hostname: `${TAG.toLowerCase()}-dshome1.corp.example.com`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION',
  } });
  const diskRule = await prisma.monitorRule.create({ data: { scopeKey: `e:${ds.id}`, customerId: f.B.id, endpointId: ds.id, key: 'disk-errors', kind: 'EVENT_MATCH', name: 'Disk errors in the System log', severity: 'CRITICAL', params: eng.DISK_ERRORS_PARAMS, createdById: admin.id } });
  const sample = { eventId: 11, level: 4, provider: 'Microsoft-Windows-Kernel-General', message: 'TxR init phase for hive \\??\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy59\\Windows\\System32\\config\\DRIVERS (TM: {00000000-0000-4000-8000-0000000000a5}, RM: {00000000-0000-4000-8000-0000000000a4}) finished with result=0xC00000A2 (Internal code=7).' };
  const decision = cl.classifyEvents({ severity: 'CRITICAL', params: eng.DISK_ERRORS_PARAMS }, { count: 2, samples: [sample] });
  const dsAlert = await prisma.monitorAlert.create({ data: {
    tenantId: tenant.id, customerId: f.B.id, endpointId: ds.id, ruleId: diskRule.id, ruleKey: 'disk-errors', kind: 'EVENT_MATCH', dedupKey: `disk-errors:${ds.id}`,
    severity: decision.severity, title: `${TAG}-DSHOME1: 2 matching events in System`, detail: { log: 'System', count: 2, sample, samples: [sample], newestAt: new Date().toISOString(), threshold: 1 },
    classification: decision, classifierVersion: decision.v, fingerprint: decision.fingerprint,
    events: { create: [{ type: 'raised', detail: { rule: 'disk-errors' } }, { type: 'reclassified', detail: { from: 'CRITICAL', to: 'WARNING', class: 'UNKNOWN', basis: 'partial' } }] },
  } });
  // The migration script needs an address to name: with no https public
  // address here (PUBLIC_API_URL is this suite's http web), the relay host.
  const tset = await prisma.tenantSettings.findFirst({ orderBy: { createdAt: 'asc' } });
  if (tset && !tset.rustdeskRelayHost) { relayBefore.row = { id: tset.id, value: tset.rustdeskRelayHost }; await prisma.tenantSettings.update({ where: { id: tset.id }, data: { rustdeskRelayHost: 'relay.example.com' } }); }
  // The outbound-email singleton is global: remember it to put it back.
  smtpBefore.row = await prisma.smtpSettings.findUnique({ where: { id: 'singleton' } });
  return { chat: { id: chat.id, rid, secret, hostname: chat.hostname, platform: 'Windows' }, unproposed, listed, recipient, upg, dsAlert };
}

async function cleanup035() {
  const ids = created.businesses;
  const steps = [
    ['integration mappings', () => prisma.integrationOrgMapping.deleteMany({ where: { customerId: { in: ids } } })],
    ['report schedules', () => prisma.reportSchedule.deleteMany({ where: { customerId: { in: ids } } })],
    ['relay host', async () => {
      if (!relayBefore.row) return;
      await prisma.tenantSettings.update({ where: { id: relayBefore.row.id }, data: { rustdeskRelayHost: relayBefore.row.value } });
      relayBefore.row = undefined;
    }],
    ['smtp settings', async () => {
      if (smtpBefore.row === undefined) return;
      if (smtpBefore.row === null) await prisma.smtpSettings.deleteMany({ where: { id: 'singleton' } });
      else { const { id, updatedAt, ...rest } = smtpBefore.row; await prisma.smtpSettings.update({ where: { id }, data: rest }); }
      smtpBefore.row = undefined;
    }],
  ];
  for (const [what, fn] of steps) {
    try { await fn(); } catch (e) { console.error(`  cleanup (${what}): ${e.message.split('\n').filter(Boolean).pop()}`); }
  }
}

/**
 * A step-up lasts ten minutes (the step_up cookie), so an earlier flow in the
 * same session would let a later one through unasked. Each flow that must be
 * asked forgets it first.
 */
async function forgetStepUp(page) {
  await page.context().clearCookies({ name: 'step_up' });
}
/** The step-up dialog must appear; fill it with the password and confirm. */
async function confirmStepUp(page, label, what) {
  const dlg = stepUpDialog(page);
  await dlg.waitFor({ timeout: 10_000 }).catch(() => {});
  check(await dlg.isVisible(), `${label}: ${what} asks to confirm it's you`);
  await dlg.locator('#stepup-value').fill(PW);
  await dlg.getByRole('button', { name: 'Confirm' }).click();
  await dlg.waitFor({ state: 'hidden', timeout: 10_000 }).catch(() => {});
}

/**
 * Chat (0.34): start one, send a message, and watch its receipt move only as
 * the simulated computer acknowledges it over the real device routes; the
 * person's reply appears; ending it files it under Earlier chats.
 */
async function chatTab(page, f, vp, label) {
  const ep = f.c.chat;
  await go(page, `/endpoints/${ep.id}?tab=chat`);
  if (!(await page.locator('[data-testid="chat-tab"]').isVisible().catch(() => false))) {
    await openTab(page, 'chat');
    await page.locator('[data-testid="chat-tab"]').waitFor({ timeout: 15_000 });
  }
  await settled(page);
  check(!(await page.locator('[data-testid="chat-unsupported"]').isVisible()) && await page.locator('[data-testid="chat-start"]').isVisible(), `${label}: a signed agent with chat offers Start chat`);
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await page.locator('[data-testid="chat-start"]').click();
  const presence = page.locator('[data-testid="chat-presence"]');
  await presence.waitFor({ timeout: 15_000 }).catch(() => {});
  check(await presence.getAttribute('data-presence').catch(() => null) === 'waiting_for_checkin', `${label}: a new chat waits for the computer's check-in, and says so`, await presence.innerText().catch(() => ''));
  const conv = await prisma.chatConversation.findFirst({ where: { endpointId: ep.id, status: 'OPEN' } });
  const text = `${TAG} ${label}: is the printer on?`;
  await page.locator('[data-testid="chat-input"]').fill(text);
  await page.locator('[data-testid="chat-send"]').click();
  const receipt = page.locator('[data-testid="chat-message"]').filter({ hasText: text }).locator('[data-testid="chat-receipt"]');
  await receipt.waitFor({ timeout: 15_000 }).catch(() => {});
  check(await receipt.getAttribute('data-receipt').catch(() => null) === 'sent' && /not yet confirmed/.test(await receipt.innerText().catch(() => '')), `${label}: sent, and "not yet confirmed by the computer" until it is`, await receipt.innerText().catch(() => ''));
  if (vp === 'phone') await noSideScroll(page, `${label} chat`);

  // The computer: picks it up, opens the window, shows it, reads it.
  let r = await device.poll(ep, { state: 'connecting', noWait: true });
  const mine = r.data?.messages?.find((m) => m.text === text);
  check(r.status === 200 && r.data?.conversation?.id === conv?.id && !!mine, `${label}: the simulated computer's poll is handed the conversation and the message`, `HTTP ${r.status} ${JSON.stringify(r.data).slice(0, 300)}`);
  const want = async (state, presenceCode) => {
    await page.waitForFunction(([t, s]) => [...document.querySelectorAll('[data-testid="chat-message"]')].some((m) => m.textContent.includes(t) && m.querySelector(`[data-receipt="${s}"]`)), [text, state], { timeout: 15_000 }).catch(() => {});
    if (presenceCode) await page.waitForFunction((c) => document.querySelector('[data-testid="chat-presence"]')?.getAttribute('data-presence') === c, presenceCode, { timeout: 15_000 }).catch(() => {});
    return { receipt: await receipt.getAttribute('data-receipt').catch(() => null), presence: await presence.getAttribute('data-presence').catch(() => null) };
  };
  await device.poll(ep, { state: 'no_user', delivered: [mine?.id], noWait: true });
  let s1 = await want('delivered', 'no_user');
  check(s1.receipt === 'delivered' && s1.presence === 'no_user', `${label}: acknowledged by the computer → "Delivered to the agent"; nobody signed in is said as such`, JSON.stringify(s1));
  await device.poll(ep, { state: 'window_open', userName: 'ACME\\frontdesk', shown: [mine?.id], noWait: true });
  s1 = await want('shown', 'window_open');
  const ptxt = await presence.innerText().catch(() => '');
  check(s1.receipt === 'shown' && s1.presence === 'window_open' && ptxt.includes('ACME\\frontdesk'), `${label}: the window opened for ACME\\frontdesk and drew it → "Shown on screen"`, `${JSON.stringify(s1)} ${ptxt}`);
  await device.poll(ep, { read: [mine?.id], noWait: true });
  s1 = await want('read');
  check(s1.receipt === 'read', `${label}: in front of the person → "Read"`, JSON.stringify(s1));
  const answer = `${TAG} yes, it is on <b>now</b>`;
  r = await device.reply(ep, conv?.id, answer);
  const reply = page.locator('[data-testid="chat-message"]').filter({ hasText: answer });
  await reply.waitFor({ timeout: 15_000 }).catch(() => {});
  check(r.status === 200 && await reply.isVisible() && /\(at the device\)/.test(await reply.innerText().catch(() => '')) && await reply.locator('b').count() === 0,
    `${label}: the person's reply appears, signed from the computer, as text (no HTML)`, `HTTP ${r.status} ${await reply.innerText().catch(() => '')}`);
  await shot(page, `${label}-chat`);
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await page.locator('[data-testid="chat-end"]').click();
  await page.locator('[data-testid="chat-start"]').waitFor({ timeout: 15_000 }).catch(() => {});
  const ended = await prisma.chatConversation.findUnique({ where: { id: conv?.id ?? '' } });
  check(ended?.status === 'ENDED' && await page.locator('[data-testid="chat-past"]').count() >= 1, `${label}: End chat ends it and files it under Earlier chats`, ended?.status);
  await cleanCheck(page, `${label} Chat tab`);
}

/**
 * The Run panel on an approved version (0.34). This suite runs no approval
 * signer, so whatever the allowlist says, the panel must say a script cannot
 * be run here and offer no control that pretends otherwise.
 */
async function scriptRunPanel(page, f, vp, label) {
  for (const [which, sc] of [['never proposed', f.c.unproposed], ['mirrored as on the allowlist', f.c.listed]]) {
    await go(page, `/automation/scripts/${sc.script.id}`);
    const panel = page.locator('[data-script-run-panel]');
    await panel.waitFor({ timeout: 15_000 }).catch(() => {});
    const t = await panel.innerText().catch(() => '');
    const buttons = await panel.locator('button').evaluateAll((els) => els.map((e) => (e.textContent ?? '').trim()));
    check(/No approval signer is configured on this server, so scripts cannot be run here/.test(t) && /Not yet run on a real Windows computer/.test(t),
      `${label}: Run panel (${which}) says no approval signer is configured and that it has not run on real Windows`, t.slice(0, 300));
    if (sc === f.c.unproposed) {
      // 0.111: "Not enabled yet" (enabling is proposing, L3 and above); direct mode still says "Not proposed yet".
      check(/Not (enabled|proposed) yet/.test(t) && !buttons.some((b) => /Propose|Enable|Request a run/.test(b)), `${label}: never proposed: "Not enabled yet", and no Enable or Request a run without a signer`, buttons.join(' | '));
    } else {
      check(/On the signer's allowlist/.test(t) && !buttons.some((b) => /Request a run|Revoke/.test(b)), `${label}: on the allowlist but no signer: the entry is shown, and neither Request a run nor Revoke is offered`, buttons.join(' | '));
    }
    if (vp === 'phone') await noSideScroll(page, `${label} script page`);
    await cleanCheck(page, `${label} Run panel (${which})`);
  }
  await shot(page, `${label}-script-run`);
}

let swSeq = 0;
/** Software catalog (0.34): add an entry through step-up, then find it in the compliance report. */
async function softwareCatalog(page, f, vp, label) {
  await go(page, '/automation/software');
  await page.getByRole('button', { name: 'Add software' }).click();
  const n = ++swSeq;
  const pkg = `UiE2e.Tool${sfx}${n}`, name = `${TAG} Tool ${n}`;
  await page.locator('#se-pkg').fill(pkg);
  await page.locator('#se-version').fill('1.2.3');
  await page.locator('#se-name').fill(name);
  if (await page.locator('#se-scope').count()) await page.locator('#se-scope').selectOption('business');
  if (await page.locator('#se-biz').count()) await page.locator('#se-biz').selectOption(f.A.id);
  await page.getByRole('radio', { name: 'Paste it myself' }).check();
  await page.locator('#se-sha').fill(sha256(`${pkg}-installer`));
  await page.locator('#det-version').fill('1.2.3');
  await page.locator('#det-name').fill('UI Tool');
  if (vp === 'phone') await noSideScroll(page, `${label} Add software`);
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await forgetStepUp(page);
  await page.getByRole('button', { name: 'Add to the catalog' }).click();
  await confirmStepUp(page, label, 'adding to the software catalog');
  await page.waitForURL((u) => /^\/automation\/software\/[^/]+$/.test(u.pathname) && !u.pathname.endsWith('/deployments'), { timeout: 15_000 }).catch(() => {});
  await settled(page);
  await page.locator('main').getByText(name).first().waitFor({ timeout: 15_000 }).catch(() => {});
  const row = await prisma.softwareCatalogEntry.findFirst({ where: { customerId: f.A.id, packageId: pkg } });
  check(!!row && row.hashSource === 'ADMIN_PASTED' && new URL(page.url()).pathname === `/automation/software/${row.id}` && (await page.locator('main').innerText()).includes(name),
    `${label}: confirming adds the entry, pinned to the pasted hash, and opens it`, `${page.url()} row=${JSON.stringify(row && { id: row.id, src: row.hashSource })} main="${(await page.locator('main').innerText()).slice(0, 200)}"`);
  if (vp === 'phone') await noSideScroll(page, `${label} catalog entry`);
  await cleanCheck(page, `${label} Software catalog`, stepUp403);

  await go(page, `/reports/software-compliance?businessId=${f.A.id}`);
  await page.locator('main table').first().waitFor({ timeout: 15_000 }).catch(() => {});
  const txt = await page.locator('main').innerText();
  check(txt.includes(name) && /Unknown is a coverage gap/.test(txt) && !/could not be loaded|not available to you/i.test(txt), `${label}: the software compliance report lists the new entry`, txt.slice(0, 300));
  if (vp === 'phone') await noSideScroll(page, `${label} software compliance`);
  await shot(page, `${label}-software-compliance`);
  await cleanCheck(page, `${label} Software compliance report`);
}

/** Email settings (0.34): save a loopback relay through step-up, and send a test email that the sink receives. */
async function emailSettings(page, f, vp, label) {
  await go(page, '/settings/email');
  await page.locator('[data-testid="smtp-settings"]').waitFor({ timeout: 15_000 });
  const allowed = await page.locator('[data-testid="smtp-settings"]').innerText();
  check(/a relay on this server \(SMTP_ALLOW_LOCAL_RELAY=loopback\)/.test(allowed), `${label}: Email says which relays this server allows (loopback here)`, allowed.slice(0, 200));
  const enabled = page.locator('[data-testid="smtp-settings"] label').filter({ hasText: 'Send email' }).locator('input[type=checkbox]');
  if (!(await enabled.isChecked())) await enabled.check();
  await page.locator('#smtp-host').fill('127.0.0.1');
  await page.locator('#smtp-port').fill(String(SMTP_PORT));
  await page.locator('#smtp-tls').selectOption('none');
  await page.locator('#smtp-from').fill(`ui-${sfx}@test.invalid`);
  await page.locator('#smtp-from-name').fill(`${TAG} rem0te`);
  if (vp === 'phone') await noSideScroll(page, `${label} Email`);
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await forgetStepUp(page);
  await page.getByRole('button', { name: 'Save (re-authenticate)' }).click();
  await confirmStepUp(page, label, 'saving the relay');
  await page.getByText('Email settings saved.').waitFor({ timeout: 15_000 }).catch(() => {});
  const row = await prisma.smtpSettings.findUnique({ where: { id: 'singleton' } });
  check(row?.enabled === true && row.host === '127.0.0.1' && row.port === SMTP_PORT && row.tlsMode === 'none' && await page.getByText('Email settings saved.').isVisible(),
    `${label}: saving through step-up stores the relay and says so`, JSON.stringify(row && { enabled: row.enabled, host: row.host, port: row.port, tls: row.tlsMode }));
  const shown = { host: await page.locator('#smtp-host').inputValue(), port: await page.locator('#smtp-port').inputValue(), tls: await page.locator('#smtp-tls').inputValue(), on: await enabled.isChecked() };
  check(shown.host === '127.0.0.1' && shown.port === String(SMTP_PORT) && shown.tls === 'none' && shown.on, `${label}: after saving, the form shows the relay that was saved`, JSON.stringify(shown));
  const before = smtp.sink.messages.length;
  await page.locator('[data-testid="smtp-test"]').waitFor({ timeout: 10_000 });
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await page.getByRole('button', { name: 'Send test email' }).click();
  // The page names the address masked (u…@test.invalid); the sink proves which one.
  const sent = page.getByText(/^Test email sent to .+@test\.invalid\.$/);
  await sent.waitFor({ timeout: 20_000 }).catch(() => {});
  const mail = await smtp.waitMail((m) => smtp.sink.messages.indexOf(m) >= before && m.to.includes(f.admin.email), 10_000);
  check(await sent.isVisible() && !!mail && mail.from === `ui-${sfx}@test.invalid`, `${label}: Send test email reaches the loopback relay, and the page says it was sent`, `${mail ? `${mail.from} → ${mail.to} "${mail.subject}"` : `no mail (${smtp.sink.messages.length} in the sink)`} page: ${(await page.locator('main').innerText()).split('\n').filter((l) => /test email/i.test(l)).join(' / ')}`);
  await shot(page, `${label}-email`);
  await cleanCheck(page, `${label} Email settings`, stepUp403);
}

/** Scheduled reports (0.34): create one for Acme, to its confirmed address, through step-up. */
async function scheduledReports(page, f, vp, label) {
  await go(page, '/reports/schedules');
  await page.locator('#sched-business').selectOption(f.A.id);
  const form = page.locator('[data-testid="report-schedule-form"]');
  await form.waitFor({ timeout: 15_000 });
  await form.locator('label').filter({ hasText: f.c.recipient.address }).locator('input[type=checkbox]').check();
  await form.locator('#sf-time').fill('07:30');
  await form.locator('#sf-tz').fill('Europe/London');
  if (vp === 'phone') await noSideScroll(page, `${label} Scheduled reports`);
  const before = await prisma.reportSchedule.count({ where: { customerId: f.A.id } });
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await forgetStepUp(page);
  await form.getByRole('button', { name: 'Create (re-authenticate)' }).click();
  await confirmStepUp(page, label, 'creating a scheduled report');
  await page.getByText('Schedule created.').waitFor({ timeout: 15_000 }).catch(() => {});
  const rows = await prisma.reportSchedule.findMany({ where: { customerId: f.A.id }, orderBy: { createdAt: 'desc' } });
  const s = rows[0];
  check(rows.length === before + 1 && s.time === '07:30' && s.timeZone === 'Europe/London' && s.recipientIds.includes(f.c.recipient.id) && s.ownerId === f.admin.id && !!s.nextRunAt,
    `${label}: creating stores one schedule to the confirmed address, with its next run`, JSON.stringify(s && { time: s.time, tz: s.timeZone, next: s.nextRunAt }));
  await page.locator('[data-testid="report-schedules"]').getByText(/07:30/).first().waitFor({ timeout: 10_000 }).catch(() => {});
  check(await page.getByText('Schedule created.').isVisible() && (await page.locator('[data-testid="report-schedules"]').innerText()).includes('07:30'), `${label}: the page says so and lists it`);
  // 0.174 (rep.delivery-diagnostics): the schedule's delivery history opens, read-only, with no run yet.
  const diagReads = [];
  const onDiag = (r) => { if (/\/reports\/schedules\/[^/]+\/deliveries$/.test(new URL(r.url()).pathname)) diagReads.push(r.method()); };
  page.on('request', onDiag);
  await page.locator('[data-testid="delivery-diagnostics-open"]').first().click().catch(() => {});
  await page.locator('[data-testid="delivery-diagnostics"]').waitFor({ timeout: 10_000 }).catch(() => {});
  const diag = await page.locator('[data-testid="delivery-diagnostics"]').innerText().catch(() => '');
  page.off('request', onDiag);
  check(/Next period: W:|Next period: M:/.test(diag) && /No run yet\./.test(diag) && /Recipients: 1 of 1 confirmed/.test(diag) && diagReads.length >= 1 && diagReads.every((m) => m === 'GET'),
    `${label}: Deliveries opens the schedule's history, read-only: the next period, no run yet, the recipients counted`, `${diagReads.join(',')} | ${diag.slice(0, 300)}`);
  await shot(page, `${label}-schedules`);
  await cleanCheck(page, `${label} Scheduled reports`, stepUp403);
}

/** The Agent card on Overview (0.34) and Agent migrations, reached from its link and from the Devices tab (0.35). */
async function agentCardAndMigrations(page, f, vp, label) {
  await go(page, `/endpoints/${f.main.id}`);
  const card = page.locator('[data-testid="agent-card"]');
  await card.waitFor({ timeout: 15_000 });
  await page.waitForFunction(() => !/Loading…/.test(document.querySelector('[data-testid="agent-card"]')?.textContent ?? 'Loading…'), null, { timeout: 15_000 }).catch(() => {});
  const t = await card.innerText();
  check(/Standard \(Windows\)/.test(t) && t.includes('0.33.0') && /pilot machine/.test(t) && !/could not be loaded/.test(t), `${label}: the Agent card shows the agent, its version and the open migration request`, t.slice(0, 400));
  check(await card.getByTestId('agent-migration').isVisible(), `${label}: and the move to the signed agent: offered, or why not`);
  if (vp === 'phone') await noSideScroll(page, `${label} Agent card`);
  await card.getByRole('link', { name: 'Agent migrations' }).click();
  await page.waitForURL((u) => u.pathname === '/endpoints/agent-migrations', { timeout: 15_000 });
  await hydrated(page); await settled(page);
  const table = page.locator('[data-testid="migration-table"]');
  await table.waitFor({ timeout: 15_000 }).catch(() => {});
  const row = table.locator('tr').filter({ hasText: `${TAG}-WS-01` });
  const counts = await page.locator('[data-testid="migration-counts"]').innerText().catch(() => '');
  check(await row.count() === 1 && /Pending/.test(await row.innerText()) && /Pending: [1-9]/.test(counts), `${label}: Agent migrations lists the request as Pending, and counts it`, counts);
  const current = await page.locator('[data-section-tabs="devices"] a[aria-current="page"]').innerText().catch(() => null);
  check(current === 'Agent migrations', `${label}: Agent migrations is the current Devices tab`, String(current));
  if (vp === 'phone') await noSideScroll(page, `${label} Agent migrations`);
  await shot(page, `${label}-agent-migrations`);
  await cleanCheck(page, `${label} Agent card and migrations`);
}

/**
 * Devices → Full agent (0.37), as the Platform Admin, at both widths and in
 * both themes: reached from the Agent card's link; four steps with their
 * live state — this suite's API has no signed repository, so step 1 is not
 * done and shows the setup command verbatim; step 3 says the portal cannot
 * see the timer; the automatic migration says this API's sweep is off
 * (AUTO_MIGRATION_SWEEP=off) and offers its controls; the honest note; the
 * Devices tab is current; and no sideways scroll at 375 px.
 */
async function fullAgentPage(page, f, vp, theme, label) {
  await go(page, `/endpoints/${f.main.id}`);
  const card = page.locator('[data-testid="agent-card"]');
  await card.waitFor({ timeout: 15_000 });
  await card.getByTestId('agent-card-full-agent').click();
  await page.waitForURL((u) => u.pathname === '/endpoints/full-agent', { timeout: 15_000 });
  await hydrated(page); await settled(page);
  await page.locator('[data-testid="full-agent-steps"]').waitFor({ timeout: 15_000 }).catch(() => {});
  const h1 = await page.locator('main h1').first().innerText().catch(() => '');
  const states = await page.locator('[data-testid^="full-agent-step-"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-state')));
  check(h1 === 'Full agent' && states.length === 4 && states[0] === 'todo', `${label}: Full agent opens from the Agent card with four steps; step 1 not done here`, JSON.stringify({ h1, states }));
  const s1 = await page.getByTestId('full-agent-step-1').innerText().catch(() => '');
  check(s1.includes('sudo ./deploy/release/rem0te-signed-setup.sh') && /The easy way/.test(s1), `${label}: step 1 shows the setup command verbatim and links "The easy way"`, s1.slice(0, 300));
  const s3 = await page.getByTestId('full-agent-step-3').innerText().catch(() => '');
  check(s3.includes('rem0te-timestamp-refresh.timer') && s3.includes('sudo rem0te-signed-status') && /cannot see that timer/.test(s3), `${label}: step 3 names the timer and the status command and says the portal cannot see the timer`, s3.slice(0, 300));
  const auto = page.getByTestId('full-agent-auto');
  const at = await auto.innerText().catch(() => '');
  check(await auto.getAttribute('data-gate') === 'process_off' && /AUTO_MIGRATION_SWEEP=off/.test(at) && await page.getByTestId('full-agent-turn-off').isVisible(),
    `${label}: the automatic migration says this API's sweep is off, and the Platform Admin can turn it off`, at.slice(0, 300));
  check(/have not yet run on real Windows/.test(await page.getByTestId('full-agent-honest').innerText().catch(() => '')), `${label}: the honest note: nothing has run on real Windows yet`);
  const current = await page.locator('[data-section-tabs="devices"] a[aria-current="page"]').innerText().catch(() => null);
  check(current === 'Full agent', `${label}: Full agent is the current Devices tab`, String(current));
  await themeCheck(page, theme, `${label} Full agent`);
  if (vp === 'phone') await noSideScroll(page, `${label} Full agent`);
  await shot(page, `${label}-full-agent`);
  await cleanCheck(page, `${label} Full agent`);
}

// ── 0.69: Managed Secure Access readiness ──────────────────────────────────
// A third business of its own, so no other screen's counts move: one signed
// 0.69 computer whose stored preflight is a lab-tested RustDesk with every
// read answered (Compatible). Its name carries no TAG, so the device list,
// the palette and the map never meet it.
async function seedMsa(f) {
  const C = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `RDY ${sfx} Readiness` } });
  created.businesses.push(C.id);
  const ready = await prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: C.id, name: `RDY-${sfx}-READY`, hostname: `rdy-${sfx}.corp.example.com`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION',
    updateChannel: 'signed', signedSeenAt: new Date(), agentVersion: '0.69.0', ipAddress: '10.20.0.9',
  } });
  const keys = Object.fromEntries(['access-mode', 'enable-keyboard', 'enable-clipboard', 'enable-file-transfer', 'enable-audio', 'enable-tunnel',
    'enable-remote-restart', 'approve-mode', 'verification-method', 'allow-auto-disconnect', 'auto-disconnect-timeout'].map((k) => [k, 'ok']));
  await prisma.rustdeskPreflight.create({ data: {
    endpointId: ready.id, checkedAt: new Date(Date.now() - 3600_000), schema: 'rem0te-rustdesk-preflight/1', installed: true, expectedPath: true,
    version: '1.4.7+65', build: 'flutter', service: 'running', cli: 'ok', keys, keysOk: 11, durationMs: 1300, agentVersion: '0.69.0',
  } });
  return { C, ready };
}

/**
 * Remote access readiness (0.69), as the Platform Admin, at both widths and
 * in both themes: the device card on a Compatible computer and on the main
 * (standard agent, Unsupported) one, each leading with "Readiness only";
 * its link to Devices → Remote access readiness; the counts; filtering by a
 * count (wait for the rows the click must produce: settled() only covers the
 * first load); the Devices tab is current; no sideways scroll at 375 px.
 */
async function msaReadinessUi(page, f, vp, theme, label) {
  const NOTE = 'Readiness only — Managed Secure Access is not available yet; nothing has changed on this device.';
  const cardState = async () => {
    const card = page.getByTestId('msa-readiness-card');
    await card.waitFor({ timeout: 15_000 });
    await page.getByTestId('msa-card-state').waitFor({ timeout: 15_000 }).catch(() => {});
    return { card, state: await page.getByTestId('msa-card-state').getAttribute('data-state').catch(() => null), text: await card.innerText().catch(() => '') };
  };
  // 0.138: the Compatible computer stands for an agent still reporting. It was seeded once, at the start,
  // and the fourth context (phone/dark) reached it more than HEARTBEAT_STALE_MS later on a loaded host,
  // where it read "not reporting". A heartbeat now, as the agent would send.
  await prisma.endpoint.update({ where: { id: f.msa.ready.id }, data: { lastSeenAt: new Date(), signedSeenAt: new Date(), isOnline: true } });
  await go(page, `/endpoints/${f.msa.ready.id}`);
  let c = await cardState();
  check(c.state === 'compatible' && c.text.includes(NOTE) && /lab-tested release/.test(c.text) && /11 of 11 answered/.test(c.text) && /1\.4\.7\+65/.test(c.text) && /not managed now/.test(c.text),
    `${label}: the device card says Readiness only first, then Compatible with its reasons and facts`, c.text.slice(0, 500));
  if (vp === 'phone') await noSideScroll(page, `${label} readiness card`);
  await shot(page, `${label}-msa-card`);
  await go(page, `/endpoints/${f.main.id}`);
  c = await cardState();
  check(c.state === 'unsupported' && c.text.includes(NOTE) && /standard agent/.test(c.text), `${label}: a standard-agent computer reads Unsupported, with the same note`, c.text.slice(0, 300));
  await c.card.getByTestId('msa-card-fleet-link').click();
  await page.waitForURL((u) => u.pathname === '/endpoints/remote-readiness', { timeout: 15_000 });
  await hydrated(page); await settled(page);
  await page.getByTestId('msa-fleet-counts').waitFor({ timeout: 15_000 }).catch(() => {});
  const h1 = await page.locator('main h1').first().innerText().catch(() => '');
  const note = await page.getByTestId('msa-fleet-note').innerText().catch(() => '');
  const compat = Number((await page.getByTestId('msa-count-compatible').innerText().catch(() => '0')).split('\n')[0]);
  check(h1 === 'Remote access readiness' && /nothing has changed on any device/.test(note) && compat >= 1 && await page.locator('[data-testid^="msa-count-"]').count() === 4,
    `${label}: Remote access readiness opens from the card: the note, four counts, Compatible ≥ 1`, JSON.stringify({ h1, note, compat }));
  await page.getByTestId('msa-count-compatible').click();
  await page.waitForFunction(() => {
    const rows = [...document.querySelectorAll('[data-testid="msa-fleet-rows"] li')];
    return rows.length > 0 && rows.every((r) => r.getAttribute('data-state') === 'compatible');
  }, null, { timeout: 15_000 }).catch(() => {});
  const rows = await page.locator('[data-testid="msa-fleet-rows"] li').evaluateAll((els) => els.map((e) => ({ s: e.getAttribute('data-state'), t: e.textContent ?? '' })));
  check(rows.length >= 1 && rows.every((r) => r.s === 'compatible') && rows.some((r) => r.t.includes(`RDY-${sfx}-READY`)) && await page.getByTestId('msa-count-compatible').getAttribute('aria-pressed') === 'true',
    `${label}: clicking Compatible lists only compatible computers, ours among them`, JSON.stringify(rows.slice(0, 5)));
  await page.getByTestId('msa-filter-clear').click();
  await page.waitForFunction(() => [...document.querySelectorAll('[data-testid="msa-fleet-rows"] li')].some((r) => r.getAttribute('data-state') !== 'compatible'), null, { timeout: 15_000 }).catch(() => {});
  const states = await page.locator('[data-testid="msa-fleet-rows"] li').evaluateAll((els) => [...new Set(els.map((e) => e.getAttribute('data-state')))]);
  check(states.includes('unsupported') && states.every((s) => ['unsupported', 'upgrade_available', 'compatible', 'unknown'].includes(s)), `${label}: Show all brings the rest back, and no computer is managed`, JSON.stringify(states));
  const current = await page.locator('[data-section-tabs="remote"] a[aria-current="page"]').innerText().catch(() => null);
  check(current === 'Remote access readiness', `${label}: Remote access readiness is the current Remote support tab (0.87)`, String(current));
  await themeCheck(page, theme, `${label} Remote access readiness`);
  if (vp === 'phone') await noSideScroll(page, `${label} Remote access readiness`);
  await shot(page, `${label}-remote-readiness`);
  await cleanCheck(page, `${label} Remote access readiness`);

  // 0.73: Devices → Managed sessions with MSA_GRANTS off says so and asks no
  // gated route (the final msaGated check covers every request it made).
  await go(page, '/endpoints/managed-sessions');
  await page.getByTestId('msa-sessions-off').waitFor({ timeout: 15_000 }).catch(() => {});
  const off = await page.getByTestId('msa-sessions-off').innerText().catch(() => '');
  check(/not switched on on this server/.test(off) && await page.getByTestId('msa-cutover-runs').count() === 0,
    `${label}: Managed sessions says Managed Secure Access is off, and no cutover-run controls are drawn`, off.slice(0, 200));
  const cur = await page.locator('[data-section-tabs="remote"] a[aria-current="page"]').innerText().catch(() => null);
  check(cur === 'Managed sessions', `${label}: Managed sessions is the current Remote support tab (0.87)`, String(cur));
  if (vp === 'phone') await noSideScroll(page, `${label} Managed sessions`);
  await cleanCheck(page, `${label} Managed sessions`);
}

/**
 * 0.91 (UX P1-5, directive §12): the eight remote-support states. Three
 * sessions on the main device, each with only the evidence its stage needs:
 * the agent seeing it now (Session active), RustDesk opened (Client opened)
 * and the technician's own word (confirmed, never active). Then the device's
 * Managed Secure Access card lists its twelve items, with Enabled "No" while
 * the switch is off.
 */
/** 0.171 (§161): three facts apart on the device page, Unknown never fine, and the repair path as text. */
/**
 * 0.278 (§285, ra.technician-collaboration): who else is on a device, and
 * handoff notes on a device and an alert. A Platform Admin opens a device on
 * which the customer's owner has a fresh presence row and an open remote
 * session (seeded): the bar names the owner with "Viewing this device" and
 * the session's words, and says to talk first; axe finds nothing. On the
 * Handoff notes tab the admin adds a note marked Handoff with a mention
 * (the picker lists the owner) and a password in it, which the page shows
 * [redacted]; replies; edits through the console's confirmation (axe on it),
 * after which the note says Edited and keeps its earlier version. On the
 * alert, the same thread. A Business User with View devices only sees no
 * form, and not the MSP's notes (the side rule). Every state is a word.
 */
async function collaborationUi(browser, f, vp, theme, label) {
  const name = `${TAG}-COLLAB-${vp[0]}${theme[0]}`;
  const dev = await prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: f.A.id, name, hostname: `${name.toLowerCase()}.corp.example.com`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', updateChannel: 'signed',
  } });
  const alert = await prisma.monitorAlert.create({ data: { tenantId: f.tenant.id, customerId: f.A.id, endpointId: dev.id, ruleKey: `ui-collab-${vp}${theme}`, kind: 'DISK_LOW', dedupKey: `ui-collab-${dev.id}`, severity: 'WARNING', title: `Disk low on ${name}`, detail: {} } });
  await prisma.devicePresence.create({ data: { userId: f.owner.id, endpointId: dev.id, tenantId: f.tenant.id, customerId: f.A.id, lastSeenAt: new Date() } });
  const sess = await prisma.supportSession.create({ data: { tenantId: f.tenant.id, customerId: f.A.id, technicianId: f.owner.id, endpointId: dev.id, status: 'SESSION_STARTED', lastSignalAt: new Date(), statusChangedAt: new Date() } });
  const ctx = await newContext(browser, vp, theme);
  const mctx = await newContext(browser, vp, theme);
  const axe = async (page, what) => {
    const found = await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}` }]);
    check(found.length === 0, `${label}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.sample})`).join('; '));
  };
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, collaboration)`, theme);
    await go(page, `/endpoints/${dev.id}`);
    const bar = page.getByTestId('device-presence');
    await bar.waitFor({ timeout: 20_000 }).catch(() => {});
    const words = (await bar.innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(/Also on this device/.test(words) && words.includes('UI owner') && /Viewing this device/.test(words) && /Remote session: connection confirmed/.test(words) && /Talk to them before you connect/.test(words),
      `${label}: the presence bar names the owner, viewing and in a remote session, and says to talk first`, words.slice(0, 300));
    check(!/\bonline\b/i.test(words) && !/computer|endpoint/i.test(words), `${label}: the bar claims nothing about online and says "device"`, words.slice(0, 300));
    await axe(page, 'the device page with the presence bar');
    await noSideScroll(page, `${label} device page with presence`);
    await shot(page, `${label}-presence`);

    await go(page, `/endpoints/${dev.id}?tab=handoff`);
    const thread = page.getByTestId('handoff-thread-device');
    await thread.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await page.getByTestId('handoff-empty').isVisible().catch(() => false), `${label}: an empty thread says so`);
    await page.getByTestId('handoff-new-device-text').fill('Printer queue cleared. Local admin password: Hunter2-ui\nNext: check the driver.');
    await page.getByTestId('handoff-new-device-handoff').check();
    await page.getByTestId('handoff-new-device-mentions').locator('summary').click();
    const opt = page.getByTestId('mention-option').first();
    await opt.waitFor({ timeout: 15_000 }).catch(() => {});
    const offered = (await page.getByTestId('handoff-new-device-mentions').innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(offered.includes('UI owner') && offered.includes('UI member'), `${label}: the mention picker offers the customer's people who can see the device`, offered.slice(0, 300));
    await page.getByTestId('handoff-new-device-mentions').getByLabel('UI owner').check().catch(() => {});
    await axe(page, 'the handoff form with the mention picker open');
    await page.getByTestId('handoff-new-device-submit').click();
    const note = page.getByTestId('handoff-note').first();
    await note.waitFor({ timeout: 15_000 }).catch(() => {});
    const nt = (await note.innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(/Handoff/.test(nt) && /\[redacted\]/.test(nt) && !nt.includes('Hunter2-ui') && /Mentioned: @UI owner/.test(nt), `${label}: the note shows Handoff, the password [redacted] and the mention`, nt.slice(0, 300));
    await page.getByTestId('handoff-reply').first().click();
    await page.getByTestId('handoff-replier-text').fill('Driver checked, all fine.');
    await page.getByTestId('handoff-replier-submit').click();
    await page.getByText('Driver checked, all fine.').waitFor({ timeout: 15_000 }).catch(() => {});
    check(await page.getByText('Driver checked, all fine.').isVisible().catch(() => false), `${label}: a reply appears under its note`);
    await page.getByTestId('handoff-edit').first().click();
    await page.getByTestId('handoff-editor-text').fill('Printer queue cleared twice. Next: check the driver.');
    await page.getByTestId('handoff-editor-submit').click();
    const ask = page.getByRole('alertdialog').or(page.getByRole('dialog')).first();
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    const q = await ask.innerText().catch(() => '');
    check(/Save a new version\?/.test(q) && /earlier version/.test(q), `${label}: editing asks first (useConfirm) and says the earlier version stays`, q.slice(0, 200));
    await axe(page, 'the new-version confirmation');
    await ask.getByRole('button', { name: 'Save version' }).click().catch(() => {});
    await page.getByTestId('handoff-edited').first().waitFor({ timeout: 15_000 }).catch(() => {});
    check(await page.getByTestId('handoff-edited').first().isVisible().catch(() => false) && /Earlier versions \(1\)/.test(await page.getByTestId('handoff-history').first().innerText().catch(() => '')),
      `${label}: the note says Edited and keeps its earlier version`);
    await axe(page, 'the device handoff thread');
    await noSideScroll(page, `${label} handoff thread`);
    await shot(page, `${label}-handoff`);
    await cleanCheck(page, `${label} device handoff notes`);

    await go(page, `/alerts?alert=${alert.id}`);
    const at = page.getByTestId('handoff-thread-alert');
    await at.waitFor({ timeout: 20_000 }).catch(() => {});
    await page.getByTestId('handoff-new-alert-text').fill('Cleared temp files; 12 GB free.');
    await page.getByTestId('handoff-new-alert-submit').click();
    await at.getByText('Cleared temp files; 12 GB free.').waitFor({ timeout: 15_000 }).catch(() => {});
    check(await at.getByText('Cleared temp files; 12 GB free.').isVisible().catch(() => false), `${label}: a note on the alert appears in the alert's own thread`);
    await axe(page, 'the alert with its handoff thread');
    await cleanCheck(page, `${label} alert handoff notes`);

    const mp = await signIn(mctx, f.member.email, `${label} (member, collaboration)`, theme);
    // 0.292.2 (the owner's decision of 2026-12-24, R17): a user with View devices only shows and sends presence.
    await prisma.devicePresence.updateMany({ where: { userId: f.owner.id, endpointId: dev.id }, data: { lastSeenAt: new Date() } });
    const beat = mp.waitForResponse((res) => res.request().method() === 'POST' && isPresenceBeat(res.request()) && res.url().includes(dev.id), { timeout: 20_000 }).catch(() => null);
    await go(mp, `/endpoints/${dev.id}`);
    const beatRes = await beat;
    const mbar = mp.getByTestId('device-presence');
    await mbar.waitFor({ timeout: 20_000 }).catch(() => {});
    const mwords = (await mbar.innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(beatRes?.status() === 200 && (await prisma.devicePresence.count({ where: { userId: f.member.id, endpointId: dev.id } })) === 1,
      `${label}: a Business User with View devices only sends the presence heartbeat (200, their row recorded)`, `${beatRes?.status()}`);
    check(/Also on this device/.test(mwords) && mwords.includes('UI owner') && !/UI admin/.test(mwords), `${label}: and sees the presence bar: the owner (their own business), never the MSP's admin`, mwords.slice(0, 300));
    await axe(mp, 'the device page with the presence bar, for a viewer');
    await go(mp, `/endpoints/${dev.id}?tab=handoff`);
    await mp.getByTestId('handoff-thread-device').waitFor({ timeout: 20_000 }).catch(() => {});
    check(await mp.getByTestId('handoff-new-device-form').count() === 0 && await mp.getByTestId('handoff-empty').isVisible().catch(() => false),
      `${label}: a Business User with View devices only is offered no form and does not see the MSP's notes`);
    check(await mp.getByTestId('handoff-reply').count() === 0 && await mp.getByTestId('handoff-edit').count() === 0, `${label}: and no Reply or Edit`);
    await axe(mp, 'the handoff tab for a viewer');
    await cleanCheck(mp, `${label} member handoff tab`);
  } finally {
    await ctx.close(); await mctx.close();
    await prisma.supportSession.deleteMany({ where: { id: sess.id } }).catch(() => {});
    // The notes, versions, mentions and presence rows go with the device and the alert (the cascade §285's trigger allows).
    await prisma.monitorAlert.deleteMany({ where: { id: alert.id } }).catch(() => {});
    await prisma.endpoint.deleteMany({ where: { id: dev.id } }).catch(() => {});
  }
}

// 0.282 (§289): the device page's Entra and MDM identity card and the Mobile devices page's review list.
async function mdmCorrelationUi(browser, f, vp, theme, label) {
  const tag = `${vp[0]}${theme[0]}${randomBytes(2).toString('hex')}`.toUpperCase();
  const C = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `${TAG} MDM match ${tag}` } });
  const k = await prisma.mdmConnector.create({ data: { tenantId: f.tenant.id, customerId: C.id, provider: 'standin', externalTenantId: `ui-corr-${tag.toLowerCase()}`, enabled: false } });
  const ENTRA = '5d1e2f30-4a5b-4c6d-8e7f-8091a2b3c4d5';
  const mkDev = (n, o) => prisma.mobileDevice.create({ data: { tenantId: f.tenant.id, customerId: C.id, connectorId: k.id, provider: 'standin', providerDeviceId: `ui-corr-${tag}-${n}`, name: `UI tablet ${n}`, platform: 'ipados', ownership: 'corporate', managementScope: 'device', enrollmentState: 'enrolled', complianceState: 'compliant', lastCheckInAt: new Date(Date.now() - 3_600_000), ...o } });
  const dE = await mkDev('entra', { providerDeviceId: ENTRA, lastCheckInAt: new Date(Date.now() - 20 * 86_400_000) });
  const d1 = await mkDev('one', { serialNumber: `UIC${tag}01` }), d2 = await mkDev('two', { serialNumber: `UIC${tag}01` });
  const d3 = await mkDev('three', { serialNumber: `UIC${tag}02` }), d4 = await mkDev('four', { serialNumber: `UIC${tag}02` });
  const mkEp = async (n, inv) => {
    const e = await prisma.endpoint.create({ data: { tenantId: f.tenant.id, customerId: C.id, name: `${TAG}-MDM-${n}-${tag}`, hostname: `${TAG}-MDM-${n}-${tag}`.toLowerCase(), platform: 'Windows', osVersion: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', updateChannel: 'signed' } });
    await prisma.endpointInventory.create({ data: { endpointId: e.id, ...inv } });
    return e;
  };
  const eExact = await mkEp('EXACT', { entraDeviceId: ENTRA, entraJoinType: 'hybrid', mdmEnrollmentState: 'enrolled', mdmProvider: 'MS DM Server', mdmDeviceId: '6e2f3041-5b6c-4d7e-9f80-91a2b3c4d5e6', identityReadAt: new Date(Date.now() - 10 * 86_400_000) });
  const eAmb = await mkEp('AMB', { serialNumber: `UIC${tag}01`, entraJoinType: 'none', mdmEnrollmentState: 'not_enrolled', identityReadAt: new Date() });
  const eDis = await mkEp('DIS', { serialNumber: `UIC${tag}02`, entraJoinType: 'none', mdmEnrollmentState: 'not_enrolled', identityReadAt: new Date() });
  await prisma.endpointMdmLink.create({ data: { tenantId: f.tenant.id, customerId: C.id, endpointId: eExact.id, match: 'exact', matchedBy: 'entra_device_id', mobileDeviceId: dE.id, targetLabel: 'UI tablet entra (ipados)', candidateKey: `${dE.id}|`, reason: 'identifier' } });
  const amb = await prisma.endpointMdmLink.create({ data: { tenantId: f.tenant.id, customerId: C.id, endpointId: eAmb.id, match: 'ambiguous', serial: `UIC${tag}01`, candidates: [{ id: d1.id, label: 'UI tablet one (ipados)' }, { id: d2.id, label: 'UI tablet two (ipados)' }], candidateKey: `${[d1.id, d2.id].sort().join(',')}|`, reason: 'several_devices', review: 'pending' } });
  await prisma.endpointMdmLink.create({ data: { tenantId: f.tenant.id, customerId: C.id, endpointId: eDis.id, match: 'ambiguous', serial: `UIC${tag}02`, candidates: [{ id: d3.id, label: 'UI tablet three (ipados)' }, { id: d4.id, label: 'UI tablet four (ipados)' }], candidateKey: `${[d3.id, d4.id].sort().join(',')}|`, reason: 'several_devices', review: 'pending' } });
  const ctx = await newContext(browser, vp, theme);
  const axe = async (page, what) => {
    const found = await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}` }]);
    check(found.length === 0, `${label}: axe finds nothing on ${what}`, found.map((v) => `${v.id} (${v.sample})`).join('; '));
  };
  try {
    const page = await signIn(ctx, f.admin.email, `${label} (admin, MDM correlation)`, theme);
    await go(page, `/endpoints/${eExact.id}`);
    const card = page.getByTestId('mdm-correlation');
    await card.waitFor({ timeout: 20_000 }).catch(() => {});
    const words = (await card.innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(/Hybrid joined/.test(words) && words.includes(ENTRA) && /Matched/.test(words) && /UI tablet entra/.test(words) && /does not ask Microsoft Entra or Intune/.test(words),
      `${label}: the identity card shows the join, the Entra id and the exact match with its device, and says Rem0te asks no Microsoft service`, words.slice(0, 400));
    check(await card.getByTestId('mdm-identity-age').getAttribute('data-stale').catch(() => null) === 'yes' && /stale: older than 3 days/.test(words)
      && await card.getByTestId('mdm-match-device').getAttribute('data-stale').catch(() => null) === 'yes' && /stale \(not current\)/.test(words),
      `${label}: a ten-day-old identity read and a device last seen twenty days ago are labelled stale, in words`, words.slice(0, 400));
    await axe(page, 'the device page with the identity card');
    await noSideScroll(page, `${label} identity card`);
    await shot(page, `${label}-mdm-identity`);

    await go(page, `/endpoints/${eAmb.id}`);
    const c2 = page.getByTestId('mdm-correlation');
    await c2.waitFor({ timeout: 20_000 }).catch(() => {});
    const w2 = (await c2.innerText().catch(() => '')).replace(/\s+/g, ' ');
    check(/Needs review/.test(w2) && /UI tablet one/.test(w2) && /UI tablet two/.test(w2), `${label}: an ambiguous match says Needs review and lists both candidates`, w2.slice(0, 300));
    await c2.getByTestId('mdm-review-confirm').first().click();
    const ask = page.getByRole('alertdialog').or(page.getByRole('dialog')).first();
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    const q = await ask.innerText().catch(() => '');
    check(/Confirm that .* is UI tablet one/.test(q) && /audit log/.test(q), `${label}: confirming asks first (useConfirm) and says it is recorded`, q.slice(0, 200));
    await axe(page, 'the confirm-match dialog');
    await ask.getByRole('button', { name: 'Confirm match' }).click().catch(() => {});
    await page.getByText('Matched (confirmed)').first().waitFor({ timeout: 15_000 }).catch(() => {});
    const row = await prisma.endpointMdmLink.findFirst({ where: { endpointId: eAmb.id, current: true } });
    check(row?.match === 'exact' && row.matchedBy === 'manual' && row.mobileDeviceId === d1.id && await page.getByText('Matched (confirmed)').first().isVisible().catch(() => false),
      `${label}: the card shows Matched (confirmed) and the match is stored as a person's`, JSON.stringify(row));
    check(!!(await prisma.endpointMdmLink.findUnique({ where: { id: amb.id } }))?.endedAt, `${label}: the ambiguous row is kept as history`);
    await cleanCheck(page, `${label} device identity card`);

    await go(page, '/mobile-devices');
    const list = page.getByTestId('mdm-review');
    await list.waitFor({ timeout: 20_000 }).catch(() => {});
    const item = list.getByTestId('mdm-review-item').filter({ hasText: eDis.hostname });
    check(await item.count() === 1 && await list.getByTestId('mdm-review-item').filter({ hasText: eAmb.hostname }).count() === 0,
      `${label}: Devices to match lists the one still waiting, not the one just confirmed`);
    await axe(page, 'the Mobile devices page with Devices to match');
    await noSideScroll(page, `${label} computers to match`);
    await item.getByTestId('mdm-review-dismiss').click();
    const ask2 = page.getByRole('alertdialog').or(page.getByRole('dialog')).first();
    await ask2.waitFor({ timeout: 10_000 }).catch(() => {});
    check(/Dismiss the suggested matches/.test(await ask2.innerText().catch(() => '')), `${label}: dismissing asks first`);
    await ask2.getByRole('button', { name: 'Dismiss' }).click().catch(() => {});
    await item.waitFor({ state: 'detached', timeout: 15_000 }).catch(() => {});
    const row2 = await prisma.endpointMdmLink.findFirst({ where: { endpointId: eDis.id, current: true } });
    check(row2?.review === 'dismissed' && row2.match === 'none' && await item.count() === 0, `${label}: dismissed, and it leaves the list`, JSON.stringify(row2));
    check(await prisma.activityLog.count({ where: { action: { in: ['MDM_CORRELATION_CONFIRMED', 'MDM_CORRELATION_DISMISSED'] }, resourceId: { in: [eAmb.id, eDis.id] } } }) === 2, `${label}: both answers are in the audit log`);
    await shot(page, `${label}-mdm-review`);
    await cleanCheck(page, `${label} computers to match`);
  } finally {
    await ctx.close();
    // Correlation rows go with their customer (the one cascade 0229's trigger allows); devices with their connector.
    await prisma.endpoint.deleteMany({ where: { customerId: C.id } }).catch(() => {});
    await prisma.mdmConnector.deleteMany({ where: { id: k.id } }).catch(() => {});
    await prisma.customer.deleteMany({ where: { id: C.id } }).catch(() => {});
  }
}

async function remoteHealthUi(page, f, vp, label) {
  await go(page, `/endpoints/${f.silent.id}`);
  const card = page.getByTestId('remote-health-card');
  await card.waitFor({ timeout: 20_000 }).catch(() => {});
  await page.getByTestId('repair-plan').waitFor({ timeout: 15_000 }).catch(() => {});
  const state = async (id) => card.getByTestId(id).getAttribute('data-state').catch(() => null);
  const ci = await state('fact-check-in'), relay = await state('fact-relay'), tr = await state('fact-transport');
  const text = (await card.innerText().catch(() => '')).replace(/\s+/g, ' ');
  check(ci === 'stale' && !!relay && tr === 'unknown' && !/\bOnline\b/.test(text),
    `${label}: the device page shows check-in (stale), the relay and RustDesk transport (Unknown with no hbbs answer) apart, and never "Online"`, `${ci} / ${relay} / ${tr} | ${text.slice(0, 160)}`);
  const steps = await card.getByTestId('repair-step').count();
  const cmds = await card.getByTestId('repair-command').count();
  check(await card.getByTestId('repair-plan').getAttribute('data-needed').catch(() => null) === 'true' && steps > 0 && cmds > 0 && /runs none of these/i.test(text),
    `${label}: a silent agent gets local repair steps with commands, and the card says Rem0te runs none of them`, `${steps} steps, ${cmds} commands`);
  // 0.286 (§293): backup and protection as one read-only card, every state a word; unknown never drawn as passing.
  const prot = page.getByTestId('protection-summary');
  await prot.getByText('Antivirus').waitFor({ timeout: 15_000 }).catch(() => {});
  const pt = (await prot.innerText().catch(() => '')).replace(/\s+/g, ' ');
  check(/Backup and protection/.test(pt) && /Antivirus/.test(pt) && /Disk encryption/.test(pt) && /Missing security updates/.test(pt) && /(Unknown|Passing|Failing)/.test(pt) && (/Backup/.test(pt)),
    `${label}: the device page shows backup and protection as one card, each state in words (0.286)`, pt.slice(0, 240));
  check(await prot.getByRole('button').count() === 0, `${label}: the protection card is read-only (no control drawn)`);
  if (!A11Y_OFF) {
    const found = await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}` }]);
    check(found.length === 0, `${label}: axe finds nothing on the device page with the remote health card drawn`, JSON.stringify(found));
  }
  if (vp === 'phone') await noSideScroll(page, `${label} remote health (0.171)`);
  await shot(page, `${label}-remote-health`);
  await cleanCheck(page, `${label} remote health (0.171)`);
}

async function remoteStatesUi(page, f, vp, label) {
  const base = { tenantId: f.tenant.id, customerId: f.A.id, endpointId: f.main.id, technicianId: f.admin.id, launchRequestedAt: new Date(Date.now() - 5 * 60_000) };
  const rows = await Promise.all([
    prisma.supportSession.create({ data: { ...base, status: 'SESSION_STARTED', statusSource: 'endpoint_agent', clientOpenedAt: new Date(Date.now() - 4 * 60_000), connectionConfirmedAt: new Date(Date.now() - 3 * 60_000), lastSignalAt: new Date() } }),
    prisma.supportSession.create({ data: { ...base, status: 'CLIENT_OPENED', statusSource: 'connect_script', clientOpenedAt: new Date(Date.now() - 60_000), lastSignalAt: new Date() } }),
    prisma.supportSession.create({ data: { ...base, status: 'SESSION_STARTED', statusSource: 'technician', connectionConfirmedAt: new Date(), lastSignalAt: new Date() } }),
  ]);
  try {
    await go(page, '/sessions');
    await page.locator('[data-testid="session-stage"]').first().waitFor({ timeout: 15_000 }).catch(() => {});
    const tab = await page.getByRole('tab').first().innerText().catch(() => '');
    check(/Open now/.test(tab) && !/^Connected/.test(tab), `${label}: the Sessions tab is "Open now", not "Connected"`, tab);
    const stages = await page.locator('[data-testid="session-stage"]').evaluateAll((els) => els.map((e) => ({ s: e.getAttribute('data-stage'), t: (e.getAttribute('title') ?? '') })));
    const has = (st) => stages.find((x) => x.s === st);
    check(!!has('active') && /agent saw the connection/.test(has('active').t), `${label}: the agent's recent signal reads "Session active", and says the agent saw it`, JSON.stringify(stages.slice(0, 6)));
    check(!!has('client_opened') && /not confirmed|has not confirmed/.test(has('client_opened').t), `${label}: RustDesk opening reads "Client opened", not a connection`);
    check(stages.some((x) => x.s === 'connection_confirmed' && /You reported/.test(x.t)), `${label}: the technician's own word is "confirmed by you", never "Session active"`);
    const labels = await page.locator('[data-testid="session-stage"]').allInnerTexts();
    check(labels.some((t) => /Session active/.test(t)) && labels.some((t) => /Client opened/.test(t)) && labels.some((t) => /Connection confirmed by you/.test(t)), `${label}: each badge names its stage`, labels.slice(0, 6).join(' | '));
    if (vp === 'phone') await noSideScroll(page, `${label} sessions (0.91)`);
    await shot(page, `${label}-remote-states`);
    await go(page, '/dashboard');
    const dash = await page.locator('main').innerText().catch(() => '');
    check(!/connected now/.test(dash), `${label}: the dashboard no longer says "connected now"`);
    // Managed Secure Access, item by item (switch off in this suite).
    await go(page, `/endpoints/${f.msa.ready.id}`);
    const facts = page.getByTestId('msa-facts');
    await facts.waitFor({ timeout: 15_000 }).catch(() => {});
    await facts.locator('summary').click().catch(() => {});
    const items = await facts.locator('[data-fact]').evaluateAll((els) => els.map((e) => [e.getAttribute('data-fact'), e.getAttribute('data-answer')]));
    const k = Object.fromEntries(items);
    check(items.length === 12 && k.enabled === 'no' && k.credential === 'no' && k.revocation === 'no' && k.support === 'yes',
      `${label}: the Managed Secure Access card lists the twelve items; with the switch off Enabled, credential and revocation are "No"`, JSON.stringify(items));
    check(/not switched on/i.test(await facts.locator('[data-fact="enabled"]').innerText().catch(() => '')), `${label}: and says the switch is off`);
    await cleanCheck(page, `${label} remote states (0.91)`);
  } finally {
    await prisma.supportSession.deleteMany({ where: { id: { in: rows.map((r) => r.id) } } });
  }
}

// ── 0.81: Backups ───────────────────────────────────────────────────────────
// A business of its own with a St0r connection row (the hash of a token
// nobody holds) and one asset on its computer: a job that succeeded with its
// integrity check passed and no restore drill, and a simulated drill that
// passed. The page must show three separate facts and never "verified".
async function seedBackups(f) {
  const E = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `BKP ${sfx} Backups` } });
  created.businesses.push(E.id);
  const ep = await prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: E.id, name: `BKP-${sfx}-FS`, hostname: `bkp-${sfx}.corp.example.com`, platform: 'Windows',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(),
  } });
  const conn = await prisma.backupConnection.create({ data: {
    id: `bkc${randomBytes(12).toString('hex')}`, customerId: E.id, kind: 'st0r', transport: 'push', enabled: true,
    pushTokenHash: createHash('sha256').update(randomBytes(32)).digest('hex'), pushTokenLast4: 'ab12', lastSyncAt: new Date(), lastResult: 'OK', createdById: f.admin.id,
  } });
  const now = Date.now();
  const asset = await prisma.backupProtectedAsset.create({ data: { customerId: E.id, connectionId: conn.id, externalId: 'fs-c', name: `BKP ${sfx} FS C: volume`, assetType: 'server', endpointId: ep.id, firstSeenAt: new Date(now - 30 * 86_400_000), lastSeenAt: new Date() } });
  const job = await prisma.backupJob.create({ data: { customerId: E.id, assetId: asset.id, externalId: 'j1', startedAt: new Date(now - 3 * 3_600_000), finishedAt: new Date(now - 2 * 3_600_000), completion: 'succeeded', integrity: 'passed' } });
  const pt = await prisma.backupRecoveryPoint.create({ data: { customerId: E.id, assetId: asset.id, externalId: 'p1', pointAt: new Date(now - 2 * 3_600_000), location: 'offsite', jobId: job.id } });
  await prisma.restoreDrill.create({ data: { customerId: E.id, assetId: asset.id, externalId: 'd1', recoveryPointId: pt.id, recoveryPointAt: pt.pointAt, target: 'isolated_vm', scope: 'full_image', result: 'passed', simulated: true, validation: 'boot', startedAt: new Date(now - 3_600_000), finishedAt: new Date(now - 1_800_000), elapsedSeconds: 1500 } });
  return { E, ep, asset };
}

/**
 * Backups (0.81), as the Platform Admin, at both widths and in both themes:
 * Acme (no provider) reads "Requires setup"; the backups business shows its
 * asset with completion, integrity and restore test apart, "Simulated only
 * (not verified)", the providers' limitations; no sideways scroll at 375 px.
 */
async function backupsUi(page, f, vp, theme, label) {
  await go(page, '/backups');
  const sel = page.getByTestId('backups-business');
  await sel.waitFor({ timeout: 15_000 });
  await page.waitForFunction((id) => !!document.querySelector(`[data-testid="backups-business"] option[value="${id}"]`), f.backups.E.id, { timeout: 15_000 }).catch(() => {});
  await sel.selectOption(f.A.id);
  await page.getByTestId('backups-needs').waitFor({ timeout: 15_000 }).catch(() => {});
  const needs = await page.getByTestId('backups-needs').getAttribute('data-state').catch(() => null);
  const needsText = await page.getByTestId('backups-needs').innerText().catch(() => '');
  check(needs === 'requires_setup' && /No backup provider is connected/.test(needsText), `${label}: a business with no provider reads "Requires setup" and says what is needed`, `${needs} ${needsText.slice(0, 200)}`);
  await sel.selectOption(f.backups.E.id);
  const cell = page.locator(`[data-asset="${f.backups.asset.id}"]`);
  await cell.waitFor({ timeout: 15_000 }).catch(() => {});
  const row = cell.locator('xpath=ancestor::tr');
  const attr = async (a) => row.locator(`[data-${a}]`).first().getAttribute(`data-${a}`).catch(() => null);
  const facts = { backup: await attr('backup'), completion: await attr('completion'), integrity: await attr('integrity'), restore: await attr('restore'), drill: await attr('drill') };
  const text = await row.innerText().catch(() => '');
  check(facts.backup === 'ok' && facts.completion === 'succeeded' && facts.integrity === 'passed' && facts.restore === 'not_tested' && facts.drill === 'simulated_only' && /Simulated only \(not verified\)/.test(text) && !/\bVerified\b/.test(text),
    `${label}: succeeded, integrity passed, restore not tested, simulated only — never "Verified"`, JSON.stringify({ facts, text: text.slice(0, 300) }));
  const prov = await page.getByTestId('backups-providers').innerText().catch(() => '');
  check(/St0r/.test(prov) && /Comet/.test(prov) && await page.getByTestId('backups-connections').count() === 1 && await page.getByTestId('backups-settings-link').count() === 1,
    `${label}: providers, and (Platform Admin) connections pointing to Settings → Backups`, prov.slice(0, 200));
  // 0.82: the link-to-computer control opens, lists the business's computers and the two choices, and is cancelled (nothing saved).
  await row.getByTestId('backups-link-open').click().catch(() => {});
  const linkSel = row.getByTestId('backups-link-select');
  await linkSel.waitFor({ timeout: 10_000 }).catch(() => {});
  await page.waitForFunction((id) => !!document.querySelector(`[data-testid="backups-link-select"] option[value="${id}"]`), f.backups.ep.id, { timeout: 10_000 }).catch(() => {});
  const linkOpts = await linkSel.locator('option').allInnerTexts().catch(() => []);
  check(linkOpts.some((o) => o.includes(`BKP-${sfx}-FS`)) && linkOpts.some((o) => /Not a device/.test(o)) && linkOpts.some((o) => /Automatic/.test(o)), `${label}: "Link to computer" offers the business's computers, "not a computer" and automatic`, JSON.stringify(linkOpts));
  if (vp === 'phone') await noSideScroll(page, `${label} Backups link control`);
  await row.getByRole('button', { name: 'Cancel' }).click().catch(() => {});
  await themeCheck(page, theme, `${label} Backups`);
  if (vp === 'phone') await noSideScroll(page, `${label} Backups`);
  await shot(page, `${label}-backups`);
  await cleanCheck(page, `${label} Backups`);
}

/**
 * Settings → Backups (0.82), as the Platform Admin, at both widths and in both
 * themes, read-only (nothing is created, rotated or revoked here): the steps
 * with the push address from the public address and a masked curl example,
 * the connection with its asset count and last result, the capabilities in
 * the four states (Comet planned, failover unsupported); no sideways scroll
 * at 375 px.
 */
async function backupSettingsUi(page, f, vp, theme, label) {
  await go(page, '/settings/backups');
  const sel = page.getByTestId('backup-settings-business');
  await sel.waitFor({ timeout: 15_000 }).catch(() => {});
  await page.waitForFunction((id) => !!document.querySelector(`[data-testid="backup-settings-business"] option[value="${id}"]`), f.backups.E.id, { timeout: 15_000 }).catch(() => {});
  await sel.selectOption(f.backups.E.id).catch(() => {});
  await page.getByTestId('backup-settings-steps').waitFor({ timeout: 15_000 }).catch(() => {});
  const url = await page.getByTestId('backup-push-url').innerText().catch(() => '');
  const curl = await page.getByTestId('backup-curl').innerText().catch(() => '');
  check(/\/api\/v1\/backups\/push$/.test(url.trim()) && /\?dryRun=1/.test(curl) && /Authorization: Bearer rbk_bkc[0-9a-f]+_•+ab12/.test(curl) && !/[0-9a-f]{64}/.test(curl),
    `${label}: Settings → Backups gives the push address and a curl example with the token masked`, `${url} | ${curl.slice(0, 200)}`);
  const steps = await page.getByTestId('backup-settings-steps').innerText().catch(() => '');
  check(/Create the St0r connection/.test(steps) && /Send a test push \(dry run\)/.test(steps) && /Token ends in/.test(steps) && /St0r push contract/.test(steps), `${label}: the five steps, the token's last four, and the contract`, steps.slice(0, 300));
  const conn = page.getByTestId('backup-connection').first();
  const connText = await conn.innerText().catch(() => '');
  check(/1 \(1 linked to a device\)/.test(connText) && await page.getByTestId('backup-rotate').count() === 1 && await page.getByTestId('backup-revoke').count() === 1,
    `${label}: the connection shows its assets, and Rotate and Revoke`, connText.slice(0, 300));
  const states = await page.locator('[data-testid="backup-settings-capabilities"] [data-capability]').evaluateAll((els) => els.map((e) => [e.getAttribute('data-capability'), e.getAttribute('data-state')]));
  const st = Object.fromEntries(states);
  check(st['st0r.push'] === 'available' && st.comet === 'planned' && st.failover === 'unsupported' && states.every(([, v]) => ['available', 'requires_setup', 'unsupported', 'planned'].includes(v)),
    `${label}: capabilities in the four states (push available, Comet planned, failover unsupported)`, JSON.stringify(st));
  check(await page.getByTestId('backup-settings-comet').count() === 1, `${label}: Comet shown as planned, with what it needs`);
  await themeCheck(page, theme, `${label} Settings → Backups`);
  if (vp === 'phone') await noSideScroll(page, `${label} Settings → Backups`);
  await shot(page, `${label}-settings-backups`);
  await cleanCheck(page, `${label} Settings → Backups`);
}

// ── 0.75: the device page's Tools panel ────────────────────────────────────
// A business of its own (no TAG in the names, so the list, palette and map
// never meet them): a signed Windows agent reporting every catalog action, a
// standard Windows agent, the read-only Linux and macOS agents, each with a
// device secret and checking in now, and an offline standard one. 0.76: the
// signed agent reports 0.76.0, so it carries the read-only palette; the
// standard and offline ones report 0.73.0 and must say they need a newer one.
async function seedTools(f) {
  const D = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `TLS ${sfx} Tools` } });
  created.businesses.push(D.id);
  const ACTIONS = ['windows.service.start@1', 'windows.update.install@1', 'windows.service.restart@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1',
    'windows.logs.collect@1', 'windows.script.run@1', 'windows.software.install@1', 'windows.software.uninstall@1', 'windows.software.remove@1',
    'windows.service.control@1', 'windows.process.stop@1', 'windows.update.uninstall@1', 'windows.storage.removable@1', 'windows.localadmin.rotate@1', 'windows.applocker.apply@1', 'windows.applocker.enforce@1'];
  const mk = async (suffix, extra) => {
    const e = await prisma.endpoint.create({ data: {
      tenantId: f.tenant.id, customerId: D.id, name: `TLS-${sfx}-${suffix}`, hostname: `tls-${sfx}-${suffix.toLowerCase()}.corp.example.com`, platform: 'Windows', osVersion: 'Windows 11 Pro',
      status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: '0.73.0', ...extra,
    } });
    await prisma.rustdeskNode.create({ data: { tenantId: f.tenant.id, endpointId: e.id, rustdeskId: String(100000000 + ((Math.random() * 899999999) | 0)), agentSecretHash: sha256(randomBytes(24).toString('hex')) } });
    return e;
  };
  return {
    D,
    // 0.78.0: the first signed agent that transfers files (0.77.0 ran the first terminal).
    signed: await mk('SIGNED', { updateChannel: 'signed', signedSeenAt: new Date(), agentActions: ACTIONS, agentVersion: '0.78.0' }),
    standard: await mk('STANDARD', {}),
    linux: await mk('LINUX', { platform: 'Linux', osVersion: 'Ubuntu 24.04', agentVersion: '0.33.0' }),
    mac: await mk('MAC', { platform: 'macOS', osVersion: 'macOS 15.1', agentVersion: '0.33.0' }),
    offline: await mk('OFFLINE', { isOnline: false, lastSeenAt: new Date(Date.now() - 3 * 86400_000) }),
  };
}

/**
 * 0.79: one finished software-install plan over three of the Tools
 * computers — succeeded on the signed one, failed on the standard one,
 * refused on the offline one — so the signed computer's Actions tab has a
 * partial job to show. Final (FAILED), so nothing asks a signer about it;
 * it goes with the business.
 */
async function seedRollbackJob(f) {
  const T = f.tools;
  const now = Date.now();
  const id = `uiact${sfx}`.replace(/[^A-Za-z0-9]/g, '').slice(0, 24);
  await prisma.actionJob.create({ data: {
    id, tenantId: f.tenant.id, customerId: T.D.id, endpointId: T.signed.id, actionId: 'windows.software.install', actionVersion: 1, params: {},
    reason: 'UI check: a plan over three computers', origin: 'technician', via: 'portal', requestedById: f.admin.id,
    status: 'FAILED', risk: 'high', approvalsRequired: 2, customerSignoff: false,
    notBefore: new Date(now - 3_600_000), notAfter: new Date(now + 3_600_000), plan: {}, digest: 'a'.repeat(64), approvalUrl: '',
    dispatchedAt: new Date(now - 3_000_000), outcome: 'failed', resultAt: new Date(now - 2_000_000),
    targets: { create: [
      { endpointId: T.signed.id, status: 'SUCCEEDED', outcome: 'succeeded', result: { detail: 'installed' }, resultAt: new Date(now - 2_500_000) },
      { endpointId: T.standard.id, status: 'FAILED', outcome: 'failed', result: { reason: 'install_failed' }, resultAt: new Date(now - 2_400_000) },
      { endpointId: T.offline.id, status: 'REFUSED_BY_ENDPOINT', statusReason: 'expired', resultAt: new Date(now - 2_000_000) },
    ] },
  } });
  return id;
}

/**
 * 0.79 (§89): rollback and repeatability, where an action is offered and
 * where a job is shown. The Tools panel: every action tool carries its
 * action's note, the restart's names the cancel and says not safe to
 * repeat. The Actions tab (no signer here): the per-action notes stay
 * readable, and the three-computer job shows its own note and a Partial
 * tally from the signed computer, whose own row succeeded while the plan
 * failed. Every width and theme, no sideways scroll, no console error.
 */
async function rollbackDisplays(page, f, vp, theme, label) {
  const ep = f.tools.signed;
  await go(page, `/endpoints/${ep.id}`);
  await openTools(page, ep.id);
  const notes = Object.fromEntries(await page.getByTestId('tools-panel').locator('li[data-testid^="tool-"]').evaluateAll((els) => els.map((e) => {
    const n = e.querySelector('[data-testid="tool-note"]');
    return [e.getAttribute('data-testid').replace(/^tool-/, ''), n ? { rollback: n.getAttribute('data-rollback'), repeat: n.getAttribute('data-repeat'), text: n.textContent } : null];
  })));
  const missing = ACTION_TOOLS.filter((t) => !notes[t]);
  check(missing.length === 0, `${label}: every action tool in Tools says how it is undone and whether it is safe to repeat`, missing.join(', '));
  const extra = Object.entries(notes).filter(([t, n]) => n && !ACTION_TOOLS.includes(t)).map(([t]) => t);
  check(extra.length === 0, `${label}: no other tool claims a rollback note`, extra.join(', '));
  const r = notes['restart-schedule'];
  check(r?.rollback === 'inverse' && r?.repeat === 'unsafe' && /Can be undone: Cancel a scheduled restart · Not safe to repeat/.test(r?.text ?? ''),
    `${label}: Tools: a restart is undone by the cancel and is not safe to repeat`, JSON.stringify(r));
  check(notes['logs-collect']?.rollback === 'read_only' && notes['logs-collect']?.repeat === 'safe' && notes['run-script']?.repeat === 'unsafe' && notes['process-stop']?.rollback === 'none',
    `${label}: Tools: logs are read-only, a script is not safe to repeat, an ended process has no undo`, JSON.stringify([notes['logs-collect'], notes['run-script'], notes['process-stop']]));
  await closeTools(page);

  await go(page, `/endpoints/${ep.id}?tab=actions`);
  const box = page.getByTestId('action-notes-unconfigured');
  await box.waitFor({ timeout: 15_000 });
  await box.locator('summary').click();
  const actionNotes = await box.getByTestId('action-note').evaluateAll((els) => els.map((e) => ({ rollback: e.getAttribute('data-rollback'), repeat: e.getAttribute('data-repeat'), text: e.textContent })));
  // 0.293 (§300, pinned count moved at integration of stack-1238): windows.disk.cleanup is the sixth action on the tab.
  check(actionNotes.length === 6 && actionNotes.every((n) => n.rollback && n.repeat && /Safe to repeat\.|Not safe to repeat\./.test(n.text)),
    `${label}: with no signer, the Actions tab still says how each of its six actions is undone and whether it is safe to repeat`, JSON.stringify(actionNotes.map((n) => [n.rollback, n.repeat])));
  check(actionNotes.some((n) => n.repeat === 'unsafe' && /Cancel a scheduled restart/.test(n.text)), `${label}: Actions: the restart's note names the cancel and says not safe to repeat`);
  const job = page.getByTestId('job-note').first();
  await job.waitFor({ timeout: 15_000 });
  const jn = { rollback: await job.getAttribute('data-rollback'), repeat: await job.getAttribute('data-repeat'), text: await job.innerText() };
  check(jn.rollback === 'inverse' && jn.repeat === 'safe' && /Uninstall/.test(jn.text), `${label}: a job shows its action's rollback and repeatability`, JSON.stringify(jn));
  const tally = page.getByTestId('job-tally').first();
  const tt = await tally.innerText();
  check(await tally.getAttribute('data-partial') === 'true' && /Partial/.test(tt) && /Of 3 devices: 1 succeeded, 1 failed, 1 refused by the device\./.test(tt),
    `${label}: a plan over three computers shows Partial and how each stands, from the computer that succeeded`, tt);
  if (vp === 'phone') {
    const w = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, vw: innerWidth }));
    check(w.scroll <= w.vw + 1, `${label}: the Actions tab with notes and a tally fits 375 px with no sideways scroll`, JSON.stringify(w));
  }
  await themeCheck(page, theme, `${label} Actions tab notes`);
  await cleanCheck(page, `${label} rollback and repeat displays`);
}

/**
 * The Terminal tab (0.77) on the signed computer, as the Platform Admin: the
 * SYSTEM warning, opening with a reason (and the confirmation when it asks),
 * the waiting state with both clocks, End session; on the standard computer
 * it says what is needed. No agent runs here, so the shell never starts:
 * e2e-terminal.mjs drives the agent's worker. Every width and theme, no
 * sideways scroll, no console error.
 */
async function terminalPanel(page, f, vp, theme, label) {
  const ep = f.tools.signed;
  await prisma.terminalSession.deleteMany({ where: { endpointId: ep.id } });
  await go(page, `/endpoints/${ep.id}?tab=terminal`);
  await page.getByTestId('terminal-tab').waitFor({ timeout: 15_000 });
  const warn = await page.getByTestId('terminal-identity').innerText();
  check(/SYSTEM — full control of this device/.test(warn), `${label}: the Terminal tab says SYSTEM — full control of this computer`, warn.slice(0, 200));
  await page.getByTestId('terminal-reason').fill(`UI check ${vp} ${theme}`);
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
  await page.getByTestId('terminal-open-button').click();
  const dlg = stepUpDialog(page);
  const asked = await dlg.waitFor({ timeout: 4_000 }).then(() => true).catch(() => false);
  if (asked) {
    check(/open a terminal/.test(await dlg.innerText()), `${label}: opening a terminal asks to confirm it's you, and says why`, await dlg.innerText().catch(() => ''));
    await dlg.locator('#stepup-value').fill(PW);
    await dlg.getByRole('button', { name: 'Confirm' }).click();
    await dlg.waitFor({ state: 'hidden', timeout: 10_000 }).catch(() => {});
  }
  const live = page.getByTestId('terminal-live');
  await page.locator('[data-testid="terminal-live"][data-state="pending"]').waitFor({ timeout: 15_000 }).catch(() => {});
  const row = await prisma.terminalSession.findFirst({ where: { endpointId: ep.id }, orderBy: { createdAt: 'desc' } });
  check(await live.getAttribute('data-state') === 'pending' && row?.state === 'pending' && row.technicianId === f.admin.id,
    `${label}: the terminal opens and waits for the computer`, `${await live.getAttribute('data-state').catch(() => null)} ${row?.state}`);
  const idle = await page.getByTestId('terminal-idle').innerText().catch(() => '');
  const total = await page.getByTestId('terminal-total').innerText().catch(() => '');
  check(/^1[45]:\d\d$/.test(idle) && /^(59|60):\d\d$/.test(total), `${label}: both clocks are shown (idle ${idle}, total ${total})`);
  check(/next check-in/.test(await page.getByTestId('terminal-state').innerText()), `${label}: the waiting state says it starts at the next check-in`);
  // 0.93 (UX P1-7): the target, the server's hard limit as a clock time, the session's reference and audit link.
  const target = await live.getByTestId('tool-target').innerText().catch(() => '');
  check(target.includes(String(ep.name ?? '')) && /Customer/.test(target) && /Runs as SYSTEM/.test(target), `${label}: the terminal names its device, customer and SYSTEM`, target);
  const dl = await page.getByTestId('terminal-deadline').innerText().catch(() => '');
  check(/Hard limit: ends at \d\d:\d\d \(in (59|60) min\)/.test(dl) || /in 1 h 00 min/.test(dl), `${label}: the hard limit is the server's own time`, dl);
  const ref = live.getByTestId('op-ref').first();
  const auditLink = await ref.getByTestId('op-audit').getAttribute('href').catch(() => null);
  check(await ref.getAttribute('data-ref') === row?.id && auditLink === `/audit?resource=terminal_session&resourceId=${row?.id}`, `${label}: the session shows its reference and links to its own audit rows`, `${auditLink}`);
  await themeCheck(page, theme, `${label} Terminal tab`);
  if (vp === 'phone') await noSideScroll(page, `${label} Terminal tab`);
  await shot(page, `${label}-terminal`);
  await page.getByTestId('terminal-end').click();
  await page.locator('[data-testid="terminal-live"][data-state="ended"]').waitFor({ timeout: 10_000 }).catch(() => {});
  const ended = await prisma.terminalSession.findUnique({ where: { id: row?.id ?? '' } });
  check(ended?.state === 'ended' && ended.endReason === 'closed', `${label}: End session closes it`, `${ended?.state} ${ended?.endReason}`);
  // 0.301: when the open asked to confirm it is you (no fresh step-up left from earlier sections), its first POST is the expected 403.
  await cleanCheck(page, `${label} Terminal tab`, asked ? stepUp403 : undefined);
  if (vp === 'desktop' && auditLink) {
    await go(page, auditLink);
    await page.getByTestId('audit-record-filter').waitFor({ timeout: 10_000 }).catch(() => {});
    await page.waitForFunction(() => document.querySelectorAll('table tbody tr').length > 0, null, { timeout: 10_000 }).catch(() => {});
    const body = await page.locator('table tbody').innerText().catch(() => '');
    check(/TERMINAL[ _]OPENED/i.test(body) && (await page.getByTestId('audit-record-filter').innerText().catch(() => '')).includes(row?.id ?? '?'),
      `${label}: the audit link opens this session's rows`, body.slice(0, 200));
    await cleanCheck(page, `${label} audit log by record`);
  }
  await go(page, `/endpoints/${f.tools.standard.id}?tab=terminal`);
  await page.getByTestId('terminal-unsupported').waitFor({ timeout: 10_000 }).catch(() => {});
  check(/full \(signed\) agent/.test(await page.getByTestId('terminal-unsupported').innerText().catch(() => '')) && await page.getByTestId('terminal-open').count() === 0,
    `${label}: on the standard agent the Terminal tab says what is needed and offers no Open`);
  await cleanCheck(page, `${label} Terminal tab on the standard agent`);
  await prisma.terminalSession.deleteMany({ where: { endpointId: ep.id } });
}

/**
 * The Files tab (0.78) on the signed computer, as the Platform Admin. It
 * checks:
 *   - the SYSTEM warning;
 *   - fetching a file with a reason (and the confirmation when it asks):
 *     the progress card shows the direction and waits for the computer, then
 *     Cancel ends it;
 *   - sending a file the same way, after the browser has hashed it;
 *   - on the standard computer, the tab says what is needed.
 * No agent runs here, so nothing moves: e2e-files.mjs drives the agent's
 * worker. Every width and theme, no sideways scroll, no console error.
 */
async function filesPanel(page, f, vp, theme, label) {
  const ep = f.tools.signed;
  await prisma.fileTransfer.deleteMany({ where: { endpointId: ep.id } });
  await go(page, `/endpoints/${ep.id}?tab=files`);
  await page.getByTestId('files-tab').waitFor({ timeout: 15_000 });
  const warn = await page.getByTestId('files-identity').innerText();
  check(/SYSTEM — full control of this device/.test(warn), `${label}: the Files tab says SYSTEM — full control of this computer`, warn.slice(0, 200));
  const confirmIfAsked = async () => {
    const dlg = stepUpDialog(page);
    if (await dlg.waitFor({ timeout: 3_000 }).then(() => true).catch(() => false)) {
      check(/transfer a file/.test(await dlg.innerText()), `${label}: a transfer asks to confirm it's you, and says why`, await dlg.innerText().catch(() => ''));
      await dlg.locator('#stepup-value').fill(PW);
      await dlg.getByRole('button', { name: 'Confirm' }).click();
      await dlg.waitFor({ state: 'hidden', timeout: 10_000 }).catch(() => {});
    }
  };
  await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });

  // Fetch.
  await page.getByTestId('files-download-path').fill('C:\\Windows\\Logs\\CBS\\CBS.log');
  await page.getByTestId('files-download-reason').fill(`UI check ${vp} ${theme}`);
  await page.getByTestId('files-download-button').click();
  await confirmIfAsked();
  const card = page.locator('[data-testid="files-progress"][data-direction="download"]');
  await page.locator('[data-testid="files-progress"][data-direction="download"][data-state="pending"]').waitFor({ timeout: 15_000 }).catch(() => {});
  const down = await prisma.fileTransfer.findFirst({ where: { endpointId: ep.id, direction: 'from_computer' }, orderBy: { createdAt: 'desc' } });
  check(await card.getAttribute('data-state') === 'pending' && down?.state === 'pending' && down.technicianId === f.admin.id && down.path === 'C:\\Windows\\Logs\\CBS\\CBS.log',
    `${label}: a fetch is asked for and waits for the computer`, `${await card.getAttribute('data-state').catch(() => null)} ${down?.state}`);
  check(/next check-in/.test(await card.getByTestId('files-progress-state').innerText()) && /Fetching from the device/.test(await card.innerText()),
    `${label}: the progress card says the direction and that it starts at the next check-in`);

  // Send.
  await page.getByTestId('files-upload-file').setInputFiles({ name: 'ui-check.txt', mimeType: 'text/plain', buffer: Buffer.from(`ui check ${vp} ${theme}\n`) });
  const suggested = await page.getByTestId('files-upload-path').inputValue();
  check(suggested === 'C:\\Windows\\Temp\\ui-check.txt', `${label}: choosing a file suggests an absolute local path`, suggested);
  await page.getByTestId('files-upload-reason').fill(`UI check ${vp} ${theme}`);
  await page.getByTestId('files-upload-button').click();
  await confirmIfAsked();
  const upCard = page.locator('[data-testid="files-progress"][data-direction="upload"]');
  await upCard.waitFor({ timeout: 15_000 }).catch(() => {});
  await page.waitForFunction(() => document.querySelector('[data-testid="files-progress"][data-direction="upload"]')?.getAttribute('data-state') === 'pending', null, { timeout: 15_000 }).catch(() => {});
  const up = await prisma.fileTransfer.findFirst({ where: { endpointId: ep.id, direction: 'to_computer' }, orderBy: { createdAt: 'desc' } });
  const body = Buffer.from(`ui check ${vp} ${theme}\n`);
  check(up?.state === 'pending' && up.sha256 === createHash('sha256').update(body).digest('hex') && Number(up.size) === body.length,
    `${label}: a send declares the size and the SHA-256 the browser computed`, `${up?.state} ${up?.sha256}`);
  check(/Sending to the device/.test(await upCard.innerText().catch(() => '')), `${label}: the send shows its direction`);
  // 0.93 (UX P1-7): the server's clocks, the target and the transfer's reference.
  const fdl = await card.getByTestId('files-deadline').innerText().catch(() => '');
  check(/Hard limit: ends at \d\d:\d\d/.test(fdl) && /Without progress it stops at \d\d:\d\d/.test(fdl), `${label}: a transfer shows its hard limit and stall time`, fdl);
  check(await card.getByTestId('op-ref').getAttribute('data-ref').catch(() => null) === down?.id && /Runs as SYSTEM/.test(await card.getByTestId('tool-target').innerText().catch(() => '')),
    `${label}: a transfer shows its reference and target`);
  await themeCheck(page, theme, `${label} Files tab`);
  if (vp === 'phone') await noSideScroll(page, `${label} Files tab`);
  await shot(page, `${label}-files`);

  // Cancel both.
  for (const [c, id, what] of [[card, down?.id, 'fetch'], [upCard, up?.id, 'send']]) {
    await c.getByTestId('files-cancel').click().catch(() => {});
    await page.waitForFunction((d) => document.querySelector(`[data-testid="files-progress"][data-direction="${d}"]`)?.getAttribute('data-state') === 'cancelled', what === 'fetch' ? 'download' : 'upload', { timeout: 10_000 }).catch(() => {});
    const row = await prisma.fileTransfer.findUnique({ where: { id: id ?? '' } });
    check(row?.state === 'cancelled' && row.endReason === 'cancelled' && await c.getAttribute('data-state') === 'cancelled', `${label}: Cancel ends the ${what}, and the card says so`, `${row?.state} ${row?.endReason}`);
  }
  check((await page.getByTestId('files-row').count()) >= 2, `${label}: both appear under Recent transfers`);
  await page.getByTestId('files-filter').fill('ui-check.txt');
  check(await page.getByTestId('files-row').count() === 1, `${label}: the transfer filter narrows the list`);
  await page.getByTestId('files-filter').fill('no-such-file-anywhere');
  check(await page.getByTestId('files-filter-none').count() === 1, `${label}: a filter that matches nothing says so`);
  await page.getByTestId('files-filter').fill('');
  await cleanCheck(page, `${label} Files tab`);
  await go(page, `/endpoints/${f.tools.standard.id}?tab=files`);
  await page.getByTestId('files-unsupported').waitFor({ timeout: 10_000 }).catch(() => {});
  check(/full \(signed\) agent/.test(await page.getByTestId('files-unsupported').innerText().catch(() => '')) && await page.getByTestId('files-upload').count() === 0,
    `${label}: on the standard agent the Files tab says what is needed and offers nothing to send`);
  await cleanCheck(page, `${label} Files tab on the standard agent`);
  await prisma.fileTransfer.deleteMany({ where: { endpointId: ep.id } });
}

/**
 * 0.192 "Unlock remote desktop" (the owner's request of 2026-12-12). With no
 * approval signer (this stack has none) the button beside the remote health
 * card is not drawn and the Tools panel says why. With the catalog read faked
 * to say a signer is configured, and the signed fixture reporting agent
 * 0.192.0, the button appears, asks with useConfirm() in plain words (every
 * RustDesk session ends, privacy mode with it, at the next check-in, after two
 * approvers), and Cancel sends nothing: no request leaves the page and no job
 * is written. The dialog is scanned with axe. The real request is
 * e2e-maintenance-actions.mjs's.
 */
async function unlockRemoteDesktopUi(page, f, vp, theme, label) {
  const ep = f.tools.signed;
  await go(page, `/endpoints/${ep.id}`);
  await page.getByTestId('remote-health-card').waitFor({ timeout: 20_000 }).catch(() => {});
  await settled(page, 10_000);
  check(await page.getByTestId('unlock-remote-desktop').count() === 0, `${label}: with no approval signer, no Unlock remote desktop button is drawn`);
  if (!((vp === 'desktop' && theme === 'light') || (vp === 'phone' && theme === 'dark'))) return;
  const was = (await prisma.endpoint.findUnique({ where: { id: ep.id }, select: { agentVersion: true } }))?.agentVersion ?? null;
  await prisma.endpoint.update({ where: { id: ep.id }, data: { agentVersion: '0.192.0' } });
  const fake = async (route) => {
    const res = await route.fetch();
    const body = await res.json().catch(() => ({}));
    await route.fulfill({ response: res, json: { ...body, data: { ...(body.data ?? {}), configured: true, approval: 'signed' } } });
  };
  const posts = [];
  const watch = (r) => { if (r.method() !== 'GET' && /\/api\/v1\/endpoints\/[^/]+\/actions(\?|$)/.test(r.url())) posts.push(r.url()); };
  await page.route('**/api/v1/actions/catalog**', fake);
  page.on('request', watch);
  const jobs = await prisma.actionJob.count({ where: { endpointId: ep.id } });
  try {
    await go(page, `/endpoints/${ep.id}`);
    const box = page.getByTestId('unlock-remote-desktop');
    await box.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await box.count() === 1 && /privacy mode/.test(await box.innerText().catch(() => '')) && /ends every RustDesk session/.test(await box.innerText().catch(() => '')),
      `${label}: a signed agent 0.192 with a signer: Unlock remote desktop is offered beside the remote health card, saying it ends every session`, await box.innerText().catch(() => '(missing)'));
    const ask = page.getByRole('alertdialog').or(page.getByRole('dialog')).first();
    await page.getByTestId('unlock-remote-desktop-button').click().catch(() => {});
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    const words = await ask.innerText().catch(() => '');
    check(/Unlock remote desktop on/.test(words) && /Every RustDesk session on it ends/.test(words) && /whoever is connected is disconnected/.test(words)
      && /Privacy mode turns off/.test(words) && /next check-in/.test(words) && /two approvers/.test(words),
      `${label}: it asks first, in plain words: everyone disconnected, privacy mode off, at the next check-in, after two approvers`, words.slice(0, 400));
    const found = await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}` }]);
    check(found.length === 0, `${label}: axe finds nothing on the unlock confirmation`, found.map((v) => `${v.id} (${v.sample})`).join('; '));
    await ask.getByRole('button', { name: 'Cancel' }).click().catch(() => {});
    await ask.waitFor({ state: 'detached', timeout: 5_000 }).catch(() => {});
    // The Tools panel opens the same confirmation.
    await openTools(page, ep.id);
    const tool = page.getByTestId('tool-unlock-remote-desktop');
    check(await tool.getAttribute('data-state') === 'needs_approval', `${label}: in Tools, Unlock remote desktop needs approval`, await tool.getAttribute('data-state'));
    await tool.locator('button').click().catch(() => {});
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    check(/Every RustDesk session on it ends/.test(await ask.innerText().catch(() => '')), `${label}: picking it in Tools asks the same question`);
    await ask.getByRole('button', { name: 'Cancel' }).click().catch(() => {});
    await sleep(600);
    check(posts.length === 0 && await prisma.actionJob.count({ where: { endpointId: ep.id } }) === jobs, `${label}: cancelling sends nothing and writes no job`, posts.join(', '));
    if (vp === 'phone') await noSideScroll(page, `${label} unlock remote desktop`);
    await cleanCheck(page, `${label} unlock remote desktop`);
  } finally {
    page.off('request', watch);
    await page.unroute('**/api/v1/actions/catalog**', fake);
    await prisma.endpoint.update({ where: { id: ep.id }, data: { agentVersion: was } });
  }
}

/** The Tools panel on one computer: open it, and return each tool's state. */
async function openTools(page, id) {
  if (!new URL(page.url()).pathname.endsWith(`/endpoints/${id}`)) await go(page, `/endpoints/${id}`);
  await page.getByTestId('action-tools').click();
  const panel = page.getByTestId('tools-panel');
  await panel.waitFor({ timeout: 15_000 });
  // The catalog and diagnostics reads settle the actions' and diagnostics' states.
  await page.waitForFunction(() => !document.querySelector('[data-testid="tools-panel"] [data-state="checking"]'), null, { timeout: 15_000 }).catch(() => {});
  await settled(page, 10_000);
  return Object.fromEntries(await panel.locator('li[data-testid^="tool-"][data-state]').evaluateAll((els) => els.map((e) => [e.getAttribute('data-testid').replace(/^tool-/, ''), e.getAttribute('data-state')])));
}
const closeTools = async (page) => { await page.keyboard.press('Escape'); await page.getByTestId('tools-panel').waitFor({ state: 'detached', timeout: 5_000 }).catch(() => {}); };

const ACTION_TOOLS = ['unlock-remote-desktop', 'run-script', 'service-control', 'service-restart', 'spooler-start', 'process-stop', 'software-install', 'software-remove', 'install-updates', 'uninstall-update', 'restart-schedule', 'restart-cancel', 'logs-collect'];
const DIAG_TOOLS = ['refresh-inventory', 'disk-space', 'service-health', 'top-processes', 'recent-errors', 'reboot-status', 'network-connectivity', 'dns-resolution'];
const VIEW_TOOLS = ['services', 'processes', 'software-list', 'network', 'security-log'];
const SERVER_TOOLS = ['test-connection', 'diagnostics-report', 'os-support'];
const SCAN_TOOLS = ['patch-scan', 'restart-pending'];
const LATER_TOOLS = ['flush-dns'];
/** 0.76: the read-only palette's tools and the catalog key each opens. */
const PALETTE_TOOLS = {
  defender: 'defender_status', firewall: 'firewall_status', bitlocker: 'bitlocker_status', 'secure-boot-tpm': 'secure_boot_tpm', 'local-admins': 'local_admins',
  'dns-lookup': 'dns_lookup', 'tcp-port': 'tcp_port', 'route-table': 'route_table',
  'time-sync': 'time_sync', activation: 'windows_activation', 'unexpected-shutdowns': 'unexpected_shutdowns', 'scheduled-tasks': 'scheduled_tasks', 'signed-in': 'signed_in_sessions',
};
const SECURITY_KEYS = ['defender_status', 'firewall_status', 'bitlocker_status', 'secure_boot_tpm', 'local_admins'];
// 0.120 (§114): the sixth security check needs agent 0.120.0, which no fixture here runs, so
// it is listed with a "needs a newer agent" line and is never part of Run all security checks.
const BASELINE_KEY = 'security_baseline';
/** What each fixture must show, tool by tool (lib/device-tools.ts; this suite has no approval signer). */
function expectedTools(kind) {
  const e = {};
  for (const t of LATER_TOOLS) e[t] = 'coming_later';
  for (const t of SERVER_TOOLS) e[t] = 'available';
  const reads = kind === 'linux' || kind === 'mac' ? 'unsupported' : kind === 'offline' ? 'offline' : 'available';
  for (const t of [...DIAG_TOOLS, ...VIEW_TOOLS]) e[t] = reads;
  for (const t of SCAN_TOOLS) e[t] = kind === 'offline' && t === 'patch-scan' ? 'offline' : 'available';
  // 0.76: only the signed fixture's agent (0.76.0) carries the palette; the agent is decided before connectivity.
  for (const t of Object.keys(PALETTE_TOOLS)) e[t] = kind === 'linux' || kind === 'mac' ? 'unsupported' : kind === 'signed' ? 'available' : 'needs_newer_agent';
  // No approval signer here: every action says so, before the agent is looked at — except where the OS cannot run it at all.
  for (const t of ACTION_TOOLS) e[t] = kind === 'linux' || kind === 'mac' ? 'unsupported' : 'not_configured';
  // 0.77: the terminal needs the signed agent 0.77.0 (the standard ones need a newer agent before offline is looked at); this suite is a Platform Admin.
  e.terminal = kind === 'linux' || kind === 'mac' ? 'unsupported' : kind === 'signed' ? 'available' : 'needs_newer_agent';
  // 0.78: file transfer, the same rules from the signed agent 0.78.0.
  e['files-upload'] = e.terminal;
  e['files-download'] = e.terminal;
  return e;
}

/**
 * The Tools panel (0.75) at both widths and in both themes, as the Platform
 * Admin: opened from the header on a signed and a standard Windows agent, on
 * Linux, on macOS and on an offline computer, every tool in its expected
 * state, the eight groups in order, no sideways scroll, closed with Escape and
 * the focus back on the Tools button. On desktop/light and phone/dark every
 * tool that opens is picked, and must land in its flow: its tab selected, the
 * diagnostic's row marked, the Security log chosen — and nothing runs on the
 * way.
 */
async function toolsPanel(page, f, vp, theme, label) {
  const T = f.tools;
  for (const [kind, ep] of [['signed', T.signed], ['standard', T.standard], ['linux', T.linux], ['mac', T.mac], ['offline', T.offline]]) {
    await go(page, `/endpoints/${ep.id}`);
    const got = await openTools(page, ep.id);
    const want = expectedTools(kind);
    const wrong = Object.entries(want).filter(([t, s]) => got[t] !== s).map(([t, s]) => `${t}: ${got[t]} ≠ ${s}`);
    check(wrong.length === 0 && Object.keys(got).length === Object.keys(want).length, `${label}: Tools on the ${kind} computer: all ${Object.keys(want).length} tools in their expected state`, wrong.join('; ') || JSON.stringify(got));
    if (kind === 'signed') {
      const groups = await page.getByTestId('tools-panel').locator('section h3').allInnerTexts();
      check(groups.join('|').toLowerCase() === 'diagnostics|terminal and files|powershell / scripts|services & processes|software|windows updates|networking|security|maintenance',
        `${label}: the nine groups, in order`, groups.join('|'));
      const term = await page.getByTestId('tool-terminal').innerText();
      check(/SYSTEM/.test(term) && /full control/.test(term), `${label}: the terminal tool says SYSTEM, full control`, term.slice(0, 200));
      const reason = await page.getByTestId('tool-restart-schedule').innerText();
      check(/No approval signer is configured/.test(reason) && await page.getByTestId('tool-restart-schedule').getAttribute('data-disabled') === 'true',
        `${label}: an action with no signer is shown disabled, saying why`, reason.slice(0, 200));
      const later = await page.getByTestId('tool-flush-dns').innerText();
      check(/Coming later/i.test(later), `${label}: Flush DNS / renew DHCP is labelled Coming later`, later.slice(0, 200));
      check(await page.getByTestId('tool-security-posture').count() === 0, `${label}: 0.76 replaced the security-posture placeholder with the checks themselves`);
      await themeCheck(page, theme, `${label} Tools panel`);
      await shot(page, `${label}-tools-${kind}`);
    }
    if (kind === 'linux') {
      const r = await page.getByTestId('tool-services').innerText();
      check(/Linux agent is read-only/.test(r), `${label}: on Linux an unsupported tool says the agent is read-only`, r.slice(0, 200));
    }
    if (kind === 'mac') {
      const r = await page.getByTestId('tool-services').innerText();
      check(/macOS agent is read-only/.test(r), `${label}: on macOS an unsupported tool says the agent is read-only`, r.slice(0, 200));
    }
    if (kind === 'standard') {
      const r = await page.getByTestId('tool-defender').innerText();
      check(/older than 0\.76\.0/.test(r), `${label}: on a 0.73 agent a palette check says it needs 0.76.0`, r.slice(0, 200));
    }
    if (kind === 'offline') {
      const r = await page.getByTestId('tool-disk-space').innerText();
      check(/Offline, last seen \d+[mhd] ago/.test(r) && /expires/.test(r), `${label}: offline says when it was last seen, and that a diagnostic would expire`, r.slice(0, 200));
    }
    if (vp === 'phone') {
      const w = await page.getByTestId('tools-panel').evaluate((el) => ({ box: el.getBoundingClientRect().width, scroll: el.scrollWidth, client: el.clientWidth, vw: innerWidth }));
      check(w.box <= w.vw && w.scroll <= w.client + 1, `${label}: Tools on the ${kind} computer fits 375 px with no sideways scroll`, JSON.stringify(w));
    }
    await closeTools(page);
    // Radix returns the focus when the close animation ends, which on a slow
    // runner is after the panel detaches: wait for it, bounded, not one sample.
    await page.waitForFunction(() => document.activeElement?.getAttribute('data-testid') === 'action-tools', null, { timeout: 3_000 }).catch(() => {});
    const focused = await page.evaluate(() => document.activeElement?.getAttribute('data-testid'));
    check(focused === 'action-tools', `${label}: Escape closes Tools and gives the focus back to the Tools button (${kind})`, String(focused));
    await cleanCheck(page, `${label} Tools on the ${kind} computer`);
  }

  if (!((vp === 'desktop' && theme === 'light') || (vp === 'phone' && theme === 'dark'))) return;
  // Every tool that opens, picked on the signed computer, lands in its flow.
  const ep = T.signed;
  const landing = {
    'test-connection': { tab: 'diagnostics', extra: async () => (await page.getByTestId('diag-test-connection').count()) === 1 },
    'refresh-inventory': { tab: 'diagnostics', check: 'refresh_inventory' }, 'disk-space': { tab: 'diagnostics', check: 'disk_space' },
    'service-health': { tab: 'diagnostics', check: 'service_health' }, 'top-processes': { tab: 'diagnostics', check: 'top_processes' },
    'recent-errors': { tab: 'diagnostics', check: 'recent_system_errors' }, 'reboot-status': { tab: 'diagnostics', check: 'reboot_status' },
    'network-connectivity': { tab: 'diagnostics', check: 'network_connectivity' }, 'dns-resolution': { tab: 'diagnostics', check: 'dns_resolution' },
    services: { tab: 'services' }, processes: { tab: 'processes' }, 'software-list': { tab: 'software' }, network: { tab: 'network' },
    'security-log': { tab: 'events', extra: async () => new URL(page.url()).searchParams.get('log') === 'Security'
      && (await page.locator('[role="tabpanel"][data-state="active"] [role="combobox"]').first().innerText().catch(() => '')).trim() === 'Security' },
    'patch-scan': { tab: 'patches' }, 'restart-pending': { tab: 'patches' },
    // 0.76: each palette check, and the server's own Windows support row.
    ...Object.fromEntries(Object.entries(PALETTE_TOOLS).map(([t, k]) => [t, { tab: 'diagnostics', check: k }])),
    'os-support': { tab: 'diagnostics', check: 'os_support' },
    terminal: { tab: 'terminal' },
  };
  const before = await prisma.diagnosticRun.count({ where: { endpointId: ep.id } });
  for (const [tool, want] of Object.entries(landing)) {
    await openTools(page, ep.id);
    await page.getByTestId(`tool-${tool}`).locator('button').click();
    await page.getByTestId('tools-panel').waitFor({ state: 'detached', timeout: 5_000 }).catch(() => {});
    const tab = page.locator(`[data-testid="tab-${want.tab}"]`);
    await page.waitForFunction((t) => document.querySelector(`[data-testid="tab-${t}"]`)?.getAttribute('aria-selected') === 'true', want.tab, { timeout: 10_000 }).catch(() => {});
    await settled(page, 10_000);
    let ok = await tab.getAttribute('aria-selected') === 'true' && new URL(page.url()).searchParams.get('tab') === want.tab;
    if (ok && want.check) {
      await page.locator(`[data-diag-key="${want.check}"][data-focused="true"]`).waitFor({ timeout: 10_000 }).catch(() => {});
      ok = await page.locator(`[data-diag-key="${want.check}"][data-focused="true"]`).count() === 1 && new URL(page.url()).searchParams.get('check') === want.check;
    }
    if (ok && want.extra) ok = await want.extra();
    check(ok, `${label}: ${tool} opens the ${want.tab} tab${want.check ? ` at ${want.check}` : ''}`, page.url());
    await cleanCheck(page, `${label} ${tool} from Tools`);
  }
  check(await prisma.diagnosticRun.count({ where: { endpointId: ep.id } }) === before, `${label}: picking ${Object.keys(landing).length} tools ran nothing — a check runs only from its own Run button`);
  // The report is a link to the existing route, not a click here.
  await openTools(page, ep.id);
  const href = await page.getByTestId('tool-diagnostics-report').locator('a').getAttribute('href');
  check(href === `/api/v1/endpoints/${ep.id}/diagnostics/report`, `${label}: Download diagnostics report links to the existing route`, String(href));
  // Keyboard: a focused tool opens with Enter.
  await page.getByTestId('tool-disk-space').locator('button').focus();
  await page.keyboard.press('Enter');
  await page.waitForFunction(() => new URL(location.href).searchParams.get('check') === 'disk_space', null, { timeout: 10_000 }).catch(() => {});
  check(new URL(page.url()).searchParams.get('check') === 'disk_space', `${label}: a tool opens from the keyboard (Enter)`, page.url());
  await settled(page, 10_000);
  await cleanCheck(page, `${label} Tools from the keyboard`);
  // A deep link opens the same place on a fresh load.
  await go(page, `/endpoints/${ep.id}?tab=diagnostics&check=dns_resolution`);
  await page.locator('[data-diag-key="dns_resolution"][data-focused="true"]').waitFor({ timeout: 10_000 }).catch(() => {});
  check(await page.locator('[data-diag-key="dns_resolution"][data-focused="true"]').count() === 1, `${label}: ?tab=diagnostics&check=… marks that check on a fresh load`);
  if (vp === 'phone') await noSideScroll(page, `${label} diagnostics opened from Tools`);
  await cleanCheck(page, `${label} Tools deep link`);
}

/**
 * The read-only diagnostics palette (0.76) on the Diagnostics tab, as the
 * Platform Admin, at both widths and in both themes, on the Tools fixtures:
 *
 *   - the four groups in order (Security, Networking, Maintenance, General),
 *     with the Windows support row first under Security, read on the server:
 *     the fixture has no inventory, so it must say Unknown — never Healthy;
 *   - every palette row labelled lab-tested only;
 *   - a seeded firewall reading with two profiles not reported: the run and
 *     its row say Unknown, never Healthy, and the finding says why;
 *   - the DNS and TCP forms refuse a bad name and a bad port before anything
 *     is sent, and the Run button stays disabled;
 *   - on the standard computer (agent 0.73.0) every palette row says it needs
 *     0.76.0, and its Run is disabled;
 *   - on desktop/light: a DNS lookup and a TCP test are requested with exactly
 *     their canonical parameters, shown in the run and the history, and
 *     "Run all security checks" queues exactly the five security keys the
 *     agent can run (security_baseline needs 0.120.0), one run
 *     each. The runs it made are deleted again (never an audit row).
 */
async function diagnosticsPaletteUi(page, f, vp, theme, label) {
  const T = f.tools;
  const ep = T.signed;
  const now = Date.now();
  const done = new Date(now - 10 * 60_000);
  const seeded = await prisma.diagnosticRun.create({ data: {
    endpointId: ep.id, tenantId: f.tenant.id, customerId: T.D.id, key: 'firewall_status', status: 'COMPLETED', requestedById: f.admin.id,
    requestedAt: new Date(done.getTime() - 60_000), deliveredAt: done, startedAt: done, completedAt: done, expiresAt: new Date(now + 3600_000),
    result: { profiles: [{ name: 'Domain', enabled: true, defaultInbound: 'Block', defaultOutbound: 'Allow' }], activeCategories: ['Private'], serviceState: 'Running' },
    resultBytes: 160,
  } });
  try {
    await go(page, `/endpoints/${ep.id}?tab=diagnostics`);
    await page.locator('[data-diag-group]').first().waitFor({ timeout: 15_000 }).catch(() => {});
    await settled(page, 10_000);
    const groups = await page.locator('[data-diag-group]').evaluateAll((els) => els.map((e) => e.getAttribute('data-diag-group')));
    check(groups.join('|') === 'security|networking|maintenance|general', `${label}: Diagnostics is grouped Security, Networking, Maintenance, General`, groups.join('|'));
    const secKeys = await page.locator('[data-diag-group="security"] [data-diag-key]').evaluateAll((els) => els.map((e) => e.getAttribute('data-diag-key')));
    check(secKeys.join('|') === ['os_support', ...SECURITY_KEYS, BASELINE_KEY, 'app_control_audit'].join('|'), `${label}: Security lists the Windows support row, then the six security checks, then (0.269) the application control audit`, secKeys.join('|'));
    const bl = page.locator(`[data-diag-key="${BASELINE_KEY}"]`);
    check(await bl.locator('[data-simulated-only]').count() === 1 && await bl.locator('[data-diag-needs-newer]').count() === 1 && await bl.locator('button[data-diag-run]').isDisabled(),
      `${label}: Security settings says it has never run on real Windows, and on agent 0.78 that it needs 0.120.0, with Run disabled`);
    const os = page.locator('[data-diag-key="os_support"]');
    const osHealth = await os.locator('[data-health]').first().getAttribute('data-health').catch(() => null);
    check(osHealth === 'unknown' && !/Healthy/.test(await os.innerText()) && await os.locator('button[data-diag-run]').count() === 0,
      `${label}: with no inventory, Windows support says Unknown (not Healthy) and has no Run — it runs on the server`, `${osHealth} ${(await os.innerText()).slice(0, 200)}`);
    const lab = await page.locator('[data-diag-key] [data-lab-only]').count();
    check(lab === Object.keys(PALETTE_TOOLS).length, `${label}: every palette check is labelled lab-tested only`, String(lab));
    check(await page.locator('[data-diag-key="dns_lookup"]').innerText().then((t) => /Remote connect/.test(t)), `${label}: DNS lookup says it needs Remote connect`);

    // Unknown is never drawn as Healthy.
    const fw = page.locator('[data-diag-key="firewall_status"]');
    check(await fw.locator('[data-health]').first().getAttribute('data-health').catch(() => null) === 'unknown', `${label}: a firewall reading with profiles not reported is Unknown on its row`);
    await fw.locator('button:not([data-diag-run])').first().click();
    const detail = page.locator('[data-findings]').first();
    await detail.waitFor({ timeout: 10_000 }).catch(() => {});
    const states = await detail.locator('[data-health]').evaluateAll((els) => els.map((e) => e.getAttribute('data-health')));
    const dt = await detail.innerText().catch(() => '');
    check(states.join('|') === 'healthy|unknown|unknown' && /Private profile/.test(dt) && /Not reported/.test(dt),
      `${label}: its findings: Domain Healthy, Private and Public Unknown (not reported)`, `${states.join('|')} ${dt.slice(0, 200)}`);

    // The forms refuse before anything is sent.
    const before = await prisma.diagnosticRun.count({ where: { endpointId: ep.id } });
    const dns = page.locator('[data-diag-key="dns_lookup"]');
    await dns.locator('[data-diag-param="name"]').fill('bad_name!');
    check(await dns.locator('[data-diag-param-error]').isVisible() && await dns.locator('button[data-diag-run]').isDisabled(), `${label}: DNS lookup refuses "bad_name!" and keeps Run disabled`);
    await dns.locator('[data-diag-param="name"]').fill('intranet.example.com');
    check(!(await dns.locator('[data-diag-param-error]').count()) && !(await dns.locator('button[data-diag-run]').isDisabled()), `${label}: …and accepts intranet.example.com`);
    const tcp = page.locator('[data-diag-key="tcp_port"]');
    await tcp.locator('[data-diag-param="host"]').fill('fileserver.example.com');
    await tcp.locator('[data-diag-param="port"]').fill('70000');
    check(/1 to 65535/.test(await tcp.locator('[data-diag-param-error]').innerText().catch(() => '')) && await tcp.locator('button[data-diag-run]').isDisabled(), `${label}: TCP port test refuses port 70000`);
    await tcp.locator('[data-diag-param="port"]').fill('445');
    await tcp.locator('[data-diag-param="timeoutSeconds"]').selectOption('3');
    check(!(await tcp.locator('button[data-diag-run]').isDisabled()), `${label}: …and accepts port 445`);
    check(await prisma.diagnosticRun.count({ where: { endpointId: ep.id } }) === before, `${label}: typing in the forms sent nothing`);
    await themeCheck(page, theme, `${label} Diagnostics palette`);
    if (vp === 'phone') await noSideScroll(page, `${label} Diagnostics palette`);
    await shot(page, `${label}-diagnostics-palette`);
    await cleanCheck(page, `${label} Diagnostics palette`);

    if (vp === 'desktop' && theme === 'light') {
      const since = new Date();
      await dns.locator('button[data-diag-run]').click();
      await page.waitForFunction(() => !!document.querySelector('[data-run-params]'), null, { timeout: 10_000 }).catch(() => {});
      await tcp.locator('button[data-diag-run]').click();
      await settled(page, 10_000);
      // The second POST can still be in flight when the page settles: wait for both rows.
      let mine = [];
      for (let i = 0; i < 40; i++) {
        mine = await prisma.diagnosticRun.findMany({ where: { endpointId: ep.id, requestedAt: { gte: since } }, orderBy: { requestedAt: 'asc' } });
        if (mine.some((r) => r.key === 'dns_lookup') && mine.some((r) => r.key === 'tcp_port')) break;
        await new Promise((res) => setTimeout(res, 250));
      }
      const pd = mine.find((r) => r.key === 'dns_lookup')?.params;
      const pt = mine.find((r) => r.key === 'tcp_port')?.params;
      check(JSON.stringify(pd) === JSON.stringify({ name: 'intranet.example.com' }), `${label}: DNS lookup was requested with exactly {name}`, JSON.stringify(pd));
      check(JSON.stringify(pt) === JSON.stringify({ host: 'fileserver.example.com', port: 445, timeoutSeconds: 3 }), `${label}: TCP port test was requested with exactly {host, port, timeoutSeconds}`, JSON.stringify(pt));
      await page.waitForFunction(() => [...document.querySelectorAll('[data-run-params]')].some((e) => e.textContent === 'fileserver.example.com:445 (3 s)'), null, { timeout: 10_000 }).catch(() => {});
      check(await page.locator('[data-run-params]', { hasText: 'fileserver.example.com:445 (3 s)' }).count() >= 1, `${label}: the parameters are shown with the run`);

      const all = page.locator('[data-diag-run-all="security"]');
      check(!(await all.isDisabled()), `${label}: Run all security checks is enabled`);
      const since2 = new Date();
      await all.click();
      await page.waitForFunction(() => /Run all security checks/.test(document.querySelector('[data-diag-run-all="security"]')?.textContent ?? ''), null, { timeout: 20_000 }).catch(() => {});
      await settled(page, 10_000);
      const sec = await prisma.diagnosticRun.findMany({ where: { endpointId: ep.id, requestedAt: { gte: since2 } }, orderBy: { requestedAt: 'asc' } });
      check(sec.map((r) => r.key).join('|') === SECURITY_KEYS.join('|') && sec.every((r) => r.params === null && r.status === 'REQUESTED'),
        `${label}: Run all security checks queued exactly the five security checks, in order, one run each, without parameters`, sec.map((r) => `${r.key}:${r.status}`).join('|'));
      await page.waitForFunction(() => document.querySelector('[data-diag-run-all="security"]')?.hasAttribute('disabled'), null, { timeout: 10_000 }).catch(() => {});
      check(await all.isDisabled(), `${label}: with every security check waiting, Run all security checks is disabled`);
      await cleanCheck(page, `${label} Diagnostics palette runs`);
      await prisma.diagnosticRun.deleteMany({ where: { endpointId: ep.id, requestedAt: { gte: since }, id: { not: seeded.id } } });
    }

    // An agent older than the palette: every palette row says so, and cannot be run.
    await go(page, `/endpoints/${T.standard.id}?tab=diagnostics`);
    await page.locator('[data-diag-group]').first().waitFor({ timeout: 15_000 }).catch(() => {});
    const rows = await page.locator('[data-diag-key]').evaluateAll((els) => els.map((e) => ({
      key: e.getAttribute('data-diag-key'), newer: !!e.querySelector('[data-diag-needs-newer]'), lab: !!e.querySelector('[data-lab-only]'),
      disabled: e.querySelector('button[data-diag-run]')?.hasAttribute('disabled') ?? null, form: !!e.querySelector('[data-diag-form]'),
    })));
    const pal = rows.filter((r) => r.lab);
    check(pal.length === Object.keys(PALETTE_TOOLS).length && pal.every((r) => r.newer && r.disabled === true && !r.form),
      `${label}: on agent 0.73.0 every palette check says it needs a newer agent, with Run disabled and no form`, JSON.stringify(pal.filter((r) => !(r.newer && r.disabled && !r.form))));
    check(rows.filter((r) => !r.lab && r.key !== 'os_support' && r.key !== BASELINE_KEY && r.key !== 'app_control_audit').every((r) => !r.newer) && rows.find((r) => r.key === BASELINE_KEY)?.newer === true && rows.find((r) => r.key === 'app_control_audit')?.newer === true, `${label}: …and the older checks do not (Security settings needs 0.120.0 too, and the application control audit 0.269)`);
    check(await page.locator('[data-diag-run-all="security"]').isDisabled(), `${label}: …and Run all security checks is disabled`);
    await cleanCheck(page, `${label} Diagnostics palette on an older agent`);
  } finally {
    await prisma.diagnosticRun.deleteMany({ where: { id: seeded.id } });
  }
}

/**
 * The agent's buttons in the computer page's header (0.37), as the Platform
 * Admin. Upgrade to full agent: a real disabled button with its reason, fix
 * and Full agent link while no signed release is published; enabled once one
 * is, opening the same dialog as the Agent card and the "Agent out of date"
 * chip; on desktop/light a request goes through step-up and both the header
 * and the card follow it, then the card cancels it. Then a signed agent
 * ("Full agent", no upgrade), Linux (the command), and the main computer's
 * open request ("Upgrade requested — waiting for check-in").
 */
async function headerAgentUpgrade(page, f, vp, theme, label) {
  const upg = f.c.upg;
  const hdr = page.locator('[data-testid="device-actions"]');
  const btn = hdr.getByTestId('header-upgrade-full-agent');
  const loaded = () => page.waitForFunction(() => !!document.querySelector('[data-testid="header-upgrade-full-agent"]') && !/Loading…/.test(document.querySelector('[data-testid="agent-card"]')?.textContent ?? 'Loading…'), null, { timeout: 15_000 }).catch(() => {});
  const fits = async (what) => {
    if (vp !== 'phone') return;
    const boxes = await hdr.locator('button, [data-testid="header-full-agent"]').evaluateAll((els) => els.map((e) => { const r = e.getBoundingClientRect(); return { r: Math.round(r.right), t: (e.textContent ?? '').trim().slice(0, 30) }; }));
    check(boxes.length > 0 && boxes.every((b) => b.r <= 375), `${label}: ${what}: every header button wraps inside 375 px`, JSON.stringify(boxes));
    await noSideScroll(page, `${label} ${what}`);
  };

  signedRelease(false);
  await go(page, `/endpoints/${upg.id}`);
  await loaded();
  const tag = await btn.evaluate((e) => e.tagName).catch(() => null);
  const reason = hdr.getByTestId('header-upgrade-reason');
  const rt = await reason.innerText().catch(() => '');
  const tip = await btn.locator('xpath=..').getAttribute('title').catch(() => null);
  check(tag === 'BUTTON' && await btn.isDisabled() && await btn.getAttribute('data-state') === 'blocked' && /Upgrade to full agent/.test(await btn.innerText()),
    `${label}: with no signed release, the header's "Upgrade to full agent" is a real <button disabled>`, `${tag} ${await btn.getAttribute('data-state').catch(() => null)}`);
  check(await reason.isVisible() && /Upgrade to full agent unavailable: No signed release is published/.test(rt) && /What to do:/.test(rt)
      && await reason.locator('a[href="/endpoints/full-agent"]').count() === 1 && /No signed release is published/.test(tip ?? ''),
    `${label}: …with the reason beside it (and as its tooltip), what to do, and a link to Devices → Full agent`, `${rt.slice(0, 300)} | title=${tip}`);
  const upd = hdr.getByTestId('header-update-agent');
  check(await upd.isVisible() && await upd.innerText() === 'Update agent' && !(await upd.isDisabled()), `${label}: Update agent sits beside it, a separate button`);
  const card = page.locator('[data-testid="agent-card"]');
  const cardBtn = card.getByTestId('agent-migrate');
  check(await cardBtn.evaluate((e) => e.tagName).catch(() => null) === 'BUTTON' && await cardBtn.isDisabled() && /No signed release is published/.test(await card.getByTestId('agent-migration-blocked').innerText().catch(() => '')),
    `${label}: the Agent card shows the same disabled button and reason`);
  await themeCheck(page, theme, `${label} header agent buttons`);
  await fits('no signed release');
  await shot(page, `${label}-header-upgrade-disabled`);
  await cleanCheck(page, `${label} header upgrade (no release)`);

  if (!signedRelease(true)) {
    check(false, `${label}: the enabled state needs a signed release: set RELEASE_BIN to the rem0te-release tool (CI's e2e job builds it)`);
  } else {
    try {
      await go(page, `/endpoints/${upg.id}`);
      await page.waitForFunction(() => document.querySelector('[data-testid="header-upgrade-full-agent"]')?.getAttribute('data-state') === 'enabled', null, { timeout: 15_000 }).catch(() => {});
      check(await btn.getAttribute('data-state') === 'enabled' && !(await btn.isDisabled()) && !(await hdr.getByTestId('header-upgrade-reason').count()),
        `${label}: with a signed release published, the header's Upgrade to full agent is enabled, with no reason beside it`, String(await btn.getAttribute('data-state')));
      check(!(await card.getByTestId('agent-migrate').isDisabled()), `${label}: and so is the Agent card's`);
      const dlg = page.getByTestId('agent-migrate-dialog');
      const chip = page.getByTestId('attention-agent-outdated');
      check(await chip.isVisible(), `${label}: the old agent shows "Agent out of date"`);
      await chip.click();
      await dlg.waitFor({ timeout: 5_000 }).catch(() => {});
      check(await dlg.isVisible() && /Upgrade to full agent\?/.test(await dlg.innerText()) && /The full agent is the signed agent/.test(await dlg.innerText()), `${label}: the "Agent out of date" chip opens the Upgrade to full agent dialog`, await dlg.innerText().catch(() => ''));
      await dlg.getByRole('button', { name: 'Cancel' }).click();
      await dlg.waitFor({ state: 'hidden', timeout: 5_000 }).catch(() => {});
      await btn.click();
      await dlg.waitFor({ timeout: 5_000 }).catch(() => {});
      check(await dlg.isVisible() && await dlg.locator('#agent-migrate-reason').isVisible() && await dlg.getByRole('button', { name: 'Request upgrade' }).isDisabled(),
        `${label}: the header's button opens the same dialog, asking for a reason before it can be sent`);
      await fits('upgrade dialog');
      await shot(page, `${label}-header-upgrade-dialog`);
      if (vp === 'desktop' && theme === 'light') {
        const before = await prisma.agentMigration.count({ where: { endpointId: upg.id } });
        await dlg.locator('#agent-migrate-reason').fill(`${TAG} header upgrade`);
        await forgetStepUp(page);
        await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
        await dlg.getByRole('button', { name: 'Request upgrade' }).click();
        await confirmStepUp(page, label, 'Upgrade to full agent from the header');
        await page.waitForFunction(() => document.querySelector('[data-testid="header-upgrade-full-agent"]')?.getAttribute('data-state') === 'pending', null, { timeout: 15_000 }).catch(() => {});
        const rows = await prisma.agentMigration.findMany({ where: { endpointId: upg.id }, orderBy: { requestedAt: 'desc' } });
        const audit = rows[0] ? await prisma.activityLog.count({ where: { action: 'AGENT_MIGRATION_REQUESTED', resourceId: upg.id } }) : 0;
        check(rows.length === before + 1 && rows[0].reason === `${TAG} header upgrade` && rows[0].requestedById === f.admin.id && audit >= 1,
          `${label}: requesting it through step-up records one request with the reason, and its audit entry`, JSON.stringify({ rows: rows.length, before, audit }));
        check(await btn.isDisabled() && (await btn.innerText()).includes('Upgrade requested — waiting for check-in') && await hdr.getByTestId('header-upgrade-pending').isVisible(),
          `${label}: the header then says "Upgrade requested — waiting for check-in" instead of offering it again`, await btn.innerText().catch(() => ''));
        check(/header upgrade/.test(await card.getByTestId('agent-migration').innerText().catch(() => '')) && await card.getByTestId('agent-migrate').isDisabled(),
          `${label}: and the Agent card follows it without a reload (the same query)`);
        await card.getByTestId('agent-migrate-cancel').click();
        await page.waitForFunction(() => document.querySelector('[data-testid="header-upgrade-full-agent"]')?.getAttribute('data-state') === 'enabled', null, { timeout: 15_000 }).catch(() => {});
        const open = await prisma.agentMigration.count({ where: { endpointId: upg.id, completedAt: null, cancelledAt: null } });
        check(open === 0 && await btn.getAttribute('data-state') === 'enabled', `${label}: cancelling it on the card offers the header's button again`, `open ${open}`);
        await cleanCheck(page, `${label} header upgrade requested`, stepUp403);
      } else {
        await dlg.getByRole('button', { name: 'Cancel' }).click();
        await dlg.waitFor({ state: 'hidden', timeout: 5_000 }).catch(() => {});
        await cleanCheck(page, `${label} header upgrade (release published)`);
      }
    } finally { signedRelease(false); }
  }

  // A signed agent: no upgrade, no green "Full agent" chip (0.88: it read as a
  // health status; the attention strip names the agent), and Check for update
  // now in More rather than on the header row.
  await go(page, `/endpoints/${f.c.chat.id}`);
  await page.getByTestId('attention-agent').waitFor({ timeout: 15_000 }).catch(() => {});
  check(/Signed agent/.test(await page.getByTestId('attention-agent').innerText().catch(() => '')) && await hdr.getByTestId('header-full-agent').count() === 0
      && await hdr.getByTestId('header-upgrade-full-agent').count() === 0 && await hdr.getByTestId('header-update-agent').count() === 0,
    `${label}: a signed agent is named in the attention strip, with no "Full agent" chip, upgrade button or update button on the header row`);
  await hdr.getByTestId('action-more').click();
  const signedCheck = page.locator('[role="menu"] [data-testid="header-update-agent"]');
  await signedCheck.waitFor({ timeout: 5_000 }).catch(() => {});
  check(/Check for update now/.test(await signedCheck.innerText().catch(() => '')), `${label}: …and Check for update now is in More`, await signedCheck.innerText().catch(() => ''));
  await page.keyboard.press('Escape');
  await fits('signed agent');
  await cleanCheck(page, `${label} header signed agent`);
  // 0.70.1: the same signed computer, reporting the published build while its
  // recorded label is still 0.34.0 (releases that change nothing in the agent
  // publish the same binary): the Agent card shows the published release,
  // current, with the recorded label under it.
  if (SIGNED && signedRelease(true)) {
    const prev = await prisma.endpoint.findUnique({ where: { id: f.c.chat.id }, select: { agentSha256: true, agentVersion: true } });
    const prevSha = prev?.agentSha256 ?? null;
    const recorded = prev?.agentVersion ?? '0.34.0';
    try {
      await prisma.endpoint.update({ where: { id: f.c.chat.id }, data: { agentSha256: SIGNED.agentSha256 } });
      await go(page, `/endpoints/${f.c.chat.id}`);
      const ver = page.locator('[data-testid="agent-card"] [data-testid="agent-card-version"]');
      await page.waitForFunction((v) => (document.querySelector('[data-testid="agent-card-version"]')?.textContent ?? '').includes(v), SIGNED_AGENT_LABEL, { timeout: 15_000 }).catch(() => {});
      const vt = await ver.innerText().catch(() => '');
      const ct = await page.locator('[data-testid="agent-card"]').innerText().catch(() => '');
      check(vt.includes(SIGNED_AGENT_LABEL) && vt.includes(`installed as ${recorded}; the same agent`) && /Current/.test(ct),
        `${label}: a signed agent on the published build shows ${SIGNED_AGENT_LABEL} and Current, "installed as ${recorded}; the same agent"`, vt);
      if (vp === 'phone') await noSideScroll(page, `${label} Agent card version`);
      await cleanCheck(page, `${label} Agent card published build`);
    } finally {
      await prisma.endpoint.update({ where: { id: f.c.chat.id }, data: { agentSha256: prevSha } });
      signedRelease(false);
    }
  }
  // Linux: the command, no upgrade.
  await go(page, `/endpoints/${f.linux.id}`);
  await hdr.getByTestId('header-agent-command').waitFor({ timeout: 15_000 }).catch(() => {});
  check(await hdr.getByTestId('header-agent-command').isVisible() && await hdr.getByTestId('header-upgrade-full-agent').count() === 0 && /install/i.test(await hdr.getByTestId('header-agent-command-text').innerText().catch(() => '')),
    `${label}: Linux shows the command to re-run (with a copy button), and no upgrade button`, await hdr.getByTestId('header-agent-command-text').innerText().catch(() => ''));
  await fits('Linux agent');
  await cleanCheck(page, `${label} header Linux agent`);
  // The main computer's open request (seeded): shown, not offered again.
  await go(page, `/endpoints/${f.main.id}`);
  await loaded();
  check(await btn.isDisabled() && await btn.getAttribute('data-state') === 'pending' && /Upgrade requested — waiting for check-in/.test(await btn.innerText()),
    `${label}: with a request open, the header shows "Upgrade requested — waiting for check-in", disabled`);
  await fits('open request');
  await cleanCheck(page, `${label} header open request`);
}

/**
 * 0.102 (UX P0-5): with this suite's reference peer the console knows there
 * is one, and offers what needs it (F-4's positive half). Then the peer stalls
 * — it accepts every request and never answers — and a device's Overview and
 * History tab draw their own records as fast as with a healthy peer, while the
 * summary is still being asked about; the summary then says it could not
 * reach ClientSt0r, in its own section (P-3, S-3).
 */
async function integrationFaultIsolation(browser, f) {
  section('Integration status and a stalled peer (0.102)');
  const label = 'desktop/light peer';
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, extraHTTPHeaders: { 'x-forwarded-for': ip() } });
  await ctx.addInitScript(() => { try { localStorage.setItem('theme', 'light'); } catch { /* */ } });
  try {
    const page = await signIn(ctx, f.admin.email, label, 'light');
    const st = await page.evaluate(async () => (await fetch('/api/v1/integrations/status')).json());
    check(st?.data?.clientst0r?.configured === true && st.data.clientst0r.readable === true && JSON.stringify(Object.keys(st.data)) === '["clientst0r"]' && JSON.stringify(Object.keys(st.data.clientst0r)) === '["configured","readable"]',
      `${label}: the integration status says a ClientSt0r peer is configured, and names no peer`, JSON.stringify(st));
    await go(page, '/settings/monitoring');
    await page.getByRole('tab', { name: 'Notifications' }).click();
    await page.locator('[data-testid="notify-ticketing"]').waitFor({ timeout: 10_000 }).catch(() => {});
    check(await page.locator('[data-testid="notify-ticketing"]').isVisible() && await page.locator('[data-testid="notify-ticketing-why"]').count() === 0,
      `${label}: with a peer, a notification policy offers alerts to ClientSt0r, with no reason against it`);

    // 0.114 (UX P1-14): form templates fill in the form and send nothing.
    {
      const writes = [];
      const onReq = (r) => { if (r.method() !== 'GET' && /\/api\/v1\/monitoring/.test(r.url())) writes.push(`${r.method()} ${r.url()}`); };
      page.on('request', onReq);
      await page.locator('[data-testid="mon-policy-template-escalate"]').check();
      const pv = await page.locator('[data-testid="mon-policy-template-preview"]').innerText();
      await page.locator('[data-testid="mon-policy-template-apply"]').click();
      await page.locator('[data-testid="mon-policy-template-applied"]').waitFor({ timeout: 5_000 });
      const levels = await page.locator('[data-testid="mon-policy"] strong', { hasText: /^Level \d$/ }).count();
      check(/Destinations: not set by the template/.test(pv) && levels === 2,
        `${label}: a notification template previews, then fills in two levels with no destination`, `levels ${levels}; ${pv.slice(0, 200)}`);
      await page.getByRole('tab', { name: 'Maintenance windows' }).click();
      await page.locator('[data-testid="mon-window-template-patch-night"]').check();
      await page.locator('[data-testid="mon-window-template-apply"]').click();
      const box = page.locator('[data-testid="mon-window-new"]');
      const reason = await box.getByPlaceholder('Server room power work').inputValue();
      const keys = await box.getByPlaceholder('offline, disk-free').inputValue();
      check(/^Patch night/.test(reason) && keys === 'offline, agent-silent, reboot-pending',
        `${label}: a maintenance window template fills in the reason and the monitors held`, `reason "${reason}", keys "${keys}"`);
      await sleep(300);
      check(writes.length === 0, `${label}: filling in from a template saves nothing`, writes.join(' '));
      page.off('request', onReq);
    }

    // How long the device page takes to draw its own records: the header, then
    // the History tab's sessions. goto, not go(): go() waits for the network to
    // go quiet, which a stalled peer would hold up by design.
    const draw = async () => {
      const t0 = Date.now();
      await page.goto(`${WEB}/endpoints/${f.main.id}`, { waitUntil: 'domcontentloaded' });
      await page.locator('[data-testid="workspace-groups"]').waitFor({ timeout: 20_000 });
      const overview = Date.now() - t0;
      await openTab(page, 'history');
      await page.locator('#history-sessions').waitFor({ timeout: 20_000 });
      return { overview, history: Date.now() - t0 };
    };
    await draw();
    const healthy = await draw();
    peer.state.stall = true;
    let stalled;
    try {
      const asked = peer.state.held.length;
      stalled = await draw();
      for (let i = 0; i < 40 && peer.state.held.length <= asked; i++) await sleep(100);
      const pending = await page.locator('[data-testid="ai-summary-unavailable"]').innerText().catch(() => '');
      check(stalled.overview <= healthy.overview + 1500 && stalled.history <= healthy.history + 1500,
        `${label}: with the peer stalled, the device page and its History tab draw their own records as fast as with a healthy one (P-3)`, `healthy ${JSON.stringify(healthy)}, stalled ${JSON.stringify(stalled)}`);
      check(peer.state.held.length > asked && !/Could not read/.test(pending), `${label}: …while the summary is still waiting on the peer`, `held ${peer.state.held.length}, "${pending.slice(0, 80)}"`);
      await page.waitForFunction(() => /Could not read ClientSt0r/.test(document.querySelector('[data-testid="ai-summary-unavailable"]')?.textContent ?? ''), null, { timeout: 20_000 }).catch(() => {});
      const after = await page.locator('[data-testid="ai-summary-unavailable"]').innerText().catch(() => '');
      check(/Could not read ClientSt0r's capabilities \(CAPABILITIES_UNREACHABLE\)/.test(after) && await page.locator('#history-sessions').isVisible(),
        `${label}: the stalled peer times out inside the summary's own section, and the rest of the tab stays`, after.slice(0, 160));
    } finally { peer.release(); }
    await shot(page, 'peer-stalled-history');
  } finally { await ctx.close(); }
}

/**
 * 0.102 (UX P0-5, STANDALONE_REQUIREMENTS.md S-1, S-2): the API restarted
 * with no peers file, and every page a Platform Admin can reach walked, with
 * each tab of a tabbed page opened: no ClientSt0r control and no ClientSt0r
 * word, except where the console lists history or tells the product's story
 * (the changelog on About, every table's row count on System status, the
 * documentation) or inventories every feature with its state (Security
 * features, where an integration stays findable: STANDALONE_REQUIREMENTS.md). The restart is the suite's last use of the peer.
 */
async function standaloneWalk(browser, f, api) {
  section('Standalone: no ClientSt0r peer (0.102)');
  await new Promise((r) => { if (api.exitCode !== null) { r(); return; } api.once('exit', r); api.kill('SIGTERM'); });
  const solo = startApi({ standalone: true });
  await waitHttp(`${API_ORIGIN}/api/v1/health`, solo);
  check(true, 'API restarted with no INTEGRATION_PEERS_FILE');
  const label = 'desktop/light standalone';
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, extraHTTPHeaders: { 'x-forwarded-for': ip() } });
  await ctx.addInitScript(() => { try { localStorage.setItem('theme', 'light'); } catch { /* */ } });
  try {
    const page = await signIn(ctx, f.admin.email, label, 'light');
    const st = await page.evaluate(async () => (await fetch('/api/v1/integrations/status')).json());
    check(st?.data?.clientst0r?.configured === false, `${label}: the integration status says no ClientSt0r peer`, JSON.stringify(st));
    await openAllNavGroups(page.locator('nav[aria-label="Main"]').first());
    const hrefs = await page.locator('aside a[href^="/"]').evaluateAll((els) => els.map((e) => e.getAttribute('href')));
    const extra = ['/settings', '/settings/monitoring', '/settings/psa', '/settings/security/containment', '/settings/security/features', '/settings/email', '/settings/ai',
      '/settings/warranty', '/settings/backups', '/settings/client-updates', '/settings/integrations', '/admin/status', '/admin/security', '/admin/access', '/setup', '/about', '/audit', '/users',
      '/reports/patch-compliance', '/reports/agent-coverage', '/reports/warranty', '/automation/scripts', '/automation/software', '/automation/tasks', '/automation/schedules',
      '/patching', '/backups', '/mobile-devices', '/alerts/quality', '/support-requests', '/alerts', '/sessions', '/quick-connect',
      `/endpoints/${f.main.id}`, `/endpoints/${f.main.id}?tab=history`, `/endpoints/${f.main.id}?tab=actions`, `/businesses/${f.A.id}`];
    const pages = [...new Set([...hrefs, ...extra])].filter((h) => !/^\/(docs|help)(\/|$)/.test(h));
    const HISTORY = /^\/(about|admin\/status|settings\/security\/features)$/; // the changelog; every table's row count; the feature inventory
    const INVENTORY_TAB = /^\/admin\/security \[Security features\]$/;
    const found = [];
    for (const h of pages) {
      await go(page, h);
      const where = [h];
      const grab = async (w) => {
        const lines = (await page.locator('main').innerText().catch(() => '')).split('\n').filter((l) => /ClientSt0r/i.test(l));
        // 0.113: Settings → Integrations is where it is set up; S-1 allows that one quiet line there, and nothing more.
        if (h === '/settings/integrations') {
          const quiet = (await page.getByTestId('integrations-clientst0r-none').innerText().catch(() => '')).trim();
          check(!!quiet && lines.length === 1 && lines[0].trim() === quiet, `${label}: Settings → Integrations says, in one line, that no peer is configured`, lines.join(' | '));
          return;
        }
        for (const l of lines) if (!HISTORY.test(h) && !INVENTORY_TAB.test(w)) found.push(`${w}: ${l.trim().slice(0, 120)}`);
      };
      await grab(h);
      const tabs = await page.locator('main [role="tab"]').all();
      if (tabs.length && tabs.length < 12) for (const t of tabs) {
        const n = (await t.innerText().catch(() => '')).trim();
        await t.click().catch(() => {}); await settled(page);
        where.push(n); await grab(`${h} [${n}]`);
      }
      if (await page.locator('[data-testid="notify-ticketing"], [data-testid="ai-summary-generate"], option[value="clientst0r"]').count()) found.push(`${h}: a ClientSt0r control is drawn`);
    }
    check(pages.length >= 20, `${label}: walked ${pages.length} pages and their tabs`);
    check(found.length === 0, `${label}: with no peer, no page shows a ClientSt0r control or names ClientSt0r (S-1, S-2)`, found.slice(0, 12).join(' | '));
    await cleanCheck(page, `${label} walk`);
  } finally { await ctx.close(); }
}

/** History tab (0.34): the AI summary says ClientSt0r does not offer it yet, and Generate stays off. */
async function aiHistoryPanel(page, f, vp, label) {
  const caps = peer.state.capsRequests;
  await go(page, `/endpoints/${f.main.id}`);
  await openTab(page, 'history');
  const why = page.locator('[data-testid="ai-summary-unavailable"]');
  await page.waitForFunction(() => /Needs ClientSt0r/.test(document.querySelector('[data-testid="ai-summary-unavailable"]')?.textContent ?? ''), null, { timeout: 15_000 }).catch(() => {});
  const t = await why.innerText().catch(() => '');
  check(/Needs ClientSt0r support for device_timeline_v1/.test(t) && /capabilities do not list it yet/.test(t) && await page.locator('[data-testid="ai-summary-generate"]').isDisabled(),
    `${label}: the AI summary says "Needs ClientSt0r support for device_timeline_v1" and Generate is off`, t);
  check(peer.state.capsRequests > caps && peer.state.badSignatures === 0, `${label}: …because the peer's signed capabilities document was read and does not list it`, JSON.stringify(peer.state));
  if (vp === 'phone') await noSideScroll(page, `${label} History tab`);
  await shot(page, `${label}-history`);
  await cleanCheck(page, `${label} History AI summary`);
}

/** System status (0.34): the Data retention card, strictly — every table with a class and a window, and the sweep's state. */
async function retentionCard(page, label, vp) {
  await go(page, '/admin/status');
  const rows = page.locator('[data-testid^="retention-"]');
  await rows.first().waitFor({ timeout: 15_000 }).catch(() => {});
  const n = await rows.count();
  const text = await page.locator('main').innerText();
  const first = n ? await rows.first().innerText() : '';
  check(n >= 5 && /Data retention/.test(text) && /The retention sweep is off in this API process \(RETENTION_SWEEP=off\)/.test(text) && /(Evidence|History|Transient)/.test(first) && !/Could not load retention status/.test(text),
    `${label}: the Data retention card lists ${n} tables with their class, and says the sweep is off here`, first);
  // 0.139 (§131): the security history is listed at its fixed 400 days; 0.144 (§136) adds the three chained histories.
  const secRows = await Promise.all(['securityFindingEvents', 'securityScores', 'securityWebhookDeliveries', 'securityWebhookResends', 'securityKevExposure', 'securityBandChanges', 'securityPolicyDrift']
    .map(async (k) => { const row = page.locator(`[data-testid="retention-${k}"]`); return (await row.count()) ? row.innerText() : ''; }));
  check(secRows.every((t) => /400 d \(fixed\)/.test(t) && /Retention sweep/.test(t)) && /a fixed 400 days/.test(text),
    `${label}: the security history (findings, scores, delivery log, resends, KEV exposure, band changes, drift) is kept a fixed 400 days`, secRows.join(' | '));
  if (vp === 'phone') await noSideScroll(page, `${label} Data retention`);
  await cleanCheck(page, `${label} Data retention card`);
}

/**
 * 0.53: the patch policy editor's maintenance window, Weekly or Monthly. The
 * monthly form (an nth or last weekday plus an offset, or a day of the month)
 * shows the next three openings, which come from the API's window preview —
 * the signer's own functions — and must be the instants those functions give.
 * Nothing is proposed: the form is cancelled, so no step-up and no policy.
 */
async function patchWindowEditor(page, f, vp, label) {
  const pp = apiRequire(path.join(API_DIR, 'dist/actions/patch-policy.js'));
  await go(page, '/patching');
  await page.locator('main select').first().selectOption(f.A.id);
  await settled(page);
  await page.getByRole('button', { name: 'New policy' }).click();
  const editor = page.locator('[data-testid="pol-window"]');
  await editor.waitFor({ timeout: 20_000 });
  check(await page.locator('[data-testid="pol-weekly"]').isChecked(), `${label}: a new policy's window starts weekly`);
  await page.locator('[data-testid="pol-monthly"]').check();
  await page.locator('[data-testid="pol-week"]').selectOption('second');
  await page.locator('[data-testid="pol-weekday"]').selectOption('tue');
  await page.locator('[data-testid="pol-offset"]').fill('2');
  const tz = await page.locator('#pol-tz').inputValue();
  const t0 = new Date();
  // 0.188 (§178): a new policy expires after 90 days by default, so the preview is bounded by it.
  const want = pp.nextOccurrences(t0, { kind: 'monthly', week: 'second', weekday: 'tue', offsetDays: 2, start: '22:00', end: '04:00', timezone: tz }, 3, new Date(t0.getTime() + 90 * 86_400_000));
  await page.waitForFunction((n) => document.querySelectorAll('[data-testid="pol-occurrence"]').length === n && /2 days after the second Tuesday/.test(document.querySelector('[data-testid="pol-preview"]')?.textContent ?? ''), want.length, { timeout: 15_000 }).catch(() => {});
  const preview = await page.locator('[data-testid="pol-preview"]').innerText();
  const day = (d) => new Intl.DateTimeFormat('en-GB', { timeZone: tz, weekday: 'short', day: 'numeric', month: 'short' }).format(d);
  check(want.length >= 1 && /2 days after the second Tuesday of each month/.test(preview) && want.every((o) => preview.includes(day(o.start))),
    `${label}: "second Tuesday + 2" previews the openings the signer's function gives (${want.map((o) => day(o.start)).join('; ')}), in ${tz}`, preview);
  await page.locator('[data-testid="pol-monthly-day"]').check();
  await page.locator('[data-testid="pol-day"]').fill('31');
  check(await page.locator('[data-testid="pol-day"]').inputValue() === '28', `${label}: a day of the month past 28 is held at 28`, await page.locator('[data-testid="pol-day"]').inputValue());
  await page.waitForFunction(() => /the 28th of each month/.test(document.querySelector('[data-testid="pol-preview"]')?.textContent ?? ''), null, { timeout: 15_000 }).catch(() => {});
  check(/the 28th of each month/.test(await page.locator('[data-testid="pol-preview"]').innerText()), `${label}: the day-of-month form previews the 28th`, await page.locator('[data-testid="pol-preview"]').innerText());
  // 0.54: the restart window — a rule, its own window editor and preview, the RustDesk exception unticked, the signed-in note.
  check(!(await page.locator('[data-testid="pol-rw-window"]').isVisible().catch(() => false)), `${label}: a new policy has no restart window until one is chosen`);
  await page.locator('[data-testid="pol-restart-rule"]').selectOption('if_required');
  await page.locator('[data-testid="pol-rw-window"]').waitFor({ timeout: 10_000 }).catch(() => {});
  const rwText = await page.locator('[data-testid="pol-restart"]').innerText().catch(() => '');
  check(await page.locator('[data-testid="pol-rw-window"]').isVisible() && /Restart window/.test(rwText) && /asked for again 15 minutes later/.test(rwText),
    `${label}: "Restart if required, in a restart window" shows a restart window editor, and says a deferred restart is asked for again`, rwText.slice(0, 300));
  check(!(await page.locator('[data-testid="pol-ignore-remote-session"]').isChecked()) && /A signed-in user does not stop the restart/.test(rwText),
    `${label}: the policy's RustDesk exception starts unticked, beside the signed-in note`, rwText.slice(-300));
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="pol-rw-occurrence"]').length >= 1, null, { timeout: 15_000 }).catch(() => {});
  check(await page.locator('[data-testid="pol-rw-occurrence"]').count() >= 1, `${label}: the restart window previews its next openings`);
  if (vp === 'phone') await noSideScroll(page, `${label} patch policy window`);
  await shot(page, `${label}-patch-policy-monthly`);
  await page.getByRole('button', { name: 'Cancel' }).first().click();
  await cleanCheck(page, `${label} patch policy editor`);
}

/**
 * 0.57: Devices → Unassigned and Devices → Deploy agents, as a Platform Admin.
 * A pooled computer (no tenant, no business) is listed with how it arrived,
 * its source address and its hardware, but not who is signed in. Assigning it
 * to A asks to confirm it is you and moves it. A deployment key asks too, is
 * shown once, is stored only as its hash, and fills in the instructions in the
 * browser. Both businesses cascade at clean-up, keys with them.
 */
async function adoptionScreens(page, f, vp, label) {
  const name = `${TAG}-POOL-${label.replace(/[^a-z]/g, '-')}`;
  const ep = await prisma.endpoint.create({ data: {
    name, hostname: name, platform: 'Windows', status: 'PENDING_ENROLLMENT', arrivedVia: 'heartbeat', sourceIp: '198.51.100.23', lastSeenAt: new Date(), isOnline: true,
    inventory: { create: { manufacturer: 'Contoso Ltd', model: 'Field Laptop 7', domain: 'pool.example.com', loggedOnUser: 'POOL\\someone' } },
  } });
  try {
    await go(page, '/admin/unassigned');
    const row = page.locator('[data-testid="unassigned-table"] tr').filter({ hasText: name });
    await row.waitFor({ timeout: 15_000 }).catch(() => {});
    const text = await row.innerText().catch(() => '');
    check(/Agent check-in/.test(text) && text.includes('198.51.100.23') && /Contoso Ltd Field Laptop 7/.test(text), `${label}: Unassigned lists the pooled computer with how it arrived, its source address and hardware`, text);
    await row.getByRole('button', { name }).click();
    const all = await page.locator('main').innerText();
    check(/pool\.example\.com/.test(all) && !/someone/.test(all), `${label}: its details show the domain and never who is signed in`);
    if (vp === 'phone') await noSideScroll(page, `${label} Unassigned`);
    await shot(page, `${label}-unassigned`);
    await row.getByRole('checkbox').check();
    await page.locator('#adopt-business').selectOption(f.A.id);
    await forgetStepUp(page);
    await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
    await page.locator('[data-testid="adoption-bulk"]').getByRole('button', { name: 'Assign', exact: true }).click();
    await confirmStepUp(page, label, 'assigning a computer');
    let moved = null;
    for (let i = 0; i < 30 && !moved; i++) { await sleep(300); moved = (await prisma.endpoint.findUnique({ where: { id: ep.id } }))?.customerId === f.A.id ? true : null; }
    const audit = await prisma.activityLog.findFirst({ where: { action: 'ENDPOINT_ADOPTED', resourceId: ep.id } });
    check(!!moved && audit?.actorId === f.admin.id, `${label}: Assign moved it into A, audited with the approver`, JSON.stringify(audit?.metadata ?? null));
    await cleanCheck(page, `${label} Unassigned`, stepUp403);

    await go(page, '/admin/deploy');
    if (vp === 'phone') await noSideScroll(page, `${label} Deploy agents`);
    const keyName = `${TAG} key ${label}`;
    await page.locator('#key-business').selectOption(f.A.id);
    await page.getByPlaceholder('Acme GPO rollout, November').fill(keyName);
    await forgetStepUp(page);
    await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': ip() });
    await page.getByRole('button', { name: 'Create key' }).click();
    await confirmStepUp(page, label, 'creating a deployment key');
    const once = page.locator('[data-testid="deployment-key-once"]');
    await once.waitFor({ timeout: 15_000 }).catch(() => {});
    const shown = ((await once.locator('code').innerText().catch(() => '')) || '').trim();
    const row2 = await prisma.deploymentKey.findFirst({ where: { customerId: f.A.id, name: keyName } });
    check(/^[0-9a-f]{96}$/.test(shown) && row2?.keyHash === sha256(shown) && row2?.mode === 'review', `${label}: the key is shown once, stored only as its hash, review by default`, shown.slice(0, 12));
    const gpo = await page.locator('pre').first().innerText().catch(() => '');
    check(gpo.includes(`/api/v1/public/install/win/${shown}`) && /Rem0teHeartbeat/.test(gpo), `${label}: the Group Policy script has the key filled in by the browser`);
    // 0.65: the .msi tab — the plain package carries no key; the key goes in TOKEN.
    await page.getByRole('tab', { name: 'Windows Installer (.msi)' }).click();
    const msiCode = (await page.locator('[role="tabpanel"][data-state="active"] pre').allInnerTexts().catch(() => [])).join('\n');
    check(msiCode.includes(`msiexec /i rem0te.msi TOKEN=${shown} /qn`) && /\/api\/v1\/public\/install\/windows\.msi\n/.test(`${msiCode}\n`) && /has not yet been run on real Windows/.test(await page.locator('[role="tabpanel"][data-state="active"]').innerText().catch(() => '')),
      `${label}: the Windows Installer tab gives the key-free .msi URL and msiexec … TOKEN=<key> /qn, and says it has not run on real Windows`, msiCode.slice(0, 300));
    await page.getByRole('tab', { name: 'Group Policy' }).click();
    await shot(page, `${label}-deploy-agents`);
    await once.getByRole('button', { name: 'I have stored it' }).click();
    await page.getByPlaceholder(/Paste a deployment key/).fill('');
    check((await page.locator('pre').first().innerText()).includes('<DEPLOYMENT-KEY>'), `${label}: with no key entered the commands show the placeholder`);
    await cleanCheck(page, `${label} Deploy agents`, stepUp403);
  } finally {
    await prisma.endpointGroupMember.deleteMany({ where: { endpointId: ep.id } }).catch(() => {});
    await prisma.endpointInventory.deleteMany({ where: { endpointId: ep.id } }).catch(() => {});
    await prisma.endpoint.deleteMany({ where: { id: ep.id } }).catch(() => {});
  }
}

/**
 * 0.58: Automation → Schedules. This stack has no approval signer, so the
 * list must say so (with the reason), show its empty state and offer no
 * "New schedule". The editor still works out an hourly schedule's next runs
 * through the preview route — the signer's own functions — and refuses
 * nothing silently. Nothing is proposed.
 */
async function automationSchedules(page, f, vp, label) {
  await go(page, '/automation/schedules');
  const text = await page.locator('main').innerText();
  check(/Automation schedules need the approval signer/.test(await page.locator('[data-testid="schedule-not-ready"]').innerText().catch(() => ''))
      && await page.locator('[data-testid="schedules-empty"]').isVisible().catch(() => false)
      && !(await page.locator('[data-testid="schedule-new"]').isVisible().catch(() => false)),
    `${label}: Schedules without a signer: says why, shows the empty state, offers no New schedule`, text.slice(0, 400));
  if (vp === 'phone') await noSideScroll(page, `${label} schedules`);
  await cleanCheck(page, `${label} schedules list`);
  await go(page, '/automation/schedules/new');
  await page.locator('[data-testid="rec-hourly"]').check();
  await page.locator('[data-testid="hourly-every"]').selectOption('6');
  await page.waitForFunction(() => /Every 6 hours at :00/.test(document.querySelector('[data-testid="schedule-preview"]')?.textContent ?? ''), null, { timeout: 15_000 }).catch(() => {});
  const prev = await page.locator('[data-testid="schedule-preview"]').innerText().catch(() => '');
  check(/Every 6 hours at :00/.test(prev) && (prev.match(/–/g) ?? []).length >= 3, `${label}: the editor previews an hourly schedule's next runs from the server`, prev.slice(0, 300));
  // 0.188 (§178): the editor offers the expiry, 90 days by default, and "Never expires" as an exception that is never ticked by default.
  check(await page.locator('[data-testid="schedule-expiry-days"]').inputValue().catch(() => '') === '90'
      && !(await page.locator('[data-testid="schedule-never-expires"]').isChecked().catch(() => true))
      && /Never expires \(an exception\)/.test(await page.locator('[data-testid="schedule-expiry"]').innerText().catch(() => '')),
    `${label}: 0.188: the schedule editor expires after 90 days by default, and "Never expires" is offered unticked`);
  await page.locator('[data-testid="schedule-never-expires"]').check();
  check(await page.locator('[data-testid="schedule-expiry-days"]').isDisabled().catch(() => false) && /confirm it is you/.test(await page.locator('[data-testid="schedule-expiry"]').innerText().catch(() => '')),
    `${label}: 0.188: ticking it disables the days and says it asks to confirm it is you (policy.neverexpire asks by default)`);
  await cleanCheck(page, `${label} schedule editor (never expires ticked)`);
  await page.locator('[data-testid="schedule-never-expires"]').uncheck();
  check(await page.locator('[data-testid="schedule-create"]').isDisabled() && /Give it a name|Choose/.test(await page.locator('[data-testid="schedule-problem"]').innerText().catch(() => '')),
    `${label}: Propose stays disabled, and says what is missing`);
  // 0.95 (P1-9): the review above the button says what, where, when, offline, approval and how to stop it.
  const tz = (await page.locator('#hourly-tz').inputValue().catch(() => '')).trim();
  const review = await page.locator('[data-testid="schedule-review"]').innerText().catch(() => '');
  check(/Not chosen yet/.test(review) && /two approvers who are not you/.test(review) && (!tz || review.includes(tz)) && /Pause stops it at once/.test(review) && /Revoke stops it for good/.test(review)
      && page.url().endsWith('/automation/schedules/new'),
    `${label}: 0.95: the schedule review names the approval, the time zone and how to stop it, and proposes nothing`, review.slice(0, 400));
  if (vp === 'phone') await noSideScroll(page, `${label} schedule editor`);
  await shot(page, `${label}-automation-schedule-new`);
  await cleanCheck(page, `${label} schedule editor`);
}

/**
 * 0.62: the patching forms in both approval modes. This stack has no approval
 * signer, so the mode the console mirrors (GET /actions/catalog's `approval`)
 * is answered here, once 'signed' and once 'direct'. Signed mode keeps
 * 0.61's words: "Propose for approval" and a reason for the approvers. Direct
 * mode says "Create policy", asks for no reason and says it is active at
 * once. In both, "Test on one computer first" starts unticked and the
 * computers are ticked, not put in rings. Nothing is submitted.
 */
async function patchingApprovalModes(page, f, vp, label) {
  for (const mode of ['signed', 'direct']) {
    const fake = async (route) => {
      const res = await route.fetch();
      const body = await res.json().catch(() => ({}));
      await route.fulfill({ response: res, json: { ...body, data: { ...(body.data ?? {}), approval: mode } } });
    };
    await page.route('**/api/v1/actions/catalog**', fake);
    try {
      await go(page, '/patching');
      await page.locator('main select').first().selectOption(f.A.id);
      await settled(page);
      // A patch policy.
      await page.getByRole('button', { name: 'New policy' }).click();
      await page.locator('[data-testid="pol-submit"]').waitFor({ timeout: 20_000 });
      await page.waitForFunction((m) => (document.querySelector('[data-testid="pol-submit"]')?.textContent ?? '').includes(m === 'direct' ? 'Create policy' : 'Propose for approval'), mode, { timeout: 15_000 }).catch(() => {});
      const btn = (await page.locator('[data-testid="pol-submit"]').innerText()).trim();
      const reason = await page.locator('[data-testid="pol-reason"]').isVisible().catch(() => false);
      const note = await page.locator('[data-testid="pol-direct-note"]').isVisible().catch(() => false);
      const testFirst = page.locator('[data-testid="pol-test-first"]');
      check(await testFirst.isVisible() && !(await testFirst.isChecked()), `${label} (${mode}): a new patch policy installs all at once — "Test on one computer first" starts unticked`);
      if (mode === 'direct') {
        check(btn === 'Create policy' && !reason && note && !/Propose for approval|approvers/i.test(await page.locator('[data-testid="pol-direct-note"]').innerText()),
          `${label} (direct): the policy form says "Create policy", asks for no approvers' reason, and says it is active at once`, `button "${btn}", reason shown ${reason}, note ${note}`);
      } else {
        check(btn === 'Propose for approval' && reason && !note, `${label} (signed): the policy form keeps "Propose for approval" and the approvers' reason`, `button "${btn}", reason shown ${reason}, note ${note}`);
      }
      if (mode === 'signed') {
        // 0.94 (UX P1-8): a template previews, fills in only its settings, and creates nothing.
        const posts = [];
        const onReq = (r) => { if (r.method() !== 'GET' && /\/api\/v1\/patching/.test(r.url())) posts.push(r.url()); };
        page.on('request', onReq);
        await page.locator('[data-testid="pol-template-servers"]').check();
        const pv = await page.locator('[data-testid="pol-template-preview"]').innerText();
        check(/Restarts: not set by the template/.test(pv) && /Devices: not set by the template/.test(pv) && /Security Updates/.test(pv) && !(await testFirst.isChecked()),
          `${label}: choosing the Servers template only previews it (restarts and devices not set; the form unchanged)`, pv.slice(0, 300));
        await page.locator('[data-testid="pol-template-apply"]').click();
        await page.locator('[data-testid="pol-template-applied"]').waitFor({ timeout: 5_000 });
        const reboot = await page.locator('[data-testid="reboot-choice"] select').inputValue();
        const rule = await page.locator('[data-testid="pol-restart-rule"]').inputValue();
        const pickedAny = await page.locator('[data-testid^="pol-pick-"]:checked').count();
        check(await testFirst.isChecked() && reboot === 'never' && rule === 'none' && pickedAny === 0 && posts.length === 0 && await page.locator('[data-testid="pol-submit"]').isVisible(),
          `${label}: filling in from a template sets its staging, keeps restarts off and no device ticked, and sends nothing`, `testFirst ${await testFirst.isChecked()}, reboot ${reboot}, rule ${rule}, picked ${pickedAny}, writes ${posts.join(' ')}`);
        page.off('request', onReq);
      }
      await testFirst.check();
      const staged = await page.locator('[data-testid="pol-staging"]').innerText();
      check(/One device installs first/.test(staged) && /Soak between rings/.test(await page.locator('main').innerText()),
        `${label} (${mode}): ticking "Test on one computer first" brings back the canary, the rings and the soak`, staged.slice(0, 200));
      if (vp === 'phone') await noSideScroll(page, `${label} patch policy (${mode})`);
      await shot(page, `${label}-patch-policy-${mode}`);
      await page.getByRole('button', { name: 'Cancel' }).first().click();
      // A company-wide policy, where this business has none yet.
      const cw = page.getByRole('button', { name: 'Company-wide policy' });
      if (await cw.isVisible().catch(() => false)) {
        await cw.click();
        await page.locator('[data-testid="ser-submit"]').waitFor({ timeout: 20_000 });
        await page.waitForFunction((m) => (document.querySelector('[data-testid="ser-submit"]')?.textContent ?? '').includes(m === 'direct' ? 'Create policy' : 'Create'), mode, { timeout: 15_000 }).catch(() => {});
        const sbtn = (await page.locator('[data-testid="ser-submit"]').innerText()).trim();
        const sreason = await page.locator('[data-testid="ser-reason"]').isVisible().catch(() => false);
        check(!(await page.locator('[data-testid="ser-test-first"]').isChecked()) && (mode === 'direct' ? sbtn === 'Create policy' && !sreason : sbtn === 'Create' && sreason),
          `${label} (${mode}): the company-wide form starts all at once, and ${mode === 'direct' ? 'says "Create policy" with no reason' : 'keeps "Create" and the approvers\' reason'}`, `button "${sbtn}", reason shown ${sreason}`);
        await page.getByRole('button', { name: 'Cancel' }).first().click();
      }
      // A one-off deployment.
      await page.getByRole('button', { name: 'New deployment' }).click();
      await page.locator('[data-testid="dep-create"]').waitFor({ timeout: 20_000 });
      check(!(await page.locator('[data-testid="dep-test-first"]').isChecked()), `${label} (${mode}): a new deployment installs all at once — "Test on one computer first" starts unticked`);
      await page.getByRole('button', { name: 'Cancel' }).first().click();
      await cleanCheck(page, `${label} patching forms (${mode})`);
    } finally {
      await page.unroute('**/api/v1/actions/catalog**', fake);
    }
  }
}

// 0.94 (UX P1-8): the Patches tab names the eleven stages from evidence only, and explains who owns updates.
async function patchLifecycleUi(page, f, vp, label) {
  const ep = f.tools.signed;
  const fake = async (route) => {
    const res = await route.fetch();
    const body = await res.json().catch(() => ({}));
    const d = body.data ?? {};
    const scannedAt = new Date(Date.now() - 3600_000).toISOString();
    await route.fulfill({ response: res, json: { ...body, data: {
      ...d, supported: true, scannedAt, scanRequestedAt: null, scanPending: false, error: null, autoUpdate: 'enabled',
      managers: [{ id: 'wsus', label: 'WSUS' }], reboot: { pending: false, sources: [] }, history: [], afterInstall: null,
      updates: [{ updateId: 'u-1', revision: 1, kb: 'KB5000001', title: 'Security update', className: 'Security Updates', severity: 'Critical', downloaded: true, rebootBehavior: 0, sizeBytes: 1 << 24, installable: false, notInstallableBecause: 'managed by WSUS' }],
      install: { possible: false, reason: 'Updates on this device are managed by WSUS.', fix: null, installable: 0 },
    } } });
  };
  await page.route(`**/api/v1/endpoints/${ep.id}/patches`, fake);
  try {
    await go(page, `/endpoints/${ep.id}?tab=patches`);
    const card = page.locator('[data-testid="patch-lifecycle"]');
    await card.waitFor({ timeout: 20_000 });
    const st = async (id) => page.locator(`[data-testid="lifecycle-${id}"]`).getAttribute('data-status');
    const rows = await page.locator('[data-testid^="lifecycle-"][data-status]').count();
    const got = { scan: await st('scan_completed'), dl: await st('downloaded'), appr: await st('approved'), ver: await st('verified'), unk: await st('unknown'), rc: await st('restart_completed') };
    check(rows === 11 && got.scan === 'done' && got.dl === 'done' && got.appr === 'not_seen' && got.ver === 'not_seen' && got.unk === 'not_seen' && got.rc === 'not_seen',
      `${label}: the update lifecycle shows eleven stages, done only where the scan says so`, `${rows} rows ${JSON.stringify(got)}`);
    await page.locator('[data-testid="lifecycle-downloaded"] button').click();
    const means = await page.locator('[data-testid="lifecycle-downloaded-means"]').innerText();
    check(/does not see downloads/.test(means), `${label}: "What is this?" says what Rem0te cannot see`, means);
    const own = page.locator('[data-testid="update-ownership"]');
    const ot = await own.innerText();
    check(await own.getAttribute('data-state') === 'external' && /Managed by WSUS/.test(ot) && /never installs updates here/.test(ot) && /WSUS server/.test(ot),
      `${label}: WSUS ownership is explained in plain English, and Rem0te says it never installs there`, ot.slice(0, 300));
    if (vp === 'phone') await noSideScroll(page, `${label} patch lifecycle`);
    await shot(page, `${label}-patch-lifecycle`);
    await cleanCheck(page, `${label} patch lifecycle`);
  } finally {
    await page.unroute(`**/api/v1/endpoints/${ep.id}/patches`, fake);
  }
}

/**
 * 0.95 (P1-9, directive §15): search and filters on the script library,
 * the software catalog and the schedules, a script version's steps and how
 * it runs, a catalog entry's details, and a device's software result
 * explained. Display only: no request is made by any of it.
 */
async function automationGuideUi(page, f, vp, label) {
  const writes = [];
  const onReq = (r) => { if (r.method() !== 'GET' && /\/api\/v1\/(scripts|software|automation)/.test(r.url())) writes.push(`${r.method()} ${r.url()}`); };
  page.on('request', onReq);

  await go(page, '/automation/scripts');
  await page.locator('[data-testid="script-search"]').waitFor({ timeout: 15_000 }).catch(() => {});
  const total = await page.locator('[data-script-row]').count();
  // 0.111: the master catalog and the starter set, marked. 0.197: approved automatically when saved, and anyone may flag.
  const catalogNote = await page.locator('[data-testid="script-catalog-note"]').innerText().catch(() => '');
  check(/master catalog/.test(catalogNote) && /approved automatically/.test(catalogNote) && /flag/.test(catalogNote) && await page.locator('[data-testid="script-starter"]').count() >= 1,
    `${label}: the library names the master catalog, says scripts are approved automatically and can be flagged, and marks the starter set`, catalogNote.slice(0, 200));
  await page.locator('[data-testid="script-search"]').fill(`${TAG} Clock`);
  const narrowed = await page.locator('[data-script-row]').allInnerTexts();
  check(total >= 1 && narrowed.length >= 1 && narrowed.length <= total && narrowed.every((t) => t.includes('Clock')),
    `${label}: searching the script library narrows it to the matches`, `${total} → ${narrowed.length}`);
  await page.locator('[data-testid="script-search"]').fill('zz-no-such-script-zz');
  check(await page.locator('[data-testid="script-no-match"]').isVisible().catch(() => false) && await page.locator('[data-script-row]').count() === 0,
    `${label}: a search with no match says so`);
  await page.locator('[data-testid="script-search"]').fill('');
  await page.locator('[data-testid="script-state"]').selectOption('approved');
  const appr = await page.locator('[data-script-row]').allInnerTexts();
  check(appr.length >= 1 && appr.every((t) => /approved: version/.test(t)), `${label}: the approved filter keeps only scripts with an approved version`, appr.length);
  if (vp === 'phone') await noSideScroll(page, `${label} script search`);

  await go(page, `/automation/scripts/${f.c.listed.script.id}`);
  const steps = page.locator('[data-testid="script-steps"]');
  await steps.waitFor({ timeout: 15_000 }).catch(() => {});
  check(await steps.getAttribute('data-reached').catch(() => '') === 'reviewed'
      && await page.locator('[data-testid="script-step-allowlisted"]').getAttribute('data-done').catch(() => '') === '0',
    `${label}: an approved version is Reviewed, and the allowlist is left to the Run panel`);
  await page.locator('[data-testid="script-run-facts"] summary').click().catch(() => {});
  const rf = await page.locator('[data-testid="script-run-facts-list"]').innerText().catch(() => '');
  check(/SYSTEM/.test(rf) && /64 KB/.test(rf) && /process tree/.test(rf), `${label}: How it runs names the identity, the output cap and the timeout`, rf.slice(0, 200));

  await go(page, '/automation/software');
  await page.locator('[data-testid="catalog-search"]').waitFor({ timeout: 15_000 }).catch(() => {});
  const all = await page.locator('[data-software-row]').count();
  await page.locator('[data-testid="catalog-search"]').fill(`${TAG} Tool`);
  const hits = await page.locator('[data-software-row]').allInnerTexts();
  check(all >= 1 && hits.length >= 1 && hits.every((t) => t.includes(`${TAG} Tool`)), `${label}: searching the catalog narrows it to the matches`, `${all} → ${hits.length}`);
  await page.locator('[data-software-row] button[data-testid^="catalog-facts-toggle-"]').first().click().catch(() => {});
  const facts = await page.locator('[data-testid^="catalog-facts-"]:not([data-testid^="catalog-facts-toggle-"])').first().innerText().catch(() => '');
  check(/App Installer/.test(facts) && /pinned/.test(facts) && /approves nothing/.test(facts), `${label}: a catalog entry's details name the prerequisites, the pinned version and the approval`, facts.slice(0, 300));
  await page.locator('[data-testid="catalog-hash"]').selectOption('winget_pkgs');
  check(await page.locator('[data-testid="catalog-no-match"]').isVisible().catch(() => false), `${label}: a pasted-hash entry is filtered out by "hash from winget-pkgs"`);
  if (vp === 'phone') await noSideScroll(page, `${label} catalog search`);

  // A software bundle (0.115) only ticks rows: two of the meetings bundle's three packages are in this
  // scratch index, so two are ticked, the third is named as missing, and nothing is written.
  const bundleRows = [{ packageId: 'Zoom.Zoom', name: 'Zoom Workplace', publisher: 'zoom', moniker: 'zoom', latestVersion: '6.4.1.1234' },
    { packageId: 'Microsoft.Teams', name: 'Microsoft Teams', publisher: 'microsoftcorporation', moniker: 'teams', latestVersion: '25060.205.3499.6849' }];
  const had = new Set((await prisma.wingetPackage.findMany({ where: { packageId: { in: bundleRows.map((r) => r.packageId) } }, select: { packageId: true } })).map((r) => r.packageId));
  const seeded = bundleRows.filter((r) => !had.has(r.packageId));
  await prisma.wingetPackage.createMany({ data: seeded });
  try {
    await go(page, '/automation/software');
    const tpl = page.locator('[data-testid="software-bundle-template"]');
    await tpl.waitFor({ timeout: 15_000 }).catch(() => {});
    const writes = [];
    const onWrite = (r) => { if (r.method() !== 'GET' && /\/api\/v1\/software/.test(r.url())) writes.push(`${r.method()} ${new URL(r.url()).pathname}`); };
    page.on('request', onWrite);
    await page.locator('[data-testid="software-bundle-template-meetings"]').check().catch(() => {});
    const pv = await page.locator('[data-testid="software-bundle-template-preview"]').innerText().catch(() => '');
    check(/Zoom\.Zoom/.test(pv) && /winget-pkgs/.test(pv) && /never picks/.test(pv), `${label}: a software bundle's preview names its packages and leaves the catalog and hashes alone`, pv.slice(0, 300));
    await page.locator('[data-testid="software-bundle-template-apply"]').click().catch(() => {});
    const st = page.locator('[data-testid="software-bundle-status"]');
    await page.waitForFunction(() => /ticked/.test(document.querySelector('[data-testid="software-bundle-status"]')?.textContent ?? ''), null, { timeout: 15_000 }).catch(() => {});
    const said = await st.innerText().catch(() => '');
    check(/^2 ticked/.test(said) && /Not in this server's copy of the winget index: SlackTechnologies\.Slack/.test(said), `${label}: applying a bundle ticks what the index has and names what it lacks`, said);
    const addBtn = await page.locator('[data-testid="winget-add-selected"]').innerText().catch(() => '');
    check(/Add 2 selected/.test(addBtn), `${label}: the ticked packages wait on the browser's own Add button`, addBtn);
    page.off('request', onWrite);
    check(writes.length === 0, `${label}: applying a bundle writes nothing`, writes.join(', '));
    if (vp === 'phone') await noSideScroll(page, `${label} software bundle`);
  } finally {
    if (seeded.length) await prisma.wingetPackage.deleteMany({ where: { packageId: { in: seeded.map((r) => r.packageId) } } });
  }

  // A deployment whose device refused the installer: the result is explained from the agent's reason.
  const depId = 'ui-e2e-explained';
  const fake = async (route) => route.fulfill({ json: { success: true, data: {
    id: depId, name: `${TAG} Explained`, operation: 'install', businessId: f.A.id, status: 'ACTIVE', pausedReason: null, single: false,
    soakHours: 0, failureThreshold: 0, windowHours: 4, createdAt: new Date().toISOString(),
    params: { packageId: 'UiE2e.Tool', version: '1.2.3', installerSha256: 'a'.repeat(64), scope: 'machine', detection: { kind: 'display_name', name: 'UI Tool', match: 'prefix', compare: 'gte', version: '1.2.3' } },
    display: { name: 'UI Tool' }, entryId: null, entryRevision: 1, entryState: 'deleted',
    next: { ring: null, canRequest: false, why: 'The canary has not passed.' },
    rings: [{ ring: 0, canary: true, gate: { ok: false, reason: 'canary_failed', detail: 'The canary failed.' },
      job: null, computers: [{ endpointId: f.main.id, hostname: 'UI-HASH', inPlan: true, status: 'REFUSED_BY_ENDPOINT', statusReason: 'hash_mismatch', outcome: 'refused', detail: 'the downloaded installer’s SHA-256 is not the one the plan pins', observed: null, reconciled: null }] }],
  } } });
  await page.route(`**/api/v1/software/deployments/${depId}`, fake);
  await go(page, `/automation/software/deployments/${depId}`);
  const note = page.locator('[data-testid="software-failure"]');
  await note.waitFor({ timeout: 15_000 }).catch(() => {});
  const nt = await note.innerText().catch(() => '');
  check(await note.getAttribute('data-reason').catch(() => '') === 'hash_mismatch' && /hash did not match/.test(nt) && /Nothing was installed/.test(nt) && /What to do/.test(nt),
    `${label}: a device's refused install is explained from its reason, with what to do`, nt.slice(0, 300));
  await page.unroute(`**/api/v1/software/deployments/${depId}`, fake);
  if (vp === 'phone') await noSideScroll(page, `${label} deployment explained`);

  await go(page, '/automation/schedules');
  page.off('request', onReq);
  check(writes.length === 0, `${label}: searching, filtering and the details make no write`, writes.join(', '));
  await cleanCheck(page, `${label} automation guide`);
}

// Guided setup (0.96, UX P1-10a): a resumable wizard whose states come from
// the server. It changes nothing but which optional steps are skipped; a
// required step has no skip; a skip survives a reload; what Rem0te cannot
// check (RustDesk from outside, backups of this server) is never Done.
// 0.99 (UX P0-2): the design system's showcase. Every variable resolves to a
// colour, every text pair it measures is AA, the theme switch is the
// console's own and makes no request, and the page makes none of its own.
async function designShowcaseUi(page, f, vp, label) {
  const before = await page.evaluate(() => { try { return localStorage.getItem('theme'); } catch { return null; } });
  await go(page, '/admin/ux');
  const root = page.locator('[data-testid="ux-showcase"]');
  await root.waitFor({ timeout: 15_000 }).catch(() => {});
  check(await root.isVisible().catch(() => false), `${label}: the design system's showcase opens for a Platform Admin`);
  await page.waitForFunction(() => [...document.querySelectorAll('[data-testid^="ux-swatch-"] code')].every((c) => /^#[0-9A-F]{6}$|^--/.test(c.textContent ?? '')), null, { timeout: 5_000 }).catch(() => {});
  const swatches = await page.locator('[data-testid^="ux-swatch-"]').evaluateAll((els) => els.map((e) => e.innerText));
  check(swatches.length >= 14 && swatches.every((t) => /#[0-9A-F]{6}/.test(t)), `${label}: every swatch shows the colour this theme renders`, swatches.filter((t) => !/#[0-9A-F]{6}/.test(t)).join(' | '));
  check(!swatches.some((t) => /fails/.test(t)), `${label}: no text pair the showcase measures fails AA`, swatches.filter((t) => /fails/.test(t)).join(' | '));
  check(await page.locator('[data-testid="ux-statuses"] li[data-testid^="ux-status-"]').count() === 6, `${label}: all six statuses, each with a word`);
  const reqs = [];
  const onReq = (r) => { if (/\/api\/v1\//.test(r.url()) && !/\/navigation(?:\/|$)/.test(new URL(r.url()).pathname)) reqs.push(`${r.method()} ${new URL(r.url()).pathname}`); };
  page.on('request', onReq);
  const other = before === 'dark' ? 'light' : 'dark';
  await page.locator(`[data-testid="ux-theme-${other}"]`).click();
  await page.waitForFunction((d) => document.documentElement.classList.contains('dark') === d, other === 'dark', { timeout: 5_000 }).catch(() => {});
  check(await page.evaluate(() => document.documentElement.classList.contains('dark')) === (other === 'dark'), `${label}: the theme switch is the console's own (html.dark follows it)`);
  await page.locator('[data-testid="ux-density-compact"]').click();
  check(await root.getAttribute('data-density') === 'compact', `${label}: density previews on the page`);
  await page.waitForTimeout(300);
  page.off('request', onReq);
  check(reqs.length === 0, `${label}: switching theme and density asks the server nothing`, reqs.join(', '));
  // 0.100 (P0-3): useConfirm, the one confirmation dialog that replaced window.confirm.
  const dlg = page.getByRole('dialog').filter({ hasText: 'Revoke the sample key?' });
  await page.locator('[data-testid="ux-ask"]').click();
  await dlg.waitFor({ timeout: 5_000 }).catch(() => {});
  check(await dlg.isVisible().catch(() => false), `${label}: useConfirm opens a dialog with the question as its title`);
  await page.keyboard.press('Escape');
  await page.getByText('Cancelled', { exact: true }).first().waitFor({ timeout: 5_000 }).catch(() => {});
  check(await page.getByText('Cancelled', { exact: true }).first().isVisible().catch(() => false), `${label}: Escape answers no`);
  await page.locator('[data-testid="ux-ask"]').click();
  await dlg.getByRole('button', { name: 'Revoke' }).click({ timeout: 5_000 }).catch(() => {});
  await page.getByText('Confirmed', { exact: true }).first().waitFor({ timeout: 5_000 }).catch(() => {});
  check(await page.getByText('Confirmed', { exact: true }).first().isVisible().catch(() => false), `${label}: the confirm button answers yes`);
  // Asked from a menu item: the page must stay usable afterwards (Radix's pointer-events trap).
  await page.getByRole('button', { name: 'A menu' }).click();
  await page.locator('[data-testid="ux-menu-confirm"]').click();
  const mdlg = page.getByRole('dialog').filter({ hasText: 'Remove the sample?' });
  await mdlg.waitFor({ timeout: 5_000 }).catch(() => {});
  check(await mdlg.isVisible().catch(() => false), `${label}: a confirmation asked from a menu item opens`);
  await mdlg.getByRole('button', { name: 'Cancel' }).click({ timeout: 5_000 }).catch(() => {});
  await mdlg.waitFor({ state: 'hidden', timeout: 5_000 }).catch(() => {});
  await page.waitForTimeout(300);
  check(await page.evaluate(() => getComputedStyle(document.body).pointerEvents) !== 'none', `${label}: after it closes the page still takes clicks`);
  check(await page.locator('[data-testid="ux-status-badges"] [data-tone]').count() === 7, `${label}: the showcase draws StatusBadge in all seven tones`);
  // Put the context's theme back for the checks that follow.
  await page.locator(`[data-testid="ux-theme-${before === 'dark' ? 'dark' : 'light'}"]`).click();
  await cleanCheck(page, `${label} design system`);
}

/**
 * 0.104 (UX P1-11): the customer onboarding checklist. Every state is the
 * server's and reads as a word; an optional step to do can be skipped and
 * brought back, and that is the only write; ?tab= opens the tab a step links
 * to; the customers list shows each customer's progress.
 */
async function onboardingUi(page, f, vp, label) {
  // A customer of its own with nothing set up, so the optional steps are to do.
  const fresh = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `${TAG} Onboarding ${vp}` } });
  created.businesses.push(fresh.id);
  const writes = [];
  // Opening a customer records it in "recently opened" (0.87); that is the
  // navigation's write, not the checklist's.
  const onReq = (r) => { if (r.method() !== 'GET' && /\/api\/v1\//.test(r.url()) && !isPresenceBeat(r) && !/\/api\/v1\/me\/navigation\/recent$/.test(new URL(r.url()).pathname)) writes.push(`${r.method()} ${new URL(r.url()).pathname}`); };
  page.on('request', onReq);
  const card = page.locator('[data-testid="onboarding-card"]');
  await go(page, `/businesses/${fresh.id}`);
  await card.waitFor({ timeout: 20_000 }).catch(() => {});
  check(await card.isVisible().catch(() => false), `${label}: the customer's Overview opens with its onboarding checklist`);
  const rows = await page.locator('[data-testid^="onboarding-step-"]').evaluateAll((els) => els.map((e) => [e.getAttribute('data-testid'), e.getAttribute('data-state'), e.querySelector('[data-tone]')?.textContent ?? '']));
  const WORD = { done: 'Done', todo: 'To do', waiting: 'Waiting', skipped: 'Skipped', unknown: 'Not visible to you' };
  // 0.174 (onb.first-customer): nine steps, through the signed agent, the first alert and a pilot patch policy.
  check(rows.length === 9 && rows[0][0] === 'onboarding-step-customer' && rows[0][1] === 'done' && rows[8][0] === 'onboarding-step-pilot_patch', `${label}: nine steps, the customer done, the pilot patch policy last`, JSON.stringify(rows));
  check(rows.every(([, st, word]) => WORD[st] === word), `${label}: every step's state reads as its word`, JSON.stringify(rows.map((r) => r.slice(1))));
  const optional = rows.find(([id, st]) => /-(site|groups)$/.test(id) && st === 'todo');
  check(!!optional, `${label}: a customer with nothing set up has its optional steps to do`, JSON.stringify(rows.map((r) => r.slice(0, 2))));
  if (optional) {
    const id = optional[0].replace('onboarding-step-', '');
    const stateOf = () => page.locator(`[data-testid="onboarding-step-${id}"]`).getAttribute('data-state').catch(() => '');
    await page.locator(`[data-testid="onboarding-skip-${id}"]`).click().catch(() => {});
    await page.waitForFunction((x) => document.querySelector(`[data-testid="onboarding-step-${x}"]`)?.getAttribute('data-state') === 'skipped', id, { timeout: 10_000 }).catch(() => {});
    check(await stateOf() === 'skipped', `${label}: an optional step to do can be skipped`, await stateOf());
    await page.locator(`[data-testid="onboarding-resume-${id}"]`).click().catch(() => {});
    await page.waitForFunction((x) => document.querySelector(`[data-testid="onboarding-step-${x}"]`)?.getAttribute('data-state') === 'todo', id, { timeout: 10_000 }).catch(() => {});
    check(await stateOf() === 'todo', `${label}: and brought back`, await stateOf());
  }
  check(await page.locator('[data-testid="onboarding-skip-way_in"], [data-testid="onboarding-skip-first_device"], [data-testid="onboarding-skip-signed_agent"], [data-testid="onboarding-skip-first_alert"]').count() === 0, `${label}: a required step offers no Skip`);
  if (vp === 'phone') await noSideScroll(page, `${label} onboarding checklist`);
  page.off('request', onReq);
  check(writes.every((w) => /^PUT \/api\/v1\/onboarding\/[^/]+\/steps\/(site|groups)\/skipped$/.test(w)) && writes.length === (optional ? 2 : 0),
    `${label}: the checklist's only writes are its own skip and resume`, writes.join(', '));

  await go(page, `/businesses/${fresh.id}?tab=sites`);
  const sitesTab = page.getByRole('tab', { name: /^Sites/ });
  await sitesTab.waitFor({ timeout: 15_000 }).catch(() => {});
  check(await sitesTab.getAttribute('aria-selected').catch(() => '') === 'true', `${label}: ?tab=sites opens the Sites tab (where the site step links)`);
  await go(page, `/businesses/${fresh.id}?tab=nonsense`);
  const overviewTab = page.getByRole('tab', { name: 'Overview' });
  await overviewTab.waitFor({ timeout: 15_000 }).catch(() => {});
  check(await overviewTab.getAttribute('aria-selected').catch(() => '') === 'true', `${label}: an unknown tab falls back to Overview`);

  await go(page, '/businesses');
  const cell = page.locator(`[data-testid="onboarding-summary-${fresh.id}"]`);
  await cell.waitFor({ timeout: 15_000 }).catch(() => {});
  check(/^(Complete|\d of \d done)$/.test((await cell.innerText().catch(() => '')).trim()), `${label}: the customers list shows its onboarding progress`, await cell.innerText().catch(() => ''));
}

/**
 * 0.105 (UX P1-13): the security centre. Both sides are drawn, every section
 * settles on a state with a word (never left Checking), the device side never
 * reads as the portal's, and the page makes no write.
 */
async function securityCentreUi(page, vp, label) {
  const writes = [];
  const onReq = (r) => { if (r.method() !== 'GET' && /\/api\/v1\//.test(r.url()) && !isPresenceBeat(r) && !/\/api\/v1\/me\/navigation\/recent$/.test(new URL(r.url()).pathname)) writes.push(`${r.method()} ${new URL(r.url()).pathname}`); };
  page.on('request', onReq);
  await go(page, '/security');
  await page.locator('[data-testid="security-side-portal"]').waitFor({ timeout: 20_000 }).catch(() => {});
  await page.waitForFunction(() => !document.querySelector('[data-testid^="security-section-"][data-state="checking"]'), null, { timeout: 30_000 }).catch(() => {});
  const rows = await page.locator('[data-testid^="security-section-"]').evaluateAll((els) => els.map((e) => [e.getAttribute('data-testid').replace('security-section-', ''), e.getAttribute('data-state'), e.getAttribute('data-enforced-by'), e.querySelector('[data-tone]')?.textContent ?? '']));
  const WORD = { ok: 'OK', attention: 'Needs attention', critical: 'Failing', info: 'For information', unknown: 'Unknown' };
  check(rows.length === 9, `${label}: the security centre draws nine sections`, JSON.stringify(rows.map((r) => r[0])));
  check(rows.every(([, st, , word]) => WORD[st] === word), `${label}: every section settles on a state with its word`, JSON.stringify(rows.map((r) => r.slice(0, 2))));
  check(await page.locator('[data-testid="security-side-portal"] [data-enforced-by="endpoint"], [data-testid="security-side-endpoint"] [data-enforced-by="portal"]').count() === 0
    && await page.locator('[data-testid="security-side-endpoint"] [data-testid="security-section-signed_agents"]').count() === 1,
    `${label}: what devices enforce is drawn apart from what the server enforces`);
  check(rows.find((r) => r[0] === 'msa_readiness')?.[1] === 'info', `${label}: MSA readiness is information, never OK`);
  check(/Nothing needs attention|failing|need attention|unknown/.test(await page.locator('[data-testid="security-headline"]').innerText().catch(() => '')), `${label}: a headline that counts what is not OK`);
  if (vp === 'phone') await noSideScroll(page, `${label} security centre`);
  page.off('request', onReq);
  check(writes.length === 0, `${label}: the security centre writes nothing`, writes.join(', '));
}

/**
 * 0.123 (ux.security-center, §116): the Security & Compliance Center. The
 * main device gets today's daily snapshot and two findings (one fresh
 * failure, one stale pass; the endpoint's deletion at cleanup takes both).
 * The overview draws a summary row per score with its band in words, both
 * trend charts and the device list linking to the device's Security tab,
 * and drills into the customer; the findings page marks the stale finding
 * Stale, never Pass. Neither page writes anything (an export is a GET).
 * Both are scanned by axe through go().
 */
/**
 * 0.166 (ux.security-center-refusal-flash): a Platform Admin opening the
 * Security & Compliance Center, and a report, never sees the refusal, not
 * even for the moment before the permission read settles. A watcher installed
 * before the page's own scripts records any refusal text the page ever draws.
 */
async function centerNoRefusalFlash(page, label) {
  const p = await page.context().newPage();
  instrument(p);
  await p.addInitScript(() => {
    window.__refusalSeen = [];
    const look = () => {
      const t = document.body?.innerText ?? '';
      if (/not available to you/.test(t)) window.__refusalSeen.push(location.pathname);
    };
    new MutationObserver(look).observe(document, { subtree: true, childList: true, characterData: true });
  });
  try {
    for (const href of ['/security/compliance', '/security/compliance/findings', '/reports/warranty']) {
      await go(p, href);
      const seen = await p.evaluate(() => window.__refusalSeen);
      check(seen.length === 0, `${label}: ${href} never draws "not available to you" for a Platform Admin, even before permissions load`, seen.join(', '));
    }
    await cleanCheck(p, `${label} no refusal flash`);
  } finally { await p.close(); }
}

/**
 * 0.166 (in.invite-accept-flow, §157): /accept-invite, signed out. Opening it
 * uses nothing up; the token leaves the address bar; a short password is
 * refused in the form; the real one is accepted once; a replay is refused in
 * words; without a token the page says what to do. axe scans every state.
 */
async function acceptInviteUi(browser, f, vp, theme, label) {
  const ctx = await newContext(browser, vp, theme);
  const tenantId = (await prisma.customer.findUnique({ where: { id: f.A.id }, select: { tenantId: true } })).tenantId;
  const role = await prisma.role.findFirst({ where: { tenantId, type: 'BUSINESS_USER' } });
  const email = `ui-invitee-${vp}-${theme}-${sfx}@test.invalid`;
  const u = await prisma.user.create({ data: { email, passwordHash: '', firstName: 'UI', lastName: 'invitee', status: 'INVITED' } });
  created.users.push(u.id);
  await prisma.membership.create({ data: { userId: u.id, tenantId, customerId: f.A.id, roleId: role.id, capabilities: ['computers:view'] } });
  const token = randomBytes(32).toString('hex');
  await prisma.invitation.create({ data: { tenantId, invitedById: f.admin.id, email, roleId: role.id, tokenHash: createHash('sha256').update(token).digest('hex'), expiresAt: new Date(Date.now() + 86_400_000) } });
  const scan = async (what) => {
    const found = await scanPage(page);
    check(found.length === 0, `${label}: axe finds nothing on /accept-invite (${what})`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
  };
  const page = await ctx.newPage();
  instrument(page);
  try {
    await go(page, '/accept-invite');
    check(await page.getByTestId('accept-invite-no-token').count() === 1, `${label}: /accept-invite without a token says to open the link`);
    await themeCheck(page, theme, `${label} accept-invite page`);
    await go(page, `/accept-invite?token=${token}`);
    await page.getByTestId('accept-invite-form').waitFor({ timeout: 15_000 });
    check(!page.url().includes(token), `${label}: the token is taken out of the address bar`, page.url());
    check((await prisma.invitation.findFirst({ where: { email } }))?.acceptedAt === null, `${label}: opening the page used nothing up`);
    await noSideScroll(page, `${label} accept-invite page`);
    await scan('the form');
    await page.fill('#accept-password', 'too-short');
    await page.fill('#accept-password-again', 'too-short');
    await page.getByRole('button', { name: 'Set password and join' }).click();
    check(await page.locator('#accept-error[role="alert"]').count() === 1, `${label}: a short password is refused in the form, as an alert`);
    await scan('a refusal');
    // 0.190: mixed case and a symbol, so it meets the tenant's password rule
    // whatever it is (0.178's TenantSettings default requires both; with no
    // settings row nothing is required, which is how this passed before).
    const pw = `Ui-invitee-${randomBytes(6).toString('hex')}`;
    await page.fill('#accept-password', pw);
    await page.fill('#accept-password-again', pw);
    await page.getByRole('button', { name: 'Set password and join' }).click();
    await page.getByTestId('accept-invite-done').waitFor({ timeout: 15_000 });
    check(await page.getByTestId('accept-invite-done').getByText('Password set').count() === 1, `${label}: accepted: Password set, and a way to sign in`);
    check((await prisma.user.findUnique({ where: { id: u.id } }))?.status === 'ACTIVE', `${label}: the person is ACTIVE`);
    await scan('accepted');
    await go(page, `/accept-invite?token=${token}`);
    await page.getByTestId('accept-invite-form').waitFor({ timeout: 15_000 });
    await page.fill('#accept-password', pw);
    await page.fill('#accept-password-again', pw);
    await page.getByRole('button', { name: 'Set password and join' }).click();
    await page.locator('#accept-error[role="alert"]').waitFor({ timeout: 15_000 });
    check(/not valid/.test(await page.locator('#accept-error').innerText()), `${label}: a replay is refused in words`);
    await cleanCheck(page, `${label} accept-invite`, (pr) => pr.kind === 'http' && pr.status === 410 && /\/auth\/invite\/accept$/.test(pr.url));
  } finally { await ctx.close(); }
}

// 0.178 (sec.mfa-enrol-at-sign-in, §168): a person in a tenant that requires
// multi-factor, with no authenticator, signs in, sets one up on /mfa and only
// then lands in the console. Its own tenant, so nobody else is asked for MFA.
async function mfaEnrolUi(browser, vp, theme, label) {
  // 0.196: otplib 13; the shim keeps 12's authenticator.generate() shape.
  const { authenticator } = await import(pathToFileURL(path.join(API_DIR, 'scripts/lib/test-authenticator.mjs')).href);
  const T = await prisma.tenant.create({ data: { name: `UI MFA ${vp}-${theme}-${sfx}`, slug: `ui-mfa-${vp}-${theme}-${sfx}`, isActive: true } });
  const tidy = [];
  const ctx = await newContext(browser, vp, theme);
  const page = await ctx.newPage();
  instrument(page);
  try {
    await prisma.tenantSettings.create({ data: { tenantId: T.id, requireMfa: true } });
    const role = await prisma.role.create({ data: { tenantId: T.id, name: `UI MFA user ${sfx}`, type: 'BUSINESS_USER' } });
    const M = await prisma.customer.create({ data: { tenantId: T.id, name: `UI MFA business ${vp}-${theme}-${sfx}` } });
    tidy.push(M.id);
    const email = `ui-mfa-${vp}-${theme}-${sfx}@test.invalid`;
    const u = await prisma.user.create({ data: { email, passwordHash: await argon2.hash(PW, { type: argon2.argon2id }), firstName: 'UI', lastName: 'enrol', status: 'ACTIVE' } });
    created.users.push(u.id);
    await prisma.membership.create({ data: { userId: u.id, tenantId: T.id, customerId: M.id, roleId: role.id, capabilities: ['computers:view'] } });
    const scan = async (what) => {
      // Client navigation can mount the code field before the route metadata.
      // Fail on a missing title or an unexpected redirect, then run every axe rule.
      await page.waitForFunction(() => location.pathname === '/mfa' && document.title.trim().length > 0,
        null, { timeout: 5_000 });
      check((await page.title()).trim().length > 0, `${label}: /mfa has a document title (${what})`);
      const found = await scanPage(page);
      check(found.length === 0, `${label}: axe finds nothing on /mfa (${what})`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    };
    await go(page, '/login');
    await page.fill('input[type=email]', email);
    await page.fill('input[type=password]', PW);
    await Promise.all([page.waitForURL((x) => x.pathname === '/mfa', { timeout: 30_000 }), page.click('button[type=submit]')]);
    await page.getByTestId('mfa-enrol').waitFor({ timeout: 15_000 });
    // 0.233.5: the set-up code field has the cursor too, and is described by
    // the instructions it skips past.
    await page.locator('#enrol-code').waitFor({ timeout: 15_000 });
    check(await page.evaluate(() => document.activeElement?.id) === 'enrol-code', `${label}: the set-up code field has the cursor when /mfa opens`,
      await page.evaluate(() => document.activeElement?.outerHTML?.slice(0, 120) ?? '(none)'));
    check((await page.locator('#enrol-code').getAttribute('aria-describedby'))?.includes('enrol-help'), `${label}: the set-up field is described by its instructions`);
    check(!(await ctx.cookies()).some((c) => c.name === 'access_token'), `${label}: no session before the first code`);
    const secret = (await page.locator('[data-testid="mfa-enrol"] code').innerText()).trim();
    check(/^[A-Z2-7]{16,}$/.test(secret) && await page.locator('[data-testid="mfa-enrol"] img[alt="Authenticator QR code"]').count() === 1, `${label}: the QR code and the key by hand`);
    await themeCheck(page, theme, `${label} mfa enrolment`);
    await noSideScroll(page, `${label} mfa enrolment`);
    await scan('enrolment');
    await page.fill('#enrol-code', '000000');
    await page.getByRole('button', { name: 'Turn on and sign in' }).click();
    await page.locator('#enrol-error[role="alert"]').waitFor({ timeout: 15_000 });
    check(/did not match/.test(await page.locator('#enrol-error').innerText()) && await page.locator('#enrol-code').getAttribute('aria-invalid') === 'true', `${label}: a wrong code is said in words, on the field`);
    await scan('a wrong code');
    // 0.190: generated where it survives the fill and the click (otplib's window is 0).
    const { freshTotp } = await import(pathToFileURL(path.join(API_DIR, 'scripts/lib/totp-fresh.mjs')).href);
    await page.fill('#enrol-code', await freshTotp(authenticator, secret));
    await page.getByRole('button', { name: 'Turn on and sign in' }).click();
    await page.getByTestId('mfa-enrol-codes').waitFor({ timeout: 15_000 });
    check((await ctx.cookies()).some((c) => c.name === 'access_token') && (await prisma.userMfaMethod.findFirst({ where: { userId: u.id, type: 'TOTP' } }))?.isActive === true,
      `${label}: the first code turns the authenticator on and signs in`);
    check(await page.locator('[data-testid="mfa-enrol-codes"] li').count() > 0, `${label}: recovery codes are shown`);
    await scan('recovery codes');
    await page.getByRole('button', { name: 'Continue to the console' }).click();
    await page.getByRole('button', { name: 'I have saved them' }).click();
    await page.waitForURL((x) => x.pathname === '/dashboard', { timeout: 30_000 });
    check(new URL(page.url()).pathname === '/dashboard', `${label}: on into the console`, page.url());
    // 0.233.5: signing in again asks for the code, and the field already has
    // the cursor (it needed a click before). Leave the console first: with
    // its cookies gone it sends itself to /login and aborts our navigation.
    await page.goto('about:blank');
    await ctx.clearCookies();
    await go(page, '/login');
    await page.fill('input[type=email]', email);
    await page.fill('input[type=password]', PW);
    await Promise.all([page.waitForURL((x) => x.pathname === '/mfa', { timeout: 30_000 }), page.click('button[type=submit]')]);
    await page.locator('#code').waitFor({ timeout: 15_000 });
    check(await page.evaluate(() => document.activeElement?.id) === 'code', `${label}: the code field has the cursor when /mfa opens`,
      await page.evaluate(() => document.activeElement?.outerHTML?.slice(0, 120) ?? '(none)'));
    await scan('the code to sign in');
    await cleanCheck(page, `${label} mfa enrolment`, (pr) => pr.kind === 'http' && pr.status === 401 && /\/auth\/(mfa\/enrol\/confirm|me)$/.test(pr.url));
  } finally {
    await ctx.close();
    await prisma.membership.deleteMany({ where: { tenantId: T.id } }).catch(() => {});
    await prisma.activityLog.updateMany({ where: { tenantId: T.id }, data: { tenantId: null } }).catch(() => {});
    await prisma.activityLog.updateMany({ where: { customerId: { in: tidy } }, data: { customerId: null } }).catch(() => {});
    await prisma.customer.deleteMany({ where: { id: { in: tidy } } }).catch(() => {});
    await prisma.role.deleteMany({ where: { tenantId: T.id } }).catch(() => {});
    await prisma.tenantSettings.deleteMany({ where: { tenantId: T.id } }).catch(() => {});
    await prisma.tenant.deleteMany({ where: { id: T.id } }).catch(() => {});
  }
}

async function securityComplianceUi(page, f, vp, label) {
  const day = new Date(Math.floor(Date.now() / 86_400_000) * 86_400_000);
  const row = {
    tenantId: f.main.tenantId, customerId: f.main.customerId, scoresVersion: 1,
    postureScore: 85, postureBand: 'good', postureCoverage: 0.9, postureConfidence: 'high',
    healthScore: null, healthBand: null, healthCoverage: 0.4, healthConfidence: 'low', computedAt: new Date(),
  };
  await prisma.endpointScoreDaily.upsert({ where: { endpointId_day: { endpointId: f.main.id, day } }, create: { endpointId: f.main.id, day, ...row }, update: row });
  const finding = (controlId, category, severity, status, ageMs) => {
    const at = new Date(Date.now() - ageMs);
    return { endpointId: f.main.id, tenantId: f.main.tenantId, customerId: f.main.customerId, controlId, category, severity, status, evidence: `UI fixture: ${controlId}`, basis: { fixture: true }, fingerprint: 'f'.repeat(64), method: 'palette_v1', checkedAt: at, statusSince: at };
  };
  await prisma.endpointSecurityFinding.createMany({
    data: [finding('win.bitlocker.os_volume', 'encryption', 'critical', 'fail', 3_600_000), finding('win.defender.tamper', 'endpoint_protection', 'medium', 'pass', 5 * 86_400_000)],
    skipDuplicates: true,
  });
  const writes = [];
  const onReq = (r) => { if (r.method() !== 'GET' && /\/api\/v1\//.test(r.url()) && !isPresenceBeat(r) && !/\/api\/v1\/me\/navigation\//.test(new URL(r.url()).pathname)) writes.push(`${r.method()} ${new URL(r.url()).pathname}`); };
  page.on('request', onReq);
  await go(page, '/security/compliance');
  const summary = page.locator('[data-testid="security-level-summary"]');
  await summary.waitFor({ timeout: 20_000 }).catch(() => {});
  const scoreRows = await summary.locator('tr[data-score]').evaluateAll((els) => els.map((e) => [e.getAttribute('data-score'), e.querySelector('[data-tone]')?.textContent ?? '']));
  check(scoreRows.length === 2 && scoreRows.every(([, w]) => w.length > 0), `${label}: Security & Compliance draws one summary row per score, each with its band in words`, JSON.stringify(scoreRows));
  check(await page.locator('[data-testid="compliance-trend-posture-chart"], [data-testid="compliance-trend-health-chart"]').count() === 2, `${label}: both 90-day trend charts`);
  const matches = await securityDeviceLinks(page, f.main.id);
  check(matches === 1, `${label}: the device list links to the device's Security tab`, `${matches} exact links`);
  check(/aligned with/.test(await page.locator('main').innerText()) && !/compliant with/i.test(await page.locator('main').innerText()), `${label}: the page says "aligned with", never "compliant with"`);
  const drill = page.locator('[data-testid="security-drill"]').first();
  if (await drill.count()) {
    await drill.click();
    await settled(page);
    check(await page.locator('[data-testid="security-compliance-crumbs"] [aria-current="page"]').count() === 1 && /customerId=/.test(page.url()), `${label}: a customer opens its own level, kept in the address`, page.url());
  }
  // 0.131 (sec.reports, §123): Download PDF is a GET of the report route, recorded in the audit log;
  // Schedule this report opens the schedules page with the report and level chosen.
  const pdfBtn = page.locator('[data-testid="security-report-pdf"]');
  check(await pdfBtn.isVisible().catch(() => false), `${label}: the Center offers Download PDF`);
  const pdfResp = page.waitForResponse((r) => /\/security\/compliance\/report\/pdf/.test(r.url()), { timeout: 30_000 }).catch(() => null);
  await pdfBtn.click().catch(() => {});
  const pr = await pdfResp;
  const pdfHead = pr ? (await pr.body().catch(() => Buffer.alloc(0))).subarray(0, 5).toString('latin1') : '';
  check(pr?.status() === 200 && /^application\/pdf/.test(pr.headers()['content-type'] ?? '') && pdfHead === '%PDF-', `${label}: Download PDF fetches a PDF`, `${pr?.status()} ${pdfHead}`);
  const sched = page.locator('[data-testid="security-report-schedule"]');
  check(await sched.count() === 1 && /\/reports\/schedules\?report=security-summary/.test(await sched.getAttribute('href').catch(() => '') ?? ''), `${label}: Schedule this report links to the schedules page with the report chosen`);
  if (vp === 'phone') await noSideScroll(page, `${label} security & compliance`);
  await cleanCheck(page, `${label} security & compliance`);
  await go(page, '/security/compliance/findings');
  const statuses = page.locator('[data-testid="security-finding-status"]');
  await statuses.first().waitFor({ timeout: 20_000 }).catch(() => {});
  const mine = await statuses.evaluateAll((els) => els.map((e) => [e.getAttribute('data-status'), e.getAttribute('data-stale'), e.querySelector('[data-tone]')?.textContent ?? '']));
  check(mine.some(([s, st, w]) => s === 'fail' && st === 'false' && w === 'Fail'), `${label}: the findings page lists the fresh failure as Fail`, JSON.stringify(mine));
  check(mine.some(([s, st, w]) => s === 'unknown' && st === 'true' && w === 'Stale') && !mine.some(([, st, w]) => st === 'true' && w === 'Pass'), `${label}: a stale finding is Stale, never Pass`, JSON.stringify(mine));
  check(await page.locator('[data-testid="security-findings-export"] button').count() === 2, `${label}: CSV and JSON exports are offered`);
  if (vp === 'phone') await noSideScroll(page, `${label} security findings`);
  page.off('request', onReq);
  check(writes.length === 0, `${label}: the Center writes nothing`, writes.join(', '));
  await cleanCheck(page, `${label} security findings`);

  // 0.131: report branding on Settings → Branding, a Platform Admin's. The card draws the
  // name field, the PNG/JPEG upload and the logo's state, and says the logo is never a web address.
  await go(page, '/settings/branding');
  const brand = page.locator('[data-testid="report-branding"]');
  await brand.waitFor({ timeout: 20_000 }).catch(() => {});
  check(await brand.isVisible().catch(() => false) && await brand.locator('#report-branding-name').count() === 1 && await brand.locator('#report-branding-logo[accept="image/png,image/jpeg"]').count() === 1,
    `${label}: Settings → Branding has the report branding card (name, PNG or JPEG logo)`);
  check(/never loaded from a web address/.test(await brand.innerText().catch(() => '')) && (await page.getByTestId('report-branding-logo-state').innerText().catch(() => '')).length > 0, `${label}: it says the logo is stored, and what is stored`);
  if (vp === 'phone') await noSideScroll(page, `${label} report branding`);
  await cleanCheck(page, `${label} report branding`);
}

/**
 * 0.141 (sec.score-weights, sec.vuln-score, sec.score-health-permissions,
 * §133): the customer level of Security & Compliance draws its score weights
 * card; the form shows its total and refuses to save until the weights add up
 * to 100; saving asks to confirm it is you and writes one revision; putting
 * the defaults back asks with the app's own dialog first (Cancel writes
 * nothing). The device's Security tab then says which weights it was scored
 * with and draws the KEV factor in words.
 */
async function scoreWeightsUi(page, f, vp, label) {
  const cid = f.main.customerId;
  const newest = () => prisma.securityScoreWeights.findFirst({ where: { customerId: cid }, orderBy: { revision: 'desc' } });
  const before = await newest();
  await go(page, `/security/compliance?customerId=${cid}`);
  const card = page.locator('[data-testid="score-weights-card"]');
  await card.waitFor({ timeout: 20_000 }).catch(() => {});
  check(await card.isVisible().catch(() => false) && (await card.locator('[data-testid="score-weights-source"]').innerText().catch(() => '')).length > 0
    && await card.locator('[data-testid="score-weights-cap"]').innerText().catch(() => '') === String(before?.criticalCap ?? 49),
  `${label}: the customer level draws its score weights, their source in words and the critical cap`);
  await card.locator('[data-testid="score-weights-edit"]').click().catch(() => {});
  const form = card.locator('[data-testid="score-weights-form"]');
  await form.waitFor({ timeout: 10_000 }).catch(() => {});
  // 0.153: start from what the form shows (the effective weights, whichever level they come from), never a guessed default.
  const shown = async (k) => Number(await form.locator(`[data-testid="score-weight-${k}"]`).inputValue().catch(() => 'NaN'));
  const enc0 = await shown('encryption'), pat0 = await shown('patching');
  await form.locator('[data-testid="score-weight-patching"]').fill('99').catch(() => {});
  check(await form.locator('[data-testid="score-weights-save"]').isDisabled().catch(() => false) && /Total \d+ of 100/.test(await form.locator('[data-testid="score-weights-sum"]').innerText().catch(() => '')),
    `${label}: weights out of bounds: Save is disabled, the total is shown`);
  // Up to five points from patching to encryption: still 100.
  const enc = enc0, pat = pat0;
  const move = Math.min(5, pat, 50 - enc);
  await form.locator('[data-testid="score-weight-encryption"]').fill(String(enc + move)).catch(() => {});
  await form.locator('[data-testid="score-weight-patching"]').fill(String(pat - move)).catch(() => {});
  await form.locator('[data-testid="score-weight-cap"]').fill('40').catch(() => {});
  check(!(await form.locator('[data-testid="score-weights-save"]').isDisabled().catch(() => true)), `${label}: weights adding up to 100 can be saved`, await form.locator('[data-testid="score-weights-sum"]').innerText().catch(() => ''));
  await cleanCheck(page, `${label} score weights form`);
  await forgetStepUp(page);
  await form.locator('[data-testid="score-weights-save"]').click().catch(() => {});
  await confirmStepUp(page, label, 'changing score weights');
  await form.waitFor({ state: 'hidden', timeout: 15_000 }).catch(() => {});
  const saved = await newest();
  check(saved && saved.revision === (before?.revision ?? 0) + 1 && saved.criticalCap === 40, `${label}: one revision was written, with the cap at 40`, JSON.stringify(saved && { r: saved.revision, c: saved.criticalCap }));
  await card.locator('[data-testid="score-weights-cap"]').filter({ hasText: '40' }).waitFor({ timeout: 15_000 }).catch(() => {});
  check(await card.locator('[data-testid="score-weights-cap"]').innerText().catch(() => '') === '40', `${label}: the card shows the new cap`);
  await cleanCheck(page, `${label} score weights saved`, stepUp403);
  const reset = card.locator('[data-testid="score-weights-reset"]');
  await reset.click().catch(() => {});
  const ask = page.getByRole('alertdialog').or(page.getByRole('dialog')).first();
  await ask.waitFor({ timeout: 10_000 }).catch(() => {});
  check(/default weights back/.test(await ask.innerText().catch(() => '')), `${label}: Use the defaults asks first`);
  await ask.getByRole('button', { name: 'Cancel' }).click().catch(() => {});
  await sleep(400);
  check((await newest())?.revision === saved?.revision, `${label}: cancelling writes nothing`);
  await reset.click().catch(() => {});
  await ask.waitFor({ timeout: 10_000 }).catch(() => {});
  await ask.getByRole('button', { name: 'Use the defaults' }).click().catch(() => {});
  if (await stepUpDialog(page).isVisible().catch(() => false)) await confirmStepUp(page, label, 'putting the defaults back');
  for (let i = 0; i < 30 && (await newest())?.revision !== (saved?.revision ?? 0) + 1; i++) await sleep(500);
  const back = await newest();
  check(back?.revision === (saved?.revision ?? 0) + 1 && back.criticalCap === 49, `${label}: confirming puts the defaults back as a new revision`, JSON.stringify(back && { r: back.revision, c: back.criticalCap }));
  if (vp === 'phone') await noSideScroll(page, `${label} score weights`);
  await cleanCheck(page, `${label} score weights`, stepUp403);

  await go(page, `/endpoints/${f.main.id}?tab=security`);
  const used = page.locator('[data-testid="score-weights-used"]');
  await used.waitFor({ timeout: 20_000 }).catch(() => {});
  check(/revision \d+, the defaults/.test(await used.innerText().catch(() => '')), `${label}: the Security tab says which weights the score used`, await used.innerText().catch(() => '(missing)'));
  const vf = page.locator('[data-testid="score-vuln-factor"]');
  check(await vf.count() === 1 && (await vf.getAttribute('data-state').catch(() => '')) !== null && /Known exploited vulnerabilities:/.test(await vf.innerText().catch(() => '')),
    `${label}: the KEV factor is drawn in words`, await vf.innerText().catch(() => '(missing)'));
  await cleanCheck(page, `${label} security tab weights`);
}

/**
 * 0.124 (sec.exceptions): on the device's Security tab, Accept risk… is drawn
 * for an exceptable failing control and never for a critical one; the dialog
 * asks for a reason and an expiry, then to confirm it is you; the finding
 * keeps its Fail status beside "Excepted until …"; the exceptions page lists
 * it, and End early asks first (useConfirm), never for a fresh sign-in.
 */
/**
 * 0.136 (sec.score-band-history-view, §128): the device's Security tab lists
 * its score band changes, newest first, in words: "Not enough evidence" as a
 * band and "Direction unknown" for a change to or from it. A change older
 * than 90 days is not shown.
 */
async function scoreBandHistoryUi(page, f, vp, label) {
  const base = { endpointId: f.main.id, tenantId: f.main.tenantId, customerId: f.main.customerId, scoresVersion: 1 };
  const old = await prisma.securityScoreBandChange.findMany({ where: { endpointId: f.main.id }, select: { id: true } });
  if (old.length === 0) {
    await prisma.securityScoreBandChange.createMany({ data: [
      { ...base, id: randomBytes(16).toString('hex'), score: 'posture', fromBand: 'good', toBand: null, at: new Date(Date.now() - 2 * 3_600_000) },
      { ...base, id: randomBytes(16).toString('hex'), score: 'health', fromBand: 'poor', toBand: 'good', at: new Date(Date.now() - 2 * 86_400_000) },
      { ...base, id: randomBytes(16).toString('hex'), score: 'posture', fromBand: 'excellent', toBand: 'critical', at: new Date(Date.now() - 120 * 86_400_000) },
    ] });
  }
  await go(page, `/endpoints/${f.main.id}?tab=security`);
  const card = page.locator('[data-testid="score-band-history"]');
  const rows = card.locator('[data-testid="score-band-change"]');
  await rows.first().waitFor({ timeout: 20_000 }).catch(() => {});
  check(await rows.count() === 2, `${label}: the band history lists the two changes inside 90 days`, String(await rows.count()));
  const first = rows.first();
  check(await first.getAttribute('data-to').catch(() => '') === 'not_enough_evidence' && await first.getAttribute('data-direction').catch(() => '') === 'unknown'
    && /Good to Not enough evidence/.test(await first.innerText().catch(() => '')) && /Direction unknown/.test(await first.innerText().catch(() => '')),
  `${label}: newest first, "Not enough evidence" and "Direction unknown" in words`, await first.innerText().catch(() => '(missing)'));
  check(/Poor to Good/.test(await rows.nth(1).innerText().catch(() => '')) && /Better/.test(await rows.nth(1).innerText().catch(() => '')), `${label}: a move between two bands says better`);
  check(!/Excellent to Critical/.test(await card.innerText().catch(() => '')), `${label}: a change older than 90 days is not shown`);
  if (vp === 'phone') await noSideScroll(page, `${label} band history`);
  await cleanCheck(page, `${label} band history`);
}

/**
 * 0.137 (§129, sec.kev-exposure-history-view): the device's Known-exploited
 * exposure history card. Fixture rows for the main computer (made-up CVE
 * ids, one chain), the KEV feed off as in a fresh database: the card says
 * recording is held, in words, and that the device may be exposed now; it
 * lists the changes inside 90 days, newest first, with each cause in words,
 * and writes nothing.
 */
async function kevHistoryUi(page, f, vp, label) {
  const K = 'CVE-2097-0001';
  const base = { endpointId: f.main.id, tenantId: f.main.tenantId, customerId: f.main.customerId, cveId: K, scannedAt: new Date() };
  if (await prisma.securityKevExposureChange.count({ where: { endpointId: f.main.id } }) === 0) {
    const DAY = 86_400_000;
    const facts = { kevDateAdded: new Date('2097-01-10T00:00:00Z'), kevDueDate: new Date('2097-01-31T00:00:00Z'), ransomware: true };
    const ids = Array.from({ length: 4 }, () => randomBytes(16).toString('hex'));
    const rows = [
      { ...base, ...facts, id: ids[0], exposed: true, cause: 'offered', previousId: null, at: new Date(Date.now() - 100 * DAY) },
      { ...base, id: ids[1], exposed: false, cause: 'not_offered', previousId: ids[0], at: new Date(Date.now() - 95 * DAY) },
      { ...base, ...facts, id: ids[2], exposed: true, cause: 'offered', previousId: ids[1], at: new Date(Date.now() - 2 * DAY) },
      { ...base, id: ids[3], exposed: false, cause: 'kev_removed', previousId: ids[2], at: new Date(Date.now() - 3_600_000) },
    ];
    for (const r of rows) await prisma.securityKevExposureChange.create({ data: r });
  }
  const writes = [];
  const onReq = (r) => { if (r.method() !== 'GET' && /\/api\/v1\//.test(r.url()) && !isPresenceBeat(r) && !/\/api\/v1\/me\/navigation\//.test(new URL(r.url()).pathname)) writes.push(`${r.method()} ${new URL(r.url()).pathname}`); };
  page.on('request', onReq);
  try {
    await go(page, `/endpoints/${f.main.id}?tab=security`);
    const card = page.locator('[data-testid="kev-history"]');
    const rows = card.locator('[data-testid="kev-history-change"]');
    await rows.first().waitFor({ timeout: 20_000 }).catch(() => {});
    check(await rows.count() === 2, `${label}: the KEV history lists the two changes inside 90 days`, String(await rows.count()));
    check(await rows.first().getAttribute('data-cause').catch(() => '') === 'kev_removed' && /removed from the KEV catalogue/.test(await rows.first().innerText().catch(() => ''))
      && /Ended/.test(await rows.first().innerText().catch(() => '')), `${label}: newest first, the cause in words`, await rows.first().innerText().catch(() => '(missing)'));
    check(/Began/.test(await rows.nth(1).innerText().catch(() => '')) && /CISA due 2097-01-31, known ransomware use/.test(await rows.nth(1).innerText().catch(() => '')), `${label}: an exposure that began, with CISA's due date`);
    const held = card.locator('[data-testid="kev-history-recording"]');
    check(await held.getAttribute('data-recording').catch(() => '') === 'feed_off' && await held.innerText().catch(() => '') === 'Held', `${label}: the KEV feed off: recording is Held, as a word`);
    const line = await card.locator('[data-testid="kev-history-line"]').innerText().catch(() => '');
    check(/The CISA KEV feed is off/.test(line) && /may be exposed now/.test(line), `${label}: says why it is held, and that the device may be exposed now`, line);
    check(await card.locator('[data-testid="kev-history-open"]').count() === 0 && !/not exposed\./i.test(await card.innerText().catch(() => '')), `${label}: nothing open as last recorded, and never "not exposed"`);
    if (vp === 'phone') await noSideScroll(page, `${label} KEV history`);
    await cleanCheck(page, `${label} KEV history`);
  } finally {
    page.off('request', onReq);
  }
  check(writes.length === 0, `${label}: the KEV history writes nothing`, writes.join(', '));
}

/**
 * 0.149 (§141, sec.api-remediation-request): a fix request from an
 * integration on the device's Security tab. A seeded open request for the
 * main computer (as the public API would make it): the card shows it with
 * its reference and note, offers only Dismiss (nothing that fixes, approves
 * or runs), Dismiss asks first and cancelling sends nothing, and confirming
 * is one POST that dismisses it, after which the card is gone.
 */
async function remediationRequestsUi(page, f, vp, label) {
  const CONTROL = 'win.guest.disabled';
  await prisma.securityRemediationRequest.deleteMany({ where: { endpointId: f.main.id } });
  const row = await prisma.securityRemediationRequest.create({ data: {
    id: randomBytes(16).toString('hex'), tenantId: f.main.tenantId, customerId: f.main.customerId, endpointId: f.main.id,
    findingId: 'uifixturefinding', controlId: CONTROL, apiKeyId: 'uifixturekey', externalRef: 'UI-4711', note: `UI fixture ${vp}: the customer asked for this`,
  } });
  const writes = [];
  // 0.153: the new-schedule form the link opens computes its previews by POST; both routes are pure (store nothing).
  const PURE = /^\/api\/v1\/(me\/navigation\/|patching\/window-preview$|automation\/schedules\/preview$)/;
  const onReq = (r) => { if (r.method() !== 'GET' && /\/api\/v1\//.test(r.url()) && !isPresenceBeat(r) && !PURE.test(new URL(r.url()).pathname)) writes.push(`${r.method()} ${new URL(r.url()).pathname}`); };
  page.on('request', onReq);
  try {
    await go(page, `/endpoints/${f.main.id}?tab=security`);
    const card = page.locator('[data-testid="remediation-requests"]');
    await card.waitFor({ timeout: 20_000 }).catch(() => {});
    const item = card.locator('[data-testid="remediation-request"]');
    check(await item.count() === 1 && await item.first().getAttribute('data-control').catch(() => '') === CONTROL, `${label}: the open fix request is listed`, String(await item.count()));
    const text = await card.innerText().catch(() => '');
    check(/Reference UI-4711/.test(text) && /the customer asked for this/.test(text) && /Nothing has been fixed, approved or run/.test(text), `${label}: with its reference and note, and says nothing was fixed`, text.slice(0, 300));
    check(await card.getByRole('button').count() === 1, `${label}: the only control is Dismiss`);
    // 0.153 (sec.remediation-request-act, §145): links to the existing flows, pre-filled only where those pages read a prefill.
    const hrefs = {};
    for (const k of ['updates', 'script', 'schedule', 'policy']) hrefs[k] = await card.locator(`[data-testid="remediation-fix-${k}"]`).getAttribute('href').catch(() => null);
    check(hrefs.updates === null && hrefs.script === '/automation/scripts' && hrefs.schedule === `/automation/schedules/new?business=${f.A.id}` && hrefs.policy === '/security/compliance/policies',
      `${label}: the request links to a script, a schedule for its customer and a security policy (no updates link for this control)`, JSON.stringify(hrefs));
    if (vp === 'phone') await noSideScroll(page, `${label} fix requests`);
    await cleanCheck(page, `${label} fix requests`);
    await card.locator('[data-testid="remediation-fix-schedule"]').click().catch(() => {});
    await page.waitForURL(/\/automation\/schedules\/new\?business=/, { timeout: 15_000 }).catch(() => {});
    await settled(page);
    check(/\/automation\/schedules\/new\?business=/.test(page.url()) && writes.length === 0, `${label}: following the schedule link opens the new-schedule form and sends nothing`, `${page.url()} ${writes.join(', ')}`);
    await go(page, `/endpoints/${f.main.id}?tab=security`);
    await card.waitFor({ timeout: 20_000 }).catch(() => {});
    const dismiss = card.locator(`[data-testid="remediation-dismiss-${CONTROL}"]`);
    await dismiss.click().catch(() => {});
    const ask = page.getByRole('alertdialog').or(page.getByRole('dialog')).first();
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    check(/Dismiss the request/.test(await ask.innerText().catch(() => '')), `${label}: Dismiss asks first`);
    await ask.getByRole('button', { name: 'Cancel' }).click().catch(() => {});
    await sleep(300);
    check(writes.length === 0, `${label}: cancelling sends nothing`, writes.join(', '));
    await dismiss.click().catch(() => {});
    await ask.waitFor({ timeout: 10_000 }).catch(() => {});
    await ask.getByRole('button', { name: 'Dismiss' }).click().catch(() => {});
    await card.waitFor({ state: 'detached', timeout: 10_000 }).catch(() => {});
  } finally {
    page.off('request', onReq);
  }
  const after = await prisma.securityRemediationRequest.findUnique({ where: { id: row.id } });
  check(after?.state === 'dismissed' && writes.length === 1 && writes[0] === `POST /api/v1/security/remediation-requests/${row.id}/dismiss`, `${label}: confirming dismisses it with one request`, writes.join(', '));
  check(await page.locator('[data-testid="remediation-requests"]').count() === 0, `${label}: with nothing open, the card is not drawn`);
}

async function securityExceptionsUi(page, f, vp, label) {
  const SMB = 'win.smb1.client_disabled';
  const at = new Date(Date.now() - 3_600_000);
  await prisma.endpointSecurityFinding.upsert({
    where: { endpointId_controlId: { endpointId: f.main.id, controlId: SMB } },
    create: { endpointId: f.main.id, tenantId: f.main.tenantId, customerId: f.main.customerId, controlId: SMB, category: 'network', severity: 'high', status: 'fail', evidence: 'UI fixture: SMB 1.0 client enabled', basis: { fixture: true }, fingerprint: 'e'.repeat(64), method: 'palette_v1', checkedAt: at, statusSince: at },
    update: { status: 'fail', checkedAt: at, fingerprint: 'e'.repeat(64) },
  });
  await prisma.securityException.updateMany({ where: { endpointId: f.main.id, endedAt: null }, data: { endedAt: new Date(), endReason: 'expired' } }).catch(() => {});
  await go(page, `/endpoints/${f.main.id}?tab=security`);
  const accept = page.locator(`[data-testid="accept-risk-${SMB}"]`);
  await accept.waitFor({ timeout: 20_000 }).catch(() => {});
  check(await accept.isVisible().catch(() => false), `${label}: an exceptable failing control offers Accept risk…`);
  check(await page.locator('[data-testid="accept-risk-win.bitlocker.os_volume"]').count() === 0, `${label}: a critical control (BitLocker) never offers it`);
  await accept.click().catch(() => {});
  const dlg = page.locator('[data-testid="accept-risk-dialog"]');
  await dlg.waitFor({ timeout: 10_000 }).catch(() => {});
  check(await dlg.isVisible().catch(() => false) && /keeps its status \(Fail\)/.test(await dlg.innerText().catch(() => '')), `${label}: the dialog says the finding keeps its status`);
  check(await dlg.locator('[data-testid="accept-risk-confirm"]').isDisabled().catch(() => false), `${label}: Accept risk is disabled until there is a reason`);
  check(await dlg.locator('[data-testid="accept-risk-expiry"]').inputValue().catch(() => '') === '90', `${label}: the expiry defaults to 90 days`);
  await cleanCheck(page, `${label} accept risk dialog`);
  await dlg.locator('[data-testid="accept-risk-reason"]').fill(`UI fixture ${vp}: legacy printer`);
  await forgetStepUp(page);
  await dlg.locator('[data-testid="accept-risk-confirm"]').click().catch(() => {});
  await confirmStepUp(page, label, 'accepting a risk');
  await dlg.waitFor({ state: 'hidden', timeout: 15_000 }).catch(() => {});
  const badge = page.locator('[data-testid="finding-excepted"]');
  await badge.first().waitFor({ timeout: 15_000 }).catch(() => {});
  check(/^Excepted until \d{1,2} [A-Z][a-z]{2} \d{4}$/.test(await badge.first().innerText().catch(() => '')), `${label}: the finding shows Excepted until <date>`, await badge.first().innerText().catch(() => ''));
  const row = await prisma.securityException.findFirst({ where: { endpointId: f.main.id, controlId: SMB, endedAt: null } });
  check(!!row && Math.abs(row.expiresAt.getTime() - Date.now() - 90 * 86_400_000) < 300_000, `${label}: one exception was written, for 90 days`);
  // The first POST is answered 403 STEP_UP_REQUIRED on purpose (the step-up flow).
  await cleanCheck(page, `${label} accept risk`, stepUp403);

  await go(page, '/security/compliance/exceptions');
  const rows = page.locator('[data-testid="security-exception-row"]');
  await rows.first().waitFor({ timeout: 20_000 }).catch(() => {});
  check(await page.locator(`[data-testid="security-exception-row"][data-id="${row?.id}"]`).count() === 1, `${label}: the exceptions page lists it`);
  if (vp === 'phone') await noSideScroll(page, `${label} security exceptions`);
  await cleanCheck(page, `${label} security exceptions`);
  const writes = [];
  const onReq = (r) => { if (r.method() !== 'GET' && /\/api\/v1\/security\//.test(r.url())) writes.push(`${r.method()} ${new URL(r.url()).pathname}`); };
  page.on('request', onReq);
  await forgetStepUp(page);
  const mine = page.locator(`[data-testid="security-exception-row"][data-id="${row?.id}"]`).locator('xpath=ancestor::tr').locator('[data-testid="security-exception-revoke"]');
  await mine.click().catch(() => {});
  const ask = page.getByRole('alertdialog').or(page.getByRole('dialog')).first();
  await ask.waitFor({ timeout: 10_000 }).catch(() => {});
  check(/End the exception/.test(await ask.innerText().catch(() => '')), `${label}: End early asks first`);
  await ask.getByRole('button', { name: 'Cancel' }).click().catch(() => {});
  await sleep(300);
  check(writes.length === 0, `${label}: cancelling ends nothing`, writes.join(', '));
  await mine.click().catch(() => {});
  await ask.waitFor({ timeout: 10_000 }).catch(() => {});
  await ask.getByRole('button', { name: 'End it' }).click().catch(() => {});
  await sleep(1500);
  page.off('request', onReq);
  check(!(await stepUpDialog(page).isVisible().catch(() => false)), `${label}: ending never asks to confirm it is you`);
  const ended = row ? await prisma.securityException.findUnique({ where: { id: row.id } }) : null;
  check(ended?.endReason === 'revoked' && writes.length === 1 && writes[0] === `POST /api/v1/security/exceptions/${row?.id}/revoke`, `${label}: confirming ends it with one request`, writes.join(', '));
}

/**
 * 0.319 (sec.installation-health, §331): Installation health opens with axe
 * clean for a Platform Admin (go() runs axe), lists its checks with a word
 * for every status, opens one to show the observed state and the steps, and
 * at 375 px scrolls nowhere sideways; the printable report has its heading,
 * a table with header cells and the statement, and no console error.
 */
async function installationHealthUi(page, vp, label) {
  await go(page, '/security/compliance/installation-health');
  const first = page.locator('[data-testid^="ih-check-"]').first();
  await first.waitFor({ timeout: 20_000 }).catch(() => {});
  check(await page.locator('[data-testid^="ih-check-"]').count() === 13, `${label}: installation health lists 13 checks`, String(await page.locator('[data-testid^="ih-check-"]').count()));
  check(/not a certification/.test(await page.locator('main').innerText().catch(() => '')), `${label}: installation health says it is not a certification`);
  await page.locator('[data-testid="ih-check-backup.database"] summary').click().catch(() => {});
  const obs = await page.locator('[data-testid="ih-check-backup.database"] [data-testid="ih-observed"]').innerText().catch(() => '');
  check(/Not observable/.test(obs) && /Unknown/.test(await page.locator('[data-testid="ih-check-backup.database"] summary').innerText().catch(() => '')), `${label}: the database backup reads Unknown, with why`, obs);
  if (vp === 'phone') await noSideScroll(page, `${label} installation health`);
  await cleanCheck(page, `${label} installation health`);
  await go(page, '/security/compliance/installation-health/report');
  await page.locator('table th[scope="row"]').first().waitFor({ timeout: 20_000 }).catch(() => {});
  check(await page.getByRole('heading', { level: 1, name: 'Installation health report' }).count() === 1 && await page.locator('table th[scope="col"]').count() > 0, `${label}: the printable report has its heading and a table with header cells`);
  if (vp === 'phone') await noSideScroll(page, `${label} installation health report`);
  await cleanCheck(page, `${label} installation health report`);
}

/**
 * 0.127 (sec.policy-engine, §120): the Security policies page opens with axe
 * clean, a new policy starts from a template as a checklist, saving it asks to
 * confirm it is you, an assignment to the customer asks too, the device's
 * Security tab draws its effective policy, and removing the assignment asks
 * with the app's own dialog and never asks to confirm it is you.
 *
 * 0.128 (sec.policy-authority, sec.policy-drift, §121): each control in the
 * policy has a labelled authority select, and choosing "Ignore where another
 * authority manages it" is saved in the revision and shown in its settings;
 * a finding Group Policy manages says so on the Security tab; the effective
 * policy shows the control left to another authority and a recorded change
 * ("Changed from compliant …"), as does the policy's Devices view.
 */
async function securityPoliciesUi(page, f, vp, label) {
  const BL = 'win.bitlocker.os_volume';
  await prisma.endpointSecurityFinding.updateMany({ where: { endpointId: f.main.id, controlId: BL }, data: { authority: 'group_policy', authorityCheckedAt: new Date() } });
  await go(page, '/security/compliance/policies');
  await page.locator('[data-testid="security-policies-page"]').waitFor({ timeout: 20_000 }).catch(() => {});
  const pick = page.locator('[data-testid="security-policies-customer"]');
  await pick.locator(`option[value="${f.A.id}"]`).waitFor({ state: 'attached', timeout: 20_000 }).catch(() => {});
  await pick.selectOption(f.A.id).catch(() => {});
  await page.locator('[data-testid="security-policies-overall"]').waitFor({ timeout: 20_000 }).catch(() => {});
  check(/no policy/.test(await page.locator('[data-testid="security-policies-overall"]').innerText().catch(() => '')), `${label}: Security policies counts the customer's devices by state, in words`);
  if (vp === 'phone') await noSideScroll(page, `${label} security policies`);
  await cleanCheck(page, `${label} security policies`);
  await page.locator('[data-testid="security-policy-new"]').click().catch(() => {});
  const ed = page.locator('[data-testid="security-policy-editor"]');
  await ed.waitFor({ timeout: 10_000 }).catch(() => {});
  await ed.locator('[data-testid="security-policy-template"]').selectOption('basic-endpoint-security').catch(() => {});
  const chosen = await ed.locator('select[data-control]').evaluateAll((els) => els.filter((e) => e.value).length).catch(() => 0);
  check(chosen >= 10 && await ed.locator('select[data-control="win.defender.signatures"]').count() === 0, `${label}: a template fills the checklist, and an observation is never offered`, String(chosen));
  check(await ed.locator('[data-testid="security-policy-save"]').isDisabled().catch(() => false), `${label}: Create policy is disabled until there is a reason`);
  check(!/compliant with/i.test(await ed.innerText().catch(() => '')), `${label}: the editor never says "compliant with"`);
  const auths = await ed.locator('select[data-authority-control]').evaluateAll((els) => els.map((e) => [e.getAttribute('aria-label'), e.value])).catch(() => []);
  check(auths.length === chosen && auths.every(([l, v]) => /when another authority manages it/.test(l ?? '') && v === 'external_audit'), `${label}: every control in the policy has a labelled authority select, audit by default`, JSON.stringify(auths.slice(0, 3)));
  await ed.locator(`select[data-authority-control="${BL}"]`).selectOption('external_ignore').catch(() => {});
  await cleanCheck(page, `${label} security policy editor`);
  const name = `UI policy ${vp} ${Date.now().toString(36)}`;
  await ed.locator('[data-testid="security-policy-name"]').fill(name);
  await ed.locator('[data-testid="security-policy-reason"]').fill(`UI fixture ${vp}: baseline for the office`);
  await forgetStepUp(page);
  await ed.locator('[data-testid="security-policy-save"]').click().catch(() => {});
  await confirmStepUp(page, label, 'creating a security policy');
  const panel = page.locator('[data-testid="security-policy-panel"]');
  await panel.waitFor({ timeout: 20_000 }).catch(() => {});
  const pol = await prisma.securityPolicy.findFirst({ where: { customerId: f.A.id, name } });
  check(!!pol && pol.mode === 'audit' && await panel.getAttribute('data-id').catch(() => '') === pol.id, `${label}: the policy was created in audit mode and opened`);
  const rev = pol ? await prisma.securityPolicyRevision.findFirst({ where: { policyId: pol.id }, orderBy: { number: 'desc' } }) : null;
  const stored = (rev?.document?.settings ?? []);
  check(stored.find((x) => x.control === BL)?.authority === 'external_ignore' && stored.filter((x) => 'authority' in x).length === 1, `${label}: the revision stores the one authority that is not the default`, JSON.stringify(stored.filter((x) => 'authority' in x)));
  check(await panel.locator(`[data-testid="security-policy-setting-authority"][data-authority="external_ignore"]`).count() === 1, `${label}: the policy's settings show it`);
  await forgetStepUp(page);
  await panel.locator('[data-testid="security-policy-assign"] button[type="submit"]').click().catch(() => {});
  await confirmStepUp(page, label, 'assigning a security policy');
  const asg = panel.locator('[data-testid="security-policy-assignment"]');
  await asg.first().waitFor({ timeout: 20_000 }).catch(() => {});
  check(await asg.count() === 1, `${label}: the policy is assigned to the customer`);
  check(await asg.first().getAttribute('data-phase').catch(() => '') === 'active' && /In force/.test(await panel.locator('[data-testid="security-policy-assignment-phase"]').first().innerText().catch(() => '')), `${label}: an assignment with no dates is In force, in words`);
  await cleanCheck(page, `${label} security policy panel`, stepUp403);

  // 0.170 (sec.policy-rollout, §160): the panel says enforcement is not available, lists rollouts, and the
  // assign form previews a change without saving anything (an exclusion for one device: no second person needed).
  const form = panel.locator('[data-testid="security-policy-assign"]');
  check(/Enforcement is not available\..*signed approval path/.test(await panel.locator('[data-testid="policy-enforcement-note"]').first().innerText().catch(() => '')),
    `${label}: the policy says enforcement is not available and goes through the signed approval path`);
  await panel.locator('[data-testid="policy-rollouts"]').waitFor({ timeout: 20_000 }).catch(() => {});
  check(await panel.locator('[data-testid="policy-rollouts"]').count() === 1, `${label}: the policy lists its rollouts`);
  await form.locator('#sp-scope').selectOption('endpoint').catch(() => {});
  await form.locator(`#sp-target option[value="${f.main.id}"]`).waitFor({ state: 'attached', timeout: 20_000 }).catch(() => {});
  await form.locator('#sp-target').selectOption(f.main.id).catch(() => {});
  await form.locator('[data-testid="security-policy-exclude"]').check().catch(() => {});
  const rolloutsBefore = pol ? await prisma.securityPolicyRollout.count({ where: { policyId: pol.id } }) : -1;
  await form.locator('[data-testid="policy-rollout-preview"]').click().catch(() => {});
  const pvRes = form.locator('[data-testid="policy-rollout-preview-result"]');
  await pvRes.waitFor({ timeout: 20_000 }).catch(() => {});
  check(await pvRes.getAttribute('data-approval').catch(() => '') === 'not_needed' && /at most one device/.test(await form.locator('[data-testid="policy-rollout-approval"]').innerText().catch(() => ''))
      && await form.locator('[data-testid="policy-rollout-diff"]').count() === 1,
    `${label}: previewing an exclusion for one device shows its effect, and that no second person is needed`);
  check(pol && await prisma.securityPolicyRollout.count({ where: { policyId: pol.id } }) === rolloutsBefore, `${label}: the preview saved nothing`);
  await cleanCheck(page, `${label} security policy rollout preview`, stepUp403);
  await form.locator('[data-testid="security-policy-exclude"]').uncheck().catch(() => {});

  // 0.142 (sec.policy-schedule): one device, from two days ahead, in the browser's own time zone.
  await form.locator('#sp-scope').selectOption('endpoint').catch(() => {});
  await form.locator(`#sp-target option[value="${f.main.id}"]`).waitFor({ state: 'attached', timeout: 20_000 }).catch(() => {});
  await form.locator('#sp-target').selectOption(f.main.id).catch(() => {});
  const startsLocal = await page.evaluate(() => { const d = new Date(Date.now() + 2 * 86_400_000); const z = (n) => String(n).padStart(2, '0'); return `${d.getFullYear()}-${z(d.getMonth() + 1)}-${z(d.getDate())}T${z(d.getHours())}:${z(d.getMinutes())}`; });
  await form.locator('[data-testid="security-policy-starts"]').fill(startsLocal).catch(() => {});
  await cleanCheck(page, `${label} security policy schedule fields`, stepUp403);
  await forgetStepUp(page);
  await form.locator('button[type="submit"]').click().catch(() => {});
  await confirmStepUp(page, label, 'scheduling a security policy assignment');
  const schedRow = panel.locator('[data-testid="security-policy-assignment"][data-phase="scheduled"]');
  await schedRow.first().waitFor({ timeout: 20_000 }).catch(() => {});
  const schedDb = pol ? await prisma.securityPolicyAssignment.findFirst({ where: { policyId: pol.id, endpointId: f.main.id } }) : null;
  check(await schedRow.count() === 1 && !!schedDb?.startsAt && schedDb.startedAt === null && Math.abs(schedDb.startsAt.getTime() - (Date.now() + 2 * 86_400_000)) < 5 * 60_000,
    `${label}: a device assigned from two days ahead is stored with its start and listed as Scheduled`, JSON.stringify(schedDb));
  check(/Scheduled/.test(await schedRow.first().locator('xpath=ancestor::tr').innerText().catch(() => '')), `${label}: the schedule is shown in words`);

  // A recorded change, as the score sweep would write it (history only).
  if (pol) {
    const ago = Date.now() - 86_400_000;
    const first = await prisma.securityPolicyDrift.create({ data: { id: `ui${Date.now().toString(36)}a${vp}`, endpointId: f.main.id, tenantId: f.main.tenantId, customerId: f.main.customerId, policyId: pol.id, revision: 1, fromState: null, toState: 'compliant', at: new Date(ago - 3_600_000) } }).catch(() => null);
    if (first) await prisma.securityPolicyDrift.create({ data: { id: `ui${Date.now().toString(36)}b${vp}`, endpointId: f.main.id, tenantId: f.main.tenantId, customerId: f.main.customerId, policyId: pol.id, revision: 1, fromState: 'compliant', toState: 'not_compliant', previousId: first.id, at: new Date(ago) } }).catch(() => null);
  }
  await go(page, `/endpoints/${f.main.id}?tab=security`);
  const eff = page.locator('[data-testid="security-policy-effective-state"]');
  await eff.waitFor({ timeout: 20_000 }).catch(() => {});
  const effText = await eff.innerText().catch(() => '');
  check(['Conflict', 'Not compliant', 'Unknown', 'Excepted', 'Compliant'].includes(effText), `${label}: the device's Security tab draws its effective policy, in words`, effText);
  check(/Managed by Group Policy/.test(await page.locator(`[data-control="${BL}"] [data-testid="finding-authority"]`).first().innerText().catch(() => '')), `${label}: a finding Group Policy manages says so`);
  check(await page.locator(`[data-testid="security-policy-effective"] [data-control="${BL}"][data-compliance="external_ignored"]`).count() === 1
    && /Left to another authority/.test(await page.locator(`[data-testid="security-policy-effective"] [data-control="${BL}"]`).innerText().catch(() => '')), `${label}: the effective policy leaves it to Group Policy, in words`);
  check(/Changed from compliant to not compliant on/.test(await page.locator('[data-testid="security-policy-drift"]').innerText().catch(() => '')), `${label}: the effective policy shows the recorded change`);
  check(/Scheduled: .* Not in force yet\./.test(await page.locator('[data-testid="security-policy-upcoming"]').innerText().catch(() => '')), `${label}: the device's policy card lists the assignment scheduled to reach it`);
  // The scheduled assignment's first POST was answered 403 STEP_UP_REQUIRED on purpose (0.142; allowed here from 0.153).
  await cleanCheck(page, `${label} device security policy`, stepUp403);

  await go(page, '/security/compliance/policies');
  await pick.locator(`option[value="${f.A.id}"]`).waitFor({ state: 'attached', timeout: 20_000 }).catch(() => {});
  await pick.selectOption(f.A.id).catch(() => {});
  await page.locator(`[data-testid="security-policy-row"][data-id="${pol?.id}"]`).locator('xpath=ancestor::tr').locator('[data-testid="security-policy-open"]').click().catch(() => {});
  await panel.waitFor({ timeout: 20_000 }).catch(() => {});
  const devDrift = panel.locator('[data-testid="security-policy-device-drift"]');
  await devDrift.first().waitFor({ timeout: 20_000 }).catch(() => {});
  check((await devDrift.allInnerTexts().catch(() => [])).some((t) => /Changed from compliant/.test(t)), `${label}: the policy's Devices view shows the change`);
  const writes = [];
  // 0.142 left a second, scheduled assignment open; removing one ends exactly one (counted from here, 0.153).
  const openBefore = pol ? await prisma.securityPolicyAssignment.count({ where: { policyId: pol.id, endedAt: null } }) : -1;
  const onReq = (r) => { if (r.method() !== 'GET' && /\/api\/v1\/security\//.test(r.url())) writes.push(`${r.method()} ${new URL(r.url()).pathname}`); };
  page.on('request', onReq);
  await forgetStepUp(page);
  const remove = panel.locator('[data-testid="security-policy-unassign"]').first();
  await remove.waitFor({ timeout: 20_000 }).catch(() => {});
  await remove.click().catch(() => {});
  const ask = page.getByRole('alertdialog').or(page.getByRole('dialog')).first();
  await ask.waitFor({ timeout: 10_000 }).catch(() => {});
  check(/Remove this assignment/.test(await ask.innerText().catch(() => '')), `${label}: Remove asks first`);
  await ask.getByRole('button', { name: 'Cancel' }).click().catch(() => {});
  await sleep(300);
  check(writes.length === 0, `${label}: cancelling removes nothing`, writes.join(', '));
  await remove.click().catch(() => {});
  await ask.waitFor({ timeout: 10_000 }).catch(() => {});
  await ask.getByRole('button', { name: 'Remove' }).click().catch(() => {});
  await sleep(1500);
  page.off('request', onReq);
  check(!(await stepUpDialog(page).isVisible().catch(() => false)), `${label}: removing an assignment never asks to confirm it is you`);
  const open = pol ? await prisma.securityPolicyAssignment.count({ where: { policyId: pol.id, endedAt: null } }) : -1;
  check(openBefore >= 1 && open === openBefore - 1 && writes.length === 1 && /\/security\/policies\/assignments\/[^/]+\/remove$/.test(writes[0] ?? ''), `${label}: confirming removes it with one request`, `${openBefore} → ${open}; ${writes.join(', ')}`);
}

/**
 * 0.125 (sec.vulnerabilities): the Vulnerabilities page counts computers by
 * exposure, says in one line that the feeds are off, offers both exports and
 * writes nothing; the device's Security tab has its Vulnerabilities card;
 * the feed settings show both feeds Off with a Switch on button, and opening
 * the page switches nothing on.
 *
 * 0.143 (§135): four feeds, all Off; the page says builds are not matched
 * while the guide is off; the KEV changes view says recording is held with
 * the KEV feed off; the Accepted risks view; and, for a CVE on the main
 * device (its scan and agent version set for this block, then put back),
 * the Accept risk dialog asks for the KEV acknowledgement (the KEV status
 * is unknown with the feed off) and is cancelled: nothing is written.
 */
async function vulnerabilitiesUi(page, f, vp, label) {
  const savedEp = await prisma.endpoint.findUnique({ where: { id: f.main.id }, select: { agentVersion: true } });
  const savedInv = await prisma.endpointInventory.findUnique({ where: { endpointId: f.main.id }, select: { pendingUpdates: true, pendingUpdateCount: true, updatesCheckedAt: true } });
  const UI_CVE = 'CVE-2026-71001';
  await prisma.endpoint.update({ where: { id: f.main.id }, data: { agentVersion: '0.143.0' } });
  await prisma.endpointInventory.update({ where: { endpointId: f.main.id }, data: { pendingUpdates: [{ title: 'Cumulative update KB5071001', kb: 'KB5071001', severity: 'Critical', sizeBytes: 1, cves: [UI_CVE] }], pendingUpdateCount: 1, updatesCheckedAt: new Date() } }).catch(() => {});
  try {
  const writes = [];
  const onReq = (r) => { if (r.method() !== 'GET' && /\/api\/v1\//.test(r.url()) && !isPresenceBeat(r) && !/\/api\/v1\/me\/navigation\//.test(new URL(r.url()).pathname)) writes.push(`${r.method()} ${new URL(r.url()).pathname}`); };
  page.on('request', onReq);
  await go(page, '/security/compliance/vulnerabilities');
  const sum = page.locator('[data-testid="vulnerabilities-summary"]');
  await sum.waitFor({ timeout: 20_000 }).catch(() => {});
  const states = await sum.locator('[data-state]').evaluateAll((els) => els.map((e) => [e.getAttribute('data-state'), e.querySelector('[data-tone]')?.textContent ?? '']));
  check(states.length === 4 && states.every(([, w]) => w.length > 0) && states.some(([s, w]) => s === 'unknown' && w === 'Unknown'), `${label}: Vulnerabilities counts computers in four states, each in words, Unknown apart`, JSON.stringify(states));
  const line = await page.locator('[data-testid="vulnerability-feeds-line"]').innerText().catch(() => '');
  // 0.148 added the NVD third-party matches to the list (fixed in 0.153).
  check(/feeds \(CISA KEV, FIRST EPSS, NVD, the Microsoft Security Update Guide, NVD third-party application matches and OSV\.dev distribution advisories\) are off/.test(line), `${label}: with every feed off the page says so in one line`, line);
  check(await page.locator('[data-testid="vulnerabilities-export"] button').count() === 2, `${label}: CSV and JSON exports are offered`);
  const builds = await page.locator('[data-testid="vulnerabilities-builds"]').innerText().catch(() => '');
  check(/never "no match"/.test(builds), `${label}: with the guide off, builds are said to be Unknown, never "no match"`, builds);
  const cveBtn = page.locator('[data-testid="vulnerability-cve"]', { hasText: UI_CVE });
  if (await cveBtn.count()) {
    await cveBtn.first().click();
    const accept = page.locator('[data-testid="vulnerability-detail"] [data-testid="vulnerability-accept"]').first();
    await accept.waitFor({ timeout: 15_000 }).catch(() => {});
    check(await accept.count() > 0, `${label}: an exposed device in a CVE's detail offers Accept risk`);
    await accept.click().catch(() => {});
    const dlg = page.locator('[data-testid="vuln-accept-dialog"]');
    await dlg.waitFor({ timeout: 10_000 }).catch(() => {});
    check(await dlg.locator('[data-testid="vuln-accept-kev"]').count() === 1, `${label}: with the KEV feed off the dialog asks to acknowledge the CVE may be exploited`);
    await page.locator('[data-testid="vuln-accept-reason"]').fill('Testing the dialog').catch(() => {});
    check(await page.locator('[data-testid="vuln-accept-confirm"]').isDisabled().catch(() => false), `${label}: Accept risk stays disabled until the acknowledgement is ticked`);
    await cleanCheck(page, `${label} vulnerability accept dialog`);
    await dlg.getByRole('button', { name: 'Cancel' }).click().catch(() => {});
  } else check(false, `${label}: the main device's CVE is listed`, UI_CVE);
  if (vp === 'phone') await noSideScroll(page, `${label} vulnerabilities`);
  await cleanCheck(page, `${label} vulnerabilities`);
  await page.getByRole('button', { name: 'By device' }).click().catch(() => {});
  await page.locator('[data-testid="vulnerable-device-state"]').first().waitFor({ timeout: 20_000 }).catch(() => {});
  check(await page.locator('[data-testid="vulnerable-device-state"]').count() > 0, `${label}: the By device view lists devices with their exposure`);
  await cleanCheck(page, `${label} vulnerabilities by computer`);
  await page.getByRole('button', { name: 'KEV changes' }).click().catch(() => {});
  await page.locator('[data-testid="kev-changes-held"]').waitFor({ timeout: 20_000 }).catch(() => {});
  check(/KEV feed is off/.test(await page.locator('[data-testid="kev-changes-held"]').innerText().catch(() => '')), `${label}: KEV changes say recording is held while the KEV feed is off`);
  await cleanCheck(page, `${label} vulnerabilities KEV changes`);
  await page.getByRole('button', { name: 'Accepted risks' }).click().catch(() => {});
  await page.locator('[data-testid="vuln-exceptions"]').waitFor({ timeout: 20_000 }).catch(() => {});
  check(await page.locator('[data-testid="vuln-exceptions"]').isVisible().catch(() => false), `${label}: the Accepted risks view opens`);
  await cleanCheck(page, `${label} vulnerabilities accepted risks`);
  // 0.148 (§140): the third-party view, off by default: the feed says so and no device is "no possible match found".
  await page.getByRole('button', { name: 'Third-party (possible)' }).click().catch(() => {});
  await page.locator('[data-testid="third-party-feed"]').waitFor({ timeout: 20_000 }).catch(() => {});
  check(/Feed off/.test(await page.locator('[data-testid="third-party-feed"]').innerText().catch(() => '')) && /No possible match found: 0/.test(await page.locator('[data-testid="third-party-summary"]').innerText().catch(() => '')),
    `${label}: the Third-party (possible) view says its feed is off and counts nothing as "no possible match"`);
  check(await page.locator('[data-testid="third-party-export"] button').count() === 2, `${label}: the third-party view offers CSV and JSON exports (0.152)`);
  // 0.157 (§149): the distribution advisory line, off by default: it says a backported fix is not seen, and nothing is listed as fixed by the distribution.
  check(await page.locator('[data-testid="third-party-distro"]').getAttribute('data-enabled').catch(() => '') === 'no'
    && /Distribution advisories off/.test(await page.locator('[data-testid="third-party-distro"]').innerText().catch(() => ''))
    && /every possible match stays as the NVD gave it/.test(await page.locator('[data-testid="third-party-distro"]').innerText().catch(() => ''))
    && await page.locator('[data-testid="third-party-withdrawn"]').count() === 0,
  `${label}: the third-party view says distribution advisories are off and lists nothing as fixed by the distribution`);
  await cleanCheck(page, `${label} vulnerabilities third-party`);
  await go(page, `/endpoints/${f.main.id}?tab=security`);
  const card = page.locator('[data-testid="device-vulnerabilities-state"]');
  await card.waitFor({ timeout: 20_000 }).catch(() => {});
  check(['exposed', 'none_reported', 'unknown', 'not_applicable'].includes(await card.getAttribute('data-state').catch(() => '')), `${label}: the device's Security tab has its Vulnerabilities card`);
  const tp = page.locator('[data-testid="device-third-party-state"]');
  await tp.waitFor({ timeout: 20_000 }).catch(() => {});
  check(await tp.getAttribute('data-reason').catch(() => '') === 'feed_off', `${label}: the device's third-party card is Unknown while its feed is off`);
  await go(page, '/settings/security/vulnerability-feeds');
  const kev = page.locator('[data-testid="vulnerability-feed-kev-state"]');
  await kev.waitFor({ timeout: 20_000 }).catch(() => {});
  const offs = [];
  for (const fd of ['kev', 'epss', 'nvd', 'msrc', 'apps', 'osv']) offs.push(await page.locator(`[data-testid="vulnerability-feed-${fd}-state"]`).innerText().catch(() => ''));
  check(offs.every((x) => x === 'Off'), `${label}: all six feeds are Off by default (0.148: apps; 0.157: osv)`, offs.join(','));
  check(await page.getByRole('button', { name: /^Switch on/ }).count() === 6, `${label}: each feed offers Switch on`);
  // 0.157 (§149): the distribution advisory feed says where it goes and that it needs the third-party feed.
  check(/api\.osv\.dev/.test(await page.locator('[data-testid="vulnerability-feed-osv"]').innerText().catch(() => '')) && /Needs the third-party application feed on/.test(await page.locator('[data-testid="vulnerability-feed-osv"]').innerText().catch(() => '')),
    `${label}: the distribution advisory feed names api.osv.dev and says it needs the third-party feed`);
  // 0.147 (§139): the NVD API key card, write-only: Not set, an empty password field, Save disabled until typed, no Clear.
  const nvdKey = await page.locator('[data-testid="nvd-key-state"]').innerText().catch(() => '');
  check(nvdKey === 'Not set' && (await page.locator('#nvd-key-input').getAttribute('type').catch(() => '')) === 'password' && (await page.locator('#nvd-key-input').inputValue().catch(() => 'x')) === ''
    && await page.getByRole('button', { name: /^Save key/ }).isDisabled().catch(() => false) && await page.getByRole('button', { name: 'Clear key' }).count() === 0,
    `${label}: the NVD API key card says Not set, with an empty password field and nothing to clear`, nvdKey);
  if (vp === 'phone') await noSideScroll(page, `${label} vulnerability feeds`);
  await cleanCheck(page, `${label} vulnerability feeds`);
  page.off('request', onReq);
  check(writes.length === 0, `${label}: the pages write nothing and switch nothing on`, writes.join(', '));
  } finally {
    await prisma.endpoint.update({ where: { id: f.main.id }, data: { agentVersion: savedEp?.agentVersion ?? null } }).catch(() => {});
    if (savedInv) await prisma.endpointInventory.update({ where: { endpointId: f.main.id }, data: { pendingUpdates: savedInv.pendingUpdates ?? Prisma.DbNull, pendingUpdateCount: savedInv.pendingUpdateCount, updatesCheckedAt: savedInv.updatesCheckedAt } }).catch(() => {});
  }
}

/**
 * 0.132 (§124): Security webhooks. A customer starts with none; adding one
 * needs a fresh sign-in, offers the four events (all ticked), generates a
 * secret in the browser and never shows the URL or the secret again;
 * switching it off asks nothing, and deleting asks first and keeps the row.
 * The sweep is off, and the address is a closed loopback port: nothing is
 * sent.
 */
/**
 * 0.133 (§125): the Security policy drift monitor kind on Settings → Monitoring.
 * Opening the New monitor form and choosing the kind shows its two fields
 * (the grace period, default 24 hours, and conflicts, ticked) and the hint
 * that unknown compliance never raises or clears it. Nothing is saved: the
 * form is opened and closed, and the suite counts no write.
 */
async function monitoringDriftKindUi(page, f, vp, label) {
  const writes = [];
  const onReq = (r) => { if (r.method() !== 'GET' && /\/api\/v1\/monitoring/.test(r.url())) writes.push(`${r.method()} ${r.url()}`); };
  page.on('request', onReq);
  try {
    await go(page, `/settings/monitoring?businessId=${f.A.id}`);
    await page.getByRole('button', { name: 'New monitor' }).click().catch(() => {});
    const box = page.locator('[data-testid="mon-new"]');
    await box.waitFor({ timeout: 15_000 }).catch(() => {});
    const kinds = await box.locator('[data-testid="mon-new-kind"] option').evaluateAll((els) => els.map((e) => e.value)).catch(() => []);
    check(kinds.includes('SECURITY_POLICY_DRIFT'), `${label}: the New monitor form offers Security policy drift`, kinds.join(','));
    await box.locator('[data-testid="mon-new-kind"]').selectOption('SECURITY_POLICY_DRIFT').catch(() => {});
    const hours = box.getByLabel('Hours out of compliance before alerting');
    const conflicts = box.getByLabel('Also alert when assignments are in conflict');
    check(await hours.inputValue().catch(() => '') === '24' && await conflicts.isChecked().catch(() => false),
      `${label}: drift's fields default to 24 hours, conflicts ticked`);
    // 0.142 (sec.policy-drift-grouping): grouping is offered, labelled, and off (empty) by default.
    const grp = box.getByLabel('Group into one alert from this many devices on one policy (optional, 2–1000)');
    const grpMin = box.getByLabel('While grouping, wait this many minutes before notifying for one device (optional, default 60)');
    check(await grp.count() === 1 && await grp.inputValue().catch(() => 'x') === '' && await grpMin.inputValue().catch(() => 'x') === '',
      `${label}: drift's grouping fields are offered, labelled and empty (off) by default`);
    const text = await box.innerText().catch(() => '');
    check(/Unknown or not recently checked compliance never raises it and never clears it/.test(text) && /names the policy by id only/.test(text),
      `${label}: the hint says unknown compliance never raises or clears it, and the policy is named by id`, text.slice(0, 300));
    // The pointer is left on New monitor after the click; its hover shade is not the page at rest, which is what
    // every go() scan measures. Move it off before axe looks.
    await page.mouse.move(0, 0).catch(() => {});
    await sleep(200);
    const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}` }]);
    check(found.length === 0, `${label}: axe finds nothing on the open drift monitor form`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    if (vp === 'phone') await noSideScroll(page, `${label} monitor form`);
    await page.getByRole('button', { name: 'New monitor' }).click().catch(() => {});
    await sleep(300);
    check(writes.length === 0, `${label}: choosing the kind saves nothing`, writes.join(', '));
    await cleanCheck(page, `${label} drift monitor form`);
  } finally { page.off('request', onReq); }
}

/**
 * 0.135 (sec.reports-customer-branding, sec.reports-scheduled-exports, §127):
 * the customer's report branding card on its page (a Platform Admin sees it),
 * whose preview is the chosen file's own bytes (a blob: URL) with nothing
 * uploaded until asked; and the schedule form's format choice and findings
 * filters for the Center's two exports. Nothing here saves anything.
 */
async function customerBrandingUi(page, f, vp, label) {
  const writes = [];
  const onReq = (r) => { if (r.method() !== 'GET' && /\/api\/v1\/(report-branding|reports\/schedules)/.test(r.url())) writes.push(`${r.method()} ${r.url()}`); };
  page.on('request', onReq);
  try {
    await go(page, `/businesses/${f.A.id}`);
    const card = page.locator('[data-testid="customer-report-branding"]');
    await card.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await card.isVisible().catch(() => false) && await card.locator('#customer-branding-name').count() === 1 && await card.locator('#customer-branding-logo[accept="image/png,image/jpeg"]').count() === 1,
      `${label}: the customer's page has its report branding card (name, PNG or JPEG logo)`);
    check(/No logo on file/.test(await card.getByTestId('customer-branding-logo-state').innerText().catch(() => '')) && /never loaded from a web address/.test(await card.innerText().catch(() => '')),
      `${label}: it says no logo is on file, and that a logo is never a web address`);
    const tiny = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64');
    await card.locator('#customer-branding-logo').setInputFiles({ name: 'logo.png', mimeType: 'image/png', buffer: tiny }).catch(() => {});
    const prev = card.locator('[data-testid="customer-branding-preview"] img');
    await prev.waitFor({ timeout: 10_000 }).catch(() => {});
    check(/^blob:/.test(await prev.getAttribute('src').catch(() => '') ?? '') && (await prev.getAttribute('alt').catch(() => '') ?? '').length > 0,
      `${label}: choosing a file previews it from its own bytes (a blob: URL, with alt text)`);
    await page.mouse.move(0, 0).catch(() => {});
    await sleep(200);
    const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}` }]);
    check(found.length === 0, `${label}: axe finds nothing on the card with a preview`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    await card.getByRole('button', { name: 'Clear' }).click().catch(() => {});
    await sleep(200);
    check(await card.locator('[data-testid="customer-branding-preview"]').count() === 0, `${label}: Clear drops the preview`);
    if (vp === 'phone') await noSideScroll(page, `${label} customer report branding`);

    await go(page, '/reports/schedules');
    await page.locator('#sched-business').selectOption(f.A.id).catch(() => {});
    const form = page.locator('[data-testid="report-schedule-form"]');
    await form.waitFor({ timeout: 15_000 }).catch(() => {});
    const reports = await form.locator('#sf-report option').evaluateAll((els) => els.map((e) => e.value)).catch(() => []);
    check(reports.includes('security-findings') && reports.includes('security-devices'), `${label}: the schedule form offers the Center's findings and device-score exports`, reports.join(','));
    await form.locator('#sf-report').selectOption('security-findings').catch(() => {});
    const fmt = form.locator('[data-testid="schedule-format"]');
    const formats = await fmt.locator('option').evaluateAll((els) => els.map((e) => e.value)).catch(() => []);
    check(JSON.stringify(formats) === '["csv","json"]' && await fmt.inputValue().catch(() => '') === 'csv', `${label}: findings are CSV (the default) or JSON`, formats.join(','));
    check(await form.locator('[data-testid="schedule-findings-filters"] select').count() === 4, `${label}: with the status, severity, category and (0.138) control filters`);
    await fmt.selectOption('json').catch(() => {});
    await form.locator('#sf-report').selectOption('security-devices').catch(() => {});
    check(await form.locator('[data-testid="schedule-findings-filters"]').count() === 0 && await fmt.inputValue().catch(() => '') === 'csv', `${label}: device scores take no filters, and a new report starts at its own default format`);
    await page.mouse.move(0, 0).catch(() => {});
    await sleep(200);
    const found2 = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}` }]);
    check(found2.length === 0, `${label}: axe finds nothing on the schedule form with an export chosen`, found2.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    await form.locator('#sf-report').selectOption('patch-compliance').catch(() => {});
    if (vp === 'phone') await noSideScroll(page, `${label} schedule export form`);
    check(writes.length === 0, `${label}: previewing and choosing save nothing`, writes.join(', '));
    await cleanCheck(page, `${label} customer branding and export schedule form`);
  } finally { page.off('request', onReq); }
}

/**
 * 0.138 (§130; sec.reports-export-schedule-link, sec.reports-schedule-control-filter,
 * ux.button-hover-contrast). As the Platform Admin, at both widths and in both themes:
 *   - the findings page draws "Schedule this export" once the server said may.create; its
 *     link carries the view's filters and a format, and opening it fills the schedule form
 *     (report, format, status, severity, category, control, the file attached) and saves
 *     nothing; unknown values in the address are dropped (a control once the catalog is read);
 *   - the control picker offers the catalog (narrowed by category), and a stored control
 *     round-trips into Edit and is named by its title in the list;
 *   - a hovered primary button (Create, enabled by ticking a recipient) is the --primary-hover
 *     shade, at least 4.5:1 with its ink from the computed colours, and axe finds nothing
 *     while it is hovered;
 *   - the device-score list draws the same link for its export.
 */
async function scheduleExportLinkUi(page, f, vp, label) {
  const writes = [];
  const onReq = (r) => { if (r.method() !== 'GET' && /\/api\/v1\//.test(r.url()) && !isPresenceBeat(r) && !/\/api\/v1\/me\/navigation\//.test(new URL(r.url()).pathname)) writes.push(`${r.method()} ${new URL(r.url()).pathname}`); };
  const ctl = 'win.bitlocker.os_volume';
  const stored = await prisma.reportSchedule.create({ data: {
    tenantId: f.A.tenantId, customerId: f.A.id, report: 'security-findings', params: { category: 'encryption', controlId: ctl }, frequency: 'weekly', dayOfWeek: 5, time: '06:15', timeZone: 'UTC',
    attachCsv: true, format: 'json', recipientIds: [f.c.recipient.id], ownerId: f.admin.id, enabled: false, nextRunAt: null,
  } });
  page.on('request', onReq);
  try {
    await go(page, `/security/compliance/findings?customerId=${f.A.id}&status=fail&severity=critical&category=encryption&controlId=${ctl}`);
    const link = page.locator('[data-testid="security-findings-schedule"]');
    await link.waitFor({ timeout: 20_000 }).catch(() => {});
    const href = await link.getAttribute('href').catch(() => null) ?? '';
    const q = Object.fromEntries(new URLSearchParams(href.split('?')[1] ?? ''));
    check(href.startsWith('/reports/schedules?') && JSON.stringify(q) === JSON.stringify({ report: 'security-findings', businessId: f.A.id, status: 'fail', severity: 'critical', category: 'encryption', controlId: ctl, format: 'csv', from: 'export' }),
      `${label}: the findings page offers Schedule this export, carrying the view's filters and a format`, href);
    await link.click().catch(() => {});
    await page.waitForURL((u) => u.pathname === '/reports/schedules', { timeout: 15_000 }).catch(() => {});
    await hydrated(page); await settled(page);
    const form = page.locator('[data-testid="report-schedule-form"]');
    await form.waitFor({ timeout: 15_000 }).catch(() => {});
    const catalogRead = () => page.waitForFunction(() => (document.querySelector('#sf-control')?.querySelectorAll('option').length ?? 0) > 2, null, { timeout: 15_000 }).catch(() => {});
    await catalogRead();
    const val = async (sel) => form.locator(sel).inputValue().catch(() => null);
    const got = { business: await page.locator('#sched-business').inputValue().catch(() => null), report: await val('#sf-report'), format: await val('[data-testid="schedule-format"]'), status: await val('#sf-status'), severity: await val('#sf-severity'), category: await val('#sf-category'), control: await val('#sf-control'), attach: await form.locator('[data-testid="schedule-attach"]').isChecked().catch(() => null) };
    check(JSON.stringify(got) === JSON.stringify({ business: f.A.id, report: 'security-findings', format: 'csv', status: 'fail', severity: 'critical', category: 'encryption', control: ctl, attach: true }),
      `${label}: opening it fills the schedule form with the report, format, filters and control, the file attached`, JSON.stringify(got));
    check(await page.locator('[data-testid="schedule-prefill"]').isVisible().catch(() => false), `${label}: and says it was prefilled`);
    const opts = await form.locator('#sf-control option').evaluateAll((els) => els.map((e) => e.value)).catch(() => []);
    check(opts[0] === '' && opts.includes(ctl) && !opts.includes('win.defender.tamper') && opts.length > 2, `${label}: the control picker offers the catalog, narrowed to the chosen category`, opts.join(','));
    await form.locator('#sf-category').selectOption('').catch(() => {});
    const all = await form.locator('#sf-control option').evaluateAll((els) => els.map((e) => e.value)).catch(() => []);
    check(all.includes('win.defender.tamper') && all.length > opts.length && await val('#sf-control') === ctl, `${label}: with every category it offers every control and keeps the one chosen`, String(all.length));
    await form.locator('#sf-category').selectOption('network').catch(() => {});
    check(await val('#sf-control') === '', `${label}: choosing another category drops a control outside it`);

    // Unknown values in the address are dropped (the control once the catalog is read); never kept, never sent.
    await go(page, `/reports/schedules?report=security-findings&businessId=${f.A.id}&controlId=win.made.up&status=nope&format=xml&from=export`);
    await form.waitFor({ timeout: 15_000 }).catch(() => {});
    await catalogRead();
    await sleep(300);
    const junk = { report: await val('#sf-report'), format: await val('[data-testid="schedule-format"]'), status: await val('#sf-status'), control: await val('#sf-control') };
    check(JSON.stringify(junk) === JSON.stringify({ report: 'security-findings', format: 'csv', status: '', control: '' }), `${label}: unknown values in the address are dropped, never kept`, JSON.stringify(junk));

    // The stored control round-trips into Edit, and the list names it by its title.
    const row = page.locator('[data-testid="report-schedules"] .rounded-md.border').filter({ hasText: /06:15/ }).first();
    await row.getByRole('button', { name: 'Edit' }).click().catch(() => {});
    await sleep(300);
    const ed = { report: await val('#sf-report'), format: await val('[data-testid="schedule-format"]'), category: await val('#sf-category'), control: await val('#sf-control') };
    check(JSON.stringify(ed) === JSON.stringify({ report: 'security-findings', format: 'json', category: 'encryption', control: ctl }), `${label}: a stored control round-trips into Edit`, JSON.stringify(ed));
    const rowText = await row.innerText().catch(() => '');
    check(/BitLocker/i.test(rowText) && !rowText.includes(ctl), `${label}: and the list names the control by its title, not its id`, rowText.slice(0, 300));
    await form.getByRole('button', { name: 'Cancel' }).click().catch(() => {});

    // ux.button-hover-contrast: a hovered primary button, with its ink, in this theme.
    await form.locator('label').filter({ hasText: f.c.recipient.address }).locator('input[type=checkbox]').check().catch(() => {});
    const create = form.getByRole('button', { name: /^Create/ });
    await create.hover().catch(() => {});
    await sleep(400);
    const colours = await create.evaluate((el) => { const cs = getComputedStyle(el); return { bg: cs.backgroundColor, fg: cs.color, disabled: el.disabled, dark: document.documentElement.classList.contains('dark') }; }).catch(() => null);
    const parse = (c) => (c?.match(/[\d.]+/g) ?? []).slice(0, 3).map(Number);
    const lin = (x) => { x /= 255; return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4; };
    const lumOf = ([r, g, b]) => 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
    const ratioOf = (a, b) => { const [x, y] = [lumOf(a), lumOf(b)].sort((m, n) => n - m); return (x + 0.05) / (y + 0.05); };
    const hov = colours ? ratioOf(parse(colours.bg), parse(colours.fg)) : 0;
    // --primary-hover: #1D4ED8 in light, #3B82F6 in dark.
    const want = colours?.dark ? [59, 130, 246] : [29, 78, 216];
    check(!!colours && colours.disabled === false && hov >= 4.5 && parse(colours.bg).every((x, i) => Math.abs(x - want[i]) <= 2),
      `${label}: a hovered primary button is the --primary-hover shade, at least 4.5:1 with its ink`, `${JSON.stringify(colours)} ${hov.toFixed(2)}:1`);
    const found = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}` }]);
    check(found.length === 0, `${label}: axe finds nothing with the primary button hovered`, found.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
    await page.mouse.move(0, 0).catch(() => {});
    if (vp === 'phone') await noSideScroll(page, `${label} schedule export form`);

    // The device-score list draws the same link for its own export.
    await go(page, `/security/compliance?customerId=${f.A.id}`);
    const dlink = page.locator('[data-testid="security-devices-schedule"]');
    await dlink.waitFor({ timeout: 20_000 }).catch(() => {});
    const dq = Object.fromEntries(new URLSearchParams((await dlink.getAttribute('href').catch(() => '') ?? '').split('?')[1] ?? ''));
    check(JSON.stringify(dq) === JSON.stringify({ report: 'security-devices', businessId: f.A.id, format: 'csv', from: 'export' }), `${label}: the device-score list offers Schedule this export for its export, with no filters`, JSON.stringify(dq));
    // 0.146 (§138): the Vulnerabilities page links its two exports, and the form fills their one filter.
    await go(page, `/security/compliance/vulnerabilities?customerId=${f.A.id}&kev=only`);
    const vlink = page.locator('[data-testid="vulnerabilities-schedule"]');
    await vlink.waitFor({ timeout: 20_000 }).catch(() => {});
    const vq = Object.fromEntries(new URLSearchParams((await vlink.getAttribute('href').catch(() => '') ?? '').split('?')[1] ?? ''));
    check(JSON.stringify(vq) === JSON.stringify({ report: 'security-vulnerabilities', businessId: f.A.id, kev: 'only', format: 'csv', from: 'export' }), `${label}: the Vulnerabilities page offers Schedule this export with its KEV filter`, JSON.stringify(vq));
    await go(page, `/reports/schedules?report=security-vulnerable-devices&businessId=${f.A.id}&state=unknown&format=json&from=export`);
    await form.waitFor({ timeout: 15_000 }).catch(() => {});
    await sleep(300);
    const vf = { report: await val('#sf-report'), format: await val('[data-testid="schedule-format"]'), state: await form.locator('[data-testid="schedule-state"]').inputValue().catch(() => null) };
    check(JSON.stringify(vf) === JSON.stringify({ report: 'security-vulnerable-devices', format: 'json', state: 'unknown' }), `${label}: a vulnerability export prefill fills the report, format and exposure state`, JSON.stringify(vf));
    await cleanCheck(page, `${label} vulnerability export schedule form`);
    // 0.152 (§144, sec.vuln-third-party-exports): the third-party view links each grouping's export, and the form fills its state.
    await go(page, `/security/compliance/vulnerabilities?customerId=${f.A.id}`);
    await page.getByRole('button', { name: 'Third-party (possible)' }).click().catch(() => {});
    const plink = page.locator('[data-testid="third-party-schedule"]');
    await plink.waitFor({ timeout: 20_000 }).catch(() => {});
    const pq = Object.fromEntries(new URLSearchParams((await plink.getAttribute('href').catch(() => '') ?? '').split('?')[1] ?? ''));
    check(JSON.stringify(pq) === JSON.stringify({ report: 'security-third-party', businessId: f.A.id, format: 'csv', from: 'export' }), `${label}: the third-party view offers Schedule this export for its products, with no filter`, JSON.stringify(pq));
    await page.locator('[data-testid="third-party-vulnerabilities"]').getByRole('button', { name: 'By device' }).click().catch(() => {});
    await page.locator('[data-testid="third-party-state"]').selectOption('unknown').catch(() => {});
    const dlk = page.locator('[data-testid="third-party-devices-schedule"]');
    await dlk.waitFor({ timeout: 20_000 }).catch(() => {});
    await sleep(300);
    const tpq = Object.fromEntries(new URLSearchParams((await dlk.getAttribute('href').catch(() => '') ?? '').split('?')[1] ?? ''));
    check(JSON.stringify(tpq) === JSON.stringify({ report: 'security-third-party-devices', businessId: f.A.id, state: 'unknown', format: 'csv', from: 'export' }), `${label}: and for its devices, with the state`, JSON.stringify(tpq));
    check(await page.locator('[data-testid="third-party-devices-export"] button').count() === 2, `${label}: the third-party devices offer CSV and JSON exports`);
    await go(page, `/reports/schedules?report=security-third-party-devices&businessId=${f.A.id}&state=possible&format=json&from=export`);
    await form.waitFor({ timeout: 15_000 }).catch(() => {});
    await sleep(300);
    const tpf = { report: await val('#sf-report'), format: await val('[data-testid="schedule-format"]'), state: await form.locator('[data-testid="schedule-app-state"]').inputValue().catch(() => null) };
    check(JSON.stringify(tpf) === JSON.stringify({ report: 'security-third-party-devices', format: 'json', state: 'possible' }), `${label}: a third-party export prefill fills the report, format and state`, JSON.stringify(tpf));
    check(/possible match/.test(await form.locator('[data-testid="schedule-third-party-note"]').innerText().catch(() => '')), `${label}: the form says every row is a possible match`);
    await cleanCheck(page, `${label} third-party export schedule form`);
    // 0.146 (sec.rollup-tenant-views): at a tenant's level the devices and Download PDF are drawn.
    await go(page, `/security/compliance?tenantId=${f.tenant.id}`);
    await page.locator('[data-testid="security-report-pdf"]').waitFor({ timeout: 20_000 }).catch(() => {});
    check(await page.locator('[data-testid="security-report-pdf"]').isVisible().catch(() => false) && await page.locator('[data-testid="security-device-link"]').count() > 0,
      `${label}: a tenant's level lists its devices and offers Download PDF`);
    // 0.150 (§142, sec.reports-schedule-tenant-level): a schedule may name a tenant (a Platform Admin's), so the
    // links are drawn there on the server's may.create, carrying the tenant and never a business.
    const tlink = page.locator('[data-testid="security-report-schedule"]');
    await tlink.waitFor({ timeout: 20_000 }).catch(() => {});
    const tq = Object.fromEntries(new URLSearchParams((await tlink.getAttribute('href').catch(() => '') ?? '').split('?')[1] ?? ''));
    const tdq = Object.fromEntries(new URLSearchParams((await page.locator('[data-testid="security-devices-schedule"]').getAttribute('href').catch(() => '') ?? '').split('?')[1] ?? ''));
    check(JSON.stringify(tq) === JSON.stringify({ report: 'security-summary', tenantId: f.tenant.id, format: 'pdf', from: 'export' })
      && JSON.stringify(tdq) === JSON.stringify({ report: 'security-devices', tenantId: f.tenant.id, format: 'csv', from: 'export' }),
      `${label}: a tenant's level links its schedule with the tenant`, `${JSON.stringify(tq)} ${JSON.stringify(tdq)}`);
    await cleanCheck(page, `${label} security tenant level`);
    await tlink.click().catch(() => {});
    await page.waitForURL((u) => u.pathname === '/reports/schedules', { timeout: 15_000 }).catch(() => {});
    await hydrated(page); await settled(page);
    await form.waitFor({ timeout: 15_000 }).catch(() => {});
    await sleep(300);
    const reports = await form.locator('#sf-report option').evaluateAll((els) => els.map((e) => e.value)).catch(() => []);
    const tf = { picked: await page.locator('#sched-business').inputValue().catch(() => null), report: await val('#sf-report'), format: await val('[data-testid="schedule-format"]') };
    // The summary is PDF only, and the form draws no format choice for a report with one format (fixed in 0.153).
    check(JSON.stringify(tf) === JSON.stringify({ picked: `t:${f.tenant.id}`, report: 'security-summary', format: null })
      && JSON.stringify([...reports].sort()) === JSON.stringify(['security-devices', 'security-findings', 'security-summary']),
      `${label}: opening it picks the tenant and offers only the three tenant-level reports`, `${JSON.stringify(tf)} ${reports.join(',')}`);
    await cleanCheck(page, `${label} tenant schedule form`);
    check(writes.length === 0, `${label}: the links, the prefill, the picker and hovering save nothing`, writes.join(', '));
    await cleanCheck(page, `${label} schedule this export`);
  } finally {
    page.off('request', onReq);
    await prisma.reportSchedule.delete({ where: { id: stored.id } }).catch(() => {});
  }
}

async function securityWebhooksUi(page, f, vp, label) {
  await go(page, '/security/compliance/webhooks');
  await page.locator('[data-testid="security-webhooks-page"]').waitFor({ timeout: 20_000 }).catch(() => {});
  const pick = page.locator('[data-testid="security-webhooks-customer"]');
  await pick.locator(`option[value="${f.A.id}"]`).waitFor({ state: 'attached', timeout: 20_000 }).catch(() => {});
  await pick.selectOption(f.A.id).catch(() => {});
  await page.getByText('Nothing is sent until you add one').waitFor({ timeout: 20_000 }).catch(() => {});
  check(await page.locator('[data-testid="security-webhook-row"]').count() === 0 && await page.getByText('Nothing is sent until you add one').count() === 1, `${label}: Security webhooks: a customer starts with none, and the page says nothing is sent`);
  if (vp === 'phone') await noSideScroll(page, `${label} security webhooks`);
  await cleanCheck(page, `${label} security webhooks`);
  await page.locator('[data-testid="security-webhook-add"]').click().catch(() => {});
  const form = page.locator('[data-testid="security-webhook-form"]');
  await form.waitFor({ timeout: 10_000 }).catch(() => {});
  const ticked = await form.locator('input[type="checkbox"]').evaluateAll((els) => els.map((e) => e.checked)).catch(() => []);
  check(ticked.length === 8 && ticked.every(Boolean), `${label}: the form offers the eight events, all ticked`, JSON.stringify(ticked));
  // 0.134 (§126): the two events added in Relay are in the picker, by their ids.
  check(await form.locator('[data-testid="security-webhook-event-exception.expiring"]').count() === 1 && await form.locator('[data-testid="security-webhook-event-score.band_changed"]').count() === 1
    && /Exception expiring soon/.test(await form.innerText().catch(() => '')) && /Score band changes/.test(await form.innerText().catch(() => '')),
  `${label}: the picker offers exception.expiring and score.band_changed`);
  // 0.136 (§128): the KEV exposure event is in the picker, by its id.
  check(await form.locator('[data-testid="security-webhook-event-kev.exposure_changed"]').count() === 1 && /Known-exploited CVE exposure changes/.test(await form.innerText().catch(() => '')),
    `${label}: the picker offers kev.exposure_changed`);
  // 0.156 (§148, sec.webhooks-remediation-events): a remediation request's close is in the picker, by its id.
  check(await form.locator('[data-testid="security-webhook-event-remediation.closed"]').count() === 1 && /Remediation request closed/.test(await form.innerText().catch(() => '')),
    `${label}: the picker offers remediation.closed`);
  check(await form.locator('[data-testid="security-webhook-save"]').isDisabled().catch(() => false), `${label}: Add webhook is disabled until there is a URL and a secret`);
  await form.locator('[data-testid="security-webhook-generate"]').click().catch(() => {});
  const secret = await form.locator('[data-testid="security-webhook-secret"]').inputValue().catch(() => '');
  check(/^[0-9a-f]{64}$/.test(secret), `${label}: Generate makes a 32-byte secret in the browser`);
  const token = `ui${vp}${Date.now().toString(36)}`;
  await form.locator('[data-testid="security-webhook-url"]').fill(`http://127.0.0.1:47/${token}`);
  await form.locator('[data-testid="security-webhook-label"]').fill(`UI receiver ${vp}`);
  await cleanCheck(page, `${label} security webhook form`);
  await forgetStepUp(page);
  await form.locator('[data-testid="security-webhook-save"]').click().catch(() => {});
  await confirmStepUp(page, label, 'adding a security webhook');
  const row = page.locator('[data-testid="security-webhook-row"]');
  await row.first().waitFor({ timeout: 20_000 }).catch(() => {});
  const hook = await prisma.securityWebhook.findFirst({ where: { customerId: f.A.id, label: `UI receiver ${vp}`, deletedAt: null } });
  check(!!hook && hook.enabled && hook.host === '127.0.0.1:47' && await row.first().getAttribute('data-id').catch(() => '') === hook.id, `${label}: the webhook was added, on`);
  const shown = await page.locator('[data-testid="security-webhooks-page"]').innerText().catch(() => '');
  check(!shown.includes(token) && !shown.includes(secret) && shown.includes('127.0.0.1:47'), `${label}: the page shows the host, never the URL path or the secret`);
  await cleanCheck(page, `${label} security webhook row`, stepUp403);

  // 0.134 (sec.webhooks-replay): a delivery that failed after its tries has Resend, which asks here (useConfirm) and never for a fresh sign-in.
  const seededId = `uirs${vp}${Date.now().toString(36)}`;
  const seededKey = `finding:${seededId}`;
  if (hook) {
    await prisma.securityWebhookDelivery.create({ data: {
      id: seededId, webhookId: hook.id, tenantId: hook.tenantId, customerId: hook.customerId, type: 'finding.status_changed', sequence: 1, sourceKey: seededKey,
      body: JSON.stringify({ id: seededId, type: 'finding.status_changed', version: 1, sequence: 1, data: {} }), state: 'failed', attempts: 6, lastResult: 'HTTP 503', finishedAt: new Date(),
    } });
  }
  await row.first().locator('[data-testid="security-webhook-deliveries"]').click().catch(() => {});
  const resendBtn = row.first().locator('[data-testid="security-webhook-resend"]');
  await resendBtn.first().waitFor({ timeout: 15_000 }).catch(() => {});
  check(await resendBtn.count() === 1, `${label}: a failed delivery offers Resend…`);
  await page.mouse.move(0, 0).catch(() => {});
  await sleep(200);
  const atRest = A11Y_OFF ? [] : await scanPage(page).catch((e) => [{ id: `scan failed: ${e.message}` }]);
  check(atRest.length === 0, `${label}: axe finds nothing on the open delivery list with Resend`, atRest.map((v) => `${v.id} (${v.nodes}: ${v.sample})`).join(', '));
  if (vp === 'phone') await noSideScroll(page, `${label} security webhook deliveries`);
  await forgetStepUp(page);
  await resendBtn.first().click().catch(() => {});
  const askResend = page.getByRole('alertdialog').or(page.getByRole('dialog')).first();
  await askResend.waitFor({ timeout: 10_000 }).catch(() => {});
  check(/same event id and body/.test(await askResend.innerText().catch(() => '')), `${label}: Resend asks first and says the same event id and body are sent`);
  await askResend.getByRole('button', { name: 'Resend' }).click().catch(() => {});
  await row.first().locator('[data-testid="security-webhook-resend-record"]').first().waitFor({ timeout: 15_000 }).catch(() => {});
  check(!(await stepUpDialog(page).isVisible().catch(() => false)), `${label}: Resend never asks to confirm it is you`);
  const resent = hook ? await prisma.securityWebhookDelivery.findUnique({ where: { id: seededId } }) : null;
  const rec = hook ? await prisma.securityWebhookResend.findFirst({ where: { deliveryId: seededId } }) : null;
  check(resent?.state === 'pending' && resent.series === 1 && resent.attempts === 0 && rec?.previousState === 'failed' && rec.previousAttempts === 6,
    `${label}: Resend put it back in the queue as series 1 and recorded the series before it`, JSON.stringify({ state: resent?.state, series: resent?.series }));
  check(/Resent by .* \(it had failed after 6 tries\)/.test(await row.first().innerText().catch(() => '')) && await resendBtn.count() === 0,
    `${label}: the row says who resent it and when, and offers no second Resend while it waits`);
  await cleanCheck(page, `${label} security webhook resend`, stepUp403);

  await forgetStepUp(page);
  await row.first().locator('[data-testid="security-webhook-toggle"]').click().catch(() => {});
  await page.waitForFunction(() => document.querySelector('[data-testid="security-webhook-row"]')?.getAttribute('data-enabled') === 'false', null, { timeout: 15_000 }).catch(() => {});
  check(hook && (await prisma.securityWebhook.findUnique({ where: { id: hook.id } }))?.enabled === false, `${label}: Switch off asks nothing and switches it off`);
  await row.first().locator('[data-testid="security-webhook-delete"]').click().catch(() => {});
  const ask = page.getByRole('alertdialog').or(page.getByRole('dialog')).first();
  await ask.waitFor({ timeout: 10_000 }).catch(() => {});
  check(/delivery log and the audit log are kept/.test(await ask.innerText().catch(() => '')), `${label}: Delete asks first and says the history is kept`);
  await ask.getByRole('button', { name: 'Delete' }).click().catch(() => {});
  await page.getByText('Nothing is sent until you add one').waitFor({ timeout: 15_000 }).catch(() => {});
  const gone = hook ? await prisma.securityWebhook.findUnique({ where: { id: hook.id } }) : null;
  check(!!gone?.deletedAt && gone.url === null && gone.secretEnc === null, `${label}: deleted: the row is kept, its URL and secret erased`);
  check(hook && await prisma.securityWebhookDelivery.count({ where: { webhookId: hook.id, sourceKey: { not: seededKey } } }) === 0, `${label}: nothing was queued (the sweep is off)`);
  check(hook && (await prisma.securityWebhookDelivery.findUnique({ where: { id: seededId } }))?.state === 'cancelled', `${label}: switching it off cancelled the resent delivery that was waiting`);
}

/**
 * 0.109 (UX P1-14): the Templates page draws the directive's seventeen areas
 * and five starting presets and writes nothing; on Monitoring policies a
 * profile is previewed (a read), added only after the confirmation and only
 * as previewed, and undone after its own confirmation, leaving the customer
 * as it was.
 */
async function templatesUi(page, f, vp, label) {
  const writes = [];
  const onReq = (r) => { if (r.method() !== 'GET' && /\/api\/v1\//.test(r.url()) && !isPresenceBeat(r) && !/\/api\/v1\/me\/navigation\//.test(new URL(r.url()).pathname)) writes.push(`${r.method()} ${new URL(r.url()).pathname}`); };
  page.on('request', onReq);
  await go(page, '/settings/templates');
  const cats = page.locator('[data-testid="tpl-categories"] [data-category]');
  await cats.first().waitFor({ timeout: 20_000 }).catch(() => {});
  const rows = await cats.evaluateAll((els) => els.map((e) => [e.getAttribute('data-category'), e.getAttribute('data-status'), e.querySelector('[data-tone]')?.textContent ?? '']));
  const WORD = { available: 'Template available', not_yet: 'No template yet', no_feature: 'Nothing to template' };
  check(rows.length === 17 && rows.every(([, st, w]) => WORD[st] === w), `${label}: the Templates page lists seventeen areas, each with its status in words`, JSON.stringify(rows.slice(0, 3)));
  const steps = () => page.locator('[data-testid="tpl-preset-steps"] li').allInnerTexts().catch(() => []);
  const solo = await steps();
  await page.locator('[data-testid="tpl-preset-internal-it"]').check().catch(() => {});
  const internal = await steps();
  check(solo.length >= 3 && internal.length >= 3 && solo.join('|') !== internal.join('|') && /one customer for the organisation/.test(internal.join(' ')),
    `${label}: choosing a kind of organisation shows its own steps`, internal.join(' | ').slice(0, 200));
  if (vp === 'phone') await noSideScroll(page, `${label} templates`);
  check(writes.length === 0, `${label}: the Templates page writes nothing`, writes.join(', '));
  await cleanCheck(page, `${label} templates`);

  const keysAtA = () => page.evaluate(async (id) => {
    const r = await (await fetch(`/api/v1/monitoring/rules?businessId=${id}`)).json();
    return (r?.data?.rules ?? []).filter((x) => x.scopeKey === `b:${id}`).map((x) => x.key).sort();
  }, f.A.id);
  const before = await keysAtA();
  writes.length = 0;
  await go(page, `/settings/monitoring?businessId=${f.A.id}`);
  const card = page.locator('[data-testid="mon-profiles"]');
  await card.waitFor({ timeout: 20_000 }).catch(() => {});
  await card.locator('summary').click().catch(() => {});
  await page.locator('[data-testid="mon-profile-critical"]').check().catch(() => {});
  await page.locator('[data-testid="mon-profile-preview"]').click().catch(() => {});
  const plan = page.locator('[data-testid="mon-profile-plan"]');
  await plan.waitFor({ timeout: 15_000 }).catch(() => {});
  const adds = await plan.locator('[data-add]').evaluateAll((els) => els.map((e) => e.getAttribute('data-add')).sort());
  const kept = await plan.locator('[data-keep]').evaluateAll((els) => els.map((e) => e.getAttribute('data-keep')));
  check(adds.length + kept.length === 14 && adds.every((k) => !before.includes(k)) && kept.every((k) => before.includes(k)),
    `${label}: the preview lists what the profile would add and keeps what is already there`, `add ${adds.join(',')} keep ${kept.join(',')}`);
  check(JSON.stringify(writes) === '["POST /api/v1/monitoring/rules/profiles/preview"]' && JSON.stringify(await keysAtA()) === JSON.stringify(before), `${label}: previewing writes nothing`, writes.join(', '));
  await page.locator('[data-testid="mon-profile-add"]').click().catch(() => {});
  const dlg = page.getByRole('alertdialog').or(page.getByRole('dialog')).first();
  await dlg.waitFor({ timeout: 10_000 }).catch(() => {});
  const dt = await dlg.innerText().catch(() => '');
  check(new RegExp(`Add ${adds.length} monitors? from Critical infrastructure`).test(dt) && /nothing runs on a device and no one gains access/.test(dt), `${label}: adding asks first, naming the count`, dt.slice(0, 200));
  await dlg.getByRole('button', { name: 'Cancel' }).click().catch(() => {});
  await sleep(300);
  check(JSON.stringify(await keysAtA()) === JSON.stringify(before), `${label}: cancelling adds nothing`);
  await page.locator('[data-testid="mon-profile-add"]').click().catch(() => {});
  await dlg.waitFor({ timeout: 10_000 }).catch(() => {});
  await dlg.getByRole('button', { name: /^Add \d+ monitors?$/ }).click().catch(() => {});
  await page.locator('[data-testid="mon-profile-applied"]').waitFor({ timeout: 15_000 }).catch(() => {});
  const after = await keysAtA();
  check(adds.length > 0 && adds.every((k) => after.includes(k)) && after.length === before.length + adds.length, `${label}: confirming adds exactly the previewed monitors`, `${before.length} → ${after.length}`);
  await page.locator('[data-testid="mon-profile-undo"]').click().catch(() => {});
  await dlg.waitFor({ timeout: 10_000 }).catch(() => {});
  check(/Remove the \d+ monitors? Critical infrastructure added/.test(await dlg.innerText().catch(() => '')), `${label}: undo asks first`);
  await dlg.getByRole('button', { name: 'Remove them' }).click().catch(() => {});
  await page.locator('[data-testid="mon-profile-applied"]').waitFor({ state: 'detached', timeout: 15_000 }).catch(() => {});
  check(JSON.stringify(await keysAtA()) === JSON.stringify(before), `${label}: undo leaves the customer's monitors as they were`);
  page.off('request', onReq);
  const adding = writes.filter((w) => w === 'POST /api/v1/monitoring/rules/profiles');
  check(adding.length === 1 && writes.filter((w) => /^DELETE \/api\/v1\/monitoring\/rules\//.test(w)).length === adds.length
    && writes.every((w) => /^(POST \/api\/v1\/monitoring\/rules\/profiles(\/preview)?|DELETE \/api\/v1\/monitoring\/rules\/[A-Za-z0-9_-]+)$/.test(w)),
    `${label}: one add after the confirmation, and undo is one delete per added monitor`, writes.join(', '));
  if (vp === 'phone') await noSideScroll(page, `${label} monitoring profiles`);
  await cleanCheck(page, `${label} monitoring profiles`);
}

async function guidedSetupUi(page, f, vp, label) {
  const writes = [];
  const onReq = (r) => { if (r.method() !== 'GET' && /\/api\/v1\/(setup|platform|tenants|admin|email|psa|ai|monitoring|users|businesses)\b/.test(r.url())) writes.push(`${r.method()} ${new URL(r.url()).pathname}`); };
  page.on('request', onReq);
  const stateOf = (id) => page.locator(`[data-testid="setup-step-${id}"] [data-testid="setup-state-${id}"]`).getAttribute('data-state').catch(() => '');

  await go(page, '/setup');
  const cur = page.locator('[data-testid="setup-current"]');
  await cur.waitFor({ timeout: 20_000 }).catch(() => {});
  check(await cur.isVisible().catch(() => false), `${label}: guided setup opens on a step`);
  check(await stateOf('identity') === 'done', `${label}: the company step is done from the tenant's name`, await stateOf('identity'));
  check(!['done', ''].includes(await stateOf('rustdesk_reach')) && await stateOf('backup') === 'manual',
    `${label}: RustDesk reach and backups are never Done`, `${await stateOf('rustdesk_reach')} / ${await stateOf('backup')}`);
  check(await page.locator('[data-testid="setup-step-psa"]').count() === 0, `${label}: the remote-support track leaves out PSA`);
  const doneLabels = await page.locator('[data-testid^="setup-state-"]').evaluateAll((els) => els.map((e) => [e.getAttribute('data-state'), e.textContent]));
  check(doneLabels.length >= 10 && doneLabels.every(([st, t]) => (t === 'Done') === (st === 'done')), `${label}: only a done step reads Done`, JSON.stringify(doneLabels.slice(0, 4)));
  if (vp === 'phone') await noSideScroll(page, `${label} guided setup`);

  await go(page, '/setup?step=mfa');
  await cur.waitFor({ timeout: 15_000 }).catch(() => {});
  check(await cur.getAttribute('data-step').catch(() => '') === 'mfa' && await page.locator('[data-testid="setup-skip"]').count() === 0,
    `${label}: a required step cannot be skipped`);

  await go(page, '/setup?track=advanced&step=psa');
  await cur.waitFor({ timeout: 15_000 }).catch(() => {});
  const before = await stateOf('psa');
  const skipBtn = page.locator('[data-testid="setup-skip"]');
  check(before !== 'done' && await skipBtn.isVisible().catch(() => false) && /PSA works|without one/.test(await page.locator('[data-testid="setup-summary"]').innerText().catch(() => '')),
    `${label}: the optional PSA step says Rem0te works without one, and can be skipped`, before);
  await skipBtn.click().catch(() => {});
  await page.waitForFunction(() => document.querySelector('[data-testid="setup-step-psa"] [data-testid="setup-state-psa"]')?.getAttribute('data-state') === 'skipped', null, { timeout: 10_000 }).catch(() => {});
  await page.reload();
  await cur.waitFor({ timeout: 15_000 }).catch(() => {});
  await page.locator('[data-testid="setup-state-psa"]').first().waitFor({ timeout: 10_000 }).catch(() => {});
  check(await stateOf('psa') === 'skipped', `${label}: a skipped step stays skipped after a reload`, await stateOf('psa'));
  await page.locator('[data-testid="setup-skip"]').click().catch(() => {});
  await page.waitForFunction(() => document.querySelector('[data-testid="setup-step-psa"] [data-testid="setup-state-psa"]')?.getAttribute('data-state') !== 'skipped', null, { timeout: 10_000 }).catch(() => {});
  check(await stateOf('psa') === before, `${label}: bringing a step back restores its state`, await stateOf('psa'));
  await page.locator('[data-testid="setup-next"]').click().catch(() => {});
  await page.waitForFunction(() => document.querySelector('[data-testid="setup-current"]')?.getAttribute('data-step') === 'ai', null, { timeout: 10_000 }).catch(() => {});
  check(await cur.getAttribute('data-step').catch(() => '') === 'ai', `${label}: Next moves to the following step`);

  page.off('request', onReq);
  check(writes.length === 2 && writes.every((w) => w === 'PUT /api/v1/setup/steps/psa/skip'), `${label}: the wizard writes only the skip`, writes.join(', '));

  // 0.97: a step's own check, run in place, through the page's existing route.
  const posts = [];
  const onPost = (r) => { if (r.method() !== 'GET' && /\/api\/v1\//.test(r.url()) && !isPresenceBeat(r)) posts.push(`${r.method()} ${new URL(r.url()).pathname}`); };
  page.on('request', onPost);
  await go(page, '/setup?step=address');
  await cur.waitFor({ timeout: 15_000 }).catch(() => {});
  const chk = page.locator('[data-testid="setup-check"]');
  if (await chk.isVisible().catch(() => false)) {
    await chk.click();
    const res = page.locator('[data-testid="setup-check-result"]');
    await res.waitFor({ timeout: 20_000 }).catch(() => {});
    check(await res.isVisible().catch(() => false) && /Check (passed|failed):/.test(await res.innerText().catch(() => '')),
      `${label}: the address step runs its page's own check in place and shows the answer`, await res.innerText().catch(() => ''));
  } else check(false, `${label}: the address step offers its check`);
  page.off('request', onPost);
  const mine = posts.filter((p) => !/\/navigation\//.test(p));
  check(mine.length === 1 && mine[0] === 'POST /api/v1/admin/public-address/check', `${label}: the check is the page's existing route, and nothing else is written`, posts.join(', '));
  await cleanCheck(page, `${label} guided setup`);
}

async function coverage035(page, f, vp, label) {
  await adoptionScreens(page, f, vp, label);
  await patchWindowEditor(page, f, vp, label);
  await patchingApprovalModes(page, f, vp, label);
  await patchLifecycleUi(page, f, vp, label);
  await automationSchedules(page, f, vp, label);
  await chatTab(page, f, vp, label);
  await scriptRunPanel(page, f, vp, label);
  await softwareCatalog(page, f, vp, label);
  await automationGuideUi(page, f, vp, label);
  await guidedSetupUi(page, f, vp, label);
  await onboardingUi(page, f, vp, label);
  await securityCentreUi(page, vp, label);
  await securityComplianceUi(page, f, vp, label);
  await scoreBandHistoryUi(page, f, vp, label);
  await kevHistoryUi(page, f, vp, label);
  await remediationRequestsUi(page, f, vp, label);
  await securityExceptionsUi(page, f, vp, label);
  await installationHealthUi(page, vp, label);
  await scoreWeightsUi(page, f, vp, label);
  await securityPoliciesUi(page, f, vp, label);
  await vulnerabilitiesUi(page, f, vp, label);
  await securityWebhooksUi(page, f, vp, label);
  await monitoringDriftKindUi(page, f, vp, label);
  await customerBrandingUi(page, f, vp, label);
  await scheduleExportLinkUi(page, f, vp, label);
  await templatesUi(page, f, vp, label);
  await designShowcaseUi(page, f, vp, label);
  await emailSettings(page, f, vp, label);
  await scheduledReports(page, f, vp, label);
  await agentCardAndMigrations(page, f, vp, label);
  await aiHistoryPanel(page, f, vp, label);
  await retentionCard(page, label, vp);
}

/**
 * 0.35: the Processes tab updates itself. A computer of its own, with a device
 * secret, so this suite can play the agent: heartbeat to the suite's API and
 * post the result the way heartbeat.ps1 does. Proves, at one viewport, with no
 * reload in between (a marker set on `window` must survive):
 *   - the honest state before anything is taken (SNAPSHOT_SWEEP=off here, so
 *     `process_off`, not "Refresh asks for one");
 *   - Refresh → pending → the device completes → the new list appears (the
 *     4 s poll while pending);
 *   - a run the page did not ask for (another person's Refresh, written
 *     straight to the database) completes → the new list appears on the
 *     30 s re-read while the tab is open.
 */
async function snapshotAutoUpdate(browser, f, vp) {
  const label = `${vp} snapshots`;
  section(`Snapshot tab updates itself (${vp === 'desktop' ? '1440 × 900' : '375 × 812'})`);
  const secret = randomBytes(24).toString('hex');
  const rid = String(100000000 + ((Math.random() * 899999999) | 0));
  const name = `${TAG}-SNAP-${vp}`.toUpperCase();
  const ep = await prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: f.A.id, name, hostname: name, platform: 'Windows', osVersion: 'Windows 11 Pro', status: 'ACTIVE',
    isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: '0.35.0',
  } });
  const { createHash } = await import('crypto');
  await prisma.rustdeskNode.create({ data: { tenantId: f.tenant.id, endpointId: ep.id, rustdeskId: rid, agentSecretHash: createHash('sha256').update(secret).digest('hex') } });
  const device = async (pathname, body) => {
    const r = await fetch(`${API_ORIGIN}/api/v1/enrollment/${pathname}`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: JSON.stringify({ rustdeskId: rid, agentSecret: secret, ...body }) });
    return r.json().catch(() => ({}));
  };
  /** One check-in, answering every process_list run handed out with a list holding `proc`. */
  const checkIn = async (proc) => {
    const hb = await device('heartbeat', { hostname: name, platform: 'Windows', agentVersion: '0.35.0' });
    const runs = (hb?.data?.diagnostics ?? []).filter((d) => d.key === 'process_list');
    for (const d of runs) {
      await device('diagnostic-result', { runId: d.id, key: d.key, state: 'running' });
      await device('diagnostic-result', { runId: d.id, key: d.key, state: 'completed', result: { processCount: 1, userNamesRead: true, processes: [{ name: proc, pid: 4321, cpuSeconds: 1.5, workingSetBytes: 5e7, user: 'CORP\\frontdesk', startedAt: new Date().toISOString() }] } });
    }
    return runs.length;
  };
  const ctx = await newContext(browser, vp, 'light');
  try {
    const page = await signIn(ctx, f.admin.email, label, 'light');
    await go(page, `/endpoints/${ep.id}?tab=processes`);
    const card = page.locator('[data-testid="snapshot-process_list"]');
    await card.waitFor({ timeout: 20_000 });
    await page.evaluate(() => { window.__noReload = 'still-here'; });
    const blocked = page.locator('[data-testid="snapshot-blocked"]');
    check(await blocked.getAttribute('data-reason').catch(() => null) === 'process_off' && /SNAPSHOT_SWEEP=off/.test(await blocked.innerText().catch(() => '')),
      `${label}: before anything is taken, the tab says why nothing arrives on its own (process_off), not "Refresh asks for one"`, await card.innerText().catch(() => ''));
    check(!/Refresh asks for one/.test(await card.innerText()), `${label}: the old dead-end wording is gone`);

    // 1. Refresh, then the device answers: the 4 s poll picks it up.
    await page.locator('[data-testid="snapshot-refresh"]').click();
    await page.locator('[data-testid="snapshot-pending"]').waitFor({ timeout: 10_000 });
    check(true, `${label}: Refresh shows the request pending`);
    const first = `autosnap-first-${vp}`;
    check((await checkIn(first)) === 1, `${label}: the simulated device is handed the run and completes it`);
    const t0 = Date.now();
    const shown1 = await page.waitForFunction((n) => document.querySelector('[data-testid="snapshot-process_list"]')?.innerText.includes(n), first, { timeout: 15_000 }).then(() => true).catch(() => false);
    check(shown1, `${label}: the new list appears without a reload (${Math.round((Date.now() - t0) / 1000)} s)`);
    check(await page.locator('[data-testid="snapshot-pending"]').count() === 0 && /Taken just now/.test(await page.locator('[data-testid="snapshot-age"]').innerText()), `${label}: no longer pending; "Taken just now"`);

    // 2. A run the page did not ask for: only the periodic re-read can show it.
    await prisma.diagnosticRun.create({ data: { endpointId: ep.id, tenantId: f.tenant.id, customerId: f.A.id, key: 'process_list', requestedById: f.owner.id, expiresAt: new Date(Date.now() + 15 * 60_000) } });
    const second = `autosnap-second-${vp}`;
    check((await checkIn(second)) === 1, `${label}: a run someone else asked for is completed by the device`);
    const t1 = Date.now();
    const shown2 = await page.waitForFunction((n) => document.querySelector('[data-testid="snapshot-process_list"]')?.innerText.includes(n), second, { timeout: 45_000 }).then(() => true).catch(() => false);
    check(shown2, `${label}: it appears on the tab's periodic re-read, without a reload (${Math.round((Date.now() - t1) / 1000)} s)`);
    check(await page.evaluate(() => window.__noReload) === 'still-here', `${label}: the page was never reloaded`);
    if (vp === 'phone') await noSideScroll(page, `${label} processes tab`);
    await shot(page, `${label}-processes-auto`);
    await cleanCheck(page, `${label} processes tab`);
  } finally {
    await ctx.close();
    await prisma.diagnosticRun.deleteMany({ where: { endpointId: ep.id } }).catch(() => {});
    await prisma.endpointCommand.deleteMany({ where: { endpointId: ep.id } }).catch(() => {});
    await prisma.endpoint.delete({ where: { id: ep.id } }).catch(() => {});
  }
}

/**
 * 0.36: the tray's chat window, /assist, at the size the tray opens it (a
 * 440 × 640 window: about 420 × 600 of page) and smaller (320 × 480), in the
 * light and dark schemes the page takes from the system. A simulated signed
 * tray mints the one-time code over the real device route; the browser opens
 * /assist/open?c=… through the web server's rewrite exactly as WebView2
 * would. Proves: the code leaves the address bar, the page loads with its
 * strict CSP and no console error (a CSP violation is one), the person starts
 * a chat, a technician's reply appears as text, receipts reach the server,
 * Enter sends, ending takes two clicks, nothing scrolls sideways, and going
 * back to the code's URL shows the used-link page, not the chat.
 */
async function assistWindow(browser, f) {
  section('Tray chat window (/assist) at the tray\'s window size');
  const secret = randomBytes(24).toString('hex');
  const rid = String(100000000 + ((Math.random() * 899999999) | 0));
  const name = `${TAG}-TRAY`.toUpperCase();
  const ep = await prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: f.A.id, name, hostname: name, platform: 'Windows', osVersion: 'Windows 11 Pro', status: 'ACTIVE',
    isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: '0.36.0',
    updateChannel: 'signed', chatProtocol: 2, trayProtocol: 1,
  } });
  await prisma.rustdeskNode.create({ data: { tenantId: f.tenant.id, endpointId: ep.id, rustdeskId: rid, agentSecretHash: sha256(secret) } });
  // The technician's side, straight to the API with a session of its own.
  const techIp = ip();
  const login = await fetch(`${API_ORIGIN}/api/v1/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': techIp }, body: JSON.stringify({ email: f.admin.email, password: PW }) });
  const techCookie = (login.headers.get('set-cookie') ?? '').match(/access_token=[^;]+/)?.[0];
  const tech = async (method, p, body) => {
    await sleep(60);
    const r = await fetch(`${API_ORIGIN}/api/v1${p}`, { method, headers: { 'content-type': 'application/json', 'x-forwarded-for': techIp, cookie: techCookie }, body: body ? JSON.stringify(body) : undefined });
    return r.json().catch(() => ({}));
  };
  const sizes = [['tray window', { width: 420, height: 600 }, 'light'], ['small window', { width: 320, height: 480 }, 'dark']];
  try {
    for (const [what, viewport, scheme] of sizes) {
      const label = `assist ${viewport.width}×${viewport.height} ${scheme}`;
      const code = (await deviceReq('POST', '/tray/chat-code', { body: { rustdeskId: rid, agentSecret: secret, localUser: 'CORP\\frontdesk' } })).data?.code;
      check(typeof code === 'string' && code.length === 43, `${label}: the simulated tray gets a one-time code`);
      const ctx = await browser.newContext({ viewport, colorScheme: scheme, extraHTTPHeaders: { 'x-forwarded-for': ip() } });
      try {
        const page = await ctx.newPage();
        instrument(page);
        await page.goto(`${WEB}/assist/open?c=${encodeURIComponent(code)}`);
        await page.locator('#start, #log').first().waitFor({ timeout: 15_000 }).catch(() => {});
        await sleep(300);
        check(new URL(page.url()).pathname === '/assist/chat' && !page.url().includes(code), `${label} (${what}): the code is gone from the address bar`, page.url());
        const cookies = await ctx.cookies();
        const c = cookies.find((k) => k.name === 'rem0te_assist');
        check(c && c.httpOnly && c.sameSite === 'Strict' && c.path === '/assist' && !cookies.some((k) => k.name === 'access_token'), `${label}: an HttpOnly, SameSite=Strict cookie on /assist and no portal session`, JSON.stringify(cookies.map((k) => k.name)));
        const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
        check(scheme === 'dark' ? lum(bg) < 0.25 : lum(bg) > 0.8, `${label}: the page follows the ${scheme} scheme`, bg);
        check(await page.locator('#start').isVisible() && /Acme/.test(await page.locator('#brand').innerText()), `${label}: no chat yet — the start form, under the business's name`);
        check(/recorded/.test(await page.locator('#recording').innerText()), `${label}: it says whether the chat is recorded`);

        await page.locator('#start-text').fill(`Printer jammed ${what}`);
        await page.locator('#start-send').click();
        await page.locator('#compose').waitFor({ timeout: 10_000 }).catch(() => {});
        check(await page.locator('#compose').isVisible() && /Printer jammed/.test(await page.locator('#log').innerText()), `${label}: starting shows the chat with the first message`);
        const conv = await prisma.chatConversation.findFirst({ where: { endpointId: ep.id, status: 'OPEN' }, orderBy: { createdAt: 'desc' } });
        check(conv?.startedBy === 'end_user' && !!conv.supportRequestId, `${label}: a chat started from the tray, with its support request`);

        const reply = `<img src=x onerror=alert(1)> try turning it off and on ${what}`;
        const sent = await tech('POST', `/endpoints/${ep.id}/chat/conversations/${conv.id}/messages`, { text: reply });
        const mid = sent?.data?.message?.id;
        const shown = await page.waitForFunction((t) => document.getElementById('log')?.innerText.includes(t), reply, { timeout: 15_000 }).then(() => true).catch(() => false);
        check(shown && await page.locator('#log img').count() === 0, `${label}: the technician's reply appears, as text (no element made from it)`);
        await page.bringToFront();
        const receipt = await (async () => { for (let i = 0; i < 20; i++) { const m = mid && await prisma.chatMessage.findUnique({ where: { id: mid } }); if (m?.shownAt) return m; await sleep(500); } return null; })();
        check(!!receipt?.shownAt, `${label}: the page reports the reply shown`);

        await page.locator('#text').fill(`It worked ${what}`);
        await page.locator('#text').press('Enter');
        const back = await (async () => { for (let i = 0; i < 20; i++) { const n = await prisma.chatMessage.count({ where: { conversationId: conv.id, sender: 'END_USER', body: `It worked ${what}` } }); if (n) return n; await sleep(300); } return 0; })();
        check(back === 1, `${label}: Enter sends the reply, stored once`);
        const ov = await page.evaluate(() => ({ doc: document.documentElement.scrollWidth - document.documentElement.clientWidth, body: document.body.scrollWidth - document.body.clientWidth }));
        check(ov.doc <= 1 && ov.body <= 1, `${label}: nothing scrolls sideways`, JSON.stringify(ov));
        const box = await page.locator('#send').boundingBox();
        check(box && box.x + box.width <= viewport.width && box.y + box.height <= viewport.height, `${label}: Send is on screen without scrolling`, JSON.stringify(box));
        await shot(page, `assist-${viewport.width}-${scheme}`);

        await page.locator('#end').click();
        check(/Yes, end it/.test(await page.locator('#end').innerText()), `${label}: End chat asks once more`);
        await page.locator('#end').click();
        await page.waitForFunction(() => /ended/.test(document.getElementById('note')?.innerText ?? ''), null, { timeout: 10_000 }).catch(() => {});
        check(/You ended this chat/.test(await page.locator('#note').innerText()) && await page.locator('#text').isDisabled(), `${label}: ended — the page says so and stops taking text`);
        check((await prisma.chatConversation.findUnique({ where: { id: conv.id } }))?.status === 'ENDED', `${label}: and the server has it ended`);

        await page.goto(`${WEB}/assist/open?c=${encodeURIComponent(code)}`);
        check(/already been used or has expired/.test(await page.locator('body').innerText()), `${label}: the code's URL again (history) shows the used-link page`);
        const probs = takeProblems(page, (p) => p.kind === 'http' && p.status === 410 && /^\/assist\/open/.test(p.url));
        check(probs.length === 0, `${label}: no console error (a CSP violation would be one), no failed request`, fmtProblems(probs));
      } finally { await ctx.close(); }
    }
  } finally {
    const convs = await prisma.chatConversation.findMany({ where: { endpointId: ep.id }, select: { supportRequestId: true } }).catch(() => []);
    await prisma.supportRequest.deleteMany({ where: { id: { in: convs.map((c) => c.supportRequestId).filter(Boolean) } } }).catch(() => {});
    await prisma.chatConversation.deleteMany({ where: { endpointId: ep.id } }).catch(() => {});
    await prisma.assistSession.deleteMany({ where: { endpointId: ep.id } }).catch(() => {});
    await prisma.assistCode.deleteMany({ where: { endpointId: ep.id } }).catch(() => {});
    await prisma.endpoint.delete({ where: { id: ep.id } }).catch(() => {});
  }
}

// ── Run ─────────────────────────────────────────────────────────────────────
let copyDir = null;
// ── 0.80: Devices → Mobile devices ─────────────────────────────────────────
// Rows written straight to this suite's database (MDM_SWEEP is off: nothing
// syncs). Business A gets a stand-in connector — ready, because the API runs
// under NODE_ENV=test with a loopback MDM_TEST_BASE_URL nothing listens on —
// two devices and two commands: a lock the provider ACCEPTED that the device
// has not finished, and a sync it completed. A business of its own, with its
// own owner and no connector, shows "Requires setup" and the empty state.
/**
 * Settings → Mobile devices (0.83 Beacon) fixtures: the one platform row,
 * written directly (the browser suite only reads it). A real CSR and a
 * TEST ONLY stand-in push certificate for it, made at run time by the API's
 * test-pki helper; the sealed columns hold sealed-shaped placeholders, which
 * the page never opens. Nothing here is a real Apple or Google credential.
 */
async function seedMdmSetup(f) {
  const T = await import(path.join(API_DIR, 'scripts/lib/test-pki.mjs'));
  const g = T.P.generatePushKey();
  const topic = T.testTopic();
  const now = new Date();
  const cert = T.pushCertFor({ csrPem: g.csrPem, topic, now, notAfter: new Date(now.getTime() + 200 * 86_400_000) });
  const facts = T.P.certFacts(cert.cert);
  const sealedLike = () => `${randomBytes(12).toString('hex')}:${randomBytes(16).toString('hex')}:${randomBytes(48).toString('hex')}`;
  await prisma.mdmPlatformSetup.update({
    where: { id: 'platform' },
    data: {
      revision: { increment: 1 }, appleChecklist: ['duns'], androidChecklist: [], signingRoute: 'own_vendor',
      pushKeyEnc: sealedLike(), pushCsrPem: g.csrPem, pushKeySpkiSha256: g.spkiSha256, pushKeyCreatedAt: now,
      vendorKeyEnc: null, vendorCertPem: null, vendorChainPem: null, vendorNotAfter: null, vendorSetAt: null,
      pushCertEnc: sealedLike(), pushCertSerial: facts.serial, pushCertSha256: facts.sha256, pushCertIssuer: T.P.nameText(facts.issuer).slice(0, 300),
      pushCertNotBefore: facts.notBefore, pushCertNotAfter: facts.notAfter, pushCertInstalledAt: now, pushCertRenewedAt: null,
      apnsTopic: topic, appleAccount: 'mdm-push@example.test', pushRemindedDays: null,
      // 0.85 Mooring: a sealed-shaped key that passed the connection test, and a recorded quota.
      androidKeyEnc: sealedLike(), androidProjectId: 'rem0te-ui-test', androidClientEmail: 'amapi-ui@rem0te-ui-test.iam.gserviceaccount.com', androidKeyIdLast4: 'a1b2', androidKeySetAt: now,
      androidTestedAt: now, androidTestResult: 'ok', androidQuotaDevices: 250, androidQuotaSetAt: now,
    },
  });
  // 0.85: business B bound to a (stand-in) Android enterprise with the default policy applied. Written
  // directly; the browser suite never reaches Google (its API has no AMAPI_TEST_BASE_URL, so it refuses).
  const signup = await prisma.androidSignup.create({ data: {
    tenantId: f.tenant.id, customerId: f.B.id, stateSha256: createHash('sha256').update(randomBytes(32)).digest('hex'), signupUrlName: `signupUrls/Cui${sfx}`,
    state: 'bound', createdById: f.admin.id, createdAt: now, expiresAt: new Date(now.getTime() + 30 * 60_000), claimedAt: now, finishedAt: now, enterpriseId: `LCui${sfx}`,
  } });
  await prisma.androidEnterprise.create({ data: {
    tenantId: f.tenant.id, customerId: f.B.id, enterpriseId: `LCui${sfx}`, signupId: signup.id, boundById: f.admin.id, boundAt: now, policyVersion: '1', policySetAt: now,
  } });
  return { topic, enterpriseId: `LCui${sfx}` };
}

/**
 * Settings → Mobile devices (0.83), as the Platform Admin, at both widths and
 * in both themes. Read-only except a delete dialog that is cancelled: the
 * Apple card with the push certificate's topic, expiry and account, the
 * loud same-account renewal warning, the mdmcert.download caveats, ABM
 * planned; the Android card with Google's permitted-use note and enterprise
 * sign-up planned; every capability in one of the four states; deleting the
 * push certificate warns that devices are orphaned. No sideways scroll at
 * 375 px.
 */
/**
 * Settings → Integrations (0.113): read-only. Against the suite's reference
 * peer (which offers only ticket_triage_v1) and its organization mapping to
 * business A: the peer's hosts and key ids, never a key; what it offers, read
 * from the peer through the shared cache; the mapping; links to the other
 * integrations, which have no menu row of their own; nothing that changes
 * anything.
 */
async function integrationsUi(page, f, vp, theme, label) {
  await go(page, '/settings/integrations');
  await page.getByTestId(`integrations-peer-${peer.ID}`).waitFor({ timeout: 15_000 }).catch(() => {});
  await page.getByTestId('integrations-caps-list').waitFor({ timeout: 15_000 }).catch(() => {});
  const card = await page.getByTestId(`integrations-peer-${peer.ID}`).innerText().catch(() => '');
  check(card.includes(`127.0.0.1:${PEER_PORT}`) && /req-1/.test(card) && /del-1/.test(card) && /triage-fast/.test(card) && /Client certificate pinned\s*No/.test(card),
    `${label}: Integrations shows the peer's hosts, profiles, key ids and pinning`, card.slice(0, 300));
  check(!/BEGIN|PUBLIC KEY|PRIVATE/.test(await page.locator('main').innerText().catch(() => '')), `${label}: and no key material`);
  const caps = await page.getByTestId('integrations-caps-list').innerText().catch(() => '');
  check(/ticket_triage_v1/.test(caps) && /Not used by this version/.test(caps), `${label}: what the peer offers, read from the peer`, caps.slice(0, 200));
  // 0.173 (CX-4, CX-5): one health badge in the shared words, with the time the answer was read.
  const health = await page.getByTestId('integrations-health').first().innerText().catch(() => '');
  check(/Connected/.test(health) && /as of/.test(health) && !/Disconnected/.test(health), `${label}: the peer's health is one badge, Connected, as of the time its capabilities were read`, health.slice(0, 160));
  const orgs = await page.getByTestId('integrations-orgs').innerText().catch(() => '');
  check(new RegExp(`org-ui-`).test(orgs) && orgs.includes(f.A.name), `${label}: the organization mapping names its customer`, orgs.slice(0, 200));
  check(await page.locator(':is([data-testid="integrations-peers"], [data-testid="integrations-others"]) :is(button, input, select, textarea)').count() === 0, `${label}: the page changes nothing (no button or field)`);
  const links = await page.locator('[data-testid="integrations-others"] a').evaluateAll((els) => els.map((e) => e.getAttribute('href')));
  check(['/settings/email', '/settings/ai', '/settings/warranty', '/settings/backups', '/settings/mobile-devices', '/settings/psa'].every((h) => links.includes(h)), `${label}: it links every other integration`, links.join(','));
  if (vp === 'desktop') {
    const rows = await page.locator('aside [data-nav-item]').evaluateAll((els) => els.map((e) => e.getAttribute('data-nav-item')));
    check(!rows.includes('/settings/email') && !rows.includes('/settings/backups'), `${label}: the set-up pages it gathers have no menu row of their own`, rows.filter((r) => r.startsWith('/settings')).join(','));
  }
  await noSideScroll(page, `${label} Integrations`);
  await cleanCheck(page, `${label} Integrations`);
}

/**
 * 0.172 (§162): Administration → Effective permissions. Read only: the
 * matrix for customer A, then one person (the member) on one device, whose
 * answer is the server's. The page holds selects and a checkbox, never a
 * button that changes anything.
 */
async function effectivePermissionsUi(page, f, vp, theme, label) {
  await go(page, '/admin/effective-permissions');
  await page.getByTestId('ep-business').selectOption(f.A.id);
  await page.getByTestId('ep-matrix-row').first().waitFor({ timeout: 15_000 }).catch(() => {});
  const rows = await page.getByTestId('ep-matrix-row').allInnerTexts().catch(() => []);
  check(rows.some((r) => r.includes(f.owner.email) || /Business Owner/.test(r)), `${label}: Effective permissions lists the customer's people`, rows.join(' | ').slice(0, 300));
  await page.getByTestId('ep-person').selectOption(f.member.id);
  await page.getByTestId('ep-device').selectOption(f.main.id);
  await page.getByTestId('ep-device-verdict').first().waitFor({ timeout: 15_000 }).catch(() => {});
  const view = await page.locator('[data-testid="ep-capability"][data-capability="computers:view"]').innerText().catch(() => '');
  check(/Yes/.test(view), `${label}: the member's View devices permission, with its answer on the device`, view.slice(0, 200));
  const connect = await page.locator('[data-testid="ep-capability"][data-capability="computers:connect"]').count();
  check(connect === 0, `${label}: and a permission they do not hold is not listed under "Only what they can do"`);
  check(await page.locator('main button:not([aria-haspopup]):not([data-testid^="nav"])').filter({ hasText: /save|grant|remove|revoke|change/i }).count() === 0, `${label}: the page changes nothing`);
  await noSideScroll(page, `${label} Effective permissions`);
  await cleanCheck(page, `${label} Effective permissions`);
}

/**
 * 0.172 (§162): install detection is off by default (0153's row), shown as
 * Off with a switch on Administration → AI, and a device's Software tab
 * draws no observations card while it is off.
 */
async function installDetectUi(page, f, vp, theme, label) {
  await go(page, '/settings/ai');
  await page.getByTestId('install-detect-settings').waitFor({ timeout: 15_000 }).catch(() => {});
  const card = await page.getByTestId('install-detect-settings').innerText().catch(() => '');
  check(/Off/.test(card) && /no AI provider is asked/.test(card) && /Signature list version 1/.test(card), `${label}: install detection is off, and says it is signatures, not a model`, card.slice(0, 300));
  check(/Switch on/.test(await page.getByTestId('install-detect-toggle').innerText().catch(() => '')), `${label}: with a switch to turn it on`);
  await cleanCheck(page, `${label} AI settings`);
  await go(page, `/endpoints/${f.main.id}?tab=software`);
  await page.getByTestId('mon-software').waitFor({ timeout: 15_000 }).catch(() => {});
  check(await page.getByTestId('install-observations').count() === 0, `${label}: switched off, a device draws no install observations`);
}

/**
 * 0.263 (§266): Administration → AI's Local AI servers card, always there
 * for a Platform Admin; the Customers card drawn only once a provider is
 * configured (nothing that cannot work is drawn); axe on both states. The
 * configured state is written straight to the database for this section
 * (Ollama on a listed 127.0.0.2 endpoint, switched off, so no other section
 * sees an Ask AI button) and removed afterwards. Nothing is sent to a model.
 */
async function localAiUi(page, f, vp, theme, label) {
  await go(page, '/settings/ai');
  await page.getByTestId('ai-local-endpoints').waitFor({ timeout: 15_000 }).catch(() => {});
  const card = await page.getByTestId('ai-local-endpoints').innerText().catch(() => '');
  check(/Local AI servers/.test(card) && /No local AI servers are listed/.test(card) && /metadata/.test(card), `${label}: Local AI servers is offered, empty, and says metadata addresses are always refused`, card.slice(0, 300));
  check(await page.getByLabel('Server address').count() === 1 && await page.getByLabel('Name').count() >= 1, `${label}: its fields are labelled`);
  check(await page.getByTestId('ai-customer-policy').count() === 0, `${label}: with no provider configured, no Customers card is drawn`);
  const port = 4799;
  const ep = await prisma.aiLocalEndpoint.create({ data: { scheme: 'http', host: '127.0.0.2', port, addresses: ['127.0.0.2'], label: `${TAG} GPU box`, createdById: f.admin.id } });
  await prisma.aiSettings.create({ data: { id: 'singleton', enabled: false, provider: 'ollama', model: 'llama3.1:8b', baseUrl: `http://127.0.0.2:${port}`, authStyle: 'bearer', updatedById: f.admin.id } });
  await prisma.aiCustomerPolicy.create({ data: { customerId: f.B.id, enabled: false, updatedById: f.admin.id } });
  try {
    await page.reload({ waitUntil: 'domcontentloaded' });
    await hydrated(page); await settled(page);
    await page.getByTestId('ai-customer-policy').waitFor({ timeout: 15_000 }).catch(() => {});
    const list = await page.getByTestId('ai-local-endpoints').innerText().catch(() => '');
    check(list.includes(`http://127.0.0.2:${port}`) && /in use/.test(list) && /resolves only to 127\.0\.0\.2/.test(list), `${label}: the listed endpoint shows its origin, its addresses and that the provider uses it`, list.slice(0, 300));
    const pol = await page.getByTestId('ai-customer-policy').innerText().catch(() => '');
    check(pol.includes(f.A.name) && pol.includes(f.B.name) && /AI off/.test(pol) && /AI on/.test(pol), `${label}: Customers lists each customer with AI on or off in words`, pol.slice(0, 300));
    check(await page.getByLabel(`AI setting for ${f.B.name}`).inputValue().catch(() => '') === 'off' && await page.getByLabel(`AI setting for ${f.A.name}`).inputValue().catch(() => '') === 'inherit',
      `${label}: Birch is set off, Acme inherits the default`);
    check(await page.getByLabel('Ollama address').inputValue().catch(() => '') === `http://127.0.0.2:${port}`, `${label}: the provider form shows the Ollama address`);
    // axe on the configured state, a different page state from the one go() scanned.
    const key = `${page.context().a11yCombo ?? 'other'} /settings/ai#configured`;
    if (!A11Y_OFF && page.context().a11yCombo !== null && !(key in a11yObserved)) {
      a11yObserved[key] = {};
      const found = await scanPage(page).catch((e) => { check(false, `axe: ${key} could be scanned`, e.message); return null; });
      if (found) {
        a11yScans++;
        for (const v of found) a11yObserved[key][v.id] = v.nodes;
        if (!A11Y_WRITE) { const { problems } = compare(key, found, a11yBase); check(problems.length === 0, `axe: ${key} has no violation beyond the baseline`, problems.join('\n      ')); }
      }
    }
    await noSideScroll(page, `${label} AI settings (configured)`);
    await cleanCheck(page, `${label} AI settings (configured)`);
  } finally {
    await prisma.aiCustomerPolicy.deleteMany({ where: { customerId: f.B.id } });
    await prisma.aiSettings.deleteMany({ where: { id: 'singleton' } });
    await prisma.aiLocalEndpoint.deleteMany({ where: { id: ep.id } });
  }
}

/**
 * 0.162 (§153): Settings → Security → Remote access. The server-wide policy
 * this suite allowed (lib/password-fallback.mjs), Managed Secure Access said
 * to be off, and the per-mode table: Legacy ends no session, MSA only once
 * the agent polls. Opening it changes nothing.
 */
async function remoteAccessUi(page, f, vp, theme, label) {
  await go(page, '/settings/security/remote-access');
  await page.getByTestId('session-mode-table').waitFor({ timeout: 15_000 }).catch(() => {});
  const state = await page.getByTestId('remote-access-global-state').innerText().catch(() => '');
  check(/Permanent password allowed/.test(state), `${label}: Remote access shows the server-wide policy (allowed on this test database)`, state);
  const msa = await page.getByTestId('remote-access-msa-line').innerText().catch(() => '');
  check(/Managed Secure Access is off on this server/.test(msa), `${label}: and says Managed Secure Access is off, so the policy decides`, msa.slice(0, 160));
  const cell = (m, c) => page.locator(`[data-testid="session-mode-table"] tr[data-mode="${m}"] td[data-column="${c}"]`).getAttribute('data-answer').catch(() => null);
  check(await page.locator('[data-testid="session-mode-table"] tbody tr').count() === 3
      && await cell('legacy_password', 'endCurrent') === 'partial' && await cell('legacy_no_password', 'endCurrent') === 'partial'
      && await cell('legacy_password', 'blockNew') === 'partial' && await cell('msa_one_time', 'endCurrent') === 'when_online',
    `${label}: the table says Legacy ends sessions only all at once (Unlock remote desktop) and blocks new ones partly; MSA ends one once the agent polls`);
  // 0.194 (§182): rotate after use, with its label and where the value comes from.
  const rot = await page.getByTestId('remote-access-global-rotation-effective').innerText().catch(() => '');
  check(await page.getByLabel('Rotate after use').first().isVisible().catch(() => false) && /Now: (off|\d+ hours?)/.test(rot),
    `${label}: Remote access offers rotate after use, labelled, and says what is in force`, rot);
  await noSideScroll(page, `${label} Remote access`);
  await cleanCheck(page, `${label} Remote access`);
}

async function updatesPageUi(page, f, vp, theme, label) {
  // 0.163 (§154): the panel never upgrades itself. Panel, installer and agent
  // versions each from their own source; no Apply button, the documented path.
  // The release check is not clicked: it asks GitHub, and a test stack asks no one.
  await go(page, '/about');
  await page.getByTestId('update-versions').waitFor({ timeout: 15_000 }).catch(() => {});
  const v = await page.getByTestId('update-versions').innerText().catch(() => '');
  const version = JSON.parse(readFileSync(path.join(ROOT, 'version.json'), 'utf8')).version;
  check(v.includes(`v${version}`) && /Server installer/.test(v) && /Windows installer/.test(v) && /Agent/.test(v),
    `${label}: Updates shows the panel, installer and agent versions separately`, v.slice(0, 300));
  check(await page.getByRole('button', { name: /apply update/i }).count() === 0, `${label}: and offers no Apply update`);
  const hrefs = await page.locator('[data-testid="update-upgrade-path"] a').evaluateAll((els) => els.map((e) => e.getAttribute('href')));
  check(hrefs.includes('/docs/updates#upgrading-the-panel') && hrefs.includes('/docs/releases'), `${label}: it names the documented upgrade path`, hrefs.join(','));
  await securityQualityUi(page, label);
  await noSideScroll(page, `${label} Updates`);
  await cleanCheck(page, `${label} Updates`);
}

// 0.231 (the owner's Security & Code Quality directive, ENGINEERING_STANDARDS.md
// §13.8): About's section names the practices the repository can evidence, as
// words with an icon: no status, score or pass. Its links go to the security
// policy, private reporting, the repository and the Actions page, and nothing
// links ExploitHound while the repository has no evidence that it runs (§6).
async function securityQualityUi(page, label) {
  const sec = page.getByTestId('about-security-quality');
  await sec.waitFor({ timeout: 15_000 }).catch(() => {});
  const text = await sec.innerText().catch(() => '');
  const practices = ['Automated Security Analysis', 'CVE & Dependency Monitoring', 'Code Quality Reviews', 'Credential Protection',
    'Regression Testing', 'Performance Reviews', 'Routine Security Audits', 'AI-Assisted Code Review'];
  const items = await sec.getByRole('list', { name: 'Development practices' }).getByRole('listitem').allInnerTexts().catch(() => []);
  check(/Security & Code Quality/.test(text) && /built into our development process/.test(text)
    && items.length === practices.length && practices.every((p) => items.some((t) => t.trim() === p)),
  `${label}: About has the Security & Code Quality section with its eight practices, each a word`, items.join(' | ') || text.slice(0, 300));
  check(!/\b(pass(ed|ing)?|fail(ed|ing)?|score|certified|vulnerability-free)\b|\d+\s*%/i.test(text),
    `${label}: and it shows no status, score or result`, text.slice(0, 300));
  const links = await sec.locator('a').evaluateAll((els) => els.map((e) => ({ href: e.getAttribute('href'), target: e.getAttribute('target'), rel: e.getAttribute('rel'), text: e.textContent.trim() })));
  const want = {
    'Security Policy': 'https://github.com/agit8or1/rem0te/blob/main/.github/SECURITY.md',
    'Report a vulnerability': 'https://github.com/agit8or1/rem0te/security/advisories/new',
    'GitHub repository': 'https://github.com/agit8or1/rem0te',
    'View automated checks': 'https://github.com/agit8or1/rem0te/actions',
  };
  check(links.length === 4 && Object.entries(want).every(([t, h]) => links.some((l) => l.text === t && l.href === h && l.target === '_blank' && /noopener/.test(l.rel ?? ''))),
    `${label}: its links are the security policy, private reporting, the repository and the Actions page, opening away`, JSON.stringify(links));
  check(!/exploithound/i.test(text) && !links.some((l) => /exploithound/i.test(l.href ?? '')), `${label}: and nothing names ExploitHound`);
}

async function mdmSettingsUi(page, f, vp, theme, label) {
  await go(page, '/settings/mobile-devices');
  await page.getByTestId('mdm-apple').waitFor({ timeout: 15_000 }).catch(() => {});
  await page.getByTestId('mdm-pushcert').waitFor({ timeout: 15_000 }).catch(() => {});
  const pc = await page.getByTestId('mdm-pushcert').innerText().catch(() => '');
  check(pc.includes(f.mdmSetup.topic) && /mdm-push@example\.test/.test(pc) && /Not yet \(step 6\)/.test(pc) && /days\)/.test(pc),
    `${label}: Settings → Mobile devices shows the push certificate's topic, expiry, account, and "not yet proven"`, pc.slice(0, 300));
  const warn = await page.getByTestId('mdm-renewal-warning').innerText().catch(() => '');
  check(/same Apple Account/.test(warn) && /every enrolled iPhone and iPad/.test(warn), `${label}: renewal warns loudly to use the same Apple Account`, warn.slice(0, 200));
  const prereq = await page.getByTestId('mdm-apple-prereqs').innerText().catch(() => '');
  check(/D-U-N-S/.test(prereq) && /99 USD a year/.test(prereq) && /MDM CSR/.test(prereq) && await page.getByTestId('mdm-apple-tick-duns').isChecked().catch(() => false),
    `${label}: the Apple prerequisites with cost and lead time, and the owner's tick`, prereq.slice(0, 200));
  const links = await page.locator('[data-testid="mdm-settings"] a[target="_blank"]').evaluateAll((els) => els.map((e) => [e.getAttribute('href'), e.getAttribute('rel')]));
  check(links.length >= 8 && links.every(([h, r]) => /^https:\/\//.test(h) && r === 'noopener noreferrer'), `${label}: Apple's and Google's pages open in a new tab, noopener`, JSON.stringify(links.slice(0, 3)));
  await page.getByTestId('mdm-route-mdmcert').check().catch(() => {});
  await page.getByTestId('mdm-mdmcert').waitFor({ timeout: 10_000 }).catch(() => {});
  const mc = await page.getByTestId('mdm-mdmcert').innerText().catch(() => '');
  check(/one test device only/i.test(mc) && /revoke/.test(mc), `${label}: mdmcert.download is shown as test-only, with its trust caveats`, mc.slice(0, 200));
  await page.getByTestId('mdm-route-own_vendor').check().catch(() => {});
  await page.getByTestId('mdm-vendor-form').waitFor({ timeout: 10_000 }).catch(() => {});
  const perm = await page.getByTestId('mdm-android-permitted-use').innerText().catch(() => '');
  check(/commercial EMM/.test(perm) && /customers/.test(perm), `${label}: the Android card carries Google's permitted-use note (decision 21)`, perm.slice(0, 200));
  const states = await page.locator('[data-testid="mdm-capabilities"] [data-capability]').evaluateAll((els) => els.map((e) => [e.getAttribute('data-capability'), e.getAttribute('data-state')]));
  const st = Object.fromEntries(states);
  check(st['apple.push_certificate'] === 'available' && st['apple.enrollment'] === 'requires_setup' && st['apple.device_ca'] === 'requires_setup' && st['apple.profile_signer'] === 'requires_setup' && st['apple.abm'] === 'planned' && st['android.service_account'] === 'available'
    && st['android.connection_test'] === 'available' && st['android.quota'] === 'available' && st['android.enterprise'] === 'available' && st['android.enrollment'] === 'requires_setup' && st['apple.ios15'] === 'unsupported' && states.every(([, v]) => ['available', 'requires_setup', 'unsupported', 'planned'].includes(v)),
  `${label}: every capability in one of the four states`, JSON.stringify(st));
  // 0.84 Harbor: step 6 — the device CA and the signer are asked for first; no link can be made before both.
  const enroll = await page.getByTestId('mdm-apple-enroll').innerText().catch(() => '');
  check(/Device CA \(public certificates\)/.test(enroll) && /The CA.s key stays with the CA/.test(enroll) && /Upload the device CA and the profile signer first/.test(enroll)
    && /Not yet proven/.test(enroll) && /sends no lock, wipe/.test(enroll) && await page.getByTestId('mdm-deviceca-upload').isDisabled().catch(() => false)
    && await page.getByTestId('mdm-link-create').count() === 0,
  `${label}: step 6 asks for the device CA and the profile signer before any enrollment link, says nothing is proven yet and that only inventory is asked`, enroll.slice(0, 300));
  // 0.85 Mooring: Android steps 3–6, read-only here (the suite's API cannot reach Google, or a stand-in).
  const aTest = await page.getByTestId('mdm-android-step-test').innerText().catch(() => '');
  const aTestState = await page.getByTestId('mdm-android-step-test').getAttribute('data-state').catch(() => null);
  const aResult = await page.getByTestId('mdm-android-test-result').getAttribute('data-result').catch(() => null);
  check(aTestState === 'available' && aResult === 'ok' && /passed/.test(aTest) && /cannot check quota/.test(aTest), `${label}: Android step 3 shows the passed connection test, and that quota cannot be checked`, aTest.slice(0, 200));
  const aQuota = await page.getByTestId('mdm-android-quota-facts').innerText().catch(() => '');
  check(/Recorded 250/.test(aQuota), `${label}: Android step 4 shows the recorded quota`, aQuota);
  const aSign = await page.getByTestId('mdm-android-step-signup').innerText().catch(() => '');
  check(aSign.includes(`enterprises/${f.mdmSetup.enterpriseId}`) && aSign.includes(f.B.name) && /managed Google domain/.test(aSign) && /policy version 1/.test(aSign),
    `${label}: Android step 5 lists the bound business with its enterprise and policy, and recommends a managed Google domain`, aSign.slice(0, 300));
  const aEnroll = await page.getByTestId('mdm-android-step-enroll').innerText().catch(() => '');
  const usages = await page.getByTestId('mdm-android-token-usage').locator('option').allInnerTexts().catch(() => []);
  check(/never turns on network info/.test(aEnroll) && /BYOD/.test(aEnroll) && /never keeps its serial/.test(aEnroll) && /no real Android device has enrolled/.test(aEnroll)
    && usages.join('|') === 'Work profile (personal phone)|Fully managed (company phone)' && await page.getByTestId('mdm-android-token-create').isDisabled().catch(() => false),
  `${label}: Android step 6 says the policy never turns on network info, offers work profile or fully managed per token, and that no real device has enrolled`, aEnroll.slice(0, 300));
  const notProven = await page.getByTestId('mdm-android-not-proven').innerText().catch(() => '');
  check(/no real Google API has been called/.test(notProven) && /no enterprise has been created/.test(notProven), `${label}: the Android card says plainly nothing was proven against Google`, notProven);
  await page.getByTestId('mdm-pushcert-delete').click().catch(() => {});
  const dlg = page.getByRole('alertdialog').or(page.getByRole('dialog')).first();
  await dlg.waitFor({ timeout: 10_000 }).catch(() => {});
  const dt = await dlg.innerText().catch(() => '');
  check(/orphaned/.test(dt) && /does not ask you to confirm it is you/.test(dt), `${label}: deleting the push certificate warns that devices are orphaned, and asks no confirmation of identity`, dt.slice(0, 200));
  await dlg.getByRole('button', { name: 'Cancel' }).click().catch(() => {});
  await themeCheck(page, theme, `${label} Settings → Mobile devices`);
  if (vp === 'phone') await noSideScroll(page, `${label} Settings → Mobile devices`);
  await shot(page, `${label}-settings-mobile-devices`);
  await cleanCheck(page, `${label} Settings → Mobile devices`);
  // Google's redirect back after a sign-up: the page reads ?android=… once, says what happened, and clears it.
  await go(page, '/settings/mobile-devices?android=failed&code=bad_token&business=x');
  await page.getByTestId('mdm-settings-note').waitFor({ timeout: 15_000 }).catch(() => {});
  const note = await page.getByTestId('mdm-settings-note').innerText().catch(() => '');
  check(/did not finish/.test(note) && /enterprise token/.test(note) && !/android=/.test(page.url()), `${label}: after Google's redirect the page says why the sign-up failed, and clears the address`, `${note} ${page.url()}`);
}

async function seedMobile(f) {
  const E = await prisma.customer.create({ data: { tenantId: f.tenant.id, name: `MDM ${sfx} Empty` } });
  created.businesses.push(E.id);
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const ownerE = await prisma.user.create({ data: { email: `ui-mdm-owner-${sfx}@test.invalid`, passwordHash: await argon2.hash(PW, { type: argon2.argon2id }), firstName: 'UI', lastName: 'mdm', status: 'ACTIVE' } });
  created.users.push(ownerE.id);
  await prisma.membership.create({ data: { userId: ownerE.id, tenantId: f.tenant.id, customerId: E.id, roleId: roleOwner.id } });
  const now = Date.now();
  const k = await prisma.mdmConnector.create({ data: { tenantId: f.tenant.id, customerId: f.A.id, provider: 'standin', externalTenantId: `ui-${sfx}`, enabled: true, lastSyncAt: new Date(now - 5 * 60_000), lastSyncResult: 'ok', lastSyncDevices: 2 } });
  const dev = (data) => prisma.mobileDevice.create({ data: { tenantId: f.tenant.id, customerId: f.A.id, connectorId: k.id, provider: 'standin', lastSyncedAt: new Date(now - 5 * 60_000), ...data } });
  const ipad = await dev({ providerDeviceId: `ui-ipad-${sfx}`, name: `${TAG} Front desk iPad`, platform: 'ipados', ownership: 'corporate', managementScope: 'device', enrollmentState: 'enrolled',
    complianceState: 'compliant', model: 'iPad (10th generation)', manufacturer: 'Apple', osVersion: '18.1', serialNumber: 'DMPXK12ABCD', storageTotalBytes: 64_000_000_000n, storageFreeBytes: 20_000_000_000n, lastCheckInAt: new Date(now - 9 * 60_000) });
  const pixel = await dev({ providerDeviceId: `ui-pixel-${sfx}`, name: `${TAG} Jo personal Pixel`, platform: 'android', ownership: 'byod', managementScope: 'work_profile', enrollmentState: 'enrolled',
    complianceState: 'noncompliant', complianceReason: 'Screen lock required by the work profile policy', model: 'Pixel 8', manufacturer: 'Google', osVersion: '15', lastCheckInAt: new Date(now - 3 * 60_000) });
  const cmd = (data) => prisma.mdmCommand.create({ data: { tenantId: f.tenant.id, customerId: f.A.id, mobileDeviceId: ipad.id, connectorId: k.id, origin: 'provider', ...data } });
  await cmd({ providerCommandId: `ui-lock-${sfx}`, kind: 'lock', state: 'acknowledged', requestedAt: new Date(now - 30 * 60_000), sentAt: new Date(now - 30 * 60_000), providerAcceptedAt: new Date(now - 29 * 60_000), expiresAt: new Date(now + 86_400_000) });
  await cmd({ providerCommandId: `ui-sync-${sfx}`, kind: 'sync', state: 'completed', requestedAt: new Date(now - 90 * 60_000), sentAt: new Date(now - 90 * 60_000), providerAcceptedAt: new Date(now - 89 * 60_000), deviceCompletedAt: new Date(now - 80 * 60_000), expiresAt: new Date(now + 86_400_000) });
  // 0.86 (§95): an Apple device on Rem0te's own connector, so the device page offers a lock. The suite never confirms one.
  const ka = await prisma.mdmConnector.create({ data: { tenantId: f.tenant.id, customerId: f.A.id, provider: 'apple', externalTenantId: 'rem0te', enabled: true, lastSyncAt: new Date(now - 5 * 60_000), lastSyncResult: 'ok', lastSyncDevices: 1 } });
  const iphone = await prisma.mobileDevice.create({ data: { tenantId: f.tenant.id, customerId: f.A.id, connectorId: ka.id, provider: 'apple', providerDeviceId: `ui-iphone-${sfx}`, name: `Lighthouse ${sfx} iPhone`,
    platform: 'ios', ownership: 'corporate', managementScope: 'device', enrollmentState: 'enrolled', complianceState: 'unknown', lastSyncedAt: new Date(now - 5 * 60_000) } });
  return { E, ownerE, ipad, pixel, iphone };
}

async function mobileDevicesUi(page, f, vp, theme, label) {
  const m = f.mobile;
  await go(page, '/mobile-devices');
  await page.getByTestId('mdm-rows').waitFor({ timeout: 15_000 }).catch(() => {});
  const h1 = await page.locator('main h1').first().innerText().catch(() => '');
  const setupState = await page.getByTestId('mdm-setup').getAttribute('data-state').catch(() => null);
  const rows = await page.locator('[data-testid="mdm-rows"] li').evaluateAll((els) => els.map((e) => ({ c: e.getAttribute('data-compliance'), t: e.textContent ?? '' })));
  const ours = rows.filter((r) => r.t.includes(TAG));
  check(h1 === 'Mobile devices' && setupState === 'available' && ours.length === 3 && /nothing can be erased/.test(await page.getByTestId('mdm-readonly-note').innerText().catch(() => '')),
    `${label}: Mobile devices lists the three devices (0.86: an iPhone joins them), says nothing can be erased, and the provider is available`, JSON.stringify({ h1, setupState, ours: ours.length }));
  const cur = await page.locator('[data-section-tabs="devices"] a[aria-current="page"]').innerText().catch(() => null);
  check(cur === 'Mobile devices', `${label}: Mobile devices is the current Devices tab`, String(cur));
  await page.getByTestId('mdm-count-noncompliant').click();
  await page.waitForFunction(() => {
    const r = [...document.querySelectorAll('[data-testid="mdm-rows"] li')];
    return r.length > 0 && r.every((x) => x.getAttribute('data-compliance') === 'noncompliant');
  }, null, { timeout: 15_000 }).catch(() => {});
  const nc = await page.locator('[data-testid="mdm-rows"] li').evaluateAll((els) => els.map((e) => e.textContent ?? ''));
  check(nc.length >= 1 && nc.some((t) => t.includes(`${TAG} Jo personal Pixel`) && t.includes('Personal (BYOD)') && t.includes('Screen lock required')),
    `${label}: Not compliant filters to the personal Pixel, with its ownership and the provider's reason`, nc.join(' | ').slice(0, 300));
  await page.getByTestId('mdm-filter-clear').click();
  await themeCheck(page, theme, `${label} Mobile devices`);
  if (vp === 'phone') await noSideScroll(page, `${label} Mobile devices`);
  await shot(page, `${label}-mobile-devices`);
  await cleanCheck(page, `${label} Mobile devices`);

  await page.locator(`a[href="/mobile-devices/${m.ipad.id}"]`).first().click();
  await page.waitForURL((u) => u.pathname === `/mobile-devices/${m.ipad.id}`, { timeout: 15_000 });
  await hydrated(page); await settled(page);
  await page.getByTestId('mdm-commands').waitFor({ timeout: 15_000 }).catch(() => {});
  const own = await page.getByTestId('mdm-ownership-card').innerText().catch(() => '');
  const comp = await page.getByTestId('mdm-compliance-card').innerText().catch(() => '');
  const serial = await page.getByTestId('mdm-serial').innerText().catch(() => '');
  check(/Corporate/.test(own) && /Whole device/.test(own) && /Compliant/.test(comp) && /DMPXK12ABCD/.test(serial),
    `${label}: the iPad's page shows ownership, compliance and its serial`, JSON.stringify({ own, comp, serial }).slice(0, 300));
  const lock = page.locator('[data-testid="mdm-commands"] li[data-kind="lock"]');
  const sync = page.locator('[data-testid="mdm-commands"] li[data-kind="sync"]');
  const lockState = await lock.getAttribute('data-state').catch(() => null);
  const lockAcc = await lock.getByTestId('mdm-cmd-accepted').getAttribute('data-done').catch(() => null);
  const lockDone = await lock.getByTestId('mdm-cmd-completed').getAttribute('data-done').catch(() => null);
  const lockText = await lock.innerText().catch(() => '');
  check(lockState === 'acknowledged' && lockAcc === 'yes' && lockDone === 'no' && /Accepted by the provider/.test(lockText) && /Not yet: waiting for the device/.test(lockText),
    `${label}: the lock reads accepted by the provider and NOT completed on the device, side by side`, JSON.stringify({ lockState, lockAcc, lockDone, lockText: lockText.slice(0, 200) }));
  check(await sync.getAttribute('data-state').catch(() => null) === 'completed' && await sync.getByTestId('mdm-cmd-accepted').getAttribute('data-done').catch(() => null) === 'yes'
    && await sync.getByTestId('mdm-cmd-completed').getAttribute('data-done').catch(() => null) === 'yes',
  `${label}: the sync reads both accepted and completed`);
  // 0.86: the read-only stand-in takes no command: every lost-device button is disabled, with the server's reason; nothing destructive exists.
  await page.getByTestId('mdm-lost-actions').waitFor({ timeout: 15_000 }).catch(() => {});
  const ipadActs = await page.locator('[data-testid="mdm-lost-actions"] button').evaluateAll((els) => els.map((e) => [e.getAttribute('data-testid'), e.hasAttribute('disabled')]));
  check(JSON.stringify(ipadActs) === JSON.stringify([['mdm-act-lock', true], ['mdm-act-lost_mode_start', true], ['mdm-act-lost_mode_stop', true]])
    && /cannot be sent commands/.test(await page.getByTestId('mdm-act-reason-lock').innerText().catch(() => ''))
    && await page.locator('main button').filter({ hasText: /^(Wipe|Erase|Retire)/ }).count() === 0,
  `${label}: a stand-in device: lock and lost mode shown disabled with the reason; no wipe, erase or retire anywhere`, JSON.stringify(ipadActs));
  await themeCheck(page, theme, `${label} mobile device`);
  if (vp === 'phone') await noSideScroll(page, `${label} mobile device`);
  await shot(page, `${label}-mobile-device`);
  await cleanCheck(page, `${label} mobile device`);

  await go(page, `/mobile-devices/${m.pixel.id}`);
  await page.getByTestId('mdm-ownership-card').waitFor({ timeout: 15_000 }).catch(() => {});
  const pOwn = await page.getByTestId('mdm-ownership-card').innerText().catch(() => '');
  const pSerial = await page.getByTestId('mdm-serial').innerText().catch(() => '');
  await page.getByTestId('mdm-no-commands').waitFor({ timeout: 15_000 }).catch(() => {});
  check(/Personal \(BYOD\)/.test(pOwn) && /Work profile only/.test(pOwn) && /Not kept for a personal device/.test(pSerial) && await page.getByTestId('mdm-no-commands').isVisible(),
    `${label}: the personal Pixel: work profile only, no serial kept, no commands`, JSON.stringify({ pOwn, pSerial }).slice(0, 300));
  if (vp === 'phone') await noSideScroll(page, `${label} personal mobile device`);
  await cleanCheck(page, `${label} personal mobile device`);

  // 0.86 (§95): an Apple device on Rem0te's own connector. Lock is offered; lost mode says why not; the dialog is opened and cancelled, never confirmed.
  await go(page, `/mobile-devices/${m.iphone.id}`);
  await page.getByTestId('mdm-lost-actions').waitFor({ timeout: 15_000 }).catch(() => {});
  const lockBtn = page.getByTestId('mdm-act-lock');
  const lostWhy = await page.getByTestId('mdm-act-reason-lost_mode_start').innerText().catch(() => '');
  check(await lockBtn.getAttribute('data-available').catch(() => null) === 'yes' && await page.getByTestId('mdm-act-lost_mode_start').getAttribute('data-available').catch(() => null) === 'no'
    && /supervised/.test(lostWhy), `${label}: an Apple device: Lock is offered; lost mode is not, because it never said it is supervised`, lostWhy);
  await lockBtn.click();
  await page.getByTestId('mdm-act-dialog').waitFor({ timeout: 10_000 }).catch(() => {});
  await page.getByTestId('mdm-act-message').fill(`Found? ${sfx}`).catch(() => {});
  await page.getByTestId('mdm-act-phone').fill('ring me').catch(() => {});
  const dlg = await page.getByTestId('mdm-act-dialog').innerText().catch(() => '');
  const confirmDisabled = await page.getByTestId('mdm-act-confirm').isDisabled().catch(() => null);
  await page.getByTestId('mdm-act-phone').fill('+44 20 7946 0000').catch(() => {});
  const confirmEnabled = await page.getByTestId('mdm-act-confirm').isEnabled().catch(() => null);
  check(/Lock this device\?/.test(dlg) && /Nothing is erased/.test(dlg) && /Rem0te does not keep it/.test(dlg) && confirmDisabled === true && confirmEnabled === true,
    `${label}: the lock dialog explains, takes a lock-screen message and phone number, and refuses a bad number`, dlg.slice(0, 300));
  await themeCheck(page, theme, `${label} lock dialog`);
  if (vp === 'phone') await noSideScroll(page, `${label} lock dialog`);
  await shot(page, `${label}-mobile-lock-dialog`);
  await page.getByRole('button', { name: 'Cancel' }).click();
  await page.getByTestId('mdm-act-dialog').waitFor({ state: 'hidden', timeout: 10_000 }).catch(() => {});
  check(await prisma.mdmCommand.count({ where: { mobileDeviceId: m.iphone.id } }) === 0, `${label}: cancelling sends nothing`);
  await cleanCheck(page, `${label} Apple mobile device`);
}

/** A Business Owner whose business has no provider: Requires setup, what each provider needs, the empty state. */
async function mobileRequiresSetup(browser, f, vp, theme, label) {
  const ctx = await newContext(browser, vp, theme);
  try {
    const page = await signIn(ctx, f.mobile.ownerE.email, `${label} (owner, no MDM provider)`, theme);
    await go(page, '/mobile-devices');
    await page.getByTestId('mdm-setup').waitFor({ timeout: 15_000 }).catch(() => {});
    await page.getByTestId('mdm-empty').waitFor({ timeout: 15_000 }).catch(() => {});
    const state = await page.getByTestId('mdm-setup').getAttribute('data-state').catch(() => null);
    const prereq = await page.locator('[data-testid="mdm-prerequisites"] li').allInnerTexts().catch(() => []);
    const empty = await page.getByTestId('mdm-empty').innerText().catch(() => '');
    check(state === 'requires_setup' && await page.getByTestId('mdm-requires-setup').isVisible() && prereq.length === 3
      && /Intune/.test(prereq[0]) && /quota/.test(prereq[1]) && /APNs/.test(prereq[2]) && /setup starts under Settings → Mobile devices/.test(empty),
    `${label}: with no provider the page says Requires setup, lists the three providers' prerequisites and an empty state`, JSON.stringify({ state, prereq: prereq.length, empty }));
    // 0.83: a Business Owner is told a Platform Admin sets it up, and gets no link to a page they cannot open.
    check(await page.getByTestId('mdm-settings-hint').isVisible().catch(() => false) && await page.getByTestId('mdm-settings-link').count() === 0,
      `${label}: the empty state says a Platform Admin sets it up under Settings → Mobile devices (no link for an owner)`);
    await themeCheck(page, theme, `${label} Mobile devices (requires setup)`);
    if (vp === 'phone') await noSideScroll(page, `${label} Mobile devices (requires setup)`);
    await shot(page, `${label}-mobile-requires-setup`);
    await cleanCheck(page, `${label} Mobile devices (requires setup)`);
  } finally { await ctx.close(); }
}

/**
 * Keyboard, focus and width (0.110, UX P1-17; directive §26, acceptance A-4
 * and A-7). axe cannot see any of this, so it is walked:
 *
 *  - the skip link is the first stop and lands in <main>;
 *  - on every page group, Tab reaches each control with a name, a visible
 *    focus indicator (an outline or a ring) and on screen, and no element
 *    takes a positive tabindex;
 *  - the shell's popups (search, chats, the profile menu) take focus when
 *    they open and give it back to what opened them when they close;
 *  - a search on the device list is announced (a status region with the
 *    count, apart from the "updated … ago" that ticks);
 *  - no page group scrolls sideways at 390, 768, 1280, 1440, 1920 or 2560 px,
 *    and axe runs at the two widths the light/dark combinations do not
 *    (768 and 2560).
 */
const A11Y_WIDTHS = [390, 768, 1280, 1440, 1920, 2560];
const A11Y_AXE_WIDTHS = [768, 2560];
function a11yGroups(f) {
  return [
    '/dashboard', '/endpoints', `/endpoints/${f.main.id}`, `/endpoints/${f.main.id}?tab=monitoring`, `/endpoints/${f.main.id}?tab=actions`,
    '/businesses', `/businesses/${f.A.id}`, '/alerts', '/alerts/quality', '/patching', '/automation/scripts', '/automation/software',
    '/automation/schedules/new', '/automation/tasks', '/reports', '/reports/schedules', '/reports/endpoint-health', '/security', '/audit',
    '/settings', '/settings/monitoring', '/settings/templates', '/settings/security/technician-access', '/users', '/mobile-devices',
    '/backups', '/setup', '/quickstart', '/admin/security', '/admin/ux', '/docs', '/technician', '/account',
    ...(f.records ? recordGroups(f) : []),
  ];
}
/**
 * Record pages beyond one device and one customer (0.120, UX P1-17): the
 * rest of a Windows device's tabs, a Linux device, the second customer, a
 * script, a catalog entry, a patch deployment, an offboarding case and two
 * mobile devices. Each is a real record seeded by this suite. 0.153: and
 * a patch policy, an automation schedule, a software deployment and an
 * agent rollout (signedRecordGroups), from documents the API's own
 * validators accept, awaiting an approval no signer here will give.
 */
function recordGroups(f) {
  const tab = (t) => `/endpoints/${f.main.id}?tab=${t}`;
  return [
    tab('performance'), tab('software'), tab('patches'), tab('diagnostics'), tab('chat'), tab('history'),
    `/endpoints/${f.linux.id}`, `/businesses/${f.B.id}`, `/automation/scripts/${f.script.id}`,
    `/automation/software/${f.records.entry}`, `/patching/${f.records.deployment}`, `/offboarding/${f.records.offboarding}`,
    `/mobile-devices/${f.mobile.pixel.id}`, `/mobile-devices/${f.mobile.iphone.id}`,
    ...(f.records.signed ? signedRecordGroups(f) : []),
  ];
}
/**
 * 0.153 (ux.p1-17): the pages that read a signed document or a rollout, which
 * 0.120 left out. A patch policy, an automation schedule, a software
 * deployment and an agent rollout, and the two lists. See seedSignedRecords.
 */
function signedRecordGroups(f) {
  const s = f.records.signed;
  return [
    `/patching/policies/${s.policy}`, '/automation/schedules', `/automation/schedules/${s.schedule}`,
    `/automation/software/deployments/${s.deployment}`, '/admin/rollouts', `/admin/rollouts/${s.rollout}`,
  ];
}
/**
 * 0.153 (ux.p1-17): honest fixtures for the signed-document pages. No signer
 * runs in this suite, so nothing here is approved or signed: the patch
 * policy and the schedule are documents the API's own builders and
 * validators accept (validatePolicyDoc, validateAutomationDoc, their digest
 * functions), stored as AWAITING_APPROVAL with the signer unreachable, which
 * is what the pages say. The software deployment is CANCELED and the
 * rollout a DRAFT with no jobs, so opening either moves nothing. The
 * computer they name is the suite's own, with a synthetic device secret.
 */
async function seedSignedRecords(f) {
  const pp = apiRequire(path.join(API_DIR, 'dist/actions/patch-policy.js'));
  const ap = apiRequire(path.join(API_DIR, 'dist/actions/automation-policy.js'));
  const { paramsOf } = apiRequire(path.join(API_DIR, 'dist/software/definition.js'));
  const now = new Date();
  const ep = await prisma.endpoint.create({ data: {
    tenantId: f.tenant.id, customerId: f.A.id, name: `${TAG}-WS-POL`, hostname: `${TAG.toLowerCase()}-ws-pol.corp.example.com`, platform: 'Windows', osVersion: 'Windows 11 Pro',
    status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(now.getTime() - 60_000), deviceClass: 'WORKSTATION', agentVersion: '0.153.0', updateChannel: 'signed',
  } });
  const node = await prisma.rustdeskNode.create({ data: { tenantId: f.tenant.id, endpointId: ep.id, rustdeskId: String(100000000 + ((Math.random() * 899999999) | 0)), agentSecretHash: sha256(randomBytes(24).toString('hex')) } });
  const computer = { endpointId: ep.id, hostname: ep.hostname.slice(0, 64), rustdeskId: node.rustdeskId, deviceSecretSha256: node.agentSecretHash };
  const by = { userId: f.admin.id, name: 'UI Admin' };
  const window = { days: ['tue', 'thu'], start: '20:00', end: '23:30', timezone: 'Europe/London' };
  const doc = {
    schema: pp.POLICY_SCHEMA, policyId: randomBytes(16).toString('hex'), name: `${TAG} monthly security updates`, businessId: f.A.id, businessName: f.A.name,
    rings: [[computer]], staging: 'none', allow: { classifications: ['0fa1201d-4330-4fa8-8ae9-b877473b6441', 'e6cf1350-c01b-414d-a61f-263d14d133b4'], severities: ['Critical', 'Important'] },
    soakHours: 0, failureThreshold: 0, window, reboot: 'never', createdAt: now.toISOString(), expiry: 'never', createdBy: by, reason: `${TAG}: keyboard walk of a policy page`,
  };
  const parsed = pp.PolicyDoc.parse(doc);
  const v = pp.validatePolicyDoc(parsed, now);
  if (!v.ok) throw new Error(`seedSignedRecords: the patch policy document is refused: ${v.reason}`);
  const policy = await prisma.patchPolicy.create({ data: {
    id: doc.policyId, tenantId: f.tenant.id, customerId: f.A.id, name: doc.name, document: parsed, digest: pp.policyDigest(parsed),
    status: 'AWAITING_APPROVAL', approvalUrl: `https://approve.example.com/p/${doc.policyId}`, expiresAt: null, createdById: f.admin.id,
    // 0.188 (§178): as 0160 leaves a policy that never expired before the upgrade: kept, flagged, review due in 30 days.
    neverExpireLegacy: true, reviewDueAt: new Date(now.getTime() + 30 * 86_400_000),
  } });
  const entry = await prisma.softwareCatalogEntry.findUnique({ where: { id: f.records.entry } });
  const display = { name: entry.name, publisher: entry.publisher, hashSource: 'admin_pasted', manifestSha256: entry.manifestSha256 ?? null, entryId: entry.id, entryRevision: entry.revision };
  const params = paramsOf(entry);
  const adoc = {
    schema: ap.AUTOMATION_SCHEMA, policyId: randomBytes(16).toString('hex'), name: `${TAG} keep 7-Zip installed`, businessId: f.A.id, businessName: f.A.name,
    task: { kind: 'software', operation: 'install', params, display }, targets: { kind: 'computers', computers: [computer] },
    recurrence: window, offline: { mode: 'run_when_online' }, maxRunsPerOccurrence: 1, createdAt: now.toISOString(), expiry: 'never', createdBy: by, reason: `${TAG}: keyboard walk of a schedule page`,
  };
  const aparsed = ap.AutomationDoc.parse(adoc);
  const av = ap.validateAutomationDoc(aparsed, now);
  if (!av.ok) throw new Error(`seedSignedRecords: the schedule document is refused: ${av.reason}`);
  const schedule = await prisma.automationPolicy.create({ data: {
    id: adoc.policyId, tenantId: f.tenant.id, customerId: f.A.id, name: adoc.name, taskKind: 'software', document: aparsed, digest: ap.automationDigest(aparsed),
    status: 'AWAITING_APPROVAL', approvalUrl: `https://approve.example.com/a/${adoc.policyId}`, expiresAt: null, createdById: f.admin.id,
  } });
  const deployment = await prisma.softwareDeployment.create({ data: {
    tenantId: f.tenant.id, customerId: f.A.id, entryId: entry.id, entryRevision: entry.revision, operation: 'install', params, display, name: `${TAG} 7-Zip to the front desk`,
    rings: [{ endpointIds: [ep.id] }], soakHours: 0, failureThreshold: 0, windowHours: 8, status: 'CANCELED', createdById: f.admin.id,
  } });
  const rollout = await prisma.updateRollout.create({ data: {
    name: `${TAG} agent 0.153.0`, component: 'AGENT', targetVersion: '0.153.0', status: 'DRAFT', batchSize: 10, failureThreshold: 1, createdById: f.admin.id,
  } });
  created.rollouts.push(rollout.id);
  return { endpoint: ep.id, policy: policy.id, schedule: schedule.id, deployment: deployment.id, rollout: rollout.id };
}
/** The records recordGroups walks that no other section makes: plain rows, nothing signed. */
async function seedRecordPages(f) {
  const entry = await prisma.softwareCatalogEntry.create({ data: {
    scope: 'BUSINESS', tenantId: f.tenant.id, customerId: f.A.id, packageId: '7zip.7zip', name: '7-Zip', publisher: 'Igor Pavlov', version: '24.08',
    installerSha256: 'a'.repeat(64), hashSource: 'ADMIN_PASTED', architecture: 'x64',
    detection: { kind: 'display_name', name: '7-Zip', match: 'prefix', compare: 'gte', version: '24.08' }, createdById: f.admin.id, updatedById: f.admin.id,
  } });
  // Canceled, so opening it moves nothing (an ACTIVE one is settled lazily on read).
  const deployment = await prisma.patchDeployment.create({ data: {
    tenantId: f.tenant.id, customerId: f.A.id, name: `${TAG} November security`, status: 'CANCELED', staging: 'none',
    updates: [{ updateId: '5a1b2c3d-0000-4000-8000-000000000001', revision: 201, kb: 'KB5044284', title: '2026-11 Cumulative Update for Windows 11 (KB5044284)' }],
    rings: [{ endpointIds: [f.main.id] }], soakHours: 0, failureThreshold: 0, windowHours: 8, createdById: f.admin.id,
  } });
  const offboarding = await prisma.offboardingCase.create({ data: {
    tenantId: f.tenant.id, subjectUserId: f.member.id, customerId: f.A.id, startedById: f.admin.id, steps: { steps: [], rotations: [] }, notes: `${TAG} keyboard walk`,
  } });
  return { entry: entry.id, deployment: deployment.id, offboarding: offboarding.id };
}
/** The focused element, as the walk sees it. */
const focusInfo = (page) => page.evaluate(() => {
  const el = document.activeElement;
  if (!el || el === document.body || el === document.documentElement) return null;
  const cs = getComputedStyle(el);
  const r = el.getBoundingClientRect();
  const byIds = (ids) => ids.split(/\s+/).map((i) => document.getElementById(i)?.textContent ?? '').join(' ');
  const name = (el.getAttribute('aria-label') || (el.getAttribute('aria-labelledby') ? byIds(el.getAttribute('aria-labelledby')) : '')
    || (el.labels ? [...el.labels].map((l) => l.textContent).join(' ') : '') || el.innerText || el.getAttribute('title')
    || el.getAttribute('placeholder') || (el.tagName === 'INPUT' ? el.value : '') || el.querySelector?.('img[alt]')?.alt || '').trim();
  const ring = (cs.outlineStyle !== 'none' && parseFloat(cs.outlineWidth) > 0) || (!!cs.boxShadow && cs.boxShadow !== 'none');
  const id = `${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ''}${el.getAttribute('data-testid') ? `[${el.getAttribute('data-testid')}]` : ''}`;
  // The element itself marks whether the walk has been here (two "Copy" buttons share a name).
  const again = el.hasAttribute('data-kbwalk');
  el.setAttribute('data-kbwalk', '');
  return { id, again, name: name.slice(0, 60), ring, onScreen: r.width > 0 && r.height > 0 && r.bottom > 0 && r.top < innerHeight && r.right > 0 && r.left < innerWidth, testid: el.getAttribute('data-testid') ?? '' };
});
async function keyboardPass(browser, f) {
  section('Keyboard, focus and width (0.110, UX P1-17; record pages 0.120)');
  f.records = await seedRecordPages(f);
  f.records.signed = await seedSignedRecords(f);
  const ctx = await newContext(browser, 'desktop', 'light');
  const page = await signIn(ctx, f.admin.email, 'keyboard', 'light');
  try {
    // The skip link: the first Tab, and Enter lands in <main>.
    await go(page, '/dashboard');
    await page.evaluate(() => { document.activeElement?.blur?.(); window.scrollTo(0, 0); });
    await page.keyboard.press('Tab');
    const first = await focusInfo(page);
    check(first?.testid === 'skip-link' && first.onScreen && first.ring, 'keyboard: the first Tab is "Skip to content", shown with a focus ring', JSON.stringify(first));
    await page.keyboard.press('Enter');
    check(await page.evaluate(() => document.activeElement?.id === 'main-content'), 'keyboard: the skip link moves focus to the page content');

    // 0.192.3 (ux.notifications-region-tab): a screen reader's landmark
    // navigation (or F8) puts focus on the empty notifications region, the
    // last element of the page. Tab from it stays in the page, on its first
    // control, instead of leaving for the browser's address bar.
    await go(page, '/endpoints');
    const toastRegion = page.locator('[role="region"][aria-label^="Notifications"]').first();
    const regionFocused = await toastRegion.evaluate((el) => { el.focus(); return document.activeElement === el; }).catch(() => false);
    await page.keyboard.press('Tab');
    const afterRegion = await focusInfo(page);
    check(regionFocused && afterRegion?.testid === 'skip-link' && await page.evaluate(() => document.activeElement !== document.body),
      'keyboard: Tab from the empty notifications region goes to "Skip to content", not out of the page', JSON.stringify({ regionFocused, afterRegion }));

    // 0.188 (§178): the patch policy seeded above never expired before the upgrade, so Patching lists it for review.
    await go(page, '/patching');
    const reviewRow = page.locator(`[data-testid="policy-review-${f.records.signed.policy}"]`);
    await reviewRow.waitFor({ timeout: 20_000 }).catch(() => {});
    const reviewText = await reviewRow.innerText().catch(() => '');
    check(/Needs review/.test(reviewText) && /kept from before 0\.188/.test(reviewText) && /review due/.test(reviewText)
        && await page.locator(`[data-testid="policy-review-mark-${f.records.signed.policy}"]`).isVisible().catch(() => false),
      'policy reviews: Patching lists a policy kept from before 0.188 as "Needs review", with its due date and Mark reviewed', reviewText);
    await cleanCheck(page, 'patching with a policy needing review');

    const groups = a11yGroups(f);
    const recordHrefs = new Set(recordGroups(f));
    let stops = 0;
    for (const href of groups) {
      await go(page, href);
      await page.evaluate(() => { document.activeElement?.blur?.(); window.scrollTo(0, 0); });
      const bad = [];
      const seen = new Set();
      let gaps = 0;
      for (let i = 0; i < 90; i++) {
        await page.keyboard.press('Tab');
        const x = await focusInfo(page);
        if (!x) { if (seen.size && ++gaps >= 2) break; continue; } // past the last control: the walk is done
        if (x.again) break;                          // wrapped round to a control already walked
        seen.add(seen.size);
        const p = [!x.name && 'no name', !x.ring && 'no focus indicator', !x.onScreen && 'off screen'].filter(Boolean);
        if (p.length) bad.push(`${x.id} "${x.name}": ${p.join(', ')}`);
      }
      stops += seen.size;
      // A record page is walked only if the record itself rendered: a 404 or an
      // error page has as many named stops (the menu) and proves nothing.
      if (recordHrefs.has(href)) {
        const main = await page.locator('main').innerText().catch(() => '');
        const broken = /not found|could not be (loaded|found)|something went wrong|failed to load/i.test(main);
        check(!broken && main.trim().length > 40, `keyboard: ${href.replace(/[a-z0-9]{20,}/g, ':id')}: the record rendered (not a 404 or an error)`, main.slice(0, 200));
      }
      const positive = await page.evaluate(() => [...document.querySelectorAll('[tabindex]')].filter((e) => Number(e.getAttribute('tabindex')) > 0).map((e) => e.outerHTML.slice(0, 80)));
      check(seen.size >= 5 && bad.length === 0 && positive.length === 0,
        `keyboard: ${routeKey(page.url())}: ${seen.size} stops, each named, with a visible focus indicator and on screen; no positive tabindex`,
        [...bad.slice(0, 8), ...positive.slice(0, 3)].join('\n      ') || `${seen.size} stops`);
    }
    check(stops > groups.length * 10, `keyboard: ${stops} stops walked over ${groups.length} page groups`);

    // The shell's popups: focus goes in, and comes back to what opened them.
    await go(page, '/about');
    const at = () => page.evaluate(() => document.activeElement?.getAttribute('data-testid') ?? document.activeElement?.tagName);
    const trig = page.getByTestId('global-search-trigger');
    await trig.focus(); await page.keyboard.press('Enter');
    await page.getByTestId('global-search').waitFor({ timeout: 10_000 });
    check(await at() === 'global-search-input', 'search: opening it with Enter puts focus in the search box', await at());
    await page.keyboard.press('Escape');
    await page.getByTestId('global-search').waitFor({ state: 'detached', timeout: 10_000 }).catch(() => {});
    await page.waitForFunction(() => document.activeElement?.getAttribute('data-testid') === 'global-search-trigger', null, { timeout: 5_000 }).catch(() => {});
    check(await at() === 'global-search-trigger', 'search: Escape gives focus back to the search button', await at());
    const chats = page.getByTestId('chat-inbox-trigger');
    if (await chats.count()) {
      await chats.focus(); await page.keyboard.press('Enter');
      await page.getByTestId('chat-inbox-panel').waitFor({ timeout: 10_000 });
      check(await page.evaluate(() => !!document.activeElement?.closest('[data-testid="chat-inbox-panel"]')), 'chats: opening the panel moves focus into it', await at());
      await page.keyboard.press('Escape');
      check(await at() === 'chat-inbox-trigger' && !(await page.getByTestId('chat-inbox-panel').count()), 'chats: Escape closes it and gives focus back to its button', await at());
    }
    // Ctrl+K from inside the page: focus returns to where it was.
    await page.getByTestId('skip-link').focus();
    await page.keyboard.press('Control+k');
    await page.getByTestId('global-search').waitFor({ timeout: 10_000 });
    await page.keyboard.press('Escape');
    await page.getByTestId('global-search').waitFor({ state: 'detached', timeout: 10_000 }).catch(() => {});
    await page.waitForFunction(() => document.activeElement?.getAttribute('data-testid') === 'skip-link', null, { timeout: 5_000 }).catch(() => {});
    check(await at() === 'skip-link', 'search: Ctrl+K then Escape gives focus back to the control that had it', await at());
    // A Radix menu: the profile menu, by keyboard.
    const prof = page.getByTestId('profile-menu-trigger');
    await prof.focus(); await page.keyboard.press('Enter');
    await page.locator('[role=menu]').first().waitFor({ timeout: 10_000 });
    check(await page.evaluate(() => !!document.activeElement?.closest('[role=menu]')), 'profile menu: Enter opens it with focus on an item');
    await page.keyboard.press('Escape');
    await page.locator('[role=menu]').first().waitFor({ state: 'detached', timeout: 10_000 }).catch(() => {});
    check(await prof.evaluate((e) => e === document.activeElement), 'profile menu: Escape gives focus back to its button');

    // A search on the device list is announced.
    await go(page, '/endpoints');
    const live = page.getByTestId('list-count-live');
    const before = (await live.textContent())?.trim() ?? '';
    check(await live.getAttribute('role') === 'status' && /^\d+ devices?$/.test(before), 'device list: the count is in a status region', before);
    await page.getByPlaceholder(/Search/).first().fill('zz-no-such-device-zz');
    await page.waitForFunction(() => document.querySelector('[data-testid="list-count-live"]')?.textContent?.trim() === '0 devices', null, { timeout: 15_000 }).catch(() => {});
    check((await live.textContent())?.trim() === '0 devices', 'device list: a search that matches nothing is announced as "0 devices"', await live.textContent());
    await cleanCheck(page, 'keyboard pass');
    // 0.120: a deployment or policy that cannot be read said "Loading…" for ever.
    // After cleanCheck: these two pages are meant to get a 404.
    for (const [href, testid] of [['/patching/no-such-deployment', 'patch-deployment-error'], ['/patching/policies/no-such-policy', 'patch-policy-error']]) {
      await go(page, href);
      const shown = await page.getByTestId(testid).waitFor({ timeout: 30_000 }).then(() => true).catch(() => false);
      const text = shown ? await page.getByTestId(testid).innerText() : await page.locator('main').innerText().catch(() => '');
      check(shown && !/Loading/.test(text) && await page.getByTestId(testid).getByRole('link', { name: 'Patching' }).count() === 1,
        `${href}: an unknown id says it could not be loaded, with a way back, instead of "Loading…" for ever`, text.slice(0, 200));
    }
  } finally { await ctx.close(); }

  // Six widths: no sideways scroll on any page group; axe where the
  // light/dark combinations do not already run it.
  for (const w of A11Y_WIDTHS) {
    const wctx = await browser.newContext({ viewport: { width: w, height: w < 500 ? 844 : 900 }, ...(w < 500 ? { isMobile: true, hasTouch: true, deviceScaleFactor: 2 } : {}), extraHTTPHeaders: { 'x-forwarded-for': ip() } });
    wctx.a11yCombo = A11Y_AXE_WIDTHS.includes(w) ? `w${w}/light` : null;
    await wctx.addInitScript(() => { try { localStorage.setItem('theme', 'light'); } catch { /* storage unavailable */ } });
    const wp = await signIn(wctx, f.admin.email, `${w} px`, 'light');
    try {
      const wide = [];
      for (const href of a11yGroups(f)) {
        await go(wp, href);
        const o = await overflow(wp);
        if (o.doc > 1 || o.main > 1) wide.push(`${href}: ${JSON.stringify(o)}`);
      }
      check(wide.length === 0, `${w} px: none of ${a11yGroups(f).length} page groups scrolls sideways`, wide.join('\n      '));
      await cleanCheck(wp, `${w} px walk`);
    } finally { await wctx.close(); }
  }
}

async function main() {
  section('Stack');
  await ensureSeeded();
  for (const [what, srv, port] of [['SMTP sink', smtp.server, SMTP_PORT], ['reference ClientSt0r peer', peer.server, PEER_PORT]]) {
    await new Promise((r, j) => { srv.once('error', j); srv.listen(port, '127.0.0.1', r); });
    check(true, `${what} on 127.0.0.1:${port}`);
  }
  const api = startApi();
  await waitHttp(`${API_ORIGIN}/api/v1/health`, api);
  check(true, `API from dist on ${API_ORIGIN} against ${dbName}`);
  copyDir = prepareWeb();
  const web = startWeb(copyDir);
  await waitHttp(`${WEB}/login`, web, (s) => s === 200);
  // Through the web server's rewrite to this suite's API — not another one.
  const h = await fetch(`${WEB}/api/v1/health`, { headers: { 'x-forwarded-for': ip() } });
  check(h.status < 500, `web on ${WEB}, its /api rewrite reaching the suite's API`, `HTTP ${h.status}`);
  const f = await seed();
  f.c = await seed035(f);
  f.msa = await seedMsa(f);
  f.tools = await seedTools(f);
  f.rollbackJob = await seedRollbackJob(f);
  f.mobile = await seedMobile(f);
  f.backups = await seedBackups(f);
  f.mdmSetup = await seedMdmSetup(f);
  f.eos = await seedAppLifecycle(f);
  f.rsu = await seedRemovableStorage(f);
  f.lau = await seedLocalAdmin(f);
  f.acu = await seedAppControl(f);
  f.un = await seedUserNotices(f);
  f.lx = await seedLinuxUpdates(f);
  f.lxp = await seedLinuxPackages(f);
  f.tp = await seedThirdParty(f);
  if (process.env.UI_HOLD === '1') {
    // Debugging only: leave the stack and fixtures up until interrupted.
    console.log(`  holding: ${WEB}  admin ${f.admin.email} / owner ${f.owner.email}  password in UI_HOLD_PW_FILE`);
    if (process.env.UI_HOLD_PW_FILE) writeFileSync(process.env.UI_HOLD_PW_FILE, PW, { mode: 0o600 });
    await new Promise((r) => { process.once('SIGINT', r); process.once('SIGTERM', r); });
    fail++; failures.push('UI_HOLD=1: a debugging run, no browser checks were made');
    return;
  }
  check(true, `fixtures: two businesses, a Platform Admin, a Business Owner and a Business User, ten devices (one that can chat, one to upgrade), three groups, three scripts (two approved), a confirmed address, a ClientSt0r mapping, a migration request (tag ${TAG})`);
  const browser = await chromium.launch();
  try {
    // UI_COMBOS=desktop/light,phone/dark narrows a debugging run; a run that skips any combination fails.
    const only = (process.env.UI_COMBOS ?? '').split(',').filter(Boolean);
    for (const vp of ['desktop', 'phone']) for (const theme of ['light', 'dark']) {
      if (only.length && !only.includes(`${vp}/${theme}`)) continue;
      await combo(browser, f, vp, theme);
    }
    // UI_SECTIONS (debugging): the combinations' chosen sections only, nothing after them.
    if (process.env.UI_SECTIONS) only.push('sections');
    for (const vp of ['desktop', 'phone']) if (!only.length || (!process.env.UI_SECTIONS && only.some((c) => c.startsWith(`${vp}/`)))) await snapshotAutoUpdate(browser, f, vp);
    if (!only.length || only.includes('assist')) await assistWindow(browser, f);
    if (!only.length || only.includes('keyboard')) await keyboardPass(browser, f);
    if (only.length) { fail++; failures.push(`UI_COMBOS=${only.join(',')}${process.env.UI_SECTIONS ? ` UI_SECTIONS=${process.env.UI_SECTIONS}` : ''}: a partial run`); }
    a11yReport();
    if (!only.length || only.includes('standalone')) {
      await integrationFaultIsolation(browser, f);
      await standaloneWalk(browser, f, api);
    }
  } finally { await browser.close(); }
  await cleanup035(); await cleanup(); created.businesses = []; created.users = [];

  if (process.env.UI_SKIP_PALETTE !== '1') {
    section('Search palette suite (scripts/e2e-search-palette.mjs) against this stack');
    const r = spawnSync(process.execPath, [path.join(HERE, 'e2e-search-palette.mjs')], {
      cwd: WEB_DIR, encoding: 'utf8', env: { ...process.env, WEB_URL: WEB, OUT_DIR: path.join(OUT_DIR, 'palette') },
    });
    const out = `${r.stdout}${r.stderr}`;
    const summary = out.match(/(\d+) passed, (\d+) failed/);
    check(r.status === 0, `the search palette suite passes${summary ? ` (${summary[1]} passed)` : ''}`, out.slice(-3000));
  }
}

main()
  .catch((e) => { fail++; failures.push(`fatal: ${e.stack ?? e.message}`); console.error(e); })
  .finally(async () => {
    check(msaReadinessReads > 0 && msaGated.length === 0,
      'MSA_GRANTS off: device pages read readiness but the console requested no /msa/managed, /msa/grants, /msa/sessions or /msa/cutover-runs route',
      `readiness reads ${msaReadinessReads}; gated: ${[...new Set(msaGated)].slice(0, 10).join(', ')}`);
    await cleanup035();
    await cleanup();
    await prisma.$disconnect();
    await stopAll();
    if (fail) for (const p of procs) console.log(`\n── ${p.label} log (tail)\n${p.log.slice(-4000)}`);
    if (copyDir) rmSync(copyDir, { recursive: true, force: true });
    smtp.server.close(); peer.server.close(); rmSync(peer.dir, { recursive: true, force: true });
    rmSync(GEO_DIR, { recursive: true, force: true });
    rmSync(REC_DIR, { recursive: true, force: true });
    if (SIGNED) rmSync(SIGNED.work, { recursive: true, force: true });
    console.log(`\nScreenshots: ${OUT_DIR}`);
    console.log(`${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const x of failures) console.log(`  - ${x}`); process.exit(1); }
    process.exit(0);
  });
