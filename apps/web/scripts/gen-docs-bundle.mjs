#!/usr/bin/env node
/**
 * Turn docs/*.md into something the web app can render and search.
 *
 * The documentation lived only in the repository, which meant the people using
 * the product could not read it — the answer to "where are the docs" was a
 * GitHub URL. This compiles it into the app instead.
 *
 * Conversion happens here, at build time, so the running app ships no markdown
 * parser and no filesystem access: the output is a plain data module.
 */
import { readFileSync, writeFileSync, readdirSync, mkdirSync, copyFileSync, rmSync, statSync } from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { marked } from 'marked';
// 0.236.1 (§232, docs.anchor-slug-parity): heading ids are GitHub's, made by
// the same functions scripts/check-markdown-links.mjs checks every markdown
// anchor with (lib/docs-anchors.mjs), so a `page.md#anchor` link means the
// same heading on GitHub and in /docs.
import { headingIds, headingSlug } from './lib/docs-anchors.mjs';

// Lives in apps/web/scripts because that is the package that owns `marked`;
// ESM resolves dependencies from the script's own location, not the cwd.
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const DOCS = path.join(ROOT, 'docs');
// DOCS_BUNDLE_OUT / DOCS_BUNDLE_IMG_OUT write elsewhere, for
// unit-docs-anchors.mjs, which renders the bundle without touching the tree.
const OUT = process.env.DOCS_BUNDLE_OUT ? path.resolve(process.env.DOCS_BUNDLE_OUT) : path.join(ROOT, 'apps/web/lib/docs-content.generated.ts');
// Screenshots are copied rather than committed twice. The directory is
// gitignored and rebuilt on every run, so a deleted screenshot cannot linger.
const IMG_SRC = path.join(DOCS, 'screenshots');
const IMG_OUT = process.env.DOCS_BUNDLE_IMG_OUT ? path.resolve(process.env.DOCS_BUNDLE_IMG_OUT) : path.join(ROOT, 'apps/web/public/docs-img');

// Reading order, grouped. The landing page at /docs shows these groups as an
// index, the sidebar lists them under their group, and prev/next follows this
// order. Each entry: [file, title, group, one-line summary for the index].
// A group name must be in GROUPS.
const GROUPS = [
  'Start here',
  'Connecting and clients',
  'Computers and monitoring',
  'People and access',
  'Security and incidents',
  'Integrations and API',
  'Running the server',
];
const ORDER = [
  ['README.md', 'Overview', 'Start here', 'Which page to read for what you are doing.'],
  ['technician-guide.md', 'Technician guide', 'Start here', 'Day to day: find a computer, connect, help someone unenrolled, review sessions.'],
  ['NAVIGATION_MIGRATION.md', 'Where things moved (0.87)', 'Start here', 'The 0.87 menu: every old entry and where it is now, Standard and Advanced modes, favourites and the Ctrl+K palette. No URL changed.'],
  ['troubleshooting.md', 'Troubleshooting', 'Start here', 'Start here when something is broken — especially "the target device is offline".'],
  ['connecting.md', 'Connecting', 'Connecting and clients', 'What happens when you click Connect, and why the three connect paths differ.'],
  ['rustdesk-security.md', 'RustDesk security', 'Connecting and clients', 'What Rem0te authorizes and what RustDesk carries: password exposure, the launcher, the threat model, RustDesk\'s limits and what an operator must configure (0.189).'],
  ['clients.md', 'Clients', 'Connecting and clients', 'Every RustDesk client Rem0te hands out, who it is for, and how it finds this server.'],
  ['deployment.md', 'Deploying agents', 'Connecting and clients', 'Deployment keys for GPO, Intune, an RMM, Linux and macOS; unassigned computers, assignment rules and adoption.'],
  ['chat.md', 'Chat', 'Connecting and clients', 'Chatting with the person at a Windows computer: the tray\'s chat window, receipts, recording, limits and retention.'],
  ['tray.md', 'The tray icon', 'Connecting and clients', 'The tray icon on Windows computers: chat, support requests with usage and a screenshot, and self-help tools.'],
  ['support-requests.md', 'Support requests', 'Connecting and clients', 'The customer support link, the status page and the technician queue.'],
  ['capabilities.md', 'What each agent can do', 'Computers and monitoring', 'Capabilities by agent type, what needs configuring, and what has been tested on real Windows.'],
  ['development-status.md', 'Development status', 'Computers and monitoring', 'How the three progress figures are measured: development completion, testing and validation, production readiness.'],
  ['readiness.md', 'Readiness and evidence', 'Computers and monitoring', 'Feature by feature: what works on which computers, who enforces it, and what evidence there is that it works on a real machine.'],
  ['lab-testing.md', 'Windows lab testing', 'Computers and monitoring', 'What the Windows lab job runs on a disposable GitHub runner, how to read its evidence, and what it cannot prove.'],
  ['rmm-expansion-audit.md', 'RMM expansion audit', 'Computers and monitoring', 'The 0.73 audit of the full-RMM directive: status and strongest evidence per item, conflicts with security invariants, the P0 release sequence and what still needs real-device validation.'],
  ['session-maintenance-mdm-backup-audit.md', 'Session, maintenance, MDM and backup audit', 'Computers and monitoring', 'The 0.76.1 audit of the four-phase directive: what RustDesk can enforce, the background terminal and file transfer decision, MDM and backup providers, owner decisions and the roadmap.'],
  ['inventory.md', 'Inventory and event logs', 'Computers and monitoring', 'Specs, installed software, change history, pending updates and event-log slices.'],
  ['event-log-search.md', 'Event log search', 'Computers and monitoring', 'Search the event records the server stores across every device you can read event logs on: what is and is not searched, filters, who sees what and the audited export.'],
  ['remote-terminal.md', 'Background terminal', 'Computers and monitoring', 'A cmd or PowerShell on a Windows computer as SYSTEM, with no screen sharing: who can open one, how it reaches the computer, the limits, ending, transcripts and what it reverses.'],
  ['session-recording.md', 'Session recording', 'Computers and monitoring', 'Recording the screen during remote sessions (off by default): the notice at the computer, timed JPEG frames, the signed hash chain, encrypted storage, retention, who can watch, and what is not yet proven.'],
  ['file-transfer.md', 'Background file transfer', 'Computers and monitoring', 'Send a file to, or fetch one from, a Windows computer as SYSTEM: who can, the path rule, SHA-256 at both ends, the size limit, the clocks and what is kept.'],
  ['diagnostics.md', 'One-click diagnostics', 'Computers and monitoring', 'Read-only checks a technician runs with one click: disk, services, errors, network, DNS, updates, restart.'],
  ['monitoring.md', 'Monitoring and alerts', 'Computers and monitoring', 'Monitors, inheritance, alerts, site outages, maintenance windows and escalation.'],
  ['network-monitoring.md', 'Network monitoring', 'Computers and monitoring', 'Basic ping, TCP, HTTP(S) and SNMP v2c/v3 checks of a customer\'s network, probed by the server or an agent, feeding the ordinary alerts; the server allowlist and what is never probed.'],
  ['templates.md', 'Templates and presets', 'Computers and monitoring', 'Where each template lives, the monitoring profiles, and a starting order for five kinds of organisation.'],
  ['group-policies.md', 'Device-group policies', 'Computers and monitoring', 'Monitors and client-update policies for a device group: precedence, priorities, live membership and cost.'],
  ['metric-history.md', 'Metric history', 'Computers and monitoring', 'CPU, memory and disk over time: the Performance tab, gaps, roll-up, retention and storage.'],
  ['reports.md', 'Reports', 'Computers and monitoring', 'Patch compliance, agent coverage, alert frequency, offline time and software compliance, from stored data, with audited CSV export.'],
  ['backups.md', 'Backups', 'Computers and monitoring', 'Backup status from a provider: completion, integrity and verified restore kept apart, RPO/RTO, the opt-in backup monitors and agent templates.'],
  ['warranty.md', 'Hardware warranty', 'Computers and monitoring', 'Support and driver links per vendor, warranty dates by hand or from Dell and Lenovo, the list filter, the report and the expiring monitor.'],
  ['mobile-devices.md', 'Mobile devices (MDM)', 'Computers and monitoring', 'iPhones, iPads and Android devices read from an MDM provider: what each provider needs, who can see them, what is kept, and accepted versus completed commands. Read-only; requires setup.'],
  ['own-mdm.md', 'Own MDM (design)', 'Computers and monitoring', 'Rem0te as the MDM server for iPhones and iPads and the EMM for Android: what Apple and Google require, the Settings wizard, the security model and the roadmap. Design only.'],
  ['email.md', 'Email and scheduled reports', 'Computers and monitoring', 'The SMTP relay, confirmed recipients, alert emails, and reports emailed weekly or monthly.'],
  ['install-detection.md', 'Install detection', 'Computers and monitoring', 'Installers, package managers and remote-access tools seen in what devices already report. Off by default; signatures, not AI; suggestions only.'],
  ['ai-and-tickets.md', 'AI and tickets', 'Computers and monitoring', 'Ask AI about an event-log entry or alert, and create a ticket in the PSA: providers, redaction, connectors and limits.'],
  ['updates.md', 'Updates', 'Computers and monitoring', 'Updating the portal, RustDesk and the agent, and client rollouts.'],
  ['releases.md', 'Releases', 'Computers and monitoring', 'How a release is cut and published: draft releases with an evidence bundle, the owner publishes, and why GitHub stopped at v0.103.0.'],
  ['staged-patching.md', 'Staged patching', 'Computers and monitoring', 'Windows updates in rings — canary, approvals, halt on failure.'],
  ['linux-updates.md', 'Linux updates', 'Computers and monitoring', 'The Linux update inventory, approval rules and package approvals.'],
  ['linux-maintenance.md', 'Linux maintenance schedules', 'Computers and monitoring', 'When Linux devices scan, download, install and reboot: windows, time zones and DST, assignment, missed windows.'],
  ['proxmox.md', 'Proxmox VE', 'Computers and monitoring', 'Proxmox VE discovery, rolling node maintenance one node at a time, and container patching (LXC Method A and B).'],
  ['patching-setup.md', 'Patching setup', 'Computers and monitoring', 'Turning on signed patching in production, in order, with a live pre-flight.'],
  ['linux-packages.md', 'Linux package management', 'Computers and monitoring', 'The Linux worker\'s package library: detection, APT, DNF, Zypper and APK, and what stays unknown.'],
  ['approved-actions.md', 'Approved actions', 'Computers and monitoring', 'Actions on a computer approved by passkey on a separate signer.'],
  ['software-deployment.md', 'Software deployment', 'Computers and monitoring', 'Allowlisted winget packages pinned by version and hash, installed through rings and two approvals; version compliance.'],
  ['software-catalog-format.md', 'Curated application catalog format', 'Computers and monitoring', 'The schema of the curated application catalog, how it is validated and refused, and how to add an entry.'],
  ['third-party-patching.md', 'Third-party application patching', 'Computers and monitoring', 'The curated catalog\'s applications on Windows devices: update available, current or unknown, the customer setting, updates verified by inventory, and automatic requests.'],
  ['script-library.md', 'Script library', 'Computers and monitoring', 'Write, version and review PowerShell scripts, and run approved ones through the signed approval chain.'],
  ['automation.md', 'Automation schedules', 'Computers and monitoring', 'Recurring script runs and software installs, approved once on the signer and signed run by run.'],
  ['auto-remediation.md', 'Automatic remediation', 'Computers and monitoring', 'Remediation rules: an approved catalog action when a monitor fires, within limits, verified by the monitor clearing.'],
  ['restart-windows.md', 'Restart windows', 'Computers and monitoring', 'When a computer may be restarted automatically: a business, group or computer window, approved once, each restart signed.'],
  ['technicians.md', 'MSP technicians', 'People and access', 'Per-business, time-limited and scheduled technician access.'],
  ['technician-access.md', 'Technician access and abuse prevention', 'People and access', 'L1/L2/L3 presets, policy, independent review and temporary access.'],
  ['access-control.md', 'Access control', 'People and access', 'Roles, capabilities and what each permission allows.'],
  ['security-model.md', 'Security model: who can reach a computer', 'People and access', 'The portal / RustDesk / endpoint boundary and what evidence you will have.'],
  ['managed-secure-access.md', 'Managed Secure Access (design)', 'People and access', 'The design for endpoint-enforced remote access on RustDesk: what RustDesk enforces, session grants, cutover and limits. Readiness reporting (0.69) is built; grants and the long-poll (0.71) are built behind MSA_GRANTS, off.'],
  ['sign-in.md', 'Sign-in, SSO and passkeys', 'People and access', 'Passwords, MFA, single sign-on, passkeys, step-up and which functions ask for it.'],
  ['sso-keycloak.md', 'Single sign-on with Keycloak', 'People and access', 'PKCE, private_key_jwt, back-channel logout, ACR to LoA levels and the organization claim, for a self-hosted Keycloak.'],
  ['break-glass.md', 'Break-glass accounts', 'People and access', 'The two accounts that can always sign in, how to set them up, and what to do when one is used.'],
  ['offboarding.md', 'Access review and offboarding', 'People and access', 'Reviewing who can reach what, and removing someone cleanly.'],
  ['containment.md', 'Containment and audit integrity', 'Security and incidents', 'Stop writes during an incident; the sealed, verifiable audit log.'],
  ['server-security.md', 'Server security', 'Security and incidents', 'Admin → Security: the server\'s posture score, SSH, firewall, ports, updates, fail2ban, certificates, headers, lockout and Rem0te\'s own safeguards, with unknown never shown as OK.'],
  ['security-findings.md', 'Security findings', 'Security and incidents', 'Daily read-only security checks on every Windows computer, judged into pass, fail, unknown or not applicable per control, with freshness, coverage and history.'],
  ['security-scores.md', 'Security and health scores', 'Security and incidents', 'Two independent 0–100 scores per device, posture and health, with coverage, freshness and confidence; no number below 50% coverage, and a daily history.'],
  ['security-center.md', 'Security & Compliance Center', 'Security and incidents', 'Security and health scores rolled up by customer and site, every finding across devices, and audited JSON and CSV exports; a device without a number never moves a mean.'],
  ['security-reports.md', 'Security reports (PDF)', 'Security and incidents', 'The Center\'s view as a PDF with your MSP\'s name and logo, downloaded or emailed on a schedule; unknown and stale never pass, and every report is audited before it leaves.'],
  ['security-webhooks.md', 'Security webhooks', 'Security and incidents', 'Signed security events (a control failing, an exception granted or ended, policy drift) sent to your PSA: ids only, HMAC-signed, retried, held by a containment pause, off until you add one.'],
  ['installation-health.md', 'Installation health', 'Security and incidents', 'This installation\'s own configuration, apart from device findings.'],
  ['security-exceptions.md', 'Security exceptions', 'Security and incidents', 'Accepting the risk of a failing security control until a date; never on a critical control, never counted as passing, and ended by expiry or changed evidence.'],
  ['local-admin-passwords.md', 'Local administrator passwords', 'Security and incidents', 'A unique, rotated local administrator password per Windows device, drawn on the device and escrowed encrypted; audited reveal; never fights Windows LAPS (0.268).'],
  ['security-policies.md', 'Security policies', 'Security and incidents', 'What each device should have, in audit mode: revisions, assignments, which setting wins, conflicts never resolved, and compliance only from a current pass.'],
  ['application-control.md', 'Application control', 'Security and incidents', 'AppLocker on Windows in audit mode first: closed rule kinds, the default rules, the audit period, a recorded review before enforcement, and how to roll back.'],
  ['vulnerabilities.md', 'Vulnerabilities', 'Security and incidents', 'The CVEs Windows Update names on pending updates, by device; Unknown is never "not exposed", and the KEV and EPSS feeds are off until switched on.'],
  ['incident-recovery.md', 'Incident recovery', 'Security and incidents', 'What to do, in order, when you suspect a compromise.'],
  ['update-signing.md', 'Update signing', 'Security and incidents', 'The offline-signed update chain and what a compromised portal cannot do.'],
  ['SECURITY-AUDIT.md', 'Security', 'Security and incidents', 'Security review findings and how each was addressed.'],
  ['st0r-push-contract.md', 'St0r push contract', 'Integrations and API', 'For St0r\'s developers: how St0r pushes backup status to Rem0te (contract version 1): the token, the body, limits, idempotency, errors, retries and clocks, with worked examples and a JSON Schema.'],
  ['integration-clientst0r.md', 'ClientSt0r integration', 'Integrations and API', 'Ticket analysis, the device AI summary, alert events and ticket links (contract ticket-rmm-v1).'],
  ['connected-applications.md', 'Connected applications (Agit8or Connect)', 'Integrations and API', 'Pairing this server with ClientSt0r over Agit8or Connect: switching it on, Quick Connect or a code, approval, the controls, and what a connected application can and cannot do.'],
  ['tactical-rmm.md', 'Tactical RMM', 'Integrations and API', 'Connecting from inside Tactical RMM: URL actions and agent matching.'],
  ['PUBLIC-API.md', 'API guide', 'Integrations and API', 'API keys, scopes and the public API with examples.'],
  ['API-REFERENCE.md', 'API reference', 'Integrations and API', 'Every route the server exposes, generated from the route table.'],
  ['setup.md', 'Setup and operations', 'Running the server', 'Installing, configuring and operating the server.'],
  ['server-sizing.md', 'Server sizing', 'Running the server', 'CPU, memory, disk and PostgreSQL for 50 to 5,000 computers, with measured heartbeat cost and database growth.'],
  ['data-retention.md', 'Data retention', 'Running the server', 'What ages out of the database, after how long, what is never removed (the audit log), and how to change it.'],
  ['architecture.md', 'Architecture', 'Running the server', 'How the pieces fit together.'],
  ['NAVIGATION_ARCHITECTURE.md', 'Navigation architecture', 'Running the server', 'How the console\'s menu, header, palette, favourites and device tabs are built, what decides what is shown, and the rules that keep it presentation only.'],
  ['UI_DESIGN_SYSTEM.md', 'UI design system', 'Running the server', 'The console\'s colour tokens, type, spacing, density, focus, motion and the shell\'s components, with the WCAG AA contrast of every text pair.'],
  ['compatibility.md', 'Compatibility testing', 'Running the server', 'How every release is tested against the older agents still installed, which versions are supported, and what a pass does and does not prove.'],
];
const badGroup = ORDER.find(([, , g]) => !GROUPS.includes(g));
if (badGroup) { console.error(`✗ ${badGroup[0]}: group "${badGroup[2]}" is not in GROUPS`); process.exit(1); }

// Pages in docs/ that are repo metadata rather than user documentation. They are
// deliberately NOT in the in-app bundle, and the unlisted-pages guard below must
// not treat them as an omission. Keep this list short: if something here would
// help a reader of the app, it belongs in ORDER instead.
// docs/ux/ (0.85.1, the UI/UX initiative's audit, roadmap and cross-project
// design notes) is maintainer material in a subdirectory, which this script
// never reads; it needs no entry here. Bundled pages link to it by GitHub URL.
const NOT_IN_APP = new Set([
  'github-about.md', // GitHub About panel copy + settings checklist, for maintainers
  'implementation-status.md', // 0.56: the expanded-RMM programme tracker, for maintainers
  'rmm-gap-analysis.md', // Planning record for maintainers: what works, what doesn't, what is next
  'security-center-design.md', // 0.119.3: Security & Compliance Center audit and design, for maintainers
  'security-scans.md', // 0.187: the repository's scan record (CI, triage, suppressions), for maintainers
  'security-invariants.md', // 0.194.1: the invariants script's sections (§13 on), moved out of CLAUDE.md, for maintainers and agents
  'TESTING.md', // 0.231: the test layers and how to run each on scratch only, for contributors and agents
  'RELEASE_CHECKLIST.md', // 0.231: the release steps in order, for the maintainer
  'quality-metrics.md', // 0.233: the weekly quality run, its baselines and report, for maintainers
  // 0.318 (§329): evaluator material for the security transparency review, linked from bundled pages by GitHub URL.
  'security-transparency.md', // the evaluator overview, hardening checklist, AI, independent review, commitments
  'security-claims.md', // the before/after claim inventory with immutable links
  'outbound-connections.md', // generated by scripts/gen-trust.mjs from security/outbound-inventory.json
  'security-evidence.md', // generated by scripts/gen-trust.mjs from security/trust-inputs.json
  // 0.238 (§234): the competitive-readiness documents, generated from
  // docs/competitive/*.json; planning records for maintainers, like rmm-gap-analysis.md.
  'COMPETITIVE_FEATURE_MATRIX.md',
  'PRODUCTION_READINESS.md',
  'IMPLEMENTATION_TRACKER.md',
  'TEST_EVIDENCE.md',
  'KNOWN_LIMITATIONS.md',
  'CLIENTST0R_COMPATIBILITY.md',
  // The GitHub gallery. Its images live in docs/images/github/, which this
  // script does not copy (it only mirrors docs/screenshots/), so bundling the
  // page would put 30 broken images inside /docs. It is a repository landing
  // page, not product documentation.
  'screenshots.md',
  // 0.320 (§334–§336): evaluator pages with long evidence tables and immutable
  // links, for maintainers, auditors and buyers; bundled pages link them by GitHub URL.
  'remote-access-trust.md',
  'agent-trust.md',
  'release-verification.md',
  // 0.322 (§341): the owner's release publishing steps, for the maintainer.
  'release-publishing.md',
  // 0.324 (§344, §346): contributor and evaluator material, linked by GitHub URL or from .github and
  // security/ (the in-app bundle has almost no room under §231's bound): the feature security contract
  // template, and the generated stack profiles and control-to-test matrix.
  'feature-security-contract.md',
  'security-stack-profiles.md',
  'security-control-matrix.md',
]);

/** Plain text of a markdown string, for the search index. */
function toText(md) {
  return md
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/`[^`]*`/g, ' ')
    .replace(/!\[[^\]]*\]\([^)]*\)/g, ' ')
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/[#>*_|-]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

const renderer = new marked.Renderer();
// Headings get ids so the in-page contents can link to them. Ids are GitHub's
// (github-slugger): unique within a page, a second "Setup" becomes setup-1,
// and every h2/h3 is collected into that page's contents list.
let nextId = headingIds();
let toc = [];
renderer.heading = function ({ tokens, depth, text: raw }) {
  const text = this.parser.parseInline(tokens);
  // 0.191.3 (code scanning #269, js/incomplete-multi-character-sanitization):
  // strip tags until none is left, then any stray angle bracket, so a nested
  // or broken tag cannot leave one behind in the table of contents.
  let stripped = text, prev;
  do { prev = stripped; stripped = stripped.replace(/<[^<>]*>/g, ''); } while (stripped !== prev);
  stripped = stripped.replace(/[<>]/g, '');
  const plain = stripped.replace(/&#39;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, '&');
  const id = nextId(raw);
  if (depth === 2 || depth === 3) toc.push({ depth, id, text: plain });
  return `<h${depth} id="${id}">${text}<a class="docs-anchor" href="#${id}" aria-label="Link to this section">#</a></h${depth}>\n`;
};
// Screenshots live at docs/screenshots/…; the app serves them from /docs-img/.
// Each one is a figure: the alt text doubles as its caption, and the image
// opens full size, because annotated callouts are unreadable when shrunk.
renderer.image = ({ href, title, text }) => {
  const src = href.replace(/^(\.\/)?screenshots\//, '/docs-img/');
  const alt = (text ?? '').replace(/"/g, '&quot;');
  return `<figure class="docs-figure"><a href="${src}" target="_blank" rel="noopener"><img src="${src}" alt="${alt}"${title ? ` title="${title}"` : ''} loading="lazy" /></a>${alt ? `<figcaption>${alt}</figcaption>` : ''}</figure>`;
};

// Links between documents become in-app routes; anything external opens away.
renderer.link = function ({ href, title, tokens }) {
  const text = this.parser.parseInline(tokens);
  const internal = /^[\w-]+\.md(#.*)?$/i.test(href);
  if (internal) {
    const [file, hash] = href.split('#');
    return `<a href="/docs/${file.replace(/\.md$/i, '').toLowerCase()}${hash ? `#${hash}` : ''}"${title ? ` title="${title}"` : ''}>${text}</a>`;
  }
  const external = /^https?:/.test(href);
  return `<a href="${href}"${external ? ' target="_blank" rel="noopener noreferrer"' : ''}${title ? ` title="${title}"` : ''}>${text}</a>`;
};

marked.use({ renderer, gfm: true, breaks: false });

function copyTree(from, to) {
  mkdirSync(to, { recursive: true });
  let n = 0;
  for (const entry of readdirSync(from)) {
    const src = path.join(from, entry);
    const dst = path.join(to, entry);
    if (statSync(src).isDirectory()) n += copyTree(src, dst);
    else if (/\.(png|jpe?g|svg|gif|webp)$/i.test(entry)) { copyFileSync(src, dst); n += 1; }
  }
  return n;
}
rmSync(IMG_OUT, { recursive: true, force: true });
const imageCount = copyTree(IMG_SRC, IMG_OUT);

const present = new Set(readdirSync(DOCS).filter((f) => f.endsWith('.md')));
const missing = ORDER.map(([f]) => f).filter((f) => !present.has(f));
if (missing.length) {
  console.error(`✗ listed in the bundle but not on disk: ${missing.join(', ')}`);
  process.exit(1);
}
const unlisted = [...present].filter(
  (f) => !NOT_IN_APP.has(f) && !ORDER.some(([o]) => o === f),
);
if (unlisted.length) {
  // A new page that nobody added to ORDER would silently never appear in the
  // app — which is the failure this whole exercise started from.
  console.error(`✗ docs/ has pages missing from ORDER in ${path.relative(ROOT, OUT)}: ${unlisted.join(', ')}`);
  process.exit(1);
}

const pages = ORDER.map(([file, title, group, summary]) => {
  const md = readFileSync(path.join(DOCS, file), 'utf8');
  const slug = file.replace(/\.md$/i, '').toLowerCase();

  // Split on h2 so search can point at a section rather than a whole page.
  const sections = [];
  let current = { heading: title, id: '', md: '' };
  for (const line of md.split('\n')) {
    const h2 = line.match(/^##\s+(.*)$/);
    if (h2) {
      if (current.md.trim()) sections.push(current);
      const heading = h2[1].replace(/[*_`]/g, '').trim();
      current = { heading, id: headingSlug(h2[1]), md: '' };
      continue;
    }
    current.md += line + '\n';
  }
  if (current.md.trim()) sections.push(current);

  nextId = headingIds(); toc = [];
  const html = marked.parse(md)
    // A standalone figure must not sit inside a <p>.
    .replace(/<p>(<figure class="docs-figure">[\s\S]*?<\/figure>)<\/p>/g, '$1')
    // Wide tables scroll inside their own box instead of widening the page.
    .replace(/<table>/g, '<div class="docs-table"><table>').replace(/<\/table>/g, '</table></div>');
  const words = toText(md).split(' ').length;
  return {
    slug,
    title,
    file,
    group,
    summary,
    minutes: Math.max(1, Math.round(words / 220)),
    toc: toc.slice(0, 80),
    html,
    // Section ids follow the rendered h2 ids (which are de-duplicated), so a
    // search hit lands on the right heading even when two share a name.
    sections: (() => {
      const h2 = toc.filter((t) => t.depth === 2);
      // Matched by slug, in order — a "## " line inside a code fence is a
      // section here but no heading there, so counting would drift.
      let k = 0;
      return sections.map((sec) => {
        let id = sec.id;
        if (id) {
          // A repeat of the base slug: base, then `-` and digits (a string test,
          // not a RegExp built from the heading: semgrep-rules.regex-dos).
          const i = h2.findIndex((t, j) => j >= k && (t.id === sec.id || (t.id.startsWith(`${sec.id}-`) && /^\d+$/.test(t.id.slice(sec.id.length + 1)))));
          if (i >= 0) { id = h2[i].id; k = i + 1; }
        }
        return { heading: sec.heading, id, text: toText(sec.md).slice(0, 4000) };
      });
    })(),
  };
});

const banner = `// GENERATED by scripts/gen-docs-bundle.mjs from docs/*.md — do not edit.
// Regenerate with: node scripts/gen-docs-bundle.mjs
`;
writeFileSync(
  OUT,
  banner +
    `\nexport interface DocSection { heading: string; id: string; text: string }\n` +
    `export interface DocTocEntry { depth: number; id: string; text: string }\n` +
    `export interface DocPage { slug: string; title: string; file: string; group: string; summary: string; minutes: number; toc: DocTocEntry[]; html: string; sections: DocSection[] }\n\n` +
    `export const DOC_GROUPS: string[] = ${JSON.stringify(GROUPS)};\n\n` +
    // Compact JSON (0.286.1, the owner's decision of 2026-12-24, sec.semgrep-docs-bundle-headroom). §231 wants
    // the bundle under two thirds of Semgrep's --max-target-bytes (8,000,000, unchanged); 0.283's pages took the
    // two-space form past 5,333,333 bytes and 0.283 bought ~48 KB with one space. No indentation at all is the
    // lasting room: the same data, no whitespace between tokens. One page per line keeps a diff readable.
    `export const DOCS: DocPage[] = [\n${pages.map((p) => JSON.stringify(p)).join(',\n')}\n];\n`,
);

const words = pages.reduce((n, p) => n + p.sections.reduce((m, s) => m + s.text.split(' ').length, 0), 0);
console.log(`✓ ${path.relative(ROOT, OUT)} — ${pages.length} pages, ${pages.reduce((n, p) => n + p.sections.length, 0)} sections, ~${words} indexed words, ${imageCount} images`);
