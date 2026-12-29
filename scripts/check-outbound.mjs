#!/usr/bin/env node
// Outbound communication inventory check (0.318, §329).
//
// Every external host written as a URL literal in shipped code — the API, the
// console, the launcher, the agents, the installers and deploy/ — must be in
// security/outbound-inventory.json: either as a destination some component
// connects to, or as a host that is only shown to a person as a link. A new
// destination nobody listed fails CI. Reserved example names (.example,
// .invalid, .test, .localhost, example.com/.org/.net) are not destinations.
//
// What it cannot see: destinations an operator configures at runtime (SMTP,
// webhooks, ClientSt0r, an AI endpoint, SSO). Those are listed in the
// inventory as configurable patterns with the code that makes the call, and
// this check confirms that code still exists. It never fetches anything.
//
//   node scripts/check-outbound.mjs           check
//   node scripts/check-outbound.mjs --list    every host found, with files
import { readFileSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const INVENTORY = 'security/outbound-inventory.json';

/** Shipped code: what runs on the server, the console, an endpoint or the installer host. */
export const SCAN_ROOTS = [
  'apps/api/src', 'apps/api/prisma/schema.prisma',
  'apps/web/app', 'apps/web/components', 'apps/web/lib', 'apps/web/hooks', 'apps/web/proxy.ts', 'apps/web/next.config.js',
  'apps/launcher/src', 'apps/launcher/src-tauri/src', 'apps/launcher/src-tauri/tauri.conf.json',
  'tools/windows-installer', 'tools/posix-installer', 'tools/windows-bootstrap',
  'deploy',
];
const CODE_EXT = /\.(ts|tsx|js|mjs|cjs|go|rs|sh|ps1|py|conf|service|timer|json|prisma|toml|Caddyfile)$|(^|\/)Caddyfile[^/]*$/;
/** Tests, fixtures and generated files ship nothing that connects. */
const NOT_SHIPPED = /(\.spec\.|\.test\.|_test\.go$|\/__tests__\/|\/test\/|\/tests\/|\/testdata\/|\/fixtures?\/|\.generated\.)/;
const RESERVED = /(^|\.)(example|invalid|test|localhost|local|lan|internal)$|(^|\.)example\.(com|org|net)$|^localhost$/i;
const URL_RE = /\bhttps?:\/\/([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)/g;
const WSS_RE = /\bwss?:\/\/([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)/g;

export function isReserved(host) {
  return RESERVED.test(host) || /^\d+\.\d+\.\d+\.\d+$/.test(host);
}

export function scanText(text) {
  const hosts = new Set();
  for (const re of [URL_RE, WSS_RE]) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text))) {
      const h = m[1].toLowerCase().replace(/\.$/, '');
      if (!/[a-z]/.test(h.split('.').pop())) continue; // version-like, not a host
      hosts.add(h);
    }
  }
  return hosts;
}

export function listFiles(root = ROOT) {
  const out = execFileSync('git', ['ls-files', '--', ...SCAN_ROOTS], { cwd: root, encoding: 'utf8' });
  return out.split('\n').filter((f) => f && CODE_EXT.test(f) && !NOT_SHIPPED.test(f));
}

export function scanRepo(root = ROOT) {
  const found = new Map(); // host -> Set(files)
  for (const f of listFiles(root)) {
    let text;
    try { text = readFileSync(path.join(root, f), 'utf8'); } catch { continue; }
    for (const h of scanText(text)) {
      if (isReserved(h)) continue;
      if (!found.has(h)) found.set(h, new Set());
      found.get(h).add(f);
    }
  }
  return found;
}

/** Matches a host against an inventory pattern: exact, or `*.suffix`. */
export function hostMatches(pattern, host) {
  if (pattern.startsWith('*.')) return host.endsWith(pattern.slice(1)) || host === pattern.slice(2);
  return pattern === host;
}

/** Returns a list of problems; empty means the inventory covers the code. */
export function checkInventory(inv, found, fileExists = (p) => existsSync(path.join(ROOT, p))) {
  const problems = [];
  if (inv?.schemaVersion !== 1) problems.push('inventory schemaVersion must be 1');
  const conns = Array.isArray(inv?.connections) ? inv.connections : [];
  const links = inv?.linkOnly && typeof inv.linkOnly === 'object' ? inv.linkOnly : {};
  const ids = new Set();
  const REQ = ['id', 'component', 'destination', 'port', 'purpose', 'trigger', 'data', 'disable', 'offlineImpact', 'thirdParty'];
  for (const c of conns) {
    for (const k of REQ) if (typeof c[k] !== 'string' || !c[k].trim()) problems.push(`${c.id ?? '?'}: ${k} must be a non-empty string`);
    if (!/^[a-z0-9][a-z0-9.-]*$/.test(c.id ?? '')) problems.push(`${c.id}: id must be lower-case, stable`);
    if (ids.has(c.id)) problems.push(`${c.id}: duplicate id`);
    ids.add(c.id);
    if (!['required', 'optional'].includes(c.need)) problems.push(`${c.id}: need must be required or optional`);
    if (![true, false, null].includes(c.enabledByDefault)) problems.push(`${c.id}: enabledByDefault must be true, false or null`);
    if (!Array.isArray(c.hosts)) problems.push(`${c.id}: hosts must be an array (empty for a configurable destination)`);
    if (!Array.isArray(c.code) || c.code.length === 0) problems.push(`${c.id}: code must name at least one file that makes or configures the call`);
    for (const p of c.code ?? []) if (!fileExists(p.replace(/#.*$/, ''))) problems.push(`${c.id}: code reference ${p} does not exist`);
  }
  for (const [h, why] of Object.entries(links)) {
    if (typeof why !== 'string' || !why.trim()) problems.push(`linkOnly ${h}: needs a reason`);
  }
  const covered = (h) => conns.some((c) => (c.hosts ?? []).some((p) => hostMatches(p, h))) || Object.keys(links).some((p) => hostMatches(p, h));
  for (const [h, files] of found) {
    if (!covered(h)) problems.push(`new external destination ${h} (in ${[...files].slice(0, 3).join(', ')}) is not in ${INVENTORY}: add it as a connection, or as linkOnly with its reason`);
  }
  // A listed host the code no longer names is drift too: the page would describe traffic that is gone.
  const all = [...conns.flatMap((c) => (c.hosts ?? []).map((h) => [c.id, h])), ...Object.keys(links).map((h) => ['linkOnly', h])];
  for (const [id, p] of all) {
    if (![...found.keys()].some((h) => hostMatches(p, h))) problems.push(`${id}: host ${p} is listed but no shipped code names it any more`);
  }
  return problems;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const found = scanRepo();
  if (process.argv.includes('--list')) {
    for (const [h, files] of [...found].sort()) console.log(`${h}\t${[...files].join(' ')}`);
    process.exit(0);
  }
  const inv = JSON.parse(readFileSync(path.join(ROOT, INVENTORY), 'utf8'));
  const problems = checkInventory(inv, found);
  if (problems.length) {
    for (const p of problems) console.error(`✗ ${p}`);
    process.exit(1);
  }
  console.log(`✓ outbound inventory: ${found.size} external hosts in shipped code, all listed (${inv.connections.length} connections, ${Object.keys(inv.linkOnly).length} link-only hosts)`);
}
