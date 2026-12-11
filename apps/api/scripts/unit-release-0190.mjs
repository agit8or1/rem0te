#!/usr/bin/env node
/**
 * Unit (0.190, §180): the cleanup release. No database, no network, no Caddy
 * (e2e-assist-caddy.mjs runs the real one).
 *
 *   - Redis is gone (ops.unused-redis-server): the API parses no REDIS_URL,
 *     its services view lists no Redis, no API source names redis, the API's
 *     systemd unit waits for no redis.service, and install.sh neither
 *     installs, enables nor configures it. On a host that already has it the
 *     installer only prints how to remove it (run here, with a stub dpkg);
 *   - /assist/* goes straight to the API (ops.next-rewrite-body-limit): the
 *     shipped Caddyfile and both of install.sh's Caddyfiles, rendered by bash
 *     as the installer writes them, rewrite /assist/* to /api/v1{uri} on the
 *     API's port; and the rendered access-log filter keeps `${1}` (install.sh
 *     0.189 wrote the domain there);
 *   - lib/totp-fresh.mjs only hands out a code at least 3 s into its step and
 *     with at least 8 s left (a fake clock);
 *   - the report drill-down links' names start with their visible text, and
 *     the schedules row's actions wrap;
 *   - the screen-reader lab resolves Playwright's CLI through Node, not npx.
 *
 *   node apps/api/scripts/unit-release-0190.mjs
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '..', '..', '..');
const read = (f) => readFileSync(path.join(repo, f), 'utf8');
const failures = [];
let passed = 0;
const check = (ok, name, detail = '') => { if (ok) { passed++; console.log(`  ok   ${name}`); } else { failures.push(name); console.log(`  FAIL ${name}${detail ? `\n       ${detail}` : ''}`); } };
const walk = (d) => readdirSync(d).flatMap((n) => { const p = path.join(d, n); return statSync(p).isDirectory() ? walk(p) : [p]; });
const REDIS = /\bredis\b/i;

// ── Redis ───────────────────────────────────────────────────────────────────
console.log('Redis: not used, not installed');
const cfg = read('apps/api/src/config/configuration.ts');
check(!/REDIS/.test(cfg), 'configuration.ts parses no REDIS_URL');
const admin = read('apps/api/src/admin/admin.service.ts');
check(!REDIS.test(admin) && /name: 'PostgreSQL', unit: 'postgresql'/.test(admin), 'the services view lists no Redis');
const src = walk(path.join(repo, 'apps/api/src')).filter((f) => /\.(ts|js|json)$/.test(f));
const naming = src.filter((f) => REDIS.test(readFileSync(f, 'utf8')));
check(src.length > 100 && naming.length === 0, 'no file under apps/api/src names redis', naming.join(', '));
const unit = read('deploy/systemd/reboot-remote-api.service');
check(!REDIS.test(unit) && /^After=network\.target postgresql\.service rem0te-hostd\.socket$/m.test(unit) && /^Wants=postgresql\.service rem0te-hostd\.socket$/m.test(unit), 'the API unit waits for PostgreSQL and the host helper, not redis.service');
const install = read('deploy/scripts/install.sh');
const redisLines = install.split('\n').filter((l) => REDIS.test(l));
check(!/apt-get install[^\n]*(?:\\\n[^\n]*)*redis-server/.test(install) && !/systemctl (?:enable|start|restart)[^\n]*redis/.test(install) && !/REDIS_URL/.test(install),
  'install.sh neither installs, enables nor configures Redis');
check(redisLines.length > 0 && redisLines.every((l) => /^\s*#/.test(l) || /dpkg-query -W -f='\$\{Status\}' redis-server/.test(l) || /^\s*info "redis-server is installed but Rem0te no longer uses it; to remove it: sudo systemctl disable --now redis-server && sudo apt-get purge -y redis-server redis-tools"$/.test(l)),
  'install.sh names redis only in its comment, the presence test and the one-line note', redisLines.join(' | '));
const deployOthers = walk(path.join(repo, 'deploy')).filter((f) => !f.endsWith(path.join('scripts', 'install.sh')) && REDIS.test(readFileSync(f, 'utf8')));
check(deployOthers.length === 0, 'nothing else under deploy/ names redis', deployOthers.join(', '));
for (const f of ['.env.example', 'apps/api/.env.example']) check(!/REDIS/.test(read(f)), `${f} has no REDIS_URL`);

// The note, run as written: a stub dpkg-query says the package is (or is not) installed.
{
  const block = install.match(/# ─── Redis \(no longer used, 0\.190\)[^\n]*\n([\s\S]*?\nfi\n)/)?.[1] ?? '';
  const dir = mkdtempSync(path.join(tmpdir(), 'r190-dpkg-'));
  try {
    const stub = path.join(dir, 'dpkg-query');
    const run = (installed) => {
      writeFileSync(stub, `#!/bin/sh\n${installed ? "printf 'install ok installed'" : 'exit 1'}\n`); chmodSync(stub, 0o755);
      return spawnSync('bash', ['-c', `set -euo pipefail\ninfo() { echo "INFO $*"; }\n${block}\necho DONE`], { env: { PATH: `${dir}:${process.env.PATH}` }, encoding: 'utf8' });
    };
    const yes = run(true), no = run(false);
    check(block.includes('dpkg-query') && yes.status === 0 && /INFO redis-server is installed but Rem0te no longer uses it/.test(yes.stdout) && /DONE/.test(yes.stdout), 'with redis-server installed the installer prints the note and goes on', yes.stdout + yes.stderr);
    check(no.status === 0 && !/INFO/.test(no.stdout) && /DONE/.test(no.stdout), 'without it, nothing is printed and nothing fails (set -euo pipefail)', no.stdout + no.stderr);
    check(!/systemctl|apt-get|purge|remove/.test(block.replace(/info "[^"]*"/, '')), 'the installer itself never stops or removes it');
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

// ── /assist/* straight to the API ───────────────────────────────────────────
console.log('Caddy: /assist/* to the API');
const ASSIST = /handle \/assist\/\* \{\n\s*rewrite \* \/api\/v1\{uri\}\n\s*reverse_proxy localhost:3001\n\s*\}/;
const caddy = read('deploy/caddy/Caddyfile');
check(ASSIST.test(caddy) && (caddy.match(/handle \/assist\/\*/g) ?? []).length === 1, 'deploy/caddy/Caddyfile sends /assist/* to the API as /api/v1/assist/*');
const heredocs = [...install.matchAll(/cat > \/etc\/caddy\/Caddyfile << EOF\n([\s\S]*?)\nEOF\n/g)].map((m) => m[1]);
check(heredocs.length === 2, 'install.sh writes two Caddyfiles (plain HTTP and HTTPS)');
for (const [i, body] of heredocs.entries()) {
  const r = spawnSync('bash', ['-c', `set -- "$DOMAIN"\ncat <<EOF\n${body}\nEOF`], { env: { PATH: process.env.PATH, DOMAIN: 'rem0te.example.com', SERVER_IP: '192.0.2.10' }, encoding: 'utf8' });
  const out = r.stdout ?? '';
  const name = i === 0 ? 'plain HTTP' : 'HTTPS';
  check(r.status === 0 && ASSIST.test(out), `install.sh (${name}): the rendered Caddyfile sends /assist/* to the API`);
  check((out.match(/"\$\{1\}REDACTED"/g) ?? []).length === 2 && !/rem0te\.example\.comREDACTED/.test(out), `install.sh (${name}): the rendered access-log filter keeps \${1}, never the domain`, out.match(/"[^"]*REDACTED"/g)?.join(' '));
  check(out.indexOf('handle /assist/*') < out.indexOf('handle /* {'), `install.sh (${name}): the /assist route is written before the web app's catch-all`);
}
const proxy = read('apps/web/proxy.ts');
check(/from 0\.190 Caddy sends `\/assist\/\*` straight to the API/.test(proxy), 'proxy.ts says where /assist goes now');

// ── TOTP ────────────────────────────────────────────────────────────────────
console.log('lib/totp-fresh.mjs');
{
  const { freshWindow, freshTotp } = await import(pathToFileURL(path.join(here, 'lib/totp-fresh.mjs')).href);
  const realNow = Date.now, realTimeout = globalThis.setTimeout;
  let clock = 0;
  Date.now = () => clock;
  globalThis.setTimeout = (fn, ms) => { clock += ms; return realTimeout(fn, 0); };
  const at = async (sec) => { clock = 1_000_000_020 * 1000 - (1_000_000_020 % 30) * 1000 + sec * 1000; const t0 = clock; await freshWindow(); return { waited: (clock - t0) / 1000, into: (clock / 1000) % 30 }; };
  try {
    const mid = await at(10), early = await at(1), late = await at(23), edge = await at(29.6);
    check(mid.waited === 0, 'mid-step: no wait', JSON.stringify(mid));
    check(early.waited === 2 && Math.abs(early.into - 3) < 1e-6, 'one second in: waits until 3 s in', JSON.stringify(early));
    check(Math.abs(late.waited - 10) < 1e-6 && Math.abs(late.into - 3) < 1e-6, '7 s left: waits for the next step, 3 s in', JSON.stringify(late));
    check(Math.abs(edge.waited - 3.4) < 1e-6 && Math.abs(edge.into - 3) < 1e-6, 'at the edge (0.4 s left): the next step, 3 s in', JSON.stringify(edge));
    clock = 1_000_000_010 * 1000 + 5000;
    const code = await freshTotp({ generate: (s) => `code-for-${s}@${Math.floor(clock / 30000)}` }, 'S');
    check(code === `code-for-S@${Math.floor(clock / 30000)}`, 'freshTotp generates after the wait, with the step it waited for');
  } finally { Date.now = realNow; globalThis.setTimeout = realTimeout; }
}
const usesFresh = ['e2e-sso-identity.mjs', 'e2e-invite-accept.mjs', 'e2e-credentials.mjs', 'e2e-security-audit-0183.mjs', 'e2e-mfa-enrol.mjs']
  .filter((f) => !/from '\.\/lib\/totp-fresh\.mjs'/.test(readFileSync(path.join(here, f), 'utf8')));
check(usesFresh.length === 0, 'the suites that sign in with a code use it', usesFresh.join(', '));
const sso = readFileSync(path.join(here, 'e2e-sso-identity.mjs'), 'utf8');
check(!/code: authenticator\.generate\(/.test(sso) && (sso.match(/await freshTotp\(authenticator, /g) ?? []).length === 2, 'e2e-sso-identity generates no code at a step\'s edge');
const kev = readFileSync(path.join(here, 'e2e-kev-exposure-prompt.mjs'), 'utf8');
check(/waitFor\(async \(\) => stub\.kev > n0 && \(await rows\(pc\.r1\)\)\.length > 0 && \(await rows\(pc\.r3\)\)\.length > 0, 20_000\)/.test(kev), 'e2e-kev-exposure-prompt waits for r1 and r3 before judging r3 and r2');

// ── The console ─────────────────────────────────────────────────────────────
console.log('Reports: drill-down names and the schedules row');
const kit = read('apps/web/components/reports/report-kit.tsx');
check(!/aria-label=\{`\$\{label\}: show/.test(kit) && /<span className="sr-only"> \{label\}: show these devices<\/span>/.test(kit), 'a figure link is named by its visible value first, then the figure (no aria-label)');
check(/aria-label=\{`\$\{devices\} device\$\{devices === 1 \? '' : 's'\} \(\$\{label\}\): show them`\}/.test(kit), 'a "N devices" link\'s name starts with "N devices"');
check(/aria-label=\{`\$\{r\.count\} device/.test(read('apps/web/app/(app)/reports/endpoint-health/page.tsx')), 'endpoint health: a reason count\'s name starts with the count');
check(/aria-label=\{`\$\{e\[st\]\} device/.test(read('apps/web/app/(app)/reports/software-compliance/page.tsx')), 'software compliance: an entry count\'s name starts with the count');
check(/<div className="ml-auto flex flex-wrap justify-end gap-1">/.test(read('apps/web/app/(app)/reports/schedules/page.tsx')), 'the schedules row\'s actions wrap on a phone');

// ── The screen-reader lab ───────────────────────────────────────────────────
console.log('Screen-reader lab');
const wf = read('.github/workflows/lab-screen-reader.yml');
check(!/^\s*npx (?:--yes )?playwright/m.test(wf) && (wf.match(/node "\$\(node -p "require\.resolve\('@playwright\/test\/cli'\)"\)" install chromium/g) ?? []).length === 2, 'Playwright\'s browser is installed through its CLI resolved by Node, on both runners');

console.log(`\nunit-release-0190: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
