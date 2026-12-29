#!/usr/bin/env node
/**
 * Headless Linux enrolment and the Linux management worker (0.256, §258),
 * the portal half and the generated scripts:
 *
 *   - the management ID's pattern and the one-name rule (deviceKeyOf):
 *     exactly one of a RustDesk ID or a management ID, never a number
 *     passed off as either;
 *   - the plan's target: a Windows plan names every computer by its RustDesk
 *     ID as before; a headless target has an empty RustDesk ID and a
 *     management ID, never both and never neither;
 *   - the artifact: a Linux action names the Linux worker build, a Windows
 *     action the Windows agent, and the signer's validatePlanAction refuses
 *     either way round;
 *   - linux.health.check@1: low risk, one device, closed (empty) parameters,
 *     read-only, not offered to ClientSt0r, and its result bounded, with
 *     unknown kept null;
 *   - readiness: no worker, a stale worker, another build, another
 *     architecture, a computer that is not Linux — each refused in words;
 *   - the Linux installer: --headless needs a token, generates a management
 *     ID of the right shape and never on the command line with the secret;
 *     --worker installs only a binary whose SHA-256 is the signed one; the
 *     signed variant takes the options from the environment, exactly "1";
 *     --uninstall removes the worker too; the RustDesk path is unchanged;
 *   - the read-only agent names every request by IDJ, keeps a management ID
 *     only of the right shape, and the macOS agent says the same as before
 *     on the wire.
 *
 * No database, no signer, no agent. Needs `nest build` (reads dist/).
 */
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const ROOT = path.join(here, '..', '..', '..');
const cat = require(path.join(dist, 'actions/catalog.js'));
const lw = require(path.join(dist, 'actions/linux-worker.js'));
const mid = require(path.join(dist, 'common/management-id.js'));
const inst = require(path.join(dist, 'public/posix-installers.js'));
const la = require(path.join(dist, 'public/linux-agent.js'));
const ma = require(path.join(dist, 'public/macos-agent.js'));
const goWorker = readFileSync(path.join(ROOT, 'tools/windows-installer/internal/action/worker.go'), 'utf8');

let passed = 0; const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const M = 'rm-0123456789abcdef0123456789abcdef';
const H = 'a'.repeat(64);

// ── The management ID ──────────────────────────────────────────────────────
check('the pattern is rm- and 32 lower-case hex, the same as the worker\'s and the database\'s',
  String(mid.MANAGEMENT_ID_RE) === '/^rm-[0-9a-f]{32}$/' && /ManagementIDRE = regexp\.MustCompile\(`\^rm-\[0-9a-f\]\{32\}\$`\)/.test(goWorker)
    && /"managementId" ~ '\^rm-\[0-9a-f\]\{32\}\$'/.test(readFileSync(path.join(ROOT, 'apps/api/prisma/migrations/0202_headless_identity_linux_worker/migration.sql'), 'utf8')));
check('deviceKeyOf: exactly one name, of its own shape',
  j(mid.deviceKeyOf({ managementId: M })) === j({ managementId: M }) && j(mid.deviceKeyOf({ rustdeskId: '123456789' })) === j({ rustdeskId: '123456789' })
    && mid.deviceKeyOf({}) === null && mid.deviceKeyOf({ managementId: M, rustdeskId: '123456789' }) === null
    && mid.deviceKeyOf({ managementId: '123456789' }) === null && mid.deviceKeyOf({ rustdeskId: M }) === null
    && mid.deviceKeyOf({ managementId: M.toUpperCase() }) === null && mid.deviceKeyOf({ managementId: `${M}0` }) === null);
check('a claim writes the one name and clears the other', j(mid.nodeNames({ managementId: M })) === j({ rustdeskId: null, managementId: M }) && j(mid.nodeNames({ rustdeskId: '123456789' })) === j({ rustdeskId: '123456789', managementId: null }));
check('headless: a management ID and no RustDesk ID', mid.isHeadless({ managementId: M, rustdeskId: null }) && !mid.isHeadless({ managementId: M, rustdeskId: '123456789' }) && !mid.isHeadless({ rustdeskId: '123456789' }));
check('the console\'s words', mid.NO_REMOTE_CONTROL === 'No remote control installed');

// ── The plan ───────────────────────────────────────────────────────────────
const tgt = (o = {}) => ({ endpointId: 'ep-linux01', businessId: 'biz-aaaaaaa', businessName: 'Acme', hostname: 'pve-01', deviceClass: 'SERVER', rustdeskId: '', managementId: M, deviceSecretSha256: H, ...o });
check('a headless target: empty RustDesk ID and a management ID', cat.Target.safeParse(tgt()).success);
check('a RustDesk target as before', cat.Target.safeParse(tgt({ rustdeskId: '123456789', managementId: undefined })).success);
check('never both, never neither, never a made-up number',
  !cat.Target.safeParse(tgt({ rustdeskId: '123456789' })).success && !cat.Target.safeParse(tgt({ managementId: undefined })).success
    && !cat.Target.safeParse(tgt({ rustdeskId: '', managementId: '123456789' })).success);
const now = Date.now();
const plan = (o = {}) => ({
  schema: cat.PLAN_SCHEMA, jobId: '0123456789abcdef0123456789abcdef', action: { id: 'linux.health.check', version: 1 },
  artifact: { target: 'linux/amd64/rem0te-linux-worker', sha256: H }, params: {}, targets: [tgt()],
  requestedBy: { userId: 'user-requester', name: 'Dana', via: 'portal' }, origin: { kind: 'technician', ticketRef: null }, reason: 'health before patching',
  policy: { risk: 'low', approvalsRequired: 1, customerSignoff: false }, window: { notBefore: new Date(now).toISOString(), notAfter: new Date(now + 3600_000).toISOString() },
  createdAt: new Date(now).toISOString(), approvers: [], signedAt: null, ...o,
});
const v = (p) => { const s = cat.Plan.safeParse(p); return s.success ? cat.validatePlanAction(s.data) : { ok: false, reason: 'schema' }; };
check('a Linux health check plan for a headless computer is valid', v(plan()).ok === true, j(v(plan())));
check('a Linux action naming the Windows agent is refused (artifact_mismatch)', v(plan({ artifact: { target: 'windows/rem0te-agent.exe', sha256: H } })).reason === 'artifact_mismatch');
check('a Windows action naming the Linux worker is refused (artifact_mismatch)', v(plan({ action: { id: 'windows.service.start', version: 1 }, params: { service: 'Spooler' }, targets: [tgt({ rustdeskId: '123456789', managementId: undefined, deviceClass: 'WORKSTATION' })] })).reason === 'artifact_mismatch');
check('a Windows plan still names every computer by its RustDesk ID (a headless target refused)',
  v(plan({ action: { id: 'windows.service.start', version: 1 }, params: { service: 'Spooler' }, artifact: { target: 'windows/rem0te-agent.exe', sha256: H }, targets: [tgt({ deviceClass: 'WORKSTATION' })] })).reason === 'bad_targets');
check('any other artifact does not parse', !cat.Plan.safeParse(plan({ artifact: { target: 'linux/riscv64/rem0te-linux-worker', sha256: H } })).success);
check('parameters are closed: anything in params is refused', v(plan({ params: { command: 'id' } })).reason === 'params_not_allowed');
check('one computer per plan', v(plan({ targets: [tgt(), tgt({ endpointId: 'ep-linux02', managementId: 'rm-ffffffffffffffffffffffffffffffff' })] })).reason === 'too_many_targets');
check('the risk is the catalog\'s: low, never claimed high or lower', v(plan({ policy: { risk: 'high', approvalsRequired: 2, customerSignoff: false } })).reason === 'risk_mismatch');

// ── The catalog entry ──────────────────────────────────────────────────────
const a = cat.LINUX_HEALTH_CHECK;
check('it is the twentieth action, after the nineteen Windows ones (0.293: disk cleanup the last of them; 0.259: the four Linux package actions follow it, 0.261: then the Linux service restart and reboot, 0.275: then the six Proxmox VE actions, 0.276: then the snapshot; 0.267: removable storage and 0.268: the local administrator rotation and 0.269: two application-control actions before it)', cat.CATALOG.length === 35 && cat.CATALOG[19] === a && a.id === 'linux.health.check' && a.version === 1 && cat.CATALOG.slice(0, 19).every((x) => x.platform === undefined));
check('Linux, low risk on any computer, one device, requestable from the Actions tab, not offered to ClientSt0r',
  a.platform === 'linux' && a.risk([{ deviceClass: 'SERVER' }]) === 'low' && a.maxTargets === 1 && a.direct === true && a.integration === false);
check('read only and safe to repeat; it says it has not run on a real Linux server',
  a.rollback.kind === 'read_only' && a.repeat.safe === true && a.warnings.includes(cat.LINUX_HEALTH_UNPROVEN) && /not yet run on a real Linux server/.test(cat.LINUX_HEALTH_UNPROVEN));
check('the worker targets are exactly the two architectures', j(cat.LINUX_WORKER_TARGETS) === j({ amd64: 'linux/amd64/rem0te-linux-worker', arm64: 'linux/arm64/rem0te-linux-worker' }));

// ── The result ─────────────────────────────────────────────────────────────
const health = { bootId: '0d6d3f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6', kernel: '6.8.0', uptimeSec: 60, root: { path: '/', freeBytes: 1, inodesFree: 2, inodesTotal: 3 }, var: null,
  pm: 'dpkg', pmLock: 'unknown', pmLocksHeld: [], pmDbOk: null, pmDbDetail: '', autoUpdaters: [{ name: 'unattended-upgrades', enabled: null, active: null }], errors: [], checkedAt: '2026-12-21T00:00:00Z' };
check('a result with unknowns parses, and unknown stays null', lw.LinuxHealthResult.safeParse(health).success && lw.LinuxHealthResult.parse(health).pmDbOk === null);
check('closed words only, bounded lists and strings',
  !lw.LinuxHealthResult.safeParse({ ...health, pmLock: 'probably' }).success && !lw.LinuxHealthResult.safeParse({ ...health, pm: 'pacman' }).success
    && !lw.LinuxHealthResult.safeParse({ ...health, errors: Array(17).fill('x') }).success && !lw.LinuxHealthResult.safeParse({ ...health, kernel: 'k'.repeat(65) }).success
    && !lw.LinuxHealthResult.safeParse({ ...health, autoUpdaters: [{ name: 'a b; reboot', enabled: true, active: true }] }).success
    && !lw.LinuxHealthResult.safeParse({ ...health, extra: 1 }).success);
check('only Linux catalog keys are kept from what a worker reports', j(lw.reportedLinuxActions(['linux.health.check@1', 'windows.service.start@1', 'linux.health.check@1', 'linux.x;y@1'])) === j(['linux.health.check@1']));

// ── Readiness ──────────────────────────────────────────────────────────────
const ep = (o = {}) => ({ platform: 'linux', linuxWorkerSha256: H, linuxWorkerArch: 'amd64', linuxWorkerActions: ['linux.health.check@1'], linuxWorkerSeenAt: new Date(), rustdeskNode: { rustdeskId: null, managementId: M, agentSecretHash: H }, ...o });
const served = () => ({ sha256: H });
const ready = (e, s = served) => lw.linuxWorkerReadiness(e, 'linux.health.check@1', s, new Date());
check('ready: a Linux computer whose worker is the published build and checked in', ready(ep()) === null);
check('not ready, each in words',
  /no enrolled device identity/.test(ready(ep({ rustdeskNode: { rustdeskId: null, managementId: null, agentSecretHash: H } })) ?? '')
    && /Linux computers only/.test(ready(ep({ platform: 'Windows' })) ?? '')
    && /not checked in/.test(ready(ep({ linuxWorkerSeenAt: null })) ?? '') && /not checked in/.test(ready(ep({ linuxWorkerSeenAt: new Date(Date.now() - lw.LINUX_WORKER_FRESH_MS - 1000) })) ?? '')
    && /does not report support/.test(ready(ep({ linuxWorkerActions: [] })) ?? '')
    && /architecture/.test(ready(ep({ linuxWorkerArch: 'riscv64' })) ?? '')
    && /No signed Linux worker build is published/.test(ready(ep(), () => null) ?? '')
    && /currently published signed build/.test(ready(ep({ linuxWorkerSha256: 'b'.repeat(64) })) ?? ''));

// ── The Linux installer ────────────────────────────────────────────────────
const emb = inst.buildLinuxInstaller('9.9.9', { mode: 'embedded', server: 'rem0te.example.com', version: '1.4.2', host: 'rem0te.example.com', key: 'A'.repeat(43) + '=', token: 'ab'.repeat(16), digests: { x86_64: H, aarch64: null }, worker: { amd64: 'c'.repeat(64), arm64: null } });
const sig = inst.buildLinuxInstaller('9.9.9', { mode: 'signed' });
const dir = mkdtempSync(path.join(tmpdir(), 'rem0te-lw-unit-'));
for (const [n, t] of [['emb.sh', emb], ['sig.sh', sig]]) {
  writeFileSync(path.join(dir, n), t);
  let err = ''; try { execFileSync('bash', ['-n', path.join(dir, n)], { stdio: 'pipe' }); } catch (e) { err = String(e.stderr); }
  check(`the ${n === 'emb.sh' ? 'embedded' : 'signed'} Linux installer parses (bash -n)`, !err, err);
}
check('options: --headless and --worker, anything else refused before anything changes',
  /for REM0TE_ARG in "\$@"; do\n {2}case "\$REM0TE_ARG" in\n {4}--headless\) REM0TE_OPT_HEADLESS=1 ;;\n {4}--worker\) REM0TE_OPT_WORKER=1 ;;\n {4}\*\) echo "ERROR: unknown option/.test(emb)
    && emb.indexOf('for REM0TE_ARG in') < emb.indexOf('PERM_PW='));
check('the signed variant takes them from the environment, exactly "1", and keeps a worker digest only of 64 lower-case hex',
  /if \[ "\$\{REM0TE_HEADLESS:-\}" = 1 \]; then REM0TE_OPT_HEADLESS=1; fi/.test(sig) && /if \[ "\$\{REM0TE_WORKER:-\}" = 1 \]; then REM0TE_OPT_WORKER=1; fi/.test(sig)
    && /REM0TE_WORKER_SHA_amd64="\$\{REM0TE_WORKER_SHA_amd64:-\}"; case "\$\{REM0TE_WORKER_SHA_amd64\}" in \*\[!0123456789abcdef\]\*\) REM0TE_WORKER_SHA_amd64="" ;; esac; \[ "\$\{#REM0TE_WORKER_SHA_amd64\}" -eq 64 \] \|\| REM0TE_WORKER_SHA_amd64=""/.test(sig)
    && !/REM0TE_HEADLESS/.test(emb) && /REM0TE_WORKER_SHA_amd64="c{64}"/.test(emb) && /REM0TE_WORKER_SHA_arm64=""/.test(emb));
check('--headless needs a token, and stops before anything is installed without one',
  /if \[ "\$\{REM0TE_OPT_HEADLESS\}" = 1 \] && \[ -z "\$\{CLAIM_TOKEN\}" \]; then\n\s+echo -e "[^"]*--headless needs an enrolment link or deployment key[^"]*"; exit 1/.test(emb)
    && emb.indexOf('--headless needs an enrolment link') < emb.indexOf('AGENT_STATE='));
const hl = emb.slice(emb.indexOf('if [ "${REM0TE_OPT_HEADLESS}" = 1 ]; then\n# ── Headless'), emb.indexOf('echo "  Reboot Remote — Installing RustDesk remote support client"'));
check('headless: no RustDesk is downloaded, installed, configured or started',
  hl.length > 500 && !/rustdesk(?!\s*ID)|dpkg|apt-get|systemctl/i.test(hl.split('\n').filter((l) => !/^\s*#/.test(l)).join('\n').replace(/no RustDesk|RustDesk ID|no remote control/gi, '')), hl.slice(0, 200));
check('headless: the management ID is kept from the config only when it has the shape, otherwise made from /dev/urandom, and checked again',
  /MGMT_ID=\$\(sed -n 's\/\^MANAGEMENT_ID=\/\/p' \/etc\/rem0te-agent\.conf/.test(hl) && /MGMT_ID="rm-\$\(od -An -N16 -tx1 \/dev\/urandom/.test(hl)
    && (hl.match(/\[\[ "\$\{MGMT_ID\}" =~ \^rm-\[0-9a-f\]\{32\}\$ \]\]/g) ?? []).length === 2);
check('headless: the claim names the management ID, and the body (with the secret) goes on stdin, never on curl\'s command line',
  /\| curl -sf -X POST "https:\/\/\$\{HOST_ADDR\}\/api\/v1\/enrollment\/claim" -H "Content-Type: application\/json" --data-binary @- >\/dev\/null; then/.test(hl)
    && /"managementId":"%s"/.test(hl) && !/rustdeskId/.test(hl) && !/curl[^\n]*AGENT_SECRET/.test(hl));
check('the agent\'s config carries the management ID for a headless install', /if \[ -n "\$\{MGMT_ID\}" \]; then \( umask 022; printf 'MANAGEMENT_ID=%s\\n' "\$\{MGMT_ID\}" >> \/etc\/rem0te-agent\.conf \); fi/.test(emb));
const wk = emb.slice(emb.indexOf('if [ "${REM0TE_OPT_WORKER}" = 1 ]; then'), emb.indexOf('if [ "${REM0TE_OPT_HEADLESS}" = 1 ]; then\n  echo ""'));
check('--worker: downloads over https into a private directory, installs only with the signed SHA-256, then the unit',
  /W_DIR=\$\(mktemp -d \/tmp\/rem0te-worker\.XXXXXXXX\)/.test(wk) && /curl -fsSL --proto '=https' -o "\$\{W_DIR\}\/rem0te-linux-worker" "https:\/\/\$\{HOST_ADDR\}\/api\/v1\/public\/updates\/targets\/linux\/\$\{W_ARCH\}\/\$\{W_SHA\}\.rem0te-linux-worker"/.test(wk)
    && wk.indexOf('if [ "${W_GOT}" != "${W_SHA}" ]; then') < wk.indexOf('install -m 0755 -o root -g root "${W_DIR}/rem0te-linux-worker"')
    && /\[ -z "\$\{W_SHA\}" \]/.test(wk) && /rm -f \/var\/lib\/rem0te-worker\/endpoint/.test(wk));
check('the worker\'s unit: root, no ProtectSystem (apt must work later), its state private, no module loading or raw I/O',
  /ExecStart=\/usr\/local\/lib\/rem0te\/rem0te-linux-worker run/.test(la.LINUX_WORKER_SERVICE) && !/ProtectSystem|NoNewPrivileges|RestrictSUIDSGID/.test(la.LINUX_WORKER_SERVICE)
    && /StateDirectoryMode=0700/.test(la.LINUX_WORKER_SERVICE) && /CapabilityBoundingSet=~CAP_SYS_MODULE CAP_SYS_RAWIO/.test(la.LINUX_WORKER_SERVICE));
const un = emb.slice(emb.indexOf('--uninstall" ]; then'), emb.indexOf('exit 0\nfi'));
check('--uninstall removes the worker, its unit and its state too', /systemctl disable --now rem0te-linux-worker\.service/.test(un) && /rm -f \/etc\/systemd\/system\/rem0te-linux-worker\.service \/usr\/local\/lib\/rem0te\/rem0te-linux-worker/.test(un) && /rm -rf \/var\/lib\/rem0te-worker/.test(un));
check('the RustDesk path is unchanged: the same download, verification and claim',
  /rem0te_verify "\$\{TMP_DEB\}" "\$\{WANT_SHA\}"/.test(emb) && /\\"rustdeskId\\":\\"\$\{RD_ID\}\\"/.test(emb));
// ── The read-only agent ────────────────────────────────────────────────────
const lin = la.buildLinuxAgentScript('9.9.9'), mac = ma.buildMacosAgentScript('9.9.9');
check('every request names the computer by IDJ, in both agents', (lin.match(/\{\$IDJ,/g) ?? []).length === 4 && (mac.match(/\{\$IDJ,/g) ?? []).length === 4 && !/\\"rustdeskId\\":\\"\$RID\\",\\"agentSecret/.test(lin));
check('Linux: a management ID from the config only of its shape; else the RustDesk ID as before',
  /MID=\$\(conf_get MANAGEMENT_ID\)\nprintf '%s' "\$MID" \| grep -Eq '\^rm-\[0-9a-f\]\{32\}\$' \|\| MID=''/.test(lin) && /IDJ="\\"managementId\\":\\"\$MID\\""/.test(lin) && /IDJ="\\"rustdeskId\\":\\"\$RID\\""/.test(lin));
check('macOS: always its RustDesk ID (the same bytes on the wire)', /IDJ="\\"rustdeskId\\":\\"\$RID\\""/.test(mac) && !/managementId/.test(mac));

// ── The computer page (0.313, dm.linux-worker-update-console) ──────────────
{
  const now = new Date('2026-12-28T12:00:00Z');
  const H2 = 'b'.repeat(64);
  const facts = (o = {}) => ({ platform: 'linux', linuxWorkerVersion: '0.308.0', linuxWorkerSha256: H, linuxWorkerArch: 'amd64', linuxWorkerSeenAt: new Date(now.getTime() - 60_000), linuxWorkerUpdate: null, ...o });
  const served = (a) => (a === 'amd64' ? { sha256: H } : null);
  check('page: not Linux, or no worker poll: nothing drawn', lw.linuxWorkerView(facts({ platform: 'windows' }), served, now) === null
    && lw.linuxWorkerView(facts({ platform: 'macos' }), served, now) === null && lw.linuxWorkerView(facts({ linuxWorkerSeenAt: null }), served, now) === null);
  check('page: current, out of date (says how it updates), no published build', lw.linuxWorkerView(facts(), served, now)?.state === 'current'
    && /Client updates/.test(lw.linuxWorkerView(facts({ linuxWorkerSha256: H2 }), served, now)?.detail ?? '')
    && lw.linuxWorkerView(facts({ linuxWorkerArch: 'arm64' }), served, now)?.state === 'no_build' && lw.linuxWorkerView(facts({ linuxWorkerArch: 'mips' }), served, now)?.state === 'no_build');
  check('page: silent past the fresh window is "not checking in", before anything else',
    lw.linuxWorkerView(facts({ linuxWorkerSeenAt: new Date(now.getTime() - lw.LINUX_WORKER_FRESH_MS - 1), linuxWorkerSha256: H2 }), served, now)?.state === 'stale'
      && lw.linuxWorkerView(facts({ linuxWorkerSeenAt: new Date(now.getTime() - lw.LINUX_WORKER_FRESH_MS) }), served, now)?.state === 'current');
  const phases = ['installed', 'committed', 'rolled_back', 'refused', 'failed'];
  check('page: each §312 phase in words; no report or a malformed one is null',
    phases.every((p) => { const v = lw.linuxWorkerView(facts({ linuxWorkerUpdate: `${p} ${'c'.repeat(12)} ${'d'.repeat(12)}` }), served, now); return v?.lastUpdate?.phase === p && v.lastUpdate.text.length > 10; })
      && lw.workerUpdatePhase(null) === null && lw.workerUpdatePhase('installed $(id) x') === null && lw.workerUpdatePhase(`upgraded ${'c'.repeat(12)} ${'d'.repeat(12)}`) === null);
  const v = lw.linuxWorkerView(facts({ linuxWorkerUpdate: `committed ${'c'.repeat(12)} ${'d'.repeat(12)}` }), served, now);
  check('page: the view carries no digest, not even the report\'s short builds', !j(v).includes(H) && !j(v).includes('c'.repeat(12)) && !j(v).includes('d'.repeat(12)) && !('sha256' in v));
}

if (failures.length) { console.error(`unit-linux-worker: ${failures.length} failed of ${passed + failures.length}`); for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
console.log(`unit-linux-worker: ${passed} passed`);
