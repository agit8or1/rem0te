#!/usr/bin/env node
/**
 * The macOS management worker, portal half (0.310, macos.management-worker,
 * the owner's decision of 2026-12-28):
 *
 *   - its signed targets, the portal's and the worker's the same;
 *   - what the computer page says about it: nothing for a computer that is
 *     not a Mac or whose worker never polled; not checking in, no published
 *     build, out of date or current, each in words;
 *   - migration 0300 keeps a Mac's report in its own columns, the digest is
 *     a credential column no computer answer carries;
 *   - (0.310.2, §32) the macOS installer: --worker only as root, the worker
 *     installed only with its signed digest under /Library/Rem0te, its
 *     LaunchDaemon root, KeepAlive, fixed paths; --uninstall removes it;
 *     unknown options refused; both variants parse under bash -n; the
 *     verifying bootstrap and the release name the macOS targets.
 *
 * No database, no agent. Needs `nest build` (reads dist/).
 */
import path from 'node:path';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const ROOT = path.join(here, '..', '..', '..');
const cat = require(path.join(dist, 'actions/catalog.js'));
const mw = require(path.join(dist, 'actions/macos-worker.js'));
const cc = require(path.join(dist, 'endpoints/credential-columns.js'));
const inst = require(path.join(dist, 'public/posix-installers.js'));
const ma = require(path.join(dist, 'public/macos-agent.js'));
const goWorker = readFileSync(path.join(ROOT, 'tools/windows-installer/internal/action/worker.go'), 'utf8');

let passed = 0; const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const H = 'a'.repeat(64), H2 = 'b'.repeat(64);

const workerMain = readFileSync(path.join(ROOT, 'tools/windows-installer/cmd/rem0te-macos-worker/main.go'), 'utf8');
check('failed polls never use a partial restart result and successful polls preserve it',
  /s, err := linuxworker\.PollOnce\(o\)\s+if err != nil \{\s+return false, err\s+\}/.test(workerMain)
  && workerMain.includes('return s.Restart, nil'));

// ── Targets ────────────────────────────────────────────────────────────────
check('the macOS targets, the same in the portal and the worker',
  cat.MACOS_WORKER_TARGETS.amd64 === 'macos/amd64/rem0te-macos-worker' && cat.MACOS_WORKER_TARGETS.arm64 === 'macos/arm64/rem0te-macos-worker'
    && goWorker.includes('"amd64": "macos/amd64/rem0te-macos-worker"') && goWorker.includes('"arm64": "macos/arm64/rem0te-macos-worker"'));
check('the Linux targets are unchanged', cat.LINUX_WORKER_TARGETS.amd64 === 'linux/amd64/rem0te-linux-worker');

// ── The computer page ──────────────────────────────────────────────────────
const now = new Date('2026-12-28T12:00:00Z');
const facts = (o = {}) => ({ platform: 'macos', macosWorkerVersion: '0.310.0', macosWorkerSha256: H, macosWorkerArch: 'arm64', macosWorkerSeenAt: new Date(now.getTime() - 60_000), macosWorkerUpdate: null, ...o });
const served = (a) => (a === 'arm64' ? { sha256: H } : null);
check('not a Mac: nothing', mw.macosWorkerView(facts({ platform: 'linux' }), served, now) === null && mw.macosWorkerView(facts({ platform: 'windows' }), served, now) === null);
check('a Mac whose worker never polled: nothing (no worker, nothing drawn)', mw.macosWorkerView(facts({ macosWorkerSeenAt: null }), served, now) === null);
check('current', mw.macosWorkerView(facts(), served, now)?.state === 'current');
check('another build: out of date, and it says how it updates', (() => { const v = mw.macosWorkerView(facts({ macosWorkerSha256: H2 }), served, now); return v?.state === 'outdated' && /Client updates/.test(v.detail); })());
check('no published build for its architecture', mw.macosWorkerView(facts({ macosWorkerArch: 'amd64' }), served, now)?.state === 'no_build'
  && mw.macosWorkerView(facts({ macosWorkerArch: 'ppc' }), served, now)?.state === 'no_build');
check('silent for longer than the fresh window: not checking in, before anything else',
  mw.macosWorkerView(facts({ macosWorkerSeenAt: new Date(now.getTime() - mw.MACOS_WORKER_FRESH_MS - 1), macosWorkerSha256: H2 }), served, now)?.state === 'stale'
    && mw.macosWorkerView(facts({ macosWorkerSeenAt: new Date(now.getTime() - mw.MACOS_WORKER_FRESH_MS) }), served, now)?.state === 'current');
check('the view carries no digest', !JSON.stringify(mw.macosWorkerView(facts(), served, now)).includes(H));

// ── Storage ────────────────────────────────────────────────────────────────
const mig = readFileSync(path.join(ROOT, 'apps/api/prisma/migrations/0300_macos_worker/migration.sql'), 'utf8');
check('migration 0300: its own columns, digest, architecture and report constrained',
  /ADD COLUMN "macosWorkerSeenAt" TIMESTAMP\(3\)/.test(mig) && /"macosWorkerSha256" ~ '\^\[0-9a-f\]\{64\}\$'/.test(mig)
    && /"macosWorkerArch" IN \('amd64', 'arm64'\)/.test(mig) && /"macosWorkerUpdate" ~ '\^\(installed\|committed\|rolled_back\|refused\|failed\) /.test(mig) && !/linuxWorker/.test(mig.replace(/^--.*$/gm, '')));
check('the digest is a credential column no computer answer carries', cc.ENDPOINT_CREDENTIAL_COLUMNS.includes('macosWorkerSha256')
  && !('macosWorkerSha256' in cc.stripEndpointCredentials({ macosWorkerSha256: H, macosWorkerVersion: '1' })));

// ── The installer (0.310.2, §32) ───────────────────────────────────────────
const D = { x86_64: 'c'.repeat(64), aarch64: 'd'.repeat(64) };
const embedded = (worker) => inst.buildMacosInstaller('0.310.2', { mode: 'embedded', server: 'rem0te.example.com', version: '1.4.1', host: 'rem0te.example.com', key: 'k'.repeat(44), token: 'ab'.repeat(16), digests: D, worker });
const emb = embedded({ amd64: H, arm64: H2 });
const sig = inst.buildMacosInstaller('0.310.2', { mode: 'signed' });
const tmp = mkdtempSync(path.join(tmpdir(), 'rem0te-unit-mw-'));
const parses = (src) => { const f = path.join(tmp, 'i.sh'); writeFileSync(f, src); try { execFileSync('bash', ['-n', f]); return true; } catch { return false; } };
check('both installer variants parse (bash -n)', parses(emb) && parses(sig));
check('--worker is the one option; anything else refused before a change',
  /--worker\) REM0TE_OPT_WORKER=1 ;;/.test(emb) && /\*\) echo "ERROR: unknown option \$REM0TE_ARG \(this installer takes --worker or --uninstall\)\. Nothing was changed\."; exit 1 ;;/.test(emb)
    && emb.indexOf('REM0TE_OPT_WORKER=0') < emb.indexOf('PERM_PW='));
check('--worker without sudo is refused before anything changes', /if \[ "\$\{REM0TE_OPT_WORKER\}" = 1 \] && \[ "\$\{IS_ROOT\}" != 1 \]; then\n\s*echo "ERROR: --worker needs sudo[^\n]*exit 1/.test(emb) && emb.indexOf('--worker needs sudo') < emb.indexOf('PERM_PW='));
check('embedded: the signed digests written in, and nothing that is not 64 hex',
  emb.includes(`REM0TE_WORKER_SHA_amd64="${H}"`) && emb.includes(`REM0TE_WORKER_SHA_arm64="${H2}"`)
    && embedded({ amd64: 'x', arm64: null }).includes('REM0TE_WORKER_SHA_amd64=""') && embedded(undefined).includes('REM0TE_WORKER_SHA_arm64=""'));
check('signed: the option only when exactly "1", the digests only when 64 lower-case hex', /if \[ "\$\{REM0TE_WORKER:-\}" = 1 \]; then REM0TE_OPT_WORKER=1; fi/.test(sig) && /\*\[!0123456789abcdef\]\*\) REM0TE_WORKER_SHA_arm64="" ;; esac; \[ "\$\{#REM0TE_WORKER_SHA_arm64\}" -eq 64 \]/.test(sig));
const wb = emb.slice(emb.indexOf('# ── The macOS management worker (0.310)'), emb.indexOf('echo "  RustDesk installed and configured!"'));
check('the worker: its own target, the checksum compared before install, installed root:wheel 0755 in /Library/Rem0te',
  /https:\/\/\$\{HOST_ADDR\}\/api\/v1\/public\/updates\/targets\/macos\/\$\{W_ARCH\}\/\$\{W_SHA\}\.rem0te-macos-worker/.test(wb)
    && wb.indexOf('if [ "${W_GOT}" != "${W_SHA}" ]; then') > 0 && wb.indexOf('if [ "${W_GOT}" != "${W_SHA}" ]; then') < wb.indexOf('install -m 0755 -o root -g wheel "${W_DIR}/rem0te-macos-worker" /Library/Rem0te/rem0te-macos-worker')
    && /W_DIR=\$\(mktemp -d \/tmp\/rem0te-worker\.XXXXXXXX\)/.test(wb) && !/\/usr\/local/.test(wb) && /rm -f \/Library\/Rem0te\/worker\/endpoint/.test(wb));
const pl = ma.MACOS_WORKER_LAUNCHD_PLIST;
check('the LaunchDaemon: root (no UserName), RunAtLoad, KeepAlive, fixed program and the system PATH',
  /<key>ProgramArguments<\/key>\s*<array>\s*<string>\/Library\/Rem0te\/rem0te-macos-worker<\/string>\s*<string>run<\/string>\s*<\/array>/.test(pl)
    && /<key>KeepAlive<\/key>\s*<true\/>/.test(pl) && /<key>RunAtLoad<\/key>\s*<true\/>/.test(pl) && !/UserName|GroupName/.test(pl)
    && /<string>\/usr\/bin:\/bin:\/usr\/sbin:\/sbin<\/string>/.test(pl) && /<string>com\.rem0te\.worker<\/string>/.test(pl) && wb.includes(pl));
const un = emb.slice(emb.indexOf('if [ "${1:-}" = "--uninstall" ]; then'), emb.indexOf('exit 0\nfi'));
check('--uninstall removes the worker, its LaunchDaemon, its builds and its state', /launchctl bootout system\/com\.rem0te\.worker/.test(un)
  && un.includes('rm -f /Library/LaunchDaemons/com.rem0te.worker.plist /Library/Rem0te/rem0te-macos-worker /Library/Rem0te/rem0te-macos-worker.prev') && un.includes('rm -rf /Library/Rem0te/worker'));
check('without --worker the macOS install is what it was: the agent is still read-only (§32)', !/rem0te-macos-worker/.test(ma.buildMacosAgentScript('0.310.2')));
const boot = readFileSync(path.join(ROOT, 'tools/posix-installer/rem0te-install-verified.sh'), 'utf8');
check('the verifying bootstrap: --worker on macOS names macos/<arch>/rem0te-macos-worker; --headless stays Linux only',
  boot.includes('WK_NAME="$PLATFORM/$WK_ARCH/rem0te-$PLATFORM-worker"') && boot.includes('[ "$HEADLESS" -eq 0 ] || [ "$PLATFORM" = linux ] || die "--headless is for Linux only"'));
const pub = readFileSync(path.join(ROOT, 'deploy/release/rem0te-signed-publish'), 'utf8');
check('the release builds and signs both macOS targets with the root built in', ['amd64', 'arm64'].every((a) => pub.includes(`-add "macos/${a}/rem0te-macos-worker=$BUILD/out/rem0te-macos-worker-${a}"`))
  && pub.includes('gobuild "$W" "$BUILD/out/rem0te-macos-worker-$warch" darwin') && pub.includes('grep -Fq "$ROOT_B64" "$BUILD/out/rem0te-macos-worker-$warch" || die'));

if (failures.length) { console.error(`unit-macos-worker: ${failures.length} failed of ${passed + failures.length}`); for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
console.log(`unit-macos-worker: ${passed} passed`);
