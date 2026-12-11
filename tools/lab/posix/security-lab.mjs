#!/usr/bin/env node
// macOS and Linux lab (0.155, sec.posix-lab, §147): the read-only agents'
// security reads on a real Mac and a real Linux host, as the account the agent
// runs as.
//
//   node --experimental-strip-types --no-warnings tools/lab/posix/security-lab.mjs --part <dir>
//   node --experimental-strip-types --no-warnings tools/lab/posix/security-lab.mjs --dry-run
//
// What runs is the agent's own shell: security_list and the shared
// security_fields (with the helpers they call and the variables they read),
// cut out of buildLinuxAgentScript() / buildMacosAgentScript() exactly as the
// installer embeds them. Nothing is stubbed: the commands and files are the
// host's own. Each caller runs it once:
//
//   Linux (GitHub's ubuntu-latest):
//     user     the runner's own account (what 0.126's e2e already read);
//     root     sudo -n sh, as a manual run of the agent would be;
//     systemd  sudo -n systemd-run --wait --pipe: a transient service with the
//              agent unit's own [Service] hardening (LINUX_AGENT_SERVICE:
//              ProtectSystem=full, ProtectHome=read-only, PrivateTmp,
//              NoNewPrivileges, …), as root, which is how the agent runs.
//   macOS (GitHub's macos-latest):
//     user     the runner's own account;
//     root     sudo -n sh with the agent's PATH;
//     launchd  a LaunchDaemon in the system domain with the agent plist's
//              PATH, umask and working directory, booted out and deleted
//              afterwards: how the agent runs.
//
// What is checked, per caller, is the portal's side: every line the block
// printed is a key and value posix-facts.ts lists for the platform, the JSON
// security_fields builds parses and parsePosixFacts keeps all of it (nothing
// the agent sends is dropped by the server), and every control of the
// platform (controls.ts, as assessInventory judges them) is judged into a
// closed status, recorded one line each. Across callers: root reads at least
// what the user read, and the service context (systemd, launchd) what sudo's
// root read. Before and after, a fingerprint of the files the block reads
// (mode, size, modification time) must be unchanged.
//
// What the runner reports is recorded as it is: these are GitHub's images,
// not a customer's computers. Fedora/RHEL (firewalld, dnf-automatic,
// SELinux), LUKS, ZFS, FileVault turned on and SIP's custom configuration
// cannot be set up on a GitHub runner and are sec.posix-lab-variants.
//
// Network: none. No API is started; the parser and the judges are the
// portal's pure modules, loaded from apps/api/src. The path from heartbeat to
// stored finding is e2e-linux-agent.mjs's and e2e-macos-agent.mjs's.
//
// Writes to the part directory: posix-lab-evidence-<platform>.jsonl,
// posix-lab-os-<platform>.json and posix-lab-summary-<platform>.md.

import { mkdirSync, writeFileSync, readFileSync, existsSync, mkdtempSync, rmSync, lstatSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { loadTs, repoRoot as root } from '../ts-hooks.mjs';

const args = process.argv.slice(2);
const opt = (n, d) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : d; };
const dryRun = args.includes('--dry-run');

const LA = await loadTs('apps/api/src/public/linux-agent.ts');
const MA = await loadTs('apps/api/src/public/macos-agent.ts');
const PF = await loadTs('apps/api/src/security-center/posix-facts.ts');
const K = await loadTs('apps/api/src/security-center/controls.ts');
const VERSION = JSON.parse(readFileSync(join(root, 'version.json'), 'utf8')).version;

// ── The agent's shell, as generated ─────────────────────────────────────────
/** The named functions' definitions, cut out of the generated script (as unit-security-posix.mjs does). */
function functions(script, names) {
  return names.map((n) => {
    const i = script.indexOf(`\n${n}() {`);
    if (i < 0) throw new Error(`no ${n}() in the generated script`);
    const line = script.slice(i + 1, script.indexOf('\n', i + 1));
    if (line.trimEnd().endsWith('}')) return line;
    return script.slice(i + 1, script.indexOf('\n}\n', i) + 2);
  }).join('\n');
}
/** Exact lines of the generated script, refused if any is missing. */
function lines(script, want) {
  const all = script.split('\n');
  return want.map((re) => { const l = all.find((x) => re.test(x)); if (!l) throw new Error(`no ${re} in the generated script`); return l; }).join('\n');
}
const BLOCKS = {
  linux: (() => {
    const s = LA.buildLinuxAgentScript(VERSION);
    return { vars: lines(s, [/^SEC_ROOT=''$/, /^SEC_MAX=24$/]), defs: functions(s, ['isnum', 'sec_bounded', 'sec_present', 'sec_any', 'ssh_lines', 'ssh_walk', 'security_list', 'security_fields']) };
  })(),
  macos: (() => {
    const s = MA.buildMacosAgentScript(VERSION);
    return {
      vars: lines(s, [/^PATH=\/usr\/bin:\/bin:\/usr\/sbin:\/sbin$/, /^export PATH$/, /^SU_DOMAIN=/, /^SFW=/, /^SU_MANAGED=/, /^MP_DIR=/, /^XP_PLIST=/, /^XP_PLIST_NEW=/, /^SEC_MAX=24$/]),
      defs: functions(s, ['su_read', 'su_fact', 'security_list', 'security_fields']),
    };
  })(),
};
const harness = (platform) => [
  '#!/bin/sh',
  '# Lab harness (0.155), not agent code: the agent\'s own security block, run once, printed to stdout.',
  'umask 077',
  'LC_ALL=C',
  'export LC_ALL',
  'TMPD=$(mktemp -d 2>/dev/null) || { echo "@@error no temporary directory"; exit 1; }',
  "trap 'rm -rf \"$TMPD\"' EXIT",
  BLOCKS[platform].vars,
  BLOCKS[platform].defs,
  'echo "@@uid $(id -u)"',
  '[ -n "$INVOCATION_ID" ] && echo "@@systemd yes"',
  '[ -n "$XPC_SERVICE_NAME" ] && echo "@@launchd $XPC_SERVICE_NAME"',
  "echo '@@fields'",
  'security_fields',
  'echo',
  "echo '@@raw'",
  'cat "$TMPD/sec.list" 2>/dev/null',
  "echo '@@end'",
  '',
].join('\n');

// ── The portal's side ───────────────────────────────────────────────────────
const out = [];
const add = (id, status, detail, extra = {}) => { out.push({ id, status, detail, real: !dryRun, ...extra }); console.log(`${status.padEnd(4)} ${id}: ${detail}`); };
const AT = () => new Date().toISOString();

/** One caller's output, judged as the portal would judge the inventory carrying it. */
function evaluate(platform, caller, r, want) {
  const text = r.stdout ?? '';
  const id = (x) => `posix-lab/${platform}/${caller}/${x}`;
  if (!text.includes('@@end')) { add(id('harness'), 'fail', `the block did not finish (exit ${r.status}): ${(text + (r.stderr ?? '')).slice(-600)}`); return null; }
  const uid = Number(/@@uid (\d+)/.exec(text)?.[1]);
  const ctx = [/@@systemd yes/.test(text) ? 'systemd service' : '', /@@launchd (\S+)/.exec(text)?.[1] ? `launchd job ${/@@launchd (\S+)/.exec(text)[1]}` : ''].filter(Boolean).join(', ') || 'no service manager';
  const okWho = (want.uid === 'root' ? uid === 0 : want.uid === 'any' || uid !== 0) && (!want.systemd || /@@systemd yes/.test(text)) && (!want.launchd || /@@launchd /.test(text));
  add(id('harness'), okWho ? 'pass' : 'fail', `ran as uid ${uid} (${ctx}) in ${r.secs} s; the agent's own security_list and security_fields, nothing stubbed`);
  const fieldsText = text.slice(text.indexOf('@@fields\n') + 9, text.indexOf('\n@@raw'));
  const raw = text.slice(text.indexOf('@@raw\n') + 6, text.indexOf('@@end')).split('\n').filter(Boolean);
  let sent = {};
  try { sent = fieldsText.trim() ? JSON.parse(`{${fieldsText.trim().slice(1)}}`).security ?? {} : {}; } catch (e) { add(id('fields'), 'fail', `security_fields printed what is not JSON: ${fieldsText.slice(0, 300)}`); return null; }
  // Every line printed is a listed key and value (the unit test's `allowed`).
  const unlisted = raw.filter((l) => { const i = l.indexOf('='); const k = l.slice(0, i), v = l.slice(i + 1); return !(PF.POSIX_FACTS[platform][k]?.includes(PF.parsePosixFacts(platform, { [k]: v })?.[k] ?? '\0')); });
  add(id('closed'), unlisted.length ? 'fail' : 'pass', unlisted.length ? `printed outside posix-facts.ts's lists: ${unlisted.slice(0, 8).join(', ')}` : `${raw.length} facts printed, every one a key and value posix-facts.ts lists for ${platform}`);
  const kept = PF.parsePosixFacts(platform, sent) ?? {};
  const dropped = Object.keys(sent).filter((k) => !(k in kept));
  // What security_fields should have sent: each key's first line with a value, at most MAX_FACTS.
  const distinct = Math.min(new Set(raw.filter((l) => l.indexOf('=') > 0 && l.indexOf('=') < l.length - 1).map((l) => l.slice(0, l.indexOf('=')))).size, PF.MAX_FACTS);
  add(id('kept'), dropped.length || Object.keys(sent).length !== distinct ? 'fail' : 'pass',
    `security_fields sent ${Object.keys(sent).length} facts and parsePosixFacts kept ${Object.keys(kept).length}${dropped.length ? `; dropped ${dropped.join(', ')}` : ''}: ${Object.entries(kept).map(([k, v]) => `${k}=${v}`).join(' ') || 'nothing (no security section)'}`,
    { facts: kept });
  const at = AT();
  for (const c of K.controlsForPlatform(platform)) {
    const j = c.judge(Object.keys(kept).length ? kept : null, at);
    add(`${id('control')}/${c.id}`, K.CONTROL_STATUSES.includes(j.status) ? 'pass' : 'fail', `${j.status} — ${j.evidence}`, { overall: j.status, control: c.id, caller });
  }
  return kept;
}

/** Cross-caller: a caller with more privilege, or the agent's own service context, reads at least as much. */
function superset(platform, a, aName, b, bName) {
  if (!a || !b) return;
  const lost = Object.keys(a).filter((k) => !(k in b));
  const more = Object.keys(b).filter((k) => !(k in a));
  add(`posix-lab/${platform}/${bName}-reads-what-${aName}-read`, lost.length ? 'fail' : 'pass',
    `${bName} read ${Object.keys(b).length} facts, ${aName} ${Object.keys(a).length}${lost.length ? `; ${bName} lost ${lost.join(', ')}` : ''}${more.length ? `; only ${bName}: ${more.join(', ')}` : ''}`);
}

// Read-only: the files the block reads, by mode, size and modification time.
// The Software Update preferences are reported, not compared: macOS rewrites them on its own.
const WATCH = {
  linux: ['/etc/ssh/sshd_config', '/etc/ssh/sshd_config.d', '/etc/ufw', '/etc/default/ufw', '/etc/apt/apt.conf.d', '/etc/dnf/automatic.conf', '/etc/systemd/system/timers.target.wants', '/etc/group', '/var/lib/clamav', '/etc/nftables.conf'],
  macos: ['/Library/Managed Preferences', '/Library/Preferences/com.apple.alf.plist', '/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist', '/etc/group'],
};
const OS_MANAGED = { linux: [], macos: ['/Library/Preferences/com.apple.SoftwareUpdate.plist'] };
function fingerprint(paths) {
  const f = [];
  const one = (p) => { try { const s = lstatSync(p); f.push(`${p}|${(s.mode & 0o7777).toString(8)}|${s.isDirectory() ? 'dir' : s.size}|${Math.round(s.mtimeMs)}`); return s; } catch (e) { f.push(`${p}|${e.code ?? 'error'}`); return null; } };
  for (const p of paths) {
    const s = one(p);
    if (s?.isDirectory()) { try { for (const e of readdirSync(p).sort()) one(join(p, e)); } catch (e) { f.push(`${p}/*|${e.code ?? 'error'}`); } }
  }
  return f;
}
const diff = (x, y) => { const sx = new Set(x), sy = new Set(y); return [...x.filter((l) => !sy.has(l)).map((l) => `-${l}`), ...y.filter((l) => !sx.has(l)).map((l) => `+${l}`)]; };

function osFacts(platform) {
  const sh = (c, a) => (spawnSync(c, a, { encoding: 'utf8' }).stdout ?? '').trim();
  if (platform === 'macos') return { platform, product: sh('sw_vers', ['-productName']), version: sh('sw_vers', ['-productVersion']), build: sh('sw_vers', ['-buildVersion']), kernel: sh('uname', ['-r']), arch: sh('uname', ['-m']) };
  let pretty = null;
  try { pretty = /^PRETTY_NAME="?([^"\n]*)"?/m.exec(readFileSync('/etc/os-release', 'utf8'))?.[1] ?? null; } catch { /* none */ }
  return { platform, pretty, kernel: sh('uname', ['-r']), arch: sh('uname', ['-m']), systemd: sh('systemctl', ['--version']).split('\n')[0] || null };
}

function summary(platform, callers, os) {
  const md = [`## ${platform === 'macos' ? 'macOS' : 'Linux'} security reads on ${os.product ?? os.pretty ?? platform} ${os.version ?? ''} (${os.kernel}, ${os.arch})`, ''];
  md.push(`| control | ${callers.join(' | ')} |`, `|---|${callers.map(() => '---|').join('')}`);
  for (const c of K.controlsForPlatform(platform)) {
    md.push(`| ${c.id} | ${callers.map((who) => out.find((l) => l.id === `posix-lab/${platform}/${who}/control/${c.id}`)?.overall ?? '—').join(' | ')} |`);
  }
  md.push('', '| caller | facts sent and kept |', '|---|---|');
  for (const who of callers) { const k = out.find((l) => l.id === `posix-lab/${platform}/${who}/kept`); md.push(`| ${who} | ${k ? Object.entries(k.facts ?? {}).map(([a, b]) => `${a}=${b}`).join(' ') || 'nothing' : '—'} |`); }
  const failed = out.filter((l) => l.status === 'fail');
  md.push('', `Results: ${out.filter((l) => l.status === 'pass').length} pass, ${failed.length} fail.`, ...failed.map((l) => `- ✗ ${l.id}: ${String(l.detail).replace(/\\/g, '\\\\').replace(/\|/g, '\\|').slice(0, 400)}`), '');
  return md.join('\n');
}

const work = mkdtempSync(join(process.env.RUNNER_TEMP || process.env.TMPDIR || tmpdir(), 'rem0te-posixlab-'));
const put = (name, text) => { const p = join(work, name); writeFileSync(p, text, { mode: 0o644 }); return p; };
const run = (cmd, a, timeout = 5 * 60_000) => { const t = Date.now(); const r = spawnSync(cmd, a, { encoding: 'utf8', timeout }); return { ...r, secs: Math.round((Date.now() - t) / 1000) }; };
const finish = (code) => { rmSync(work, { recursive: true, force: true }); process.exit(code); };

if (dryRun) {
  // On this host, as this user: both blocks, for the plumbing (every line
  // listed, the JSON parsed and kept, every control judged). Off a Mac the
  // macOS block reads almost nothing; nothing here says anything about a Mac
  // or about root.
  const sh = existsSync('/usr/bin/dash') ? '/usr/bin/dash' : '/bin/sh';
  for (const platform of ['linux', 'macos']) {
    const h = put(`${platform}.sh`, harness(platform));
    const parse = run(sh, ['-n', h]);
    add(`posix-lab/${platform}/dry/parse`, parse.status === 0 ? 'pass' : 'fail', parse.status === 0 ? `the ${platform} harness (${BLOCKS[platform].defs.length} characters of the agent's own functions) parses under ${sh} -n` : parse.stderr.slice(0, 400));
    evaluate(platform, 'dry', run(sh, [h]), { uid: 'any' });
  }
  if (opt('--part')) { mkdirSync(opt('--part'), { recursive: true }); writeFileSync(join(opt('--part'), 'posix-lab-evidence-dry.jsonl'), out.map((l) => JSON.stringify(l)).join('\n') + '\n'); }
  const failed = out.filter((l) => l.status === 'fail');
  console.log(`\ndry run: ${out.length} results, ${failed.length} plumbing failures`);
  finish(failed.length ? 1 : 0);
}

// ── On a real Mac or Linux runner ───────────────────────────────────────────
const platform = process.platform === 'darwin' ? 'macos' : process.platform === 'linux' ? 'linux' : null;
if (!platform) { console.error('run this on macOS or Linux (or pass --dry-run)'); process.exit(2); }
// sudo, systemd-run and launchctl change the computer: only on a disposable GitHub-hosted runner.
if (process.env.GITHUB_ACTIONS !== 'true' || process.env.RUNNER_ENVIRONMENT !== 'github-hosted') {
  console.error('refusing to run: this lab runs the agent as root and starts a system service, so it runs only on a GitHub-hosted runner (GITHUB_ACTIONS=true, RUNNER_ENVIRONMENT=github-hosted)');
  process.exit(2);
}
// 0.191: without --part or RUNNER_TEMP (a job's own private directory), a fresh
// 0700 directory under the temp dir, never a predictable shared name.
const part = resolve(opt('--part', process.env.RUNNER_TEMP ? join(process.env.RUNNER_TEMP, 'lab-part') : mkdtempSync(join(tmpdir(), 'lab-part-'))));
mkdirSync(part, { recursive: true });
const os = osFacts(platform);
writeFileSync(join(part, `posix-lab-os-${platform}.json`), JSON.stringify(os, null, 2));
console.log('host:', JSON.stringify(os));
const h = put('security.sh', harness(platform));
const before = fingerprint(WATCH[platform]), managedBefore = fingerprint(OS_MANAGED[platform]);
const got = {};

got.user = evaluate(platform, 'user', run('/bin/sh', [h]), { uid: 'user' });
got.root = evaluate(platform, 'root', run('sudo', ['-n', '/bin/sh', h]), { uid: 'root' });
if (platform === 'linux') {
  // The agent unit's own hardening, from LINUX_AGENT_SERVICE, on a transient service.
  const props = LA.LINUX_AGENT_SERVICE.split('\n').filter((l) => /^(Nice|ProtectSystem|ProtectHome|PrivateTmp|NoNewPrivileges|ProtectKernelTunables|ProtectControlGroups|RestrictSUIDSGID)=/.test(l));
  if (props.length !== 8) throw new Error(`expected the agent unit's eight hardening lines, found ${props.length}`);
  const unit = `rem0te-lab-security-${randomBytes(4).toString('hex')}`;
  const r = run('sudo', ['-n', 'systemd-run', '--wait', '--pipe', '--quiet', '--collect', `--unit=${unit}`, '--property=Type=oneshot', ...props.map((p) => `--property=${p}`), '/bin/sh', h]);
  got.systemd = evaluate(platform, 'systemd', r, { uid: 'root', systemd: true });
  add('posix-lab/linux/systemd/unit', r.status === 0 ? 'pass' : 'fail', `transient unit ${unit} with ${props.join(', ')}; exit ${r.status}${r.status ? `: ${(r.stderr ?? '').slice(0, 300)}` : ''}`);
} else {
  // A LaunchDaemon with the agent plist's PATH, umask and working directory.
  const label = `com.rem0te.lab.security.${randomBytes(4).toString('hex')}`;
  const plist = `/Library/LaunchDaemons/${label}.plist`;
  const log = join(work, 'launchd-out.txt');
  const PATH = /<key>PATH<\/key>\s*<string>([^<]+)<\/string>/.exec(MA.MACOS_AGENT_LAUNCHD_PLIST)?.[1];
  const UMASK = /<key>Umask<\/key>\s*<integer>(\d+)<\/integer>/.exec(MA.MACOS_AGENT_LAUNCHD_PLIST)?.[1];
  if (!PATH || !UMASK) throw new Error('the agent plist has no PATH or Umask');
  const body = `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n<dict>\n  <key>Label</key><string>${label}</string>\n  <key>ProgramArguments</key><array><string>/bin/sh</string><string>${h}</string></array>\n  <key>RunAtLoad</key><true/>\n  <key>ProcessType</key><string>Background</string>\n  <key>Umask</key><integer>${UMASK}</integer>\n  <key>WorkingDirectory</key><string>/</string>\n  <key>EnvironmentVariables</key><dict><key>PATH</key><string>${PATH}</string></dict>\n  <key>StandardOutPath</key><string>${log}</string>\n  <key>StandardErrorPath</key><string>${log}.err</string>\n</dict>\n</plist>\n`;
  const src = put('lab.plist', body);
  const t = Date.now();
  let r = { stdout: '', status: null, secs: 0 };
  try {
    const inst = run('sudo', ['-n', 'install', '-m', '644', '-o', 'root', '-g', 'wheel', src, plist]);
    const boot = inst.status === 0 ? run('sudo', ['-n', 'launchctl', 'bootstrap', 'system', plist]) : inst;
    if (boot.status !== 0) r = { stdout: '', stderr: `install ${inst.status}, bootstrap ${boot.status}: ${boot.stderr}`, status: boot.status, secs: 0 };
    else {
      const deadline = Date.now() + 5 * 60_000;
      while (Date.now() < deadline) {
        const c = run('sudo', ['-n', 'cat', log]);
        if ((c.stdout ?? '').includes('@@end')) { r = { stdout: c.stdout, stderr: '', status: 0 }; break; }
        spawnSync('sleep', ['2']);
      }
      r.secs = Math.round((Date.now() - t) / 1000);
    }
  } finally {
    run('sudo', ['-n', 'launchctl', 'bootout', `system/${label}`]);
    run('sudo', ['-n', 'rm', '-f', plist, log, `${log}.err`]);
  }
  got.launchd = evaluate(platform, 'launchd', r, { uid: 'root', launchd: true });
  add('posix-lab/macos/launchd/job', !existsSync(plist) ? 'pass' : 'fail', `LaunchDaemon ${label} (PATH ${PATH}, Umask ${UMASK}) bootstrapped, read, booted out and its plist removed: ${!existsSync(plist)}`);
}

superset(platform, got.user, 'user', got.root, 'root');
superset(platform, got.root, 'root', got[platform === 'linux' ? 'systemd' : 'launchd'], platform === 'linux' ? 'systemd' : 'launchd');
const after = fingerprint(WATCH[platform]), managedAfter = fingerprint(OS_MANAGED[platform]);
const d = diff(before, after), dm = diff(managedBefore, managedAfter);
add(`posix-lab/${platform}/read-only`, d.length ? 'fail' : 'pass', `${before.length} facts about the files the block reads (mode, size, modification time): ${d.length ? `changed ${d.slice(0, 10).join(', ')}` : 'unchanged'}; rewritten by the system meanwhile, not attributed: ${dm.length ? dm.join(', ') : 'none'}`);

const callers = ['user', 'root', platform === 'linux' ? 'systemd' : 'launchd'];
writeFileSync(join(part, `posix-lab-evidence-${platform}.jsonl`), out.map((l) => JSON.stringify(l)).join('\n') + '\n');
writeFileSync(join(part, `posix-lab-summary-${platform}.md`), summary(platform, callers, os));
const failed = out.filter((l) => l.status === 'fail');
console.log(`\n${out.length} results, ${failed.length} failed`);
finish(failed.length ? 1 : 0);
