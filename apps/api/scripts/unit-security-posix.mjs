#!/usr/bin/env node
// Tests for macOS and Linux security checks in the read-only agents (0.126,
// sec.assessment-posix, §119), run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-security-posix.mjs
//
// Pure parts: posix-facts.ts keeps only the reporting platform's listed keys
// and values and drops everything else (unknown stays unknown, nothing is
// filled in); every mac.* and linux.* judge, with a pass, a fail and the
// unknown cases, and the rule that a missing, foreign or garbled fact is
// never pass; the critical controls are never exceptable; the modules stay
// pure; migration 0117's method list agrees with controls.ts.
//
// Then the generated shell itself: the agents' security_list and the shared
// security_fields are cut out of the real scripts and run under sh against
// stub commands and a stub filesystem in four worlds per platform — hardened,
// weak, unreadable and nothing installed — and what they print is parsed and
// judged as the API does. A fact that could not be read must be absent from
// the output, never "off".
//
// 0.145 (sec.posix-admin-group, sec.posix-antivirus, sec.posix-authority,
// §137): the admin, sudo and wheel member counts (never a name), XProtect's
// and ClamAV's signature age, and the presence facts each settable control's
// authority is read from (a macOS managed preference names mdm; enrollment,
// any profile and the Linux configuration management traces only ever make
// it unknown; nothing found is none).
//
// 0.180 (sec.posix-admin-group-complete, §170): the counts take in accounts
// whose primary group is an administrators' group, every sudoers grant of ALL
// (/etc/sudoers, /etc/sudoers.d and one level of @include) and the groups
// nested in the macOS admin group, still as a count; adminSources says whether
// every source was read, and a count that is not complete is never a pass.
//
// SIMULATED: stubs stand in for macOS and Linux. Nothing here has run on a
// real Mac or a real Linux server under systemd.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { mkdtempSync, mkdirSync, writeFileSync, chmodSync, symlinkSync, readFileSync, rmSync, utimesSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { spawnSync, execFileSync } from 'node:child_process';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const PF = dist('security-center', 'posix-facts.js');
const K = dist('security-center', 'controls.js');
const X = dist('security-center', 'exceptions.js');
const PL = dist('common', 'platform.js');
const LA = dist('public', 'linux-agent.js');
const MA = dist('public', 'macos-agent.js');
const src = (f) => readFileSync(join(here, '..', 'src', f), 'utf8');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const AT = '2026-12-04T12:00:00.000Z';
const POSIX = K.CONTROLS.filter((c) => c.platform !== 'windows');
const judgeAll = (platform, facts) => Object.fromEntries(K.controlsForPlatform(platform).map((c) => [c.id, c.judge(facts, AT).status]));

// ── The catalog ─────────────────────────────────────────────────────────────
{
  const mac = K.controlsForPlatform('macos').map((c) => c.id), lin = K.controlsForPlatform('linux').map((c) => c.id);
  check('seven macOS controls and eight Linux controls (0.145 added two each, last)', mac.length === 7 && lin.length === 8
    && j(mac.slice(5)) === j(['mac.admins.count', 'mac.xprotect.current']) && j(lin.slice(6)) === j(['linux.admins.count', 'linux.antivirus.clamav']), j({ mac, lin }));
  check('the 0.145 controls are observations: no policy may name them, none is critical, none reads an authority',
    ['mac.admins.count', 'mac.xprotect.current', 'linux.admins.count', 'linux.antivirus.clamav'].every((id) => !K.controlById(id).desired && !K.controlById(id).critical && !K.controlById(id).authority));
  check('every control names a platform from the closed list', K.CONTROLS.every((c) => K.CONTROL_PLATFORMS.includes(c.platform)) && j(K.CONTROL_PLATFORMS) === j(['windows', 'macos', 'linux']));
  // 0.140 (sec.certificates, §132) appended three certificate controls to Windows' 33.
  check('Windows keeps its 38 controls (0.243 added the two device-control ones), first and in order', K.controlsForPlatform('windows').length === 38 && K.CONTROLS.slice(0, 38).every((c) => c.platform === 'windows'));
  check('the macOS and Linux controls read the inventory key with the inventory method, and ids carry their platform',
    POSIX.every((c) => c.key === K.INVENTORY_KEY && c.method === 'inventory_v1' && c.id.startsWith(c.platform === 'macos' ? 'mac.' : 'linux.') && c.path.startsWith('security.')));
  check('controlsForKey and ASSESSED_KEYS stay Windows-only (the diagnostics path)', K.controlsForKey(K.INVENTORY_KEY).length === 0 && !K.ASSESSED_KEYS.includes(K.INVENTORY_KEY));
  check('every new control has a closed category and severity, words for why and fix, and the four-day freshness',
    POSIX.every((c) => K.CATEGORIES.includes(c.category) && K.SEVERITIES.includes(c.severity) && c.why.length > 20 && c.fix.length > 10 && c.freshnessMs === K.DEFAULT_FRESHNESS_MS));
  const crit = POSIX.filter((c) => c.critical).map((c) => c.id);
  check('exactly two new critical controls, FileVault and the encrypted Linux root (BitLocker\'s parity)', j(crit) === j(['mac.filevault.enabled', 'linux.disk.root_encrypted']) && POSIX.filter((c) => c.critical).every((c) => c.severity === 'critical'), j(crit));
  const never = X.NEVER_EXCEPTABLE.map((n) => n.id);
  check('every critical control of the whole catalog is never exceptable', K.CONTROLS.filter((c) => c.critical || c.severity === 'critical').every((c) => never.includes(c.id)) && never.every((id) => K.controlById(id)?.critical), j(never));
  check('titles stay unique across every platform', new Set(K.CONTROLS.map((c) => c.title)).size === K.CONTROLS.length);
  check('CONTROLS_VERSION is unchanged (no Windows fingerprint moves)', K.CONTROLS_VERSION === 1);
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0117_posix_security_findings', 'migration.sql'), 'utf8');
  const m = /"EndpointSecurityFinding_method_check" CHECK \("method" IN \(([^)]*)\)\)/.exec(sql);
  check('0117: the method CHECK is METHODS, in order', !!m && j([...m[1].matchAll(/'([a-z0-9_]+)'/g)].map((x) => x[1])) === j(K.METHODS) && K.METHODS.at(-1) === 'inventory_v1');
}

// ── Purity ──────────────────────────────────────────────────────────────────
{
  const imports = (s) => [...s.matchAll(/^import [^;]*? from '([^']+)';/gm)].map((x) => x[1]);
  const pf = src('security-center/posix-facts.ts');
  check('posix-facts.ts imports nothing and reads no clock or environment', imports(pf).length === 0 && !/Date\.now\(\)|new Date\(|process\.env/.test(pf));
  check('controls.ts keeps its three imports', j(imports(src('security-center/controls.ts')).sort()) === j(['../diagnostics-catalog/catalog', '../diagnostics-catalog/interpret', 'node:crypto']));
  check('the agent templates stay import-light: posix-agent.ts imports nothing', imports(src('public/posix-agent.ts')).length === 0);
}

// ── Parsing: closed, absent stays absent ────────────────────────────────────
{
  check('a full macOS report is kept', j(PF.parsePosixFacts('macos', { fileVault: 'on', gatekeeper: 'enabled', sip: 'enabled', firewall: 'on', suAutoCheck: '1', suCritical: '1' })) === j({ fileVault: 'on', gatekeeper: 'enabled', sip: 'enabled', firewall: 'on', suAutoCheck: '1', suCritical: '1' }));
  check('nothing, null, a string, an array: null (no finding is written)', [undefined, null, 'x', [], {}, { nope: 'x' }].every((v) => PF.parsePosixFacts('linux', v) === null));
  const p = PF.parsePosixFacts('macos', { fileVault: 'ON', gatekeeper: true, sip: 'enabled', ufw: 'active', firewall: 'off ', evil: '$(x)', suAutoCheck: 1, __proto__: { fileVault: 'on' } });
  check('wrong case, a boolean, a number, a trailing space, another platform\'s key and an unknown key are dropped', j(p) === j({ sip: 'enabled' }), j(p));
  check('a Linux report keeps only Linux keys', j(PF.parsePosixFacts('linux', { fileVault: 'on', rootCrypt: 'yes', sshRootLogin: 'prohibit-password' })) === j({ rootCrypt: 'yes', sshRootLogin: 'prohibit-password' }));
  check('APT\'s day count: positive is on, 0 is off, unset is kept, garbage dropped',
    PF.parsePosixFacts('linux', { aptUnattended: '7' }).aptUnattended === '1' && PF.parsePosixFacts('linux', { aptUnattended: '0' }).aptUnattended === '0'
      && PF.parsePosixFacts('linux', { aptUnattended: 'unset' }).aptUnattended === 'unset' && PF.parsePosixFacts('linux', { aptUnattended: '-1' }) === null);
  const many = Object.fromEntries(Array.from({ length: 40 }, (_, i) => [`k${i}`, 'x']));
  check('at most MAX_FACTS entries are read from one report', PF.MAX_FACTS === 24 && PF.parsePosixFacts('linux', { ...many, rootCrypt: 'yes' }) === null);
  check('every listed value is at most 32 characters (the agent\'s clamp)', Object.values(PF.POSIX_FACTS).every((spec) => Object.entries(spec).every(([k, vs]) => /^[A-Za-z]{1,32}$/.test(k) && vs.every((v) => v.length <= 32 && /^[a-z0-9_-]+$/.test(v)))));
  const names = ['Windows', 'windows 11', 'macos', 'macOS 14', 'darwin', 'linux', 'Linux', 'freebsd', '', null, 'mac'];
  check('assessedPlatform agrees with common/platform.ts', names.every((n) => PF.assessedPlatform(n) === (n && /windows/i.test(n) ? 'windows' : PL.isMacPlatform(n) ? 'macos' : PL.isLinuxPlatform(n) ? 'linux' : null)), j(names.map((n) => PF.assessedPlatform(n))));
}

// ── Unknown is never pass ───────────────────────────────────────────────────
{
  const garbage = [null, undefined, {}, 'on', [], { fileVault: 'ON' }, { rootCrypt: true }];
  for (const c of POSIX) {
    for (const g of garbage) check(`${c.id}: ${j(g) ?? 'undefined'} is not pass`, c.judge(g, AT).status !== 'pass');
    const other = c.platform === 'macos' ? { rootCrypt: 'yes', ufw: 'active', aptUnattended: '1', uuInstalled: 'yes', sshRootLogin: 'no', sshPasswordAuth: 'no', selinux: 'enforcing' }
      : { fileVault: 'on', gatekeeper: 'enabled', sip: 'enabled', firewall: 'on', suAutoCheck: '1', suCritical: '1' };
    check(`${c.id}: the other platform's passing facts are not pass`, c.judge(PF.parsePosixFacts(c.platform, other), AT).status !== 'pass');
    check(`${c.id}: every judgement carries the controls version`, c.judge({}, AT).basis.v === K.CONTROLS_VERSION);
  }
  // Every single-fact combination: a control passes only on a fact that says so.
  for (const platform of ['macos', 'linux']) {
    for (const [k, vs] of Object.entries(PF.POSIX_FACTS[platform])) {
      for (const v of vs) {
        const s = judgeAll(platform, { [k]: v });
        const passing = Object.entries(s).filter(([, st]) => st === 'pass').map(([id]) => id);
        check(`${platform} ${k}=${v} alone passes only its own control`, passing.every((id) => K.controlById(id).path === `security.${k}` || (id === 'linux.firewall.active' && ['firewalld', 'nftInputDrop'].includes(k)) || (id === 'linux.updates.automatic' && k === 'dnfAutoTimer') || (id === 'linux.mac.enforcing' && k === 'apparmor') || (id === 'linux.ssh.root_login' && k === 'sshRootLogin')), j(passing));
        // 0.145: a presence fact (an authority trace) decides no control at all.
        if (/^(mdmEnrolled|profilesInstalled|mp[A-Z]|cm[A-Z])/.test(k)) check(`${platform} ${k}=${v} decides no control`, Object.values(s).every((st) => st === 'unknown'), j(s));
      }
    }
  }
}

// ── The judges ──────────────────────────────────────────────────────────────
{
  const st = (id, f) => K.controlById(id).judge(f, AT);
  const t = (id, f, want, label) => { const r = st(id, f); check(`${id}: ${label} → ${want}`, r.status === want, j(r)); return r; };
  t('mac.filevault.enabled', { fileVault: 'on' }, 'pass', 'on');
  t('mac.filevault.enabled', { fileVault: 'off' }, 'fail', 'off');
  t('mac.filevault.enabled', { fileVault: 'encrypting' }, 'fail', 'still encrypting');
  t('mac.filevault.enabled', { fileVault: 'decrypting' }, 'fail', 'decrypting');
  t('mac.filevault.enabled', {}, 'unknown', 'unread');
  t('mac.gatekeeper.enabled', { gatekeeper: 'enabled' }, 'pass', 'enabled');
  t('mac.gatekeeper.enabled', { gatekeeper: 'disabled' }, 'fail', 'disabled');
  t('mac.sip.enabled', { sip: 'custom' }, 'fail', 'a custom configuration');
  t('mac.sip.enabled', { sip: 'enabled' }, 'pass', 'enabled');
  t('mac.firewall.enabled', { firewall: 'block_all' }, 'pass', 'block all');
  t('mac.firewall.enabled', { firewall: 'off' }, 'fail', 'off');
  const mu = t('mac.updates.automatic', { suAutoCheck: '1', suCritical: '1', suManaged: 'yes' }, 'pass', 'checking and security responses on, by a profile');
  check('mac.updates.automatic: a profile\'s value is named as an MDM\'s', mu.managedBy === 'mdm');
  t('mac.updates.automatic', { suAutoCheck: '0', suCritical: '1' }, 'fail', 'checking off');
  t('mac.updates.automatic', { suAutoCheck: '1', suCritical: '0' }, 'fail', 'security responses off');
  t('mac.updates.automatic', { suAutoCheck: '1' }, 'unknown', 'one of the two not recorded');
  t('mac.updates.automatic', {}, 'unknown', 'neither recorded (no macOS default is assumed)');

  t('linux.disk.root_encrypted', { rootCrypt: 'yes' }, 'pass', 'LUKS');
  t('linux.disk.root_encrypted', { rootCrypt: 'no' }, 'fail', 'plain');
  t('linux.disk.root_encrypted', {}, 'unknown', 'not a block device or unread');
  t('linux.firewall.active', { ufw: 'inactive', nftInputDrop: 'yes' }, 'pass', 'an nftables input chain that drops');
  t('linux.firewall.active', { firewalld: 'running' }, 'pass', 'firewalld running');
  t('linux.firewall.active', { ufw: 'inactive' }, 'fail', 'ufw inactive and nothing else');
  t('linux.firewall.active', { firewalld: 'not_running', nftInputDrop: 'no' }, 'fail', 'nothing on');
  t('linux.firewall.active', {}, 'unknown', 'nothing readable');
  t('linux.updates.automatic', { aptUnattended: '1', uuInstalled: 'yes' }, 'pass', 'unattended-upgrades on');
  t('linux.updates.automatic', { aptUnattended: '1', uuInstalled: 'no' }, 'fail', 'turned on but not installed');
  const un = t('linux.updates.automatic', { aptUnattended: 'unset', uuInstalled: 'yes' }, 'fail', 'not set (APT\'s documented default)');
  check('linux.updates.automatic: a default says so', /Not set; APT's default/.test(un.evidence), un.evidence);
  t('linux.updates.automatic', { aptUnattended: '1' }, 'unknown', 'installed state not read');
  t('linux.updates.automatic', { dnfAutoTimer: 'install' }, 'pass', 'dnf-automatic-install.timer');
  t('linux.updates.automatic', { dnfAutoTimer: 'default', dnfApplyUpdates: 'yes' }, 'pass', 'dnf-automatic.timer with apply_updates');
  t('linux.updates.automatic', { dnfAutoTimer: 'default', dnfApplyUpdates: 'unset' }, 'fail', 'dnf-automatic.timer, apply_updates unset');
  t('linux.updates.automatic', { dnfAutoTimer: 'default' }, 'unknown', 'dnf-automatic.timer, automatic.conf unread');
  t('linux.updates.automatic', { dnfAutoTimer: 'download' }, 'fail', 'download only');
  t('linux.ssh.root_login', { sshd: 'present', sshRootLogin: 'yes' }, 'fail', 'yes');
  t('linux.ssh.root_login', { sshd: 'present', sshRootLogin: 'prohibit-password' }, 'pass', 'keys only');
  const rd = t('linux.ssh.root_login', { sshd: 'present', sshRootLogin: 'default' }, 'pass', 'not set (OpenSSH\'s documented default)');
  check('linux.ssh.root_login: a default says so', /Not set; OpenSSH's default/.test(rd.evidence));
  t('linux.ssh.root_login', { sshd: 'absent' }, 'not_applicable', 'no SSH server');
  t('linux.ssh.root_login', { sshd: 'present' }, 'unknown', 'configuration unread');
  t('linux.ssh.password_auth', { sshd: 'present', sshPasswordAuth: 'default' }, 'fail', 'not set (passwords accepted by default)');
  t('linux.ssh.password_auth', { sshd: 'present', sshPasswordAuth: 'no' }, 'pass', 'no');
  t('linux.ssh.password_auth', { sshd: 'absent', sshPasswordAuth: 'yes' }, 'not_applicable', 'no SSH server (whatever else is said)');
  t('linux.mac.enforcing', { selinux: 'enforcing' }, 'pass', 'SELinux enforcing');
  t('linux.mac.enforcing', { selinux: 'off', apparmor: 'enforcing' }, 'pass', 'AppArmor enforcing');
  t('linux.mac.enforcing', { selinux: 'permissive', apparmor: 'off' }, 'fail', 'permissive and off');
  t('linux.mac.enforcing', { selinux: 'off' }, 'unknown', 'AppArmor unread');
  // 0.145: counts, never names; XProtect and ClamAV ages.
  // 0.180 (§170): a pass needs every source read (adminSources all); otherwise the count is a floor.
  const A = { adminSources: 'all' };
  t('mac.admins.count', { adminCount: '1', ...A }, 'pass', 'one account besides root, every source read');
  t('mac.admins.count', { adminCount: '3', ...A }, 'pass', 'three (the threshold), every source read');
  const m4 = t('mac.admins.count', { adminCount: '4', ...A }, 'fail', 'four');
  check('mac.admins.count: the evidence is a count and the threshold, with no partial note when every source was read',
    m4.evidence === '4 accounts besides root can administer the Mac (more than 3).' && K.partialNote(K.controlById('mac.admins.count'), m4.basis) === null, m4.evidence);
  t('mac.admins.count', { adminCount: 'more', ...A }, 'fail', 'more than ten');
  t('mac.admins.count', { adminCount: '0', ...A }, 'pass', 'none besides root');
  t('mac.admins.count', {}, 'unknown', 'unread (never "no administrators")');
  t('mac.admins.count', { adminSources: 'all' }, 'unknown', 'sources without a count');
  // A floor: over the threshold it still fails; at or under it, never a pass.
  const mp = t('mac.admins.count', { adminCount: '2', adminSources: 'partial' }, 'unknown', 'two, but a nested group could not be followed');
  check('a partial count says "at least", why, and that it is not a pass', /^At least 2 accounts besides root can administer the Mac; not every source could be read, so this is not a pass\. Partial count: something that names administrators could not be followed/.test(mp.evidence), mp.evidence);
  const mp0 = t('linux.admins.count', { adminCount: '0', adminSources: 'unreadable' }, 'unknown', 'none found, sudoers unreadable');
  check('an unreadable sudoers count of none is "no account was found", never "no administrators"', /^No account besides root was found that can become root through sudo; .*the sudoers files could not be read/.test(mp0.evidence), mp0.evidence);
  t('linux.admins.count', { adminCount: '5', adminSources: 'unreadable' }, 'fail', 'five already, sudoers unreadable (the floor is over the threshold)');
  t('linux.admins.count', { adminCount: 'more', adminSources: 'partial' }, 'fail', 'more than ten, partial');
  t('linux.admins.count', { adminCount: '2', adminSources: 'maybe' }, 'unknown', 'a sources word not listed, straight to the judge');
  // An agent before 0.180 sends no adminSources: it counted only direct members, so a low count is not a pass, and a failure keeps its 0.145 basis.
  const old1 = t('linux.admins.count', { adminCount: '2' }, 'unknown', 'two from an agent before 0.180');
  const old4 = t('mac.admins.count', { adminCount: '4' }, 'fail', 'four from an agent before 0.180');
  check('an agent before 0.180: the note says what it leaves out, and a failure\'s basis is still the count alone',
    /an agent before 0\.180 counts only members listed in the sudo and wheel groups/.test(old1.evidence) && /an agent before 0\.180 counts only direct members/.test(old4.evidence)
      && j(old4.basis) === j({ v: K.CONTROLS_VERSION, adminCount: '4' }) && K.partialNote(K.controlById('mac.admins.count'), old4.basis) === K.PARTIAL_ADMIN_COUNT.macos, `${old1.evidence} / ${old4.evidence}`);
  check('partialNote: none for all, the reason for partial or unreadable, none for a control that counts nothing',
    K.partialNote(K.controlById('linux.admins.count'), { adminSources: 'partial' }) === K.ADMIN_SOURCES_PARTIAL.partial
      && K.partialNote(K.controlById('linux.admins.count'), { adminSources: 'unreadable' }) === K.ADMIN_SOURCES_PARTIAL.unreadable
      && K.partialNote(K.controlById('linux.admins.count'), { adminSources: 'all' }) === null && K.partialNote(K.controlById('linux.firewall.active'), {}) === null
      && !/alice|bob/.test(j(K.ADMIN_SOURCES_PARTIAL)));
  t('linux.admins.count', { adminCount: '2', ...A }, 'pass', 'two');
  t('linux.admins.count', { adminCount: '11', ...A }, 'unknown', 'an unparsed value straight to the judge');
  t('linux.admins.count', PF.parsePosixFacts('linux', { adminCount: '11', adminSources: 'all' }), 'fail', 'eleven, parsed to "more"');
  check('adminSources is a closed list, the same on both platforms; anything else is dropped',
    j(PF.ADMIN_SOURCES) === j(['all', 'partial', 'unreadable']) && j(PF.POSIX_FACTS.macos.adminSources) === j(PF.ADMIN_SOURCES)
      && PF.parsePosixFacts('linux', { adminSources: 'some' }) === null && PF.parsePosixFacts('macos', { adminSources: 'alice' }) === null);
  check('adminCount is parsed to the closed list: 0–10, "more", leading zeros dropped, anything else gone',
    PF.parsePosixFacts('linux', { adminCount: '007' }).adminCount === '7' && PF.parsePosixFacts('macos', { adminCount: '250' }).adminCount === 'more'
      && PF.parsePosixFacts('linux', { adminCount: '-1' }) === null && PF.parsePosixFacts('linux', { adminCount: 'alice' }) === null && PF.parsePosixFacts('linux', { adminCount: '1e3' }) === null
      && j(PF.ADMIN_COUNTS) === j(PF.POSIX_FACTS.macos.adminCount));
  t('mac.xprotect.current', { xprotectAge: 'month' }, 'pass', 'within 30 days');
  t('mac.xprotect.current', { xprotectAge: 'twomonths' }, 'pass', '31–60 days (Apple ships every few weeks)');
  t('mac.xprotect.current', { xprotectAge: 'older' }, 'fail', 'over 60 days');
  t('mac.xprotect.current', {}, 'unknown', 'unread');
  t('linux.antivirus.clamav', { clamav: 'present', clamDb: 'week' }, 'pass', 'within a week');
  t('linux.antivirus.clamav', { clamav: 'present', clamDb: 'month' }, 'fail', 'over a week');
  t('linux.antivirus.clamav', { clamav: 'present', clamDb: 'older' }, 'fail', 'over a month');
  t('linux.antivirus.clamav', { clamav: 'present' }, 'unknown', 'installed, database age unread');
  t('linux.antivirus.clamav', { clamav: 'absent', clamDb: 'week' }, 'not_applicable', 'not installed (never a failure)');
  t('linux.antivirus.clamav', { clamDb: 'week' }, 'unknown', 'installed state unread');
  const a = st('linux.firewall.active', { ufw: 'active' }), b = st('linux.firewall.active', { ufw: 'active' }), c = st('linux.firewall.active', { firewalld: 'running' });
  check('the same facts give the same fingerprint; other facts another', K.fingerprintOf('linux.firewall.active', a.status, a.basis) === K.fingerprintOf('linux.firewall.active', b.status, b.basis)
    && K.fingerprintOf('linux.firewall.active', a.status, a.basis) !== K.fingerprintOf('linux.firewall.active', c.status, c.basis));
}

// ── Authority (0.145, sec.posix-authority) ──────────────────────────────────
{
  const settable = POSIX.filter((c) => c.desired);
  check('every settable macOS and Linux control declares how its authority is read, and only from presence facts',
    settable.length === 11 && settable.every((c) => c.authority && c.authority.sources.length > 0 && !c.authority.undetectable
      && c.authority.sources.every((x) => ('profile' in x || 'trace' in x) && Object.keys(PF.POSIX_FACTS[c.platform]).includes(x.profile ?? x.trace))));
  check('a Linux control never names an authority from a trace (there is no profile source on Linux)', settable.filter((c) => c.platform === 'linux').every((c) => c.authority.sources.every((x) => 'trace' in x)));
  const au = (id, f) => K.detectAuthority(K.controlById(id).authority, PF.parsePosixFacts(K.controlById(id).platform, f) ?? {});
  const NOMAC = { mdmEnrolled: 'no', profilesInstalled: 'no' };
  check('macOS: a managed preference for the setting names mdm', au('mac.firewall.enabled', { mpFirewall: 'yes' }) === 'mdm' && au('mac.gatekeeper.enabled', { mpGatekeeper: 'yes', ...NOMAC }) === 'mdm' && au('mac.updates.automatic', { mpSoftwareUpdate: 'yes', mdmEnrolled: 'yes' }) === 'mdm');
  check('macOS: not enrolled, no profile and no managed preference is none', au('mac.firewall.enabled', { mpFirewall: 'no', ...NOMAC }) === 'none' && au('mac.filevault.enabled', NOMAC) === 'none' && au('mac.sip.enabled', NOMAC) === 'none');
  check('macOS: enrolled or any profile, without this setting\'s managed preference, is unknown, never none',
    au('mac.firewall.enabled', { mpFirewall: 'no', mdmEnrolled: 'yes', profilesInstalled: 'no' }) === 'unknown' && au('mac.firewall.enabled', { mpFirewall: 'no', mdmEnrolled: 'no', profilesInstalled: 'yes' }) === 'unknown'
      && au('mac.filevault.enabled', { mdmEnrolled: 'yes', profilesInstalled: 'yes' }) === 'unknown');
  check('macOS: anything unread is unknown (the enrollment, the profile list, the managed preferences folder)',
    au('mac.firewall.enabled', { mpFirewall: 'no', mdmEnrolled: 'no' }) === 'unknown' && au('mac.firewall.enabled', NOMAC) === 'unknown' && au('mac.filevault.enabled', { profilesInstalled: 'no' }) === 'unknown' && au('mac.sip.enabled', {}) === 'unknown');
  check('macOS: another setting\'s managed preference names nothing here', au('mac.gatekeeper.enabled', { mpFirewall: 'yes', mpGatekeeper: 'no', ...NOMAC }) === 'none');
  const NOCM = { cmPuppet: 'no', cmChef: 'no', cmSalt: 'no', cmAnsible: 'no', cmLandscape: 'no' };
  check('Linux: every trace read and absent is none', settable.filter((c) => c.platform === 'linux').every((c) => au(c.id, NOCM) === 'none'));
  check('Linux: any configuration management trace is unknown, never an authority', ['cmPuppet', 'cmChef', 'cmSalt', 'cmAnsible', 'cmLandscape'].every((k) => au('linux.ssh.root_login', { ...NOCM, [k]: 'yes' }) === 'unknown'));
  check('Linux: one trace unread is unknown', ['cmPuppet', 'cmLandscape'].every((k) => { const f = { ...NOCM }; delete f[k]; return au('linux.firewall.active', f) === 'unknown'; }) && au('linux.firewall.active', {}) === 'unknown');
  check('a garbled trace is dropped by the parser, so unknown', au('linux.firewall.active', { ...NOCM, cmPuppet: 'YES' }) === 'unknown' && au('mac.firewall.enabled', { ...NOMAC, mpFirewall: 'true' }) === 'unknown' && K.detectAuthority(K.controlById('mac.firewall.enabled').authority, { ...NOMAC, mpFirewall: 'maybe' }) === 'unknown');
  check('no trace ever names Rem0te, and a presence fact changes no judgement', !K.AUTHORITIES.includes('rem0te')
    && j(K.controlById('linux.firewall.active').judge({ ufw: 'active', ...NOCM }, AT)) === j(K.controlById('linux.firewall.active').judge({ ufw: 'active' }, AT))
    && j(K.controlById('mac.firewall.enabled').judge({ firewall: 'on', mpFirewall: 'yes', mdmEnrolled: 'yes' }, AT)) === j(K.controlById('mac.firewall.enabled').judge({ firewall: 'on' }, AT)));
  const fsvc = src('security-center/security-findings.service.ts');
  check('assessInventory hands the parsed facts to the one store as the authority evidence', /return await this\.store\(run, controlsForPlatform\(platform\), \{ tenantId: ep\.tenantId, customerId: ep\.customerId \}, \{ result: facts, at: completedAt \}\);/.test(fsvc));
}

// ── The generated shell, against stubs ──────────────────────────────────────
const which = (t) => { try { return execFileSync('sh', ['-c', `command -v ${t}`], { encoding: 'utf8' }).trim(); } catch { return ''; } };
const SH = which('dash') || which('sh');
/** The named functions' definitions, cut out of the generated script. */
function functions(script, names) {
  return names.map((n) => {
    const i = script.indexOf(`\n${n}() {`);
    if (i < 0) throw new Error(`no ${n}() in the generated script`);
    const line = script.slice(i + 1, script.indexOf('\n', i + 1));
    if (line.trimEnd().endsWith('}')) return line;
    return script.slice(i + 1, script.indexOf('\n}\n', i) + 2);
  }).join('\n');
}
const ROOT = mkdtempSync(join(tmpdir(), 'rem0te-posix-sec-'));
const TOOLS = ['sed', 'awk', 'grep', 'tr', 'head', 'cat', 'cut', 'rm', 'mktemp', 'find'];
const NOW_S = Date.now() / 1000;
let worldN = 0;
function world(stubs, files = {}) {
  const dir = join(ROOT, `w${worldN++}`);
  for (const d of ['bin', 'tmp', 'root']) mkdirSync(join(dir, d), { recursive: true });
  for (const t of TOOLS) { const p = which(t); if (p) symlinkSync(p, join(dir, 'bin', t)); }
  for (const [name, body] of Object.entries(stubs)) writeFileSync(join(dir, 'bin', name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  for (const [f, v] of Object.entries(files)) {
    const p = join(dir, 'root', f);
    mkdirSync(dirname(p), { recursive: true });
    if (v && typeof v === 'object' && 'link' in v) symlinkSync(v.link, p);
    else if (v && typeof v === 'object' && 'dir' in v) mkdirSync(p, { recursive: true });
    else { writeFileSync(p, v.text ?? v); if (v.mode !== undefined) chmodSync(p, v.mode); if (v.days !== undefined) utimesSync(p, NOW_S - v.days * 86400, NOW_S - v.days * 86400); }
  }
  return dir;
}
const IS_ROOT = process.getuid?.() === 0;
function run(prelude, defs, dir, env = {}) {
  const script = `${prelude}\n${defs}\nsecurity_list > "$TMPD/raw" 2>/dev/null\ncat "$TMPD/raw"\necho '@@'\nsecurity_fields\n`;
  const r = spawnSync(SH, ['-c', script], { env: { PATH: join(dir, 'bin'), TMPD: join(dir, 'tmp'), LC_ALL: 'C', ...env }, encoding: 'utf8' });
  const [raw, out] = (r.stdout ?? '').split('@@\n');
  const json = out ? JSON.parse(`{${out.slice(1)}}`).security : undefined;
  return { raw: (raw ?? '').split('\n').filter(Boolean), json, err: r.stderr, code: r.status };
}
const allowed = (platform, raw) => raw.every((l) => { const [k, v] = l.split('='); return PF.POSIX_FACTS[platform][k]?.includes(PF.parsePosixFacts(platform, { [k]: v })?.[k] ?? '\0'); });

if (!SH) check('a POSIX shell is on PATH', false);
else {
  // ── Linux ──
  const lin = LA.buildLinuxAgentScript('0.126.0');
  const linDefs = functions(lin, ['isnum', 'sec_bounded', 'sec_present', 'sec_any', 'ssh_lines', 'ssh_walk', 'sudoers_lines', 'security_list', 'security_fields']);
  const linPre = (dir) => `SEC_ROOT='${join(dir, 'root')}'\nSEC_MAX=24`;
  const L = (stubs, files) => { const d = world(stubs, files); return run(linPre(d), linDefs, d); };
  const lsblkOf = (types) => `[ "$1" = -nrso ] && [ "$2" = TYPE ] && printf '${types}'`;

  const hard = L({
    ufw: `[ "$*" = status ] && printf 'Status: active\\n\\nTo Action From\\n'`,
    findmnt: `[ "$*" = '-nvro SOURCE /' ] && echo /dev/mapper/vgubuntu-root`,
    lsblk: lsblkOf('lvm\\ncrypt\\npart\\ndisk\\n'),
    'apt-config': `[ "$*" = dump ] && printf 'APT "";\\nAPT::Periodic::Update-Package-Lists "1";\\nAPT::Periodic::Unattended-Upgrade "1";\\n'`,
    'unattended-upgrade': 'exit 0',
    // 0.145: two accounts besides root (bob twice), and a ClamAV whose daily database is a day old.
    // 0.180: and the account list, where nobody's primary group is sudo or wheel; no sudoers on this host.
    getent: `case "$*" in 'group sudo wheel') printf 'sudo:x:27:alice,root,bob\\nwheel:x:10:bob\\n';; passwd) printf 'root:x:0:0::/root:/bin/sh\\nalice:x:1000:1000::/home/alice:/bin/sh\\n';; *) exit 2;; esac`,
    freshclam: `echo "freshclam $*" >> "$(dirname "$0")/../markers"; exit 1`,
  }, {
    'var/lib/clamav/daily.cld': { text: 'x', days: 1 },
    'etc/ssh/sshd_config': 'Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nPasswordAuthentication yes\n',
    'etc/ssh/sshd_config.d/50-hardening.conf': '# local policy\nPermitRootLogin no\nPasswordAuthentication=no\n',
    'sys/kernel/security/lsm': 'lockdown,capability,landlock,yama,apparmor,bpf\n',
    'sys/kernel/security/apparmor/profiles': '/usr/sbin/cupsd (enforce)\nnvidia_modprobe (complain)\n',
  });
  check('Linux, hardened: every fact read', j(hard.json) === j({ ufw: 'active', rootCrypt: 'yes', aptUnattended: '1', uuInstalled: 'yes', sshd: 'present', sshRootLogin: 'no', sshPasswordAuth: 'no', selinux: 'off', apparmor: 'enforcing',
    adminCount: '2', adminSources: 'all', clamav: 'present', clamDb: 'week', cmPuppet: 'no', cmChef: 'no', cmSalt: 'no', cmAnsible: 'no', cmLandscape: 'no' }), j(hard) );
  check('Linux: the member count leaves no account name, and freshclam was only looked up, never run', !/alice|bob/.test(j(hard)) && !readFileSync(join(ROOT, 'w0', 'markers'), { encoding: 'utf8', flag: 'a+' }));
  const hAuth = Object.fromEntries(K.controlsForPlatform('linux').filter((c) => c.authority).map((c) => [c.id, K.detectAuthority(c.authority, PF.parsePosixFacts('linux', hard.json))]));
  check('Linux, hardened: no configuration management trace, so every setting\'s authority is none', Object.values(hAuth).length === 6 && Object.values(hAuth).every((a) => a === 'none'), j(hAuth));
  const hj = judgeAll('linux', PF.parsePosixFacts('linux', hard.json));
  check('Linux, hardened: every control passes (an Include read first wins over the main file)', Object.values(hj).every((s) => s === 'pass'), j(hj));

  const weak = L({
    ufw: `[ "$*" = status ] && echo 'Status: inactive'`,
    'firewall-cmd': `[ "$*" = --state ] && { echo 'not running' >&2; exit 252; }`,
    nft: `[ "$*" = 'list chains' ] && printf 'table inet filter {\\n\\tchain input {\\n\\t\\ttype filter hook input priority filter; policy accept;\\n\\t}\\n}\\n'`,
    findmnt: `echo /dev/sda2`, lsblk: lsblkOf('part\\ndisk\\n'),
    'apt-config': `printf 'APT::Periodic::Update-Package-Lists "1";\\n'`,
    getent: `case "$1" in group) printf 'sudo:x:27:a1,a2,a3\\nwheel:x:10:a4,a5,root\\n'; exit 2;; passwd) printf 'a1:x:1001:27::/h:/bin/sh\\n';; esac`,
  }, {
    'etc/ssh/sshd_config': 'PermitRootLogin yes\nMatch User backup\n  PasswordAuthentication no\n',
    'sys/kernel/security/lsm': 'capability,selinux', 'sys/fs/selinux/enforce': '0',
    'var/lib/clamav/daily.cvd': { text: 'x', days: 45 },
    'etc/puppetlabs/puppet/puppet.conf': '[agent]\nserver = puppet.example.com\n',
  });
  check('Linux, weak: the facts say so (five members, a 45-day-old ClamAV database, a Puppet agent)', j(weak.json) === j({ ufw: 'inactive', firewalld: 'not_running', nftInputDrop: 'no', rootCrypt: 'no', aptUnattended: 'unset', uuInstalled: 'no', sshd: 'present', sshRootLogin: 'yes', sshPasswordAuth: 'default', selinux: 'permissive', apparmor: 'off',
    adminCount: '5', adminSources: 'all', clamav: 'present', clamDb: 'older', cmPuppet: 'yes', cmChef: 'no', cmSalt: 'no', cmAnsible: 'no', cmLandscape: 'no' }), j(weak));
  check('Linux: the Puppet server name in its configuration is never read or sent', !/puppet\.example/.test(j(weak)));
  const wAuth = K.controlsForPlatform('linux').filter((c) => c.authority).map((c) => K.detectAuthority(c.authority, PF.parsePosixFacts('linux', weak.json)));
  check('Linux, weak: a Puppet agent makes every setting\'s authority unknown, never none and never an authority', wAuth.length === 6 && wAuth.every((a) => a === 'unknown'), j(wAuth));
  const wj = judgeAll('linux', PF.parsePosixFacts('linux', weak.json));
  check('Linux, weak: every control fails (a value under Match is not global)', Object.values(wj).every((s) => s === 'fail'), j(wj));

  const unread = L({
    ufw: `echo 'ERROR: You need to be root to run this script' >&2; exit 1`,
    nft: `echo 'Operation not permitted' >&2; exit 1`,
    'firewall-cmd': `echo 'Authorization failed.' >&2; exit 1`,
    findmnt: `echo rpool/ROOT/ubuntu`, lsblk: `echo lsblk ran >&2; exit 1`,
    'apt-config': 'exit 100',
    getent: 'exit 2',
  }, {
    'var/lib/clamav/main.cvd': 'x',
    'etc/ssh/sshd_config': IS_ROOT ? 'Include /etc/ssh/sshd_config.d/*.conf\n' : { text: 'PermitRootLogin no\n', mode: 0o000 },
    'etc/ssh/sshd_config.d/00-root-only.conf': { text: 'PermitRootLogin yes\n', mode: 0o000 },
    'sys/kernel/security/lsm': { text: 'apparmor', mode: IS_ROOT ? 0o644 : 0o000 },
  });
  check('Linux, unreadable: an error, a ZFS root, an unreadable sshd_config or lsm, no group and no ClamAV database are sent as nothing, never "off"',
    !!unread.json && unread.json.clamav === 'present' && Object.keys(unread.json).every((k) => ['clamav', 'cmPuppet', 'cmChef', 'cmSalt', 'cmAnsible', 'cmLandscape', ...(IS_ROOT ? ['sshd', 'apparmor'] : [])].includes(k)), j(unread));
  check('Linux, unreadable: lsblk is not asked about a root that is not a block device', !/lsblk ran/.test(unread.err), unread.err);
  const uj = judgeAll('linux', PF.parsePosixFacts('linux', unread.json));
  check('Linux, unreadable: every control is unknown', Object.values(uj).every((s) => s === 'unknown'), j(uj));

  const none = L({}, {});
  check('Linux, nothing installed: only "no SSH server", "no ClamAV" and no configuration management are sent', j(none.json) === j({ sshd: 'absent', clamav: 'absent', cmPuppet: 'no', cmChef: 'no', cmSalt: 'no', cmAnsible: 'no', cmLandscape: 'no' }), j(none));
  const nj = judgeAll('linux', PF.parsePosixFacts('linux', none.json));
  check('Linux, nothing installed: SSH and ClamAV are not applicable, everything else unknown', nj['linux.ssh.root_login'] === 'not_applicable' && nj['linux.ssh.password_auth'] === 'not_applicable' && nj['linux.antivirus.clamav'] === 'not_applicable'
    && Object.entries(nj).filter(([id]) => !id.startsWith('linux.ssh.') && id !== 'linux.antivirus.clamav').every(([, s]) => s === 'unknown'), j(nj));
  const ages = [[3, 'week'], [20, 'month'], [33, 'older']].map(([days, want]) => { const d = world({}, { 'var/lib/clamav/daily.cld': { text: 'x', days }, 'var/lib/clamav/daily.cvd': { text: 'x', days: 400 } }); return run(linPre(d), linDefs, d).json?.clamDb === want; });
  check('Linux: ClamAV\'s age is the daily.cld\'s first (a week, a month, older), never the older .cvd beside it', ages.every(Boolean), j(ages));
  const cms = [['etc/chef/client.rb', 'cmChef'], ['etc/salt/minion.d', 'cmSalt'], ['etc/systemd/system/timers.target.wants/ansible-pull.timer', 'cmAnsible'], ['etc/landscape/client.conf', 'cmLandscape'], ['opt/puppetlabs/bin/puppet', 'cmPuppet']]
    .map(([f, k]) => { const d = world({}, { [f]: f.endsWith('.d') ? { dir: true } : f.endsWith('.timer') ? { link: '/nonexistent/ansible-pull.timer' } : 'x' }); const o = run(linPre(d), linDefs, d).json ?? {}; return o[k] === 'yes' && Object.keys(o).filter((x) => x.startsWith('cm') && o[x] === 'yes').length === 1; });
  check('Linux: each configuration management trace on the closed list is seen by its presence alone (a directory, a dangling link)', cms.every(Boolean), j(cms));

  const dnf = L({ dnf: 'exit 0' }, {
    'etc/systemd/system/timers.target.wants/dnf-automatic.timer': { link: '/usr/lib/systemd/system/dnf-automatic.timer' },
    'etc/dnf/automatic.conf': '[commands]\nupgrade_type = security\napply_updates = yes\n',
    'usr/sbin/sshd': '', 'etc/ssh/sshd_config': 'Include sshd_config.d/*.conf\n',
    'etc/ssh/sshd_config.d/01-nested.conf': 'Include /etc/ssh/more/*.conf\nPermitRootLogin yes\n',
    'etc/ssh/more/x.conf': 'PermitRootLogin no\n',
  });
  check('Linux, dnf: an enabled dnf-automatic.timer (a dangling link counts) with apply_updates', dnf.json?.dnfAutoTimer === 'default' && dnf.json?.dnfApplyUpdates === 'yes', j(dnf.json));
  check('Linux, an Include inside an included file is not followed, and everything after it is uncertain', dnf.json?.sshd === 'present' && !('sshRootLogin' in dnf.json) && !('sshPasswordAuth' in dnf.json), j(dnf.json));
  check('Linux, dnf: judged pass', judgeAll('linux', PF.parsePosixFacts('linux', dnf.json))['linux.updates.automatic'] === 'pass');

  // ── 0.180 (§170): every administrator, from every source, still a count ──
  // The account list and the groups the sudoers lines name; getent is asked the groups by name or number.
  const sudoGetent = `case "$1" in
  group) shift; for g in "$@"; do case "$g" in
    sudo) echo 'sudo:x:27:alice';; admins) echo 'admins:x:1500:carol,root';; 1600) echo 'ops:x:1600:dave';; esac; done;;
  passwd) printf 'root:x:0:0::/root:/bin/sh\\ntoor:x:0:0::/:/bin/sh\\nalice:x:1000:1000::/h:/bin/sh\\nbob:x:1001:27::/h:/bin/sh\\nerin:x:1002:1500::/h:/bin/sh\\nfrank:x:1003:1003::/h:/bin/sh\\ngina:x:1004:1004::/h:/bin/sh\\n';;
esac`;
  const SUDOERS = [
    'Defaults env_reset', '# alice is not counted twice', 'User_Alias OPS = gina, %#1600', 'Cmnd_Alias EVERYTHING = ALL',
    'root ALL=(ALL:ALL) ALL', '%sudo   ALL=(ALL:ALL) ALL', '#includedir /etc/sudoers.d', '@include /etc/sudoers.local', '',
  ].join('\n');
  const sudoFiles = {
    'etc/sudoers': SUDOERS,
    'etc/sudoers.d/10-ops': 'OPS ALL = (root) NOPASSWD: EVERYTHING\n',
    'etc/sudoers.d/20-admins': '%admins ALL=(ALL) ALL\n',
    'etc/sudoers.d/30-backup': 'backup ALL = /usr/bin/rsync, /usr/bin/tar  # not ALL\n',
    'etc/sudoers.d/40-wrapped': 'henry, \\\n  ivan ALL = (ALL) NOPASSWD:ALL\n',
    'etc/sudoers.d/50-tags': 'kate ALL = (ALL) NOPASSWD: SETENV: ALL, !/usr/bin/passwd\n',
    'etc/sudoers.d/README~': 'zed ALL=(ALL) ALL\n',
    'etc/sudoers.d/x.disabled': 'zed ALL=(ALL) ALL\n',
    'etc/sudoers.local': '#1005 ALL=(ALL) ALL # a comment\nlou ALL = /usr/bin/apt # not ALL\n',
  };
  const full = L({ getent: sudoGetent }, sudoFiles);
  // alice (sudo), bob (primary group sudo), gina and dave (a User_Alias with a group by number), carol and erin (a
  // %group, a primary member), henry and ivan (a wrapped line), kate (tags), uid 1005 (one include, after a comment): ten.
  check('Linux, every source: sudo members, primary members, %group, %#gid, #uid, User_Alias, Cmnd_Alias, tags, a wrapped line and one include, each counted once; root, uid 0, backup, ~ and dotted files are not',
    full.json?.adminCount === '10' && full.json?.adminSources === 'all', j(full));
  check('Linux: no account or group name leaves the computer', !/alice|bob|carol|dave|erin|gina|henry|ivan|kate|lou|admins|ops|1005/.test(j(full.json)), j(full.json));
  check('Linux, every source: ten is judged a failure with no partial note', K.controlById('linux.admins.count').judge(PF.parsePosixFacts('linux', full.json), AT).status === 'fail'
    && K.partialNote(K.controlById('linux.admins.count'), K.controlById('linux.admins.count').judge(PF.parsePosixFacts('linux', full.json), AT).basis) === null);
  const few = L({ getent: sudoGetent }, { 'etc/sudoers': 'root ALL=(ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n', 'etc/sudoers.d/README': '# only comments\n' });
  check('Linux, a small complete count: one, every source read, and a pass', few.json?.adminCount === '2' && few.json?.adminSources === 'all'
    && K.controlById('linux.admins.count').judge(PF.parsePosixFacts('linux', few.json), AT).status === 'pass', j(few.json));
  const everyone = L({ getent: sudoGetent }, { 'etc/sudoers': 'ALL ALL=(ALL) ALL\n' });
  check('Linux: a sudoers line for ALL users is "more"', everyone.json?.adminCount === 'more' && everyone.json?.adminSources === 'all', j(everyone.json));
  const part = L({ getent: sudoGetent }, {
    'etc/sudoers': '%sudo ALL=(ALL) ALL\n+admins ALL=(ALL) ALL\n@include /etc/sudoers.extra\n',
    'etc/sudoers.extra': '@include /etc/sudoers.deeper\nmallory ALL=(ALL) ALL\n',
  });
  check('Linux, partial: a netgroup and an include inside an include are not followed, so the count is a floor and never a pass',
    part.json?.adminCount === '3' && part.json?.adminSources === 'partial'
      && K.controlById('linux.admins.count').judge(PF.parsePosixFacts('linux', part.json), AT).status === 'unknown', j(part.json));
  const nopw = L({ getent: `case "$1" in group) echo 'sudo:x:27:alice';; *) exit 2;; esac` }, {});
  check('Linux, partial: an account list that cannot be read (primary members unknown)', nopw.json?.adminCount === '1' && nopw.json?.adminSources === 'partial', j(nopw.json));
  if (!IS_ROOT) {
    const locked = L({ getent: sudoGetent }, { 'etc/sudoers': { text: '%sudo ALL=(ALL) ALL\n', mode: 0o440 }, 'etc/sudoers.d/90-x': { text: 'x ALL=(ALL) ALL\n', mode: 0o000 } });
    check('Linux, unreadable: a sudoers file the agent may not read makes the count a floor, "unreadable", never a pass',
      locked.json?.adminSources === 'unreadable' && locked.json?.adminCount === '2'
        && K.controlById('linux.admins.count').judge(PF.parsePosixFacts('linux', locked.json), AT).status === 'unknown', j(locked.json));
  }
  for (const w of [full, few, everyone, part, nopw]) check('every Linux line printed is a listed key and value (0.180)', allowed('linux', w.raw), j(w.raw));

  const ev = world({}, {});
  const evil = run(linPre(ev), `security_list() { printf 'ufw=active\\nufw=inactive\\nbad key=x\\nk9=x\\nempty=\\nquote=a"b\\\\\\\\c\\nnoequals\\n=x\\nlong=${'z'.repeat(60)}\\n'; }\n${functions(lin, ['security_fields'])}`, ev);
  check('the shared emitter: the first value of a key wins, bad keys and empty values are dropped, quotes and backslashes removed, 32 characters at most',
    j(evil.json) === j({ ufw: 'active', quote: 'abc', long: 'z'.repeat(32) }), j(evil));
  const ev2 = world({}, {});
  const capped = run(linPre(ev2), `security_list() { i=0; while [ $i -lt 40 ]; do printf 'k%s=v\\n' $(printf '%s' $i | tr 0-9 a-j); i=$((i + 1)); done; }\n${functions(lin, ['security_fields'])}`, ev2);
  check('the shared emitter sends at most SEC_MAX (24) facts', Object.keys(capped.json ?? {}).length === 24, j(capped.json));
  for (const w of [hard, weak, unread, none, dnf]) check('every Linux line printed is a listed key and value', allowed('linux', w.raw), j(w.raw));

  // ── macOS ──
  const mac = MA.buildMacosAgentScript('0.126.0');
  const macDefs = functions(mac, ['su_read', 'su_fact', 'security_list', 'security_fields']);
  // 0.145: `more` holds the managed preference files (mp), XProtect's two copies' ages in days (xp, xpNew) and whether the managed preferences folder may be searched (mpLocked).
  const M = (stubs, prefs = {}, managed = {}, more = {}) => {
    const d = world(stubs, {});
    if (more.mp) { mkdirSync(join(d, 'mp'), { recursive: true }); for (const f of more.mp) writeFileSync(join(d, 'mp', `${f}.plist`), 'x'); }
    if (more.mpLocked) { mkdirSync(join(d, 'mp'), { recursive: true }); chmodSync(join(d, 'mp'), 0o000); }
    for (const [k, dir] of [['xp', 'xp'], ['xpNew', 'xpn']]) {
      if (more[k] === undefined) continue;
      mkdirSync(join(d, dir), { recursive: true });
      writeFileSync(join(d, dir, 'Info.plist'), 'x');
      utimesSync(join(d, dir, 'Info.plist'), NOW_S - more[k] * 86400, NOW_S - more[k] * 86400);
    }
    for (const [k, v] of Object.entries(prefs)) { mkdirSync(join(d, 'su'), { recursive: true }); writeFileSync(join(d, 'su', k), `${v}\n`); }
    for (const [k, v] of Object.entries(managed)) { mkdirSync(join(d, 'msu'), { recursive: true }); writeFileSync(join(d, 'msu', k), `${v}\n`); }
    writeFileSync(join(d, 'bin', 'defaults'), `#!/bin/sh\n[ "$1" = read ] && [ $# -eq 3 ] || { echo "defaults $*" >> '${d}/markers'; exit 1; }\ncase "$2" in\n  /Library/Preferences/com.apple.SoftwareUpdate) f='${d}/su/'"$3";;\n  '/Library/Managed Preferences/com.apple.SoftwareUpdate') f='${d}/msu/'"$3";;\n  *) echo "defaults $*" >> '${d}/markers'; exit 1;;\nesac\n[ -f "$f" ] || { echo "does not exist" >&2; exit 1; }\ncat "$f"\n`, { mode: 0o755 });
    const sfw = stubs.__sfw;
    if (sfw !== undefined) writeFileSync(join(d, 'sfw'), `#!/bin/sh\n[ "$*" = --getglobalstate ] || { echo "socketfilterfw $*" >> '${d}/markers'; exit 1; }\n${sfw}\n`, { mode: 0o755 });
    const r = run(`SU_DOMAIN=/Library/Preferences/com.apple.SoftwareUpdate\nSU_MANAGED='/Library/Managed Preferences/com.apple.SoftwareUpdate'\nSFW='${join(d, 'sfw')}'\nSEC_MAX=24\nMP_DIR='${join(d, 'mp')}'\nXP_PLIST='${join(d, 'xp', 'Info.plist')}'\nXP_PLIST_NEW='${join(d, 'xpn', 'Info.plist')}'`, macDefs, d);
    if (more.mpLocked) chmodSync(join(d, 'mp'), 0o755);
    let markers = ''; try { markers = readFileSync(join(d, 'markers'), 'utf8'); } catch { /* none */ }
    return { ...r, markers };
  };
  // 0.180 (§170): dscl answers only the reads the agent may make, each by its exact arguments; anything else is marked.
  const ADMIN_READ = '. -read /Groups/admin GroupMembership NestedGroups PrimaryGroupID';
  const USERS_LIST = '. -list /Users PrimaryGroupID';
  const dsclStub = (answers) => `case "$*" in\n${Object.entries(answers).map(([args, out]) => `  '${args}') printf '%s\\n' '${out.replace(/'/g, "'\\''")}';;`).join('\n')}\n  *) echo "dscl $*" >> "$(dirname "$0")/../markers"; exit 1;;\nesac`;
  const statusOnly = (cmd, args, out) => `[ "$*" = '${args}' ] || { echo "${cmd} $*" >> "$(dirname "$0")/../markers"; exit 1; }\n${out}`;
  const mh = M({
    fdesetup: statusOnly('fdesetup', 'status', `echo 'FileVault is On.'`),
    spctl: statusOnly('spctl', '--status', `echo 'assessments enabled'`),
    csrutil: statusOnly('csrutil', 'status', `echo 'System Integrity Protection status: enabled.'`),
    __sfw: `echo 'Firewall is enabled. (State = 1)'`,
    dscl: dsclStub({ [ADMIN_READ]: 'GroupMembership: root alice\nPrimaryGroupID: 80', [USERS_LIST]: 'root                    0\nalice                   20\nbob                     20' }),
    profiles: `case "$*" in\n  'status -type enrollment') printf 'Enrolled via DEP: No\\nMDM enrollment: Yes (User Approved)\\n';;\n  list) printf '_computerlevel[1] attribute: profileIdentifier: com.example.softwareupdate\\nThere are 1 configuration profiles installed\\n';;\n  *) echo "profiles $*" >> "$(dirname "$0")/../markers"; exit 1;;\nesac`,
  }, { AutomaticCheckEnabled: 0, CriticalUpdateInstall: 1, AutomaticDownload: 1 }, { AutomaticCheckEnabled: 1 }, { mp: ['com.apple.SoftwareUpdate'], xp: 70, xpNew: 3 });
  check('macOS, hardened: every fact read, a profile\'s value before the computer\'s own', j(mh.json) === j({ fileVault: 'on', gatekeeper: 'enabled', sip: 'enabled', firewall: 'on', suAutoCheck: '1', suManaged: 'yes', suCritical: '1', suAutoDownload: '1',
    adminCount: '1', adminSources: 'all', xprotectAge: 'month', mdmEnrolled: 'yes', profilesInstalled: 'yes', mpFirewall: 'no', mpGatekeeper: 'no', mpSoftwareUpdate: 'yes' }), j(mh));
  check('macOS: no account name and no profile identifier is sent; XProtect\'s age is the newer copy\'s', !/alice|com\.example/.test(j(mh.json)) && mh.json?.xprotectAge === 'month');
  const mAuth = Object.fromEntries(K.controlsForPlatform('macos').filter((c) => c.authority).map((c) => [c.id, K.detectAuthority(c.authority, PF.parsePosixFacts('macos', mh.json))]));
  check('macOS, hardened: the Software Update profile names mdm; the rest of an enrolled Mac is unknown, never none',
    mAuth['mac.updates.automatic'] === 'mdm' && Object.entries(mAuth).filter(([id]) => id !== 'mac.updates.automatic').every(([, a]) => a === 'unknown') && Object.keys(mAuth).length === 5, j(mAuth));
  const mhj = judgeAll('macos', PF.parsePosixFacts('macos', mh.json));
  check('macOS, hardened: every control passes', Object.values(mhj).every((s) => s === 'pass'), j(mhj));
  check('macOS: only status reads ran (no fdesetup, spctl, csrutil or firewall change, no defaults write)', !mh.markers, mh.markers);

  const mw = M({
    fdesetup: `echo 'FileVault is Off.'`, spctl: `echo 'assessments disabled'`,
    csrutil: `printf 'System Integrity Protection status: unknown (Custom Configuration).\\n\\nConfiguration:\\n\\tFilesystem Protections: disabled\\n'`,
    __sfw: `echo 'Firewall is disabled. (State = 0)'`,
    dscl: dsclStub({ [ADMIN_READ]: 'GroupMembership:\n root a1 a2 a3\n a4\nPrimaryGroupID: 80', [USERS_LIST]: 'a1 80\na5 80\nzz 20' }),
    profiles: `case "$*" in 'status -type enrollment') printf 'Enrolled via DEP: No\\nMDM enrollment: No\\n';; list) echo 'There are no configuration profiles installed in the system domain';; esac`,
  }, { AutomaticCheckEnabled: 0, CriticalUpdateInstall: 0 }, {}, { xp: 90 });
  check('macOS, weak: the facts say so (five administrators on wrapped lines and by primary group, 90-day-old definitions, nothing managing it)', j(mw.json) === j({ fileVault: 'off', gatekeeper: 'disabled', sip: 'custom', firewall: 'off', suAutoCheck: '0', suCritical: '0',
    adminCount: '5', adminSources: 'all', xprotectAge: 'older', mdmEnrolled: 'no', profilesInstalled: 'no', mpFirewall: 'no', mpGatekeeper: 'no', mpSoftwareUpdate: 'no' }), j(mw));
  const mwAuth = K.controlsForPlatform('macos').filter((c) => c.authority).map((c) => K.detectAuthority(c.authority, PF.parsePosixFacts('macos', mw.json)));
  check('macOS, weak: not enrolled, no profile, no managed preference: every setting\'s authority is none', mwAuth.length === 5 && mwAuth.every((a) => a === 'none'), j(mwAuth));
  const mwj = judgeAll('macos', PF.parsePosixFacts('macos', mw.json));
  check('macOS, weak: every control fails', Object.values(mwj).every((s) => s === 'fail'), j(mwj));
  const me = M({ fdesetup: `printf 'FileVault is On.\\nEncryption in progress: Percent completed = 34.5\\n'` });
  check('macOS: encryption still in progress is not "on"', me.json?.fileVault === 'encrypting' && K.controlById('mac.filevault.enabled').judge(me.json, AT).status === 'fail', j(me.json));

  const mu = M({
    fdesetup: `echo 'Error: Must be run as root.' >&2; exit 1`, spctl: `echo 'spctl: unknown' >&2; exit 2`,
    csrutil: `echo 'csrutil: failed to read' >&2; exit 1`, __sfw: `echo 'garbage'`,
    dscl: `echo 'No such key: GroupMembership'`, profiles: `echo 'profiles: this command requires root' >&2; exit 1`,
  }, { AutomaticCheckEnabled: 'maybe' }, {}, { mpLocked: true });
  check('macOS, unreadable: errors, words not listed, no member list and a folder that cannot be searched are sent as nothing, never "off"', IS_ROOT ? Object.keys(mu.json ?? {}).every((k) => k.startsWith('mp')) : mu.json === undefined, j(mu));
  check('macOS, unreadable: every control is unknown', Object.values(judgeAll('macos', PF.parsePosixFacts('macos', mu.json))).every((s) => s === 'unknown'));
  const mn = M({});
  check('macOS, nothing there (no tools, no firewall tool, no recorded settings, no XProtect): only "no managed preference" is sent',
    j(mn.json) === j({ mpFirewall: 'no', mpGatekeeper: 'no', mpSoftwareUpdate: 'no' }), j(mn));
  check('macOS, nothing there: every control unknown, and every authority unknown (enrollment and profiles unread)',
    Object.values(judgeAll('macos', PF.parsePosixFacts('macos', mn.json))).every((x) => x === 'unknown')
      && K.controlsForPlatform('macos').filter((c) => c.authority).every((c) => K.detectAuthority(c.authority, PF.parsePosixFacts('macos', mn.json)) === 'unknown'));
  // ── 0.180 (§170): nested groups, followed by GUID through the search path, and primary members ──
  const nested = M({ dscl: dsclStub({
    [ADMIN_READ]: 'GroupMembership: root alice\nNestedGroups: AAAA-0001 BBBB-0002\nPrimaryGroupID: 80',
    '/Search -search /Groups GeneratedUID AAAA-0001': 'it-admins\t\tGeneratedUID = (\n    "AAAA-0001"\n)',
    '/Search -read /Groups/it-admins GroupMembership GroupMembers NestedGroups': 'GroupMembership: carol dave alice\nNestedGroups: CCCC-0003 AAAA-0001',
    '/Search -search /Groups GeneratedUID BBBB-0002': 'Domain Admins\t\tGeneratedUID = (\n    "BBBB-0002"\n)',
    '/Search -read /Groups/Domain Admins GroupMembership GroupMembers NestedGroups': 'GroupMembership:\n erin',
    '/Search -search /Groups GeneratedUID CCCC-0003': 'deep\t\tGeneratedUID = (\n    "CCCC-0003"\n)',
    '/Search -read /Groups/deep GroupMembership GroupMembers NestedGroups': 'GroupMembership: gina',
    [USERS_LIST]: 'root 0\nalice 20\nfrank 80',
  }) });
  check('macOS, nested: two nested groups, one inside another (a loop back to the first is not followed twice), and an account by primary group: six, every source',
    nested.json?.adminCount === '6' && nested.json?.adminSources === 'all' && !nested.markers, j(nested));
  check('macOS, nested: no account or group name leaves the Mac', !/alice|carol|dave|erin|frank|gina|admins|Domain|deep|AAAA/.test(j(nested.json)));
  const lost = M({ dscl: dsclStub({
    [ADMIN_READ]: 'GroupMembership: root alice\nNestedGroups: AAAA-0001 DDDD-0004 not*a;guid\nPrimaryGroupID: 80',
    '/Search -search /Groups GeneratedUID AAAA-0001': 'by-guid\t\tGeneratedUID = (\n    "AAAA-0001"\n)',
    '/Search -read /Groups/by-guid GroupMembership GroupMembers NestedGroups': 'GroupMembers: 11112222-3333',
    [USERS_LIST]: 'alice 20',
  }) });
  check('macOS, partial: a nested group not found, one listing members only by GUID and a value that is not a GUID make the count a floor, never a pass',
    lost.json?.adminCount === '1' && lost.json?.adminSources === 'partial' && K.controlById('mac.admins.count').judge(PF.parsePosixFacts('macos', lost.json), AT).status === 'unknown', j(lost));
  const nolist = M({ dscl: dsclStub({ [ADMIN_READ]: 'GroupMembership: root alice bob' }) });
  check('macOS, partial: no PrimaryGroupID and no account list: the primary members are unknown', nolist.json?.adminCount === '2' && nolist.json?.adminSources === 'partial', j(nolist.json));
  const wide = M({ dscl: `case "$*" in\n  '${ADMIN_READ}') printf 'GroupMembership: root\\nNestedGroups:'; i=0; while [ $i -lt 40 ]; do printf ' AAAA-%04d' $i; i=$((i + 1)); done; printf '\\nPrimaryGroupID: 80\\n';;\n  '/Search -search /Groups GeneratedUID '*) printf 'g%s\\t\\tGeneratedUID = (\\n)\\n' "$(printf '%s' "$5" | tr -d A-)";;\n  '/Search -read /Groups/'*) printf 'GroupMembership: u%s\\n' "$(printf '%s' "$3" | tr -d /A-Za-z)";;\n  '${USERS_LIST}') echo 'root 0';;\n  *) exit 1;;\nesac` });
  check('macOS: at most 32 nested groups are followed; past that the count is a floor', wide.json?.adminCount === 'more' && wide.json?.adminSources === 'partial', j(wide.json));
  for (const w of [nested, lost, nolist, wide]) check('every macOS line printed is a listed key and value (0.180)', allowed('macos', w.raw), j(w.raw));
  const xa = [[10, undefined, 'month'], [45, undefined, 'twomonths'], [45, 80, 'twomonths'], [80, 45, 'twomonths'], [80, 100, 'older'], [undefined, 5, 'month']].map(([xp, xpNew, want]) => M({}, {}, {}, { xp, xpNew }).json?.xprotectAge === want);
  check('macOS: XProtect\'s age is the newer of its two copies (30 and 60 days)', xa.every(Boolean), j(xa));
  for (const w of [mh, mw, me, mu, mn]) check('every macOS line printed is a listed key and value', allowed('macos', w.raw), j(w.raw));
}
if (!process.env.KEEP_POSIX_WORLDS) { try { rmSync(ROOT, { recursive: true, force: true }); } catch { /* best-effort */ } } else console.log(ROOT);

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ unit-security-posix: ${passed} passed`);
