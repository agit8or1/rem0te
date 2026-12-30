#!/usr/bin/env node
// The verified Linux and macOS command, everywhere it is offered (0.212,
// sec.posix-verified-everywhere, docs/security-invariants.md §207).
//
//   node apps/web/scripts/unit-posix-verified.mjs
//
// The console (and from 0.212 the public /download page) builds the command
// in the browser, apps/web/lib/posix-verified.ts; the public API's enrolment
// answer builds it on the server, apps/api/src/public/posix-verified-command.ts.
// Both are pure, so both are transpiled with the workspace's TypeScript and
// run as they are. Covered: the two give the same text for both platforms,
// with a token and without one (the download page has none); the server
// gives no command at all for a value the bootstrap would refuse (a portal
// with a path, a hostile relay host, key or token, a pin that is not hex);
// when the browser offers the command and the one-liner (verifiedAvailable,
// legacyOffered); and the download page is wired to them.

import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const WEB = join(here, '..');
const ROOT = join(WEB, '..', '..');
const require = createRequire(join(WEB, 'package.json'));
const ts = require('typescript');
const load = (file) => {
  const js = ts.transpileModule(readFileSync(file, 'utf8'), { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
  if (/\brequire\s*\(/.test(js)) throw new Error(`${file} imports a module: it must stay pure`);
  const mod = { exports: {} };
  new Function('module', 'exports', js)(mod, mod.exports);
  return mod.exports;
};
const W = load(join(WEB, 'lib', 'posix-verified.ts'));
const S = load(join(ROOT, 'apps', 'api', 'src', 'public', 'posix-verified-command.ts'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };

const info = {
  verified: true, legacyOffered: true, rootSha256: 'a'.repeat(64), bootstrapSha256: 'b'.repeat(64), release: '0.212.0',
  platforms: { linux: true, macos: true }, relayHost: 'relay.example.com', relayKey: 'OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=', rustdeskVersion: '1.4.6',
};
const ORIGIN = 'https://rem0te.example.com';
const TOKEN = 'abcdef0123456789abcdef0123456789';

for (const os of ['linux', 'macos']) {
  for (const token of [TOKEN, null]) {
    const w = W.verifiedCommand(ORIGIN, info, os, token);
    const s = S.posixVerifiedCommand(ORIGIN, info, os, token);
    check(`${os}, ${token ? 'with a token' : 'no token'}: the console's and the server's command are the same text`, w === s, `\n${w}\n---\n${s}`);
    check(`${os}, ${token ? 'with a token' : 'no token'}: it pins both digests and checks the bootstrap before running it`,
      w.includes(`echo '${'b'.repeat(64)}  rem0te-install-verified.sh' | ${os === 'macos' ? 'shasum -a 256 -c -' : 'sha256sum -c -'}`)
      && w.includes(`--root-sha256 ${'a'.repeat(64)}`) && w.indexOf('-c -') < w.indexOf('sudo sh rem0te-install-verified.sh')
      && (token ? w.endsWith(` --token '${TOKEN}'`) : !w.includes('--token')));
  }
}
check('a trailing slash on the origin is dropped by the server', S.posixVerifiedCommand(`${ORIGIN}/`, info, 'linux', TOKEN) === W.verifiedCommand(ORIGIN, info, 'linux', TOKEN));

// The server refuses to build a command around anything the bootstrap would refuse.
const bad = [
  ['a portal with a path', ['https://rem0te.example.com/sub', info, TOKEN]],
  ['a portal over plain http to another host', ['http://rem0te.example.com', info, TOKEN]],
  ['a portal with a user', ['https://u@rem0te.example.com', info, TOKEN]],
  ['a relay host with a quote', [ORIGIN, { ...info, relayHost: "relay.example.com';id;'" }, TOKEN]],
  ['a relay key with a space', [ORIGIN, { ...info, relayKey: 'abc def ghi jkl mno pqr' }, TOKEN]],
  ['a root pin that is not hex', [ORIGIN, { ...info, rootSha256: 'Z'.repeat(64) }, TOKEN]],
  ['no bootstrap pin', [ORIGIN, { ...info, bootstrapSha256: null }, TOKEN]],
  ['a token with a quote', [ORIGIN, info, "abcdef0123456789'; id"]],
];
for (const [name, [o, i, t]] of bad) check(`server: ${name} gives no command`, S.posixVerifiedCommand(o, i, 'linux', t) === null);
check('server: loopback http (the e2e harness) is a portal', S.portalOrigin('http://127.0.0.1:4908') === 'http://127.0.0.1:4908');

// When the browser offers what.
check('verifiedAvailable: published, both pins, a relay', W.verifiedAvailable(info, 'linux') && W.verifiedAvailable(info, 'macos'));
check('verifiedAvailable: not for a platform the release does not carry', !W.verifiedAvailable({ ...info, platforms: { linux: true, macos: false } }, 'macos'));
check('verifiedAvailable: not without the info, or with verified false', !W.verifiedAvailable(null, 'linux') && !W.verifiedAvailable({ ...info, verified: false }, 'linux'));
check('legacyOffered: as the server says; offered when the info could not be read', W.legacyOffered({ ...info, legacyOffered: false }) === false && W.legacyOffered(info) === true && W.legacyOffered(null) === true);

// The verified Windows command passes the relay (0.217, §212, sec.windows-install-relay-pin).
{
  const win = { ...info, windowsSignedAgent: true, windowsVerified: true, windowsBootstrapSha256: 'c'.repeat(64), windowsLegacyOffered: false, windowsRelayPin: true };
  const cmd = W.windowsVerifiedCommand(ORIGIN, win, TOKEN);
  const tail = ` -Token '${TOKEN}' -RelayHost 'relay.example.com' -RelayKey '${info.relayKey}' }`;
  check('windows: with a bootstrap that takes them, the command passes -RelayHost and -RelayKey after -Token', cmd.endsWith(tail) && W.windowsCommandPinsRelay(win), cmd);
  check('windows: the relay goes only to the bootstrap the pinned SHA-256 accepted (inside the else branch)',
    cmd.indexOf(`if ($h -ne '${'c'.repeat(64)}')`) < cmd.indexOf('} else { & ([scriptblock]::Create(') && cmd.indexOf('} else {') < cmd.indexOf('-RelayHost'));
  check('windows: still one line with no double quote', !cmd.includes('"') && !cmd.includes('\n'));
  const old = W.windowsVerifiedCommand(ORIGIN, { ...win, windowsRelayPin: false }, TOKEN);
  check('windows: a published bootstrap from before 0.217 (windowsRelayPin false) gets no relay arguments, which it would refuse',
    !old.includes('-Relay') && old.endsWith(` -Token '${TOKEN}' }`) && !W.windowsCommandPinsRelay({ ...win, windowsRelayPin: false }));
  check('windows: an API from before 0.217 (no windowsRelayPin) gets no relay arguments',
    !W.windowsVerifiedCommand(ORIGIN, { ...win, windowsRelayPin: undefined }, TOKEN).includes('-Relay'));
  for (const [name, patch] of [
    ['a relay host with a quote', { relayHost: "relay.example.com';id;'" }],
    ['a relay host with a port', { relayHost: 'relay.example.com:21117' }],
    ['a relay host with ..', { relayHost: 'relay..example.com' }],
    ['a relay host with a leading dot', { relayHost: '.relay.example.com' }],
    ['a relay key with a quote', { relayKey: "OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44J'; id" }],
    ['no relay configured', { relayHost: null, relayKey: null }],
  ]) {
    const c = W.windowsVerifiedCommand(ORIGIN, { ...win, ...patch }, TOKEN);
    check(`windows: ${name} is never written into the command`, !c.includes('-Relay') && !c.includes(';id') && !c.includes('21117'), c);
  }
  check('windows: the command is still refused for a hostile token or origin', W.windowsVerifiedCommandOrNull(ORIGIN, win, "x'; id") === null && W.windowsVerifiedCommandOrNull('https://a.example/x', win, TOKEN) === null);
  const api = readFileSync(join(ROOT, 'apps', 'api', 'src', 'update-trust', 'update-trust.service.ts'), 'utf8');
  const takes = new Function('src', `${/export function bootstrapTakesRelay[\s\S]*?\n}/.exec(api)[0].replace('export function', 'return (function').replace(/: string\)/, ')').replace('): boolean {', ') {')}).call(null, src)`);
  const boot = readFileSync(join(ROOT, 'tools', 'windows-bootstrap', 'rem0te-install-verified.ps1'), 'utf8');
  check('server: the bootstrap in this tree is read as taking the relay, and one without the parameters is not',
    takes(boot) && takes(boot.replace(/\n/g, '\r\n')) && !takes(boot.replace("    [string]$RelayHost = '',\n", '')) && !takes("[CmdletBinding()]\nparam(\n    [string]$Portal = ''\n)\n$ErrorActionPreference = 'Stop'\n# [string]$RelayHost = '',\n    [string]$RelayKey = '',\n"), '');
}

// 0.300 (linux.headless-add-device-option): --headless and --worker in Add device and the public API.
{
  for (const [o, list, tail] of [[{ headless: true }, ['--headless'], ' --headless'], [{ worker: true }, ['--worker'], ' --worker'], [{ headless: true, worker: true }, ['--worker', '--headless'], ' --headless --worker']]) {
    const w = W.verifiedCommand(ORIGIN, info, 'linux', TOKEN, { linux: o });
    const s = S.posixVerifiedCommand(ORIGIN, info, 'linux', TOKEN, list);
    check(`0.300 linux ${tail.trim()}: the console's and the server's command are the same text, the options last`, w === s && w.endsWith(` --token '${TOKEN}'${tail}`), `\n${w}\n---\n${s}`);
  }
  check('0.300: no options leaves the command exactly as before', W.verifiedCommand(ORIGIN, info, 'linux', TOKEN, { linux: { headless: false, worker: false } }) === W.verifiedCommand(ORIGIN, info, 'linux', TOKEN)
    && S.posixVerifiedCommand(ORIGIN, info, 'linux', TOKEN, []) === S.posixVerifiedCommand(ORIGIN, info, 'linux', TOKEN));
  check('0.313: the browser adds only --worker to macOS, never --headless', W.verifiedCommand(ORIGIN, info, 'macos', TOKEN, { linux: { headless: true, worker: false } }) === W.verifiedCommand(ORIGIN, info, 'macos', TOKEN)
    && W.verifiedCommand(ORIGIN, info, 'macos', TOKEN, { linux: { headless: true, worker: true } }) === `${W.verifiedCommand(ORIGIN, info, 'macos', TOKEN)} --worker`);
  check('0.313 macos --worker: the console\'s and the server\'s command are the same text, the option last',
    W.verifiedCommand(ORIGIN, info, 'macos', TOKEN, { linux: { worker: true } }) === S.posixVerifiedCommand(ORIGIN, info, 'macos', TOKEN, ['--worker'])
      && S.posixVerifiedCommand(ORIGIN, info, 'macos', TOKEN, ['--worker']).endsWith(` --token '${TOKEN}' --worker`) && S.posixVerifiedCommand(ORIGIN, info, 'macos', TOKEN, ['--worker']).includes('shasum -a 256 -c -'));
  check('0.300 server: --headless on macOS, or any option but the installer\'s own, gives no command',
    S.posixVerifiedCommand(ORIGIN, info, 'macos', TOKEN, ['--headless']) === null && S.posixVerifiedCommand(ORIGIN, info, 'macos', TOKEN, ['--worker', '--headless']) === null
    && S.posixVerifiedCommand(ORIGIN, info, 'linux', TOKEN, ['--uninstall']) === null && S.posixVerifiedCommand(ORIGIN, info, 'macos', TOKEN, ['--uninstall']) === null
    && S.posixVerifiedCommand(ORIGIN, info, 'linux', TOKEN, ["--worker'; id"]) === null);
  check('0.300 server: installOptionsSuffix is closed and ordered (0.313: macOS takes --worker alone)', S.installOptionsSuffix('linux', ['--worker', '--headless']) === ' --headless --worker' && S.installOptionsSuffix('linux', []) === ''
    && S.installOptionsSuffix('macos', ['--worker']) === ' --worker' && S.installOptionsSuffix('macos', ['--headless']) === null && S.installOptionsSuffix('macos', []) === '');
  check('0.313 W: the browser\'s suffix: Windows none, macOS --worker only', W.linuxOptionsSuffix('windows', { headless: true, worker: true }) === '' && W.linuxOptionsSuffix('macos', { headless: true, worker: true }) === ' --worker');
  const flow = readFileSync(join(WEB, 'components', 'endpoints', 'add-device', 'add-device-flow.tsx'), 'utf8');
  check('0.300 Add device: Linux offers both options, and they reach the command, the verified command and the downloaded file\'s run line',
    /data-testid="linux-opt-headless"/.test(flow) && /data-testid="linux-opt-worker"/.test(flow) && flow.includes("{os === 'linux' && (")
    && flow.includes('command: extra ? `${OS[os].cmd(url)} -s --${extra}` : OS[os].cmd(url),') && flow.includes('verifiedCommand(base, posix, os, rawToken, { linux: linuxOpts })')
    && flow.includes('{commands.runFile}'));
  check('0.313 Add device: macOS offers --worker alone', /data-testid="macos-opt-worker"/.test(flow) && flow.includes("{os === 'macos' && (") && !/data-testid="macos-opt-headless"/.test(flow));
  const pac = readFileSync(join(ROOT, 'apps', 'api', 'src', 'public-api', 'public-api.controller.ts'), 'utf8');
  check('0.300 public API: headless and worker reach both commands, and are refused for a platform whose installer lacks them before a token is minted (0.313: worker on macOS too)',
    pac.indexOf("throw new BadRequestException({ code: 'LINUX_ONLY_OPTION'") > 0 && pac.indexOf("throw new BadRequestException({ code: 'LINUX_ONLY_OPTION'") < pac.indexOf('this.enrollment.createClaimToken(')
    && (pac.match(/\| sudo bash\$\{opts \? ` -s --\$\{opts\}` : ''\}/g) ?? []).length === 2 && pac.includes('posixCommandFor(base, platform, record.token, options)')
    && pac.includes("dto.platform === 'linux' || dto.platform === 'macos' ? installOptionsSuffix(dto.platform, options)"));
}

// The download page is wired to them.
const dl = readFileSync(join(WEB, 'app', 'download', 'page.tsx'), 'utf8');
check('the download page reads /public/install/posix/info and builds the command with no token',
  dl.includes("fetch('/api/v1/public/install/posix/info')") && dl.includes('verifiedCommand(apiBase, info, os, null)'));
check('the download page shows the one-liner only when legacyOffered, and labels it unverified',
  dl.includes('const showLegacy = legacyOffered(info);') && dl.includes('{showLegacy && (') && dl.includes('Unverified: it runs whatever this server'));
check('the download page draws Linux and macOS through the same component', (dl.match(/<PosixCommands os="(linux|macos)"/g) ?? []).length === 2);

console.log(`${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
