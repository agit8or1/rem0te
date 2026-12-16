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

// The download page is wired to them.
const dl = readFileSync(join(WEB, 'app', 'download', 'page.tsx'), 'utf8');
check('the download page reads /public/install/posix/info and builds the command with no token',
  dl.includes("fetch('/api/v1/public/install/posix/info')") && dl.includes('verifiedCommand(apiBase, info, os, null)'));
check('the download page shows the one-liner only when legacyOffered, and labels it unverified',
  dl.includes('const showLegacy = legacyOffered(info);') && dl.includes('{showLegacy && (') && dl.includes('Unverified: it runs whatever this server'));
check('the download page draws Linux and macOS through the same component', (dl.match(/<PosixCommands os="(linux|macos)"/g) ?? []).length === 2);

console.log(`${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
