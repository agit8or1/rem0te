#!/usr/bin/env node
/**
 * 0.191: the fixes for GitHub code scanning's first run (docs/security-scans.md,
 * "GitHub code scanning, first run"). Each section names the alert numbers it
 * proves fixed. No database; the reachability check talks only to loopback
 * servers this test starts. Needs a built dist (`npx nest build`).
 *
 *   node scripts/unit-code-scanning.mjs
 */
import { createRequire } from 'node:module';
import http from 'node:http';
import path from 'node:path';
import { URL, fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const dist = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist');
const load = (p) => require(path.join(dist, p));

let pass = 0, fail = 0; const failures = [];
const check = (c, m, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${m}`); } else { fail++; failures.push(m); console.log(`  \x1b[31m✗\x1b[0m ${m}${d ? `\n      ${d}` : ''}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const timed = (fn) => { const t0 = process.hrtime.bigint(); const v = fn(); return { v, ms: Number(process.hrtime.bigint() - t0) / 1e6 }; };

// ── #69: attachment names ────────────────────────────────────────────────
section('#69 chat attachment names: dots and spaces trimmed by index');
{
  const A = load('chat/chat-attachment.js');
  const file = { kind: 'file', contentType: 'application/octet-stream', ext: null };
  check(A.trimDotsAndSpaces(' . report.pdf . ') === 'report.pdf', 'leading and trailing dots and spaces go');
  check(A.trimDotsAndSpaces('\t\u00a0a b\u2003') === 'a b', 'any whitespace, as \\s matched');
  check(A.trimDotsAndSpaces('. . .') === '' && A.trimDotsAndSpaces('') === '', 'nothing but dots and spaces is empty');
  check(A.attachmentName('  ..notes.txt.. ', file) === 'notes.txt', 'attachmentName keeps its 0.44 result', A.attachmentName('  ..notes.txt.. ', file));
  const hostile = '. '.repeat(50_000) + 'x';
  const r = timed(() => A.attachmentName(hostile, file));
  check(r.ms < 500 && r.v === 'x', `a 100,000-character run of ". " then a letter is linear (${r.ms.toFixed(1)} ms)`, r.v.slice(0, 40));
  const long = 'a'.repeat(200) + '. . . .png';
  check(A.attachmentName(long, file).length <= 120, 'the 120-character cut still trims what it leaves at its end');
}

// ── #70: file transfer paths ─────────────────────────────────────────────
section('#70 file transfer paths: trailing spaces trimmed by index');
{
  const F = load('remote-ops/file-policy.js');
  check(F.checkPath('C:\\Temp\\CON .txt') !== null, 'a reserved name with spaces before its extension is still refused');
  check(F.checkPath('C:\\Temp\\report  .txt') === null, 'an ordinary name with spaces before its extension is still accepted');
  const hostile = 'C:\\' + ' '.repeat(1000) + 'x';
  const r = timed(() => F.checkPath(hostile));
  check(r.ms < 200, `a 1,000-space component is linear (${r.ms.toFixed(1)} ms)`);
}

// ── #161–#164: rule and view filters ─────────────────────────────────────
section('#161–#164 device rules and views: no key reaches Object.prototype');
{
  const G = load('device-views/group-rule.js');
  const V = load('device-views/rules.js');
  const hostile = JSON.parse('{"__proto__": {"polluted": "yes"}, "os": "Windows"}');
  let refused = false;
  try { G.parseRule(hostile); } catch { refused = true; }
  check(refused && {}.polluted === undefined, 'a rule with __proto__ is refused and nothing is polluted');
  refused = false;
  try { V.normalizeViewFilters(hostile); } catch { refused = true; }
  check(refused && {}.polluted === undefined, 'a view with __proto__ is refused and nothing is polluted');
  const ok = V.normalizeViewFilters({ os: 'Windows' });
  check(ok.os === 'Windows', 'an ordinary view still normalises', JSON.stringify(ok));
}

// ── #73: the public address reachability check ───────────────────────────
section('#73 the public address check: judged addresses, pinned connection, capped read');
{
  const { PublicUrlService } = load('platform/public-url.service.js');
  const T = PublicUrlService.probeTarget;
  const resolver = (map) => async (n) => { if (!(n in map)) throw new Error('ENOTFOUND'); return map[n]; };
  for (const [origin, addrs, why] of [
    ['http://169.254.169.254', null, 'the cloud metadata address'],
    ['https://meta.example.com', ['169.254.169.254'], 'a name resolving to the metadata address'],
    ['https://ll.example.com', ['fe80::1'], 'IPv6 link-local'],
    ['https://zero.example.com', ['0.0.0.0'], 'the unspecified address'],
    ['https://mix.example.com', ['203.0.113.9', '93.184.216.34'], 'a name with any refused address among its answers'],
  ]) {
    const r = await T(origin, resolver({ [new URL(origin).hostname]: addrs ?? [] }));
    check(r.ok === false, `refused, never contacted: ${why}`, JSON.stringify(r));
  }
  const nx = await T('https://nowhere.example.com', resolver({}));
  check(nx.ok === false && /did not resolve/.test(nx.detail), 'a name that does not resolve is refused', JSON.stringify(nx));
  for (const [origin, addrs, why] of [
    ['https://lan.example.com', ['192.168.1.20'], 'a private LAN address'],
    ['https://self.example.com', ['127.0.1.1'], 'this host by loopback'],
    ['https://remote.example.com', ['93.184.216.34'], 'a public address'],
  ]) {
    const r = await T(origin, resolver({ [new URL(origin).hostname]: addrs }));
    check(r.ok === true && r.address === addrs[0], `allowed: ${why}`, JSON.stringify(r));
  }

  const svc = new PublicUrlService(null, null);
  const listen = (handler) => new Promise((res) => { const s = http.createServer(handler); s.listen(0, '127.0.0.1', () => res(s)); });
  const same = await listen((req, res) => {
    const nonce = req.url.split('/').pop();
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ success: true, data: { ok: svc.answerProbe(nonce) } }));
  });
  let r = await svc.check(`http://127.0.0.1:${same.address().port}`);
  check(r.sameServer === true, 'a server that answers the nonce is this server', JSON.stringify(r));
  same.close();

  let hostSeen = null;
  const flood = await listen((req, res) => {
    hostSeen = req.headers.host;
    res.writeHead(200, { 'content-type': 'application/json' });
    const chunk = Buffer.alloc(64 * 1024, 'x');
    const pump = () => { while (res.write(chunk)) { /* fill */ } };
    res.on('drain', pump); pump();
  });
  const t0 = Date.now();
  r = await svc.check(`http://127.0.0.1:${flood.address().port}`);
  check(r.reachable === true && r.sameServer === false && Date.now() - t0 < 5000, 'an endless body is cut after 2,000 bytes and the check returns', JSON.stringify(r));
  check(hostSeen === `127.0.0.1:${flood.address().port}`, 'the Host header is the address typed', String(hostSeen));
  flood.closeAllConnections?.(); flood.close();

  const redirect = await listen((_req, res) => { res.writeHead(302, { location: 'https://elsewhere.example.com/' }); res.end(); });
  r = await svc.check(`http://127.0.0.1:${redirect.address().port}`);
  check(r.sameServer === false && /redirects \(HTTP 302\) to https:\/\/elsewhere\.example\.com/.test(r.detail), 'a redirect is reported with its target, not followed', JSON.stringify(r));
  redirect.close();

  r = await svc.check('http://127.0.0.1:9');
  check(r.reachable === false && /Could not reach it/.test(r.detail), 'nothing listening: unreachable, with the reason', JSON.stringify(r));
  r = await svc.check('http://169.254.169.254');
  check(r.reachable === false && /was not contacted/.test(r.detail), 'the metadata address through check(): refused before any connection', JSON.stringify(r));
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
