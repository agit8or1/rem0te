#!/usr/bin/env node
/**
 * 0.195: the patterns that were built with `new RegExp` from a variable, now
 * literals or plain string scanning (common/text-match.ts, installer-base.ts,
 * parsers.ts, pki.ts, host-runner.ts). Each is compared with the pattern it
 * replaced over intended and malformed input, so behaviour is unchanged.
 * No network, no database; reads dist (nest build first).
 *
 *   node apps/api/scripts/unit-text-match.mjs
 */
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const dist = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist');
const TM = require(join(dist, 'common', 'text-match.js'));
const IB = require(join(dist, 'public', 'installer-base.js'));
const P = require(join(dist, 'admin', 'host-security', 'parsers.js'));
const PKI = require(join(dist, 'mdm', 'setup', 'pki.js'));

let pass = 0, fail = 0;
const t = (name, fn) => { try { fn(); pass++; console.log(`  ✓ ${name}`); } catch (e) { fail++; console.log(`  ✗ ${name}\n      ${e.message}`); } };

// The patterns as they were built before 0.195, kept here only as the oracle.
const HOST = '[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?', PORT = '(?::[0-9]{1,5})?';
const OLD = {
  base: new RegExp(`^https://${HOST}${PORT}(?:/[A-Za-z0-9._~/-]*)?$`),
  dev: new RegExp(`^https?://${HOST}${PORT}(?:/[A-Za-z0-9._~/-]*)?$`),
  host: new RegExp(`^${HOST}${PORT}$`),
  glob: (base) => new RegExp(`^${base.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`),
  pem: (label) => new RegExp(`-----BEGIN ${label}-----([A-Za-z0-9+/=\\s]+)-----END ${label}-----`),
  plist: (k) => new RegExp(`<key>${k}</key>\\s*<string>([\\s\\S]*?)</string>`),
};

console.log('installer-base: the parser accepts exactly what the assembled patterns accepted');
const urls = ['https://rem0te.example.com', 'https://a.b:8443/portal', 'http://dev.local:3000', 'https://-bad.example', 'https://bad-.example', 'https://x.example/../etc', 'https://a b', 'javascript:alert(1)',
  'https://' + 'a'.repeat(253), 'https://' + 'a'.repeat(254), 'https://a.example:123456', 'https://a.example:', 'https://a.example:12a', 'https://a.example/p?q=1', 'https://a', 'https://a:1/', 'https://', 'https:///x', 'http://x', '', 'HTTPS://x', 'https://a..b', 'https://a.b/%2e'];
t('same verdicts on intended and malformed addresses, production and not', () => {
  for (const u of urls) {
    assert.equal(IB.isConfiguredBase(u, true), OLD.base.test(u), `production ${u}`);
    assert.equal(IB.isConfiguredBase(u, false), OLD.dev.test(u), `development ${u}`);
    const h = u.replace(/^https?:\/\//, '');
    assert.equal(IB.isHostPort(h), OLD.host.test(h), `host ${h}`);
  }
});
t('installerBase: production never takes http, and a bad Host header gives nothing', () => {
  assert.equal(IB.installerBase('http://x.example', { host: 'h.example' }, true), 'https://h.example');
  assert.equal(IB.installerBase('https://x.example/api', { host: 'h.example' }, true), 'https://x.example/api');
  assert.equal(IB.installerBase(null, { host: 'evil.example/path' }, true), null);
  assert.equal(IB.installerBase(null, { host: 'h.example:8443' }, false), 'https://h.example:8443');
});

console.log('starGlobMatch (sshd Include)');
t('* matches any run, none included; other characters are literal', () => {
  assert.ok(TM.starGlobMatch('*.conf', '50-cloud-init.conf'));
  assert.ok(TM.starGlobMatch('*.conf', '.conf'));
  assert.ok(!TM.starGlobMatch('*.conf', 'a.confx'));
  assert.ok(!TM.starGlobMatch('a.conf', 'aXconf'), '. is literal');
  assert.ok(TM.starGlobMatch('a*b*c', 'aXXbYYc'));
  assert.ok(!TM.starGlobMatch('a*b*c', 'aXXbYY'));
  assert.ok(TM.starGlobMatch('*', ''));
  assert.ok(!TM.starGlobMatch('', 'x'));
});
t('the same verdict as the escaped pattern it replaced', () => {
  const pats = ['*.conf', '*', 'a*', '*a*', 'x.y', '**', 'a*b*c', 'ab*', '*-*.conf', 'a.b'];
  const names = ['', 'a', 'ab', 'abc', 'a.conf', '50-a.conf', 'x.y', 'xzy', 'aXbYc', 'b', '-', '.conf', 'ab.conf'];
  for (const p of pats) for (const n of names) assert.equal(TM.starGlobMatch(p, n), OLD.glob(p).test(n), `${p} vs ${n}`);
});
t('no catastrophic backtracking on a hostile name', () => {
  const t0 = Date.now();
  assert.ok(!TM.starGlobMatch('*a*a*a*a*a*a*a*a*b', 'a'.repeat(5000)));
  assert.ok(Date.now() - t0 < 2000, `${Date.now() - t0} ms`);
});

console.log('pemBlockBody (MDM setup)');
const pemCases = [
  ['-----BEGIN CERTIFICATE REQUEST-----\nQUJD\nREVG\n-----END CERTIFICATE REQUEST-----\n', 'CERTIFICATE REQUEST'],
  ['junk -----BEGIN X-----not base64!-----END X----- -----BEGIN X-----QUJD-----END X-----', 'X'],
  ['-----BEGIN X-----QUJD', 'X'],
  ['-----BEGIN X----------END X-----', 'X'],
  ['', 'X'],
  ['-----BEGIN Y-----QUJD-----END Y-----', 'X'],
  ['-----BEGIN X-----QU JD\r\n-----END X----------BEGIN X-----Zm9v-----END X-----', 'X'],
];
t('the same body as the pattern it replaced, on good and malformed text', () => {
  for (const [text, label] of pemCases) assert.equal(PKI.pemBlockBody(text, label), text.match(OLD.pem(label))?.[1] ?? null, JSON.stringify(text));
});

console.log('plistStringAfterKey (Apple push certificate request)');
const plists = [
  '<dict><key>A</key>\n  <string>one</string><key>B</key><string>two</string></dict>',
  '<key>A</key><integer>1</integer><key>A</key><string>later</string>',
  '<key>A</key><string>unterminated',
  '<key>A</key><string></string>',
  '<key>B</key><string>x</string>',
  '',
  '<key>A</key>\t\r\n<string>multi\nline</string>',
];
t('the same value as the pattern it replaced, on good and malformed plists', () => {
  for (const x of plists) for (const k of ['A', 'B']) assert.equal(PKI.plistStringAfterKey(x, k), x.match(OLD.plist(k))?.[1], `${k} in ${JSON.stringify(x)}`);
});

console.log('parseAutoUpgrades (literal patterns per key)');
t('reads both keys, on and off, and malformed lines as off', () => {
  assert.deepEqual(P.parseAutoUpgrades('APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n'), { updateLists: true, unattended: true });
  assert.deepEqual(P.parseAutoUpgrades('  APT::Periodic::Update-Package-Lists "0";\nAPT::Periodic::Unattended-Upgrade "7" ;'), { updateLists: false, unattended: true });
  assert.deepEqual(P.parseAutoUpgrades('APT::Periodic::Update-Package-Lists 1;\nAPT::Periodic::Unattended-Upgrade "x";'), { updateLists: false, unattended: false });
  assert.deepEqual(P.parseAutoUpgrades('// APT::Periodic::Unattended-Upgrade "1";'), { updateLists: false, unattended: false });
  assert.equal(P.parseAutoUpgrades(null), null);
});

console.log(`\nunit-text-match: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
