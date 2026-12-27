#!/usr/bin/env node
// Tests for 0.270 (§273, mon.snmp-network): basic network monitoring, the
// pure half and the probes against loopback stand-ins only, run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-network-monitors.mjs
//
//   - net-guard.ts: a target host as typed (link-local, metadata, multicast
//     and reserved literals and the metadata names refused at save); every
//     resolved address judged (blocked always; loopback and private only
//     inside a Platform Admin's range; IPv4-mapped judged as IPv4); the
//     allowlist itself (private and loopback ranges only, normalised, capped);
//   - snmp.ts: BER against hand-assembled bytes, RFC 3414 A.3.2's SHA-1 key
//     localisation vector, a v3 message authenticated, tampered and encrypted
//     (AES-128-CFB, RFC 3826), a v2c answer with every value type parsed;
//   - probes.ts: ping's fixed argument vector and its output read; the HTTP
//     and SNMP judgements; TCP and HTTP probes against a loopback listener;
//   - network-monitor.ts: what a monitor may be (agents probe TCP only; SNMP
//     secrets for SNMP only and kept across a patch that sends none), the
//     threshold and recovery steps (unknown never counts), the agent's
//     tcp_port outcome. No database, no outside host.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { createServer } from 'node:net';
import { createServer as createHttpServer } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const G = dist('network-monitors', 'net-guard.js');
const S = dist('network-monitors', 'snmp.js');
const P = dist('network-monitors', 'probes.js');
const N = dist('network-monitors', 'network-monitor.js');
const C = dist('diagnostics-catalog', 'catalog.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const hex = (b) => Buffer.from(b).toString('hex');

// ── net-guard ────────────────────────────────────────────────────────────────
{
  const t = (h) => G.checkTargetHost(h);
  for (const h of ['169.254.169.254', 'fe80::1', '224.0.0.1', '255.255.255.255', '0.0.0.0', '192.0.2.10', '::', '2001:db8::1', '64:ff9b::a00:1', '2002:a9fe:a9fe::1', 'metadata.google.internal', 'METADATA', 'instance-data'])
    check(`target refused at save: ${h}`, !t(h).ok, j(t(h)));
  for (const h of ['http://example.com', 'example.com/x', 'a b', 'user@example.com', '', 'x'.repeat(254), 'fe80::1%eth0', '-bad.example.com'])
    check(`malformed target refused: ${h.slice(0, 20)}`, !t(h).ok);
  check('a public name is a target', t('Printer.Example.COM.').ok && t('Printer.Example.COM.').target.host === 'printer.example.com');
  check('a private literal is a target (judged again at probe time)', t('10.1.2.3').ok && t('10.1.2.3').target.literal === 'private');
  check('a loopback literal is a target', t('127.0.0.1').ok && t('[::1]').ok);

  const J = (a, allow = []) => G.judgeAddresses(a, allow);
  check('a public address passes', J(['93.184.216.34']).ok);
  check('a private address without the allowlist is refused (not_allowlisted)', J(['10.0.0.5']).code === 'not_allowlisted');
  check('a loopback address without the allowlist is refused', J(['127.0.0.1']).code === 'not_allowlisted' && J(['::1']).code === 'not_allowlisted');
  check('a private address inside an allowed range passes', J(['10.20.0.5'], ['10.20.0.0/16']).ok);
  check('a private address outside every allowed range is refused', J(['10.21.0.5'], ['10.20.0.0/16']).code === 'not_allowlisted');
  check('the metadata address is refused whatever the allowlist says', J(['169.254.169.254'], ['10.0.0.0/8', '127.0.0.0/8']).code === 'blocked');
  check('IPv4-mapped metadata is refused', J(['::ffff:169.254.169.254'], ['10.0.0.0/8']).code === 'blocked');
  check('IPv4-mapped private is judged as IPv4 (allowed by an IPv4 range)', J(['::ffff:10.0.0.9'], ['10.0.0.0/8']).ok);
  check('every address must pass: one private among public ones refuses the lot', J(['93.184.216.34', '192.168.1.1']).code === 'not_allowlisted');
  check('every address must pass: one link-local refuses the lot even when allowed', J(['10.0.0.1', 'fe80::1'], ['10.0.0.0/8']).code === 'blocked');
  check('no address is unresolved', J([]).code === 'unresolved');
  check('the address connected to is the first, as judged', J(['93.184.216.34', '93.184.216.35']).address === '93.184.216.34');
  check('an IPv6 unique-local address inside an allowed fd00::/8 passes', J(['fd12::5'], ['fd00::/8']).ok);
  check('a garbage allowlist entry allows nothing', J(['10.0.0.1'], ['nonsense']).code === 'not_allowlisted');

  const A = (x) => G.checkAllowlist(x);
  check('the allowlist takes private and loopback ranges', A(['10.0.0.0/8', '172.16.0.0/12', '192.168.10.0/24', '100.64.0.0/10', '127.0.0.0/8', 'fd00::/8', '::1/128']).ok);
  check('a public range is refused', !A(['8.8.8.0/24']).ok);
  check('link-local (metadata) is refused', !A(['169.254.0.0/16']).ok && !A(['169.254.169.254/32']).ok && !A(['fe80::/10']).ok);
  check('everything is refused', !A(['0.0.0.0/0']).ok && !A(['::/0']).ok);
  check('a range wider than its private block is refused', !A(['172.16.0.0/11']).ok && !A(['10.0.0.0/7']).ok && !A(['100.64.0.0/9']).ok);
  check('a range is normalised to its network and de-duplicated', j(A(['10.1.2.3/8', '10.0.0.0/8']).cidrs) === j(['10.0.0.0/8']), j(A(['10.1.2.3/8'])));
  check('a bare address is a /32', j(A(['192.168.1.7']).cidrs) === j(['192.168.1.7/32']));
  check(`at most ${G.ALLOW_MAX} ranges`, !A(Array.from({ length: G.ALLOW_MAX + 1 }, (_, i) => `10.${i}.0.0/16`)).ok && A(Array.from({ length: G.ALLOW_MAX }, (_, i) => `10.${i}.0.0/16`)).ok);
  check('not a list, refused', !A('10.0.0.0/8').ok);
  const c = G.parseCidr('10.20.0.0/16');
  check('cidrContains: inside, outside, other family', G.cidrContains(c, '10.20.255.255') && !G.cidrContains(c, '10.21.0.0') && !G.cidrContains(c, 'fd00::1'));
  check('parseCidr refuses a bad prefix', G.parseCidr('10.0.0.0/33') === null && G.parseCidr('10.0.0.0/x') === null && G.parseCidr('10.0.0.0/8/1') === null);
}

// ── SNMP codec ───────────────────────────────────────────────────────────────
{
  check('INTEGER 0', hex(S.int(0)) === '020100');
  check('INTEGER 127', hex(S.int(127)) === '02017f');
  check('INTEGER 128 needs a leading zero', hex(S.int(128)) === '02020080');
  check('INTEGER 256', hex(S.int(256)) === '02020100');
  check('INTEGER -1', hex(S.int(-1)) === '0201ff');
  check('INTEGER -129', hex(S.int(-129)) === '0202ff7f');
  check('INTEGER 0x7fffffff', hex(S.int(0x7fffffff)) === '02047fffffff');
  check('OID sysDescr.0', hex(S.oid('1.3.6.1.2.1.1.1.0')) === '06082b06010201010100');
  check('OID with a multi-byte arc (311)', hex(S.oid('1.3.6.1.4.1.311')) === '06072b0601040182 37'.replace(' ', ''));
  check('an OID is refused when malformed', (() => { try { S.oid('1.3.6.x'); return false; } catch { return true; } })() && (() => { try { S.oid('1.40.1'); return false; } catch { return true; } })());
  // SEQUENCE { 1, "public", GetRequest { id 1, 0, 0, { { sysDescr.0, NULL } } } }, assembled by hand.
  const want = '3026020101' + '0406' + Buffer.from('public').toString('hex') + 'a019' + '020101' + '020100' + '020100' + '300e' + '300c' + '06082b06010201010100' + '0500';
  check('a v2c GET is exactly the hand-assembled packet', hex(S.v2cGet('public', 1, ['1.3.6.1.2.1.1.1.0'])) === want, hex(S.v2cGet('public', 1, ['1.3.6.1.2.1.1.1.0'])));
  // A response: sysUpTime (TimeTicks), ifInOctets (Counter32), a Gauge32, a string, a Counter64, an IpAddress, noSuchObject.
  const vb = (o, v) => S.seq(S.oid(o), v);
  const resp = S.seq(S.int(1), S.octets('public'), S.tlv(0xa2, Buffer.concat([S.int(77), S.int(0), S.int(0), S.seq(
    vb('1.3.6.1.2.1.1.3.0', S.tlv(0x43, Buffer.from([0x01, 0x02, 0x03]))),
    vb('1.3.6.1.2.1.2.2.1.10.1', S.tlv(0x41, Buffer.from([0x00, 0xff, 0xff, 0xff, 0xff]))),
    vb('1.3.6.1.2.1.2.2.1.5.1', S.tlv(0x42, Buffer.from([0x3b, 0x9a, 0xca, 0x00]))),
    vb('1.3.6.1.2.1.1.5.0', S.octets('core-sw1')),
    vb('1.3.6.1.2.1.31.1.1.1.6.1', S.tlv(0x46, Buffer.from([0x01, 0, 0, 0, 0, 0, 0, 0, 0]))),
    vb('1.3.6.1.2.1.4.20.1.1.1', S.tlv(0x40, Buffer.from([10, 0, 0, 1]))),
    vb('1.3.6.1.2.1.99.0', Buffer.from([0x80, 0x00])),
  )]))) ;
  const r = S.parseV2c(resp);
  check('a v2c response: request id and community', r.requestId === 77 && r.community === 'public' && r.errorStatus === 0);
  const v = Object.fromEntries(r.varbinds.map((x) => [x.oid, x.value]));
  check('TimeTicks', v['1.3.6.1.2.1.1.3.0'].type === 'timeticks' && v['1.3.6.1.2.1.1.3.0'].value === 0x010203);
  check('Counter32 with a leading zero byte', v['1.3.6.1.2.1.2.2.1.10.1'].type === 'counter' && v['1.3.6.1.2.1.2.2.1.10.1'].value === 0xffffffff);
  check('Gauge32', v['1.3.6.1.2.1.2.2.1.5.1'].value === 1_000_000_000);
  check('OCTET STRING as text', v['1.3.6.1.2.1.1.5.0'].type === 'string' && v['1.3.6.1.2.1.1.5.0'].value === 'core-sw1');
  check('Counter64 beyond 2^53 as a decimal string', v['1.3.6.1.2.1.31.1.1.1.6.1'].type === 'counter64' && v['1.3.6.1.2.1.31.1.1.1.6.1'].value === (2n ** 64n).toString());
  check('IpAddress', v['1.3.6.1.2.1.4.20.1.1.1'].value === '10.0.0.1');
  check('noSuchObject is missing', v['1.3.6.1.2.1.99.0'].type === 'missing');
  check('a truncated packet is refused, not read past', (() => { try { S.parseV2c(resp.subarray(0, resp.length - 3)); return false; } catch (e) { return e.code === 'malformed'; } })());
  check('a length overrun is refused', (() => { const b = Buffer.from(resp); b[1] = 0x7f; try { S.parseV2c(b); return false; } catch (e) { return e.code === 'malformed'; } })());

  // RFC 3414 A.3.2: password "maplesyrup", engine id 000000000000000000000002, SHA-1.
  const ku = S.passwordToKey('maplesyrup', 'sha1');
  check('RFC 3414 A.3.2: Ku (SHA-1)', hex(ku) === '9fb5cc0381497b3793528939ff788d5d79145211', hex(ku));
  const kul = S.localizeKey(ku, Buffer.from('000000000000000000000002', 'hex'), 'sha1');
  check('RFC 3414 A.3.2: Kul (SHA-1)', hex(kul) === '6695febc9288e36282235fc7151f128497b38f3f', hex(kul));
  check('SHA-256 keys are 32 bytes and differ from SHA-1', S.passwordToKey('maplesyrup', 'sha256').length === 32);
  check('an empty passphrase is refused', (() => { try { S.passwordToKey('', 'sha1'); return false; } catch { return true; } })());

  // v3: an authenticated, encrypted GET, read back as an agent would read it.
  const sec = { user: 'monitor', auth: 'sha256', authKey: 'auth-passphrase-1', priv: 'aes128', privKey: 'priv-passphrase-1' };
  const engine = { id: Buffer.from('80001f8880aabbccdd', 'hex'), boots: 3, time: 12345 };
  const keys = S.keysFor(sec, engine.id);
  const salt = Buffer.from('0102030405060708', 'hex');
  const msg = S.v3Get(sec, keys, engine, 4242, 99, ['1.3.6.1.2.1.1.3.0'], salt);
  const p = S.parseV3(msg);
  check('v3: header fields', p.msgId === 4242 && p.user === 'monitor' && p.engine.boots === 3 && p.engine.time === 12345 && p.engine.id.equals(engine.id) && (p.flags & 0x07) === 0x07, j({ flags: p.flags }));
  check('v3: HMAC-SHA-256-192 digest is 24 bytes and verifies', p.authParams.length === 24 && S.verifyV3(msg, p, 'sha256', keys.auth));
  const tampered = Buffer.from(msg); tampered[tampered.length - 1] ^= 1;
  check('v3: one flipped bit fails verification', !S.verifyV3(tampered, S.parseV3(tampered), 'sha256', keys.auth));
  check('v3: the wrong key fails verification', !S.verifyV3(msg, p, 'sha256', S.keysFor({ ...sec, authKey: 'another-passphrase' }, engine.id).auth));
  check('v3: the scoped PDU is encrypted (the OID is not in clear)', p.encrypted && !msg.includes(S.oid('1.3.6.1.2.1.1.3.0')) && hex(p.privParams) === hex(salt));
  const plain = S.aesDecrypt(keys.priv, engine.boots, engine.time, salt, p.data);
  const pdu = S.read(plain, S.children(plain, S.read(plain, 0))[2].start);
  check('v3: AES-128-CFB decrypts to the GET', pdu.tag === 0xa0 && plain.includes(S.oid('1.3.6.1.2.1.1.3.0')));
  check('v3: the IV includes boots and time (another time does not decrypt)', !S.aesDecrypt(keys.priv, engine.boots, engine.time + 1, salt, p.data).equals(plain));
  check('v3: the community or passphrases never appear in the packet', !msg.includes(Buffer.from('auth-passphrase-1')) && !msg.includes(Buffer.from('priv-passphrase-1')));
  const sha1 = S.v3Get({ ...sec, auth: 'sha1', priv: null, privKey: null }, S.keysFor({ ...sec, auth: 'sha1', priv: null, privKey: null }, engine.id), engine, 1, 2, ['1.3.6.1.2.1.1.3.0'], salt);
  const p1 = S.parseV3(sha1);
  check('v3 authNoPriv SHA-1: 12-byte digest, plain scoped PDU, flags auth|reportable', p1.authParams.length === 12 && !p1.encrypted && (p1.flags & 0x07) === 0x05);
  const disc = S.parseV3(S.v3Discovery(7, 8));
  check('v3 discovery: no user, no engine, reportable only', disc.user === '' && disc.engine.id.length === 0 && disc.flags === 0x04);
  check('USM reports are named', S.USM_REPORTS['1.3.6.1.6.3.15.1.1.4.0'] === 'unknown_engine_id' && S.USM_REPORTS['1.3.6.1.6.3.15.1.1.5.0'] === 'wrong_digest');
}

// ── probes (pure parts) ──────────────────────────────────────────────────────
{
  check('ping: a fixed argument vector with the address last, after --', j(P.pingArgs('10.0.0.1', 3000)) === j(['-n', '-c', '1', '-W', '3', '-4', '--', '10.0.0.1']));
  check('ping: IPv6 and a clamped timeout', j(P.pingArgs('fd00::1', 60_000)) === j(['-n', '-c', '1', '-W', '10', '-6', '--', 'fd00::1']) && P.pingArgs('10.0.0.1', 10)[4] === '1');
  check('ping: only an IP literal is ever passed', (() => { try { P.pingArgs('example.com', 1000); return false; } catch { return true; } })() && (() => { try { P.pingArgs('-f', 1000); return false; } catch { return true; } })());
  check('ping: path is fixed', P.PING_PATH === '/usr/bin/ping');
  const out = '64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=0.42 ms';
  check('ping: a reply is up with its round trip', j(P.readPing(0, out, '')) === j({ status: 'up', reason: 'ok', rttMs: 0 }));
  check('ping: exit 1 is no reply (down)', P.readPing(1, '1 packets transmitted, 0 received', '').status === 'down');
  check('ping: no permission is unknown (icmp_unavailable), never down', j(P.readPing(2, '', 'ping: socktype: SOCK_RAW\nping: socket: Operation not permitted')) === j({ status: 'unknown', reason: 'icmp_unavailable', rttMs: null }));
  check('ping: any other failure is unknown', P.readPing(2, '', 'ping: weird').status === 'unknown');

  const H = { scheme: 'https', host: 'x.example.com', port: 443, path: '/', statusMin: 200, statusMax: 399, keyword: null, keywordMode: 'present', certDays: null };
  const now = new Date('2026-12-22T00:00:00Z');
  check('http: 200 is up', P.judgeHttp(H, 200, null, null, now).status === 'up');
  check('http: 500 is down (status_mismatch)', P.judgeHttp(H, 500, null, null, now).reason === 'status_mismatch');
  check('http: a 301 is its status, inside 200–399 by default', P.judgeHttp(H, 301, null, null, now).status === 'up' && P.judgeHttp({ ...H, statusMax: 299 }, 301, null, null, now).status === 'down');
  check('http: keyword present/missing', P.judgeHttp({ ...H, keyword: 'OK' }, 200, 'all OK', null, now).status === 'up' && P.judgeHttp({ ...H, keyword: 'OK' }, 200, 'nope', null, now).reason === 'keyword_missing');
  check('http: keyword absent mode', P.judgeHttp({ ...H, keyword: 'ERROR', keywordMode: 'absent' }, 200, 'ERROR 42', null, now).reason === 'keyword_present');
  check('http: certificate expiring inside the window is down', P.judgeHttp({ ...H, certDays: 14 }, 200, null, new Date('2027-01-01T00:00:00Z'), now).reason === 'cert_expiring');
  check('http: certificate outside the window is up, days reported', (() => { const r = P.judgeHttp({ ...H, certDays: 14 }, 200, null, new Date('2027-03-01T00:00:00Z'), now); return r.status === 'up' && r.detail.certDaysLeft === 69; })());
  check('http: an unread certificate is unknown, never up', P.judgeHttp({ ...H, certDays: 14 }, 200, null, null, now).status === 'unknown');

  const sv = (type, value) => ({ type, value });
  const J = P.judgeSnmpValue;
  check('snmp: present', J({ op: 'present' }, sv('string', 'x')).ok && !J({ op: 'present' }, sv('missing', null)).ok && !J({ op: 'present' }, undefined).ok);
  check('snmp: numeric comparisons', J({ op: 'lt', value: 90 }, sv('gauge', 42)).ok && !J({ op: 'lt', value: 90 }, sv('gauge', 95)).ok && J({ op: 'ge', value: 1 }, sv('integer', 1)).ok);
  check('snmp: eq on a number (ifOperStatus up = 1)', J({ op: 'eq', value: 1 }, sv('integer', 1)).ok && !J({ op: 'eq', value: 1 }, sv('integer', 2)).ok);
  check('snmp: Counter64 as a string compares as a number', J({ op: 'gt', value: 5 }, sv('counter64', '18446744073709551616')).ok);
  check('snmp: a string is never a number', J({ op: 'lt', value: 5 }, sv('string', 'abc')).reason === 'not_numeric');
  check('snmp: contains', J({ op: 'contains', value: 'sw' }, sv('string', 'core-sw1')).ok);
}

// ── network-monitor.ts ───────────────────────────────────────────────────────
{
  const base = { kind: 'TCP', probe: 'SERVER', host: 'db.example.com', port: 5432, intervalSeconds: 300, timeoutMs: 5000 };
  check('a server TCP monitor', N.shapeMonitor(base).ok);
  check('TCP needs a port; ping has none', !N.shapeMonitor({ ...base, port: null }).ok && !N.shapeMonitor({ ...base, kind: 'PING' }).ok && N.shapeMonitor({ ...base, kind: 'PING', port: null }).ok);
  check('an agent probes TCP only', !N.shapeMonitor({ ...base, kind: 'PING', port: null, probe: 'AGENT', agentEndpointId: 'ep_00000001' }).ok && !N.shapeMonitor({ ...base, kind: 'HTTP', port: null, probe: 'AGENT', agentEndpointId: 'ep_00000001' }).ok);
  check('an agent monitor names its computer and waits at least five minutes', !N.shapeMonitor({ ...base, probe: 'AGENT' }).ok && !N.shapeMonitor({ ...base, probe: 'AGENT', agentEndpointId: 'ep_00000001', intervalSeconds: 60 }).ok && N.shapeMonitor({ ...base, probe: 'AGENT', agentEndpointId: 'ep_00000001' }).ok);
  check('an agent takes the catalog host rule (no IPv6 literal)', !N.shapeMonitor({ ...base, host: 'fd00::1', probe: 'AGENT', agentEndpointId: 'ep_00000001' }).ok);
  check('a server monitor has no agent', !N.shapeMonitor({ ...base, agentEndpointId: 'ep_00000001' }).ok);
  check('a metadata target is refused for an agent too', !N.shapeMonitor({ ...base, host: '169.254.169.254', probe: 'AGENT', agentEndpointId: 'ep_00000001' }).ok);
  const http = N.shapeMonitor({ ...base, kind: 'HTTP', port: null, http: { scheme: 'https', certDays: 14 } });
  check('HTTPS defaults: port 443, path /, 200–399', http.ok && http.shape.port === 443 && http.shape.params.path === '/' && http.shape.params.statusMin === 200 && http.shape.params.statusMax === 399);
  check('http: cert expiry needs https; a bad path is refused', !N.shapeMonitor({ ...base, kind: 'HTTP', port: null, http: { scheme: 'http', certDays: 14 } }).ok && !N.shapeMonitor({ ...base, kind: 'HTTP', port: null, http: { path: 'no-slash' } }).ok && !N.shapeMonitor({ ...base, kind: 'HTTP', port: null, http: { path: '/a b' } }).ok);
  check('http settings on a TCP monitor are refused', !N.shapeMonitor({ ...base, http: {} }).ok);
  const snmp2 = { ...base, kind: 'SNMP', port: null, snmp: { version: '2c', checks: [{ oid: '1.3.6.1.2.1.1.3.0', label: 'uptime' }] } };
  check('SNMP v2c needs a community', !N.shapeMonitor(snmp2).ok && N.shapeMonitor({ ...snmp2, secrets: { community: 'pub1ic' } }).ok);
  check('SNMP defaults to port 161 and keeps the secret out of params', (() => { const r = N.shapeMonitor({ ...snmp2, secrets: { community: 'pub1ic' } }); return r.shape.port === 161 && !JSON.stringify(r.shape.params).includes('pub1ic') && r.shape.secrets.community === 'pub1ic'; })());
  check('secrets on a non-SNMP monitor are refused', !N.shapeMonitor({ ...base, secrets: { community: 'x' } }).ok);
  const snmp3 = { ...base, kind: 'SNMP', port: null, snmp: { version: '3', user: 'mon', auth: 'sha256', priv: 'aes128', checks: [{ oid: '1.3.6.1.2.1.2.2.1.8.1', label: 'port 1', op: 'eq', value: 1 }] } };
  check('SNMP v3 authPriv needs both passphrases', !N.shapeMonitor({ ...snmp3, secrets: { authKey: 'auth-pass-1' } }).ok && N.shapeMonitor({ ...snmp3, secrets: { authKey: 'auth-pass-1', privKey: 'priv-pass-1' } }).ok);
  check('SNMP v3 authNoPriv needs only the auth passphrase, and drops a priv one', (() => { const r = N.shapeMonitor({ ...snmp3, snmp: { ...snmp3.snmp, priv: 'none' }, secrets: { authKey: 'auth-pass-1', privKey: 'priv-pass-1' } }); return r.ok && !('privKey' in r.shape.secrets); })());
  check('SNMP v3 settings on v2c, and v2c community on v3, are refused', !N.shapeMonitor({ ...snmp2, snmp: { ...snmp2.snmp, user: 'x' }, secrets: { community: 'c' } }).ok && !N.shapeMonitor({ ...snmp3, secrets: { community: 'c', authKey: 'auth-pass-1', privKey: 'priv-pass-1' } }).ok);
  check('a patch that sends no secrets keeps the stored ones', N.shapeMonitor(snmp2, { community: 'kept' }).ok && N.shapeMonitor(snmp2, { community: 'kept' }).shape.secrets.community === 'kept');
  check('switching v2c → v3 without new passphrases is refused (the community is not a passphrase)', !N.shapeMonitor(snmp3, { community: 'kept' }).ok);
  check('at most 8 OIDs; a threshold compare needs a number', !N.shapeMonitor({ ...snmp2, secrets: { community: 'c' }, snmp: { version: '2c', checks: Array.from({ length: 9 }, (_, i) => ({ oid: `1.3.6.1.2.1.1.${i + 1}.0`, label: `o${i}` })) } }).ok
    && !N.shapeMonitor({ ...snmp2, secrets: { community: 'c' }, snmp: { version: '2c', checks: [{ oid: '1.3.6.1.2.1.1.3.0', label: 'u', op: 'lt', value: 'x' }] } }).ok);
  check('a v3 passphrase under 8 characters is refused', !N.CreateInput.safeParse({ businessId: 'cust_000001', name: 'n', kind: 'SNMP', host: 'h.example.com', secrets: { authKey: 'short' } }).success);

  const s = (prev, status, n = 3, open = false) => N.step(prev, status, n, open);
  const z = { consecutiveFailures: 0, consecutiveOk: 0 };
  check('a failure below the threshold raises nothing', s(z, 'down').action === 'none' && s(z, 'down').counts.consecutiveFailures === 1);
  check('the threshold-th failure raises', s({ consecutiveFailures: 2, consecutiveOk: 0 }, 'down').action === 'raise');
  check('unknown changes nothing at all', j(s({ consecutiveFailures: 2, consecutiveOk: 0 }, 'unknown')) === j({ counts: { consecutiveFailures: 2, consecutiveOk: 0 }, action: 'none' }));
  check('one good check does not clear an open alert; two do', s(z, 'up', 3, true).action === 'none' && s({ consecutiveFailures: 0, consecutiveOk: 1 }, 'up', 3, true).action === 'clear');
  check('a good check resets the failure count', s({ consecutiveFailures: 2, consecutiveOk: 0 }, 'up').counts.consecutiveFailures === 0);

  check('agent tcp_port outcomes', N.fromAgentTcp({ outcome: 'open', latencyMs: 4 }).status === 'up' && N.fromAgentTcp({ outcome: 'refused' }).status === 'down' && N.fromAgentTcp({ outcome: 'timeout' }).status === 'down'
    && N.fromAgentTcp({ outcome: 'not_resolved' }).reason === 'unresolved' && N.fromAgentTcp({ outcome: 'error' }).status === 'unknown' && N.fromAgentTcp(null).status === 'unknown');
  check('agent timeouts are the catalog\'s closed list', N.agentTimeoutSeconds(5000, C.TCP_TIMEOUTS) === 5 && N.agentTimeoutSeconds(4000, C.TCP_TIMEOUTS) === 5 && N.agentTimeoutSeconds(500, C.TCP_TIMEOUTS) === 1 && N.agentTimeoutSeconds(10_000, C.TCP_TIMEOUTS) === 10);
  check('alert keys: one per monitor; the rule key passes the maintenance-window rule', N.dedupKeyOf('abc') === 'net:abc' && /^[a-z0-9][a-z0-9._-]{0,63}$/.test(N.ruleKeyOf('cmABCdef0123456789abcdefg')));
  check('an alert title names the monitor, target and reason, and is capped', N.alertTitle({ name: 'Core switch', kind: 'SNMP', host: '10.0.0.2', port: 161 }, { reason: 'threshold' }) === 'Core switch (SNMP 10.0.0.2:161): an SNMP value is outside its threshold'
    && N.alertTitle({ name: 'x'.repeat(400), kind: 'PING', host: 'h', port: null }, { reason: 'no_reply' }).length === 300);
}

// ── probes against loopback stand-ins ────────────────────────────────────────
{
  const listen = (srv) => new Promise((r) => srv.listen(0, '127.0.0.1', () => r(srv.address().port)));
  const tcp = createServer((s) => s.end());
  const tport = await listen(tcp);
  const up = await P.tcpProbe('127.0.0.1', tport, 2000);
  check('tcp: an open loopback port is up, with a latency', up.status === 'up' && typeof up.latencyMs === 'number', j(up));
  await new Promise((r) => tcp.close(r));
  const refused = await P.tcpProbe('127.0.0.1', tport, 2000);
  check('tcp: a closed loopback port is refused (down)', refused.status === 'down' && refused.reason === 'refused', j(refused));

  let seen = null;
  const web = createHttpServer((req, res) => {
    seen = { host: req.headers.host, url: req.url, method: req.method };
    if (req.url === '/health') { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('status: OK'); }
    else if (req.url === '/moved') { res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data/' }); res.end(); }
    else { res.writeHead(503); res.end('down'); }
  });
  const wport = await listen(web);
  const H = { scheme: 'http', host: 'app.example.com', port: wport, path: '/health', statusMin: 200, statusMax: 299, keyword: 'OK', keywordMode: 'present', certDays: null };
  const h1 = await P.httpProbe('127.0.0.1', H, 3000);
  check('http: the judged address is connected to, with the typed name as Host', h1.status === 'up' && seen?.host === `app.example.com:${wport}` && seen?.method === 'GET', j({ h1, seen }));
  const h2 = await P.httpProbe('127.0.0.1', { ...H, path: '/moved', keyword: null }, 3000);
  check('http: a redirect is its status and is never followed', h2.status === 'down' && h2.reason === 'status_mismatch' && h2.detail.httpStatus === 302 && seen?.url === '/moved', j(h2));
  const h3 = await P.httpProbe('127.0.0.1', { ...H, path: '/x' }, 3000);
  check('http: 503 is down', h3.status === 'down' && h3.detail.httpStatus === 503);
  check('http: the result carries no body or header', !JSON.stringify([h1, h2, h3]).includes('status: OK') && !JSON.stringify(h2).includes('169.254'));
  await new Promise((r) => web.close(r));

  // 0.302 (mon.network-https-e2e): a server that offers only TLS 1.1 is a TLS failure (EPROTO), not a generic error.
  {
    const d = mkdtempSync(join(tmpdir(), 'nm-tls11-'));
    try {
      execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', join(d, 'k.pem'), '-out', join(d, 'c.pem'), '-days', '2', '-subj', '/CN=app.example.com', '-addext', 'subjectAltName=DNS:app.example.com'], { stdio: 'ignore' });
      const old = createHttpsServer({ key: readFileSync(join(d, 'k.pem')), cert: readFileSync(join(d, 'c.pem')), minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT:@SECLEVEL=0' }, (_q, s2) => s2.end('x'));
      old.on('tlsClientError', () => {});
      const oport = await listen(old);
      const t = await P.httpProbe('127.0.0.1', { ...H, scheme: 'https', port: oport, keyword: null }, 3000);
      check('https: a TLS 1.1-only server is down (tls_failed)', t.status === 'down' && t.reason === 'tls_failed', j(t));
      await new Promise((r) => old.close(r));
    } finally { rmSync(d, { recursive: true, force: true }); }
  }

  // snmpGet against a closed UDP port on loopback: a timeout, never a hang.
  const t0 = Date.now();
  const r = await P.snmpProbe('127.0.0.1', 9, { version: '2c', community: 'c' }, [{ oid: '1.3.6.1.2.1.1.3.0', label: 'u', op: 'present', value: null }], 800);
  check('snmp: no answer is down within the timeout', r.status === 'down' && Date.now() - t0 < 3000, j(r));
}

console.log(`unit-network-monitors: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
