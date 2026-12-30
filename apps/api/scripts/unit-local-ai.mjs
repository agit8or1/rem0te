#!/usr/bin/env node
/**
 * Unit tests for local AI, the Ollama provider and per-customer AI policy
 * (0.263, §266). No database; the only network is a loopback stand-in this
 * script starts itself (never a real Ollama).
 *
 *   - what may be listed (common/safe-listed.ts checkListing): loopback and
 *     private addresses only; cloud metadata (169.254.169.254, fd00:ec2::254,
 *     100.100.100.200 and their IPv4-mapped spellings), link-local, 0.0.0.0,
 *     ::, multicast and public addresses refused; a name must list the
 *     addresses it may resolve to; metadata names refused;
 *   - matchListed: exact scheme, host and port, nothing looser;
 *   - checkListedResolved (DNS rebinding): every resolved address must be one
 *     the entry lists, and still loopback or private;
 *   - safeListedPost against a loopback stand-in: the pinned address is what
 *     is connected to, a URL off the entry is refused, a name resolving off
 *     its list is refused, redirects are refused, the size cap holds;
 *   - the Ollama request shape (/api/chat, stream false, num_predict, no key
 *     header without a key) and its answer parser;
 *   - customerAiPolicy: a customer's own setting wins, else the MSP default,
 *     else on (the 0.262 behaviour).
 *
 *   cd apps/api && npx nest build && node scripts/unit-local-ai.mjs
 *
 * The behavioural suite against a running API is scripts/e2e-local-ai.mjs.
 */
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import http from 'node:http';
import assert from 'node:assert/strict';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const L = require(path.join(dist, 'common', 'safe-listed.js'));
const PV = require(path.join(dist, 'ai', 'providers.js'));
const CP = require(path.join(dist, 'ai', 'customer-policy.js'));

let n = 0;
const t = async (name, fn) => { await fn(); n++; console.log(`  ✓ ${name}`); };

console.log('what may be listed');
await t('loopback and private IP literals list themselves', () => {
  for (const [url, addr] of [['http://127.0.0.1:11434', '127.0.0.1'], ['http://10.0.0.5:11434/', '10.0.0.5'], ['https://192.168.1.20:8443', '192.168.1.20'], ['http://[::1]:11434', '::1'], ['http://[fd12:3456::7]:8000', 'fd12:3456::7'], ['http://172.16.4.4:80', '172.16.4.4']]) {
    const r = L.checkListing({ url, label: 'gpu box' });
    assert.ok(r.ok, `${url}: ${r.reason}`);
    assert.deepEqual(r.entry.addresses, [addr]);
  }
});
await t('the default port is filled in; scheme, host and port are kept exactly', () => {
  const r = L.checkListing({ url: 'http://10.1.1.1', label: 'x' });
  assert.equal(r.entry.port, 80); assert.equal(r.entry.scheme, 'http'); assert.equal(r.entry.host, '10.1.1.1');
  assert.equal(L.checkListing({ url: 'https://10.1.1.1', label: 'x' }).entry.port, 443);
});
await t('cloud metadata is refused in every spelling, listed or not', () => {
  for (const a of ['169.254.169.254', 'fd00:ec2::254', 'FD00:EC2:0:0:0:0:0:254', '100.100.100.200', '169.254.170.2', '::ffff:169.254.169.254', '::ffff:a9fe:a9fe', '::ffff:100.100.100.200', 'fd00:ec2::23']) {
    assert.equal(L.checkLocalAddress(a).ok, false, a);
  }
  for (const url of ['http://169.254.169.254:80', 'http://[fd00:ec2::254]:80', 'http://100.100.100.200:80', 'http://[::ffff:169.254.169.254]:80']) {
    const r = L.checkListing({ url, label: 'x' });
    assert.equal(r.ok, false, url);
  }
  assert.match(L.checkListing({ url: 'http://[fd00:ec2::254]:80', label: 'x' }).reason, /metadata/);
  assert.match(L.checkListing({ url: 'http://100.100.100.200:80', label: 'x' }).reason, /metadata/);
  assert.ok(L.isMetadataAddress('::ffff:169.254.169.254') && L.isMetadataAddress('fd00:ec2::254') && !L.isMetadataAddress('fd00:ec3::254'));
});
await t('a name that lists a metadata address is refused; metadata names are refused outright', () => {
  assert.equal(L.checkListing({ url: 'http://ollama.lan:11434', addresses: ['10.0.0.5', '169.254.169.254'], label: 'x' }).ok, false);
  assert.equal(L.checkListing({ url: 'http://ollama.lan:11434', addresses: ['fd00:ec2::254'], label: 'x' }).ok, false);
  for (const h of ['metadata.google.internal', 'metadata', 'instance-data', 'metadata.azure.com']) {
    const r = L.checkListing({ url: `http://${h}:80`, addresses: ['10.0.0.5'], label: 'x' });
    assert.equal(r.ok, false, h); assert.match(r.reason, /metadata/);
  }
});
await t('link-local, unspecified, multicast and reserved are refused', () => {
  for (const a of ['169.254.1.1', 'fe80::1', '0.0.0.0', '::', '224.0.0.1', 'ff02::1', '240.0.0.1', '255.255.255.255', '192.0.2.1', '2001:db8::1']) {
    const r = L.checkLocalAddress(a);
    assert.equal(r.ok, false, a);
  }
  assert.equal(L.checkListing({ url: 'http://0.0.0.0:11434', label: 'x' }).ok, false);
  assert.equal(L.checkListing({ url: 'http://[fe80::1]:11434', label: 'x' }).ok, false);
});
await t('a public address is refused (a model on the internet is reached by https on its name)', () => {
  for (const a of ['8.8.8.8', '1.1.1.1', '2606:4700::1111']) {
    const r = L.checkLocalAddress(a);
    assert.equal(r.ok, false, a); assert.match(r.reason, /public/);
  }
  assert.equal(L.checkListing({ url: 'http://ollama.lan:11434', addresses: ['10.0.0.5', '8.8.8.8'], label: 'x' }).ok, false);
});
await t('a name must list its addresses; an IP literal lists only itself', () => {
  assert.match(L.checkListing({ url: 'http://ollama.lan:11434', label: 'x' }).reason, /addresses/);
  const ok = L.checkListing({ url: 'http://Ollama.LAN:11434', addresses: ['10.0.0.5', '10.0.0.5', '::1'], label: 'x' });
  assert.ok(ok.ok); assert.equal(ok.entry.host, 'ollama.lan'); assert.deepEqual(ok.entry.addresses, ['10.0.0.5', '::1']);
  assert.equal(L.checkListing({ url: 'http://10.0.0.5:11434', addresses: ['10.0.0.6'], label: 'x' }).ok, false);
  assert.equal(L.checkListing({ url: 'http://ollama.lan:11434', addresses: Array.from({ length: 9 }, (_, i) => `10.0.0.${i + 1}`), label: 'x' }).ok, false);
});
await t('no credentials, path, query, fragment, other schemes or empty labels', () => {
  for (const url of ['http://u:p@10.0.0.5:11434', 'http://10.0.0.5:11434/v1', 'http://10.0.0.5:11434/?a=1', 'http://10.0.0.5:11434/#x', 'ftp://10.0.0.5', 'file:///etc/passwd', 'gopher://10.0.0.5:70', 'not a url', '']) {
    assert.equal(L.checkListing({ url, label: 'x' }).ok, false, url);
  }
  assert.equal(L.checkListing({ url: 'http://10.0.0.5:11434', label: '  ' }).ok, false);
  assert.equal(L.checkListing({ url: 'http://10.0.0.5:11434', label: 'x'.repeat(81) }).ok, false);
});

console.log('matching a base URL to a listed entry');
const E = [{ id: 'a', scheme: 'http', host: '10.0.0.5', port: 11434, addresses: ['10.0.0.5'] }, { id: 'b', scheme: 'http', host: 'ollama.lan', port: 11434, addresses: ['10.0.0.6'] }];
await t('exact scheme, host and port', () => {
  assert.equal(L.matchListed('http://10.0.0.5:11434', E)?.id, 'a');
  assert.equal(L.matchListed('http://10.0.0.5:11434/v1', E)?.id, 'a');
  assert.equal(L.matchListed('http://OLLAMA.lan:11434/', E)?.id, 'b');
});
await t('anything else is not listed', () => {
  for (const u of ['https://10.0.0.5:11434', 'http://10.0.0.5:11435', 'http://10.0.0.6:11434', 'http://10.0.0.5', 'http://ollama.lan.evil.com:11434', 'http://u:p@10.0.0.5:11434', 'http://10.0.0.5:11434/?q=1']) {
    assert.equal(L.matchListed(u, E), null, u);
  }
});

console.log('DNS rebinding: what a listed name resolves to');
await t('every resolved address must be listed', () => {
  assert.deepEqual(L.checkListedResolved(['10.0.0.6'], E[1]), { ok: true, address: '10.0.0.6' });
  assert.equal(L.checkListedResolved(['10.0.0.6', '10.0.0.7'], E[1]).ok, false);
  assert.equal(L.checkListedResolved(['10.0.0.7'], E[1]).ok, false);
  assert.equal(L.checkListedResolved([], E[1]).ok, false);
});
await t('a rebinding to metadata, link-local or a public address is refused even if someone listed it', () => {
  for (const bad of ['169.254.169.254', 'fd00:ec2::254', '::ffff:169.254.169.254', '0.0.0.0', '8.8.8.8']) {
    assert.equal(L.checkListedResolved([bad], { addresses: [bad] }).ok, false, bad);
  }
});
await t('spellings of the same address match', () => {
  assert.equal(L.checkListedResolved(['::1'], { addresses: ['0:0:0:0:0:0:0:1'] }).ok, true);
  assert.equal(L.checkListedResolved(['FD12:3456:0::7'], { addresses: ['fd12:3456::7'] }).ok, true);
});

console.log('safeListedPost against a loopback stand-in');
const hits = [];
const srv = http.createServer((req, res) => {
  let b = ''; req.on('data', (c) => { b += c; });
  req.on('end', () => {
    hits.push({ url: req.url, host: req.headers.host, local: req.socket.localAddress, body: b });
    if (req.url === '/redirect') { res.statusCode = 302; res.setHeader('location', 'http://169.254.169.254/'); return res.end(); }
    if (req.url === '/big') { res.setHeader('content-type', 'application/json'); return res.end('x'.repeat(4096)); }
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ model: 'llama3.2', message: { role: 'assistant', content: 'OK' }, prompt_eval_count: 12, eval_count: 3, done: true }));
  });
});
await new Promise((r) => srv.listen(0, '127.0.0.2', r));
const port = srv.address().port;
const entry = { scheme: 'http', host: '127.0.0.2', port, addresses: ['127.0.0.2'] };
const opts = { timeoutMs: 5000, maxBytes: 1024 };
await t('a listed literal is reached on its own address, with its Host header', async () => {
  const r = await L.safeListedPost(`http://127.0.0.2:${port}/api/chat`, { 'content-type': 'application/json' }, '{}', entry, opts);
  assert.equal(r.status, 200); assert.equal(hits.at(-1).local, '127.0.0.2'); assert.equal(hits.at(-1).host, `127.0.0.2:${port}`);
});
await t('a URL that is not the entry is refused before any connection', async () => {
  const before = hits.length;
  for (const u of [`http://127.0.0.1:${port}/api/chat`, `https://127.0.0.2:${port}/api/chat`, `http://127.0.0.2:${port + 1}/api/chat`]) {
    await assert.rejects(L.safeListedPost(u, {}, '{}', entry, opts), (e) => e.code === 'URL_REFUSED', u);
  }
  assert.equal(hits.length, before);
});
await t('a name that resolves off its list is refused (localhost listed as 127.0.0.2 resolves to 127.0.0.1 / ::1)', async () => {
  const before = hits.length;
  const named = { scheme: 'http', host: 'localhost', port, addresses: ['127.0.0.2'] };
  await assert.rejects(L.safeListedPost(`http://localhost:${port}/api/chat`, {}, '{}', named, opts), (e) => e.code === 'ADDRESS_REFUSED');
  assert.equal(hits.length, before);
});
await t('an entry that somehow lists metadata is still refused at send time', async () => {
  const bad = { scheme: 'http', host: '169.254.169.254', port: 80, addresses: ['169.254.169.254'] };
  await assert.rejects(L.safeListedPost('http://169.254.169.254:80/latest/meta-data', {}, '{}', bad, opts), (e) => e.code === 'ADDRESS_REFUSED');
});
await t('a redirect is refused, never followed; the response is capped', async () => {
  await assert.rejects(L.safeListedPost(`http://127.0.0.2:${port}/redirect`, {}, '{}', entry, opts), (e) => e.code === 'REDIRECT_REFUSED');
  await assert.rejects(L.safeListedPost(`http://127.0.0.2:${port}/big`, {}, '{}', entry, opts), (e) => e.code === 'RESPONSE_TOO_LARGE');
});
srv.close();

console.log('the Ollama provider');
const cfg = { provider: 'ollama', model: 'llama3.1:8b', baseUrl: 'http://10.0.0.5:11434', authStyle: 'bearer' };
await t('POST {base}/api/chat, stream false, num_predict bounds the answer, system and user messages', () => {
  const r = PV.buildRequest(cfg, '', 'SYS', 'USER', 64);
  assert.equal(r.url, 'http://10.0.0.5:11434/api/chat');
  const b = JSON.parse(r.body);
  assert.equal(b.stream, false); assert.equal(b.options.num_predict, 64); assert.equal(b.model, 'llama3.1:8b');
  assert.deepEqual(b.messages, [{ role: 'system', content: 'SYS' }, { role: 'user', content: 'USER' }]);
});
await t('no key header without a key; Bearer with one (a reverse proxy)', () => {
  assert.equal(PV.buildRequest(cfg, '', 's', 'u').headers.authorization, undefined);
  assert.equal(PV.buildRequest(cfg, 'proxy-key-123', 's', 'u').headers.authorization, 'Bearer proxy-key-123');
  assert.ok(!Object.keys(PV.buildRequest(cfg, 'k', 's', 'u').headers).some((h) => /x-api-key|anthropic|api-key/i.test(h)));
});
await t('the answer: message.content, prompt_eval_count and eval_count', () => {
  assert.deepEqual(PV.parseAnswer('ollama', { model: 'llama3.1:8b', message: { role: 'assistant', content: 'Hi' }, prompt_eval_count: 10, eval_count: 2 }), { text: 'Hi', inputTokens: 10, outputTokens: 2, model: 'llama3.1:8b' });
  assert.equal(PV.parseAnswer('ollama', { error: 'model not found' }), null);
  assert.equal(PV.parseAnswer('ollama', { message: { content: '' } }), null);
  assert.equal(PV.errorCode(404, { error: "model 'x' not found" }), 'HTTP_404');
});
await t('Ollama is keyless and takes a base URL; the fixed providers still do not', () => {
  assert.ok(PV.PROVIDERS.includes('ollama') && PV.KEYLESS_PROVIDERS.includes('ollama') && PV.BASE_URL_PROVIDERS.includes('ollama'));
  assert.ok(!PV.KEYLESS_PROVIDERS.includes('anthropic') && !PV.BASE_URL_PROVIDERS.includes('openai'));
  assert.ok(PV.MODEL_RE.test('llama3.1:8b') && PV.MODEL_RE.test('qwen2.5-coder:32b-instruct-q4_K_M'));
});

console.log('per-customer policy');
const fake = (own, def) => ({ aiCustomerPolicy: { findUnique: async () => (own === undefined ? null : { enabled: own }) }, aiSettings: { findUnique: async () => (def === undefined ? null : { customerDefault: def }) } });
await t('a customer\'s own setting wins over the default', async () => {
  assert.deepEqual(await CP.customerAiPolicy(fake(false, true), 'c1'), { allowed: false, source: 'customer' });
  assert.deepEqual(await CP.customerAiPolicy(fake(true, false), 'c1'), { allowed: true, source: 'customer' });
});
await t('no setting: the MSP default; no AI settings at all: on (unchanged from 0.262)', async () => {
  assert.deepEqual(await CP.customerAiPolicy(fake(undefined, false), 'c1'), { allowed: false, source: 'default' });
  assert.deepEqual(await CP.customerAiPolicy(fake(undefined, undefined), 'c1'), { allowed: true, source: 'default' });
  assert.deepEqual(await CP.customerAiPolicy(fake(false, true), null), { allowed: true, source: 'default' });
});
await t('the refusal is 403 AI_OFF_FOR_CUSTOMER with a sentence', () => {
  const e = CP.aiOffRefusal();
  assert.equal(e.getStatus(), 403); assert.equal(e.getResponse().code, 'AI_OFF_FOR_CUSTOMER'); assert.match(e.getResponse().message, /switched off for this customer/);
});

console.log(`\n${n} passed`);
