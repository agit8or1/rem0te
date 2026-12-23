#!/usr/bin/env node
// Agit8or Connect host, unit tests (0.271, §274), against dist/ (run `npx nest build` first):
// the vendored SDK's bytes and pinned catalog, the master key rules, the
// row-bound key envelope, DPoP and replay through the collecting store,
// the destination and source policies, discovery, compatibility, the
// displayed status and the actions each state allows.
import { createRequire } from 'node:module';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const S = require(join(dist, 'connect', 'vendor', 'agit8or-connect', 'src', 'index.js'));
const P = require(join(dist, 'connect', 'connect-protocol.js'));
const E = require(join(dist, 'connect', 'connect-env.js'));
const C = require(join(dist, 'connect', 'connect-catalog.js'));
const R = require(join(dist, 'config', 'secret-rules.js'));
const { CollectingReplay, ConnectStore } = require(join(dist, 'connect', 'connect-store.service.js'));

let pass = 0, fail = 0;
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  ✓ ${n}`); } else { fail++; console.log(`  ✗ ${n}${d ? `\n      ${d}` : ''}`); } };
const throwsCode = (fn, code) => { try { fn(); return false; } catch (e) { return e.code === code; } };
const section = (t) => console.log(`\n${t}`);

section('Vendored SDK and catalog');
const vdir = join(here, '..', 'src', 'connect', 'vendor', 'agit8or-connect');
const vendor = JSON.parse(readFileSync(join(vdir, 'VENDOR.json'), 'utf8'));
const files = [];
const walk = (d) => { for (const n of readdirSync(d)) { const f = join(d, n); if (statSync(f).isDirectory()) walk(f); else if (n !== 'VENDOR.json') files.push(relative(vdir, f)); } };
walk(vdir);
const bad = files.filter((f) => vendor.files[f] !== createHash('sha256').update(readFileSync(join(vdir, f))).digest('hex'));
check(vendor.commit === '34da9982e3990275e0b738a4558086252b5474b1' && files.length === Object.keys(vendor.files).length && bad.length === 0, `every vendored file matches VENDOR.json (${files.length} files at the pinned commit)`, bad.join(', '));
check(vendor.catalog_manifest_sha256 === C.PINNED_CATALOG_SHA256, 'the pinned catalog digest in code equals the one recorded with the vendor tree');
const t = C.trustedCatalog();
check(!('error' in t) && t.catalog.version === '0.4.0' && JSON.stringify(t.host.allowed_peers) === '["clientst0r"]', 'the catalog verifies against the pin; host.json allows the hub only', JSON.stringify(t.error ?? ''));
check(throwsCode(() => S.verifyCatalogRelease(join(vdir, 'catalog'), { pinnedManifestSha256: '0'.repeat(64) }), 'catalog_digest_mismatch'), 'another pin refuses the same catalog (the anchor is real)');
check(throwsCode(() => S.verifyCatalogRelease(join(vdir, 'catalog'), {}), 'catalog_untrusted'), 'no anchor at all refuses it');

section('Master key rules (config/secret-rules.ts)');
const k = randomBytes(32).toString('hex');
check(R.connectProblems({}).length === 0, 'Connect off and no key: nothing to check');
check(R.connectProblems({ AGIT8OR_CONNECT: 'on' }).map((p) => p.path).sort().join() === 'CONNECT_MASTER_KEY,CONNECT_PUBLIC_BASE', 'on without a key or base: both refused');
check(R.connectProblems({ CONNECT_MASTER_KEY: 'a'.repeat(64) }).length === 1, 'a repetitive key is refused');
check(R.connectProblems({ CONNECT_MASTER_KEY: k.slice(0, 62) }).length === 1, 'a short key is refused');
check(R.connectProblems({ CONNECT_MASTER_KEY: k, JWT_SECRET: k }).length === 1, 'a key that reuses another secret is refused');
check(R.connectProblems({ CONNECT_MASTER_KEY: k, CONNECT_MASTER_KEY_PREVIOUS: k }).length === 1, 'the previous key must differ');
check(R.connectProblems({ AGIT8OR_CONNECT: 'on', CONNECT_MASTER_KEY: k, CONNECT_PUBLIC_BASE: 'https://rmm.example.com/api/v1/connect' }).length === 0, 'on, with a good key and a canonical base: accepted');
check(R.connectProblems({ AGIT8OR_CONNECT: 'on', CONNECT_MASTER_KEY: k, CONNECT_PUBLIC_BASE: 'http://rmm.example.com/api/v1/connect' }).length === 1, 'a plain-http base is refused');
check(!JSON.stringify(R.connectProblems({ CONNECT_MASTER_KEY: k, JWT_SECRET: k })).includes(k), 'no problem ever echoes the value');

section('Environment and test seams');
check(E.publicBase({ CONNECT_PUBLIC_BASE: 'https://rmm.example.com/api/v1/connect' }) === 'https://rmm.example.com/api/v1/connect', 'a canonical base ending in /api/v1/connect');
check(E.publicBase({ CONNECT_PUBLIC_BASE: 'https://rmm.example.com/connect' }) === null && E.publicBase({ CONNECT_PUBLIC_BASE: 'https://RMM.example.com/api/v1/connect' }) === null, 'any other path, or a non-canonical host, leaves Connect off');
check(E.connectEnabled({ AGIT8OR_CONNECT: 'yes', CONNECT_MASTER_KEY: k, CONNECT_PUBLIC_BASE: 'x' }) === false, 'only exactly "on" switches it on');
check(E.testResolver({ NODE_ENV: 'production', CONNECT_TEST_RESOLVE: '{"a":["1.2.3.4"]}' }) === undefined && E.testDialer({ NODE_ENV: 'development', CONNECT_TEST_DIAL: '{}' }) === undefined, 'the resolver and dialer seams are read only under NODE_ENV=test');
const dial = E.testDialer({ NODE_ENV: 'test', CONNECT_TEST_DIAL: '{"203.0.113.10":"127.0.0.1:4444","203.0.113.11":"10.0.0.1:443"}' });
check(dial('203.0.113.10', 443).port === 4444 && dial('203.0.113.11', 443).host === '203.0.113.11', 'the dial seam only ever points at loopback');
check(JSON.stringify(E.ownEgress({ CONNECT_EGRESS: '198.51.100.5, 127.0.0.1, 0.0.0.0/0, 2001:db8::1' })) === '["198.51.100.5/32","2001:db8::1/128"]', 'declared egress: canonical, refused networks dropped');
const mk = E.masterKeys({ CONNECT_MASTER_KEY: k, CONNECT_MASTER_KEY_PREVIOUS: randomBytes(32).toString('hex') });
check(mk.keys.size === 2 && mk.current()[1].toString('hex') === k, 'current and previous master keys');
check(throwsCode(() => E.masterKeys({}), 'key_unavailable'), 'no master key: key_unavailable, never a default');
check(E.pairingPepper({ CONNECT_MASTER_KEY: k }).length === 32 && !E.pairingPepper({ CONNECT_MASTER_KEY: k }).equals(Buffer.from(k, 'hex')), 'the pairing pepper is derived, not the key itself');

section('Row-bound private key envelope');
const cipher = new S.PrivateKeyCipher(mk);
const key = S.generatePrivateKey();
const sealed = cipher.encryptPrivateKey(key, S.rowAad('ConnectKey', 'privateKey', 'row-1'));
check(sealed.startsWith('a8ck1.') && !sealed.includes(key.export({ format: 'der', type: 'pkcs8' }).subarray(-32).toString('base64url')), 'sealed as a8ck1, the seed not visible');
check(S.thumbprint(cipher.decryptPrivateKey(sealed, S.rowAad('ConnectKey', 'privateKey', 'row-1'))) === S.thumbprint(key), 'unseals for its own row');
check(throwsCode(() => cipher.decryptPrivateKey(sealed, S.rowAad('ConnectKey', 'privateKey', 'row-2')), 'key_corrupt'), 'copied to another row it does not decrypt');
check(throwsCode(() => new S.PrivateKeyCipher(E.masterKeys({ CONNECT_MASTER_KEY: randomBytes(32).toString('hex') })).decryptPrivateKey(sealed, S.rowAad('ConnectKey', 'privateKey', 'row-1')), 'key_unavailable'), 'under another master key it does not decrypt');

section('DPoP and replay through the collecting store');
const url = 'https://rmm.example.com/api/v1/connect/v1/token';
const proof = S.buildDpopProof(key, 'POST', url);
const r1 = new CollectingReplay();
const v = S.verifyDpopProof(proof, { method: 'POST', url, replay: r1, expectedJkt: S.thumbprint(key) });
check(v.jkt === S.thumbprint(key) && r1.items.length === 1 && r1.items[0].namespace === 'dpop', 'a proof verifies and notes one single-use value');
check(throwsCode(() => S.verifyDpopProof(proof, { method: 'POST', url, replay: r1 }), 'replayed'), 'the same proof in one request is a replay');
check(throwsCode(() => S.verifyDpopProof(proof, { method: 'POST', url: url.replace('token', 'test'), replay: new CollectingReplay() }), 'invalid_dpop_proof'), 'a proof for another URL is refused');
check(throwsCode(() => S.verifyDpopProof(proof, { method: 'POST', url, replay: new CollectingReplay(), expectedJkt: S.thumbprint(S.generatePrivateKey()) }), 'invalid_dpop_proof'), 'a proof from another key is refused');
const { token } = S.issueAccessToken(key, { issuer: 'i', clientId: 'c', scopes: ['connection:read'], jkt: S.thumbprint(key) });
const r2 = new CollectingReplay();
check(S.authenticateResourceRequest({ authorization: `DPoP ${token}`, dpop: S.buildDpopProof(key, 'GET', url, { accessToken: token }), method: 'GET', url, issuer: 'i', tokenKeysFor: () => S.keyring([S.publicJwk(key)]), replay: r2 }).clientId === 'c', 'a DPoP-bound token with its proof authenticates');
check(throwsCode(() => S.authenticateResourceRequest({ authorization: `Bearer ${token}`, dpop: '', method: 'GET', url, issuer: 'i', tokenKeysFor: () => S.keyring([S.publicJwk(key)]), replay: new CollectingReplay() }), 'invalid_token'), 'Bearer is refused');

section('Source policy (both layers)');
const env0 = process.env.CONNECT_SOURCE_ALLOW;
process.env.CONNECT_SOURCE_ALLOW = '203.0.113.0/24';
check(ConnectStore.admits('203.0.113.10', ['203.0.113.10/32']) === true, 'admitted by both layers');
check(ConnectStore.admits('203.0.113.11', ['203.0.113.10/32']) === false, 'the installation layer alone is not enough');
check(ConnectStore.admits('198.51.100.1', ['198.51.100.0/24']) === false, 'the connection layer alone is not enough');
check(ConnectStore.admits('203.0.113.10', []) === false && ConnectStore.admits('not-an-ip', ['203.0.113.0/24']) === false, 'no rules, or an unreadable address: refused');
check(ConnectStore.admits('::ffff:203.0.113.10', ['203.0.113.10/32']) === true, 'an IPv4-mapped address is the IPv4 address');
process.env.CONNECT_SOURCE_ALLOW = '';
check(ConnectStore.admits('203.0.113.10', ['203.0.113.10/32']) === false, 'an empty installation layer refuses everything (no open mode)');
if (env0 === undefined) delete process.env.CONNECT_SOURCE_ALLOW; else process.env.CONNECT_SOURCE_ALLOW = env0;

section('Destination address classes (always refused, private flagged)');
for (const [a, cat, refused] of [['127.0.0.1', 'loopback', true], ['169.254.169.254', 'metadata', true], ['10.1.2.3', 'private', false], ['203.0.113.5', 'documentation', false], ['::1', 'loopback', true], ['fd00:ec2::254', 'metadata', true]]) {
  const info = S.classifyAddress(a);
  check(info.category === cat && info.refused === refused, `${a}: ${cat}${refused ? ', refused' : ''}`, JSON.stringify(info));
}
const dest = S.newDestination('c1', 'peer.example', 443, ['203.0.113.10/32']);
check(S.matchDestination(dest, '203.0.113.10', 1) && !S.matchDestination(dest, '203.0.113.11', 1), 'a pinned destination admits exactly its address');
check(throwsCode(() => S.loadCheckedDestination(S.destinationRecord(dest), '0'.repeat(64), 'c1'), 'destination_policy_unavailable'), 'a record that fails its digest is refused (fail closed)');

section('Discovery, negotiation, compatibility');
const doc = P.discoveryDocument({ base: 'https://rmm.example.com/api/v1/connect', installationId: '6b1f0000-0000-4000-8000-000000000001', appVersion: '0.271.0', displayName: 'R', scopes: C.OUR_SCOPES, events: C.ACCEPTED_EVENTS });
const info = S.parseDiscoveryDocument(doc, 'https://rmm.example.com/api/v1/connect/.well-known/agit8or-connect');
check(info.appType === 'rem0te' && info.endpoints.token === 'https://rmm.example.com/api/v1/connect/v1/token', 'our discovery parses with the SDK: every endpoint on the same origin');
const adv = S.advertisedExtensions(doc, 'https://rmm.example.com/api/v1/connect/.well-known/agit8or-connect');
// 0.273 (§276): customer-directory/1 is implemented, so it is advertised too (pinned list changed in that release).
// 0.274 (§277): and rem0te-clientst0r/1 (pinned list changed in that release).
check(JSON.stringify(Object.keys(adv).sort()) === '["customer-directory","qc-bootstrap","qc-diagnostics","qc-source-binding","rem0te-clientst0r"]' && Object.values(adv).every((v) => JSON.stringify(v) === '[1]'), 'the three Quick Connect extensions, customer-directory/1 and rem0te-clientst0r/1 survive the same-origin rule, nothing else is advertised');
// 0.273 (§276): customers:discover (read) and events:publish (write) are available now; still nothing elevated, and nothing granted unasked.
check(JSON.stringify(info.catalog.defaultSet()) === '["connection:read","customers:discover"]' && doc.capabilities.filter((c) => c.available).map((c) => c.scope).sort().join() === 'connection:read,customers:discover,events:publish'
  && doc.capabilities.every((c) => c.risk !== 'high_risk' && c.risk !== 'admin'), 'connection:read, customers:discover and events:publish are available; no elevated scope exists here');
check(S.pairingFlow(S.negotiateExtensions({ 'qc-bootstrap': [1] }, P.OUR_EXTENSIONS)) === 'code', 'qc-bootstrap without qc-source-binding falls back to the code flow');
check(P.compatibility({ appType: 'opnmgr', version: '1', revision: '1.1', advertised: {}, allowedPeers: ['clientst0r'], minimumRevision: null }).code === 'incompatible_peer', 'a peer type outside allowed_peers is incompatible');
check(P.compatibility({ appType: 'clientst0r', version: '1', revision: null, advertised: {}, allowedPeers: ['clientst0r'], minimumRevision: C.minimumRevision('clientst0r') }).code === 'incompatible_version', 'ClientSt0r below the catalog\'s minimum revision (1.1) is incompatible');
check(P.compatibility({ appType: 'clientst0r', version: '1', revision: '1.1', advertised: { 'qc-bootstrap': [1] }, allowedPeers: ['clientst0r'], minimumRevision: '1.1' }).ok === true, 'ClientSt0r at 1.1 is compatible');
const rev = P.reviewRequestedScopes(C.OUR_SCOPES, ['connection:read', 'events:publish', 'nope:x', 'connection:read']);
check(JSON.stringify(rev.grantable) === '[{"scope":"connection:read","risk":"read"},{"scope":"events:publish","risk":"write"}]' && rev.refused.map((x) => x.reason).join() === 'unknown', 'a peer\'s request: grantable vs unknown (0.273: events:publish is available)');
const rev2 = P.reviewRequestedScopes(new S.Catalog([{ name: 'a:read', risk: 'read', available: false, description: '' }]), ['a:read']);
check(rev2.grantable.length === 0 && rev2.refused[0]?.reason === 'unavailable', 'an unavailable scope is refused as unavailable');
check(JSON.stringify(P.requestableScopes([{ name: 'a:read', risk: 'read' }, { name: 'b:x', risk: 'high_risk' }, { name: 'c:x', risk: 'admin' }, { name: 'd:x', risk: 'write', available: false }])) === '["a:read"]', 'elevated and unavailable scopes are never requestable');

section('Displayed status and allowed actions');
check(P.displayStatus('active', 'degraded') === 'Degraded' && P.displayStatus('suspended') === 'Paused' && P.displayStatus('awaiting_local_approval') === 'Awaiting Approval', 'one mapping from lifecycle and health to what people see');
const f = (o) => P.allowedActions({ role: 'initiator', flow: 'code', hasRemoteKey: true, sasConfirmed: false, locallyApproved: false, identityVerified: false, remoteApproved: false, pairingStarted: false, ...o });
check(JSON.stringify(f({ state: 'active' })) === '["test","pause","rotate_keys","disconnect","revoke"]', 'active: Test, Pause, Rotate Keys, Disconnect, Revoke (no Sync Now, Retry Failed: K2–K4)');
check(JSON.stringify(f({ state: 'awaiting_local_approval', role: 'responder' })) === '["verify_identity","revoke"]', 'a responder must verify identity before it may approve');
check(!f({ state: 'testing' }).includes('pause') && f({ state: 'testing' }).includes('activate'), 'testing: activation (host-side confirmation), not pause');
check(JSON.stringify(f({ state: 'security_blocked' })) === '["revoke"]' && f({ state: 'revoked' }).length === 0, 'blocked: only revoke; revoked: nothing');
check(Object.values(P.ERROR_NEXT).every((x) => typeof x.message === 'string' && x.message.length > 10 && !/[A-Za-z0-9_-]{30,}/.test(x.message)), 'every error code has a next step, and no message carries a value');

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
