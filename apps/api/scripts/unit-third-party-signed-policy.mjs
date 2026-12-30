#!/usr/bin/env node
/**
 * Unit proof of curated third-party update policies on the approval signer
 * (0.317, §328, pm.third-party-signed-policy; the owner's decisions of
 * 2026-12-28 and 2026-12-29), from the compiled API, with no database and no
 * portal:
 *
 *   - the signer verifies the curated version feed itself, from the update
 *     repository root its operator pinned (the CLI, with the SHA-256 read
 *     out): threshold signatures on every role, root rotation, expiry, and
 *     rollback of metadata versions, of the feed's sequence and of any
 *     application's version; nothing is accepted before a root is pinned;
 *   - a rem0te-third-party-policy/1 document is approved once by two people
 *     who did not propose it (passkeys through the real WebAuthn check), or is
 *     active at once in direct mode, as a Windows patch policy;
 *   - a plan under it is signed only when the application is in the document
 *     and in the feed, the version, hash, detection rule and manifest are the
 *     feed's, the window, days and ring order hold and every device is the
 *     approved identity of the document's customer; each refusal has its own
 *     code; revoked, expired, no feed or a stale chain signs nothing.
 *
 * The TUF metadata here is made in JavaScript; e2e-third-party-signed-policy
 * proves the same verifier against rem0te-release's own repository.
 *
 *   cd apps/api && npx nest build && node scripts/unit-third-party-signed-policy.mjs
 */
import { mkdtempSync, writeFileSync, rmSync, mkdirSync, readFileSync, readdirSync, statSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign as edSign, verify } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { syntheticPasskey } from './lib/synthetic-passkey.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const { withPinStaging } = require(join(dist, 'approval-signer', 'pin-staging.js'));
const { SignerStore } = require(join(dist, 'approval-signer', 'store.js'));
const { readRelayFile } = require(join(dist, 'third-party-patching', 'relay-file.js'));
const { startSigner } = require(join(dist, 'approval-signer', 'server.js'));
const TUF = require(join(dist, 'approval-signer', 'tuf.js'));
const DOC = require(join(dist, 'actions', 'third-party-policy-doc.js'));
const TP = require(join(dist, 'approval-signer', 'third-party.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const sha = (b) => createHash('sha256').update(b).digest('hex');
const DAY = 86_400_000;
const iso = (ms) => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace('.000Z', 'Z');

// ── canonical JSON as go-securesystemslib writes it ─────────────────────────
check('canonical JSON sorts keys, has no whitespace, escapes only \\ and "', TUF.tufCanonical({ b: 1, a: ['x"y', 'p\\q', 'é<'], c: true, d: null }) === '{"a":["x\\"y","p\\\\q","é<"],"b":1,"c":true,"d":null}');
let threw = false; try { TUF.tufCanonical({ a: 1.5 }); } catch { threw = true; }
check('canonical JSON refuses a float', threw);

// ── a signed update repository, made here ───────────────────────────────────
function key() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pub = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex');
  const k = { keytype: 'ed25519', scheme: 'ed25519', keyval: { public: pub } };
  return { id: sha(Buffer.from(TUF.tufCanonical(k))), k, priv: privateKey };
}
const signMeta = (signed, keys) => Buffer.from(JSON.stringify({ signatures: keys.map((k) => ({ keyid: k.id, sig: edSign(null, Buffer.from(TUF.tufCanonical(signed)), k.priv).toString('hex') })), signed }, null, 1));
const K = { r1: key(), r2: key(), r3: key(), ts: key(), snap: key(), tg: key(), evil: key() };
function rootSigned(version, rootKeys, tgKey = K.tg, expires = Date.now() + 365 * DAY) {
  const all = [...rootKeys, K.ts, K.snap, tgKey];
  return {
    _type: 'root', spec_version: '1.0.31', version, expires: iso(expires), consistent_snapshot: true,
    keys: Object.fromEntries(all.map((x) => [x.id, x.k])),
    roles: { root: { keyids: rootKeys.map((x) => x.id), threshold: 2 }, timestamp: { keyids: [K.ts.id], threshold: 1 }, snapshot: { keyids: [K.snap.id], threshold: 1 }, targets: { keyids: [tgKey.id], threshold: 1 } },
  };
}
const root1 = signMeta(rootSigned(1, [K.r1, K.r2, K.r3]), [K.r1, K.r2]);
let V = { ts: 0, snap: 0, tg: 0 };
function chain(feedBytes, { tsExp = Date.now() + 2 * DAY, tgKey = K.tg, tsVersion, tgVersion, snapVersion } = {}) {
  V = { ts: tsVersion ?? V.ts + 1, snap: snapVersion ?? V.snap + 1, tg: tgVersion ?? V.tg + 1 };
  const targets = feedBytes ? { [DOC.CURATED_FEED_TARGET]: { length: feedBytes.length, hashes: { sha256: sha(feedBytes) } } } : {};
  const tg = signMeta({ _type: 'targets', spec_version: '1.0.31', version: V.tg, expires: iso(Date.now() + 90 * DAY), targets }, [tgKey]);
  const snap = signMeta({ _type: 'snapshot', spec_version: '1.0.31', version: V.snap, expires: iso(Date.now() + 30 * DAY), meta: { 'targets.json': { version: V.tg } } }, [K.snap]);
  const ts = signMeta({ _type: 'timestamp', spec_version: '1.0.31', version: V.ts, expires: iso(tsExp), meta: { 'snapshot.json': { version: V.snap } } }, [K.ts]);
  return { roots: [root1.toString('base64')], timestamp: ts.toString('base64'), snapshot: snap.toString('base64'), targets: tg.toString('base64'), feed: feedBytes ? feedBytes.toString('base64') : null };
}
const FF = { id: 'mozilla-firefox', wingetId: 'Mozilla.Firefox', version: '130.0', detectionVersion: '130.0', manifestSha256: 'a'.repeat(64), detection: { kind: 'display_name', name: 'Mozilla Firefox', match: 'prefix' }, installers: [{ architecture: 'x64', sha256: 'c'.repeat(64) }, { architecture: 'x86', sha256: 'd'.repeat(64) }] };
const CH = { id: 'google-chrome', wingetId: 'Google.Chrome', version: '131.0.1', detectionVersion: '131.0.1', manifestSha256: 'b'.repeat(64), detection: { kind: 'display_name', name: 'Google Chrome', match: 'exact' }, installers: [{ architecture: 'x64', sha256: 'e'.repeat(64) }] };
const VLC = { id: 'vlc-media-player', wingetId: 'VideoLAN.VLC', version: '3.0.21', detectionVersion: '3.0.21', manifestSha256: '9'.repeat(64), detection: { kind: 'uninstall_key', key: 'VLC media player' }, installers: [{ architecture: 'x64', sha256: '8'.repeat(64) }] };
const ISSUED = iso(Date.now() - 3_600_000), EXPIRES = iso(Date.now() + 30 * DAY);
const feedDoc = (over = {}) => Buffer.from(JSON.stringify({ schema: DOC.CURATED_FEED_SCHEMA, sequence: 1, issuedAt: ISSUED, expiresAt: EXPIRES, catalogVersion: '2026.12.21', apps: [FF, CH, VLC], ...over }));
const F1 = feedDoc(), F2 = feedDoc({ sequence: 2 }), F3 = feedDoc({ sequence: 3 });

// ── pure rules ──────────────────────────────────────────────────────────────
{
  const f = JSON.parse(feedDoc().toString());
  check('a well-formed feed has no problem', DOC.CuratedFeed.safeParse(f).success && DOC.feedProblem(f, new Date()) === null);
  check('an expired feed is refused', DOC.feedProblem({ ...f, expiresAt: iso(Date.now() - 1000), issuedAt: iso(Date.now() - DAY) }, new Date())?.code === 'feed_expired');
  check('a feed longer than 45 days is refused', DOC.feedProblem({ ...f, expiresAt: iso(Date.now() + 60 * DAY) }, new Date())?.code === 'feed_invalid');
  check('an application twice is refused', DOC.feedProblem({ ...f, apps: [FF, FF] }, new Date())?.code === 'feed_invalid');
  check('an unknown field or a plain-http URL is refused by the schema', !DOC.CuratedFeed.safeParse({ ...f, extra: 1 }).success && !DOC.CuratedFeed.safeParse({ ...f, apps: [{ ...FF, installers: [{ architecture: 'x64', sha256: 'c'.repeat(64), url: 'http://x/y' }] }] }).success);
  check('the deployment id is one per application and version', DOC.deploymentIdFor('mozilla-firefox', '130.0') === DOC.deploymentIdFor('mozilla-firefox', '130.0') && DOC.deploymentIdFor('mozilla-firefox', '130.0') !== DOC.deploymentIdFor('mozilla-firefox', '131.0'));
  check('versions compare as the agent compares them', TP.compareVersions('130.0', '128.0.1') === 1 && TP.compareVersions('1.10', '1.9') === 1 && TP.compareVersions('1..2', '1.0.2') === 0 && TP.compareVersions('1.0A', '1.0a') === 0);
}

// ── the signer ──────────────────────────────────────────────────────────────
const dir = mkdtempSync(join(tmpdir(), 'rem0te-tp-signer-'));
// Local file boundaries for root pins and outbound relay data.
{
  const scratch = mkdtempSync(join(dir, 'store-'));
  const store = new SignerStore(scratch);
  const trust = join(scratch, 'update-trust');
  const one = Buffer.from('first'), two = Buffer.from('next');
  const refused = (fn) => { try { fn(); return false; } catch { return true; } };
  check('first pin is complete and private', store.pinRoot(one, false) && store.pinnedRoot()?.equals(one)
    && (process.platform === 'win32' || (statSync(join(trust, 'pinned-root.json')).mode & 0o777) === 0o600));
  check('ordinary pin never overwrites another pin', !store.pinRoot(two, false) && store.pinnedRoot()?.equals(one));
  const lock = join(trust, 'pin.lock');
  const failure = new Error('publication failed');
  let caught;
  try {
    withPinStaging(scratch, (path) => { writeFileSync(path, one, { flag: 'wx' }); throw failure; });
  } catch (error) { caught = error; }
  check('failed publication releases its lock and preserves the error', caught === failure && !readdirSync(trust).includes('pin.lock'));
  const unexpected = join(lock, 'unexpected');
  try {
    withPinStaging(scratch, () => { writeFileSync(unexpected, one, { flag: 'wx' }); throw failure; });
  } catch (error) { caught = error; }
  check('both failures are visible and unexpected data is left for review',
    caught instanceof AggregateError && caught.errors.length === 2 && caught.errors[0] === failure
    && caught.errors[1] instanceof Error && readFileSync(unexpected).equals(one));
  check('cleanup failure is the aggregate cause', caught instanceof AggregateError && caught.cause === caught.errors[1]);
  rmSync(unexpected);
  rmSync(lock, { recursive: true });
  const retained = ['script-revocations', 'software-revocations', 'high-risk-content', 'script-history']
    .map((name) => join(scratch, name, 'retained.json'));
  for (const file of retained) writeFileSync(file, one, { flag: 'wx' });
  mkdirSync(lock);
  writeFileSync(join(lock, 'new-root'), one, { flag: 'wx' });
  check('another CLI cannot replace a pin while locked', refused(() => store.pinRoot(two, true)) && store.pinnedRoot()?.equals(one));
  check('failed acquisition preserves the competing stage', readFileSync(join(lock, 'new-root')).equals(one));
  rmSync(lock, { recursive: true });
  writeFileSync(join(trust, 'feed.json'), '{}', { flag: 'wx' });
  check('explicit replacement clears the active feed', store.pinRoot(two, true) && store.pinnedRoot()?.equals(two) && !store.feedStore());
  const saved = readdirSync(trust).find((x) => x.startsWith('pinned-root.') && x.endsWith('.replaced'));
  check('prior pin and feed are archived together', !!saved && readFileSync(join(trust, saved)).equals(one)
    && readFileSync(join(trust, saved.replace('pinned-root.', 'feed.')), 'utf8') === '{}');
  check('replacement releases its own lock and preserves all write-once data',
    !readdirSync(trust).includes('pin.lock') && retained.every((file) => readFileSync(file).equals(one)));
  const file = join(scratch, 'target.json');
  writeFileSync(file, one, { flag: 'wx' });
  const target = { length: one.length, sha256: createHash('sha256').update(one).digest('hex') };
  check('relay preserves bytes matching the declared target', readRelayFile(file, one.length, target).equals(one));
  check('relay rejects oversized files and directories', refused(() => readRelayFile(file, 1)) && refused(() => readRelayFile(scratch, 512 * 1024)));
  check('relay rejects wrong lengths and digests', refused(() => readRelayFile(file, 64, { ...target, length: 3 }))
    && refused(() => readRelayFile(file, 64, { ...target, sha256: '0'.repeat(64) })));
  if (process.platform !== 'win32') {
    const link = join(scratch, 'alias.json');
    symlinkSync(file, link);
    check('relay refuses a symlink even to a valid target', refused(() => readRelayFile(link, 64, target)));
  }
}
// End local file boundaries.
const { privateKey } = generateKeyPairSync('ed25519');
writeFileSync(join(dir, 'signer.key'), privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
const BIZ_A = 'biz_acme_0001', BIZ_B = 'biz_birch_0001', BIZ_D = 'biz_direct_01';
const people = {
  author: syntheticPasskey({ userId: 'user_author01', name: 'Ann (author)' }),
  olivia: syntheticPasskey({ userId: 'user_olivia01', name: 'Olivia' }),
  quinn: syntheticPasskey({ userId: 'user_quinn001', name: 'Quinn' }),
};
const member = (p, approve) => ({ userId: p.userId, name: p.name, credentialId: p.credentialId, publicKey: p.publicKey, counter: 0, approve, customer: [], addedAt: new Date().toISOString() });
writeFileSync(join(dir, 'roster.json'), JSON.stringify({ members: [member(people.author, ['*']), member(people.olivia, ['*']), member(people.quinn, ['*'])] }));
writeFileSync(join(dir, 'policy.json'), JSON.stringify({ default: { customerSignoff: false }, businesses: { [BIZ_D]: { customerSignoff: false, approval: 'direct' } } }));
const ORIGIN = 'http://127.0.0.1:39301';
let skew = 0;
const s = startSigner({ dir, origin: ORIGIN, rpId: '127.0.0.1', publicPort: 0, internalPort: 0, now: () => new Date(Date.now() + skew) });
await Promise.all([s.internal, s.pub].map((x) => new Promise((r) => (x.listening ? r() : x.once('listening', r)))));
const INTERNAL = `http://127.0.0.1:${s.internal.address().port}`;
const PUBLIC = `http://127.0.0.1:${s.pub.address().port}`;
const j = async (url, init = {}) => { const r = await fetch(url, init); let b = null; try { b = await r.json(); } catch { /* not JSON */ } return { status: r.status, body: b }; };
const post = (p, body) => j(`${INTERNAL}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
const relay = (c) => post('/internal/v1/curated-feed', c);
const cli = (args) => spawnSync(process.execPath, [join(dist, 'approval-signer', 'main.js'), ...args], { encoding: 'utf8', env: { ...process.env, APPROVAL_SIGNER_DIR: dir } });

// The pinned root.
{
  const r = await relay(chain(feedDoc()));
  check('no feed is accepted before the operator pins a root', r.status === 409 && r.body?.error === 'no_pinned_root', JSON.stringify(r.body));
  const rootFile = join(dir, 'given-1.root.json');
  writeFileSync(rootFile, root1);
  const wrong = cli(['update-root', 'pin', '--file', rootFile, '--sha256', 'f'.repeat(64)]);
  check('pinning refuses a root that is not the SHA-256 read out', wrong.status !== 0 && /not the root whose SHA-256/.test(wrong.stderr), wrong.stderr);
  const pin = cli(['update-root', 'pin', '--file', rootFile, '--sha256', sha(root1)]);
  check('the operator pins version 1 of the root with its SHA-256', pin.status === 0, pin.stderr);
  const again = cli(['update-root', 'pin', '--file', rootFile, '--sha256', sha(root1)]);
  check('a second pin is refused without --replace', again.status !== 0 && /already pinned/.test(again.stderr), again.stderr);
}

// The feed, verified.
const first = await relay(chain(F1));
check('the signer verifies the chain from its pinned root and holds the feed', first.status === 200 && first.body?.feed?.sequence === 1 && first.body.feed.usable === true && first.body.feed.apps.length === 3, JSON.stringify(first.body));
const firstSeenFF = first.body?.feed?.apps?.find((a) => a.id === 'mozilla-firefox')?.firstSeenAt;
check('it records when it first saw each version, by its own clock', !!firstSeenFF && Math.abs(Date.parse(firstSeenFF) - Date.now()) < 60_000);
{
  const keep = { ...V };
  let r = await relay(chain(feedDoc({ apps: [{ ...FF, version: '999.0', detectionVersion: '999.0' }, CH, VLC] }), { tgKey: K.evil }));
  check('targets signed by a key the root does not name are refused, and the feed held stays', r.status === 409 && r.body?.error === 'chain_signature_invalid' && (await j(`${INTERNAL}/internal/v1/curated-feed`)).body?.feed?.apps?.find((a) => a.id === 'mozilla-firefox')?.version === '130.0', JSON.stringify(r.body));
  V = keep;
  const c = chain(feedDoc());
  c.feed = Buffer.from(feedDoc({ apps: [{ ...FF, installers: [{ architecture: 'x64', sha256: '0'.repeat(64) }] }, CH, VLC] })).toString('base64');
  r = await relay(c);
  check('a feed whose bytes are not the ones the signed targets name is refused', r.status === 409 && r.body?.error === 'chain_target_mismatch', JSON.stringify(r.body));
  r = await relay(chain(F1));
  check('the same feed again, on newer metadata, is accepted', r.status === 200 && r.body?.feed?.sequence === 1, JSON.stringify(r.body));
  const keep2 = { ...V };
  r = await relay(chain(F1, { tsVersion: 1 }));
  check('an older timestamp than the one accepted is refused (rollback)', r.status === 409 && r.body?.error === 'chain_rollback', JSON.stringify(r.body));
  V = keep2;
  r = await relay(chain(F1, { tsExp: Date.now() - 1000 }));
  check('an expired timestamp is refused (freeze)', r.status === 409 && r.body?.error === 'chain_metadata_expired', JSON.stringify(r.body));
  r = await relay(chain(feedDoc({ sequence: 1, apps: [FF, CH] })));
  check('the same sequence with other contents is refused', r.status === 409 && r.body?.error === 'feed_rollback', JSON.stringify(r.body));
  r = await relay(chain(feedDoc({ sequence: 2, apps: [{ ...FF, version: '128.0', detectionVersion: '128.0' }, CH, VLC] })));
  check('an application\'s version older than the feed accepted is refused (rollback)', r.status === 409 && r.body?.error === 'feed_rollback' && /mozilla-firefox 128\.0/.test(r.body.message), JSON.stringify(r.body));
  r = await relay(chain(F2));
  check('a new sequence with the same versions is accepted, and keeps when each version was first seen', r.status === 200 && r.body?.feed?.sequence === 2 && r.body.feed.apps.find((a) => a.id === 'mozilla-firefox').firstSeenAt === firstSeenFF, JSON.stringify(r.body));
  r = await relay(chain(feedDoc({ sequence: 1 })));
  check('a lower sequence is refused (rollback)', r.status === 409 && r.body?.error === 'feed_rollback', JSON.stringify(r.body));
  // Root rotation: version 2 signed by a threshold of version 1's keys and its own.
  const root2 = signMeta(rootSigned(2, [K.r2, K.r3, K.r1]), [K.r2, K.r3]);
  const c2 = chain(F2);
  c2.roots = [root1.toString('base64'), root2.toString('base64')];
  r = await relay(c2);
  check('a root rotation signed by a threshold of the old and new keys is followed', r.status === 200 && r.body?.versions?.root === 2, JSON.stringify(r.body));
  const root3bad = signMeta(rootSigned(3, [K.r1, K.r2, K.r3]), [K.r1]);
  const c3 = chain(F2);
  c3.roots = [root2.toString('base64'), root3bad.toString('base64')];
  r = await relay(c3);
  check('a root rotation under the threshold is refused', r.status === 409 && r.body?.error === 'chain_root_invalid', JSON.stringify(r.body));
  const c4 = chain(F2);
  c4.roots = [root1.toString('base64')];
  r = await relay(c4);
  check('after the rotation, a chain that stops at root 1 still verifies from the stored root 2', r.status === 200 && r.body?.versions?.root === 2, JSON.stringify(r.body));
}

// ── the policy ──────────────────────────────────────────────────────────────
const h = new Date().getUTCHours();
const hh = (x) => `${String(((x % 24) + 24) % 24).padStart(2, '0')}:00`;
const WINDOW = { days: ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'], start: hh(h - 1), end: hh(h + 3), timezone: 'UTC' };
const dev = (n, biz = BIZ_A) => ({ endpointId: `ep_dev_${String(n).padStart(4, '0')}`, hostname: `PC-${n}`, rustdeskId: String(100000000 + n), deviceSecretSha256: sha(`secret-${n}`), biz });
const D = [dev(1), dev(2), dev(3)];
const comp = ({ biz: _b, ...c }) => c;
function policyDoc(over = {}) {
  return {
    schema: DOC.TP_POLICY_SCHEMA, policyId: randomBytes(16).toString('hex'), revision: 1, name: 'Acme third-party updates', businessId: BIZ_A, businessName: 'Acme',
    apps: [{ id: 'mozilla-firefox', afterDays: 0 }, { id: 'vlc-media-player', afterDays: 2 }], rings: [[comp(D[0])], [comp(D[1]), comp(D[2])]], ringDays: 0, window: WINDOW,
    createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 30 * DAY).toISOString(), createdBy: { userId: people.author.userId, name: people.author.name }, reason: 'Keep curated applications current',
    ...over,
  };
}
const AGENT = 'a'.repeat(64);
function tpPlan(pol, digest, { app = FF, ring = 0, device = D[0], params = {}, display = {}, hours = 2, requester = people.author, direct = false, extraTargets = [] } = {}) {
  const now = Date.now();
  const target = (d) => ({ endpointId: d.endpointId, businessId: d.biz, businessName: 'Acme', hostname: d.hostname, deviceClass: 'WORKSTATION', rustdeskId: d.rustdeskId, deviceSecretSha256: d.deviceSecretSha256 });
  return {
    schema: 'rem0te-action-plan/1', jobId: randomBytes(16).toString('hex'), action: { id: 'windows.software.install', version: 1 },
    artifact: { target: 'windows/rem0te-agent.exe', sha256: AGENT },
    params: { packageId: app.wingetId, version: app.version, installerSha256: app.installers[0].sha256, scope: 'machine', detection: { ...app.detection, compare: 'gte', version: app.detectionVersion }, ...params },
    targets: [target(device), ...extraTargets.map(target)],
    requestedBy: { userId: requester.userId, name: requester.name, via: 'portal' }, origin: { kind: 'technician', ticketRef: null }, reason: 'third-party update under policy',
    policy: direct ? { risk: 'high', approvalsRequired: 0, customerSignoff: false, approval: 'direct' } : { risk: 'high', approvalsRequired: 2, customerSignoff: false },
    window: { notBefore: new Date(now + skew).toISOString(), notAfter: new Date(now + skew + hours * 3_600_000).toISOString() },
    display: {
      updates: [], deployment: { id: DOC.deploymentIdFor(app.id, app.version), name: `Update ${app.id}`, ring, rings: pol.rings.length },
      policy: { id: pol.policyId, name: pol.name, digest },
      software: { name: app.id, publisher: null, hashSource: 'winget_pkgs', manifestSha256: app.manifestSha256, entryId: 'entry_tp_0001', entryRevision: 1 },
      ...display,
    },
    createdAt: new Date(now + skew).toISOString(), approvers: [], signedAt: null,
  };
}
const pubPost = (id, path, body) => j(`${PUBLIC}/approve/third-party/${id}${path}`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify(body) });
async function decide(id, who) {
  const c = await pubPost(id, '/challenge', { decision: 'approve', role: 'approver' });
  if (c.status !== 200) return c;
  return pubPost(id, '/decide', { challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) });
}
const keysDoc = (await j(`${INTERNAL}/internal/v1/keys`)).body;
function opened(env) {
  if (!env) return null;
  const k = keysDoc.keys.find((x) => x.kid === env.kid);
  const pub = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(k.ed25519, 'base64')]), format: 'der', type: 'spki' });
  const bytes = Buffer.from(env.plan, 'base64');
  return verify(null, Buffer.concat([Buffer.from('rem0te-action-plan-v1\n'), bytes]), pub, Buffer.from(env.sig, 'base64')) ? JSON.parse(bytes.toString('utf8')) : null;
}
const caps = await j(`${INTERNAL}/internal/v1/capabilities`);
check('the signer says it holds third-party policies', caps.body?.thirdPartyPolicies === 1, JSON.stringify(caps.body));

const pol = policyDoc();
const prop = await post('/internal/v1/third-party-policies', { policy: pol });
check('a policy is proposed and awaits two approvals', prop.status === 201 && prop.body?.status === 'AWAITING_APPROVAL' && prop.body.digest === DOC.tpPolicyDigest(pol) && /\/approve\/third-party\//.test(prop.body.approvalUrl), JSON.stringify(prop.body));
const PID = pol.policyId, DIG = prop.body?.digest;
const under = (p, digest = DIG, id = PID) => post(`/internal/v1/third-party-policies/${id}/plans`, { plan: p, policyDigest: digest });
let r = await under(tpPlan(pol, DIG));
check('nothing is signed under it before it is approved (it carries no signature yet, as an unapproved patch policy)', r.status === 409 && ['policy_signature_invalid', 'policy_not_active'].includes(r.body?.error), JSON.stringify(r.body));
r = await decide(PID, people.author);
check('its author cannot approve it', r.status === 403 && r.body?.error === 'requester_cannot_approve', JSON.stringify(r.body));
const a1 = await decide(PID, people.olivia), a2 = await decide(PID, people.quinn);
check('two other people approve it on the signer\'s own page: active', a1.body?.status === 'AWAITING_APPROVAL' && a2.body?.status === 'ACTIVE', JSON.stringify([a1.body, a2.body]));
const page = await (await fetch(`${PUBLIC}/approve/third-party/${PID}`)).text();
check('the approval page says versions and hashes come only from the signed feed', /curated version feed the release owner signs/.test(page) && /PC-1/.test(page) && /mozilla-firefox/.test(page));
{
  const bad = await post('/internal/v1/third-party-policies', { policy: policyDoc({ rings: [[comp(D[0])], [comp(D[0])]] }) });
  check('a document naming a device twice is refused', bad.status === 409 && bad.body?.error === 'bad_rings', JSON.stringify(bad.body));
  const unk = await post('/internal/v1/third-party-policies', { policy: { ...policyDoc(), extra: true } });
  check('a document with an unknown field is refused', unk.status === 409 && unk.body?.error === 'invalid_policy', JSON.stringify(unk.body));
}

// Plans.
const good = tpPlan(pol, DIG);
r = await under(good);
const sp = opened(r.body?.envelope ?? (await j(`${INTERNAL}/internal/v1/plans/${good.jobId}`)).body?.envelope);
check('a plan inside the policy and the feed is signed at once, with the policy\'s two approvers', r.status === 201 && r.body?.status === 'SIGNED' && sp?.approvers?.length === 2 && sp.approvers.every((x) => x.userId !== people.author.userId) && sp.params.version === '130.0', JSON.stringify(r.body));
r = await under(tpPlan(pol, DIG));
check('the same device and version again while its window is open is refused', r.status === 409 && r.body?.error === 'already_signed', JSON.stringify(r.body));
const cases = [
  ['a version the feed does not name', tpPlan(pol, DIG, { params: { version: '131.0', detection: { ...FF.detection, compare: 'gte', version: '131.0' } } }), 'version_not_feed'],
  ['an older version than the feed\'s', tpPlan(pol, DIG, { params: { version: '128.0', detection: { ...FF.detection, compare: 'gte', version: '128.0' } } }), 'version_not_feed'],
  ['an installer hash the feed does not name', tpPlan(pol, DIG, { params: { installerSha256: '1'.repeat(64) } }), 'hash_not_feed'],
  ['a detection rule that would install over a newer version (eq)', tpPlan(pol, DIG, { params: { detection: { ...FF.detection, compare: 'eq', version: '130.0' } } }), 'detection_not_feed'],
  ['a detection rule naming another program', tpPlan(pol, DIG, { params: { detection: { kind: 'display_name', name: 'Nothing', match: 'exact', compare: 'gte', version: '130.0' } } }), 'detection_not_feed'],
  ['another manifest', tpPlan(pol, DIG, { display: { software: { name: 'x', publisher: null, hashSource: 'winget_pkgs', manifestSha256: '2'.repeat(64), entryId: 'entry_tp_0001', entryRevision: 1 } } }), 'manifest_not_feed'],
  ['a pasted hash', tpPlan(pol, DIG, { display: { software: { name: 'x', publisher: null, hashSource: 'admin_pasted', manifestSha256: null, entryId: 'entry_tp_0001', entryRevision: 1 } } }), 'bad_display'],
  ['an application in the feed but not the policy', tpPlan(pol, DIG, { app: CH, device: D[1] }), 'app_not_in_policy'],
  ['a package not in the feed', tpPlan(pol, DIG, { params: { packageId: '7zip.7zip' } }), 'app_not_in_feed'],
  ['a device outside the ring it names', tpPlan(pol, DIG, { device: D[1] }), 'computer_not_in_policy'],
  ['a re-enrolled device (other identity)', tpPlan(pol, DIG, { ring: 1, device: { ...D[1], deviceSecretSha256: '3'.repeat(64) } }), 'computer_not_in_policy'],
  ['another customer\'s device', tpPlan(pol, DIG, { ring: 1, device: { ...D[1], biz: BIZ_B } }), 'computer_not_in_policy'],
  ['another requester', tpPlan(pol, DIG, { ring: 1, device: D[1], requester: people.olivia }), 'requester_mismatch'],
  ['a plan longer than the window', tpPlan(pol, DIG, { ring: 1, device: D[1], hours: 6 }), 'outside_window'],
  ['a ring the policy does not have', tpPlan(pol, DIG, { ring: 2, device: D[1] }), 'ring_out_of_order'],
  ['a version not yet due (two days after first seen)', tpPlan(pol, DIG, { app: VLC }), 'not_due'],
  ['another policy\'s digest', (() => { const p = tpPlan(pol, DIG, { ring: 1, device: D[1] }); return p; })(), 'policy_digest_mismatch', 'f'.repeat(64)],
  ['an uninstall under it', { ...tpPlan(pol, DIG, { ring: 1, device: D[1] }), action: { id: 'windows.software.uninstall', version: 1 } }, 'action_not_in_policy'],
];
for (const [name, p, code, digest] of cases) {
  const x = await under(p, digest ?? DIG);
  check(`refused: ${name}`, x.status === 409 && x.body?.error === code, `${code} expected, got ${JSON.stringify(x.body)}`);
}
// Ring order: ring 1 after ring 0 (signed above).
r = await under(tpPlan(pol, DIG, { ring: 1, device: D[1], extraTargets: [D[2]] }));
check('ring 1 is signed once ring 0 was (two devices in one plan)', r.status === 201 && r.body?.status === 'SIGNED', JSON.stringify(r.body));
{
  const pol2 = policyDoc({ apps: [{ id: 'mozilla-firefox', afterDays: 0 }] });
  const p2 = await post('/internal/v1/third-party-policies', { policy: pol2 });
  await decide(pol2.policyId, people.olivia); await decide(pol2.policyId, people.quinn);
  const x = await under(tpPlan(pol2, p2.body.digest, { ring: 1, device: D[1] }), p2.body.digest, pol2.policyId);
  check('ring 1 before ring 0 of the same version is refused', x.status === 409 && x.body?.error === 'ring_out_of_order', JSON.stringify(x.body));
  // Days between rings.
  const pol3 = policyDoc({ apps: [{ id: 'mozilla-firefox', afterDays: 0 }], ringDays: 3, rings: [[comp(D[1])], [comp(D[2])]] });
  const p3 = await post('/internal/v1/third-party-policies', { policy: pol3 });
  await decide(pol3.policyId, people.olivia); await decide(pol3.policyId, people.quinn);
  const y0 = await under(tpPlan(pol3, p3.body.digest, { device: D[1] }), p3.body.digest, pol3.policyId);
  const y1 = await under(tpPlan(pol3, p3.body.digest, { ring: 1, device: D[2] }), p3.body.digest, pol3.policyId);
  check('the next ring waits its days after the version is first seen', y0.body?.status === 'SIGNED' && y1.status === 409 && y1.body?.error === 'not_due', JSON.stringify([y0.body, y1.body]));
}

// Revoked: nothing more.
r = await post(`/internal/v1/third-party-policies/${PID}/revoke`, { reason: 'replaced by revision 2' });
const rv = await under(tpPlan(pol, DIG, { ring: 1, device: D[2] }));
check('a revoked policy signs nothing more', r.status === 200 && rv.status === 409 && rv.body?.error === 'policy_revoked', JSON.stringify(rv.body));
const st = await j(`${INTERNAL}/internal/v1/third-party-policies/${PID}`);
check('the signer keeps each refusal for the portal and its operator', st.body?.status === 'REVOKED' && st.body.refusals.some((x) => x.code === 'action_not_in_policy') && st.body.refusals.some((x) => x.code === 'policy_revoked'), JSON.stringify(st.body?.refusals?.slice(-2)));

// Direct mode: as a Windows patch policy, active at admission, plans signed with no approvers.
{
  const dDev = dev(9, BIZ_D);
  const pd = policyDoc({ businessId: BIZ_D, businessName: 'Direct Co', apps: [{ id: 'mozilla-firefox', afterDays: 0 }], rings: [[comp(dDev)]] });
  const x = await post('/internal/v1/third-party-policies', { policy: pd });
  check('in direct mode the policy is active at admission, with no approvals', x.status === 201 && x.body?.status === 'ACTIVE' && x.body.direct === true, JSON.stringify(x.body));
  const pl = tpPlan(pd, x.body.digest, { device: dDev, direct: true });
  const y = await under(pl, x.body.digest, pd.policyId);
  const op = opened((await j(`${INTERNAL}/internal/v1/plans/${pl.jobId}`)).body?.envelope);
  check('and a plan under it is signed in direct mode with no approvers', y.body?.status === 'SIGNED' && op?.policy?.approval === 'direct' && op.approvers.length === 0, JSON.stringify(y.body));
  const z = await under(tpPlan(pd, x.body.digest, { device: dDev }), x.body.digest, pd.policyId);
  check('a plan that does not say direct is refused for a direct-mode customer', z.status === 409 && z.body?.error === 'policy_mismatch', JSON.stringify(z.body));
}

// No feed, a stale chain, an expired feed.
{
  const pol4 = policyDoc({ apps: [{ id: 'mozilla-firefox', afterDays: 0 }], rings: [[comp(D[2])]] });
  const p4 = await post('/internal/v1/third-party-policies', { policy: pol4 });
  await decide(pol4.policyId, people.olivia); await decide(pol4.policyId, people.quinn);
  // A chain whose timestamp expires in a day: two days on, the feed is held but stale.
  let x = await relay(chain(F3, { tsExp: Date.now() + DAY }));
  check('a newer chain is accepted', x.status === 200 && x.body?.feed?.sequence === 3, JSON.stringify(x.body));
  skew = 2 * DAY;
  let y = await under(tpPlan(pol4, p4.body.digest, { device: D[2] }), p4.body.digest, pol4.policyId);
  check('a chain whose timestamp has expired signs nothing (freeze): the plan waits for approvers', y.status === 409 && y.body?.error === 'feed_stale', JSON.stringify(y.body));
  skew = 31 * DAY;
  y = await under(tpPlan(pol4, p4.body.digest, { device: D[2] }), p4.body.digest, pol4.policyId);
  check('an expired feed signs nothing', y.status === 409 && ['feed_expired', 'policy_expired'].includes(y.body?.error), JSON.stringify(y.body));
  skew = 0;
  x = await relay(chain(null));
  y = await under(tpPlan(pol4, p4.body.digest, { device: D[2] }), p4.body.digest, pol4.policyId);
  check('a feed withdrawn from the signed targets leaves no feed: nothing is signed', x.status === 200 && x.body?.feed === null && y.status === 409 && y.body?.error === 'feed_missing', JSON.stringify([x.body, y.body]));
  const show = cli(['update-root', 'show']);
  check('the operator CLI shows the pinned root and the versions accepted', show.status === 0 && /pinned root sha256/.test(show.stdout) && /no curated version feed held/.test(show.stdout), show.stdout + show.stderr);
  const list = cli(['third-party', 'list']);
  check('the operator CLI lists the policies, signatures checked', list.status === 0 && /signature ok/.test(list.stdout) && /REVOKED/.test(list.stdout), list.stdout + list.stderr);
}

await Promise.all([s.internal, s.pub].map((x) => new Promise((res) => x.close(res))));
rmSync(dir, { recursive: true, force: true });
if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed:\n${failures.map((f) => `  ✗ ${f}`).join('\n')}`);
  process.exit(1);
}
console.log(`✓ third-party signed policy: ${passed} checks passed (§328: the feed verified from the pinned root; a plan only inside the policy and the feed)`);
