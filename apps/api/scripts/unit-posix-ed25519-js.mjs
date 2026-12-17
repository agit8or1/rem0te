#!/usr/bin/env node
/**
 * The verified POSIX install's own Ed25519 verifier (0.229,
 * sec.posix-install-macos-verifier, docs/security-invariants.md §197).
 *
 * macOS's /usr/bin/openssl (LibreSSL 3.3) cannot verify Ed25519. With no
 * openssl that can, tools/posix-installer/rem0te-install-verified.sh writes
 * out the JavaScript between its REM0TE_ED25519_JS markers and runs it under
 * /usr/bin/osascript (JavaScript for Automation). This suite takes those exact
 * lines out of the bootstrap and runs them under Node, in an empty vm context
 * (the language's builtins and nothing else), against Node's crypto.verify
 * (OpenSSL 3) on:
 *
 *   - every RFC 8032 section 7.1 Ed25519 vector (TEST 1, 2, 3, 1024 and
 *     SHA(abc)), each first re-derived here from its secret key;
 *   - several hundred random keys and messages Node signs, and each one
 *     damaged: a bit flipped in R, in S, in the key, in the message;
 *   - S = L, S + L (the malleable twin), S + 2L, S = 2^256 - 1, S = 0;
 *   - R and A that are not canonical (y >= p), "negative zero" (x = 0 with
 *     the sign bit), off the curve, of small order (all eight torsion
 *     points), and A of mixed order (a key plus a torsion point), with
 *     signatures built here that a cofactored or lenient verifier would
 *     accept and a cofactorless strict one refuses (and some that both
 *     accept);
 *   - wrong lengths, upper case and non-hex input (refused before any maths).
 *
 * It must agree with OpenSSL on every case but one class, which is listed and
 * counted: a key (A) whose encoding is not canonical. RFC 8032 section 5.1.3
 * says decoding fails for those, and this verifier refuses them; OpenSSL 3
 * decodes them leniently and can accept a signature under them. Being
 * stricter there refuses more, never less, and no signed root names such a key
 * (the release tool's keys come from Go's crypto/ed25519 key generation).
 * The PowerShell verifier in the Windows bootstrap (§204) is strict the same way.
 *
 * Proves the code, not the Mac: **this is Node's V8, not osascript's
 * JavaScriptCore, and real osascript on a real Mac has not run it.**
 *
 *   node apps/api/scripts/unit-posix-ed25519-js.mjs
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign as edSign, verify as edVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const here = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(here, '..', '..', '..');
const boot = readFileSync(path.join(ROOT, 'tools', 'posix-installer', 'rem0te-install-verified.sh'), 'utf8');

let passed = 0; const failures = [];
const check = (ok, name, detail = '') => { if (ok) { passed++; console.log(`  \x1b[32m✓\x1b[0m ${name}`); } else { failures.push(name); console.log(`  \x1b[31m✗\x1b[0m ${name}\n      ${String(detail).slice(0, 1500)}`); } };

// ── The bootstrap's own lines ───────────────────────────────────────────────
console.log('\nThe JavaScript in the bootstrap');
const OPEN = "<<'REM0TE_ED25519_JS'\n";
const CLOSE = '\nREM0TE_ED25519_JS\n';
const a = boot.indexOf(OPEN); const b = boot.indexOf(CLOSE, a);
check(a > 0 && b > a && boot.indexOf(OPEN, a + 1) < 0, 'the bootstrap carries exactly one REM0TE_ED25519_JS block');
const JS = boot.slice(a + OPEN.length, b + 1);
check(![...JS].some((c) => c.charCodeAt(0) > 0x7e || (c.charCodeAt(0) < 0x20 && c !== '\n')), 'it is plain ASCII');
const code = JS.split('\n').filter((l) => !/^\s*\/\//.test(l)).join('\n');
check(!/\brequire\b|\bimport\b|\bprocess\b|\bBuffer\b|\bconsole\b|\bObjC\b|\bApplication\b|\$\.|\$\(|\beval\b|\bFunction\(|\bdoShellScript\b/.test(code),
  'engine-agnostic: no Node, no Objective-C bridge, no Apple events, no shell, no eval (only the language)');
check(/\$\(|`/.test(JS) === false, 'nothing the shell heredoc could expand (it is quoted, and has no $( or backquote anyway)');
const ctx = vm.createContext({});
vm.runInContext(JS, ctx, { filename: 'REM0TE_ED25519_JS' });
const E = vm.runInContext('REM0TE_ED25519', ctx);
const run = vm.runInContext('run', ctx);
check(typeof E?.verify === 'function' && typeof run === 'function', 'it loads in an empty context and defines REM0TE_ED25519.verify and run(argv)');
check((code.match(/return true/g) ?? []).length === 0 && /return encode\(Q\) === sigHex\.substr\(0, 64\);\n {2}\}/.test(code),
  'one way to accept: the last line compares the encoding of [S]B - [k]A with R (no early accept)');

// ── Helpers ─────────────────────────────────────────────────────────────────
const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const le = (n) => { const o = Buffer.alloc(32); for (let i = 0; i < 32; i++) { o[i] = Number(n & 0xffn); n >>= 8n; } return o; };
const fromLe = (buf) => { let n = 0n; for (let i = buf.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(buf[i]); return n; };
const sha512 = (...parts) => createHash('sha512').update(Buffer.concat(parts)).digest();
const spki = (pub) => createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), pub]), format: 'der', type: 'spki' });
const pubOf = (k) => (k.type === 'public' ? k : createPublicKey(k)).export({ format: 'der', type: 'spki' }).subarray(12);
const fromSeed = (seed) => createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
/** OpenSSL's answer; a key it cannot even load is a refusal. */
const openssl = (pub, sig, msg) => { try { return pub.length === 32 && sig.length === 64 && edVerify(null, msg, spki(pub), sig); } catch { return false; } };
/** The bootstrap's: the digest computed as the shell computes it (SHA-512 of R || A || M), then the JavaScript. */
const digestFor = (pub, sig, msg) => sha512(sig.subarray(0, 32), pub, msg).toString('hex');
const jsVerify = (pub, sig, msg) => E.verify(pub.toString('hex'), sig.toString('hex'), digestFor(pub, sig, msg));
const viaRun = (pub, sig, msg) => run([pub.toString('hex'), sig.toString('hex'), digestFor(pub, sig, msg)]);
// Point maths for building cases (the verifier's own add/decode/encode; Node's answer is the oracle).
const ID = [0n, 1n, 1n, 0n];
const mul = (pt, k) => { let q = ID; for (let i = 255; i >= 0; i--) { q = E.add(q, q); if ((k >> BigInt(i)) & 1n) q = E.add(q, pt); } return q; };
const neg = (pt) => [(P - pt[0]) % P, pt[1], pt[2], (P - pt[3]) % P];
const enc = (pt) => Buffer.from(E.encode(pt), 'hex');
const B = E.base;
/** A raw encoding: y (any value below 2^255) and the sign bit. */
const raw = (y, sign = 0n) => le(y | (sign << 255n));
function isNegZeroOrBig(pub) {
  const n = fromLe(pub); const y = n & ((1n << 255n) - 1n); const sign = n >> 255n;
  if (y >= P) return true;
  return sign === 1n && (y === 1n || y === P - 1n); // x = 0 with the sign bit: "negative zero"
}

const cases = []; // [pub, sig, msg, label]
const add = (pub, sig, msg, label) => cases.push([Buffer.from(pub), Buffer.from(sig), Buffer.from(msg), label]);

// ── RFC 8032 section 7.1 ────────────────────────────────────────────────────
console.log('\nRFC 8032 section 7.1');
const RFC = [
  // TEST 1
  ['TEST 1', '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
    '',
    'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'],
  // TEST 2
  ['TEST 2', '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb', '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
    '72',
    '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00'],
  // TEST 3
  ['TEST 3', 'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7', 'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
    'af82',
    '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a'],
  // TEST 1024
  ['TEST 1024', 'f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5', '278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e',
    [
      '08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d8',
      '79de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc',
      '1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4feba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e',
      '06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbefefd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7',
      'aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed185ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2',
      'd17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270',
      '88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b07',
      '07e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128bab27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51a',
      'ddd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429ec96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb7',
      '51fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8',
      'ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34dff7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08',
      'd78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e4',
      '88acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a32ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e',
      '6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5fb93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b5',
      '0d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d',
      'b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0',
    ].join(''),
    '0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03'],
  // TEST SHA(abc)
  ['TEST SHA(abc)', '833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42', 'ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf',
    'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
    'dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704'],
];
for (const [name, sk, pk, msg, sig] of RFC) {
  const k = fromSeed(Buffer.from(sk, 'hex'));
  const m = Buffer.from(msg, 'hex');
  const derived = pubOf(k).toString('hex') === pk && edSign(null, m, k).toString('hex') === sig;
  const ok = jsVerify(Buffer.from(pk, 'hex'), Buffer.from(sig, 'hex'), m) && openssl(Buffer.from(pk, 'hex'), Buffer.from(sig, 'hex'), m);
  check(derived && ok, `${name}: the vector re-derived from its secret key, and both verifiers accept it`);
  add(Buffer.from(pk, 'hex'), Buffer.from(sig, 'hex'), m, `RFC 8032 ${name}`);
}
const kat = /KAT_PUB=([0-9a-f]{64})\nKAT_SIG=([0-9a-f]{128})\n/.exec(boot);
check(kat && kat[1] === RFC[1][2] && kat[2] === RFC[1][4], "the bootstrap's own known answer is RFC 8032 TEST 2");

// ── Random keys and messages, and each one damaged ──────────────────────────
const N = Number(process.env.ED25519_RANDOM ?? 400);
const LENS = [0, 1, 2, 31, 32, 33, 63, 64, 65, 127, 128, 255, 1000, 4096];
const keys = [];
for (let i = 0; i < N; i++) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pub = pubOf(publicKey);
  const m = randomBytes(LENS[i % LENS.length]);
  const s = edSign(null, m, privateKey);
  if (i < 8) keys.push({ pub, privateKey, m, s });
  add(pub, s, m, `random ${i} (${m.length}-byte message)`);
  const bit = (buf, at) => { const c = Buffer.from(buf); c[at % c.length] ^= 1 << (i % 8); return c; };
  switch (i % 4) {
    case 0: add(pub, bit(s, i % 32), m, `random ${i}: bit flipped in R`); break;
    case 1: add(pub, bit(s, 32 + (i % 32)), m, `random ${i}: bit flipped in S`); break;
    case 2: add(bit(pub, i % 32), s, m, `random ${i}: bit flipped in the key`); break;
    default: if (m.length) add(pub, s, bit(m, i), `random ${i}: bit flipped in the message`); else add(pub, s, Buffer.from([0]), `random ${i}: a byte added to an empty message`);
  }
}

// ── S out of range ──────────────────────────────────────────────────────────
for (const { pub, m, s } of keys.slice(0, 4)) {
  const S = fromLe(s.subarray(32));
  const R = s.subarray(0, 32);
  for (const [v, why] of [[L, 'S = L'], [S + L, 'S + L, the malleable twin'], [S + 2n * L, 'S + 2L'], [(1n << 256n) - 1n, 'S = 2^256 - 1'], [0n, 'S = 0'], [L - 1n, 'S = L - 1']]) {
    if (v < (1n << 256n)) add(pub, Buffer.concat([R, le(v)]), m, why);
  }
}

// ── Small order, mixed order, not canonical, off the curve ──────────────────
// The eight torsion points: multiples of one of order 8. A point of order 8
// is [L]X for any X whose order has an 8 in it; try y = 2, 3, ... until one decodes.
let T8 = null;
for (let y = 2n; !T8; y++) {
  const X = E.decode(raw(y).toString('hex'));
  if (!X) continue;
  const t = mul(X, L);
  if (E.encode(mul(t, 4n)) !== E.encode(ID)) T8 = t; // order 8 exactly
}
const torsion = Array.from({ length: 8 }, (_, j) => mul(T8, BigInt(j)));
check(new Set(torsion.map((t) => E.encode(t))).size === 8 && E.encode(mul(T8, 8n)) === E.encode(ID), 'found the eight small-order points');
/** A signature valid under the cofactorless equation for key encoding A (decoding to point Apt), any message. */
function forgeSmallOrder(Aenc, Apt, msg, Renc = null) {
  for (let tries = 0; tries < 400; tries++) {
    const S = BigInt(`0x${randomBytes(32).toString('hex')}`) % L;
    const j = BigInt(tries % 8);
    // R = [S]B - [j]A; valid when k = H(R || A || M) agrees with j on A's order.
    const Rpt = E.add(mul(B, S), neg(mul(Apt, j)));
    const R = Renc ?? enc(Rpt);
    const k = fromLe(sha512(R, Aenc, msg)) % L;
    if (E.encode(mul(Apt, k)) === E.encode(mul(Apt, j))) return Buffer.concat([R, le(S)]);
  }
  return null;
}
const msg0 = Buffer.from('rem0te small-order message');
for (let j = 0; j < 8; j++) {
  const A = enc(torsion[j]);
  const sig = forgeSmallOrder(A, torsion[j], msg0);
  add(A, sig, msg0, `small-order key ${j} (canonical), a signature valid under the cofactorless equation`);
  add(A, Buffer.concat([sig.subarray(0, 32), le((fromLe(sig.subarray(32)) + 1n) % L)]), msg0, `small-order key ${j}, S + 1`);
}
// Small-order R with a real key: S = 0 and R = -[k]A would need k = 0; these are refusals both ways, but they exercise decoding R.
for (let j = 0; j < 8; j++) add(keys[0].pub, Buffer.concat([enc(torsion[j]), le(0n)]), keys[0].m, `small-order R ${j}, S = 0, real key`);
// The identity as A and R, S = 0: [0]B - [k]O = O, so valid in every cofactorless verifier.
add(enc(ID), Buffer.concat([enc(ID), le(0n)]), msg0, 'A = R = the identity, S = 0');
// Not canonical: y >= p. For y = p + 1 (the identity), y = p (a point of order 4) and the
// x = 0 points with the sign bit set ("negative zero"), as A and as R.
const nonCanon = [
  [raw(P + 1n), ID, 'the identity as y = p + 1'],
  [raw(1n, 1n), ID, 'the identity with the sign bit (negative zero)'],
  [raw(P - 1n, 1n), torsion[4], 'the order-2 point with the sign bit (negative zero)'],
  [raw(P), E.decode(raw(0n).toString('hex')), 'a point of order 4 as y = p'],
  [raw(P, 1n), E.decode(raw(0n, 1n).toString('hex')), 'the other order-4 point as y = p, sign bit set'],
];
for (const [Aenc, Apt, why] of nonCanon) {
  const sig = forgeSmallOrder(Aenc, Apt, msg0);
  add(Aenc, sig, msg0, `A not canonical: ${why}, with a signature a lenient decoder accepts`);
  // As R: the same point's canonical encoding is what [S]B - [k]A would give.
  add(enc(ID), Buffer.concat([Aenc, le(0n)]), msg0, `R not canonical: ${why}, A = identity, S = 0`);
}
for (let y = P + 2n; y < (1n << 255n); y += 3n) { add(raw(y), keys[1].s, keys[1].m, `A not canonical: y = p + ${y - P}`); add(keys[1].pub, Buffer.concat([raw(y), keys[1].s.subarray(32)]), keys[1].m, `R not canonical: y = p + ${y - P}`); }
// Off the curve: y for which no x exists.
let offs = 0;
for (let y = 2n; offs < 6; y++) {
  if (E.decode(raw(y).toString('hex')) !== null) continue;
  offs++;
  add(raw(y), keys[2].s, keys[2].m, `A off the curve (y = ${y})`);
  add(keys[2].pub, Buffer.concat([raw(y), keys[2].s.subarray(32)]), keys[2].m, `R off the curve (y = ${y})`);
}
// Mixed order: A' = A + T for a key whose scalar we know. Signed here (RFC 8032 5.1.6 with
// A' in the hash); valid cofactorlessly only when [k]T is the identity.
{
  const seed = randomBytes(32);
  const hs = sha512(seed);
  const h = Buffer.from(hs.subarray(0, 32)); h[0] &= 248; h[31] &= 127; h[31] |= 64;
  const aS = fromLe(h);
  const Apt = mul(B, aS);
  check(enc(Apt).equals(pubOf(fromSeed(seed))), '(the scalar derived here gives Node\'s public key)');
  let valid = 0, invalid = 0;
  for (let t = 1; t < 8 && (valid < 4 || invalid < 8); t++) {
    const T = torsion[t];
    const A2 = enc(E.add(Apt, T));
    for (let tries = 0; tries < 64 && (valid < 4 || invalid < 8); tries++) {
      const r = BigInt(`0x${randomBytes(32).toString('hex')}`) % L;
      const R = enc(mul(B, r));
      const m = Buffer.from(`mixed ${t} ${tries}`);
      const k = fromLe(sha512(R, A2, m)) % L;
      const S = (r + k * aS) % L;
      const cofactorlessOk = E.encode(mul(T, k)) === E.encode(ID);
      if (cofactorlessOk && valid < 4) { valid++; add(A2, Buffer.concat([R, le(S)]), m, `mixed-order key (A + T${t}), [k]T = O: valid cofactorlessly`); }
      if (!cofactorlessOk && invalid < 8) { invalid++; add(A2, Buffer.concat([R, le(S)]), m, `mixed-order key (A + T${t}), [k]T != O: valid only cofactored`); }
    }
  }
}

// ── Every case: the bootstrap's verifier against OpenSSL ────────────────────
console.log(`\n${cases.length} cases against Node's crypto.verify (${process.versions.openssl ? `OpenSSL ${process.versions.openssl}` : 'OpenSSL'})`);
const t0 = process.hrtime.bigint();
const results = cases.map(([pub, sig, msg, label]) => ({ label, pub, js: jsVerify(pub, sig, msg), ossl: openssl(pub, sig, msg) }));
const ms = Number(process.hrtime.bigint() - t0) / 1e6 / cases.length;
const agree = results.filter((r) => r.js === r.ossl);
const lenient = results.filter((r) => r.js === false && r.ossl === true && isNegZeroOrBig(r.pub));
const wrong = results.filter((r) => r.js !== r.ossl && !lenient.includes(r));
check(wrong.length === 0, `agrees with OpenSSL on ${agree.length} of ${cases.length}; the other ${lenient.length} are listed next (about ${ms.toFixed(1)} ms a verification here)`,
  wrong.map((r) => `${r.label}: js ${r.js}, openssl ${r.ossl}`).join('; '));
check(lenient.length > 0 && lenient.every((r) => /^A not canonical/.test(r.label)),
  `every disagreement is a key that is not canonical, which OpenSSL accepts and RFC 8032 5.1.3 refuses: ${[...new Set(lenient.map((r) => r.label.replace(/, with.*/, '')))].join('; ')}`,
  lenient.map((r) => r.label).join('; '));
check(results.filter((r) => /^(A|R) not canonical|off the curve|S = L$|S \+ L|S \+ 2L|2\^256/.test(r.label)).every((r) => r.js === false), 'refused: every non-canonical A and R, every point off the curve, every S >= L');
check(results.filter((r) => /^RFC 8032|^random \d+ \(/.test(r.label)).every((r) => r.js === true), `accepted: every RFC 8032 vector and all ${N} genuine random signatures`);
const counts = { valid: results.filter((r) => r.js).length, invalid: results.filter((r) => !r.js).length };
check(counts.valid > N && counts.invalid > N / 2, `${counts.valid} accepted, ${counts.invalid} refused`);
check(results.some((r) => /^small-order key \d \(canonical\)/.test(r.label) && r.js && r.ossl) && results.some((r) => /\[k\]T = O/.test(r.label) && r.js && r.ossl)
  && results.filter((r) => /valid only cofactored/.test(r.label)).every((r) => !r.js && !r.ossl) && results.some((r) => /valid only cofactored/.test(r.label)),
'cofactorless, as OpenSSL: small-order and mixed-order keys accepted only where [S]B - [k]A = R exactly, refused where only the cofactored equation holds');

// ── The osascript entry point and hostile input ─────────────────────────────
console.log('\nrun(argv), as osascript calls it, and input that is not three hex strings');
{
  const [pk, sg, mg] = [Buffer.from(RFC[1][2], 'hex'), Buffer.from(RFC[1][4], 'hex'), Buffer.from(RFC[1][3], 'hex')];
  const h = digestFor(pk, sg, mg);
  check(viaRun(pk, sg, mg) === 'rem0te-ed25519: valid', 'a valid signature prints exactly "rem0te-ed25519: valid"');
  const bad = Buffer.from(sg); bad[63] ^= 1;
  check(viaRun(pk, bad, mg) === 'rem0te-ed25519: invalid', 'a damaged one prints "rem0te-ed25519: invalid"');
  const p = pk.toString('hex'), s = sg.toString('hex');
  const hostile = [
    [], [p, s], [p, s, h, 'extra'], [p.toUpperCase(), s, h], [p, s.toUpperCase(), h], [p, s, h.toUpperCase()], [p.slice(2), s, h], [p, s.slice(2), h], [p, s, h.slice(2)],
    [`${p}00`, s, h], [p, `${s}00`, h], [p, s, `${h}00`], [p.replace(/.$/, 'g'), s, h], [` ${p.slice(1)}`, s, h], [p, s, `0x${h.slice(2)}`],
    [null, s, h], [p, 7, h], [{ length: 64 }, s, h], [p, s, h.replace(/^../, '-1')],
  ];
  check(hostile.every((argv) => run(argv) === 'rem0te-ed25519: invalid') && run(null) === 'rem0te-ed25519: invalid' && run(undefined) === 'rem0te-ed25519: invalid',
    `${hostile.length + 2} malformed argument lists (wrong count, upper case, wrong length, non-hex, not strings): all "invalid", none throws`);
}

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
console.log("Node's V8, not osascript's JavaScriptCore: real osascript on a real Mac has not run this.");
