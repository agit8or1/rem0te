#!/usr/bin/env node
// Tests for session recording (0.262, §265, rec.*), run against dist:
//
//   node apps/api/scripts/unit-session-recording.mjs
//
// The pure rules in src/session-recordings/recording-format.ts, the
// statement verifier in src/actions/device-result.ts, the encrypted store in
// src/session-recordings/recording-store.ts (a temporary directory), the
// secret rule for SESSION_RECORDING_KEY and the capability's defaults. The
// agent's own bytes: tools/windows-installer/internal/recording/testdata/
// vector.json, written by the Go package's TestVector, is verified here with
// the portal's code, so the two sides are tested against each other. No
// database, no portal, no network.

import { createRequire } from 'node:module';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, randomBytes } from 'node:crypto';
import { deviceKey, signStatement } from './lib/device-sign.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const F = require(join(dist, 'session-recordings', 'recording-format.js'));
const { RecordingStore } = require(join(dist, 'session-recordings', 'recording-store.js'));
const DR = require(join(dist, 'actions', 'device-result.js'));
const SR = require(join(dist, 'config', 'secret-rules.js'));
const C = require(join(dist, 'rbac', 'capabilities.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const sha = (b) => createHash('sha256').update(b).digest('hex');
const PREFIX = { start: 'rem0te-device-recording-start-v1\n', segment: 'rem0te-device-recording-segment-v1\n', end: 'rem0te-device-recording-end-v1\n' };
const REC = 'clrec0000000000000000001';

const jpeg = (tag, n = 40) => { const b = Buffer.alloc(n, tag); b[0] = 0xff; b[1] = 0xd8; b[n - 2] = 0xff; b[n - 1] = 0xd9; return b; };
function segment(frames) {
  const parts = [F.SEGMENT_MAGIC];
  for (const [off, j] of frames) { const h = Buffer.alloc(8); h.writeUInt32BE(off, 0); h.writeUInt32BE(j.length, 4); parts.push(h, j); }
  return Buffer.concat(parts);
}

// ── The segment format ──────────────────────────────────────────────────────
{
  const body = segment([[0, jpeg(1)], [500, jpeg(2, 60)], [1500, jpeg(3)]]);
  const framed = Buffer.concat([Buffer.from([9]), body, Buffer.from([8])]);
  const view = F.recordingSegmentView(framed.subarray(1, framed.length - 1));
  check('accept only the exact uploaded byte range', Buffer.isBuffer(view) && view.equals(body));
  for (const other of [null, '', 'binary', [1, 2], { length: 5 }, body.toJSON(), new Uint8Array(3), Object.create(Buffer.prototype)]) {
    check('refuse non-Buffer uploads, including prototype imitations', F.recordingSegmentView(other) === null);
  }
  const d = F.decodeSegment(body);
  check('a well-formed segment decodes', d.ok && d.frames.length === 3 && d.frames[1].offsetMs === 500 && d.frames[1].length === 60);
  const bad = {
    'another magic': Buffer.concat([Buffer.from('R0SEG2\n'), body.subarray(7)]),
    'cut short': body.subarray(0, body.length - 3),
    'empty': F.SEGMENT_MAGIC,
    'offset going back': segment([[500, jpeg(1)], [100, jpeg(2)]]),
    'not a JPEG': segment([[0, Buffer.from('not a jpeg at all')]]),
    'a frame over the cap': (() => { const h = Buffer.alloc(8); h.writeUInt32BE(0, 0); h.writeUInt32BE(F.MAX_FRAME_BYTES + 1, 4); return Buffer.concat([F.SEGMENT_MAGIC, h, Buffer.alloc(16)]); })(),
  };
  for (const [n, b] of Object.entries(bad)) check(`a segment with ${n} is refused`, !F.decodeSegment(b).ok);
  check('a segment over 4 MiB is refused', !F.decodeSegment(Buffer.alloc(F.MAX_SEGMENT_BYTES + 1)).ok);

  const st = { schema: 'rem0te-recording-segment/1', recordingId: REC, seq: 0, sha256: sha(body), prevSha256: 'a'.repeat(64), bytes: body.length, frames: 3, startMs: 0, endMs: 1500 };
  check('the body agrees with its statement', F.segmentAgrees(st, body) === null);
  check('another sha256: refused', F.segmentAgrees({ ...st, sha256: 'b'.repeat(64) }, body) !== null);
  check('another size: refused', F.segmentAgrees({ ...st, bytes: body.length + 1 }, body) !== null);
  check('another frame count: refused', F.segmentAgrees({ ...st, frames: 2 }, body) !== null);
  check('another span: refused', F.segmentAgrees({ ...st, endMs: 1400 }, body) !== null);
}

// ── The chain ───────────────────────────────────────────────────────────────
{
  const chain = { segmentCount: 2, lastSha256: 'c'.repeat(64) };
  const st = (seq, prev, s = 'd'.repeat(64)) => ({ seq, prevSha256: prev, sha256: s });
  check('the next segment, chained to the last: next', F.chainVerdict(st(2, 'c'.repeat(64)), chain, null).kind === 'next');
  check('the next seq, not chained: conflict (chain_broken)', (() => { const v = F.chainVerdict(st(2, 'e'.repeat(64)), chain, null); return v.kind === 'conflict' && v.reason === 'chain_broken'; })());
  check('a later seq: gap', F.chainVerdict(st(4, 'c'.repeat(64)), chain, null).kind === 'gap');
  check('an earlier seq with the stored bytes: a duplicate (a retried upload)', F.chainVerdict(st(1, 'x', 'f'.repeat(64)), chain, 'f'.repeat(64)).kind === 'duplicate');
  check('an earlier seq with other bytes: conflict (chain_conflict)', (() => { const v = F.chainVerdict(st(1, 'x', 'f'.repeat(64)), chain, '0'.repeat(64)); return v.kind === 'conflict' && v.reason === 'chain_conflict'; })());
}

// ── The end: complete only when proven ──────────────────────────────────────
{
  const r = { state: 'RECORDING', incompleteReason: null, keyChanged: false, segmentCount: 3, frameCount: 40, lastSha256: 'a'.repeat(64) };
  const end = { reason: 'session_ended', segments: 3, lastSha256: 'a'.repeat(64), dropped: 0 };
  const v = (rr, ee) => F.stateAfterEnd({ ...r, ...rr }, { ...end, ...ee });
  check('whole chain, session ended, counts agree: COMPLETE', v({}, {}).state === 'COMPLETE');
  check('another end reason: INCOMPLETE with that reason', v({}, { reason: 'notice_lost' }).incompleteReason === 'notice_lost');
  check('the end names more segments than arrived: INCOMPLETE end_mismatch', v({}, { segments: 4 }).incompleteReason === 'end_mismatch');
  check('the end names another last hash: INCOMPLETE end_mismatch', v({}, { lastSha256: 'b'.repeat(64) }).incompleteReason === 'end_mismatch');
  check('dropped frames: INCOMPLETE dropped_frames', v({}, { dropped: 1 }).incompleteReason === 'dropped_frames');
  check('no frames: INCOMPLETE no_frames', v({ segmentCount: 0, frameCount: 0 }, { segments: 0 }).incompleteReason === 'no_frames');
  check('a changed key: never COMPLETE', v({ keyChanged: true }, {}).incompleteReason === 'device_key_changed');
  check('already incomplete keeps its first reason', (() => { const x = v({ state: 'INCOMPLETE', incompleteReason: 'gap' }, {}); return x.state === 'INCOMPLETE' && x.incompleteReason === 'gap'; })());
  check('every reason has words', [...F.END_REASONS, 'gap', 'chain_broken', 'chain_conflict', 'verification_failed', 'end_mismatch', 'dropped_frames', 'no_frames', 'device_key_changed', 'size_limit', 'no_end'].filter((k) => k !== 'session_ended').every((k) => typeof F.REASON_WORDS[k] === 'string'));
}

// ── The setting and the decision ────────────────────────────────────────────
{
  check('off records nothing', !F.shouldRecord('off', false).record);
  check('all records an attended session', F.shouldRecord('all', true).record);
  check('unattended does not record an attended session', (() => { const d = F.shouldRecord('unattended', true); return !d.record && d.reason === 'attended'; })());
  check('unattended records an unattributed or ambiguous session', F.shouldRecord('unattended', false).record && F.shouldRecord('unattended', null).record);
  check('a setting in bounds', F.validSetting({ mode: 'all', retentionDays: 90, fps: 1 }) && F.validSetting({ mode: 'unattended', retentionDays: 7, fps: 5 }) && F.validSetting({ mode: 'off', retentionDays: 400, fps: 1 }));
  check('settings out of bounds are refused', ![{ mode: 'on', retentionDays: 90, fps: 1 }, { mode: 'all', retentionDays: 6, fps: 1 }, { mode: 'all', retentionDays: 401, fps: 1 }, { mode: 'all', retentionDays: 90, fps: 0 }, { mode: 'all', retentionDays: 90, fps: 6 }, { mode: 'all', retentionDays: 90.5, fps: 1 }].some((x) => F.validSetting(x)));
  check('retention defaults to 90 days', F.RETENTION_DEFAULT === 90);
}

// ── Signatures: domain separation, the trusted key, the agent's own bytes ───
{
  const k = deviceKey(), other = deviceKey();
  const start = { schema: 'rem0te-recording-start/1', rustdeskId: '123456789', deviceSecretSha256: 'a'.repeat(64), nonce: '0'.repeat(32), startedAt: '2026-12-22T10:00:00.000Z', remoteSessions: 1, agentVersion: '0.262.0' };
  const env = signStatement(k, 'scan', start, { prefix: PREFIX.start });
  const o = DR.openRecordingStatement('start', env, k.key);
  check('a start statement verifies under its key and prefix', o.ok && F.parseStart(o.bytes).ok);
  check('the same bytes as a segment or an end: refused (domain separation)', !DR.openRecordingStatement('segment', env, k.key).ok && !DR.openRecordingStatement('end', env, k.key).ok);
  check('signed under the Windows scan prefix: refused', !DR.openRecordingStatement('start', signStatement(k, 'scan', start), k.key).ok);
  check('another key than the trusted one: recording_wrong_key', DR.openRecordingStatement('start', env, other.key).code === 'recording_wrong_key');
  check('a forger naming the trusted key: the signature does not verify', DR.openRecordingStatement('start', signStatement(other, 'scan', start, { prefix: PREFIX.start, claimKey: k.key }), k.key).code === 'recording_signature_invalid');
  check('the claimed key is only a candidate', DR.recordingClaimedKey(env) === k.key && DR.recordingClaimedKey({ x: 1 }) === null);
  check('an unknown field in a statement: refused', !F.parseStart(Buffer.from(JSON.stringify({ ...start, extra: 1 }))).ok);

  const vec = JSON.parse(readFileSync(join(here, '..', '..', '..', 'tools', 'windows-installer', 'internal', 'recording', 'testdata', 'vector.json'), 'utf8'));
  const so = DR.openRecordingStatement('start', vec.start, vec.key);
  const sp = so.ok ? F.parseStart(so.bytes) : { ok: false };
  check('the Go agent\'s start statement verifies and parses here', so.ok && sp.ok);
  let chain = { segmentCount: 0, lastSha256: so.ok ? F.sha256Hex(so.bytes) : '' };
  let frames = 0;
  for (const s of vec.segments) {
    const op = DR.openRecordingStatement('segment', s.signed, vec.key);
    const p = op.ok ? F.parseSegment(op.bytes) : { ok: false };
    const body = Buffer.from(s.body, 'base64');
    check(`the Go agent's segment ${chain.segmentCount} verifies, agrees with its body and continues the chain`,
      op.ok && p.ok && F.segmentAgrees(p.statement, body) === null && F.chainVerdict(p.statement, chain, null).kind === 'next');
    if (p.ok) { chain = { segmentCount: chain.segmentCount + 1, lastSha256: p.statement.sha256 }; frames += p.statement.frames; }
  }
  const eo = DR.openRecordingStatement('end', vec.end, vec.key);
  const ep = eo.ok ? F.parseEnd(eo.bytes) : { ok: false };
  check('the Go agent\'s end statement verifies, and the recording it closes is COMPLETE',
    ep.ok && F.stateAfterEnd({ state: 'RECORDING', incompleteReason: null, keyChanged: false, segmentCount: chain.segmentCount, frameCount: frames, lastSha256: chain.lastSha256 }, ep.statement).state === 'COMPLETE');
  check('the Go agent\'s segment fails as an end statement', !DR.openRecordingStatement('end', vec.segments[0].signed, vec.key).ok);
}

// ── The store: encrypted, bound to its place, refuses tampering ─────────────
{
  const dir = mkdtempSync(join(tmpdir(), 'rec-store-'));
  try {
    const key = randomBytes(32).toString('hex');
    const st = new RecordingStore(dir, key);
    check('configured: available', st.available && st.unavailableReason() === null);
    check('unconfigured: unavailable, and says why', !new RecordingStore(undefined, key).available && /SESSION_RECORDING_DIR/.test(new RecordingStore(undefined, key).unavailableReason()) && !new RecordingStore(dir, undefined).available && !new RecordingStore('relative/path', key).available);
    const body = segment([[0, jpeg(7, 300)]]);
    const s = sha(body);
    await st.write(REC, 0, s, body);
    const files = readdirSync(join(dir, REC));
    const raw = readFileSync(join(dir, REC, files[0]));
    check('one file, encrypted (the JPEG bytes are not in it)', files.length === 1 && raw.subarray(0, 6).toString() === 'R0ENC1' && !raw.includes(jpeg(7, 300).subarray(0, 64)));
    check('it reads back', (await st.read(REC, 0, s)).equals(body));
    let refused = false;
    try { await new RecordingStore(dir, randomBytes(32).toString('hex')).read(REC, 0, s); } catch { refused = true; }
    check('another key cannot read it', refused);
    const t = Buffer.from(raw); t[20] ^= 1; writeFileSync(join(dir, REC, files[0]), t);
    refused = false;
    try { await st.read(REC, 0, s); } catch { refused = true; }
    check('a flipped bit is refused (GCM)', refused);
    writeFileSync(join(dir, REC, files[0]), raw);
    // The same ciphertext presented as another recording's segment does not authenticate.
    const other = 'clrec0000000000000000002';
    await st.write(other, 0, s, body);
    const otherFile = join(dir, other, readdirSync(join(dir, other))[0]);
    writeFileSync(otherFile, raw);
    refused = false;
    try { await st.read(other, 0, s); } catch { refused = true; }
    check('a segment copied into another recording does not decrypt (bound by its associated data)', refused);
    refused = false;
    try { await st.write('../escape0000000000000', 0, s, body); } catch { refused = true; }
    check('a recording id that is not an id never becomes a path', refused);
    await st.remove(REC);
    check('remove takes the whole recording', !readdirSync(dir).includes(REC));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// ── The key's secret rule ────────────────────────────────────────────────────
{
  const base = { JWT_SECRET: 'j'.repeat(8) + randomBytes(24).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(24).toString('hex'), ENCRYPTION_KEY: randomBytes(32).toString('hex') };
  const probs = (k) => SR.secretProblems({ ...base, SESSION_RECORDING_KEY: k }).filter((p) => p.path === 'SESSION_RECORDING_KEY');
  check('unset is allowed (recording storage then unavailable)', probs(undefined).length === 0 && probs('').length === 0);
  check('64 random hex: accepted', probs(randomBytes(32).toString('hex')).length === 0);
  check('not 64 hex, zeros, or repetitive: refused', probs('abc').length === 1 && probs('0'.repeat(64)).length === 1 && probs('ab'.repeat(32)).length === 1);
  check('the ENCRYPTION_KEY reused: refused', probs(base.ENCRYPTION_KEY).length === 1);
}

// ── The capability ───────────────────────────────────────────────────────────
{
  check('sessions:recordings:view exists', C.CAP.RECORDINGS_VIEW === 'sessions:recordings:view');
  check('a Business Owner and a Platform Admin hold it', C.hasCapability({ roleType: 'BUSINESS_OWNER' }, 'sessions:recordings:view') && C.hasCapability({ isPlatformAdmin: true }, 'sessions:recordings:view'));
  check('a new Business User does not', !C.DEFAULT_BUSINESS_USER_CAPABILITIES.includes('sessions:recordings:view') && !C.hasCapability({ roleType: 'BUSINESS_USER', capabilities: ['computers:view'] }, 'sessions:recordings:view'));
  check('it can be granted', C.sanitizeCapabilities(['sessions:recordings:view']).length === 1 && C.CAPABILITY_GROUPS.some((g) => g.items.some((i) => i.key === 'sessions:recordings:view' && i.label === 'View session recordings')));
  check('no legacy role produces it', Object.values(C.LEGACY_ROLE_CAPABILITIES).every((l) => !l.includes('sessions:recordings:view')));
}

console.log(`unit-session-recording: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
