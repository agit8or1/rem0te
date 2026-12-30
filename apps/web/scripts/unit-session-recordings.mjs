#!/usr/bin/env node
// The session recording player's pure parts (0.262, §265):
//
//   node --experimental-strip-types --no-warnings apps/web/scripts/unit-session-recordings.mjs
//
// 1. parseSegment (lib/session-recordings.ts, what the player runs in the
//    browser) accepts and refuses exactly what the API's decodeSegment
//    (apps/api/src/session-recordings/recording-format.ts) does, with the
//    same frame offsets and positions, over well-formed and broken segments.
// 2. frameAt picks the last frame at or before a time.
// 3. chainLooksWhole, timelineLength, clock and the state badge's words:
//    every state is a word, an incomplete one says why, an unknown state is
//    "Not known", never complete.
// 4. From the source: the player revokes its object URLs, asks for a grant
//    before reading a segment, never refetches the grant, and says "not
//    video; no audio".

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const WEB = join(here, '..');
const API = join(WEB, '..', 'api');
const lib = await import(pathToFileURL(join(WEB, 'lib', 'session-recordings.ts')).href);
const api = await import(pathToFileURL(join(API, 'src', 'session-recordings', 'recording-format.ts')).href);

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };

const jpeg = (n, fill = 1) => Buffer.concat([Buffer.from([0xff, 0xd8]), Buffer.alloc(Math.max(0, n - 4), fill), Buffer.from([0xff, 0xd9])]);
const frame = (off, body) => { const h = Buffer.alloc(8); h.writeUInt32BE(off, 0); h.writeUInt32BE(body.length, 4); return Buffer.concat([h, body]); };
const seg = (...frames) => Buffer.concat([Buffer.from('R0SEG1\n', 'latin1'), ...frames]);
const ab = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.length);

// ── 1. The same verdicts as the server ───────────────────────────────────────
const cases = {
  'one frame': seg(frame(0, jpeg(10))),
  'three frames': seg(frame(0, jpeg(10)), frame(500, jpeg(20, 2)), frame(1000, jpeg(30, 3))),
  'equal offsets': seg(frame(100, jpeg(10)), frame(100, jpeg(10))),
  'offset goes back': seg(frame(500, jpeg(10)), frame(400, jpeg(10))),
  'no magic': Buffer.concat([Buffer.from('R0SEG2\n'), frame(0, jpeg(10))]),
  'magic only': Buffer.from('R0SEG1\n', 'latin1'),
  'short header': Buffer.concat([seg(frame(0, jpeg(10))), Buffer.from([0, 0, 0])]),
  'length past the end': (() => { const b = seg(frame(0, jpeg(10))); b.writeUInt32BE(99, 11); return b; })(),
  'zero length': (() => { const h = Buffer.alloc(8); return seg(h); })(),
  'not a JPEG': seg(frame(0, Buffer.from('not a jpeg at all'))),
  'missing EOI': seg(frame(0, Buffer.concat([Buffer.from([0xff, 0xd8]), Buffer.alloc(8)]))),
  'frame over 900 KiB': seg(frame(0, jpeg(900 * 1024 + 1))),
  'frame at 900 KiB': seg(frame(0, jpeg(900 * 1024))),
  '601 frames': seg(...Array.from({ length: 601 }, (_, i) => frame(i * 200, jpeg(6)))),
  '600 frames': seg(...Array.from({ length: 600 }, (_, i) => frame(i * 200, jpeg(6)))),
  'over 4 MiB': seg(...Array.from({ length: 5 }, (_, i) => frame(i, jpeg(900 * 1024)))),
};
for (const [name, b] of Object.entries(cases)) {
  const mine = lib.parseSegment(ab(b));
  const theirs = api.decodeSegment(b);
  const same = mine.ok === theirs.ok && (!mine.ok || JSON.stringify(mine.frames) === JSON.stringify(theirs.frames));
  check(`parseSegment agrees with the API's decodeSegment: ${name}`, same, `player ${JSON.stringify(mine).slice(0, 120)} / api ${JSON.stringify(theirs).slice(0, 120)}`);
}
{
  const b = cases['three frames'];
  const p = lib.parseSegment(ab(b));
  check('frames point at their JPEG bytes', p.ok && p.frames.every((f) => b[f.start] === 0xff && b[f.start + 1] === 0xd8 && b[f.start + f.length - 1] === 0xd9) && p.frames.map((f) => f.offsetMs).join() === '0,500,1000');
  // A DataView over an offset slice: the parser reads from the buffer it is given.
  const big = Buffer.concat([Buffer.alloc(13, 9), b]);
  check('parses an ArrayBuffer of exactly the segment', lib.parseSegment(ab(big.subarray(13))).ok);
}

// ── 2. frameAt ───────────────────────────────────────────────────────────────
const offs = [0, 500, 1000, 4000];
check('frameAt: before the first frame is -1', lib.frameAt(offs, -1) === -1);
check('frameAt: exact', lib.frameAt(offs, 500) === 1);
check('frameAt: between holds the earlier frame', lib.frameAt(offs, 3999) === 2);
check('frameAt: after the last is the last', lib.frameAt(offs, 99_999) === 3);
check('frameAt: none', lib.frameAt([], 10) === -1);

// ── 3. The rest ──────────────────────────────────────────────────────────────
const a = 'a'.repeat(64), b2 = 'b'.repeat(64), c = 'c'.repeat(64);
check('chainLooksWhole: a chain', lib.chainLooksWhole([{ seq: 0, sha256: a, prevSha256: 'x' }, { seq: 1, sha256: b2, prevSha256: a }]).whole);
check('chainLooksWhole: a hole', !lib.chainLooksWhole([{ seq: 0, sha256: a, prevSha256: 'x' }, { seq: 2, sha256: b2, prevSha256: a }]).whole);
check('chainLooksWhole: a broken link', !lib.chainLooksWhole([{ seq: 0, sha256: a, prevSha256: 'x' }, { seq: 1, sha256: b2, prevSha256: c }]).whole);
check('timelineLength: the measured duration when longer', lib.timelineLength(60_000, [{ endMs: 30_000 }], 2) === 60_000);
check('timelineLength: the last frame plus one frame', lib.timelineLength(null, [{ endMs: 30_000 }], 2) === 30_500);
check('clock', lib.clock(7_000) === '0:07' && lib.clock(245_000) === '4:05' && lib.clock(3_723_000) === '1:02:03');
const words = ['RECORDING', 'COMPLETE', 'INCOMPLETE', 'EXPIRED', 'DELETED'].map((s) => lib.recordingBadge(s, s === 'INCOMPLETE' ? 'gap' : null));
check('every state is a word', JSON.stringify(words.map((w) => w.label)) === JSON.stringify(['Recording', 'Complete', 'Incomplete — segment missing', 'Expired', 'Deleted']), JSON.stringify(words));
check('an unknown state is "Not known", never complete', lib.recordingBadge('SOMETHING').label === 'Not known' && lib.recordingBadge('SOMETHING').tone !== 'success');
check('an unknown incomplete reason is still said', lib.recordingBadge('INCOMPLETE', 'brand_new_reason').label === 'Incomplete — brand new reason');
const reasons = Object.keys(api.REASON_WORDS).filter((r) => r !== 'unknown');
check('every reason the API words has short words here', reasons.every((r) => lib.INCOMPLETE_SHORT[r]), reasons.filter((r) => !lib.INCOMPLETE_SHORT[r]).join(', '));

// ── 4. From the source ───────────────────────────────────────────────────────
const player = readFileSync(join(WEB, 'app', '(app)', 'sessions', 'recordings', '[id]', 'page.tsx'), 'utf8');
check('the player revokes its object URLs', /URL\.revokeObjectURL/.test(player) && /URL\.createObjectURL/.test(player));
check('segments are read with the grant id', /sessionRecordingsApi\.segment\(id, s\.seq, accessId/.test(player) && /playback\(rec\.id, 'view'\)/.test(player));
check('the grant is never refetched (each is an audited playback)', /staleTime: Infinity/.test(player) && /refetchOnWindowFocus: false/.test(player) && /refetchOnMount: false/.test(player) && /retry: false/.test(player));
check('download asks for its own grant', /playback\(id, 'download'\)/.test(player) && /downloadUrl\(id, g\.accessId\)/.test(player));
check('the player says what the format is', /not video; no audio/.test(player));
check('delete asks with a reason, 10 to 500 characters', /minLength: 10, maxLength: 500/.test(player) && /useConfirm\(\)/.test(player) && !/window\.confirm/.test(player));

console.log(`unit-session-recordings: ${passed} passed, ${failures.length} failed`);
for (const f of failures) console.log(`  ✗ ${f}`);
process.exit(failures.length ? 1 : 0);
