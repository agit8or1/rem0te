import { createHash } from 'node:crypto';
import { z } from 'zod';

/**
 * Session recording (0.262, §265): the format the signed Windows agent
 * writes (tools/windows-installer/internal/recording) and the rules the
 * portal applies to it. Pure: zod and node:crypto only, no clock, no I/O.
 *
 * What a recording is, honestly: timed JPEG still frames (1–5 a second,
 * unchanged frames skipped, at least one every ten seconds), in segments of
 * at most 30 seconds or 4 MiB. Not video, no audio, no codec.
 *
 *   segment = "R0SEG1\n" · ( offsetMs u32 BE · length u32 BE · JPEG )+
 *
 * Integrity: each segment's signed statement carries its sha256 and the one
 * before it; segment 0 chains to the start statement's sha256; the signed
 * end statement names the count and the last sha256. Complete means all of
 * that verified; anything else is incomplete with its reason.
 */

export const SEGMENT_MAGIC = Buffer.from('R0SEG1\n', 'latin1');
export const MAX_FRAME_BYTES = 900 * 1024;
export const MAX_SEGMENT_BYTES = 4 * 1024 * 1024;
export const MAX_FRAMES = 600;
export const SEGMENT_SECONDS = 30;
export const MAX_MINUTES = 8 * 60;
export const CAPTURE = { maxWidth: 1600, quality: 60 } as const;

/** The setting's bounds (CHECKs in migration 0210). */
export const RETENTION_MIN = 7;
export const RETENTION_MAX = 400;
export const RETENTION_DEFAULT = 90;
export const FPS_MIN = 1;
export const FPS_MAX = 5;
export const MODES = ['off', 'all', 'unattended'] as const;
export type RecordingMode = (typeof MODES)[number];

/** Why the agent ended a recording (recording.End*). Only session_ended can end a complete one. */
export const END_REASONS = [
  'session_ended', 'notice_unavailable', 'notice_lost', 'capture_stalled', 'max_duration',
  'upload_backlog', 'refused_by_portal', 'host_stopping', 'policy_off',
] as const;
export type EndReason = (typeof END_REASONS)[number];

const Hex64 = z.string().regex(/^[0-9a-f]{64}$/);
const Cuid = z.string().regex(/^[a-z0-9]{20,40}$/);
const Iso = z.string().datetime({ offset: true });

export const StartStatement = z.object({
  schema: z.literal('rem0te-recording-start/1'),
  rustdeskId: z.string().regex(/^[0-9]{6,15}$/),
  deviceSecretSha256: Hex64,
  nonce: z.string().regex(/^[0-9a-f]{32}$/),
  startedAt: Iso,
  remoteSessions: z.number().int().min(1).max(64),
  agentVersion: z.string().max(40).regex(/^[0-9A-Za-z.+-]*$/),
}).strict();
export type StartStatement = z.infer<typeof StartStatement>;

export const SegmentStatement = z.object({
  schema: z.literal('rem0te-recording-segment/1'),
  recordingId: Cuid,
  seq: z.number().int().min(0).max(100_000),
  sha256: Hex64,
  prevSha256: Hex64,
  bytes: z.number().int().min(1).max(MAX_SEGMENT_BYTES),
  frames: z.number().int().min(1).max(MAX_FRAMES),
  startMs: z.number().int().min(0).max(0xffffffff),
  endMs: z.number().int().min(0).max(0xffffffff),
}).strict();
export type SegmentStatement = z.infer<typeof SegmentStatement>;

export const EndStatement = z.object({
  schema: z.literal('rem0te-recording-end/1'),
  recordingId: Cuid,
  segments: z.number().int().min(0).max(100_000),
  lastSha256: Hex64,
  endedAt: Iso,
  durationMs: z.number().int().min(0),
  reason: z.enum(END_REASONS),
  frames: z.number().int().min(0),
  dropped: z.number().int().min(0),
}).strict();
export type EndStatement = z.infer<typeof EndStatement>;

export const sha256Hex = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');

export type Parsed<T> = { ok: true; statement: T } | { ok: false; code: string; message: string };

function parseBytes<T>(schema: z.ZodType<T>, bytes: Buffer, what: string): Parsed<T> {
  let json: unknown;
  try { json = JSON.parse(bytes.toString('utf8')); } catch { return { ok: false, code: 'recording_malformed', message: `The signed ${what} does not parse.` }; }
  const r = schema.safeParse(json);
  return r.success ? { ok: true, statement: r.data } : { ok: false, code: 'recording_malformed', message: `The signed ${what} is not a ${what} statement.` };
}
export const parseStart = (b: Buffer) => parseBytes(StartStatement, b, 'start');
export const parseSegment = (b: Buffer) => parseBytes(SegmentStatement, b, 'segment');
export const parseEnd = (b: Buffer) => parseBytes(EndStatement, b, 'end');

// The raw body parser supplies a Buffer. Check its internal typed-array
// brand as well as its prototype, then keep only the view's byte range.
export function recordingSegmentView(input: unknown): Buffer | null {
  if (Array.isArray(input) || !Buffer.isBuffer(input) || !ArrayBuffer.isView(input)) return null;
  return Buffer.from(input.buffer, input.byteOffset, input.byteLength);
}

export interface DecodedFrame { offsetMs: number; start: number; length: number }

/** Read a segment's frames, refusing exactly what the agent's Decode refuses. Offsets index into `b`. */
export function decodeSegment(b: Buffer): { ok: true; frames: DecodedFrame[] } | { ok: false; message: string } {
  if (b.length > MAX_SEGMENT_BYTES) return { ok: false, message: 'over the segment size limit' };
  if (b.length < SEGMENT_MAGIC.length || !b.subarray(0, SEGMENT_MAGIC.length).equals(SEGMENT_MAGIC)) return { ok: false, message: 'not a recording segment' };
  const frames: DecodedFrame[] = [];
  let at = SEGMENT_MAGIC.length;
  let last = -1;
  while (at < b.length) {
    if (b.length - at < 8) return { ok: false, message: 'a frame header is cut short' };
    const off = b.readUInt32BE(at);
    const n = b.readUInt32BE(at + 4);
    at += 8;
    if (n <= 0 || n > MAX_FRAME_BYTES || n > b.length - at) return { ok: false, message: 'a frame length is out of range' };
    if (off < last) return { ok: false, message: 'a frame offset goes back' };
    if (!(b[at] === 0xff && b[at + 1] === 0xd8 && b[at + n - 2] === 0xff && b[at + n - 1] === 0xd9)) return { ok: false, message: 'a frame is not a JPEG' };
    frames.push({ offsetMs: off, start: at, length: n });
    last = off;
    at += n;
    if (frames.length > MAX_FRAMES) return { ok: false, message: 'too many frames in one segment' };
  }
  if (frames.length === 0) return { ok: false, message: 'an empty segment' };
  return { ok: true, frames };
}

/**
 * Does a segment's body agree with its statement? Size, hash, frame count
 * and span must all match: the statement is what was signed, the body what
 * is kept.
 */
export function segmentAgrees(st: SegmentStatement, body: Buffer): string | null {
  if (body.length !== st.bytes) return 'its size is not the one signed';
  if (sha256Hex(body) !== st.sha256) return 'its sha256 is not the one signed';
  const d = decodeSegment(body);
  if (!d.ok) return d.message;
  if (d.frames.length !== st.frames) return 'its frame count is not the one signed';
  if (d.frames[0].offsetMs !== st.startMs || d.frames[d.frames.length - 1].offsetMs !== st.endMs) return 'its span is not the one signed';
  return null;
}

/** Where the next segment must chain from. */
export interface ChainState { segmentCount: number; lastSha256: string }

export type ChainVerdict =
  | { kind: 'next' }
  | { kind: 'duplicate' }
  | { kind: 'gap'; reason: string }
  | { kind: 'conflict'; reason: string };

/**
 * One segment against the chain: the next one (seq = count, prev = last),
 * a repeat of one already stored (an upload retried after a lost answer),
 * a gap (a later seq: something is missing), or a conflict (an earlier seq
 * with other bytes, or the right seq not chaining to the last one).
 */
export function chainVerdict(st: SegmentStatement, chain: ChainState, storedShaAtSeq: string | null): ChainVerdict {
  if (st.seq < chain.segmentCount) {
    return storedShaAtSeq === st.sha256 ? { kind: 'duplicate' } : { kind: 'conflict', reason: 'chain_conflict' };
  }
  if (st.seq > chain.segmentCount) return { kind: 'gap', reason: 'gap' };
  if (st.prevSha256 !== chain.lastSha256) return { kind: 'conflict', reason: 'chain_broken' };
  return { kind: 'next' };
}

export interface EndFacts {
  state: string;
  incompleteReason: string | null;
  keyChanged: boolean;
  segmentCount: number;
  frameCount: number;
  lastSha256: string;
}

/**
 * What a verified end statement makes a recording. COMPLETE only when the
 * recording was still whole, the session ended normally, the counts and the
 * last hash agree, nothing was dropped and the key never changed. A
 * recording already incomplete keeps its first reason.
 */
export function stateAfterEnd(r: EndFacts, end: EndStatement): { state: 'COMPLETE' | 'INCOMPLETE'; incompleteReason: string | null } {
  if (r.state !== 'RECORDING') return { state: 'INCOMPLETE', incompleteReason: r.incompleteReason ?? 'unknown' };
  const why =
    r.keyChanged ? 'device_key_changed'
      : end.reason !== 'session_ended' ? end.reason
        : end.segments !== r.segmentCount ? 'end_mismatch'
          : end.lastSha256 !== r.lastSha256 ? 'end_mismatch'
            : end.dropped > 0 ? 'dropped_frames'
              : r.segmentCount === 0 || r.frameCount === 0 ? 'no_frames'
                : null;
  return why ? { state: 'INCOMPLETE', incompleteReason: why } : { state: 'COMPLETE', incompleteReason: null };
}

/** The words for a state and its reason, for the console and the docs. */
export const REASON_WORDS: Record<string, string> = {
  notice_unavailable: 'Not recorded: the recording notice could not be shown on the computer (nobody signed in, or no tray).',
  notice_lost: 'Stopped: the recording notice went away on the computer.',
  capture_stalled: 'Stopped: the computer stopped sending frames (a locked screen or the sign-in screen cannot be captured).',
  max_duration: 'Stopped: the recording reached its longest allowed length (8 hours).',
  upload_backlog: 'Stopped: the computer could not upload fast enough and stopped rather than leave a hole.',
  refused_by_portal: 'Stopped: this server refused a segment.',
  host_stopping: 'Stopped: the agent restarted (an update or its daily restart).',
  policy_off: 'Stopped: recording was turned off for this customer during the session.',
  gap: 'Incomplete: a segment is missing.',
  chain_broken: 'Incomplete: a segment did not chain to the one before it.',
  chain_conflict: 'Incomplete: a segment arrived twice with different contents.',
  verification_failed: 'Incomplete: a segment did not verify against its signed statement.',
  end_mismatch: 'Incomplete: the signed end statement does not agree with the segments received.',
  dropped_frames: 'Incomplete: the computer reported frames it could not keep.',
  no_frames: 'Incomplete: no frames were received.',
  device_key_changed: 'Incomplete: the computer signed this recording with a key other than the one pinned for it.',
  size_limit: 'Incomplete: a size limit was reached and the server refused rather than cut the recording.',
  no_end: 'Incomplete: the computer went silent and never sent the end of the recording.',
  unknown: 'Incomplete.',
};

/** Settings, as stored or as the MSP's default. */
export interface RecordingSettingValue { mode: RecordingMode; retentionDays: number; fps: number }

export function validSetting(v: unknown): v is RecordingSettingValue {
  const o = v as Partial<RecordingSettingValue> | null;
  return !!o && MODES.includes(o.mode as RecordingMode)
    && Number.isInteger(o.retentionDays) && o.retentionDays! >= RETENTION_MIN && o.retentionDays! <= RETENTION_MAX
    && Number.isInteger(o.fps) && o.fps! >= FPS_MIN && o.fps! <= FPS_MAX;
}

/**
 * Whether to record an incoming session. Off records nothing. Unattended
 * records every session except one attributed to a launch from a support
 * request the person at the computer opened; a session that could not be
 * attributed (none, or several launches) is recorded — the notice is shown
 * either way.
 */
export function shouldRecord(mode: RecordingMode, attended: boolean | null): { record: boolean; reason: string | null } {
  if (mode === 'off') return { record: false, reason: 'off' };
  if (mode === 'unattended' && attended === true) return { record: false, reason: 'attended' };
  return { record: true, reason: null };
}
