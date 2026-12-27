/**
 * Session recordings in the console (0.262, §265, roadmap rec.*): the
 * shapes the API answers with, the state in words, and the segment
 * container the player reads.
 *
 * Pure: no import, no clock, no fetch, so the parser and the words are
 * unit-tested exactly as the player uses them
 * (apps/web/scripts/unit-session-recordings.mjs).
 *
 * A recording is timed JPEG still frames made on the device by the signed
 * Windows agent, 1 to 5 a second, unchanged frames skipped: not video, and
 * no audio. The console says so wherever it shows one.
 */

export type RecordingState = 'RECORDING' | 'COMPLETE' | 'INCOMPLETE' | 'EXPIRED' | 'DELETED';
export type RecordingMode = 'off' | 'all' | 'unattended';

export interface RecordingRow {
  id: string;
  state: RecordingState;
  incompleteReason: string | null;
  /** The server's sentence for the state. */
  stateWords: string;
  endpointId: string;
  endpointName: string | null;
  customerId: string;
  customerName: string | null;
  supportSessionId: string | null;
  mode: string;
  attended: boolean | null;
  attribution: string;
  startedAt: string;
  endedAt: string | null;
  endReason: string | null;
  durationMs: number | null;
  segments: number;
  frames: number;
  bytes: number;
  fps: number;
  expiresAt: string;
  retentionDays: number;
  playable: boolean;
}

export interface RecordingSegmentInfo {
  seq: number;
  sha256: string;
  prevSha256: string;
  bytes: number;
  frames: number;
  startMs: number;
  endMs: number;
  receivedAt: string;
  stored: boolean;
}

export interface RecordingDetail extends RecordingRow {
  keyFingerprint: string;
  keyChanged: boolean;
  endVerified: boolean;
  agentVersion: string | null;
  format: string;
  segmentList: RecordingSegmentInfo[];
  canDelete: boolean;
}

export interface RecordingSettingValue { mode: RecordingMode; retentionDays: number; fps: number }

export interface RecordingSettings {
  /** keys: 0.302 (rec.key-rotation), a Platform Admin's view only; null otherwise. */
  storage: { available: boolean; reason: string | null; keys?: { previousKeys: number; pendingSegments: number; unreadableSegments: number } | null };
  bounds: { retentionDays: { min: number; max: number; default: number }; fps: { min: number; max: number }; modes: string[] };
  format: string;
  default: RecordingSettingValue;
  canChangeDefault: boolean;
  business: {
    id: string;
    name: string;
    setting: (RecordingSettingValue & { updatedAt?: string }) | null;
    effective: RecordingSettingValue;
    canChange: boolean;
  } | null;
}

export type RecordingTone = 'info' | 'success' | 'warning' | 'neutral';

/** Short words for why a recording is incomplete, for its badge; the server's full sentence sits beside it. */
export const INCOMPLETE_SHORT: Record<string, string> = {
  notice_unavailable: 'notice could not be shown',
  notice_lost: 'notice went away',
  capture_stalled: 'frames stopped',
  max_duration: 'longest length reached',
  upload_backlog: 'upload fell behind',
  refused_by_portal: 'segment refused',
  host_stopping: 'agent restarted',
  policy_off: 'recording turned off',
  gap: 'segment missing',
  chain_broken: 'chain broken',
  chain_conflict: 'segment sent twice',
  verification_failed: 'did not verify',
  end_mismatch: 'end does not agree',
  dropped_frames: 'frames dropped',
  no_frames: 'no frames',
  device_key_changed: 'device key changed',
  size_limit: 'size limit reached',
  no_end: 'no end received',
};

/** The badge for a state: a tone and words, never colour alone. */
export function recordingBadge(state: string, incompleteReason?: string | null): { tone: RecordingTone; label: string } {
  switch (state) {
    case 'RECORDING': return { tone: 'info', label: 'Recording' };
    case 'COMPLETE': return { tone: 'success', label: 'Complete' };
    case 'INCOMPLETE': {
      const why = incompleteReason ? INCOMPLETE_SHORT[incompleteReason] ?? incompleteReason.replace(/_/g, ' ') : null;
      return { tone: 'warning', label: why ? `Incomplete — ${why}` : 'Incomplete' };
    }
    case 'EXPIRED': return { tone: 'neutral', label: 'Expired' };
    case 'DELETED': return { tone: 'neutral', label: 'Deleted' };
    default: return { tone: 'neutral', label: 'Not known' };
  }
}

export const MODE_LABEL: Record<string, string> = {
  off: 'Off',
  all: 'All sessions',
  unattended: 'Unattended sessions only',
};

/** Who was there, as far as the server could tell from the launches it saw. */
export function attendedWords(attended: boolean | null, attribution: string): string {
  if (attribution === 'ambiguous' || attended === null) return 'Not known: more than one recent launch could explain the session.';
  if (attended) return 'Attended: started from a support request the person at the device opened.';
  if (attribution === 'none') return 'Unattended: no launch from this console explains the session.';
  return 'Unattended: started from this console, not from a support request.';
}

/** 0:07, 4:05, 1:02:03. */
export function clock(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
  const two = (n: number) => String(n).padStart(2, '0');
  return h > 0 ? `${h}:${two(m)}:${two(sec)}` : `${m}:${two(sec)}`;
}

/** 1.2 MB, 340 KB, 12 B. */
export function sizeWords(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return 'Not known';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(0)} KB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
}

// ── The segment container ────────────────────────────────────────────────────
//
//   segment = "R0SEG1\n" · ( offsetMs u32 BE · length u32 BE · JPEG )+
//
// offsetMs is milliseconds from the recording's start. The player refuses
// exactly what the server's decodeSegment refuses (recording-format.ts),
// though the server has already checked it: a segment that does not parse
// here is shown as unreadable, never half-played.

const MAGIC = [0x52, 0x30, 0x53, 0x45, 0x47, 0x31, 0x0a]; // "R0SEG1\n"
// The server's limits (recording-format.ts): a segment, a frame, frames in a segment.
const MAX_SEGMENT_BYTES = 4 * 1024 * 1024;
const MAX_FRAME_BYTES = 900 * 1024;
const MAX_FRAMES = 600;

export interface ParsedFrame { offsetMs: number; start: number; length: number }

export function parseSegment(buf: ArrayBuffer): { ok: true; frames: ParsedFrame[] } | { ok: false; message: string } {
  const b = new Uint8Array(buf);
  if (b.length > MAX_SEGMENT_BYTES) return { ok: false, message: 'over the segment size limit' };
  if (b.length < MAGIC.length || MAGIC.some((v, i) => b[i] !== v)) return { ok: false, message: 'not a recording segment' };
  const view = new DataView(buf);
  const frames: ParsedFrame[] = [];
  let at = MAGIC.length;
  let last = -1;
  while (at < b.length) {
    if (b.length - at < 8) return { ok: false, message: 'a frame header is cut short' };
    const off = view.getUint32(at, false);
    const n = view.getUint32(at + 4, false);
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

/** The index of the last frame at or before `t` (frames sorted by offset), or -1. */
export function frameAt(offsets: readonly number[], t: number): number {
  let lo = 0, hi = offsets.length - 1, best = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (offsets[mid] <= t) { best = mid; lo = mid + 1; } else hi = mid - 1;
  }
  return best;
}

/**
 * Does the kept segment list read as one chain, as far as the console can
 * see? Seqs 0..n-1 with no hole, each naming the one before it. The server
 * verified each signature and link when it arrived; this only says whether
 * the list it answered with agrees.
 */
export function chainLooksWhole(segs: readonly Pick<RecordingSegmentInfo, 'seq' | 'sha256' | 'prevSha256'>[]): { whole: boolean; problem: string | null } {
  for (let i = 0; i < segs.length; i++) {
    if (segs[i].seq !== i) return { whole: false, problem: `segment ${i} is missing` };
    if (i > 0 && segs[i].prevSha256 !== segs[i - 1].sha256) return { whole: false, problem: `segment ${i} does not name segment ${i - 1}` };
  }
  return { whole: true, problem: null };
}

/** The recording's length for the timeline: its measured duration, else the last kept frame plus one frame. */
export function timelineLength(durationMs: number | null, segs: readonly Pick<RecordingSegmentInfo, 'endMs'>[], fps: number): number {
  const lastFrame = segs.reduce((m, s) => Math.max(m, s.endMs), 0);
  const step = Math.round(1000 / Math.max(1, fps || 1));
  return Math.max(durationMs ?? 0, lastFrame + step, step);
}
