import { z } from 'zod';
import { redactLog } from '../actions/logs';
import { oneLine, type Mail } from '../email/mail-content';

/**
 * Technician collaboration (0.278, ra.technician-collaboration, §285): the
 * pure half, unit-tested from dist by scripts/unit-collaboration.mjs.
 *
 *   Presence    who has a device's page open now, and who has a remote
 *               session on it (read from SupportSession, never stored here).
 *               The console sends one heartbeat every HEARTBEAT_SECONDS while
 *               the page is visible, never per keystroke; the server writes
 *               a row at most once every MIN_WRITE_MS and reads only rows
 *               newer than PRESENCE_TTL_MS, so a closed tab stops counting by
 *               itself. The sweep deletes rows older than PRESENCE_KEEP_MS.
 *   Handoff     an append-only, threaded note history on a device or an
 *   notes       alert: plain text, cleaned and length-limited here, with
 *               anything that looks like a credential redacted before it is
 *               stored. An edit is a new revision; nothing is deleted.
 *   Mentions    named people who can see the same device or alert are sent
 *               a mail through the existing mail path (EmailService.send),
 *               which says who and where, never the note's text.
 *
 * Who sees whom: the MSP side (a Platform Admin, or someone acting through a
 * technician assignment) sees everyone on a device it can see; anyone else
 * (a Business Owner or Business User acting in their own business) sees
 * only members of that business, and a note that mentions them. The same
 * rule as an INTERNAL note (notes.service.ts noteVisibilityWhere, §173),
 * plus the mention: whoever mentions someone shows them that note.
 */

/** The console's heartbeat interval while the page is visible. */
export const HEARTBEAT_SECONDS = 30;
/** A presence row counts for this long after its last heartbeat. */
export const PRESENCE_TTL_MS = 75_000;
/** The server writes a row at most this often per person and device. */
export const MIN_WRITE_MS = 20_000;
/** The sweep deletes rows older than this. */
export const PRESENCE_KEEP_MS = 10 * 60_000;
/** How often the sweep runs. */
export const PRESENCE_SWEEP_MS = 5 * 60_000;
/** At most this many devices one person is present on at once. */
export const MAX_PRESENT_DEVICES = 25;
/** A remote session counts as on the device when it moved this recently. */
export const SESSION_RECENT_MS = 30 * 60_000;

export const MAX_NOTE_CHARS = 4000;
export const MAX_MENTIONS = 10;
export const MAX_REVISIONS = 20;
/** Thread roots per page, and replies per page in all. */
export const ROOTS_PER_PAGE = 50;
export const MAX_REPLIES = 300;
/** Candidates checked for the mention picker. */
export const MAX_MENTION_CANDIDATES = 100;

export const NOTE_KINDS = ['note', 'handoff'] as const;
export type NoteKind = (typeof NOTE_KINDS)[number];

const ID = /^[A-Za-z0-9_-]{8,64}$/;
export const isId = (v: unknown): v is string => typeof v === 'string' && ID.test(v);

export const HeartbeatInput = z.object({}).strict();
export const NoteInput = z.object({
  body: z.string().min(1).max(MAX_NOTE_CHARS * 2),
  kind: z.enum(NOTE_KINDS).optional(),
  parentId: z.string().regex(ID).optional(),
  mentions: z.array(z.string().regex(ID)).max(MAX_MENTIONS).optional(),
}).strict();
export const RevisionInput = z.object({ body: z.string().min(1).max(MAX_NOTE_CHARS * 2) }).strict();

// Bidi overrides, zero-width characters and line/paragraph separators, as
// code points so the source holds none of them.
// nosemgrep: semgrep-rules.regex-dos -- a character class built from constant code points
const INVISIBLE = new RegExp(`[${([[0x200b, 0x200f], [0x202a, 0x202e], [0x2066, 0x2069], [0x2028, 0x2029], [0xfeff, 0xfeff]] as const) // eslint-disable-line security/detect-non-literal-regexp -- constant input
  .map(([a, b]) => `\\u{${a.toString(16)}}-\\u{${b.toString(16)}}`).join('')}]`, 'gu');
// eslint-disable-next-line no-control-regex -- removing control characters is the point
const CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g;

/**
 * A note's text as it is stored: CRLF and CR become LF; control characters
 * (all but LF and tab), C1 controls, bidi overrides and zero-width
 * characters are removed; more than two blank lines in a row become two;
 * trimmed. Then the action logs' credential rule (redactLog: key=value
 * secrets, long opaque tokens, user-profile paths) replaces what looks like
 * a secret with [redacted], and `redacted` counts them. Null when nothing
 * is left or it is longer than MAX_NOTE_CHARS, before or after redaction.
 */
export function cleanNoteText(raw: unknown): { text: string; redacted: number } | null {
  if (typeof raw !== 'string') return null;
  let s = raw.replace(/\r\n?/g, '\n').replace(CONTROL, '').replace(INVISIBLE, '');
  s = s.replace(/[ \t]+\n/g, '\n').replace(/\n{4,}/g, '\n\n\n').trim();
  // The limit is on what the person wrote, before redaction can shorten it.
  if (!s || s.length > MAX_NOTE_CHARS) return null;
  const before = (s.match(/\[redacted\]|%USERPROFILE%/g) ?? []).length;
  s = redactLog(s).replace(CONTROL, '');
  const redacted = (s.match(/\[redacted\]|%USERPROFILE%/g) ?? []).length - before;
  if (!s || s.length > MAX_NOTE_CHARS) return null;
  return { text: s, redacted };
}

/** A person as another person sees them: a name, else the email address. Never more. */
export function personName(u: { firstName?: string | null; lastName?: string | null; email?: string | null } | null | undefined): string {
  if (!u) return 'A deleted account';
  const n = [u.firstName, u.lastName].map((x) => oneLine(x ?? '', 60)).filter(Boolean).join(' ');
  return n || oneLine(u.email ?? '', 120) || 'Unnamed account';
}

/** The MSP side sees everyone on a device it can see; anyone else only their own business's members. */
export function isMspSide(a: { isPlatformAdmin: boolean; technician?: unknown }): boolean {
  return a.isPlatformAdmin || !!a.technician;
}

/** The remote session states that mean a client is open on the device. */
export const SESSION_ON_DEVICE = ['CLIENT_OPENED', 'SESSION_STARTED'] as const;
export const SESSION_LABEL: Record<(typeof SESSION_ON_DEVICE)[number], string> = {
  CLIENT_OPENED: 'Remote session: client opened',
  SESSION_STARTED: 'Remote session: connection confirmed',
};

/**
 * 0.301 (ra.presence-other-sessions): the other remote work in use on the
 * device, each read from its own table (never stored here): a background
 * terminal (TerminalSession pending or open), a file transfer
 * (FileTransfer pending or transferring) and a Managed Secure Access session
 * (MsaGrant applied and not ended). Only the kind and since when are shown;
 * never a command, a path or a password.
 */
export const OTHER_WORK_KINDS = ['terminal', 'file_transfer', 'msa_session'] as const;
export type OtherWorkKind = (typeof OTHER_WORK_KINDS)[number];
export interface OtherWorkRow { userId: string; kind: OtherWorkKind; label: string; since: Date; until: Date | null }

export interface PresenceRow { userId: string; startedAt: Date; lastSeenAt: Date }
export interface SessionRow { technicianId: string; status: string; at: Date }
export interface PersonRow { id: string; firstName: string | null; lastName: string | null; email: string }
export type Activity =
  | { kind: 'viewing'; since: string; lastSeenAt: string }
  | { kind: 'remote_session'; state: string; label: string; since: string }
  | { kind: OtherWorkKind; label: string; since: string };
export interface PresenceView {
  heartbeatSeconds: number;
  ttlSeconds: number;
  others: { userId: string; name: string; activities: Activity[] }[];
  /** You, when you have a session on the device (your own page view is not listed). */
  you: { activities: Activity[] };
}

/**
 * Who is on the device, from the fresh presence rows and the recent remote
 * sessions, filtered by `mayShow` (the side rule). Rows older than the TTL
 * and sessions older than SESSION_RECENT_MS are left out here as well as in
 * the query, so a slow clock in one place cannot keep someone present.
 */
export function presenceView(i: {
  me: string; now: number; rows: PresenceRow[]; sessions: SessionRow[]; people: Map<string, PersonRow>; mayShow: (userId: string) => boolean;
  work?: OtherWorkRow[];
}): PresenceView {
  const by = new Map<string, Activity[]>();
  const push = (u: string, a: Activity) => { const l = by.get(u) ?? []; l.push(a); by.set(u, l); };
  for (const r of i.rows) {
    if (i.now - r.lastSeenAt.getTime() > PRESENCE_TTL_MS) continue;
    push(r.userId, { kind: 'viewing', since: r.startedAt.toISOString(), lastSeenAt: r.lastSeenAt.toISOString() });
  }
  const seen = new Set<string>();
  for (const s of [...i.sessions].sort((a, b) => b.at.getTime() - a.at.getTime())) {
    if (i.now - s.at.getTime() > SESSION_RECENT_MS || seen.has(s.technicianId)) continue;
    const state = s.status as (typeof SESSION_ON_DEVICE)[number];
    if (!SESSION_ON_DEVICE.includes(state)) continue;
    seen.add(s.technicianId);
    push(s.technicianId, { kind: 'remote_session', state, label: SESSION_LABEL[state], since: s.at.toISOString() });
  }
  // 0.301: one entry per person and kind, the oldest still in use; past its hard limit it is not in use.
  const workSeen = new Set<string>();
  for (const w of [...(i.work ?? [])].sort((a, b) => a.since.getTime() - b.since.getTime())) {
    if (!OTHER_WORK_KINDS.includes(w.kind) || (w.until && w.until.getTime() <= i.now) || workSeen.has(`${w.userId}\u0000${w.kind}`)) continue;
    workSeen.add(`${w.userId}\u0000${w.kind}`);
    push(w.userId, { kind: w.kind, label: w.label, since: w.since.toISOString() });
  }
  const others = [...by.entries()]
    .filter(([u]) => u !== i.me && i.mayShow(u))
    .map(([u, activities]) => ({ userId: u, name: personName(i.people.get(u) ?? null), activities }))
    .sort((a, b) => a.name.localeCompare(b.name));
  const mine = (by.get(i.me) ?? []).filter((a) => a.kind !== 'viewing');
  return { heartbeatSeconds: HEARTBEAT_SECONDS, ttlSeconds: PRESENCE_TTL_MS / 1000, others, you: { activities: mine } };
}

/** Is `parent` a root of the same thread, so a reply may hang off it? */
export function replyAllowed(parent: { endpointId: string | null; alertId: string | null; parentId: string | null } | null, subject: { endpointId: string | null; alertId: string | null }): boolean {
  if (!parent || parent.parentId) return false;
  return parent.endpointId === subject.endpointId && parent.alertId === subject.alertId;
}

/** The mention mail: who and where and a link. Never the note's text. */
export function mentionMail(i: { author: string; where: 'device' | 'alert'; name: string; business: string | null; link: string }): Mail {
  const name = oneLine(i.name, 120);
  const author = oneLine(i.author, 120);
  return {
    subject: oneLine(`${author} mentioned you on ${i.where === 'device' ? 'device' : 'alert'} ${name}`, 180),
    text: [
      `${author} mentioned you in a handoff note.`,
      '',
      `${i.where === 'device' ? 'Device' : 'Alert'}:${i.where === 'device' ? '    ' : '     '}${name}`,
      ...(i.business ? [`Customer:  ${oneLine(i.business, 120)}`] : []),
      '',
      `Open it:   ${i.link}`,
      '',
      'This message was sent by rem0te. It does not carry the note: sign in to read it.',
    ].join('\n'),
  };
}
