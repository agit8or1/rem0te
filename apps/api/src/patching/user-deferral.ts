/**
 * 0.253 (§254, pm.user-deferral): notices to the person at the device before
 * a patch policy installs updates or restarts it, and the limits on deferring
 * them. Pure: no Nest, no Prisma, so scripts/unit-user-deferral.mjs runs
 * exactly what the services run.
 *
 * The setting is the portal's own, kept beside the signed policy document
 * (PatchPolicy.userNotice, or the series' for a revision). It can only hold a
 * device back from a plan the policy would otherwise propose; it never
 * widens what the signer signs. Off (null) is every policy before 0.253:
 * no notice, no deferral.
 *
 * Who decides what:
 *   - the API decides every deferral (decideDeferral): the count, the length
 *     and the deadline are checked here, never on the device alone;
 *   - the sweep decides each device's turn (decideGate): wait for the person
 *     (bounded), leave it out while deferred, or go ahead;
 *   - the device only shows the notice and asks. A notice no tray in a
 *     signed-in session said it showed is never recorded as shown: the round
 *     ends "not notified", with the reason, and the policy's choice for that
 *     case applies (go ahead, or hold until the deadline).
 */
import { z } from 'zod';

export const NOTICE_KINDS = ['install', 'restart'] as const;
export type NoticeKind = (typeof NOTICE_KINDS)[number];
export const NOT_NOTIFIED_CHOICES = ['proceed', 'hold_until_deadline'] as const;
export const RESOLUTIONS = ['continued', 'no_answer', 'not_notified', 'deadline', 'notices_off'] as const;
export type Resolution = (typeof RESOLUTIONS)[number];

/** At most this many deferrals of one notice (also the 0201 CHECK). */
export const MAX_DEFERRALS = 10;
/** One deferral lasts between 15 minutes and 3 days. */
export const MIN_DEFERRAL_MINUTES = 15;
export const MAX_DEFERRAL_MINUTES = 72 * 60;
/** The deadline is between 1 hour and 14 days after the notice is first issued. */
export const MIN_DEADLINE_HOURS = 1;
export const MAX_DEADLINE_HOURS = 14 * 24;
/**
 * How long one round waits for the person: from the notice (or the end of a
 * deferral) until the device goes ahead or the round ends "not notified".
 * The signed tray host refreshes on every heartbeat (about 3 minutes), so a
 * signed-in tray has several chances inside it.
 */
export const NOTICE_WAIT_MS = 15 * 60_000;
/**
 * After a notice is resolved, the same device and kind is not asked again
 * for this long: a plan the signer refused and the sweep proposes again is
 * not a new notice to the person.
 */
export const RESOLVED_QUIET_MS = 12 * 3_600_000;

export const UserNoticeSettings = z.object({
  /** Notify before an install. */
  install: z.boolean(),
  /** Notify before a restart (the policy's restart window). */
  restart: z.boolean(),
  /** How many times the person may defer one notice; 0 is notice only. */
  maxDeferrals: z.number().int().min(0).max(MAX_DEFERRALS),
  /** How long each deferral lasts. */
  deferralMinutes: z.number().int().min(MIN_DEFERRAL_MINUTES).max(MAX_DEFERRAL_MINUTES),
  /** After this many hours from the first notice no deferral is accepted. */
  deadlineHours: z.number().int().min(MIN_DEADLINE_HOURS).max(MAX_DEADLINE_HOURS),
  /** When no tray showed the notice: go ahead, or hold until the deadline. */
  whenNotNotified: z.enum(NOT_NOTIFIED_CHOICES),
}).strict();
export type UserNoticeSettings = z.infer<typeof UserNoticeSettings>;

/** The request body: a setting, or null to turn notices off. */
export const UserNoticeInput = z.object({ userNotice: UserNoticeSettings.nullable() }).strict();

/** A stored value read back: anything that does not parse is off (fail closed to today's behaviour, never to a looser one). */
export function settingsOf(raw: unknown): UserNoticeSettings | null {
  const p = UserNoticeSettings.safeParse(raw);
  return p.success && (p.data.install || p.data.restart) ? p.data : null;
}

export function noticeFor(s: UserNoticeSettings | null, kind: NoticeKind): boolean {
  return !!s && s[kind];
}

/** The open notice as the decisions read it. */
export interface NoticeState {
  issuedAt: Date;
  roundStartedAt: Date;
  deadlineAt: Date;
  deferrals: number;
  deferredUntil: Date | null;
  shownAt: Date | null;
  shownUser: string | null;
  continuedAt: Date | null;
  cannotShow: string | null;
  notNotifiedAt: Date | null;
}

export function deadlineFor(s: UserNoticeSettings, issuedAt: Date): Date {
  return new Date(issuedAt.getTime() + s.deadlineHours * 3_600_000);
}

export type Gate =
  /** The device goes into the plan. resolve: how the notice ends (null when there is none). */
  | { go: 'proceed'; resolve: Resolution | null; why: string }
  /** The person may still answer: the ring waits, at most NOTICE_WAIT_MS. */
  | { go: 'wait'; why: string }
  /** Deferred, or held until the deadline: the device is left out of this plan. */
  | { go: 'exclude'; why: string; notNotified?: string };

const at = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, 'Z');

/** The reason recorded when no tray showed the notice in its round. */
export function notNotifiedReason(n: Pick<NoticeState, 'cannotShow'>): string {
  return n.cannotShow
    ? `Not notified: the device could not show the notice (${n.cannotShow}).`
    : `Not notified: no tray in a signed-in session showed the notice within ${NOTICE_WAIT_MS / 60_000} minutes (no one signed in, or the tray is not running).`;
}

/**
 * The sweep's decision for one device that is otherwise ready, with its open
 * notice (n). `n` null with notices on means one is to be issued now: the
 * caller creates it and waits.
 */
export function decideGate(s: UserNoticeSettings | null, kind: NoticeKind, n: NoticeState | null, now: Date): Gate {
  if (!noticeFor(s, kind)) return { go: 'proceed', resolve: n ? 'notices_off' : null, why: 'Notices are off for this policy.' };
  if (!n) return { go: 'wait', why: 'A notice was issued to the person at the device.' };
  const t = now.getTime();
  if (t >= n.deadlineAt.getTime()) return { go: 'proceed', resolve: 'deadline', why: `The deadline (${at(n.deadlineAt)}) has passed; no deferral is accepted.` };
  if (n.deferredUntil && n.deferredUntil.getTime() > t) {
    return { go: 'exclude', why: `Deferred by the person at the device until ${at(n.deferredUntil)} (${n.deferrals} of ${s!.maxDeferrals}).` };
  }
  if (n.continuedAt) return { go: 'proceed', resolve: 'continued', why: 'The person at the device chose to go ahead.' };
  if (t - n.roundStartedAt.getTime() < NOTICE_WAIT_MS) {
    return { go: 'wait', why: n.shownAt ? 'The notice was shown; waiting for the person to answer.' : 'Waiting for a tray in a signed-in session to show the notice.' };
  }
  if (n.shownAt) return { go: 'proceed', resolve: 'no_answer', why: 'The notice was shown and not answered.' };
  const reason = notNotifiedReason(n);
  if (s!.whenNotNotified === 'proceed') return { go: 'proceed', resolve: 'not_notified', why: reason };
  return { go: 'exclude', why: `${reason} Held until the deadline, ${at(n.deadlineAt)}.`, notNotified: reason };
}

export type DeferralDecision =
  | { ok: true; until: Date; number: number }
  | { ok: false; code: 'NOTICES_OFF' | 'DEFERRAL_NOT_ALLOWED' | 'DEFERRAL_LIMIT' | 'DEFERRAL_DEADLINE' | 'ALREADY_DEFERRED' | 'NOT_SHOWN'; message: string };

/**
 * The API's decision on one deferral. The device's word is only the request:
 * the count, the length and the deadline are all checked here. A deferral
 * never runs past the deadline (also the 0201 CHECK).
 */
export function decideDeferral(s: UserNoticeSettings | null, kind: NoticeKind, n: NoticeState, now: Date): DeferralDecision {
  if (!noticeFor(s, kind)) return { ok: false, code: 'NOTICES_OFF', message: 'This policy no longer notifies before this; nothing to defer.' };
  if (s!.maxDeferrals === 0) return { ok: false, code: 'DEFERRAL_NOT_ALLOWED', message: 'This policy does not allow deferring.' };
  const t = now.getTime();
  if (t >= n.deadlineAt.getTime()) return { ok: false, code: 'DEFERRAL_DEADLINE', message: `The deadline (${at(n.deadlineAt)}) has passed; it can no longer be deferred.` };
  if (n.deferrals >= s!.maxDeferrals) return { ok: false, code: 'DEFERRAL_LIMIT', message: `It has been deferred ${n.deferrals} time(s), the most this policy allows.` };
  if (n.deferredUntil && n.deferredUntil.getTime() > t) return { ok: false, code: 'ALREADY_DEFERRED', message: `It is already deferred until ${at(n.deferredUntil)}.` };
  if (!n.shownAt) return { ok: false, code: 'NOT_SHOWN', message: 'The notice has not been shown in this round.' };
  const until = new Date(Math.min(t + s!.deferralMinutes * 60_000, n.deadlineAt.getTime()));
  if (until.getTime() <= t) return { ok: false, code: 'DEFERRAL_DEADLINE', message: 'The deadline is now; it can no longer be deferred.' };
  return { ok: true, until, number: n.deferrals + 1 };
}

/** Deferrals left, as the console and the tray show them. */
export function deferralsLeft(s: UserNoticeSettings | null, n: Pick<NoticeState, 'deferrals' | 'deadlineAt'>, now: Date): number {
  if (!s || now.getTime() >= n.deadlineAt.getTime()) return 0;
  return Math.max(0, s.maxDeferrals - n.deferrals);
}

/** The settings in words, for the policy page. */
export function settingsInWords(s: UserNoticeSettings | null): string {
  if (!s) return 'No notice to the person at the device; no deferral.';
  const what = [s.install ? 'installs' : null, s.restart ? 'restarts' : null].filter(Boolean).join(' and ');
  const hrs = (m: number) => (m % 60 === 0 ? `${m / 60} hour${m === 60 ? '' : 's'}` : `${m} minutes`);
  const defer = s.maxDeferrals === 0 ? 'no deferral' : `up to ${s.maxDeferrals} deferral${s.maxDeferrals === 1 ? '' : 's'} of ${hrs(s.deferralMinutes)} each`;
  const nn = s.whenNotNotified === 'proceed' ? 'if no one could be notified it goes ahead' : 'if no one could be notified it waits for the deadline';
  return `Notice before ${what}; ${defer}; deadline ${s.deadlineHours} hours after the first notice; ${nn}.`;
}

/** What a tray may report about a notice. */
export const NOTICE_ANSWERS = ['shown', 'defer', 'continue', 'cannot_show'] as const;
export type NoticeAnswer = (typeof NOTICE_ANSWERS)[number];

/** An inert line from the device: printable, no markup characters, bounded. */
export function cleanDeviceLine(raw: unknown, max = 200): string | null {
  if (typeof raw !== 'string') return null;
  const inert = [...raw].map((c) => { const k = c.codePointAt(0) ?? 0; return k < 32 || k === 127 || c === '<' || c === '>' ? ' ' : c; }).join('');
  const s = inert.replace(/\s+/g, ' ').trim().slice(0, max);
  return s || null;
}
