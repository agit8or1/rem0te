/**
 * Scheduled report delivery diagnostics (0.174, rep.delivery-diagnostics,
 * §164; docs/reports.md). Pure: no import, no clock, no I/O.
 *
 * A ReportDelivery row (one period of one schedule) holds a status and a
 * free-form `detail` written by ReportSchedulesService.deliver. This module
 * reads it back as one code from a closed list, a sentence in words, and the
 * recipients counted by outcome. It never invents an outcome: a row it cannot
 * read is `unreadable`, and a period still `sending` long after it was claimed
 * is `interrupted` (the sweep never retries a claimed period, by design).
 *
 * Addresses are the caller's to decide (`withAddresses`): a person who may not
 * see the schedule's recipients gets counts and positions only. The stored
 * addresses are already masked (EmailService.sendToRecipients), and even those
 * are left out for such a reader.
 */

/** Every code a delivery can be read as, in the order the console explains them. */
export const DELIVERY_CODES = [
  'sent',                     // every recipient's mail was accepted by the relay
  'partial',                  // some were, some were not
  'sending',                  // claimed, still running (inside INTERRUPTED_AFTER_MS)
  'interrupted',              // claimed and never finished: the process stopped mid-send; not retried
  'contained',                // a notifications pause held the period
  'owner_lost_access',        // the owner may no longer send it; the schedule was switched off
  'no_confirmed_recipients',  // nobody left to send to
  'export_too_large',         // the file would exceed the export cap; refused, never cut
  'export_failed',            // the file could not be produced for another reason (its code is kept)
  'email_off',                // outbound mail is switched off
  'relay_refused',            // the relay's address was refused or did not resolve, or plaintext was refused
  'smtp_failed',              // the relay refused every message
  'missed',                   // the server was not sweeping within a day of the period
  'unreadable',               // a row this build cannot read
] as const;
export type DeliveryCode = (typeof DELIVERY_CODES)[number];

/** A claimed period still sending after this long was interrupted. Generous: ten recipients over a slow relay take minutes, not this. */
export const INTERRUPTED_AFTER_MS = 30 * 60_000;
/** How many periods the diagnostics read shows. */
export const DIAGNOSTIC_RUNS = 20;

export const DELIVERY_TEXT: Record<DeliveryCode, string> = {
  sent: 'Sent to every recipient.',
  partial: 'Sent to some recipients; the relay refused the others.',
  sending: 'Being sent now.',
  interrupted: 'Started but never finished: the server stopped while sending. A claimed period is never sent twice, so this one will not be retried.',
  contained: 'Held by a notifications pause (containment). Nothing was sent.',
  owner_lost_access: 'Not sent: the person who set up the schedule no longer has access to this report. The schedule was switched off.',
  no_confirmed_recipients: 'Not sent: none of the recipients is confirmed any more.',
  export_too_large: 'Not sent: the file would have more rows than an export allows. Narrow the schedule to a customer, site or filter.',
  export_failed: 'Not sent: the file could not be produced.',
  email_off: 'Not sent: outbound email is switched off.',
  relay_refused: 'Not sent: the mail relay was refused or could not be reached.',
  smtp_failed: 'Not sent: the mail relay refused every message.',
  missed: 'Missed: the server was not running its schedule sweep within a day of when this was due.',
  unreadable: 'This delivery record could not be read.',
};

/** Stored per-recipient statuses that say the relay itself was the problem, not one mailbox. */
const RELAY_STATUSES = ['relay_refused', 'relay_unresolved', 'plaintext_refused', 'password_unreadable'];
/** An export's own code, as HttpException codes are written. */
const CODE_RE = /^[A-Z][A-Z0-9_]{1,47}$/;
const ADDRESS_RE = /^[^\s@]{1,4}…@[A-Za-z0-9.-]{1,253}$|^…$/;

export interface DeliveryRow {
  periodKey: string;
  occurrenceAt: Date | string;
  status: string;
  rows: number | null;
  detail: unknown;
  createdAt: Date | string;
  finishedAt: Date | string | null;
}

export interface RecipientOutcome {
  /** Position in the stored list, from 1: the same for everyone, so two readers can talk about "recipient 2". */
  n: number;
  ok: boolean;
  /** The stored per-recipient status (a closed word or an SMTP error code), never the relay's text. */
  status: string;
  /** The masked address, only for a reader who may see the recipients. */
  to?: string | null;
}

export interface DeliveryDiagnosis {
  period: string;
  dueAt: string;
  claimedAt: string;
  finishedAt: string | null;
  status: string;
  code: DeliveryCode;
  /** An export's own refusal code (EXPORT_TOO_LARGE, HTTP_403…) when code is export_*. */
  exportCode: string | null;
  text: string;
  rows: number | null;
  /**
   * `notice`: the outcomes are of the mail telling recipients the report did
   * not come (a failed export or a lost owner), not of the report itself, so
   * `sent` is 0 whatever they say.
   */
  recipients: { total: number; sent: number; failed: number; notice: boolean; outcomes: RecipientOutcome[] };
  /** The schedule was switched off by this run. */
  disabled: boolean;
}

const iso = (d: Date | string) => (typeof d === 'string' ? d : d.toISOString());
const ms = (d: Date | string) => (typeof d === 'string' ? Date.parse(d) : d.getTime());

function outcomes(list: unknown, withAddresses: boolean): RecipientOutcome[] {
  if (!Array.isArray(list)) return [];
  return list.slice(0, 10).map((x, i) => {
    const r = (x && typeof x === 'object' ? x : {}) as { to?: unknown; status?: unknown };
    const status = typeof r.status === 'string' && /^[A-Za-z0-9_ ]{1,40}$/.test(r.status) ? r.status : 'unknown';
    const o: RecipientOutcome = { n: i + 1, ok: status === 'sent', status };
    if (withAddresses) o.to = typeof r.to === 'string' && ADDRESS_RE.test(r.to) ? r.to : null;
    return o;
  });
}

/** One delivery read back. `now` is epoch milliseconds, for "interrupted". */
export function diagnose(d: DeliveryRow, now: number, withAddresses: boolean): DeliveryDiagnosis {
  const detail = (d.detail && typeof d.detail === 'object' && !Array.isArray(d.detail) ? d.detail : {}) as Record<string, unknown>;
  const reason = typeof detail.reason === 'string' ? detail.reason : null;
  const notice = !Array.isArray(detail.results) && Array.isArray(detail.told);
  const list = outcomes(notice ? detail.told : detail.results, withAddresses);
  const sent = list.filter((o) => o.ok).length;
  let code: DeliveryCode = 'unreadable';
  let exportCode: string | null = null;
  if (d.status === 'sent') code = 'sent';
  else if (d.status === 'partial') code = 'partial';
  else if (d.status === 'missed') code = 'missed';
  else if (d.status === 'sending') code = now - ms(d.createdAt) > INTERRUPTED_AFTER_MS ? 'interrupted' : 'sending';
  else if (d.status === 'blocked') code = reason === 'contained' ? 'contained' : 'unreadable';
  else if (d.status === 'failed') {
    if (reason === 'owner_lost_access') code = 'owner_lost_access';
    else if (reason === 'no_confirmed_recipients') code = 'no_confirmed_recipients';
    else if (reason && CODE_RE.test(reason)) { exportCode = reason; code = reason === 'EXPORT_TOO_LARGE' ? 'export_too_large' : 'export_failed'; }
    else if (!reason && Array.isArray(detail.results)) {
      const st = list.map((o) => o.status);
      code = st.length && st.every((s) => s === 'email_off') ? 'email_off'
        : st.length && st.every((s) => RELAY_STATUSES.includes(s)) ? 'relay_refused'
          : st.length && st.every((s) => s === 'contained') ? 'contained'
            : st.length && st.every((s) => s === 'recipient_not_confirmed') ? 'no_confirmed_recipients'
              : 'smtp_failed';
    }
  }
  return {
    period: d.periodKey, dueAt: iso(d.occurrenceAt), claimedAt: iso(d.createdAt), finishedAt: d.finishedAt ? iso(d.finishedAt) : null,
    status: d.status, code, exportCode, text: DELIVERY_TEXT[code], rows: d.rows ?? null,
    // A failed export's `told` list is who was told it did not come, not who got the report.
    recipients: notice
      ? { total: list.length, sent: 0, failed: list.length, notice, outcomes: list }
      : { total: list.length, sent, failed: list.length - sent, notice, outcomes: list },
    disabled: detail.disabled === true || code === 'owner_lost_access',
  };
}

export interface NextPeriod {
  /** The period the sweep will claim next, and when it falls due. */
  period: string | null;
  dueAt: string | null;
  /** Whether a delivery row already exists for it (claimed by a sweep). Null when the schedule is off. */
  claimed: boolean | null;
}

/** The next period's claim, from the schedule's next due time and the period keys already claimed. */
export function nextPeriod(enabled: boolean, next: { at: Date; periodKey: string } | null, claimedKeys: readonly string[]): NextPeriod {
  if (!enabled || !next) return { period: null, dueAt: null, claimed: null };
  return { period: next.periodKey, dueAt: next.at.toISOString(), claimed: claimedKeys.includes(next.periodKey) };
}

/** Counts by code over the runs shown, for the summary line. */
export function tallyCodes(runs: readonly Pick<DeliveryDiagnosis, 'code'>[]): Partial<Record<DeliveryCode, number>> {
  const out: Partial<Record<DeliveryCode, number>> = {};
  for (const r of runs) out[r.code] = (out[r.code] ?? 0) + 1;
  return out;
}
