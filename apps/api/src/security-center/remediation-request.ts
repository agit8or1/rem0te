/**
 * Remediation requests (0.149, sec.api-remediation-request, §141;
 * docs/PUBLIC-API.md): a PSA asks, through the public API, for one failing
 * security finding to be fixed. **A peer requests and records; Rem0te
 * authorizes, approves and executes**: a request is a record and nothing
 * else. Nothing here or in its service creates a plan, asks a signer or runs
 * anything.
 *
 * Pure: no imports, no clock, no environment. The text rules are migration
 * 0138's CHECKs, word for word: refused, never trimmed or repaired.
 */

/**
 * A request's states, in order (0141's CHECK, which re-makes 0138's). 0.153
 * (sec.remediation-request-act, §145) adds `resolved`: closed by Rem0te
 * itself when the finding next reads a fresh pass (`resolvesOn`).
 */
export const REQUEST_STATES = ['open', 'dismissed', 'resolved'] as const;
export type RequestState = (typeof REQUEST_STATES)[number];
/**
 * 0.156 (sec.webhooks-remediation-events, §148): the states a request closes
 * in, in order (0143's CHECK on SecurityRemediationClose). Each close is one
 * insert-only row, and the `remediation.closed` webhook event is built from it.
 */
export const CLOSED_STATES = ['dismissed', 'resolved'] as const;
export type ClosedState = (typeof CLOSED_STATES)[number];

/** The PSA's own reference, a ticket number or the like. */
export const EXTERNAL_REF_RE = /^[A-Za-z0-9._:#/-]{1,64}$/;
/** What the PSA said: at most this many characters, no control characters. */
export const NOTE_MAX = 500;
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f]/;
/** Bidirectional overrides and isolates: text that reads differently from what it says. */
const BIDI_RE = /[\u202A-\u202E\u2066-\u2069]/;

export type TextCheck<T> = { ok: true; value: T } | { ok: false; code: 'BAD_EXTERNAL_REF' | 'BAD_NOTE'; message: string };

/** The reference: absent is null; anything else must match EXTERNAL_REF_RE exactly. */
export function checkExternalRef(v: unknown): TextCheck<string | null> {
  if (v === undefined || v === null) return { ok: true, value: null };
  if (typeof v !== 'string' || !EXTERNAL_REF_RE.test(v)) {
    return { ok: false, code: 'BAD_EXTERNAL_REF', message: 'externalRef is 1–64 letters, digits and . _ : # / -.' };
  }
  return { ok: true, value: v };
}

/** The note: absent is null; otherwise 1–500 characters with no control character or bidi override. */
export function checkNote(v: unknown): TextCheck<string | null> {
  if (v === undefined || v === null) return { ok: true, value: null };
  if (typeof v !== 'string' || v.length < 1 || v.length > NOTE_MAX || CONTROL_RE.test(v) || BIDI_RE.test(v) || v.trim() === '') {
    return { ok: false, code: 'BAD_NOTE', message: `note is 1–${NOTE_MAX} characters with no control characters or direction overrides.` };
  }
  return { ok: true, value: v };
}

/** Whether a stored request may still be dismissed. */
export function dismissable(state: string): boolean {
  return state === 'open';
}

/**
 * 0.153 (§145): whether an open request is resolved by its finding as read
 * now. Only a fresh pass closes it: `effective` is the control's status with
 * staleness applied (controls.ts effectiveStatus), so unknown, stale,
 * unsupported and a failure never do, and only a reading taken after the
 * request was made (a pass from before it was asked proves nothing new). An
 * excepted failure is still a failure, never a pass.
 */
export function resolvesOn(request: { state: string; requestedAt: number }, finding: { effective: string; checkedAt: number } | null): boolean {
  return request.state === 'open' && finding !== null && finding.effective === 'pass' && finding.checkedAt > request.requestedAt;
}

/** 0.153 (§145): when a request was closed, by either end, or null while it is open. */
export function closedAt(r: { state: string; dismissedAt: number | null; resolvedAt: number | null }): number | null {
  if (r.state === 'dismissed') return r.dismissedAt;
  if (r.state === 'resolved') return r.resolvedAt;
  return null;
}
