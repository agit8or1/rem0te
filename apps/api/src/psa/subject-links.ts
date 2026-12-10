/**
 * Ticket links for security findings and device state (0.173, cs.ticket-subject-links, §163).
 *
 * A technician says "this ticket is about that finding" (or "about this
 * device's state") and Rem0te records it with stable ids and the time the
 * state was observed, so anyone reading the ticket link later can tell
 * whether what the ticket was opened for is still what the device reports.
 *
 * What a link is:
 *   - a ticket this computer already has: a PSA ticket made through
 *     "Create ticket" (`PsaTicket.id`), or a ClientSt0r ticket that reached
 *     this computer through contract revision 3 (`IntegrationRequest.id`,
 *     whose ticket id and reference ClientSt0r sent);
 *   - a subject on the same computer: a security finding, named by its
 *     stable id (the computer id and the catalog control id, the same pair
 *     the public security API (§122) and the security webhooks (§124) use),
 *     or the device's connectivity state;
 *   - what was observed when it was linked: the finding's status and the
 *     time it was checked, or the connectivity state and the last check-in.
 *
 * What a link never is: evidence text, a basis, a fingerprint, a title, a
 * name, a host name, a ticket subject or body, or the ticket's address. The
 * reference and address are read from the ticket's own row when shown, and
 * nothing is copied. A link sends nothing to any PSA or peer.
 *
 * Freshness is decided on every read, here, from the current rows:
 *   current  the subject still reports what was observed (and is fresh);
 *   changed  it now reports something else;
 *   stale    the finding is past its control's freshness limit, so what it
 *            says now is unknown, never "still failing" and never "fixed";
 *   gone     the finding no longer exists on this computer.
 *
 * Pure: no imports, no clock (every time is passed in). The unit test
 * (unit-ticket-subject-links.mjs) checks the closed lists against
 * controls.ts and connectivity.ts and against 0154's CHECKs.
 */

export const SUBJECT_KINDS = ['finding', 'device'] as const;
export type SubjectKind = (typeof SUBJECT_KINDS)[number];

export const TICKET_SOURCES = ['psa', 'clientst0r'] as const;
export type TicketSource = (typeof TICKET_SOURCES)[number];

/** controls.ts CONTROL_STATUSES, in order. */
export const FINDING_STATES = ['pass', 'fail', 'unknown', 'not_applicable'] as const;
/** connectivity.ts Connectivity, in order. */
export const DEVICE_STATES = ['online', 'agent_silent', 'offline'] as const;

export const FRESHNESS = ['current', 'changed', 'stale', 'gone'] as const;
export type Freshness = (typeof FRESHNESS)[number];

/** A row id: a cuid, or anything of the same alphabet. Never free text. */
export const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
/** A catalog control id (controls.ts): lower-case words joined by dots or underscores. 0154 CHECKs the same. */
export const CONTROL_ID_RE = /^[a-z0-9][a-z0-9_.]{0,79}$/;

export interface LinkInput {
  ticket: { source: TicketSource; id: string };
  subject: { kind: 'finding'; controlId: string } | { kind: 'device' };
}

type Parsed = { ok: true; value: LinkInput } | { ok: false; code: 'INVALID_REQUEST'; message: string };
const no = (message: string): Parsed => ({ ok: false, code: 'INVALID_REQUEST', message });

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const onlyKeys = (o: Record<string, unknown>, keys: readonly string[]) => Object.keys(o).every((k) => keys.includes(k));

/** The request body, strictly: unknown keys, unknown values and anything that is not an id are refused, never repaired. */
export function parseLinkInput(raw: unknown): Parsed {
  if (!isObj(raw) || !onlyKeys(raw, ['ticket', 'subject'])) return no('The body is { ticket: { source, id }, subject: { kind, controlId? } } and nothing else.');
  const t = raw.ticket, s = raw.subject;
  if (!isObj(t) || !onlyKeys(t, ['source', 'id'])) return no('ticket is { source, id }.');
  if (typeof t.source !== 'string' || !(TICKET_SOURCES as readonly string[]).includes(t.source)) return no(`ticket.source is one of ${TICKET_SOURCES.join(', ')}.`);
  if (typeof t.id !== 'string' || !ID_RE.test(t.id)) return no('ticket.id is a ticket id from this device\'s tickets.');
  if (!isObj(s) || typeof s.kind !== 'string' || !(SUBJECT_KINDS as readonly string[]).includes(s.kind)) return no(`subject.kind is one of ${SUBJECT_KINDS.join(', ')}.`);
  const ticket = { source: t.source as TicketSource, id: t.id };
  if (s.kind === 'device') {
    if (!onlyKeys(s, ['kind'])) return no('A device subject is { kind: "device" } and nothing else.');
    return { ok: true, value: { ticket, subject: { kind: 'device' } } };
  }
  if (!onlyKeys(s, ['kind', 'controlId'])) return no('A finding subject is { kind: "finding", controlId }.');
  if (typeof s.controlId !== 'string' || !CONTROL_ID_RE.test(s.controlId)) return no('subject.controlId is a security control id.');
  return { ok: true, value: { ticket, subject: { kind: 'finding', controlId: s.controlId } } };
}

const ms = (v: Date | string | number | null | undefined): number => (v === null || v === undefined ? NaN : new Date(v).getTime());

/**
 * A finding link's freshness. `current` is the finding as stored now (status,
 * checkedAt, and its control's freshness limit), or null when the computer
 * has no such finding any more. A finding past its limit is `stale` and its
 * current status `unknown`, whatever it stored (as `effectiveStatus`).
 */
export function findingFreshness(
  observed: { status: string; at: Date | string | null },
  current: { status: string; checkedAt: Date | string | null; freshnessMs: number } | null,
  now: number,
): { freshness: Freshness; currentStatus: string | null; currentCheckedAt: string | null; newerReading: boolean } {
  if (!current) return { freshness: 'gone', currentStatus: null, currentCheckedAt: null, newerReading: false };
  const at = ms(current.checkedAt);
  const checkedIso = Number.isFinite(at) ? new Date(at).toISOString() : null;
  const newerReading = Number.isFinite(at) && Number.isFinite(ms(observed.at)) && at > ms(observed.at);
  if (!Number.isFinite(at) || now - at > current.freshnessMs) return { freshness: 'stale', currentStatus: 'unknown', currentCheckedAt: checkedIso, newerReading };
  const status = (FINDING_STATES as readonly string[]).includes(current.status) ? current.status : 'unknown';
  return { freshness: status === observed.status ? 'current' : 'changed', currentStatus: status, currentCheckedAt: checkedIso, newerReading };
}

/** A device-state link's freshness: the connectivity state now against the one observed. Never stale: connectivity is decided from the check-in time itself. */
export function deviceFreshness(
  observed: { status: string; at: Date | string | null },
  current: { state: string; lastSeenAt: Date | string | null },
): { freshness: Freshness; currentStatus: string; currentCheckedAt: string | null; newerReading: boolean } {
  const at = ms(current.lastSeenAt);
  const checkedIso = Number.isFinite(at) ? new Date(at).toISOString() : null;
  const newerReading = Number.isFinite(at) && (!Number.isFinite(ms(observed.at)) || at > ms(observed.at));
  return { freshness: current.state === observed.status ? 'current' : 'changed', currentStatus: current.state, currentCheckedAt: checkedIso, newerReading };
}

/** Words for the console and the docs. */
export const FRESHNESS_WORDS: Record<Freshness, string> = {
  current: 'Still the same',
  changed: 'Changed since linked',
  stale: 'Not re-checked: unknown now',
  gone: 'No longer reported',
};
