/**
 * Ticket links for a device's security findings and state (0.173,
 * cs.ticket-subject-links, §163): the words for what the server decides.
 *
 * Pure: no import, no fetch, no clock. The server
 * (GET /endpoints/:id/ticket-links, apps/api/src/psa/subject-links.ts)
 * decides every link's freshness from the current rows; this file only names
 * it. Unknown and stale are never "still failing" and never "fixed".
 */

export type TicketRef =
  | { source: 'psa'; id: string; ref: string | null; connectorKind?: string | null; createdAt?: string }
  | { source: 'clientst0r'; id: string; ref: string | null; ticketId?: string | null; peerId?: string | null; kind?: string; createdAt?: string };

export interface SubjectLinkView {
  id: string;
  ticket: TicketRef;
  subject: { kind: 'finding'; deviceId: string; controlId: string; title: string | null } | { kind: 'device'; deviceId: string };
  observed: { status: string; at: string | null };
  now: { status: string | null; at: string | null };
  freshness: 'current' | 'changed' | 'stale' | 'gone';
  newerReading: boolean;
  linkedAt: string;
}

export interface SubjectLinksData {
  links: SubjectLinkView[];
  more: boolean;
  device: { state: string; lastSeenAt: string | null };
  tickets: TicketRef[];
  findings: { controlId: string; title: string | null; status: string; checkedAt: string }[];
  canLink: boolean;
}

/** The server's FRESHNESS, in order, with its words and tone. */
export const FRESHNESS_VIEW: Record<SubjectLinkView['freshness'], { label: string; tone: 'success' | 'warning' | 'unknown' | 'neutral' }> = {
  current: { label: 'Still the same', tone: 'success' },
  changed: { label: 'Changed since linked', tone: 'warning' },
  stale: { label: 'Not re-checked: unknown now', tone: 'unknown' },
  gone: { label: 'No longer reported', tone: 'neutral' },
};

/** A finding's status or a device's state, in words. Anything unlisted is said as it is. */
export const STATE_WORDS: Record<string, string> = {
  pass: 'Passing', fail: 'Failing', unknown: 'Unknown', not_applicable: 'Not applicable',
  online: 'Online', agent_silent: 'Reachable, agent silent', offline: 'Offline',
};
export const stateWord = (s: string | null) => (s === null ? 'Not reported' : STATE_WORDS[s] ?? s);

/** "PSA ticket T-1001" / "ClientSt0r ticket CS-12" / "PSA ticket (no reference)". */
export function ticketLabel(t: TicketRef): string {
  const kind = t.source === 'psa' ? 'PSA ticket' : 'ClientSt0r ticket';
  return t.ref ? `${kind} ${t.ref}` : `${kind} (no reference)`;
}

/** The subject in words: the control's title (or its id), or the device's state. */
export function subjectLabel(s: SubjectLinkView['subject']): string {
  return s.kind === 'device' ? 'Device state' : (s.title ?? s.controlId);
}

/** Whether the card is drawn: only when there is a ticket to link or a link to show (standalone first). */
export function cardShown(d: Pick<SubjectLinksData, 'links' | 'tickets'> | null | undefined): boolean {
  return !!d && (d.links.length > 0 || d.tickets.length > 0);
}
