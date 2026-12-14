/**
 * Three facts about reaching a computer, never one (0.171, §161,
 * docs/connecting.md "Three facts, never one").
 *
 *   check-in    the Rem0te agent's own heartbeat (`Endpoint.lastSeenAt`),
 *               current inside HEARTBEAT_STALE_MS (§49)
 *   relay       this server's RustDesk rendezvous (hbbs, TCP 21116) and
 *               relay (hbbr, TCP 21117), probed from the Rem0te server, and
 *               whether hbbs answered the presence question at all
 *   transport   whether hbbs says the computer's RustDesk ID is registered:
 *               its presence answer (OnlineRequest, enrollment/hbbs-presence.ts),
 *               which is what keeps `isOnline` true while the agent is silent
 *
 * Each has its own state and age, and none is folded into another. In
 * particular there is no "online" here: a computer can check in with RustDesk
 * broken, or be registered with hbbs with its agent dead, and the console
 * says each in its own words.
 *
 * **An unknown value is Unknown, never fine.** A probe that never ran, an
 * answer older than its freshness window, hbbs not answering, a computer with
 * no RustDesk ID: each is `unknown`, with the reason, and never `current`,
 * `reachable` or `registered`.
 *
 * Pure: it imports only the shared heartbeat window and reads no clock (every
 * time is passed in). unit-remote-health.mjs tests it directly.
 */
import { HEARTBEAT_STALE_MS } from '../common/connectivity';

export { HEARTBEAT_STALE_MS };

/** A relay probe answer older than this is not shown as an answer. */
export const RELAY_FRESH_MS = 5 * 60_000;
/** How long one relay probe is reused before another is made. */
export const RELAY_PROBE_TTL_MS = 60_000;
/** A presence answer older than this says nothing about now (the stale sweep asks every minute). */
export const PRESENCE_FRESH_MS = 3 * 60_000;
/** `Endpoint.hbbsSeenAt` is written at most this often per computer. */
export const SEEN_WRITE_EVERY_MS = 5 * 60_000;
/** One device page's live presence answer is reused for this long. */
export const LIVE_PRESENCE_TTL_MS = 15_000;

export const CHECK_IN_STATES = ['current', 'stale', 'never'] as const;
export const RELAY_STATES = ['reachable', 'partial', 'unreachable', 'unknown'] as const;
export const TRANSPORT_STATES = ['registered', 'not_registered', 'unknown'] as const;
export type CheckInState = (typeof CHECK_IN_STATES)[number];
export type RelayState = (typeof RELAY_STATES)[number];
export type TransportState = (typeof TRANSPORT_STATES)[number];

export interface Fact<S extends string> {
  state: S;
  /** One or two words: "Checked in", "Stale", "Unknown". */
  label: string;
  /** When the evidence was observed, ISO; null when there is none. */
  at: string | null;
  /** now − at, in ms; null with no evidence. */
  ageMs: number | null;
  /** One sentence: what the evidence shows, and what it does not. */
  detail: string;
  /** Where the evidence comes from. */
  source: string;
}

/** "just now", "4 min", "3 h", "12 d". */
export function ageWords(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return 'unknown';
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return 'just now';
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  return h < 48 ? `${h} h` : `${Math.floor(h / 24)} d`;
}
const ago = (ms: number | null) => { const w = ageWords(ms); return w === 'just now' || w === 'unknown' ? w : `${w} ago`; };

const toMs = (v: Date | string | number | null | undefined): number | null => {
  if (v === null || v === undefined) return null;
  const t = v instanceof Date ? v.getTime() : typeof v === 'number' ? v : new Date(v).getTime();
  return Number.isFinite(t) ? t : null;
};
const iso = (t: number | null) => (t === null ? null : new Date(t).toISOString());

/** The agent's heartbeat. */
export function checkInFact(lastSeenAt: Date | string | null | undefined, now: number): Fact<CheckInState> {
  const at = toMs(lastSeenAt);
  const source = 'Agent heartbeat (about every 3 minutes)';
  if (at === null) {
    return { state: 'never', label: 'Never checked in', at: null, ageMs: null, source,
      detail: 'This device\'s agent has never checked in, so nothing it would report (inventory, patches, monitoring, work) is known.' };
  }
  const age = Math.max(0, now - at);
  if (age <= HEARTBEAT_STALE_MS) {
    return { state: 'current', label: 'Checking in', at: iso(at), ageMs: age, source,
      detail: `Last check-in ${ago(age)}. The agent can receive work at its next check-in.` };
  }
  return { state: 'stale', label: 'Not checking in', at: iso(at), ageMs: age, source,
    detail: `No check-in for ${ageWords(age)}. Work queued for it waits, and what it reports is ${ageWords(age)} old. This says nothing about RustDesk: see Transport.` };
}

export interface RelayProbe {
  /** A relay host and key are configured (RustdeskService.serverConfig). */
  configured: boolean;
  /** When the TCP probe ran; null when it never has. */
  checkedAt: number | null;
  /** hbbs (21116) and hbbr (21117) accepted a TCP connection from this server; null when not probed. */
  rendezvous: boolean | null;
  relay: boolean | null;
}
export interface PresenceRead {
  /** When hbbs was asked. */
  at: number;
  /** False when hbbs could not be asked or did not answer. */
  answered: boolean;
}

/** This server's RustDesk relay, from the server's own side. */
export function relayFact(p: RelayProbe, presence: PresenceRead | null, now: number): Fact<RelayState> {
  const source = 'TCP connect from the Rem0te server to hbbs (21116) and hbbr (21117)';
  const pres = presence && now - presence.at <= PRESENCE_FRESH_MS
    ? (presence.answered ? ` hbbs answered the presence question ${ago(now - presence.at)}.` : ` hbbs did not answer the presence question ${ago(now - presence.at)}.`)
    : '';
  if (!p.configured) {
    return { state: 'unknown', label: 'Unknown', at: null, ageMs: null, source,
      detail: 'No RustDesk relay host is configured, so there is nothing to probe. A Platform Admin sets it under Settings.' };
  }
  if (p.checkedAt === null || p.rendezvous === null || p.relay === null) {
    return { state: 'unknown', label: 'Unknown', at: null, ageMs: null, source, detail: `Not probed yet.${pres}` };
  }
  const age = Math.max(0, now - p.checkedAt);
  if (age > RELAY_FRESH_MS) {
    return { state: 'unknown', label: 'Unknown', at: iso(p.checkedAt), ageMs: age, source,
      detail: `The last probe was ${ago(age)}, too old to say anything about now.${pres}` };
  }
  const caveat = ' This is seen from the Rem0te server, not from the device\'s or your network.';
  if (p.rendezvous && p.relay) {
    return { state: 'reachable', label: 'Reachable', at: iso(p.checkedAt), ageMs: age, source,
      detail: `hbbs and hbbr accepted connections ${ago(age)}.${pres}${caveat}` };
  }
  if (!p.rendezvous && !p.relay) {
    return { state: 'unreachable', label: 'Unreachable', at: iso(p.checkedAt), ageMs: age, source,
      detail: `Neither hbbs (21116) nor hbbr (21117) accepted a connection ${ago(age)}: no RustDesk session through this server can start.${pres}` };
  }
  return { state: 'partial', label: p.rendezvous ? 'Relay down' : 'Rendezvous down', at: iso(p.checkedAt), ageMs: age, source,
    detail: p.rendezvous
      ? `hbbs answered but hbbr (21117) did not ${ago(age)}: sessions that need the relay will fail.${pres}`
      : `hbbr answered but hbbs (21116) did not ${ago(age)}: devices cannot register and sessions cannot be set up.${pres}` };
}

export interface TransportInput {
  /** The computer has a RustDesk ID Rem0te can ask about. */
  hasRustdeskId: boolean;
  /** The freshest presence answer for this computer: the device page's own, or the stale sweep's. */
  presence: (PresenceRead & { registered: boolean | null }) | null;
  /** `Endpoint.hbbsSeenAt`: the last time an answer said registered (at most five minutes behind). */
  lastRegisteredAt: Date | string | null;
}

/** Is RustDesk on the device registered with this server's hbbs? */
export function transportFact(t: TransportInput, now: number): Fact<TransportState> {
  const source = 'hbbs presence (OnlineRequest), asked by the Rem0te server';
  const last = toMs(t.lastRegisteredAt);
  const lastWords = last === null ? ' Rem0te has not seen it registered (recorded from 0.171).' : ` Last seen registered ${ago(now - last)}.`;
  if (!t.hasRustdeskId) {
    return { state: 'unknown', label: 'Unknown', at: null, ageMs: null, source,
      detail: 'This device has no RustDesk ID on record, so hbbs cannot be asked about it.' };
  }
  const p = t.presence;
  if (!p) {
    return { state: 'unknown', label: 'Unknown', at: iso(last), ageMs: last === null ? null : now - last, source,
      detail: `hbbs has not been asked since the server started.${lastWords}` };
  }
  const age = Math.max(0, now - p.at);
  if (age > PRESENCE_FRESH_MS) {
    return { state: 'unknown', label: 'Unknown', at: iso(p.at), ageMs: age, source,
      detail: `The last answer was ${ago(age)}, too old to say anything about now.${lastWords}` };
  }
  if (!p.answered || p.registered === null) {
    return { state: 'unknown', label: 'Unknown', at: iso(p.at), ageMs: age, source,
      detail: `hbbs could not be asked ${ago(age)} (not running, on another host without HBBS_PRESENCE_HOST, or not answering).${lastWords}` };
  }
  if (p.registered) {
    return { state: 'registered', label: 'Registered', at: iso(p.at), ageMs: age, source,
      detail: `hbbs had this device's RustDesk registered ${ago(age)}: the device can reach the rendezvous server. It does not prove a session will connect, which also needs the relay or a direct path and the right password.` };
  }
  return { state: 'not_registered', label: 'Not registered', at: iso(p.at), ageMs: age, source,
    detail: `hbbs did not have this device's RustDesk registered ${ago(age)}.${lastWords} The device is off, offline, its RustDesk service is stopped, or it is pointed at another server.` };
}

/**
 * 0.198.0 (ra.connect-not-answering): registered, but not answering. hbbs's
 * registration (Transport) only shows the device's RustDesk can SEND to the
 * rendezvous server, which is UDP. To accept a session the device must also
 * answer the server's request to connect, over TCP. A device that is
 * half-asleep, whose RustDesk service is stuck, or whose network drops its
 * outgoing TCP keeps registering and never answers: the technician's RustDesk
 * then says it cannot connect through the rendezvous server, while the
 * console still shows the device registered. The note is that combination:
 * the caller's own latest Connect to this device, inside CONNECT_NOTE_WINDOW_MS,
 * opened RustDesk at least CONNECT_CONFIRM_GRACE_MS ago and was never
 * confirmed, and hbbs has the device registered now. It is a note beside the
 * three facts, never a fourth state of any of them, and it never says the
 * session failed: Rem0te confirms a connection only through the device's
 * agent, so with the agent silent it says that too.
 */
export const CONNECT_NOTE_WINDOW_MS = 2 * 60 * 60_000;
export const CONNECT_CONFIRM_GRACE_MS = 2 * 60_000;

export interface LastConnect {
  /** When the Connect was asked for (the session's createdAt). */
  at: Date | string;
  clientOpenedAt: Date | string | null;
  confirmedAt: Date | string | null;
  status: string;
}
export interface ConnectNote {
  kind: 'registered_not_answering';
  /** When the unconfirmed Connect opened RustDesk (ISO). */
  attemptAt: string;
  text: string;
}

export function connectNote(transport: Fact<TransportState>, checkIn: Fact<CheckInState>, last: LastConnect | null, now: number): ConnectNote | null {
  if (!last || transport.state !== 'registered') return null;
  const asked = toMs(last.at), opened = toMs(last.clientOpenedAt);
  if (asked === null || opened === null || now - asked > CONNECT_NOTE_WINDOW_MS) return null;
  if (toMs(last.confirmedAt) !== null || last.status === 'SESSION_STARTED' || last.status === 'CANCELED') return null;
  if (now - opened < CONNECT_CONFIRM_GRACE_MS) return null;
  const silent = checkIn.state !== 'current'
    ? ' Rem0te confirms a connection through the device\'s agent, and the agent is not checking in, so a session could have connected without Rem0te seeing it.'
    : '';
  return {
    kind: 'registered_not_answering',
    attemptAt: iso(opened)!,
    text: `Registered, but not answering: your Connect ${ago(now - opened)} opened RustDesk and no connection was confirmed, while this device's RustDesk is registered with the rendezvous server.${silent}`
      + ' Registration shows only that the device can send to the server. To accept a session it must also answer, and a device that is half-asleep, whose RustDesk service is stuck, or whose network drops its connections keeps registering without answering.'
      + ' If RustDesk said it could not connect through the rendezvous server, restart the device or its RustDesk service.',
  };
}

export interface RemoteHealth {
  checkIn: Fact<CheckInState>;
  relay: Fact<RelayState>;
  transport: Fact<TransportState>;
  /** The time these were worked out (ISO). */
  computedAt: string;
}

export function remoteHealth(i: { lastSeenAt: Date | string | null; relay: RelayProbe; relayPresence: PresenceRead | null; transport: TransportInput }, now: number): RemoteHealth {
  return {
    checkIn: checkInFact(i.lastSeenAt, now),
    relay: relayFact(i.relay, i.relayPresence, now),
    transport: transportFact(i.transport, now),
    computedAt: new Date(now).toISOString(),
  };
}

/** The list's two per-device facts, small: state and observed time only. */
export function listFacts(i: { lastSeenAt: Date | string | null; transport: TransportInput }, now: number) {
  const c = checkInFact(i.lastSeenAt, now);
  const t = transportFact(i.transport, now);
  return { checkIn: { state: c.state, at: c.at }, transport: { state: t.state, at: t.at, lastRegisteredAt: iso(toMs(i.transport.lastRegisteredAt)) } };
}
