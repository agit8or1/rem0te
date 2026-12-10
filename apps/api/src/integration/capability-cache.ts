/**
 * The ClientSt0r peer's capabilities, cached per peer with a simple circuit
 * breaker (0.102, UX P0-5; audit F-16; acceptance P-3).
 *
 * A peer's failure must never slow local work (docs/ux/STANDALONE_REQUIREMENTS.md
 * S-3). Before 0.102 the History tab's summary gate cached for 60 s but
 * retried a failure after 15 s, every concurrent view of an empty cache asked
 * the peer at once, and the PSA connector's "does the peer offer tickets?"
 * asked on every call with no cache at all. Now:
 *
 *  - one answer per peer is believed for `ttlMs` (60 s by default);
 *  - a failure opens the breaker: the peer is not asked again for
 *    `openMs` (60 s by default), and every caller gets the failure at once;
 *  - concurrent callers share one request (single flight), so a slow peer is
 *    asked once, not once per open tab;
 *  - a success closes the breaker.
 *
 * Pure: it imports only types, and the fetcher and clock are injected
 * (unit-integration-status.mjs drives it with a fake of each).
 */
import type { PeerCapabilities } from './contract';
import type { Peer } from './peers';

/**
 * 0.173 (CX-4, "as of"): `at` is when this answer was read from the peer, in
 * epoch ms, so a page can say how old what it shows is. A cached answer keeps
 * the time it was read, never the time it was handed out.
 */
export type CapsAnswer = ({ ok: true; doc: PeerCapabilities } | { ok: false; code: string }) & { at: number };
type Entry = CapsAnswer;

export interface CapabilityCacheOptions {
  /** How long a document is believed. 0 asks every time (the browser suite). */
  ttlMs: number;
  /** How long the breaker stays open after a failure. Never longer than it takes to ask once a minute. */
  openMs: number;
  now?: () => number;
  /** The error's code, or a fixed one for anything else. */
  codeOf?: (e: unknown) => string;
}

export class CapabilityCache {
  private readonly entries = new Map<string, Entry>();
  private readonly inflight = new Map<string, Promise<Entry>>();
  /** Requests actually sent, per peer: what the breaker is measured by. */
  readonly asked = new Map<string, number>();
  private readonly now: () => number;
  private readonly codeOf: (e: unknown) => string;

  constructor(private readonly fetcher: (peer: Peer) => Promise<PeerCapabilities>, private readonly opts: CapabilityCacheOptions) {
    this.now = opts.now ?? Date.now;
    this.codeOf = opts.codeOf ?? (() => 'CAPABILITIES_FAILED');
  }

  /** The cached answer while it is fresh, the shared in-flight request, or one new request. Never throws. */
  async get(peer: Peer): Promise<CapsAnswer> {
    const hit = this.entries.get(peer.id);
    if (hit && this.now() - hit.at < (hit.ok ? this.opts.ttlMs : this.opts.openMs)) return strip(hit);
    const pending = this.inflight.get(peer.id);
    if (pending) return strip(await pending);
    const p = this.ask(peer);
    this.inflight.set(peer.id, p);
    try { return strip(await p); } finally { this.inflight.delete(peer.id); }
  }

  /** Whether the breaker is open for this peer now (the last answer failed and is still within `openMs`). */
  isOpen(peerId: string): boolean {
    const e = this.entries.get(peerId);
    return !!e && !e.ok && this.now() - e.at < this.opts.openMs;
  }

  private async ask(peer: Peer): Promise<Entry> {
    this.asked.set(peer.id, (this.asked.get(peer.id) ?? 0) + 1);
    let e: Entry;
    try { e = { at: this.now(), ok: true, doc: await this.fetcher(peer) }; }
    catch (err) { e = { at: this.now(), ok: false, code: this.codeOf(err) }; }
    this.entries.set(peer.id, e);
    return e;
  }
}

function strip(e: Entry): CapsAnswer {
  return e.ok ? { ok: true, doc: e.doc, at: e.at } : { ok: false, code: e.code, at: e.at };
}

/** The defaults: 60 s believed, 60 s open. `INTEGRATION_CAPABILITIES_TTL_MS=0` (tests) asks every time. */
export function capsTimings(env: Record<string, string | undefined>): { ttlMs: number; openMs: number } {
  const raw = Number(env.INTEGRATION_CAPABILITIES_TTL_MS ?? 60_000);
  const ttlMs = Number.isFinite(raw) && raw >= 0 ? raw : 60_000;
  return { ttlMs, openMs: Math.min(ttlMs, 60_000) };
}
