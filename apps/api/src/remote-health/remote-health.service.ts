import { Injectable, Logger, NotFoundException } from '@nestjs/common';
import * as net from 'net';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { RustdeskService } from '../common/rustdesk.service';
import { UpdateTrustService } from '../update-trust/update-trust.service';
import { PublicUrlService } from '../platform/public-url.service';
import { runsSignedAgent } from '../common/agent-identity';
import { queryHbbsOnline } from '../enrollment/hbbs-presence';
import {
  CONNECT_NOTE_WINDOW_MS, LIVE_PRESENCE_TTL_MS, RELAY_PROBE_TTL_MS, SEEN_WRITE_EVERY_MS,
  connectNote, listFacts, remoteHealth, type PresenceRead, type RelayProbe, type TransportInput,
} from './facts';
import { repairPlan, type RepairFacts } from './repair';
import { legacyCodeForTests } from '../update-trust/standard-agent';

/** Candidate secrets older than this are not "waiting" (the diagnostics card's window). */
const CANDIDATE_LIVE_MS = 15 * 60_000;
const PEER_ID_RE = /^[0-9]{6,15}$/;

/**
 * hbbs and hbbr's ports. A test stack may name two others
 * (REMOTE_HEALTH_TEST_PORTS="a,b"), read only under NODE_ENV=test and only for
 * a relay host of 127.0.0.1, so production always probes 21116 and 21117.
 */
function relayPorts(host: string): [number, number] {
  const raw = process.env.REMOTE_HEALTH_TEST_PORTS ?? '';
  if (process.env.NODE_ENV === 'test' && host === '127.0.0.1' && /^[0-9]{4,5},[0-9]{4,5}$/.test(raw)) {
    const [a, b] = raw.split(',').map(Number);
    return [a, b];
  }
  return [21116, 21117];
}

function tcpProbe(host: string, port: number, timeoutMs = 2500): Promise<boolean> {
  return new Promise((resolve) => {
    const s = net.connect({ host, port });
    let done = false;
    const finish = (ok: boolean) => { if (done) return; done = true; s.destroy(); resolve(ok); };
    s.setTimeout(timeoutMs, () => finish(false));
    s.on('connect', () => finish(true));
    s.on('error', () => finish(false));
  });
}

/**
 * Three facts about reaching a computer, and the local repair path (0.171,
 * §161). See facts.ts and repair.ts for the rules; this service only gathers
 * the evidence.
 *
 *   - Presence: the stale sweep (EnrollmentService.markStaleEndpointsOffline)
 *     already asks hbbs every minute; it hands the answer here through
 *     `recordPresence`, once, and this keeps the latest in memory (a restart
 *     reads Unknown until the next sweep, never an old answer as current) and
 *     writes `Endpoint.hbbsSeenAt` at most every five minutes per computer.
 *     Only `recordPresence` writes that column.
 *   - The device page asks hbbs about its one computer itself (one
 *     OnlineRequest, bounded, reused for 15 s), so its Transport is current
 *     even between sweeps.
 *   - Relay: one TCP probe of hbbs and hbbr from this server, reused for a
 *     minute, one at a time.
 *
 * Reads only. It writes nothing but `hbbsSeenAt`, sends nothing to a
 * computer, and the repair plan is text.
 */
@Injectable()
export class RemoteHealthService {
  private readonly logger = new Logger(RemoteHealthService.name);
  private presence: { at: number; answered: boolean; registered: Set<string> } | null = null;
  private readonly live = new Map<string, PresenceRead & { registered: boolean | null }>();
  private relayCache: (RelayProbe & { host: string | null }) | null = null;
  private relayInflight: Promise<RelayProbe & { host: string | null }> | null = null;

  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly rustdesk: RustdeskService,
    private readonly updateTrust: UpdateTrustService,
    private readonly urls: PublicUrlService,
  ) {}

  /**
   * The stale sweep's presence answer. `online` is null when hbbs could not
   * be asked. Never throws: the sweep's own work comes first.
   */
  async recordPresence(at: Date, nodes: { endpointId: string; rustdeskId: string }[], online: Set<string> | null): Promise<void> {
    const registered = new Set<string>();
    if (online) for (const n of nodes) if (online.has(n.rustdeskId)) registered.add(n.endpointId);
    this.presence = { at: at.getTime(), answered: online !== null, registered };
    if (registered.size === 0) return;
    try {
      await this.prisma.endpoint.updateMany({
        where: { id: { in: [...registered] }, OR: [{ hbbsSeenAt: null }, { hbbsSeenAt: { lt: new Date(at.getTime() - SEEN_WRITE_EVERY_MS) } }] },
        data: { hbbsSeenAt: at },
      });
    } catch (e) {
      this.logger.warn(`could not record hbbs presence: ${(e as Error).message}`);
    }
  }

  /** The sweep's latest presence read, for the relay card. */
  presenceRead(): PresenceRead | null {
    return this.presence ? { at: this.presence.at, answered: this.presence.answered } : null;
  }

  /** The list's per-device facts: check-in, and transport from the sweep's latest answer. */
  listFactsFor(r: { id: string; lastSeenAt: Date | null; hbbsSeenAt: Date | null; hasRustdesk: boolean }, now: number) {
    const p = this.presence;
    return listFacts({
      lastSeenAt: r.lastSeenAt,
      transport: {
        hasRustdeskId: r.hasRustdesk,
        presence: p ? { at: p.at, answered: p.answered, registered: p.answered ? p.registered.has(r.id) : null } : null,
        lastRegisteredAt: r.hbbsSeenAt,
      },
    }, now);
  }

  /** This server's relay, probed at most once a minute. */
  async relay(): Promise<RelayProbe & { host: string | null }> {
    const now = Date.now();
    if (this.relayCache?.checkedAt && now - this.relayCache.checkedAt < RELAY_PROBE_TTL_MS) return this.relayCache;
    if (!this.relayInflight) {
      this.relayInflight = (async () => {
        const config = await this.rustdesk.serverConfig().catch(() => null);
        if (!config) return { configured: false, checkedAt: null, rendezvous: null, relay: null, host: null };
        const [p1, p2] = relayPorts(config.host);
        const at = Date.now();
        const [rendezvous, relay] = await Promise.all([tcpProbe(config.host, p1), tcpProbe(config.host, p2)]);
        return { configured: true, checkedAt: at, rendezvous, relay, host: config.host };
      })().then((r) => { this.relayCache = r; this.relayInflight = null; return r; }, () => {
        this.relayInflight = null;
        return { configured: true, checkedAt: null, rendezvous: null, relay: null, host: null };
      });
    }
    return this.relayInflight;
  }

  /** GET remote-health/relay: the server-wide fact, for the device list's header. */
  async relayView() {
    const now = Date.now();
    const r = await this.relay();
    const f = remoteHealth({ lastSeenAt: null, relay: r, relayPresence: this.presenceRead(), transport: { hasRustdeskId: false, presence: null, lastRegisteredAt: null } }, now);
    return { relay: f.relay, computedAt: f.computedAt };
  }

  private async livePresence(rustdeskId: string): Promise<(PresenceRead & { registered: boolean | null }) | null> {
    if (!PEER_ID_RE.test(rustdeskId)) return null;
    const now = Date.now();
    const hit = this.live.get(rustdeskId);
    if (hit && now - hit.at < LIVE_PRESENCE_TTL_MS && now >= hit.at) return hit;
    const online = await queryHbbsOnline([rustdeskId], {
      host: process.env.HBBS_PRESENCE_HOST || undefined,
      port: Number(process.env.HBBS_PRESENCE_PORT) || undefined,
      timeoutMs: 2500,
    }).catch(() => null);
    const v = { at: now, answered: online !== null, registered: online === null ? null : online.has(rustdeskId) };
    if (this.live.size > 5000) this.live.clear();
    this.live.set(rustdeskId, v);
    return v;
  }

  /**
   * GET endpoints/:id/remote-health. computers:view, the computer through
   * assertEndpointInScope and endpointVisibilityWhere AND the id (another
   * business's, or one outside a grant, is a 404).
   */
  async forDevice(actor: ActorContext, endpointId: string) {
    this.acl.assertCapability(actor, 'computers:view');
    await this.acl.assertEndpointInScope(actor, endpointId, 'computers:view');
    const ep = await this.prisma.endpoint.findFirst({
      where: { AND: [this.acl.endpointVisibilityWhere(actor), { id: endpointId }] },
      select: {
        id: true, platform: true, lastSeenAt: true, hbbsSeenAt: true, agentVersion: true, updateChannel: true, signedSeenAt: true,
        trayPairedAt: true, trayProtocol: true,
        rustdeskNode: { select: { rustdeskId: true, agentSecretHash: true, candidateSecretHash: true, candidateSecretSeenAt: true } },
        agentMigrations: { where: { completedAt: null, cancelledAt: null }, orderBy: { requestedAt: 'desc' }, take: 1, select: { fetchedAt: true, dispatchedAt: true, holdReason: true } },
      },
    });
    if (!ep) throw new NotFoundException('Computer not found');
    const now = Date.now();
    const node = ep.rustdeskNode;
    const hasRustdeskId = !!node?.rustdeskId && PEER_ID_RE.test(node.rustdeskId);

    const [relay, live, mode, last] = await Promise.all([
      this.relay(),
      hasRustdeskId ? this.livePresence(node!.rustdeskId!) : Promise.resolve(null),
      this.updateTrust.mode().catch(() => null),
      // 0.198.0 (ra.connect-not-answering): the caller's own latest Connect to this device only, so the note shows nobody else's sessions.
      this.prisma.supportSession.findFirst({
        where: { endpointId: ep.id, technicianId: actor.userId, createdAt: { gte: new Date(now - CONNECT_NOTE_WINDOW_MS) } },
        orderBy: { createdAt: 'desc' },
        select: { createdAt: true, clientOpenedAt: true, connectionConfirmedAt: true, status: true },
      }),
    ]);
    // The device's own answer when it has one; else the sweep's.
    const sweep = this.presence;
    const presence: TransportInput['presence'] = live?.answered ? live
      : sweep ? { at: sweep.at, answered: sweep.answered, registered: sweep.answered ? sweep.registered.has(ep.id) : null }
        : live;
    const health = remoteHealth({
      lastSeenAt: ep.lastSeenAt,
      relay, relayPresence: this.presenceRead(),
      transport: { hasRustdeskId, presence, lastRegisteredAt: ep.hbbsSeenAt },
    }, now);

    const platform = /^win/i.test(ep.platform ?? '') ? 'windows' : /^linux/i.test(ep.platform ?? '') ? 'linux'
      : /^(macos|mac|darwin|osx)/i.test(ep.platform ?? '') ? 'macos' : 'other';
    const signed = runsSignedAgent({ updateChannel: ep.updateChannel, signedSeenAt: ep.signedSeenAt }, new Date(now));
    const mig = ep.agentMigrations[0] ?? null;
    const portalHost = hostOf(this.urls.apiConfigured());
    const facts: RepairFacts = {
      platform,
      agent: signed ? 'signed' : ep.agentVersion ? 'standard' : 'none',
      checkIn: health.checkIn.state,
      transport: health.transport.state,
      // 0.202 (§194): a standard agent is read-only everywhere but under the test switch.
      updateTrust: mode ? (mode.mode === 'legacy_allowed' && legacyCodeForTests() ? 'legacy_allowed' : 'signed_only') : null,
      migration: mig ? { state: mig.fetchedAt ? 'fetched' : mig.dispatchedAt ? 'dispatched' : mig.holdReason ? 'held' : 'pending', fetched: !!mig.fetchedAt } : null,
      candidateSecret: !!(node?.candidateSecretHash && node.candidateSecretSeenAt && now - node.candidateSecretSeenAt.getTime() < CANDIDATE_LIVE_MS),
      noDeviceSecret: !!node && !node.agentSecretHash && platform === 'windows',
      trayPaired: platform !== 'windows' || !ep.agentVersion ? null : signed ? true : !!ep.trayPairedAt,
      portalHost,
    };
    const note = connectNote(health.transport, health.checkIn,
      last ? { at: last.createdAt, clientOpenedAt: last.clientOpenedAt, confirmedAt: last.connectionConfirmedAt, status: last.status } : null, now);
    return { ...health, connectNote: note, relayHost: relay.host, repair: repairPlan(facts) };
  }
}

/** The host of a configured URL, or null for none or one that does not parse. */
function hostOf(url: string | null): string | null {
  if (!url) return null;
  try { return new URL(url).host; } catch { return null; }
}
