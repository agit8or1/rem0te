import { ConflictException, ForbiddenException, HttpException, Injectable, ServiceUnavailableException } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { activePause, pauseMessage } from '../containment/pause';
import { controlById, effectiveStatus } from '../security-center/controls';
import { SecurityExceptionsService } from '../security-center/security-exceptions.service';
import { loadTrust, type Peer } from './peers';
import { SECURITY_SNAPSHOT_FEATURE } from './contract';
import { proposedFeatureOn, switchedOffMessage } from './proposed-features';
import { buildSecuritySnapshot, SECURITY_SHARE_FIELDS, SECURITY_SHARE_NOT_SENT } from './security-share';
import { outboundDecision, stableEventIdOf } from './outbound-guard';
import { ActorResolverService } from '../rbac/actor-resolver.service';
import { peerOffersSecurity, securitySnapshotEvent, sendSecuritySnapshot } from './security-share.client';

export type ShareCode =
  | 'READY' | 'NOT_CONFIGURED' | 'NO_BUSINESS' | 'NOT_MAPPED' | 'AMBIGUOUS_MAPPING' | 'CONTAINED'
  | 'PEER_UNSUPPORTED' | 'PEER_UNREACHABLE';

type Gate =
  | { ok: true; code: 'READY'; message: string; peer: Peer; organizationId: string }
  | { ok: false; code: Exclude<ShareCode, 'READY'>; message: string; peerId?: string; organizationId?: string };

/**
 * 0.186 (§176, R01): sending needs both, on the device, from one grant for a
 * technician (AccessControlService.canOnEndpoint / assertEndpointCapabilities).
 */
export const SHARE_REQUIRES = [CAP.SECURITY_VIEW, CAP.COMPUTERS_EDIT] as const;

const NEEDS = `Needs ClientSt0r support for ${SECURITY_SNAPSHOT_FEATURE}`;
const DAY = 86_400_000;

/**
 * Sharing a device's security findings and scores with ClientSt0r (0.154,
 * cs.security; PROPOSED P17, INTEGRATION_COORDINATION.md §5D).
 *
 * A person asks, from the device's Security tab; nothing is sent on a timer.
 * Order, each before anything leaves rem0te:
 *
 *   1. scope: the device through `assertEndpointInScope` (another
 *      business's device, or one no grant of a technician reaches, is a 404);
 *   2. security:view AND computers:edit on this device (403 NO_CAPABILITY,
 *      audited). 0.186 (§176, R01): through canOnEndpoint, so for a
 *      technician both come from ONE grant that reaches this device; before
 *      0.186 computers:edit was read from the union of every grant;
 *   3. the gate: the integration configured, the device's business mapped
 *      to exactly one ClientSt0r organization, no `integration` pause (the
 *      peer is not even asked for its capabilities under one), and the peer's
 *      signed capabilities listing `security_findings_v1`;
 *   4. the snapshot, from the Center's own rows (security-share.ts);
 *   5. SECURITY_SHARE_REQUESTED with logOrFail: ids, counts and closed
 *      values, never a title or anything else as text;
 *   6. 0.186 (§176, R07): `recheck` — the person, the device's customer, the
 *      mapping, the peer and the pause, read again immediately before the
 *      send; the event id is stable for the same snapshot (idempotent);
 *   7. one signed POST to the peer's events URL, then SECURITY_SHARE_FINISHED.
 *
 * It writes nothing but audit rows, and changes nothing on any device.
 */
@Injectable()
export class SecurityShareService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly exceptions: SecurityExceptionsService,
    private readonly actors: ActorResolverService,
  ) {}

  /** Whether a snapshot can be sent for this business now. Contacts the peer only for its capabilities, and never under a pause. */
  async gate(customerId: string | null): Promise<Gate> {
    const trust = loadTrust();
    if (!trust || trust.peers.size === 0) return { ok: false, code: 'NOT_CONFIGURED', message: 'The ClientSt0r integration is not configured on this server.' };
    if (!customerId) return { ok: false, code: 'NO_BUSINESS', message: 'This device belongs to no customer, so it has no ClientSt0r organization.' };
    const pause = await activePause(this.prisma, 'integration', customerId);
    if (pause) return { ok: false, code: 'CONTAINED', message: pauseMessage(pause, 'integration') };
    const maps = (await this.prisma.integrationOrgMapping.findMany({ where: { customerId, revokedAt: null }, orderBy: { createdAt: 'asc' } }))
      .filter((m) => trust.peers.has(m.peerId));
    if (maps.length === 0) return { ok: false, code: 'NOT_MAPPED', message: 'This customer is not mapped to a ClientSt0r organization. A Platform Admin maps it under Administration → Integrations.' };
    if (maps.length > 1) return { ok: false, code: 'AMBIGUOUS_MAPPING', message: 'This customer is mapped to more than one ClientSt0r peer; Rem0te will not guess which one to send to.' };
    const m = maps[0];
    const peer = trust.peers.get(m.peerId)!;
    const ids = { peerId: peer.id, organizationId: m.externalOrgId };
    // 0.189 (§179): a proposed feature, off on this server until switched on; the peer is not asked.
    if (!proposedFeatureOn(SECURITY_SNAPSHOT_FEATURE)) return { ok: false, code: 'PEER_UNSUPPORTED', message: switchedOffMessage(SECURITY_SNAPSHOT_FEATURE), ...ids };
    if (!peer.capabilitiesUrl) return { ok: false, code: 'PEER_UNSUPPORTED', message: `${NEEDS}. The peers file names no capabilitiesUrl for ${peer.id}, so Rem0te cannot tell whether ClientSt0r accepts it.`, ...ids };
    const caps = await peerOffersSecurity(peer);
    if (caps.code) return { ok: false, code: 'PEER_UNREACHABLE', message: `Could not read ClientSt0r's capabilities (${caps.code}). Try again shortly.`, ...ids };
    if (!caps.offered) return { ok: false, code: 'PEER_UNSUPPORTED', message: `${NEEDS}: its capabilities do not list it yet.`, ...ids };
    return { ok: true, code: 'READY', message: `Ready: sent to ClientSt0r (${peer.id}) for organization ${m.externalOrgId}.`, peer, organizationId: m.externalOrgId };
  }

  /** The device's findings and latest daily score, read as the Center reads them, with the exceptions that hold now. */
  private async snapshot(endpoint: { id: string; customerId: string | null }, now: number) {
    const ep = await this.prisma.endpoint.findUniqueOrThrow({ where: { id: endpoint.id }, select: { id: true, platform: true } });
    const rows = await this.prisma.endpointSecurityFinding.findMany({
      // 0.186 (§176, R07): only the device's current customer's rows; a moved
      // device never carries the old customer's findings anywhere.
      where: { endpointId: endpoint.id, customerId: endpoint.customerId ?? '__none__' },
      orderBy: { controlId: 'asc' },
      select: { id: true, endpointId: true, customerId: true, controlId: true, status: true, checkedAt: true, fingerprint: true },
    });
    // The fingerprint is read for the exception decision only; it never reaches the snapshot.
    const fails = rows.filter((r) => { const c = controlById(r.controlId); return !!c && effectiveStatus(c, r.status, r.checkedAt, now) === 'fail'; });
    const held = await this.exceptions.holdingFor(fails, now);
    const daily = await this.prisma.endpointScoreDaily.findFirst({
      where: { endpointId: endpoint.id, customerId: endpoint.customerId ?? '__none__', day: { gte: new Date(now - 3 * DAY) } },
      orderBy: { day: 'desc' },
      select: { day: true, postureScore: true, postureCoverage: true, postureConfidence: true, healthScore: true, healthCoverage: true, healthConfidence: true, computedAt: true },
    });
    return buildSecuritySnapshot(ep, rows.map((r) => ({ controlId: r.controlId, status: r.status, checkedAt: r.checkedAt, held: held.has(r.id) })), daily, now);
  }

  /**
   * 0.186 (§176, R07): the snapshot's stable event id: the same snapshot of
   * the same device, for the same peer and organization, is one event.
   */
  private snapshotEventId(peerId: string, organizationId: string, endpointId: string, body: ReturnType<typeof buildSecuritySnapshot>): string {
    return stableEventIdOf('rem0te-security-snapshot-idem-v1', [peerId, organizationId, endpointId, JSON.stringify(body)]);
  }

  /**
   * 0.186 (§176, R07): every fact the send was authorized on, read again from
   * the database immediately before the one POST, after the gate and the
   * snapshot (the gate itself waited on the peer's capabilities):
   *
   *   - the person: still an active account that reaches this computer with
   *     every one of SHARE_REQUIRES from one grant (R01), rebuilt as at a
   *     grant redemption (ActorResolverService.contextFor), so a suspension,
   *     a revoked or expired assignment or a removed capability since the
   *     request started stops it;
   *   - the device: still the same customer's;
   *   - the mapping: still exactly this peer and organization for it;
   *   - the peer: still in the peers file;
   *   - containment: no `integration` pause.
   */
  private async recheck(actor: ActorContext, ep: { id: string; customerId: string | null; tenantId: string | null }, peerId: string, organizationId: string): Promise<{ ok: true } | { ok: false; code: string }> {
    const live = await this.actors.contextFor(actor.userId, actor.tenantId ?? ep.tenantId ?? '', actor.businessId);
    let requesterAllowed = false;
    if (live) {
      try {
        await this.acl.assertEndpointCapabilities(live, ep.id, SHARE_REQUIRES);
        requesterAllowed = true;
      } catch { requesterAllowed = false; }
    }
    const [device, maps, paused] = await Promise.all([
      this.prisma.endpoint.findUnique({ where: { id: ep.id }, select: { customerId: true } }),
      ep.customerId ? this.prisma.integrationOrgMapping.findMany({ where: { customerId: ep.customerId, revokedAt: null }, select: { peerId: true, externalOrgId: true, customerId: true } }) : Promise.resolve([] as { peerId: string; externalOrgId: string; customerId: string }[]),
      ep.customerId ? activePause(this.prisma, 'integration', ep.customerId) : Promise.resolve(null),
    ]);
    const trust = loadTrust();
    const live2 = maps.filter((m) => trust?.peers.has(m.peerId));
    const only = live2.length === 1 ? live2[0] : null;
    const d = outboundDecision({
      peerConfigured: !!trust?.peers.has(peerId),
      mappingCustomerId: only && only.peerId === peerId && only.externalOrgId === organizationId ? only.customerId : (live2.length === 0 ? null : '__changed__'),
      expectedCustomerId: ep.customerId ?? '__none__',
      deviceCustomerId: device?.customerId ?? null,
      requesterAllowed,
      paused: !!paused,
    });
    if (d.action === 'send') return { ok: true };
    return { ok: false, code: d.action === 'hold' ? 'CONTAINED' : d.reason };
  }

  /**
   * What the console shows before anything is sent: availability, and
   * exactly what would leave rem0te.
   *
   * 0.186 (§176, R01): the preview is security:view from the grant on THIS
   * computer (it shows what the Security tab shows); `canShare` is every one
   * of SHARE_REQUIRES on this computer from one grant (canOnEndpoint), never
   * `can()` over the union of a technician's grants.
   */
  async status(actor: ActorContext, id: string) {
    const ep = await this.acl.assertEndpointCapabilities(actor, id, [CAP.SECURITY_VIEW]);
    const gate = await this.gate(ep.customerId);
    const body = await this.snapshot(ep, Date.now());
    return {
      feature: SECURITY_SNAPSHOT_FEATURE,
      configured: gate.code !== 'NOT_CONFIGURED',
      available: gate.ok,
      code: gate.code,
      message: gate.message,
      peerId: gate.ok ? gate.peer.id : gate.peerId ?? null,
      organizationId: gate.organizationId ?? null,
      canShare: this.acl.canOnEndpoint(actor, ep.id, SHARE_REQUIRES),
      requires: [...SHARE_REQUIRES],
      fields: SECURITY_SHARE_FIELDS,
      notSent: SECURITY_SHARE_NOT_SENT,
      preview: body,
    };
  }

  async share(actor: ActorContext, id: string) {
    // 0.186 (§176, R01): a computer the caller cannot see is a 404, before
    // anything else and without an audit row naming it.
    const ep = await this.acl.assertEndpointInScope(actor, id, null);
    const base = {
      actorId: actor.userId, actorIp: actor.ip, actorAgent: actor.userAgent,
      tenantId: ep.tenantId ?? undefined, customerId: ep.customerId ?? undefined,
      resource: 'endpoint', resourceId: id,
    };
    const refuse = async (code: string, err: HttpException, extra: Record<string, unknown> = {}): Promise<never> => {
      await this.audit.log({ ...base, action: 'SECURITY_SHARE_REFUSED', meta: { feature: SECURITY_SNAPSHOT_FEATURE, code, ...extra } });
      throw err;
    };
    // 0.186 (§176, R01): security:view AND computers:edit on THIS computer,
    // from one grant for a technician. Two grants never combine.
    if (!this.acl.canOnEndpoint(actor, ep.id, SHARE_REQUIRES)) {
      await refuse('NO_CAPABILITY', new ForbiddenException({ code: 'NO_CAPABILITY', message: `Sending a security summary to ClientSt0r needs ${CAP.SECURITY_VIEW} and ${CAP.COMPUTERS_EDIT} on this computer${actor.technician ? ', from one assignment that covers it' : ''}.` }));
    }
    const gate = await this.gate(ep.customerId);
    if (!gate.ok) {
      const ids = { peerId: gate.peerId, organizationId: gate.organizationId };
      if (gate.code === 'CONTAINED') await refuse(gate.code, new ForbiddenException({ code: 'CONTAINED', message: gate.message }), ids);
      if (gate.code === 'PEER_UNREACHABLE') await refuse(gate.code, new ServiceUnavailableException({ code: gate.code, message: gate.message }), ids);
      return refuse(gate.code, new ConflictException({ code: gate.code, message: gate.message }), ids);
    }

    const body = await this.snapshot(ep, Date.now());
    const ev = securitySnapshotEvent(gate.peer, gate.organizationId, body, this.snapshotEventId(gate.peer.id, gate.organizationId, ep.id, body));
    const ids = { feature: SECURITY_SNAPSHOT_FEATURE, peerId: gate.peer.id, organizationId: gate.organizationId, eventId: ev.event_id };
    // 0.186 (§176, R07): every authorization fact again, immediately before it leaves.
    const again = await this.recheck(actor, ep, gate.peer.id, gate.organizationId);
    if (!again.ok) {
      const err = again.code === 'CONTAINED' || again.code === 'REQUESTER_REVOKED'
        ? new ForbiddenException({ code: again.code, message: again.code === 'CONTAINED' ? 'Integration is paused for this customer.' : 'Your access to this computer changed; nothing was sent.' })
        : new ConflictException({ code: again.code, message: 'The device, its customer\'s ClientSt0r mapping or the peer changed; nothing was sent.' });
      return refuse(again.code, err, { ...ids, stage: 'before_send' });
    }
    // The record of what left is written before it leaves, or nothing leaves.
    await this.audit.logOrFail({
      ...base, action: 'SECURITY_SHARE_REQUESTED',
      meta: {
        ...ids, counts: body.counts, findings: body.findings.length, truncated: body.truncated,
        posture: body.posture.state, health: body.health.state, snapshotDay: body.snapshot_day,
      },
    });
    const r = await sendSecuritySnapshot(gate.peer, ev);
    // What was transmitted (the event id, counts above) and whether the peer accepted it: ids and closed values only.
    await this.audit.log({ ...base, action: 'SECURITY_SHARE_FINISHED', meta: { ...ids, status: r.ok ? 'accepted' : 'failed', code: r.ok ? null : r.status } });
    if (!r.ok) throw new HttpException({ code: 'PEER_REFUSED', message: `ClientSt0r did not accept the security summary (${r.status}).` }, 502);
    return { sent: true, eventId: ev.event_id, peerId: gate.peer.id, organizationId: gate.organizationId, findings: body.findings.length, counts: body.counts };
  }
}
