import { Controller, Get, HttpCode, Param, Post, Query, Req, Res, UseFilters, UseGuards } from '@nestjs/common';
import type { Response } from 'express';
import { readFileSync } from 'fs';
import * as path from 'path';
import { Public } from '../common/decorators/public.decorator';
import { Throttle } from '@nestjs/throttler';
import { THROTTLER_BURST, THROTTLER_MAIN } from '../common/throttling';
import { CONTRACT, CONTRACT_REVISION, INVENTORY_SNAPSHOTS_FEATURE, MAX_DELEGATION_TTL_S, MAX_JOB_TTL_S, MAX_REQUEST_BYTES } from './contract';
import { E, IntegrationError, IntegrationExceptionFilter } from './errors';
import { peerDiagnostics, capabilityList, idempotencyHeaderProblem } from './revision3';
import { IntegrationAuthGuard, type IntegrationRequest } from './integration-auth.guard';
import { IntegrationJobsService } from './jobs.service';
import { ActionProposalsService } from './action-proposals.service';
import { loadTrust } from './peers';
import { PrismaService } from '../prisma/prisma.service';
import { pausedKindsByCustomer } from '../containment/pause';
import { AlertEventsService } from '../monitoring/alert-events.service';
import { NoSignedApproval, NoStepUp, ObjectScope, SignedApproval } from '../common/decorators/route-controls.decorator';
import { inventoryFeatureActive } from './inventory-peer-gate';
import { servedSummaryFeatures } from './period-summary-peer-gate';

export const DELEGATION_HEADER = 'rem0te-delegation';

function version(): string {
  try {
    const f = process.env.VERSION_FILE ?? path.join(__dirname, '..', '..', '..', '..', '..', 'version.json');
    return (JSON.parse(readFileSync(f, 'utf8')) as { version?: string }).version ?? 'unknown';
  } catch { return 'unknown'; }
}

/**
 * Contract ticket-rmm-v1, rem0te side. Mounted at /api/integration/v1 (the
 * global /api/v1 prefix is excluded for it in main.ts).
 *
 * @Public() only takes the browser-session JwtAuthGuard out of the way;
 * IntegrationAuthGuard is the gate and refuses everything unsigned. An
 * `rk_` inventory API key is not a signature and gets 401 here — it cannot
 * submit, read, approve, launch or execute anything through this surface.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('peer')
@Controller('api/integration/v1')
@Public()
@UseGuards(IntegrationAuthGuard)
@UseFilters(IntegrationExceptionFilter)
// One ClientSt0r serves every organization from one address, so the per-IP
// defaults (20/s, 300/min) would throttle a whole MSP. Bounded, not lifted:
// every request still costs a signature check and a nonce insert.
@Throttle({ [THROTTLER_BURST]: { limit: 100, ttl: 1000 }, [THROTTLER_MAIN]: { limit: 3000, ttl: 60_000 } })
export class IntegrationController {
  constructor(private readonly jobs: IntegrationJobsService, private readonly proposals: ActionProposalsService, private readonly prisma: PrismaService) {}

  @Get('capabilities')
  async capabilities(@Req() req: IntegrationRequest) {
    const peer = req.integrationPeer!;
    const self = loadTrust()!.self;
    // 0.289 (§296) and 0.296 (§303): every proposed feature rem0te SERVES to this peer, each behind its own P19
    // gate, in one list (unioned at integration of stack-1238: two spreads of proposed_features overwrote each other).
    const served = [...((await inventoryFeatureActive(peer)).active ? [INVENTORY_SNAPSHOTS_FEATURE] : []), ...(await servedSummaryFeatures(peer))];
    const maps = await this.prisma.integrationOrgMapping.findMany({
      where: { peerId: peer.id, revokedAt: null }, orderBy: { externalOrgId: 'asc' },
      select: { externalOrgId: true, customerId: true },
    });
    const names = new Map((await this.prisma.customer.findMany({ where: { id: { in: maps.map((m) => m.customerId) } }, select: { id: true, name: true } })).map((c) => [c.id, c.name]));
    // 0.298.1 (perf.capabilities-pause-batch): every mapped business's paused kinds in one read (the same answer,
    // in KINDS order, as activePause per kind); until 0.298.1 five sequential reads per organization.
    const pausedBy = await pausedKindsByCustomer(this.prisma, maps.map((m) => m.customerId));
    const organizations = maps.map((m) => ({ organization_id: m.externalOrgId, business_id: m.customerId, business_name: names.get(m.customerId) ?? '', paused: pausedBy.get(m.customerId) ?? [] }));
    // 0.293 (§300): P25 (actions_r8_v1) only when this server's switch names it AND this peer's signed capabilities list it.
    const offer = await this.proposals.offer(peer);
    return {
      contract: CONTRACT,
      contract_revision: CONTRACT_REVISION,
      rem0te_version: version(),
      audience: peer.audience,
      peer_id: peer.id,
      organizations,
      features: {
        ticket_analysis: true,
        model_comparison: true,
        endpoint_evidence: ['inventory', 'heartbeat'],
        // Catalog actions that may be PROPOSED (v0.26). Proposing authorizes
        // nothing: approval is a passkey quorum on rem0te's approval signer,
        // and the agent verifies that signature, not this surface.
        actions: offer.actions,
        // v0.29: alert events, polling and ticket linkage.
        alerts: true,
      },
      // Revision 3 (0.158, P1): what this rem0te offers, and the diagnostics
      // a peer may request (read-only catalog keys that take no parameters).
      capabilities: capabilityList({ proposable: this.proposals.proposable().length > 0 }),
      diagnostics: peerDiagnostics(),
      model_profiles: peer.modelProfiles,
      limits: {
        max_model_profiles: 3,
        max_job_ttl_seconds: MAX_JOB_TTL_S,
        max_delegation_ttl_seconds: MAX_DELEGATION_TTL_S,
        max_request_bytes: MAX_REQUEST_BYTES,
      },
      signing_keys: [
        { kid: self.keyId, alg: 'Ed25519', public_key_pem: self.publicKeyPem },
        ...self.previousKeys.map((k) => ({ kid: k.kid, alg: 'Ed25519' as const, public_key_pem: k.publicKeyPem })),
      ],
      // PROPOSED P25 (capabilities-r8 under proposed/): absent unless actions_r8_v1 is active for this peer.
      ...(offer.schemas ? { action_schemas: offer.schemas } : {}),
      // 0.289 (§296), 0.296 (§303): a proposed feature rem0te SERVES (P24's
      // reads, P32's reads, P33's summary groups) is named here only to a peer for which P19's double
      // opt-in holds (this server's switch, then the peer's signed
      // capabilities). Otherwise the field is absent, so a strict revision-3
      // validator is never handed it. Never in PEER_CAPABILITIES.
      ...(served.length ? { proposed_features: served } : {}),
    };
  }

  @ObjectScope('endpoint', 'owner', 'peer')
  @Post('jobs')
  @HttpCode(202)
  async submit(@Req() req: IntegrationRequest, @Res({ passthrough: true }) res: Response) {
    idempotencyHeader(req);
    const out = await this.jobs.submit(req.integrationPeer!, req.body, header(req, DELEGATION_HEADER));
    if (out.replayed) { res.status(200); res.setHeader('idempotent-replayed', 'true'); }
    return out.job;
  }

  @Get('jobs/:job_id')
  async get(@Req() req: IntegrationRequest, @Param('job_id') jobId: string) {
    return this.jobs.get(req.integrationPeer!, jobId, header(req, DELEGATION_HEADER));
  }

  @Get('jobs/:job_id/events')
  async events(@Req() req: IntegrationRequest, @Param('job_id') jobId: string, @Query('after') after?: string) {
    const n = after && /^\d{1,9}$/.test(after) ? Number(after) : 0;
    return this.jobs.events(req.integrationPeer!, jobId, n, header(req, DELEGATION_HEADER));
  }
}

@NoStepUp()
@NoSignedApproval()
@ObjectScope('endpoint', 'peer')
@Controller('api/integration/v1')
@Public()
@UseGuards(IntegrationAuthGuard)
@UseFilters(IntegrationExceptionFilter)
@Throttle({ [THROTTLER_BURST]: { limit: 20, ttl: 1000 }, [THROTTLER_MAIN]: { limit: 300, ttl: 60_000 } })
export class IntegrationActionsController {
  constructor(private readonly proposals: ActionProposalsService) {}

  @SignedApproval('plan')
  @ObjectScope('endpoint', 'owner', 'peer')
  @Post('action-proposals')
  @HttpCode(201)
  async propose(@Req() req: IntegrationRequest, @Res({ passthrough: true }) res: Response) {
    idempotencyHeader(req);
    const out = await this.proposals.propose(req.integrationPeer!, req.body, header(req, DELEGATION_HEADER));
    if (out.replayed) { res.status(200); res.setHeader('idempotent-replayed', 'true'); }
    return out.proposal;
  }

  @ObjectScope('endpoint', 'owner', 'peer')
  @Get('action-proposals/:job_id')
  async get(@Req() req: IntegrationRequest, @Param('job_id') jobId: string) {
    return this.proposals.get(req.integrationPeer!, jobId, header(req, DELEGATION_HEADER));
  }

  /**
   * 0.295 (§302, PROPOSED P28): gap fill for a proposal's signed status events; a 404 unless the feature is offered
   * to this peer. The object is the peer's own proposal in the delegated technician's business (no computer is read).
   */
  @ObjectScope('peer')
  @Get('action-proposals/:job_id/events')
  async events(@Req() req: IntegrationRequest, @Param('job_id') jobId: string, @Query('after') after?: string) {
    const n = after && /^\d{1,9}$/.test(after) ? Number(after) : 0;
    return this.proposals.events(req.integrationPeer!, jobId, n, header(req, DELEGATION_HEADER));
  }
}

/**
 * Monitoring alerts (v0.29). Service-level: no delegated technician, because
 * nothing here acts on a computer or for a person. Every route is scoped to
 * an organization mapped to the calling peer, and to alerts that peer was
 * sent an `alert.raised` for. Linking a ticket is the only write, and it
 * grants nothing.
 */
@NoStepUp()
@NoSignedApproval()
@ObjectScope('peer')
@Controller('api/integration/v1/alerts')
@Public()
@UseGuards(IntegrationAuthGuard)
@UseFilters(IntegrationExceptionFilter)
@Throttle({ [THROTTLER_BURST]: { limit: 50, ttl: 1000 }, [THROTTLER_MAIN]: { limit: 1200, ttl: 60_000 } })
export class IntegrationAlertsController {
  constructor(private readonly alerts: AlertEventsService) {}

  @Get('events')
  async events(@Req() req: IntegrationRequest, @Query('organization_id') org?: string, @Query('after') after?: string, @Query('revision') revision?: string) {
    const n = after && /^\d{1,9}$/.test(after) ? Number(after) : 0;
    // 0.294 (§301): `revision=5` reads PROPOSED revision 5's own sequence (a revision 5 peer only); absent is revision 3, as before.
    if (revision !== undefined && revision !== '3' && revision !== '5') throw E.invalid('revision must be 3 or 5');
    return this.alerts.poll(req.integrationPeer!, org, n, revision === '5' ? 5 : 3);
  }

  @Get(':alert_id')
  async get(@Req() req: IntegrationRequest, @Param('alert_id') id: string, @Query('organization_id') org?: string) {
    return this.alerts.get(req.integrationPeer!, org, id);
  }

  @Post(':alert_id/ticket')
  @HttpCode(201)
  async link(@Req() req: IntegrationRequest, @Param('alert_id') id: string, @Res({ passthrough: true }) res: Response) {
    const out = await this.alerts.linkTicket(req.integrationPeer!, id, req.body);
    if (out.replayed) { res.status(200); res.setHeader('idempotent-replayed', 'true'); }
    return out.alert;
  }
}

function header(req: IntegrationRequest, name: string): string | undefined {
  const v = req.headers[name];
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

/**
 * Revision 3, P9: an `Idempotency-Key` header is accepted only when it equals
 * the body's `idempotency_key`; a mismatch is 400 and nothing is recorded.
 */
function idempotencyHeader(req: IntegrationRequest) {
  const problem = idempotencyHeaderProblem(req.headers['idempotency-key'], (req.body as { idempotency_key?: unknown } | undefined)?.idempotency_key);
  if (problem) throw new IntegrationError(400, 'IDEMPOTENCY_KEY_MISMATCH', problem);
}
