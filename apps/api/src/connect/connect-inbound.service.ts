import { Injectable, Logger } from '@nestjs/common';
import { Prisma, type ConnectConnection } from '@prisma/client';
import { createHash, randomUUID } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import {
  CLIENT_ASSERTION_TYPE, ConnectError, PROTOCOL_ID, authenticateResourceRequest, buildPairingAck, buildProbeResponse, codeMatches,
  egressNets, exchangeCodeSha256, hashCode, issueAccessToken, normalizeAddress, normalizeCode, publicJwk, publicKeyFromJwk, qcSas,
  qcTranscriptFromMessages, shortAuthenticationString, thumbprint, transcriptHash, unverifiedHeader, unverifiedPayload,
  verifyClientAssertion, verifyDpopProof, verifyEvent, verifyExchange, verifyPairingPoll, verifyPairingRequest,
} from './vendor/agit8or-connect/src/index.ts';
import { CollectingReplay, ConnectStore } from './connect-store.service';
import { ConnectService } from './connect.service';
import { pairingPepper } from './connect-env';
import { ACCEPTED_EVENTS } from './connect-catalog';
import { cerr } from './connect-errors';
import { ConnectSyncService } from './connect-sync.service';
import { ConnectDirectoryService } from './connect-directory.service';

/**
 * The inbound half of agit8or-connect/1 and Quick Connect 1.1 (0.271, §274).
 *
 * Order on every route (IP_ALLOWLIST_AND_BOOTSTRAP.md §1.3,
 * SECURITY_ARCHITECTURE.md §1): Connect switched off → 404; the source
 * address through the app's trusted-proxy setting; both source layers must
 * admit it (installation: CONNECT_SOURCE_ALLOW; connection: the rules of the
 * connection the request names) → else `403 source_not_authorised`, before
 * any verification, and naming an unknown connection answers exactly the
 * same; then the protocol's own verification; single-use values recorded
 * last, in one transaction with the state change; the authenticated
 * connection is the one whose rules matched (binding, by construction:
 * the rules consulted are those of the connection the credentials name).
 *
 * §10 of the owner's directive: an inbound message never authorizes
 * anything on a device. Two connection-level events are accepted and every
 * other type is refused `event_type_not_allowed`; nothing here reaches
 * ActionsService, scripts, patching, policy or remote control.
 *
 * 0.287 (§294): every route that names a connection answers 503 `kill_switch`
 * while its operator tenant's kill switch is engaged, right after the source
 * gate (so an unadmitted source still learns nothing) and before any
 * verification, token, receipt or state change. Discovery and health name no
 * connection or tenant and are unchanged.
 */
const LIVE = ['testing', 'active'];
const sha = (s: string) => createHash('sha256').update(s).digest('hex');
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const json = (v: unknown) => v as Prisma.InputJsonValue;

@Injectable()
export class ConnectInboundService {
  private readonly logger = new Logger(ConnectInboundService.name);
  /** Folded, per-process refusal counts (never a chain-audited row per unauthenticated refusal: §1.6). */
  readonly refusals = new Map<string, number>();

  constructor(private readonly prisma: PrismaService, private readonly store: ConnectStore, private readonly connect: ConnectService, private readonly sync: ConnectSyncService, private readonly directory: ConnectDirectoryService) {}

  private refuse(reason: string): ConnectError {
    this.refusals.set(reason, (this.refusals.get(reason) ?? 0) + 1);
    return cerr('source_not_authorised', 'source address not admitted', 403);
  }

  /** Steps 0–7: on, and both layers admit the source for these connection-layer nets. */
  private gate(source: string | undefined, nets: string[], reason: string): void {
    this.connect.assertEnabled();
    if (!source || !ConnectStore.admits(source, nets)) throw this.refuse(reason);
  }

  private async connection(id: string): Promise<ConnectConnection | null> {
    if (!UUID.test(id ?? '')) return null;
    return this.prisma.connectConnection.findUnique({ where: { id } });
  }

  /** Rules for routes that name no connection: every live connection's normal rules and every unexpired pairing rule. */
  private async unionNets(): Promise<string[]> {
    const rows = await this.prisma.connectSourceRule.findMany({
      where: {
        OR: [{ expiresAt: null }, { expiresAt: { gt: new Date() } }],
        AND: [{ OR: [{ connectionId: null }, { connection: { state: { notIn: ['revoked', 'failed'] } } }] }],
      },
      select: { net: true }, take: 2000,
    });
    return [...new Set(rows.map((r) => r.net))];
  }

  // ── discovery and health ───────────────────────────────────────────────────

  async discovery(source: string | undefined) {
    this.gate(source, await this.unionNets(), 'discovery');
    return this.connect.discoveryDoc();
  }

  async health(source: string | undefined) {
    this.gate(source, await this.unionNets(), 'health');
    return { status: 'ok', protocol: PROTOCOL_ID, installation_id: await this.connect.installationId(), time: Math.floor(Date.now() / 1000) };
  }

  // ── v1 pairing, responder ───────────────────────────────────────────────────

  async pairing(source: string | undefined, body: unknown) {
    const rows = await this.prisma.connectSourceRule.findMany({ where: { purpose: 'pairing', inviteId: { not: null }, expiresAt: { gt: new Date() } }, select: { net: true } });
    this.gate(source, rows.map((r) => r.net), 'pairing');
    const request = typeof (body as { request?: unknown })?.request === 'string' ? String((body as { request: string }).request) : '';
    if (!request || request.length > 8192) throw cerr('invalid_request', 'request missing');
    const app = await this.connect.ourApp();
    const replay = new CollectingReplay();
    const { claims, jwk } = verifyPairingRequest(request, { responderInstallation: app.installation_id, replay });
    const pepper = pairingPepper();
    const now = new Date();
    const hash = hashCode(String(claims.pairing_code ?? ''), pepper);
    const invite = await this.prisma.connectPairingInvite.findUnique({ where: { codeHash: hash } });
    const open = invite && !invite.usedAt && !invite.burnedAt && invite.expiresAt > now && invite.failures < 5 && codeMatches(String(claims.pairing_code), invite.codeHash, pepper);
    // The code was only valid from the addresses its invitation named.
    const fromInvite = open ? (invite.peerEgress as string[]) : [];
    if (!open || !ConnectStore.admits(source!, fromInvite)) {
      // Every wrong code counts against every open invitation; at 5 they all burn (PROTOCOL.md §5.1), counted in the database.
      await this.prisma.$executeRaw`UPDATE "ConnectPairingInvite" SET "failures" = "failures" + 1 WHERE "usedAt" IS NULL AND "burnedAt" IS NULL AND "expiresAt" > NOW()`;
      const burned = await this.prisma.$executeRaw`UPDATE "ConnectPairingInvite" SET "burnedAt" = NOW() WHERE "usedAt" IS NULL AND "burnedAt" IS NULL AND "failures" >= 5`;
      const anyOpen = await this.prisma.connectPairingInvite.count({ where: { usedAt: null, burnedAt: null, expiresAt: { gt: now } } });
      if (burned > 0 || (anyOpen === 0 && await this.prisma.connectPairingInvite.count({ where: { burnedAt: { gt: new Date(Date.now() - 600_000) } } }) > 0)) throw cerr('pairing_locked', 'too many wrong codes', 403);
      throw cerr('invalid_pairing_code', 'wrong, expired or used code', 400);
    }
    await this.connect.kill.assertReleased(invite.tenantId); // 0.287 (§294): the kill switch, after the source gate
    const id = randomUUID();
    const requestId = randomUUID();
    const key = await this.prisma.$transaction(async (tx) => {
      await this.store.commitReplay(tx, replay);
      const used = await tx.connectPairingInvite.updateMany({ where: { id: invite.id, usedAt: null, burnedAt: null }, data: { usedAt: new Date(), connectionId: id } });
      if (used.count !== 1) throw cerr('invalid_pairing_code', 'code already used', 400);
      const appClaim = claims.app as Record<string, unknown>;
      await tx.connectConnection.create({ data: {
        id, tenantId: invite.tenantId, name: invite.name, role: 'responder', flow: 'code', state: 'awaiting_local_approval', createdById: invite.createdById,
        remoteInstallationId: String(claims.iss), remoteAppType: String(appClaim.type ?? '').slice(0, 64), remoteDisplayName: String(appClaim.display_name ?? '').slice(0, 200),
        remoteAppVersion: String(appClaim.version ?? '').slice(0, 64), remoteConnectionId: String(claims.connection_id).slice(0, 64), remoteKeys: ConnectStore.jwkList([jwk]),
        discoveryUrl: typeof claims.discovery_url === 'string' ? claims.discovery_url.slice(0, 512) : null,
        peerRequestedScopes: Array.isArray(claims.requested_scopes) ? (claims.requested_scopes as unknown[]).map(String).slice(0, 64) : [],
        peerEgress: json(invite.peerEgress), pairingRequestId: requestId, pairingRequestJti: String(claims.jti), lastInboundAt: new Date(),
      } });
      await tx.connectSourceRule.updateMany({ where: { inviteId: invite.id }, data: { connectionId: id } });
      const k = await this.store.newKey(tx, id, 'active');
      const t = transcriptHash({ requestJws: request, requestJti: String(claims.jti), initiatorInstallation: String(claims.iss), initiatorJkt: thumbprint(publicKeyFromJwk(jwk)), responderInstallation: app.installation_id, responderJkt: thumbprint(k) });
      await tx.connectConnection.update({ where: { id }, data: { transcriptHash: t, sas: shortAuthenticationString(t) } });
      await tx.connectPairingRequest.create({ data: { id: requestId, connectionId: id, requestJti: String(claims.jti), status: 'pending', expiresAt: new Date(Date.now() + 3600_000) } });
      return k;
    });
    const ack = buildPairingAck(key, { responderApp: app, initiatorInstallation: String(claims.iss), requestId, requestJti: String(claims.jti), connectionId: id });
    await this.store.auditLog('CONNECT_PAIRING', { tenantId: invite.tenantId, connectionId: id, op: 'pairing_request_received', meta: { initiator: String(claims.iss), flow: 'code' } });
    return { status: 'pending_approval', request_id: requestId, ack };
  }

  async pairingStatus(source: string | undefined, requestId: string, body: unknown) {
    const req = UUID.test(requestId ?? '') ? await this.prisma.connectPairingRequest.findUnique({ where: { id: requestId } }) : null;
    const c = req ? await this.connection(req.connectionId) : null;
    this.gate(source, c ? await this.store.connectionNets(c.id) : [], 'pairing_status');
    if (!req || !c) throw this.refuse('pairing_status');
    await this.connect.kill.assertReleased(c.tenantId); // 0.287 (§294): the kill switch, after the source gate
    const proof = typeof (body as { proof?: unknown })?.proof === 'string' ? String((body as { proof: string }).proof) : '';
    const initiatorKey = ConnectStore.peerRing(c.remoteKeys).values().next().value;
    if (!initiatorKey) throw cerr('invalid_request', 'no initiator key', 400);
    const replay = new CollectingReplay();
    verifyPairingPoll(proof, initiatorKey, { initiatorInstallation: c.remoteInstallationId!, responderInstallation: await this.connect.installationId(), requestId: req.id, replay });
    await this.prisma.$transaction(async (tx) => {
      await this.store.commitReplay(tx, replay);
      await tx.connectConnection.update({ where: { id: c.id }, data: { lastInboundAt: new Date() } });
    });
    if ((req.status === 'approved' || req.status === 'rejected') && req.resultJws) return { status: req.status, result: req.resultJws };
    return { status: req.status === 'expired' ? 'expired' : 'pending' };
  }

  // ── Quick Connect exchange, responder ──────────────────────────────────────

  async qcExchange(source: string | undefined, body: unknown, dpop: string) {
    const exchange = typeof (body as { exchange?: unknown })?.exchange === 'string' ? String((body as { exchange: string }).exchange) : '';
    // The source layer runs first, keyed by the code hash read from the UNVERIFIED payload (spec §5.6).
    const codeSha = exchange.length <= 8192 ? exchangeCodeSha256(exchange) : '';
    const grant = codeSha ? await this.prisma.connectQcGrant.findUnique({ where: { codeSha256: codeSha } }) : null;
    const rules = grant ? await this.prisma.connectSourceRule.findMany({ where: { connectionId: grant.connectionId, purpose: 'pairing', expiresAt: { gt: new Date() } }, select: { net: true } }) : [];
    this.gate(source, rules.map((r) => r.net), 'qc_exchange');
    if (!grant || grant.status !== 'authorised') throw this.refuse('qc_exchange');
    const c = await this.connection(grant.connectionId);
    if (!c || c.state !== 'pending_pairing') throw this.refuse('qc_exchange');
    await this.connect.kill.assertReleased(c.tenantId); // 0.287 (§294): the kill switch, after the source gate
    const app = await this.connect.ourApp();
    const replay = new CollectingReplay();
    const invitation = unverifiedPayload(grant.invitationJws) as Record<string, unknown>;
    const claims = verifyExchange(exchange, {
      dpop, url: this.connect.endpoints().qc_exchange, invitation: invitation as never, invitationJwk: grant.invitationJwk, acceptJws: grant.acceptJws,
      codeSha256: grant.codeSha256, codeExpiresAt: Math.floor(grant.codeExpiresAt.getTime() / 1000), responderInstallation: app.installation_id, replay,
    });
    const key = await this.store.activeKey(c.id);
    const requestId = randomUUID();
    const t = qcTranscriptFromMessages(grant.invitationJws, grant.acceptJws, exchange);
    await this.prisma.$transaction(async (tx) => {
      await this.store.commitReplay(tx, replay);
      const used = await tx.connectQcGrant.updateMany({ where: { id: grant.id, status: 'authorised' }, data: { status: 'exchanged', observedSource: normalizeAddress(source!) } });
      if (used.count !== 1) throw cerr('code_used', '', 400);
      await tx.connectConnection.update({ where: { id: c.id }, data: {
        state: 'awaiting_local_approval', remoteKeys: ConnectStore.jwkList([publicJwk(publicKeyFromJwk(grant.invitationJwk))]), remoteConnectionId: String(claims.connection_id),
        discoveryUrl: typeof claims.discovery_url === 'string' ? claims.discovery_url.slice(0, 512) : c.discoveryUrl,
        peerRequestedScopes: Array.isArray(claims.requested_scopes) ? (claims.requested_scopes as unknown[]).map(String).slice(0, 64) : c.peerRequestedScopes,
        pairingRequestId: requestId, pairingRequestJti: String(claims.jti), transcriptHash: t, sas: qcSas(t), lastInboundAt: new Date(), version: { increment: 1 },
      } });
      await tx.connectPairingRequest.create({ data: { id: requestId, connectionId: c.id, requestJti: String(claims.jti), status: 'pending', expiresAt: new Date(Date.now() + 3600_000) } });
    });
    const ack = buildPairingAck(key, { responderApp: app, initiatorInstallation: String(claims.iss), requestId, requestJti: String(claims.jti), connectionId: c.id });
    await this.store.auditLog('CONNECT_PAIRING', { tenantId: c.tenantId, connectionId: c.id, op: 'quick_connect_exchange_received', meta: { observed_source: normalizeAddress(source!) } });
    return { status: 'pending_approval', request_id: requestId, ack };
  }

  // ── token endpoint ─────────────────────────────────────────────────────────

  async token(source: string | undefined, form: Record<string, unknown>, dpop: string) {
    const clientId = typeof form?.client_id === 'string' ? form.client_id : '';
    const c = await this.connection(clientId);
    this.gate(source, c ? await this.store.connectionNets(c.id, ['normal']) : [], 'token');
    if (!c) throw this.refuse('token');
    await this.connect.kill.assertReleased(c.tenantId); // 0.287 (§294): the kill switch, after the source gate
    if (form.grant_type !== 'client_credentials' || form.client_assertion_type !== CLIENT_ASSERTION_TYPE || typeof form.client_assertion !== 'string') throw cerr('invalid_request', 'client credentials with a private_key_jwt assertion are required');
    if (!LIVE.includes(c.state)) {
      await this.store.auditLog('CONNECT_CREDENTIAL', { tenantId: c.tenantId, connectionId: c.id, op: 'token_denied', meta: { error_code: 'invalid_client', state: c.state } });
      throw cerr('invalid_client', 'connection is not active', 401);
    }
    const endpoint = this.connect.endpoints().token;
    let kid = '';
    try { kid = String(unverifiedHeader(form.client_assertion).kid ?? ''); } catch { /* verify refuses it below */ }
    const ring = await this.connect.peerKeys(c, kid);
    const replay = new CollectingReplay();
    try {
      const a = verifyClientAssertion(form.client_assertion, ring, { clientId: c.id, tokenEndpoint: endpoint, replay });
      const proof = verifyDpopProof(dpop, { method: 'POST', url: endpoint, replay, expectedJkt: a.kid });
      const asked = typeof form.scope === 'string' && form.scope.trim() ? [...new Set(form.scope.trim().split(/\s+/))] : null;
      const granted = c.inboundScopes;
      if (asked && asked.some((s) => !granted.includes(s))) throw cerr('invalid_scope', 'a requested scope is not granted', 400);
      const scopes = asked ?? granted;
      const key = await this.store.activeKey(c.id);
      const issued = issueAccessToken(key, { issuer: await this.connect.installationId(), clientId: c.id, scopes, jkt: proof.jkt });
      await this.prisma.$transaction(async (tx) => {
        await this.store.commitReplay(tx, replay);
        await tx.connectConnection.update({ where: { id: c.id }, data: { lastInboundAt: new Date() } });
      });
      await this.store.auditLog('CONNECT_CREDENTIAL', { tenantId: c.tenantId, connectionId: c.id, op: 'token_issued', meta: { scopes } });
      return { access_token: issued.token, token_type: 'DPoP', expires_in: 300, scope: scopes.join(' ') };
    } catch (e) {
      await this.store.auditLog('CONNECT_CREDENTIAL', { tenantId: c.tenantId, connectionId: c.id, op: 'token_denied', meta: { error_code: (e as ConnectError).code ?? 'error' } });
      throw e;
    }
  }

  // ── resources ──────────────────────────────────────────────────────────────

  /** One DPoP-bound call: the token's connection's rules admit the source, the token and proof verify, the connection is live now. */
  private async resource(source: string | undefined, headers: Record<string, string | string[] | undefined>, method: string, url: string) {
    const authorization = String(headers.authorization ?? '');
    let clientId = '';
    try { clientId = String(unverifiedPayload(authorization.replace(/^DPoP\s+/, '')).client_id ?? ''); } catch { /* */ }
    const c = await this.connection(clientId);
    this.gate(source, c ? await this.store.connectionNets(c.id, ['normal']) : [], 'resource');
    if (!c) throw this.refuse('resource');
    await this.connect.kill.assertReleased(c.tenantId); // 0.287 (§294): the kill switch, after the source gate
    const keys = await this.store.ourVerifyKeys(c.id);
    const replay = new CollectingReplay();
    const { claims } = authenticateResourceRequest({
      authorization, dpop: String(headers.dpop ?? ''), method, url, issuer: await this.connect.installationId(), replay,
      tokenKeysFor: (cid) => (cid === c.id ? keys : new Map()),
    });
    // Checked against the live connection on every use (§6.2): state, tokens_not_before, scopes granted NOW.
    if (!LIVE.includes(c.state)) throw cerr('invalid_token', 'connection is not active', 401);
    if (c.tokensNotBefore && Number(claims.iat) * 1000 < c.tokensNotBefore.getTime()) throw cerr('invalid_token', 'token issued before a suspension, revocation or rotation reset', 401);
    const scopes = String(claims.scope ?? '').split(' ').filter((s) => s && c.inboundScopes.includes(s));
    await this.prisma.$transaction(async (tx) => {
      await this.store.commitReplay(tx, replay);
      await tx.connectConnection.update({ where: { id: c.id }, data: { lastInboundAt: new Date() } });
    });
    return { c, scopes };
  }

  async capabilities(source: string | undefined, headers: Record<string, string | string[] | undefined>) {
    const { c, scopes } = await this.resource(source, headers, 'GET', this.connect.endpoints().capabilities);
    if (!scopes.includes('connection:read')) throw cerr('insufficient_scope', '', 403);
    return { connection_id: c.id, scopes: c.inboundScopes, events: [...ACCEPTED_EVENTS, ...this.sync.inboundTypes(c)], tenant_grants: await this.tenantGrants(c) };
  }

  /**
   * 0.274 (§277): this connection's active tenant grants (PROTOCOL.md §5.2 and
   * §10), from this host's point of view: `remote_tenant` the peer's customer
   * id, `local_tenant` the business id it is mapped to here (the tenant on
   * rem0te's outbound events), `scopes` what the peer may do for it here now
   * (events:publish when the grant lets it send an event type and the scope is
   * granted to the connection). This connection only; never another's.
   */
  private async tenantGrants(c: { id: string; tenantId: string; inboundScopes: string[] }) {
    const rows = await this.prisma.connectTenantGrant.findMany({
      where: { connectionId: c.id, tenantId: c.tenantId, status: 'active' }, orderBy: { remoteTenant: 'asc' }, take: 5000,
      select: { remoteTenant: true, localRef: true, inboundEvents: true },
    });
    return rows.map((g) => ({ remote_tenant: g.remoteTenant, local_tenant: g.localRef, scopes: g.inboundEvents.length && c.inboundScopes.includes('events:publish') ? ['events:publish'] : [] }));
  }

  /**
   * 0.273 (§276, K3): GET {api_base}/customer-directory. The same gate, token,
   * proof, replay and live connection checks as every resource; then the
   * directory service reads the explicit selection now and the SDK's
   * customerDirectory refuses without the negotiated version and the live
   * customers:discover scope.
   */
  async customerDirectory(source: string | undefined, headers: Record<string, string | string[] | undefined>) {
    const { c, scopes } = await this.resource(source, headers, 'GET', `${this.connect.endpoints().api_base}/customer-directory`);
    return this.directory.exportFor(c, scopes);
  }

  async test(source: string | undefined, headers: Record<string, string | string[] | undefined>) {
    const { c, scopes } = await this.resource(source, headers, 'POST', this.connect.endpoints().test);
    return { ok: true, connection_id: c.id, scopes, protocol: PROTOCOL_ID, time: Math.floor(Date.now() / 1000) };
  }

  async probe(source: string | undefined, headers: Record<string, string | string[] | undefined>, body: unknown) {
    const { c } = await this.resource(source, headers, 'POST', this.connect.endpoints().qc_probe);
    const nonce = typeof (body as { nonce?: unknown })?.nonce === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test((body as { nonce: string }).nonce) ? (body as { nonce: string }).nonce : undefined;
    return buildProbeResponse({ observedSource: normalizeAddress(source!) ?? String(source), serverTime: Math.floor(Date.now() / 1000), connectionState: c.state, sourceCheck: 'ok', peerReachedAt: c.lastSuccessAt ? Math.floor(c.lastSuccessAt.getTime() / 1000) : null, nonce });
  }

  async jwks(source: string | undefined, connectionId: string) {
    const c = await this.connection(connectionId);
    this.gate(source, c ? await this.store.connectionNets(c.id) : [], 'jwks');
    if (!c || ['revoked', 'failed'].includes(c.state)) throw this.refuse('jwks');
    await this.connect.kill.assertReleased(c.tenantId); // 0.287 (§294): the kill switch, after the source gate
    return this.connect.ourJwks(c);
  }

  // ── events ─────────────────────────────────────────────────────────────────

  async events(source: string | undefined, headers: Record<string, string | string[] | undefined>, raw: Buffer | undefined) {
    const connId = String(headers['agit8or-connection'] ?? '');
    const c = await this.connection(connId);
    this.gate(source, c ? await this.store.connectionNets(c.id, ['normal']) : [], 'events');
    if (!c) throw this.refuse('events');
    await this.connect.kill.assertReleased(c.tenantId); // 0.287 (§294): the kill switch, after the source gate
    if (!LIVE.includes(c.state)) throw cerr('invalid_client', 'connection is not active', 401);
    const body = raw ?? Buffer.alloc(0);
    const flat: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers)) if (typeof v === 'string') flat[k] = v;
    const ring = await this.connect.peerKeys(c, String(headers['agit8or-key-id'] ?? ''));
    const app = await this.connect.ourApp();
    const { eventId } = verifyEvent(flat, body, ring, { sender: c.remoteInstallationId!, receiver: app.installation_id, connectionId: c.id });
    let env: Record<string, unknown>;
    try { env = JSON.parse(body.toString('utf8')); } catch { throw cerr('invalid_request', 'event body is not JSON'); }
    if (!env || typeof env !== 'object' || env.id !== eventId || env.sender !== c.remoteInstallationId) throw cerr('invalid_request', 'envelope does not match its headers');
    if (env.origin === app.installation_id || (typeof env.hops === 'number' && env.hops >= 4)) return { status: 'ignored_loop' };
    const type = String(env.type ?? '');
    // 0.272 (§275, K2): a tenant event on a route this connection negotiated and a registered profile handles goes to
    // the sync engine (grant, prepareSync, applySync in one transaction). K2 registers no domain profile, so on a real
    // connection there is none and everything below still applies.
    if (!ACCEPTED_EVENTS.includes(type) && typeof env.tenant === 'string' && env.tenant !== '' && this.sync.accepts(c, type)) {
      await this.prisma.connectConnection.update({ where: { id: c.id }, data: { lastInboundAt: new Date() } });
      return this.sync.receive(c, env, eventId);
    }
    // K1 accepts connection-level events only. A tenant event (or any other type) is refused and never acted on.
    if (!ACCEPTED_EVENTS.includes(type) || (env.tenant !== '' && env.tenant !== undefined && env.tenant !== null)) {
      await this.store.auditLog('CONNECT_EVENT_RECEIVED', { tenantId: c.tenantId, connectionId: c.id, op: 'event_refused', meta: { type: type.slice(0, 64), error_code: 'event_type_not_allowed' } });
      throw cerr('event_type_not_allowed', '', 403);
    }
    const inserted = await this.prisma.$executeRaw`INSERT INTO "ConnectInboundEvent" ("connectionId", "eventId", "type", "status", "receivedAt") VALUES (${c.id}, ${eventId}, ${type}, 'accepted', NOW()) ON CONFLICT DO NOTHING`;
    if (inserted !== 1) return { status: 'duplicate' };
    await this.prisma.connectConnection.update({ where: { id: c.id }, data: { lastInboundAt: new Date() } });
    await this.store.auditLog('CONNECT_EVENT_RECEIVED', { tenantId: c.tenantId, connectionId: c.id, op: 'event_accepted', meta: { type } });
    if (type === 'connect.connection.revoked') await this.connect.revokeNow(c, null, 'revoked_by_peer');
    return { status: 'accepted' };
  }

  /** Swept: expired single-use values, pairing rules, invitations and Quick Connect grants. Only ever removes. */
  async sweep(): Promise<void> {
    const now = new Date();
    await this.store.pruneReplay();
    await this.prisma.connectSourceRule.deleteMany({ where: { expiresAt: { lt: now } } });
    const stale = await this.prisma.connectQcGrant.findMany({ where: { status: 'authorised', codeExpiresAt: { lt: new Date(Date.now() - 900_000) } }, select: { connectionId: true } });
    for (const g of stale) {
      const c = await this.prisma.connectConnection.findUnique({ where: { id: g.connectionId } });
      if (c && c.state === 'pending_pairing') {
        await this.prisma.$transaction(async (tx) => {
          await tx.connectConnection.update({ where: { id: c.id }, data: { state: 'failed', lastErrorCode: 'code_expired', lastErrorAt: now } });
          await this.store.wipeKeys(tx, c.id);
          await tx.connectQcGrant.updateMany({ where: { connectionId: c.id }, data: { status: 'failed' } });
        });
      }
    }
    void sha; void egressNets; void normalizeCode;
  }
}
