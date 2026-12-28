import { Injectable, Logger } from '@nestjs/common';
import { Prisma, type ConnectConnection } from '@prisma/client';
import { createHash, randomBytes, randomUUID, timingSafeEqual, type KeyObject } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { servedAgentVersion } from '../common/served-version';
import {
  ConnectError, advertisedExtensions, canonicalJson, authorizationResponseUrl, authorizationUrl, buildAccept, buildClientAssertion,
  buildDpopProof, buildExchange, buildInvitation, buildPairingPoll, buildPairingRequest, buildPairingResult, checkAckKey,
  checkDiscoveredIdentity, checkNoDowngrade, classifyAddress, discoveryUrl, endorsedJwks, egressNets, generateCode, generatePkceVerifier, hashCode,
  negotiateExtensions, newDestination, normalizeAddress, normalizeHost, normalizeNet, pairingFlow, parseAuthorizationResponse,
  parseDiscoveryDocument, pkceChallenge, publicJwk, publicKeyFromJwk, qcGenerateCode, qcGenerateNonce, qcGenerateState,
  qcOriginOf, qcSas, qcTranscriptFromMessages, rowAad, sanitizeEvidence, shortAuthenticationString, signEvent, thumbprint,
  transcriptHash, unverifiedPayload, validateEgress, validateProbeResponse, verifyAccept, verifyEndorsedJwks, verifyInvitation,
  verifyPairingAck, verifyPairingResult, destinationDigest, destinationRecord, isPrivateNet,
  type ApprovedAddress, type PublicJwk, type TransportResponse,
} from './vendor/agit8or-connect/src/index.ts';
import { CollectingReplay, ConnectStore, RESOURCE, type Tx } from './connect-store.service';
import { connectEnabled, displayName, ownEgress, pairingPepper, publicBase, publicOrigin, sourceAllow, testResolver } from './connect-env';
import { ACCEPTED_EVENTS, OUR_SCOPES, PINNED_CATALOG_SHA256, SDK_VERSION, UPSTREAM_COMMIT, allowedPeers, minimumRevision, trustedCatalog } from './connect-catalog';
import { OUR_EXTENSIONS, allowedActions, compatibility, discoveryDocument, displayStatus, ourEndpoints, requestableScopes, reviewRequestedScopes } from './connect-protocol';
import { cerr } from './connect-errors';
import { PostgresDatabase } from './vendor/agit8or-connect/src/postgres.ts';
import { PostgresEventQueue } from './vendor/agit8or-connect/src/pg-outbox.ts';
import { SavepointPgPool } from './connect-sync-pg';
import { ConnectKillSwitch } from './connect-kill-switch.service';
import { ROTATION_RETRY_MS, autoRotationDue, reminderDue, rotationState } from './connect-local-policy';

/**
 * The Connect host (0.271, §274, K1): connection management for the console,
 * and the outbound half of the protocol. Every console method takes the
 * actor's operator tenant and every query filters on it: a connection of
 * another tenant is "not found", never "forbidden".
 *
 * What an inbound Connect message can do here is bounded on purpose (§10 of
 * the owner's directive): pair, fetch a token, read this connection, run the
 * test, and two connection-level events (connect.test, and
 * connect.connection.revoked, which only ever removes access). No message
 * authorizes a remote action, a script, a patch, a reboot or any change to a
 * device; there is no code path from this module to ActionsService.
 */
export interface ConnectActor { userId: string; tenantId: string | null }

const ATTEMPT_MS = 30 * 60_000;
const INVITE_MS = 10 * 60_000;
const QC_RULE_MS = 900_000;
const RETIRING_MS = 24 * 3600_000;
/** 0.287 (§294): the controls that contact the other installation or let traffic start, withheld while the kill switch is engaged. */
export const KILL_BLOCKED = new Set(['pair_code', 'quick_connect', 'check_status', 'verify_identity', 'approve', 'test', 'activate', 'resume', 'rotate_keys', 'sync_now']);
export const SECURITY_CODES = new Set(['destination_changed', 'certificate_invalid', 'certificate_name_mismatch', 'spki_mismatch', 'identity_changed', 'security_blocked']);
const NAME_RE = /^[\p{L}\p{N} ._()'&-]{1,80}$/u;
const sha = (s: string) => createHash('sha256').update(s).digest('hex');
const safeEq = (a: string, b: string) => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && timingSafeEqual(x, y); };
const json = (v: unknown) => v as Prisma.InputJsonValue;
const unix = (d: Date | null | undefined) => (d ? Math.floor(d.getTime() / 1000) : null);

export interface TestStep { id: string; name: string; status: 'pass' | 'fail' | 'skipped' | 'not_tested'; code: string | null; at: number }

@Injectable()
export class ConnectService {
  private readonly logger = new Logger(ConnectService.name);
  private installationCache: string | null = null;
  private jwksFetchedAt = new Map<string, number>();

  constructor(private readonly prisma: PrismaService, readonly store: ConnectStore, readonly kill: ConnectKillSwitch) {}

  // ── this installation ──────────────────────────────────────────────────────

  enabled(): boolean {
    if (!connectEnabled() || !publicBase()) return false;
    return !('error' in trustedCatalog());
  }

  assertEnabled(): void { if (!this.enabled()) throw cerr('not_found', 'Agit8or Connect is not enabled on this server', 404); }

  async installationId(): Promise<string> {
    if (this.installationCache) return this.installationCache;
    const id = randomUUID();
    await this.prisma.connectInstallation.upsert({ where: { id: 'this' }, create: { id: 'this', installationId: id }, update: {} });
    const row = await this.prisma.connectInstallation.findUniqueOrThrow({ where: { id: 'this' } });
    this.installationCache = row.installationId;
    return row.installationId;
  }

  async ourApp() {
    return { type: 'rem0te', version: servedAgentVersion().slice(0, 64), display_name: displayName(), installation_id: await this.installationId() };
  }

  endpoints() { return ourEndpoints(publicBase()!); }

  async discoveryDoc(): Promise<Record<string, unknown>> {
    const app = await this.ourApp();
    return discoveryDocument({ base: publicBase()!, installationId: app.installation_id, appVersion: app.version, displayName: app.display_name, scopes: OUR_SCOPES, events: ACCEPTED_EVENTS });
  }

  /** What the console needs to decide whether to draw Connected Applications at all (standalone: nothing when off). */
  async status(actor: ConnectActor) {
    const on = this.enabled();
    if (!on) return { enabled: false };
    const cat = trustedCatalog();
    return {
      enabled: true,
      installationId: await this.installationId(),
      displayName: displayName(),
      publicBase: publicBase(),
      egressDeclared: ownEgress().length > 0,
      inboundSourcesConfigured: sourceAllow().length > 0,
      catalog: 'error' in cat ? { ok: false } : { ok: true, version: cat.catalog.version, sha256: PINNED_CATALOG_SHA256 },
      sdk: { version: SDK_VERSION, commit: UPSTREAM_COMMIT },
      tenantBound: !!actor.tenantId,
      // 0.287 (§294): this operator tenant's kill switch.
      killSwitch: await this.kill.state(actor.tenantId),
      // 0.302 (connect.master-key-rewrap): counts only, never a key or a key id.
      masterKey: await this.store.masterKeyStatus(actor.tenantId),
    };
  }

  private tenantOf(actor: ConnectActor): string {
    if (!actor.tenantId) throw cerr('no_operator_tenant', 'This account belongs to no operator tenant, so it owns no connections.', 403);
    return actor.tenantId;
  }

  /** The connection, only within the actor's operator tenant. Anything else is not found. */
  private async owned(actor: ConnectActor, id: string): Promise<ConnectConnection> {
    const tenantId = this.tenantOf(actor);
    if (!/^[0-9a-f-]{36}$/.test(id)) throw cerr('not_found', 'No such connection', 404);
    const c = await this.prisma.connectConnection.findFirst({ where: { id, tenantId } });
    if (!c) throw cerr('not_found', 'No such connection', 404);
    return c;
  }

  // ── reading ────────────────────────────────────────────────────────────────

  async list(actor: ConnectActor) {
    this.assertEnabled();
    const rows = await this.prisma.connectConnection.findMany({ where: { tenantId: this.tenantOf(actor) }, orderBy: { createdAt: 'desc' }, take: 200 });
    return rows.map((c) => this.summary(c));
  }

  private summary(c: ConnectConnection) {
    return {
      id: c.id, name: c.name, role: c.role, flow: c.flow, state: c.state, status: displayStatus(c.state, c.health),
      remoteAppType: c.remoteAppType, remoteDisplayName: c.remoteDisplayName, remoteInstallationId: c.remoteInstallationId,
      lastSuccessAt: c.lastSuccessAt, lastErrorCode: c.lastErrorCode, warnings: c.warnings, createdAt: c.createdAt,
    };
  }

  async get(actor: ConnectActor, id: string) {
    this.assertEnabled();
    const c = await this.owned(actor, id);
    const keys = await this.prisma.connectKey.findMany({ where: { connectionId: c.id }, orderBy: { createdAt: 'asc' }, select: { kid: true, state: true, createdAt: true, activatedAt: true, retiringUntil: true, retiredAt: true } });
    const dest = await this.prisma.connectDestination.findUnique({ where: { connectionId: c.id } });
    const rules = await this.prisma.connectSourceRule.findMany({ where: { connectionId: c.id }, select: { net: true, purpose: true, private: true, expiresAt: true } });
    const history = await this.prisma.activityLog.findMany({
      where: { tenantId: c.tenantId, resource: RESOURCE, resourceId: c.id }, orderBy: { createdAt: 'desc' }, take: 50,
      select: { action: true, createdAt: true, actorId: true, metadata: true },
    });
    const remoteCaps = Array.isArray(c.remoteCapabilities) ? (c.remoteCapabilities as { name: string; risk: string; available?: boolean; description?: string }[]) : [];
    const review = reviewRequestedScopes(OUR_SCOPES, c.peerRequestedScopes);
    const killed = await this.kill.engaged(c.tenantId);
    const record = dest ? (dest.record as { host?: string; port?: number; addresses?: ApprovedAddress[]; ca_pem?: string; state?: string }) : null;
    return {
      ...this.summary(c),
      remoteAppVersion: c.remoteAppVersion, remoteBase: c.remoteBase, protocolVersion: c.protocolVersion, revision: c.revision,
      negotiatedExtensions: c.negotiatedExtensions, remoteExtensions: c.remoteExtensions, compatibility: c.compatibility,
      sas: ['awaiting_remote_approval', 'awaiting_local_approval'].includes(c.state) ? c.sas : null,
      sasConfirmedAt: c.sasConfirmedAt, identityVerifiedAt: c.identityVerifiedAt, localApprovedAt: c.localApprovedAt, remoteApprovedAt: c.remoteApprovedAt,
      hostConfirmedAt: c.hostConfirmedAt, inboundScopes: c.inboundScopes, outboundScopes: c.outboundScopes, requestedScopes: c.requestedScopes,
      peerRequestedScopes: c.peerRequestedScopes, grantableInbound: review.grantable, refusedInbound: review.refused,
      requestableOutbound: requestableScopes(remoteCaps), remoteCapabilities: remoteCaps,
      peerEgress: c.peerEgress, certificate: c.certificate, lastTest: c.lastTest, lastInboundAt: c.lastInboundAt, lastErrorAt: c.lastErrorAt,
      securityEvidence: c.securityEvidence, pausedAt: c.pausedAt, revokedAt: c.revokedAt, revokeReason: c.revokeReason, nextRotationAt: c.nextRotationAt,
      keys, destination: record ? { host: record.host, port: record.port, addresses: record.addresses, privateCa: !!record.ca_pem, state: record.state } : null,
      sourceRules: rules, history: history.map((h) => ({ action: h.action, at: h.createdAt, actorId: h.actorId, op: (h.metadata as { op?: string } | null)?.op ?? null })),
      // 0.287 (§294): with the kill switch engaged, no control that would contact the other installation is drawn.
      allowedActions: allowedActions({
        state: c.state, role: c.role, flow: c.flow, hasRemoteKey: !!c.remoteKeys, sasConfirmed: !!c.sasConfirmedAt, locallyApproved: !!c.localApprovedAt,
        identityVerified: !!c.identityVerifiedAt, remoteApproved: !!c.remoteApprovedAt, pairingStarted: !!c.pairingRequestId,
      }).filter((a) => !killed || !KILL_BLOCKED.has(a)),
      ownEgress: ownEgress(),
      killSwitch: killed,
      rotation: {
        nextRotationAt: c.nextRotationAt, state: rotationState(c.nextRotationAt), autoRotate: c.autoRotate, remindedAt: c.rotationRemindedAt,
        nextAttemptAt: c.rotationAttemptAt, canSet: ['active', 'suspended'].includes(c.state),
      },
    };
  }

  private assertAction(c: ConnectConnection, action: string): void {
    const ok = allowedActions({
      state: c.state, role: c.role, flow: c.flow, hasRemoteKey: !!c.remoteKeys, sasConfirmed: !!c.sasConfirmedAt, locallyApproved: !!c.localApprovedAt,
      identityVerified: !!c.identityVerifiedAt, remoteApproved: !!c.remoteApprovedAt, pairingStarted: !!c.pairingRequestId,
    }).includes(action);
    if (!ok) throw cerr('action_not_allowed', `This connection cannot ${action.replace(/_/g, ' ')} in its current state.`, 409);
  }

  /** Optimistic concurrency: the state move happens only if nobody moved the row first. */
  private async move(tx: Tx, c: ConnectConnection, data: Prisma.ConnectConnectionUpdateInput): Promise<void> {
    const n = await tx.connectConnection.updateMany({ where: { id: c.id, tenantId: c.tenantId, version: c.version }, data: { ...(data as Prisma.ConnectConnectionUpdateManyMutationInput), version: { increment: 1 } } });
    if (n.count !== 1) throw cerr('conflict', 'The connection changed meanwhile. Reload it.', 409);
  }

  // ── destinations (IP_ALLOWLIST_AND_BOOTSTRAP.md §4) ─────────────────────────

  /**
   * Resolve a peer's host once and approve exactly the addresses it resolves
   * to. Loopback, link-local, metadata, multicast and the like are always
   * refused; a private address needs the administrator's explicit approval.
   */
  private async resolveDestination(url: string, allowPrivate: boolean): Promise<{ host: string; port: number; addresses: ApprovedAddress[] }> {
    let u: URL;
    try { u = new URL(url); } catch { throw cerr('invalid_base', 'That is not a URL.'); }
    if (u.protocol !== 'https:' || u.username || u.password || u.hash || u.search) throw cerr('invalid_base', 'Use the https address of the other installation, with no user name, query or fragment.');
    let host: string;
    try { host = normalizeHost(u.hostname); } catch { throw cerr('invalid_base', 'The host name is not valid.'); }
    if (host === 'localhost' || host.endsWith('.localhost')) throw cerr('blocked_destination', 'localhost is never a Connect destination.');
    const port = u.port ? Number(u.port) : 443;
    const resolver = testResolver() ?? (async (h: string) => (await import('node:dns/promises')).lookup(h, { all: true, verbatim: true }).then((r) => r.map((a) => a.address)));
    let resolved: string[];
    try { resolved = normalizeAddress(host) ? [normalizeAddress(host)!] : await resolver(host); } catch { throw cerr('transport_error', `${host} did not resolve.`); }
    if (!resolved.length) throw cerr('transport_error', `${host} did not resolve.`);
    const addresses: ApprovedAddress[] = [];
    const privateOnes: string[] = [];
    for (const r of [...new Set(resolved)].slice(0, 16)) {
      const info = classifyAddress(r);
      if (info.refused) throw cerr('blocked_destination', `${host} resolves to a ${info.category} address, which is never allowed.`);
      const a = normalizeAddress(r)!;
      const net = `${a}/${a.includes(':') ? 128 : 32}`;
      if (info.private) privateOnes.push(a);
      addresses.push({ net, private: info.private });
    }
    if (privateOnes.length && !allowPrivate) {
      const e = cerr('private_destination_requires_approval', `${host} resolves to private addresses: ${privateOnes.join(', ')}.`) as ConnectError & { addresses?: string[] };
      throw e;
    }
    return { host, port, addresses };
  }

  private async writeDestination(tx: Tx, connectionId: string, d: { host: string; port: number; addresses: ApprovedAddress[] }, caPem: string | undefined, actorId: string, expectedInstallationId?: string) {
    const dest = newDestination(connectionId, d.host, d.port, d.addresses, { caPem: caPem || undefined, approvedBy: [actorId], expectedInstallationId });
    const record = destinationRecord(dest);
    await tx.connectDestination.upsert({
      where: { connectionId }, create: { connectionId, record: json(record), digest: destinationDigest(dest) },
      update: { record: json(record), digest: destinationDigest(dest), version: { increment: 1 } },
    });
  }

  private async blockDestination(connectionId: string, evidence: Record<string, unknown>): Promise<void> {
    const row = await this.prisma.connectDestination.findUnique({ where: { connectionId } });
    if (!row) return;
    const rec = row.record as unknown as Parameters<typeof destinationDigest>[0];
    const blocked = { ...rec, state: 'security_blocked' as const, version: (rec.version ?? 1) + 1, evidence: sanitizeEvidence(evidence) };
    await this.prisma.connectDestination.update({ where: { connectionId }, data: { record: json(destinationRecord(blocked)), digest: destinationDigest(blocked), version: { increment: 1 } } });
  }

  // ── outbound helpers ────────────────────────────────────────────────────────

  /**
   * Every outbound call of Connect goes through here (discovery, pairing, tokens, the test, events, the directory,
   * JWKS). 0.287 (§294): while the connection's tenant has the kill switch engaged nothing leaves (503 kill_switch).
   */
  private async request(c: { id: string }, method: string, url: string, headers: Record<string, string>, body?: string): Promise<TransportResponse> {
    await this.kill.assertReleasedFor(c.id);
    return this.store.transport(c.id).request(method, url, headers, body);
  }

  private static parse(res: TransportResponse): Record<string, unknown> {
    try { const v = JSON.parse(res.body.toString('utf8')); return v && typeof v === 'object' ? v : {}; } catch { return {}; }
  }

  /** The peer's error code from a v1 error body or an OAuth error, or a generic one. */
  private static peerCode(res: TransportResponse): string {
    const b = ConnectService.parse(res) as { error?: unknown };
    const code = typeof b.error === 'string' ? b.error : (b.error as { code?: unknown } | undefined)?.code;
    return typeof code === 'string' && /^[a-z_]{1,64}$/.test(code) ? code : `http_${res.status}`;
  }

  private async fetchDiscovery(c: { id: string }, url: string) {
    const res = await this.request(c, 'GET', url, { Accept: 'application/json' });
    if (res.status !== 200 || res.body.length > 256 * 1024) throw cerr('invalid_request', 'discovery failed', 502);
    let doc: Record<string, unknown>;
    try { doc = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(res.body)); } catch { throw cerr('invalid_request', 'invalid discovery JSON', 502); }
    const info = parseDiscoveryDocument(doc, url);
    const advertised = advertisedExtensions(doc, url);
    // The 1.1 endpoints of an extension that survived advertisedExtensions (same origin, present); nothing else.
    const raw = (doc.endpoints ?? {}) as Record<string, unknown>;
    const endpoints: Record<string, string> = { ...info.endpoints };
    if ('qc-bootstrap' in advertised) { endpoints.qc_authorize = String(raw.qc_authorize); endpoints.qc_exchange = String(raw.qc_exchange); }
    if ('qc-diagnostics' in advertised) endpoints.qc_probe = String(raw.qc_probe);
    return { info, doc, advertised, endpoints, certificate: res.certificate, warnings: res.warnings };
  }

  /** The approved destination's base: everything before the well-known path. */
  private static baseOf(url: string) { return url.replace(/\/\.well-known\/agit8or-connect$/, ''); }

  // ── adding a connection (initiator) ─────────────────────────────────────────

  async add(actor: ConnectActor, o: { name: string; url: string; allowPrivate?: boolean; caPem?: string }) {
    this.assertEnabled();
    const tenantId = this.tenantOf(actor);
    await this.kill.assertReleased(tenantId); // 0.287 (§294)
    if (!NAME_RE.test(o.name ?? '')) throw cerr('invalid_request', 'Give the connection a name of up to 80 letters, digits and simple punctuation.');
    let url: string;
    try { url = discoveryUrl(o.url); } catch { throw cerr('invalid_base', 'Use the https address of the other installation.'); }
    if (o.caPem && (o.caPem.length > 20_000 || !o.caPem.includes('BEGIN CERTIFICATE'))) throw cerr('invalid_request', 'A private CA must be PEM certificates.');
    if (await this.prisma.connectConnection.findFirst({ where: { tenantId, name: o.name }, select: { id: true } })) throw cerr('conflict', 'A connection with that name already exists.', 409);
    const d = await this.resolveDestination(url, !!o.allowPrivate);
    const id = randomUUID();
    await this.prisma.$transaction(async (tx) => {
      await tx.connectConnection.create({ data: { id, tenantId, name: o.name, role: 'initiator', flow: 'code', state: 'pending_pairing', discoveryUrl: url, remoteBase: ConnectService.baseOf(url), createdById: actor.userId } });
      await this.writeDestination(tx, id, d, o.caPem, actor.userId);
    });
    try {
      const disc = await this.fetchDiscovery({ id }, url);
      const compat = compatibility({ appType: disc.info.appType, version: disc.info.version, revision: typeof disc.doc.revision === 'string' ? disc.doc.revision : null, advertised: disc.advertised, allowedPeers: allowedPeers(), minimumRevision: minimumRevision(disc.info.appType) });
      if (!compat.ok) throw cerr(compat.code!, compat.notes.join('; '));
      const negotiated = negotiateExtensions(disc.advertised, OUR_EXTENSIONS);
      const dup = await this.prisma.connectConnection.findFirst({ where: { tenantId, remoteInstallationId: disc.info.installationId, state: { notIn: ['revoked', 'failed'] }, id: { not: id } }, select: { id: true } });
      const warnings = [...disc.warnings.map((w) => w.split(':')[0]), ...(dup ? ['already_connected'] : [])];
      await this.prisma.connectConnection.update({ where: { id }, data: {
        remoteInstallationId: disc.info.installationId, remoteAppType: disc.info.appType, remoteDisplayName: disc.info.displayName, remoteAppVersion: disc.info.appVersion,
        remoteEndpoints: json(disc.endpoints), protocolVersion: disc.info.version, revision: typeof disc.doc.revision === 'string' ? String(disc.doc.revision).slice(0, 16) : '1.0',
        remoteExtensions: json(disc.advertised), negotiatedExtensions: json(negotiated), flow: pairingFlow(negotiated), compatibility: json(compat),
        remoteCapabilities: json(disc.info.catalog.scopes.map((s) => ({ name: s.name, risk: s.risk, available: s.available !== false, description: s.description }))),
        certificate: json(disc.certificate), warnings, lastSuccessAt: new Date(), identityVerifiedAt: new Date(),
      } });
      await this.writeDestination(this.prisma as unknown as Tx, id, d, o.caPem, actor.userId, disc.info.installationId);
    } catch (e) {
      await this.prisma.connectConnection.delete({ where: { id } }).catch(() => undefined);
      await this.store.auditLog('CONNECT_CONNECTION_CHANGED', { tenantId, actorId: actor.userId, op: 'add_refused', meta: { code: (e as ConnectError).code ?? 'error', host: d.host } });
      throw e;
    }
    await this.store.auditLog('CONNECT_CONNECTION_CHANGED', { tenantId, connectionId: id, actorId: actor.userId, op: 'added', meta: { host: d.host, private: d.addresses.some((a) => a.private) } });
    return this.get(actor, id);
  }

  // ── v1 code flow, initiator ─────────────────────────────────────────────────

  async pairWithCode(actor: ConnectActor, id: string, o: { code: string; requestedScopes: string[] }) {
    this.assertEnabled();
    const c = await this.owned(actor, id);
    this.assertAction(c, 'pair_code');
    await this.kill.assertReleased(c.tenantId); // 0.287 (§294): the kill switch stops every send
    const requested = this.checkRequested(c, o.requestedScopes);
    const eps = (c.remoteEndpoints ?? {}) as Record<string, string>;
    const app = await this.ourApp();
    const key = await this.prisma.$transaction(async (tx) => {
      await tx.connectKey.updateMany({ where: { connectionId: c.id, state: 'active' }, data: { state: 'failed', privateKey: null, retiredAt: new Date() } });
      return this.store.newKey(tx, c.id, 'active');
    });
    const { jws, claims } = buildPairingRequest(key, { initiatorApp: app, responderInstallation: c.remoteInstallationId!, pairingCode: String(o.code ?? '').slice(0, 32), connectionId: c.id, discoveryUrl: this.endpoints().discovery, requestedScopes: requested });
    const res = await this.request(c, 'POST', eps.pairing, { 'Content-Type': 'application/json', Accept: 'application/json' }, JSON.stringify({ request: jws }));
    if (res.status !== 202) {
      const code = ConnectService.peerCode(res);
      await this.prisma.connectKey.updateMany({ where: { connectionId: c.id, state: 'active' }, data: { state: 'failed', privateKey: null, retiredAt: new Date() } });
      await this.store.auditLog('CONNECT_PAIRING', { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: 'pair_code_refused', meta: { error_code: code } });
      throw cerr(code, '', res.status === 403 ? 403 : 400);
    }
    const body = ConnectService.parse(res) as { request_id?: string; ack?: string };
    const ack = verifyPairingAck(String(body.ack ?? ''), { initiatorInstallation: app.installation_id, responderInstallation: c.remoteInstallationId!, requestJti: String(claims.jti) });
    const t = transcriptHash({ requestJws: jws, requestJti: String(claims.jti), initiatorInstallation: app.installation_id, initiatorJkt: thumbprint(key), responderInstallation: c.remoteInstallationId!, responderJkt: thumbprint(publicKeyFromJwk(ack.jwk)) });
    await this.prisma.$transaction((tx) => this.move(tx, c, {
      state: 'awaiting_remote_approval', remoteKeys: ConnectStore.jwkList([ack.jwk]), remoteConnectionId: String(ack.claims.connection_id),
      pairingRequestId: String(body.request_id ?? ack.claims.request_id), pairingRequestJti: String(claims.jti), transcriptHash: t, sas: shortAuthenticationString(t),
      requestedScopes: requested, flow: 'code',
    }));
    await this.store.auditLog('CONNECT_PAIRING', { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: 'pair_code_sent', meta: { scopes: requested } });
    return this.get(actor, id);
  }

  private checkRequested(c: ConnectConnection, requested: unknown): string[] {
    const list = Array.isArray(requested) ? [...new Set(requested.map(String))].sort() : [];
    const allowed = requestableScopes(Array.isArray(c.remoteCapabilities) ? (c.remoteCapabilities as { name: string; risk: string; available?: boolean }[]) : []);
    const bad = list.filter((s) => !allowed.includes(s));
    if (bad.length) throw cerr('invalid_scope', `Not requestable: ${bad.join(', ')}`);
    return list;
  }

  /** Initiator: ask the responder whether its administrator decided (a signed poll; only our key holder learns it). */
  async checkStatus(actor: ConnectActor, id: string) {
    this.assertEnabled();
    const c = await this.owned(actor, id);
    this.assertAction(c, 'check_status');
    await this.kill.assertReleased(c.tenantId); // 0.287 (§294): the kill switch stops every send
    const key = await this.store.activeKey(c.id);
    const app = await this.ourApp();
    const eps = (c.remoteEndpoints ?? {}) as Record<string, string>;
    const url = eps.pairing_status.replace('{request_id}', encodeURIComponent(c.pairingRequestId!));
    const proof = buildPairingPoll(key, { initiatorInstallation: app.installation_id, responderInstallation: c.remoteInstallationId!, requestId: c.pairingRequestId! });
    const res = await this.request(c, 'POST', url, { 'Content-Type': 'application/json', Accept: 'application/json' }, JSON.stringify({ proof }));
    if (res.status !== 200) throw cerr(ConnectService.peerCode(res), '', 400);
    const body = ConnectService.parse(res) as { status?: string; result?: string };
    if (body.status === 'pending' || !body.result) return { status: 'pending', connection: await this.get(actor, id) };
    const peerKey = ConnectStore.peerRing(c.remoteKeys).values().next().value as KeyObject | undefined;
    if (!peerKey) throw cerr('key_unavailable', 'no peer key', 503);
    const result = verifyPairingResult(body.result, peerKey, { initiatorInstallation: app.installation_id, responderInstallation: c.remoteInstallationId!, requestJti: c.pairingRequestJti! });
    if (result.status === 'rejected') {
      await this.fail(c, actor.userId, 'rejected_by_peer');
      return { status: 'rejected', connection: await this.get(actor, id) };
    }
    const granted = Array.isArray(result.granted_scopes) ? result.granted_scopes.map(String) : [];
    const theirRequest = Array.isArray(result.requested_scopes) ? result.requested_scopes.map(String).slice(0, 64) : [];
    await this.prisma.$transaction((tx) => this.move(tx, c, { state: 'awaiting_local_approval', outboundScopes: granted, peerRequestedScopes: theirRequest, remoteApprovedAt: new Date() }));
    await this.store.auditLog('CONNECT_PAIRING', { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: 'peer_approved', meta: { granted, requested_of_us: theirRequest } });
    return { status: 'approved', connection: await this.get(actor, id) };
  }

  // ── Quick Connect, initiator (A) ───────────────────────────────────────────

  async startQuickConnect(actor: ConnectActor, id: string, o: { requestedScopes: string[] }) {
    this.assertEnabled();
    const c = await this.owned(actor, id);
    this.assertAction(c, 'quick_connect');
    await this.kill.assertReleased(c.tenantId); // 0.287 (§294): the kill switch stops every send
    if (c.flow !== 'qc-bootstrap/1') throw cerr('extension_not_negotiated', 'the other installation does not offer Quick Connect');
    const egress = ownEgress();
    if (!egress.length) throw cerr('egress_not_declared');
    const requested = this.checkRequested(c, o.requestedScopes);
    const app = await this.ourApp();
    const verifier = generatePkceVerifier();
    const state = qcGenerateState();
    const origin = publicOrigin()!;
    const remoteOrigin = qcOriginOf(c.remoteBase!.replace(/\/+$/, '') || c.remoteBase!);
    const eps = (c.remoteEndpoints ?? {}) as Record<string, string>;
    const authorize = typeof eps.qc_authorize === 'string' && eps.qc_authorize ? eps.qc_authorize : `${c.remoteBase}/agit8or-connect/qc-authorize`;
    const result = await this.prisma.$transaction(async (tx) => {
      await tx.connectKey.updateMany({ where: { connectionId: c.id, state: 'active' }, data: { state: 'failed', privateKey: null, retiredAt: new Date() } });
      await tx.connectQcAttempt.deleteMany({ where: { connectionId: c.id } });
      const key = await this.store.newKey(tx, c.id, 'active');
      const inv = buildInvitation(key, {
        initiatorApp: app, responderOrigin: remoteOrigin, attempt: c.id, base: publicBase()!, redirectUri: `${origin}/settings/integrations/connected-applications/callback`,
        egress, requestedScopes: requested, codeChallenge: pkceChallenge(verifier), nonce: qcGenerateNonce(), responderInstallation: c.remoteInstallationId ?? undefined,
        extensions: OUR_EXTENSIONS,
      });
      const authorizeUrl = authorizationUrl(authorize, inv.jws, state);
      await tx.connectQcAttempt.create({ data: {
        connectionId: c.id, tenantId: c.tenantId, userId: actor.userId, stateHash: sha(state),
        pkceVerifier: this.store.cipher().encryptBytes(Buffer.from(verifier, 'ascii'), rowAad('ConnectQcAttempt', 'pkceVerifier', c.id)),
        invitationJws: inv.jws, authorizeUrl, status: 'awaiting_authorisation', deadline: new Date(Date.now() + ATTEMPT_MS),
      } });
      await this.move(tx, c, { requestedScopes: requested });
      return { authorizeUrl };
    });
    await this.store.auditLog('CONNECT_PAIRING', { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: 'quick_connect_started', meta: { scopes: requested } });
    return result;
  }

  /** The browser came back from the responder's console. `query` is the callback's query string, as received. */
  async quickConnectCallback(actor: ConnectActor, query: string) {
    this.assertEnabled();
    const tenantId = this.tenantOf(actor);
    await this.kill.assertReleased(tenantId); // 0.287 (§294)
    const params = new URLSearchParams(query.startsWith('?') ? query.slice(1) : query);
    const state = params.get('state') ?? '';
    if (!/^[A-Za-z0-9_-]{22,128}$/.test(state)) throw cerr('state_mismatch');
    const attempt = await this.prisma.connectQcAttempt.findUnique({ where: { stateHash: sha(state) } });
    if (!attempt || attempt.tenantId !== tenantId || !safeEq(attempt.userId, actor.userId)) throw cerr('state_mismatch');
    // A callback is processed at most once per attempt.
    const claimed = await this.prisma.connectQcAttempt.updateMany({ where: { connectionId: attempt.connectionId, status: 'awaiting_authorisation', deadline: { gt: new Date() } }, data: { status: 'exchanging' } });
    if (claimed.count !== 1) throw cerr('state_mismatch', 'this Quick Connect was already answered or has expired');
    const c = await this.owned(actor, attempt.connectionId);
    try {
      const resp = parseAuthorizationResponse(`?${params.toString()}`, state);
      const invClaims = unverifiedPayload(attempt.invitationJws) as Parameters<typeof verifyAccept>[1]['invitation'];
      const accept = verifyAccept(resp.accept, { invitation: invClaims, invitationJws: attempt.invitationJws, code: resp.code });
      if (c.remoteInstallationId && accept.claims.iss !== c.remoteInstallationId) throw cerr('identity_mismatch', '', 403);
      const disc = await this.fetchDiscovery(c, c.discoveryUrl!);
      checkDiscoveredIdentity(accept.claims, disc.doc, c.discoveryUrl!);
      // 0.273 (§276): negotiated against what THIS host implements (OUR_EXTENSIONS, customer-directory/1 included),
      // after the same no-downgrade check over the signed acceptance; the SDK's default knows the Quick Connect three only.
      checkNoDowngrade(accept.claims.extensions ?? {}, disc.advertised, OUR_EXTENSIONS);
      const negotiated = negotiateExtensions(disc.advertised, OUR_EXTENSIONS);
      const key = await this.store.activeKey(c.id);
      const verifier = this.store.cipher().decryptBytes(attempt.pkceVerifier, rowAad('ConnectQcAttempt', 'pkceVerifier', c.id)).toString('ascii');
      const app = await this.ourApp();
      const ex = buildExchange(key, { invitation: invClaims, accept: accept.claims, acceptJws: resp.accept, code: resp.code, codeVerifier: verifier, initiatorApp: app, discoveryUrl: this.endpoints().discovery, requestedScopes: c.requestedScopes });
      const exchangeUrl = disc.endpoints.qc_exchange ?? '';
      if (!exchangeUrl) throw cerr('downgrade_detected', '', 403);
      const res = await this.request(c, 'POST', exchangeUrl, { 'Content-Type': 'application/json', Accept: 'application/json', DPoP: buildDpopProof(key, 'POST', exchangeUrl) }, JSON.stringify({ exchange: ex.jws }));
      if (res.status !== 202) throw cerr(ConnectService.peerCode(res), '', 400);
      const body = ConnectService.parse(res) as { request_id?: string; ack?: string };
      const ack = verifyPairingAck(String(body.ack ?? ''), { initiatorInstallation: app.installation_id, responderInstallation: String(accept.claims.iss), requestJti: String(ex.claims.jti) });
      checkAckKey(ack.jwk, accept.jwk);
      const t = qcTranscriptFromMessages(attempt.invitationJws, resp.accept, ex.jws);
      await this.prisma.$transaction(async (tx) => {
        await this.move(tx, c, {
          state: 'awaiting_remote_approval', flow: 'qc-bootstrap/1', remoteKeys: ConnectStore.jwkList([accept.jwk]), remoteConnectionId: String(accept.claims.connection_id),
          remoteInstallationId: String(accept.claims.iss), pairingRequestId: String(body.request_id ?? ack.claims.request_id), pairingRequestJti: String(ex.claims.jti),
          transcriptHash: t, sas: qcSas(t), negotiatedExtensions: json(negotiated), peerEgress: json(egressNets(validateEgress(accept.claims.egress))),
        });
        await tx.connectQcAttempt.update({ where: { connectionId: c.id }, data: { status: 'done' } });
      });
      await this.store.auditLog('CONNECT_PAIRING', { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: 'quick_connect_exchanged', meta: {} });
      return this.get(actor, c.id);
    } catch (e) {
      await this.prisma.connectQcAttempt.update({ where: { connectionId: c.id }, data: { status: 'failed' } }).catch(() => undefined);
      await this.fail(c, actor.userId, (e as ConnectError).code ?? 'error');
      throw e;
    }
  }

  // ── Quick Connect, responder (B) ───────────────────────────────────────────

  private async verifyInvitationNow(invitation: string, replay: CollectingReplay) {
    const app = await this.ourApp();
    return verifyInvitation(String(invitation ?? ''), { responderOrigin: publicOrigin()!, replay, responderInstallation: app.installation_id, allowedPorts: [443] });
  }

  /** B1: what the administrator reviews. Verifies the invitation but records nothing, and fetches nothing from its base. */
  async reviewInvitation(actor: ConnectActor, invitation: string) {
    this.assertEnabled();
    const tenantId = this.tenantOf(actor);
    const r = new CollectingReplay();
    const { claims } = await this.verifyInvitationNow(invitation, r);
    if (await this.store.replaySeen('qc-inv', `${claims.iss}:${claims.jti}`)) throw cerr('invitation_used');
    const review = reviewRequestedScopes(OUR_SCOPES, Array.isArray(claims.requested_scopes) ? claims.requested_scopes : []);
    const dup = await this.prisma.connectConnection.findFirst({ where: { tenantId, remoteInstallationId: String(claims.iss), state: { notIn: ['revoked', 'failed'] } }, select: { id: true } });
    const app = claims.app as Record<string, unknown>;
    return {
      initiatorBase: claims.base, initiatorOrigin: qcOriginOf(claims.base), claimedInstallationId: claims.iss,
      claimedApp: { type: String(app.type ?? '').slice(0, 64), displayName: String(app.display_name ?? '').slice(0, 200), version: String(app.version ?? '').slice(0, 64) },
      egress: (claims.egress as { net: string; note?: string }[]).map((e) => ({ net: e.net, note: String(e.note ?? '').slice(0, 100), private: isPrivateNet(e.net) })),
      grantable: review.grantable, refused: review.refused, expiresAt: claims.exp, alreadyConnected: !!dup,
      allowedPeer: allowedPeers().includes(String(app.type ?? '')),
      ownEgressDeclared: ownEgress().length > 0,
    };
  }

  /** B1 → approve or decline. Returns where the browser goes next (the initiator's signed callback). */
  async decideInvitation(actor: ConnectActor, o: { invitation: string; state: string; name: string }, decision: 'decline' | 'approve') {
    this.assertEnabled();
    const tenantId = this.tenantOf(actor);
    if (decision === 'approve') await this.kill.assertReleased(tenantId); // 0.287 (§294): declining stays possible
    if (!/^[A-Za-z0-9_-]{22,128}$/.test(o.state ?? '')) throw cerr('invalid_request', 'state malformed');
    const replay = new CollectingReplay();
    const { claims, jwk } = await this.verifyInvitationNow(o.invitation, replay);
    if (await this.store.replaySeen('qc-inv', `${claims.iss}:${claims.jti}`)) throw cerr('invitation_used');
    const app = claims.app as Record<string, unknown>;
    // Only a server-issued approval after the controller's step-up may create a grant.
    if (decision !== 'approve') {
      if (decision !== 'decline') throw cerr('invalid_request', 'Invalid invitation decision');
      await this.prisma.$transaction((tx) => this.store.commitReplay(tx, replay));
      await this.store.auditLog('CONNECT_PAIRING', { tenantId, actorId: actor.userId, op: 'quick_connect_declined', meta: { initiator: claims.iss } });
      return { redirect: authorizationResponseUrl(claims.redirect_uri, { state: o.state, error: 'access_denied' }) };
    }
    if (!NAME_RE.test(o.name ?? '')) throw cerr('invalid_request', 'Give the connection a name of up to 80 letters, digits and simple punctuation.');
    if (!allowedPeers().includes(String(app.type ?? ''))) throw cerr('incompatible_peer');
    const egress = ownEgress();
    if (!egress.length) throw cerr('egress_not_declared');
    if (await this.prisma.connectConnection.findFirst({ where: { tenantId, remoteInstallationId: String(claims.iss), state: { notIn: ['revoked', 'failed'] } }, select: { id: true } })) {
      // QUICK_CONNECT_IMPLEMENTATION.md §4.4 wants a second administrator for this; this host has none, so it refuses.
      throw cerr('already_connected', 'That installation is already connected to this tenant. Revoke the existing connection first.', 409);
    }
    if (await this.prisma.connectConnection.findFirst({ where: { tenantId, name: o.name }, select: { id: true } })) throw cerr('conflict', 'A connection with that name already exists.', 409);
    const id = randomUUID();
    const code = qcGenerateCode();
    const appOurs = await this.ourApp();
    const redirect = await this.prisma.$transaction(async (tx) => {
      await this.store.commitReplay(tx, replay);
      await tx.connectConnection.create({ data: {
        id, tenantId, name: o.name, role: 'responder', flow: 'qc-bootstrap/1', state: 'pending_pairing', createdById: actor.userId,
        remoteInstallationId: String(claims.iss), remoteAppType: String(app.type ?? '').slice(0, 64), remoteDisplayName: String(app.display_name ?? '').slice(0, 200),
        remoteAppVersion: String(app.version ?? '').slice(0, 64), remoteBase: claims.base, discoveryUrl: discoveryUrl(claims.base),
        peerRequestedScopes: (claims.requested_scopes as string[]).slice(0, 64), peerEgress: json(egressNets(claims.egress)),
        negotiatedExtensions: json(negotiateExtensions(claims.extensions, OUR_EXTENSIONS)),
      } });
      const kb = await this.store.newKey(tx, id, 'active');
      const accept = buildAccept(kb, { responderApp: appOurs, invitation: claims, invitationJws: o.invitation, connectionId: id, base: publicBase()!, egress, code, extensions: OUR_EXTENSIONS });
      await tx.connectQcGrant.create({ data: {
        id: randomUUID(), tenantId, connectionId: id, invitationJti: String(claims.jti), invitationJws: o.invitation, invitationJwk: json(jwk),
        codeSha256: sha(code), codeExpiresAt: new Date(Date.now() + 120_000), acceptJws: accept, status: 'authorised', reviewerId: actor.userId,
      } });
      // The temporary rule (§7.2): exactly the invitation's egress, this attempt only, at most 15 minutes.
      for (const e of claims.egress as { net: string }[]) {
        await tx.connectSourceRule.create({ data: { id: randomUUID(), connectionId: id, net: e.net, purpose: 'pairing', private: isPrivateNet(e.net), expiresAt: new Date(Date.now() + QC_RULE_MS), createdById: actor.userId } });
      }
      return authorizationResponseUrl(claims.redirect_uri, { state: o.state, code, accept });
    });
    await this.store.auditLog('CONNECT_PAIRING', { tenantId, connectionId: id, actorId: actor.userId, op: 'quick_connect_authorised', meta: { initiator: claims.iss } });
    return { redirect, connectionId: id };
  }

  // ── v1 code flow, responder: invitation codes ───────────────────────────────

  async createInvite(actor: ConnectActor, o: { name: string; peerEgress: string[] }) {
    this.assertEnabled();
    const tenantId = this.tenantOf(actor);
    await this.kill.assertReleased(tenantId); // 0.287 (§294)
    if (!NAME_RE.test(o.name ?? '')) throw cerr('invalid_request', 'Give the invitation a name of up to 80 letters, digits and simple punctuation.');
    const nets: string[] = [];
    for (const raw of (Array.isArray(o.peerEgress) ? o.peerEgress : []).slice(0, 8)) {
      try { nets.push(normalizeNet(String(raw).trim())); } catch { throw cerr('invalid_egress', `${String(raw).slice(0, 64)} is not an address or network`); }
    }
    // IP_ALLOWLIST_AND_BOOTSTRAP.md §3.2: once source policy is enforced, a code without an address is not offered.
    try { validateEgress(nets.map((n) => ({ net: n, note: '' }))); } catch { throw cerr('invalid_egress', 'Name the other installation\'s egress address (1 to 8, no wider than /16).'); }
    const code = generateCode();
    const id = randomUUID();
    const expiresAt = new Date(Date.now() + INVITE_MS);
    await this.prisma.$transaction(async (tx) => {
      await tx.connectPairingInvite.create({ data: { id, tenantId, name: o.name, codeHash: hashCode(code, pairingPepper()), peerEgress: json(nets), expiresAt, createdById: actor.userId } });
      for (const n of nets) await tx.connectSourceRule.create({ data: { id: randomUUID(), inviteId: id, net: n, purpose: 'pairing', private: isPrivateNet(n), expiresAt: new Date(Date.now() + ATTEMPT_MS), createdById: actor.userId } });
    });
    await this.store.auditLog('CONNECT_PAIRING', { tenantId, actorId: actor.userId, op: 'invitation_created', meta: { invitation_ref: id, nets } });
    // The code is returned once, here, and never stored or shown again.
    return { code, expiresAt, discoveryUrl: this.endpoints().discovery, installationId: await this.installationId() };
  }

  /** Responder: fetch the initiator's discovery (an administrator's POST; never on arrival) and check its identity. */
  async verifyIdentity(actor: ConnectActor, id: string, o: { allowPrivate?: boolean; caPem?: string }) {
    this.assertEnabled();
    const c = await this.owned(actor, id);
    this.assertAction(c, 'verify_identity');
    await this.kill.assertReleased(c.tenantId); // 0.287 (§294): the kill switch stops every send
    const url = c.discoveryUrl ?? '';
    let checked: string;
    try { checked = discoveryUrl(url); } catch { throw cerr('invalid_base'); }
    const d = await this.resolveDestination(checked, !!o.allowPrivate);
    await this.prisma.$transaction((tx) => this.writeDestination(tx, c.id, d, o.caPem, actor.userId, c.remoteInstallationId ?? undefined));
    try {
      const disc = await this.fetchDiscovery(c, checked);
      if (disc.info.installationId !== c.remoteInstallationId) throw cerr('identity_mismatch', '', 403);
      const compat = compatibility({ appType: disc.info.appType, version: disc.info.version, revision: typeof disc.doc.revision === 'string' ? disc.doc.revision : null, advertised: disc.advertised, allowedPeers: allowedPeers(), minimumRevision: minimumRevision(disc.info.appType) });
      if (!compat.ok) throw cerr(compat.code!, compat.notes.join('; '));
      const negotiated = c.flow === 'qc-bootstrap/1' ? c.negotiatedExtensions : negotiateExtensions(disc.advertised, OUR_EXTENSIONS);
      await this.prisma.$transaction((tx) => this.move(tx, c, {
        identityVerifiedAt: new Date(), remoteAppType: disc.info.appType, remoteDisplayName: disc.info.displayName, remoteAppVersion: disc.info.appVersion,
        remoteEndpoints: json(disc.endpoints), protocolVersion: disc.info.version, revision: typeof disc.doc.revision === 'string' ? String(disc.doc.revision).slice(0, 16) : '1.0',
        remoteExtensions: json(disc.advertised), negotiatedExtensions: json(negotiated ?? {}), compatibility: json(compat), remoteBase: ConnectService.baseOf(checked),
        remoteCapabilities: json(disc.info.catalog.scopes.map((s) => ({ name: s.name, risk: s.risk, available: s.available !== false, description: s.description }))),
        certificate: json(disc.certificate), warnings: disc.warnings.map((w) => w.split(':')[0]),
      }));
      await this.store.auditLog('CONNECT_PAIRING', { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: 'identity_verified', meta: {} });
    } catch (e) {
      const code = (e as ConnectError).code ?? 'error';
      await this.prisma.connectConnection.update({ where: { id: c.id }, data: { lastErrorCode: code, lastErrorAt: new Date() } });
      if (code === 'identity_mismatch') await this.fail(c, actor.userId, code);
      throw e;
    }
    return this.get(actor, id);
  }

  // ── approval (both roles) ───────────────────────────────────────────────────

  async approve(actor: ConnectActor, id: string, o: { sasConfirmed: boolean; inboundScopes: string[]; requestedScopes?: string[]; peerEgress?: string[] }) {
    this.assertEnabled();
    const c = await this.owned(actor, id);
    this.assertAction(c, 'approve');
    await this.kill.assertReleased(c.tenantId); // 0.287 (§294): the kill switch stops every send
    if (o.sasConfirmed !== true) throw cerr('sas_not_confirmed', 'Compare the verification code with the other administrator and confirm that it matches.');
    // Nothing is granted by default: only what the administrator selected, and only what the peer asked for and we offer.
    const review = reviewRequestedScopes(OUR_SCOPES, c.peerRequestedScopes);
    const inbound = Array.isArray(o.inboundScopes) ? [...new Set(o.inboundScopes.map(String))].sort() : [];
    const bad = inbound.filter((s) => !review.grantable.some((g) => g.scope === s));
    if (bad.length) throw cerr('invalid_scope', `Not grantable: ${bad.join(', ')}`);
    const requested = c.role === 'responder' ? this.checkRequested(c, o.requestedScopes ?? []) : c.requestedScopes;
    let egress: string[] = Array.isArray(c.peerEgress) ? (c.peerEgress as string[]) : [];
    if (Array.isArray(o.peerEgress) && o.peerEgress.length) {
      try { egress = egressNets(validateEgress(o.peerEgress.map((n) => ({ net: normalizeNet(String(n).trim()), note: '' })))); } catch { throw cerr('invalid_egress'); }
    }
    const app = await this.ourApp();
    await this.prisma.$transaction(async (tx) => {
      await this.move(tx, c, { state: 'testing', inboundScopes: inbound, requestedScopes: requested, sasConfirmedAt: new Date(), sasConfirmedById: actor.userId, localApprovedAt: new Date(), localApprovedById: actor.userId, peerEgress: json(egress) });
      // The other side's egress becomes this connection's normal source rule (the reviewed change of B3/A6).
      for (const n of egress) await tx.connectSourceRule.create({ data: { id: randomUUID(), connectionId: c.id, net: n, purpose: 'normal', private: isPrivateNet(n), createdById: actor.userId } });
      if (c.role === 'responder') {
        const key = await this.store.activeKey(c.id, tx);
        const req = await tx.connectPairingRequest.findUnique({ where: { connectionId: c.id } });
        if (!req) throw cerr('invalid_request', 'no pairing request');
        const result = buildPairingResult(key, {
          responderInstallation: app.installation_id, initiatorInstallation: c.remoteInstallationId!, requestId: req.id, requestJti: req.requestJti, status: 'approved',
          connectionId: c.id, grantedScopes: inbound, tenantGrants: [], requestedScopes: requested, endpoints: this.publishedEndpoints(),
        });
        await tx.connectPairingRequest.update({ where: { id: req.id }, data: { status: 'approved', resultJws: result, decidedAt: new Date() } });
      }
    });
    await this.store.auditLog('CONNECT_PAIRING', { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: 'approved', meta: { inbound, requested, egress } });
    return this.get(actor, id);
  }

  private publishedEndpoints(): Record<string, string> {
    const e = this.endpoints();
    return { pairing: e.pairing, pairing_status: e.pairing_status, token: e.token, jwks: e.jwks, health: e.health, capabilities: e.capabilities, events: e.events, test: e.test, api_base: e.api_base };
  }

  async reject(actor: ConnectActor, id: string) {
    this.assertEnabled();
    const c = await this.owned(actor, id);
    this.assertAction(c, 'reject');
    if (c.role === 'responder') {
      const key = await this.store.activeKey(c.id);
      const app = await this.ourApp();
      const req = await this.prisma.connectPairingRequest.findUnique({ where: { connectionId: c.id } });
      if (req) {
        const result = buildPairingResult(key, { responderInstallation: app.installation_id, initiatorInstallation: c.remoteInstallationId!, requestId: req.id, requestJti: req.requestJti, status: 'rejected', connectionId: c.id });
        await this.prisma.connectPairingRequest.update({ where: { id: req.id }, data: { status: 'rejected', resultJws: result, decidedAt: new Date() } });
      }
    }
    await this.fail(c, actor.userId, 'rejected');
    return this.get(actor, id);
  }

  /** A failure before both approvals: only ever removes access (keys wiped, temporary rules removed). */
  private async fail(c: ConnectConnection, actorId: string | null, code: string): Promise<void> {
    await this.prisma.$transaction(async (tx) => {
      await tx.connectConnection.update({ where: { id: c.id }, data: { state: 'failed', lastErrorCode: code, lastErrorAt: new Date(), tokensNotBefore: new Date(), version: { increment: 1 } } });
      await this.store.wipeKeys(tx, c.id);
      await tx.connectSourceRule.deleteMany({ where: { connectionId: c.id } });
      await tx.connectQcGrant.updateMany({ where: { connectionId: c.id }, data: { status: 'failed' } });
    });
    await this.store.auditLog('CONNECT_PAIRING', { tenantId: c.tenantId, connectionId: c.id, actorId, op: 'failed', meta: { error_code: code } });
  }

  // ── tokens and the connection test (outbound) ───────────────────────────────

  private async peerToken(c: ConnectConnection, key: KeyObject, scopes?: string[]): Promise<{ token: string; scope: string[] }> {
    const eps = (c.remoteEndpoints ?? {}) as Record<string, string>;
    const form = new URLSearchParams({ grant_type: 'client_credentials', client_id: c.remoteConnectionId!, client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', client_assertion: buildClientAssertion(key, c.remoteConnectionId!, eps.token) });
    if (scopes?.length) form.set('scope', scopes.join(' '));
    const res = await this.request(c, 'POST', eps.token, { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json', DPoP: buildDpopProof(key, 'POST', eps.token) }, form.toString());
    const body = ConnectService.parse(res) as { access_token?: unknown; token_type?: unknown; scope?: unknown };
    if (res.status !== 200 || typeof body.access_token !== 'string' || body.token_type !== 'DPoP') throw cerr(ConnectService.peerCode(res), 'token refused', 401);
    return { token: body.access_token, scope: typeof body.scope === 'string' ? body.scope.split(' ').filter(Boolean) : [] };
  }

  private async peerCall(c: ConnectConnection, key: KeyObject, token: string, method: string, url: string, body?: unknown) {
    const headers: Record<string, string> = { Authorization: `DPoP ${token}`, DPoP: buildDpopProof(key, method, url, { accessToken: token }), Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    return this.request(c, method, url, headers, body === undefined ? undefined : JSON.stringify(body));
  }

  private async sendEvent(c: ConnectConnection, key: KeyObject, type: string, data: Record<string, unknown>) {
    const eps = (c.remoteEndpoints ?? {}) as Record<string, string>;
    const app = await this.ourApp();
    const id = randomUUID();
    const body = Buffer.from(canonicalJson({ id, type, version: 1, tenant: '', data, sender: app.installation_id, origin: app.installation_id, correlation_id: id, causation_id: '', hops: 0, idempotency_key: id, occurred_at: Math.floor(Date.now() / 1000) }), 'utf8');
    const headers = signEvent(key, { connectionId: c.remoteConnectionId!, eventId: id, sender: app.installation_id, receiver: c.remoteInstallationId!, body });
    return this.request(c, 'POST', eps.events, headers, body.toString('utf8'));
  }

  /**
   * Test Connection (PROTOCOL.md §10, CONNECTION_HEALTH.md §5): discovery and
   * identity, a token, the permissions committed, capabilities, the test
   * endpoint, a signed connect.test, and the probe when both sides offer
   * qc-diagnostics. A security failure blocks the connection and never
   * retries by itself.
   */
  async runTest(c: ConnectConnection, key?: KeyObject): Promise<{ passed: boolean; steps: TestStep[] }> {
    const steps: TestStep[] = [];
    const at = () => Math.floor(Date.now() / 1000);
    const step = (id: string, name: string, status: TestStep['status'], code: string | null = null) => steps.push({ id, name, status, code, at: at() });
    let securityCode: string | null = null; let evidence: Record<string, unknown> | null = null;
    const k = key ?? await this.store.activeKey(c.id);
    let token: { token: string; scope: string[] } | null = null;
    const eps = (c.remoteEndpoints ?? {}) as Record<string, string>;
    let cert: unknown = null; let warnings: string[] = [];
    const run = async (id: string, name: string, fn: () => Promise<void>, prereq = true) => {
      if (!prereq) { step(id, name, 'skipped'); return false; }
      try { await fn(); step(id, name, 'pass'); return true; } catch (e) {
        const code = (e as ConnectError).code ?? 'error';
        if (SECURITY_CODES.has(code) && !securityCode) { securityCode = code; evidence = (e as { evidence?: Record<string, unknown> }).evidence ?? { code }; }
        step(id, name, 'fail', code); return false;
      }
    };
    const okDisc = await run('discovery', 'Discovery, identity and protocol', async () => {
      const disc = await this.fetchDiscovery(c, c.discoveryUrl!);
      cert = disc.certificate; warnings = disc.warnings.map((w) => w.split(':')[0]);
      if (disc.info.installationId !== c.remoteInstallationId) throw cerr('identity_changed', '', 403);
    });
    const okToken = await run('token', 'Token with the active key', async () => { token = await this.peerToken(c, k); }, okDisc);
    await run('permissions', 'Permissions committed', async () => {
      const have = token!.scope;
      if (c.role === 'initiator' && c.outboundScopes.some((s) => !have.includes(s))) throw cerr('scope_withdrawn');
    }, okToken);
    if (okToken && (token as { scope: string[] } | null)?.scope.includes('connection:read') && eps.capabilities) {
      await run('capabilities', 'Capabilities', async () => {
        const r = await this.peerCall(c, k, token!.token, 'GET', eps.capabilities);
        if (r.status !== 200) throw cerr(ConnectService.peerCode(r));
      });
    } else step('capabilities', 'Capabilities', okToken ? 'not_tested' : 'skipped');
    const okTestEp = await run('test', 'Authorised test call', async () => {
      if (!eps.test) throw cerr('not_found');
      const r = await this.peerCall(c, k, token!.token, 'POST', eps.test, {});
      if (r.status !== 200 || (ConnectService.parse(r) as { ok?: unknown }).ok !== true) throw cerr(ConnectService.peerCode(r));
    }, okToken);
    const okEvent = await run('event', 'Signed connect.test event', async () => {
      const r = await this.sendEvent(c, k, 'connect.test', {});
      if (r.status < 200 || r.status > 299) throw cerr(ConnectService.peerCode(r));
    }, okDisc);
    const neg = (c.negotiatedExtensions ?? {}) as Record<string, number>;
    if (neg['qc-diagnostics'] === 1 && okToken && eps.qc_probe) {
      // CONNECTION_HEALTH.md §5.1: probe only a peer that advertises qc-diagnostics/1; a 404 is not_tested, never a failure.
      const nonce = randomBytes(18).toString('base64url');
      try {
        const r = await this.peerCall(c, k, token!.token, 'POST', eps.qc_probe, { nonce });
        if (r.status === 404) step('probe', 'Reverse connectivity (qc_probe)', 'not_tested');
        else if (r.status !== 200) step('probe', 'Reverse connectivity (qc_probe)', 'fail', ConnectService.peerCode(r));
        else { validateProbeResponse(ConnectService.parse(r), nonce); step('probe', 'Reverse connectivity (qc_probe)', 'pass'); }
      } catch (e) { step('probe', 'Reverse connectivity (qc_probe)', 'fail', (e as ConnectError).code ?? 'error'); }
    } else step('probe', 'Reverse connectivity (qc_probe)', 'not_tested');
    const passed = okDisc && okToken && okTestEp && okEvent && !steps.some((s) => s.status === 'fail');
    const now = new Date();
    const data: Prisma.ConnectConnectionUpdateInput = { lastTest: json({ at: unix(now), passed, steps }), certificate: cert ? json(cert) : undefined, warnings };
    if (passed) Object.assign(data, { lastSuccessAt: now, health: 'connected', lastErrorCode: null, outboundScopes: c.role === 'responder' && token ? (token as { scope: string[] }).scope : undefined });
    else Object.assign(data, { lastErrorCode: steps.find((s) => s.status === 'fail')?.code ?? null, lastErrorAt: now, health: steps.find((s) => s.id === 'discovery')?.status === 'fail' ? 'offline' : 'degraded' });
    if (securityCode && ['active', 'testing', 'suspended'].includes(c.state)) {
      Object.assign(data, { state: 'security_blocked', securityEvidence: json(sanitizeEvidence(evidence ?? { code: securityCode })), tokensNotBefore: now });
      if (securityCode === 'destination_changed') await this.blockDestination(c.id, evidence ?? { code: securityCode });
    }
    await this.prisma.connectConnection.update({ where: { id: c.id }, data: { ...data, version: { increment: 1 } } });
    if (securityCode) await this.store.auditLog('CONNECT_CONNECTION_CHANGED', { tenantId: c.tenantId, connectionId: c.id, op: 'security_blocked', meta: { code: securityCode } });
    return { passed, steps };
  }

  async test(actor: ConnectActor, id: string) {
    this.assertEnabled();
    const c = await this.owned(actor, id);
    this.assertAction(c, 'test');
    await this.kill.assertReleased(c.tenantId); // 0.287 (§294): the kill switch stops every send
    const r = await this.runTest(c);
    await this.store.auditLog('CONNECT_CONNECTION_CHANGED', { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: 'tested', meta: { passed: r.passed } });
    return { ...r, connection: await this.get(actor, id) };
  }

  /**
   * Host-side confirmation (the owner's 2026-11-16 decision): a connection
   * becomes active only by an administrator's explicit action, and only when
   * the connection test passes in that same action (CONNECTION_HEALTH.md §1).
   */
  async activate(actor: ConnectActor, id: string) {
    this.assertEnabled();
    const c = await this.owned(actor, id);
    this.assertAction(c, 'activate');
    await this.kill.assertReleased(c.tenantId); // 0.287 (§294): the kill switch stops every send
    const r = await this.runTest(c);
    if (r.passed) {
      const fresh = await this.prisma.connectConnection.findUniqueOrThrow({ where: { id: c.id } });
      await this.prisma.$transaction((tx) => this.move(tx, fresh, { state: 'active', hostConfirmedAt: new Date(), hostConfirmedById: actor.userId, nextRotationAt: new Date(Date.now() + fresh.rotationDays * 86400_000) }));
      await this.store.auditLog('CONNECT_CONNECTION_CHANGED', { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: 'activated', meta: {} });
    } else {
      await this.store.auditLog('CONNECT_CONNECTION_CHANGED', { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: 'activation_refused', meta: { code: r.steps.find((s) => s.status === 'fail')?.code ?? null } });
    }
    return { ...r, connection: await this.get(actor, id) };
  }

  // ── lifecycle controls ─────────────────────────────────────────────────────

  async pause(actor: ConnectActor, id: string) {
    this.assertEnabled();
    const c = await this.owned(actor, id);
    this.assertAction(c, 'pause');
    await this.prisma.$transaction((tx) => this.move(tx, c, { state: 'suspended', pausedAt: new Date(), pausedById: actor.userId, tokensNotBefore: new Date() }));
    await this.store.auditLog('CONNECT_CONNECTION_CHANGED', { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: 'paused', meta: {} });
    return this.get(actor, id);
  }

  /** Resume goes through testing (AUTO_RECONNECT.md §5): active again only when the test passes now. */
  async resume(actor: ConnectActor, id: string) {
    this.assertEnabled();
    const c = await this.owned(actor, id);
    this.assertAction(c, 'resume');
    await this.kill.assertReleased(c.tenantId); // 0.287 (§294): the kill switch stops every send
    await this.prisma.$transaction((tx) => this.move(tx, c, { state: 'testing', pausedAt: null, pausedById: null }));
    await this.store.auditLog('CONNECT_CONNECTION_CHANGED', { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: 'resumed', meta: {} });
    const fresh = await this.prisma.connectConnection.findUniqueOrThrow({ where: { id: c.id } });
    const r = await this.runTest(fresh);
    if (r.passed) {
      const now = await this.prisma.connectConnection.findUniqueOrThrow({ where: { id: c.id } });
      await this.prisma.$transaction((tx) => this.move(tx, now, { state: 'active', hostConfirmedAt: new Date(), hostConfirmedById: actor.userId }));
    }
    return { ...r, connection: await this.get(actor, id) };
  }

  /**
   * Rotation (PROTOCOL.md §11): stage a key, publish it in the endorsed JWKS,
   * prove it by obtaining a token with it; on success it becomes active and
   * the old key retires after a 24-hour overlap; on failure the new key is
   * wiped and the old one stays active.
   */
  async rotate(actor: ConnectActor, id: string) {
    this.assertEnabled();
    const c = await this.owned(actor, id);
    this.assertAction(c, 'rotate_keys');
    await this.kill.assertReleased(c.tenantId); // 0.287 (§294): the kill switch stops every send
    await this.rotateKeys(c, actor.userId, false);
    return this.get(actor, id);
  }

  /**
   * The one rotation path (Rotate Keys, and from 0.287 the scheduled rotation, §294): stage, prove with the peer,
   * promote, retire the old key after the overlap, move nextRotationAt and start the next reminder cycle. A failure
   * wipes the staged key and leaves the active one as it was. `automatic` is recorded in the audit row.
   */
  async rotateKeys(c: ConnectConnection, actorId: string | null, automatic: boolean): Promise<void> {
    await this.prisma.connectKey.updateMany({ where: { connectionId: c.id, state: 'staged' }, data: { state: 'failed', privateKey: null, retiredAt: new Date() } });
    const staged = await this.prisma.$transaction((tx) => this.store.newKey(tx, c.id, 'staged'));
    try {
      await this.peerToken(c, staged);
    } catch (e) {
      await this.prisma.connectKey.updateMany({ where: { connectionId: c.id, kid: thumbprint(staged) }, data: { state: 'failed', privateKey: null, retiredAt: new Date() } });
      await this.store.auditLog('CONNECT_CREDENTIAL', { tenantId: c.tenantId, connectionId: c.id, actorId, op: 'rotation_failed', meta: { error_code: (e as ConnectError).code ?? 'error', automatic } });
      throw e;
    }
    await this.prisma.$transaction(async (tx) => {
      await tx.connectKey.updateMany({ where: { connectionId: c.id, state: 'active' }, data: { state: 'retiring', retiringUntil: new Date(Date.now() + RETIRING_MS) } });
      await tx.connectKey.updateMany({ where: { connectionId: c.id, kid: thumbprint(staged) }, data: { state: 'active', activatedAt: new Date() } });
      await tx.connectConnection.update({ where: { id: c.id }, data: { nextRotationAt: new Date(Date.now() + c.rotationDays * 86400_000), rotationRemindedAt: null, rotationAttemptAt: null, version: { increment: 1 } } });
    });
    await this.store.auditLog('CONNECT_CREDENTIAL', { tenantId: c.tenantId, connectionId: c.id, actorId, op: 'rotated', meta: { kid: thumbprint(staged), automatic } });
  }

  /**
   * 0.287 (§294, connect.scheduled-health-rotation): the scheduled half, run by the sync worker for each active
   * connection (no new scheduler; CONNECT_SYNC_SWEEP=off stops it with the rest, tests only). One reminder per
   * cycle from ROTATION_REMIND_DAYS before nextRotationAt (an audit row the console and the audit log show); past
   * the date, an auto-rotating connection rotates through rotateKeys, the same path as the button, claimed by
   * compare-and-set on rotationAttemptAt so one process tries, at most once a day. Never while the kill switch is
   * engaged. A failed attempt keeps the active key and is retried the next day; the reminder stays.
   */
  async rotationDue(c: ConnectConnection, now = new Date()): Promise<'reminded' | 'rotated' | 'failed' | null> {
    if (c.state !== 'active' || !c.nextRotationAt) return null;
    let out: 'reminded' | 'rotated' | 'failed' | null = null;
    if (reminderDue(c, now)) {
      const n = await this.prisma.connectConnection.updateMany({ where: { id: c.id, tenantId: c.tenantId, rotationRemindedAt: c.rotationRemindedAt ?? null }, data: { rotationRemindedAt: now } });
      if (n.count === 1) {
        await this.store.auditLog('CONNECT_CREDENTIAL', { tenantId: c.tenantId, connectionId: c.id, op: 'rotation_due', meta: { state: rotationState(c.nextRotationAt, now), auto_rotate: c.autoRotate } });
        out = 'reminded';
      }
    }
    if (!autoRotationDue(c, now) || await this.kill.engaged(c.tenantId)) return out;
    const claimed = await this.prisma.connectConnection.updateMany({
      where: { id: c.id, tenantId: c.tenantId, autoRotate: true, OR: [{ rotationAttemptAt: null }, { rotationAttemptAt: { lte: now } }] },
      data: { rotationAttemptAt: new Date(now.getTime() + ROTATION_RETRY_MS) },
    });
    if (claimed.count !== 1) return out;
    try {
      // Re-read after the claim: a connection paused, blocked or revoked meanwhile is not rotated.
      const fresh = await this.prisma.connectConnection.findUniqueOrThrow({ where: { id: c.id } });
      if (!autoRotationDue({ ...fresh, rotationAttemptAt: null }, now)) return out;
      await this.rotateKeys(fresh, null, true);
      return 'rotated';
    } catch { return 'failed'; }
  }

  /** Automatic rotation on or off for one connection (off: reminders only). Audited; asks nothing (it is the protocol's default). */
  async setAutoRotate(actor: ConnectActor, id: string, on: boolean) {
    this.assertEnabled();
    const c = await this.owned(actor, id);
    if (!['active', 'suspended'].includes(c.state)) throw cerr('action_not_allowed', 'Rotation is set on an active or paused connection.', 409);
    if (c.autoRotate !== on) {
      await this.prisma.connectConnection.updateMany({ where: { id: c.id, tenantId: c.tenantId }, data: { autoRotate: on, rotationAttemptAt: null } });
      await this.store.auditLog('CONNECT_CREDENTIAL', { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: on ? 'auto_rotation_on' : 'auto_rotation_off', meta: {} });
    }
    return this.get(actor, id);
  }

  /** Disconnect: a best-effort signed connect.connection.revoked to the peer, then revoke. */
  async disconnect(actor: ConnectActor, id: string) {
    this.assertEnabled();
    const c = await this.owned(actor, id);
    this.assertAction(c, 'disconnect');
    const notified = await this.store.activeKey(c.id)
      .then((key) => this.sendEvent(c, key, 'connect.connection.revoked', {}))
      .then((r) => r.status >= 200 && r.status < 300, () => false);
    await this.revokeNow(c, actor.userId, notified ? 'disconnected' : 'disconnected_peer_not_notified');
    return this.get(actor, id);
  }

  async revoke(actor: ConnectActor, id: string) {
    this.assertEnabled();
    const c = await this.owned(actor, id);
    this.assertAction(c, 'revoke');
    await this.revokeNow(c, actor.userId, 'revoked');
    return this.get(actor, id);
  }

  /**
   * Immediate: state revoked, tokens refused, keys wiped, source rules removed. Records and audit history are kept.
   * 0.272 (§275, K2; PROTOCOL.md §12): in the same transaction, every queued event of the connection is cancelled
   * (the SDK's PostgresEventQueue.cancelConnection: rows kept, status cancelled) and its tenant grants made inactive,
   * so nothing more is sent and nothing more is accepted for any customer.
   */
  async revokeNow(c: ConnectConnection, actorId: string | null, reason: string): Promise<void> {
    await this.prisma.$transaction(async (tx) => {
      await tx.connectConnection.update({ where: { id: c.id }, data: { state: 'revoked', revokedAt: new Date(), revokedById: actorId, revokeReason: reason, tokensNotBefore: new Date(), health: null, version: { increment: 1 } } });
      await this.store.wipeKeys(tx, c.id);
      await tx.connectSourceRule.deleteMany({ where: { connectionId: c.id } });
      await tx.connectPairingRequest.updateMany({ where: { connectionId: c.id, status: 'pending' }, data: { status: 'expired' } });
      await new PostgresEventQueue(new PostgresDatabase(new SavepointPgPool(tx))).cancelConnection(c.id);
      await tx.connectTenantGrant.updateMany({ where: { connectionId: c.id, tenantId: c.tenantId, status: 'active' }, data: { status: 'revoked', revokedAt: new Date() } });
    });
    await this.store.auditLog('CONNECT_CONNECTION_CHANGED', { tenantId: c.tenantId, connectionId: c.id, actorId, op: 'revoked', meta: { reason } });
  }

  // ── the sync engine's use of this host (0.272, §275, K2) ─────────────────────

  /** The connection, only within the actor's operator tenant (the console's sync routes). */
  async ownedConnection(actor: ConnectActor, id: string): Promise<ConnectConnection> {
    this.assertEnabled();
    return this.owned(actor, id);
  }

  /**
   * Deliver one queued event: the body built when it was queued (immutable, its original id), signed now with
   * the connection's active key (a fresh signature on every attempt, HOST_SYNC.md), through the pinned
   * destination. Throws on transport and security failures; returns the peer's status otherwise.
   */
  async deliverSyncEvent(c: ConnectConnection, eventId: string, body: Buffer): Promise<{ status: number; code: string | null }> {
    const key = await this.store.activeKey(c.id);
    const eps = (c.remoteEndpoints ?? {}) as Record<string, string>;
    if (!eps.events || !c.remoteConnectionId || !c.remoteInstallationId) throw cerr('not_found', 'the peer has no events endpoint', 404);
    const app = await this.ourApp();
    const headers = signEvent(key, { connectionId: c.remoteConnectionId, eventId, sender: app.installation_id, receiver: c.remoteInstallationId, body });
    const res = await this.request(c, 'POST', eps.events, { ...headers, 'Content-Type': 'application/json' }, body.toString('utf8'));
    return { status: res.status, code: res.status >= 300 ? ConnectService.peerCode(res) : null };
  }

  /**
   * 0.314 (§322): the scheduled health check's one call: GET {health} with no credential, through request (the kill
   * switch, the pinned destination, the transport's bounds). Returns the answer, or null and the transport's code when
   * the peer was not reached. The kill switch is rethrown: the caller changes nothing then.
   */
  async healthProbe(c: ConnectConnection): Promise<{ res: TransportResponse | null; error: string | null; evidence?: Record<string, unknown> }> {
    const eps = (c.remoteEndpoints ?? {}) as Record<string, string>;
    if (!eps.health) return { res: null, error: 'health_not_published' };
    try {
      return { res: await this.request(c, 'GET', eps.health, { Accept: 'application/json' }), error: null };
    } catch (e) {
      const code = (e as ConnectError).code ?? 'transport_error';
      if (code === 'kill_switch') throw e;
      return { res: null, error: code, evidence: (e as { evidence?: Record<string, unknown> }).evidence };
    }
  }

  /** A security failure seen while delivering blocks the connection exactly as the connection test does; it never retries by itself. */
  async securityBlock(c: ConnectConnection, code: string, evidence: Record<string, unknown>): Promise<void> {
    const now = new Date();
    const n = await this.prisma.connectConnection.updateMany({
      where: { id: c.id, tenantId: c.tenantId, state: { in: ['active', 'testing', 'suspended'] } },
      data: { state: 'security_blocked', securityEvidence: json(sanitizeEvidence(evidence)), tokensNotBefore: now, lastErrorCode: code, lastErrorAt: now, version: { increment: 1 } },
    });
    if (n.count !== 1) return;
    if (code === 'destination_changed') await this.blockDestination(c.id, evidence);
    await this.store.auditLog('CONNECT_CONNECTION_CHANGED', { tenantId: c.tenantId, connectionId: c.id, op: 'security_blocked', meta: { code } });
  }

  // ── customer-directory/1, importer side (0.273, §276, K3) ───────────────────

  /**
   * Read the peer's GET {api_base}/customer-directory: a DPoP-bound token asked
   * for `customers:discover` only, through the pinned destination (no
   * redirects, the transport's certificate and address checks). The body is
   * returned unvalidated; the caller validates it with the SDK
   * (previewCustomers / customerDirectory), which refuses more than 500 rows,
   * duplicates and bad fields. A security failure blocks the connection here
   * exactly as the connection test does. Nothing is stored.
   */
  async peerDirectory(c: ConnectConnection): Promise<{ customers: unknown; scopes: string[] }> {
    const eps = (c.remoteEndpoints ?? {}) as Record<string, string>;
    if (!eps.api_base || !c.remoteConnectionId) throw cerr('directory_unavailable', 'The other installation publishes no API base.', 409);
    const url = `${eps.api_base.replace(/\/+$/, '')}/customer-directory`;
    try {
      const key = await this.store.activeKey(c.id);
      const tok = await this.peerToken(c, key, ['customers:discover']);
      const res = await this.peerCall(c, key, tok.token, 'GET', url);
      if (res.status !== 200) throw cerr(ConnectService.peerCode(res), 'The other installation did not hand over its directory.', res.status === 401 || res.status === 403 ? 403 : 502);
      if (res.body.length > 512 * 1024) throw cerr('too_large', 'The directory answer is too large.', 502);
      let body: unknown;
      try { body = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(res.body)); } catch { throw cerr('invalid_request', 'The directory answer is not JSON.', 502); }
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw cerr('invalid_request', 'The directory answer is not an object.', 502);
      await this.prisma.connectConnection.update({ where: { id: c.id }, data: { lastSuccessAt: new Date() } });
      return { customers: (body as { customers?: unknown }).customers, scopes: tok.scope };
    } catch (e) {
      const code = (e as ConnectError).code ?? 'error';
      if (SECURITY_CODES.has(code)) await this.securityBlock(c, code, (e as { evidence?: Record<string, unknown> }).evidence ?? { code });
      throw e;
    }
  }

  // ── peer keys (endorsed JWKS, PROTOCOL.md §6.4) ─────────────────────────────

  /** The peer's ring; on an unknown kid, re-read its endorsed JWKS at most once a minute. */
  async peerKeys(c: ConnectConnection, kid: string): Promise<Map<string, KeyObject>> {
    const ring = ConnectStore.peerRing(c.remoteKeys);
    if (ring.has(kid) || !kid) return ring;
    const last = this.jwksFetchedAt.get(c.id) ?? 0;
    if (Date.now() - last < 60_000) return ring;
    this.jwksFetchedAt.set(c.id, Date.now());
    const eps = (c.remoteEndpoints ?? {}) as Record<string, string>;
    if (!eps.jwks || !c.remoteConnectionId) return ring;
    try {
      const res = await this.request(c, 'GET', eps.jwks.replace('{connection_id}', encodeURIComponent(c.remoteConnectionId)), { Accept: 'application/json' });
      if (res.status !== 200) return ring;
      const next = verifyEndorsedJwks(ConnectService.parse(res), ring, c.remoteInstallationId!, c.remoteConnectionId);
      const list: PublicJwk[] = [...next.values()].map((k) => publicJwk(k));
      await this.prisma.connectConnection.update({ where: { id: c.id }, data: { remoteKeys: ConnectStore.jwkList(list), remoteKeysFetchedAt: new Date() } });
      await this.store.auditLog('CONNECT_CREDENTIAL', { tenantId: c.tenantId, connectionId: c.id, op: 'peer_keys_refreshed', meta: { count: list.length } });
      return next;
    } catch { return ring; }
  }

  /** Our endorsed JWKS for one connection (active, retiring and staged public keys), signed by the active key. */
  async ourJwks(c: ConnectConnection) {
    const key = await this.store.activeKey(c.id);
    const pubs = await this.store.publicKeys(c.id, ['active', 'retiring', 'staged']);
    return endorsedJwks(key, pubs, await this.installationId(), c.id);
  }
}

