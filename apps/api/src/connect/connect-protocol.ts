/**
 * Pure helpers for the Connect host (0.271, §274): this installation's
 * endpoints and discovery document, the displayed status, the actions each
 * state allows, compatibility, and the error-to-next-step table
 * (QUICK_CONNECT_UI.md §6.1). No I/O, no clock unless given; unit-connect.mjs
 * tests them directly.
 */
import {
  EXT_BOOTSTRAP, EXT_DIAGNOSTICS, EXT_SOURCE_BINDING, PROTOCOL, QC_REVISION, SUPPORTED_EXTENSIONS, normalizeExtensions,
  type Catalog, type Extensions,
} from './vendor/agit8or-connect/src/index.ts';

export interface OurEndpoints {
  discovery: string; pairing: string; pairing_status: string; token: string; jwks: string; health: string; capabilities: string;
  events: string; test: string; api_base: string; qc_authorize: string; qc_exchange: string; qc_probe: string;
}

/** Every Connect URL of this installation, from its public base (never from a request's Host header). */
export function ourEndpoints(base: string): OurEndpoints {
  const b = base.replace(/\/+$/, '');
  return {
    discovery: `${b}/.well-known/agit8or-connect`,
    pairing: `${b}/v1/pairing/requests`,
    pairing_status: `${b}/v1/pairing/requests/{request_id}/status`,
    token: `${b}/v1/token`,
    jwks: `${b}/v1/connections/{connection_id}/jwks`,
    health: `${b}/v1/health`,
    capabilities: `${b}/v1/capabilities`,
    events: `${b}/v1/events`,
    test: `${b}/v1/test`,
    api_base: `${b}/v1`,
    qc_authorize: `${b}/agit8or-connect/qc-authorize`,
    qc_exchange: `${b}/v1/qc/exchange`,
    qc_probe: `${b}/v1/qc/probe`,
  };
}

/**
 * The extensions this host implements end to end (and so advertises and signs). Nothing else.
 * 0.273 (§276, K3): customer-directory/1, both directions (GET {api_base}/customer-directory, and the importer).
 * 0.274 (§277, K4): rem0te-clientst0r/1 (alerts and device health out, ClientSt0r ticket status in).
 */
export const EXT_CUSTOMER_DIRECTORY = 'customer-directory';
export const EXT_REM0TE_CLIENTST0R = 'rem0te-clientst0r';
export const OUR_EXTENSIONS: Extensions = { [EXT_BOOTSTRAP]: [1], [EXT_SOURCE_BINDING]: [1], [EXT_DIAGNOSTICS]: [1], [EXT_REM0TE_CLIENTST0R]: [1], [EXT_CUSTOMER_DIRECTORY]: [1] };

export function discoveryDocument(o: { base: string; installationId: string; appVersion: string; displayName: string; scopes: Catalog; events: string[] }): Record<string, unknown> {
  const e = ourEndpoints(o.base);
  const ext: Record<string, number> = {};
  for (const [k, v] of Object.entries(OUR_EXTENSIONS)) ext[k] = v[0];
  return {
    protocol: PROTOCOL,
    versions: ['1'],
    revision: QC_REVISION,
    extensions: ext,
    app: { type: 'rem0te', version: o.appVersion, display_name: o.displayName, installation_id: o.installationId },
    endpoints: {
      pairing: e.pairing, pairing_status: e.pairing_status, token: e.token, jwks: e.jwks, health: e.health, capabilities: e.capabilities,
      events: e.events, test: e.test, api_base: e.api_base, qc_authorize: e.qc_authorize, qc_exchange: e.qc_exchange, qc_probe: e.qc_probe,
    },
    capabilities: o.scopes.asList(),
    events: o.events,
    tenant_model: { name: 'business', description: 'A customer business of one operator tenant.' },
    security: { token_auth: ['private_key_jwt'], token_type: 'DPoP', alg: ['EdDSA'], access_token_max_lifetime: 300, webhook_signature: 'ed25519' },
    msp: { single_msp_installation: false },
  };
}

// ── lifecycle and display (CONNECTION_HEALTH.md §1, §3) ───────────────────────

export const STATES = ['pending_pairing', 'awaiting_remote_approval', 'awaiting_local_approval', 'testing', 'active', 'suspended', 'security_blocked', 'revoked', 'failed'] as const;
export type ConnState = (typeof STATES)[number];

export function displayStatus(state: string, health: string | null | undefined): string {
  switch (state) {
    case 'pending_pairing': return 'Pending Setup';
    case 'awaiting_remote_approval': case 'awaiting_local_approval': return 'Awaiting Approval';
    case 'testing': return 'Testing';
    case 'active': return health === 'offline' ? 'Offline' : health === 'degraded' ? 'Degraded' : 'Connected';
    case 'suspended': return 'Paused';
    case 'security_blocked': return 'Security Blocked';
    case 'revoked': return 'Revoked';
    case 'failed': return 'Setup failed';
    default: return 'Unknown';
  }
}

export interface ActionFacts {
  state: string; role: string; flow: string; hasRemoteKey: boolean; sasConfirmed: boolean; locallyApproved: boolean;
  identityVerified: boolean; remoteApproved: boolean; pairingStarted: boolean;
}

/**
 * The actions the backend allows now (QUICK_CONNECT_UI.md §6: the UI renders
 * exactly these and the backend refuses any other). Nothing that cannot work
 * is offered: Sync Now, Retry Failed and mapping arrive with K2–K4.
 */
export function allowedActions(f: ActionFacts): string[] {
  const a: string[] = [];
  switch (f.state) {
    case 'pending_pairing':
      if (!f.pairingStarted && f.role === 'initiator') a.push('pair_code', 'quick_connect');
      a.push('revoke');
      break;
    case 'awaiting_remote_approval':
      a.push('check_status', 'revoke');
      break;
    case 'awaiting_local_approval':
      if (f.role === 'responder' && !f.identityVerified) a.push('verify_identity');
      if (!f.locallyApproved && (f.role === 'initiator' || f.identityVerified)) a.push('approve', 'reject');
      a.push('revoke');
      break;
    case 'testing':
      a.push('activate', 'test', 'revoke');
      break;
    case 'active':
      a.push('test', 'pause', 'rotate_keys', 'disconnect', 'revoke');
      break;
    case 'suspended':
      a.push('resume', 'disconnect', 'revoke');
      break;
    case 'security_blocked':
      a.push('revoke');
      break;
    default:
      break;
  }
  return a;
}

/** QUICK_CONNECT_UI.md §6.1: what an error means for the administrator, and the next step. */
export const ERROR_NEXT: Record<string, { message: string; next: string | null }> = {
  destination_changed: { message: 'The other installation\'s address changed. Nothing was sent. The connection is blocked until it is reviewed.', next: 'revoke' },
  security_blocked: { message: 'This connection is blocked until an administrator reviews a security change.', next: 'revoke' },
  certificate_invalid: { message: 'The other installation\'s certificate did not verify.', next: 'retry' },
  certificate_name_mismatch: { message: 'The other installation\'s certificate does not match its name.', next: 'retry' },
  spki_mismatch: { message: 'The other installation\'s certificate key is not the pinned one.', next: 'revoke' },
  destination_policy_unavailable: { message: 'The approved destination could not be loaded. Nothing was sent.', next: 'retry' },
  blocked_destination: { message: 'That address is never allowed for Connect traffic (loopback, link-local, metadata or similar).', next: null },
  private_destination_requires_approval: { message: 'The address resolves to a private network. Approve private addresses explicitly to continue.', next: 'approve_private' },
  source_not_authorised: { message: 'The other installation refused our address. Check the egress address this server declares and ask their administrator.', next: 'retry' },
  rate_limited: { message: 'Too many attempts. Try again in a few minutes.', next: 'retry' },
  reauthentication_required: { message: 'Confirm it is you to continue.', next: 'reauthenticate' },
  extension_not_negotiated: { message: 'Quick Connect is not available with this installation; use a pairing code.', next: 'pair_code' },
  downgrade_detected: { message: 'Quick Connect is not available with this installation; use a pairing code.', next: 'pair_code' },
  invalid_pairing_code: { message: 'The code is wrong or expired. Ask for a new code.', next: 'pair_code' },
  pairing_locked: { message: 'Too many wrong codes were tried. Ask the other administrator for a new code.', next: 'pair_code' },
  invalid_scope: { message: 'A requested permission is unknown or not available and was not granted.', next: 'approve' },
  identity_mismatch: { message: 'The other installation\'s identity is not the one that signed the pairing. Nothing was approved.', next: 'revoke' },
  identity_changed: { message: 'The other installation\'s identity changed since pairing.', next: 'revoke' },
  incompatible_peer: { message: 'This installation only connects to the applications its kit allows (the hub).', next: null },
  incompatible_version: { message: 'The other installation\'s protocol revision is older than the catalog requires.', next: null },
  unsupported_version: { message: 'There is no protocol version both installations support.', next: null },
  state_mismatch: { message: 'This answer does not belong to a Quick Connect started in this session.', next: null },
  access_denied: { message: 'The other administrator declined.', next: null },
  egress_not_declared: { message: 'Quick Connect needs this server\'s egress address (CONNECT_EGRESS in api.env).', next: 'pair_code' },
  transport_error: { message: 'The other installation could not be reached.', next: 'retry' },
  deadline_exceeded: { message: 'The other installation did not answer in time.', next: 'retry' },
  // 0.287 (§294): the kill switch and recorded conflicts.
  kill_switch: { message: 'Agit8or Connect traffic is stopped by the kill switch. Nothing was sent. Release it on Connected applications to continue; nothing was deleted.', next: 'release_kill_switch' },
  conflict_resolved: { message: 'That conflict was already resolved. Refresh the list.', next: null },
};

/** Compatibility of a peer from its discovery (software and protocol). */
export function compatibility(o: { appType: string; version: string; revision: string | null; advertised: Extensions; allowedPeers: string[]; minimumRevision: string | null }): { ok: boolean; code: string | null; notes: string[] } {
  const notes: string[] = [];
  if (!o.allowedPeers.includes(o.appType)) return { ok: false, code: 'incompatible_peer', notes: [`application type ${o.appType} is not an allowed peer`] };
  if (o.version !== '1') return { ok: false, code: 'unsupported_version', notes: ['no common protocol version'] };
  if (o.minimumRevision && !revisionAtLeast(o.revision, o.minimumRevision)) {
    return { ok: false, code: 'incompatible_version', notes: [`revision ${o.revision ?? '1.0'} is older than the required ${o.minimumRevision}`] };
  }
  const adv = normalizeExtensions(o.advertised);
  if (!(EXT_BOOTSTRAP in adv)) notes.push('Quick Connect not offered: the pairing-code flow will be used');
  if (!(EXT_DIAGNOSTICS in adv)) notes.push('qc-diagnostics not offered: reverse connectivity is not tested');
  return { ok: true, code: null, notes };
}

export function revisionAtLeast(have: string | null, want: string): boolean {
  const p = (s: string) => s.split('.').map((x) => Number(x) || 0);
  const [a1, a2] = p(have ?? '1.0'); const [b1, b2] = p(want);
  return a1 !== b1 ? a1 > b1 : (a2 ?? 0) >= (b2 ?? 0);
}

/** Scopes this side may ask a peer for: in its catalog, available, not elevated (no second approval here). Nothing preselected. */
export function requestableScopes(peerScopes: { name: string; risk: string; available?: boolean }[]): string[] {
  return peerScopes.filter((s) => s.available !== false && (s.risk === 'read' || s.risk === 'write')).map((s) => s.name).sort();
}

/** Split a peer's request against our catalog: grantable vs refused (unknown, unavailable, elevated). */
export function reviewRequestedScopes(ours: Catalog, requested: string[]): { grantable: { scope: string; risk: string }[]; refused: { scope: string; reason: string }[] } {
  const grantable: { scope: string; risk: string }[] = [];
  const refused: { scope: string; reason: string }[] = [];
  for (const name of [...new Set(requested)].sort()) {
    const s = ours.get(name);
    if (!s) refused.push({ scope: name, reason: 'unknown' });
    else if (s.available === false) refused.push({ scope: name, reason: 'unavailable' });
    else if (s.risk === 'high_risk' || s.risk === 'admin') refused.push({ scope: name, reason: 'elevated' });
    else grantable.push({ scope: name, risk: s.risk });
  }
  return { grantable, refused };
}

export const SUPPORTED = SUPPORTED_EXTENSIONS;
