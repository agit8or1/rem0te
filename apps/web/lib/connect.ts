/**
 * Agit8or Connect, Connected Applications (0.271, §274): the console's
 * requests and the words for each state. Every fact and every allowed action
 * is the server's (QUICK_CONNECT_UI.md §6): the console renders
 * `allowedActions` and nothing else, and the server refuses anything else
 * anyway. With Connect off the server says only `{ enabled: false }` and the
 * console draws nothing (STANDALONE_REQUIREMENTS.md).
 */
import { api } from '@/lib/api-client';
import type { Tone } from '@/components/common/status-badge';

export interface ConnectStatus {
  enabled: boolean; installationId?: string; displayName?: string; publicBase?: string; egressDeclared?: boolean;
  inboundSourcesConfigured?: boolean; catalog?: { ok: boolean; version?: string; sha256?: string }; sdk?: { version: string; commit: string }; tenantBound?: boolean;
  /** 0.287 (§294): this operator tenant's kill switch. */
  killSwitch?: KillSwitchState;
  /** 0.302 (connect.master-key-rewrap): this operator tenant's sealed values not under the current master key; counts only. */
  masterKey?: MasterKeyStatus | null;
}
export interface MasterKeyStatus { previousConfigured: boolean; sealedUnderPrevious: number; sealedUnderUnknownKey: number; queuedBodiesUnderOtherKey: number; /** 0.303: of those, under the previous key (re-sealed within a minute). */ queuedBodiesUnderPrevious?: number }
export interface KillSwitchState { engaged: boolean; reason: string | null; engagedAt: string | null; engagedById: string | null; releasedAt: string | null; releasedById: string | null }
export type RotationState = 'ok' | 'due_soon' | 'overdue' | 'unscheduled';
/** 0.287 (§294): the connection's compact diagnostics (the server's; opening the page never contacts the other side). */
export interface ConnectDiagnostics {
  lastSendAt: string | null; lastReceiveAt: string | null;
  cursors: { count: number; highestRevision: number | null };
  queue: { pending: number; dead: number; cap: number };
  lastError: { connection: string | null; connectionAt: string | null; sync: string | null };
  peer: { app: string | null; version: string | null; protocol: string | null; revision: string | null; extensions: Record<string, number>; capabilities: { name: string; risk: string }[] };
  killSwitch: boolean;
  /** 0.314 (§322): the scheduled health check (CONNECTION_HEALTH.md §4), its own row: result and code stay here. */
  healthCheck?: { lastAt: string | null; result: HealthCheckResult | null; code: string | null; failures: number; nextAt: string | null; everySeconds: number; runs: boolean };
}
export type HealthCheckResult = 'passed' | 'degraded' | 'offline' | 'blocked';
export interface AssetLinkRow {
  id: string; status: 'suggested' | 'confirmed' | 'dismissed' | 'unlinked'; basis: string[]; remoteAssetId: string; suggestedAt: string; decidedAt: string | null;
  decidedById: string | null; customerId: string; endpoint: { id: string; name: string }; allowed: ('confirm' | 'dismiss' | 'unlink')[];
}
export interface DirectoryConflict {
  id: string; linkId: string | null; customerId: string; remoteId: string; field: 'name'; baseValue: string | null; localValue: string | null; remoteValue: string | null;
  review: string; detectedAt: string; lastSeenAt: string;
}
export interface ConnectionSummary {
  id: string; name: string; role: 'initiator' | 'responder'; flow: string; state: string; status: string;
  remoteAppType: string | null; remoteDisplayName: string | null; remoteInstallationId: string | null;
  lastSuccessAt: string | null; lastErrorCode: string | null; warnings: string[]; createdAt: string;
}
export interface TestStep { id: string; name: string; status: 'pass' | 'fail' | 'skipped' | 'not_tested'; code: string | null; at: number }
export interface ConnectionDetail extends ConnectionSummary {
  remoteAppVersion: string | null; remoteBase: string | null; protocolVersion: string | null; revision: string | null;
  negotiatedExtensions: Record<string, number>; compatibility: { ok: boolean; code: string | null; notes: string[] } | null;
  sas: string | null; sasConfirmedAt: string | null; identityVerifiedAt: string | null; localApprovedAt: string | null; remoteApprovedAt: string | null; hostConfirmedAt: string | null;
  inboundScopes: string[]; outboundScopes: string[]; requestedScopes: string[]; peerRequestedScopes: string[];
  grantableInbound: { scope: string; risk: string }[]; refusedInbound: { scope: string; reason: string }[];
  requestableOutbound: string[]; peerEgress: string[] | null; ownEgress: string[];
  certificate: { subject?: string; issuer?: string; sans?: string[]; not_after?: number; spki_sha256?: string } | null;
  lastTest: { at: number; passed: boolean; steps: TestStep[] } | null; lastInboundAt: string | null; lastErrorAt: string | null;
  securityEvidence: Record<string, unknown> | null; pausedAt: string | null; revokedAt: string | null; revokeReason: string | null; nextRotationAt: string | null;
  keys: { kid: string; state: string; createdAt: string; activatedAt: string | null; retiringUntil: string | null; retiredAt: string | null }[];
  destination: { host?: string; port?: number; addresses?: { net: string; private?: boolean }[]; privateCa: boolean; state?: string } | null;
  sourceRules: { net: string; purpose: string; private: boolean; expiresAt: string | null }[];
  history: { action: string; at: string; actorId: string | null; op: string | null }[];
  allowedActions: string[];
  /** 0.272 (§275, K2): the sync engine on this connection, or null when it cannot work here (nothing is drawn). */
  sync: SyncSummary | null;
  /** 0.273 (§276, K3): customer-directory/1 in brief, or null when never negotiated and nothing linked or offered (nothing drawn). */
  directory: { negotiated: boolean; canImport: boolean; canExport: boolean; links: number; offers: number } | null;
  /** 0.274 (§277, K4): rem0te-clientst0r/1 in brief, or null when never negotiated and nothing switched or correlated (nothing drawn). */
  tickets: { negotiated: boolean; canSend: boolean; canReceive: boolean; tickets: number; switched: number } | null;
  /** 0.287 (§294) */
  killSwitch: boolean;
  rotation: { nextRotationAt: string | null; state: RotationState; autoRotate: boolean; remindedAt: string | null; nextAttemptAt: string | null; canSet: boolean };
  diagnostics: ConnectDiagnostics;
  /** Asset links in brief, or null when there is none (nothing drawn before K5). */
  assetLinks: { suggested: number; confirmed: number; dismissed: number; unlinked: number } | null;
}

// ── 0.274 (§277, K4): rem0te-clientst0r/1 ──────────────────────────────────
export type TicketState = 'open' | 'acknowledged' | 'resolved' | 'closed';
export interface AlertRouteRow {
  customerId: string; name: string; linkId: string; remoteId: string;
  grant: { status: string; outboundEvents: string[]; inboundEvents: string[] } | null;
  route: 'connect' | 'legacy'; switchedAt: string | null; switchedHere: boolean | null;
  legacyMappings: number; connectAlerts: number; fallingBack: boolean; canSwitch: boolean; canRevert: boolean; reasons: string[];
}
export interface TicketLinkRow {
  id: string; customerId: string; business: string | null; incidentId: string; alertId: string | null; endpointId: string | null;
  ticketId: string; state: TicketState; observedAt: string; updatedAt: string;
}
export interface AlertsSummary {
  negotiated: boolean; canSend: boolean; canReceive: boolean; reasons: string[]; state: string;
  businesses: AlertRouteRow[]; tickets: TicketLinkRow[];
}
/** A ClientSt0r ticket as the endpoint, business and alert views show it (monitoring/connect-tickets). */
export interface LinkedTicket {
  id: string; ticketId: string; state: TicketState; observedAt: string; updatedAt: string; alertId: string | null; endpointId: string | null;
  source: string; alertTitle: string | null; alertState: string | null;
}
/** The hub's word for its ticket. A view only: it never says the alert or the computer is resolved or healthy. */
export const TICKET_STATE_WORD: Record<TicketState, string> = { open: 'Ticket open', acknowledged: 'Ticket acknowledged', resolved: 'Ticket resolved', closed: 'Ticket closed' };
export const TICKET_STATE_TONE: Record<TicketState, Tone> = { open: 'info', acknowledged: 'pending', resolved: 'neutral', closed: 'neutral' };
export const ROUTE_REASON_WORD: Record<string, string> = {
  cannot_send: 'This connection cannot carry alerts now (rem0te-clientst0r/1 negotiated, active, and events:publish granted by the other installation).',
  no_grant: 'No operational access is approved for this customer on this connection (Customers).',
  grant_without_alerts: 'The approved operational access does not include alert.raised (Customers).',
};

// ── 0.273 (§276, K3): customer-directory/1 ─────────────────────────────────
export type RowState = 'new' | 'unchanged' | 'rename' | 'conflict';
export type Decision = 'create' | 'link' | 'rename' | 'skip';
export interface PlanRow {
  remoteId: string; label: string; review: string; state: RowState;
  localId: string | null; localName: string | null; lastLabel: string | null; authority: 'peer' | 'local' | null; lastSyncedAt: string | null;
  confidence: 'linked' | 'name_only' | 'none'; candidates: { id: string; name: string }[]; conflicts: string[]; proposed: 'skip'; allowed: Decision[];
}
export interface PlanCounts { total: number; new: number; unchanged: number; rename: number; conflict: number; missing: number }
export interface DirectoryPreview {
  previewId: string; expiresAt: string; counts: PlanCounts; rows: PlanRow[];
  missing: { linkId: string; remoteId: string; customerId: string; localName: string }[];
}
export interface DirectoryLink {
  id: string; customerId: string; localName: string; archived: boolean; remoteId: string; lastLabel: string; authority: 'peer' | 'local';
  lastSyncedAt: string; offered: boolean; grant: { status: string; inboundEvents: string[]; outboundEvents: string[] } | null;
}
export interface DirectorySummary {
  negotiated: boolean; canImport: boolean; canExport: boolean; canOffer: boolean; reasons: string[]; state: string; remoteApp: string | null;
  inboundScopes: string[]; outboundScopes: string[]; grantableInbound: { scope: string; risk: string }[];
  links: DirectoryLink[];
  businesses: { id: string; name: string; linkedRemoteId: string | null; offered: boolean; labelOk: boolean }[];
  offers: number; maxBatch: number;
  routes: { direction: 'in' | 'out'; type: string; profile: string }[];
  settings: { previewEveryHours: number; choices: number[]; nextPreviewAt: string | null; lastPreviewAt: string | null; lastPreview: PlanCounts | null; lastErrorCode: string | null };
  history: { id: string; kind: string; status: string; counts: Record<string, unknown>; createdAt: string; actorId: string | null }[];
  allowedActions: string[];
  /** 0.287 (§294): recorded conflicts awaiting a person, and whether the kill switch is engaged. */
  conflicts: DirectoryConflict[];
  killSwitch: boolean;
}
export interface SyncSummary {
  routes: { direction: 'in' | 'out'; type: string; profile: string }[];
  grants: number;
  queue: { pending: number; delivered: number; dead: number; cancelled: number };
  failed: { eventId: string; type: string; attempts: number; lastError: string | null; createdAt: number }[];
  issues: { id: string; kind: 'conflict' | 'quarantined'; type: string; revision: number | null; errorCode: string | null; createdAt: string }[];
  lastSyncAt: string | null; lastDeliveryAt: string | null; lastReceiptAt: string | null; lastReconcileAt: string | null; nextReconcileAt: string | null;
  circuit: 'closed' | 'open' | 'half_open'; nextProbeAt: string | null; overflowAt: string | null; overflowCount: number; queueCap: number;
  cadence: { healthSeconds: number; inventorySeconds: number; reconcileSeconds: number };
}
export interface InvitationReview {
  initiatorBase: string; initiatorOrigin: string; claimedInstallationId: string; claimedApp: { type: string; displayName: string; version: string };
  egress: { net: string; note: string; private: boolean }[]; grantable: { scope: string; risk: string }[]; refused: { scope: string; reason: string }[];
  expiresAt: number; alreadyConnected: boolean; allowedPeer: boolean; ownEgressDeclared: boolean;
}

type R<T> = { success: boolean; data: T };
const enc = encodeURIComponent;
export const connectApi = {
  status: () => api.get<R<ConnectStatus>>('/admin/connect/status'),
  list: () => api.get<R<ConnectionSummary[]>>('/admin/connect/connections'),
  get: (id: string) => api.get<R<ConnectionDetail>>(`/admin/connect/connections/${enc(id)}`),
  add: (b: { name: string; url: string; allowPrivate?: boolean; caPem?: string }) => api.post<R<ConnectionDetail>>('/admin/connect/connections', b),
  pairCode: (id: string, b: { code: string; requestedScopes: string[] }) => api.post<R<ConnectionDetail>>(`/admin/connect/connections/${enc(id)}/pair-code`, b),
  quickConnect: (id: string, b: { requestedScopes: string[] }) => api.post<R<{ authorizeUrl: string }>>(`/admin/connect/connections/${enc(id)}/quick-connect`, b),
  callback: (query: string) => api.post<R<ConnectionDetail>>('/admin/connect/quick-connect/callback', { query }),
  review: (invitation: string) => api.post<R<InvitationReview>>('/admin/connect/quick-connect/review', { invitation }),
  decide: (b: { invitation: string; state: string; name: string; approve: boolean }) => api.post<R<{ redirect: string; connectionId?: string }>>('/admin/connect/quick-connect/decide', b),
  invite: (b: { name: string; peerEgress: string[] }) => api.post<R<{ code: string; expiresAt: string; discoveryUrl: string; installationId: string }>>('/admin/connect/invitations', b),
  action: (id: string, action: string, body: Record<string, unknown> = {}) => api.post<R<unknown>>(`/admin/connect/connections/${enc(id)}/${action}`, body),
  reviewIssue: (id: string, issueId: string) => api.post<R<ConnectionDetail>>(`/admin/connect/connections/${enc(id)}/sync-issues/${enc(issueId)}/review`, {}),
  // 0.273 (§276, K3)
  directory: (id: string) => api.get<R<DirectorySummary | null>>(`/admin/connect/connections/${enc(id)}/customers`),
  preview: (id: string) => api.post<R<DirectoryPreview>>(`/admin/connect/connections/${enc(id)}/customers/preview`, {}),
  apply: (id: string, b: { previewId: string; decisions: { remoteId: string; review: string; action: Decision; localId?: string }[] }) =>
    api.post<R<{ created: number; linked: number; renamed: number; skipped: number; offersWithdrawn: number }>>(`/admin/connect/connections/${enc(id)}/customers/apply`, b),
  resolve: (id: string, b: { remoteId: string; review: string; resolution: 'take_remote' | 'keep_local'; field?: 'name' }) => api.post<R<{ resolved: boolean }>>(`/admin/connect/connections/${enc(id)}/customers/resolve`, b),
  offers: (id: string, customerIds: string[]) => api.post<R<{ offered: number; added: number; removed: number }>>(`/admin/connect/connections/${enc(id)}/customers/offers`, { customerIds }),
  authority: (id: string, linkId: string, authority: 'peer' | 'local') => api.post<R<{ authority: string; changed: boolean }>>(`/admin/connect/connections/${enc(id)}/customers/authority`, { linkId, authority }),
  unlink: (id: string, linkId: string) => api.post<R<{ grantsRevoked: number }>>(`/admin/connect/connections/${enc(id)}/customers/unlink`, { linkId }),
  grant: (id: string, b: { linkId: string; inboundEvents: string[]; outboundEvents: string[] }) => api.post<R<unknown>>(`/admin/connect/connections/${enc(id)}/customers/grants`, b),
  revokeGrant: (id: string, linkId: string) => api.post<R<unknown>>(`/admin/connect/connections/${enc(id)}/customers/grants/revoke`, { linkId }),
  settings: (id: string, previewEveryHours: number) => api.post<R<unknown>>(`/admin/connect/connections/${enc(id)}/customers/settings`, { previewEveryHours }),
  permissions: (id: string, inboundScopes: string[]) => api.post<R<{ inboundScopes: string[] }>>(`/admin/connect/connections/${enc(id)}/permissions`, { inboundScopes }),
  // 0.274 (§277, K4)
  alerts: (id: string) => api.get<R<AlertsSummary | null>>(`/admin/connect/connections/${enc(id)}/alerts`),
  switchAlerts: (id: string, customerId: string, acknowledgeTicketRmmPairing = false) => api.post<R<{ route: 'connect'; legacyMappings: number }>>(`/admin/connect/connections/${enc(id)}/alerts/switch`, { customerId, ...(acknowledgeTicketRmmPairing ? { acknowledgeTicketRmmPairing: true } : {}) }),
  revertAlerts: (id: string, customerId: string) => api.post<R<{ route: 'legacy'; alertsStayingOnConnect: number }>>(`/admin/connect/connections/${enc(id)}/alerts/revert`, { customerId }),
  // 0.287 (§294, R11)
  engageKill: (reason?: string) => api.post<R<KillSwitchState>>('/admin/connect/kill-switch/engage', reason ? { reason } : {}),
  releaseKill: () => api.post<R<KillSwitchState>>('/admin/connect/kill-switch/release', {}),
  setAutoRotate: (id: string, autoRotate: boolean) => api.post<R<ConnectionDetail>>(`/admin/connect/connections/${enc(id)}/rotation`, { autoRotate }),
  assetLinks: (id: string) => api.get<R<AssetLinkRow[]>>(`/admin/connect/connections/${enc(id)}/asset-links`),
  decideAsset: (id: string, assetLinkId: string, action: 'confirm' | 'dismiss' | 'unlink') => api.post<R<{ id: string; status: string }>>(`/admin/connect/connections/${enc(id)}/asset-links/decide`, { assetLinkId, action }),
  linkedTickets: (q: { endpointId?: string; businessId?: string }) => api.get<R<{ enabled: boolean; tickets: LinkedTicket[] }>>('/monitoring/connect-tickets', { params: q }),
};

/** Words for the directory's row states, match confidence and conflict codes (the server sends codes). */
export const STATE_WORD: Record<RowState, string> = { new: 'Not linked', unchanged: 'Linked, same name', rename: 'Renamed at the source', conflict: 'Both names changed' };
export const CONFIDENCE_WORD: Record<PlanRow['confidence'], string> = { linked: 'Linked (certain)', name_only: 'Same name only (unconfirmed)', none: 'No match' };
export const CONFLICT_WORD: Record<string, string> = {
  divergent_edit: 'Renamed on both sides since the last synchronization.',
  same_name_local: 'A customer here has the same name. It may be the same company; nothing is merged by name.',
  ambiguous_name: 'Several customers here have this name.',
  local_authority: 'This server names this customer (approved reverse direction): the source\'s name is not applied.',
  candidate_linked_elsewhere: 'The customer here with this name is already linked to another customer of this connection.',
};
export const DECISION_WORD: Record<Decision, string> = { skip: 'Skip', create: 'Create new customer', link: 'Link existing customer', rename: 'Approve rename' };
export const RUN_WORD: Record<string, string> = {
  scheduled: 'Scheduled preview', apply: 'Import applied', resolve: 'Conflict resolved', offer: 'Offered customers changed', unlink: 'Unlinked',
  authority: 'Name authority changed', grant: 'Operational access approved', grant_revoked: 'Operational access revoked', permissions: 'Permissions changed', settings: 'Preview schedule changed',
};

/** The action names the server uses, and the route each posts to. */
export const ACTION_ROUTE: Record<string, string> = {
  check_status: 'check-status', verify_identity: 'verify-identity', approve: 'grant', reject: 'reject', test: 'test', activate: 'activate',
  pause: 'pause', resume: 'resume', rotate_keys: 'rotate-keys', disconnect: 'disconnect', revoke: 'revoke',
  sync_now: 'sync-now', retry_failed: 'retry-failed',
};
export const ACTION_LABEL: Record<string, string> = {
  check_status: 'Check approval', verify_identity: 'Verify identity', approve: 'Approve', reject: 'Reject', test: 'Test connection',
  activate: 'Test and activate', pause: 'Pause', resume: 'Resume', rotate_keys: 'Rotate keys', disconnect: 'Disconnect', revoke: 'Revoke',
  sync_now: 'Sync now', retry_failed: 'Retry failed',
};

export function statusTone(status: string): Tone {
  switch (status) {
    case 'Connected': return 'success';
    case 'Degraded': case 'Paused': return 'warning';
    case 'Offline': case 'Security Blocked': case 'Setup failed': return 'critical';
    case 'Pending Setup': case 'Awaiting Approval': case 'Testing': return 'pending';
    case 'Revoked': return 'neutral';
    default: return 'unknown';
  }
}

export const STEP_TONE: Record<TestStep['status'], Tone> = { pass: 'success', fail: 'critical', skipped: 'neutral', not_tested: 'unknown' };
export const STEP_WORD: Record<TestStep['status'], string> = { pass: 'Passed', fail: 'Failed', skipped: 'Skipped', not_tested: 'Not tested' };

/** Read a SAS digit by digit for a screen reader (QUICK_CONNECT_UI.md §6.2). */
export const sasLabel = (sas: string) => `Verification code ${sas.replace(/-/g, ' ').split('').join(' ')}`;

export const AUDIT_OP: Record<string, string> = {
  added: 'Added', add_refused: 'Add refused', pair_code_sent: 'Pairing code sent', pair_code_refused: 'Pairing code refused', peer_approved: 'Other side approved',
  quick_connect_started: 'Quick Connect started', quick_connect_exchanged: 'Quick Connect exchanged', quick_connect_authorised: 'Quick Connect authorised',
  quick_connect_declined: 'Quick Connect declined', quick_connect_exchange_received: 'Quick Connect exchange received', invitation_created: 'Invitation code created',
  pairing_request_received: 'Pairing request received', identity_verified: 'Identity verified', approved: 'Approved', failed: 'Failed', tested: 'Tested',
  activated: 'Activated', activation_refused: 'Activation refused (test failed)', paused: 'Paused', resumed: 'Resumed', rotated: 'Keys rotated',
  rotation_failed: 'Key rotation failed', revoked: 'Revoked', security_blocked: 'Security blocked', token_issued: 'Token issued', token_denied: 'Token refused',
  peer_keys_refreshed: 'Peer keys refreshed', event_accepted: 'Event received', event_refused: 'Event refused',
  sync_now: 'Sync requested', redrive: 'Failed deliveries retried', conflict_recorded: 'Conflict recorded for review', quarantined: 'Received change not applied (quarantined)',
  issue_reviewed: 'Review item marked reviewed',
  customer_created: 'Customer created from the directory', customer_linked: 'Customer linked', customer_renamed: 'Rename approved', conflict_resolved: 'Conflict resolved',
  unlinked: 'Customer unlinked', offer_changed: 'Offered customers changed', authority_changed: 'Name authority changed', grant_approved: 'Operational access approved',
  grant_revoked: 'Operational access revoked', permissions_changed: 'Permissions changed', directory_served: 'Directory read by the other side', import_applied: 'Import applied',
  preview_settings_changed: 'Preview schedule changed',
  rotation_due: 'Key rotation due (reminder)', auto_rotation_on: 'Scheduled key rotation switched on', auto_rotation_off: 'Scheduled key rotation switched off',
  health_changed: 'Health changed (scheduled health check)',
};
/** 0.314 (§322): the scheduled health check's result, in words and a tone. */
export const HEALTH_CHECK_WORD: Record<HealthCheckResult, string> = { passed: 'Reachable', degraded: 'Answered wrongly', offline: 'Not reached', blocked: 'Security failure: blocked' };
export const HEALTH_CHECK_TONE: Record<HealthCheckResult, Tone> = { passed: 'success', degraded: 'warning', offline: 'critical', blocked: 'critical' };
export const ROTATION_WORD: Record<RotationState, string> = { ok: 'Not due', due_soon: 'Due within 14 days', overdue: 'Overdue', unscheduled: 'Not scheduled' };
export const ROTATION_TONE: Record<RotationState, Tone> = { ok: 'success', due_soon: 'warning', overdue: 'critical', unscheduled: 'unknown' };
export const ASSET_STATUS_WORD: Record<AssetLinkRow['status'], string> = { suggested: 'Suggested', confirmed: 'Linked', dismissed: 'Dismissed', unlinked: 'Unlinked' };
export const ASSET_STATUS_TONE: Record<AssetLinkRow['status'], Tone> = { suggested: 'pending', confirmed: 'success', dismissed: 'neutral', unlinked: 'neutral' };
export const ASSET_BASIS_WORD: Record<string, string> = {
  serial: 'serial number', endpoint_ref: 'this device\'s id, named by the other side', management_id: 'management id', hostname: 'host name', ip: 'address', mac: 'MAC address',
};

/** Words for a sync review item and a delivery error (the server sends codes, never payloads). */
export const ISSUE_WORD: Record<string, string> = { conflict: 'Conflict', quarantined: 'Not applied' };
export const ISSUE_CODE_WORD: Record<string, string> = {
  event_id_reused: 'The other side reused an event id for different content.', apply_failed: 'Applying the change failed; nothing was changed.',
};
export const CIRCUIT_WORD: Record<string, string> = { closed: 'Delivering', open: 'Waiting to retry (the other side was not reached)', half_open: 'Trying again' };
