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
};

/** Words for a sync review item and a delivery error (the server sends codes, never payloads). */
export const ISSUE_WORD: Record<string, string> = { conflict: 'Conflict', quarantined: 'Not applied' };
export const ISSUE_CODE_WORD: Record<string, string> = {
  event_id_reused: 'The other side reused an event id for different content.', apply_failed: 'Applying the change failed; nothing was changed.',
};
export const CIRCUIT_WORD: Record<string, string> = { closed: 'Delivering', open: 'Waiting to retry (the other side was not reached)', half_open: 'Trying again' };
