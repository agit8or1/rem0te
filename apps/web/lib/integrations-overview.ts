/**
 * Settings → Integrations (0.113): the words for what the server reports.
 *
 * Pure: no import, no fetch, no clock. Every state comes from the server
 * (`GET /admin/integration/overview` and a peer's capabilities read); this
 * file only names them. The page is read-only: peers live in the root-owned
 * peers file on the server and are never added or changed from the console,
 * so a stolen admin session cannot add a peer or swap its key.
 *
 * Standalone (docs/ux/STANDALONE_REQUIREMENTS.md S-1, S-3): with no peer the
 * page says so in one quiet line that names where it is set up, and offers
 * nothing else about it. No upsell.
 */

export interface PeerView {
  id: string; audience: string; inferenceHost: string; eventsHost: string; capabilitiesHost: string | null;
  modelProfiles: string[]; mtlsPinned: boolean; requestKeyIds: string[]; delegationKeyIds: string[];
}
export interface OrgMappingView { id: string; peerId: string; externalOrgId: string; customerId: string; createdAt: string; businessName: string | null; knownPeer: boolean }
export interface TechMappingView { id: string; peerId: string; externalOrgId: string; externalTechnicianId: string; userId: string; createdAt: string; userName: string | null; knownPeer: boolean }
export interface IntegrationOverview {
  file: { named: boolean; readable: boolean };
  peers: PeerView[];
  organizations: OrgMappingView[];
  technicians: TechMappingView[];
  more: boolean;
}
export type PeerCapsView =
  | { ok: true; contract: string; tasks: { task: string; profiles: string[] }[]; features: string[]; checkedAt?: string }
  | { ok: false; code: string; checkedAt?: string };

export type PeerFileState = 'none' | 'unreadable' | 'empty' | 'configured';

/** The same rule as `GET /integrations/status`: named and loaded with a peer is configured. */
export function peerFileState(o: Pick<IntegrationOverview, 'file' | 'peers'>): PeerFileState {
  if (!o.file.named) return 'none';
  if (!o.file.readable) return 'unreadable';
  return o.peers.length > 0 ? 'configured' : 'empty';
}

/** Why a peer's capabilities could not be read, in words (codes from timeline.client.ts and the route). */
export const CAPS_REASON: Record<string, string> = {
  NO_CAPABILITIES_URL: 'The peers file names no capabilitiesUrl for this peer, so Rem0te cannot ask what it offers. Features that need it stay off.',
  CONTAINED: 'A global Integrations pause is in effect, so the peer is not contacted. Containment lifts it.',
  CAPABILITIES_UNREACHABLE: 'The peer could not be reached: the connection failed, or no answer came within five seconds. Rem0te asks again after a minute.',
  CAPABILITIES_UNAVAILABLE: 'The peer answered with an error. Rem0te asks again after a minute.',
  RESPONSE_SIGNATURE_INVALID: 'The answer was not signed with the peer\'s key for this request, so it was not believed. Check the request keys in the peers file against the peer.',
  RESPONSE_INVALID: 'The answer is not a capabilities document this contract understands.',
  RESPONSE_MISMATCH: 'The answer names a different peer id than the peers file.',
  CAPABILITIES_FAILED: 'The capabilities could not be read.',
};
export function capsReason(code: string): string {
  return CAPS_REASON[code] ?? `The capabilities could not be read (${code}).`;
}

/** What each inference task or feature a peer may offer turns on in Rem0te, and where. Unknown names are listed as they are. */
export const OFFERED_MEANING: Record<string, { what: string; where: string | null }> = {
  device_timeline_v1: { what: 'The AI summary of a device\'s notes and sessions', where: 'a device\'s History tab' },
  ticket_create_request_v1: { what: 'Tickets created from Rem0te', where: 'Administration → PSA / ticketing' },
};
export function offeredLine(name: string): string {
  const m = OFFERED_MEANING[name];
  return m ? `${m.what}${m.where ? ` (${m.where})` : ''}` : 'Not used by this version of Rem0te';
}

/** Where every other integration is set up. Each page decides its own status; this list only links. */
export const OTHER_INTEGRATIONS: { href: string; label: string; what: string }[] = [
  { href: '/settings/api-keys', label: 'API keys', what: 'Another system reads devices from this server with a key made per customer (scope computers:read).' },
  { href: '/settings/psa', label: 'PSA / ticketing', what: 'Tickets from alerts and event-log entries: email, a webhook, or a paired peer.' },
  { href: '/security/compliance/webhooks', label: 'Security webhooks', what: 'Signed security events (a control failing, an exception, policy drift) sent to your PSA or another receiver.' },
  { href: '/settings/ai', label: 'AI', what: 'Your own AI provider for Ask AI on alerts and events.' },
  { href: '/settings/email', label: 'Email', what: 'The SMTP relay for notifications and scheduled reports.' },
  { href: '/admin/sso', label: 'Single sign-on', what: 'An OIDC identity provider (Keycloak) for sign-in.' },
  { href: '/settings/warranty', label: 'Warranty', what: 'Dell, Lenovo, HP and Apple warranty lookups.' },
  { href: '/settings/backups', label: 'Backup connections', what: 'Backup status pushed from St0r.' },
  { href: '/settings/mobile-devices', label: 'Mobile device setup', what: 'Apple push certificate and Android Enterprise.' },
];

/** The other integrations this person's menu shows (`visible` is the menu's own hrefs), in this order. */
export function otherIntegrations(visible: ReadonlySet<string>) {
  return OTHER_INTEGRATIONS.filter((i) => visible.has(i.href));
}

/** Short and stable: "2 keys: a1, b2" / "none". */
export function keyList(ids: string[]): string {
  return ids.length === 0 ? 'none' : `${ids.length} ${ids.length === 1 ? 'key' : 'keys'}: ${ids.join(', ')}`;
}

/**
 * 0.173: the shared health vocabulary for a connection (ClientSt0r's
 * CROSS_APP_UX_CONTRACT.md §7.2, proposal CX-4, at the adopted commit in
 * docs/ux/CLIENTST0R_HANDOFF.md). One badge per connection, the same six words
 * in both products: Connected, Degraded, Offline, Action needed, Security
 * Blocked, Revoked. An answer older than HEALTH_STALE_MS, or one with no time,
 * is "Status unknown", never Connected (contract §8 rule 2). Unreachable is
 * Offline, never "Disconnected" (CX-5). Rem0te's own pause is Degraded, as
 * ClientSt0r shows a Rem0te pause. The reason under the badge keeps the
 * detailed words (CAPS_REASON), as the contract keeps them for administrators.
 */
export const HEALTH_LABELS = ['Connected', 'Degraded', 'Offline', 'Action needed', 'Security Blocked', 'Revoked', 'Status unknown'] as const;
export type HealthLabel = (typeof HEALTH_LABELS)[number];
export type HealthTone = 'success' | 'warning' | 'critical' | 'info' | 'neutral' | 'unknown';

/** What each capabilities code means as a connection's health. A code not listed is "Status unknown". */
export const HEALTH_OF_CODE: Record<string, { label: HealthLabel; tone: HealthTone }> = {
  CONTAINED: { label: 'Degraded', tone: 'warning' },
  CAPABILITIES_UNAVAILABLE: { label: 'Degraded', tone: 'warning' },
  CAPABILITIES_UNREACHABLE: { label: 'Offline', tone: 'critical' },
  RESPONSE_SIGNATURE_INVALID: { label: 'Security Blocked', tone: 'critical' },
  RESPONSE_MISMATCH: { label: 'Security Blocked', tone: 'critical' },
  NO_CAPABILITIES_URL: { label: 'Action needed', tone: 'info' },
  RESPONSE_INVALID: { label: 'Action needed', tone: 'info' },
};

/** An answer older than this reads as "Status unknown" (ten minutes: ten times the server's one-minute cache). */
export const HEALTH_STALE_MS = 10 * 60_000;

export function connectionHealth(caps: PeerCapsView, now: number): { label: HealthLabel; tone: HealthTone; asOf: string | null } {
  const at = caps.checkedAt ? Date.parse(caps.checkedAt) : NaN;
  const asOf = Number.isFinite(at) ? caps.checkedAt ?? null : null;
  if (!Number.isFinite(at) || now - at > HEALTH_STALE_MS) return { label: 'Status unknown', tone: 'unknown', asOf };
  if (caps.ok) return { label: 'Connected', tone: 'success', asOf };
  const h = HEALTH_OF_CODE[caps.code];
  return h ? { ...h, asOf } : { label: 'Status unknown', tone: 'unknown', asOf };
}
