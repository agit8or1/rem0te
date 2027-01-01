import type { AgentVersionView } from '@/lib/agent-version';
import axios from 'axios';
import type { PolicyWindowInput } from './patching';
import type { IntegrationOverview, PeerCapsView } from './integrations-overview';

// Always use a relative path so browser requests go to the same origin,
// avoiding CORS issues regardless of the port the user accesses the UI on.
// The Next.js rewrite (next.config.js) proxies /api/* to the backend.
const BASE_URL = '/api/v1';

export const api = axios.create({
  baseURL: BASE_URL,
  withCredentials: true,
  headers: { 'Content-Type': 'application/json' },
});

// Redirect to login on 401
api.interceptors.response.use(
  (res) => res,
  (error) => {
    // Not on the sign-in pages themselves: a wrong password there is a 401,
    // and redirecting would wipe the message and set returnTo=/login.
    if (typeof window !== 'undefined' && error?.response?.status === 401
      && !['/login', '/mfa'].includes(window.location.pathname)) {
      const returnTo = encodeURIComponent(window.location.pathname + window.location.search);
      // Still a full page load (0.198.2), now to an absolute URL: this runs outside React, with no router.
      window.location.href = new URL(`/login?returnTo=${returnTo}`, window.location.origin).toString();
    }
    return Promise.reject(error);
  },
);

// ─── Auth ────────────────────────────────────────────────────────────────────
export const authApi = {
  /** 0.323 (§342): a username, or an existing account's email. */
  login: (username: string, password: string) =>
    api.post('/auth/login', { username, password }),
  logout: () => api.post('/auth/logout'),
  me: () => api.get('/auth/me'),
  verifyMfa: (code: string) => api.post('/auth/mfa/verify', { code }),
  profile: () => api.get('/auth/profile'),
  updateProfile: (data: {
    firstName?: string; lastName?: string; email?: string; username?: string;
    phone?: string; jobTitle?: string;
    address?: string; city?: string; state?: string; country?: string; postalCode?: string;
    timeZone?: string; currentPassword?: string;
  }) => api.patch('/auth/profile', data),
  changePassword: (currentPassword: string, newPassword: string) =>
    api.post('/auth/change-password', { currentPassword, newPassword }),
  // 0.178 (§168): the rule a new password must meet. Enrolment at sign-in
  // goes through /mfa's own plain instance, so a 401 keeps its message.
  passwordPolicy: () => api.get('/auth/password-policy'),
};

// ─── MFA ─────────────────────────────────────────────────────────────────────
export const mfaApi = {
  status: () => api.get('/mfa/status'),
  beginEnroll: () => api.post('/mfa/totp/setup'),
  confirmEnroll: (code: string) => api.post('/mfa/totp/confirm', { code }),
  verifyRecovery: (code: string) => api.post('/mfa/recovery/verify', { code }),
  disable: (code: string) => api.delete('/mfa/totp', { data: { code } }),
};

// ─── Dashboard ───────────────────────────────────────────────────────────────
export const dashboardApi = {
  // Approximate client locations for the dashboard map. Returns null data
  // when the caller lacks computers:view.
  map: (businessId?: string) =>
    api.get('/dashboard/map', { params: businessId ? { businessId } : {} }),
  stats: () => api.get('/dashboard'),
  platformStats: () => api.get('/dashboard/platform'),
};

// ─── Approved actions (v0.26) ───────────────────────────────────────────────
// Request, read, cancel, reconcile. There is no approve call: approval happens
// on the approval signer's own origin, with a passkey on its roster — or, in
// direct mode (0.40, the signer operator's setting), not at all.
export const actionsApi = {
  catalog: (endpointId?: string, businessId?: string) => api.get('/actions/catalog', { params: endpointId ? { endpointId } : businessId ? { businessId } : {} }),
  list: (endpointId: string) => api.get(`/endpoints/${endpointId}/actions`),
  request: (endpointId: string, body: { actionId: string; version: number; params: Record<string, unknown>; reason: string; windowHours?: number; restartAt?: { local: string; timeZone: string }; retry?: boolean }) =>
    api.post(`/endpoints/${endpointId}/actions`, body),
  get: (id: string) => api.get(`/actions/${id}`),
  cancel: (id: string) => api.post(`/actions/${id}/cancel`),
  reconcile: (id: string, body: { found: 'running' | 'stopped' | 'installed' | 'not_installed' | 'restart_scheduled' | 'no_restart_scheduled' | 'other'; note: string; endpointId?: string }) =>
    api.post(`/actions/${id}/reconcile`, body),
};

// ─── Staged patching (v0.27) ─────────────────────────────────────────────────
// Requests and views only. Each ring is a signed plan approved on the approval
// signer like any other action; nothing here can approve one.
export interface UpdateIdentity { updateId: string; revision: number }
export const patchingApi = {
  endpoint: (endpointId: string) => api.get(`/endpoints/${endpointId}/patches`),
  candidates: (businessId: string) => api.get('/patching/candidates', { params: { businessId } }),
  /** 0.118: which visible computers are still offered a KB or CVE (§112). businessId narrows; empty is every customer the caller sees. */
  references: (q: string, businessId?: string) => api.get('/patching/references', { params: { q, ...(businessId ? { businessId } : {}) } }),
  list: (businessId: string) => api.get('/patching/deployments', { params: { businessId } }),
  get: (id: string) => api.get(`/patching/deployments/${id}`),
  create: (body: { businessId: string; name: string; updates: UpdateIdentity[]; rings: string[][]; soakHours: number; failureThreshold: number; windowHours: number; reboot?: 'never' | 'if_required_in_window'; staging?: PatchStaging }) =>
    api.post('/patching/deployments', body),
  requestRing: (id: string, ring: number, body: { reason: string; startsInMinutes?: number; exclude?: { endpointId: string; why: string }[]; schedule?: ScheduleInput }) =>
    api.post(`/patching/deployments/${id}/rings/${ring}/request`, body),
  pause: (id: string, reason: string) => api.post(`/patching/deployments/${id}/pause`, { reason }),
  resume: (id: string, reason: string) => api.post(`/patching/deployments/${id}/resume`, { reason }),
  cancel: (id: string, reason: string) => api.post(`/patching/deployments/${id}/cancel`, { reason }),
  // 0.32. "Install updates" builds a one-computer deployment; its canary
  // still needs two approvals on the approval signer.
  // 0.52: `schedule` installs at a wall-clock time in a named zone instead of now.
  install: (endpointId: string, body: { updates: UpdateIdentity[]; reboot: 'never' | 'if_required_in_window'; reason: string; windowHours: number; schedule?: ScheduleInput }) =>
    api.post(`/endpoints/${endpointId}/patches/install`, body),
  preflight: () => api.get('/patching/preflight'),
  policies: (businessId: string) => api.get('/patching/policies', { params: { businessId } }),
  policy: (id: string) => api.get(`/patching/policies/${id}`),
  // Creating and revoking need a fresh sign-in (the interceptor prompts).
  createPolicy: (body: PatchPolicyInput) => api.post('/patching/policies', body),
  revokePolicy: (id: string, reason: string) => api.post(`/patching/policies/${id}/revoke`, { reason }),
  // 0.253 (§254): notices to the person at the device and deferral limits (a fresh sign-in; the interceptor prompts), and one device's notices.
  setUserNotice: (id: string, userNotice: UserNoticeSettings | null) => api.put(`/patching/policies/${id}/user-notice`, { userNotice }),
  endpointNotices: (endpointId: string) => api.get(`/endpoints/${encodeURIComponent(endpointId)}/patch-notices`),
  // 0.50: company-wide and assignable policies, and each computer's Patch
  // policy setting. Each revision is still a signed closed list; the portal
  // proposes revisions itself. Writes need a fresh sign-in (the interceptor prompts).
  endpointPolicy: (endpointId: string) => api.get(`/endpoints/${endpointId}/patch-policy`),
  setEndpointPolicy: (endpointId: string, body: PatchPolicySettingInput) => api.put(`/endpoints/${endpointId}/patch-policy`, body),
  series: (businessId: string) => api.get('/patching/series', { params: { businessId } }),
  createSeries: (body: PatchSeriesInput) => api.post('/patching/series', body),
  retireSeries: (id: string, reason: string) => api.post(`/patching/series/${id}/retire`, { reason }),
  // 0.53: a window's description and next openings, computed by the functions the approval signer runs.
  windowPreview: (window: PolicyWindowInput) => api.post('/patching/window-preview', { window }),
  // 0.245 (§242) routes, drawn from 0.247 (§246): feature upgrade policies and
  // each device's eligibility. Creating needs a fresh sign-in (the interceptor
  // prompts); detail and revoke are the ordinary policy routes above. Nothing
  // under one installs anything (the server says so in `unvalidated`).
  featureUpgrades: (businessId: string) => api.get('/patching/feature-upgrades', { params: { businessId } }),
  featureEligibility: (businessId: string, release: string) => api.get('/patching/feature-upgrades/eligibility', { params: { businessId, release } }),
  createFeatureUpgrade: (body: FeatureUpgradeInput) => api.post('/patching/feature-upgrades', body),
};

/** POST /patching/feature-upgrades (CreateFeatureUpgradeDto, strict): no allow, no restart window, no neverExpires. */
export interface FeatureUpgradeInput {
  businessId: string; name: string; release: string; computers: string[];
  window: PolicyWindowInput; expiresInDays: number; reason: string;
}

export type PatchPolicySettingInput = { mode: 'inherit' } | { mode: 'exclude' } | { mode: 'policy'; seriesId: string };
export interface PatchSeriesInput {
  businessId: string; scope: 'business' | 'assigned' | 'group' | 'tag' | 'site'; name: string;
  /** 0.304: the group's or site's id, or the tag; exactly for the group, tag and site scopes. */
  targetId?: string;
  allow: { classifications: string[]; severities?: string[]; excludeKbs?: string[] };
  soakHours: number; failureThreshold: number;
  window: PolicyWindowInput;
  /** 0.188 (§178): each revision expires after 90 days and is renewed by revision, unless the series never expires (the exception). */
  neverExpires?: true;
  reboot: 'never' | 'if_required_in_window'; reason: string; canaryEndpointId?: string;
  /** 0.62: 'none' (all at once) or 'canary' (Test on one computer first). The API reads absent as canary. */
  staging?: PatchStaging;
}
/** 0.62: how a patch policy or deployment rolls out. */
export type PatchStaging = 'none' | 'canary';

// 0.34 software deployment (docs/software-deployment.md). The catalog is
// allowlisted winget packages pinned to one version and installer SHA-256.
// Changing it needs a fresh sign-in (the interceptor prompts). There is no
// approve route: each ring's plan is approved on the approval signer.
export type SoftwareDetection =
  | { kind: 'display_name'; name: string; match: 'exact' | 'prefix'; compare: 'gte' | 'eq'; version: string }
  | { kind: 'uninstall_key'; key: string; compare: 'gte' | 'eq'; version: string }
  | { kind: 'file_version'; base: 'ProgramFiles' | 'ProgramFilesX86'; file: string; compare: 'gte' | 'eq'; version: string };
export type SoftwareHash =
  | { source: 'winget_pkgs'; architecture: 'x64' | 'x86' | 'arm64' | 'neutral'; installerSha256?: string }
  | { source: 'admin_pasted'; installerSha256: string };
export interface SoftwareEntryInput { name: string; publisher?: string; version: string; hash: SoftwareHash; detection: SoftwareDetection; notes?: string }
export const softwareApi = {
  list: (businessId?: string | null, archived?: boolean) =>
    api.get('/software/catalog', { params: { ...(businessId ? { businessId } : {}), ...(archived ? { archived: '1' } : {}) } }),
  get: (id: string) => api.get(`/software/catalog/${id}`),
  create: (body: SoftwareEntryInput & { scope: 'global' | 'business'; businessId?: string; packageId: string }) => api.post('/software/catalog', body),
  update: (id: string, body: SoftwareEntryInput & { expectedRevision: number }) => api.post(`/software/catalog/${id}`, body),
  archive: (id: string, body: { reason: string; expectedRevision: number }) => api.post(`/software/catalog/${id}/archive`, body),
  manifestPreview: (body: { packageId: string; version: string }) => api.post('/software/manifest-preview', body),
  deployments: (businessId?: string | null) => api.get('/software/deployments', bq(businessId)),
  deployment: (id: string) => api.get(`/software/deployments/${id}`),
  createDeployment: (body: { entryId: string; operation: 'install' | 'uninstall'; name?: string; rings: string[][]; soakHours: number; failureThreshold: number; windowHours: number }) =>
    api.post('/software/deployments', body),
  requestRing: (id: string, ring: number, body: { reason: string; startsInMinutes?: number; schedule?: { local: string; timeZone: string }; exclude?: { endpointId: string; why: string }[] }) =>
    api.post(`/software/deployments/${id}/rings/${ring}/request`, body),
  pause: (id: string, reason: string) => api.post(`/software/deployments/${id}/pause`, { reason }),
  resume: (id: string, reason: string) => api.post(`/software/deployments/${id}/resume`, { reason }),
  cancel: (id: string, reason: string) => api.post(`/software/deployments/${id}/cancel`, { reason }),
  endpoint: (endpointId: string) => api.get(`/endpoints/${endpointId}/software/catalog`),
  // One computer: a one-ring deployment; the returned job carries the approval link.
  single: (endpointId: string, entryId: string, operation: 'install' | 'uninstall', body: { reason: string; windowHours: number; startsInMinutes?: number; schedule?: { local: string; timeZone: string } }) =>
    api.post(`/endpoints/${endpointId}/software/${entryId}/${operation}`, body),
  // 0.41: the searchable winget catalog, one-click install, removing an installed program.
  wingetSearch: (q: string) => api.get('/software/winget/packages', { params: { q } }),
  wingetRefresh: () => api.post('/software/winget/refresh', {}),
  wingetAdd: (body: { scope: 'global' | 'business'; businessId?: string; packageId: string; version?: string; architecture?: 'x64' | 'x86' | 'arm64' }) => api.post('/software/winget/catalog', body),
  // 0.43: one page of the whole index, marked with the catalogs holding each package; and adding up to 25 at once.
  wingetBrowse: (params: { q?: string; page: number; pageSize?: number; sort?: 'relevance' | 'name' | '-name'; publisher?: string; letter?: string; businessId?: string }) =>
    api.get('/software/winget/packages', { params: Object.fromEntries(Object.entries(params).filter(([, v]) => v !== undefined && v !== '')) }),
  wingetAddMany: (body: { scope: 'global' | 'business'; businessId?: string; packages: { packageId: string; version?: string }[]; architecture?: 'x64' | 'x86' | 'arm64' }) =>
    api.post('/software/winget/catalog/bulk', body),
  quickInstall: (endpointId: string, body: { packageId: string; version?: string; reason?: string; windowHours?: number }) =>
    api.post(`/endpoints/${endpointId}/software/winget-install`, body),
  // 0.255 (§257): the curated application catalog, and installing one of its entries on one device (a catalog id, never a package id).
  curated: () => api.get('/software/curated'),
  curatedInstall: (endpointId: string, body: { curatedId: string; version?: string; reason?: string; windowHours?: number }) =>
    api.post(`/endpoints/${endpointId}/software/curated-install`, body),
  removeProgram: (endpointId: string, body: { key: string; view: '64' | '32'; displayName: string; reason?: string; windowHours?: number }) =>
    api.post(`/endpoints/${endpointId}/software/remove-program`, body),
  // The report (report-kit's useReport/ExportButton call the same two routes).
  compliance: (params: Record<string, string>) => api.get('/reports/software-compliance', { params }),
  complianceCsv: (params: Record<string, string>) => api.get('/reports/software-compliance/export.csv', { params, responseType: 'blob' }),
};

// ── Third-party application patching (0.264, §267) ──────────────────────────
export type TpState = 'update_available' | 'current' | 'unknown' | 'not_installed';
export type TpRuleMode = 'off' | 'manual' | 'auto' | 'excluded';
export type TpVerification = 'awaiting_approval' | 'in_progress' | 'verified' | 'awaiting_inventory' | 'not_verified' | 'failed' | 'not_run' | 'unknown';
export interface TpRun { jobId: string; version: string; status: string; jobStatus: string; verification: TpVerification; words: string; approvalUrl: string | null; requestedAt: string; resultAt: string | null }
export interface TpCve { possible: number; cves: string[]; label: 'possible' }
export type TpAppRule = { mode: 'manual' } | { mode: 'excluded' } | { mode: 'auto'; afterDays: number };
export interface TpSettings { enabled: boolean; defaultMode: 'manual' | 'excluded'; apps: Record<string, TpAppRule>; ringDays: number; window: PolicyWindowInput | null }
export interface TpSettingView { enabled: boolean; settings: TpSettings | null; revision: number; updatedAt: string | null; updatedById: string | null; invalid: boolean; windowWords: string | null }
export interface TpCounts { update_available: number; current: number; unknown: number }
export interface TpDeviceApp {
  curatedId: string; name: string; publisher: string; wingetId: string; validation: string;
  state: TpState; stateWords: string; unknown: string | null; unknownWords: string | null; installed: string | null; latest: string | null; firstSeenAt: string | null;
  rule: TpRuleMode; ruleWords: string; afterDays: number | null; dueAt: string | null;
  deferral: { id: string; until: string; reason: string; wholeCustomer: boolean } | null;
  update: { possible: boolean; code: string | null; reason: string | null }; runs: TpRun[]; cve: TpCve | null;
}
export type TpDeviceView = { supported: false; reason: string } | {
  supported: true; businessId: string; inventoryAt: string | null; ring: number; setting: TpSettingView; counts: TpCounts; notInstalled: number; apps: TpDeviceApp[]; mayDefer: boolean;
  cveFeed: { state: string } | null;
};
export interface TpCustomerDevice { endpointId: string; name: string; online: boolean; state: TpState; unknown: string | null; unknownWords: string | null; installed: string | null; deferred: boolean; last: TpRun | null; eligible: boolean; problem: string | null }
export interface TpCustomerApp {
  curatedId: string; name: string; publisher: string; wingetId: string; validation: string; latest: string | null; firstSeenAt: string | null;
  rule: TpRuleMode; ruleWords: string; afterDays: number | null; counts: TpCounts; devices: TpCustomerDevice[];
  deferral: { id: string; until: string; reason: string } | null; cve: TpCve | null;
}
/** 0.317 (§328): one revision of a customer's third-party update policy, as the portal mirrors it from the signer. */
export interface TpSignedPolicyRow {
  id: string; revision: number; status: 'AWAITING_APPROVAL' | 'ACTIVE' | 'REJECTED' | 'REVOKED' | 'EXPIRED'; direct: boolean; approvalUrl: string | null; message: string | null; checkedAt: string | null;
  createdAt: string; revokedAt: string | null; revokeReason: string | null;
  apps: { id: string; afterDays: number }[]; rings: string[][]; ringDays: number | null; window: string | null; expiresAt: string | null;
}
export interface TpSignedPolicyView {
  business: { id: string; name: string }; signer: boolean;
  current: TpSignedPolicyRow | null; history: TpSignedPolicyRow[];
  mayPropose: boolean; refusal: string | null;
  draft: { apps: { id: string; afterDays: number }[]; rings: string[][]; ringDays: number; window: string } | null;
  draftProblem: { code: string; message: string } | null;
  feed: { pinnedRoot: boolean; usable: boolean; sequence: number | null; expiresAt: string | null; apps: { id: string; version: string; firstSeenAt: string | null }[]; lastRefusal: { at: string; code: string; message: string } | null } | null;
}
export interface TpCuratedFeedStatus {
  published: { sha256: string; sequence: number | null; expiresAt: string | null } | null;
  signer: { pinnedRoot?: boolean; versions?: { root: number; timestamp: number; snapshot: number; targets: number } | null; feed?: { sequence: number; expiresAt: string; usable: boolean; verifiedAt: string; timestampExpires: string; apps: { id: string; version: string; firstSeenAt: string | null; architectures: string[] }[] } | null; lastRefusal?: { at: string; code: string; message: string } | null } | null;
  relay: { ok: boolean; code?: string; message?: string };
}

export interface TpCustomerView {
  business: { id: string; name: string }; approval: 'direct' | 'signed' | null;
  setting: TpSettingView; mayEdit: boolean; editRefusal: string | null; mayDefer: boolean;
  index: { refreshedAt: string | null; lastError: string | null }; devices: number; notWindows: number; totals: TpCounts; apps: TpCustomerApp[];
  auto: { sweep: 'on' | 'off'; blockedBy: string | null; windowOpen: boolean; nextWindow: { start: string; end: string } | null } | null;
  deferrals: { id: string; curatedId: string; endpointId: string | null; device: string | null; until: string; reason: string; createdAt: string }[];
  autoRequests: { at: string; curatedId: string; version: string; endpointId: string; device: string | null; attempt: number; jobId: string | null; code: string; message: string }[];
  cveFeed: { state: string } | null;
}
export const thirdPartyApi = {
  customer: (businessId: string) => api.get('/software/third-party', { params: { businessId } }),
  // 0.317 (§328): the customer's policy approved once on the approval signer, and (Platform Admin) the curated version feed.
  signedPolicy: (businessId: string) => api.get('/software/third-party/signed-policy', { params: { businessId } }),
  proposeSignedPolicy: (body: { businessId: string; revision: number; expiresInDays: number; reason: string }) => api.post('/software/third-party/signed-policy', body),
  revokeSignedPolicy: (body: { businessId: string; reason: string }) => api.post('/software/third-party/signed-policy/revoke', body),
  curatedFeed: () => api.get('/software/third-party/curated-feed'),
  curatedFeedProposal: () => api.get('/software/third-party/curated-feed/proposal'),
  device: (endpointId: string) => api.get(`/endpoints/${endpointId}/software/third-party`),
  /** May answer STEP_UP_REQUIRED (software.catalog). */
  saveSettings: (body: { businessId: string; settings: TpSettings; revision: number; reason: string }) => api.post('/software/third-party/settings', body),
  defer: (body: { businessId: string; curatedId: string; endpointId?: string; days: number; reason: string }) => api.post('/software/third-party/deferrals', body),
  endDeferral: (id: string) => api.post(`/software/third-party/deferrals/${id}/end`, {}),
  /** One device, to exactly the version shown. May answer STEP_UP_REQUIRED (actions.direct, software.catalog). */
  update: (endpointId: string, curatedId: string, body: { version: string; reason?: string; windowHours?: number; when?: 'now' | 'next_window' }) =>
    api.post(`/endpoints/${endpointId}/software/third-party/${curatedId}/update`, body),
  bulk: (curatedId: string, body: { businessId: string; endpointIds: string[]; version: string; reason?: string; windowHours?: number; when?: 'now' | 'next_window' }) =>
    api.post(`/software/third-party/${curatedId}/update`, body),
};

export interface PatchPolicyInput {
  businessId: string; name: string; rings: string[][];
  allow: { classifications: string[]; severities?: string[]; excludeKbs?: string[] };
  soakHours: number; failureThreshold: number;
  window: PolicyWindowInput;
  /** 0.188 (§178): 90 days unless said otherwise; never expires only as the exception (step-up, audited, reviewed). */
  expiresInDays?: number; neverExpires?: true;
  reboot: 'never' | 'if_required_in_window'; reason: string;
  /** 0.62: 'none' (all at once) or 'canary' (Test on one computer first). The API reads absent as canary. */
  staging?: PatchStaging;
  /** 0.253 (§254): notices to the person at the device and deferral limits; absent or null is off. */
  userNotice?: UserNoticeSettings | null;
}

/** 0.253 (§254): the API's UserNoticeSettings (apps/api/src/patching/user-deferral.ts). */
export interface UserNoticeSettings {
  install: boolean; restart: boolean; maxDeferrals: number; deferralMinutes: number; deadlineHours: number;
  whenNotNotified: 'proceed' | 'hold_until_deadline';
}

// ─── Endpoints ───────────────────────────────────────────────────────────────
export const endpointsApi = {
  // 0.286 (§293): local feeds of one device — protection and backup summary (P33's read model), network facts, class suggestion.
  protectionSummary: (id: string) => api.get(`/endpoints/${id}/protection-summary`),
  networkFacts: (id: string) => api.get(`/endpoints/${id}/network-facts`),
  deviceClassSuggestion: (id: string) => api.get(`/endpoints/${id}/device-class-suggestion`),
  /**
   * One-click connect, as a downloadable script.
   *
   * Not an axios call: the browser must navigate to it so the download lands
   * with its Content-Disposition filename. Same authorization and audit entry
   * as POST :id/connect.
   */
  connectScriptUrl: (id: string) => `${BASE_URL}/endpoints/${id}/connect.cmd`,
  connected: () => api.get('/endpoints/connected'),
  // Employee-facing: only computers this user is authorized to connect to.
  mine: () => api.get('/endpoints/mine'),
  // Employee-facing Connect — checks ComputerAccess, returns
  // { rustdeskId, hasPassword, grantToken, launchUri, mode, accessPath,
  // maxSessionMinutes }. Never the password itself (0.30.1): it travels in the
  // Connect script or the launcher grant, and a launch that carries it needs a
  // step-up (403 STEP_UP_REQUIRED, which the interceptor below answers).
  // hasPassword is false for a preset-backed launch, and a refusal is a 403 with
  // { code, message } — e.g. TEMPORARY_GRANT_REQUIRED, PROTECTED_DEVICE_CLASS,
  // ENDPOINT_CANNOT_ENFORCE_VIEW_ONLY, IDENTITY_PAUSED — whose message is meant
  // to be shown as it is.
  // 0.158: `integrationLaunch` names a ClientSt0r launch link the person
  // opened; it only labels the session with its ticket and decides nothing.
  connect: (id: string, mode?: 'view_only' | 'control', integrationLaunch?: string) =>
    api.post(`/endpoints/${id}/connect`, undefined, { params: { ...(mode ? { mode } : {}), ...(integrationLaunch ? { integrationLaunch } : {}) } }),
  // Redeem a ConnectionGrant token — the launcher path (browser fallback OK too).
  redeemGrant: (token: string) => api.post(`/endpoints/grants/redeem`, { token }),
  // Admin: stage a credential rotation. Old password stays valid until the
  // endpoint applies + confirms the new one on its next heartbeat.
  rotateCredential: (id: string) => api.post(`/endpoints/${id}/rotate-credential`),
  /** 0.315.1 (§325): a linux.rustdesk.reinstall@1 plan from the signed release; two approvers. */
  reinstallLinuxRustdesk: (id: string) => api.post(`/endpoints/${id}/linux-rustdesk-reinstall`),
  // Admin access management for one computer
  listAccess: (id: string) => api.get(`/endpoints/${id}/access`),
  grantAccess: (id: string, userId: string) => api.post(`/endpoints/${id}/access`, { userId }),
  revokeAccess: (id: string, userId: string) => api.delete(`/endpoints/${id}/access/${userId}`),
  setAccessMode: (id: string, mode: 'ASSIGNED_USERS' | 'COMPANY_WIDE') =>
    api.patch(`/endpoints/${id}/access-mode`, { accessMode: mode }),
  list: (params?: Record<string, string>) =>
    api.get('/endpoints', { params }),
  get: (id: string) => api.get(`/endpoints/${id}`),
  create: (data: Record<string, unknown>) => api.post('/endpoints', data),
  update: (id: string, data: Record<string, unknown>) => api.patch(`/endpoints/${id}`, data),
  /** 0.279 (§286): with the retired reason chosen in the dialog (default archived). */
  archive: (id: string, reason?: string) => api.patch(`/endpoints/${id}/archive`, reason ? { reason } : {}),
  restore: (id: string) => api.patch(`/endpoints/${id}/restore`),
  /** 0.279 (§286): a billing exclusion and its optional note; computers:edit, audited. */
  setBillingExclusion: (id: string, body: { exclusion: string; note?: string | null }) => api.put(`/endpoints/${id}/billing-exclusion`, body),
  /** 0.34: whether the AI summary can be requested through ClientSt0r, and exactly what would be sent. */
  timelineStatus: (id: string) => api.get(`/endpoints/${id}/timeline`),
  generateTimeline: (id: string) => api.post(`/endpoints/${id}/timeline/generate`),
  saveTimeline: (id: string, aiTimeline: string) => api.patch(`/endpoints/${id}`, { aiTimeline }),
  getPassword: (id: string) => api.get(`/endpoints/${id}/password`),
  setPassword: (id: string, password: string | null) => api.patch(`/endpoints/${id}/password`, { password }),
  addTag: (id: string, tag: string) => api.post(`/endpoints/${id}/tags`, { tag }),
  removeTag: (id: string, tag: string) => api.delete(`/endpoints/${id}/tags/${encodeURIComponent(tag)}`),
  // Tactical RMM: turn what a TRMM URL Action sends into one computer, and
  // record the mapping so the next launch is exact.
  trmmResolve: (q: { host?: string; client?: string; site?: string; agent?: string }) =>
    api.get('/endpoints/trmm/resolve', { params: q }),
  trmmLink: (endpointId: string, agentId: string) =>
    api.post('/endpoints/trmm/link', { endpointId, agentId }),
  // System specs, Windows Update state and recent collection requests for one
  // computer. Populated by the agent's heartbeat, so a machine whose installer
  // predates this reports `agentBound: false` and nothing else.
  inventory: (id: string) => api.get(`/endpoints/${id}/inventory`),
  // Metric history (0.33): CPU, memory and disk over 24h | 7d | 30d | 90d.
  // Gaps come back as intervals; nothing is interpolated.
  metrics: (id: string, range: string) => api.get(`/endpoints/${id}/metrics`, { params: { range } }),
  // Security (0.120 findings, 0.122 scores): read-only; the scores are computed live, with 90 daily rows.
  securityFindings: (id: string) => api.get(`/endpoints/${id}/security-findings`),
  securityScore: (id: string) => api.get(`/endpoints/${id}/security-score`),
  securityShare: (id: string) => api.get(`/endpoints/${id}/security-share`),
  shareSecurity: (id: string) => api.post(`/endpoints/${id}/security-share`),
  // 0.173 (§163): tickets linked to this device's findings or state, with freshness. Ids and closed values; sends nothing.
  ticketLinks: (id: string) => api.get(`/endpoints/${id}/ticket-links`),
  linkTicket: (id: string, body: { ticket: { source: 'psa' | 'clientst0r'; id: string }; subject: { kind: 'finding'; controlId: string } | { kind: 'device' } }) => api.post(`/endpoints/${id}/ticket-links`, body),
  unlinkTicket: (id: string, linkId: string) => api.delete(`/endpoints/${id}/ticket-links/${linkId}`),
  // 0.136 (§128): the score band changes, newest first (computers:view, scoped as the score).
  securityScoreBands: (id: string) => api.get(`/endpoints/${id}/security-score/band-changes`),
  // 0.125 (§118): CVEs named by the device's pending updates (computers:view, as the two above).
  securityVulnerabilities: (id: string) => api.get(`/endpoints/${id}/security-vulnerabilities`),
  // 0.137 (§129): the KEV exposure changes recorded for the device, newest first (computers:view, scoped as the line above).
  kevExposureHistory: (id: string) => api.get(`/endpoints/${id}/security-vulnerabilities/kev-history`),
  // 0.148 (§140): possible CVEs for third-party applications (computers:view, scoped as the lines above).
  thirdPartyVulnerabilities: (id: string) => api.get(`/endpoints/${id}/security-vulnerabilities/third-party`),
  // 0.242 (§238): recognised applications and their vendor end-of-support dates (computers:view, scoped as the lines above).
  applicationLifecycle: (id: string) => api.get(`/endpoints/${id}/application-lifecycle`),
  // Chat (0.34): the person at the computer, through the signed Windows agent.
  chat: (id: string) => api.get(`/endpoints/${id}/chat`),
  chatTranscript: (id: string, cid: string) => api.get(`/endpoints/${id}/chat/conversations/${cid}`),
  chatStart: (id: string, supportRequestId?: string) => api.post(`/endpoints/${id}/chat/conversations`, supportRequestId ? { supportRequestId } : {}),
  chatSend: (id: string, cid: string, text: string) => api.post(`/endpoints/${id}/chat/conversations/${cid}/messages`, { text }),
  chatEnd: (id: string, cid: string) => api.post(`/endpoints/${id}/chat/conversations/${cid}/end`, {}),
  // 0.36: the panel has shown these replies (in a chat that is not recorded, the server then deletes them).
  chatAck: (id: string, cid: string, ids: string[]) => api.post(`/endpoints/${id}/chat/conversations/${cid}/ack`, { ids }),
  // 0.44: a file or image, as multipart (the server decides what it is from its bytes).
  chatUpload: (id: string, cid: string, file: File, onUploadProgress?: (e: { loaded: number; total?: number }) => void) => {
    const form = new FormData();
    form.append('file', file, file.name);
    return api.post(`/endpoints/${id}/chat/conversations/${cid}/attachments`, form, {
      headers: { 'Content-Type': 'multipart/form-data' }, onUploadProgress,
    });
  },
  // 0.36: the tray on this computer, its self-help runs and the support requests sent from it.
  tray: (id: string) => api.get(`/endpoints/${id}/tray`),
  // Queues a re-collection for the endpoint's next heartbeat — up to ~3
  // minutes away. Nothing is synchronous here.
  refreshInventory: (id: string) => api.post(`/endpoints/${id}/inventory/refresh`, {}),
  // Re-runs the installer on the machine: upgrades the Rem0te agent while
  // keeping its config, password and enrolment. The only way to refresh the
  // agent on a computer whose RustDesk client is already current.
  reinstallAgent: (id: string) => api.post(`/endpoints/${id}/reinstall-agent`, {}),
  // 0.34 Agent card: what the computer runs, and updating or upgrading it.
  // Upgrading needs a fresh sign-in (the interceptor asks) and a reason.
  agent: (id: string) => api.get(`/endpoints/${id}/agent`),
  updateAgent: (id: string) => api.post(`/endpoints/${id}/agent/update`, {}),
  migrateAgent: (id: string, reason: string) => api.post(`/endpoints/${id}/agent/migrate`, { reason }),
  /** 0.46: this computer's own automatic-agent-update setting. Anything but off may answer STEP_UP_REQUIRED. */
  setAgentAutoUpdate: (id: string, mode: 'inherit' | 'on' | 'off') => api.put(`/endpoints/${id}/agent/auto-update`, { mode }),
  cancelAgentMigration: (id: string) => api.post(`/endpoints/${id}/agent/migrate/cancel`, {}),
  /** 0.268 (§271): the device's managed local administrator password: LAPS state, escrow, schedule and rotations. */
  localAdmin: (id: string) => api.get(`/endpoints/${id}/local-admin`),
  /** 0.268 (§271): a rotation now, an approved action two approvers sign. May answer STEP_UP_REQUIRED (localadmin.manage). */
  rotateLocalAdmin: (id: string, data: { reason: string; windowHours?: number }) => api.post(`/endpoints/${id}/local-admin/rotate`, data),
  /** 0.268 (§271): the escrowed password, once, with a reason; audited. May answer STEP_UP_REQUIRED (localadmin.reveal) or MFA_REQUIRED. */
  revealLocalAdmin: (id: string, data: { reason: string }) => api.post(`/endpoints/${id}/local-admin/reveal`, data),
  /** 0.250 (§251): removing the agent from the console, an approved action. The request may answer STEP_UP_REQUIRED (agent.remove). */
  agentRemoval: (id: string) => api.get(`/endpoints/${id}/agent-removal`),
  requestAgentRemoval: (id: string, body: { rustdesk: 'keep' | 'remove'; reason: string }) => api.post(`/endpoints/${id}/agent-removal`, body),
  /** 0.252 (§253): uninstalling an installed Windows update, an approved action. The request may answer STEP_UP_REQUIRED (update.uninstall). */
  updateUninstall: (id: string) => api.get(`/endpoints/${id}/update-uninstall`),
  requestUpdateUninstall: (id: string, body: { kb: string; reason: string }) => api.post(`/endpoints/${id}/update-uninstall`, body),
  // 0.267 (§270): removable storage, windows.storage.removable@1.
  removableStorage: (id: string) => api.get(`/endpoints/${id}/removable-storage`),
  requestRemovableStorage: (id: string, body: { mode: 'block' | 'read_only' | 'allow'; classes: string[]; reason: string }) => api.post(`/endpoints/${id}/removable-storage`, body),
  restoreRemovableStorage: (id: string, body: { jobId: string; reason: string }) => api.post(`/endpoints/${id}/removable-storage/restore`, body),
  /** 0.269 (§272): application control on one device (windows.applocker.apply@1 / .enforce@1, approved actions). Requests may answer STEP_UP_REQUIRED (appcontrol.apply / appcontrol.enforce). */
  appControl: (id: string) => api.get(`/endpoints/${id}/application-control`),
  applyAppControl: (id: string, body: { reason: string; windowHours?: number; startsInMinutes?: number }) => api.post(`/endpoints/${id}/application-control/apply`, body),
  appControlAuditMode: (id: string, body: { reason: string; windowHours?: number; startsInMinutes?: number }) => api.post(`/endpoints/${id}/application-control/audit-mode`, body),
  reviewAppControl: (id: string, body: { note: string; auditedSha256: string }) => api.post(`/endpoints/${id}/application-control/review`, body),
  enforceAppControl: (id: string, body: { collections: string[]; reason: string; windowHours?: number; startsInMinutes?: number; acknowledge: true }) => api.post(`/endpoints/${id}/application-control/enforce`, body),
  collectAppControlAudit: (id: string) => api.post(`/endpoints/${id}/diagnostics/runs`, { key: 'app_control_audit' }),
  agentMigrations: (params?: { state?: string; businessId?: string }) => api.get('/agent-migrations', { params }),
  // Trust the new device secret a computer is heartbeating with after its
  // bound one stopped matching (e.g. an installer re-run that lost it).
  acceptDeviceSecret: (id: string) => api.post(`/endpoints/${id}/accept-device-secret`, {}),
  // 0.201.0 (§198): ask the agent to rotate its device secret, or withdraw the request.
  rotateDeviceSecret: (id: string) => api.post(`/endpoints/${id}/rotate-device-secret`, {}),
  cancelDeviceSecretRotation: (id: string) => api.delete(`/endpoints/${id}/rotate-device-secret`),
  requestEventLog: (
    id: string,
    query: { logName: string; levels?: number[]; maxEvents?: number; sinceHours?: number; providerName?: string },
  ) => api.post(`/endpoints/${id}/event-log`, query),
  // The last query run against this computer, whoever ran it — so the tab
  // shows what was already fetched rather than an empty form.
  latestEventLog: (id: string) => api.get(`/endpoints/${id}/event-log/latest`),
  // Polled while a request is outstanding.
  command: (id: string, commandId: string) => api.get(`/endpoints/${id}/commands/${commandId}`),
  addAlias: (id: string, alias: string) => api.post(`/endpoints/${id}/aliases`, { alias }),
  removeAlias: (id: string, aliasId: string) => api.delete(`/endpoints/${id}/aliases/${aliasId}`),
};

// ─── Sessions ────────────────────────────────────────────────────────────────
export const sessionsApi = {
  list: (params?: Record<string, string>) => api.get('/sessions', { params }),
  get: (id: string) => api.get(`/sessions/${id}`),
  create: (data: Record<string, unknown>) => api.post('/sessions', data),
  complete: (id: string, data: Record<string, unknown>) => api.patch(`/sessions/${id}/complete`, data),
  cancel: (id: string) => api.patch(`/sessions/${id}/cancel`),
  stats: (days?: number) => api.get('/sessions/stats', { params: days ? { days } : {} }),
  /** 0.171 (§161): one computer's recent Connect attempts, refusals included. */
  attempts: (endpointId: string) => api.get('/sessions/attempts', { params: { endpointId } }),
  /** "I'm connected" / "It failed" (with a listed reason). */
  report: (id: string, event: 'connected' | 'failed', reason?: string) =>
    api.post(`/sessions/${id}/events`, { event, ...(reason ? { metadata: { reason } } : {}) }),
};

// ─── Remote health (0.171, §161) ─────────────────────────────────────────────
export const remoteHealthApi = {
  device: (endpointId: string) => api.get(`/endpoints/${endpointId}/remote-health`),
  relay: () => api.get('/remote-health/relay'),
};

// ─── 0.278: technician collaboration (§285) ──────────────────────────────────
// Presence: one heartbeat per HEARTBEAT_SECONDS while the device page is
// visible (components/collaboration/presence-bar.tsx), never per keystroke.
// Handoff notes: `base` is `/endpoints/<id>` or `/monitoring/alerts/<id>`.
export const collaborationApi = {
  presence: (endpointId: string) => api.get(`/endpoints/${endpointId}/presence`),
  heartbeat: (endpointId: string) => api.post(`/endpoints/${endpointId}/presence`, {}),
  leave: (endpointId: string) => api.delete(`/endpoints/${endpointId}/presence`),
  notes: (base: string, before?: string) => api.get(`${base}/handoff-notes`, { params: before ? { before } : {} }),
  mentionable: (base: string) => api.get(`${base}/handoff-notes/mentionable`),
  create: (base: string, data: { body: string; kind?: 'note' | 'handoff'; parentId?: string; mentions?: string[] }) => api.post(`${base}/handoff-notes`, data),
  revise: (base: string, noteId: string, body: string) => api.post(`${base}/handoff-notes/${noteId}/revisions`, { body }),
};

// ─── 0.282: computer ↔ MDM device correlation (§289) ────────────────────────
// What the computer reported about itself (Entra and MDM identifiers, read on
// the device), its match to the customer's mobile devices, and the review of
// ambiguous matches. Confirm and dismiss are audited; nothing reaches a device.
export const mdmCorrelationApi = {
  device: (endpointId: string) => api.get(`/endpoints/${encodeURIComponent(endpointId)}/mdm-correlation`),
  review: (businessId?: string) => api.get('/mdm-correlation/review', { params: businessId ? { businessId } : {} }),
  confirm: (endpointId: string, linkId: string, mobileDeviceId: string) =>
    api.post(`/endpoints/${encodeURIComponent(endpointId)}/mdm-correlation/${encodeURIComponent(linkId)}/confirm`, { mobileDeviceId }),
  dismiss: (endpointId: string, linkId: string) =>
    api.post(`/endpoints/${encodeURIComponent(endpointId)}/mdm-correlation/${encodeURIComponent(linkId)}/dismiss`, {}),
};

// ─── Launcher ────────────────────────────────────────────────────────────────
export const launcherApi = {
  issueToken: (data: Record<string, unknown>) => api.post('/launcher/token', data),
  revokeToken: (id: string) => api.patch(`/launcher/token/${id}/revoke`),
};

// ─── Businesses ──────────────────────────────────────────────────────────────
// A Business is a customer organisation, and it is the security boundary:
// every call below is scoped server-side to the caller's own business unless
// they are a Platform Admin.
export const businessesApi = {
  list: (params?: Record<string, string>) => api.get('/businesses', { params }),
  get: (id: string) => api.get(`/businesses/${id}`),
  create: (data: Record<string, unknown>) => api.post('/businesses', data),
  update: (id: string, data: Record<string, unknown>) => api.patch(`/businesses/${id}`, data),
  archive: (id: string) => api.patch(`/businesses/${id}/archive`),
  /** 0.268 (§271): the customer's local administrator password policy (off by default). */
  localAdminPolicy: (id: string) => api.get(`/businesses/${id}/local-admin-policy`),
  setLocalAdminPolicy: (id: string, data: Record<string, unknown>) => api.put(`/businesses/${id}/local-admin-policy`, data),
  remove: (id: string) => api.delete(`/businesses/${id}`),
  sites: (id: string) => api.get(`/businesses/${id}/sites`),

  // People
  listUsers: (id: string) => api.get(`/businesses/${id}/users`),
  addUser: (id: string, data: {
    email: string; firstName?: string; lastName?: string;
    level: 'BUSINESS_OWNER' | 'BUSINESS_USER'; capabilities?: string[];
  }) => api.post(`/businesses/${id}/users`, data),
  setUserCapabilities: (id: string, userId: string, capabilities: string[]) =>
    api.patch(`/businesses/${id}/users/${userId}/capabilities`, { capabilities }),
  setUserActive: (id: string, userId: string, active: boolean) =>
    api.patch(`/businesses/${id}/users/${userId}/active`, { active }),
  resetUserAccess: (id: string, userId: string) =>
    api.post(`/businesses/${id}/users/${userId}/reset-access`),
  removeUser: (id: string, userId: string) =>
    api.delete(`/businesses/${id}/users/${userId}`),

  // The capability vocabulary, so the permission checkboxes stay in step with
  // the server instead of being duplicated in the UI.
  capabilityCatalog: () => api.get('/businesses/capability-catalog'),
};

// ─── Sites ───────────────────────────────────────────────────────────────────
// ─── 0.265 (§268): central event-log search over what the server stores ─────
// computers:event_logs; list filters are comma-joined (lib/event-log-search.ts).
export const eventLogSearchApi = {
  search: (params: Record<string, string>) => api.get('/event-logs/search', { params }),
  // 0.316 (§327): a customer's event log collection policy.
  collection: (customerId: string) => api.get('/event-logs/collection', { params: { customerId } }),
  /** 0.321 (§338): may answer STEP_UP_REQUIRED (monitoring.eventcollect), which the interceptor answers. */
  setCollection: (body: { customerId: string; enabled: boolean; logs: string[]; levels: number[]; maxBatchKb: number }) => api.put('/event-logs/collection', body),
};

export const sitesApi = {
  list: (businessId?: string) =>
    api.get('/sites', { params: businessId ? { businessId } : {} }),
  get: (id: string) => api.get(`/sites/${id}`),
  create: (data: Record<string, unknown>) => api.post('/sites', data),
  update: (id: string, data: Record<string, unknown>) => api.patch(`/sites/${id}`, data),
  delete: (id: string) => api.delete(`/sites/${id}`),
};

// ─── Users ───────────────────────────────────────────────────────────────────
export const usersApi = {
  list: (businessId?: string) =>
    api.get('/users', { params: businessId ? { businessId } : {} }),
  suspend: (userId: string) => api.patch(`/users/${userId}/suspend`),
  activate: (userId: string) => api.patch(`/users/${userId}/activate`),
  updateProfile: (userId: string, data: {
    firstName?: string; lastName?: string; email?: string;
    phone?: string; jobTitle?: string;
    address?: string; city?: string; state?: string; country?: string; postalCode?: string;
    timeZone?: string;
  }) => api.patch(`/users/${userId}`, data),
  resetPassword: (userId: string, password: string) =>
    api.post(`/users/${userId}/reset-password`, { password }),
  /** Move between the two business levels. Promotion is Platform Admin only. */
  setLevel: (userId: string, level: 'BUSINESS_OWNER' | 'BUSINESS_USER') =>
    api.patch(`/users/${userId}/level`, { level }),
  setCapabilities: (userId: string, capabilities: string[]) =>
    api.patch(`/users/${userId}/capabilities`, { capabilities }),
  setBusiness: (userId: string, businessId: string | null) =>
    api.patch(`/users/${userId}/business`, { businessId }),
  remove: (userId: string) => api.delete(`/users/${userId}`),
  resetMfa: (userId: string) => api.post(`/users/${userId}/mfa/reset`),
  listPlatformAdmins: () => api.get('/users/platform-admins'),
  findByEmail: (email: string) => api.get('/users/find', { params: { email } }),
  setPlatformAdmin: (userId: string, enabled: boolean) =>
    api.patch(`/users/${userId}/platform-admin`, { enabled }),
  /** 0.323 (§343): Platform Admin; asks for a fresh confirmation (permissions.change). */
  setUsername: (userId: string, username: string) =>
    api.patch(`/users/${userId}/username`, { username }),
};

// ─── Platform configuration ──────────────────────────────────────────────────
// Branding, RustDesk server settings, MFA policy, feature switches.
// Platform Admin only.
export const platformApi = {
  list: () => api.get('/platform'),
  get: (id: string) => api.get(`/platform/${id}`),
  update: (id: string, data: Record<string, unknown>) => api.patch(`/platform/${id}`, data),
  updateBranding: (id: string, data: Record<string, unknown>) =>
    api.patch(`/platform/${id}/branding`, data),
  uploadLogo: (id: string, file: File) => {
    const form = new FormData();
    form.append('file', file);
    return api.patch(`/platform/${id}/branding/logo`, form, {
      headers: { 'Content-Type': 'multipart/form-data' },
    });
  },
  updateSettings: (id: string, data: Record<string, unknown>) =>
    api.patch(`/platform/${id}/settings`, data),

  // Platform-wide feature switches — the Quick Connect master switch lives here.
  getSettings: () => api.get('/admin/platform-settings'),
  saveSettings: (data: {
    quickConnectEnabled?: boolean;
    quickConnectWindows?: boolean;
    quickConnectMacos?: boolean;
    quickConnectLinux?: boolean;
  }) => api.patch('/admin/platform-settings', data),
};

// ─── Quick Connect ───────────────────────────────────────────────────────────
// Temporary support access to a machine that is NOT an enrolled managed
// computer. The remote person reads out the ID and password their Quick
// Connect client displays; Rem0te never stores that password.
export const quickConnectApi = {
  status: () => api.get('/quick-connect/status'),
  connect: (data: { rustdeskId: string; password: string; contactName?: string; issueDescription?: string }) =>
    api.post('/quick-connect/connect', data),
  endSession: (id: string, result?: 'completed' | 'failed' | 'cancelled') =>
    api.post(`/quick-connect/sessions/${id}/end`, result ? { result } : {}),
  sessions: (params?: Record<string, string>) => api.get('/quick-connect/sessions', { params }),
};

// 0.241 (§237): single-use, expiring support invitations. `create` may answer
// 403 STEP_UP_REQUIRED (support.invitation), which the interceptor answers;
// its token is in that one answer and nowhere else.
export const supportInvitationsApi = {
  list: () => api.get('/support-invitations'),
  create: (data: { expiresInMinutes: number; contactName?: string; note?: string; businessId?: string }) =>
    api.post('/support-invitations', data),
  revoke: (id: string) => api.post(`/support-invitations/${id}/revoke`, {}),
  connect: (id: string, password?: string) => api.post(`/support-invitations/${id}/connect`, password ? { password } : {}),
};

// ─── Audit ───────────────────────────────────────────────────────────────────
export const auditApi = {
  list: (params?: Record<string, string>) => api.get('/audit', { params }),
};

// ─── Enrollment ──────────────────────────────────────────────────────────────
export const enrollmentApi = {
  listTokens: () => api.get('/enrollment/tokens'),
  createToken: (data: Record<string, unknown>) => api.post('/enrollment/tokens', data),
  /** Add device: has the device this token was made for enrolled, and how is it? Never returns the token. */
  tokenStatus: (id: string) => api.get(`/enrollment/tokens/${encodeURIComponent(id)}/status`),
  revokeToken: (id: string) => api.delete(`/enrollment/tokens/${id}`),
};

// ─── Admin ────────────────────────────────────────────────────────────────────
export const adminApi = {
  status: () => api.get('/admin/status'),
  listUnassigned: () => api.get('/admin/unassigned-devices'),
};

// ─── Device discovery and adoption (0.57) ────────────────────────────────────
// Platform Admin only. Adopting, forgetting, a new rule and a new deployment
// key ask for a fresh sign-in (the interceptor shows the dialog and retries).
export type AdoptionSource = 'deployment_key' | 'key_binding' | 'domain' | 'cidr' | 'hostname_prefix';
export interface AdoptionMatch { source: AdoptionSource; mappingId: string | null; customerId: string; siteId: string | null; value: string }
export interface PooledComputer {
  id: string; name: string; hostname: string | null; platform: string | null; osVersion: string | null;
  ipAddress: string | null; sourceIp: string | null; arrivedVia: 'heartbeat' | 'install_script' | 'deployment_key' | null;
  deploymentKeyId: string | null; createdAt: string; lastSeenAt: string | null; isOnline: boolean; status: string;
  agentVersion: string | null; agentVersionView?: AgentVersionView; updateChannel: string | null; macAddress: string | null; serialNumber: string | null;
  rustdeskId: string | null; rustdeskVersion: string | null; nodeLastSeenAt: string | null; agentBound: boolean;
  inventory: {
    manufacturer: string | null; model: string | null; serialNumber: string | null; chassisType: string | null; osCaption: string | null;
    osBuild: string | null; osArch: string | null; domain: string | null; cpuModel: string | null; cpuCores: number | null;
    cpuThreads: number | null; memoryTotalMb: number | null; systemDiskTotalMb: number | null; collectedAt: string | null;
  } | null;
  deploymentKey: { id: string; name: string; customerId: string; siteId: string | null; mode: 'review' | 'active'; keyHint: string } | null;
  suggestion: AdoptionMatch | null; matches: AdoptionMatch[]; conflict: boolean;
}
export interface AdoptionMapping {
  id: string; customerId: string; siteId: string | null; kind: 'deployment_key' | 'domain' | 'cidr' | 'hostname_prefix';
  value: string; deploymentKeyId: string | null; priority: number; note: string | null; createdAt: string;
  businessName: string | null; siteName: string | null; keyName: string | null; keyState: DeploymentKeyState | null;
}
export type DeploymentKeyState = 'usable' | 'revoked' | 'expired' | 'exhausted';
export interface DeploymentKey {
  id: string; customerId: string; siteId: string | null; endpointGroupId: string | null; name: string; keyHint: string;
  mode: 'review' | 'active'; accessMode: 'ASSIGNED_USERS' | 'COMPANY_WIDE'; maxUses: number; useCount: number;
  expiresAt: string; revokedAt: string | null; lastUsedAt: string | null; createdAt: string; state: DeploymentKeyState;
  businessName: string | null; siteName?: string | null; groupName?: string | null;
  /** Only in the answer to create, once. */
  key?: string;
}
export type AdoptResult = { endpointId: string; result: 'adopted' | 'not_unassigned' };
export const adoptionApi = {
  devices: () => api.get('/adoption/devices').then((r) => r.data?.data as { computers: PooledComputer[]; businesses: Record<string, string>; sites: Record<string, string> }),
  assign: (body: { endpointIds: string[]; businessId: string; siteId?: string | null; groupIds?: string[]; mappingId?: string | null }) =>
    api.post('/adoption/devices/assign', body).then((r) => r.data?.data as { results: AdoptResult[] }),
  forget: (endpointIds: string[]) =>
    api.post('/adoption/devices/forget', { endpointIds }).then((r) => r.data?.data as { results: { endpointId: string; result: 'forgotten' | 'not_unassigned' | 'in_use' }[] }),
  mappings: () => api.get('/adoption/mappings').then((r) => r.data?.data as AdoptionMapping[]),
  createMapping: (body: { businessId: string; siteId?: string | null; kind: AdoptionMapping['kind']; value: string; priority?: number; note?: string | null }) =>
    api.post('/adoption/mappings', body).then((r) => r.data?.data as AdoptionMapping),
  deleteMapping: (id: string) => api.delete(`/adoption/mappings/${id}`).then((r) => r.data?.data),
  keys: () => api.get('/adoption/deployment-keys').then((r) => r.data?.data as DeploymentKey[]),
  createKey: (body: { businessId: string; siteId?: string | null; endpointGroupId?: string | null; name: string; mode: 'review' | 'active'; accessMode?: DeploymentKey['accessMode']; maxUses: number; expiresInDays: number }) =>
    api.post('/adoption/deployment-keys', body).then((r) => r.data?.data as DeploymentKey),
  revokeKey: (id: string) => api.post(`/adoption/deployment-keys/${id}/revoke`).then((r) => r.data?.data),
};

// ─── Public address (Settings → General) ─────────────────────────────────────
export interface PublicAddressInfo {
  effective: string;
  effectiveApi: string;
  source: 'setting' | 'environment' | 'default';
  setting: string | null;
  environment: { FRONTEND_URL: string | null; PUBLIC_API_URL: string | null };
  webauthnRpIdPinned: boolean;
  passkeys: number;
}
export interface PublicAddressCheck { address: string; reachable: boolean; sameServer: boolean; detail: string }
export const publicAddressApi = {
  get: () => api.get<{ data: PublicAddressInfo }>('/admin/public-address'),
  check: (url: string) => api.post<{ data: PublicAddressCheck }>('/admin/public-address/check', { url }),
  /** null clears the setting. 409 ADDRESS_UNVERIFIED unless the check passes or saveUnverified. */
  set: (url: string | null, saveUnverified = false) =>
    api.put<{ data: PublicAddressInfo & { check: PublicAddressCheck | null } }>('/admin/public-address', { url, saveUnverified }),
};

// ─── Automatic snapshots (0.35) ───────────────────────────────────────────────
export type SnapshotScheduleKey = 'process_list' | 'service_list' | 'network_adapters';
export interface SnapshotSchedule {
  enabled: boolean;
  /** Minutes between automatic snapshots per key; 0 = not on a schedule. */
  minutes: Record<SnapshotScheduleKey, number>;
  /** Minutes between snapshots while the key's tab is open; 0 = off. */
  watchMinutes: number;
  /** False when this server runs with SNAPSHOT_SWEEP=off: nothing is asked for automatically whatever is saved. */
  processEnabled: boolean;
  /** Scheduled snapshots started per minute at most (SNAPSHOT_MAX_PER_MINUTE). */
  perMinute: number;
}
export const snapshotScheduleApi = {
  get: () => api.get<{ data: SnapshotSchedule }>('/admin/snapshot-schedule'),
  set: (body: Partial<Pick<SnapshotSchedule, 'enabled' | 'watchMinutes'>> & { minutes?: Partial<Record<SnapshotScheduleKey, number>> }) =>
    api.put<{ data: SnapshotSchedule }>('/admin/snapshot-schedule', body),
};

/** 0.279 (§286): Settings → Inventory state (Platform Admin). */
export interface InventoryStateSettings { staleDays: number; bounds: { min: number; max: number; default: number }; heartbeatStaleMinutes: number }
/** 0.283 (§290): suggested duplicate computers and replacement lineage. */
export interface DuplicateComputer {
  id: string; name: string; hostname: string | null; platform: string | null; status: string;
  createdAt: string; lastSeenAt: string | null; retiredAt: string | null; retiredReason: string | null;
}
export interface DuplicateSuggestion {
  id: string; basis: 'serial' | 'entra_device_id' | 'mdm_enrollment_id'; matchKey: string; state: 'open' | 'dismissed' | 'confirmed' | 'cleared';
  business: { id: string; name: string }; older: DuplicateComputer; newer: DuplicateComputer;
  firstSeenAt: string; lastSeenAt: string; clearedAt: string | null; decidedAt: string | null; decidedBy: string | null;
  /** 0.291 (§297): a confirmed suggestion reopened because its older computer was restored. */
  reopenedAt: string | null; reopenedBy: string | null;
}
export interface DeviceDuplicates {
  open: DuplicateSuggestion[]; decided: DuplicateSuggestion[];
  replacedBy: DuplicateComputer | null; replaces: DuplicateComputer[]; replacedByHidden: boolean;
}
/** 0.285 (§292): inventory snapshots, in the proposed P24 names the public API also serves. */
export type InventoryState = 'active' | 'offline' | 'stale' | 'retired' | 'pending';
export interface InventorySnapshotHeader {
  snapshot_id: string; customer_id: string; taken_at: string; day: string | null; trigger: 'daily' | 'on_demand';
  rule_version: number; stale_after_days: number; member_count: number;
  totals: Record<InventoryState, number>;
  counts: { inventory_state: InventoryState; device_class: string; platform: string; excluded: boolean; count: number }[];
  digest: string;
  changes: {
    previous_snapshot_id: string | null; added: number; removed: number; retired: number; moved: number;
    added_ids: string[]; removed_ids: string[]; retired_ids: string[];
    moves: { rem0te_endpoint_id: string; from: InventoryState; to: InventoryState }[]; truncated: boolean;
  };
}
export interface InventorySnapshotMember {
  rem0te_endpoint_id: string; site_id: string | null; platform: string; os: { caption: string | null; build: string | null };
  device_class: string; agent: { type: string; version: string | null }; enrolment: string; connectivity: string;
  inventory_state: InventoryState; last_check_in_at: string | null; retired_at: string | null; retired_reason: string | null;
  replaced_by: string | null; replaces: string[]; exclusion: string; serial_present: boolean;
}
export const inventorySnapshotsApi = {
  list: (params: { businessId?: string; cursor?: string; limit?: number }) =>
    api.get<{ data: { items: InventorySnapshotHeader[]; nextCursor: string | null; limit: number; ruleVersion: number } }>('/inventory/snapshots', { params }),
  read: (id: string, params: { cursor?: string; limit?: number } = {}) =>
    api.get<{ data: { snapshot: InventorySnapshotHeader; members: InventorySnapshotMember[]; nextCursor: string | null; limit: number } }>(`/inventory/snapshots/${id}`, { params }),
  verify: (id: string) =>
    api.get<{ data: { snapshot_id: string; digest: string; recomputed: string; digestMatches: boolean; countsMatch: boolean; totalsMatch: boolean; memberCountMatches: boolean; verifiedAt: string } }>(`/inventory/snapshots/${id}/verify`),
  take: (businessId?: string) => api.post<{ data: InventorySnapshotHeader }>('/inventory/snapshots', { businessId }),
  /** Every member as CSV, as a blob, so a refusal is shown as a message. The server audits it. */
  exportCsv: async (id: string) => {
    const r = await api.get(`/inventory/snapshots/${id}/members.csv`, { responseType: 'blob' });
    const name = /filename="([^"]+)"/.exec(String(r.headers['content-disposition'] ?? ''))?.[1] ?? 'inventory-snapshot.csv';
    return { blob: r.data as Blob, filename: name, rows: Number(r.headers['x-rows'] ?? 0) };
  },
};

export const duplicatesApi = {
  list: (params: { businessId?: string; state?: string } = {}) =>
    api.get<{ data: { suggestions: DuplicateSuggestion[]; truncated: boolean; sweepMinutes: number } }>('/device-duplicates', { params }),
  forEndpoint: (id: string) => api.get<{ data: DeviceDuplicates }>(`/endpoints/${id}/duplicates`),
  confirm: (id: string) => api.post(`/device-duplicates/${id}/confirm`),
  dismiss: (id: string) => api.post(`/device-duplicates/${id}/dismiss`),
  /** Platform Admin: one sweep pass now. */
  scan: () => api.post<{ data: { computers: number; pairs: number; created: number; reopened: number; cleared: number; skippedGroups: number } }>('/admin/device-duplicates/scan'),
};

export const inventoryStateApi = {
  get: () => api.get<{ data: InventoryStateSettings }>('/admin/inventory-state'),
  set: (staleDays: number) => api.put<{ data: InventoryStateSettings }>('/admin/inventory-state', { staleDays }),
};

// ─── Update ───────────────────────────────────────────────────────────────────
// ─── Technician client downloads ──────────────────────────────────────────
// Authenticated, unlike the Quick Connect downloads: these are for the people
// doing the supporting, not the person being helped.
export const downloadsApi = {
  manifest: () => api.get('/downloads'),
};

export const updateApi = {
  // Version and codename only — readable by anyone signed in. `version` below
  // also reports update availability and is Platform Admin only.
  appVersion: () => api.get('/admin/update/app-version'),
  version: () => api.get('/admin/update/version'),
  check: () => api.get('/admin/update/check'),
  changelog: () => api.get('/admin/update/changelog'),
  // 0.163: panel, installer and agent versions separately. The panel never
  // upgrades itself; there is no apply route (docs/updates.md).
  versions: () => api.get('/admin/update/versions'),
  // RustDesk client versions across managed endpoints, and staging upgrades.
  rustdesk: () => api.get('/admin/update/rustdesk'),
  updateRustdesk: (endpointIds?: string[]) =>
    api.post('/admin/update/rustdesk', endpointIds?.length ? { endpointIds } : {}),
  cancelRustdesk: (endpointId: string) =>
    api.post(`/admin/update/rustdesk/${endpointId}/cancel`, {}),
  // hbbs/hbbr — the rendezvous and relay pair this platform runs, which is a
  // different thing from the client on an endpoint.
  rustdeskServer: () => api.get('/admin/update/rustdesk-server'),
  updateRustdeskServer: () => api.post('/admin/update/rustdesk-server', {}),
};

// ─── Admin Security ───────────────────────────────────────────────────────
// Security → Server security (0.74). Platform Admin only. Every change may answer
// 403 STEP_UP_REQUIRED (server.security, or login.lockout when the lockout is
// weakened), which the interceptor below answers.
export const securityApi = {
  getPosture: (refresh = false) => api.get('/admin/security/posture', { params: refresh ? { refresh: 1 } : {} }),
  getConfig: () => api.get('/admin/security/config'),
  updateConfig: (data: { maxLoginAttempts?: number; lockoutMinutes?: number; clearUnenforced?: boolean }) => api.patch('/admin/security/config', data),
  getFail2ban: (refresh = false) => api.get('/admin/security/fail2ban', { params: refresh ? { refresh: 1 } : {} }),
  unbanIp: (jail: string, ip: string) => api.post('/admin/security/fail2ban/unban', { jail, ip }),
  banIp: (jail: string, ip: string) => api.post('/admin/security/fail2ban/ban', { jail, ip }),
  getIgnoreList: () => api.get('/admin/security/fail2ban/ignore'),
  addIgnoreIp: (ip: string) => api.post('/admin/security/fail2ban/ignore', { ip }),
  removeIgnoreIp: (ip: string) => api.delete(`/admin/security/fail2ban/ignore/${encodeURIComponent(ip)}`),
  getJailConfig: (jail: string) => api.get(`/admin/security/fail2ban/jail/${encodeURIComponent(jail)}/config`),
  updateJailConfig: (jail: string, cfg: { bantime?: number; findtime?: number; maxretry?: number }) => api.patch(`/admin/security/fail2ban/jail/${encodeURIComponent(jail)}/config`, cfg),
  installFail2ban: () => api.post('/admin/security/fail2ban/install'),
  getOsUpdates: (refresh = false) => api.get('/admin/security/os-updates', { params: refresh ? { refresh: 1 } : {} }),
  runOsUpdate: () => api.post('/admin/security/os-updates/run'),
  getOsUpdateStatus: () => api.get('/admin/security/os-updates/status'),
  getDependencyAudit: (refresh = false) => api.get('/admin/security/audit', { params: refresh ? { refresh: 1 } : {} }),
  getTls: (refresh = false) => api.get('/admin/security/tls', { params: refresh ? { refresh: 1 } : {} }),
  // 0.75.1 accepted risks: accepting may answer 403 STEP_UP_REQUIRED (server.security); re-opening never does.
  acceptFinding: (id: string, body: { reason: string; expiresInDays?: number; fingerprint?: string }) => api.post(`/admin/security/findings/${encodeURIComponent(id)}/accept`, body),
  unacceptFinding: (id: string) => api.delete(`/admin/security/findings/${encodeURIComponent(id)}/accept`),
  getAcceptances: () => api.get('/admin/security/findings/acceptances'),
};

// ─── Notes ───────────────────────────────────────────────────────────────────
export const notesApi = {
  list: (params: Record<string, string>) => api.get('/notes', { params }),
  create: (data: Record<string, unknown>) => api.post('/notes', data),
  update: (id: string, data: Record<string, unknown>) => api.patch(`/notes/${id}`, data),
  delete: (id: string) => api.delete(`/notes/${id}`),
};

// ─── v0.20: step-up ──────────────────────────────────────────────────────────
// Sensitive actions answer 403 { code: 'STEP_UP_REQUIRED' }. The interceptor
// below asks the person to confirm it is them (StepUpDialog, mounted in the app
// layout) and retries the request once. Nothing here grants anything: the
// server re-checks the step-up cookie on the retried request.
export const stepUpApi = {
  status: () => api.get('/auth/step-up'),
  verify: (data: { password?: string; totpCode?: string }) => api.post('/auth/step-up', data),
  passkeyOptions: () => api.post('/auth/step-up/passkey/options'),
  passkeyVerify: (response: unknown) => api.post('/auth/step-up/passkey', { response }),
};

type StepUpHandler = (action: string | undefined, message: string | undefined) => Promise<boolean>;
let stepUpHandler: StepUpHandler | null = null;
/** Registered by StepUpDialog. Resolves true once a step-up succeeded. */
export function registerStepUpHandler(h: StepUpHandler | null) { stepUpHandler = h; }

api.interceptors.response.use(undefined, async (error) => {
  const res = error?.response;
  const cfg = error?.config as (typeof error.config & { _stepUpRetried?: boolean }) | undefined;
  if (res?.status === 403 && res.data?.code === 'STEP_UP_REQUIRED' && cfg && !cfg._stepUpRetried && stepUpHandler) {
    const ok = await stepUpHandler(res.data?.action, res.data?.message);
    if (ok) {
      cfg._stepUpRetried = true;
      return api.request(cfg);
    }
  }
  return Promise.reject(error);
});

// ─── v0.20: which business a multi-business person is working in ────────────
// The API honours the cookie only for the person's own business or one they
// are currently assigned to; anything else silently acts as their own.
export const BUSINESS_COOKIE = 'rem0te_business';
export function setActiveBusiness(id: string | null) {
  if (typeof document === 'undefined') return;
  document.cookie = id
    ? `${BUSINESS_COOKIE}=${encodeURIComponent(id)}; path=/; SameSite=Strict`
    : `${BUSINESS_COOKIE}=; path=/; Max-Age=0; SameSite=Strict`;
}

// ─── v0.20: MSP technicians ──────────────────────────────────────────────────
export const techniciansApi = {
  me: () => api.get('/technicians/me'),
  overview: () => api.get('/technicians/overview'),
  vocabulary: () => api.get('/technicians/vocabulary'),
  requestAccess: (data: Record<string, unknown>) => api.post('/technicians/access-requests', data),
  approvals: () => api.get('/technicians/approvals'),
  decide: (id: string, data: { decision: 'APPROVE' | 'DENY'; note?: string; capabilities?: string[]; endpointIds?: string[]; expiresAt?: string | null }) =>
    api.post(`/technicians/approvals/${id}`, data),
  setApprovalRequired: (businessId: string, required: boolean) =>
    api.patch(`/technicians/businesses/${businessId}/approval-required`, { required }),
  people: () => api.get('/technicians/people'),
  effective: (userId: string) => api.get(`/technicians/people/${userId}/effective`),
  setPlatformPermissions: (userId: string, permissions: string[]) =>
    api.patch(`/technicians/people/${userId}/platform-permissions`, { permissions }),
  assignments: (params?: Record<string, string>) => api.get('/technicians/assignments', { params }),
  createAssignment: (data: Record<string, unknown>) => api.post('/technicians/assignments', data),
  revokeAssignment: (id: string, reason?: string) => api.post(`/technicians/assignments/${id}/revoke`, { reason }),
  groups: () => api.get('/technicians/groups'),
  createGroup: (data: Record<string, unknown>) => api.post('/technicians/groups', data),
  updateGroup: (id: string, data: Record<string, unknown>) => api.patch(`/technicians/groups/${id}`, data),
  deleteGroup: (id: string) => api.delete(`/technicians/groups/${id}`),
  addMember: (id: string, userId: string) => api.post(`/technicians/groups/${id}/members`, { userId }),
  removeMember: (id: string, userId: string) => api.delete(`/technicians/groups/${id}/members/${userId}`),
};

// ─── v0.20: connection diagnostics ───────────────────────────────────────────
export const diagnosticsApi = {
  forEndpoint: (id: string) => api.get(`/endpoints/${id}/diagnostics`),
  /** A redacted text report, downloaded by navigation. */
  reportUrl: (id: string) => `${BASE_URL}/endpoints/${id}/diagnostics/report`,
  /** The technician-side check (Windows .cmd), downloaded by navigation. */
  helperUrl: (endpointId?: string) =>
    `${BASE_URL}/diagnostics/technician/helper.cmd${endpointId ? `?endpointId=${encodeURIComponent(endpointId)}` : ''}`,
  latestTechnicianReport: () => api.get('/diagnostics/technician/latest'),
};

// ─── v0.20: access review and offboarding ────────────────────────────────────
export const offboardingApi = {
  accessReview: (endpointId: string) => api.get(`/endpoints/${endpointId}/access-review`),
  preview: (userId: string, businessId?: string) =>
    api.get('/offboarding/preview', { params: { userId, ...(businessId ? { businessId } : {}) } }),
  execute: (data: { userId: string; businessId?: string; suspendAccount?: boolean; rotateEndpointIds?: string[]; notes?: string }) =>
    api.post('/offboarding', data),
  list: (businessId?: string) => api.get('/offboarding', { params: businessId ? { businessId } : {} }),
  get: (id: string) => api.get(`/offboarding/${id}`),
  pendingRotations: (businessId?: string) =>
    api.get('/offboarding/pending-rotations', { params: businessId ? { businessId } : {} }),
  // 0.162 (§153): previously disclosed passwords, and rotating them in one request.
  disclosedCredentials: (businessId?: string) =>
    api.get('/offboarding/disclosed-credentials', { params: businessId ? { businessId } : {} }),
  rotateDisclosed: (data: { businessId?: string; endpointIds?: string[] }) => api.post('/offboarding/rotate-disclosed', data),
  /** 0.222 (§217): attest that a password the server cannot rotate was changed on the device. */
  attest: (caseId: string, endpointId: string) => api.post(`/offboarding/${encodeURIComponent(caseId)}/rotations/${encodeURIComponent(endpointId)}/attest`, {}),
};

/** 0.162 (§153): Settings → Security → Remote access. */
export const remoteAccessApi = {
  overview: (businessId?: string) => api.get('/remote-access/policy', { params: businessId ? { businessId } : {} }),
  // 0.194 (§182): either setting, or both; null leaves it to the next policy up.
  set: (data: { scope: 'global' | 'business' | 'site'; businessId?: string; siteId?: string; passwordFallback?: 'allowed' | 'off' | null; rotateAfterUseHours?: number | null }) =>
    api.put('/remote-access/policy', data),
  remove: (id: string) => api.delete(`/remote-access/policy/${id}`),
};

// ─── v0.20: support requests ─────────────────────────────────────────────────
export const supportRequestsApi = {
  getIntake: (businessId?: string) => api.get('/support-requests/intake', { params: businessId ? { businessId } : {} }),
  setIntake: (enabled: boolean, regenerate = false, businessId?: string) =>
    api.patch('/support-requests/intake', { enabled, regenerate }, { params: businessId ? { businessId } : {} }),
  /** A signed-in business user asking for help. */
  submit: (data: { description: string; endpointId?: string; phone?: string }) => api.post('/support-requests', data),
  list: (params?: { businessId?: string; status?: string; mine?: boolean }) =>
    api.get('/support-requests', { params: { ...params, mine: params?.mine ? '1' : undefined } }),
  get: (id: string) => api.get(`/support-requests/${id}`),
  handoffCandidates: (id: string) => api.get(`/support-requests/${id}/handoff-candidates`),
  claim: (id: string, version: number) => api.post(`/support-requests/${id}/claim`, { version }),
  handoff: (id: string, version: number, toUserId: string, note?: string) =>
    api.post(`/support-requests/${id}/handoff`, { version, toUserId, note }),
  release: (id: string, version: number) => api.post(`/support-requests/${id}/release`, { version }),
  complete: (id: string, version: number, outcome?: string) => api.post(`/support-requests/${id}/complete`, { version, outcome }),
  cancel: (id: string, version: number, outcome?: string) => api.post(`/support-requests/${id}/cancel`, { version, outcome }),
};

// ─── v0.36: whether chats are recorded ───────────────────────────────────────
// Changing either needs a fresh sign-in (403 STEP_UP_REQUIRED, which the
// interceptor answers) and is audited.
/**
 * Where a chat attachment is read (0.44): an image's URL for <img>, a file's
 * for a download link. Built only from ids, each encoded; the session cookie
 * goes with the request, so no token is put in the URL.
 */
export function chatAttachmentUrl(endpointId: string, conversationId: string, attachmentId: string): string {
  return `${BASE_URL}/endpoints/${encodeURIComponent(endpointId)}/chat/conversations/${encodeURIComponent(conversationId)}/attachments/${encodeURIComponent(attachmentId)}`;
}

// ─── v0.52: task progress (read only) ────────────────────────────────────────
// Every task sent or queued for a computer, with one lifecycle. Cancelling a
// scheduled one is actionsApi.cancel (the existing route).
export type ScheduleInput = { local: string; timeZone: string };
export const tasksApi = {
  list: (q: { state?: string; type?: string; businessId?: string; siteId?: string; mine?: string } = {}) => api.get('/tasks', { params: q }),
  endpoint: (endpointId: string) => api.get(`/endpoints/${encodeURIComponent(endpointId)}/tasks`),
  mine: (since?: string) => api.get('/tasks/mine', { params: since ? { since } : {} }),
};

// ─── v0.44: the chat inbox (the header's chat icon, toasts, the title count) ─
export const chatInboxApi = {
  get: (since?: string) => api.get('/chat/inbox', { params: since ? { since } : {} }),
  markRead: (conversationId: string, upTo?: string) => api.post('/chat/inbox/read', upTo ? { conversationId, upTo } : { conversationId }),
};

export const chatRecordingApi = {
  get: (businessId?: string) => api.get('/chat-recording', { params: businessId ? { businessId } : {} }),
  setBusiness: (businessId: string, recording: boolean | null) => api.put('/chat-recording', { businessId, recording }),
  setPlatform: (recording: boolean) => api.put('/chat-recording/platform', { recording }),
};

/**
 * 0.262 (§265): session recordings — timed JPEG still frames the signed
 * Windows agent records on the device (not video, no audio). Watching needs
 * sessions:recordings:view; every playback and download starts with a grant
 * (POST …/playback), which writes its audit row, and segments and the
 * evidence bundle are read only with that grant's id.
 */
export const sessionRecordingsApi = {
  list: (params: { businessId?: string; endpointId?: string; state?: string; take?: number }) =>
    api.get('/session-recordings', { params: Object.fromEntries(Object.entries(params).filter(([, v]) => v !== undefined && v !== '')) }),
  get: (id: string) => api.get(`/session-recordings/${encodeURIComponent(id)}`),
  playback: (id: string, kind: 'view' | 'download') => api.post(`/session-recordings/${encodeURIComponent(id)}/playback`, { kind }),
  /** One segment's bytes ("R0SEG1\n" then frames), read with a live grant. */
  segment: (id: string, seq: number, access: string, signal?: AbortSignal) =>
    api.get<ArrayBuffer>(`/session-recordings/${encodeURIComponent(id)}/segments/${seq}`, { params: { access }, responseType: 'arraybuffer', signal }),
  /** The evidence bundle's address: the browser downloads it itself (it can be large). */
  downloadUrl: (id: string, access: string) => `${BASE_URL}/session-recordings/${encodeURIComponent(id)}/download?access=${encodeURIComponent(access)}`,
  remove: (id: string, reason: string) => api.delete(`/session-recordings/${encodeURIComponent(id)}`, { data: { reason } }),
  deviceKey: (endpointId: string) => api.get(`/session-recordings/devices/${encodeURIComponent(endpointId)}/key`),
  forgetKey: (endpointId: string) => api.post(`/session-recordings/devices/${encodeURIComponent(endpointId)}/forget-key`, {}),
};

export const sessionRecordingSettingsApi = {
  get: (businessId?: string) => api.get('/session-recording-settings', { params: businessId ? { businessId } : {} }),
  /** null: the customer has no setting of its own and the MSP's default applies. */
  setBusiness: (businessId: string, setting: { mode: string; retentionDays: number; fps: number } | null) =>
    api.put('/session-recording-settings', { businessId, setting }),
  setDefault: (setting: { mode: string; retentionDays: number; fps: number }) => api.put('/session-recording-settings/default', setting),
};

// 0.49: which functions ask "confirm it is you" (Settings → Confirm it is you).
// The catalog comes from the API; the console keeps no copy of it.
export const confirmPolicyApi = {
  get: () => api.get('/security/confirm-policy'),
  set: (values: Record<string, 'ask' | 'off'>) => api.put('/security/confirm-policy', { values }),
};

/** The customer side: no account, the link is the only key. */
export const publicSupportApi = {
  intake: (slug: string) => api.get(`/public/support/intake/${encodeURIComponent(slug)}`),
  submit: (slug: string, data: Record<string, unknown>) => api.post(`/public/support/intake/${encodeURIComponent(slug)}`, data),
  status: (token: string) => api.get(`/public/support/status/${encodeURIComponent(token)}`),
  cancel: (token: string) => api.post(`/public/support/status/${encodeURIComponent(token)}/cancel`),
};

// 0.241 (§237): the person's side of a support invitation. The token travels
// in the body, never a path, so it is in no access log.
export const publicInvitationApi = {
  open: (token: string) => api.post('/public/support-invitations/open', { token }),
  accept: (token: string, rustdeskId: string, acknowledged: boolean) =>
    api.post('/public/support-invitations/accept', { token, rustdeskId, acknowledged }),
};

// ─── v0.20: staged endpoint updates ──────────────────────────────────────────
export const rolloutsApi = {
  list: () => api.get('/admin/rollouts'),
  get: (id: string) => api.get(`/admin/rollouts/${id}`),
  create: (data: Record<string, unknown>) => api.post('/admin/rollouts', data),
  start: (id: string) => api.post(`/admin/rollouts/${id}/start`),
  pause: (id: string) => api.post(`/admin/rollouts/${id}/pause`),
  cancel: (id: string) => api.post(`/admin/rollouts/${id}/cancel`),
  cancelJob: (jobId: string) => api.post(`/admin/rollouts/jobs/${jobId}/cancel`),
  history: (endpointId: string) => api.get(`/admin/rollouts/endpoints/${endpointId}/history`),
  pilotGroups: () => api.get('/admin/rollouts/pilot-groups'),
  savePilotGroup: (data: { id?: string; name: string; description?: string; endpointIds: string[] }) =>
    api.post('/admin/rollouts/pilot-groups', data),
  pin: () => api.get('/admin/rollouts/pin'),
  setPin: (version: string | null) => api.patch('/admin/rollouts/pin', { version }),
};

// ─── v0.20: SSO (OIDC) and passkeys ──────────────────────────────────────────
export const ssoApi = {
  // Sign-in page
  providers: () => api.get('/auth/sso/providers'),
  /** Navigate here (not an XHR): it redirects to the provider. */
  startUrl: (id: string, returnTo?: string) =>
    `${BASE_URL}/auth/sso/${encodeURIComponent(id)}/start${returnTo ? `?returnTo=${encodeURIComponent(returnTo)}` : ''}`,
  // The signed-in person's own identities
  identities: () => api.get('/auth/sso/identities'),
  /** Returns { url } to navigate to; the provider round trip then links. */
  link: (id: string, returnTo = '/account') => api.post(`/auth/sso/${encodeURIComponent(id)}/link`, { returnTo }),
  unlink: (identityId: string) => api.delete(`/auth/sso/identities/${identityId}`),
  // Platform Admin configuration
  adminList: () => api.get('/sso/providers'),
  create: (data: Record<string, unknown>) => api.post('/sso/providers', data),
  update: (id: string, data: Record<string, unknown>) => api.patch(`/sso/providers/${id}`, data),
  remove: (id: string) => api.delete(`/sso/providers/${id}`),
  test: (id: string) => api.post(`/sso/providers/${id}/test`),
  addMapping: (id: string, data: { groupValue: string; businessId: string; capabilities?: string[] }) =>
    api.post(`/sso/providers/${id}/mappings`, data),
  removeMapping: (id: string, mappingId: string) => api.delete(`/sso/providers/${id}/mappings/${mappingId}`),
  // 0.59 "Agit8or Identity P0"
  generateClientKey: (id: string) => api.post(`/sso/providers/${id}/client-key`),
  jwksUrl: (id: string) => `${BASE_URL}/auth/sso/${encodeURIComponent(id)}/jwks.json`,
  stepUpOptions: () => api.get('/auth/sso/step-up'),
  stepUpStart: (data: { providerId?: string; phishingResistant?: boolean; returnTo?: string }) => api.post('/auth/sso/step-up', data),
  suggestions: () => api.get('/sso/link-suggestions'),
  confirmSuggestion: (id: string) => api.post(`/sso/link-suggestions/${id}/confirm`),
  dismissSuggestion: (id: string) => api.post(`/sso/link-suggestions/${id}/dismiss`),
  enforcement: () => api.get('/sso/enforcement'),
  setMode: (scope: string, mode: 'off' | 'optional' | 'required') => api.put(`/sso/enforcement/${encodeURIComponent(scope)}`, { mode }),
  setBreakGlass: (userId: string, breakGlass: boolean) => api.put(`/sso/break-glass/${userId}`, { breakGlass }),
  mode: () => api.get('/auth/sso/mode'),
};

export const passkeysApi = {
  list: () => api.get('/auth/passkeys'),
  registerOptions: () => api.post('/auth/passkeys/register/options'),
  register: (response: unknown, name?: string) => api.post('/auth/passkeys/register', { response, name }),
  remove: (id: string) => api.delete(`/auth/passkeys/${id}`),
  loginOptions: () => api.post('/auth/passkeys/login/options'),
  login: (response: unknown) => api.post('/auth/passkeys/login', { response }),
};

// ─── v0.23: technician access presets and security controls ─────────────────
// Security → Technician access, the Security Features catalog, and
// a technician's own temporary-access requests. Every mutation here except the
// revoke routes needs fresh authentication; the step-up interceptor above
// prompts and retries. A widening change comes back as
// { pendingReview: true, request } rather than being applied.
export type InspectAction =
  | 'view_inventory' | 'support_requests' | 'event_logs' | 'diagnostics' | 'credential_reveal' | 'enrollment'
  | 'launch_view_only' | 'launch_control' | 'launch_elevated' | 'launch_unattended' | 'clipboard' | 'file_transfer'
  | 'scripts' | 'patches' | 'fix_request' | 'fix_approval' | 'fleet_execution' | 'approve_requests';

// Signed update chain (0.24): mirror status, trust mode, agent inventory.
/** 0.204 (§197): what the verified Linux and macOS install command needs. Public: nothing in it is secret. */
export const posixInstallApi = {
  info: () => api.get('/public/install/posix/info'),
};

export const updateTrustApi = {
  get: () => api.get('/admin/update-trust'),
  // 0.202 (§194): Legacy allowed is retired; signed_only is the only mode the API accepts.
  setMode: (mode: 'legacy_allowed' | 'signed_only', legacyPortalMigration: boolean) =>
    api.put('/admin/update-trust/mode', { mode, legacyPortalMigration }),
  /** 0.202 (§194): the fleet notice: standard agents left to migrate. */
  standardAgents: () => api.get('/admin/update-trust/standard-agents'),
};

// Containment (0.28): global write pause and business suspension. Setting
// needs no step-up; lifting does (the interceptor prompts and retries).
export type ContainmentKind = 'actions' | 'remote' | 'updates' | 'integration' | 'notifications';
export const containmentApi = {
  state: () => api.get('/containment'),
  banner: () => api.get('/containment/banner'),
  set: (data: { scope: 'global' | 'business'; businessId?: string; kinds: ContainmentKind[]; reason: string }) => api.post('/containment/pauses', data),
  clear: (id: string, reason: string) => api.post(`/containment/pauses/${id}/clear`, { reason }),
};

// Tamper-evident audit log (0.28).
export const auditIntegrityApi = {
  get: () => api.get('/audit/integrity'),
  verify: () => api.post('/audit/integrity/verify'),
};

export const securityControlsApi = {
  // 0.286 (§293): a Platform Admin applies the suggested device class (recomputed and checked by the server).
  acceptDeviceClassSuggestion: (endpointId: string, deviceClass: string) => api.post(`/security-controls/endpoints/${endpointId}/device-class/accept-suggestion`, { deviceClass }),
  catalog: (businessId?: string) => api.get('/security-controls/catalog', { params: businessId ? { businessId } : {} }),
  // Presets
  presets: () => api.get('/security-controls/presets'),
  clonePreset: (id: string, name: string) => api.post(`/security-controls/presets/${id}/clone`, { name }),
  previewPreset: (id: string, policy: Record<string, unknown>) => api.post(`/security-controls/presets/${id}/preview`, { policy }),
  updatePreset: (id: string, data: { name?: string; description?: string; policy: Record<string, unknown> }) =>
    api.put(`/security-controls/presets/${id}`, data),
  resetPreset: (id: string) => api.post(`/security-controls/presets/${id}/reset`),
  deletePreset: (id: string) => api.delete(`/security-controls/presets/${id}`),
  // Platform policy
  policy: () => api.get('/security-controls/policy'),
  setPolicy: (policy: Record<string, unknown>) => api.put('/security-controls/policy', policy),
  // Read-only views
  inspect: (q: { userId: string; businessId: string; endpointId?: string; action: InspectAction }) =>
    api.get('/security-controls/inspect', { params: q }),
  upgradePreview: () => api.get('/security-controls/upgrade-preview'),
  // Independent review
  trustChanges: (status?: string) => api.get('/security-controls/trust-changes', { params: status ? { status } : {} }),
  decideTrustChange: (id: string, decision: 'APPROVE' | 'DENY') =>
    api.post(`/security-controls/trust-changes/${id}/decision`, { decision }),
  // Temporary access
  temporaryAccess: (params?: { status?: string; mine?: boolean }) =>
    api.get('/security-controls/temporary-access', {
      params: { ...(params?.status ? { status: params.status } : {}), ...(params?.mine ? { mine: 'true' } : {}) },
    }),
  requestTemporaryAccess: (data: { endpointId: string; mode: 'CONTROL' | 'ELEVATION' | 'PROTECTED_EXCEPTION'; reason: string; durationMinutes: number }) =>
    api.post('/security-controls/temporary-access', data),
  decideTemporaryAccess: (id: string, decision: 'APPROVE' | 'DENY', note?: string) =>
    api.post(`/security-controls/temporary-access/${id}/decision`, { decision, ...(note ? { note } : {}) }),
  activateTemporaryAccess: (id: string) => api.post(`/security-controls/temporary-access/${id}/activate`),
  revokeTemporaryAccess: (id: string) => api.post(`/security-controls/temporary-access/${id}/revoke`),
  // Pauses and alerts
  pauses: () => api.get('/security-controls/pauses'),
  clearPause: (id: string) => api.post(`/security-controls/pauses/${id}/clear`),
  alerts: () => api.get('/security-controls/alerts'),
};

// Backups (0.81): read-only status from a backup provider, RPO/RTO targets,
// and (Platform Admin) provider connections. Nothing here starts a backup,
// a restore, a drill or a failover.
export const backupsApi = {
  overview: (businessId?: string | null) => api.get('/backups', bq(businessId)),
  asset: (id: string) => api.get(`/backups/assets/${id}`),
  setObjective: (body: { businessId?: string; assetId?: string; rpoMinutes: number | null; rtoMinutes: number | null }) => api.put('/backups/objectives', body),
  connections: (businessId?: string | null) => api.get('/backups/connections', bq(businessId)),
  connect: (body: { businessId: string; kind: 'st0r' | 'comet' | 'standin'; credential?: string }) => api.post('/backups/connections', body),
  revoke: (id: string) => api.post(`/backups/connections/${id}/revoke`),
  /** 0.82: a new push token, shown once; the old one stops at once. May answer STEP_UP_REQUIRED (backup.connection). */
  rotate: (id: string) => api.post(`/backups/connections/${id}/rotate`),
  /** 0.82: link an asset to a computer by hand, mark it as no computer, or hand it back to the provider's report. */
  link: (assetId: string, body: { link: 'manual'; endpointId: string } | { link: 'none' } | { link: 'auto' }) => api.put(`/backups/assets/${assetId}/link`, body),
};

/** Administration → Backup connections (0.82): GET /backups/connections. Never a token, hash or credential. */
export type BackupCapabilityState = 'available' | 'requires_setup' | 'unsupported' | 'planned';
export interface BackupConnectionView {
  id: string; businessId: string; kind: string; label: string; transport: 'push' | 'pull'; enabled: boolean;
  lastSyncAt: string | null; lastResult: string | null; lastErrorAt: string | null; lastError: string | null; tokenRotatedAt: string | null;
  createdAt: string; revokedAt: string | null; pushTokenLast4: string | null; credentialLast4: string | null;
  assetCount: number; linkedCount: number; lastDryRun: { at: string; valid: boolean; issues: number; warnings: number } | null;
}
export interface BackupSetupView {
  connections: BackupConnectionView[];
  providers: { kind: string; label: string; transport: 'push' | 'pull'; state: string; stateNote: string; prerequisites: string[]; limitations: string[] }[];
  setup: {
    url: string; dryRunUrl: string; https: boolean; contractVersion: number; addressSource: 'setting' | 'environment' | 'default';
    headers: { name: string; value: string }[];
    limits: { bytes: number; assets: number; jobsPerAsset: number; pointsPerAsset: number; drillsPerAsset: number; perMinute: number };
    warning: string | null;
  };
  capabilities: { key: string; label: string; state: BackupCapabilityState; note: string }[] | null;
}

// Monitoring and alerts (0.29).
export type MonitorScope = 'global' | 'business' | 'site' | 'group' | 'endpoint';
export type Severity = 'INFO' | 'WARNING' | 'CRITICAL';
export type MonitorKindId = 'OFFLINE' | 'DISK_FREE' | 'CPU_HIGH' | 'MEMORY_HIGH' | 'SERVICE_STOPPED' | 'EVENT_MATCH' | 'REBOOT_PENDING' | 'AGENT_SILENT'
  | 'DRIVE_FREE' | 'UPTIME_LONG' | 'UPDATES_MISSING' | 'UPDATE_FAILED' // 0.55
  | 'WARRANTY_EXPIRING' // 0.56
  | 'BACKUP_STALE' | 'BACKUP_FAILED' | 'DRILL_FAILED' | 'RPO_EXCEEDED' // 0.81
  | 'SECURITY_POLICY_DRIFT' // 0.133
  | 'CREDENTIAL_ROTATION' // 0.211
  | 'DISK_FORECAST' // 0.239
  | 'WINDOWS_SUPPORT'; // 0.326
/** A notification destination: a webhook, or (0.34) a confirmed email recipient of the policy's own scope. */
export type NotifyDestination = { label: string; url: string } | { label: string; recipientId: string };
const bq = (businessId?: string | null) => ({ params: businessId ? { businessId } : {} });
export type MonitorProfileId = 'workstation' | 'server' | 'critical';
export type ProfileTarget = { profile: MonitorProfileId; scope: 'global' | 'business' | 'group'; businessId?: string; groupId?: string; priority?: number };
export type ProfileRuleView = { key: string; kind: MonitorKindId; name: string; severity: Severity; params: Record<string, unknown>; why: string };
export type MonitorProfileView = { id: MonitorProfileId; label: string; forWhat: string; where: string; rules: ProfileRuleView[] };
export type ProfilePreview = {
  profile: MonitorProfileId; keys: string[]; priorityTaken: string[]; fits: boolean;
  add: ProfileRuleView[];
  keep: { key: string; same: boolean; profile: ProfileRuleView; existing: { key: string; kind: string; name: string; severity: string; enabled: boolean; params: Record<string, unknown> } }[];
};

/** 0.270 (§273, mon.snmp-network): basic network monitors. Secrets are write-only: the server returns only secretSet. */
export type NetworkMonitorKind = 'PING' | 'TCP' | 'HTTP' | 'SNMP';
export interface NetworkMonitorView {
  id: string; businessId: string; name: string; kind: NetworkMonitorKind; probe: 'SERVER' | 'AGENT';
  agentEndpointId: string | null; agent: { id: string; name: string } | null;
  /** 0.286 (§293): where the checked device sits, and the computers whose offline alerts group under this monitor's. */
  siteId: string | null; site: { id: string; name: string } | null; dependentEndpointIds: string[];
  host: string; port: number | null; params: Record<string, unknown>; secretSet: boolean;
  intervalSeconds: number; timeoutMs: number; failuresBeforeAlert: number; severity: Severity; enabled: boolean; ruleKey: string;
  state: { status: 'up' | 'down' | 'unknown' | null; reason: string | null; checkedAt: string | null; latencyMs: number | null; detail: Record<string, unknown> | null; consecutiveFailures: number; consecutiveOk: number; nextRunAt: string; waitingForAgent: boolean };
  openAlertId: string | null;
}
export interface NetworkMonitorList {
  monitors: NetworkMonitorView[]; may: { configure: boolean };
  limits: { perCustomer: number; agentPerCustomer: number; serverIntervalMin: number; agentIntervalMin: number; intervalMax: number; oids: number };
  agents: { id: string; name: string; isOnline: boolean }[];
  /** 0.286: only for someone who may configure. */
  placement: { sites: { id: string; name: string }[]; computers: { id: string; name: string; siteId: string | null }[]; maxDependents: number } | null;
}
export const networkMonitorsApi = {
  list: (businessId: string) => api.get('/network-monitors', { params: { businessId } }),
  create: (body: Record<string, unknown>) => api.post('/network-monitors', body),
  update: (id: string, body: Record<string, unknown>) => api.patch(`/network-monitors/${id}`, body),
  remove: (id: string) => api.delete(`/network-monitors/${id}`),
  check: (id: string) => api.post(`/network-monitors/${id}/check`, {}),
  settings: () => api.get('/network-monitors/settings'),
  setSettings: (cidrs: string[]) => api.put('/network-monitors/settings', { cidrs }),
};

export const monitoringApi = {
  summary: (businessId?: string | null) => api.get('/monitoring/summary', bq(businessId)),
  alerts: (q: { state?: string; severity?: string; endpointId?: string; siteId?: string | null; kind?: string; fingerprint?: string; before?: string; limit?: number; businessId?: string | null }) => {
    const params: Record<string, string | number> = {};
    for (const [k, v] of Object.entries(q)) if (v !== undefined && v !== null && v !== '') params[k] = v as string | number;
    return api.get('/monitoring/alerts', { params });
  },
  alert: (id: string, businessId?: string | null) => api.get(`/monitoring/alerts/${id}`, bq(businessId)),
  acknowledge: (id: string, note?: string) => api.post(`/monitoring/alerts/${id}/acknowledge`, note ? { note } : {}),
  resolve: (id: string, note: string) => api.post(`/monitoring/alerts/${id}/resolve`, { note }),
  /** 0.70: resolve every open alert on one computer, until the next check raises what is still true. */
  clearComputer: (endpointId: string) => api.post(`/monitoring/endpoints/${endpointId}/alerts/clear`, {}),
  rules: (businessId?: string | null) => api.get('/monitoring/rules', bq(businessId)),
  /** 0.35: scope 'group' names groupId and a priority (1 first). */
  createRule: (data: { scope: MonitorScope; businessId?: string; siteId?: string; groupId?: string; priority?: number; endpointId?: string; key: string; kind: MonitorKindId; name: string; enabled?: boolean; severity: Severity; params: Record<string, unknown> }) =>
    api.post('/monitoring/rules', data),
  addRecommended: (scope: 'global' | 'business', businessId?: string) => api.post('/monitoring/rules/recommended', businessId ? { scope, businessId } : { scope }),
  // 0.81: a backup agent's monitor template (opt-in).
  addTemplate: (template: string, scope: 'global' | 'business', businessId?: string) => api.post('/monitoring/rules/templates', businessId ? { template, scope, businessId } : { template, scope }),
  // 0.109 (UX P1-14): a monitoring profile, previewed (a read) and then added exactly as previewed.
  previewProfile: (t: ProfileTarget) => api.post<{ success: boolean; data: ProfilePreview }>('/monitoring/rules/profiles/preview', t),
  addProfile: (t: ProfileTarget & { confirm: string[] }) => api.post<{ success: boolean; data: { profile: string; added: { id: string; key: string }[]; kept: string[] } }>('/monitoring/rules/profiles', t),
  updateRule: (id: string, data: { name?: string; enabled?: boolean; severity?: Severity; params?: Record<string, unknown>; priority?: number }) => api.patch(`/monitoring/rules/${id}`, data),
  deleteRule: (id: string) => api.delete(`/monitoring/rules/${id}`),
  suppressions: (businessId?: string | null) => api.get('/monitoring/suppressions', bq(businessId)),
  createSuppression: (data: { scope: MonitorScope; businessId?: string; siteId?: string; endpointId?: string; ruleKeys: string[]; reason: string; startsAt?: string; endsAt: string }) =>
    api.post('/monitoring/suppressions', data),
  revokeSuppression: (id: string) => api.post(`/monitoring/suppressions/${id}/revoke`),
  policy: (businessId?: string | null) => api.get('/monitoring/notify-policy', bq(businessId)),
  setPolicy: (data: { scope: 'global' | 'business'; businessId?: string; levels: { afterMinutes: number; minSeverity: Severity; destinations: NotifyDestination[] }[]; ticketing: { enabled: boolean; minSeverity: Severity } }) =>
    api.put('/monitoring/notify-policy', data),
  endpoint: (id: string) => api.get(`/monitoring/endpoints/${id}`),
  /** 0.55: automatic PSA tickets from alerts. Saving and removing ask for fresh authentication (monitoring.autoticket). */
  ticketPolicy: (businessId?: string | null) => api.get('/monitoring/ticket-policy', bq(businessId)),
  setTicketPolicy: (data: { scope: 'global' | 'business'; businessId?: string; enabled: boolean; minSeverity: Severity; kinds: MonitorKindId[] }) => api.put('/monitoring/ticket-policy', data),
  removeTicketPolicy: (scope: 'global' | 'business', businessId?: string | null) => api.delete('/monitoring/ticket-policy', { params: { scope, ...(businessId ? { businessId } : {}) } }),
};

// False positives and alert quality rules (0.67). Reporting never changes a
// monitor or a rule. A rule applies only once tested (simulate) and approved;
// approving may answer STEP_UP_REQUIRED (monitoring.qualityrule), which the
// interceptor answers. Reject and rollback never ask.
export const FP_REASONS = [
  ['known_harmless', 'Known harmless event'], ['incorrect_severity', 'Incorrect severity'], ['duplicate', 'Duplicate alert'],
  ['expected_activity', 'Expected activity'], ['incorrect_threshold', 'Incorrect threshold'], ['rule_too_broad', 'Monitoring rule too broad'],
  ['incorrect_correlation', 'Incorrect correlation'], ['other', 'Other'],
] as const;
export type FpReason = (typeof FP_REASONS)[number][0];
export type QualityScope = { kind: 'endpoint' | 'group' | 'business' | 'monitor' | 'os' | 'platform'; businessId?: string; endpointId?: string; groupId?: string; monitorRuleId?: string; osFamily?: string };
export type QualityMatch = { ruleKey: string; fingerprint?: string; provider?: string; eventId?: number; levels?: number[]; statusCode?: string; component?: string };
export type QualityBehaviour = { kind: 'suppress' } | { kind: 'downgrade'; severity: 'WARNING' | 'INFO' } | { kind: 'require_count'; minCount: number } | { kind: 'require_repeats'; reports: number };
export type QualityDraft = {
  name: string; description: string; justification: string; scope: QualityScope; match: QualityMatch; behaviour: QualityBehaviour;
  temporary: boolean; expiresAt?: string; reviewAt?: string; allowBroad?: boolean; recommendationId?: string; supersedesId?: string;
};
export type QualityFilters = { businessId?: string; endpointId?: string; monitor?: string; severity?: string; reason?: string; status?: string; reportedBy?: string; from?: string; to?: string; before?: string; limit?: number };
const qp = (q: Record<string, unknown> = {}) => ({ params: Object.fromEntries(Object.entries(q).filter(([, v]) => v !== undefined && v !== null && v !== '')) });
export const qualityApi = {
  fpContext: (alertId: string) => api.get(`/monitoring/alerts/${alertId}/false-positive`),
  report: (alertId: string, data: { reason: FpReason; comment?: string; recommendPrevent: boolean; resolve: boolean }) => api.post(`/monitoring/alerts/${alertId}/false-positive`, data),
  summary: (q: QualityFilters) => api.get('/monitoring/quality/summary', qp(q)),
  reports: (q: QualityFilters) => api.get('/monitoring/quality/reports', qp(q)),
  recommendations: (q: QualityFilters) => api.get('/monitoring/quality/recommendations', qp(q)),
  dismiss: (id: string, note: string) => api.post(`/monitoring/quality/recommendations/${id}/dismiss`, { note }),
  preview: (id: string) => api.get(`/monitoring/quality/recommendations/${id}/preview`),
  checks: (q: QualityFilters) => api.get('/monitoring/quality/checks', qp(q)),
  rules: (q: { businessId?: string; status?: string; monitor?: string }) => api.get('/monitoring/quality/rules', qp(q)),
  rule: (id: string) => api.get(`/monitoring/quality/rules/${id}`),
  create: (d: QualityDraft) => api.post('/monitoring/quality/rules', d),
  edit: (id: string, d: Partial<QualityDraft> & { revision: number }) => api.patch(`/monitoring/quality/rules/${id}`, d),
  simulate: (id: string) => api.post(`/monitoring/quality/rules/${id}/simulate`),
  approve: (id: string, revision: number, acceptDangerous: boolean) => api.post(`/monitoring/quality/rules/${id}/approve`, { revision, acceptDangerous }),
  reject: (id: string, note: string) => api.post(`/monitoring/quality/rules/${id}/reject`, { note }),
  rollback: (id: string, note: string) => api.post(`/monitoring/quality/rules/${id}/rollback`, { note }),
};

// Global search (0.33): one route, grouped results. A group the caller may
// not use is null (never an empty list). See docs/technician-guide.md.
export type SearchComputerField = 'hostname' | 'rustdeskId' | 'serialNumber' | 'loggedOnUser' | 'ipAddress' | 'privateIp' | 'alias';
export interface SearchGroup<T> { items: T[]; more: boolean }
export interface SearchResults {
  query: string;
  cap: number;
  groups: {
    computers: SearchGroup<{
      id: string; name: string; hostname: string | null; isOnline: boolean; lastSeenAt: string | null; platform: string | null;
      business: { id: string; name: string | null } | null; site: { id: string; name: string | null } | null;
      match: { field: SearchComputerField; value: string | null } | null;
    }> | null;
    businesses: SearchGroup<{ id: string; name: string; code: string | null; city: string | null; isActive: boolean }> | null;
    sites: SearchGroup<{ id: string; name: string; city: string | null; business: { id: string; name: string } }> | null;
    users: SearchGroup<{ id: string; membershipId: string; name: string | null; username?: string; email: string; status: string; accessLevel: string; business: { id: string; name: string } | null }> | null;
    alerts: SearchGroup<{
      id: string; title: string; severity: 'INFO' | 'WARNING' | 'CRITICAL'; state: string; kind: string; lastSeenAt: string;
      business: { id: string; name: string } | null; computer: { id: string; name: string } | null; site: { id: string; name: string } | null;
    }> | null;
    // 0.87: scripts (the library's own rule) and policies (patch policies and automation schedules, each through its page's rule).
    scripts?: SearchGroup<{ id: string; name: string; scope: string; business: { id: string; name: string } | null; approved: boolean }> | null;
    policies?: SearchGroup<{ id: string; name: string; kind: 'patch' | 'schedule'; status: string; business: { id: string; name: string | null } }> | null;
  };
}
// 0.112 (UX P0-4): the header's pending-approvals indicator. Read-only.
export const pendingApprovalsApi = {
  pending: () => api.get<{ success: boolean; data: import('./pending-approvals').PendingSummary }>('/approvals/pending'),
};

export const searchApi = {
  search: (q: string, signal?: AbortSignal) => api.get<{ success: boolean; data: SearchResults }>('/search', { params: { q }, signal }),
};

// The person's own navigation state (0.87): mode, sidebar, pinned groups,
// density, the customer named in the header, favourites and recent items.
// Items carry only a kind and a reference; the server names them through
// each record's own visibility rule, and leaves out what the caller cannot open.
export type NavItemKind = 'device' | 'business' | 'site' | 'script' | 'page';
export interface NavItem {
  id: string; list: 'favorite' | 'recent'; kind: NavItemKind; ref: string; usedAt: string;
  title: string | null; detail: string | null; href: string; connectivity?: string;
}
export interface NavPreferences {
  mode: 'standard' | 'advanced';
  sidebarCollapsed: boolean;
  pinnedGroups: string[];
  density: 'comfortable' | 'compact';
  /** 0.90: a technician workspace; presentation only (lib/workspace-modes.ts). */
  workspace: 'all' | 'l1' | 'l2' | 'l3';
  /** 0.101: which dashboard panels show; presentation only (lib/dashboard-panels.ts). */
  dashboardLayout: 'role' | 'technician' | 'owner' | 'custom';
  dashboardPanels: string[];
  contextBusiness: { id: string; name: string } | null;
}
export interface NavigationState { preferences: NavPreferences; favorites: NavItem[]; recent: NavItem[]; caps: { favorites: number; recent: number } }
export type NavPreferencesInput = Partial<Omit<NavPreferences, 'contextBusiness'>> & { contextBusinessId?: string | null };
/**
 * 0.102 (UX P0-5): whether this server has a ClientSt0r peer at all. Any
 * signed-in person may read it; it says yes or no and names no peer.
 */
export interface IntegrationStatus { clientst0r: { configured: boolean; readable: boolean } }
export const integrationsApi = {
  status: () => api.get<{ success: boolean; data: IntegrationStatus }>('/integrations/status'),
  // Settings → Integrations (0.113), Platform Admin, read-only.
  overview: () => api.get<{ success: boolean; data: IntegrationOverview }>('/admin/integration/overview'),
  capabilities: (peerId: string) => api.get<{ success: boolean; data: PeerCapsView }>(`/admin/integration/peers/${encodeURIComponent(peerId)}/capabilities`),
};

// Customer onboarding checklist (0.104, UX P1-11). Every state is the server's.
export type OnboardingState = 'done' | 'todo' | 'waiting' | 'skipped' | 'unknown';
export interface OnboardingStep {
  id: 'customer' | 'site' | 'groups' | 'way_in' | 'first_device' | 'signed_agent' | 'first_inventory' | 'first_alert' | 'pilot_patch';
  title: string; optional: boolean; state: OnboardingState; detail: string; why: string;
  link: string; linkLabel: string; adminOnly?: boolean;
}
export interface OnboardingSummary { done: number; total: number; complete: boolean; next: OnboardingStep['id'] | null }
export interface OnboardingStatus {
  steps: OnboardingStep[]; summary: OnboardingSummary; dismissed: boolean;
  may: { change: boolean; deploymentKeys: boolean };
}
export const onboardingApi = {
  list: () => api.get('/onboarding').then((r) => r.data?.data as Record<string, OnboardingSummary & { dismissed: boolean }>),
  get: (businessId: string) => api.get(`/onboarding/${businessId}`).then((r) => r.data?.data as OnboardingStatus),
  skip: (businessId: string, step: string, value: boolean) => api.put(`/onboarding/${businessId}/steps/${step}/skipped`, { value }).then((r) => r.data?.data as OnboardingStatus),
  dismiss: (businessId: string, value: boolean) => api.put(`/onboarding/${businessId}/dismissed`, { value }).then((r) => r.data?.data as OnboardingStatus),
  reset: (businessId: string) => api.post(`/onboarding/${businessId}/reset`).then((r) => r.data?.data as OnboardingStatus),
};

export const navigationApi = {
  get: () => api.get<{ success: boolean; data: NavigationState }>('/me/navigation'),
  setPreferences: (p: NavPreferencesInput) => api.put<{ success: boolean; data: NavigationState }>('/me/navigation/preferences', p),
  addFavorite: (kind: NavItemKind, ref: string) => api.post<{ success: boolean; data: NavigationState }>('/me/navigation/favorites', { kind, ref }),
  removeFavorite: (id: string) => api.delete<{ success: boolean; data: NavigationState }>(`/me/navigation/favorites/${encodeURIComponent(id)}`),
  recordVisit: (kind: NavItemKind, ref: string) => api.post<{ success: boolean; data: NavigationState }>('/me/navigation/recent', { kind, ref }),
};

// Scheduled RustDesk client updates (0.32). Turning a policy on, or removing a
// site override, needs fresh authentication (STEP_UP_REQUIRED); turning it off does not.
export const clientUpdatesApi = {
  policy: (businessId?: string | null) => api.get('/client-updates/policy', bq(businessId)),
  setPolicy: (data: {
    businessId: string; siteId?: string | null; groupId?: string | null; priority?: number | null; enabled: boolean; timeZone: string;
    windows: { days: number[]; start: string; end: string }[]; skipActiveSession: boolean; skipLoggedOnUser: boolean;
    /** 0.36: automatic agent updates here; null inherits, omitted leaves it as it is. */
    agentMode?: 'ANY_TIME' | 'WINDOW' | 'OFF' | null;
  }) => api.put('/client-updates/policy', data),
  /** 0.46: the business page's selector — the business policy's agent mode only (null inherits). Anything but OFF may answer STEP_UP_REQUIRED. */
  setAgentMode: (businessId: string, agentMode: 'ANY_TIME' | 'WINDOW' | 'OFF' | null) => api.put('/client-updates/policy/agent-mode', { businessId, agentMode }),
  removeSiteOverride: (businessId: string, siteId: string) => api.delete(`/client-updates/policy/sites/${siteId}`, bq(businessId)),
  computers: (businessId?: string | null) => api.get('/client-updates/computers', bq(businessId)),
  // 0.35: device-group policies. Removing one needs fresh authentication.
  removeGroupPolicy: (businessId: string, groupId: string) => api.delete(`/client-updates/policy/groups/${groupId}`, bq(businessId)),
  /** The effective policy for one computer, and why (the device page). */
  endpointPolicy: (endpointId: string) => api.get(`/client-updates/computers/${endpointId}/policy`),
};

// Automatic agent self-update (0.36): the platform-wide settings, Platform
// Admin only; a change needs fresh authentication (the step-up dialog).
export type AgentAutoUpdateSettings = {
  enabled: boolean; perHour: number; maxAttempts: number; processOn: boolean;
  /** signedVersion (0.70.1): the release label the published signed agent was last published under. */
  served: { version: string; signedSha256: string | null; signedVersion?: string | null };
  pace: { usedLastHour: number; perHour: number };
  lastDay: { started: number; updated: number; open: number; superseded: number };
  failing: { count: number; computers: { id: string; name: string; business: { id: string; name: string } | null; agentVersion: string | null; versionView?: AgentVersionView; attempts: number; lastAt: string | null }[] };
};
export const agentAutoUpdateApi = {
  get: () => api.get<{ data: AgentAutoUpdateSettings }>('/admin/agent-auto-update'),
  put: (body: { enabled?: boolean; perHour?: number; maxAttempts?: number }) => api.put('/admin/agent-auto-update', body),
};

// Devices → Full agent (0.37): the move to the signed agent, step by step,
// read live (computers:view; counts only of visible computers), and the
// automatic migration's controls (Platform Admin). Turning it on, shortening
// the soak, resuming and restarting need fresh authentication (the
// interceptor prompts and retries); turning it off does not.
// Managed Secure Access readiness (0.69): read-only, computers:view, only
// visible computers. Nothing here changes a computer.
export const msaApi = {
  fleet: (params?: { businessId?: string; state?: string }) => api.get('/msa/readiness', { params }),
  forEndpoint: (endpointId: string) => api.get(`/msa/readiness/${endpointId}`),
};

// The background terminal (0.77 Conduit). Opening needs computers:terminal (a
// Platform Admin only) and a fresh confirmation (terminal.open, which
// defaults to ask: the interceptor prompts and retries). Reading, typing and
// Keep alive are the session's own technician's; ending is also a Platform
// Admin's or the business's own member with Edit computers. Remote-ops
// settings (transcripts) are a Platform Admin's.
export const terminalApi = {
  list: (endpointId: string) => api.get(`/endpoints/${endpointId}/terminal`),
  open: (endpointId: string, body: { shell: 'cmd' | 'powershell'; reason: string }) => api.post(`/endpoints/${endpointId}/terminal`, body),
  read: (endpointId: string, sid: string, after: number) => api.get(`/endpoints/${endpointId}/terminal/sessions/${sid}`, { params: { after } }),
  input: (endpointId: string, sid: string, data: string) => api.post(`/endpoints/${endpointId}/terminal/sessions/${sid}/input`, { data }),
  keepAlive: (endpointId: string, sid: string) => api.post(`/endpoints/${endpointId}/terminal/sessions/${sid}/keepalive`),
  end: (endpointId: string, sid: string) => api.post(`/endpoints/${endpointId}/terminal/sessions/${sid}/end`),
  transcript: (endpointId: string, sid: string) => api.get(`/endpoints/${endpointId}/terminal/sessions/${sid}/transcript`),
  settings: (businessId: string) => api.get(`/remote-ops/settings/${businessId}`),
  putSettings: (businessId: string, body: { terminalTranscripts?: boolean; transcriptDays?: number; fileMaxMb?: number }) => api.put(`/remote-ops/settings/${businessId}`, body),
};

// Background file transfer (0.78 Courier, docs/file-transfer.md): Platform
// Admins only, upload and download separately. Chunks are 512 KiB as base64;
// the browser hashes the whole file itself (lib/sha256.ts).
export const filesApi = {
  list: (endpointId: string) => api.get(`/endpoints/${endpointId}/files`),
  upload: (endpointId: string, body: { path: string; size: number; sha256: string; overwrite: boolean; reason: string }) => api.post(`/endpoints/${endpointId}/files/uploads`, body),
  download: (endpointId: string, body: { path: string; reason: string }) => api.post(`/endpoints/${endpointId}/files/downloads`, body),
  get: (endpointId: string, tid: string) => api.get(`/endpoints/${endpointId}/files/${tid}`),
  putChunk: (endpointId: string, tid: string, body: { seq: number; data: string; sha256: string }) => api.post(`/endpoints/${endpointId}/files/${tid}/chunks`, body),
  getChunk: (endpointId: string, tid: string, seq: number) => api.get(`/endpoints/${endpointId}/files/${tid}/chunks/${seq}`),
  received: (endpointId: string, tid: string, sha256: string) => api.post(`/endpoints/${endpointId}/files/${tid}/received`, { sha256 }),
  cancel: (endpointId: string, tid: string) => api.post(`/endpoints/${endpointId}/files/${tid}/cancel`),
};

// Managed Secure Access cutover (0.72, build step 4), behind MSA_GRANTS: every
// route answers 404 MSA_NOT_ENABLED while the switch is off, and the card
// then shows nothing new. Changes are a Platform Admin's, one computer at a
// time; cutover, confirm, the test grant and the reveal need fresh
// authentication (the interceptor prompts and retries); rollback never does.
export const msaManagedApi = {
  view: (endpointId: string) => api.get(`/msa/managed/${endpointId}`),
  cutover: (endpointId: string) => api.post(`/msa/managed/${endpointId}/cutover`),
  testGrant: (endpointId: string) => api.post(`/msa/grants/test/${endpointId}`, { mode: 'view', consent: 'required', maxMinutes: 30, idleMinutes: 10 }),
  reveal: (grantId: string) => api.post(`/msa/managed/grants/${grantId}/reveal`),
  confirm: (endpointId: string) => api.post(`/msa/managed/${endpointId}/confirm`),
  rollback: (endpointId: string, force = false) => api.post(`/msa/managed/${endpointId}/rollback`, force ? { force: true } : {}),
};

// Managed Secure Access sessions (0.73, build step 5), behind MSA_GRANTS like
// the routes above: call these only after an ungated readiness answer said
// `managedControls: true`. Connect on a managed and verified computer issues a
// session grant; the Connect script for it carries the one-time password and
// works once. Disconnect (revoke) never asks for fresh authentication.
export type MsaRevokeBody =
  | { scope: 'sessions'; grantIds: string[] }
  | { scope: 'computer'; endpointId: string }
  | { scope: 'technician'; technicianId: string; businessId?: string }
  | { scope: 'business'; businessId: string };
export const msaSessionsApi = {
  connect: (endpointId: string, mode?: 'view_only' | 'control' | 'unattended') =>
    api.post(`/msa/sessions/connect/${endpointId}`, mode ? { mode } : {}),
  grant: (grantId: string) => api.get(`/msa/sessions/grants/${grantId}`),
  connectScriptUrl: (grantId: string) => `${BASE_URL}/msa/sessions/grants/${grantId}/connect.cmd`,
  forEndpoint: (endpointId: string) => api.get(`/msa/sessions/endpoint/${endpointId}`),
  active: (businessId?: string) => api.get('/msa/sessions/active', { params: businessId ? { businessId } : undefined }),
  revokeGrant: (grantId: string) => api.post(`/msa/sessions/grants/${grantId}/revoke`),
  revoke: (body: MsaRevokeBody) => api.post('/msa/sessions/revoke', body),
};

// Managed Secure Access cutover runs (0.73): a device group or a business,
// canary first, one batch per Advance, never automatic. Platform Admin.
// Start, Advance and Confirm need fresh authentication (the interceptor
// prompts and retries); Halt and Roll back never do.
export const msaCutoverRunsApi = {
  list: () => api.get('/msa/cutover-runs'),
  get: (runId: string) => api.get(`/msa/cutover-runs/${runId}`),
  start: (body: { scope: 'group' | 'business'; businessId: string; groupId?: string; canaryEndpointId?: string; batchSize?: number }) =>
    api.post('/msa/cutover-runs', body),
  advance: (runId: string) => api.post(`/msa/cutover-runs/${runId}/advance`),
  confirm: (runId: string) => api.post(`/msa/cutover-runs/${runId}/confirm`),
  halt: (runId: string) => api.post(`/msa/cutover-runs/${runId}/halt`),
  rollback: (runId: string) => api.post(`/msa/cutover-runs/${runId}/rollback`),
};

export const agentSigningApi = {
  overview: (businessId?: string) => api.get('/agent-signing/overview', { params: businessId ? { businessId } : undefined }),
  putAuto: (body: { mode?: 'off' | 'canary_then_all'; soakMinutes?: number }) => api.put('/admin/agent-auto-migration', body),
  resume: () => api.post('/admin/agent-auto-migration/resume'),
  restart: () => api.post('/admin/agent-auto-migration/restart'),
};

// Outbound email (0.34). Saving the relay, and adding, re-sending or removing
// a recipient, need fresh authentication (the interceptor prompts and retries).
export type TlsMode = 'implicit' | 'starttls' | 'none';
export interface SmtpSettingsView {
  configured: boolean; enabled: boolean; host?: string; port?: number; tlsMode?: TlsMode; username?: string | null; passwordSet?: boolean;
  fromAddress?: string; fromName?: string | null; updatedAt?: string; lastTestAt?: string | null; lastTestResult?: string | null;
  localRelay: 'none' | 'loopback' | 'private'; passwordChange?: string;
}
export interface EmailRecipientView {
  id: string; scopeKey: string; businessId: string | null; address: string; label: string | null; verified: boolean;
  verifiedAt: string | null; lastSentAt: string | null; tokenExpiresAt: string | null; createdAt: string;
}
export const emailApi = {
  status: () => api.get('/email/status'),
  settings: () => api.get('/email/settings'),
  saveSettings: (data: { enabled: boolean; host: string; port: number; tlsMode: TlsMode; username?: string | null; password?: string | null; fromAddress: string; fromName?: string | null }) =>
    api.put('/email/settings', data),
  test: (recipientId?: string) => api.post('/email/settings/test', recipientId ? { recipientId } : {}),
  recipients: (scope: 'global' | 'business', businessId?: string | null) => api.get('/email/recipients', { params: { scope, ...(businessId ? { businessId } : {}) } }),
  addRecipient: (data: { scope: 'global' | 'business'; businessId?: string; address: string; label?: string }) => api.post('/email/recipients', data),
  resend: (id: string) => api.post(`/email/recipients/${id}/resend`),
  removeRecipient: (id: string) => api.delete(`/email/recipients/${id}`),
  verify: (token: string) => api.post('/email/verify', { token }),
};

// AI providers and Ask AI (0.48). Saving the provider or its key needs fresh
// authentication (the interceptor prompts and retries). The key is write-only:
// the settings view says only whether one is set and its last four characters.
export type AiProvider = 'anthropic' | 'openai' | 'openai_compatible' | 'ollama';
export type AiAuthStyle = 'bearer' | 'api-key';
export interface AiSettingsView {
  configured: boolean; enabled: boolean; provider: AiProvider | null; providerLabel?: string; model: string | null; baseUrl: string | null;
  authStyle: AiAuthStyle; keySet: boolean; keyLast4: string | null; updatedAt?: string; lastTestAt?: string | null; lastTestResult?: string | null;
  defaults: Record<AiProvider, string>; keyChange?: string;
  /** 0.263: Ollama needs no key; where the base URL goes now; the MSP default for customers. */
  keyless?: boolean; destination?: 'fixed' | 'public' | 'local' | 'not_listed' | null; customerDefault?: boolean;
}
/** 0.263 (§266): a private or loopback endpoint a Platform Admin listed for a self-hosted model. */
export interface AiLocalEndpoint { id: string; origin: string; scheme: 'http' | 'https'; host: string; port: number; addresses: string[]; label: string; createdAt: string; inUse: boolean }
export interface AiCustomerPolicyView { configured: boolean; customerDefault: boolean; customers: { id: string; name: string; setting: boolean | null; effective: boolean; updatedAt: string | null }[] }
export interface AiEndpointPolicy { allowed: boolean; source: 'customer' | 'default'; code?: string; message?: string }
export interface AiStatus { enabled: boolean; provider: AiProvider | null; providerLabel: string | null; model: string | null }
/** What an Ask AI or Create ticket button names: never the entry's text, which the server reads itself. */
export type EntrySource = { source: 'event'; commandId: string; index: number } | { source: 'alert'; alertId: string };
export interface AiAnswer { answer: string; provider: AiProvider; model: string; cached: boolean; redactions: Record<string, number>; askedAt: string }
export const aiApi = {
  settings: () => api.get('/ai/settings'),
  saveSettings: (data: { enabled: boolean; provider: AiProvider; model?: string; baseUrl?: string | null; authStyle?: AiAuthStyle; apiKey?: string | null }) => api.put('/ai/settings', data),
  test: () => api.post('/ai/settings/test'),
  status: () => api.get('/ai/status'),
  explain: (endpointId: string, src: EntrySource) => api.post(`/endpoints/${endpointId}/ai/explain`, src),
  preview: (endpointId: string, src: EntrySource) => api.post(`/endpoints/${endpointId}/ai/preview`, src),
  // 0.263 (§266): local endpoints and AI per customer.
  policy: (endpointId: string) => api.get(`/endpoints/${endpointId}/ai/policy`),
  localEndpoints: () => api.get('/ai/settings/local-endpoints'),
  addLocalEndpoint: (data: { url: string; addresses?: string[]; label: string }) => api.post('/ai/settings/local-endpoints', data),
  removeLocalEndpoint: (id: string) => api.delete(`/ai/settings/local-endpoints/${encodeURIComponent(id)}`),
  customerPolicy: () => api.get('/ai/settings/customer-policy'),
  setCustomerDefault: (enabled: boolean) => api.put('/ai/settings/customer-policy/default', { enabled }),
  setCustomerPolicy: (customerId: string, enabled: boolean | null) => api.put(`/ai/settings/customer-policy/customers/${encodeURIComponent(customerId)}`, { enabled }),
};

// Hardware warranty and support links (0.56).
export type WarrantyStateId = 'expired' | 'expiring_30' | 'expiring_60' | 'expiring_90' | 'active' | 'unknown';
export interface WarrantyView {
  warranty: {
    startsAt: string | null; endsAt: string | null; coverage: string | null; source: string | null; sourceLabel: string | null;
    checkedAt: string | null; state: WarrantyStateId; daysLeft: number | null;
  };
  support: import('./hardware-support').SupportInfo;
  lookup: {
    vendor: import('./hardware-support').LookupVendor | null; vendorLabel: string | null; implemented: boolean; enabled: boolean;
    lastAttemptAt: string | null; lastResult: string | null; intervalDays: number;
  };
  /** 0.61: why there is no date (null when there is one). */
  gap: import('./hardware-support').WarrantyGap | null;
}
export interface WarrantyVendorView {
  vendor: import('./hardware-support').LookupVendor; label: string; enabled: boolean; clientId: string | null; keyId: string | null; secretSet: boolean; secretLast4: string | null;
  updatedAt: string | null; lastResultAt: string | null; lastResult: string | null; keyChange?: string;
}
export interface WarrantySettingsView {
  vendors: WarrantyVendorView[]; manualOnly: { vendor: string; label: string; reason: string }[];
  sweep: { enabled: boolean; perHour: number; intervalDays: number };
}
export const warrantyApi = {
  get: (endpointId: string) => api.get(`/endpoints/${endpointId}/warranty`),
  set: (endpointId: string, body: { startsAt?: string | null; endsAt: string | null; coverage?: string | null }) => api.put(`/endpoints/${endpointId}/warranty`, body),
  lookup: (endpointId: string) => api.post(`/endpoints/${endpointId}/warranty/lookup`, {}),
  settings: () => api.get('/warranty/settings'),
  saveVendor: (vendor: import('./hardware-support').LookupVendor, body: { enabled: boolean; clientId?: string | null; keyId?: string | null; secret?: string | null }) => api.put(`/warranty/settings/${vendor}`, body),
  report: (params: Record<string, string>) => api.get('/reports/warranty', { params }),
};

// PSA tickets (0.48). Connector writes need fresh authentication.
export type PsaKind = 'email' | 'webhook' | 'clientst0r';
export interface PsaConnectorView {
  id: string; scopeKey: string; kind: PsaKind; kindLabel: string; enabled: boolean; label: string | null; updatedAt: string;
  /** 0.154 (ux.p1-12): the one host tickets may be opened on; null keeps ticket URLs as text. */
  ticketLinkHost?: string | null;
  emailRecipientId?: string | null; address?: string | null; confirmed?: boolean;
  webhookHost?: string | null; webhookUrlSet?: boolean; signed?: boolean; integrationConfigured?: boolean;
}
export interface PsaScopeView {
  scopeKey: string; businessId: string | null; name: string; connector: PsaConnectorView | null;
  platformDefault: { kind: PsaKind; kindLabel: string; enabled: boolean } | null; kinds: { kind: PsaKind; label: string }[];
}
export interface PsaTicketRow { id: string; sourceRef: string; fingerprint: string; connectorKind: PsaKind; ref: string | null; url: string | null; createdAt: string;
  /** 0.154 (ux.p1-12): the server's decision; a link only when https to the connector's ticket link host, else null. */
  link?: string | null }
export interface PsaTicketStatus {
  available: boolean; reason: string | null; canCreate: boolean; requires: string[];
  connector: { kind: PsaKind; kindLabel: string; label: string | null; scope: 'business' | 'global' } | null; tickets: PsaTicketRow[];
}
export interface PsaTicketResult { id: string; ref: string | null; url: string | null; connectorKind: PsaKind; kindLabel: string; status: string; sourceRef: string; aiIncluded: boolean; createdAt: string }
export const psaApi = {
  connector: (scope: 'global' | 'business', businessId?: string | null) => api.get('/psa/connectors', { params: { scope, ...(businessId ? { businessId } : {}) } }),
  saveConnector: (data: { scope: 'global' | 'business'; businessId?: string; kind: PsaKind; enabled: boolean; label?: string | null; emailRecipientId?: string; webhookUrl?: string; webhookSecret?: string | null; ticketLinkHost?: string | null }) =>
    api.put('/psa/connectors', data),
  removeConnector: (scope: 'global' | 'business', businessId?: string | null) => api.delete('/psa/connectors', { params: { scope, ...(businessId ? { businessId } : {}) } }),
  ticketStatus: (endpointId: string) => api.get(`/endpoints/${endpointId}/tickets`),
  draft: (endpointId: string, src: EntrySource) => api.post(`/endpoints/${endpointId}/tickets/draft`, src),
  create: (endpointId: string, data: EntrySource & { subject?: string; note?: string; includeAi?: boolean }) => api.post(`/endpoints/${endpointId}/tickets`, data),
};

// Scheduled reports (0.34). Creating or changing one needs fresh authentication.
// 0.131 (sec.reports): the Security & Compliance report, sent as a PDF.
export type ScheduledReportKey = 'patch-compliance' | 'agent-coverage' | 'alert-frequency' | 'offline-time' | 'security-summary' | 'security-findings' | 'security-devices' | 'security-vulnerabilities' | 'security-vulnerable-devices' | 'security-app-lifecycle' | 'security-app-lifecycle-devices' | 'security-third-party' | 'security-third-party-devices' | 'period-summary';
/** 0.135: the attached file's format; the server refuses a format the report does not offer (FORMAT_NOT_AVAILABLE). */
export type ScheduleFormat = 'csv' | 'pdf' | 'json';
/** A findings schedule's four filters; 0.146: a vulnerability schedule's one (`kev` for the CVE list, `state` for the device list). */
export interface ScheduleFindingsFilters { status?: string | null; severity?: string | null; category?: string | null; controlId?: string | null; kev?: string | null; state?: string | null }
export interface ReportScheduleInput {
  report: ScheduledReportKey; businessId?: string | null; tenantId?: string | null; siteId?: string | null; silentDays?: number;
  frequency: 'weekly' | 'monthly'; dayOfWeek?: number | null; dayOfMonth?: number | null; time: string; timeZone: string;
  attachCsv: boolean; recipientIds: string[]; enabled?: boolean;
  format?: ScheduleFormat | null; filters?: ScheduleFindingsFilters | null;
}
export const reportSchedulesApi = {
  // 0.150: a tenant's schedules (a Platform Admin's), instead of a business's.
  list: (businessId?: string | null, tenantId?: string | null) => api.get('/reports/schedules', { params: tenantId ? { tenantId } : businessId ? { businessId } : {} }),
  create: (data: ReportScheduleInput) => api.post('/reports/schedules', data),
  update: (id: string, data: Partial<ReportScheduleInput>) => api.patch(`/reports/schedules/${id}`, data),
  remove: (id: string) => api.delete(`/reports/schedules/${id}`),
};

// API keys for the public API (/api/v1/pub/v1, docs/PUBLIC-API.md). The raw key is returned once, at creation.
export const API_KEY_SCOPES = [
  'companies:read', 'companies:write', 'users:read', 'users:write',
  'computers:read', 'computers:write', 'sessions:read', 'enrollment:write', 'audit:read',
  'security:read',
  // 0.149 (§141): ask a device to re-check now; record a request for a fix.
  'security:reassess', 'security:remediation:request',
] as const;
export const apiKeysApi = {
  list: (businessId?: string | null) => api.get('/apikeys', bq(businessId)),
  create: (data: { name: string; scopes: string[]; expiresInDays?: number; businessId?: string }) => api.post('/apikeys', data),
  revoke: (id: string) => api.delete(`/apikeys/${id}`),
};

// Script library: write, version, diff and review. There is no run call —
// scripts cannot be run from the portal (docs/script-library.md).
export type ScriptParameter =
  | { name: string; type: 'string'; description?: string; required: boolean; charset: 'alphanumeric' | 'identifier' | 'hostname' | 'safe_text'; maxLength: number }
  | { name: string; type: 'integer'; description?: string; required: boolean; min: number; max: number }
  | { name: string; type: 'boolean'; description?: string; required: boolean }
  | { name: string; type: 'choice'; description?: string; required: boolean; choices: string[] };
export type ScriptRisk = 'low' | 'medium' | 'high';
/** 0.309.1: a POSIX sh script runs on Linux (the management worker) and takes no parameters. */
export type ScriptLanguage = 'powershell' | 'sh';
export interface ScriptVersionInput { description: string; risk: ScriptRisk; parameters: ScriptParameter[]; content: string; language?: ScriptLanguage; targetOs?: 'windows' | 'linux' }
export const scriptsApi = {
  list: (businessId?: string | null) => api.get('/scripts', bq(businessId)),
  get: (id: string) => api.get(`/scripts/${id}`),
  version: (id: string, version: number) => api.get(`/scripts/${id}/versions/${version}`),
  diff: (id: string, from: number, to: number) => api.get(`/scripts/${id}/diff`, { params: { from, to } }),
  create: (data: ScriptVersionInput & { scope: 'global' | 'business'; businessId?: string; name: string }) => api.post('/scripts', data),
  newVersion: (id: string, data: ScriptVersionInput & { basedOnVersion: number }) => api.post(`/scripts/${id}/versions`, data),
  submit: (id: string, version: number) => api.post(`/scripts/${id}/versions/${version}/submit`),
  withdraw: (id: string, version: number) => api.post(`/scripts/${id}/versions/${version}/withdraw`),
  review: (id: string, version: number, data: { decision: 'approve' | 'reject'; expectedSha256: string; note: string }) =>
    api.post(`/scripts/${id}/versions/${version}/review`, data),
  // 0.197: Platform Admins delete (a reason; may answer STEP_UP_REQUIRED). Anyone who sees a script flags it.
  remove: (id: string, reason: string) => api.post(`/scripts/${id}/delete`, { reason }),
  flag: (id: string, data: { reason: string; version?: number }) => api.post(`/scripts/${id}/flags`, data),
  resolveFlag: (id: string, flagId: string, resolution: string) => api.post(`/scripts/${id}/flags/${encodeURIComponent(flagId)}/resolve`, { resolution }),
};

// Running an approved library version (0.34). The portal proposes a version to
// the approval signer's own allowlist and requests runs; it cannot add to the
// allowlist or approve a run — both happen on the approval signer's page.
export type ScriptArgument = string | number | boolean;
export const scriptRunsApi = {
  // 0.191 (code scanning #177): an id from the address bar is one path segment, never a path.
  readiness: (versionId: string) => api.get(`/script-runs/versions/${encodeURIComponent(versionId)}`),
  propose: (versionId: string) => api.post(`/script-runs/versions/${versionId}/allowlist`),
  revoke: (versionId: string, reason: string) => api.post(`/script-runs/versions/${versionId}/allowlist/revoke`, { reason }),
  run: (data: { scriptVersionId: string; endpointIds: string[]; parameters: Record<string, ScriptArgument>; timeoutMinutes: number; reason: string; windowHours?: number; schedule?: { local: string; timeZone: string } }) =>
    api.post('/script-runs', data),
  // 0.213 (§208): the reviewer signs an independent review with their passkey on the approval signer's page.
  startReviewAttestation: (versionId: string) => api.post(`/script-runs/versions/${encodeURIComponent(versionId)}/review-attestation`),
  recordReviewAttestation: (versionId: string) => api.post(`/script-runs/versions/${encodeURIComponent(versionId)}/review-attestation/record`),
  // 0.213 (§208): signer allowlist entries the portal has no record of (Platform Admins; read only), and revoking one.
  orphans: () => api.get('/script-runs/allowlist/orphans'),
  revokeOrphan: (allowlistId: string, reason: string) => api.post(`/script-runs/allowlist/orphans/${encodeURIComponent(allowlistId)}/revoke`, { reason }),
};

// ─── v0.58: automation schedules (docs/automation.md) ───────────────────────
// Proposed here, approved on the approval signer with passkeys (or, in direct
// mode, active at once), and every run signed there under the policy. There
// is no approve route. Create, resume and revoke ask for a fresh sign-in
// (automation.policy); pause never does.
export type AutomationRecurrenceInput =
  | { kind: 'hourly'; everyHours: number; minute: number; windowMinutes: number; timezone: string }
  | PolicyWindowInputLite;
type PolicyWindowInputLite =
  | { days: string[]; start: string; end: string; timezone: string }
  | { kind: 'monthly'; week: string; weekday: string; offsetDays: number; start: string; end: string; timezone: string }
  | { kind: 'monthly'; day: number; start: string; end: string; timezone: string };
export type AutomationOfflineInput = { mode: 'run_when_online' } | { mode: 'skip_if_offline' } | { mode: 'expire_after'; hours: number };
export interface AutomationCreateInput {
  businessId: string; name: string; reason: string;
  task: { kind: 'script'; scriptVersionId: string; parameters: Record<string, ScriptArgument>; timeoutMinutes: number } | { kind: 'software'; entryId: string; operation: 'install' | 'uninstall' } | { kind: 'pve_discover' };
  targets: { kind: 'computers'; endpointIds: string[] } | { kind: 'group'; groupId: string; maxTargets: number };
  recurrence: AutomationRecurrenceInput; offline: AutomationOfflineInput; maxRunsPerOccurrence: number; supersedes?: string;
  /** 0.188 (§178): 90 days unless said otherwise; never expires only as the exception (step-up, audited, reviewed). */
  expiresInDays?: number; neverExpires?: true;
}
export const automationApi = {
  list: (businessId?: string | null) => api.get('/automation/schedules', bq(businessId)),
  // 0.191 (code scanning #178): an id from the address bar is one path segment, never a path.
  get: (id: string) => api.get(`/automation/schedules/${encodeURIComponent(id)}`),
  create: (body: AutomationCreateInput) => api.post('/automation/schedules', body),
  preview: (body: { recurrence: AutomationRecurrenceInput }) => api.post('/automation/schedules/preview', body),
  pause: (id: string, reason: string) => api.post(`/automation/schedules/${id}/pause`, { reason }),
  resume: (id: string) => api.post(`/automation/schedules/${id}/resume`),
  revoke: (id: string, reason: string) => api.post(`/automation/schedules/${id}/revoke`, { reason }),
  groups: (businessId: string) => api.get('/device-groups', { params: { businessId } }),
  /** 0.172 (§162): the next run as its author's request would be, and the last run per computer. Writes nothing. */
  runPreview: (id: string) => api.get(`/automation/schedules/${id}/preview`),
};

// 0.266 (§269): automatic remediation. Rules are approved on the approval
// signer; nothing here approves or runs anything. Creating a rule, going live
// and turning a customer on may answer STEP_UP_REQUIRED (automation.policy).
export interface RemediationCreateInput {
  businessId: string; name: string; reason: string;
  trigger: { monitorKey: string | null; kinds: string[]; minSeverity: 'INFO' | 'WARNING' | 'CRITICAL' };
  scope: { kind: 'business' } | { kind: 'site'; siteId: string } | { kind: 'group'; groupId: string } | { kind: 'computers'; endpointIds: string[] };
  workstationsOnly: boolean;
  task: { kind: 'spooler_start' } | { kind: 'service'; service: string; displayName: string; op: 'start' | 'restart' } | { kind: 'script'; scriptVersionId: string; parameters: Record<string, ScriptArgument>; timeoutMinutes: number };
  limits: { cooldownMinutes: number; maxAttemptsPerAlert: number; maxPerHour: number; maxPerDevicePerDay: number };
  verifyMinutes: number; expiresInDays: number;
}
export const remediationApi = {
  list: (businessId?: string | null) => api.get('/automation/remediation-rules', bq(businessId)),
  get: (id: string) => api.get(`/automation/remediation-rules/${encodeURIComponent(id)}`),
  create: (body: RemediationCreateInput) => api.post('/automation/remediation-rules', body),
  mode: (id: string, mode: 'dry_run' | 'live') => api.post(`/automation/remediation-rules/${encodeURIComponent(id)}/mode`, { mode }),
  revoke: (id: string, reason: string) => api.post(`/automation/remediation-rules/${encodeURIComponent(id)}/revoke`, { reason }),
  setEnabled: (businessId: string, enabled: boolean) => api.post('/automation/remediation-settings', { businessId, enabled }),
  forAlert: (alertId: string) => api.get(`/automation/remediation-attempts/alert/${encodeURIComponent(alertId)}`),
};

// 0.172 (§162): previews of an approved template (a catalog action) before
// anyone requests it. A preview creates no plan, asks the signer to sign
// nothing and writes nothing.
export type TemplatePreviewBody =
  | { actionId: string; version: number; endpointIds: string[]; params?: Record<string, unknown> }
  | { actionId: string; version: number; groupId: string; businessId: string; params?: Record<string, unknown> };
export const templatesApi = {
  preview: (body: TemplatePreviewBody) => api.post('/templates/preview', body),
};

// 0.172 (§162): Administration → Effective permissions. Read only: a
// Platform Admin about anyone, a Business Owner about their own customer's people.
export const effectivePermissionsApi = {
  people: (businessId: string) => api.get('/admin/effective-permissions/people', { params: { businessId } }),
  explain: (q: { userId: string; businessId: string; siteId?: string; endpointId?: string }) => api.get('/admin/effective-permissions', { params: q }),
  matrix: (q: { businessId: string; siteId?: string; endpointId?: string }) => api.get('/admin/effective-permissions/matrix', { params: q }),
};

// 0.172 (§162): install detection, off by default. Switching it on may ask
// to confirm it is you (ai.installdetect); switching it off never does.
export const installDetectApi = {
  settings: () => api.get('/install-detection/settings'),
  set: (enabled: boolean) => api.put('/install-detection/settings', { enabled }),
  device: (endpointId: string) => api.get(`/endpoints/${endpointId}/install-observations`),
};

// Restart windows (0.60): a business's, a device group's and one computer's.
// Setting a window, or removing a group's or computer's own setting (so it
// inherits one), needs fresh authentication (restart.window; the interceptor
// prompts and retries). "No automatic restarts" and removing a business's
// window never do. A window is approved on the approval signer, never here.
export type RestartWindowBody =
  | { mode: 'window'; rule: 'if_required' | 'always'; window: PolicyWindowInput; ignoreRemoteSession?: true; priority?: number; reason?: string; expiresInDays?: number; neverExpires?: true }
  | { mode: 'off'; priority?: number; reason?: string };
// 0.117 (§111): blackout windows. The portal holds updates, software
// deployment rings and scheduled plans during one; ending one early may ask
// to confirm it is you (patching.blackout).
export const blackoutsApi = {
  list: (businessId: string) => api.get('/patching/blackouts', { params: { businessId } }),
  create: (body: { businessId: string | null; name: string; startsAt: string; endsAt: string }) => api.post('/patching/blackouts', body),
  end: (id: string) => api.post(`/patching/blackouts/${encodeURIComponent(id)}/end`),
};

// 0.169 (§159): KB holds. Setting one may ask to confirm it is you
// (patching.kbhold); ending one early never does. The effective patch policy
// of one device is a read (computers:view).
export type KbHoldScope = 'endpoint' | 'group' | 'site' | 'customer';
export const kbHoldsApi = {
  list: (businessId: string) => api.get('/patching/kb-holds', { params: { businessId } }),
  affected: (id: string) => api.get(`/patching/kb-holds/${encodeURIComponent(id)}/affected`),
  create: (body: { businessId: string; scope: KbHoldScope; targetId: string | null; kb: string; reason: string; expiresInDays: number }) => api.post('/patching/kb-holds', body),
  end: (id: string) => api.post(`/patching/kb-holds/${encodeURIComponent(id)}/end`),
  effective: (endpointId: string) => api.get(`/endpoints/${encodeURIComponent(endpointId)}/effective-patch-policy`),
};

// 0.258 (§260): the Linux update inventory, approval rules and package approvals.
// Reading needs View devices; requesting, deciding and the rules are decided by the server.
export type LinuxDecisionAction = 'request' | 'approve' | 'deny' | 'defer';
export interface LinuxItemRef { endpointId: string; name: string; arch: string; version: string }
/** 0.260 (§262): Linux maintenance schedules: policies, assignments, the calendar and one device's effective schedule. */
/**
 * 0.277 (§283, §284): the Linux patching overview across the customers this
 * person sees: compliance, reboots, rings, Proxmox rollouts, backups, failed
 * steps, notices and the maintenance calendar. The report's CSV and print view
 * are recorded in the audit log by the server before they are sent.
 */
export const linuxOverviewApi = {
  summary: (businessId?: string) => api.get('/linux-overview/summary', { params: businessId ? { businessId } : {} }),
  calendar: (businessId: string | undefined, days: number) => api.get('/linux-overview/calendar', { params: { days, ...(businessId ? { businessId } : {}) } }),
  notices: (businessId?: string) => api.get('/linux-overview/notices', { params: businessId ? { businessId } : {} }),
  printReport: (businessId?: string) => api.get('/linux-overview/report', { params: { format: 'json', purpose: 'print', ...(businessId ? { businessId } : {}) } }),
};

export const linuxMaintenanceApi = {
  templates: () => api.get('/linux-maintenance/templates'),
  list: (businessId: string) => api.get('/linux-maintenance/policies', { params: { businessId } }),
  create: (body: { businessId: string; name: string; schedule: unknown }) => api.post('/linux-maintenance/policies', body),
  update: (id: string, body: { name: string; schedule: unknown; revision: number }) => api.put(`/linux-maintenance/policies/${encodeURIComponent(id)}`, body),
  remove: (id: string, revision: number) => api.post(`/linux-maintenance/policies/${encodeURIComponent(id)}/delete`, { revision }),
  // 0.304: send the schedule to the approval signer (two other approvers approve it there).
  sign: (id: string) => api.post(`/linux-maintenance/policies/${encodeURIComponent(id)}/sign`),
  setTimezone: (businessId: string, timezone: string | null) => api.put('/linux-maintenance/timezone', { businessId, timezone }),
  assign: (body: { businessId: string; targetKind: string; targetId: string; mode: 'assign' | 'exclude'; policyId: string | null; priority: number | null }) => api.post('/linux-maintenance/assignments', body),
  unassign: (id: string) => api.delete(`/linux-maintenance/assignments/${encodeURIComponent(id)}`),
  calendar: (businessId: string, days = 14) => api.get('/linux-maintenance/calendar', { params: { businessId, days } }),
  device: (endpointId: string) => api.get(`/endpoints/${encodeURIComponent(endpointId)}/linux-maintenance`),
};

/** 0.261 (§263): Linux reboots, service restarts, the reboot policy and Linux deployment rings.
 * (0.261 named it linuxMaintenanceApi too; renamed linuxRebootsApi at batch 11's integration.) */
export const linuxRebootsApi = {
  device: (endpointId: string) => api.get(`/endpoints/${encodeURIComponent(endpointId)}/linux-reboot`),
  reboot: (endpointId: string, body: { basis: 'required' | 'authorized'; reason: string; overrideLimits?: boolean; ignoreSessions?: boolean }) => api.post(`/endpoints/${encodeURIComponent(endpointId)}/linux-reboot`, body),
  restart: (endpointId: string, body: { units: string[]; reason: string }) => api.post(`/endpoints/${encodeURIComponent(endpointId)}/linux-services/restart`, body),
  policy: (businessId: string) => api.get('/linux-updates/reboot-policy', { params: { businessId } }),
  setPolicy: (body: { businessId: string; policy: unknown; revision: number | null }) => api.put('/linux-updates/reboot-policy', body),
  reboots: (businessId: string) => api.get('/linux-updates/reboots', { params: { businessId } }),
  resolve: (id: string, note: string) => api.post(`/linux-updates/reboots/${encodeURIComponent(id)}/resolve`, { note }),
  deployments: (businessId: string) => api.get('/linux-updates/deployments', { params: { businessId } }),
  createDeployment: (body: unknown) => api.post('/linux-updates/deployments', body),
  deployment: (id: string) => api.get(`/linux-updates/deployments/${encodeURIComponent(id)}`),
  advance: (id: string) => api.post(`/linux-updates/deployments/${encodeURIComponent(id)}/advance`),
  pause: (id: string, reason: string) => api.post(`/linux-updates/deployments/${encodeURIComponent(id)}/pause`, { reason }),
  resume: (id: string, reason: string) => api.post(`/linux-updates/deployments/${encodeURIComponent(id)}/resume`, { reason }),
  cancel: (id: string, reason: string) => api.post(`/linux-updates/deployments/${encodeURIComponent(id)}/cancel`, { reason }),
};

/** 0.275 (§278–§280): Proxmox VE clusters, rolling node maintenance and containers (LXC Method B). */
export const proxmoxApi = {
  clusters: (businessId: string) => api.get('/proxmox/clusters', { params: { businessId } }),
  cluster: (id: string) => api.get(`/proxmox/clusters/${encodeURIComponent(id)}`),
  discover: (endpointId: string, reason: string) => api.post(`/endpoints/${encodeURIComponent(endpointId)}/proxmox/discover`, { reason }),
  createRollout: (clusterId: string, body: { policy: unknown; reason: string }) => api.post(`/proxmox/clusters/${encodeURIComponent(clusterId)}/rollouts`, body),
  rollout: (id: string) => api.get(`/proxmox/rollouts/${encodeURIComponent(id)}`),
  resume: (id: string, note: string) => api.post(`/proxmox/rollouts/${encodeURIComponent(id)}/resume`, { note }),
  cancel: (id: string, note: string) => api.post(`/proxmox/rollouts/${encodeURIComponent(id)}/cancel`, { note }),
  guest: (id: string) => api.get(`/proxmox/guests/${encodeURIComponent(id)}`),
  ctScan: (id: string, reason: string) => api.post(`/proxmox/guests/${encodeURIComponent(id)}/scan`, { reason }),
  ctPreview: (id: string, reason: string) => api.post(`/proxmox/guests/${encodeURIComponent(id)}/preview`, { reason }),
  ctRestart: (id: string, reason: string) => api.post(`/proxmox/guests/${encodeURIComponent(id)}/restart`, { reason }),
  ctInstall: (txnId: string, reason: string) => api.post(`/proxmox/ct-txns/${encodeURIComponent(txnId)}/install`, { reason }),
  link: (id: string, endpointId: string | null) => api.post(`/proxmox/guests/${encodeURIComponent(id)}/link`, { endpointId }),
  // 0.276 (§281, §282): a cluster's backup policy, and a snapshot of a guest before patching.
  setBackupPolicy: (clusterId: string, body: { policy: unknown; reason: string }) => api.post(`/proxmox/clusters/${encodeURIComponent(clusterId)}/backup-policy`, body),
  snapshot: (id: string, reason: string) => api.post(`/proxmox/guests/${encodeURIComponent(id)}/snapshot`, { reason }),
  // 0.311 (§317): a container's rule and window (scan and preview only), or null to clear it.
  setCtPolicy: (id: string, body: { policy: unknown; reason: string }) => api.post(`/proxmox/guests/${encodeURIComponent(id)}/ct-policy`, body),
};

export const linuxUpdatesApi = {
  endpoint: (endpointId: string) => api.get(`/endpoints/${encodeURIComponent(endpointId)}/linux-updates`),
  forgetKey: (endpointId: string) => api.post(`/endpoints/${encodeURIComponent(endpointId)}/linux-updates/forget-key`),
  pending: (businessId: string) => api.get('/linux-updates/pending', { params: { businessId } }),
  templates: () => api.get('/linux-updates/rule-templates'),
  rules: (businessId: string) => api.get('/linux-updates/rules', { params: { businessId } }),
  setRules: (body: { businessId: string; rules: unknown; revision: number | null }) => api.put('/linux-updates/rules', body),
  decide: (body: { action: LinuxDecisionAction; items: LinuxItemRef[]; reason: string; until?: string; kernel?: true }) => api.post('/linux-updates/decisions', body),
  revoke: (body: { ids: string[]; reason: string }) => api.post('/linux-updates/revoke', body),
};

// 0.259 (§261, pm.linux-package-actions): the Linux management worker's
// package actions. Every request becomes a signed plan through the approval
// signer (scan and refresh need one approver, download and install two);
// nothing here runs anything by itself.
export interface LinuxPkgRef { name: string; arch: string; version: string }
export interface LinuxControl { available: boolean; why: string | null }
export interface LinuxTxnOp { op: 'upgrade' | 'install'; name: string; arch: string; from: string | null; to: string; approved?: boolean }
export interface LinuxTxnRepo { id: string; origin: string; signed: boolean }
export interface LinuxPkgResult {
  kind: 'scan' | 'preview' | 'verify' | 'refresh' | 'download' | 'install';
  reason?: string | null; detail?: string | null;
  scan: { scannedAt: string; posted: boolean; postError: string | null; updates: number; errors: string[] } | null;
  refresh: { ok: boolean | null; at: string | null; repos: { repo: string; ok: boolean | null; error: string | null }[]; errors: string[] } | null;
  manifest: unknown | null;
  manifestSha256: string | null;
  downloadBytes: number | null;
  changes: string[];
  preflight: { code: string; message: string }[];
  before: { name: string; arch: string; version: string | null }[];
  after: { name: string; arch: string; version: string | null }[];
  packages: { name: string; arch: string; want: string; installed: string | null; ok: boolean | null }[];
  verified: boolean | null; verifiedBy: 'package-db' | 'package-cache' | null;
  rebootRequired: boolean | null; restartServices: string[] | null;
  recovery: { state: 'interrupted' | 'failed'; procedure: string } | null;
  bandwidth: { requestedKBps: number | null; applied: boolean; note: string | null } | null;
  lockWaitedSec: number | null;
}
export interface LinuxOffer { ok: boolean; why: string | null }
export interface LinuxTxnView {
  id: string; endpointId: string; device: string;
  kind: 'scan' | 'refresh' | 'preview' | 'verify' | 'download' | 'install';
  status: string;
  job: { id: string; status: string; approvalUrl: string | null; targetStatus: string | null; notBefore: string; notAfter: string };
  createdAt: string; completedAt: string | null; requestedBy: string | null; requestReason: string;
  downloadOnly: boolean; manifestSha256: string | null; kernel: boolean; previewOfId: string | null;
  preview: { ops: LinuxTxnOp[]; dependencies: number; repos: LinuxTxnRepo[]; downloadBytes: number | null; kernel: boolean; pm: string; os: { id: string; versionId: string }; unapproved: string[] } | null;
  result: (Partial<LinuxPkgResult> & { reason?: string | null; detail?: string | null }) | null;
  offers: { install: LinuxOffer; download: LinuxOffer; retry: LinuxOffer; verify: LinuxOffer };
}
export type LinuxControlName = 'scan' | 'refresh' | 'preview' | 'download' | 'install' | 'verify' | 'software';
export interface LinuxPackagesView {
  linux: boolean;
  controls: Record<LinuxControlName, LinuxControl>;
  eligible: { count: number; packages: (LinuxPkgRef & { kernel: boolean; security: boolean | null })[] };
  transactions: LinuxTxnView[];
  maxPackages: number;
}
export const linuxPackagesApi = {
  endpoint: (endpointId: string) => api.get(`/endpoints/${encodeURIComponent(endpointId)}/linux-packages`),
  scan: (endpointId: string, body: { reason: string }) => api.post(`/endpoints/${encodeURIComponent(endpointId)}/linux-packages/scan`, body),
  refresh: (endpointId: string, body: { reason: string }) => api.post(`/endpoints/${encodeURIComponent(endpointId)}/linux-packages/refresh`, body),
  preview: (endpointId: string, body: { reason: string; downloadOnly: boolean; select: 'all_eligible' | { packages: LinuxPkgRef[] } }) =>
    api.post(`/endpoints/${encodeURIComponent(endpointId)}/linux-packages/preview`, body),
  install: (txnId: string, body: { reason: string; bandwidthKBps: number | null; windowHours?: number }) => api.post(`/linux-packages/transactions/${encodeURIComponent(txnId)}/install`, body),
  download: (txnId: string, body: { reason: string; bandwidthKBps: number | null }) => api.post(`/linux-packages/transactions/${encodeURIComponent(txnId)}/download`, body),
  verify: (txnId: string, body: { reason: string }) => api.post(`/linux-packages/transactions/${encodeURIComponent(txnId)}/verify`, body),
  retry: (txnId: string, body: { reason: string }) => api.post(`/linux-packages/transactions/${encodeURIComponent(txnId)}/retry`, body),
  transaction: (txnId: string) => api.get(`/linux-packages/transactions/${encodeURIComponent(txnId)}`),
  history: (endpointId: string, params: { name?: string; arch?: string } = {}) => api.get(`/endpoints/${encodeURIComponent(endpointId)}/linux-packages/history`, { params }),
  /** 0.315 (pm.linux-new-package-install): install or remove one package at its exact edition (two approvers). */
  software: (endpointId: string, body: { operation: 'install' | 'uninstall'; name: string; edition: string; reason: string }) =>
    api.post(`/endpoints/${encodeURIComponent(endpointId)}/linux-packages/software`, body),
  forCustomer: (businessId: string) => api.get('/linux-packages/transactions', { params: { businessId } }),
  previewMany: (body: { businessId: string; endpointIds: string[]; reason: string; downloadOnly: boolean }) => api.post('/linux-packages/preview-many', body),
};

// 0.124 (§117): security finding exceptions. Listing needs security:view;
// granting and ending need security:configure. Granting may ask to confirm it
// is you (security.exception); ending never does.
// 0.141 (§133): a customer's security score weights. Reading needs security:view;
// saving needs security:configure over the whole customer and may answer
// 403 STEP_UP_REQUIRED (security.weights). There is no delete: the defaults
// back is a new revision.
export const securityScoreWeightsApi = {
  get: (customerId?: string) => api.get('/security/score-weights', { params: customerId ? { customerId } : {} }),
  set: (body: { customerId?: string; expectedRevision: number } & ({ categories: Record<string, number>; criticalCap: number } | { default: true })) => api.put('/security/score-weights', body),
};

// 0.149 (§141): fixes a PSA asked for through the public API. A record only: read and dismiss, never act.
export const securityRemediationApi = {
  list: (params: { endpointId?: string; state?: 'open' | 'dismissed' | 'resolved' | 'all' }) => api.get('/security/remediation-requests', { params }),
  dismiss: (id: string) => api.post(`/security/remediation-requests/${encodeURIComponent(id)}/dismiss`),
};
export const securityExceptionsApi = {
  list: (params: Record<string, string | number>) => api.get('/security/exceptions', { params }),
  create: (body: { findingId: string; scope: 'endpoint' | 'group' | 'customer'; groupId?: string; reason: string; expiresInDays: number }) => api.post('/security/exceptions', body),
  revoke: (id: string) => api.post(`/security/exceptions/${encodeURIComponent(id)}/revoke`),
};

// 0.143 (§135, sec.vuln-exceptions): vulnerability exceptions. Listing needs
// security:view; granting and ending need security:configure. Granting may ask
// to confirm it is you (vulnerability.exception) and, for a CVE that is or may
// be known exploited, an explicit acknowledgement; ending never asks.
export const vulnExceptionsApi = {
  list: (params: Record<string, string | number>) => api.get('/security/vulnerability-exceptions', { params }),
  create: (body: { endpointId: string; cve: string; source: 'windows_update' | 'build_match'; scope: 'endpoint' | 'group' | 'customer'; groupId?: string; reason: string; expiresInDays: number; acknowledgeKev?: boolean }) =>
    api.post('/security/vulnerability-exceptions', body),
  revoke: (id: string) => api.post(`/security/vulnerability-exceptions/${encodeURIComponent(id)}/revoke`),
};

// 0.132 (§124): security event webhooks. Every route needs security:configure.
// Creating and changing may answer 403 STEP_UP_REQUIRED (security.webhook);
// switching off, deleting and Send test never do. Nothing returns a URL or a secret.
export const securityWebhooksApi = {
  list: (params: Record<string, string> = {}) => api.get('/security/webhooks', { params }),
  deliveries: (id: string) => api.get(`/security/webhooks/${encodeURIComponent(id)}/deliveries`),
  create: (body: { customerId?: string; url: string; secret: string; events: string[]; label?: string; enabled?: boolean }) => api.post('/security/webhooks', body),
  update: (id: string, body: { url?: string; secret?: string; events?: string[]; label?: string | null; enabled?: boolean }) => api.patch(`/security/webhooks/${encodeURIComponent(id)}`, body),
  remove: (id: string) => api.delete(`/security/webhooks/${encodeURIComponent(id)}`),
  test: (id: string) => api.post(`/security/webhooks/${encodeURIComponent(id)}/test`),
  // 0.134 (sec.webhooks-replay): a final delivery back in the queue, as a new attempt series.
  resend: (id: string, deliveryId: string) => api.post(`/security/webhooks/${encodeURIComponent(id)}/deliveries/${encodeURIComponent(deliveryId)}/resend`),
};

// 0.127 (§120): security policies in audit mode. Reading needs security:view;
// creating, revising and assigning need security:configure and may ask to
// confirm it is you (security.policy); removing an assignment never does.
export type SecurityPolicyDoc = { schema: number; settings: { control: string; value: 'required' | 'not_required' }[] };
export type SecurityPolicyAssignInput = { scope: string; customerId?: string; siteId?: string; groupId?: string; endpointId?: string; value?: string; exclude?: boolean; startsAt?: { local: string; timeZone: string }; endsAt?: { local: string; timeZone: string } };
// 0.269 (§272): Security → Application control. Reading needs security:view
// (the events also computers:event_logs); changing the rule set needs
// security:configure for the whole customer and may ask to confirm it is you
// (appcontrol.rules).
export const appControlApi = {
  overview: (customerId?: string) => api.get('/security/application-control', { params: customerId ? { customerId } : {} }),
  saveRuleSet: (body: { customerId?: string; collections: string[]; auditDays: number }) => api.put('/security/application-control/rule-set', body),
  addRule: (body: { customerId?: string; row: Record<string, unknown> }) => api.post('/security/application-control/rules', body),
  ruleFromEvent: (body: { endpointId: string; key: string; kind: 'publisher' | 'hash' }) => api.post('/security/application-control/rules/from-event', body),
  removeRule: (ruleId: string) => api.delete(`/security/application-control/rules/${encodeURIComponent(ruleId)}`),
};
export const securityPoliciesApi = {
  catalog: () => api.get('/security/policies/catalog'),
  list: (params: Record<string, string>) => api.get('/security/policies', { params }),
  get: (id: string) => api.get(`/security/policies/${encodeURIComponent(id)}`),
  compliance: (params: Record<string, string>) => api.get('/security/policies/compliance', { params }),
  effective: (endpointId: string) => api.get(`/security/policies/devices/${encodeURIComponent(endpointId)}/effective`),
  exportRevision: (id: string, n: number) => api.get(`/security/policies/${encodeURIComponent(id)}/revisions/${n}/export`),
  create: (body: { name: string; customerId?: string; document: SecurityPolicyDoc; reason: string }) => api.post('/security/policies', body),
  revise: (id: string, body: { document: SecurityPolicyDoc; reason: string }) => api.post(`/security/policies/${encodeURIComponent(id)}/revisions`, body),
  assign: (id: string, body: SecurityPolicyAssignInput) => api.post(`/security/policies/${encodeURIComponent(id)}/assignments`, body),
  unassign: (assignmentId: string) => api.post(`/security/policies/assignments/${encodeURIComponent(assignmentId)}/remove`),
};

// 0.170 (§160): security policy rollouts, audit mode. A preview writes nothing; a change wider than one device waits for a second person.
export type SecurityPolicyChange =
  | { kind: 'revision'; document?: SecurityPolicyDoc; toRevision?: number; rollbackOf?: string }
  | ({ kind: 'assignment'; pilotGroupId?: string } & SecurityPolicyAssignInput);
export const securityPolicyRolloutsApi = {
  list: (policyId: string) => api.get('/security/policy-rollouts', { params: { policyId } }),
  get: (id: string) => api.get(`/security/policy-rollouts/${encodeURIComponent(id)}`),
  preview: (policyId: string, change: SecurityPolicyChange) => api.post('/security/policy-rollouts/preview', { policyId, change }),
  propose: (policyId: string, change: SecurityPolicyChange, reason: string) => api.post('/security/policy-rollouts', { policyId, change, reason }),
  approve: (id: string) => api.post(`/security/policy-rollouts/${encodeURIComponent(id)}/approve`, {}),
  decline: (id: string) => api.post(`/security/policy-rollouts/${encodeURIComponent(id)}/decline`, {}),
  widen: (id: string, body: { startsAt?: { local: string; timeZone: string }; endsAt?: { local: string; timeZone: string } } = {}) => api.post(`/security/policy-rollouts/${encodeURIComponent(id)}/widen`, body),
  rollback: (id: string) => api.post(`/security/policy-rollouts/${encodeURIComponent(id)}/rollback`, {}),
};

// 0.188 (§178): never-expiring signed policies and their reviews. Recording a
// review asks to confirm it is you (policy.neverexpire, on by default).
export type PolicyReviewKind = 'patch_policy' | 'patch_series' | 'automation_policy';
export const policyReviewsApi = {
  list: (businessId?: string | null) => api.get('/policy-reviews', bq(businessId)),
  reviewed: (kind: PolicyReviewKind, id: string) => api.post(`/policy-reviews/${kind}/${encodeURIComponent(id)}/reviewed`, {}),
};

export const restartWindowsApi = {
  business: (businessId: string) => api.get(`/restart-windows/businesses/${encodeURIComponent(businessId)}`),
  setBusiness: (businessId: string, body: RestartWindowBody) => api.put(`/restart-windows/businesses/${encodeURIComponent(businessId)}`, body),
  clearBusiness: (businessId: string) => api.delete(`/restart-windows/businesses/${encodeURIComponent(businessId)}`, { data: {} }),
  setGroup: (businessId: string, groupId: string, body: RestartWindowBody) => api.put(`/restart-windows/businesses/${encodeURIComponent(businessId)}/groups/${encodeURIComponent(groupId)}`, body),
  clearGroup: (businessId: string, groupId: string) => api.delete(`/restart-windows/businesses/${encodeURIComponent(businessId)}/groups/${encodeURIComponent(groupId)}`, { data: {} }),
  computer: (endpointId: string) => api.get(`/restart-windows/computers/${encodeURIComponent(endpointId)}`),
  setComputer: (endpointId: string, body: RestartWindowBody) => api.put(`/restart-windows/computers/${encodeURIComponent(endpointId)}`, body),
  clearComputer: (endpointId: string) => api.delete(`/restart-windows/computers/${encodeURIComponent(endpointId)}`, { data: {} }),
  bulk: (endpointIds: string[], mode: 'off' | 'inherit') => api.post('/restart-windows/computers/bulk', { endpointIds, mode }),
};

// Mobile devices (0.80 Tablet): iOS, iPadOS and Android read from an MDM
// provider. Read-only, mobile:view. "Requires setup" until a provider is
// connected; no real provider can be connected yet.
export const mobileApi = {
  setup: () => api.get('/mobile-devices/setup'),
  list: (params: { platform?: string; ownership?: string; compliance?: string; enrollment?: string; search?: string; page?: number; pageSize?: number }) =>
    api.get('/mobile-devices', { params }),
  get: (id: string) => api.get(`/mobile-devices/${encodeURIComponent(id)}`),
  commands: (id: string) => api.get(`/mobile-devices/${encodeURIComponent(id)}/commands`),
  /** 0.86 (§95): lock, start or stop lost mode. mobile:act; asks for fresh authentication when mdm.act asks. */
  send: (id: string, body: { kind: 'lock' | 'lost_mode_start' | 'lost_mode_stop'; message?: string; phoneNumber?: string }) =>
    api.post(`/mobile-devices/${encodeURIComponent(id)}/commands`, body),
};

/**
 * Administration → Mobile device setup (0.83 Beacon): the own MDM's setup wizard,
 * Platform Admin only. Every write but a delete asks for fresh
 * authentication when mdm.setup asks. Nothing here reaches Apple or Google.
 */
export const mdmSetupApi = {
  view: () => api.get('/mdm/setup'),
  csr: () => api.get('/mdm/setup/apple/push-csr'),
  checklist: (platform: 'apple' | 'android', items: string[]) => api.put('/mdm/setup/checklist', { platform, items }),
  signingRoute: (route: string) => api.put('/mdm/setup/apple/signing-route', { route }),
  generateKey: (replace = false) => api.post('/mdm/setup/apple/push-key', replace ? { replace: true } : {}),
  deleteKey: () => api.delete('/mdm/setup/apple/push-key'),
  vendor: (body: { certificate: string; privateKey: string; chain: string; passphrase?: string }) => api.put('/mdm/setup/apple/vendor', body),
  deleteVendor: () => api.delete('/mdm/setup/apple/vendor'),
  signRequest: () => api.post('/mdm/setup/apple/push-request'),
  pushCert: (body: { certificate: string; appleAccount: string }) => api.put('/mdm/setup/apple/push-certificate', body),
  replacePushCert: (body: { certificate: string; appleAccount: string; currentTopic: string; acknowledgeReenroll: true }) => api.post('/mdm/setup/apple/push-certificate/replace', body),
  deletePushCert: () => api.delete('/mdm/setup/apple/push-certificate'),
  androidKey: (keyFile: string) => api.put('/mdm/setup/android/service-account', { keyFile }),
  deleteAndroidKey: () => api.delete('/mdm/setup/android/service-account'),
  // 0.84 Harbor (step 6): the device CA's public certificates and the profile signer.
  deviceCa: (body: { root: string; intermediates?: string }) => api.put('/mdm/setup/apple/device-ca', body),
  deleteDeviceCa: () => api.delete('/mdm/setup/apple/device-ca'),
  profileSigner: (body: { certificate: string; privateKey: string; passphrase?: string; chain?: string }) => api.put('/mdm/setup/apple/profile-signer', body),
  deleteProfileSigner: () => api.delete('/mdm/setup/apple/profile-signer'),
  // 0.85 Mooring (step 4): the device quota Google granted, recorded by hand.
  androidQuota: (devices: number | null) => api.put('/mdm/setup/android/quota', { devices }),
};

/** 0.84 Harbor: Rem0te's own Apple MDM — one-time enrollment links and enrolled devices (Platform Admin). */
export const mdmAppleApi = {
  links: () => api.get('/mdm/apple/links'),
  createLink: (body: { businessId: string; expiresInMinutes?: number }) => api.post('/mdm/apple/links', body),
  revokeLink: (id: string) => api.delete(`/mdm/apple/links/${encodeURIComponent(id)}`),
  devices: () => api.get('/mdm/apple/devices'),
};

/**
 * 0.85 Mooring: Rem0te as the EMM for Android (Platform Admin) — the
 * connection test, a business's enterprise sign-up, the default policy and
 * one-time enrollment tokens. The server calls Google; the browser never does.
 */
export const mdmAndroidApi = {
  view: () => api.get('/mdm/android'),
  test: () => api.post('/mdm/android/test', {}),
  signup: (businessId: string) => api.post('/mdm/android/signup', { businessId }),
  policy: (businessId: string) => api.post(`/mdm/android/enterprises/${encodeURIComponent(businessId)}/policy`, {}),
  token: (body: { businessId: string; personalUsage: 'allowed' | 'disallowed'; expiresInMinutes?: number }) => api.post('/mdm/android/enrollment-tokens', body),
};

/**
 * A ClientSt0r remote launch link (0.158, contract revision 3, P6), opened in
 * the console. Good only for the person it was issued for; it connects to
 * nothing. Connect on the computer's page is the ordinary Connect.
 */
export const integrationLaunchApi = {
  get: (id: string) => api.get(`/integration-launches/${encodeURIComponent(id)}`),
  open: (id: string) => api.post(`/integration-launches/${encodeURIComponent(id)}/open`),
};
