import { createHash } from 'node:crypto';
import { z } from 'zod';
import { canonicalJson } from '../integration/crypto';
import { APPROVALS_REQUIRED, MAX_RING_TARGETS, MAX_WINDOW_HOURS, PACKAGE_ID_RE, SHA256_RE, SOFTWARE_INSTALL, SOFTWARE_VERSION_RE, SoftwareParams, type Plan } from './catalog';
import { MAX_POLICY_DAYS, MAX_RING_ATTEMPTS, PolicyComputer, PolicyWindow, describePolicyWindow, expiryMsOf, expiryProblem, expiryUntil, nextOccurrence, occurrenceAt } from './patch-policy';

/**
 * Curated third-party update policies on the approval signer (0.317, §328,
 * pm.third-party-signed-policy; the owner's decisions of 2026-12-28 and
 * 2026-12-29).
 *
 * Shared, as code, by the portal and the approval signer, like
 * patch-policy.ts. Pure: no clock but the one passed in, no I/O.
 *
 * Two things live here.
 *
 * The curated version feed (`rem0te-curated-versions/1`): for each curated
 * application, the version third-party patching installs, the SHA-256 of
 * each architecture's installer, the winget-pkgs manifest's SHA-256 and the
 * catalog's detection rule. The release owner publishes it in the signed
 * update chain (thirdparty/curated-versions.json); rem0te-release refuses an
 * application, winget id or rule that is not the curated catalog's. The
 * signer verifies it against its own pinned root of that chain
 * (approval-signer/tuf.ts) and never takes a version or hash from anywhere
 * else.
 *
 * The policy document (`rem0te-third-party-policy/1`): one customer, the
 * curated application ids it updates (each with its days after a version is
 * first seen), the exact devices of each ring (bound to their enrolled
 * identity), the days between rings and the maintenance window. Two people on
 * the roster approve it once — exactly the Windows patch policy's quorum, or
 * activated at admission in direct mode exactly as a Windows patch policy
 * is. Revision-checked by the portal, revocable, expiring or "never".
 *
 * After that, `evaluateThirdPartyPlan` decides each plan: the signer signs it
 * only if the application is in the document and in the feed, the version,
 * hash, detection rule and manifest are the feed's, the window and ring order
 * hold, the days have passed since the signer first saw the version, and
 * every device is in the ring the plan names, of the document's customer.
 * Anything else is refused with its own code, and the portal falls back to an
 * ordinary plan that waits for its approvers.
 */

export const CURATED_FEED_TARGET = 'thirdparty/curated-versions.json';
export const CURATED_FEED_SCHEMA = 'rem0te-curated-versions/1';
/** A feed expires at most this long after it is issued (rem0te-release says the same). */
export const MAX_FEED_DAYS = 45;
export const MAX_FEED_BYTES = 256 * 1024;
const CLOCK_SKEW_MS = 5 * 60_000;

const CuratedId = z.string().regex(/^[a-z0-9][a-z0-9-]{1,47}$/);
const Hex64 = z.string().regex(SHA256_RE);
const Version = z.string().regex(SOFTWARE_VERSION_RE);
const Iso = z.string().datetime();

export const FeedDetection = z.union([
  z.object({ kind: z.literal('display_name'), name: z.string().min(1).max(120), match: z.enum(['exact', 'prefix']) }).strict(),
  z.object({ kind: z.literal('uninstall_key'), key: z.string().min(1).max(128) }).strict(),
]);
export const FEED_ARCHITECTURES = ['x64', 'x86', 'arm64'] as const;
export const FeedInstaller = z.object({
  architecture: z.enum(FEED_ARCHITECTURES),
  sha256: Hex64,
  url: z.string().max(500).regex(/^https:\/\//).optional(),
}).strict();
export const FeedApp = z.object({
  id: CuratedId,
  wingetId: z.string().max(128).regex(PACKAGE_ID_RE),
  version: Version,
  /** The version the detection rule must read after the install; the package version for every rule that reads it. */
  detectionVersion: Version,
  manifestSha256: Hex64,
  detection: FeedDetection,
  installers: z.array(FeedInstaller).min(1).max(3),
}).strict();
export type FeedApp = z.infer<typeof FeedApp>;
export const CuratedFeed = z.object({
  schema: z.literal(CURATED_FEED_SCHEMA),
  /** Rises with every publish; the signer refuses a lower one (rollback). */
  sequence: z.number().int().min(1).max(2 ** 40),
  issuedAt: Iso,
  expiresAt: Iso,
  catalogVersion: z.string().min(1).max(32),
  apps: z.array(FeedApp).min(1).max(100),
}).strict();
export type CuratedFeed = z.infer<typeof CuratedFeed>;

/** Rules a schema cannot say: dates, uniqueness. The curated catalog itself is the release tool's and the portal's to check. */
export function feedProblem(f: CuratedFeed, now: Date): { code: string; message: string } | null {
  const iss = Date.parse(f.issuedAt), exp = Date.parse(f.expiresAt);
  if (!(exp > iss) || exp - iss > MAX_FEED_DAYS * 86_400_000) return { code: 'feed_invalid', message: `A feed expires after it is issued and at most ${MAX_FEED_DAYS} days later.` };
  if (iss > now.getTime() + CLOCK_SKEW_MS) return { code: 'feed_invalid', message: 'The feed is dated in the future.' };
  if (now.getTime() >= exp) return { code: 'feed_expired', message: 'The curated version feed has expired; the release owner publishes a new one.' };
  if (new Set(f.apps.map((a) => a.id)).size !== f.apps.length) return { code: 'feed_invalid', message: 'An application is listed twice.' };
  for (const a of f.apps) {
    if (new Set(a.installers.map((i) => i.architecture)).size !== a.installers.length) return { code: 'feed_invalid', message: `${a.id}: an architecture is listed twice.` };
  }
  return null;
}

/** The plan's detection rule for this feed entry: the catalog's rule, at least the version the feed names. */
export function feedDetection(a: FeedApp): Record<string, string> {
  return { ...a.detection, compare: 'gte', version: a.detectionVersion };
}

/** A version's deployment id: the same on every device and ring, so the signer's ledger keeps ring order per version. */
export function deploymentIdFor(appId: string, version: string): string {
  return createHash('sha256').update(`rem0te-third-party-deployment-v1\n${appId}@${version}`).digest('hex').slice(0, 32);
}

// ── The policy document ─────────────────────────────────────────────────────

export const TP_POLICY_SCHEMA = 'rem0te-third-party-policy/1';
export const TP_POLICY_DIGEST_PREFIX = 'rem0te-third-party-policy-v1\n';
export const TP_POLICY_SIGNING_PREFIX = 'rem0te-third-party-policy-approved-v1\n';
/** How long a proposed policy waits for its approvals (as a Windows patch policy). */
export const TP_POLICY_PROPOSAL_DAYS = 7;
export const MAX_TP_RINGS = 5;
export const MAX_TP_APPS = 20;
export const MAX_TP_AFTER_DAYS = 60;
export const MAX_TP_RING_DAYS = 14;

const Id = z.string().regex(/^[A-Za-z0-9_-]{8,64}$/);
export const TpApp = z.object({ id: CuratedId, afterDays: z.number().int().min(0).max(MAX_TP_AFTER_DAYS) }).strict();
export const TpPolicyDoc = z.object({
  schema: z.literal(TP_POLICY_SCHEMA),
  policyId: z.string().regex(/^[a-f0-9]{32}$/),
  /** The portal's revision of this customer's policy: a change is a new document, and the one it replaces is revoked. */
  revision: z.number().int().min(1).max(1_000_000),
  name: z.string().min(3).max(120),
  businessId: Id,
  businessName: z.string().max(120),
  apps: z.array(TpApp).min(1).max(MAX_TP_APPS),
  rings: z.array(z.array(PolicyComputer).min(1).max(MAX_RING_TARGETS)).min(1).max(MAX_TP_RINGS),
  ringDays: z.number().int().min(0).max(MAX_TP_RING_DAYS),
  window: PolicyWindow,
  createdAt: Iso,
  expiresAt: Iso.optional(),
  expiry: z.literal('never').optional(),
  createdBy: z.object({ userId: Id, name: z.string().max(120) }).strict(),
  reason: z.string().min(3).max(500),
}).strict();
export type TpPolicyDoc = z.infer<typeof TpPolicyDoc>;
export type TpStatus = 'AWAITING_APPROVAL' | 'ACTIVE' | 'REJECTED' | 'REVOKED' | 'EXPIRED';
export interface TpApproval { userId: string; name: string; role: 'approver' | 'customer'; credentialSha256: string; at: string }

export function tpPolicyDigest(doc: TpPolicyDoc): string {
  return createHash('sha256').update(TP_POLICY_DIGEST_PREFIX).update(canonicalJson(doc)).digest('hex');
}
export function tpPolicySigningBytes(doc: TpPolicyDoc, approvals: TpApproval[]): Buffer {
  return Buffer.from(TP_POLICY_SIGNING_PREFIX + canonicalJson({ digest: tpPolicyDigest(doc), approvals }), 'utf8');
}

/** Rules a schema cannot say. Checked by the portal before it proposes, and by the signer before it admits. */
export function validateTpPolicyDoc(doc: TpPolicyDoc, now: Date): { ok: true } | { ok: false; reason: string; message: string } {
  if (new Set(doc.apps.map((a) => a.id)).size !== doc.apps.length) return { ok: false, reason: 'bad_apps', message: 'An application is listed twice.' };
  const all = doc.rings.flat();
  if (new Set(all.map((c) => c.endpointId)).size !== all.length || new Set(all.map((c) => c.rustdeskId)).size !== all.length) return { ok: false, reason: 'bad_rings', message: 'A device can be in one ring only.' };
  const ex = expiryProblem(doc, now, MAX_POLICY_DAYS, 'policy');
  if (ex) return { ok: false, ...ex };
  if (Date.parse(doc.createdAt) > now.getTime() + CLOCK_SKEW_MS) return { ok: false, reason: 'bad_created', message: 'The policy is dated in the future.' };
  if (!nextOccurrence(now, doc.window, expiryUntil(doc))) return { ok: false, reason: 'window_never_opens', message: 'The maintenance window never opens before the policy expires.' };
  return { ok: true };
}

/**
 * The quorum: exactly a Windows patch policy's (patch-policy.ts policyQuorum).
 * Two distinct approvers who are not its author, plus a customer sign-off when
 * the business requires one; in direct mode none, and a policy activated that
 * way stops counting the moment the business leaves direct mode.
 */
export function tpQuorum(doc: TpPolicyDoc, approvals: TpApproval[], customerSignoff: boolean, direct = false): boolean {
  if (direct) return !customerSignoff;
  const approvers = new Set(approvals.filter((a) => a.role === 'approver' && a.userId !== doc.createdBy.userId).map((a) => a.userId));
  if (approvers.size < APPROVALS_REQUIRED.high) return false;
  if (customerSignoff && !approvals.some((a) => a.role === 'customer' && a.userId !== doc.createdBy.userId && !approvers.has(a.userId))) return false;
  return true;
}

// ── The signer's decision ───────────────────────────────────────────────────

/** One plan the signer signed under a third-party policy, on the signer's own disk. */
export interface TpLedgerEntry {
  jobId: string; deploymentId: string; appId: string; version: string; ring: number;
  signedAt: string; notBefore: string; notAfter: string; endpointIds: string[]; planSha256: string;
}
export interface TpPolicyState {
  doc: TpPolicyDoc; digest: string; status: TpStatus; approvals: TpApproval[];
  /** Did this signer's signature over (doc, approvals) verify with its own key? */
  signatureValid: boolean; revokedAt: string | null; ledger: TpLedgerEntry[];
}
/** The feed as this signer verified it, and when it first saw each version (its own clock). */
export interface TpFeedState {
  doc: CuratedFeed;
  timestampExpires: string;
  targetsExpires: string;
  firstSeen: Record<string, string>;
}
export type TpDecision = { ok: true; app: FeedApp; ring: number } | { ok: false; code: string; message: string };
const no = (code: string, message: string): TpDecision => ({ ok: false, code, message });

/**
 * Is this plan inside the policy and the feed? Every refusal is a distinct
 * code: each is a different thing a compromised portal might try. Nothing
 * here reads the portal's index, inventory or catalog.
 */
export function evaluateThirdPartyPlan(
  s: TpPolicyState, feed: TpFeedState | null, r: { plan: Plan; policyDigest: string },
  opts: { now: Date; customerSignoff: boolean; direct?: boolean },
): TpDecision {
  const { doc } = s, p = r.plan, now = opts.now;
  // The policy's own standing, as a Windows patch policy's.
  if (s.revokedAt || s.status === 'REVOKED') return no('policy_revoked', 'This policy was revoked; nothing more is signed under it.');
  if (!s.signatureValid) return no('policy_signature_invalid', 'The stored policy does not verify against this signer\'s key.');
  if (tpPolicyDigest(doc) !== s.digest || r.policyDigest !== s.digest) return no('policy_digest_mismatch', 'The policy digest does not match the approved policy.');
  const exp = expiryMsOf(doc);
  if (exp === null) return no('expiry_unknown', 'The policy\'s expiry is not one this signer knows; nothing is signed under it.');
  if (now.getTime() >= exp) return no('policy_expired', 'This policy has expired. Approve a new one.');
  if (s.status !== 'ACTIVE') return no('policy_not_active', `This policy is ${s.status.toLowerCase().replace(/_/g, ' ')}.`);
  if (!tpQuorum(doc, s.approvals, false, opts.direct === true)) return no('policy_not_approved', 'This policy does not carry two approvals from people other than its author (a policy activated in direct mode stops counting when the business leaves direct mode).');
  if (!tpQuorum(doc, s.approvals, opts.customerSignoff, opts.direct === true)) return no('policy_mismatch', 'This business now requires customer sign-off, which this policy was not approved with. Approve a new policy.');
  if (Date.parse(p.window.notAfter) > exp) return no('policy_expired', 'The plan would run past the policy\'s expiry.');

  // The feed: verified, unexpired, and its chain fresh (a frozen chain signs nothing).
  if (!feed) return no('feed_missing', 'The approval signer holds no verified curated version feed; nothing is signed under a third-party policy until the release owner publishes one.');
  const fp = feedProblem(feed.doc, now);
  if (fp) return no(fp.code, fp.message);
  if (now.getTime() >= Date.parse(feed.timestampExpires) || now.getTime() >= Date.parse(feed.targetsExpires)) return no('feed_stale', 'The update repository\'s metadata this signer last verified has expired; the feed is not trusted until it is verified again.');

  // The action and its parameters.
  if (p.action.id !== SOFTWARE_INSTALL.id || p.action.version !== SOFTWARE_INSTALL.version) return no('action_not_in_policy', 'A third-party policy signs curated installs (windows.software.install@1) only.');
  const params = SoftwareParams.safeParse(p.params);
  if (!params.success) return no('params_not_allowed', 'The plan\'s parameters are not a software install\'s.');
  const d = p.display;
  if (!d?.policy || d.policy.id !== doc.policyId || d.policy.digest !== s.digest) return no('bad_display', 'The plan must name this policy.');
  if (!d.software || d.software.hashSource !== 'winget_pkgs') return no('bad_display', 'The plan must name its catalog entry, pinned from winget-pkgs.');
  if (p.requestedBy.userId !== doc.createdBy.userId) return no('requester_mismatch', 'A policy plan is requested on behalf of the policy\'s author.');

  // The application: in the feed, and in the document.
  const pid = params.data.packageId.toLowerCase();
  const app = feed.doc.apps.find((a) => a.wingetId.toLowerCase() === pid);
  if (!app) return no('app_not_in_feed', `${params.data.packageId} is not in the curated version feed.`);
  const mine = doc.apps.find((a) => a.id === app.id);
  if (!mine) return no('app_not_in_policy', `${app.id} is not an application this policy updates.`);

  // The version, the hash, the rule and the manifest: the feed's, never the portal's choice.
  if (params.data.version !== app.version) return no('version_not_feed', `The feed names ${app.id} ${app.version}; the plan asks for ${params.data.version}.`);
  if (!app.installers.some((i) => i.sha256 === params.data.installerSha256)) return no('hash_not_feed', `The installer SHA-256 is not one the feed names for ${app.id} ${app.version}.`);
  if (canonicalJson(params.data.detection) !== canonicalJson(feedDetection(app))) return no('detection_not_feed', 'The detection rule is not the curated catalog\'s at the feed\'s version.');
  if (d.software.manifestSha256 !== app.manifestSha256) return no('manifest_not_feed', 'The winget-pkgs manifest is not the one the feed names.');

  // When.
  const nb = new Date(p.window.notBefore), na = new Date(p.window.notAfter);
  const occ = occurrenceAt(nb, doc.window);
  if (!occ || na > occ.end) return no('outside_window', `The plan must run inside the policy's maintenance window (${describePolicyWindow(doc.window)}).`);
  if (nb.getTime() < now.getTime() - CLOCK_SKEW_MS) return no('outside_window', 'The plan starts in the past.');
  if (na.getTime() - nb.getTime() > MAX_WINDOW_HOURS * 3_600_000) return no('outside_window', 'A plan runs for at most 24 hours.');

  // Which ring, and which devices: the document's customer, the approved identities.
  const dep = d.deployment;
  if (!dep || dep.id !== deploymentIdFor(app.id, app.version) || dep.rings !== doc.rings.length || dep.ring < 0 || dep.ring >= doc.rings.length) return no('ring_out_of_order', 'The plan names a ring or deployment this policy does not have.');
  const ring = dep.ring;
  const allowed = new Map(doc.rings[ring].map((c) => [c.endpointId, c]));
  for (const t of p.targets) {
    const c = allowed.get(t.endpointId);
    if (!c || t.businessId !== doc.businessId || t.rustdeskId !== c.rustdeskId || t.deviceSecretSha256 !== c.deviceSecretSha256) {
      return no('computer_not_in_policy', `${t.hostname} is not in ring ${ring} of this policy, or is not the device that was approved (its customer or enrolled identity differs).`);
    }
  }

  // The days, from when this signer first saw the version in a verified feed.
  const first = feed.firstSeen[`${app.id}@${app.version}`];
  if (!first) return no('not_due', 'This signer has not recorded when it first saw this version.');
  const due = Date.parse(first) + (mine.afterDays + ring * doc.ringDays) * 86_400_000;
  if (now.getTime() < due) return no('not_due', `Ring ${ring} of ${app.id} ${app.version} is due from ${new Date(due).toISOString()}.`);

  // Ring order and repeats, from this signer's own ledger.
  const led = s.ledger.filter((e) => e.deploymentId === dep.id);
  if (ring > 0 && !led.some((e) => e.ring === ring - 1)) return no('ring_out_of_order', `Ring ${ring - 1} of ${app.id} ${app.version} has not been signed yet.`);
  for (const t of p.targets) {
    const mineT = led.filter((e) => e.endpointIds.includes(t.endpointId));
    if (mineT.some((e) => Date.parse(e.notAfter) > now.getTime())) return no('already_signed', `${t.hostname} already has a plan for ${app.id} ${app.version} whose window is open.`);
    if (mineT.length >= MAX_RING_ATTEMPTS) return no('retry_limit', `${t.hostname} has had ${mineT.length} plans for ${app.id} ${app.version} under this policy.`);
  }
  return { ok: true, app, ring };
}
