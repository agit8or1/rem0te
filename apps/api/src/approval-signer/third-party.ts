/**
 * Curated third-party update policies on the approval signer (0.317, §328,
 * pm.third-party-signed-policy; the owner's decisions of 2026-12-28 and
 * 2026-12-29).
 *
 * A policy (actions/third-party-policy-doc.ts) is approved here once, by the
 * same roster, passkeys and quorum as a Windows patch policy, or activated at
 * admission in direct mode exactly as a Windows patch policy is. After that
 * this process signs a ring plan under it on its own, with the policy's
 * approvers as the plan's, but only if evaluateThirdPartyPlan finds it inside
 * the document and the curated version feed this process verified itself
 * (tuf.ts, from the root its operator pinned). Revocation is an act on this
 * process and is one-way.
 *
 * Pure apart from the signing key: no HTTP, no clock but the one passed in.
 */
import { createHash, createPublicKey, sign as edSign, verify as edVerify, type KeyObject } from 'node:crypto';
import { DIRECT } from '../actions/catalog';
import {
  CURATED_FEED_TARGET, CuratedFeed, MAX_FEED_BYTES, TP_POLICY_PROPOSAL_DAYS, TpPolicyDoc, evaluateThirdPartyPlan, feedProblem, tpPolicyDigest, tpPolicySigningBytes, tpQuorum, validateTpPolicyDoc,
  type TpApproval, type TpFeedState, type TpLedgerEntry, type TpStatus,
} from '../actions/third-party-policy-doc';
import { expiryMsOf } from '../actions/patch-policy';
import { Refused, admitPlan, credentialSha256, policyFor, signJob, type Decision, type JobRecord, type Policy, type Role, type RosterMember } from './core';
import { TufRefused, verifyTufChain, type TufVersions } from './tuf';

export interface TpRecord {
  policyId: string;
  status: TpStatus;
  doc: TpPolicyDoc;
  digest: string;
  decisions: Decision[];
  signature: string | null;
  kid: string | null;
  revokedAt: string | null;
  revokedBy: 'portal' | 'operator' | null;
  revokeReason: string | null;
  /** Activated at admission because the business was in direct mode; it carries no approvals. */
  direct?: true;
  ledger: TpLedgerEntry[];
  refusals: { at: string; jobId: string; code: string; message: string }[];
  createdAt: string;
  updatedAt: string;
}

export function admitThirdPartyPolicy(raw: unknown, now: Date): { doc: TpPolicyDoc; digest: string } {
  const parsed = TpPolicyDoc.safeParse(raw);
  if (!parsed.success) throw new Refused('invalid_policy', parsed.error.issues.slice(0, 3).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
  const v = validateTpPolicyDoc(parsed.data, now);
  if (!v.ok) throw new Refused(v.reason, v.message);
  return { doc: parsed.data, digest: tpPolicyDigest(parsed.data) };
}

export function tpRolesFor(m: RosterMember, doc: TpPolicyDoc): Role[] {
  if (m.disabled) return [];
  const out: Role[] = [];
  if (m.approve.includes('*') || m.approve.includes(doc.businessId)) out.push('approver');
  if (m.customer.includes(doc.businessId)) out.push('customer');
  return out;
}

export const tpApprovalsOf = (r: Pick<TpRecord, 'decisions'>): TpApproval[] =>
  r.decisions.filter((d) => d.decision === 'approve').map((d) => ({ userId: d.userId, name: d.name, role: d.role, credentialSha256: d.credentialSha256, at: d.at }));

export function effectiveTpStatus(r: TpRecord, now: Date): TpStatus {
  if (r.revokedAt) return 'REVOKED';
  if (r.status === 'REJECTED') return 'REJECTED';
  { const exp = expiryMsOf(r.doc); if (exp === null || now.getTime() >= exp) return 'EXPIRED'; }
  if (r.status === 'AWAITING_APPROVAL' && now.getTime() >= Date.parse(r.createdAt) + TP_POLICY_PROPOSAL_DAYS * 86_400_000) return 'EXPIRED';
  return r.status;
}

export function recordTpDecision(r: TpRecord, m: RosterMember, role: Role, decision: 'approve' | 'reject', now: Date, customerSignoff: boolean): TpStatus {
  const st = effectiveTpStatus(r, now);
  if (st !== 'AWAITING_APPROVAL') throw new Refused('not_awaiting', `this third-party policy is ${st.toLowerCase().replace(/_/g, ' ')}`);
  if (!tpRolesFor(m, r.doc).includes(role)) throw new Refused('not_authorized', `this passkey is not on the roster as ${role} for this business`);
  if (m.userId === r.doc.createdBy.userId) throw new Refused('requester_cannot_approve', 'the person who proposed the policy cannot approve it');
  if (r.decisions.some((d) => d.userId === m.userId)) throw new Refused('already_decided', 'each person decides once; a second approval must come from someone else');
  r.decisions.push({ userId: m.userId, name: m.name, role, decision, credentialSha256: credentialSha256(m), at: now.toISOString() });
  r.updatedAt = now.toISOString();
  if (decision === 'reject') { r.status = 'REJECTED'; return r.status; }
  return tpQuorum(r.doc, tpApprovalsOf(r), customerSignoff) ? 'ACTIVE' : 'AWAITING_APPROVAL';
}

export function signTpPolicy(r: TpRecord, k: { key: KeyObject; kid: string }, now: Date) {
  r.signature = edSign(null, tpPolicySigningBytes(r.doc, tpApprovalsOf(r)), k.key).toString('base64');
  r.kid = k.kid; r.status = 'ACTIVE'; r.updatedAt = now.toISOString();
}

export function verifyTpPolicy(r: TpRecord, publicKey: KeyObject): boolean {
  if (!r.signature) return false;
  try { return edVerify(null, tpPolicySigningBytes(r.doc, tpApprovalsOf(r)), publicKey, Buffer.from(r.signature, 'base64')); } catch { return false; }
}

/**
 * Decide a plan the portal proposes under a third-party policy. First the
 * ordinary admission (catalog, business mode and sign-off, software
 * revocations), then the document and the verified feed. On success the plan
 * is signed with the policy's approvers as its approvers (none in direct
 * mode), and the ledger records it.
 */
export function signUnderThirdParty(
  r: TpRecord, feed: TpFeedState | null, raw: { plan?: unknown; policyDigest?: unknown }, k: { key: KeyObject; kid: string },
  business: Policy, now: Date, softwareRevoked: (entryId: string) => boolean,
): { job: JobRecord; entry: TpLedgerEntry } {
  const { plan, digest } = admitPlan(raw.plan, business, now, undefined, softwareRevoked);
  const biz = policyFor(business, r.doc.businessId);
  const decision = evaluateThirdPartyPlan({
    doc: r.doc, digest: r.digest, status: effectiveTpStatus(r, now), approvals: tpApprovalsOf(r),
    signatureValid: verifyTpPolicy(r, createPublicKey(k.key)), revokedAt: r.revokedAt, ledger: r.ledger,
  }, feed, { plan, policyDigest: typeof raw.policyDigest === 'string' ? raw.policyDigest : '' }, { now, customerSignoff: biz.customerSignoff, direct: biz.approval === DIRECT });
  if (!decision.ok) throw new Refused(decision.code, decision.message);
  const job: JobRecord = {
    jobId: plan.jobId, status: 'AWAITING_APPROVAL', plan, digest,
    decisions: r.decisions.filter((d) => d.decision === 'approve'), envelope: null, createdAt: now.toISOString(), updatedAt: now.toISOString(),
  };
  signJob(job, k, now);
  const planSha256 = createHash('sha256').update(Buffer.from(job.envelope!.plan, 'base64')).digest('hex');
  const entry: TpLedgerEntry = {
    jobId: plan.jobId, deploymentId: plan.display!.deployment!.id, appId: decision.app.id, version: decision.app.version, ring: decision.ring,
    signedAt: now.toISOString(), notBefore: plan.window.notBefore, notAfter: plan.window.notAfter, endpointIds: plan.targets.map((t) => t.endpointId), planSha256,
  };
  r.ledger.push(entry); r.updatedAt = now.toISOString();
  return { job, entry };
}

// ── The curated version feed, as this signer verified it ────────────────────

/** What the signer keeps about the update repository and the feed (store.ts writes it). */
export interface FeedStore {
  /** SHA-256 of the root the operator pinned (version 1). */
  pinnedSha256: string;
  versions: TufVersions | null;
  /** The newest root reached, base64 (the walk starts from it next time). */
  rootB64: string;
  feed: (TpFeedState & { sha256: string; acceptedAt: string; verifiedAt: string }) | null;
  /** The last refusal, for the operator and the portal's status. */
  lastRefusal: { at: string; code: string; message: string } | null;
}

/** A relayed chain from the portal: base64 of each file it serves. */
export interface FeedRelay { roots?: unknown; timestamp?: unknown; snapshot?: unknown; targets?: unknown; feed?: unknown }
const b64 = (v: unknown, what: string, max: number): Buffer => {
  if (typeof v !== 'string' || v.length > Math.ceil(max / 3) * 4 + 4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(v)) throw new Refused('invalid_relay', `${what} must be base64 of at most ${max} bytes`);
  return Buffer.from(v, 'base64');
};

/**
 * Verify a relayed chain and feed from the stored state, and return the new
 * state. A refusal throws and changes nothing: the feed this signer held
 * before stays, and keeps its own expiry.
 */
export function acceptFeed(st: FeedStore, relay: FeedRelay, now: Date): FeedStore {
  const roots = Array.isArray(relay.roots) ? relay.roots.slice(0, 32).map((r, i) => b64(r, `roots[${i}]`, 512 * 1024)) : [];
  const input = {
    roots, timestamp: b64(relay.timestamp, 'timestamp', 512 * 1024), snapshot: b64(relay.snapshot, 'snapshot', 512 * 1024), targets: b64(relay.targets, 'targets', 512 * 1024),
    target: { name: CURATED_FEED_TARGET, bytes: relay.feed == null ? Buffer.alloc(0) : b64(relay.feed, 'feed', MAX_FEED_BYTES) },
  };
  let v;
  try { v = verifyTufChain(Buffer.from(st.rootB64, 'base64'), input, st.versions, now); } catch (e) {
    if (e instanceof TufRefused) throw new Refused(`chain_${e.code}`, e.message);
    throw e;
  }
  const base: FeedStore = { ...st, versions: v.versions, rootB64: v.root.toString('base64'), lastRefusal: null };
  if (!v.target) {
    // Not published (or withdrawn): there is no feed, so nothing is signed under a policy.
    return { ...base, feed: null };
  }
  let doc: CuratedFeed;
  try {
    const p = CuratedFeed.safeParse(JSON.parse(v.target.toString('utf8')));
    if (!p.success) throw new Error(p.error.issues.slice(0, 2).map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
    doc = p.data;
  } catch (e) { throw new Refused('feed_invalid', `the signed feed is unreadable: ${(e as Error).message}`); }
  const fp = feedProblem(doc, now);
  if (fp) throw new Refused(fp.code, fp.message);
  const sha = createHash('sha256').update(v.target).digest('hex');
  const prev = st.feed;
  if (prev) {
    if (doc.sequence < prev.doc.sequence) throw new Refused('feed_rollback', `feed sequence ${doc.sequence} is older than the ${prev.doc.sequence} this signer accepted`);
    if (doc.sequence === prev.doc.sequence && sha !== prev.sha256) throw new Refused('feed_rollback', `feed sequence ${doc.sequence} was accepted with other contents; a new feed raises the sequence`);
    for (const a of doc.apps) {
      const was = prev.doc.apps.find((x) => x.id === a.id);
      if (was && compareVersions(a.version, was.version) < 0) throw new Refused('feed_rollback', `${a.id} ${a.version} is older than the ${was.version} in the feed this signer accepted`);
    }
  }
  const firstSeen: Record<string, string> = {};
  for (const a of doc.apps) {
    const key = `${a.id}@${a.version}`;
    firstSeen[key] = prev?.firstSeen[key] ?? now.toISOString();
  }
  return {
    ...base,
    feed: {
      doc, sha256: sha, firstSeen, timestampExpires: v.timestampExpires, targetsExpires: v.targetsExpires,
      acceptedAt: prev && prev.sha256 === sha ? prev.acceptedAt : now.toISOString(), verifiedAt: now.toISOString(),
    },
  };
}

/** Version order exactly as the agent's CompareVersions (segments on . - + _, empty is "0", numeric by value, others case-insensitively). */
export function compareVersions(a: string, b: string): number {
  const sa = a.split(/[.+_-]/), sb = b.split(/[.+_-]/);
  for (let i = 0; i < Math.max(sa.length, sb.length); i++) {
    const x = sa[i] || '0', y = sb[i] || '0';
    let c: number;
    if (/^[0-9]+$/.test(x) && /^[0-9]+$/.test(y)) {
      const ix = x.replace(/^0+/, ''), iy = y.replace(/^0+/, '');
      c = ix.length !== iy.length ? ix.length - iy.length : ix < iy ? -1 : ix > iy ? 1 : 0;
    } else { const lx = x.toLowerCase(), ly = y.toLowerCase(); c = lx < ly ? -1 : lx > ly ? 1 : 0; }
    if (c) return c < 0 ? -1 : 1;
  }
  return 0;
}

/** The feed a decision may use, or null: what the signer holds, whatever the portal last relayed. */
export function feedForDecision(st: FeedStore | null): TpFeedState | null {
  return st?.feed ? { doc: st.feed.doc, firstSeen: st.feed.firstSeen, timestampExpires: st.feed.timestampExpires, targetsExpires: st.feed.targetsExpires } : null;
}
