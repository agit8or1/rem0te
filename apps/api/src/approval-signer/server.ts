/**
 * The approval signer's two listeners (v0.26).
 *
 *   internal  (127.0.0.1 only; the portal):  POST /internal/v1/plans,
 *             GET /internal/v1/plans/:id, POST /internal/v1/plans/:id/cancel,
 *             GET /internal/v1/policy/:businessId|default (read only: the
 *             approval mode and customer sign-off are set by the CLI alone),
 *             GET /internal/v1/keys,
 *             GET/POST /internal/v1/pauses (v0.28: the portal may ADD a
 *             pause; nothing over HTTP clears one — that is the operator CLI),
 *             POST /internal/v1/scripts, GET /internal/v1/scripts/:id,
 *             POST /internal/v1/scripts/:id/revoke (v0.34: the portal may
 *             PROPOSE an allowlist entry and revoke one; it cannot add,
 *             approve or edit one),
 *             GET /internal/v1/revocations, POST /internal/v1/software/:entryId/revoke
 *             (v0.36: the signed revocation statement the portal relays to
 *             agents, and the one-way revocation of an archived catalog entry),
 *             POST /internal/v1/automations, GET /internal/v1/automations/:id,
 *             POST /internal/v1/automations/:id/revoke and /plans (0.58:
 *             automation policies — propose, mirror, revoke one-way, and ask
 *             for an occurrence's plan, which this process decides),
 *             POST /internal/v1/remediations, GET /internal/v1/remediations/:id,
 *             POST /internal/v1/remediations/:id/revoke and /plans (0.266,
 *             §269: automatic remediation rules — propose, mirror, revoke
 *             one-way, and ask for a remediation plan, which this process
 *             decides within the rule and its limits from its own ledger),
 *             POST /internal/v1/linux-schedules, GET /internal/v1/linux-schedules/:id,
 *             POST /internal/v1/linux-schedules/:id/revoke and /plans (0.304:
 *             signed Linux maintenance schedules — a plan under one is
 *             admitted only inside its window, and still needs its approvers),
 *             POST /internal/v1/third-party-policies, GET /internal/v1/third-party-policies/:id,
 *             POST /internal/v1/third-party-policies/:id/revoke and /plans
 *             (0.317, §328: curated third-party update policies — a plan under
 *             one is signed here only inside the document and the curated
 *             version feed this process verified itself),
 *             POST /internal/v1/curated-feed (0.317: the portal relays the
 *             update repository's metadata and the feed; this process
 *             verifies them from the root its operator pinned, or refuses),
 *             GET /internal/v1/curated-feed (what it holds, read only),
 *             POST /internal/v1/plans/:id/retries (0.116: a retry of a job
 *             whose approvers allowed retries, which this process decides),
 *             GET /internal/v1/approvers/:businessId (0.172: how many people
 *             could approve for that business, counts only, read only),
 *             GET /internal/v1/scripts (0.213: the allowlist entries, read
 *             only, no content), POST /internal/v1/script-reviews and
 *             GET /internal/v1/script-reviews/:id (0.213: ask for and read a
 *             reviewer's passkey attestation; nothing here attests)
 *   public   (behind the reverse proxy, on its OWN origin — not the
 *             portal's, so no script the portal serves can reach into it):
 *             GET /approve/:id, GET /approve/:id/state,
 *             POST /approve/:id/challenge, POST /approve/:id/decide,
 *             and the same four under /approve/policy/:id (0.32),
 *             /approve/script/:id (0.34) and /approve/automation/:id (0.58),
 *             and /approve/remediation/:id (0.266, §269),
 *             and /approve/linux-schedule/:id (0.304),
 *             and /approve/third-party/:id (0.317, §328),
 *             and /attest/script/:id (0.213: a reviewer's attestation),
 *             GET /enrol/:invite, POST /enrol/:invite/options and
 *             /enrol/:invite/register (0.220, §215: an approver creates a
 *             passkey under this signer's RP ID with the operator's one-time
 *             code; it reaches the roster only when the operator confirms
 *             it with the CLI. No internal route touches an invite.)
 *
 * The portal can propose and poll. It cannot decide: a decision is a passkey
 * assertion that this process verifies against its own roster.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { verifyAuthenticationResponse, verifyRegistrationResponse, type AuthenticationResponseJSON, type RegistrationResponseJSON } from '@simplewebauthn/server';
import { catalogEntry } from '../actions/catalog';
import {
  admitPlan, admitRetryAllowance, approvalDigest, approverCounts, signRetry, credentialSha256, webauthnChallenge, loadSigningKey, policyFor, recordDecision, Refused, rolesFor, signJob, keysDocument,
  admitPolicy, approvalsOf, effectivePolicyStatus, policyRolesFor, recordPolicyDecision, signPolicy, signUnderPolicy,
  deviceIdentity, deviceKeyChangedMessage, newPins, pinConflicts,
  allowlistDirect, admitScriptProposal, assertScriptAllowed, effectiveScriptStatus, recordScriptDecision, scriptRolesFor,
  assertSoftwareAllowed, mergeRevocations, revocationStatement, signRevocations, SOFTWARE_ENTRY_ID,
  admitAutomation, automationApprovalsOf, automationRolesFor, effectiveAutomationStatus, recordAutomationDecision, signAutomation, signUnderAutomation,
  admitReviewRequest, proposalIdentity, recordReviewAttestation, reviewAttestationDigest, reviewStatus, verifyReviewAttestation,
  assertContentRisk, highRiskMarkOf, contentRiskOf, assertRiskLowered, LIBRARY_AUTO_APPROVER_ID,
  enrolDigest, enrolUserHandle, fingerprint, inviteCodeMatches, inviteStatus, INVITE_MAX_FAILURES, rpIdProblem,
  type AttestedReview, type AutomationRecord, type Challenge, type JobRecord, type PolicyRecord, type Role, type ScriptAllowRecord, type ScriptReviewRecord,
} from './core';
import { isScriptRunAction, ScriptProposal, ScriptReviewRequest, sha256Hex } from '../actions/script-run';
import { neverDirectTask } from '../actions/automation-policy';
import { SignerStore } from './store';
import { admitRemediation, effectiveRemediationStatus, recordRemediationDecision, remediationApprovalsOf, remediationRolesFor, signRemediation, signUnderRemediation, type RemediationRecord } from './remediation';
import { admitLinuxSchedule, admitUnderLinuxSchedule, effectiveLinuxScheduleStatus, linuxScheduleApprovalsOf, linuxScheduleRolesFor, recordLinuxScheduleDecision, signLinuxSchedule, type LinuxScheduleRecord } from './linux-schedule';
import { acceptFeed, admitThirdPartyPolicy, effectiveTpStatus, feedForDecision, recordTpDecision, signTpPolicy, signUnderThirdParty, tpApprovalsOf, tpRolesFor, type FeedStore, type TpRecord } from './third-party';
import { renderApprovalPage, renderAutomationApprovalPage, renderLinuxScheduleApprovalPage, renderThirdPartyApprovalPage, renderRemediationApprovalPage, renderEnrolPage, renderPolicyApprovalPage, renderReviewAttestationPage, renderScriptApprovalPage } from './page';

export interface SignerConfig {
  dir: string;
  /** e.g. https://approve.example.com — the origin approvers' browsers load. */
  origin: string;
  rpId: string;
  publicPort: number;
  internalPort: number;
  host?: string;
  now?: () => Date;
}

const CHALLENGE_TTL_MS = 5 * 60_000;
const MAX_BODY = 64 * 1024;
/** A ring plan under a policy carries the previous ring's evidence: up to 25 computers. */
const MAX_POLICY_PLAN_BODY = 512 * 1024;
/** A proposed allowlist entry carries the script: up to 64 KiB, JSON-escaped. */
const MAX_SCRIPT_BODY = 512 * 1024;
const canonicalOf = (r: ScriptAllowRecord) => proposalIdentity(r.proposal);

function send(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}) {
  const text = typeof body === 'string' ? body : JSON.stringify(body);
  res.writeHead(status, {
    'content-type': typeof body === 'string' ? 'text/html; charset=utf-8' : 'application/json',
    'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer',
    ...headers,
  });
  res.end(text);
}
async function body(req: IncomingMessage, max = MAX_BODY): Promise<unknown> {
  const chunks: Buffer[] = []; let n = 0;
  for await (const c of req) { n += (c as Buffer).length; if (n > max) throw new Refused('too_large'); chunks.push(c as Buffer); }
  try { return chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}; } catch { throw new Refused('bad_json'); }
}
const fail = (res: ServerResponse, e: unknown) => {
  if (e instanceof Refused) return send(res, e.code === 'not_found' ? 404 : e.code === 'not_authorized' || e.code === 'requester_cannot_approve' ? 403 : 409, { error: e.code, message: e.message });
  console.error('[approval-signer]', e);
  return send(res, 500, { error: 'internal' });
};

/** Public view of a policy: what an approver needs, nothing about the roster. */
function policyView(r: PolicyRecord, now: Date) {
  return {
    policyId: r.policyId, status: effectivePolicyStatus(r, now), digest: r.digest, doc: r.doc,
    decisions: r.decisions.map((d) => ({ name: d.name, role: d.role, decision: d.decision, at: d.at })),
    revokedAt: r.revokedAt, revokeReason: r.revokeReason, signedPlans: r.ledger.length,
  };
}

/** Public view of an automation policy (0.58): what an approver needs, nothing about the roster. */
function automationView(r: AutomationRecord, now: Date) {
  return {
    policyId: r.policyId, status: effectiveAutomationStatus(r, now), digest: r.digest, doc: r.doc,
    decisions: r.decisions.map((d) => ({ name: d.name, role: d.role, decision: d.decision, at: d.at })),
    revokedAt: r.revokedAt, revokeReason: r.revokeReason, signedPlans: r.ledger.length,
  };
}

/** Public view of a remediation rule (0.266, §269): what an approver needs, nothing about the roster. */
function remediationView(r: RemediationRecord, now: Date) {
  return {
    ruleId: r.ruleId, status: effectiveRemediationStatus(r, now), digest: r.digest, doc: r.doc,
    decisions: r.decisions.map((d) => ({ name: d.name, role: d.role, decision: d.decision, at: d.at })),
    revokedAt: r.revokedAt, revokeReason: r.revokeReason, signedPlans: r.ledger.length,
  };
}

/** Public view of a signed Linux maintenance schedule (0.304): what an approver needs, nothing about the roster. */
function linuxScheduleView(r: LinuxScheduleRecord, now: Date) {
  return {
    scheduleId: r.scheduleId, status: effectiveLinuxScheduleStatus(r, now), digest: r.digest, doc: r.doc,
    decisions: r.decisions.map((d) => ({ name: d.name, role: d.role, decision: d.decision, at: d.at })),
    revokedAt: r.revokedAt, revokeReason: r.revokeReason, plans: r.ledger.length,
  };
}

/** Public view of a curated third-party update policy (0.317, §328): what an approver needs, nothing about the roster. */
function thirdPartyView(r: TpRecord, now: Date) {
  return {
    policyId: r.policyId, status: effectiveTpStatus(r, now), digest: r.digest, doc: r.doc,
    decisions: r.decisions.map((d) => ({ name: d.name, role: d.role, decision: d.decision, at: d.at })),
    revokedAt: r.revokedAt, revokeReason: r.revokeReason, signedPlans: r.ledger.length,
  };
}

/** What the signer holds of the curated version feed: versions, dates and the applications, nothing else. */
function feedView(st: FeedStore | null, pinned: boolean, now: Date) {
  const f = st?.feed ?? null;
  const fresh = !!f && now.getTime() < Date.parse(f.doc.expiresAt) && now.getTime() < Date.parse(f.timestampExpires) && now.getTime() < Date.parse(f.targetsExpires);
  return {
    pinnedRoot: pinned, pinnedSha256: st?.pinnedSha256 ?? null, versions: st?.versions ?? null,
    feed: f ? {
      sequence: f.doc.sequence, issuedAt: f.doc.issuedAt, expiresAt: f.doc.expiresAt, catalogVersion: f.doc.catalogVersion, sha256: f.sha256,
      acceptedAt: f.acceptedAt, verifiedAt: f.verifiedAt, timestampExpires: f.timestampExpires, targetsExpires: f.targetsExpires, usable: fresh,
      apps: f.doc.apps.map((a) => ({ id: a.id, wingetId: a.wingetId, version: a.version, firstSeenAt: f.firstSeen[`${a.id}@${a.version}`] ?? null, architectures: a.installers.map((i) => i.architecture) })),
    } : null,
    lastRefusal: st?.lastRefusal ?? null,
  };
}

/** View of an allowlist entry. The content only where asked (the public page, for its approvers). */
function scriptView(r: ScriptAllowRecord, withContent: boolean) {
  // 0.213: the raw attestation stays on disk; the view says who it verified as.
  const { content, reviewAttestation: _raw, ...proposal } = r.proposal;
  return {
    id: r.id, status: effectiveScriptStatus(r), contentSha256: r.contentSha256, definitionSha256: r.definitionSha256,
    proposal: withContent ? { ...proposal, content } : proposal,
    reviewAttested: r.reviewAttestedBy ? { name: r.reviewAttestedBy.name, credential: r.reviewAttestedBy.credentialSha256.slice(0, 16) } : null,
    // 0.216 (§211): high risk by this signer's own judgement, when the portal's label said less.
    signerHighRisk: r.signerHighRisk ?? null,
    riskLowered: r.riskLowered ?? null,
    decisions: r.decisions.map((d) => ({ name: d.name, role: d.role, decision: d.decision, at: d.at })),
    revokedAt: r.revokedAt, revokedBy: r.revokedBy, revokeReason: r.revokeReason, createdAt: r.createdAt,
  };
}

/** 0.213 (§208): a review request, as its reviewer's page and the portal see it. The content only where asked. */
function reviewView(r: ScriptReviewRecord, now: Date, withContent: boolean) {
  const { content, ...request } = r.request;
  return {
    id: r.id, status: reviewStatus(r, now), contentSha256: r.contentSha256, versionId: r.request.versionId, expiresAt: r.expiresAt,
    request: withContent ? { ...request, content } : request,
    attested: r.attestation ? { name: r.attestation.name, at: r.attestation.at, credential: r.attestation.credentialSha256.slice(0, 16) } : null,
  };
}

/** One allowlist entry in the internal listing (0.213, §208): what it is and its state. No content, nothing about the roster. */
function listedScript(r: ScriptAllowRecord) {
  const p = r.proposal;
  return {
    id: r.id, status: effectiveScriptStatus(r), direct: r.direct === true, contentSha256: r.contentSha256, definitionSha256: r.definitionSha256,
    scriptId: p.scriptId, versionId: p.versionId, name: p.name, version: p.version, businessId: p.businessId, businessName: p.businessName, risk: p.risk,
    reviewedBy: p.reviewedBy.userId, proposedBy: p.proposedBy.userId, reviewAttested: !!r.reviewAttestedBy,
    createdAt: r.createdAt, revokedAt: r.revokedAt, revokedBy: r.revokedBy,
  };
}
const LIST_LIMIT = 500;

/** Public view of a job: what an approver needs, nothing about the roster. */
function view(j: JobRecord) {
  const a = catalogEntry(j.plan.action.id, j.plan.action.version)!;
  return {
    jobId: j.jobId, status: j.status, digest: j.digest, plan: j.plan,
    action: { title: a.title, description: a.description, warnings: a.warnings, verification: a.verification, doesNotProve: a.doesNotProve, destructive: a.destructive, repeat: a.repeat },
    // 0.116: what the approvers allow by approving, and what was signed under it.
    retry: j.retry ?? null, retryOf: j.retryOf ?? null, retries: (j.retries ?? []).map((r) => ({ jobId: r.jobId, computers: r.endpointIds.length, signedAt: r.signedAt })),
    decisions: j.decisions.map((d) => ({ name: d.name, role: d.role, decision: d.decision, at: d.at })),
    linuxSchedule: j.linuxSchedule ? { name: j.linuxSchedule.name, digest: j.linuxSchedule.digest, phase: j.linuxSchedule.phase, zone: j.linuxSchedule.zone, segment: j.linuxSchedule.segment } : null,
  };
}

export function startSigner(cfg: SignerConfig): { internal: Server; pub: Server; close: () => Promise<void> } {
  const store = new SignerStore(cfg.dir);
  const k = loadSigningKey(store.keyPem());
  const now = () => (cfg.now ? cfg.now() : new Date());
  const host = cfg.host ?? '127.0.0.1';
  // 0.220 (§215): what this process serves under, for the operator CLI's
  // RP ID check; and a word about roster passkeys that can never sign here.
  store.saveRpConfig({ origin: cfg.origin, rpId: cfg.rpId, at: now().toISOString() });
  for (const m of store.roster().members) {
    const why = !m.disabled && m.rpId ? rpIdProblem(m.rpId, cfg.rpId) : null;
    if (why) console.warn(`[approval-signer] roster member ${m.userId} (${fingerprint(m)}): ${why}`);
  }
  seedScriptHistory();

  /**
   * 0.221 (§216): fill the per-script history once, from what this process
   * already holds, so a script made high before the upgrade is recognised:
   * its entries and review requests seen high, and the independent reviews of
   * versions below high (an attested review record, or an ACTIVE entry
   * admitted with a reviewer who is neither the automatic approver nor a
   * contributor: the rule entries were admitted under before 0.221), in the
   * order they happened.
   */
  function seedScriptHistory() {
    if (store.scriptHistorySeeded()) return;
    const remembered = (sha: string) => !!store.highRiskContent(sha);
    type Ev = { at: string; high: boolean; run: () => boolean };
    const evs: Ev[] = [];
    for (const id of store.scriptEntries()) {
      const e = store.scriptEntry(id);
      if (!e) continue;
      const p = e.proposal;
      const risk = contentRiskOf(p, remembered);
      if (risk.high || e.signerHighRisk) {
        evs.push({ at: e.createdAt, high: true, run: () => store.rememberScriptHigh({ scriptId: p.scriptId, versionId: p.versionId, version: p.version, contentSha256: e.contentSha256, basis: risk.basis ?? 'remembered', via: 'entry', at: e.createdAt }) });
      } else if (e.status === 'ACTIVE' && p.reviewedBy.userId !== LIBRARY_AUTO_APPROVER_ID && !p.contributors.some((c) => c.userId === p.reviewedBy.userId)) {
        evs.push({ at: e.createdAt, high: false, run: () => store.rememberScriptReview({ scriptId: p.scriptId, versionId: p.versionId, version: p.version, contentSha256: e.contentSha256, userId: e.reviewAttestedBy?.userId ?? p.reviewedBy.userId, requestId: e.reviewAttestedBy?.requestId ?? null, via: 'entry', at: e.createdAt }) });
      }
    }
    for (const id of store.scriptReviews()) {
      const r = store.scriptReview(id);
      if (!r) continue;
      const risk = contentRiskOf(r.request, remembered);
      if (risk.high) {
        evs.push({ at: r.createdAt, high: true, run: () => store.rememberScriptHigh({ scriptId: r.request.scriptId, versionId: r.request.versionId, version: r.request.version, contentSha256: r.contentSha256, basis: risk.basis!, via: 'review_request', at: r.createdAt }) });
      } else if (r.attestation) {
        evs.push({ at: r.attestation.at, high: false, run: () => rememberScriptReview(r, r.attestation!.at) });
      }
    }
    // In the order they happened; at the same instant a high mark goes last (it is never covered by a review it ties with).
    evs.sort((a, b) => (Date.parse(a.at) - Date.parse(b.at)) || (Number(a.high) - Number(b.high)));
    let highs = 0, reviews = 0;
    for (const ev of evs) if (ev.run()) { if (ev.high) highs++; else reviews++; }
    store.markScriptHistorySeeded(now().toISOString(), highs, reviews);
    if (highs || reviews) console.log(`[approval-signer] per-script risk history filled from existing records: ${highs} high-risk version(s), ${reviews} independent review(s)`);
  }

  const expireIfDue = (j: JobRecord) => {
    if (j.status === 'AWAITING_APPROVAL' && Date.parse(j.plan.window.notAfter) <= now().getTime()) { j.status = 'EXPIRED'; store.saveJob(j); }
    return j;
  };

  const pins = (identity: string) => store.devicePin(identity);
  const softwareRevoked = (entryId: string) => !!store.softwareRevocation(entryId);
  /**
   * The signed revocation statement (v0.36), as of now: every revocation ever
   * published plus everything on disk, so it never shrinks. Signed fresh on
   * each request — asOf is what lets an agent tell it is at least as new as
   * a plan it is about to run.
   */
  const revocations = () => store.exclusive(() => {
    const prev = store.publishedRevocations();
    const set = mergeRevocations(prev, { scripts: store.scriptRevocations(), software: store.softwareRevocations() });
    if (!prev || set.scripts.length + set.software.length !== prev.scripts.length + prev.software.length) store.savePublishedRevocations(set);
    return signRevocations(revocationStatement(set, now()), k);
  });
  /** For the approval page: whether each computer's key is pinned already, new here, or not the pinned one. */
  const keyStatus = (r: PolicyRecord) => Object.fromEntries(r.doc.rings.flat().map((c) => {
    const pin = c.resultKey ? store.devicePin(deviceIdentity(c)) : null;
    return [c.endpointId, !c.resultKey ? 'none' : !pin ? 'first_sight' : pin.resultKey === c.resultKey ? `pinned ${pin.pinnedAt}` : 'changed'];
  }));
  const assertNotPaused = (businessId: string) => {
    const p = store.activePause(businessId);
    if (p) throw new Refused('paused', `the approval signer is paused${p.scope === 'business' ? ' for this business' : ''}: ${p.reason}`);
  };
  const remember = (r: PolicyRecord, jobId: string, e: Refused) => {
    r.refusals = [...r.refusals, { at: now().toISOString(), jobId, code: e.code, message: e.message.slice(0, 300) }].slice(-50);
    store.savePatchPolicy(r);
    console.log(`[approval-signer] refused a plan under policy ${r.policyId}: ${e.code} — ${e.message}`);
  };

  /** The roster member whose passkey made this assertion over this challenge, or a refusal. Records the counter. */
  async function verifiedMember(c: Challenge, assertion: AuthenticationResponseJSON | undefined) {
    const member = store.roster().members.find((x) => x.credentialId === assertion?.id);
    if (!member || !assertion) throw new Refused('not_authorized', 'this passkey is not on the approval roster');
    let v: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
    try {
      v = await verifyAuthenticationResponse({
        response: assertion, expectedChallenge: webauthnChallenge(c), expectedOrigin: cfg.origin, expectedRPID: cfg.rpId, requireUserVerification: true,
        credential: { id: member.credentialId, publicKey: new Uint8Array(Buffer.from(member.publicKey, 'base64url')), counter: Math.max(member.counter, store.counter(credentialSha256(member))) },
      });
    } catch (e) { throw new Refused('not_authorized', `passkey verification failed: ${(e as Error).message.slice(0, 120)}`); }
    if (!v.verified) throw new Refused('not_authorized', 'passkey verification failed');
    store.saveCounter(credentialSha256(member), v.authenticationInfo.newCounter);
    return member;
  }

  const pageHeaders = (nonce: string) => ({
    'content-security-policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; img-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'`,
    'x-frame-options': 'DENY',
  });

  /** The public approval pages for a policy: the same passkeys, roster and origin rules as a plan's. */
  async function publicPolicy(req: IncomingMessage, res: ServerResponse, id: string, sub: string | undefined) {
    const r = store.patchPolicy(id);
    if (!r) return send(res, 404, { error: 'not_found' });
    if (req.method === 'GET' && !sub) {
      const nonce = randomBytes(16).toString('base64');
      return send(res, 200, renderPolicyApprovalPage({ ...policyView(r, now()), keyStatus: keyStatus(r) }, nonce), pageHeaders(nonce));
    }
    if (req.method === 'GET' && sub === '/state') return send(res, 200, policyView(r, now()));
    if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
    if (req.headers.origin !== cfg.origin) throw new Refused('not_authorized', 'cross-origin request refused');
    const b = await body(req) as { decision?: string; role?: string; challengeId?: string; assertion?: AuthenticationResponseJSON };
    const p = store.activePause(r.doc.businessId);
    if (p) throw new Refused('paused', `approvals are paused${p.scope === 'business' ? ' for this business' : ''}: ${p.reason}`);
    if (sub === '/challenge') {
      const decision = b.decision === 'reject' ? 'reject' : b.decision === 'approve' ? 'approve' : null;
      const role = b.role === 'customer' ? 'customer' : b.role === 'approver' ? 'approver' : null;
      if (!decision || !role) throw new Refused('bad_request', 'decision and role are required');
      const st = effectivePolicyStatus(r, now());
      if (st !== 'AWAITING_APPROVAL') throw new Refused('not_awaiting', `this policy is ${st.toLowerCase().replace(/_/g, ' ')}`);
      const c: Challenge = { id: randomBytes(32).toString('base64url'), kind: 'policy', jobId: r.policyId, digest: r.digest, decision, role, expiresAt: new Date(now().getTime() + CHALLENGE_TTL_MS).toISOString(), used: false };
      store.saveChallenge(c);
      return send(res, 200, { challengeId: c.id, options: { challenge: webauthnChallenge(c), rpId: cfg.rpId, timeout: CHALLENGE_TTL_MS, userVerification: 'required', allowCredentials: [] } });
    }
    // /decide
    const out = await store.exclusive(async () => {
      const c = b.challengeId ? store.challenge(b.challengeId) : null;
      if (!c || c.kind !== 'policy' || c.jobId !== r.policyId) throw new Refused('bad_challenge');
      if (c.used) throw new Refused('challenge_used', 'this approval prompt was already used');
      if (Date.parse(c.expiresAt) <= now().getTime()) throw new Refused('challenge_expired');
      c.used = true; store.saveChallenge(c);
      const cur = store.patchPolicy(r.policyId)!;
      if (cur.digest !== c.digest) throw new Refused('plan_changed');
      const member = await verifiedMember(c, b.assertion);
      if (store.activePause(cur.doc.businessId)) throw new Refused('paused', 'approvals were paused while you decided');
      const status = recordPolicyDecision(cur, member, c.role as Role, c.decision, now(), policyFor(store.policy(), cur.doc.businessId).customerSignoff);
      if (status === 'ACTIVE') signPolicy(cur, k, now());
      store.savePatchPolicy(cur);
      // v0.34: approving the policy is what makes its result keys trusted; pin them.
      if (status === 'ACTIVE') for (const p of newPins(cur, pins, now())) store.pinDeviceKey(p);
      if (status === 'ACTIVE') console.log(`[approval-signer] policy ${cur.policyId} approved; plans inside it are now signed without further approval until ${cur.doc.expiresAt ?? 'it is revoked (it never expires)'}`);
      return { cur, member };
    });
    return send(res, 200, { ...policyView(out.cur, now()), you: { name: out.member.name, credential: credentialSha256(out.member).slice(0, 16), roles: policyRolesFor(out.member, out.cur.doc) } });
  }

  /** The public pages for an allowlist entry (0.34): the content itself, this process's hash of it, and passkey decisions. */
  async function publicScript(req: IncomingMessage, res: ServerResponse, id: string, sub: string | undefined) {
    const r = store.scriptEntry(id);
    if (!r) return send(res, 404, { error: 'not_found' });
    if (req.method === 'GET' && !sub) {
      const nonce = randomBytes(16).toString('base64');
      return send(res, 200, renderScriptApprovalPage(scriptView(r, true), nonce), pageHeaders(nonce));
    }
    if (req.method === 'GET' && sub === '/state') return send(res, 200, scriptView(r, true));
    if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
    if (req.headers.origin !== cfg.origin) throw new Refused('not_authorized', 'cross-origin request refused');
    const b = await body(req) as { decision?: string; challengeId?: string; assertion?: AuthenticationResponseJSON };
    const held = store.activePause(r.proposal.businessId);
    if (held) throw new Refused('paused', `approvals are paused${held.scope === 'business' ? ' for this business' : ''}: ${held.reason}`);
    if (sub === '/challenge') {
      const decision = b.decision === 'reject' ? 'reject' : b.decision === 'approve' ? 'approve' : null;
      if (!decision) throw new Refused('bad_request', 'decision is required');
      const st = effectiveScriptStatus(r);
      if (st !== 'AWAITING_APPROVAL') throw new Refused('not_awaiting', `this script is ${st.toLowerCase().replace(/_/g, ' ')}`);
      // The challenge binds the content hash this process computed: the passkey signs over it.
      const c: Challenge = { id: randomBytes(32).toString('base64url'), kind: 'script', jobId: r.id, digest: r.definitionSha256, decision, role: 'approver', expiresAt: new Date(now().getTime() + CHALLENGE_TTL_MS).toISOString(), used: false };
      store.saveChallenge(c);
      return send(res, 200, { challengeId: c.id, options: { challenge: webauthnChallenge(c), rpId: cfg.rpId, timeout: CHALLENGE_TTL_MS, userVerification: 'required', allowCredentials: [] } });
    }
    // /decide
    const out = await store.exclusive(async () => {
      const c = b.challengeId ? store.challenge(b.challengeId) : null;
      if (!c || c.kind !== 'script' || c.jobId !== r.id) throw new Refused('bad_challenge');
      if (c.used) throw new Refused('challenge_used', 'this approval prompt was already used');
      if (Date.parse(c.expiresAt) <= now().getTime()) throw new Refused('challenge_expired');
      c.used = true; store.saveChallenge(c);
      const cur = store.scriptEntry(r.id)!;
      if (cur.definitionSha256 !== c.digest) throw new Refused('plan_changed');
      const member = await verifiedMember(c, b.assertion);
      if (store.activePause(cur.proposal.businessId)) throw new Refused('paused', 'approvals were paused while you decided');
      const status = recordScriptDecision(cur, member, c.decision, now());
      store.saveScriptEntry(cur);
      if (status === 'ACTIVE') console.log(`[approval-signer] script ${cur.contentSha256} ("${cur.proposal.name}" v${cur.proposal.version}) added to the allowlist as ${cur.id}`);
      return { cur, member };
    });
    return send(res, 200, { ...scriptView(out.cur, false), you: { name: out.member.name, credential: credentialSha256(out.member).slice(0, 16), roles: scriptRolesFor(out.member, out.cur) } });
  }

  // ── internal: the script allowlist (v0.34) ────────────────────────────────
  //   POST /internal/v1/scripts               propose (awaits two approvals here)
  //   GET  /internal/v1/scripts/:id           status, for the portal to mirror
  //   POST /internal/v1/scripts/:id/revoke    one-way: the content hash is never allowed again
  // There is no route that approves, activates or rewrites an entry.
  /** 0.216 (§211): remember content declared or classified high, write-once, before it is admitted or refused. */
  function rememberHighRisk(p: { risk: string; content: string; scriptId: string; versionId: string; version: number }, via: 'proposal' | 'review_request') {
    const m = highRiskMarkOf(p, via, now());
    if (m && store.rememberHighRisk(m.contentSha256, m.mark)) console.log(`[approval-signer] script content ${m.contentSha256} remembered as high risk (${m.mark.basis}, from a ${via.replace('_', ' ')})`);
    // 0.221 (§216): and the script as one that has had a high-risk version
    // (by its label, the classification or the content memory), so a later
    // version below high is recognised as lowering it.
    const risk = contentRiskOf(p, (sha) => !!store.highRiskContent(sha));
    if (risk.high && store.rememberScriptHigh({ scriptId: p.scriptId, versionId: p.versionId, version: p.version, contentSha256: sha256Hex(p.content), basis: risk.basis!, via, at: now().toISOString() })) {
      console.log(`[approval-signer] script ${p.scriptId} version ${p.version} remembered as high risk (${risk.basis}, from a ${via.replace('_', ' ')})`);
    }
  }

  /** 0.221 (§216): an attested review of a version judged below high, as a review mark for its script. */
  function rememberScriptReview(r: ScriptReviewRecord, at?: string): boolean {
    const a = r.attestation;
    if (!a || contentRiskOf(r.request, (sha) => !!store.highRiskContent(sha)).high) return false;
    const ok = store.rememberScriptReview({ scriptId: r.request.scriptId, versionId: r.request.versionId, version: r.request.version, contentSha256: r.contentSha256, userId: a.userId, requestId: r.id, via: 'attestation', at: at ?? now().toISOString() });
    if (ok) console.log(`[approval-signer] script ${r.request.scriptId} version ${r.request.version}: independent review by ${a.userId} remembered`);
    return ok;
  }

  async function internalScript(req: IncomingMessage, res: ServerResponse, [id, sub]: [string | undefined, string | undefined], url: URL) {
    if (!id) {
      // 0.213 (§208, sec.script-proposal-orphans): the entries, read only,
      // in id order from `after`, for the portal's reconciliation. No
      // content and nothing about the roster; nothing here changes one.
      if (req.method === 'GET') {
        const after = url.searchParams.get('after') ?? '';
        if (after && !/^[a-f0-9]{32}$/.test(after)) throw new Refused('bad_request', 'after is an entry id');
        const ids = store.scriptEntries().sort().filter((x) => x > after);
        const page = ids.slice(0, LIST_LIMIT).map((x) => store.scriptEntry(x)).filter((x): x is ScriptAllowRecord => !!x);
        return send(res, 200, { entries: page.map(listedScript), next: ids.length > LIST_LIMIT ? page[page.length - 1]?.id ?? null : null });
      }
      if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
      const b = await body(req, MAX_SCRIPT_BODY) as { proposal?: unknown };
      // 0.213 (§208): an attestation is verified before anything is admitted,
      // from the assertion and this process's own roster and review record.
      const pre = ScriptProposal.safeParse(b.proposal);
      // 0.216 (§211): content declared high here, or classified high by this
      // process, is remembered before anything else is decided about it, so a
      // proposal refused now still counts against the same bytes relabelled later.
      if (pre.success) await store.exclusive(() => rememberHighRisk(pre.data, 'proposal'));
      let attested: AttestedReview | null = null;
      if (pre.success && pre.data.reviewAttestation) {
        attested = await verifyReviewAttestation(pre.data, store.scriptReview(pre.data.reviewAttestation.requestId), store.roster(), cfg);
      }
      const out = await store.exclusive(() => {
        const direct = allowlistDirect(store.policy());
        const r = admitScriptProposal(b.proposal, now(), direct, attested);
        // 0.216 (§211): and as high risk when this process has seen the same bytes declared or classified high, whatever the label says now.
        const own = assertContentRisk(r.proposal, direct, attested, (sha) => !!store.highRiskContent(sha));
        if (own.basis === 'remembered' || own.basis === 'classified') r.signerHighRisk = { basis: own.basis, rules: own.rules };
        assertNotPaused(r.proposal.businessId ?? '-');
        if (store.scriptRevocation(r.contentSha256)) throw new Refused('script_revoked', 'this script content was revoked; it can never be allowlisted again');
        const existing = store.scriptEntry(r.id);
        if (existing) {
          // The same proposal again: the same entry. Anything else under this id is refused — the portal cannot edit an entry.
          // 0.213: a resend may add the reviewer's attestation; it changes nothing about the entry.
          if (existing.contentSha256 !== r.contentSha256 || canonicalOf(existing) !== canonicalOf(r)) throw new Refused('script_id_reused', 'a different script already has this allowlist id');
          return existing;
        }
        // 0.221 (§216, sec.script-risk-lowered-signer): a new entry judged
        // below high, for a script this process has seen high, needs an
        // independent review verified here since the newest high mark, or its
        // own (every mode) with the reviewer's verified attestation (direct).
        // Only a new entry: a resend of an admitted one is returned above, and
        // runs of admitted entries never come here.
        const lowered = own.high ? null : assertRiskLowered(r.proposal, direct, attested, store.scriptHistory(r.proposal.scriptId));
        if (lowered) {
          r.riskLowered = { sinceVersion: lowered.since.version, sinceVersionId: lowered.since.versionId, coveredBy: lowered.coveredBy ? { versionId: lowered.coveredBy.versionId, version: lowered.coveredBy.version, userId: lowered.coveredBy.userId } : null };
        }
        if (attested) {
          // 0.213 (§208): one entry per attestation. Another entry may use it
          // only after the one it was admitted with was rejected here.
          const used = store.attestationUse(attested.challengeId);
          const prior = used ? store.scriptEntry(used) : null;
          if (used && used !== r.id && (!prior || effectiveScriptStatus(prior) !== 'REJECTED')) throw new Refused('review_attestation_replayed', 'this review attestation was already used for another allowlist entry');
          const m = store.roster().members.find((x) => credentialSha256(x) === attested!.credentialSha256)!;
          r.reviewAttestedBy = { userId: attested.userId, name: m.name, credentialSha256: attested.credentialSha256, requestId: attested.requestId };
          store.bindAttestation(attested.challengeId, r.id, now().toISOString());
        }
        store.saveScriptEntry(r);
        if (r.direct) console.log(`[approval-signer] script ${r.contentSha256} added to the allowlist in direct mode (proposed by ${r.proposal.proposedBy.userId}${r.reviewAttestedBy ? `, review attested by ${r.reviewAttestedBy.userId}` : ''})`);
        return r;
      });
      return send(res, 201, { id: out.id, status: effectiveScriptStatus(out), direct: out.direct === true, contentSha256: out.contentSha256, definitionSha256: out.definitionSha256, approvalUrl: `${cfg.origin}/approve/script/${out.id}` });
    }
    const r0 = store.scriptEntry(id);
    if (!r0) return send(res, 404, { error: 'not_found' });
    if (req.method === 'GET' && !sub) return send(res, 200, { ...scriptView(r0, false), direct: r0.direct === true, approvalUrl: `${cfg.origin}/approve/script/${r0.id}` });
    if (req.method !== 'POST' || sub !== 'revoke') return send(res, 405, { error: 'method_not_allowed' });
    const b = await body(req) as { reason?: unknown };
    if (typeof b.reason !== 'string' || b.reason.trim().length < 3) throw new Refused('bad_request', 'a reason is required');
    const out = await store.exclusive(() => {
      const reason = [...b.reason as string].slice(0, 300).map((c) => (c < ' ' ? ' ' : c)).join('');
      if (store.revokeScript(r0.contentSha256, { at: now().toISOString(), by: 'portal', reason })) console.log(`[approval-signer] script ${r0.contentSha256} revoked at the portal's request: ${reason}`);
      return store.scriptEntry(id)!;
    });
    return send(res, 200, { id: out.id, status: effectiveScriptStatus(out), revokedAt: out.revokedAt });
  }

  // ── 0.213 (§208): review attestations ────────────────────────────────────
  //   POST /internal/v1/script-reviews       ask for a reviewer's attestation of a library version
  //   GET  /internal/v1/script-reviews/:id   its state and, once made, the assertion (public data)
  // There is no route that attests: only the reviewer's passkey on the public page does.
  /** /internal/v1/script-reviews, or /internal/v1/script-reviews/<32 hex>; anything else is not this route. */
  function reviewRoute(p: string): { id: string | undefined } | null {
    const base = '/internal/v1/script-reviews';
    if (p === base) return { id: undefined };
    if (!p.startsWith(`${base}/`)) return null;
    const id = p.slice(base.length + 1);
    return /^[a-f0-9]{32}$/.test(id) ? { id } : null;
  }

  async function internalReview(req: IncomingMessage, res: ServerResponse, id: string | undefined) {
    if (!id) {
      if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
      const b = await body(req, MAX_SCRIPT_BODY) as { review?: unknown };
      // 0.216 (§211): a review request declares the version's risk too.
      const pre = ScriptReviewRequest.safeParse(b.review);
      if (pre.success) await store.exclusive(() => rememberHighRisk(pre.data, 'review_request'));
      const r = admitReviewRequest(b.review, now());
      await store.exclusive(() => store.saveScriptReview(r));
      return send(res, 201, { id: r.id, status: reviewStatus(r, now()), contentSha256: r.contentSha256, expiresAt: r.expiresAt, attestUrl: `${cfg.origin}/attest/script/${r.id}` });
    }
    const r = store.scriptReview(id);
    if (!r) return send(res, 404, { error: 'not_found' });
    if (req.method !== 'GET') return send(res, 405, { error: 'method_not_allowed' });
    const a = r.attestation;
    return send(res, 200, {
      ...reviewView(r, now(), false), attestUrl: `${cfg.origin}/attest/script/${r.id}`,
      attestation: a ? {
        requestId: a.requestId, challengeId: a.challengeId, credentialId: a.credentialId, clientDataJSON: a.clientDataJSON, authenticatorData: a.authenticatorData, signature: a.signature,
        ...(a.userHandle ? { userHandle: a.userHandle } : {}), userId: a.userId, at: a.at, credential: a.credentialSha256.slice(0, 16),
      } : null,
    });
  }

  /** The reviewer's page (0.213, §208): the content as this process holds it, its hash, and a passkey attestation. */
  async function publicReview(req: IncomingMessage, res: ServerResponse, id: string, sub: string | undefined) {
    const r = store.scriptReview(id);
    if (!r) return send(res, 404, { error: 'not_found' });
    if (req.method === 'GET' && !sub) {
      const nonce = randomBytes(16).toString('base64');
      return send(res, 200, renderReviewAttestationPage(reviewView(r, now(), true), nonce), pageHeaders(nonce));
    }
    if (req.method === 'GET' && sub === '/state') return send(res, 200, reviewView(r, now(), true));
    if (req.method !== 'POST' || (sub !== '/challenge' && sub !== '/decide')) return send(res, 405, { error: 'method_not_allowed' });
    if (req.headers.origin !== cfg.origin) throw new Refused('not_authorized', 'cross-origin request refused');
    const b = await body(req) as { decision?: string; challengeId?: string; assertion?: AuthenticationResponseJSON };
    const held = store.activePause(r.request.businessId);
    if (held) throw new Refused('paused', `approvals are paused${held.scope === 'business' ? ' for this business' : ''}: ${held.reason}`);
    if (sub === '/challenge') {
      // A rejection is made in the library; this page attests an approval only.
      if (b.decision !== 'approve') throw new Refused('bad_request', 'only an approval is attested here');
      const st = reviewStatus(r, now());
      if (st !== 'AWAITING_ATTESTATION') throw new Refused('not_awaiting', `this review is ${st.toLowerCase().replace(/_/g, ' ')}`);
      const c: Challenge = { id: randomBytes(32).toString('base64url'), kind: 'review', jobId: r.id, digest: reviewAttestationDigest(r.id, r.request.versionId, r.contentSha256), decision: 'approve', role: 'approver', expiresAt: new Date(now().getTime() + CHALLENGE_TTL_MS).toISOString(), used: false };
      store.saveChallenge(c);
      return send(res, 200, { challengeId: c.id, options: { challenge: webauthnChallenge(c), rpId: cfg.rpId, timeout: CHALLENGE_TTL_MS, userVerification: 'required', allowCredentials: [] } });
    }
    // /decide
    const out = await store.exclusive(async () => {
      const c = b.challengeId ? store.challenge(b.challengeId) : null;
      if (!c || c.kind !== 'review' || c.jobId !== r.id) throw new Refused('bad_challenge');
      if (c.used) throw new Refused('challenge_used', 'this approval prompt was already used');
      if (Date.parse(c.expiresAt) <= now().getTime()) throw new Refused('challenge_expired');
      c.used = true; store.saveChallenge(c);
      const cur = store.scriptReview(r.id)!;
      if (reviewAttestationDigest(cur.id, cur.request.versionId, cur.contentSha256) !== c.digest) throw new Refused('plan_changed');
      const member = await verifiedMember(c, b.assertion);
      if (store.activePause(cur.request.businessId)) throw new Refused('paused', 'approvals were paused while you decided');
      recordReviewAttestation(cur, member, c, b.assertion!, now());
      store.saveScriptReview(cur);
      // 0.221 (§216): an independent review of a version this process judges
      // below high, verified here, covers the script's later low versions
      // until it is next seen high ("a second person once").
      rememberScriptReview(cur);
      console.log(`[approval-signer] review of script version ${cur.request.versionId} (${cur.contentSha256}) attested by ${member.userId}`);
      return { cur, member };
    });
    return send(res, 200, { ...reviewView(out.cur, now(), false), you: { name: out.member.name, credential: credentialSha256(out.member).slice(0, 16) } });
  }

  /**
   * Approver enrolment (0.220, §215): the page, the registration options once
   * the invite's code is proven, and the registration itself. Every wrong
   * code is counted; the fifth locks the invite. A registration is recorded
   * on the invite only; the operator CLI puts it on the roster.
   */
  async function publicEnrol(req: IncomingMessage, res: ServerResponse, id: string, sub: string | undefined) {
    const inv0 = store.invite(id);
    if (!inv0) return send(res, 404, { error: 'not_found' });
    if (req.method === 'GET' && !sub) {
      const nonce = randomBytes(16).toString('base64');
      return send(res, 200, renderEnrolPage({ id, status: inviteStatus(inv0, store.inviteOutcome(id), now()), rpId: cfg.rpId }, nonce), pageHeaders(nonce));
    }
    if (req.method !== 'POST' || (sub !== '/options' && sub !== '/register')) return send(res, 405, { error: 'method_not_allowed' });
    if (req.headers.origin !== cfg.origin) throw new Refused('not_authorized', 'cross-origin request refused');
    const b = await body(req) as { code?: unknown; challengeId?: string; credential?: RegistrationResponseJSON };
    const out = await store.exclusive(async () => {
      const inv = store.invite(id)!;
      const st = inviteStatus(inv, store.inviteOutcome(id), now());
      if (st !== 'OPEN') throw new Refused('invite_not_open', st === 'EXPIRED' ? 'this enrolment invite has expired; ask the operator for a new one'
        : st === 'LOCKED' ? 'too many wrong codes: this enrolment invite is locked; ask the operator for a new one'
          : st === 'REGISTERED' || st === 'CONFIRMED' ? 'a passkey has already been created with this invite. If it was not you, tell the operator now'
            : 'this enrolment invite was cancelled');
      if (!inviteCodeMatches(inv, b.code)) {
        inv.failures += 1; store.saveInvite(inv);
        console.warn(`[approval-signer] wrong enrolment code for invite ${inv.id} (${inv.failures}/${INVITE_MAX_FAILURES})`);
        throw new Refused('not_authorized', inv.failures >= INVITE_MAX_FAILURES ? 'wrong code; the invite is now locked' : `wrong code (${INVITE_MAX_FAILURES - inv.failures} attempt(s) left)`);
      }
      if (sub === '/options') {
        const c: Challenge = { id: randomBytes(32).toString('base64url'), kind: 'enrol', jobId: inv.id, digest: enrolDigest(inv), decision: 'approve', role: 'approver', expiresAt: new Date(now().getTime() + CHALLENGE_TTL_MS).toISOString(), used: false };
        store.saveChallenge(c);
        return {
          challengeId: c.id,
          invite: { name: inv.name, approve: inv.approve, customer: inv.customer, expiresAt: inv.expiresAt },
          options: {
            challenge: webauthnChallenge(c), rp: { id: cfg.rpId, name: 'Rem0te approval signer' },
            user: { id: enrolUserHandle(inv.userId), name: inv.name, displayName: inv.name },
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -8 }, { type: 'public-key', alg: -257 }],
            timeout: CHALLENGE_TTL_MS, attestation: 'none',
            authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
          },
        };
      }
      // /register
      const c = b.challengeId ? store.challenge(b.challengeId) : null;
      if (!c || c.kind !== 'enrol' || c.jobId !== inv.id) throw new Refused('bad_challenge');
      if (c.used) throw new Refused('challenge_used', 'this enrolment prompt was already used');
      if (Date.parse(c.expiresAt) <= now().getTime()) throw new Refused('challenge_expired');
      c.used = true; store.saveChallenge(c); // consumed before verification, as every other prompt
      if (enrolDigest(inv) !== c.digest) throw new Refused('bad_challenge');
      let v: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
      try {
        v = await verifyRegistrationResponse({ response: b.credential as RegistrationResponseJSON, expectedChallenge: webauthnChallenge(c), expectedOrigin: cfg.origin, expectedRPID: cfg.rpId, requireUserVerification: true });
      } catch (e) { throw new Refused('not_authorized', `passkey registration failed: ${(e as Error).message.slice(0, 160)}`); }
      if (!v.verified) throw new Refused('not_authorized', 'passkey registration failed');
      const cred = v.registrationInfo.credential;
      const reg = { credentialId: cred.id, publicKey: Buffer.from(cred.publicKey).toString('base64url') };
      if (store.roster().members.some((m) => m.credentialId === reg.credentialId)) throw new Refused('already_enrolled', 'this passkey is already on the roster');
      inv.registration = { ...reg, rpId: cfg.rpId, origin: cfg.origin, at: now().toISOString(), fingerprint: fingerprint(reg), aaguid: v.registrationInfo.aaguid };
      store.saveInvite(inv);
      console.log(`[approval-signer] passkey ${inv.registration.fingerprint} created for invite ${inv.id} (${inv.userId}); awaiting the operator's confirmation`);
      return { status: 'REGISTERED', name: inv.name, fingerprint: inv.registration.fingerprint };
    });
    return send(res, 200, out);
  }

  /** The public approval pages for an automation policy (0.58): the same passkeys, roster and origin rules as a patch policy's. */
  async function publicAutomation(req: IncomingMessage, res: ServerResponse, id: string, sub: string | undefined) {
    const r = store.automation(id);
    if (!r) return send(res, 404, { error: 'not_found' });
    if (req.method === 'GET' && !sub) {
      const nonce = randomBytes(16).toString('base64');
      // A script task shows the script as this process holds it, from its own allowlist.
      const scriptContent = r.doc.task.kind === 'script' ? store.scriptEntry(r.doc.task.script.allowlistId)?.proposal.content ?? null : null;
      return send(res, 200, renderAutomationApprovalPage({ ...automationView(r, now()), scriptContent }, nonce), pageHeaders(nonce));
    }
    if (req.method === 'GET' && sub === '/state') return send(res, 200, automationView(r, now()));
    if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
    if (req.headers.origin !== cfg.origin) throw new Refused('not_authorized', 'cross-origin request refused');
    const b = await body(req) as { decision?: string; role?: string; challengeId?: string; assertion?: AuthenticationResponseJSON };
    const p = store.activePause(r.doc.businessId);
    if (p) throw new Refused('paused', `approvals are paused${p.scope === 'business' ? ' for this business' : ''}: ${p.reason}`);
    if (sub === '/challenge') {
      const decision = b.decision === 'reject' ? 'reject' : b.decision === 'approve' ? 'approve' : null;
      const role = b.role === 'customer' ? 'customer' : b.role === 'approver' ? 'approver' : null;
      if (!decision || !role) throw new Refused('bad_request', 'decision and role are required');
      const st = effectiveAutomationStatus(r, now());
      if (st !== 'AWAITING_APPROVAL') throw new Refused('not_awaiting', `this automation policy is ${st.toLowerCase().replace(/_/g, ' ')}`);
      const c: Challenge = { id: randomBytes(32).toString('base64url'), kind: 'automation', jobId: r.policyId, digest: r.digest, decision, role, expiresAt: new Date(now().getTime() + CHALLENGE_TTL_MS).toISOString(), used: false };
      store.saveChallenge(c);
      return send(res, 200, { challengeId: c.id, options: { challenge: webauthnChallenge(c), rpId: cfg.rpId, timeout: CHALLENGE_TTL_MS, userVerification: 'required', allowCredentials: [] } });
    }
    // /decide
    const out = await store.exclusive(async () => {
      const c = b.challengeId ? store.challenge(b.challengeId) : null;
      if (!c || c.kind !== 'automation' || c.jobId !== r.policyId) throw new Refused('bad_challenge');
      if (c.used) throw new Refused('challenge_used', 'this approval prompt was already used');
      if (Date.parse(c.expiresAt) <= now().getTime()) throw new Refused('challenge_expired');
      c.used = true; store.saveChallenge(c);
      const cur = store.automation(r.policyId)!;
      if (cur.digest !== c.digest) throw new Refused('plan_changed');
      const member = await verifiedMember(c, b.assertion);
      if (store.activePause(cur.doc.businessId)) throw new Refused('paused', 'approvals were paused while you decided');
      // A script revoked, or a package archived, while the policy waited is never approved into running.
      if (c.decision === 'approve') admitAutomation(cur.doc, now(), (sid) => store.scriptEntry(sid), softwareRevoked);
      const status = recordAutomationDecision(cur, member, c.role as Role, c.decision, now(), policyFor(store.policy(), cur.doc.businessId).customerSignoff);
      if (status === 'ACTIVE') signAutomation(cur, k, now());
      store.saveAutomation(cur);
      if (status === 'ACTIVE') console.log(`[approval-signer] automation policy ${cur.policyId} approved; its occurrences are now signed without further approval until ${cur.doc.expiresAt ?? 'it is revoked (it never expires)'}`);
      return { cur, member };
    });
    return send(res, 200, { ...automationView(out.cur, now()), you: { name: out.member.name, credential: credentialSha256(out.member).slice(0, 16), roles: automationRolesFor(out.member, out.cur.doc) } });
  }

  // ── internal: automation policies (0.58) ──────────────────────────────────
  //   POST /internal/v1/automations               propose (awaits two approvals here, or active in direct mode)
  //   GET  /internal/v1/automations/:id           status, for the portal to mirror
  //   POST /internal/v1/automations/:id/revoke    one-way: nothing un-revokes
  //   POST /internal/v1/automations/:id/plans     sign an occurrence's plan, if it is inside the policy
  // There is no route that approves, edits or un-revokes one.
  async function internalAutomation(req: IncomingMessage, res: ServerResponse, [id, sub]: [string | undefined, string | undefined]) {
    if (!id) {
      if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
      const b = await body(req, MAX_POLICY_PLAN_BODY) as { policy?: unknown };
      const out = await store.exclusive(() => {
        const { doc, digest } = admitAutomation(b.policy, now(), (sid) => store.scriptEntry(sid), softwareRevoked);
        assertNotPaused(doc.businessId);
        const existing = store.automation(doc.policyId);
        if (existing) {
          if (existing.digest !== digest) throw new Refused('policy_id_reused', 'a different automation policy already has this id');
          return existing;
        }
        const r: AutomationRecord = {
          policyId: doc.policyId, status: 'AWAITING_APPROVAL', doc, digest, decisions: [], signature: null, kid: null,
          revokedAt: null, revokedBy: null, revokeReason: null, ledger: [], refusals: [], createdAt: now().toISOString(), updatedAt: now().toISOString(),
        };
        // Direct mode (§58): active at admission, with no approvals; it stops counting if the business leaves direct mode.
        // 0.311 (§316): never a Proxmox VE discovery schedule, the one standing approval of a Linux worker action: two approvers, always.
        if (policyFor(store.policy(), doc.businessId).approval === 'direct' && !neverDirectTask(doc.task)) {
          r.direct = true;
          signAutomation(r, k, now());
          console.log(`[approval-signer] automation policy ${r.policyId} active in direct mode (proposed by ${doc.createdBy.userId})`);
        }
        store.saveAutomation(r);
        return r;
      });
      return send(res, 201, { policyId: out.policyId, digest: out.digest, status: effectiveAutomationStatus(out, now()), direct: out.direct === true, approvalUrl: `${cfg.origin}/approve/automation/${out.policyId}` });
    }
    const r0 = store.automation(id);
    if (!r0) return send(res, 404, { error: 'not_found' });
    if (req.method === 'GET' && !sub) {
      return send(res, 200, { ...automationView(r0, now()), direct: r0.direct === true, approvals: automationApprovalsOf(r0).map((a) => ({ name: a.name, role: a.role, at: a.at })), refusals: r0.refusals.slice(-10), approvalUrl: `${cfg.origin}/approve/automation/${r0.policyId}` });
    }
    if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
    if (sub === 'revoke') {
      const b = await body(req) as { reason?: unknown };
      if (typeof b.reason !== 'string' || b.reason.trim().length < 3) throw new Refused('bad_request', 'a reason is required');
      const out = await store.exclusive(() => {
        const reason = [...b.reason as string].slice(0, 300).map((c) => (c < ' ' ? ' ' : c)).join('');
        if (store.revokeAutomation(id, { at: now().toISOString(), by: 'portal', reason })) console.log(`[approval-signer] automation policy ${id} revoked at the portal's request: ${reason}`);
        return store.automation(id)!;
      });
      return send(res, 200, { policyId: out.policyId, status: 'REVOKED', revokedAt: out.revokedAt });
    }
    if (sub !== 'plans') return send(res, 404, { error: 'not_found' });
    const b = await body(req, MAX_POLICY_PLAN_BODY) as { plan?: { jobId?: unknown }; policyDigest?: unknown };
    const out = await store.exclusive(() => {
      const r = store.automation(id)!;
      const jobId = typeof b.plan?.jobId === 'string' && /^[a-f0-9]{32}$/.test(b.plan.jobId) ? b.plan.jobId : '-';
      try {
        assertNotPaused(r.doc.businessId);
        const existing = jobId !== '-' ? store.job(jobId) : null;
        if (existing) {
          // The same plan again (a retried request): the same answer. Anything else under this id is refused.
          const again = admitPlan(b.plan, store.policy(), now(), (sid) => store.scriptEntry(sid), softwareRevoked);
          if (existing.digest !== again.digest || !r.ledger.some((e) => e.jobId === jobId)) throw new Refused('job_id_reused', 'a different plan already has this job id');
          return existing;
        }
        const { job, entry } = signUnderAutomation(r, b, k, store.policy(), now(), (sid) => store.scriptEntry(sid), softwareRevoked);
        store.saveJob(job);
        store.saveAutomation(r);
        console.log(`[approval-signer] signed ${job.jobId} under automation policy ${r.policyId} (occurrence ${entry.occurrence}, ${job.plan.targets.length} computer(s))`);
        return job;
      } catch (e) {
        if (e instanceof Refused) {
          r.refusals = [...r.refusals, { at: now().toISOString(), jobId, code: e.code, message: e.message.slice(0, 300) }].slice(-50);
          store.saveAutomation(r);
          console.log(`[approval-signer] refused a plan under automation policy ${r.policyId}: ${e.code} — ${e.message}`);
        }
        throw e;
      }
    });
    return send(res, 201, { jobId: out.jobId, digest: out.digest, status: out.status, approvalUrl: `${cfg.origin}/approve/${out.jobId}` });
  }

  /** The public approval pages for a remediation rule (0.266, §269): the same passkeys, roster and origin rules as an automation policy's. */
  async function publicRemediation(req: IncomingMessage, res: ServerResponse, id: string, sub: string | undefined) {
    const r = store.remediation(id);
    if (!r) return send(res, 404, { error: 'not_found' });
    if (req.method === 'GET' && !sub) {
      const nonce = randomBytes(16).toString('base64');
      const scriptContent = r.doc.task.kind === 'script' ? store.scriptEntry(r.doc.task.script.allowlistId)?.proposal.content ?? null : null;
      return send(res, 200, renderRemediationApprovalPage({ ...remediationView(r, now()), scriptContent }, nonce), pageHeaders(nonce));
    }
    if (req.method === 'GET' && sub === '/state') return send(res, 200, remediationView(r, now()));
    if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
    if (req.headers.origin !== cfg.origin) throw new Refused('not_authorized', 'cross-origin request refused');
    const b = await body(req) as { decision?: string; role?: string; challengeId?: string; assertion?: AuthenticationResponseJSON };
    const p = store.activePause(r.doc.businessId);
    if (p) throw new Refused('paused', `approvals are paused${p.scope === 'business' ? ' for this business' : ''}: ${p.reason}`);
    if (sub === '/challenge') {
      const decision = b.decision === 'reject' ? 'reject' : b.decision === 'approve' ? 'approve' : null;
      const role = b.role === 'customer' ? 'customer' : b.role === 'approver' ? 'approver' : null;
      if (!decision || !role) throw new Refused('bad_request', 'decision and role are required');
      const st = effectiveRemediationStatus(r, now());
      if (st !== 'AWAITING_APPROVAL') throw new Refused('not_awaiting', `this remediation rule is ${st.toLowerCase().replace(/_/g, ' ')}`);
      const c: Challenge = { id: randomBytes(32).toString('base64url'), kind: 'remediation', jobId: r.ruleId, digest: r.digest, decision, role, expiresAt: new Date(now().getTime() + CHALLENGE_TTL_MS).toISOString(), used: false };
      store.saveChallenge(c);
      return send(res, 200, { challengeId: c.id, options: { challenge: webauthnChallenge(c), rpId: cfg.rpId, timeout: CHALLENGE_TTL_MS, userVerification: 'required', allowCredentials: [] } });
    }
    // /decide
    const out = await store.exclusive(async () => {
      const c = b.challengeId ? store.challenge(b.challengeId) : null;
      if (!c || c.kind !== 'remediation' || c.jobId !== r.ruleId) throw new Refused('bad_challenge');
      if (c.used) throw new Refused('challenge_used', 'this approval prompt was already used');
      if (Date.parse(c.expiresAt) <= now().getTime()) throw new Refused('challenge_expired');
      c.used = true; store.saveChallenge(c);
      const cur = store.remediation(r.ruleId)!;
      if (cur.digest !== c.digest) throw new Refused('plan_changed');
      const member = await verifiedMember(c, b.assertion);
      if (store.activePause(cur.doc.businessId)) throw new Refused('paused', 'approvals were paused while you decided');
      // A script revoked while the rule waited is never approved into running.
      if (c.decision === 'approve') admitRemediation(cur.doc, now(), (sid) => store.scriptEntry(sid));
      const status = recordRemediationDecision(cur, member, c.role as Role, c.decision, now(), policyFor(store.policy(), cur.doc.businessId).customerSignoff);
      if (status === 'ACTIVE') signRemediation(cur, k, now());
      store.saveRemediation(cur);
      if (status === 'ACTIVE') console.log(`[approval-signer] remediation rule ${cur.ruleId} approved; its remediation plans are now signed within its limits until ${cur.doc.expiresAt}`);
      return { cur, member };
    });
    return send(res, 200, { ...remediationView(out.cur, now()), you: { name: out.member.name, credential: credentialSha256(out.member).slice(0, 16), roles: remediationRolesFor(out.member, out.cur.doc) } });
  }

  // ── internal: remediation rules (0.266, §269) ─────────────────────────────
  //   POST /internal/v1/remediations               propose (awaits its approvals here, or active in direct mode)
  //   GET  /internal/v1/remediations/:id           status, for the portal to mirror
  //   POST /internal/v1/remediations/:id/revoke    one-way: nothing un-revokes
  //   POST /internal/v1/remediations/:id/plans     sign a remediation plan, if it is inside the rule and its limits
  // There is no route that approves, edits or un-revokes one.
  async function internalRemediation(req: IncomingMessage, res: ServerResponse, [id, sub]: [string | undefined, string | undefined]) {
    if (!id) {
      if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
      const b = await body(req, MAX_POLICY_PLAN_BODY) as { rule?: unknown };
      const out = await store.exclusive(() => {
        const { doc, digest } = admitRemediation(b.rule, now(), (sid) => store.scriptEntry(sid));
        assertNotPaused(doc.businessId);
        const existing = store.remediation(doc.ruleId);
        if (existing) {
          if (existing.digest !== digest) throw new Refused('rule_id_reused', 'a different remediation rule already has this id');
          return existing;
        }
        const r: RemediationRecord = {
          ruleId: doc.ruleId, status: 'AWAITING_APPROVAL', doc, digest, decisions: [], signature: null, kid: null,
          revokedAt: null, revokedBy: null, revokeReason: null, ledger: [], refusals: [], createdAt: now().toISOString(), updatedAt: now().toISOString(),
        };
        // Direct mode (§58): active at admission, with no approvals; it stops counting if the business leaves direct mode.
        if (policyFor(store.policy(), doc.businessId).approval === 'direct') {
          r.direct = true;
          signRemediation(r, k, now());
          console.log(`[approval-signer] remediation rule ${r.ruleId} active in direct mode (proposed by ${doc.createdBy.userId})`);
        }
        store.saveRemediation(r);
        return r;
      });
      return send(res, 201, { ruleId: out.ruleId, digest: out.digest, status: effectiveRemediationStatus(out, now()), direct: out.direct === true, approvalUrl: `${cfg.origin}/approve/remediation/${out.ruleId}` });
    }
    const r0 = store.remediation(id);
    if (!r0) return send(res, 404, { error: 'not_found' });
    if (req.method === 'GET' && !sub) {
      return send(res, 200, { ...remediationView(r0, now()), direct: r0.direct === true, approvals: remediationApprovalsOf(r0).map((a) => ({ name: a.name, role: a.role, at: a.at })), refusals: r0.refusals.slice(-10), approvalUrl: `${cfg.origin}/approve/remediation/${r0.ruleId}` });
    }
    if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
    if (sub === 'revoke') {
      const b = await body(req) as { reason?: unknown };
      if (typeof b.reason !== 'string' || b.reason.trim().length < 3) throw new Refused('bad_request', 'a reason is required');
      const out = await store.exclusive(() => {
        const reason = [...b.reason as string].slice(0, 300).map((c) => (c < ' ' ? ' ' : c)).join('');
        if (store.revokeRemediation(id, { at: now().toISOString(), by: 'portal', reason })) console.log(`[approval-signer] remediation rule ${id} revoked at the portal's request: ${reason}`);
        return store.remediation(id)!;
      });
      return send(res, 200, { ruleId: out.ruleId, status: 'REVOKED', revokedAt: out.revokedAt });
    }
    if (sub !== 'plans') return send(res, 404, { error: 'not_found' });
    const b = await body(req, MAX_POLICY_PLAN_BODY) as { plan?: { jobId?: unknown }; ruleDigest?: unknown; alert?: unknown };
    const out = await store.exclusive(() => {
      const r = store.remediation(id)!;
      const jobId = typeof b.plan?.jobId === 'string' && /^[a-f0-9]{32}$/.test(b.plan.jobId) ? b.plan.jobId : '-';
      try {
        assertNotPaused(r.doc.businessId);
        const existing = jobId !== '-' ? store.job(jobId) : null;
        if (existing) {
          // The same plan again (a retried request): the same answer. Anything else under this id is refused.
          const again = admitPlan(b.plan, store.policy(), now(), (sid) => store.scriptEntry(sid), softwareRevoked);
          if (existing.digest !== again.digest || !r.ledger.some((e) => e.jobId === jobId)) throw new Refused('job_id_reused', 'a different plan already has this job id');
          return existing;
        }
        const { job, entry } = signUnderRemediation(r, b, k, store.policy(), now(), (sid) => store.scriptEntry(sid));
        store.saveJob(job);
        store.saveRemediation(r);
        console.log(`[approval-signer] signed ${job.jobId} under remediation rule ${r.ruleId} (alert ${entry.alertId}, computer ${entry.endpointId})`);
        return job;
      } catch (e) {
        if (e instanceof Refused) {
          r.refusals = [...r.refusals, { at: now().toISOString(), jobId, code: e.code, message: e.message.slice(0, 300) }].slice(-50);
          store.saveRemediation(r);
          console.log(`[approval-signer] refused a plan under remediation rule ${r.ruleId}: ${e.code} — ${e.message}`);
        }
        throw e;
      }
    });
    return send(res, 201, { jobId: out.jobId, digest: out.digest, status: out.status, approvalUrl: `${cfg.origin}/approve/${out.jobId}` });
  }

  // ── internal: patch policies (v0.32) ──────────────────────────────────────
  //   POST /internal/v1/policies               propose (awaits two approvals here)
  //   GET  /internal/v1/policies/:id           status, for the portal to mirror
  //   POST /internal/v1/policies/:id/revoke    one-way: nothing un-revokes
  //   POST /internal/v1/policies/:id/plans     sign a ring plan, if it is inside the policy
  async function internalPolicy(req: IncomingMessage, res: ServerResponse, [id, sub]: [string | undefined, string | undefined]) {
    if (!id) {
      if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
      const b = await body(req) as { policy?: unknown };
      const out = await store.exclusive(() => {
        const { doc, digest } = admitPolicy(b.policy, now());
        assertNotPaused(doc.businessId);
        const changed = pinConflicts(doc.rings.flat(), pins);
        if (changed.length) throw new Refused('device_key_changed', deviceKeyChangedMessage(changed));
        const existing = store.patchPolicy(doc.policyId);
        if (existing) {
          if (existing.digest !== digest) throw new Refused('policy_id_reused', 'a different policy already has this id');
          return existing;
        }
        const r: PolicyRecord = {
          policyId: doc.policyId, status: 'AWAITING_APPROVAL', doc, digest, decisions: [], signature: null, kid: null,
          revokedAt: null, revokedBy: null, revokeReason: null, ledger: [], refusals: [], createdAt: now().toISOString(), updatedAt: now().toISOString(),
        };
        // 0.40: in direct mode the policy is active at admission, with no
        // approvals; its signature covers that, and it stops counting if the
        // business leaves direct mode (policyQuorum).
        if (policyFor(store.policy(), doc.businessId).approval === 'direct') {
          r.direct = true;
          signPolicy(r, k, now());
          for (const p of newPins(r, pins, now())) store.pinDeviceKey(p);
          console.log(`[approval-signer] policy ${r.policyId} active in direct mode (proposed by ${doc.createdBy.userId})`);
        }
        store.savePatchPolicy(r);
        return r;
      });
      return send(res, 201, { policyId: out.policyId, digest: out.digest, status: effectivePolicyStatus(out, now()), direct: out.direct === true, approvalUrl: `${cfg.origin}/approve/policy/${out.policyId}` });
    }
    const r0 = store.patchPolicy(id);
    if (!r0) return send(res, 404, { error: 'not_found' });
    if (req.method === 'GET' && !sub) {
      const v = policyView(r0, now());
      return send(res, 200, { ...v, direct: r0.direct === true, approvals: approvalsOf(r0).map((a) => ({ name: a.name, role: a.role, at: a.at })), refusals: r0.refusals.slice(-10) });
    }
    if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
    if (sub === 'revoke') {
      const b = await body(req) as { reason?: unknown };
      if (typeof b.reason !== 'string' || b.reason.trim().length < 3) throw new Refused('bad_request', 'a reason is required');
      const out = await store.exclusive(() => {
        const reason = [...b.reason as string].slice(0, 300).map((c) => (c < ' ' ? ' ' : c)).join('');
        if (store.revokePatchPolicy(id, { at: now().toISOString(), by: 'portal', reason })) console.log(`[approval-signer] policy ${id} revoked at the portal's request: ${reason}`);
        return store.patchPolicy(id)!;
      });
      return send(res, 200, { policyId: out.policyId, status: 'REVOKED', revokedAt: out.revokedAt });
    }
    // sub === 'plans'
    const b = await body(req, MAX_POLICY_PLAN_BODY) as { plan?: { jobId?: unknown }; policyDigest?: unknown; evidence?: unknown };
    const out = await store.exclusive(() => {
      const r = store.patchPolicy(id)!;
      const jobId = typeof b.plan?.jobId === 'string' && /^[a-f0-9]{32}$/.test(b.plan.jobId) ? b.plan.jobId : '-';
      try {
        assertNotPaused(r.doc.businessId);
        const existing = jobId !== '-' ? store.job(jobId) : null;
        if (existing) {
          // The same plan again (a retried request): the same answer. Anything else under this id is refused.
          const again = admitPlan(b.plan, store.policy(), now());
          if (existing.digest !== again.digest || !r.ledger.some((e) => e.jobId === jobId)) throw new Refused('job_id_reused', 'a different plan already has this job id');
          return existing;
        }
        const { job } = signUnderPolicy(r, b, k, store.policy(), now(), pins);
        store.saveJob(job);
        store.savePatchPolicy(r);
        console.log(`[approval-signer] signed ${job.jobId} under policy ${r.policyId} (ring ${job.plan.display?.deployment?.ring}, ${job.plan.targets.length} computer(s))`);
        return job;
      } catch (e) {
        if (e instanceof Refused) remember(r, jobId, e);
        throw e;
      }
    });
    return send(res, 201, { jobId: out.jobId, digest: out.digest, status: out.status, approvalUrl: `${cfg.origin}/approve/${out.jobId}` });
  }

  /** The public approval pages for a Linux maintenance schedule (0.304): the same passkeys, roster and origin rules as a patch policy's. */
  async function publicLinuxSchedule(req: IncomingMessage, res: ServerResponse, id: string, sub: string | undefined) {
    const r = store.linuxSchedule(id);
    if (!r) return send(res, 404, { error: 'not_found' });
    if (req.method === 'GET' && !sub) {
      const nonce = randomBytes(16).toString('base64');
      return send(res, 200, renderLinuxScheduleApprovalPage(linuxScheduleView(r, now()), nonce), pageHeaders(nonce));
    }
    if (req.method === 'GET' && sub === '/state') return send(res, 200, linuxScheduleView(r, now()));
    if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
    if (req.headers.origin !== cfg.origin) throw new Refused('not_authorized', 'cross-origin request refused');
    const b = await body(req) as { decision?: string; role?: string; challengeId?: string; assertion?: AuthenticationResponseJSON };
    const p = store.activePause(r.doc.businessId);
    if (p) throw new Refused('paused', `approvals are paused${p.scope === 'business' ? ' for this business' : ''}: ${p.reason}`);
    if (sub === '/challenge') {
      const decision = b.decision === 'reject' ? 'reject' : b.decision === 'approve' ? 'approve' : null;
      const role = b.role === 'customer' ? 'customer' : b.role === 'approver' ? 'approver' : null;
      if (!decision || !role) throw new Refused('bad_request', 'decision and role are required');
      const st = effectiveLinuxScheduleStatus(r, now());
      if (st !== 'AWAITING_APPROVAL') throw new Refused('not_awaiting', `this maintenance schedule is ${st.toLowerCase().replace(/_/g, ' ')}`);
      const c: Challenge = { id: randomBytes(32).toString('base64url'), kind: 'linux-schedule', jobId: r.scheduleId, digest: r.digest, decision, role, expiresAt: new Date(now().getTime() + CHALLENGE_TTL_MS).toISOString(), used: false };
      store.saveChallenge(c);
      return send(res, 200, { challengeId: c.id, options: { challenge: webauthnChallenge(c), rpId: cfg.rpId, timeout: CHALLENGE_TTL_MS, userVerification: 'required', allowCredentials: [] } });
    }
    // /decide
    const out = await store.exclusive(async () => {
      const c = b.challengeId ? store.challenge(b.challengeId) : null;
      if (!c || c.kind !== 'linux-schedule' || c.jobId !== r.scheduleId) throw new Refused('bad_challenge');
      if (c.used) throw new Refused('challenge_used', 'this approval prompt was already used');
      if (Date.parse(c.expiresAt) <= now().getTime()) throw new Refused('challenge_expired');
      c.used = true; store.saveChallenge(c);
      const cur = store.linuxSchedule(r.scheduleId)!;
      if (cur.digest !== c.digest) throw new Refused('plan_changed');
      const member = await verifiedMember(c, b.assertion);
      if (store.activePause(cur.doc.businessId)) throw new Refused('paused', 'approvals were paused while you decided');
      const status = recordLinuxScheduleDecision(cur, member, c.role as Role, c.decision, now(), policyFor(store.policy(), cur.doc.businessId).customerSignoff);
      if (status === 'ACTIVE') signLinuxSchedule(cur, k, now());
      store.saveLinuxSchedule(cur);
      if (status === 'ACTIVE') console.log(`[approval-signer] Linux maintenance schedule ${cur.scheduleId} approved; plans under it are now checked against its windows`);
      return { cur, member };
    });
    return send(res, 200, { ...linuxScheduleView(out.cur, now()), you: { name: out.member.name, credential: credentialSha256(out.member).slice(0, 16), roles: linuxScheduleRolesFor(out.member, out.cur.doc) } });
  }

  // ── internal: signed Linux maintenance schedules (0.304) ──────────────────
  //   POST /internal/v1/linux-schedules               propose (awaits its approvals here, or active in direct mode)
  //   GET  /internal/v1/linux-schedules/:id           status, for the portal to mirror
  //   POST /internal/v1/linux-schedules/:id/revoke    one-way: nothing un-revokes
  //   POST /internal/v1/linux-schedules/:id/plans     admit a plan only if it is inside the signed window; it still needs its approvers
  // There is no route that approves, edits or un-revokes one.
  async function internalLinuxSchedule(req: IncomingMessage, res: ServerResponse, [id, sub]: [string | undefined, string | undefined]) {
    if (!id) {
      if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
      const b = await body(req, MAX_POLICY_PLAN_BODY) as { schedule?: unknown };
      const out = await store.exclusive(() => {
        const { doc, digest } = admitLinuxSchedule(b.schedule, now());
        assertNotPaused(doc.businessId);
        const existing = store.linuxSchedule(doc.scheduleId);
        if (existing) {
          if (existing.digest !== digest) throw new Refused('schedule_id_reused', 'a different schedule already has this id');
          return existing;
        }
        const r: LinuxScheduleRecord = {
          scheduleId: doc.scheduleId, status: 'AWAITING_APPROVAL', doc, digest, decisions: [], signature: null, kid: null,
          revokedAt: null, revokedBy: null, revokeReason: null, ledger: [], refusals: [], createdAt: now().toISOString(), updatedAt: now().toISOString(),
        };
        // Direct mode (§58): active at admission, with no approvals; it stops counting if the business leaves direct mode.
        if (policyFor(store.policy(), doc.businessId).approval === 'direct') {
          r.direct = true;
          signLinuxSchedule(r, k, now());
          console.log(`[approval-signer] Linux maintenance schedule ${r.scheduleId} active in direct mode (proposed by ${doc.createdBy.userId})`);
        }
        store.saveLinuxSchedule(r);
        return r;
      });
      return send(res, 201, { scheduleId: out.scheduleId, digest: out.digest, status: effectiveLinuxScheduleStatus(out, now()), direct: out.direct === true, approvalUrl: `${cfg.origin}/approve/linux-schedule/${out.scheduleId}` });
    }
    const r0 = store.linuxSchedule(id);
    if (!r0) return send(res, 404, { error: 'not_found' });
    if (req.method === 'GET' && !sub) {
      return send(res, 200, { ...linuxScheduleView(r0, now()), direct: r0.direct === true, approvals: linuxScheduleApprovalsOf(r0).map((a) => ({ name: a.name, role: a.role, at: a.at })), refusals: r0.refusals.slice(-10), approvalUrl: `${cfg.origin}/approve/linux-schedule/${r0.scheduleId}` });
    }
    if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
    if (sub === 'revoke') {
      const b = await body(req) as { reason?: unknown };
      if (typeof b.reason !== 'string' || b.reason.trim().length < 3) throw new Refused('bad_request', 'a reason is required');
      const out = await store.exclusive(() => {
        const reason = [...b.reason as string].slice(0, 300).map((c) => (c < ' ' ? ' ' : c)).join('');
        if (store.revokeLinuxSchedule(id, { at: now().toISOString(), by: 'portal', reason })) console.log(`[approval-signer] Linux maintenance schedule ${id} revoked at the portal's request: ${reason}`);
        return store.linuxSchedule(id)!;
      });
      return send(res, 200, { scheduleId: out.scheduleId, status: 'REVOKED', revokedAt: out.revokedAt });
    }
    if (sub !== 'plans') return send(res, 404, { error: 'not_found' });
    const b = await body(req, MAX_POLICY_PLAN_BODY) as { plan?: { jobId?: unknown }; scheduleDigest?: unknown; phase?: unknown; zone?: unknown };
    const out = await store.exclusive(() => {
      const r = store.linuxSchedule(id)!;
      const jobId = typeof b.plan?.jobId === 'string' && /^[a-f0-9]{32}$/.test(b.plan.jobId) ? b.plan.jobId : '-';
      try {
        assertNotPaused(r.doc.businessId);
        const existing = jobId !== '-' ? store.job(jobId) : null;
        if (existing) {
          // The same plan again (a retried request): the same answer. Anything else under this id is refused.
          const again = admitPlan(b.plan, store.policy(), now(), (sid) => store.scriptEntry(sid), softwareRevoked);
          if (existing.digest !== again.digest || existing.linuxSchedule?.scheduleId !== r.scheduleId) throw new Refused('job_id_reused', 'a different plan already has this job id');
          return existing;
        }
        const job = admitUnderLinuxSchedule(r, b, k, store.policy(), now(), (sid) => store.scriptEntry(sid), softwareRevoked);
        store.saveJob(job);
        store.saveLinuxSchedule(r);
        console.log(`[approval-signer] admitted ${job.jobId} under Linux maintenance schedule ${r.scheduleId} (${job.linuxSchedule!.phase} window, ${job.status === 'SIGNED' ? 'signed in direct mode' : 'awaiting its approvers'})`);
        return job;
      } catch (e) {
        if (e instanceof Refused) {
          r.refusals = [...r.refusals, { at: now().toISOString(), jobId, code: e.code, message: e.message.slice(0, 300) }].slice(-50);
          store.saveLinuxSchedule(r);
          console.log(`[approval-signer] refused a plan under Linux maintenance schedule ${r.scheduleId}: ${e.code} — ${e.message}`);
        }
        throw e;
      }
    });
    return send(res, 201, { jobId: out.jobId, digest: out.digest, status: out.status, direct: out.plan.policy.approval === 'direct', approvalUrl: `${cfg.origin}/approve/${out.jobId}` });
  }

  /** The public approval pages for a curated third-party update policy (0.317, §328): the same passkeys, roster and origin rules as a patch policy's. */
  async function publicThirdParty(req: IncomingMessage, res: ServerResponse, id: string, sub: string | undefined) {
    const r = store.thirdPartyPolicy(id);
    if (!r) return send(res, 404, { error: 'not_found' });
    if (req.method === 'GET' && !sub) {
      const nonce = randomBytes(16).toString('base64');
      return send(res, 200, renderThirdPartyApprovalPage(thirdPartyView(r, now()), nonce), pageHeaders(nonce));
    }
    if (req.method === 'GET' && sub === '/state') return send(res, 200, thirdPartyView(r, now()));
    if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
    if (req.headers.origin !== cfg.origin) throw new Refused('not_authorized', 'cross-origin request refused');
    const b = await body(req) as { decision?: string; role?: string; challengeId?: string; assertion?: AuthenticationResponseJSON };
    const p = store.activePause(r.doc.businessId);
    if (p) throw new Refused('paused', `approvals are paused${p.scope === 'business' ? ' for this business' : ''}: ${p.reason}`);
    if (sub === '/challenge') {
      const decision = b.decision === 'reject' ? 'reject' : b.decision === 'approve' ? 'approve' : null;
      const role = b.role === 'customer' ? 'customer' : b.role === 'approver' ? 'approver' : null;
      if (!decision || !role) throw new Refused('bad_request', 'decision and role are required');
      const st = effectiveTpStatus(r, now());
      if (st !== 'AWAITING_APPROVAL') throw new Refused('not_awaiting', `this third-party policy is ${st.toLowerCase().replace(/_/g, ' ')}`);
      const c: Challenge = { id: randomBytes(32).toString('base64url'), kind: 'third-party', jobId: r.policyId, digest: r.digest, decision, role, expiresAt: new Date(now().getTime() + CHALLENGE_TTL_MS).toISOString(), used: false };
      store.saveChallenge(c);
      return send(res, 200, { challengeId: c.id, options: { challenge: webauthnChallenge(c), rpId: cfg.rpId, timeout: CHALLENGE_TTL_MS, userVerification: 'required', allowCredentials: [] } });
    }
    // /decide
    const out = await store.exclusive(async () => {
      const c = b.challengeId ? store.challenge(b.challengeId) : null;
      if (!c || c.kind !== 'third-party' || c.jobId !== r.policyId) throw new Refused('bad_challenge');
      if (c.used) throw new Refused('challenge_used', 'this approval prompt was already used');
      if (Date.parse(c.expiresAt) <= now().getTime()) throw new Refused('challenge_expired');
      c.used = true; store.saveChallenge(c);
      const cur = store.thirdPartyPolicy(r.policyId)!;
      if (cur.digest !== c.digest) throw new Refused('plan_changed');
      const member = await verifiedMember(c, b.assertion);
      if (store.activePause(cur.doc.businessId)) throw new Refused('paused', 'approvals were paused while you decided');
      const status = recordTpDecision(cur, member, c.role as Role, c.decision, now(), policyFor(store.policy(), cur.doc.businessId).customerSignoff);
      if (status === 'ACTIVE') signTpPolicy(cur, k, now());
      store.saveThirdPartyPolicy(cur);
      if (status === 'ACTIVE') console.log(`[approval-signer] third-party policy ${cur.policyId} approved; ring plans inside it and the verified feed are now signed here`);
      return { cur, member };
    });
    return send(res, 200, { ...thirdPartyView(out.cur, now()), you: { name: out.member.name, credential: credentialSha256(out.member).slice(0, 16), roles: tpRolesFor(out.member, out.cur.doc) } });
  }

  // ── internal: curated third-party update policies (0.317, §328) ───────────
  //   POST /internal/v1/third-party-policies               propose (awaits its approvals here, or active in direct mode, as a patch policy)
  //   GET  /internal/v1/third-party-policies/:id           status, for the portal to mirror
  //   POST /internal/v1/third-party-policies/:id/revoke    one-way: nothing un-revokes
  //   POST /internal/v1/third-party-policies/:id/plans     sign a ring plan only inside the document and the verified feed
  // There is no route that approves, edits or un-revokes one.
  async function internalThirdParty(req: IncomingMessage, res: ServerResponse, [id, sub]: [string | undefined, string | undefined]) {
    if (!id) {
      if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
      const b = await body(req, MAX_POLICY_PLAN_BODY) as { policy?: unknown };
      const out = await store.exclusive(() => {
        const { doc, digest } = admitThirdPartyPolicy(b.policy, now());
        assertNotPaused(doc.businessId);
        const existing = store.thirdPartyPolicy(doc.policyId);
        if (existing) {
          if (existing.digest !== digest) throw new Refused('policy_id_reused', 'a different policy already has this id');
          return existing;
        }
        const r: TpRecord = {
          policyId: doc.policyId, status: 'AWAITING_APPROVAL', doc, digest, decisions: [], signature: null, kid: null,
          revokedAt: null, revokedBy: null, revokeReason: null, ledger: [], refusals: [], createdAt: now().toISOString(), updatedAt: now().toISOString(),
        };
        // Direct mode (0.40), exactly as a Windows patch policy: active at
        // admission, with no approvals; it stops counting if the business
        // leaves direct mode (tpQuorum).
        if (policyFor(store.policy(), doc.businessId).approval === 'direct') {
          r.direct = true;
          signTpPolicy(r, k, now());
          console.log(`[approval-signer] third-party policy ${r.policyId} active in direct mode (proposed by ${doc.createdBy.userId})`);
        }
        store.saveThirdPartyPolicy(r);
        return r;
      });
      return send(res, 201, { policyId: out.policyId, digest: out.digest, status: effectiveTpStatus(out, now()), direct: out.direct === true, approvalUrl: `${cfg.origin}/approve/third-party/${out.policyId}` });
    }
    const r0 = store.thirdPartyPolicy(id);
    if (!r0) return send(res, 404, { error: 'not_found' });
    if (req.method === 'GET' && !sub) {
      return send(res, 200, { ...thirdPartyView(r0, now()), direct: r0.direct === true, approvals: tpApprovalsOf(r0).map((a) => ({ name: a.name, role: a.role, at: a.at })), refusals: r0.refusals.slice(-10), approvalUrl: `${cfg.origin}/approve/third-party/${r0.policyId}` });
    }
    if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
    if (sub === 'revoke') {
      const b = await body(req) as { reason?: unknown };
      if (typeof b.reason !== 'string' || b.reason.trim().length < 3) throw new Refused('bad_request', 'a reason is required');
      const out = await store.exclusive(() => {
        const reason = [...b.reason as string].slice(0, 300).map((c) => (c < ' ' ? ' ' : c)).join('');
        if (store.revokeThirdPartyPolicy(id, { at: now().toISOString(), by: 'portal', reason })) console.log(`[approval-signer] third-party policy ${id} revoked at the portal's request: ${reason}`);
        return store.thirdPartyPolicy(id)!;
      });
      return send(res, 200, { policyId: out.policyId, status: 'REVOKED', revokedAt: out.revokedAt });
    }
    if (sub !== 'plans') return send(res, 404, { error: 'not_found' });
    const b = await body(req, MAX_POLICY_PLAN_BODY) as { plan?: { jobId?: unknown }; policyDigest?: unknown };
    const out = await store.exclusive(() => {
      const r = store.thirdPartyPolicy(id)!;
      const jobId = typeof b.plan?.jobId === 'string' && /^[a-f0-9]{32}$/.test(b.plan.jobId) ? b.plan.jobId : '-';
      try {
        assertNotPaused(r.doc.businessId);
        if (jobId !== '-' && store.job(jobId)) throw new Refused('job_id_reused', 'a plan already has this job id');
        const { job, entry } = signUnderThirdParty(r, feedForDecision(store.feedStore()), b, k, store.policy(), now(), softwareRevoked);
        store.saveJob(job);
        store.saveThirdPartyPolicy(r);
        console.log(`[approval-signer] signed ${job.jobId} under third-party policy ${r.policyId}: ${entry.appId} ${entry.version}, ring ${entry.ring}, ${entry.endpointIds.length} device(s)`);
        return job;
      } catch (e) {
        if (e instanceof Refused) {
          r.refusals = [...r.refusals, { at: now().toISOString(), jobId, code: e.code, message: e.message.slice(0, 300) }].slice(-50);
          store.saveThirdPartyPolicy(r);
          console.log(`[approval-signer] refused a plan under third-party policy ${r.policyId}: ${e.code} — ${e.message}`);
        }
        throw e;
      }
    });
    return send(res, 201, { jobId: out.jobId, digest: out.digest, status: out.status, direct: out.plan.policy.approval === 'direct', approvalUrl: `${cfg.origin}/approve/${out.jobId}` });
  }

  // ── internal: the curated version feed (0.317, §328) ──────────────────────
  //   POST /internal/v1/curated-feed   the portal relays the repository's metadata and the feed; verified here from the pinned root, or refused
  //   GET  /internal/v1/curated-feed   what this process holds (read only)
  async function internalCuratedFeed(req: IncomingMessage, res: ServerResponse) {
    if (req.method === 'GET') return send(res, 200, feedView(store.feedStore(), !!store.pinnedRoot(), now()));
    if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
    const b = await body(req, 4 * 1024 * 1024) as Record<string, unknown>;
    const out = await store.exclusive(() => {
      const pinned = store.pinnedRoot();
      if (!pinned) throw new Refused('no_pinned_root', 'the signer\'s operator has not pinned the update repository\'s root (approval-signer update-root pin); no feed is accepted and no plan is signed under a third-party policy');
      const pinnedSha = createHash('sha256').update(pinned).digest('hex');
      const cur: FeedStore = store.feedStore() ?? { pinnedSha256: pinnedSha, versions: null, rootB64: pinned.toString('base64'), feed: null, lastRefusal: null };
      try {
        const next = acceptFeed(cur, b, now());
        store.saveFeedStore(next);
        if (next.feed && next.feed.sha256 !== cur.feed?.sha256) console.log(`[approval-signer] curated version feed ${next.feed.doc.sequence} verified (${next.feed.doc.apps.length} applications, expires ${next.feed.doc.expiresAt})`);
        return next;
      } catch (e) {
        if (e instanceof Refused) {
          store.saveFeedStore({ ...cur, lastRefusal: { at: now().toISOString(), code: e.code, message: e.message.slice(0, 300) } });
          console.log(`[approval-signer] refused a curated version feed: ${e.code} — ${e.message}`);
        }
        throw e;
      }
    });
    return send(res, 200, feedView(out, true, now()));
  }

  // ── internal ──────────────────────────────────────────────────────────────
  const internal = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://internal');
      const m = planRoute(url.pathname);
      if (req.method === 'GET' && url.pathname === '/internal/v1/keys') return send(res, 200, keysDocument([k]));
      if (req.method === 'GET' && url.pathname === '/internal/v1/revocations') return send(res, 200, await revocations());
      // v0.36: an archived software catalog entry, revoked for good. Like a
      // script's revocation it only ever adds: nothing over HTTP removes one.
      const sw = url.pathname.match(/^\/internal\/v1\/software\/([^/]+)\/revoke$/);
      if (sw) {
        if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
        if (!SOFTWARE_ENTRY_ID.test(sw[1])) return send(res, 404, { error: 'not_found' });
        const b = await body(req) as { reason?: unknown };
        if (typeof b.reason !== 'string' || b.reason.trim().length < 3) throw new Refused('bad_request', 'a reason is required');
        const reason = [...b.reason].slice(0, 300).map((c) => (c < ' ' ? ' ' : c)).join('');
        const rev = await store.exclusive(() => {
          if (store.revokeSoftware(sw[1], { at: now().toISOString(), by: 'portal', reason })) console.log(`[approval-signer] software catalog entry ${sw[1]} revoked at the portal's request: ${reason}`);
          return store.softwareRevocation(sw[1])!;
        });
        return send(res, 200, { entryId: sw[1], status: 'REVOKED', revokedAt: rev.at });
      }
      // Read only: no route on either listener writes the policy (§ 58).
      const pm = url.pathname.match(/^\/internal\/v1\/policy\/(default|[A-Za-z0-9_-]{8,64})$/);
      if (req.method === 'GET' && pm) return send(res, 200, pm[1] === 'default' ? policyFor({ default: store.policy().default, businesses: {} }, '-') : policyFor(store.policy(), pm[1]));
      // 0.172 (§162): counts of who could approve for one business, for the
      // portal's read-only preview. Counts only; who they are stays here.
      const am = url.pathname.match(/^\/internal\/v1\/approvers\/([A-Za-z0-9_-]{8,64})$/);
      if (req.method === 'GET' && am) return send(res, 200, approverCounts(store.roster(), store.policy(), am[1]));
      if (url.pathname === '/internal/v1/pauses') {
        if (req.method === 'GET') return send(res, 200, { pauses: store.pauses().filter((p) => !p.clearedAt) });
        if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
        const b = await body(req) as { scope?: string; businessId?: string; reason?: string; ref?: string };
        const scope = b.scope === 'global' ? 'global' : b.scope === 'business' ? 'business' : null;
        if (!scope || (scope === 'business' && !/^[A-Za-z0-9_-]{8,64}$/.test(b.businessId ?? '')) || typeof b.reason !== 'string' || b.reason.length < 3) throw new Refused('bad_request', 'scope, businessId (for a business) and reason are required');
        const p = await store.exclusive(() => store.addPause({
          scope, ...(scope === 'business' ? { businessId: b.businessId } : {}), reason: [...(b.reason ?? '').slice(0, 200)].map((c) => (c < ' ' ? ' ' : c)).join(''),
          setBy: 'portal', ...(typeof b.ref === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(b.ref) ? { ref: b.ref } : {}), at: now().toISOString(),
        }));
        console.log(`[approval-signer] paused (${p.scope}${p.businessId ? ` ${p.businessId}` : ''}) at the portal's request: ${p.reason}`);
        return send(res, 201, { id: p.id });
      }
      // v0.32: what this signer supports, and how many people could approve —
      // a count only, for the portal's pre-flight check. Who they are stays here.
      if (req.method === 'GET' && url.pathname === '/internal/v1/capabilities') {
        const people = new Set(store.roster().members.filter((x) => !x.disabled && x.approve.length).map((x) => x.userId));
        const pol = store.policy();
        const directBusinesses = Object.keys(pol.businesses).filter((b) => policyFor(pol, b).approval === 'direct').length;
        return send(res, 200, { patchPolicies: 1, patchStaging: 1, featureUpgrades: 1, scripts: 1, revocations: 1, direct: 1, automations: 1, pveDiscoverySchedules: 1, linuxScriptSchedules: 1, remediations: 1, linuxSchedules: 1, thirdPartyPolicies: 1, restartWindows: 1, neverExpires: 1, retries: 1, approverCounts: 1, kid: k.kid, roster: { approvers: people.size }, approval: { default: policyFor({ default: pol.default, businesses: {} }, '-').approval, directBusinesses } });
      }
      const pol = policyRoute(url.pathname);
      if (pol) return await internalPolicy(req, res, pol);
      const scr = scriptRoute(url.pathname);
      if (scr) return await internalScript(req, res, scr, url);
      const rv = reviewRoute(url.pathname);
      if (rv) return await internalReview(req, res, rv.id);
      const aut = automationRoute(url.pathname);
      if (aut) return await internalAutomation(req, res, aut);
      const rem = remediationRoute(url.pathname);
      if (rem) return await internalRemediation(req, res, rem);
      const lsr = linuxScheduleRoute(url.pathname);
      if (lsr) return await internalLinuxSchedule(req, res, lsr);
      const tpr = thirdPartyRoute(url.pathname);
      if (tpr) return await internalThirdParty(req, res, tpr);
      if (url.pathname === '/internal/v1/curated-feed') return await internalCuratedFeed(req, res);
      if (!m) return send(res, 404, { error: 'not_found' });
      if (req.method === 'POST' && !m[1]) {
        const b = await body(req) as { plan?: unknown; retry?: unknown };
        const out = await store.exclusive(() => {
          const { plan, digest } = admitPlan(b.plan, store.policy(), now(), (id) => store.scriptEntry(id), softwareRevoked);
          const held = store.activePause(plan.targets[0]?.businessId ?? null);
          if (held) throw new Refused('paused', `the approval signer is paused${held.scope === 'business' ? ' for this business' : ''}: ${held.reason}`);
          // 0.116: retries the approvers will be asked to allow, fixed now.
          const retry = admitRetryAllowance(plan, b.retry);
          const existing = store.job(plan.jobId);
          if (existing) {
            if (existing.digest !== digest || JSON.stringify(existing.retry ?? null) !== JSON.stringify(retry)) throw new Refused('job_id_reused', 'a different plan already has this job id');
            return existing;
          }
          const j: JobRecord = { jobId: plan.jobId, status: 'AWAITING_APPROVAL', plan, digest, decisions: [], envelope: null, createdAt: now().toISOString(), updatedAt: now().toISOString(), ...(retry ? { retry } : {}) };
          // 0.40, direct mode: admitPlan has already checked everything it
          // checks for any plan, the pause is checked above, and the plan
          // says direct only because this business's policy here does. It is
          // signed now, with no approvers; requestedBy is who asked.
          if (plan.policy.approval === 'direct') {
            signJob(j, k, now());
            console.log(`[approval-signer] signed ${j.jobId} in direct mode (${plan.action.id}@${plan.action.version}, requested by ${plan.requestedBy.userId}, ${plan.targets.length} computer(s))`);
          }
          store.saveJob(j);
          return j;
        });
        return send(res, 201, { jobId: out.jobId, digest: out.digest, status: out.status, direct: out.plan.policy.approval === 'direct', retry: out.retry ?? null, approvalUrl: `${cfg.origin}/approve/${out.jobId}` });
      }
      // 0.116 (§110): a retry of an approved job, signed with its approvals or refused.
      if (req.method === 'POST' && m[1] && m[2] === '/retries') {
        const b = await body(req) as { plan?: { jobId?: unknown } };
        const out = await store.exclusive(() => {
          const parent = store.job(m[1]!);
          if (!parent) throw new Refused('not_found');
          const { plan, digest } = admitPlan(b.plan, store.policy(), now(), (id) => store.scriptEntry(id), softwareRevoked);
          assertNotPaused(plan.targets[0].businessId);
          const existing = store.job(plan.jobId);
          if (existing) {
            // The same retry again (a repeated request): the same answer.
            if (existing.digest !== digest || existing.retryOf !== parent.jobId) throw new Refused('job_id_reused', 'a different plan already has this job id');
            return existing;
          }
          const job = signRetry(parent, plan, digest, store.roster(), k, now());
          store.saveJob(job);
          store.saveJob(parent);
          console.log(`[approval-signer] signed retry ${job.jobId} of ${parent.jobId} (${plan.action.id}@${plan.action.version}, ${plan.targets.length} computer(s), ${parent.retries!.length} retr${parent.retries!.length === 1 ? 'y' : 'ies'} so far)`);
          return job;
        });
        return send(res, 201, { jobId: out.jobId, digest: out.digest, status: out.status, retryOf: out.retryOf, approvalUrl: `${cfg.origin}/approve/${out.jobId}` });
      }
      const j = m[1] ? store.job(m[1]) : null;
      if (!j) return send(res, 404, { error: 'not_found' });
      if (req.method === 'GET' && !m[2]) {
        expireIfDue(j);
        const v = view(j);
        return send(res, 200, { jobId: j.jobId, status: j.status, digest: j.digest, decisions: v.decisions, envelope: j.envelope, retry: v.retry, retryOf: v.retryOf, retries: v.retries });
      }
      if (req.method === 'POST' && m[2] === '/cancel') {
        const out = await store.exclusive(() => {
          const cur = store.job(j.jobId)!;
          if (cur.status === 'AWAITING_APPROVAL') { cur.status = 'CANCELED'; cur.updatedAt = now().toISOString(); store.saveJob(cur); }
          return cur;
        });
        return send(res, 200, { jobId: out.jobId, status: out.status });
      }
      return send(res, 405, { error: 'method_not_allowed' });
    } catch (e) { return fail(res, e); }
  });

  // ── public ────────────────────────────────────────────────────────────────
  const pub = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', cfg.origin);
      const pm = url.pathname.match(/^\/approve\/policy\/([a-f0-9]{32})(\/state|\/challenge|\/decide)?$/);
      if (pm) return await publicPolicy(req, res, pm[1], pm[2]);
      const sm = url.pathname.match(/^\/approve\/script\/([a-f0-9]{32})(\/state|\/challenge|\/decide)?$/);
      if (sm) return await publicScript(req, res, sm[1], sm[2]);
      const am = url.pathname.match(/^\/approve\/automation\/([a-f0-9]{32})(\/state|\/challenge|\/decide)?$/);
      if (am) return await publicAutomation(req, res, am[1], am[2]);
      const rr = url.pathname.match(/^\/approve\/remediation\/([a-f0-9]{32})(\/state|\/challenge|\/decide)?$/);
      if (rr) return await publicRemediation(req, res, rr[1], rr[2]);
      const ls = url.pathname.match(/^\/approve\/linux-schedule\/([a-f0-9]{32})(\/state|\/challenge|\/decide)?$/);
      if (ls) return await publicLinuxSchedule(req, res, ls[1], ls[2]);
      const tp = url.pathname.match(/^\/approve\/third-party\/([a-f0-9]{32})(\/state|\/challenge|\/decide)?$/);
      if (tp) return await publicThirdParty(req, res, tp[1], tp[2]);
      const rm = url.pathname.match(/^\/attest\/script\/([a-f0-9]{32})(\/state|\/challenge|\/decide)?$/);
      if (rm) return await publicReview(req, res, rm[1], rm[2]);
      const em = url.pathname.match(/^\/enrol\/([a-f0-9]{32})(\/options|\/register)?$/);
      if (em) return await publicEnrol(req, res, em[1], em[2]);
      const m = url.pathname.match(/^\/approve\/([a-f0-9]{32})(\/state|\/challenge|\/decide)?$/);
      if (!m) return send(res, 404, { error: 'not_found' });
      const j = store.job(m[1]);
      if (!j) return send(res, 404, { error: 'not_found' });
      expireIfDue(j);
      if (req.method === 'GET' && !m[2]) {
        const nonce = randomBytes(16).toString('base64');
        // 0.34: a script run shows the script as this process holds it, from its own allowlist.
        const scriptContent = j.plan.script ? store.scriptEntry(j.plan.script.allowlistId)?.proposal.content ?? null : undefined;
        return send(res, 200, renderApprovalPage({ ...view(j), scriptContent }, nonce), {
          'content-security-policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; img-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'`,
          'x-frame-options': 'DENY',
        });
      }
      if (req.method === 'GET' && m[2] === '/state') return send(res, 200, view(j));
      if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
      // A state-changing call must come from the approval origin itself.
      if (req.headers.origin !== cfg.origin) throw new Refused('not_authorized', 'cross-origin request refused');
      const b = await body(req) as { decision?: string; role?: string; challengeId?: string; assertion?: AuthenticationResponseJSON };

      // v0.28: while paused, nobody can decide, so nothing is signed.
      const held = store.activePause(j.plan.targets[0]?.businessId ?? null);
      if (held) throw new Refused('paused', `approvals are paused${held.scope === 'business' ? ' for this business' : ''}: ${held.reason}`);

      if (m[2] === '/challenge') {
        const decision = b.decision === 'reject' ? 'reject' : b.decision === 'approve' ? 'approve' : null;
        const role = b.role === 'customer' ? 'customer' : b.role === 'approver' ? 'approver' : null;
        if (!decision || !role) throw new Refused('bad_request', 'decision and role are required');
        if (j.status !== 'AWAITING_APPROVAL') throw new Refused('not_awaiting', `this plan is ${j.status.toLowerCase()}`);
        // 0.116: with retries allowed, the passkey signs the allowance too.
        const c: Challenge = { id: randomBytes(32).toString('base64url'), jobId: j.jobId, digest: approvalDigest(j), decision, role, expiresAt: new Date(now().getTime() + CHALLENGE_TTL_MS).toISOString(), used: false };
        store.saveChallenge(c);
        return send(res, 200, { challengeId: c.id, options: { challenge: webauthnChallenge(c), rpId: cfg.rpId, timeout: CHALLENGE_TTL_MS, userVerification: 'required', allowCredentials: [] } });
      }

      // /decide
      const out = await store.exclusive(async () => {
        const c = b.challengeId ? store.challenge(b.challengeId) : null;
        // A policy's challenge is never a plan's (and the reverse): `kind` and the id both have to match.
        if (!c || c.jobId !== j.jobId || c.kind) throw new Refused('bad_challenge');
        if (c.used) throw new Refused('challenge_used', 'this approval prompt was already used');
        if (Date.parse(c.expiresAt) <= now().getTime()) throw new Refused('challenge_expired');
        c.used = true; store.saveChallenge(c); // consumed before verification: a failed attempt cannot be retried with it
        const cur = expireIfDue(store.job(j.jobId)!);
        if (approvalDigest(cur) !== c.digest) throw new Refused('plan_changed');
        const member = await verifiedMember(c, b.assertion);
        if (store.activePause(cur.plan.targets[0]?.businessId ?? null)) throw new Refused('paused', 'approvals were paused while you decided');
        // 0.34: a script revoked after the plan was proposed is never signed.
        if (isScriptRunAction(cur.plan.action.id) && c.decision === 'approve') assertScriptAllowed(cur.plan, (id) => store.scriptEntry(id));
        // 0.36: nor is an install from a catalog entry archived meanwhile.
        if (c.decision === 'approve') assertSoftwareAllowed(cur.plan, softwareRevoked);
        // 0.304: nor a plan admitted under a Linux maintenance schedule revoked meanwhile.
        if (c.decision === 'approve' && cur.linuxSchedule) {
          const ls = store.linuxSchedule(cur.linuxSchedule.scheduleId);
          const st = ls ? effectiveLinuxScheduleStatus(ls, now()) : 'REVOKED';
          if (st !== 'ACTIVE') throw new Refused('schedule_not_active', `the maintenance schedule this plan was admitted under is ${st.toLowerCase().replace(/_/g, ' ')}`);
        }
        const status = recordDecision(cur, member, c.role as Role, c.decision, now());
        if (status === 'SIGNED') signJob(cur, k, now());
        store.saveJob(cur);
        return { cur, member };
      });
      return send(res, 200, { ...view(out.cur), you: { name: out.member.name, credential: credentialSha256(out.member).slice(0, 16), roles: rolesFor(out.member, out.cur.plan) } });
    } catch (e) { return fail(res, e); }
  });

  internal.listen(cfg.internalPort, '127.0.0.1');
  pub.listen(cfg.publicPort, host);
  return {
    internal, pub,
    close: () => Promise.all([new Promise<void>((r) => internal.close(() => r())), new Promise<void>((r) => pub.close(() => r()))]).then(() => undefined),
  };
}

/** /internal/v1/policies, /policies/<id>, /policies/<id>/(revoke|plans) → [id?, sub?]; else null. */
function policyRoute(p: string): [string | undefined, string | undefined] | null {
  const base = '/internal/v1/policies';
  if (p === base) return [undefined, undefined];
  if (!p.startsWith(`${base}/`)) return null;
  const rest = p.slice(base.length + 1).split('/');
  if (!/^[a-f0-9]{32}$/.test(rest[0])) return null;
  if (rest.length === 1) return [rest[0], undefined];
  if (rest.length === 2 && (rest[1] === 'revoke' || rest[1] === 'plans')) return [rest[0], rest[1]];
  return null;
}

/** /internal/v1/scripts, /scripts/<id>, /scripts/<id>/revoke → [id?, sub?]; else null. */
function scriptRoute(p: string): [string | undefined, string | undefined] | null {
  const base = '/internal/v1/scripts';
  if (p === base) return [undefined, undefined];
  if (!p.startsWith(`${base}/`)) return null;
  const rest = p.slice(base.length + 1).split('/');
  if (!/^[a-f0-9]{32}$/.test(rest[0])) return null;
  if (rest.length === 1) return [rest[0], undefined];
  if (rest.length === 2 && rest[1] === 'revoke') return [rest[0], rest[1]];
  return null;
}

/** /internal/v1/automations, /automations/<id>, /automations/<id>/(revoke|plans) → [id?, sub?]; else null. */
function automationRoute(p: string): [string | undefined, string | undefined] | null {
  const base = '/internal/v1/automations';
  if (p === base) return [undefined, undefined];
  if (!p.startsWith(`${base}/`)) return null;
  const rest = p.slice(base.length + 1).split('/');
  if (!/^[a-f0-9]{32}$/.test(rest[0])) return null;
  if (rest.length === 1) return [rest[0], undefined];
  if (rest.length === 2 && (rest[1] === 'revoke' || rest[1] === 'plans')) return [rest[0], rest[1]];
  return null;
}

/** 0.266: /internal/v1/remediations, /remediations/<id>, /remediations/<id>/(revoke|plans) → [id?, sub?]; else null. */
/** /internal/v1/linux-schedules, /linux-schedules/<id>, /linux-schedules/<id>/(revoke|plans) → [id?, sub?]; else null. */
function linuxScheduleRoute(p: string): [string | undefined, string | undefined] | null {
  const base = '/internal/v1/linux-schedules';
  if (p === base) return [undefined, undefined];
  if (!p.startsWith(`${base}/`)) return null;
  const rest = p.slice(base.length + 1).split('/');
  if (!/^[a-f0-9]{32}$/.test(rest[0])) return null;
  if (rest.length === 1) return [rest[0], undefined];
  if (rest.length === 2 && (rest[1] === 'revoke' || rest[1] === 'plans')) return [rest[0], rest[1]];
  return null;
}

/** 0.317: /internal/v1/third-party-policies, /<id>, /<id>/(revoke|plans) → [id?, sub?]; else null. */
function thirdPartyRoute(p: string): [string | undefined, string | undefined] | null {
  const base = '/internal/v1/third-party-policies';
  if (p === base) return [undefined, undefined];
  if (!p.startsWith(`${base}/`)) return null;
  const rest = p.slice(base.length + 1).split('/');
  if (!/^[a-f0-9]{32}$/.test(rest[0])) return null;
  if (rest.length === 1) return [rest[0], undefined];
  if (rest.length === 2 && (rest[1] === 'revoke' || rest[1] === 'plans')) return [rest[0], rest[1]];
  return null;
}

function remediationRoute(p: string): [string | undefined, string | undefined] | null {
  const base = '/internal/v1/remediations';
  if (p === base) return [undefined, undefined];
  if (!p.startsWith(`${base}/`)) return null;
  const rest = p.slice(base.length + 1).split('/');
  if (!/^[a-f0-9]{32}$/.test(rest[0])) return null;
  if (rest.length === 1) return [rest[0], undefined];
  if (rest.length === 2 && (rest[1] === 'revoke' || rest[1] === 'plans')) return [rest[0], rest[1]];
  return null;
}

/** /internal/v1/plans, /plans/<job>, /plans/<job>/(cancel|retries) → [path, job?, '/cancel' | '/retries'?]; else null. */
function planRoute(p: string): [string, string | undefined, string | undefined] | null {
  const base = '/internal/v1/plans';
  if (p === base) return [p, undefined, undefined];
  if (!p.startsWith(`${base}/`)) return null;
  const rest = p.slice(base.length + 1).split('/');
  if (!/^[a-f0-9]{32}$/.test(rest[0])) return null;
  if (rest.length === 1) return [p, rest[0], undefined];
  if (rest.length === 2 && rest[1] === 'cancel') return [p, rest[0], '/cancel'];
  if (rest.length === 2 && rest[1] === 'retries') return [p, rest[0], '/retries'];
  return null;
}

