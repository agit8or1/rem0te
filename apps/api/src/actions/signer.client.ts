import { Injectable, ServiceUnavailableException } from '@nestjs/common';

/**
 * The portal's view of the approval signer (v0.26): its internal listener on
 * loopback. The portal can propose, poll and cancel. Nothing here can decide
 * or sign — that needs passkeys on the signer's own roster.
 */
@Injectable()
export class SignerClient {
  base(): string | null {
    const u = process.env.APPROVAL_SIGNER_INTERNAL_URL;
    if (!u) return null;
    try {
      const url = new URL(u);
      // Loopback only: the internal listener is never exposed.
      if (url.protocol !== 'http:' || !['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)) return null;
      return url.origin;
    } catch { return null; }
  }
  configured() { return !!this.base(); }

  private async call<T>(method: 'GET' | 'POST', path: string, body?: unknown): Promise<{ status: number; body: T }> {
    const b = this.base();
    if (!b) throw new ServiceUnavailableException({ code: 'APPROVAL_SIGNER_NOT_CONFIGURED', message: 'Approved actions need the approval signer (APPROVAL_SIGNER_INTERNAL_URL).' });
    let r: Response;
    try {
      r = await fetch(`${b}${path}`, { method, headers: { 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined, redirect: 'error', signal: AbortSignal.timeout(10_000) });
    } catch {
      throw new ServiceUnavailableException({ code: 'APPROVAL_SIGNER_UNREACHABLE', message: 'The approval signer is not answering.' });
    }
    return { status: r.status, body: (await r.json().catch(() => ({}))) as T };
  }

  /** A business's rules on the signer, or 'default' (which also governs the script allowlist). Read only. */
  policy(businessId: string) { return this.call<{ customerSignoff: boolean; approval?: 'direct' | 'signed' }>('GET', `/internal/v1/policy/${encodeURIComponent(businessId)}`); }
  /**
   * 0.172 (§162): how many people on the signer's roster could approve for
   * this business (and sign off as its customer), with its mode. Counts
   * only, read only; a signer before 0.172 answers 404.
   */
  approvers(businessId: string) { return this.call<{ approval?: 'direct' | 'signed'; customerSignoff?: boolean; approvers?: number; customerApprovers?: number }>('GET', `/internal/v1/approvers/${encodeURIComponent(businessId)}`); }
  /** 0.116: `retry` is the allowance the approvers will be asked to sign with the plan; the signer echoes what it holds. */
  submit(plan: unknown, retry?: { max: number; withinHours: number }) {
    return this.call<{ jobId?: string; digest?: string; status?: string; direct?: boolean; retry?: { max: number; withinHours: number } | null; approvalUrl?: string; error?: string; message?: string }>('POST', '/internal/v1/plans', retry ? { plan, retry } : { plan });
  }
  /** 0.116 (§110): ask the signer to sign a retry of an approved job. It decides; a refusal comes back as 409 with the code. */
  submitRetry(parentJobId: string, plan: unknown) {
    return this.call<{ jobId?: string; digest?: string; status?: string; retryOf?: string; approvalUrl?: string; error?: string; message?: string }>('POST', `/internal/v1/plans/${parentJobId}/retries`, { plan });
  }
  status(jobId: string) {
    return this.call<{ status?: string; digest?: string; decisions?: { name: string; role: string; decision: string; at: string }[]; envelope?: { schema: string; kid: string; plan: string; sig: string } | null; error?: string }>('GET', `/internal/v1/plans/${jobId}`);
  }
  cancel(jobId: string) { return this.call<{ status?: string }>('POST', `/internal/v1/plans/${jobId}/cancel`); }
  // ── Patch policies (v0.32) ────────────────────────────────────────────────
  // The portal proposes a policy and may revoke one. It cannot approve one
  // (that is passkeys on the signer's own page), cannot un-revoke one, and
  // cannot make the signer sign a plan the policy does not cover.
  capabilities() { return this.call<{ patchPolicies?: number; patchStaging?: number; featureUpgrades?: number; neverExpires?: number; retries?: number; kid?: string; roster?: { approvers: number }; approval?: { default: 'direct' | 'signed'; directBusinesses: number } }>('GET', '/internal/v1/capabilities'); }
  keys() { return this.call<{ keys?: { kid: string }[] }>('GET', '/internal/v1/keys'); }
  submitPolicy(policy: unknown) { return this.call<{ policyId?: string; digest?: string; status?: string; direct?: boolean; approvalUrl?: string; error?: string; message?: string }>('POST', '/internal/v1/policies', { policy }); }
  policyStatus(id: string) {
    return this.call<{ status?: string; digest?: string; direct?: boolean; approvals?: { name: string; role: string; at: string }[]; revokedAt?: string | null; signedPlans?: number; refusals?: { at: string; jobId: string; code: string; message: string }[]; error?: string }>('GET', `/internal/v1/policies/${id}`);
  }
  revokePolicy(id: string, reason: string) { return this.call<{ status?: string; revokedAt?: string; error?: string }>('POST', `/internal/v1/policies/${id}/revoke`, { reason }); }
  /** Ask the signer to sign a ring plan under a policy. It decides; a refusal comes back as 409 with the code. */
  submitUnderPolicy(id: string, body: { plan: unknown; policyDigest: string; evidence: unknown }) {
    return this.call<{ jobId?: string; digest?: string; status?: string; approvalUrl?: string; error?: string; message?: string }>('POST', `/internal/v1/policies/${id}/plans`, body);
  }

  // ── Automation policies (0.58) ────────────────────────────────────────────
  // The same shape as patch policies: propose, mirror, revoke one-way, and ask
  // for an occurrence's plan, which the signer decides. No approve, edit or
  // un-revoke.
  submitAutomation(policy: unknown) { return this.call<{ policyId?: string; digest?: string; status?: string; direct?: boolean; approvalUrl?: string; error?: string; message?: string }>('POST', '/internal/v1/automations', { policy }); }
  automationStatus(id: string) {
    return this.call<{ status?: string; digest?: string; direct?: boolean; approvals?: { name: string; role: string; at: string }[]; revokedAt?: string | null; signedPlans?: number; refusals?: { at: string; jobId: string; code: string; message: string }[]; error?: string }>('GET', `/internal/v1/automations/${id}`);
  }
  revokeAutomation(id: string, reason: string) { return this.call<{ status?: string; revokedAt?: string; error?: string }>('POST', `/internal/v1/automations/${id}/revoke`, { reason }); }
  /** Ask the signer to sign an occurrence's plan under an automation policy. It decides; a refusal is 409 with the code. */
  submitUnderAutomation(id: string, body: { plan: unknown; policyDigest: string }) {
    return this.call<{ jobId?: string; digest?: string; status?: string; approvalUrl?: string; error?: string; message?: string }>('POST', `/internal/v1/automations/${id}/plans`, body);
  }

  // ── Automatic remediation rules (0.266, §269) ─────────────────────────────
  // The same shape again: propose, mirror, revoke one-way, and ask for a
  // remediation plan, which the signer decides within the rule and its
  // limits (from its own ledger). No approve, edit or un-revoke.
  submitRemediation(rule: unknown) { return this.call<{ ruleId?: string; digest?: string; status?: string; direct?: boolean; approvalUrl?: string; error?: string; message?: string }>('POST', '/internal/v1/remediations', { rule }); }
  remediationStatus(id: string) {
    return this.call<{ status?: string; digest?: string; direct?: boolean; approvals?: { name: string; role: string; at: string }[]; revokedAt?: string | null; signedPlans?: number; refusals?: { at: string; jobId: string; code: string; message: string }[]; error?: string }>('GET', `/internal/v1/remediations/${id}`);
  }
  revokeRemediation(id: string, reason: string) { return this.call<{ status?: string; revokedAt?: string; error?: string }>('POST', `/internal/v1/remediations/${id}/revoke`, { reason }); }
  /** Ask the signer to sign a remediation plan under a rule, for the alert named. It decides; a refusal is 409 with the code. */
  submitUnderRemediation(id: string, body: { plan: unknown; ruleDigest: string; alert: unknown }) {
    return this.call<{ jobId?: string; digest?: string; status?: string; approvalUrl?: string; error?: string; message?: string }>('POST', `/internal/v1/remediations/${id}/plans`, body);
  }

  // ── Signed Linux maintenance schedules (0.304) ────────────────────────────
  // Propose, mirror, revoke one-way, and ask for a plan under one: the signer
  // admits it only inside the signed window, and it still needs its approvers.
  submitLinuxSchedule(schedule: unknown) { return this.call<{ scheduleId?: string; digest?: string; status?: string; direct?: boolean; approvalUrl?: string; error?: string; message?: string }>('POST', '/internal/v1/linux-schedules', { schedule }); }
  linuxScheduleStatus(id: string) {
    return this.call<{ status?: string; digest?: string; direct?: boolean; approvalUrl?: string; revokedAt?: string | null; refusals?: { at: string; jobId: string; code: string; message: string }[]; error?: string }>('GET', `/internal/v1/linux-schedules/${id}`);
  }
  revokeLinuxSchedule(id: string, reason: string) { return this.call<{ status?: string; revokedAt?: string; error?: string }>('POST', `/internal/v1/linux-schedules/${id}/revoke`, { reason }); }
  submitUnderLinuxSchedule(id: string, body: { plan: unknown; scheduleDigest: string; phase: string; zone: string }) {
    return this.call<{ jobId?: string; digest?: string; status?: string; direct?: boolean; approvalUrl?: string; error?: string; message?: string }>('POST', `/internal/v1/linux-schedules/${id}/plans`, body);
  }

  // ── Curated third-party update policies (0.317, §328) ─────────────────────
  // Propose, mirror, revoke one-way, and ask for a ring plan under one: the
  // signer signs it only inside the document and the curated version feed it
  // verified itself. Relaying the update repository's files to the signer
  // makes nothing verify; the signer checks them from its own pinned root.
  submitThirdPartyPolicy(policy: unknown) { return this.call<{ policyId?: string; digest?: string; status?: string; direct?: boolean; approvalUrl?: string; error?: string; message?: string }>('POST', '/internal/v1/third-party-policies', { policy }); }
  thirdPartyPolicyStatus(id: string) {
    return this.call<{ status?: string; digest?: string; direct?: boolean; approvalUrl?: string; signedPlans?: number; revokedAt?: string | null; refusals?: { at: string; jobId: string; code: string; message: string }[]; error?: string }>('GET', `/internal/v1/third-party-policies/${id}`);
  }
  revokeThirdPartyPolicy(id: string, reason: string) { return this.call<{ status?: string; revokedAt?: string; error?: string }>('POST', `/internal/v1/third-party-policies/${id}/revoke`, { reason }); }
  submitUnderThirdParty(id: string, body: { plan: unknown; policyDigest: string }) {
    return this.call<{ jobId?: string; digest?: string; status?: string; direct?: boolean; approvalUrl?: string; error?: string; message?: string }>('POST', `/internal/v1/third-party-policies/${id}/plans`, body);
  }
  relayCuratedFeed(relay: { roots: string[]; timestamp: string; snapshot: string; targets: string; feed: string | null }) { return this.call<CuratedFeedView & { error?: string; message?: string }>('POST', '/internal/v1/curated-feed', relay); }
  curatedFeed() { return this.call<CuratedFeedView & { error?: string }>('GET', '/internal/v1/curated-feed'); }

  // ── The script allowlist (v0.34) ──────────────────────────────────────────
  // The portal proposes an entry (the content and what the library says about
  // it) and may revoke one. It cannot approve or edit one: approvers add it
  // with passkeys on the signer's own page, after reading the content there.
  proposeScript(proposal: unknown) {
    return this.call<{ id?: string; status?: string; direct?: boolean; contentSha256?: string; definitionSha256?: string; approvalUrl?: string; error?: string; message?: string }>('POST', '/internal/v1/scripts', { proposal });
  }
  scriptStatus(id: string) {
    return this.call<{ id?: string; status?: string; direct?: boolean; contentSha256?: string; approvalUrl?: string; decisions?: { name: string; decision: string; at: string }[]; revokedAt?: string | null; revokeReason?: string | null; error?: string }>('GET', `/internal/v1/scripts/${id}`);
  }
  revokeScript(id: string, reason: string) { return this.call<{ status?: string; revokedAt?: string; error?: string }>('POST', `/internal/v1/scripts/${id}/revoke`, { reason }); }
  /**
   * 0.213 (§208, sec.script-proposal-orphans): the signer's entries, read
   * only, a page at a time in id order. No content. A signer before 0.213
   * answers 405.
   */
  listScripts(after?: string) {
    const page = after ? `?after=${encodeURIComponent(after)}` : '';
    return this.call<{ entries?: SignerScriptListing[]; next?: string | null; error?: string }>('GET', '/internal/v1/scripts' + page);
  }
  /** 0.213 (§208): ask the signer for a reviewer's passkey attestation of a library version, on its own page. */
  requestScriptReview(review: unknown) {
    return this.call<{ id?: string; status?: string; contentSha256?: string; expiresAt?: string; attestUrl?: string; error?: string; message?: string }>('POST', '/internal/v1/script-reviews', { review });
  }
  /** 0.213: a review request's state and, once made, the attestation (public data: a signature). */
  scriptReview(id: string) {
    return this.call<{
      id?: string; status?: string; versionId?: string; contentSha256?: string; attestUrl?: string; expiresAt?: string;
      attestation?: { requestId: string; challengeId: string; credentialId: string; clientDataJSON: string; authenticatorData: string; signature: string; userHandle?: string; userId: string; at: string; credential: string } | null;
      error?: string;
    }>('GET', `/internal/v1/script-reviews/${id}`);
  }

  // ── Revocation (v0.36) ────────────────────────────────────────────────────
  // The signed statement agents check plans against, which the portal only
  // relays (it cannot forge or shrink it), and the one-way revocation of an
  // archived software catalog entry.
  revocations() { return this.call<{ schema?: string; kid?: string; statement?: string; sig?: string; error?: string }>('GET', '/internal/v1/revocations'); }
  revokeSoftware(entryId: string, reason: string) { return this.call<{ status?: string; revokedAt?: string; error?: string; message?: string }>('POST', `/internal/v1/software/${encodeURIComponent(entryId)}/revoke`, { reason }); }

  /** v0.28: ask the signer to hold a pause. It cannot be asked to lift one; its operator does that. */
  pause(p: { scope: 'global' | 'business'; businessId?: string; reason: string; ref: string }) { return this.call<{ id?: string; error?: string }>('POST', '/internal/v1/pauses', p); }
  pauses() { return this.call<{ pauses?: { id: string; scope: string; businessId?: string; reason: string; setBy: string; at: string; ref?: string }[] }>('GET', '/internal/v1/pauses'); }
}

/** 0.213: one entry of the signer's allowlist listing. */
export interface SignerScriptListing {
  id: string; status: string; direct: boolean; contentSha256: string; definitionSha256: string;
  scriptId: string; versionId: string; name: string; version: number; businessId: string | null; businessName: string | null; risk: string;
  reviewedBy: string; proposedBy: string; reviewAttested: boolean; createdAt: string; revokedAt: string | null; revokedBy: string | null;
}

/** 0.317 (§328): what the approval signer holds of the curated version feed (its own verification, read only). */
export interface CuratedFeedView {
  pinnedRoot?: boolean;
  pinnedSha256?: string | null;
  versions?: { root: number; timestamp: number; snapshot: number; targets: number } | null;
  feed?: {
    sequence: number; issuedAt: string; expiresAt: string; catalogVersion: string; sha256: string; acceptedAt: string; verifiedAt: string;
    timestampExpires: string; targetsExpires: string; usable: boolean;
    apps: { id: string; wingetId: string; version: string; firstSeenAt: string | null; architectures: string[] }[];
  } | null;
  lastRefusal?: { at: string; code: string; message: string } | null;
}
