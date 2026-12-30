/**
 * The signer's own state, on its own disk, owned by its own Unix user.
 * Deliberately not the portal's Postgres: the portal's database is the thing
 * this process must not have to trust.
 *
 *   <dir>/signer.key        Ed25519 PKCS#8 PEM, 0600
 *   <dir>/roster.json       approvers and their passkeys (operator ceremony)
 *   <dir>/policy.json       per-business customer sign-off and (0.40) approval mode
 *   <dir>/policy-changes.log  every change to policy.json, one JSON line each, appended by
 *                           the operator CLI (0.40); nothing rewrites or truncates it
 *   <dir>/jobs/<id>.json    one per plan; decisions and the envelope
 *   <dir>/challenges/<id>.json  single-use WebAuthn challenges
 *   <dir>/counters/<sha>.json   each passkey's signature counter
 *   <dir>/policies/<id>.json    patch policies (v0.32): the document, its decisions,
 *                               the signer's signature and the ledger
 *   <dir>/revocations/<id>.json patch policy revocations: write-once, never removed
 *   <dir>/pauses/<id>.json      pauses (v0.28): created by the operator CLI or at the
 *                               portal's request; cleared only by the operator CLI
 *   <dir>/device-keys/<sha>.json  device result keys (v0.34), pinned when a policy naming
 *                               the computer is first approved: write-once, removed only
 *                               by the operator CLI (device-key forget)
 *   <dir>/scripts/<id>.json     the script allowlist (v0.34): each entry's proposal,
 *                               the content, the hashes this process computed, decisions
 *   <dir>/script-revocations/<sha256>.json  revoked script CONTENT hashes: write-once,
 *                               never removed, and never proposable again
 *   <dir>/software-revocations/<entryId>.json  archived software catalog entries (v0.36):
 *                               write-once, never removed; nothing from them is installed again
 *   <dir>/revocations.json      every revocation ever published in a statement (v0.36), so
 *                               the signed statement never shrinks, whatever is on disk
 *   <dir>/automations/<id>.json automation policies (0.58): the document, its decisions,
 *                               the signer's signature and the ledger of occurrence plans
 *   <dir>/automation-revocations/<id>.json  their revocations: write-once, never removed
 *   <dir>/remediations/<id>.json  automatic remediation rules (0.266, §269): the document, its
 *                               decisions, the signer's signature and the ledger of remediation plans
 *   <dir>/remediation-revocations/<id>.json  their revocations: write-once, never removed
 *   <dir>/linux-schedules/<id>.json  signed Linux maintenance schedules (0.304): the document,
 *                               its decisions, the signer's signature and the plans admitted under it
 *   <dir>/linux-schedule-revocations/<id>.json  their revocations: write-once, never removed
 *   <dir>/third-party-policies/<id>.json  curated third-party update policies (0.317, §328):
 *                               the document, its decisions, the signer's signature and the
 *                               ledger of ring plans signed under it
 *   <dir>/third-party-revocations/<id>.json  their revocations: write-once, never removed
 *   <dir>/update-trust/pinned-root.json  (0.317, §328) version 1 of the update repository's
 *                               root, pinned by the operator CLI (update-root pin) with the
 *                               SHA-256 they read out: write-once, never written by the
 *                               serving process
 *   <dir>/update-trust/feed.json  the newest root reached, the metadata versions accepted
 *                               (rollback), and the curated version feed last verified
 *   <dir>/script-reviews/<id>.json  review requests (0.213, §208): a library version a reviewer
 *                               attests with their passkey on this signer's page, and the assertion
 *   <dir>/review-attestations/<challengeId>.json  which allowlist entry each attestation was
 *                               admitted with: one entry per attestation (a replay is refused)
 *   <dir>/high-risk-content/<sha256>.json  (0.216, §211) script CONTENT hashes this process has
 *                               seen declared high risk (a proposal or a review request) or
 *                               classified high itself: write-once, never removed, so the same
 *                               bytes proposed later under a lower label are still high risk
 *   <dir>/script-history/<scriptId>/high/<versionId>.json  (0.221, §216) the versions of each
 *                               script this process has seen high risk, and
 *   <dir>/script-history/<scriptId>/reviewed/<versionId>.json  the independent reviews it verified
 *                               of a version it judged below high: write-once, never removed, each
 *                               with a sequence number from <dir>/script-history/seq.json, so a
 *                               version that lowers a script's risk from high is recognised
 *   <dir>/script-history/seeded.json  written once, when the history was first filled from the
 *                               entries and review records this process already held
 *   <dir>/invites/<id>.json     approver enrolment invites (0.220, §215): created by the operator
 *                               CLI only (wx); the serving process records wrong codes and the
 *                               passkey created on its page, never a roster member
 *   <dir>/invite-outcomes/<id>.json  the operator's confirmation or cancellation of an invite:
 *                               write-once, CLI only
 *   <dir>/rp.json               the origin and RP ID the serving process last started with (0.220),
 *                               so the CLI can check a passkey's RP ID against the page's
 *
 * The serving process never writes roster.json or policy.json: those belong
 * to the operator CLI. Counters live apart so that saving one can never
 * overwrite a `roster disable` that landed a moment earlier.
 *
 * Writes are write-temp-then-rename, so a crash leaves the old file or the
 * new one, never half of either. One process; a promise chain serialises
 * every mutation so two approvals cannot race past the quorum check.
 */
import { appendFileSync, existsSync, linkSync, mkdirSync, readFileSync, readdirSync, renameSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import * as path from 'node:path';
import type { RemediationRecord } from './remediation';
import type { LinuxScheduleRecord } from './linux-schedule';
import type { FeedStore, TpRecord } from './third-party';
import type { AutomationRecord, Challenge, DevicePin, EnrolInvite, HighRiskMark, InviteOutcome, JobRecord, Policy, PolicyRecord, RevocationSet, Roster, ScriptAllowRecord, ScriptHighMark, ScriptHistory, ScriptReviewMark, ScriptReviewRecord } from './core';

const ID = /^[a-f0-9]{32}$/;
/** A library script or version id, as the proposals name it (actions/script-run.ts Id). */
const SCRIPT_ID = /^[A-Za-z0-9_-]{8,64}$/;

export class SignerStore {
  private chain: Promise<unknown> = Promise.resolve();
  constructor(readonly dir: string) {
    for (const d of ['jobs', 'challenges', 'counters', 'pauses', 'policies', 'revocations', 'device-keys', 'scripts', 'script-revocations', 'software-revocations', 'automations', 'automation-revocations', 'remediations', 'remediation-revocations', 'linux-schedules', 'linux-schedule-revocations', 'third-party-policies', 'third-party-revocations', 'update-trust', 'script-reviews', 'review-attestations', 'high-risk-content', 'script-history', 'invites', 'invite-outcomes']) mkdirSync(path.join(dir, d), { recursive: true, mode: 0o700 });
  }

  /** Run fn with every other mutation waiting. */
  exclusive<T>(fn: () => T | Promise<T>): Promise<T> {
    const next = this.chain.then(fn, fn);
    this.chain = next.catch(() => undefined);
    return next;
  }

  private write(file: string, value: unknown) {
    const tmp = `${file}.${randomBytes(6).toString('hex')}.tmp`;
    writeFileSync(tmp, JSON.stringify(value, null, 2), { mode: 0o600 });
    renameSync(tmp, file);
  }
  private read<T>(file: string): T | null {
    if (!existsSync(file)) return null;
    return JSON.parse(readFileSync(file, 'utf8')) as T;
  }

  keyPem(): string { return readFileSync(path.join(this.dir, 'signer.key'), 'utf8'); }
  roster(): Roster { return this.read<Roster>(path.join(this.dir, 'roster.json')) ?? { members: [] }; }
  saveRoster(r: Roster) { this.write(path.join(this.dir, 'roster.json'), r); }
  policy(): Policy { return this.read<Policy>(path.join(this.dir, 'policy.json')) ?? { default: { customerSignoff: false }, businesses: {} }; }
  savePolicy(p: Policy) { this.write(path.join(this.dir, 'policy.json'), p); }
  /** 0.40: the operator CLI's record of a policy change. Append only. */
  appendPolicyChange(entry: { at: string; business: string; before: unknown; after: unknown; by: string }) {
    appendFileSync(path.join(this.dir, 'policy-changes.log'), `${JSON.stringify(entry)}\n`, { mode: 0o600, flag: 'a' });
  }

  job(id: string): JobRecord | null { return ID.test(id) ? this.read<JobRecord>(path.join(this.dir, 'jobs', `${id}.json`)) : null; }
  saveJob(j: JobRecord) { if (!ID.test(j.jobId)) throw new Error('bad job id'); this.write(path.join(this.dir, 'jobs', `${j.jobId}.json`), j); }
  jobs(): string[] { return readdirSync(path.join(this.dir, 'jobs')).filter((f) => f.endsWith('.json')).map((f) => f.slice(0, -5)); }

  challenge(id: string): Challenge | null { return /^[A-Za-z0-9_-]{20,64}$/.test(id) ? this.read<Challenge>(path.join(this.dir, 'challenges', `${id}.json`)) : null; }
  counter(credentialSha256: string): number {
    if (!/^[a-f0-9]{64}$/.test(credentialSha256)) return 0;
    return this.read<{ counter: number }>(path.join(this.dir, 'counters', `${credentialSha256}.json`))?.counter ?? 0;
  }
  saveCounter(credentialSha256: string, counter: number) {
    if (!/^[a-f0-9]{64}$/.test(credentialSha256)) throw new Error('bad credential hash');
    this.write(path.join(this.dir, 'counters', `${credentialSha256}.json`), { counter });
  }
  saveChallenge(c: Challenge) { this.write(path.join(this.dir, 'challenges', `${c.id}.json`), c); }

  // ── Patch policies (v0.32) ────────────────────────────────────────────────
  // One file each. The serving process creates, records decisions on, signs,
  // revokes and appends to a policy's ledger; nothing it does reactivates a
  // revoked one, and nothing over HTTP can.
  /**
   * A policy, with any revocation applied. Revocation is its own write-once
   * file (revocations/<id>.json), so neither the serving process nor the CLI
   * can lose one by rewriting the policy file, and nothing removes it.
   */
  patchPolicy(id: string): PolicyRecord | null {
    if (!ID.test(id)) return null;
    const r = this.read<PolicyRecord>(path.join(this.dir, 'policies', `${id}.json`));
    if (!r) return null;
    const rev = this.read<Revocation>(path.join(this.dir, 'revocations', `${id}.json`));
    if (rev) Object.assign(r, { status: 'REVOKED', revokedAt: rev.at, revokedBy: rev.by, revokeReason: rev.reason });
    return r;
  }
  /** Revoke a policy. Returns false if it already was; the first revocation stands. */
  revokePatchPolicy(id: string, rev: Revocation): boolean {
    if (!ID.test(id)) throw new Error('bad policy id');
    try { writeFileSync(path.join(this.dir, 'revocations', `${id}.json`), JSON.stringify(rev, null, 2), { mode: 0o600, flag: 'wx' }); return true; } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'EEXIST') return false;
      throw e;
    }
  }
  savePatchPolicy(r: PolicyRecord) { if (!ID.test(r.policyId)) throw new Error('bad policy id'); this.write(path.join(this.dir, 'policies', `${r.policyId}.json`), r); }
  patchPolicies(): string[] { return readdirSync(path.join(this.dir, 'policies')).filter((f) => /^[a-f0-9]{32}\.json$/.test(f)).map((f) => f.slice(0, -5)); }

  // ── Automation policies (0.58) ────────────────────────────────────────────
  // As patch policies: one file each, revocation its own write-once file, so
  // nothing that rewrites a policy can lose one, and nothing removes it.
  automation(id: string): AutomationRecord | null {
    if (!ID.test(id)) return null;
    const r = this.read<AutomationRecord>(path.join(this.dir, 'automations', `${id}.json`));
    if (!r) return null;
    const rev = this.read<Revocation>(path.join(this.dir, 'automation-revocations', `${id}.json`));
    if (rev) Object.assign(r, { status: 'REVOKED', revokedAt: rev.at, revokedBy: rev.by, revokeReason: rev.reason });
    return r;
  }
  /** Revoke an automation policy. Returns false if it already was; the first revocation stands. */
  revokeAutomation(id: string, rev: Revocation): boolean {
    if (!ID.test(id)) throw new Error('bad automation id');
    try { writeFileSync(path.join(this.dir, 'automation-revocations', `${id}.json`), JSON.stringify(rev, null, 2), { mode: 0o600, flag: 'wx' }); return true; } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'EEXIST') return false;
      throw e;
    }
  }
  saveAutomation(r: AutomationRecord) { if (!ID.test(r.policyId)) throw new Error('bad automation id'); this.write(path.join(this.dir, 'automations', `${r.policyId}.json`), r); }
  automations(): string[] { return readdirSync(path.join(this.dir, 'automations')).filter((f) => /^[a-f0-9]{32}\.json$/.test(f)).map((f) => f.slice(0, -5)); }

  // ── Automatic remediation rules (0.266, §269) ─────────────────────────────
  // As automation policies: one file each, revocation its own write-once file.
  remediation(id: string): RemediationRecord | null {
    if (!ID.test(id)) return null;
    const r = this.read<RemediationRecord>(path.join(this.dir, 'remediations', `${id}.json`));
    if (!r) return null;
    const rev = this.read<Revocation>(path.join(this.dir, 'remediation-revocations', `${id}.json`));
    if (rev) Object.assign(r, { status: 'REVOKED', revokedAt: rev.at, revokedBy: rev.by, revokeReason: rev.reason });
    return r;
  }
  /** Revoke a remediation rule. Returns false if it already was; the first revocation stands. */
  revokeRemediation(id: string, rev: Revocation): boolean {
    if (!ID.test(id)) throw new Error('bad remediation id');
    try { writeFileSync(path.join(this.dir, 'remediation-revocations', `${id}.json`), JSON.stringify(rev, null, 2), { mode: 0o600, flag: 'wx' }); return true; } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'EEXIST') return false;
      throw e;
    }
  }
  saveRemediation(r: RemediationRecord) { if (!ID.test(r.ruleId)) throw new Error('bad remediation id'); this.write(path.join(this.dir, 'remediations', `${r.ruleId}.json`), r); }
  remediations(): string[] { return readdirSync(path.join(this.dir, 'remediations')).filter((f) => /^[a-f0-9]{32}\.json$/.test(f)).map((f) => f.slice(0, -5)); }

  // ── Signed Linux maintenance schedules (0.304) ────────────────────────────
  // As remediation rules: one file each, revocation its own write-once file.
  linuxSchedule(id: string): LinuxScheduleRecord | null {
    if (!ID.test(id)) return null;
    const r = this.read<LinuxScheduleRecord>(path.join(this.dir, 'linux-schedules', `${id}.json`));
    if (!r) return null;
    const rev = this.read<Revocation>(path.join(this.dir, 'linux-schedule-revocations', `${id}.json`));
    if (rev) Object.assign(r, { status: 'REVOKED', revokedAt: rev.at, revokedBy: rev.by, revokeReason: rev.reason });
    return r;
  }
  /** Revoke a schedule. Returns false if it already was; the first revocation stands. */
  revokeLinuxSchedule(id: string, rev: Revocation): boolean {
    if (!ID.test(id)) throw new Error('bad schedule id');
    try { writeFileSync(path.join(this.dir, 'linux-schedule-revocations', `${id}.json`), JSON.stringify(rev, null, 2), { mode: 0o600, flag: 'wx' }); return true; } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'EEXIST') return false;
      throw e;
    }
  }
  saveLinuxSchedule(r: LinuxScheduleRecord) { if (!ID.test(r.scheduleId)) throw new Error('bad schedule id'); this.write(path.join(this.dir, 'linux-schedules', `${r.scheduleId}.json`), r); }
  linuxSchedules(): string[] { return readdirSync(path.join(this.dir, 'linux-schedules')).filter((f) => /^[a-f0-9]{32}\.json$/.test(f)).map((f) => f.slice(0, -5)); }

  // ── Curated third-party update policies (0.317, §328) ─────────────────────
  // As Linux schedules: one file each, revocation its own write-once file.
  thirdPartyPolicy(id: string): TpRecord | null {
    if (!ID.test(id)) return null;
    const r = this.read<TpRecord>(path.join(this.dir, 'third-party-policies', `${id}.json`));
    if (!r) return null;
    const rev = this.read<Revocation>(path.join(this.dir, 'third-party-revocations', `${id}.json`));
    if (rev) Object.assign(r, { status: 'REVOKED', revokedAt: rev.at, revokedBy: rev.by, revokeReason: rev.reason });
    return r;
  }
  /** Revoke a third-party policy. Returns false if it already was; the first revocation stands. */
  revokeThirdPartyPolicy(id: string, rev: Revocation): boolean {
    if (!ID.test(id)) throw new Error('bad policy id');
    try { writeFileSync(path.join(this.dir, 'third-party-revocations', `${id}.json`), JSON.stringify(rev, null, 2), { mode: 0o600, flag: 'wx' }); return true; } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'EEXIST') return false;
      throw e;
    }
  }
  saveThirdPartyPolicy(r: TpRecord) { if (!ID.test(r.policyId)) throw new Error('bad policy id'); this.write(path.join(this.dir, 'third-party-policies', `${r.policyId}.json`), r); }
  thirdPartyPolicies(): string[] { return readdirSync(path.join(this.dir, 'third-party-policies')).filter((f) => /^[a-f0-9]{32}\.json$/.test(f)).map((f) => f.slice(0, -5)); }

  /** The root the operator pinned (version 1), or null when none is pinned. */
  pinnedRoot(): Buffer | null {
    const f = path.join(this.dir, 'update-trust', 'pinned-root.json');
    try { return readFileSync(f); } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'ENOENT') return null;
      throw e;
    }
  }
  /**
   * CLI only: pin a root. Write-once; `replace` (the operator's explicit
   * choice) moves the old pin and the feed state it verified aside (kept,
   * never deleted) and pins this one.
   */
  pinRoot(raw: Buffer, replace: boolean): boolean {
    const d = path.join(this.dir, 'update-trust');
    const f = path.join(d, 'pinned-root.json');
    // The CLI runs outside the server's promise chain. Serialize pin operations
    // across processes and publish only complete files, without overwriting a
    // competing pin. A lock left by a crashed CLI needs operator inspection.
    const lock = path.join(d, 'pin.lock');
    mkdirSync(lock, { mode: 0o700 });
    const staged = path.join(lock, 'new-root');
    try {
      writeFileSync(staged, raw, { mode: 0o600, flag: 'wx' });
      if (replace) {
        const stamp = new Date().toISOString().replace(/[:.]/g, '-') + '-' + randomBytes(8).toString('hex');
        const old = path.join(d, `pinned-root.${stamp}.replaced`);
        try { renameSync(f, old); } catch (e) {
          if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
        }
        try { renameSync(path.join(d, 'feed.json'), path.join(d, `feed.${stamp}.replaced`)); } catch (e) {
          if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
        }
      }
      try { linkSync(staged, f); } catch (e) {
        if ((e as NodeJS.ErrnoException).code === 'EEXIST') return false;
        throw e;
      }
      return true;
    } finally {
      try { unlinkSync(staged); } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
      }
      rmdirSync(lock);
    }
  }
  feedStore(): FeedStore | null { return this.read<FeedStore>(path.join(this.dir, 'update-trust', 'feed.json')); }
  saveFeedStore(s: FeedStore) { this.write(path.join(this.dir, 'update-trust', 'feed.json'), s); }

  // ── Device result keys (v0.34) ────────────────────────────────────────────
  // One file per enrolled identity, created with 'wx': the serving process
  // can add a pin and never change one. Only the operator CLI removes one.
  devicePin(identity: string): DevicePin | null {
    return /^[a-f0-9]{64}$/.test(identity) ? this.read<DevicePin>(path.join(this.dir, 'device-keys', `${identity}.json`)) : null;
  }
  /** Pin a key. Returns false if the identity already has one; the first pin stands. */
  pinDeviceKey(p: DevicePin): boolean {
    if (!/^[a-f0-9]{64}$/.test(p.identity)) throw new Error('bad device identity');
    try { writeFileSync(path.join(this.dir, 'device-keys', `${p.identity}.json`), JSON.stringify(p, null, 2), { mode: 0o600, flag: 'wx' }); return true; } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'EEXIST') return false;
      throw e;
    }
  }
  devicePins(): DevicePin[] {
    return readdirSync(path.join(this.dir, 'device-keys')).filter((f) => /^[a-f0-9]{64}\.json$/.test(f))
      .map((f) => this.read<DevicePin>(path.join(this.dir, 'device-keys', f))).filter((p): p is DevicePin => !!p);
  }
  /** Operator CLI only. */
  forgetDevicePin(identity: string): boolean {
    if (!/^[a-f0-9]{64}$/.test(identity)) return false;
    try { unlinkSync(path.join(this.dir, 'device-keys', `${identity}.json`)); return true; } catch { return false; }
  }

  // ── The script allowlist (v0.34) ──────────────────────────────────────────
  // One file per entry. Revocation is by CONTENT hash, in its own write-once
  // file: rewriting an entry cannot lose one, and a revoked script cannot be
  // put back under a new entry id.
  scriptEntry(id: string): ScriptAllowRecord | null {
    if (!ID.test(id)) return null;
    const r = this.read<ScriptAllowRecord>(path.join(this.dir, 'scripts', `${id}.json`));
    if (!r) return null;
    const rev = this.scriptRevocation(r.contentSha256);
    if (rev) Object.assign(r, { revokedAt: rev.at, revokedBy: rev.by, revokeReason: rev.reason });
    return r;
  }
  scriptRevocation(contentSha256: string): Revocation | null {
    return /^[a-f0-9]{64}$/.test(contentSha256) ? this.read<Revocation>(path.join(this.dir, 'script-revocations', `${contentSha256}.json`)) : null;
  }
  saveScriptEntry(r: ScriptAllowRecord) { if (!ID.test(r.id)) throw new Error('bad script entry id'); this.write(path.join(this.dir, 'scripts', `${r.id}.json`), r); }
  scriptEntries(): string[] { return readdirSync(path.join(this.dir, 'scripts')).filter((f) => /^[a-f0-9]{32}\.json$/.test(f)).map((f) => f.slice(0, -5)); }
  /** Revoke a script's content hash. Returns false if it already was; the first revocation stands. */
  revokeScript(contentSha256: string, rev: Revocation): boolean {
    if (!/^[a-f0-9]{64}$/.test(contentSha256)) throw new Error('bad content hash');
    try { writeFileSync(path.join(this.dir, 'script-revocations', `${contentSha256}.json`), JSON.stringify(rev, null, 2), { mode: 0o600, flag: 'wx' }); return true; } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'EEXIST') return false;
      throw e;
    }
  }

  // ── High-risk content (0.216, §211) ───────────────────────────────────────
  // What this process has seen declared, or classified, high risk, by content
  // hash. Written once with 'wx' (the first sighting stands) and never removed:
  // nothing over HTTP and no CLI command forgets one.
  highRiskContent(contentSha256: string): HighRiskMark | null {
    return /^[a-f0-9]{64}$/.test(contentSha256) ? this.read<HighRiskMark>(path.join(this.dir, 'high-risk-content', `${contentSha256}.json`)) : null;
  }
  /** Remember it. Returns false if it already was. */
  rememberHighRisk(contentSha256: string, mark: HighRiskMark): boolean {
    if (!/^[a-f0-9]{64}$/.test(contentSha256)) throw new Error('bad content hash');
    try { writeFileSync(path.join(this.dir, 'high-risk-content', `${contentSha256}.json`), JSON.stringify(mark, null, 2), { mode: 0o600, flag: 'wx' }); return true; } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'EEXIST') return false;
      throw e;
    }
  }
  highRiskContents(): string[] { return readdirSync(path.join(this.dir, 'high-risk-content')).filter((f) => /^[a-f0-9]{64}\.json$/.test(f)).map((f) => f.slice(0, -5)); }

  // ── Per-script risk history (0.221, §216) ────────────────────────────────
  // Which versions of a script this process has seen high, and which
  // independent reviews it verified since. Written once with 'wx' (the first
  // mark of a version stands) and never removed: nothing over HTTP and no CLI
  // command forgets one. The sequence number orders them; call inside exclusive().
  scriptHistory(scriptId: string): ScriptHistory {
    if (!SCRIPT_ID.test(scriptId)) return { highs: [], reviews: [] };
    const list = <T>(sub: string): T[] => {
      const d = path.join(this.dir, 'script-history', scriptId, sub);
      if (!existsSync(d)) return [];
      return readdirSync(d).filter((f) => /^[A-Za-z0-9_-]{8,64}\.json$/.test(f)).map((f) => this.read<T>(path.join(d, f))).filter((x): x is NonNullable<typeof x> => !!x) as T[];
    };
    return { highs: list<ScriptHighMark>('high'), reviews: list<ScriptReviewMark>('reviewed') };
  }
  /** Mark a version seen high. Returns false if it already was. */
  rememberScriptHigh(m: Omit<ScriptHighMark, 'seq'>): boolean { return this.markScript('high', m); }
  /** Mark an independent review verified. Returns false if that version already had one. */
  rememberScriptReview(m: Omit<ScriptReviewMark, 'seq'>): boolean { return this.markScript('reviewed', m); }
  private markScript(sub: 'high' | 'reviewed', m: { scriptId: string; versionId: string }): boolean {
    if (!SCRIPT_ID.test(m.scriptId) || !SCRIPT_ID.test(m.versionId)) throw new Error('bad script history id');
    const d = path.join(this.dir, 'script-history', m.scriptId, sub);
    const f = path.join(d, `${m.versionId}.json`);
    // No existsSync first (CodeQL js/file-system-race): the 'wx' write below is the one atomic test.
    mkdirSync(d, { recursive: true, mode: 0o700 });
    const seqFile = path.join(this.dir, 'script-history', 'seq.json');
    const seq = (this.read<{ seq: number }>(seqFile)?.seq ?? 0) + 1;
    try { writeFileSync(f, JSON.stringify({ seq, ...m }, null, 2), { mode: 0o600, flag: 'wx' }); } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'EEXIST') return false;
      throw e;
    }
    this.write(seqFile, { seq });
    return true;
  }
  scriptHistories(): string[] { return readdirSync(path.join(this.dir, 'script-history')).filter((f) => SCRIPT_ID.test(f)); }
  scriptHistorySeeded(): boolean { return existsSync(path.join(this.dir, 'script-history', 'seeded.json')); }
  markScriptHistorySeeded(at: string, highs: number, reviews: number) {
    writeFileSync(path.join(this.dir, 'script-history', 'seeded.json'), JSON.stringify({ at, highs, reviews }, null, 2), { mode: 0o600, flag: 'wx' });
  }
  scriptReviews(): string[] { return readdirSync(path.join(this.dir, 'script-reviews')).filter((f) => /^[a-f0-9]{32}\.json$/.test(f)).map((f) => f.slice(0, -5)); }

  // ── Review attestations (0.213, §208) ─────────────────────────────────────
  scriptReview(id: string): ScriptReviewRecord | null { return ID.test(id) ? this.read<ScriptReviewRecord>(path.join(this.dir, 'script-reviews', `${id}.json`)) : null; }
  saveScriptReview(r: ScriptReviewRecord) { if (!ID.test(r.id)) throw new Error('bad review id'); this.write(path.join(this.dir, 'script-reviews', `${r.id}.json`), r); }
  /** The allowlist entry an attestation was admitted with, or null. */
  attestationUse(challengeId: string): string | null {
    return /^[A-Za-z0-9_-]{20,64}$/.test(challengeId) ? this.read<{ allowlistId: string }>(path.join(this.dir, 'review-attestations', `${challengeId}.json`))?.allowlistId ?? null : null;
  }
  /** Record it. Replaces an earlier binding only when the caller has decided that entry no longer stands (rejected). */
  bindAttestation(challengeId: string, allowlistId: string, at: string) {
    if (!/^[A-Za-z0-9_-]{20,64}$/.test(challengeId) || !ID.test(allowlistId)) throw new Error('bad attestation binding');
    this.write(path.join(this.dir, 'review-attestations', `${challengeId}.json`), { allowlistId, at });
  }

  // ── Approver enrolment invites (0.220, §215) ──────────────────────────────
  invite(id: string): EnrolInvite | null { return ID.test(id) ? this.read<EnrolInvite>(path.join(this.dir, 'invites', `${id}.json`)) : null; }
  /** Operator CLI only: a new invite, never over an existing one. */
  createInvite(inv: EnrolInvite) {
    if (!ID.test(inv.id)) throw new Error('bad invite id');
    writeFileSync(path.join(this.dir, 'invites', `${inv.id}.json`), JSON.stringify(inv, null, 2), { mode: 0o600, flag: 'wx' });
  }
  /** The serving process: a wrong code counted, or the passkey created on its page. */
  saveInvite(inv: EnrolInvite) { if (!ID.test(inv.id)) throw new Error('bad invite id'); this.write(path.join(this.dir, 'invites', `${inv.id}.json`), inv); }
  invites(): string[] { return readdirSync(path.join(this.dir, 'invites')).filter((f) => /^[a-f0-9]{32}\.json$/.test(f)).map((f) => f.slice(0, -5)); }
  inviteOutcome(id: string): InviteOutcome | null { return ID.test(id) ? this.read<InviteOutcome>(path.join(this.dir, 'invite-outcomes', `${id}.json`)) : null; }
  /** Operator CLI only. Returns false if the invite already has one; the first stands. */
  setInviteOutcome(id: string, o: InviteOutcome): boolean {
    if (!ID.test(id)) throw new Error('bad invite id');
    try { writeFileSync(path.join(this.dir, 'invite-outcomes', `${id}.json`), JSON.stringify(o, null, 2), { mode: 0o600, flag: 'wx' }); return true; } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'EEXIST') return false;
      throw e;
    }
  }
  /** What the serving process started with (0.220): read by the CLI, never trusted for a decision. */
  rpConfig(): { origin: string; rpId: string; at: string } | null { return this.read(path.join(this.dir, 'rp.json')); }
  saveRpConfig(c: { origin: string; rpId: string; at: string }) { this.write(path.join(this.dir, 'rp.json'), c); }

  /** Every revoked script content hash on disk. */
  scriptRevocations(): string[] {
    return readdirSync(path.join(this.dir, 'script-revocations')).filter((f) => /^[a-f0-9]{64}\.json$/.test(f)).map((f) => f.slice(0, -5));
  }

  // ── Software revocations (v0.36) ──────────────────────────────────────────
  // One write-once file per archived catalog entry id. The portal asks when an
  // entry is archived; the operator CLI can too. Nothing removes one.
  softwareRevocation(entryId: string): Revocation | null {
    return /^[A-Za-z0-9_-]{8,64}$/.test(entryId) ? this.read<Revocation>(path.join(this.dir, 'software-revocations', `${entryId}.json`)) : null;
  }
  /** Revoke a software catalog entry. Returns false if it already was; the first revocation stands. */
  revokeSoftware(entryId: string, rev: Revocation): boolean {
    if (!/^[A-Za-z0-9_-]{8,64}$/.test(entryId)) throw new Error('bad software entry id');
    try { writeFileSync(path.join(this.dir, 'software-revocations', `${entryId}.json`), JSON.stringify(rev, null, 2), { mode: 0o600, flag: 'wx' }); return true; } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'EEXIST') return false;
      throw e;
    }
  }
  softwareRevocations(): string[] {
    return readdirSync(path.join(this.dir, 'software-revocations')).filter((f) => /^[A-Za-z0-9_-]{8,64}\.json$/.test(f)).map((f) => f.slice(0, -5));
  }

  // ── The published revocation set (v0.36) ──────────────────────────────────
  // Only ever replaced by a superset (core.ts mergeRevocations).
  publishedRevocations(): RevocationSet | null { return this.read<RevocationSet>(path.join(this.dir, 'revocations.json')); }
  savePublishedRevocations(set: RevocationSet) { this.write(path.join(this.dir, 'revocations.json'), set); }

  // ── Pauses (v0.28) ────────────────────────────────────────────────────────
  // One file each, so the serving process (which only ever creates one) and
  // the operator CLI (which clears) never overwrite each other's write.
  pauses(): Pause[] {
    return readdirSync(path.join(this.dir, 'pauses')).filter((f) => /^[a-f0-9]{16}\.json$/.test(f))
      .map((f) => this.read<Pause>(path.join(this.dir, 'pauses', f))).filter((p): p is Pause => !!p);
  }
  activePause(businessId: string | null): Pause | null {
    return this.pauses().filter((p) => !p.clearedAt && (p.scope === 'global' || (businessId && p.businessId === businessId))).sort((a, b) => (a.scope === b.scope ? 0 : a.scope === 'global' ? -1 : 1))[0] ?? null;
  }
  addPause(p: Omit<Pause, 'id'>): Pause {
    const full: Pause = { id: randomBytes(8).toString('hex'), ...p };
    writeFileSync(path.join(this.dir, 'pauses', `${full.id}.json`), JSON.stringify(full, null, 2), { mode: 0o600, flag: 'wx' });
    return full;
  }
  savePause(p: Pause) { if (!/^[a-f0-9]{16}$/.test(p.id)) throw new Error('bad pause id'); this.write(path.join(this.dir, 'pauses', `${p.id}.json`), p); }
}

export interface Pause {
  id: string; scope: 'global' | 'business'; businessId?: string; reason: string;
  setBy: 'operator' | 'portal'; ref?: string; at: string; clearedAt?: string; clearReason?: string;
}

export interface Revocation { at: string; by: 'portal' | 'operator'; reason: string }
