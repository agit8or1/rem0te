/**
 * Feature upgrade policies in the console (0.247, §246, roadmap
 * `pm.feature-upgrade-console`): the wire types of the 0.245 routes and the
 * words the page draws for them.
 *
 * Pure: no import beyond types, no clock, no fetch. Display only: the server
 * judges eligibility, refuses ineligible devices and records every window's
 * outcome; nothing here decides any of it. In particular the page never
 * writes its own sentence about what a feature upgrade policy does: the
 * server's `unvalidated` text (FEATURE_UPGRADE_UNVALIDATED in
 * apps/api/src/actions/patch-policy.ts) is drawn wherever a policy is shown.
 */

import type { Tone } from '@/components/common/status-badge';
import type { PolicyWindowInput } from '@/lib/patching';

/**
 * The target releases the API accepts (FEATURE_RELEASE_IDS in
 * apps/api/src/actions/patch-policy.ts). §246 checks the two lists agree, so a
 * release the API drops is not offered here.
 */
export const FEATURE_RELEASE_IDS = ['24H2', '25H2'] as const;
export type FeatureRelease = (typeof FEATURE_RELEASE_IDS)[number];

/** The nine eligibility checks, in the order feature-upgrade.ts adds them. */
export const CHECK_IDS = ['windows', 'architecture', 'tpm', 'secure_boot', 'memory', 'storage', 'processor', 'offered', 'update_manager'] as const;

/** At most this many days, as the API's MAX_POLICY_DAYS; a feature upgrade policy always expires. */
export const MAX_FEATURE_UPGRADE_DAYS = 90;
/** At most this many devices in one policy, as the API's MAX_RING_TARGETS. */
export const MAX_FEATURE_UPGRADE_DEVICES = 25;

export type CheckState = 'pass' | 'fail' | 'unknown';
export interface UpgradeCheck { id: string; label: string; state: CheckState; detail: string }

export interface EligibilityComputer {
  endpointId: string; hostname: string; eligible: boolean;
  target: { release: string; name: string; build: number };
  checks: UpgradeCheck[]; reasons: string[];
  outOfServicing: { endsOn: string; detail: string } | null;
}
export interface EligibilityView { release: string; unvalidated: string; eligible: number; outOfServicing: number; computers: EligibilityComputer[] }

export interface WindowOutcome {
  at: string; windowKey: string | null; ok: boolean; code: string; message: string;
  featureUpgrade?: { release: string; computers: { endpointId: string; hostname: string; eligible: boolean; reasons: string[]; outOfServicing: { endsOn: string } | null }[] };
}
export interface FeatureUpgradeRow {
  id: string; name: string; status: string; expiresAt: string | null; createdAt: string; approvalUrl: string | null;
  featureUpgrade: { version: number; product: string; release: string } | null;
  computers: number; window: PolicyWindowInput; schedule: string; reboot: string;
  nextWindow: { start: string; end: string } | null;
  lastProposal: WindowOutcome | null;
  /** The server's own sentence: nothing is installed under it. */
  unvalidated: string;
}

/** A policy's status in words. ACTIVE is "Approved": an approved feature upgrade policy runs nothing. */
export function policyStatusWords(status: string): { tone: Tone; label: string } {
  switch (status) {
    case 'AWAITING_APPROVAL': return { tone: 'pending', label: 'Awaiting approval' };
    case 'ACTIVE': return { tone: 'info', label: 'Approved' };
    case 'EXPIRED': return { tone: 'neutral', label: 'Expired' };
    case 'REVOKED': return { tone: 'neutral', label: 'Revoked' };
    case 'REJECTED': return { tone: 'critical', label: 'Rejected' };
    default: return { tone: 'unknown', label: status.toLowerCase().replace(/_/g, ' ') || 'unknown' };
  }
}

/** One check's state in words. Unknown is never eligible, so it is never drawn as a pass. */
export function checkWords(state: string): { tone: Tone; label: string } {
  if (state === 'pass') return { tone: 'success', label: 'Pass' };
  if (state === 'fail') return { tone: 'critical', label: 'Fail' };
  return { tone: 'unknown', label: 'Unknown' };
}

export function eligibleWords(eligible: boolean): { tone: Tone; label: string } {
  return eligible ? { tone: 'success', label: 'Eligible' } : { tone: 'warning', label: 'Not eligible' };
}

/** Whether this person may propose one: the API's high-risk access decision decides per device; this only draws the form. */
export function mayPropose(p: { isPlatformAdmin: boolean; isBusinessOwner: boolean; technician: unknown; can: (cap: 'actions:request') => boolean }): boolean {
  return p.isPlatformAdmin || p.isBusinessOwner || !!p.technician || p.can('actions:request');
}

/** The devices a create may name: eligible now, in the eligibility read's order, at most 25. */
export function proposable(computers: EligibilityComputer[]): EligibilityComputer[] {
  return computers.filter((c) => c.eligible);
}

/** A group's members added to a selection: only eligible ones, and how many were left out. */
export function addGroup(selected: ReadonlySet<string>, members: readonly string[], eligible: ReadonlySet<string>): { next: Set<string>; added: number; skipped: number } {
  const next = new Set(selected);
  let added = 0, skipped = 0;
  for (const id of members) {
    if (!eligible.has(id)) { skipped++; continue; }
    if (!next.has(id)) { next.add(id); added++; }
  }
  return { next, added, skipped };
}

/** Whether the form can be sent: a name, a reason, 1–25 devices, an expiry of 1–90 days. The server checks it all again. */
export function formReady(f: { name: string; reason: string; devices: number; expiresInDays: number; windowReady: boolean }): boolean {
  return f.name.trim().length >= 3 && f.reason.trim().length >= 3 && f.devices >= 1 && f.devices <= MAX_FEATURE_UPGRADE_DEVICES
    && Number.isInteger(f.expiresInDays) && f.expiresInDays >= 1 && f.expiresInDays <= MAX_FEATURE_UPGRADE_DAYS && f.windowReady;
}

/** The per-device reasons a FEATURE_UPGRADE_INELIGIBLE refusal carries, as the server wrote them. */
export function refusalComputers(e: unknown): { hostname: string | null; reasons: string[] }[] {
  const d = (e as { response?: { data?: { computers?: unknown } } })?.response?.data?.computers;
  if (!Array.isArray(d)) return [];
  return d.flatMap((x) => {
    const r = x as { hostname?: unknown; reasons?: unknown };
    return Array.isArray(r.reasons) ? [{ hostname: typeof r.hostname === 'string' ? r.hostname : null, reasons: r.reasons.filter((s): s is string => typeof s === 'string') }] : [];
  });
}

/** The server's refusal: its code and its message, never a sentence made up here. */
export function refusalOf(e: unknown): { code: string | null; message: string } {
  const d = (e as { response?: { data?: { code?: unknown; message?: unknown } } })?.response?.data;
  const message = Array.isArray(d?.message) ? d!.message.join('; ') : typeof d?.message === 'string' ? d.message : '';
  return { code: typeof d?.code === 'string' ? d.code : null, message: message || 'The server refused it without a message.' };
}
