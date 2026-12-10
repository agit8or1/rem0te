/**
 * Words and closed lists for the effective-permissions view (0.172, §162).
 *
 * Pure: it imports only the capability vocabulary and decides nothing. Every
 * "held" or "allowed" comes from the real guards in
 * effective-permissions.service.ts; this file only names the capabilities
 * and says in words where a capability came from.
 */
import {
  ALL_BUSINESS_CAPABILITIES, CAPABILITY_GROUPS, PLATFORM_ONLY_CAPABILITIES, isOwnerRole, type Capability,
} from '../rbac/capabilities';

/** Every capability, business ones first, in the vocabulary's own order. */
export const EVERY_CAPABILITY: Capability[] = [...ALL_BUSINESS_CAPABILITIES, ...PLATFORM_ONLY_CAPABILITIES];

/** The four ways a person reaches a customer, in this order. */
export const LEVELS = ['platform_admin', 'business_owner', 'technician', 'business_user'] as const;
export type Level = (typeof LEVELS)[number] | 'none';

/** Where a held capability came from: what the guards read. */
export const SOURCE_KINDS = ['platform_admin', 'business_owner', 'assignment', 'membership', 'legacy_role'] as const;
export type CapabilitySource =
  | { kind: 'platform_admin' }
  | { kind: 'business_owner' }
  | { kind: 'membership' }
  | { kind: 'legacy_role'; role: string }
  | { kind: 'assignment'; assignmentId: string; via: 'DIRECT' | 'GROUP'; group: string | null; preset: string | null; computers: number | 'all'; expiresAt: Date | null; schedule: string | null };

const LABELS = new Map<string, string>(CAPABILITY_GROUPS.flatMap((g) => g.items.map((i) => [i.key as string, i.label] as const)));

/** The console's label for a capability; a platform-only one says so. */
export function capabilityLabel(c: string): string {
  return LABELS.get(c) ?? ((PLATFORM_ONLY_CAPABILITIES as string[]).includes(c) ? `${c} (Platform Admin only)` : c);
}

/** The person's level in this customer, from the rebuilt actor. */
export function levelOf(ctx: { isPlatformAdmin: boolean; technician?: unknown; roleType: string | null } | null, inBusiness: boolean): Level {
  if (!ctx || !inBusiness) return 'none';
  if (ctx.isPlatformAdmin) return 'platform_admin';
  if (ctx.technician) return 'technician';
  if (isOwnerRole(ctx.roleType as never)) return 'business_owner';
  return 'business_user';
}

/** One sentence: why this capability is held or not, from its sources. */
export function sourceWords(sources: CapabilitySource[], held: boolean, capability: string): string {
  if (!held) {
    return (PLATFORM_ONLY_CAPABILITIES as string[]).includes(capability)
      ? 'Not held: only a Platform Admin holds it, and nothing can grant it.'
      : 'Not held: no role, membership or active assignment gives it.';
  }
  const parts = sources.map((s) => {
    switch (s.kind) {
      case 'platform_admin': return 'Platform Admin (every capability, every customer)';
      case 'business_owner': return 'the Business Owner role (every customer capability)';
      case 'membership': return 'the permissions on their membership, set by a Business Owner';
      case 'legacy_role': return `translated from the legacy role ${s.role}`;
      case 'assignment': return `${s.via === 'GROUP' ? `assignment through the group "${s.group ?? 'unnamed'}"` : 'a direct assignment'} (${s.preset ? `preset ${s.preset}` : 'custom'}, ${s.computers === 'all' ? 'every device' : `${s.computers} named device(s)`}${s.expiresAt ? `, until ${s.expiresAt.toISOString().slice(0, 16).replace('T', ' ')} UTC` : ''}${s.schedule ? `, ${s.schedule}` : ''})`;
    }
    return '';
  });
  return `Held through ${parts.join('; and ')}.`;
}
