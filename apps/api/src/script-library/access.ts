import type { Prisma } from '@prisma/client';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP, type Capability } from '../rbac/capabilities';
import { PLATFORM_PERM } from '../rbac/platform-permissions';

/**
 * Who may see which script (0.87, extracted from ScriptLibraryService).
 *
 * Pure: no database, no Nest. The library's own list, its detail reads,
 * global search (search/search.service.ts) and favourites
 * (navigation/navigation.service.ts) all decide visibility with these same
 * functions, so a script can never be found or named somewhere it could not
 * be opened. This file is the only part of the library another module may
 * import (§23, §96): it reads nothing and can change nothing.
 */

export type ScriptView = 'full' | 'approved_only';

/**
 * 0.197: the approver recorded on an automatic approval, never a person (0166
 * CHECK), and the proposer of the script-run sweep's automatic proposals.
 * Here because this is the one library file other modules may import (§23).
 */
export const AUTO_APPROVER_ID = 'rem0te-auto-approval';
export const AUTO_APPROVER_NAME = 'Rem0te: approved automatically, not reviewed';
export const AUTO_PROPOSER_ID = 'rem0te-auto-propose';
export const AUTO_PROPOSER_NAME = 'Rem0te: proposed automatically';

/**
 * A library capability in the business this request acts in. A technician
 * needs it on a grant covering the WHOLE business: a script is not scoped
 * to a computer, so a grant naming computers confers no library rights.
 */
export function hasBusinessCap(actor: ActorContext, cap: Capability): boolean {
  if (actor.isPlatformAdmin) return true;
  if (!actor.businessId) return false;
  if (actor.technician) {
    return actor.technician.businessId === actor.businessId
      && actor.technician.sources.some((s) => s.endpointIds === null && (s.capabilities as string[]).includes(cap));
  }
  return actor.capabilities.includes(cap);
}

/**
 * 0.111: may enable (propose to the signer's allowlist, or revoke) a
 * master-catalog script. Platform Admin or the `scripts:enable` platform
 * permission (L3 and above), never a business capability: a global script,
 * once enabled, can run for every customer.
 */
export function catalogEnabler(actor: ActorContext): boolean {
  return actor.isPlatformAdmin || (actor.platformPermissions ?? []).includes(PLATFORM_PERM.SCRIPTS_ENABLE);
}

/** 0.111: may enable this script for use. Only L3 and above (the owner's rule). */
export function mayEnable(actor: ActorContext, s: { scope: string; customerId: string | null }): boolean {
  if (s.scope === 'GLOBAL') return catalogEnabler(actor);
  return actor.isPlatformAdmin || (!!actor.businessId && s.customerId === actor.businessId && hasBusinessCap(actor, CAP.SCRIPTS_ENABLE));
}

const LIBRARY_CAPS = [CAP.SCRIPTS_AUTHOR, CAP.SCRIPTS_REVIEW, CAP.SCRIPTS_ENABLE] as const;
function libraryCap(actor: ActorContext): boolean { return LIBRARY_CAPS.some((c) => hasBusinessCap(actor, c)); }

export function platformReviewer(actor: ActorContext): boolean {
  return actor.isPlatformAdmin || (actor.platformPermissions ?? []).includes(PLATFORM_PERM.APPROVALS_REVIEW);
}

/** Any right in the library at all: without one, the list route refuses. */
export function anyRight(actor: ActorContext): boolean {
  return platformReviewer(actor) || catalogEnabler(actor) || libraryCap(actor);
}

/** How much of a script this person may see, or null (then it is a 404). */
export function viewOf(actor: ActorContext, s: { scope: string; customerId: string | null }): ScriptView | null {
  if (s.scope === 'GLOBAL') {
    // 0.111: whoever may enable a master-catalog script sees it in full, as
    // the reviewers do: they decide whether its content runs anywhere.
    if (platformReviewer(actor) || catalogEnabler(actor)) return 'full';
    // A business's authors, reviewers and enablers see the global scripts that
    // have been approved, as reference. Never their drafts.
    return libraryCap(actor) ? 'approved_only' : null;
  }
  if (actor.isPlatformAdmin) return 'full';
  if (!actor.businessId || s.customerId !== actor.businessId) return null;
  return libraryCap(actor) ? 'full' : null;
}

/**
 * The list's candidate rows: global scripts, and the scoped business's when
 * the caller has a library right there. `viewOf` is still applied to every
 * row afterwards; this only keeps the query small. `scope` is the business
 * the list is narrowed to (a Platform Admin may name one or none).
 */
export function libraryWhere(actor: ActorContext, scope: string | null): Prisma.ScriptWhereInput {
  const bizVisible = !!scope && (actor.isPlatformAdmin || libraryCap(actor));
  // 0.197: a deleted script is found nowhere: not the list, search or favourites.
  return actor.isPlatformAdmin && !scope
    ? { deletedAt: null }
    : { deletedAt: null, OR: [{ scope: 'GLOBAL' }, ...(bizVisible ? [{ customerId: scope! }] : [])] };
}

/** The business a non-admin's list is scoped to: always their own. */
export function listScope(actor: ActorContext, businessId?: string): string | null {
  return actor.isPlatformAdmin ? (businessId?.trim() || null) : (actor.businessId ?? null);
}

/**
 * 0.206 (§200, the owner's decision of 2026-12-15): a version is
 * independently approved when someone who contributed none of its content
 * approved it over its hash — a review that was neither automatic nor a
 * direct-mode self-review — or when such a person countersigned it later.
 */
export function independentlyApproved(v: { status: string; autoApproved: boolean; selfReviewed: boolean; countersigned?: boolean }): boolean {
  return v.status === 'APPROVED' && ((!v.autoApproved && !v.selfReviewed) || v.countersigned === true);
}

/**
 * 0.206: may this approved version be proposed to the approval signer? Low
 * and medium risk approved automatically: yes, as 0.197 decided. A version
 * that needs an independent review (high risk, high-risk content, or a risk
 * lowered from high): only once it has one. Direct mode changes nothing.
 */
export function proposable(v: { status: string; reviewRequired: boolean; autoApproved: boolean; selfReviewed: boolean; countersigned?: boolean }): boolean {
  return v.status === 'APPROVED' && (!v.reviewRequired || independentlyApproved(v));
}
