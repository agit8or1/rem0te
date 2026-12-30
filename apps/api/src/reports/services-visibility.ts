/**
 * 0.297.1 (§305, rep.services-rollup; the owner's decision of 2026-12-24 on
 * R14): who sees a customer's customer-level flags in the services roll-up.
 *
 * The roll-up (fleet-sql.ts servicesRollup) has two kinds of figure. The
 * per-device counts (agent type, signed actions, patch policy, linked
 * backups, escrowed LAPS passwords) count only the reader's visible
 * computers, so any reader may see them. The customer-level flags (monitor
 * rules, MDM connectors and mobile devices, session recording, LAPS policy,
 * automatic remediation) describe the whole customer, whichever of its
 * devices the reader can see; until 0.297.1 a technician assigned to one site
 * or a few devices, or a Business User whose access is limited, read them too.
 * Now they are sent only to a reader who sees EVERY device of that customer
 * with View devices: a Platform Admin, the customer's Business Owner, a
 * technician whose grant carrying computers:view covers the whole customer, or
 * an API key of the customer (the rule of §117 and
 * InventorySnapshotsService.wholeCustomer). Anyone else gets the per-device
 * counts of their own devices and `customerLevel: 'withheld'`, with each flag
 * null: absent, never "off" or zero.
 *
 * Pure: no database, no Nest; the caller passes what AccessControlService
 * decided.
 */
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';

/** The report's definition, sent only when a row is withheld. */
export const SERVICES_WITHHELD = 'Customer-wide settings (monitor rules, MDM, session recording, LAPS policy and auto-remediation) are shown only to someone who can see every device of that customer. With access to only some of its devices you see the counts for your own devices.';

/** The customer-level fields of a services row: withheld together, never one by one. */
export const CUSTOMER_LEVEL_FIELDS = ['monitorRules', 'mdm', 'sessionRecording', 'lapsPolicy', 'remediation'] as const;

export interface WholeCustomerDeps {
  /** AccessControlService.can(actor, CAP.COMPUTERS_VIEW). */
  canViewComputers: boolean;
  /** AccessControlService.isBusinessOwner(actor). */
  isBusinessOwner: boolean;
}

/** Whether `actor` sees every computer of `customerId` with computers:view. A row with no customer: a Platform Admin only. */
export function seesWholeCustomer(actor: ActorContext, customerId: string | null, d: WholeCustomerDeps): boolean {
  if (actor.isPlatformAdmin) return true;
  if (!customerId || !d.canViewComputers) return false;
  if (actor.machine) return actor.businessId === customerId;
  if (actor.technician) {
    return actor.technician.businessId === customerId
      && actor.technician.sources.some((s) => s.endpointIds === null && (s.capabilities as string[]).includes(CAP.COMPUTERS_VIEW));
  }
  return actor.businessId === customerId && d.isBusinessOwner;
}

type CustomerLevelField = (typeof CUSTOMER_LEVEL_FIELDS)[number];
/** A services row as sent: each customer-level field may be null (withheld). */
export type VisibleServicesRow<T> = { [K in keyof T]: K extends CustomerLevelField ? T[K] | null : T[K] } & { customerLevel: 'shown' | 'withheld' };

/** The row as this reader may see it: as built for a whole-customer reader, else every customer-level field null. */
export function visibleServicesRow<T extends Record<CustomerLevelField, unknown>>(row: T, whole: boolean): VisibleServicesRow<T> {
  const out: Record<string, unknown> = { ...row, customerLevel: whole ? 'shown' : 'withheld' };
  if (!whole) for (const k of CUSTOMER_LEVEL_FIELDS) out[k] = null;
  return out as VisibleServicesRow<T>;
}
