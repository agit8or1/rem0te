import { Global, Injectable, Logger, Module } from '@nestjs/common';

/**
 * 0.207 (§201): a person lost access. Emitted by every path that takes
 * access away (suspending or removing a person, moving them to another
 * customer, revoking a technician assignment or a group membership, the
 * expiry of an assignment or a per-computer grant, offboarding) and, from
 * 0.230, every path that narrows it (a technician group deleted or its
 * capabilities narrowed, a member's capabilities narrowed, a Business Owner
 * demoted, Platform Admin removed, a person's access reset, a computer
 * switched to assigned users only, a per-computer grant's window narrowed, a
 * computer archived, a customer disabled or archived, a preset that stops
 * granting inventory view; access-loss.ts), and heard by:
 *
 *   - RevocationRotationService, which stages a rotation on every computer
 *     whose permanent RustDesk password this person was handed and that has
 *     not been rotated since;
 *   - the Managed Secure Access module's own listener, which revokes this
 *     person's live managed sessions (only with MSA_GRANTS=on). MSA is not
 *     exported (§81–§83), so it listens rather than being called.
 *
 * `customerId` null means every customer (the account itself was suspended
 * or deleted). `endpointIds` narrows the scope to those computers (an
 * assignment that listed computers, one per-computer grant).
 *
 * Listeners never block the revocation: it has already happened when this
 * fires. Each one is awaited, so a caller's answer reflects what was staged,
 * and an error in one is logged and does not reach the caller.
 */
export const REVOCATION_TRIGGERS = [
  'offboarding', 'user_suspended', 'user_removed', 'user_moved', 'membership_suspended',
  'assignment_revoked', 'assignment_expired', 'group_member_removed', 'computer_access_revoked', 'computer_access_expired',
  // 0.230 (sec.access-loss-event-gaps): the paths that narrow access rather than take it away outright.
  'group_deleted', 'group_narrowed', 'capabilities_narrowed', 'owner_demoted', 'platform_admin_removed', 'access_reset',
  'access_mode_restricted', 'computer_access_narrowed', 'computer_archived', 'business_disabled', 'business_archived', 'preset_narrowed',
] as const;
export type RevocationTrigger = (typeof REVOCATION_TRIGGERS)[number];

export interface AccessRevokedEvent {
  userId: string;
  customerId: string | null;
  endpointIds?: string[] | null;
  trigger: RevocationTrigger;
  actorId: string | null;
  actorIp?: string;
}

export type AccessRevokedListener = (e: AccessRevokedEvent) => Promise<unknown>;

@Injectable()
export class AccessRevocationEvents {
  private readonly logger = new Logger('AccessRevocation');
  private readonly listeners: { name: string; fn: AccessRevokedListener }[] = [];

  on(name: string, fn: AccessRevokedListener) {
    this.listeners.push({ name, fn });
  }

  async emit(e: AccessRevokedEvent): Promise<void> {
    for (const l of this.listeners) {
      try {
        await l.fn(e);
      } catch (err) {
        this.logger.warn(`${l.name} failed after ${e.trigger}: ${(err as Error).message?.slice(0, 200)}`);
      }
    }
  }
}

@Global()
@Module({ providers: [AccessRevocationEvents], exports: [AccessRevocationEvents] })
export class AccessRevocationEventsModule {}
