import { Global, Injectable, Logger, Module } from '@nestjs/common';
import type { AccessControls, PresetPolicy } from './presets';

/**
 * 0.235 (§229, sec.live-session-policy-narrowing): the launch policy narrowed
 * what a session may do, so live Managed Secure Access sessions it covers are
 * re-checked.
 *
 * AccessRevokedEvent (offboarding/access-revocation-events.ts, §201) is about
 * reach: whether a person can open a session on a computer at all. What a
 * session may do is decided once, at Connect, by
 * AccessPolicyService.evaluateLaunch and msa/connect-terms.ts: a preset's
 * remoteControl and remoteViewOnly, a temporary CONTROL grant or a
 * protected-class exception, and the platform or customer access policy
 * (consent, clipboard, file transfer, unattended, protected classes, trusted
 * workstations, the session limit). Each path that narrows one of those emits
 * a SessionTermsNarrowedEvent, heard by the Managed Secure Access module
 * (MsaSessionService.recheckLiveTerms, only with MSA_GRANTS=on). MSA is not
 * exported (§81–§83), so it listens rather than being called.
 *
 * The event names where to look; it decides nothing. The listener asks the
 * same evaluateLaunch Connect asks, for each live session in scope, and
 * revokes only one whose terms exceed what a fresh launch would get now. A
 * widening emits nothing: every emitter compares before and after with the
 * pure functions below and emits only when one of them is non-empty.
 */
export const SESSION_NARROWING_TRIGGERS = [
  'temporary_grant_revoked', 'temporary_grant_expired', 'preset_session_narrowed',
  'access_policy_narrowed', 'business_policy_narrowed', 'device_class_protected',
] as const;
export type SessionNarrowingTrigger = (typeof SESSION_NARROWING_TRIGGERS)[number];

/** Where to look. A field left out (or null) is not a filter; every field given must match. */
export interface SessionTermsNarrowedEvent {
  trigger: SessionNarrowingTrigger;
  /** null: every customer (the platform policy). */
  customerId: string | null;
  endpointIds?: string[] | null;
  /** The people whose sessions to re-check (a preset's holders, a temporary grant's requester). */
  userIds?: string[] | null;
  actorId: string | null;
}

export type SessionTermsListener = (e: SessionTermsNarrowedEvent) => Promise<unknown>;

@Injectable()
export class SessionTermsEvents {
  private readonly logger = new Logger('SessionTerms');
  private readonly listeners: { name: string; fn: SessionTermsListener }[] = [];

  on(name: string, fn: SessionTermsListener) {
    this.listeners.push({ name, fn });
  }

  /** Each listener is awaited, so the caller's answer comes after the re-check; an error is logged and never reaches the caller (the narrowing already happened). */
  async emit(e: SessionTermsNarrowedEvent): Promise<void> {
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
@Module({ providers: [SessionTermsEvents], exports: [SessionTermsEvents] })
export class SessionTermsEventsModule {}

const RANK: Record<string, number> = { off: 0, request: 1, allowed: 2 };

/**
 * The ways `after` narrows what a session launched under this preset may do.
 * Empty for a widening, a no-op or a change no session depends on (event
 * logs, diagnostics, fix requests, scripts, inventory view: reach is §201's).
 * Elevation is not here: an elevated session is refused everywhere.
 */
export function presetSessionNarrowing(before: PresetPolicy, after: PresetPolicy): string[] {
  const n: string[] = [];
  for (const k of ['remoteViewOnly', 'remoteControl', 'unattended', 'clipboard', 'fileTransfer'] as const) {
    if (RANK[after[k]] < RANK[before[k]]) n.push(`${k}: ${before[k]} → ${after[k]}`);
  }
  if (!before.standardWorkstationsOnly && after.standardWorkstationsOnly) n.push('standardWorkstationsOnly: false → true');
  if (after.maxSessionMinutes < before.maxSessionMinutes) n.push(`maxSessionMinutes: ${before.maxSessionMinutes} → ${after.maxSessionMinutes}`);
  return n;
}

/** Stricter first, as presets.ts orders them. */
const CONTROL_ORDER = {
  attendedConsent: ['required', 'not_required'],
  unattendedAccess: ['off', 'request'],
  clipboard: ['off', 'request'],
  fileTransfer: ['off', 'request'],
  trustedWorkstations: ['required_for_all', 'required_for_protected'],
} as const;

/**
 * The ways `after` narrows what a session may do under these (effective)
 * access controls. Empty for a widening, a no-op or a change no session
 * depends on (thresholds, alert destinations, the activity window,
 * maintenance exceptions).
 */
export function controlsSessionNarrowing(
  before: Pick<AccessControls, keyof typeof CONTROL_ORDER | 'protectedClasses' | 'maxSessionMinutes'>,
  after: Pick<AccessControls, keyof typeof CONTROL_ORDER | 'protectedClasses' | 'maxSessionMinutes'>,
): string[] {
  const n: string[] = [];
  for (const k of Object.keys(CONTROL_ORDER) as (keyof typeof CONTROL_ORDER)[]) {
    const o = CONTROL_ORDER[k] as readonly string[];
    if (o.indexOf(after[k]) < o.indexOf(before[k])) n.push(`${k}: ${before[k]} → ${after[k]}`);
  }
  const added = after.protectedClasses.filter((c) => !(before.protectedClasses as string[]).includes(c));
  if (added.length) n.push(`protectedClasses added: ${added.join(', ')}`);
  if (after.maxSessionMinutes < before.maxSessionMinutes) n.push(`maxSessionMinutes: ${before.maxSessionMinutes} → ${after.maxSessionMinutes}`);
  return n;
}
