/**
 * Patch blackout windows (0.117, pm.lifecycle, §111): date ranges in which
 * the portal asks for, and hands over, no planned change.
 *
 * Pure: no imports, no clock but the one passed in.
 *
 * What a blackout holds is decided once, when a plan is made (`heldPlan`),
 * and stored on the job (`ActionJob.blackoutHeld`):
 *   - every Windows update install (a deployment ring, a patch policy ring,
 *     a company-wide revision, an install from the Patches tab);
 *   - every software deployment ring;
 *   - every plan made under an approved schedule: a patch policy, an
 *     automation schedule, a restart window;
 *   - (0.303, the owner's decision of 2026-12-27) every plan a rolling
 *     Proxmox VE maintenance makes for a step: one approved before a blackout
 *     began is not delivered while it is in force.
 * A person's own request on the Actions tab (a service, a restart, logs), a
 * single software install and a retry of a person's request are not held:
 * those are someone deciding now, with the blackout shown to them.
 *
 * This is the portal's hold. The approval signer and the agent do not know
 * about blackouts: a plan signed before one began and already delivered runs
 * on the device as signed. A blackout never relaxes anything.
 */

export const MAX_BLACKOUT_DAYS = 31;
export const MAX_AHEAD_DAYS = 400;
/** Blackouts that have not ended yet, per scope (a customer, or every customer). */
export const MAX_OPEN_PER_SCOPE = 50;
export const NAME_MAX = 120;
const DAY = 86_400_000;

/** What a plan request says about where it came from. */
export interface PlanOrigin {
  actionId: string;
  deployment?: boolean;
  softwareDeployment?: boolean;
  underPolicy?: boolean;
  /** 0.303: a rolling Proxmox VE maintenance step's plan (proxmox/pve-rollout.service.ts). */
  pveRollout?: boolean;
}

export const UPDATE_INSTALL = 'windows.update.install';

/** Whether a blackout holds this plan. */
export function heldPlan(p: PlanOrigin): boolean {
  return p.actionId === UPDATE_INSTALL || !!p.deployment || !!p.softwareDeployment || !!p.underPolicy || !!p.pveRollout;
}

export interface BlackoutRow { id: string; customerId: string | null; name: string; startsAt: Date; endsAt: Date; endedAt: Date | null }

/** In force at `at`: not ended early, started, not yet over. */
export function inForce(b: Pick<BlackoutRow, 'startsAt' | 'endsAt' | 'endedAt'>, at: Date): boolean {
  return !b.endedAt && b.startsAt.getTime() <= at.getTime() && at.getTime() < b.endsAt.getTime();
}

/** The blackout that holds a customer at `at` (its own or every customer's), the one ending last, or null. */
export function activeBlackout<T extends BlackoutRow>(rows: readonly T[], customerId: string | null, at: Date): T | null {
  const live = rows.filter((b) => (b.customerId === null || b.customerId === customerId) && inForce(b, at));
  return live.sort((a, b) => b.endsAt.getTime() - a.endsAt.getTime())[0] ?? null;
}

/** Printable text, no control or bidi characters. */
const NAME_RE = /^[^\p{Cc}\p{Cf}\u2028\u2029]+$/u;

export interface BlackoutInput { name: string; startsAt: Date; endsAt: Date }

/** A new blackout, checked: the input, or the refusal. */
export function parseBlackout(raw: unknown, now: Date): { ok: true; value: BlackoutInput } | { ok: false; code: string; message: string } {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return bad('BAD_BLACKOUT', 'A blackout is { name, startsAt, endsAt }.');
  const r = raw as Record<string, unknown>;
  const keys = Object.keys(r).filter((k) => k !== 'businessId');
  if (keys.sort().join(',') !== 'endsAt,name,startsAt') return bad('BAD_BLACKOUT', 'A blackout is { name, startsAt, endsAt }.');
  const name = typeof r.name === 'string' ? r.name.trim() : '';
  if (!name || name.length > NAME_MAX || !NAME_RE.test(name)) return bad('BAD_BLACKOUT_NAME', `Give it a name of 1 to ${NAME_MAX} printable characters.`);
  const startsAt = iso(r.startsAt), endsAt = iso(r.endsAt);
  if (!startsAt || !endsAt) return bad('BAD_BLACKOUT_TIME', 'Start and end are ISO 8601 times with a time zone.');
  if (endsAt.getTime() <= startsAt.getTime()) return bad('BAD_BLACKOUT_TIME', 'The end is after the start.');
  if (endsAt.getTime() - startsAt.getTime() > MAX_BLACKOUT_DAYS * DAY) return bad('BLACKOUT_TOO_LONG', `A blackout is at most ${MAX_BLACKOUT_DAYS} days. Set another after it if you need longer.`);
  if (endsAt.getTime() <= now.getTime()) return bad('BAD_BLACKOUT_TIME', 'The end is in the future.');
  if (startsAt.getTime() > now.getTime() + MAX_AHEAD_DAYS * DAY) return bad('BAD_BLACKOUT_TIME', `A blackout starts within ${MAX_AHEAD_DAYS} days.`);
  return { ok: true, value: { name, startsAt, endsAt } };
}

/** ISO 8601 with a zone: YYYY-MM-DDTHH:MM, optional :SS and .mmm, then Z or ±HH:MM. */
function iso(v: unknown): Date | null {
  if (typeof v !== 'string' || v.length > 40) return null;
  const zone = /(?:Z|[+-]\d\d:\d\d)$/.exec(v);
  if (!zone) return null;
  const local = v.slice(0, zone.index);
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d$/.test(local) && !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$/.test(local) && !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{1,3}$/.test(local)) return null;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
}
function bad(code: string, message: string) { return { ok: false as const, code, message }; }
