// 0.326 (§352, pm.os-support-fleet-warning, pm.quality-update-staleness):
// out-of-support Windows across the fleet, and a monthly update that stalled.
//
// Pure: no Nest, no Prisma, no clock of its own (`now` is passed in) and no
// I/O, so unit-os-support-fleet.mjs runs exactly what the API runs.
//
// Before 0.326 a computer running Windows that no longer receives security
// updates was visible only on its own Patches and Diagnostics tabs and in a
// patch policy's "nothing to install" sentence (§233). This module is the one
// place the device list, the dashboard and the WINDOWS_SUPPORT monitor decide
// from, and every decision is osSupport()'s (diagnostics-catalog/interpret.ts,
// OS_SUPPORT reviewed OS_TABLE_REVIEWED): no second table, no network lookup,
// no new data from the agent.
//
// The rules that matter most:
//   - Unknown is never ended. A build the table does not know, no build or
//     caption, a table older than a year, or a computer that is not Windows
//     is `unknown` / `not_assessed`, and never counts, matches a filter or
//     raises an alert.
//   - `supportPairs` enumerates the table through osSupport itself, so the
//     list filter's SQL and this module cannot disagree about which builds
//     have ended.
//   - Extended Security Updates are bought per computer and cannot be seen
//     from here; every ended text says so and gives the fix.
import { osChannel, osSupport, OS_SUPPORT, type OsChannel } from '../diagnostics-catalog/interpret';
import { cleanBuild, familyOf, MIN_REVISION_AGENT, BUILD_STALE_MS, type Family } from '../security-center/vuln-msrc';
import { compareVersions } from '../security-center/vulnerabilities';

const DAY = 86_400_000;

/** The device list's filter values: support ended, or ending within osSupport's warning window. */
export const OS_SUPPORT_FILTERS = ['ended', 'ending'] as const;
export type OsSupportFilter = (typeof OS_SUPPORT_FILTERS)[number];

export type FleetSupportState = 'ended' | 'ending' | 'supported' | 'unknown' | 'not_assessed';
export interface FleetSupport { state: FleetSupportState; endsOn: string | null; detail: string; build: string | null }

/** The fix, in the words every ended message uses. */
export const SUPPORT_FIX = 'Upgrade it to a supported Windows release, or enrol it in Extended Security Updates where Microsoft offers them.';

/** Windows by the platform the device reports, as the device list's platform filter decides it (ILIKE 'win%'). */
export function isWindowsPlatform(platform: string | null | undefined): boolean {
  return typeof platform === 'string' && /^win/i.test(platform);
}

export interface FleetSupportInput { platform: string | null; osCaption: string | null; osBuild: string | null; inventoryAt: Date | null }

/** One computer's support state, from osSupport(). Not Windows is not assessed; osSupport's unknown stays unknown. */
export function fleetOsSupport(f: FleetSupportInput, now: number): FleetSupport {
  if (!isWindowsPlatform(f.platform)) return { state: 'not_assessed', endsOn: null, detail: 'Only Windows builds are assessed against the end-of-servicing table.', build: null };
  const s = osSupport(f.osCaption, f.osBuild, f.inventoryAt ? f.inventoryAt.toISOString() : null, now);
  const state: FleetSupportState = s.state === 'critical' ? 'ended' : s.state === 'warning' ? 'ending' : s.state === 'healthy' ? 'supported' : 'unknown';
  return { state, endsOn: s.endsOn, detail: s.detail, build: s.build };
}

/** A caption osChannel() reads as each channel; unit-tested against osChannel. */
export const CHANNEL_CAPTION: Readonly<Record<OsChannel, string>> = {
  consumer: 'Microsoft Windows Pro', enterprise: 'Microsoft Windows Enterprise', ltsc: 'Microsoft Windows LTSC', server: 'Microsoft Windows Server',
};
export const CHANNELS: readonly OsChannel[] = ['consumer', 'enterprise', 'ltsc', 'server'];

/**
 * Every (build, channel) of the table in `filter`'s state at `now`, decided by
 * osSupport() itself. The list filter and the dashboard count match a
 * computer's trimmed build and its caption's channel against these pairs, so
 * a build the table does not know can never be in them.
 */
export function supportPairs(filter: OsSupportFilter, now: number): { builds: string[]; channels: OsChannel[] } {
  const builds: string[] = [], channels: OsChannel[] = [];
  for (const build of Object.keys(OS_SUPPORT)) {
    for (const ch of CHANNELS) {
      const s = osSupport(CHANNEL_CAPTION[ch], build, null, now);
      const st = s.state === 'critical' ? 'ended' : s.state === 'warning' ? 'ending' : null;
      if (st === filter) { builds.push(build); channels.push(ch); }
    }
  }
  return { builds, channels };
}

/**
 * osChannel() in SQL over the inventory caption `i."osCaption"`: Server,
 * then LTSB/LTSC as a word, then Enterprise, Education or IoT as a word,
 * else consumer. A constant: nothing from a request is ever in it. Postgres
 * `~*` is case-insensitive like the /i regexes, and \m \M are word
 * boundaries like \b at the start and end of a word.
 */
export const OS_CHANNEL_SQL = String.raw`(CASE WHEN i."osCaption" ~* 'server' THEN 'server' WHEN i."osCaption" ~* '\mLTS[BC]\M' THEN 'ltsc' WHEN i."osCaption" ~* '(enterprise|education|\mIoT\M)' THEN 'enterprise' ELSE 'consumer' END)`;
export { osChannel };

// ── Monthly quality updates (pm.quality-update-staleness) ───────────────────
//
// The evidence: the Security Update Guide's monthly documents the msrc feed
// already stores (VulnMsrcDoc, VulnMsrcFix; security-center/vuln-msrc.ts),
// each fix with the first revision (UBR) that has it and the month it was
// released, and the revision the agent reports (EndpointInventory.osRevision,
// agents from 0.143). A computer is **behind** when the guide lists, for its
// build and family, a fix released more than QUALITY_LAG_DAYS ago whose
// revision is above the one it reports: a monthly update Microsoft shipped
// at least that long ago has not been installed. That is a statement about
// the build, as buildExposure's is, and never about what Windows Update offers.
//
// The revision's own history is not stored, so nothing here claims how long
// the revision has stood still; patchPosture.history is never read (it holds
// the last 50 entries, mostly daily definition updates). Unknown is never
// "current": the feed off or not fresh, an agent before MIN_REVISION_AGENT,
// no build or revision, an inventory older than BUILD_STALE_MS, or a build the
// stored months do not cover is unknown with its reason.

/** A stored fix released more than this many days ago and still missing is "behind". */
export const QUALITY_LAG_DAYS = 45;
export const QUALITY_LAG_BOUNDS = { min: 30, max: 180 } as const;

export interface QualityFix { build: string; family: Family; fixedRevision: number; kb: string | null; releasedAt: number }
export type QualityState = 'behind' | 'current' | 'unknown' | 'not_applicable';
export const QUALITY_UNKNOWN_REASONS = ['feed_off', 'feed_not_fresh', 'agent_version_unknown', 'agent_too_old', 'no_build', 'stale_inventory', 'build_not_in_guide'] as const;
export type QualityUnknownReason = (typeof QUALITY_UNKNOWN_REASONS)[number];
export const QUALITY_REASON_TEXT: Readonly<Record<QualityUnknownReason, string>> = {
  feed_off: 'The Microsoft Security Update Guide feed is off (Security → Vulnerabilities), so monthly updates cannot be judged.',
  feed_not_fresh: 'The Microsoft Security Update Guide data is not current, so monthly updates cannot be judged.',
  agent_version_unknown: 'The agent has not reported its version.',
  agent_too_old: `The agent is older than ${MIN_REVISION_AGENT}, which reports no Windows revision.`,
  no_build: 'The device has not reported its Windows build and revision.',
  stale_inventory: `The device's inventory is older than ${BUILD_STALE_MS / 3_600_000} hours.`,
  build_not_in_guide: 'The stored Security Update Guide months list no fix for this Windows build.',
};

export interface QualityInput {
  platform: string | null; agentVersion: string | null; osCaption: string | null; osBuild: string | null; osRevision: number | null;
  /** When the inventory carrying the revision was collected (epoch ms). */
  inventoryAt: number | null;
}
export interface QualityLag {
  state: QualityState;
  reason: QualityUnknownReason | null;
  build: string | null;
  revision: number | null;
  /** The oldest stored fix this revision lacks that is past the window; only when `behind`. */
  missing: { fixedRevision: number; kb: string | null; releasedAt: string } | null;
  /** Whole days since `missing` was released; only when `behind`. */
  days: number | null;
  detail: string;
}

const ymd = (ms: number) => new Date(ms).toISOString().slice(0, 10);

/**
 * One computer's monthly-update state. `fixes` are the stored rows for its
 * build (any family); `feed` the msrc feed's state; `afterDays` the window
 * (QUALITY_LAG_DAYS by default; a monitor may set 30–180); `supportEnded`
 * adds that the fixes are Extended Security Updates only.
 */
export function qualityUpdateLag(
  d: QualityInput, fixes: readonly QualityFix[], feed: 'off' | 'empty' | 'fresh' | 'stale', now: number,
  o: { afterDays?: number; supportEnded?: boolean } = {},
): QualityLag {
  const afterDays = o.afterDays ?? QUALITY_LAG_DAYS;
  const build = cleanBuild(d.osBuild);
  const revision = typeof d.osRevision === 'number' && Number.isInteger(d.osRevision) && d.osRevision >= 0 && d.osRevision <= 999_999 ? d.osRevision : null;
  const family = familyOf(d.osCaption);
  const unknown = (reason: QualityUnknownReason): QualityLag => ({ state: 'unknown', reason, build, revision, missing: null, days: null, detail: QUALITY_REASON_TEXT[reason] });
  if (!isWindowsPlatform(d.platform)) return { state: 'not_applicable', reason: null, build, revision, missing: null, days: null, detail: 'Monthly Windows updates are judged on Windows only.' };
  if (feed === 'off') return unknown('feed_off');
  if (feed !== 'fresh') return unknown('feed_not_fresh');
  if (!d.agentVersion) return unknown('agent_version_unknown');
  if (compareVersions(d.agentVersion, MIN_REVISION_AGENT) < 0) return unknown('agent_too_old');
  if (build === null || revision === null || family === null || d.inventoryAt === null) return unknown('no_build');
  if (now - d.inventoryAt > BUILD_STALE_MS) return unknown('stale_inventory');
  const mine = fixes.filter((f) => f.build === build && f.family === family && Number.isFinite(f.releasedAt) && Number.isInteger(f.fixedRevision));
  if (!mine.length) return unknown('build_not_in_guide');
  const cutoff = now - afterDays * DAY;
  const lacking = mine.filter((f) => f.releasedAt <= cutoff && revision < f.fixedRevision)
    .sort((a, b) => a.releasedAt - b.releasedAt || a.fixedRevision - b.fixedRevision);
  if (!lacking.length) {
    return { state: 'current', reason: null, build, revision, missing: null, days: null, detail: `No stored Security Update Guide month released more than ${afterDays} days ago lists a fix above revision ${build}.${revision}.` };
  }
  const m = lacking[0];
  const days = Math.floor((now - m.releasedAt) / DAY);
  const ended = o.supportEnded ? ' This Windows release is out of servicing, so Microsoft publishes these fixes for Extended Security Updates only; a device without them will not be offered one.' : ' Check Windows Update on the device (a paused or failing update, a deferral policy, or another update manager), then scan again.';
  return {
    state: 'behind', reason: null, build, revision, missing: { fixedRevision: m.fixedRevision, kb: m.kb, releasedAt: ymd(m.releasedAt) }, days,
    detail: `Windows ${build}.${revision} is missing the monthly update Microsoft released on ${ymd(m.releasedAt)}${m.kb ? ` (${m.kb}, revision ${build}.${m.fixedRevision})` : ` (revision ${build}.${m.fixedRevision})`}, ${days} days ago.${ended}`,
  };
}
