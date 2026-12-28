/**
 * One device's effective patch policy, explained (0.169,
 * patch.effective-policy, §159). Display only.
 *
 * Pure: no import, no clock but the one passed in. The precedence is the one
 * PatchSeriesService.effectiveOf already applies (0.50), written out as a
 * list so the page can show which source won and why each other one lost:
 *
 *   1. the device's own setting, when it says Exclude or names a policy;
 *   2. a hand-made policy that still names the device (it keeps the device
 *      until it is revoked or expires);
 *   3. (0.304) a group, tag or site policy whose target holds the device;
 *   4. the customer's company-wide policy, inherited;
 *   5. nothing: no automatic patching.
 *
 * The next eligible window is the policy's next occurrences (the signer's own
 * `nextOccurrences`, the shared occurrence function) with every blackout
 * (§111) taken out: a window that starts inside a blackout begins when the
 * blackout ends, and one wholly inside it is skipped.
 */

export type SourceKind = 'device_setting' | 'hand_made' | 'target' | 'company_wide' | 'none';
export interface Candidate { kind: SourceKind; label: string; detail: string; present: boolean; won: boolean; why: string }

export interface CandidateInput {
  mode: 'inherit' | 'exclude' | 'policy';
  /** The policy the device's setting names, and whether it is still active. */
  named: { name: string; active: boolean } | null;
  /** A hand-made (not company-wide or assignable) policy whose live member row is this device. */
  handMade: { name: string } | null;
  companyWide: { name: string } | null;
  /** 0.304: the group, tag or site policy covering the device, if any. */
  target?: { name: string; scope: string } | null;
}

export function effectiveCandidates(i: CandidateInput): Candidate[] {
  const device: Candidate = {
    kind: 'device_setting', label: 'This device\'s own setting',
    detail: i.mode === 'exclude' ? 'Exclude — no automatic patching' : i.mode === 'policy' ? `Use policy "${i.named?.name ?? 'a retired policy'}"${i.named && !i.named.active ? ' (retired)' : ''}` : 'Inherit',
    present: i.mode !== 'inherit', won: false, why: '',
  };
  const hand: Candidate = { kind: 'hand_made', label: 'A policy made by hand', detail: i.handMade ? `"${i.handMade.name}"` : 'none names this device', present: !!i.handMade, won: false, why: '' };
  const target: Candidate = { kind: 'target', label: 'A group, tag or site policy', detail: i.target ? `"${i.target.name}" (${i.target.scope})` : 'none covers this device', present: !!i.target, won: false, why: '' };
  const company: Candidate = { kind: 'company_wide', label: 'The customer\'s company-wide policy', detail: i.companyWide ? `"${i.companyWide.name}"` : 'none', present: !!i.companyWide, won: false, why: '' };
  const none: Candidate = { kind: 'none', label: 'Nothing', detail: 'No automatic patching', present: true, won: false, why: '' };
  const list = [device, hand, target, company, none];

  let winner: Candidate;
  if (i.mode === 'exclude') winner = device;
  else if (i.mode === 'policy' && i.named?.active) winner = device;
  else if (i.mode === 'policy') winner = none; // a retired policy patches nothing, and inheriting is not assumed
  else if (i.handMade) winner = hand;
  else if (i.target) winner = target;
  else if (i.companyWide) winner = company;
  else winner = none;
  winner.won = true;
  winner.why = winner === device ? 'The device\'s own setting comes first.'
    : winner === hand ? 'A hand-made policy keeps the device until it is revoked or expires.'
      : winner === target ? 'The device inherits, and its group, tag or site has a policy, which comes before the company-wide one.'
      : winner === company ? 'The device inherits, and this customer has a company-wide policy.'
        : i.mode === 'policy' ? 'The policy this device is set to use was retired, so nothing patches it. Choose another setting.'
          : 'Nothing names this device: no automatic patching.';
  for (const c of list) {
    if (c.won) continue;
    if (!c.present) { c.why = c.kind === 'device_setting' ? 'Set to Inherit, so it defers to what follows.' : 'Not present.'; continue; }
    c.why = winner === device ? 'The device\'s own setting comes first.'
      : winner === hand ? 'A hand-made policy naming this device comes before the group, tag, site and company-wide policies.'
        : winner === target ? 'Comes after the group, tag or site policy.'
          : winner === company ? 'Comes after the company-wide policy.' : 'Not applied.';
  }
  return list;
}

export interface Occurrence { start: Date; end: Date }
export interface BlackoutLike { name: string; startsAt: Date; endsAt: Date; endedAt: Date | null }

/**
 * The next window in which the policy may propose a plan for this device:
 * the first part of an occurrence that is after `now` and outside every
 * blackout that has not been ended. Null when none of the occurrences given
 * has such a part.
 */
export function nextEligibleWindow(occs: readonly Occurrence[], blackouts: readonly BlackoutLike[], now: Date): { start: Date; end: Date; delayedBy: string[]; skipped: number } | null {
  const live = blackouts.filter((b) => !b.endedAt && b.endsAt.getTime() > now.getTime());
  const delayed = new Set<string>();
  let skipped = 0;
  for (const o of occs) {
    if (o.end.getTime() <= now.getTime()) continue;
    let cursor = Math.max(o.start.getTime(), now.getTime());
    for (let moved = true; moved;) {
      moved = false;
      for (const b of live) {
        if (b.startsAt.getTime() <= cursor && cursor < b.endsAt.getTime()) { cursor = b.endsAt.getTime(); delayed.add(b.name); moved = true; }
      }
    }
    if (cursor >= o.end.getTime()) { skipped++; continue; }
    const cut = live.map((b) => b.startsAt.getTime()).filter((t) => t > cursor && t < o.end.getTime());
    const end = cut.length ? Math.min(...cut) : o.end.getTime();
    return { start: new Date(cursor), end: new Date(end), delayedBy: [...delayed].sort(), skipped };
  }
  return null;
}
