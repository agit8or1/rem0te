/**
 * 0.293 (§300, the owner's decision of 2026-12-24): maintenance windows and
 * patch blackouts hold ClientSt0r proposals.
 *
 * A proposal for a computer covered by an active maintenance window
 * (MonitorSuppression: the whole MSP, the customer, the computer's site or the
 * computer itself, whatever monitors it names) or by an active patch blackout
 * (the customer's or every customer's) is held: no plan is made, so nothing is
 * approved or dispatched. The hold never rejects the proposal and never
 * relaxes an approval; when the window ends the proposal is re-asked through
 * the ordinary path, which checks everything again. A maintenance window is
 * not containment: nothing here reads or writes a ContainmentPause (§17).
 *
 * Pure: it decides from the rows it is handed.
 */

export interface HoldWindow { id: string; scopeKey: string; reason: string; startsAt: Date; endsAt: Date; revokedAt: Date | null }
export interface HoldBlackout { id: string; customerId: string | null; name: string; startsAt: Date; endsAt: Date; endedAt: Date | null }
export interface HoldTarget { customerId: string; siteId: string | null; endpointId: string }
export interface Hold { kind: 'maintenance_window' | 'blackout'; id: string; until: Date; reason: string }

/** The hold on this computer now, the one ending last, or null. */
export function proposalHold(t: HoldTarget, windows: readonly HoldWindow[], blackouts: readonly HoldBlackout[], now: Date): Hold | null {
  const scopes = new Set(['global', `b:${t.customerId}`, ...(t.siteId ? [`s:${t.siteId}`] : []), `e:${t.endpointId}`]);
  const holds: Hold[] = [];
  for (const w of windows) {
    if (w.revokedAt || w.startsAt > now || w.endsAt <= now || !scopes.has(w.scopeKey)) continue;
    holds.push({ kind: 'maintenance_window', id: w.id, until: w.endsAt, reason: `A maintenance window covers this computer until ${w.endsAt.toISOString()}.` });
  }
  for (const b of blackouts) {
    if (b.endedAt || b.startsAt > now || b.endsAt <= now || (b.customerId !== null && b.customerId !== t.customerId)) continue;
    holds.push({ kind: 'blackout', id: b.id, until: b.endsAt, reason: `The blackout "${b.name.slice(0, 80)}" holds changes for this customer until ${b.endsAt.toISOString()}.` });
  }
  return holds.sort((a, b) => b.until.getTime() - a.until.getTime())[0] ?? null;
}

/** What a peer is told while its proposal is held. */
export function heldMessage(h: Hold): string {
  return `${h.reason} The proposal is held: no plan is made and nothing is approved or run. It is asked again when the window ends.`;
}
