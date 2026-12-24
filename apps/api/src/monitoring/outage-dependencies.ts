/**
 * 0.286 (§293, mon.netmon-dependencies): a network monitor as an outage
 * parent. When a monitor that computers depend on (their router, firewall or
 * uplink; NetworkMonitorDependent) is down — its NETWORK_MONITOR alert is
 * open — the dependents' OFFLINE alerts are grouped under that alert, as a
 * site outage groups a site's (engine.ts outageDecision). The extension of
 * the SITE_OUTAGE correlation, not a second one: MonitoringService
 * .correlateOutages runs this first and the site pass then leaves these
 * alerts to it, so an alert has one parent.
 *
 * What it keeps: every child stays its own alert, with its own evidence,
 * timeline and resolution. Grouping only sets `parentId` (and a `grouped`
 * event naming the parent and the monitor); a child is never resolved,
 * deleted or rewritten by it, and is told about on its own as soon as the
 * parent resolves (MonitoringService.resolve) or it stops being a dependent
 * (released here).
 *
 * Never across customers: a dependent, its monitor and both alerts must be
 * of one customer (the trigger in 0233 keeps the rows so; this checks the
 * alerts again).
 *
 * Pure: no database, no clock. Unit-tested by scripts/unit-local-feeds.mjs.
 */

export interface NetAlert { id: string; monitorId: string; customerId: string | null; firstSeenAt: Date }
export interface Dependent { monitorId: string; endpointId: string; customerId: string }
export interface OfflineAlert { id: string; endpointId: string | null; customerId: string | null; parentId: string | null }

export interface Grouping {
  /** Offline alerts to put under a network monitor's alert now. */
  adopt: { alertId: string; parentId: string; monitorId: string }[];
  /** Offline alerts under a network monitor's open alert that are no longer its dependents' (released, told about on their own). */
  release: string[];
  /** Every offline alert a network monitor's alert holds after this pass: the site pass leaves these alone. */
  grouped: Set<string>;
}

export function netmonGrouping(open: readonly NetAlert[], deps: readonly Dependent[], offline: readonly OfflineAlert[]): Grouping {
  const openById = new Map(open.map((a) => [a.id, a]));
  const byMonitor = new Map(open.map((a) => [a.monitorId, a]));
  const parentsOf = new Map<string, NetAlert[]>();
  for (const d of deps) {
    const a = byMonitor.get(d.monitorId);
    if (!a || a.customerId !== d.customerId) continue;
    const l = parentsOf.get(d.endpointId) ?? [];
    l.push(a); parentsOf.set(d.endpointId, l);
  }
  const out: Grouping = { adopt: [], release: [], grouped: new Set() };
  for (const o of offline) {
    const cands = (o.endpointId ? parentsOf.get(o.endpointId) ?? [] : []).filter((p) => p.customerId === o.customerId);
    // The monitor that went down first is the cause; the id breaks a tie, so the choice is the same on every pass.
    const parent = [...cands].sort((a, b) => a.firstSeenAt.getTime() - b.firstSeenAt.getTime() || (a.id < b.id ? -1 : 1))[0];
    if (parent) {
      out.grouped.add(o.id);
      if (o.parentId !== parent.id) out.adopt.push({ alertId: o.id, parentId: parent.id, monitorId: parent.monitorId });
    } else if (o.parentId && openById.has(o.parentId)) {
      out.release.push(o.id);
    }
  }
  return out;
}
