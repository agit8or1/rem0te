'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { BadgeCheck, CheckCircle2, Network, Settings2, Siren } from 'lucide-react';
import { monitoringApi } from '@/lib/api-client';
import { usePermissions } from '@/lib/auth';
import { PageHeader } from '@/components/common/page-header';
import { Card, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { apiError } from '@/components/security-controls/shared';
import { AlertDetail, type AlertRow, AutoTicketBadge, ClassBadge, SeverityBadge, StateBadge, type Summary } from '@/components/monitoring/alerts';
import { scopeParam, siteParam, withoutNarrowing } from '@/lib/scope-param';
import { ScopeFilterNote } from '@/components/common/scope-filter-note';
import { useBrowserValue, useLocationSearch } from '@/lib/client-hooks';

/**
 * Alerts (0.29).
 *
 * One row per problem, not per occurrence: a repeat of an open alert raises
 * its count. A site outage gathers the offline alerts behind it, and those
 * are not notified on their own while it is open. Acknowledging says
 * "someone has it" and stops escalation; resolving closes it with a note
 * (most alerts also resolve themselves when the monitor sees it clear).
 */

const STATES = ['active', 'open', 'acknowledged', 'resolved', 'all'];
const SEVERITIES = ['critical', 'warning', 'info'];

/** One query parameter of the address, when `ok` accepts it. */
function param(search: string, name: string, ok: (v: string) => boolean): string | null {
  const v = new URLSearchParams(search).get(name);
  return v && ok(v) ? v : null;
}

export default function AlertsPage() {
  const { user, can, isBusinessOwner } = usePermissions();
  const qc = useQueryClient();
  // The filters live in the URL too, so the dashboard's "Critical alerts" and
  // any shared link open the list already filtered. Unknown values are ignored.
  // 0.198.2: each is the address's value until the page changes it, read
  // without an effect (undefined: not changed here yet).
  const search = useLocationSearch();
  const urlState = useBrowserValue(() => param(search, 'state', (v) => STATES.includes(v)), null);
  const urlSeverity = useBrowserValue(() => param(search, 'severity', (v) => SEVERITIES.includes(v)), null);
  // ?alert=<id> (0.34: the link in an alert email) opens that alert.
  const urlAlert = useBrowserValue(() => param(search, 'alert', (v) => /^[A-Za-z0-9_-]{8,64}$/.test(v)), null);
  const urlFingerprint = useBrowserValue(() => param(search, 'fingerprint', (v) => /^[0-9a-f]{32}$/.test(v)), null);
  const urlBiz = useBrowserValue(() => scopeParam(search), null);
  const urlSite = useBrowserValue(() => siteParam(search), null);
  const [stateSet, setStateRaw] = useState<string | undefined>(undefined);
  const state = stateSet ?? urlState ?? 'active';
  const [severitySet, setSeverityRaw] = useState<string | undefined>(undefined);
  const severity = severitySet ?? urlSeverity ?? '';
  const [openSet, setOpen] = useState<string | null | undefined>(undefined);
  const open = openSet === undefined ? urlAlert : openSet;
  const [linkedSet, setLinked] = useState<string | null | undefined>(undefined);
  const linked = linkedSet === undefined ? urlAlert : linkedSet;
  // 0.66: ?fingerprint=… lists the alerts with one event fingerprint ("View similar alerts").
  const [fingerprintSet, setFingerprint] = useState<string | null | undefined>(undefined);
  const fingerprint = fingerprintSet === undefined ? urlFingerprint : fingerprintSet;
  // 0.165 (ux.queue-links): ?businessId=… from a dashboard link; the alerts API applies its own scope to it.
  const [bizSet, setBiz] = useState<string | null | undefined>(undefined);
  const biz = bizSet === undefined ? urlBiz : bizSet;
  // 0.167 (§158): ?siteId=… from a narrowed dashboard; the alerts API ANDs it with its own scope.
  const [siteSet, setSite] = useState<string | null | undefined>(undefined);
  const site = siteSet === undefined ? urlSite : siteSet;
  function syncUrl(st: string, sv: string) {
    const q = new URLSearchParams(window.location.search);
    if (st === 'active') q.delete('state'); else q.set('state', st);
    if (!sv) q.delete('severity'); else q.set('severity', sv);
    const qs = q.toString();
    window.history.replaceState(null, '', `${window.location.pathname}${qs ? `?${qs}` : ''}`);
  }
  const setState = (v: string) => { setStateRaw(v); syncUrl(v, severity); };
  const setSeverity = (v: string) => { setSeverityRaw(v); syncUrl(state, v); };

  const { data: summary } = useQuery<Summary>({
    queryKey: ['alerts-summary', biz],
    queryFn: () => monitoringApi.summary(biz).then((r) => r.data.data),
    enabled: !!user, refetchInterval: 30_000,
  });
  const { data, isLoading, error } = useQuery<{ alerts: AlertRow[]; next: string | null }>({
    queryKey: ['alerts', state, severity, fingerprint, biz, site],
    queryFn: () => monitoringApi.alerts({ state, severity: severity || undefined, fingerprint: fingerprint ?? undefined, limit: 100, businessId: biz, siteId: site }).then((r) => r.data.data),
    enabled: !!user, refetchInterval: 30_000, retry: false,
  });

  if (!user) return null;
  const configure = isBusinessOwner || can('monitoring:configure' as never);

  return (
    <div className="space-y-4 p-4 md:p-6">
      <PageHeader
        title="Alerts"
        description="Problems the monitors found on your devices. Repeats are counted on one alert; a site outage gathers the offline devices behind it."
        actions={(
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" asChild><Link href="/alerts/quality"><BadgeCheck className="mr-1 h-4 w-4" />False positives &amp; rules</Link></Button>
            {configure && <Button variant="outline" asChild><Link href="/settings/monitoring"><Settings2 className="mr-1 h-4 w-4" />Monitors and notifications</Link></Button>}
          </div>
        )}
      />

      {(biz || site) && <ScopeFilterNote what={site ? 'one site' : 'one customer'} onClear={() => { setBiz(null); setSite(null); window.history.replaceState(null, '', withoutNarrowing(window.location.pathname, window.location.search)); }} />}
      {summary?.visible && (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-5" data-testid="alerts-summary">
          {[
            ['Open', summary.open], ['Acknowledged', summary.acknowledged], ['Critical', summary.critical], ['Warning', summary.warning], ['In maintenance', summary.suppressed],
          ].map(([l, n]) => (
            <Card key={l as string}><CardContent className="pt-4"><div className="text-2xl font-semibold">{n as number}</div><div className="text-xs text-muted-foreground">{l as string}</div></CardContent></Card>
          ))}
        </div>
      )}

      <div className="flex flex-wrap items-end gap-3" data-testid="alerts-filters">
        <div className="space-y-1">
          <Label htmlFor="al-state">Showing</Label>
          <select id="al-state" className="rounded-md border bg-background p-2 text-sm" value={state} onChange={(e) => setState(e.target.value)}>
            <option value="active">Open and acknowledged</option>
            <option value="open">Open</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="resolved">Resolved</option>
            <option value="all">Everything</option>
          </select>
        </div>
        <div className="space-y-1">
          <Label htmlFor="al-sev">Severity</Label>
          <select id="al-sev" className="rounded-md border bg-background p-2 text-sm" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">Any</option>
            <option value="critical">Critical</option>
            <option value="warning">Warning</option>
            <option value="info">Info</option>
          </select>
        </div>
      </div>

      {fingerprint && (
        <p className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground" data-testid="alerts-fingerprint">
          Showing alerts with one event fingerprint (<code className="text-xs">{fingerprint.slice(0, 12)}…</code>).
          <Button size="sm" variant="ghost" onClick={() => { setFingerprint(null); const q = new URLSearchParams(window.location.search); q.delete('fingerprint'); const qs = q.toString(); window.history.replaceState(null, '', `${window.location.pathname}${qs ? `?${qs}` : ''}`); }}>Show all</Button>
        </p>
      )}

      {linked && data && !data.alerts.some((a) => a.id === linked) && (
        <Card data-testid="alerts-linked">
          <CardContent className="p-0 text-sm">
            <p className="flex items-center gap-2 border-b p-3 font-medium">The alert from your link<Button size="sm" variant="ghost" className="ml-auto" onClick={() => setLinked(null)}>Close</Button></p>
            <AlertDetail id={linked} onChanged={() => { qc.invalidateQueries({ queryKey: ['alerts'] }); qc.invalidateQueries({ queryKey: ['alerts-summary'] }); }} />
          </CardContent>
        </Card>
      )}

      <Card data-testid="alerts-list">
        <CardContent className="p-0 text-sm">
          {isLoading && <p className="p-4 text-muted-foreground">Loading…</p>}
          {error && <p className="p-4 text-muted-foreground">{apiError(error).message}</p>}
          {data && data.alerts.length === 0 && (
            <p className="flex items-center gap-2 p-4 text-muted-foreground"><CheckCircle2 className="h-4 w-4 text-status-success" />Nothing here.{state === 'active' ? ' No monitor has anything open.' : ''}</p>
          )}
          {data?.alerts.map((a) => (
            <div key={a.id} className="border-b last:border-b-0">
              <button type="button" className="flex w-full flex-wrap items-center gap-2 p-3 text-left hover:bg-accent/50" onClick={() => setOpen(open === a.id ? null : a.id)} aria-expanded={open === a.id}>
                {a.kind === 'SITE_OUTAGE' || a.kind === 'NETWORK_MONITOR' ? <Network className="h-4 w-4 text-status-critical" /> : <Siren className="h-4 w-4 text-muted-foreground" />}
                <SeverityBadge s={a.severity} />
                <span className="font-medium">{a.title}</span>
                <ClassBadge c={a.classification} />
                <StateBadge a={a} />
                {a.occurrences > 1 && <Badge variant="outline">×{a.occurrences}</Badge>}
                {a.parentId && <Badge variant="outline">in site outage</Badge>}
                {a.ticket && <Badge variant="outline">ticket {a.ticket.id}</Badge>}
                <AutoTicketBadge t={a.autoTicket} />
                <span className="ml-auto text-xs text-muted-foreground">
                  {a.business?.name}{a.computer ? ` · ${a.computer.name ?? a.computer.hostname ?? ''}` : a.site ? ` · ${a.site.name}` : ''} · {fmt(a.lastSeenAt)}
                </span>
              </button>
              {open === a.id && <AlertDetail id={a.id} onChanged={() => { qc.invalidateQueries({ queryKey: ['alerts'] }); qc.invalidateQueries({ queryKey: ['alerts-summary'] }); }} />}
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}

const fmt = (d: string | null | undefined) => (d ? new Date(d).toLocaleString() : '—');
