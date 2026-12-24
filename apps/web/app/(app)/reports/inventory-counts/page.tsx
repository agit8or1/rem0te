'use client';

import * as React from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { PageHeader } from '@/components/common/page-header';
import { StatusBadge } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Label } from '@/components/ui/label';
import { PermissionChecking } from '@/components/reports/report-kit';
import { businessesApi, inventorySnapshotsApi, type InventorySnapshotHeader } from '@/lib/api-client';
import { CAP, usePermissions } from '@/lib/auth';
import { permissionGate } from '@/lib/permission-gate';
import { INVENTORY_STATES, INVENTORY_STATE_LABEL, INVENTORY_STATE_TONE, type InventoryState } from '@/lib/inventory-state';
import { useToast } from '@/hooks/use-toast';

/**
 * Reports → Inventory counts (0.285, §292, dm.inventory-snapshots): a
 * business's inventory snapshots — one a day (after 00:00 UTC) and any taken
 * here — with their counts by state, device class and platform, what changed
 * since the previous one, a verify that re-hashes the stored members, and the
 * members as CSV. The server decides who may read (every device of the
 * business: a Business Owner, the MSP, a technician assigned to all of it) and
 * works out every figure; this page only shows them. Facts, not billing:
 * Rem0te decides no eligibility, price or invoice.
 */
const selectClass = 'flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm';
const TRIGGER_LABEL: Record<InventorySnapshotHeader['trigger'], string> = { daily: 'Daily', on_demand: 'Taken by hand' };
const CLASS_LABEL: Record<string, string> = {
  workstation: 'Workstation', server: 'Server', domain_controller: 'Domain controller', hypervisor: 'Hypervisor', backup_server: 'Backup server', rmm_host: 'RMM host', unknown: 'Unclassified',
};
const PLATFORM_LABEL: Record<string, string> = { windows: 'Windows', linux: 'Linux', macos: 'macOS', other: 'Other', unknown: 'Unknown' };
const when = (s: string) => new Date(s).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });

function apiMessage(e: unknown, fallback: string) {
  const m = (e as { response?: { data?: { message?: unknown } } })?.response?.data?.message;
  return typeof m === 'string' ? m : fallback;
}

function ChangesLine({ c }: { c: InventorySnapshotHeader['changes'] }) {
  if (!c.previous_snapshot_id) return <span className="text-muted-foreground">First snapshot</span>;
  if (!c.added && !c.removed && !c.moved) return <span className="text-muted-foreground">No change</span>;
  const parts = [
    c.added ? `${c.added} added` : null, c.removed ? `${c.removed} left the customer` : null,
    c.retired ? `${c.retired} retired` : null, c.moved - c.retired > 0 ? `${c.moved - c.retired} changed state` : null,
  ].filter(Boolean);
  return <span>{parts.join(' · ')}</span>;
}

function Detail({ s }: { s: InventorySnapshotHeader }) {
  const { toast } = useToast();
  const [exporting, setExporting] = React.useState(false);
  const verify = useMutation({
    mutationFn: () => inventorySnapshotsApi.verify(s.snapshot_id).then((r) => r.data.data),
    onError: (e) => toast({ title: 'Verify failed', description: apiMessage(e, 'The snapshot could not be verified.'), variant: 'destructive' }),
  });
  async function exportCsv() {
    setExporting(true);
    try {
      const { blob, filename, rows } = await inventorySnapshotsApi.exportCsv(s.snapshot_id);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
      toast({ title: `Exported ${rows} device${rows === 1 ? '' : 's'}`, description: 'The export is recorded in the audit log.' });
    } catch (e) {
      toast({ title: 'Export refused', description: apiMessage(e, 'The export failed.'), variant: 'destructive' });
    } finally {
      setExporting(false);
    }
  }
  const v = verify.data;
  const ok = v && v.digestMatches && v.countsMatch && v.totalsMatch && v.memberCountMatches;
  const c = s.changes;
  return (
    <Card className="min-w-0" data-testid="inventory-snapshot-detail" data-snapshot={s.snapshot_id}>
      <CardHeader className="pb-2">
        <CardTitle className="text-base">{TRIGGER_LABEL[s.trigger]} snapshot, {when(s.taken_at)}</CardTitle>
        <p className="text-xs text-muted-foreground">
          {s.member_count} device{s.member_count === 1 ? '' : 's'} · counting rules version {s.rule_version} · stale after {s.stale_after_days} day{s.stale_after_days === 1 ? '' : 's'} without a report
        </p>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        <div className="flex flex-wrap gap-2">
          {INVENTORY_STATES.map((st) => (
            <StatusBadge key={st} tone={INVENTORY_STATE_TONE[st]} label={`${INVENTORY_STATE_LABEL[st]}: ${s.totals[st] ?? 0}`} />
          ))}
        </div>
        <div>
          <p className="text-xs text-muted-foreground">Digest (sha256 of the member list)</p>
          <p className="font-mono text-xs break-all" data-testid="inventory-snapshot-digest">{s.digest}</p>
        </div>
        <ScrollRegion label="Counts by state, device class and platform" className="max-h-80 overflow-auto rounded-md border">
          <table className="w-full text-sm">
            <caption className="sr-only">Counts by state, device class, platform and exclusion</caption>
            <thead className="bg-muted/50 text-left text-xs text-muted-foreground">
              <tr><th scope="col" className="p-2">State</th><th scope="col" className="p-2">Device class</th><th scope="col" className="p-2">Platform</th><th scope="col" className="p-2">Excluded</th><th scope="col" className="p-2 text-right">Devices</th></tr>
            </thead>
            <tbody className="divide-y">
              {s.counts.map((x) => (
                <tr key={`${x.inventory_state}-${x.device_class}-${x.platform}-${x.excluded}`}>
                  <td className="p-2">{INVENTORY_STATE_LABEL[x.inventory_state as InventoryState] ?? x.inventory_state}</td>
                  <td className="p-2">{CLASS_LABEL[x.device_class] ?? x.device_class}</td>
                  <td className="p-2">{PLATFORM_LABEL[x.platform] ?? x.platform}</td>
                  <td className="p-2">{x.excluded ? 'Excluded' : 'No'}</td>
                  <td className="p-2 text-right tabular-nums">{x.count}</td>
                </tr>
              ))}
              {s.counts.length === 0 && <tr><td colSpan={5} className="p-2 text-muted-foreground">No devices.</td></tr>}
            </tbody>
          </table>
        </ScrollRegion>
        <div data-testid="inventory-snapshot-changes">
          <p className="font-medium">Since the previous snapshot</p>
          <p><ChangesLine c={c} /></p>
          {c.retired_ids.length > 0 && (
            <p className="text-xs text-muted-foreground">Retired: {c.retired_ids.slice(0, 10).map((id, i) => (
              <React.Fragment key={id}>{i ? ', ' : ''}<Link className="underline" href={`/endpoints/${id}`}>{id}</Link></React.Fragment>
            ))}{c.retired_ids.length > 10 ? ` and ${c.retired - 10} more` : ''}</p>
          )}
          {c.added_ids.length > 0 && (
            <p className="text-xs text-muted-foreground">Added: {c.added_ids.slice(0, 10).map((id, i) => (
              <React.Fragment key={id}>{i ? ', ' : ''}<Link className="underline" href={`/endpoints/${id}`}>{id}</Link></React.Fragment>
            ))}{c.added_ids.length > 10 ? ` and ${c.added - 10} more` : ''}</p>
          )}
          {c.truncated && <p className="text-xs text-muted-foreground">The lists hold the first 1,000 of each; the counts are complete. The CSV has every device.</p>}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" size="sm" variant="outline" onClick={() => verify.mutate()} disabled={verify.isPending} data-testid="inventory-snapshot-verify">Verify</Button>
          <Button type="button" size="sm" variant="outline" onClick={exportCsv} disabled={exporting} data-testid="inventory-snapshot-export">Export devices (CSV)</Button>
          {v && (
            <span role="status" data-testid="inventory-snapshot-verified" data-ok={ok ? 'yes' : 'no'} className="flex min-w-0 flex-wrap items-center gap-2">
              <StatusBadge tone={ok ? 'success' : 'critical'} label={ok ? 'Verified' : 'Does not verify'} />
              <span className="text-xs text-muted-foreground">{ok ? 'The stored devices give this digest and these counts.' : 'The stored devices do not give this digest or these counts.'}</span>
            </span>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

export default function InventoryCountsPage() {
  const { can, isLoading: permsLoading, isPlatformAdmin } = usePermissions();
  const allowed = can(CAP.COMPUTERS_VIEW);
  const gate = permissionGate(permsLoading, allowed);
  const qc = useQueryClient();
  const { toast } = useToast();
  const [picked, setPicked] = React.useState('');
  const [selected, setSelected] = React.useState<string | null>(null);
  const businessId = isPlatformAdmin ? picked : undefined;
  const { data: businesses = [] } = useQuery({
    queryKey: ['businesses', 'context-list'],
    enabled: isPlatformAdmin,
    staleTime: 5 * 60_000,
    queryFn: () => businessesApi.list().then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])),
  });
  const ready = allowed && (!isPlatformAdmin || !!picked);
  const list = useQuery({
    queryKey: ['inventory-snapshots', businessId ?? 'own'],
    enabled: ready,
    retry: false,
    queryFn: () => inventorySnapshotsApi.list({ businessId, limit: 60 }).then((r) => r.data.data),
  });
  const take = useMutation({
    mutationFn: () => inventorySnapshotsApi.take(businessId).then((r) => r.data.data),
    onSuccess: (s) => {
      setSelected(s.snapshot_id);
      qc.invalidateQueries({ queryKey: ['inventory-snapshots'] });
      toast({ title: 'Snapshot taken', description: `${s.member_count} devices. It is kept for 400 days and never changes.` });
    },
    onError: (e) => toast({ title: 'Snapshot not taken', description: apiMessage(e, 'The snapshot could not be taken.'), variant: 'destructive' }),
  });
  const items = list.data?.items ?? [];
  const current = items.find((s) => s.snapshot_id === selected) ?? items[0] ?? null;

  return (
    <div className="p-4 sm:p-6 space-y-5" data-testid="inventory-counts-page">
      <PageHeader
        title="Inventory counts"
        description="A record of every device of the customer, taken once a day and whenever you take one: how many are active, offline, stale, retired or waiting, by device class and platform, and what changed. A snapshot never changes, so a count can be checked later against the same devices. These are facts; billing is decided outside Rem0te."
      />
      {gate !== 'allowed' ? (gate === 'checking' ? <PermissionChecking /> : <p className="text-sm text-muted-foreground">This report needs the View devices permission.</p>) : (
        <>
          <div className="flex flex-wrap items-end gap-3">
            {isPlatformAdmin && (
              <div className="w-full max-w-xs space-y-1">
                <Label htmlFor="inventory-counts-business">Customer</Label>
                <select id="inventory-counts-business" className={selectClass} value={picked} onChange={(e) => { setPicked(e.target.value); setSelected(null); }} data-testid="inventory-counts-business">
                  <option value="">Choose a customer</option>
                  {businesses.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
                </select>
              </div>
            )}
            {ready && !list.isError && (
              <Button type="button" size="sm" onClick={() => take.mutate()} disabled={take.isPending} data-testid="inventory-counts-take">Take a snapshot now</Button>
            )}
          </div>
          {isPlatformAdmin && !picked && <p className="text-sm text-muted-foreground">Choose a customer: a snapshot is of one customer.</p>}
          {list.isError && <p className="text-sm text-status-critical" role="alert">{apiMessage(list.error, 'The snapshots could not be loaded.')}</p>}
          {list.isLoading && ready && <p className="text-sm text-muted-foreground" role="status">Loading…</p>}
          {list.data && items.length === 0 && (
            <p className="text-sm text-muted-foreground" data-testid="inventory-counts-empty">No snapshot yet. One is taken every day after midnight (UTC), or take one now.</p>
          )}
          {items.length > 0 && (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
              <Card className="min-w-0">
                <CardContent className="p-0">
                  <ScrollRegion label="Snapshots" className="max-h-[32rem] overflow-auto">
                    <table className="w-full text-sm" data-testid="inventory-counts-rows">
                      <caption className="sr-only">Inventory snapshots, newest first</caption>
                      <thead className="bg-muted/50 text-left text-xs text-muted-foreground">
                        <tr>
                          <th scope="col" className="p-2">Taken</th>
                          <th scope="col" className="p-2 text-right">Devices</th>
                          <th scope="col" className="p-2 text-right">Active</th>
                          <th scope="col" className="p-2 text-right">Offline</th>
                          <th scope="col" className="p-2 text-right">Stale</th>
                          <th scope="col" className="p-2 text-right">Retired</th>
                          <th scope="col" className="p-2">Changes</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y">
                        {items.map((s) => (
                          <tr key={s.snapshot_id} data-snapshot={s.snapshot_id} data-selected={current?.snapshot_id === s.snapshot_id ? "yes" : "no"} className={current?.snapshot_id === s.snapshot_id ? 'bg-muted/40' : undefined}>
                            <td className="p-2">
                              <button type="button" className="text-left underline-offset-2 hover:underline" onClick={() => setSelected(s.snapshot_id)}>
                                {when(s.taken_at)}
                              </button>
                              <span className="block text-xs text-muted-foreground">{TRIGGER_LABEL[s.trigger]}</span>
                            </td>
                            <td className="p-2 text-right tabular-nums">{s.member_count}</td>
                            <td className="p-2 text-right tabular-nums">{s.totals.active}</td>
                            <td className="p-2 text-right tabular-nums">{s.totals.offline}</td>
                            <td className="p-2 text-right tabular-nums">{s.totals.stale}</td>
                            <td className="p-2 text-right tabular-nums">{s.totals.retired}</td>
                            <td className="p-2 text-xs"><ChangesLine c={s.changes} /></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </ScrollRegion>
                  {list.data?.nextCursor && <p className="border-t p-3 text-xs text-muted-foreground">The latest 60 snapshots. Older ones are kept for 400 days and are in the API.</p>}
                </CardContent>
              </Card>
              {current && <Detail key={current.snapshot_id} s={current} />}
            </div>
          )}
          <p className="text-xs text-muted-foreground">
            What each state means and how to read snapshots through the API: <Link className="underline" href="/docs/clients">Clients → Inventory snapshots</Link>.
          </p>
        </>
      )}
    </div>
  );
}
