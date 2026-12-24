'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Boxes } from 'lucide-react';
import { inventoryStateApi, type InventoryStateSettings } from '@/lib/api-client';
import { usePermissions } from '@/lib/auth';
import { useToast } from '@/hooks/use-toast';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';

type ApiError = { response?: { data?: { message?: string } } };
const errMsg = (e: unknown) => (e as ApiError)?.response?.data?.message ?? 'Something went wrong';

/**
 * Settings → Monitoring & API → Inventory state (0.279, §286,
 * dm.inventory-state). How many days without a report make a device "stale"
 * rather than "offline". Platform Admin only; every change is audited
 * (INVENTORY_STATE_SETTING_CHANGED). The states themselves are derived by the
 * server (common/inventory-state.ts).
 */
export function InventoryStateCard() {
  const { isPlatformAdmin, technician } = usePermissions();
  const show = isPlatformAdmin && !technician;
  const { toast } = useToast();
  const qc = useQueryClient();
  const { data, isLoading, isError } = useQuery({
    queryKey: ['inventory-state-settings'],
    queryFn: () => inventoryStateApi.get().then((r) => r.data.data),
    enabled: show,
    retry: false,
  });
  // Each answer from the server replaces the draft; adjusted during render, not in an effect.
  const [draft, setDraft] = useState('');
  const [seenData, setSeenData] = useState<InventoryStateSettings | undefined>(undefined);
  if (seenData !== data) {
    setSeenData(data);
    if (data) setDraft(String(data.staleDays));
  }

  const save = useMutation({
    mutationFn: (days: number) => inventoryStateApi.set(days).then((r) => r.data.data),
    onSuccess: (d) => {
      qc.setQueryData(['inventory-state-settings'], d);
      qc.invalidateQueries({ queryKey: ['device-list'] });
      toast({ title: 'Inventory state saved', description: `Devices with no report for more than ${d.staleDays} day${d.staleDays === 1 ? '' : 's'} are now stale.` });
    },
    onError: (e) => toast({ title: 'Not saved', description: errMsg(e), variant: 'destructive' }),
  });

  if (!show) return null;
  const n = Number(draft);
  const valid = !!data && /^\d{1,4}$/.test(draft) && n >= data.bounds.min && n <= data.bounds.max;
  const dirty = !!data && valid && n !== data.staleDays;

  return (
    <Card data-testid="inventory-state-card">
      <CardHeader><CardTitle className="text-sm flex items-center gap-2"><Boxes className="h-4 w-4" aria-hidden="true" />Inventory state</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="max-w-2xl text-muted-foreground">
          Every device has an inventory state: active, offline, stale, retired (archived) or pending enrolment. Offline means not
          reachable right now; stale means the agent has not reported for longer than the number of days below, so a device
          switched off over a weekend stays offline and one abandoned for weeks becomes stale. Nothing is changed on a device by
          its state, and nothing is deleted.
        </p>
        {isLoading && <p className="text-muted-foreground">Loading…</p>}
        {isError && <p className="text-status-critical">Could not read the setting.</p>}
        {data && (
          <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); if (dirty) save.mutate(n); }}>
            <div className="space-y-1">
              <Label htmlFor="inventory-stale-days">Stale after (days without a report)</Label>
              <Input id="inventory-stale-days" className="h-9 w-32" type="number" min={data.bounds.min} max={data.bounds.max} step={1}
                value={draft} onChange={(e) => setDraft(e.target.value)} aria-describedby="inventory-stale-days-hint" data-testid="inventory-stale-days" />
            </div>
            <Button size="sm" type="submit" disabled={!dirty || save.isPending} data-testid="inventory-stale-save">Save</Button>
            <p id="inventory-stale-days-hint" className="w-full text-xs text-muted-foreground">
              {data.bounds.min} to {data.bounds.max} days, default {data.bounds.default}. Always longer than the {data.heartbeatStaleMinutes}-minute
              window after which a silent device is shown offline.
              {!valid && draft !== '' ? <span className="text-status-critical"> Enter a whole number in that range.</span> : null}
            </p>
          </form>
        )}
      </CardContent>
    </Card>
  );
}
