'use client';

/**
 * Saved report filters (0.174, rep.saved-filters; docs/reports.md). A named
 * set of one report's own filter keys, yours or shared with this customer's
 * readers of the report. Choosing one only fills the filters on the page (or
 * the schedule form); the report, its export and any schedule keep their own
 * checks, and the server checked every value with the report's own parser
 * when the filter was saved. Shared filters are saved and deleted by a
 * Platform Admin or the customer's Business Owner: `may.share` is the
 * server's answer, never a guess here.
 */
import * as React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Bookmark, Trash2 } from 'lucide-react';
import { api } from '@/lib/api-client';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/components/providers/confirm-provider';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { cn } from '@/lib/utils';

export interface SavedFilter {
  id: string; name: string; report: string; scope: 'user' | 'business'; businessId: string | null;
  filters: Record<string, string>; mine: boolean; mayDelete: boolean;
}
interface SavedFilterList { filters: SavedFilter[]; keys: string[]; may: { share: boolean } }

/** The reports a filter can be saved for (reports/saved-filters.ts SAVED_FILTER_REPORTS). */
export const SAVED_FILTER_REPORTS = ['patch-compliance', 'agent-coverage', 'endpoint-health', 'alert-frequency', 'offline-time', 'warranty', 'software-compliance', 'security-findings'] as const;

export function useSavedFilters(report: string, businessId: string, enabled = true) {
  return useQuery({
    queryKey: ['saved-filters', report, businessId],
    queryFn: () => api.get('/reports/saved-filters', { params: { report, ...(businessId ? { businessId } : {}) } }).then((r) => r.data?.data as SavedFilterList),
    enabled: enabled && (SAVED_FILTER_REPORTS as readonly string[]).includes(report),
    retry: false,
  });
}

function message(e: unknown, fallback: string) {
  const m = (e as { response?: { data?: { message?: unknown } } })?.response?.data?.message;
  return typeof m === 'string' ? m : fallback;
}

const selectClass = 'h-9 rounded-md border border-input bg-background px-2 text-sm';

/**
 * The picker and the Save form. `current` is the page's filters in the
 * report's own keys; `apply` receives a chosen filter's customer and keys.
 */
export function SavedFilters({ report, businessId, current, apply, allowSave = true }: {
  report: string;
  businessId: string;
  current: Record<string, string>;
  apply: (businessId: string | null, filters: Record<string, string>) => void;
  allowSave?: boolean;
}) {
  const { toast } = useToast();
  const ask = useConfirm();
  const qc = useQueryClient();
  const list = useSavedFilters(report, businessId);
  const [chosen, setChosen] = React.useState('');
  const [open, setOpen] = React.useState(false);
  const [name, setName] = React.useState('');
  const [share, setShare] = React.useState(false);
  const keys = list.data?.keys ?? [];
  const values = Object.fromEntries(keys.filter((k) => current[k]).map((k) => [k, current[k]]));

  const save = useMutation({
    mutationFn: () => api.post('/reports/saved-filters', { report, name: name.trim(), scope: share ? 'business' : 'user', ...(businessId ? { businessId } : {}), filters: values }),
    onSuccess: () => {
      toast({ title: 'Filter saved', description: share ? 'Shared with this customer\'s readers of the report.' : 'Only you see it.' });
      setOpen(false); setName(''); setShare(false);
      qc.invalidateQueries({ queryKey: ['saved-filters', report] });
    },
    onError: (e) => toast({ title: 'Not saved', description: message(e, 'The filter could not be saved.'), variant: 'destructive' }),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api.delete(`/reports/saved-filters/${id}`),
    onSuccess: () => { setChosen(''); qc.invalidateQueries({ queryKey: ['saved-filters', report] }); },
    onError: (e) => toast({ title: 'Not deleted', description: message(e, 'The filter could not be deleted.'), variant: 'destructive' }),
  });

  if (list.isError || !list.data) return null;
  const filters = list.data.filters;
  const picked = filters.find((f) => f.id === chosen);

  return (
    <div className="flex flex-wrap items-end gap-2" data-testid="saved-filters">
      {filters.length > 0 && (
        <label className="flex flex-col gap-1 text-xs text-muted-foreground">
          Saved filters
          <select className={cn(selectClass, 'w-[200px]')} value={chosen} data-testid="saved-filter-pick"
            onChange={(e) => {
              setChosen(e.target.value);
              const f = filters.find((x) => x.id === e.target.value);
              if (f) apply(f.businessId, f.filters);
            }}>
            <option value="">Choose…</option>
            {filters.map((f) => <option key={f.id} value={f.id}>{f.name}{f.scope === 'business' ? ' (shared)' : ''}</option>)}
          </select>
        </label>
      )}
      {picked?.mayDelete && (
        <Button variant="ghost" size="sm" className="h-9 px-2" aria-label={`Delete the saved filter ${picked.name}`} data-testid="saved-filter-delete"
          onClick={async () => {
            if (await ask({ title: `Delete “${picked.name}”?`, description: picked.scope === 'business' ? 'It is shared: everyone who used it loses it. Reports and schedules are not changed.' : 'Reports and schedules are not changed.', confirmLabel: 'Delete', destructive: true })) remove.mutate(picked.id);
          }}>
          <Trash2 className="h-4 w-4" aria-hidden="true" />
        </Button>
      )}
      {allowSave && !open && (
        <Button variant="outline" size="sm" className="h-9" onClick={() => setOpen(true)} data-testid="saved-filter-save">
          <Bookmark className="h-4 w-4 mr-1.5" aria-hidden="true" />Save filter
        </Button>
      )}
      {allowSave && open && (
        <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); if (name.trim()) save.mutate(); }}>
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            Name
            <Input className="h-9 w-[180px]" maxLength={80} value={name} onChange={(e) => setName(e.target.value)} data-testid="saved-filter-name" />
          </label>
          {list.data.may.share && (
            <label className="flex items-center gap-1.5 text-xs h-9">
              <input type="checkbox" checked={share} onChange={(e) => setShare(e.target.checked)} data-testid="saved-filter-share" />
              Share with this customer
            </label>
          )}
          <Button type="submit" size="sm" className="h-9" disabled={!name.trim() || save.isPending}>Save</Button>
          <Button type="button" variant="ghost" size="sm" className="h-9" onClick={() => setOpen(false)}>Cancel</Button>
        </form>
      )}
    </div>
  );
}
