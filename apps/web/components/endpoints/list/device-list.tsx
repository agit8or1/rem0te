'use client';

import * as React from 'react';
import Link from 'next/link';
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowDown, ArrowUp, ArrowUpDown, Bookmark, Check, ChevronLeft, ChevronRight, Columns3, Download, FolderTree,
  Loader2, MoreHorizontal, Rows3, Search, SlidersHorizontal, Star, Trash2, Users, X,
} from 'lucide-react';
import { useNavigation } from '@/lib/navigation';
import { useHydrated, useLocationSearch } from '@/lib/client-hooks';
import { BUILTIN_VIEWS, NOT_OFFERED, matchBuiltin, type BuiltinView } from '@/lib/device-builtin-views';
import { endpointsApi, remoteHealthApi } from '@/lib/api-client';
import { agoText, type Fact } from '@/lib/remote-health';
import { usePermissions, CAP } from '@/lib/auth';
import { useToast } from '@/hooks/use-toast';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { cn } from '@/lib/utils';
import { COLUMNS, DEFAULT_COLUMNS, HIDE_BELOW, HIDE_BELOW_PX, ago, type CellContext } from './columns';
import { BULK_MAX, DEVICE_CLASS_FILTER_LABEL, describeRule, deviceGroupsApi, deviceListApi, deviceViewsApi, refusalMessage, ruleFromFilters, storedFilters, toParams, viewFilters } from './api';
import { clearLegacyViews, loadLegacyViews, loadPrefs, savePrefs, type LegacyView } from './prefs';
import { BulkBar, BulkResultDialog, GroupsDialog } from './bulk';
import { EMPTY_FILTERS, RULE_KEYS, type BulkResponse, type Density, type DeviceFilters, type DeviceRow, type SavedView, type SortKey } from './types';
import { ScrollRegion } from '@/components/common/scroll-region';
import { FormTemplatePicker } from '@/components/common/form-template-picker';
import { GROUP_TEMPLATES, groupPreview } from '@/lib/form-templates';
import { BILLING_EXCLUSION_LABEL, BILLING_EXCLUSIONS, INVENTORY_STATE_LABEL, INVENTORY_STATES } from '@/lib/inventory-state';
import { drillTakesDays, drillTakesEntry, drillText, ENTRY_ID_RE, isDrill, isDrillDays, type Drill } from '@/lib/report-drilldowns';

const PAGE_SIZES = [25, 50, 100, 200];
const ALL = '__all__'; // Radix Select cannot carry an empty value.
const DEFAULT_DIR: Partial<Record<SortKey, 'asc' | 'desc'>> = { online: 'asc', name: 'asc', business: 'asc', site: 'asc', os: 'asc', user: 'asc', warranty: 'asc' };

/** Filters, sort and page in the address bar, so a view can be bookmarked or shared (the server scopes it for whoever opens it). */
function readUrl(search: string): { filters: DeviceFilters; sort: SortKey; dir: 'asc' | 'desc'; page: number } | null {
  try {
    const q = new URLSearchParams(search);
    if (![...q.keys()].length) return null;
    // An absent key is '' — never null. (Before 0.35 an absent key whose
    // allowed values include '' came back as null, and toParams threw on its
    // .trim(): any /endpoints?… link without a platform crashed the list.)
    const pick = <T extends string>(k: string, ok: readonly T[], d: T): T => { const v = q.get(k) ?? ''; return (ok as readonly string[]).includes(v) ? (v as T) : d; };
    const sort = pick<SortKey>('sort', ['online', 'name', 'business', 'site', 'os', 'lastSeen', 'agent', 'user', 'cpu', 'memory', 'disk', 'patches', 'alerts', 'health', 'warranty'], 'online');
    return {
      filters: {
        search: q.get('search') ?? '', businessId: q.get('businessId') ?? '', siteId: q.get('siteId') ?? '',
        online: pick('online', ['', 'online', 'silent', 'offline'] as const, ''),
        alerts: pick('alerts', ['', 'any', 'critical'] as const, ''),
        restartPending: q.get('restartPending') === 'true',
        agent: pick('agent', ['', 'signed', 'standard', 'none', 'outdated'] as const, ''),
        status: pick('status', ['current', 'archived', 'all'] as const, 'current'),
        groupId: q.get('groupId') ?? '',
        platform: pick('platform', ['', 'windows', 'linux', 'macos', 'other'] as const, ''),
        os: q.get('os') ?? '', tag: q.get('tag') ?? '',
        patches: pick('patches', ['', 'pending', 'current', 'unknown', 'stale', 'critical'] as const, ''),
        rustdeskMin: q.get('rustdeskMin') ?? '', rustdeskMax: q.get('rustdeskMax') ?? '',
        notSeenDays: q.get('notSeenDays') ?? '', seenWithinDays: q.get('seenWithinDays') ?? '',
        warranty: pick('warranty', ['', 'expired', 'd30', 'd60', 'd90', 'active', 'unknown'] as const, ''),
        windowsRole: pick('windowsRole', ['', 'server', 'workstation'] as const, ''),
        deviceClass: pick('deviceClass', ['', 'workstation', 'server', 'domain_controller', 'hypervisor', 'backup_server', 'rmm_host', 'unknown'] as const, ''),
        mine: pick('mine', ['', 'favorite', 'recent'] as const, ''),
        inventory: pick('inventory', ['', 'active', 'offline', 'stale', 'retired', 'pending'] as const, ''),
        exclusion: pick('exclusion', ['', 'any', 'none', 'lab', 'spare', 'customer_owned_unmanaged', 'other'] as const, ''),
        osSupport: pick('osSupport', ['', 'ended', 'ending'] as const, ''),
        // 0.174: a report figure's link (lib/report-drilldowns.ts); an unknown value is dropped, never repaired.
        drill: isDrill(q.get('drill')) ? (q.get('drill') as string) : '',
        drillDays: isDrill(q.get('drill')) && drillTakesDays(q.get('drill') as Drill) && isDrillDays(Number(q.get('drillDays')), q.get('drill') as Drill) ? String(Number(q.get('drillDays'))) : '',
        // 0.182: one software catalog entry, by its id's shape only.
        drillEntry: isDrill(q.get('drill')) && drillTakesEntry(q.get('drill') as Drill) && ENTRY_ID_RE.test(q.get('drillEntry') ?? '') ? (q.get('drillEntry') as string) : '',
      },
      sort, dir: pick('dir', ['asc', 'desc'] as const, DEFAULT_DIR[sort] ?? 'desc'),
      page: Math.max(1, parseInt(q.get('page') ?? '1', 10) || 1),
    };
  } catch {
    return null;
  }
}

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

export function DeviceList() {
  const { toast } = useToast();
  const { can, isPlatformAdmin, technician, businessName } = usePermissions();
  const qc = useQueryClient();
  const [filters, setFilters] = React.useState<DeviceFilters>(EMPTY_FILTERS);
  const [searchInput, setSearchInput] = React.useState('');
  const [sort, setSort] = React.useState<SortKey>('online');
  const [dir, setDir] = React.useState<'asc' | 'desc'>('asc');
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(50);
  const [columns, setColumns] = React.useState<string[]>(DEFAULT_COLUMNS);
  const [density, setDensity] = React.useState<Density>('comfortable');
  const [legacy, setLegacy] = React.useState<LegacyView[]>([]);
  const [saveOpen, setSaveOpen] = React.useState(false);
  const [viewName, setViewName] = React.useState('');
  const [shareView, setShareView] = React.useState(false);
  const [activeView, setActiveView] = React.useState<SavedView | null>(null);
  const [groupsOpen, setGroupsOpen] = React.useState(false);
  // 0.34: the less common filters (also what a rule group is made of), edited as a draft and applied together.
  const [moreOpen, setMoreOpen] = React.useState(false);
  // 0.35: the filter sheet at phone width.
  const [filtersOpen, setFiltersOpen] = React.useState(false);
  const [moreDraft, setMoreDraft] = React.useState<DeviceFilters>(EMPTY_FILTERS);
  const [ruleOpen, setRuleOpen] = React.useState(false);
  const [ruleName, setRuleName] = React.useState('');
  // Selected rows, kept across pages and filters (id → name). Capped: the server refuses more than BULK_MAX per request.
  const [selected, setSelected] = React.useState<Map<string, string>>(new Map());
  const [bulkResult, setBulkResult] = React.useState<BulkResponse | null>(null);
  const [exporting, setExporting] = React.useState(false);
  const [now, setNow] = React.useState(() => Date.now());
  const [ready, setReady] = React.useState(false);
  // 0.89: a shared view's delete is confirmed in a dialog, not the browser's confirm box.
  const [deleting, setDeleting] = React.useState<SavedView | null>(null);
  const nav = useNavigation();

  // Per-viewer state from this browser, after mount (localStorage is not there during SSR).
  // 0.198.2: read once in the first render after hydration, not in an effect.
  const hydrated = useHydrated();
  const search = useLocationSearch();
  if (hydrated && !ready) {
    const p = loadPrefs();
    if (p.columns?.length) setColumns(p.columns.filter((c) => COLUMNS.some((d) => d.id === c)));
    setDensity(p.density);
    setLegacy(loadLegacyViews());
    const u = readUrl(search);
    if (u) { setFilters(u.filters); setSearchInput(u.filters.search); setSort(u.sort); setDir(u.dir); setPage(u.page); }
    setReady(true);
  }

  // Debounced search: the server does the matching.
  React.useEffect(() => {
    if (searchInput === filters.search) return;
    const t = setTimeout(() => { setFilters((f) => ({ ...f, search: searchInput })); setPage(1); }, 300);
    return () => clearTimeout(t);
  }, [searchInput, filters.search]);

  // Ages keep counting while the page sits open, so a sample goes grey on time.
  React.useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 15_000);
    return () => clearInterval(t);
  }, []);

  const params = React.useMemo(() => toParams(filters, sort, dir, page, pageSize), [filters, sort, dir, page, pageSize]);

  React.useEffect(() => {
    if (!ready) return;
    try {
      const { pageSize: _s, ...rest } = params;
      const q = new URLSearchParams(rest);
      if (q.get('sort') === 'online' && q.get('dir') === 'asc') { q.delete('sort'); q.delete('dir'); }
      if (q.get('page') === '1') q.delete('page');
      const s = q.toString();
      window.history.replaceState(null, '', s ? `?${s}` : window.location.pathname);
    } catch { /* history unavailable: the view still works */ }
  }, [params, ready]);

  // 0.89: the favourites and recent views list whatever the server holds now,
  // so a star added or removed (here or on a device page) refreshes them.
  const myDevices = (filters.mine === 'favorite' ? nav.favorites : filters.mine === 'recent' ? nav.recent : [])
    .filter((f) => f.kind === 'device').map((f) => f.ref).join(',');
  React.useEffect(() => {
    if (ready && filters.mine) qc.invalidateQueries({ queryKey: ['device-list'] });
  }, [myDevices, filters.mine, ready, qc]);

  const { data, isLoading, isFetching, error } = useQuery({
    queryKey: ['device-list', params],
    queryFn: () => deviceListApi.list(params),
    enabled: ready,
    placeholderData: keepPreviousData,
    refetchInterval: 30_000,
    retry: (n, e) => (e as { response?: { status?: number } })?.response?.status !== 403 && n < 2,
  });

  // 0.171 (§161): this server's relay, said once for the whole list (it is
  // the same for every device), with its age; Unknown when it could not be read.
  const relayQ = useQuery({
    queryKey: ['remote-health-relay'],
    queryFn: () => remoteHealthApi.relay().then((r) => r.data.data as { relay: Fact; computedAt: string }),
    enabled: ready, staleTime: 60_000, refetchInterval: 60_000,
  });

  // Saved views (0.33): personal, plus the business's shared ones. Opening a
  // view only sets the list's parameters; the server scopes the list for
  // whoever opens it.
  const viewsQ = useQuery({ queryKey: ['device-views'], queryFn: deviceViewsApi.list, enabled: ready, staleTime: 60_000 });
  const views = viewsQ.data?.views ?? [];
  const groupsQ = useQuery({
    queryKey: ['device-groups', filters.businessId],
    queryFn: () => deviceGroupsApi.list(filters.businessId || undefined),
    enabled: ready, staleTime: 60_000,
    retry: false,
  });
  const groups = groupsQ.data?.groups ?? [];
  // A shared view and a new group belong to one business: the viewer's own, or (Platform Admin) the business filter.
  const targetBusinessId = isPlatformAdmin ? (filters.businessId || undefined) : undefined;
  const targetBusinessName = isPlatformAdmin
    ? (filters.businessId ? (data?.facets.businesses.find((b) => b.id === filters.businessId)?.name ?? null) : null)
    : businessName;
  const canShare = !!viewsQ.data?.may.share && (!isPlatformAdmin || !!filters.businessId);

  const alertsVisible = data?.alertsVisible ?? false;
  const offered = COLUMNS.filter((c) => !c.needsAlerts || alertsVisible);
  const shown = offered.filter((c) => c.fixed || columns.includes(c.id));
  const ctx: CellContext = {
    now, alertsVisible, favorite: (id) => !!nav.favoriteOf('device', id),
    liveStaleMs: data?.thresholds.liveStaleMs ?? 15 * 60_000,
    patchStaleMs: data?.thresholds.patchStaleMs ?? 36 * 3600_000,
  };
  const canConnect = !!technician || can('computers:connect');
  const pad = density === 'compact' ? 'px-2.5 py-1.5' : 'px-3 py-3';

  function setFilter<K extends keyof DeviceFilters>(k: K, v: DeviceFilters[K]) {
    setFilters((f) => ({ ...f, [k]: v, ...(k === 'businessId' ? { siteId: '' } : {}) }));
    setPage(1);
  }
  function toggleSort(k: SortKey) {
    if (sort === k) setDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    else { setSort(k); setDir(DEFAULT_DIR[k] ?? 'desc'); }
    setPage(1);
  }
  function persist(cols: string[], dens: Density) {
    if (!savePrefs({ columns: cols, density: dens })) {
      toast({ title: 'Not remembered', description: 'This browser is not letting the page store preferences; they apply until you leave.' });
    }
  }
  function toggleColumn(id: string) {
    const next = columns.includes(id) ? columns.filter((c) => c !== id) : [...columns, id];
    setColumns(next); persist(next, density);
  }
  function setDens(d: Density) { setDensity(d); persist(columns, d); }

  async function saveView() {
    const name = viewName.trim().slice(0, 60);
    if (!name) return;
    try {
      const v = await deviceViewsApi.create({
        name, filters: storedFilters(filters), columns, sort, dir, density,
        shared: shareView, ...(shareView && targetBusinessId ? { businessId: targetBusinessId } : {}),
      });
      setActiveView(v);
      qc.invalidateQueries({ queryKey: ['device-views'] });
      toast({ title: shareView ? 'View shared' : 'View saved', description: shareView ? `Everyone in ${v.business?.name ?? 'this customer'} who can see devices now lists it. It shows each of them only the devices they can see.` : 'Only you can see it.' });
      setSaveOpen(false); setViewName(''); setShareView(false);
    } catch (e) {
      toast({ title: 'View not saved', description: await refusalMessage(e, 'The view could not be saved.'), variant: 'destructive' });
    }
  }
  async function updateView(v: SavedView) {
    try {
      const u = await deviceViewsApi.update(v.id, { filters: storedFilters(filters), columns, sort, dir, density });
      setActiveView(u);
      qc.invalidateQueries({ queryKey: ['device-views'] });
      toast({ title: `Updated “${u.name}”`, description: u.shared ? 'The change is recorded in the audit log.' : undefined });
    } catch (e) {
      toast({ title: 'View not updated', description: await refusalMessage(e, 'The view could not be updated.'), variant: 'destructive' });
    }
  }
  function applyView(v: SavedView) {
    const f = viewFilters(v.filters);
    setFilters(f); setSearchInput(f.search); setSort(v.sort); setDir(v.dir); setPage(1);
    if (v.columns.length) setColumns(v.columns.filter((c) => COLUMNS.some((d) => d.id === c)));
    setDensity(v.density);
    setActiveView(v);
  }
  /** 0.89: a built-in view sets only its own filters (the customer and site stay); nothing is stored. */
  function applyBuiltin(v: BuiltinView) {
    setFilters({ ...EMPTY_FILTERS, businessId: filters.businessId, siteId: filters.siteId, ...v.filters });
    setSearchInput(''); setPage(1); setActiveView(null);
  }
  function deleteView(v: SavedView) {
    if (v.shared) setDeleting(v);
    else void removeView(v);
  }
  async function removeView(v: SavedView) {
    setDeleting(null);
    try {
      await deviceViewsApi.remove(v.id);
      if (activeView?.id === v.id) setActiveView(null);
      qc.invalidateQueries({ queryKey: ['device-views'] });
    } catch (e) {
      toast({ title: 'View not deleted', description: await refusalMessage(e, 'The view could not be deleted.'), variant: 'destructive' });
    }
  }
  /** Views saved in this browser by 0.31/0.32, moved to the server as personal views. */
  async function importLegacy() {
    let ok = 0;
    for (const v of legacy) {
      try {
        await deviceViewsApi.create({ name: v.name.slice(0, 60), filters: storedFilters(v.filters), columns: v.columns, sort: v.sort, dir: v.dir, density, shared: false });
        ok++;
      } catch { /* a view the server refuses (for example a filter it no longer accepts) is left behind */ }
    }
    if (ok === legacy.length) { clearLegacyViews(); setLegacy([]); }
    qc.invalidateQueries({ queryKey: ['device-views'] });
    toast({ title: `Imported ${ok} of ${legacy.length} view${legacy.length === 1 ? '' : 's'}`, description: ok === legacy.length ? 'They are now personal views on your account.' : 'The rest stay in this browser.' });
  }

  function toggleRow(r: DeviceRow) {
    setSelected((prev) => {
      const next = new Map(prev);
      if (next.has(r.id)) next.delete(r.id);
      else if (next.size < BULK_MAX) next.set(r.id, r.name);
      else toast({ title: `At most ${BULK_MAX} devices`, description: 'One bulk request acts on at most 200 devices.' });
      return next;
    });
  }
  function togglePage(rows: DeviceRow[]) {
    setSelected((prev) => {
      const next = new Map(prev);
      if (rows.every((r) => next.has(r.id))) rows.forEach((r) => next.delete(r.id));
      else for (const r of rows) { if (next.size >= BULK_MAX) break; next.set(r.id, r.name); }
      return next;
    });
  }
  function bulkDone(r: BulkResponse) {
    setBulkResult(r);
    qc.invalidateQueries({ queryKey: ['device-list'] });
    if (r.action.startsWith('group.')) qc.invalidateQueries({ queryKey: ['device-groups'] });
  }

  async function exportCsv() {
    setExporting(true);
    try {
      const { blob, filename, rows } = await deviceListApi.exportCsv(params);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
      toast({ title: `Exported ${rows} device${rows === 1 ? '' : 's'}`, description: 'The export is recorded in the audit log.' });
    } catch (e) {
      toast({ title: 'Export refused', description: await refusalMessage(e, 'The export failed.'), variant: 'destructive' });
    } finally {
      setExporting(false);
    }
  }

  async function connect(r: DeviceRow) {
    try {
      // Same flow as the device page: POST :id/connect decides and records
      // the session (and asks for a step-up when the launch carries the
      // password), then the Connect script does the rest.
      const res = await endpointsApi.connect(r.id);
      const info = res.data?.data as { rustdeskId?: string; sessionId?: string | null } | undefined;
      if (!info?.rustdeskId) {
        toast({ title: 'Device not ready', description: 'This device has not finished enrollment.', variant: 'destructive' });
        return;
      }
      const url = endpointsApi.connectScriptUrl(r.id);
      window.location.href = info.sessionId ? `${url}?session=${encodeURIComponent(info.sessionId)}` : url;
    } catch (e) {
      const res = (e as { response?: { status?: number; data?: { code?: string } } })?.response;
      toast({
        title: res?.status === 403 ? 'Connection refused' : 'Error',
        description: res?.data?.code === 'TEMPORARY_GRANT_REQUIRED'
          ? `${apiMessage(e, 'Interactive control needs a temporary grant.')} Request one from the device page.`
          : apiMessage(e, 'Failed to start connection'),
        variant: 'destructive',
      });
    }
  }

  async function saveRuleGroup() {
    const name = ruleName.trim().slice(0, 60);
    const { rule } = ruleFromFilters(filters);
    if (!name || !Object.keys(rule).length) return;
    try {
      const g = await deviceGroupsApi.create({ name, kind: 'rule', rule, ...(targetBusinessId ? { businessId: targetBusinessId } : {}) });
      qc.invalidateQueries({ queryKey: ['device-groups'] });
      qc.invalidateQueries({ queryKey: ['device-list'] });
      toast({ title: 'Rule group created', description: 'It holds whichever devices match the rule each time it is read; nothing is copied.' });
      setRuleOpen(false); setRuleName('');
      setFilters({ ...EMPTY_FILTERS, ...(filters.businessId ? { businessId: filters.businessId } : {}), groupId: g.id });
      setSearchInput(''); setPage(1);
    } catch (e) {
      toast({ title: 'Rule group not created', description: await refusalMessage(e, 'The group could not be created.'), variant: 'destructive' });
    }
  }
  const MORE_KEYS = ['platform', 'windowsRole', 'deviceClass', 'os', 'tag', 'patches', 'rustdeskMin', 'rustdeskMax', 'notSeenDays', 'seenWithinDays', 'warranty', 'inventory', 'exclusion', 'osSupport'] as const;
  const builtin = matchBuiltin(filters);
  const builtins = BUILTIN_VIEWS.filter((v) => !v.needsAlerts || alertsVisible);
  const viewLabel = activeView ? activeView.name : builtin ? builtin.label : 'Views';
  const moreActive = MORE_KEYS.filter((k) => !!filters[k]).length;
  // 0.279 (§286): the inventory stale threshold in force, as the server sent it.
  const staleDays = data?.thresholds.inventoryStaleMs ? Math.round(data.thresholds.inventoryStaleMs / 86_400_000) : null;
  const siteName = (id: string) => data?.facets.sites.find((x) => x.id === id)?.name;

  const sites = (data?.facets.sites ?? []).filter((s) => !filters.businessId || s.businessId === filters.businessId);
  const businesses = data?.facets.businesses ?? [];
  // Groups to filter on: those with devices this viewer can see, plus any the viewer manages (an empty group can still be picked).
  const groupOptions: [string, string][] = (() => {
    const m = new Map<string, string>();
    const label = (name: string, kind: string | undefined, n: number | string) => `${name}${kind === 'rule' ? ' · rule' : ''} (${n})`;
    for (const g of data?.facets.groups ?? []) if (!filters.businessId || g.businessId === filters.businessId) m.set(g.id, label(g.name, g.kind, g.count));
    for (const g of groups) if (!m.has(g.id) && g.may.manage && g.members !== null) m.set(g.id, label(g.name, g.kind, 0));
    if (filters.groupId && !m.has(filters.groupId)) m.set(filters.groupId, 'Selected group');
    return [...m.entries()].sort((a, b) => a[1].localeCompare(b[1]));
  })();
  // The list filtered by a rule group: the bulk bar can act on its current members (resolved by the server).
  const ruleTarget = (() => {
    if (!filters.groupId) return undefined;
    const g = groups.find((x) => x.id === filters.groupId);
    const f = data?.facets.groups.find((x) => x.id === filters.groupId);
    if ((g?.kind ?? f?.kind) !== 'rule') return undefined;
    return { id: filters.groupId, name: g?.name ?? f?.name ?? 'Rule group', count: f ? f.count : g?.members ?? null };
  })();
  const pageRows = data?.rows ?? [];
  const pageAllSelected = pageRows.length > 0 && pageRows.every((r) => selected.has(r.id));
  const active = Object.entries(filters).filter(([k, v]) => k !== 'status' ? !!v : v !== 'current').length;
  // On the phone's Filters button: what the sheet holds (the search box stays outside it).
  const filterCount = active - (filters.search ? 1 : 0);
  const refused = (error as { response?: { status?: number } } | null)?.response?.status;
  const from = data && data.total ? (data.page - 1) * data.pageSize + 1 : 0;
  const to = data ? Math.min(data.total, data.page * data.pageSize) : 0;

  const sel = (value: string, onChange: (v: string) => void, label: string, items: [string, string][], width = 'w-[150px]') => (
    <Select value={value || ALL} onValueChange={(v) => onChange(v === ALL ? '' : v)}>
      <SelectTrigger className={cn('h-9', width, value && 'border-primary')} aria-label={label}><SelectValue placeholder={label} /></SelectTrigger>
      <SelectContent>
        <SelectItem value={ALL}>{label}: all</SelectItem>
        {items.map(([v, l]) => <SelectItem key={v} value={v}>{l}</SelectItem>)}
      </SelectContent>
    </Select>
  );

  /**
   * The filter controls (0.35): inline beside the search from `sm` up, as
   * before; below it — a 375 px phone, where they stacked many rows deep
   * above the table — behind a "Filters (n)" button, in a sheet. The same
   * controls and the same state either way: the inline copy is display:none
   * at phone width, and the sheet's content is mounted only while it is open.
   */
  const filterControls = (sheet: boolean) => {
    const w = (desktop: string) => (sheet ? 'w-full' : desktop);
    return (
      <>
        {(isPlatformAdmin || businesses.length > 1) && sel(filters.businessId, (v) => setFilter('businessId', v), 'Customer', businesses.map((b) => [b.id, `${b.name} (${b.count})`]), w('w-[180px]'))}
        {sites.length > 0 && sel(filters.siteId, (v) => setFilter('siteId', v), 'Site', sites.map((s) => [s.id, `${s.name} (${s.count})`]), w('w-[150px]'))}
        {groupOptions.length > 0 && sel(filters.groupId, (v) => setFilter('groupId', v), 'Group', groupOptions, w('w-[160px]'))}
        {sel(filters.online, (v) => setFilter('online', v as DeviceFilters['online']), 'Online', [['online', 'Online (agent checking in)'], ['silent', 'Reachable, agent silent'], ['offline', 'Offline']], w('w-[130px]'))}
        {alertsVisible && sel(filters.alerts, (v) => setFilter('alerts', v as DeviceFilters['alerts']), 'Alerts', [['any', 'Has open alerts'], ['critical', 'Has critical alerts']], w('w-[150px]'))}
        {sel(filters.agent, (v) => setFilter('agent', v as DeviceFilters['agent']), 'Agent', [['signed', 'Signed agent'], ['standard', 'Standard agent'], ['none', 'No agent report'], ['outdated', 'Agent outdated']], w('w-[150px]'))}
        <Button variant={filters.restartPending ? 'default' : 'outline'} size="sm" className="h-9" onClick={() => setFilter('restartPending', !filters.restartPending)} aria-pressed={filters.restartPending}>
          Restart pending
        </Button>
        <Button variant={moreActive ? 'default' : 'outline'} size="sm" className="h-9" onClick={() => { setMoreDraft(filters); setFiltersOpen(false); setMoreOpen(true); }}>
          More filters{moreActive ? ` (${moreActive})` : ''}
        </Button>
        {sel(filters.status === 'current' ? '' : filters.status, (v) => setFilter('status', (v || 'current') as DeviceFilters['status']), 'Archived', [['archived', 'Archived only'], ['all', 'Include archived']], w('w-[150px]'))}
        {active > 0 && (
          <Button variant="ghost" size="sm" className="h-9" onClick={() => { setFilters(EMPTY_FILTERS); setSearchInput(''); setPage(1); }}>
            <X className="h-4 w-4 mr-1" />Clear ({active})
          </Button>
        )}
      </>
    );
  };

  return (
    <div className="space-y-3">
      {/* Toolbar: search and filters on the left, view controls on the right.
          0.89 (UX P1-3): one row on a phone — search, Filters, Views and a
          menu holding density and export; inline from `sm` up, as before. */}
      <div className="flex items-center gap-2 sm:flex-wrap" data-testid="device-toolbar">
        <div className="relative min-w-0 flex-1 sm:w-72 sm:flex-none">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
          <Input placeholder="Search name, host, IP, user, customer…" className="pl-9 h-9" value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)} aria-label="Search devices" />
        </div>
        <div className="hidden sm:contents">{filterControls(false)}</div>
        <Button variant={filterCount ? 'default' : 'outline'} size="sm" className="h-9 shrink-0 px-2.5 sm:hidden" onClick={() => setFiltersOpen(true)}
          aria-haspopup="dialog" /* 0.279: no parenthesis, so the visible count stays in the accessible name (axe drops parentheticals). */
          aria-label={filterCount ? `Filters, ${filterCount} set` : 'Filters'} data-testid="filters-sheet-trigger">
          <SlidersHorizontal className="h-4 w-4" aria-hidden="true" />{filterCount ? <span className="ml-1">{filterCount}</span> : null}
        </Button>

        <div className="flex shrink-0 items-center gap-2 sm:ml-auto">
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant={activeView || builtin ? 'default' : 'outline'} size="sm" className="h-9 px-2.5 sm:px-3" title={activeView || builtin ? `View: ${viewLabel}` : 'Views'}
                aria-label={viewLabel} data-testid="views-menu">
                <Bookmark className="h-4 w-4 sm:mr-1.5" aria-hidden="true" /><span className="hidden max-w-[10rem] truncate sm:inline">{viewLabel}</span>
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="max-h-[min(70vh,var(--radix-dropdown-menu-content-available-height))] w-72 overflow-y-auto">
              <DropdownMenuLabel className="text-xs font-normal text-muted-foreground">Built in (they keep the customer filter)</DropdownMenuLabel>
              {builtins.map((v) => (
                <DropdownMenuItem key={v.id} onSelect={() => applyBuiltin(v)} data-testid={`builtin-${v.id}`} title={v.description}>
                  <Check className={cn('h-4 w-4 mr-2 shrink-0', builtin?.id === v.id ? 'opacity-100' : 'opacity-0')} aria-hidden="true" />
                  {v.id === 'favorites' && <Star className="h-3.5 w-3.5 mr-1.5 shrink-0 text-muted-foreground" aria-hidden="true" />}
                  <span className="truncate">{v.label}</span>
                </DropdownMenuItem>
              ))}
              <p className="px-2 pb-1.5 pt-0.5 text-xs text-muted-foreground" data-testid="builtin-not-offered">
                Not offered yet: {NOT_OFFERED.map((n) => `${n.label.toLowerCase()} (${n.why})`).join('; ')}.
              </p>
              <DropdownMenuSeparator />
              {viewsQ.isError && <p className="px-2 py-1.5 text-xs text-destructive">Saved views could not be loaded.</p>}
              {(['personal', 'shared'] as const).map((kind) => {
                const vs = views.filter((v) => (kind === 'shared') === v.shared);
                if (!vs.length && kind === 'shared') return null;
                return (
                  <React.Fragment key={kind}>
                    <DropdownMenuLabel className="text-xs font-normal text-muted-foreground">
                      {kind === 'personal' ? 'My views (only you see them)' : 'Shared in the customer'}
                    </DropdownMenuLabel>
                    {kind === 'personal' && !vs.length && <p className="px-2 py-1.5 text-xs text-muted-foreground">No saved views yet.</p>}
                    {vs.map((v) => (
                      <DropdownMenuItem key={v.id} onSelect={() => applyView(v)} className="justify-between gap-2">
                        <span className="truncate">{v.shared ? <Users className="inline h-3.5 w-3.5 mr-1 text-muted-foreground" aria-label="Shared" /> : null}{v.name}{isPlatformAdmin && v.business?.name ? <span className="text-muted-foreground"> · {v.business.name}</span> : null}</span>
                        {v.may.edit && (
                          <button type="button" aria-label={`Delete view ${v.name}`} className="text-muted-foreground hover:text-destructive"
                            onClick={(e) => { e.preventDefault(); e.stopPropagation(); deleteView(v); }}>
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </DropdownMenuItem>
                    ))}
                  </React.Fragment>
                );
              })}
              <DropdownMenuSeparator />
              {activeView?.may.edit && <DropdownMenuItem onSelect={() => updateView(activeView)}>Update “{activeView.name}” to this view</DropdownMenuItem>}
              <DropdownMenuItem onSelect={() => setSaveOpen(true)}>Save current view…</DropdownMenuItem>
              {legacy.length > 0 && <DropdownMenuItem onSelect={importLegacy}>Import {legacy.length} view{legacy.length === 1 ? '' : 's'} saved in this browser</DropdownMenuItem>}
              <DropdownMenuSeparator />
              <DropdownMenuItem onSelect={() => setRuleOpen(true)}>Save filters as a rule group…</DropdownMenuItem>
              <DropdownMenuItem onSelect={() => setGroupsOpen(true)}><FolderTree className="h-4 w-4 mr-2" />Device groups…</DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="outline" size="sm" className="hidden h-9 sm:inline-flex"><Columns3 className="h-4 w-4 mr-1.5" />Columns</Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-72">
              <DropdownMenuLabel className="text-xs font-normal text-muted-foreground">Remembered in this browser</DropdownMenuLabel>
              {offered.filter((c) => !c.fixed).map((c) => (
                <DropdownMenuItem key={c.id} onSelect={(e) => { e.preventDefault(); toggleColumn(c.id); }}>
                  <Check className={cn('h-4 w-4 mr-2', columns.includes(c.id) ? 'opacity-100' : 'opacity-0')} /><span className="whitespace-nowrap">{c.label}</span>{c.hideBelow && <span className="ml-auto pl-2 text-xs text-muted-foreground whitespace-nowrap">({HIDE_BELOW_PX[c.hideBelow]} px and wider)</span>}
                </DropdownMenuItem>
              ))}
              <DropdownMenuSeparator />
              <DropdownMenuItem onSelect={() => { setColumns(DEFAULT_COLUMNS); persist(DEFAULT_COLUMNS, density); }}>Reset to default</DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
          {/* 0.89 (F-21): a toggle named for what it is, its state in aria-pressed — not a label naming the current state. */}
          <Button variant={density === 'compact' ? 'default' : 'outline'} size="sm" className="hidden h-9 sm:inline-flex" onClick={() => setDens(density === 'compact' ? 'comfortable' : 'compact')}
            aria-pressed={density === 'compact'} data-testid="density-toggle" title={density === 'compact' ? 'Compact rows are on: press for comfortable rows' : 'Press for compact rows'}>
            <Rows3 className="h-4 w-4 mr-1.5" />Compact rows
          </Button>
          <Button variant="outline" size="sm" className="hidden h-9 sm:inline-flex" onClick={exportCsv} disabled={exporting || !data?.total}
            title="Download every device in the current filtered view as CSV. Recorded in the audit log.">
            {exporting ? <Loader2 className="h-4 w-4 mr-1.5 animate-spin" /> : <Download className="h-4 w-4 mr-1.5" />}Export CSV
          </Button>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="outline" size="sm" className="h-9 px-2.5 sm:hidden" aria-label="More list options" data-testid="list-more">
                <MoreHorizontal className="h-4 w-4" aria-hidden="true" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-60">
              <DropdownMenuItem onSelect={() => setDens(density === 'compact' ? 'comfortable' : 'compact')} data-testid="list-more-density">
                <Check className={cn('h-4 w-4 mr-2', density === 'compact' ? 'opacity-100' : 'opacity-0')} aria-hidden="true" />Compact rows
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={exportCsv} disabled={exporting || !data?.total} data-testid="list-more-export">
                <Download className="h-4 w-4 mr-2" aria-hidden="true" />Export CSV
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {builtin && (
        <p className="text-xs text-muted-foreground" data-testid="builtin-view">
          <span className="font-medium text-foreground">{builtin.label}.</span> {builtin.description}
          {filters.mine && !nav.ready ? ' Loading your list…' : ''}
        </p>
      )}

      {isDrill(filters.drill) && (
        <div className="flex flex-wrap items-center gap-2 rounded-md border bg-muted/40 px-3 py-2 text-sm" data-testid="drill-banner">
          <span>
            <span className="font-medium">From a report:</span> {drillText(filters.drill as Drill, filters.drillDays ? Number(filters.drillDays) : null, !!filters.drillEntry)}
            {' '}<span className="text-muted-foreground">The same rule the report counts with; other filters narrow it further.</span>
          </span>
          <Button variant="link" size="sm" className="h-auto p-0" onClick={() => { setFilters((f) => ({ ...f, drill: '', drillDays: '', drillEntry: '' })); setPage(1); }} data-testid="drill-clear">
            Show every device
          </Button>
        </div>
      )}

      {selected.size > 0 ? (
        <BulkBar selected={selected} groups={groups} isPlatformAdmin={isPlatformAdmin} canEdit={can(CAP.COMPUTERS_EDIT)} sort={sort} dir={dir}
          onClear={() => setSelected(new Map())} onDone={bulkDone} />
      ) : ruleTarget ? (
        <BulkBar selected={selected} target={ruleTarget} groups={groups} isPlatformAdmin={isPlatformAdmin} canEdit={can(CAP.COMPUTERS_EDIT)} sort={sort} dir={dir}
          onClear={() => setFilter('groupId', '')} onDone={bulkDone} />
      ) : null}

      {refused ? (
        <div className="rounded-md border border-destructive/40 bg-destructive/5 p-4 text-sm">
          {refused === 403 ? 'This view is not available to you: ' : 'The device list could not be loaded: '}
          {apiMessage(error, 'try again shortly.')}
          {active > 0 && <Button variant="link" size="sm" onClick={() => { setFilters(EMPTY_FILTERS); setSearchInput(''); setPage(1); }}>Clear filters</Button>}
        </div>
      ) : null}

      <p className="text-xs text-muted-foreground" data-testid="relay-line" data-state={relayQ.data?.relay.state ?? 'unknown'}>
        <span className="font-medium text-foreground">Relay (this server):</span>{' '}
        {relayQ.data ? `${relayQ.data.relay.label}${relayQ.data.relay.at ? ` · checked ${agoText(relayQ.data.relay.at, now)}` : ''}` : relayQ.isError ? 'Unknown: could not be read' : 'Unknown: not read yet'}
        {' '}· Each row shows the agent&apos;s check-in and RustDesk&apos;s registration separately.
      </p>

      <ScrollRegion label="Devices" className="rounded-md border bg-background overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b bg-muted/50">
              <th className={cn('w-8', pad)}>
                <input type="checkbox" className="h-4 w-4 align-middle" aria-label="Select every device on this page"
                  checked={pageAllSelected} disabled={!pageRows.length} onChange={() => togglePage(pageRows)} />
              </th>
              {shown.map((c) => (
                <th key={c.id} className={cn('text-left font-medium whitespace-nowrap', pad, c.className, c.hideBelow && HIDE_BELOW[c.hideBelow])} aria-sort={c.sort && sort === c.sort ? (dir === 'asc' ? 'ascending' : 'descending') : undefined}>
                  {c.sort ? (
                    <button type="button" className="inline-flex items-center gap-1 hover:text-foreground" onClick={() => toggleSort(c.sort!)}>
                      {c.label}
                      {sort === c.sort ? (dir === 'asc' ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />) : <ArrowUpDown className="h-3 w-3 opacity-30" />}
                    </button>
                  ) : c.label}
                </th>
              ))}
              {/* The actions column stays in view when the table scrolls sideways. */}
              <th className={cn('text-right font-medium sticky right-0 bg-muted', pad)}>
                <button type="button" className={cn('inline-flex items-center gap-1 text-xs font-normal', sort === 'online' ? 'text-foreground' : 'text-muted-foreground')}
                  onClick={() => { setSort('online'); setDir('asc'); setPage(1); }} title="Online first, then by name">
                  {isFetching ? <Loader2 className="h-3 w-3 animate-spin" /> : null}Online first
                </button>
              </th>
            </tr>
          </thead>
          <tbody className="divide-y">
            {isLoading || !ready ? (
              <tr><td colSpan={shown.length + 2} className="text-center py-8 text-muted-foreground">Loading…</td></tr>
            ) : !data?.rows.length ? (
              <tr><td colSpan={shown.length + 2} className="text-center py-8 text-muted-foreground">
                {filters.mine === 'favorite' && active === 1 ? 'No favourite devices yet. Star one from its page, or from the ⋯ menu on its row.'
                  : filters.mine === 'recent' && active === 1 ? 'No recently opened devices yet. The devices you open appear here.'
                    : active ? 'No devices match these filters.' : 'No devices yet. Enroll one to see it here.'}
              </td></tr>
            ) : data.rows.map((r) => (
              <tr key={r.id} className={cn('group hover:bg-muted/30', !r.isOnline && 'bg-muted/10', selected.has(r.id) && 'bg-primary/5')}>
                <td className={cn(pad, 'align-top w-8')}>
                  <input type="checkbox" className="h-4 w-4 mt-0.5" aria-label={`Select ${r.name}`} checked={selected.has(r.id)} onChange={() => toggleRow(r)} />
                </td>
                {shown.map((c) => <td key={c.id} className={cn(pad, 'align-top', c.className, c.hideBelow && HIDE_BELOW[c.hideBelow])}>{c.cell?.(r, ctx)}</td>)}
                <td className={cn(pad, 'align-top text-right whitespace-nowrap sticky right-0 bg-background shadow-[-8px_0_8px_-8px_rgba(0,0,0,0.15)]')}>
                  <div className="flex justify-end items-center gap-1">
                    {/* 0.256 (§258): a computer enrolled headless has no RustDesk; it says so instead of a Connect button. */}
                    {canConnect && r.remoteControl === 'none' && (
                      <span className="text-xs text-muted-foreground px-1" data-testid="row-no-remote-control">No remote control installed</span>
                    )}
                    {canConnect && r.remoteControl !== 'none' && (
                      <Button size="sm" variant={r.isOnline ? 'default' : 'outline'} className={density === 'compact' ? 'h-7' : 'h-8'}
                        disabled={!r.isOnline || r.status !== 'ACTIVE'} onClick={() => connect(r)}
                        title={r.isOnline ? 'Connect (the server checks your access first)' : 'Offline — nothing to connect to'}>
                        Connect
                      </Button>
                    )}
                    <DropdownMenu>
                      <DropdownMenuTrigger asChild>
                        <Button size="sm" variant="ghost" className={density === 'compact' ? 'h-7 w-7 p-0' : 'h-8 w-8 p-0'} aria-label={`More for ${r.name}`}>
                          <MoreHorizontal className="h-4 w-4" />
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end">
                        <DropdownMenuItem asChild><Link href={`/endpoints/${r.id}`}>Open</Link></DropdownMenuItem>
                        <DropdownMenuItem asChild><Link href={`/endpoints/${r.id}?tab=patches`}>Patches</Link></DropdownMenuItem>
                        {r.alerts && <DropdownMenuItem asChild><Link href={`/endpoints/${r.id}?tab=monitoring`}>Monitoring</Link></DropdownMenuItem>}
                        <DropdownMenuItem asChild><Link href={`/endpoints/${r.id}?tab=diagnostics`}>Test connection</Link></DropdownMenuItem>
                        {can(CAP.COMPUTERS_ADD) && r.status !== 'ARCHIVED' && (
                          <DropdownMenuItem asChild>
                            <Link href={`/endpoints/enroll?endpointId=${encodeURIComponent(r.id)}${r.business?.id ? `&businessId=${encodeURIComponent(r.business.id)}` : ''}`}>Reinstall agent (download link)</Link>
                          </DropdownMenuItem>
                        )}
                        <DropdownMenuItem disabled={!nav.ready || nav.favPending} onSelect={() => nav.toggleFavorite('device', r.id)} data-testid="row-toggle-favorite">
                          <Star className={cn('h-4 w-4 mr-2', nav.favoriteOf('device', r.id) && 'fill-status-warning-base text-status-warning')} aria-hidden="true" />
                          {nav.favoriteOf('device', r.id) ? 'Remove from favourites' : 'Add to favourites'}
                        </DropdownMenuItem>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem onSelect={() => {
                          navigator.clipboard?.writeText(r.hostname ?? r.name).then(
                            () => toast({ title: 'Copied', description: r.hostname ?? r.name }),
                            () => toast({ title: 'Could not copy', variant: 'destructive' }),
                          );
                        }}>Copy hostname</DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>

      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
        {/* Announced when a search or filter changes the count, without the
            "updated … ago" that ticks beside it (UX P1-17). */}
        <span className="sr-only" role="status" data-testid="list-count-live">
          {data ? `${data.total} device${data.total === 1 ? '' : 's'}` : ''}
        </span>
        <span>
          {data ? `${from}–${to} of ${data.total} device${data.total === 1 ? '' : 's'}` : ''}
          {data ? ` · updated ${ago(data.generatedAt, now)}` : ''}
          {data && !alertsVisible ? ' · health and alerts need the monitoring:alerts permission' : ''}
        </span>
        <div className="flex items-center gap-2">
          <Select value={String(pageSize)} onValueChange={(v) => { setPageSize(Number(v)); setPage(1); }}>
            <SelectTrigger className="h-8 w-[130px]" aria-label="Rows per page"><SelectValue /></SelectTrigger>
            <SelectContent>{PAGE_SIZES.map((n) => <SelectItem key={n} value={String(n)}>{n} per page</SelectItem>)}</SelectContent>
          </Select>
          <Button variant="outline" size="sm" className="h-8" disabled={!data || data.page <= 1} onClick={() => setPage((data?.page ?? 2) - 1)} aria-label="Previous page">
            <ChevronLeft className="h-4 w-4" />
          </Button>
          <span>Page {data?.page ?? page} of {data?.pages ?? 1}</span>
          <Button variant="outline" size="sm" className="h-8" disabled={!data || data.page >= data.pages} onClick={() => setPage((data?.page ?? 0) + 1)} aria-label="Next page">
            <ChevronRight className="h-4 w-4" />
          </Button>
        </div>
      </div>

      <Dialog open={saveOpen} onOpenChange={setSaveOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Save this view</DialogTitle>
            <DialogDescription>
              Saves the current filters, sort, columns and density under a name — never the devices themselves. Opening
              a view always shows only the devices whoever opens it can see.
            </DialogDescription>
          </DialogHeader>
          <Input autoFocus placeholder="e.g. Offline servers at HQ" value={viewName} maxLength={60}
            onChange={(e) => setViewName(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') saveView(); }} />
          <label className={cn('flex items-start gap-2 text-sm', !canShare && 'opacity-60')}>
            <input type="checkbox" className="h-4 w-4 mt-0.5" checked={shareView} disabled={!canShare} onChange={(e) => setShareView(e.target.checked)} />
            <span>
              Share with everyone in {targetBusinessName ?? 'the customer'}
              <span className="block text-xs text-muted-foreground">
                {canShare
                  ? 'They see it in their Views menu; it shows each of them only what they can already see. Sharing is recorded in the audit log.'
                  : isPlatformAdmin && !filters.businessId
                    ? 'Pick a customer filter first: a shared view belongs to one customer.'
                    : 'Sharing is for a Business Owner, a technician with computers:edit over the whole customer, or the MSP.'}
              </span>
            </span>
          </label>
          <DialogFooter>
            <Button variant="outline" onClick={() => setSaveOpen(false)}>Cancel</Button>
            <Button onClick={saveView} disabled={!viewName.trim()}>{shareView ? 'Share' : 'Save'}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Phone width only (the trigger is sm:hidden): a bottom sheet. Filters apply as they change, as inline. */}
      <Dialog open={filtersOpen} onOpenChange={setFiltersOpen}>
        <DialogContent data-testid="filters-sheet"
          className="top-auto bottom-0 left-0 max-h-[85vh] max-w-none translate-x-0 translate-y-0 overflow-y-auto rounded-t-lg p-4 data-[state=open]:slide-in-from-left-0 data-[state=open]:slide-in-from-bottom-1/2 data-[state=closed]:slide-out-to-left-0 data-[state=closed]:slide-out-to-bottom-1/2 data-[state=open]:zoom-in-100 data-[state=closed]:zoom-out-100">
          <DialogHeader className="text-left">
            <DialogTitle>Filters</DialogTitle>
            <DialogDescription>They apply as you choose them. The search box stays above the list.</DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-2">{filterControls(true)}</div>
          <DialogFooter>
            <Button className="w-full" onClick={() => setFiltersOpen(false)} data-testid="filters-sheet-done">
              {data ? `Show ${data.total} device${data.total === 1 ? '' : 's'}` : 'Done'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={moreOpen} onOpenChange={setMoreOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>More filters</DialogTitle>
            <DialogDescription>
              Narrow the list further. These are also what a rule group can be made of. A device with no reported
              RustDesk version, or one that is not plain numbers (a nightly build), never matches a version range.
            </DialogDescription>
          </DialogHeader>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-sm">
            <label className="space-y-1"><span className="text-xs text-muted-foreground">Platform</span>
              <Select value={moreDraft.platform || ALL} onValueChange={(v) => setMoreDraft((d) => ({ ...d, platform: (v === ALL ? '' : v) as DeviceFilters['platform'] }))}>
                <SelectTrigger className="h-9" aria-label="Platform"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>Any</SelectItem>
                  <SelectItem value="windows">Windows</SelectItem><SelectItem value="linux">Linux</SelectItem>
                  <SelectItem value="macos">macOS</SelectItem><SelectItem value="other">Other / unknown</SelectItem>
                </SelectContent>
              </Select>
            </label>
            <label className="space-y-1"><span className="text-xs text-muted-foreground">Windows role</span>
              <Select value={moreDraft.windowsRole || ALL} onValueChange={(v) => setMoreDraft((d) => ({ ...d, windowsRole: (v === ALL ? '' : v) as DeviceFilters['windowsRole'] }))}>
                <SelectTrigger className="h-9" aria-label="Windows role" data-testid="filter-windows-role"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>Any</SelectItem>
                  <SelectItem value="server">Server (OS name says Server)</SelectItem>
                  <SelectItem value="workstation">Workstation (Windows, not Server)</SelectItem>
                </SelectContent>
              </Select>
            </label>
            <label className="space-y-1"><span className="text-xs text-muted-foreground">Device type</span>
              <Select value={moreDraft.deviceClass || ALL} onValueChange={(v) => setMoreDraft((d) => ({ ...d, deviceClass: (v === ALL ? '' : v) as DeviceFilters['deviceClass'] }))}>
                <SelectTrigger className="h-9" aria-label="Device type" data-testid="filter-device-class"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>Any</SelectItem>
                  {Object.entries(DEVICE_CLASS_FILTER_LABEL).map(([v, l]) => <SelectItem key={v} value={v}>{l}</SelectItem>)}
                </SelectContent>
              </Select>
            </label>
            <label className="space-y-1"><span className="text-xs text-muted-foreground">Updates</span>
              <Select value={moreDraft.patches || ALL} onValueChange={(v) => setMoreDraft((d) => ({ ...d, patches: (v === ALL ? '' : v) as DeviceFilters['patches'] }))}>
                <SelectTrigger className="h-9" aria-label="Updates"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>Any</SelectItem>
                  <SelectItem value="pending">Updates pending</SelectItem><SelectItem value="current">No updates pending</SelectItem>
                  <SelectItem value="stale">Scan is stale</SelectItem><SelectItem value="unknown">Never scanned</SelectItem>
                  <SelectItem value="critical">Security or critical updates pending (signed agent scan)</SelectItem>
                </SelectContent>
              </Select>
            </label>
            <label className="space-y-1"><span className="text-xs text-muted-foreground">Warranty</span>
              <Select value={moreDraft.warranty || ALL} onValueChange={(v) => setMoreDraft((d) => ({ ...d, warranty: (v === ALL ? '' : v) as DeviceFilters['warranty'] }))}>
                <SelectTrigger className="h-9" aria-label="Warranty" data-testid="filter-warranty"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>Any</SelectItem>
                  <SelectItem value="expired">Expired</SelectItem><SelectItem value="d30">Ends within 30 days</SelectItem>
                  <SelectItem value="d60">Ends within 60 days</SelectItem><SelectItem value="d90">Ends within 90 days</SelectItem>
                  <SelectItem value="active">Still running</SelectItem><SelectItem value="unknown">No date stored</SelectItem>
                </SelectContent>
              </Select>
            </label>
            {/* 0.326 (§352): Windows support, decided by the server from the end-of-servicing table. */}
            <label className="space-y-1"><span className="text-xs text-muted-foreground">Windows support</span>
              <Select value={moreDraft.osSupport || ALL} onValueChange={(v) => setMoreDraft((d) => ({ ...d, osSupport: (v === ALL ? '' : v) as DeviceFilters['osSupport'] }))}>
                <SelectTrigger className="h-9" aria-label="Windows support" data-testid="filter-os-support"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>Any</SelectItem>
                  <SelectItem value="ended">Out of support (no security updates)</SelectItem>
                  <SelectItem value="ending">Support ends within 90 days</SelectItem>
                </SelectContent>
              </Select>
            </label>
            {/* 0.279 (§286): the inventory state (derived by the server) and the billing exclusion. */}
            <label className="space-y-1"><span className="text-xs text-muted-foreground">Inventory state</span>
              <Select value={moreDraft.inventory || ALL} onValueChange={(v) => setMoreDraft((d) => ({ ...d, inventory: (v === ALL ? '' : v) as DeviceFilters['inventory'] }))}>
                <SelectTrigger className="h-9" aria-label="Inventory state" data-testid="filter-inventory"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>Any</SelectItem>
                  {INVENTORY_STATES.map((x) => <SelectItem key={x} value={x}>{INVENTORY_STATE_LABEL[x]}{x === 'stale' && staleDays ? ` (no report for ${staleDays}+ days)` : x === 'retired' ? ' (archived)' : ''}</SelectItem>)}
                </SelectContent>
              </Select>
            </label>
            <label className="space-y-1"><span className="text-xs text-muted-foreground">Billing exclusion</span>
              <Select value={moreDraft.exclusion || ALL} onValueChange={(v) => setMoreDraft((d) => ({ ...d, exclusion: (v === ALL ? '' : v) as DeviceFilters['exclusion'] }))}>
                <SelectTrigger className="h-9" aria-label="Billing exclusion" data-testid="filter-exclusion"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>Any</SelectItem>
                  <SelectItem value="any">Excluded (any reason)</SelectItem>
                  {BILLING_EXCLUSIONS.map((x) => <SelectItem key={x} value={x}>{BILLING_EXCLUSION_LABEL[x]}</SelectItem>)}
                </SelectContent>
              </Select>
            </label>
            <label className="space-y-1"><span className="text-xs text-muted-foreground">OS name contains</span>
              <Input className="h-9" maxLength={60} placeholder="e.g. Server 2022" value={moreDraft.os} onChange={(e) => setMoreDraft((d) => ({ ...d, os: e.target.value }))} />
            </label>
            <label className="space-y-1"><span className="text-xs text-muted-foreground">Tag (exact)</span>
              <Input className="h-9" maxLength={64} placeholder="e.g. kiosk" value={moreDraft.tag} onChange={(e) => setMoreDraft((d) => ({ ...d, tag: e.target.value }))} />
            </label>
            <label className="space-y-1"><span className="text-xs text-muted-foreground">RustDesk version from</span>
              <Input className="h-9" maxLength={30} placeholder="e.g. 1.3" inputMode="decimal" value={moreDraft.rustdeskMin} onChange={(e) => setMoreDraft((d) => ({ ...d, rustdeskMin: e.target.value }))} />
            </label>
            <label className="space-y-1"><span className="text-xs text-muted-foreground">RustDesk version up to</span>
              <Input className="h-9" maxLength={30} placeholder="e.g. 1.4.1" inputMode="decimal" value={moreDraft.rustdeskMax} onChange={(e) => setMoreDraft((d) => ({ ...d, rustdeskMax: e.target.value }))} />
            </label>
            <label className="space-y-1"><span className="text-xs text-muted-foreground">Not seen for at least (days)</span>
              <Input className="h-9" type="number" min={1} max={3650} value={moreDraft.notSeenDays} onChange={(e) => setMoreDraft((d) => ({ ...d, notSeenDays: e.target.value }))} />
            </label>
            <label className="space-y-1"><span className="text-xs text-muted-foreground">Seen within (days)</span>
              <Input className="h-9" type="number" min={1} max={3650} value={moreDraft.seenWithinDays} onChange={(e) => setMoreDraft((d) => ({ ...d, seenWithinDays: e.target.value }))} />
            </label>
          </div>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setMoreDraft((d) => ({ ...d, ...Object.fromEntries(MORE_KEYS.map((k) => [k, ''])) }))}>Clear these</Button>
            <Button onClick={() => {
              // 0.279: retired devices are archived ones, so Retired looks in the archive.
              setFilters((f) => ({ ...f, ...Object.fromEntries(MORE_KEYS.map((k) => [k, moreDraft[k]])), ...(moreDraft.inventory === 'retired' && f.status === 'current' ? { status: 'archived' as const } : {}) }));
              setPage(1); setMoreOpen(false);
            }}>Apply</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={ruleOpen} onOpenChange={setRuleOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Save filters as a rule group</DialogTitle>
            <DialogDescription>
              A rule group holds whichever of {targetBusinessName ?? 'the customer'}’s devices match these filters each time it is
              read — a device that goes offline leaves an “online” group at once. Nothing is copied, and nobody adds to it by hand.
              Everyone sees only the members they can already see.
            </DialogDescription>
          </DialogHeader>
          {(() => {
            const { rule, left } = ruleFromFilters(filters);
            const has = Object.keys(rule).length > 0;
            return (
              <>
                <FormTemplatePicker id="rule-group" label="Rule group template" templates={GROUP_TEMPLATES} preview={groupPreview}
                  onApply={(t) => {
                    setFilters((f) => ({ ...f, ...Object.fromEntries(RULE_KEYS.filter((k) => k !== 'siteId').map((k) => [k, EMPTY_FILTERS[k]])), ...(t.rule as Partial<DeviceFilters>) }));
                    setRuleName(t.name); setPage(1);
                  }}
                  after="The list behind this dialog now shows who it would hold today." />
                <p className="text-sm"><span className="text-muted-foreground">Rule: </span>{has ? describeRule(rule, siteName) : 'set at least one filter first (online, platform, site, updates…)'}</p>
                {left.length > 0 && (
                  <p className="text-xs text-muted-foreground">
                    Not part of the rule: {left.join(', ')} — search, customer, group and the archived filter are never stored in a rule.
                  </p>
                )}
                {isPlatformAdmin && !filters.businessId && <p className="text-xs text-muted-foreground">Pick a customer filter first: a group belongs to one customer.</p>}
                <Input autoFocus placeholder="e.g. Offline for a week" value={ruleName} maxLength={60}
                  onChange={(e) => setRuleName(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') saveRuleGroup(); }} />
                <DialogFooter>
                  <Button variant="outline" onClick={() => setRuleOpen(false)}>Cancel</Button>
                  <Button onClick={saveRuleGroup} disabled={!ruleName.trim() || !has || (isPlatformAdmin && !filters.businessId)}>Create rule group</Button>
                </DialogFooter>
              </>
            );
          })()}
        </DialogContent>
      </Dialog>

      <Dialog open={!!deleting} onOpenChange={(o) => { if (!o) setDeleting(null); }}>
        <DialogContent data-testid="delete-view-dialog">
          <DialogHeader>
            <DialogTitle>Delete the shared view “{deleting?.name}”?</DialogTitle>
            <DialogDescription>
              It goes from the Views menu of everyone in {deleting?.business?.name ?? 'this customer'}. No device is changed. The deletion is recorded in the audit log.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeleting(null)}>Cancel</Button>
            <Button variant="destructive" onClick={() => deleting && removeView(deleting)}>Delete for everyone</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <BulkResultDialog result={bulkResult} onClose={() => setBulkResult(null)} />
      <GroupsDialog open={groupsOpen} onOpenChange={setGroupsOpen}
        groups={groups.filter((g) => !filters.businessId || g.business?.id === filters.businessId)}
        businessId={targetBusinessId} businessLabel={targetBusinessName}
        canCreate={!!groupsQ.data?.may.manage && (!isPlatformAdmin || !!filters.businessId)}
        onChanged={() => { qc.invalidateQueries({ queryKey: ['device-groups'] }); qc.invalidateQueries({ queryKey: ['device-list'] }); }}
        currentRule={ruleFromFilters(filters).rule} siteName={siteName} onShow={(id) => setFilter('groupId', id)} />
    </div>
  );
}
