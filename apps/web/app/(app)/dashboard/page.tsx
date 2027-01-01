'use client';

import { Suspense, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { CONNECTIVITY_DOT, CONNECTIVITY_TEXT, connectivityFrom, connectivityHint, connectivityLabel } from '@/lib/connectivity';
import Link from 'next/link';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import {
  AlertOctagon, AlertTriangle, ArrowRight, BadgeCheck, CheckCircle2, ChevronRight, Hourglass, LayoutGrid, MapPin, Monitor, PlayCircle,
  RotateCcw, ShieldCheck, Siren, Wrench, X, XCircle,
} from 'lucide-react';
import { api, businessesApi } from '@/lib/api-client';
import { usePermissions } from '@/lib/auth';
import { Card } from '@/components/ui/card';
import { ClientMap } from '@/components/dashboard/client-map';
import { stageOf } from '@/lib/remote-states';
import { Definition } from '@/components/dashboard/definition';
import { PagedList } from '@/components/dashboard/paged-list';
import { BottomTabs, type TabSpec } from '@/components/dashboard/bottom-tabs';
import { StatusBadge, TONE_FILL, TONE_TEXT } from '@/components/common/status-badge';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { DropdownMenu, DropdownMenuCheckboxItem, DropdownMenuContent, DropdownMenuLabel, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu';
import { useNavigation } from '@/lib/navigation';
import {
  PANEL_DEFINITIONS, PICKER_ENTRIES, TILE_DEFINITIONS, alertsFigure, panelsFor, queueEmptyText,
  restartLine, roleLayout, togglePicker, workQueueShown, workQueueTitle, type DashboardLayout, type DefinitionEntry, type PanelId, type TileId,
} from '@/lib/dashboard-panels';
import {
  QUEUE_ROW, QUEUE_ROW_MOBILE, customersIn, fitQueue, groupWork, keepSelection, planLayout, previewOf,
  type AttentionInput, type Issue, type Preview, type RowFacts, type WorkRow,
} from '@/lib/dashboard-layout';
import { ScrollRegion } from '@/components/common/scroll-region';
import { StandardAgentNotice } from '@/components/endpoints/standard-agent-notice';

/**
 * The technician dashboard (0.31; redesigned in 0.129, *Lookout*).
 *
 * Open it and see, in this order: what needs attention (one summary strip),
 * which devices are affected and what to do next (Work on next, the largest
 * panel), and what is already underway (Being worked on, beside Patch
 * status). Activity, alerts, recent devices and locations share one tabbed
 * panel along the bottom.
 *
 * Everything comes from GET /dashboard/overview (and the map from
 * GET /dashboard/map), which scope every section server side; a section the
 * person has no permission for arrives as null and is not drawn — never as a
 * zero. Which panels show is the person's stored preference (0.101); it
 * grants nothing.
 *
 * Fit (0.129). On a desktop window the page measures the space the shell
 * leaves it (the window less the top bar, any containment banner and the
 * section tabs, observed, not assumed) and takes exactly that height. Each
 * list shows only the whole rows that fit, with "Showing 1–5 of 18", paging
 * and "View all". When it is short, padding tightens first, then the bottom
 * panel turns into buttons; the queue stays. On a phone, at high zoom or in
 * a window too small to fit, the page flows and scrolls as any other page.
 * Nothing is scaled, transformed or hidden with overflow on the document.
 *
 * The page polls every 30 s and says how old its data is; a refresh keeps
 * the tab, each list's page and the keyboard focus, because nothing is
 * remounted for new data.
 *
 * 0.167 (§158, ux.home-*): the technician home. A view (All permitted
 * customers, or My devices: the person's favourite devices) and a site filter
 * sit beside the customer scope, kept in the URL (?view=mine&site=…), and the
 * server narrows every figure, list and link with them; live sessions and
 * activity stay the customer's. Work on next comes before the tabs and the
 * map: with what sits above the grid measured, the bottom tabs give up height
 * until the queue shows five whole rows (planLayout). Each row says where,
 * how many, how urgent, why, whose, how old, how current and the next step;
 * selecting one (or hovering, or focusing its preview button) shows a compact
 * preview built from what the overview already sent. Selection, like focus,
 * survives a refresh. On a phone every row stacks its facts in four lines.
 */

type Biz = { id: string; name: string } | null;
type Dev = { id: string; name: string } | null;
interface QueueItem extends RowFacts { key: string; kind: string; severity: 'critical' | 'warning' | 'info'; title: string; reason: string; business: Biz; device: Dev; since: string; href: string; rank: number }
/** 0.165 (ux.queue-links): every KPI and "View all" target, keeping the dashboard's scope; null when the section is not this person's. */
type Links = Partial<Record<'devices' | 'criticalAlerts' | 'alerts' | 'restartPending' | 'patchCompliance' | 'warranty' | 'osSupport' | 'failedActions' | 'approvals' | 'inProgress' | 'sessions' | 'activity' | 'queueAll', string | null>>;
interface Overview {
  generatedAt: string;
  scope: 'business' | 'platform';
  businessId?: string | null;
  devices: null | { total: number; online: number; offline: number; agentSilent: number; reachable?: number; agentSilentAfterMinutes: number; offlineList: { id: string; name: string; business: Biz; lastSeenAt: string | null }[] };
  alerts: null | { open: number; acknowledged: number; critical: number; warning: number; info: number; criticalOpen: number; suppressed: number; outages: { id: string; title: string; state: string; suppressed: boolean; site: { id: string; name: string } | null; business: Biz; devices: number; since: string }[] };
  /** 0.56: hardware warranty, from the stored end dates. */
  warranty?: null | { expired: number; within30: number; within90: number; unknown: number; total: number; /** 0.61: unknown, but a lookup not switched on (or refused its credential) could answer. */ unknownFixable?: number };
  /** 0.326 (§352): visible Windows devices whose support has ended or ends within 90 days (the server's osSupport()); null without devices. */
  osSupport?: null | { ended: number; ending: number };
  restart: null | { devices: number; list: { device: { id: string; name: string }; business: Biz; source: 'scan' | 'alert'; evidenceAt: string | null; stale: boolean }[] };
  patch: null | { definition: string; staleAfterHours: number; total: number; fresh: number; upToDate: number; needsUpdates: number; stale: number; noScan: number; newestScanAt: string | null; oldestFreshScanAt: string | null; compliancePercent: number | null; coveragePercent: number | null };
  actions: null | { awaitingApproval: number; failed: number; uncertain: number; inFlight: { id: string; title: string; status: string; targets: number; createdAt: string; dispatchedAt: string | null; business: Biz; device: Dev; href: string }[] };
  patchDeployments: null | { id: string; name: string; status: string; pausedReason: string | null; business: Biz; createdAt: string }[];
  sessions: null | { liveAfterHours: number; live: { id: string; status: string; connected: boolean; isAdHoc: boolean; startedAt: string; lastSignalAt: string | null; statusSource?: string | null; technician: string | null; device: Dev; business: Biz }[] };
  acknowledged: null | { id: string; title: string; severity: string; business: Biz; device: Dev; acknowledgedAt: string | null; by: string | null; href: string }[];
  /** 0.55: null without monitoring:alerts. */
  recentAlerts?: null | {
    monitorsConfigured: number;
    list: { id: string; title: string; severity: string; state: string; kind: string; suppressed: boolean; since: string; business: Biz; device: Dev; ticket: { ref: string | null; url: string | null } | null; href: string }[];
  };
  customers: { business: { id: string; name: string }; critical: number; warning: number; outages: number; offline: number; failedActions: number }[];
  attention: { device: { id: string; name: string }; business: Biz; score: number; reasons: string[]; isOnline: boolean; connectivity?: string; lastSeenAt: string | null }[];
  recentDevices: null | { id: string; name: string; business: Biz; isOnline: boolean; lastSeenAt: string | null; lastSessionAt: string }[];
  activity: null | { id: string; action: string; label: string; at: string; actor: string | null; business: Biz; href: string | null }[];
  queue: { items: QueueItem[]; total: number };
  links?: Links;
  /** 0.167 (§158): the view and site the server narrowed with, and the sites this person may filter by (null without devices). */
  filters?: { view: 'all' | 'mine'; siteId: string | null; sites: { id: string; name: string; business: Biz }[] | null };
}

function ago(iso: string | null | undefined, now: number): string {
  if (!iso) return 'never';
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return 'unknown';
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h} h ago`;
  return `${Math.floor(h / 24)} d ago`;
}

/** Re-render on a timer so every "x ago" keeps telling the truth between polls. */
function useNow(everyMs = 15_000) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), everyMs); return () => clearInterval(t); }, [everyMs]);
  return now;
}

/**
 * The space the shell leaves the dashboard: the viewport's width, and the
 * height of <main> (the shell's scroller) below the dashboard's own top —
 * so the top bar, a containment banner and the section tabs are measured as
 * they are drawn. Re-read when any of them, or the window, changes size.
 */
function useShellSpace(ref: React.RefObject<HTMLDivElement | null>, ready: boolean) {
  const [space, setSpace] = useState<{ w: number; h: number } | null>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    const main = el?.closest('main') as HTMLElement | null;
    if (!el || !main) return;
    const read = () => {
      const top = el.getBoundingClientRect().top - main.getBoundingClientRect().top + main.scrollTop;
      setSpace((cur) => {
        const next = { w: window.innerWidth, h: Math.floor(main.clientHeight - top) };
        return cur && cur.w === next.w && cur.h === next.h ? cur : next;
      });
    };
    const ro = new ResizeObserver(read);
    const watch = () => {
      ro.disconnect();
      ro.observe(main);
      for (const c of Array.from(main.children)) if (c !== el && !c.contains(el)) ro.observe(c);
    };
    watch();
    read();
    const mo = new MutationObserver(() => { watch(); read(); });
    mo.observe(main, { childList: true });
    window.addEventListener('resize', read);
    return () => { ro.disconnect(); mo.disconnect(); window.removeEventListener('resize', read); };
  }, [ref, ready]);
  return space;
}

const SEV_TONE = { critical: 'critical', warning: 'warning', info: 'info' } as const;
const SEV_WORD = { critical: 'Critical', warning: 'Warning', info: 'Info' } as const;
const where = (b: Biz, d: Dev) => [b?.name, d?.name].filter(Boolean).join(' · ');
const withBiz = (href: string, scope: string | null) => (scope ? `${href}${href.includes('?') ? '&' : '?'}businessId=${encodeURIComponent(scope)}` : href);

/** Row heights, in pixels: every row of a list is exactly this tall, so whole rows can be counted. */
const ROW = { queue: QUEUE_ROW, compact: 32 } as const;

/** 0.167: a phone-width window (Tailwind's sm breakpoint), where a queue row stacks its facts. */
function useNarrow() {
  const [narrow, setNarrow] = useState(false);
  useEffect(() => {
    const mq = window.matchMedia('(max-width: 639px)');
    const read = () => setNarrow(mq.matches);
    read();
    mq.addEventListener('change', read);
    return () => mq.removeEventListener('change', read);
  }, []);
  return narrow;
}

/**
 * 0.167: the queue card's height plus the bottom panel's, and the card's own
 * chrome (its height less its list's), as drawn. Both stay put when the
 * bottom is resized, so fitQueue's correction settles in one step.
 */
function useQueueRoom(root: React.RefObject<HTMLDivElement | null>, ready: boolean, fitted: boolean) {
  const [m, setM] = useState<{ extra: number; chrome: number } | null>(null);
  useLayoutEffect(() => {
    const r = root.current;
    if (!r || !fitted) return;
    const read = () => {
      const panel = r.querySelector('[data-testid="dashboard-queue"]');
      const list = panel?.querySelector('[data-list="queue"]');
      const bottom = r.querySelector('[data-testid="dashboard-bottom"]');
      if (!panel || !list) { setM((cur) => (cur === null ? cur : null)); return; }
      const ph = panel.getBoundingClientRect().height, lh = list.getBoundingClientRect().height, bh = bottom ? bottom.getBoundingClientRect().height : 0;
      const v = { extra: Math.round(ph + bh), chrome: Math.ceil(ph - lh) };
      setM((cur) => (cur && cur.extra === v.extra && cur.chrome === v.chrome ? cur : v));
    };
    read();
    const ro = new ResizeObserver(read);
    ro.observe(r);
    const mo = new MutationObserver(() => { ro.disconnect(); ro.observe(r); for (const el of r.querySelectorAll('[data-testid="dashboard-queue"], [data-testid="dashboard-bottom"]')) ro.observe(el); read(); });
    mo.observe(r, { childList: true, subtree: false });
    for (const el of r.querySelectorAll('[data-testid="dashboard-queue"], [data-testid="dashboard-bottom"]')) ro.observe(el);
    return () => { ro.disconnect(); mo.disconnect(); };
  }, [root, ready, fitted]);
  // Not fitted, nothing to measure: null, derived rather than set in the effect (0.198.2).
  return fitted ? m : null;
}

/**
 * 0.167: how far below the dashboard's top the grid starts (the header, any
 * outage line and the figures, as drawn), so the plan can give Work on next
 * its five rows before the bottom tabs take any height.
 */
function useAbove(root: React.RefObject<HTMLDivElement | null>, grid: React.RefObject<HTMLDivElement | null>, ready: boolean) {
  const [above, setAbove] = useState(0);
  useLayoutEffect(() => {
    const r = root.current, g = grid.current;
    if (!r || !g) return;
    const read = () => { const v = Math.ceil(g.getBoundingClientRect().top - r.getBoundingClientRect().top); setAbove((cur) => (cur === v ? cur : v)); };
    read();
    const ro = new ResizeObserver(read);
    for (const c of Array.from(r.children)) if (c !== g && !c.contains(g) && c.compareDocumentPosition(g) & Node.DOCUMENT_POSITION_FOLLOWING) ro.observe(c);
    ro.observe(r);
    return () => ro.disconnect();
  }, [root, grid, ready]);
  return above;
}

export default function DashboardPage() {
  // useSearchParams needs a Suspense boundary under the App Router.
  return (
    <Suspense fallback={<div className="p-4 md:p-6 text-sm text-muted-foreground">Loading…</div>}>
      <Dashboard />
    </Suspense>
  );
}

function Dashboard() {
  const { user, isPlatformAdmin, isBusinessOwner, technician, businessName } = usePermissions();
  const now = useNow();
  const router = useRouter();
  const pathname = usePathname();
  const params = useSearchParams();
  // The customer scope: a Platform Admin may narrow the whole page to one
  // customer (?customer=<id>, so a reload keeps it); everyone else is in
  // their own (or, for a technician, the one chosen in the sidebar), which
  // the server decides.
  const scope = isPlatformAdmin ? (params.get('customer') || null) : null;
  // 0.167 (§158): the view and the site filter, kept in the URL with the scope so a reload and a shared link keep them.
  const site = params.get('site') || null;
  const view: 'all' | 'mine' = params.get('view') === 'mine' ? 'mine' : 'all';
  const setFilters = (next: { customer?: string | null; site?: string | null; view?: 'all' | 'mine' }) => {
    const q = new URLSearchParams(params.toString());
    const put = (k: string, v: string | null | undefined) => { if (v === undefined) return; if (v) q.set(k, v); else q.delete(k); };
    put('customer', next.customer);
    // A different customer's sites are not this one's: changing the customer clears the site.
    if (next.customer !== undefined) q.delete('site');
    put('site', next.site);
    if (next.view !== undefined) { if (next.view === 'mine') q.set('view', 'mine'); else q.delete('view'); }
    const qs = q.toString();
    router.replace(qs ? `${pathname}?${qs}` : pathname, { scroll: false });
  };
  const setScope = (id: string | null) => setFilters({ customer: id });

  // 0.101: which panels show is the person's own stored preference.
  const { prefs, setPrefs } = useNavigation();
  const role = roleLayout({ isPlatformAdmin, isBusinessOwner, technician: !!technician });
  const shown = panelsFor(prefs.dashboardLayout, prefs.dashboardPanels, role);
  const on = (p: PanelId) => shown.includes(p);
  const setPicker = (p: PanelId, v: boolean) => setPrefs({ dashboardLayout: 'custom', dashboardPanels: togglePicker(shown, p, v) });
  const showMap = on('map');

  const { data, isLoading, error, dataUpdatedAt } = useQuery<Overview>({
    queryKey: ['dashboard-overview', scope ?? 'all', site ?? '', view],
    queryFn: () => api.get('/dashboard/overview', { params: { ...(scope ? { businessId: scope } : {}), ...(site ? { siteId: site } : {}), ...(view === 'mine' ? { view } : {}) } })
      .then((r) => r.data?.data as Overview),
    refetchInterval: 30_000,
    placeholderData: (prev) => prev,
  });
  const { data: customers } = useQuery({
    // The header's customer menu reads the same list under this key: one request.
    queryKey: ['businesses', 'context-list'],
    queryFn: () => businessesApi.list().then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])),
    enabled: isPlatformAdmin,
    staleTime: 5 * 60_000,
  });

  const root = useRef<HTMLDivElement>(null);
  const gridRef = useRef<HTMLDivElement>(null);
  const space = useShellSpace(root, !!data);
  const above = useAbove(root, gridRef, !!data);
  const firstPlan = planLayout(space?.w ?? 0, space?.h ?? 0, above);
  const queueRoom = useQueueRoom(root, !!data, firstPlan.mode === 'fit');
  const narrow = useNarrow();

  const rows = useMemo(() => (data ? groupWork(data.queue.items, data.devices ? data.attention : []) : []), [data]);
  // 0.167: the measured queue card corrects the estimate, so Work on next keeps five whole rows (fitQueue).
  const plan = fitQueue(firstPlan, queueRoom, rows.length);
  const fit = plan.mode === 'fit';
  const affected = useMemo(() => customersIn(rows), [rows]);
  // 0.167 (ux.home-selection, ux.home-preview): the selected row (pinned preview) and the one hovered or focused (a peek).
  // Both are keys, so a refresh keeps them while the row is still in the queue (keepSelection).
  const [selectedRaw, setSelected] = useState<string | null>(null);
  const [peek, setPeek] = useState<string | null>(null);
  const selected = keepSelection(rows, selectedRaw);
  const shownKey = selected ?? keepSelection(rows, peek);
  const previewRow = shownKey ? rows.find((r) => r.key === shownKey) ?? null : null;
  const preview = previewRow && data ? previewOf(previewRow, data.devices ? (data.attention as AttentionInput[]) : []) : null;

  if (isLoading && !data) return <div className="p-4 md:p-6 text-sm text-muted-foreground">Loading…</div>;
  if (error || !data) {
    return (
      <div className="p-4 md:p-6">
        <h1 className="text-xl font-semibold">Dashboard</h1>
        <p className="mt-2 text-sm text-muted-foreground">The dashboard could not be loaded. Nothing below would be current, so nothing is shown.</p>
      </div>
    );
  }

  const d = data;
  const liveOutages = d.alerts?.outages.filter((o) => o.state === 'OPEN' && !o.suppressed) ?? [];
  const monitors = d.recentAlerts ? d.recentAlerts.monitorsConfigured : null;
  const queueOn = workQueueShown(shown);
  const patchOn = !!d.patch && on('patch');
  const workOn = on('in-progress');
  const scopeName = d.scope === 'business'
    ? (customers?.find((c) => c.id === (d.businessId ?? scope))?.name ?? technician?.businessName ?? businessName ?? 'This customer')
    : 'All permitted customers';
  // 0.167: the sites of the customer in scope (every permitted customer's, named with it, when there is no scope).
  const siteOptions = (d.filters?.sites ?? [])
    .filter((x) => !d.businessId || x.business?.id === d.businessId)
    .map((x) => ({ id: x.id, label: d.businessId || !x.business ? x.name : `${x.name} (${x.business.name})` }));
  const narrowedTo = view === 'mine' ? 'your favourite devices' : site ? 'one site' : null;

  // The bottom tabs: a tab is drawn only when the person's set includes it and the server sent its data.
  const tabs: TabSpec[] = [];
  if (d.activity && on('activity')) {
    tabs.push({ id: 'activity', title: 'Activity', def: PANEL_DEFINITIONS.activity, defId: 'definition-activity', href: d.links?.activity ?? '/audit', hrefLabel: 'Audit log', testId: 'dashboard-activity',
      body: <ActivityList d={d} now={now} fit={!!plan.bottomHeight && fit} /> });
  }
  if (d.recentAlerts && on('recent-alerts')) {
    tabs.push({ id: 'alerts', title: 'Alerts', def: PANEL_DEFINITIONS['recent-alerts'], defId: 'definition-recent-alerts', href: d.links?.alerts ?? '/alerts', hrefLabel: 'All alerts', testId: 'dashboard-recent-alerts',
      body: <AlertsList r={d.recentAlerts} now={now} fit={!!plan.bottomHeight && fit} /> });
  }
  if (d.recentDevices && on('recent-devices')) {
    tabs.push({ id: 'devices', title: 'Recent devices', def: PANEL_DEFINITIONS['recent-devices'], defId: 'definition-recent-devices', href: '/endpoints?mine=recent', hrefLabel: 'Recently opened', testId: 'dashboard-recent-devices',
      body: <RecentDevicesList d={d} now={now} fit={!!plan.bottomHeight && fit} /> });
  }
  if (showMap && d.devices) {
    tabs.push({ id: 'locations', title: 'Locations', def: PANEL_DEFINITIONS.map, defId: 'definition-map', testId: 'dashboard-map',
      body: <ClientMap bare businessId={scope ?? undefined} /> });
  }

  const pad = fit ? (plan.compact ? 'gap-2 px-4 py-2' : 'gap-3 px-6 py-4') : 'gap-3 p-4 md:p-6';

  return (
    <div ref={root} className={`flex flex-col ${pad}`} style={fit && space ? { height: space.h } : undefined}
      data-testid="dashboard" data-fitted={fit ? 'true' : 'false'} data-compact={plan.compact ? 'true' : 'false'} data-scope={scope ?? ''}>
      {/* One compact header: the page, its scope, how old the data is, and the page's own controls. */}
      <div className="flex shrink-0 flex-wrap items-center gap-x-4 gap-y-1" data-testid="dashboard-header">
        <h1 className="text-xl font-semibold">Dashboard</h1>
        {isPlatformAdmin ? (
          <Select value={scope ?? 'all'} onValueChange={(v) => setScope(v === 'all' ? null : v)}>
            <SelectTrigger className="h-8 w-52 text-sm" aria-label="Customer scope" data-testid="dashboard-scope">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All permitted customers</SelectItem>
              {scope && !customers?.some((c) => c.id === scope) && <SelectItem value={scope}>{scopeName}</SelectItem>}
              {(customers ?? []).map((c) => <SelectItem key={c.id} value={c.id}>{c.name}</SelectItem>)}
            </SelectContent>
          </Select>
        ) : (
          <span className="text-sm text-muted-foreground" data-testid="dashboard-scope-label">{scopeName}</span>
        )}
        {d.devices && (
          <Select value={view} onValueChange={(v) => setFilters({ view: v === 'mine' ? 'mine' : 'all' })}>
            <SelectTrigger className="h-8 w-48 text-sm" aria-label="View" data-testid="dashboard-view"
              title="My devices: the devices on your favourites list. Live sessions and activity are never narrowed.">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all" data-testid="dashboard-view-all">{isPlatformAdmin || !technician ? 'Every device' : 'All my assignments'}</SelectItem>
              <SelectItem value="mine" data-testid="dashboard-view-mine">My devices</SelectItem>
            </SelectContent>
          </Select>
        )}
        {d.filters?.sites && (d.filters.sites.length > 0 || site) && (
          <Select value={site ?? 'all'} onValueChange={(v) => setFilters({ site: v === 'all' ? null : v })}>
            <SelectTrigger className="h-8 w-44 text-sm" aria-label="Site" data-testid="dashboard-site">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">Every site</SelectItem>
              {site && !siteOptions.some((x) => x.id === site) && <SelectItem value={site}>Selected site</SelectItem>}
              {siteOptions.map((x) => <SelectItem key={x.id} value={x.id}>{x.label}</SelectItem>)}
            </SelectContent>
          </Select>
        )}
        <p className="text-xs text-muted-foreground" data-testid="dashboard-refreshed">
          Data from {ago(new Date(dataUpdatedAt || Date.parse(d.generatedAt)).toISOString(), now)} · refreshes every 30 s
        </p>
        <div className="ml-auto flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
          {d.devices && (
            <button type="button" onClick={() => setPicker('map', !showMap)} className="inline-flex items-center gap-1 hover:text-foreground" data-testid="dashboard-map-toggle">
              <MapPin className="h-3.5 w-3.5" aria-hidden="true" /> {showMap ? 'Hide device locations' : 'Show device locations'}
            </button>
          )}
          <PanelPicker layout={prefs.dashboardLayout} role={role} shown={shown}
            onLayout={(l) => setPrefs({ dashboardLayout: l, ...(l === 'custom' ? { dashboardPanels: shown } : {}) })} onPanel={setPicker} />
          {isPlatformAdmin && <StandardAgentNotice compact />}
          {/* 0.326 (§352): drawn only when a visible device runs Windows out of support; one line, so the fitted layout keeps its rows. */}
          {!!d.osSupport?.ended && (
            <Link href={d.links?.osSupport ?? withBiz('/endpoints?osSupport=ended', scope)} data-testid="dashboard-os-support"
              className="inline-flex items-center gap-1 text-status-critical underline"
              title={`Windows Update offers these devices no security updates. Upgrade them to a supported Windows release, or enrol them in Extended Security Updates where Microsoft offers them.${d.osSupport.ending ? ` ${d.osSupport.ending} more ${d.osSupport.ending === 1 ? 'device stops' : 'devices stop'} receiving them within 90 days.` : ''}`}>
              <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
              {d.osSupport.ended} {d.osSupport.ended === 1 ? 'device runs' : 'devices run'} Windows out of support
            </Link>
          )}
          {isPlatformAdmin && (
            <Link href="/admin/status" className="inline-flex items-center gap-1 hover:text-foreground" title="Server health (CPU, memory, disk, relay) is on System status">
              Server health <ArrowRight className="h-3 w-3" aria-hidden="true" />
            </Link>
          )}
        </div>
      </div>

      {/* What is broken at the scale of a whole site: first, and loud. At most two lines, then a count. */}
      {liveOutages.length > 0 && (
        <div className="shrink-0 rounded-lg border border-status-critical-base/40 bg-status-critical-soft px-3 py-2 text-sm" role="alert" data-testid="dashboard-outages">
          {liveOutages.slice(0, 2).map((o) => (
            <div key={o.id} className="flex flex-wrap items-center gap-x-2">
              <AlertOctagon className="h-4 w-4 text-status-critical" aria-hidden="true" />
              <span className="font-medium">Site outage: {o.site?.name ?? 'a site'}{o.business ? ` (${o.business.name})` : ''}</span>
              <span className="text-muted-foreground">{o.devices} device{o.devices === 1 ? '' : 's'} stopped reporting together, since {ago(o.since, now)}</span>
              <Link href={d.links?.alerts ?? '/alerts'} className="ml-auto text-xs underline underline-offset-2">Open alerts</Link>
            </div>
          ))}
          {liveOutages.length > 2 && <p className="text-xs">and {liveOutages.length - 2} more site outage{liveOutages.length - 2 === 1 ? '' : 's'} under Alerts.</p>}
        </div>
      )}

      <SummaryStrip d={d} monitors={monitors} scope={scope} />

      <div ref={gridRef} className={`relative grid gap-3 ${fit ? `min-h-0 flex-1 grid-rows-[minmax(0,1fr)] ${plan.compact ? 'gap-2' : ''} grid-cols-3` : 'grid-cols-1 lg:grid-cols-3'}`} data-testid="dashboard-grid"
        onKeyDown={(e) => { if (e.key === 'Escape' && selected) { setSelected(null); setPeek(null); } }}>
        {queueOn && (
          <Panel title={workQueueTitle(shown)} def={PANEL_DEFINITIONS.queue} defId="definition-queue" testId="dashboard-queue" id="work-next"
            className={`${patchOn || workOn ? 'lg:col-span-2' : 'lg:col-span-3'} ${fit ? (patchOn || workOn ? 'col-span-2' : 'col-span-3') : ''}`} fit={fit}
            aside={affected.length > 0 && (
              <span className="min-w-0 flex-1 truncate text-xs text-muted-foreground" data-testid="dashboard-customers" title={affected.map((c) => `${c.name}: ${c.rows} device${c.rows === 1 ? '' : 's'}`).join(', ')}>
                {rows.length} row{rows.length === 1 ? '' : 's'} · {affected.length} customer{affected.length === 1 ? '' : 's'}: {affected.map((c) => `${c.name} (${c.rows})`).join(', ')}
              </span>
            )}>
            <WorkQueue rows={rows} now={now} fit={fit} narrow={narrow} scope={scope} viewAllHref={d.links?.queueAll ?? null}
              selected={selected} onSelect={(k) => setSelected((cur) => (cur === k ? null : k))} onPeek={setPeek}
              empty={<Empty icon={CheckCircle2}>{narrowedTo
                ? (view === 'mine' && (d.devices?.total ?? 0) === 0 ? 'None of your favourite devices is here. Star a device on its page to add it to My devices.' : `Nothing to work on for ${narrowedTo}.`)
                : queueEmptyText({ alertsVisible: !!d.alerts, monitors, devices: d.devices?.total ?? null })}</Empty>} />
          </Panel>
        )}
        {preview && (
          <QueuePreview p={preview} pinned={!!selected} overlay={fit && !narrow} side={patchOn || workOn}
            onClose={() => { setSelected(null); setPeek(null); }} />
        )}
        {(patchOn || workOn) && (
          <div className={`flex min-w-0 flex-col gap-3 ${plan.compact ? 'gap-2' : ''} ${fit ? `min-h-0 ${queueOn ? '' : 'col-span-3'}` : ''} ${queueOn ? '' : 'lg:col-span-3'}`} data-testid="dashboard-side">
            {patchOn && d.patch && (
              <Panel title="Patch status" def={{ ...PANEL_DEFINITIONS.patch, counts: `${PANEL_DEFINITIONS.patch.counts} ${d.patch.definition} Newest scan ${ago(d.patch.newestScanAt, now)}${d.patch.oldestFreshScanAt ? `, oldest counted ${ago(d.patch.oldestFreshScanAt, now)}` : ''}.` }}
                defId="definition-patch" testId="dashboard-patch" fit={false} className="shrink-0"
                action={<Link href="/patching" className="text-xs text-muted-foreground hover:underline">Patching</Link>}>
                <PatchStatus p={d.patch} />
              </Panel>
            )}
            {workOn && (
              <Panel title="Being worked on" def={PANEL_DEFINITIONS['in-progress']} defId="definition-in-progress" testId="dashboard-in-progress"
                fit={fit && hasWork(d)} className={fit && hasWork(d) ? 'min-h-0 flex-1' : 'shrink-0'}
                action={<Link href={d.links?.inProgress ?? '/automation/tasks?state=in_flight'} className="text-xs text-muted-foreground hover:underline">Tasks</Link>}>
                <InProgress d={d} now={now} fit={fit} />
              </Panel>
            )}
          </div>
        )}
      </div>

      {tabs.length > 0 && <BottomTabs tabs={tabs} userId={user?.id} mode={fit ? plan.bottom : 'tabs'} height={fit && plan.bottom === 'tabs' ? plan.bottomHeight : null} />}
      {shown.length === 0 && (
        <p className="text-sm text-muted-foreground" data-testid="dashboard-no-panels">Every panel is hidden. Choose some under <strong>Panels</strong>, above.</p>
      )}
    </div>
  );
}

const LAYOUT_LABEL: Record<Exclude<DashboardLayout, 'role'>, string> = { technician: 'Technician', owner: 'Owner', custom: 'My choice' };

/**
 * Which panels show (0.101). A layout is the technician or owner set (or the
 * role's, the default); ticking a panel makes the choice "My choice". Stored
 * with the person's navigation preferences; it grants and removes nothing.
 * From 0.129 one entry per place on the page: Work on next stands for the
 * three stored panels it absorbed, and each bottom tab is its own entry.
 */
function PanelPicker({ layout, role, shown, onLayout, onPanel }: {
  layout: DashboardLayout; role: 'technician' | 'owner'; shown: PanelId[];
  onLayout: (l: DashboardLayout) => void; onPanel: (p: PanelId, v: boolean) => void;
}) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button type="button" className="inline-flex items-center gap-1 hover:text-foreground" data-testid="dashboard-panels-trigger">
          <LayoutGrid className="h-3.5 w-3.5" aria-hidden="true" /> Panels
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-64" data-testid="dashboard-panels-menu">
        <DropdownMenuLabel className="text-xs text-muted-foreground">Show the panels for</DropdownMenuLabel>
        <DropdownMenuRadioGroup value={layout} onValueChange={(v) => onLayout(v as DashboardLayout)}>
          <DropdownMenuRadioItem value="role" data-testid="dashboard-layout-role">Your role ({LAYOUT_LABEL[role]})</DropdownMenuRadioItem>
          <DropdownMenuRadioItem value="technician" data-testid="dashboard-layout-technician">Technician: everything</DropdownMenuRadioItem>
          <DropdownMenuRadioItem value="owner" data-testid="dashboard-layout-owner">Owner: how things stand</DropdownMenuRadioItem>
          <DropdownMenuRadioItem value="custom" data-testid="dashboard-layout-custom">My choice</DropdownMenuRadioItem>
        </DropdownMenuRadioGroup>
        <DropdownMenuSeparator />
        {PICKER_ENTRIES.map((e) => (
          <DropdownMenuCheckboxItem key={e.id} checked={e.panels.some((p) => shown.includes(p))} onCheckedChange={(v) => onPanel(e.id, v === true)}
            onSelect={(ev) => ev.preventDefault()} data-testid={`dashboard-panel-${e.id}`}>
            {e.title}
          </DropdownMenuCheckboxItem>
        ))}
        <p className="px-2 pb-1 pt-2 text-xs text-muted-foreground">Panels change what this page shows, not what you may see: a hidden panel&apos;s records are still on their own pages.</p>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

/**
 * One dashboard card: a header (title, what it counts, then anything beside
 * it and a link on the right) and a body. In the fitted layout the body is
 * the flexible box a list measures; it never scrolls.
 */
function Panel({ title, def, defId, action, aside, className, testId, id, fit, children }: {
  title: string; def: DefinitionEntry; defId: string; action?: React.ReactNode; aside?: React.ReactNode; className?: string; testId: string; id?: string; fit: boolean; children: React.ReactNode;
}) {
  return (
    <Card id={id} data-testid={testId} data-panel className={`flex min-w-0 flex-col ${className ?? ''}`}>
      <div className="flex shrink-0 items-center gap-2 px-3 py-1.5">
        <h2 className="text-sm font-semibold">{title}</h2>
        <Definition d={{ ...def, title }} testId={defId} />
        {aside ?? <span className="flex-1" />}
        {action}
      </div>
      <div className={`flex flex-col px-3 pb-2 ${fit ? 'min-h-0 flex-1' : ''}`} data-panel-body>
        {children}
      </div>
    </Card>
  );
}

/** The summary strip: four figures given the room, four smaller counters beside them. Every one links to its records. */
function SummaryStrip({ d, monitors, scope }: { d: Overview; monitors: number | null; scope: string | null }) {
  const alertsFig = d.alerts ? alertsFigure(d.alerts.criticalOpen, monitors) : null;
  const liveStages = (d.sessions?.live ?? []).map((s) => stageOf(s).stage);
  const connected = liveStages.filter((x) => x === 'active').length;
  const failedActions = d.actions ? d.actions.failed + d.actions.uncertain : 0;
  return (
    <div className="grid shrink-0 grid-cols-2 gap-2 lg:grid-cols-[repeat(4,minmax(0,1fr))_minmax(0,2.1fr)]" data-testid="dashboard-tiles">
      {d.devices && (
        <Figure id="devices" icon={Monitor} value={`${d.devices.online} / ${d.devices.total}`} label="Devices online" href={d.links?.devices ?? withBiz('/endpoints', scope)}
          // 0.35: online counts agents checking in; reachable-but-silent is said apart, never folded into it.
          sub={`${d.devices.agentSilent} agent silent · ${d.devices.offline} offline`}
          tone={d.devices.offline || d.devices.agentSilent ? 'warning' : undefined} />
      )}
      {d.alerts && alertsFig && (
        <Figure id="critical-alerts" icon={Siren} value={alertsFig.value} unknown={alertsFig.unknown} label="Critical alerts" href={d.links?.criticalAlerts ?? undefined}
          sub={alertsFig.unknown ? 'nothing can alert yet' : `${d.alerts.open} open at any severity${d.alerts.suppressed ? ` · ${d.alerts.suppressed} in maintenance` : ''}`}
          tone={!alertsFig.unknown && d.alerts.criticalOpen ? 'critical' : undefined} />
      )}
      {d.restart && (
        <Figure id="restart" icon={RotateCcw} value={d.restart.devices} label="Restart pending" href={d.links?.restartPending ?? withBiz('/endpoints?restartPending=true', scope)}
          sub={restartLine(d.restart.list.some((r) => r.stale), d.patch?.noScan ?? null)} tone={d.restart.devices ? 'warning' : undefined} />
      )}
      {d.patch && (
        <Figure id="patch-compliance" icon={ShieldCheck} label="Patch compliance" href={d.links?.patchCompliance ?? undefined}
          value={d.patch.compliancePercent === null ? 'No data' : `${d.patch.compliancePercent}%`} unknown={d.patch.compliancePercent === null}
          sub={d.patch.compliancePercent === null ? `no scan in ${d.patch.staleAfterHours} h` : `${d.patch.fresh} of ${d.patch.total} scanned`}
          tone={d.patch.compliancePercent !== null && d.patch.compliancePercent < 50 ? 'warning' : undefined} />
      )}
      <div className="col-span-2 grid grid-cols-2 gap-2 lg:col-span-1" data-testid="dashboard-counters">
        {d.actions && (
          <Counter id="failed-actions" icon={XCircle} value={failedActions} tone={failedActions ? 'critical' : undefined} href={d.links?.failedActions}
            title={d.actions.uncertain ? `${d.actions.failed} failed and ${d.actions.uncertain} with an unknown outcome in the last 7 days` : 'In the last 7 days'} />
        )}
        {d.actions && <Counter id="approval" icon={Hourglass} value={d.actions.awaitingApproval} title="Approved on the signer, never here" href={d.links?.approvals} />}
        {d.sessions && <Counter id="sessions" icon={PlayCircle} value={connected} title={`${connected} connected now, seen by the agents`} href={d.links?.sessions} />}
        {d.warranty && (
          <Counter id="warranty" icon={BadgeCheck} value={d.warranty.within30 + d.warranty.expired} href={d.links?.warranty}
            tone={d.warranty.expired ? 'critical' : d.warranty.within30 ? 'warning' : undefined}
            title={`${d.warranty.expired} expired · ${d.warranty.within30} ending in 30 days${d.warranty.unknown ? ` · ${d.warranty.unknown} with no date` : ''}`} />
        )}
      </div>
    </div>
  );
}

/**
 * One of the four main figures (0.101's tile, made smaller in 0.129): what
 * it is, the number, one line of context, a link to its records and what it
 * counts. A figure nobody could measure ("No monitors", "No data") is drawn
 * muted, never as a healthy zero (U-3).
 */
function Figure({ id, value, sub, label, icon: Icon, tone, unknown, href }: {
  id: TileId; value: number | string; sub: string; label: string; icon: React.ComponentType<{ className?: string }>;
  tone?: 'critical' | 'warning'; unknown?: boolean; href?: string;
}) {
  const def = TILE_DEFINITIONS[id];
  const border = tone === 'critical' ? 'border-l-4 border-l-status-critical-base' : tone === 'warning' ? 'border-l-4 border-l-status-warning-base' : '';
  return (
    <Card className={`relative min-w-0 transition-colors hover:bg-muted/40 ${border}`} data-testid={`tile-${id}`} data-unknown={unknown ? 'true' : undefined}>
      <Link href={href ?? def.href ?? '/dashboard'} className="block px-3 py-2 pr-8">
        <span className="flex items-center gap-1.5 text-xs leading-tight text-muted-foreground" data-summary-label>
          <Icon className="h-3.5 w-3.5 shrink-0" />
          <span className="truncate">{label}</span>
        </span>
        <span className={`block font-bold leading-tight tabular-nums ${unknown ? 'text-base text-muted-foreground' : `text-xl ${tone ? TONE_TEXT[tone] : ''}`}`} data-summary-label>{typeof value === 'number' ? value.toLocaleString() : value}</span>
        <span className="block truncate text-xs leading-snug text-muted-foreground" data-summary-label title={sub}>{sub}</span>
      </Link>
      <span className="absolute right-1 top-1"><Definition d={def} testId={`definition-${id}`} /></span>
    </Card>
  );
}

/** A smaller counter: a label, a number, a link, and what it counts. */
function Counter({ id, value, icon: Icon, tone, title, href }: {
  id: TileId; value: number; icon: React.ComponentType<{ className?: string }>; tone?: 'critical' | 'warning'; title?: string; href?: string | null;
}) {
  const def = TILE_DEFINITIONS[id];
  return (
    <Card className="relative flex min-w-0 items-center transition-colors hover:bg-muted/40" data-testid={`tile-${id}`}>
      <Link href={href ?? def.href ?? '/dashboard'} className="flex min-w-0 flex-1 items-center gap-1.5 py-1.5 pl-2 pr-1 text-xs" title={title}>
        <Icon className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
        <span className="min-w-0 flex-1 truncate text-muted-foreground" data-summary-label>{def.title}</span>
        <span className={`shrink-0 text-base font-bold tabular-nums ${tone ? TONE_TEXT[tone] : ''}`} data-summary-label>{value.toLocaleString()}</span>
      </Link>
      <span className="shrink-0 pr-0.5"><Definition d={def} testId={`definition-${id}`} /></span>
    </Card>
  );
}

/**
 * Work on next (0.129): one row per device — device, customer, its issues,
 * the worst severity and the age — most urgent first. A device with a failed
 * update and a pending restart is one row with both issues, each linking to
 * its own detail with its reason. Rows with more issues than fit name the
 * rest and link to the device.
 *
 * 0.165 (§156): the server groups a cause across devices (one site's
 * restarts are one row with a count) and sends each item's site, the devices
 * it covers, its priority in words, who is expected to act, how current its
 * evidence is and the next step this person may take. They are drawn here
 * plainly; 0.167 redoes the layout. A next step is drawn only when the
 * server sent one: nothing here decides what a person may do.
 */
function WorkQueue({ rows, now, fit, narrow, scope, empty, viewAllHref, selected, onSelect, onPeek }: {
  rows: WorkRow[]; now: number; fit: boolean; narrow: boolean; scope: string | null; empty: React.ReactNode; viewAllHref?: string | null;
  selected: string | null; onSelect: (key: string) => void; onPeek: (key: string | null) => void;
}) {
  return (
    <PagedList id="queue" label="Work on next" items={rows} rowHeight={narrow ? QUEUE_ROW_MOBILE : ROW.queue} fit={fit && !narrow} flowRows={8} rowKey={(r) => r.key}
      viewAll={{ href: viewAllHref ?? withBiz('/endpoints?sort=health&dir=desc', scope), total: rows.length }} empty={empty}
      headerHeight={narrow ? 0 : 20}
      header={narrow ? undefined : (
        <div className={`grid h-full ${QUEUE_COLS} items-end gap-2 px-1 text-xs text-muted-foreground`}>
          <span /><span>Device · where</span><span>Issue and why</span><span>Owner · evidence</span><span>Priority · age</span><span className="text-right">Next step</span>
        </div>
      )}
      renderRow={(r) => (narrow
        ? <MobileWorkRow r={r} now={now} selected={selected === r.key} onSelect={onSelect} />
        : <WorkRowView r={r} now={now} selected={selected === r.key} onSelect={onSelect} onPeek={onPeek} />)} />
  );
}

/** 0.167: the queue's six columns: the preview toggle, device, issue and reason, owner and evidence, priority and age, the next step. */
const QUEUE_COLS = 'grid-cols-[1.25rem_minmax(0,1.05fr)_minmax(0,2.1fr)_minmax(0,0.95fr)_5.5rem_minmax(0,auto)]';

const PRIORITY_TONE: Record<string, 'critical' | 'warning' | 'info' | 'neutral'> = { Urgent: 'critical', High: 'warning', Normal: 'info', Low: 'neutral' };
const EVIDENCE_WORD = { fresh: 'Current', stale: 'Stale', unknown: 'Unknown' } as const;

/** What a row says, whichever way it is drawn: the facts 0.165 sends, in words. */
function rowFacts(r: WorkRow) {
  const top = r.issues[0];
  const count = r.affected ?? (r.device ? 1 : 0);
  const name = r.device ? r.device.name : top.kind === 'site_outage' ? 'Whole site' : count > 0 ? `${count} device${count === 1 ? '' : 's'}` : 'Fleet';
  // A site outage's name is "Whole site", so its count goes here; a grouped row's name is already its count.
  const where = [r.business?.name, r.site?.name, top.kind === 'site_outage' && count > 0 ? `${count} device${count === 1 ? '' : 's'}` : null].filter(Boolean).join(' · ');
  const priority = top.priority ?? SEV_WORD[r.severity];
  const next = r.issues.find((i) => i.next)?.next ?? null;
  const more = r.issues.length - 1;
  return { top, count, name, where: where || (r.device ? '—' : 'Every customer you can see'), priority, next, more };
}

/**
 * Work on next's row (0.129; 0.167 redrawn): two lines in six columns. The
 * chevron selects the row and pins its preview; hovering or focusing it peeks.
 * Clicking anywhere on the row that is not a link selects it too. Nothing
 * here decides what a person may do: a next step is drawn only when the
 * server sent one.
 */
function WorkRowView({ r, now, selected, onSelect, onPeek }: { r: WorkRow; now: number; selected: boolean; onSelect: (key: string) => void; onPeek: (key: string | null) => void }) {
  const f = rowFacts(r);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const clear = () => { if (timer.current) clearTimeout(timer.current); timer.current = null; };
  useEffect(() => clear, []);
  return (
    <div className={`grid h-full ${QUEUE_COLS} items-center gap-2 px-1 ${selected ? 'bg-muted' : ''}`} data-work-row={r.key} data-selected={selected ? 'true' : 'false'}
      data-owner={f.top.owner?.name} data-evidence={f.top.evidence?.state} data-affected={f.count}
      onClick={(e) => { if (!(e.target as HTMLElement).closest('a,button')) onSelect(r.key); }}
      onMouseEnter={() => { clear(); timer.current = setTimeout(() => onPeek(r.key), 350); }}
      onMouseLeave={() => { clear(); onPeek(null); }}>
      <button type="button" aria-expanded={selected} aria-controls="dashboard-preview" aria-label={`Preview ${f.name}`} data-testid="queue-preview-toggle"
        onClick={() => onSelect(r.key)} onFocus={() => onPeek(r.key)} onBlur={() => onPeek(null)}
        className="inline-flex h-5 w-5 items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
        <ChevronRight className={`h-3.5 w-3.5 transition-transform ${selected ? 'rotate-90' : ''}`} aria-hidden="true" />
      </button>
      <span className="min-w-0">
        {r.device ? (
          <Link href={`/endpoints/${r.device.id}`} className="block truncate text-sm font-medium hover:underline">{r.device.name}</Link>
        ) : (
          <span className="block truncate text-sm font-medium">{f.name}</span>
        )}
        <span className="block truncate text-xs text-muted-foreground" data-customer title={f.where}>{f.where}</span>
      </span>
      <span className="min-w-0">
        <IssueLink i={f.top} more={f.more} rest={r.issues.slice(1)} />
        <span className="block truncate text-xs leading-5 text-muted-foreground" data-reason title={f.top.reason}>{f.top.reason}</span>
      </span>
      <span className="min-w-0 text-xs">
        <span className="block truncate" data-owner-text title={f.top.owner ? `Owner: ${f.top.owner.name}` : undefined}>{f.top.owner?.name ?? 'Unassigned'}</span>
        {f.top.evidence
          ? <span className={`block truncate ${f.top.evidence.state === 'fresh' ? 'text-muted-foreground' : TONE_TEXT.warning}`} data-evidence-text title={f.top.evidence.text}>{EVIDENCE_WORD[f.top.evidence.state]}</span>
          : <span className="block truncate text-muted-foreground">—</span>}
      </span>
      <span className="min-w-0 text-xs" title={`${SEV_WORD[r.severity]} severity${r.since ? `, since ${new Date(r.since).toLocaleString()}` : ''}`}>
        <StatusBadge tone={PRIORITY_TONE[f.priority] ?? SEV_TONE[r.severity]} label={f.priority} />
        <span className="block truncate tabular-nums text-muted-foreground">{r.since ? ago(r.since, now) : '—'}</span>
      </span>
      <span className="flex min-w-0 justify-end">
        {f.next
          ? <Link href={f.next.href} className="truncate rounded-sm border px-1.5 text-xs leading-6 text-foreground hover:bg-muted" data-next={f.top.kind}>{f.next.label}</Link>
          : <span className="text-xs text-muted-foreground" title="No step you may take from here; the server sent none.">—</span>}
      </span>
    </div>
  );
}

/** 0.167 (ux.home-mobile-rows): a phone's row: the same facts stacked in four lines, nothing cut to fit columns. */
function MobileWorkRow({ r, now, selected, onSelect }: { r: WorkRow; now: number; selected: boolean; onSelect: (key: string) => void }) {
  const f = rowFacts(r);
  return (
    <div className={`flex h-full min-w-0 flex-col justify-center gap-0.5 px-1 ${selected ? 'bg-muted' : ''}`} data-work-row={r.key} data-mobile-row data-selected={selected ? 'true' : 'false'}
      data-owner={f.top.owner?.name} data-evidence={f.top.evidence?.state} data-affected={f.count}>
      <span className="flex min-w-0 items-center gap-2">
        <button type="button" aria-expanded={selected} aria-controls="dashboard-preview" aria-label={`Preview ${f.name}`} data-testid="queue-preview-toggle" onClick={() => onSelect(r.key)}
          className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded text-muted-foreground hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
          <ChevronRight className={`h-3.5 w-3.5 transition-transform ${selected ? 'rotate-90' : ''}`} aria-hidden="true" />
        </button>
        {r.device
          ? <Link href={`/endpoints/${r.device.id}`} className="min-w-0 flex-1 truncate text-sm font-medium hover:underline">{r.device.name}</Link>
          : <span className="min-w-0 flex-1 truncate text-sm font-medium">{f.name}</span>}
        <StatusBadge tone={PRIORITY_TONE[f.priority] ?? SEV_TONE[r.severity]} label={f.priority} />
      </span>
      <IssueLink i={f.top} more={f.more} rest={r.issues.slice(1)} />
      <span className="block truncate text-xs text-muted-foreground" data-reason>{f.top.reason}</span>
      <span className="flex min-w-0 items-center gap-2 text-xs text-muted-foreground">
        <span className="min-w-0 flex-1 truncate" data-customer>
          {f.where} · {f.top.owner?.name ?? 'Unassigned'} · {r.since ? ago(r.since, now) : '—'}
          {f.top.evidence && <> · <span data-evidence-text title={f.top.evidence.text}>{EVIDENCE_WORD[f.top.evidence.state]}</span></>}
        </span>
        {f.next && <Link href={f.next.href} className="shrink-0 rounded-sm border px-1.5 leading-6 text-foreground hover:bg-muted" data-next={f.top.kind}>{f.next.label}</Link>}
      </span>
    </div>
  );
}

function IssueLink({ i, more = 0, rest = [] }: { i: Issue; more?: number; rest?: Issue[] }) {
  return (
    <span className="flex min-h-6 min-w-0 items-center gap-1.5 text-xs leading-6">
      <Link href={i.href} className="flex min-w-0 items-center gap-1.5 hover:underline" title={i.reason} data-issue={i.kind}>
        <span className={`h-2 w-2 shrink-0 rounded-full ${TONE_FILL[SEV_TONE[i.severity]]}`} aria-hidden="true" />
        <span className="truncate font-medium">{i.title}</span>
        <span className="sr-only">: {i.reason}{i.evidence ? ` (${i.evidence.text})` : ''}</span>
      </Link>
      {more > 0 && (
        <span className="shrink-0 text-muted-foreground" title={rest.map((x) => `${x.title}: ${x.reason}`).join('\n')}>+{more} more</span>
      )}
    </span>
  );
}

/**
 * 0.167 (ux.home-preview): the compact preview of the selected (or hovered,
 * or focused) row. Everything in it came with the overview: the row's issues
 * with their reasons, owners, evidence and next steps, and the device's
 * connectivity from "devices needing attention". It makes no request. On a
 * desktop it lies over the side column, so no queue row is covered; on a
 * phone it follows the list.
 */
function QueuePreview({ p, pinned, overlay, side, onClose }: { p: Preview; pinned: boolean; overlay: boolean; side: boolean; onClose: () => void }) {
  const place = overlay
    ? `absolute inset-y-0 right-0 z-20 ${side ? 'w-[calc((100%-1.5rem)/3)]' : 'w-80'}`
    : 'lg:col-span-3';
  return (
    <section id="dashboard-preview" aria-label={`Preview: ${p.title}`} data-testid="dashboard-preview" data-pinned={pinned ? 'true' : 'false'}
      className={`${place} flex min-h-0 flex-col rounded-lg border bg-card text-card-foreground shadow-md`}>
      <div className="flex shrink-0 items-start gap-2 border-b px-3 py-2">
        <span className="min-w-0 flex-1">
          <span className="block truncate text-sm font-semibold">{p.title}</span>
          <span className="block truncate text-xs text-muted-foreground">{p.where}{p.affected > 1 ? ` · ${p.affected} devices` : ''}</span>
          {p.connectivity && <span className="block truncate text-xs text-muted-foreground" data-preview-connectivity>{p.connectivity}</span>}
        </span>
        {pinned && (
          <button type="button" onClick={onClose} aria-label="Close the preview" data-testid="dashboard-preview-close"
            className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        )}
      </div>
      <ScrollRegion label={`Issues of ${p.title}`} className={`${overlay ? 'min-h-0 flex-1 overflow-y-auto' : ''} px-3 py-2`}>
        <ul className="space-y-2">
          {p.issues.map((i) => (
            <li key={i.key} className="space-y-0.5 text-xs" data-preview-issue>
              <span className="flex items-center gap-2">
                <Link href={i.href} className="min-w-0 flex-1 truncate text-sm font-medium hover:underline">{i.title}</Link>
                <StatusBadge tone={PRIORITY_TONE[i.priority] ?? 'neutral'} label={i.priority} />
              </span>
              <span className="block text-muted-foreground">{i.reason}</span>
              <span className="block text-muted-foreground">Owner: {i.owner}{i.evidence ? ` · ${i.evidence}` : ''}</span>
              {i.next && <Link href={i.next.href} className="inline-block rounded-sm border px-1.5 leading-6 text-foreground hover:bg-muted">{i.next.label}</Link>}
            </li>
          ))}
        </ul>
      </ScrollRegion>
      {p.device && (
        <div className="shrink-0 border-t px-3 py-1.5 text-xs">
          <Link href={`/endpoints/${p.device.id}`} className="inline-flex items-center gap-1 hover:underline">Open the device <ArrowRight className="h-3 w-3" aria-hidden="true" /></Link>
        </div>
      )}
    </section>
  );
}

function PatchStatus({ p }: { p: NonNullable<Overview['patch']> }) {
  if (p.total === 0) return <Empty icon={ShieldCheck}>No devices.</Empty>;
  const seg = [
    { n: p.upToDate, label: 'Up to date', cls: 'bg-status-success-base' },
    { n: p.needsUpdates, label: 'Updates pending', cls: 'bg-status-warning-base' },
    { n: p.stale, label: 'Scan too old', cls: 'bg-muted-foreground/40' },
    { n: p.noScan, label: 'Never scanned', cls: 'bg-status-unknown-base' },
  ];
  const reading = p.compliancePercent === null
    ? `No device has an update scan from the last ${p.staleAfterHours} hours, so compliance cannot be computed.`
    : p.needsUpdates === 0
      ? `Every recently scanned device is up to date.`
      : `${p.needsUpdates} of ${p.fresh} recently scanned device${p.fresh === 1 ? ' has' : 's have'} updates pending.`;
  return (
    <div className="space-y-1.5 text-xs" data-testid="patch-status">
      <div className="flex flex-wrap items-baseline gap-x-3">
        <span className="text-sm"><span className="text-xl font-bold tabular-nums">{p.compliancePercent === null ? 'No data' : `${p.compliancePercent}%`}</span> compliant</span>
        <span className="text-sm"><span className="font-semibold tabular-nums">{p.fresh} of {p.total}</span> scanned</span>
      </div>
      <p className="text-muted-foreground">{reading}</p>
      <div className="flex h-2 w-full overflow-hidden rounded-full bg-muted" aria-hidden="true">
        {seg.map((s) => s.n > 0 && <div key={s.label} className={s.cls} style={{ width: `${(s.n / p.total) * 100}%` }} />)}
      </div>
      <ul className="grid grid-cols-2 gap-x-3 gap-y-0.5">
        {seg.map((s) => (
          <li key={s.label} className="flex items-center gap-1.5">
            <span className={`h-2 w-2 shrink-0 rounded-full ${s.cls}`} aria-hidden="true" />
            <span className="flex-1 truncate">{s.label}</span>
            <span className="tabular-nums">{s.n}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

const hasWork = (d: Overview) => (d.sessions?.live.length ?? 0) + (d.acknowledged?.length ?? 0) + (d.actions?.inFlight.length ?? 0) + (d.patchDeployments?.length ?? 0) > 0;

/** Being worked on: one compact row per job — what, which device, and its state. */
function InProgress({ d, now, fit }: { d: Overview; now: number; fit: boolean }) {
  const rows: { key: string; icon: React.ComponentType<{ className?: string }>; what: string; device: string; status: string; href: string }[] = [];
  for (const j of d.actions?.inFlight ?? []) {
    rows.push({ key: `j:${j.id}`, icon: Wrench, what: j.title, device: j.device?.name ?? `${j.targets} devices`, status: j.status === 'DISPATCHED' ? `sent ${ago(j.dispatchedAt, now)}` : 'approved, not sent', href: j.href });
  }
  for (const p of d.patchDeployments ?? []) {
    rows.push({ key: `p:${p.id}`, icon: ShieldCheck, what: `Patch deployment: ${p.name}`, device: p.business?.name ?? '', status: p.status === 'PAUSED' ? 'paused' : 'in progress', href: `/patching/${p.id}` });
  }
  for (const s of d.sessions?.live ?? []) {
    rows.push({ key: `s:${s.id}`, icon: PlayCircle, what: `Remote session${s.technician ? `: ${s.technician}` : ''}`, device: s.device?.name ?? (s.isAdHoc ? 'Quick Connect' : 'a device'), status: stageOf(s, now).label.toLowerCase(), href: '/sessions' });
  }
  for (const a of d.acknowledged ?? []) {
    rows.push({ key: `a:${a.id}`, icon: Siren, what: a.title, device: a.device?.name ?? a.business?.name ?? '', status: `${a.by ? `${a.by} acknowledged` : 'acknowledged'} ${ago(a.acknowledgedAt, now)}`, href: a.href });
  }
  if (rows.length === 0) {
    return <p className="flex items-center gap-2 text-xs text-muted-foreground" data-testid="in-progress-empty"><Wrench className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />Nothing in progress.</p>;
  }
  return (
    <PagedList id="in-progress" label="Being worked on" items={rows} rowHeight={ROW.compact} fit={fit} flowRows={6} rowKey={(r) => r.key}
      viewAll={{ href: d.links?.inProgress ?? '/automation/tasks?state=in_flight' }} empty={null}
      renderRow={(r) => (
        <Link href={r.href} className="flex h-full min-w-0 items-center gap-2 rounded-sm px-1 hover:bg-muted/40">
          <r.icon className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
          <span className="min-w-0 flex-1 truncate text-sm">{r.what}{r.device && <span className="text-xs text-muted-foreground"> · {r.device}</span>}</span>
          <span className="max-w-[45%] shrink-0 truncate text-xs text-muted-foreground">{r.status}</span>
        </Link>
      )} />
  );
}

function ActivityList({ d, now, fit }: { d: Overview; now: number; fit: boolean }) {
  return (
    <PagedList id="activity" label="Activity" items={d.activity ?? []} rowHeight={ROW.compact} fit={fit} flowRows={6} rowKey={(a) => a.id}
      viewAll={{ href: d.links?.activity ?? '/audit' }}
      empty={<Empty icon={CheckCircle2}>No alert, action, patch, session or device activity in the last 7 days.</Empty>}
      renderRow={(a) => {
        const line = (
          <span className="flex h-full items-center gap-2">
            <span className="min-w-0 flex-1 truncate text-xs">
              <span className="font-medium">{a.actor ?? 'System'}</span> {a.label}
              {a.business && <span className="text-muted-foreground"> · {a.business.name}</span>}
            </span>
            <span className="shrink-0 text-xs tabular-nums text-muted-foreground">{ago(a.at, now)}</span>
          </span>
        );
        return a.href ? <Link href={a.href} className="block h-full rounded-sm px-1 hover:bg-muted/40">{line}</Link> : <span className="block h-full px-1">{line}</span>;
      }} />
  );
}

/** With nothing open it says why: no monitor applies here at all, or the monitors found nothing (0.55). */
function AlertsList({ r, now, fit }: { r: NonNullable<Overview['recentAlerts']>; now: number; fit: boolean }) {
  const empty = r.monitorsConfigured === 0 ? (
    <p className="flex items-start gap-2 py-1 text-xs text-muted-foreground" data-testid="dashboard-no-monitors">
      <Siren className="mt-0.5 h-3.5 w-3.5 shrink-0" />
      <span>
        No monitors are configured, so nothing can alert yet. Open{' '}
        <Link href="/settings/monitoring" className="underline text-foreground">Monitoring → Monitoring policies</Link> and press <strong>Add recommended</strong>: it sets up offline, disk space, failed and outstanding updates and more.
      </span>
    </p>
  ) : <Empty icon={CheckCircle2}>No open alerts. The monitors have found nothing that needs you.</Empty>;
  return (
    <PagedList id="alerts" label="Alerts" items={r.list} rowHeight={ROW.compact} fit={fit} flowRows={6} rowKey={(a) => a.id}
      viewAll={{ href: '/alerts' }} empty={empty}
      renderRow={(a) => {
        const sev = (a.severity.toLowerCase() as 'critical' | 'warning' | 'info');
        return (
          <Link href={a.href} className="flex h-full items-center gap-2 rounded-sm px-1 hover:bg-muted/40">
            <span className={`h-2 w-2 shrink-0 rounded-full ${SEV_TONE[sev] ? TONE_FILL[SEV_TONE[sev]] : 'bg-muted'}`} aria-hidden="true" />
            <span className="sr-only">{SEV_WORD[sev] ?? a.severity}:</span>
            <span className="min-w-0 flex-1 truncate text-sm">
              {a.title}
              <span className="text-xs text-muted-foreground"> · {[where(a.business, a.device), a.state === 'ACKNOWLEDGED' ? 'acknowledged' : null, a.suppressed ? 'maintenance window' : null, a.ticket ? `ticket ${a.ticket.ref ?? 'opened'}` : null].filter(Boolean).join(' · ')}</span>
            </span>
            <span className="shrink-0 text-xs tabular-nums text-muted-foreground">{ago(a.since, now)}</span>
          </Link>
        );
      }} />
  );
}

function RecentDevicesList({ d, now, fit }: { d: Overview; now: number; fit: boolean }) {
  return (
    <PagedList id="recent-devices" label="Recent devices" items={d.recentDevices ?? []} rowHeight={ROW.compact} fit={fit} flowRows={6} rowKey={(r) => r.id}
      viewAll={{ href: '/endpoints?mine=recent' }}
      empty={<Empty icon={CheckCircle2}>You have not opened a session to a device you can still see.</Empty>}
      renderRow={(r) => {
        const c = connectivityFrom(r, now);
        return (
          <Link href={`/endpoints/${r.id}`} className="flex h-full items-center gap-2 rounded-sm px-1 hover:bg-muted/40">
            <span className={`h-2 w-2 shrink-0 rounded-full ${CONNECTIVITY_DOT[c]}`} aria-label={connectivityLabel(c, r.lastSeenAt, now)} role="img" />
            <span className="min-w-0 flex-1 truncate text-sm">{r.name}<span className="text-xs text-muted-foreground"> · {r.business?.name ? `${r.business.name} · ` : ''}your session {ago(r.lastSessionAt, now)}</span></span>
            <span className={`shrink-0 text-xs ${c === 'agent_silent' ? CONNECTIVITY_TEXT.agent_silent : 'text-muted-foreground'}`} title={connectivityHint(c)}>
              {c === 'online' ? 'online' : c === 'agent_silent' ? `agent silent ${ago(r.lastSeenAt, now)}` : `seen ${ago(r.lastSeenAt, now)}`}
            </span>
          </Link>
        );
      }} />
  );
}

function Empty({ icon: Icon, children }: { icon: React.ComponentType<{ className?: string }>; children: React.ReactNode }) {
  return (
    <p className="flex items-start gap-2 py-1 text-xs text-muted-foreground">
      <Icon className="mt-0.5 h-3.5 w-3.5 shrink-0" />
      <span>{children}</span>
    </p>
  );
}

