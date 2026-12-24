'use client';

import { EndpointDiagnosticsCatalog } from '@/components/endpoints/endpoint-diagnostics-catalog';
import { useState, useEffect, useCallback, useRef, useMemo } from 'react';
import { useQuery, useMutation } from '@tanstack/react-query';
import { useParams, useRouter } from 'next/navigation';
import { endpointsApi, msaApi, offboardingApi } from '@/lib/api-client';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { EndpointEventLog } from '@/components/endpoints/endpoint-event-log';
import { EndpointActions } from '@/components/endpoints/endpoint-actions';
import { EndpointPatches } from '@/components/endpoints/endpoint-patches';
import { EndpointUpdateHistory } from '@/components/rollouts/endpoint-update-history';
import { TemporaryAccessCard } from '@/components/security-controls/temporary-access-card';
import { DeviceTasks } from '@/components/tasks/device-tasks';
import { DeviceHeader } from '@/components/endpoints/workspace/device-header';
import { DeviceActions } from '@/components/endpoints/workspace/device-actions';
import { AgentRemovedNotice } from '@/components/endpoints/workspace/agent-removed-notice';
import { DeviceOverviewTab } from '@/components/endpoints/workspace/overview-tab';
import { DeviceMonitoringTab } from '@/components/endpoints/workspace/monitoring-tab';
import { DevicePerformanceTab } from '@/components/endpoints/workspace/performance-tab';
import { DeviceSecurityTab } from '@/components/endpoints/workspace/security-tab';
import { DeviceSoftwareTab } from '@/components/endpoints/workspace/software-tab';
import { DeviceNetworkTab, DeviceProcessesTab, DeviceServicesTab, OLD_MS as SNAPSHOT_OLD_MS, useSnapshotTakenAt } from '@/components/endpoints/workspace/snapshot-tabs';
import { DeviceHistoryTab, type SessionRow } from '@/components/endpoints/workspace/history-tab';
import { DeviceChatTab } from '@/components/endpoints/workspace/chat-tab';
import { DeviceTerminalTab } from '@/components/endpoints/workspace/terminal-tab';
import { DeviceFilesTab } from '@/components/endpoints/workspace/files-tab';
import { PresenceBar } from '@/components/collaboration/presence-bar';
import { HandoffThread } from '@/components/collaboration/handoff-thread';
import { OPEN_CHAT_EVENT } from '@/components/chat/chat-inbox';
import { DiagnosticsPanel } from '@/components/endpoints/workspace/diagnostics-panel';
import { AgentCard } from '@/components/endpoints/workspace/agent-card';
import { MdmCorrelationCard } from '@/components/endpoints/workspace/mdm-correlation-card';
import { RemoteHealthCard } from '@/components/endpoints/workspace/remote-health-card';
import { DeviceClassSuggestion, ProtectionSummaryCard } from '@/components/endpoints/workspace/protection-summary-card';
import { MsaReadinessCard, type MsaEndpointView } from '@/components/endpoints/msa-readiness';
import { useMsaManagedView } from '@/components/endpoints/msa-managed';
import { useManagedConnect } from '@/components/endpoints/msa-sessions';
import { UPGRADE_LABEL, upgradeView, useAgentActions } from '@/components/endpoints/workspace/agent-actions';
import type { AccessReview } from '@/components/endpoints/workspace/access-review-panel';
import { acceptsQueuedWork, agentType, groupOf, parseTab, reportsInventory, reportsWindowsDetail, TAB_GROUPS, TAB_LABEL, type WorkspaceTab } from '@/components/endpoints/workspace/device-model';

import {
  actionUnavailableReason, agentActionKeys, isLinuxDevice, useActionCatalog, useInventory, useMonitoringView, usePatchStatus,
} from '@/components/endpoints/workspace/use-device-data';
import { usePermissions, CAP } from '@/lib/auth';
import { ToolsPanel, useToolFacts } from '@/components/endpoints/workspace/tools-panel';
import { UnlockRemoteDesktopButton, useUnlockRemoteDesktop } from '@/components/endpoints/workspace/unlock-remote-desktop';
import { deviceTools, opens, type ToolTarget } from '@/lib/device-tools';
import { useToast } from '@/hooks/use-toast';
import { FreshnessLine } from '@/components/common/freshness';
import { tabFreshness } from '@/lib/device-freshness';
import { HEARTBEAT_STALE_MS } from '@/lib/connectivity';
import { useNavigation } from '@/lib/navigation';
import { orderGroups } from '@/lib/workspace-modes';
import { IntegrationLaunchBanner } from '@/components/endpoints/integration-launch-banner';
import { useBrowserValue, useNow, useLocationSearch } from '@/lib/client-hooks';

/**
 * The device workspace (0.31): one page for one computer.
 *
 * Header: name, status, business, site, last seen, and an attention strip
 * (open alerts, restart pending, pending updates, agent type) built from reads
 * the tabs already make. Primary actions: Connect, Diagnose, Run action,
 * Patch, and More for archive and the other rare things. Tabs, each
 * deep-linkable with `?tab=`: Overview · Performance · Monitoring · Software ·
 * Processes · Services · Network · Patches · Event logs · Diagnostics · Actions · Terminal (0.77) · Chat · History.
 * 0.87 put them in seven groups (device-model.ts TAB_GROUPS): a row of
 * groups, then the group's tabs, so nothing scrolls sideways at 1,280 px.
 *
 * Processes, Services and Network (0.33) are read-only snapshots from the
 * standard Windows agent, requested through the diagnostics catalog and shown
 * with their age; they have no buttons that act on the computer.
 */
export default function EndpointDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { toast } = useToast();
  const { can, isPlatformAdmin, technician } = usePermissions();
  const { prefs: navPrefs } = useNavigation();
  const canView = can(CAP.COMPUTERS_VIEW);
  const canEventLogs = can(CAP.COMPUTERS_EVENT_LOGS);

  const tabsRef = useRef<HTMLDivElement>(null);
  const router = useRouter();
  // 0.75: the Tools panel, and what it opened a tab for (an action to pick, a
  // check to mark, a log to choose). `n` remounts the tab's component when the
  // same tab is opened again for something else.
  const [toolsOpen, setToolsOpen] = useState(false);
  // The query string is read from the browser after hydration; a tab or focus
  // chosen on the page overrides it (0.198.2).
  const search = useLocationSearch();
  const param = (k: string) => new URLSearchParams(search).get(k);
  // ?tab= opens that tab (alert links, bookmarks and the docs screenshots use
  // it); old values from before the regrouping map to where their content went.
  const urlTab = useBrowserValue(() => parseTab(param('tab')), null);
  const [tabOverride, setTabState] = useState<WorkspaceTab | null>(null);
  const tab: WorkspaceTab = tabOverride ?? urlTab ?? 'overview';
  // 0.75: ?tab=actions&action=…, ?tab=diagnostics&check=…, ?tab=events&log=… (the Tools panel's deep links).
  const urlAction = useBrowserValue(() => param('action'), null);
  const urlCheck = useBrowserValue(() => param('check'), null);
  const urlLog = useBrowserValue(() => param('log'), null);
  const urlFocus = useMemo<{ action?: string; check?: string; log?: string; n: number }>(() => (
    urlAction || urlCheck || urlLog
      ? { action: urlAction ?? undefined, check: urlCheck ?? undefined, log: urlLog ?? undefined, n: 1 }
      : { n: 0 }
  ), [urlAction, urlCheck, urlLog]);
  const [focusOverride, setFocus] = useState<{ action?: string; check?: string; log?: string; n: number } | null>(null);
  const focus = focusOverride ?? urlFocus;
  // 0.158: ?launch= — a ClientSt0r launch link the person just opened.
  const launchId = useBrowserValue(() => {
    const l = param('launch');
    return l && /^[a-z0-9]{8,40}$/.test(l) ? l : null;
  }, null);
  const setTab = useCallback((t: WorkspaceTab, f?: { action?: string; check?: string; log?: string }) => {
    setTabState(t);
    const url = new URL(window.location.href);
    if (t === 'overview') url.searchParams.delete('tab'); else url.searchParams.set('tab', t);
    for (const k of ['action', 'check', 'log'] as const) {
      if (f?.[k]) url.searchParams.set(k, f[k]!); else url.searchParams.delete(k);
    }
    // n only has to differ from the last one, which was 0 or 1 before any override.
    setFocus((cur) => ({ ...(f ?? {}), n: (cur?.n ?? 1) + 1 }));
    window.history.replaceState(window.history.state, '', url);
    // From a link further down the Overview, bring the tab into view.
    tabsRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }, []);
  // The header's chat inbox (0.44) opening this computer's chat while we are
  // already on its page: a route push to the same path would not re-read ?tab=.
  useEffect(() => {
    const onOpen = (e: Event) => { if ((e as CustomEvent<{ endpointId?: string }>).detail?.endpointId === id) setTab('chat'); };
    window.addEventListener(OPEN_CHAT_EVENT, onOpen);
    return () => window.removeEventListener(OPEN_CHAT_EVENT, onOpen);
  }, [id, setTab]);

  const { data: endpoint, isLoading } = useQuery({
    queryKey: ['endpoint', id],
    queryFn: () => endpointsApi.get(id).then((r) => r.data?.data),
  });

  // Header and Overview reads — the same queries (and keys) the tabs use.
  const mon = useMonitoringView(id, canView);
  const patches = usePatchStatus(id, canView);
  const inventory = useInventory(id, canView);
  const catalog = useActionCatalog(id, canView);
  // 0.88: the open snapshot tab's time, through that tab's own query (no other tab reads one).
  const snap = useSnapshotTakenAt(id, canView ? tab : '');
  // 0.37: the agent's actions in the header, for computers:edit — the same
  // read (and key) as the Agent card, so both update together.
  const canEdit = can(CAP.COMPUTERS_EDIT);
  const agentActions = useAgentActions(id, canView && canEdit);

  // Access review lists people, so it needs users:view as well. A 403 (or any
  // error) leaves it out of History rather than showing an error there.
  const canReview = can(CAP.USERS_VIEW);
  const { data: review, isError: reviewError } = useQuery<AccessReview>({
    queryKey: ['access-review', id],
    queryFn: () => offboardingApi.accessReview(id).then((r) => r.data?.data),
    enabled: canReview,
    retry: false,
  });

  // One click: POST :id/connect (step-up when the launch carries the
  // computer's password), then the Connect script, which carries it.
  // v0.23: a refusal that a temporary grant would lift opens the request form.
  const [grantRequired, setGrantRequired] = useState<string | null>(null);
  const launchMutation = useMutation({
    mutationFn: (mode?: 'view_only') => endpointsApi.connect(id, mode, launchId ?? undefined),
    onSuccess: async (res, mode) => {
      setGrantRequired(null);
      const info = res.data?.data as {
        rustdeskId?: string; hasPassword?: boolean; sessionId?: string | null;
        mode?: string; accessPath?: string; maxSessionMinutes?: number | null; passwordFallbackOff?: boolean;
      } | undefined;
      const rdId = info?.rustdeskId;
      if (!rdId) {
        toast({ title: 'Device not ready', description: 'This device has not finished enrollment.', variant: 'destructive' });
        return;
      }
      // The browser never receives the password (0.30.1): the Connect script
      // carries it, released after the step-up POST :id/connect just asked for.
      const pw = info?.hasPassword === true;
      // A preset-backed launch never releases the permanent password. The
      // shipped endpoint configuration accepts only that password
      // (verification-method = use-permanent-password), so nothing will prompt
      // at the computer — say what is actually true. The session-length limit
      // is policy text: nothing on the endpoint ends the session.
      if (!pw || info?.maxSessionMinutes) {
        toast({
          title: info?.mode === 'view_only' ? 'Starting a view-only session' : 'Starting the session',
          description: [
            !pw && info?.passwordFallbackOff
              ? 'The remote access policy does not allow this device\'s permanent password, so none is released. A device installed by Rem0te accepts only that password, so RustDesk may not be able to sign in (Security → Remote access).'
              : !pw ? 'No password is released for this launch. A device installed by Rem0te accepts only its permanent password, so RustDesk may not be able to sign in.' : null,
            info?.maxSessionMinutes ? `Policy limit: ${info.maxSessionMinutes} minutes. Nothing on the device enforces it — end the session when the time is up.` : null,
          ].filter(Boolean).join(' '),
        });
      }
      // See my-computers/page.tsx: a bare rustdesk:// link cannot carry the
      // server address, so it only works on a client that already knows this
      // server. The script installs RustDesk if needed, configures it, then
      // connects — and deletes itself afterwards. POST :id/connect already
      // recorded the session; `?session=` makes the script reuse it rather
      // than create a second one.
      const q = new URLSearchParams();
      if (info?.sessionId) q.set('session', info.sessionId);
      if (mode) q.set('mode', mode);
      const url = endpointsApi.connectScriptUrl(id);
      const qs = q.toString();
      window.location.href = qs ? `${url}?${qs}` : url;
    },
    // A 403 from connect carries { code, message } written to be read as it
    // is — protected device class, a view-only launch the endpoint cannot
    // enforce, a paused identity — so show it verbatim.
    onError: (e: unknown) => {
      const r = (e as { response?: { status?: number; data?: { code?: string } } })?.response;
      if (r?.status === 403 && r.data?.code === 'TEMPORARY_GRANT_REQUIRED') {
        setGrantRequired(apiMessage(e, 'Interactive control needs a temporary grant.'));
        return;
      }
      toast({
        title: r?.status === 403 ? 'Connection refused' : 'Error',
        description: apiMessage(e, 'Failed to start connection'),
        variant: 'destructive',
      });
    },
  });

  // 0.73: Managed Secure Access Connect. The readiness read is ungated (and
  // the same query, and key, as the readiness card); only when it says
  // `managedControls: true` is the gated managed view asked, and only when
  // that says `verified` does Connect go through a session grant. Otherwise
  // Connect is the Legacy launch above, unchanged.
  const { data: msaReadiness } = useQuery<MsaEndpointView>({
    queryKey: ['msa-readiness', id],
    queryFn: () => msaApi.forEndpoint(id).then((r) => r.data?.data),
    enabled: canView,
    retry: false,
  });
  const msaOn = msaReadiness?.managedControls === true;
  const { data: msaManaged } = useMsaManagedView(id, msaOn);
  const managedConnect = useManagedConnect(id);
  // 0.192: Unlock remote desktop. Whether it is offered is the Tools panel's own
  // rule (signed Windows agent 0.192+, may request a higher-risk action here,
  // an approval signer, no actions pause); the server decides again.
  const toolPerms = {
    view: canView, eventLogs: canEventLogs, terminal: can(CAP.COMPUTERS_TERMINAL),
    filesUpload: can(CAP.COMPUTERS_FILES_UPLOAD), filesDownload: can(CAP.COMPUTERS_FILES_DOWNLOAD),
  };
  const { facts: unlockFacts } = useToolFacts(id, (endpoint ?? {}) as Record<string, unknown>, patches.data, toolPerms, canView && !!endpoint);
  const unlockTool = deviceTools(id, unlockFacts).find((t) => t.id === 'unlock-remote-desktop');
  const unlockOffered = !!unlockTool && opens(unlockTool.state);
  const unlock = useUnlockRemoteDesktop(id, String((endpoint as { name?: string } | undefined)?.name ?? 'this device'), unlockFacts.signer.approval === 'direct');
  // 0.75: a tool opens its tab (with what to open in it) or its page; nothing runs from here.
  // 0.192: except Unlock remote desktop, which asks first and then requests the signed plan.
  const openTool = useCallback((target: ToolTarget) => {
    if (target.kind === 'unlock') { void unlock.ask(); return; }
    if (target.kind === 'href') { router.push(target.href); return; }
    if (target.kind !== 'tab') return;
    setTab(target.tab, { action: target.action, check: target.check, log: target.log });
    if (target.check === 'test-connection') {
      setTimeout(() => document.getElementById('diag-test-connection')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 150);
    }
  }, [router, setTab, unlock]);
  const viaGrant = msaOn && msaManaged?.state === 'verified';
  const startConnect = (mode?: 'view_only') => (viaGrant ? managedConnect.connect(mode) : launchMutation.mutate(mode));

  // The freshness line's clock; null until hydrated, when no line is said (0.198.2).
  const now = useNow();

  if (isLoading) return <div className="p-6 text-muted-foreground text-sm">Loading…</div>;
  if (!endpoint) return <div className="p-6 text-muted-foreground text-sm">Not found</div>;

  const ep = endpoint as Record<string, unknown>;
  const agent = agentType(ep);
  const windowsDetail = reportsWindowsDetail(agent);
  const isOnline = !!(ep.isOnline as boolean);
  const actionReason = canView ? actionUnavailableReason(ep, catalog.data, catalog.isError) : null;
  const sessions = (ep.supportSessions as SessionRow[] | undefined) ?? [];
  const showReview = canReview && !reviewError && !!review;

  // Only tabs with something real behind them. Event logs, processes,
  // services and network come from the Windows agents; the read-only Linux
  // and macOS agents report inventory, pending updates and (0.119) installed
  // software (Overview, Software, Patches).
  const tabs: WorkspaceTab[] = [
    'overview',
    // Metric history (0.33): from the heartbeat, so any agent that reports — not RustDesk only.
    ...(canView && reportsInventory(agent) ? (['performance'] as const) : []),
    ...(canView ? (['monitoring'] as const) : []),
    // Security (0.122): scores and findings, on every computer the viewer can see; a Mac or
    // Linux computer has no security controls yet, and the tab says so.
    ...(canView ? (['security'] as const) : []),
    ...(canView && (windowsDetail || (reportsInventory(agent) && !!agent.readOnlyOs)) ? (['software'] as const) : []),
    ...(canView && windowsDetail ? (['processes', 'services', 'network'] as const) : []),
    ...(canView ? (['patches'] as const) : []),
    ...(canEventLogs && windowsDetail ? (['events'] as const) : []),
    ...(canView ? (['diagnostics', 'actions'] as const) : []),
    // Terminal (0.77): Windows agents only. Anyone who can see the computer
    // sees who opened one (and may end it with Edit computers); only a
    // Platform Admin opens one, and the tab says why the computer cannot.
    ...(canView && windowsDetail ? (['terminal', 'files'] as const) : []),
    // Chat (0.34): on every computer the viewer can see; the tab itself says
    // when this one cannot chat (Linux, macOS, the standard agent) and why.
    ...(canView ? (['chat'] as const) : []),
    'history',
    // 0.278 (§285): handoff notes, for everyone who can see the device; writing needs Edit devices.
    ...(canView ? (['handoff'] as const) : []),
  ];
  const active: WorkspaceTab = tabs.includes(tab) ? tab : 'overview';
  // 0.90 (P1-4): a technician workspace orders the groups (lib/workspace-modes.ts); every tab stays.
  const groups = orderGroups(navPrefs.workspace, TAB_GROUPS).map((g) => ({ ...g, tabs: g.tabs.filter((t) => tabs.includes(t)) })).filter((g) => g.tabs.length);
  const activeGroup = groupOf(active);
  const groupTabs = groups.find((g) => g.id === activeGroup)?.tabs ?? [active];
  // 0.88 (P1-2): how old the open tab's data is, from what the page already
  // reads (lib/device-freshness.ts). Said only once its source has loaded, so
  // a slow read is never shown as "not reported yet".
  const loaded = active === 'overview' || active === 'software' ? !!inventory.data
    : active === 'monitoring' ? !!mon.data
      : active === 'patches' ? !!patches.data
        : active in { processes: 1, services: 1, network: 1 } ? snap.loaded : true;
  const freshness = !loaded || now === null ? null : tabFreshness(active, {
    lastSeenAt: (ep.lastSeenAt as string | null | undefined) ?? null,
    inventoryAt: inventory.data?.inventory?.collectedAt ?? null,
    monitorReportAt: mon.data?.reportedAt ?? null,
    patchScan: patches.data?.summary ? { at: patches.data.summary.evidence.at, freshness: patches.data.summary.evidence.freshness } : null,
    snapshotAt: snap.takenAt,
    snapshotStaleMs: SNAPSHOT_OLD_MS,
  }, now, HEARTBEAT_STALE_MS);

  // "Agent out of date" opens what the header offers: the upgrade to the full
  // agent when the server offers it, otherwise Update agent; with neither it
  // opens the Overview tab at the Agent card, which says why.
  const headerAgent = canView && canEdit ? agentActions : undefined;
  const up = headerAgent ? upgradeView(headerAgent.a, canEdit) : null;
  const openAgentCard = () => {
    setTab('overview');
    // After the Overview has rendered.
    setTimeout(() => document.getElementById('agent-card')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 50);
  };
  const agentChip = up?.state === 'enabled' ? { run: agentActions.askMigrate, title: `${UPGRADE_LABEL}: moves this device to the signed agent at its next check-in.` }
    : headerAgent?.a?.update.possible && !headerAgent.a.update.command ? { run: agentActions.askUpdate, title: `${headerAgent.a.update.label}: queued for the device’s next check-in.` }
      : { run: openAgentCard, title: 'See the Agent card on the Overview tab: it says what can be done about it.' };

  return (
    <div className="p-4 sm:p-6 space-y-3">
      {launchId && <IntegrationLaunchBanner launchId={launchId} endpointId={id} />}
      <DeviceHeader
        ep={ep}
        mon={{ data: mon.data, isError: mon.isError }}
        patches={{ data: patches.data, isError: patches.isError }}
        inventory={inventory.data}
        onOpenTab={setTab}
        agentAction={agentChip}
        actions={
          <DeviceActions
            endpointId={id}
            ep={ep}
            onConnect={() => startConnect(undefined)}
            onViewOnly={() => startConnect('view_only')}
            connecting={launchMutation.isPending || managedConnect.pending}
            onOpenTab={setTab}
            onTools={canView ? () => setToolsOpen(true) : undefined}
            onTerminal={canView && tabs.includes('terminal') ? () => setTab('terminal') : undefined}
            perms={{ view: canView, edit: canEdit, remove: can(CAP.COMPUTERS_REMOVE), technician: !!technician }}
            actionReason={actionReason}
            reportsInventory={acceptsQueuedWork(agent)}
            agent={headerAgent}
          />
        }
      />

      {/* 0.278 (§285): who else has this device open, or a remote session on it. */}
      {canView && <PresenceBar endpointId={id} />}

      {/* 0.244 (§240): removed at the computer since its current enrolment. */}
      <AgentRemovedNotice endpointId={id} ep={ep} />

      <TemporaryAccessCard
        endpointId={id}
        refusal={grantRequired}
        onDismiss={() => setGrantRequired(null)}
        onConnect={() => startConnect(undefined)}
      />
      {managedConnect.dialog}
      {canView && (
        <ToolsPanel
          endpointId={id}
          ep={ep}
          patches={patches.data}
          perms={{
            view: canView, eventLogs: canEventLogs, terminal: can(CAP.COMPUTERS_TERMINAL),
            filesUpload: can(CAP.COMPUTERS_FILES_UPLOAD), filesDownload: can(CAP.COMPUTERS_FILES_DOWNLOAD),
          }}
          open={toolsOpen}
          onOpenChange={setToolsOpen}
          onPick={openTool}
        />
      )}

      {canView && <DeviceTasks endpointId={id} />}

      <Tabs value={active} onValueChange={(v) => setTab(v as WorkspaceTab)}>
        {/* Scrolls sideways on a narrow window rather than wrapping into a
            second row that reads as a different set of tabs. Tabs are left out
            without the capability as a courtesy — every route re-checks. */}
        {/* 0.88 (P1-2): the sections and the open section's tabs share a row
            where there is room, and the freshness of what the open tab shows
            sits at its end. Each part scrolls sideways on a narrow window
            rather than wrapping into rows that read as different sets of tabs.
            Tabs are left out without the capability as a courtesy — every
            route re-checks. */}
        <div ref={tabsRef} className="scroll-mt-4 flex flex-wrap items-center gap-x-3 gap-y-1.5">
          {/* The groups: buttons, each opening its first tab. Pressed shows where you are. */}
          <div className="-mx-1 flex max-w-full gap-1 overflow-x-auto px-1" role="group" aria-label="Device sections" data-testid="workspace-groups">
            {groups.map((g) => {
              const on = g.id === activeGroup;
              return (
                <button key={g.id} type="button" onClick={() => { if (!on) setTab(g.tabs[0]); }} aria-pressed={on}
                  data-tabgroup={g.id} data-tabs={g.tabs.join(' ')} data-testid={`tabgroup-${g.id}`}
                  className={on
                    ? 'whitespace-nowrap rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-primary-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2'
                    : 'whitespace-nowrap rounded-md px-3 py-1.5 text-sm font-medium text-muted-foreground outline-none hover:bg-accent hover:text-accent-foreground focus-visible:ring-2 focus-visible:ring-ring'}>
                  {g.label}
                </button>
              );
            })}
          </div>
          <div className="-mx-1 max-w-full overflow-x-auto px-1">
            <TabsList className="w-max" data-testid="workspace-tabs" aria-label={groups.find((g) => g.id === activeGroup)?.label}>
              {groupTabs.map((t) => (
                <TabsTrigger key={t} value={t} data-testid={`tab-${t}`}>{TAB_LABEL[t]}</TabsTrigger>
              ))}
            </TabsList>
          </div>
          {freshness && <FreshnessLine value={freshness} className="sm:ml-auto" />}
        </div>

        <TabsContent value="overview" className="mt-4">
          <DeviceOverviewTab
            endpointId={id}
            ep={ep}
            mon={mon.data}
            patches={patches.data}
            sessions={sessions}
            onOpenTab={setTab}
            showAlertsAndPatches={canView}
            agentCard={canView ? <AgentCard endpointId={id} canEdit={canEdit} alerts={mon.data?.alerts} /> : undefined}
            msaCard={canView ? <MsaReadinessCard endpointId={id} /> : undefined}
            mdmCard={canView ? <MdmCorrelationCard endpointId={id} computerName={endpoint?.hostname || endpoint?.name || 'this device'} /> : undefined}
            remoteHealthCard={canView ? (
              <div className="space-y-2">
                <RemoteHealthCard endpointId={id} canSeeSessions={can(CAP.SESSIONS_VIEW)} />
                {unlockOffered && unlockTool && <UnlockRemoteDesktopButton onAsk={() => { void unlock.ask(); }} pending={unlock.pending} reason={unlockTool.reason} />}
                {/* 0.286 (§293): backup and protection as one object; the class suggestion for a Platform Admin only. */}
                <ProtectionSummaryCard endpointId={id} />
                {isPlatformAdmin && <DeviceClassSuggestion endpointId={id} />}
              </div>
            ) : undefined}
            // Staged-update history (Platform Admin only, like rollouts).
            adminExtras={isPlatformAdmin ? <EndpointUpdateHistory endpointId={id} /> : undefined}
          />
        </TabsContent>

        {tabs.includes('performance') && (
          <TabsContent value="performance" className="mt-4">
            {active === 'performance' && <DevicePerformanceTab endpointId={id} onOpenTab={setTab} />}
          </TabsContent>
        )}

        {tabs.includes('monitoring') && (
          <TabsContent value="monitoring" className="mt-4">
            {active === 'monitoring' && <DeviceMonitoringTab endpointId={id} />}
          </TabsContent>
        )}

        {tabs.includes('security') && (
          <TabsContent value="security" className="mt-4">
            {active === 'security' && <DeviceSecurityTab endpointId={id} deviceName={endpoint?.hostname || endpoint?.name} groups={endpoint?.groups} />}
          </TabsContent>
        )}

        {tabs.includes('software') && (
          <TabsContent value="software" className="mt-4">
            {active === 'software' && <DeviceSoftwareTab endpointId={id} readOnlyOs={agent.readOnlyOs} />}
          </TabsContent>
        )}

        {tabs.includes('processes') && (
          <TabsContent value="processes" className="mt-4">
            {active === 'processes' && <DeviceProcessesTab endpointId={id} />}
          </TabsContent>
        )}

        {tabs.includes('services') && (
          <TabsContent value="services" className="mt-4">
            {active === 'services' && <DeviceServicesTab endpointId={id} />}
          </TabsContent>
        )}

        {tabs.includes('network') && (
          <TabsContent value="network" className="mt-4">
            {active === 'network' && <DeviceNetworkTab endpointId={id} />}
          </TabsContent>
        )}

        {tabs.includes('patches') && (
          <TabsContent value="patches" className="mt-4">
            {active === 'patches' && (
              <EndpointPatches
                endpointId={id}
                platform={ep.platform}
                onOpenAgentCard={openAgentCard}
              />
            )}
          </TabsContent>
        )}

        {tabs.includes('events') && (
          <TabsContent value="events" className="mt-4">
            <EndpointEventLog key={`events-${focus.n}`} endpointId={id} isOnline={isOnline} initialLog={focus.log} />
          </TabsContent>
        )}

        {tabs.includes('diagnostics') && (
          <TabsContent value="diagnostics" className="mt-4 space-y-4">
            {/* Mounted only while selected: Test connection probes the server
                and is audited, so it should not run just because the page
                opened. The catalog runs nothing until a check is clicked. */}
            {active === 'diagnostics' && (
              <>
                <EndpointDiagnosticsCatalog key={`diag-${focus.n}`} endpointId={id} focusKey={focus.check} />
                <div id="diag-test-connection" className="scroll-mt-4" data-testid="diag-test-connection">
                  <DiagnosticsPanel endpointId={id} canConnect={can(CAP.COMPUTERS_CONNECT)} />
                </div>
              </>
            )}
          </TabsContent>
        )}

        {tabs.includes('actions') && (
          <TabsContent value="actions" className="mt-4">
            {active === 'actions' && <EndpointActions key={`actions-${focus.n}`} initialAction={focus.action} endpointId={id} isOnline={isOnline} unavailableReason={actionReason === 'Checking…' ? null : actionReason} agentActions={agentActionKeys(ep)} linux={isLinuxDevice(ep)} />}
          </TabsContent>
        )}

        {tabs.includes('terminal') && (
          <TabsContent value="terminal" className="mt-4">
            {active === 'terminal' && <DeviceTerminalTab endpointId={id} ep={ep} />}
          </TabsContent>
        )}
        {tabs.includes('files') && (
          <TabsContent value="files" className="mt-4">
            {active === 'files' && <DeviceFilesTab endpointId={id} ep={ep} />}
          </TabsContent>
        )}

        {tabs.includes('chat') && (
          <TabsContent value="chat" className="mt-4">
            {active === 'chat' && <DeviceChatTab endpointId={id} />}
          </TabsContent>
        )}

        <TabsContent value="history" className="mt-4">
          {active === 'history' && (
            <DeviceHistoryTab
              endpointId={id}
              sessions={sessions}
              aiTimeline={(ep.aiTimeline as string | null | undefined) ?? null}
              review={showReview && review ? review : null}
            />
          )}
        </TabsContent>

        {tabs.includes('handoff') && (
          <TabsContent value="handoff" className="mt-4">
            {active === 'handoff' && <HandoffThread base={`/endpoints/${id}`} canWrite={canEdit} what="device" />}
          </TabsContent>
        )}
      </Tabs>
    </div>
  );
}

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}
