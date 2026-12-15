'use client';

import { useState } from 'react';
import { useBrowserValue, useLocationSearch } from '@/lib/client-hooks';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { sessionsApi, endpointsApi } from '@/lib/api-client';
import { PageHeader } from '@/components/common/page-header';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from '@/components/ui/dialog';
import {
  SessionStatusBadge,
  SessionStages,
  isTerminalSessionStatus,
} from '@/components/sessions/session-status-badge';
import { usePermissions, CAP } from '@/lib/auth';
import { useToast } from '@/hooks/use-toast';
import { formatDate, formatDuration } from '@/lib/utils';
import { deviceStatus, STATUS_DOT, ago } from '@/components/endpoints/workspace/device-model';
import { PlayCircle, X, Monitor, Wifi, RefreshCw, Zap, CheckCircle, Info } from 'lucide-react';
import { ScrollRegion } from '@/components/common/scroll-region';
import { ConnectTimelineNotes, type ConnectTimelineView } from '@/components/sessions/connect-timeline-notes';
import { TECHNICIAN_FAILURE_LABEL, TECHNICIAN_FAILURE_REASONS } from '@/lib/remote-health';
import { scopeParam, withoutScope } from '@/lib/scope-param';
import { ScopeFilterNote } from '@/components/common/scope-filter-note';

type Row = Record<string, unknown>;

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

/** What each recorded event means, in the API's own vocabulary. */
const EVENT_LABEL: Record<string, string> = {
  launch_requested: 'Launch requested',
  launcher_acknowledged: 'Launcher acknowledged',
  client_opened: 'RustDesk opened on the technician’s device',
  client_launch_failed: 'RustDesk failed to open',
  transport_reported: 'The technician’s own machine could not reach this server’s RustDesk ports',
  transport_at_launch: 'What hbbs said about the device at launch',
  connection_confirmed: 'Connection confirmed',
  connection_observed_ambiguous: 'A connection was seen, but could not be tied to this launch',
  disconnected: 'Disconnected',
  technician_completed: 'Completed by technician',
  technician_canceled: 'Canceled by technician',
  technician_failed: 'Marked failed by technician',
  timeout_unknown: 'Closed by timeout: no signal arrived',
  timeout_ended: 'Closed by timeout: no end signal arrived',
};

const SOURCE_LABEL: Record<string, string> = {
  server: 'server',
  launcher: 'launcher',
  connect_script: 'Connect script',
  endpoint_agent: 'device agent',
  technician: 'technician',
  timeout: 'timeout',
};

/**
 * Duration is shown only when the API measured it: a confirmed start and an
 * observed end, both from the endpoint. Everything else says why not.
 */
function durationInfo(s: Row): { real: boolean; text: string; why?: string } {
  const quality = (s.timingQuality as string | undefined) ?? 'UNKNOWN';
  const duration = s.duration as number | null | undefined;
  if (quality === 'MEASURED' && typeof duration === 'number') {
    return { real: true, text: formatDuration(duration) };
  }
  if (!isTerminalSessionStatus(s.status as string)) {
    return { real: false, text: 'Unknown', why: 'The session is still open.' };
  }
  const why: Record<string, string> = {
    REPORTED: 'The start or end came from a technician’s report, not from the device, so no duration was measured.',
    INFERRED: 'The end was inferred from a timeout because no end signal arrived, so no duration is claimed.',
    LEGACY: 'Recorded before connection tracking: its times are launch times, not connection times.',
    UNKNOWN: 'No connection start and end were observed by the device.',
  };
  return { real: false, text: 'Unknown', why: why[quality] ?? why.UNKNOWN };
}

export default function SessionsPage() {
  const { toast } = useToast();
  const qc = useQueryClient();
  const { can } = usePermissions();
  const canConnect = can(CAP.COMPUTERS_CONNECT);
  const [detailId, setDetailId] = useState<string | null>(null);
  // 0.165 (ux.queue-links): ?businessId=… from a dashboard link; GET /sessions applies its own scope to it.
  // Read from the address after hydration (0.198.2); clearing the filter wins over it.
  const search = useLocationSearch();
  const bizInUrl = useBrowserValue(() => scopeParam(search), null);
  const [cleared, setCleared] = useState(false);
  const biz = cleared ? null : bizInUrl;

  const { data: sessionsData, isLoading: sessionsLoading } = useQuery({
    queryKey: ['sessions', biz],
    queryFn: () => sessionsApi.list(biz ? { businessId: biz } : undefined).then((r) => r.data?.data),
    refetchInterval: 15_000,
  });

  const { data: connectedData, isLoading: connectedLoading, refetch: refetchConnected } = useQuery({
    queryKey: ['endpoints-connected'],
    queryFn: () => endpointsApi.connected().then((r) => r.data?.data),
    refetchInterval: 30_000,
  });

  const cancelMutation = useMutation({
    mutationFn: (id: string) => sessionsApi.cancel(id),
    onSuccess: (_r, id) => {
      // 0.194: recording a cancel or completion ends nothing on the device (Legacy).
      toast({ title: 'Session canceled', description: 'Recorded in Rem0te. This does not end the RustDesk connection on the device; close it in RustDesk, or use Unlock remote desktop.' });
      qc.invalidateQueries({ queryKey: ['sessions'] });
      qc.invalidateQueries({ queryKey: ['session', id] });
    },
    // 403: not this person's session to change; 409: already closed.
    onError: (e: unknown, id) => {
      toast({ title: 'Could not cancel session', description: apiMessage(e, 'Failed to cancel session'), variant: 'destructive' });
      qc.invalidateQueries({ queryKey: ['sessions'] });
      qc.invalidateQueries({ queryKey: ['session', id] });
    },
  });

  // Connect creates the session server-side (POST :id/connect returns its
  // id); the Connect script is then told to reuse it, so one click is one
  // session.
  const connectMutation = useMutation({
    mutationFn: (endpointId: string) => endpointsApi.connect(endpointId),
    onSuccess: async (res, endpointId) => {
      const info = res.data?.data as { rustdeskId?: string; sessionId?: string | null } | undefined;
      if (!info?.rustdeskId) {
        toast({ title: 'Device not ready', description: 'This device has not finished enrollment.', variant: 'destructive' });
        return;
      }
      const url = endpointsApi.connectScriptUrl(endpointId);
      window.location.href = info.sessionId ? `${url}?session=${encodeURIComponent(info.sessionId)}` : url;
      qc.invalidateQueries({ queryKey: ['sessions'] });
    },
    onError: (e: unknown) => toast({ title: 'Could not connect', description: apiMessage(e, 'Failed to start connection'), variant: 'destructive' }),
  });

  const sessions: Row[] = sessionsData?.sessions ?? [];
  const activeSessions = sessions.filter((s) => !isTerminalSessionStatus(s.status as string));
  const connected: Row[] = Array.isArray(connectedData) ? connectedData : [];
  // 0.171 (§161): the tab's count is open sessions only. It used to add the
  // reachable devices, so a quiet fleet read as dozens of things "open now".
  const openCount = activeSessions.length;
  // 0.37.2: the list is every computer with isOnline set, which includes one
  // RustDesk can reach while its agent is silent. Each card says which.
  const reportingCount = connected.filter((ep) => deviceStatus(ep).tone === 'online').length;
  const silentCount = connected.length - reportingCount;

  return (
    <div className="p-6 space-y-6">
      <PageHeader title="Sessions" description="Open sessions, reachable devices and session history">
        {/* Ad-hoc sessions go through Quick Connect; POST /sessions refuses them. */}
        {can(CAP.QUICK_CONNECT) && (
          <Button size="sm" variant="outline" asChild>
            <Link href="/quick-connect">
              <Zap className="h-4 w-4 mr-2" />
              Quick Connect
            </Link>
          </Button>
        )}
      </PageHeader>
      {biz && <ScopeFilterNote onClear={() => { setCleared(true); window.history.replaceState(null, '', withoutScope(window.location.pathname, window.location.search)); }} />}

      <Tabs defaultValue="connected">
        <TabsList>
          <TabsTrigger value="connected" className="gap-2">
            <Wifi className="h-3.5 w-3.5" />
            {/* 0.91 (P1-5): it lists open sessions (any stage) and reachable devices, not connections. */}
            Open now
            {openCount > 0 && (
              <Badge variant="secondary" className="ml-1 h-4 px-1.5 text-xs" title="Open sessions, at any stage; not all of them are connected">
                {openCount}
              </Badge>
            )}
          </TabsTrigger>
          <TabsTrigger value="history" className="gap-2">
            <Monitor className="h-3.5 w-3.5" />
            Session history
          </TabsTrigger>
        </TabsList>

        {/* ─── Connected Clients ─── */}
        <TabsContent value="connected" className="mt-4">
          <div className="space-y-5">

            {/* Open sessions: launched or confirmed, not yet closed */}
            {activeSessions.length > 0 && (
              <div className="space-y-3">
                <h2 className="text-xs font-semibold text-muted-foreground uppercase tracking-wide flex items-center gap-2">
                  <span className="w-2 h-2 rounded-full bg-status-warning-base inline-block" />
                  Open Sessions ({activeSessions.length})
                </h2>
                <ScrollRegion label="Sessions" className="rounded-md border bg-background overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b bg-muted/50">
                        <th className="text-left px-4 py-2 font-medium text-xs">Device / RustDesk ID</th>
                        <th className="text-left px-4 py-2 font-medium text-xs">Contact</th>
                        <th className="text-left px-4 py-2 font-medium text-xs">Status</th>
                        <th className="text-left px-4 py-2 font-medium text-xs">Created</th>
                        <th className="px-4 py-2" />
                      </tr>
                    </thead>
                    <tbody className="divide-y">
                      {activeSessions.map((s) => {
                        const ep = s.endpoint as { id: string; name: string } | null;
                        const epId = ep?.id;
                        const rustdeskId = s.adHocRustdeskId as string | null;
                        return (
                          <tr key={s.id as string} className="hover:bg-muted/30">
                            <td className="px-4 py-3">
                              {ep ? (
                                <Link href={`/endpoints/${epId}`} className="hover:underline font-medium">
                                  {ep.name}
                                </Link>
                              ) : (
                                <span className="font-mono text-xs">{rustdeskId ?? '—'}</span>
                              )}
                            </td>
                            <td className="px-4 py-3 text-muted-foreground text-xs">
                              {(s.contactName as string) ?? '—'}
                            </td>
                            <td className="px-4 py-3">
                              <SessionStatusBadge status={s.status as string} session={s} />
                            </td>
                            <td className="px-4 py-3 text-muted-foreground text-xs">
                              {formatDate(s.createdAt as string)}
                            </td>
                            <td className="px-4 py-3 text-right">
                              <div className="flex items-center justify-end gap-1">
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  className="h-7 px-2 text-xs gap-1"
                                  onClick={() => setDetailId(s.id as string)}
                                >
                                  <Info className="h-3 w-3" />
                                  Details
                                </Button>
                                {canConnect && epId && (
                                  <Button
                                    size="sm"
                                    variant="outline"
                                    className="h-7 px-2 text-xs gap-1"
                                    onClick={() => connectMutation.mutate(epId)}
                                    disabled={connectMutation.isPending}
                                  >
                                    <PlayCircle className="h-3 w-3" />
                                    Connect
                                  </Button>
                                )}
                                {canConnect && (
                                  <Button
                                    size="sm"
                                    variant="ghost"
                                    className="h-7 px-2 text-xs text-destructive hover:text-destructive gap-1"
                                    onClick={() => cancelMutation.mutate(s.id as string)}
                                    disabled={cancelMutation.isPending}
                                  >
                                    <X className="h-3 w-3" />
                                    Cancel
                                  </Button>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </ScrollRegion>
              </div>
            )}

            {/* Online enrolled endpoints */}
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-xs font-semibold text-muted-foreground uppercase tracking-wide flex items-center gap-2">
                  Reachable devices ({connected.length})
                  <span className="normal-case font-normal tracking-normal flex items-center gap-1.5" data-testid="reachable-counts">
                    <span className="w-2 h-2 rounded-full bg-status-success-base inline-block" /> {reportingCount} agent checking in
                    {silentCount > 0 && (
                      <>
                        <span className="w-2 h-2 rounded-full bg-status-warning-base inline-block ml-2" /> {silentCount} agent silent
                      </>
                    )}
                  </span>
                </h2>
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-7 px-2 gap-1 text-xs"
                  onClick={() => refetchConnected()}
                  disabled={connectedLoading}
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${connectedLoading ? 'animate-spin' : ''}`} />
                  Refresh
                </Button>
              </div>

              {connectedLoading ? (
                <div className="text-sm text-muted-foreground py-4 text-center">Loading…</div>
              ) : connected.length === 0 ? (
                <div className="rounded-md border border-dashed py-8 text-center text-sm text-muted-foreground space-y-1">
                  <Monitor className="h-6 w-6 mx-auto opacity-30" />
                  <p>No enrolled clients reachable.</p>
                  <p className="text-xs">A device appears here when its agent has checked in recently, or hbbs has its RustDesk registered. Neither means a session would connect.</p>
                </div>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3">
                  {connected.map((ep) => {
                    const epId = ep.id as string;
                    const node = ep.rustdeskNode as { rustdeskId?: string; lastSeenAt?: string } | null;
                    const customer = ep.customer as { name: string } | null;
                    const lastSeen = ep.lastSeenAt as string | null;
                    const st = deviceStatus(ep);
                    const border = st.tone === 'online'
                      ? 'border-status-success-base/40'
                      : st.tone === 'degraded' ? 'border-status-warning-base/40' : '';
                    return (
                      <Card key={epId} className={`flex flex-col ${border}`} data-status={st.tone}>
                        <CardHeader className="pb-2 pt-3 px-4">
                          <CardTitle className="text-sm flex items-center justify-between gap-2">
                            <span className="truncate">
                              <Link href={`/endpoints/${epId}`} className="hover:underline">
                                {ep.name as string}
                              </Link>
                            </span>
                            <span className={`flex-none w-2 h-2 rounded-full ${STATUS_DOT[st.tone]}`} title={st.label} />
                          </CardTitle>
                        </CardHeader>
                        <CardContent className="px-4 pb-3 pt-0 flex flex-col gap-2">
                          {ep.hostname ? (
                            <p className="text-xs text-muted-foreground font-mono truncate">{ep.hostname as string}</p>
                          ) : null}
                          {customer && (
                            <p className="text-xs text-muted-foreground truncate">{customer.name}</p>
                          )}
                          {st.tone !== 'online' && (
                            <p className="text-xs text-status-warning" title={st.detail ?? undefined}>{st.label}</p>
                          )}
                          <p className="text-xs text-muted-foreground" title={lastSeen ? formatDate(lastSeen) : undefined}>
                            Agent last checked in {ago(lastSeen)}
                          </p>
                          {canConnect && node?.rustdeskId && (
                            <Button
                              size="sm"
                              className="w-full gap-1.5"
                              onClick={() => connectMutation.mutate(epId)}
                              disabled={connectMutation.isPending}
                            >
                              <PlayCircle className="h-3.5 w-3.5" />
                              Connect
                            </Button>
                          )}
                        </CardContent>
                      </Card>
                    );
                  })}
                </div>
              )}
            </div>

            {activeSessions.length === 0 && connected.length === 0 && !connectedLoading && (
              <div className="rounded-md border border-dashed py-12 text-center text-sm text-muted-foreground space-y-2">
                <Wifi className="h-8 w-8 mx-auto opacity-30" />
                <p>No open sessions and no reachable devices.</p>
              </div>
            )}
          </div>
        </TabsContent>

        {/* ─── Session History ─── */}
        <TabsContent value="history" className="mt-4">
          {sessionsLoading ? (
            <div className="text-sm text-muted-foreground">Loading…</div>
          ) : (
            <ScrollRegion label="Sessions" className="rounded-md border bg-background overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b bg-muted/50">
                    <th className="text-left px-4 py-3 font-medium">Device / target</th>
                    <th className="text-left px-4 py-3 font-medium">Started by</th>
                    <th className="text-left px-4 py-3 font-medium">Launched</th>
                    <th className="text-left px-4 py-3 font-medium">Duration</th>
                    <th className="text-left px-4 py-3 font-medium">Status</th>
                    <th className="text-left px-4 py-3 font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {sessions.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="text-center py-8 text-muted-foreground">
                        No sessions yet.
                      </td>
                    </tr>
                  ) : (
                    sessions.map((s) => {
                      const ep = s.endpoint as { id: string; name: string } | null;
                      const tech = s.technician as { email: string } | null;
                      const status = s.status as string;
                      const open = !isTerminalSessionStatus(status);
                      const dur = durationInfo(s);
                      return (
                        <tr key={s.id as string} className="hover:bg-muted/30">
                          <td className="px-4 py-3">
                            {ep ? (
                              <Link href={`/endpoints/${ep.id}`} className="hover:underline font-medium">
                                {ep.name}
                              </Link>
                            ) : (
                              <span className="text-muted-foreground font-mono text-xs">
                                {(s.adHocRustdeskId as string) ?? 'Ad-hoc'}
                              </span>
                            )}
                          </td>
                          <td className="px-4 py-3 text-muted-foreground">{tech?.email ?? '—'}</td>
                          <td className="px-4 py-3 text-muted-foreground text-xs">
                            {formatDate((s.launchRequestedAt as string) ?? (s.createdAt as string))}
                          </td>
                          <td className="px-4 py-3 text-muted-foreground" title={dur.why}>
                            {dur.real ? dur.text : <span className="italic">{dur.text}</span>}
                          </td>
                          <td className="px-4 py-3">
                            <SessionStatusBadge status={status} session={s} />
                          </td>
                          <td className="px-4 py-3">
                            <div className="flex items-center gap-1">
                              <Button
                                variant="ghost"
                                size="sm"
                                className="h-7 px-2 text-xs gap-1"
                                onClick={() => setDetailId(s.id as string)}
                              >
                                <Info className="h-3 w-3" />
                                Details
                              </Button>
                              {canConnect && ep && (
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  className="h-7 px-2 text-xs gap-1"
                                  onClick={() => connectMutation.mutate(ep.id)}
                                  disabled={connectMutation.isPending}
                                >
                                  <PlayCircle className="h-3 w-3" />
                                  Connect
                                </Button>
                              )}
                              {canConnect && open && (
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  className="h-7 px-2 text-xs text-destructive hover:text-destructive gap-1"
                                  onClick={() => cancelMutation.mutate(s.id as string)}
                                  disabled={cancelMutation.isPending}
                                >
                                  <X className="h-3 w-3" />
                                  Cancel
                                </Button>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </ScrollRegion>
          )}
        </TabsContent>
      </Tabs>

      <SessionDetailDialog
        id={detailId}
        onClose={() => setDetailId(null)}
        canChange={canConnect}
        onCancel={(id) => cancelMutation.mutate(id)}
        cancelPending={cancelMutation.isPending}
      />
    </div>
  );
}

function SessionDetailDialog({
  id, onClose, canChange, onCancel, cancelPending,
}: {
  id: string | null;
  onClose: () => void;
  canChange: boolean;
  onCancel: (id: string) => void;
  cancelPending: boolean;
}) {
  const { toast } = useToast();
  const qc = useQueryClient();
  const [completing, setCompleting] = useState(false);
  const [notes, setNotes] = useState('');
  const [disposition, setDisposition] = useState('');
  const [minutes, setMinutes] = useState('');

  const { data: s, isLoading } = useQuery<Row>({
    queryKey: ['session', id],
    queryFn: () => sessionsApi.get(id!).then((r) => r.data?.data),
    enabled: !!id,
    refetchInterval: (q) => (q.state.data && !isTerminalSessionStatus(q.state.data.status as string) ? 10_000 : false),
  });

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['sessions'] });
    qc.invalidateQueries({ queryKey: ['session', id] });
  };

  const completeMutation = useMutation({
    mutationFn: () => {
      const m = minutes.trim() === '' ? undefined : Number(minutes);
      return sessionsApi.complete(id!, {
        ...(notes.trim() ? { notes: notes.trim() } : {}),
        ...(disposition.trim() ? { disposition: disposition.trim() } : {}),
        ...(m !== undefined && Number.isInteger(m) ? { manualWorkMinutes: m } : {}),
      });
    },
    onSuccess: () => {
      toast({ title: 'Session completed', description: 'Recorded in Rem0te. This does not end the RustDesk connection on the device; close it in RustDesk, or use Unlock remote desktop.' });
      setCompleting(false);
      setNotes(''); setDisposition(''); setMinutes('');
      refresh();
    },
    onError: (e: unknown) => {
      toast({ title: 'Could not complete session', description: apiMessage(e, 'Failed to complete session'), variant: 'destructive' });
      refresh();
    },
  });

  // A technician's own report. Recorded as theirs, never as the computer's.
  // 0.171 (§161): "It failed" asks why, from the API's closed list.
  const [failing, setFailing] = useState(false);
  const [failReason, setFailReason] = useState<string>('');
  const reportMutation = useMutation({
    mutationFn: (event: 'connected' | 'failed') => sessionsApi.report(id!, event, event === 'failed' && failReason ? failReason : undefined),
    onSuccess: (_r, event) => {
      toast({ title: event === 'connected' ? 'Recorded: you reported connected' : 'Recorded: you reported it failed' });
      setFailing(false); setFailReason('');
      refresh();
    },
    onError: (e: unknown) => {
      toast({ title: 'Not recorded', description: apiMessage(e, 'Failed to record'), variant: 'destructive' });
      refresh();
    },
  });

  const minutesValid = minutes.trim() === '' || (/^\d+$/.test(minutes.trim()) && Number(minutes) <= 1440);
  const status = (s?.status as string) ?? '';
  const open = !!s && !isTerminalSessionStatus(status);
  const events = (s?.events as Row[] | undefined) ?? [];
  const ep = s?.endpoint as { id: string; name: string; hostname?: string | null } | null | undefined;
  const tech = s?.technician as { email: string; firstName?: string | null; lastName?: string | null } | null | undefined;
  const dur = s ? durationInfo(s) : null;

  return (
    <Dialog open={!!id} onOpenChange={(o) => { if (!o) { setCompleting(false); onClose(); } }}>
      <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 flex-wrap">
            Session
            {s && <SessionStatusBadge status={status} session={s} />}
          </DialogTitle>
          <DialogDescription>
            {ep ? ep.name : (s?.adHocRustdeskId as string | undefined) ? `Quick Connect · ${s?.adHocRustdeskId as string}` : ' '}
          </DialogDescription>
        </DialogHeader>

        {isLoading || !s ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : (
          <div className="space-y-5 text-sm">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-2">
              <Field label="Technician">{tech ? ([tech.firstName, tech.lastName].filter(Boolean).join(' ') || tech.email) : '—'}</Field>
              <Field label="Contact">{(s.contactName as string) || '—'}</Field>
              <Field label="Last signal">{s.lastSignalAt ? formatDate(s.lastSignalAt as string) : 'none'}</Field>
              <Field label="Duration">
                {dur?.real ? dur.text : <span className="italic text-muted-foreground">Unknown</span>}
              </Field>
              {typeof s.manualWorkMinutes === 'number' && (
                <Field label="Work time (entered)">{`${s.manualWorkMinutes as number} min`}</Field>
              )}
              {!!s.disposition && <Field label="Disposition">{s.disposition as string}</Field>}
            </div>

            <SessionStages session={s} />

            {!!s.timeline && <ConnectTimelineNotes t={s.timeline as ConnectTimelineView} />}

            {dur && !dur.real && dur.why && (
              <p className="text-xs text-muted-foreground rounded-md border bg-muted/40 px-3 py-2">
                Duration unknown: {dur.why}
              </p>
            )}

            {!!s.notes && (
              <div className="space-y-1">
                <p className="text-xs font-medium text-muted-foreground">Notes</p>
                <p className="whitespace-pre-wrap">{s.notes as string}</p>
              </div>
            )}

            <div className="space-y-2">
              <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Timeline</p>
              {events.length === 0 ? (
                <p className="text-muted-foreground text-xs">No events recorded.</p>
              ) : (
                <ol className="relative border-l pl-4 space-y-3">
                  {events.map((e) => {
                    const name = e.event as string;
                    const at = (e.occurredAt as string | null) ?? (e.timestamp as string);
                    const src = e.source as string | null;
                    const applied = e.applied !== false;
                    return (
                      <li key={e.id as string} className="relative">
                        <span
                          className={`absolute -left-[21px] top-1.5 h-2.5 w-2.5 rounded-full border-2 border-background ${applied ? 'bg-primary' : 'bg-muted-foreground/40'}`}
                          aria-hidden="true"
                        />
                        <p className={applied ? '' : 'text-muted-foreground'}>
                          {EVENT_LABEL[name] ?? name}
                        </p>
                        <p className="text-xs text-muted-foreground">
                          {formatDate(at)}
                          {src ? ` · from ${SOURCE_LABEL[src] ?? src}` : ''}
                          {!applied ? ' · recorded, changed nothing' : ''}
                        </p>
                      </li>
                    );
                  })}
                </ol>
              )}
            </div>

            {open && canChange && completing && (
              <div className="space-y-3 rounded-md border p-3">
                <p className="text-xs text-muted-foreground">
                  Completing records your close-out. It does not measure a duration.
                </p>
                <div className="space-y-1.5">
                  <Label htmlFor="s-notes">Notes</Label>
                  <Textarea id="s-notes" rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} />
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1.5">
                    <Label htmlFor="s-disp">Disposition</Label>
                    <Input id="s-disp" placeholder="e.g. Resolved" value={disposition} onChange={(e) => setDisposition(e.target.value)} />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="s-min">Work time (minutes)</Label>
                    <Input id="s-min" inputMode="numeric" value={minutes} onChange={(e) => setMinutes(e.target.value)} />
                    {!minutesValid && <p className="text-xs text-destructive">Whole minutes, 0 to 1440.</p>}
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {s && open && canChange && (
          <DialogFooter className="flex-wrap gap-2 sm:justify-between">
            {completing ? (
              <>
                <Button variant="outline" onClick={() => setCompleting(false)} disabled={completeMutation.isPending}>Back</Button>
                <Button onClick={() => completeMutation.mutate()} disabled={!minutesValid || completeMutation.isPending}>
                  {completeMutation.isPending ? 'Saving…' : 'Complete session'}
                </Button>
              </>
            ) : (
              <>
                <div className="flex flex-wrap gap-2">
                  {status !== 'SESSION_STARTED' && (
                    <Button variant="outline" size="sm" onClick={() => reportMutation.mutate('connected')} disabled={reportMutation.isPending}>
                      I&apos;m connected
                    </Button>
                  )}
                  {failing ? (
                    <div className="flex flex-wrap items-center gap-2" data-testid="fail-reason">
                      <Label htmlFor="s-fail-reason" className="text-xs">What went wrong?</Label>
                      <select id="s-fail-reason" className="h-8 rounded-md border border-input bg-background px-2 text-xs"
                        value={failReason} onChange={(e) => setFailReason(e.target.value)}>
                        <option value="">Not sure</option>
                        {TECHNICIAN_FAILURE_REASONS.map((r) => <option key={r} value={r}>{TECHNICIAN_FAILURE_LABEL[r]}</option>)}
                      </select>
                      <Button variant="outline" size="sm" onClick={() => reportMutation.mutate('failed')} disabled={reportMutation.isPending}>Record failure</Button>
                      <Button variant="ghost" size="sm" onClick={() => { setFailing(false); setFailReason(''); }}>Back</Button>
                    </div>
                  ) : (
                    <Button variant="outline" size="sm" onClick={() => setFailing(true)} disabled={reportMutation.isPending}>
                      It failed
                    </Button>
                  )}
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button
                    variant="ghost"
                    size="sm"
                    className="text-destructive hover:text-destructive"
                    onClick={() => onCancel(id!)}
                    disabled={cancelPending}
                  >
                    <X className="h-3.5 w-3.5 mr-1" />
                    Cancel session
                  </Button>
                  <Button size="sm" onClick={() => setCompleting(true)}>
                    <CheckCircle className="h-3.5 w-3.5 mr-1" />
                    Complete…
                  </Button>
                </div>
              </>
            )}
          </DialogFooter>
        )}
      </DialogContent>
    </Dialog>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-4 sm:block">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="text-right sm:text-left">{children}</p>
    </div>
  );
}
