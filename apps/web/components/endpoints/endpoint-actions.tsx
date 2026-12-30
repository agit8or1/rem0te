'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { actionsApi, api, templatesApi } from '@/lib/api-client';
import { JobOutcomes, TemplatePreviewView, type TemplatePreview } from '@/components/automation/template-preview';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { DIRECT_REQUEST_NOTE, DIRECT_TOAST, directApproved, oldAgentRefusal } from '@/lib/direct-mode';
import { RestartOptions, defaultRestart, restartAtBody, restartParams, type RestartValue } from '@/components/endpoints/restart-options';
import { AlertTriangle, ExternalLink, Loader2, RefreshCw, Repeat2, ShieldCheck, Undo2, Wrench } from 'lucide-react';
import { ROLLBACK_LABEL, type ActionNote } from '@/lib/device-tools';
import { tallyProblems, tallyText, type TargetTally } from '@/lib/action-notes';

/**
 * Approved catalog actions on one computer (v0.26).
 *
 * This page can REQUEST an action and show where it stands. It cannot approve
 * one: approval is a passkey quorum on the approval signer, a separate process
 * on its own origin, and the agent on the computer checks that signature with
 * a key from the offline-rooted update chain. The "Open approval page" link
 * goes there; nothing on this page can stand in for it.
 *
 * Results say what the agent observed and nothing more — a running Print
 * Spooler is not a printed document, a scheduled restart is not a restart.
 *
 * 0.32: every direct catalog action is offered here (start the spooler, and
 * the maintenance actions: restart an allowlisted service, schedule or cancel
 * a restart, collect logs). Parameters are only ever one of the values the
 * catalog lists; the server and the agent check them again.
 *
 * 0.34: script runs (windows.script.run) are requested from an approved
 * version in the script library, not here, but appear in this history with
 * the script's name, exit code and its redacted output.
 */

interface CatalogAction {
  id: string; version: number; title: string; description: string; warnings: string[]; verification: string; doesNotProve: string[];
  direct: boolean; acknowledge: string; maxWindowHours: number; workstationRisk: 'low' | 'high';
  /** 0.256 (§258): which agent runs it. */
  platform?: 'windows' | 'linux';
  choice: { field: string; label: string; options: { value: string | number; label: string }[] } | null;
  requiresCapability: string | null;
  /** 0.79 (§89): how it is undone and whether a second run is harmless. */
  rollback: ActionNote['rollback']; repeat: ActionNote['repeat'];
}
type LogSection = { source: string; text: string; truncated: boolean; note?: string };
interface Job {
  id: string; status: string; statusReason: string | null;
  action: { id: string; version: number; title: string; warnings: string[]; rollback?: ActionNote['rollback'] | null; repeat?: ActionNote['repeat'] | null };
  params?: { service?: unknown; delayMinutes?: unknown; onlyIfRequired?: unknown; ignoreRemoteSession?: unknown; categories?: unknown } | null;
  reason: string; origin: string; via: string; ticketRef: string | null; requestedById: string;
  risk: 'low' | 'high'; approvalsRequired: number; customerSignoff: boolean;
  /** 0.40: signed at the request, in direct mode. */
  direct?: boolean; requestedByName?: string | null;
  window: { notBefore: string; notAfter: string }; digest: string; approvalUrl: string;
  approvers: { name: string; role: string; at: string }[] | null;
  dispatchedAt: string | null; deliveries: number; outcome: string | null;
  result: { observed?: Record<string, string>; detail?: string; reason?: string } | null; resultAt: string | null;
  reconciled: { at: string; byId: string; note: string } | null;
  /** 0.280 (§287): a ClientSt0r request's recovery verification: did the alert it named clear, by the monitor. */
  recovery?: { verification: 'pending' | 'verified' | 'unresolved' | 'unavailable'; reason: string | null; alertId: string | null; verifyBy: string | null; checkedAt: string | null } | null;
  createdAt: string;
  /** 0.116 (§110): retries the approvers allowed, or which retry this job is. */
  retry?: { max: number; withinHours: number } | null;
  retryOf?: { jobId: string; attempt: number } | null;
  // 0.34: a script run names its script; each target carries its output (or that it was pruned).
  script?: { name: string; version: number; scriptId: string; versionId: string; contentSha256: string };
  // v0.27: one plan can name several computers (a patch ring). From one
  // computer's page the list carries that computer's row only, plus ringSize.
  deploymentId: string | null; ring: number | null; ringSize?: number;
  /** 0.79: how every computer of the plan stands, counted (only when it names more than one). */
  ringTally?: TargetTally;
  targets: { endpointId: string; hostname: string | null; status: string; statusReason: string | null; outcome: string | null;
    result: JobResult | null; reconciled: { at: string; note: string } | null; scriptOutput?: ScriptOutput | { pruned: true } | null;
    retry?: { state: 'claimed' | 'requested' | 'refused' | 'exhausted'; jobId: string | null; note: string | null; at: string } | null }[];
}
type JobResult = {
  observed?: Record<string, string>; detail?: string; reason?: string;
  updates?: { updateId: string; kb?: string; state: string; reason?: string; hresult?: string }[];
  logs?: LogSection[]; logsWithheld?: string;
  /** 0.256 (§258): linux.health.check's facts; null is unknown, never fine. */
  linuxHealth?: LinuxHealth;
};
type ScriptOutput = {
  exitCode: number | null; timedOut: boolean; durationMs: number | null; stdout: string; stderr: string;
  stdoutBytes: number; stderrBytes: number; stdoutTruncated: boolean; stderrTruncated: boolean; recordedAt: string;
};
const UPDATE_ACTION = 'windows.update.install';
const SCRIPT_ACTION = 'windows.script.run';
/** The Print Spooler start has one fixed parameter value; no choice is offered. */
const FIXED_PARAMS: Record<string, Record<string, unknown>> = { 'windows.service.start': { service: 'Spooler' } };
/**
 * 0.293 (§300): windows.disk.cleanup's closed categories, in the order a plan
 * lists them (DISK_CLEANUP_CATEGORIES on the server, CleanupCategories on the
 * agent; both refuse anything else).
 */
const DISK_ACTION = 'windows.disk.cleanup';
const DISK_CATEGORIES = [
  { value: 'temp', label: 'Windows temporary files older than 7 days' },
  { value: 'windows_update_cache', label: 'Windows Update download cache (the service is stopped and started again)' },
  { value: 'recycle_bin', label: 'Recycle bin items deleted more than 7 days ago (system drive)' },
  { value: 'delivery_optimization', label: 'Delivery Optimization cache' },
] as const;
const PLACEHOLDER: Record<string, string> = {
  'windows.service.start': 'e.g. Ticket 42: nothing prints, the spooler is stopped',
  'windows.service.restart': 'e.g. Ticket 51: Windows Update is stuck at 0%',
  'windows.reboot.schedule': 'e.g. Ticket 8: updates installed, a restart is pending',
  'windows.reboot.cancel': 'e.g. Ticket 8: the user asked to restart tonight instead',
  'windows.logs.collect': 'e.g. Ticket 60: random freezes since Monday',
  [DISK_ACTION]: 'e.g. Ticket 77: drive C: has less than 2 GB free',
};
const LOG_LABEL: Record<string, string> = {
  system_errors: 'System log: Critical and Error events, last 24 hours',
  application_errors: 'Application log: Critical and Error events, last 24 hours',
  agent_journal: 'Agent: approved-action journal',
  agent_log: 'Agent: its own log',
  rustdesk_log: 'RustDesk service log',
};

/** What the person reconciling an uncertain outcome checks for, per action. */
function reconcileFor(actionId: string, observed?: Record<string, string>) {
  switch (actionId) {
    case UPDATE_ACTION:
      return { label: 'Found the updates', choices: ['installed', 'not_installed', 'other'] as const,
        text: 'The outcome is uncertain — the device may or may not have installed these updates. It will not run this again. Check Settings › Windows Update › Update history on the device, then record what you found; the deployment does not move on until you do.' };
    case 'windows.service.restart':
      return { label: `Found ${observed?.service ?? 'the service'}`, choices: ['running', 'stopped', 'other'] as const,
        text: 'The outcome is uncertain — the device may have stopped the service and not started it again. It will not run this again. Check the service on the device, then record what you found; no new restart request is accepted until you do.' };
    case 'windows.reboot.schedule':
    case 'windows.reboot.cancel':
      return { label: 'Found', choices: ['restart_scheduled', 'no_restart_scheduled', 'other'] as const,
        text: 'The outcome is uncertain — Windows may or may not have a restart pending. It will not run this again. Check the device (a restart warning on screen, or ask the person there), then record what you found; no new request for this action is accepted until you do.' };
    case SCRIPT_ACTION:
      return { label: 'Found', choices: ['other'] as const,
        text: 'The outcome is uncertain — the agent stopped while the script was running, so it may have done part of its work, and its output was not kept. It will not run this again. Check the device for what the script changes, then record what you found; no new run of a script on this device is accepted until you do.' };
    case DISK_ACTION:
      return { label: 'Found', choices: ['other'] as const,
        text: 'The outcome is uncertain — the agent stopped while cleaning up, so some files in the chosen categories may have been removed, and the Windows Update service may still be stopped. It will not run this again. Check the device (the Windows Update service in particular), then record what you found; no new cleanup is accepted until you do.' };
    case 'windows.logs.collect':
      return { label: 'Found', choices: ['other'] as const,
        text: 'The outcome is uncertain — the agent stopped while collecting. Nothing was changed on the device. Record that you have seen this; no new collection is accepted until you do.' };
    default:
      return { label: 'Found the spooler', choices: ['running', 'stopped', 'other'] as const,
        text: 'The outcome is uncertain — the device may or may not have started the spooler. It will not run this again. Check the device, then record what you found; no new request is accepted until you do.' };
  }
}

/** What a reported result does not show, per action. */
const RESULT_CAVEAT: Record<string, string> = {
  [UPDATE_ACTION]: '. An install is confirmed only by a later scan; see the deployment.',
  'windows.service.start': '. This shows the service state only, not that anything printed.',
  'windows.service.restart': '. This shows the service state only, not that whatever was failing now works.',
  'windows.reboot.schedule': '. This shows that Windows accepted the restart, not that the device restarted; a new boot time in the inventory shows that.',
  'windows.reboot.cancel': '. This shows what Windows answered when asked to cancel.',
  'windows.logs.collect': '. Redacted on the device and again on receipt.',
  [DISK_ACTION]: '. This shows what the device removed and the free space it measured, not that the space stays free.',
  [SCRIPT_ACTION]: '. An exit code is what the script returned, not proof that it did what it says.',
};

const STATUS: Record<string, { label: string; variant: 'default' | 'secondary' | 'destructive' | 'outline' | 'success' | 'warning' }> = {
  AWAITING_APPROVAL: { label: 'Pending approval', variant: 'warning' },
  APPROVED: { label: 'Approved — waiting for the device', variant: 'secondary' },
  DISPATCHED: { label: 'Delivered — waiting for its result', variant: 'secondary' },
  SUCCEEDED: { label: 'Succeeded', variant: 'success' },
  FAILED: { label: 'Failed', variant: 'destructive' },
  REFUSED_BY_ENDPOINT: { label: 'Refused by the device', variant: 'destructive' },
  NOT_EXECUTED: { label: 'Not executed', variant: 'outline' },
  UNKNOWN: { label: 'Outcome uncertain', variant: 'destructive' },
  REJECTED: { label: 'Rejected', variant: 'outline' },
  CANCELED: { label: 'Canceled', variant: 'outline' },
  EXPIRED: { label: 'Expired', variant: 'outline' },
};

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

export function EndpointActions({ endpointId, isOnline, unavailableReason, agentActions = [], initialAction, linux = false }: {
  endpointId: string; isOnline: boolean;
  /** 0.256 (§258): a Linux device: only the Linux management worker's actions are offered. */
  linux?: boolean;
  /** 0.75: the action the Tools panel opened this tab for; it is picked, and the form brought into view. */
  initialAction?: string | null;
  /** Why this computer cannot run any action (0.31, from the device workspace); the server still decides. */
  unavailableReason?: string | null;
  /** What this computer's agent reports it can run, as id@version (0.32: per-action availability). */
  agentActions?: string[];
}) {
  const { toast } = useToast();
  const qc = useQueryClient();
  const [reason, setReason] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  /** 0.116: never ticked by default. */
  const [allowRetry, setAllowRetry] = useState(false);
  const [picked, setPicked] = useState<string | null>(initialAction ?? null);
  const [choice, setChoice] = useState<string>('');
  // 0.54: a restart's time, only-if-required and the RustDesk exception (never ticked by default).
  const [restartOpts, setRestartOpts] = useState<RestartValue>(() => defaultRestart({}));
  // 0.293: disk cleanup's categories; none is ticked by default, so a person chooses what is deleted.
  const [diskCats, setDiskCats] = useState<string[]>([]);

  const { data: catalog } = useQuery({
    queryKey: ['actions-catalog', endpointId],
    queryFn: () => actionsApi.catalog(endpointId).then((r) => r.data.data as { configured: boolean; actions: CatalogAction[]; approval: 'direct' | 'signed' | null; retries?: boolean }),
  });
  // 0.40: the business's approval mode on the signer, read only.
  const directMode = catalog?.approval === 'direct';
  const { data: jobs = [], isLoading } = useQuery({
    queryKey: ['endpoint-actions', endpointId],
    queryFn: () => actionsApi.list(endpointId).then((r) => r.data.data as Job[]),
    refetchInterval: (q) => ((q.state.data as Job[] | undefined)?.some((j) => ['AWAITING_APPROVAL', 'APPROVED', 'DISPATCHED'].includes(j.status)) ? 15_000 : false),
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ['endpoint-actions', endpointId] });

  // Updates are requested through a staged deployment, never one computer at a time from here.
  // 0.256 (§258): the Linux worker's actions on a Linux device, the Windows agent's elsewhere.
  const direct = (catalog?.actions ?? []).filter((a) => a.direct && (a.platform === 'linux') === linux);
  // 0.79: names for the action that undoes another.
  const titles: Record<string, string> = Object.fromEntries((catalog?.actions ?? []).map((a) => [a.id, a.title]));
  const supported = (a: CatalogAction) => agentActions.includes(`${a.id}@${a.version}`);
  const action = direct.find((a) => a.id === picked) ?? direct.find(supported) ?? direct[0];
  // 0.47.1: the service this action names, so its current state can be shown from the latest service list.
  const [svcState, setSvcState] = useState<string | null>(null);
  const [startAnyway, setStartAnyway] = useState(false);
  const choiceValue = action?.choice ? (action.choice.options.find((o) => String(o.value) === choice) ?? action.choice.options[0]) : null;
  const isRestart = action?.id === 'windows.reboot.schedule';
  const params = (a: CatalogAction): Record<string, unknown> =>
    a.id === 'windows.reboot.schedule' ? restartParams(restartOpts)
      : a.id === DISK_ACTION ? { categories: DISK_CATEGORIES.map((c) => c.value).filter((c) => diskCats.includes(c)) }
        : FIXED_PARAMS[a.id] ?? (a.choice && choiceValue ? { [a.choice.field]: choiceValue.value } : {});
  const diskNone = action?.id === DISK_ACTION && diskCats.length === 0;
  const serviceName = action?.id === 'windows.service.start' ? 'Spooler'
    : action?.id === 'windows.service.restart' && choiceValue ? String(choiceValue.value) : null;
  const alreadyRunning = action?.id === 'windows.service.start' && svcState === 'Running';
  const pick = (id: string) => { setPicked(id); setChoice(''); setDiskCats([]); setConfirmed(false); setAllowRetry(false); setPreview(null); };
  // 0.116 (§110): offered only for an action safe to repeat, and only when the signer can hold the allowance.
  const retryOffered = !!catalog?.retries && !!action?.repeat?.safe && action?.id !== 'windows.script.run';
  const request = useMutation({
    mutationFn: () => actionsApi.request(endpointId, {
      actionId: action!.id, version: action!.version, params: params(action!), reason: reason.trim(),
      windowHours: Math.min(4, action!.maxWindowHours ?? 4),
      ...(action!.id === 'windows.reboot.schedule' ? restartAtBody(restartOpts) : {}),
      ...(retryOffered && allowRetry ? { retry: true } : {}),
    }),
    onSuccess: (r) => {
      setReason(''); setConfirmed(false); setAllowRetry(false); refresh(); setRestartOpts(defaultRestart({}));
      const j = r.data?.data as Job | undefined;
      toast(j?.direct ? { title: 'Approved automatically', description: DIRECT_TOAST } : { title: 'Requested', description: 'Nothing runs until the approvers authorize it on the approval page.' });
    },
    onError: (e) => toast({ title: 'Not requested', description: apiMessage(e, 'The request was refused.'), variant: 'destructive' }),
  });
  // 0.172 (§162): the same request, previewed: createPlan's own checks, run as you, writing nothing.
  const [preview, setPreview] = useState<TemplatePreview | null>(null);
  const previewMut = useMutation({
    mutationFn: () => templatesApi.preview({ actionId: action!.id, version: action!.version, endpointIds: [endpointId], params: params(action!) }).then((r) => r.data.data as TemplatePreview),
    onSuccess: (d) => setPreview(d),
    onError: (e) => toast({ title: 'No preview', description: apiMessage(e, 'The preview was refused.'), variant: 'destructive' }),
  });
  const cancel = useMutation({
    mutationFn: (id: string) => actionsApi.cancel(id),
    onSuccess: refresh,
    onError: (e) => toast({ title: 'Not canceled', description: apiMessage(e, 'Could not cancel.'), variant: 'destructive' }),
  });

  // 0.75: opened from the Tools panel: bring the chosen action's button into view and focus it.
  const loaded = !!catalog;
  useEffect(() => {
    if (!initialAction || !loaded) return;
    const el = document.querySelector<HTMLElement>(`[data-testid="pick-${CSS.escape(initialAction)}"]`);
    el?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    el?.focus({ preventScroll: true });
  }, [initialAction, loaded]);

  if (catalog && !catalog.configured) {
    return (
      <Card>
        <CardHeader className="pb-3"><CardTitle className="text-sm flex items-center gap-2"><Wrench className="h-4 w-4" />Approved actions</CardTitle></CardHeader>
        <CardContent className="text-sm text-muted-foreground space-y-3">
          <p>Not available on this server: no approval signer is configured. See <Link className="underline" href="/docs/approved-actions">Approved actions</Link>.</p>
          {/* 0.79: what each action would do, and earlier jobs, stay readable: nothing here can request one. */}
          {direct.length > 0 && (
            <details data-testid="action-notes-unconfigured">
              <summary className="cursor-pointer text-xs">How each action is undone, and whether it is safe to repeat</summary>
              <div className="mt-2 space-y-2">
                {direct.map((a) => (
                  <div key={a.id} className="space-y-1">
                    <p className="text-xs font-medium text-foreground">{a.title}</p>
                    {a.rollback && a.repeat && <NoteView note={{ rollback: a.rollback, repeat: a.repeat }} titles={titles} testId="action-note" />}
                  </div>
                ))}
              </div>
            </details>
          )}
          {jobs.length > 0 && (
            <div className="space-y-3 text-foreground">
              <p className="text-xs font-medium">History</p>
              {jobs.map((j) => <JobRow key={j.id} job={j} titles={titles} onCancel={() => cancel.mutate(j.id)} onChanged={refresh} />)}
            </div>
          )}
        </CardContent>
      </Card>
    );
  }

  // The server allows one open request per action per computer.
  const pending = action && jobs.find((j) => j.action.id === action.id && (['AWAITING_APPROVAL', 'APPROVED', 'DISPATCHED'].includes(j.status) || (j.status === 'UNKNOWN' && !j.reconciled)));
  const notSupported = action && !unavailableReason && !supported(action)
    ? 'This device’s agent does not report support for this action. The maintenance actions need a signed agent from 0.32 on; let it update first.'
    : null;
  const blocked = unavailableReason ?? notSupported;

  return (
    <div className="space-y-4">
      {action && (
        <Card>
          <CardHeader className="pb-3 space-y-2">
            <CardTitle className="text-sm flex items-center gap-2"><Wrench className="h-4 w-4" />Run an approved action</CardTitle>
            <div className="flex flex-wrap gap-1.5" role="radiogroup" aria-label="Action" data-testid="action-picker">
              {direct.map((a) => (
                <Button key={a.id} size="sm" variant={a.id === action.id ? 'default' : 'outline'} role="radio" aria-checked={a.id === action.id}
                  onClick={() => pick(a.id)} data-testid={`pick-${a.id}`}>
                  {a.title}{!supported(a) && <span className="ml-1 text-xs opacity-70">(not on this agent)</span>}
                </Button>
              ))}
            </div>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <p className="font-medium">{action.title}</p>
            <p className="text-muted-foreground">{action.description}</p>
            <div className="rounded-md border border-status-warning-base/40 bg-status-warning-soft p-3 space-y-1">
              {action.warnings.map((w) => (
                <p key={w} className="flex gap-2 text-xs"><AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5 text-status-warning" />{w}</p>
              ))}
            </div>
            <p className="text-xs text-muted-foreground">
              {action.verification} It does not show {action.doesNotProve.join(', ')}.
            </p>
            {action.rollback && action.repeat && <NoteView note={{ rollback: action.rollback, repeat: action.repeat }} titles={titles} testId="action-note" />}
            {directMode ? (
              <p className="text-xs text-muted-foreground flex gap-2" data-testid="direct-mode-note">
                <ShieldCheck className="h-3.5 w-3.5 shrink-0 mt-0.5" />
                {DIRECT_REQUEST_NOTE}
              </p>
            ) : (
            <p className="text-xs text-muted-foreground flex gap-2">
              <ShieldCheck className="h-3.5 w-3.5 shrink-0 mt-0.5" />
              Requesting runs nothing. People on the approval roster authorize the exact plan with a passkey on the approval page — {action.workstationRisk === 'high'
                ? 'this action always needs two different approvers, whatever the device'
                : 'one for a standard workstation, two for anything else'}, plus the customer where their policy requires it. You cannot approve your own request.
            </p>
            )}
            {action.requiresCapability && (
              <p className="text-xs text-muted-foreground">Requesting this, and reading what it collects, also needs permission to read this device’s event logs ({action.requiresCapability}).</p>
            )}
            {serviceName && <ServiceNow endpointId={endpointId} service={serviceName} onState={setSvcState} />}
            {pending ? (
              <p className="text-xs">An earlier request for this action is {STATUS[pending.status]?.label.toLowerCase() ?? pending.status}; resolve it before asking again.</p>
            ) : alreadyRunning && !startAnyway ? (
              <div className="rounded-md border bg-muted/40 p-2 text-xs space-y-1" data-testid="action-already-running">
                <p><strong>Nothing to do:</strong> the latest service list shows {serviceName} is already running.</p>
                <p className="text-muted-foreground">If you think it has stopped since, refresh the service list above, or <button type="button" className="underline" onClick={() => setStartAnyway(true)}>start it anyway</button> (the device checks again and changes nothing if it is running).</p>
              </div>
            ) : blocked ? (
              <p className="rounded-md border bg-muted/40 p-2 text-xs" data-testid="action-unavailable">
                <strong>Cannot be requested for this device:</strong> {blocked}
              </p>
            ) : (
              <>
                {isRestart && <RestartOptions id="action-restart" value={restartOpts} onChange={(v) => { setRestartOpts(v); setConfirmed(false); }} zones={{}} />}
                {action.id === DISK_ACTION && (
                  <fieldset className="space-y-1" data-testid="action-disk-categories">
                    <legend className="text-xs font-medium">What to clean up (nothing in anyone&apos;s documents is ever read or deleted)</legend>
                    {DISK_CATEGORIES.map((c) => (
                      <label key={c.value} className="flex items-start gap-2 text-xs">
                        <input type="checkbox" className="mt-0.5" checked={diskCats.includes(c.value)} data-testid={`action-disk-${c.value}`}
                          onChange={(e) => { setDiskCats((cur) => (e.target.checked ? [...cur, c.value] : cur.filter((x) => x !== c.value))); setConfirmed(false); }} />
                        <span>{c.label}</span>
                      </label>
                    ))}
                  </fieldset>
                )}
                {!isRestart && action.choice && choiceValue && (
                  <div className="space-y-1">
                    <Label htmlFor="action-choice" className="text-xs">{action.choice.label}</Label>
                    <select id="action-choice" data-testid="action-choice" className="block h-8 rounded-md border bg-background px-2 text-xs"
                      value={String(choiceValue.value)} onChange={(e) => { setChoice(e.target.value); setConfirmed(false); }}>
                      {action.choice.options.map((o) => <option key={String(o.value)} value={String(o.value)}>{o.label}</option>)}
                    </select>
                  </div>
                )}
                <div className="space-y-1">
                  <Label htmlFor="action-reason" className="text-xs">{directMode ? 'Why (recorded in the audit log)' : 'Why (shown to the approvers)'}</Label>
                  <Textarea id="action-reason" rows={2} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} placeholder={PLACEHOLDER[action.id] ?? 'e.g. Ticket 42: what is wrong'} />
                </div>
                {retryOffered && (
                  <label className="flex items-start gap-2 text-xs" data-testid="action-retry">
                    <input type="checkbox" className="mt-0.5" checked={allowRetry} onChange={(e) => setAllowRetry(e.target.checked)} data-testid="action-retry-box" />
                    <span>
                      <strong className="font-medium">Retry up to 2 times if it fails for a passing reason</strong>
                      <span className="block text-muted-foreground">
                        A passing reason is: it never reached the device, its window closed first, a technician was connected through RustDesk, or a download failed.
                        Each retry is this same request on this device, within 24 hours, {directMode ? 'signed automatically' : 'signed with the approval given now, so the approvers see this on the approval page'}. Anything else is never retried.
                      </span>
                    </span>
                  </label>
                )}
                <label className="flex items-start gap-2 text-xs">
                  <input type="checkbox" className="mt-0.5" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
                  {action.acknowledge}
                </label>
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" variant="outline" disabled={previewMut.isPending} onClick={() => previewMut.mutate()} data-testid="action-preview">
                    {previewMut.isPending && <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" />}Preview
                  </Button>
                  <Button size="sm" disabled={!confirmed || reason.trim().length < 3 || diskNone || request.isPending} onClick={() => request.mutate()}>
                    {request.isPending && <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" />}{directMode ? 'Run it' : 'Request approval'}
                  </Button>
                </div>
                {preview && <TemplatePreviewView data={preview} testId="action-preview-result" />}
                {action.maxWindowHours < 4 && !directMode && <p className="text-xs text-muted-foreground">An approved plan for this action is valid for {action.maxWindowHours} hour{action.maxWindowHours === 1 ? '' : 's'} only: approve it promptly, or it expires unrun.</p>}
                {!isOnline && <p className="text-xs text-muted-foreground">This device is offline. An approved plan waits for it until its window closes, then expires unrun.</p>}
              </>
            )}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader className="pb-3"><CardTitle className="text-sm">History</CardTitle></CardHeader>
        <CardContent className="space-y-3 text-sm">
          {isLoading ? <p className="text-muted-foreground">Loading…</p> : jobs.length === 0 ? <p className="text-muted-foreground">No actions have been requested on this device.</p> : jobs.map((j) => (
            <JobRow key={j.id} job={j} titles={titles} onCancel={() => cancel.mutate(j.id)} onChanged={refresh} />
          ))}
        </CardContent>
      </Card>
    </div>
  );
}

/**
 * 0.79 (§89): how an action is undone and whether a second run is harmless,
 * from the catalog the server serves. Before a request, and on every job.
 */
/** 0.116: what became of a finished target that could have been retried, in words. */
function retryStateText(r: NonNullable<Job['targets'][number]['retry']>): string {
  switch (r.state) {
    case 'claimed': return 'Asking for a retry now.';
    case 'requested': return `Retried: ${r.note ?? 'a new request was made'} (see the newer request above).`;
    case 'refused': return `Not retried: ${r.note ?? 'the retry was refused'}.`;
    case 'exhausted': return `Not retried: ${r.note ?? 'no retries left'}.`;
  }
}

function NoteView({ note, titles, testId, compact = false }: { note: ActionNote; titles: Record<string, string>; testId: string; compact?: boolean }) {
  const via = note.rollback.kind === 'inverse' && note.rollback.via ? titles[note.rollback.via] ?? note.rollback.via : null;
  return (
    <div className={compact ? 'space-y-0.5 text-xs text-muted-foreground' : 'rounded-md border bg-muted/30 p-2 space-y-1 text-xs'} data-testid={testId}
      data-rollback={note.rollback.kind} data-repeat={note.repeat.safe ? 'safe' : 'unsafe'}>
      <p className="flex gap-2"><Undo2 className="h-3.5 w-3.5 shrink-0 mt-0.5" aria-hidden="true" />
        <span><strong className={compact ? 'font-medium' : ''}>{ROLLBACK_LABEL[note.rollback.kind]}{via ? `: ${via}` : ''}.</strong> {note.rollback.how}</span></p>
      <p className="flex gap-2"><Repeat2 className="h-3.5 w-3.5 shrink-0 mt-0.5" aria-hidden="true" />
        <span><strong className={compact ? 'font-medium' : ''}>{note.repeat.safe ? 'Safe to repeat.' : 'Not safe to repeat.'}</strong> {note.repeat.why}</span></p>
    </div>
  );
}

function JobRow({ job: j, titles, onCancel, onChanged }: { job: Job; titles: Record<string, string>; onCancel: () => void; onChanged: () => void }) {
  const { toast } = useToast();
  const isUpdate = j.action.id === UPDATE_ACTION;
  const rec = reconcileFor(j.action.id, ((j.targets?.[0]?.result ?? j.result) as JobResult | null)?.observed);
  const choices: readonly ('running' | 'stopped' | 'installed' | 'not_installed' | 'restart_scheduled' | 'no_restart_scheduled' | 'other')[] = rec.choices;
  const [found, setFound] = useState<(typeof choices)[number]>(choices[0]);
  const [note, setNote] = useState('');
  // This computer's row of the plan; for a single-computer plan it is the plan.
  const mine = j.targets?.[0];
  const uncertain = mine ? mine.status === 'UNKNOWN' && !mine.reconciled : j.status === 'UNKNOWN' && !j.reconciled;
  const result = (mine?.result ?? j.result) as JobResult | null;
  const outcome = mine?.outcome ?? j.outcome;
  const reconciled = mine?.reconciled ?? j.reconciled;
  const reconcile = useMutation({
    mutationFn: () => actionsApi.reconcile(j.id, { found, note: note.trim(), ...(mine && j.targets.length >= 1 && (j.ringSize ?? 1) > 1 ? { endpointId: mine.endpointId } : {}) }),
    onSuccess: () => { setNote(''); onChanged(); },
    onError: (e) => toast({ title: 'Not recorded', description: apiMessage(e, 'Could not reconcile.'), variant: 'destructive' }),
  });
  const s = STATUS[j.status] ?? { label: j.status, variant: 'outline' as const };
  // 0.172 (§162): every device of a plan that named several, and what became of each.
  const [showEach, setShowEach] = useState(false);
  return (
    <div className="rounded-md border p-3 space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Badge variant={s.variant}>{s.label}</Badge>
          <span className="text-xs font-medium">{j.action.title}{j.script ? ` · ${j.script.name} v${j.script.version}` : ''}{typeof j.params?.service === 'string' && j.action.id !== 'windows.service.start' ? ` · ${j.params.service}` : ''}{typeof j.params?.delayMinutes === 'number' ? ` · ${j.params.delayMinutes}-minute warning` : ''}{j.params?.onlyIfRequired === true ? ' · only if required' : ''}{j.params?.ignoreRemoteSession === true ? ' · even if a technician is connected through RustDesk' : ''}{Array.isArray(j.params?.categories) ? ` · ${(j.params.categories as unknown[]).map((c) => DISK_CATEGORIES.find((d) => d.value === c)?.value.replace(/_/g, ' ') ?? '?').join(', ')}` : ''}</span>
          <span className="text-xs text-muted-foreground">{formatDate(j.createdAt)}</span>
          {j.origin === 'ai_suggestion' && <Badge variant="outline" className="text-xs">AI suggestion{j.ticketRef ? ` · ${j.ticketRef}` : ''}</Badge>}
          {j.via === 'clientst0r' && <Badge variant="outline" className="text-xs">via ClientSt0r</Badge>}
          {j.deploymentId && (
            <Link href={`/patching/${j.deploymentId}`} className="text-xs underline">
              {j.ring === 0 ? 'Patch canary' : `Patch ring ${j.ring}`}{(j.ringSize ?? 1) > 1 ? ` · ${j.ringSize} devices` : ''}
            </Link>
          )}
        </div>
        <div className="flex gap-2">
          {j.status === 'AWAITING_APPROVAL' && !j.direct && (
            <Button size="sm" variant="outline" asChild>
              <a href={j.approvalUrl} target="_blank" rel="noopener noreferrer"><ExternalLink className="h-3.5 w-3.5 mr-1" />Open approval page</a>
            </Button>
          )}
          {['AWAITING_APPROVAL', 'APPROVED'].includes(j.status) && <Button size="sm" variant="ghost" onClick={onCancel}>Cancel</Button>}
        </div>
      </div>
      <p className="text-xs">{j.reason}</p>
      <p className="text-xs text-muted-foreground">
        {j.risk === 'high' ? 'Higher impact' : 'Standard workstation'} · {j.direct ? 'direct mode' : <>needs {j.approvalsRequired} approver{j.approvalsRequired > 1 ? 's' : ''}{j.customerSignoff ? ' and customer sign-off' : ''}</>} · may run {formatDate(j.window.notBefore)} – {formatDate(j.window.notAfter)}
      </p>
      {j.direct && <p className="text-xs text-muted-foreground" data-testid="direct-approved">{directApproved(j.requestedByName, j.createdAt)}</p>}
      {oldAgentRefusal(j.direct, mine?.statusReason ?? j.statusReason) && <p className="text-xs" data-testid="old-agent-refusal">{oldAgentRefusal(j.direct, mine?.statusReason ?? j.statusReason)}</p>}
      {j.approvers?.length ? <p className="text-xs text-muted-foreground">Approved by {j.approvers.map((a) => `${a.name}${a.role === 'customer' ? ' (customer)' : ''}`).join(', ')}</p> : null}
      {j.retry && <p className="text-xs text-muted-foreground" data-testid="job-retry">Retries allowed: up to {j.retry.max} if it fails for a passing reason, within {j.retry.withinHours} hours of the window closing.</p>}
      {j.retryOf && <p className="text-xs text-muted-foreground" data-testid="job-retry-of">Retry {j.retryOf.attempt} of an earlier request, signed with that request&apos;s approval.</p>}
      {mine?.retry && <p className="text-xs" data-testid="job-retry-state" data-state={mine.retry.state}>{retryStateText(mine.retry)}</p>}
      {j.statusReason && <p className="text-xs text-muted-foreground">Reason: {j.statusReason.replace(/_/g, ' ')}</p>}
      {(j.statusReason === 'revoked' || mine?.statusReason === 'revoked') && <p className="text-xs text-muted-foreground">The script or software entry this runs was revoked after the plan was signed, so it will never run here.</p>}
      {(j.ringSize ?? 1) > 1 && mine && <p className="text-xs text-muted-foreground">This device: {mine.status.toLowerCase().replace(/_/g, ' ')}{mine.statusReason ? ` (${mine.statusReason.replace(/_/g, ' ')})` : ''}</p>}
      {j.ringTally && j.ringTally.total > 1 && (
        <p className="text-xs flex flex-wrap items-center gap-2" data-testid="job-tally" data-partial={j.ringTally.partial ? 'true' : 'false'}>
          {j.ringTally.partial && <Badge variant="warning">Partial</Badge>}
          <span className={tallyProblems(j.ringTally) ? '' : 'text-muted-foreground'}>{tallyText(j.ringTally)}</span>
          {j.deploymentId ? <Link href={`/patching/${j.deploymentId}`} className="underline">Each device</Link>
            : <button type="button" className="underline" onClick={() => setShowEach((v) => !v)} aria-expanded={showEach} data-testid="job-each-device">{showEach ? 'Hide each device' : 'Each device'}</button>}
        </p>
      )}
      {showEach && <JobOutcomes jobId={j.id} />}
      {result && (
        <p className="text-xs">
          Device reported <strong>{outcome?.replace(/_/g, ' ')}</strong>
          {result.reason ? ` (${result.reason.replace(/_/g, ' ')})` : ''}
          {result.observed && !isUpdate ? ` — observed: ${Object.entries(result.observed).map(([k, v]) => `${k} ${v}`).join(', ')}` : ''}
          {RESULT_CAVEAT[j.action.id] ?? '.'}
        </p>
      )}
      {j.recovery && j.status === 'SUCCEEDED' && <RecoveryLine r={j.recovery} />}
      {result?.detail && !isUpdate && <p className="text-xs text-muted-foreground">{result.detail}</p>}
      {result?.logsWithheld && <p className="text-xs text-muted-foreground" data-testid="logs-withheld">{result.logsWithheld}</p>}
      {result?.logs?.length ? (
        <div className="space-y-1" data-testid="collected-logs">
          {result.logs.map((l) => (
            <details key={l.source} className="rounded border">
              <summary className="cursor-pointer px-2 py-1 text-xs">
                {LOG_LABEL[l.source] ?? l.source}
                <span className="text-muted-foreground"> · {l.text.length.toLocaleString()} characters{l.truncated ? ', shortened' : ''}{l.note ? ` · ${l.note}` : ''}</span>
              </summary>
              {l.text ? <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all border-t bg-muted/30 p-2 text-xs leading-snug">{l.text}</pre> : null}
            </details>
          ))}
        </div>
      ) : null}
      {j.action.id === SCRIPT_ACTION && mine?.scriptOutput !== undefined && <ScriptOutputView out={mine.scriptOutput} />}
      {result?.updates?.length ? (
        <ul className="text-xs list-disc pl-5">
          {result.updates.map((u) => <li key={u.updateId}>{u.kb ?? u.updateId}: {u.state.replace(/_/g, ' ')}{u.reason ? ` — ${u.reason}` : ''}{u.hresult && u.state === 'failed' ? ` (${u.hresult})` : ''}</li>)}
        </ul>
      ) : null}
      {result?.linuxHealth ? <LinuxHealthView h={result.linuxHealth} /> : null}
      {j.action.rollback && j.action.repeat && <NoteView note={{ rollback: j.action.rollback, repeat: j.action.repeat }} titles={titles} testId="job-note" compact />}
      <p className="text-xs text-muted-foreground font-mono break-all">plan {j.digest}</p>
      {uncertain && (
        <div className="rounded-md border border-destructive/40 p-2 space-y-2">
          <p className="text-xs">{rec.text}</p>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            {rec.label}
            {choices.map((f) => (
              <label key={f} className="flex items-center gap-1"><input type="radio" name={`found-${j.id}`} checked={found === f} onChange={() => setFound(f)} />{f.replace(/_/g, ' ')}</label>
            ))}
          </div>
          <Textarea rows={2} maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} placeholder="How you checked, e.g. services.msc on FRONTDESK" />
          <Button size="sm" variant="outline" disabled={note.trim().length < 3 || reconcile.isPending} onClick={() => reconcile.mutate()}>Record and reconcile</Button>
        </div>
      )}
      {reconciled && <p className="text-xs text-muted-foreground">Reconciled {formatDate(reconciled.at)}: {reconciled.note}</p>}
    </div>
  );
}

/**
 * 0.280 (§287): whether the problem a ClientSt0r request was raised for
 * cleared. The device's "succeeded" says the action completed; only the
 * monitor clearing the alert is "verified", and an alert still open is
 * "unresolved", never resolved. The words match monitoring/recovery-verify.ts.
 */
const RECOVERY: Record<NonNullable<Job['recovery']>['verification'], { tone: Tone; label: string }> = {
  pending: { tone: 'pending', label: 'Verifying' },
  verified: { tone: 'success', label: 'Recovery verified' },
  unresolved: { tone: 'warning', label: 'Unresolved' },
  unavailable: { tone: 'unknown', label: 'Verification unavailable' },
};
function recoveryText(r: NonNullable<Job['recovery']>): string {
  if (r.verification === 'verified') return 'The monitor cleared the alert after the action.';
  if (r.verification === 'unresolved') return r.checkedAt ? 'The action completed, but the monitor still reported the problem when the verification window closed.' : 'The action completed, but the monitor still reports the problem.';
  if (r.verification === 'pending') return 'Waiting for the monitor to evaluate the alert again.';
  if (r.reason === 'no_alert_named') return 'The request named no open alert on this device, so nothing can confirm the problem cleared.';
  if (r.reason === 'resolved_by_person') return 'A person closed the alert before the monitor confirmed it cleared.';
  if (r.reason === 'not_evaluated') return 'The monitor did not evaluate the alert again in time.';
  return 'The alert is no longer on record.';
}
function RecoveryLine({ r }: { r: NonNullable<Job['recovery']> }) {
  const b = RECOVERY[r.verification];
  return (
    <p className="text-xs flex flex-wrap items-center gap-2" data-testid="job-recovery" data-verification={r.verification}>
      <StatusBadge tone={b.tone} label={b.label} />
      <span className="text-muted-foreground">{recoveryText(r)}</span>
    </p>
  );
}

/** 0.256 (§258): what linux.health.check read, as the worker reported it (actions/linux-worker.ts). */
interface LinuxHealth {
  bootId: string; kernel: string; uptimeSec: number | null;
  root: { path: string; freeBytes: number | null; inodesFree?: number | null } | null;
  var: { path: string; freeBytes: number | null; inodesFree?: number | null } | null;
  pm: string; pmLock: 'free' | 'held' | 'unknown'; pmLocksHeld: string[];
  pmDbOk: boolean | null; pmDbDetail: string;
  autoUpdaters: { name: string; enabled: boolean | null; active: boolean | null }[];
  errors: string[]; checkedAt: string;
}

const yesNo = (v: boolean | null) => (v === null ? 'unknown' : v ? 'yes' : 'no');
const gib = (n: number | null | undefined) => (n === null || n === undefined ? 'unknown' : `${(n / 1024 ** 3).toFixed(1)} GiB`);

function LinuxHealthView({ h }: { h: LinuxHealth }) {
  const fs = (f: LinuxHealth['root']) => (f ? `${gib(f.freeBytes)} free${f.inodesFree === null || f.inodesFree === undefined ? ', inodes unknown' : `, ${f.inodesFree.toLocaleString()} inodes free`}` : 'unknown');
  return (
    <details className="rounded border" data-testid="linux-health">
      <summary className="cursor-pointer px-2 py-1 text-xs">Health read {formatDate(h.checkedAt)}</summary>
      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 border-t p-2 text-xs">
        <dt className="text-muted-foreground">Kernel</dt><dd>{h.kernel || 'unknown'}</dd>
        <dt className="text-muted-foreground">Boot id</dt><dd className="font-mono break-all">{h.bootId || 'unknown'}</dd>
        <dt className="text-muted-foreground">Up</dt><dd>{h.uptimeSec === null ? 'unknown' : `${Math.floor(h.uptimeSec / 3600)} h`}</dd>
        <dt className="text-muted-foreground">/</dt><dd>{fs(h.root)}</dd>
        <dt className="text-muted-foreground">/var</dt><dd>{fs(h.var)}</dd>
        <dt className="text-muted-foreground">Package manager</dt><dd>{h.pm}; lock {h.pmLock}{h.pmLocksHeld.length ? ` (${h.pmLocksHeld.join(', ')})` : ''}</dd>
        <dt className="text-muted-foreground">Package database</dt><dd>{h.pmDbOk === null ? 'unknown' : h.pmDbOk ? 'no problems reported' : 'problems reported'}{h.pmDbDetail ? ` — ${h.pmDbDetail}` : ''}</dd>
        <dt className="text-muted-foreground">Automatic updaters</dt>
        <dd>{h.autoUpdaters.length ? h.autoUpdaters.map((u) => `${u.name} (enabled ${yesNo(u.enabled)}, active ${yesNo(u.active)})`).join('; ') : 'none found'}</dd>
        {h.errors.length > 0 && <><dt className="text-muted-foreground">Not read</dt><dd>{h.errors.join('; ')}</dd></>}
      </dl>
    </details>
  );
}

function ScriptOutputView({ out }: { out: ScriptOutput | { pruned: true } | null }) {
  if (!out) return null;
  if ('pruned' in out) return <p className="text-xs text-muted-foreground" data-testid="script-output-pruned">Output pruned: run output is kept for 90 days.</p>;
  const stream = (label: string, text: string, bytes: number, truncated: boolean) => (
    <details className="rounded border">
      <summary className="cursor-pointer px-2 py-1 text-xs">
        {label}<span className="text-muted-foreground"> · {bytes.toLocaleString()} bytes{truncated ? ', first 64 KB kept' : ''}</span>
      </summary>
      {text ? <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all border-t bg-muted/30 p-2 text-xs leading-snug">{text}</pre> : <p className="border-t p-2 text-xs text-muted-foreground">Empty.</p>}
    </details>
  );
  return (
    <div className="space-y-1" data-testid="script-output">
      <p className="text-xs">
        {out.timedOut ? 'Stopped at its timeout' : `Exit code ${out.exitCode ?? 'unknown'}`}
        {out.durationMs !== null ? ` · ran ${(out.durationMs / 1000).toFixed(1)} s` : ''}
        <span className="text-muted-foreground"> · redacted on the device and again on receipt</span>
      </p>
      {stream('Output', out.stdout, out.stdoutBytes, out.stdoutTruncated)}
      {stream('Errors', out.stderr, out.stderrBytes, out.stderrTruncated)}
    </div>
  );
}

/**
 * 0.47.1: the named service's state from the latest service list snapshot
 * (the same read as the Services tab), with Refresh. The owner pressed
 * "Start the Print Spooler" with nothing on the page saying it was already
 * running. The computer still checks for itself before it starts anything;
 * this only stops asking for a start that the last snapshot says is moot.
 */
function ServiceNow({ endpointId, service, onState }: { endpointId: string; service: string; onState: (s: string | null) => void }) {
  const qc = useQueryClient();
  const { data, isLoading } = useQuery({
    queryKey: ['diagnostics-snapshot', endpointId, 'service_list'],
    queryFn: () => api.get(`/endpoints/${endpointId}/diagnostics/snapshots/service_list`).then((r) => r.data?.data as {
      takenAt: string | null; pending: unknown | null; latest: { result: Record<string, unknown> | null } | null;
    }),
    refetchInterval: (q) => (q.state.data?.pending ? 4_000 : 30_000),
  });
  const refresh = useMutation({
    mutationFn: () => api.post(`/endpoints/${endpointId}/diagnostics/runs`, { key: 'service_list' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['diagnostics-snapshot', endpointId, 'service_list'] }),
  });
  const list = (data?.latest?.result?.services as { name?: string; displayName?: string | null; state?: string; startMode?: string }[] | undefined) ?? [];
  const row = list.find((v) => typeof v.name === 'string' && v.name.toLowerCase() === service.toLowerCase()) ?? null;
  const state = row?.state ?? null;
  useEffect(() => { onState(state); }, [state, onState]);
  const tone = state === 'Running' ? 'text-status-success' : state ? 'text-status-warning' : 'text-muted-foreground';
  return (
    <div className="flex flex-wrap items-center gap-2 rounded-md border p-2 text-xs" data-testid="action-service-state" data-state={state ?? 'unknown'}>
      <span>
        {isLoading ? 'Reading the service list…'
          : !data?.takenAt ? 'No service list from this device yet.'
            : !row ? `${service} is not in the latest service list.`
              : <>{row.displayName ?? service}: <strong className={tone}>{state === 'Running' ? 'Running' : state ?? 'unknown'}</strong>{row.startMode ? ` · ${row.startMode}` : ''}</>}
        {data?.takenAt && <span className="text-muted-foreground"> — as of {formatDate(data.takenAt)}</span>}
        {data?.pending ? <span className="text-muted-foreground"> · refreshing…</span> : null}
      </span>
      <Button size="sm" variant="ghost" className="h-6 px-2 text-xs" disabled={refresh.isPending || !!data?.pending} onClick={() => refresh.mutate()} data-testid="action-service-refresh">
        <RefreshCw className="h-3 w-3 mr-1" />Refresh
      </Button>
    </div>
  );
}
