'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { actionsApi, endpointsApi, patchingApi } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { PatchRefs } from '@/components/patching/patch-references';
import { Badge } from '@/components/ui/badge';
import { CardHeading } from './card-heading';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { AlertTriangle, Download, Loader2, RefreshCw, ShieldCheck } from 'lucide-react';
import { RebootChoice, type RebootRule } from '@/components/patching/patch-reboot-choice';
import { LinuxUpdatesCard } from '@/components/patching/linux-updates';
import { LinuxPackageActions } from '@/components/patching/linux-package-actions';
import { LinuxDeviceSchedule } from '@/components/patching/linux-maintenance';
import { LinuxRebootCard } from '@/components/patching/linux-reboots';
import { ThirdPartyDeviceCard } from '@/components/patching/third-party-updates';
import { osName, updateSourceLabel } from '@/lib/platform-wording';
import { connectivityLabel, connectivityOf } from '@/lib/connectivity';
import { useApprovalMode } from '@/hooks/use-approval-mode';
import { DIRECT_TOAST, oldAgentUpdateRefusal } from '@/lib/direct-mode';
import { useAsks } from '@/lib/confirm-policy';
import { PatchPolicySetting, type EffectivePolicy } from '@/components/patching/patch-policy-setting';
import { EffectivePatchPolicyCard } from '@/components/patching/effective-patch-policy-card';
import { DeviceUserNoticesCard } from '@/components/patching/user-notice';
import { RestartOptions, defaultRestart, restartAtBody, restartParams, type RestartValue } from '@/components/endpoints/restart-options';
import { ScheduleChoice, defaultSchedule, scheduleBody, type ScheduleValue } from '@/components/patching/schedule-choice';
import { CancelTask, TaskItems, TaskSteps } from '@/components/tasks/task-ui';
import { STATE_LABEL, STATE_VARIANT, type TaskView } from '@/lib/tasks';
import { ComputerRestartWindowCard, RestartWindowSentence } from '@/components/restart-windows/restart-window-card';
import { PatchLifecycleCard, UpdateOwnership } from '@/components/patching/patch-lifecycle-card';
import { UpdateUninstallCard } from '@/components/endpoints/update-uninstall-card';

/**
 * Windows Update posture of one computer (v0.27), as its signed agent's
 * `patch-scan` last reported it. Since 0.32 "Install updates" here builds a
 * one-computer deployment whose single (canary) ring is a signed plan that
 * two people on the approval roster approve (or, in direct mode, a fresh
 * sign-in) — nothing installs from this tab
 * without them. When the computer cannot be patched there is no button, only
 * why and what to do instead.
 *
 * Everything here is device-reported. It describes what Windows Update told
 * the agent; it does not prove a vulnerability is fixed.
 */

interface PatchUpdate {
  updateId: string; revision: number; kb?: string; title: string; className?: string; severity?: string; cves?: string[];
  downloaded: boolean; rebootBehavior: number; sizeBytes: number; installable: boolean; notInstallableBecause: string | null;
  /** 0.52: installed by the latest install job, and what Windows still waits for. */
  installedByJob?: { jobId: string; at: string; waiting: 'restart' | 'scan' } | null;
}
/** 0.52: the latest install on this computer, until a scan after it settles things. */
export interface AfterInstall {
  task: TaskView; deploymentId: string | null; installed: number; failed: number; restartRequired: boolean; scannedSince: boolean;
  restart: TaskView | null; scan: TaskView | null; scheduleRestart: { possible: boolean; reason: string | null };
}
interface History { updateId: string; revision: number; kb?: string; title: string; result: string; hresult?: string; operation: string; date: string }
/** Built by apps/api/src/patching/summary.ts (0.30). */
export interface Summary {
  evidence: { source: 'signed_agent_scan' | 'standard_agent_scan' | 'none'; at: string | null; ageHours: number | null; freshness: 'fresh' | 'stale' | 'none'; lastSuccessfulScanAt: string | null };
  lastBootAt: string | null; restartedSinceLastInstall: boolean | null;
  online: { isOnline: boolean; lastSeenAt: string | null };
  managedBy: { state: 'rem0te_or_windows_update' | 'external' | 'unknown'; managers: { id: string; label: string; explanation: string }[]; explanation: string | null };
  rebootRequired: boolean | null; pendingCount: number; relevantKbs: string[];
  confirmations: { kb: string | null; title: string; state: string; detail: string | null; confirmedByLaterScan: boolean; resultAt: string | null }[];
  deploy: { possible: boolean; reason: string | null };
  warnings: string[];
}
/** 0.237 (§233): Diagnostics' end-of-servicing finding for this computer's Windows build. */
export interface OsSupportView { state: 'healthy' | 'warning' | 'critical' | 'unknown'; detail: string; endsOn: string | null; build: string | null }
/** 0.326 (§352): Windows only (not_assessed otherwise), from the same osSupport(). */
export interface WindowsSupportView { state: 'ended' | 'ending' | 'supported' | 'unknown' | 'not_assessed'; endsOn: string | null; detail: string; build: string | null }
/** 0.326 (§352, pm.quality-update-staleness): a monthly update released more than 45 days ago that this revision lacks. */
export interface QualityUpdatesView {
  state: 'behind' | 'current' | 'unknown' | 'not_applicable'; reason: string | null; build: string | null; revision: number | null;
  missing: { fixedRevision: number; kb: string | null; releasedAt: string } | null; days: number | null; detail: string;
}
export interface Patches {
  summary: Summary;
  osSupport?: OsSupportView;
  windowsSupport?: WindowsSupportView;
  qualityUpdates?: QualityUpdatesView;
  supported: boolean; scannedAt: string | null; scanRequestedAt: string | null; scanPending: boolean; error: string | null;
  managers: { id: string; label: string }[]; autoUpdate: string | null;
  reboot: { pending: boolean; sources: string[] } | null;
  updates: PatchUpdate[]; history: History[];
  basic: { checkedAt: string | null; rebootRequired: boolean | null; updates: { title: string; kb: string | null; severity: string | null; sizeBytes: number | null; cves?: string[] }[] } | null;
  /** 0.32: whether Install updates is offered here, and if not, why and what to do. */
  install: {
    possible: boolean; reason: string | null; fix: string | null; installable: number;
    // 0.34: the fix is the Agent card's button, or a page to read.
    fixAction?: 'agent-card'; fixLink?: { href: string; label: string } | null;
  };
  afterInstall?: AfterInstall | null;
  timeZones?: { site: string | null; viewer: string | null };
  maxScheduleDays?: number;
}

const REBOOT_SOURCE: Record<string, string> = {
  component_servicing: 'Windows servicing', windows_update: 'Windows Update', pending_file_rename: 'pending file replacement', update_agent: 'the update agent',
};
const RESULT: Record<string, 'success' | 'destructive' | 'warning' | 'outline'> = { succeeded: 'success', succeeded_with_errors: 'warning', failed: 'destructive', aborted: 'destructive', in_progress: 'outline', unknown: 'outline' };
const size = (b: number) => (b >= 1 << 30 ? `${(b / (1 << 30)).toFixed(1)} GB` : `${Math.max(1, Math.round(b / (1 << 20)))} MB`);

const SOURCE: Record<Summary['evidence']['source'], string> = { signed_agent_scan: 'Signed agent scan', standard_agent_scan: 'Standard agent scan (read-only)', none: 'No scan received' };
const FRESH: Record<Summary['evidence']['freshness'], 'success' | 'warning' | 'outline'> = { fresh: 'success', stale: 'warning', none: 'outline' };
const MANAGED: Record<Summary['managedBy']['state'], string> = { rem0te_or_windows_update: 'Windows Update (rem0te can deploy)', external: 'Managed elsewhere', unknown: 'Unknown' };
const age = (h: number | null) => (h == null ? '' : h < 1 ? 'under an hour old' : h < 48 ? `${Math.round(h)} h old` : `${Math.round(h / 24)} days old`);

/** The evidence first: where it came from, how old it is, and who manages updates here. */
export function PatchSummaryCard({ s, platform, aside, className, osSupport, quality }: { s: Summary; platform?: unknown; aside?: React.ReactNode; className?: string; osSupport?: OsSupportView; quality?: QualityUpdatesView }) {
  // Linux and macOS (0.35): their own package manager, no KBs, and nothing rem0te deploys.
  const os = osName(platform);
  const posix = os === 'Linux' || os === 'macOS';
  const row = (k: string, v: React.ReactNode) => (<div className="grid grid-cols-1 gap-x-2 sm:grid-cols-[11rem_minmax(0,1fr)]"><dt className="text-muted-foreground">{k}</dt><dd className="min-w-0 break-words">{v}</dd></div>);
  return (
    <Card data-testid="patch-summary" className={className}>
      <CardHeading title="Patch status" icon={ShieldCheck} aside={aside} />
      <CardContent className="space-y-3 text-xs">
        <dl className="space-y-1.5">
          {row('Evidence', <span className="flex flex-wrap items-center gap-2">{SOURCE[s.evidence.source]}<Badge variant={FRESH[s.evidence.freshness]} className="text-xs">{s.evidence.freshness === 'none' ? 'unknown' : s.evidence.freshness}</Badge>{s.evidence.at && <span className="text-muted-foreground">{formatDate(s.evidence.at)} · {age(s.evidence.ageHours)}</span>}</span>)}
          {row('Last successful scan', s.evidence.lastSuccessfulScanAt ? formatDate(s.evidence.lastSuccessfulScanAt) : 'none')}
          {row('Last boot', s.lastBootAt ? formatDate(s.lastBootAt) : 'unknown')}
          {row('Connection', connectivityOf(s.online.isOnline, s.online.lastSeenAt) === 'offline' ? `offline${s.online.lastSeenAt ? ` since ${formatDate(s.online.lastSeenAt)}` : ''}` : connectivityLabel(connectivityOf(s.online.isOnline, s.online.lastSeenAt), s.online.lastSeenAt))}
          {row('Restart pending', s.rebootRequired == null ? 'unknown' : s.rebootRequired ? 'yes' : 'no')}
          {!posix && osSupport && osSupport.state !== 'unknown' && row('Windows support', osSupport.state === 'critical'
            ? <span className="text-status-critical" data-testid="patch-os-support">ended {osSupport.endsOn}</span>
            : osSupport.state === 'warning'
              ? <span className="text-status-warning" data-testid="patch-os-support">ends {osSupport.endsOn}</span>
              : <span data-testid="patch-os-support">until {osSupport.endsOn}</span>)}
          {/* 0.326 (pm.quality-update-staleness): from the Security Update Guide months the vulnerability feed stores. Unknown says why. */}
          {!posix && quality && quality.state !== 'not_applicable' && row('Monthly updates', quality.state === 'behind' && quality.missing
            ? <span className="text-status-warning" data-testid="patch-quality-updates" data-state="behind">missing the update released {quality.missing.releasedAt}{quality.missing.kb ? ` (${quality.missing.kb})` : ''}</span>
            : quality.state === 'current'
              ? <span data-testid="patch-quality-updates" data-state="current">no missed monthly update found</span>
              : <span className="text-muted-foreground" data-testid="patch-quality-updates" data-state="unknown">unknown: {quality.detail}</span>)}
          {row('Who manages patching', <span>{posix ? (os === 'Linux' ? 'The package manager on the device (apt, dnf or zypper)' : 'Software Update on the device') : s.managedBy.state === 'external' ? s.managedBy.managers.map((m) => m.label).join(', ') : MANAGED[s.managedBy.state]}</span>)}
          {!posix && row('Relevant KBs', s.relevantKbs.length ? s.relevantKbs.join(', ') : s.evidence.source === 'none' ? 'unknown' : 'none offered')}
          {row('Deploy from rem0te', s.deploy.possible ? 'available' : <span className="text-muted-foreground">{s.deploy.reason}</span>)}
        </dl>
        {!posix && osSupport && (osSupport.state === 'critical' || osSupport.state === 'warning') && (
          <p className="flex gap-2" data-testid="patch-os-support-note">
            <AlertTriangle className={`h-3.5 w-3.5 shrink-0 mt-0.5 ${osSupport.state === 'critical' ? 'text-status-critical' : 'text-status-warning'}`} />
            <span>
              {osSupport.detail}{' '}
              {osSupport.state === 'critical'
                ? 'Windows Update offers no security updates to this build, so neither Install updates nor a patch policy can install one. Upgrade it to a supported Windows release, or enrol it in Extended Security Updates where Microsoft offers them.'
                : 'Plan the upgrade to a supported Windows release before then.'}
            </span>
          </p>
        )}
        {!posix && quality?.state === 'behind' && (
          <p className="flex gap-2" data-testid="patch-quality-updates-note">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5 text-status-warning" />
            <span>{quality.detail}</span>
          </p>
        )}
        {s.managedBy.explanation && s.managedBy.state !== 'rem0te_or_windows_update' && (
          <p className="rounded-md border p-2 text-muted-foreground">{s.managedBy.explanation}</p>
        )}
        {s.warnings.filter((w) => w !== s.managedBy.explanation).map((w) => (
          <p key={w} className="flex gap-2"><AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5 text-status-warning" />{w}</p>
        ))}
        {s.confirmations.length > 0 && (
          <div className="space-y-1">
            <p className="font-medium">Installed by an approved plan</p>
            {s.confirmations.map((c, i) => (
              <div key={`${c.kb ?? c.title}-${i}`} className="flex flex-wrap items-center gap-2">
                <strong>{c.kb ?? c.title}</strong>
                <Badge variant={c.confirmedByLaterScan ? 'success' : c.state === 'failed' ? 'destructive' : 'outline'} className="text-xs">
                  {c.confirmedByLaterScan ? 'confirmed by a later scan' : c.state.replace(/_/g, ' ')}
                </Badge>
                {c.detail && <span className="text-muted-foreground">{oldAgentUpdateRefusal(c.detail) ?? c.detail}</span>}
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

/**
 * Install updates on this one computer (0.32). Becomes a one-computer
 * deployment; its plan awaits two approvals on the approval signer, or in
 * direct mode (0.40) is signed at once after a fresh sign-in. When it
 * is not possible: the reason and the next step, never a disabled button.
 *
 * 0.42: every offered update is listed right on the card, each with its own
 * checkbox — no "Install updates…" click to reveal them. Drivers and
 * definition updates are installable now; whatever is not (feature upgrades,
 * optional updates, a licence to accept) is shown greyed out with why.
 */
function InstallUpdates({ endpointId, p, onOpenAgentCard }: { endpointId: string; p: Patches; onOpenAgentCard?: () => void }) {
  const { toast } = useToast();
  const qc = useQueryClient();
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [reason, setReason] = useState('');
  const [windowHours, setWindowHours] = useState(8);
  const [reboot, setReboot] = useState<RebootRule>('never');
  const [when, setWhen] = useState<ScheduleValue>(() => defaultSchedule(p.timeZones ?? {}));
  // 0.53: the computer's patch policy window (the same query the Patch policy card reads), offered as a start time.
  const { data: pol } = useQuery({
    queryKey: ['endpoint-patch-policy', endpointId],
    queryFn: () => patchingApi.endpointPolicy(endpointId).then((r) => r.data.data as EffectivePolicy),
  });
  const policyOpening = pol?.effective.nextWindow && pol.effective.window ? { ...pol.effective.nextWindow, timezone: pol.effective.window.timezone } : null;
  const [done, setDone] = useState<{ approvalUrl: string; deploymentId: string; direct: boolean; scheduledFor: string | null } | null>(null);
  const installable = p.updates.filter((u) => u.installable);
  // Installable first, in the order Windows Update gave them.
  const listed = [...installable, ...p.updates.filter((u) => !u.installable)];
  const key = (u: { updateId: string; revision: number }) => `${u.updateId}@${u.revision}`;
  // Only what is still offered and installable counts, if a rescan moved things.
  const chosen = installable.filter((u) => picked.has(key(u)));
  const allPicked = installable.length > 0 && chosen.length === installable.length;
  // 0.40.1: in direct mode this is an install button, not a request for approval.
  const direct = useApprovalMode({ endpointId }) === 'direct';
  const askDirect = useAsks('actions.direct');
  const go = useMutation({
    mutationFn: () => patchingApi.install(endpointId, {
      updates: chosen.map((u) => ({ updateId: u.updateId, revision: u.revision })),
      reboot, reason: reason.trim() || (direct ? 'Installed from the device’s Patches tab' : ''), windowHours, ...scheduleBody(when),
    }),
    onSuccess: (r) => {
      const d = r.data.data as { job: { approvalUrl: string; direct?: boolean; window?: { notBefore: string } }; deployment: { id: string } };
      const scheduledFor = when.mode === 'schedule' ? (d.job.window?.notBefore ?? null) : null;
      setDone({ approvalUrl: d.job.approvalUrl, deploymentId: d.deployment.id, direct: !!d.job.direct, scheduledFor });
      setPicked(new Set()); setReason(''); setReboot('never'); setWhen((w) => ({ ...w, mode: 'now' }));
      qc.invalidateQueries({ queryKey: ['endpoint-patches', endpointId] });
      qc.invalidateQueries({ queryKey: ['tasks'] });
      toast(scheduledFor
        ? { title: 'Scheduled', description: `Nothing is handed to the device before ${new Date(scheduledFor).toLocaleString()}.${d.job.direct ? '' : ' It still needs its two approvals.'}` }
        : d.job.direct ? { title: 'Installing', description: DIRECT_TOAST } : { title: 'Install requested', description: 'It awaits two approvals on the approval signer.' });
    },
    onError: (e) => toast({ title: 'Not requested', description: apiMessage(e, 'The request was refused.'), variant: 'destructive' }),
  });
  const requested = done && (
    done.direct
      ? <p>Approved automatically (direct mode). {done.scheduledFor ? `It installs at the device’s first check-in after ${new Date(done.scheduledFor).toLocaleString()}` : 'It installs when the device next checks in'} · <Link className="underline" href={`/patching/${done.deploymentId}`}>follow it</Link></p>
      : <p>Requested: <a className="underline" href={done.approvalUrl} target="_blank" rel="noreferrer">its approval page</a> · <Link className="underline" href={`/patching/${done.deploymentId}`}>its deployment</Link></p>
  );

  if (!p.install.possible) {
    return (
      <Card data-testid="patch-install-unavailable">
        <CardHeader className="pb-3"><CardTitle className="text-sm flex items-center gap-2"><Download className="h-4 w-4" />Install updates</CardTitle></CardHeader>
        <CardContent className="space-y-1 text-xs">
          <p><strong>Not available on this device.</strong> {p.install.reason}</p>
          {p.install.fix && (
            <p className="text-muted-foreground">
              What to do: {p.install.fix}
              {p.install.fixLink && <> See <Link className="underline" href={p.install.fixLink.href}>{p.install.fixLink.label}</Link>.</>}
              {!p.install.fixLink && /Patching setup/.test(p.install.fix) && <> See <Link className="underline" href="/docs/patching-setup">Patching setup</Link>.</>}
            </p>
          )}
          {p.install.fixAction === 'agent-card' && onOpenAgentCard && (
            <Button size="sm" variant="outline" className="mt-1 h-7 text-xs" onClick={onOpenAgentCard} data-testid="open-agent-card">Open the Agent card</Button>
          )}
          {requested}
        </CardContent>
      </Card>
    );
  }
  const toggle = (k: string, on: boolean) => setPicked((s) => { const n = new Set(s); if (on) n.add(k); else n.delete(k); return n; });
  return (
    <Card data-testid="patch-install">
      <CardHeader className="pb-3 flex flex-row items-center justify-between space-y-0">
        <CardTitle className="text-sm flex items-center gap-2"><Download className="h-4 w-4" />Install updates</CardTitle>
        <Button size="sm" variant="ghost" className="h-7 text-xs" data-testid="patch-select-all" disabled={installable.length === 0}
          onClick={() => setPicked(allPicked ? new Set() : new Set(installable.map(key)))}>
          {allPicked ? 'Select none' : `Select all (${installable.length})`}
        </Button>
      </CardHeader>
      <CardContent className="space-y-3 text-xs">
        <p className="text-muted-foreground" data-testid="patch-install-mode">
          {direct
            ? `Tick the updates to install. Direct mode is on: it is signed as soon as you ${askDirect ? 'confirm it is you' : 'request it'}, and installs on this device when it next checks in.`
            : 'Tick the updates to install on this device. Two people on the approval roster approve it on the approval signer — not you, and not from here. It runs inside the window you give.'}
        </p>
        {requested}
        <div className="space-y-1" data-testid="patch-update-list">
          <p className="font-medium">{p.updates.length} offered · {installable.length} installable{chosen.length ? ` · ${chosen.length} selected` : ''}</p>
          {listed.map((u) => {
            const k = key(u);
            return (
              <label key={k} data-testid="patch-update-row" data-installable={u.installable ? 'true' : 'false'}
                className={`flex items-start gap-2 rounded-md border p-2 ${u.installable ? 'cursor-pointer' : 'opacity-60 cursor-not-allowed'}`}>
                <input type="checkbox" className="mt-0.5" disabled={!u.installable} checked={u.installable && picked.has(k)} onChange={(e) => toggle(k, e.target.checked)} aria-label={u.title} />
                <span className="min-w-0">
                  {u.kb && <strong>{u.kb} </strong>}{u.title}
                  {(u.kb || u.cves?.length) ? <span className="block"><PatchRefs kb={u.kb} cves={u.cves} /></span> : null}
                  <span className="block text-muted-foreground">
                    {u.className ?? 'Unclassified'}{u.severity ? ` · ${u.severity}` : ''}{u.sizeBytes ? ` · ${size(u.sizeBytes)}` : ''}{u.downloaded ? ', downloaded' : ''}{u.rebootBehavior > 0 ? ' · may need a restart' : ''}
                  </span>
                  {u.installedByJob ? (
                    <span className="mt-0.5 flex flex-wrap items-center gap-1.5" data-testid="patch-installed-waiting" data-waiting={u.installedByJob.waiting}>
                      <Badge variant={u.installedByJob.waiting === 'restart' ? 'warning' : 'success'} className="text-xs">
                        {u.installedByJob.waiting === 'restart' ? 'installed, waiting for restart' : 'installed, waiting for a scan'}
                      </Badge>
                      <span className="text-muted-foreground">{u.notInstallableBecause}</span>
                    </span>
                  ) : !u.installable && <span className="block" data-testid="patch-not-installable">Not installable: {u.notInstallableBecause}</span>}
                </span>
              </label>
            );
          })}
        </div>
        {installable.some((u) => /^(Drivers|Definition Updates)$/.test(u.className ?? '')) && (
          <p className="text-muted-foreground" data-testid="patch-old-agent-note">
            Drivers and definition updates need the 0.42 agent; an older one refuses them and the deployment says to update the agent.
          </p>
        )}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 max-w-xl">
          <RebootChoice id="inst-reboot" value={reboot} onChange={setReboot} scope="plan" />
          <div className="space-y-1">
            <Label htmlFor="inst-window" className="text-xs">Window to run in (hours)</Label>
            <Input id="inst-window" type="number" min={1} max={24} value={windowHours} onChange={(e) => setWindowHours(Math.min(24, Math.max(1, Number(e.target.value) || 1)))} />
          </div>
        </div>
        <div className="max-w-xl">
          <ScheduleChoice id="inst-when" value={when} onChange={setWhen} zones={p.timeZones ?? {}} maxDays={p.maxScheduleDays} policyWindow={policyOpening} onUsePolicyWindow={setWindowHours} />
        </div>
        <div className="space-y-1 max-w-xl">
          <Label htmlFor="inst-reason" className="text-xs">{direct ? 'Note (optional, recorded in the audit log)' : 'Reason (shown to the approvers)'}</Label>
          <Input id="inst-reason" maxLength={400} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="e.g. the user reports the November CU is missing" />
        </div>
        <div className="flex gap-2">
          <Button size="sm" data-testid="patch-install-go" disabled={chosen.length === 0 || (!direct && reason.trim().length < 3) || (reason.trim().length > 0 && reason.trim().length < 3) || go.isPending} onClick={() => go.mutate()}>
            {go.isPending && <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" />}
            {when.mode === 'schedule'
              ? (direct ? (chosen.length ? `Schedule ${chosen.length} selected` : 'Schedule selected') : 'Request approval for the scheduled install')
              : direct ? (chosen.length ? `Install ${chosen.length} selected` : 'Install selected') : 'Request approval'}
          </Button>
          {chosen.length > 0 && <Button size="sm" variant="ghost" onClick={() => setPicked(new Set())}>Clear</Button>}
        </div>
        <p className="text-muted-foreground">Fixture-tested only: proven against a simulated Windows Update and synthetic passkeys, not yet on a real Windows computer.</p>
      </CardContent>
    </Card>
  );
}



/**
 * The latest install on this computer (0.52), from request to the scan after
 * it: where it is, per-update results with Windows' own error text, and —
 * when Windows wants a restart — a Schedule restart button and Scan now.
 *
 * Schedule restart is windows.reboot.schedule requested like any other
 * action: its own approval (or direct mode), its fixed warning to the
 * signed-in user, its session check. Nothing here restarts a computer itself.
 */
function AfterInstallCard({ endpointId, a, checkedAt, onScan, scanning, zones }: { endpointId: string; a: AfterInstall; checkedAt: number; onScan: () => void; scanning: boolean; zones: { site?: string | null; viewer?: string | null } }) {
  const { toast } = useToast();
  const qc = useQueryClient();
  const [opts, setOpts] = useState<RestartValue>(() => defaultRestart(zones));
  const delay = opts.delayMinutes;
  const t = a.task;
  const restart = useMutation({
    mutationFn: () => actionsApi.request(endpointId, {
      actionId: 'windows.reboot.schedule', version: 1, params: restartParams(opts),
      reason: 'Restart to finish installing updates (from the Patches tab)', windowHours: 2, ...restartAtBody(opts),
    }),
    onSuccess: (r) => {
      const j = r.data?.data as { direct?: boolean } | undefined;
      qc.invalidateQueries({ queryKey: ['endpoint-patches', endpointId] });
      qc.invalidateQueries({ queryKey: ['tasks'] });
      toast(j?.direct
        ? { title: 'Restart requested', description: `${opts.when.mode === 'schedule' ? `At ${opts.when.local.replace('T', ' ')} (${opts.when.timeZone})` : 'At its next check-in'} the device warns whoever is signed in and restarts ${delay} minutes later. ${opts.ignoreRemoteSession ? 'It restarts even if a technician is connected through RustDesk.' : 'Nothing restarts while a technician is connected through RustDesk.'}` }
        : { title: 'Restart requested', description: 'It awaits two approvals on the approval signer, like any restart.' });
    },
    onError: (e) => toast({ title: 'Not requested', description: apiMessage(e, 'The request was refused.'), variant: 'destructive' }),
  });
  const finished = t.stage === 'done';
  const scanAfterRestart = a.restart && a.restart.state === 'succeeded';
  return (
    <Card data-testid="patch-after-install" data-state={t.state}>
      <CardHeader className="pb-3 flex flex-row items-center justify-between space-y-0">
        <CardTitle className="text-sm flex items-center gap-2">
          <Download className="h-4 w-4" />Latest install
          <Badge variant={STATE_VARIANT[t.state]} data-testid="patch-after-state">{STATE_LABEL[t.state] ?? t.state}</Badge>
          {t.overdue && <Badge variant="warning">Overdue</Badge>}
        </CardTitle>
        <span className="text-xs text-muted-foreground" data-testid="patch-after-checked">Last checked {new Date(checkedAt).toLocaleTimeString()}</span>
      </CardHeader>
      <CardContent className="space-y-3 text-xs">
        <TaskSteps t={t} />
        <p className="text-sm" data-testid="patch-after-text">{t.text}</p>
        {t.overdue && t.overdueText && <p className="text-status-warning">{t.overdueText}</p>}
        {t.cancelJobId && <CancelTask jobId={t.cancelJobId} />}
        {finished && a.restartRequired && !a.scannedSince && (
          <div className="rounded-md border border-status-warning-base/40 bg-status-warning-soft p-3 space-y-2" data-testid="patch-restart-banner">
            <p className="flex gap-2 text-sm">
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 text-status-warning" />
              <span>Installed {a.installed} update{a.installed === 1 ? '' : 's'}{a.failed ? `, ${a.failed} failed` : ''} — restart required. The update list refreshes after the restart.</span>
            </p>
            <RestartWindowSentence endpointId={endpointId} className="text-xs" />
            {a.restart && (
              <p data-testid="patch-restart-task">Restart: <strong>{STATE_LABEL[a.restart.state] ?? a.restart.state}</strong> — {a.restart.text}</p>
            )}
            {scanAfterRestart && <p className="text-muted-foreground">A scan is asked for two minutes after the restart, so the list catches up on its own.</p>}
            <div className="flex flex-wrap items-end gap-2">
              {a.scheduleRestart.possible ? (
                <>
                  <div className="basis-full" data-testid="patch-restart-delay-wrap">
                    <RestartOptions id="after-restart" value={opts} onChange={setOpts} zones={zones} showOnlyIfRequired={false} />
                  </div>
                  <Button size="sm" disabled={restart.isPending} onClick={() => restart.mutate()} data-testid="patch-schedule-restart">
                    {restart.isPending && <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" />}Schedule restart
                  </Button>
                </>
              ) : a.scheduleRestart.reason && <span className="text-muted-foreground" data-testid="patch-restart-unavailable">Schedule restart: {a.scheduleRestart.reason}</span>}
              <Button size="sm" variant="outline" disabled={scanning} onClick={onScan} data-testid="patch-after-scan">
                {scanning ? <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5 mr-1" />}{scanning ? 'Scan requested' : 'Scan now'}
              </Button>
            </div>
          </div>
        )}
        {finished && t.items.length > 0 && (
          <div data-testid="patch-after-results"><p className="mb-1 font-medium">Results</p><TaskItems t={t} /></div>
        )}
        <p className="text-muted-foreground">
          {a.deploymentId && <><Link className="underline" href={`/patching/${a.deploymentId}`}>Its deployment</Link> · </>}
          <Link className="underline" href="/automation/tasks">All tasks</Link>
        </p>
      </CardContent>
    </Card>
  );
}

export function EndpointPatches({ endpointId, platform, onOpenAgentCard }: { endpointId: string; platform?: unknown; onOpenAgentCard?: () => void }) {
  // The read-only Linux and macOS agents report through the same basic scan; their words are their own (0.35).
  const os = osName(platform);
  const source = updateSourceLabel(platform);
  const { toast } = useToast();
  const qc = useQueryClient();
  // A basic scan has no request marker on the server, so poll for a while after Scan now.
  const [waitUntil, setWaitUntil] = useState(0);
  const { data: p, isLoading, dataUpdatedAt } = useQuery({
    queryKey: ['endpoint-patches', endpointId],
    queryFn: () => patchingApi.endpoint(endpointId).then((r) => r.data.data as Patches),
    // 0.52: every 5 s while an install, its restart or the scan after it is moving.
    refetchInterval: (q) => {
      const d = q.state.data as Patches | undefined;
      const a = d?.afterInstall;
      if (a && [a.task, a.restart, a.scan].some((t) => t && t.inFlight && t.state !== 'scheduled')) return 5_000;
      return d?.scanPending || Date.now() < waitUntil ? 20_000 : a?.task.state === 'scheduled' ? 60_000 : false;
    },
  });
  const rescan = useMutation({
    mutationFn: () => endpointsApi.refreshInventory(endpointId),
    onSuccess: () => { setWaitUntil(Date.now() + 10 * 60_000); qc.invalidateQueries({ queryKey: ['endpoint-patches', endpointId] }); toast({ title: 'Scan requested', description: 'The device scans at its next check-in and reports back.' }); },
    onError: () => toast({ title: 'Not requested', variant: 'destructive' }),
  });

  if (isLoading || !p) return <p className="text-sm text-muted-foreground">Loading…</p>;
  if (!p.supported && !p.scannedAt) {
    // Every agent answers the inventory's update scan (every 12 hours, or on
    // Scan now), so there is always something to show. Installing through a
    // deployment is what needs the signed agent — not seeing the updates.
    const b = p.basic;
    return (
      <div className="space-y-4">
        <PatchSummaryCard s={p.summary} platform={platform} osSupport={p.osSupport} quality={p.qualityUpdates} />
        <InstallUpdates endpointId={endpointId} p={p} onOpenAgentCard={onOpenAgentCard} />
        {os !== 'Linux' && os !== 'macOS' && <PatchPolicySetting endpointId={endpointId} />}
        {os !== 'Linux' && os !== 'macOS' && <EffectivePatchPolicyCard endpointId={endpointId} />}
        {/* 0.253 (§254): drawn only once a policy has notified the person at this device. */}
        {os !== 'Linux' && os !== 'macOS' && <DeviceUserNoticesCard endpointId={endpointId} />}
        {os !== 'Linux' && os !== 'macOS' && <ComputerRestartWindowCard endpointId={endpointId} />}
        {/* 0.264 (§267): the curated catalog's applications and their updates. */}
        {os !== 'Linux' && os !== 'macOS' && <ThirdPartyDeviceCard endpointId={endpointId} />}
        {/* 0.258 (§260): the Linux update inventory, its approvals and compliance. */}
        {os === 'Linux' && <LinuxUpdatesCard endpointId={endpointId} />}
        {os === 'Linux' && <LinuxPackageActions endpointId={endpointId} />}
        {/* 0.260 (§262): its effective maintenance policy and next scan, download, install and reboot. */}
        {os === 'Linux' && <LinuxDeviceSchedule endpointId={endpointId} />}
        {os === 'Linux' && <LinuxRebootCard endpointId={endpointId} />}
        <Card>
          <CardHeader className="pb-3 flex flex-row items-center justify-between space-y-0">
            <CardTitle className="text-sm flex items-center gap-2"><ShieldCheck className="h-4 w-4" />{source}</CardTitle>
            <Button size="sm" variant="outline" disabled={rescan.isPending} onClick={() => rescan.mutate()}>
              {rescan.isPending ? <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5 mr-1" />}Scan now
            </Button>
          </CardHeader>
          <CardContent className="space-y-2 text-sm">
            <p className="text-xs text-muted-foreground">
              {b?.checkedAt ? `Last scanned ${formatDate(b.checkedAt)}` : 'Not scanned yet — the agent scans automatically within 12 hours of its first check-in.'}
            </p>
            {b?.rebootRequired && (
              <p className="text-xs flex gap-2"><AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5 text-status-warning" />A restart is pending. Rem0te restarts a device only through an approved restart: one requested from the Actions tab or the device list, a restart window, or a patch policy’s restart rule.</p>
            )}
            {b?.rebootRequired && <RestartWindowSentence endpointId={endpointId} className="text-xs pl-5" />}
            {b?.checkedAt && <p className="text-xs">{b.updates.length === 0 ? (os === 'Windows' ? 'Windows Update offers nothing.' : 'No pending updates reported.') : `${b.updates.length} update${b.updates.length === 1 ? '' : 's'} offered.`}</p>}
            <p className="text-xs text-muted-foreground">
              {os === 'Linux' || os === 'macOS' ? (
                <>Reported by the read-only {os} agent{os === 'Linux' ? ', from apt, dnf or zypper as they stand (it never refreshes a repository)' : ', from softwareupdate'}. rem0te installs nothing on {os}: <Link className="underline" href="/patching">patch deployments</Link> are Windows only.</>
              ) : (
                <>Reported by the standard agent. Installing these through a <Link className="underline" href="/patching">patch deployment</Link> needs the signed agent (update channel <code>signed</code>), which runs only plans approved on the roster — see <Link className="underline" href="/docs/staged-patching">Staged patching</Link>.</>
              )}
            </p>
          </CardContent>
        </Card>
        {b && b.updates.length > 0 && (
          <Card>
            <CardHeader className="pb-3"><CardTitle className="text-sm">Offered</CardTitle></CardHeader>
            <CardContent className="space-y-2">
              {b.updates.map((u, i) => (
                <div key={`${u.kb ?? ''}-${i}`} className="rounded-md border p-2 text-xs space-y-1">
                  <div className="flex flex-wrap items-center gap-2">{u.kb && <strong>{u.kb}</strong>}<span>{u.title}</span></div>
                  <PatchRefs kb={u.kb} cves={u.cves} />
                  <div className="flex flex-wrap items-center gap-2 text-muted-foreground">
                    {u.severity && <Badge variant={u.severity === 'Critical' ? 'destructive' : 'outline'} className="text-xs">{u.severity}</Badge>}
                    {u.sizeBytes ? <span>{size(u.sizeBytes)}</span> : null}
                  </div>
                </div>
              ))}
            </CardContent>
          </Card>
        )}
      </div>
    );
  }
  const installable = p.updates.filter((u) => u.installable);
  return (
    <div className="space-y-4">
      <PatchSummaryCard s={p.summary} platform={platform} osSupport={p.osSupport} quality={p.qualityUpdates} />
      {/* 0.94 (UX P1-8): the eleven stages, from this read only. */}
      <PatchLifecycleCard facts={{
        signed: true, scanRequestedAt: p.scanRequestedAt, scanPending: p.scanPending, scannedAt: p.scannedAt, scanError: p.error,
        offered: p.updates.length, downloaded: p.updates.filter((u) => u.downloaded).length,
        installState: p.afterInstall?.task.state ?? null, installed: p.afterInstall?.installed ?? 0, installFailed: p.afterInstall?.failed ?? 0,
        restartRequired: p.afterInstall?.restartRequired ?? false, restartedSinceInstall: p.summary.restartedSinceLastInstall,
        verified: p.summary.confirmations.filter((c) => c.confirmedByLaterScan).length, rebootPendingNow: p.reboot?.pending ?? null,
      }} />
      {p.afterInstall && <AfterInstallCard endpointId={endpointId} zones={p.timeZones ?? {}} a={p.afterInstall} checkedAt={dataUpdatedAt} onScan={() => rescan.mutate()} scanning={rescan.isPending || p.scanPending} />}
      <InstallUpdates endpointId={endpointId} p={p} onOpenAgentCard={onOpenAgentCard} />
      <PatchPolicySetting endpointId={endpointId} />
      <EffectivePatchPolicyCard endpointId={endpointId} />
      <ComputerRestartWindowCard endpointId={endpointId} />
      {/* 0.264 (§267): the curated catalog's applications and their updates. */}
      <ThirdPartyDeviceCard endpointId={endpointId} />
      <Card>
        <CardHeader className="pb-3 flex flex-row items-center justify-between space-y-0">
          <CardTitle className="text-sm flex items-center gap-2"><ShieldCheck className="h-4 w-4" />Windows Update</CardTitle>
          <Button size="sm" variant="outline" disabled={rescan.isPending || p.scanPending} onClick={() => rescan.mutate()}>
            {rescan.isPending || p.scanPending ? <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5 mr-1" />}
            {p.scanPending ? 'Scan requested' : 'Scan now'}
          </Button>
        </CardHeader>
        <CardContent className="space-y-2 text-sm">
          <p className="text-xs text-muted-foreground">
            {p.scannedAt ? `Last scanned ${formatDate(p.scannedAt)}` : 'Not scanned yet'} · automatic updates {p.autoUpdate ?? 'unknown'}
          </p>
          {p.error && <p className="text-xs text-destructive">The last scan failed: {p.error}. The lists below may be out of date.</p>}
          {/* 0.94 (UX P1-8): who owns updates, in plain English; Rem0te never overrides it. */}
          {p.managers.length > 0 && <UpdateOwnership state="external" managers={p.managers} />}
          {p.reboot?.pending && (
            <p className="text-xs flex gap-2"><AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5 text-status-warning" />A restart is pending ({p.reboot.sources.map((s) => REBOOT_SOURCE[s] ?? s).join(', ')}). Installed updates take effect after a restart: someone restarts it, an approved restart is requested, its restart window does it, or a patch policy’s restart rule does.</p>
          )}
          {p.reboot?.pending && <RestartWindowSentence endpointId={endpointId} className="text-xs pl-5" />}
          <p className="text-xs">
            {p.updates.length === 0 ? 'Windows Update offers nothing.' : `${p.updates.length} offered, ${installable.length} installable by a deployment.`}{' '}
            <Link className="underline" href="/patching">Patch deployments</Link>
          </p>
        </CardContent>
      </Card>

      {p.updates.length > 0 && !p.install.possible && (
        <Card>
          <CardHeader className="pb-3"><CardTitle className="text-sm">Offered</CardTitle></CardHeader>
          <CardContent className="space-y-2">
            {p.updates.map((u) => (
              <div key={`${u.updateId}@${u.revision}`} className="rounded-md border p-2 text-xs space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  {u.kb && <strong>{u.kb}</strong>}
                  <span>{u.title}</span>
                </div>
                <PatchRefs kb={u.kb} cves={u.cves} />
                <div className="flex flex-wrap items-center gap-2 text-muted-foreground">
                  <Badge variant="outline" className="text-xs">{u.className ?? 'Unclassified'}</Badge>
                  {u.severity && <Badge variant={u.severity === 'Critical' ? 'destructive' : 'outline'} className="text-xs">{u.severity}</Badge>}
                  <span>{size(u.sizeBytes)}{u.downloaded ? ', downloaded' : ''}{u.rebootBehavior > 0 ? ', may need a restart' : ''}</span>
                  {u.installable ? <Badge variant="success" className="text-xs">installable</Badge> : <span>not installable: {u.notInstallableBecause}</span>}
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader className="pb-3"><CardTitle className="text-sm">Update history (from Windows)</CardTitle></CardHeader>
        <CardContent className="space-y-1 text-xs">
          {p.history.length === 0 ? <p className="text-muted-foreground">None reported.</p> : p.history.map((h, i) => (
            <div key={`${h.updateId}-${h.date}-${i}`} className="flex flex-wrap items-center gap-2">
              <Badge variant={RESULT[h.result] ?? 'outline'} className="text-xs">{h.result.replace(/_/g, ' ')}</Badge>
              <span className="text-muted-foreground">{h.date ? formatDate(h.date) : ''}</span>
              <span>{h.operation !== 'install' ? `${h.operation}: ` : ''}{h.kb ? <strong>{h.kb} </strong> : null}{h.title}</span>
              {h.hresult && h.result !== 'succeeded' && <code>{h.hresult}</code>}
            </div>
          ))}
        </CardContent>
      </Card>
      {/* 0.252 (§253): uninstalling one of them, where Windows allows it, as an approved action. */}
      <UpdateUninstallCard endpointId={endpointId} />
    </div>
  );
}
