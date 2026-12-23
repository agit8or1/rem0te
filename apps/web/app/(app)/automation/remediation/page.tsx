'use client';

/**
 * Remediation rules (0.266, §269, docs/auto-remediation.md): "when this
 * monitor fires on a device in this scope, run this catalog action". A rule
 * is approved once on the approval signer — one approver for a low risk
 * action, two for a high risk one — and every remediation plan is signed
 * there under it, within its limits. Each customer turns automatic
 * remediation on (it is off by default); a new rule starts as a dry run that
 * only records what it would have run. Nothing on this page approves or runs
 * anything.
 */
import { useState, type ChangeEvent } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Loader2, Plus, Wrench } from 'lucide-react';
import { automationApi, businessesApi, monitoringApi, remediationApi, sitesApi, type RemediationCreateInput } from '@/lib/api-client';
import { CAP, usePermissions } from '@/lib/auth';
import { PermissionChecking } from '@/components/reports/report-kit';
import { permissionGate } from '@/lib/permission-gate';
import { formatDate } from '@/lib/utils';
import { useAsks } from '@/lib/confirm-policy';
import { PageHeader } from '@/components/common/page-header';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { useToast } from '@/hooks/use-toast';
import { apiMessage, selectClass } from '@/components/automation/schedule-ui';
import { RuleBadges } from '@/components/automation/remediation-ui';
import { ScrollRegion } from '@/components/common/scroll-region';

interface Rule {
  id: string; name: string; businessId: string; businessName: string; status: string; mode: string; direct: boolean; risk: 'low' | 'high';
  trigger: string; task: string; scope: string; limits: string; expiresAt: string; createdAt: string; counts: Record<string, number>; mayManage: boolean;
}
interface ListData {
  readiness: { signerConfigured: boolean; signerSupportsRemediation: boolean; sweep: { enabled: boolean }; why: string | null };
  rules: Rule[];
  business: { id: string; enabled: boolean; mayManage: boolean } | null;
}
type MonitorRule = { key: string; name: string; kind: string };

export default function RemediationRulesPage() {
  const { can, isLoading: permsLoading, isPlatformAdmin } = usePermissions();
  const { toast } = useToast();
  const qc = useQueryClient();
  const askChange = useAsks('automation.policy');
  const router = useRouter();
  const [picked, setPicked] = useState('');
  const [creating, setCreating] = useState(false);
  const { data: businesses = [] } = useQuery({
    queryKey: ['businesses', ''],
    enabled: isPlatformAdmin,
    queryFn: () => businessesApi.list().then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])),
  });
  const { data, isLoading, error } = useQuery({
    queryKey: ['remediation-rules', picked],
    enabled: can(CAP.COMPUTERS_VIEW),
    queryFn: () => remediationApi.list(picked || null).then((r) => r.data.data as ListData),
    retry: false,
    refetchInterval: 30_000,
  });
  const toggle = useMutation({
    mutationFn: (enabled: boolean) => remediationApi.setEnabled(data!.business!.id, enabled),
    onSuccess: (_r, enabled) => { toast({ title: enabled ? 'Automatic remediation is on for this customer' : 'Automatic remediation is off for this customer' }); qc.invalidateQueries({ queryKey: ['remediation-rules'] }); },
    onError: (e) => toast({ title: 'Refused', description: apiMessage(e, 'The request was refused.'), variant: 'destructive' }),
  });
  if (!can(CAP.COMPUTERS_VIEW)) return permissionGate(permsLoading, false) === 'checking' ? <div className="p-6"><PermissionChecking /></div> : <div className="p-6 text-sm text-muted-foreground">You need View devices to see remediation rules.</div>;
  const ready = data?.readiness;
  const biz = data?.business ?? null;
  const canCreate = !!ready?.signerSupportsRemediation && !!biz?.mayManage;
  return (
    <div className="space-y-4 p-4 sm:p-6">
      <PageHeader title="Remediation rules" description="Fix known problems automatically when a monitor fires: an approved catalog action, run within limits, counted as working only when the monitor clears.">
        {canCreate && !creating && <Button size="sm" onClick={() => setCreating(true)} data-testid="remediation-new"><Plus className="h-4 w-4 mr-1" />New rule</Button>}
      </PageHeader>
      {isPlatformAdmin && (
        <div className="max-w-xs space-y-1">
          <Label htmlFor="rem-biz" className="text-xs">Customer</Label>
          <select id="rem-biz" className={selectClass} value={picked} onChange={(e) => { setPicked(e.target.value); setCreating(false); }} data-testid="remediation-business">
            <option value="">All customers</option>
            {businesses.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
          </select>
        </div>
      )}
      {ready && ready.why && <p className="rounded-md border border-status-warning-base/40 bg-status-warning-soft p-3 text-xs" data-testid="remediation-not-ready">{ready.why}</p>}
      {ready && !ready.sweep.enabled && <p className="rounded-md border p-3 text-xs" data-testid="remediation-sweep-off">The monitoring sweep is off on this server (MONITOR_SWEEP=off): no rule acts until it is turned back on.</p>}
      {biz && (
        <Card data-testid="remediation-switch" data-enabled={biz.enabled ? '1' : '0'}>
          <CardContent className="flex flex-wrap items-center gap-3 pt-4 text-sm">
            <span>Automatic remediation for this customer:</span>
            <StatusBadge tone={biz.enabled ? 'warning' : 'neutral'} label={biz.enabled ? 'On' : 'Off'} />
            {biz.mayManage && (biz.enabled
              ? <Button size="sm" variant="outline" disabled={toggle.isPending} onClick={() => toggle.mutate(false)} data-testid="remediation-turn-off">Turn off</Button>
              : <Button size="sm" disabled={toggle.isPending} onClick={() => toggle.mutate(true)} data-testid="remediation-turn-on">Turn on{askChange ? ' (confirm it is you)' : ''}</Button>)}
            <span className="w-full text-xs text-muted-foreground">Off by default. While it is off, no rule of this customer does anything, not even a dry run. Turning it off stops every rule at once; plans already delivered run to their own result.</span>
          </CardContent>
        </Card>
      )}
      <div className="max-w-4xl space-y-1 rounded-md border bg-muted/30 p-3 text-xs text-muted-foreground">
        <p>A rule names a monitor (or alert kinds and a minimum severity), where it applies, one catalog action with fixed parameters (start the Print Spooler, start or restart one named Windows service, or an approved library script with fixed arguments) and its limits. It is never a free-form command.</p>
        <p>The approval signer approves it once: one approver for a low risk action (the Print Spooler on workstations only), two for anything else. Then it signs each remediation plan itself, but only the rule&apos;s exact action on a device of the rule&apos;s customer, within the cooldown and the limits, which it counts from its own records.</p>
        <p>A new rule is a dry run: it records what it would have run and runs nothing. Maintenance windows, blackouts, a containment pause on actions, an offline device and a device being offboarded all stop it. An attempt succeeds only when the monitor clears afterwards; after the rule&apos;s attempts the alert is left open for a person.</p>
      </div>
      {creating && biz && <NewRule businessId={biz.id} onDone={(id) => { setCreating(false); qc.invalidateQueries({ queryKey: ['remediation-rules'] }); if (id) router.push(`/automation/remediation/${id}`); }} />}
      <Card>
        <CardContent className="pt-4">
          {isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
          {error && <p className="text-sm text-destructive" data-testid="remediation-error">{apiMessage(error, 'Could not load remediation rules.')}</p>}
          {data && data.rules.length === 0 && (
            <div className="py-6 text-center text-sm text-muted-foreground" data-testid="remediation-empty">
              <Wrench className="mx-auto mb-2 h-6 w-6" aria-hidden />
              No remediation rules yet.{!biz && isPlatformAdmin ? ' Choose a customer to make one.' : ''}
            </div>
          )}
          {data && data.rules.length > 0 && (
            <ScrollRegion label="Remediation rules" className="overflow-x-auto">
              <table className="w-full text-sm" data-testid="remediation-list">
                <thead className="text-left text-xs text-muted-foreground">
                  <tr><th className="px-2 py-1">Rule</th><th className="px-2 py-1">When and what</th><th className="px-2 py-1">Attempts</th><th className="px-2 py-1">Expires</th></tr>
                </thead>
                <tbody>
                  {data.rules.map((r) => (
                    <tr key={r.id} className="border-t align-top" data-rule-id={r.id}>
                      <td className="px-2 py-2">
                        <Link className="font-medium hover:underline" href={`/automation/remediation/${r.id}`}>{r.name}</Link>
                        <div className="mt-1"><RuleBadges status={r.status} mode={r.mode} /></div>
                        {isPlatformAdmin && !picked && <p className="text-xs text-muted-foreground">{r.businessName}</p>}
                      </td>
                      <td className="px-2 py-2 text-xs">{r.trigger}: {r.task}<br /><span className="text-muted-foreground">{r.scope}</span></td>
                      <td className="px-2 py-2 text-xs whitespace-nowrap">{(r.counts.cleared ?? 0)} cleared · {(r.counts.not_cleared ?? 0) + (r.counts.failed ?? 0)} did not · {r.counts.dry_run ?? 0} dry run</td>
                      <td className="px-2 py-2 text-xs whitespace-nowrap">{formatDate(r.expiresAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </ScrollRegion>
          )}
        </CardContent>
      </Card>
      <p className="text-xs text-muted-foreground">Automatic remediation has been tested against a simulated agent and a scratch database, not yet on a real Windows computer.</p>
    </div>
  );
}

function NewRule({ businessId, onDone }: { businessId: string; onDone: (id: string | null) => void }) {
  const { toast } = useToast();
  const askCreate = useAsks('automation.policy');
  const [name, setName] = useState('');
  const [reason, setReason] = useState('');
  const [monitorKey, setMonitorKey] = useState('');
  const [minSeverity, setMinSeverity] = useState<'INFO' | 'WARNING' | 'CRITICAL'>('WARNING');
  const [taskKind, setTaskKind] = useState<'service' | 'spooler_start'>('service');
  const [service, setService] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [op, setOp] = useState<'start' | 'restart'>('start');
  const [scopeKind, setScopeKind] = useState<'business' | 'site' | 'group'>('business');
  const [scopeId, setScopeId] = useState('');
  const [workstationsOnly, setWorkstationsOnly] = useState(false);
  const [limits, setLimits] = useState({ cooldownMinutes: 30, maxAttemptsPerAlert: 2, maxPerHour: 5, maxPerDevicePerDay: 4 });
  const [verifyMinutes, setVerifyMinutes] = useState(10);
  const [expiresInDays, setExpiresInDays] = useState(30);
  const { data: monitors = [] } = useQuery({ queryKey: ['monitor-rules', businessId], queryFn: () => monitoringApi.rules(businessId).then((r) => ((r.data.data as { rules: MonitorRule[] }).rules ?? [])) });
  const { data: sites = [] } = useQuery({ queryKey: ['sites', businessId], enabled: scopeKind === 'site', queryFn: () => sitesApi.list(businessId).then((r) => ((r.data as { data?: { id: string; name: string }[] }).data ?? [])) });
  const { data: groups = [] } = useQuery({ queryKey: ['device-groups', businessId], enabled: scopeKind === 'group', queryFn: () => automationApi.groups(businessId).then((r) => ((r.data as { data?: { id: string; name: string }[] }).data ?? [])) });
  const keys = [...new Map(monitors.map((m) => [m.key, m])).values()];
  const create = useMutation({
    mutationFn: () => {
      const body: RemediationCreateInput = {
        businessId, name: name.trim(), reason: reason.trim(),
        trigger: { monitorKey: monitorKey || null, kinds: [], minSeverity },
        scope: scopeKind === 'business' ? { kind: 'business' } : scopeKind === 'site' ? { kind: 'site', siteId: scopeId } : { kind: 'group', groupId: scopeId },
        workstationsOnly,
        task: taskKind === 'spooler_start' ? { kind: 'spooler_start' } : { kind: 'service', service: service.trim(), displayName: displayName.trim(), op },
        limits, verifyMinutes, expiresInDays,
      };
      return remediationApi.create(body);
    },
    onSuccess: (r) => { toast({ title: 'Rule proposed', description: 'Approve it on the approval signer. It starts as a dry run.' }); onDone((r.data.data as { id: string }).id); },
    onError: (e) => toast({ title: 'Refused', description: apiMessage(e, 'The rule was refused.'), variant: 'destructive' }),
  });
  const num = (k: keyof typeof limits) => (e: ChangeEvent<HTMLInputElement>) => setLimits({ ...limits, [k]: Number(e.target.value) });
  const ok = name.trim().length >= 3 && reason.trim().length >= 3 && !!monitorKey && (taskKind === 'spooler_start' || (service.trim() && displayName.trim())) && (scopeKind === 'business' || !!scopeId);
  return (
    <Card data-testid="remediation-form">
      <CardHeader><CardTitle className="text-base">New remediation rule</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1"><Label htmlFor="rem-name" className="text-xs">Name</Label><Input id="rem-name" value={name} maxLength={120} onChange={(e) => setName(e.target.value)} data-testid="remediation-name" /></div>
          <div className="space-y-1">
            <Label htmlFor="rem-monitor" className="text-xs">When this monitor fires</Label>
            <select id="rem-monitor" className={selectClass} value={monitorKey} onChange={(e) => setMonitorKey(e.target.value)} data-testid="remediation-monitor">
              <option value="">Choose a monitor…</option>
              {keys.map((m) => <option key={m.key} value={m.key}>{m.name} ({m.key})</option>)}
            </select>
          </div>
          <div className="space-y-1">
            <Label htmlFor="rem-sev" className="text-xs">At least this severity</Label>
            <select id="rem-sev" className={selectClass} value={minSeverity} onChange={(e) => setMinSeverity(e.target.value as typeof minSeverity)}>
              <option value="INFO">Info</option><option value="WARNING">Warning</option><option value="CRITICAL">Critical</option>
            </select>
          </div>
          <div className="space-y-1">
            <Label htmlFor="rem-scope" className="text-xs">On devices in</Label>
            <select id="rem-scope" className={selectClass} value={scopeKind} onChange={(e) => { setScopeKind(e.target.value as typeof scopeKind); setScopeId(''); }} data-testid="remediation-scope">
              <option value="business">The whole customer</option><option value="site">One site</option><option value="group">One device group</option>
            </select>
          </div>
          {scopeKind !== 'business' && (
            <div className="space-y-1">
              <Label htmlFor="rem-scope-id" className="text-xs">{scopeKind === 'site' ? 'Site' : 'Device group'}</Label>
              <select id="rem-scope-id" className={selectClass} value={scopeId} onChange={(e) => setScopeId(e.target.value)}>
                <option value="">Choose…</option>
                {(scopeKind === 'site' ? sites : groups).map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
              </select>
            </div>
          )}
          <div className="space-y-1">
            <Label htmlFor="rem-task" className="text-xs">Run this action</Label>
            <select id="rem-task" className={selectClass} value={taskKind} onChange={(e) => setTaskKind(e.target.value as typeof taskKind)} data-testid="remediation-task">
              <option value="service">Start or restart one Windows service</option><option value="spooler_start">Start the Print Spooler</option>
            </select>
          </div>
          {taskKind === 'service' && (<>
            <div className="space-y-1"><Label htmlFor="rem-svc" className="text-xs">Service name</Label><Input id="rem-svc" value={service} maxLength={64} onChange={(e) => setService(e.target.value)} placeholder="e.g. Spooler" data-testid="remediation-service" /></div>
            <div className="space-y-1"><Label htmlFor="rem-svc-dn" className="text-xs">Display name, exactly as the device shows it</Label><Input id="rem-svc-dn" value={displayName} maxLength={256} onChange={(e) => setDisplayName(e.target.value)} placeholder="e.g. Print Spooler" data-testid="remediation-display-name" /></div>
            <div className="space-y-1">
              <Label htmlFor="rem-op" className="text-xs">Operation</Label>
              <select id="rem-op" className={selectClass} value={op} onChange={(e) => setOp(e.target.value as typeof op)}><option value="start">Start</option><option value="restart">Restart</option></select>
            </div>
          </>)}
          <label className="flex items-center gap-2 text-xs sm:col-span-2"><input type="checkbox" checked={workstationsOnly} onChange={(e) => setWorkstationsOnly(e.target.checked)} /> Workstations only{taskKind === 'spooler_start' ? ' (the Print Spooler start on workstations only is low risk: one approver)' : ''}</label>
          <div className="space-y-1"><Label htmlFor="rem-cool" className="text-xs">Minutes between attempts on one device</Label><Input id="rem-cool" type="number" min={5} max={1440} value={limits.cooldownMinutes} onChange={num('cooldownMinutes')} /></div>
          <div className="space-y-1"><Label htmlFor="rem-max" className="text-xs">Attempts per alert before a person takes over</Label><Input id="rem-max" type="number" min={1} max={5} value={limits.maxAttemptsPerAlert} onChange={num('maxAttemptsPerAlert')} /></div>
          <div className="space-y-1"><Label htmlFor="rem-hour" className="text-xs">At most per hour (whole rule)</Label><Input id="rem-hour" type="number" min={1} max={20} value={limits.maxPerHour} onChange={num('maxPerHour')} /></div>
          <div className="space-y-1"><Label htmlFor="rem-day" className="text-xs">At most per device per day</Label><Input id="rem-day" type="number" min={1} max={12} value={limits.maxPerDevicePerDay} onChange={num('maxPerDevicePerDay')} /></div>
          <div className="space-y-1"><Label htmlFor="rem-verify" className="text-xs">Minutes for the monitor to clear after the action</Label><Input id="rem-verify" type="number" min={2} max={120} value={verifyMinutes} onChange={(e) => setVerifyMinutes(Number(e.target.value))} /></div>
          <div className="space-y-1"><Label htmlFor="rem-exp" className="text-xs">Expires after (days, at most 90)</Label><Input id="rem-exp" type="number" min={1} max={90} value={expiresInDays} onChange={(e) => setExpiresInDays(Number(e.target.value))} /></div>
          <div className="space-y-1 sm:col-span-2"><Label htmlFor="rem-reason" className="text-xs">Why (shown to the approvers)</Label><Input id="rem-reason" value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} data-testid="remediation-reason" /></div>
        </div>
        <div className="flex gap-2">
          <Button size="sm" disabled={!ok || create.isPending} onClick={() => create.mutate()} data-testid="remediation-create">{create.isPending && <Loader2 className="h-4 w-4 mr-1 animate-spin" />}Propose the rule{askCreate ? ' (confirm it is you)' : ''}</Button>
          <Button size="sm" variant="outline" onClick={() => onDone(null)}>Cancel</Button>
        </div>
      </CardContent>
    </Card>
  );
}
