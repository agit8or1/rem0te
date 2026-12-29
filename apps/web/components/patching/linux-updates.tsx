'use client';

/**
 * Linux update inventory, pending approvals and approval rules (0.258, §260,
 * pm.linux-update-inventory, pm.linux-approvals-console).
 *
 * What the device reported, as it reported it: installed and available
 * versions, size, repository, security and severity (or "not known"), CVEs as
 * possible matches and advisories, kernel / held / protected / essential, the
 * restart and service-restart state. Nothing here installs, scans or restarts
 * anything: those arrive with the management worker's signed plans, and no
 * control for them is drawn until they work. Approving is a separate
 * permission from requesting, and nobody approves their own request.
 */

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { linuxUpdatesApi, type LinuxDecisionAction, type LinuxItemRef } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { bytes, complianceLabel, coverageWords, decisionLabel, kernelMix, securityWords, triState } from '@/lib/linux-updates';
import { Loader2, PackageCheck, ScrollText } from 'lucide-react';

interface Cve { id: string; kev: boolean; match: 'possible' | 'fixed_in_installed'; words: string }
interface Upd {
  name: string; arch: string; installed: string | null; candidate: string; repo: string; origin: string | null; sizeBytes: number | null;
  security: boolean | null; severity: string | null; cves: Cve[]; advisories: { id: string; url: string | null }[];
  kernel: boolean; essential: boolean; held: boolean; protected: boolean; source: string; firstSeenAt: string;
  decision: { state: string; words: string; at: string | null; approvalId: string | null; decidable: boolean; kernel: boolean; supersededVersion: string | null };
}
interface Inv {
  source: 'worker_signed' | 'readonly_agent'; scannedAt: string; os: { pretty?: string } | null; arch: string | null;
  kernel: { running: string | null; newestInstalled: string | null }; pm: { kind: string; version: string | null } | null; securityCoverage: string | null;
  refresh: { at: string | null; ok: boolean | null }; holds: { name: string; kind: string }[];
  reboot: { required: boolean | null; reason: string | null; mechanism: string | null }; restartServices: string[] | null;
  autoUpdaters: { name: string; enabled: boolean | null; active: boolean | null }[]; errors: { code: string; message: string }[]; scanOk: boolean;
}
interface View {
  linux: boolean; inventory: Inv | null; updates: Upd[];
  compliance: { compliant: boolean; state: string; reasons: { code: string; words: string }[] } | null;
  rules?: { set: boolean; unreadable: boolean; emergency: { until: string; reason: string } | null };
  may?: { request: boolean; approve: boolean; forgetKey: boolean };
}

const REASON = { required: true, minLength: 3, maxLength: 200 } as const;
const selectClass = 'flex h-9 rounded-md border border-input bg-background px-2 text-sm';
const keyOf = (u: { name: string; arch: string }) => `${u.name}\u0000${u.arch}`;

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

/** Request / approve / deny / defer for the selected updates; the server decides each one and says why it refused any. */
function useDecide(onDone: () => void) {
  const { toast } = useToast();
  return useMutation({
    mutationFn: (b: { action: LinuxDecisionAction; items: LinuxItemRef[]; reason: string; until?: string; kernel?: true }) => linuxUpdatesApi.decide(b).then((r) => r.data.data as { results: { ok: boolean; name: string; message?: string }[] }),
    onSuccess: (d) => {
      const bad = d.results.filter((r) => !r.ok);
      onDone();
      toast(bad.length
        ? { title: `${d.results.length - bad.length} done, ${bad.length} refused`, description: bad.slice(0, 3).map((r) => `${r.name}: ${r.message}`).join(' '), variant: 'destructive' }
        : { title: 'Done', description: `${d.results.length} update(s).` });
    },
    onError: (e) => toast({ title: 'Not done', description: apiMessage(e, 'The request was refused.'), variant: 'destructive' }),
  });
}

function DecisionBar({ selected, may, onAct, busy }: { selected: { kernel: boolean }[]; may: { request: boolean; approve: boolean }; onAct: (a: LinuxDecisionAction, days?: number) => void; busy: boolean }) {
  const [days, setDays] = useState('7');
  const mix = kernelMix(selected.map((s) => s.kernel));
  if (!may.request && !may.approve) return null;
  const none = selected.length === 0;
  return (
    <div className="flex flex-wrap items-center gap-2 text-xs" data-testid="linux-decision-bar">
      <span className="text-muted-foreground">{none ? 'Select updates to act on them.' : `${selected.length} selected.`}</span>
      {may.request && <Button size="sm" variant="outline" disabled={none || busy} onClick={() => onAct('request')}>Request approval</Button>}
      {may.approve && <>
        <Button size="sm" variant="outline" disabled={none || busy || !!mix} onClick={() => onAct('approve')}>{selected.length && selected.every((s) => s.kernel) ? 'Approve kernel update' : 'Approve'}</Button>
        <Button size="sm" variant="outline" disabled={none || busy} onClick={() => onAct('deny')}>Deny</Button>
        <Label htmlFor="linux-defer-days" className="text-xs">Defer for</Label>
        <select id="linux-defer-days" className={selectClass} value={days} onChange={(e) => setDays(e.target.value)}>
          {[1, 3, 7, 14, 30].map((d) => <option key={d} value={d}>{d} day{d === 1 ? '' : 's'}</option>)}
        </select>
        <Button size="sm" variant="outline" disabled={none || busy} onClick={() => onAct('defer', Number(days))}>Defer</Button>
      </>}
      {mix && <span className="text-status-warning">{mix}</span>}
    </div>
  );
}

function CveList({ cves }: { cves: Cve[] }) {
  if (!cves.length) return null;
  return (
    <ul className="flex flex-wrap gap-1">
      {cves.slice(0, 12).map((c) => (
        <li key={c.id} title={c.words}>
          <span className="font-mono">{c.id}</span>
          <span className="text-muted-foreground"> ({c.match === 'fixed_in_installed' ? 'already fixed in the installed build' : 'possible'}{c.kev ? ', known exploited' : ''})</span>
        </li>
      ))}
      {cves.length > 12 && <li className="text-muted-foreground">and {cves.length - 12} more</li>}
    </ul>
  );
}

/** The device's Linux updates, on its Patches tab. */
export function LinuxUpdatesCard({ endpointId }: { endpointId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const [sel, setSel] = useState<Set<string>>(new Set());
  const { data, isError } = useQuery<View>({
    queryKey: ['linux-updates', endpointId],
    queryFn: () => linuxUpdatesApi.endpoint(endpointId).then((r) => r.data.data),
    retry: false, refetchInterval: 60_000,
  });
  const refresh = () => { setSel(new Set()); qc.invalidateQueries({ queryKey: ['linux-updates'] }); };
  const decide = useDecide(refresh);
  const revoke = useMutation({
    mutationFn: (b: { ids: string[]; reason: string }) => linuxUpdatesApi.revoke(b),
    onSuccess: () => { refresh(); toast({ title: 'Revoked', description: 'The update is decided again by the rules, or by a person.' }); },
    onError: (e) => toast({ title: 'Not revoked', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  const forget = useMutation({
    mutationFn: () => linuxUpdatesApi.forgetKey(endpointId),
    onSuccess: () => { refresh(); toast({ title: 'Pinned key forgotten', description: 'The device reads as not scanned until its next signed scan, whose key is then pinned.' }); },
    onError: (e) => toast({ title: 'Not forgotten', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  if (isError) return <Card data-testid="linux-updates"><CardContent className="pt-4 text-xs text-muted-foreground">The Linux update inventory could not be read.</CardContent></Card>;
  if (!data) return <p className="text-sm text-muted-foreground">Loading…</p>;
  if (!data.linux) return null;
  const inv = data.inventory;
  const may = data.may ?? { request: false, approve: false, forgetKey: false };
  const comp = complianceLabel(data.compliance?.state);
  const selectable = data.updates.filter((u) => u.decision.decidable && (may.request || may.approve));
  const chosen = data.updates.filter((u) => sel.has(keyOf(u)));
  const act = async (action: LinuxDecisionAction, days?: number) => {
    const words = { request: 'Request approval', approve: chosen.every((u) => u.kernel) ? 'Approve the kernel update' : 'Approve', deny: 'Deny', defer: `Defer for ${days} day(s)` }[action];
    const reason = await confirmAsk({
      title: `${words}: ${chosen.length} update(s)?`,
      description: action === 'approve' ? 'Each approval names the exact version shown. A different version later needs a new approval.' : action === 'request' ? 'Someone else with approver permission decides each request.' : 'Recorded with your reason in the audit log.',
      confirmLabel: words, destructive: action === 'deny',
      reason: { label: 'Reason', hint: 'Recorded in the audit log.', ...REASON },
    });
    if (!reason) return;
    decide.mutate({
      action, reason, items: chosen.map((u) => ({ endpointId, name: u.name, arch: u.arch, version: u.candidate })),
      ...(action === 'defer' ? { until: new Date(Date.now() + (days ?? 7) * 86_400_000).toISOString() } : {}),
      ...(action === 'approve' && chosen.every((u) => u.kernel) ? { kernel: true as const } : {}),
    });
  };
  return (
    <Card data-testid="linux-updates">
      <CardHeader className="pb-3 flex flex-row flex-wrap items-center justify-between gap-2 space-y-0">
        <CardTitle className="text-sm flex items-center gap-2"><PackageCheck className="h-4 w-4" />Linux updates</CardTitle>
        <span className="flex flex-wrap items-center gap-2">
          {inv && <StatusBadge tone={inv.source === 'worker_signed' ? 'neutral' : 'unknown'} label={inv.source === 'worker_signed' ? 'Signed by the management worker' : 'Read-only agent: security not known'} />}
          <StatusBadge tone={comp.tone} label={comp.label} data-testid="linux-compliance" />
        </span>
      </CardHeader>
      <CardContent className="space-y-3 text-xs">
        {!inv && <p className="text-muted-foreground">No Linux update scan has been received from this device yet.</p>}
        {data.compliance && data.compliance.reasons.length > 0 && (
          <ul className="list-disc pl-5 space-y-0.5" aria-label="Why this device is not compliant">
            {data.compliance.reasons.map((r) => <li key={r.code}>{r.words}</li>)}
          </ul>
        )}
        {data.rules?.emergency && <p className="text-status-warning">An emergency policy is in force until {formatDate(data.rules.emergency.until)}: {data.rules.emergency.reason}</p>}
        {inv && (
          <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-2">
            <div><dt className="inline text-muted-foreground">Scanned: </dt><dd className="inline">{formatDate(inv.scannedAt)}{inv.scanOk ? '' : ' (failed or with errors)'}</dd></div>
            <div><dt className="inline text-muted-foreground">System: </dt><dd className="inline">{inv.os?.pretty ?? 'not known'}{inv.arch ? `, ${inv.arch}` : ''}</dd></div>
            <div><dt className="inline text-muted-foreground">Package manager: </dt><dd className="inline">{inv.pm ? `${inv.pm.kind}${inv.pm.version ? ` ${inv.pm.version}` : ''}` : 'not reported'}</dd></div>
            <div><dt className="inline text-muted-foreground">Kernel: </dt><dd className="inline">{inv.kernel.running ?? 'not reported'}{inv.kernel.newestInstalled && inv.kernel.newestInstalled !== inv.kernel.running ? `, newest installed ${inv.kernel.newestInstalled}` : ''}</dd></div>
            <div><dt className="inline text-muted-foreground">Restart required: </dt><dd className="inline">{triState(inv.reboot.required, `Yes${inv.reboot.reason ? ` (${inv.reboot.reason})` : ''}`, 'No')}</dd></div>
            <div><dt className="inline text-muted-foreground">Services to restart: </dt><dd className="inline">{inv.restartServices === null ? 'Not known' : inv.restartServices.length ? inv.restartServices.join(', ') : 'None'}</dd></div>
            <div><dt className="inline text-muted-foreground">Repositories refreshed: </dt><dd className="inline">{triState(inv.refresh.ok, `Yes${inv.refresh.at ? `, ${formatDate(inv.refresh.at)}` : ''}`, 'No, the refresh failed')}</dd></div>
            <div><dt className="inline text-muted-foreground">Automatic updaters: </dt><dd className="inline">{inv.autoUpdaters.length ? inv.autoUpdaters.map((a) => `${a.name} (${triState(a.enabled, 'enabled', 'disabled', 'state not known')})`).join(', ') : 'None reported'}</dd></div>
            <div className="sm:col-span-2"><dt className="inline text-muted-foreground">Security metadata: </dt><dd className="inline">{coverageWords(inv.securityCoverage)}</dd></div>
            {inv.holds.length > 0 && <div className="sm:col-span-2"><dt className="inline text-muted-foreground">Holds on the device: </dt><dd className="inline">{inv.holds.map((h) => `${h.name} (${h.kind})`).join(', ')}</dd></div>}
          </dl>
        )}
        {inv && inv.errors.length > 0 && <ul className="text-status-critical space-y-0.5">{inv.errors.slice(0, 10).map((e, i) => <li key={`${e.code}-${i}`}>{e.message}</li>)}</ul>}
        {!data.rules?.set && inv?.source === 'worker_signed' && <p className="text-muted-foreground">No approval rules are set for this customer: a person approves every update. Rules are set under Patching → Linux.</p>}
        {data.updates.length === 0 && inv && <p>No updates reported.</p>}
        {data.updates.length > 0 && <>
          {selectable.length > 0 && <DecisionBar selected={chosen} may={may} busy={decide.isPending} onAct={act} />}
          <ScrollRegion label="Linux updates" className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-muted-foreground">
                <tr>
                  {selectable.length > 0 && <th className="py-1 pr-2"><span className="sr-only">Select</span></th>}
                  <th className="py-1 pr-2">Package</th><th className="py-1 pr-2">Installed → available</th><th className="py-1 pr-2">Repository</th>
                  <th className="py-1 pr-2">Security</th><th className="py-1 pr-2">CVEs and advisories</th><th className="py-1 pr-2">Approval</th>
                </tr>
              </thead>
              <tbody>
                {data.updates.map((u) => {
                  const k = keyOf(u);
                  const d = decisionLabel(u.decision.state);
                  return (
                    <tr key={k} className="border-t align-top" data-testid="linux-update-row" data-state={u.decision.state}>
                      {selectable.length > 0 && (
                        <td className="py-1 pr-2">
                          {u.decision.decidable && (
                            <label className="flex min-h-6 min-w-6 items-center"><input type="checkbox" aria-label={`Select ${u.name}`} checked={sel.has(k)}
                              onChange={(e) => setSel((s) => { const n = new Set(s); if (e.target.checked) n.add(k); else n.delete(k); return n; })} /></label>
                          )}
                        </td>
                      )}
                      <td className="py-1 pr-2">
                        <span className="font-medium">{u.name}</span> <span className="text-muted-foreground">{u.arch}</span>
                        <span className="mt-0.5 flex flex-wrap gap-1">
                          {u.kernel && <StatusBadge tone="neutral" label="Kernel" />}
                          {u.held && <StatusBadge tone="neutral" label="Held" />}
                          {u.protected && <StatusBadge tone="neutral" label="Protected" />}
                          {u.essential && <StatusBadge tone="neutral" label="Essential" />}
                        </span>
                      </td>
                      <td className="py-1 pr-2 font-mono">{u.installed ?? 'not installed'} → {u.candidate}<div className="font-sans text-muted-foreground">{bytes(u.sizeBytes)}</div></td>
                      <td className="py-1 pr-2">{u.repo}{u.origin ? <div className="text-muted-foreground">{u.origin}</div> : null}</td>
                      <td className="py-1 pr-2">{securityWords(u.security, u.severity)}</td>
                      <td className="py-1 pr-2">
                        <CveList cves={u.cves} />
                        {u.advisories.length > 0 && (
                          <ul className="flex flex-wrap gap-1">
                            {u.advisories.slice(0, 6).map((a) => <li key={a.id}>{a.url ? <a className="underline" href={a.url} target="_blank" rel="noopener noreferrer">{a.id}</a> : a.id}</li>)}
                          </ul>
                        )}
                        {!u.cves.length && !u.advisories.length && <span className="text-muted-foreground">None reported</span>}
                      </td>
                      <td className="py-1 pr-2 space-y-1">
                        <StatusBadge tone={d.tone} label={d.label} />
                        <p>{u.decision.words}</p>
                        {may.approve && u.decision.approvalId && ['approved', 'denied', 'deferred', 'requested'].includes(u.decision.state) && (
                          <Button size="sm" variant="ghost" className="h-7 text-xs" disabled={revoke.isPending}
                            onClick={async () => {
                              const reason = await confirmAsk({ title: `Revoke the ${d.label.toLowerCase()} record for ${u.name}?`, description: 'The update is then decided again by the rules, or by a person.', confirmLabel: 'Revoke', destructive: true, reason: { label: 'Reason', hint: 'Recorded in the audit log.', ...REASON } });
                              if (reason) revoke.mutate({ ids: [u.decision.approvalId!], reason });
                            }}>Revoke</Button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </ScrollRegion>
        </>}
        {may.forgetKey && (
          <div className="border-t pt-2">
            <Button size="sm" variant="ghost" className="h-7 text-xs" disabled={forget.isPending}
              onClick={async () => {
                const ok = await confirmAsk({ title: 'Forget the pinned worker key?', description: 'Only when the management worker was reinstalled and its new key is expected. The inventory is cleared and the next signed scan pins the key it names.', confirmLabel: 'Forget the key', destructive: true });
                if (ok) forget.mutate();
              }}>Forget the pinned worker key</Button>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

interface PendingItem {
  endpointId: string; device: string; name: string; arch: string; installed: string | null; candidate: string; repo: string;
  security: boolean | null; severity: string | null; kernel: boolean; protected: boolean; essential: boolean; cves: number;
  state: string; words: string; supersededVersion: string | null;
  request: { id: string; by: string | null; mine: boolean; at: string | null; reason: string | null } | null;
}

/** Updates of one customer's Linux devices that wait for a person, with bulk decisions. */
export function LinuxPendingApprovals({ businessId }: { businessId: string }) {
  const qc = useQueryClient();
  const confirmAsk = useConfirm();
  const [sel, setSel] = useState<Set<string>>(new Set());
  const { data, isError } = useQuery<{ items: PendingItem[]; more: boolean; rulesSet: boolean; may: { approve: boolean; approveWhy: string | null } }>({
    queryKey: ['linux-pending', businessId],
    queryFn: () => linuxUpdatesApi.pending(businessId).then((r) => r.data.data),
    retry: false, refetchInterval: 60_000,
  });
  const decide = useDecide(() => { setSel(new Set()); qc.invalidateQueries({ queryKey: ['linux-pending'] }); qc.invalidateQueries({ queryKey: ['linux-updates'] }); });
  if (isError) return <p className="text-sm text-muted-foreground">Pending Linux approvals could not be read.</p>;
  if (!data) return <p className="text-sm text-muted-foreground">Loading…</p>;
  const id = (i: PendingItem) => `${i.endpointId}\u0000${i.name}\u0000${i.arch}`;
  const chosen = data.items.filter((i) => sel.has(id(i)));
  const act = async (action: LinuxDecisionAction, days?: number) => {
    const words = { request: 'Request approval', approve: 'Approve', deny: 'Deny', defer: `Defer for ${days} day(s)` }[action];
    const reason = await confirmAsk({
      title: `${words}: ${chosen.length} update(s)?`, description: action === 'approve' ? 'Each approval names the exact version shown, on that device. A different version later needs a new approval.' : 'Recorded with your reason in the audit log.',
      confirmLabel: words, destructive: action === 'deny', reason: { label: 'Reason', hint: 'Recorded in the audit log.', ...REASON },
    });
    if (!reason) return;
    decide.mutate({
      action, reason, items: chosen.map((i) => ({ endpointId: i.endpointId, name: i.name, arch: i.arch, version: i.candidate })),
      ...(action === 'defer' ? { until: new Date(Date.now() + (days ?? 7) * 86_400_000).toISOString() } : {}),
      ...(action === 'approve' && chosen.length && chosen.every((i) => i.kernel) ? { kernel: true as const } : {}),
    });
  };
  return (
    <Card data-testid="linux-pending">
      <CardHeader className="pb-3"><CardTitle className="text-sm flex items-center gap-2"><PackageCheck className="h-4 w-4" />Pending Linux approvals</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-xs">
        <p className="text-muted-foreground">Updates reported by the Linux management worker that a person must decide: requested ones, and ones no rule approves (kernel, protected, essential, security not known, or no rule). An approval answers someone else&apos;s request, and names the exact version.</p>
        {!data.may.approve && data.may.approveWhy && <p className="text-muted-foreground">{data.may.approveWhy}</p>}
        {data.items.length === 0 ? <p>Nothing is waiting for a person.</p> : <>
          {data.may.approve && <DecisionBar selected={chosen} may={{ request: false, approve: true }} busy={decide.isPending} onAct={act} />}
          <ScrollRegion label="Pending Linux approvals" className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-muted-foreground"><tr>
                {data.may.approve && <th className="py-1 pr-2"><span className="sr-only">Select</span></th>}
                <th className="py-1 pr-2">Device</th><th className="py-1 pr-2">Package</th><th className="py-1 pr-2">Version</th><th className="py-1 pr-2">Security</th><th className="py-1 pr-2">State</th>
              </tr></thead>
              <tbody>
                {data.items.map((i) => {
                  const d = decisionLabel(i.state);
                  const mine = !!i.request?.mine;
                  return (
                    <tr key={id(i)} className="border-t align-top" data-testid="linux-pending-row">
                      {data.may.approve && <td className="py-1 pr-2"><label className="flex min-h-6 min-w-6 items-center"><input type="checkbox" aria-label={`Select ${i.name} on ${i.device}`} checked={sel.has(id(i))}
                        onChange={(e) => setSel((s) => { const n = new Set(s); if (e.target.checked) n.add(id(i)); else n.delete(id(i)); return n; })} /></label></td>}
                      <td className="py-1 pr-2"><a className="underline" href={`/endpoints/${i.endpointId}`}>{i.device}</a></td>
                      <td className="py-1 pr-2"><span className="font-medium">{i.name}</span> <span className="text-muted-foreground">{i.arch}</span>
                        <span className="mt-0.5 flex flex-wrap gap-1">{i.kernel && <StatusBadge tone="neutral" label="Kernel" />}{i.protected && <StatusBadge tone="neutral" label="Protected" />}{i.essential && <StatusBadge tone="neutral" label="Essential" />}</span></td>
                      <td className="py-1 pr-2 font-mono">{i.installed ?? 'not installed'} → {i.candidate}<div className="font-sans text-muted-foreground">{i.repo}</div></td>
                      <td className="py-1 pr-2">{securityWords(i.security, i.severity)}{i.cves ? `, ${i.cves} CVE(s)` : ''}</td>
                      <td className="py-1 pr-2 space-y-1">
                        <StatusBadge tone={d.tone} label={d.label} />
                        {i.request && <p>Requested by {i.request.by ?? 'someone'}{i.request.at ? `, ${formatDate(i.request.at)}` : ''}{i.request.reason ? `: ${i.request.reason}` : ''}{mine ? ' (you: someone else approves it)' : ''}</p>}
                        {!i.request && <p>{i.words}</p>}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </ScrollRegion>
          {data.more && <p className="text-muted-foreground">More are waiting than are shown here.</p>}
        </>}
      </CardContent>
    </Card>
  );
}

interface Rules {
  schema: string; criticalSecurityAfterHours: number | null; securityAfterHours: number | null; ordinaryAfterDays: number | null; approvalValidDays: number;
  manualOnly: boolean; approver: 'approver' | 'business_owner';
  exclusions: { name: string; until: string | null; reason: string }[]; repositories: { repo: string; rule: 'manual' | 'exclude' }[];
  emergency: { until: string; reason: string; securityAfterHours: number } | null;
}
interface RulesView { rules: Rules | null; revision: number | null; updatedAt: string | null; unreadable: boolean; mayEdit: boolean; why: string | null; templates: { id: string; name: string; description: string; rules: Rules }[] }

const numOrNull = (s: string) => (s.trim() === '' ? null : Number(s));
const str = (n: number | null) => (n === null ? '' : String(n));

/** The rule-template editor: load a template, edit it, save it for this customer. Nothing applies until it is saved. */
export function LinuxRulesEditor({ businessId }: { businessId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const { data, isError } = useQuery<RulesView>({ queryKey: ['linux-rules', businessId], queryFn: () => linuxUpdatesApi.rules(businessId).then((r) => r.data.data), retry: false });
  const [draft, setDraft] = useState<Rules | null>(null);
  const [tpl, setTpl] = useState('');
  const [ex, setEx] = useState({ name: '', until: '', reason: '' });
  const [repo, setRepo] = useState({ repo: '', rule: 'manual' as 'manual' | 'exclude' });
  const save = useMutation({
    mutationFn: (rules: Rules | null) => linuxUpdatesApi.setRules({ businessId, rules, revision: data?.revision ?? null }),
    onSuccess: () => { setDraft(null); qc.invalidateQueries({ queryKey: ['linux-rules'] }); qc.invalidateQueries({ queryKey: ['linux-pending'] }); qc.invalidateQueries({ queryKey: ['linux-updates'] }); toast({ title: 'Approval rules saved', description: 'They apply to every Linux device of this customer at once.' }); },
    onError: (e) => toast({ title: 'Not saved', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  if (isError) return <p className="text-sm text-muted-foreground">The Linux approval rules could not be read.</p>;
  if (!data) return <p className="text-sm text-muted-foreground">Loading…</p>;
  const r = draft;
  const set = (patch: Partial<Rules>) => setDraft((d) => (d ? { ...d, ...patch } : d));
  const hours = (label: string, id: string, v: number | null, on: (n: number | null) => void, unit: string) => (
    <div className="space-y-1">
      <Label htmlFor={id} className="text-xs">{label}</Label>
      <Input id={id} type="number" min={0} value={str(v)} placeholder="Blank: a person approves each" onChange={(e) => on(numOrNull(e.target.value))} aria-describedby={`${id}-unit`} />
      <p id={`${id}-unit`} className="text-xs text-muted-foreground">{unit} after the version is first seen; blank means a person approves each one.</p>
    </div>
  );
  return (
    <Card data-testid="linux-rules">
      <CardHeader className="pb-3"><CardTitle className="text-sm flex items-center gap-2"><ScrollText className="h-4 w-4" />Linux approval rules</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-xs">
        <p className="text-muted-foreground">Templates are starting points: nothing is approved by a rule until rules are saved for this customer. Kernel, protected and essential packages, and updates whose security is not known, always need a person. A person&apos;s approval names the exact version; a different version later needs a new approval.</p>
        {data.unreadable && <p className="text-status-critical">The stored rules could not be read, so no rule approves anything. Save new rules to replace them.</p>}
        {!r && (data.rules ? (
          <ul className="list-disc pl-5 space-y-0.5" data-testid="linux-rules-summary">
            <li>Critical security: {data.rules.criticalSecurityAfterHours === null ? 'a person approves each' : `approved ${data.rules.criticalSecurityAfterHours} hours after first seen`}</li>
            <li>Other security: {data.rules.securityAfterHours === null ? 'a person approves each' : `approved ${data.rules.securityAfterHours} hours after first seen`}</li>
            <li>Ordinary updates: {data.rules.ordinaryAfterDays === null ? 'a person approves each' : `held ${data.rules.ordinaryAfterDays} days, then approved`}</li>
            <li>A person&apos;s approval stands {data.rules.approvalValidDays} days. {data.rules.manualOnly ? 'This customer requires a person for every update.' : ''} {data.rules.approver === 'business_owner' ? 'Only Business Owners approve.' : ''}</li>
            <li>{data.rules.exclusions.length} excluded package(s), {data.rules.repositories.length} repository rule(s){data.rules.emergency ? `, an emergency policy until ${formatDate(data.rules.emergency.until)}` : ''}.</li>
            {data.updatedAt && <li>Last changed {formatDate(data.updatedAt)} (revision {data.revision}).</li>}
          </ul>
        ) : <p data-testid="linux-rules-none">No rules are set: a person approves every Linux update for this customer.</p>)}
        {!data.mayEdit && data.why && <p className="text-muted-foreground">{data.why}</p>}
        {data.mayEdit && !r && (
          <div className="flex flex-wrap items-end gap-2">
            <div className="space-y-1">
              <Label htmlFor="linux-rules-template" className="text-xs">Start from</Label>
              <select id="linux-rules-template" className={selectClass} value={tpl} onChange={(e) => setTpl(e.target.value)}>
                {data.rules && <option value="">The current rules</option>}
                {!data.rules && <option value="">Choose a template…</option>}
                {data.templates.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
              </select>
            </div>
            <Button size="sm" variant="outline" disabled={!tpl && !data.rules} data-testid="linux-rules-edit"
              onClick={() => setDraft(structuredClone(tpl ? data.templates.find((t) => t.id === tpl)!.rules : data.rules!))}>Edit</Button>
            {data.rules && <Button size="sm" variant="ghost" disabled={save.isPending} onClick={async () => {
              if (await confirmAsk({ title: 'Remove the approval rules?', description: 'Every Linux update of this customer then needs a person to approve it.', confirmLabel: 'Remove the rules', destructive: true })) save.mutate(null);
            }}>Remove the rules</Button>}
          </div>
        )}
        {r && (
          <form className="space-y-3 rounded-md border p-3" data-testid="linux-rules-form" onSubmit={async (e) => {
            e.preventDefault();
            if (await confirmAsk({ title: 'Save these approval rules?', description: 'They apply to every Linux device of this customer at once, and are recorded in the audit log with the rules they replace.', confirmLabel: 'Save rules' })) save.mutate(r);
          }}>
            <div className="grid gap-3 sm:grid-cols-3">
              {hours('Critical security updates', 'lr-critical', r.criticalSecurityAfterHours, (n) => set({ criticalSecurityAfterHours: n }), 'Hours')}
              {hours('Other security updates', 'lr-security', r.securityAfterHours, (n) => set({ securityAfterHours: n }), 'Hours')}
              {hours('Ordinary updates', 'lr-ordinary', r.ordinaryAfterDays, (n) => set({ ordinaryAfterDays: n }), 'Days held')}
            </div>
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="space-y-1">
                <Label htmlFor="lr-valid" className="text-xs">A person&apos;s approval stands (days, 1–90)</Label>
                <Input id="lr-valid" type="number" min={1} max={90} value={r.approvalValidDays} onChange={(e) => set({ approvalValidDays: Number(e.target.value) })} />
              </div>
              <div className="space-y-1">
                <Label htmlFor="lr-approver" className="text-xs">Who approves</Label>
                <select id="lr-approver" className={selectClass} value={r.approver} onChange={(e) => set({ approver: e.target.value as Rules['approver'] })}>
                  <option value="approver">Anyone who may approve for this customer</option>
                  <option value="business_owner">This customer&apos;s Business Owners only</option>
                </select>
              </div>
              <label className="flex min-h-6 items-center gap-2 pt-5"><input type="checkbox" checked={r.manualOnly} onChange={(e) => set({ manualOnly: e.target.checked })} />A person approves every update (no rule approves anything)</label>
            </div>
            <fieldset className="space-y-2">
              <legend className="font-medium">Excluded packages</legend>
              {r.exclusions.length === 0 && <p className="text-muted-foreground">None.</p>}
              <ul className="space-y-1">{r.exclusions.map((x, i) => (
                <li key={x.name} className="flex flex-wrap items-center gap-2"><span className="font-mono">{x.name}</span><span>{x.until ? `until ${formatDate(x.until)}` : 'indefinitely'}: {x.reason}</span>
                  <Button type="button" size="sm" variant="ghost" className="h-7 text-xs" onClick={() => set({ exclusions: r.exclusions.filter((_, j) => j !== i) })}>Remove {x.name}</Button></li>
              ))}</ul>
              <div className="grid gap-2 sm:grid-cols-4">
                <div className="space-y-1"><Label htmlFor="lr-ex-name" className="text-xs">Package</Label><Input id="lr-ex-name" value={ex.name} maxLength={200} onChange={(e) => setEx({ ...ex, name: e.target.value })} /></div>
                <div className="space-y-1"><Label htmlFor="lr-ex-until" className="text-xs">Until (blank: indefinitely)</Label><Input id="lr-ex-until" type="date" value={ex.until} onChange={(e) => setEx({ ...ex, until: e.target.value })} /></div>
                <div className="space-y-1"><Label htmlFor="lr-ex-reason" className="text-xs">Reason</Label><Input id="lr-ex-reason" value={ex.reason} maxLength={200} onChange={(e) => setEx({ ...ex, reason: e.target.value })} /></div>
                <div className="flex items-end"><Button type="button" size="sm" variant="outline" disabled={!ex.name.trim() || ex.reason.trim().length < 3}
                  onClick={() => { set({ exclusions: [...r.exclusions.filter((x) => x.name !== ex.name.trim()), { name: ex.name.trim(), until: ex.until ? new Date(`${ex.until}T00:00:00Z`).toISOString() : null, reason: ex.reason.trim() }] }); setEx({ name: '', until: '', reason: '' }); }}>Add exclusion</Button></div>
              </div>
            </fieldset>
            <fieldset className="space-y-2">
              <legend className="font-medium">Repository rules</legend>
              {r.repositories.length === 0 && <p className="text-muted-foreground">None: every repository follows the rules above.</p>}
              <ul className="space-y-1">{r.repositories.map((x, i) => (
                <li key={x.repo} className="flex flex-wrap items-center gap-2"><span className="font-mono">{x.repo}</span><span>{x.rule === 'manual' ? 'a person approves each update' : 'never approved'}</span>
                  <Button type="button" size="sm" variant="ghost" className="h-7 text-xs" onClick={() => set({ repositories: r.repositories.filter((_, j) => j !== i) })}>Remove {x.repo}</Button></li>
              ))}</ul>
              <div className="grid gap-2 sm:grid-cols-3">
                <div className="space-y-1"><Label htmlFor="lr-repo" className="text-xs">Repository, as the device reports it</Label><Input id="lr-repo" value={repo.repo} maxLength={200} onChange={(e) => setRepo({ ...repo, repo: e.target.value })} /></div>
                <div className="space-y-1"><Label htmlFor="lr-repo-rule" className="text-xs">Rule</Label>
                  <select id="lr-repo-rule" className={selectClass} value={repo.rule} onChange={(e) => setRepo({ ...repo, rule: e.target.value as 'manual' | 'exclude' })}>
                    <option value="manual">A person approves each update</option><option value="exclude">Never approved</option>
                  </select></div>
                <div className="flex items-end"><Button type="button" size="sm" variant="outline" disabled={!repo.repo.trim()}
                  onClick={() => { set({ repositories: [...r.repositories.filter((x) => x.repo !== repo.repo.trim()), { repo: repo.repo.trim(), rule: repo.rule }] }); setRepo({ repo: '', rule: 'manual' }); }}>Add repository rule</Button></div>
              </div>
            </fieldset>
            <fieldset className="space-y-2">
              <legend className="font-medium">Emergency policy</legend>
              <label className="flex min-h-6 items-center gap-2"><input type="checkbox" checked={!!r.emergency}
                onChange={(e) => set({ emergency: e.target.checked ? { until: new Date(Date.now() + 3 * 86_400_000).toISOString(), reason: '', securityAfterHours: 0 } : null })} />In force: security updates approved sooner, until a date (never kernel, protected or essential ones)</label>
              {r.emergency && (
                <div className="grid gap-2 sm:grid-cols-3">
                  <div className="space-y-1"><Label htmlFor="lr-em-until" className="text-xs">Until</Label><Input id="lr-em-until" type="date" value={r.emergency.until.slice(0, 10)} onChange={(e) => e.target.value && set({ emergency: { ...r.emergency!, until: new Date(`${e.target.value}T00:00:00Z`).toISOString() } })} /></div>
                  <div className="space-y-1"><Label htmlFor="lr-em-hours" className="text-xs">Security approved after (hours, 0–24)</Label><Input id="lr-em-hours" type="number" min={0} max={24} value={r.emergency.securityAfterHours} onChange={(e) => set({ emergency: { ...r.emergency!, securityAfterHours: Number(e.target.value) } })} /></div>
                  <div className="space-y-1"><Label htmlFor="lr-em-reason" className="text-xs">Reason</Label><Input id="lr-em-reason" value={r.emergency.reason} maxLength={200} onChange={(e) => set({ emergency: { ...r.emergency!, reason: e.target.value } })} /></div>
                </div>
              )}
            </fieldset>
            <div className="flex gap-2">
              <Button type="submit" size="sm" disabled={save.isPending} data-testid="linux-rules-save">{save.isPending && <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" />}Save rules</Button>
              <Button type="button" size="sm" variant="ghost" onClick={() => setDraft(null)}>Cancel</Button>
            </div>
          </form>
        )}
      </CardContent>
    </Card>
  );
}
