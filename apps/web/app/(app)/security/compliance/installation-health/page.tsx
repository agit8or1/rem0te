'use client';

/**
 * Installation health (0.319, sec.installation-health, §331;
 * docs/installation-health.md). This installation's own configuration, kept
 * apart from endpoint compliance, policy scores and customer findings.
 *
 * Display only. Every status, scope and mask is the server's: a Platform
 * Admin reads the whole installation (host details included) or one
 * business, a Business Owner their own business; anyone else is refused by
 * the route. Unknown and Not applicable are different words and never green.
 * An exception is granted with a reason, an owner and an expiry, and the
 * check keeps its real status beside it. Ending one asks with useConfirm.
 */
import * as React from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, Loader2, Printer, RefreshCw } from 'lucide-react';
import { api, businessesApi } from '@/lib/api-client';
import { usePermissions, CAP } from '@/lib/auth';
import { PageHeader } from '@/components/common/page-header';
import { StatusBadge } from '@/components/common/status-badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { Definition, Empty, PermissionChecking, Refused, Section, Table } from '@/components/reports/report-kit';
import { permissionGate } from '@/lib/permission-gate';
import { scopeParam } from '@/lib/scope-param';
import { useBrowserValue, useLocationSearch } from '@/lib/client-hooks';
import {
  SEVERITY_WORD, STATUS_TONE, STATUS_WORD, ihParams, statusTone, when, type IhCheck, type IhView,
} from '@/lib/installation-health';

const selectClass = 'h-9 rounded-md border border-input bg-background px-2 text-sm';
const retry = (n: number, e: unknown) => ![400, 403, 404].includes((e as { response?: { status?: number } })?.response?.status ?? 0) && n < 2;
function apiMessage(e: unknown, fallback: string) {
  const d = (e as { response?: { data?: { message?: unknown } } })?.response?.data?.message;
  return typeof d === 'string' ? d : fallback;
}

function GrantForm({ check, view, customerId, onDone }: { check: IhCheck; view: IhView; customerId: string; onDone: () => void }) {
  const { toast } = useToast();
  const owners = view.ownerCandidates ?? [];
  const [reason, setReason] = React.useState('');
  const [days, setDays] = React.useState('90');
  const [owner, setOwner] = React.useState(owners.find((o) => o.self)?.id ?? owners[0]?.id ?? '');
  const grant = useMutation({
    mutationFn: () => api.post('/security/compliance/installation-health/exceptions', { checkId: check.id, reason, ownerId: owner, expiresInDays: Number(days), ...(customerId ? { customerId } : {}) }),
    onSuccess: () => { toast({ title: 'Exception granted', description: 'It is recorded in the audit log and ends on its expiry.' }); onDone(); },
    onError: (e) => toast({ title: 'Not granted', description: apiMessage(e, 'The exception was refused.'), variant: 'destructive' }),
  });
  const id = `ih-${check.id.replace(/\W/g, '-')}`;
  return (
    <form className="grid gap-2 sm:grid-cols-3" onSubmit={(e) => { e.preventDefault(); grant.mutate(); }}>
      <div className="sm:col-span-3 space-y-1">
        <Label htmlFor={`${id}-reason`}>Reason</Label>
        <Input id={`${id}-reason`} value={reason} onChange={(e) => setReason(e.target.value)} minLength={3} maxLength={300} required />
      </div>
      <div className="space-y-1">
        <Label htmlFor={`${id}-owner`}>Owner</Label>
        <select id={`${id}-owner`} className={`${selectClass} w-full`} value={owner} onChange={(e) => setOwner(e.target.value)} required>
          {owners.map((o) => <option key={o.id} value={o.id}>{o.label}</option>)}
        </select>
      </div>
      <div className="space-y-1">
        <Label htmlFor={`${id}-days`}>Expires after (days, 1–365)</Label>
        <Input id={`${id}-days`} type="number" min={1} max={365} value={days} onChange={(e) => setDays(e.target.value)} required />
      </div>
      <div className="flex items-end">
        <Button type="submit" size="sm" disabled={grant.isPending || !owner}>{grant.isPending ? <Loader2 className="h-4 w-4 mr-1.5 animate-spin" /> : null}Grant exception</Button>
      </div>
    </form>
  );
}

function CheckRow({ c, view, customerId, mayGrant, onChanged }: { c: IhCheck; view: IhView; customerId: string; mayGrant: boolean; onChanged: () => void }) {
  const confirmAsk = useConfirm();
  const { toast } = useToast();
  const end = useMutation({
    mutationFn: (exId: string) => api.post(`/security/compliance/installation-health/exceptions/${exId}/revoke`),
    onSuccess: () => { toast({ title: 'Exception ended' }); onChanged(); },
    onError: (e) => toast({ title: 'Not ended', description: apiMessage(e, 'The exception could not be ended.'), variant: 'destructive' }),
  });
  const canExcept = mayGrant && c.exceptable && !c.exception && (c.status === 'fail' || c.status === 'unknown');
  return (
    <li className="rounded-md border p-3" data-testid={`ih-check-${c.id}`}>
      <details>
        <summary className="flex cursor-pointer flex-wrap items-center gap-2">
          <StatusBadge tone={statusTone(c)} label={STATUS_WORD[c.status]} />
          {c.exception ? <StatusBadge tone="neutral" label="Excepted" /> : null}
          <span className="font-medium">{c.title}</span>
          <span className="text-xs text-muted-foreground">Severity {SEVERITY_WORD[c.severity]} · checked {when(c.checkedAt)}</span>
        </summary>
        <dl className="mt-3 grid gap-2 text-sm sm:grid-cols-[10rem_1fr]">
          <dt className="text-muted-foreground">Observed</dt><dd data-testid="ih-observed" className="[overflow-wrap:anywhere]">{c.observed}</dd>
          <dt className="text-muted-foreground">Scope</dt><dd>{view.scope.kind === 'installation' ? 'This installation' : `Customer ${view.scope.customer?.name ?? ''}`}</dd>
          <dt className="text-muted-foreground">Why it matters</dt><dd>{c.why}</dd>
          <dt className="text-muted-foreground">Steps</dt><dd>{c.steps}</dd>
          <dt className="text-muted-foreground">Verification</dt><dd>{c.verification}</dd>
          <dt className="text-muted-foreground">Rollback</dt><dd>{c.rollback}</dd>
          <dt className="text-muted-foreground">Recheck</dt><dd>{c.recheck}</dd>
          {c.exception ? (
            <>
              <dt className="text-muted-foreground">Exception</dt>
              <dd>
                {c.exception.reason} — owner {c.exception.owner}, expires {when(c.exception.expiresAt)} (granted by {c.exception.grantedBy}).
                {mayGrant ? (
                  <Button variant="outline" size="sm" className="ml-2 h-8" disabled={end.isPending}
                    onClick={async () => { if (await confirmAsk({ title: 'End this exception?', description: 'The check reads as a warning again at once.', confirmLabel: 'End exception', destructive: true })) end.mutate(c.exception!.id); }}>
                    End early
                  </Button>
                ) : null}
              </dd>
            </>
          ) : !c.exceptable ? (<><dt className="text-muted-foreground">Exception</dt><dd>This check can never be excepted.</dd></>) : null}
        </dl>
        {canExcept && (view.ownerCandidates?.length ?? 0) > 0 ? <div className="mt-3 border-t pt-3"><GrantForm check={c} view={view} customerId={customerId} onDone={onChanged} /></div> : null}
      </details>
    </li>
  );
}

export default function InstallationHealthPage() {
  const { can, isLoading, isPlatformAdmin, isBusinessOwner, technician } = usePermissions();
  const allowed = can(CAP.SECURITY_VIEW) && isBusinessOwner && !technician;
  const gate = permissionGate(isLoading, allowed);
  const qc = useQueryClient();
  const { toast } = useToast();
  const search = useLocationSearch();
  const urlCustomer = useBrowserValue(() => scopeParam(search, 'customerId'), null);
  const [choice, setChoice] = React.useState<string | null>(null);
  const customerId = isPlatformAdmin ? choice ?? urlCustomer ?? '' : '';
  const [refresh, setRefresh] = React.useState(false);

  const q = useQuery({
    queryKey: ['installation-health', customerId, refresh],
    queryFn: () => api.get('/security/compliance/installation-health', { params: { ...ihParams(customerId), ...(refresh ? { refresh: '1' } : {}) } }).then((r) => r.data.data as IhView),
    enabled: gate === 'allowed', retry,
  });
  const customers = useQuery({
    queryKey: ['businesses', 'installation-health'],
    queryFn: () => businessesApi.list().then((r) => (Array.isArray(r.data?.data) ? r.data.data : r.data?.data?.items ?? []) as Array<{ id: string; name: string }>),
    enabled: gate === 'allowed' && isPlatformAdmin, retry,
  });
  const customerList = (customers.data ?? []).filter((c) => c && typeof c.id === 'string');
  const reload = () => { void qc.invalidateQueries({ queryKey: ['installation-health'] }); };
  const [busy, setBusy] = React.useState(false);
  async function download() {
    setBusy(true);
    try {
      const r = await api.get('/security/compliance/installation-health/export', { params: ihParams(customerId), responseType: 'blob' });
      const name = /filename="([^"]+)"/.exec(String(r.headers['content-disposition'] ?? ''))?.[1] ?? 'installation-health.json';
      const url = URL.createObjectURL(r.data as Blob);
      const a = document.createElement('a'); a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
      toast({ title: 'Exported', description: 'The export is recorded in the audit log.' });
    } catch (e) {
      toast({ title: 'Export refused', description: apiMessage(e, 'The export failed.'), variant: 'destructive' });
    } finally { setBusy(false); }
  }
  const v = q.data;
  const reportHref = `/security/compliance/installation-health/report${customerId ? `?customerId=${encodeURIComponent(customerId)}` : ''}`;

  return (
    <div className="space-y-6">
      <PageHeader title="Installation health" description="This installation's own configuration: accounts, access, keys, settings and what Rem0te cannot see. Separate from device findings and scores." />
      {gate !== 'allowed' ? gate === 'checking' ? <PermissionChecking /> : (
        <Refused error={{ response: { status: 403, data: { message: 'Installation health is read by a Business Owner or a Platform Admin with the See the Security & Compliance Center permission.' } } }} />
      ) : (
        <>
          <div className="flex flex-wrap items-end gap-2">
            {isPlatformAdmin ? (
              <div className="space-y-1">
                <Label htmlFor="ih-scope">Scope</Label>
                <select id="ih-scope" className={selectClass} value={customerId} onChange={(e) => setChoice(e.target.value)}>
                  <option value="">This installation (host details included)</option>
                  {customerList.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
                </select>
              </div>
            ) : null}
            <Button variant="outline" size="sm" className="h-9" onClick={() => { setRefresh(true); reload(); }} disabled={q.isFetching}>
              {q.isFetching ? <Loader2 className="h-4 w-4 mr-1.5 animate-spin" /> : <RefreshCw className="h-4 w-4 mr-1.5" />}Recheck
            </Button>
            <Button variant="outline" size="sm" className="h-9" onClick={download} disabled={busy || !v} data-testid="ih-export">
              {busy ? <Loader2 className="h-4 w-4 mr-1.5 animate-spin" /> : <Download className="h-4 w-4 mr-1.5" />}Export JSON
            </Button>
            <Button variant="outline" size="sm" className="h-9" asChild>
              <Link href={reportHref}><Printer className="h-4 w-4 mr-1.5" />Printable report</Link>
            </Button>
          </div>
          {q.error ? <Refused error={q.error} /> : null}
          {v ? (
            <>
              <Definition>
                <p>{v.statement}</p>
                <p>Read {when(v.generatedAt)} · Rem0te {v.appVersion} · {v.scope.kind === 'installation' ? 'whole installation' : `customer ${v.scope.customer?.name}`}. Opening this page and every export are recorded in the audit log.</p>
              </Definition>
              <Section title="Summary">
                <ul className="flex flex-wrap gap-2" aria-label="Counts by status">
                  {(['fail', 'unknown', 'pass', 'not_applicable', 'info'] as const).map((s) => (
                    <li key={s}><StatusBadge tone={STATUS_TONE[s]} label={`${STATUS_WORD[s]}: ${v.summary[s]}`} /></li>
                  ))}
                  <li><StatusBadge tone="neutral" label={`Excepted: ${v.summary.excepted}`} /></li>
                </ul>
              </Section>
              <Section title="Checks" note="Open a check for what was observed, why it matters, the steps, verification, rollback and recheck.">
                <ul className="space-y-2">
                  {v.checks.map((c) => <CheckRow key={c.id} c={c} view={v} customerId={customerId} mayGrant={can(CAP.SECURITY_CONFIGURE)} onChanged={reload} />)}
                </ul>
              </Section>
              {v.host ? (
                <Section title="Host details (Platform Admin only)" note={v.host.note}>
                  {v.host.error ? <Empty>The server checks could not be read: {v.host.error}</Empty> : (
                    <Table head={['Check', 'Status', 'Severity', 'Observed', 'Checked']} empty="No server checks."
                      rows={v.host.checks.map((h) => [
                        <span key="t">{h.title}{h.acceptance ? <span className="block text-xs text-muted-foreground">Accepted: {h.acceptance.reason}{h.acceptance.expiresAt ? `, until ${when(h.acceptance.expiresAt)}` : ', no expiry'}</span> : null}</span>,
                        <StatusBadge key="s" tone={statusTone(h)} label={STATUS_WORD[h.status]} />, SEVERITY_WORD[h.severity],
                        <span key="o" className="block max-w-md whitespace-normal text-left">{h.observed}</span>, when(h.checkedAt),
                      ])} />
                  )}
                  <p className="text-xs text-muted-foreground"><Link className="underline" href="/admin/security">Open Security → Server security</Link> to act on these.</p>
                </Section>
              ) : null}
              <Section title="Exceptions" note="Every exception granted here, open or ended. None is ever edited or deleted.">
                <Table head={['Check', 'Reason', 'Owner', 'Expires', 'Ended']} empty="No exceptions."
                  rows={v.exceptions.map((e) => [e.checkId, <span key="r" className="block max-w-sm whitespace-normal text-left">{e.reason}</span>, e.owner ?? '—', when(e.expiresAt), e.endedAt ? `${when(e.endedAt)} (${e.endCause})` : 'Open'])} />
              </Section>
              <Section title="Limitations">
                <ul className="list-disc pl-5 text-sm text-muted-foreground">{v.limitations.map((l) => <li key={l}>{l}</li>)}</ul>
              </Section>
            </>
          ) : q.isLoading ? <p role="status" className="text-sm text-muted-foreground">Reading…</p> : null}
        </>
      )}
    </div>
  );
}
