'use client';

/**
 * Application control (0.269, sec.application-control, §272;
 * docs/application-control.md): AppLocker on Windows, in audit mode by
 * default. A customer's rule set (closed rule kinds only: publisher, a safe
 * path, a file hash, plus the standard default rules), each Windows device's
 * state and how far it is from enforcement, and the would-have-been-blocked
 * events across the customer, each of which can become an allow rule.
 *
 * Applying, reviewing and enforcing happen on each device's Security tab
 * (app-control-card.tsx): every one of them is an approved action two
 * approvers sign. Nothing on this page changes a device. The routes check
 * security:view (to read), security:configure with access to the whole
 * customer (to change the rule set) and computers:event_logs (the events).
 */
import * as React from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Loader2, Trash2 } from 'lucide-react';
import { api, appControlApi } from '@/lib/api-client';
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
import { cn, formatDate } from '@/lib/utils';
import { type Child } from '@/lib/security-compliance';
import { scopeParam } from '@/lib/scope-param';
import { useBrowserValue, useLocationSearch } from '@/lib/client-hooks';
import { useAsks } from '@/lib/confirm-policy';
import { COLLECTION_LABEL, MANAGED_LABEL, READINESS_LABEL, SUMMARY_LABEL, apiMessage, eventWhat, type DeviceState, type EventView, type ReadinessView } from '@/lib/app-control';

const selectClass = 'h-9 rounded-md border border-input bg-background px-2 text-sm';
const retry = (n: number, e: unknown) => ![400, 403, 404].includes((e as { response?: { status?: number } })?.response?.status ?? 0) && n < 2;

type Row = { kind: 'publisher' | 'path' | 'hash'; collection: string; action: 'Allow' | 'Deny'; principal: 'everyone' | 'administrators'; name: string; publisher?: string; product?: string; binary?: string; versionLow?: string; versionHigh?: string; path?: string; hash?: string; fileName?: string; fileLength?: number };
interface Overview {
  customer: { id: string; name: string };
  canConfigure: boolean;
  canReadEvents: boolean;
  truncated: boolean;
  catalog: { collections: { id: string; label: string; default: boolean }[]; paths: string[]; principals: { id: string; label: string }[]; auditDays: number[]; maxRules: number; defaults: { collection: string; rules: { name: string; principal: string; what: string }[] }[] };
  ruleSet: { set: { collections: string[]; auditDays: number; revision: number; updatedAt: string } | null; rows: { id: string; source: string; createdAt: string; row: Row }[]; unreadable: number; composed: { sha256: string; bytes: number; ruleCount: number } | null; problem: string | null };
  devices: { id: string; name: string; isOnline: boolean; state: DeviceState; readiness: ReadinessView; readAt: string | null; stale: boolean; wouldBlock: { events: number; groups: number } }[];
  events: (Omit<EventView, 'key'> & { devices: number; samples: { endpointId: string; key: string }[] })[] | null;
  /** 0.311 (§315): allow rules proposed from installed programs' signers and hashes. */
  inventory?: { key: string; program: string | null; file: string; subject: string | null; status: string | null; publisher: string | null; product: string | null; binary: string | null; version: string | null; devices: number; rules: { publisher?: Row; hash?: Row }; coveredBy: string | null }[];
  unproven: string;
}

function ruleWhat(r: Row): string {
  if (r.kind === 'publisher') return `${r.publisher} · ${r.product}${r.binary && r.binary !== '*' ? ` · ${r.binary}` : ''} · ${r.versionLow}${r.versionHigh === '*' ? ' and later' : ` to ${r.versionHigh}`}`;
  if (r.kind === 'path') return r.path ?? '';
  return `${r.fileName} · ${r.hash?.slice(0, 18)}…`;
}

export default function ApplicationControlPage() {
  const { can, isLoading: permsLoading, isPlatformAdmin } = usePermissions();
  const allowed = can(CAP.SECURITY_VIEW);
  const gate = permissionGate(permsLoading, allowed);
  const qc = useQueryClient();
  const confirmAsk = useConfirm();
  const { toast } = useToast();
  const asks = useAsks('appcontrol.rules');
  const search = useLocationSearch();
  const urlCustomerId = useBrowserValue(() => scopeParam(search, 'customerId'), null);
  const [customerChoice, setCustomerId] = React.useState<string | null>(null);
  const customerId = customerChoice ?? urlCustomerId ?? '';

  const customers = useQuery({
    queryKey: ['security-compliance', 'customers'],
    queryFn: () => api.get('/security/compliance/customers').then((r) => r.data?.data?.customers as Child[]),
    enabled: allowed && isPlatformAdmin,
    retry,
  });
  const ov = useQuery({
    queryKey: ['app-control', customerId],
    queryFn: () => appControlApi.overview(customerId || undefined).then((r) => r.data?.data as Overview),
    enabled: allowed && (!isPlatformAdmin || !!customerId),
    retry,
  });
  const d = ov.data;
  const refresh = () => qc.invalidateQueries({ queryKey: ['app-control'] });
  const fail = (title: string) => (e: unknown) => toast({ title, description: apiMessage(e, 'The request failed.'), variant: 'destructive' });

  // Rule set settings.
  const [cols, setCols] = React.useState<Set<string> | null>(null);
  const [days, setDays] = React.useState<number | null>(null);
  const shownCols = cols ?? new Set(d?.ruleSet.set?.collections ?? (d?.catalog.collections.filter((c) => c.default).map((c) => c.id) ?? []));
  const shownDays = days ?? d?.ruleSet.set?.auditDays ?? 14;
  const save = useMutation({
    mutationFn: () => appControlApi.saveRuleSet({ customerId: d?.customer.id, collections: (d?.catalog.collections ?? []).map((c) => c.id).filter((c) => shownCols.has(c)), auditDays: shownDays }),
    onSuccess: () => { setCols(null); setDays(null); refresh(); toast({ title: 'Rule set saved', description: 'It reaches a device only through an approved apply.' }); },
    onError: fail('Not saved'),
  });

  // A new rule.
  const [kind, setKind] = React.useState<Row['kind']>('publisher');
  const [f, setF] = React.useState<Record<string, string>>({ collection: 'Exe', action: 'Allow', principal: 'everyone', versionLow: '0.0.0.0', versionHigh: '*', path: '%PROGRAMFILES%\\*' });
  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setF((x) => ({ ...x, [k]: e.target.value }));
  const add = useMutation({
    mutationFn: () => {
      const base = { kind, collection: f.collection, action: kind === 'path' ? 'Allow' : f.action, principal: f.principal, name: (f.name ?? '').trim() };
      const row = kind === 'publisher' ? { ...base, publisher: (f.publisher ?? '').trim(), product: (f.product ?? '').trim() || '*', binary: (f.binary ?? '').trim() || '*', versionLow: f.versionLow.trim(), versionHigh: f.versionHigh.trim() }
        : kind === 'path' ? { ...base, path: (f.path ?? '').trim() }
          : { ...base, hash: (f.hash ?? '').trim().toUpperCase().replace(/^0X/, '0x'), fileName: (f.fileName ?? '').trim(), fileLength: Number(f.fileLength ?? '0') || 0 };
      return appControlApi.addRule({ customerId: d?.customer.id, row });
    },
    onSuccess: () => { setF((x) => ({ ...x, name: '', publisher: '', product: '', binary: '', hash: '', fileName: '', fileLength: '' })); refresh(); toast({ title: 'Rule added', description: 'It reaches a device only with the next approved apply.' }); },
    onError: fail('Not added'),
  });
  const remove = useMutation({ mutationFn: (id: string) => appControlApi.removeRule(id), onSuccess: () => { refresh(); toast({ title: 'Rule removed', description: 'Devices keep it until the next approved apply.' }); }, onError: fail('Not removed') });
  const fromEvent = useMutation({
    mutationFn: (b: { endpointId: string; key: string; kind: 'publisher' | 'hash' }) => appControlApi.ruleFromEvent(b),
    onSuccess: () => { refresh(); toast({ title: 'Allow rule added', description: 'It reaches devices only with the next approved apply.' }); },
    onError: fail('Not added'),
  });

  const fromInventory = useMutation({
    mutationFn: (row: Row) => appControlApi.addRule({ customerId: d?.customer.id, row }),
    onSuccess: () => { refresh(); toast({ title: 'Allow rule added', description: 'It reaches devices only with the next approved apply.' }); },
    onError: fail('Not added'),
  });
  const askFromInventory = async (p: NonNullable<Overview['inventory']>[number], k: 'publisher' | 'hash') => {
    const row = p.rules[k];
    if (!row) return;
    const ok = await confirmAsk({ title: `Allow ${p.program ?? p.file}?`, description: `${k === 'publisher' ? `A publisher rule allows ${p.binary} in ${p.product} signed by ${p.publisher}, from version ${p.version} up.` : `A hash rule allows exactly this ${p.file}.`} It is added to the rule set and reaches devices only with the next approved apply.${asks ? ' You will be asked to confirm it is you.' : ''}`, confirmLabel: 'Add the rule' });
    if (ok) fromInventory.mutate(row);
  };
  const askRemove = async (id: string, what: string) => {
    const ok = await confirmAsk({ title: 'Remove this rule?', description: `${what}. Devices keep it until the next approved apply of the rule set; in enforcement that can block what it allowed.${asks ? ' You will be asked to confirm it is you.' : ''}`, confirmLabel: 'Remove', destructive: true });
    if (ok) remove.mutate(id);
  };
  const askFromEvent = async (e: NonNullable<Overview['events']>[number], k: 'publisher' | 'hash') => {
    const sample = e.samples[0];
    const ok = await confirmAsk({ title: `Allow ${eventWhat(e)}?`, description: `${k === 'publisher' ? 'A publisher rule allows this product and program from this signer, from this version up.' : 'A hash rule allows exactly this file.'} It is added to the rule set and reaches devices only with the next approved apply.${asks ? ' You will be asked to confirm it is you.' : ''}`, confirmLabel: 'Add the rule' });
    if (ok && sample) fromEvent.mutate({ endpointId: sample.endpointId, key: sample.key, kind: k });
  };

  const rs = d?.ruleSet;
  const changed = !!d && (cols !== null || days !== null);
  return (
    <div className="p-6 space-y-6" data-testid="app-control-page">
      <PageHeader
        title="Application control"
        description="Which applications may run on Windows devices, with AppLocker: applied in audit mode first, enforced only after the audit period and a recorded review."
        actions={<Button asChild variant="outline" size="sm" className="h-9"><Link href="/security/compliance">Security &amp; Compliance</Link></Button>}
      />
      {gate !== 'allowed' ? gate === 'checking' ? <PermissionChecking /> : (
        <Refused error={{ response: { status: 403, data: { message: 'Application control needs the See the Security & Compliance Center permission.' } } }} />
      ) : (
        <>
          {isPlatformAdmin && (
            <label className="flex flex-col gap-1 text-xs text-muted-foreground" data-testid="app-control-customer">
              Customer
              <select className={cn(selectClass, 'w-[240px]')} value={customerId} onChange={(e) => setCustomerId(e.target.value)}>
                <option value="">Choose a customer</option>
                {(customers.data ?? []).filter((c) => c.ref).map((c) => <option key={c.ref!.id} value={c.ref!.id}>{c.ref!.name}</option>)}
              </select>
            </label>
          )}
          <Definition>
            <p>Rem0te writes the AppLocker policy itself from the rules below; nobody types XML. Every collection a rule set covers also gets the standard default rules (everyone may run what is in the Windows folder and Program Files, administrators may run anything, signed installers and signed packaged apps are allowed), so Windows and administrators are never locked out.</p>
            <p><strong>Enforcement can block software.</strong> A device is first put in audit mode: nothing is blocked, and every program the rules would not allow is logged. Only after the audit period, a fresh read of those events and a recorded review can enforcement be asked for, on the device&apos;s Security tab, and two approvers sign it. Return to audit mode from the same place to roll it back. Rem0te never changes AppLocker where a domain Group Policy, an MDM or someone at the device sets it.</p>
          </Definition>
          {isPlatformAdmin && !customerId && <Empty>Choose a customer to see its rule set and devices.</Empty>}
          {ov.error ? <Refused error={ov.error} /> : null}
          {ov.isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
          {d && rs && (
            <>
              <Section title="Rule set" note={rs.set ? `Revision ${rs.set.revision}, changed ${formatDate(rs.set.updatedAt)}.${rs.composed ? ` ${rs.composed.ruleCount} rules in the policy (with the defaults), ${rs.composed.bytes} bytes, SHA-256 ${rs.composed.sha256.slice(0, 16)}…` : ''}` : 'No rule set yet.'}>
                <div className="space-y-3 text-sm" data-testid="app-control-rule-set" data-present={rs.set ? 'yes' : 'no'}>
                  {rs.problem && <p className="text-status-critical">The rule set cannot be composed: {rs.problem}</p>}
                  {d.canConfigure ? (
                    <div className="flex flex-wrap items-end gap-4 rounded-md border p-3" data-testid="app-control-settings">
                      <fieldset className="space-y-1">
                        <legend className="text-xs font-medium">Collections</legend>
                        {d.catalog.collections.map((c) => (
                          <label key={c.id} className="flex min-h-6 items-center gap-2 text-xs">
                            <input type="checkbox" checked={shownCols.has(c.id)} data-testid={`app-control-collection-${c.id}`}
                              onChange={(e) => setCols(() => { const n = new Set(shownCols); if (e.target.checked) n.add(c.id); else n.delete(c.id); return n; })} />
                            {c.label}{c.id === 'Dll' ? ' (slows devices; opt in only when needed)' : ''}
                          </label>
                        ))}
                      </fieldset>
                      <label className="flex flex-col gap-1 text-xs">
                        Audit period
                        <select className={selectClass} value={shownDays} onChange={(e) => setDays(Number(e.target.value))} data-testid="app-control-audit-days">
                          {d.catalog.auditDays.map((n) => <option key={n} value={n}>{n} days</option>)}
                        </select>
                      </label>
                      <Button size="sm" variant="outline" disabled={save.isPending || shownCols.size === 0 || (!changed && !!rs.set)} onClick={() => save.mutate()} data-testid="app-control-save">
                        {save.isPending && <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
                        {rs.set ? 'Save settings' : 'Create the rule set'}
                      </Button>
                    </div>
                  ) : rs.set && <p className="text-xs">Covers {rs.set.collections.map((c) => COLLECTION_LABEL[c] ?? c).join(', ')}; audit period {rs.set.auditDays} days.</p>}
                  {rs.set && (
                    <Table
                      head={['Rule', 'Collection', 'Who', 'What', 'From', ...(d.canConfigure ? ['Remove'] : [])]}
                      empty="No rules of your own yet: only the default rules apply."
                      rows={rs.rows.map((r) => [
                        <span key="n" className="block text-left min-w-[160px]" data-testid="app-control-rule" data-kind={r.row.kind}>
                          <StatusBadge tone={r.row.action === 'Allow' ? 'success' : 'critical'} label={r.row.action} /> {r.row.name}
                        </span>,
                        <span key="c" className="whitespace-nowrap">{COLLECTION_LABEL[r.row.collection] ?? r.row.collection}{rs.set!.collections.includes(r.row.collection) ? '' : ' (not covered: left out)'}</span>,
                        <span key="p" className="whitespace-nowrap">{r.row.principal === 'everyone' ? 'Everyone' : 'Administrators'}</span>,
                        <span key="w" className="block text-left text-xs break-all min-w-[220px]">{r.row.kind}: {ruleWhat(r.row)}</span>,
                        <span key="s" className="whitespace-nowrap text-xs">{r.source === 'event' ? 'An audit event' : 'Added by hand'}</span>,
                        ...(d.canConfigure ? [<Button key="x" size="sm" variant="outline" className="h-7 px-2" aria-label={`Remove ${r.row.name}`} disabled={remove.isPending} onClick={() => askRemove(r.id, `${r.row.action} ${r.row.name}`)} data-testid="app-control-rule-remove"><Trash2 className="h-3.5 w-3.5" aria-hidden="true" /></Button>] : []),
                      ])}
                    />
                  )}
                  {rs.set && d.canConfigure && (
                    <div className="space-y-2 rounded-md border p-3 text-xs" data-testid="app-control-add">
                      <div className="flex flex-wrap items-end gap-3">
                        <label className="flex flex-col gap-1">Kind
                          <select className={selectClass} value={kind} onChange={(e) => setKind(e.target.value as Row['kind'])} data-testid="app-control-add-kind">
                            <option value="publisher">Publisher (signed software)</option>
                            <option value="path">Path (a safe location, allow only)</option>
                            <option value="hash">File hash</option>
                          </select>
                        </label>
                        <label className="flex flex-col gap-1">Collection
                          <select className={selectClass} value={f.collection} onChange={set('collection')} data-testid="app-control-add-collection">
                            {rs.set.collections.map((c) => <option key={c} value={c}>{COLLECTION_LABEL[c] ?? c}</option>)}
                          </select>
                        </label>
                        {kind !== 'path' && (
                          <label className="flex flex-col gap-1">Action
                            <select className={selectClass} value={f.action} onChange={set('action')} data-testid="app-control-add-action"><option value="Allow">Allow</option><option value="Deny">Deny</option></select>
                          </label>
                        )}
                        <label className="flex flex-col gap-1">Who
                          <select className={selectClass} value={f.principal} onChange={set('principal')}>{d.catalog.principals.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}</select>
                        </label>
                        <div className="flex min-w-0 max-w-full flex-col gap-1"><Label htmlFor="al-name">Name</Label><Input id="al-name" className="h-9 w-full sm:w-[200px]" value={f.name ?? ''} onChange={set('name')} maxLength={80} data-testid="app-control-add-name" /></div>
                      </div>
                      {kind === 'publisher' && (
                        <div className="flex flex-wrap items-end gap-3">
                          <div className="flex min-w-0 max-w-full flex-col gap-1"><Label htmlFor="al-pub">Signer subject (as AppLocker reports it, e.g. O=CONTOSO LTD, L=CITY, S=STATE, C=US)</Label><Input id="al-pub" className="h-9 w-full sm:w-[360px]" value={f.publisher ?? ''} onChange={set('publisher')} maxLength={256} data-testid="app-control-add-publisher" /></div>
                          <div className="flex min-w-0 max-w-full flex-col gap-1"><Label htmlFor="al-prod">Product (or *)</Label><Input id="al-prod" className="h-9 w-full sm:w-[180px]" value={f.product ?? ''} onChange={set('product')} maxLength={128} /></div>
                          <div className="flex min-w-0 max-w-full flex-col gap-1"><Label htmlFor="al-bin">Program file (or *)</Label><Input id="al-bin" className="h-9 w-full sm:w-[160px]" value={f.binary ?? ''} onChange={set('binary')} maxLength={128} /></div>
                          <div className="flex min-w-0 max-w-full flex-col gap-1"><Label htmlFor="al-vlo">From version</Label><Input id="al-vlo" className="h-9 w-full sm:w-[120px]" value={f.versionLow} onChange={set('versionLow')} maxLength={23} /></div>
                          <div className="flex min-w-0 max-w-full flex-col gap-1"><Label htmlFor="al-vhi">To version (or *)</Label><Input id="al-vhi" className="h-9 w-full sm:w-[120px]" value={f.versionHigh} onChange={set('versionHigh')} maxLength={23} /></div>
                        </div>
                      )}
                      {kind === 'path' && (
                        <div className="flex flex-wrap items-end gap-3">
                          <div className="flex min-w-0 max-w-full flex-col gap-1"><Label htmlFor="al-path">Path: one of {d.catalog.paths.join(', ')}</Label><Input id="al-path" className="h-9 w-full sm:w-[320px]" value={f.path ?? ''} onChange={set('path')} maxLength={100} data-testid="app-control-add-path" /></div>
                        </div>
                      )}
                      {kind === 'hash' && (
                        <div className="flex flex-wrap items-end gap-3">
                          <div className="flex min-w-0 max-w-full flex-col gap-1"><Label htmlFor="al-hash">SHA-256 Authenticode hash (0x and 64 hex digits)</Label><Input id="al-hash" className="h-9 w-full sm:w-[420px]" value={f.hash ?? ''} onChange={set('hash')} maxLength={66} data-testid="app-control-add-hash" /></div>
                          <div className="flex min-w-0 max-w-full flex-col gap-1"><Label htmlFor="al-file">File name</Label><Input id="al-file" className="h-9 w-full sm:w-[180px]" value={f.fileName ?? ''} onChange={set('fileName')} maxLength={128} /></div>
                          <div className="flex min-w-0 max-w-full flex-col gap-1"><Label htmlFor="al-len">File length (bytes)</Label><Input id="al-len" className="h-9 w-full sm:w-[120px]" inputMode="numeric" value={f.fileLength ?? ''} onChange={set('fileLength')} maxLength={16} /></div>
                        </div>
                      )}
                      <Button size="sm" variant="outline" disabled={add.isPending || (f.name ?? '').trim().length < 1} onClick={() => add.mutate()} data-testid="app-control-add-submit">
                        {add.isPending && <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
                        Add the rule
                      </Button>
                    </div>
                  )}
                  <details className="text-xs">
                    <summary className="cursor-pointer">The default rules every covered collection gets</summary>
                    <ul className="mt-1 space-y-0.5">
                      {d.catalog.defaults.map((x) => <li key={x.collection}><span className="font-medium">{COLLECTION_LABEL[x.collection] ?? x.collection}:</span> {x.rules.map((r) => `${r.name} (${r.principal}, ${r.what})`).join('; ')}</li>)}
                    </ul>
                  </details>
                </div>
              </Section>

              <Section title="Devices" note="Each Windows device you can see, its AppLocker state as last read, and how far it is from enforcement. Apply, review and enforce on the device's Security tab.">
                {d.devices.length === 0 ? <Empty>No Windows devices for this customer.</Empty> : (
                  <Table
                    head={['Device', 'Now', 'Set by', 'Enforcement', 'Would have been blocked', 'Read']}
                    empty="No devices."
                    rows={d.devices.map((x) => [
                      <Link key="d" href={`/endpoints/${x.id}?tab=security`} className="font-medium hover:underline" data-testid="app-control-device" data-readiness={x.readiness.state} data-managed={x.state.managedBy}>{x.name}</Link>,
                      <StatusBadge key="n" tone={SUMMARY_LABEL[x.state.summary].tone} label={SUMMARY_LABEL[x.state.summary].label} />,
                      <StatusBadge key="m" tone={MANAGED_LABEL[x.state.managedBy].tone} label={MANAGED_LABEL[x.state.managedBy].label} />,
                      <span key="r" className="block text-left text-xs min-w-[200px]"><StatusBadge tone={READINESS_LABEL[x.readiness.state].tone} label={READINESS_LABEL[x.readiness.state].label} /><span className="block text-muted-foreground">{x.readiness.words}</span></span>,
                      <span key="w" className="whitespace-nowrap text-xs">{x.state.read ? `${x.wouldBlock.events} runs, ${x.wouldBlock.groups} files` : 'Not read'}</span>,
                      <span key="t" className="whitespace-nowrap text-xs">{x.readAt ? `${formatDate(x.readAt)}${x.stale ? ' (stale)' : ''}` : 'Never'}</span>,
                    ])}
                  />
                )}
                {d.truncated && <p className="text-xs text-muted-foreground">Only the first 500 devices are listed.</p>}
              </Section>

              {d.events && (
                <Section title="Would have been blocked, across the customer" note="From each device's newest audit read (the last 30 days on the device). Collect a device's audit on its Security tab.">
                  {d.events.length === 0 ? <Empty>No would-have-been-blocked events in the devices&apos; newest reads.</Empty> : (
                    <Table
                      head={['File', 'Collection', 'Runs', 'Devices', 'Last seen', ...(d.canConfigure && rs.set ? ['Allow'] : [])]}
                      empty="None."
                      rows={d.events.map((e, i) => [
                        <span key="f" className="block text-left text-xs min-w-[220px] break-all" data-testid="app-control-customer-event" data-kind={e.kind}>
                          <StatusBadge tone={e.kind === 'blocked' ? 'critical' : 'warning'} label={e.kind === 'blocked' ? 'Blocked' : 'Would have been blocked'} /> {eventWhat(e)}
                          {e.publisher && <span className="block text-muted-foreground">Signed by {e.publisher}</span>}
                          {e.coveredBy && <span className="block">An allow rule for it is in the rule set (applies with the next approved apply).</span>}
                        </span>,
                        <span key="c" className="whitespace-nowrap text-xs">{COLLECTION_LABEL[e.collection ?? ''] ?? e.collection ?? 'Unknown'}</span>,
                        <span key="n" className="text-xs">{e.count}</span>,
                        <span key="d" className="text-xs">{e.devices}</span>,
                        <span key="l" className="whitespace-nowrap text-xs">{e.lastAt ? formatDate(e.lastAt) : '—'}</span>,
                        ...(d.canConfigure && rs.set ? [
                          <span key={`a${i}`} className="flex flex-wrap gap-1">
                            {!e.coveredBy && e.canBecome.includes('publisher') && <Button size="sm" variant="outline" className="h-7 px-2 text-xs" disabled={fromEvent.isPending} onClick={() => askFromEvent(e, 'publisher')} data-testid="app-control-customer-allow-publisher">By publisher…</Button>}
                            {!e.coveredBy && e.canBecome.includes('hash') && <Button size="sm" variant="outline" className="h-7 px-2 text-xs" disabled={fromEvent.isPending} onClick={() => askFromEvent(e, 'hash')}>By hash…</Button>}
                            {(e.coveredBy || e.canBecome.length === 0) && <span className="text-xs text-muted-foreground">—</span>}
                          </span>,
                        ] : []),
                      ])}
                    />
                  )}
                </Section>
              )}
              {d.inventory && d.inventory.length > 0 && (
                <Section title="Proposed from the software inventory" note="Installed programs' main executables, read by each device's inventory: the signer and the Authenticode hash. A publisher rule is offered only for a valid signature.">
                  <Table
                    head={['Program', 'Signer', 'Devices', ...(d.canConfigure && rs.set ? ['Allow'] : [])]}
                    empty="None."
                    rows={d.inventory.map((p, i) => [
                      <span key="p" className="block text-left text-xs min-w-[200px] break-all" data-testid="app-control-inventory-proposal">
                        {p.program ?? p.file} <span className="text-muted-foreground">({p.file})</span>
                        {p.coveredBy && <span className="block">An allow rule for it is in the rule set.</span>}
                      </span>,
                      <span key="s" className="block text-left text-xs min-w-[200px] break-all">
                        {p.status === 'Valid' ? <StatusBadge tone="success" label="Valid signature" /> : <StatusBadge tone="warning" label={p.status ? `Signature: ${p.status}` : 'Signature not read'} />} {p.subject ?? ''}
                      </span>,
                      <span key="d" className="text-xs">{p.devices}</span>,
                      ...(d.canConfigure && rs.set ? [
                        <span key={`a${i}`} className="flex flex-wrap gap-1">
                          {!p.coveredBy && p.rules.publisher && <Button size="sm" variant="outline" className="h-7 px-2 text-xs" disabled={fromInventory.isPending} onClick={() => askFromInventory(p, 'publisher')} data-testid="app-control-inventory-allow-publisher">By publisher…</Button>}
                          {!p.coveredBy && p.rules.hash && <Button size="sm" variant="outline" className="h-7 px-2 text-xs" disabled={fromInventory.isPending} onClick={() => askFromInventory(p, 'hash')}>By hash…</Button>}
                          {(p.coveredBy || (!p.rules.publisher && !p.rules.hash)) && <span className="text-xs text-muted-foreground">—</span>}
                        </span>,
                      ] : []),
                    ])}
                  />
                </Section>
              )}
              <p className="text-xs text-muted-foreground">{d.unproven}</p>
            </>
          )}
        </>
      )}
    </div>
  );
}
