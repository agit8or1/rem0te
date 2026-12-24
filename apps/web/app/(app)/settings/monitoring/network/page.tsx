'use client';

import { useState, type ReactNode } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, Plus, Trash2 } from 'lucide-react';
import { businessesApi, networkMonitorsApi, type NetworkMonitorKind, type NetworkMonitorList, type NetworkMonitorView, type Severity } from '@/lib/api-client';
import { usePermissions } from '@/lib/auth';
import { useBrowserValue, useLocationSearch } from '@/lib/client-hooks';
import { PageHeader } from '@/components/common/page-header';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { apiError } from '@/components/security-controls/shared';
import { useConfirm } from '@/components/providers/confirm-provider';
import { reauthSuffix, useAsks } from '@/lib/confirm-policy';
import { CHECK_LABEL, REASON_TEXT, describeTarget, statusOf, type SnmpRow } from '@/lib/network-monitors';

/**
 * Monitoring → Network monitors (0.270, §273, mon.snmp-network).
 *
 * A customer's basic network checks: ping, TCP, HTTP(S) and SNMP, probed by
 * the server or (TCP only) by one of its agents. A failure is an ordinary
 * alert. The SNMP community and passphrases are write-only: the server says
 * only whether one is set. The server's allowlist of private ranges is a
 * Platform Admin's and is shown to them only.
 */

const SEVERITIES: Severity[] = ['INFO', 'WARNING', 'CRITICAL'];
const KINDS: NetworkMonitorKind[] = ['PING', 'TCP', 'HTTP', 'SNMP'];
const OPS = ['present', 'eq', 'ne', 'lt', 'le', 'gt', 'ge', 'contains'] as const;
const select = 'w-full rounded-md border bg-background p-2 text-sm';

function Notice({ n }: { n: { ok: boolean; text: string } | null }) {
  if (!n) return null;
  return <div role="status" className={`rounded-md border p-3 text-sm ${n.ok ? 'border-status-success-base/40 bg-status-success-soft text-status-success' : 'border-status-critical-base/40 bg-status-critical-soft text-status-critical'}`}>{n.text}</div>;
}

export default function NetworkMonitorsPage() {
  const { user, isPlatformAdmin, canManageTechnicians, technician, businessId: ownBusiness } = usePermissions();
  const msp = (isPlatformAdmin || canManageTechnicians) && !technician;
  const search = useLocationSearch();
  const urlBusiness = useBrowserValue(() => {
    const b = new URLSearchParams(search).get('businessId');
    return b && /^[a-z0-9]{10,40}$/.test(b) ? b : '';
  }, '');
  const [pickedSet, setPicked] = useState<string | null>(null);
  const picked = pickedSet ?? urlBusiness;
  const businessId = ownBusiness ?? (picked || null);
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const fail = (e: unknown) => setNotice({ ok: false, text: apiError(e).message });
  const ok = (text: string) => setNotice({ ok: true, text });

  const { data: businesses } = useQuery<{ id: string; name: string }[]>({
    queryKey: ['businesses-for-network-monitors'],
    queryFn: () => businessesApi.list().then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])),
    enabled: msp && !ownBusiness,
  });

  if (!user) return null;
  return (
    <div className="space-y-4 p-4 md:p-6">
      <Link href="/settings/monitoring" className="inline-flex items-center text-sm text-muted-foreground hover:underline">
        <ArrowLeft className="mr-1 h-4 w-4" />Monitoring
      </Link>
      <PageHeader
        title="Network monitors"
        description="Basic checks of a customer's network — ping, a TCP port, a web page, SNMP values — from this server or one of the customer's agents. A failed check is an ordinary alert: maintenance windows, notifications and escalation apply. Nothing here changes a device."
        actions={<Button variant="outline" asChild><Link href="/alerts">Open alerts</Link></Button>}
      />
      {msp && !ownBusiness && (
        <div className="space-y-1">
          <Label htmlFor="nm-business">Customer</Label>
          <select id="nm-business" className="w-full rounded-md border bg-background p-2 text-sm md:w-96" value={picked} onChange={(e) => { setPicked(e.target.value); setNotice(null); }}>
            <option value="">Choose a customer</option>
            {(businesses ?? []).map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
          </select>
        </div>
      )}
      <Notice n={notice} />
      {businessId && <Monitors businessId={businessId} ok={ok} fail={fail} />}
      {isPlatformAdmin && <Allowlist ok={ok} fail={fail} />}
    </div>
  );
}

type Props = { ok: (t: string) => void; fail: (e: unknown) => void };

function Monitors({ businessId, ok, fail }: Props & { businessId: string }) {
  const qc = useQueryClient();
  const ask = useConfirm();
  const [editing, setEditing] = useState<NetworkMonitorView | 'new' | null>(null);
  const q = useQuery<NetworkMonitorList>({
    queryKey: ['network-monitors', businessId],
    queryFn: () => networkMonitorsApi.list(businessId).then((r) => r.data.data as NetworkMonitorList),
    refetchInterval: 15_000,
    retry: false,
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ['network-monitors', businessId] });
  const toggle = useMutation({ mutationFn: (m: NetworkMonitorView) => networkMonitorsApi.update(m.id, { enabled: !m.enabled }), onSuccess: (_d, m) => { ok(m.enabled ? `${m.name} is off; its open alert is closed.` : `${m.name} is on; it is checked at the next pass.`); refresh(); }, onError: fail });
  const check = useMutation({ mutationFn: (m: NetworkMonitorView) => networkMonitorsApi.check(m.id), onSuccess: (_d, m) => { ok(`${m.name} is checked at the next pass.`); refresh(); }, onError: fail });
  const remove = useMutation({ mutationFn: (m: NetworkMonitorView) => networkMonitorsApi.remove(m.id), onSuccess: (_d, m) => { ok(`${m.name} is deleted; its open alert is closed.`); setEditing(null); refresh(); }, onError: fail });

  if (q.isLoading) return <p className="text-sm text-muted-foreground">Loading network monitors…</p>;
  if (q.isError) return <p className="text-sm text-status-critical">{apiError(q.error).message}</p>;
  const d = q.data!;
  const may = d.may.configure;
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-2 space-y-0">
          <CardTitle className="text-base">Monitors ({d.monitors.length} of {d.limits.perCustomer})</CardTitle>
          {may && editing === null && d.monitors.length < d.limits.perCustomer && <Button size="sm" onClick={() => setEditing('new')}><Plus className="mr-1 h-4 w-4" />Add a monitor</Button>}
        </CardHeader>
        <CardContent>
          {d.monitors.length === 0 ? (
            <p className="text-sm text-muted-foreground">No network monitors for this customer.{may ? ' Add one to watch a switch, a printer, a firewall or a web site.' : ''}</p>
          ) : (
            <ScrollRegion label="Network monitors" className="relative overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="text-left text-xs text-muted-foreground">
                  <tr><th className="p-2">Name</th><th className="p-2">Check</th><th className="p-2">From</th><th className="p-2">Status</th><th className="p-2">Last checked</th>{may && <th className="p-2"><span className="sr-only">Actions</span></th>}</tr>
                </thead>
                <tbody>
                  {d.monitors.map((m) => {
                    const s = statusOf(m);
                    return (
                      <tr key={m.id} className="border-t align-top" data-monitor={m.name}>
                        <td className="p-2 font-medium">{m.name}{(m.site || (m.dependentEndpointIds?.length ?? 0) > 0) && <div className="text-xs font-normal text-muted-foreground" data-testid="nm-dependents">{m.site ? `At ${m.site.name}` : 'No site'}{m.dependentEndpointIds.length ? ` · ${m.dependentEndpointIds.length} dependent device${m.dependentEndpointIds.length === 1 ? '' : 's'}` : ''}</div>}{m.openAlertId && <div><Link className="text-xs underline" href={`/alerts?alert=${encodeURIComponent(m.openAlertId)}`}>Open alert</Link></div>}</td>
                        <td className="p-2">{CHECK_LABEL[m.kind]}<div className="text-xs text-muted-foreground">{describeTarget(m)}</div></td>
                        <td className="p-2">{m.probe === 'AGENT' ? <>Agent<div className="text-xs text-muted-foreground">{m.agent?.name ?? 'device removed'}</div></> : 'This server'}</td>
                        <td className="p-2"><StatusBadge tone={s.tone as Tone} label={s.label} />{m.state.reason && m.state.reason !== 'ok' && <div className="mt-1 text-xs text-muted-foreground">{REASON_TEXT[m.state.reason] ?? m.state.reason.replace(/_/g, ' ')}</div>}</td>
                        <td className="p-2 text-xs text-muted-foreground">{m.state.checkedAt ? new Date(m.state.checkedAt).toLocaleString() : 'Not yet'}{m.state.latencyMs !== null && m.state.status === 'up' && <div>{m.state.latencyMs} ms</div>}{m.state.waitingForAgent && <div>Waiting for the agent</div>}</td>
                        {may && (
                          <td className="p-2">
                            <div className="flex flex-wrap justify-end gap-1">
                              <Button size="sm" variant="outline" disabled={!m.enabled || check.isPending} onClick={() => check.mutate(m)}>Check now</Button>
                              <Button size="sm" variant="outline" onClick={() => setEditing(m)}>Edit</Button>
                              <Button size="sm" variant="outline" onClick={() => toggle.mutate(m)}>{m.enabled ? 'Turn off' : 'Turn on'}</Button>
                              <Button size="sm" variant="outline" aria-label={`Delete ${m.name}`} onClick={async () => { if (await ask({ title: `Delete “${m.name}”?`, description: 'Its open alert is closed. Its alert history stays.', confirmLabel: 'Delete', destructive: true })) remove.mutate(m); }}><Trash2 className="h-4 w-4" /></Button>
                            </div>
                          </td>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </ScrollRegion>
          )}
        </CardContent>
      </Card>
      {may && editing !== null && <MonitorForm key={editing === 'new' ? 'new' : editing.id} businessId={businessId} initial={editing === 'new' ? null : editing} list={d} onDone={(text) => { ok(text); setEditing(null); refresh(); }} onCancel={() => setEditing(null)} fail={fail} />}
    </div>
  );
}

function MonitorForm({ businessId, initial, list, onDone, onCancel, fail }: { businessId: string; initial: NetworkMonitorView | null; list: NetworkMonitorList; onDone: (t: string) => void; onCancel: () => void; fail: (e: unknown) => void }) {
  const p = (initial?.params ?? {}) as Record<string, unknown>;
  const [name, setName] = useState(initial?.name ?? '');
  const [kind, setKind] = useState<NetworkMonitorKind>(initial?.kind ?? 'PING');
  const [probe, setProbe] = useState<'SERVER' | 'AGENT'>(initial?.probe ?? 'SERVER');
  const [agent, setAgent] = useState(initial?.agentEndpointId ?? list.agents[0]?.id ?? '');
  const [host, setHost] = useState(initial?.host ?? '');
  const [port, setPort] = useState(initial?.port ? String(initial.port) : '');
  const [interval, setIntervalS] = useState(String(initial?.intervalSeconds ?? 300));
  const [timeout, setTimeoutS] = useState(String((initial?.timeoutMs ?? 5000) / 1000));
  const [failures, setFailures] = useState(String(initial?.failuresBeforeAlert ?? 3));
  const [severity, setSeverity] = useState<Severity>(initial?.severity ?? 'WARNING');
  const [scheme, setScheme] = useState(String(p.scheme ?? 'https'));
  const [path, setPath] = useState(String(p.path ?? '/'));
  const [keyword, setKeyword] = useState(typeof p.keyword === 'string' ? p.keyword : '');
  const [keywordMode, setKeywordMode] = useState(String(p.keywordMode ?? 'present'));
  const [certDays, setCertDays] = useState(typeof p.certDays === 'number' ? String(p.certDays) : '');
  const [version, setVersion] = useState(String(p.version ?? '2c'));
  const [rows, setRows] = useState<SnmpRow[]>(Array.isArray(p.checks) ? (p.checks as SnmpRow[]).map((c) => ({ ...c, value: c.value === null || c.value === undefined ? '' : String(c.value) })) : [{ oid: '1.3.6.1.2.1.1.3.0', label: 'Uptime', op: 'present', value: '' }]);
  const [user, setUser] = useState(String(p.user ?? ''));
  const [auth, setAuth] = useState(String(p.auth ?? 'sha256'));
  const [priv, setPriv] = useState(String(p.priv ?? 'aes128'));
  const [community, setCommunity] = useState('');
  const [authKey, setAuthKey] = useState('');
  const [privKey, setPrivKey] = useState('');
  const agentAllowed = kind === 'TCP' && list.agents.length > 0;
  // 0.286 (§293): the site the checked device sits at, and the computers behind it (their offline alerts group under this monitor's).
  const [siteId, setSiteId] = useState(initial?.siteId ?? '');
  const [deps, setDeps] = useState<string[]>(initial?.dependentEndpointIds ?? []);
  const placeable = (list.placement?.computers ?? []).filter((c) => !siteId || c.siteId === siteId);

  const save = useMutation({
    mutationFn: () => {
      const body: Record<string, unknown> = {
        name: name.trim(), host: host.trim(), intervalSeconds: Number(interval), timeoutMs: Math.round(Number(timeout) * 1000), failuresBeforeAlert: Number(failures), severity,
      };
      if (kind !== 'PING') body.port = port ? Number(port) : null;
      if (list.placement) { body.siteId = siteId || null; body.dependentEndpointIds = deps.filter((d) => placeable.some((c) => c.id === d)); }
      if (!initial) { body.businessId = businessId; body.kind = kind; body.probe = agentAllowed ? probe : 'SERVER'; }
      if ((initial?.probe ?? (agentAllowed ? probe : 'SERVER')) === 'AGENT') body.agentEndpointId = agent;
      if (kind === 'HTTP') body.http = { scheme, path, keyword: keyword || null, keywordMode, certDays: scheme === 'https' && certDays ? Number(certDays) : null };
      if (kind === 'SNMP') {
        body.snmp = {
          version,
          checks: rows.map((r) => ({ oid: r.oid.trim(), label: r.label.trim() || r.oid.trim(), op: r.op, value: r.op === 'present' ? null : ['lt', 'le', 'gt', 'ge'].includes(r.op) || /^-?\d+(\.\d+)?$/.test(String(r.value)) ? Number(r.value) : r.value })),
          ...(version === '3' ? { user, auth, priv } : {}),
        };
        const secrets: Record<string, string> = {};
        if (version === '2c' && community) secrets.community = community;
        if (version === '3' && authKey) secrets.authKey = authKey;
        if (version === '3' && priv === 'aes128' && privKey) secrets.privKey = privKey;
        if (Object.keys(secrets).length) body.secrets = secrets;
      }
      return initial ? networkMonitorsApi.update(initial.id, body) : networkMonitorsApi.create(body);
    },
    onSuccess: () => onDone(initial ? `${name} is saved.` : `${name} is added; it is checked at the next pass.`),
    onError: fail,
  });

  const field = (id: string, label: string, el: ReactNode, hint?: string) => (
    <div className="space-y-1"><Label htmlFor={id}>{label}</Label>{el}{hint && <p className="text-xs text-muted-foreground">{hint}</p>}</div>
  );
  return (
    <Card>
      <CardHeader><CardTitle className="text-base">{initial ? `Edit ${initial.name}` : 'Add a network monitor'}</CardTitle></CardHeader>
      <CardContent>
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
          <div className="grid gap-3 md:grid-cols-3">
            {field('nm-name', 'Name', <Input id="nm-name" value={name} maxLength={100} onChange={(e) => setName(e.target.value)} required />)}
            {field('nm-kind', 'Check', <select id="nm-kind" className={select} value={kind} disabled={!!initial} onChange={(e) => setKind(e.target.value as NetworkMonitorKind)}>{KINDS.map((k) => <option key={k} value={k}>{CHECK_LABEL[k]}</option>)}</select>)}
            {agentAllowed && !initial && field('nm-probe', 'Checked from', <select id="nm-probe" className={select} value={probe} onChange={(e) => { setProbe(e.target.value as 'SERVER' | 'AGENT'); if (e.target.value === 'AGENT' && Number(interval) < list.limits.agentIntervalMin) setIntervalS(String(list.limits.agentIntervalMin)); }}><option value="SERVER">This server</option><option value="AGENT">An agent on the customer&apos;s network</option></select>, 'An agent runs its read-only TCP port test, as you; you need connect access to that device.')}
            {((initial?.probe ?? (agentAllowed ? probe : 'SERVER')) === 'AGENT') && field('nm-agent', 'Agent device', <select id="nm-agent" className={select} value={agent} onChange={(e) => setAgent(e.target.value)}>{list.agents.map((a) => <option key={a.id} value={a.id}>{a.name}{a.isOnline ? '' : ' (offline)'}</option>)}</select>)}
            {field('nm-host', 'Host', <Input id="nm-host" value={host} maxLength={253} onChange={(e) => setHost(e.target.value)} placeholder="switch1.example.com or 10.0.0.2" required />, 'A name or an IP address. Link-local and metadata addresses are never checked; the server checks private ones only inside its allowlist.')}
            {kind !== 'PING' && field('nm-port', 'Port', <Input id="nm-port" inputMode="numeric" value={port} onChange={(e) => setPort(e.target.value.replace(/\D/g, ''))} placeholder={kind === 'HTTP' ? (scheme === 'https' ? '443' : '80') : kind === 'SNMP' ? '161' : ''} required={kind === 'TCP'} />)}
            {field('nm-interval', 'Every (seconds)', <Input id="nm-interval" inputMode="numeric" value={interval} onChange={(e) => setIntervalS(e.target.value.replace(/\D/g, ''))} />, `${(probe === 'AGENT' ? list.limits.agentIntervalMin : list.limits.serverIntervalMin)}–${list.limits.intervalMax}`)}
            {field('nm-timeout', 'Timeout (seconds)', <Input id="nm-timeout" inputMode="decimal" value={timeout} onChange={(e) => setTimeoutS(e.target.value)} />, '0.5–10')}
            {field('nm-failures', 'Failures in a row before an alert', <Input id="nm-failures" inputMode="numeric" value={failures} onChange={(e) => setFailures(e.target.value.replace(/\D/g, ''))} />, '1–10. Two good checks clear it.')}
            {field('nm-severity', 'Severity', <select id="nm-severity" className={select} value={severity} onChange={(e) => setSeverity(e.target.value as Severity)}>{SEVERITIES.map((s) => <option key={s} value={s}>{s.toLowerCase()}</option>)}</select>)}
          </div>
          {list.placement && (
            <fieldset className="space-y-2 rounded-md border p-3" data-testid="nm-placement">
              <legend className="px-1 text-sm font-medium">Site and dependent devices</legend>
              <p className="text-xs text-muted-foreground">While this check is failing, the offline alerts of the devices you pick are grouped under its alert, each keeping its own evidence and history. Nothing is checked on those devices because of this.</p>
              {field('nm-site', 'Site of the checked device', <select id="nm-site" className={select} value={siteId} onChange={(e) => setSiteId(e.target.value)}><option value="">No site</option>{list.placement.sites.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}</select>, siteId ? 'Only devices at this site can depend on it.' : undefined)}
              {placeable.length > 0 ? (
                <ScrollRegion label="Dependent devices" className="max-h-48 space-y-1 overflow-y-auto rounded-md border p-2">
                  {placeable.map((c) => (
                    <label key={c.id} className="flex items-center gap-2 text-sm">
                      <input type="checkbox" checked={deps.includes(c.id)} disabled={!deps.includes(c.id) && deps.length >= list.placement!.maxDependents}
                        onChange={(e) => setDeps(e.target.checked ? [...deps, c.id] : deps.filter((d) => d !== c.id))} />
                      {c.name}
                    </label>
                  ))}
                </ScrollRegion>
              ) : <p className="text-xs text-muted-foreground">No active device{siteId ? ' at this site' : ''} that you can see.</p>}
            </fieldset>
          )}
          {kind === 'HTTP' && (
            <div className="grid gap-3 md:grid-cols-3">
              {field('nm-scheme', 'Scheme', <select id="nm-scheme" className={select} value={scheme} onChange={(e) => setScheme(e.target.value)}><option value="https">https</option><option value="http">http</option></select>)}
              {field('nm-path', 'Path', <Input id="nm-path" value={path} onChange={(e) => setPath(e.target.value)} />)}
              {field('nm-keyword', 'Text to look for (optional)', <Input id="nm-keyword" value={keyword} maxLength={100} onChange={(e) => setKeyword(e.target.value)} />)}
              {keyword && field('nm-keyword-mode', 'The text must be', <select id="nm-keyword-mode" className={select} value={keywordMode} onChange={(e) => setKeywordMode(e.target.value)}><option value="present">present</option><option value="absent">absent</option></select>)}
              {scheme === 'https' && field('nm-cert', 'Alert when the certificate expires within (days, optional)', <Input id="nm-cert" inputMode="numeric" value={certDays} onChange={(e) => setCertDays(e.target.value.replace(/\D/g, ''))} />)}
            </div>
          )}
          {kind === 'SNMP' && (
            <div className="space-y-3">
              <div className="grid gap-3 md:grid-cols-3">
                {field('nm-version', 'SNMP version', <select id="nm-version" className={select} value={version} onChange={(e) => setVersion(e.target.value)}><option value="2c">v2c (community)</option><option value="3">v3 (user and passphrases)</option></select>)}
                {version === '2c' && field('nm-community', initial?.secretSet ? 'Community (leave blank to keep)' : 'Community', <Input id="nm-community" type="password" autoComplete="off" value={community} onChange={(e) => setCommunity(e.target.value)} />)}
                {version === '3' && field('nm-user', 'User', <Input id="nm-user" value={user} onChange={(e) => setUser(e.target.value)} />)}
                {version === '3' && field('nm-auth', 'Authentication', <select id="nm-auth" className={select} value={auth} onChange={(e) => setAuth(e.target.value)}><option value="sha256">SHA-256</option><option value="sha1">SHA-1</option></select>)}
                {version === '3' && field('nm-priv', 'Privacy', <select id="nm-priv" className={select} value={priv} onChange={(e) => setPriv(e.target.value)}><option value="aes128">AES-128</option><option value="none">None (authNoPriv)</option></select>)}
                {version === '3' && field('nm-authkey', initial?.secretSet ? 'Authentication passphrase (blank keeps it)' : 'Authentication passphrase', <Input id="nm-authkey" type="password" autoComplete="off" value={authKey} onChange={(e) => setAuthKey(e.target.value)} />)}
                {version === '3' && priv === 'aes128' && field('nm-privkey', initial?.secretSet ? 'Privacy passphrase (blank keeps it)' : 'Privacy passphrase', <Input id="nm-privkey" type="password" autoComplete="off" value={privKey} onChange={(e) => setPrivKey(e.target.value)} />)}
              </div>
              <p className="text-xs text-muted-foreground">The community and passphrases are stored encrypted and never shown again.</p>
              <fieldset className="space-y-2">
                <legend className="text-sm font-medium">OIDs ({rows.length} of {list.limits.oids})</legend>
                {rows.map((r, i) => (
                  <div key={i} className="grid gap-2 md:grid-cols-[2fr_1fr_1fr_1fr_auto]">
                    <Input aria-label={`OID ${i + 1}`} value={r.oid} onChange={(e) => setRows(rows.map((x, j) => (j === i ? { ...x, oid: e.target.value } : x)))} placeholder="1.3.6.1.2.1.2.2.1.8.1" />
                    <Input aria-label={`Label for OID ${i + 1}`} value={r.label} onChange={(e) => setRows(rows.map((x, j) => (j === i ? { ...x, label: e.target.value } : x)))} placeholder="Label" />
                    <select aria-label={`Comparison for OID ${i + 1}`} className={select} value={r.op} onChange={(e) => setRows(rows.map((x, j) => (j === i ? { ...x, op: e.target.value as SnmpRow['op'] } : x)))}>{OPS.map((o) => <option key={o} value={o}>{o}</option>)}</select>
                    <Input aria-label={`Value for OID ${i + 1}`} value={String(r.value ?? '')} disabled={r.op === 'present'} onChange={(e) => setRows(rows.map((x, j) => (j === i ? { ...x, value: e.target.value } : x)))} />
                    <Button type="button" size="sm" variant="outline" aria-label={`Remove OID ${i + 1}`} disabled={rows.length === 1} onClick={() => setRows(rows.filter((_, j) => j !== i))}><Trash2 className="h-4 w-4" /></Button>
                  </div>
                ))}
                {rows.length < list.limits.oids && <Button type="button" size="sm" variant="outline" onClick={() => setRows([...rows, { oid: '', label: '', op: 'present', value: '' }])}><Plus className="mr-1 h-4 w-4" />Add an OID</Button>}
              </fieldset>
            </div>
          )}
          <div className="flex gap-2">
            <Button type="submit" disabled={save.isPending}>{initial ? 'Save' : 'Add monitor'}</Button>
            <Button type="button" variant="outline" onClick={onCancel}>Cancel</Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

function Allowlist({ ok, fail }: Props) {
  const qc = useQueryClient();
  // 0.270 (owner, 2026-12-23): changing it asks to confirm it is you, on by default (network.allowlist).
  const asks = useAsks('network.allowlist');
  const q = useQuery<{ cidrs: string[]; updatedAt: string | null }>({ queryKey: ['network-probe-settings'], queryFn: () => networkMonitorsApi.settings().then((r) => r.data.data) });
  const [text, setText] = useState<string | null>(null);
  const value = text ?? (q.data?.cidrs ?? []).join('\n');
  const save = useMutation({
    mutationFn: () => networkMonitorsApi.setSettings(value.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean)),
    onSuccess: () => { ok('The server allowlist is saved.'); setText(null); qc.invalidateQueries({ queryKey: ['network-probe-settings'] }); },
    onError: fail,
  });
  return (
    <Card>
      <CardHeader><CardTitle className="text-base">Server allowlist (Platform Admin)</CardTitle></CardHeader>
      <CardContent className="space-y-2">
        <p className="text-sm text-muted-foreground">
          This server checks public addresses, and loopback or private addresses only inside these ranges. Link-local and cloud metadata addresses are never checked, whatever is listed. For a customer&apos;s own network, an agent check is usually the better choice. Every change is audited{asks ? ', and you are asked to confirm it is you' : ''}.
        </p>
        <Label htmlFor="nm-allow">Private or loopback ranges, one per line (at most 32)</Label>
        <textarea id="nm-allow" className="min-h-24 w-full rounded-md border bg-background p-2 font-mono text-sm" value={value} onChange={(e) => setText(e.target.value)} placeholder="10.20.0.0/16" />
        <Button size="sm" disabled={save.isPending || q.isLoading} onClick={() => save.mutate()}>{`Save allowlist${reauthSuffix(asks)}`}</Button>
      </CardContent>
    </Card>
  );
}

