'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { usePermissions } from '@/lib/auth';
import { PageHeader } from '@/components/common/page-header';
import { ErrorState } from '@/components/common/error-state';
import { ScrollRegion } from '@/components/common/scroll-region';
import { StatusBadge } from '@/components/common/status-badge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { apiError } from '@/components/security-controls/shared';
import { useConfirm } from '@/components/providers/confirm-provider';
import { connectApi, statusTone, type KillSwitchState, type MasterKeyStatus } from '@/lib/connect';
import { confirmSentence, reauthSuffix, useAsks } from '@/lib/confirm-policy';

/**
 * Settings → Integrations → Connected Applications (0.271, §274, K1): this
 * server's Agit8or Connect connections. Drawn only when the server says
 * Connect is on (AGIT8OR_CONNECT in api.env); with it off the page says so in
 * one line and offers nothing (standalone first).
 *
 * Adding a connection reads the other installation's discovery through a
 * pinned destination; pairing (Quick Connect or a code), approval and the
 * host-side confirmation happen on the connection's own page. Sync, customer
 * mapping and queues arrive with K2–K4 and are not drawn now.
 *
 * 0.287 (§294): the kill switch: one control that stops every send and
 * receive of this operator tenant's connections at once, deleting nothing,
 * and lets them go again; both are asked first and audited.
 */
/** 0.302 (connect.master-key-rewrap): what is left under a previous master key, in words. */
function masterKeyWords(m: MasterKeyStatus): string {
  const parts: string[] = [];
  if (m.sealedUnderPrevious > 0) parts.push(`${m.sealedUnderPrevious} sealed key${m.sealedUnderPrevious === 1 ? '' : 's'} still under CONNECT_MASTER_KEY_PREVIOUS; they are rewrapped within a minute.`);
  else if (m.previousConfigured) parts.push('Every sealed key is under the current master key.');
  // 0.303 (connect.sync-queue-rewrap): queued bodies under the previous key are re-sealed too; only those under a key this server lacks wait.
  const qPrev = m.queuedBodiesUnderPrevious ?? 0;
  const qOther = m.queuedBodiesUnderOtherKey - qPrev;
  if (qPrev > 0) parts.push(`${qPrev} queued event${qPrev === 1 ? ' is' : 's are'} still sealed under CONNECT_MASTER_KEY_PREVIOUS; they are re-sealed within a minute.`);
  if (qOther > 0) parts.push(`${qOther} queued event${qOther === 1 ? ' was' : 's were'} sealed under a key this server does not hold; they wait until delivered or expired.`);
  if (m.previousConfigured && m.sealedUnderPrevious === 0 && qPrev === 0) parts.push('CONNECT_MASTER_KEY_PREVIOUS can be removed from api.env.');
  if (m.sealedUnderUnknownKey > 0) parts.push(`${m.sealedUnderUnknownKey} sealed key${m.sealedUnderUnknownKey === 1 ? ' is' : 's are'} under a key this server does not hold and cannot be used.`);
  return parts.join(' ');
}

export default function ConnectedApplicationsPage() {
  const { isPlatformAdmin } = usePermissions();
  const status = useQuery({ queryKey: ['connect-status'], queryFn: () => connectApi.status().then((r) => r.data.data), enabled: isPlatformAdmin, retry: false });
  if (!isPlatformAdmin) return <div className="p-6 text-sm text-muted-foreground">Connected applications are set up by a Platform Admin.</div>;
  if (status.isLoading) return <div className="p-6 text-sm text-muted-foreground">Loading…</div>;
  if (status.isError) return <div className="p-6"><ErrorState title="Connected applications could not be loaded." retry={() => void status.refetch()} retrySafe testId="connect-status-error" /></div>;
  if (!status.data?.enabled) {
    return (
      <div className="max-w-3xl space-y-4 p-6">
        <PageHeader title="Connected applications" />
        <p className="text-sm text-muted-foreground" data-testid="connect-off">Agit8or Connect is not switched on for this server. It is set up on the server, not here: see <Link href="/docs/connected-applications" className="underline">the guide</Link>. Rem0te works fully without it.</p>
      </div>
    );
  }
  return <Enabled />;
}

function Enabled() {
  const qc = useQueryClient();
  const status = useQuery({ queryKey: ['connect-status'], queryFn: () => connectApi.status().then((r) => r.data.data), retry: false });
  const list = useQuery({ queryKey: ['connect-list'], queryFn: () => connectApi.list().then((r) => r.data.data), retry: false });
  const s = status.data;
  return (
    <div className="max-w-5xl space-y-6 p-6">
      <PageHeader title="Connected applications" description="Other applications this server trusts over Agit8or Connect, each with its own keys and its own approvals. A connected application requests and records; Rem0te authorizes, approves and runs." />
      {s && (
        <Card data-testid="connect-installation">
          <CardHeader><CardTitle className="text-sm">This installation</CardTitle></CardHeader>
          <CardContent className="text-sm">
            <dl className="grid grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-[14rem_1fr]">
              <dt className="text-muted-foreground">Installation id</dt><dd className="break-all font-mono text-xs leading-5">{s.installationId}</dd>
              <dt className="text-muted-foreground">Public base</dt><dd className="break-all font-mono text-xs leading-5">{s.publicBase}</dd>
              <dt className="text-muted-foreground">Catalog</dt><dd>{s.catalog?.ok ? `${s.catalog.version}, verified against its pinned digest` : 'Not verified: Connect is off'}</dd>
              <dt className="text-muted-foreground">Declared egress</dt><dd>{s.egressDeclared ? 'Declared (CONNECT_EGRESS)' : 'Not declared: Quick Connect is unavailable until CONNECT_EGRESS is set'}</dd>
              <dt className="text-muted-foreground">Inbound sources</dt><dd>{s.inboundSourcesConfigured ? 'An allowlist is set (CONNECT_SOURCE_ALLOW)' : 'None allowed: no other installation can reach this one yet'}</dd>
              {s.masterKey && (s.masterKey.previousConfigured || s.masterKey.sealedUnderUnknownKey > 0) && (
                <>
                  <dt className="text-muted-foreground">Master key change</dt>
                  <dd data-testid="connect-master-key">{masterKeyWords(s.masterKey)}</dd>
                </>
              )}
            </dl>
          </CardContent>
        </Card>
      )}
      {s?.tenantBound && s.killSwitch && <KillSwitch k={s.killSwitch} onDone={() => { void qc.invalidateQueries({ queryKey: ['connect-status'] }); void qc.invalidateQueries({ queryKey: ['connect-list'] }); }} />}
      <Card data-testid="connect-list">
        <CardHeader><CardTitle className="text-sm">Connections</CardTitle></CardHeader>
        <CardContent className="text-sm">
          {list.isLoading && <p className="text-muted-foreground">Loading…</p>}
          {list.isError && <ErrorState title="The connections could not be loaded." retry={() => void list.refetch()} retrySafe testId="connect-list-error" />}
          {list.data && list.data.length === 0 && <p className="text-muted-foreground" data-testid="connect-none">No application is connected yet.</p>}
          {list.data && list.data.length > 0 && (
            <ScrollRegion label="Connections" className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="text-muted-foreground"><tr><th className="py-1 pr-4 font-medium">Name</th><th className="py-1 pr-4 font-medium">Application</th><th className="py-1 pr-4 font-medium">Status</th><th className="py-1 pr-4 font-medium">Last success</th><th className="py-1 font-medium">Role</th></tr></thead>
                <tbody>
                  {list.data.map((c) => (
                    <tr key={c.id} className="border-t" data-testid={`connect-row-${c.id}`}>
                      <td className="py-1.5 pr-4"><Link href={`/settings/integrations/connected-applications/${c.id}`} className="font-medium underline-offset-2 hover:underline">{c.name}</Link></td>
                      <td className="py-1.5 pr-4">{c.remoteDisplayName ?? '—'} {c.remoteAppType && <span className="text-muted-foreground">({c.remoteAppType})</span>}</td>
                      <td className="py-1.5 pr-4"><StatusBadge tone={statusTone(c.status)} label={c.status} /></td>
                      <td className="py-1.5 pr-4">{c.lastSuccessAt ? new Date(c.lastSuccessAt).toLocaleString() : 'Never'}</td>
                      <td className="py-1.5">{c.role === 'initiator' ? 'This server started it' : 'The other side started it'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </ScrollRegion>
          )}
        </CardContent>
      </Card>
      <div className="grid gap-6 lg:grid-cols-2">
        <AddConnection onDone={() => void qc.invalidateQueries({ queryKey: ['connect-list'] })} />
        <InvitationCode />
      </div>
    </div>
  );
}

function AddConnection({ onDone }: { onDone: () => void }) {
  const [name, setName] = useState('');
  const [url, setUrl] = useState('');
  const [caPem, setCaPem] = useState('');
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [error, setError] = useState<{ code?: string; message: string } | null>(null);
  const [added, setAdded] = useState<string | null>(null);
  const add = useMutation({
    mutationFn: () => connectApi.add({ name, url, allowPrivate, caPem: caPem.trim() || undefined }).then((r) => r.data.data),
    onSuccess: (c) => { setError(null); setAdded(c.id); onDone(); },
    onError: (e) => { setAdded(null); setError(apiError(e)); },
  });
  return (
    <Card data-testid="connect-add">
      <CardHeader><CardTitle className="text-sm">Add an application</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">Enter the other installation&apos;s https address. This server resolves it once, pins exactly those addresses, verifies the certificate and reads its identity. Nothing is paired yet.</p>
        <div className="space-y-1"><Label htmlFor="connect-name">Name</Label><Input id="connect-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={80} /></div>
        <div className="space-y-1"><Label htmlFor="connect-url">Address</Label><Input id="connect-url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://psa.example.com" /></div>
        <details className="rounded-md border p-3">
          <summary className="cursor-pointer font-medium">Advanced</summary>
          <div className="mt-3 space-y-3">
            <div className="space-y-1"><Label htmlFor="connect-ca">Private CA (PEM; replaces the system CAs for this connection)</Label><Textarea id="connect-ca" value={caPem} onChange={(e) => setCaPem(e.target.value)} rows={4} className="font-mono text-xs" /></div>
            <label className="flex items-center gap-2"><input type="checkbox" checked={allowPrivate} onChange={(e) => setAllowPrivate(e.target.checked)} /> Approve private network addresses for this connection</label>
          </div>
        </details>
        <Button onClick={() => add.mutate()} disabled={add.isPending || !name.trim() || !url.trim()} data-testid="connect-add-submit">Read its identity</Button>
        {error && <p className="text-status-critical" role="alert" data-testid="connect-add-error">{error.message}</p>}
        {added && <p data-testid="connect-added">Added. <Link href={`/settings/integrations/connected-applications/${added}`} className="underline">Continue on its page</Link> to pair it.</p>}
      </CardContent>
    </Card>
  );
}

function InvitationCode() {
  const [name, setName] = useState('');
  const [egress, setEgress] = useState('');
  const [result, setResult] = useState<{ code: string; expiresAt: string; discoveryUrl: string; installationId: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const create = useMutation({
    mutationFn: () => connectApi.invite({ name, peerEgress: egress.split(/[\s,]+/).filter(Boolean) }).then((r) => r.data.data),
    onSuccess: (d) => { setError(null); setResult(d); },
    onError: (e) => { setResult(null); setError(apiError(e).message); },
  });
  return (
    <Card data-testid="connect-invite">
      <CardHeader><CardTitle className="text-sm">Let another application pair with this one</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">A single-use code, valid for 10 minutes, for an application that pairs by code. It works only from the address you name here. The other application&apos;s request then waits on this page for your approval.</p>
        <div className="space-y-1"><Label htmlFor="invite-name">Name for the connection</Label><Input id="invite-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={80} /></div>
        <div className="space-y-1"><Label htmlFor="invite-egress">Its egress address (as this server will see it)</Label><Input id="invite-egress" value={egress} onChange={(e) => setEgress(e.target.value)} placeholder="203.0.113.10" /></div>
        <Button onClick={() => create.mutate()} disabled={create.isPending || !name.trim() || !egress.trim()} data-testid="connect-invite-submit">Create a code</Button>
        {error && <p className="text-status-critical" role="alert">{error}</p>}
        {result && (
          <div className="space-y-1 rounded-md border p-3" data-testid="connect-invite-result">
            <p>Give the other administrator this code. It is shown once.</p>
            <p className="font-mono text-lg tracking-widest" aria-label="Pairing code">{result.code}</p>
            <p className="text-muted-foreground">Expires {new Date(result.expiresAt).toLocaleTimeString()}. Discovery: <span className="break-all font-mono text-xs">{result.discoveryUrl}</span></p>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

/**
 * 0.287 (§294): stop every Agit8or Connect send and receive at once, and let them go again. Both asked first; both
 * audited. 0.297 (§304, the owner's decision of 2026-12-24): releasing also asks to confirm it is you
 * (connect.killswitch.release, on by default; the API decides, this only words it). Engaging never does.
 */
function KillSwitch({ k, onDone }: { k: KillSwitchState; onDone: () => void }) {
  const ask = useConfirm();
  const releaseAsks = useAsks('connect.killswitch.release');
  const [reason, setReason] = useState('');
  const [error, setError] = useState<string | null>(null);
  const m = useMutation({
    mutationFn: (engage: boolean) => (engage ? connectApi.engageKill(reason.trim() || undefined) : connectApi.releaseKill()).then((r) => r.data.data),
    onSuccess: () => { setError(null); setReason(''); onDone(); },
    onError: (e) => setError(apiError(e).message),
  });
  const engage = async () => {
    if (!(await ask({ title: 'Stop all Agit8or Connect traffic?', description: 'Every connection stops sending and receiving at once, and tokens already issued stop working. Nothing is deleted, revoked or cancelled: changes keep queuing here and are sent when you release it. Rem0te itself keeps working.', confirmLabel: 'Stop all traffic', destructive: true }))) return;
    m.mutate(true);
  };
  const release = async () => {
    if (!(await ask({ title: 'Release the kill switch?', description: `Connections that are active start sending and receiving again, and the changes queued meanwhile are sent from where they stopped. ${confirmSentence(releaseAsks)}`.trim(), confirmLabel: 'Release' }))) return;
    m.mutate(false);
  };
  return (
    <Card data-testid="connect-kill-switch">
      <CardHeader><CardTitle className="text-sm">Kill switch</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        {/* Separate keys: the engage and release buttons are distinct elements, so no colour transition runs from one to the other. */}
        {k.engaged ? (
          <>
            <div className="flex flex-wrap items-center gap-3" role="status" data-testid="connect-kill-engaged">
              <StatusBadge tone="critical" label="All traffic stopped" />
              <span>Since {k.engagedAt ? new Date(k.engagedAt).toLocaleString() : 'now'}{k.reason ? `: ${k.reason}` : ''}</span>
            </div>
            <p className="text-muted-foreground">Nothing is sent to or accepted from any connected application. Nothing was deleted; queued changes wait here.</p>
            <Button key="release" variant="outline" disabled={m.isPending && m.variables === false} onClick={() => void release()} data-testid="connect-kill-release">{`Release the kill switch${reauthSuffix(releaseAsks)}`}</Button>
          </>
        ) : (
          <>
            <p className="text-muted-foreground">Stops every connection of this organisation from sending and receiving at once, for an emergency. It deletes nothing and can be released.</p>
            <div className="space-y-1"><Label htmlFor="connect-kill-reason">Reason (optional)</Label><Input id="connect-kill-reason" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={200} /></div>
            <Button key="engage" variant="destructive" disabled={m.isPending && m.variables === true} onClick={() => void engage()} data-testid="connect-kill-engage">Stop all Connect traffic</Button>
          </>
        )}
        {error && <p className="text-status-critical" role="alert">{error}</p>}
      </CardContent>
    </Card>
  );
}
