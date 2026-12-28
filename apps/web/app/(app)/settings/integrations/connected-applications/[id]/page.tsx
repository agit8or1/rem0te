'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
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
import { ACTION_LABEL, ACTION_ROUTE, ASSET_BASIS_WORD, ASSET_STATUS_TONE, ASSET_STATUS_WORD, AUDIT_OP, CIRCUIT_WORD, HEALTH_CHECK_TONE, HEALTH_CHECK_WORD, ISSUE_CODE_WORD, ISSUE_WORD, ROTATION_TONE, ROTATION_WORD, STEP_TONE, STEP_WORD, connectApi, sasLabel, statusTone, type ConnectionDetail, type SyncSummary } from '@/lib/connect';

/**
 * One connected application (0.271, §274): status, last successful
 * communication, negotiated extensions, certificate warnings, diagnostics,
 * audit history, and the controls the server allows in this state (Test
 * Connection, Pause, Resume, Rotate Keys, Disconnect, Revoke; pairing and
 * approval while it is being set up). Every fact and every button is the
 * server's; opening this page never contacts the other installation.
 *
 * 0.272 (§275, K2): the Synchronization card (last synchronization, queue
 * depth, failed deliveries, the conflicts review list) and Sync now / Retry
 * failed, drawn only when the server sends a sync section (a route this
 * connection can use, or history) and only the controls it allows.
 *
 * 0.273 (§276, K3): the Customers card (links, offers, and the way to the
 * customer-directory/1 wizard), drawn only when the server sends a directory
 * section (customer-directory/1 negotiated, or something linked or offered).
 *
 * 0.274 (§277, K4): the Alerts and tickets card (rem0te-clientst0r/1), drawn
 * only when the server sends a tickets section (negotiated, or a business
 * switched or a ticket correlated on this connection).
 *
 * 0.287 (§294): a line when the kill switch is engaged (and no control that
 * would contact the other side), the key rotation's state with scheduled
 * rotation on or off, compact live diagnostics (last send and receive,
 * cursors, queue depth, last error, what the other side offers), and the
 * Asset links card, drawn only when a suggestion or link exists (K5).
 */
const DESTRUCTIVE = new Set(['revoke', 'disconnect', 'reject']);
const CONFIRM_TEXT: Record<string, string> = {
  revoke: 'Revoking stops this connection at once: its keys are wiped and every call from the other side is refused. Its history is kept. It cannot be undone; pairing again creates a new connection.',
  disconnect: 'This server tells the other installation (best effort) and then revokes the connection: its keys are wiped and every call is refused. Its history is kept.',
  reject: 'The pairing request is declined and its keys are wiped.',
  pause: 'Pausing refuses tokens and calls from the other side, including tokens already issued, until you resume. Changes keep queuing here and are sent after Resume.',
  retry_failed: 'Every failed delivery is queued again with its original id (the other side ignores one it already has). The retry is recorded in the audit log.',
  rotate_keys: 'A new key is made and proven with the other installation before it replaces the current one, which stays valid for 24 hours.',
};

export default function ConnectionPage() {
  const { id } = useParams<{ id: string }>();
  const { isPlatformAdmin } = usePermissions();
  const q = useQuery({ queryKey: ['connect-conn', id], queryFn: () => connectApi.get(id).then((r) => r.data.data), enabled: isPlatformAdmin && !!id, retry: false });
  if (!isPlatformAdmin) return <div className="p-6 text-sm text-muted-foreground">Connected applications are set up by a Platform Admin.</div>;
  if (q.isLoading) return <div className="p-6 text-sm text-muted-foreground">Loading…</div>;
  if (q.isError || !q.data) return <div className="p-6"><ErrorState title="This connection could not be loaded." retry={() => void q.refetch()} retrySafe testId="connect-conn-error" /></div>;
  return <Detail c={q.data} />;
}

function Detail({ c }: { c: ConnectionDetail }) {
  const qc = useQueryClient();
  const ask = useConfirm();
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const refresh = () => { void qc.invalidateQueries({ queryKey: ['connect-conn', c.id] }); void qc.invalidateQueries({ queryKey: ['connect-list'] }); };
  const run = useMutation({
    mutationFn: ({ action, body }: { action: string; body?: Record<string, unknown> }) => connectApi.action(c.id, ACTION_ROUTE[action], body ?? {}).then((r) => r.data.data),
    onSuccess: (d) => {
      setError(null);
      const res = d as { passed?: boolean; status?: string; requeued?: number };
      setNote(res?.passed === true ? 'The connection test passed.' : res?.passed === false ? 'The connection test did not pass: see the diagnostics below.' : res?.status === 'pending' ? 'The other administrator has not decided yet.'
        : typeof res?.requeued === 'number' ? `${res.requeued} failed ${res.requeued === 1 ? 'delivery was' : 'deliveries were'} queued again.` : null);
      refresh();
    },
    onError: (e) => { setNote(null); setError(apiError(e).message); refresh(); },
  });
  const simple = ['check_status', 'test', 'activate', 'sync_now', 'retry_failed', 'pause', 'resume', 'rotate_keys', 'disconnect', 'revoke', 'reject'].filter((a) => c.allowedActions.includes(a));
  const doAction = async (a: string) => {
    if (CONFIRM_TEXT[a] && !(await ask({ title: `${ACTION_LABEL[a]} “${c.name}”?`, description: CONFIRM_TEXT[a], confirmLabel: ACTION_LABEL[a], destructive: DESTRUCTIVE.has(a) }))) return;
    run.mutate({ action: a });
    if (a === 'sync_now') setNote('A full synchronization was requested; it runs in the background.');
  };
  const neg = Object.entries(c.negotiatedExtensions ?? {});
  const rot = useMutation({ mutationFn: (on: boolean) => connectApi.setAutoRotate(c.id, on), onSuccess: () => { setError(null); refresh(); }, onError: (e) => setError(apiError(e).message) });
  const dg = c.diagnostics;
  return (
    <div className="max-w-5xl space-y-6 p-6">
      <PageHeader title={c.name} description={`${c.remoteDisplayName ?? 'Another application'}${c.remoteAppType ? ` (${c.remoteAppType})` : ''}`}
        actions={<Link href="/settings/integrations/connected-applications" className="text-sm underline">All connected applications</Link>} />
      <div className="flex flex-wrap items-center gap-3" data-testid="connect-conn-status">
        <StatusBadge tone={statusTone(c.status)} label={c.status} />
        <span className="text-sm text-muted-foreground">Last successful communication: {c.lastSuccessAt ? new Date(c.lastSuccessAt).toLocaleString() : 'never'}</span>
        {c.lastErrorCode && <span className="text-sm text-status-critical">Last error: {c.lastErrorCode}</span>}
      </div>
      {(c.warnings.length > 0) && (
        <div className="rounded-md border border-status-warning-base bg-status-warning-soft p-3 text-sm" data-testid="connect-conn-warnings" role="status">
          {c.warnings.map((w) => <p key={w}>{w === 'certificate_expiring' ? 'The other installation\'s certificate expires within 21 days.' : w === 'already_connected' ? 'This installation is already connected to another of this tenant\'s connections.' : w}</p>)}
        </div>
      )}
      {c.securityEvidence && <SecurityBlocked c={c} />}
      {c.killSwitch && (
        <p className="rounded-md border border-status-critical-base bg-status-critical-soft p-3 text-sm" role="status" data-testid="connect-conn-killed">
          The kill switch is engaged: nothing is sent to or accepted from this application. Nothing was deleted. <Link href="/settings/integrations/connected-applications" className="underline">Release it on Connected applications</Link>.
        </p>
      )}

      {c.sas && (
        <Card data-testid="connect-sas">
          <CardHeader><CardTitle className="text-sm">Verification code</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-sm">
            <p className="font-mono text-3xl tracking-widest" aria-label={sasLabel(c.sas)}>{c.sas}</p>
            <p className="text-muted-foreground">Compare it with the code the other administrator sees, by phone or in person, not by pasting. Approve only if they match.</p>
          </CardContent>
        </Card>
      )}

      {(c.allowedActions.includes('pair_code') || c.allowedActions.includes('quick_connect')) && <Pair c={c} onDone={refresh} />}
      {c.allowedActions.includes('verify_identity') && <VerifyIdentity c={c} onDone={refresh} />}
      {c.allowedActions.includes('approve') && <Approve c={c} onDone={refresh} />}

      {simple.length > 0 && (
        <div className="flex flex-wrap gap-2" data-testid="connect-actions">
          {simple.map((a) => (
            <Button key={a} variant={DESTRUCTIVE.has(a) ? 'destructive' : a === 'activate' || a === 'test' ? 'default' : 'outline'} disabled={run.isPending} onClick={() => void doAction(a)} data-testid={`connect-action-${a}`}>{ACTION_LABEL[a]}</Button>
          ))}
        </div>
      )}
      {note && <p className="text-sm" role="status" data-testid="connect-note">{note}</p>}
      {error && <p className="text-sm text-status-critical" role="alert" data-testid="connect-error">{error}</p>}

      {c.sync && <Sync c={c} s={c.sync} onDone={refresh} />}

      {c.directory && (
        <Card data-testid="connect-directory">
          <CardHeader><CardTitle className="text-sm">Customers</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-sm">
            <p>{c.directory.links} linked {c.directory.links === 1 ? 'customer' : 'customers'}; {c.directory.offers} offered to the other installation.</p>
            <p className="text-muted-foreground">
              {c.directory.canImport ? 'Its customer directory can be read and imported.' : 'Its customer directory cannot be read now.'}{' '}
              {c.directory.canExport ? 'It can read the customers offered here.' : 'It cannot read the customers this server offers now.'}
            </p>
            <Link href={`/settings/integrations/connected-applications/${encodeURIComponent(c.id)}/customers`} className="underline" data-testid="connect-directory-open">Open the customer directory</Link>
          </CardContent>
        </Card>
      )}

      {c.tickets && (
        <Card data-testid="connect-tickets">
          <CardHeader><CardTitle className="text-sm">Alerts and tickets</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-sm">
            <p>{c.tickets.switched} {c.tickets.switched === 1 ? 'customer sends' : 'customers send'} alerts over Agit8or Connect from this page; {c.tickets.tickets} ClientSt0r {c.tickets.tickets === 1 ? 'ticket' : 'tickets'} correlated.</p>
            <p className="text-muted-foreground">
              {c.tickets.canSend ? 'Alerts and device health can be sent.' : 'Alerts cannot be sent now.'}{' '}
              {c.tickets.canReceive ? 'Ticket status can be received.' : 'Ticket status cannot be received now.'}
            </p>
            <Link href={`/settings/integrations/connected-applications/${encodeURIComponent(c.id)}/alerts`} className="underline" data-testid="connect-tickets-open">Open alerts and tickets</Link>
          </CardContent>
        </Card>
      )}

      <Card data-testid="connect-details">
        <CardHeader><CardTitle className="text-sm">Connection</CardTitle></CardHeader>
        <CardContent className="text-sm">
          <dl className="grid grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-[14rem_1fr]">
            <Row k="Remote installation id" v={c.remoteInstallationId} mono />
            <Row k="Address" v={c.remoteBase} mono />
            <Row k="Software version" v={c.remoteAppVersion} />
            <Row k="Protocol" v={c.protocolVersion ? `agit8or-connect/${c.protocolVersion}, revision ${c.revision ?? '1.0'}` : null} />
            <Row k="Pairing" v={c.flow === 'qc-bootstrap/1' ? 'Quick Connect' : 'Pairing code'} />
            <Row k="Negotiated extensions" v={neg.length ? neg.map(([n, v]) => `${n}/${v}`).join(', ') : 'None'} />
            <Row k="Compatibility" v={c.compatibility ? (c.compatibility.ok ? ['Compatible', ...c.compatibility.notes].join('. ') : `Not compatible: ${c.compatibility.notes.join('; ')}`) : null} />
            <Row k="It may (granted here)" v={c.inboundScopes.join(', ') || 'Nothing'} />
            <Row k="This server may (granted there)" v={c.outboundScopes.join(', ') || 'Nothing'} />
            <Row k="Destination" v={c.destination ? `${c.destination.host}:${c.destination.port} → ${(c.destination.addresses ?? []).map((a) => `${a.net}${a.private ? ' (private)' : ''}`).join(', ')}${c.destination.privateCa ? ', private CA' : ''}` : null} />
            <Row k="Certificate" v={c.certificate?.subject ? `${c.certificate.subject}; issuer ${c.certificate.issuer}; expires ${c.certificate.not_after ? new Date(c.certificate.not_after * 1000).toLocaleDateString() : '?'}` : null} />
            <Row k="Its source addresses" v={c.sourceRules.length ? c.sourceRules.map((r) => `${r.net} (${r.purpose === 'pairing' ? 'pairing only' : 'admitted'})`).join(', ') : 'None admitted'} />
            <Row k="Keys" v={c.keys.filter((k) => ['active', 'retiring', 'staged'].includes(k.state)).map((k) => `${k.kid.slice(0, 12)}… ${k.state}`).join(', ') || 'None'} mono />
            <Row k="Next key rotation" v={c.nextRotationAt ? new Date(c.nextRotationAt).toLocaleDateString() : null} />
            <dt className="text-muted-foreground">Key rotation</dt>
            <dd className="flex flex-wrap items-center gap-2" data-testid="connect-rotation">
              <StatusBadge tone={ROTATION_TONE[c.rotation.state]} label={ROTATION_WORD[c.rotation.state]} />
              <span>{c.rotation.autoRotate ? 'Rotated automatically when due' : 'Reminder only; rotate by hand'}</span>
              {c.rotation.canSet && <Button size="sm" variant="outline" disabled={rot.isPending} onClick={() => rot.mutate(!c.rotation.autoRotate)} data-testid="connect-rotation-toggle">{c.rotation.autoRotate ? 'Remind only' : 'Rotate automatically'}</Button>}
            </dd>
            <Row k="Last call from it" v={c.lastInboundAt ? new Date(c.lastInboundAt).toLocaleString() : null} />
            {c.revokedAt && <Row k="Revoked" v={`${new Date(c.revokedAt).toLocaleString()} (${c.revokeReason})`} />}
          </dl>
        </CardContent>
      </Card>

      <Card data-testid="connect-diagnostics">
        <CardHeader><CardTitle className="text-sm">Diagnostics</CardTitle></CardHeader>
        <CardContent className="space-y-3 text-sm">
          {dg && (
            <dl className="grid grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-[14rem_1fr]" data-testid="connect-diag-live">
              <Row k="Last send" v={dg.lastSendAt ? new Date(dg.lastSendAt).toLocaleString() : 'Never'} />
              <Row k="Last receive" v={dg.lastReceiveAt ? new Date(dg.lastReceiveAt).toLocaleString() : 'Never'} />
              {/* Cursors and the queue exist only where synchronization can work (the server sends a sync section). */}
              {c.sync && <Row k="Inbound cursors" v={dg.cursors.count ? `${dg.cursors.count}, highest revision ${dg.cursors.highestRevision ?? '—'}` : 'None yet'} />}
              {c.sync && <Row k="Queue depth" v={`${dg.queue.pending} waiting, ${dg.queue.dead} failed (limit ${dg.queue.cap})`} />}
              <Row k="Last error" v={[dg.lastError.connection, dg.lastError.sync && dg.lastError.sync !== dg.lastError.connection ? `sync: ${dg.lastError.sync}` : null].filter(Boolean).join('; ') || 'None'} mono />
              <Row k="It offers" v={dg.peer.capabilities.length ? dg.peer.capabilities.map((x) => `${x.name} (${x.risk})`).join(', ') : 'Nothing listed'} />
              <Row k="Its software" v={dg.peer.app ? `${dg.peer.app} ${dg.peer.version ?? ''}, agit8or-connect/${dg.peer.protocol ?? '?'} revision ${dg.peer.revision ?? '1.0'}` : null} />
              <Row k="Kill switch" v={dg.killSwitch ? 'Engaged: no traffic' : 'Released'} />
              {/* 0.314 (§322): the scheduled health check in its own row; its error never replaces another section's. */}
              {dg.healthCheck && (dg.healthCheck.runs || dg.healthCheck.lastAt) && (
                <>
                  <dt className="text-muted-foreground">Scheduled health check</dt>
                  <dd className="flex flex-wrap items-center gap-2" data-testid="connect-health-check">
                    {dg.healthCheck.result ? <StatusBadge tone={HEALTH_CHECK_TONE[dg.healthCheck.result]} label={HEALTH_CHECK_WORD[dg.healthCheck.result]} /> : <span>Not run yet</span>}
                    {dg.healthCheck.lastAt && <span>{new Date(dg.healthCheck.lastAt).toLocaleString()}</span>}
                    {dg.healthCheck.code && <span className="font-mono text-xs text-muted-foreground">{dg.healthCheck.code}</span>}
                    {dg.healthCheck.failures > 1 && <span>{dg.healthCheck.failures} in a row</span>}
                    <span className="text-muted-foreground">{dg.healthCheck.runs ? `Every ${dg.healthCheck.everySeconds} s while active` : 'Stopped: the connection is not active'}</span>
                  </dd>
                </>
              )}
            </dl>
          )}
          {!c.lastTest ? <p className="text-muted-foreground">No test has run yet.</p> : (
            <>
              <p className="mb-2 text-muted-foreground">Last test {new Date(c.lastTest.at * 1000).toLocaleString()}: {c.lastTest.passed ? 'passed' : 'did not pass'}.</p>
              <ul className="space-y-1">
                {c.lastTest.steps.map((s) => (
                  <li key={s.id} className="flex flex-wrap items-center gap-2"><StatusBadge tone={STEP_TONE[s.status]} label={STEP_WORD[s.status]} /><span>{s.name}</span>{s.code && <span className="font-mono text-xs text-muted-foreground">{s.code}</span>}</li>
                ))}
              </ul>
            </>
          )}
        </CardContent>
      </Card>

      {c.assetLinks && <AssetLinks c={c} onDone={refresh} />}

      <Card data-testid="connect-history">
        <CardHeader><CardTitle className="text-sm">Audit history</CardTitle></CardHeader>
        <CardContent className="text-sm">
          {c.history.length === 0 ? <p className="text-muted-foreground">Nothing recorded yet.</p> : (
            <ScrollRegion label="Audit history" className="max-h-80 overflow-y-auto">
              <ul className="divide-y">
                {c.history.map((h, i) => (<li key={`${h.at}-${i}`} className="flex flex-wrap gap-3 py-1.5"><span className="text-muted-foreground">{new Date(h.at).toLocaleString()}</span><span>{(h.op && AUDIT_OP[h.op]) ?? h.op ?? h.action}</span></li>))}
              </ul>
            </ScrollRegion>
          )}
          <p className="mt-2 text-muted-foreground">Every entry is also in the tamper-evident audit log.</p>
        </CardContent>
      </Card>
    </div>
  );
}

/**
 * 0.287 (§294, connect.asset-links): suggested links between a computer here and the other side's asset id, and the
 * confirmed ones. Only a person confirms or dismisses; a suggestion always rests on a strong identifier (never a
 * host name or an address alone). Drawn only when a row exists; nothing makes one before K5.
 */
function AssetLinks({ c, onDone }: { c: ConnectionDetail; onDone: () => void }) {
  const qc = useQueryClient();
  const ask = useConfirm();
  const [error, setError] = useState<string | null>(null);
  const q = useQuery({ queryKey: ['connect-assets', c.id], queryFn: () => connectApi.assetLinks(c.id).then((r) => r.data.data), retry: false });
  const m = useMutation({
    mutationFn: (x: { id: string; action: 'confirm' | 'dismiss' | 'unlink' }) => connectApi.decideAsset(c.id, x.id, x.action),
    onSuccess: () => { setError(null); void qc.invalidateQueries({ queryKey: ['connect-assets', c.id] }); onDone(); },
    onError: (e) => setError(apiError(e).message),
  });
  const decide = async (id: string, name: string, action: 'confirm' | 'dismiss' | 'unlink') => {
    const words = { confirm: ['Link', `Link “${name}” to this asset of ${c.remoteDisplayName ?? 'the other application'}?`], dismiss: ['Dismiss', `Dismiss this suggestion for “${name}”? It is not suggested again.`], unlink: ['Unlink', `Unlink “${name}” from this asset? The link is kept as history.`] }[action];
    if (!(await ask({ title: words[1], description: 'Only the link between the two records changes; nothing on the device changes.', confirmLabel: words[0], destructive: action === 'unlink' }))) return;
    m.mutate({ id, action });
  };
  return (
    <Card data-testid="connect-assets">
      <CardHeader><CardTitle className="text-sm">Asset links</CardTitle></CardHeader>
      <CardContent className="space-y-2 text-sm">
        <p className="text-muted-foreground">{c.assetLinks?.suggested ?? 0} suggested, {c.assetLinks?.confirmed ?? 0} linked. A suggestion always rests on a serial number, a management id or this device&apos;s own id, never a host name or address alone; only you link it.</p>
        {q.isError && <ErrorState title="The asset links could not be loaded." retry={() => void q.refetch()} retrySafe testId="connect-assets-error" />}
        {q.data && q.data.length > 0 && (
          <ScrollRegion label="Asset links" className="max-h-96 overflow-auto">
            <ul className="divide-y">
              {q.data.map((r) => (
                <li key={r.id} className="flex flex-wrap items-center gap-3 py-2" data-testid={`connect-asset-${r.id}`}>
                  <StatusBadge tone={ASSET_STATUS_TONE[r.status]} label={ASSET_STATUS_WORD[r.status]} />
                  <Link href={`/endpoints/${encodeURIComponent(r.endpoint.id)}`} className="font-medium underline-offset-2 hover:underline">{r.endpoint.name}</Link>
                  <span className="font-mono text-xs">{r.remoteAssetId}</span>
                  <span className="text-muted-foreground">by {r.basis.map((b) => ASSET_BASIS_WORD[b] ?? b).join(', ')}</span>
                  {r.allowed.map((a) => (
                    <Button key={a} size="sm" variant={a === 'unlink' ? 'destructive' : 'outline'} disabled={m.isPending} onClick={() => void decide(r.id, r.endpoint.name, a)} aria-label={`${a === 'confirm' ? 'Link' : a === 'dismiss' ? 'Dismiss' : 'Unlink'} ${r.endpoint.name}`} data-testid={`connect-asset-${a}`}>
                      {a === 'confirm' ? 'Link' : a === 'dismiss' ? 'Dismiss' : 'Unlink'}
                    </Button>
                  ))}
                </li>
              ))}
            </ul>
          </ScrollRegion>
        )}
        {error && <p className="text-status-critical" role="alert">{error}</p>}
      </CardContent>
    </Card>
  );
}

const when = (v: string | null) => (v ? new Date(v).toLocaleString() : 'never');
const every = (s: number) => (s % 3600 === 0 ? `${s / 3600} h` : s % 60 === 0 ? `${s / 60} min` : `${s} s`);

/** 0.272 (§275): the sync engine on this connection, in words; every number and control is the server's. */
function Sync({ c, s, onDone }: { c: ConnectionDetail; s: SyncSummary; onDone: () => void }) {
  const [error, setError] = useState<string | null>(null);
  const review = useMutation({
    mutationFn: (issueId: string) => connectApi.reviewIssue(c.id, issueId),
    onSuccess: () => { setError(null); onDone(); },
    onError: (e) => setError(apiError(e).message),
  });
  const sends = s.routes.filter((r) => r.direction === 'out').map((r) => r.type);
  const receives = s.routes.filter((r) => r.direction === 'in').map((r) => r.type);
  return (
    <Card data-testid="connect-sync">
      <CardHeader><CardTitle className="text-sm">Synchronization</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <dl className="grid grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-[14rem_1fr]">
          <Row k="Last synchronization" v={when(s.lastSyncAt)} />
          <Row k="Last delivery to it" v={when(s.lastDeliveryAt)} />
          <Row k="Last change received" v={when(s.lastReceiptAt)} />
          <Row k="Last full reconciliation" v={when(s.lastReconcileAt)} />
          <Row k="Delivery" v={CIRCUIT_WORD[s.circuit] + (s.circuit !== 'closed' && s.nextProbeAt ? `; next attempt ${new Date(s.nextProbeAt).toLocaleTimeString()}` : '')} />
          <Row k="Queue depth" v={`${s.queue.pending} waiting (limit ${s.queueCap})`} />
          <Row k="Failed deliveries" v={String(s.queue.dead)} />
          <Row k="Customers granted" v={String(s.grants)} />
          <Row k="Sends" v={sends.join(', ') || 'Nothing'} />
          <Row k="Receives" v={receives.join(', ') || 'Nothing'} />
          <Row k="Schedule" v={`health every ${every(s.cadence.healthSeconds)}, inventory every ${every(s.cadence.inventorySeconds)}, full reconciliation every ${every(s.cadence.reconcileSeconds)}; alerts and customer changes as they happen`} />
        </dl>
        {s.overflowAt && (
          <p className="rounded-md border border-status-warning-base bg-status-warning-soft p-2" role="status" data-testid="connect-sync-overflow">
            The queue reached its limit on {new Date(s.overflowAt).toLocaleString()}. Work here was not held up; the changes not queued are sent from the current state once the queue drains.
          </p>
        )}
        {s.failed.length > 0 && (
          <div data-testid="connect-sync-failed">
            <h3 className="mb-1 font-medium">Failed deliveries</h3>
            <ScrollRegion label="Failed deliveries" className="max-h-60 overflow-y-auto">
              <ul className="divide-y">
                {s.failed.map((f) => (
                  <li key={f.eventId} className="flex flex-wrap gap-3 py-1.5">
                    <span className="font-mono text-xs">{f.eventId.slice(0, 8)}…</span><span>{f.type}</span>
                    <span className="text-muted-foreground">{f.attempts} {f.attempts === 1 ? 'attempt' : 'attempts'}{f.lastError ? `, last error ${f.lastError}` : ''}</span>
                    <span className="text-muted-foreground">queued {new Date(f.createdAt * 1000).toLocaleString()}</span>
                  </li>
                ))}
              </ul>
            </ScrollRegion>
          </div>
        )}
        <div data-testid="connect-sync-issues">
          <h3 className="mb-1 font-medium">Conflicts and changes not applied</h3>
          {s.issues.length === 0 ? <p className="text-muted-foreground">Nothing to review.</p> : (
            <ScrollRegion label="Conflicts and changes not applied" className="max-h-60 overflow-y-auto">
              <ul className="divide-y">
                {s.issues.map((i) => (
                  <li key={i.id} className="flex flex-wrap items-center gap-3 py-1.5">
                    <StatusBadge tone={i.kind === 'conflict' ? 'warning' : 'critical'} label={ISSUE_WORD[i.kind] ?? i.kind} />
                    <span>{i.type}{i.revision !== null ? `, revision ${i.revision}` : ''}</span>
                    <span className="text-muted-foreground">{i.kind === 'conflict' ? 'Same revision, different data: nothing here was changed.' : (i.errorCode && ISSUE_CODE_WORD[i.errorCode]) ?? i.errorCode}</span>
                    <span className="text-muted-foreground">{new Date(i.createdAt).toLocaleString()}</span>
                    <Button size="sm" variant="outline" disabled={review.isPending} onClick={() => review.mutate(i.id)} aria-label={`Mark reviewed: ${ISSUE_WORD[i.kind] ?? i.kind} on ${i.type}`} data-testid="connect-sync-review">Mark reviewed</Button>
                  </li>
                ))}
              </ul>
            </ScrollRegion>
          )}
        </div>
        {error && <p className="text-status-critical" role="alert">{error}</p>}
        <p className="text-muted-foreground">A change received never starts anything on a device here.</p>
      </CardContent>
    </Card>
  );
}

function Row({ k, v, mono }: { k: string; v: string | null | undefined; mono?: boolean }) {
  return (<><dt className="text-muted-foreground">{k}</dt><dd className={mono ? 'break-all font-mono text-xs leading-5' : 'break-words'}>{v ?? '—'}</dd></>);
}

function SecurityBlocked({ c }: { c: ConnectionDetail }) {
  return (
    <div className="space-y-1 rounded-md border border-status-critical-base bg-status-critical-soft p-3 text-sm" role="alert" data-testid="connect-blocked">
      <p className="font-medium">Security blocked: {String(c.securityEvidence?.code ?? 'a security check failed')}</p>
      <p>Nothing is sent to or accepted from the other installation, and it will not reconnect by itself. Revoke this connection and pair again once the change is understood.</p>
    </div>
  );
}

function ScopePicker({ title, options, value, onChange, id }: { title: string; options: { scope: string; risk?: string }[]; value: string[]; onChange: (v: string[]) => void; id: string }) {
  if (options.length === 0) return <p className="text-muted-foreground">{title}: nothing available.</p>;
  return (
    <fieldset className="space-y-1" data-testid={id}>
      <legend className="font-medium">{title}</legend>
      {options.map((o) => (
        <label key={o.scope} className="flex items-center gap-2">
          <input type="checkbox" checked={value.includes(o.scope)} onChange={(e) => onChange(e.target.checked ? [...value, o.scope] : value.filter((s) => s !== o.scope))} />
          <span className="font-mono text-xs">{o.scope}</span>{o.risk && <span className="text-muted-foreground">({o.risk === 'read' ? 'read only' : 'can change data'})</span>}
        </label>
      ))}
    </fieldset>
  );
}

function Pair({ c, onDone }: { c: ConnectionDetail; onDone: () => void }) {
  const [code, setCode] = useState('');
  const [scopes, setScopes] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const qcm = useMutation({
    mutationFn: () => connectApi.quickConnect(c.id, { requestedScopes: scopes }).then((r) => r.data.data),
    onSuccess: (d) => { window.location.assign(d.authorizeUrl); },
    onError: (e) => setError(apiError(e).message),
  });
  const codem = useMutation({
    mutationFn: () => connectApi.pairCode(c.id, { code, requestedScopes: scopes }).then((r) => r.data.data),
    onSuccess: () => { setError(null); onDone(); },
    onError: (e) => setError(apiError(e).message),
  });
  return (
    <Card data-testid="connect-pair">
      <CardHeader><CardTitle className="text-sm">Pair</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <ScopePicker id="connect-pair-scopes" title="Ask the other application for (nothing is selected by default)" options={c.requestableOutbound.map((s) => ({ scope: s }))} value={scopes} onChange={setScopes} />
        {c.allowedActions.includes('quick_connect') && c.flow === 'qc-bootstrap/1' && (
          <div className="space-y-1">
            <p className="text-muted-foreground">Quick Connect: you sign in to the other application in this browser and approve there; nothing is typed into two screens.</p>
            <Button onClick={() => qcm.mutate()} disabled={qcm.isPending} data-testid="connect-quick">Quick Connect</Button>
          </div>
        )}
        <div className="space-y-1">
          <Label htmlFor="connect-code">Or enter a pairing code from the other administrator</Label>
          <div className="flex gap-2"><Input id="connect-code" value={code} onChange={(e) => setCode(e.target.value)} placeholder="XXXXX-XXXXX" className="max-w-xs font-mono" autoComplete="off" /><Button variant="outline" onClick={() => codem.mutate()} disabled={codem.isPending || code.trim().length < 10} data-testid="connect-code-submit">Pair with code</Button></div>
        </div>
        {error && <p className="text-status-critical" role="alert">{error}</p>}
      </CardContent>
    </Card>
  );
}

function VerifyIdentity({ c, onDone }: { c: ConnectionDetail; onDone: () => void }) {
  const [caPem, setCaPem] = useState('');
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const m = useMutation({
    mutationFn: () => connectApi.action(c.id, 'verify-identity', { allowPrivate, caPem: caPem.trim() || undefined }),
    onSuccess: () => { setError(null); onDone(); },
    onError: (e) => setError(apiError(e).message),
  });
  return (
    <Card data-testid="connect-verify">
      <CardHeader><CardTitle className="text-sm">Verify the requester&apos;s identity</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">The request claims installation <span className="font-mono text-xs">{c.remoteInstallationId}</span>. This server has not contacted it. Reading its identity resolves and pins its address, verifies its certificate and checks the id matches.</p>
        <details className="rounded-md border p-3"><summary className="cursor-pointer font-medium">Advanced</summary>
          <div className="mt-3 space-y-3">
            <div className="space-y-1"><Label htmlFor="verify-ca">Private CA (PEM)</Label><Textarea id="verify-ca" value={caPem} onChange={(e) => setCaPem(e.target.value)} rows={4} className="font-mono text-xs" /></div>
            <label className="flex items-center gap-2"><input type="checkbox" checked={allowPrivate} onChange={(e) => setAllowPrivate(e.target.checked)} /> Approve private network addresses</label>
          </div>
        </details>
        <Button onClick={() => m.mutate()} disabled={m.isPending} data-testid="connect-verify-submit">Verify identity</Button>
        {error && <p className="text-status-critical" role="alert">{error}</p>}
      </CardContent>
    </Card>
  );
}

function Approve({ c, onDone }: { c: ConnectionDetail; onDone: () => void }) {
  const [inbound, setInbound] = useState<string[]>([]);
  const [requested, setRequested] = useState<string[]>([]);
  const [egress, setEgress] = useState((c.peerEgress ?? []).join(', '));
  const [sasOk, setSasOk] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const m = useMutation({
    mutationFn: () => connectApi.action(c.id, 'grant', { sasConfirmed: sasOk, inboundScopes: inbound, ...(c.role === 'responder' ? { requestedScopes: requested } : {}), peerEgress: egress.split(/[\s,]+/).filter(Boolean) }),
    onSuccess: () => { setError(null); onDone(); },
    onError: (e) => setError(apiError(e).message),
  });
  return (
    <Card data-testid="connect-approve">
      <CardHeader><CardTitle className="text-sm">Approve</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <ScopePicker id="connect-approve-inbound" title="It may (nothing is granted by default)" options={c.grantableInbound} value={inbound} onChange={setInbound} />
        {c.refusedInbound.length > 0 && <p className="text-muted-foreground">Asked for, and will not be granted: {c.refusedInbound.map((r) => `${r.scope} (${r.reason})`).join(', ')}.</p>}
        {c.role === 'responder' && <ScopePicker id="connect-approve-requested" title="Ask it for" options={c.requestableOutbound.map((s) => ({ scope: s }))} value={requested} onChange={setRequested} />}
        <div className="space-y-1"><Label htmlFor="approve-egress">Its egress addresses, admitted for its calls to this server</Label><Input id="approve-egress" value={egress} onChange={(e) => setEgress(e.target.value)} placeholder="203.0.113.10" /></div>
        <label className="flex items-center gap-2"><input type="checkbox" checked={sasOk} onChange={(e) => setSasOk(e.target.checked)} data-testid="connect-sas-ok" /> The verification code matches what the other administrator sees</label>
        <Button onClick={() => m.mutate()} disabled={m.isPending || !sasOk} data-testid="connect-approve-submit">Approve</Button>
        {error && <p className="text-status-critical" role="alert">{error}</p>}
      </CardContent>
    </Card>
  );
}
