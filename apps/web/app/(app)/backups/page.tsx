'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { backupsApi, businessesApi, endpointsApi } from '@/lib/api-client';
import { usePermissions, CAP } from '@/lib/auth';
import { PageHeader } from '@/components/common/page-header';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Definition, Empty, Figure, PermissionChecking, Refused, Section, Table, ago, duration } from '@/components/reports/report-kit';
import { permissionGate } from '@/lib/permission-gate';
import { apiError } from '@/components/security-controls/shared';

/**
 * Backups (0.81 Vault, docs/backups.md): what a backup provider reported,
 * read-only. Three facts about a job are kept apart and shown apart — did it
 * complete, did its integrity check pass, and was a restore of it tested — so
 * a successful backup is never shown as a verified restore. Nothing here
 * starts a backup, a restore, a drill or a failover.
 *
 * "Requires setup" until a Platform Admin connects a provider; every empty
 * state says what is needed.
 */
type Measure = { targetMinutes: number | null; measuredMinutes: number | null; exceeded: boolean | null; from: 'asset' | 'business' | null };
type LastJob = { id: string; startedAt: string; finishedAt: string | null; completion: string; integrity: string; restoreTest: string; errorCode: string | null } | null;
type Verified = { drillId: string; at: string; recoveryPointAt: string | null; scope: string; target: string; validation: string; elapsedSeconds: number | null } | null;
type State = {
  lastJob: LastJob; lastSuccessAt: string | null; backup: 'never' | 'ok' | 'stale' | 'failing' | 'running'; staleAfterHours: number;
  drill: 'never_tested' | 'verified' | 'failed' | 'simulated_only'; verified: Verified;
  lastFailedDrill: { at: string; scope: string; failureCode: string | null } | null; rpo: Measure; rto: Measure; summary: string;
};
type Asset = {
  id: string; name: string; type: string; business: { id: string; name: string }; computer: { id: string; name: string } | null; provider: string;
  /** 0.82: who decides the computer — the provider's report, or a person. */
  linkSource: 'auto' | 'manual' | 'none'; linkedAt: string | null;
  providerLastSyncAt: string | null; state: State; latestPoint: { at: string; location: string } | null;
  failedDrills: { id: string; at: string; result: string; scope: string; target: string; failureCode: string | null }[]; simulatedDrills: number;
};
type Provider = { kind: string; label: string; transport: 'push' | 'pull'; state: string; stateNote: string; prerequisites: string[]; limitations: string[] };
type Conn = { id: string; businessId: string; kind: string; label: string; transport: string; enabled: boolean; lastSyncAt: string | null; lastResult: string | null; createdAt: string; pushTokenLast4: string | null; credentialLast4: string | null };
interface Overview {
  generatedAt: string; state: 'requires_setup' | 'awaiting_data' | 'connected'; businessId: string | null; needs: string | null;
  connections: Conn[]; providers: Provider[];
  totals: { assets: number; shown: number; stale: number; failing: number; never: number; verified: number; neverTested: number; drillFailed: number; rpoExceeded: number; rtoExceeded: number; unlinked: number };
  objective: { rpoMinutes: number | null; rtoMinutes: number | null } | null;
  assets: Asset[];
  may: { configure: boolean; connect: boolean };
}

const BACKUP: Record<State['backup'], { label: string; tone: string }> = {
  ok: { label: 'Backed up', tone: 'text-status-success' },
  running: { label: 'Running', tone: 'text-muted-foreground' },
  stale: { label: 'Stale', tone: 'text-status-warning' },
  failing: { label: 'Failing', tone: 'text-status-critical' },
  never: { label: 'No backup yet', tone: 'text-status-warning' },
};
const COMPLETION: Record<string, string> = { succeeded: 'Succeeded', partial: 'Partial', failed: 'Failed', cancelled: 'Cancelled', running: 'Running', unknown: 'Unknown' };
const INTEGRITY: Record<string, string> = { passed: 'Passed', failed: 'Failed', not_checked: 'Not checked' };
const RESTORE: Record<string, string> = { verified: 'Verified', failed: 'Failed', not_tested: 'Not tested' };
const DRILL: Record<State['drill'], string> = { verified: 'Verified', failed: 'Last drill failed', never_tested: 'Never tested', simulated_only: 'Simulated only (not verified)' };
const SCOPE: Record<string, string> = { file: 'file', volume: 'volume', full_image: 'full image', application: 'application' };
const tone = (v: string) => (v === 'failed' ? 'text-status-critical' : v === 'verified' || v === 'passed' || v === 'succeeded' ? 'text-status-success' : 'text-muted-foreground');
const when = (s: string | null | undefined) => (s ? new Date(s).toLocaleString() : '—');
const measure = (m: Measure) => (m.targetMinutes === null
  ? <span className="text-muted-foreground">{m.measuredMinutes === null ? 'No target' : `${duration(m.measuredMinutes)} · no target`}</span>
  : <span className={m.exceeded ? 'text-status-critical' : m.exceeded === false ? 'text-status-success' : 'text-muted-foreground'}>
    {m.measuredMinutes === null ? 'Not measured' : duration(m.measuredMinutes)} / {duration(m.targetMinutes)}{m.from === 'business' ? ' (business)' : ''}
  </span>);

export default function BackupsPage() {
  const { can, isLoading: permsLoading, isPlatformAdmin } = usePermissions();
  const allowed = can(CAP.BACKUPS_VIEW);
  const gate = permissionGate(permsLoading, allowed);
  const [biz, setBiz] = useState('');
  const businesses = useQuery({
    queryKey: ['businesses', ''],
    queryFn: () => businessesApi.list().then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])),
    enabled: isPlatformAdmin, retry: false,
  });
  const q = useQuery({
    queryKey: ['backups', biz],
    queryFn: () => backupsApi.overview(biz || null).then((r) => r.data.data as Overview),
    enabled: allowed, retry: false,
  });
  const d = q.data;
  const t = d?.totals;

  return (
    <div className="space-y-6 p-4 sm:p-6" data-testid="backups-page">
      <PageHeader title="Backups" description="What your backup provider reports: the last job, the last verified restore, and recovery point and time objectives measured against target. Read-only." />
      {gate !== 'allowed' ? gate === 'checking' ? <PermissionChecking /> : <Refused error={{ response: { status: 403, data: { message: 'Backups need the See backup status (backups:view) permission.' } } }} /> : (
        <>
          {isPlatformAdmin && (
            <div className="flex flex-wrap items-center gap-2">
              <Label htmlFor="bk-biz" className="text-sm">Customer</Label>
              <select id="bk-biz" className="h-9 max-w-full rounded-md border bg-background px-2 text-sm" value={biz} onChange={(e) => setBiz(e.target.value)} data-testid="backups-business">
                <option value="">Every customer</option>
                {(businesses.data ?? []).map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
              </select>
            </div>
          )}
          {q.error ? <Refused error={q.error} /> : null}
          {q.isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
          {d && (
            <>
              <Definition>
                <p>A <strong>successful job</strong> means the provider finished it. Its <strong>integrity check</strong> is a separate fact, and a <strong>verified restore</strong> is a third: only a restore drill that really ran (not simulated), on an isolated target, and checked what it restored. A successful backup is never shown as verified.</p>
                <p>Computed {new Date(d.generatedAt).toLocaleString()} from what the provider last reported. Nothing here starts a backup, a restore or a failover.</p>
              </Definition>
              {d.needs && <div className="rounded-md border border-status-warning-base/40 bg-status-warning-soft p-3 text-sm" data-testid="backups-needs" data-state={d.state}>
                <p className="font-medium">{d.state === 'requires_setup' ? 'Requires setup' : 'Waiting for the first report'}</p>
                <p className="mt-1">{d.needs}</p>
              </div>}
              {t && t.assets > 0 && (
                <div className="grid grid-cols-2 gap-3 lg:grid-cols-4" data-testid="backups-figures">
                  <Figure label="Protected assets" value={t.assets} hint={t.unlinked ? `${t.unlinked} not linked to a device (no alerts)` : 'Each linked to a device'} />
                  <Figure label="Stale or failing" value={t.stale + t.failing} tone={t.stale + t.failing ? 'bad' : 'good'} hint={`${t.stale} stale · ${t.failing} failing · ${t.never} with no backup yet`} />
                  <Figure label="Restore verified" value={t.verified} tone={t.verified < t.assets ? 'warn' : 'good'} hint={`${t.neverTested} never tested by a real drill · ${t.drillFailed} last drill failed`} />
                  <Figure label="Over RPO / RTO" value={`${t.rpoExceeded} / ${t.rtoExceeded}`} tone={t.rpoExceeded + t.rtoExceeded ? 'bad' : undefined} hint="Measured against the asset's target, else the customer's" />
                </div>
              )}
              {d.state !== 'requires_setup' && t && t.assets === 0 && (
                <Empty>No protected assets reported{d.state === 'awaiting_data' ? ' yet' : ''}. Assets appear here once the provider reports them; an asset is linked to a device only when the provider names its Rem0te id or a hostname that matches exactly one device in the customer.</Empty>
              )}
              {d.assets.length > 0 && (
                <Section title="Assets" note={t && t.assets > t.shown ? `Showing ${t.shown} of ${t.assets}` : undefined}>
                  <Table
                    head={['Asset', 'Device', 'Backup', 'Last job', 'Integrity', 'Restore of that job', 'Last verified restore', 'RPO', 'RTO']}
                    empty="No assets."
                    rows={d.assets.map((a) => [
                      <span key="n" className="block min-w-[10rem]" data-asset={a.id}><span className="font-medium">{a.name}</span><span className="block text-xs text-muted-foreground">{a.type.replace('_', ' ')} · {a.business.name}</span></span>,
                      <LinkCell key="c" a={a} may={d.may.configure} />,
                      <span key="b" className={BACKUP[a.state.backup].tone} data-backup={a.state.backup}>{BACKUP[a.state.backup].label}{a.state.lastSuccessAt ? <span className="block text-xs text-muted-foreground">success {ago(a.state.lastSuccessAt)}</span> : null}</span>,
                      a.state.lastJob ? <span key="j" className={tone(a.state.lastJob.completion)} data-completion={a.state.lastJob.completion}>{COMPLETION[a.state.lastJob.completion] ?? a.state.lastJob.completion}<span className="block text-xs text-muted-foreground">{ago(a.state.lastJob.finishedAt ?? a.state.lastJob.startedAt)}{a.state.lastJob.errorCode ? ` · ${a.state.lastJob.errorCode}` : ''}</span></span> : '—',
                      a.state.lastJob ? <span key="i" className={tone(a.state.lastJob.integrity)} data-integrity={a.state.lastJob.integrity}>{INTEGRITY[a.state.lastJob.integrity] ?? a.state.lastJob.integrity}</span> : '—',
                      a.state.lastJob ? <span key="r" className={tone(a.state.lastJob.restoreTest)} data-restore={a.state.lastJob.restoreTest}>{RESTORE[a.state.lastJob.restoreTest] ?? a.state.lastJob.restoreTest}</span> : '—',
                      a.state.verified
                        ? <span key="v" data-drill={a.state.drill}><span className={a.state.drill === 'failed' ? 'text-status-warning' : 'text-status-success'}>{a.state.drill === 'failed' ? 'Last drill failed; before that ' : ''}{ago(a.state.verified.at)}</span>
                          <span className="block text-xs text-muted-foreground">point {when(a.state.verified.recoveryPointAt)} · {SCOPE[a.state.verified.scope] ?? a.state.verified.scope} · {a.state.verified.elapsedSeconds === null ? 'time not reported' : duration(a.state.verified.elapsedSeconds / 60)}</span></span>
                        : <span key="v" className={a.state.drill === 'failed' ? 'text-status-critical' : 'text-muted-foreground'} data-drill={a.state.drill}>{DRILL[a.state.drill]}</span>,
                      measure(a.state.rpo),
                      measure(a.state.rto),
                    ])}
                  />
                </Section>
              )}
              {d.assets.some((a) => a.failedDrills.length) && (
                <Section title="Failed restore drills">
                  <Table
                    head={['Asset', 'When', 'Result', 'Scope', 'Target', 'Reason']}
                    empty="None."
                    rows={d.assets.flatMap((a) => a.failedDrills.map((f) => [a.name, when(f.at), f.result, SCOPE[f.scope] ?? f.scope, f.target.replace('_', ' '), f.failureCode ?? '—']))}
                  />
                </Section>
              )}
              {d.businessId && <Objectives d={d} />}
              {isPlatformAdmin && <Connections d={d} biz={biz} />}
              <Section title="Providers and what they can tell us">
                <div className="grid gap-3 md:grid-cols-2" data-testid="backups-providers">
                  {d.providers.map((p) => (
                    <div key={p.kind} className="min-w-0 space-y-2 rounded-md border bg-card p-3 text-sm" data-provider={p.kind}>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium">{p.label}</span>
                        <Badge variant="outline">{p.transport === 'push' ? 'pushes to Rem0te' : 'Rem0te reads it'}</Badge>
                        <Badge variant="secondary">{p.state.replace('_', ' ')}</Badge>
                      </div>
                      <p className="text-xs text-muted-foreground">{p.stateNote}</p>
                      <details><summary className="cursor-pointer text-xs font-medium">What it needs</summary><ul className="mt-1 list-disc space-y-1 pl-5 text-xs">{p.prerequisites.map((x) => <li key={x}>{x}</li>)}</ul></details>
                      <details><summary className="cursor-pointer text-xs font-medium">Limitations</summary><ul className="mt-1 list-disc space-y-1 pl-5 text-xs">{p.limitations.map((x) => <li key={x}>{x}</li>)}</ul></details>
                    </div>
                  ))}
                </div>
              </Section>
            </>
          )}
        </>
      )}
    </div>
  );
}

/** Business RPO/RTO targets: monitoring:configure (they are monitor thresholds). */
function Objectives({ d }: { d: Overview }) {
  const qc = useQueryClient();
  const [rpo, setRpo] = useState(d.objective?.rpoMinutes ? String(d.objective.rpoMinutes) : '');
  const [rto, setRto] = useState(d.objective?.rtoMinutes ? String(d.objective.rtoMinutes) : '');
  const [note, setNote] = useState<{ ok: boolean; text: string } | null>(null);
  const save = useMutation({
    mutationFn: () => backupsApi.setObjective({ businessId: d.businessId!, rpoMinutes: rpo ? Number(rpo) : null, rtoMinutes: rto ? Number(rto) : null }),
    onSuccess: () => { setNote({ ok: true, text: 'Saved.' }); void qc.invalidateQueries({ queryKey: ['backups'] }); },
    onError: (e) => setNote({ ok: false, text: apiError(e).message }),
  });
  return (
    <Section title="Recovery objectives for this customer" note="An asset's own target, where set, comes first">
      <div className="space-y-3 rounded-md border bg-card p-3 text-sm" data-testid="backups-objectives">
        <p className="text-xs text-muted-foreground">RPO is how much data you can afford to lose: measured from the newest recovery point. RTO is how long a restore may take: measured only from a verified restore drill&apos;s elapsed time, never guessed. Both in minutes; leave both empty to clear.</p>
        {d.may.configure ? (
          <div className="flex flex-wrap items-end gap-3">
            <div className="space-y-1"><Label htmlFor="bk-rpo">RPO (minutes)</Label><Input id="bk-rpo" className="w-36" type="number" min={5} max={525600} value={rpo} onChange={(e) => setRpo(e.target.value)} /></div>
            <div className="space-y-1"><Label htmlFor="bk-rto">RTO (minutes)</Label><Input id="bk-rto" className="w-36" type="number" min={5} max={525600} value={rto} onChange={(e) => setRto(e.target.value)} /></div>
            <Button size="sm" disabled={save.isPending} onClick={() => save.mutate()}>Save targets</Button>
          </div>
        ) : (
          <p>{d.objective ? `RPO ${d.objective.rpoMinutes ? duration(d.objective.rpoMinutes) : 'not set'} · RTO ${d.objective.rtoMinutes ? duration(d.objective.rtoMinutes) : 'not set'}` : 'No targets set.'} Setting them needs monitoring:configure for the whole customer.</p>
        )}
        {note && <p className={note.ok ? 'text-status-success' : 'text-destructive'}>{note.text}</p>}
      </div>
    </Section>
  );
}

/**
 * The Computer column (0.82): the linked computer, and — for someone who
 * configures the business (owner, Platform Admin, monitoring:configure) — a
 * small control to link the asset by hand when the provider's name for it
 * matches no computer, to mark it as no computer, or to hand it back to the
 * provider's report. The API scopes it to the asset's own business and a
 * computer the person can see, and audits it (BACKUP_ASSET_LINKED).
 */
function LinkCell({ a, may }: { a: Asset; may: boolean }) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [pick, setPick] = useState('');
  const [err, setErr] = useState<string | null>(null);
  const computers = useQuery({
    queryKey: ['backup-link-computers', a.business.id],
    queryFn: () => endpointsApi.list({ businessId: a.business.id, limit: '200' })
      .then((r) => ((r.data?.data?.endpoints ?? []) as { id: string; name: string; hostname?: string | null; status?: string }[]).filter((c) => c.status !== 'ARCHIVED')),
    enabled: open, retry: false,
  });
  const save = useMutation({
    mutationFn: () => backupsApi.link(a.id, pick === '__none' ? { link: 'none' } : pick === '__auto' ? { link: 'auto' } : { link: 'manual', endpointId: pick }),
    onSuccess: () => { setOpen(false); setErr(null); void qc.invalidateQueries({ queryKey: ['backups'] }); },
    onError: (e) => setErr(apiError(e).message),
  });
  const how = a.linkSource === 'manual' ? 'linked by hand' : a.linkSource === 'none' ? 'marked as no device' : null;
  return (
    <span className="block min-w-[8rem]" data-link-source={a.linkSource}>
      {a.computer ? <Link href={`/endpoints/${a.computer.id}`} className="hover:underline">{a.computer.name}</Link> : <span className="text-muted-foreground">Not linked</span>}
      {how && <span className="block text-xs text-muted-foreground">{how}</span>}
      {may && !open && <button type="button" className="block text-xs underline" onClick={() => { setOpen(true); setPick(a.computer?.id ?? ''); }} data-testid="backups-link-open">{a.computer ? 'Change' : 'Link to device'}</button>}
      {may && open && (
        <span className="mt-1 flex flex-col gap-1" data-testid="backups-link-form">
          <select aria-label={`Device for ${a.name}`} className="h-8 max-w-[14rem] rounded-md border bg-background px-1 text-xs" value={pick} onChange={(e) => setPick(e.target.value)} data-testid="backups-link-select">
            <option value="">Pick a device…</option>
            {(computers.data ?? []).map((c) => <option key={c.id} value={c.id}>{c.name}{c.hostname && c.hostname !== c.name ? ` (${c.hostname})` : ''}</option>)}
            <option value="__none">Not a device (never link)</option>
            <option value="__auto">Automatic (from the provider)</option>
          </select>
          <span className="flex gap-1">
            <Button size="sm" className="h-7 px-2 text-xs" disabled={!pick || save.isPending} onClick={() => save.mutate()} data-testid="backups-link-save">Save</Button>
            <Button size="sm" variant="outline" className="h-7 px-2 text-xs" onClick={() => { setOpen(false); setErr(null); }}>Cancel</Button>
          </span>
          {err && <span className="text-xs text-destructive">{err}</span>}
        </span>
      )}
    </span>
  );
}

/**
 * Platform Admin: the connections' status, and a pointer to Administration → Backup connections
 * (0.82), where St0r is set up and its token tested, rotated or revoked. One
 * place to manage a credential, not two.
 */
function Connections({ d, biz }: { d: Overview; biz: string }) {
  const live = d.connections;
  return (
    <Section title="Provider connections" note="Platform Admin">
      <div className="space-y-3 rounded-md border bg-card p-3 text-sm" data-testid="backups-connections">
        {live.length === 0 && <p className="text-muted-foreground">No provider is connected{biz ? ' for this customer' : ''}.</p>}
        {live.map((c) => (
          <div key={c.id} className="flex flex-wrap items-center gap-2">
            <span className="font-medium">{c.label}</span>
            <span className="text-xs text-muted-foreground">{c.pushTokenLast4 ? `token …${c.pushTokenLast4}` : c.credentialLast4 ? `credential …${c.credentialLast4}` : ''} · last report {c.lastSyncAt ? ago(c.lastSyncAt) : 'never'}{c.lastResult && c.lastResult !== 'OK' ? ` · ${c.lastResult}` : ''}</span>
          </div>
        ))}
        <p className="text-xs text-muted-foreground">
          Connect St0r, see what to give it, test its push, and rotate or revoke its token in{' '}
          <Link href="/settings/backups" className="underline" data-testid="backups-settings-link">Administration → Backup connections</Link>. Comet is planned.
          Neither provider can be told to back up, restore or fail over from here.
        </p>
      </div>
    </Section>
  );
}
