'use client';

import { useMemo, useState, type ReactNode } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { usePermissions } from '@/lib/auth';
import { PageHeader } from '@/components/common/page-header';
import { ErrorState } from '@/components/common/error-state';
import { ScrollRegion } from '@/components/common/scroll-region';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { apiError } from '@/components/security-controls/shared';
import { useConfirm } from '@/components/providers/confirm-provider';
import {
  CONFIDENCE_WORD, CONFLICT_WORD, DECISION_WORD, RUN_WORD, STATE_WORD, connectApi,
  type Decision, type DirectoryPreview, type DirectorySummary, type PlanRow, type RowState,
} from '@/lib/connect';

/**
 * Customers of one connected application (0.273, §276, K3): the
 * customer-directory/1 wizard, its six options. Every fact, row and allowed
 * action is the server's; nothing is preselected (every row starts at Skip),
 * nothing is linked by name, and a preview is only a preview until Commit.
 * Opening this page never contacts the other installation; Preview does.
 */
const STATE_TONE: Record<RowState, Tone> = { new: 'info', unchanged: 'success', rename: 'warning', conflict: 'critical' };
const REASON_WORD: Record<string, string> = {
  not_negotiated: 'The other installation did not offer customer-directory/1 when this connection was paired.',
  import_not_granted: 'The other installation has not granted customers:discover to this server, so its directory cannot be read.',
  export_not_granted: 'customers:discover is not granted to the other installation here, so it cannot read the customers this server offers (Permissions, under Ongoing synchronization).',
};
const when = (v: string | null) => (v ? new Date(v).toLocaleString() : 'never');

export default function CustomersPage() {
  const { id } = useParams<{ id: string }>();
  const { isPlatformAdmin } = usePermissions();
  const q = useQuery({ queryKey: ['connect-dir', id], queryFn: () => connectApi.directory(id).then((r) => r.data.data), enabled: isPlatformAdmin && !!id, retry: false });
  if (!isPlatformAdmin) return <div className="p-6 text-sm text-muted-foreground">Connected applications are set up by a Platform Admin.</div>;
  if (q.isLoading) return <div className="p-6 text-sm text-muted-foreground">Loading…</div>;
  if (q.isError) return <div className="p-6"><ErrorState title="The customer directory could not be loaded." retry={() => void q.refetch()} retrySafe testId="connect-dir-error" /></div>;
  const back = <Link href={`/settings/integrations/connected-applications/${encodeURIComponent(id)}`} className="text-sm underline">Back to the connection</Link>;
  if (!q.data) {
    return (
      <div className="max-w-5xl space-y-4 p-6">
        <PageHeader title="Customers" description="This connection does not exchange customer directories." actions={back} />
      </div>
    );
  }
  return <Wizard id={id} d={q.data} back={back} />;
}

function Wizard({ id, d, back }: { id: string; d: DirectorySummary; back: ReactNode }) {
  const qc = useQueryClient();
  const [preview, setPreview] = useState<DirectoryPreview | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const refresh = () => { void qc.invalidateQueries({ queryKey: ['connect-dir', id] }); void qc.invalidateQueries({ queryKey: ['connect-conn', id] }); };
  const pv = useMutation({
    mutationFn: () => connectApi.preview(id).then((r) => r.data.data),
    onSuccess: (p) => { setError(null); setNote(null); setPreview(p); },
    onError: (e) => { setPreview(null); setError(apiError(e).message); },
  });
  const app = d.remoteApp === 'clientst0r' ? 'ClientSt0r' : (d.remoteApp ?? 'the other application');
  const reasons = d.reasons.filter((r) => REASON_WORD[r]);
  const ctx: Ctx = { id, d, app, preview, setPreview, runPreview: () => pv.mutate(), previewing: pv.isPending, setNote, setError, refresh };
  return (
    <div className="max-w-6xl space-y-6 p-6">
      <PageHeader title="Customers" description={`Customer directory with ${app}: import its customers, offer this server's customers, and keep the two in step. Nothing is linked or merged by name.`} actions={back} />
      {reasons.length > 0 && (
        <ul className="space-y-1 rounded-md border border-status-info-base bg-status-info-soft p-3 text-sm" data-testid="connect-dir-reasons">
          {reasons.map((r) => <li key={r}>{REASON_WORD[r]}</li>)}
        </ul>
      )}
      {note && <p className="text-sm" role="status" data-testid="connect-dir-note">{note}</p>}
      {error && <p className="text-sm text-status-critical" role="alert" data-testid="connect-dir-error-msg">{error}</p>}
      <Tabs defaultValue="import" className="space-y-4">
        <TabsList aria-label="Customer directory options">
          <TabsTrigger value="import" data-testid="connect-dir-tab-import">1. Import from {app}</TabsTrigger>
          <TabsTrigger value="populate" data-testid="connect-dir-tab-populate">2. Populate {app}</TabsTrigger>
          <TabsTrigger value="link" data-testid="connect-dir-tab-link">3. Link existing</TabsTrigger>
          <TabsTrigger value="unmapped" data-testid="connect-dir-tab-unmapped">4. Unmapped</TabsTrigger>
          <TabsTrigger value="conflicts" data-testid="connect-dir-tab-conflicts">5. Conflicts</TabsTrigger>
          <TabsTrigger value="ongoing" data-testid="connect-dir-tab-ongoing">6. Ongoing synchronization</TabsTrigger>
        </TabsList>
        <TabsContent value="import"><ImportStep c={ctx} only={null} /></TabsContent>
        <TabsContent value="populate"><Populate c={ctx} /></TabsContent>
        <TabsContent value="link"><ImportStep c={ctx} only="new" /></TabsContent>
        <TabsContent value="unmapped"><Unmapped c={ctx} /></TabsContent>
        <TabsContent value="conflicts"><Conflicts c={ctx} /></TabsContent>
        <TabsContent value="ongoing"><Ongoing c={ctx} /></TabsContent>
      </Tabs>
    </div>
  );
}

interface Ctx {
  id: string; d: DirectorySummary; app: string; preview: DirectoryPreview | null; setPreview: (p: DirectoryPreview | null) => void;
  runPreview: () => void; previewing: boolean; setNote: (s: string | null) => void; setError: (s: string | null) => void; refresh: () => void;
}

function PreviewButton({ c }: { c: Ctx }) {
  if (!c.d.allowedActions.includes('preview')) return <p className="text-sm text-muted-foreground">Reading {c.app}&apos;s directory is not possible on this connection now.</p>;
  return (
    <div className="flex flex-wrap items-center gap-3">
      <Button onClick={c.runPreview} disabled={c.previewing} data-testid="connect-dir-preview">{c.preview ? 'Preview again' : `Preview ${c.app}'s customers`}</Button>
      {c.preview && <span className="text-sm text-muted-foreground">{c.preview.counts.total} offered: {c.preview.counts.new} not linked, {c.preview.counts.rename} renamed, {c.preview.counts.conflict} in conflict, {c.preview.counts.unchanged} unchanged; {c.preview.counts.missing} linked here and no longer offered (nothing is deleted).</span>}
    </div>
  );
}

type Choice = { action: Decision; localId?: string };

/** Options 1 and 3: the reviewed batch. `only="new"` shows the rows that can be linked to an existing business. */
function ImportStep({ c, only }: { c: Ctx; only: RowState | null }) {
  const ask = useConfirm();
  const [choices, setChoices] = useState<Record<string, Choice>>({});
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [showUnchanged, setShowUnchanged] = useState(false);
  const [reviewing, setReviewing] = useState(false);
  const rows = useMemo(() => (c.preview?.rows ?? []).filter((r) => (only ? r.state === only : showUnchanged || r.state !== 'unchanged')), [c.preview, only, showUnchanged]);
  const unlinked = c.d.businesses.filter((b) => !b.linkedRemoteId);
  const choice = (r: PlanRow): Choice => choices[r.remoteId] ?? { action: 'skip' };
  const set = (r: PlanRow, ch: Choice) => setChoices((m) => ({ ...m, [r.remoteId]: ch }));
  // Bulk approval only for reviewed rows with no conflict code; the rest need a decision of their own.
  const bulk = (action: Decision) => setChoices((m) => {
    const n = { ...m };
    for (const r of rows) if (selected.has(r.remoteId) && r.conflicts.length === 0 && r.allowed.includes(action) && action !== 'link') n[r.remoteId] = { action };
    return n;
  });
  const decisions = rows.map((r) => ({ r, ch: choice(r) })).filter((x) => x.ch.action !== 'skip');
  const incomplete = decisions.some((x) => x.ch.action === 'link' && !x.ch.localId);
  const tally = (a: Decision) => decisions.filter((x) => x.ch.action === a).length;
  const commit = useMutation({
    mutationFn: () => connectApi.apply(c.id, { previewId: c.preview!.previewId, decisions: decisions.map((x) => ({ remoteId: x.r.remoteId, review: x.r.review, action: x.ch.action, ...(x.ch.action === 'link' ? { localId: x.ch.localId } : {}) })) }).then((r) => r.data.data),
    onSuccess: (res) => {
      c.setError(null);
      c.setNote(`Applied: ${res.created} created, ${res.linked} linked, ${res.renamed} renamed${res.offersWithdrawn ? `, ${res.offersWithdrawn} offer${res.offersWithdrawn === 1 ? '' : 's'} withdrawn (now named by ${c.app})` : ''}.`);
      setChoices({}); setSelected(new Set()); setReviewing(false); c.setPreview(null); c.refresh();
    },
    onError: (e) => { c.setNote(null); c.setError(apiError(e).message); setReviewing(false); c.setPreview(null); c.refresh(); },
  });
  const doCommit = async () => {
    if (!(await ask({ title: 'Commit these changes?', description: `${tally('create')} new customers, ${tally('link')} links and ${tally('rename')} renames are written together, or nothing is if anything changed since the preview. No operational access is granted by an import.`, confirmLabel: 'Commit' }))) return;
    commit.mutate();
  };
  return (
    <Card data-testid={only ? 'connect-dir-link' : 'connect-dir-import'}>
      <CardHeader><CardTitle className="text-sm">{only ? 'Link existing customers' : `Import from ${c.app}`}</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">
          {only ? `Choose the customer here that IS the one ${c.app} offers. A customer here with the same name is only a suggestion.` : `Rows start at Skip. Create a customer, link one you already have, or approve a rename, then preview the changes and commit them in one step (at most ${c.d.maxBatch}).`}
        </p>
        <PreviewButton c={c} />
        {c.preview && !only && (
          <label className="flex items-center gap-2"><input type="checkbox" checked={showUnchanged} onChange={(e) => setShowUnchanged(e.target.checked)} /> Show unchanged rows</label>
        )}
        {c.preview && rows.length === 0 && <p className="text-muted-foreground" data-testid="connect-dir-empty">Nothing to decide here.</p>}
        {c.preview && rows.length > 0 && (
          <>
            {!only && (
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-muted-foreground">{selected.size} selected:</span>
                <Button size="sm" variant="outline" onClick={() => bulk('create')} disabled={!selected.size} data-testid="connect-dir-bulk-create">Create the selected (no conflicts only)</Button>
                <Button size="sm" variant="outline" onClick={() => bulk('skip')} disabled={!selected.size}>Skip the selected</Button>
              </div>
            )}
            <ScrollRegion label="Customers offered" className="max-h-[32rem] overflow-auto rounded-md border">
              <table className="w-full text-left text-sm" data-testid="connect-dir-table">
                <thead className="sticky top-0 bg-muted">
                  <tr>
                    <th className="p-2"><input type="checkbox" aria-label="Select all rows" checked={rows.length > 0 && rows.every((r) => selected.has(r.remoteId))} onChange={(e) => setSelected(e.target.checked ? new Set(rows.map((r) => r.remoteId)) : new Set())} /></th>
                    <th className="p-2">Source</th><th className="p-2">Source customer id</th><th className="p-2">Company name</th><th className="p-2">Local match</th>
                    <th className="p-2">Match confidence</th><th className="p-2">Action</th><th className="p-2">Conflicts</th><th className="p-2">Last synchronized</th>
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {rows.map((r) => {
                    const ch = choice(r);
                    const options = only ? (['skip', 'link'] as Decision[]).filter((a) => r.allowed.includes(a)) : r.allowed;
                    const targets = [...r.candidates.filter((x) => unlinked.some((b) => b.id === x.id)), ...unlinked.filter((b) => !r.candidates.some((x) => x.id === b.id))];
                    return (
                      <tr key={r.remoteId} data-testid="connect-dir-row">
                        <td className="p-2"><input type="checkbox" aria-label={`Select ${r.label}`} checked={selected.has(r.remoteId)} onChange={(e) => setSelected((s) => { const n = new Set(s); if (e.target.checked) n.add(r.remoteId); else n.delete(r.remoteId); return n; })} /></td>
                        <td className="p-2">{c.app}</td>
                        <td className="p-2 font-mono text-xs">{r.remoteId}</td>
                        <td className="p-2">{r.label}<div><StatusBadge tone={STATE_TONE[r.state]} label={STATE_WORD[r.state]} /></div></td>
                        <td className="p-2">{r.localName ?? (r.candidates.length ? r.candidates.map((x) => x.name).join(', ') : '—')}</td>
                        <td className="p-2">{CONFIDENCE_WORD[r.confidence]}</td>
                        <td className="p-2 space-y-1">
                          <select aria-label={`Action for ${r.label}`} className="rounded-md border bg-background p-1" value={ch.action} onChange={(e) => set(r, { action: e.target.value as Decision })} data-testid="connect-dir-action">
                            {options.map((a) => <option key={a} value={a}>{DECISION_WORD[a]}</option>)}
                          </select>
                          {ch.action === 'link' && (
                            <select aria-label={`Customer here to link to ${r.label}`} className="block max-w-[16rem] rounded-md border bg-background p-1" value={ch.localId ?? ''} onChange={(e) => set(r, { action: 'link', localId: e.target.value || undefined })} data-testid="connect-dir-target">
                              <option value="">Choose a customer…</option>
                              {targets.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
                            </select>
                          )}
                        </td>
                        <td className="p-2">{r.conflicts.length ? <ul className="space-y-1">{r.conflicts.map((k) => <li key={k}>{CONFLICT_WORD[k] ?? k}</li>)}</ul> : '—'}</td>
                        <td className="p-2">{when(r.lastSyncedAt)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </ScrollRegion>
            {!reviewing ? (
              <Button onClick={() => setReviewing(true)} disabled={!decisions.length || incomplete} data-testid="connect-dir-review">Preview changes</Button>
            ) : (
              <div className="space-y-2 rounded-md border p-3" data-testid="connect-dir-changes">
                <p className="font-medium">Changes to commit</p>
                <ul className="list-inside list-disc">
                  <li>{tally('create')} new {tally('create') === 1 ? 'customer' : 'customers'}</li>
                  <li>{tally('link')} {tally('link') === 1 ? 'link' : 'links'} to existing customers</li>
                  <li>{tally('rename')} {tally('rename') === 1 ? 'rename' : 'renames'}</li>
                  <li>{rows.length - decisions.length} skipped</li>
                </ul>
                <p className="text-muted-foreground">Operational access (events, tickets, devices) is a separate approval and is not granted here.</p>
                <div className="flex gap-2">
                  <Button onClick={() => void doCommit()} disabled={commit.isPending} data-testid="connect-dir-commit">Commit</Button>
                  <Button variant="outline" onClick={() => setReviewing(false)}>Back</Button>
                </div>
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}

/** Option 2: the explicit export selection (empty by default). */
function Populate({ c }: { c: Ctx }) {
  const [sel, setSel] = useState<Set<string>>(() => new Set(c.d.businesses.filter((b) => b.offered).map((b) => b.id)));
  const namedByPeer = new Set(c.d.links.filter((l) => l.authority === 'peer').map((l) => l.customerId));
  const m = useMutation({
    mutationFn: () => connectApi.offers(c.id, [...sel]).then((r) => r.data.data),
    onSuccess: (r) => { c.setError(null); c.setNote(`${r.offered} ${r.offered === 1 ? 'customer is' : 'customers are'} offered to ${c.app} (${r.added} added, ${r.removed} withdrawn).`); c.refresh(); },
    onError: (e) => { c.setNote(null); c.setError(apiError(e).message); },
  });
  if (!c.d.allowedActions.includes('offer')) return <Card><CardContent className="p-4 text-sm text-muted-foreground">Offering customers is not possible on this connection now.</CardContent></Card>;
  return (
    <Card data-testid="connect-dir-populate">
      <CardHeader><CardTitle className="text-sm">Populate {c.app}</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">{c.app} can read only the customers selected here: their id and name, nothing else. Nothing is offered by default; at most {c.d.maxBatch}. A customer {c.app} already names on this connection is not offered back.</p>
        {!c.d.canExport && <p className="text-muted-foreground">{c.app} cannot read the selection until customers:discover is granted to it (Permissions, under Ongoing synchronization).</p>}
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" onClick={() => setSel(new Set(c.d.businesses.filter((b) => b.labelOk && !namedByPeer.has(b.id)).slice(0, c.d.maxBatch).map((b) => b.id)))}>Select all that can be offered</Button>
          <Button size="sm" variant="outline" onClick={() => setSel(new Set())}>Clear</Button>
          <span className="self-center text-muted-foreground">{sel.size} selected</span>
        </div>
        <ScrollRegion label="Customers to offer" className="max-h-96 overflow-y-auto rounded-md border p-2">
          <ul className="space-y-1">
            {c.d.businesses.map((b) => {
              const why = !b.labelOk ? 'name cannot be carried' : namedByPeer.has(b.id) ? `named by ${c.app}` : null;
              return (
                <li key={b.id}>
                  <label className="flex items-center gap-2">
                    <input type="checkbox" disabled={!!why} checked={sel.has(b.id)} onChange={(e) => setSel((s) => { const n = new Set(s); if (e.target.checked) n.add(b.id); else n.delete(b.id); return n; })} data-testid="connect-dir-offer" />
                    <span>{b.name}</span>{why && <span className="text-muted-foreground">({why})</span>}
                  </label>
                </li>
              );
            })}
          </ul>
        </ScrollRegion>
        <Button onClick={() => m.mutate()} disabled={m.isPending || sel.size > c.d.maxBatch} data-testid="connect-dir-offer-save">Save the selection</Button>
      </CardContent>
    </Card>
  );
}

/** Option 4: what is not linked, on either side. */
function Unmapped({ c }: { c: Ctx }) {
  const here = c.d.businesses.filter((b) => !b.linkedRemoteId);
  const there = (c.preview?.rows ?? []).filter((r) => r.state === 'new');
  return (
    <Card data-testid="connect-dir-unmapped">
      <CardHeader><CardTitle className="text-sm">Unmapped customers</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <section className="space-y-1">
          <h3 className="font-medium">Here, not linked on this connection ({here.length})</h3>
          {here.length === 0 ? <p className="text-muted-foreground">Every customer here is linked.</p> : (
            <ScrollRegion label="Customers not linked" className="max-h-60 overflow-y-auto"><ul className="divide-y">{here.map((b) => <li key={b.id} className="py-1">{b.name}{b.offered ? ` (offered to ${c.app})` : ''}</li>)}</ul></ScrollRegion>
          )}
        </section>
        <section className="space-y-1">
          <h3 className="font-medium">At {c.app}, not linked here</h3>
          {!c.preview ? <PreviewButton c={c} /> : there.length === 0 ? <p className="text-muted-foreground">Every customer {c.app} offers is linked.</p> : (
            <ScrollRegion label={`Customers at ${c.app} not linked`} className="max-h-60 overflow-y-auto"><ul className="divide-y">{there.map((r) => <li key={r.remoteId} className="py-1">{r.label} <span className="font-mono text-xs text-muted-foreground">{r.remoteId}</span></li>)}</ul></ScrollRegion>
          )}
          {c.preview && c.preview.missing.length > 0 && (
            <p className="text-muted-foreground">{c.preview.missing.length} linked {c.preview.missing.length === 1 ? 'customer is' : 'customers are'} no longer offered by {c.app}. Nothing is deleted or unlinked because of it.</p>
          )}
        </section>
      </CardContent>
    </Card>
  );
}

/**
 * Option 5: conflicts (both names changed) and rows that need a decision of their own.
 * 0.287 (§294): conflicts are recorded by every preview (yours or a scheduled one) and listed
 * here until a person chooses, per field, to keep this side's value or take the other side's.
 * Nothing chooses for you: the default is never to overwrite.
 */
function Conflicts({ c }: { c: Ctx }) {
  const recorded = c.d.conflicts ?? [];
  const seen = new Set(recorded.map((r) => r.remoteId));
  const rows = (c.preview?.rows ?? []).filter((r) => (r.state === 'conflict' && !seen.has(r.remoteId)) || (r.state !== 'conflict' && r.conflicts.length > 0));
  const canResolve = c.d.allowedActions.includes('resolve');
  const m = useMutation({
    mutationFn: (x: { remoteId: string; review: string; resolution: 'take_remote' | 'keep_local' }) => connectApi.resolve(c.id, { remoteId: x.remoteId, review: x.review, resolution: x.resolution, field: 'name' }),
    onSuccess: () => { c.setError(null); c.setNote('Resolved and recorded. Preview again to see the result.'); c.setPreview(null); c.refresh(); },
    onError: (e) => { c.setNote(null); c.setError(apiError(e).message); c.setPreview(null); c.refresh(); },
  });
  const buttons = (remoteId: string, review: string, label: string) => canResolve && (
    <div className="flex flex-wrap gap-2">
      <Button size="sm" variant="outline" disabled={m.isPending} onClick={() => m.mutate({ remoteId, review, resolution: 'take_remote' })} aria-label={`Take ${c.app}'s name: ${label}`} data-testid="connect-dir-resolve-source">Take {c.app}&apos;s name</Button>
      <Button size="sm" variant="outline" disabled={m.isPending} onClick={() => m.mutate({ remoteId, review, resolution: 'keep_local' })} aria-label={`Keep this name: ${label}`} data-testid="connect-dir-resolve-local">Keep this name</Button>
    </div>
  );
  return (
    <Card data-testid="connect-dir-conflicts">
      <CardHeader><CardTitle className="text-sm">Synchronization conflicts</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <PreviewButton c={c} />
        {recorded.length > 0 && (
          <ul className="divide-y" data-testid="connect-dir-recorded-conflicts">
            {recorded.map((r) => (
              <li key={r.id} className="space-y-1 py-2">
                <p><span className="font-medium">Name</span> <span className="font-mono text-xs text-muted-foreground">{r.remoteId}</span> — recorded {new Date(r.detectedAt).toLocaleString()}</p>
                <dl className="grid grid-cols-1 gap-x-4 sm:grid-cols-[12rem_1fr]">
                  <dt className="text-muted-foreground">Here</dt><dd>{r.localValue ?? '—'}</dd>
                  <dt className="text-muted-foreground">{c.app}</dt><dd>{r.remoteValue ?? '—'}</dd>
                  <dt className="text-muted-foreground">Last synchronized</dt><dd>{r.baseValue ?? '—'}</dd>
                </dl>
                {buttons(r.remoteId, r.review, r.localValue ?? r.remoteId)}
              </li>
            ))}
          </ul>
        )}
        {c.preview && rows.length === 0 && recorded.length === 0 && <p className="text-muted-foreground">No conflicts.</p>}
        {!c.preview && recorded.length === 0 && <p className="text-muted-foreground">No conflict is recorded. A preview records any it finds.</p>}
        {rows.length > 0 && (
          <ul className="divide-y">
            {rows.map((r) => (
              <li key={r.remoteId} className="space-y-1 py-2">
                <p><span className="font-medium">{r.label}</span> <span className="font-mono text-xs text-muted-foreground">{r.remoteId}</span>{r.localName && <> — here: {r.localName}{r.lastLabel ? `, last synchronized as ${r.lastLabel}` : ''}</>}</p>
                <ul className="list-inside list-disc text-muted-foreground">{r.conflicts.map((k) => <li key={k}>{CONFLICT_WORD[k] ?? k}</li>)}</ul>
                {r.state === 'conflict' && !r.conflicts.includes('local_authority') && buttons(r.remoteId, r.review, r.localName ?? r.label)}
                {r.state === 'new' && <p className="text-muted-foreground">Decide under Import or Link existing.</p>}
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}

/** Option 6: scheduled previews, name authority per link, operational access, permissions, unlink, history. */
function Ongoing({ c }: { c: Ctx }) {
  const ask = useConfirm();
  const [perm, setPerm] = useState<string[]>(c.d.inboundScopes);
  const done = (msg: string) => () => { c.setError(null); c.setNote(msg); c.refresh(); };
  const fail = (e: unknown) => { c.setNote(null); c.setError(apiError(e).message); };
  const settings = useMutation({ mutationFn: (h: number) => connectApi.settings(c.id, h), onSuccess: done('The preview schedule was saved.'), onError: fail });
  const authority = useMutation({ mutationFn: (x: { linkId: string; authority: 'peer' | 'local' }) => connectApi.authority(c.id, x.linkId, x.authority), onSuccess: done('The name authority was changed.'), onError: fail });
  const unlink = useMutation({ mutationFn: (linkId: string) => connectApi.unlink(c.id, linkId), onSuccess: done('Unlinked. The customer and its history stay.'), onError: fail });
  const grant = useMutation({ mutationFn: (x: { linkId: string; inboundEvents: string[]; outboundEvents: string[] }) => connectApi.grant(c.id, x), onSuccess: done('Operational access was approved.'), onError: fail });
  const revoke = useMutation({ mutationFn: (linkId: string) => connectApi.revokeGrant(c.id, linkId), onSuccess: done('Operational access was revoked.'), onError: fail });
  const permissions = useMutation({ mutationFn: () => connectApi.permissions(c.id, perm), onSuccess: done('Permissions were changed.'), onError: fail });
  const a = c.d.allowedActions;
  const ins = c.d.routes.filter((r) => r.direction === 'in').map((r) => r.type);
  const outs = c.d.routes.filter((r) => r.direction === 'out').map((r) => r.type);
  return (
    <div className="space-y-4">
      {a.includes('settings') && (
        <Card data-testid="connect-dir-settings">
          <CardHeader><CardTitle className="text-sm">Scheduled previews</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-sm">
            <p className="text-muted-foreground">A scheduled preview reads {c.app}&apos;s directory and counts what changed. It never applies anything: renames and new customers wait for you here. {c.app} names linked customers unless you make this server the authority for one.</p>
            <label className="flex items-center gap-2">Preview
              <select aria-label="Scheduled preview interval" className="rounded-md border bg-background p-1" value={c.d.settings.previewEveryHours} onChange={(e) => settings.mutate(Number(e.target.value))} disabled={settings.isPending} data-testid="connect-dir-every">
                {c.d.settings.choices.map((h) => <option key={h} value={h}>{h === 0 ? 'never (manual only)' : h === 168 ? 'weekly' : `every ${h} hours`}</option>)}
              </select>
            </label>
            <p className="text-muted-foreground">Last scheduled preview: {when(c.d.settings.lastPreviewAt)}{c.d.settings.lastPreview ? `: ${c.d.settings.lastPreview.new} not linked, ${c.d.settings.lastPreview.rename} renamed, ${c.d.settings.lastPreview.conflict} in conflict, ${c.d.settings.lastPreview.missing} no longer offered` : ''}{c.d.settings.lastErrorCode ? ` (failed: ${c.d.settings.lastErrorCode})` : ''}. Next: {when(c.d.settings.nextPreviewAt)}.</p>
          </CardContent>
        </Card>
      )}
      <Card data-testid="connect-dir-links">
        <CardHeader><CardTitle className="text-sm">Linked customers ({c.d.links.length})</CardTitle></CardHeader>
        <CardContent className="space-y-2 text-sm">
          {c.d.links.length === 0 ? <p className="text-muted-foreground">Nothing is linked yet.</p> : (
            <ScrollRegion label="Linked customers" className="max-h-[28rem] overflow-y-auto">
              <ul className="divide-y">
                {c.d.links.map((l) => (
                  <li key={l.id} className="space-y-1 py-2" data-testid="connect-dir-link-row">
                    <p><span className="font-medium">{l.localName}</span> ↔ <span className="font-mono text-xs">{l.remoteId}</span>{l.archived ? ' (archived here)' : ''}</p>
                    <p className="text-muted-foreground">Named by {l.authority === 'peer' ? c.app : 'this server (offered to it)'}; last synchronized {when(l.lastSyncedAt)}. Operational access: {l.grant?.status === 'active' ? [...l.grant.inboundEvents.map((t) => `receives ${t}`), ...l.grant.outboundEvents.map((t) => `sends ${t}`)].join(', ') : 'none'}.</p>
                    <div className="flex flex-wrap gap-2">
                      {a.includes('authority') && (
                        <Button size="sm" variant="outline" disabled={authority.isPending} onClick={async () => {
                          const to = l.authority === 'peer' ? 'local' : 'peer';
                          if (!(await ask({ title: to === 'local' ? `Name “${l.localName}” here?` : `Let ${c.app} name “${l.localName}”?`, description: to === 'local' ? `This server becomes the authority for this name: ${c.app}'s renames are no longer offered, and this customer is offered to ${c.app} so it can read the name.` : `${c.app} becomes the authority for this name again and the offer is withdrawn.`, confirmLabel: 'Change' }))) return;
                          authority.mutate({ linkId: l.id, authority: to });
                        }} aria-label={`${l.authority === 'peer' ? 'Name it here instead' : `Let ${c.app} name it`}: ${l.localName}`} data-testid="connect-dir-authority">{l.authority === 'peer' ? 'Name it here instead' : `Let ${c.app} name it`}</Button>
                      )}
                      {a.includes('grant') && l.grant?.status !== 'active' && (
                        <Button size="sm" variant="outline" disabled={grant.isPending} onClick={async () => {
                          if (!(await ask({ title: `Approve operational access for “${l.localName}”?`, description: `Events for this customer may then flow on this connection: ${[...ins.map((t) => `receive ${t}`), ...outs.map((t) => `send ${t}`)].join(', ')}. No received event ever starts anything on a device here.`, confirmLabel: 'Approve' }))) return;
                          grant.mutate({ linkId: l.id, inboundEvents: c.d.inboundScopes.includes('events:publish') ? ins : [], outboundEvents: c.d.outboundScopes.includes('events:publish') ? outs : [] });
                        }} aria-label={`Approve operational access: ${l.localName}`} data-testid="connect-dir-grant">Approve operational access</Button>
                      )}
                      {l.grant?.status === 'active' && <Button size="sm" variant="outline" disabled={revoke.isPending} onClick={() => revoke.mutate(l.id)} aria-label={`Revoke operational access: ${l.localName}`} data-testid="connect-dir-revoke">Revoke operational access</Button>}
                      {a.includes('unlink') && (
                        <Button size="sm" variant="destructive" disabled={unlink.isPending} onClick={async () => {
                          if (!(await ask({ title: `Unlink “${l.localName}”?`, description: 'The link goes; the customer, its devices and its history stay. Its operational access on this connection is revoked.', confirmLabel: 'Unlink', destructive: true }))) return;
                          unlink.mutate(l.id);
                        }} aria-label={`Unlink: ${l.localName}`} data-testid="connect-dir-unlink">Unlink</Button>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            </ScrollRegion>
          )}
        </CardContent>
      </Card>
      {a.includes('permissions') && (
        <Card data-testid="connect-dir-permissions">
          <CardHeader><CardTitle className="text-sm">Permissions: what {c.app} may do here</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-sm">
            <fieldset className="space-y-1">
              <legend className="sr-only">Granted to {c.app}</legend>
              {c.d.grantableInbound.map((g) => (
                <label key={g.scope} className="flex items-center gap-2">
                  <input type="checkbox" checked={perm.includes(g.scope)} onChange={(e) => setPerm((p) => (e.target.checked ? [...p, g.scope] : p.filter((x) => x !== g.scope)))} data-testid={`connect-dir-perm-${g.scope}`} />
                  <span className="font-mono text-xs">{g.scope}</span><span className="text-muted-foreground">({g.risk === 'read' ? 'read only' : 'can change data'})</span>
                </label>
              ))}
            </fieldset>
            <p className="text-muted-foreground">Only what {c.app} asked for at pairing can be granted. Withdrawing takes effect on its next call.</p>
            <Button size="sm" onClick={() => permissions.mutate()} disabled={permissions.isPending} data-testid="connect-dir-perm-save">Save permissions</Button>
          </CardContent>
        </Card>
      )}
      <Card data-testid="connect-dir-history">
        <CardHeader><CardTitle className="text-sm">Mapping history</CardTitle></CardHeader>
        <CardContent className="text-sm">
          {c.d.history.length === 0 ? <p className="text-muted-foreground">Nothing recorded yet.</p> : (
            <ScrollRegion label="Mapping history" className="max-h-60 overflow-y-auto">
              <ul className="divide-y">
                {c.d.history.map((h) => (
                  <li key={h.id} className="flex flex-wrap gap-3 py-1.5">
                    <span className="text-muted-foreground">{new Date(h.createdAt).toLocaleString()}</span>
                    <span>{RUN_WORD[h.kind] ?? h.kind}{h.status === 'failed' ? ' (failed)' : ''}</span>
                    <span className="text-muted-foreground">{Object.entries(h.counts).filter(([, v]) => typeof v === 'number' || typeof v === 'string').map(([k, v]) => `${k} ${v}`).join(', ')}</span>
                  </li>
                ))}
              </ul>
            </ScrollRegion>
          )}
          <p className="mt-2 text-muted-foreground">Every link, unlink and approval is also in the tamper-evident audit log, without company names.</p>
        </CardContent>
      </Card>
    </div>
  );
}
