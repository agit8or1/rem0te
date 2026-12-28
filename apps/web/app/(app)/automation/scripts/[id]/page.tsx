'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useParams, useRouter } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, ArrowLeft, Check, Flag, GitCompare, KeyRound, Pencil, Send, Trash2, Undo2, X } from 'lucide-react';
import { scriptRunsApi, scriptsApi, type ScriptParameter, type ScriptRisk } from '@/lib/api-client';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { useAsks } from '@/lib/confirm-policy';
import { PageHeader } from '@/components/common/page-header';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { FactList, ScriptSteps } from '@/components/automation/guide';
import { scriptRunFacts } from '@/lib/automation-guide';
import { ScriptRunPanel } from '@/components/scripts/script-run-panel';
import { ReviewBadge, ScriptRunNotice, RiskBadge, StatusBadge, VersionEditor, apiMessage, selectClass, shortHash } from '@/components/scripts/script-ui';
import { ScrollRegion } from '@/components/common/scroll-region';

/**
 * One script: its versions, the selected version's content, parameters and
 * static-check warnings, a diff between any two versions, and the review
 * controls the API says this person may use. An approved version has a Run
 * panel (0.34) that proposes it to the approval signer and requests runs;
 * nothing on this page approves or runs anything.
 */

type Person = { id: string; name: string } | null;
interface ScriptData {
  id: string; name: string; scope: 'global' | 'business'; businessName: string | null; createdAt: string; createdBy: Person; view: 'full' | 'approved_only';
  versions: { version: number; basedOn: number | null; status: string; risk: string; description: string; contentSha256: string; author: Person; createdAt: string; decidedBy: Person; decidedAt: string | null; reviewRequired?: boolean; independentlyReviewed?: boolean }[];
  you: { canAuthor: boolean; canReview: boolean; canEdit?: boolean; canDelete?: boolean; canFlag?: boolean; canResolveFlags?: boolean };
  /** 0.197: open flags. A Platform Admin reads every one; anyone else, how many and their own. */
  flags?: { open: number; items: { id: string; version: number | null; reason: string; by: Person; mine: boolean; createdAt: string }[] };
}
interface Finding { rule: string; severity: 'caution' | 'danger'; title: string; why: string; line: number; excerpt: string }
interface VersionData {
  id: string; version: number; status: string; basedOn: number | null; description: string; language: string; targetOs: string; risk: ScriptRisk; parameters: ScriptParameter[];
  content: string; contentBytes: number; contentSha256: string; definitionSha256: string; author: Person; createdAt: string; submittedAt: string | null;
  contributors?: Person[];
  decision: { by: Person; at: string; note: string; approvedSha256: string | null; selfReviewed?: boolean; autoApproved?: boolean } | null;
  /** 0.206 (§200): the independent-review rule as it applies to this version. */
  review?: {
    required: boolean; reason: string | null; independent: boolean; waitingForSecondPerson: boolean; notIndependentlyReviewed: boolean;
    countersign: { by: Person; at: string; note: string; reviewedSha256: string } | null;
    /** 0.213 (§208): the independent review signed with the reviewer's passkey on the approval signer. */
    attestation?: {
      reviewer: { attested: boolean; fingerprint: string | null; at: string | null } | null;
      mine: { status: 'PENDING' | 'ATTESTED'; attestUrl: string; fingerprint: string | null; at: string | null } | null;
    } | null;
  };
  staticChecks: { checkerVersion: number; findings: Finding[]; truncated: boolean; disclaimer: string };
  you: { canSubmit: boolean; canWithdraw: boolean; canReview: boolean; cannotReviewBecause: string | null; canEdit: boolean; selfReview?: boolean; canSignReview?: boolean; needsPasskey?: boolean };
}
interface DiffData { changed: string[]; added: number; removed: number; tooLarge: boolean; lines: { op: ' ' | '+' | '-'; text: string; a?: number; b?: number }[] }

export default function ScriptPage() {
  const { id } = useParams<{ id: string }>();
  const qc = useQueryClient();
  const { toast } = useToast();
  const { data: s, isLoading, error } = useQuery({ queryKey: ['script', id], queryFn: () => scriptsApi.get(id).then((r) => r.data.data as ScriptData), retry: false });
  const [selected, setSelected] = useState<number | null>(null);
  const [editing, setEditing] = useState(false);
  const [diff, setDiff] = useState<{ from: number; to: number } | null>(null);
  const [panel, setPanel] = useState<'flag' | 'delete' | null>(null);
  // The newest version when none is chosen or the chosen one is gone, set during render, not in an effect (0.198.2).
  if (s && (selected === null || !s.versions.some((v) => v.version === selected))) {
    const newest = s.versions[0]?.version ?? null;
    if (newest !== selected) setSelected(newest);
  }
  const n = selected;
  const { data: v } = useQuery({ queryKey: ['script', id, 'v', n], enabled: !!n, queryFn: () => scriptsApi.version(id, n!).then((r) => r.data.data as VersionData) });
  const refresh = () => qc.invalidateQueries({ queryKey: ['script', id] });

  const edit = useMutation({
    mutationFn: (body: Parameters<typeof scriptsApi.newVersion>[1]) => scriptsApi.newVersion(id, body),
    onSuccess: (r) => {
      const d = r.data.data as { version: number; status: string; reason?: string };
      // 0.206: a high-risk version (or one lowering the risk from high) waits for a second person.
      toast(d.status === 'IN_REVIEW'
        ? { title: `Version ${d.version} saved: waiting for a second person`, description: `${d.reason ?? 'It needs an independent review.'} Someone who did not write or edit it must approve it before it can be proposed to the approval signer.` }
        : { title: `Version ${d.version} saved and approved`, description: 'Approved automatically. It goes to the approval signer within a minute.' });
      setEditing(false); setSelected(d.version); refresh();
    },
    onError: (e) => toast({ title: 'Not saved', description: apiMessage(e, 'The new version was refused.'), variant: 'destructive' }),
  });

  if (isLoading) return <p className="p-4 md:p-6 text-sm text-muted-foreground">Loading…</p>;
  if (error || !s) return <div className="p-4 md:p-6"><BackLink /><p className="text-sm text-muted-foreground">{apiMessage(error, 'Script not found.')}</p></div>;

  return (
    <div className="p-4 md:p-6">
      <BackLink />
      <PageHeader title={s.name} description={`${s.scope === 'global' ? 'Global script' : `Script for ${s.businessName ?? 'this customer'}`} · added ${formatDate(s.createdAt)}${s.createdBy ? ` by ${s.createdBy.name}` : ''}`}>
        {v?.you.canEdit && !editing && <Button size="sm" variant="outline" onClick={() => setEditing(true)}><Pencil className="h-4 w-4 mr-1" />Edit</Button>}
        {s.you.canFlag && <Button size="sm" variant="outline" onClick={() => setPanel(panel === 'flag' ? null : 'flag')} aria-expanded={panel === 'flag'}><Flag className="h-4 w-4 mr-1" />Flag</Button>}
        {s.you.canDelete && <Button size="sm" variant="outline" onClick={() => setPanel(panel === 'delete' ? null : 'delete')} aria-expanded={panel === 'delete'}><Trash2 className="h-4 w-4 mr-1" />Delete</Button>}
      </PageHeader>
      {panel === 'flag' && <FlagForm id={id} version={n} onDone={() => { setPanel(null); refresh(); }} onCancel={() => setPanel(null)} />}
      {panel === 'delete' && <DeleteForm id={id} name={s.name} onCancel={() => setPanel(null)} />}
      {s.flags && s.flags.open > 0 && <FlagsCard id={id} flags={s.flags} canResolve={!!s.you.canResolveFlags} onChanged={refresh} />}
      <ScriptRunNotice />
      {s.view === 'approved_only' && <p className="mb-4 text-xs text-muted-foreground">This is a global script. You see its approved versions only, read-only.</p>}

      {editing && v && (
        <Card className="mb-4">
          <CardHeader className="pb-3"><CardTitle className="text-sm">New version, edited from version {v.version}</CardTitle></CardHeader>
          <CardContent>
            <VersionEditor initial={{ ...v, language: v.language === 'sh' ? 'sh' : 'powershell', targetOs: v.targetOs === 'linux' ? 'linux' : 'windows' }} submitLabel="Save (approved automatically unless high risk)" busy={edit.isPending} onCancel={() => setEditing(false)}
              onSubmit={(x) => edit.mutate({ ...x, basedOnVersion: v.version })} />
          </CardContent>
        </Card>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-[18rem_minmax(0,1fr)] gap-4">
        <Card className="self-start">
          <CardHeader className="pb-3"><CardTitle className="text-sm">Versions</CardTitle></CardHeader>
          <CardContent className="space-y-1 text-sm">
            {s.versions.map((x) => (
              <button key={x.version} type="button" onClick={() => { setSelected(x.version); setDiff(null); }} data-version={x.version}
                className={`w-full text-left rounded-md border p-2 ${x.version === n ? 'border-primary bg-muted/50' : 'hover:bg-muted/30'}`}>
                <div className="flex flex-wrap items-center gap-2"><strong>v{x.version}</strong><StatusBadge status={x.status} />
                  {x.reviewRequired && x.status === 'IN_REVIEW' && <ReviewBadge review={{ required: true, independent: false, waitingForSecondPerson: true, notIndependentlyReviewed: false }} />}
                  {x.reviewRequired && x.status === 'APPROVED' && !x.independentlyReviewed && <ReviewBadge review={{ required: true, independent: false, waitingForSecondPerson: false, notIndependentlyReviewed: true }} />}
                </div>
                <p className="text-xs text-muted-foreground mt-0.5">{x.author?.name ?? 'unknown'} · {formatDate(x.createdAt)}{x.basedOn ? ` · from v${x.basedOn}` : ''}</p>
              </button>
            ))}
            {s.versions.length > 1 && <DiffPicker versions={s.versions.map((x) => x.version)} onPick={setDiff} />}
          </CardContent>
        </Card>

        <div className="space-y-4 min-w-0">
          {diff ? <DiffView id={id} from={diff.from} to={diff.to} onClose={() => setDiff(null)} />
            : v ? <VersionView id={id} v={v} onChanged={refresh} /> : <p className="text-sm text-muted-foreground">Loading the version…</p>}
        </div>
      </div>
    </div>
  );
}

// ── 0.197: flag, delete, and the open flags ────────────────────────────────

function FlagForm({ id, version, onDone, onCancel }: { id: string; version: number | null; onDone: () => void; onCancel: () => void }) {
  const { toast } = useToast();
  const [reason, setReason] = useState('');
  const send = useMutation({
    mutationFn: () => scriptsApi.flag(id, { reason: reason.trim(), ...(version ? { version } : {}) }),
    onSuccess: () => { toast({ title: 'Script flagged', description: 'A Platform Admin sees your reason.' }); onDone(); },
    onError: (e) => toast({ title: 'Not flagged', description: apiMessage(e, 'The flag was refused.'), variant: 'destructive' }),
  });
  return (
    <Card className="mb-4" data-testid="script-flag-form">
      <CardHeader className="pb-3"><CardTitle className="text-sm">Flag this script{version ? ` (version ${version})` : ''}</CardTitle></CardHeader>
      <CardContent className="space-y-2">
        <Label htmlFor="flag-reason" className="text-xs">Why are you flagging it?</Label>
        <Textarea id="flag-reason" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} rows={3}
          placeholder="What is wrong with it, or what happened when it ran" aria-describedby="flag-reason-help" />
        <p id="flag-reason-help" className="text-xs text-muted-foreground">At least 3 characters. Platform Admins read it and decide what to do.</p>
        <div className="flex gap-2">
          <Button size="sm" disabled={reason.trim().length < 3 || send.isPending} onClick={() => send.mutate()}><Flag className="h-4 w-4 mr-1" />Flag it</Button>
          <Button size="sm" variant="outline" onClick={onCancel}>Cancel</Button>
        </div>
      </CardContent>
    </Card>
  );
}

function DeleteForm({ id, name, onCancel }: { id: string; name: string; onCancel: () => void }) {
  const { toast } = useToast();
  const router = useRouter();
  const [reason, setReason] = useState('');
  const del = useMutation({
    mutationFn: () => scriptsApi.remove(id, reason.trim()),
    onSuccess: () => { toast({ title: 'Script deleted', description: 'It stops being runnable within a minute, when the approval signer has been told.' }); router.push('/automation/scripts'); },
    onError: (e) => toast({ title: 'Not deleted', description: apiMessage(e, 'The delete was refused.'), variant: 'destructive' }),
  });
  return (
    <Card className="mb-4" data-testid="script-delete-form">
      <CardHeader className="pb-3"><CardTitle className="text-sm">Delete &ldquo;{name}&rdquo;</CardTitle></CardHeader>
      <CardContent className="space-y-2">
        <p className="text-xs text-muted-foreground">It disappears from the library and can no longer run anywhere. Its run history and audit trail stay. This cannot be undone.</p>
        <Label htmlFor="delete-reason" className="text-xs">Reason</Label>
        <Textarea id="delete-reason" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} rows={2} />
        <div className="flex gap-2">
          <Button size="sm" variant="destructive" disabled={reason.trim().length < 3 || del.isPending} onClick={() => del.mutate()}><Trash2 className="h-4 w-4 mr-1" />Delete script</Button>
          <Button size="sm" variant="outline" onClick={onCancel}>Cancel</Button>
        </div>
      </CardContent>
    </Card>
  );
}

function FlagsCard({ id, flags, canResolve, onChanged }: { id: string; flags: NonNullable<ScriptData['flags']>; canResolve: boolean; onChanged: () => void }) {
  const { toast } = useToast();
  const [resolving, setResolving] = useState<string | null>(null);
  const [resolution, setResolution] = useState('');
  const resolve = useMutation({
    mutationFn: (flagId: string) => scriptsApi.resolveFlag(id, flagId, resolution.trim()),
    onSuccess: () => { toast({ title: 'Flag resolved' }); setResolving(null); setResolution(''); onChanged(); },
    onError: (e) => toast({ title: 'Not resolved', description: apiMessage(e, 'The flag could not be resolved.'), variant: 'destructive' }),
  });
  return (
    <Card className="mb-4" data-testid="script-flags">
      <CardHeader className="pb-3"><CardTitle className="text-sm flex items-center gap-2"><Flag className="h-4 w-4 text-status-warning" />{flags.open} open flag{flags.open === 1 ? '' : 's'}</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        {flags.items.length === 0 && <p className="text-xs text-muted-foreground">Platform Admins read the reasons.</p>}
        {flags.items.map((f) => (
          <div key={f.id} className="rounded-md border p-2 space-y-1" data-flag={f.id}>
            <p className="text-xs text-muted-foreground">{f.mine ? 'You' : f.by?.name ?? 'Someone'} · {formatDate(f.createdAt)}{f.version ? ` · version ${f.version}` : ''}</p>
            <p className="whitespace-pre-wrap break-words">{f.reason}</p>
            {canResolve && (resolving === f.id ? (
              <div className="space-y-1">
                <Label htmlFor={`res-${f.id}`} className="text-xs">What was done about it</Label>
                <Textarea id={`res-${f.id}`} value={resolution} onChange={(e) => setResolution(e.target.value)} maxLength={1000} rows={2} />
                <div className="flex gap-2">
                  <Button size="sm" disabled={resolution.trim().length < 3 || resolve.isPending} onClick={() => resolve.mutate(f.id)}><Check className="h-4 w-4 mr-1" />Resolve</Button>
                  <Button size="sm" variant="outline" onClick={() => { setResolving(null); setResolution(''); }}>Cancel</Button>
                </div>
              </div>
            ) : <Button size="sm" variant="outline" onClick={() => { setResolving(f.id); setResolution(''); }}>Resolve…</Button>)}
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

function BackLink() {
  return <Link href="/automation/scripts" className="mb-3 inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"><ArrowLeft className="h-3.5 w-3.5" />Script library</Link>;
}

function DiffPicker({ versions, onPick }: { versions: number[]; onPick: (d: { from: number; to: number }) => void }) {
  const [from, setFrom] = useState(versions[1]);
  const [to, setTo] = useState(versions[0]);
  return (
    <div className="pt-3 space-y-2 border-t mt-3">
      <p className="text-xs font-medium flex items-center gap-1"><GitCompare className="h-3.5 w-3.5" />Compare</p>
      <div className="grid grid-cols-2 gap-2">
        <select aria-label="From version" className={selectClass} value={from} onChange={(e) => setFrom(Number(e.target.value))}>{versions.map((x) => <option key={x} value={x}>v{x}</option>)}</select>
        <select aria-label="To version" className={selectClass} value={to} onChange={(e) => setTo(Number(e.target.value))}>{versions.map((x) => <option key={x} value={x}>v{x}</option>)}</select>
      </div>
      <Button size="sm" variant="outline" className="w-full" disabled={from === to} onClick={() => onPick({ from, to })}>Show the differences</Button>
    </div>
  );
}

function DiffView({ id, from, to, onClose }: { id: string; from: number; to: number; onClose: () => void }) {
  const { data: d, error } = useQuery({ queryKey: ['script', id, 'diff', from, to], queryFn: () => scriptsApi.diff(id, from, to).then((r) => r.data.data as DiffData) });
  return (
    <Card>
      <CardHeader className="pb-3 flex flex-row items-center justify-between gap-2 space-y-0">
        <CardTitle className="text-sm">v{from} → v{to}</CardTitle>
        <Button size="sm" variant="ghost" onClick={onClose}>Close</Button>
      </CardHeader>
      <CardContent className="space-y-2 text-sm">
        {error ? <p className="text-muted-foreground">{apiMessage(error, 'The diff could not be loaded.')}</p> : !d ? <p className="text-muted-foreground">Loading…</p> : (
          <>
            <p className="text-xs text-muted-foreground">{d.added} line{d.added === 1 ? '' : 's'} added, {d.removed} removed{d.changed.length ? ` · also changed: ${d.changed.join(', ')}` : ''}</p>
            {d.tooLarge ? <p className="text-xs">The versions differ too much to show line by line. Read each version in full.</p> : (
              <ScrollRegion label="Changes from the previous version" className="overflow-x-auto"><pre className="rounded-md border bg-muted/30 p-2 text-xs leading-5" data-diff>
                {d.lines.map((l, i) => (
                  <div key={i} className={l.op === '+' ? 'bg-status-success-soft text-status-success' : l.op === '-' ? 'bg-status-critical-soft text-status-critical' : ''}>
                    <span className="select-none text-muted-foreground inline-block w-6">{l.op}</span>{l.text || ' '}
                  </div>
                ))}
              </pre></ScrollRegion>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}

function describeParam(p: ScriptParameter) {
  if (p.type === 'string') return `string, ${p.charset.replace('_', ' ')}, up to ${p.maxLength}`;
  if (p.type === 'integer') return `integer, ${p.min} to ${p.max}`;
  if (p.type === 'choice') return `one of ${p.choices.join(', ')}`;
  return 'boolean';
}

function VersionView({ id, v, onChanged }: { id: string; v: VersionData; onChanged: () => void }) {
  const { toast } = useToast();
  const [note, setNote] = useState('');
  const [ack, setAck] = useState(false);
  const askReview = useAsks('scripts.review');
  // A different version starts with an empty note and no acknowledgement (0.198.2: during render, not in an effect).
  const [noteFor, setNoteFor] = useState(v.version);
  if (noteFor !== v.version) { setNoteFor(v.version); setNote(''); setAck(false); }
  const fail = (title: string) => (e: unknown) => toast({ title, description: apiMessage(e, 'Refused.'), variant: 'destructive' });
  const submit = useMutation({ mutationFn: () => scriptsApi.submit(id, v.version), onSuccess: () => { toast({ title: 'Approved automatically', description: 'It goes to the approval signer within a minute.' }); onChanged(); }, onError: fail('Not submitted') });
  const withdraw = useMutation({ mutationFn: () => scriptsApi.withdraw(id, v.version), onSuccess: () => { toast({ title: 'Withdrawn to draft' }); onChanged(); }, onError: fail('Not withdrawn') });
  const countersigning = !!v.review?.notIndependentlyReviewed;
  const review = useMutation({
    mutationFn: (decision: 'approve' | 'reject') => scriptsApi.review(id, v.version, { decision, expectedSha256: v.contentSha256, note: note.trim() }),
    onSuccess: (r) => { toast({ title: countersigning ? 'Independently reviewed' : r.data.data.status === 'APPROVED' ? 'Approved' : 'Rejected', description: r.data.data.status === 'APPROVED' ? 'Recorded against this exact content hash. Nothing has been run.' : undefined }); onChanged(); },
    onError: fail('Not recorded'),
  });
  // 0.213 (§208): a review that needs a second person is signed with the reviewer's passkey on the approval signer first.
  const att = v.review?.attestation ?? null;
  const signedMine = att?.mine?.status === 'ATTESTED';
  const needsSignature = !!v.review?.required && !signedMine;
  const startSign = useMutation({
    mutationFn: () => scriptRunsApi.startReviewAttestation(v.id),
    onSuccess: (r) => {
      const d = r.data.data as { status: string; attestUrl: string };
      if (d.status !== 'ATTESTED') window.open(d.attestUrl, '_blank', 'noopener,noreferrer');
      toast({ title: d.status === 'ATTESTED' ? 'Already signed' : 'Sign on the approval signer', description: d.status === 'ATTESTED' ? undefined : 'Its page opened in a new tab. Read the script there, approve with your passkey, then come back and press Check signature.' });
      onChanged();
    },
    onError: fail('Not started'),
  });
  const recordSign = useMutation({
    mutationFn: () => scriptRunsApi.recordReviewAttestation(v.id),
    onSuccess: () => { toast({ title: 'Review signed', description: 'Your passkey signature is kept with the review. The approval signer checks it again before it adds this version.' }); onChanged(); },
    onError: fail('Not signed yet'),
  });
  const danger = v.staticChecks.findings.filter((f) => f.severity === 'danger').length;
  const lines = v.content.split(/\r?\n/);
  const flagged = new Set(v.staticChecks.findings.map((f) => f.line));

  return (
    <>
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-sm flex flex-wrap items-center gap-2">Version {v.version}<StatusBadge status={v.status} /><RiskBadge risk={v.risk} /><ReviewBadge review={v.review} /></CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <p className="whitespace-pre-wrap">{v.description}</p>
          {v.review?.waitingForSecondPerson && (
            <p className="text-xs rounded-md border border-status-pending-base/40 bg-status-pending-soft p-2" data-testid="script-second-person">
              <strong>Waiting for a second person.</strong> {v.review.reason} It is not approved automatically, it is not sent to the approval signer, and its author cannot approve it, even when the signer is in direct mode.
            </p>
          )}
          {v.review?.notIndependentlyReviewed && (
            <p className="text-xs rounded-md border border-status-warning-base/40 bg-status-warning-soft p-2" data-testid="script-not-independent">
              <strong>Approved without an independent review.</strong> {v.review.reason} It was approved {v.decision?.autoApproved ? 'automatically' : 'by its own author in direct mode'} before that was required. It was not revoked, so anything already on the approval signer&apos;s allowlist keeps running, but it is not proposed automatically until someone who did not write it reviews it here.
            </p>
          )}
          <ScriptSteps status={v.status} />
          <dl className="grid grid-cols-1 sm:grid-cols-[10rem_minmax(0,1fr)] gap-x-3 gap-y-1 text-xs">
            <dt className="text-muted-foreground">Written by</dt><dd>{v.author?.name ?? 'unknown'}, {formatDate(v.createdAt)}{v.basedOn ? ` (edited from v${v.basedOn})` : ''}</dd>
            {v.contributors && v.contributors.length > 1 && (<><dt className="text-muted-foreground">Contributors</dt><dd>{v.contributors.map((c) => c?.name).join(', ')} (none of them can approve it)</dd></>)}
            <dt className="text-muted-foreground">Language · runs on</dt><dd>PowerShell · Windows</dd>
            <dt className="text-muted-foreground">Content SHA-256</dt><dd className="font-mono break-all" data-content-sha256>{v.contentSha256}</dd>
            <dt className="text-muted-foreground">Definition SHA-256</dt><dd className="font-mono break-all">{v.definitionSha256}</dd>
            <dt className="text-muted-foreground">Size</dt><dd>{v.contentBytes.toLocaleString()} bytes</dd>
            {v.submittedAt && (<><dt className="text-muted-foreground">Submitted</dt><dd>{formatDate(v.submittedAt)}</dd></>)}
            {v.decision && (<><dt className="text-muted-foreground">{v.status === 'APPROVED' ? 'Approved' : 'Rejected'}</dt>
              <dd>by {v.decision.by?.name ?? 'unknown'}, {formatDate(v.decision.at)}: &ldquo;{v.decision.note}&rdquo;{v.decision.approvedSha256 ? ` · over ${shortHash(v.decision.approvedSha256)}` : ''}{v.decision.selfReviewed ? ' · self-reviewed (direct mode)' : ''}{v.decision.autoApproved ? ' · approved automatically when saved; nobody reviewed it' : ''}</dd></>)}
            {v.review?.countersign && (<><dt className="text-muted-foreground">Independently reviewed</dt>
              <dd>by {v.review.countersign.by?.name ?? 'unknown'}, {formatDate(v.review.countersign.at)}: &ldquo;{v.review.countersign.note}&rdquo; · over {shortHash(v.review.countersign.reviewedSha256)}</dd></>)}
            {att?.reviewer && (<><dt className="text-muted-foreground">Review signed</dt>
              <dd data-testid="script-review-signed">{att.reviewer.attested ? `with the reviewer's passkey ${att.reviewer.fingerprint ?? ''}, ${att.reviewer.at ? formatDate(att.reviewer.at) : ''}` : 'not yet signed with the reviewer\'s passkey: it is not proposed to the approval signer until it is'}</dd></>)}
          </dl>
          <details className="text-xs" data-testid="script-run-facts">
            <summary className="cursor-pointer font-medium">How it runs on a device</summary>
            <FactList facts={scriptRunFacts(v)} testid="script-run-facts-list" />
          </details>
          <div>
            <p className="text-xs font-medium mb-1">Parameters</p>
            {v.parameters.length === 0 ? <p className="text-xs text-muted-foreground">None.</p> : (
              <ul className="text-xs space-y-0.5">{v.parameters.map((p) => <li key={p.name}><code>-{p.name}</code> {describeParam(p)}{p.required ? ', required' : ''}{p.description ? ` · ${p.description}` : ''}</li>)}</ul>
            )}
          </div>
        </CardContent>
      </Card>

      {v.status === 'APPROVED' && <ScriptRunPanel versionId={v.id} />}

      <Card>
        <CardHeader className="pb-3"><CardTitle className="text-sm flex items-center gap-2"><AlertTriangle className="h-4 w-4 text-status-warning" />Static checks{v.staticChecks.findings.length ? ` · ${v.staticChecks.findings.length} warning${v.staticChecks.findings.length === 1 ? '' : 's'}${danger ? `, ${danger} serious` : ''}` : ''}</CardTitle></CardHeader>
        <CardContent className="space-y-2 text-sm" data-static-checks>
          <p className="text-xs text-muted-foreground">Warnings, not a verdict. These are pattern matches: they point at lines worth reading. A script with no warnings isn&apos;t thereby safe, and nothing here is blocked by a warning. Read the script.</p>
          {v.staticChecks.findings.length === 0 ? <p className="text-xs">No patterns matched.</p> : (
            <ul className="space-y-1.5">{v.staticChecks.findings.map((f, i) => (
              <li key={i} className="rounded-md border p-2 text-xs">
                <div className="flex flex-wrap items-center gap-2"><Badge variant={f.severity === 'danger' ? 'destructive' : 'warning'}>{f.severity}</Badge><strong>{f.title}</strong>{f.line > 0 && <span className="text-muted-foreground">line {f.line}</span>}</div>
                <p className="mt-1 text-muted-foreground">{f.why}</p>
                {f.excerpt && <code className="mt-1 block break-all">{f.excerpt}</code>}
              </li>
            ))}</ul>
          )}
          {v.staticChecks.truncated && <p className="text-xs">More warnings than shown.</p>}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-3"><CardTitle className="text-sm">Script</CardTitle></CardHeader>
        <CardContent>
          <ScrollRegion label="Script" className="overflow-x-auto"><pre className="rounded-md border bg-muted/30 p-2 text-xs leading-5" data-script-content>
            {lines.map((l, i) => (
              <div key={i} className={flagged.has(i + 1) ? 'bg-status-warning-soft' : ''}>
                <span className="select-none text-muted-foreground inline-block w-10 text-right pr-3">{i + 1}</span>{l || ' '}
              </div>
            ))}
          </pre></ScrollRegion>
        </CardContent>
      </Card>

      {(v.you.canSubmit || v.you.canWithdraw || v.you.canReview || v.you.canSignReview || ((v.status === 'IN_REVIEW' || countersigning) && v.you.cannotReviewBecause)) && (
        <Card>
          <CardHeader className="pb-3"><CardTitle className="text-sm">Review</CardTitle></CardHeader>
          <CardContent className="space-y-3 text-sm">
            {v.you.canSubmit && (
              <div className="flex flex-wrap items-center gap-2">
                <Button size="sm" disabled={submit.isPending} onClick={() => submit.mutate()}><Send className="h-4 w-4 mr-1" />Approve and use this draft</Button>
                <span className="text-xs text-muted-foreground">It is approved automatically and sent to the approval signer.</span>
              </div>
            )}
            {v.you.canWithdraw && (
              <Button size="sm" variant="outline" disabled={withdraw.isPending} onClick={() => withdraw.mutate()}><Undo2 className="h-4 w-4 mr-1" />Withdraw to draft</Button>
            )}
            {(v.status === 'IN_REVIEW' || countersigning) && !v.you.canReview && v.you.cannotReviewBecause && !v.you.canWithdraw && <p className="text-xs text-muted-foreground" data-testid="script-cannot-review">{v.you.cannotReviewBecause}</p>}
            {v.status === 'IN_REVIEW' && !v.you.canReview && v.you.canWithdraw && <p className="text-xs text-muted-foreground">You wrote this version, so someone else must review it.</p>}
            {v.you.needsPasskey && (
              <p className="text-xs rounded-md border border-status-warning-base/40 bg-status-warning-soft p-2" data-testid="script-needs-passkey">
                <KeyRound className="inline h-3.5 w-3.5 mr-1" /><strong>You need a passkey to review this version.</strong> Its independent review is signed with your passkey on the approval signer. Add one under <Link className="underline" href="/account">My account → Passkeys</Link>, and ask the signer&apos;s operator to enrol it on the roster.
              </p>
            )}
            {(v.you.canSignReview || (v.you.canReview && v.review?.required)) && (
              <div className="space-y-2 rounded-md border p-2" data-testid="script-sign-review">
                <p className="text-xs"><KeyRound className="inline h-3.5 w-3.5 mr-1" />{signedMine
                  ? <>Your review is signed with your passkey {att?.mine?.fingerprint ?? ''}{att?.mine?.at ? `, ${formatDate(att.mine.at)}` : ''}.</>
                  : <>This version needs an independent review, and that review is signed with your passkey on the approval signer&apos;s own page, over this exact content hash. Sign it there first{v.you.canReview ? ', then approve here' : ''}. The approval signer checks the signature again before it adds this version to its allowlist.</>}</p>
                {!signedMine && (
                  <div className="flex flex-wrap gap-2">
                    <Button size="sm" variant="outline" disabled={startSign.isPending} onClick={() => startSign.mutate()}><KeyRound className="h-4 w-4 mr-1" />Sign with passkey</Button>
                    {att?.mine && <Button size="sm" variant="outline" disabled={recordSign.isPending} onClick={() => recordSign.mutate()}>Check signature</Button>}
                    {att?.mine?.attestUrl && <a className="text-xs underline self-center" href={att.mine.attestUrl} target="_blank" rel="noopener noreferrer">Open the signer&apos;s page again</a>}
                  </div>
                )}
              </div>
            )}
            {v.you.canReview && (
              <div className="space-y-2" data-review>
                {v.you.selfReview && <p className="text-xs" data-self-review>The approval signer is in direct mode (its default policy), so you may review a version you wrote. It is recorded as a self-review, not an independent one.</p>}
                <p className="text-xs">You are reviewing content <code className="font-mono">{shortHash(v.contentSha256)}</code>. An approval records that exact hash; any later edit is a new version that needs its own review. {askReview ? 'Approving asks you to confirm it is you, and runs nothing.' : 'Approving runs nothing.'}</p>
                {countersigning && <p className="text-xs" data-testid="script-countersign">This version is already approved, without an independent review. Approving here records yours, as the second person; it can then be proposed to the approval signer. An approved version cannot be rejected: flag it with your reason instead.</p>}
                <div className="space-y-1">
                  <Label htmlFor="rv-note" className="text-xs">Note (what you checked, or why not)</Label>
                  <Textarea id="rv-note" rows={2} maxLength={1000} value={note} onChange={(e) => setNote(e.target.value)} />
                </div>
                {danger > 0 && (
                  <label className="flex items-start gap-2 text-xs"><input type="checkbox" className="mt-0.5" checked={ack} onChange={(e) => setAck(e.target.checked)} />
                    I have read the {danger} serious warning{danger === 1 ? '' : 's'} above and the lines they point at.</label>
                )}
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" disabled={note.trim().length < 3 || (danger > 0 && !ack) || review.isPending || needsSignature} title={needsSignature ? 'Sign your review with your passkey first' : undefined} onClick={() => review.mutate('approve')}><Check className="h-4 w-4 mr-1" />Approve</Button>
                  {!countersigning && <Button size="sm" variant="destructive" disabled={note.trim().length < 3 || review.isPending} onClick={() => review.mutate('reject')}><X className="h-4 w-4 mr-1" />Reject</Button>}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      )}
    </>
  );
}
