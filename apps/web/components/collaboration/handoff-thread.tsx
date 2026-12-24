'use client';

import * as React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { MessageSquareReply, Pencil } from 'lucide-react';
import { collaborationApi } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { Textarea } from '@/components/ui/textarea';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';

/**
 * Handoff notes (0.278, ra.technician-collaboration, §285): a threaded,
 * append-only note history on a device or an alert.
 *
 *   - Plain text, at most 4,000 characters. The server strips control
 *     characters and replaces what looks like a password or a token with
 *     [redacted] before storing it, and says how many it replaced.
 *   - Nothing is deleted. Editing your own note adds a version; the earlier
 *     ones stay readable to everyone who can read the note.
 *   - A mention mails that person through the console's mail settings (who
 *     and where, never the text). Only people who can see this device or
 *     alert are offered; the server checks again.
 *   - Who may read and write is the server's: the device or alert's own
 *     scope. Without the right to write, the form is not drawn.
 */

const MAX = 4000;
type Mention = { userId: string; name: string; you: boolean; email: string };
type NoteView = {
  id: string; kind: 'note' | 'handoff'; parentId: string | null; createdAt: string;
  author: { id: string; name: string; you: boolean } | null;
  body: string; revision: number; editedAt: string | null;
  history: { revision: number; body: string; createdAt: string }[];
  mentions: Mention[];
};
type Thread = { notes: (NoteView & { replies: NoteView[] })[]; next: string | null };

const EMAIL_WORD: Record<string, string> = {
  pending: 'mail pending', sent: 'mailed', email_off: 'not mailed: mail is off', contained: 'not mailed: notifications paused',
  no_address: 'not mailed: no address',
};

function errorText(e: unknown, fallback: string): string {
  const m = (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message;
  return Array.isArray(m) ? m.join(' ') : m ?? fallback;
}
const when = (iso: string) => new Date(iso).toLocaleString();

function Composer({ id, testId, label, submitLabel, initial = '', pending, onSubmit, onCancel, mentionable, withKind }: {
  id: string; testId: string; label: string; submitLabel: string; initial?: string; pending: boolean;
  onSubmit: (v: { body: string; kind: 'note' | 'handoff'; mentions: string[] }) => void; onCancel?: () => void;
  mentionable?: { load: () => Promise<{ userId: string; name: string }[]> }; withKind?: boolean;
}) {
  const [body, setBody] = React.useState(initial);
  const [handoff, setHandoff] = React.useState(false);
  const [people, setPeople] = React.useState<{ userId: string; name: string }[] | null>(null);
  const [picked, setPicked] = React.useState<string[]>([]);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const tooLong = body.length > MAX;
  const openPicker = async () => {
    if (!mentionable || people) return;
    try { setPeople(await mentionable.load()); } catch (e) { setLoadError(errorText(e, 'The list could not be loaded.')); }
  };
  return (
    <form
      className="space-y-2"
      onSubmit={(e) => { e.preventDefault(); if (body.trim() && !tooLong) onSubmit({ body, kind: handoff ? 'handoff' : 'note', mentions: picked }); }}
      data-testid={`${testId}-form`}
    >
      <Label htmlFor={id}>{label}</Label>
      <Textarea id={id} value={body} onChange={(e) => setBody(e.target.value)} rows={3} maxLength={MAX + 200} data-testid={`${testId}-text`} aria-describedby={`${id}-help`} />
      <p id={`${id}-help`} className={tooLong ? 'text-xs text-status-critical' : 'text-xs text-muted-foreground'}>
        {body.length} of {MAX} characters. Plain text. Never paste a password: what looks like one is replaced with [redacted].
      </p>
      {withKind && (
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={handoff} onChange={(e) => setHandoff(e.target.checked)} data-testid={`${testId}-handoff`} />
          This hands the work over (marked Handoff)
        </label>
      )}
      {mentionable && (
        <details className="text-sm" onToggle={(e) => { if ((e.target as HTMLDetailsElement).open) void openPicker(); }} data-testid={`${testId}-mentions`}>
          <summary className="cursor-pointer">Mention someone{picked.length ? ` (${picked.length})` : ''}</summary>
          {loadError && <p className="mt-1 text-xs text-status-critical">{loadError}</p>}
          {people === null && !loadError && <p className="mt-1 text-xs text-muted-foreground">Loading who can see this…</p>}
          {people && people.length === 0 && <p className="mt-1 text-xs text-muted-foreground">Nobody else can see this.</p>}
          {people && people.length > 0 && (
            <fieldset className="mt-1 space-y-1">
              <legend className="text-xs text-muted-foreground">People who can see this. Mentioning someone shows them this note; each is sent a mail saying where, without the note.</legend>
              {people.map((p) => (
                <label key={p.userId} className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={picked.includes(p.userId)}
                    disabled={!picked.includes(p.userId) && picked.length >= 10}
                    onChange={(e) => setPicked((cur) => (e.target.checked ? [...cur, p.userId] : cur.filter((x) => x !== p.userId)))}
                    data-testid="mention-option"
                  />
                  {p.name}
                </label>
              ))}
            </fieldset>
          )}
        </details>
      )}
      <div className="flex gap-2">
        <Button type="submit" size="sm" disabled={pending || !body.trim() || tooLong} data-testid={`${testId}-submit`}>{pending ? 'Saving…' : submitLabel}</Button>
        {onCancel && <Button type="button" size="sm" variant="ghost" onClick={onCancel}>Cancel</Button>}
      </div>
    </form>
  );
}

function NoteItem({ n, base, canWrite, onReply, depth }: { n: NoteView; base: string; canWrite: boolean; onReply?: () => void; depth: number }) {
  const qc = useQueryClient();
  const ask = useConfirm();
  const { toast } = useToast();
  const [editing, setEditing] = React.useState(false);
  const revise = useMutation({
    mutationFn: (body: string) => collaborationApi.revise(base, n.id, body),
    onSuccess: (r) => {
      setEditing(false);
      const red = r.data?.data?.redacted ?? 0;
      toast({ title: 'Version saved', description: red ? `${red} value${red === 1 ? '' : 's'} that looked like a secret ${red === 1 ? 'was' : 'were'} replaced with [redacted].` : 'The earlier version stays with the note.' });
      void qc.invalidateQueries({ queryKey: ['handoff-notes', base] });
    },
    onError: (e) => toast({ title: 'Not saved', description: errorText(e, 'The version could not be saved.'), variant: 'destructive' }),
  });
  return (
    <article className={depth ? 'border-l-2 pl-3' : 'rounded-md border p-3'} data-testid="handoff-note" data-kind={n.kind} data-revision={n.revision}>
      <header className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
        <span className="font-medium text-foreground">{n.author?.name ?? 'A deleted account'}</span>
        <span>{when(n.createdAt)}</span>
        {n.kind === 'handoff' && <StatusBadge tone="pending" label="Handoff" />}
        {n.editedAt && <span data-testid="handoff-edited">Edited {when(n.editedAt)} (version {n.revision})</span>}
      </header>
      {editing ? (
        <div className="mt-2">
          <Composer
            id={`edit-${n.id}`} testId="handoff-editor" label="Edit your note" submitLabel="Save as a new version" initial={n.body} pending={revise.isPending}
            onCancel={() => setEditing(false)}
            onSubmit={async ({ body }) => {
              if (await ask({ title: 'Save a new version?', description: 'Notes are never overwritten: everyone who can read this note will still see the earlier version.', confirmLabel: 'Save version' })) revise.mutate(body);
            }}
          />
        </div>
      ) : (
        <p className="mt-1 whitespace-pre-wrap text-sm [overflow-wrap:anywhere]" data-testid="handoff-body">{n.body}</p>
      )}
      {n.mentions.length > 0 && (
        <p className="mt-1 text-xs text-muted-foreground" data-testid="handoff-mentions">
          Mentioned: {n.mentions.map((m) => `@${m.name}${m.you ? ' (you)' : ''}${n.author?.you ? ` (${EMAIL_WORD[m.email] ?? `not mailed: ${m.email}`})` : ''}`).join(', ')}
        </p>
      )}
      {n.history.length > 0 && (
        <details className="mt-1 text-xs" data-testid="handoff-history">
          <summary className="cursor-pointer text-muted-foreground">Earlier versions ({n.history.length})</summary>
          <ol className="mt-1 space-y-1">
            {n.history.map((h) => (
              <li key={h.revision} className="rounded bg-muted/40 p-2">
                <span className="text-muted-foreground">Version {h.revision}, {when(h.createdAt)}</span>
                <p className="whitespace-pre-wrap [overflow-wrap:anywhere]">{h.body}</p>
              </li>
            ))}
          </ol>
        </details>
      )}
      {canWrite && !editing && (
        <div className="mt-1 flex gap-1">
          {onReply && <Button type="button" variant="ghost" size="sm" className="h-7" onClick={onReply} data-testid="handoff-reply"><MessageSquareReply className="mr-1 h-3.5 w-3.5" aria-hidden="true" />Reply</Button>}
          {n.author?.you && <Button type="button" variant="ghost" size="sm" className="h-7" onClick={() => setEditing(true)} data-testid="handoff-edit"><Pencil className="mr-1 h-3.5 w-3.5" aria-hidden="true" />Edit</Button>}
        </div>
      )}
    </article>
  );
}

/** `base`: `/endpoints/<id>` or `/monitoring/alerts/<id>`. */
export function HandoffThread({ base, canWrite, title = 'Handoff notes', what }: { base: string; canWrite: boolean; title?: string; what: 'device' | 'alert' }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const [replyTo, setReplyTo] = React.useState<string | null>(null);
  const [formKey, setFormKey] = React.useState(0);
  // Unique per thread: the alert list can show several alerts' threads at once.
  const uid = React.useId().replace(/[^A-Za-z0-9_-]/g, '');
  const q = useQuery<Thread>({
    queryKey: ['handoff-notes', base],
    queryFn: () => collaborationApi.notes(base).then((r) => r.data?.data),
    refetchInterval: 60_000,
    refetchIntervalInBackground: false,
  });
  const create = useMutation({
    mutationFn: (v: { body: string; kind: 'note' | 'handoff'; mentions: string[]; parentId?: string }) =>
      collaborationApi.create(base, { body: v.body, kind: v.kind, mentions: v.mentions.length ? v.mentions : undefined, parentId: v.parentId }),
    onSuccess: (r) => {
      setReplyTo(null); setFormKey((k) => k + 1);
      const d = r.data?.data ?? {};
      const parts = [d.mentions ? `${d.mentions} ${d.mentions === 1 ? 'person' : 'people'} mentioned.` : '', d.redacted ? `${d.redacted} value${d.redacted === 1 ? '' : 's'} that looked like a secret replaced with [redacted].` : ''].filter(Boolean);
      toast({ title: 'Note added', description: parts.join(' ') || undefined });
      void qc.invalidateQueries({ queryKey: ['handoff-notes', base] });
    },
    onError: (e) => toast({ title: 'Note not added', description: errorText(e, 'The note could not be saved.'), variant: 'destructive' }),
  });
  const mentionable = { load: () => collaborationApi.mentionable(base).then((r) => (r.data?.data?.people ?? []) as { userId: string; name: string }[]) };

  return (
    <section className="space-y-3" aria-labelledby={`handoff-title-${uid}`} data-testid={`handoff-thread-${what}`}>
      <div>
        <h3 id={`handoff-title-${uid}`} className="text-sm font-semibold">{title}</h3>
        <p className="text-xs text-muted-foreground">
          For the next person on this {what}: what you found, what you changed and what is left. Notes are never deleted or overwritten.
        </p>
      </div>
      {canWrite && (
        <Composer key={formKey} id={`handoff-new-${uid}`} testId={`handoff-new-${what}`} label="New note" submitLabel="Add note" pending={create.isPending && !replyTo}
          withKind mentionable={mentionable} onSubmit={(v) => create.mutate(v)} />
      )}
      {q.isError && <p className="text-sm text-status-critical">{errorText(q.error, 'The notes could not be loaded.')}</p>}
      {q.data && q.data.notes.length === 0 && <p className="text-sm text-muted-foreground" data-testid="handoff-empty">No handoff notes yet.</p>}
      <div className="space-y-3">
        {q.data?.notes.map((n) => (
          <div key={n.id} className="space-y-2">
            <NoteItem n={n} base={base} canWrite={canWrite} depth={0} onReply={() => setReplyTo(n.id)} />
            {(n.replies.length > 0 || replyTo === n.id) && (
              <div className="ml-4 space-y-2">
                {n.replies.map((r) => <NoteItem key={r.id} n={r} base={base} canWrite={canWrite} depth={1} />)}
                {replyTo === n.id && (
                  <Composer id={`handoff-reply-${n.id}`} testId="handoff-replier" label="Your reply" submitLabel="Reply" pending={create.isPending} mentionable={mentionable}
                    onCancel={() => setReplyTo(null)} onSubmit={(v) => create.mutate({ ...v, parentId: n.id })} />
                )}
              </div>
            )}
          </div>
        ))}
      </div>
    </section>
  );
}
