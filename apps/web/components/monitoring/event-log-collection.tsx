'use client';

import * as React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Loader2 } from 'lucide-react';
import { eventLogSearchApi } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { useConfirm } from '@/components/providers/confirm-provider';
import { refusalMessage } from '@/components/endpoints/list/api';
import { formatDate } from '@/lib/utils';
import { reauthSuffix, useAsks } from '@/lib/confirm-policy';
import { BATCH_KB, COLLECT_LEVELS, EVENT_LOGS, bytesText, type CollectionState } from '@/lib/event-log-search';

/**
 * Event log collection (0.316, §327, mon.event-log-collection): one
 * customer's policy, what the server holds, and (for someone who may change
 * it) the form. Off by default. The server says whether this person may
 * change it (`canConfigure`); without it the card is read-only. Turning it on
 * with the Security log asks first. Every change is audited by the server.
 */

const selectClass = 'flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm';

export function EventLogCollection({ customerId }: { customerId: string }) {
  const qc = useQueryClient();
  const confirmAsk = useConfirm();
  // 0.321 (§338): saving may ask the person to confirm it is them (monitoring.eventcollect).
  const ask = useAsks('monitoring.eventcollect');
  const key = ['event-logs', 'collection', customerId];
  const q = useQuery({
    queryKey: key,
    queryFn: async (): Promise<{ state: CollectionState | null; refusal: string | null }> => {
      try { return { state: (await eventLogSearchApi.collection(customerId)).data?.data as CollectionState, refusal: null }; }
      catch (e) { return { state: null, refusal: await refusalMessage(e, 'Event log collection could not be read.') }; }
    },
    retry: false,
  });
  const state = q.data?.state ?? null;
  const [draft, setDraft] = React.useState<{ enabled: boolean; logs: string[]; levels: number[]; maxBatchKb: number } | null>(null);
  const [message, setMessage] = React.useState<string | null>(null);
  const form = draft ?? (state ? { enabled: state.policy.enabled, logs: state.policy.logs, levels: state.policy.levels, maxBatchKb: state.policy.maxBatchKb } : null);

  const save = useMutation({
    mutationFn: (body: { customerId: string; enabled: boolean; logs: string[]; levels: number[]; maxBatchKb: number }) => eventLogSearchApi.setCollection(body),
    onSuccess: (r) => {
      const s = r.data?.data as CollectionState;
      qc.setQueryData(key, { state: s, refusal: null });
      setDraft(null);
      setMessage(s.changed ? 'Saved. The change is in the audit log.' : 'Nothing changed.');
    },
    onError: async (e) => setMessage(await refusalMessage(e, 'The policy was not saved.')),
  });

  if (q.isLoading) return <p className="flex items-center gap-2 text-sm text-muted-foreground"><Loader2 className="h-4 w-4 animate-spin" />Reading event log collection…</p>;
  if (q.data?.refusal) return <p className="text-sm text-muted-foreground" data-testid="elc-refusal">{q.data.refusal}</p>;
  if (!state || !form) return null;

  const st = state.stats;
  const toggleLog = (l: string) => setDraft({ ...form, logs: form.logs.includes(l) ? form.logs.filter((x) => x !== l) : [...form.logs, l] });
  const toggleLevel = (l: number) => setDraft({ ...form, levels: form.levels.includes(l) ? form.levels.filter((x) => x !== l) : [...form.levels, l] });
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setMessage(null);
    const addsSecurity = form!.enabled && form!.logs.includes('Security') && !(state!.policy.enabled && state!.policy.logs.includes('Security'));
    if (addsSecurity) {
      const ok = await confirmAsk({
        title: 'Collect the Security log?',
        description: 'Security log entries name accounts, devices and addresses. Their text is redacted on each device before it is sent and again on the server, but what an event was (a logon, a failed logon, a group change) stays searchable by everyone who may read event logs for this customer.',
        confirmLabel: 'Collect it',
      });
      if (!ok) return;
    }
    save.mutate({ customerId, ...form! });
  }

  return (
    <section className="space-y-3 rounded-md border p-3" data-testid="elc" aria-labelledby="elc-title">
      <div className="flex flex-wrap items-center gap-2">
        <h2 id="elc-title" className="text-sm font-semibold">Event log collection for {state.customer.name}</h2>
        <StatusBadge tone={state.policy.enabled ? 'success' : 'neutral'} label={state.policy.enabled ? 'On' : 'Off'} />
      </div>
      <p className="text-xs text-muted-foreground" data-testid="elc-summary">
        {state.policy.enabled
          ? `Devices forward ${state.policy.logs.join(', ')} at the chosen levels, at most ${state.policy.maxBatchKb} KB each check-in. `
          : 'Off: devices forward nothing; only monitor matches and fetched pages are stored. '}
        Collected events are kept {state.retentionDays} days and up to {bytesText(state.capBytes)} for this customer; above that the oldest are dropped first.
      </p>
      <dl className="grid gap-x-6 gap-y-1 text-xs sm:grid-cols-2 lg:grid-cols-4" data-testid="elc-stats">
        <div><dt className="inline text-muted-foreground">Stored: </dt><dd className="inline">{st.events} events, {bytesText(st.bytes)}</dd></div>
        <div><dt className="inline text-muted-foreground">Devices sending: </dt><dd className="inline">{st.devicesReporting}{st.lastBatchAt ? `, last ${formatDate(st.lastBatchAt)}` : ''}</dd></div>
        <div><dt className="inline text-muted-foreground">Dropped at the size cap: </dt><dd className="inline" data-testid="elc-dropped">{st.droppedEvents} events{st.droppedEvents ? `, ${bytesText(st.droppedBytes)}` : ''}{st.lastDropAt ? `, last ${formatDate(st.lastDropAt)}` : ''}</dd></div>
        <div><dt className="inline text-muted-foreground">Expired after {state.retentionDays} days: </dt><dd className="inline">{st.expiredEvents}</dd></div>
        <div><dt className="inline text-muted-foreground">Refused (outside the policy): </dt><dd className="inline">{st.refusedEvents}</dd></div>
      </dl>
      {!state.canConfigure
        ? <p className="text-xs text-muted-foreground" data-testid="elc-readonly">Changing it needs Configure monitoring for the whole customer and Read event logs.</p>
        : (
          <form onSubmit={submit} className="space-y-3" aria-label="Event log collection policy">
            <label className="flex min-h-6 items-center gap-2 text-sm">
              <input type="checkbox" className="h-4 w-4" checked={form.enabled} onChange={() => setDraft({ ...form, enabled: !form.enabled })} data-testid="elc-enabled" />
              Collect event logs from this customer&apos;s Windows devices
            </label>
            <fieldset className="flex flex-wrap items-center gap-3">
              <legend className="mb-1 text-xs font-medium">Logs</legend>
              {EVENT_LOGS.map((l) => (
                <label key={l} className="flex min-h-6 items-center gap-1.5 text-sm"><input type="checkbox" className="h-4 w-4" checked={form.logs.includes(l)} onChange={() => toggleLog(l)} />{l}</label>
              ))}
            </fieldset>
            {form.logs.includes('Security') && (
              <p className="text-xs text-muted-foreground" data-testid="elc-security-note">Security log text is redacted on each device and again on the server: account, domain, SID, logon id, workstation and address fields, e-mail and IP addresses, profile paths and anything written as a password or token.</p>
            )}
            <fieldset className="flex flex-wrap items-center gap-3">
              <legend className="mb-1 text-xs font-medium">Levels</legend>
              {COLLECT_LEVELS.map((l) => (
                <label key={l.value} className="flex min-h-6 items-center gap-1.5 text-sm"><input type="checkbox" className="h-4 w-4" checked={form.levels.includes(l.value)} onChange={() => toggleLevel(l.value)} />{l.label}</label>
              ))}
            </fieldset>
            <div className="max-w-xs">
              <Label className="text-xs" htmlFor="elc-batch">Most each device sends per check-in</Label>
              <select id="elc-batch" className={selectClass} value={form.maxBatchKb} onChange={(e) => setDraft({ ...form, maxBatchKb: Number(e.target.value) })}>
                {BATCH_KB.map((k) => <option key={k} value={k}>{k} KB</option>)}
              </select>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button type="submit" size="sm" className="h-9" disabled={save.isPending || !form.logs.length || !form.levels.length} data-testid="elc-save">{`Save collection policy${reauthSuffix(ask)}`}</Button>
              {(!form.logs.length || !form.levels.length) && <span className="text-xs text-muted-foreground">Pick at least one log and one level.</span>}
            </div>
          </form>
        )}
      {message && <p role="status" className="text-xs" data-testid="elc-message">{message}</p>}
    </section>
  );
}
