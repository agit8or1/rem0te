'use client';

import * as React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity, Copy } from 'lucide-react';
import { remoteHealthApi, sessionsApi } from '@/lib/api-client';
import { Card, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { CardHeading } from '@/components/endpoints/card-heading';
import { StatusBadge } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';
import { useToast } from '@/hooks/use-toast';
import { useNow } from '@/lib/client-hooks';
import { ConnectTimelineNotes, type ConnectTimelineView } from '@/components/sessions/connect-timeline-notes';
import {
  BADGE_TONE, FACT_TITLE, REPAIR_WHO_LABEL, agoText, toneOf, type Fact,
} from '@/lib/remote-health';

/**
 * Remote support and agent health (0.171, §161), on the device's Overview.
 *
 *   - Three facts, each with its own state and age, never folded into one
 *     "online": the agent's check-in, this server's relay, and whether hbbs
 *     has the device's RustDesk registered. Unknown is drawn as Unknown.
 *   - The local repair path when the agent is not checking in: steps from
 *     facts the server holds, with the documented commands to copy. Nothing
 *     here runs anything; copying is the only action.
 *   - 0.198.0: when your own last Connect here was never confirmed while hbbs
 *     has the device registered, a note says it is registered but not
 *     answering, and what to do (ra.connect-not-answering).
 *   - Recent Connect attempts, refusals included, each with its stage, its
 *     failure reason and what Rem0te cannot see (only with sessions:view).
 */

interface RepairStep { id: string; title: string; detail: string; who: string; commands: { id: string; shell: string; text: string }[] }
interface RemoteHealthView {
  checkIn: Fact; relay: Fact; transport: Fact; computedAt: string; relayHost: string | null;
  /** 0.198.0 (ra.connect-not-answering): registered, but your last Connect was never confirmed. */
  connectNote?: { kind: 'registered_not_answering'; attemptAt: string; text: string } | null;
  repair: { needed: boolean; why: string; steps: RepairStep[]; note: string };
}
type Attempt =
  | ({ kind: 'session'; id: string; at: string; technician: { email: string } | null; status: string } & Omit<ConnectTimelineView, 'consent' | 'cannotSee' | 'status'> & { stage: string })
  | { kind: 'refused'; id: string; at: string; technician: { email: string } | null; reason: string | null; reasonText: string; stage: string | null };

function FactRow({ title, fact, now, testId }: { title: string; fact: Fact; now: number; testId: string }) {
  const tone = toneOf(fact.state);
  return (
    <div className="rounded-md border px-3 py-2" data-testid={testId} data-state={fact.state}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-sm font-medium">{title}</span>
        <StatusBadge tone={BADGE_TONE[tone]} label={fact.label} />
      </div>
      <p className="mt-1 text-xs text-muted-foreground">
        {fact.at ? `Observed ${agoText(fact.at, now)} (${new Date(fact.at).toLocaleString()})` : 'No observation'} · {fact.source}
      </p>
      {fact.detail && <p className="mt-1 text-xs">{fact.detail}</p>}
    </div>
  );
}

function CommandBlock({ c }: { c: { id: string; shell: string; text: string } }) {
  const { toast } = useToast();
  const copy = async () => {
    try { await navigator.clipboard.writeText(c.text); toast({ title: 'Command copied', description: 'Run it on the device, as the step says.' }); } catch { /* clipboard refused */ }
  };
  return (
    <div className="flex items-start gap-2" data-testid="repair-command" data-command={c.id}>
      <ScrollRegion label={`${c.shell} command`} className="min-w-0 flex-1 overflow-x-auto rounded bg-muted px-2 py-1">
        <code className="whitespace-pre font-mono text-xs">{c.text}</code>
      </ScrollRegion>
      <Button type="button" variant="ghost" size="sm" className="h-7 shrink-0" onClick={copy} aria-label={`Copy the ${c.shell} command`}>
        <Copy className="h-3.5 w-3.5" aria-hidden="true" />
      </Button>
    </div>
  );
}

export function RemoteHealthCard({ endpointId, canSeeSessions }: { endpointId: string; canSeeSessions: boolean }) {
  const q = useQuery({
    queryKey: ['remote-health', endpointId],
    queryFn: () => remoteHealthApi.device(endpointId).then((r) => r.data.data as RemoteHealthView),
    refetchInterval: 60_000,
  });
  const attempts = useQuery({
    queryKey: ['connect-attempts', endpointId],
    queryFn: () => sessionsApi.attempts(endpointId).then((r) => r.data.data as { attempts: Attempt[]; refusalsShown: 'all' | 'own'; days: number; cannotSee: string[]; consent: { enforced: boolean; text: string } }),
    enabled: canSeeSessions,
  });
  // 0.198.2: the shared clock, never earlier than the last read's arrival
  // (which is what the effect this replaced took as now); null until hydrated.
  const clock = useNow();
  const now = clock === null ? null : Math.max(clock, q.dataUpdatedAt);
  const v = q.data;

  return (
    <Card data-testid="remote-health-card">
      <CardHeading title="Remote support and agent health" icon={Activity}
        aside={v && now ? <span className="text-xs text-muted-foreground">Read {agoText(v.computedAt, now)}</span> : undefined} />
      <CardContent className="space-y-4 text-sm">
        {q.isError && <p className="text-status-critical">Could not read this device&apos;s remote health. The facts below are not shown rather than guessed.</p>}
        {!v && !q.isError && <p className="text-muted-foreground">Reading…</p>}
        {v && now !== null && (
          <>
            <p className="text-xs text-muted-foreground">
              Three separate facts. A device can check in and still be unreachable for RustDesk, or the other way round; none of them says a session would work.
            </p>
            <div className="grid gap-2 md:grid-cols-3">
              <FactRow title={FACT_TITLE.checkIn} fact={v.checkIn} now={now} testId="fact-check-in" />
              <FactRow title={FACT_TITLE.relay} fact={v.relay} now={now} testId="fact-relay" />
              <FactRow title={FACT_TITLE.transport} fact={v.transport} now={now} testId="fact-transport" />
            </div>
            {v.connectNote && (
              <div role="status" className="rounded-md border bg-status-warning-soft px-3 py-2" data-testid="connect-not-answering" data-kind={v.connectNote.kind}>
                <p className="text-sm font-medium">Registered, but not answering</p>
                <p className="mt-1 text-xs">{v.connectNote.text}</p>
              </div>
            )}

            <section className="space-y-2" data-testid="repair-plan" data-needed={v.repair.needed ? 'true' : 'false'}>
              <h3 className="text-sm font-medium">Local repair</h3>
              <p className="text-xs">{v.repair.why}</p>
              {v.repair.steps.length > 0 && (
                <ol className="space-y-3">
                  {v.repair.steps.map((s, i) => (
                    <li key={s.id} className="space-y-1 rounded-md border px-3 py-2" data-testid="repair-step" data-step={s.id}>
                      <p className="text-sm font-medium">{i + 1}. {s.title}</p>
                      <p className="text-xs text-muted-foreground">{REPAIR_WHO_LABEL[s.who] ?? s.who}</p>
                      <p className="text-xs">{s.detail}</p>
                      {s.commands.map((c) => <CommandBlock key={c.id} c={c} />)}
                    </li>
                  ))}
                </ol>
              )}
              <p className="text-xs text-muted-foreground">{v.repair.note}</p>
            </section>
          </>
        )}

        {canSeeSessions && (
          <section className="space-y-2" data-testid="connect-attempts">
            <h3 className="text-sm font-medium">Recent Connect attempts</h3>
            {attempts.isError && <p className="text-xs text-status-critical">Could not read the Connect attempts.</p>}
            {attempts.data && attempts.data.attempts.length === 0 && (
              <p className="text-xs text-muted-foreground">No Connect attempt in the last {attempts.data.days} days{attempts.data.refusalsShown === 'own' ? ' that you can see' : ''}.</p>
            )}
            {attempts.data && attempts.data.attempts.length > 0 && (
              <ul className="space-y-2">
                {attempts.data.attempts.map((a) => (
                  <li key={`${a.kind}:${a.id}`} className="rounded-md border px-3 py-2" data-testid="connect-attempt" data-kind={a.kind}>
                    <p className="text-xs text-muted-foreground">{new Date(a.at).toLocaleString()}{a.technician ? ` · ${a.technician.email}` : ''}</p>
                    {a.kind === 'refused' ? (
                      <p className="text-xs text-status-critical" data-testid="connect-refused" data-reason={a.reason ?? ''}>
                        <span className="font-medium">Refused before launch:</span> {a.reasonText}
                      </p>
                    ) : (
                      <ConnectTimelineNotes t={{
                        status: a.stage, current: a.current, failure: a.failure, transport: a.transport, client: a.client, atLaunch: a.atLaunch,
                        consent: attempts.data!.consent, cannotSee: attempts.data!.cannotSee,
                      }} />
                    )}
                  </li>
                ))}
              </ul>
            )}
            {attempts.data?.refusalsShown === 'own' && <p className="text-xs text-muted-foreground">Refusals are shown for your own Connects only.</p>}
          </section>
        )}
      </CardContent>
    </Card>
  );
}
