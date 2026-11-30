'use client';

/**
 * Customer onboarding checklist (0.104, UX P1-11; directive §19). Every
 * step's state comes from the server (`GET /onboarding/:id`), each step links
 * to the page that does the work, and the only things this card changes are
 * the checklist's own: skipping an optional step, putting it away, starting
 * again. It writes no setting and grants nothing.
 */
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, Circle, Clock, HelpCircle, ListChecks, MinusCircle } from 'lucide-react';
import { onboardingApi, type OnboardingState, type OnboardingStatus, type OnboardingStep } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { useToast } from '@/hooks/use-toast';

const STATE: Record<OnboardingState, { tone: Tone; label: string; Icon: typeof Circle }> = {
  done: { tone: 'success', label: 'Done', Icon: CheckCircle2 },
  waiting: { tone: 'pending', label: 'Waiting', Icon: Clock },
  todo: { tone: 'neutral', label: 'To do', Icon: Circle },
  skipped: { tone: 'neutral', label: 'Skipped', Icon: MinusCircle },
  unknown: { tone: 'unknown', label: 'Not visible to you', Icon: HelpCircle },
};

const href = (s: OnboardingStep, id: string) => s.link.replace('{id}', encodeURIComponent(id));

export function OnboardingCard({ businessId }: { businessId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const key = ['onboarding', businessId];
  const { data, isError } = useQuery({ queryKey: key, queryFn: () => onboardingApi.get(businessId) });
  const done = (next: OnboardingStatus) => { qc.setQueryData(key, next); qc.invalidateQueries({ queryKey: ['onboarding-list'] }); };
  const failed = () => toast({ title: 'The checklist was not changed', description: 'Try again in a moment.', variant: 'destructive' });
  const skip = useMutation({ mutationFn: ({ step, value }: { step: string; value: boolean }) => onboardingApi.skip(businessId, step, value), onSuccess: done, onError: failed });
  const dismiss = useMutation({ mutationFn: (value: boolean) => onboardingApi.dismiss(businessId, value), onSuccess: done, onError: failed });
  const reset = useMutation({ mutationFn: () => onboardingApi.reset(businessId), onSuccess: done, onError: failed });
  const busy = skip.isPending || dismiss.isPending || reset.isPending;

  if (isError) return <Card data-testid="onboarding-card"><CardContent className="pt-6 text-sm text-muted-foreground">The onboarding checklist could not be read.</CardContent></Card>;
  if (!data) return null;

  const { steps, summary, dismissed, may } = data;
  const restart = may.change && (
    <Button variant="ghost" size="sm" disabled={busy} onClick={() => reset.mutate()} data-testid="onboarding-reset">Start the checklist again</Button>
  );

  if (dismissed) {
    return (
      <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground" data-testid="onboarding-dismissed">
        <ListChecks className="h-4 w-4" aria-hidden="true" />
        Onboarding checklist put away ({summary.done} of {summary.total} done).
        {may.change && <Button variant="ghost" size="sm" disabled={busy} onClick={() => dismiss.mutate(false)} data-testid="onboarding-show">Show it</Button>}
        {restart}
      </div>
    );
  }

  return (
    <Card data-testid="onboarding-card">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center justify-between gap-2 text-sm">
          <span className="flex items-center gap-2"><ListChecks className="h-4 w-4" aria-hidden="true" /> Getting this customer started</span>
          <span className="text-xs font-normal text-muted-foreground" data-testid="onboarding-progress">
            {summary.complete ? 'Complete' : `${summary.done} of ${summary.total} done`}
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        <ol className="space-y-3">
          {steps.map((s, i) => {
            const st = STATE[s.state];
            const linkable = !!s.link && (!s.adminOnly || may.deploymentKeys);
            return (
              <li key={s.id} className="flex gap-3" data-testid={`onboarding-step-${s.id}`} data-state={s.state}>
                <st.Icon className={`mt-0.5 h-4 w-4 shrink-0 ${s.state === 'done' ? 'text-status-success' : 'text-muted-foreground'}`} aria-hidden="true" />
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium">{i + 1}. {s.title}</span>
                    <StatusBadge tone={st.tone} label={st.label} />
                    {s.optional && <span className="text-xs text-muted-foreground">Optional</span>}
                  </div>
                  <p className="text-sm text-muted-foreground">{s.detail} {s.state !== 'done' && s.state !== 'skipped' && s.why}</p>
                  <div className="flex flex-wrap items-center gap-3 text-sm">
                    {s.id !== 'customer' && s.state !== 'done' && linkable && (
                      <Link href={href(s, businessId)} className="text-primary underline-offset-2 hover:underline">{s.linkLabel}</Link>
                    )}
                    {s.id === 'way_in' && s.state !== 'done' && !may.deploymentKeys && (
                      <span className="text-xs text-muted-foreground">A Platform Admin creates deployment keys. Devices can also join with an installer from <Link href={`/businesses/${encodeURIComponent(businessId)}?tab=downloads`} className="underline">Downloads</Link>.</span>
                    )}
                    {s.optional && may.change && s.state === 'todo' && (
                      <Button variant="ghost" size="sm" className="h-auto p-0 text-xs" disabled={busy} onClick={() => skip.mutate({ step: s.id, value: true })} data-testid={`onboarding-skip-${s.id}`}>Skip</Button>
                    )}
                    {s.state === 'skipped' && may.change && (
                      <Button variant="ghost" size="sm" className="h-auto p-0 text-xs" disabled={busy} onClick={() => skip.mutate({ step: s.id, value: false })} data-testid={`onboarding-resume-${s.id}`}>Don&apos;t skip</Button>
                    )}
                  </div>
                </div>
              </li>
            );
          })}
        </ol>
        {may.change && (
          <div className="flex flex-wrap items-center gap-2 border-t pt-3">
            <Button variant="outline" size="sm" disabled={busy} onClick={() => dismiss.mutate(true)} data-testid="onboarding-dismiss">Put the checklist away</Button>
            {restart}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
