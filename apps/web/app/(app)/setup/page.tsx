'use client';

/**
 * Guided setup (0.96, UX P1-10a; directive §18). A resumable wizard over the
 * existing settings: every step's state comes from the server
 * (`GET /setup/status`), each step links to the page that holds the setting,
 * and the only thing this page changes is whether an optional step is
 * skipped. Resuming needs nothing stored in the browser: the server's facts
 * say what is done, and the address carries the track and the step.
 */

import { Suspense, useState } from 'react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ChevronLeft, ChevronRight, RefreshCw } from 'lucide-react';
import { api } from '@/lib/api-client';
import { usePermissions } from '@/lib/auth';
import { PageHeader } from '@/components/common/page-header';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { CHECKS, checkResultText, progress, resumeAt, STATE_LABEL, stepsFor, TRACKS, type SetupCheck, type SetupStatus, type SetupStepView, type SetupTrack } from '@/lib/setup-guide';

function StateBadge({ step }: { step: SetupStepView }) {
  const s = STATE_LABEL[step.state];
  return <Badge variant={s.variant} className="text-xs shrink-0" title={s.means} data-testid={`setup-state-${step.id}`} data-state={step.state}>{s.label}</Badge>;
}

function SetupWizard() {
  const params = useSearchParams();
  const router = useRouter();
  const qc = useQueryClient();
  const track: SetupTrack = params.get('track') === 'advanced' ? 'advanced' : 'basic';

  const { data, isLoading, isError, refetch, isFetching } = useQuery<SetupStatus>({
    queryKey: ['setup-status'],
    queryFn: () => api.get('/setup/status').then((r) => r.data?.data),
  });

  const skip = useMutation({
    mutationFn: ({ id, skipped }: { id: string; skipped: boolean }) => api.put(`/setup/steps/${id}/skip`, { skipped }).then((r) => r.data?.data as SetupStatus),
    onSuccess: (next) => qc.setQueryData(['setup-status'], next),
  });

  // 0.97: the step page's own check, run in place. Its answer is shown here and
  // the status is read again, because a test records its result.
  const [checked, setChecked] = useState<{ step: string; ok: boolean; text: string } | null>(null);
  const runCheck = useMutation({
    mutationFn: async ({ step, check, input }: { step: string; check: SetupCheck; input?: string }) => {
      const r = check === 'address' ? await api.post('/admin/public-address/check', { url: input })
        : check === 'email' ? await api.post('/email/settings/test', {})
        : await api.post('/ai/settings/test');
      return { step, ...checkResultText(check, r.data?.data) };
    },
    onSuccess: (res) => { setChecked(res); void refetch(); },
    onError: (e: unknown, v) => {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message;
      setChecked({ step: v.step, ok: false, text: typeof msg === 'string' ? msg : 'The check could not run.' });
    },
  });

  const go = (next: { track?: SetupTrack; step?: string | null }) => {
    const q = new URLSearchParams();
    const t = next.track ?? track;
    if (t === 'advanced') q.set('track', t);
    const st = next.step === undefined ? params.get('step') : next.step;
    if (st) q.set('step', st);
    router.replace(`/setup${q.size ? `?${q}` : ''}`, { scroll: false });
  };

  if (isLoading) return <p className="text-sm text-muted-foreground">Reading this server&apos;s setup…</p>;
  if (isError || !data) return <p className="text-sm text-destructive" data-testid="setup-error">Could not read the setup status. Every setting is still on its own page under Administration.</p>;

  const steps = stepsFor(data.steps, track);
  const currentId = resumeAt(steps, params.get('step'));
  const idx = steps.findIndex((s) => s.id === currentId);
  const step = steps[idx];
  const p = progress(steps);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2" role="radiogroup" aria-label="Setup path" data-testid="setup-tracks">
        {TRACKS.map((t) => (
          <Button key={t.id} size="sm" variant={t.id === track ? 'default' : 'outline'} role="radio" aria-checked={t.id === track} title={t.means}
            onClick={() => go({ track: t.id, step: null })} data-testid={`setup-track-${t.id}`}>{t.label}</Button>
        ))}
        <span className="text-xs text-muted-foreground" aria-live="polite" data-testid="setup-progress">
          {p.finished} of {p.total} finished{p.requiredLeft ? `, ${p.requiredLeft} required left` : ''}
        </span>
        <Button size="sm" variant="ghost" onClick={() => refetch()} disabled={isFetching} aria-label="Check again" data-testid="setup-refresh">
          <RefreshCw className={`h-4 w-4 ${isFetching ? 'animate-spin' : ''}`} />
        </Button>
      </div>

      {p.complete && (
        <Card className="border-primary/40" data-testid="setup-complete">
          <CardContent className="pt-6 text-sm">
            <p className="font-medium">Every required step is finished.</p>
            <p className="text-muted-foreground">
              {p.finished < p.total ? 'Optional steps that are still open can be done whenever you are ready. ' : ''}
              Partly checked steps say what Rem0te could not check for itself; read them before relying on it.
            </p>
          </CardContent>
        </Card>
      )}

      <div className="grid gap-4 lg:grid-cols-[18rem_1fr]">
        <ol className="space-y-1" aria-label="Setup steps" data-testid="setup-steps">
          {steps.map((s, i) => (
            <li key={s.id}>
              <button type="button" onClick={() => go({ step: s.id })} aria-current={s.id === currentId ? 'step' : undefined}
                className={`flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left text-sm ${s.id === currentId ? 'bg-muted font-medium' : 'hover:bg-muted/50'}`}
                data-testid={`setup-step-${s.id}`}>
                <span className="min-w-0 truncate">{i + 1}. {s.title}{s.optional ? <span className="text-xs text-muted-foreground"> · optional</span> : null}</span>
                <StateBadge step={s} />
              </button>
            </li>
          ))}
        </ol>

        {step && (
          <Card data-testid="setup-current" data-step={step.id}>
            <CardHeader>
              <CardTitle className="flex flex-wrap items-center justify-between gap-2 text-base">
                <span>Step {idx + 1} of {steps.length}: {step.title}</span>
                <StateBadge step={step} />
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4 text-sm">
              <p data-testid="setup-summary">{step.summary}</p>
              {step.facts.length > 0 && (
                <dl className="grid grid-cols-1 gap-x-3 gap-y-1 sm:grid-cols-[14rem_1fr]" data-testid="setup-facts">
                  {step.facts.map((f) => (
                    <div key={f.label} className="contents">
                      <dt className="text-muted-foreground">{f.label}</dt>
                      <dd className="break-words">{f.value}</dd>
                    </div>
                  ))}
                </dl>
              )}
              {step.fix && step.state !== 'done' && step.state !== 'skipped' && (
                <p data-testid="setup-fix"><span className="font-medium">What to do:</span> {step.fix}</p>
              )}
              <p className="text-muted-foreground" data-testid="setup-unlocks"><span className="font-medium text-foreground">What this makes available:</span> {step.unlocks}</p>
              <div className="flex flex-wrap items-center gap-2">
                <Button asChild size="sm"><Link href={step.link} data-testid="setup-open">Open {step.linkLabel}</Link></Button>
                {step.check && (step.check !== 'address' || step.checkInput) && (
                  <Button size="sm" variant="outline" disabled={runCheck.isPending} title={CHECKS[step.check].means}
                    onClick={() => { setChecked(null); runCheck.mutate({ step: step.id, check: step.check!, input: step.checkInput }); }} data-testid="setup-check">
                    {runCheck.isPending ? 'Checking…' : CHECKS[step.check].label}
                  </Button>
                )}
                {step.optional && step.state !== 'done' && (
                  <Button size="sm" variant="outline" disabled={skip.isPending} onClick={() => skip.mutate({ id: step.id, skipped: !step.skipped })} data-testid="setup-skip">
                    {step.skipped ? 'Bring this step back' : 'Skip this step'}
                  </Button>
                )}
              </div>
              {checked && checked.step === step.id && (
                <p className={checked.ok ? '' : 'text-destructive'} role="status" data-testid="setup-check-result" data-ok={checked.ok ? '1' : '0'}>
                  <span className="font-medium">{checked.ok ? 'Check passed:' : 'Check failed:'}</span> {checked.text}
                </p>
              )}
              {skip.isError && <p className="text-destructive" data-testid="setup-skip-error">Could not change that. Try again.</p>}
              <div className="flex items-center justify-between border-t pt-3">
                <Button size="sm" variant="outline" disabled={idx <= 0} onClick={() => go({ step: steps[idx - 1]?.id })} data-testid="setup-back">
                  <ChevronLeft className="mr-1 h-4 w-4" /> Back
                </Button>
                <Button size="sm" variant="outline" disabled={idx >= steps.length - 1} onClick={() => go({ step: steps[idx + 1]?.id })} data-testid="setup-next">
                  Next <ChevronRight className="ml-1 h-4 w-4" />
                </Button>
              </div>
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
}

export default function SetupPage() {
  const { isPlatformAdmin, isLoading } = usePermissions();
  return (
    <div className="space-y-6 p-6">
      <PageHeader title="Guided setup" description="Every part of setting up this server, in order, with what each step makes available. Skip any optional step; come back any time and it picks up where things stand." />
      {isLoading ? null : !isPlatformAdmin ? (
        <p className="text-sm text-muted-foreground" data-testid="setup-not-admin">Setting up the server is a Platform Admin&apos;s job.</p>
      ) : (
        <Suspense fallback={<p className="text-sm text-muted-foreground">Loading…</p>}>
          <SetupWizard />
        </Suspense>
      )}
    </div>
  );
}
