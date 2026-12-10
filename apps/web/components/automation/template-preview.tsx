'use client';

/**
 * 0.172 (§162): a template or schedule, previewed, and a plan's outcome per
 * device. Display only: the preview is the server's answer (POST
 * /templates/preview, GET /automation/schedules/:id/preview), which ran
 * createPlan's own per-device checks as the reader and wrote nothing; the
 * outcomes are the job view's own rows. Nothing here requests, approves or
 * changes anything.
 */
import { useEffect, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Loader2 } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { actionsApi, automationApi, templatesApi, type TemplatePreviewBody } from '@/lib/api-client';
import { StatusBadge } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';
import { formatDate } from '@/lib/utils';
import {
  approvalWords, countsWords, outcomeTone, RISK_WORDS, ROLLBACK_WORDS,
  type PreviewApproval, type PreviewTargetRow,
} from '@/lib/template-preview';
import { tallyText, type TargetTally } from '@/lib/action-notes';

export interface TemplatePreview {
  action: { id: string; title: string; warnings: string[] };
  risk: 'low' | 'high';
  expected: { verification?: string; doesNotProve?: string; rollback?: { kind: string; how?: string }; repeat?: { safe: boolean; why: string } };
  targets: PreviewTargetRow[];
  counts: { named: number; eligible: number; refused: number; hidden: number };
  overLimit: boolean;
  oneCustomer: boolean;
  paramsAllowed: boolean | null;
  blackoutHolds?: boolean;
  approval: PreviewApproval | null;
  group?: { id: string; name: string } | null;
}

/** What a request would be, before anyone asks. */
export function TemplatePreviewView({ data, testId = 'template-preview' }: { data: TemplatePreview; testId?: string }) {
  return (
    <div className="space-y-2 rounded-md border p-3 text-xs" data-testid={testId}>
      <p className="font-medium">Preview: nothing has been requested</p>
      {data.group && <p className="text-muted-foreground">Device group &ldquo;{data.group.name}&rdquo;, expanded now.</p>}
      <p data-testid={`${testId}-counts`}>{countsWords(data.counts)}</p>
      {data.overLimit && <p className="text-status-warning">More devices than one plan of this action may name: it would be refused as it is.</p>}
      {!data.oneCustomer && <p className="text-status-warning">These devices belong to more than one customer: a plan names devices of one customer only.</p>}
      {data.paramsAllowed === false && <p className="text-status-warning">Those parameters are not allowed for this action.</p>}
      {data.targets.length > 0 && (
        <ScrollRegion label="Devices in the preview" className="max-h-64 overflow-auto">
          <table className="w-full text-left">
            <thead><tr className="text-muted-foreground"><th className="py-1 pr-2 font-medium">Device</th><th className="py-1 pr-2 font-medium">Would it be in the plan?</th></tr></thead>
            <tbody>
              {data.targets.map((t) => (
                <tr key={t.endpointId} className="border-t" data-testid="preview-target" data-eligible={t.eligible ? 'true' : 'false'}>
                  <td className="py-1 pr-2">{t.hostname}</td>
                  <td className="py-1 pr-2">
                    <StatusBadge tone={t.eligible ? 'success' : 'warning'} label={t.eligible ? 'Yes' : 'No'} />
                    {t.why && <span className="ml-2 text-muted-foreground">{t.why}</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
      )}
      <p><span className="font-medium">Risk: </span>{RISK_WORDS[data.risk] ?? data.risk}</p>
      {data.expected.verification && <p><span className="font-medium">Expected result: </span>{data.expected.verification}</p>}
      {data.expected.doesNotProve && <p className="text-muted-foreground">It does not prove: {data.expected.doesNotProve}</p>}
      {data.expected.rollback && <p><span className="font-medium">Undo: </span>{ROLLBACK_WORDS[data.expected.rollback.kind] ?? data.expected.rollback.kind}{data.expected.rollback.how ? ` ${data.expected.rollback.how}` : ''}</p>}
      {data.expected.repeat && <p><span className="font-medium">Running it twice: </span>{data.expected.repeat.safe ? 'harmless.' : 'not harmless.'} {data.expected.repeat.why}</p>}
      <p data-testid={`${testId}-approval`}><span className="font-medium">Who approves: </span>{approvalWords(data.approval)}</p>
      {data.blackoutHolds && <p className="text-muted-foreground">A patch blackout on this customer would hold it until the blackout ends.</p>}
    </div>
  );
}

/**
 * A Preview button for a form that has not requested anything yet: it asks
 * POST /templates/preview with what the form holds and shows the answer.
 */
export function PreviewButton({ body, disabled, testId = 'template-preview' }: { body: TemplatePreviewBody | null; disabled?: boolean; testId?: string }) {
  const [data, setData] = useState<TemplatePreview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const key = body ? JSON.stringify(body) : '';
  // A changed form is a different question: the old answer goes.
  useEffect(() => { setData(null); setError(null); }, [key]);
  const ask = useMutation({
    mutationFn: () => templatesApi.preview(body!).then((r) => r.data.data as TemplatePreview),
    onSuccess: (d) => { setData(d); setError(null); },
    onError: (e: unknown) => setError((e as { response?: { data?: { message?: string } } })?.response?.data?.message ?? 'The preview was refused.'),
  });
  return (
    <div className="space-y-2">
      <Button type="button" size="sm" variant="outline" disabled={disabled || !body || ask.isPending} onClick={() => ask.mutate()} data-testid={`${testId}-button`}>
        {ask.isPending && <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" />}Preview the devices
      </Button>
      {error && <p className="text-xs text-destructive">{error}</p>}
      {data && <TemplatePreviewView data={data} testId={testId} />}
    </div>
  );
}

interface SchedulePreview {
  risk: 'low' | 'high';
  expected: TemplatePreview['expected'];
  targets: {
    words: string; groupProblem: string | null; limit: number; asAuthor: boolean;
    rows: { endpointId: string; hostname: string; eligible: boolean; why: string | null }[];
    hidden: number; counts: { candidates: number; eligible: number; hiddenEligible: number };
  };
  approval: { schedule: { status: string; direct: boolean }; signer: PreviewApproval };
  lastRun: { targets: { endpointId: string; hostname: string; status: string; reason: string | null; at: string | null }[]; tally: TargetTally; hidden: number } | null;
}

/**
 * A schedule's next run, as its author's request would be now (the sweep's
 * own checks, run as the author), and its last run per device. Read only.
 */
export function SchedulePreviewCard({ id }: { id: string }) {
  const { data, isLoading, isError } = useQuery({
    queryKey: ['automation-run-preview', id],
    queryFn: () => automationApi.runPreview(id).then((r) => r.data.data as SchedulePreview),
    retry: false,
  });
  if (isLoading) return <p className="text-xs text-muted-foreground">Working out the next run…</p>;
  if (isError || !data) return <p className="text-xs text-muted-foreground">No preview for this schedule.</p>;
  const t = data.targets;
  return (
    <div className="space-y-2 text-xs" data-testid="schedule-run-preview">
      <p>{t.words}. {t.counts.eligible} of {t.counts.candidates} device{t.counts.candidates === 1 ? '' : 's'} would be in the next run{t.hidden ? `; ${t.hidden} you cannot see ${t.hidden === 1 ? 'is' : 'are'} counted, not named` : ''}.</p>
      {t.groupProblem && <p className="text-status-warning">The group cannot be read: {t.groupProblem}</p>}
      {!t.asAuthor && <p className="text-status-warning">Whoever created this schedule no longer reaches this customer, so no run would be requested.</p>}
      {t.rows.length > 0 && (
        <ScrollRegion label="Devices in the next run" className="max-h-64 overflow-auto">
          <table className="w-full text-left">
            <thead><tr className="text-muted-foreground"><th className="py-1 pr-2 font-medium">Device</th><th className="py-1 pr-2 font-medium">In the next run?</th></tr></thead>
            <tbody>
              {t.rows.map((r) => (
                <tr key={r.endpointId} className="border-t" data-testid="schedule-preview-target" data-eligible={r.eligible ? 'true' : 'false'}>
                  <td className="py-1 pr-2">{r.hostname}</td>
                  <td className="py-1 pr-2"><StatusBadge tone={r.eligible ? 'success' : 'warning'} label={r.eligible ? 'Yes' : 'No'} />{r.why && <span className="ml-2 text-muted-foreground">{r.why}</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
      )}
      <p><span className="font-medium">Risk: </span>{RISK_WORDS[data.risk] ?? data.risk}</p>
      {data.expected.verification && <p><span className="font-medium">Expected result: </span>{data.expected.verification}</p>}
      {data.expected.rollback && <p><span className="font-medium">Undo: </span>{ROLLBACK_WORDS[data.expected.rollback.kind] ?? data.expected.rollback.kind}</p>}
      <p><span className="font-medium">Approval: </span>{data.approval.schedule.direct ? 'Direct mode: each run is signed under the schedule with no approvers.' : 'Each run is signed under the approved schedule; nobody is asked per run.'} {approvalWords(data.approval.signer)}</p>
      <p className="font-medium pt-1">Last run</p>
      {!data.lastRun ? <p className="text-muted-foreground">No run has been requested yet.</p> : (
        <div className="space-y-1" data-testid="schedule-last-run">
          <p>{tallyText(data.lastRun.tally)}{data.lastRun.hidden ? ` ${data.lastRun.hidden} you cannot see ${data.lastRun.hidden === 1 ? 'is' : 'are'} counted, not named.` : ''}</p>
          <ScrollRegion label="Last run, each device" className="max-h-64 overflow-auto">
            <table className="w-full text-left">
              <tbody>
                {data.lastRun.targets.map((r) => {
                  const o = outcomeTone(r.status);
                  return (
                    <tr key={r.endpointId} className="border-t" data-testid="schedule-last-outcome">
                      <td className="py-1 pr-2">{r.hostname}</td>
                      <td className="py-1 pr-2"><StatusBadge tone={o.tone} label={o.label} />{r.reason && <span className="ml-2 text-muted-foreground">{r.reason.replace(/_/g, ' ')}</span>}</td>
                      <td className="py-1 pr-2 text-muted-foreground">{r.at ? formatDate(r.at) : 'No result yet'}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </ScrollRegion>
        </div>
      )}
    </div>
  );
}

interface JobTarget { endpointId: string; hostname: string | null; status: string; statusReason: string | null; resultAt: string | null }

/**
 * Every device of one plan and what became of it. The job view is readable
 * only by someone who can see every device it names, so anyone else is told
 * that, rather than shown part of it.
 */
export function JobOutcomes({ jobId }: { jobId: string }) {
  const { data, isLoading, isError } = useQuery({
    queryKey: ['action-job', jobId],
    queryFn: () => actionsApi.get(jobId).then((r) => r.data.data as { targets: JobTarget[]; tally: TargetTally }),
    retry: false,
  });
  if (isLoading) return <p className="text-xs text-muted-foreground">Loading every device…</p>;
  if (isError || !data) return <p className="text-xs text-muted-foreground" data-testid="job-outcomes-hidden">Each device&apos;s outcome is shown only to someone who can see every device in this plan.</p>;
  return (
    <div className="space-y-1" data-testid="job-outcomes">
      <p className="text-xs">{tallyText(data.tally)}</p>
      <ScrollRegion label="Outcome on each device" className="max-h-64 overflow-auto">
        <table className="w-full text-left text-xs">
          <thead><tr className="text-muted-foreground"><th className="py-1 pr-2 font-medium">Device</th><th className="py-1 pr-2 font-medium">Outcome</th><th className="py-1 pr-2 font-medium">When</th></tr></thead>
          <tbody>
            {data.targets.map((t) => {
              const o = outcomeTone(t.status);
              return (
                <tr key={t.endpointId} className="border-t" data-testid="job-outcome" data-status={t.status}>
                  <td className="py-1 pr-2">{t.hostname ?? t.endpointId}</td>
                  <td className="py-1 pr-2"><StatusBadge tone={o.tone} label={o.label} />{t.statusReason && <span className="ml-2 text-muted-foreground">{t.statusReason.replace(/_/g, ' ')}</span>}</td>
                  <td className="py-1 pr-2 text-muted-foreground">{t.resultAt ? formatDate(t.resultAt) : 'No result yet'}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </ScrollRegion>
    </div>
  );
}
