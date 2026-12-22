'use client';

/**
 * Automatic remediation (0.266, §269): the pieces the rule pages and the
 * alert detail share. Nothing here decides anything: the states and their
 * words come from the server (auto-remediation.service.ts).
 */
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { remediationApi } from '@/lib/api-client';
import { formatDate } from '@/lib/utils';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';

export interface AttemptRow {
  id: string; ruleId: string; ruleName?: string; alertId: string; endpointId: string; computer: string | null; attempt: number; state: string; code: string; message: string;
  jobId: string | null; resultAt: string | null; verifyBy: string | null; finishedAt: string | null; seen: number; lastSeenAt: string; createdAt: string;
}

const STATE: Record<string, { label: string; tone: Tone }> = {
  dry_run: { label: 'Dry run: would have run', tone: 'info' },
  skipped: { label: 'Not run', tone: 'neutral' },
  refused: { label: 'Refused', tone: 'warning' },
  running: { label: 'Running', tone: 'pending' },
  verifying: { label: 'Waiting for the monitor', tone: 'pending' },
  cleared: { label: 'Cleared the alert', tone: 'success' },
  not_cleared: { label: 'Did not clear the alert', tone: 'critical' },
  failed: { label: 'Action did not succeed', tone: 'critical' },
  escalated: { label: 'Left for a person', tone: 'warning' },
};
export function AttemptBadge({ state }: { state: string }) {
  const s = STATE[state] ?? { label: state.replace(/_/g, ' '), tone: 'unknown' as const };
  return <span data-testid="remediation-attempt-state" data-state={state}><StatusBadge tone={s.tone} label={s.label} /></span>;
}

const RULE_TONE: Record<string, Tone> = { AWAITING_APPROVAL: 'pending', ACTIVE: 'success', REJECTED: 'critical', REVOKED: 'critical', EXPIRED: 'unknown' };
const RULE_LABEL: Record<string, string> = { AWAITING_APPROVAL: 'Pending approval on the signer', ACTIVE: 'Approved', REJECTED: 'Rejected', REVOKED: 'Revoked', EXPIRED: 'Expired' };
export function RuleBadges({ status, mode }: { status: string; mode: string }) {
  return (
    <span className="inline-flex flex-wrap gap-1" data-testid="remediation-rule-status" data-status={status} data-mode={mode}>
      <StatusBadge tone={RULE_TONE[status] ?? 'unknown'} label={RULE_LABEL[status] ?? status.toLowerCase()} />
      <StatusBadge tone={mode === 'live' ? 'warning' : 'neutral'} label={mode === 'live' ? 'Live' : 'Dry run'} />
    </span>
  );
}

export function AttemptsTable({ rows, showRule, showComputer }: { rows: AttemptRow[]; showRule?: boolean; showComputer?: boolean }) {
  return (
    <ScrollRegion label="Remediation attempts" className="overflow-x-auto">
      <table className="w-full text-xs" data-testid="remediation-attempts">
        <thead className="text-left text-muted-foreground">
          <tr>
            <th className="px-2 py-1">When</th>{showRule && <th className="px-2 py-1">Rule</th>}{showComputer && <th className="px-2 py-1">Device</th>}
            <th className="px-2 py-1">Attempt</th><th className="px-2 py-1">State</th><th className="px-2 py-1">What happened</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((a) => (
            <tr key={a.id} className="border-t align-top" data-attempt-id={a.id} data-code={a.code}>
              <td className="whitespace-nowrap px-2 py-1">{formatDate(a.createdAt)}{a.seen > 1 && <span className="block text-muted-foreground">seen {a.seen} times, last {formatDate(a.lastSeenAt)}</span>}</td>
              {showRule && <td className="px-2 py-1"><Link className="text-primary hover:underline" href={`/automation/remediation/${a.ruleId}`}>{a.ruleName ?? a.ruleId}</Link></td>}
              {showComputer && <td className="px-2 py-1">{a.computer ?? a.endpointId}</td>}
              <td className="px-2 py-1">{a.attempt > 0 ? `#${a.attempt}` : '—'}</td>
              <td className="px-2 py-1"><AttemptBadge state={a.state} /></td>
              <td className="px-2 py-1">{a.message}{a.verifyBy && a.state === 'verifying' && <span className="block text-muted-foreground">Verification window ends {formatDate(a.verifyBy)}</span>}
                {a.jobId && <span className="block text-muted-foreground">Plan <code>{a.jobId}</code></span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </ScrollRegion>
  );
}

/** The alert detail's section. Draws nothing when no rule has looked at this alert. */
export function AlertRemediationAttempts({ alertId }: { alertId: string }) {
  const { data } = useQuery({
    queryKey: ['alert-remediation', alertId],
    queryFn: () => remediationApi.forAlert(alertId).then((r) => (r.data.data as { attempts: AttemptRow[] }).attempts),
    retry: false,
    refetchInterval: 20_000,
  });
  if (!data || data.length === 0) return null;
  return (
    <div data-testid="alert-remediation">
      <div className="mb-1 text-xs font-medium text-muted-foreground">Automatic remediation</div>
      <AttemptsTable rows={data} showRule />
      <p className="mt-1 text-xs text-muted-foreground">An attempt counts as working only when the monitor clears the alert afterwards, never because the action finished.</p>
    </div>
  );
}
