'use client';

import { useId } from 'react';
import { StatusBadge } from '@/components/common/status-badge';

/**
 * 0.281 (mon.alert-evidence, §288): what the monitor measured, and how the
 * alert ended. The server's words and figures (monitoring/evidence.ts); this
 * only lays them out. Freshness is the server's, as of when the page loaded:
 * a reading past its source's window says "stale" in words, never by fading.
 */

export type AlertEvidenceView = {
  metric: string; value: number | null; threshold: number | null;
  unit: 'percent' | 'bytes' | 'gigabytes' | 'days' | 'hours' | 'minutes' | 'count' | 'ms' | 'state';
  subject: string | null; observed_at: string; source: string;
  freshness: 'fresh' | 'stale'; stale_after: string; freshnessNow: 'fresh' | 'stale';
};
export type AlertRecoveryView = { observed_at: string; value: number | null; by: 'monitor' | 'person'; basis: 'reading' | 'condition_gone' | 'person' };

const METRIC: Record<string, string> = {
  'offline.minutes': 'Minutes without a report', 'disk.free_percent': 'Free space', 'cpu.load_percent': 'Processor load',
  'memory.used_percent': 'Memory in use', 'service.running': 'Service running', 'events.matched': 'Matching events',
  'restart.pending_hours': 'Hours a restart has been pending', 'agent.silent_minutes': 'Minutes the agent has been silent',
  'volume.free_percent': 'Free space', 'uptime.days': 'Days since the last restart', 'updates.oldest_outstanding_days': 'Days the oldest update has waited',
  'updates.failed': 'Failed update installs', 'warranty.days_left': 'Days of warranty left', 'backup.hours_since_success': 'Hours since a successful backup',
  'backup.failed_in_a_row': 'Backups failed in a row', 'restore_drill.passed': 'Newest restore drill passed', 'backup.recovery_point_age_minutes': 'Age of the newest recovery point (minutes)',
  'security_policy.compliant': 'Compliant with the policy', 'security_policy.computers_not_compliant': 'Devices not compliant',
  'rotation.hours_since_staged': 'Hours since the rotation was staged', 'volume.days_to_full': 'Days until full (forecast)',
  'site.offline_percent': 'Devices offline', 'network.check_failures': 'Failed checks in a row',
};
const SOURCE: Record<string, string> = {
  heartbeat: 'the agent’s heartbeat', monitor_report: 'the agent’s monitor report', server_sweep: 'the server noticing silence', inventory: 'the inventory pass',
  patch_scan: 'the signed agent’s patch scan', deployment_results: 'Rem0te’s update-install results', warranty_record: 'the stored warranty date',
  backup_provider: 'the backup provider’s report', security_score: 'the security score sweep', rotation_record: 'the server’s rotation record',
  disk_history: 'the stored volume history', network_check: 'a network check',
};
const BASIS: Record<AlertRecoveryView['basis'], string> = {
  reading: 'the monitor read normal again', condition_gone: 'the condition no longer applies (nothing was measured)', person: 'a person resolved it (nothing was measured)',
};

const fmt = (d: string) => new Date(d).toLocaleString();
function show(v: number | null, unit: AlertEvidenceView['unit']): string {
  if (v === null) return 'not known';
  if (unit === 'state') return v >= 1 ? 'yes' : 'no';
  if (unit === 'percent') return `${v}%`;
  if (unit === 'count') return String(v);
  return `${v} ${unit}`;
}

export function AlertEvidencePanel({ evidence, recovery }: { evidence: AlertEvidenceView | null | undefined; recovery: AlertRecoveryView | null | undefined }) {
  const hid = useId();
  if (!evidence && !recovery) return null;
  return (
    <section aria-labelledby={hid} className="rounded-md border bg-background p-2 text-xs" data-testid="alert-evidence">
      <div id={hid} className="mb-1 text-xs font-medium text-foreground">What the monitor measured</div>
      {evidence && (
        <dl className="grid min-w-0 gap-x-4 gap-y-1 md:grid-cols-[max-content_minmax(0,1fr)]">
          <dt className="text-muted-foreground">{METRIC[evidence.metric] ?? evidence.metric}</dt>
          <dd data-testid="alert-evidence-value">{show(evidence.value, evidence.unit)}{evidence.threshold !== null && <span className="text-muted-foreground"> (line: {show(evidence.threshold, evidence.unit)})</span>}</dd>
          {evidence.subject && <><dt className="text-muted-foreground">About</dt><dd className="min-w-0 [overflow-wrap:anywhere]" data-testid="alert-evidence-subject">{evidence.subject}</dd></>}
          <dt className="text-muted-foreground">Observed</dt>
          <dd className="flex flex-wrap items-center gap-2">
            <span data-testid="alert-evidence-observed">{fmt(evidence.observed_at)}, from {SOURCE[evidence.source] ?? evidence.source}</span>
            {evidence.freshnessNow === 'fresh'
              ? <StatusBadge tone="success" label="current" data-testid="alert-evidence-fresh" />
              : <StatusBadge tone="unknown" label={`stale since ${fmt(evidence.stale_after)}`} data-testid="alert-evidence-fresh" title="This reading is older than its source's window: it shows the condition as it was then." />}
          </dd>
        </dl>
      )}
      {recovery && (
        <p className="mt-1" data-testid="alert-recovery">
          <span className="text-muted-foreground">Recovery: </span>
          <StatusBadge tone={recovery.basis === 'reading' ? 'success' : 'neutral'} label={recovery.by === 'person' ? 'by a person' : 'by the monitor'} />{' '}
          {fmt(recovery.observed_at)}: {BASIS[recovery.basis]}
          {recovery.value !== null && evidence && <> ({METRIC[evidence.metric] ?? evidence.metric}: {show(recovery.value, evidence.unit)})</>}
        </p>
      )}
    </section>
  );
}
