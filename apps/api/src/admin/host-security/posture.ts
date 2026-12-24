/**
 * Server security posture (0.74): findings and the score on Security → Server security
 * → Overview. Pure: it imports only the pure parsers' types.
 *
 * A finding is one check with a status, a severity, the evidence it was
 * decided on, when that evidence was read, and what to do about it. The rule
 * that matters most here: a check whose source could not be read is
 * `unknown`, and unknown is never counted as passing — it lowers the
 * coverage, not the score, and the page shows it as Unknown in its own
 * colour. Before 0.74 the page painted an unreadable fail2ban, an unparsed
 * apt answer and an ESLint run that linted nothing as green.
 */

export type FindingStatus = 'pass' | 'fail' | 'unknown' | 'info';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Area = 'host' | 'network' | 'web' | 'portal' | 'process';

export interface Finding {
  id: string;
  area: Area;
  title: string;
  status: FindingStatus;
  /** What a failure costs. A passing or unknown check keeps the severity it would have. */
  severity: Severity;
  /** What was read, in one line. Plain text; the page never renders it as HTML. */
  evidence: string;
  /** When the evidence was read (ISO). */
  checkedAt: string;
  /** What to do, in one line, when it is not passing. */
  fix?: string;
  /** A console page that holds the setting, when there is one. */
  link?: string;
  /**
   * The facts the check was decided on, for its fingerprint (acceptance.ts).
   * Never the wording or the time it was read. Not sent to the page.
   */
  basis?: unknown;
  /** sha256 of id, status and basis (0.75.1): what an acceptance is bound to. */
  fingerprint?: string;
  /** Whether a Platform Admin may accept it, and if not, why not. */
  acceptable?: boolean;
  notAcceptableWhy?: string;
  /** Set when an acceptance holds against this reading (0.75.1). The status is unchanged. */
  acceptance?: FindingAcceptance;
}

export interface FindingAcceptance {
  id: string;
  reason: string;
  acceptedAt: string;
  acceptedBy: string | null;
  expiresAt: string | null;
  /** The evidence as it read when it was accepted. */
  evidence: string;
}

export const SEVERITY_WEIGHT: Record<Severity, number> = { critical: 25, high: 12, medium: 6, low: 2, info: 0 };

export interface Score {
  /** 0–100 over the checks that could be decided, or null when none could. */
  score: number | null;
  grade: 'good' | 'fair' | 'poor' | 'unknown';
  /**
   * fail and unknown count only findings nobody accepted; `accepted` counts
   * the accepted ones (fail or unknown underneath), never as pass (0.75.1).
   */
  counts: Record<FindingStatus | 'accepted', number>;
  failing: Record<Severity, number>;
  /** Decided checks over all scored checks: how much of the score is evidence. */
  coverage: number;
}

/**
 * 100 minus the weight of every failing check, over the checks that were
 * decided. Unknown checks are excluded from the score and reported through
 * `coverage`, so an unreadable source can neither raise nor hide the score.
 * Any failing critical caps the grade at poor.
 *
 * An accepted finding (0.75.1) carries no penalty and is counted as
 * `accepted`, not as fail or unknown. Coverage is unchanged by acceptance: an
 * accepted unknown was still not read, so it stays outside `decided`.
 */
export function scoreOf(findings: Finding[]): Score {
  const counts: Record<FindingStatus | 'accepted', number> = { pass: 0, fail: 0, unknown: 0, info: 0, accepted: 0 };
  const failing: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let penalty = 0, acceptedFail = 0, acceptedUnknown = 0;
  for (const f of findings) {
    if (f.acceptance && (f.status === 'fail' || f.status === 'unknown')) {
      counts.accepted++;
      if (f.status === 'fail') acceptedFail++; else acceptedUnknown++;
      continue;
    }
    counts[f.status]++;
    if (f.status === 'fail') { failing[f.severity]++; penalty += SEVERITY_WEIGHT[f.severity]; }
  }
  const scored = counts.pass + counts.fail + counts.unknown + acceptedFail + acceptedUnknown;
  const decided = counts.pass + counts.fail + acceptedFail;
  const coverage = scored ? Math.round((decided / scored) * 100) : 0;
  if (!decided) return { score: null, grade: 'unknown', counts, failing, coverage };
  const score = Math.max(0, 100 - penalty);
  const grade = failing.critical > 0 || score < 60 ? 'poor' : score < 85 || failing.high > 0 ? 'fair' : 'good';
  return { score, grade, counts, failing, coverage };
}

/**
 * Every process switch that turns off a background job, and what it costs in
 * production. §84 checks this list holds every `*_SWEEP` / `*_SEALER` the API
 * reads (found from the source, as §44 does for the browser suite), so a
 * new sweep cannot be switched off unseen.
 */
export const OFF_SWITCHES: ReadonlyArray<{ name: string; severity: Severity; cost: string }> = [
  { name: 'STALE_SWEEP', severity: 'critical', cost: 'No computer is ever marked offline again.' },
  { name: 'SSO_SESSION_SWEEP', severity: 'critical', cost: 'A session ended at the identity provider without back-channel logout never ends here.' },
  { name: 'TERMINAL_SWEEP', severity: 'high', cost: 'A terminal or file transfer nobody is reading is not ended at its idle, stall or 60-minute limit (it ends when next read, polled or written), opt-in transcripts are never pruned, and a finished download\'s chunks stay until it is read.' },
  { name: 'AUDIT_SEALER', severity: 'critical', cost: 'New audit entries are not sealed into the tamper-evident chain or exported.' },
  { name: 'MONITOR_SWEEP', severity: 'high', cost: 'Alerts are not raised, resolved, notified or ticketed, and quality rules do not expire.' },
  // 0.270 (§273): basic network monitors.
  { name: 'NETWORK_MONITOR_SWEEP', severity: 'high', cost: 'No network monitor is ever checked again, so a switch, printer or web site that stops answering raises nothing.' },
  { name: 'SNAPSHOT_SWEEP', severity: 'medium', cost: 'Automatic Processes, Services and Network snapshots stop.' },
  { name: 'SECURITY_SWEEP', severity: 'medium', cost: 'The daily security checks stop, so every security finding goes stale and reads as unknown (Run on the Diagnostics tab still works).' },
  { name: 'SCORE_SWEEP', severity: 'low', cost: 'Daily security and health score rows are not written, so the device\'s score trend has gaps (the live scores still work).' },
  { name: 'VULN_FEED_SWEEP', severity: 'low', cost: 'The CISA KEV and FIRST EPSS feeds a Platform Admin switched on are not fetched, so their data ages and is shown as stale (exposure from Windows Update still works).' },
  { name: 'SECURITY_WEBHOOK_SWEEP', severity: 'low', cost: 'Security webhooks are not sent: queued events wait, and expire after 72 hours (the read API still answers).' },
  { name: 'ROTATE_AFTER_USE_SWEEP', severity: 'medium', cost: 'A handed-out permanent RustDesk password is never rotated automatically, whatever the remote access policy says, so it keeps working until someone rotates it.' },
  { name: 'SECURITY_POLICY_SWEEP', severity: 'low', cost: 'Scheduled security policy assignments are not recorded as started or expired (whether one is in force is still decided from its dates on every read).' },
  { name: 'RETENTION_SWEEP', severity: 'medium', cost: 'Old command, diagnostic and history rows are never pruned.' },
  { name: 'CHAT_RETENTION_SWEEP', severity: 'medium', cost: 'Finished chats and their files are never pruned.' },
  { name: 'SESSION_RECORDING_SWEEP', severity: 'medium', cost: 'Session recordings are never deleted at the end of their retention, and a recording whose computer went silent is never closed as incomplete (0.262).' },
  { name: 'SCRIPT_OUTPUT_SWEEP', severity: 'medium', cost: 'Script output is kept past its 90 days.' },
  { name: 'PATCH_POLICY_SWEEP', severity: 'medium', cost: 'Patch policies stop proposing rings and company-wide revisions.' },
  { name: 'AUTOMATION_SWEEP', severity: 'medium', cost: 'Automation schedules never run.' },
  // 0.264 (§267).
  { name: 'THIRD_PARTY_SWEEP', severity: 'low', cost: 'Automatic third-party updates are never requested, and "available since" stops being recorded for new versions (a person can still request each update).' },
  { name: 'RESTART_WINDOW_SWEEP', severity: 'medium', cost: 'Restart windows never restart anything.' },
  { name: 'INTEGRATION_REQUEST_SWEEP', severity: 'low', cost: 'Diagnostic and fix requests from a paired application never move past their first state, so no progress event follows them.' },
  { name: 'ACTION_RETRY_SWEEP', severity: 'low', cost: 'Actions approved with retries are not retried after a passing failure.' },
  { name: 'LOCAL_ADMIN_SWEEP', severity: 'medium', cost: 'Local administrator passwords are never rotated on their schedule or after a reveal: a revealed password keeps working until someone rotates it.' },
  { name: 'CLIENT_UPDATE_SWEEP', severity: 'medium', cost: 'Scheduled RustDesk client updates never queue.' },
  { name: 'REPORT_SCHEDULE_SWEEP', severity: 'low', cost: 'Scheduled reports are not sent.' },
  // 0.283 (§290): a step of the monitoring sweep.
  // 0.285 (§292): a step of the monitoring sweep.
  { name: 'INVENTORY_SNAPSHOT_SWEEP', severity: 'medium', cost: 'No daily inventory snapshot is taken: the device-count history and the evidence another system reconciles against through the public API stop at the last one (a snapshot taken on demand in Reports → Inventory counts still works).' },
  { name: 'DEVICE_DUPLICATE_SWEEP', severity: 'low', cost: 'Possible duplicate devices (one machine re-installed and enrolled again) are no longer suggested, so a re-imaged machine can stay counted twice until someone notices (Run a scan on the review page still works).' },
  { name: 'TRAY_SWEEP', severity: 'low', cost: 'Expired /assist codes and sessions are not deleted, and stuck self-help runs are never closed.' },
  { name: 'AUTO_MIGRATION_SWEEP', severity: 'low', cost: 'Automatic migration to the signed agent stops.' },
  { name: 'METRIC_SWEEP', severity: 'low', cost: 'Metric history is not rolled up or pruned (recording continues).' },
  { name: 'WINGET_INDEX_SWEEP', severity: 'low', cost: 'The winget catalog index is not refreshed.' },
  { name: 'WARRANTY_SWEEP', severity: 'low', cost: 'Warranty dates are not looked up.' },
  { name: 'MDM_SWEEP', severity: 'low', cost: 'Mobile devices are not read from their MDM provider: inventory, compliance and command history stop updating, and unfinished commands are not expired.' },
  { name: 'CONNECT_SYNC_SWEEP', severity: 'high', cost: 'Agit8or Connect stops synchronizing: nothing queued is delivered, received changes are still applied, but no retry, reconciliation, catch-up or Sync Now runs and the queue only grows to its cap.' },
  { name: 'BACKUP_SYNC_SWEEP', severity: 'low', cost: 'Backup providers that Rem0te reads are not read (a St0r push still arrives).' },
  { name: 'AGENT_AUTO_UPDATE', severity: 'medium', cost: 'Outdated agents are never handed an update (a test switch; the setting belongs in Patching → Client updates).' },
  { name: 'SNAPSHOT_QUIET', severity: 'low', cost: 'Every heartbeat reads the snapshot schedule again (about three transactions each, for nothing).' },
];

/** The switches that are exactly 'off' in this process. */
export function offSwitches(env: Record<string, string | undefined>): typeof OFF_SWITCHES[number][] {
  return OFF_SWITCHES.filter((s) => env[s.name] === 'off');
}

/** NODE_ENV=test lets loopback test endpoints through (testLoopbackAllowed) and a fixture stand in for this host. */
export function nodeEnvFinding(env: Record<string, string | undefined>, checkedAt: string): Finding {
  const v = env.NODE_ENV ?? '(unset)';
  const test = v === 'test';
  return {
    id: 'process.node_env', area: 'process', title: 'API runs in production mode', checkedAt,
    status: v === 'production' ? 'pass' : 'fail', severity: test ? 'critical' : 'medium',
    evidence: `NODE_ENV=${v}`,
    fix: test ? 'NODE_ENV=test admits loopback test endpoints for AI, warranty and host checks. Set NODE_ENV=production in /etc/reboot-remote/api.env and restart the API.'
      : 'Set NODE_ENV=production in /etc/reboot-remote/api.env and restart the API.',
  };
}
