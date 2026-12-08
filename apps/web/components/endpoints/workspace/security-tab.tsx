'use client';

import { useState, type ReactNode } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { endpointsApi } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { AcceptRiskDialog, type ExceptableFinding } from '@/components/security/accept-risk-dialog';
import { exceptedLabel, type HeldException } from '@/lib/security-exceptions';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { HistoryChart, type HistoryGap, type HistorySeries } from '@/components/common/history-chart';
import { ago } from './device-model';
import { DeviceVulnerabilitiesCard } from './vulnerabilities-card';
import { ScoreBandHistoryCard } from './band-history-card';
import { KevExposureHistoryCard } from './kev-history-card';
import { DeviceSecurityPolicyCard } from './security-policy-card';
import { AUTHORITY_TEXT, AUTHORITY_TONE, isExternal, type Authority } from '@/lib/security-policies';

/**
 * Security (0.122, sec.scores; docs/security-scores.md): the device's Security
 * Posture and Endpoint Health scores, its security findings by category, and
 * a 90-day trend of both scores.
 *
 * Display only. The scores are the server's (GET /endpoints/:id/security-score,
 * computed by security-center/scores.ts); this tab never recomputes one. A
 * score of null is "Not enough evidence", never a number, and a day with no
 * daily row is a gap in the trend, never a value carried across.
 *
 * 0.124 (sec.exceptions): a failing finding may carry an exception. It keeps
 * its real status and shows "Excepted until …" beside it, never Pass. Accept
 * risk… is drawn only when the server says this person may (canConfigure)
 * and the control is exceptable; the server checks both again.
 *
 * 0.127 (sec.policy-engine): a Security policy card, the device's effective
 * policy in audit mode, for someone with security:view.
 *
 * 0.125 (sec.vulnerabilities): a Vulnerabilities card, the CVEs this device's
 * pending updates name (vulnerabilities-card.tsx).
 *
 * 0.128 (sec.policy-authority): a finding whose setting another authority
 * manages says so ("Managed by Group Policy"). Display only.
 *
 * 0.136 (sec.score-band-history-view): a Score band changes card under the
 * trends (band-history-card.tsx), each move in words.
 */

type Band = 'excellent' | 'good' | 'needs_attention' | 'poor' | 'critical';
type Confidence = 'high' | 'medium' | 'low';
interface Summary {
  score: number | null; band: Band | null; label: string; coverage: number | null; oldestAt: string | null;
  confidence: Confidence; confidenceReason: string; reason: string;
}
interface Posture extends Summary {
  capped: boolean; criticalFailures: string[];
  categories: { category: string; weight: number; score: number | null; decided: number; applicable: number }[];
  counts: Record<string, number>;
}
interface HealthInput { input: string; label: string; weight: number; applicable: boolean; present: boolean; stale: boolean; score: number | null; at: string | null; detail: string }
interface Health extends Summary { inputs: HealthInput[] }
interface DailyRow { day: string; postureScore: number | null; healthScore: number | null }
interface ScoreView {
  supported: boolean; computedAt: string; posture: Posture; health: Health;
  history: { days: number; from: string; to: string; rows: DailyRow[] };
}
interface Finding {
  controlId: string; category: string; severity: 'low' | 'medium' | 'high' | 'critical'; critical: boolean; title: string; fix: string;
  status: 'pass' | 'fail' | 'unknown' | 'not_applicable'; stale: boolean; reason: 'not_checked' | 'stale' | null;
  stored: { id: string; status: string; evidence: string; checkedAt: string; managedBy: string | null } | null;
  exceptable: boolean; notExceptableWhy: string | null; exception: HeldException | null;
  /** 0.128 (§121): who manages the setting on the device; stale or missing is unknown, never none. */
  authority?: Authority; authorityUndetectable?: string | null;
}
interface FindingsView { supported: boolean; source?: 'diagnostics' | 'inventory' | null; canConfigure: boolean; canWiden: boolean; excepted: number; findings: Finding[] }

const CATEGORY_LABEL: Record<string, string> = {
  identity: 'Identity and accounts', endpoint_protection: 'Antivirus and protection', patching: 'Patching', network: 'Network',
  encryption: 'Encryption', hardening: 'Hardening', logging: 'Logging', application: 'Applications', configuration: 'Configuration',
};
const BAND_TONE: Record<Band, Tone> = { excellent: 'success', good: 'success', needs_attention: 'warning', poor: 'warning', critical: 'critical' };
const CONFIDENCE_LABEL: Record<Confidence, string> = { high: 'High confidence', medium: 'Medium confidence', low: 'Low confidence' };
const CONFIDENCE_TONE: Record<Confidence, Tone> = { high: 'success', medium: 'info', low: 'unknown' };
const pct = (x: number | null) => (x === null ? '—' : `${Math.round(x * 100)}%`);

function ScoreCard({ title, about, s, testId, extra }: { title: string; about: string; s: Summary; testId: string; extra?: ReactNode }) {
  return (
    <Card data-testid={testId}>
      <CardHeader className="pb-2">
        <CardTitle className="text-base">{title}</CardTitle>
        <p className="text-xs text-muted-foreground">{about}</p>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex flex-wrap items-center gap-3">
          <span className="text-3xl font-semibold tabular-nums" data-testid={`${testId}-value`}>
            {s.score === null ? '—' : s.score}
            {s.score !== null && <span className="text-sm font-normal text-muted-foreground"> / 100</span>}
          </span>
          <StatusBadge tone={s.band ? BAND_TONE[s.band] : 'unknown'} label={s.label} data-testid={`${testId}-band`} />
          <StatusBadge tone={CONFIDENCE_TONE[s.confidence]} label={CONFIDENCE_LABEL[s.confidence]} />
        </div>
        <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-sm">
          <dt className="text-muted-foreground">Coverage</dt>
          <dd className="tabular-nums">{pct(s.coverage)}</dd>
          <dt className="text-muted-foreground">Oldest evidence</dt>
          <dd>{s.oldestAt ? ago(s.oldestAt) : 'none counted'}</dd>
        </dl>
        <p className="text-sm">{s.reason}</p>
        <p className="text-xs text-muted-foreground">{s.confidenceReason}</p>
        {extra}
      </CardContent>
    </Card>
  );
}

/** Daily rows as a chart series: one point per UTC day, a gap for every run of days with no row. */
function trendSeries(h: ScoreView['history'], pick: (r: DailyRow) => number | null): HistorySeries {
  const DAY = 86_400_000;
  const from = Date.parse(h.from), to = Date.parse(h.to);
  const byDay = new Map(h.rows.map((r) => [Date.parse(`${r.day}T00:00:00Z`), r]));
  const t: number[] = [], v: (number | null)[] = [];
  const gaps: HistoryGap[] = [];
  let gapFrom: number | null = null;
  for (let d = from; d < to; d += DAY) {
    const r = byDay.get(d);
    if (r) {
      if (gapFrom !== null) { gaps.push({ from: new Date(gapFrom).toISOString(), to: new Date(d).toISOString() }); gapFrom = null; }
      t.push(d); v.push(pick(r));
    } else if (gapFrom === null) gapFrom = d;
  }
  if (gapFrom !== null) gaps.push({ from: new Date(gapFrom).toISOString(), to: new Date(to).toISOString() });
  return { t, v, gaps, from, to, bucketMs: DAY, maxGapMs: DAY };
}

function findingTone(f: Finding): Tone {
  if (f.status === 'pass') return 'success';
  if (f.status === 'fail') return f.critical || f.severity === 'critical' ? 'critical' : 'warning';
  if (f.status === 'not_applicable') return 'neutral';
  return 'unknown';
}
const STATUS_WORD: Record<Finding['status'], string> = { pass: 'Pass', fail: 'Fail', unknown: 'Unknown', not_applicable: 'Not applicable' };
const SEVERITY_WORD: Record<Finding['severity'], string> = { low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical' };

function FindingsList({ view, posture, onAccept }: { view: FindingsView; posture: Posture | undefined; onAccept: (f: Finding) => void }) {
  const cats = Object.keys(CATEGORY_LABEL).filter((c) => view.findings.some((f) => f.category === c));
  return (
    <div className="space-y-4" data-testid="security-findings">
      {cats.map((c) => {
        const list = view.findings.filter((f) => f.category === c);
        const cs = posture?.categories.find((x) => x.category === c);
        return (
          <section key={c} aria-labelledby={`sec-cat-${c}`} data-category={c}>
            <div className="mb-2 flex flex-wrap items-baseline justify-between gap-2">
              <h3 id={`sec-cat-${c}`} className="text-sm font-semibold">{CATEGORY_LABEL[c]}</h3>
              <span className="text-xs text-muted-foreground tabular-nums">
                {cs ? (cs.score === null ? `nothing decided (weight ${cs.weight})` : `${Math.round(cs.score)} / 100 over ${cs.decided} of ${cs.applicable} decided (weight ${cs.weight})`) : ''}
              </span>
            </div>
            <ul className="divide-y rounded-md border">
              {list.map((f) => (
                <li key={f.controlId} className="space-y-1 p-3" data-control={f.controlId} data-status={f.status}>
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge tone={findingTone(f)} label={STATUS_WORD[f.status]} />
                    <span className="text-sm font-medium">{f.title}</span>
                    <StatusBadge tone="neutral" label={`${SEVERITY_WORD[f.severity]}${f.critical ? ', critical control' : ''}`} />
                    {f.stale && <StatusBadge tone="unknown" label="Stale" data-testid="finding-stale" />}
                    {isExternal(f.authority) && <StatusBadge tone={AUTHORITY_TONE[f.authority!]} label={AUTHORITY_TEXT[f.authority!]} data-testid="finding-authority" data-authority={f.authority} />}
                    {f.exception && <StatusBadge tone="info" label={exceptedLabel(f.exception)} data-testid="finding-excepted" />}
                    {view.canConfigure && f.status === 'fail' && f.exceptable && !f.exception && f.stored && (
                      <Button size="sm" variant="outline" className="ml-auto h-7 px-2 text-xs" onClick={() => onAccept(f)} data-testid={`accept-risk-${f.controlId}`}>Accept risk…</Button>
                    )}
                  </div>
                  {f.stored ? (
                    <p className="text-sm text-muted-foreground">
                      {f.stored.evidence}
                      {!isExternal(f.authority) && f.stored.managedBy ? ` Set by ${f.stored.managedBy === 'mdm' ? 'an MDM' : 'Group Policy'}.` : ''}
                      {' '}<span>Checked {ago(f.stored.checkedAt)}{f.stale ? `; it said ${f.stored.status.replace('_', ' ')}, which is too old to count` : ''}.</span>
                    </p>
                  ) : (
                    <p className="text-sm text-muted-foreground">{view.source === 'inventory'
                      ? 'Not reported yet. The agent sends these with its inventory every six hours (agent 0.126.0 or later).'
                      : 'Not checked yet. Run all security checks from the Diagnostics tab.'}</p>
                  )}
                  {f.status === 'fail' && <p className="text-sm">{f.fix}</p>}
                  {f.exception && <p className="text-xs text-muted-foreground">An exception holds ({f.exception.scopeKind === 'endpoint' ? 'this device' : f.exception.scopeKind === 'group' ? 'a device group' : 'the whole customer'}): this failure is not counted against the posture score, and not as passing either.</p>}
                  {view.canConfigure && f.status === 'fail' && !f.exceptable && f.notExceptableWhy && (
                    <p className="text-xs text-muted-foreground" data-testid={`not-exceptable-${f.controlId}`}><span className="font-medium">Cannot be excepted:</span> {f.notExceptableWhy}</p>
                  )}
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </div>
  );
}

export function DeviceSecurityTab({ endpointId, deviceName, groups }: { endpointId: string; deviceName?: string; groups?: { id: string; name: string }[] }) {
  const qc = useQueryClient();
  const [accepting, setAccepting] = useState<ExceptableFinding | null>(null);
  const score = useQuery<ScoreView>({
    queryKey: ['endpoint-security-score', endpointId],
    queryFn: () => endpointsApi.securityScore(endpointId).then((r) => r.data?.data),
  });
  const findings = useQuery<FindingsView>({
    queryKey: ['endpoint-security-findings', endpointId],
    queryFn: () => endpointsApi.securityFindings(endpointId).then((r) => r.data?.data),
  });
  const d = score.data;

  return (
    <div className="space-y-4" data-testid="security-tab">
      {score.isError && <p className="text-sm text-destructive">Could not load the scores for this device.</p>}
      {!d && !score.isError && <p className="text-sm text-muted-foreground">Loading…</p>}
      {d && (
        <>
          <div className="grid gap-4 lg:grid-cols-2">
            <ScoreCard
              title="Security posture" testId="score-posture" s={d.posture}
              about="How this device’s security controls judge, by category, weighted by severity. Unknown and stale controls count neither way."
              extra={!d.supported ? <p className="text-sm text-muted-foreground">Security controls are assessed on Windows, macOS and Linux; this platform has none yet.</p>
                : (d.posture.counts.excepted ?? 0) > 0 ? <p className="text-sm text-muted-foreground" data-testid="score-posture-excepted">{d.posture.counts.excepted} excepted control{d.posture.counts.excepted === 1 ? '' : 's'}: counted apart, neither passed nor failed.</p> : undefined}
            />
            <ScoreCard
              title="Device health" testId="score-health" s={d.health}
              about="Reporting, disk, load, agent version, watched services, restarts and crashes. A fact that is not stored lowers coverage, never the score."
              extra={(
                <ul className="space-y-1 border-t pt-2 text-sm" aria-label="Health inputs">
                  {d.health.inputs.filter((x) => x.applicable).map((x) => (
                    <li key={x.input} className="flex flex-wrap items-baseline gap-x-2" data-input={x.input}>
                      <span className="font-medium">{x.label}:</span>
                      <span className={x.present ? '' : 'text-muted-foreground'}>{x.present ? `${x.score} / 100. ${x.detail}` : `Not counted. ${x.detail}`}</span>
                    </li>
                  ))}
                </ul>
              )}
            />
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            {([['Security posture, 90 days', 'trend-posture', (r: DailyRow) => r.postureScore], ['Device health, 90 days', 'trend-health', (r: DailyRow) => r.healthScore]] as const).map(([t, id, pick]) => (
              <Card key={id} data-testid={id}>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm">{t}</CardTitle>
                  <p className="text-xs text-muted-foreground">One point a day (UTC). A day with no snapshot is a gap; a day without enough evidence breaks the line.</p>
                </CardHeader>
                <CardContent className="pb-4">
                  <HistoryChart s={trendSeries(d.history, pick)} label={t} unit="" gapNote="No daily snapshot that day" testId={`${id}-chart`} />
                </CardContent>
              </Card>
            ))}
          </div>
          <ScoreBandHistoryCard endpointId={endpointId} />
        </>
      )}

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">Security findings</CardTitle>
          <p className="text-xs text-muted-foreground">Each control’s stored judgement and the evidence it was made on. A finding older than four days is stale and counts as unknown.</p>
        </CardHeader>
        <CardContent>
          {findings.isError && <p className="text-sm text-destructive">Could not load the findings for this device.</p>}
          {!findings.data && !findings.isError && <p className="text-sm text-muted-foreground">Loading…</p>}
          {findings.data && !findings.data.supported && <p className="text-sm text-muted-foreground">No security controls are assessed on this platform yet.</p>}
          {findings.data?.supported && (
            <FindingsList view={findings.data} posture={d?.posture}
              onAccept={(f) => setAccepting({ id: f.stored!.id, title: f.title, evidence: f.stored!.evidence, device: deviceName ?? 'this device' })} />
          )}
        </CardContent>
      </Card>
      <DeviceSecurityPolicyCard endpointId={endpointId} />
      <DeviceVulnerabilitiesCard endpointId={endpointId} />
      <KevExposureHistoryCard endpointId={endpointId} />
      <AcceptRiskDialog finding={accepting} groups={groups} canWiden={!!findings.data?.canWiden} onClose={() => setAccepting(null)}
        onDone={() => {
          setAccepting(null);
          qc.invalidateQueries({ queryKey: ['endpoint-security-findings', endpointId] });
          qc.invalidateQueries({ queryKey: ['endpoint-security-score', endpointId] });
        }} />
    </div>
  );
}
