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
import { ThirdPartyVulnerabilitiesCard } from './third-party-vulns-card';
import { AppLifecycleCard } from './app-lifecycle-card';
import { RemediationRequestsCard } from './remediation-requests-card';
import { DeviceSecurityPolicyCard } from './security-policy-card';
import { SecurityShareCard } from './security-share-card';
import { TicketLinksCard } from './ticket-links-card';
import { DeviceControlReportCard, type DeviceControlView } from './device-control-report-card';
import { RemovableStorageCard } from './removable-storage-card';
import { AppControlCard } from './app-control-card';
import { AntivirusProductsCard, type AntivirusProductsView } from './antivirus-products-card';
import { LocalAdminCard } from './local-admin-card';
import { AUTHORITY_TEXT, AUTHORITY_TONE, SIGNAL_TEXT, isExternal, type Authority, type ManagementSignals } from '@/lib/security-policies';
import { FindingKindLines } from '@/components/security/finding-kind-lines';
import { SCORE_ABOUT, SCORE_NAMES, SCORES_APART } from '@/lib/score-names';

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
 *
 * 0.149 (sec.api-remediation-request): fix requests a PSA made through the
 * public API, above the findings, for someone with security:configure and
 * only while one is open (remediation-requests-card.tsx). Read and dismiss
 * only.
 *
 * 0.243 (sec.device-control): a Device control card under the findings, the
 * removable-storage and application-control report (device-control-report-card.tsx).
 * Reported only.
 *
 * 0.269 (sec.application-control, §272): an Application control card under it
 * (app-control-card.tsx): AppLocker applied in audit mode, reviewed and
 * enforced through approved actions.
 */

type Band = 'excellent' | 'good' | 'needs_attention' | 'poor' | 'critical';
type Confidence = 'high' | 'medium' | 'low';
interface Summary {
  score: number | null; band: Band | null; label: string; coverage: number | null; oldestAt: string | null;
  confidence: Confidence; confidenceReason: string; reason: string;
}
interface Posture extends Summary {
  capped: boolean; criticalFailures: string[]; criticalCap?: number;
  categories: { category: string; weight: number; score: number | null; decided: number; applicable: number }[];
  counts: Record<string, number>;
}
interface HealthInput { input: string; label: string; weight: number; applicable: boolean; present: boolean; stale: boolean; score: number | null; at: string | null; detail: string }
/** 0.141: `notIncluded` lists the inputs this reader may not see (backups, alerts); `readerInputs` those that counted. */
interface Health extends Summary { inputs: (HealthInput & { reader?: boolean })[]; readerInputs?: string[]; notIncluded?: string[] }
interface DailyRow { day: string; postureScore: number | null; healthScore: number | null; weights?: { revision: number | null; isDefault: boolean } | null }
/** 0.141 (sec.score-weights): the weights the posture score was computed with. */
interface WeightsUsed { source: 'default' | 'customer'; revision: number | null; isDefault: boolean; criticalCap: number }
/** 0.141 (sec.vuln-score): the KEV exposure factor, or why it is not one. */
interface VulnFactorView { state: 'not_a_factor' | 'pass' | 'fail' | 'unknown' | 'unsupported'; kevCves: number; detail: string }
interface ScoreView {
  supported: boolean; computedAt: string; posture: Posture; health: Health;
  storedHealth?: { score: number | null; label: string };
  weights?: WeightsUsed; vulnerability?: VulnFactorView;
  history: { days: number; from: string; to: string; rows: DailyRow[] };
}
const READER_NEEDS: Record<string, string> = { backups: 'Backups count only for someone who may view backups', alerts: 'Open alerts count only for someone who may view alerts' };
const VULN_TONE: Record<VulnFactorView['state'], Tone> = { not_a_factor: 'unknown', pass: 'success', fail: 'critical', unknown: 'unknown', unsupported: 'unknown' };
const VULN_LABEL: Record<VulnFactorView['state'], string> = { not_a_factor: 'Not a factor', pass: 'None known exploited', fail: 'Known exploited', unknown: 'Unknown', unsupported: 'Not assessed' };

/** Which weights a history's rows were scored with, in words: shown only when they changed inside the window. */
function weightsChangeNote(rows: DailyRow[]): string | null {
  const keys = new Set(rows.map((r) => (r.weights ? (r.weights.isDefault ? 'default' : `r${r.weights.revision ?? '?'}`) : 'unknown')));
  return keys.size > 1 ? 'The score weights changed inside this window: each day keeps the score its own weights gave, and is never recomputed.' : null;
}
interface Finding {
  controlId: string; category: string; severity: 'low' | 'medium' | 'high' | 'critical'; critical: boolean; title: string; fix: string;
  status: 'pass' | 'fail' | 'unknown' | 'not_applicable'; stale: boolean; reason: 'not_checked' | 'stale' | null;
  stored: { id: string; status: string; evidence: string; checkedAt: string; managedBy: string | null } | null;
  exceptable: boolean; notExceptableWhy: string | null; exception: HeldException | null;
  /** 0.128 (§121): who manages the setting on the device; stale or missing is unknown, never none. */
  authority?: Authority; authorityUndetectable?: string | null;
  /** 0.170 (§160): when that reading was made, when the finding stops counting, the antivirus product and a partial count. */
  authorityCheckedAt?: string | null; staleAt?: string | null; provider?: string | null; partial?: string | null;
}
interface FindingsView { supported: boolean; source?: 'diagnostics' | 'inventory' | null; canConfigure: boolean; canWiden: boolean; excepted: number; findings: Finding[]; managementSignals?: ManagementSignals; deviceControl?: DeviceControlView; antivirusProducts?: AntivirusProductsView }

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
      {/* 0.142 (sec.policy-authority): an MDM or ConfigMgr on the device makes an unlisted setting's authority "not known", never "none". */}
      {view.managementSignals?.note && (
        <p className="text-xs text-muted-foreground" data-testid="security-findings-signals" data-signals={view.managementSignals.signals.join(',')}>
          {view.managementSignals.signals.map((x) => SIGNAL_TEXT[x]).join(' and ')}: {view.managementSignals.note}
        </p>
      )}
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
                    {f.partial && <StatusBadge tone="info" label="Partial count" data-testid="finding-partial" />}
                    {f.provider && <StatusBadge tone="neutral" label={f.provider} data-testid="finding-provider" />}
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
                  <FindingKindLines ago={ago} f={{ status: f.status, stale: f.stale, stored: f.stored ? { status: f.stored.status, checkedAt: f.stored.checkedAt } : null, staleAt: f.staleAt ?? null, exception: f.exception, authority: f.authority ?? null, authorityCheckedAt: f.authorityCheckedAt ?? null, partial: f.partial ?? null }} />
                  {f.status === 'fail' && <p className="text-sm">{f.fix}</p>}
                  {f.exception && <p className="text-xs text-muted-foreground">An exception holds ({f.exception.scopeKind === 'endpoint' ? 'this device' : f.exception.scopeKind === 'group' ? 'a device group' : 'the whole customer'}): this failure is not counted against the Security Posture score, and not as passing either.</p>}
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
          <p className="text-xs text-muted-foreground" data-testid="scores-apart">{SCORES_APART}</p>
          <div className="grid gap-4 lg:grid-cols-2">
            <ScoreCard
              title={SCORE_NAMES.posture} testId="score-posture" s={d.posture}
              about={SCORE_ABOUT.posture}
              extra={!d.supported ? <p className="text-sm text-muted-foreground">Security controls are assessed on Windows, macOS and Linux; this platform has none yet.</p>
                : (
                  <div className="space-y-2 border-t pt-2 text-sm">
                    {(d.posture.counts.excepted ?? 0) > 0 && <p className="text-muted-foreground" data-testid="score-posture-excepted">{d.posture.counts.excepted} excepted control{d.posture.counts.excepted === 1 ? '' : 's'}: counted apart, neither passed nor failed.</p>}
                    {d.vulnerability && (
                      <p className="flex flex-wrap items-baseline gap-x-2" data-testid="score-vuln-factor" data-state={d.vulnerability.state}>
                        <span className="font-medium">Known exploited vulnerabilities:</span>
                        <StatusBadge tone={VULN_TONE[d.vulnerability.state]} label={VULN_LABEL[d.vulnerability.state]} />
                        <span className="text-muted-foreground">{d.vulnerability.detail}</span>
                      </p>
                    )}
                    {d.weights && (
                      <p className="text-muted-foreground" data-testid="score-weights-used">
                        {d.weights.source === 'default'
                          ? 'Scored with Rem0te’s default weights.'
                          : `Scored with this customer’s weights (revision ${d.weights.revision}${d.weights.isDefault ? ', the defaults' : ''}); a failed critical control caps the score at ${d.weights.criticalCap}.`}
                      </p>
                    )}
                  </div>
                )}
            />
            <ScoreCard
              title={SCORE_NAMES.health} testId="score-health" s={d.health}
              about={SCORE_ABOUT.health}
              extra={(
                <div className="space-y-2 border-t pt-2 text-sm">
                  <ul className="space-y-1" aria-label="Health inputs">
                    {d.health.inputs.filter((x) => x.applicable).map((x) => (
                      <li key={x.input} className="flex flex-wrap items-baseline gap-x-2" data-input={x.input}>
                        <span className="font-medium">{x.label}:</span>
                        <span className={x.present ? '' : 'text-muted-foreground'}>{x.present ? `${x.score} / 100. ${x.detail}` : `Not counted. ${x.detail}`}</span>
                      </li>
                    ))}
                  </ul>
                  {(d.health.notIncluded ?? []).length > 0 && (
                    <p className="text-muted-foreground" data-testid="score-health-not-included">
                      {(d.health.notIncluded ?? []).map((i) => READER_NEEDS[i] ?? i).join('. ')}. They are not part of the score you see.
                    </p>
                  )}
                  {(d.health.readerInputs ?? []).length > 0 && d.storedHealth && (
                    <p className="text-muted-foreground" data-testid="score-health-reader">
                      Includes what you may see ({(d.health.readerInputs ?? []).join(' and ')}). The daily history keeps the score without them: {d.storedHealth.score === null ? d.storedHealth.label : `${d.storedHealth.score} / 100`}.
                    </p>
                  )}
                </div>
              )}
            />
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            {([[`${SCORE_NAMES.posture}, 90 days`, 'trend-posture', (r: DailyRow) => r.postureScore], [`${SCORE_NAMES.health}, 90 days`, 'trend-health', (r: DailyRow) => r.healthScore]] as const).map(([t, id, pick]) => (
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
          {weightsChangeNote(d.history.rows) && <p className="text-sm text-muted-foreground" data-testid="trend-weights-changed">{weightsChangeNote(d.history.rows)}</p>}
          <ScoreBandHistoryCard endpointId={endpointId} />
        </>
      )}

      <RemediationRequestsCard endpointId={endpointId} />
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
      <AntivirusProductsCard view={findings.data?.antivirusProducts} />
      <DeviceControlReportCard view={findings.data?.deviceControl} />
      <RemovableStorageCard endpointId={endpointId} />
      {/* 0.268 (§271): the managed local administrator password (drawn only where the server offers it). */}
      <LocalAdminCard endpointId={endpointId} />
      <AppControlCard endpointId={endpointId} />
      <DeviceSecurityPolicyCard endpointId={endpointId} />
      <DeviceVulnerabilitiesCard endpointId={endpointId} deviceName={deviceName} groups={groups} />
      <KevExposureHistoryCard endpointId={endpointId} />
      <ThirdPartyVulnerabilitiesCard endpointId={endpointId} />
      <AppLifecycleCard endpointId={endpointId} />
      <SecurityShareCard endpointId={endpointId} />
      <TicketLinksCard endpointId={endpointId} />
      <AcceptRiskDialog finding={accepting} groups={groups} canWiden={!!findings.data?.canWiden} onClose={() => setAccepting(null)}
        onDone={() => {
          setAccepting(null);
          qc.invalidateQueries({ queryKey: ['endpoint-security-findings', endpointId] });
          qc.invalidateQueries({ queryKey: ['endpoint-security-score', endpointId] });
        }} />
    </div>
  );
}
