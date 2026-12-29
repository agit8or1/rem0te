'use client';

/**
 * Server sizing (0.239, ops.sizing-calculator, §235; docs/server-sizing.md
 * "Sizing calculator"). Platform Admins only, beside System status. A
 * calculator over lib/sizing.ts (pure, the same module scripts/sizing.mjs
 * runs): nothing is read from or written to the server. Every figure shows
 * how it was reached (measured, interpolated, extrapolated, estimated,
 * documented) and where its coefficient comes from; above the measured
 * 5,000 devices the page says the figures are extrapolated.
 */
import { useMemo, useState } from 'react';
import { usePermissions } from '@/lib/auth';
import { PageHeader } from '@/components/common/page-header';
import { StatusBadge } from '@/components/common/status-badge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { calculate, DEFAULTS, LIMITS, type Basis, type Figure, type SizingInput } from '@/lib/sizing';

const BASIS_TONE: Record<Basis, 'success' | 'info' | 'warning' | 'neutral'> = {
  measured: 'success', interpolated: 'info', extrapolated: 'warning', estimated: 'neutral', documented: 'info',
};

const FIELDS: { k: keyof SizingInput; label: string; hint: string; group: 'fleet' | 'retention' | 'sessions' }[] = [
  { k: 'endpoints', label: 'Devices', hint: 'Enrolled devices', group: 'fleet' },
  { k: 'customers', label: 'Customers', hint: 'No measured effect; shown for the shape', group: 'fleet' },
  { k: 'heartbeatSeconds', label: 'Heartbeat interval (s)', hint: 'The agent uses 180', group: 'fleet' },
  { k: 'volumesPerDevice', label: 'Fixed volumes per device', hint: 'Each adds volume samples', group: 'fleet' },
  { k: 'metricRawHours', label: 'Raw metric samples (h)', hint: 'METRIC_RAW_HOURS, 24–168', group: 'retention' },
  { k: 'metricHourlyDays', label: 'Hourly metrics and volumes (d)', hint: 'METRIC_HOURLY_DAYS, 7–400', group: 'retention' },
  { k: 'commandDays', label: 'Agent commands (d)', hint: 'RETENTION_COMMAND_DAYS', group: 'retention' },
  { k: 'diagnosticDays', label: 'Diagnostics (d)', hint: 'RETENTION_DIAGNOSTIC_DAYS', group: 'retention' },
  { k: 'changeDays', label: 'Inventory changes (d)', hint: 'RETENTION_CHANGE_DAYS', group: 'retention' },
  { k: 'alertDays', label: 'Resolved alerts (d)', hint: 'RETENTION_ALERT_DAYS', group: 'retention' },
  { k: 'sessionsPerDeviceMonth', label: 'Remote sessions per device a month', hint: 'Kept for ever, with their audit rows', group: 'sessions' },
  { k: 'concurrentSessions', label: 'Sessions at once (peak)', hint: 'Sizes the relay', group: 'sessions' },
  { k: 'relayedPercent', label: 'Relayed through hbbr (%)', hint: 'The rest connect directly', group: 'sessions' },
  { k: 'transcriptSessionsMonth', label: 'Terminal transcripts a month', hint: 'Per-customer setting, off by default', group: 'sessions' },
  { k: 'transcriptDays', label: 'Transcripts kept (d)', hint: '1–365, default 30', group: 'sessions' },
];

const GROUP_TITLE = { fleet: 'Fleet', retention: 'Retention', sessions: 'Remote sessions' } as const;

function Value({ f }: { f: Figure }) {
  const range = f.low !== undefined && f.high !== undefined && (f.low !== f.value || f.high !== f.value);
  return (
    <span className="tabular-nums">
      <span className="font-semibold text-foreground">{f.value.toLocaleString('en-US')}</span>
      {range && <span className="text-muted-foreground"> ({f.low!.toLocaleString('en-US')}–{f.high!.toLocaleString('en-US')})</span>}
      {' '}<span className="text-muted-foreground">{f.unit}</span>
    </span>
  );
}

function Row({ name, f, testId }: { name: string; f: Figure; testId: string }) {
  return (
    <tr className="border-t align-top" data-testid={testId} data-basis={f.basis}>
      <th scope="row" className="py-2 pr-3 text-left font-medium">{name}</th>
      <td className="py-2 pr-3 whitespace-nowrap"><Value f={f} /></td>
      <td className="py-2 pr-3"><StatusBadge tone={BASIS_TONE[f.basis]} label={f.basis} /></td>
      <td className="py-2 text-xs text-muted-foreground">{f.source}</td>
    </tr>
  );
}

export default function ServerSizingPage() {
  const { isPlatformAdmin, isLoading } = usePermissions();
  const [form, setForm] = useState<Record<keyof SizingInput, string>>(() => Object.fromEntries(Object.entries(DEFAULTS).map(([k, v]) => [k, String(v)])) as Record<keyof SizingInput, string>);
  const r = useMemo(() => calculate(form), [form]);

  if (isLoading) return null;
  if (!isPlatformAdmin) {
    return <div className="p-6"><p className="text-sm text-muted-foreground" data-testid="sizing-not-admin">Server sizing is for Platform Admins.</p></div>;
  }

  return (
    <div className="min-w-0 space-y-6 p-4 sm:p-6" data-testid="sizing-page">
      <PageHeader
        title="Server sizing"
        description="How big a server to give Rem0te, from the figures measured at 1,000 and 5,000 simulated devices and the row sizes in the database. A calculator only: it reads nothing from this server and changes nothing. Nothing here was observed on a production fleet of these sizes."
      />

      <div className="grid gap-4 lg:grid-cols-3">
        {(['fleet', 'retention', 'sessions'] as const).map((g) => (
          <Card key={g}>
            <CardHeader className="pb-2"><CardTitle className="text-sm">{GROUP_TITLE[g]}</CardTitle></CardHeader>
            <CardContent className="space-y-3">
              {FIELDS.filter((x) => x.group === g).map((x) => (
                <div key={x.k} className="space-y-1">
                  <Label htmlFor={`sizing-${x.k}`}>{x.label}</Label>
                  <Input
                    id={`sizing-${x.k}`} type="number" inputMode="numeric" min={LIMITS[x.k].min} max={LIMITS[x.k].max}
                    value={form[x.k]} data-testid={`sizing-input-${x.k}`}
                    onChange={(e) => setForm((f) => ({ ...f, [x.k]: e.target.value }))}
                  />
                  <p className="text-xs text-muted-foreground">{x.hint}{String(r.input[x.k]) !== form[x.k] && form[x.k] !== '' ? ` — using ${r.input[x.k].toLocaleString('en-US')}` : ''}</p>
                </div>
              ))}
            </CardContent>
          </Card>
        ))}
      </div>

      {r.extrapolated && (
        <div role="status" className="rounded-md border border-status-warning-base bg-status-warning-soft p-3 text-sm" data-testid="sizing-extrapolated">
          <StatusBadge tone="warning" label="Extrapolated" />{' '}
          Above 5,000 devices nothing heartbeat-driven has been measured. These figures are a straight line past the last
          measurement until the capacity runs (ops.capacity-matrix) measure them.
        </div>
      )}
      {r.warnings.filter((w) => !/ops\.capacity-matrix/.test(w)).map((w) => (
        <div key={w} role="status" className="rounded-md border border-status-warning-base bg-status-warning-soft p-3 text-sm" data-testid="sizing-warning">
          <StatusBadge tone="warning" label="Warning" /> {w}
        </div>
      ))}

      <Card data-testid="sizing-recommended">
        <CardHeader className="pb-2"><CardTitle className="text-sm">Recommended server</CardTitle></CardHeader>
        <CardContent className="space-y-2 text-sm">
          <p>
            <span className="text-lg font-semibold tabular-nums">{r.recommended.vcpu.value} vCPU · {r.recommended.ramGb.value} GB RAM · {r.recommended.diskGb.value} GB SSD</span>
            {' '}<StatusBadge tone={BASIS_TONE[r.recommended.vcpu.basis]} label={r.recommended.vcpu.basis} />
          </p>
          <p className="text-muted-foreground">From {r.recommended.tier}. PostgreSQL <code>shared_buffers</code>: {r.recommended.sharedBuffers}.</p>
          <p className="text-xs text-muted-foreground">{r.recommended.vcpu.source}</p>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2"><CardTitle className="text-sm">Load, memory, storage and bandwidth</CardTitle></CardHeader>
        <CardContent className="overflow-x-auto">
          <table className="w-full text-sm" data-testid="sizing-figures">
            <thead className="text-xs text-muted-foreground">
              <tr><th className="py-1 text-left font-medium">Figure</th><th className="py-1 text-left font-medium">Value</th><th className="py-1 text-left font-medium">How</th><th className="py-1 text-left font-medium">Source</th></tr>
            </thead>
            <tbody>
              <Row name="Heartbeats" f={r.heartbeatsPerSecond} testId="sizing-heartbeats" />
              <Row name="API CPU for heartbeats" f={r.apiCores} testId="sizing-api-cores" />
              <Row name="PostgreSQL CPU for heartbeats" f={r.postgresCores} testId="sizing-pg-cores" />
              <Row name="Database commits" f={r.commitsPerSecond} testId="sizing-commits" />
              <Row name="One API process's headroom" f={r.apiThroughputHeadroom} testId="sizing-headroom" />
              <Row name="API memory" f={r.apiMemoryMb} testId="sizing-api-memory" />
              <Row name="Database, retained" f={r.database.retainedGb} testId="sizing-db" />
              <Row name="Database growth" f={r.database.growthMbPerMonth} testId="sizing-db-growth" />
              <Row name="Terminal transcripts" f={r.transcriptsMaxGb} testId="sizing-transcripts" />
              <Row name="Relay bandwidth (office work; the range is RustDesk's)" f={r.relayMbit} testId="sizing-relay" />
              <Row name="Heartbeat traffic" f={r.apiTrafficMbit} testId="sizing-api-traffic" />
            </tbody>
          </table>
        </CardContent>
      </Card>

      <details className="rounded-md border px-3 py-2 text-sm" data-testid="sizing-db-parts">
        <summary className="cursor-pointer text-xs font-medium">The database, table by table</summary>
        <div className="mt-2 overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="text-muted-foreground"><tr><th className="py-1 text-left font-medium">What</th><th className="py-1 text-right font-medium">MB</th><th className="py-1 pl-3 text-left font-medium">Source</th></tr></thead>
            <tbody>
              {r.database.parts.map((p) => (
                <tr key={p.name} className="border-t align-top"><td className="py-1">{p.name}</td><td className="py-1 text-right tabular-nums">{p.mb.toLocaleString('en-US')}</td><td className="py-1 pl-3 text-muted-foreground">{p.source}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>

      <div className="space-y-1 text-xs text-muted-foreground">
        {r.notes.map((n) => <p key={n}>{n}</p>)}
        <p>
          Measured means a benchmark on a shared 16-core, 8 GB host under other load (docs/server-sizing.md), not a lower bound.
          The same calculation runs on the command line: <code>node scripts/sizing.mjs --endpoints 1200 --customers 60</code>.
        </p>
      </div>
    </div>
  );
}
