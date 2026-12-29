/**
 * Server sizing calculator (0.239, ops.sizing-calculator; docs/server-sizing.md
 * "Sizing calculator").
 *
 * Pure: no imports, no clock, no I/O. The admin page (/admin/sizing) and the
 * command line (scripts/sizing.mjs) run exactly this, and
 * apps/web/scripts/unit-sizing.mjs checks it against the measured figures.
 *
 * **Every coefficient says where it came from**, in a comment and in the
 * `source` of each figure it produces, and every figure says how it was
 * reached:
 *
 *   measured      a figure server-sizing.md or metric-history.md records from
 *                 a benchmark run (bench-heartbeat.mjs, bench-console.mjs,
 *                 synthetic rows inserted and rolled back);
 *   interpolated  between two measured or documented sizes;
 *   extrapolated  beyond the largest measured size. Heartbeat load was
 *                 measured at 1,000 and 5,000 synthetic devices only; above
 *                 5,000 every heartbeat-driven figure is extrapolated until
 *                 ops.capacity-matrix measures it;
 *   estimated     worked out from measured row sizes and a cadence or
 *                 retention window in the code, never observed on a fleet;
 *   documented    a recommendation server-sizing.md makes, or a figure from
 *                 RustDesk's own documentation.
 *
 * Nothing here was observed on a production fleet of these sizes.
 */

export type Basis = 'measured' | 'interpolated' | 'extrapolated' | 'estimated' | 'documented';
export interface Figure { value: number; low?: number; high?: number; unit: string; basis: Basis; source: string }

export interface SizingInput {
  endpoints: number;
  customers: number;
  /** Seconds between heartbeats (the agent's scheduled task: 180). */
  heartbeatSeconds: number;
  /** METRIC_RAW_HOURS (24–168, default 48). */
  metricRawHours: number;
  /** METRIC_HOURLY_DAYS (7–400, default 90): hourly roll-ups and volume samples. */
  metricHourlyDays: number;
  /** Fixed volumes per device (the 0.33 measurement assumed 2). */
  volumesPerDevice: number;
  /** RETENTION_COMMAND_DAYS (7–3650, default 90). */
  commandDays: number;
  /** RETENTION_DIAGNOSTIC_DAYS (7–3650, default 90). */
  diagnosticDays: number;
  /** RETENTION_CHANGE_DAYS (30–3650, default 400). */
  changeDays: number;
  /** RETENTION_ALERT_DAYS (30–3650, default 400). */
  alertDays: number;
  /** Remote sessions per device per month (server-sizing.md assumed 2). Sessions and their audit rows are kept for ever. */
  sessionsPerDeviceMonth: number;
  /** Terminal sessions a month whose transcripts are kept (per-customer setting, off by default). */
  transcriptSessionsMonth: number;
  /** The transcript window, days (1–365, default 30). */
  transcriptDays: number;
  /** Remote sessions open at once at the busiest time. */
  concurrentSessions: number;
  /** Share of those relayed through hbbr rather than direct, 0–100. */
  relayedPercent: number;
}

export const DEFAULTS: SizingInput = {
  endpoints: 1000, customers: 33, heartbeatSeconds: 180,
  metricRawHours: 48, metricHourlyDays: 90, volumesPerDevice: 2,
  commandDays: 90, diagnosticDays: 90, changeDays: 400, alertDays: 400,
  sessionsPerDeviceMonth: 2, transcriptSessionsMonth: 0, transcriptDays: 30,
  concurrentSessions: 10, relayedPercent: 100,
};

/** The bounds the server itself enforces (data-retention.md, metric-history.md, remote-terminal.md), and sane ones for the rest. */
export const LIMITS: Record<keyof SizingInput, { min: number; max: number }> = {
  endpoints: { min: 1, max: 100_000 }, customers: { min: 1, max: 10_000 }, heartbeatSeconds: { min: 60, max: 900 },
  metricRawHours: { min: 24, max: 168 }, metricHourlyDays: { min: 7, max: 400 }, volumesPerDevice: { min: 1, max: 32 },
  commandDays: { min: 7, max: 3650 }, diagnosticDays: { min: 7, max: 3650 }, changeDays: { min: 30, max: 3650 }, alertDays: { min: 30, max: 3650 },
  sessionsPerDeviceMonth: { min: 0, max: 1000 }, transcriptSessionsMonth: { min: 0, max: 1_000_000 }, transcriptDays: { min: 1, max: 365 },
  concurrentSessions: { min: 0, max: 10_000 }, relayedPercent: { min: 0, max: 100 },
};

/** Clamp every field to LIMITS; anything not a finite number takes the default. */
export function normalise(raw: Partial<Record<keyof SizingInput, unknown>>): SizingInput {
  const out = { ...DEFAULTS };
  for (const k of Object.keys(DEFAULTS) as (keyof SizingInput)[]) {
    const v = Number(raw[k]);
    if (raw[k] === undefined || raw[k] === '' || raw[k] === null || !Number.isFinite(v)) continue;
    out[k] = Math.min(LIMITS[k].max, Math.max(LIMITS[k].min, v));
  }
  return out;
}

// ── Coefficients ────────────────────────────────────────────────────────────

const SS = 'docs/server-sizing.md';
const MH = 'docs/metric-history.md';

/** The agent's heartbeat cadence the benchmarks used (Rem0teHeartbeat scheduled task). */
export const BENCH_HEARTBEAT_SECONDS = 180;

/** The largest fleet whose heartbeat load was measured (0.34, bench-heartbeat.mjs). Above it: extrapolated. */
export const MEASURED_MAX = 5000;

/**
 * API CPU per steady-state heartbeat, ms, measured by bench-heartbeat.mjs in
 * 0.34 (server-sizing.md "Heartbeats"): 35–39 ms at 1,000 devices, 46–51 ms
 * at 5,000 (16 in flight, shared host).
 */
export const API_MS_PER_HEARTBEAT = [
  { devices: 1000, low: 35, high: 39 },
  { devices: 5000, low: 46, high: 51 },
] as const;

/** PostgreSQL CPU per heartbeat, ms: 7–9 (measured, 0.34, 1,000 devices). */
export const PG_MS_PER_HEARTBEAT = { low: 7, high: 9 } as const;

/** Database transactions per steady heartbeat: 24.3–28.5 across the 0.195 runs at 1,000 (measured). */
export const TX_PER_HEARTBEAT = { low: 23.5, high: 28.5 } as const;

/**
 * Heartbeats a second one API process carried (measured, 0.34): 109–136 at
 * 1,000 devices with 16 in flight, 49–72 at 5,000. Two API processes are not
 * supported (the sweeps would run twice), so this is a ceiling.
 */
export const API_THROUGHPUT = [
  { devices: 1000, low: 109, high: 136 },
  { devices: 5000, low: 49, high: 72 },
] as const;

/**
 * API resident memory, MB (measured): ≈ 300 idle; 415–510 under heartbeat
 * load at 1,000 and ≈ 575 at 5,000 (bench-heartbeat, 0.34); peaks of 935 at
 * 10,000 and 1,302 at 25,000 under the console benchmark (bench-console,
 * 0.174, heap capped at 2 GB). The high figure at each size is used.
 */
export const API_RSS_MB = [
  { devices: 0, mb: 300, source: `${SS}: ≈ 300 MB idle (measured, 0.34)` },
  { devices: 1000, mb: 510, source: `${SS}: 415–510 MB at 1,000 devices (measured, bench-heartbeat, 0.34)` },
  { devices: 5000, mb: 575, source: `${SS}: ≈ 575 MB at 5,000 devices (measured, bench-heartbeat, 0.34)` },
  { devices: 10000, mb: 935, source: `${SS}: 935 MB peak at 10,000 devices (measured, bench-console, 0.174)` },
  { devices: 25000, mb: 1302, source: `${SS}: 1,302 MB peak at 25,000 devices (measured, bench-console, 0.174)` },
] as const;

/**
 * The documented recommendation (server-sizing.md "The short answer"): vCPU,
 * RAM, disk and shared_buffers by fleet size. A judgement with headroom over
 * the measured load, not a measurement.
 */
export const TIERS = [
  { devices: 50, vcpu: 2, ramGb: 2, diskGb: 20, sharedBuffers: 'PostgreSQL defaults' },
  { devices: 250, vcpu: 2, ramGb: 4, diskGb: 40, sharedBuffers: '512 MB' },
  { devices: 1000, vcpu: 4, ramGb: 8, diskGb: 80, sharedBuffers: '2 GB' },
  { devices: 5000, vcpu: 8, ramGb: 16, diskGb: 200, sharedBuffers: '4 GB (separate host or dedicated cores)' },
] as const;

/**
 * Bytes per row, heap plus every index, measured by inserting and rolling back
 * synthetic rows in PostgreSQL 16 (server-sizing.md "Database growth";
 * metric-history.md "Storage per 1,000 devices").
 */
export const ROW_BYTES = {
  endpoint: 531, rustdeskNode: 634, enrollment: 274, inventory: 4266,
  command: 472, change: 196, alert: 466, alertEvent: 174, session: 369, sessionEvent: 209, diagnostic: 4491,
  /** 551 B measured plus ≈ 209 B once sealed (estimated from the sealer's three fields). */
  audit: 760,
  metricRaw: 196, metricHourly: 223, diskSample: 200,
} as const;

/** Automatic snapshots kept: one completed run per key per device, ≈ 78 KB (computed by unit-snapshot-schedule.mjs; server-sizing.md "Automatic snapshots"). */
export const SNAPSHOT_KEPT_BYTES = 78_000;

/**
 * Rates server-sizing.md "What grows, and how fast" assumes (estimated, from
 * the cadences in the code): 4 inventories + 2 update scans a day, 2 inventory
 * changes a day, 1 diagnostic a month, 2 alerts a month each with 3 events;
 * a remote session with ~6 events and ~4 audit entries.
 */
export const RATES = { commandsPerDay: 6, changesPerDay: 2, diagnosticsPerMonth: 1, alertsPerMonth: 2, eventsPerAlert: 3, eventsPerSession: 6, auditPerSession: 4, inventoriesPerDay: 4 } as const;

/** The per-session caps of a terminal transcript: 1 MB typed + 8 MB printed (remote-ops/limits.ts). No typical size has been measured. */
export const TRANSCRIPT_MAX_BYTES = 9 * 1024 * 1024;

/** Metric samples: at most one a minute (METRIC_MIN_INTERVAL_SECONDS default 60), one per heartbeat otherwise. */
export const METRIC_MIN_INTERVAL_SECONDS = 60;

/**
 * RustDesk's own documentation (rustdesk.com/docs/en/self-host/rustdesk-server-oss/install/):
 * "The traffic of a relay connection is between 30 K/s and 3 M/s (1920x1080
 * screen) … If it is only for office work demand, the traffic is around
 * 100 K/s." It does not say bits or bytes; read here as bytes per second,
 * the larger reading. Rem0te has not measured relay traffic.
 */
export const RELAY_PER_SESSION_KBPS = { low: 30, typical: 100, high: 3000 } as const;
export const RELAY_SOURCE = 'RustDesk documentation (self-host install): 30 K/s–3 M/s per relayed connection at 1920×1080, about 100 K/s for office work; read as bytes per second. Not measured by Rem0te.';

/** The API's own traffic: ≈ 1.5 KB per heartbeat on the wire (estimated: 820 B of JSON measured, plus headers and TLS). */
export const HEARTBEAT_WIRE_BYTES = 1500;

// ── Calculation ─────────────────────────────────────────────────────────────

const lerp = (x: number, x0: number, x1: number, y0: number, y1: number) => y0 + ((x - x0) * (y1 - y0)) / (x1 - x0);
const r1 = (v: number) => Math.round(v * 10) / 10;
const r2 = (v: number) => Math.round(v * 100) / 100;
const MB = 1024 * 1024;

/** A coefficient measured at a few sizes: at a size exactly, between two, below the smallest (the smallest's) or above the largest (the last segment's line). */
function along<T extends { devices: number }>(pts: readonly T[], n: number, get: (p: T) => number): { v: number; basis: Basis } {
  if (n <= pts[0].devices) return { v: get(pts[0]), basis: n === pts[0].devices ? 'measured' : 'estimated' };
  for (let i = 1; i < pts.length; i++) {
    if (n === pts[i].devices) return { v: get(pts[i]), basis: 'measured' };
    if (n < pts[i].devices) return { v: lerp(n, pts[i - 1].devices, pts[i].devices, get(pts[i - 1]), get(pts[i])), basis: 'interpolated' };
  }
  const a = pts[pts.length - 2], b = pts[pts.length - 1];
  return { v: lerp(n, a.devices, b.devices, get(a), get(b)), basis: 'extrapolated' };
}

export interface SizingResult {
  input: SizingInput;
  /** The heartbeat load as the device count at the benchmarks' 3-minute cadence. */
  loadDevices: number;
  extrapolated: boolean;
  heartbeatsPerSecond: Figure;
  apiCores: Figure;
  postgresCores: Figure;
  commitsPerSecond: Figure;
  apiThroughputHeadroom: Figure;
  apiMemoryMb: Figure;
  recommended: { vcpu: Figure; ramGb: Figure; diskGb: Figure; sharedBuffers: string; tier: string };
  database: { retainedGb: Figure; growthMbPerMonth: Figure; parts: { name: string; mb: number; basis: Basis; source: string }[] };
  transcriptsMaxGb: Figure;
  relayMbit: Figure;
  apiTrafficMbit: Figure;
  warnings: string[];
  notes: string[];
}

export function calculate(raw: Partial<Record<keyof SizingInput, unknown>>): SizingResult {
  const i = normalise(raw);
  const N = i.endpoints;
  const load = N * (BENCH_HEARTBEAT_SECONDS / i.heartbeatSeconds);
  const extrapolated = load > MEASURED_MAX;
  const warnings: string[] = [];
  const notes: string[] = [];

  // Heartbeats: N ÷ interval (server-sizing.md "Heartbeats", estimated N ÷ 180).
  const hbs = N / i.heartbeatSeconds;
  const heartbeatsPerSecond: Figure = { value: r2(hbs), unit: 'per second', basis: 'estimated', source: `${SS}: devices ÷ heartbeat interval (the agent heartbeats every 180 s)` };

  const lo = along(API_MS_PER_HEARTBEAT, load, (p) => p.low), hi = along(API_MS_PER_HEARTBEAT, load, (p) => p.high);
  const msBasis: Basis = load < API_MS_PER_HEARTBEAT[0].devices ? 'estimated' : lo.basis;
  const apiCores: Figure = {
    value: r2((hbs * (lo.v + hi.v)) / 2 / 1000), low: r2((hbs * lo.v) / 1000), high: r2((hbs * hi.v) / 1000), unit: 'cores', basis: msBasis,
    source: `${SS}: ${r1(lo.v)}–${r1(hi.v)} ms of API CPU per heartbeat (measured 35–39 ms at 1,000 and 46–51 ms at 5,000 devices, bench-heartbeat 0.34${msBasis === 'estimated' ? '; the 1,000-device figure applied below 1,000' : msBasis === 'interpolated' ? '; interpolated between them' : msBasis === 'extrapolated' ? '; extrapolated past 5,000 along the same line' : ''})`,
  };
  const postgresCores: Figure = {
    value: r2((hbs * (PG_MS_PER_HEARTBEAT.low + PG_MS_PER_HEARTBEAT.high)) / 2 / 1000), low: r2((hbs * PG_MS_PER_HEARTBEAT.low) / 1000), high: r2((hbs * PG_MS_PER_HEARTBEAT.high) / 1000),
    unit: 'cores', basis: extrapolated ? 'extrapolated' : 'estimated', source: `${SS}: 7–9 ms of PostgreSQL CPU per heartbeat (measured at 1,000 devices, 0.34)`,
  };
  const commitsPerSecond: Figure = {
    value: Math.round((hbs * (TX_PER_HEARTBEAT.low + TX_PER_HEARTBEAT.high)) / 2), low: Math.round(hbs * TX_PER_HEARTBEAT.low), high: Math.round(hbs * TX_PER_HEARTBEAT.high),
    unit: 'per second', basis: extrapolated ? 'extrapolated' : 'estimated', source: `${SS}: 23.5–28.5 transactions per steady heartbeat (measured, 0.195, 1,000 devices)`,
  };
  // Throughput falls as the fleet grows (more rows per read); past 5,000 the 5,000 figure is held, never a line run down to zero.
  const tp = load > MEASURED_MAX ? { v: API_THROUGHPUT[API_THROUGHPUT.length - 1].low, basis: 'extrapolated' as Basis } : along(API_THROUGHPUT, load, (p) => p.low);
  const tpBasis: Basis = load < API_THROUGHPUT[0].devices ? 'estimated' : tp.basis;
  const tpLow = Math.max(1, tp.v);
  const apiThroughputHeadroom: Figure = {
    value: r1(tpLow / Math.max(hbs, 1e-9)), unit: '× the heartbeats needed', basis: tpBasis,
    source: `${SS}: one API process carried ${Math.round(tpLow)}+ heartbeats a second (measured 109–136 at 1,000, 49–72 at 5,000 devices, 16 in flight, 0.34); the lower end is used${load > MEASURED_MAX ? ', and past 5,000 the 5,000 figure is held: an optimistic assumption, since it fell between the two measurements' : ''}`,
  };
  if (hbs > tpLow) warnings.push(`${r1(hbs)} heartbeats a second is more than one API process was measured to carry near this size (${Math.round(tpLow)} a second). Running two API processes is not supported (the sweeps would run twice), so this fleet needs a longer heartbeat interval or a measurement first.`);
  else if (tpLow / hbs < 1.5) warnings.push(`One API process was measured at ${Math.round(tpLow)} heartbeats a second near this size, only ${r1(tpLow / hbs)}× the ${r1(hbs)} needed: little headroom for a fleet reconnecting after an outage.`);

  const rss = along(API_RSS_MB, load, (p) => p.mb);
  const rssPt = API_RSS_MB.find((p) => p.devices === Math.round(load));
  const apiMemoryMb: Figure = {
    value: Math.round(rss.v), unit: 'MB', basis: rss.basis,
    source: rssPt ? rssPt.source : `${SS}: API resident memory measured at 0 (idle, 300 MB), 1,000 (510), 5,000 (575), 10,000 (935, console benchmark) and 25,000 devices (1,302); ${rss.basis} here`,
  };

  // The documented recommendation.
  const T = TIERS;
  let vcpu: number, ramGb: number, diskGb: number, sharedBuffers: string, tier: string, tierBasis: Basis;
  const exact = T.find((t) => t.devices === load) ?? (load <= T[0].devices ? T[0] : null);
  if (exact) {
    ({ vcpu, ramGb, diskGb, sharedBuffers } = exact); tier = `the documented ${exact.devices.toLocaleString('en-US')}-device size`; tierBasis = 'documented';
  } else if (load < T[T.length - 1].devices) {
    const k = T.findIndex((t) => t.devices > load), a = T[k - 1], b = T[k];
    vcpu = Math.max(2, 2 * Math.ceil(lerp(load, a.devices, b.devices, a.vcpu, b.vcpu) / 2));
    ramGb = 2 * Math.ceil(lerp(load, a.devices, b.devices, a.ramGb, b.ramGb) / 2);
    diskGb = 10 * Math.ceil(lerp(load, a.devices, b.devices, a.diskGb, b.diskGb) / 10);
    sharedBuffers = `${a.sharedBuffers} to ${b.sharedBuffers}`; tier = `between the documented ${a.devices.toLocaleString('en-US')} and ${b.devices.toLocaleString('en-US')}-device sizes, rounded up`; tierBasis = 'interpolated';
  } else {
    const top = T[T.length - 1], f = load / top.devices;
    vcpu = 2 * Math.ceil((top.vcpu * f) / 2); ramGb = 2 * Math.ceil((top.ramGb * f) / 2); diskGb = 10 * Math.ceil((top.diskGb * f) / 10);
    sharedBuffers = '25% of RAM on a dedicated database host'; tier = `the 5,000-device size scaled by ${r1(f)}× (not measured)`; tierBasis = 'extrapolated';
  }
  const tierSource = `${SS} "The short answer": 50 → 2 vCPU / 2 GB / 20 GB, 250 → 2 / 4 / 40, 1,000 → 4 / 8 / 80, 5,000 → 8 / 16 / 200 (a recommendation with headroom over the measured load)`;

  // Database: what retention keeps, from measured row sizes and the code's cadences (estimated).
  const perDay = (rows: number, bytes: number, days: number) => (N * rows * bytes * days) / MB;
  const samplesPerHour = 3600 / Math.max(i.heartbeatSeconds, METRIC_MIN_INTERVAL_SECONDS);
  const parts: { name: string; mb: number; basis: Basis; source: string }[] = [
    { name: 'Devices (device, RustDesk node, enrolment, inventory)', mb: (N * (ROW_BYTES.endpoint + ROW_BYTES.rustdeskNode + ROW_BYTES.enrollment + ROW_BYTES.inventory)) / MB, basis: 'estimated', source: `${SS}: 531 + 634 + 274 + 4,266 bytes per device (measured row sizes)` },
    { name: `Metric samples, raw (${i.metricRawHours} h)`, mb: (N * samplesPerHour * i.metricRawHours * ROW_BYTES.metricRaw) / MB, basis: 'estimated', source: `${MH}: 196 bytes per raw sample (measured), one per heartbeat, at most one a minute` },
    { name: `Metric hourly roll-ups (${i.metricHourlyDays} d)`, mb: perDay(24, ROW_BYTES.metricHourly, i.metricHourlyDays), basis: 'estimated', source: `${MH}: 223 bytes per hourly row (measured)` },
    { name: `Volume samples (${i.volumesPerDevice} per device, ${i.metricHourlyDays} d)`, mb: perDay(RATES.inventoriesPerDay * i.volumesPerDevice, ROW_BYTES.diskSample, i.metricHourlyDays), basis: 'estimated', source: `${MH}: 200 bytes per volume sample (measured), one per volume per six-hourly inventory pass` },
    { name: `Agent commands (${i.commandDays} d)`, mb: perDay(RATES.commandsPerDay, ROW_BYTES.command, i.commandDays), basis: 'estimated', source: `${SS}: 472 bytes per command (measured), 6 a day (4 inventories + 2 update scans)` },
    { name: `Inventory changes (${i.changeDays} d)`, mb: perDay(RATES.changesPerDay, ROW_BYTES.change, i.changeDays), basis: 'estimated', source: `${SS}: 196 bytes per change (measured), 2 a day (assumed)` },
    { name: `Diagnostics (${i.diagnosticDays} d)`, mb: perDay(RATES.diagnosticsPerMonth / 30, ROW_BYTES.diagnostic, i.diagnosticDays), basis: 'estimated', source: `${SS}: 4,491 bytes per diagnostic with a 4 KB result (measured), 1 a month (assumed)` },
    { name: 'Automatic snapshots (newest per key)', mb: (N * SNAPSHOT_KEPT_BYTES) / MB, basis: 'estimated', source: `${SS}: ≈ 78 KB per device, flat (computed by unit-snapshot-schedule.mjs)` },
    { name: `Monitor alerts (${i.alertDays} d after resolving)`, mb: perDay(RATES.alertsPerMonth / 30, ROW_BYTES.alert + RATES.eventsPerAlert * ROW_BYTES.alertEvent, i.alertDays), basis: 'estimated', source: `${SS}: 466 + 3 × 174 bytes per alert with its events (measured), 2 a month (assumed)` },
  ];
  const retainedMb = parts.reduce((a, p) => a + p.mb, 0);
  const sessionBytes = ROW_BYTES.session + RATES.eventsPerSession * ROW_BYTES.sessionEvent + RATES.auditPerSession * ROW_BYTES.audit;
  const growthMb = (N * i.sessionsPerDeviceMonth * sessionBytes) / MB;
  for (const p of parts) p.mb = r1(p.mb);
  const database = {
    retainedGb: { value: r2(retainedMb / 1024), unit: 'GB once every window is full', basis: 'estimated' as Basis, source: `${SS} "Database growth" and ${MH} "Storage per 1,000 devices": measured bytes per row × the cadences in the code × your retention windows` },
    growthMbPerMonth: { value: r1(growthMb), unit: 'MB a month, kept for ever', basis: 'estimated' as Basis, source: `${SS}: a remote session is 369 + 6 × 209 bytes plus 4 audit entries at ≈ 760 bytes (measured, sealed estimated); sessions and the audit log are never pruned. Other audit entries are not estimated: check Administration → System status → Data retention for your own count` },
    parts,
  };
  const transcriptsMaxGb: Figure = {
    value: r2((i.transcriptSessionsMonth * (i.transcriptDays / 30) * TRANSCRIPT_MAX_BYTES) / (1024 * MB)), unit: 'GB at most', basis: 'estimated',
    source: 'remote-ops/limits.ts: a transcript is capped at 1 MB typed + 8 MB printed per session; this is the cap × sessions kept, an upper bound. No typical transcript size has been measured',
  };

  const relayed = (i.concurrentSessions * i.relayedPercent) / 100;
  const mbit = (kBps: number) => (relayed * kBps * 1000 * 8) / 1e6;
  const relayMbit: Figure = { value: r1(mbit(RELAY_PER_SESSION_KBPS.typical)), low: r1(mbit(RELAY_PER_SESSION_KBPS.low)), high: r1(mbit(RELAY_PER_SESSION_KBPS.high)), unit: 'Mbit/s each way through hbbr', basis: 'documented', source: RELAY_SOURCE };
  const apiTrafficMbit: Figure = { value: r2((hbs * HEARTBEAT_WIRE_BYTES * 8) / 1e6), unit: 'Mbit/s of heartbeats', basis: 'estimated', source: `${SS}: ≈ 1.5 KB per heartbeat on the wire (820 B of JSON measured, plus headers and TLS)` };

  if (extrapolated) warnings.push(`Above ${MEASURED_MAX.toLocaleString('en-US')} devices (at a 3-minute heartbeat) nothing heartbeat-driven has been measured: every figure marked extrapolated is a straight line past the last measurement, until ops.capacity-matrix measures it.`);
  if (retainedMb / 1024 > diskGb) warnings.push(`The database estimate (${r1(retainedMb / 1024)} GB) is larger than the recommended disk (${diskGb} GB): give the disk room for the database, its backups and client downloads.`);
  if (i.heartbeatSeconds !== BENCH_HEARTBEAT_SECONDS) notes.push(`The agent's heartbeat is fixed at 180 s; a different interval is a what-if. The load is sized as ${Math.round(load).toLocaleString('en-US')} devices at 180 s.`);
  notes.push(`Customers (${i.customers.toLocaleString('en-US')}) have no measured effect on these figures: the benchmarks used one customer per 30 devices, and per-customer rows are small. A 60-customer shape at 1,200 devices has not been run (ops.capacity-matrix).`);
  notes.push('The audit log and remote sessions are never pruned; everything else levels off once its retention window is full.');

  return {
    input: i, loadDevices: Math.round(load), extrapolated,
    heartbeatsPerSecond, apiCores, postgresCores, commitsPerSecond, apiThroughputHeadroom, apiMemoryMb,
    recommended: {
      vcpu: { value: vcpu, unit: 'vCPU', basis: tierBasis, source: tierSource },
      ramGb: { value: ramGb, unit: 'GB RAM', basis: tierBasis, source: tierSource },
      diskGb: { value: diskGb, unit: 'GB SSD', basis: tierBasis, source: tierSource },
      sharedBuffers, tier,
    },
    database, transcriptsMaxGb, relayMbit, apiTrafficMbit, warnings, notes,
  };
}
