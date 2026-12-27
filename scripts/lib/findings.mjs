/**
 * The findings ledger and the remediation targets (0.227, §222;
 * ENGINEERING_STANDARDS.md §9, docs/security-scans.md).
 *
 * The standards set internal remediation targets by severity: critical 48
 * hours, high 7 days, medium 30 days, low 90 days. This module turns what
 * scan-gate.mjs reported into findings with a stable id and a severity on
 * that scale, and measures each against the committed ledger
 * (.scan-findings.json), which records when a finding was first raised.
 *
 * What it can see is only what CI's gated scanners report: Gitleaks,
 * OSV-Scanner, Trivy, govulncheck, Semgrep, cargo-audit and Bandit. It does
 * not see CodeQL (code scanning only), Dependabot alerts, the DAST run,
 * external audits, or anything found by hand; a finding from those is
 * dated in the ledger only if someone adds it there. ShellCheck and Ruff are
 * code-quality linters whose blocking results stop the merge outright and
 * whose info and style notes are not vulnerabilities; they are not tracked.
 * Nothing here knows whether a vulnerability is actively exploited (the
 * standards' "immediate triage"); no scanner here reports it.
 *
 * Pure: data in, data out. Used by scan-gate.mjs (--findings-out),
 * scripts/findings-ledger.mjs, check-security-invariants.mjs (§222) and
 * scripts/unit-findings-ledger.mjs.
 */
import { governanceProblems } from './scan-exceptions.mjs';

/** Hours to remediate, by severity (standards §9). */
export const TARGET_HOURS = { critical: 48, high: 7 * 24, medium: 30 * 24, low: 90 * 24 };
export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const RANK = { critical: 4, high: 3, medium: 2, low: 1 };
/** scan-gate's flags to tool names. */
export const TOOL_OF_FLAG = { gitleaks: 'gitleaks', osv: 'osv-scanner', trivy: 'trivy', govulncheck: 'govulncheck', semgrep: 'semgrep', 'cargo-audit': 'cargo-audit', bandit: 'bandit', shellcheck: 'shellcheck', ruff: 'ruff' };
/** The tools whose findings the ledger tracks. */
export const TRACKED = new Set(['gitleaks', 'osv-scanner', 'trivy', 'govulncheck', 'semgrep', 'cargo-audit', 'bandit']);

const level = (s) => {
  const u = String(s ?? '').toUpperCase();
  if (u === 'CRITICAL') return 'critical';
  if (u === 'HIGH') return 'high';
  if (u === 'MEDIUM' || u === 'MODERATE') return 'medium';
  if (u === 'LOW' || u === 'NEGLIGIBLE') return 'low';
  return null;
};

/**
 * One scan-gate row as a ledger finding { id, tool, rule, where, severity },
 * or null when it is not tracked. `where` drops what moves without the
 * finding changing (a line number, a commit, an installed version), so the
 * same finding keeps one id from run to run. An unknown severity counts as
 * high: a finding cannot get more time by being unrated.
 */
export function findingOf(r) {
  if (!r || r.kind === 'scan' || !TRACKED.has(r.tool)) return null;
  const w = String(r.where ?? '');
  let where = w, severity = null;
  switch (r.tool) {
    case 'gitleaks':
      where = w.replace(/:\d+(?: @[0-9a-f]+)?$/, '');
      severity = r.id === 'generic-api-key' ? 'medium' : 'critical'; // an entropy guess is triaged in 30 days; a secret format is a secret
      break;
    case 'osv-scanner': {
      where = w.replace(/^(.+?)@\S+ (\(.*\))$/, '$1 $2');
      const n = Number.parseFloat(r.severity);
      severity = Number.isFinite(n) ? (n >= 9 ? 'critical' : n >= 7 ? 'high' : n >= 4 ? 'medium' : 'low') : 'high';
      break;
    }
    case 'trivy':
      where = w.replace(/^(.+?)@\S+ (\(.*\))$/, '$1 $2').replace(/:\d+$/, '');
      severity = level(r.severity) ?? 'high';
      break;
    case 'govulncheck':
      where = w.replace(/@\S+$/, '');
      severity = r.severity === 'called' ? 'high' : 'low';
      break;
    case 'semgrep': {
      where = w.replace(/:\d+$/, '');
      const lv = String(r.severity).split(',')[0].trim();
      severity = lv === 'error' ? 'high' : lv === 'warning' ? 'medium' : 'low';
      break;
    }
    case 'cargo-audit':
      if (r.severity === 'withdrawn') return null;
      where = w.replace(/@\S+$/, '');
      severity = /^vulnerability/.test(r.severity) ? 'high' : 'low';
      break;
    case 'bandit':
      where = w.replace(/:\d+$/, '');
      severity = level(String(r.severity).split(',')[0]) ?? 'high';
      break;
    default:
      return null;
  }
  return { id: `${r.tool} ${r.id} ${where}`, tool: r.tool, rule: String(r.id), where, severity };
}

/** What scan-gate writes with --findings-out: the tools it read, and their findings, once each. */
export function findingsReport(rows, tools, now = new Date()) {
  const ran = tools.map((t) => ({ tool: TOOL_OF_FLAG[t.tool] ?? t.tool, scope: t.scope })).filter((t) => TRACKED.has(t.tool));
  const byId = new Map();
  for (const r of rows) {
    const f = findingOf(r);
    if (!f || !ran.some((t) => t.tool === f.tool)) continue;
    const prev = byId.get(f.id);
    if (!prev || RANK[f.severity] > RANK[prev.severity]) byId.set(f.id, f);
  }
  return { schema: 1, runAt: now.toISOString(), tools: ran, findings: [...byId.values()].sort((a, b) => a.id.localeCompare(b.id)) };
}

const isIso = (s) => typeof s === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?Z$/.test(s) && !Number.isNaN(Date.parse(s));

/** Read .scan-findings.json. Returns { findings, problems }. A malformed file throws. */
export function readLedger(text) {
  const cfg = JSON.parse(text);
  if (!cfg || !Array.isArray(cfg.findings)) throw new Error('findings ledger: "findings" must be an array');
  const problems = [];
  const seen = new Set();
  for (const f of cfg.findings) {
    const bad = (why) => problems.push(`${f?.id}: ${why}`);
    if (typeof f?.id !== 'string' || !f.id) { problems.push(`an entry without an id: ${JSON.stringify(f)}`); continue; }
    if (!TRACKED.has(f.tool) || !f.id.startsWith(`${f.tool} `)) bad('tool must be a tracked tool, and the id must start with it');
    if (!SEVERITIES.includes(f.severity)) bad(`severity must be one of ${SEVERITIES.join(', ')}`);
    if (!isIso(f.firstSeen)) bad('firstSeen must be an ISO time (UTC)');
    if (f.fixed !== null && f.fixed !== undefined && (!isIso(f.fixed) || Date.parse(f.fixed) < Date.parse(f.firstSeen))) bad('fixed must be null or an ISO time after firstSeen');
    if (seen.has(f.id)) bad('listed twice');
    seen.add(f.id);
  }
  return { findings: cfg.findings, problems };
}

/** Merge the findings files of one run: the tools that reported (full beats partial), their findings, the run time. */
export function mergeReports(reports) {
  const tools = new Map();
  const findings = new Map();
  let runAt = null;
  for (const r of reports) {
    if (r?.schema !== 1 || !Array.isArray(r.tools) || !Array.isArray(r.findings) || !isIso(r.runAt)) throw new Error('not a scan-gate findings report (schema 1)');
    for (const t of r.tools) if (tools.get(t.tool) !== 'full') tools.set(t.tool, t.scope);
    for (const f of r.findings) {
      const p = findings.get(f.id);
      if (!p || RANK[f.severity] > RANK[p.severity]) findings.set(f.id, f);
    }
    if (!runAt || Date.parse(r.runAt) < Date.parse(runAt)) runAt = r.runAt;
  }
  return { runAt, tools, findings: [...findings.values()] };
}

/**
 * Measure one run against the ledger. `exceptions` are the register's
 * `finding` entries ({ finding: <id>, reason, evidence, owner, review }).
 * Returns { rows, problems }; a problem fails the check:
 * - a tracked tool did not report (its findings are unknown, not none);
 * - an open finding is past its target and has no valid exception;
 * - with strictUnrecorded, a reported finding is not in the ledger.
 */
export function assess(ledger, run, exceptions, now, { strictUnrecorded = false, expectTools = [...TRACKED] } = {}) {
  const rows = [];
  const problems = [];
  const byId = new Map(ledger.map((f) => [f.id, f]));
  const exc = new Map(exceptions.map((e) => [e.finding, e]));
  const today = now.toISOString().slice(0, 10);
  for (const t of expectTools) if (!run.tools.has(t)) problems.push(`${t}: no findings report from this run, so its findings are unknown (a scan that did not run is not clean)`);
  for (const f of run.findings) {
    const l = byId.get(f.id);
    const severity = l && RANK[l.severity] > RANK[f.severity] ? l.severity : f.severity;
    const target = TARGET_HOURS[severity];
    if (!l) {
      rows.push({ ...f, severity, firstSeen: null, ageHours: null, targetHours: target, status: 'unrecorded' });
      if (strictUnrecorded) problems.push(`${f.id} (${severity}): reported but not in .scan-findings.json; record it (scripts/findings-ledger.mjs record) so its clock is kept`);
      continue;
    }
    const ageMs = now.getTime() - Date.parse(l.firstSeen);
    const ageHours = Math.floor(ageMs / 3_600_000); // display only
    const e = exc.get(f.id);
    const eProblems = e ? governanceProblems(e, today) : [];
    let status = ageMs > target * 3_600_000 ? 'overdue' : 'within target';
    if (e && eProblems.length === 0) status = 'excepted';
    rows.push({ ...f, severity, firstSeen: l.firstSeen, ageHours, targetHours: target, status, ...(l.fixed ? { reopened: true } : {}) });
    if (status === 'overdue') problems.push(`${f.id} (${severity}): open ${ageHours} hours since ${l.firstSeen}, past the ${target}-hour target${e ? `; its exception is not valid (${eProblems.join('; ')})` : ', with no exception in .scan-exceptions.json'}`);
  }
  const reported = new Set(run.findings.map((f) => f.id));
  for (const l of ledger) {
    if (l.fixed || reported.has(l.id)) continue;
    const scope = run.tools.get(l.tool);
    rows.push({ id: l.id, tool: l.tool, rule: l.rule, where: l.where, severity: l.severity, firstSeen: l.firstSeen, ageHours: null, targetHours: TARGET_HOURS[l.severity],
      status: scope === 'full' ? 'no longer reported' : 'not checked by this run' });
  }
  return { rows, problems };
}

/**
 * The ledger after recording a run: new findings dated from the run, open
 * entries a full run of their tool no longer reports marked fixed, a fixed
 * entry reported again reopened with its first date kept (the clock is not
 * reset by a regression). Returns { findings, added, fixed, reopened }.
 */
export function record(ledger, run) {
  const out = ledger.map((f) => ({ ...f }));
  const byId = new Map(out.map((f) => [f.id, f]));
  const added = [], fixed = [], reopened = [];
  for (const f of run.findings) {
    const l = byId.get(f.id);
    if (!l) { const n = { id: f.id, tool: f.tool, rule: f.rule, where: f.where, severity: f.severity, firstSeen: run.runAt, fixed: null }; out.push(n); byId.set(n.id, n); added.push(n.id); continue; }
    if (RANK[f.severity] > RANK[l.severity]) l.severity = f.severity;
    if (l.fixed) { l.fixed = null; reopened.push(l.id); }
  }
  const reported = new Set(run.findings.map((f) => f.id));
  for (const l of out) {
    if (!l.fixed && !reported.has(l.id) && run.tools.get(l.tool) === 'full' && Date.parse(run.runAt) >= Date.parse(l.firstSeen)) { l.fixed = run.runAt; fixed.push(l.id); }
  }
  out.sort((a, b) => a.id.localeCompare(b.id));
  return { findings: out, added, fixed, reopened };
}

/** Register `finding` exceptions whose finding is not an open ledger entry (stale). */
export function staleFindingExceptions(ledger, exceptions) {
  const open = new Set(ledger.filter((f) => !f.fixed).map((f) => f.id));
  return exceptions.filter((e) => !open.has(e.finding)).map((e) => `finding ${e.finding}: excepted in .scan-exceptions.json, but not an open finding in .scan-findings.json (remove the entry)`);
}

/** The job summary. */
export function summaryOf(rows, problems) {
  const order = { overdue: 0, unrecorded: 1, 'within target': 2, excepted: 3, 'no longer reported': 4, 'not checked by this run': 5 };
  const sorted = [...rows].sort((a, b) => (order[a.status] - order[b.status]) || (RANK[b.severity] - RANK[a.severity]) || a.id.localeCompare(b.id));
  const h = (n) => (n === null || n === undefined ? '—' : n < 48 ? `${n} h` : `${Math.floor(n / 24)} d`);
  const lines = ['### Remediation targets', '',
    'Critical 48 hours, high 7 days, medium 30 days, low 90 days (ENGINEERING_STANDARDS.md §9), from when `.scan-findings.json` first recorded the finding.',
    'Only what this workflow\'s gated scanners report is measured: not CodeQL, Dependabot alerts, DAST or findings from outside CI.', '',
    problems.length ? `**${problems.length} problem(s).**` : 'No finding is past its target.', '',
    '| Finding | Severity | First seen | Age | Target | Status |', '|---|---|---|---|---|---|',
    ...sorted.map((r) => `| ${String(r.id).replace(/\\/g, '\\\\').replace(/\|/g, '\\|')} | ${r.severity} | ${r.firstSeen ? r.firstSeen.slice(0, 10) : '—'} | ${h(r.ageHours)} | ${h(r.targetHours)} | ${r.status === 'overdue' || r.status === 'unrecorded' ? `**${r.status}**` : r.status} |`),
    '', ...problems.map((p) => `- ✗ ${p}`), ''];
  return lines.join('\n');
}
