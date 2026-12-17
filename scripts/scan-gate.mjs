#!/usr/bin/env node
/**
 * The security scans' blocking rule (0.187, §177; docs/security-scans.md).
 *
 *   node scripts/scan-gate.mjs [--gitleaks FILE] [--osv FILE] [--trivy FILE]
 *                              [--govulncheck FILE]... [--semgrep FILE]
 *                              [--shellcheck FILE --shellcheck-files LIST]
 *                              [--cargo-audit FILE] [--bandit FILE] [--ruff FILE]
 *
 * Reads the scanners' JSON reports (as security-scans.yml writes them),
 * prints one table, and exits 1 when anything blocks:
 *
 * - Gitleaks: every finding left after .gitleaks.toml, except the
 *   entropy-only `generic-api-key` rule, which is reported to code scanning
 *   and does not block (it is the one rule that is a guess, not a format).
 * - Trivy: a secret of HIGH or CRITICAL severity; a HIGH or CRITICAL
 *   vulnerability with a fixed version. Misconfigurations report only.
 * - OSV-Scanner: a vulnerability of HIGH or CRITICAL severity (CVSS 7.0 or
 *   more, or the advisory's own HIGH/CRITICAL) with a fixed version.
 * - govulncheck: a vulnerability the code calls (symbol level) with a fixed
 *   version. The Go database carries no severity, so a reachable, fixable
 *   vulnerability is treated as high.
 *
 * - Semgrep (0.195): a result with no inline suppression whose rule is at
 *   `error` level and not tagged LOW or MEDIUM CONFIDENCE, unless
 *   .semgrep-gate.json accepts that rule at that path with a reason. The run
 *   itself must have succeeded (invocations[].executionSuccessful), and a
 *   file Semgrep could not fully read (an error notification, or a syntax or
 *   internal matching error, which Semgrep reports as warnings) blocks unless
 *   the same file lists it as a known parse error, with a reason. Every other result
 *   and notification is listed, not blocking. From 0.225 (§220) every entry
 *   there also needs evidence, an owner and a review date not passed, or
 *   the file is refused and the gate blocks.
 *
 * - ShellCheck (0.224, §219): a comment at `error` or `warning` level (a
 *   parse error is an error). The file list it scanned must be given and
 *   must hold the release commands, the bootstrap and the four shipped POSIX
 *   files (scripts/shell-files.mjs). `info` and `style` are listed.
 * - cargo-audit (0.224): a vulnerability advisory, not withdrawn and not
 *   informational, with a patched version, unless .scan-exceptions.json
 *   accepts that advisory with its reason and an unexpired review date.
 *   RustSec advisories seldom carry a CVSS score, so severity cannot draw the
 *   line; a fixable advisory in the shipped launcher is fixable now. The
 *   report must show a loaded database and a read lockfile. Unmaintained,
 *   unsound, yanked and notice warnings are listed.
 * - Bandit (0.224): an issue of MEDIUM or HIGH severity at MEDIUM or HIGH
 *   confidence; a file Bandit could not parse; a report that scanned no code.
 *   Low severity or low confidence is listed.
 * - Ruff (0.224): every result (ruff.toml selects correctness rules only:
 *   syntax, pyflakes, bugbear, pylint errors). Inline `noqa` and `nosec` are
 *   one rule each and listed in .scan-exceptions.json (§219).
 *
 * Everything else (CodeQL, Semgrep below that bar, Trivy misconfigurations, unfixable or
 * lower-severity vulnerabilities, imported-but-not-called Go vulnerabilities)
 * is reported, never blocking. A report that cannot be read blocks: a scan
 * that did not run is not a clean scan.
 *
 * It never prints a secret: Gitleaks findings are named by rule, file, line
 * and commit only.
 */
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { findingsReport } from './lib/findings.mjs';
import { fileURLToPath } from 'node:url';
import { readScanExceptions, semgrepGateProblems } from './lib/scan-exceptions.mjs';
import { MIN_SHELL_FILES, REQUIRED_SHELL_FILES, SHIPPED } from './shell-files.mjs';

const SEMGREP_EXCEPTIONS = process.env.SEMGREP_EXCEPTIONS ?? '.semgrep-gate.json';
const SCAN_EXCEPTIONS = process.env.SCAN_EXCEPTIONS ?? '.scan-exceptions.json';
export const NONBLOCKING_GITLEAKS_RULES = new Set(['generic-api-key']);
const HIGH = new Set(['HIGH', 'CRITICAL']);

/** Concatenated JSON objects (govulncheck -format json) to an array. */
export function parseJsonStream(text) {
  const out = [];
  let depth = 0, start = -1, inStr = false, esc = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inStr) {
      if (esc) esc = false;
      else if (c === '\\') esc = true;
      else if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') inStr = true;
    else if (c === '{') { if (depth === 0) start = i; depth++; }
    else if (c === '}') { depth--; if (depth === 0) out.push(JSON.parse(text.slice(start, i + 1))); }
  }
  if (depth !== 0 || inStr) throw new Error('truncated JSON stream');
  return out;
}

// kind (0.227): 'finding', or 'scan' for a row about the run itself (an unread file, an incomplete run), which the findings ledger does not track.
const row = (tool, id, where, severity, blocking, why, kind = 'finding') => ({ tool, id, where, severity, blocking, why, kind });

export function gateGitleaks(findings) {
  if (!Array.isArray(findings)) throw new Error('gitleaks: not a JSON array');
  return findings.map((f) => {
    const blocking = !NONBLOCKING_GITLEAKS_RULES.has(f.RuleID);
    return row('gitleaks', f.RuleID, `${f.File}:${f.StartLine}${f.Commit ? ` @${String(f.Commit).slice(0, 8)}` : ''}`, 'secret', blocking,
      blocking ? 'a secret format rule' : 'entropy rule: reported, not blocking');
  });
}

/** The highest CVSS score a group or advisory names, or null. */
function osvScore(group, vuln) {
  const n = Number.parseFloat(group?.max_severity ?? '');
  if (Number.isFinite(n)) return n;
  const s = String(vuln?.database_specific?.severity ?? '').toUpperCase();
  if (s === 'CRITICAL') return 9.0;
  if (s === 'HIGH') return 7.0;
  if (s === 'MODERATE' || s === 'MEDIUM') return 4.0;
  if (s === 'LOW') return 1.0;
  return null;
}

const osvFixed = (vuln, pkgName) => (vuln.affected ?? [])
  .filter((a) => !a.package?.name || a.package.name === pkgName)
  .some((a) => (a.ranges ?? []).some((r) => (r.events ?? []).some((e) => typeof e.fixed === 'string' && e.fixed)));

export function gateOsv(report) {
  if (!report || !Array.isArray(report.results ?? [])) throw new Error('osv: no results array');
  const rows = [];
  for (const res of report.results ?? []) {
    for (const p of res.packages ?? []) {
      const vulns = new Map((p.vulnerabilities ?? []).map((v) => [v.id, v]));
      const groups = p.groups?.length ? p.groups : [...vulns.keys()].map((id) => ({ ids: [id] }));
      for (const g of groups) {
        const v = g.ids.map((id) => vulns.get(id)).find(Boolean) ?? { id: g.ids[0] };
        const score = osvScore(g, v);
        const fixed = osvFixed(v, p.package?.name);
        const high = score !== null && score >= 7.0;
        rows.push(row('osv-scanner', g.ids[0], `${p.package?.name}@${p.package?.version} (${res.source?.path?.split('/').pop() ?? '?'})`,
          score === null ? 'unknown' : String(score), high && fixed, high ? (fixed ? 'high, fix available' : 'high, no fix yet') : 'below high'));
      }
    }
  }
  return rows;
}

export function gateTrivy(report) {
  if (!report || !Array.isArray(report.Results ?? [])) throw new Error('trivy: no Results array');
  const rows = [];
  for (const r of report.Results ?? []) {
    for (const v of r.Vulnerabilities ?? []) {
      const fixed = !!v.FixedVersion;
      const blocking = HIGH.has(v.Severity) && fixed;
      rows.push(row('trivy', v.VulnerabilityID, `${v.PkgName}@${v.InstalledVersion} (${r.Target})`, v.Severity, blocking,
        HIGH.has(v.Severity) ? (fixed ? 'high, fix available' : 'high, no fix yet') : 'below high'));
    }
    for (const s of r.Secrets ?? []) {
      rows.push(row('trivy', s.RuleID, `${r.Target}:${s.StartLine}`, s.Severity, HIGH.has(s.Severity), 'secret'));
    }
    for (const m of r.Misconfigurations ?? []) {
      if (m.Status !== 'FAIL') continue;
      rows.push(row('trivy', m.ID, r.Target, m.Severity, false, 'misconfiguration: reported, not blocking'));
    }
  }
  return rows;
}

export function gateGovulncheck(objects) {
  const rows = [];
  const seen = new Set();
  for (const o of objects) {
    const f = o.finding;
    if (!f) continue;
    const called = !!f.trace?.[0]?.function;
    const key = `${f.osv}|${called}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const fixed = !!f.fixed_version;
    rows.push(row('govulncheck', f.osv, `${f.trace?.[0]?.module ?? '?'}@${f.trace?.[0]?.version ?? '?'}`, called ? 'called' : 'not called',
      called && fixed, called ? (fixed ? 'called, fix available' : 'called, no fix yet') : 'imported or required only'));
  }
  return rows;
}

/**
 * .semgrep-gate.json: the documented exceptions (0.195). Every entry needs a
 * reason and, from 0.225 (§220, standards §9), evidence, an owner and a review
 * date that has not passed; otherwise the file is refused and the gate blocks.
 * `today` is YYYY-MM-DD (UTC).
 */
export function readSemgrepExceptions(text, today = new Date().toISOString().slice(0, 10)) {
  const cfg = JSON.parse(text);
  const accepted = cfg.accepted ?? [], parse = cfg.knownParseErrors ?? [];
  if (!Array.isArray(accepted) || !Array.isArray(parse)) throw new Error('semgrep exceptions: accepted and knownParseErrors must be arrays');
  for (const e of accepted) if (typeof e?.rule !== 'string' || typeof e?.path !== 'string' || typeof e?.reason !== 'string' || e.reason.trim().length < 10) throw new Error(`semgrep exceptions: an accepted entry needs rule, path and a reason (${JSON.stringify(e)})`);
  for (const e of parse) if (typeof e?.path !== 'string' || typeof e?.reason !== 'string' || e.reason.trim().length < 10) throw new Error(`semgrep exceptions: a known parse error needs path and a reason (${JSON.stringify(e)})`);
  const problems = semgrepGateProblems(cfg, today);
  if (problems.length) throw new Error(`semgrep exceptions: ${problems.join('; ')}`);
  return { accepted, knownParseErrors: parse };
}

const confidenceOf = (rule) => {
  const tags = rule?.properties?.tags ?? [];
  for (const c of ['LOW', 'MEDIUM', 'HIGH']) if (tags.includes(`${c} CONFIDENCE`)) return c;
  return 'unstated';
};

export function gateSemgrep(sarif, exceptions = { accepted: [], knownParseErrors: [] }) {
  if (!sarif || sarif.version !== '2.1.0' || !Array.isArray(sarif.runs) || sarif.runs.length === 0) throw new Error('semgrep: not a SARIF 2.1.0 report with runs');
  const rows = [];
  for (const run of sarif.runs) {
    const driver = run?.tool?.driver;
    if (!driver || !/semgrep/i.test(driver.name ?? '')) throw new Error(`semgrep: the report's tool is ${JSON.stringify(driver?.name ?? null)}, not Semgrep`);
    if (!Array.isArray(run.results)) throw new Error('semgrep: a run has no results array');
    const rules = Array.isArray(driver.rules) ? driver.rules : [];
    if (rules.length === 0) throw new Error('semgrep: no rules ran (an empty configuration is not a scan)');
    const ruleById = new Map(rules.map((r) => [r.id, r]));
    for (const inv of run.invocations ?? []) {
      if (inv.executionSuccessful === false) rows.push(row('semgrep', 'execution', 'run', 'error', true, 'Semgrep reported that the scan did not complete', 'scan'));
      for (const n of inv.toolExecutionNotifications ?? []) {
        const uri = n.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? '';
        const text = String(n.message?.text ?? '');
        const known = exceptions.knownParseErrors.find((k) => (uri && uri === k.path) || text.includes(k.path));
        // A file Semgrep could not fully read: an error notification, or a
        // syntax or internal matching error (Semgrep reports those as warnings).
        const isError = n.level === 'error' || /syntax error|internal matching error|parse/i.test(`${n.descriptor?.id ?? ''} ${text}`);
        const where = (uri || text).replace(/\s+/g, ' ').slice(0, 140);
        rows.push(row('semgrep', n.descriptor?.id ?? 'notification', where, n.level ?? 'note', isError && !known,
          isError ? (known ? `not fully scanned, known: ${known.reason}` : 'not fully scanned: an unlisted file blocks') : 'scanner note', 'scan'));
      }
    }
    for (const r of run.results) {
      if (Array.isArray(r.suppressions) && r.suppressions.length) continue; // an inline Semgrep suppression, each with its rule and reason
      const rule = ruleById.get(r.ruleId);
      const level = r.level ?? rule?.defaultConfiguration?.level ?? 'warning';
      const conf = confidenceOf(rule);
      const where = r.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? '?';
      const line = r.locations?.[0]?.physicalLocation?.region?.startLine;
      const high = level === 'error' && conf !== 'LOW' && conf !== 'MEDIUM';
      const ok = high && exceptions.accepted.find((e) => e.rule === r.ruleId && e.path === where);
      rows.push(row('semgrep', r.ruleId, line ? `${where}:${line}` : where, `${level}, ${conf.toLowerCase()} confidence`, high && !ok,
        high ? (ok ? `accepted: ${ok.reason}` : 'high severity, high confidence: blocks') : 'below the blocking bar'));
    }
  }
  return rows;
}

/** ShellCheck's json1 report, and the list of files it was given (0.224). */
export function gateShellcheck(report, files) {
  if (!report || !Array.isArray(report.comments)) throw new Error('shellcheck: not a json1 report (no comments array)');
  if (!Array.isArray(files)) throw new Error('shellcheck: the list of scanned files is required (--shellcheck-files)');
  const missing = [...REQUIRED_SHELL_FILES.filter((f) => !files.includes(f)), ...SHIPPED.filter((n) => !files.some((f) => f.endsWith(`/${n}`)))];
  if (missing.length) throw new Error(`shellcheck: the scan did not include ${missing.join(', ')}`);
  if (files.length < MIN_SHELL_FILES + SHIPPED.length) throw new Error(`shellcheck: only ${files.length} files scanned`);
  return report.comments.map((c) => {
    const blocking = c.level === 'error' || c.level === 'warning';
    return row('shellcheck', `SC${c.code}`, `${c.file}:${c.line}`, c.level, blocking,
      blocking ? `${String(c.message ?? '').slice(0, 100)}` : `listed, not blocking: ${String(c.message ?? '').slice(0, 80)}`);
  });
}

/** cargo-audit's JSON report (0.224). `accepted` is the register's cargo-audit entries. */
export function gateCargoAudit(report, accepted = []) {
  if (!report || !report.vulnerabilities || !Array.isArray(report.vulnerabilities.list)) throw new Error('cargo-audit: no vulnerabilities list');
  if (!(Number(report.database?.['advisory-count']) > 0)) throw new Error('cargo-audit: no advisory database was loaded');
  if (!(Number(report.lockfile?.['dependency-count']) > 0)) throw new Error('cargo-audit: no lockfile dependencies were read');
  const rows = [];
  for (const v of report.vulnerabilities.list) {
    const a = v.advisory ?? {};
    const where = `${v.package?.name}@${v.package?.version}`;
    if (a.withdrawn) { rows.push(row('cargo-audit', a.id, where, 'withdrawn', false, 'withdrawn advisory')); continue; }
    const fixed = (v.versions?.patched ?? []).length > 0;
    const ok = accepted.find((e) => e.rule === a.id);
    const informational = !!a.informational;
    const blocking = !informational && fixed && !ok;
    rows.push(row('cargo-audit', a.id, where, informational ? String(a.informational) : (a.cvss ? 'vulnerability (CVSS)' : 'vulnerability'), blocking,
      informational ? 'informational' : !fixed ? 'no patched version yet' : ok ? `accepted: ${ok.reason}` : 'patched version available: blocks'));
  }
  for (const [kind, list] of Object.entries(report.warnings ?? {})) {
    for (const w of list ?? []) {
      rows.push(row('cargo-audit', w.advisory?.id ?? kind, `${w.package?.name}@${w.package?.version}`, kind, false, `${kind}: listed, not blocking`));
    }
  }
  return rows;
}

const BANDIT_GATED = new Set(['MEDIUM', 'HIGH']);
/** Bandit's JSON report (0.224). */
export function gateBandit(report) {
  if (!report || !Array.isArray(report.results) || !Array.isArray(report.errors)) throw new Error('bandit: no results or errors array');
  if (!(Number(report.metrics?._totals?.loc) > 0)) throw new Error('bandit: the report scanned no code');
  const rows = report.errors.map((e) => row('bandit', 'error', String(e.filename ?? '?'), 'error', true, `not scanned: ${String(e.reason ?? '').slice(0, 100)}`, 'scan'));
  for (const r of report.results) {
    const blocking = BANDIT_GATED.has(r.issue_severity) && BANDIT_GATED.has(r.issue_confidence);
    rows.push(row('bandit', r.test_id, `${r.filename}:${r.line_number}`, `${String(r.issue_severity).toLowerCase()}, ${String(r.issue_confidence).toLowerCase()} confidence`, blocking,
      blocking ? String(r.issue_text ?? '').slice(0, 100) : 'below the blocking bar'));
  }
  return rows;
}

/** Ruff's JSON report (0.224): every result blocks. */
export function gateRuff(report) {
  if (!Array.isArray(report)) throw new Error('ruff: not a JSON array of results');
  return report.map((r) => row('ruff', r.code ?? 'syntax-error', `${r.filename}:${r.location?.row ?? '?'}`, 'error', true, String(r.message ?? '').slice(0, 100)));
}

function main(argv) {
  const rows = [];
  const errors = [];
  const read = new Set();
  // 0.227 (§222): --findings-out FILE writes what this run reported, for the
  // findings ledger (scripts/findings-ledger.mjs); --scope partial marks a
  // run that read only part of what the tool covers (Gitleaks on a commit range).
  const opt = (name) => {
    const at = argv.indexOf(name);
    if (at < 0) return undefined;
    const v = argv[at + 1];
    argv = [...argv.slice(0, at), ...argv.slice(at + 2)];
    return v ?? '';
  };
  const findingsOut = opt('--findings-out');
  const scope = opt('--scope') ?? 'full';
  if (scope !== 'full' && scope !== 'partial') errors.push(`--scope must be full or partial, not ${JSON.stringify(scope)}`);
  const scFilesAt = argv.indexOf('--shellcheck-files');
  let scFiles;
  if (scFilesAt >= 0) {
    try { scFiles = readFileSync(resolve(argv[scFilesAt + 1] ?? ''), 'utf8').split('\n').filter(Boolean); }
    catch (e) { errors.push(`--shellcheck-files: ${e.message} (a scan whose files are unknown blocks)`); }
    argv = [...argv.slice(0, scFilesAt), ...argv.slice(scFilesAt + 2)];
  }
  for (let i = 0; i < argv.length; i += 2) {
    const flag = argv[i], file = argv[i + 1];
    if (!file) { errors.push(`${flag} needs a file`); continue; }
    try {
      const text = readFileSync(resolve(file), 'utf8');
      if (flag === '--gitleaks') rows.push(...gateGitleaks(JSON.parse(text)));
      else if (flag === '--osv') rows.push(...gateOsv(JSON.parse(text)));
      else if (flag === '--trivy') rows.push(...gateTrivy(JSON.parse(text)));
      else if (flag === '--govulncheck') rows.push(...gateGovulncheck(parseJsonStream(text)));
      else if (flag === '--semgrep') rows.push(...gateSemgrep(JSON.parse(text), readSemgrepExceptions(readFileSync(resolve(SEMGREP_EXCEPTIONS), 'utf8'))));
      else if (flag === '--shellcheck') rows.push(...gateShellcheck(JSON.parse(text), scFiles));
      else if (flag === '--cargo-audit') {
        const reg = readScanExceptions(readFileSync(resolve(SCAN_EXCEPTIONS), 'utf8'));
        for (const p of reg.problems) rows.push(row('cargo-audit', 'exceptions', SCAN_EXCEPTIONS, 'error', true, p, 'scan'));
        rows.push(...gateCargoAudit(JSON.parse(text), reg.entries.filter((e) => e.tool === 'cargo-audit')));
      }
      else if (flag === '--bandit') rows.push(...gateBandit(JSON.parse(text)));
      else if (flag === '--ruff') rows.push(...gateRuff(JSON.parse(text)));
      else { errors.push(`unknown flag ${flag}`); continue; }
      read.add(flag.slice(2));
    } catch (e) {
      errors.push(`${flag} ${file}: ${e.message} (a report that cannot be read blocks)`);
    }
  }
  const blocking = rows.filter((r) => r.blocking);
  const lines = ['| Tool | Finding | Where | Severity | Blocks | Why |', '|---|---|---|---|---|---|',
    ...rows.map((r) => `| ${r.tool} | ${r.id} | ${String(r.where).replace(/\\/g, '\\\\').replace(/\|/g, '\\|')} | ${r.severity} | ${r.blocking ? '**yes**' : 'no'} | ${r.why} |`)];
  const summary = [`### Security scan gate`, '', `${rows.length} finding(s), ${blocking.length} blocking${errors.length ? `, ${errors.length} unreadable report(s)` : ''}.`, '',
    ...(rows.length ? lines : []), ...errors.map((e) => `- ✗ ${e}`), ''].join('\n');
  console.log(summary);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${summary}\n`);
  if (findingsOut) {
    // Only the tools whose report was read: a tool that did not report has unknown findings, not none.
    const out = findingsReport(rows, [...read].map((t) => ({ tool: t, scope: t === 'gitleaks' ? scope : 'full' })), new Date());
    mkdirSync(dirname(resolve(findingsOut)), { recursive: true });
    writeFileSync(resolve(findingsOut), `${JSON.stringify(out, null, 2)}\n`);
  }
  return blocking.length || errors.length ? 1 : 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
