#!/usr/bin/env node
/**
 * The security scans' blocking rule (0.187, §177; docs/security-scans.md).
 *
 *   node scripts/scan-gate.mjs [--gitleaks FILE] [--osv FILE] [--trivy FILE]
 *                              [--govulncheck FILE]... [--semgrep FILE --semgrep-json FILE]
 *                              [--shellcheck FILE --shellcheck-files LIST]
 *                              [--cargo-audit FILE] [--bandit FILE] [--ruff FILE]
 *                              [--actionlint FILE --actionlint-files LIST]
 *                              [--psscriptanalyzer FILE --psscriptanalyzer-files LIST
 *                               --psscriptanalyzer-baseline FILE]
 *                              [--psscriptanalyzer-runtime FILE --psscriptanalyzer-runtime-files LIST
 *                               --psscriptanalyzer-runtime-baseline FILE]
 *                              [--clippy FILE --clippy-baseline FILE]
 *                              [--result-out FILE]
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
 *   the same file lists it as a known parse error, with a reason. From 0.236
 *   (§231) --semgrep needs --semgrep-json, the same run's JSON report: a
 *   file skipped for its size, or a rule timeout not in knownTimeouts,
 *   blocks. Every other result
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
 * - actionlint (0.232, §224): every error, the shellcheck findings it
 *   reports for run: blocks included. The workflow list must be given.
 * - PSScriptAnalyzer (0.232): an Error or ParseError blocks; Warnings are
 *   counted against .psscriptanalyzer-baseline.json and block when they
 *   rise. The file list must hold the bootstrap, wua.ps1 and the four
 *   generated Windows scripts (scripts/powershell-files.mjs).
 *   From 0.236 (§231) --psscriptanalyzer-runtime gates, the same way and
 *   against its own baseline (.psscriptanalyzer-runtime-baseline.json),
 *   the PowerShell the API assembles at run time
 *   (scripts/powershell-runtime-files.mjs): its list must hold every fixed
 *   name and the starter catalog's scripts.
 * - clippy (0.232): a compile error blocks; warnings are counted against
 *   apps/launcher/src-tauri/clippy-baseline.json and block when they rise.
 *   A baseline never measured (null) blocks on any warning.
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
import { GENERATED as GENERATED_POWERSHELL, REQUIRED_POWERSHELL_FILES } from './powershell-files.mjs';
import { RUNTIME as RUNTIME_POWERSHELL, MIN_STARTER_SCRIPTS } from './powershell-runtime-files.mjs';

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
  const accepted = cfg.accepted ?? [], parse = cfg.knownParseErrors ?? [], timeouts = cfg.knownTimeouts ?? [];
  if (!Array.isArray(accepted) || !Array.isArray(parse) || !Array.isArray(timeouts)) throw new Error('semgrep exceptions: accepted, knownParseErrors and knownTimeouts must be arrays');
  for (const e of timeouts) if (typeof e?.rule !== 'string' || typeof e?.path !== 'string' || typeof e?.reason !== 'string' || e.reason.trim().length < 10) throw new Error(`semgrep exceptions: a known timeout needs rule, path and a reason (${JSON.stringify(e)})`);
  for (const e of accepted) if (typeof e?.rule !== 'string' || typeof e?.path !== 'string' || typeof e?.reason !== 'string' || e.reason.trim().length < 10) throw new Error(`semgrep exceptions: an accepted entry needs rule, path and a reason (${JSON.stringify(e)})`);
  for (const e of parse) if (typeof e?.path !== 'string' || typeof e?.reason !== 'string' || e.reason.trim().length < 10) throw new Error(`semgrep exceptions: a known parse error needs path and a reason (${JSON.stringify(e)})`);
  const problems = semgrepGateProblems(cfg, today);
  if (problems.length) throw new Error(`semgrep exceptions: ${problems.join('; ')}`);
  return { accepted, knownParseErrors: parse, knownTimeouts: timeouts };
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

/**
 * Semgrep's JSON report of the same run (0.236, §231): `--json-output` with
 * `--verbose`, which is the only place Semgrep lists the files it skipped
 * and why (the SARIF has no such list: a file skipped for its size leaves
 * no trace there). A file skipped for its size (`exceeded_size_limit`)
 * blocks: raise --max-target-bytes, or exclude the file by name in
 * .semgrepignore, registered with its reason, evidence, owner and review
 * date (§220). A rule that timed out on a file, or a file it gave up on
 * after too many timeouts, is a file not fully scanned and blocks the same
 * way, unless .semgrep-gate.json's knownTimeouts lists that rule at that
 * path with its reason, evidence, owner and review date (then it is listed
 * as partly scanned; a listed timeout that no longer happens asks to be
 * removed). A report with no skipped list (no --verbose) cannot say what
 * was left out, and is refused.
 */
export function gateSemgrepPaths(report, sarifVersion = null, exceptions = { knownTimeouts: [] }) {
  if (!report || typeof report !== 'object' || !report.paths || !Array.isArray(report.paths.scanned)) throw new Error('semgrep json: not a Semgrep JSON report (no paths.scanned)');
  if (!Array.isArray(report.paths.skipped)) throw new Error('semgrep json: no paths.skipped list (Semgrep lists skipped files only with --verbose): which files were not read is unknown');
  if (report.paths.scanned.length === 0) throw new Error('semgrep json: no file was scanned');
  if (sarifVersion && report.version && report.version !== sarifVersion) throw new Error(`semgrep json: version ${report.version} is not the SARIF's ${sarifVersion} (two different runs)`);
  const rows = [];
  for (const s of report.paths.skipped) {
    const where = String(s?.path ?? '?');
    if (s?.reason === 'exceeded_size_limit') {
      rows.push(row('semgrep', 'exceeded_size_limit', where, 'error', true, 'not scanned: over --max-target-bytes; raise the limit, or exclude it by name in .semgrepignore with its .scan-exceptions.json entry', 'scan'));
    } else if (s?.reason === 'too_many_matching_timeouts' || s?.reason === 'timeout') {
      rows.push(row('semgrep', String(s.reason), where, 'error', true, 'not fully scanned: Semgrep gave up on it after rule timeouts', 'scan'));
    }
  }
  const timedOut = new Map();
  for (const e of Array.isArray(report.errors) ? report.errors : []) {
    if (String(e?.type ?? '') === 'Timeout' && e.path) timedOut.set(e.path, [...(timedOut.get(e.path) ?? []), e.rule_id ?? '?']);
  }
  const known = exceptions.knownTimeouts ?? [];
  for (const [where, ids] of timedOut) {
    const unlisted = ids.filter((id) => !known.some((k) => k.path === where && k.rule === id));
    if (unlisted.length) rows.push(row('semgrep', 'timeout', where, 'error', true, `not fully scanned: ${unlisted.length} rule(s) timed out (${unlisted.slice(0, 3).join(', ')}${unlisted.length > 3 ? ', ...' : ''})`, 'scan'));
    const listed = ids.filter((id) => !unlisted.includes(id));
    if (listed.length) rows.push(row('semgrep', 'timeout', where, 'warning', false, `partly scanned, known: ${listed.join(', ')} time out on it (.semgrep-gate.json knownTimeouts)`, 'scan'));
  }
  // A known timeout that did not happen is stale: say so, so it is removed.
  for (const k of known) {
    if (!(timedOut.get(k.path) ?? []).includes(k.rule)) rows.push({ ...row('semgrep', 'timeout', k.path, 'note', false, `${k.rule} no longer times out here: remove it from knownTimeouts`, 'scan'), warn: true });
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

/** actionlint's JSON report (0.232, §224): every error blocks, its shellcheck findings included. */
export function gateActionlint(report, files) {
  if (!Array.isArray(report)) throw new Error('actionlint: not a JSON array of errors');
  if (!Array.isArray(files)) throw new Error('actionlint: the list of scanned workflows is required (--actionlint-files)');
  if (files.length < MIN_WORKFLOWS || !files.includes('.github/workflows/ci.yml') || !files.includes('.github/workflows/security-scans.yml')) {
    throw new Error(`actionlint: only ${files.length} workflow(s) scanned, or ci.yml or security-scans.yml missing`);
  }
  return report.map((e) => row('actionlint', e.kind ?? 'error', `${e.filepath}:${e.line}`, 'error', true, String(e.message ?? '').slice(0, 140), 'scan'));
}
export const MIN_WORKFLOWS = 5;

/**
 * A warnings baseline (0.232, §224): { warnings: N } where N is a whole
 * number, or null while it has never been measured (then any warning
 * blocks: an unmeasured baseline is not a clean one). Throws on anything else.
 */
export function readWarningsBaseline(text, tool) {
  const b = JSON.parse(text);
  if (!b || b.tool !== tool) throw new Error(`the baseline is not ${tool}'s`);
  if (!(b.warnings === null || (Number.isInteger(b.warnings) && b.warnings >= 0))) throw new Error('the baseline\'s warnings is not a whole number or null');
  if (b.warnings !== null && !/^\d{4}-\d{2}-\d{2}$/.test(b.measured ?? '')) throw new Error('a measured baseline needs its date (measured: YYYY-MM-DD)');
  return b;
}

/** One row for a warnings count against its baseline; `warn` marks a count that fell (lower the baseline). */
function baselineRow(tool, count, baseline, byRule) {
  const where = Object.entries(byRule).sort((a, b) => b[1] - a[1]).map(([r, n]) => `${r} ${n}`).join(', ') || 'none';
  if (baseline.warnings === null) {
    return { ...row(tool, 'warnings-baseline', where, 'warning', count > 0, count > 0
      ? `${count} warning(s) and no measured baseline: record ${count} in the baseline file with today's date, after reading them`
      : 'no warnings, and no baseline recorded yet: record 0'), kind: 'scan', warn: count === 0 };
  }
  if (count > baseline.warnings) return { ...row(tool, 'warnings-baseline', where, 'warning', true, `${count} warning(s), more than the baseline's ${baseline.warnings} (${baseline.measured}): fix the new ones`), kind: 'scan' };
  if (count < baseline.warnings) return { ...row(tool, 'warnings-baseline', where, 'warning', false, `${count} warning(s), fewer than the baseline's ${baseline.warnings}: lower it to ${count}`), kind: 'scan', warn: true };
  return { ...row(tool, 'warnings-baseline', where, 'warning', false, `${count} warning(s), the baseline's ${baseline.warnings} (${baseline.measured})`), kind: 'scan' };
}

/** What each PSScriptAnalyzer list must hold: the tracked and generated files (0.232), and (0.236, §231) the PowerShell the API assembles at run time. */
export const PSSA_TRACKED = { tool: 'psscriptanalyzer', flag: '--psscriptanalyzer-files', files: REQUIRED_POWERSHELL_FILES, names: GENERATED_POWERSHELL };
export const PSSA_RUNTIME = { tool: 'psscriptanalyzer-runtime', flag: '--psscriptanalyzer-runtime-files', files: [], names: RUNTIME_POWERSHELL, minMatching: [/\/starter-\d{2}\.ps1$/, MIN_STARTER_SCRIPTS] };

/**
 * PSScriptAnalyzer's report (0.232, §224), as scripts/psscriptanalyzer.ps1
 * writes it: an Error or a ParseError blocks; Warnings are counted against
 * the committed baseline and block when they rise; Information is counted.
 */
export function gatePsscriptanalyzer(report, files, baseline, need = PSSA_TRACKED) {
  const tool = need.tool;
  if (!Array.isArray(report?.diagnostics) || !Array.isArray(report?.files)) throw new Error(`${tool}: no diagnostics or files array`);
  if (!Array.isArray(files)) throw new Error(`${tool}: the list of scanned files is required (${need.flag})`);
  const missing = [...need.files.filter((f) => !files.includes(f)), ...need.names.filter((n) => !files.some((f) => f.endsWith(`/${n}`)))];
  if (need.minMatching) {
    const [re, min] = need.minMatching;
    const n = files.filter((f) => re.test(f)).length;
    if (n < min) missing.push(`at least ${min} files matching ${re} (${n} listed)`);
  }
  if (missing.length) throw new Error(`${tool}: the scan did not include ${missing.join(', ')}`);
  const unread = files.filter((f) => !report.files.includes(f));
  if (unread.length) throw new Error(`${tool}: the report does not cover ${unread.join(', ')}`);
  const rows = [];
  const byRule = {};
  let warnings = 0, info = 0;
  for (const d of report.diagnostics) {
    const sev = String(d.severity);
    if (sev === 'Error' || sev === 'ParseError') {
      rows.push(row('psscriptanalyzer', d.rule ?? sev, `${d.file}:${d.line}`, sev.toLowerCase(), true, String(d.message ?? '').slice(0, 120)));
    } else if (sev === 'Warning') { warnings++; byRule[d.rule] = (byRule[d.rule] ?? 0) + 1; }
    else if (sev === 'Information') info++;
    else rows.push(row('psscriptanalyzer', d.rule ?? '?', `${d.file}:${d.line}`, sev, true, `unknown severity ${JSON.stringify(sev)}`, 'scan'));
  }
  rows.push(baselineRow(tool, warnings, baseline, byRule));
  if (info) rows.push({ ...row('psscriptanalyzer', 'information', `${files.length} files`, 'information', false, `${info} information note(s), listed in the report`), kind: 'scan' });
  return rows;
}

/**
 * cargo clippy --message-format=json (0.232, §224): a compile error blocks;
 * warnings, counted once each (--all-targets reports a lib warning for
 * every target), against the committed baseline.
 */
export function gateClippy(messages, baseline) {
  if (!Array.isArray(messages)) throw new Error('clippy: not a JSON message stream');
  if (!messages.some((m) => m.reason === 'build-finished')) throw new Error('clippy: the build did not finish');
  if (!messages.some((m) => m.reason === 'compiler-artifact')) throw new Error('clippy: nothing was compiled');
  const rows = [];
  const seen = new Set();
  const byRule = {};
  for (const m of messages) {
    if (m.reason !== 'compiler-message' || !m.message) continue;
    const msg = m.message;
    const span = (msg.spans ?? []).find((s) => s.is_primary) ?? (msg.spans ?? [])[0];
    if (!span) continue; // "N warnings emitted" and the like
    const code = msg.code?.code ?? msg.level;
    const key = `${code}|${span.file_name}|${span.line_start}|${span.column_start}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (msg.level === 'error' || msg.level === 'error: internal compiler error') rows.push(row('clippy', code, `${span.file_name}:${span.line_start}`, 'error', true, String(msg.message ?? '').slice(0, 120)));
    else if (msg.level === 'warning') byRule[code] = (byRule[code] ?? 0) + 1;
  }
  const warnings = Object.values(byRule).reduce((a, b) => a + b, 0);
  rows.push(baselineRow('clippy', warnings, baseline, byRule));
  return rows;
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
  const resultOut = opt('--result-out');
  // The same for the other scanners given a list of files (0.232).
  const listOpt = (name) => {
    const v = opt(name);
    if (v === undefined) return undefined;
    try { return readFileSync(resolve(v), 'utf8').split('\n').filter(Boolean); }
    catch (e) { errors.push(`${name}: ${e.message} (a scan whose files are unknown blocks)`); return undefined; }
  };
  // 0.232 (§224): actionlint, PSScriptAnalyzer and clippy.
  const alFiles = listOpt('--actionlint-files');
  const psFiles = listOpt('--psscriptanalyzer-files');
  const psBaseline = opt('--psscriptanalyzer-baseline');
  const clippyBaseline = opt('--clippy-baseline');
  // 0.236 (§231): the Semgrep JSON report beside --semgrep's SARIF, and the
  // PSScriptAnalyzer report over the PowerShell the API assembles at run time.
  const semgrepJson = opt('--semgrep-json');
  const psRuntimeFiles = listOpt('--psscriptanalyzer-runtime-files');
  const psRuntimeBaseline = opt('--psscriptanalyzer-runtime-baseline');
  const baselineOf = (file, tool) => {
    if (!file) throw new Error(`--${tool}-baseline FILE is required`);
    return readWarningsBaseline(readFileSync(resolve(file), 'utf8'), tool);
  };
  for (let i = 0; i < argv.length; i += 2) {
    const flag = argv[i], file = argv[i + 1];
    if (!file) { errors.push(`${flag} needs a file`); continue; }
    try {
      const text = readFileSync(resolve(file), 'utf8');
      if (flag === '--gitleaks') rows.push(...gateGitleaks(JSON.parse(text)));
      else if (flag === '--osv') rows.push(...gateOsv(JSON.parse(text)));
      else if (flag === '--trivy') rows.push(...gateTrivy(JSON.parse(text)));
      else if (flag === '--govulncheck') rows.push(...gateGovulncheck(parseJsonStream(text)));
      else if (flag === '--semgrep') {
        const sarif = JSON.parse(text);
        const ex = readSemgrepExceptions(readFileSync(resolve(SEMGREP_EXCEPTIONS), 'utf8'));
        rows.push(...gateSemgrep(sarif, ex));
        // 0.236 (§231): the same run's JSON report, for the files it skipped.
        if (!semgrepJson) throw new Error('--semgrep-json FILE is required: without it, which files Semgrep skipped is unknown');
        rows.push(...gateSemgrepPaths(JSON.parse(readFileSync(resolve(semgrepJson), 'utf8')), sarif.runs?.[0]?.tool?.driver?.semanticVersion ?? null, ex));
      }
      else if (flag === '--shellcheck') rows.push(...gateShellcheck(JSON.parse(text), scFiles));
      else if (flag === '--cargo-audit') {
        const reg = readScanExceptions(readFileSync(resolve(SCAN_EXCEPTIONS), 'utf8'));
        for (const p of reg.problems) rows.push(row('cargo-audit', 'exceptions', SCAN_EXCEPTIONS, 'error', true, p, 'scan'));
        rows.push(...gateCargoAudit(JSON.parse(text), reg.entries.filter((e) => e.tool === 'cargo-audit')));
      }
      else if (flag === '--bandit') rows.push(...gateBandit(JSON.parse(text)));
      else if (flag === '--ruff') rows.push(...gateRuff(JSON.parse(text)));
      else if (flag === '--actionlint') rows.push(...gateActionlint(JSON.parse(text), alFiles));
      else if (flag === '--psscriptanalyzer') rows.push(...gatePsscriptanalyzer(JSON.parse(text.replace(/^\uFEFF/, '')), psFiles, baselineOf(psBaseline, 'psscriptanalyzer')));
      else if (flag === '--psscriptanalyzer-runtime') rows.push(...gatePsscriptanalyzer(JSON.parse(text.replace(/^\uFEFF/, '')), psRuntimeFiles, baselineOf(psRuntimeBaseline, 'psscriptanalyzer-runtime'), PSSA_RUNTIME));
      else if (flag === '--clippy') rows.push(...gateClippy(parseJsonStream(text), baselineOf(clippyBaseline, 'clippy')));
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
  if (resultOut) {
    // For scripts/check-result.mjs (0.232): FAIL when anything blocks or a
    // report was unreadable, WARNING when a row asks for attention.
    const state = blocking.length || errors.length ? 'FAIL' : rows.some((r) => r.warn) ? 'WARNING' : 'PASS';
    const detail = state === 'FAIL' ? `${blocking.length} blocking, ${errors.length} unreadable` : rows.filter((r) => r.warn || r.kind === 'scan').map((r) => r.why).join('; ');
    mkdirSync(dirname(resolve(resultOut)), { recursive: true });
    writeFileSync(resolve(resultOut), `${JSON.stringify({ state, detail })}\n`);
  }
  return blocking.length || errors.length ? 1 : 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
