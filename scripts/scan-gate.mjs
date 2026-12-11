#!/usr/bin/env node
/**
 * The security scans' blocking rule (0.187, §177; docs/security-scans.md).
 *
 *   node scripts/scan-gate.mjs [--gitleaks FILE] [--osv FILE] [--trivy FILE]
 *                              [--govulncheck FILE]...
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
 * Everything else (CodeQL, Semgrep, Trivy misconfigurations, unfixable or
 * lower-severity vulnerabilities, imported-but-not-called Go vulnerabilities)
 * is reported, never blocking. A report that cannot be read blocks: a scan
 * that did not run is not a clean scan.
 *
 * It never prints a secret: Gitleaks findings are named by rule, file, line
 * and commit only.
 */
import { appendFileSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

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

const row = (tool, id, where, severity, blocking, why) => ({ tool, id, where, severity, blocking, why });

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

function main(argv) {
  const rows = [];
  const errors = [];
  for (let i = 0; i < argv.length; i += 2) {
    const flag = argv[i], file = argv[i + 1];
    if (!file) { errors.push(`${flag} needs a file`); continue; }
    try {
      const text = readFileSync(resolve(file), 'utf8');
      if (flag === '--gitleaks') rows.push(...gateGitleaks(JSON.parse(text)));
      else if (flag === '--osv') rows.push(...gateOsv(JSON.parse(text)));
      else if (flag === '--trivy') rows.push(...gateTrivy(JSON.parse(text)));
      else if (flag === '--govulncheck') rows.push(...gateGovulncheck(parseJsonStream(text)));
      else errors.push(`unknown flag ${flag}`);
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
  return blocking.length || errors.length ? 1 : 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
