#!/usr/bin/env node
/**
 * The findings ledger and the remediation targets (0.227, §222;
 * ENGINEERING_STANDARDS.md §9, docs/security-scans.md).
 *
 *   node scripts/findings-ledger.mjs check --findings DIR [--strict-unrecorded] [--ledger FILE]
 *   node scripts/findings-ledger.mjs record --findings DIR [--findings DIR]... [--ledger FILE]
 *
 * DIR holds the findings files scan-gate.mjs writes with --findings-out, one
 * per scan job of one run (security-scans.yml keeps them as `findings-*`
 * artifacts; `gh run download <run-id> -p 'findings-*' -D DIR` fetches them).
 *
 * - `check` (the `remediation` job): measures each reported finding against
 *   when .scan-findings.json first recorded it, and fails when one is past
 *   its target (critical 48 hours, high 7 days, medium 30, low 90) without a
 *   valid `finding` exception in .scan-exceptions.json, or when a tracked
 *   tool did not report. With --strict-unrecorded (scheduled runs and pushes
 *   to main) a finding the ledger does not hold fails too, so none goes
 *   undated for long.
 * - `record` (a maintainer, on a branch): adds new findings dated from the
 *   run that reported them, marks fixed what a full run no longer reports,
 *   and reopens a fixed finding that came back with its first date kept.
 *   Give the oldest runs first, or all at once: runs are applied in time order.
 *
 * No network. What it measures is only what CI's gated scanners report
 * (scripts/lib/findings.mjs says what is and is not seen).
 */
import { appendFileSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { assess, mergeReports, readLedger, record, staleFindingExceptions, summaryOf } from './lib/findings.mjs';
import { readScanExceptions } from './lib/scan-exceptions.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

function readRun(dir) {
  const files = readdirSync(dir).filter((n) => n.endsWith('.json'));
  if (files.length === 0) throw new Error(`${dir}: no findings files`);
  return mergeReports(files.map((n) => JSON.parse(readFileSync(join(dir, n), 'utf8'))));
}

function main(argv) {
  const cmd = argv[0];
  const dirs = [];
  let ledgerPath = join(ROOT, '.scan-findings.json');
  let strict = false;
  let now = new Date();
  for (let i = 1; i < argv.length; i++) {
    if (argv[i] === '--findings') dirs.push(resolve(argv[++i] ?? ''));
    else if (argv[i] === '--ledger') ledgerPath = resolve(argv[++i] ?? '');
    else if (argv[i] === '--strict-unrecorded') strict = true;
    else if (argv[i] === '--now') now = new Date(argv[++i]);
    else throw new Error(`unknown argument ${argv[i]}`);
  }
  if (Number.isNaN(now.getTime())) throw new Error('--now must be a time');
  if (dirs.length === 0) throw new Error('--findings DIR is required');
  const ledgerText = readFileSync(ledgerPath, 'utf8');
  const ledger = readLedger(ledgerText);
  const reg = readScanExceptions(readFileSync(join(ROOT, '.scan-exceptions.json'), 'utf8'), now.toISOString().slice(0, 10));
  const findingExc = reg.entries.filter((e) => e?.tool === 'finding');

  if (cmd === 'check') {
    if (dirs.length !== 1) throw new Error('check reads one run: one --findings DIR');
    const run = readRun(dirs[0]);
    const r = assess(ledger.findings, run, findingExc, now, { strictUnrecorded: strict });
    const problems = [...ledger.problems.map((p) => `.scan-findings.json: ${p}`), ...r.problems];
    const text = summaryOf(r.rows, problems);
    console.log(text);
    if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${text}\n`);
    return problems.length ? 1 : 0;
  }
  if (cmd === 'record') {
    if (ledger.problems.length) throw new Error(`.scan-findings.json: ${ledger.problems.join('; ')}`);
    const runs = dirs.map(readRun).sort((a, b) => Date.parse(a.runAt) - Date.parse(b.runAt));
    let findings = ledger.findings;
    for (const run of runs) {
      const r = record(findings, run);
      findings = r.findings;
      console.log(`${run.runAt}: ${r.added.length} added, ${r.fixed.length} marked fixed, ${r.reopened.length} reopened`);
      for (const id of r.added) console.log(`  + ${id}`);
      for (const id of r.fixed) console.log(`  ✓ ${id}`);
      for (const id of r.reopened) console.log(`  ! ${id}`);
    }
    const cfg = JSON.parse(ledgerText);
    cfg.findings = findings;
    writeFileSync(ledgerPath, `${JSON.stringify(cfg, null, 2)}\n`);
    for (const s of staleFindingExceptions(findings, findingExc)) console.log(`  note: ${s}`);
    return 0;
  }
  console.error('usage: findings-ledger.mjs check --findings DIR [--strict-unrecorded] | record --findings DIR [--findings DIR]...');
  return 2;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { process.exitCode = main(process.argv.slice(2)); } catch (e) { console.error(`findings-ledger: ${e.message}`); process.exitCode = 1; }
}
