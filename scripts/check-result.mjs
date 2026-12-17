#!/usr/bin/env node
/**
 * One check's result, in one of six states (0.232, §224; the owner's
 * directive of 2026-12-17, *Audit reporting*; docs/security-scans.md).
 *
 *   node scripts/check-result.mjs --check NAME [--tool "NAME VERSION"]
 *        [--install [NAME=]OUTCOME]... [--step NAME=OUTCOME]... [--gate-result FILE]
 *        [--not-applicable REASON] [--out FILE]
 *
 * The last step of a job, run with `if: always()`. OUTCOME is a step's
 * `steps.<id>.outcome` (success, failure, cancelled, skipped, or empty when
 * the step never ran). The state is:
 *
 *   NOT APPLICABLE  --not-applicable was given (the reason says why)
 *   UNAVAILABLE     an install step failed: the tool, or what it needs,
 *                   could not be downloaded, verified or started
 *   NOT RUN         the install or a later step was cancelled or skipped
 *   FAIL            a step after the install failed (the scan or its gate)
 *   PASS / WARNING  every step succeeded; the gate's result file says which
 *                   (WARNING: nothing blocks, but something wants attention)
 *
 * PASS, WARNING and NOT APPLICABLE exit 0; UNAVAILABLE, NOT RUN and FAIL exit
 * 1, so a tool that did not run never leaves a green job. It writes one line
 * to the job summary and, with --out, a JSON record: the repository, commit,
 * ref, event, date, check, tool and state.
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const STATES = ['PASS', 'FAIL', 'WARNING', 'NOT RUN', 'NOT APPLICABLE', 'UNAVAILABLE'];
export const PASSING = new Set(['PASS', 'WARNING', 'NOT APPLICABLE']);
const OUTCOMES = new Set(['success', 'failure', 'cancelled', 'skipped', '']);

/**
 * The state from the steps' outcomes. `steps` is [{ name, outcome, install? }]
 * in the order they run; `gate` is the gate's { state, detail } or null.
 */
export function resolveState({ notApplicable = null, steps = [], gate = null, gateExpected = false }) {
  if (notApplicable) return { state: 'NOT APPLICABLE', detail: notApplicable };
  for (const s of steps) {
    if (!OUTCOMES.has(s.outcome)) return { state: 'FAIL', detail: `step ${s.name}: unknown outcome ${JSON.stringify(s.outcome)}` };
    if (s.outcome === 'success') continue;
    if (s.outcome === 'failure') {
      return s.install
        ? { state: 'UNAVAILABLE', detail: `${s.name} failed: the tool, or what it needs, could not be downloaded, verified or started` }
        : { state: 'FAIL', detail: `${s.name} failed` };
    }
    return { state: 'NOT RUN', detail: `${s.name} ${s.outcome || 'did not run'}` };
  }
  if (steps.length === 0 && !gateExpected) return { state: 'NOT RUN', detail: 'no step outcome was given' };
  if (gateExpected && !gate) return { state: 'NOT RUN', detail: 'the gate wrote no result' };
  if (gate) {
    if (gate.state === 'FAIL') return { state: 'FAIL', detail: gate.detail || 'the gate blocked' };
    if (gate.state === 'WARNING') return { state: 'WARNING', detail: gate.detail || 'the gate warned' };
    if (gate.state !== 'PASS') return { state: 'FAIL', detail: `the gate's result is ${JSON.stringify(gate.state)}, not one it may give` };
    return { state: 'PASS', detail: gate.detail || '' };
  }
  return { state: 'PASS', detail: '' };
}

/** The record written with --out. `env` is process.env (GitHub's variables). */
export function record(check, tool, result, env = process.env, now = new Date()) {
  return {
    schema: 1, check, tool: tool || null, state: result.state, detail: result.detail,
    repository: env.GITHUB_REPOSITORY ?? null, sha: env.GITHUB_SHA ?? null, ref: env.GITHUB_REF ?? null,
    event: env.GITHUB_EVENT_NAME ?? null, run: env.GITHUB_RUN_ID ?? null, date: now.toISOString(),
  };
}

export function summaryLine(check, tool, result) {
  return `- **${check}**${tool ? ` (${tool})` : ''}: **${result.state}**${result.detail ? `, ${String(result.detail).replace(/\n/g, ' ')}` : ''}`;
}

/** argv to { check, tool, steps, gateFile, notApplicable, out }; throws on a malformed one. */
export function parseArgs(argv) {
  const o = { check: null, tool: null, steps: [], gateFile: null, notApplicable: null, out: null };
  for (let i = 0; i < argv.length; i += 2) {
    const flag = argv[i], v = argv[i + 1];
    if (v === undefined) throw new Error(`${flag} needs a value`);
    if (flag === '--check') o.check = v;
    else if (flag === '--tool') o.tool = v;
    else if (flag === '--install' || flag === '--step') {
      // --install OUTCOME, --install NAME=OUTCOME, --step NAME=OUTCOME
      const m = /^([a-z][a-z0-9-]*)=(.*)$/.exec(v);
      if (flag === '--step' && !m) throw new Error(`--step wants NAME=OUTCOME, not ${JSON.stringify(v)}`);
      o.steps.push({ name: m ? m[1] : 'install', outcome: m ? m[2] : v, install: flag === '--install' });
    } else if (flag === '--gate-result') o.gateFile = v;
    else if (flag === '--not-applicable') o.notApplicable = v;
    else if (flag === '--out') o.out = v;
    else throw new Error(`unknown flag ${flag}`);
  }
  if (!o.check || !/^[a-z][a-z0-9-]*$/.test(o.check)) throw new Error('--check NAME is required (lower case, digits, hyphens)');
  return o;
}

function main(argv) {
  const o = parseArgs(argv);
  let gate = null;
  if (o.gateFile && existsSync(resolve(o.gateFile))) {
    try { gate = JSON.parse(readFileSync(resolve(o.gateFile), 'utf8')); } catch (e) { gate = { state: 'FAIL', detail: `the gate's result is unreadable: ${e.message}` }; }
  }
  const result = resolveState({ notApplicable: o.notApplicable, steps: o.steps, gate, gateExpected: !!o.gateFile });
  const line = summaryLine(o.check, o.tool, result);
  console.log(line);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `\n### Result\n\n${line}\n`);
  if (o.out) {
    mkdirSync(dirname(resolve(o.out)), { recursive: true });
    writeFileSync(resolve(o.out), `${JSON.stringify(record(o.check, o.tool, result), null, 2)}\n`);
  }
  return PASSING.has(result.state) ? 0 : 1;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { process.exitCode = main(process.argv.slice(2)); } catch (e) { console.error(`check-result: ${e.message}`); process.exitCode = 1; }
}
