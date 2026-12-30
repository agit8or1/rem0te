#!/usr/bin/env node
/**
 * Print one step's `run:` block from a workflow, so another workflow runs the
 * very same commands rather than a copy (0.302, ops.e2e-alone-sample-tool-suites).
 *
 *   node scripts/ci-run-step.mjs .github/workflows/ci.yml e2e 'Fetch Caddy' > step.sh && bash -euo pipefail step.sh
 *
 * weekly-quality.yml's alone-sample job uses it for CI's e2e job's two
 * pinned tool fetches ("Build mdmb and fetch step-ca", "Fetch Caddy"): the
 * pins (mdmb by commit, step-ca by SHA-256, Caddy by SHA-512) are written once,
 * in ci.yml, where §84 and §180 check them, and cannot drift between the two.
 *
 * Reads only a literal block scalar (`run: |`) of a step named exactly so, in
 * a job named exactly so, at GitHub's two-space job and six-space step
 * indentation as ci.yml writes them. Anything else (no such job, no such step,
 * two steps of that name, a one-line or folded `run:`) is an error, exit 2,
 * and nothing is printed: the caller's shell then has nothing to run.
 */
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

export function stepRun(text, job, step) {
  const lines = String(text).replace(/\r\n/g, '\n').split('\n');
  const start = lines.findIndex((l) => l === `  ${job}:`);
  if (start < 0) throw new Error(`no job "${job}"`);
  let end = lines.findIndex((l, i) => i > start && /^ {2}[A-Za-z0-9_-]+:\s*$/.test(l));
  if (end < 0) end = lines.length;
  const body = lines.slice(start + 1, end);
  const at = body.map((l, i) => (l === `      - name: ${step}` ? i : -1)).filter((i) => i >= 0);
  if (at.length !== 1) throw new Error(at.length ? `two steps named "${step}" in job "${job}"` : `no step "${step}" in job "${job}"`);
  let i = at[0] + 1;
  // The step's other keys (env:, if:, working-directory: …) and anything nested under them, up to its run:.
  while (i < body.length && (/^ {8}(?!run:)[A-Za-z-]+:/.test(body[i]) || /^ {10}/.test(body[i]) || body[i].trim() === '')) i++;
  if (body[i] !== '        run: |') throw new Error(`step "${step}" has no literal \`run: |\` block`);
  const out = [];
  for (i++; i < body.length; i++) {
    const l = body[i];
    if (l.trim() === '') { out.push(''); continue; }
    if (!l.startsWith('          ')) break;
    out.push(l.slice(10));
  }
  while (out.length && out[out.length - 1] === '') out.pop();
  if (!out.length) throw new Error(`step "${step}" runs nothing`);
  return `${out.join('\n')}\n`;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [file, job, step] = process.argv.slice(2);
  if (!file || !job || !step) { console.error('usage: ci-run-step.mjs <workflow.yml> <job> <step name>'); process.exit(2); }
  try { process.stdout.write(stepRun(readFileSync(file, 'utf8'), job, step)); }
  catch (e) { console.error(`ci-run-step: ${e.message}`); process.exit(2); }
}
