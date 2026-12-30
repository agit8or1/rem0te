import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const workflow = readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8');
const jobs = workflow.split(/^  (?=[\w-]+:\s*$)/m);

test('the combined end-to-end job has time for both complete suites and a hard stop', () => {
  const job = jobs.find((text) => text.startsWith('e2e:'));
  assert.ok(job);
  const minutes = Number(job.match(/^    timeout-minutes: (\d+)$/m)?.[1]);
  // Runs 52547165629 and 52567434952 were still scanning at 150 minutes.
  assert.equal(minutes, 180, 'keep the combined suites at the configured three-hour hard stop');
  assert.match(job, /^        run: scripts\/run-e2e\.sh$/m);
  assert.match(job, /^        run: node apps\/web\/scripts\/e2e-ui\.mjs$/m);
  assert.doesNotMatch(job, /^\s*continue-on-error:/m);
  const steps = job.split(/^      - name: /m);
  const browser = steps.find((step) => step.includes('run: node apps/web/scripts/e2e-ui.mjs'));
  assert.ok(browser, 'the browser must run even after an API suite failure');
  assert.ok(browser.includes('\n        if: ${{ !cancelled() }}\n'));
});

test('each PostgreSQL readiness probe uses its own scratch database', () => {
  const services = jobs.filter((job) => job.includes('POSTGRES_DB:'));
  assert.ok(services.length >= 3);
  for (const service of services) {
    const db = service.match(/POSTGRES_DB: (rem0te_\w+_scratch)/)?.[1];
    assert.ok(db);
    assert.ok(service.includes(`--health-cmd "pg_isready -U rem0te -d ${db}"`), db);
  }
});

test('CI runs event redaction and request pacing regressions alongside collection', () => {
  const check = jobs.find((job) => job.startsWith('check:'));
  assert.ok(check);
  const commands = check.split('\n').map((line) => line.trim());
  for (const command of [
    'node apps/api/scripts/unit-event-log-collection.mjs',
    'node apps/api/scripts/unit-event-log-redaction-paths.mjs',
    'node --test apps/api/scripts/unit-e2e-reference.mjs',
  ]) {
    assert.equal(commands.filter((line) => line === 'run: ' + command).length, 1, command);
  }
});
