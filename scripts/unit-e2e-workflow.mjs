import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const workflow = readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8');
const jobs = workflow.split(/^  (?=[\w-]+:\s*$)/m);

test('the combined end-to-end job has time for both complete suites and a hard stop', () => {
  const job = jobs.find((text) => text.startsWith('e2e:'));
  assert.ok(job);
  const minutes = Number(job.match(/^    timeout-minutes: (\d+)$/m)?.[1]);
  assert.ok(minutes >= 150 && minutes <= 160, 'allow at least 20 minutes beyond the observed 130 minute cancellation, capped at 160');
  assert.match(job, /^        run: scripts\/run-e2e\.sh$/m);
  assert.match(job, /^        run: node apps\/web\/scripts\/e2e-ui\.mjs$/m);
  assert.doesNotMatch(job, /^\s*continue-on-error:\s*true/m);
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
