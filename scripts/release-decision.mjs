#!/usr/bin/env node
// Release decision record (0.324, §345): a machine-readable answer to "may
// this commit be tagged, published or deployed, and if not, why not and
// what is the next safe step".
//
//   node scripts/release-decision.mjs [--action <a>] [--runs <runs.json>] [--needs <file> | --needs-env <VAR>]
//        [--artifact <file>] [--base <sha>] [--context <ctx.json>] [--now <ISO>] [--out <file>]
//        [--summary <file>] [--advisory]
//   node scripts/release-decision.mjs --verify <decision.json> [--action <a>] [--artifact <file>] [--context <ctx.json>]
//
// Evidence is read the way gen-trust.mjs's overlay reads it (scripts/lib/
// trust-v1.mjs overlayRun): a workflow run counts only for the same
// repository (never a fork), workflow, an allowed event (never a pull
// request), scope and commit. The jobs of the current CI run come from
// `needs` (toJSON(needs)), and count only inside ci.yml on a push to main.
//
// Never "allowed" from missing, skipped, cancelled, unavailable, pending,
// stale, failed or mismatched evidence. A decision is bound to the
// repository, the commit (and base where known), the workflow, the policy
// digest (the invariants script and page, the exception register and every
// workflow file), the scanner pins, the lockfile digests and the artifact
// digest; --verify refuses it for another commit (replay), a changed policy,
// changed dependencies, a changed or missing artifact, or after it expires.
// decisionSha256 is an integrity digest of the record, not a signature.
//
// Writes only --out and --summary. Refuses to run in a pull_request job.
import { readFileSync, writeFileSync, existsSync, readdirSync, appendFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { overlayRun, validateTrust, STALE_AFTER_HOURS } from './lib/trust-v1.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const DECISION_SCHEMA = 1;
export const KIND = 'rem0te.release-decision';
export const DECISION_TTL_HOURS = 24;
const SHA_RE = /^[0-9a-f]{40}$/;
const sha256 = (b) => createHash('sha256').update(b).digest('hex');

/** The states a control can be in. Only `pass` lets an action through. */
export const STATES = ['pass', 'failed', 'cancelled', 'skipped', 'pending', 'stale', 'mismatched', 'unavailable', 'missing'];
/** Which state decides the next safe action first. */
const PRIORITY = ['failed', 'mismatched', 'cancelled', 'stale', 'pending', 'skipped', 'unavailable', 'missing'];

/** Each action and the controls it needs. A later action needs everything an earlier one does. */
export const ACTIONS = {
  'tag-release-candidate': ['ci.check', 'ci.audit', 'ci.installer', 'trust.contract'],
  'publish-release': ['ci.check', 'ci.audit', 'ci.installer', 'trust.contract', 'scans.security', 'artifact.digest'],
  'deploy-production': ['ci.check', 'ci.audit', 'ci.installer', 'trust.contract', 'scans.security', 'source.evidence', 'artifact.digest'],
};

/** Workflow-run rules, in the shape of trust-inputs.json's overlayRules. */
export const RUN_RULES = {
  'ci.run': { checkId: 'main.ci', workflowPath: '.github/workflows/ci.yml', events: ['push'], scope: 'push to main' },
  'scans.security': { checkId: 'main.security-scans', workflowPath: '.github/workflows/security-scans.yml', events: ['push'], scope: 'push to main' },
  'source.evidence': { checkId: 'main.source-evidence', workflowPath: '.github/workflows/msz-source-evidence.yml', events: ['push'], scope: 'push to main' },
};

const TITLES = {
  'ci.check': 'CI check job (build, lint, types, unit suites, invariants)',
  'ci.audit': 'CI audit job (pnpm audit, govulncheck)',
  'ci.installer': 'CI installer job (agent tests, Windows build)',
  'trust.contract': 'security/trust-v1.json valid for this repository, no failed check at this commit',
  'scans.security': 'Security scans (CodeQL, Gitleaks, OSV-Scanner, Trivy, Semgrep, govulncheck and the rest) on this commit',
  'source.evidence': 'Source evidence (archive, CycloneDX SBOM, attestation) on this commit',
  'artifact.digest': 'The artifact to release, digested and bound to this decision',
};

// ── Binding ────────────────────────────────────────────────────────────────

/** The files whose bytes are the release policy. Workflows are every tracked .yml/.yaml under .github/workflows. */
export function policyFiles(root = ROOT) {
  const wf = readdirSync(path.join(root, '.github/workflows')).filter((f) => /\.ya?ml$/.test(f)).sort().map((f) => `.github/workflows/${f}`);
  return ['scripts/check-security-invariants.mjs', 'docs/security-invariants.md', '.scan-exceptions.json', ...wf];
}
export const LOCKFILES = ['pnpm-lock.yaml', 'tools/windows-installer/go.sum', 'apps/launcher/src-tauri/Cargo.lock', '.github/bandit-requirements.txt'];

/** A digest over named files: SHA-256 of `<sha256>  <path>` lines, sorted by path. A missing file is recorded as missing. */
export function digestFiles(paths, readBytes) {
  const files = [...paths].sort().map((p) => { const b = readBytes(p); return { path: p, sha256: b === null ? null : sha256(b) }; });
  return { algorithm: 'sha256', digest: sha256(files.map((f) => `${f.sha256 ?? 'missing'}  ${f.path}\n`).join('')), files };
}

/** The scanner and rule versions this decision was made under. */
export function toolVersions(readText) {
  const scans = readText('.github/workflows/security-scans.yml') ?? '';
  const scanners = {};
  for (const m of scans.matchAll(/^ {2}([A-Z_]+)_VERSION: '([^']+)'/gm)) scanners[m[1].toLowerCase()] = m[2];
  const semgrep = /semgrep\/semgrep@(sha256:[0-9a-f]{64})/.exec(scans);
  if (semgrep) scanners.semgrep_image = semgrep[1];
  const codeql = /github\/codeql-action\/init@[0-9a-f]{40} # (v[\d.]+)/.exec(scans);
  if (codeql) scanners.codeql_action = codeql[1];
  const pkg = JSON.parse(readText('package.json') ?? '{}');
  return { node: process.version, packageManager: pkg.packageManager ?? null, releaseDecisionSchema: DECISION_SCHEMA, scanners };
}

// ── Evidence ───────────────────────────────────────────────────────────────

const JOB_STATE = { success: 'pass', failure: 'failed', cancelled: 'cancelled', skipped: 'skipped' };

/** A ci.* control from the current run's `needs`, only inside ci.yml on a push to main of this repository. */
export function fromNeeds(job, needs, ctx) {
  const runUrl = ctx.runId ? `https://github.com/${ctx.repo}/actions/runs/${ctx.runId}` : null;
  if (!needs) return null;
  if (!(ctx.workflowRef ?? '').startsWith(`${ctx.repo}/.github/workflows/ci.yml@`) || ctx.event !== 'push' || ctx.ref !== 'refs/heads/main') {
    return { state: 'mismatched', reason: `job results are only evidence inside ci.yml on a push to main of ${ctx.repo} (here: ${ctx.workflowRef ?? 'unknown workflow'}, ${ctx.event ?? 'unknown event'}, ${ctx.ref ?? 'unknown ref'})`, evidence: [] };
  }
  const n = needs[job];
  if (!n) return { state: 'missing', reason: `no result for job ${job} in this run`, evidence: [] };
  const state = JOB_STATE[n.result] ?? 'unavailable';
  return { state, reason: `job ${job} of this run: ${n.result}`, evidence: runUrl ? [runUrl] : [] };
}

/**
 * A control from workflow runs, through overlayRun: the run must be of this
 * repository, the rule's workflow, an allowed event, the scope and this
 * commit. The latest completed matching run wins. A pass older than 48 hours
 * is stale.
 */
export function fromRuns(rule, runs, ctx, now) {
  const doc = { repo: ctx.repo, checks: [{ id: rule.checkId, scope: rule.scope, commit: ctx.commit, result: 'pending', status: 'unknown', evidence: [], runUrl: null, reviewedAt: null }] };
  const applied = [];
  const refused = [];
  for (const run of runs ?? []) {
    const r = overlayRun(doc, rule, run);
    if (r.applied) applied.push({ run, check: r.doc.checks[0] });
    else if (run.workflowPath === rule.workflowPath) refused.push(r.reason);
  }
  if (!applied.length) {
    if (refused.some((x) => /commit does not match|repository does not match|scope does not match|event .* is not allowed/.test(x))) {
      return { state: 'mismatched', reason: `runs of ${rule.workflowPath} were offered but none matches (${[...new Set(refused)].join('; ')})`, evidence: [] };
    }
    return { state: 'missing', reason: `no run of ${rule.workflowPath} on ${rule.scope} for ${ctx.commit}`, evidence: [] };
  }
  const done = applied.filter((a) => a.run.status === 'completed').sort((a, b) => Date.parse(b.run.completedAt) - Date.parse(a.run.completedAt));
  if (!done.length) return { state: 'pending', reason: `the run of ${rule.workflowPath} for ${ctx.commit} has not completed`, evidence: applied.map((a) => a.run.htmlUrl) };
  const { run, check } = done[0];
  const state = { pass: 'pass', fail: 'failed', cancelled: 'cancelled', skipped: 'skipped', pending: 'pending', unavailable: 'unavailable' }[check.result] ?? 'unavailable';
  if (state === 'pass' && (now - Date.parse(run.completedAt)) / 3_600_000 > STALE_AFTER_HOURS) {
    return { state: 'stale', reason: `the passing run completed ${run.completedAt}, more than ${STALE_AFTER_HOURS} hours ago`, evidence: [run.htmlUrl], completedAt: run.completedAt };
  }
  return { state, reason: `${rule.workflowPath} on ${rule.scope} for ${ctx.commit.slice(0, 12)}: ${run.conclusion}`, evidence: [run.htmlUrl], completedAt: run.completedAt };
}

/** trust.contract: the contract validates for this repository and no check at this commit failed. */
export function fromTrust(trust, ctx) {
  if (!trust) return { state: 'missing', reason: 'security/trust-v1.json is missing', evidence: [] };
  const problems = validateTrust(trust, { expectRepo: ctx.repo });
  if (problems.length) return { state: 'failed', reason: `security/trust-v1.json is invalid: ${problems.slice(0, 3).join('; ')}`, evidence: [] };
  const here = trust.checks.filter((c) => c.commit === ctx.commit);
  const bad = here.filter((c) => c.result === 'fail' || c.status === 'failed');
  if (bad.length) return { state: 'failed', reason: `trust-v1 records a failed check at this commit: ${bad.map((c) => c.id).join(', ')}`, evidence: bad.flatMap((c) => c.evidence) };
  return { state: 'pass', reason: `valid for ${ctx.repo}; ${here.length} check(s) recorded at this commit, none failed`, evidence: [] };
}

// ── The decision ───────────────────────────────────────────────────────────

const short = (s) => (s ? s.slice(0, 12) : 'unknown');

export function nextSafeAction(action, failed, ctx, expiresAt) {
  if (!failed.length) return `Proceed with ${action} for ${ctx.commit} before ${expiresAt}, after checking this record with --verify against the checkout and the artifact.`;
  const f = [...failed].sort((a, b) => PRIORITY.indexOf(a.state) - PRIORITY.indexOf(b.state))[0];
  const what = f.id.startsWith('ci.') ? 'ci.yml (push to main)' : f.id === 'scans.security' ? 'security-scans.yml (push to main)' : f.id === 'source.evidence' ? 'msz-source-evidence.yml (push to main)' : f.id;
  switch (f.state) {
    case 'failed': return `Fix ${f.id} in a new commit and decide again for that commit once its checks have run; this record for ${short(ctx.commit)} cannot be reused.`;
    case 'mismatched': return `Supply ${f.id} evidence for exactly ${ctx.commit} from a push to main of ${ctx.repo}; evidence for another commit, workflow, event, scope or repository does not count.`;
    case 'cancelled': case 'skipped': return `Re-run ${what} for ${ctx.commit} and decide again.`;
    case 'stale': return `Re-run ${what} for ${ctx.commit}: its passing result is older than ${STALE_AFTER_HOURS} hours.`;
    case 'pending': return `Wait for ${what} on ${ctx.commit} to complete, then decide again.`;
    default:
      if (f.id === 'artifact.digest') return `Build the artifact from ${ctx.commit} and pass it with --artifact.`;
      if (f.id === 'trust.contract') return 'Restore security/trust-v1.json (node scripts/gen-trust.mjs, then --check).';
      return `Obtain ${f.id} for ${ctx.commit}: run ${what} and pass its run record with --runs.`;
  }
}

/**
 * Decides. `inputs`: { ctx, action, runs, needs, trust, artifact: {name, bytes}|null,
 * readBytes(path)->Buffer|null, readText(path)->string|null, policyPaths, now (ms) }.
 */
export function decide(inputs) {
  const { ctx, action = 'publish-release', runs = [], needs = null, trust, artifact = null, readBytes, readText, policyPaths, now } = inputs;
  if (!ACTIONS[action]) throw new Error(`unknown action ${action}; one of ${Object.keys(ACTIONS).join(', ')}`);
  if (!/^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/.test(ctx.repo ?? '')) throw new Error('the repository (owner/name) is required');
  if (!SHA_RE.test(ctx.commit ?? '')) throw new Error('the commit must be a full 40-character SHA');
  if (ctx.base != null && !SHA_RE.test(ctx.base)) throw new Error('the base must be a full 40-character SHA when given');
  if (/^pull_request/.test(ctx.event ?? '')) throw new Error('refusing to decide in a pull_request job: its code and results are untrusted');

  const controls = {};
  const ciRun = fromRuns(RUN_RULES['ci.run'], runs, ctx, now);
  for (const job of ['check', 'audit', 'installer']) {
    const viaNeeds = fromNeeds(job, needs, ctx);
    controls[`ci.${job}`] = viaNeeds ?? { ...ciRun, reason: `${ciRun.reason} (whole ci.yml run)` };
  }
  controls['trust.contract'] = fromTrust(trust, ctx);
  controls['scans.security'] = fromRuns(RUN_RULES['scans.security'], runs, ctx, now);
  controls['source.evidence'] = fromRuns(RUN_RULES['source.evidence'], runs, ctx, now);
  controls['artifact.digest'] = artifact
    ? { state: 'pass', reason: `${artifact.name} digested`, evidence: [`sha256:${sha256(artifact.bytes)}`] }
    : { state: 'missing', reason: 'no artifact was given (--artifact)', evidence: [] };

  const issuedAt = new Date(now).toISOString().replace(/\.\d{3}Z$/, 'Z');
  const passTimes = Object.values(controls).filter((c) => c.state === 'pass' && c.completedAt).map((c) => Date.parse(c.completedAt) + STALE_AFTER_HOURS * 3_600_000);
  const expiresMs = Math.min(now + DECISION_TTL_HOURS * 3_600_000, ...passTimes);
  const expiresAt = new Date(expiresMs).toISOString().replace(/\.\d{3}Z$/, 'Z');

  const list = Object.entries(controls).map(([id, c]) => ({
    id, title: TITLES[id], state: c.state, reason: c.reason, evidence: c.evidence ?? [],
    requiredFor: Object.keys(ACTIONS).filter((a) => ACTIONS[a].includes(id)),
  }));
  const allowedActions = Object.keys(ACTIONS).filter((a) => ACTIONS[a].every((id) => controls[id].state === 'pass'));
  const failedControls = list.filter((c) => ACTIONS[action].includes(c.id) && c.state !== 'pass').map(({ id, state, reason }) => ({ id, state, reason }));
  const allowed = failedControls.length === 0;
  const reason = allowed
    ? `${action} allowed for ${ctx.commit}: every required control passed (${ACTIONS[action].join(', ')}).`
    : `${action} denied for ${ctx.commit}: ${failedControls.map((f) => `${f.id} ${f.state} (${f.reason})`).join('; ')}.`;

  const policy = digestFiles(policyPaths, readBytes);
  const deps = digestFiles(LOCKFILES, readBytes);
  const record = {
    schema: DECISION_SCHEMA,
    kind: KIND,
    decision: allowed ? 'allowed' : 'denied',
    action,
    allowedActions,
    failedControls,
    reason,
    nextSafeAction: nextSafeAction(action, failedControls, ctx, expiresAt),
    issuedAt,
    expiresAt,
    binding: {
      repository: ctx.repo,
      commit: ctx.commit,
      baseCommit: ctx.base ?? null,
      ref: ctx.ref ?? null,
      event: ctx.event ?? null,
      workflow: ctx.workflowRef ?? null,
      runId: ctx.runId ?? null,
      runAttempt: ctx.runAttempt ?? null,
      policyDigest: policy,
      tools: toolVersions(readText),
      dependencies: deps,
      artifact: artifact ? { name: artifact.name, sha256: sha256(artifact.bytes) } : null,
    },
    controls: list,
    evidence: [...new Set(list.flatMap((c) => c.evidence).filter((e) => /^https:\/\//.test(e)))].sort(),
    advisory: !!inputs.advisory,
    limitations: 'Evidence is what was given to this run: workflow runs (--runs), this CI run\'s jobs (needs) and security/trust-v1.json. A control with no evidence is missing, never passed. decisionSha256 is an integrity digest, not a signature: anyone who can edit the file can recompute it. ' + (inputs.advisory ? 'Advisory: nothing is gated on this record.' : ''),
  };
  record.decisionSha256 = recordDigest(record);
  return record;
}

/** SHA-256 of the record's canonical JSON without decisionSha256. */
export function recordDigest(record) {
  const canon = (v) => (Array.isArray(v) ? v.map(canon) : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().filter((k) => k !== 'decisionSha256').map((k) => [k, canon(v[k])])) : v);
  return sha256(JSON.stringify(canon(record)));
}

/**
 * Verifies a record against the present: refuses another repository or
 * commit (replay), a changed policy or dependency digest, a missing or
 * changed artifact, an expired record, a tampered record, or an action the
 * record does not allow.
 */
export function verify(record, { ctx, action, artifact = null, readBytes, policyPaths, now }) {
  const problems = [];
  if (record?.kind !== KIND || record?.schema !== DECISION_SCHEMA) return { valid: false, allowed: false, problems: ['not a release decision record of this schema'] };
  if (recordDigest(record) !== record.decisionSha256) problems.push('the record was altered: decisionSha256 does not match its content');
  const b = record.binding ?? {};
  if (b.repository !== ctx.repo) problems.push(`refused: the record is for ${b.repository}, not ${ctx.repo}`);
  if (b.commit !== ctx.commit) problems.push(`refused: replay against a different commit (the record is for ${b.commit}, this is ${ctx.commit})`);
  if (digestFiles(policyPaths, readBytes).digest !== b.policyDigest?.digest) problems.push('the policy digest changed (invariants, exception register or workflows): decide again');
  if (digestFiles(LOCKFILES, readBytes).digest !== b.dependencies?.digest) problems.push('the dependency lockfiles changed: decide again');
  if (b.artifact) {
    if (!artifact) problems.push(`the record binds artifact ${b.artifact.name}; give it with --artifact`);
    else if (sha256(artifact.bytes) !== b.artifact.sha256) problems.push(`the artifact changed: ${artifact.name} is not the one this record binds`);
  }
  if (!(Date.parse(record.expiresAt) > now)) problems.push(`the record expired at ${record.expiresAt}`);
  const want = action ?? record.action;
  const valid = problems.length === 0;
  const allowed = valid && (record.allowedActions ?? []).includes(want);
  return { valid, allowed, action: want, problems, ...(valid && !allowed ? { denied: `${want} is not allowed by this record: ${record.reason}` } : {}) };
}

export function summaryMarkdown(r) {
  const row = (c) => `| \`${c.id}\` | **${c.state}** | ${String(c.reason).replace(/\\/g, '\\\\').replace(/\|/g, '\\|')} |`;
  return [
    `## Release decision${r.advisory ? ' (advisory: gates nothing)' : ''}`, '',
    `**${r.decision.toUpperCase()}** — ${r.action} for \`${r.binding.commit}\``, '',
    r.reason, '', `**Next safe action:** ${r.nextSafeAction}`, '',
    `Allowed actions: ${r.allowedActions.length ? r.allowedActions.join(', ') : 'none'}. Expires ${r.expiresAt}. Policy digest \`${r.binding.policyDigest.digest.slice(0, 16)}…\`.`, '',
    '| Control | State | Reason |', '|---|---|---|', ...r.controls.map(row), '',
  ].join('\n');
}

// ── CLI ────────────────────────────────────────────────────────────────────

function contextFrom(args, root) {
  const arg = (n) => (args.includes(n) ? args[args.indexOf(n) + 1] : undefined);
  if (arg('--context')) return JSON.parse(readFileSync(arg('--context'), 'utf8'));
  const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim();
  const ctx = {
    repo: process.env.GITHUB_REPOSITORY ?? 'agit8or1/rem0te',
    commit: process.env.GITHUB_SHA ?? head,
    // A push that creates a branch has an all-zero `before`: no base.
    base: arg('--base') ?? (SHA_RE.test(process.env.RELEASE_DECISION_BASE ?? '') && !/^0+$/.test(process.env.RELEASE_DECISION_BASE) ? process.env.RELEASE_DECISION_BASE : null),
    ref: process.env.GITHUB_REF ?? null,
    event: process.env.GITHUB_EVENT_NAME ?? null,
    workflowRef: process.env.GITHUB_WORKFLOW_REF ?? null,
    runId: process.env.GITHUB_RUN_ID ?? null,
    runAttempt: process.env.GITHUB_RUN_ATTEMPT ?? null,
  };
  // The policy digest is computed from the checkout: it must be the commit decided on.
  if (ctx.commit !== head) throw new Error(`the checkout is ${head}, not the commit to decide on (${ctx.commit})`);
  return ctx;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const args = process.argv.slice(2);
  const arg = (n) => (args.includes(n) ? args[args.indexOf(n) + 1] : undefined);
  try {
    const root = ROOT;
    const readBytes = (p) => { const f = path.join(root, p); return existsSync(f) ? readFileSync(f) : null; };
    const readText = (p) => { const b = readBytes(p); return b === null ? null : b.toString('utf8'); };
    const ctx = contextFrom(args, root);
    const now = arg('--now') ? Date.parse(arg('--now')) : Date.now();
    const artifact = arg('--artifact') ? { name: path.basename(arg('--artifact')), bytes: readFileSync(arg('--artifact')) } : null;
    const policyPaths = policyFiles(root);
    if (arg('--verify')) {
      const record = JSON.parse(readFileSync(arg('--verify'), 'utf8'));
      const v = verify(record, { ctx, action: arg('--action'), artifact, readBytes, policyPaths, now });
      console.log(JSON.stringify(v, null, 2));
      process.exit(v.allowed ? 0 : 1);
    }
    let needs = null;
    if (arg('--needs')) needs = JSON.parse(readFileSync(arg('--needs'), 'utf8'));
    if (arg('--needs-env')) needs = JSON.parse(process.env[arg('--needs-env')] ?? 'null');
    const runs = arg('--runs') ? JSON.parse(readFileSync(arg('--runs'), 'utf8')) : [];
    const trust = readText('security/trust-v1.json') ? JSON.parse(readText('security/trust-v1.json')) : null;
    const record = decide({ ctx, action: arg('--action') ?? 'publish-release', runs, needs, trust, artifact, readBytes, readText, policyPaths, now, advisory: args.includes('--advisory') });
    const text = JSON.stringify(record, null, 2) + '\n';
    const out = arg('--out');
    if (out) {
      const tracked = new Set(execFileSync('git', ['ls-files', '-z'], { cwd: root, encoding: 'utf8', maxBuffer: 64 << 20 }).split('\0'));
      if (tracked.has(path.relative(root, path.resolve(out)))) throw new Error('--out must not be a tracked file: nothing is written back to the repository');
      writeFileSync(out, text);
    } else process.stdout.write(text);
    if (arg('--summary')) appendFileSync(arg('--summary'), summaryMarkdown(record));
    console.error(`${record.decision === 'allowed' ? '✓' : '✗'} ${record.reason}`);
    // Advisory: the record is the output; the exit code gates nothing.
    process.exit(args.includes('--advisory') || record.decision === 'allowed' ? 0 : 1);
  } catch (e) {
    console.error(`✗ ${e.message}`);
    process.exit(2);
  }
}
