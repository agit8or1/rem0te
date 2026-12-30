// The shared public evidence contract, security/trust-v1.json (0.318, §329).
//
// One file per product repository, generated from reviewed inputs
// (scripts/gen-trust.mjs), validated here, read by the public site at an
// exact commit. The keys are case-sensitive and common to every MSP Zero
// implementation, so this validator is strict: an unknown key is an error,
// not an extension.
//
// It never promotes missing data: a `verified` item needs evidence, an exact
// source revision and a review date; a check whose result is anything but
// `pass` can never be `verified`; and a live-run overlay applies only to a
// run of the same repository, workflow, event, scope and commit, and never
// from a pull request.

export const SCHEMA_VERSION = 1;
export const STATUSES = ['verified', 'partial', 'failed', 'unknown', 'stale', 'not_applicable'];
export const DEFAULT_STATES = ['on', 'off', 'conditional', 'unknown'];
export const RESULTS = ['pass', 'fail', 'skipped', 'cancelled', 'unavailable', 'pending'];
export const ROOT_KEYS = ['schemaVersion', 'repo', 'claims', 'checks', 'connections', 'artifacts', 'policyUrl', 'reportUrl'];
export const ITEM_KEYS = ['id', 'version', 'commit', 'reviewedAt', 'evidence', 'status', 'limitations'];
export const KIND_KEYS = {
  claims: { strings: ['title', 'summary', 'defaultState', 'setup', 'method'] },
  checks: { strings: ['name', 'scope', 'result'], nullableUrl: ['runUrl'] },
  connections: { strings: ['component', 'destination', 'purpose', 'trigger', 'data', 'disable', 'offlineImpact'], nullableBool: ['enabledByDefault'] },
  artifacts: { nullableStrings: ['kind', 'url', 'sha256', 'verification'] },
};
/** Public hosts evidence may point at. Anything else is not public evidence. */
export const EVIDENCE_HOSTS = ['github.com', 'api.github.com', 'scorecard.dev', 'api.scorecard.dev', 'search.sigstore.dev', 'mspzero.com'];
/** The hours after which a current indicator without a successful refresh is stale. */
export const STALE_AFTER_HOURS = 48;
/** Events whose results may be overlaid: never a pull request, whose code is untrusted. */
export const OVERLAY_EVENTS = ['push', 'schedule', 'release', 'workflow_dispatch'];

const SHA_RE = /^[0-9a-f]{40}$/;
const ID_RE = /^[a-z0-9][a-z0-9._-]{0,79}$/;
const UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
const REPO_RE = /^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/;
/** What must never be in a public file: tokens, keys, private addresses, mail addresses. */
const FORBIDDEN = [
  [/gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}/, 'a GitHub token'],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, 'a private key'],
  [/\bAKIA[0-9A-Z]{16}\b|\bxox[abp]-[A-Za-z0-9-]{10,}/, 'a cloud or chat token'],
  [/\b(10\.\d{1,3}|192\.168|172\.(1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b/, 'a private IP address (environment data)'],
  [/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/, 'an email address'],
];

const isStr = (v) => typeof v === 'string';
const isHttps = (v) => { try { const u = new URL(v); return u.protocol === 'https:' && !u.username && !u.password; } catch { return false; } };

export function isUtc(v) {
  return isStr(v) && UTC_RE.test(v) && !Number.isNaN(Date.parse(v));
}

/** Evidence must be public HTTPS on a known host; a link into a repository must name a full commit, never a branch. */
export function evidenceProblem(url) {
  if (!isHttps(url)) return 'is not an HTTPS URL';
  const u = new URL(url);
  if (!EVIDENCE_HOSTS.includes(u.hostname)) return `host ${u.hostname} is not a public evidence host`;
  if (u.hostname === 'github.com') {
    const m = u.pathname.match(/^\/[^/]+\/[^/]+\/(blob|tree|raw)\/([^/]+)\//);
    if (m && !SHA_RE.test(m[2])) return `names ${m[2]}, not a full commit SHA (links must be immutable)`;
  }
  return null;
}

/** Is this evidence bound to something immutable: a blob at a full SHA, an Actions run, an attestation or a release asset? */
export function isImmutableEvidence(url) {
  if (!isHttps(url)) return false;
  const u = new URL(url);
  if (u.hostname !== 'github.com') return u.hostname === 'search.sigstore.dev';
  return /^\/[^/]+\/[^/]+\/(blob|tree|raw)\/[0-9a-f]{40}\//.test(u.pathname)
    || /^\/[^/]+\/[^/]+\/actions\/runs\/\d+/.test(u.pathname)
    || /^\/[^/]+\/[^/]+\/attestations\/\d+/.test(u.pathname)
    || /^\/[^/]+\/[^/]+\/releases\/download\/[^/]+\/.+/.test(u.pathname)
    || /^\/[^/]+\/[^/]+\/commit\/[0-9a-f]{40}$/.test(u.pathname);
}

function scanStrings(value, where, problems) {
  if (isStr(value)) {
    for (const [re, what] of FORBIDDEN) if (re.test(value)) problems.push(`${where}: contains ${what}`);
  } else if (Array.isArray(value)) value.forEach((v, i) => scanStrings(v, `${where}[${i}]`, problems));
  else if (value && typeof value === 'object') for (const [k, v] of Object.entries(value)) scanStrings(v, `${where}.${k}`, problems);
}

/**
 * Validates a trust-v1 document. Returns a list of problems; empty is valid.
 * `expectRepo` is the exact owner/name the file must claim.
 */
export function validateTrust(doc, { expectRepo } = {}) {
  const problems = [];
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return ['the document must be a JSON object'];
  for (const k of Object.keys(doc)) if (!ROOT_KEYS.includes(k)) problems.push(`unknown root key ${k}`);
  for (const k of ROOT_KEYS) if (!(k in doc)) problems.push(`missing root key ${k}`);
  if (doc.schemaVersion !== SCHEMA_VERSION || !Number.isInteger(doc.schemaVersion)) problems.push('schemaVersion must be the integer 1');
  if (!isStr(doc.repo) || !REPO_RE.test(doc.repo)) problems.push('repo must be owner/name');
  else if (expectRepo && doc.repo !== expectRepo) problems.push(`repo is ${doc.repo}, expected exactly ${expectRepo}`);
  for (const k of ['policyUrl', 'reportUrl']) if (doc[k] !== null && !isHttps(doc[k])) problems.push(`${k} must be an HTTPS URL or null`);

  for (const kind of Object.keys(KIND_KEYS)) {
    const arr = doc[kind];
    if (!Array.isArray(arr)) { problems.push(`${kind} must be an array`); continue; }
    const spec = KIND_KEYS[kind];
    const allowed = [...ITEM_KEYS, ...(spec.strings ?? []), ...(spec.nullableUrl ?? []), ...(spec.nullableBool ?? []), ...(spec.nullableStrings ?? [])];
    const seen = new Set();
    arr.forEach((it, i) => {
      const at = `${kind}[${i}]${it && isStr(it.id) ? ` (${it.id})` : ''}`;
      if (!it || typeof it !== 'object' || Array.isArray(it)) { problems.push(`${at}: must be an object`); return; }
      for (const k of Object.keys(it)) if (!allowed.includes(k)) problems.push(`${at}: unknown key ${k}`);
      for (const k of allowed) if (!(k in it)) problems.push(`${at}: missing key ${k}`);
      if (!isStr(it.id) || !ID_RE.test(it.id)) problems.push(`${at}: id must be a stable lower-case identifier`);
      else if (seen.has(it.id)) problems.push(`${at}: duplicate id within ${kind}`);
      else seen.add(it.id);
      if (it.version !== null && !isStr(it.version)) problems.push(`${at}: version must be a string or null`);
      if (it.commit !== null && !(isStr(it.commit) && SHA_RE.test(it.commit))) problems.push(`${at}: commit must be a full 40-character SHA or null`);
      if (it.reviewedAt !== null && !isUtc(it.reviewedAt)) problems.push(`${at}: reviewedAt must be UTC ISO 8601 (…Z) or null`);
      if (!Array.isArray(it.evidence)) problems.push(`${at}: evidence must be an array`);
      else it.evidence.forEach((e, j) => { const p = evidenceProblem(e); if (p) problems.push(`${at}: evidence[${j}] ${p}`); });
      if (!STATUSES.includes(it.status)) problems.push(`${at}: status must be one of ${STATUSES.join(', ')}`);
      if (!isStr(it.limitations)) problems.push(`${at}: limitations must be a string`);
      for (const k of spec.strings ?? []) if (!isStr(it[k])) problems.push(`${at}: ${k} must be a string`);
      for (const k of spec.nullableStrings ?? []) if (it[k] !== null && !isStr(it[k])) problems.push(`${at}: ${k} must be a string or null`);
      for (const k of spec.nullableUrl ?? []) if (it[k] !== null && !isHttps(it[k])) problems.push(`${at}: ${k} must be an HTTPS URL or null`);
      for (const k of spec.nullableBool ?? []) if (![true, false, null].includes(it[k])) problems.push(`${at}: ${k} must be true, false or null`);
      if (kind === 'claims' && !DEFAULT_STATES.includes(it.defaultState)) problems.push(`${at}: defaultState must be one of ${DEFAULT_STATES.join(', ')}`);
      if (kind === 'checks' && !RESULTS.includes(it.result)) problems.push(`${at}: result must be one of ${RESULTS.join(', ')}`);
      if (kind === 'artifacts') {
        if (it.url !== null && !isHttps(it.url)) problems.push(`${at}: url must be an HTTPS URL or null`);
        if (it.sha256 !== null && !(isStr(it.sha256) && /^[0-9a-f]{64}$/.test(it.sha256))) problems.push(`${at}: sha256 must be 64 lower-case hex characters or null`);
      }
      // Never green from missing data.
      if (it.status === 'verified') {
        if (!Array.isArray(it.evidence) || it.evidence.length === 0) problems.push(`${at}: verified needs evidence`);
        else if (!it.evidence.some(isImmutableEvidence)) problems.push(`${at}: verified needs at least one immutable evidence link (a blob at a full SHA, a run, an attestation or a release asset)`);
        if (it.commit === null) problems.push(`${at}: verified needs the exact source commit it covers`);
        if (it.reviewedAt === null) problems.push(`${at}: verified needs a review date`);
        if (kind === 'checks' && it.result !== 'pass') problems.push(`${at}: a check whose result is ${it.result} cannot be verified`);
        if (kind === 'checks' && it.runUrl === null) problems.push(`${at}: a verified check needs the run it came from`);
        if (kind === 'artifacts' && (it.url === null || it.sha256 === null)) problems.push(`${at}: a verified artifact needs its URL and SHA-256`);
      }
      if (kind === 'checks' && it.result === 'fail' && !['failed', 'stale'].includes(it.status)) problems.push(`${at}: a failed result must have status failed (or stale)`);
    });
  }
  scanStrings(doc, 'document', problems);
  return problems;
}

/**
 * The status a reader should show at `now`: a current indicator whose last
 * successful refresh is older than its cadence plus 48 hours is stale. A
 * scheduled check is judged by its own cadence (a weekly scan is not stale on
 * day three). Nothing becomes greener than it was.
 */
export function effectiveStatus(item, now, cadenceHours = 0) {
  if (item.status !== 'verified' && item.status !== 'partial') return item.status;
  if (item.reviewedAt === null) return 'unknown';
  const ageH = (now - Date.parse(item.reviewedAt)) / 3_600_000;
  return ageH > cadenceHours + STALE_AFTER_HOURS ? 'stale' : item.status;
}

const CONCLUSION = { success: 'pass', failure: 'fail', cancelled: 'cancelled', skipped: 'skipped', timed_out: 'fail', action_required: 'pending', neutral: 'unavailable', stale: 'unavailable', startup_failure: 'fail' };

/**
 * Overlays one live workflow run onto a check, at build time, returning a new
 * document (the input is not changed, and nothing is written back). It applies
 * only when every one of these matches the rule and the check: the repository
 * (and the run's head repository, so never a fork), the workflow path, an
 * allowed event (never pull_request or pull_request_target), the scope, and
 * the commit. Anything else is refused with its reason.
 */
export function overlayRun(doc, rule, run) {
  const refuse = (why) => ({ doc, applied: false, reason: why });
  const check = (doc.checks ?? []).find((c) => c.id === rule.checkId);
  if (!check) return refuse(`no check ${rule.checkId}`);
  if (run.repository !== doc.repo || run.headRepository !== doc.repo) return refuse('repository does not match (forks are never overlaid)');
  if (run.workflowPath !== rule.workflowPath) return refuse('workflow does not match');
  if (!OVERLAY_EVENTS.includes(run.event) || !(rule.events ?? []).includes(run.event)) return refuse(`event ${run.event} is not allowed`);
  if (run.scope !== rule.scope || check.scope !== rule.scope) return refuse('scope does not match');
  if (!SHA_RE.test(run.headSha ?? '') || run.headSha !== check.commit) return refuse('commit does not match the check');
  if (!/^https:\/\/github\.com\/[^/]+\/[^/]+\/actions\/runs\/\d+/.test(run.htmlUrl ?? '')) return refuse('run URL is not a GitHub Actions run');
  if (run.status !== 'completed') {
    const next = { ...check, result: 'pending', status: check.status === 'verified' ? 'stale' : check.status };
    return { doc: { ...doc, checks: doc.checks.map((c) => (c === check ? next : c)) }, applied: true, reason: 'run not completed: kept the last result, marked stale' };
  }
  if (!isUtc(run.completedAt)) return refuse('completedAt is not a UTC time');
  const result = CONCLUSION[run.conclusion] ?? 'unavailable';
  const status = result === 'pass' ? 'verified' : result === 'fail' ? 'failed' : 'unknown';
  const next = { ...check, result, status, runUrl: run.htmlUrl, reviewedAt: run.completedAt, evidence: [...new Set([run.htmlUrl, ...check.evidence])] };
  return { doc: { ...doc, checks: doc.checks.map((c) => (c === check ? next : c)) }, applied: true, reason: `overlaid ${result}` };
}
