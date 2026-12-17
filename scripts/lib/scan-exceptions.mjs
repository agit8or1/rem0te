/**
 * The register of static-analysis exceptions (0.224, §219;
 * docs/security-scans.md, ENGINEERING_STANDARDS.md §9).
 *
 * ShellCheck, Ruff and Bandit are suppressed inline, one rule on one line:
 *
 *   # shellcheck disable=SC2034 # <short reason>
 *   ... # noqa: E402 # <short reason>
 *   ... # nosec B310 # <short reason>
 *
 * cargo-audit has no inline form; an advisory it must accept names its id and
 * the lockfile. Every one of them is listed in .scan-exceptions.json with its
 * justification, evidence, scope (tool, rule, path and how many lines), owner
 * and review date. This module reads the register, finds every inline
 * suppression in a file, and reconciles the two:
 *
 * - an inline suppression the register does not list, or listed with a
 *   different count, is a problem (a new suppression needs its entry);
 * - a register entry with nothing inline is a problem (stale);
 * - a blanket suppression is refused outright: `disable=all`, a bare
 *   `# noqa` or `# nosec` with no rule, `# ruff: noqa` or `# flake8: noqa`;
 * - an entry without a reason, evidence, owner or a valid review date, with
 *   a wildcard or directory path, or whose review date has passed or is more
 *   than a year away, is a problem.
 *
 * Pure: text in, problems out. Used by scripts/scan-gate.mjs (cargo-audit),
 * check-security-invariants.mjs (§219) and scripts/unit-security-scans.mjs.
 */

export const TOOLS = {
  shellcheck: /^SC\d{4}$/,
  ruff: /^[A-Z]{1,4}\d{1,4}$/,
  bandit: /^B\d{3}$/,
  'cargo-audit': /^RUSTSEC-\d{4}-\d{4}$/,
};
const MAX_REVIEW_DAYS = 366;
const DAY = 86_400_000;

const isDate = (s) => typeof s === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(Date.parse(`${s}T00:00:00Z`))
  && new Date(`${s}T00:00:00Z`).toISOString().slice(0, 10) === s;

/**
 * Parse .scan-exceptions.json. Returns { entries, problems }; `today` is
 * YYYY-MM-DD (UTC). A malformed file throws: an unreadable register is not
 * an empty one.
 */
export function readScanExceptions(text, today = new Date().toISOString().slice(0, 10)) {
  const cfg = JSON.parse(text);
  if (!cfg || !Array.isArray(cfg.exceptions)) throw new Error('scan exceptions: "exceptions" must be an array');
  const problems = [];
  const seen = new Set();
  const now = Date.parse(`${today}T00:00:00Z`);
  for (const e of cfg.exceptions) {
    const id = `${e?.tool} ${e?.rule} ${e?.path}`;
    const bad = (why) => problems.push(`${id}: ${why}`);
    if (!e || typeof e !== 'object') { problems.push(`not an object: ${JSON.stringify(e)}`); continue; }
    if (!Object.hasOwn(TOOLS, e.tool)) { bad(`unknown tool (one of ${Object.keys(TOOLS).join(', ')})`); continue; }
    if (typeof e.rule !== 'string' || !TOOLS[e.tool].test(e.rule)) bad('rule is not one rule id of that tool');
    if (typeof e.path !== 'string' || !e.path || /[*?[\]]/.test(e.path) || e.path.endsWith('/') || e.path.startsWith('/') || e.path.includes('..'))
      bad('path must be one repository file: no wildcard, no directory, no absolute or parent path');
    if (e.tool === 'cargo-audit') { if (e.count !== undefined) bad('cargo-audit has no inline form, so no count'); }
    else if (!Number.isInteger(e.count) || e.count < 1) bad('count must be the number of inline suppressions (a positive integer)');
    if (typeof e.reason !== 'string' || e.reason.trim().length < 20) bad('reason (the justification) must say why, in 20 characters or more');
    if (typeof e.evidence !== 'string' || e.evidence.trim().length < 10) bad('evidence must say what shows it (a test, a check, a reading of the code)');
    if (typeof e.owner !== 'string' || !e.owner.trim()) bad('owner must name who answers for it');
    if (!isDate(e.review)) bad('review must be a date, YYYY-MM-DD');
    else {
      const at = Date.parse(`${e.review}T00:00:00Z`);
      if (at < now) bad(`review date ${e.review} has passed: triage it again and set a new date, or remove the suppression`);
      else if (at - now > MAX_REVIEW_DAYS * DAY) bad(`review date ${e.review} is more than a year away`);
    }
    if (seen.has(id)) bad('listed twice');
    seen.add(id);
  }
  return { entries: cfg.exceptions, problems };
}

/** The inline suppressions in one file, for one tool: [{ tool, rule, path, line }] and blanket problems. */
export function inlineSuppressions(tool, path, text) {
  const found = [];
  const problems = [];
  text.split('\n').forEach((l, i) => {
    const line = i + 1;
    if (tool === 'shellcheck') {
      const m = /#\s*shellcheck\s+(?:[a-z-]+=\S+\s+)*disable=([A-Za-z0-9,]+)/.exec(l);
      if (!m) return;
      for (const r of m[1].split(',').filter(Boolean)) {
        if (r.toLowerCase() === 'all') problems.push(`${path}:${line}: shellcheck disable=all is a blanket suppression`);
        else found.push({ tool, rule: r, path, line });
      }
    } else if (tool === 'ruff') {
      if (/#\s*(?:ruff|flake8)\s*:\s*noqa\b/i.test(l)) { problems.push(`${path}:${line}: a file-level noqa is a blanket suppression`); return; }
      const m = /#\s*noqa\b(?::\s*([A-Z]+[0-9]+(?:[\s,]+[A-Z]+[0-9]+)*))?/.exec(l);
      if (!m) return;
      if (!m[1]) { problems.push(`${path}:${line}: a bare # noqa (no rule) is a blanket suppression`); return; }
      for (const r of m[1].split(/[\s,]+/).filter(Boolean)) found.push({ tool, rule: r, path, line });
    } else if (tool === 'bandit') {
      const m = /#\s*nosec\b:?\s*([A-Z][0-9]{3}(?:\s*,\s*[A-Z][0-9]{3})*)?/.exec(l);
      if (!m) return;
      if (!m[1]) { problems.push(`${path}:${line}: a bare # nosec (no test id) is a blanket suppression`); return; }
      for (const r of m[1].split(/\s*,\s*/).filter(Boolean)) found.push({ tool, rule: r, path, line });
    }
  });
  return { found, problems };
}

/**
 * Reconcile the register with what is inline. `files` is
 * [{ tool, path, text }] for every file a tool scans (a file may appear once
 * per tool). Returns problems as strings.
 */
export function reconcileExceptions(entries, files, { pathExists = () => true } = {}) {
  const problems = [];
  const counts = new Map();
  const lines = new Map();
  for (const f of files) {
    const r = inlineSuppressions(f.tool, f.path, f.text);
    problems.push(...r.problems);
    for (const s of r.found) {
      const k = `${s.tool} ${s.rule} ${s.path}`;
      counts.set(k, (counts.get(k) ?? 0) + 1);
      lines.set(k, [...(lines.get(k) ?? []), s.line]);
    }
  }
  const listed = new Map(entries.filter((e) => e && e.tool !== 'cargo-audit').map((e) => [`${e.tool} ${e.rule} ${e.path}`, e]));
  for (const [k, n] of counts) {
    const e = listed.get(k);
    if (!e) problems.push(`${k} (line ${lines.get(k).join(', ')}): an inline suppression .scan-exceptions.json does not list`);
    else if (e.count !== n) problems.push(`${k}: .scan-exceptions.json says ${e.count} inline, the file has ${n} (line ${lines.get(k).join(', ')})`);
  }
  for (const [k] of listed) if (!counts.has(k)) problems.push(`${k}: listed in .scan-exceptions.json, but nothing inline uses it (remove the entry)`);
  for (const e of entries) if (e?.tool === 'cargo-audit' && !pathExists(e.path)) problems.push(`cargo-audit ${e.rule} ${e.path}: no such lockfile`);
  return problems;
}
