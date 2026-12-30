/**
 * The register of scan exceptions (0.224, §219; from 0.225 §220;
 * docs/security-scans.md, ENGINEERING_STANDARDS.md §9).
 *
 * ShellCheck, Ruff, Bandit and (from 0.225) Semgrep are suppressed inline,
 * one rule on one line:
 *
 *   # shellcheck disable=SC2034 # <short reason>
 *   ... # noqa: E402 # <short reason>
 *   ... # nosec B310 # <short reason>
 *   // `nosemgrep`: <rule-id> -- <short reason>   (written without the backticks)
 *
 * cargo-audit has no inline form; an advisory it must accept names its id and
 * the lockfile. From 0.225 the exceptions other tools read from their own
 * files are in the register too, each reconciled one to one with that file:
 * every `.trivyignore.yaml` entry (by kind, id and path; its review date is
 * the file's `expired_at`), every `.gitleaks.toml` allowlist (by its
 * description and target rules) and every `.semgrepignore` pattern. From
 * 0.227 a `finding` entry excepts one .scan-findings.json finding from the
 * remediation targets (scripts/lib/findings.mjs). The
 * Semgrep gate's own exceptions (`.semgrep-gate.json`) carry the same fields
 * in that file, checked by governanceProblems() below. Every one has its
 * justification (reason), evidence, scope, owner and review date. This module
 * reads the register, finds every inline suppression in a file, and
 * reconciles the two:
 *
 * - an inline suppression the register does not list, or listed with a
 *   different count, is a problem (a new suppression needs its entry);
 * - a register entry with nothing inline (or nothing in the tool's file) is
 *   a problem (stale);
 * - a blanket suppression is refused outright: `disable=all`, a bare
 *   `# noqa` or `# nosec` with no rule, `# ruff: noqa` or `# flake8: noqa`,
 *   and a Semgrep suppression comment that names no rule;
 * - an entry without a reason, evidence, owner or a valid review date, with
 *   a wildcard or directory path, or whose review date has passed or is more
 *   than a year away, is a problem.
 *
 * Pure: text in, problems out. Used by scripts/scan-gate.mjs (cargo-audit,
 * Semgrep), check-security-invariants.mjs (§219, §220) and
 * scripts/unit-security-scans.mjs; scripts/lib/scan-exceptions-repo.mjs
 * gathers the repository's files for it.
 */

// §219: match the entire small policy instead of guessing which TOML spellings
// could suppress a check. Review any future config changes with this list.
export function matchesRuffPolicy(source) {
  const expected = ['target-version = "py310"', '[lint]', 'select = ["E4", "E7", "E9", "F", "B", "PLE"]'];
  const lines = source.split(/\r?\n/).map((line) => line.trim()).filter((line) => line && !line.startsWith('#'));
  return lines.length === expected.length && lines.every((line, i) => line === expected[i]);
}

export const TOOLS = {
  shellcheck: /^SC\d{4}$/,
  ruff: /^[A-Z]{1,4}\d{1,4}$/,
  bandit: /^B\d{3}$/,
  'cargo-audit': /^RUSTSEC-\d{4}-\d{4}$/,
  // 0.225 (§220)
  semgrep: /^[A-Za-z0-9][A-Za-z0-9_.-]*[A-Za-z0-9]$/,
  trivy: /^[A-Za-z0-9][A-Za-z0-9_.-]*[A-Za-z0-9]$/,
  gitleaks: /^[a-z0-9][a-z0-9-]*[a-z0-9]$/,
  semgrepignore: null,
  // 0.227 (§222): a finding the remediation clock should not count, by its .scan-findings.json id.
  finding: null,
  // 0.303 (§177): a createDecipheriv in apps/api/src that is not AES-256-GCM with authTagLength: 16, by cipher and file.
  decipher: /^[a-z0-9]+(?:-[a-z0-9]+)+$/,
};
/** The tools whose exceptions are comments in the code, counted per rule and file. */
export const INLINE_TOOLS = new Set(['shellcheck', 'ruff', 'bandit', 'semgrep']);
/** .trivyignore.yaml's sections. */
export const TRIVY_KINDS = new Set(['vulnerabilities', 'secrets', 'misconfigurations', 'licenses']);
/**
 * .semgrepignore lines that are not exceptions: Semgrep's own defaults,
 * restated because the file replaces its built-in list (dependencies and
 * build output, never source).
 */
export const SEMGREPIGNORE_DEFAULTS = new Set([':include .gitignore', 'node_modules/', 'dist/', '.next/']);
export const MAX_REVIEW_DAYS = 366;
const DAY = 86_400_000;

export const isDate = (s) => typeof s === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(Date.parse(`${s}T00:00:00Z`))
  && new Date(`${s}T00:00:00Z`).toISOString().slice(0, 10) === s;

/**
 * The fields standards §9 asks of every retained exception, shared by the
 * register and .semgrep-gate.json (0.225, §220): a justification (reason, 20
 * characters or more), evidence, an owner, and a review date that is a real
 * date, not passed and at most a year away. `today` is YYYY-MM-DD (UTC).
 */
export function governanceProblems(e, today = new Date().toISOString().slice(0, 10)) {
  const out = [];
  const now = Date.parse(`${today}T00:00:00Z`);
  if (typeof e?.reason !== 'string' || e.reason.trim().length < 20) out.push('reason (the justification) must say why, in 20 characters or more');
  if (typeof e?.evidence !== 'string' || e.evidence.trim().length < 10) out.push('evidence must say what shows it (a test, a check, a reading of the code)');
  if (typeof e?.owner !== 'string' || !e.owner.trim()) out.push('owner must name who answers for it');
  if (!isDate(e?.review)) out.push('review must be a date, YYYY-MM-DD');
  else {
    const at = Date.parse(`${e.review}T00:00:00Z`);
    if (at < now) out.push(`review date ${e.review} has passed: triage it again and set a new date, or remove the exception`);
    else if (at - now > MAX_REVIEW_DAYS * DAY) out.push(`review date ${e.review} is more than a year away`);
  }
  return out;
}

const badPath = (p) => typeof p !== 'string' || !p || /[*?[\]]/.test(p) || p.endsWith('/') || p.startsWith('/') || p.includes('..');

/** The register's key for an entry: what makes two entries the same exception. */
export function entryKey(e) {
  if (e?.tool === 'gitleaks') return `gitleaks ${e.allowlist}`;
  if (e?.tool === 'semgrepignore') return `semgrepignore ${e.pattern}`;
  if (e?.tool === 'finding') return `finding ${e.finding}`;
  if (e?.tool === 'trivy') return `trivy ${e.kind} ${e.rule} ${e.path}`;
  return `${e?.tool} ${e?.rule} ${e?.path}`;
}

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
  for (const e of cfg.exceptions) {
    if (!e || typeof e !== 'object') { problems.push(`not an object: ${JSON.stringify(e)}`); continue; }
    const id = entryKey(e);
    const bad = (why) => problems.push(`${id}: ${why}`);
    if (!Object.hasOwn(TOOLS, e.tool)) { bad(`unknown tool (one of ${Object.keys(TOOLS).join(', ')})`); continue; }
    if (e.tool === 'gitleaks') {
      // Scope: one named allowlist of .gitleaks.toml and the rules it targets.
      if (typeof e.allowlist !== 'string' || e.allowlist.trim().length < 10) bad('allowlist must be the .gitleaks.toml allowlist\'s description');
      if (!Array.isArray(e.rules) || e.rules.length === 0 || !e.rules.every((r) => typeof r === 'string' && TOOLS.gitleaks.test(r))) bad('rules must list the Gitleaks rules the allowlist targets');
      if (e.rule !== undefined || e.path !== undefined || e.count !== undefined) bad('a Gitleaks entry is scoped by its allowlist and rules, not rule, path or count');
    } else if (e.tool === 'finding') {
      // Scope: one finding of the ledger, by its id (tool, rule, where).
      if (typeof e.finding !== 'string' || !/^(gitleaks|osv-scanner|trivy|govulncheck|semgrep|cargo-audit|bandit) \S+ \S/.test(e.finding)) bad('finding must be a .scan-findings.json id (tool, rule, where)');
      if (e.rule !== undefined || e.path !== undefined || e.count !== undefined) bad('a finding entry is scoped by its ledger id alone');
    } else if (e.tool === 'semgrepignore') {
      if (typeof e.pattern !== 'string' || !e.pattern.trim() || e.pattern.startsWith('#') || e.pattern.startsWith('!')) bad('pattern must be one .semgrepignore line');
      else if (SEMGREPIGNORE_DEFAULTS.has(e.pattern)) bad('a Semgrep default (dependencies, build output) is not an exception');
      if (e.rule !== undefined || e.path !== undefined || e.count !== undefined) bad('a .semgrepignore entry is scoped by its pattern alone');
    } else {
      if (typeof e.rule !== 'string' || !TOOLS[e.tool].test(e.rule)) bad('rule is not one rule id of that tool');
      if (badPath(e.path)) bad('path must be one repository file: no wildcard, no directory, no absolute or parent path');
      if (e.tool === 'cargo-audit' || e.tool === 'trivy') { if (e.count !== undefined) bad(`${e.tool} has no inline form, so no count`); }
      else if (!Number.isInteger(e.count) || e.count < 1) bad('count must be the number of inline suppressions (a positive integer)');
      if (e.tool === 'trivy' && !TRIVY_KINDS.has(e.kind)) bad(`kind must be the .trivyignore.yaml section (${[...TRIVY_KINDS].join(', ')})`);
    }
    for (const p of governanceProblems(e, today)) bad(p);
    if (seen.has(id)) bad('listed twice');
    seen.add(id);
  }
  return { entries: cfg.exceptions, problems };
}

/**
 * Semgrep's own suppression comment, as Semgrep reads it (0.225): the text
 * `nosem` or `nosemgrep`, any case, after a space, anywhere on a line
 * (it then covers that line, or the next one when the line holds nothing
 * else). Semgrep does not check that it is in a comment, so Markdown and
 * JSON lines count too. Written here with a class so this file holds none.
 */
const SEMGREP_MARK = /[ ]nosem(?:grep)?/gi;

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
    } else if (tool === 'semgrep') {
      for (const m of l.matchAll(SEMGREP_MARK)) {
        const rest = l.slice(m.index + m[0].length);
        // The project's form: `<mark>: rule-a, rule-b -- reason`.
        const f = /^[:=]\s?(.*?)(?:\s+--\s+(.*))?$/.exec(rest);
        const ids = f ? f[1].split(/[\s,]+/).filter(Boolean) : [];
        if (!f || ids.length === 0) {
          problems.push(`${path}:${line}: a Semgrep suppression with no rule id is a blanket suppression (write the word in backticks where it is only mentioned)`);
          continue;
        }
        if (!f[2] || f[2].trim().length < 5) { problems.push(`${path}:${line}: a Semgrep suppression must keep its short reason inline (rule -- reason)`); continue; }
        for (const r of ids) {
          if (!TOOLS.semgrep.test(r)) problems.push(`${path}:${line}: ${JSON.stringify(r)} is not a Semgrep rule id`);
          else found.push({ tool, rule: r, path, line });
        }
      }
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
  const listed = new Map(entries.filter((e) => e && INLINE_TOOLS.has(e.tool)).map((e) => [`${e.tool} ${e.rule} ${e.path}`, e]));
  for (const [k, n] of counts) {
    const e = listed.get(k);
    if (!e) problems.push(`${k} (line ${lines.get(k).join(', ')}): an inline suppression .scan-exceptions.json does not list`);
    else if (e.count !== n) problems.push(`${k}: .scan-exceptions.json says ${e.count} inline, the file has ${n} (line ${lines.get(k).join(', ')})`);
  }
  for (const [k] of listed) if (!counts.has(k)) problems.push(`${k}: listed in .scan-exceptions.json, but nothing inline uses it (remove the entry)`);
  for (const e of entries) if (e?.tool === 'cargo-audit' && !pathExists(e.path)) problems.push(`cargo-audit ${e.rule} ${e.path}: no such lockfile`);
  return problems;
}

const unquote = (v) => {
  const t = v.trim();
  if (/^"(?:[^"\\]|\\.)*"$/.test(t)) return JSON.parse(t);
  if (/^'[^']*'$/.test(t)) return t.slice(1, -1);
  return t;
};

/**
 * .trivyignore.yaml, in the one shape this repository writes (Trivy's
 * documented ignore file): top-level sections, each a list of entries with
 * `id`, `paths`, `statement` and `expired_at`. Anything else throws: a file
 * this cannot read is never taken as having no exceptions.
 * Returns [{ kind, id, paths, statement, expiredAt, line }].
 */
export function parseTrivyIgnore(text) {
  const out = [];
  let kind = null, cur = null, inPaths = false;
  text.split('\n').forEach((raw, i) => {
    const line = i + 1;
    const l = raw.replace(/\s+$/, '');
    if (!l.trim() || /^\s*#/.test(l)) return;
    let m;
    if ((m = /^([a-z_]+):$/.exec(l))) {
      if (!TRIVY_KINDS.has(m[1])) throw new Error(`.trivyignore.yaml:${line}: unknown section ${m[1]}`);
      kind = m[1]; cur = null; inPaths = false; return;
    }
    if (!kind) throw new Error(`.trivyignore.yaml:${line}: an entry outside a section`);
    if ((m = /^ {2}- id: (.+)$/.exec(l))) { cur = { kind, id: unquote(m[1]), paths: [], statement: null, expiredAt: null, line }; out.push(cur); inPaths = false; return; }
    if (!cur) throw new Error(`.trivyignore.yaml:${line}: a field outside an entry`);
    if (/^ {4}paths:$/.test(l)) { inPaths = true; return; }
    if (inPaths && (m = /^ {6}- (.+)$/.exec(l))) { cur.paths.push(unquote(m[1])); return; }
    inPaths = false;
    if ((m = /^ {4}statement: (.+)$/.exec(l))) { cur.statement = unquote(m[1]); return; }
    if ((m = /^ {4}expired_at: (.+)$/.exec(l))) { cur.expiredAt = unquote(m[1]); return; }
    throw new Error(`.trivyignore.yaml:${line}: not understood (${l.trim().slice(0, 60)})`);
  });
  return out;
}

/** Every .trivyignore.yaml entry and path has its register entry, with the file's expiry as its review date; nothing extra. */
export function reconcileTrivyIgnore(entries, text) {
  const problems = [];
  const native = parseTrivyIgnore(text);
  const reg = new Map(entries.filter((e) => e?.tool === 'trivy').map((e) => [entryKey(e), e]));
  const seen = new Set();
  for (const n of native) {
    if (n.paths.length === 0) problems.push(`.trivyignore.yaml:${n.line}: ${n.kind} ${n.id} names no paths (a whole rule is never ignored)`);
    if (!isDate(n.expiredAt)) problems.push(`.trivyignore.yaml:${n.line}: ${n.kind} ${n.id} has no expired_at date`);
    for (const p of n.paths) {
      const k = `trivy ${n.kind} ${n.id} ${p}`;
      seen.add(k);
      const e = reg.get(k);
      if (!e) problems.push(`${k}: in .trivyignore.yaml (line ${n.line}) but not in .scan-exceptions.json`);
      else if (e.review !== n.expiredAt) problems.push(`${k}: review ${e.review} is not the file's expired_at ${n.expiredAt} (one date, in both)`);
    }
  }
  for (const k of reg.keys()) if (!seen.has(k)) problems.push(`${k}: listed in .scan-exceptions.json, but not in .trivyignore.yaml (remove the entry)`);
  return problems;
}

/**
 * The allowlists of .gitleaks.toml: [{ description, targetRules, line }].
 * Only what the register reconciles is read; §177 and §183 check the rest
 * (paths anchored, a rule never switched off).
 */
export function parseGitleaksAllowlists(text) {
  const out = [];
  const parts = text.split(/^\[\[allowlists\]\][ \t]*$/m);
  let line = parts[0].split('\n').length;
  for (const part of parts.slice(1)) {
    const d = /^description = "((?:[^"\\]|\\.)*)"$/m.exec(part);
    const r = /^targetRules = \[([^\]]*)\]$/m.exec(part);
    out.push({ description: d ? JSON.parse(`"${d[1]}"`) : null, targetRules: r ? [...r[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]) : null, line });
    line += part.split('\n').length - 1;
  }
  return out;
}

const sameSet = (a, b) => a.length === b.length && [...a].sort().join('\n') === [...b].sort().join('\n');

/** Every .gitleaks.toml allowlist has its register entry, naming the same rules; nothing extra. */
export function reconcileGitleaks(entries, text) {
  const problems = [];
  const native = parseGitleaksAllowlists(text);
  const reg = new Map(entries.filter((e) => e?.tool === 'gitleaks').map((e) => [e.allowlist, e]));
  const seen = new Set();
  for (const n of native) {
    if (!n.description) { problems.push(`.gitleaks.toml: the allowlist near line ${n.line} has no description to name it by`); continue; }
    if (!n.targetRules?.length) problems.push(`.gitleaks.toml: allowlist "${n.description}" targets no rules (it would apply to every rule)`);
    if (seen.has(n.description)) problems.push(`.gitleaks.toml: two allowlists are described "${n.description}"`);
    seen.add(n.description);
    const e = reg.get(n.description);
    if (!e) problems.push(`gitleaks ${n.description}: in .gitleaks.toml but not in .scan-exceptions.json`);
    else if (n.targetRules && Array.isArray(e.rules) && !sameSet(e.rules, n.targetRules)) problems.push(`gitleaks ${n.description}: the register names rules ${e.rules.join(', ')}, the file targets ${n.targetRules.join(', ')}`);
  }
  for (const k of reg.keys()) if (!seen.has(k)) problems.push(`gitleaks ${k}: listed in .scan-exceptions.json, but no .gitleaks.toml allowlist has that description (remove the entry)`);
  return problems;
}

/** .semgrepignore's patterns, Semgrep's restated defaults left out. */
export function parseSemgrepIgnore(text) {
  return text.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#') && !SEMGREPIGNORE_DEFAULTS.has(l));
}

/** Every .semgrepignore pattern has its register entry; nothing extra. A negation is refused (it hides what it re-includes). */
export function reconcileSemgrepIgnore(entries, text) {
  const problems = [];
  const native = parseSemgrepIgnore(text);
  const reg = new Set(entries.filter((e) => e?.tool === 'semgrepignore').map((e) => e.pattern));
  for (const p of native) {
    if (p.startsWith('!')) problems.push(`.semgrepignore: ${p}: a negated pattern is not used here`);
    else if (!reg.has(p)) problems.push(`semgrepignore ${p}: in .semgrepignore but not in .scan-exceptions.json`);
  }
  for (const p of reg) if (!native.includes(p)) problems.push(`semgrepignore ${p}: listed in .scan-exceptions.json, but not in .semgrepignore (remove the entry)`);
  return problems;
}

/**
 * .semgrep-gate.json's entries (0.225): each accepted result and each known
 * parse error carries the §9 fields as well as its path (and rule).
 * Returns problems as strings.
 */
export function semgrepGateProblems(cfg, today = new Date().toISOString().slice(0, 10)) {
  const problems = [];
  for (const [list, needsRule] of [['accepted', true], ['knownParseErrors', false], ['knownTimeouts', true]]) {
    for (const e of cfg?.[list] ?? []) {
      const id = `.semgrep-gate.json ${list} ${needsRule ? `${e?.rule} ` : ''}${e?.path}`;
      if (badPath(e?.path)) problems.push(`${id}: path must be one repository file`);
      if (needsRule && (typeof e?.rule !== 'string' || !TOOLS.semgrep.test(e.rule))) problems.push(`${id}: rule must be one Semgrep rule id`);
      for (const p of governanceProblems(e, today)) problems.push(`${id}: ${p}`);
    }
  }
  return problems;
}

/**
 * 0.303 (§177; the owner's decision of 2026-12-27): every createDecipheriv
 * in apps/api/src is AES-256-GCM with `authTagLength: 16` on its line (0.187,
 * Semgrep's gcm-no-tag-length), or a named exception: a `decipher` entry
 * naming that exact cipher (rule) at that exact file (path), with how many
 * such calls the file holds (count). A cipher that is not a string literal is
 * never excepted. `files` is [{ path, text }]. Problems as strings.
 */
export function decipherSites(path, text) {
  const out = [];
  for (const m of text.matchAll(/createDecipheriv\((.*)$/gm)) {
    const c = /^\s*'([a-z0-9-]+)'/.exec(m[1]);
    out.push({ path, line: text.slice(0, m.index).split('\n').length, cipher: c ? c[1] : null, tagged: /\bauthTagLength: 16\b/.test(m[1]) });
  }
  return out;
}
export function reconcileDecipher(entries, files) {
  const problems = [];
  const found = new Map();
  for (const f of files) {
    for (const d of decipherSites(f.path, f.text)) {
      if (d.cipher === 'aes-256-gcm' && d.tagged) continue;
      if (!d.cipher) { problems.push(`${d.path}:${d.line}: createDecipheriv names no literal cipher, so it cannot be an exception`); continue; }
      const k = `decipher ${d.cipher} ${d.path}`;
      found.set(k, (found.get(k) ?? 0) + 1);
    }
  }
  const listed = new Map(entries.filter((e) => e?.tool === 'decipher').map((e) => [entryKey(e), e]));
  for (const [k, n] of found) {
    const e = listed.get(k);
    if (!e) problems.push(`${k}: ${n} decipher call(s) without a fixed 16-byte GCM tag, not in .scan-exceptions.json`);
    else if (e.count !== n) problems.push(`${k}: listed with count ${e.count}, found ${n}`);
  }
  for (const k of listed.keys()) if (!found.has(k)) problems.push(`${k}: listed, but no such decipher (stale)`);
  return problems;
}
