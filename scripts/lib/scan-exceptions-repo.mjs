/**
 * Every scan exception in the repository, checked against the register
 * (0.225, §220; scripts/lib/scan-exceptions.mjs, docs/security-scans.md).
 *
 * The one place that gathers the files: what ShellCheck, Ruff, Bandit and
 * Semgrep read for inline suppressions, and the exception files Trivy,
 * Gitleaks and Semgrep read themselves. check-security-invariants.mjs (§219,
 * §220) and unit-security-scans.mjs (both in CI's `check` job) call it, so
 * both see the same thing. Reads the working tree through git; no network.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { trackedShellFiles } from '../shell-files.mjs';
import {
  readScanExceptions, reconcileDecipher, reconcileExceptions, reconcileGitleaks, reconcileSemgrepIgnore, reconcileTrivyIgnore, semgrepGateProblems,
} from './scan-exceptions.mjs';

const git = (root, args) => execFileSync('git', args, { cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }).split('\0').filter(Boolean);

/**
 * The tracked files Semgrep reads: every tracked file but those
 * .semgrepignore excludes, matched by git's own ignore rules (the syntax
 * Semgrep's file follows). Larger than Semgrep's own set (it skips files
 * it has no rules for, and by default files over 1 MB), which only makes the
 * check stricter.
 */
export function semgrepScannedFiles(root) {
  const all = git(root, ['ls-files', '-z']);
  const ignored = new Set(git(root, ['ls-files', '-z', '-c', '-i', '--exclude-from=.semgrepignore']));
  return all.filter((p) => !ignored.has(p)).filter((p) => {
    try { return statSync(join(root, p)).isFile(); } catch { return false; }
  });
}

/** security-scans.yml's --max-target-bytes (0.236, §231), or null when it does not set one. */
export function semgrepMaxTargetBytes(workflow) {
  const m = /semgrep scan [^\n]*(?:\\\n[^\n]*)*?--max-target-bytes (\d+)\b/.exec(workflow);
  return m ? Number(m[1]) : null;
}

/** Semgrep's own default, which the workflow used until 0.236. */
export const SEMGREP_DEFAULT_MAX_TARGET_BYTES = 1_000_000;

/**
 * Every tracked file Semgrep would skip for its size (0.236, §231): one that
 * .semgrepignore does not exclude and that is over the workflow's limit.
 * Each would block the gate (exceeded_size_limit), so this finds it before
 * a pull request does. Also returns the tracked files over Semgrep's old
 * default and what became of each: scanned, or excluded by an exact-path
 * .semgrepignore line (which §220 registers with its reason).
 */
export function semgrepSizeReport(root, limit) {
  const scanned = new Set(semgrepScannedFiles(root));
  const lines = new Set(readFileSync(join(root, '.semgrepignore'), 'utf8').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#')));
  const large = [];
  for (const p of git(root, ['ls-files', '-z'])) {
    let size;
    try { size = statSync(join(root, p)).size; } catch { continue; }
    if (size <= SEMGREP_DEFAULT_MAX_TARGET_BYTES) continue;
    const state = scanned.has(p) ? (size > limit ? 'skipped' : 'scanned') : lines.has(p) ? 'excluded by name' : 'excluded by a pattern';
    large.push({ path: p, size, state });
  }
  return { large, skipped: large.filter((f) => f.state === 'skipped') };
}

const cache = new Map();
/** [{ tool, path, text }] for every file a tool with inline suppressions reads (read once per process). */
export function inlineScannedFiles(root) {
  if (!cache.has(root)) cache.set(root, gatherInline(root));
  return cache.get(root);
}

function gatherInline(root) {
  const read = (p) => readFileSync(join(root, p), 'utf8');
  const py = git(root, ['ls-files', '-z', '*.py']);
  const pubTs = readdirSync(join(root, 'apps/api/src/public')).filter((n) => n.endsWith('.ts')).map((n) => `apps/api/src/public/${n}`);
  return [...trackedShellFiles(root), ...pubTs].map((p) => ({ tool: 'shellcheck', path: p }))
    .concat(py.flatMap((p) => [{ tool: 'ruff', path: p }, { tool: 'bandit', path: p }]))
    .concat(semgrepScannedFiles(root).map((p) => ({ tool: 'semgrep', path: p })))
    .map((f) => ({ ...f, text: read(f.path) }));
}

/**
 * Every problem with the repository's exceptions, as strings: the register's
 * own fields, its reconciliation with inline suppressions, with
 * .trivyignore.yaml, .gitleaks.toml and .semgrepignore, and
 * .semgrep-gate.json's fields. `today` is YYYY-MM-DD (UTC).
 */
export function repositoryExceptionProblems(root, today = new Date().toISOString().slice(0, 10)) {
  const read = (p) => readFileSync(join(root, p), 'utf8');
  let reg;
  try { reg = readScanExceptions(read('.scan-exceptions.json'), today); } catch (e) { return { entries: [], problems: [`.scan-exceptions.json: ${e.message}`] }; }
  const problems = [...reg.problems];
  problems.push(...reconcileExceptions(reg.entries, inlineScannedFiles(root), { pathExists: (p) => existsSync(join(root, p)) }));
  for (const [file, fn] of [['.trivyignore.yaml', reconcileTrivyIgnore], ['.gitleaks.toml', reconcileGitleaks], ['.semgrepignore', reconcileSemgrepIgnore]]) {
    try { problems.push(...fn(reg.entries, read(file))); } catch (e) { problems.push(`${file}: ${e.message}`); }
  }
  try { problems.push(...semgrepGateProblems(JSON.parse(read('.semgrep-gate.json')), today)); } catch (e) { problems.push(`.semgrep-gate.json: ${e.message}`); }
  problems.push(...reconcileDecipher(reg.entries, apiSourceFiles(root)));
  return { entries: reg.entries, problems };
}

/** 0.303 (§177): [{ path, text }] for every .ts file under apps/api/src, the files the decipher rule covers. */
export function apiSourceFiles(root) {
  const out = [];
  const walk = (d) => { for (const n of readdirSync(join(root, d), { withFileTypes: true })) { if (n.isDirectory()) walk(`${d}/${n.name}`); else if (n.name.endsWith('.ts')) out.push(`${d}/${n.name}`); } };
  walk('apps/api/src');
  return out.map((p) => ({ path: p, text: readFileSync(join(root, p), 'utf8') }));
}
