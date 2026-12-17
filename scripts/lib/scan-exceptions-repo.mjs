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
  readScanExceptions, reconcileExceptions, reconcileGitleaks, reconcileSemgrepIgnore, reconcileTrivyIgnore, semgrepGateProblems,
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
  return { entries: reg.entries, problems };
}
