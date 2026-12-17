#!/usr/bin/env node
/**
 * The shell scripts ShellCheck reads (0.224, §219; docs/security-scans.md).
 *
 *   node scripts/shell-files.mjs [--shipped DIR]
 *
 * Prints one path per line: every tracked file that is a shell script by its
 * name (`*.sh`, `*.bash`) or by its shebang (sh, bash, dash, ksh), which
 * takes in the extensionless commands (deploy/release/rem0te-signed-*,
 * deploy/sbin/*). With --shipped DIR, where DIR is what
 * apps/api/scripts/build-signed-posix-installers.mjs wrote, it also prints
 * the signed Linux and macOS installers and, extracted from them byte for
 * byte, the read-only agent each one installs (written next to them as
 * linux-agent.sh and macos-agent.sh): what a customer computer runs.
 *
 * Exits 1, printing nothing, when a file it must find is missing or there
 * are fewer than MIN_SHELL_FILES: a scan of nothing is not a clean scan.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const MIN_SHELL_FILES = 20;
export const REQUIRED_SHELL_FILES = [
  'deploy/release/lib.sh',
  'deploy/release/rem0te-signed-publish',
  'deploy/release/rem0te-signed-status',
  'deploy/release/rem0te-signed-export-root',
  'deploy/release/rem0te-signed-refresh',
  'deploy/release/rem0te-signed-grant-key',
  'deploy/release/rem0te-signed-setup.sh',
  'tools/posix-installer/rem0te-install-verified.sh',
  'scripts/run-e2e.sh',
];
export const SHIPPED = ['linux-install.sh', 'macos-install.sh', 'linux-agent.sh', 'macos-agent.sh'];
export const AGENT_HEREDOC = 'REM0TE_AGENT_EOF';

/** A shell script by name, or by a shebang ShellCheck understands (not zsh, not fish). */
export function isShellScript(name, firstLine) {
  if (/\.(sh|bash)$/.test(name)) return true;
  return /^#!\s*(?:\/usr\/bin\/env\s+(?:-S\s+)?)?(?:\/\S*\/)?(?:ba|da|k)?sh(?:\s|$)/.test(firstLine ?? '');
}

export function trackedShellFiles(root = ROOT) {
  const names = execFileSync('git', ['ls-files', '-z'], { cwd: root, encoding: 'utf8', maxBuffer: 64 << 20 }).split('\0').filter(Boolean);
  return names.filter((n) => {
    const p = join(root, n);
    if (!existsSync(p)) return false;
    if (/\.(sh|bash)$/.test(n)) return true;
    const head = readFileSync(p).subarray(0, 128).toString('latin1');
    return isShellScript(n, head.split('\n')[0]);
  });
}

/** The agent an installer writes, from its quoted heredoc, byte for byte. */
export function extractAgent(installer) {
  const lines = installer.split('\n');
  const start = lines.findIndex((l) => l.endsWith(`<<'${AGENT_HEREDOC}'`));
  if (start < 0) throw new Error(`no <<'${AGENT_HEREDOC}' heredoc`);
  const end = lines.indexOf(AGENT_HEREDOC, start + 1);
  if (end < 0) throw new Error(`the ${AGENT_HEREDOC} heredoc does not end`);
  const body = lines.slice(start + 1, end);
  if (!/^#!\/bin\/sh\b/.test(body[0] ?? '')) throw new Error('the extracted agent does not start with #!/bin/sh');
  return `${body.join('\n')}\n`;
}

export function shippedShellFiles(dir) {
  for (const p of ['linux', 'macos']) {
    const inst = join(dir, `${p}-install.sh`);
    if (!existsSync(inst)) throw new Error(`${inst} is missing (run build-signed-posix-installers.mjs --out-dir ${dir})`);
    writeFileSync(join(dir, `${p}-agent.sh`), extractAgent(readFileSync(inst, 'utf8')));
  }
  return SHIPPED.map((n) => join(dir, n));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const argv = process.argv.slice(2);
    const i = argv.indexOf('--shipped');
    const files = trackedShellFiles();
    const missing = REQUIRED_SHELL_FILES.filter((f) => !files.includes(f));
    if (missing.length) throw new Error(`not found as shell scripts: ${missing.join(', ')}`);
    if (files.length < MIN_SHELL_FILES) throw new Error(`only ${files.length} shell scripts found (at least ${MIN_SHELL_FILES} expected)`);
    if (i >= 0) {
      if (!argv[i + 1]) throw new Error('--shipped needs a directory');
      files.push(...shippedShellFiles(resolve(argv[i + 1])));
    }
    process.stdout.write(`${files.join('\n')}\n`);
  } catch (e) {
    console.error(`shell-files: ${e.message}`);
    process.exit(1);
  }
}
