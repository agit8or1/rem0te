#!/usr/bin/env node
/**
 * The PowerShell PSScriptAnalyzer reads (0.232, §224; docs/security-scans.md).
 *
 *   node scripts/powershell-files.mjs [--generated DIR --typescript TSDIR]
 *
 * Prints one path per line: every tracked `*.ps1`, `*.psm1` and `*.psd1`.
 * With --generated DIR it also writes into DIR, and prints, the PowerShell
 * the server generates for a Windows computer (src/public/windows-script.ts,
 * transpiled on its own as apps/api/scripts/build-signed-installer.mjs
 * --from-source does, so no build is needed):
 *
 *   windows-install.ps1        the signed installer, the bytes the release
 *                              host signs (build-signed-installer.mjs itself)
 *   windows-heartbeat.ps1      the heartbeat it writes, from its here-string
 *   windows-legacy.ps1         the legacy (unsigned trust mode) installer,
 *                              with synthetic host, key and token
 *   windows-legacy-heartbeat.ps1
 *
 * Exits 1, printing nothing, when a file it must find is missing or a
 * generated script cannot be built: a scan of nothing is not a clean scan.
 *
 * Not covered: the command strings RustdeskService builds with joinPs(), and
 * the diagnostics, monitoring and script-library bodies. They are assembled
 * inside the running API (Nest providers, database rows), not by a module
 * that can be built on its own; their own unit suites parse them.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const REQUIRED_POWERSHELL_FILES = [
  'tools/windows-bootstrap/rem0te-install-verified.ps1',
  'tools/windows-installer/internal/patch/wua.ps1',
];
export const MIN_POWERSHELL_FILES = 4;
export const GENERATED = ['windows-install.ps1', 'windows-heartbeat.ps1', 'windows-legacy.ps1', 'windows-legacy-heartbeat.ps1'];
const HEARTBEAT = /\$hbBody = @'\r?\n([\s\S]*?)\r?\n'@/;

export function trackedPowerShellFiles(root = ROOT) {
  return execFileSync('git', ['ls-files', '-z', '--', '*.ps1', '*.psm1', '*.psd1'], { cwd: root, encoding: 'utf8' })
    .split('\0').filter((n) => n && existsSync(join(root, n)));
}

/**
 * The heartbeat script an installer writes, from its single-quoted
 * here-string, with the byte-order mark Windows PowerShell 5.1's
 * `Set-Content -Encoding UTF8` puts first (the installer writes it that way).
 */
export function extractHeartbeat(installer) {
  const m = HEARTBEAT.exec(installer);
  if (!m || m[1].length < 1000) throw new Error('no $hbBody here-string of a plausible size');
  return `\uFEFF${m[1]}\n`;
}

/** windows-script.ts, transpiled on its own; it imports nothing, which build-signed-installer.mjs also checks. */
export function windowsScriptModule(tsDir, root = ROOT) {
  const ts = createRequire(import.meta.url)(resolve(tsDir));
  const src = readFileSync(join(root, 'apps/api/src/public/windows-script.ts'), 'utf8');
  const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
  if (/\brequire\s*\(/.test(js)) throw new Error('windows-script.ts now imports a module; it cannot be built on its own');
  // Loaded as a file through require(), not evaluated from a string (no new Function / eval).
  const dir = mkdtempSync(join(tmpdir(), 'rem0te-windows-script-'));
  try {
    const file = join(dir, 'windows-script.cjs');
    writeFileSync(file, js);
    return createRequire(import.meta.url)(file);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export function generatedPowerShellFiles(dir, tsDir, root = ROOT) {
  const install = join(dir, 'windows-install.ps1');
  // The signed installer exactly as the release host builds it.
  const b = spawnSync(process.execPath, [join(root, 'apps/api/scripts/build-signed-installer.mjs'), '--from-source', '--typescript', resolve(tsDir), '--out', install], { encoding: 'utf8' });
  if (b.status !== 0 || !existsSync(install)) throw new Error(`build-signed-installer.mjs failed: ${(b.stderr || b.stdout).trim().slice(0, 300)}`);
  writeFileSync(join(dir, 'windows-heartbeat.ps1'), extractHeartbeat(readFileSync(install, 'utf8')));
  const { buildLegacyWindowsScript } = windowsScriptModule(tsDir, root);
  // Synthetic values only: example.com, and a key and token that are
  // patterns, not secrets (so no secret scanner takes them for one).
  const legacy = buildLegacyWindowsScript({
    version: '1.4.6', host: 'remote.example.com', key: `${'A'.repeat(43)}=`, enrollToken: '0'.repeat(32),
    clientSha256: 'a'.repeat(64), updateNonce: 'nonce_ABCDEFGH12345678', agentVersion: '0.0.0', fallbackVersion: '1.4.6',
  });
  writeFileSync(join(dir, 'windows-legacy.ps1'), legacy);
  writeFileSync(join(dir, 'windows-legacy-heartbeat.ps1'), extractHeartbeat(legacy));
  return GENERATED.map((n) => join(dir, n));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const argv = process.argv.slice(2);
    const files = trackedPowerShellFiles();
    const missing = REQUIRED_POWERSHELL_FILES.filter((f) => !files.includes(f));
    if (missing.length) throw new Error(`not found: ${missing.join(', ')}`);
    if (files.length < MIN_POWERSHELL_FILES) throw new Error(`only ${files.length} PowerShell files found (at least ${MIN_POWERSHELL_FILES} expected)`);
    const g = argv.indexOf('--generated');
    if (g >= 0) {
      const t = argv.indexOf('--typescript');
      if (!argv[g + 1] || t < 0 || !argv[t + 1]) throw new Error('--generated needs a directory and --typescript DIR');
      files.push(...generatedPowerShellFiles(resolve(argv[g + 1]), argv[t + 1]));
    }
    process.stdout.write(`${files.join('\n')}\n`);
  } catch (e) {
    console.error(`powershell-files: ${e.message}`);
    process.exit(1);
  }
}
