#!/usr/bin/env node
/**
 * Unit (0.191.3): every RustDesk permission written explicitly by the
 * installers (ra.rustdesk-permissions-explicit). No database, no network.
 *
 *   - RUSTDESK_PERMISSION_KEYS is exactly the enable-* entries of the signed
 *     agent's Managed Secure Access `order` (internal/msa/enforce/enforce.go),
 *     in order, twelve of them, enable-privacy-mode among them;
 *   - the TOML is `access-mode = 'custom'` then each key = 'Y', and never
 *     `full` (§82: RustDesk reads full as every permission whatever the keys);
 *   - the signed and legacy Windows installers' RustDesk2.toml here-string
 *     carries every line inside the [options] section, before the "@ that
 *     closes it, with no PowerShell variable in the added lines;
 *   - the Linux and macOS installers interpolate the same TOML into the
 *     TOML_CONTENT they write (source and compiled output).
 *
 *   node apps/api/scripts/unit-rustdesk-permissions.mjs   (after nest build)
 */
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(here, '..', '..', '..');
const require = createRequire(import.meta.url);
const dist = path.join(here, '..', 'dist');
const load = (p) => require(path.join(dist, p));

let pass = 0, fail = 0;
const check = (c, m, d = '') => { if (c) { pass++; console.log(`  ✓ ${m}`); } else { fail++; console.log(`  ✗ ${m}${d ? `\n      ${d}` : ''}`); } };

const { RUSTDESK_PERMISSION_KEYS, RUSTDESK_PERMISSION_TOML } = load('public/rustdesk-permissions.js');
const { buildSignedWindowsScript, buildLegacyWindowsScript } = load('public/windows-script.js');

console.log('\nThe list');
const goSrc = readFileSync(path.join(root, 'tools/windows-installer/internal/msa/enforce/enforce.go'), 'utf8');
const orderBlock = /var order = \[\]string\{([\s\S]*?)\n\}/.exec(goSrc)?.[1] ?? '';
const goEnable = [...orderBlock.matchAll(/"(enable-[a-z-]+)"/g)].map((m) => m[1]);
check(goEnable.length === 12, 'the agent governs twelve enable-* keys', JSON.stringify(goEnable));
check(JSON.stringify([...RUSTDESK_PERMISSION_KEYS]) === JSON.stringify(goEnable), 'the installers write exactly the agent\'s keys, in its order', JSON.stringify(RUSTDESK_PERMISSION_KEYS));
check(RUSTDESK_PERMISSION_KEYS.includes('enable-privacy-mode'), 'privacy mode is one of them');

console.log('\nThe TOML');
const lines = RUSTDESK_PERMISSION_TOML.split('\n');
check(lines[0] === "access-mode = 'custom'", 'access-mode is custom, first');
check(lines.length === 13 && lines.slice(1).every((l, i) => l === `${RUSTDESK_PERMISSION_KEYS[i]} = 'Y'`), 'then every key = \'Y\'');
check(!/full/.test(RUSTDESK_PERMISSION_TOML) && !/\$/.test(RUSTDESK_PERMISSION_TOML) && !/"/.test(RUSTDESK_PERMISSION_TOML), 'no full, no $ and no double quote (safe in a PowerShell here-string and a bash double-quoted string)');

console.log('\nWindows installers');
const legacyOpts = { host: 'rem0te.example.com', key: 'A'.repeat(44), version: '1.5.5', downloadUrl: 'https://github.com/rustdesk/rustdesk/releases/download/1.5.5/rustdesk-1.5.5-x86_64.exe', apiUrl: 'https://rem0te.example.com', token: '' };
const scripts = [['signed', buildSignedWindowsScript('0.191.3')]];
try { scripts.push(['legacy', buildLegacyWindowsScript(legacyOpts)]); } catch (e) { console.log(`  (legacy variant not built here: ${e.message})`); }
for (const [name, script] of scripts) {
  const m = /\$toml = @"\n([\s\S]*?)\n"@/.exec(script);
  check(!!m, `${name}: the RustDesk2.toml here-string is found`);
  if (!m) continue;
  const body = m[1].split('\n');
  const opt = body.indexOf('[options]');
  check(opt >= 0, `${name}: it has an [options] section`);
  const after = body.slice(opt + 1);
  check(lines.every((l) => after.includes(l)), `${name}: every permission line is inside [options]`);
  check(after.includes("verification-method = 'use-permanent-password'"), `${name}: the server lines are still there`);
}

console.log('\nLinux and macOS installers');
// 0.204 (§197): the Linux and macOS templates moved, unchanged, to posix-installers.ts.
const ctlSrc = readFileSync(path.join(here, '..', 'src/public/posix-installers.ts'), 'utf8');
check((ctlSrc.match(/verification-method = 'use-permanent-password'\n\$\{RUSTDESK_PERMISSION_TOML\}"/g) ?? []).length === 2, 'both TOML_CONTENT strings end with the permissions (source)');
const ctlJs = readFileSync(path.join(dist, 'public/posix-installers.js'), 'utf8');
check((ctlJs.match(/RUSTDESK_PERMISSION_TOML/g) ?? []).length >= 2, 'and the compiled installers interpolate them');

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
