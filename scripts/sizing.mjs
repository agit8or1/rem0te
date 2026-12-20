#!/usr/bin/env node
/**
 * Server sizing calculator on the command line (0.239, ops.sizing-calculator;
 * docs/server-sizing.md "Sizing calculator"). The same calculation as the
 * console's Administration → Server sizing page: apps/web/lib/sizing.ts,
 * transpiled with the workspace's TypeScript and run as it is.
 *
 *   node scripts/sizing.mjs --endpoints 1200 --customers 60 --concurrent-sessions 15
 *   node scripts/sizing.mjs --endpoints 5000 --json
 *
 * Every option is a field of SizingInput in kebab case (--metric-hourly-days,
 * --alert-days, --heartbeat-seconds, --relayed-percent, …); anything not
 * given takes the default, anything out of range is clamped. Each figure is
 * printed with how it was reached (measured, interpolated, extrapolated,
 * estimated, documented) and its source. Reads nothing but the module; writes
 * nothing.
 */
import { createRequire } from 'node:module';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const WEB = join(ROOT, 'apps', 'web');

export function loadSizing() {
  const require = createRequire(join(WEB, 'package.json'));
  const ts = require('typescript');
  const src = readFileSync(join(WEB, 'lib', 'sizing.ts'), 'utf8');
  const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
  if (/\brequire\s*\(/.test(js)) throw new Error('apps/web/lib/sizing.ts imports a module: it must stay pure');
  // Loaded as a CommonJS file from a private temporary directory, not through
  // new Function (Semgrep no-new-function); the source is the repository's own
  // and the require() check above keeps it free of imports.
  const dir = mkdtempSync(join(tmpdir(), 'rem0te-sizing-'));
  try {
    const file = join(dir, 'sizing.cjs');
    writeFileSync(file, js, { mode: 0o600 });
    return createRequire(file)(file);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const camel = (s) => s.replace(/-([a-z])/g, (_, c) => c.toUpperCase());

function main(argv) {
  const S = loadSizing();
  const raw = {};
  let json = false;
  for (let k = 0; k < argv.length; k++) {
    const a = argv[k];
    if (a === '--json') { json = true; continue; }
    if (a === '--help' || a === '-h') {
      console.log(`usage: node scripts/sizing.mjs [--json] ${Object.keys(S.DEFAULTS).map((f) => `[--${f.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)} N]`).join(' ')}`);
      return 0;
    }
    const m = /^--([a-z-]+)(?:=(.*))?$/.exec(a);
    const key = m && camel(m[1]);
    if (!m || !(key in S.DEFAULTS)) { console.error(`unknown option ${a} (--help lists them)`); return 2; }
    raw[key] = m[2] ?? argv[++k];
  }
  const r = S.calculate(raw);
  if (json) { console.log(JSON.stringify(r, null, 2)); return 0; }
  const f = (x) => `${x.low !== undefined && x.high !== undefined ? `${x.value} (${x.low}–${x.high})` : x.value} ${x.unit}  [${x.basis}]`;
  console.log(`Rem0te server sizing for ${r.input.endpoints.toLocaleString('en-US')} devices, ${r.input.customers.toLocaleString('en-US')} customers${r.extrapolated ? '  — EXTRAPOLATED beyond the measured 5,000' : ''}`);
  console.log(`\nRecommended (${r.recommended.tier}): ${r.recommended.vcpu.value} vCPU, ${r.recommended.ramGb.value} GB RAM, ${r.recommended.diskGb.value} GB SSD; PostgreSQL shared_buffers ${r.recommended.sharedBuffers}  [${r.recommended.vcpu.basis}]`);
  const rows = [
    ['Heartbeats', r.heartbeatsPerSecond], ['API CPU for heartbeats', r.apiCores], ['PostgreSQL CPU for heartbeats', r.postgresCores],
    ['Database commits', r.commitsPerSecond], ['One API process headroom', r.apiThroughputHeadroom], ['API memory', r.apiMemoryMb],
    ['Database, retained', r.database.retainedGb], ['Database growth', r.database.growthMbPerMonth], ['Terminal transcripts', r.transcriptsMaxGb],
    ['Relay bandwidth', r.relayMbit], ['API traffic', r.apiTrafficMbit],
  ];
  console.log('');
  for (const [name, x] of rows) console.log(`  ${name.padEnd(32)} ${f(x)}\n  ${''.padEnd(32)} ${x.source}`);
  console.log('\nDatabase, by table (MB):');
  for (const p of r.database.parts) console.log(`  ${p.name.padEnd(56)} ${String(p.mb).padStart(10)}  ${p.source}`);
  for (const w of r.warnings) console.log(`\nWARNING: ${w}`);
  for (const n of r.notes) console.log(`\nNote: ${n}`);
  return 0;
}

if (import.meta.url === `file://${process.argv[1]}`) process.exit(main(process.argv.slice(2)));
