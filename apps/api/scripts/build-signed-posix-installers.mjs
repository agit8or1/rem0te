#!/usr/bin/env node
// Writes the signed Linux and macOS installers and the verifying bootstrap
// for the release signer to add as targets (0.204, sec.posix-install-trust,
// §197):
//
//   linux/install.sh   buildLinuxInstaller(version, { mode: 'signed' })
//   macos/install.sh   buildMacosInstaller(version, { mode: 'signed' })
//   posix/bootstrap.sh tools/posix-installer/rem0te-install-verified.sh, byte for byte
//   windows/bootstrap.ps1 tools/windows-bootstrap/rem0te-install-verified.ps1, byte for byte (0.209, §204)
//
//   cd apps/api && npx nest build
//   node scripts/build-signed-posix-installers.mjs --out-dir DIR
//
// or, with no build (what `rem0te-signed-publish` runs against a `git
// archive` copy that has no node_modules and no dist):
//
//   node scripts/build-signed-posix-installers.mjs --from-source --typescript DIR --out-dir DIR
//
// --from-source transpiles src/public/posix-installers.ts and the modules it
// imports with the TypeScript package at DIR. Every import must be a relative
// one inside src/public: anything else (a package, a Nest module) is refused
// rather than half-built. Both modes write the same bytes
// (e2e-signed-release and e2e-posix-verified-install check it).
//
// Nothing per server or per computer is in any of the three files: the
// signed installers read the relay host and key, the enrolment token and the
// RustDesk version and digests from the environment the bootstrap sets, so
// one signature covers every server publishing that release. Anyone can
// rebuild them from the release tag and compare SHA-256s with signed targets
// metadata.
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const argv = process.argv.slice(2);
const opt = (name) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : undefined; };
const outDir = opt('--out-dir');
if (!outDir) {
  console.error('usage: node scripts/build-signed-posix-installers.mjs [--from-source --typescript DIR] --out-dir DIR');
  process.exit(2);
}
const SRC = join(here, '..', 'src', 'public');
const REPO = join(here, '..', '..', '..');

/** Transpile src/public/<name>.ts and its relative imports, on their own. */
function fromSource() {
  const tsDir = opt('--typescript');
  const ts = require(tsDir ? resolve(tsDir) : 'typescript');
  // 0.233.1: the transpiled modules are written to a private temporary
  // directory and loaded with Node's own require, not evaluated with
  // new Function. Every require in their output is checked first: only a
  // relative module of src/public, so nothing else can be loaded.
  const dir = mkdtempSync(join(tmpdir(), 'rem0te-posix-installers-'));
  try {
    writeFileSync(join(dir, 'package.json'), '{"type":"commonjs"}\n');
    const done = new Set();
    const emit = (name) => {
      if (!/^[a-z0-9-]+$/.test(name)) throw new Error(`refusing to load ${name}: only modules in src/public`);
      if (done.has(name)) return;
      done.add(name);
      const file = join(SRC, `${name}.ts`);
      if (!existsSync(file)) throw new Error(`src/public/${name}.ts does not exist`);
      const js = ts.transpileModule(readFileSync(file, 'utf8'), { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
      const calls = js.match(/\brequire\s*\(/g)?.length ?? 0;
      const specs = [...js.matchAll(/\brequire\("([^"]*)"\)/g)].map((m) => m[1]);
      if (specs.length !== calls) throw new Error(`src/public/${name}.ts: a require that is not a plain string literal`);
      writeFileSync(join(dir, `${name}.js`), js);
      for (const spec of specs) {
        const m = /^\.\/([a-z0-9-]+)$/.exec(spec);
        if (!m) throw new Error(`src/public/${name}.ts imports ${spec}: --from-source builds only relative modules in src/public`);
        emit(m[1]);
      }
    };
    emit('posix-installers');
    return createRequire(join(dir, 'index.js'))('./posix-installers.js');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const { buildLinuxInstaller, buildMacosInstaller } = argv.includes('--from-source')
  ? fromSource()
  : require(join(here, '..', 'dist', 'public', 'posix-installers.js'));
const { version } = JSON.parse(readFileSync(join(REPO, 'version.json'), 'utf8'));
if (!/^\d+\.\d+\.\d+$/.test(String(version))) throw new Error('version.json has no x.y.z version');

const files = {
  'linux-install.sh': Buffer.from(buildLinuxInstaller(version, { mode: 'signed' }), 'utf8'),
  'macos-install.sh': Buffer.from(buildMacosInstaller(version, { mode: 'signed' }), 'utf8'),
  'bootstrap.sh': readFileSync(join(REPO, 'tools', 'posix-installer', 'rem0te-install-verified.sh')),
  // 0.209 (§204, sec.windows-install-pinned-bootstrap): the verified Windows
  // bootstrap, byte for byte. Signed as windows/bootstrap.ps1.
  'windows-bootstrap.ps1': readFileSync(join(REPO, 'tools', 'windows-bootstrap', 'rem0te-install-verified.ps1')),
};
mkdirSync(outDir, { recursive: true });
const lines = [`agent version ${version}`];
for (const [n, b] of Object.entries(files)) {
  writeFileSync(join(outDir, n), b, { mode: 0o644 });
  lines.push(`${n} sha256 ${createHash('sha256').update(b).digest('hex')}`);
}
// stderr: the publish script reads nothing from here, it hashes the files itself.
console.error(lines.join('\n'));
