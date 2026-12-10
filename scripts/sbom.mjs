#!/usr/bin/env node
/**
 * Production SBOM (0.187, §177; docs/security-scans.md): a CycloneDX 1.5
 * document of what the API, the web app and the Windows agent are built from,
 * for a release (security-scans.yml attaches it).
 *
 *   node scripts/sbom.mjs --out FILE [--ref REF] [--go GO_BINARY]
 *
 * - npm: the production closure of apps/api and apps/web, walked through
 *   pnpm-lock.yaml's importers and snapshots. devDependencies, and anything
 *   reachable only through them, are left out; optional dependencies are in
 *   (npm installs them where the platform matches). Read offline from the
 *   lockfile at REF (default HEAD), never node_modules.
 * - Go: with --go, the modules `go list -deps` compiles into the agent's
 *   packages (GOOS=windows, no tests), each with its go.sum hash. Without it,
 *   every module in go.sum, and the document says so.
 *
 * Each component carries `rem0te:used-by` (api, web, agent). It reuses
 * release-evidence.mjs's CycloneDX writer (0.163), so the same inputs give the
 * same bytes: the time and serial come from the commit, never the clock.
 *
 * It never reaches the network: `go list` runs with GOFLAGS=-mod=readonly and
 * GOPROXY=off, so a module not already in the cache is an error, not a fetch.
 */
import { execFileSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cycloneDx, goModules, pnpmPackages } from './release-evidence.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
export const PROD_IMPORTERS = { 'apps/api': 'api', 'apps/web': 'web' };
const DEP_SECTIONS = new Set(['dependencies', 'optionalDependencies']);

const unquote = (s) => s.replace(/^'(.*)'$/, '$1');
/** `1.2.3(peer@1)` → `1.2.3`. */
const bareVersion = (v) => v.replace(/\(.*$/, '');

/**
 * The lockfile's importers and snapshots, as plain maps:
 *   importers[path] = { dependencies: {name: ver}, optionalDependencies: {...}, devDependencies: {...} }
 *   snapshots[`name@ver(peers)`] = { dependencies: {...}, optionalDependencies: {...} }
 */
export function parsePnpmGraph(lock) {
  const importers = {};
  const snapshots = {};
  let top = null, entry = null, section = null, depName = null;
  for (const raw of lock.split('\n')) {
    if (!raw.trim()) continue;
    if (/^\S/.test(raw)) { top = raw.replace(/:.*$/, ''); entry = section = depName = null; continue; }
    const indent = raw.match(/^ */)[0].length;
    const line = raw.trim();
    if (top === 'importers') {
      if (indent === 2) { entry = unquote(line.replace(/:$/, '')); importers[entry] = {}; section = null; }
      else if (indent === 4 && entry) { section = line.replace(/:$/, ''); importers[entry][section] = {}; }
      else if (indent === 6 && entry && section) { depName = unquote(line.replace(/:$/, '')); }
      else if (indent === 8 && entry && section && depName) {
        const m = /^version: (.+)$/.exec(line);
        if (m) importers[entry][section][depName] = unquote(m[1]);
      }
    } else if (top === 'snapshots') {
      if (indent === 2) {
        const m = /^(.+?):(?: \{\})?$/.exec(line);
        entry = m ? unquote(m[1]) : null;
        if (entry) snapshots[entry] = {};
        section = null;
      } else if (indent === 4 && entry) {
        section = line.replace(/:$/, '');
        if (DEP_SECTIONS.has(section)) snapshots[entry][section] = {};
      } else if (indent === 6 && entry && DEP_SECTIONS.has(section)) {
        const m = /^('[^']+'|[^:\s]+): (.+)$/.exec(line);
        if (m) snapshots[entry][section][unquote(m[1])] = unquote(m[2]);
      }
    }
  }
  return { importers, snapshots };
}

/** A dependency's snapshot key: `name@ver`, or an alias's own `real@ver`; null for a workspace link. */
export function snapshotKey(name, version) {
  if (version.startsWith('link:') || version.startsWith('file:') || version.startsWith('workspace:')) return null;
  if (!/^\d/.test(version) && /^(@[^@/]+\/)?[^@]+@\d/.test(version)) return version; // an alias: `string-width@4.2.3`
  return `${name}@${version}`;
}

/** The production closure of the given importers: Map `name@bareVersion` → Set of labels. */
export function pnpmProdClosure(lock, importerLabels = PROD_IMPORTERS) {
  const { importers, snapshots } = parsePnpmGraph(lock);
  const used = new Map();
  for (const [path, label] of Object.entries(importerLabels)) {
    const imp = importers[path];
    if (!imp) throw new Error(`pnpm-lock.yaml has no importer ${path}`);
    const queue = [];
    for (const sec of DEP_SECTIONS) for (const [n, v] of Object.entries(imp[sec] ?? {})) {
      const k = snapshotKey(n, v);
      if (k) queue.push(k);
    }
    const seen = new Set();
    while (queue.length) {
      const key = queue.pop();
      if (seen.has(key)) continue;
      seen.add(key);
      const at = key.indexOf('@', 1);
      const id = `${key.slice(0, at)}@${bareVersion(key.slice(at + 1))}`;
      if (!used.has(id)) used.set(id, new Set());
      used.get(id).add(label);
      const snap = snapshots[key];
      if (!snap) continue;
      for (const sec of DEP_SECTIONS) for (const [n, v] of Object.entries(snap[sec] ?? {})) {
        const k = snapshotKey(n, v);
        if (k && !seen.has(k)) queue.push(k);
      }
    }
  }
  return used;
}

/** The SBOM itself, pure: lockfile text, go.sum text and the Go modules compiled in (or null for all of go.sum). */
export function productionSbom({ version, commit, commitDate, lock, gosum, goCompiled }) {
  const closure = pnpmProdClosure(lock);
  const integrity = new Map(pnpmPackages(lock).map((p) => [`${p.name}@${p.version}`, p.integrity]));
  const npm = [...closure.keys()].map((id) => {
    const at = id.lastIndexOf('@');
    return { name: id.slice(0, at), version: id.slice(at + 1), integrity: integrity.get(id) ?? null };
  });
  const sums = goModules(gosum);
  const go = goCompiled ? sums.filter((m) => goCompiled.has(`${m.name}@${m.version}`)) : sums;
  const bom = cycloneDx({ version, commit, commitDate, npm, go });
  const usedBy = (c) => {
    if (c.purl.startsWith('pkg:golang/')) return 'agent';
    return [...(closure.get(`${c.name}@${c.version}`) ?? [])].sort().join(',');
  };
  bom.components = bom.components.map((c) => ({ ...c, properties: [...(c.properties ?? []), { name: 'rem0te:used-by', value: usedBy(c) }] }));
  bom.metadata.tools = { components: [{ type: 'application', name: 'rem0te sbom', version }] };
  bom.metadata.properties = [{
    name: 'rem0te:sources',
    value: `npm: the production closure (dependencies and optionalDependencies, no devDependencies) of apps/api and apps/web in pnpm-lock.yaml. Go: ${goCompiled ? 'the modules go list -deps compiles into tools/windows-installer for GOOS=windows, with their go.sum hashes' : 'every module in tools/windows-installer/go.sum (go list was not run)'}. Built offline from the lockfiles; not a scan of installed files.`,
  }];
  return bom;
}

function goCompiledModules(goBin) {
  const out = execFileSync(goBin, ['list', '-deps', '-f', '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}{{end}}{{end}}', './...'], {
    cwd: join(ROOT, 'tools/windows-installer'), encoding: 'utf8',
    env: { ...process.env, GOOS: 'windows', GOARCH: 'amd64', CGO_ENABLED: '0', GOFLAGS: '-mod=readonly', GOPROXY: 'off', GOTOOLCHAIN: 'local' },
  });
  return new Set(out.split('\n').map((l) => l.trim()).filter(Boolean));
}

function main(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--out') args.out = argv[++i];
    else if (argv[i] === '--ref') args.ref = argv[++i];
    else if (argv[i] === '--go') args.go = argv[++i];
    else throw new Error(`unknown argument ${argv[i]}`);
  }
  if (!args.out) throw new Error('usage: node scripts/sbom.mjs --out FILE [--ref REF] [--go GO_BINARY]');
  const ref = args.ref ?? 'HEAD';
  const git = (a) => execFileSync('git', a, { cwd: ROOT, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
  const commit = git(['rev-parse', '--verify', `${ref}^{commit}`]).trim();
  const commitDate = git(['show', '-s', '--format=%cI', commit]).trim();
  const version = JSON.parse(git(['show', `${commit}:version.json`])).version;
  const lock = git(['show', `${commit}:pnpm-lock.yaml`]);
  const gosum = git(['show', `${commit}:tools/windows-installer/go.sum`]);
  const goCompiled = args.go ? goCompiledModules(args.go) : null;
  const bom = productionSbom({ version, commit, commitDate, lock, gosum, goCompiled });
  writeFileSync(resolve(args.out), `${JSON.stringify(bom, null, 2)}\n`);
  const by = (l) => bom.components.filter((c) => c.properties.some((p) => p.name === 'rem0te:used-by' && p.value.split(',').includes(l))).length;
  console.log(`sbom v${version} (${commit.slice(0, 12)}): ${bom.components.length} components — api ${by('api')}, web ${by('web')}, agent ${by('agent')}${goCompiled ? '' : ' (go.sum, go list not run)'} → ${args.out}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { main(process.argv.slice(2)); } catch (e) { console.error(`sbom: ${e.message}`); process.exitCode = 2; }
}
