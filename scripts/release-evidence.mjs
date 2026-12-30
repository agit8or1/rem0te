#!/usr/bin/env node
/**
 * Release evidence (0.163, §154): a deterministic bundle that records what a
 * release is, for a draft GitHub release the owner publishes
 * (docs/releases.md).
 *
 *   node scripts/release-evidence.mjs <version | commit>
 *        [--previous <version | commit>]   the release to diff migrations against
 *                                          (default: the CHANGELOG section after it)
 *        [--repo DIR]                      a published signed update repository
 *                                          (metadata/ and targets/), read only
 *        [--trusted-root FILE]             the pinned root.json to verify it from
 *                                          (default: DIR/metadata/1.root.json)
 *        [--root-sha256 HEX]               refuse unless the trusted root has this digest
 *        [--artifacts DIR]                 built installer and agent files to hash
 *        [--out DIR]                       default release-evidence/<version>
 *        [--skip-checks]                   do not run the checks (recorded as skipped)
 *        [--govulncheck FILE]...           a saved govulncheck report for the agent,
 *                                          named govulncheck-<windows|linux|darwin>.txt
 *                                          (CI's audit job uploads them; repeatable)
 *
 * It writes release-evidence/<version>/ (gitignored):
 *
 *   evidence.json     the target SHA and tree, the version files, the
 *                     migrations since the previous release with a
 *                     compatibility class read from their SQL, installer and
 *                     agent hashes, the signed repository as verified, the
 *                     checks' results and the dependency summary;
 *   sbom.cdx.json     CycloneDX 1.5, from pnpm-lock.yaml and go.sum at the
 *                     target, offline;
 *   release-notes.md  draft notes: the CHANGELOG section and the evidence;
 *   checks/*.log      check-versions, the security invariants, dev-status --check;
 *   govulncheck/*.txt the govulncheck reports given, copied byte for byte;
 *   SHA256SUMS        of the files above.
 *
 * The same inputs give the same bytes: nothing reads the clock, and the target
 * is read from git (`git archive`), never the working tree.
 *
 * What it never does: sign anything, read or name the release keys or their
 * directory (§56), reach the network, or write outside --out and a temporary
 * directory it removes. Signing stays rem0te-signed-publish's, as the release
 * user; this script only records what that published, verifying the
 * repository's root chain, timestamp, snapshot and targets signatures from a
 * pinned root, read only.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash, createPublicKey, verify as edVerify } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const VERSION_RE = /^v?(\d{1,5}\.\d{1,5}\.\d{1,5})$/;
const SHA_RE = /^[0-9a-f]{64}$/;
const COMMIT_RE = /^[0-9a-f]{7,40}$/;

// ── Pure helpers (exported for unit-release-evidence.mjs) ───────────────────

const sha256 = (b) => createHash('sha256').update(b).digest('hex');

/**
 * What counts as a migration directory (0.234, §228). The same definition as
 * scripts/lib/migrations.mjs, which check-migration-integrity.mjs uses: this
 * file imports only node: modules (§154), so it is repeated here, and §228
 * checks that the two agree name for name.
 */
export const MIGRATIONS_DIR = 'apps/api/prisma/migrations';
export const isMigrationDir = (name) => /^\d{4}_[A-Za-z0-9_]+$/.test(name);

/** Canonical JSON as go-tuf signs it (securesystemslib cjson): sorted keys, no whitespace, only `"` and `\` escaped. */
export function canonicalJson(v) {
  if (v === null) return 'null';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') {
    if (!Number.isInteger(v)) throw new Error('canonical JSON: non-integer number');
    return String(v);
  }
  if (typeof v === 'string') return `"${v.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(',')}]`;
  if (typeof v === 'object') {
    const keys = Object.keys(v).sort((a, b) => (Buffer.from(a) < Buffer.from(b) ? -1 : Buffer.from(a) > Buffer.from(b) ? 1 : 0));
    return `{${keys.map((k) => `${canonicalJson(k)}:${canonicalJson(v[k])}`).join(',')}}`;
  }
  throw new Error(`canonical JSON: ${typeof v}`);
}

const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');

/** keyid → ed25519 public key, for the keys a role names. Only ed25519 keys whose id matches their content. */
function roleKeys(rootSigned, role) {
  const r = rootSigned?.roles?.[role];
  if (!r || !Array.isArray(r.keyids) || !Number.isInteger(r.threshold) || r.threshold < 1) return null;
  const keys = new Map();
  for (const id of r.keyids) {
    const k = rootSigned.keys?.[id];
    if (!k || k.keytype !== 'ed25519' || k.scheme !== 'ed25519' || !/^[0-9a-f]{64}$/.test(k.keyval?.public ?? '')) continue;
    if (sha256(canonicalJson(k)) !== id) continue;
    keys.set(id, createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(k.keyval.public, 'hex')]), format: 'der', type: 'spki' }));
  }
  return { keys, threshold: r.threshold };
}

/** Count distinct valid signatures over `signed` by the role's keys. */
export function countValid(doc, rootSigned, role) {
  const rk = roleKeys(rootSigned, role);
  if (!rk || !doc?.signed || !Array.isArray(doc.signatures)) return { ok: false, valid: 0, threshold: rk?.threshold ?? null };
  const msg = Buffer.from(canonicalJson(doc.signed));
  const seen = new Set();
  for (const s of doc.signatures) {
    const key = rk.keys.get(s?.keyid);
    if (!key || seen.has(s.keyid) || !/^[0-9a-f]{128}$/.test(s?.sig ?? '')) continue;
    try { if (edVerify(null, msg, key, Buffer.from(s.sig, 'hex'))) seen.add(s.keyid); } catch { /* not valid */ }
  }
  return { ok: seen.size >= rk.threshold, valid: seen.size, threshold: rk.threshold };
}

/**
 * Verify a TUF repository's metadata from a pinned root, read only: the root
 * chain (each newer root signed by the previous root's root keys and by its
 * own), then timestamp → snapshot → targets, each by its role's keys at its
 * threshold, with the versions (and, when listed, the hashes) each names.
 * Expiry is recorded, not judged: a bundle must not depend on the clock.
 */
export function verifyRepo(readMeta, trustedRoot) {
  const steps = [];
  const fail = (why) => ({ verified: false, reason: why, steps });
  if (trustedRoot?.signed?._type !== 'root') return fail('the trusted root is not a root document');
  const self = countValid(trustedRoot, trustedRoot.signed, 'root');
  steps.push(`root v${trustedRoot.signed.version}: ${self.valid}/${self.threshold} of its own root keys (pinned)`);
  if (!self.ok) return fail('the trusted root is not signed by its own root keys at threshold');
  let root = trustedRoot;
  for (let v = Number(root.signed.version) + 1; v < 100000; v++) {
    const next = readMeta(`${v}.root.json`);
    if (!next) break;
    const byOld = countValid(next, root.signed, 'root');
    const byNew = countValid(next, next.signed, 'root');
    steps.push(`root v${v}: ${byOld.valid}/${byOld.threshold} of v${v - 1}'s root keys, ${byNew.valid}/${byNew.threshold} of its own`);
    if (next.signed?._type !== 'root' || Number(next.signed.version) !== v || !byOld.ok || !byNew.ok) return fail(`root v${v} does not chain from v${v - 1}`);
    root = next;
  }
  const ts = readMeta('timestamp.json');
  const tsOk = countValid(ts, root.signed, 'timestamp');
  steps.push(`timestamp v${ts?.signed?.version}: ${tsOk.valid}/${tsOk.threshold}`);
  if (ts?.signed?._type !== 'timestamp' || !tsOk.ok) return fail('timestamp.json is not signed by the timestamp role');
  const snapMeta = ts.signed.meta?.['snapshot.json'];
  const snapRaw = snapMeta ? readMeta(`${snapMeta.version}.snapshot.json`, true) : null;
  if (!snapRaw) return fail('the snapshot timestamp.json names is missing');
  if (snapMeta.hashes?.sha256 && sha256(snapRaw) !== snapMeta.hashes.sha256) return fail('snapshot does not match the hash timestamp.json names');
  const snap = JSON.parse(snapRaw);
  const snapOk = countValid(snap, root.signed, 'snapshot');
  steps.push(`snapshot v${snap.signed?.version}: ${snapOk.valid}/${snapOk.threshold}`);
  if (snap.signed?._type !== 'snapshot' || Number(snap.signed.version) !== Number(snapMeta.version) || !snapOk.ok) return fail('snapshot is not signed by the snapshot role, or is not the version named');
  const tgMeta = snap.signed.meta?.['targets.json'];
  const tgRaw = tgMeta ? readMeta(`${tgMeta.version}.targets.json`, true) : null;
  if (!tgRaw) return fail('the targets snapshot names is missing');
  if (tgMeta.hashes?.sha256 && sha256(tgRaw) !== tgMeta.hashes.sha256) return fail('targets does not match the hash snapshot names');
  const targets = JSON.parse(tgRaw);
  const tgOk = countValid(targets, root.signed, 'targets');
  steps.push(`targets v${targets.signed?.version}: ${tgOk.valid}/${tgOk.threshold}`);
  if (targets.signed?._type !== 'targets' || Number(targets.signed.version) !== Number(tgMeta.version) || !tgOk.ok) return fail('targets is not signed by the targets role, or is not the version named');
  const role = (d) => ({ version: Number(d.signed.version), expires: String(d.signed.expires ?? '') });
  return {
    verified: true, reason: null, steps,
    roles: { root: { ...role(root), threshold: root.signed.roles?.root?.threshold ?? null }, timestamp: role(ts), snapshot: role(snap), targets: role(targets) },
    targets: Object.entries(targets.signed.targets ?? {}).map(([name, t]) => ({
      name, length: t.length, sha256: SHA_RE.test(t.hashes?.sha256 ?? '') ? t.hashes.sha256 : null,
      ...(t.custom && typeof t.custom === 'object' ? { custom: t.custom } : {}),
    })).sort((a, b) => (a.name < b.name ? -1 : 1)),
  };
}

/**
 * 0.320 (§335, rel.per-artifact-checksums): the signed targets of a verified
 * repository as a `sha256sum -c` file, one line per target, so a person who
 * downloaded an agent, a worker or an installer from the portal can check it
 * with standard tools. Only from a repository verifyRepo verified: an
 * unverified one yields null, never a list. A target with no SHA-256, or a
 * name outside the charset targets use, is left out and counted.
 */
export const TARGET_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]*(?:\/[A-Za-z0-9][A-Za-z0-9._+-]*)*$/;
export function signedTargetSums(v) {
  if (!v?.verified || !Array.isArray(v.targets)) return null;
  const ok = v.targets.filter((t) => SHA_RE.test(t.sha256 ?? '') && TARGET_NAME_RE.test(t.name ?? ''));
  const lines = ok.map((t) => `${t.sha256}  ${t.name}`).sort((a, b) => (a.slice(66) < b.slice(66) ? -1 : 1));
  return { text: lines.length ? `${lines.join('\n')}\n` : '', listed: ok.length, skipped: v.targets.length - ok.length };
}

/** Strip comments and dollar-quoted bodies, so a trigger's DELETE is not read as the migration's own. */
function sqlStatements(sql) {
  let s = sql.replace(/--[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');
  let bodies = 0;
  s = s.replace(/\$([A-Za-z_]*)\$[\s\S]*?\$\1\$/g, () => { bodies++; return '$body$'; });
  return { statements: s.split(';').map((x) => x.replace(/\s+/g, ' ').trim()).filter(Boolean), bodies };
}

const DESTRUCTIVE = [
  [/^DROP TABLE\b/i, 'drops a table'],
  [/^DROP SCHEMA\b/i, 'drops a schema'],
  [/^ALTER TABLE\b.*\bDROP COLUMN\b/i, 'drops a column'],
  [/^DROP TYPE\b/i, 'drops a type'],
  [/^ALTER TABLE\b.*\bALTER COLUMN\b.*\b(SET DATA )?TYPE\b/i, 'changes a column type'],
  [/^ALTER TABLE\b.*\bRENAME\b/i, 'renames a table or column'],
  [/^ALTER TYPE\b.*\bRENAME\b/i, 'renames a type or value'],
  [/^TRUNCATE\b/i, 'truncates a table'],
  [/^DELETE FROM\b/i, 'deletes rows'],
  [/^UPDATE\b/i, 'rewrites rows'],
];
const CONSTRAINING = [
  [/^ALTER TABLE\b.*\bSET NOT NULL\b/i, 'makes a column NOT NULL'],
  [/^ALTER TABLE\b.*\bADD COLUMN\b(?!.*\bDEFAULT\b).*\bNOT NULL\b/i, 'adds a NOT NULL column without a default'],
  [/^ALTER TABLE\b.*\bADD CONSTRAINT\b(?!.*\bNOT VALID\b).*\b(CHECK|UNIQUE|FOREIGN KEY)\b/i, 'adds a validated constraint'],
  [/^CREATE UNIQUE INDEX\b/i, 'adds a unique index'],
  [/^CREATE (OR REPLACE )?TRIGGER\b/i, 'adds a trigger that can refuse writes'],
];

/**
 * A migration's compatibility class, read from its SQL:
 * - destructive: can lose or rewrite existing data (drop, rename, type change, delete, update);
 * - constraining: can refuse existing data or old code's writes (NOT NULL, validated constraints, unique, triggers);
 * - additive: only adds tables, columns, indexes, types or functions, or relaxes.
 */
export function classifyMigration(sql) {
  const { statements, bodies } = sqlStatements(sql);
  // A table this migration creates has no existing data or older writer, so a
  // constraint, index or trigger on it constrains nothing that was there.
  const created = new Set(statements.map((st) => /^CREATE TABLE (?:IF NOT EXISTS )?"?([A-Za-z0-9_]+)"?/i.exec(st)?.[1]).filter(Boolean));
  const tableOf = (st) => (/^ALTER TABLE (?:ONLY )?"?([A-Za-z0-9_]+)"?/i.exec(st) ?? /\bON (?:ONLY )?"?([A-Za-z0-9_]+)"?/i.exec(st))?.[1] ?? null;
  const hits = (list, skipCreated) => statements
    .filter((st) => !(skipCreated && created.has(tableOf(st))))
    .flatMap((st) => list.filter(([re]) => re.test(st)).map(([, why]) => ({ why, statement: st.slice(0, 160) })));
  const destructive = hits(DESTRUCTIVE, false);
  const constraining = hits(CONSTRAINING, true);
  const kind = destructive.length ? 'destructive' : constraining.length ? 'constraining' : 'additive';
  return { kind, statements: statements.length, functionBodies: bodies, reasons: [...destructive, ...constraining].slice(0, 20) };
}

const purlNpm = (name, version) => `pkg:npm/${name.startsWith('@') ? `%40${name.slice(1)}` : name}@${version}`;

/** Packages from a pnpm v9 lockfile's `packages:` section. */
export function pnpmPackages(lock) {
  const out = [];
  const lines = lock.split('\n');
  let inPackages = false, cur = null;
  for (const line of lines) {
    if (/^\S/.test(line)) { inPackages = line === 'packages:'; cur = null; continue; }
    if (!inPackages) continue;
    const head = /^ {2}'?((?:@[^@'\s/]+\/)?[^@'\s]+)@([^'(\s]+)[^']*'?:\s*$/.exec(line);
    if (head) { cur = { name: head[1], version: head[2], integrity: null }; out.push(cur); continue; }
    const integ = /^ {4}resolution: \{.*integrity: (sha512-[A-Za-z0-9+/=]+)/.exec(line);
    if (integ && cur) cur.integrity = integ[1];
  }
  return out;
}

/** Modules from go.sum (the module lines, not their /go.mod lines). */
export function goModules(sum) {
  const out = [];
  for (const line of sum.split('\n')) {
    const m = /^(\S+) (v\S+?) (h1:[A-Za-z0-9+/=]+)$/.exec(line.trim());
    if (m && !m[2].endsWith('/go.mod')) out.push({ name: m[1], version: m[2], h1: m[3] });
  }
  return out;
}

/**
 * A saved govulncheck text report (0.177): CI's audit job runs govulncheck
 * over tools/windows-installer for GOOS windows, linux and darwin and uploads
 * the output. This script never runs it (it needs the network); it records a
 * report it is handed. Only govulncheck's own two summary lines are believed:
 * "No vulnerabilities found." is `none`, "Your code is affected by N
 * vulnerabilities" is `affected` with N (0 is `none`). Anything else is
 * `unrecognised`, never a pass.
 */
export const GOVULN_NAME_RE = /^govulncheck-(windows|linux|darwin)\.txt$/;
export function summarizeGovulncheck(text) {
  const t = String(text ?? '').replace(/\r\n/g, '\n');
  const m = /^Your code is affected by (\d{1,5}) vulnerabilit(?:y|ies)\b/m.exec(t);
  if (m) {
    const n = Number(m[1]);
    return n === 0 ? { result: 'none', affected: 0 } : { result: 'affected', affected: n };
  }
  if (/^No vulnerabilities found\.\s*$/m.test(t)) return { result: 'none', affected: 0 };
  return { result: 'unrecognised', affected: null };
}

/** CycloneDX 1.5 JSON, sorted, with a serial number and time derived from the commit: no clock. */
export function cycloneDx({ version, commit, commitDate, npm, go }) {
  const comps = [
    ...npm.map((p) => ({
      type: 'library', name: p.name, version: p.version, purl: purlNpm(p.name, p.version), 'bom-ref': purlNpm(p.name, p.version),
      ...(p.integrity ? { hashes: [{ alg: 'SHA-512', content: Buffer.from(p.integrity.slice(7), 'base64').toString('hex') }] } : {}),
    })),
    ...go.map((m) => ({
      type: 'library', name: m.name, version: m.version, purl: `pkg:golang/${m.name}@${m.version}`, 'bom-ref': `pkg:golang/${m.name}@${m.version}`,
      properties: [{ name: 'go:h1', value: m.h1 }],
    })),
  ].sort((a, b) => (a.purl < b.purl ? -1 : a.purl > b.purl ? 1 : 0));
  const dedup = comps.filter((c, i) => i === 0 || c.purl !== comps[i - 1].purl);
  const h = sha256(`rem0te-sbom-v1\n${commit}`);
  const serial = `urn:uuid:${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-${((parseInt(h[16], 16) & 3) | 8).toString(16)}${h.slice(17, 20)}-${h.slice(20, 32)}`;
  return {
    bomFormat: 'CycloneDX', specVersion: '1.5', serialNumber: serial, version: 1,
    metadata: {
      timestamp: commitDate,
      tools: { components: [{ type: 'application', name: 'rem0te release-evidence', version }] },
      component: { type: 'application', name: 'rem0te', version, 'bom-ref': `rem0te@${version}`, properties: [{ name: 'git:commit', value: commit }] },
      properties: [{ name: 'rem0te:sources', value: 'pnpm-lock.yaml packages; tools/windows-installer/go.sum modules. Built offline from the lockfiles; not a scan of installed files.' }],
    },
    components: dedup,
  };
}

// ── The run ─────────────────────────────────────────────────────────────────

function git(args, opts = {}) {
  return execFileSync('git', args, { cwd: opts.cwd ?? ROOT, encoding: opts.buffer ? undefined : 'utf8', maxBuffer: 256 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] });
}
const tryGit = (args, opts = {}) => { try { return git(args, opts).trim(); } catch { return null; } };

/** A version or a commit to a full commit SHA: a `v` tag if one exists, else the commit that set version.json to it. */
export function resolveRef(ref, cwd = ROOT) {
  const m = VERSION_RE.exec(ref);
  if (m) {
    const tagged = tryGit(['rev-parse', '--verify', '--quiet', `refs/tags/v${m[1]}^{commit}`], { cwd });
    if (tagged) return { sha: tagged, via: `tag v${m[1]}` };
    // Path-limited history normally follows a TREESAME merge parent only.
    // Search all reachable parents: the preceding release may have been merged
    // into a branch that already carried a later version.json.
    const intro = tryGit(['log', '--full-history', '--diff-merges=separate', '--topo-order', '--reverse', '--format=%H', '-S', `"version": "${m[1]}"`, 'HEAD', '--', 'version.json'], { cwd });
    for (const sha of intro?.split('\n').filter(Boolean) ?? []) {
      // Pickaxe also finds removals and merge diffs. Accept only a tree that
      // actually contains the requested version, never a neighbouring release.
      try {
        const v = JSON.parse(git(['show', `${sha}:version.json`], { cwd })).version;
        if (v === m[1]) return { sha, via: `the commit that set version.json to ${m[1]}` };
      } catch { /* no valid version in this tree */ }
    }
    throw new Error(`no tag v${m[1]} and no commit on HEAD sets version.json to ${m[1]}`);
  }
  if (!COMMIT_RE.test(ref)) throw new Error(`not a version or a commit: ${ref}`);
  const sha = tryGit(['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], { cwd });
  if (!sha) throw new Error(`unknown commit: ${ref}`);
  return { sha, via: 'commit' };
}

const show = (sha, file) => { try { return git(['show', `${sha}:${file}`]); } catch { return null; } };

function changelogSection(changelog, version) {
  const re = /^## \[(\d+\.\d+\.\d+)\][^\n]*$/gm;
  const heads = [...changelog.matchAll(re)];
  const i = heads.findIndex((h) => h[1] === version);
  if (i < 0) return { heading: null, body: null, previous: null };
  const end = i + 1 < heads.length ? heads[i + 1].index : changelog.length;
  return { heading: heads[i][0], body: changelog.slice(heads[i].index + heads[i][0].length, end).replace(/\n---\s*$/, '').trim(), previous: heads[i + 1]?.[1] ?? null };
}

function hashDir(dir) {
  if (!dir) return [];
  const out = [];
  for (const n of readdirSync(dir).sort()) {
    const p = join(dir, n);
    const st = lstatSync(p);
    if (!st.isFile() || st.size > 512 * 1024 * 1024) continue;
    out.push({ name: n, length: st.size, sha256: sha256(readFileSync(p)) });
  }
  return out;
}

function main(argv) {
  const args = { _: [], govulncheck: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--skip-checks') args.skipChecks = true;
    else if (a === '--govulncheck') args.govulncheck.push(argv[++i]);
    else if (['--previous', '--repo', '--trusted-root', '--root-sha256', '--artifacts', '--out'].includes(a)) args[a.slice(2)] = argv[++i];
    else if (a.startsWith('--')) throw new Error(`unknown option ${a}`);
    else args._.push(a);
  }
  if (args._.length !== 1) throw new Error('usage: node scripts/release-evidence.mjs <version|commit> [--previous …] [--repo DIR] [--trusted-root FILE] [--root-sha256 HEX] [--artifacts DIR] [--out DIR] [--skip-checks] [--govulncheck FILE]...');

  const target = resolveRef(args._[0]);
  const sha = target.sha;
  const tree = git(['rev-parse', `${sha}^{tree}`]).trim();
  const commitDate = git(['show', '-s', '--format=%cI', sha]).trim().replace(/([+-]\d\d:\d\d|Z)$/, (z) => (z === 'Z' || z === '+00:00' ? 'Z' : z));
  const versionJson = JSON.parse(show(sha, 'version.json') ?? '{}');
  const version = versionJson.version;
  if (!/^\d+\.\d+\.\d+$/.test(version ?? '')) throw new Error(`${sha} has no version.json version`);
  const pkgVersion = (f) => { try { return JSON.parse(show(sha, f)).version ?? null; } catch { return null; } };
  const changelog = show(sha, 'CHANGELOG.md') ?? '';
  const section = changelogSection(changelog, version);

  const prevRef = args.previous ?? section.previous;
  const previous = prevRef ? resolveRef(prevRef) : null;
  const prevVersion = previous ? JSON.parse(show(previous.sha, 'version.json') ?? '{}').version ?? null : null;

  // Migrations at the target that the previous release does not have. Each
  // hash is of the blob's exact bytes, as migration-hashes.json records it (§228).
  const dirs = (s) => { try { return git(['ls-tree', '--name-only', `${s}:${MIGRATIONS_DIR}`]).split('\n').filter(isMigrationDir); } catch { return []; } };
  const had = new Set(previous ? dirs(previous.sha) : []);
  const migrations = dirs(sha).filter((d) => !had.has(d)).sort().map((d) => {
    let bytes;
    try { bytes = git(['show', `${sha}:${MIGRATIONS_DIR}/${d}/migration.sql`], { buffer: true }); } catch { bytes = Buffer.alloc(0); }
    return { name: d, sha256: sha256(bytes), ...classifyMigration(bytes.toString('utf8')) };
  });

  // Hashes: built artifacts when given, the installer scripts at the target always.
  const scripts = ['deploy/scripts/install.sh', 'deploy/scripts/rem0te-backup.sh', 'deploy/scripts/rem0te-restore.sh']
    .map((f) => { const b = show(sha, f); return b === null ? null : { name: f, sha256: sha256(b) }; }).filter(Boolean);
  const artifacts = args.artifacts ? hashDir(resolve(args.artifacts)) : [];

  // The signed repository, as published, verified from a pinned root. Read only.
  let signed = { read: false, reason: 'no --repo given: the signed repository was not read' };
  if (args.repo) {
    const repo = resolve(args.repo);
    const readMeta = (f, raw = false) => {
      if (!/^(?:\d{1,6}\.)?(root|timestamp|snapshot|targets)\.json$/.test(f)) return null;
      try { const b = readFileSync(join(repo, 'metadata', f), 'utf8'); return raw ? b : JSON.parse(b); } catch { return null; }
    };
    const rootFile = resolve(args['trusted-root'] ?? join(repo, 'metadata', '1.root.json'));
    let rootRaw = null; try { rootRaw = readFileSync(rootFile, 'utf8'); } catch { /* below */ }
    if (!rootRaw) signed = { read: false, reason: `the trusted root ${args['trusted-root'] ? 'given' : 'metadata/1.root.json'} could not be read` };
    else {
      const rootSha = sha256(rootRaw);
      const pinned = args['root-sha256'] ? args['root-sha256'].toLowerCase() : null;
      if (pinned && pinned !== rootSha) signed = { read: true, verified: false, reason: 'the trusted root does not have the pinned SHA-256', trustedRootSha256: rootSha };
      else {
        const v = verifyRepo(readMeta, JSON.parse(rootRaw));
        const agent = v.targets?.find((t) => t.name === 'windows/rem0te-agent.exe');
        signed = {
          read: true, ...v, trustedRootSha256: rootSha,
          trustedRoot: pinned ? 'pinned by --root-sha256' : args['trusted-root'] ? 'given by --trusted-root (digest not pinned)' : 'the repository\'s own 1.root.json (trust on first use: pin it with --root-sha256)',
          agent: agent ? { version: agent.custom?.version ?? null, commit: agent.custom?.commit ?? null, sha256: agent.sha256, publishedForThisRelease: agent.custom?.version === version } : null,
        };
      }
    }
  }

  const out = resolve(args.out ?? join(ROOT, 'release-evidence', version));
  mkdirSync(join(out, 'checks'), { recursive: true });

  // The checks run on the target's own tree (git archive), never the working tree.
  const checks = [];
  const CHECKS = [['check-versions', ['scripts/check-versions.mjs']], ['security-invariants', ['scripts/check-security-invariants.mjs']], ['dev-status', ['scripts/dev-status.mjs', '--check']]];
  if (args.skipChecks) for (const [name] of CHECKS) checks.push({ name, result: 'skipped' });
  else {
    const work = mkdtempSync(join(tmpdir(), 'rem0te-evidence-'));
    try {
      const tar = git(['archive', '--format=tar', sha], { buffer: true });
      const x = spawnSync('tar', ['-x', '-C', work], { input: tar });
      if (x.status !== 0) throw new Error('could not unpack the target tree');
      // 0.224.2: a check may list the tracked files (from 0.224, §219 runs `git ls-files`), and an
      // unpacked archive has no repository, so the invariants failed on every release from 0.224.0.
      // A repository of the unpacked tree alone, every file staged (-f: a file the target's own
      // .gitignore names was still tracked there), lists exactly the target's files. Nothing is
      // committed, and the working tree and its repository are never read.
      git(['init', '-q'], { cwd: work });
      git(['add', '-A', '-f'], { cwd: work });
      for (const [name, argvx] of CHECKS) {
        const r = spawnSync(process.execPath, argvx, { cwd: work, encoding: 'utf8', env: { PATH: process.env.PATH, HOME: work, LANG: 'C' }, maxBuffer: 64 * 1024 * 1024, timeout: 600_000 });
        const log = `${r.stdout ?? ''}${r.stderr ?? ''}`.split(work).join('<tree>').replace(/\x1b\[[0-9;]*m/g, '');
        writeFileSync(join(out, 'checks', `${name}.log`), log);
        const last = log.trim().split('\n').filter(Boolean).slice(-1)[0] ?? '';
        checks.push({ name, result: r.status === 0 ? 'pass' : 'fail', exit: r.status, summary: last.slice(0, 200), logSha256: sha256(log) });
      }
    } finally { rmSync(work, { recursive: true, force: true }); }
  }

  // Saved govulncheck reports (0.177): recorded as given, one per GOOS.
  const govuln = [];
  for (const f of args.govulncheck) {
    if (!f) throw new Error('--govulncheck needs a file');
    const name = f.split(/[\\/]/).pop();
    const m = GOVULN_NAME_RE.exec(name);
    if (!m) throw new Error(`--govulncheck ${name}: name it govulncheck-<windows|linux|darwin>.txt`);
    if (govuln.some((g) => g.goos === m[1])) throw new Error(`--govulncheck: two reports for ${m[1]}`);
    const st = lstatSync(resolve(f));
    if (!st.isFile() || st.size > 4 * 1024 * 1024) throw new Error(`--govulncheck ${name}: not a regular file under 4 MB`);
    const body = readFileSync(resolve(f));
    mkdirSync(join(out, 'govulncheck'), { recursive: true });
    writeFileSync(join(out, 'govulncheck', name), body);
    govuln.push({ goos: m[1], file: `govulncheck/${name}`, sha256: sha256(body), ...summarizeGovulncheck(body.toString('utf8')) });
  }
  govuln.sort((a, b) => (a.goos < b.goos ? -1 : 1));

  const lock = show(sha, 'pnpm-lock.yaml') ?? '';
  const gosum = show(sha, 'tools/windows-installer/go.sum') ?? '';
  const npm = pnpmPackages(lock);
  const gomods = goModules(gosum);
  const sbom = cycloneDx({ version, commit: sha, commitDate, npm, go: gomods });
  const sbomText = `${JSON.stringify(sbom, null, 2)}\n`;

  const counts = migrations.reduce((a, m) => ({ ...a, [m.kind]: (a[m.kind] ?? 0) + 1 }), {});
  const evidence = {
    schema: 'rem0te-release-evidence-v1',
    version, codename: versionJson.codename ?? null, releaseDate: versionJson.releaseDate ?? null,
    target: { commit: sha, tree, commitDate, resolvedFrom: args._[0], via: target.via },
    versionFiles: {
      'version.json': versionJson,
      'package.json': pkgVersion('package.json'), 'apps/api/package.json': pkgVersion('apps/api/package.json'), 'apps/web/package.json': pkgVersion('apps/web/package.json'),
      'CHANGELOG.md': section.heading,
    },
    previous: previous ? { version: prevVersion, commit: previous.sha, via: previous.via } : null,
    migrations: { count: migrations.length, byKind: counts, list: migrations,
      note: 'Classified from each migration\'s own SQL with function bodies set aside. destructive: can lose or rewrite data; constraining: can refuse existing data or an older release\'s writes; additive: neither. Take a backup before any upgrade (docs/updates.md).' },
    hashes: { scripts, artifacts, artifactsNote: args.artifacts ? null : 'no --artifacts given: built installers and agents were not hashed here; see signed.targets' },
    signed,
    checks,
    vulnerabilities: {
      go: govuln,
      goNote: govuln.length ? 'govulncheck reports saved by CI\'s audit job over tools/windows-installer, as given; unrecognised output is never a pass' : 'no --govulncheck given: the agent\'s Go modules were not judged here (CI\'s audit job runs govulncheck and uploads its reports)',
    },
    dependencies: { npmPackages: npm.length, goModules: gomods.length, sbom: 'sbom.cdx.json', sbomSha256: sha256(sbomText), generated: 'offline, from pnpm-lock.yaml and go.sum at the target' },
  };
  const evidenceText = `${JSON.stringify(evidence, null, 2)}\n`;

  const tbl = migrations.length ? migrations.map((m) => `| \`${m.name}\` | ${m.kind} | ${m.reasons.map((r) => r.why).filter((w, i, a) => a.indexOf(w) === i).join('; ') || '—'} |`).join('\n') : '';
  const notes = [
    `# v${version}${versionJson.codename ? ` · ${versionJson.codename}` : ''}`, '',
    section.body ?? '_No CHANGELOG section for this version._', '',
    '## Release evidence', '',
    `- Commit \`${sha}\`, tree \`${tree}\``,
    `- Previous release: ${previous ? `v${prevVersion} (\`${previous.sha.slice(0, 12)}\`)` : 'none'}`,
    `- Migrations since then: ${migrations.length}${migrations.length ? ` (${Object.entries(counts).map(([k, n]) => `${n} ${k}`).join(', ')})` : ''}`,
    `- Checks: ${checks.map((c) => `${c.name} ${c.result}`).join(', ')}`,
    `- Signed repository: ${signed.read ? (signed.verified ? `verified from a ${signed.trustedRoot.startsWith('pinned') ? 'pinned' : 'unpinned'} root; agent ${signed.agent?.version ?? 'unlabelled'}${signed.agent?.publishedForThisRelease ? ' (this release)' : ''}` : `not verified: ${signed.reason}`) : 'not read'}`,
    `- Go vulnerability check (govulncheck): ${govuln.length ? govuln.map((g) => `${g.goos} ${g.result === 'affected' ? `affected by ${g.affected}` : g.result}`).join(', ') : 'not given'}`,
    `- Dependencies: ${npm.length} npm packages, ${gomods.length} Go modules (sbom.cdx.json, CycloneDX 1.5)`,
    `- Signed targets as a checksum file: ${signedTargetSums(signed)?.listed ? `signed-targets.sha256 (${signedTargetSums(signed).listed} targets, from the verified repository; \`sha256sum -c --ignore-missing signed-targets.sha256\`)` : 'none (no verified signed repository read)'}`,
    ...(tbl ? ['', '| Migration | Kind | Why |', '|---|---|---|', tbl] : []),
    '', '_Draft. Prepared by the integrator; published by the owner (docs/releases.md)._', '',
  ].join('\n');

  const files = { 'evidence.json': evidenceText, 'sbom.cdx.json': sbomText, 'release-notes.md': notes };
  // 0.320 (§335): the verified signed targets as a sha256sum file, for people checking a download.
  const tsums = signedTargetSums(signed);
  if (tsums?.text) files['signed-targets.sha256'] = tsums.text;
  for (const [f, body] of Object.entries(files)) writeFileSync(join(out, f), body);
  const sums = [...Object.keys(files), ...govuln.map((g) => g.file), ...checks.filter((c) => c.result !== 'skipped').map((c) => `checks/${c.name}.log`)].sort()
    .map((f) => `${sha256(readFileSync(join(out, f)))}  ${f}`).join('\n');
  writeFileSync(join(out, 'SHA256SUMS'), `${sums}\n`);
  console.log(`release evidence for v${version} (${sha.slice(0, 12)}) → ${out}`);
  console.log(`  migrations since v${prevVersion ?? '?'}: ${migrations.length} ${JSON.stringify(counts)}`);
  console.log(`  checks: ${checks.map((c) => `${c.name}=${c.result}`).join(' ')}`);
  console.log(`  signed repository: ${signed.read ? (signed.verified ? 'verified' : `NOT verified (${signed.reason})`) : 'not read'}`);
  console.log(`  sbom: ${npm.length} npm packages, ${gomods.length} Go modules`);
  if (govuln.length) console.log(`  govulncheck: ${govuln.map((g) => `${g.goos}=${g.result}`).join(' ')}`);
  return checks.some((c) => c.result === 'fail') || (signed.read && !signed.verified) || govuln.some((g) => g.result !== 'none') ? 1 : 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { process.exitCode = main(process.argv.slice(2)); } catch (e) { console.error(`release-evidence: ${e.message}`); process.exitCode = 2; }
}
