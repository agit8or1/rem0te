/**
 * The approval signer's own verifier for the signed update repository
 * (0.317, §328, pm.third-party-signed-policy; the owner's decision of
 * 2026-12-29).
 *
 * The signer takes a curated version feed only from the update repository's
 * TUF chain, verified from a root its operator pinned on this host — never
 * the portal's word. This is the same walk the agents make (internal/trust,
 * the verified POSIX and Windows bootstraps): newer roots, each signed by a
 * threshold of the previous root's keys and of its own; then timestamp →
 * snapshot → targets, each signed by a threshold of the keys the trusted root
 * names for that role, unexpired, never older than what this signer last
 * accepted (rollback), the snapshot and targets exactly the versions the
 * role above names; and the target's bytes matching the length and SHA-256
 * the signed targets metadata gives. The portal relays the files and can
 * withhold them; it cannot make anything verify.
 *
 * Signatures are Ed25519 over the canonical JSON of `signed` as
 * go-securesystemslib writes it (sorted keys, no whitespace, strings escaping
 * only `\` and `"`, integers only).
 *
 * Pure: no I/O, no clock but the one passed in.
 */
import { createHash, createPublicKey, verify as edVerify } from 'node:crypto';

export class TufRefused extends Error { constructor(public code: string, msg: string) { super(msg); } }
const refuse = (code: string, msg: string): never => { throw new TufRefused(code, msg); };

/** Canonical JSON as go-securesystemslib/cjson encodes it. */
export function tufCanonical(v: unknown): string {
  if (v === null) return 'null';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) refuse('metadata_invalid', 'canonical JSON carries integers only');
    return String(v);
  }
  if (typeof v === 'string') return `"${v.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  if (Array.isArray(v)) return `[${v.map(tufCanonical).join(',')}]`;
  if (typeof v === 'object') {
    const o = v as Record<string, unknown>;
    const keys = Object.keys(o).sort((a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8')));
    return `{${keys.map((k) => `${tufCanonical(k)}:${tufCanonical(o[k])}`).join(',')}}`;
  }
  return refuse('metadata_invalid', 'canonical JSON cannot encode this value');
}

type Obj = Record<string, unknown>;
interface Meta { signed: Obj & { _type: string; version: number; expires: string }; signatures: { keyid: string; sig: string }[]; raw: Buffer }
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
export const MAX_METADATA_BYTES = 512 * 1024;

export function parseMeta(raw: Buffer, type: 'root' | 'timestamp' | 'snapshot' | 'targets'): Meta {
  if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > MAX_METADATA_BYTES) refuse('metadata_invalid', `${type} metadata is missing or too large`);
  let j: unknown;
  try { j = JSON.parse(raw.toString('utf8')); } catch { refuse('metadata_invalid', `${type} metadata is not JSON`); }
  if (!isObj(j) || !isObj(j.signed) || !Array.isArray(j.signatures)) refuse('metadata_invalid', `${type} metadata has no signed part`);
  const s = (j as Obj).signed as Obj;
  if (s._type !== type) refuse('metadata_invalid', `expected ${type} metadata, got ${String(s._type)}`);
  if (!Number.isSafeInteger(s.version) || (s.version as number) < 1) refuse('metadata_invalid', `${type} metadata has no version`);
  if (typeof s.expires !== 'string' || !Number.isFinite(Date.parse(s.expires))) refuse('metadata_invalid', `${type} metadata has no expiry`);
  const sigs = ((j as Obj).signatures as unknown[]).filter((x): x is { keyid: string; sig: string } => isObj(x) && typeof x.keyid === 'string' && typeof x.sig === 'string');
  return { signed: s as Meta['signed'], signatures: sigs, raw };
}

function ed25519Key(hex: string) {
  if (!/^[0-9a-f]{64}$/.test(hex)) return null;
  try { return createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(hex, 'hex')]), format: 'der', type: 'spki' }); } catch { return null; }
}

/** A threshold of distinct keys the root names for this role signed meta.signed. */
export function verifyRole(meta: Meta, root: Obj, role: string): boolean {
  const roles = root.roles as Obj | undefined, keys = root.keys as Obj | undefined;
  const r = roles?.[role] as { keyids?: unknown; threshold?: unknown } | undefined;
  if (!r || !Array.isArray(r.keyids) || !Number.isSafeInteger(r.threshold) || (r.threshold as number) < 1 || !keys) return false;
  const msg = Buffer.from(tufCanonical(meta.signed), 'utf8');
  const good = new Set<string>();
  for (const sg of meta.signatures) {
    if (good.has(sg.keyid) || !(r.keyids as unknown[]).includes(sg.keyid)) continue;
    const k = keys[sg.keyid] as { keytype?: unknown; scheme?: unknown; keyval?: { public?: unknown } } | undefined;
    if (!k || k.keytype !== 'ed25519' || k.scheme !== 'ed25519' || typeof k.keyval?.public !== 'string') continue;
    const pub = ed25519Key(k.keyval.public);
    if (!pub || !/^[0-9a-f]{128}$/.test(sg.sig)) continue;
    try { if (edVerify(null, msg, pub, Buffer.from(sg.sig, 'hex'))) good.add(sg.keyid); } catch { /* not a valid signature */ }
  }
  return good.size >= (r.threshold as number);
}

const expired = (m: Meta, now: Date) => now.getTime() >= Date.parse(m.signed.expires);
const sha256 = (b: Buffer) => createHash('sha256').update(b).digest('hex');

/** A meta entry's version, and its length and hashes when the role above gives them (checked when present). */
function metaEntry(parent: Meta, name: string): { version: number; length?: number; sha256?: string } {
  const m = (parent.signed.meta as Obj | undefined)?.[name] as { version?: unknown; length?: unknown; hashes?: { sha256?: unknown } } | undefined;
  if (!m || !Number.isSafeInteger(m.version)) return refuse('metadata_invalid', `${parent.signed._type} metadata does not name ${name}`);
  return { version: m.version as number, ...(Number.isSafeInteger(m.length) ? { length: m.length as number } : {}), ...(typeof m.hashes?.sha256 === 'string' ? { sha256: m.hashes.sha256 } : {}) };
}
function checkBytes(e: { length?: number; sha256?: string }, raw: Buffer, what: string) {
  if (e.length !== undefined && e.length !== raw.length) refuse('metadata_mismatch', `${what} is not the length the metadata above it names`);
  if (e.sha256 !== undefined && e.sha256 !== sha256(raw)) refuse('metadata_mismatch', `${what} is not the bytes the metadata above it names`);
}

export interface TufVersions { root: number; timestamp: number; snapshot: number; targets: number }
export interface TufInput {
  /** The newer root files (N.root.json), in any order; only versions above the trusted one are used. */
  roots: Buffer[];
  timestamp: Buffer; snapshot: Buffer; targets: Buffer;
  /** The target's name and the bytes the portal relayed. */
  target: { name: string; bytes: Buffer };
}
export interface TufVerified {
  /** The newest root reached, to be kept as the trusted root. */
  root: Buffer;
  versions: TufVersions;
  timestampExpires: string;
  targetsExpires: string;
  /** null: the signed targets do not list the target at all. */
  target: Buffer | null;
}

/**
 * Walk the chain from the trusted root. `last` is what this signer accepted
 * before (null the first time): nothing older is accepted again.
 */
export function verifyTufChain(trustedRoot: Buffer, input: TufInput, last: TufVersions | null, now: Date): TufVerified {
  let root = parseMeta(trustedRoot, 'root');
  if (!verifyRole(root, root.signed, 'root')) refuse('root_invalid', 'the trusted root is not signed by a threshold of its own keys');
  const newer = input.roots.map((b) => parseMeta(b, 'root')).filter((m) => m.signed.version > root.signed.version).sort((a, b) => a.signed.version - b.signed.version);
  for (const next of newer) {
    if (next.signed.version !== root.signed.version + 1) refuse('root_gap', `root version ${root.signed.version + 1} is missing`);
    if (!verifyRole(next, root.signed, 'root')) refuse('root_invalid', `root version ${next.signed.version} is not signed by a threshold of root version ${root.signed.version}'s keys`);
    if (!verifyRole(next, next.signed, 'root')) refuse('root_invalid', `root version ${next.signed.version} is not signed by a threshold of its own keys`);
    root = next;
  }
  if (last && root.signed.version < last.root) refuse('rollback', `root version ${root.signed.version} is older than the ${last.root} this signer accepted`);
  if (expired(root, now)) refuse('metadata_expired', `root version ${root.signed.version} has expired`);

  const ts = parseMeta(input.timestamp, 'timestamp');
  if (!verifyRole(ts, root.signed, 'timestamp')) refuse('signature_invalid', 'timestamp metadata is not signed by a threshold of the timestamp keys the root names');
  if (expired(ts, now)) refuse('metadata_expired', 'timestamp metadata has expired: the release owner has not refreshed it');
  if (last && ts.signed.version < last.timestamp) refuse('rollback', `timestamp version ${ts.signed.version} is older than the ${last.timestamp} this signer accepted`);
  const snapE = metaEntry(ts, 'snapshot.json');
  if (last && snapE.version < last.snapshot) refuse('rollback', `snapshot version ${snapE.version} is older than the ${last.snapshot} this signer accepted`);

  const snap = parseMeta(input.snapshot, 'snapshot');
  checkBytes(snapE, input.snapshot, 'snapshot metadata');
  if (!verifyRole(snap, root.signed, 'snapshot')) refuse('signature_invalid', 'snapshot metadata is not signed by a threshold of the snapshot keys the root names');
  if (snap.signed.version !== snapE.version) refuse('metadata_mismatch', `the snapshot is not the version the timestamp names (${snapE.version})`);
  if (expired(snap, now)) refuse('metadata_expired', 'snapshot metadata has expired');
  const tgE = metaEntry(snap, 'targets.json');
  if (last && tgE.version < last.targets) refuse('rollback', `targets version ${tgE.version} is older than the ${last.targets} this signer accepted`);

  const tg = parseMeta(input.targets, 'targets');
  checkBytes(tgE, input.targets, 'targets metadata');
  if (!verifyRole(tg, root.signed, 'targets')) refuse('signature_invalid', 'targets metadata is not signed by a threshold of the targets keys the root names');
  if (tg.signed.version !== tgE.version) refuse('metadata_mismatch', `targets metadata is not the version the snapshot names (${tgE.version})`);
  if (expired(tg, now)) refuse('metadata_expired', 'targets metadata has expired');

  const entry = (tg.signed.targets as Obj | undefined)?.[input.target.name] as { length?: unknown; hashes?: { sha256?: unknown } } | undefined;
  let target: Buffer | null = null;
  if (entry) {
    if (!Number.isSafeInteger(entry.length) || typeof entry.hashes?.sha256 !== 'string') refuse('metadata_invalid', `the signed entry for ${input.target.name} has no length or SHA-256`);
    if (input.target.bytes.length !== entry.length || sha256(input.target.bytes) !== entry.hashes!.sha256) refuse('target_mismatch', `${input.target.name} is not the bytes the signed targets name`);
    target = input.target.bytes;
  }
  return {
    root: root.raw,
    versions: { root: root.signed.version, timestamp: ts.signed.version, snapshot: snap.signed.version, targets: tg.signed.version },
    timestampExpires: new Date(Date.parse(ts.signed.expires)).toISOString(),
    targetsExpires: new Date(Date.parse(tg.signed.expires)).toISOString(),
    target,
  };
}

/** Is this the root an operator may pin: version 1, signed by a threshold of its own root keys, and the SHA-256 they read out? */
export function pinnableRoot(raw: Buffer, sha256Hex: string): { ok: true; version: number } | { ok: false; why: string } {
  if (!/^[0-9a-f]{64}$/.test(sha256Hex)) return { ok: false, why: 'give the root\'s SHA-256 as 64 lower-case hex (the release machine\'s signed release status shows it)' };
  if (sha256(raw) !== sha256Hex) return { ok: false, why: 'the file is not the root whose SHA-256 you gave' };
  try {
    const m = parseMeta(raw, 'root');
    if (m.signed.version !== 1) return { ok: false, why: 'pin version 1 of the root (metadata/1.root.json), as the agents embed; the signer follows rotations from there' };
    if (!verifyRole(m, m.signed, 'root')) return { ok: false, why: 'the root is not signed by a threshold of its own keys' };
    return { ok: true, version: 1 };
  } catch (e) { return { ok: false, why: (e as Error).message }; }
}
