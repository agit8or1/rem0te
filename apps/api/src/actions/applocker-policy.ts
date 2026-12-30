import { createHash } from 'node:crypto';
import { z } from 'zod';

/**
 * Application control (0.269, §272, sec.application-control): the AppLocker
 * policy Rem0te composes, and the closed rule rows it is composed from.
 *
 * Pure: zod and a hash, nothing else. The portal and the approval signer
 * both run it (actions/catalog.ts's APPLOCKER_APPLY and APPLOCKER_ENFORCE
 * parameters recompose the policy from the signed rows and refuse a plan
 * whose policySha256 is not the hash of that composition), and the agent
 * checks the same rules again in Go (tools/windows-installer/internal/action/
 * applocker.go), which is the copy that decides what is applied.
 *
 * **No free-form XML, ever.** A request names rule rows of three closed
 * kinds, and the XML is written here, byte for byte, from them:
 *
 *   publisher  a signer subject (exact, as AppLocker's events report it),
 *              product and binary name (or *), and a version range;
 *   path       an allow rule for a closed list of locations only: the
 *              Windows folder, Program Files, a folder directly under
 *              Program Files, and (Windows Installer files) the Installer
 *              folder. Never a user-writable root, never a deny by path;
 *   hash       a file's SHA-256 Authenticode hash, its name and length.
 *
 * Every collection the policy names also gets the standard default rules
 * (DEFAULT_RULES), so administrators and Windows itself are never locked
 * out; the agent refuses a policy without them.
 *
 * The plan carries the rows, the XML's SHA-256 and its length. The XML itself
 * travels beside the envelope (the same courier as a script's content), and
 * the agent refuses it unless it hashes to the signed value.
 */

/** AppLocker's rule collections, in the order Rem0te writes them. */
export const AL_COLLECTIONS = ['Exe', 'Msi', 'Script', 'Dll', 'Appx'] as const;
export type AlCollection = (typeof AL_COLLECTIONS)[number];
export const AL_COLLECTION_LABEL: Readonly<Record<AlCollection, string>> = {
  Exe: 'Programs (.exe, .com)',
  Msi: 'Windows Installer files (.msi, .msp, .mst)',
  Script: 'Scripts (.ps1, .bat, .cmd, .vbs, .js)',
  Dll: 'DLLs (.dll, .ocx)',
  Appx: 'Packaged apps (Microsoft Store and MSIX)',
};
/** The collections a new rule set starts with. DLL rules are opt-in: they cost performance and are easy to get wrong. */
export const AL_DEFAULT_COLLECTIONS: readonly AlCollection[] = ['Exe', 'Msi', 'Script', 'Appx'];

export const AL_RULE_KINDS = ['publisher', 'path', 'hash'] as const;
export type AlRuleKind = (typeof AL_RULE_KINDS)[number];
export const AL_ACTIONS = ['Allow', 'Deny'] as const;
export type AlAction = (typeof AL_ACTIONS)[number];
/** Who a rule applies to: a closed list of well-known SIDs. */
export const AL_PRINCIPALS = { everyone: 'S-1-1-0', administrators: 'S-1-5-32-544' } as const;
export type AlPrincipal = keyof typeof AL_PRINCIPALS;
export const AL_MODES = ['AuditOnly', 'Enabled'] as const;

/** At most this many rule rows in one rule set (the envelope's 64 KiB, base64, is the bound behind it). */
export const AL_MAX_RULES = 60;
/** The composed policy is at most this many bytes (the agent's courier carries 100,000 base64 characters). */
export const AL_MAX_POLICY_BYTES = 65_536;

/** What every rule's Description says, and what the device's report counts Rem0te's rules by. */
export const AL_DESCRIPTION = 'Managed by Rem0te';
export const AL_NAME_PREFIX = 'Rem0te: ';
export const AL_DEFAULT_PREFIX = 'Rem0te default: ';

// ── The closed vocabulary ───────────────────────────────────────────────────
// The same expressions, character for character, are in applocker.go (§272
// checks they agree).

/** A rule row's name (Rem0te adds its prefix). */
export const AL_NAME_RE = /^[A-Za-z0-9 ._()+,-]{1,80}$/;
/** One RDN of a signer subject as AppLocker writes it: O=..., L=..., S=..., C=..., CN=..., OU=... */
// eslint-disable-next-line security/detect-unsafe-regex -- anchored, bounded; each repetition starts with the literal ", " that the value class excludes, so it cannot backtrack across RDNs
export const AL_PUBLISHER_RE = /^(?:CN|O|OU|L|S|C)=[\p{L}\p{N} .'()_+&®™©-]{1,64}(?:, (?:CN|O|OU|L|S|C)=[\p{L}\p{N} .'()_+&®™©-]{1,64}){0,7}$/u;
/** A product or binary name, or * for any. */
export const AL_PRODUCT_RE = /^(?:\*|[\p{L}\p{N} .'()_+®™©-]{1,128})$/u;
/** A four-part file version, each part 0–65535. */
// eslint-disable-next-line security/detect-unsafe-regex -- anchored, exactly three repetitions, each starting with a literal dot the digit class excludes
export const AL_VERSION_RE = /^(?:0|[1-9]\d{0,4})(?:\.(?:0|[1-9]\d{0,4})){3}$/;
/** An Authenticode SHA-256 hash as AppLocker writes it. */
export const AL_HASH_RE = /^0x[0-9A-F]{64}$/;
/** A file's name (no folder). */
export const AL_FILENAME_RE = /^[\p{L}\p{N} .'()_+-]{1,128}$/u;
/** A folder directly under Program Files. */
export const AL_PF_FOLDER_RE = /^[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,63}$/;

/**
 * Where an allow-by-path rule may point. Each is writable only by
 * administrators on a standard Windows installation. (The Windows folder has
 * a few user-writable subfolders, which Microsoft's own default rules accept;
 * the docs say so.)
 */
export const AL_PATHS_FIXED = ['%WINDIR%\\*', '%PROGRAMFILES%\\*'] as const;
export const AL_PATH_INSTALLER = '%WINDIR%\\Installer\\*';
/** Whether `path` is one an allow rule may name, for this collection. Never a user profile, temp, removable or network location. */
export function pathAllowed(path: string, collection: AlCollection): boolean {
  if ((AL_PATHS_FIXED as readonly string[]).includes(path)) return true;
  if (path === AL_PATH_INSTALLER) return collection === 'Msi';
  const m = /^%PROGRAMFILES%\\([^\\*]+)\\\*$/.exec(path);
  return !!m && AL_PF_FOLDER_RE.test(m[1]) && m[1] !== '.' && m[1] !== '..' && !/^\.+$/.test(m[1]);
}

function versionParts(v: string): number[] {
  return v.split('.').map((x) => Number(x));
}
export function versionValid(v: string): boolean {
  return AL_VERSION_RE.test(v) && versionParts(v).every((n) => n <= 65535);
}
/** a < b: -1, equal 0, a > b 1. */
export function versionCompare(a: string, b: string): number {
  const x = versionParts(a), y = versionParts(b);
  for (let i = 0; i < 4; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  return 0;
}

// ── Rule rows ───────────────────────────────────────────────────────────────

const Common = {
  collection: z.enum(AL_COLLECTIONS),
  action: z.enum(AL_ACTIONS),
  principal: z.enum(['everyone', 'administrators']),
  name: z.string().regex(AL_NAME_RE),
};
export const PublisherRow = z.object({
  kind: z.literal('publisher'), ...Common,
  publisher: z.string().max(256).regex(AL_PUBLISHER_RE),
  product: z.string().regex(AL_PRODUCT_RE),
  binary: z.string().regex(AL_PRODUCT_RE),
  versionLow: z.string().refine(versionValid, 'a four-part version'),
  versionHigh: z.union([z.literal('*'), z.string().refine(versionValid, 'a four-part version or *')]),
}).strict().refine((r) => r.versionHigh === '*' || versionCompare(r.versionLow, r.versionHigh) <= 0, 'the lowest version is above the highest')
  .refine((r) => r.binary === '*' || r.product !== '*', 'a binary name needs a product name');
export const PathRow = z.object({
  kind: z.literal('path'), ...Common,
  path: z.string().max(100),
}).strict().refine((r) => r.action === 'Allow', 'a path rule only allows: a deny names a publisher or a hash')
  .refine((r) => pathAllowed(r.path, r.collection), 'the path is not one of the safe locations');
export const HashRow = z.object({
  kind: z.literal('hash'), ...Common,
  hash: z.string().regex(AL_HASH_RE),
  fileName: z.string().regex(AL_FILENAME_RE),
  fileLength: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
}).strict();
export const RuleRow = z.union([PublisherRow, PathRow, HashRow]);
export type RuleRow = z.infer<typeof RuleRow>;
export type PublisherRowT = z.infer<typeof PublisherRow>;
export type PathRowT = z.infer<typeof PathRow>;
export type HashRowT = z.infer<typeof HashRow>;

/** What a rule matches, without its name: two rows with the same content are one rule. */
export function ruleContent(r: RuleRow | DefaultRule): Record<string, unknown> {
  const base = { kind: r.kind, collection: r.collection, action: r.action, principal: r.principal };
  if (r.kind === 'publisher') return { ...base, publisher: r.publisher, product: r.product, binary: r.binary, versionLow: r.versionLow, versionHigh: r.versionHigh };
  if (r.kind === 'path') return { ...base, path: r.path };
  return { ...base, hash: r.hash, fileName: r.fileName, fileLength: r.fileLength };
}

// ── The default rules ───────────────────────────────────────────────────────
// Microsoft's standard defaults, per collection: everyone may run what is in
// the Windows folder and Program Files, administrators may run anything,
// signed Windows Installer files and signed packaged apps are allowed. The
// agent refuses a policy whose collections lack them (applocker.go
// DefaultRules, the same list).

export type DefaultRule =
  | { kind: 'path'; collection: AlCollection; action: 'Allow'; principal: AlPrincipal; name: string; path: string }
  | { kind: 'publisher'; collection: AlCollection; action: 'Allow'; principal: AlPrincipal; name: string; publisher: '*'; product: '*'; binary: '*'; versionLow: '0.0.0.0'; versionHigh: '*' };

const pathDef = (collection: AlCollection, principal: AlPrincipal, path: string, name: string): DefaultRule => ({ kind: 'path', collection, action: 'Allow', principal, name, path });
const signedDef = (collection: AlCollection, name: string): DefaultRule => ({ kind: 'publisher', collection, action: 'Allow', principal: 'everyone', name, publisher: '*', product: '*', binary: '*', versionLow: '0.0.0.0', versionHigh: '*' });

export const DEFAULT_RULES: Readonly<Record<AlCollection, readonly DefaultRule[]>> = {
  Exe: [pathDef('Exe', 'everyone', '%PROGRAMFILES%\\*', 'Program Files'), pathDef('Exe', 'everyone', '%WINDIR%\\*', 'Windows folder'), pathDef('Exe', 'administrators', '*', 'administrators run anything')],
  Msi: [signedDef('Msi', 'signed Windows Installer files'), pathDef('Msi', 'everyone', AL_PATH_INSTALLER, 'Windows Installer folder'), pathDef('Msi', 'administrators', '*.*', 'administrators run anything')],
  Script: [pathDef('Script', 'everyone', '%PROGRAMFILES%\\*', 'Program Files'), pathDef('Script', 'everyone', '%WINDIR%\\*', 'Windows folder'), pathDef('Script', 'administrators', '*', 'administrators run anything')],
  Dll: [pathDef('Dll', 'everyone', '%PROGRAMFILES%\\*', 'Program Files'), pathDef('Dll', 'everyone', '%WINDIR%\\*', 'Windows folder'), pathDef('Dll', 'administrators', '*', 'administrators run anything')],
  Appx: [signedDef('Appx', 'signed packaged apps')],
};

// ── Composition ─────────────────────────────────────────────────────────────

/** A rule's Id: a GUID derived from what it matches, so the same rows always compose the same bytes. */
export function ruleId(content: Record<string, unknown>, isDefault: boolean): string {
  const h = createHash('sha256').update(`rem0te-applocker-rule/1\n${isDefault ? 'default' : 'row'}\n${stable(content)}`).digest('hex');
  // Shaped as an RFC 4122 name-based GUID (version 5 nibble, variant 10xx).
  const v = `5${h.slice(13, 16)}`, variant = ((parseInt(h[16], 16) & 0x3) | 0x8).toString(16) + h.slice(17, 20);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${v}-${variant}-${h.slice(20, 32)}`;
}
function stable(o: Record<string, unknown>): string {
  return JSON.stringify(Object.keys(o).sort().map((k) => [k, o[k]]));
}
function attr(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function ruleXml(r: RuleRow | DefaultRule, isDefault: boolean): string {
  const id = ruleId(ruleContent(r), isDefault);
  const name = (isDefault ? AL_DEFAULT_PREFIX : AL_NAME_PREFIX) + r.name;
  const head = (el: string) => `<${el} Id="${id}" Name="${attr(name)}" Description="${AL_DESCRIPTION}" UserOrGroupSid="${AL_PRINCIPALS[r.principal]}" Action="${r.action}">`;
  if (r.kind === 'path') return `${head('FilePathRule')}<Conditions><FilePathCondition Path="${attr(r.path)}" /></Conditions></FilePathRule>`;
  if (r.kind === 'publisher') {
    return `${head('FilePublisherRule')}<Conditions><FilePublisherCondition PublisherName="${attr(r.publisher)}" ProductName="${attr(r.product)}" BinaryName="${attr(r.binary)}"><BinaryVersionRange LowSection="${r.versionLow}" HighSection="${r.versionHigh}" /></FilePublisherCondition></Conditions></FilePublisherRule>`;
  }
  return `${head('FileHashRule')}<Conditions><FileHashCondition><FileHash Type="SHA256" Data="${r.hash}" SourceFileName="${attr(r.fileName)}" SourceFileLength="${r.fileLength}" /></FileHashCondition></Conditions></FileHashRule>`;
}

export type ComposeProblem = { ok: false; reason: string };
export interface Composed { ok: true; xml: string; sha256: string; bytes: number; ruleCount: number }

/**
 * Checks the collections and rows and writes the policy. `enforce` names the
 * collections set to Enabled; every other collection is AuditOnly. Refused:
 * a collection twice or out of order, a row for a collection the policy
 * does not name, a row that repeats another or a default rule, too many
 * rows, or a policy over AL_MAX_POLICY_BYTES.
 */
export function composePolicy(collections: readonly string[], rows: readonly unknown[], enforce: readonly string[] = []): Composed | ComposeProblem {
  if (collections.length < 1 || collections.length > AL_COLLECTIONS.length) return { ok: false, reason: 'collections: one to five' };
  for (let i = 0; i < collections.length; i++) {
    const k = AL_COLLECTIONS.indexOf(collections[i] as AlCollection);
    if (k < 0 || (i > 0 && k <= AL_COLLECTIONS.indexOf(collections[i - 1] as AlCollection))) return { ok: false, reason: 'collections: each once, in the order Exe, Msi, Script, Dll, Appx' };
  }
  for (let i = 0; i < enforce.length; i++) {
    const k = collections.indexOf(enforce[i]);
    if (k < 0 || (i > 0 && k <= collections.indexOf(enforce[i - 1]))) return { ok: false, reason: 'enforce: collections of this policy, each once, in its order' };
  }
  if (rows.length > AL_MAX_RULES) return { ok: false, reason: `at most ${AL_MAX_RULES} rules` };
  const parsed: RuleRow[] = [];
  const seen = new Set<string>();
  for (const c of collections as AlCollection[]) for (const d of DEFAULT_RULES[c]) seen.add(stable(ruleContent(d)));
  for (const raw of rows) {
    const p = RuleRow.safeParse(raw);
    if (!p.success) return { ok: false, reason: `a rule is outside the closed rule kinds (${p.error.issues[0]?.message ?? 'invalid'})` };
    if (!collections.includes(p.data.collection)) return { ok: false, reason: `a rule names the ${p.data.collection} collection, which the policy does not include` };
    const key = stable(ruleContent(p.data));
    if (seen.has(key)) return { ok: false, reason: 'a rule repeats another rule or a default rule' };
    seen.add(key);
    parsed.push(p.data);
  }
  let xml = '<AppLockerPolicy Version="1">';
  let ruleCount = 0;
  for (const c of collections as AlCollection[]) {
    xml += `<RuleCollection Type="${c}" EnforcementMode="${enforce.includes(c) ? 'Enabled' : 'AuditOnly'}">`;
    for (const d of DEFAULT_RULES[c]) { xml += ruleXml(d, true); ruleCount++; }
    for (const r of parsed) if (r.collection === c) { xml += ruleXml(r, false); ruleCount++; }
    xml += '</RuleCollection>';
  }
  xml += '</AppLockerPolicy>';
  const buf = Buffer.from(xml, 'utf8');
  if (buf.length > AL_MAX_POLICY_BYTES) return { ok: false, reason: `the policy is ${buf.length} bytes, over ${AL_MAX_POLICY_BYTES}` };
  return { ok: true, xml, sha256: createHash('sha256').update(buf).digest('hex'), bytes: buf.length, ruleCount };
}

// ── Turning a blocked-run event into a rule ─────────────────────────────────

/**
 * An AppLocker event's fully qualified binary name, "O=..., L=..., S=...,
 * C=...\PRODUCT\BINARY\VERSION", split; null when it is not one ("-" is an
 * unsigned file) or a part is outside the closed vocabulary.
 */
export function parseFqbn(fqbn: string): { publisher: string; product: string; binary: string; version: string } | null {
  const parts = fqbn.split('\\');
  if (parts.length !== 4) return null;
  const [publisher, product, binary, version] = parts;
  if (!AL_PUBLISHER_RE.test(publisher) || publisher.length > 256 || !AL_PRODUCT_RE.test(product) || product === '*' || !AL_PRODUCT_RE.test(binary) || binary === '*' || !versionValid(version)) return null;
  return { publisher, product, binary, version };
}

/** The event-log collection's name for an AppLocker event's rule collection. */
export const EVENT_COLLECTION: Readonly<Record<string, AlCollection>> = { EXE: 'Exe', DLL: 'Dll', MSI: 'Msi', SCRIPT: 'Script', APPX: 'Appx' };
