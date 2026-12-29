import { readFileSync } from 'node:fs';
import { z } from 'zod';
import { DISPLAY_NAME_RE, Detection, PACKAGE_ID_MAX, PACKAGE_ID_RE, SOFTWARE_VERSION_RE, UNINSTALL_KEY_RE } from '../actions/catalog';
import type { ManifestInstaller } from './definition';
// The shipped file, compiled in (tsc copies it into dist beside this module); validated below before any of it is used.
import * as shippedCatalog from './curated-apps.json';

/**
 * The curated application catalog (0.255, §257, sw.third-party-catalog): a
 * short, reviewed list of named business applications, kept in the
 * repository as curated-apps.json beside this file (docs/software-catalog-format.md
 * is its schema). It is data, never code: this module validates it when it
 * is loaded and refuses the whole file when anything in it is malformed —
 * a partial catalog is never served.
 *
 * What an entry is for. Installing one goes through the existing path and
 * nothing else: the package's winget-pkgs manifest is read, the installer
 * chosen and its SHA-256 pinned (resolveWinget), the business's catalog
 * entry made or reused (wingetEntry), and windows.software.install@1
 * requested for one computer (single), approved like any other. The entry
 * adds three things: the detection rule (ours, not derived), the publisher
 * whose Authenticode signature the installer must carry, and whether the
 * vendor and winget support going back to an older version.
 *
 * The publisher is enforced on the computer, not here. The agent holds the
 * same list compiled in (tools/windows-installer/internal/action/
 * curated_publishers.go, generated from this file by
 * scripts/gen-curated-publishers.mjs), so the expected signer reaches the
 * computer inside the signed agent release and the plan's parameters stay
 * exactly what they were. publisherMatches below is the same rule as the
 * agent's PublisherDecision, tested against one shared fixture; the portal
 * uses it only to explain what a computer reported.
 *
 * Validation state. Every entry starts "untested": nothing has run on a real
 * device. The console says so in words and never calls an untested entry
 * supported. "validated" needs a dated record of a real device on which
 * detection, deployment and verification were all run.
 */

export const CURATED_FILE = 'curated-apps.json';
/** The first agent that checks a curated package's publisher (publisher.go). An older one is refused a curated install. */
export const PUBLISHER_CHECK_MIN_AGENT = '0.255.0';
export const CURATED_SCHEMA = 1;
export const CURATED_MAX_ENTRIES = 100;

// eslint-disable-next-line no-control-regex -- refusing control characters in catalog text is the point
const Text = (max: number) => z.string().min(1).max(max).regex(/^[^\u0000-\u001f\u007f<>]*$/, 'no control characters or angle brackets').refine((s) => s.trim() === s, 'no leading or trailing spaces');
const Day = z.string().regex(/^20[0-9]{2}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$/, 'a date, YYYY-MM-DD');
const Https = (prefix: string) => z.string().max(300).refine((s) => s.startsWith(prefix) && /^[A-Za-z0-9:/._~%+-]+$/.test(s), `a URL starting ${prefix}`);
/**
 * A signer name as Windows shows "Verified publisher" (the signing
 * certificate's simple display name). Printable, no control characters,
 * compared exactly on the computer.
 */
export const SIGNER_RE = /^[\p{L}\p{N}][\p{L}\p{N} .,&'()+-]{0,99}$/u;

export const CURATED_CATEGORIES = ['browser', 'communication', 'documents', 'media', 'developer', 'remote-access', 'security', 'utility'] as const;
export const VALIDATION_STATES = ['untested', 'validated'] as const;
export type ValidationState = (typeof VALIDATION_STATES)[number];

const CuratedDetection = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('display_name'), name: z.string().regex(DISPLAY_NAME_RE), match: z.enum(['exact', 'prefix']), version: z.enum(['apps_and_features', 'package']) }).strict(),
  z.object({ kind: z.literal('uninstall_key'), key: z.string().regex(UNINSTALL_KEY_RE), version: z.enum(['apps_and_features', 'package']) }).strict(),
]);
export type CuratedDetection = z.infer<typeof CuratedDetection>;

export const CuratedEntry = z.object({
  id: z.string().regex(/^[a-z0-9][a-z0-9-]{1,47}$/, 'lower-case letters, digits and hyphens'),
  name: Text(80),
  publisher: Text(120),
  category: z.enum(CURATED_CATEGORIES),
  wingetId: z.string().max(PACKAGE_ID_MAX).regex(PACKAGE_ID_RE, 'a winget package id'),
  authenticode: z.object({
    signers: z.array(z.string().regex(SIGNER_RE, 'a signer name: printable, at most 100 characters')).min(1).max(4),
    evidence: Text(600),
  }).strict(),
  detection: CuratedDetection,
  uninstall: z.object({ via: z.literal('winget'), note: Text(400) }).strict(),
  vendorRollback: z.discriminatedUnion('supported', [
    z.object({ supported: z.literal(true), method: z.literal('uninstall_then_install_older'), note: Text(400) }).strict(),
    z.object({ supported: z.literal(false), reason: Text(400) }).strict(),
  ]),
  source: z.object({
    kind: z.literal('winget-pkgs'),
    manifests: Https('https://github.com/microsoft/winget-pkgs/tree/master/manifests/'),
    vendor: Https('https://'),
    verifiedAt: Day,
    verifiedHow: Text(600),
  }).strict(),
  validation: z.discriminatedUnion('state', [
    z.object({ state: z.literal('untested'), note: Text(400) }).strict(),
    z.object({
      state: z.literal('validated'), at: Day, device: Text(200), evidence: Text(600),
      detection: z.literal(true), deployment: z.literal(true), verification: z.literal(true),
    }).strict(),
  ]),
}).strict();
export type CuratedEntry = z.infer<typeof CuratedEntry>;

export const CuratedCatalog = z.object({
  $comment: Text(600).optional(),
  schema: z.literal(CURATED_SCHEMA),
  catalogVersion: z.string().max(14).regex(/^20[0-9]{2}\.[0-9]{2}\.[0-9]{2}(?:$|\.[0-9]{1,3}$)/, 'YYYY.MM.DD, optionally .n'),
  reviewedAt: Day,
  entries: z.array(CuratedEntry).min(1).max(CURATED_MAX_ENTRIES),
}).strict().superRefine((c, ctx) => {
  const ids = new Set<string>(), pkgs = new Set<string>();
  c.entries.forEach((e, i) => {
    if (ids.has(e.id)) ctx.addIssue({ code: 'custom', path: ['entries', i, 'id'], message: `duplicate id ${e.id}` });
    if (pkgs.has(e.wingetId.toLowerCase())) ctx.addIssue({ code: 'custom', path: ['entries', i, 'wingetId'], message: `duplicate winget id ${e.wingetId}` });
    ids.add(e.id); pkgs.add(e.wingetId.toLowerCase());
    const pkgDir = e.wingetId.split('.').join('/');
    if (!e.source.manifests.endsWith(`/manifests/${e.wingetId[0].toLowerCase()}/${pkgDir}`)) {
      ctx.addIssue({ code: 'custom', path: ['entries', i, 'source', 'manifests'], message: `must be the winget-pkgs folder of ${e.wingetId}` });
    }
  });
});
export type CuratedCatalog = z.infer<typeof CuratedCatalog>;

export type CuratedLoad = { ok: true; catalog: CuratedCatalog } | { ok: false; errors: string[] };

/** Validate a parsed catalog: all of it, or none of it. */
export function parseCuratedCatalog(raw: unknown): CuratedLoad {
  const r = CuratedCatalog.safeParse(raw);
  if (r.success) return { ok: true, catalog: r.data };
  return { ok: false, errors: r.error.issues.slice(0, 20).map((i) => `${i.path.join('.') || 'catalog'}: ${i.message}`) };
}

/** Read and validate a catalog file (a candidate, or a test's); unreadable or not JSON is refused like malformed. */
export function loadCuratedCatalog(file: string): CuratedLoad {
  let text: string;
  try { text = readFileSync(file, 'utf8'); } catch { return { ok: false, errors: [`${CURATED_FILE} could not be read`] }; }
  let raw: unknown;
  try { raw = JSON.parse(text); } catch { return { ok: false, errors: [`${CURATED_FILE} is not JSON`] }; }
  return parseCuratedCatalog(raw);
}

let cached: CuratedLoad | null = null;
/** The catalog this server shipped with, validated once. */
export function curatedCatalog(): CuratedLoad {
  cached ??= parseCuratedCatalog(JSON.parse(JSON.stringify(shippedCatalog)));
  return cached;
}

/**
 * The detection rule an install of this entry signs: the entry's own name or
 * key, "at least" a version taken as the entry says — the DisplayVersion the
 * manifest says the chosen installer registers, or the package version.
 * Null when the entry wants the manifest's DisplayVersion and the manifest
 * gives none: the caller refuses rather than guess.
 */
export function curatedDetection(e: Pick<CuratedEntry, 'detection'>, installer: Pick<ManifestInstaller, 'appsAndFeatures'>, packageVersion: string): Detection | null {
  let version: string | null = packageVersion;
  if (e.detection.version === 'apps_and_features') {
    const dv = installer.appsAndFeatures.find((a) => a.displayVersion)?.displayVersion ?? null;
    version = dv && SOFTWARE_VERSION_RE.test(dv) ? dv : null;
  }
  if (!version || !SOFTWARE_VERSION_RE.test(version)) return null;
  const d = e.detection;
  const r = Detection.safeParse(d.kind === 'display_name'
    ? { kind: 'display_name', name: d.name, match: d.match, compare: 'gte', version }
    : { kind: 'uninstall_key', key: d.key, compare: 'gte', version });
  return r.success ? r.data : null;
}

/** What a computer's Authenticode check reported (the agent's observed signature and signer). */
export interface ReportedSignature { status: string | null; signer: string | null }
export type PublisherVerdict = { ok: true } | { ok: false; reason: 'publisher_unsigned' | 'signature_invalid' | 'signature_unverifiable' | 'publisher_mismatch' };

/**
 * The agent's rule (internal/action/publisher.go PublisherDecision), for
 * explaining a report: a valid signature whose signer is one of the expected
 * names, compared exactly. Everything else is a refusal, with the agent's
 * reason. Both are tested against
 * tools/windows-installer/internal/action/testdata/publisher-cases.json.
 */
export function publisherMatches(sig: ReportedSignature, expected: string[], error = false): PublisherVerdict {
  if (error || !expected.length) return { ok: false, reason: 'signature_unverifiable' };
  switch (sig.status) {
    case 'valid': break;
    case 'not_signed': return { ok: false, reason: 'publisher_unsigned' };
    case 'invalid': case 'untrusted': return { ok: false, reason: 'signature_invalid' };
    default: return { ok: false, reason: 'signature_unverifiable' };
  }
  if (!sig.signer) return { ok: false, reason: 'signature_unverifiable' };
  return expected.some((e) => e !== '' && e === sig.signer) ? { ok: true } : { ok: false, reason: 'publisher_mismatch' };
}

/** The state in words, as the console shows it. Never "supported" for an untested entry. */
export function validationWords(v: CuratedEntry['validation']): string {
  return v.state === 'validated'
    ? `Validated on a real device on ${v.at}: detection, deployment and verification were run.`
    : 'Untested: not yet run on a real device. Its detection, deployment and verification have not been tested.';
}

/** One entry as the console shows it. */
export function curatedView(e: CuratedEntry) {
  return {
    id: e.id, name: e.name, publisher: e.publisher, category: e.category, wingetId: e.wingetId,
    signers: e.authenticode.signers, signerEvidence: e.authenticode.evidence,
    detection: e.detection, uninstall: e.uninstall, vendorRollback: e.vendorRollback, source: e.source,
    validation: { ...e.validation, words: validationWords(e.validation) },
  };
}

/** The closed request: an id from the catalog, never a package id or URL. */
export const CuratedInstallDto = z.object({
  curatedId: z.string().regex(/^[a-z0-9][a-z0-9-]{1,47}$/),
  /** Only for an entry whose vendor and winget support an older version (vendorRollback.supported). */
  version: z.string().regex(SOFTWARE_VERSION_RE).optional(),
  reason: z.string().trim().min(3).max(400).optional(),
  windowHours: z.number().int().min(1).max(24).default(8),
}).strict();
