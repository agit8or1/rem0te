/**
 * CVSS base scores from the NIST National Vulnerability Database (0.143,
 * sec.vuln-cvss, §135; docs/vulnerabilities.md).
 *
 * Pure: one import (./vulnerabilities, itself import-free), no clock (every
 * time is epoch milliseconds passed in), no database, no network. The unit
 * test (scripts/unit-vuln-sentry.mjs) runs exactly what the API runs.
 *
 * What is kept of an NVD answer, and nothing more: the CVE id it was asked
 * for, one CVSS base score, its CVSS version, its severity band, its vector
 * and whether the NVD itself (primary) or the CVE's source (secondary)
 * scored it. The NVD API 2.0 answers one CVE id at a time; every id sent
 * passed CVE_RE first.
 *
 * Parsed strictly: an answer of the wrong shape, an id that is not the one
 * asked for, a score outside 0–10, a severity that is not the score's band
 * or a vector of the wrong form is refused or dropped, never repaired.
 */
import { CVE_RE } from './vulnerabilities';

/** The NVD's public rate without an API key is 5 requests in a rolling 30 seconds: one every 6.5 s keeps under it. */
export const NVD_PACE_MS = 6_500;
/** At most this many CVEs are asked a pass (about eleven minutes at the public rate). */
export const NVD_MAX_REQUESTS = 100;
/** A scored CVE is asked again after a week (a score rarely moves); one the NVD has not scored yet, after a day. */
export const NVD_REFRESH_MS = 7 * 24 * 3_600_000;
export const NVD_UNSCORED_RETRY_MS = 24 * 3_600_000;
/** Candidates read a pass, at most. */
export const NVD_CANDIDATES_MAX = 5_000;

/**
 * 0.147 (sec.vuln-nvd-api-key, §139): with an API key the NVD allows 50
 * requests in a rolling 30 seconds, ten times the public rate. One every
 * 0.7 s keeps under it, and a pass is still bounded: at most
 * NVD_KEYED_MAX_REQUESTS (about twelve minutes).
 */
export const NVD_KEYED_PACE_MS = 700;
export const NVD_KEYED_MAX_REQUESTS = 1_000;
/** An NVD API key as the NVD issues it (a UUID): letters, digits and hyphens only, so it can never break a header. */
export const NVD_KEY_RE = /^[A-Za-z0-9-]{16,64}$/;
/** What is shown of a saved key: its last four characters, and nothing else. */
export const nvdKeyLast4 = (key: string): string => key.slice(-4);

export const CVSS_VERSIONS = ['3.1', '3.0', '4.0'] as const;
export type CvssVersion = (typeof CVSS_VERSIONS)[number];
export const CVSS_SEVERITIES = ['NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;
export type CvssSeverity = (typeof CVSS_SEVERITIES)[number];
export const CVSS_SOURCES = ['primary', 'secondary'] as const;
export type CvssSource = (typeof CVSS_SOURCES)[number];

/**
 * Which metric is kept, in order: CVSS 3.1, then 3.0, then 4.0, each the
 * NVD's own (Primary) before the CVE source's (Secondary). CVSS 2 is never
 * read. One version for most CVEs keeps the ranking comparable.
 */
export const NVD_PREFERENCE: ReadonlyArray<readonly [string, CvssVersion]> = [
  ['cvssMetricV31', '3.1'], ['cvssMetricV30', '3.0'], ['cvssMetricV40', '4.0'],
];

/** A CVSS 3.x or 4.0 vector: the version prefix, then metric:value pairs of capital letters. */
// eslint-disable-next-line security/detect-unsafe-regex -- anchored, bounded repetitions, each group starts with a literal slash the letter classes exclude
export const CVSS_VECTOR_RE = /^CVSS:(3\.0|3\.1|4\.0)(\/[A-Z]{1,3}:[A-Z]{1,2}){4,40}$/;

/** The CVSS v3 and v4 qualitative bands (the same in both). */
export function severityFor(score: number): CvssSeverity {
  if (score === 0) return 'NONE';
  if (score < 4) return 'LOW';
  if (score < 7) return 'MEDIUM';
  if (score < 9) return 'HIGH';
  return 'CRITICAL';
}

/** A base score: a number from 0 to 10 with at most one decimal, or null. */
export function cleanScore(v: unknown): number | null {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || v > 10) return null;
  const t = Math.round(v * 10) / 10;
  return Math.abs(t - v) < 1e-9 ? t : null;
}

export interface CvssRow { cveId: string; score: number; version: CvssVersion; severity: CvssSeverity; vector: string; source: CvssSource }

/**
 * One NVD answer for one CVE id. `found` is false when the NVD does not
 * know the id (totalResults 0); `row` is null when it knows it but lists no
 * CVSS 3.x or 4.0 score yet (awaiting analysis), or when every metric it
 * lists failed a check (`dropped` counts those).
 */
export type NvdParsed = { ok: true; found: boolean; row: CvssRow | null; dropped: number } | { ok: false; code: 'BAD_FEED' };

export function parseNvd(raw: unknown, asked: string): NvdParsed {
  if (!CVE_RE.test(asked)) return { ok: false, code: 'BAD_FEED' };
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { ok: false, code: 'BAD_FEED' };
  const doc = raw as Record<string, unknown>;
  const list = doc.vulnerabilities;
  if (!Array.isArray(list) || list.length > 1 || typeof doc.totalResults !== 'number' || !Number.isInteger(doc.totalResults) || doc.totalResults < 0) return { ok: false, code: 'BAD_FEED' };
  if (!list.length) return doc.totalResults === 0 ? { ok: true, found: false, row: null, dropped: 0 } : { ok: false, code: 'BAD_FEED' };
  const item = list[0] && typeof list[0] === 'object' ? (list[0] as Record<string, unknown>).cve : null;
  const cve = item && typeof item === 'object' && !Array.isArray(item) ? item as Record<string, unknown> : null;
  // An answer about another id is not an answer: refused whole.
  if (!cve || cve.id !== asked) return { ok: false, code: 'BAD_FEED' };
  const metrics = cve.metrics && typeof cve.metrics === 'object' && !Array.isArray(cve.metrics) ? cve.metrics as Record<string, unknown> : {};
  let dropped = 0;
  for (const source of CVSS_SOURCES) {
    for (const [key, version] of NVD_PREFERENCE) {
      const arr = metrics[key];
      if (!Array.isArray(arr)) continue;
      for (const m of arr.slice(0, 20)) {
        const o = m && typeof m === 'object' ? m as Record<string, unknown> : null;
        const type = o?.type === 'Primary' ? 'primary' : o?.type === 'Secondary' ? 'secondary' : null;
        if (type !== source) continue;
        const data = o?.cvssData && typeof o.cvssData === 'object' ? o.cvssData as Record<string, unknown> : null;
        const score = data ? cleanScore(data.baseScore) : null;
        const vector = data && typeof data.vectorString === 'string' && data.vectorString.length <= 300 && CVSS_VECTOR_RE.test(data.vectorString) ? data.vectorString : null;
        const severity = data?.baseSeverity;
        if (!data || data.version !== version || score === null || !vector || !vector.startsWith(`CVSS:${version}/`)
          || typeof severity !== 'string' || severity !== severityFor(score)) { dropped++; continue; }
        return { ok: true, found: true, row: { cveId: asked, score, version, severity: severity as CvssSeverity, vector, source }, dropped };
      }
    }
  }
  return { ok: true, found: true, row: null, dropped };
}

/**
 * The ids to ask the NVD about this pass: well formed, once each, those
 * never asked first, then the oldest; a scored one only once it is older
 * than NVD_REFRESH_MS and an unscored one after NVD_UNSCORED_RETRY_MS; at
 * most NVD_MAX_REQUESTS, or NVD_KEYED_MAX_REQUESTS with an API key (0.147).
 */
export function nvdDue(cves: readonly string[], have: ReadonlyMap<string, { fetchedAt: number; scored: boolean }>, now: number, keyed = false): string[] {
  const seen = new Set<string>();
  const due: { id: string; at: number }[] = [];
  for (const c of cves) {
    if (typeof c !== 'string' || !CVE_RE.test(c) || seen.has(c)) continue;
    seen.add(c);
    const h = have.get(c);
    if (!h) { due.push({ id: c, at: -1 }); continue; }
    if (now - h.fetchedAt >= (h.scored ? NVD_REFRESH_MS : NVD_UNSCORED_RETRY_MS)) due.push({ id: c, at: h.fetchedAt });
  }
  return due.sort((a, b) => a.at - b.at || a.id.localeCompare(b.id)).slice(0, keyed ? NVD_KEYED_MAX_REQUESTS : NVD_MAX_REQUESTS).map((d) => d.id);
}
