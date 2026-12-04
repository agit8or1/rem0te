/**
 * The one place a vulnerability feed is fetched (0.125, sec.vulnerabilities,
 * §118; docs/vulnerabilities.md). Owner decision D2: nothing here runs until
 * a Platform Admin switches a feed on, and only the feed sweep calls it
 * (VulnFeedService).
 *
 * Every request goes through common/safe-https.ts (safeGet): the name
 * resolved and every address judged on every call, the connection made to
 * the checked address with SNI and certificate verification, redirects
 * refused, a bounded time and a size cap. Errors are short codes, never the
 * feed's text.
 *
 *   kev   the CISA Known Exploited Vulnerabilities catalogue, one fixed URL
 *         with no query: nothing about this server or its computers leaves.
 *   epss  the FIRST EPSS API, asked by CVE id (`?cve=` with at most
 *         EPSS_BATCH ids that passed CVE_RE). The ids are the only thing
 *         sent: they are the CVEs Windows Update named on some computer of
 *         this server, with no computer, customer or count attached. That
 *         disclosure is a reason D2 keeps the feed off by default, and the
 *         settings card says so. (FIRST's full daily CSV, which would send
 *         nothing, is served through a redirect, and this client refuses
 *         redirects.)
 *
 * VULN_FEED_TEST_BASE_URL replaces both fixed hosts only when NODE_ENV is
 * `test` and it is http://127.0.0.1:<port> (testLoopbackAllowed): that is the
 * e2e suite's stand-in. Nothing in the portal can set it.
 *
 * NEITHER FEED HAS BEEN CALLED FROM THIS SERVER: both paths have run only
 * against the e2e suite's loopback stand-in, which follows the published
 * formats.
 */
import { OutboundError, safeGet, testLoopbackAllowed } from '../../common/safe-https';
import { CVE_RE, EPSS_BATCH, type Feed } from '../vulnerabilities';

export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
export const EPSS_URL = 'https://api.first.org/data/v1/epss';
/** Every host a feed may reach. §118 checks every https URL in this file is one of them, and that they appear nowhere else. */
export const FEED_HOSTS = ['www.cisa.gov', 'api.first.org'] as const;

export const FEED_TIMEOUT_MS = 30_000;
/** The KEV JSON is about 1.5 MB; EPSS for EPSS_BATCH ids a few KB. */
export const KEV_MAX_BYTES = 8 * 1024 * 1024;
export const EPSS_MAX_BYTES = 256 * 1024;

function testBase(): string | null {
  const v = process.env.VULN_FEED_TEST_BASE_URL;
  return v && testLoopbackAllowed(v) ? v.replace(/\/$/, '') : null;
}

export type FeedFetch = { ok: true; json: unknown } | { ok: false; code: string };

async function getJson(url: string, maxBytes: number): Promise<FeedFetch> {
  try {
    const r = await safeGet(url, { accept: 'application/json', 'user-agent': 'Rem0te' }, { timeoutMs: FEED_TIMEOUT_MS, maxBytes });
    if (r.status !== 200) return { ok: false, code: `HTTP_${r.status}` };
    try { return { ok: true, json: JSON.parse(r.body.toString('utf8')) as unknown }; } catch { return { ok: false, code: 'BAD_JSON' }; }
  } catch (e) {
    return { ok: false, code: e instanceof OutboundError ? e.code : 'REQUEST_FAILED' };
  }
}

/** The whole KEV catalogue, from its one fixed URL. */
export function fetchKev(): Promise<FeedFetch> {
  const t = testBase();
  return getJson(t ? `${t}/kev.json` : KEV_URL, KEV_MAX_BYTES);
}

/** EPSS for at most EPSS_BATCH ids, each of which must pass CVE_RE (anything else refuses the batch before a request). */
export function fetchEpss(ids: readonly string[]): Promise<FeedFetch> {
  if (!ids.length || ids.length > EPSS_BATCH || !ids.every((c) => CVE_RE.test(c))) return Promise.resolve({ ok: false, code: 'BAD_BATCH' });
  const t = testBase();
  return getJson(`${t ? `${t}/epss` : EPSS_URL}?cve=${encodeURIComponent(ids.join(','))}`, EPSS_MAX_BYTES);
}

export const FEED_HOST_OF: Readonly<Record<Feed, (typeof FEED_HOSTS)[number]>> = { kev: 'www.cisa.gov', epss: 'api.first.org' };
