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
 *   nvd   (0.143, sec.vuln-cvss) the NIST NVD CVE API 2.0, asked one CVE id
 *         at a time (`?cveId=` with an id that passed CVE_RE; the API takes
 *         no list), paced under its public rate (vuln-cvss.ts NVD_PACE_MS).
 *         The ids are the only thing sent, as for EPSS.
 *   msrc  (0.143, sec.vuln-msrc-builds) the Microsoft Security Update Guide
 *         CVRF API: the list of monthly documents, then each document by an
 *         id that passed MSRC_DOC_RE (the URL is built here, never taken
 *         from the answer). Nothing about this server or its computers is
 *         sent.
 *   apps  (0.148, sec.vuln-third-party, §140) the same NVD CVE API 2.0 URL,
 *         asked about one guessed third-party product at a time: a
 *         `virtualMatchString` of `cpe:2.3:a:<vendor>:<product>` and the
 *         version as both range bounds, every part of which passed
 *         vuln-apps.ts APP_KEY_RE (letters, digits, `_`, `.`, `-`; nothing
 *         to escape). The vendor, product and version are the only thing
 *         sent: never a computer, customer, hostname, count or the program's
 *         own name. Paced and keyed as the NVD feed is.
 *   osv   (0.157, sec.vuln-third-party-backports, §149) OSV.dev's query API,
 *         one fixed URL, POSTed one Linux package at a time, twice: once with
 *         the full installed distribution version (OSV compares it and names
 *         the advisories that affect it) and once without (every advisory for
 *         the package, to see which record a fix). The body is built by
 *         vuln-distro.ts osvQueryBody from a key that passed parseDistroKey:
 *         an ecosystem (Debian, Ubuntu, AlmaLinux, Rocky Linux), a package
 *         name and the version, each a closed charset. Never a computer,
 *         customer, hostname or count. This is the one POST in this file.
 *
 * VULN_FEED_TEST_BASE_URL replaces every fixed host only when NODE_ENV is
 * `test` and it is http://127.0.0.1:<port> (testLoopbackAllowed): that is the
 * e2e suite's stand-in. Nothing in the portal can set it.
 *
 * NO FEED HAS BEEN CALLED FROM THIS SERVER: every path has run only
 * against the e2e suites' loopback stand-ins, which follow the published
 * formats (NVD CVE API 2.0, the MSRC CVRF v3.0 JSON, OSV's v1 query API).
 */
import { OutboundError, safeGet, safePost, testLoopbackAllowed } from '../../common/safe-https';
import { CVE_RE, EPSS_BATCH, type Feed } from '../vulnerabilities';
import { MSRC_DOC_RE } from '../vuln-msrc';
import { NVD_KEYED_PACE_MS, NVD_KEY_RE, NVD_PACE_MS } from '../vuln-cvss';
import { APPS_PAGE, appCpe, parseAppKey } from '../vuln-apps';
import { osvQueryBody, parseDistroKey } from '../vuln-distro';

export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
export const EPSS_URL = 'https://api.first.org/data/v1/epss';
export const NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
export const MSRC_UPDATES_URL = 'https://api.msrc.microsoft.com/cvrf/v3.0/updates';
export const MSRC_DOC_URL = 'https://api.msrc.microsoft.com/cvrf/v3.0/cvrf';
/** 0.157 (§149): OSV.dev's query API, the one URL the distribution advisory feed reaches. */
export const OSV_QUERY_URL = 'https://api.osv.dev/v1/query';
/** Every host a feed may reach. §118, §135 and §149 check every https URL in this file is one of them, and that they appear nowhere else. */
export const FEED_HOSTS = ['www.cisa.gov', 'api.first.org', 'services.nvd.nist.gov', 'api.msrc.microsoft.com', 'api.osv.dev'] as const;

export const FEED_TIMEOUT_MS = 30_000;
/** The KEV JSON is about 1.5 MB; EPSS for EPSS_BATCH ids a few KB. */
export const KEV_MAX_BYTES = 8 * 1024 * 1024;
export const EPSS_MAX_BYTES = 256 * 1024;
/** One NVD CVE record is tens of KB; the guide's list of months is small; one monthly CVRF document is tens of MB. */
export const NVD_MAX_BYTES = 1024 * 1024;
export const MSRC_UPDATES_MAX_BYTES = 1024 * 1024;
export const MSRC_DOC_MAX_BYTES = 64 * 1024 * 1024;
/** 0.148: one page of APPS_PAGE CVE records with their configurations. */
export const APPS_MAX_BYTES = 8 * 1024 * 1024;
/** 0.157: one OSV answer, every advisory for one package; a larger one is refused (no verdict), never cut. */
export const OSV_MAX_BYTES = 8 * 1024 * 1024;

function testBase(): string | null {
  const v = process.env.VULN_FEED_TEST_BASE_URL;
  return v && testLoopbackAllowed(v) ? v.replace(/\/$/, '') : null;
}

export type FeedFetch = { ok: true; json: unknown } | { ok: false; code: string };

async function getJson(url: string, maxBytes: number, extra: Record<string, string> = {}): Promise<FeedFetch> {
  try {
    const r = await safeGet(url, { accept: 'application/json', 'user-agent': 'Rem0te', ...extra }, { timeoutMs: FEED_TIMEOUT_MS, maxBytes });
    if (r.status !== 200) return { ok: false, code: `HTTP_${r.status}` };
    try { return { ok: true, json: JSON.parse(r.body.toString('utf8')) as unknown }; } catch { return { ok: false, code: 'BAD_JSON' }; }
  } catch (e) {
    return { ok: false, code: e instanceof OutboundError ? e.code : 'REQUEST_FAILED' };
  }
}

/** 0.157 (§149): the one POST, a JSON body, the same bound as every GET. */
async function postJson(url: string, body: string, maxBytes: number): Promise<FeedFetch> {
  try {
    const r = await safePost(url, { accept: 'application/json', 'content-type': 'application/json', 'user-agent': 'Rem0te' }, body, { timeoutMs: FEED_TIMEOUT_MS, maxBytes });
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

/**
 * The NVD record of one CVE id, which must pass CVE_RE (anything else is
 * refused before a request). 0.147 (§139): with the optional API key, which
 * must pass NVD_KEY_RE, it goes in the NVD's `apiKey` request header and
 * nowhere else (never the URL, so it is in no proxy or access log).
 */
export function fetchNvd(id: string, apiKey: string | null = null): Promise<FeedFetch> {
  if (typeof id !== 'string' || !CVE_RE.test(id)) return Promise.resolve({ ok: false, code: 'BAD_BATCH' });
  if (apiKey !== null && (typeof apiKey !== 'string' || !NVD_KEY_RE.test(apiKey))) return Promise.resolve({ ok: false, code: 'BAD_KEY' });
  const t = testBase();
  return getJson(`${t ? `${t}/nvd` : NVD_URL}?cveId=${encodeURIComponent(id)}`, NVD_MAX_BYTES, apiKey === null ? {} : { apiKey });
}

/** The pause between two NVD requests: NVD_PACE_MS (under the NVD's public rate), or none against the loopback stand-in. */
export function nvdPaceMs(): number {
  return testBase() ? 0 : NVD_PACE_MS;
}

/** 0.147 (§139): the pause with an API key, NVD_KEYED_PACE_MS (under the NVD's keyed rate), or none against the stand-in. */
export function nvdKeyedPaceMs(): number {
  return testBase() ? 0 : NVD_KEYED_PACE_MS;
}

/**
 * 0.148 (sec.vuln-third-party, §140): the CVEs the NVD lists for one guessed
 * product at one version, by a key that passed APP_KEY_RE (anything else is
 * refused before a request). The NVD URL is the CVSS one; only the query
 * differs. The optional API key goes only in the `apiKey` header, as for
 * fetchNvd.
 */
export function fetchNvdApps(key: string, apiKey: string | null = null): Promise<FeedFetch> {
  const a = parseAppKey(key);
  if (!a) return Promise.resolve({ ok: false, code: 'BAD_BATCH' });
  if (apiKey !== null && (typeof apiKey !== 'string' || !NVD_KEY_RE.test(apiKey))) return Promise.resolve({ ok: false, code: 'BAD_KEY' });
  const t = testBase();
  const v = encodeURIComponent(a.version);
  const q = `?virtualMatchString=${encodeURIComponent(appCpe(a))}&versionStart=${v}&versionStartType=including&versionEnd=${v}&versionEndType=including&resultsPerPage=${APPS_PAGE}`;
  return getJson(`${t ? `${t}/nvd` : NVD_URL}${q}`, APPS_MAX_BYTES, apiKey === null ? {} : { apiKey });
}

/** The Security Update Guide's list of monthly documents. */
export function fetchMsrcUpdates(): Promise<FeedFetch> {
  const t = testBase();
  return getJson(t ? `${t}/msrc/updates` : MSRC_UPDATES_URL, MSRC_UPDATES_MAX_BYTES);
}

/** One monthly CVRF document, by an id that passed MSRC_DOC_RE (anything else is refused before a request). */
export function fetchMsrcDoc(id: string): Promise<FeedFetch> {
  if (typeof id !== 'string' || !MSRC_DOC_RE.test(id)) return Promise.resolve({ ok: false, code: 'BAD_BATCH' });
  const t = testBase();
  return getJson(`${t ? `${t}/msrc/cvrf` : MSRC_DOC_URL}/${id}`, MSRC_DOC_MAX_BYTES);
}

/**
 * 0.157 (sec.vuln-third-party-backports, §149): OSV.dev's advisories for one
 * Linux package, by a key that passed parseDistroKey (anything else is
 * refused before a request). `withVersion` asks with the full installed
 * version, so OSV answers only the advisories affecting it; without, every
 * advisory for the package. The body is osvQueryBody's: the ecosystem, the
 * name and (with the version) the version, nothing else.
 */
export function fetchOsv(key: string, withVersion: boolean): Promise<FeedFetch> {
  const p = parseDistroKey(key);
  if (!p) return Promise.resolve({ ok: false, code: 'BAD_BATCH' });
  const t = testBase();
  return postJson(t ? `${t}/osv/v1/query` : OSV_QUERY_URL, osvQueryBody(p, withVersion === true), OSV_MAX_BYTES);
}

export const FEED_HOST_OF: Readonly<Record<Feed, (typeof FEED_HOSTS)[number]>> = {
  kev: 'www.cisa.gov', epss: 'api.first.org', nvd: 'services.nvd.nist.gov', msrc: 'api.msrc.microsoft.com', apps: 'services.nvd.nist.gov', osv: 'api.osv.dev',
};
