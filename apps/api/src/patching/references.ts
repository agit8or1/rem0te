/**
 * KB and CVE references for Windows updates (0.118, roadmap pm.lifecycle).
 *
 * THIS FILE HAS AN IDENTICAL COPY at apps/web/lib/patch-references.ts. The
 * API checks what computers report and what a search asks for, and the
 * console builds the same links; §112 of scripts/check-security-invariants.mjs
 * fails if the two files differ by a byte. Edit one, copy it over the other.
 *
 * Plain data and pure functions: no imports, no clock, nothing read.
 *
 * Where the numbers come from: Windows Update's own answer on the computer
 * (IUpdate.KBArticleIDs and IUpdate.CveIDs), reported by the agent and
 * checked again here. Rem0te keeps no vulnerability feed and asks no
 * outside service: a CVE shown here is one Microsoft attached to an update
 * the computer is offered, nothing more. An update that names no CVE is not
 * "no vulnerability".
 *
 * What a link may carry: only a host from REFERENCE_HOSTS, always https, and
 * only a number that already passed KB_RE or CVE_RE (so nothing needs
 * escaping). The console opens each in a new tab with rel="noopener noreferrer".
 */

/** The agent's kbRE (internal/patch/patch.go), the same source. */
export const KB_RE = /^KB[0-9]{4,10}$/;
/** The agent's cveRE (internal/patch/patch.go), the same source. */
export const CVE_RE = /^CVE-[0-9]{4}-[0-9]{4,7}$/;
/** At most this many CVEs are kept per update, on the agent and here. */
export const MAX_CVES = 20;

export const REFERENCE_HOSTS = ['support.microsoft.com', 'www.catalog.update.microsoft.com', 'msrc.microsoft.com', 'nvd.nist.gov'] as const;

export interface ReferenceLink { label: string; href: string }

/** Microsoft's support article and the Update Catalog entry for a KB number; nothing for anything else. */
export function kbLinks(kb: unknown): ReferenceLink[] {
  if (typeof kb !== 'string' || !KB_RE.test(kb)) return [];
  return [
    { label: 'Microsoft support article', href: `https://support.microsoft.com/help/${kb.slice(2)}` },
    { label: 'Microsoft Update Catalog', href: `https://www.catalog.update.microsoft.com/Search.aspx?q=${kb}` },
  ];
}

/** Microsoft's Security Update Guide and the NIST National Vulnerability Database for a CVE; nothing for anything else. */
export function cveLinks(cve: unknown): ReferenceLink[] {
  if (typeof cve !== 'string' || !CVE_RE.test(cve)) return [];
  return [
    { label: 'Microsoft Security Update Guide', href: `https://msrc.microsoft.com/update-guide/vulnerability/${cve}` },
    { label: 'NIST National Vulnerability Database', href: `https://nvd.nist.gov/vuln/detail/${cve}` },
  ];
}

/**
 * A device-reported CVE list, kept only as far as it is well formed: not an
 * array is none, an entry that fails CVE_RE is dropped (never repaired),
 * duplicates go, and at most MAX_CVES stay, in the order reported.
 */
export function cleanCves(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const c of raw) {
    if (out.length >= MAX_CVES) break;
    if (typeof c === 'string' && CVE_RE.test(c) && !out.includes(c)) out.push(c);
  }
  return out;
}

export type ReferenceQuery = { kind: 'kb'; value: string } | { kind: 'cve'; value: string };

/**
 * What a person typed into the search: "KB5034441", "kb5034441" or
 * "5034441" is a KB; "CVE-2024-21351" in any case is a CVE. Surrounding
 * spaces are ignored. Anything else is null and the search refuses it.
 */
export function parseReference(raw: unknown): ReferenceQuery | null {
  if (typeof raw !== 'string' || raw.length > 40) return null;
  const s = raw.trim().toUpperCase();
  if (CVE_RE.test(s)) return { kind: 'cve', value: s };
  const kb = /^[0-9]{4,10}$/.test(s) ? `KB${s}` : s;
  if (KB_RE.test(kb)) return { kind: 'kb', value: kb };
  return null;
}
