/**
 * 0.165 (ux.queue-links, §156): the customer a filtered link names.
 *
 * Pure: no import, no clock, no fetch. The dashboard's KPI and "View all"
 * links carry `businessId` (the security pages, `customerId`); the target
 * page reads it with this and passes it to its own API, which applies its own
 * permissions (resolveScope: a Platform Admin may name any customer, anyone
 * else is pinned to their own and naming another is refused). So a link only
 * narrows: it never shows anything the API would not. Anything that is not an
 * id is ignored, never repaired.
 */
export const SCOPE_ID = /^[A-Za-z0-9_-]{8,64}$/;

export function scopeParam(search: string, name: 'businessId' | 'customerId' = 'businessId'): string | null {
  const v = new URLSearchParams(search).get(name);
  return v && SCOPE_ID.test(v) ? v : null;
}

/** The same URL without the customer filter, for "Show every customer". */
export function withoutScope(pathname: string, search: string, name: 'businessId' | 'customerId' = 'businessId'): string {
  const q = new URLSearchParams(search);
  q.delete(name);
  const s = q.toString();
  return s ? `${pathname}?${s}` : pathname;
}

/**
 * 0.167 (§158, ux.home-links-narrowed): a dashboard link from a narrowed view
 * also names a site (`siteId`) or the person's own favourites (`mine=favorite`).
 * The same rule: an id or the one listed word, else nothing.
 */
export function siteParam(search: string): string | null {
  const v = new URLSearchParams(search).get('siteId');
  return v && SCOPE_ID.test(v) ? v : null;
}
export function mineParam(search: string): 'favorite' | null {
  return new URLSearchParams(search).get('mine') === 'favorite' ? 'favorite' : null;
}
/** The same URL without the narrowing a dashboard link added (customer, site, favourites). */
export function withoutNarrowing(pathname: string, search: string): string {
  const q = new URLSearchParams(search);
  for (const k of ['businessId', 'siteId', 'mine']) q.delete(k);
  const s = q.toString();
  return s ? `${pathname}?${s}` : pathname;
}
