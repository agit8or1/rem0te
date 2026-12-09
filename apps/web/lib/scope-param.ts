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
