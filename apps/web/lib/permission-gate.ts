/**
 * Whether a page that needs a capability draws itself, says it is still
 * checking, or refuses (0.166, roadmap `ux.security-center-refusal-flash`).
 *
 * Pure: no import, no clock, no fetch.
 *
 * Until 0.166 the Security & Compliance pages and the reports decided from
 * `can(…)` alone, which is false until the session's permissions have been
 * read, so a Platform Admin saw "This report is not available to you" for
 * under a second on every visit. A page now refuses only once the read has
 * settled. Display only: the server refuses or allows every request itself.
 */
export type PermissionGate = 'checking' | 'refused' | 'allowed';

export function permissionGate(loading: boolean, allowed: boolean): PermissionGate {
  if (allowed) return 'allowed';
  return loading ? 'checking' : 'refused';
}
