/**
 * Every route an API key can reach declares its access (0.161, §152). Pure:
 * no import, no clock, no I/O.
 *
 * A route is open to a key only when it names at least one scope
 * (`@RequireScopes(...)`) or is on the reviewed identity-only list
 * (`@IdentityOnly(reason)`), which is exactly `PublicApiController.whoami`.
 * Anything else is undeclared and refused: by ApiKeyAuthGuard on every
 * request, by ApiKeyRouteInventory when the API starts (it does not start),
 * by gen-public-openapi.mjs and by the security invariants.
 */

/** Metadata key of `@IdentityOnly(reason)`. `@RequireScopes` keeps `api:scopes` (apikey-auth.guard.ts). */
export const API_IDENTITY_ONLY_KEY = 'api:identity-only';

/** The controllers ApiKeyAuthGuard may guard. */
export const API_KEY_CONTROLLERS: readonly string[] = Object.freeze(['PublicApiController']);

/**
 * The reviewed identity-only routes, `Controller.handler` to why it needs no
 * scope. A route here answers only who the key is; it reads and writes
 * nothing else.
 */
export const IDENTITY_ONLY_ROUTES: Readonly<Record<string, string>> = Object.freeze({
  'PublicApiController.whoami': 'Answers only the key\'s own id, business and scopes, so an integration can check its configuration. Reads nothing else and writes nothing.',
});

export interface RouteFacts {
  controller: string;
  handler: string;
  /** `@RequireScopes` on the handler, else the class; undefined when neither has it. */
  scopes: readonly unknown[] | undefined;
  /** `@IdentityOnly` reason on the handler; undefined when absent. */
  identityOnly: unknown;
}

export type RouteAccess =
  | { kind: 'scopes'; scopes: string[] }
  | { kind: 'identity' }
  | { kind: 'undeclared'; why: string };

/** What a route allows a key. Undeclared unless exactly one form is present and valid. */
export function routeAccess(f: RouteFacts, knownScopes: readonly string[]): RouteAccess {
  const name = `${f.controller}.${f.handler}`;
  const hasScopes = Array.isArray(f.scopes) && f.scopes.length > 0;
  const hasIdentity = f.identityOnly !== undefined;
  if (hasScopes && hasIdentity) return { kind: 'undeclared', why: `${name} declares both scopes and identity-only` };
  if (hasIdentity) {
    if (typeof f.identityOnly !== 'string' || f.identityOnly.trim().length < 10) return { kind: 'undeclared', why: `${name}: @IdentityOnly needs its reason` };
    if (!Object.prototype.hasOwnProperty.call(IDENTITY_ONLY_ROUTES, name)) return { kind: 'undeclared', why: `${name} is not on the reviewed identity-only list` };
    return { kind: 'identity' };
  }
  if (!hasScopes) return { kind: 'undeclared', why: `${name} declares no scope and is not identity-only` };
  const scopes = f.scopes as unknown[];
  const bad = scopes.filter((s) => typeof s !== 'string' || !knownScopes.includes(s));
  if (bad.length) return { kind: 'undeclared', why: `${name} names unknown scopes: ${bad.map(String).join(', ')}` };
  return { kind: 'scopes', scopes: scopes as string[] };
}

/** Every problem in an inventory: undeclared routes, and controllers not on API_KEY_CONTROLLERS. */
export function inventoryProblems(routes: readonly RouteFacts[], knownScopes: readonly string[]): string[] {
  const out: string[] = [];
  for (const r of routes) {
    if (!API_KEY_CONTROLLERS.includes(r.controller)) out.push(`${r.controller} is guarded by ApiKeyAuthGuard but is not on API_KEY_CONTROLLERS`);
    const a = routeAccess(r, knownScopes);
    if (a.kind === 'undeclared') out.push(a.why);
  }
  return [...new Set(out)];
}
