/**
 * The API key as a machine principal (0.161, §152, roadmap `in.apikey-machine-identity`).
 *
 * Pure: no import, no clock, no I/O. Until 0.161 a key was presented to
 * every service as its creator, a Business Owner with `mfaVerified: true`,
 * and its scopes only decided which route it could call. A key is now its
 * own kind of caller:
 *
 *   - its identity is the key record (`keyId`), pinned to one business and
 *     tenant taken from the key row, never from a request;
 *   - the person who created it (`createdById`) is kept apart: accountable,
 *     recorded on audit rows, never the one acting;
 *   - it holds no role, so no owner-only check can pass for it; its business
 *     capabilities are only those its scopes name (`SCOPE_CAPABILITIES`);
 *   - it is never a Platform Admin, never MFA-verified and never fresh, and
 *     every interactive check refuses it by name (`MACHINE_REFUSED_CODE`).
 */

export const MACHINE_KIND = 'apikey' as const;

export interface MachinePrincipal {
  kind: typeof MACHINE_KIND;
  /** The ApiKey record id: the acting identity. */
  keyId: string;
  /** The key's business (Customer id), from the key row. */
  businessId: string;
  tenantId: string;
  scopes: readonly string[];
  /** Who created the key. Accountable, recorded separately; never the actor. */
  createdById: string;
}

/**
 * The `userId` an actor built from a key carries. It is not a user id: a
 * service that writes it into a column naming a user fails on the foreign key
 * instead of recording the key as a person, and anything comparing it with a
 * person's id never matches.
 */
export const MACHINE_USER_PREFIX = 'apikey:';
export function machineUserId(keyId: string): string {
  return `${MACHINE_USER_PREFIX}${keyId}`;
}

/** The error code every interactive check answers a key with. */
export const MACHINE_REFUSED_CODE = 'MACHINE_CREDENTIAL_REFUSED';

/**
 * The business capabilities each scope gives a key, inside its own business.
 * Every scope in API_SCOPES has an entry (an empty one grants nothing); a
 * scope a key row carries that is not here grants nothing. No scope gives
 * `users:manage`, `audit:view`, a connect, an action or any platform-only
 * capability. The security request scopes give `security:view` because the
 * Center's scope() is where their device is found; their routes still need
 * their own scope.
 */
export const SCOPE_CAPABILITIES: Readonly<Record<string, readonly string[]>> = Object.freeze({
  'companies:read': [],
  'companies:write': [],
  'users:read': ['users:view'],
  // users:write invites a Business User through its own path
  // (BusinessesService.inviteForApiKey), never through users:manage.
  'users:write': [],
  'computers:read': ['computers:view'],
  'computers:write': [],
  'sessions:read': [],
  'enrollment:write': ['computers:add'],
  'audit:read': [],
  'security:read': ['security:view'],
  'security:reassess': ['security:view'],
  'security:remediation:request': ['security:view'],
});

/** The union of what the key's scopes give, in a fixed order. */
export function capabilitiesForScopes(scopes: readonly unknown[]): string[] {
  const out = new Set<string>();
  for (const s of scopes) {
    if (typeof s !== 'string' || !Object.prototype.hasOwnProperty.call(SCOPE_CAPABILITIES, s)) continue;
    for (const c of SCOPE_CAPABILITIES[s]) out.add(c);
  }
  return [...out].sort();
}

/** Is this actor (or request user) a key? */
export function isMachine(a: { machine?: unknown } | null | undefined): boolean {
  return !!a && typeof a === 'object' && !!(a as { machine?: { kind?: unknown } }).machine
    && (a as { machine: { kind?: unknown } }).machine.kind === MACHINE_KIND;
}
