/**
 * 0.288 (sec.integration-key-scopes, §295; ClientSt0r feature 17, vault
 * separation): the API-key scopes whose answers can put a credential in the
 * caller's hands.
 *
 * ClientSt0r keeps its own vault; rem0te keeps the device side's. Nothing that
 * opens a computer (an install token, a device secret, a RustDesk password, a
 * local administrator password escrow, a private key) is ever handed to it,
 * over ticket-rmm-v1, Agit8or Connect or the public API. The integration
 * itself never asks for such a thing, and its documents and setup screens
 * never tell anyone to create a key that can (the §295 check reads them).
 *
 * One public-API scope yields one today: `enrollment:write`, whose
 * POST /pub/v1/enrollment/tokens answers a usable one-time install token and
 * the command that enrols a computer into the key's business (§152). No route
 * answers a device secret, a RustDesk password, an escrow or a private key to
 * any key; the payload tests in unit-vault-separation and the e2e suites
 * (public-api, integration, connect-sync) prove it from the responses.
 *
 * A key holding one of these, bound to a business that is mapped to
 * ClientSt0r (an organization mapping on ticket-rmm-v1, or an active grant or
 * customer link on Agit8or Connect), is shown with a warning on the API keys
 * page. It is a warning, not a refusal: a key is the owner's, and may be for
 * the owner's own deployment tooling. Nothing is revoked.
 */
export const CREDENTIAL_BEARING_SCOPES: Readonly<Record<string, string>> = Object.freeze({
  'enrollment:write': 'answers a usable one-time install token (POST /pub/v1/enrollment/tokens)',
});

/**
 * The scope names, in list order. Pure (no import of the key service): that
 * every one is in API_SCOPES is checked by unit-vault-separation and §295.
 */
export const credentialScopeNames = (): string[] => Object.keys(CREDENTIAL_BEARING_SCOPES);

/** The credential-bearing scopes a key holds, in list order. */
export function credentialScopesOf(scopes: readonly string[]): string[] {
  const held = new Set(scopes);
  return credentialScopeNames().filter((s) => held.has(s));
}

export type ClientSt0rChannel = 'ticket-rmm-v1' | 'connect';

export interface KeyScopeWarning { scopes: string[]; channels: ClientSt0rChannel[] }

/**
 * The warning for one key, or null. Only a live key (not revoked, not
 * expired) holding a credential-bearing scope, whose business is mapped to
 * ClientSt0r on at least one channel, is warned about.
 */
export function keyScopeWarning(
  key: { scopes: readonly string[]; revokedAt: Date | null; expiresAt: Date | null },
  channels: readonly ClientSt0rChannel[],
  now: number,
): KeyScopeWarning | null {
  if (key.revokedAt || (key.expiresAt && key.expiresAt.getTime() <= now)) return null;
  const scopes = credentialScopesOf(key.scopes);
  if (!scopes.length || !channels.length) return null;
  return { scopes, channels: [...new Set(channels)].sort() };
}
