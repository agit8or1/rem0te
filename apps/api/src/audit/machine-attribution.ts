import type { MachinePrincipal } from '../apikeys/machine-principal';

/**
 * The metadata of an audit row written for an API key (0.161, §152). Pure.
 *
 * `principal` is the actor: the key and its business. `apiKeyCreatedById` is
 * the person who created the key, kept apart: accountable, not acting. Both
 * overwrite anything a service put under the same names, so a row can never
 * claim another actor. The rest of the service's metadata is kept as it was.
 */
export function machineAttribution(m: Pick<MachinePrincipal, 'keyId' | 'businessId' | 'createdById'>, meta: Record<string, unknown> | undefined): Record<string, unknown> {
  return {
    ...(meta ?? {}),
    principal: { kind: 'apikey', apiKeyId: m.keyId, businessId: m.businessId },
    apiKeyCreatedById: m.createdById,
  };
}
