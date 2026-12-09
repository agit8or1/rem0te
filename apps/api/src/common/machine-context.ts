import { AsyncLocalStorage } from 'node:async_hooks';
import { ForbiddenException } from '@nestjs/common';
import { MACHINE_REFUSED_CODE, type MachinePrincipal } from '../apikeys/machine-principal';

/**
 * The machine principal of the request being handled, if it was made with an
 * API key (0.161, §152).
 *
 * `MachineContextInterceptor` runs every handler of an API-key controller
 * inside `runAsMachine`, so checks that are handed no actor (assertFresh takes
 * only a method; an audit row only an actor id) can still tell a key from a
 * person. It is the second line: actor-based checks read `actor.machine`
 * first. Nothing else enters the store.
 */
const store = new AsyncLocalStorage<Readonly<MachinePrincipal>>();

export function runAsMachine<T>(m: MachinePrincipal, fn: () => T): T {
  return store.run(Object.freeze({ ...m, scopes: Object.freeze([...m.scopes]) }), fn);
}

export function currentMachine(): Readonly<MachinePrincipal> | null {
  return store.getStore() ?? null;
}

/**
 * Refuse a key at an interactive or privileged check: MFA, fresh
 * authentication, step-up, approval, Platform Admin, owner-only, a session-only
 * route. Always 403 with `MACHINE_CREDENTIAL_REFUSED`, whatever the confirm
 * policy says.
 */
export function refuseMachine(what: string): never {
  throw new ForbiddenException({
    code: MACHINE_REFUSED_CODE,
    message: `An API key cannot satisfy ${what}. This needs a signed-in person.`,
  });
}
