import { GUARDS_METADATA } from '@nestjs/common/constants';
import { PERMISSIONS_KEY } from './decorators/require-permissions.decorator';
import { IS_PUBLIC_KEY } from './decorators/public.decorator';
import { CAPABILITIES_KEY } from './decorators/require-capability.decorator';
import { PlatformAdminGuard } from './guards/platform-admin.guard';
import { ApiKeyAuthGuard } from '../apikeys/apikey-auth.guard';
import { IntegrationAuthGuard } from '../integration/integration-auth.guard';
import { AUTHORIZED_IN_HANDLER_KEY, type RouteAccessFacts } from './route-access';

/**
 * Reads a route's access declarations from Nest's metadata (0.176, §166),
 * handler over class as Reflector.getAllAndOverride does. Shared by
 * PermissionsGuard on every request and RouteAccessInventory at start-up,
 * so both judge exactly the same facts.
 */
const meta = (key: string, target: object): unknown => Reflect.getMetadata(key, target);
const handlerOverClass = (key: string, cls: object, fn: object): unknown => {
  const h = meta(key, fn);
  return h !== undefined ? h : meta(key, cls);
};
const guardsOf = (target: object): unknown[] => (meta(GUARDS_METADATA, target) as unknown[] | undefined) ?? [];

/** The self-authenticating guard on a route, by identity (a class merely named alike is not it). */
function authGuardOf(cls: object, fn: object): RouteAccessFacts['authGuard'] {
  const all = [...guardsOf(fn), ...guardsOf(cls)];
  if (all.includes(ApiKeyAuthGuard)) return 'api-key';
  if (all.includes(IntegrationAuthGuard)) return 'peer-signature';
  return undefined;
}

export function routeAccessFacts(cls: { name: string }, fn: { name: string }): RouteAccessFacts {
  return {
    controller: cls.name,
    handler: fn.name,
    permissions: handlerOverClass(PERMISSIONS_KEY, cls, fn),
    isPublic: handlerOverClass(IS_PUBLIC_KEY, cls, fn),
    capabilities: handlerOverClass(CAPABILITIES_KEY, cls, fn),
    platformAdminGuard: guardsOf(fn).includes(PlatformAdminGuard) || guardsOf(cls).includes(PlatformAdminGuard),
    inHandler: handlerOverClass(AUTHORIZED_IN_HANDLER_KEY, cls, fn),
    authGuard: authGuardOf(cls, fn),
  };
}
