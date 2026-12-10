import {
  Injectable,
  CanActivate,
  ExecutionContext,
  ForbiddenException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { PERMISSIONS_KEY } from '../decorators/require-permissions.decorator';
import { actorHasPermission } from '../../rbac/permissions.map';
import type { JwtPayload } from '../../auth/strategies/jwt.strategy';
import { routeAccessFacts } from '../route-access-facts';
import { routeAccess } from '../route-access';

/**
 * Evaluates the legacy `resource:action` permissions declared with
 * `@RequirePermissions()` against the three-level model. See
 * rbac/permissions.map.ts for the classification of each permission.
 *
 * This guard answers "may this actor perform this verb at all". It never
 * decides *which* business the verb lands on — handlers must additionally go
 * through AccessControlService.resolveScope().
 *
 * 0.176 (§166, sec.permissions-guard-deny-default): it denies by default. A
 * route with no `@RequirePermissions` passes only when it declares another
 * form of access (common/route-access.ts): `@Public`, a capability,
 * PlatformAdminGuard, or `@AuthorizedInHandler` on the reviewed list. Until
 * 0.176 such a route passed whatever it declared.
 */
@Injectable()
export class PermissionsGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}

  canActivate(context: ExecutionContext): boolean {
    const access = routeAccess(routeAccessFacts(context.getClass(), context.getHandler()));
    if (access.form === 'undeclared') {
      throw new ForbiddenException({
        code: 'ROUTE_ACCESS_UNDECLARED',
        message: 'This route declares no access rule, so it is refused.',
      });
    }
    if (access.form !== 'permissions') return true;

    const required = this.reflector.getAllAndOverride<string[]>(PERMISSIONS_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);

    const request = context.switchToHttp().getRequest();
    const user = request.user as JwtPayload | undefined;

    if (!user) throw new ForbiddenException('Not authenticated');
    if (user.isPlatformAdmin) return true;

    if (!user.roleType) {
      throw new ForbiddenException('No customer context on this account');
    }

    const actor = {
      isPlatformAdmin: false,
      roleType: user.roleType,
      capabilities: user.capabilities ?? null,
      businessId: user.businessId ?? user.customerId ?? null,
    };

    const missing = required.filter((p) => !actorHasPermission(actor, p));
    if (missing.length > 0) {
      throw new ForbiddenException(`Missing permissions: ${missing.join(', ')}`);
    }

    return true;
  }
}
