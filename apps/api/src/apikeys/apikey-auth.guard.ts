import { CanActivate, ExecutionContext, ForbiddenException, Injectable, UnauthorizedException } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { API_SCOPES, ApiKeysService } from './apikeys.service';
import { bearerFrom } from './bearer';
import { MACHINE_KIND, machineUserId, type MachinePrincipal } from './machine-principal';
import { API_IDENTITY_ONLY_KEY, routeAccess } from './route-policy';

// Route-level metadata for scope requirements. Applied via @RequireScopes(...).
export const API_SCOPES_KEY = 'api:scopes';

/**
 * The API-key gate (0.161, §152: a machine principal, deny by default).
 *
 *  1. The route must declare its access: scopes, or the reviewed
 *     identity-only marker (route-policy.ts). An undeclared route is a 403
 *     `ROUTE_NOT_DECLARED` for every key, before the key is even looked up.
 *  2. The key must resolve (not revoked, not expired, its business active,
 *     its creator still an owner there): otherwise 401.
 *  3. The request user is the key, not its creator: `machine` carries the key
 *     id, the business and tenant from the key row, its scopes and, apart,
 *     who created it. No role, never a Platform Admin, never MFA-verified,
 *     no session time (`iat`), so nothing interactive can pass for it.
 *  4. A missing scope is 401, as documented since 0.8.
 */
@Injectable()
export class ApiKeyAuthGuard implements CanActivate {
  constructor(private readonly svc: ApiKeysService, private readonly reflector: Reflector) {}

  async canActivate(ctx: ExecutionContext): Promise<boolean> {
    const handler = ctx.getHandler();
    const cls = ctx.getClass();
    const access = routeAccess({
      controller: cls.name,
      handler: handler.name,
      scopes: this.reflector.getAllAndOverride<string[] | undefined>(API_SCOPES_KEY, [handler, cls]),
      identityOnly: this.reflector.get<unknown>(API_IDENTITY_ONLY_KEY, handler),
    }, API_SCOPES);
    if (access.kind === 'undeclared') {
      throw new ForbiddenException({ code: 'ROUTE_NOT_DECLARED', message: 'This route does not declare what an API key may do on it, so no key may use it.' });
    }

    const req = ctx.switchToHttp().getRequest();
    const auth = (req.headers.authorization || req.headers.Authorization || '') as string;
    const raw = bearerFrom(auth);
    if (!raw) throw new UnauthorizedException('Missing or malformed API key');

    const resolved = await this.svc.resolveBearer(raw);
    if (!resolved) throw new UnauthorizedException('API key invalid, revoked, or expired');

    const machine: MachinePrincipal = {
      kind: MACHINE_KIND,
      keyId: resolved.id,
      businessId: resolved.businessId,
      tenantId: resolved.tenantId,
      scopes: [...resolved.scopes],
      createdById: resolved.createdById,
    };
    req.user = {
      sub: machineUserId(resolved.id),
      email: 'api-key',
      tenantId: resolved.tenantId,
      businessId: resolved.businessId,
      customerId: resolved.businessId,
      roleType: null,
      capabilities: [],
      isPlatformAdmin: false,
      mfaVerified: false,
      machine,
    };

    if (access.kind === 'scopes') {
      const has = new Set(resolved.scopes);
      const missing = access.scopes.filter((s) => !has.has(s));
      if (missing.length > 0) {
        throw new UnauthorizedException(`Missing required scopes: ${missing.join(', ')}`);
      }
    }
    return true;
  }
}
