import { Injectable, Logger, OnApplicationBootstrap } from '@nestjs/common';
import { DiscoveryService } from '@nestjs/core';
import { METHOD_METADATA } from '@nestjs/common/constants';
import { routeAccessFacts } from './route-access-facts';
import { routeAccessProblems, routeAccessTally, type RouteAccessFacts } from './route-access';

type Ctor = { name: string; prototype: Record<string, unknown> };

/** Every route of a controller class, as PermissionsGuard reads it. */
export function collectRouteAccess(ctrl: Ctor): RouteAccessFacts[] {
  const proto = ctrl.prototype;
  return Object.getOwnPropertyNames(proto)
    .filter((k) => k !== 'constructor' && typeof proto[k] === 'function' && Reflect.getMetadata(METHOD_METADATA, proto[k] as object) !== undefined)
    .map((k) => routeAccessFacts(ctrl, proto[k] as { name: string }));
}

/**
 * The runtime half of the route access inventory (0.176, §166): when the API
 * starts it walks Nest's own controller table and refuses to start if any
 * route declares no access, or the reviewed in-handler list names a route no
 * controller relies on. PermissionsGuard refuses the same routes on every
 * request; this makes the mistake fail the deploy instead of a user.
 */
@Injectable()
export class RouteAccessInventory implements OnApplicationBootstrap {
  private readonly log = new Logger(RouteAccessInventory.name);
  constructor(private readonly discovery: DiscoveryService) {}

  onApplicationBootstrap(): void {
    const routes = this.discovery.getControllers()
      .map((w) => w.metatype as unknown as Ctor | null)
      .filter((c): c is Ctor => !!c && typeof c === 'function')
      .flatMap(collectRouteAccess);
    const problems = routeAccessProblems(routes);
    if (problems.length) {
      throw new Error(`Route access inventory (§166) refused:\n  - ${problems.join('\n  - ')}`);
    }
    const t = routeAccessTally(routes);
    this.log.log(`Route access inventory: ${routes.length} routes, every one declared (${t.permissions} permissions, ${t.public} public, ${t.capability} capability, ${t['platform-admin-guard']} Platform Admin guard, ${t['in-handler']} reviewed in-handler)`);
  }
}
