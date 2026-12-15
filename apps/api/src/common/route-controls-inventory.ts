import { Injectable, Logger, OnApplicationBootstrap } from '@nestjs/common';
import { DiscoveryService } from '@nestjs/core';
import { METHOD_METADATA, PATH_METADATA } from '@nestjs/common/constants';
import { routeAccessFacts } from './route-access-facts';
import { routeAccess } from './route-access';
import { OBJECT_SCOPE_KEY, SIGNED_APPROVAL_KEY, STEP_UP_KEY, routeControlsProblems, routeControlsTally, type AccessSummary, type RouteControlFacts } from './route-controls';

type Ctor = { name: string; prototype: Record<string, unknown> };
const meta = (key: string, target: object): unknown => Reflect.getMetadata(key, target);
const handlerOverClass = (key: string, cls: object, fn: object): unknown => {
  const h = meta(key, fn);
  return h !== undefined ? h : meta(key, cls);
};
const asList = (v: unknown): string[] => (v === undefined ? [] : Array.isArray(v) ? v.map(String) : [String(v)]);

/** The path parameters of a route: every `:name` in the class's and the handler's paths. */
export function pathParamsOf(cls: object, fn: object): string[] {
  const all = [...asList(meta(PATH_METADATA, cls)), ...asList(meta(PATH_METADATA, fn))].join('/');
  return [...new Set([...all.matchAll(/:(\w+)/g)].map((m) => m[1]))];
}

/** One route's control declarations as the rule reads them. */
export function routeControlFacts(cls: { name: string }, fn: { name: string }): RouteControlFacts {
  return {
    controller: cls.name,
    handler: fn.name,
    pathParams: pathParamsOf(cls, fn),
    stepUp: handlerOverClass(STEP_UP_KEY, cls, fn),
    signedApproval: handlerOverClass(SIGNED_APPROVAL_KEY, cls, fn),
    objectScope: handlerOverClass(OBJECT_SCOPE_KEY, cls, fn),
    access: routeAccess(routeAccessFacts(cls, fn)) as AccessSummary,
  };
}

/** Every route of a controller class. */
export function collectRouteControls(ctrl: Ctor): RouteControlFacts[] {
  const proto = ctrl.prototype;
  return Object.getOwnPropertyNames(proto)
    .filter((k) => k !== 'constructor' && typeof proto[k] === 'function' && meta(METHOD_METADATA, proto[k] as object) !== undefined)
    .map((k) => routeControlFacts(ctrl, proto[k] as { name: string }));
}

/**
 * The runtime half of the per-route control declarations (0.203, §196):
 * when the API starts it walks Nest's own controller table and refuses to
 * start if any route does not declare its step-up, signed approval and
 * object scope, or declares them in a way its access does not allow, or a
 * reviewed entry names no route. Whether each declaration matches what the
 * code does is the static half's question (scripts/gen-route-inventory.mjs,
 * CI): this half cannot read the code, only what it says about itself.
 */
@Injectable()
export class RouteControlsInventory implements OnApplicationBootstrap {
  private readonly log = new Logger(RouteControlsInventory.name);
  constructor(private readonly discovery: DiscoveryService) {}

  onApplicationBootstrap(): void {
    const routes = this.discovery.getControllers()
      .map((w) => w.metatype as unknown as Ctor | null)
      .filter((c): c is Ctor => !!c && typeof c === 'function')
      .flatMap(collectRouteControls);
    const problems = routeControlsProblems(routes);
    if (problems.length) {
      throw new Error(`Route control declarations (§196) refused:\n  - ${problems.join('\n  - ')}`);
    }
    const t = routeControlsTally(routes);
    const s = t.scope;
    this.log.log(`Route controls: ${t.routes} routes, every one declared (step-up on ${t.stepUp} routes over ${t.stepUpKeys} keys, signed approval on ${t.signedApproval}; object scope: ${s.endpoint} endpoint, ${s.customer} customer, ${s.user} user, ${s.filtered} filtered, ${s.owner} owner, ${s.peer} peer, ${s.platform} platform, ${s['own-account']} own account, ${s.credential} credential, ${s.none} none)`);
  }
}
