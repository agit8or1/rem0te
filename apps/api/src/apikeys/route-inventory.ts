import { Injectable, Logger, OnApplicationBootstrap } from '@nestjs/common';
import { DiscoveryService } from '@nestjs/core';
import { GUARDS_METADATA, INTERCEPTORS_METADATA, METHOD_METADATA } from '@nestjs/common/constants';
import { IS_PUBLIC_KEY } from '../common/decorators/public.decorator';
import { API_SCOPES } from './apikeys.service';
import { ApiKeyAuthGuard, API_SCOPES_KEY } from './apikey-auth.guard';
import { MachineContextInterceptor } from './machine-context.interceptor';
import { API_IDENTITY_ONLY_KEY, inventoryProblems, type RouteFacts } from './route-policy';

type Ctor = { name: string; prototype: Record<string, unknown> };
const meta = (key: string, target: object): unknown => Reflect.getMetadata(key, target);
const guardsOf = (target: object): unknown[] => (meta(GUARDS_METADATA, target) as unknown[] | undefined) ?? [];

/** The route handlers of a controller class. */
function handlersOf(ctrl: Ctor): string[] {
  const proto = ctrl.prototype;
  return Object.getOwnPropertyNames(proto)
    .filter((k) => k !== 'constructor' && typeof proto[k] === 'function' && meta(METHOD_METADATA, proto[k] as object) !== undefined);
}

/** Does any part of this controller sit behind ApiKeyAuthGuard? */
export function usesApiKeyGuard(ctrl: Ctor): boolean {
  if (guardsOf(ctrl).includes(ApiKeyAuthGuard)) return true;
  return handlersOf(ctrl).some((h) => guardsOf(ctrl.prototype[h] as object).includes(ApiKeyAuthGuard));
}

/** Every route of a controller, as the policy reads it (handler metadata over the class's). */
export function collectRouteFacts(ctrl: Ctor): RouteFacts[] {
  return handlersOf(ctrl).map((h) => {
    const fn = ctrl.prototype[h] as object;
    return {
      controller: ctrl.name,
      handler: h,
      scopes: (meta(API_SCOPES_KEY, fn) ?? meta(API_SCOPES_KEY, ctrl)) as unknown[] | undefined,
      identityOnly: meta(API_IDENTITY_ONLY_KEY, fn),
    };
  });
}

/** What an API-key controller must also be: @Public (so ApiKeyAuthGuard is the gate) and inside the machine context. */
export function controllerProblems(ctrl: Ctor): string[] {
  const out: string[] = [];
  if (meta(IS_PUBLIC_KEY, ctrl) !== true) out.push(`${ctrl.name} is not @Public(): a key would never reach ApiKeyAuthGuard`);
  if (!guardsOf(ctrl).includes(ApiKeyAuthGuard)) out.push(`${ctrl.name}: ApiKeyAuthGuard must guard the whole class`);
  const ints = (meta(INTERCEPTORS_METADATA, ctrl) as unknown[] | undefined) ?? [];
  if (!ints.includes(MachineContextInterceptor)) out.push(`${ctrl.name} is not @UseInterceptors(MachineContextInterceptor)`);
  return out;
}

/** The whole check over a set of controller classes. */
export function apiKeyInventoryProblems(ctrls: readonly Ctor[]): string[] {
  const keyed = ctrls.filter(usesApiKeyGuard);
  return [
    ...keyed.flatMap(controllerProblems),
    ...inventoryProblems(keyed.flatMap(collectRouteFacts), API_SCOPES),
  ];
}

/**
 * The runtime half of the route inventory (0.161, §152): when the API starts
 * it walks Nest's own controller table and refuses to start if any route a
 * key can reach declares neither scopes nor the reviewed identity-only
 * marker, or an API-key controller is not public, guarded as a whole and in
 * the machine context.
 */
@Injectable()
export class ApiKeyRouteInventory implements OnApplicationBootstrap {
  private readonly log = new Logger(ApiKeyRouteInventory.name);
  constructor(private readonly discovery: DiscoveryService) {}

  onApplicationBootstrap(): void {
    const ctrls = this.discovery.getControllers()
      .map((w) => w.metatype as unknown as Ctor | null)
      .filter((c): c is Ctor => !!c && typeof c === 'function');
    const problems = apiKeyInventoryProblems(ctrls);
    if (problems.length) {
      throw new Error(`API-key route inventory (§152) refused:\n  - ${problems.join('\n  - ')}`);
    }
    const n = ctrls.filter(usesApiKeyGuard).flatMap(collectRouteFacts).length;
    this.log.log(`API-key route inventory: ${n} routes, every one declared`);
  }
}
