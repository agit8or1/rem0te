/**
 * Every route declares its step-up, its signed approval and its object-level
 * scope (0.203, §196, sec.route-inventory-declared-controls). Pure: plain
 * data and functions; the only import is the confirm catalog, itself plain
 * data.
 *
 * §166 made every route declare HOW it is authorized. This adds three more
 * declarations per route, each one required, on the handler or (as a default
 * for every route that declares none) on the class:
 *
 *   - `@StepUp('key', …)` / `@NoStepUp()`: the "confirm it is you" keys the
 *     route may ask for (review.ts assertFresh, StepUpService.assert), each a
 *     catalog key; asked conditionally still counts (a key asked only when a
 *     setting is switched on is declared);
 *   - `@SignedApproval('plan' | 'policy')` / `@NoSignedApproval()`: the route
 *     submits a job plan (ActionsService.createPlan, the signer's submit and
 *     submitRetry) or a patch policy (the signer's submitPolicy) for the
 *     approval signer to sign;
 *   - `@ObjectScope(kind, …)`: how the route keeps to the caller's objects.
 *     The checked kinds are calls or comparisons the static half looks for:
 *     `endpoint` (assertEndpointInScope, assertEndpointCapabilities,
 *     canReachEndpoint, canOnEndpoint), `customer` (assertBusinessInScope),
 *     `user` (assertUserInScope, assertMayManage), `filtered` (a where-clause
 *     from resolveScope, requireScope, businessWhere, endpointVisibilityWhere
 *     or endpointRestrictionWhere), `owner` (a record compared with, or
 *     looked up by, the caller's own business or user id), `peer` (a record
 *     compared with the calling peer's id, §5) and `platform` (Platform Admin
 *     only: asserted on the path, or given by the route's access, §166).
 *     The structural kinds say why a route needs none of those, and are
 *     declared exactly when its access gives them: `own-account` (reviewed
 *     in-handler `own-account`), `credential` (public, and the device
 *     secret, token, signature or sign-in it checks names the object).
 *     `none` is alone, and on a route with a path parameter only when the
 *     route is on OBJECT_SCOPE_NONE_ROUTES below with its reason.
 *
 * Two halves check them. RouteControlsInventory (bootstrap) refuses to start
 * the API when a route lacks a declaration, names an unknown key or kind,
 * declares a structural kind its access does not give, or declares `none`
 * on a parameterised route that is not reviewed, and when a reviewed entry
 * names no such route. scripts/gen-route-inventory.mjs (CI) reads the
 * compiled code and refuses a route whose declarations differ from what its
 * handler reaches (scripts/lib/route-controls-analysis.mjs), apart from the
 * reviewed differences in STATIC_REVIEWED below. The static half is a
 * reading of compiled code and has blind spots; §196 names them.
 */
import { ALWAYS_ASK_KEYS, CONFIRM_KEYS } from '../security-controls/confirm-catalog';

/** Metadata keys of `@StepUp` / `@NoStepUp`, `@SignedApproval` / `@NoSignedApproval`, `@ObjectScope`. */
export const STEP_UP_KEY = 'route:step-up';
export const SIGNED_APPROVAL_KEY = 'route:signed-approval';
export const OBJECT_SCOPE_KEY = 'route:object-scope';

/** Every key a route may declare: the confirm catalog and the always-ask keys. */
export const STEP_UP_CATALOG: ReadonlySet<string> = new Set<string>([...CONFIRM_KEYS, ...ALWAYS_ASK_KEYS]);

export const SIGNED_APPROVAL_KINDS = ['plan', 'policy'] as const;
export type SignedApprovalKind = (typeof SIGNED_APPROVAL_KINDS)[number];

/** Kinds the static half finds in the code (`platform` may also be given by the route's access). */
export const CHECKED_SCOPE_KINDS = ['endpoint', 'customer', 'user', 'filtered', 'owner', 'peer', 'platform'] as const;
/** Kinds that say why none is needed; declared exactly when the route's access gives them. */
export const STRUCTURAL_SCOPE_KINDS = ['own-account', 'credential'] as const;
export const OBJECT_SCOPE_KINDS = [...CHECKED_SCOPE_KINDS, ...STRUCTURAL_SCOPE_KINDS, 'none'] as const;
export type ObjectScopeKind = (typeof OBJECT_SCOPE_KINDS)[number];

/** What §166 decided about the route's access, as far as this rule needs it. */
export type AccessSummary =
  | { form: 'permissions' | 'capability' | 'platform-admin-guard' | 'undeclared' }
  | { form: 'public'; auth: string }
  | { form: 'in-handler'; kind: string };

export interface RouteControlFacts {
  controller: string;
  handler: string;
  /** Path parameter names of the route (`:id` → `id`), class and handler paths together. */
  pathParams: readonly string[];
  /** Handler over class, each undefined when absent. */
  stepUp: unknown;
  signedApproval: unknown;
  objectScope: unknown;
  access: AccessSummary;
}

export interface RouteControls {
  stepUp: string[];
  signedApproval: SignedApprovalKind[];
  objectScope: ObjectScopeKind[];
}

const strings = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === 'string');
const uniq = (v: readonly string[]) => new Set(v).size === v.length;

/** The kinds a route's access gives it: `platform` (which it must then declare), and the structural kinds (exactly). */
export function structuralKindsFor(a: AccessSummary): ObjectScopeKind[] {
  if (a.form === 'platform-admin-guard') return ['platform'];
  if (a.form === 'in-handler' && a.kind === 'platform-admin') return ['platform'];
  if (a.form === 'in-handler' && a.kind === 'own-account') return ['own-account'];
  if (a.form === 'public' && ['device', 'token', 'signature', 'sign-in'].includes(a.auth)) return ['credential'];
  return [];
}

/** A route's declarations, or the reasons they are not acceptable. */
export function routeControls(f: RouteControlFacts): { ok: true; controls: RouteControls } | { ok: false; why: string[] } {
  const name = `${f.controller}.${f.handler}`;
  const why: string[] = [];
  if (f.stepUp === undefined) why.push(`${name} declares no step-up (@StepUp('key') or @NoStepUp())`);
  else if (!strings(f.stepUp) || !uniq(f.stepUp)) why.push(`${name}: @StepUp is malformed`);
  else for (const k of f.stepUp) if (!STEP_UP_CATALOG.has(k)) why.push(`${name}: @StepUp names '${k}', which is not a confirm catalog key`);
  if (f.signedApproval === undefined) why.push(`${name} declares no signed approval (@SignedApproval('plan' | 'policy') or @NoSignedApproval())`);
  else if (!strings(f.signedApproval) || !uniq(f.signedApproval) || f.signedApproval.some((k) => !(SIGNED_APPROVAL_KINDS as readonly string[]).includes(k))) why.push(`${name}: @SignedApproval names an unknown kind`);
  if (f.objectScope === undefined) why.push(`${name} declares no object scope (@ObjectScope(kind, …) or @ObjectScope('none'))`);
  else if (!strings(f.objectScope) || f.objectScope.length === 0 || !uniq(f.objectScope) || f.objectScope.some((k) => !(OBJECT_SCOPE_KINDS as readonly string[]).includes(k))) why.push(`${name}: @ObjectScope names no kind or an unknown one`);
  else {
    const kinds = f.objectScope as ObjectScopeKind[];
    if (kinds.includes('none') && kinds.length > 1) why.push(`${name}: @ObjectScope('none') cannot be combined with another kind`);
    const given = structuralKindsFor(f.access);
    for (const k of kinds) {
      if ((STRUCTURAL_SCOPE_KINDS as readonly string[]).includes(k) && !given.includes(k)) {
        why.push(`${name}: @ObjectScope('${k}') but its access (${describe(f.access)}) does not give it`);
      }
    }
    for (const k of given) {
      if (!kinds.includes(k)) why.push(`${name}: its access (${describe(f.access)}) gives object scope '${k}', which it does not declare`);
    }
    const reviewed = listed(f.controller, f.handler);
    if (kinds.length === 1 && kinds[0] === 'none' && f.pathParams.length > 0 && !reviewed) {
      why.push(`${name} takes :${f.pathParams.join(', :')} but declares @ObjectScope('none') and is not on the reviewed list (OBJECT_SCOPE_NONE_ROUTES)`);
    }
    if (reviewed && !(kinds.length === 1 && kinds[0] === 'none')) why.push(`${name} is on OBJECT_SCOPE_NONE_ROUTES but declares @ObjectScope('${kinds.join("', '")}')`);
  }
  if (why.length) return { ok: false, why };
  return { ok: true, controls: { stepUp: [...(f.stepUp as string[])].sort(), signedApproval: [...(f.signedApproval as SignedApprovalKind[])].sort(), objectScope: [...(f.objectScope as ObjectScopeKind[])].sort() } };
}

const describe = (a: AccessSummary) => (a.form === 'public' ? `public, ${a.auth}` : a.form === 'in-handler' ? `in-handler, ${a.kind}` : a.form);
const listed = (ctrl: string, handler: string): boolean =>
  Object.prototype.hasOwnProperty.call(OBJECT_SCOPE_NONE_ROUTES, ctrl) && OBJECT_SCOPE_NONE_ROUTES[ctrl].routes.includes(handler);

/** Every problem with an inventory of routes: bad declarations, and reviewed entries that name no route or no longer apply. */
export function routeControlsProblems(routes: readonly RouteControlFacts[]): string[] {
  const out: string[] = [];
  const byName = new Map(routes.map((r) => [`${r.controller}.${r.handler}`, r]));
  for (const r of routes) {
    const c = routeControls(r);
    if (!c.ok) out.push(...c.why);
  }
  for (const [ctrl, entry] of Object.entries(OBJECT_SCOPE_NONE_ROUTES)) {
    if (typeof entry.why !== 'string' || entry.why.trim().length < 20) out.push(`${ctrl}: the reviewed object-scope entry needs its reason`);
    for (const h of entry.routes) {
      const r = byName.get(`${ctrl}.${h}`);
      if (!r) out.push(`${ctrl}.${h} is on OBJECT_SCOPE_NONE_ROUTES but no such route exists`);
      else if (r.pathParams.length === 0) out.push(`${ctrl}.${h} is on OBJECT_SCOPE_NONE_ROUTES but takes no path parameter`);
    }
  }
  for (const [name, entry] of Object.entries(STATIC_REVIEWED)) {
    const r = byName.get(name);
    if (typeof entry.why !== 'string' || entry.why.trim().length < 20) out.push(`${name}: the reviewed static difference needs its reason`);
    if (!r) { out.push(`${name} is on STATIC_REVIEWED but no such route exists`); continue; }
    const c = routeControls(r);
    if (!c.ok) continue;
    const declared: Record<StaticControl, readonly string[]> = c.controls;
    for (const ctl of STATIC_CONTROLS) {
      for (const k of entry.unseen?.[ctl] ?? []) if (!declared[ctl].includes(k)) out.push(`${name}: STATIC_REVIEWED says ${ctl} '${k}' happens where the analysis cannot see, but the route does not declare it`);
      for (const k of entry.unreachable?.[ctl] ?? []) if (declared[ctl].includes(k)) out.push(`${name}: STATIC_REVIEWED says ${ctl} '${k}' cannot happen on this route, but the route declares it`);
    }
    if (!entry.unseen && !entry.unreachable) out.push(`${name}: the STATIC_REVIEWED entry names no difference`);
  }
  return [...new Set(out)];
}

/** Counts per control, for the start-up log and the tests. */
export function routeControlsTally(routes: readonly RouteControlFacts[]) {
  const t = { routes: routes.length, stepUp: 0, stepUpKeys: 0, signedApproval: 0, scope: Object.fromEntries(OBJECT_SCOPE_KINDS.map((k) => [k, 0])) as Record<ObjectScopeKind, number> };
  const keys = new Set<string>();
  for (const r of routes) {
    const c = routeControls(r);
    if (!c.ok) continue;
    if (c.controls.stepUp.length) t.stepUp++;
    c.controls.stepUp.forEach((k) => keys.add(k));
    if (c.controls.signedApproval.length) t.signedApproval++;
    for (const k of c.controls.objectScope) t.scope[k]++;
  }
  t.stepUpKeys = keys.size;
  return t;
}

/**
 * Routes with a path parameter that declare @ObjectScope('none'), reviewed
 * (0.203): the parameter names no record the caller could reach outside its
 * scope (a vocabulary word, an operating system, a file of a public
 * download), or the record is not customer data. A route here that comes to
 * declare another kind is refused, so the list stays exact.
 */
export const OBJECT_SCOPE_NONE_ROUTES: Readonly<Record<string, { why: string; routes: readonly string[] }>> = Object.freeze({
  ConnectPublicController: {
    why: '0.271 (§274): the endorsed JWKS of one Connect connection is public keys only, signed by that connection\'s active key (PROTOCOL.md §6.4); the connection id names the document, the source policy admits only that connection\'s peer, and an unknown or revoked id answers like a refused source.',
    routes: ['jwks'],
  },
  AddressProbeController: {
    why: 'The far end of the public address check: the nonce is one this API issued itself, and the answer is only whether it was (a boolean).',
    routes: ['probe'],
  },
  PublicController: {
    why: 'Installers for a computer with no session. :platform picks a script (posixParams, 0.204 §197: linux or macos, else 404; the fleet-wide RustDesk version and its digests); :token is an enrolment token that is used only when its hash matches a usable token (usableToken), and otherwise the generic script is served.',
    routes: ['getWindowsInstallScript', 'getLinuxInstallScript', 'getMacInstallScript', 'getInstallScript', 'posixParams'],
  },
  QuickConnectPublicController: {
    why: ':os picks which public Quick Connect download to serve; it names no record.',
    routes: ['download'],
  },
  SsoAuthController: {
    why: 'A provider\'s private_key_jwt public key set, which the provider fetches without a session: public by design, and nothing secret is served.',
    routes: ['jwks'],
  },
  PublicSupportController: {
    why: 'A business\'s public support intake: the slug is the published address of the form and reveals only the business\'s name; submitting stores a request for that business and nothing is read back.',
    routes: ['intake', 'submit'],
  },
  UpdateMirrorController: {
    why: 'The signed update repository\'s metadata files by name (metadataPath allows only the repository\'s own files, and posixMeta, 0.204 §197, only the POSIX bootstrap\'s own copies of them); the agent and the POSIX bootstrap verify them against their pinned root (§43, §197).',
    routes: ['metadata', 'posixMeta'],
  },
});

export const STATIC_CONTROLS = ['stepUp', 'signedApproval', 'objectScope'] as const;
export type StaticControl = (typeof STATIC_CONTROLS)[number];
type ControlLists = Partial<Record<StaticControl, readonly string[]>>;

/**
 * Differences between a route's declarations and what the static half
 * finds, each one read and accepted (0.203), by `Controller.handler`:
 *
 *   - `unseen`: a control the route has that the analysis cannot see (a
 *     call through a variable or a callback, a service it cannot resolve).
 *     The route must declare it.
 *   - `unreachable`: a control the analysis finds on the route's path that
 *     this route can never trigger, because a branch before it refuses or
 *     skips every caller this route admits. The route must not declare it.
 *
 * Every entry is a claim the analysis cannot check, so each carries the
 * reason a reader can verify in the code.
 */
export const STATIC_REVIEWED: Readonly<Record<string, { why: string; unseen?: ControlLists; unreachable?: ControlLists }>> = Object.freeze({
  'IntegrationActionsController.propose': {
    why: 'A ClientSt0r proposal in direct mode is refused (DIRECT_MODE_PORTAL_ONLY) by assertDirectRequest before it would ask actions.direct: a peer never steps up.',
    unreachable: { stepUp: ['actions.direct'] },
  },
  'IntegrationRevision3Controller.fix': {
    why: 'A ClientSt0r fix request in direct mode is refused (DIRECT_MODE_PORTAL_ONLY) by assertDirectRequest before it would ask actions.direct: a peer never steps up.',
    unreachable: { stepUp: ['actions.direct'] },
  },
  'PublicApiController.mintEnrollment': {
    why: 'EnrollmentService.createClaimToken asks enrollment.create only when auth.via is \'session\'; this route passes { via: \'api-key\' }, and an API key never steps up (§152).',
    unreachable: { stepUp: ['enrollment.create'] },
  },
  'AiSettingsController.addLocalEndpoint': {
    why: '0.263 (§266): `createdById: a.userId` attributes the new listing to the Platform Admin who added it; nothing is read or matched by the caller\'s own id. The class guard admits Platform Admins only.',
    unreachable: { objectScope: ['owner'] },
  },
});
