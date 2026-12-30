/**
 * Every console route declares how it is authorized (0.176, §166,
 * sec.permissions-guard-deny-default). Pure: no import, no clock, no I/O.
 *
 * Until 0.176 PermissionsGuard allowed any route that declared no
 * `@RequirePermissions`. Now a route must declare exactly how it is
 * authorized, in one of five forms, or it is refused:
 *
 *   - `permissions`: `@RequirePermissions(...)`, evaluated by PermissionsGuard;
 *   - `public`: `@Public()`, and only for a route that authenticates itself
 *     under a known guard (ApiKeyAuthGuard: an API key; IntegrationAuthGuard:
 *     a paired peer's signature) or that is on the reviewed public list
 *     below, under the kind it was reviewed as (a device secret, a one-time
 *     token, a signature, sign-in, or nothing at all). `@Public()` is the one
 *     decorator that takes the session guard away, so it is reviewed too;
 *   - `capability`: `@RequireCapability(...)` with at least one capability,
 *     evaluated by CapabilitiesGuard;
 *   - `platform-admin-guard`: PlatformAdminGuard in `@UseGuards` on the
 *     handler or the class;
 *   - `in-handler`: `@AuthorizedInHandler(kind)` on the handler or the class,
 *     and only for a route on the reviewed list below, under the same kind.
 *
 * The marker is read only when no other form is declared, so a route that
 * gains a capability leaves the list (the inventory then reports the stale
 * entry). PermissionsGuard refuses an undeclared route on every request
 * (`403 ROUTE_ACCESS_UNDECLARED`); RouteAccessInventory refuses to start the
 * API with one; unit-route-access.mjs and §166 check both halves.
 *
 * A new route that is authorized in its handler or service is added to
 * IN_HANDLER_ROUTES by hand, under its controller and with its kind, in the
 * same commit: that line is the review. A new public route is added to
 * PUBLIC_ROUTES the same way.
 */

/** Metadata key of `@AuthorizedInHandler(kind)`. */
export const AUTHORIZED_IN_HANDLER_KEY = 'route:authorized-in-handler';

/**
 * What an in-handler route's own check is:
 *   - `service`: the handler or its service decides who may, and on which
 *     records (resolveScope, endpointVisibilityWhere, a capability check);
 *   - `platform-admin`: the handler or its service asserts Platform Admin
 *     before anything is read or written;
 *   - `own-account`: the route acts only on the signed-in person's own
 *     account (profile, second factor, passkeys, navigation);
 *   - `signed-in`: any signed-in person; it reads nothing scoped to a
 *     customer (a vocabulary, a version, a configured flag, a download).
 */
export const IN_HANDLER_KINDS = ['service', 'platform-admin', 'own-account', 'signed-in'] as const;
export type InHandlerKind = (typeof IN_HANDLER_KINDS)[number];

/**
 * How a public route authenticates itself:
 *   - `api-key`: ApiKeyAuthGuard guards it (an API key with its scopes, §152);
 *   - `peer-signature`: IntegrationAuthGuard guards it (a paired peer's
 *     signed request, §5);
 *   - `device`: the computer's device secret or tray key, checked first;
 *   - `token`: a one-time or bearer secret the route checks by hash (an
 *     invitation, a launcher or grant token, a link, a session cookie on
 *     `/assist`, a push token);
 *   - `signature`: a signature the route verifies (a provider's JWT, a
 *     device's CMS signature);
 *   - `sign-in`: a sign-in step (password, second factor, passkey, SSO);
 *   - `anonymous`: no credential; it serves only what is public by design
 *     (health, the relay's public key, installers, signed metadata).
 */
export const PUBLIC_AUTH_KINDS = ['api-key', 'peer-signature', 'device', 'token', 'signature', 'sign-in', 'anonymous'] as const;
export type PublicAuthKind = (typeof PUBLIC_AUTH_KINDS)[number];
/** The kinds only a guard can give; the reviewed list never names them. */
export const GUARDED_PUBLIC_KINDS: readonly PublicAuthKind[] = Object.freeze(['api-key', 'peer-signature'] as PublicAuthKind[]);

export const ROUTE_ACCESS_FORMS = ['permissions', 'public', 'capability', 'platform-admin-guard', 'in-handler'] as const;
export type RouteAccessForm = (typeof ROUTE_ACCESS_FORMS)[number];

export interface RouteAccessFacts {
  controller: string;
  handler: string;
  /** `@RequirePermissions`, handler over class. */
  permissions: unknown;
  /** `@Public()`, handler over class. */
  isPublic: unknown;
  /** `@RequireCapability`, handler over class. */
  capabilities: unknown;
  /** PlatformAdminGuard in `@UseGuards` on the handler or the class. */
  platformAdminGuard: boolean;
  /**
   * The self-authenticating guard on the handler or the class, by identity:
   * `api-key` for ApiKeyAuthGuard, `peer-signature` for IntegrationAuthGuard,
   * undefined for neither.
   */
  authGuard?: PublicAuthKind;
  /** `@AuthorizedInHandler`, handler over class; undefined when absent. */
  inHandler: unknown;
}

export type RouteAccess =
  | { form: Exclude<RouteAccessForm, 'in-handler' | 'public'> }
  | { form: 'public'; auth: PublicAuthKind }
  | { form: 'in-handler'; kind: InHandlerKind }
  | { form: 'undeclared'; why: string };

const nonEmptyStrings = (v: unknown): boolean => Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === 'string' && x.length > 0);

/** How a route is authorized, or why it is not declared. The first form present wins, in ROUTE_ACCESS_FORMS' order. */
export function routeAccess(f: RouteAccessFacts): RouteAccess {
  const name = `${f.controller}.${f.handler}`;
  if (f.permissions !== undefined) {
    return nonEmptyStrings(f.permissions) ? { form: 'permissions' } : { form: 'undeclared', why: `${name}: @RequirePermissions names no permission` };
  }
  if (f.isPublic === true) return publicAccess(f, name);
  if (f.capabilities !== undefined) {
    return nonEmptyStrings(f.capabilities) ? { form: 'capability' } : { form: 'undeclared', why: `${name}: @RequireCapability names no capability` };
  }
  if (f.platformAdminGuard === true) return { form: 'platform-admin-guard' };
  if (f.inHandler === undefined) return { form: 'undeclared', why: `${name} declares no access (no permission, @Public, capability, PlatformAdminGuard or reviewed @AuthorizedInHandler)` };
  if (typeof f.inHandler !== 'string' || !(IN_HANDLER_KINDS as readonly string[]).includes(f.inHandler)) {
    return { form: 'undeclared', why: `${name}: @AuthorizedInHandler names an unknown kind` };
  }
  const listed = listedIn(IN_HANDLER_ROUTES, f.controller, f.handler);
  if (listed === undefined) return { form: 'undeclared', why: `${name} is @AuthorizedInHandler but not on the reviewed list` };
  if (listed !== f.inHandler) return { form: 'undeclared', why: `${name} is @AuthorizedInHandler('${String(f.inHandler)}') but reviewed as '${listed}'` };
  return { form: 'in-handler', kind: listed };
}

const listedIn = <K extends string>(list: Readonly<Record<string, { routes: Readonly<Record<string, K>> }>>, ctrl: string, handler: string): K | undefined =>
  Object.prototype.hasOwnProperty.call(list, ctrl) && Object.prototype.hasOwnProperty.call(list[ctrl].routes, handler)
    ? list[ctrl].routes[handler] : undefined;

/** A `@Public()` route: a known authenticating guard, else the reviewed public list. */
function publicAccess(f: RouteAccessFacts, name: string): RouteAccess {
  if (f.authGuard !== undefined) {
    return GUARDED_PUBLIC_KINDS.includes(f.authGuard) ? { form: 'public', auth: f.authGuard } : { form: 'undeclared', why: `${name}: an unknown authenticating guard` };
  }
  const listed = listedIn(PUBLIC_ROUTES, f.controller, f.handler);
  if (listed === undefined) return { form: 'undeclared', why: `${name} is @Public but neither guarded by ApiKeyAuthGuard or IntegrationAuthGuard nor on the reviewed public list` };
  if (GUARDED_PUBLIC_KINDS.includes(listed)) return { form: 'undeclared', why: `${name} is reviewed as '${listed}', which only its guard can give` };
  return { form: 'public', auth: listed };
}

/** Every problem with an inventory of routes: undeclared routes, and reviewed entries that no route relies on. */
export function routeAccessProblems(routes: readonly RouteAccessFacts[]): string[] {
  const out: string[] = [];
  const used = new Set<string>();
  const usedPublic = new Set<string>();
  for (const r of routes) {
    const a = routeAccess(r);
    if (a.form === 'undeclared') out.push(a.why);
    else if (a.form === 'in-handler') used.add(`${r.controller}.${r.handler}`);
    else if (a.form === 'public' && r.authGuard === undefined) usedPublic.add(`${r.controller}.${r.handler}`);
  }
  for (const [ctrl, entry] of Object.entries(PUBLIC_ROUTES)) {
    if (typeof entry.why !== 'string' || entry.why.trim().length < 20) out.push(`${ctrl}: the reviewed public entry needs its reason`);
    for (const h of Object.keys(entry.routes)) {
      if (!usedPublic.has(`${ctrl}.${h}`)) out.push(`${ctrl}.${h} is on the reviewed public list but no public route relies on it (gone, renamed, guarded, or no longer @Public)`);
    }
  }
  for (const [ctrl, entry] of Object.entries(IN_HANDLER_ROUTES)) {
    if (typeof entry.why !== 'string' || entry.why.trim().length < 20) out.push(`${ctrl}: the reviewed entry needs its reason`);
    for (const h of Object.keys(entry.routes)) {
      if (!used.has(`${ctrl}.${h}`)) out.push(`${ctrl}.${h} is on the reviewed list but no route relies on it (gone, renamed, or declared another way)`);
    }
  }
  return [...new Set(out)];
}

/** Counts by form, for the start-up log and the tests. */
export function routeAccessTally(routes: readonly RouteAccessFacts[]): Record<RouteAccessForm | 'undeclared', number> {
  const t = { permissions: 0, public: 0, capability: 0, 'platform-admin-guard': 0, 'in-handler': 0, undeclared: 0 };
  for (const r of routes) t[routeAccess(r).form]++;
  return t;
}

/**
 * The reviewed in-handler routes (0.176): every console route whose
 * authorization is its handler's or its service's own check, by controller,
 * with why, and each handler's kind. Built from an inventory of every route
 * in 0.175, each one read; nothing on this list lost or gained access.
 */
export const IN_HANDLER_ROUTES: Readonly<Record<string, { why: string; routes: Readonly<Record<string, InHandlerKind>> }>> = Object.freeze({
  ActionsController: {
    why: 'ActionsService checks the computer\'s scope and the action\'s capability before reading or planning anything (§14).',
    routes: {
      catalog: 'service',
      list: 'service',
      request: 'service',
      get: 'service',
      cancel: 'service',
      reconcile: 'service',
    },
  },
  AdminController: {
    why: 'Each handler asserts Platform Admin before reading or writing platform settings.',
    routes: {
      getStatus: 'platform-admin',
      getPlatformSettings: 'platform-admin',
      updatePlatformSettings: 'platform-admin',
      listUnassigned: 'platform-admin',
    },
  },
  AdoptionController: {
    why: 'AdoptionService and DeploymentKeysService assert Platform Admin on every method (§70).',
    routes: {
      list: 'platform-admin',
      assign: 'platform-admin',
      forget: 'platform-admin',
      mappings: 'platform-admin',
      createMapping: 'platform-admin',
      deleteMapping: 'platform-admin',
      listKeys: 'platform-admin',
      createKey: 'platform-admin',
      revokeKey: 'platform-admin',
    },
  },
  AiController: {
    why: 'status says only whether AI is configured; explain and preview check scope and the entry\'s capability before reading it (§41); policy checks scope on the device before naming its customer\'s AI setting (§266).',
    routes: {
      status: 'signed-in',
      explain: 'service',
      preview: 'service',
      // 0.263 (§266): scope on the device, then its customer's AI setting.
      policy: 'service',
    },
  },
  AlertQualityController: {
    why: 'FalsePositiveService and QualityRulesService check monitoring scope and capability, and approval rules, on every call (§79).',
    routes: {
      fpContext: 'service',
      fpReport: 'service',
      summary: 'service',
      reports: 'service',
      recommendations: 'service',
      dismiss: 'service',
      preview: 'service',
      checks: 'service',
      list: 'service',
      create: 'service',
      get: 'service',
      edit: 'service',
      simulate: 'service',
      approve: 'service',
      reject: 'service',
      rollback: 'service',
    },
  },
  AuditChainController: {
    why: 'The handler admits only a Platform Admin or a staff member holding technicians:manage before the chain is read.',
    routes: {
      status: 'service',
      verify: 'service',
    },
  },
  AuthController: {
    why: 'The caller\'s own session and profile: every handler acts on the signed-in person and nobody else.',
    routes: {
      me: 'own-account',
      profile: 'own-account',
      updateProfile: 'own-account',
      changePassword: 'own-account',
      logout: 'own-account',
      stepUpVerify: 'own-account',
      stepUpStatus: 'own-account',
      passwordPolicy: 'own-account',
    },
  },
  AutomationController: {
    why: 'AutomationService checks scope and capability on every call (§71); preview only renders recurrence words from the request.',
    routes: {
      list: 'service',
      create: 'service',
      preview: 'signed-in',
      detail: 'service',
      pause: 'service',
      resume: 'service',
      revoke: 'service',
    },
  },
  AutoRemediationController: {
    why: '0.266 (§269): AutoRemediationService checks scope and capability on every call: rules through scoped() (View devices, the customer, every named computer), the switch and new rules a Business Owner of that customer or a Platform Admin, an alert\'s attempts through the alert\'s own alertWhere.',
    routes: {
      list: 'service',
      create: 'service',
      setting: 'service',
      forAlert: 'service',
      detail: 'service',
      mode: 'service',
      revoke: 'service',
    },
  },
  BackupsController: {
    why: 'BackupsService.assetWhere scopes every read and the target writes check monitoring:configure (§91).',
    routes: {
      overview: 'service',
      asset: 'service',
      objective: 'service',
      link: 'service',
    },
  },
  BlackoutController: {
    why: 'BlackoutService checks Platform Admin for every customer\'s blackout and editRefusal for a customer\'s own (§111).',
    routes: {
      list: 'service',
      create: 'service',
      end: 'service',
    },
  },
  BusinessesController: {
    why: 'BusinessesService scopes every business to the caller\'s own (resolveScope); the capability catalog is the vocabulary only.',
    routes: {
      capabilityCatalog: 'signed-in',
      list: 'service',
      get: 'service',
      create: 'service',
      update: 'service',
      archive: 'service',
      remove: 'service',
    },
  },
  ChatRecordingController: {
    why: 'Owner or Platform Admin, checked in the service (§55); the platform setting asserts Platform Admin first.',
    routes: {
      get: 'service',
      put: 'service',
      putPlatform: 'platform-admin',
    },
  },
  ClientUpdatesController: {
    why: 'ClientUpdatesService checks scope and the business\'s edit rule on every call (§53).',
    routes: {
      policy: 'service',
      putPolicy: 'service',
      putAgentMode: 'service',
      deleteOverride: 'service',
      computers: 'service',
      deleteGroupPolicy: 'service',
      endpointPolicy: 'service',
    },
  },
  ConfirmPolicyController: {
    why: 'ConfirmPolicyService: reading names the caller\'s own view, and a change is a Platform Admin\'s (§62).',
    routes: {
      get: 'service',
      put: 'service',
    },
  },
  ContainmentController: {
    why: 'ContainmentService checks scope and who may pause or lift before any write (§16).',
    routes: {
      state: 'service',
      banner: 'service',
      set: 'service',
      clear: 'service',
    },
  },
  CustomerReportBrandingController: {
    why: 'CustomerReportBrandingGuard and mayBrandCustomer admit only a Platform Admin or that customer\'s own Business Owner (§127).',
    routes: {
      get: 'service',
      name: 'service',
      logo: 'service',
      removeLogo: 'service',
    },
  },
  DashboardController: {
    why: 'DashboardService reads only through endpointVisibilityWhere for the caller; the platform figures check Platform Admin.',
    routes: {
      overview: 'service',
      getStats: 'service',
      getMap: 'service',
      getPlatformStats: 'service',
    },
  },
  DownloadsController: {
    why: 'The RustDesk client downloads for any signed-in person: public installers and setup text with no customer data.',
    routes: {
      manifest: 'signed-in',
      plain: 'signed-in',
      configured: 'signed-in',
      setupCmd: 'signed-in',
    },
  },
  EffectivePermissionsController: {
    why: 'EffectivePermissionsService admits only who may manage people in that scope before it explains anyone\'s access.',
    routes: {
      people: 'service',
      matrix: 'service',
      explain: 'service',
    },
  },
  EmailRecipientsController: {
    why: 'EmailService checks the recipient list\'s scope on every call (§42); status says only whether mail is configured.',
    routes: {
      status: 'signed-in',
      list: 'service',
      add: 'service',
      resend: 'service',
      remove: 'service',
    },
  },
  EndpointsController: {
    why: 'EndpointsService and authorizeConnect decide the computer and the connection for the caller (§70, §83).',
    routes: {
      mine: 'service',
      connect: 'service',
      connectScript: 'service',
    },
  },
  InstallDetectController: {
    why: 'InstallDetectService reads a computer only through assertEndpointInScope and its capability.',
    routes: {
      device: 'service',
    },
  },
  IntegrationLaunchController: {
    why: 'IntegrationLaunchService reads a launch only as its own requester, scoped, and connects to nothing.',
    routes: {
      get: 'service',
      open: 'service',
    },
  },
  IntegrationStatusController: {
    why: 'Says only whether a ClientSt0r peer file is configured: no peer, key or customer data.',
    routes: {
      status: 'signed-in',
    },
  },
  LinuxUpdatesController: {
    why: '0.258 (§260): LinuxUpdatesService checks scope and capability on every call: assertEndpointInScope and computers:view to read, actions:request on the device to request, approver reach over the whole customer (never one\'s own request) to decide, revoke or change the rules, computers:edit to forget a pinned key; the rule templates are a vocabulary (signed-in).',
    routes: {
      endpoint: 'service',
      forgetKey: 'service',
      pending: 'service',
      templates: 'signed-in',
      rules: 'service',
      setRules: 'service',
      decide: 'service',
      revoke: 'service',
    },
  },
  LinuxPackagesController: {
    why: '0.259 (§261): LinuxPackagesService checks scope on every call (assertEndpointInScope with computers:view, a transaction through its device, a customer through assertBusinessInScope and the visible devices), and every request is a plan made by ActionsService.createPlan, which decides access level, containment, worker readiness and one-at-a-time per device.',
    routes: {
      endpoint: 'service',
      history: 'service',
      scan: 'service',
      refresh: 'service',
      preview: 'service',
      previewMany: 'service',
      forCustomer: 'service',
      get: 'service',
      install: 'service',
      download: 'service',
      verify: 'service',
      retry: 'service',
      // 0.315.0 (pm.linux-new-package-install, §324): LinuxSoftwareService checks scope (assertEndpointInScope, computers:view) and the request is a plan createPlan makes.
      software: 'service',
    },
  },
  LinuxMaintenanceController: {
    why: '0.260 (§262): LinuxMaintenanceService checks scope and capability on every call: assertBusinessInScope and computers:view to read a customer\'s policies and calendar (the devices this person sees), assertEndpointInScope and computers:view to read one device, the Linux approvers\' reach (LinuxUpdatesService.approverRefusal) to create, change or delete a policy, set the customer\'s time zone or assign; the templates are a vocabulary (signed-in). 0.304: sign (send the schedule to the approval signer) needs the same approvers\' reach.',
    routes: {
      templates: 'signed-in',
      list: 'service',
      create: 'service',
      update: 'service',
      sign: 'service',
      remove: 'service',
      timezone: 'service',
      assign: 'service',
      unassign: 'service',
      calendar: 'service',
      device: 'service',
    },
  },
  ProxmoxController: {
    why: '0.275 (§278–§280): ProxmoxService and PveRolloutService check scope on every call: a cluster through the node devices this person sees (endpointVisibilityWhere), a guest through the device of the node it is on (assertEndpointInScope with computers:view), a customer through assertBusinessInScope; every request (discover, a container\'s scan, preview, install or restart) is a plan made by ActionsService.createPlan, which decides access level, containment, worker readiness and one at a time per device; starting, resuming or canceling a rolling maintenance and linking a container need the Linux approvers\' reach over the customer (LinuxUpdatesService.approverRefusal).',
    routes: {
      clusters: 'service',
      cluster: 'service',
      discover: 'service',
      createRollout: 'service',
      rollout: 'service',
      advance: 'service',
      resume: 'service',
      cancel: 'service',
      guest: 'service',
      ctScan: 'service',
      ctPreview: 'service',
      ctRestart: 'service',
      link: 'service',
      ctInstall: 'service',
      // 0.276 (§281, §282): the cluster's backup policy (the Linux approvers' reach, audited) and a snapshot of a
      // guest (a plan through ActionsService.createPlan for the node that hosts it, computers:view on that node).
      backupPolicy: 'service',
      snapshot: 'service',
      // 0.311 (§317): a container's rule and window (the Linux approvers' reach over its customer, a guest seen through its node; audited).
      ctPolicy: 'service',
    },
  },
  LinuxOverviewController: {
    why: '0.277 (§283): LinuxOverviewService.scope decides every read as the device list does: computers:view, the business (a Platform Admin names any or none; anyone else only their own, another a 404), endpointVisibilityWhere and the technician\'s per-capability restriction; a cluster counts through a visible node, a deployment when every computer it names is visible, a notice about a computer when that computer is. The report is audited (REPORT_EXPORTED, logOrFail) before it is sent.',
    routes: { summary: 'service', calendar: 'service', notices: 'service', report: 'service' },
  },
  // 0.261's controller was named LinuxMaintenanceController too; renamed LinuxRolloutController at integration
  // (two keys of one name in this object: the later silently replaced 0.260's entry).
  LinuxRolloutController: {
    why: '0.261 (§263): LinuxRebootService and LinuxRingsService check scope on every call: the customer in scope (and only the devices this person sees) to read the reboot policy, the reboots and the Linux deployments; approver reach over the whole customer (LinuxUpdatesService.approverRefusal) to change the reboot policy, record a failed reboot\'s recovery, create, advance, pause or resume a Linux deployment, every one of whose devices must be in scope. None requests a plan.',
    routes: {
      policy: 'service',
      setPolicy: 'service',
      rebootList: 'service',
      resolve: 'service',
      deployments: 'service',
      create: 'service',
      deployment: 'service',
      advance: 'service',
      pause: 'service',
      resume: 'service',
      cancel: 'service',
    },
  },
  KbHoldController: {
    why: 'KbHoldService checks scope, capability and the step-up on every call.',
    routes: {
      list: 'service',
      affected: 'service',
      create: 'service',
      end: 'service',
    },
  },
  LauncherController: {
    why: 'LauncherService authorizes the connection (authorizeConnect) before a token is issued (§155).',
    routes: {
      issueToken: 'service',
    },
  },
  MfaController: {
    why: 'The caller\'s own second factor: every handler acts on the signed-in person only.',
    routes: {
      status: 'own-account',
      setupTotp: 'own-account',
      confirmTotp: 'own-account',
      verifyRecovery: 'own-account',
      disableTotp: 'own-account',
    },
  },
  NetworkMonitorsController: {
    why: '0.270 (§273, mon.snmp-network): NetworkMonitorsService checks scope on every call: reading a customer\'s network monitors needs monitoring:configure for it or its alerts over the whole customer (MonitoringAdminService.assertConfigure / alertScope); every change needs assertConfigure for the monitor\'s own customer, and an agent check also computers:connect on its computer (assertEndpointCapabilities, canReachEndpoint); the server probe allowlist is Platform Admin only (assertPlatformAdmin). None reaches a computer or requests a plan.',
    routes: {
      list: 'service',
      settings: 'platform-admin',
      setSettings: 'platform-admin',
      create: 'service',
      update: 'service',
      remove: 'service',
      check: 'service',
    },
  },
  MonitoringController: {
    why: 'MonitoringAdminService checks scope and the monitoring capabilities (alertWhere, assertConfigure) on every call (§17).',
    routes: {
      summary: 'service',
      alerts: 'service',
      alert: 'service',
      ack: 'service',
      resolve: 'service',
      clear: 'service',
      rules: 'service',
      createRule: 'service',
      recommended: 'service',
      template: 'service',
      previewProfile: 'service',
      addProfile: 'service',
      updateRule: 'service',
      deleteRule: 'service',
      suppressions: 'service',
      suppress: 'service',
      revoke: 'service',
      policy: 'service',
      putPolicy: 'service',
      ticketPolicy: 'service',
      putTicketPolicy: 'service',
      removeTicketPolicy: 'service',
      endpoint: 'service',
      // 0.274 (§277): ClientSt0r tickets correlated over Agit8or Connect, only on alerts alertWhere lets this person see.
      connectTickets: 'service',
    },
  },
  NavigationController: {
    why: 'The caller\'s own navigation rows only, named by actor.userId on every call (§96).',
    routes: {
      view: 'own-account',
      preferences: 'own-account',
      addFavorite: 'own-account',
      removeFavorite: 'own-account',
      recent: 'own-account',
    },
  },
  OffboardingController: {
    why: 'OffboardingService checks who may manage the person (Platform Admin, the business\'s owner, technicians:manage) before any read or write.',
    routes: {
      preview: 'service',
      list: 'service',
      get: 'service',
      execute: 'service',
    },
  },
  OnboardingController: {
    why: 'OnboardingService checks scope on every call; skip, dismiss and reset write only that business\'s own progress.',
    routes: {
      list: 'service',
      status: 'service',
      skip: 'service',
      dismiss: 'service',
      reset: 'service',
    },
  },
  PasskeysController: {
    why: 'The caller\'s own passkeys and step-up: every handler acts on the signed-in person only.',
    routes: {
      list: 'own-account',
      registerOptions: 'own-account',
      register: 'own-account',
      remove: 'own-account',
      stepUpOptions: 'own-account',
      stepUpVerify: 'own-account',
    },
  },
  PatchingController: {
    why: 'PatchingService, PatchPolicyService and PatchSeriesService check scope and capability on every call (§15, §63); windowPreview only renders the window it is sent.',
    routes: {
      endpoint: 'service',
      install: 'service',
      preflight: 'service',
      listPolicies: 'service',
      createPolicy: 'service',
      // 0.245 (§242): feature upgrade policies, through PatchPolicyService (admit's scope and access checks; the eligibility read through endpointVisibilityWhere).
      listFeatureUpgrades: 'service',
      featureEligibility: 'service',
      createFeatureUpgrade: 'service',
      windowPreview: 'signed-in',
      getPolicy: 'service',
      revokePolicy: 'service',
      // 0.253 (§254): the notice setting through PatchPolicyService (scoped(), mayManage); a device's notices through UserNoticeService (assertEndpointInScope).
      setUserNotice: 'service',
      endpointNotices: 'service',
      endpointPolicy: 'service',
      setEndpointPolicy: 'service',
      listSeries: 'service',
      createSeries: 'service',
      retireSeries: 'service',
      references: 'service',
      candidates: 'service',
      list: 'service',
      create: 'service',
      get: 'service',
      requestRing: 'service',
      pause: 'service',
      resume: 'service',
      cancel: 'service',
    },
  },
  PendingApprovalsController: {
    why: 'Counts only what the caller may already read, through each record\'s own rule (§96).',
    routes: {
      pending: 'service',
    },
  },
  PolicyExpiryController: {
    why: 'PolicyExpiryService admits only a Platform Admin or that customer\'s own Business Owner (mayReview) to list or record a review; the review then asks policy.neverexpire (§178).',
    routes: {
      list: 'service',
      reviewed: 'service',
    },
  },
  PsaConnectorsController: {
    why: 'PsaService checks scope and who may configure a connector, and the step-up, on every call (§41).',
    routes: {
      get: 'service',
      put: 'service',
      remove: 'service',
    },
  },
  PsaTicketsController: {
    why: 'PsaService checks scope, tickets:create and the entry\'s own capability before reading or sending (§41).',
    routes: {
      status: 'service',
      draft: 'service',
      create: 'service',
    },
  },
  PublicAddressController: {
    why: 'Each handler asserts Platform Admin first (§84).',
    routes: {
      get: 'platform-admin',
      check: 'platform-admin',
      set: 'platform-admin',
    },
  },
  QuickConnectController: {
    why: 'QuickConnectService decides from the caller\'s own access; nothing is read for anyone else.',
    routes: {
      status: 'service',
    },
  },
  RemoteAccessController: {
    why: 'RemoteAccessPolicyService checks scope and who may manage remote access on every call.',
    routes: {
      overview: 'service',
      set: 'service',
      remove: 'service',
    },
  },
  ReportSchedulesController: {
    why: 'ReportSchedulesService checks the report\'s capability and the schedule\'s scope on every call (§42, §127).',
    routes: {
      list: 'service',
      deliveries: 'service',
      create: 'service',
      update: 'service',
      remove: 'service',
    },
  },
  RestartWindowsController: {
    why: 'RestartWindowsService checks scope and editRefusal on every call (§73).',
    routes: {
      business: 'service',
      setBusiness: 'service',
      clearBusiness: 'service',
      setGroup: 'service',
      clearGroup: 'service',
      computer: 'service',
      setComputer: 'service',
      clearComputer: 'service',
      bulk: 'service',
    },
  },
  RetentionController: {
    why: 'The handler asserts Platform Admin first (§33).',
    routes: {
      status: 'platform-admin',
    },
  },
  SavedFiltersController: {
    why: 'SavedFiltersService checks the report\'s capability and the customer scope on every call (§164).',
    routes: {
      list: 'service',
      create: 'service',
      remove: 'service',
    },
  },
  ScriptLibraryController: {
    why: 'The library\'s access rules (libraryWhere, viewOf, the review rules) are checked on every call (§39).',
    routes: {
      list: 'service',
      create: 'service',
      get: 'service',
      diff: 'service',
      newVersion: 'service',
      version: 'service',
      submit: 'service',
      withdraw: 'service',
      review: 'service',
      // 0.197 (§187): delete and resolve a flag check isPlatformAdmin in the service; flag checks the script is visible (load).
      remove: 'service',
      flag: 'service',
      resolveFlag: 'service',
    },
  },
  ScriptRunController: {
    why: 'ScriptRunService checks scope and the run capability before proposing or reading (§39).',
    routes: {
      readiness: 'service',
      propose: 'service',
      revoke: 'service',
      run: 'service',
      // 0.213 (§208): the attestation routes load the version through the library's visibility and check the review right,
      // SAME_PERSON and the passkey; orphans and revokeOrphan check isPlatformAdmin in the service.
      startAttestation: 'service',
      recordAttestation: 'service',
      orphans: 'service',
      revokeOrphan: 'service',
    },
  },
  SearchController: {
    why: 'Every group is read through its record\'s own rule for the caller (§96).',
    routes: {
      search: 'service',
    },
  },
  SecurityController: {
    why: 'Each handler asserts Platform Admin first (§84).',
    routes: {
      posture: 'platform-admin',
      acceptances: 'platform-admin',
      acceptFinding: 'platform-admin',
      unacceptFinding: 'platform-admin',
      getConfig: 'platform-admin',
      updateConfig: 'platform-admin',
      getFail2ban: 'platform-admin',
      banIp: 'platform-admin',
      unbanIp: 'platform-admin',
      getIgnoreList: 'platform-admin',
      addIgnoreIp: 'platform-admin',
      removeIgnoreIp: 'platform-admin',
      getJailConfig: 'platform-admin',
      updateJailConfig: 'platform-admin',
      installFail2ban: 'platform-admin',
      getOsUpdates: 'platform-admin',
      runOsUpdate: 'platform-admin',
      getOsUpdateStatus: 'platform-admin',
      dependencyAudit: 'platform-admin',
      getTls: 'platform-admin',
    },
  },
  SecurityControlsController: {
    why: 'SecurityControls services check scope, the manage rules and the step-up on every call.',
    routes: {
      catalog: 'service',
      presets: 'service',
      clone: 'service',
      preview: 'service',
      updatePreset: 'service',
      reset: 'service',
      deletePreset: 'service',
      getPolicy: 'service',
      setPolicy: 'service',
      setBusinessPolicy: 'service',
      inspect: 'service',
      upgradePreview: 'service',
      trustChanges: 'service',
      decideTrust: 'service',
      requestTemporary: 'service',
      listTemporary: 'service',
      decideTemporary: 'service',
      activate: 'service',
      revokeTemporary: 'service',
      deviceClass: 'service',
      acceptDeviceClassSuggestion: 'service',
      managed: 'service',
      pauses: 'service',
      clearPause: 'service',
      exceptions: 'service',
      requestException: 'service',
      decideException: 'service',
      revokeException: 'service',
      alerts: 'service',
      suppress: 'service',
      unsuppress: 'service',
    },
  },
  SessionRecordingSettingsController: {
    why: '0.262 (§265): SessionRecordingsService reads the setting in the caller\'s own business (resolveScope); a customer\'s own setting is changed only by its Business Owner or the MSP (requireScope, then the owner check), and the MSP\'s default only by a Platform Admin (assertPlatformAdmin).',
    routes: {
      get: 'service',
      put: 'service',
      putDefault: 'platform-admin',
    },
  },
  SsoAdminController: {
    why: 'SsoService asserts Platform Admin (listProviders) before every change (§72).',
    routes: {
      list: 'service',
      create: 'service',
      update: 'service',
      remove: 'service',
      clientKey: 'service',
      test: 'service',
      addMapping: 'service',
      removeMapping: 'service',
    },
  },
  SsoAuthController: {
    why: 'The caller\'s own SSO links and step-up only (§72).',
    routes: {
      link: 'own-account',
      stepUpOptions: 'own-account',
      stepUpStart: 'own-account',
      mode: 'own-account',
      identities: 'own-account',
      unlink: 'own-account',
    },
  },
  SsoIdentityController: {
    why: 'SsoIdentityService asserts Platform Admin before every read and change (§72).',
    routes: {
      suggestions: 'service',
      confirm: 'service',
      dismiss: 'service',
      enforcement: 'service',
      setMode: 'service',
      breakGlass: 'service',
    },
  },
  SupportRequestsController: {
    why: 'SupportRequestsService checks scope and who may set the intake on every call (§55).',
    routes: {
      getIntake: 'service',
      setIntake: 'service',
      submit: 'service',
    },
  },
  TasksController: {
    why: 'TasksService reads only through endpointVisibilityWhere for the caller (§65).',
    routes: {
      list: 'service',
      mine: 'service',
      endpoint: 'service',
    },
  },
  TechniciansController: {
    why: 'TechniciansService checks technicians:manage or the person\'s own access on every call; vocabulary is the capability list only.',
    routes: {
      vocabulary: 'signed-in',
      mine: 'service',
      overview: 'service',
      requestAccess: 'service',
      approvals: 'service',
      decide: 'service',
      setApprovalRequired: 'service',
      people: 'service',
      effective: 'service',
      setPlatformPermissions: 'service',
      listAssignments: 'service',
      createAssignment: 'service',
      revokeAssignment: 'service',
      groups: 'service',
      createGroup: 'service',
      updateGroup: 'service',
      deleteGroup: 'service',
      addMember: 'service',
      removeMember: 'service',
    },
  },
  TemplatePreviewController: {
    why: 'TemplatePreviewService and AutomationService.previewRun read only within the caller\'s own scope and capabilities.',
    routes: {
      template: 'service',
      schedule: 'service',
    },
  },
  TenantsController: {
    why: 'Each handler asserts Platform Admin first.',
    routes: {
      findAll: 'platform-admin',
      findOne: 'platform-admin',
      update: 'platform-admin',
      updateBranding: 'platform-admin',
      updateSettings: 'platform-admin',
    },
  },
  TicketSubjectLinksController: {
    why: 'TicketSubjectLinksService checks scope, tickets:create and the ticket before a link (§163).',
    routes: {
      list: 'service',
      link: 'service',
      unlink: 'service',
    },
  },
  UpdateController: {
    why: 'Each handler asserts Platform Admin first; app-version is the version banner, and progress only answers 410.',
    routes: {
      appVersion: 'signed-in',
      getVersion: 'platform-admin',
      checkUpdate: 'platform-admin',
      versions: 'platform-admin',
      getChangelog: 'platform-admin',
      panelUpdateRemoved: 'signed-in',
      rustdeskServerStatus: 'platform-admin',
      updateRustdeskServer: 'platform-admin',
      rustdeskStatus: 'platform-admin',
      requestRustdeskUpdate: 'platform-admin',
      cancelRustdeskUpdate: 'platform-admin',
    },
  },
  UpdateTrustController: {
    why: 'Each handler asserts Platform Admin first (§43).',
    routes: {
      get: 'platform-admin',
      // 0.202 (§194): the fleet notice's count; asserts Platform Admin first, like get.
      standardAgents: 'platform-admin',
      setMode: 'platform-admin',
    },
  },
  UsersController: {
    why: 'UsersService scopes people to the caller\'s business and checks Platform Admin for platform roles; me/mfa-status is the caller\'s own.',
    routes: {
      myMfaStatus: 'own-account',
      listPlatformAdmins: 'service',
      find: 'service',
      setPlatformAdmin: 'service',
      // 0.323 (§343): UsersService.setUsername asserts Platform Admin first, after the step-up.
      setUsername: 'service',
    },
  },
});

/**
 * The reviewed public routes (0.176): every `@Public()` route that no
 * authenticating guard covers, by controller, with why, and how each handler
 * authenticates itself. PublicApiController (ApiKeyAuthGuard, §152) and the
 * ClientSt0r controllers (IntegrationAuthGuard) are judged by their guard and
 * are not listed. Built from every `@Public()` in 0.175, each one read.
 */
export const PUBLIC_ROUTES: Readonly<Record<string, { why: string; routes: Readonly<Record<string, PublicAuthKind>> }>> = Object.freeze({
  AddressProbeController: {
    why: 'Answers only whether a random nonce this server issued a moment ago came back (§84); it reads nothing else.',
    routes: { probe: 'anonymous' },
  },
  AndroidSignupCallbackController: {
    why: 'Google\'s redirect: the sign-up state is claimed by one conditional update on its SHA-256 before anything is read (§94).',
    routes: { callback: 'token' },
  },
  AppleDeviceController: {
    why: 'Check-in and the command channel verify the device\'s CMS signature first (§93); enrol claims a one-time link by its SHA-256.',
    routes: { checkin: 'signature', server: 'signature', enroll: 'token' },
  },
  AssistController: {
    why: 'The /assist chat page: open consumes the tray\'s one-time code; the page and its two files are static; every other route needs the HttpOnly cookie on /assist (§55).',
    routes: {
      open: 'token',
      page: 'anonymous',
      script: 'anonymous',
      style: 'anonymous',
      state: 'token',
      start: 'token',
      send: 'token',
      upload: 'token',
      attachment: 'token',
      receipts: 'token',
      end: 'token',
    },
  },
  AuthController: {
    why: 'Sign-in: the password, then the second factor on the pre-MFA token (§2), or enrolling the first authenticator on the enrolment token, which is never a session (§168).',
    routes: { login: 'sign-in', verifyMfa: 'sign-in', enrolStatus: 'sign-in', enrolSetup: 'sign-in', enrolConfirm: 'sign-in' },
  },
  BackupPushController: {
    why: 'The St0r push: the connection\'s token is compared by SHA-256 with timingSafeEqual, and the business is the token\'s (§91).',
    routes: { push: 'token' },
  },
  DiagnosticsController: {
    why: 'The technician helper\'s report carries the one-time token the console issued; an unknown token is refused.',
    routes: { submit: 'token' },
  },
  EmailRecipientsController: {
    why: 'A recipient confirms a mailbox with the single-use token mailed to it, consumed conditionally (§42).',
    routes: { verify: 'token' },
  },
  EndpointsController: {
    why: 'A connection grant is redeemed by its token, hashed and single-use.',
    routes: { redeemGrant: 'token' },
  },
  EnrollmentController: {
    why: 'Agents: the claim takes an enrolment token or deployment key by hash; every other route checks the device secret first (§3, §64).',
    routes: {
      claimEndpoint: 'token',
      heartbeat: 'device',
      commandResult: 'device',
      monitorReport: 'device',
      diagnosticResult: 'device',
      confirmRotation: 'device',
      rotateSecret: 'device',
      rotateSecretConfirm: 'device',
      chatPoll: 'device',
      chatReply: 'device',
      // 0.256 (§258): the Linux management worker's poll, by the same device secret.
      workerPoll: 'device',
      // 0.240 (§236): the signed Windows agent's last report after `uninstall`.
      agentRemoved: 'device',
      // 0.316 (§327): a collected event log batch, by the same device secret.
      eventCollect: 'device',
    },
  },
  HealthController: {
    why: 'Up or down for an outside monitor; detail only with HEALTH_TOKEN, compared in constant time.',
    routes: { health: 'anonymous' },
  },
  InviteAcceptController: {
    why: 'Accepting an invitation: every step names the invitation\'s single-use token, checked by hash.',
    routes: { accept: 'token', setup: 'token', confirm: 'token' },
  },
  LauncherController: {
    why: 'The launcher redeems its token: hashed, short-lived, consumed atomically (§155). Its reports carry the report credential that redemption handed out: hashed, five minutes, bound to the token\'s one session (§195).',
    routes: { validateToken: 'token', report: 'token' },
  },
  MsaAgentController: {
    why: 'The Managed Secure Access poll and report call authenticateDevice before reading anything (§81, §82).',
    routes: { poll: 'device', report: 'device' },
  },
  PasskeysController: {
    why: 'Passkey sign-in: the options carry a single-use challenge, and the assertion is verified against it.',
    routes: { loginOptions: 'sign-in', login: 'sign-in' },
  },
  PublicController: {
    why: 'What a computer with no session needs to install: the relay\'s host and public key, the installers and the tray build. An enrolment token, when given, is checked by hash and only then written into a script; a nonce changes only what one dispatch was handed.',
    routes: {
      getRustdeskConfig: 'anonymous',
      getWindowsInstallScript: 'anonymous',
      getLinuxInstallScript: 'anonymous',
      getMacInstallScript: 'anonymous',
      windowsParams: 'anonymous',
      trayDownload: 'anonymous',
      windowsMsi: 'anonymous',
      getInstallScript: 'anonymous',
      // 0.204 (§197): the verified Linux and macOS install — the signed bootstrap, data-only parameters, and the public pins.
      posixBootstrap: 'anonymous',
      posixParams: 'anonymous',
      posixInfo: 'anonymous',
      // 0.209 (§204): the verified Windows first install — the signed bootstrap the console's command pins.
      windowsBootstrap: 'anonymous',
    },
  },
  PublicSupportController: {
    why: 'A business\'s public support intake (rate-limited) and a request\'s status and cancel by its own token (§55).',
    routes: { intake: 'anonymous', submit: 'anonymous', status: 'token', cancel: 'token' },
  },
  PublicSupportInvitationsController: {
    why: 'A support invitation by its own token: 256 bits, looked up by SHA-256 and compared in constant time, single use, expiring, rate-limited; every refusal is one 410 (§237).',
    routes: { open: 'token', accept: 'token' },
  },
  ConnectPublicController: {
    why: '0.271 (§274): the Agit8or Connect protocol surface, 404 unless AGIT8OR_CONNECT=on, every route behind the two-layer source policy first. Discovery, health, the JWKS (public keys) and the Quick Connect entry point (a 303 to the signed-in review page) are public by design; pairing checks a peppered single-use code; the pairing status, the Quick Connect exchange, the token endpoint, the resources and events each verify an Ed25519 signature (a pairing poll, PKCE with a DPoP-bound exchange, a private_key_jwt assertion with DPoP, a DPoP-bound access token, a signed event). 0.273 (§276): the customer directory is a resource like capabilities (a DPoP-bound access token with customers:discover, the explicit selection only).',
    routes: { discovery: 'anonymous', qcAuthorize: 'anonymous', health: 'anonymous', jwks: 'anonymous', pairing: 'token', pairingStatus: 'signature', qcExchange: 'signature', token: 'signature', capabilities: 'signature', test: 'signature', probe: 'signature', events: 'signature', customerDirectory: 'signature' },
  },
  QuickConnectPublicController: {
    why: 'Quick Connect\'s public page: the branding and the downloads, only when a Platform Admin switched it on.',
    routes: { info: 'anonymous', download: 'anonymous' },
  },
  RemoteAgentController: {
    why: 'The terminal and file worker checks the device secret first on every route (§87, §88).',
    routes: { poll: 'device', output: 'device', filePull: 'device', fileBegin: 'device', filePush: 'device', fileFinish: 'device' },
  },
  RevocationRelayController: {
    why: 'Relays the approval signer\'s signed revocation statement, which the agent verifies itself (§52).',
    routes: { revocations: 'anonymous' },
  },
  SessionRecordingDeviceController: {
    why: '0.262 (§265): the signed agent\'s session recording: the device secret authenticates a computer on the signed channel, the start statement must name it, and every segment and the end must verify under the key its recording started with, for a recording of that computer.',
    routes: { start: 'device', segment: 'device', end: 'device' },
  },
  SessionsController: {
    why: 'The Connect script\'s telemetry carries the session\'s own token; an unknown token records nothing.',
    routes: { telemetry: 'token' },
  },
  SsoAuthController: {
    why: 'SSO sign-in: the providers list and the JWKS are public, start and callback are the sign-in (state, nonce, PKCE), and back-channel logout verifies the provider\'s signature first (§72).',
    routes: { providers: 'anonymous', start: 'sign-in', callback: 'sign-in', backchannel: 'signature', jwks: 'anonymous' },
  },
  LinuxUpdatesDeviceController: {
    why: '0.258 (§260): the Linux management worker\'s signed scan statement; the device secret authenticates the computer and the statement must name it and verify under the key pinned for its enrolment identity.',
    routes: { scan: 'device' },
  },
  LinuxRebootDeviceController: {
    why: '0.261 (§263): the Linux management worker\'s signed check after a reboot it scheduled; the device secret authenticates the computer, and the check must name it and verify under the key pinned for its enrolment identity (the scan\'s).',
    routes: { rebootCheck: 'device' },
  },
  ProxmoxDeviceController: {
    why: '0.275 (§278, §280): a Proxmox VE node\'s signed discovery and a container\'s signed scan from its node; the device secret authenticates the computer and the statement must name it and verify under the key pinned for its enrolment identity (its first signed Linux scan\'s), under its own prefix.',
    routes: { discovery: 'device', ctScan: 'device' },
  },
  TrayDeviceController: {
    why: 'The tray: pairing needs the device secret, every other route the tray key (§55); 0.253 (§254) notice is the person\'s answer to a patch notice, decided by the API.',
    routes: { pair: 'device', status: 'device', chatCode: 'device', supportRequest: 'device', selfHelpBegin: 'device', selfHelpResult: 'device', notice: 'device' },
  },
  UpdateMirrorController: {
    why: 'The signed update repository\'s metadata and targets, which the agent verifies against its pinned root (§43, §56); and (0.204, §197) the same metadata as canonical bytes and signature lines, which the Linux and macOS bootstrap verifies against the root it pinned.',
    routes: { metadata: 'anonymous', target: 'anonymous', posixMeta: 'anonymous' },
  },
});
