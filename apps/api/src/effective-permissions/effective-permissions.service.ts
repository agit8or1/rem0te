import { BadRequestException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { ActorResolverService } from '../rbac/actor-resolver.service';
import { TechnicianAccessService } from '../rbac/technician-access.service';
import { CAP, accessLevelLabel, isOwnerRole, sanitizeCapabilities, type Capability } from '../rbac/capabilities';
import { refuseMachine } from '../common/machine-context';
import { EVERY_CAPABILITY, capabilityLabel, levelOf, sourceWords, type CapabilitySource, type Level } from './explain';

const Id = z.string().regex(/^[A-Za-z0-9_-]{8,64}$/);
const ExplainQuery = z.object({ userId: Id, businessId: Id, siteId: Id.optional(), endpointId: Id.optional() }).strict();
const ScopeQuery = z.object({ businessId: Id, siteId: Id.optional(), endpointId: Id.optional() }).strict();

/** The most people one matrix lists; the people list is cut at the same number and says so. */
export const MATRIX_MAX_PEOPLE = 100;

/**
 * Effective permissions (0.172, §162, roadmap rbac.effective-permissions):
 * "what can this person do on this customer, site or device, and why".
 *
 * Read only, and no parallel implementation. The person is rebuilt exactly
 * as a request of theirs would be (ActorResolverService.contextFor, the one
 * path the JWT strategy, grant redemption and the access inspector use), and
 * every answer is one of the real guards asked as them:
 *
 *   held on the customer   AccessControlService.can — what assertCapability decides
 *   on a device            can AND assertEndpointInScope(person, device, capability)
 *                          — the per-id rule every :id route runs (a technician's
 *                          capability and computer must come from one grant)
 *   reachable now          canReachEndpoint, which adds a grant's weekly schedule
 *   on a site / customer   a count over endpointVisibilityWhere AND
 *                          endpointRestrictionWhere(person, capability)
 *
 * The "why" names what the guards read: Platform Admin, the Business Owner
 * role, the membership's stored capabilities (or the legacy role they were
 * translated from), each technician assignment that carries the capability
 * (direct or through a group, its preset or custom), and for a device the
 * COMPANY_WIDE mode or the person's own device grant. Grants that exist but
 * do not count now are listed with the technician resolver's own reason.
 *
 * Who may read it: a Platform Admin, about anyone; a Business Owner (on
 * their own membership, never through an assignment), about the people of
 * their own customer only. It writes nothing and names no one else.
 */
@Injectable()
export class EffectivePermissionsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly actors: ActorResolverService,
    private readonly technicians: TechnicianAccessService,
  ) {}

  private bad(issues: z.ZodIssue[]): never {
    throw new BadRequestException({ code: 'INVALID_REQUEST', message: issues.slice(0, 3).map((i) => `${i.path.join('.') || 'query'}: ${i.message}`).join('; ') });
  }

  /** The reader may look at this customer: a Platform Admin, or its own Business Owner. */
  private assertReader(reader: ActorContext, businessId: string) {
    if (reader.machine) refuseMachine('the effective-permissions view');
    if (reader.isPlatformAdmin) return;
    if (reader.technician || !isOwnerRole(reader.roleType)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Effective permissions are shown to a Platform Admin, or to a Business Owner for their own customer.' });
    // resolveScope pins a non-admin to their own business, and refuses another.
    this.acl.resolveScope(reader, businessId);
  }

  private async scope(reader: ActorContext, q: { businessId: string; siteId?: string; endpointId?: string }) {
    this.assertReader(reader, q.businessId);
    const business = await this.prisma.customer.findUnique({ where: { id: q.businessId }, select: { id: true, name: true, tenantId: true } });
    if (!business) throw new NotFoundException('Customer not found');
    const site = q.siteId ? await this.prisma.site.findFirst({ where: { id: q.siteId, customerId: business.id }, select: { id: true, name: true } }) : null;
    if (q.siteId && !site) throw new NotFoundException('Site not found');
    const endpoint = q.endpointId ? await this.prisma.endpoint.findFirst({
      where: { id: q.endpointId, customerId: business.id, ...(site ? { siteId: site.id } : {}) },
      select: { id: true, name: true, hostname: true, customerId: true, accessMode: true, siteId: true },
    }) : null;
    if (q.endpointId && !endpoint) throw new NotFoundException('Device not found');
    return { business, site, endpoint };
  }

  /**
   * The people of one customer the reader may inspect. A Business Owner gets
   * the customer's own members; a Platform Admin also gets every technician
   * an assignment names for it (directly or through a group) and every
   * Platform Admin.
   */
  async people(reader: ActorContext, raw: unknown) {
    const q = z.object({ businessId: Id }).strict().safeParse(raw);
    if (!q.success) this.bad(q.error.issues);
    const { business } = await this.scope(reader, q.data!);
    const members = await this.prisma.membership.findMany({
      where: { customerId: business.id, isActive: true, user: { status: { in: ['ACTIVE', 'SUSPENDED'] }, isPlatformAdmin: false } },
      select: { capabilities: true, role: { select: { type: true } }, user: { select: { id: true, email: true, firstName: true, lastName: true, status: true } } },
      orderBy: { user: { email: 'asc' } }, take: MATRIX_MAX_PEOPLE + 1,
    });
    const out = members.map((m) => ({
      userId: m.user.id, email: m.user.email, name: [m.user.firstName, m.user.lastName].filter(Boolean).join(' ') || null, status: m.user.status,
      level: (isOwnerRole(m.role.type) ? 'business_owner' : 'business_user') as Level,
    }));
    if (reader.isPlatformAdmin) {
      const grants = await this.prisma.technicianAssignment.findMany({
        where: { customerId: business.id, revokedAt: null },
        select: { userId: true, group: { select: { members: { select: { userId: true } } } } },
        take: 500,
      });
      const techIds = [...new Set(grants.flatMap((g) => [g.userId, ...(g.group?.members.map((m) => m.userId) ?? [])]).filter((x): x is string => !!x))];
      const techs = techIds.length ? await this.prisma.user.findMany({
        where: { id: { in: techIds }, status: { in: ['ACTIVE', 'SUSPENDED'] }, isPlatformAdmin: false },
        select: { id: true, email: true, firstName: true, lastName: true, status: true }, orderBy: { email: 'asc' }, take: MATRIX_MAX_PEOPLE + 1,
      }) : [];
      for (const t of techs) if (!out.some((o) => o.userId === t.id)) out.push({ userId: t.id, email: t.email, name: [t.firstName, t.lastName].filter(Boolean).join(' ') || null, status: t.status, level: 'technician' });
      const admins = await this.prisma.user.findMany({
        where: { isPlatformAdmin: true, status: 'ACTIVE' }, select: { id: true, email: true, firstName: true, lastName: true, status: true }, orderBy: { email: 'asc' }, take: 20,
      });
      for (const a of admins) out.push({ userId: a.id, email: a.email, name: [a.firstName, a.lastName].filter(Boolean).join(' ') || null, status: a.status, level: 'platform_admin' });
    }
    return { business: { id: business.id, name: business.name }, people: out.slice(0, MATRIX_MAX_PEOPLE), cut: out.length > MATRIX_MAX_PEOPLE };
  }

  /** The person the reader asked about, if the reader may ask about them. Another business's person is a 404. */
  private async subject(reader: ActorContext, userId: string, businessId: string) {
    const user = await this.prisma.user.findUnique({ where: { id: userId }, select: { id: true, email: true, firstName: true, lastName: true, status: true, isPlatformAdmin: true } });
    if (!user) throw new NotFoundException('Person not found');
    const membership = await this.prisma.membership.findFirst({
      where: { userId, isActive: true },
      select: { customerId: true, capabilities: true, role: { select: { type: true } } },
    });
    if (!reader.isPlatformAdmin && (user.isPlatformAdmin || membership?.customerId !== businessId)) throw new NotFoundException('Person not found');
    return { user, membership };
  }

  /**
   * What `userId` can do on the customer (and the site, and the device), and
   * why, capability by capability. Every answer is the real guard's.
   */
  async explain(reader: ActorContext, raw: unknown, at: Date = new Date()) {
    const q = ExplainQuery.safeParse(raw);
    if (!q.success) this.bad(q.error.issues);
    const { business, site, endpoint } = await this.scope(reader, q.data!);
    const { user, membership } = await this.subject(reader, q.data!.userId, business.id);
    return this.answer({ user, membership }, business, site, endpoint, at);
  }

  /** "Who can do what here": every person the reader may inspect, on the customer, site or device. */
  async matrix(reader: ActorContext, raw: unknown, at: Date = new Date()) {
    const q = ScopeQuery.safeParse(raw);
    if (!q.success) this.bad(q.error.issues);
    const { business, site, endpoint } = await this.scope(reader, q.data!);
    const { people, cut } = await this.people(reader, { businessId: business.id });
    const rows = [];
    for (const p of people) {
      const s = await this.subject(reader, p.userId, business.id).catch(() => null);
      if (!s) continue;
      const a = await this.answer(s, business, site, endpoint, at);
      rows.push({
        userId: p.userId, email: p.email, name: p.name, level: a.level, path: a.path,
        allowed: a.capabilities.filter((c) => (endpoint ? c.device?.allowed : site ? (c.site?.allowed ?? 0) > 0 : c.customer.held)).map((c) => c.capability),
      });
    }
    return {
      business: { id: business.id, name: business.name }, site, endpoint: endpoint ? { id: endpoint.id, name: endpoint.hostname ?? endpoint.name } : null,
      capabilities: EVERY_CAPABILITY.map((c) => ({ capability: c, label: capabilityLabel(c) })), people: rows, cut,
    };
  }

  private async answer(
    s: { user: { id: string; email: string; firstName: string | null; lastName: string | null; status: string; isPlatformAdmin: boolean }; membership: { customerId: string | null; capabilities: string[]; role: { type: string } } | null },
    business: { id: string; name: string; tenantId: string },
    site: { id: string; name: string } | null,
    endpoint: { id: string; name: string; hostname: string | null; customerId: string | null; accessMode: string; siteId: string | null } | null,
    at: Date,
  ) {
    // The person, rebuilt as their own request into this customer would be.
    const ctx = await this.actors.contextFor(s.user.id, business.tenantId, business.id);
    const inBusiness = !!ctx && (ctx.isPlatformAdmin || ctx.businessId === business.id);
    const level = levelOf(ctx, inBusiness);
    const { inactive } = await this.technicians.resolve(s.user.id, at);
    const notCounting = inactive.filter((g) => g.businessId === business.id).map((g) => ({
      assignmentId: g.assignmentId, via: g.via, group: g.groupName, preset: g.presetTier, reason: g.inactiveReason, capabilities: g.capabilities,
    }));
    const deviceGrant = endpoint && !s.user.isPlatformAdmin
      ? await this.prisma.computerAccess.findFirst({ where: { endpointId: endpoint.id, userId: s.user.id }, select: { startsAt: true, expiresAt: true, schedule: true } })
      : null;
    const stored = sanitizeCapabilities(s.membership?.capabilities ?? []);
    const live: ActorContext | null = inBusiness ? ctx : null;
    const siteWhere = site ? { siteId: site.id } : {};
    const totals = {
      customer: await this.prisma.endpoint.count({ where: { customerId: business.id, status: { not: 'ARCHIVED' } } }),
      site: site ? await this.prisma.endpoint.count({ where: { customerId: business.id, status: { not: 'ARCHIVED' }, ...siteWhere } }) : null,
    };
    const capabilities = [];
    for (const cap of EVERY_CAPABILITY) {
      const held = !!live && this.acl.can(live, cap);
      const sources: CapabilitySource[] = [];
      if (live && held) {
        if (live.isPlatformAdmin) sources.push({ kind: 'platform_admin' });
        else if (live.technician) {
          for (const g of live.technician.sources.filter((x) => (x.capabilities as string[]).includes(cap))) {
            sources.push({ kind: 'assignment', assignmentId: g.assignmentId, via: g.via, group: g.groupName, preset: g.presetTier, computers: g.endpointIds ? g.endpointIds.length : 'all', expiresAt: g.expiresAt, schedule: g.schedule });
          }
        } else if (isOwnerRole(live.roleType)) sources.push({ kind: 'business_owner' });
        else sources.push(stored.length ? { kind: 'membership' } : { kind: 'legacy_role', role: live.roleType ?? 'none' });
      }
      // A technician's visibility rule is their View devices grants. A count
      // for another capability asks that capability's grants, and for Remote
      // connect the view grants too, so it agrees with the per-device answer
      // below (0.175: an edit-only grant counts for edit although the device
      // list hides the computer; a connect-only grant never connected).
      const techView = live?.technician && cap === CAP.COMPUTERS_CONNECT ? this.acl.endpointRestrictionWhere(live, CAP.COMPUTERS_VIEW) : {};
      const count = async (extra: object) => (held && live
        ? this.prisma.endpoint.count({ where: { AND: [{ customerId: business.id, status: { not: 'ARCHIVED' } }, extra, live.technician ? techView : this.acl.endpointVisibilityWhere(live, business.id), this.acl.endpointRestrictionWhere(live, cap)] } })
        : 0);
      const row: Record<string, unknown> = {
        capability: cap, label: capabilityLabel(cap),
        customer: { held, sources, why: sourceWords(sources, held, cap), devices: await count({}), of: totals.customer },
      };
      if (site) row.site = { allowed: await count(siteWhere), of: totals.site };
      if (endpoint) {
        // The per-id guard, asked as the person, both ways the routes ask it.
        // allowed: the capability and the computer from one grant
        // (assertEndpointInScope with the capability), what connecting,
        // credentials and every capability-specific route use; addressable:
        // the capability held and the device page open to them. From 0.175
        // (rbac.split-grant-device-read) GET /endpoints/:id and every display
        // read of one device ask for View devices through the grant on that
        // computer, exactly as the device list does, so the page opens only
        // where the list shows the computer. For a technician whose grants
        // split a capability and a computer the two still differ, both ways,
        // and the view says so: the page opens but this permission is refused
        // (split_assignment), or this permission is allowed but no grant
        // carries View devices on the computer, so the page does not open
        // (assignment_no_view).
        const asks = async (c: Capability | null) => (held && live ? this.acl.assertEndpointInScope(live, endpoint.id, c).then(() => true, () => false) : false);
        const perId = await asks(live?.technician ? cap : null);
        const addressable = live?.technician ? (cap === CAP.COMPUTERS_VIEW ? perId : await asks(CAP.COMPUTERS_VIEW)) : perId;
        // Connect (authorizeConnect) decides a technician by canReachEndpoint
        // with computers:view, then the launch policy: a grant that carries
        // connect but not view on the computer has never connected. Said so
        // here rather than answering "Yes" for a Connect the route refuses.
        const connectNeedsView = !!live?.technician && cap === CAP.COMPUTERS_CONNECT;
        const inScope = perId && (!connectNeedsView || addressable);
        const reachableNow = inScope && live
          ? await this.acl.canReachEndpoint(live, endpoint, at, live.technician ? cap : null)
            && (!connectNeedsView || await this.acl.canReachEndpoint(live, endpoint, at, CAP.COMPUTERS_VIEW))
          : false;
        row.device = {
          allowed: inScope, addressable, reachableNow,
          path: !addressable && !inScope ? null : live!.isPlatformAdmin || (!live!.technician && isOwnerRole(live!.roleType)) ? 'whole_customer'
            : live!.technician ? (inScope ? (addressable ? 'assignment' : 'assignment_no_view') : 'split_assignment') : endpoint.accessMode === 'COMPANY_WIDE' ? 'company_wide' : 'device_grant',
        };
      }
      capabilities.push(row as { capability: Capability; label: string; customer: { held: boolean; sources: CapabilitySource[]; why: string; devices: number; of: number }; site?: { allowed: number; of: number | null }; device?: { allowed: boolean; addressable: boolean; reachableNow: boolean; path: string | null } });
    }
    return {
      person: { userId: s.user.id, email: s.user.email, name: [s.user.firstName, s.user.lastName].filter(Boolean).join(' ') || null, status: s.user.status },
      business: { id: business.id, name: business.name }, site, endpoint: endpoint ? { id: endpoint.id, name: endpoint.hostname ?? endpoint.name, accessMode: endpoint.accessMode } : null,
      level, levelLabel: ctx ? accessLevelLabel(ctx) : null,
      path: !ctx ? 'inactive' : inBusiness ? (ctx.isPlatformAdmin ? 'platform_admin' : ctx.technician ? 'assignment' : 'membership') : 'none',
      platformPermissions: ctx?.platformPermissions ?? [],
      deviceGrant: deviceGrant ? { startsAt: deviceGrant.startsAt, expiresAt: deviceGrant.expiresAt, hasSchedule: !!deviceGrant.schedule } : null,
      notCounting,
      capabilities,
      notes: [
        'Approving an action is not a capability: it is the approval signer\'s roster, or direct mode.',
        'Seeing a device is not connecting to it: a device grant\'s weekly schedule is checked when a session, credential or command is released (reachable now).',
      ],
    };
  }
}
