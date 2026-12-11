import { Injectable } from '@nestjs/common';
import { connectivityOf, heartbeatCutoff, type Connectivity } from '../common/connectivity';
import { Prisma, SessionStatus } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { GeoipService } from '../geoip/geoip.service';
import { CAP } from '../rbac/capabilities';

/**
 * Dashboard counts.
 *
 * A count is still a disclosure — "there are 47 computers" tells a Business
 * User something about a business they may not belong to — so every query
 * here carries the same scope filter as the list pages, and a capability the
 * caller lacks yields null rather than a number.
 */
@Injectable()
export class DashboardService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly geoip: GeoipService,
  ) {}

  async getStats(actor: ActorContext, businessId?: string) {
    const scope = this.acl.resolveScope(actor, businessId);
    const businessFilter = scope ? { customerId: scope } : {};

    const now = new Date();
    const thirtyDaysAgo = new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000);
    const sevenDaysAgo = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);

    const canSeeComputers = this.acl.can(actor, CAP.COMPUTERS_VIEW);
    const canSeeSessions = this.acl.can(actor, CAP.SESSIONS_VIEW);
    const canSeeUsers = this.acl.can(actor, CAP.USERS_VIEW);
    const canSeeAudit = this.acl.can(actor, CAP.AUDIT_VIEW);

    const sessionFilter = {
      ...businessFilter,
      // Without history rights a Business User's numbers cover only their own
      // sessions, matching what the sessions list would show them.
      ...(this.acl.isBusinessOwner(actor) || this.acl.can(actor, CAP.HISTORY_VIEW)
        ? {}
        : { technicianId: actor.userId }),
    };

    const [
      totalEndpoints, reachableEndpoints, onlineEndpoints, totalBusinesses, totalUsers,
      totalSessions30d, totalSessions7d, activeSessions, pendingSessions,
      recentSessions, recentActivity, sessionsByDay,
    ] = await Promise.all([
      canSeeComputers ? this.prisma.endpoint.count({ where: { ...businessFilter, ...this.acl.endpointRestrictionWhere(actor), status: 'ACTIVE' } }) : 0,
      canSeeComputers ? this.prisma.endpoint.count({ where: { ...businessFilter, ...this.acl.endpointRestrictionWhere(actor), isOnline: true, status: 'ACTIVE' } }) : 0,
      // 0.35: "online" is the agent checking in; reachable through RustDesk with the agent silent is counted apart.
      canSeeComputers ? this.prisma.endpoint.count({ where: { ...businessFilter, ...this.acl.endpointRestrictionWhere(actor), isOnline: true, lastSeenAt: { gte: heartbeatCutoff() }, status: 'ACTIVE' } }) : 0,

      actor.isPlatformAdmin
        ? this.prisma.customer.count({ where: { isArchived: false } })
        : 1,

      canSeeUsers
        ? this.prisma.membership.count({
            where: { ...businessFilter, isActive: true, user: { status: 'ACTIVE' } },
          })
        : 0,

      canSeeSessions ? this.prisma.supportSession.count({ where: { ...sessionFilter, createdAt: { gte: thirtyDaysAgo } } }) : 0,
      canSeeSessions ? this.prisma.supportSession.count({ where: { ...sessionFilter, createdAt: { gte: sevenDaysAgo } } }) : 0,
      canSeeSessions ? this.prisma.supportSession.count({
        where: { ...sessionFilter, status: { notIn: [SessionStatus.SESSION_COMPLETED, SessionStatus.FAILED, SessionStatus.CANCELED] } },
      }) : 0,
      canSeeSessions ? this.prisma.supportSession.count({ where: { ...sessionFilter, status: SessionStatus.PENDING } }) : 0,

      canSeeSessions
        ? this.prisma.supportSession.findMany({
            where: sessionFilter,
            orderBy: { createdAt: 'desc' },
            take: 5,
            include: {
              technician: { select: { id: true, email: true, firstName: true, lastName: true } },
              endpoint: { select: { id: true, name: true, hostname: true } },
              customer: { select: { id: true, name: true } },
            },
          })
        : [],

      canSeeAudit
        ? this.prisma.activityLog.findMany({
            where: { ...businessFilter, createdAt: { gte: sevenDaysAgo } },
            orderBy: { createdAt: 'desc' },
            take: 20,
            include: { actor: { select: { id: true, email: true, firstName: true, lastName: true } } },
          })
        : [],

      canSeeSessions
        ? this.sessionsPerDay(scope, 7)
        : Promise.resolve([] as { date: string; count: number }[]),
    ]);

    return {
      scope: scope ? 'business' : 'platform',
      endpoints: {
        total: totalEndpoints,
        online: onlineEndpoints,
        agentSilent: reachableEndpoints - onlineEndpoints,
        reachable: reachableEndpoints,
        offline: totalEndpoints - reachableEndpoints,
        onlinePercent: totalEndpoints > 0 ? Math.round((onlineEndpoints / totalEndpoints) * 100) : 0,
      },
      businesses: { total: totalBusinesses },
      users: { total: totalUsers },
      sessions: {
        last30Days: totalSessions30d,
        last7Days: totalSessions7d,
        active: activeSessions,
        pending: pendingSessions,
        recent: recentSessions,
      },
      activity: { recent: recentActivity, sessionsByDay },
    };
  }

  /**
   * Sessions per calendar day, for the last `days` days, **zero-filled**.
   *
   * The series is generated in SQL and LEFT JOINed against, rather than
   * grouping the sessions and returning whatever days happen to have one. That
   * grouping was the bug: a quiet Saturday produced no row, the chart drew one
   * fewer bar, and the remaining bars closed the gap — so the axis silently
   * claimed a run of consecutive days it did not have. A week with two active
   * days rendered as a two-bar chart, which is what "nothing shown" looked
   * like.
   *
   * It is also anchored on `current_date` rather than on a rolling 168-hour
   * window. `now - 7 days` starts mid-day seven days ago, so the oldest bucket
   * was a partial day that always read low, and the window could spill into an
   * eighth calendar day.
   *
   * Days are the **database's** calendar days, and both the server and the
   * database run UTC here. `date` is returned as a plain `YYYY-MM-DD` with no
   * zone, and the client must render it as a local date rather than parsing it
   * as an instant — `new Date('2026-09-11')` is UTC midnight, which is the
   * 10th in any negative-offset browser.
   *
   * Parameterised rather than interpolated — `scope` reaches this from a
   * request, and a raw query is the one place a scope value could stop being a
   * filter and start being SQL.
   */
  private async sessionsPerDay(scope: string | null, days = 7) {
    const span = Math.max(1, Math.min(days, 90)) - 1;

    const rows = scope
      ? await this.prisma.$queryRaw<{ date: string; count: number }[]>`
          SELECT d.day::text AS date, COUNT(s.id)::int AS count
          FROM generate_series(${span}::int, 0, -1) AS offs,
               LATERAL (SELECT (current_date - offs)::date AS day) d
          LEFT JOIN "SupportSession" s
            ON DATE(s."createdAt") = d.day AND s."customerId" = ${scope}
          GROUP BY d.day
          ORDER BY d.day ASC`
      : await this.prisma.$queryRaw<{ date: string; count: number }[]>`
          SELECT d.day::text AS date, COUNT(s.id)::int AS count
          FROM generate_series(${span}::int, 0, -1) AS offs,
               LATERAL (SELECT (current_date - offs)::date AS day) d
          LEFT JOIN "SupportSession" s
            ON DATE(s."createdAt") = d.day
          GROUP BY d.day
          ORDER BY d.day ASC`;

    return rows.map((r) => ({ date: r.date, count: Number(r.count) }));
  }

  /** Platform-wide totals. Platform Admin only. */
  async getPlatformStats(actor: ActorContext) {
    this.acl.assertPlatformAdmin(actor);

    const [totalBusinesses, activeBusinesses, totalUsers, totalEndpoints, unassignedEndpoints, totalSessions, quickConnectSessions] =
      await Promise.all([
        this.prisma.customer.count({ where: { isArchived: false } }),
        this.prisma.customer.count({ where: { isArchived: false, isActive: true } }),
        this.prisma.user.count({ where: { status: 'ACTIVE' } }),
        this.prisma.endpoint.count({ where: { status: 'ACTIVE' } }),
        this.prisma.endpoint.count({ where: { customerId: null } }),
        this.prisma.supportSession.count(),
        this.prisma.supportSession.count({ where: { isAdHoc: true } }),
      ]);

    return {
      businesses: { total: totalBusinesses, active: activeBusinesses },
      users: { total: totalUsers },
      endpoints: { total: totalEndpoints, unassigned: unassignedEndpoints },
      sessions: { total: totalSessions, quickConnect: quickConnectSessions },
    };
  }

  /**
   * Approximate locations of the computers the caller may see, for the
   * dashboard map.
   *
   * Scoped with `endpointVisibilityWhere`, NOT `businessWhere`: a map pin
   * discloses at least as much as a table row, and a Business User must not
   * see pins for ASSIGNED_USERS machines in their business that they have no
   * access to. Without `computers:view` this returns null and the map is not
   * rendered at all, matching how the counts above withhold rather than zero.
   *
   * Raw IP addresses are deliberately not returned. The map needs a location,
   * not an address, and the computers list already shows the address to
   * whoever is entitled to it.
   */
  async getEndpointMap(actor: ActorContext, businessId?: string) {
    if (!this.acl.can(actor, CAP.COMPUTERS_VIEW)) return null;

    const where: Prisma.EndpointWhereInput = { ...this.acl.endpointVisibilityWhere(actor, businessId), status: 'ACTIVE' };
    // 0.179 (perf.dashboard-large): a computer with no recorded address is
    // never located (GeoipService.lookup answers null for one), so it is
    // counted, not read; and the customer's name is read only for the
    // computers that land on the map. Until 0.179 every visible computer was
    // read with its customer: 1.35 s at 25,000, none of them located.
    const [total, rows] = await Promise.all([
      this.prisma.endpoint.count({ where }),
      this.prisma.endpoint.findMany({
        where: { AND: [where, { ipAddress: { not: null } }, { NOT: { ipAddress: '' } }] },
        select: { id: true, name: true, ipAddress: true, isOnline: true, lastSeenAt: true, customerId: true },
      }),
    ]);

    type Point = {
      key: string; lat: number; lon: number;
      city: string | null; region: string | null; country: string; countryName: string | null;
      accuracy: 'city' | 'country';
      // online: agent checking in; agentSilent: reachable through RustDesk with the agent silent (0.35).
      total: number; online: number; agentSilent: number;
      endpoints: { id: string; name: string; isOnline: boolean; connectivity: Connectivity; businessName: string | null }[];
    };

    const points = new Map<string, Point>();
    const named: { entry: Point['endpoints'][number]; customerId: string | null }[] = [];
    let located = 0;

    for (const r of rows) {
      const geo = this.geoip.lookup(r.ipAddress);
      if (!geo) {
        // Private address or absent from the database (no address yet was never
        // read). Counted and reported rather than dropped, so the map is never
        // quietly narrower than the fleet it claims to show.
        continue;
      }
      // Group by resolved place, not by coordinate, so every machine behind one
      // office NAT lands on a single marker instead of stacking invisibly.
      //
      // DB-IP qualifies some cities with a neighbourhood — "Jacksonville" and
      // "Jacksonville (Lakeshore South)" are the same city a few miles apart.
      // Left alone they become two markers whose labels sit on top of each
      // other and read as two different places, so the suffix is dropped for
      // grouping and for display.
      const city = geo.city?.replace(/\s*\([^)]*\)\s*$/, '').trim() || null;
      const key = `${geo.country}|${geo.region ?? ''}|${city ?? ''}`;
      let p = points.get(key);
      if (!p) {
        p = {
          key, lat: geo.lat, lon: geo.lon,
          city, region: geo.region, country: geo.country,
          countryName: geo.countryName,
          accuracy: geo.accuracy, total: 0, online: 0, agentSilent: 0, endpoints: [],
        };
        points.set(key, p);
      }
      p.total += 1;
      located += 1;
      const c = connectivityOf(r.isOnline, r.lastSeenAt);
      if (c === 'online') p.online += 1;
      if (c === 'agent_silent') p.agentSilent += 1;
      const entry = {
        id: r.id,
        name: r.name,
        isOnline: r.isOnline,
        connectivity: c,
        businessName: null as string | null,
      };
      p.endpoints.push(entry);
      named.push({ entry, customerId: r.customerId });
    }
    const customerIds = [...new Set(named.map((n) => n.customerId).filter((id): id is string => !!id))];
    const names = new Map((customerIds.length
      ? await this.prisma.customer.findMany({ where: { id: { in: customerIds } }, select: { id: true, name: true } })
      : []).map((c) => [c.id, c.name]));
    for (const n of named) n.entry.businessName = n.customerId ? names.get(n.customerId) ?? null : null;

    const list = [...points.values()].sort((a, b) => b.total - a.total);
    return {
      points: list,
      located,
      unlocatable: total - located,
      total,
      // Country-level points sit on a country centroid, not on the machine.
      // The client labels them so nobody reads a pin in Kansas as an address.
      approximate: list.filter((p) => p.accuracy === 'country').length,
    };
  }
}
