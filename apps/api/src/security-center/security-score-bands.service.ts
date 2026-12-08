import { Injectable, NotFoundException } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { utcDay, type Band } from './scores';
import { bandDirection, bandWord } from './band-changes';

const DAY_MS = 86_400_000;
/** Band changes shown on the Security tab: the last this many days... */
export const BAND_HISTORY_DAYS = 90;
/** ...at most this many, newest first. */
export const BAND_HISTORY_MAX = 100;

/**
 * A computer's score band history (0.136, sec.score-band-history-view, §128;
 * docs/security-scores.md): the SecurityScoreBandChange rows the score sweep
 * recorded (0.134), for the device's Security tab. Read-only: it writes
 * nothing, and the rows are written only by SecurityScoresService.
 *
 * The same scope and visibility rule as the score route
 * (SecurityScoresService.forDevice): computers:view, assertEndpointInScope,
 * then endpointVisibilityWhere AND the id. The last BAND_HISTORY_DAYS days,
 * newest first, at most BAND_HISTORY_MAX rows (`more` says older ones in the
 * window were left out). "Not enough evidence" is named in words, and a
 * change to or from it has the direction `unknown`, never better or worse.
 */
@Injectable()
export class SecurityScoreBandsService {
  constructor(private readonly prisma: PrismaService, private readonly acl: AccessControlService) {}

  async forDevice(actor: ActorContext, endpointId: string) {
    this.acl.assertCapability(actor, 'computers:view');
    await this.acl.assertEndpointInScope(actor, endpointId, 'computers:view');
    const ep = await this.prisma.endpoint.findFirst({ where: { AND: [this.acl.endpointVisibilityWhere(actor), { id: endpointId }] }, select: { id: true } });
    if (!ep) throw new NotFoundException('Computer not found');
    const from = new Date(utcDay(Date.now()) - (BAND_HISTORY_DAYS - 1) * DAY_MS);
    const rows = await this.prisma.securityScoreBandChange.findMany({
      where: { endpointId, at: { gte: from } },
      orderBy: [{ at: 'desc' }, { id: 'desc' }], take: BAND_HISTORY_MAX + 1,
      select: { score: true, fromBand: true, toBand: true, scoresVersion: true, at: true },
    });
    return {
      days: BAND_HISTORY_DAYS, max: BAND_HISTORY_MAX, from: from.toISOString(), more: rows.length > BAND_HISTORY_MAX,
      changes: rows.slice(0, BAND_HISTORY_MAX).map((r) => {
        const fromBand = r.fromBand as Band | null, toBand = r.toBand as Band | null;
        return { score: r.score, from: bandWord(fromBand), to: bandWord(toBand), direction: bandDirection(fromBand, toBand), scoresVersion: r.scoresVersion, at: r.at.toISOString() };
      }),
    };
  }
}
