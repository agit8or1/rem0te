import { BadRequestException, ForbiddenException, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { z } from 'zod';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../../audit/audit.service';
import type { ActorContext } from '../../rbac/access-control.service';
import { assertFresh } from '../../security-controls/review';
import { openSecret, sealSecret } from '../../common/secret-box';
import { NVD_KEY_RE, nvdKeyLast4 } from '../vuln-cvss';

const PURPOSE = 'rem0te-nvd-api-key-v1' as const;
const SetBody = z.object({ apiKey: z.string().max(200) }).strict();

/** What the settings card is told about the key: whether one is saved, its last four characters and when. Never the key. */
export interface NvdKeyView { set: boolean; last4: string | null; setAt: string | null }

/** What the NVD pass is handed: no key, the key, or a saved key this server cannot open (ENCRYPTION_KEY changed). */
export type NvdKeyForSweep = { kind: 'none' } | { kind: 'key'; key: string } | { kind: 'unreadable' };

/**
 * The NVD's optional API key (0.147, sec.vuln-nvd-api-key, §139;
 * docs/vulnerabilities.md). With a key the NVD allows about ten times the
 * public rate, so the CVSS pass asks faster and more a pass, still bounded
 * (vuln-cvss.ts NVD_KEYED_PACE_MS, NVD_KEYED_MAX_REQUESTS).
 *
 *   - Platform Admin only (the controller's class guard, then here).
 *   - Saving or replacing a key asks to confirm it is you
 *     (assertFresh naming security.nvdkey, §62, default off) after the key
 *     is checked (NVD_KEY_RE) and before the audit row and the write.
 *     Clearing it never asks.
 *   - The key is sealed (secret-box, its own purpose) before it is written;
 *     only its last four characters are kept in the clear. It is in no view,
 *     audit row, log line or error: the audit meta says only what happened
 *     (`set`, `replaced`, `cleared`).
 *   - Clearing deletes the row: nothing of the key is kept.
 *   - Only this service writes VulnFeedKey and opens the sealed value
 *     (`forSweep`, called once, by the NVD pass).
 */
@Injectable()
export class NvdKeyService {
  private readonly encKey: string | undefined;

  constructor(private readonly prisma: PrismaService, private readonly audit: AuditService, config: ConfigService) {
    this.encKey = config.get<string>('ENCRYPTION_KEY');
  }

  /** The card's view. Reads only; never the sealed value. */
  async view(): Promise<NvdKeyView> {
    const r = await this.prisma.vulnFeedKey.findUnique({ where: { feed: 'nvd' }, select: { last4: true, setAt: true } });
    return r ? { set: true, last4: r.last4, setAt: r.setAt.toISOString() } : { set: false, last4: null, setAt: null };
  }

  /** Save or replace the key. Platform Admin, the key checked, then assertFresh, then the audit row, then the one write. */
  async set(actor: ActorContext, body: unknown, freshMethod: string | null): Promise<NvdKeyView> {
    if (!actor.isPlatformAdmin) throw new ForbiddenException('Platform Admin only');
    const d = SetBody.safeParse(body ?? {});
    const key = d.success ? d.data.apiKey.trim() : '';
    if (!NVD_KEY_RE.test(key)) throw new BadRequestException({ code: 'BAD_NVD_KEY', message: 'An NVD API key is 16 to 64 letters, digits and hyphens (the NVD sends one by e-mail).' });
    assertFresh(freshMethod, { action: 'security.nvdkey', message: 'Saving an NVD API key makes this server send it to the NVD with every CVSS request. Confirm it is you.' });
    if (!this.encKey) throw new BadRequestException({ code: 'NO_ENCRYPTION_KEY', message: 'This server has no ENCRYPTION_KEY, so a key cannot be sealed.' });
    const sealed = sealSecret(this.encKey, PURPOSE, key);
    const had = await this.prisma.vulnFeedKey.findUnique({ where: { feed: 'nvd' }, select: { feed: true } });
    await this.audit.logOrFail({
      action: 'VULN_FEED_KEY_CHANGED', actorId: actor.userId, actorIp: actor.ip, tenantId: actor.tenantId ?? undefined,
      resource: 'vulnerability_feed', resourceId: 'nvd',
      meta: { feed: 'nvd', op: had ? 'replaced' : 'set' },
    });
    const data = { sealed, last4: nvdKeyLast4(key), setById: actor.userId, setAt: new Date() };
    await this.prisma.vulnFeedKey.upsert({ where: { feed: 'nvd' }, create: { feed: 'nvd', ...data }, update: data });
    return this.view();
  }

  /** Clear the key: never asks. Deletes the row; audited only when there was one. */
  async clear(actor: ActorContext): Promise<NvdKeyView> {
    if (!actor.isPlatformAdmin) throw new ForbiddenException('Platform Admin only');
    const had = await this.prisma.vulnFeedKey.findUnique({ where: { feed: 'nvd' }, select: { feed: true } });
    if (!had) return this.view();
    await this.audit.logOrFail({
      action: 'VULN_FEED_KEY_CHANGED', actorId: actor.userId, actorIp: actor.ip, tenantId: actor.tenantId ?? undefined,
      resource: 'vulnerability_feed', resourceId: 'nvd',
      meta: { feed: 'nvd', op: 'cleared' },
    });
    await this.prisma.vulnFeedKey.deleteMany({ where: { feed: 'nvd' } });
    return this.view();
  }

  /** The key for the NVD pass, opened immediately before use. A sealed value that does not open, or opens to anything NVD_KEY_RE refuses, is `unreadable`. */
  async forSweep(): Promise<NvdKeyForSweep> {
    const r = await this.prisma.vulnFeedKey.findUnique({ where: { feed: 'nvd' }, select: { sealed: true } });
    if (!r) return { kind: 'none' };
    let key: string;
    try { key = openSecret(this.encKey, PURPOSE, r.sealed); } catch { return { kind: 'unreadable' }; }
    return NVD_KEY_RE.test(key) ? { kind: 'key', key } : { kind: 'unreadable' };
  }
}
