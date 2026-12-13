import { ExecutionContext, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import {
  InjectThrottlerOptions, InjectThrottlerStorage, ThrottlerGuard,
  type ThrottlerModuleOptions, type ThrottlerStorage,
} from '@nestjs/throttler';
import { PrismaService } from '../prisma/prisma.service';
import { apiKeyHash, bearerFrom, keyCounts, trackerFor } from '../apikeys/bearer';
import { THROTTLE_BY_API_KEY } from './throttling';

/**
 * The global throttler (0.121). Everything is the stock ThrottlerGuard —
 * both named throttlers, every @RateLimit override, the X-RateLimit-* and
 * Retry-After headers — except what a request is counted under.
 *
 * A controller marked @ThrottleByApiKey() (only the public API) counts a
 * request bearing a key the database knows under that key's record id, so
 * every caller behind one NAT address no longer shares one budget, and one
 * key spread over many addresses no longer gets one budget per address.
 * A malformed, unknown, revoked or expired key, and a request with no key,
 * are counted by client address exactly as before: a made-up bearer must not
 * buy a fresh budget.
 *
 * The lookup is by the stored SHA-256 only and runs once per request, however
 * many throttlers ask. The raw bearer is never the tracker, never stored and
 * never logged.
 */
@Injectable()
export class KeyAwareThrottlerGuard extends ThrottlerGuard {
  private readonly keyIds = new WeakMap<object, Promise<string | null>>();

  constructor(
    @InjectThrottlerOptions() options: ThrottlerModuleOptions,
    @InjectThrottlerStorage() storageService: ThrottlerStorage,
    reflector: Reflector,
    private readonly prisma: PrismaService,
  ) {
    super(options, storageService, reflector);
  }

  protected async getTracker(req: Record<string, unknown>, context?: ExecutionContext): Promise<string> {
    const address = await super.getTracker(req);
    if (!context) return address;
    const byKey = this.reflector.getAllAndOverride<boolean>(THROTTLE_BY_API_KEY, [
      context.getHandler(), context.getClass(),
    ]);
    if (!byKey) return address;
    let pending = this.keyIds.get(req);
    if (!pending) {
      pending = this.keyIdOf((req.headers as { authorization?: unknown } | undefined)?.authorization);
      this.keyIds.set(req, pending);
    }
    return trackerFor(await pending, address);
  }

  private async keyIdOf(header: unknown): Promise<string | null> {
    const raw = bearerFrom(header);
    if (!raw) return null;
    try {
      const row = await this.prisma.apiKey.findUnique({
        where: { keyHash: apiKeyHash(raw) },
        select: { id: true, revokedAt: true, expiresAt: true },
      });
      return row && keyCounts(row, new Date()) ? row.id : null;
    } catch {
      // A failed lookup counts the request by address; the auth guard
      // decides whether the key is good.
      return null;
    }
  }
}
