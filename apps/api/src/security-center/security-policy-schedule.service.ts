import { Injectable, Logger, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { SecurityPoliciesService } from './security-policies.service';

/** The sweep's settings: on unless exactly 'off'; every 60 s, at least 10 s outside tests. */
export function policyScheduleSweepConfig(env: Record<string, string | undefined>) {
  const enabled = env.SECURITY_POLICY_SWEEP !== 'off';
  const seconds = Math.min(3600, Math.max(env.NODE_ENV === 'test' ? 1 : 10, Number(env.SECURITY_POLICY_SWEEP_SECONDS) || 60));
  return { enabled, seconds };
}

/**
 * The security policy schedule sweep (0.142, sec.policy-schedule, §134;
 * docs/security-policies.md). Every minute it asks
 * SecurityPoliciesService.applySchedule, the one writer, to record the start
 * of each scheduled assignment whose start has come and to end each one whose
 * end has come. It writes nothing itself.
 *
 * Whether an assignment counts is decided from its dates on every read, so
 * this sweep being off or behind never changes what a policy judges: it only
 * delays the history (the start and expiry records and their audit rows).
 * SECURITY_POLICY_SWEEP=off stops it; it is a test switch.
 */
@Injectable()
export class SecurityPolicyScheduleService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('SecurityPolicySchedule');
  private readonly cfg = policyScheduleSweepConfig(process.env);
  private timer: ReturnType<typeof setInterval> | null = null;
  private busy = false;

  constructor(private readonly policies: SecurityPoliciesService) {}

  onModuleInit() {
    if (!this.cfg.enabled || process.env.SECURITY_POLICY_SWEEP === 'off') return;
    this.timer = setInterval(() => { void this.sweep(); }, this.cfg.seconds * 1000);
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }

  async sweep(now = Date.now()): Promise<{ started: number; expired: number } | null> {
    if (this.busy) return null;
    this.busy = true;
    try {
      const r = await this.policies.applySchedule(now);
      if (r.started || r.expired) this.logger.log(`security policy assignments: ${r.started} started, ${r.expired} expired`);
      return r;
    } catch (e) {
      this.logger.warn(`security policy schedule sweep failed: ${(e as Error).message?.slice(0, 200)}`);
      return null;
    } finally {
      this.busy = false;
    }
  }
}
