import { Injectable, Logger, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { EmailService } from '../email/email.service';
import { DISCOVERY_MAX_AGE_MINUTES, PveDiscovery } from '../proxmox/pve-model';
import { evidenceView, readBackupPolicy } from '../proxmox/pve-backup';
import { readPolicy as readRebootPolicy } from '../linux-updates/linux-reboot';
import {
  FAILED_TXN_STATUSES, NOTICE_WORDS, STEP_FAILED_NOTICE_DAYS, rebootOverdue, reconcile, REBOOT_OVERDUE_HOURS, REBOOT_OVERDUE_MIN_HOURS, overdueHoursOf, type Condition,
} from './linux-overview';

/** The sweep's period. Only a test may shorten it (NODE_ENV=test), never below two seconds. */
const SWEEP_MS = 5 * 60_000;
export function sweepMs(env: NodeJS.ProcessEnv = process.env): number {
  const v = Number(env.LINUX_NOTICE_SWEEP_MS);
  return env.NODE_ENV === 'test' && Number.isInteger(v) && v >= 2_000 && v < SWEEP_MS ? v : SWEEP_MS;
}
const MAX_CONDITIONS = 2000;
const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

/**
 * Linux patching notices (0.277, §284, pm.linux-notices): a halted Proxmox VE
 * rolling maintenance, a Linux deployment paused automatically, a failed
 * step (an install or download, a container change, a reboot, a snapshot),
 * a cluster whose backups its policy finds not recent, and a computer whose
 * required reboot is overdue. Each is one LinuxPatchNotice per subject, open
 * until its condition clears, emailed once when it opens through the existing
 * EmailService to the customer's confirmed recipients (a notifications
 * containment pause holds it, as it holds every mail), and audited
 * (LINUX_NOTICE_OPENED, LINUX_NOTICE_RESOLVED). Nothing here changes a
 * device, a rollout, a deployment or an alert. Never throws out of the sweep.
 *
 * The mail carries the customer's own names (cluster, computer), the kind
 * and rem0te's words; never a package manifest, a credential, a RustDesk ID
 * or who approved what.
 */
@Injectable()
export class LinuxNoticesService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('LinuxNotices');
  private timer: ReturnType<typeof setInterval> | null = null;
  private busy = false;

  constructor(private readonly prisma: PrismaService, private readonly audit: AuditService, private readonly email: EmailService) {}

  onModuleInit() { this.timer = setInterval(() => { void this.sweep(); }, sweepMs()); }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }

  /** One pass: find every condition now, open (and email) the new, close the cleared. */
  async sweep(now = new Date()): Promise<{ opened: number; closed: number }> {
    if (this.busy) return { opened: 0, closed: 0 };
    this.busy = true;
    try {
      const found = (await this.conditions(now)).slice(0, MAX_CONDITIONS);
      const open = await this.prisma.linuxPatchNotice.findMany({ where: { resolvedAt: null }, select: { id: true, kind: true, subjectKey: true, customerId: true }, take: 10_000 });
      const r = reconcile(open, found);
      for (const c of r.toOpen) await this.open(c, now).catch((e) => this.logger.warn(`open ${c.kind}: ${clip(String((e as Error).message), 200)}`));
      for (const c of r.toKeep) {
        await this.prisma.linuxPatchNotice.updateMany({ where: { customerId: c.customerId, kind: c.kind, subjectKey: c.subjectKey, resolvedAt: null }, data: { lastSeenAt: now, title: c.title, detail: c.detail } });
      }
      for (const o of r.toClose) await this.close(o, now).catch((e) => this.logger.warn(`close ${o.kind}: ${clip(String((e as Error).message), 200)}`));
      return { opened: r.toOpen.length, closed: r.toClose.length };
    } catch (e) {
      this.logger.warn(`sweep: ${clip(String((e as Error).message), 300)}`);
      return { opened: 0, closed: 0 };
    } finally { this.busy = false; }
  }

  /** Open a notice for this condition now (a halt as it happens); the sweep keeps it. No second mail while it is open. */
  async raiseNow(c: Condition, now = new Date()) {
    try { await this.open(c, now); } catch (e) { this.logger.warn(`raise ${c.kind}: ${clip(String((e as Error).message), 200)}`); }
  }

  private async open(c: Condition, now: Date) {
    // One row per subject: a subject that opens again reuses its row (and mails again: it is a new occurrence).
    const prev = await this.prisma.linuxPatchNotice.findUnique({ where: { customerId_kind_subjectKey: { customerId: c.customerId, kind: c.kind, subjectKey: c.subjectKey } } });
    if (prev && !prev.resolvedAt) return;
    const row = await this.prisma.$transaction(async (tx) => {
      const data = { tenantId: c.tenantId, title: clip(c.title, 200), detail: clip(c.detail, 1000), openedAt: now, lastSeenAt: now, resolvedAt: null, notifiedAt: null, notifyResult: Prisma.DbNull };
      const n = prev
        ? await tx.linuxPatchNotice.update({ where: { id: prev.id }, data })
        : await tx.linuxPatchNotice.create({ data: { customerId: c.customerId, kind: c.kind, subjectKey: c.subjectKey, ...data } });
      await tx.activityLog.create({ data: this.audit.entry({ action: 'LINUX_NOTICE_OPENED', tenantId: c.tenantId ?? undefined, customerId: c.customerId, resource: 'linux_notice', resourceId: n.id, meta: { kind: c.kind, subject: c.subjectKey } }) });
      return n;
    });
    // The mail goes after the row exists; a failure to send is recorded on the row, never retried in a loop.
    const to = await this.email.confirmedIn(`b:${c.customerId}`);
    let result: { status: string; recipients: number; sent: number; failed: number };
    if (!to.length) result = { status: 'no_recipients', recipients: 0, sent: 0, failed: 0 };
    else {
      const sent = await this.email.sendToRecipients(to.map((x) => x.id), `b:${c.customerId}`, {
        subject: clip(`${NOTICE_WORDS[c.kind]}: ${c.title}`, 200),
        text: `${c.title}\n\n${c.detail}\n\nRem0te does not act on this by itself. Open Patching → Linux overview to see it; it closes there when the condition clears.`,
      }, { customerId: c.customerId });
      const ok = sent.filter((x) => x.ok).length;
      const contained = sent.length > 0 && sent.every((x) => x.status === 'contained');
      result = { status: contained ? 'contained' : ok ? 'sent' : (sent[0]?.status ?? 'not_sent'), recipients: to.length, sent: ok, failed: sent.length - ok };
    }
    await this.prisma.linuxPatchNotice.update({ where: { id: row.id }, data: { notifiedAt: new Date(), notifyResult: result as unknown as Prisma.InputJsonValue } });
  }

  private async close(o: { kind: string; subjectKey: string; customerId: string }, now: Date) {
    await this.prisma.$transaction(async (tx) => {
      const n = await tx.linuxPatchNotice.findUnique({ where: { customerId_kind_subjectKey: { customerId: o.customerId, kind: o.kind, subjectKey: o.subjectKey } } });
      if (!n || n.resolvedAt) return;
      await tx.linuxPatchNotice.update({ where: { id: n.id }, data: { resolvedAt: now } });
      await tx.activityLog.create({ data: this.audit.entry({ action: 'LINUX_NOTICE_RESOLVED', tenantId: n.tenantId ?? undefined, customerId: n.customerId, resource: 'linux_notice', resourceId: n.id, meta: { kind: n.kind, subject: n.subjectKey } }) });
    });
  }

  /** Every condition that holds now, across every customer. Bounded reads. */
  async conditions(now: Date): Promise<Condition[]> {
    const out: Condition[] = [];
    const tenantOf = async (customerIds: string[]) => new Map((await this.prisma.customer.findMany({ where: { id: { in: [...new Set(customerIds)] } }, select: { id: true, tenantId: true } })).map((c) => [c.id, c.tenantId]));
    // 1. Proxmox VE rolling maintenance halted.
    const halted = await this.prisma.pveRollout.findMany({ where: { state: 'halted' }, select: { id: true, customerId: true, tenantId: true, haltCode: true, haltReason: true, current: true, policy: true, cluster: { select: { name: true } } }, take: 500 });
    for (const r of halted) {
      const node = ((r.policy as { order?: string[] }).order ?? [])[r.current] ?? null;
      out.push({ customerId: r.customerId, tenantId: r.tenantId, kind: 'rollout_halted', subjectKey: `pve_rollout:${r.id}`, title: `Maintenance of ${r.cluster.name} halted${node ? ` at ${node}` : ''}`, detail: `${(r.haltCode ?? 'halted').toLowerCase().replace(/_/g, ' ')}: ${r.haltReason ?? ''}`.trim() });
    }
    // 2. Linux deployments paused automatically by their failure threshold.
    const paused = await this.prisma.patchDeployment.findMany({ where: { platform: 'linux', status: 'PAUSED', pausedReason: { startsWith: 'Suspended automatically' } }, select: { id: true, customerId: true, tenantId: true, name: true, pausedReason: true }, take: 500 });
    for (const d of paused) out.push({ customerId: d.customerId, tenantId: d.tenantId, kind: 'ring_halted', subjectKey: `linux_deployment:${d.id}`, title: `Linux deployment ${d.name} paused`, detail: d.pausedReason ?? '' });
    // 3. Failed steps in the last days, each until a later success of the same kind on the same device.
    const since = new Date(now.getTime() - STEP_FAILED_NOTICE_DAYS * 86_400_000);
    const txns = await this.prisma.linuxPackageTxn.findMany({ where: { kind: { in: ['install', 'download'] }, status: { in: [...FAILED_TXN_STATUSES] }, completedAt: { gte: since } }, select: { id: true, customerId: true, tenantId: true, endpointId: true, kind: true, status: true, reason: true, completedAt: true, endpoint: { select: { name: true, hostname: true } } }, orderBy: { completedAt: 'desc' }, take: 500 });
    const later = txns.length ? await this.prisma.linuxPackageTxn.findMany({ where: { endpointId: { in: [...new Set(txns.map((t) => t.endpointId))] }, kind: { in: ['install', 'download'] }, status: 'succeeded', completedAt: { gte: since } }, select: { endpointId: true, kind: true, completedAt: true }, take: 5000 }) : [];
    for (const t of txns) {
      if (later.some((s) => s.endpointId === t.endpointId && s.kind === t.kind && s.completedAt && t.completedAt && s.completedAt > t.completedAt)) continue;
      out.push({ customerId: t.customerId, tenantId: t.tenantId, kind: 'step_failed', subjectKey: `linux_txn:${t.id}`, title: `Linux ${t.kind} on ${t.endpoint.hostname ?? t.endpoint.name} ${t.status === 'failed' ? 'failed' : `ended ${t.status}`}`, detail: t.reason ? `Reason: ${t.reason.replace(/_/g, ' ')}.` : 'No reason was reported.' });
    }
    const ct = await this.prisma.pveCtTxn.findMany({ where: { kind: { in: ['install', 'restart'] }, status: 'failed', completedAt: { gte: since } }, select: { id: true, customerId: true, tenantId: true, guestId: true, kind: true, containerId: true, result: true, completedAt: true }, take: 500 });
    const ctLater = ct.length ? await this.prisma.pveCtTxn.findMany({ where: { guestId: { in: [...new Set(ct.map((t) => t.guestId))] }, status: 'succeeded', completedAt: { gte: since } }, select: { guestId: true, kind: true, completedAt: true }, take: 5000 }) : [];
    for (const t of ct) {
      if (ctLater.some((s) => s.guestId === t.guestId && s.kind === t.kind && s.completedAt && t.completedAt && s.completedAt > t.completedAt)) continue;
      const reason = (t.result as { reason?: string } | null)?.reason;
      out.push({ customerId: t.customerId, tenantId: t.tenantId, kind: 'step_failed', subjectKey: `pve_ct_txn:${t.id}`, title: `Container ${t.containerId} ${t.kind} failed`, detail: reason ? `Reason: ${reason.replace(/_/g, ' ')}.` : 'No reason was reported.' });
    }
    const reb = await this.prisma.linuxReboot.findMany({ where: { state: 'failed', updatedAt: { gte: since } }, select: { id: true, customerId: true, tenantId: true, endpoint: { select: { name: true, hostname: true } }, failures: true }, take: 500 });
    for (const r of reb) {
      const f = Array.isArray(r.failures) ? (r.failures as string[]).slice(0, 5).map((x) => String(x).replace(/_/g, ' ')).join(', ') : '';
      out.push({ customerId: r.customerId, tenantId: r.tenantId, kind: 'step_failed', subjectKey: `linux_reboot:${r.id}`, title: `Reboot of ${r.endpoint.hostname ?? r.endpoint.name} failed its check`, detail: f ? `Failed: ${f}. Left for a person; Rem0te never acts on a failed reboot.` : 'Left for a person; Rem0te never acts on a failed reboot.' });
    }
    const snaps = await this.prisma.pveSnapshot.findMany({ where: { status: 'failed', completedAt: { gte: since } }, select: { id: true, customerId: true, tenantId: true, kind: true, vmid: true, name: true, result: true }, take: 500 });
    for (const s of snaps) {
      const reason = (s.result as { reason?: string } | null)?.reason;
      out.push({ customerId: s.customerId, tenantId: s.tenantId, kind: 'step_failed', subjectKey: `pve_snapshot:${s.id}`, title: `Snapshot ${s.name} of ${s.kind === 'lxc' ? 'container' : 'VM'} ${s.vmid} failed`, detail: reason ? `Reason: ${reason.replace(/_/g, ' ')}.` : 'No reason was reported.' });
    }
    // 4. Clusters whose backup policy one or more guests fail (unknown included: unknown is never backed up).
    const clusters = await this.prisma.pveCluster.findMany({ where: { backupPolicy: { not: Prisma.DbNull } }, select: { id: true, customerId: true, tenantId: true, name: true, backupPolicy: true, discovery: true, discoveredAt: true }, take: 500 });
    for (const c of clusters) {
      const p = readBackupPolicy(c.backupPolicy);
      const d = PveDiscovery.safeParse(c.discovery);
      const old = now.getTime() - c.discoveredAt.getTime() > DISCOVERY_MAX_AGE_MINUTES * 60_000;
      if (!p || !d.success || old) {
        out.push({ customerId: c.customerId, tenantId: c.tenantId, kind: 'backup_stale', subjectKey: `pve_cluster:${c.id}`, title: `Backups of ${c.name} not known`, detail: !p ? 'Its backup policy cannot be read.' : `Its latest discovery is ${!d.success ? 'unreadable' : `more than ${DISCOVERY_MAX_AGE_MINUTES / 60} hours old`}: discover it again.` });
        continue;
      }
      const guests = (d.data.guests ?? []).filter((g) => !g.template).map((g) => ({ kind: g.kind, vmid: g.vmid }));
      const v = evidenceView(d.data, guests, p, now);
      const bad = v.guests.filter((g) => g.state !== 'fresh');
      if (bad.length) {
        out.push({ customerId: c.customerId, tenantId: c.tenantId, kind: 'backup_stale', subjectKey: `pve_cluster:${c.id}`, title: `Backups of ${c.name} not recent`,
          detail: `${bad.length} of ${guests.length} guest(s) fail the ${p.maxAgeHours} h policy: ${bad.slice(0, 12).map((g) => `${g.kind === 'lxc' ? 'container' : 'VM'} ${g.vmid} (${g.state.replace(/_/g, ' ')})`).join(', ')}${bad.length > 12 ? ', …' : ''}.` });
      }
    }
    // 5. Required reboots overdue, and reboots escalated (deferred past the policy's maximum).
    // 0.301 (pm.linux-overdue-threshold-setting): each customer's bound is its reboot policy's overdueHours (72 h
    // without one): read everything past the lowest bound a policy may set, then each against its customer's.
    const inv = await this.prisma.linuxUpdateInventory.findMany({ where: { rebootRequired: true, rebootRequiredSince: { lt: new Date(now.getTime() - REBOOT_OVERDUE_MIN_HOURS * 3_600_000) }, endpoint: { status: { not: 'ARCHIVED' } } }, select: { endpointId: true, customerId: true, tenantId: true, rebootRequired: true, rebootRequiredSince: true, endpoint: { select: { name: true, hostname: true } } }, orderBy: { rebootRequiredSince: 'asc' }, take: 2000 });
    const bounds = new Map<string, number>();
    const invCustomers = [...new Set(inv.map((i) => i.customerId))];
    if (invCustomers.length) for (const r of await this.prisma.linuxRebootPolicy.findMany({ where: { customerId: { in: invCustomers } }, select: { customerId: true, policy: true } })) bounds.set(r.customerId, overdueHoursOf(readRebootPolicy(r.policy)));
    for (const i of inv) {
      const hours = bounds.get(i.customerId) ?? REBOOT_OVERDUE_HOURS;
      if (!rebootOverdue(i, now, hours)) continue;
      out.push({ customerId: i.customerId, tenantId: i.tenantId, kind: 'reboot_overdue', subjectKey: `endpoint:${i.endpointId}`, title: `${i.endpoint.hostname ?? i.endpoint.name} has needed a reboot since ${i.rebootRequiredSince!.toISOString().slice(0, 16).replace('T', ' ')} UTC`, detail: `Longer than ${hours} h${hours === REBOOT_OVERDUE_HOURS ? '' : ' (this customer\'s reboot policy)'}. Rem0te reboots only as the customer's reboot policy and its approvers allow.` });
    }
    const esc = await this.prisma.linuxReboot.findMany({ where: { state: 'escalated' }, select: { endpointId: true, customerId: true, tenantId: true, endpoint: { select: { name: true, hostname: true } } }, take: 500 });
    for (const r of esc) {
      if (out.some((x) => x.kind === 'reboot_overdue' && x.subjectKey === `endpoint:${r.endpointId}`)) continue;
      out.push({ customerId: r.customerId, tenantId: r.tenantId, kind: 'reboot_overdue', subjectKey: `endpoint:${r.endpointId}`, title: `Reboot of ${r.endpoint.hostname ?? r.endpoint.name} escalated`, detail: 'It was deferred more times than the reboot policy allows (people were connected). It is never forced by Rem0te.' });
    }
    // Tenant ids from the customer where a row lacks one.
    const missing = out.filter((c) => !c.tenantId).map((c) => c.customerId);
    if (missing.length) { const m = await tenantOf(missing); for (const c of out) if (!c.tenantId) c.tenantId = m.get(c.customerId) ?? null; }
    return out;
  }
}
