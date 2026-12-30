/**
 * Per-container approval rules and maintenance windows for LXC Method B
 * (0.311, §317, pm.pve-ct-approval-rules; the owner's decision of 2026-12-28).
 *
 * A rule belongs to one container identity: its cluster, its CTID and the
 * container's own creation time (ctime) from the signed discovery. A new
 * container under a reused CTID has another ctime, so it never inherits the
 * rule; a container with no known ctime cannot have one.
 *
 * What it decides is limited to SCAN and PREVIEW: inside its weekly window
 * the sweep asks for a scan and then a preview of the packages the rule
 * names. Each is an ordinary plan with its own approver (or the customer's
 * direct mode). An INSTALL is never asked for by a rule or a window: it is
 * still a completed preview approved by two people with the exact
 * transaction shown. Pure: zod and patch-policy's window functions.
 */
import { z } from 'zod';
import { WeeklyWindow, occurrenceAt } from '../actions/patch-policy';

export const CT_PACKAGE_RULES = ['all', 'only', 'except'] as const;
export type CtPackageRule = (typeof CT_PACKAGE_RULES)[number];
/** A package name as the container's package manager prints it. */
export const CT_PACKAGE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9+._:~-]{0,127}$/;
export const CT_MAX_PACKAGES = 50;
/** Less than this left in a window and the sweep asks for nothing more in it. */
export const CT_MIN_LEFT_MS = 15 * 60_000;

export const CtPolicy = z.object({
  /** Which installable updates a scheduled preview names: every one, only these, or every one but these. */
  packageRule: z.enum(CT_PACKAGE_RULES),
  packages: z.array(z.string().regex(CT_PACKAGE_NAME_RE)).max(CT_MAX_PACKAGES).default([]),
  window: WeeklyWindow,
  scan: z.boolean(),
  preview: z.boolean(),
}).strict()
  .refine((p) => p.packageRule === 'all' ? p.packages.length === 0 : p.packages.length > 0, { message: 'name packages for "only" or "except", and none for "all"' })
  .refine((p) => new Set(p.packages).size === p.packages.length, { message: 'a package is named twice' })
  .refine((p) => p.scan || p.preview, { message: 'a rule asks for a scan, a preview or both' });
export type CtPolicy = z.infer<typeof CtPolicy>;

/** The identity a rule is bound to. */
export interface CtIdentity { clusterId: string; vmid: number; ctime: string }
export function ctIdentityOf(g: { clusterId: string; vmid: number; ctime: string | null; kind: string }): CtIdentity | null {
  if (g.kind !== 'lxc' || !g.ctime || !/^[0-9]{1,12}$/.test(g.ctime)) return null;
  return { clusterId: g.clusterId, vmid: g.vmid, ctime: g.ctime };
}
/** Whether a rule applies to this live guest: the same cluster, CTID and creation time, and not retired. */
export function ctRuleApplies(rule: CtIdentity, g: { clusterId: string; vmid: number; ctime: string | null; kind: string; retiredAt: Date | null }): boolean {
  const id = ctIdentityOf(g);
  return !!id && !g.retiredAt && id.clusterId === rule.clusterId && id.vmid === rule.vmid && id.ctime === rule.ctime;
}

/** The window open at `now` with enough left to ask, or null. Its key is the occurrence's UTC start (patch-policy's one occurrence function). */
export function ctWindowAt(now: Date, w: CtPolicy['window']): { key: string; start: Date; end: Date } | null {
  const o = occurrenceAt(now, w);
  if (!o || o.end.getTime() - now.getTime() < CT_MIN_LEFT_MS) return null;
  return { key: o.start.toISOString(), start: o.start, end: o.end };
}

/** The packages a scheduled preview names, from the container's latest scan: never a kernel and never a held package. */
export function ctPreviewPackages(p: Pick<CtPolicy, 'packageRule' | 'packages'>, updates: { name: string; arch: string; candidate: string; kernel: boolean; held: boolean }[]): { name: string; arch: string; version: string }[] {
  const named = new Set(p.packages);
  return updates
    .filter((u) => !u.kernel && !u.held && (p.packageRule === 'all' || (p.packageRule === 'only' ? named.has(u.name) : !named.has(u.name))))
    .slice(0, 200)
    .map((u) => ({ name: u.name, arch: u.arch, version: u.candidate }))
    .sort((x, y) => `${x.name}\u0000${x.arch}`.localeCompare(`${y.name}\u0000${y.arch}`));
}

/** What the sweep does next for one rule in one window. Never an install. */
export type CtStep = { do: 'scan' } | { do: 'preview' } | { do: 'nothing'; why: string };
export function ctNextStep(p: Pick<CtPolicy, 'scan' | 'preview'>, w: { key: string; start: Date }, s: { scanKey: string | null; previewKey: string | null; scannedAt: Date | null }): CtStep {
  if (p.scan && s.scanKey !== w.key) return { do: 'scan' };
  if (p.preview && s.previewKey !== w.key) {
    if (!s.scannedAt || s.scannedAt.getTime() < w.start.getTime()) return p.scan ? { do: 'nothing', why: 'waiting for this window\'s scan' } : { do: 'nothing', why: 'no scan in this window: a preview needs one (turn on the scan)' };
    return { do: 'preview' };
  }
  return { do: 'nothing', why: 'this window\'s steps were asked for' };
}
