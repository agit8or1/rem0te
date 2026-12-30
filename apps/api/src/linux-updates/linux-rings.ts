import { z } from 'zod';
import { LINUX_INSTALL_RESULT_FIELD } from './linux-reboot';

/**
 * Linux deployment rings (0.261, §263, pm.linux-rings). Pure: no Nest, no
 * Prisma. A Linux deployment is a PatchDeployment with platform 'linux': the
 * same rings, soak, failure threshold, pause and resume as a Windows one
 * (docs/staged-patching.md), the same gate shape (patch-policy.ts
 * evaluateLinuxRingGate), and three Linux additions kept in its `linux`
 * settings:
 *
 *  - each ring's kind: canary, pilot, production or custom (a name);
 *  - a per-site concurrency limit: at most this many computers of one site
 *    in maintenance at once;
 *  - redundancy groups: never two members of one group in maintenance at once.
 *
 * "In maintenance" is a computer with a live install or reboot plan, or a
 * reboot in flight. maintenanceSlots says which of a ring's computers may
 * start now and why each other one waits; the reboot request refuses one
 * that may not (LinuxRebootService), and so does the install request
 * (LinuxPackagesService, wired at batch 11's integration: RING_HOLDS_INSTALL).
 *
 * A ring's per-distribution manifests: its computers grouped by
 * (package manager, OS id, version id, architecture), each group's pending
 * packages from their latest signed scans. The exact per-computer
 * transaction manifest is the install action's (rem0te-linux-txn/1).
 */

export const LINUX_RINGS_SCHEMA = 'rem0te-linux-rings/1';
export const RING_KINDS = ['canary', 'pilot', 'production', 'custom'] as const;
export type RingKind = (typeof RING_KINDS)[number];
export const MAX_LINUX_RINGS = 5;
export const MAX_RING_DEVICES = 200;
const Id = z.string().regex(/^[A-Za-z0-9_-]{8,64}$/);

export const LinuxRingDef = z.object({
  kind: z.enum(RING_KINDS),
  /** A custom ring's name; the other kinds are named by their kind. */
  name: z.string().min(1).max(40).regex(/^[A-Za-z0-9 ._-]+$/).nullable(),
  endpointIds: z.array(Id).min(1).max(MAX_RING_DEVICES),
}).strict().superRefine((r, ctx) => {
  if ((r.kind === 'custom') !== (r.name !== null)) ctx.addIssue({ code: 'custom', path: ['name'], message: 'a custom ring has a name, and only a custom ring' });
});
export type LinuxRingDef = z.infer<typeof LinuxRingDef>;

export const RedundancyGroup = z.object({
  name: z.string().min(1).max(60).regex(/^[A-Za-z0-9 ._:-]+$/),
  endpointIds: z.array(Id).min(2).max(50),
}).strict();

export const CreateLinuxDeployment = z.object({
  businessId: Id,
  name: z.string().min(3).max(120),
  rings: z.array(LinuxRingDef).min(1).max(MAX_LINUX_RINGS),
  soakHours: z.number().int().min(0).max(168),
  failureThreshold: z.number().int().min(0).max(50),
  siteConcurrency: z.number().int().min(1).max(50),
  redundancyGroups: z.array(RedundancyGroup).max(50),
  requireHealthCheck: z.boolean(),
}).strict().superRefine((d, ctx) => {
  const all = d.rings.flatMap((r) => r.endpointIds);
  if (new Set(all).size !== all.length) ctx.addIssue({ code: 'custom', path: ['rings'], message: 'a computer is in two rings' });
  if (d.rings[0]?.kind === 'canary' && d.rings[0].endpointIds.length > 5) ctx.addIssue({ code: 'custom', path: ['rings', 0], message: 'a canary ring holds at most 5 computers' });
  const inRings = new Set(all);
  const grouped = d.redundancyGroups.flatMap((g) => g.endpointIds);
  if (new Set(grouped).size !== grouped.length) ctx.addIssue({ code: 'custom', path: ['redundancyGroups'], message: 'a computer is in two redundancy groups' });
  if (grouped.some((e) => !inRings.has(e))) ctx.addIssue({ code: 'custom', path: ['redundancyGroups'], message: 'a redundancy group names a computer that is in no ring' });
  if (new Set(d.redundancyGroups.map((g) => g.name)).size !== d.redundancyGroups.length) ctx.addIssue({ code: 'custom', path: ['redundancyGroups'], message: 'two groups share a name' });
});
export type CreateLinuxDeployment = z.infer<typeof CreateLinuxDeployment>;

/** What a Linux deployment's `linux` column holds. ringsOpenedAt[i] is when ring i was opened (ring 0 at creation). */
export const LinuxRingSettings = z.object({
  schema: z.literal(LINUX_RINGS_SCHEMA),
  kinds: z.array(z.object({ kind: z.enum(RING_KINDS), name: z.string().max(40).nullable() }).strict()).min(1).max(MAX_LINUX_RINGS),
  siteConcurrency: z.number().int().min(1).max(50),
  redundancyGroups: z.array(RedundancyGroup).max(50),
  requireHealthCheck: z.boolean(),
  ringsOpenedAt: z.array(z.string().datetime().nullable()).min(1).max(MAX_LINUX_RINGS),
}).strict();
export type LinuxRingSettings = z.infer<typeof LinuxRingSettings>;

export function ringName(k: { kind: RingKind; name: string | null }, i: number): string {
  if (k.kind === 'custom') return k.name ?? `Ring ${i}`;
  return { canary: 'Canary', pilot: 'Pilot', production: 'Production' }[k.kind];
}

// ── Maintenance slots ───────────────────────────────────────────────────────

export interface SlotDevice { endpointId: string; siteId: string | null; inMaintenance: boolean; done: boolean }
export interface Slot { endpointId: string; may: boolean; why: string | null }

/**
 * Which computers may start maintenance now. `devices` are every computer
 * of the deployment (all rings: a group member in another ring still
 * counts), `candidates` the ones asking. Order matters: earlier candidates
 * take a slot first, as a request would.
 */
export function maintenanceSlots(devices: SlotDevice[], candidates: string[], siteConcurrency: number, groups: { name: string; endpointIds: string[] }[], names: Map<string, string> = new Map()): Slot[] {
  const byId = new Map(devices.map((d) => [d.endpointId, d]));
  const busy = new Set(devices.filter((d) => d.inMaintenance).map((d) => d.endpointId));
  const groupOf = new Map<string, { name: string; endpointIds: string[] }>();
  for (const g of groups) for (const e of g.endpointIds) groupOf.set(e, g);
  const site = (e: string) => byId.get(e)?.siteId ?? 'no-site';
  const out: Slot[] = [];
  for (const e of candidates) {
    const d = byId.get(e);
    if (!d) { out.push({ endpointId: e, may: false, why: 'Not in this deployment.' }); continue; }
    if (d.done) { out.push({ endpointId: e, may: false, why: 'Already installed and verified in this ring.' }); continue; }
    if (busy.has(e)) { out.push({ endpointId: e, may: false, why: 'In maintenance now.' }); continue; }
    const g = groupOf.get(e);
    const peer = g?.endpointIds.find((x) => x !== e && busy.has(x));
    if (g && peer) { out.push({ endpointId: e, may: false, why: `Redundancy group ${g.name}: ${names.get(peer) ?? peer} is in maintenance; never two members at once.` }); continue; }
    const atSite = [...busy].filter((x) => site(x) === site(e)).length;
    if (atSite >= siteConcurrency) { out.push({ endpointId: e, may: false, why: `This site already has ${atSite} computer(s) in maintenance, its limit.` }); continue; }
    busy.add(e);
    out.push({ endpointId: e, may: true, why: null });
  }
  return out;
}

// ── Per-distribution manifests ──────────────────────────────────────────────

export interface ManifestDevice {
  endpointId: string;
  pm: string | null;
  osId: string | null;
  versionId: string | null;
  arch: string | null;
  packages: { name: string; arch: string; installed: string | null; candidate: string; repo: string; kernel: boolean; security: boolean | null }[];
}
export interface ManifestGroup {
  key: string;
  pm: string;
  osId: string;
  versionId: string;
  arch: string;
  endpointIds: string[];
  /** Each package and candidate version, and how many of the group's computers report it. */
  packages: { name: string; arch: string; candidate: string; repo: string; kernel: boolean; security: boolean | null; devices: number }[];
  /** Computers whose scan could not name one of the four: never grouped with others. */
  unknown: boolean;
}

/** Group computers by (package manager, OS id, version id, architecture). A computer missing any of them is its own group. */
export function manifestGroups(devices: ManifestDevice[]): ManifestGroup[] {
  const groups = new Map<string, ManifestGroup>();
  for (const d of devices) {
    const unknown = !d.pm || !d.osId || !d.versionId || !d.arch;
    const key = unknown ? `unknown:${d.endpointId}` : `${d.pm}|${d.osId}|${d.versionId}|${d.arch}`;
    let g = groups.get(key);
    if (!g) {
      g = { key, pm: d.pm ?? 'unknown', osId: d.osId ?? 'unknown', versionId: d.versionId ?? 'unknown', arch: d.arch ?? 'unknown', endpointIds: [], packages: [], unknown };
      groups.set(key, g);
    }
    g.endpointIds.push(d.endpointId);
    for (const p of d.packages) {
      const hit = g.packages.find((x) => x.name === p.name && x.arch === p.arch && x.candidate === p.candidate && x.repo === p.repo);
      if (hit) hit.devices++;
      else g.packages.push({ name: p.name, arch: p.arch, candidate: p.candidate, repo: p.repo, kernel: p.kernel, security: p.security, devices: 1 });
    }
  }
  const out = [...groups.values()];
  for (const g of out) g.packages.sort((a, b) => a.name.localeCompare(b.name) || a.candidate.localeCompare(b.candidate));
  return out.sort((a, b) => a.key.localeCompare(b.key));
}

/**
 * The install verification in a linux.packages.install result (the batch 11
 * result contract): `verified` true, false or null under LINUX_INSTALL_RESULT_FIELD
 * (the worker's `linuxPackages`, integration), whose `kind` must be 'install'.
 * Anything else, or a missing field, is null: unknown, which never passes.
 */
export function installVerification(result: unknown): boolean | null {
  const r = (result ?? null) as Record<string, unknown> | null;
  const v = (r?.[LINUX_INSTALL_RESULT_FIELD] ?? null) as { kind?: unknown; verified?: unknown; verifiedBy?: unknown } | null;
  if (!v || typeof v !== 'object' || v.kind !== 'install') return null;
  if (v.verified === true && v.verifiedBy === 'package-db') return true;
  if (v.verified === false) return false;
  return null;
}

/** A linux.health.check result's verdict for the gate: the database check ok and no lock held; null when it could not tell. */
export function healthVerdict(outcome: string | null, result: unknown): boolean | null {
  if (outcome !== 'succeeded') return outcome === 'failed' ? false : null;
  const h = ((result ?? null) as { linuxHealth?: { pmDbOk?: unknown; pmLock?: unknown } } | null)?.linuxHealth;
  if (!h) return null;
  if (h.pmDbOk === false) return false;
  if (h.pmDbOk !== true) return null;
  return h.pmLock === 'held' ? false : true;
}
