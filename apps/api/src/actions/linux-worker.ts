import { z } from 'zod';
import { isLinuxPlatform } from '../common/platform';
import type { LinuxWorkerArch } from './catalog';

/**
 * The Linux management worker, portal side (0.256, §258,
 * linux.management-worker). Pure: no Nest, no Prisma.
 *
 * The worker (tools/windows-installer/cmd/rem0te-linux-worker) polls
 * POST /enrollment/worker/poll with the device secret, reports what it is
 * (version, its own SHA-256, architecture, the actions it implements) and the
 * results of what it ran, and is handed only the Linux actions due for this
 * computer. Everything it reports is self-reported: it decides only whether
 * the portal offers a plan, which the worker verifies itself.
 */

/** A worker that has not polled for this long is not offered a plan. */
export const LINUX_WORKER_FRESH_MS = 15 * 60_000;

const Bytes = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER).nullable();
const Fs = z.object({ path: z.string().max(64), freeBytes: Bytes, inodesFree: Bytes.optional(), inodesTotal: Bytes.optional() }).strict().nullable();

/**
 * linux.health.check's result (internal/action/linuxhealth.go LinuxHealth).
 * The same bounds as the worker's: change both together. Unknown is null,
 * never false: a database check that did not run is not "ok", and a lock
 * that could not be read is "unknown", not "free".
 */
export const LinuxHealthResult = z.object({
  bootId: z.union([z.literal(''), z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/)]),
  kernel: z.string().max(64),
  uptimeSec: z.number().int().min(0).max(10 * 365 * 86400).nullable(),
  root: Fs,
  var: Fs,
  pm: z.enum(['dpkg', 'rpm', 'apk', 'none']),
  pmLock: z.enum(['free', 'held', 'unknown']),
  pmLocksHeld: z.array(z.string().max(120)).max(16),
  pmDbOk: z.boolean().nullable(),
  pmDbDetail: z.string().max(200),
  autoUpdaters: z.array(z.object({ name: z.string().regex(/^[A-Za-z0-9._@:+-]{1,64}$/), enabled: z.boolean().nullable(), active: z.boolean().nullable() }).strict()).max(16),
  errors: z.array(z.string().max(200)).max(16),
  checkedAt: z.string().max(40),
}).strict();
export type LinuxHealthResult = z.infer<typeof LinuxHealthResult>;

/** What readiness reads about a computer. */
export interface LinuxWorkerFacts {
  platform: string | null;
  linuxWorkerSha256: string | null;
  linuxWorkerArch: string | null;
  linuxWorkerActions: string[];
  linuxWorkerSeenAt: Date | null;
  rustdeskNode: { rustdeskId: string | null; managementId: string | null; agentSecretHash: string | null } | null;
}

/**
 * Why this computer cannot run a Linux action yet, or null. Shown to the
 * requester. `served` is the published worker build for an architecture.
 */
export function linuxWorkerReadiness(ep: LinuxWorkerFacts, key: string, served: (arch: LinuxWorkerArch) => { sha256: string } | null, now: Date): string | null {
  const n = ep.rustdeskNode;
  if (!n?.agentSecretHash || (!n.rustdeskId && !n.managementId)) return 'This computer has no enrolled device identity.';
  if (!isLinuxPlatform(ep.platform)) return 'This action runs on Linux computers only.';
  if (!ep.linuxWorkerSeenAt || now.getTime() - ep.linuxWorkerSeenAt.getTime() > LINUX_WORKER_FRESH_MS) {
    return 'The Linux management worker has not checked in from this computer recently. Install it with the Linux installer\'s --worker option (docs/connecting.md), or check rem0te-linux-worker.service there.';
  }
  if (!ep.linuxWorkerActions.includes(key)) return 'This computer\'s Linux worker does not report support for this action. Update it first.';
  if (ep.linuxWorkerArch !== 'amd64' && ep.linuxWorkerArch !== 'arm64') return 'This computer\'s Linux worker reports an architecture no signed build is published for.';
  const build = served(ep.linuxWorkerArch);
  if (!build) return `No signed Linux worker build is published for ${ep.linuxWorkerArch}, so no plan can name one.`;
  if (ep.linuxWorkerSha256 !== build.sha256) return 'This computer\'s Linux worker is not the currently published signed build; it would refuse the plan. It updates itself when automatic agent updates allow it (Patching → Client updates), or re-run the installer with --worker.';
  return null;
}

/** The worker's actions as reported, kept only when they are Linux catalog keys. */
export function reportedLinuxActions(actions: string[]): string[] {
  return [...new Set(actions.filter((a) => /^linux\.[a-z0-9.]{1,70}@[0-9]{1,3}$/.test(a)))].slice(0, 32);
}

/**
 * The worker's last signed self-update in words (0.313, dm.linux-worker-update-console;
 * the report is §312's "<phase> <from12> <to12>"). Only the phase is kept:
 * the two short builds are dropped, so no part of a digest reaches the page.
 * Null for no report or one that is not a known phase.
 */
export type WorkerUpdatePhase = 'installed' | 'committed' | 'rolled_back' | 'refused' | 'failed';
export const WORKER_UPDATE_TEXT: Record<WorkerUpdatePhase, string> = {
  installed: 'Installed a new signed build; it confirms on its first check-in.',
  committed: 'Updated to a new signed build, which confirmed itself.',
  rolled_back: 'Rolled back: the new build did not confirm within five check-ins, so the previous build was restored.',
  refused: 'Refused an update: a signed pause covered updates, or the download was not the signed build.',
  failed: 'An update could not be installed; it keeps running the build it had.',
};
export function workerUpdatePhase(report: string | null | undefined): { phase: WorkerUpdatePhase; text: string } | null {
  const m = /^(installed|committed|rolled_back|refused|failed) [0-9a-f]{12} [0-9a-f]{12}$/.exec(report ?? '');
  if (!m) return null;
  const phase = m[1] as WorkerUpdatePhase;
  return { phase, text: WORKER_UPDATE_TEXT[phase] };
}

/** What the computer page reads about a Linux computer's worker. */
export interface LinuxWorkerViewFacts {
  platform: string | null;
  linuxWorkerVersion: string | null;
  linuxWorkerSha256: string | null;
  linuxWorkerArch: string | null;
  linuxWorkerSeenAt: Date | null;
  linuxWorkerUpdate: string | null;
}

export type LinuxWorkerState = 'current' | 'outdated' | 'stale' | 'no_build';

/** Display only; never a digest (§312, §314). */
export interface LinuxWorkerView {
  state: LinuxWorkerState;
  version: string | null;
  arch: string | null;
  seenAt: string;
  lastUpdate: { phase: WorkerUpdatePhase; text: string } | null;
  detail: string;
}

/**
 * The Linux management worker on the computer page (0.313,
 * dm.linux-worker-update-console): its build against the published one and
 * its last self-update. Null for a computer that is not Linux or whose worker
 * never polled: no worker, nothing drawn.
 */
export function linuxWorkerView(ep: LinuxWorkerViewFacts, served: (arch: LinuxWorkerArch) => { sha256: string } | null, now: Date): LinuxWorkerView | null {
  if (!isLinuxPlatform(ep.platform) || !ep.linuxWorkerSeenAt) return null;
  const base = { version: ep.linuxWorkerVersion, arch: ep.linuxWorkerArch, seenAt: ep.linuxWorkerSeenAt.toISOString(), lastUpdate: workerUpdatePhase(ep.linuxWorkerUpdate) };
  if (now.getTime() - ep.linuxWorkerSeenAt.getTime() > LINUX_WORKER_FRESH_MS) {
    return { ...base, state: 'stale', detail: 'The Linux management worker has not checked in recently. Check rem0te-linux-worker.service on the computer (systemctl status rem0te-linux-worker).' };
  }
  const arch = ep.linuxWorkerArch === 'amd64' || ep.linuxWorkerArch === 'arm64' ? ep.linuxWorkerArch : null;
  const build = arch ? served(arch) : null;
  if (!build) return { ...base, state: 'no_build', detail: `No signed Linux worker build is published for ${ep.linuxWorkerArch ?? 'this architecture'}, so it cannot be compared or updated.` };
  if (ep.linuxWorkerSha256 !== build.sha256) {
    return { ...base, state: 'outdated', detail: 'Not the published signed build. It updates itself when automatic agent updates allow it (Patching → Client updates).' };
  }
  return { ...base, state: 'current', detail: 'The published signed build.' };
}
