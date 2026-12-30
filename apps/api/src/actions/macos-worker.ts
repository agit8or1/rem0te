import { isMacPlatform } from '../common/platform';
import type { LinuxWorkerArch } from './catalog';

/**
 * The macOS management worker, portal side (0.310, macos.management-worker,
 * the owner's decision of 2026-12-28). Pure: no Nest, no Prisma.
 *
 * The worker (tools/windows-installer/cmd/rem0te-macos-worker) polls
 * POST /enrollment/worker/poll like the Linux worker, with workerOs "macos",
 * and reports its version, its own SHA-256, its architecture and its last
 * self-update. It is handed no plan (its catalog is empty); it is asked only
 * to update itself. This is what the computer page says about it.
 */

/** A worker that has not polled for this long is "not checking in". */
export const MACOS_WORKER_FRESH_MS = 15 * 60_000;

export interface MacosWorkerFacts {
  platform: string | null;
  macosWorkerVersion: string | null;
  macosWorkerSha256: string | null;
  macosWorkerArch: string | null;
  macosWorkerSeenAt: Date | null;
  macosWorkerUpdate: string | null;
}

export type MacosWorkerState = 'current' | 'outdated' | 'stale' | 'no_build';

export interface MacosWorkerView {
  state: MacosWorkerState;
  version: string | null;
  arch: string | null;
  seenAt: string;
  update: string | null;
  detail: string;
}

/**
 * Null for a computer that is not a Mac or whose worker never polled (no
 * worker: nothing to show). `served` is the published build for an architecture.
 */
export function macosWorkerView(ep: MacosWorkerFacts, served: (arch: LinuxWorkerArch) => { sha256: string } | null, now: Date): MacosWorkerView | null {
  if (!isMacPlatform(ep.platform) || !ep.macosWorkerSeenAt) return null;
  const base = { version: ep.macosWorkerVersion, arch: ep.macosWorkerArch, seenAt: ep.macosWorkerSeenAt.toISOString(), update: ep.macosWorkerUpdate };
  if (now.getTime() - ep.macosWorkerSeenAt.getTime() > MACOS_WORKER_FRESH_MS) {
    return { ...base, state: 'stale', detail: 'The macOS management worker has not checked in recently. Check the com.rem0te.worker LaunchDaemon on the Mac (sudo launchctl print system/com.rem0te.worker).' };
  }
  const arch = ep.macosWorkerArch === 'amd64' || ep.macosWorkerArch === 'arm64' ? ep.macosWorkerArch : null;
  const build = arch ? served(arch) : null;
  if (!build) return { ...base, state: 'no_build', detail: `No signed macOS worker build is published for ${ep.macosWorkerArch ?? 'this architecture'}, so it cannot be compared or updated.` };
  if (ep.macosWorkerSha256 !== build.sha256) {
    return { ...base, state: 'outdated', detail: 'Not the published signed build. It updates itself when automatic agent updates allow it (Patching → Client updates).' };
  }
  return { ...base, state: 'current', detail: 'The published signed build.' };
}
