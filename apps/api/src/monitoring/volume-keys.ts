/**
 * Linux and macOS volumes in the drive monitors (0.246, §243,
 * mon.disk-forecast-posix-volumes; docs/monitoring.md "Linux and macOS
 * volumes").
 *
 * Pure but for a hash: no clock, no database. DRIVE_FREE and DISK_FORECAST
 * read the inventory pass's volume list and the volume history recorded from
 * it. A Windows agent reports drive letters (`C:`); the Linux and macOS
 * agents report mount points (`/`, `/home`, `/Volumes/Backup`) in the same
 * `drive` field, with the filesystem type in `fsType` (public/linux-agent.ts
 * and public/macos-agent.ts, `disks_json`). Until 0.246 both monitors took
 * letters only, so a filling `/` was forecast on the Performance tab and never
 * alerted.
 *
 * What the agents send, and so all this reads:
 *   drive   the mount point, printable ASCII without `"` or `\`, cut to 16
 *           characters by the agent and again by the inventory
 *           (sanitizeDisks). Two mounts sharing their first 16 characters
 *           are one volume here, as they already are in the volume history.
 *   fsType  Linux: from `df -T` (absent when `df` has no -T); macOS: from
 *           `mount`. Never a read-only flag: neither agent reports one.
 *
 * Nothing new is asked of an agent. A mount reaches an alert key only through
 * mountKeyOf: the mount itself when it is short and plain, a hash of it
 * otherwise, so the key is bounded and carries no character the mount could
 * smuggle in. A Windows drive keeps driveKeyOf's key exactly (engine.ts), so
 * every alert open before 0.246 goes on deduplicating as it did.
 */
import { createHash } from 'node:crypto';

/** The longest mount point taken from a report or a parameter (the inventory keeps 16; this is the bound, not the expectation). */
export const MOUNT_MAX = 64;
/** What the inventory keeps of a mount point (sanitizeDisks, `str(o.drive, 16)`): a parameter is compared on this much. */
export const MOUNT_REPORTED = 16;
/** A mount point in a parameter: absolute, printable ASCII, no quote or backslash (the agents strip both). */
export const MOUNT_INPUT = /^\/[\x20\x21\x23-\x5b\x5d-\x7e]{0,63}$/;
/** A mount kept as is in an alert key: plain characters, short. Anything else is hashed. */
const MOUNT_PLAIN = /^\/[A-Za-z0-9._/-]{0,47}$/;

/**
 * Filesystems that are never a volume to alert on: memory-backed, kernel
 * pseudo-filesystems, container layers, snaps and optical media (read-only by
 * nature). The Linux agent already leaves most of these out; an older agent
 * or `df` without -T may not, and macOS reports devfs and autofs.
 */
export const PSEUDO_FS: ReadonlySet<string> = new Set([
  'tmpfs', 'devtmpfs', 'ramfs', 'squashfs', 'overlay', 'overlayfs', 'aufs', 'proc', 'sysfs', 'cgroup', 'cgroup2', 'efivarfs',
  'nsfs', 'tracefs', 'debugfs', 'securityfs', 'pstore', 'bpf', 'configfs', 'fusectl', 'mqueue', 'hugetlbfs', 'devpts',
  'binfmt_misc', 'autofs', 'rpc_pipefs', 'selinuxfs', 'devfs', 'fdesc', 'nullfs', 'iso9660', 'cd9660', 'udf',
]);
/**
 * Mount points that are never a volume to alert on: these trees (the mount
 * itself or anything under it). `/run` alone, not its tree: removable media
 * mount under /run/media on some distributions.
 */
export const PSEUDO_MOUNT_TREES: readonly string[] = [
  '/proc', '/sys', '/dev', '/run/user', '/run/lock', '/run/snapd', '/snap', '/var/lib/docker', '/var/lib/containers', '/private/var/vm',
];
export const PSEUDO_MOUNTS: readonly string[] = ['/run'];
/**
 * macOS system volumes, as plain prefixes: what is left of their paths after
 * the cut to 16 characters (`/System/Volumes/VM` arrives as
 * `/System/Volumes/`). The macOS agent already leaves them out.
 */
export const PSEUDO_MOUNT_PREFIXES: readonly string[] = ['/System/Volumes', '/Library/Develop'];

export type Volume = { kind: 'drive'; id: string } | { kind: 'mount'; id: string };

/**
 * One reported volume, or null when it is neither: `C:` (any case) is a
 * drive; an absolute path is a mount, cut to what the inventory keeps and
 * with trailing slashes dropped; anything else (empty, relative, a control
 * character, too long) is nothing.
 */
export function volumeOf(raw: unknown, driveLetter: RegExp): Volume | null {
  if (typeof raw !== 'string') return null;
  const t = raw.trim();
  if (driveLetter.test(t.toUpperCase())) return { kind: 'drive', id: t.toUpperCase() };
  return mountOf(t);
}

/** A mount point from a report or a parameter, normalised; null if it is not one. */
export function mountOf(raw: unknown): Extract<Volume, { kind: 'mount' }> | null {
  if (typeof raw !== 'string') return null;
  const t = raw.trim();
  if (!MOUNT_INPUT.test(t) || t.length > MOUNT_MAX) return null;
  // Cut first, then drop trailing slashes: `/mnt/backup-dis/x…` and the
  // `/mnt/backup-dis/` the inventory kept of it are both `/mnt/backup-dis`.
  const cut = t.slice(0, MOUNT_REPORTED);
  return { kind: 'mount', id: cut.replace(/\/+$/, '') || '/' };
}

/** A parameter's mount, normalised the same way (zod transform): `/home/` is `/home`. */
export const mountParam = (v: string): string => mountOf(v)?.id ?? v;

/** True when this mount, or its filesystem as reported, is never alerted on. */
export function isPseudoVolume(mount: string, fsType: unknown): boolean {
  const fs = typeof fsType === 'string' ? fsType.trim().toLowerCase() : '';
  if (fs && (PSEUDO_FS.has(fs) || fs.startsWith('fuse.'))) return true;
  return PSEUDO_MOUNTS.includes(mount) || PSEUDO_MOUNT_TREES.some((p) => mount === p || mount.startsWith(`${p}/`))
    || PSEUDO_MOUNT_PREFIXES.some((p) => mount.startsWith(p));
}

/**
 * The alert key's last part for a mount: the mount itself when it is plain
 * and short (`/`, `/home`, `/srv/data`), else `~` and 16 hex characters of
 * its SHA-256. Neither form can be a drive letter (no `/`, no `~`), nor
 * each other (a plain one starts with `/`), and both are stable across
 * releases: nothing here depends on anything but the mount.
 */
export function mountSuffix(mount: string): string {
  return MOUNT_PLAIN.test(mount) ? mount : `~${createHash('sha256').update(mount, 'utf8').digest('hex').slice(0, 16)}`;
}

/**
 * Whether a rule's volume parameters cover this volume. A rule that names any
 * volume (`drives` or `mounts`) covers only the named ones, so a monitor
 * narrowed to D: before 0.246 stays narrowed to D:. One that names none
 * covers every volume but `exceptDrives`, `exceptMounts` and, for mounts, the
 * pseudo-filesystems (never, even when named).
 */
export function covers(
  p: { drives: string[]; exceptDrives: string[]; mounts?: string[]; exceptMounts?: string[] },
  v: Volume, fsType: unknown,
): boolean {
  const mounts = p.mounts ?? [], exceptMounts = p.exceptMounts ?? [];
  const named = p.drives.length > 0 || mounts.length > 0;
  if (v.kind === 'drive') {
    if (named && !p.drives.includes(v.id)) return false;
    return !p.exceptDrives.includes(v.id);
  }
  if (isPseudoVolume(v.id, fsType)) return false;
  if (named && !mounts.includes(v.id)) return false;
  return !exceptMounts.includes(v.id);
}
