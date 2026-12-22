/**
 * Removable storage (0.267, sec.removable-storage, §270): what the device
 * page says about removable storage, from facts already read. Pure: no
 * clock, no database. The unit test (scripts/unit-removable-storage.mjs)
 * runs exactly what the API runs.
 *
 *   - the mode (block, read-only, allow, custom, unknown) and the four
 *     classes windows.storage.removable can set, from the newest
 *     security_baseline's deviceControl section (controls.ts storageMode);
 *   - who set the values: Rem0te (they are what its last applied run read
 *     back), changed since Rem0te set them, something else, nobody, not
 *     read since Rem0te's change, or unknown;
 *   - the restore a recorded run offers: its classes and the values it read
 *     before it wrote, exactly as the device reported them.
 *
 * Unknown is never "allowed", "blocked" or "Rem0te's".
 */
import { type DcState, type DeviceControlReport, storageMode, type StoragePolicyMode } from '../security-center/controls';
import { STORAGE_CLASSES, STORAGE_CLASS_INFO, STORAGE_TOKENS, type StorageClass, type StorageToken } from '../actions/catalog';

/** The baseline's class ids for the action's classes. */
export const REPORT_CLASS: Readonly<Record<StorageClass, string>> = { removable_disks: 'removableDisks', cd_dvd: 'cdDvd', wpd: 'wpd', tape: 'tape' };

/** A token as the baseline reports the same value. */
export const TOKEN_STATE: Readonly<Record<StorageToken, DcState>> = { absent: 'not_set', 0: 'not_denied', 1: 'denied' } as Record<StorageToken, DcState>;

export const MANAGED_BY = ['rem0te', 'changed', 'other', 'none', 'not_read_since', 'unknown'] as const;
export type StorageManagedBy = (typeof MANAGED_BY)[number];

export const MANAGED_WORDS: Readonly<Record<StorageManagedBy, string>> = {
  rem0te: 'Set by Rem0te: the values are the ones its last change read back.',
  changed: 'Changed since Rem0te set it: a Group Policy refresh, an MDM, a script or a person has changed a value Rem0te wrote.',
  other: 'Set by something other than Rem0te (a Group Policy, an MDM, a script or a person). Rem0te will not overwrite it.',
  none: 'Not set: no removable-storage policy value is set for these classes.',
  not_read_since: 'Not read since Rem0te\'s last change: the next security check reads it.',
  unknown: 'Not known: the values could not all be read.',
};

/** What a succeeded run of the action applied, as it read the values back. */
export interface AppliedRun {
  jobId: string;
  at: number;
  mode: string;
  classes: StorageClass[];
  /** after.<class>.<read|write> as read back. */
  after: Partial<Record<StorageClass, { read: StorageToken; write: StorageToken }>>;
  /** before.<class>.<read|write> as read before writing. */
  before: Partial<Record<StorageClass, { read: StorageToken; write: StorageToken }>>;
  changed: number;
}

const isToken = (v: unknown): v is StorageToken => typeof v === 'string' && (STORAGE_TOKENS as readonly string[]).includes(v);
const isClass = (v: unknown): v is StorageClass => typeof v === 'string' && (STORAGE_CLASSES as readonly string[]).includes(v);

/**
 * A run's facts from its stored job params and result, or null when it is
 * not a complete, succeeded, readable run of this action. Only closed
 * tokens are kept; anything else makes the run unusable, never repaired.
 */
export function appliedRun(jobId: string, at: number, params: unknown, result: unknown): AppliedRun | null {
  const p = params && typeof params === 'object' ? (params as Record<string, unknown>) : {};
  const r = result && typeof result === 'object' ? (result as Record<string, unknown>) : {};
  const obs = r.observed && typeof r.observed === 'object' ? (r.observed as Record<string, unknown>) : null;
  if (r.outcome !== 'succeeded' || !obs || obs.effective !== 'true' || !Array.isArray(p.classes) || !p.classes.every(isClass) || p.classes.length === 0) return null;
  const classes = p.classes as StorageClass[];
  const before: AppliedRun['before'] = {}, after: AppliedRun['after'] = {};
  for (const c of classes) {
    const b = [obs[`before.${c}.read`], obs[`before.${c}.write`]], a = [obs[`after.${c}.read`], obs[`after.${c}.write`]];
    if (!b.every(isToken) || !a.every(isToken)) return null;
    before[c] = { read: b[0] as StorageToken, write: b[1] as StorageToken };
    after[c] = { read: a[0] as StorageToken, write: a[1] as StorageToken };
  }
  const changed = Number(obs.changed);
  return { jobId, at, mode: typeof p.mode === 'string' ? p.mode : '', classes, before, after, changed: Number.isInteger(changed) ? changed : 0 };
}

export interface StorageView {
  mode: StoragePolicyMode;
  words: string;
  mdmSets: boolean;
  denyAll: DcState;
  usbStorageDriver: string;
  classes: { id: StorageClass; label: string; read: DcState; write: DcState }[];
  managedBy: StorageManagedBy;
  managedWords: string;
}

/**
 * The device page's view: the mode, the four classes as read, and who set
 * them. `report` is the newest baseline's (controls.ts deviceControlReport),
 * read at `checkedAt`; `last` is the newest run that applied values, or null.
 */
export function storageView(report: DeviceControlReport, checkedAt: number | null, last: AppliedRun | null): StorageView {
  const m = storageMode(report);
  const classes = STORAGE_CLASSES.map((id) => {
    const c = report.reported ? report.removableStorage.classes.find((x) => x.id === REPORT_CLASS[id]) : null;
    return { id, label: STORAGE_CLASS_INFO[id].label, read: c?.access.read ?? 'unknown', write: c?.access.write ?? 'unknown' };
  });
  let managedBy: StorageManagedBy;
  const known = report.reported && classes.every((c) => c.read !== 'unknown' && c.write !== 'unknown');
  if (last && (checkedAt === null || checkedAt < last.at)) managedBy = 'not_read_since';
  else if (!known) managedBy = 'unknown';
  else if (last) {
    const same = last.classes.every((c) => {
      const now = classes.find((x) => x.id === c)!;
      return now.read === TOKEN_STATE[last.after[c]!.read] && now.write === TOKEN_STATE[last.after[c]!.write];
    });
    const others = classes.filter((c) => !last.classes.includes(c.id)).some((c) => c.read !== 'not_set' || c.write !== 'not_set');
    managedBy = !same ? 'changed' : others ? 'other' : 'rem0te';
  } else {
    managedBy = classes.some((c) => c.read !== 'not_set' || c.write !== 'not_set') ? 'other' : 'none';
  }
  if (m.mdmSets && managedBy !== 'unknown' && managedBy !== 'not_read_since') managedBy = 'other';
  return {
    mode: m.mode, words: m.words, mdmSets: m.mdmSets, denyAll: m.basis.denyAll, usbStorageDriver: m.basis.usbStorageDriver,
    classes, managedBy, managedWords: m.mdmSets && managedBy === 'other' ? 'An MDM sets removable-storage policy on this device (its Storage deny-write value). Change it in the MDM; Rem0te will not overwrite it.' : MANAGED_WORDS[managedBy],
  };
}

/** The restore a run offers: exactly the values it read before writing, for its classes. Null when it wrote nothing. */
export function restoreParams(run: AppliedRun): { mode: 'restore'; classes: StorageClass[]; previous: Partial<Record<StorageClass, { read: StorageToken; write: StorageToken }>> } | null {
  if (run.changed < 1) return null;
  return { mode: 'restore', classes: run.classes, previous: Object.fromEntries(run.classes.map((c) => [c, run.before[c]!])) };
}
