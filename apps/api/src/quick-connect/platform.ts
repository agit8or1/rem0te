/**
 * Which Quick Connect download a request names (0.185, §175).
 *
 * The route used `os in enabled` and then `enabled[os]` on a plain object, and
 * both read the prototype: `GET /public/quick-connect/download/toString` (or
 * `constructor`, `__proto__`) passed both and was served the Linux launcher
 * even with Linux switched off. Now the platform is one of a closed list,
 * compared by value, and its switch is read by name.
 *
 * Pure: no I/O.
 */
export const QUICK_CONNECT_PLATFORMS = ['windows', 'macos', 'linux'] as const;
export type QuickConnectPlatform = (typeof QUICK_CONNECT_PLATFORMS)[number];

export interface QuickConnectSwitches { quickConnectWindows: boolean; quickConnectMacos: boolean; quickConnectLinux: boolean }

/** The platform, or 'unknown' (not one of the list) or 'disabled' (its switch is off). */
export function quickConnectPlatform(os: unknown, s: QuickConnectSwitches): QuickConnectPlatform | 'unknown' | 'disabled' {
  if (typeof os !== 'string') return 'unknown';
  const p = QUICK_CONNECT_PLATFORMS.find((x) => x === os);
  if (!p) return 'unknown';
  const on = p === 'windows' ? s.quickConnectWindows : p === 'macos' ? s.quickConnectMacos : s.quickConnectLinux;
  return on === true ? p : 'disabled';
}
