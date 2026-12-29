/**
 * The verified Linux and macOS install command, built by the server
 * (0.212, sec.posix-verified-everywhere, docs/security-invariants.md §207).
 *
 * The console builds the same command in the browser
 * (apps/web/lib/posix-verified.ts, verifiedCommand); this is the copy the
 * public API's enrolment answer (POST /public-api/v1/enrollment/tokens,
 * `install.verifiedCommand`) returns, so an integration that hands out
 * install commands can hand out the one that checks signatures. The two
 * must produce the same text: e2e-posix-verified-install compares them.
 *
 * Pure: no import, no I/O. Every value interpolated has passed a closed
 * pattern here; anything else gives null, never a command with it in.
 */
export type PosixOs = 'linux' | 'macos';

export interface PosixCommandPins {
  rootSha256: string | null;
  bootstrapSha256: string | null;
  relayHost: string | null;
  relayKey: string | null;
}

const HEX64 = /^[0-9a-f]{64}$/;
const HOST = /^[A-Za-z0-9._-]{1,253}$/;
const KEY = /^[A-Za-z0-9+/]{16,512}={0,2}$/;
const TOKEN = /^[0-9A-Fa-f]{16,128}$/;
/** What the bootstrap's --portal accepts: https://host[:port], or plain http only to this computer. No path. */
const PORTAL_HOST = /^[A-Za-z0-9.-]{1,253}$/;
const PORTAL_PORT = /^\d{1,5}$/;
function portalOk(b: string): boolean {
  if (b.startsWith('https://')) {
    const [host, port, ...rest] = b.slice('https://'.length).split(':');
    return rest.length === 0 && PORTAL_HOST.test(host) && (port === undefined || PORTAL_PORT.test(port));
  }
  for (const h of ['http://127.0.0.1:', 'http://localhost:']) if (b.startsWith(h)) return PORTAL_PORT.test(b.slice(h.length));
  return false;
}

export const BOOTSTRAP_FILE = 'rem0te-install-verified.sh';

/**
 * 0.300 (linux.headless-add-device-option): the Linux installer's options
 * (§258), as the bootstrap and the plain installer both take them: a closed
 * list, in this order. 0.313 (macos.worker-add-device-option): the macOS
 * installer's one option, --worker (§314, §32). Anything else, or an option
 * of another platform, is no command.
 */
export const LINUX_INSTALL_OPTIONS = ['--headless', '--worker'] as const;
export type LinuxInstallOption = (typeof LINUX_INSTALL_OPTIONS)[number];
export const MACOS_INSTALL_OPTIONS = ['--worker'] as const;
const INSTALL_OPTIONS: Record<PosixOs, readonly string[]> = { linux: LINUX_INSTALL_OPTIONS, macos: MACOS_INSTALL_OPTIONS };

/** The options as they follow the command (` --headless --worker`), or null when one is not that platform's installer's. */
export function installOptionsSuffix(os: PosixOs, options: readonly string[]): string | null {
  if (options.length === 0) return '';
  const list = INSTALL_OPTIONS[os];
  if (!list || options.some((o) => !list.includes(o))) return null;
  return list.filter((o) => options.includes(o)).map((o) => ` ${o}`).join('');
}

/** The portal origin as the bootstrap takes it, or null (a path, a user, another scheme). */
export function portalOrigin(base: string): string | null {
  // Trailing slashes trimmed by hand: /\/+$/ backtracks on a long run of '/' (CodeQL js/polynomial-redos).
  let end = base.length;
  while (end > 0 && base.charCodeAt(end - 1) === 47) end--;
  const b = base.slice(0, end);
  return portalOk(b) ? b : null;
}

/**
 * The command, one step per line, or null when any value would not pass the
 * bootstrap's own checks. `token` null gives a command with no --token (the
 * bootstrap's token is optional). `options` (0.300) are the Linux
 * installer's --headless and --worker, appended last; --headless needs a token.
 * 0.313: on macOS, --worker only.
 */
export function posixVerifiedCommand(base: string, pins: PosixCommandPins, os: PosixOs, token: string | null, options: readonly string[] = []): string | null {
  const origin = portalOrigin(base);
  const opts = installOptionsSuffix(os, options);
  if (opts === null) return null;
  if (!origin || !HEX64.test(pins.rootSha256 ?? '') || !HEX64.test(pins.bootstrapSha256 ?? '')
    || !HOST.test(pins.relayHost ?? '') || !KEY.test(pins.relayKey ?? '') || (token !== null && !TOKEN.test(token))) return null;
  const check = os === 'macos' ? 'shasum -a 256 -c -' : 'sha256sum -c -';
  return [
    `curl -fsSLo ${BOOTSTRAP_FILE} '${origin}/api/v1/public/install/posix/bootstrap.sh' \\`,
    `  && echo '${pins.bootstrapSha256}  ${BOOTSTRAP_FILE}' | ${check} \\`,
    `  && sudo sh ${BOOTSTRAP_FILE} --portal '${origin}' --root-sha256 ${pins.rootSha256} \\`,
    `     --relay-host '${pins.relayHost}' --relay-key '${pins.relayKey}'${token === null ? '' : ` --token '${token}'`}${opts}`,
  ].join('\n');
}
