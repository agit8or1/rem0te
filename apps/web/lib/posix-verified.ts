/**
 * The verified Linux and macOS install command (0.204, sec.posix-install-trust,
 * docs/security-invariants.md §197).
 *
 * The plain one-liner (`curl … | sudo bash`) runs whatever this portal's
 * address serves, as root. The verified command downloads the bootstrap the
 * release signer signed, refuses it unless its SHA-256 is the one written
 * into the command, and the bootstrap then runs only an installer the signed
 * release names, checked from the root of trust whose SHA-256 is also in the
 * command. Two values are pinned; both are what the server's own
 * `sudo rem0te-signed-status` prints, so an operator can check them once
 * without this page (which arrives over the same TLS it is guarding against).
 *
 * The relay host and key and the enrolment token are arguments, not part of
 * any signed file: the signed installer is the same for every server.
 */
export type PosixOs = 'linux' | 'macos';

/** GET /api/v1/public/install/posix/info */
export interface PosixInstallInfo {
  verified: boolean;
  legacyOffered: boolean;
  rootSha256: string | null;
  bootstrapSha256: string | null;
  release: string | null;
  platforms: { linux: boolean; macos: boolean };
  relayHost: string | null;
  relayKey: string | null;
  /** 0.208 (§202): whether this server publishes the signed Windows agent, the only thing a new Windows computer is given. */
  windowsSignedAgent?: boolean;
}

/** 0.208 (§202): false only when the server said it publishes no signed Windows agent, so no Windows install can work. */
export function windowsInstallable(info: PosixInstallInfo | null | undefined): boolean {
  return !info || info.windowsSignedAgent !== false;
}

const HEX64 = /^[0-9a-f]{64}$/;
const HOST = /^[A-Za-z0-9._-]{1,253}$/;
const KEY = /^[A-Za-z0-9+/]{16,512}={0,2}$/;

/** True when the server can serve the verified command for this platform, with values this page can put in a command safely. */
export function verifiedAvailable(info: PosixInstallInfo | null | undefined, os: PosixOs): info is PosixInstallInfo {
  return !!info && info.verified && info.platforms[os] && HEX64.test(info.rootSha256 ?? '') && HEX64.test(info.bootstrapSha256 ?? '')
    && HOST.test(info.relayHost ?? '') && KEY.test(info.relayKey ?? '');
}

/** Whether the unverified one-liner may be shown: not when the server is signed only and the verified command exists. */
export function legacyOffered(info: PosixInstallInfo | null | undefined): boolean {
  return !info || info.legacyOffered;
}

export const BOOTSTRAP_FILE = 'rem0te-install-verified.sh';

/**
 * The command, one step per line. `token` is the enrolment token or a
 * deployment key (or a placeholder on a page that has none yet). macOS checks
 * with `shasum -a 256` (it has no sha256sum); the bootstrap itself needs an
 * openssl that verifies Ed25519, which macOS's own does not (Homebrew's
 * openssl@3 does), and says so before installing anything.
 */
export function verifiedCommand(origin: string, info: PosixInstallInfo, os: PosixOs, token: string, opts: { sudo?: boolean } = {}): string {
  const sudo = opts.sudo === false ? '' : 'sudo ';
  const check = os === 'macos' ? 'shasum -a 256 -c -' : 'sha256sum -c -';
  return [
    `curl -fsSLo ${BOOTSTRAP_FILE} '${origin}/api/v1/public/install/posix/bootstrap.sh' \\`,
    `  && echo '${info.bootstrapSha256}  ${BOOTSTRAP_FILE}' | ${check} \\`,
    `  && ${sudo}sh ${BOOTSTRAP_FILE} --portal '${origin}' --root-sha256 ${info.rootSha256} \\`,
    `     --relay-host '${info.relayHost}' --relay-key '${info.relayKey}' --token '${token}'`,
  ].join('\n');
}
