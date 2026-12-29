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
  /** 0.212 (§207): the RustDesk version the signed release names for Linux and macOS; null before a 0.212 release is published. */
  rustdeskVersion?: string | null;
  /** 0.208 (§202): whether this server publishes the signed Windows agent, the only thing a new Windows computer is given. */
  windowsSignedAgent?: boolean;
  /** 0.209 (§204): the verified Windows first install is published (root, windows/bootstrap.ps1, the signed agent). */
  windowsVerified?: boolean;
  windowsBootstrapSha256?: string | null;
  /** 0.209 (§204): false in signed_only with the verified Windows command published: nothing that trusts this portal's TLS is offered. */
  windowsLegacyOffered?: boolean;
  /** 0.217 (§212): the published Windows bootstrap takes -RelayHost/-RelayKey; the command passes the relay only then (an older one refuses unknown parameters). */
  windowsRelayPin?: boolean;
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
 * 0.300 (linux.headless-add-device-option): the Linux installer's options
 * (§258), as the bootstrap and the plain installer both take them, in this
 * order. The server builds the same suffix for the public API
 * (apps/api/src/public/posix-verified-command.ts installOptionsSuffix).
 */
export interface LinuxInstallOptions { headless?: boolean; worker?: boolean }
/**
 * ` --headless --worker` on Linux; 0.313 (macos.worker-add-device-option):
 * ` --worker` alone on macOS, whose installer takes no --headless (§314);
 * '' for none or for Windows.
 */
export function linuxOptionsSuffix(os: PosixOs | 'windows', o: LinuxInstallOptions | undefined): string {
  if (!o) return '';
  if (os === 'linux') return `${o.headless ? ' --headless' : ''}${o.worker ? ' --worker' : ''}`;
  if (os === 'macos') return o.worker ? ' --worker' : '';
  return '';
}

/**
 * The command, one step per line. `token` is the enrolment token or a
 * deployment key (or a placeholder on a page that has none yet); null (0.212,
 * the public /download page) leaves --token out, as the bootstrap allows.
 * The server builds the same text for the public API
 * (apps/api/src/public/posix-verified-command.ts; §207). macOS checks
 * with `shasum -a 256` (it has no sha256sum); the bootstrap itself needs an
 * openssl that verifies Ed25519, which macOS's own does not (Homebrew's
 * openssl@3 does), or from 0.229 its own JavaScript verifier under macOS's
 * osascript (sec.posix-install-macos-verifier), and with neither says so
 * before installing anything.
 */
export function verifiedCommand(origin: string, info: PosixInstallInfo, os: PosixOs, token: string | null, opts: { sudo?: boolean; linux?: LinuxInstallOptions } = {}): string {
  const sudo = opts.sudo === false ? '' : 'sudo ';
  const extra = linuxOptionsSuffix(os, opts.linux);
  const check = os === 'macos' ? 'shasum -a 256 -c -' : 'sha256sum -c -';
  return [
    `curl -fsSLo ${BOOTSTRAP_FILE} '${origin}/api/v1/public/install/posix/bootstrap.sh' \\`,
    `  && echo '${info.bootstrapSha256}  ${BOOTSTRAP_FILE}' | ${check} \\`,
    `  && ${sudo}sh ${BOOTSTRAP_FILE} --portal '${origin}' --root-sha256 ${info.rootSha256} \\`,
    `     --relay-host '${info.relayHost}' --relay-key '${info.relayKey}'${token === null ? '' : ` --token '${token}'`}${extra}`,
  ].join('\n');
}

// ── Windows (0.209, sec.windows-install-pinned-bootstrap, §204) ─────────────

export const WINDOWS_BOOTSTRAP_FILE = 'rem0te-install-verified.ps1';

/** True when the server can serve the verified Windows command, with pins this page can put in a command safely. */
export function windowsVerifiedAvailable(info: PosixInstallInfo | null | undefined): info is PosixInstallInfo {
  return !!info && info.windowsVerified === true && HEX64.test(info.rootSha256 ?? '') && HEX64.test(info.windowsBootstrapSha256 ?? '');
}

/** Whether the Windows commands and downloads that trust this portal's TLS (irm | iex, .exe, .msi) may be shown. */
export function windowsLegacyOffered(info: PosixInstallInfo | null | undefined): boolean {
  return !info || info.windowsLegacyOffered !== false;
}

const ORIGIN = /^https?:\/\/[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$/;
const TOKEN = /^[A-Fa-f0-9]{16,128}$|^<[A-Z-]{1,40}>$/;

/** The relay as the bootstrap and the agent accept it: a host name (no leading dot, no "..") and the base64 key. */
function windowsRelay(info: PosixInstallInfo): { host: string; key: string } | null {
  const host = info.relayHost ?? '', key = info.relayKey ?? '';
  return info.windowsRelayPin === true && HOST.test(host) && !host.startsWith('.') && !host.includes('..') && KEY.test(key) ? { host, key } : null;
}

/** Whether the verified Windows command will pin the relay itself (0.217, §212), rather than the agent taking the portal's. */
export function windowsCommandPinsRelay(info: PosixInstallInfo | null | undefined): boolean {
  return windowsVerifiedAvailable(info) && windowsRelay(info) !== null;
}

/**
 * The verified Windows command, for an elevated PowerShell (Windows
 * PowerShell 5.1 or PowerShell 7). It downloads the bootstrap into memory,
 * refuses it unless its SHA-256 is the pinned one, and runs those same bytes
 * as a script block — no file between the check and the run, and no
 * execution-policy change. The bootstrap then verifies the signed agent from
 * the pinned root before running it. One line, so it pastes into a console,
 * an RMM's command box or a startup script alike; it never calls `exit`.
 * `token` is the enrolment token, a deployment key or the page's placeholder.
 * No double quote anywhere, so it also fits inside powershell.exe -Command "…".
 *
 * 0.217 (§212, sec.windows-install-relay-pin): with a bootstrap that takes
 * them, the relay host and key are arguments too, as in the Linux and macOS
 * command, and the agent pins those rather than the relay the portal's
 * windows-params.json names. With an older published bootstrap they are left
 * out (it would refuse them) and the agent pins the portal's, as before.
 */
export function windowsVerifiedCommand(origin: string, info: PosixInstallInfo, token: string): string {
  if (!ORIGIN.test(origin) || !TOKEN.test(token) || !windowsVerifiedAvailable(info)) throw new Error('Cannot build the verified Windows command from these values');
  const r = windowsRelay(info);
  const relay = r ? ` -RelayHost '${r.host}' -RelayKey '${r.key}'` : '';
  return [
    `[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12`,
    `$b = (New-Object Net.WebClient).DownloadData('${origin}/api/v1/public/install/windows/bootstrap.ps1')`,
    `$h = -join ([Security.Cryptography.SHA256]::Create().ComputeHash($b) | ForEach-Object { $_.ToString('x2') })`,
    `if ($h -ne '${info.windowsBootstrapSha256}') { Write-Host ('Refused: the bootstrap SHA-256 is ' + $h + ', not the pinned one. Nothing was run.') -ForegroundColor Red; $global:LASTEXITCODE = 1 } else { & ([scriptblock]::Create([Text.Encoding]::UTF8.GetString($b))) -Portal '${origin}' -RootSha256 '${info.rootSha256}' -Token '${token}'${relay} }`,
  ].join('; ');
}

/** The verified Windows command, or null when it is not published or this page's origin or token cannot be written into it safely. */
export function windowsVerifiedCommandOrNull(origin: string, info: PosixInstallInfo | null | undefined, token: string): string | null {
  if (!windowsVerifiedAvailable(info)) return null;
  try { return windowsVerifiedCommand(origin, info, token); } catch { return null; }
}
