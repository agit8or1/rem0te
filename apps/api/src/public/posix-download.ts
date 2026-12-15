/**
 * 0.189 (§179): how the Linux and macOS installers fetch the RustDesk package
 * they install as root.
 *
 * Until 0.189 both downloaded to a fixed name in /tmp
 * (`/tmp/rustdesk-install.deb`, `/tmp/rustdesk.dmg`) and installed whatever
 * was there, with no checksum. On a computer with more than one account, a
 * local user who created that file first owned it: curl as root wrote into
 * it (or followed a symbolic link they put there), and the user could change
 * the bytes before `dpkg -i` or `hdiutil attach` ran as root. The Windows
 * installer has pinned the client to GitHub's published SHA-256 since 0.19.
 *
 * Now each download goes into a fresh private directory from `mktemp -d`
 * (0700, owned by the user running the script), and the file is installed
 * only if its SHA-256 equals the digest GitHub published for that exact
 * asset, which the server looked up (common/rustdesk-release.ts) and wrote
 * into the script. With no digest — GitHub's API could not be reached when
 * the script was served — the script stops before installing anything and
 * says to fetch it again: there is no signature to fall back on for a .deb,
 * and a root install of an unchecked package is what this closes.
 *
 * Pure: no import, no clock, no I/O. Every value interpolated has passed a
 * closed pattern first.
 */

const SHA256_RE = /^[0-9a-f]{64}$/;

/** The architectures GitHub publishes Linux packages and macOS images for, by the name in the asset. */
export const POSIX_ARCHES = ['x86_64', 'aarch64'] as const;
export type PosixArch = (typeof POSIX_ARCHES)[number];
export type PosixDigests = Record<PosixArch, string | null>;

/** The asset names the installers download, per platform. */
export function posixAssetName(platform: 'linux' | 'macos', version: string, arch: PosixArch): string {
  return platform === 'linux' ? `rustdesk-${version}-${arch}.deb` : `rustdesk-${version}-${arch}.dmg`;
}

/** A digest as it may appear in the script: 64 lower-case hex characters, or empty. */
export function cleanDigest(d: string | null | undefined): string {
  return typeof d === 'string' && SHA256_RE.test(d) ? d : '';
}

/**
 * Shell (bash and macOS /bin/bash 3.2) defining:
 *
 *   REM0TE_DL_DIR        a fresh private directory for this run's download
 *   REM0TE_RD_SHA_<arch> the published digest per architecture ('' = unknown)
 *   rem0te_sha256 FILE   the file's SHA-256 (sha256sum, else shasum -a 256)
 *   rem0te_verify FILE WANT
 *                        stops the script, deleting the directory, unless WANT
 *                        is a digest and FILE has it
 */
export function posixVerifiedDownloadPrelude(digests: PosixDigests | 'runtime'): string {
  // 0.204 (§197): the signed, fleet-wide installer cannot carry one server's
  // digests. It reads them from the environment the verifying bootstrap sets,
  // and keeps a value only if it is 64 lower-case hex characters; anything
  // else becomes '' and rem0te_verify stops the script before installing.
  const digestLines = digests === 'runtime'
    ? ['x86_64', 'aarch64'].map((arch) =>
      `REM0TE_RD_SHA_${arch}="\${REM0TE_RD_SHA_${arch}:-}"; case "\${REM0TE_RD_SHA_${arch}}" in *[!0123456789abcdef]*) REM0TE_RD_SHA_${arch}="" ;; esac; [ "\${#REM0TE_RD_SHA_${arch}}" -eq 64 ] || REM0TE_RD_SHA_${arch}=""`)
    : [`REM0TE_RD_SHA_x86_64="${cleanDigest(digests.x86_64)}"`, `REM0TE_RD_SHA_aarch64="${cleanDigest(digests.aarch64)}"`];
  return [
    ...digestLines,
    // As root, always under /tmp (sticky, so nobody else can rename the
    // directory away): a TMPDIR kept through sudo may be a folder the
    // invoking user owns.
    `REM0TE_TMP_BASE=/tmp`,
    `if [ "$(id -u)" -ne 0 ] && [ -n "\${TMPDIR:-}" ]; then REM0TE_TMP_BASE="\${TMPDIR%/}"; fi`,
    `REM0TE_DL_DIR=$(mktemp -d "\${REM0TE_TMP_BASE}/rem0te-rd.XXXXXXXX") || { echo "ERROR: could not create a private download folder."; exit 1; }`,
    `chmod 700 "\${REM0TE_DL_DIR}"`,
    `rem0te_sha256() {`,
    `  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1`,
    `  else shasum -a 256 "$1" | cut -d' ' -f1; fi`,
    `}`,
    `rem0te_verify() {`,
    `  if [ -z "$2" ]; then`,
    `    rm -rf "\${REM0TE_DL_DIR}"`,
    `    echo "ERROR: this installer has no published checksum for the RustDesk package (GitHub could not be reached when it was served). Nothing was installed. Fetch the installer again and re-run it."`,
    `    exit 1`,
    `  fi`,
    `  REM0TE_GOT_SHA=$(rem0te_sha256 "$1" || true)`,
    `  if [ "\${REM0TE_GOT_SHA}" != "$2" ]; then`,
    `    rm -rf "\${REM0TE_DL_DIR}"`,
    `    echo "ERROR: the downloaded RustDesk package does not match its published checksum (got \${REM0TE_GOT_SHA:-nothing}). Nothing was installed."`,
    `    exit 1`,
    `  fi`,
    `  echo "     Checksum verified (\${REM0TE_GOT_SHA})."`,
    `}`,
  ].join('\n');
}
