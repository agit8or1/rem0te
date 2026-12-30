/* eslint-disable no-useless-escape --
 * The installer templates in this file are shell scripts living inside JS
 * template literals, and they write `\$` for every shell variable. Most of
 * those sites are `\${...}`, where the backslash is REQUIRED — drop it and the
 * shell variable silently becomes a JavaScript interpolation. Writing the
 * remainder as a bare `$` would leave both forms mixed in one script, which
 * is precisely the confusion that produces that bug. (This note moved here
 * from public.controller.ts with the templates in 0.204;
 * unit-template-escapes.mjs checks for a dropped backslash.)
 */
/**
 * The Linux and macOS installers (0.32, 0.33; moved here from
 * public.controller.ts in 0.204 for sec.posix-install-trust, §197).
 *
 * Pure: it imports only the other pure installer modules, so the release
 * signer can build the signed variant from a `git archive` copy with nothing
 * but TypeScript (apps/api/scripts/build-signed-posix-installers.mjs), as it
 * builds windows/install.ps1.
 *
 * Two variants of each:
 *
 *   embedded  what GET /public/install/linux/:token and /mac/:token serve, as
 *             before: the RustDesk version and digests, the relay host and
 *             key and the enrolment token are written into the script. The
 *             caller validates every one of them first (safeHost, safeKey,
 *             safeToken, safeVersion in public.controller.ts). It trusts the
 *             portal's TLS: whoever serves it runs this as root.
 *
 *   signed    the fleet-wide script the release signer signs as targets
 *             `linux/install.sh` and `macos/install.sh`. Nothing about one
 *             server or one computer is in it: the verifying bootstrap
 *             (tools/posix-installer/rem0te-install-verified.sh) checks the
 *             signature chain, then passes the parameters in the
 *             environment, and the block paramsBlock() writes checks each
 *             against a closed character set and length before anything
 *             uses it. The same bytes for every server with the same release.
 */
import {
  buildLinuxAgentScript, LINUX_AGENT_CONF, LINUX_AGENT_HEREDOC, LINUX_AGENT_PATH, LINUX_AGENT_ROT_DIR, LINUX_AGENT_SECRET, LINUX_AGENT_SERVICE, LINUX_AGENT_TIMER,
  LINUX_WORKER_PATH, LINUX_WORKER_SERVICE, LINUX_WORKER_STATE, LINUX_WORKER_UNIT,
} from './linux-agent';
import {
  buildMacosAgentScript, MACOS_AGENT_CONF, MACOS_AGENT_DIR, MACOS_AGENT_HEREDOC, MACOS_AGENT_LABEL, MACOS_AGENT_LAUNCHD_PLIST,
  MACOS_AGENT_LOG, MACOS_AGENT_NEWSYSLOG, MACOS_AGENT_NEWSYSLOG_CONF, MACOS_AGENT_PATH, MACOS_AGENT_PLIST, MACOS_AGENT_ROT_DIR, MACOS_AGENT_SECRET,
  MACOS_WORKER_LABEL, MACOS_WORKER_LAUNCHD_PLIST, MACOS_WORKER_LOG, MACOS_WORKER_PATH, MACOS_WORKER_PLIST, MACOS_WORKER_STATE,
} from './macos-agent';
import { posixVerifiedDownloadPrelude, type PosixDigests } from './posix-download';
import { RUSTDESK_PERMISSION_TOML } from './rustdesk-permissions';

/**
 * The signed Linux worker's SHA-256 per architecture (0.256, §258), from the
 * signed targets the portal mirrors; null when none is published.
 */
export type WorkerDigests = { amd64: string | null; arm64: string | null };

/** Values already checked by the caller (public.controller.ts) for the embedded variant. */
export type PosixInstallerParams =
  | { mode: 'embedded'; server: string | null; version: string; host: string; key: string; token: string; digests: PosixDigests; worker?: WorkerDigests }
  | { mode: 'signed' };

/** The environment the signed variant reads (set by the verifying bootstrap, never by the portal's script). */
export const POSIX_SIGNED_ENV = ['REM0TE_RELAY_HOST', 'REM0TE_RELAY_KEY', 'REM0TE_TOKEN', 'REM0TE_RUSTDESK_VERSION', 'REM0TE_RD_SHA_x86_64', 'REM0TE_RD_SHA_aarch64'] as const;
/** 0.256 (§258): the Linux installer's options, from the bootstrap's --headless and --worker, each exactly "1". */
export const POSIX_SIGNED_LINUX_ENV = ['REM0TE_HEADLESS', 'REM0TE_WORKER', 'REM0TE_WORKER_SHA_amd64', 'REM0TE_WORKER_SHA_arm64'] as const;

const HEX64 = /^[0-9a-f]{64}$/;

/**
 * 0.256 (§258): the Linux installer's two options and the worker's digests.
 * Embedded: the options come from the command line (bash -s -- --headless
 * --worker) and the digests are written in, from the signed targets the
 * portal mirrors. Signed: the bootstrap passes both in the environment,
 * each checked here: an option is on only when it is exactly "1", and a
 * digest is kept only when it is 64 lower-case hex characters.
 */
function linuxOptionsBlock(p: PosixInstallerParams): string {
  const digests = p.mode === 'signed'
    ? ['amd64', 'arm64'].map((a) =>
      `REM0TE_WORKER_SHA_${a}="\${REM0TE_WORKER_SHA_${a}:-}"; case "\${REM0TE_WORKER_SHA_${a}}" in *[!0123456789abcdef]*) REM0TE_WORKER_SHA_${a}="" ;; esac; [ "\${#REM0TE_WORKER_SHA_${a}}" -eq 64 ] || REM0TE_WORKER_SHA_${a}=""`)
    : [`REM0TE_WORKER_SHA_amd64="${HEX64.test(p.worker?.amd64 ?? '') ? p.worker!.amd64 : ''}"`, `REM0TE_WORKER_SHA_arm64="${HEX64.test(p.worker?.arm64 ?? '') ? p.worker!.arm64 : ''}"`];
  return [
    '# 0.256 (§258): --headless enrols this computer with no RustDesk at all (a',
    '# management ID names it; nothing is installed for remote control), and',
    '# --worker adds the signed Linux management worker. Anything else is refused.',
    'REM0TE_OPT_HEADLESS=0',
    'REM0TE_OPT_WORKER=0',
    'for REM0TE_ARG in "$@"; do',
    '  case "$REM0TE_ARG" in',
    '    --headless) REM0TE_OPT_HEADLESS=1 ;;',
    '    --worker) REM0TE_OPT_WORKER=1 ;;',
    '    *) echo "ERROR: unknown option $REM0TE_ARG (this installer takes --headless, --worker or --uninstall). Nothing was changed."; exit 1 ;;',
    '  esac',
    'done',
    ...(p.mode === 'signed' ? [
      'if [ "${REM0TE_HEADLESS:-}" = 1 ]; then REM0TE_OPT_HEADLESS=1; fi',
      'if [ "${REM0TE_WORKER:-}" = 1 ]; then REM0TE_OPT_WORKER=1; fi',
    ] : []),
    ...digests,
  ].join('\n');
}

/**
 * 0.310 (macos.management-worker): the macOS installer's one option,
 * --worker, and the macOS worker's digests, exactly as for Linux (the same
 * environment names from the verifying bootstrap: an option only when "1",
 * a digest only when 64 lower-case hex). Anything else is refused.
 */
function macosOptionsBlock(p: PosixInstallerParams): string {
  const digests = p.mode === 'signed'
    ? ['amd64', 'arm64'].map((a) =>
      `REM0TE_WORKER_SHA_${a}="\${REM0TE_WORKER_SHA_${a}:-}"; case "\${REM0TE_WORKER_SHA_${a}}" in *[!0123456789abcdef]*) REM0TE_WORKER_SHA_${a}="" ;; esac; [ "\${#REM0TE_WORKER_SHA_${a}}" -eq 64 ] || REM0TE_WORKER_SHA_${a}=""`)
    : [`REM0TE_WORKER_SHA_amd64="${HEX64.test(p.worker?.amd64 ?? '') ? p.worker!.amd64 : ''}"`, `REM0TE_WORKER_SHA_arm64="${HEX64.test(p.worker?.arm64 ?? '') ? p.worker!.arm64 : ''}"`];
  return [
    '# 0.310: --worker adds the signed macOS management worker. Anything else is refused.',
    'REM0TE_OPT_WORKER=0',
    'for REM0TE_ARG in "$@"; do',
    '  case "$REM0TE_ARG" in',
    '    --worker) REM0TE_OPT_WORKER=1 ;;',
    '    *) echo "ERROR: unknown option $REM0TE_ARG (this installer takes --worker or --uninstall). Nothing was changed."; exit 1 ;;',
    '  esac',
    'done',
    ...(p.mode === 'signed' ? ['if [ "${REM0TE_WORKER:-}" = 1 ]; then REM0TE_OPT_WORKER=1; fi'] : []),
    ...digests,
  ].join('\n');
}

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

function serverLine(p: PosixInstallerParams): string {
  return p.mode === 'signed' ? 'given when it runs (signed once for every server: sec.posix-install-trust)' : (p.server ?? 'NOT CONFIGURED');
}

function uninstallLine(p: PosixInstallerParams): string {
  return p.mode === 'signed'
    ? 'sudo sh rem0te-install-verified.sh <the same arguments> --uninstall'
    : "curl -fsSL <this installer's URL> | sudo bash -s -- --uninstall";
}

/**
 * The parameter lines. Embedded: four assignments of values the caller has
 * validated. Signed: read from the environment and checked here, in bash,
 * with the character sets spelled out (no ranges, so no locale can widen
 * them), before the first use; anything else stops the script before it
 * changes anything.
 */
function paramsBlock(p: PosixInstallerParams): string {
  if (p.mode === 'embedded') {
    return `VERSION="${p.version}"\nHOST_ADDR="${p.host}"\nPUB_KEY="${p.key}"\nCLAIM_TOKEN="${p.token}"`;
  }
  return [
    '# Signed variant (sec.posix-install-trust, §197): nothing about this server',
    '# or this computer is in these bytes. The verifying bootstrap passes them in',
    '# the environment after it has checked this script against the signed',
    '# release, and each is checked here before anything uses it.',
    'rem0te_param() { # NAME VALUE ALLOWED-CHARACTERS MIN-LENGTH MAX-LENGTH',
    '  if [ "${#2}" -lt "$4" ] || [ "${#2}" -gt "$5" ]; then',
    '    echo "ERROR: $1 is missing or the wrong length. Nothing was changed."; exit 1',
    '  fi',
    '  case "$2" in *[!$3]*) echo "ERROR: $1 has a character it may not have. Nothing was changed."; exit 1 ;; esac',
    '}',
    `rem0te_param REM0TE_RELAY_HOST "\${REM0TE_RELAY_HOST:-}" '${ALNUM}._-' 1 253`,
    `rem0te_param REM0TE_RELAY_KEY "\${REM0TE_RELAY_KEY:-}" '${ALNUM}+/=' 16 514`,
    `rem0te_param REM0TE_RUSTDESK_VERSION "\${REM0TE_RUSTDESK_VERSION:-}" '0123456789.' 5 32`,
    'case "${REM0TE_RUSTDESK_VERSION}" in [0-9]*.[0-9]*.[0-9]*) ;; *) echo "ERROR: REM0TE_RUSTDESK_VERSION is not x.y.z. Nothing was changed."; exit 1 ;; esac',
    'if [ -n "${REM0TE_TOKEN:-}" ]; then',
    `  rem0te_param REM0TE_TOKEN "\${REM0TE_TOKEN}" '0123456789abcdefABCDEF' 16 128`,
    'fi',
    'VERSION="${REM0TE_RUSTDESK_VERSION}"',
    'HOST_ADDR="${REM0TE_RELAY_HOST}"',
    'PUB_KEY="${REM0TE_RELAY_KEY}"',
    'CLAIM_TOKEN="${REM0TE_TOKEN:-}"',
  ].join('\n');
}

export function buildLinuxInstaller(agentVersion: string, p: PosixInstallerParams): string {
  const agentScript = buildLinuxAgentScript(agentVersion);
  if (agentScript.split('\n').includes(LINUX_AGENT_HEREDOC)) throw new Error('agent script contains its heredoc delimiter');
  return `#!/usr/bin/env bash
# Reboot Remote — RustDesk Auto-Installer for Linux (Debian/Ubuntu)
# Server: ${serverLine(p)}
# Re-run this script at any time to update the server config.
#
# Installs RustDesk, registers this computer, and installs the Rem0te agent
# (standard, read-only): ${LINUX_AGENT_PATH}, run every 3 minutes by
# rem0te-agent.timer. It reports inventory and pending updates and never acts
# on anything the server sends.
#
# Remove the agent (timer, script, config and device secret; RustDesk stays):
#   ${uninstallLine(p)}
set -euo pipefail

if [ "\${1:-}" = "--uninstall" ]; then
  [ "$EUID" -eq 0 ] || { echo "ERROR: Run as root: sudo bash -s -- --uninstall"; exit 1; }
  systemctl disable --now rem0te-agent.timer 2>/dev/null || true
  systemctl stop rem0te-agent.service 2>/dev/null || true
  rm -f /etc/systemd/system/rem0te-agent.timer /etc/systemd/system/rem0te-agent.service
  systemctl daemon-reload 2>/dev/null || true
  rm -f ${LINUX_AGENT_PATH} ${LINUX_AGENT_CONF} ${LINUX_AGENT_SECRET}
  rm -rf ${LINUX_AGENT_ROT_DIR}
  # 0.256 (§258): the Linux management worker, if --worker installed it.
  systemctl disable --now ${LINUX_WORKER_UNIT} 2>/dev/null || true
  rm -f /etc/systemd/system/${LINUX_WORKER_UNIT} ${LINUX_WORKER_PATH}
  rm -rf ${LINUX_WORKER_STATE}
  systemctl daemon-reload 2>/dev/null || true
  rmdir /usr/local/lib/rem0te 2>/dev/null || true
  echo "Removed the Rem0te agent: the timer, ${LINUX_AGENT_PATH}, ${LINUX_AGENT_CONF} and the device secret (and the Linux worker, if it was installed)."
  echo "RustDesk, if it was installed, is still installed (remove it with: apt remove rustdesk)."
  echo "Archive the computer in Rem0te too; re-installing later needs a new enrolment link."
  exit 0
fi

${paramsBlock(p)}

${linuxOptionsBlock(p)}

RED='\\033[0;31m'; GREEN='\\033[0;32m'; YELLOW='\\033[1;33m'; CYAN='\\033[0;36m'; NC='\\033[0m'

# Root first: the device secret below is written to /etc, and a non-root run
# used to carry on without it and register a machine its agent could never
# authenticate as.
[ "$EUID" -eq 0 ] || { echo -e "\${RED}ERROR: Run as root: sudo bash\${NC}"; exit 1; }

# 0.256 (§258): a headless computer enrols only with an enrolment token or a
# deployment key: there is no RustDesk ID for the Unassigned page to show.
if [ "\${REM0TE_OPT_HEADLESS}" = 1 ] && [ -z "\${CLAIM_TOKEN}" ]; then
  echo -e "\${RED}ERROR: --headless needs an enrolment link or deployment key (its token). Nothing was installed.\${NC}"; exit 1
fi

# Generate a permanent password for this device. "|| true": head exits after
# 12 bytes, tr dies of SIGPIPE (141), and under pipefail that status would end
# the installer here, silently (0.33).
PERM_PW=$(LC_ALL=C tr -dc 'A-Za-z2-9' < /dev/urandom | head -c 12 || true)

# Device secret: what proves to the server that a later call really is this
# machine. The RustDesk ID alone used to be enough, and it is a number anyone
# who has connected here knows. Kept 0600 and reused across re-installs so the
# binding the server holds stays valid.
AGENT_STATE="${LINUX_AGENT_SECRET}"
# 0.201.0 (§198): a secret the agent rotated is kept in ${LINUX_AGENT_ROT_DIR} (/etc
# is read-only to the agent), and is this computer's current one. Folded back
# into \${AGENT_STATE} here, only from a copy root wrote (owner root, mode 600,
# neither it nor its directory a link), so the binding the server holds
# survives the re-install.
AGENT_ROTATED="${LINUX_AGENT_ROT_DIR}/secret.current"
if [ -f "\${AGENT_ROTATED}" ] && [ ! -L "\${AGENT_ROTATED}" ] && [ ! -L "${LINUX_AGENT_ROT_DIR}" ] && [ "$(stat -c '%u %a' "\${AGENT_ROTATED}" 2>/dev/null)" = "0 600" ]; then
  ROTATED=$(tr -dc 'A-Za-z0-9_-' < "\${AGENT_ROTATED}" 2>/dev/null || true)
  if [ "\${#ROTATED}" -ge 32 ]; then
    ( umask 077; printf '%s' "\${ROTATED}" > "\${AGENT_STATE}.new" ) && mv -f "\${AGENT_STATE}.new" "\${AGENT_STATE}" && rm -f "\${AGENT_ROTATED}"
  fi
  ROTATED=""
fi
if [ -r "\${AGENT_STATE}" ]; then
  AGENT_SECRET=$(cat "\${AGENT_STATE}" 2>/dev/null | tr -dc 'A-Za-z0-9_-')
else
  AGENT_SECRET=""
fi
if [ -z "\${AGENT_SECRET}" ]; then
  AGENT_SECRET=$(LC_ALL=C tr -dc 'A-Za-z0-9_-' < /dev/urandom | head -c 43 || true)
  ( umask 077; printf '%s' "\${AGENT_SECRET}" > "\${AGENT_STATE}" ) 2>/dev/null || true
  # 0.305.1 (§210): a new secret is a new enrolment; a carried identity is not kept.
  rm -f "${LINUX_AGENT_ROT_DIR}/enrolment.sha256"
fi
chown root:root "\${AGENT_STATE}" 2>/dev/null || true
chmod 600 "\${AGENT_STATE}" 2>/dev/null || { echo -e "\${RED}ERROR: could not write the device secret \${AGENT_STATE}\${NC}"; exit 1; }

MGMT_ID=""
if [ "\${REM0TE_OPT_HEADLESS}" = 1 ]; then
# ── Headless (0.256, §258): no RustDesk, no remote control ──────────────────
# The computer is named by a management ID: rm- and 32 lower-case hex from
# /dev/urandom, kept across re-installs in ${LINUX_AGENT_CONF} so the record
# the server holds stays this computer's. It is not a RustDesk ID and is never
# used as one. Same claim, same token, same device secret as with RustDesk.
echo -e "\${CYAN}"
echo "  Reboot Remote — Enrolling this computer headless (no RustDesk, no remote control)"
echo -e "\${NC}"
RD_ID=""
MGMT_ID=$(sed -n 's/^MANAGEMENT_ID=//p' ${LINUX_AGENT_CONF} 2>/dev/null | head -n 1 || true)
if ! [[ "\${MGMT_ID}" =~ ^rm-[0-9a-f]{32}$ ]]; then
  MGMT_ID="rm-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \\n' || true)"
fi
[[ "\${MGMT_ID}" =~ ^rm-[0-9a-f]{32}$ ]] || { echo -e "\${RED}ERROR: could not make a management ID. Nothing was registered.\${NC}"; exit 1; }
HOSTNAME_SHORT=$(hostname -s 2>/dev/null | tr -cd 'A-Za-z0-9._-' | cut -c1-64 || true)
[ -n "\${HOSTNAME_SHORT}" ] || HOSTNAME_SHORT=unknown
echo "  Registering this computer with Rem0te (management ID \${MGMT_ID})..."
# The body (it carries the device secret) goes on stdin, never on curl's command line.
if ! printf '{"token":"%s","managementId":"%s","hostname":"%s","platform":"linux","agentSecret":"%s"}' "\${CLAIM_TOKEN}" "\${MGMT_ID}" "\${HOSTNAME_SHORT}" "\${AGENT_SECRET}" \\
  | curl -sf -X POST "https://\${HOST_ADDR}/api/v1/enrollment/claim" -H "Content-Type: application/json" --data-binary @- >/dev/null; then
  echo -e "\${RED}ERROR: Rem0te refused the enrolment (an expired or used token, or this computer belongs to another business). Nothing else was installed.\${NC}"
  exit 1
fi
echo "  Computer registered to its business."
else
echo -e "\${CYAN}"
echo "  Reboot Remote — Installing RustDesk remote support client"
echo -e "\${NC}"

ARCH="x86_64"
[ "$(uname -m)" = "aarch64" ] && ARCH="aarch64"

DEB_URL="https://github.com/rustdesk/rustdesk/releases/download/\${VERSION}/rustdesk-\${VERSION}-\${ARCH}.deb"
# 0.189 (§179): a private directory and GitHub's published SHA-256, never a
# fixed name in /tmp that another account on this computer could own first.
${posixVerifiedDownloadPrelude(p.mode === 'signed' ? 'runtime' : p.digests)}
TMP_DEB="\${REM0TE_DL_DIR}/rustdesk-install.deb"
WANT_SHA=$([ "\${ARCH}" = "aarch64" ] && echo "\${REM0TE_RD_SHA_aarch64}" || echo "\${REM0TE_RD_SHA_x86_64}")

echo -e "\${YELLOW}[1/4] Downloading RustDesk v\${VERSION}...\${NC}"
curl -fsSL -o "\${TMP_DEB}" "\${DEB_URL}"
rem0te_verify "\${TMP_DEB}" "\${WANT_SHA}"

# Stop existing service BEFORE installing/configuring so it can't overwrite our config
echo -e "\${YELLOW}[2/4] Stopping existing RustDesk (if running)...\${NC}"
systemctl stop rustdesk 2>/dev/null || true
pkill -f rustdesk 2>/dev/null || true
sleep 1

echo "     Installing package..."
dpkg -i "\${TMP_DEB}" 2>/dev/null || apt-get -f install -y -qq
rm -rf "\${REM0TE_DL_DIR}"

echo -e "\${YELLOW}[3/4] Writing server config (overwrites any existing config)...\${NC}"

TOML_CONTENT="rendezvous_server = '\${HOST_ADDR}:21116'
nat_type = 1
serial = 2

[options]
custom-rendezvous-server = '\${HOST_ADDR}'
relay-server = '\${HOST_ADDR}'
api-server = ''
key = '\${PUB_KEY}'
verification-method = 'use-permanent-password'
${RUSTDESK_PERMISSION_TOML}"

# Write to all known config locations
for CFG_DIR in \\
    "/root/.config/rustdesk" \\
    "/home/\$(logname 2>/dev/null || echo nobody)/.config/rustdesk" \\
    "/var/lib/rustdesk" \\
    "/etc/rustdesk"; do
  mkdir -p "\${CFG_DIR}" 2>/dev/null || true
  printf '%s\\n' "\${TOML_CONTENT}" > "\${CFG_DIR}/RustDesk2.toml" && \\
    echo "  Wrote: \${CFG_DIR}/RustDesk2.toml" || true
done

echo -e "\${YELLOW}[4/4] Setting permanent password and starting service...\${NC}"

# Set the permanent password BEFORE starting the service so it is in the config
# on first read. Running this with the service stopped writes directly to the file.
rustdesk --password "\${PERM_PW}" 2>/dev/null || true
sleep 1

systemctl enable rustdesk 2>/dev/null || true
systemctl restart rustdesk 2>/dev/null || true

# Wait up to 45 s for RustDesk to receive its ID from hbbs
echo "     Waiting for RustDesk to receive Device ID from server..."
RD_ID=""
WAITED=0
while [ -z "\${RD_ID}" ] && [ \${WAITED} -lt 45 ]; do
  sleep 3
  WAITED=\$((WAITED + 3))
  for CFG_FILE in "/root/.config/rustdesk/RustDesk.toml" \\
                  "/root/.config/rustdesk/RustDesk2.toml" \\
                  "/var/lib/rustdesk/RustDesk.toml" \\
                  "/var/lib/rustdesk/RustDesk2.toml"; do
    if [ -f "\${CFG_FILE}" ]; then
      # Match: id = '123456789'  or  id = "123456789"
      CAND=\$(grep -E "^[[:space:]]*id[[:space:]]*=" "\${CFG_FILE}" 2>/dev/null | head -1 | sed -E "s/.*['\\"]([0-9]{6,15})['\\"].*/\\1/" | head -1)
      if [[ "\${CAND}" =~ ^[0-9]{6,15}$ ]]; then
        RD_ID="\${CAND}"
        break
      fi
    fi
  done
done

HOSTNAME_SHORT=\$(hostname -s 2>/dev/null || echo unknown)

# Always register — claim if token present, else heartbeat as unassigned.
if [ -n "\${RD_ID}" ]; then
  if [ -n "\${CLAIM_TOKEN}" ]; then
    echo "  Registering device with Rem0te (claim token supplied)..."
    if ! curl -sf -X POST "https://\${HOST_ADDR}/api/v1/enrollment/claim" \\
      -H "Content-Type: application/json" \\
      -d "{\\"token\\":\\"\${CLAIM_TOKEN}\\",\\"rustdeskId\\":\\"\${RD_ID}\\",\\"hostname\\":\\"\${HOSTNAME_SHORT}\\",\\"platform\\":\\"linux\\",\\"password\\":\\"\${PERM_PW}\\",\\"agentSecret\\":\\"\${AGENT_SECRET}\\"}" >/dev/null; then
      echo "  Claim failed — falling back to unassigned registration."
      curl -sf -X POST "https://\${HOST_ADDR}/api/v1/enrollment/heartbeat" \\
        -H "Content-Type: application/json" \\
        -d "{\\"rustdeskId\\":\\"\${RD_ID}\\",\\"hostname\\":\\"\${HOSTNAME_SHORT}\\",\\"platform\\":\\"linux\\",\\"password\\":\\"\${PERM_PW}\\",\\"agentSecret\\":\\"\${AGENT_SECRET}\\"}" >/dev/null || true
    else
      echo "  Device registered to its business."
    fi
  else
    echo "  Registering device with Rem0te (no claim token — will appear as Unassigned)..."
    curl -sf -X POST "https://\${HOST_ADDR}/api/v1/enrollment/heartbeat" \\
      -H "Content-Type: application/json" \\
      -d "{\\"rustdeskId\\":\\"\${RD_ID}\\",\\"hostname\\":\\"\${HOSTNAME_SHORT}\\",\\"platform\\":\\"linux\\",\\"password\\":\\"\${PERM_PW}\\",\\"agentSecret\\":\\"\${AGENT_SECRET}\\"}" >/dev/null || true
    echo "  Device registered. Assign it under Admin -> Unassigned Devices."
  fi
else
  echo "  Could not detect RustDesk Device ID after 45 s — skipping registration."
fi
fi

# ── The Rem0te agent (standard, read-only) ──────────────────────────────────
# Heartbeat, inventory and pending updates every 3 minutes, authenticated with
# the device secret above. Installed even when registration was skipped: it
# finds the RustDesk ID once RustDesk has one. It reads; it runs nothing the
# server sends.
if [ -n "\${HOST_ADDR}" ] && command -v systemctl >/dev/null 2>&1; then
  echo "  Installing the Rem0te agent (heartbeat and inventory, every 3 minutes)..."
  install -d -m 0755 -o root -g root /usr/local/lib/rem0te
  AGENT_TMP=$(mktemp)
  cat > "\${AGENT_TMP}" <<'${LINUX_AGENT_HEREDOC}'
${agentScript}${LINUX_AGENT_HEREDOC}
  install -m 0755 -o root -g root "\${AGENT_TMP}" ${LINUX_AGENT_PATH}
  rm -f "\${AGENT_TMP}"
  ( umask 022; printf 'API_BASE=https://%s/api/v1\\n' "\${HOST_ADDR}" > ${LINUX_AGENT_CONF} )
  # 0.256 (§258): a headless computer's name; the agent reads it with sed.
  if [ -n "\${MGMT_ID}" ]; then ( umask 022; printf 'MANAGEMENT_ID=%s\\n' "\${MGMT_ID}" >> ${LINUX_AGENT_CONF} ); fi
  cat > /etc/systemd/system/rem0te-agent.service <<'REM0TE_UNIT_EOF'
${LINUX_AGENT_SERVICE}REM0TE_UNIT_EOF
  cat > /etc/systemd/system/rem0te-agent.timer <<'REM0TE_UNIT_EOF'
${LINUX_AGENT_TIMER}REM0TE_UNIT_EOF
  chmod 644 /etc/systemd/system/rem0te-agent.service /etc/systemd/system/rem0te-agent.timer
  systemctl daemon-reload
  systemctl enable --now rem0te-agent.timer >/dev/null 2>&1 || echo -e "\${YELLOW}  Could not start rem0te-agent.timer — see: systemctl status rem0te-agent.timer\${NC}"
  # First report now rather than in two minutes; its result is in the journal.
  systemctl start --no-block rem0te-agent.service 2>/dev/null || true
  echo "  Agent installed: ${LINUX_AGENT_PATH} (logs: journalctl -u rem0te-agent)"
else
  echo -e "\${YELLOW}  Rem0te agent not installed: \${HOST_ADDR:+systemd not found}\${HOST_ADDR:-the server address is not configured}.\${NC}"
fi

# ── The Linux management worker (0.256, §258), only with --worker ───────────
# A signed binary, fetched from this server's mirror of the signed release and
# installed only if its SHA-256 is the one the signed targets give (written
# in by the server, or passed by the verifying bootstrap after it checked the
# chain). It runs approved, signed plans, and nothing else; the agent above
# stays read-only.
if [ "\${REM0TE_OPT_WORKER}" = 1 ]; then
  case "$(uname -m)" in
    x86_64|amd64) W_ARCH=amd64; W_SHA="\${REM0TE_WORKER_SHA_amd64}" ;;
    aarch64|arm64) W_ARCH=arm64; W_SHA="\${REM0TE_WORKER_SHA_arm64}" ;;
    *) echo -e "\${RED}ERROR: no signed Linux worker is published for $(uname -m). The agent is installed; the worker is not.\${NC}"; exit 1 ;;
  esac
  if [ -z "\${W_SHA}" ] || ! command -v systemctl >/dev/null 2>&1; then
    echo -e "\${RED}ERROR: this server publishes no signed Linux worker for \${W_ARCH} (or systemd is missing). The agent is installed; the worker is not.\${NC}"; exit 1
  fi
  W_DIR=$(mktemp -d /tmp/rem0te-worker.XXXXXXXX) || { echo "ERROR: could not create a private download folder."; exit 1; }
  chmod 700 "\${W_DIR}"
  echo "  Downloading the Linux management worker (\${W_ARCH})..."
  curl -fsSL --proto '=https' -o "\${W_DIR}/rem0te-linux-worker" "https://\${HOST_ADDR}/api/v1/public/updates/targets/linux/\${W_ARCH}/\${W_SHA}.rem0te-linux-worker" \\
    || { rm -rf "\${W_DIR}"; echo -e "\${RED}ERROR: the worker could not be downloaded. The agent is installed; the worker is not.\${NC}"; exit 1; }
  W_GOT=$(sha256sum "\${W_DIR}/rem0te-linux-worker" | cut -d' ' -f1 || true)
  if [ "\${W_GOT}" != "\${W_SHA}" ]; then
    rm -rf "\${W_DIR}"
    echo -e "\${RED}ERROR: the downloaded worker does not match its signed checksum (got \${W_GOT:-nothing}). Nothing was installed.\${NC}"; exit 1
  fi
  echo "     Checksum verified (\${W_GOT})."
  install -d -m 0755 -o root -g root /usr/local/lib/rem0te
  install -m 0755 -o root -g root "\${W_DIR}/rem0te-linux-worker" ${LINUX_WORKER_PATH}
  rm -rf "\${W_DIR}"
  # A re-install may be a new enrolment: the worker learns its computer again.
  rm -f ${LINUX_WORKER_STATE}/endpoint
  cat > /etc/systemd/system/${LINUX_WORKER_UNIT} <<'REM0TE_UNIT_EOF'
${LINUX_WORKER_SERVICE}REM0TE_UNIT_EOF
  chmod 644 /etc/systemd/system/${LINUX_WORKER_UNIT}
  systemctl daemon-reload
  systemctl enable ${LINUX_WORKER_UNIT} >/dev/null 2>&1 || true
  systemctl restart ${LINUX_WORKER_UNIT} >/dev/null 2>&1 || echo -e "\${YELLOW}  Could not start ${LINUX_WORKER_UNIT} — see: systemctl status ${LINUX_WORKER_UNIT}\${NC}"
  echo "  Worker installed: ${LINUX_WORKER_PATH} (logs: journalctl -u ${LINUX_WORKER_UNIT})"
fi

if [ "\${REM0TE_OPT_HEADLESS}" = 1 ]; then
  echo ""
  echo -e "\${GREEN}  Enrolled headless: no remote control is installed on this computer.\${NC}"
  echo -e "\${CYAN}  Management ID: \${MGMT_ID}\${NC}"
  [ -n "\${HOST_ADDR}" ] && echo "  Connected to server: \${HOST_ADDR}"
  echo ""
  exit 0
fi

echo ""
echo -e "\${GREEN}=============================================\${NC}"
echo -e "\${GREEN}  RustDesk installed and running as service!\${NC}"
echo -e "\${GREEN}=============================================\${NC}"
if [ -n "\${RD_ID}" ]; then
  echo -e "\${CYAN}  Device ID:          \${RD_ID}\${NC}"
  echo -e "\${CYAN}  Permanent password: \${PERM_PW}\${NC}"
  echo ""
  echo -e "\${YELLOW}  IMPORTANT: Save this password in your remote management portal.\${NC}"
  echo -e "\${YELLOW}  The one-time rotating password has been DISABLED on this device.\${NC}"
fi
[ -n "\${HOST_ADDR}" ] && echo "  Connected to server: \${HOST_ADDR}"
echo ""
echo "  The service starts automatically on boot."
echo "  Re-run this script at any time to update server settings."
echo ""
`;
}
export function buildMacosInstaller(agentVersion: string, p: PosixInstallerParams): string {
  const agentScript = buildMacosAgentScript(agentVersion);
  if (agentScript.split('\n').includes(MACOS_AGENT_HEREDOC)) throw new Error('agent script contains its heredoc delimiter');
  return `#!/usr/bin/env bash
# Reboot Remote — RustDesk Auto-Installer for macOS
# Server: ${serverLine(p)}
# Re-run this script at any time to update the server config.
#
# Run with sudo (as Devices -> Add device shows it), this also installs the
# Rem0te agent (standard, read-only): ${MACOS_AGENT_PATH}, run every 3 minutes
# by the ${MACOS_AGENT_LABEL} LaunchDaemon. It reports inventory and pending
# updates and never acts on anything the server sends. Without sudo it
# installs RustDesk and registers the computer only, as before 0.33.
#
# Remove the agent (daemon, script, config, log and device secret; RustDesk stays):
#   ${uninstallLine(p)}
set -euo pipefail

if [ "\${1:-}" = "--uninstall" ]; then
  [ "$(id -u)" -eq 0 ] || { echo "ERROR: Run as root: sudo bash -s -- --uninstall"; exit 1; }
  launchctl bootout system/${MACOS_AGENT_LABEL} 2>/dev/null || launchctl unload ${MACOS_AGENT_PLIST} 2>/dev/null || true
  rm -f ${MACOS_AGENT_PLIST} ${MACOS_AGENT_NEWSYSLOG}
  rm -f ${MACOS_AGENT_PATH} ${MACOS_AGENT_CONF} ${MACOS_AGENT_SECRET}
  rm -rf ${MACOS_AGENT_ROT_DIR}
  rm -f ${MACOS_AGENT_LOG} ${MACOS_AGENT_LOG}.*
  # 0.310: the macOS management worker, if --worker installed it.
  launchctl bootout system/${MACOS_WORKER_LABEL} 2>/dev/null || launchctl unload ${MACOS_WORKER_PLIST} 2>/dev/null || true
  rm -f ${MACOS_WORKER_PLIST} ${MACOS_WORKER_PATH} ${MACOS_WORKER_PATH}.prev ${MACOS_WORKER_PATH}.new ${MACOS_WORKER_LOG}
  rm -rf ${MACOS_WORKER_STATE}
  rmdir ${MACOS_AGENT_DIR} 2>/dev/null || true
  echo "Removed the Rem0te agent: the LaunchDaemon, ${MACOS_AGENT_PATH}, ${MACOS_AGENT_CONF}, its log and the device secret."
  echo "RustDesk is still installed (remove it by deleting /Applications/RustDesk.app)."
  echo "Archive the computer in Rem0te too; re-installing later needs a new enrolment link."
  exit 0
fi

${paramsBlock(p)}

${macosOptionsBlock(p)}

IS_ROOT=0
if [ "$(id -u)" -eq 0 ]; then IS_ROOT=1; fi
if [ "\${REM0TE_OPT_WORKER}" = 1 ] && [ "\${IS_ROOT}" != 1 ]; then
  echo "ERROR: --worker needs sudo (a LaunchDaemon and root-only files). Nothing was changed."; exit 1
fi

# Generate a permanent password for this device. "|| true": head exits after
# 12 bytes, tr dies of SIGPIPE (141), and under pipefail that status would end
# the installer here, silently (0.33).
PERM_PW=$(LC_ALL=C tr -dc 'A-Za-z2-9' < /dev/urandom | head -c 12 || true)

# Device secret — see the Linux installer for why the RustDesk ID is not
# identity. Reused across re-installs so the binding the server holds stays
# valid.
if [ "\${IS_ROOT}" = 1 ]; then
  # As root (0.33): root-only, ${MACOS_AGENT_SECRET}, which the agent refuses
  # unless it is 0600 and owned by root.
  AGENT_STATE="${MACOS_AGENT_SECRET}"
  install -d -m 0755 -o root -g wheel ${MACOS_AGENT_DIR}
  AGENT_SECRET=""
  if [ -f "\${AGENT_STATE}" ] && [ ! -L "\${AGENT_STATE}" ]; then
    AGENT_SECRET=$(tr -dc 'A-Za-z0-9_-' < "\${AGENT_STATE}" 2>/dev/null || true)
  fi
  # 0.201.0 (§198): a secret the agent rotated (${MACOS_AGENT_ROT_DIR}) is this
  # computer's current one. Taken only from a copy root wrote, written below
  # as \${AGENT_STATE}, then removed.
  AGENT_ROTATED="${MACOS_AGENT_ROT_DIR}/secret.current"
  if [ -f "\${AGENT_ROTATED}" ] && [ ! -L "\${AGENT_ROTATED}" ] && [ ! -L "${MACOS_AGENT_ROT_DIR}" ] && [ "$(stat -f '%u %Lp' "\${AGENT_ROTATED}" 2>/dev/null)" = "0 600" ]; then
    ROTATED=$(tr -dc 'A-Za-z0-9_-' < "\${AGENT_ROTATED}" 2>/dev/null || true)
    if [ "\${#ROTATED}" -ge 32 ]; then AGENT_SECRET="\${ROTATED}"; fi
    ROTATED=""
  fi
  # Before 0.33 the secret was kept in the home directory of whoever ran this.
  # Keep it — the server holds its hash — but only from a copy root wrote
  # (owner root, mode 600, not a link): a copy a user wrote is one that user
  # knows, and could report as this computer with. Then delete every copy.
  LEGACY_SECRETS=("\${HOME}/.rem0te-agent.secret" "/var/root/.rem0te-agent.secret")
  if [ -n "\${SUDO_USER:-}" ]; then LEGACY_SECRETS+=("/Users/\${SUDO_USER}/.rem0te-agent.secret"); fi
  for f in "\${LEGACY_SECRETS[@]}"; do
    [ -f "\${f}" ] || continue
    if [ -z "\${AGENT_SECRET}" ] && [ ! -L "\${f}" ] && [ "$(stat -f '%u %Lp' "\${f}" 2>/dev/null)" = "0 600" ]; then
      AGENT_SECRET=$(tr -dc 'A-Za-z0-9_-' < "\${f}" 2>/dev/null || true)
    fi
    rm -f "\${f}"
  done
  if [ -z "\${AGENT_SECRET}" ]; then
    AGENT_SECRET=$(LC_ALL=C tr -dc 'A-Za-z0-9_-' < /dev/urandom | head -c 43 || true)
  fi
  rm -f "\${AGENT_STATE}"
  ( umask 077; printf '%s' "\${AGENT_SECRET}" > "\${AGENT_STATE}" )
  chown root:wheel "\${AGENT_STATE}"
  chmod 600 "\${AGENT_STATE}" || { echo "ERROR: could not write the device secret \${AGENT_STATE}"; exit 1; }
  rm -f "${MACOS_AGENT_ROT_DIR}/secret.current"
else
  # Without sudo: under the user's home, 0600, as before 0.33. No agent is
  # installed in this case, so nothing reads it after the claim.
  AGENT_STATE="\${HOME}/.rem0te-agent.secret"
  if [ -r "\${AGENT_STATE}" ]; then
    AGENT_SECRET=$(cat "\${AGENT_STATE}" 2>/dev/null | tr -dc 'A-Za-z0-9_-')
  else
    AGENT_SECRET=""
  fi
  if [ -z "\${AGENT_SECRET}" ]; then
    AGENT_SECRET=$(LC_ALL=C tr -dc 'A-Za-z0-9_-' < /dev/urandom | head -c 43 || true)
    ( umask 077; printf '%s' "\${AGENT_SECRET}" > "\${AGENT_STATE}" ) 2>/dev/null || true
  fi
fi

ARCH=$(uname -m)
[ "$ARCH" = "arm64" ] && DMGFILE="rustdesk-\${VERSION}-aarch64.dmg" || DMGFILE="rustdesk-\${VERSION}-x86_64.dmg"
DMG_URL="https://github.com/rustdesk/rustdesk/releases/download/\${VERSION}/\${DMGFILE}"
# 0.189 (§179): a private directory and GitHub's published SHA-256, never a
# fixed name in /tmp that another account on this Mac could own first.
${posixVerifiedDownloadPrelude(p.mode === 'signed' ? 'runtime' : p.digests)}
TMP_DMG="\${REM0TE_DL_DIR}/rustdesk.dmg"
WANT_SHA=$([ "$ARCH" = "arm64" ] && echo "\${REM0TE_RD_SHA_aarch64}" || echo "\${REM0TE_RD_SHA_x86_64}")
RDAPP="/Applications/RustDesk.app"

echo ""
echo "  Reboot Remote — Installing RustDesk remote support client"
echo ""

echo "[1/3] Downloading RustDesk v\${VERSION}..."
curl -fsSL -o "\${TMP_DMG}" "\${DMG_URL}"
rem0te_verify "\${TMP_DMG}" "\${WANT_SHA}"

# Kill any running RustDesk before replacing
pkill -f RustDesk 2>/dev/null || true
sleep 1

echo "[2/3] Installing..."
hdiutil attach "\${TMP_DMG}" -quiet -nobrowse -mountpoint /Volumes/RustDesk
cp -Rf "/Volumes/RustDesk/RustDesk.app" /Applications/
hdiutil detach /Volumes/RustDesk -quiet
rm -rf "\${REM0TE_DL_DIR}"

if [ ! -d "\${RDAPP}" ]; then
    echo "ERROR: Installation failed — \${RDAPP} not found"
    exit 1
fi

echo "[3/3] Writing server config (overwrites any existing config)..."

TOML_CONTENT="rendezvous_server = '\${HOST_ADDR}:21116'
nat_type = 1
serial = 2

[options]
custom-rendezvous-server = '\${HOST_ADDR}'
relay-server = '\${HOST_ADDR}'
api-server = ''
key = '\${PUB_KEY}'
verification-method = 'use-permanent-password'
${RUSTDESK_PERMISSION_TOML}"

# Write to all known macOS config paths
for CFG_DIR in \\
    "\${HOME}/Library/Preferences/com.carriez.RustDesk" \\
    "\${HOME}/Library/Application Support/com.carriez.RustDesk" \\
    "\${HOME}/.config/rustdesk"; do
  mkdir -p "\${CFG_DIR}" 2>/dev/null || true
  printf '%s\\n' "\${TOML_CONTENT}" > "\${CFG_DIR}/RustDesk2.toml" && \\
    echo "  Wrote: \${CFG_DIR}/RustDesk2.toml" || true
done

# Set the permanent password BEFORE launching so it is in the config on first read
"\${RDAPP}/Contents/MacOS/rustdesk" --password "\${PERM_PW}" 2>/dev/null || true
sleep 1

# Launch the app to initialize ID
open "\${RDAPP}"

# Wait up to 45 s for RustDesk to receive its ID from hbbs
echo "  Waiting for RustDesk to receive Device ID from server..."
RD_ID=""
WAITED=0
while [ -z "\${RD_ID}" ] && [ \${WAITED} -lt 45 ]; do
  sleep 3
  WAITED=\$((WAITED + 3))
  for CFG in "\${HOME}/Library/Preferences/com.carriez.RustDesk/RustDesk.toml" \\
             "\${HOME}/Library/Preferences/com.carriez.RustDesk/RustDesk2.toml" \\
             "\${HOME}/Library/Application Support/com.carriez.RustDesk/RustDesk.toml"; do
    if [ -f "\${CFG}" ]; then
      CAND=\$(grep -E "^[[:space:]]*id[[:space:]]*=" "\${CFG}" 2>/dev/null | head -1 | sed -E "s/.*['\\"]([0-9]{6,15})['\\"].*/\\1/" | head -1)
      if [[ "\${CAND}" =~ ^[0-9]{6,15}$ ]]; then
        RD_ID="\${CAND}"
        break
      fi
    fi
  done
done

HOSTNAME_SHORT=\$(hostname -s 2>/dev/null || echo unknown)

# Always register — claim if token present, else heartbeat as unassigned.
if [ -n "\${RD_ID}" ]; then
  if [ -n "\${CLAIM_TOKEN}" ]; then
    echo "  Registering device with Rem0te (claim token supplied)..."
    if ! curl -sf -X POST "https://\${HOST_ADDR}/api/v1/enrollment/claim" \\
      -H "Content-Type: application/json" \\
      -d "{\\"token\\":\\"\${CLAIM_TOKEN}\\",\\"rustdeskId\\":\\"\${RD_ID}\\",\\"hostname\\":\\"\${HOSTNAME_SHORT}\\",\\"platform\\":\\"macos\\",\\"password\\":\\"\${PERM_PW}\\",\\"agentSecret\\":\\"\${AGENT_SECRET}\\"}" >/dev/null; then
      echo "  Claim failed — falling back to unassigned registration."
      curl -sf -X POST "https://\${HOST_ADDR}/api/v1/enrollment/heartbeat" \\
        -H "Content-Type: application/json" \\
        -d "{\\"rustdeskId\\":\\"\${RD_ID}\\",\\"hostname\\":\\"\${HOSTNAME_SHORT}\\",\\"platform\\":\\"macos\\",\\"password\\":\\"\${PERM_PW}\\",\\"agentSecret\\":\\"\${AGENT_SECRET}\\"}" >/dev/null || true
    else
      echo "  Device registered to its business."
    fi
  else
    echo "  Registering device with Rem0te (no claim token — will appear as Unassigned)..."
    curl -sf -X POST "https://\${HOST_ADDR}/api/v1/enrollment/heartbeat" \\
      -H "Content-Type: application/json" \\
      -d "{\\"rustdeskId\\":\\"\${RD_ID}\\",\\"hostname\\":\\"\${HOSTNAME_SHORT}\\",\\"platform\\":\\"macos\\",\\"password\\":\\"\${PERM_PW}\\",\\"agentSecret\\":\\"\${AGENT_SECRET}\\"}" >/dev/null || true
    echo "  Device registered. Assign it under Admin -> Unassigned Devices."
  fi
else
  echo "  Could not detect RustDesk Device ID after 45 s — skipping registration."
fi

# ── The Rem0te agent (standard, read-only, 0.33) ────────────────────────────
# Heartbeat, inventory and pending updates every 3 minutes, authenticated with
# the device secret above. Installed even when registration was skipped: it
# finds the RustDesk ID once RustDesk has one. It reads; it runs nothing the
# server sends. Only as root: a LaunchDaemon and a root-only secret need it.
if [ "\${IS_ROOT}" = 1 ] && [ -n "\${HOST_ADDR}" ]; then
  echo "  Installing the Rem0te agent (heartbeat and inventory, every 3 minutes)..."
  install -d -m 0755 -o root -g wheel ${MACOS_AGENT_DIR}
  AGENT_TMP=$(mktemp ${MACOS_AGENT_DIR}/.agent.XXXXXX)
  cat > "\${AGENT_TMP}" <<'${MACOS_AGENT_HEREDOC}'
${agentScript}${MACOS_AGENT_HEREDOC}
  install -m 0755 -o root -g wheel "\${AGENT_TMP}" ${MACOS_AGENT_PATH}
  rm -f "\${AGENT_TMP}"
  ( umask 022; printf 'API_BASE=https://%s/api/v1\\n' "\${HOST_ADDR}" > ${MACOS_AGENT_CONF} )
  chown root:wheel ${MACOS_AGENT_CONF}
  cat > ${MACOS_AGENT_PLIST} <<'REM0TE_PLIST_EOF'
${MACOS_AGENT_LAUNCHD_PLIST}REM0TE_PLIST_EOF
  chown root:wheel ${MACOS_AGENT_PLIST}
  chmod 644 ${MACOS_AGENT_PLIST}
  mkdir -p /etc/newsyslog.d
  cat > ${MACOS_AGENT_NEWSYSLOG} <<'REM0TE_PLIST_EOF'
${MACOS_AGENT_NEWSYSLOG_CONF}REM0TE_PLIST_EOF
  chmod 644 ${MACOS_AGENT_NEWSYSLOG}
  # Reload: a re-run replaces the script and the job. RunAtLoad makes the
  # first report now rather than in three minutes.
  launchctl bootout system/${MACOS_AGENT_LABEL} 2>/dev/null || true
  launchctl enable system/${MACOS_AGENT_LABEL} 2>/dev/null || true
  if launchctl bootstrap system ${MACOS_AGENT_PLIST} 2>/dev/null || launchctl load -w ${MACOS_AGENT_PLIST} 2>/dev/null; then
    echo "  Agent installed: ${MACOS_AGENT_PATH} (log: ${MACOS_AGENT_LOG})"
  else
    echo "  Could not load the LaunchDaemon — see: sudo launchctl print system/${MACOS_AGENT_LABEL}"
  fi
elif [ "\${IS_ROOT}" != 1 ]; then
  echo "  Rem0te agent not installed: re-run this installer with sudo to add heartbeat, inventory and pending updates."
else
  echo "  Rem0te agent not installed: the server address is not configured."
fi

# ── The macOS management worker (0.310), only with --worker ─────────────────
# A signed binary from this server's mirror of the signed release, installed
# only if its SHA-256 is the one the signed targets give (written in by the
# server, or passed by the verifying bootstrap after it checked the chain).
# It runs as root under its own LaunchDaemon and updates itself from the
# signed release; it runs no plan. The agent above stays read-only.
if [ "\${REM0TE_OPT_WORKER}" = 1 ]; then
  case "$(uname -m)" in
    x86_64) W_ARCH=amd64; W_SHA="\${REM0TE_WORKER_SHA_amd64}" ;;
    arm64) W_ARCH=arm64; W_SHA="\${REM0TE_WORKER_SHA_arm64}" ;;
    *) echo "ERROR: no signed macOS worker is published for $(uname -m). The agent is installed; the worker is not."; exit 1 ;;
  esac
  if [ -z "\${W_SHA}" ] || [ -z "\${HOST_ADDR}" ]; then
    echo "ERROR: this server publishes no signed macOS worker for \${W_ARCH} (or its address is not configured). The agent is installed; the worker is not."; exit 1
  fi
  W_DIR=$(mktemp -d /tmp/rem0te-worker.XXXXXXXX) || { echo "ERROR: could not create a private download folder."; exit 1; }
  chmod 700 "\${W_DIR}"
  echo "  Downloading the macOS management worker (\${W_ARCH})..."
  curl -fsSL --proto '=https' -o "\${W_DIR}/rem0te-macos-worker" "https://\${HOST_ADDR}/api/v1/public/updates/targets/macos/\${W_ARCH}/\${W_SHA}.rem0te-macos-worker" \\
    || { rm -rf "\${W_DIR}"; echo "ERROR: the worker could not be downloaded. The agent is installed; the worker is not."; exit 1; }
  W_GOT=$(rem0te_sha256 "\${W_DIR}/rem0te-macos-worker" || true)
  if [ "\${W_GOT}" != "\${W_SHA}" ]; then
    rm -rf "\${W_DIR}"
    echo "ERROR: the downloaded worker does not match its signed checksum (got \${W_GOT:-nothing}). Nothing was installed."; exit 1
  fi
  echo "     Checksum verified (\${W_GOT})."
  install -d -m 0755 -o root -g wheel ${MACOS_AGENT_DIR}
  install -m 0755 -o root -g wheel "\${W_DIR}/rem0te-macos-worker" ${MACOS_WORKER_PATH}
  rm -rf "\${W_DIR}"
  # A re-install may be a new enrolment: the worker learns its computer again.
  rm -f ${MACOS_WORKER_STATE}/endpoint
  cat > ${MACOS_WORKER_PLIST} <<'REM0TE_PLIST_EOF'
${MACOS_WORKER_LAUNCHD_PLIST}REM0TE_PLIST_EOF
  chown root:wheel ${MACOS_WORKER_PLIST}
  chmod 644 ${MACOS_WORKER_PLIST}
  launchctl bootout system/${MACOS_WORKER_LABEL} 2>/dev/null || true
  launchctl enable system/${MACOS_WORKER_LABEL} 2>/dev/null || true
  if launchctl bootstrap system ${MACOS_WORKER_PLIST} 2>/dev/null || launchctl load -w ${MACOS_WORKER_PLIST} 2>/dev/null; then
    echo "  Worker installed: ${MACOS_WORKER_PATH} (log: ${MACOS_WORKER_LOG})"
  else
    echo "  Could not load the worker's LaunchDaemon — see: sudo launchctl print system/${MACOS_WORKER_LABEL}"
  fi
fi

echo ""
echo "============================================="
echo "  RustDesk installed and configured!"
echo "============================================="
if [ -n "\${RD_ID}" ]; then
  echo "  Device ID:          \${RD_ID}"
  echo "  Permanent password: \${PERM_PW}"
  echo ""
  echo "  IMPORTANT: Save this password in your remote management portal."
  echo "  The one-time rotating password has been DISABLED on this device."
fi
[ -n "\${HOST_ADDR}" ] && echo "  Connected to server: \${HOST_ADDR}"
echo ""
echo "  Note: On macOS, RustDesk does not auto-start as a system service."
echo "  Enable 'Start on Login' in RustDesk settings for permanent access."
echo "  Re-run this script at any time to update server settings."
echo ""
`;
}
