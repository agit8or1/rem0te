import { assemblePosixAgent, POSIX_AGENT_HEREDOC, POSIX_COMMANDS, POSIX_HEARTBEAT, POSIX_ROTATE, POSIX_SETUP, POSIX_TRANSPORT } from './posix-agent';

/**
 * The standard macOS agent (0.33): a POSIX sh script run every three minutes
 * by a launchd LaunchDaemon, installed by the macOS installer (PublicController
 * buildMacosScript) when it runs as root, and embedded in it verbatim.
 *
 * It is the Linux agent (0.32) with macOS's ways of measuring the machine.
 * Everything that touches the device secret, the server or the server's
 * response is shared with Linux in posix-agent.ts: the same heartbeat, the
 * same claim-bound secret (no first-sight binding), the same three command
 * names, the same "read-only, acts on nothing the server sends".
 *
 * What is macOS about it:
 *
 *   - OS from `sw_vers`; kernel from `uname -r`; boot time from
 *     `sysctl kern.boottime`, converted in awk (BSD and GNU `date` disagree);
 *   - CPU busy share from `top -l 2` (the second sample: the first is since
 *     boot); memory from `sysctl hw.memsize` and `vm_stat`; disks from `df`
 *     and `mount`; the console user from `who`;
 *   - the RustDesk version from the app bundle's Info.plist, read with sed
 *     (`plutil -convert xml1 -o -`, to stdout, only if it is binary);
 *   - model and serial from `ioreg` (one registry class, depth 1), and the
 *     marketing name and firmware from `system_profiler SPHardwareDataType`,
 *     bounded to SP_TIMEOUT seconds and on the 6-hour inventory pass only;
 *   - pending updates from what macOS itself last found — see updates_list —
 *     never from running `softwareupdate`;
 *   - installed applications (0.119) from the bundles in /Applications;
 *   - security facts (0.126, §119): `fdesetup status`, `spctl --status`,
 *     `csrutil status`, the application firewall's `--getglobalstate` and
 *     `defaults read` of the Software Update settings (a configuration
 *     profile's first). Each only reports; a fact it cannot read is not sent.
 *     0.145 (§137) adds `dscl . -read /Groups/admin GroupMembership` (a count
 *     of members, never a name), XProtect's age by `find -mtime`, and
 *     `profiles status -type enrollment` and `profiles list` (presence only).
 *     0.180 (§170) follows the groups nested in admin (`dscl /Search -search
 *     /Groups GeneratedUID`, `dscl /Search -read`) and counts accounts whose
 *     primary group is admin's (`dscl . -list /Users PrimaryGroupID`).
 *
 * Paths: everything under /Library/Rem0te (root:wheel 0755), never
 * /usr/local, which Homebrew makes writable by an admin user on Intel Macs —
 * a root daemon running a script from there could be replaced from that
 * account. PATH is fixed to the system directories for the same reason.
 *
 * Test overrides (REM0TE_AGENT_CONF, REM0TE_AGENT_SECRET_FILE,
 * REM0TE_RUSTDESK_CONFIG, REM0TE_RUSTDESK_APP, REM0TE_APPS_DIR, REM0TE_TEST_PATH,
 * REM0TE_SOCKETFILTERFW, REM0TE_MANAGED_PREFS, REM0TE_XPROTECT,
 * REM0TE_XPROTECT_NEW and TMPDIR)
 * only change where it reads from and which commands it finds, so
 * apps/api/scripts/e2e-macos-agent.mjs can run the generated script
 * unprivileged, on Linux, against stubs of the macOS commands.
 */

export const MACOS_AGENT_DIR = '/Library/Rem0te';
export const MACOS_AGENT_PATH = `${MACOS_AGENT_DIR}/rem0te-agent`;
export const MACOS_AGENT_CONF = `${MACOS_AGENT_DIR}/agent.conf`;
export const MACOS_AGENT_SECRET = `${MACOS_AGENT_DIR}/agent.secret`;
/** Where a rotated device secret is kept (0.201, §198); the installer folds it back into MACOS_AGENT_SECRET. */
export const MACOS_AGENT_ROT_DIR = `${MACOS_AGENT_DIR}/rotation`;
export const MACOS_AGENT_LABEL = 'com.rem0te.agent';
export const MACOS_AGENT_PLIST = `/Library/LaunchDaemons/${MACOS_AGENT_LABEL}.plist`;
export const MACOS_AGENT_LOG = '/var/log/rem0te-agent.log';
export const MACOS_AGENT_NEWSYSLOG = '/etc/newsyslog.d/rem0te-agent.conf';
export const MACOS_AGENT_HEREDOC = POSIX_AGENT_HEREDOC;
/** The system directories only: no /usr/local (see above). */
const SYSTEM_PATH = '/usr/bin:/bin:/usr/sbin:/sbin';

export function buildMacosAgentScript(agentVersion: string): string {
  return assemblePosixAgent('macos', [
    MACOS_HEAD, POSIX_SETUP, MACOS_IDENTITY, POSIX_TRANSPORT, POSIX_ROTATE, MACOS_LIVE, POSIX_HEARTBEAT, MACOS_COLLECT, POSIX_COMMANDS,
  ], agentVersion);
}

/**
 * The LaunchDaemon: every 180 s and at load, as root, at background priority,
 * with the system PATH. launchd never starts a second copy of a job that is
 * still running, so a slow run delays the next one rather than piling up.
 */
export const MACOS_AGENT_LAUNCHD_PLIST = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${MACOS_AGENT_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>${MACOS_AGENT_PATH}</string>
  </array>
  <key>StartInterval</key>
  <integer>180</integer>
  <key>RunAtLoad</key>
  <true/>
  <key>ProcessType</key>
  <string>Background</string>
  <key>Nice</key>
  <integer>10</integer>
  <key>LowPriorityIO</key>
  <true/>
  <key>Umask</key>
  <integer>63</integer>
  <key>WorkingDirectory</key>
  <string>/</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>${SYSTEM_PATH}</string>
  </dict>
  <key>StandardOutPath</key>
  <string>${MACOS_AGENT_LOG}</string>
  <key>StandardErrorPath</key>
  <string>${MACOS_AGENT_LOG}</string>
</dict>
</plist>
`;

/**
 * 0.310 (macos.management-worker, the owner's decision of 2026-12-28; §32):
 * the signed macOS management worker, installed only with --worker. A
 * signed Go binary (tools/windows-installer/cmd/rem0te-macos-worker) in
 * /Library/Rem0te beside the agent, never /usr/local; its state in a 0700
 * directory there. The agent above stays read-only.
 */
export const MACOS_WORKER_PATH = `${MACOS_AGENT_DIR}/rem0te-macos-worker`;
export const MACOS_WORKER_STATE = `${MACOS_AGENT_DIR}/worker`;
export const MACOS_WORKER_LABEL = 'com.rem0te.worker';
export const MACOS_WORKER_PLIST = `/Library/LaunchDaemons/${MACOS_WORKER_LABEL}.plist`;
export const MACOS_WORKER_LOG = '/var/log/rem0te-worker.log';

/**
 * The worker's LaunchDaemon: root (a LaunchDaemon with no UserName), started
 * at load and kept alive (it polls about once a minute itself, and leaves
 * with 75 after its own signed update so launchd starts the new build),
 * fixed paths, the system PATH, no more than one start a minute.
 */
export const MACOS_WORKER_LAUNCHD_PLIST = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${MACOS_WORKER_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${MACOS_WORKER_PATH}</string>
    <string>run</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>60</integer>
  <key>ProcessType</key>
  <string>Background</string>
  <key>Umask</key>
  <integer>63</integer>
  <key>WorkingDirectory</key>
  <string>/</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>${SYSTEM_PATH}</string>
  </dict>
  <key>StandardOutPath</key>
  <string>${MACOS_WORKER_LOG}</string>
  <key>StandardErrorPath</key>
  <string>${MACOS_WORKER_LOG}</string>
</dict>
</plist>
`;

/** newsyslog: keep three 512 KB generations of the agent's log. */
export const MACOS_AGENT_NEWSYSLOG_CONF = `# Rem0te agent log (installed by the Rem0te macOS installer)
# logfilename                mode count size(KB) when flags
${MACOS_AGENT_LOG}    640  3     512      *    J
`;

const MACOS_HEAD = String.raw`#!/bin/sh
# Rem0te agent for macOS (standard, read-only). Generated by the Rem0te server,
# platform version __AGENT_VERSION__. Run by the com.rem0te.agent LaunchDaemon
# every 3 minutes.
#
# It reports this computer to Rem0te and never acts on what Rem0te says: the
# heartbeat response is searched for command ids and three fixed command
# names, and nothing else in it is read. It never runs softwareupdate. Remove
# it with the installer's --uninstall, or see docs/inventory.md ("Removing the
# macOS agent").
umask 077
LC_ALL=C
export LC_ALL
# The system directories only, whatever launched it: /usr/local/bin can be
# writable by an admin account (Homebrew), and this runs as root.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
if [ -n "$REM0TE_TEST_PATH" ]; then PATH=$REM0TE_TEST_PATH; fi
export PATH

AGENT_VERSION='__AGENT_VERSION__'
AGENT_PLATFORM=macos
ENROLMENT_IDENTITY=
OS_LABEL=macOS
CONF=/Library/Rem0te/agent.conf
SECRET_FILE=/Library/Rem0te/agent.secret
# Where a rotated device secret is kept (0.201, §198).
ROT_DIR=/Library/Rem0te/rotation
RD_CONFIG=''
RD_APP=/Applications/RustDesk.app
SU_DOMAIN=/Library/Preferences/com.apple.SoftwareUpdate
APPS_DIR=/Applications
# How old macOS's own last update check may be before the list is "unknown"
# rather than presented as current: the Patches tab's stale threshold.
SU_MAX_AGE_HOURS=36
# system_profiler's ceiling, in seconds; it is usually done in one or two.
SP_TIMEOUT=15
# The security reads (0.126): the application firewall's own tool, which is
# not on PATH, and the Software Update settings a configuration profile sets.
SFW=/usr/libexec/ApplicationFirewall/socketfilterfw
SU_MANAGED='/Library/Managed Preferences/com.apple.SoftwareUpdate'
if [ -n "$REM0TE_SOCKETFILTERFW" ]; then SFW=$REM0TE_SOCKETFILTERFW; fi
# 0.145 (§137): the computer-level managed preferences configuration profiles
# leave (presence only), and XProtect's definitions: the system copy, and the
# one macOS 15 and later update in place.
MP_DIR='/Library/Managed Preferences'
XP_PLIST=/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist
XP_PLIST_NEW=/var/protected/xprotect/XProtect.bundle/Contents/Info.plist
if [ -n "$REM0TE_MANAGED_PREFS" ]; then MP_DIR=$REM0TE_MANAGED_PREFS; fi
if [ -n "$REM0TE_XPROTECT" ]; then XP_PLIST=$REM0TE_XPROTECT; fi
if [ -n "$REM0TE_XPROTECT_NEW" ]; then XP_PLIST_NEW=$REM0TE_XPROTECT_NEW; fi
if [ -n "$REM0TE_APPS_DIR" ]; then APPS_DIR=$REM0TE_APPS_DIR; fi
if [ -n "$REM0TE_AGENT_CONF" ]; then CONF=$REM0TE_AGENT_CONF; fi
if [ -n "$REM0TE_AGENT_SECRET_FILE" ]; then SECRET_FILE=$REM0TE_AGENT_SECRET_FILE; fi
if [ -n "$REM0TE_AGENT_ROT_DIR" ]; then ROT_DIR=$REM0TE_AGENT_ROT_DIR; fi
if [ -n "$REM0TE_RUSTDESK_CONFIG" ]; then RD_CONFIG=$REM0TE_RUSTDESK_CONFIG; fi
if [ -n "$REM0TE_RUSTDESK_APP" ]; then RD_APP=$REM0TE_RUSTDESK_APP; fi
`;

const MACOS_IDENTITY = String.raw`
# ---- Identity ---------------------------------------------------------------
# The console user, reduced to a name before it is used in a path. who(1)
# lists the person at the screen on the "console" line.
console_user() { who 2>/dev/null | awk '$2 == "console" {print $1; exit}' | tr -cd 'A-Za-z0-9._-' | cut -c1-64; }
CUSER=$(console_user)
CHOME=''
if [ -n "$CUSER" ]; then
  CHOME=$(dscl . -read "/Users/$CUSER" NFSHomeDirectory 2>/dev/null | sed -n 's/^NFSHomeDirectory: //p' | head -n 1)
  [ -n "$CHOME" ] || CHOME="/Users/$CUSER"
fi
rid_from() {
  [ -r "$1" ] || return 1
  RID=$(sed -n "s/^[[:space:]]*id[[:space:]]*=[[:space:]]*['\"]\([0-9]\{6,15\}\)['\"].*/\1/p" "$1" 2>/dev/null | head -n 1)
  [ -n "$RID" ]
}
# RustDesk's own service (root) first, then the console user's copy. Paths
# are tried one at a time, quoted: a home directory may contain a space.
RID=''
RD_P=Library/Preferences/com.carriez.RustDesk
if [ -n "$RD_CONFIG" ]; then rid_from "$RD_CONFIG"
else
  rid_from "/var/root/$RD_P/RustDesk.toml" || rid_from "/var/root/$RD_P/RustDesk2.toml" \
    || { [ -n "$CHOME" ] && { rid_from "$CHOME/$RD_P/RustDesk.toml" || rid_from "$CHOME/$RD_P/RustDesk2.toml"; }; }
fi
if [ -z "$RID" ]; then
  log "RustDesk has no ID yet (looked in /var/root/$RD_P and the console user's $RD_P); nothing to report as"
  exit 0
fi
# The name every request carries (posix-agent.ts). A Mac always has RustDesk.
IDJ="\"rustdeskId\":\"$RID\""
`;

const MACOS_LIVE = String.raw`
# ---- Time, without date's flavour -------------------------------------------
# BSD date takes -r for an epoch and -j -f to parse; GNU date takes -d. These
# two awk conversions (Howard Hinnant's civil-date algorithm) are the same on
# both, so the tests on Linux exercise the code a Mac runs.
iso_from_epoch() {
  awk -v t="$1" 'BEGIN {
    if (t !~ /^[0-9]+$/) exit
    d = int(t / 86400); s = t - d * 86400; z = d + 719468; era = int(z / 146097); doe = z - era * 146097
    yoe = int((doe - int(doe / 1460) + int(doe / 36524) - int(doe / 146096)) / 365)
    y = yoe + era * 400; doy = doe - (365 * yoe + int(yoe / 4) - int(yoe / 100)); mp = int((5 * doy + 2) / 153)
    dd = doy - int((153 * mp + 2) / 5) + 1; m = (mp < 10) ? mp + 3 : mp - 9; if (m <= 2) y++
    printf "%04d-%02d-%02dT%02d:%02d:%02dZ", y, m, dd, int(s / 3600), int((s % 3600) / 60), s % 60 }'
}
# "2024-05-13 09:12:34 +0000" (how defaults prints a date) to seconds. %.0f,
# not %d: some awks (busybox) wrap %d at 2^31, which is 2038.
epoch_from_plist_date() {
  printf '%s\n' "$1" | awk '{
    if (split($1, a, "-") != 3 || split($2, b, ":") != 3) exit
    y = a[1] + 0; m = a[2] + 0; d = a[3] + 0; if (y < 1990 || m < 1 || m > 12 || d < 1 || d > 31) exit
    off = 0; if ($3 ~ /^[-+][0-9][0-9][0-9][0-9]$/) { off = (substr($3, 2, 2) * 3600 + substr($3, 4, 2) * 60); if (substr($3, 1, 1) == "+") off = -off }
    if (m <= 2) y--; era = int(y / 400); yoe = y - era * 400; mp = (m + 9) % 12
    doy = int((153 * mp + 2) / 5) + d - 1; doe = yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy
    printf "%.0f", (era * 146097 + doe - 719468) * 86400 + b[1] * 3600 + b[2] * 60 + b[3] + off }'
}
NOW=$(date -u +%s 2>/dev/null)
isnum "$NOW" || NOW=''

# ---- Live state (every heartbeat) -------------------------------------------
host=$(hostname -s 2>/dev/null) || host=''
[ -n "$host" ] || host=$(uname -n 2>/dev/null)
host=$(nm "$(printf '%s' "$host" | cut -d. -f1)" 64)

# sw_vers prints "ProductName:<tab>macOS", "ProductVersion: 14.5" and
# "BuildVersion: 23F79" on every release that has it.
swv=$(sw_vers 2>/dev/null)
swv_get() { printf '%s\n' "$swv" | sed -n "s/^$1:[[:space:]]*//p" | head -n 1; }
os_ver=$(swv_get ProductVersion)
os_name=''
[ -n "$os_ver" ] && os_name="$(swv_get ProductName) $os_ver"
os_name=$(txt "$os_name" 64)
os_build=$(txt "$(swv_get BuildVersion)" 32)
kernel=$(txt "$(uname -r 2>/dev/null)" 32)
arch=$(txt "$(uname -m 2>/dev/null)" 32)

# kern.boottime: "{ sec = 1715600000, usec = 123456 } Mon May 13 10:00:00 2024"
btime=$(sysctl -n kern.boottime 2>/dev/null | sed -n 's/.*sec = \([0-9][0-9]*\),.*/\1/p' | head -n 1)
uptime_s=''
boot_at=''
if isnum "$btime" && [ -n "$NOW" ] && [ "$NOW" -ge "$btime" ]; then
  uptime_s=$((NOW - btime))
  boot_at=$(txt "$(iso_from_epoch "$btime")" 32)
fi

# Processor busy share: top's second sample covers the one second between
# them (its first is the average since boot). Not the load average, which is
# not a percentage.
cpu=$(top -l 2 -n 0 -s 1 2>/dev/null | awk '/^CPU usage:/ {l = $0} END {print l}' \
  | sed -n 's/.*[ ,]\([0-9][0-9.]*\)% idle.*/\1/p' | awk '{p = 100 - $1; if (p < 0) p = 0; if (p > 100) p = 100; printf "%.0f", p}')
isnum "$cpu" || cpu=''

# Memory: the total from hw.memsize; available as free + inactive +
# speculative pages from vm_stat — what macOS can hand out without
# compressing or swapping (Activity Monitor's "memory used" is the rest).
mem_total=$(sysctl -n hw.memsize 2>/dev/null | awk '/^[0-9]+$/ {printf "%.0f", $1 / 1048576}')
isnum "$mem_total" || mem_total=''
mem_free=$(vm_stat 2>/dev/null | awk '
  /page size of/ { for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+$/) ps = $i }
  /^Pages (free|inactive|speculative):/ { v = $NF; sub(/\.$/, "", v); n += v }
  END { if (ps > 0 && n > 0) printf "%.0f", n * ps / 1048576 }')
isnum "$mem_free" || mem_free=''

# The startup volume. On APFS its size is the container's and its free space
# is what every volume in the container can still use.
root_df=$(df -Pk / 2>/dev/null | awk 'NR==2 {printf "%.0f %.0f", $2/1024, $4/1024}')
disk_total=$(printf '%s' "$root_df" | cut -d' ' -f1); isnum "$disk_total" || disk_total=''
disk_free=$(printf '%s' "$root_df" | cut -s -d' ' -f2); isnum "$disk_free" || disk_free=''

# The console user: who is at the screen. Empty means nobody (the login
# window); the field is left out when who is not there.
users=''
have_users=0
if command -v who >/dev/null 2>&1; then
  have_users=1
  users=$(txt "$CUSER" 128)
fi

# RustDesk's version, from the app bundle. A binary plist is converted to
# stdout (-o -), never in place.
rdv=''
plist="$RD_APP/Contents/Info.plist"
if [ -r "$plist" ]; then
  if [ "$(head -c 6 "$plist" 2>/dev/null)" = bplist ]; then
    pl=$(plutil -convert xml1 -o - "$plist" 2>/dev/null)
  else
    pl=$(head -c 65536 "$plist" 2>/dev/null)
  fi
  rdv=$(printf '%s\n' "$pl" | sed -n '/<key>CFBundleShortVersionString<\/key>/{n;s/.*<string>\(.*\)<\/string>.*/\1/p;}' | head -n 1)
fi
rdv=$(printf '%s' "$rdv" | grep -oE '^[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)
`;

const MACOS_COLLECT = String.raw`
# Run "$@" with its output in $1, for at most $SP_TIMEOUT seconds. macOS has
# no timeout(1). Used only for system_profiler, with fixed arguments.
bounded() {
  bo=$1; shift
  "$@" > "$bo" 2>/dev/null &
  bp=$!
  bn=0
  while kill -0 "$bp" 2>/dev/null; do
    if [ "$bn" -ge "$SP_TIMEOUT" ]; then kill "$bp" 2>/dev/null; wait "$bp" 2>/dev/null; : > "$bo"; return 1; fi
    sleep 1; bn=$((bn + 1))
  done
  wait "$bp"
}
# "      Model Name: MacBook Pro" -> "MacBook Pro"
sp_get() { sed -n "s/^[[:space:]]*$1:[[:space:]]*//p" "$TMPD/sp" 2>/dev/null | head -n 1; }
# "    \"IOPlatformSerialNumber\" = \"C02X\"" or "\"model\" = <\"MacBookPro18,3\">"
io_get() { sed -n "s/^[[:space:]|]*\"$1\" = <*\"\([^\"]*\)\">*.*/\1/p" "$TMPD/io" 2>/dev/null | head -n 1; }

chassis_from_model() {
  case "$1" in
    *Book*) echo Laptop;; iMac*) echo 'All In One';; 'Mac mini'*|'Mac Studio'*|'Mac Pro'*) echo Desktop;;
  esac
}

disks_json() {
  mount 2>/dev/null > "$TMPD/mount"
  df -Pk 2>/dev/null > "$TMPD/df"
  awk '
    # mount: "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)"
    # 0.300 (mon.posix-volume-readonly-flag): and whether the options say read-only.
    FNR == NR { i = index($0, " ("); if (i) { t = substr($0, i + 2); o = t; sub(/[,)].*/, "", t); fs[$1] = t; ro[$1] = (o ~ /(^|, )read-only(,|\))/) ? "true" : "false" }; next }
    FNR == 1 { next }
    {
      dev = $1; tot = $2; av = $4
      m = $6; for (i = 7; i <= NF; i++) m = m " " $i
      if (dev !~ /^\/dev\//) next
      # APFS system volumes (VM, Preboot, Update, Data...) share the
      # container of the startup volume; simulator runtimes are disk images.
      if (m ~ /^\/System\/Volumes\// || m ~ /^\/Library\/Developer\//) next
      if (dev in seen) next
      seen[dev] = 1
      t = fs[dev]; r = (dev in ro) ? ",\"readOnly\":" ro[dev] : ""
      gsub(/[^ -~]/, "", m); gsub(/["\\]/, "", m); gsub(/[^ -~]/, "", dev); gsub(/["\\]/, "", dev); gsub(/[^A-Za-z0-9._-]/, "", t)
      if (n >= 32 || m == "") next
      # 0.300 (mon.posix-mount-point-length): the mount point up to 64 characters (16 before).
      printf "%s{\"drive\":\"%s\",\"label\":\"%s\",\"fsType\":\"%s\",\"totalBytes\":%.0f,\"freeBytes\":%.0f%s}", (n++ ? "," : ""), substr(m, 1, 64), substr(dev, 1, 64), substr(t, 1, 32), tot * 1024, av * 1024, r
    }' "$TMPD/mount" "$TMPD/df"
}

inventory_json() {
  ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | head -n 200 > "$TMPD/io"
  bounded "$TMPD/sp" system_profiler SPHardwareDataType
  model_name=$(sp_get 'Model Name')
  model_id=$(io_get model)
  [ -n "$model_id" ] || model_id=$(sp_get 'Model Identifier')
  [ -n "$model_id" ] || model_id=$(sysctl -n hw.model 2>/dev/null)
  model="$model_name"
  if [ -n "$model_id" ]; then
    if [ -n "$model" ]; then model="$model ($model_id)"; else model=$model_id; fi
  fi
  serial=$(io_get IOPlatformSerialNumber)
  [ -n "$serial" ] || serial=$(sp_get 'Serial Number (system)')
  vendor=$(io_get manufacturer)
  firmware=$(sp_get 'System Firmware Version')
  [ -n "$firmware" ] || firmware=$(sp_get 'Boot ROM Version')
  cpu_model=$(sysctl -n machdep.cpu.brand_string 2>/dev/null)
  [ -n "$cpu_model" ] || cpu_model=$(sp_get 'Chip')
  cores=$(sysctl -n hw.physicalcpu 2>/dev/null)
  threads=$(sysctl -n hw.logicalcpu 2>/dev/null)
  # Intel only; Apple silicon does not publish a clock speed.
  mhz=$(sysctl -n hw.cpufrequency_max 2>/dev/null | awk '/^[0-9]+$/ && $1 > 0 {printf "%.0f", $1 / 1000000}')
  tz=$(readlink /etc/localtime 2>/dev/null | sed -n 's#.*/zoneinfo/##p')
  build=$os_build
  [ -n "$kernel" ] && build="$build, Darwin $kernel"
  build=$(printf '%s' "$build" | sed 's/^, //')
  printf '{"osCaption":"%s"' "$os_name"
  jstr osBuild "$(txt "$build" 64)"; jstr osArch "$arch"; jstr timezone "$(txt "$tz" 64)"
  jstr manufacturer "$(txt "$vendor" 128)"; jstr model "$(txt "$model" 128)"
  jstr serialNumber "$(txt "$serial" 128)"; jstr chassisType "$(chassis_from_model "$(txt "$model_name" 64)")"
  jstr biosVersion "$(txt "$firmware" 128)"
  jstr cpuModel "$(txt "$cpu_model" 128)"; jnum cpuCores "$cores"; jnum cpuThreads "$threads"; jnum cpuMhz "$mhz"
  jnum memoryTotalMb "$mem_total"; jnum memoryFreeMb "$mem_free"
  printers_fields
  security_fields
  printf ',"disks":[%s]' "$(disks_json)"
  software_fields
  printf '}'
}

# Installed software (0.119): the application bundles in /Applications and
# one folder below it (/Applications/Utilities, a vendor's folder), named as
# Finder names them, with CFBundleShortVersionString (or CFBundleVersion)
# from each bundle's Info.plist. A binary plist is converted to stdout, never
# in place, as RustDesk's is. Apple's own apps live in /System/Applications
# and are left out, as Windows leaves its components out of Programs and
# Features. No publisher: a bundle does not name one.
plist_string() { sed -n "/<key>$1<\/key>/{n;s/.*<string>\(.*\)<\/string>.*/\1/p;}" "$TMPD/app.plist" | head -n 1; }
software_list() {
  [ -d "$APPS_DIR" ] || return 1
  for app in "$APPS_DIR"/*.app "$APPS_DIR"/*/*.app; do
    [ -d "$app" ] || continue
    [ -L "$app" ] && continue
    name=$(printf '%s' "$app" | sed 's#.*/##; s#\.app$##')
    ver=''
    # The same variable and command as RustDesk's read (§32 allows no other plutil).
    plist="$app/Contents/Info.plist"
    if [ -f "$plist" ] && [ ! -L "$plist" ]; then
      if [ "$(head -c 6 "$plist" 2>/dev/null)" = bplist ]; then
        plutil -convert xml1 -o - "$plist" 2>/dev/null | head -c 262144 > "$TMPD/app.plist"
      else
        head -c 262144 "$plist" > "$TMPD/app.plist" 2>/dev/null
      fi
      ver=$(plist_string CFBundleShortVersionString)
      [ -n "$ver" ] || ver=$(plist_string CFBundleVersion)
    fi
    printf '%s\t%s\t\n' "$name" "$ver"
  done
  return 0
}

# Pending updates: what macOS itself last found, never a check of our own.
#
# softwareupdated checks on its own schedule (daily, by default) and records
# the result in /Library/Preferences/com.apple.SoftwareUpdate: the list
# (RecommendedUpdates), its size, and when the check last succeeded. That is
# what is read here, with defaults read. The agent never runs softwareupdate:
# "softwareupdate -l" contacts Apple's catalog (or the MDM's), takes from
# seconds to minutes, can stall on a busy softwareupdated, and macOS has no
# timeout(1) to bound it; and every other option of it installs, downloads or
# changes the schedule. This is the macOS twin of "apt list --upgradable,
# never apt update".
#
# A list is only reported when the check that produced it is recent
# (SU_MAX_AGE_HOURS). Older, or never, is "unknown" with the reason — never
# "0 pending". Whether an update needs a restart is not recorded there, so
# rebootRequired is not sent.
UPD_ERR=''
su_read() { defaults read "$SU_DOMAIN" "$1" 2>/dev/null; }
updates_list() {
  last=$(su_read LastSuccessfulDate)
  [ -n "$last" ] || last=$(su_read LastFullSuccessfulDate)
  auto=$(su_read AutomaticCheckEnabled)
  why=''
  [ "$auto" = 0 ] && why=' Automatic checking is turned off in System Settings.'
  if [ -z "$last" ]; then
    UPD_ERR="Pending updates unknown: macOS has not recorded a successful software update check.$why The agent does not run Software Update itself."
    return 1
  fi
  at=$(epoch_from_plist_date "$last")
  if ! isnum "$at" || [ -z "$NOW" ]; then
    UPD_ERR="Pending updates unknown: could not read the time of macOS's last update check ($(txt "$last" 40))."
    return 1
  fi
  age_h=$(( (NOW - at) / 3600 ))
  if [ "$age_h" -gt "$SU_MAX_AGE_HOURS" ]; then
    UPD_ERR="Pending updates unknown: macOS last checked for updates $age_h hours ago (more than $SU_MAX_AGE_HOURS).$why The agent does not run Software Update itself."
    return 1
  fi
  if ! su_read RecommendedUpdates > "$TMPD/su.list"; then
    # No list at all: only "none" if macOS also recorded a count of zero.
    if [ "$(su_read LastRecommendedUpdatesAvailable)" = 0 ]; then return 0; fi
    UPD_ERR='Pending updates unknown: macOS recorded a check but no list of updates.'
    return 1
  fi
  # ( { "Display Name" = "macOS Sonoma 14.5"; "Display Version" = "14.5"; Identifier = ...; }, ... )
  awk '
    function val(s) { sub(/^[^=]*=[[:space:]]*/, "", s); sub(/;[[:space:]]*$/, "", s); sub(/^"/, "", s); sub(/"$/, "", s); return s }
    /^[[:space:]]*\{/ { name = ""; ver = ""; ident = "" }
    /^[[:space:]]*"Display Name"[[:space:]]*=/ { name = val($0) }
    /^[[:space:]]*"Display Version"[[:space:]]*=/ { ver = val($0) }
    /^[[:space:]]*Identifier[[:space:]]*=/ { ident = val($0) }
    /^[[:space:]]*\}/ {
      t = (name != "") ? name : ident
      if (t == "") next
      if (ver != "" && index(t, ver) == 0) t = t " " ver
      print t "\t"
    }' "$TMPD/su.list"
  return 0
}

# Writes the updates object to stdout. Never called inside $( ): UPD_ERR has
# to survive, and a command substitution is a subshell.
updates_json() {
  updates_list > "$TMPD/upd.list" || return 1
  tab=$(printf '\t')
  items=$(head -n 100 "$TMPD/upd.list" | while IFS=$tab read -r title sev; do
    [ -n "$title" ] || continue
    printf ',{"title":"%s"' "$(txt "$title" 300)"
    [ -n "$sev" ] && printf ',"severity":"%s"' "$(txt "$sev" 32)"
    printf '}'
  done)
  items=$(printf '%s' "$items" | sed 's/^,//')
  printf '{"pending":[%s]}' "$items"
}

# ---- Security facts (0.126) -------------------------------------------------
# Read-only security settings for POSIX_HEARTBEAT's security_fields, one
# "key=value" line each, on the inventory pass only. Each command asks for a
# status and nothing else: fdesetup status, spctl --status, csrutil status,
# the firewall tool's --getglobalstate, and defaults read. None of them needs
# a signed-in person, and nothing goes through sudo. A fact that cannot be
# read, or that answers with words not listed here, prints nothing, so it is
# not sent and the server keeps it unknown. The screen-lock settings are
# per-user preferences that a root daemon cannot read without the person's
# session, so they are not read at all.
# One Software Update setting: the configuration profile's value when one
# sets it (then suManaged=yes), else the computer's own. 0 or 1 only.
su_fact() {
  sv=$(defaults read "$SU_MANAGED" "$2" 2>/dev/null)
  case "$sv" in
    0|1) echo "$1=$sv"; echo suManaged=yes; return;;
  esac
  sv=$(su_read "$2")
  case "$sv" in 0|1) echo "$1=$sv";; esac
}
security_list() {
  case "$(fdesetup status 2>/dev/null)" in
    *'Decryption in progress'*) echo fileVault=decrypting;;
    *'Encryption in progress'*) echo fileVault=encrypting;;
    *'FileVault is On.'*) echo fileVault=on;;
    *'FileVault is Off.'*) echo fileVault=off;;
  esac
  case "$(spctl --status 2>/dev/null | head -n 1)" in
    'assessments enabled') echo gatekeeper=enabled;;
    'assessments disabled') echo gatekeeper=disabled;;
  esac
  # "System Integrity Protection status: enabled." — or "unknown (Custom
  # Configuration)." when some of its protections were turned off.
  case "$(csrutil status 2>/dev/null | sed -n 's/^System Integrity Protection status: \([a-z]*\).*/\1/p' | head -n 1)" in
    enabled) echo sip=enabled;;
    disabled) echo sip=disabled;;
    unknown) echo sip=custom;;
  esac
  if [ -x "$SFW" ]; then
    case "$("$SFW" --getglobalstate 2>/dev/null | head -n 1)" in
      *'State = 0'*) echo firewall=off;;
      *'State = 1'*) echo firewall=on;;
      *'State = 2'*) echo firewall=block_all;;
    esac
  fi
  su_fact suAutoCheck AutomaticCheckEnabled
  su_fact suCritical CriticalUpdateInstall
  su_fact suAutoDownload AutomaticDownload
  su_fact suAutoInstallOs AutomaticallyInstallMacOSUpdates

  # 0.180 (§170): every administrator besides root, a count and never a name
  # (the names stay in this shell): the admin group's direct members, local
  # accounts whose primary group is admin's, and the members of every group
  # nested in admin, followed by GUID through the directory search path, at
  # most four levels and 32 groups. dscl may put a long list on the lines
  # after the key. adminSources is "partial" when something could not be
  # followed (a GUID or a group name not found or not plain, too many or too
  # deep, a group listing members only by GUID, or the account list): the
  # count is then a floor. No GroupMembership key: not sent.
  adm=$(dscl . -read /Groups/admin GroupMembership NestedGroups PrimaryGroupID 2>/dev/null)
  case "$adm" in
    *GroupMembership:*)
      dsv='/^[A-Za-z]/ { inm = ($1 == k ":"); s = 2 } !/^[A-Za-z]/ { s = 1 } inm { for (i = s; i <= NF; i++) print $i }'
      mem=$(printf '%s\n' "$adm" | awk -v k=GroupMembership "$dsv")
      q=$(printf '%s\n' "$adm" | awk -v k=NestedGroups "$dsv")
      pgid=$(printf '%s\n' "$adm" | awk -v k=PrimaryGroupID "$dsv" | head -n 1)
      ast=all; seen=' '; gn=0; depth=0
      # Word splitting of the GUID list only, never a filename pattern.
      set -f
      while [ -n "$q" ] && [ "$depth" -lt 4 ]; do
        nq=''
        for g in $q; do
          case "$g" in *[!0-9A-Fa-f-]*) ast=partial; continue;; esac
          case "$seen" in *" $g "*) continue;; esac
          seen="$seen$g "
          gn=$((gn + 1)); if [ "$gn" -gt 32 ]; then ast=partial; nq=''; break; fi
          gname=$(dscl /Search -search /Groups GeneratedUID "$g" 2>/dev/null | awk -F '\t' 'NR == 1 { print $1 }')
          case "$gname" in ''|*..*|*[!A-Za-z0-9._[:blank:]-]*) ast=partial; continue;; esac
          rec=$(dscl /Search -read "/Groups/$gname" GroupMembership GroupMembers NestedGroups 2>/dev/null)
          case "$rec" in *GroupMembers:*) case "$rec" in *GroupMembership:*) ;; *) ast=partial;; esac;; esac
          mem="$mem
$(printf '%s\n' "$rec" | awk -v k=GroupMembership "$dsv")"
          nq="$nq $(printf '%s\n' "$rec" | awk -v k=NestedGroups "$dsv")"
        done
        q=$nq; depth=$((depth + 1))
      done
      set +f
      case "$q" in *[![:space:]]*) ast=partial;; esac
      pu=''
      case "$pgid" in ''|*[!0-9]*) ast=partial;; *) pu=$(dscl . -list /Users PrimaryGroupID 2>/dev/null);; esac
      [ -n "$pu" ] || ast=partial
      { printf '%s\n' "$mem"; printf '%s\n' "$pu" | awk -v g="$pgid" 'NF == 2 && $2 == g { print $1 }'; } | awk -v st="$ast" '
        NF && $1 != "root" { m[$1] = 1 }
        END { c = 0; for (k in m) c++; print "adminCount=" (c > 10 ? "more" : c); print "adminSources=" st }'
      ;;
  esac

  # 0.145: how old XProtect's definitions are, from the newer of the two
  # copies' modification time. An age that cannot be read is not sent.
  xa=''
  for f in "$XP_PLIST" "$XP_PLIST_NEW"; do
    [ -f "$f" ] || continue
    if find "$f" -mtime -31 2>/dev/null | grep -q .; then xa=month; break
    elif find "$f" -mtime -61 2>/dev/null | grep -q .; then xa=twomonths
    elif [ -z "$xa" ] && find "$f" -mtime +60 2>/dev/null | grep -q .; then xa=older
    fi
  done
  case "$xa" in
    month) echo xprotectAge=month;;
    twomonths) echo xprotectAge=twomonths;;
    older) echo xprotectAge=older;;
  esac

  # 0.145: who else manages this Mac, presence only. Whether it is enrolled
  # in an MDM, whether any configuration profile is installed (the list is
  # read here and never sent), and which settings' managed preferences a
  # profile left. A folder that cannot be searched is not read.
  case "$(profiles status -type enrollment 2>/dev/null | sed -n 's/^MDM enrollment: \([A-Za-z]*\).*/\1/p' | head -n 1)" in
    Yes) echo mdmEnrolled=yes;;
    No) echo mdmEnrolled=no;;
  esac
  case "$(profiles list 2>/dev/null)" in
    *'attribute: profileIdentifier:'*) echo profilesInstalled=yes;;
    *'There are no configuration profiles installed'*) echo profilesInstalled=no;;
  esac
  if [ ! -e "$MP_DIR" ] || { [ -d "$MP_DIR" ] && [ -x "$MP_DIR" ]; }; then
    if [ -e "$MP_DIR/com.apple.security.firewall.plist" ]; then echo mpFirewall=yes; else echo mpFirewall=no; fi
    if [ -e "$MP_DIR/com.apple.systempolicy.control.plist" ]; then echo mpGatekeeper=yes; else echo mpGatekeeper=no; fi
    if [ -e "$MP_DIR/com.apple.SoftwareUpdate.plist" ]; then echo mpSoftwareUpdate=yes; else echo mpSoftwareUpdate=no; fi
  fi
}
`;
