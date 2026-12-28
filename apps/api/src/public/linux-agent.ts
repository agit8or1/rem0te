import { assemblePosixAgent, POSIX_AGENT_HEREDOC, POSIX_COMMANDS, POSIX_HEARTBEAT, POSIX_ROTATE, POSIX_SETUP, POSIX_TRANSPORT } from './posix-agent';

/**
 * The standard Linux agent (0.32): a POSIX sh script run every three minutes
 * by a systemd timer, installed by the Linux installer (PublicController
 * buildLinuxScript) and embedded in it verbatim.
 *
 * It does what the Windows standard agent's heartbeat does, minus everything
 * that acts on the machine:
 *
 *   - heartbeats to /enrollment/heartbeat with the device secret the installer
 *     bound at claim (the same claim flow Windows uses — no new mechanism);
 *   - when the response hands it an INVENTORY_REFRESH or UPDATE_SCAN command,
 *     collects and posts the result to /enrollment/command-result, exactly as
 *     heartbeat.ps1 does;
 *   - answers an EVENT_LOG_QUERY with a failure (there is no Windows event log),
 *     so a staged query is closed out rather than retried until it expires.
 *
 * **It is read-only.** It parses exactly two things out of the response — a
 * command id matching a fixed charset and one of three fixed type names — and
 * ignores everything else: `rotate`, `updateRustdesk`, `reinstallAgent`,
 * `monitor`, `diagnostics`, `actions`. There is no `eval`, no `.`/`source`, no
 * `sh -c`, no download and no package-manager command that changes anything;
 * pending updates are read with `apt list --upgradable` (never `apt update`),
 * `dnf -C check-update` and `zypper --no-refresh list-updates`.
 * scripts/check-security-invariants.mjs §24 asserts all of that against the
 * text below and posix-agent.ts.
 *
 * Everything it sends is reduced on the device before it leaves — printable
 * ASCII without `"` or `\`, clamped to the heartbeat DTO's lengths — and the
 * server sanitises it again (enrollment.service deviceText, and the
 * inventory sanitisers). /etc/os-release is read with sed, never sourced.
 *
 * Since 0.33 the parts that touch the secret, the server and its response —
 * the sanitisers, the config and secret checks, post(), the heartbeat body and
 * the command loop — live in posix-agent.ts and are shared with the macOS
 * agent; this file holds what is Linux about it (paths, /proc, os-release,
 * DMI, apt/dnf/zypper, and from 0.119 the installed-package list from dpkg
 * or rpm, and from 0.126 the security facts: security_list below, §119;
 * 0.145 added the sudo and wheel member count, ClamAV's signature age and the
 * configuration management traces, §137; 0.180 counts primary-group members
 * and sudoers grants too, §170). The
 * fragments are String.raw so shell backslashes
 * survive untouched, which is why the script never uses the `${…}`
 * parameter-expansion form: in a template literal that would be an
 * interpolation. `__AGENT_VERSION__` is the only substitution.
 *
 * Test overrides (REM0TE_AGENT_CONF, REM0TE_AGENT_SECRET_FILE,
 * REM0TE_RUSTDESK_CONFIG, REM0TE_OS_RELEASE, REM0TE_DMI_DIR, REM0TE_APT_STATES,
 * REM0TE_PROC_MOUNTS, REM0TE_SEC_ROOT and TMPDIR) only
 * change where it reads from, so apps/api/scripts/e2e-linux-agent.mjs can run
 * the generated script unprivileged inside a temp directory.
 */

export const LINUX_AGENT_PATH = '/usr/local/lib/rem0te/rem0te-agent';
export const LINUX_AGENT_CONF = '/etc/rem0te-agent.conf';
export const LINUX_AGENT_SECRET = '/etc/rem0te-agent.secret';
/** Where a rotated device secret is kept (0.201, §198); the installer folds it back into LINUX_AGENT_SECRET. */
export const LINUX_AGENT_ROT_DIR = '/var/lib/rem0te-agent';
/** The heredoc delimiter the installer embeds the agent with. */
export const LINUX_AGENT_HEREDOC = POSIX_AGENT_HEREDOC;

export function buildLinuxAgentScript(agentVersion: string): string {
  return assemblePosixAgent('linux', [
    LINUX_HEAD, POSIX_SETUP, LINUX_IDENTITY, POSIX_TRANSPORT, POSIX_ROTATE, LINUX_LIVE, POSIX_HEARTBEAT, LINUX_COLLECT, POSIX_COMMANDS,
  ], agentVersion);
}

/** systemd units. Read-only filesystem for /usr and /etc while it runs. */
export const LINUX_AGENT_SERVICE = `[Unit]
Description=Rem0te agent (standard, read-only): heartbeat and inventory
Documentation=https://github.com/agit8or1/rem0te/blob/main/docs/inventory.md
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/sh ${LINUX_AGENT_PATH}
TimeoutStartSec=300
Nice=10
# The agent only reads. These make the operating system hold it to that for
# the parts of the filesystem that matter; /var stays writable because apt,
# dnf and zypper keep their caches and locks there even for a read, and
# because a rotated device secret (0.201) is kept in /var/lib/rem0te-agent.
ProtectSystem=full
ProtectHome=read-only
PrivateTmp=yes
NoNewPrivileges=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
`;

/**
 * The Linux management worker (0.256, §258, linux.management-worker): the
 * signed Go binary (tools/windows-installer/cmd/rem0te-linux-worker) that
 * runs approved plans, installed only with the installer's --worker option.
 * It is NOT the agent above, which stays read-only and keeps the heartbeat
 * and the inventory; the worker polls its own route for Linux plans only.
 */
export const LINUX_WORKER_PATH = '/usr/local/lib/rem0te/rem0te-linux-worker';
export const LINUX_WORKER_STATE = '/var/lib/rem0te-worker';
export const LINUX_WORKER_UNIT = 'rem0te-linux-worker.service';

/**
 * Its systemd unit. It runs as root, because the package managers it will
 * run in later releases (apt, dnf, zypper, apk) need root, and it is
 * hardened only where that cannot break them:
 *   - no ProtectSystem (apt writes /usr, /etc and /boot) and no
 *     ProtectKernelTunables (a package's script may run sysctl);
 *   - no NoNewPrivileges (on SELinux it stops rpm's scriptlets changing
 *     domain) and no RestrictSUIDSGID (packages install setuid programs);
 *   - no SystemCallArchitectures=native (a multiarch package's script may
 *     run a 32-bit program); UMask 0022, as dpkg and rpm expect;
 *   - but its own state is private (StateDirectory, mode 0700), /tmp is
 *     private, it cannot load kernel modules, use raw I/O, trace processes,
 *     set the clock or reboot directly (CapabilityBoundingSet), and it
 *     cannot change the hostname, cgroups, personality or namespaces.
 */
export const LINUX_WORKER_SERVICE = `[Unit]
Description=Rem0te Linux management worker (signed): runs approved, signed plans; opt-in
Documentation=https://github.com/agit8or1/rem0te/blob/main/docs/connecting.md
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${LINUX_WORKER_PATH} run
Restart=on-failure
RestartSec=30s
User=root
UMask=0022
StateDirectory=rem0te-worker
StateDirectoryMode=0700
PrivateTmp=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
CapabilityBoundingSet=~CAP_SYS_MODULE CAP_SYS_RAWIO CAP_SYS_PTRACE CAP_SYS_TIME CAP_SYS_BOOT CAP_WAKE_ALARM CAP_BLOCK_SUSPEND CAP_SYSLOG CAP_MAC_ADMIN CAP_MAC_OVERRIDE

[Install]
WantedBy=multi-user.target
`;

export const LINUX_AGENT_TIMER = `[Unit]
Description=Rem0te agent heartbeat, every three minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=3min
RandomizedDelaySec=20s
AccuracySec=15s

[Install]
WantedBy=timers.target
`;

const LINUX_HEAD = String.raw`#!/bin/sh
# Rem0te agent for Linux (standard, read-only). Generated by the Rem0te server,
# platform version __AGENT_VERSION__. Run by rem0te-agent.timer every 3 minutes.
#
# It reports this computer to Rem0te and never acts on what Rem0te says: the
# heartbeat response is searched for command ids and three fixed command
# names, and nothing else in it is read. Remove it with the installer's
# --uninstall, or see docs/inventory.md ("Removing the Linux agent").
umask 077
LC_ALL=C
export LC_ALL
# PATH is systemd's standard one (or sudo's secure_path for a manual run).

AGENT_VERSION='__AGENT_VERSION__'
CONF=/etc/rem0te-agent.conf
SECRET_FILE=/etc/rem0te-agent.secret
# Where a rotated device secret is kept (0.201, §198): writable under the unit's
# ProtectSystem=full, which makes /etc read-only to this agent.
ROT_DIR=/var/lib/rem0te-agent
RD_CONFIGS='/root/.config/rustdesk/RustDesk.toml /root/.config/rustdesk/RustDesk2.toml /var/lib/rustdesk/RustDesk.toml /var/lib/rustdesk/RustDesk2.toml'
AGENT_PLATFORM=linux
# 0.305.1 (§210): keeps its enrolment identity across a rotation, for the worker.
ENROLMENT_IDENTITY=1
OS_LABEL=Linux
OS_RELEASE=/etc/os-release
DMI_DIR=/sys/class/dmi/id
PROC_MOUNTS=/proc/self/mounts
APT_STATES=/var/lib/apt/extended_states
if [ -n "$REM0TE_APT_STATES" ]; then APT_STATES=$REM0TE_APT_STATES; fi
if [ -n "$REM0TE_AGENT_CONF" ]; then CONF=$REM0TE_AGENT_CONF; fi
if [ -n "$REM0TE_AGENT_SECRET_FILE" ]; then SECRET_FILE=$REM0TE_AGENT_SECRET_FILE; fi
if [ -n "$REM0TE_AGENT_ROT_DIR" ]; then ROT_DIR=$REM0TE_AGENT_ROT_DIR; fi
if [ -n "$REM0TE_RUSTDESK_CONFIG" ]; then RD_CONFIGS=$REM0TE_RUSTDESK_CONFIG; fi
if [ -n "$REM0TE_OS_RELEASE" ]; then OS_RELEASE=$REM0TE_OS_RELEASE; fi
if [ -n "$REM0TE_DMI_DIR" ]; then DMI_DIR=$REM0TE_DMI_DIR; fi
if [ -n "$REM0TE_PROC_MOUNTS" ]; then PROC_MOUNTS=$REM0TE_PROC_MOUNTS; fi
# The root the security reads (0.126) look under: empty except in the tests.
SEC_ROOT=''
if [ -n "$REM0TE_SEC_ROOT" ]; then SEC_ROOT=$REM0TE_SEC_ROOT; fi

`;

const LINUX_IDENTITY = String.raw`
# ---- Identity ---------------------------------------------------------------
# The computer's one name (0.256, §258). A headless install (no RustDesk)
# wrote a management ID to the config: rm- and 32 lower-case hex, kept only
# if it is exactly that. Otherwise the RustDesk ID, as before.
RID=''
MID=$(conf_get MANAGEMENT_ID)
printf '%s' "$MID" | grep -Eq '^rm-[0-9a-f]{32}$' || MID=''
if [ -n "$MID" ]; then
  IDJ="\"managementId\":\"$MID\""
else
  for f in $RD_CONFIGS; do
    [ -r "$f" ] || continue
    RID=$(sed -n "s/^[[:space:]]*id[[:space:]]*=[[:space:]]*['\"]\([0-9]\{6,15\}\)['\"].*/\1/p" "$f" 2>/dev/null | head -n 1)
    [ -n "$RID" ] && break
  done
  if [ -z "$RID" ]; then
    log "RustDesk has no ID yet (looked in: $RD_CONFIGS) and the config names no management ID; nothing to report as"
    exit 0
  fi
  IDJ="\"rustdeskId\":\"$RID\""
fi

`;

const LINUX_LIVE = String.raw`
# ---- Live state (every heartbeat) -------------------------------------------
host=$(hostname -s 2>/dev/null) || host=''
[ -n "$host" ] || host=$(uname -n 2>/dev/null)
host=$(nm "$(printf '%s' "$host" | cut -d. -f1)" 64)

osr_get() { sed -n "s/^$1=//p" "$OS_RELEASE" 2>/dev/null | head -n 1 | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//"; }
os_name=$(osr_get PRETTY_NAME)
[ -n "$os_name" ] || os_name="$(osr_get NAME) $(osr_get VERSION)"
os_name=$(txt "$os_name" 64)
kernel=$(txt "$(uname -r 2>/dev/null)" 64)
arch=$(txt "$(uname -m 2>/dev/null)" 32)

uptime_s=$(cut -d' ' -f1 /proc/uptime 2>/dev/null | cut -d. -f1)
isnum "$uptime_s" || uptime_s=''
boot_at=''
btime=$(awk '/^btime /{print $2; exit}' /proc/stat 2>/dev/null)
if isnum "$btime"; then boot_at=$(date -u -d "@$btime" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null) || boot_at=''; fi
boot_at=$(txt "$boot_at" 32)

# Processor busy share over one second, from the kernel's own counters
# (iowait counted as idle). Not the load average, which is not a percentage.
cpu_sample() { awk '/^cpu /{t=0; for (i=2; i<=NF; i++) t+=$i; printf "%.0f %.0f\n", t, $5+$6; exit}' /proc/stat 2>/dev/null; }
s1=$(cpu_sample); sleep 1; s2=$(cpu_sample)
cpu=$(printf '%s %s\n' "$s1" "$s2" | awk 'NF==4 {dt=$3-$1; di=$4-$2; if (dt>0) {p=100*(dt-di)/dt; if (p<0) p=0; if (p>100) p=100; printf "%.0f", p}}')
isnum "$cpu" || cpu=''

mem=$(awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} /^MemFree:/{f=$2} /^Buffers:/{b=$2} /^Cached:/{c=$2}
  END {if (a=="") a=f+b+c; if (t>0) printf "%.0f %.0f", t/1024, a/1024}' /proc/meminfo 2>/dev/null)
mem_total=$(printf '%s' "$mem" | cut -d' ' -f1); isnum "$mem_total" || mem_total=''
mem_free=$(printf '%s' "$mem" | cut -s -d' ' -f2); isnum "$mem_free" || mem_free=''

root_df=$(df -Pk / 2>/dev/null | awk 'NR==2 {printf "%.0f %.0f", $2/1024, $4/1024}')
disk_total=$(printf '%s' "$root_df" | cut -d' ' -f1); isnum "$disk_total" || disk_total=''
disk_free=$(printf '%s' "$root_df" | cut -s -d' ' -f2); isnum "$disk_free" || disk_free=''

# Everyone with a login session, console or remote, as who(1) lists them. An
# empty string means nobody; the field is left out when who is not there.
users=''
have_users=0
if command -v who >/dev/null 2>&1; then
  have_users=1
  users=$(who 2>/dev/null | awk '{u=$1; gsub(/[^A-Za-z0-9._@-]/, "", u); if (u != "" && !(u in s)) {s[u]=1; printf "%s%s", (n++ ? ", " : ""), u}}')
  users=$(txt "$users" 128)
fi

# The installed RustDesk package's version, asked of the package database.
rdv=''
if command -v dpkg-query >/dev/null 2>&1; then rdv=$(dpkg-query -W rustdesk 2>/dev/null | awk '{print $2; exit}'); fi
if [ -z "$rdv" ] && command -v rpm >/dev/null 2>&1; then rdv=$(rpm -q --qf '%{VERSION}' rustdesk 2>/dev/null); fi
rdv=$(printf '%s' "$rdv" | grep -oE '^[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)

`;

const LINUX_COLLECT = String.raw`
dmi() { [ -r "$DMI_DIR/$1" ] && txt "$(head -n 1 "$DMI_DIR/$1" 2>/dev/null)" "$2"; }
chassis_name() {
  case "$1" in
    3) echo Desktop;; 4) echo 'Low Profile Desktop';; 5) echo 'Pizza Box';; 6) echo 'Mini Tower';; 7) echo Tower;;
    8) echo Portable;; 9) echo Laptop;; 10) echo Notebook;; 11) echo Handheld;; 12) echo 'Docking Station';;
    13) echo 'All In One';; 14) echo 'Sub Notebook';; 15) echo 'Space Saving';; 17) echo Server;; 23) echo 'Rack Mount';;
    30) echo Tablet;; 31) echo Convertible;; 32) echo Detachable;; '') ;; *) isnum "$1" && echo "Type $1";;
  esac
}

disks_json() {
  if out=$(df -PkT 2>/dev/null); then typed=1; else out=$(df -Pk 2>/dev/null); typed=0; fi
  # 0.300 (mon.posix-volume-readonly-flag): the mount table first, for each
  # mount point's options (ro or rw), then df's lines after a marker. The
  # table escapes a space as \040 (and a tab, newline and backslash the same
  # way); the last entry for a mount point is the one df sees.
  { cat "$PROC_MOUNTS" 2>/dev/null; printf '%s\n' '@@rem0te-df@@' "$out"; } | awk -v typed="$typed" '
    !dfp && $0 == "@@rem0te-df@@" { dfp = 1; hdr = 1; next }
    !dfp {
      mp = $2; gsub(/\\040/, " ", mp); gsub(/\\011/, "\t", mp); gsub(/\\012/, "\n", mp); gsub(/\\134/, "\\", mp)
      ro[mp] = ($4 ~ /^ro(,|$)/ || $4 ~ /,ro(,|$)/) ? "true" : "false"
      next
    }
    hdr { hdr = 0; next }
    {
      if (typed) { dev=$1; t=$2; tot=$3; av=$5; first=7 } else { dev=$1; t=""; tot=$2; av=$4; first=6 }
      if (t ~ /^(tmpfs|devtmpfs|squashfs|overlay|proc|sysfs|cgroup2?|efivarfs|ramfs|nsfs|tracefs|autofs|debugfs|securityfs|pstore|bpf|configfs|fusectl|mqueue|hugetlbfs|devpts|binfmt_misc|fuse\..*)$/) next
      if (dev in seen) next
      seen[dev] = 1
      m = $first; for (i = first + 1; i <= NF; i++) m = m " " $i
      r = (m in ro) ? ",\"readOnly\":" ro[m] : ""
      gsub(/[^ -~]/, "", m); gsub(/["\\]/, "", m); gsub(/[^ -~]/, "", dev); gsub(/["\\]/, "", dev); gsub(/[^A-Za-z0-9._-]/, "", t)
      if (n >= 32 || m == "") next
      # 0.300 (mon.posix-mount-point-length): the mount point in full up to
      # 64 characters (16 before), so /mnt/backup-disk1 and /mnt/backup-disk2
      # are two volumes.
      printf "%s{\"drive\":\"%s\",\"label\":\"%s\",\"fsType\":\"%s\",\"totalBytes\":%.0f,\"freeBytes\":%.0f%s}", (n++ ? "," : ""), substr(m, 1, 64), substr(dev, 1, 64), substr(t, 1, 32), tot * 1024, av * 1024, r
    }'
}

inventory_json() {
  cpu_model=$(awk -F': *' '/^model name/ {print $2; exit}' /proc/cpuinfo 2>/dev/null)
  [ -n "$cpu_model" ] || cpu_model=$(awk -F': *' '/^(Model|Hardware)[[:space:]]*:/ {print $2; exit}' /proc/cpuinfo 2>/dev/null)
  threads=$(grep -c '^processor' /proc/cpuinfo 2>/dev/null)
  isnum "$threads" && [ "$threads" -gt 0 ] || threads=$(nproc 2>/dev/null)
  cores=$(awk -F': *' '/^physical id/ {p=$2} /^core id/ {c[p ":" $2]=1} END {n=0; for (k in c) n++; if (n>0) print n}' /proc/cpuinfo 2>/dev/null)
  mhz=''
  if [ -r /sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq ]; then
    mhz=$(awk '{printf "%.0f", $1/1000; exit}' /sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq 2>/dev/null)
  fi
  [ -n "$mhz" ] || mhz=$(awk -F': *' '/^cpu MHz/ {printf "%.0f", $2; exit}' /proc/cpuinfo 2>/dev/null)
  tz=$(readlink /etc/localtime 2>/dev/null | sed -n 's#.*/zoneinfo/##p')
  [ -n "$tz" ] || tz=$(head -n 1 /etc/timezone 2>/dev/null)
  bios_date=$(dmi bios_date 16 | awk -F/ 'NF==3 && $3 ~ /^[0-9]{4}$/ {printf "%s-%s-%sT00:00:00Z", $3, $1, $2}')
  printf '{"osCaption":"%s"' "$os_name"
  jstr osBuild "$kernel"; jstr osArch "$arch"; jstr timezone "$(txt "$tz" 64)"
  jstr manufacturer "$(dmi sys_vendor 128)"; jstr model "$(dmi product_name 128)"
  jstr serialNumber "$(dmi product_serial 128)"; jstr chassisType "$(chassis_name "$(dmi chassis_type 4)")"
  jstr biosVersion "$(dmi bios_version 128)"; jstr biosDate "$bios_date"
  jstr cpuModel "$(txt "$cpu_model" 128)"; jnum cpuCores "$cores"; jnum cpuThreads "$threads"; jnum cpuMhz "$mhz"
  jnum memoryTotalMb "$mem_total"; jnum memoryFreeMb "$mem_free"
  printers_fields
  security_fields
  printf ',"disks":[%s]' "$(disks_json)"
  software_fields
  printf '}'
}

# ---- Security facts (0.126) -------------------------------------------------
# Read-only security settings for POSIX_HEARTBEAT's security_fields, one
# "key=value" line each, on the inventory pass only. Every command here only
# reads: nothing goes through sudo, nothing is started, enabled or reloaded,
# and nothing waits on a terminal. A fact that cannot be read (the tool is not
# there, it needs more than this account has, or it answers with words not
# listed here) prints nothing, so it is not sent and the server keeps it
# unknown: never "off" for "could not tell".
sec_bounded() { if command -v timeout >/dev/null 2>&1; then timeout 10 "$@"; else "$@"; fi; }
sec_present() { [ -e "$1" ] || [ -L "$1" ]; }
# 0.145: whether any one of the paths given is there (presence only: nothing
# in them is read).
sec_any() { for sp in "$@"; do sec_present "$sp" && return 0; done; return 1; }
# One sshd file's directives that matter, in order: its Include lines and the
# two keywords with their values, lower-cased. Nothing after a Match: the rest
# of a file under a Match applies only to some connections.
ssh_lines() {
  sed -e 's/#.*//' "$1" 2>/dev/null | awk '{
    sub(/^[ \t]+/, ""); if ($0 == "") next
    sub(/[ \t]*=[ \t]*|[ \t]+/, " "); gsub(/"/, "")
    k = tolower($1)
    if (k == "match") exit
    if (k == "include") { $1 = ""; sub(/^ +/, ""); print "include " $0; next }
    if (k == "permitrootlogin" || k == "passwordauthentication") print k " " tolower($2)
  }'
}
# sshd's reading order: the main file, with its Include patterns expanded in
# place and sorted as the shell sorts a glob (LC_ALL=C), as sshd sorts them.
# An unreadable file, or an Include inside an included file (not followed),
# is an "unreadable" line: every value decided after it is uncertain.
ssh_walk() {
  ssh_lines "$1" > "$TMPD/ssh.main"
  while read -r k v; do
    if [ "$k" != include ]; then echo "$k $v"; continue; fi
    set -f
    for p in $v; do
      case "$p" in /*) p="$SEC_ROOT$p";; *) p="$SEC_ROOT/etc/ssh/$p";; esac
      set +f
      for inc in $p; do
        if [ ! -r "$inc" ]; then sec_present "$inc" && echo unreadable; continue; fi
        ssh_lines "$inc" | awk '$1 == "include" { print "unreadable"; exit } { print }'
      done
      set -f
    done
    set +f
  done < "$TMPD/ssh.main"
}
# 0.180 (§170): one sudoers file's logical lines, for the administrator count.
# A backslash at a line's end joins the next; a comment is dropped (a # before
# a digit is a uid, #include is a directive); runs of blanks become one space,
# and an include directive comes out as "@include path" or "@includedir dir".
# The lines stay in $TMPD; only a count leaves the computer.
sudoers_lines() {
  awk '
    { if (sub(/\\$/, "")) { buf = buf $0 " "; next } s = buf $0; buf = ""
      gsub(/[ \t]+/, " ", s); sub(/^ /, "", s)
      if (s ~ /^[#@]include(dir)? /) { sub(/^#/, "@", s); sub(/ $/, "", s); print s; next }
      if (match(s, /#[^0-9]|#$/)) s = substr(s, 1, RSTART - 1)
      sub(/ $/, "", s)
      if (s != "") print s }
    END { if (buf != "") print buf }' "$1" 2>/dev/null
}
security_list() {
  # Firewall. ufw and firewalld say whether they are on (ufw only to root:
  # its error is no answer); nftables, whether an input chain drops what no
  # rule accepts. Rules loaded only through iptables-legacy are not read.
  if command -v ufw >/dev/null 2>&1; then
    case "$(sec_bounded ufw status 2>/dev/null | head -n 1)" in
      'Status: active') echo ufw=active;;
      'Status: inactive') echo ufw=inactive;;
    esac
  fi
  if command -v firewall-cmd >/dev/null 2>&1; then
    case "$(sec_bounded firewall-cmd --state 2>&1 | head -n 1)" in
      running) echo firewalld=running;;
      'not running') echo firewalld=not_running;;
    esac
  fi
  if command -v nft >/dev/null 2>&1 && sec_bounded nft list chains > "$TMPD/nft" 2>/dev/null; then
    if grep -Eq 'hook input .*policy drop;' "$TMPD/nft"; then echo nftInputDrop=yes; else echo nftInputDrop=no; fi
  fi

  # The root filesystem's block device and everything under it: encrypted
  # when a dm-crypt (LUKS) layer is among them. A root that is not a block
  # device (ZFS, a container's overlay) is not judged.
  if command -v findmnt >/dev/null 2>&1 && command -v lsblk >/dev/null 2>&1; then
    rootdev=$(findmnt -nvro SOURCE / 2>/dev/null | head -n 1)
    case "$rootdev" in
      /dev/*)
        if lsblk -nrso TYPE "$rootdev" > "$TMPD/blk" 2>/dev/null && [ -s "$TMPD/blk" ]; then
          if grep -qx crypt "$TMPD/blk"; then echo rootCrypt=yes; else echo rootCrypt=no; fi
        fi;;
    esac
  fi

  # Automatic updates. apt: the merged APT configuration as apt-config dumps
  # it, and whether unattended-upgrades is installed. dnf: which
  # dnf-automatic timer is enabled (the link enabling it makes), and the
  # apply_updates setting that timer reads.
  if command -v apt-config >/dev/null 2>&1 && sec_bounded apt-config dump > "$TMPD/apt" 2>/dev/null; then
    au=$(awk -F '"' '$1 == "APT::Periodic::Unattended-Upgrade " { v = $2 } END { print v }' "$TMPD/apt")
    case "$au" in '') echo aptUnattended=unset;; *[!0-9]*) ;; *) echo "aptUnattended=$au";; esac
    if command -v unattended-upgrade >/dev/null 2>&1; then echo uuInstalled=yes; else echo uuInstalled=no; fi
  fi
  if command -v dnf >/dev/null 2>&1; then
    w="$SEC_ROOT/etc/systemd/system/timers.target.wants"
    if [ -d "$w" ]; then
      if sec_present "$w/dnf-automatic-install.timer"; then echo dnfAutoTimer=install
      elif sec_present "$w/dnf-automatic.timer" || sec_present "$w/dnf5-automatic.timer"; then echo dnfAutoTimer=default
      elif sec_present "$w/dnf-automatic-download.timer"; then echo dnfAutoTimer=download
      else echo dnfAutoTimer=none; fi
    fi
    f="$SEC_ROOT/etc/dnf/automatic.conf"
    if [ -r "$f" ]; then
      au=$(sed -n 's/^[[:space:]]*apply_updates[[:space:]]*=[[:space:]]*\([A-Za-z0-9]*\).*/\1/p' "$f" | head -n 1)
      case "$au" in yes|Yes|True|true|1|on) echo dnfApplyUpdates=yes;; no|No|False|false|0|off) echo dnfApplyUpdates=no;; '') echo dnfApplyUpdates=unset;; esac
    fi
  fi

  # sshd's PermitRootLogin and PasswordAuthentication, the first value wins
  # (as sshd reads them). Not set is "default" only when every file was read.
  sc="$SEC_ROOT/etc/ssh/sshd_config"
  if ! sec_present "$sc" && ! sec_present "$SEC_ROOT/usr/sbin/sshd"; then echo sshd=absent
  elif [ -r "$sc" ]; then
    echo sshd=present
    ssh_walk "$sc" > "$TMPD/ssh.all"
    awk '
      $1 == "unreadable" { u = 1; next }
      ($1 == "permitrootlogin" || $1 == "passwordauthentication") && !($1 in got) { got[$1] = 1; if (!u) val[$1] = $2 }
      END {
        if ("permitrootlogin" in val) print "sshRootLogin=" val["permitrootlogin"]; else if (!u) print "sshRootLogin=default"
        if ("passwordauthentication" in val) print "sshPasswordAuth=" val["passwordauthentication"]; else if (!u) print "sshPasswordAuth=default"
      }' "$TMPD/ssh.all"
  fi

  # Mandatory access control: the kernel's list of active security modules,
  # then SELinux's enforce flag, or how many AppArmor profiles enforce.
  f="$SEC_ROOT/sys/kernel/security/lsm"
  if [ -r "$f" ]; then
    lsm=",$(tr -d '\n ' < "$f" 2>/dev/null),"
    if [ "$lsm" != ',,' ]; then
      case "$lsm" in *,selinux,*) se=1;; *) se=0;; esac
      case "$lsm" in *,apparmor,*) aa=1;; *) aa=0;; esac
      if [ "$se" = 1 ]; then
        case "$(head -c 1 "$SEC_ROOT/sys/fs/selinux/enforce" 2>/dev/null)" in 1) echo selinux=enforcing;; 0) echo selinux=permissive;; esac
      else echo selinux=off; fi
      if [ "$aa" = 1 ]; then
        p="$SEC_ROOT/sys/kernel/security/apparmor/profiles"
        if [ -r "$p" ]; then
          n=$(grep -c ' (enforce)$' "$p" 2>/dev/null)
          if isnum "$n"; then if [ "$n" -gt 0 ]; then echo apparmor=enforcing; else echo apparmor=complain; fi; fi
        fi
      else echo apparmor=off; fi
    fi
  fi

  # 0.180 (§170): every administrator besides root, as a count and never a
  # name (the names stay in $TMPD): the sudo and wheel groups' members,
  # accounts whose primary group is one of them, and whoever a sudoers line
  # (/etc/sudoers, /etc/sudoers.d, and a file they include) lets run ALL:
  # a user, a %group (its members and primary members), #uid, %#gid and
  # User_Alias, each counted once. adminSources says whether everything was
  # read: "unreadable" when a sudoers file or folder could not be read (this
  # account is not root), "partial" when something named could not be
  # followed (a netgroup, a non-Unix group, a quoted name, a nested include,
  # the account list). The count is then a floor, never zero for unread.
  if command -v getent >/dev/null 2>&1; then
    sd="$SEC_ROOT/etc/sudoers"
    sst=all
    printf '' > "$TMPD/sdr.in"
    printf '' > "$TMPD/sdr.more"
    if sec_present "$sd" || sec_present "$sd.d"; then
      sn=0
      for f in "$sd" "$sd.d"/*; do
        case "$f" in "$sd.d/*"|*~|"$sd.d"/*.*) continue;; esac
        sec_present "$f" || continue
        sn=$((sn + 1)); if [ "$sn" -gt 64 ]; then sst=partial; break; fi
        if [ -r "$f" ]; then sudoers_lines "$f"; else sst=unreadable; fi
      done > "$TMPD/sdr.in"
      if [ -d "$sd.d" ] && { [ ! -r "$sd.d" ] || [ ! -x "$sd.d" ]; }; then sst=unreadable; fi
      # The files the main file and sudoers.d include, one level (at most 16).
      # An include inside one of those, a relative or unusual path, or any
      # other included folder, is not followed: partial.
      sn=0
      while read -r kw p; do
        case "$kw" in @include|@includedir) ;; *) continue;; esac
        if [ "$kw" = @includedir ]; then [ "$p" = /etc/sudoers.d ] || sst=partial; continue; fi
        case "$p" in /etc/sudoers|/etc/sudoers.d/*) continue;; *[!A-Za-z0-9._/-]*) sst=partial; continue;; /*) ;; *) sst=partial; continue;; esac
        sn=$((sn + 1)); if [ "$sn" -gt 16 ]; then sst=partial; break; fi
        if [ -r "$SEC_ROOT$p" ]; then sudoers_lines "$SEC_ROOT$p"; elif sec_present "$SEC_ROOT$p"; then sst=unreadable; fi
      done < "$TMPD/sdr.in" > "$TMPD/sdr.more"
      if grep -q '^@include' "$TMPD/sdr.more"; then sst=partial; fi
    fi
    # Who the sudoers lines let run ALL: "u name", "g group", "G gid", "i uid",
    # "x" (every user) or "p" (named but not followed). Aliases first.
    awk '
      function grants(c,   n, it, i, k, t, w, m) {
        gsub(/\([^)]*\)/, "", c)
        while (match(c, / ?: [A-Za-z0-9_.!*-]+ ?= ?/)) c = substr(c, 1, RSTART - 1) "," substr(c, RSTART + RLENGTH)
        n = split(c, it, ",")
        for (i = 1; i <= n; i++) {
          m = split(it[i], t, " ")
          for (k = 1; k <= m; k++) {
            w = t[k]
            if (w ~ /^[A-Z_]+:$/ || w ~ /^[A-Z_]+=/ || w ~ /^sha(224|256|384|512):/) continue
            while (w ~ /^[A-Z_]+:./) sub(/^[A-Z_]+:/, "", w)
            if (w == "ALL" || (w in CA)) return 1
            break
          }
        }
        return 0
      }
      function who(x, d,   n, a, i) {
        if (x == "" || x ~ /^!/) return
        if (x == "ALL") { print "x"; return }
        if (x ~ /^%#[0-9]+$/) { print "G " substr(x, 3); return }
        if (x ~ /^%[A-Za-z0-9._-]+$/) { if (++gn <= 32) print "g " substr(x, 2); else print "p"; return }
        if (x ~ /^#[0-9]+$/) { print "i " substr(x, 2); return }
        if ((x in UA) && d < 8) { n = split(UA[x], a, ","); for (i = 1; i <= n; i++) who(a[i], d + 1); return }
        if (x ~ /^[A-Za-z0-9._][A-Za-z0-9._@$-]*$/) { print "u " x; return }
        print "p"
      }
      function alias(kind, s,   nm, v, n, a, i) {
        nm = s; sub(/ ?=.*/, "", nm); v = s; sub(/^[^=]*= ?/, "", v)
        if (kind == "User_Alias") UA[nm] = v
        else { n = split(v, a, ","); for (i = 1; i <= n; i++) if (a[i] ~ /^([A-Z_]+: ?)*ALL$/) CA[nm] = 1 }
      }
      { s = $0; sub(/ ?= ?/, " = ", s); gsub(/ ?, ?/, ",", s); L[++nl] = s }
      END {
        for (i = 1; i <= nl; i++) {
          s = L[i]
          if (s !~ /^(User_Alias|Cmnd_Alias|Cmd_Alias) /) continue
          kind = s; sub(/ .*/, "", kind); sub(/^[A-Za-z_]+ /, "", s)
          while (match(s, / ?: ?[A-Z][A-Z0-9_]* ?= ?/)) { alias(kind, substr(s, 1, RSTART - 1)); s = substr(s, RSTART); sub(/^ ?: ?/, "", s) }
          alias(kind, s)
        }
        for (i = 1; i <= nl; i++) {
          s = L[i]
          if (s ~ /^(Defaults|Host_Alias|Runas_Alias|User_Alias|Cmnd_Alias|Cmd_Alias)|^@/) continue
          k = index(s, " = "); if (!k) continue
          u = substr(s, 1, k - 1); sub(/ .*/, "", u)
          if (!grants(substr(s, k + 3))) continue
          if (u ~ /["\\]/) { print "p"; continue }
          n = split(u, a, ","); for (j = 1; j <= n; j++) who(a[j], 0)
        }
      }' "$TMPD/sdr.in" "$TMPD/sdr.more" > "$TMPD/sdr.who" 2>/dev/null
    gq=$(awk '($1 == "g" && $2 != "sudo" && $2 != "wheel") || $1 == "G" { printf " %s", $2 }' "$TMPD/sdr.who")
    sec_bounded getent group sudo wheel $gq > "$TMPD/grp" 2>/dev/null
    sec_bounded getent passwd > "$TMPD/pw" 2>/dev/null
    if [ -s "$TMPD/grp" ] || [ -s "$TMPD/sdr.who" ]; then
      awk -F ':' -v st="$sst" '
        FILENAME == ARGV[1] { split($0, w, " ")
          if (w[1] == "u") U[w[2]] = 1; else if (w[1] == "g") GN[w[2]] = 1; else if (w[1] == "G") GG[w[2]] = 1
          else if (w[1] == "i") UI[w[2]] = 1; else if (w[1] == "x") every = 1; else if (w[1] == "p") part = 1
          next }
        FILENAME == ARGV[2] { if ($1 == "sudo" || $1 == "wheel" || ($1 in GN) || ($3 in GG)) { AG[$3] = 1; n = split($4, a, ","); for (i = 1; i <= n; i++) if (a[i] != "") m[a[i]] = 1 }; next }
        FILENAME == ARGV[3] { pw = 1; if ($3 == "0") z[$1] = 1; id[$3] = $1; pg[$1] = $4; next }
        END {
          for (k in pg) if (pg[k] in AG) m[k] = 1
          for (k in U) m[k] = 1
          for (k in UI) if (k in id) m[id[k]] = 1; else if (k != "0") m["#" k] = 1
          c = 0; for (k in m) if (k != "root" && !(k in z)) c++
          if (every) c = 11
          print "adminCount=" (c > 10 ? "more" : c)
          print "adminSources=" (st == "unreadable" ? "unreadable" : (st == "partial" || part || !pw) ? "partial" : "all")
        }' "$TMPD/sdr.who" "$TMPD/grp" "$TMPD/pw"
    fi
  fi

  # 0.145: ClamAV, when it is installed: how old its daily signature database
  # is, from the file's modification time (freshclam replaces the file). Not
  # installed is said as such; other antivirus agents are not read. An age
  # that cannot be read is not sent.
  cl="$SEC_ROOT/var/lib/clamav"
  if command -v freshclam >/dev/null 2>&1 || [ -d "$cl" ]; then
    echo clamav=present
    db=''
    for f in "$cl/daily.cld" "$cl/daily.cvd"; do if [ -f "$f" ]; then db=$f; break; fi; done
    if [ -n "$db" ]; then
      if find "$db" -mtime -8 2>/dev/null | grep -q .; then echo clamDb=week
      elif find "$db" -mtime -31 2>/dev/null | grep -q .; then echo clamDb=month
      elif find "$db" -mtime +30 2>/dev/null | grep -q .; then echo clamDb=older
      fi
    fi
  else echo clamav=absent; fi

  # 0.145: configuration management on this computer, from a closed list of
  # the files each tool's agent leaves (presence only: none is read). A
  # Puppet, Chef or Salt agent, a scheduled ansible-pull, or Canonical's
  # Landscape client. Ansible run from another computer leaves nothing here.
  if sec_any "$SEC_ROOT/etc/puppetlabs/puppet/puppet.conf" "$SEC_ROOT/etc/puppet/puppet.conf" "$SEC_ROOT/opt/puppetlabs/bin/puppet"; then echo cmPuppet=yes; else echo cmPuppet=no; fi
  if sec_any "$SEC_ROOT/etc/chef/client.rb" "$SEC_ROOT/opt/chef/bin/chef-client"; then echo cmChef=yes; else echo cmChef=no; fi
  if sec_any "$SEC_ROOT/etc/salt/minion" "$SEC_ROOT/etc/salt/minion.d"; then echo cmSalt=yes; else echo cmSalt=no; fi
  if sec_any "$SEC_ROOT/etc/cron.d/ansible-pull" "$SEC_ROOT/etc/systemd/system/ansible-pull.timer" "$SEC_ROOT/etc/systemd/system/timers.target.wants/ansible-pull.timer"; then echo cmAnsible=yes; else echo cmAnsible=no; fi
  if sec_any "$SEC_ROOT/etc/landscape/client.conf"; then echo cmLandscape=yes; else echo cmLandscape=no; fi
}

# Installed software (0.119), asked of the package database, never changed.
# dpkg: installed packages (status "i", held or not), leaving out those apt records as installed
# automatically for another package (the extended_states file apt-mark reads;
# unreadable means every package), with the maintainer as the publisher and
# its e-mail address dropped. rpm: every package but the gpg-pubkey entries,
# with the vendor. dpkg-query's fields are written with $d{...}: the agent's
# text may not contain the parameter-expansion form (posix-agent.ts).
software_list() {
  if command -v dpkg-query >/dev/null 2>&1; then
    d='$'
    out=$(dpkg-query -W --showformat="$d{db:Status-Abbrev}\t$d{binary:Package}\t$d{Version}\t$d{Maintainer}\n" 2>/dev/null) || out=''
    auto=''
    [ -r "$APT_STATES" ] && auto=$APT_STATES
    if [ -n "$out" ]; then
      printf '%s\n' "$out" | awk -F '\t' -v auto="$auto" '
        BEGIN {
          if (auto != "") while ((getline l < auto) > 0) {
            if (l ~ /^Package: /) { p = substr(l, 10); a = "" }
            else if (l ~ /^Architecture: /) a = substr(l, 15)
            else if (l ~ /^Auto-Installed: 1/) { au[p] = 1; if (a != "") au[p ":" a] = 1 }
          }
        }
        # binary:Package carries ":arch" only for a Multi-Arch: same package,
        # so both spellings of each automatic entry are recorded above.
        $1 ~ /^.i/ && $2 != "" && !($2 in au) {
          m = $4; sub(/[[:space:]]*<.*$/, "", m)
          print $2 "\t" $3 "\t" m
        }'
      return 0
    fi
  fi
  if command -v rpm >/dev/null 2>&1; then
    out=$(rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n' 2>/dev/null) || return 1
    printf '%s\n' "$out" | awk -F '\t' 'NF >= 2 && $1 != "" && $1 != "gpg-pubkey" { v = $3; if (v == "(none)") v = ""; print $1 "\t" $2 "\t" v }'
    return 0
  fi
  return 1
}

# Pending package updates, read from what the package manager already knows.
# Nothing here refreshes a repository or changes a package: apt's list is as
# of the last "apt update" on this computer, dnf runs from its cache (-C) and
# zypper with --no-refresh. With none of the three, the answer is unknown and
# the command is reported as failed with that reason, never as "no updates".
UPD_ERR=''
MGR=''
updates_list() {
  if command -v apt >/dev/null 2>&1 && command -v dpkg >/dev/null 2>&1; then
    MGR=apt
    out=$(apt list --upgradable 2>/dev/null) || { UPD_ERR='apt list --upgradable failed'; return 1; }
    printf '%s\n' "$out" | awk '/\[upgradable from: / {
      split($1, a, "/"); old = $NF; sub(/\]$/, "", old)
      sev = (a[2] ~ /-security/) ? "Security" : ""
      print a[1] " " $2 " (installed " old ")\t" sev }'
    return 0
  fi
  if command -v dnf >/dev/null 2>&1; then
    MGR=dnf
    out=$(dnf -q -C check-update 2>/dev/null); rc=$?
    case "$rc" in
      0) return 0;;
      100) ;;
      *) UPD_ERR="dnf check-update (from cache) failed with status $rc; the metadata cache may be empty (dnf-makecache.timer fills it)"; return 1;;
    esac
    # Long names wrap onto a second line, so fields are gathered three at a
    # time rather than read one line each. Obsoletes are not updates.
    printf '%s\n' "$out" | awk '/^Obsoleting/ {exit} /^Security:/ {next} { for (i = 1; i <= NF; i++) { f[++k] = $i; if (k == 3) { n = f[1]; sub(/\.[^.]*$/, "", n); print n " " f[2] "\t"; k = 0 } } }'
    return 0
  fi
  if command -v zypper >/dev/null 2>&1; then
    MGR=zypper
    out=$(zypper --non-interactive --no-refresh list-updates 2>/dev/null) || { UPD_ERR='zypper list-updates --no-refresh failed; zypper may be busy'; return 1; }
    printf '%s\n' "$out" | awk -F'|' '$1 ~ /^[[:space:]]*v[[:space:]]*$/ && NF >= 6 {
      for (i = 1; i <= NF; i++) gsub(/^[[:space:]]+|[[:space:]]+$/, "", $i)
      print $3 " " $5 " (installed " $4 ")\t" }'
    return 0
  fi
  UPD_ERR='Pending updates unknown: none of apt, dnf or zypper is on this computer'
  return 1
}

# Restart pending, asked the way the package manager in use records it.
# Prints nothing (unknown) rather than guess.
reboot_flag() {
  case "$MGR" in
    apt)
      if [ -e /run/reboot-required ] || [ -e /var/run/reboot-required ]; then echo true
      # No flag file is evidence only where the hook that writes it is installed.
      elif [ -e /usr/share/update-notifier/notify-reboot-required ]; then echo false; fi;;
    dnf)
      if command -v needs-restarting >/dev/null 2>&1; then
        needs-restarting -r >/dev/null 2>&1
        case $? in 0) echo false;; 1) echo true;; esac
      fi;;
    zypper)
      zypper --non-interactive needs-rebooting >/dev/null 2>&1
      case $? in 0) echo false;; 102) echo true;; esac;;
  esac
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
  rb=$(reboot_flag)
  printf '{"pending":[%s]' "$items"
  case "$rb" in true|false) printf ',"rebootRequired":%s' "$rb";; esac
  printf '}'
}

`;
