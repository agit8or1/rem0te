/**
 * What the standard Linux agent (0.32) and the standard macOS agent (0.33)
 * share: the POSIX sh fragments that decide what the agent trusts and what it
 * sends. Each platform's template (linux-agent.ts, macos-agent.ts) supplies
 * where things are and how to measure the machine; everything that touches
 * the secret, the server or the server's response is here, once.
 *
 * Assembled in this order by assemblePosixAgent():
 *
 *   platform head      paths, overrides, AGENT_PLATFORM and OS_LABEL
 *   POSIX_SETUP        sanitisers; the config read with sed; the secret checked
 *                      (owner, mode, length) before anything is sent
 *   platform identity  IDJ, the computer's one name as a JSON pair: its RustDesk
 *                      ID (RID), or (0.256, §258, Linux only) the management ID
 *                      a headless install wrote to the config; exit 0 when
 *                      there is neither yet
 *   POSIX_TRANSPORT    a private temporary directory and post()
 *   platform live      the per-heartbeat values, in the variables named below
 *   POSIX_HEARTBEAT    the heartbeat body, the POST, and "authenticated or stop"
 *   platform collect   inventory_json and updates_json (setting UPD_ERR),
 *                      software_list for POSIX_HEARTBEAT's software_fields, and
 *                      (0.126) security_list for its security_fields
 *   POSIX_COMMANDS     the response read for command ids and three fixed names
 *
 * The live variables POSIX_HEARTBEAT reads: host, os_name, rdv, have_users,
 * users, uptime_s, boot_at, cpu, mem_total, mem_free, disk_total, disk_free.
 * Every one of them is already reduced (txt, nm, isnum) by the platform part.
 *
 * **Read-only.** Nothing here runs anything the server sends: the response is
 * searched for `{"id":"<charset>","type":"<one of three names>"` and nothing
 * else in it is read. scripts/check-security-invariants.mjs §24 (both agents)
 * and §32 (macOS) check the text.
 *
 * Every fragment is String.raw so shell backslashes survive, and none may
 * contain `${` (assemblePosixAgent refuses it): in a template literal that
 * would be an interpolation.
 */

const VERSION_RE = /^[a-zA-Z0-9._+-]{1,32}$/;

/** The heredoc delimiter both installers embed the agent with. */
export const POSIX_AGENT_HEREDOC = 'REM0TE_AGENT_EOF';

export function assemblePosixAgent(name: string, parts: string[], agentVersion: string): string {
  const v = VERSION_RE.test(agentVersion) ? agentVersion : 'unknown';
  const text = parts.join('');
  if (text.includes('${')) throw new Error(`${name} agent template must not contain \${`);
  if (text.split('\n').includes(POSIX_AGENT_HEREDOC)) throw new Error(`${name} agent contains its heredoc delimiter`);
  return text.replace(/__AGENT_VERSION__/g, v);
}

export const POSIX_SETUP = String.raw`
log() { printf 'rem0te-agent: %s\n' "$*" >&2; }

# ---- Reducing what leaves this machine --------------------------------------
# Printable ASCII only, without the two characters that would end or escape a
# JSON string, clamped to $2 bytes. Every string in every request goes through
# txt or nm, which is why no JSON escaping is needed anywhere below.
txt() { printf '%s' "$1" | tr -cd ' -~' | tr -d '"\\' | cut -c1-"$2"; }
# Names (host names): the inert charset the Connect script also reduces to.
nm() { printf '%s' "$1" | tr -cd 'A-Za-z0-9._-' | cut -c1-"$2"; }
isnum() { case "$1" in ''|*[!0-9]*) return 1;; esac; return 0; }

# ---- Configuration: read with sed, never sourced ----------------------------
conf_get() { sed -n "s/^$1=//p" "$CONF" 2>/dev/null | head -n 1; }
API_BASE=$(conf_get API_BASE)
if ! printf '%s' "$API_BASE" | grep -Eq '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/api/v1$'; then
  # Plain http only to this machine itself: the test suite's scratch API.
  if ! printf '%s' "$API_BASE" | grep -Eq '^http://(127\.0\.0\.1|localhost)(:[0-9]{1,5})?/api/v1$'; then
    log "API_BASE in $CONF is missing or not an https URL; re-run the installer"
    exit 1
  fi
fi

# ---- The device secret ------------------------------------------------------
# Written by the installer and bound to this computer by the claim. Without it
# the server takes nothing this agent says, so it does not try. It must be
# readable by its owner only, and that owner must be the account the agent
# runs as (root, under systemd or launchd): a secret anyone else can read or
# replace is one they can report as this computer with.
if [ ! -f "$SECRET_FILE" ]; then
  log "no device secret at $SECRET_FILE; re-run the installer from an enrolment link"
  exit 1
fi
# GNU and busybox stat take -c; the BSD stat on macOS takes -f.
file_mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1" 2>/dev/null; }
file_owner() { stat -c %u "$1" 2>/dev/null || stat -f %u "$1" 2>/dev/null; }
# A rotated device secret (0.201, §198). A rotation writes the new secret to
# $ROT_DIR, which the agent may write (on Linux /etc is read-only to it under
# ProtectSystem=full), and only once the server has confirmed it. From then on
# it is this computer's secret, held to the same owner and mode checks below.
ROT_CUR="$ROT_DIR/secret.current"
ROT_NEXT="$ROT_DIR/secret.next"
rot_dir_ok() {
  [ -d "$ROT_DIR" ] && [ ! -L "$ROT_DIR" ] && [ "$(file_owner "$ROT_DIR")" = "$(id -u)" ] && [ "$(file_mode "$ROT_DIR")" = 700 ]
}
if [ -f "$ROT_CUR" ] && [ ! -L "$ROT_CUR" ] && rot_dir_ok; then SECRET_FILE=$ROT_CUR; fi
mode=$(file_mode "$SECRET_FILE")
case "$mode" in
  600|400) ;;
  *) log "refusing to use $SECRET_FILE: mode $mode, it must be 600 (readable by root only)"; exit 1;;
esac
owner=$(file_owner "$SECRET_FILE")
if [ -z "$owner" ] || [ "$owner" != "$(id -u)" ]; then
  log "refusing to use $SECRET_FILE: owned by uid $owner, not by the account this agent runs as ($(id -u))"
  exit 1
fi
SECRET=$(tr -cd 'A-Za-z0-9_-' < "$SECRET_FILE" | cut -c1-128)
# tr: the BSD wc pads its count with spaces.
if [ "$(printf '%s' "$SECRET" | wc -c | tr -d ' ')" -lt 16 ]; then
  log "the device secret in $SECRET_FILE is unreadable or too short"
  exit 1
fi
`;

export const POSIX_TRANSPORT = String.raw`
TMPD=$(mktemp -d 2>/dev/null) || { log "cannot create a temporary directory"; exit 1; }
trap 'rm -rf "$TMPD"' EXIT
trap 'exit 1' INT TERM

# POST the body in $2 to $1. The body goes through a file in the private
# temporary directory, never argv: argv is visible to every user on the
# machine through ps, and the body carries the secret. Not on a pipe either —
# the right side of a pipe is a subshell, and CODE would be lost.
post() {
  printf '%s' "$2" > "$TMPD/req"
  CODE=$(curl -sS --max-time 60 --max-redirs 0 -o "$TMPD/resp" -w '%{http_code}' \
    -H 'Content-Type: application/json' --data-binary @"$TMPD/req" "$API_BASE$1" 2>"$TMPD/curl.err")
  rm -f "$TMPD/req"
  [ -n "$CODE" ] || CODE=000
}
`;

export const POSIX_HEARTBEAT = String.raw`
body="{$IDJ,\"agentSecret\":\"$SECRET\",\"platform\":\"$AGENT_PLATFORM\",\"agentVersion\":\"$(txt "$AGENT_VERSION" 32)\",\"agentSecretRotation\":1"
[ -n "$host" ] && body="$body,\"hostname\":\"$host\""
[ -n "$os_name" ] && body="$body,\"osVersion\":\"$os_name\""
[ -n "$rdv" ] && body="$body,\"rustdeskVersion\":\"$rdv\""
[ "$have_users" = 1 ] && body="$body,\"loggedOnUser\":\"$users\""
[ -n "$uptime_s" ] && body="$body,\"uptimeSeconds\":$uptime_s"
[ -n "$boot_at" ] && body="$body,\"lastBootAt\":\"$boot_at\""
[ -n "$cpu" ] && body="$body,\"cpuLoadPercent\":$cpu"
[ -n "$mem_total" ] && body="$body,\"memoryTotalMb\":$mem_total"
[ -n "$mem_free" ] && body="$body,\"memoryFreeMb\":$mem_free"
[ -n "$disk_total" ] && body="$body,\"systemDiskTotalMb\":$disk_total"
[ -n "$disk_free" ] && body="$body,\"systemDiskFreeMb\":$disk_free"
body="$body}"

post /enrollment/heartbeat "$body"
case "$CODE" in
  200) ;;
  401) log "heartbeat refused (HTTP 401): the server does not hold this computer's device secret. Re-run the installer from an enrolment link made for it."; exit 0;;
  *) log "heartbeat failed (HTTP $CODE) $(head -c 300 "$TMPD/curl.err" 2>/dev/null)"; exit 0;;
esac
resp=$(cat "$TMPD/resp" 2>/dev/null)
case "$resp" in
  *'"authenticated":true'*) ;;
  *) log "heartbeat recorded as liveness only: this computer's device secret is not bound on the server"; exit 0;;
esac

rotate_asked
# ---- Collections ------------------------------------------------------------
jstr() { [ -n "$2" ] && printf ',"%s":"%s"' "$1" "$2"; }
jnum() { isnum "$2" && printf ',"%s":%s' "$1" "$2"; }

# Installed software (0.119): the platform's software_list prints one
# "name TAB version TAB publisher" line per package or application. Here it is
# sorted by name, reduced the way txt reduces (printable ASCII without " or \,
# clamped to the server's lengths), capped at SW_MAX (the server keeps 500),
# and counted before the cap, so a list the cap cut short says how long it
# was. A platform that cannot list, or lists nothing, sends no "software" at
# all: never "nothing is installed".
SW_MAX=500
software_fields() {
  software_list > "$TMPD/sw.list" 2>/dev/null || return 0
  LC_ALL=C sort -t "$(printf '\t')" -k1,1 "$TMPD/sw.list" > "$TMPD/sw.sorted" 2>/dev/null || return 0
  awk -F '\t' -v max="$SW_MAX" '
    function clean(s, n) { gsub(/[^ -~]/, "", s); gsub(/["\\]/, "", s); return substr(s, 1, n) }
    {
      name = clean($1, 200)
      if (name == "" || (name in seen)) next
      seen[name] = 1; total++
      if (shown >= max) next
      printf "%s{\"name\":\"%s\"", (shown++ ? "," : ",\"software\":["), name
      v = clean($2, 64); if (v != "") printf ",\"version\":\"%s\"", v
      p = clean($3, 128); if (p != "") printf ",\"publisher\":\"%s\"", p
      printf "}"
    }
    END { if (shown) printf "],\"softwareTotal\":%d", total }' "$TMPD/sw.sorted"
}

# Printers (0.240, dm.printer-inventory): the CUPS queues lpstat lists, on
# Linux and macOS alike. Configuration only: each queue's name, whether it is
# the default, its state word (idle, printing, disabled), and its device URI's
# scheme as the port, never the URI itself (an smb:// or ipp:// URI can carry
# a user name and password). lpstat is asked for -p, -d and -v only, never -o
# or -W: no job, title or owner is read. Without lpstat, or when it fails
# (cupsd not running), nothing is sent and the server keeps "unknown", never
# "no printers".
PR_MAX=64
printers_fields() {
  command -v lpstat >/dev/null 2>&1 || return 0
  if command -v timeout >/dev/null 2>&1; then
    LC_ALL=C timeout 10 lpstat -p -d -v > "$TMPD/lp.out" 2>/dev/null || return 0
  else
    LC_ALL=C lpstat -p -d -v > "$TMPD/lp.out" 2>/dev/null || return 0
  fi
  awk -v max="$PR_MAX" '
    function clean(s, n) { gsub(/[^ -~]/, "", s); gsub(/["\\]/, "", s); return substr(s, 1, n) }
    function add(q) { if (q == "" || (q in seen) || cnt >= max) return 0; seen[q] = 1; order[++cnt] = q; return 1 }
    /^printer / {
      q = clean($2, 128); add(q)
      st = "unknown"
      if ($0 ~ / is idle\./) st = "idle"
      if ($0 ~ / now printing /) st = "printing"
      if ($0 ~ /disabled since /) st = "disabled"
      if (q in seen) S[q] = st
      next
    }
    /^system default destination: / { d = clean($4, 128); next }
    /^device for / {
      q = $3; sub(/:$/, "", q); q = clean(q, 128); add(q)
      sch = tolower($4); sub(/:.*/, "", sch); gsub(/[^a-z0-9+.-]/, "", sch); sch = substr(sch, 1, 32)
      if (!(q in seen)) next
      P[q] = sch
      if (sch ~ /^(ipp|ipps|http|https|socket|lpd|smb|dnssd)$/) N[q] = "true"
      else if (sch ~ /^(usb|parallel|serial|file|ippusb|cups-pdf)$/) N[q] = "false"
      else if (sch ~ /^(hp|hpfax)$/) N[q] = ($4 ~ /\/net\//) ? "true" : "false"
      next
    }
    END {
      printf ",\"printers\":["
      for (i = 1; i <= cnt; i++) {
        q = order[i]
        printf "%s{\"name\":\"%s\",\"status\":\"%s\",\"isDefault\":%s", (i > 1 ? "," : ""), q, (q in S) ? S[q] : "unknown", (q == d) ? "true" : "false"
        if (P[q] != "") printf ",\"port\":\"%s\"", P[q]
        if (N[q] != "") printf ",\"network\":%s", N[q]
        printf "}"
      }
      printf "]"
    }' "$TMPD/lp.out"
}

# Security facts (0.126): the platform's security_list prints one "key=value\"
# line per fact it could read. Here each key must be a short name and each
# value is reduced the way txt reduces (printable ASCII without " or \) and
# clamped to 32; the first line for a key wins, at most SEC_MAX are sent, and
# an empty value is dropped. A fact the platform could not read was never
# printed, so it is not sent; a platform that read nothing sends no
# "security" at all. The server keeps only the keys and values it lists.
SEC_MAX=24
security_fields() {
  security_list > "$TMPD/sec.list" 2>/dev/null
  awk -v max="$SEC_MAX" '
    function clean(s, n) { gsub(/[^ -~]/, "", s); gsub(/["\\]/, "", s); return substr(s, 1, n) }
    {
      i = index($0, "="); if (i < 2) next
      k = substr($0, 1, i - 1); v = clean(substr($0, i + 1), 32)
      if (k !~ /^[A-Za-z]+$/ || length(k) > 32 || v == "" || (k in seen) || shown >= max) next
      seen[k] = 1
      printf "%s\"%s\":\"%s\"", (shown++ ? "," : ",\"security\":{"), k, v
    }
    END { if (shown) printf "}" }' "$TMPD/sec.list"
}
`;

/**
 * Device-secret rotation (0.201, §198; enrollment/secret-rotation.ts). The
 * one thing these agents write besides their temporary directory, and only
 * their own secret: a new one made here from /dev/urandom, as the installer
 * made the first, written to $ROT_DIR before the server hears of it, sent
 * first as a SHA-256 under the current secret and then presented once to be
 * confirmed. Only the confirmed one replaces the current secret, by a rename
 * inside $ROT_DIR. The one thing read from the response is the flag
 * "rotateSecret":true; nothing in the response is written or run.
 *
 * rotate_finish runs before the heartbeat: a rotation an earlier run started
 * and never heard the end of is confirmed now (or dropped if the server does
 * not know it, keeping the current secret).
 */
export const POSIX_ROTATE = String.raw`
sha_hex() { { sha256sum 2>/dev/null || shasum -a 256 2>/dev/null; } | cut -c1-64; }
secret_file_ok() {
  [ -f "$1" ] && [ ! -L "$1" ] && [ "$(file_owner "$1")" = "$(id -u)" ] && [ "$(file_mode "$1")" = 600 ]
}
rotate_finish() {
  [ -f "$ROT_NEXT" ] || return 0
  if ! rot_dir_ok || ! secret_file_ok "$ROT_NEXT"; then rm -f "$ROT_NEXT"; return 0; fi
  NEXT=$(tr -cd 'A-Za-z0-9_-' < "$ROT_NEXT" | cut -c1-128)
  case "$NEXT" in ????????????????????????????????*) ;; *) rm -f "$ROT_NEXT"; return 0;; esac
  post /enrollment/rotate-secret/confirm "{$IDJ,\"agentSecret\":\"$NEXT\"}"
  case "$CODE" in
    200)
      case "$(cat "$TMPD/resp" 2>/dev/null)" in
        *'"confirmed":true'*)
          if mv -f "$ROT_NEXT" "$ROT_CUR"; then SECRET=$NEXT; SECRET_FILE=$ROT_CUR; log "device secret rotated"
          else log "device secret rotated on the server, but $ROT_CUR could not be written; retrying next run"; fi;;
      esac;;
    401) rm -f "$ROT_NEXT"; log "the server does not know the new device secret; keeping the current one";;
  esac
  NEXT=''
}
rotate_asked() {
  case "$resp" in *'"rotateSecret":true'*) ;; *) return 0;; esac
  if [ ! -d "$ROT_DIR" ]; then mkdir -m 700 "$ROT_DIR" 2>/dev/null; fi
  if ! rot_dir_ok; then log "cannot rotate the device secret: $ROT_DIR is not a directory only this account owns (mode 700)"; return 0; fi
  if [ ! -f "$ROT_NEXT" ]; then
    NEW=$(LC_ALL=C tr -dc 'A-Za-z0-9_-' < /dev/urandom 2>/dev/null | head -c 43)
    case "$NEW" in ???????????????????????????????????????????) ;; *) log "cannot make a new device secret"; return 0;; esac
    ( umask 077; printf '%s' "$NEW" > "$ROT_NEXT.tmp" ) && mv -f "$ROT_NEXT.tmp" "$ROT_NEXT" || { rm -f "$ROT_NEXT.tmp"; log "cannot write $ROT_NEXT"; return 0; }
    NEW=''
  fi
  secret_file_ok "$ROT_NEXT" || { rm -f "$ROT_NEXT"; return 0; }
  NSHA=$(tr -cd 'A-Za-z0-9_-' < "$ROT_NEXT" | cut -c1-128 | tr -d '\n' | sha_hex)
  case "$NSHA" in *[!0-9a-f]*|'') log "cannot hash the new device secret (no sha256sum or shasum)"; return 0;; esac
  post /enrollment/rotate-secret "{$IDJ,\"agentSecret\":\"$SECRET\",\"newSecretSha256\":\"$NSHA\"}"
  case "$CODE" in
    200)
      case "$(cat "$TMPD/resp" 2>/dev/null)" in
        *'"accepted":true'*) rotate_finish;;
        *) rm -f "$ROT_NEXT";;
      esac;;
  esac
}
rotate_finish
`;

export const POSIX_COMMANDS = String.raw`
result() { # id ok extra error
  r="{$IDJ,\"agentSecret\":\"$SECRET\",\"commandId\":\"$1\",\"ok\":$2"
  [ -n "$3" ] && r="$r,$3"
  [ -n "$4" ] && r="$r,\"error\":\"$(txt "$4" 1000)\""
  post /enrollment/command-result "$r}"
  [ "$CODE" = 200 ] || log "command result for $1 not accepted (HTTP $CODE)"
}

# The only thing read from the response: command ids in a fixed charset and
# three fixed type names. A forged match could at worst make this agent
# describe the machine again.
printf '%s' "$resp" | grep -oE '\{"id":"[A-Za-z0-9_-]{1,64}","type":"(INVENTORY_REFRESH|UPDATE_SCAN|EVENT_LOG_QUERY)"' \
  | sed -E 's/^\{"id":"([A-Za-z0-9_-]+)","type":"([A-Z_]+)"$/\1 \2/' | head -n 4 > "$TMPD/cmds"
ran=0
# Read on fd 3, so nothing a collection runs can swallow the list from stdin.
while read -r cid ctype <&3; do
  case "$ctype" in
    INVENTORY_REFRESH) result "$cid" true "\"inventory\":$(inventory_json)" '';;
    UPDATE_SCAN)
      if updates_json > "$TMPD/upd.json"; then result "$cid" true "\"updates\":$(cat "$TMPD/upd.json")" ''
      else result "$cid" false '' "$UPD_ERR"; fi;;
    EVENT_LOG_QUERY) result "$cid" false '' "Event logs are Windows-only: the $OS_LABEL agent does not read logs.";;
  esac
  ran=$((ran + 1))
done 3< "$TMPD/cmds"
log "heartbeat ok; $ran command(s) answered"
exit 0
`;
