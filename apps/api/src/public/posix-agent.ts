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
 * **The offline metric buffer (0.298, agent.offline-metric-buffer-posix).**
 * POSIX_HEARTBEAT keeps a beat's reading in $ROT_DIR/metric-buffer when the
 * send fails and sends the oldest of them with the next one that goes; nothing
 * in it is read from the server (taken means 200 and authenticated, which the
 * heartbeat already reads).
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
# ---- Offline metric buffer (0.298, agent.offline-metric-buffer-posix) ------
# A heartbeat that cannot reach the server keeps this beat's reading here
# (processor, memory, system disk: the numbers it would have sent), stamped
# with this computer's clock; the next heartbeat that goes carries the oldest
# MB_BATCH of them as bufferedMetrics, and once the server has taken the
# heartbeat (200, authenticated) they are removed. The server corrects their
# times by this computer's clock (sentAt) and clamps them: never in the
# future, never more than 24 hours back (apps/api/src/metrics/metric-buffer.ts).
# Bounded: at most MB_MAX readings (24 hours at three minutes), oldest
# dropped and counted; one every MB_SPACING seconds at most. Kept in $ROT_DIR,
# the one directory this agent may write, owned by it, mode 700; a buffer
# file that is not this account's regular file, too large, or not this
# format is set aside (.bad) and the buffer starts again, so a damaged file
# costs readings, never the heartbeat. Lines: "v1 DROPPED", then one
# "EPOCH AT CPU MEMTOTAL MEMFREE DISKTOTAL DISKFREE" per reading, "-" for a
# value not read. Nothing in it comes from the server.
MB_FILE="$ROT_DIR/metric-buffer"
MB_MAX=480
MB_BATCH=120
MB_SPACING=55
MB_BYTES=65536
mb_at_ok() { case "$1" in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z) return 0;; esac; return 1; }
# A value as kept: digits up to $2, else "-".
mb_v() { if isnum "$1" && [ "$(printf '%s' "$1" | wc -c | tr -d ' ')" -le 10 ] && [ "$1" -le "$2" ]; then printf '%s' "$1"; else printf '%s' -; fi; }
# The buffer's readings, checked, into $TMPD/mb.lines; its dropped count into MB_DROPPED. 1: no usable directory.
mb_load() {
  : > "$TMPD/mb.lines"; MB_DROPPED=0
  [ -d "$ROT_DIR" ] || mkdir -m 700 "$ROT_DIR" 2>/dev/null
  rot_dir_ok || return 1
  [ -e "$MB_FILE" ] || [ -L "$MB_FILE" ] || return 0
  if [ -L "$MB_FILE" ] || [ ! -f "$MB_FILE" ] || [ "$(file_owner "$MB_FILE")" != "$(id -u)" ] || [ "$(wc -c < "$MB_FILE" | tr -d ' ')" -gt "$MB_BYTES" ]; then
    mv -f "$MB_FILE" "$MB_FILE.bad" 2>/dev/null || rm -f "$MB_FILE"; return 0
  fi
  if ! awk -v max="$MB_MAX" -v out="$TMPD/mb.lines" -v dout="$TMPD/mb.dropped" '
    function n(v, hi) { return v == "-" || (v ~ /^[0-9]+$/ && length(v) <= 10 && v + 0 <= hi) }
    NR == 1 { if ($0 !~ /^v1 [0-9]+$/ || length($2) > 7) exit 1; d = $2; next }
    NF != 7 || $1 !~ /^[0-9]+$/ || length($1) > 12 || $2 !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z$/ { next }
    !n($3, 100) || !n($4, 2147483647) || !n($5, 2147483647) || !n($6, 2147483647) || !n($7, 2147483647) { next }
    $3 $4 $5 $6 $7 == "-----" { next }
    { if (++c > max) exit 1; print > out }
    END { if (NR == 0) exit 1; print d + 0 > dout }' "$MB_FILE"; then
    mv -f "$MB_FILE" "$MB_FILE.bad" 2>/dev/null || rm -f "$MB_FILE"; : > "$TMPD/mb.lines"; return 0
  fi
  MB_DROPPED=$(cat "$TMPD/mb.dropped" 2>/dev/null); isnum "$MB_DROPPED" || MB_DROPPED=0
  return 0
}
# Write $TMPD/mb.lines (the newest MB_MAX) and MB_DROPPED back, atomically; no readings left: no file.
mb_save() {
  if [ ! -s "$TMPD/mb.lines" ]; then rm -f "$MB_FILE"; return 0; fi
  [ "$MB_DROPPED" -le 1000000 ] || MB_DROPPED=1000000
  if { printf 'v1 %s\n' "$MB_DROPPED"; awk -v max="$MB_MAX" '{ l[NR] = $0 } END { s = NR - max + 1; if (s < 1) s = 1; for (i = s; i <= NR; i++) print l[i] }' "$TMPD/mb.lines"; } > "$MB_FILE.tmp"; then
    mv -f "$MB_FILE.tmp" "$MB_FILE" || rm -f "$MB_FILE.tmp"
  else rm -f "$MB_FILE.tmp"; fi
}
# The heartbeat failed: keep this beat's reading.
mb_push() {
  [ -n "$cpu$mem_total$mem_free$disk_total$disk_free" ] || return 0
  mb_load || return 0
  now_s=$(date -u +%s 2>/dev/null); now_at=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)
  isnum "$now_s" && mb_at_ok "$now_at" || return 0
  last=$(awk 'END { print $1 }' "$TMPD/mb.lines")
  if isnum "$last" && [ "$now_s" -ge "$last" ] && [ $((now_s - last)) -lt "$MB_SPACING" ]; then return 0; fi
  printf '%s %s %s %s %s %s %s\n' "$now_s" "$now_at" "$(mb_v "$cpu" 100)" "$(mb_v "$mem_total" 2147483647)" "$(mb_v "$mem_free" 2147483647)" \
    "$(mb_v "$disk_total" 2147483647)" "$(mb_v "$disk_free" 2147483647)" >> "$TMPD/mb.lines"
  over=$(($(wc -l < "$TMPD/mb.lines" | tr -d ' ') - MB_MAX))
  [ "$over" -gt 0 ] && MB_DROPPED=$((MB_DROPPED + over))
  mb_save
}
# Before the send: the oldest MB_BATCH readings as the body's bufferedMetrics ($TMPD/mb.json), with this
# computer's clock now; how many went in $TMPD/mb.sent, for mb_ack.
mb_pending() {
  rm -f "$TMPD/mb.json" "$TMPD/mb.sent"
  [ -f "$MB_FILE" ] || return 0
  mb_load || return 0
  [ -s "$TMPD/mb.lines" ] || return 0
  sent_at=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)
  mb_at_ok "$sent_at" || return 0
  awk -v batch="$MB_BATCH" -v sent="$sent_at" -v dropped="$MB_DROPPED" -v cnt="$TMPD/mb.sent" '
    function f(k, v) { if (v != "-") printf ",\"%s\":%s", k, v }
    NR > batch { exit }
    { printf "%s{\"at\":\"%s\"", (NR == 1 ? ",\"bufferedMetrics\":{\"sentAt\":\"" sent "\"" (dropped > 0 ? ",\"dropped\":" dropped : "") ",\"samples\":[" : ","), $2
      f("cpuLoadPercent", $3); f("memoryTotalMb", $4); f("memoryFreeMb", $5); f("systemDiskTotalMb", $6); f("systemDiskFreeMb", $7); printf "}"; n = NR }
    END { if (n) { printf "]}"; print n > cnt } }' "$TMPD/mb.lines" > "$TMPD/mb.json"
}
# The server took the heartbeat (200, authenticated): remove the readings it was sent, and the dropped count with them.
mb_ack() {
  sent=$(cat "$TMPD/mb.sent" 2>/dev/null)
  isnum "$sent" && [ "$sent" -gt 0 ] || return 0
  mb_load || return 0
  awk -v sent="$sent" 'NR > sent' "$TMPD/mb.lines" > "$TMPD/mb.rest" && mv -f "$TMPD/mb.rest" "$TMPD/mb.lines" || return 0
  MB_DROPPED=0
  mb_save
}
mb_pending

body="{$IDJ,\"agentSecret\":\"$SECRET\",\"platform\":\"$AGENT_PLATFORM\",\"agentVersion\":\"$(txt "$AGENT_VERSION" 32)\",\"agentSecretRotation\":1"
[ "$ENROLMENT_IDENTITY" = 1 ] && body="$body,\"agentEnrolmentIdentity\":1"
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
# 0.298: the readings kept while the server could not be reached (mb_pending above).
[ -s "$TMPD/mb.json" ] && body="$body$(cat "$TMPD/mb.json")"
body="$body}"

post /enrollment/heartbeat "$body"
case "$CODE" in
  200) ;;
  401) log "heartbeat refused (HTTP 401): the server does not hold this computer's device secret. Re-run the installer from an enrolment link made for it."; exit 0;;
  *) log "heartbeat failed (HTTP $CODE) $(head -c 300 "$TMPD/curl.err" 2>/dev/null)"; mb_push; exit 0;;
esac
resp=$(cat "$TMPD/resp" 2>/dev/null)
case "$resp" in
  *'"authenticated":true'*) ;;
  *) log "heartbeat recorded as liveness only: this computer's device secret is not bound on the server"; exit 0;;
esac
# Taken, authenticated: the readings sent with it are the server's now.
mb_ack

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
 *
 * 0.305.1 (§198, §210, linux.worker-identity-across-rotation): the Linux agent
 * ($ENROLMENT_IDENTITY=1; never the Mac's) asks the confirm to keep its
 * enrolment identity. Told "keepEnrolment":true, it writes the SHA-256 of its
 * own current secret to $ROT_ID (unless it already holds one) before the new
 * secret replaces it; told otherwise, it removes $ROT_ID. The worker names
 * itself by $ROT_ID when present. A flag is read, never a value.
 */
export const POSIX_ROTATE = String.raw`
sha_hex() { { sha256sum 2>/dev/null || shasum -a 256 2>/dev/null; } | cut -c1-64; }
secret_file_ok() {
  [ -f "$1" ] && [ ! -L "$1" ] && [ "$(file_owner "$1")" = "$(id -u)" ] && [ "$(file_mode "$1")" = 600 ]
}
ROT_ID="$ROT_DIR/enrolment.sha256"
rotate_identity() {
  [ "$ENROLMENT_IDENTITY" = 1 ] || return 0
  case "$(cat "$TMPD/resp" 2>/dev/null)" in
    *'"keepEnrolment":true'*)
      if secret_file_ok "$ROT_ID"; then return 0; fi
      rm -f "$ROT_ID"
      OSHA=$(printf '%s' "$SECRET" | sha_hex)
      case "$OSHA" in *[!0-9a-f]*|'') log "cannot hash the device secret to keep the enrolment identity"; return 0;; esac
      ( umask 077; printf '%s' "$OSHA" > "$ROT_ID.tmp" ) && mv -f "$ROT_ID.tmp" "$ROT_ID" || { rm -f "$ROT_ID.tmp"; log "cannot write $ROT_ID"; };;
    *) rm -f "$ROT_ID";;
  esac
}
rotate_finish() {
  [ -f "$ROT_NEXT" ] || return 0
  if ! rot_dir_ok || ! secret_file_ok "$ROT_NEXT"; then rm -f "$ROT_NEXT"; return 0; fi
  NEXT=$(tr -cd 'A-Za-z0-9_-' < "$ROT_NEXT" | cut -c1-128)
  case "$NEXT" in ????????????????????????????????*) ;; *) rm -f "$ROT_NEXT"; return 0;; esac
  EIJ=''; [ "$ENROLMENT_IDENTITY" = 1 ] && EIJ=',"enrolmentIdentity":1'
  post /enrollment/rotate-secret/confirm "{$IDJ,\"agentSecret\":\"$NEXT\"$EIJ}"
  case "$CODE" in
    200)
      case "$(cat "$TMPD/resp" 2>/dev/null)" in
        *'"confirmed":true'*)
          rotate_identity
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
