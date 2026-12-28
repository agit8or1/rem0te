#!/bin/sh
# rem0te-install-verified.sh — the verified Rem0te installer for Linux and
# macOS (sec.posix-install-trust, docs/security-invariants.md §197).
#
#   sudo sh rem0te-install-verified.sh --portal https://rem0te.example.com \
#     --root-sha256 <64 hex> --relay-host <host> --relay-key <key> [--token <hex>]
#
# The plain installer (curl … | sudo bash) runs whatever the portal's address
# serves, as root: whoever can serve that address's TLS runs code on the
# computer. This script runs only an installer the release signer signed,
# whatever the portal or the network hand it:
#
#   1. it checks that this computer's openssl verifies Ed25519 correctly (a
#      known RFC 8032 signature passes, and a damaged one and one over
#      another message fail), or, with none that does, that its own
#      JavaScript verifier under osascript passes the same checks — no
#      verifier, no install;
#   2. it fetches the signed repository's first root (1.root.json) and
#      refuses it unless its SHA-256 is the --root-sha256 you gave: that is
#      the one value you take from somewhere other than the portal
#      (`sudo rem0te-signed-status` on the server prints it, and it is the
#      root the Windows signed agent embeds);
#   3. it walks any newer roots (each signed by a threshold of the previous
#      root's keys and of its own), then timestamp → snapshot → targets, each
#      signed by a threshold of the keys the root names for it, unexpired,
#      with the versions each names, and never older than the versions this
#      computer saw last time (--state-file);
#   4. it downloads <platform>/install.sh and posix/rustdesk.txt (the
#      RustDesk version and the SHA-256 GitHub published for each package)
#      and refuses either unless its length and SHA-256 are the ones signed
#      targets metadata gives;
#   5. only then does it run it, with this server's and this computer's
#      values in the environment — never in the signed bytes, which are the
#      same for every server publishing that release.
#
# 0.256 (§258): on Linux, --headless enrols the computer with no RustDesk
# (a management ID names it; it needs --token), and --worker also installs
# the signed Linux management worker. For --worker this looks up
# linux/<arch>/rem0te-linux-worker in the same verified targets metadata and
# passes its signed SHA-256 to the installer, which downloads it and installs
# it only if it matches; a release without it is refused. 0.310: on macOS,
# --worker does the same with macos/<arch>/rem0te-macos-worker.
#
# The portal is only a mirror here: it serves the signed metadata, the bytes
# each signature covers (canonical JSON, which a shell cannot compute) and the
# signed files. Bytes it changes fail a signature or a hash, and nothing runs.
# Since 0.212 (§207) the RustDesk version and package digests come from the
# signed release too (posix/rustdesk.txt), so the portal cannot choose an
# older genuine RustDesk either; a release without them is refused. See §197
# and §207 for the rest.
#
# POSIX sh, curl, openssl (1.1.1 or later, or LibreSSL 3.7 or later: the
# check in step 1 decides), awk, od, tr, sed, mktemp. Tested with dash, bash
# and BusyBox sh on Linux. macOS's stock /usr/bin/openssl (LibreSSL 3.3)
# cannot verify Ed25519: on a Mac this uses Homebrew's openssl@3 if present,
# or --openssl PATH, and otherwise (0.229, sec.posix-install-macos-verifier)
# the Ed25519 verifier written into this file, in JavaScript, run by macOS's
# own /usr/bin/osascript (JavaScript for Automation, macOS 11 or later), with
# LibreSSL computing only the SHA-512. It must pass the same RFC 8032 checks
# first; if it cannot, the bootstrap stops before installing, as before.
set -eu
umask 077
LC_ALL=C
export LC_ALL

die() { printf 'rem0te: refused: %s\nNothing was installed.\n' "$*" >&2; exit 1; }
say() { printf 'rem0te: %s\n' "$*"; }

usage() {
  cat >&2 <<'USAGE'
usage: sudo sh rem0te-install-verified.sh --portal URL --root-sha256 HEX
         --relay-host HOST --relay-key KEY [--token HEX] [--platform linux|macos]
         [--state-file PATH] [--openssl PATH] [--verify-only] [--uninstall]
         [--headless] (Linux only) [--worker]
USAGE
  exit 2
}

# ── Arguments ───────────────────────────────────────────────────────────────
PORTAL='' ROOT_PIN='' RELAY_HOST='' RELAY_KEY='' TOKEN='' PLATFORM='' STATE_FILE='' OPENSSL_ARG=''
VERIFY_ONLY=0 UNINSTALL=0 STATE_SET=0 HEADLESS=0 WORKER=0
while [ $# -gt 0 ]; do
  case $1 in
    --portal) [ $# -ge 2 ] || usage; PORTAL=$2; shift 2 ;;
    --root-sha256) [ $# -ge 2 ] || usage; ROOT_PIN=$2; shift 2 ;;
    --relay-host) [ $# -ge 2 ] || usage; RELAY_HOST=$2; shift 2 ;;
    --relay-key) [ $# -ge 2 ] || usage; RELAY_KEY=$2; shift 2 ;;
    --token) [ $# -ge 2 ] || usage; TOKEN=$2; shift 2 ;;
    --platform) [ $# -ge 2 ] || usage; PLATFORM=$2; shift 2 ;;
    --state-file) [ $# -ge 2 ] || usage; STATE_FILE=$2; STATE_SET=1; shift 2 ;;
    --openssl) [ $# -ge 2 ] || usage; OPENSSL_ARG=$2; shift 2 ;;
    --verify-only) VERIFY_ONLY=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --headless) HEADLESS=1; shift ;;
    --worker) WORKER=1; shift ;;
    -h|--help) usage ;;
    *) printf 'rem0te: unknown argument %s\n' "$1" >&2; usage ;;
  esac
done

# only VALUE ALLOWED MIN MAX: VALUE is MIN..MAX characters, all from ALLOWED
# (spelled out, no ranges, so no locale widens them; a '-' goes last).
only() {
  [ "${#1}" -ge "$3" ] && [ "${#1}" -le "$4" ] || return 1
  case $1 in *[!$2]*) return 1 ;; esac
  return 0
}
HEX=0123456789abcdef
ALNUM=ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789
DIGITS=0123456789

# The portal: https://host[:port], or plain http only to this computer
# (tests). The address carries the token's requests, not trust: every byte
# that matters is signed.
case $PORTAL in
  https://*) PROTO='=https'; HOSTPART=${PORTAL#https://} ;;
  http://127.0.0.1:*|http://localhost:*) PROTO='=http'; HOSTPART=${PORTAL#http://} ;;
  *) die "--portal must be https://<host> (got '${PORTAL}')" ;;
esac
HOSTPART=${HOSTPART%/}
# A host name and an optional port: no path, query, user or IPv6 literal.
only "$HOSTPART" "$ALNUM.:-" 1 260 || die "--portal must be https://<host>[:<port>], with no path"
API="${PORTAL%/}/api/v1"
only "$ROOT_PIN" "$HEX" 64 64 || die "--root-sha256 must be 64 lower-case hex characters"
if [ "$UNINSTALL" -eq 0 ]; then
  only "$RELAY_HOST" "$ALNUM._-" 1 253 || die "--relay-host is not a host name"
  only "$RELAY_KEY" "$ALNUM+/=" 16 514 || die "--relay-key is not a base64 key"
  if [ -n "$TOKEN" ]; then only "$TOKEN" "${HEX}ABCDEF" 16 128 || die "--token is not an enrolment token"; fi
fi
if [ -z "$PLATFORM" ]; then
  case $(uname -s) in Linux) PLATFORM=linux ;; Darwin) PLATFORM=macos ;; *) die "this is neither Linux nor macOS" ;; esac
fi
case $PLATFORM in linux|macos) ;; *) die "--platform must be linux or macos" ;; esac
if [ "$HEADLESS" -eq 1 ] || [ "$WORKER" -eq 1 ]; then
  [ "$HEADLESS" -eq 0 ] || [ "$PLATFORM" = linux ] || die "--headless is for Linux only"
  [ "$UNINSTALL" -eq 0 ] || die "--uninstall takes neither --headless nor --worker"
fi
if [ "$HEADLESS" -eq 1 ] && [ -z "$TOKEN" ]; then die "--headless needs --token (a headless computer enrols only with an enrolment token or deployment key)"; fi
if [ "$STATE_SET" -eq 0 ]; then
  if [ "$(id -u)" -eq 0 ]; then
    if [ "$PLATFORM" = macos ]; then STATE_FILE=/Library/Rem0te/install-trust.state; else STATE_FILE=/var/lib/rem0te/install-trust.state; fi
  fi
fi
case $STATE_FILE in ''|/*) ;; *) die "--state-file must be an absolute path" ;; esac

# ── A private work directory ────────────────────────────────────────────────
# As root, always under /tmp (sticky): a TMPDIR kept through sudo may be a
# folder the invoking user owns, who could then change a file between its
# check and its use.
TMP_BASE=/tmp
if [ "$(id -u)" -ne 0 ] && [ -n "${TMPDIR:-}" ]; then TMP_BASE=${TMPDIR%/}; fi
WORK=$(mktemp -d "$TMP_BASE/rem0te-verify.XXXXXXXX") || die "could not create a private work folder"
chmod 700 "$WORK"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# ── 1. A verifier that works ────────────────────────────────────────────────
hex2bin() { # HEX FILE — a hex string to its bytes (printf octal escapes: POSIX)
  _esc=$(printf '%s' "$1" | awk '{ h = "0123456789abcdef"; o = ""
    for (i = 1; i < length($0); i += 2) o = o sprintf("\\%03o", (index(h, substr($0, i, 1)) - 1) * 16 + index(h, substr($0, i + 1, 1)) - 1)
    printf "%s", o }')
  # shellcheck disable=SC2059 # the format is the escapes built above, nothing else
  printf "$_esc" > "$2"
}

# Which verifier: openssl pkeyutl, or (macOS's LibreSSL) the JavaScript one
# below under osascript. Either must pass verifier_works first.
VERIFIER=openssl OSASCRIPT=''
ed25519_ok() { # PUBHEX SIGHEX MSGFILE
  # The key as DER SubjectPublicKeyInfo: the fixed Ed25519 prefix, then the 32 bytes.
  hex2bin "302a300506032b6570032100$1" "$WORK/key.der" || return 1
  [ "$(wc -c < "$WORK/key.der" | tr -d ' ')" = 44 ] || return 1
  hex2bin "$2" "$WORK/sig.bin" || return 1
  [ "$(wc -c < "$WORK/sig.bin" | tr -d ' ')" = 64 ] || return 1
  if [ "$VERIFIER" = openssl ]; then
    "$OPENSSL" pkeyutl -verify -pubin -keyform DER -inkey "$WORK/key.der" -rawin -in "$3" -sigfile "$WORK/sig.bin" > /dev/null 2>&1
    return
  fi
  [ "$VERIFIER" = jxa ] && [ -n "$OSASCRIPT" ] || return 1
  # RFC 8032 5.1.7: k = SHA-512(R || A || M). R is the signature's first 32 bytes.
  hex2bin "$(printf '%s' "$2" | cut -c1-64)$1" "$WORK/ram.bin" || return 1
  [ "$(wc -c < "$WORK/ram.bin" | tr -d ' ')" = 64 ] || return 1
  cat "$3" >> "$WORK/ram.bin" || return 1
  _h=$("$OPENSSL" dgst -sha512 < "$WORK/ram.bin" | awk '{ print $NF }')
  only "$_h" "$HEX" 128 128 || return 1
  [ "$("$OSASCRIPT" -l JavaScript "$WORK/ed25519.js" "$1" "$2" "$_h" 2> /dev/null)" = 'rem0te-ed25519: valid' ]
}

# The JavaScript verifier, written out only when no openssl verifies Ed25519.
# Lines between the markers are exactly what unit-posix-ed25519-js.mjs runs
# under Node against Node's own Ed25519 (OpenSSL).
ed25519_js() { # FILE
  cat > "$1" <<'REM0TE_ED25519_JS'
// Ed25519 signature verification (RFC 8032 section 5.1.7) for
// rem0te-install-verified.sh, when no openssl here verifies Ed25519 (macOS's
// own /usr/bin/openssl is LibreSSL 3.3). Run by /usr/bin/osascript as
// JavaScript for Automation (JavaScriptCore; BigInt needs macOS 11 or later).
// The same text runs under Node in unit-posix-ed25519-js.mjs, against Node's
// crypto.verify (OpenSSL): it uses only the language, no engine's library.
//
// The caller computes SHA-512(R || A || M) (openssl dgst -sha512, which
// LibreSSL does) and passes it as hex with the key and the signature, so no
// message bytes pass through here. Strict: the key and the signature are
// exactly 32 and 64 bytes of lower-case hex, S is below L, A decodes (y below
// p, on the curve, no negative zero), and the encoding of [S]B - [k]A must be
// exactly R's 32 bytes (cofactorless, as OpenSSL and Go verify; a
// non-canonical R can never equal an encoding). Every refusal returns false;
// the one true is the last comparison. Public values: nothing here needs to
// be constant-time.
var REM0TE_ED25519 = (function () {
  'use strict';
  var P = (1n << 255n) - 19n;
  var L = (1n << 252n) + 27742317777372353535851937790883648493n;
  function md(a) { a %= P; return a < 0n ? a + P : a; }
  function pw(b, e) {
    var r = 1n;
    b = md(b);
    while (e > 0n) { if (e & 1n) r = md(r * b); b = md(b * b); e >>= 1n; }
    return r;
  }
  var D = md(-121665n * pw(121666n, P - 2n));
  var D2 = md(2n * D);
  var SQRTM1 = pw(2n, (P - 1n) / 4n);
  function isHex(h, n) { return typeof h === 'string' && h.length === n && /^[0-9a-f]+$/.test(h); }
  // Lower-case hex of little-endian bytes to a number, and back (32 bytes).
  function fromLe(h) {
    var r = '';
    for (var i = h.length - 2; i >= 0; i -= 2) r += h.substr(i, 2);
    return BigInt('0x' + r);
  }
  function toLe32(n) {
    var s = '';
    for (var i = 0; i < 32; i++) { var b = Number(n & 255n); s += (b < 16 ? '0' : '') + b.toString(16); n >>= 8n; }
    return s;
  }
  // Points: extended coordinates [X, Y, Z, T], x = X/Z, y = Y/Z, xy = T/Z.
  // The unified addition (add-2008-hwcd-3, a = -1) is complete on this curve,
  // so it also doubles and adds the neutral element.
  function add(p, q) {
    var a = md((p[1] - p[0]) * (q[1] - q[0]));
    var b = md((p[1] + p[0]) * (q[1] + q[0]));
    var c = md(md(p[3] * D2) * q[3]);
    var d = md(2n * p[2] * q[2]);
    var e = b - a, f = d - c, g = d + c, h = b + a;
    return [md(e * f), md(g * h), md(f * g), md(e * h)];
  }
  function decode(hex) {
    var n = fromLe(hex);
    var sign = n >> 255n;
    var y = n & ((1n << 255n) - 1n);
    if (y >= P) return null;
    var y2 = md(y * y), u = md(y2 - 1n), v = md(D * y2 + 1n);
    var v3 = md(v * v * v);
    var x = md(u * v3 * pw(md(u * v3 * v3 * v), (P - 5n) / 8n));
    var vx2 = md(v * x * x);
    if (vx2 !== u) {
      if (vx2 === md(-u)) x = md(x * SQRTM1);
      else return null;
    }
    if (x === 0n && sign === 1n) return null;
    if ((x & 1n) !== sign) x = P - x;
    return [x, y, 1n, md(x * y)];
  }
  function encode(p) {
    var zi = pw(p[2], P - 2n);
    var x = md(p[0] * zi), y = md(p[1] * zi);
    return toLe32(y | ((x & 1n) << 255n));
  }
  var B = decode(toLe32(md(4n * pw(5n, P - 2n))));
  // verify(public key hex, signature hex, SHA-512(R || A || M) hex) -> boolean.
  function verify(pubHex, sigHex, digestHex) {
    if (!isHex(pubHex, 64) || !isHex(sigHex, 128) || !isHex(digestHex, 128)) return false;
    var A = decode(pubHex);
    if (A === null) return false;
    var S = fromLe(sigHex.substr(64, 64));
    if (S >= L) return false;
    var k = fromLe(digestHex) % L;
    // [S]B + [k](-A), one doubling chain (Straus).
    var negA = [md(-A[0]), A[1], A[2], md(-A[3])];
    var BnA = add(B, negA);
    var Q = [0n, 1n, 1n, 0n];
    for (var i = 255; i >= 0; i--) {
      Q = add(Q, Q);
      var bs = (S >> BigInt(i)) & 1n, bk = (k >> BigInt(i)) & 1n;
      if (bs === 1n && bk === 1n) Q = add(Q, BnA);
      else if (bs === 1n) Q = add(Q, B);
      else if (bk === 1n) Q = add(Q, negA);
    }
    return encode(Q) === sigHex.substr(0, 64);
  }
  return { verify: verify, decode: decode, encode: encode, add: add, base: B, P: P, L: L };
})();
// osascript -l JavaScript THIS-FILE PUBLIC-HEX SIGNATURE-HEX DIGEST-HEX
// prints exactly "rem0te-ed25519: valid" for a valid signature; anything else
// (another word, an error, no output) is a refusal to the bootstrap.
function run(argv) {
  return (argv && argv.length === 3 && REM0TE_ED25519.verify(argv[0], argv[1], argv[2])) ? 'rem0te-ed25519: valid' : 'rem0te-ed25519: invalid';
}
REM0TE_ED25519_JS
}

sha256_of() { "$OPENSSL" dgst -sha256 < "$1" | awk '{ print $NF }'; }
size_of() { wc -c < "$1" | tr -d ' '; }

# RFC 8032 section 7.1, test 2: one message byte, 0x72.
KAT_PUB=3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c
KAT_SIG=92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00
KAT_BAD=92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c01
verifier_works() {
  OPENSSL=$1
  printf 'r' > "$WORK/kat.msg"
  printf 's' > "$WORK/kat.other"
  [ "$(sha256_of "$WORK/kat.msg")" = 454349e422f05297191ead13e21d3db520e5abef52055e4964b82fb213f593a1 ] || return 1
  ed25519_ok "$KAT_PUB" "$KAT_SIG" "$WORK/kat.msg" || return 1
  if ed25519_ok "$KAT_PUB" "$KAT_BAD" "$WORK/kat.msg"; then return 1; fi
  # The genuine signature over another message must fail too: the message counts.
  if ed25519_ok "$KAT_PUB" "$KAT_SIG" "$WORK/kat.other"; then return 1; fi
  return 0
}
FOUND=''
if [ -n "$OPENSSL_ARG" ]; then
  case $OPENSSL_ARG in /*) ;; *) die "--openssl must be an absolute path" ;; esac
  verifier_works "$OPENSSL_ARG" || die "$OPENSSL_ARG cannot verify Ed25519 signatures (OpenSSL 1.1.1 or later is needed)"
  FOUND=$OPENSSL_ARG
else
  for cand in "$(command -v openssl 2>/dev/null || true)" /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl /opt/local/bin/openssl; do
    [ -n "$cand" ] && [ -x "$cand" ] || continue
    if verifier_works "$cand"; then FOUND=$cand; break; fi
  done
  # No openssl here verifies Ed25519 (macOS's own is LibreSSL 3.3): the
  # JavaScript verifier under osascript, with an openssl that computes SHA-256
  # and SHA-512, if together they pass the same known answers. Otherwise stop.
  if [ -z "$FOUND" ]; then
    for osa in /usr/bin/osascript "$(command -v osascript 2>/dev/null || true)"; do
      [ -n "$osa" ] && [ -x "$osa" ] || continue
      ed25519_js "$WORK/ed25519.js" || continue
      VERIFIER=jxa OSASCRIPT=$osa
      for cand in "$(command -v openssl 2>/dev/null || true)" /usr/bin/openssl; do
        [ -n "$cand" ] && [ -x "$cand" ] || continue
        if verifier_works "$cand"; then FOUND=$cand; break 2; fi
      done
      VERIFIER=openssl OSASCRIPT=''
    done
  fi
  [ -n "$FOUND" ] || die "no openssl on this computer verifies Ed25519 signatures, and neither does this installer's own verifier under osascript (macOS 11 or later). On a Mac, install OpenSSL 3 (brew install openssl@3) and run this again, or pass --openssl PATH."
fi
OPENSSL=$FOUND
if [ "$VERIFIER" = jxa ]; then
  say "verifier: this installer's Ed25519 (JavaScript) under $OSASCRIPT, SHA-512 by $OPENSSL ($("$OPENSSL" version 2>/dev/null | head -1)); RFC 8032 vectors pass"
else
  say "verifier: $OPENSSL ($("$OPENSSL" version 2>/dev/null | head -1))"
fi

# ── Fetching (the portal is a mirror; nothing it sends is trusted unchecked) ─
fetch() { # PATH FILE MAXBYTES → 0 fetched, 4 not found (404), 1 anything else; $_code says which
  _code=''
  _code=$(curl -sS --proto "$PROTO" --tlsv1.2 --max-time 120 --max-filesize "$3" -A rem0te-install-verified \
    -o "$2" -w '%{http_code}' "$API/$1" 2>/dev/null) || return 1
  case $_code in 200) ;; 404) return 4 ;; *) return 1 ;; esac
  [ "$(size_of "$2")" -le "$3" ] || return 1
  return 0
}
# The HTTP status (curl's three digits, 000 for no answer) is named, so a
# refusal from a rate limit or a proxy is not mistaken for missing metadata.
http_said() { case $_code in [0-9][0-9][0-9]) printf 'HTTP %s' "$_code" ;; *) printf 'no answer' ;; esac; }
must_fetch() { fetch "$@" || die "could not fetch $1 from $PORTAL ($(http_said))"; }

# ── A small JSON reader (awk) ───────────────────────────────────────────────
# Prints one "path<TAB>value" line per scalar, path components joined by '|'
# and array items as '#N'. Used on the pinned root and on bytes a signature
# has already covered — never to decide whether to trust what it reads.
flat() { # FILE PREFIX > OUT
  awk -v pre="$2" '
    function err(m) { printf "json: %s at %d\n", m, pos > "/dev/stderr"; failed = 1; exit 2 }
    function ws(  c) { while (pos <= n) { c = substr(s, pos, 1); if (c == " " || c == "\t" || c == "\n" || c == "\r") pos++; else break } }
    function str(  r, c) { pos++; r = ""
      for (;;) { if (pos > n) err("string"); c = substr(s, pos, 1)
        if (c == "\\") { r = r c substr(s, pos + 1, 1); pos += 2; continue }
        if (c == "\"") { pos++; return r }
        r = r c; pos++ } }
    function val(p,  c, m) { ws(); c = substr(s, pos, 1)
      if (c == "{") obj(p); else if (c == "[") arr(p)
      else if (c == "\"") printf "%s\t%s\n", p, str()
      else { m = ""; while (pos <= n && substr(s, pos, 1) ~ /[A-Za-z0-9.+-]/) { m = m substr(s, pos, 1); pos++ }
        if (m == "") err("value"); printf "%s\t%s\n", p, m } }
    function obj(p,  k, c) { pos++; ws(); if (substr(s, pos, 1) == "}") { pos++; return }
      for (;;) { ws(); if (substr(s, pos, 1) != "\"") err("key"); k = str()
        if (k ~ /[|\t]/) err("key character"); ws(); if (substr(s, pos, 1) != ":") err("colon"); pos++
        val(p == "" ? k : p "|" k); ws(); c = substr(s, pos, 1); pos++
        if (c == "}") return; if (c != ",") err("comma") } }
    function arr(p,  i, c) { pos++; ws(); if (substr(s, pos, 1) == "]") { pos++; return }
      for (i = 0; ; i++) { val(p "|#" i); ws(); c = substr(s, pos, 1); pos++
        if (c == "]") return; if (c != ",") err("comma") } }
    { s = s $0 "\n" }
    END { if (failed) exit 2; n = length(s); pos = 1; val(pre); ws(); if (pos <= n) err("trailing data") }
  ' "$1"
}
jget() { awk -F '\t' -v p="$2" '$1 == p { print $2; exit }' "$1"; }
jlist() { awk -F '\t' -v p="$2|#" 'index($1, p) == 1 && substr($1, length(p) + 1) ~ /^[0-9]+$/ { print $2 }' "$1"; }

# ── Signatures ──────────────────────────────────────────────────────────────
# The portal serves, for each metadata file, the canonical JSON of its
# "signed" part (what the keys signed) and its signatures as "keyid sig"
# lines. A line that is not two hex fields of the right length is dropped.
clean_sigs() { # IN OUT
  awk 'NF == 2 && length($1) == 64 && length($2) == 128 && $1 !~ /[^0-9a-f]/ && $2 !~ /[^0-9a-f]/ { print $1, $2 }' "$1" | head -32 > "$2"
}

# verify ROLE SIGNED-BYTES SIGS TRUSTED-ROOT-FLAT: a threshold of distinct
# keys that root names for ROLE signed exactly these bytes.
verify() {
  _thr=$(jget "$4" "signed|roles|$1|threshold")
  only "$_thr" "$DIGITS" 1 3 && [ "$_thr" -ge 1 ] || return 1
  jlist "$4" "signed|roles|$1|keyids" > "$WORK/keyids"
  clean_sigs "$3" "$WORK/sigs.ok"
  _good=0; _seen=' '
  while read -r _kid _sig; do
    case $_seen in *" $_kid "*) continue ;; esac
    grep -qx "$_kid" "$WORK/keyids" || continue
    [ "$(jget "$4" "signed|keys|$_kid|keytype")" = ed25519 ] || continue
    [ "$(jget "$4" "signed|keys|$_kid|scheme")" = ed25519 ] || continue
    _pub=$(jget "$4" "signed|keys|$_kid|keyval|public")
    only "$_pub" "$HEX" 64 64 || continue
    if ed25519_ok "$_pub" "$_sig" "$2"; then _good=$((_good + 1)); _seen="$_seen$_kid "; fi
  done < "$WORK/sigs.ok"
  [ "$_good" -ge "$_thr" ]
}

NOW=$(date -u +%Y%m%d%H%M%S)
unexpired() { # FLAT → the document's expiry is in the future
  _e=$(jget "$1" 'signed|expires')
  case $_e in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z) ;; *) return 1 ;; esac
  _e=$(printf '%s' "$_e" | tr -cd "$DIGITS" | cut -c1-14)
  [ "$_e" -gt "$NOW" ]
}

# ── Last time's versions (rollback) ─────────────────────────────────────────
OLD_ROOT=0 OLD_TS=0 OLD_SNAP=0 OLD_TG=0
if [ -n "$STATE_FILE" ] && [ -f "$STATE_FILE" ]; then
  [ ! -L "$STATE_FILE" ] || die "$STATE_FILE is a symbolic link"
  _st() { _v=$(sed -n "s/^$1=//p" "$STATE_FILE" | head -1); if only "$_v" "$DIGITS" 1 12; then printf '%s' "$_v"; else printf 0; fi; }
  OLD_ROOT=$(_st root); OLD_TS=$(_st timestamp); OLD_SNAP=$(_st snapshot); OLD_TG=$(_st targets)
fi
not_older() { [ "$2" -ge "$3" ] || die "the portal served $1 version $2, older than version $3 this computer has already seen (a rollback)"; }

# ── 2. The pinned root ──────────────────────────────────────────────────────
must_fetch public/updates/metadata/1.root.json "$WORK/1.root.json" 262144
GOT=$(sha256_of "$WORK/1.root.json")
[ "$GOT" = "$ROOT_PIN" ] || die "the portal's root of trust (1.root.json) has SHA-256 $GOT, not the $ROOT_PIN you pinned. Check the value with 'sudo rem0te-signed-status' on the server."
flat "$WORK/1.root.json" '' > "$WORK/root.flat" || die "the pinned root is not readable JSON"
[ "$(jget "$WORK/root.flat" 'signed|_type')" = root ] && [ "$(jget "$WORK/root.flat" 'signed|version')" = 1 ] || die "the pinned file is not version 1 of a root"
say "root of trust: 1.root.json, sha256 $GOT (pinned)"

# ── 3. Newer roots, each signed by the previous one and by itself ───────────
RV=1
while [ "$RV" -lt 1000 ]; do
  NV=$((RV + 1))
  fetch "public/updates/posix/$NV.root.signed" "$WORK/next.signed" 262144 && _rc=0 || _rc=$?
  [ "$_rc" -eq 4 ] && break
  [ "$_rc" -eq 0 ] || die "could not fetch root version $NV ($(http_said))"
  must_fetch "public/updates/posix/$NV.root.sigs" "$WORK/next.sigs" 16384
  verify root "$WORK/next.signed" "$WORK/next.sigs" "$WORK/root.flat" || die "root version $NV is not signed by a threshold of root version $RV's keys"
  flat "$WORK/next.signed" signed > "$WORK/next.flat" || die "root version $NV is not readable"
  [ "$(jget "$WORK/next.flat" 'signed|_type')" = root ] && [ "$(jget "$WORK/next.flat" 'signed|version')" = "$NV" ] || die "root version $NV does not say it is root version $NV"
  verify root "$WORK/next.signed" "$WORK/next.sigs" "$WORK/next.flat" || die "root version $NV is not signed by a threshold of its own keys"
  mv "$WORK/next.flat" "$WORK/root.flat"; RV=$NV
done
unexpired "$WORK/root.flat" || die "root version $RV has expired"
not_older root "$RV" "$OLD_ROOT"

# ── Timestamp, snapshot, targets ────────────────────────────────────────────
role() { # ROLE FILE-STEM → $WORK/ROLE.flat, after its signatures, type and expiry
  must_fetch "public/updates/posix/$2.signed" "$WORK/$1.signed" 4194304
  must_fetch "public/updates/posix/$2.sigs" "$WORK/$1.sigs" 16384
  verify "$1" "$WORK/$1.signed" "$WORK/$1.sigs" "$WORK/root.flat" || die "$1 metadata is not signed by a threshold of the $1 keys root version $RV names"
  flat "$WORK/$1.signed" signed > "$WORK/$1.flat" || die "$1 metadata is not readable"
  [ "$(jget "$WORK/$1.flat" 'signed|_type')" = "$1" ] || die "$1 metadata says it is something else"
  unexpired "$WORK/$1.flat" || die "$1 metadata has expired ($(jget "$WORK/$1.flat" 'signed|expires')): the server's signer has not refreshed it"
}
num() { _v=$(jget "$1" "$2"); only "$_v" "$DIGITS" 1 12 || die "$3 is not a version number"; printf '%s' "$_v"; }

role timestamp timestamp
TSV=$(num "$WORK/timestamp.flat" 'signed|version' 'the timestamp version')
SNV=$(num "$WORK/timestamp.flat" 'signed|meta|snapshot.json|version' 'the snapshot version the timestamp names')
not_older timestamp "$TSV" "$OLD_TS"
not_older snapshot "$SNV" "$OLD_SNAP"

role snapshot "$SNV.snapshot"
[ "$(jget "$WORK/snapshot.flat" 'signed|version')" = "$SNV" ] || die "the snapshot is not the version the timestamp names ($SNV)"
TGV=$(num "$WORK/snapshot.flat" 'signed|meta|targets.json|version' 'the targets version the snapshot names')
not_older targets "$TGV" "$OLD_TG"

role targets "$TGV.targets"
[ "$(jget "$WORK/targets.flat" 'signed|version')" = "$TGV" ] || die "targets metadata is not the version the snapshot names ($TGV)"

# ── 4. The installer, by its signed length and digest ───────────────────────
NAME="$PLATFORM/install.sh"
T_SHA=$(jget "$WORK/targets.flat" "signed|targets|$NAME|hashes|sha256")
T_LEN=$(jget "$WORK/targets.flat" "signed|targets|$NAME|length")
T_VER=$(jget "$WORK/targets.flat" "signed|targets|$NAME|custom|version")
T_COMMIT=$(jget "$WORK/targets.flat" "signed|targets|$NAME|custom|commit")
only "$T_SHA" "$HEX" 64 64 || die "this server's signed release has no $NAME (publish a release that includes it: sudo rem0te-signed-publish)"
only "$T_LEN" "$DIGITS" 1 9 || die "$NAME has no signed length"
only "$T_VER" "$DIGITS." 5 32 || T_VER=unknown
only "$T_COMMIT" "$HEX" 40 40 || T_COMMIT=unknown
must_fetch "public/updates/targets/$PLATFORM/$T_SHA.install.sh" "$WORK/install.sh" "$T_LEN"
[ "$(size_of "$WORK/install.sh")" = "$T_LEN" ] || die "$NAME is not the length signed targets metadata gives ($T_LEN bytes)"
GOT=$(sha256_of "$WORK/install.sh")
[ "$GOT" = "$T_SHA" ] || die "$NAME does not match signed targets metadata (got $GOT, signed $T_SHA)"
say "verified: $NAME, release $T_VER (commit $T_COMMIT), sha256 $GOT; root v$RV, timestamp v$TSV, snapshot v$SNV, targets v$TGV"

# ── 4b. The RustDesk version and package digests, from the same release ─────
# 0.212 (§207, sec.posix-rustdesk-signed-digest): the release signer signs
# them in as posix/rustdesk.txt, read from GitHub when it published. Taken
# from the portal they were data a portal could choose: any genuine older
# RustDesk release (a downgrade). The portal's params route is never asked
# now, and a release that does not sign them is refused, not filled in from
# the portal. (Uninstalling installs no RustDesk and does not need them.)
RD_NAME=posix/rustdesk.txt
RD_VERSION='' RD_X='' RD_A=''
if [ "$UNINSTALL" -eq 0 ]; then
  R_SHA=$(jget "$WORK/targets.flat" "signed|targets|$RD_NAME|hashes|sha256")
  R_LEN=$(jget "$WORK/targets.flat" "signed|targets|$RD_NAME|length")
  only "$R_SHA" "$HEX" 64 64 || die "this server's signed release does not sign the RustDesk version and package digests ($RD_NAME; releases before 0.212 do not). This installer never takes them from the portal: on the server, publish again with  sudo rem0te-signed-publish --republish"
  only "$R_LEN" "$DIGITS" 1 4 || die "$RD_NAME has no signed length"
  must_fetch "public/updates/targets/posix/$R_SHA.rustdesk.txt" "$WORK/rustdesk.txt" "$R_LEN"
  [ "$(size_of "$WORK/rustdesk.txt")" = "$R_LEN" ] || die "$RD_NAME is not the length signed targets metadata gives ($R_LEN bytes)"
  GOT=$(sha256_of "$WORK/rustdesk.txt")
  [ "$GOT" = "$R_SHA" ] || die "$RD_NAME does not match signed targets metadata (got $GOT, signed $R_SHA): an older or changed RustDesk version is refused"
  rd_get() { sed -n "s/^$1=//p" "$WORK/rustdesk.txt" | head -1; }
  [ "$(rd_get schema)" = rem0te-posix-rustdesk/1 ] || die "$RD_NAME is not a RustDesk digest list this installer reads"
  RD_VERSION=$(rd_get version)
  only "$RD_VERSION" "$DIGITS." 5 32 || die "the signed RustDesk version is not x.y.z"
  case $RD_VERSION in [0-9]*.[0-9]*.[0-9]*) ;; *) die "the signed RustDesk version is not x.y.z" ;; esac
  RD_X=$(rd_get "${PLATFORM}_x86_64")
  RD_A=$(rd_get "${PLATFORM}_aarch64")
  only "$RD_X" "$HEX" 64 64 || RD_X=''
  only "$RD_A" "$HEX" 64 64 || RD_A=''
  # The architecture the signed installer picks (uname -m: aarch64 on Linux, arm64 on a Mac).
  RD_ARCH=x86_64 RD_WANT=$RD_X
  case "$PLATFORM/$(uname -m 2>/dev/null || true)" in linux/aarch64|macos/arm64) RD_ARCH=aarch64 RD_WANT=$RD_A ;; esac
  [ -n "$RD_WANT" ] || die "the signed release has no digest for RustDesk $RD_VERSION's $PLATFORM $RD_ARCH package (GitHub published none when it was signed)"
  say "verified: RustDesk $RD_VERSION, $PLATFORM $RD_ARCH package sha256 $RD_WANT ($RD_NAME, sha256 $GOT)"
fi

# ── 4c. The management worker, from the same release (0.256, §258; macOS 0.310) ─
# Only its signed length and digest are taken here, from the targets metadata
# verified above; the installer downloads it and installs it only if it has
# that digest. A release that does not sign one is refused.
WK_ARCH='' WK_SHA=''
if [ "$WORKER" -eq 1 ]; then
  case $(uname -m 2>/dev/null || true) in
    x86_64|amd64) WK_ARCH=amd64 ;;
    aarch64|arm64) WK_ARCH=arm64 ;;
    *) die "no signed $PLATFORM worker is published for this architecture ($(uname -m 2>/dev/null || true))" ;;
  esac
  WK_NAME="$PLATFORM/$WK_ARCH/rem0te-$PLATFORM-worker"
  WK_SHA=$(jget "$WORK/targets.flat" "signed|targets|$WK_NAME|hashes|sha256")
  WK_LEN=$(jget "$WORK/targets.flat" "signed|targets|$WK_NAME|length")
  only "$WK_SHA" "$HEX" 64 64 || die "this server's signed release has no $WK_NAME (the Linux worker is published from 0.256, the macOS worker from 0.310)"
  only "$WK_LEN" "$DIGITS" 1 9 || die "$WK_NAME has no signed length"
  say "verified: $WK_NAME is signed in this release, sha256 $WK_SHA ($WK_LEN bytes); the installer installs it only with that digest"
fi

# This computer now refuses anything older than what it has just verified.
if [ -n "$STATE_FILE" ]; then
  _dir=$(dirname "$STATE_FILE")
  mkdir -p "$_dir" && chmod 755 "$_dir" 2>/dev/null || true
  [ ! -L "$STATE_FILE" ] || die "$STATE_FILE is a symbolic link"
  printf 'root=%s\ntimestamp=%s\nsnapshot=%s\ntargets=%s\n' "$RV" "$TSV" "$SNV" "$TGV" > "$STATE_FILE.new" && mv -f "$STATE_FILE.new" "$STATE_FILE" \
    || die "could not record the verified versions in $STATE_FILE"
fi

if [ "$VERIFY_ONLY" -eq 1 ]; then say "--verify-only: not running it"; exit 0; fi
if [ "$UNINSTALL" -eq 1 ]; then
  bash "$WORK/install.sh" --uninstall
  exit $?
fi

# ── 5. This server's values, as data ────────────────────────────────────────
# The relay host and key and the token are this command's arguments; the
# RustDesk version and digests were read from the signed release above. The
# signed installer checks every one again.
say "running $NAME"
# Exported, not on a command line: nothing here appears in another account's ps.
REM0TE_RELAY_HOST=$RELAY_HOST REM0TE_RELAY_KEY=$RELAY_KEY REM0TE_TOKEN=$TOKEN
REM0TE_RUSTDESK_VERSION=$RD_VERSION REM0TE_RD_SHA_x86_64=$RD_X REM0TE_RD_SHA_aarch64=$RD_A
export REM0TE_RELAY_HOST REM0TE_RELAY_KEY REM0TE_TOKEN REM0TE_RUSTDESK_VERSION REM0TE_RD_SHA_x86_64 REM0TE_RD_SHA_aarch64
# 0.256 (§258): the Linux options, each exactly 1 or empty, and the worker's
# signed digest for this computer's architecture only.
REM0TE_HEADLESS='' REM0TE_WORKER='' REM0TE_WORKER_SHA_amd64='' REM0TE_WORKER_SHA_arm64=''
if [ "$HEADLESS" -eq 1 ]; then REM0TE_HEADLESS=1; fi
if [ "$WORKER" -eq 1 ]; then
  REM0TE_WORKER=1
  if [ "$WK_ARCH" = amd64 ]; then REM0TE_WORKER_SHA_amd64=$WK_SHA; else REM0TE_WORKER_SHA_arm64=$WK_SHA; fi
fi
export REM0TE_HEADLESS REM0TE_WORKER REM0TE_WORKER_SHA_amd64 REM0TE_WORKER_SHA_arm64
bash "$WORK/install.sh"
