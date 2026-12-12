#!/usr/bin/env bash
# DAST with OWASP ZAP (0.187, §177; docs/security-scans.md).
#
# Runs ZAP's automation framework against a disposable stack: a ZAP baseline
# (spider + passive rules) of the console, and an authenticated scan (passive
# and active rules) of the public API from its OpenAPI document, with an API
# key made for the run. The stack is this checkout's built API (apps/api/dist)
# and web (apps/web/.next/standalone), on loopback, against a throwaway
# database seeded with synthetic data.
#
#   DATABASE_URL=postgresql://…/<name containing "test"> \
#   ZAP_SH=/path/to/ZAP_2.17.1/zap.sh          # or ZAP_IMAGE=ghcr.io/zaproxy/zaproxy@sha256:…
#   scripts/dast-zap.sh
#
# Optional: DAST_API_PORT (4621), DAST_WEB_PORT (4622), DAST_OUT (.dast/),
# DAST_ZAP_HEAP (768m), DAST_SKIP_MIGRATE=1.
#
# The web build must have been made with INTERNAL_API_URL=http://127.0.0.1:<DAST_API_PORT>
# (output: 'standalone' bakes the rewrite in at build time); the script
# refuses a build whose /api rewrite points anywhere else, production's 3001
# above all.
#
# Refuses: a database whose name lacks "test", ports 3000/3001/443/4000/4001,
# a missing build. Stops every process it started, by PID, on any exit. It
# writes only to DAST_OUT and a temporary copy of the web build.
#
# Exit: 0 when ZAP ran and raised no High-risk alert; 1 for a High-risk alert;
# 2 when it could not run (which is never a pass).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
API_PORT="${DAST_API_PORT:-4621}"
WEB_PORT="${DAST_WEB_PORT:-4622}"
OUT="${DAST_OUT:-$ROOT/.dast}"
HEAP="${DAST_ZAP_HEAP:-768m}"

die() { echo "dast-zap: $*" >&2; exit 2; }

[[ -n "${DATABASE_URL:-}" ]] || die "DATABASE_URL is not set"
DB_NAME="$(node -e 'try{console.log(new URL(process.argv[1]).pathname.slice(1))}catch{console.log("")}' "$DATABASE_URL")"
[[ "$DB_NAME" == *test* ]] || die "refusing database \"$DB_NAME\": its name must contain \"test\""
for p in "$API_PORT" "$WEB_PORT"; do
  [[ "$p" =~ ^[0-9]+$ ]] || die "port $p is not a number"
  case "$p" in 3000|3001|443|4000|4001) die "refusing port $p: production or the docs stack";; esac
done
[[ "$API_PORT" != "$WEB_PORT" ]] || die "the API and web ports must differ"
if [[ -z "${ZAP_SH:-}" && -z "${ZAP_IMAGE:-}" ]]; then die "set ZAP_SH (a ZAP release's zap.sh) or ZAP_IMAGE (a digest-pinned image)"; fi
if [[ -n "${ZAP_IMAGE:-}" && "$ZAP_IMAGE" != *@sha256:* ]]; then die "ZAP_IMAGE must be pinned by digest (…@sha256:…)"; fi

API_DIST="$ROOT/apps/api/dist/main.js"
STANDALONE="$ROOT/apps/web/.next/standalone"
[[ -f "$API_DIST" ]] || die "no API build: run nest build in apps/api"
[[ -f "$STANDALONE/apps/web/server.js" ]] || die "no web standalone build: run next build in apps/web"
MANIFEST="$STANDALONE/apps/web/.next/routes-manifest.json"
DEST="$(node -e '
  const m = require(process.argv[1]);
  const all = [...(m.rewrites?.beforeFiles ?? []), ...(m.rewrites?.afterFiles ?? []), ...(m.rewrites?.fallback ?? []), ...(Array.isArray(m.rewrites) ? m.rewrites : [])];
  const r = all.find((x) => /^\/api\//.test(x.source) && !/assist/.test(x.source));
  console.log(r ? new URL(r.destination).origin : "");' "$MANIFEST")"
[[ "$DEST" == "http://127.0.0.1:$API_PORT" ]] || die "the web build rewrites /api to \"$DEST\", not http://127.0.0.1:$API_PORT; rebuild it with INTERNAL_API_URL=http://127.0.0.1:$API_PORT"

mkdir -p "$OUT"
chmod 700 "$OUT"
WORK="$(mktemp -d)"
PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true
  done
  for pid in "${PIDS[@]:-}"; do
    [[ -n "$pid" ]] && wait "$pid" 2>/dev/null || true
  done
  rm -rf "$WORK"
  rm -f "$OUT/dast.key"
}
trap cleanup EXIT

echo "── database $DB_NAME"
if [[ "${DAST_SKIP_MIGRATE:-}" != 1 ]]; then
  (cd "$ROOT/apps/api" && npx --no-install prisma migrate deploy >"$OUT/migrate.log" 2>&1) || die "migrate deploy failed (see $OUT/migrate.log)"
  (cd "$ROOT/apps/api" && SEED_ADMIN_PASSWORD="$(openssl rand -hex 24)" SEED_ADMIN_EMAIL="dast-admin@test.invalid" \
    npx --no-install prisma db seed >"$OUT/seed.log" 2>&1) || die "seed failed (see $OUT/seed.log)"
fi
(cd "$ROOT/apps/api" && node scripts/dast-fixtures.mjs --key-file "$OUT/dast.key") || die "fixtures failed"

echo "── API on 127.0.0.1:$API_PORT"
(
  cd "$ROOT/apps/api"
  exec env NODE_ENV=test PORT="$API_PORT" HOST=127.0.0.1 DATABASE_URL="$DATABASE_URL" \
    JWT_SECRET="$(openssl rand -hex 32)" LAUNCHER_TOKEN_SECRET="$(openssl rand -hex 32)" ENCRYPTION_KEY="$(openssl rand -hex 32)" \
    TRUSTED_PROXIES=loopback HBBS_PRESENCE_HOST=127.0.0.2 GEOIP_DB_PATH="$WORK/no-geoip.mmdb" VERSION_FILE="$ROOT/version.json" \
    MONITOR_SWEEP=off CLIENT_UPDATE_SWEEP=off PATCH_POLICY_SWEEP=off METRIC_SWEEP=off RETENTION_SWEEP=off REPORT_SCHEDULE_SWEEP=off \
    CHAT_RETENTION_SWEEP=off TRAY_SWEEP=off SCRIPT_OUTPUT_SWEEP=off AUTO_MIGRATION_SWEEP=off WINGET_INDEX_SWEEP=off \
    INTEGRATION_REQUEST_SWEEP=off WARRANTY_SWEEP=off AUTOMATION_SWEEP=off RESTART_WINDOW_SWEEP=off ACTION_RETRY_SWEEP=off \
    SECURITY_WEBHOOK_SWEEP=off SSO_SESSION_SWEEP=off SECURITY_POLICY_SWEEP=off ROTATE_AFTER_USE_SWEEP=off BACKUP_SYNC_SWEEP=off SECURITY_SWEEP=off \
    SCORE_SWEEP=off VULN_FEED_SWEEP=off TERMINAL_SWEEP=off MDM_SWEEP=off SNAPSHOT_SWEEP=off STALE_SWEEP=off AUDIT_SEALER=off \
    AGENT_AUTO_UPDATE=off \
    node dist/main.js
) >"$OUT/api.log" 2>&1 &
PIDS+=("$!")

echo "── web on 127.0.0.1:$WEB_PORT (a copy of the build)"
mkdir -p "$WORK/web"
cp -a "$STANDALONE/." "$WORK/web/"
mkdir -p "$WORK/web/apps/web/.next"
cp -a "$ROOT/apps/web/.next/static" "$WORK/web/apps/web/.next/static"
[[ -d "$ROOT/apps/web/public" ]] && cp -a "$ROOT/apps/web/public" "$WORK/web/apps/web/public"
(
  cd "$WORK/web/apps/web"
  exec env NODE_ENV=production PORT="$WEB_PORT" HOSTNAME=127.0.0.1 NEXT_TELEMETRY_DISABLED=1 node server.js
) >"$OUT/web.log" 2>&1 &
PIDS+=("$!")

wait_up() {
  local url="$1" i
  for i in $(seq 1 120); do
    if curl -s -o /dev/null -m 2 -w '%{http_code}' "$url" | grep -qE '^[234]'; then return 0; fi
    sleep 1
  done
  return 1
}
wait_up "http://127.0.0.1:$API_PORT/api/v1/health" || die "the API did not come up (see $OUT/api.log)"
wait_up "http://127.0.0.1:$WEB_PORT/login" || die "the web app did not come up (see $OUT/web.log)"

# The key must open the API before ZAP is given it, or the "authenticated"
# scan would only ever see 401s.
AUTH_CODE="$(curl -s -o /dev/null -m 5 -w '%{http_code}' -H "Authorization: Bearer $(cat "$OUT/dast.key")" "http://127.0.0.1:$API_PORT/api/v1/pub/v1/computers")"
[[ "$AUTH_CODE" == 200 ]] || die "the fixture key did not open the public API (HTTP $AUTH_CODE)"
NOAUTH_CODE="$(curl -s -o /dev/null -m 5 -w '%{http_code}' "http://127.0.0.1:$API_PORT/api/v1/pub/v1/computers")"
[[ "$NOAUTH_CODE" == 401 ]] || die "the public API answered HTTP $NOAUTH_CODE without a key"
echo "── public API: 200 with the key, 401 without"

# The plan and the OpenAPI document, for the two ways ZAP runs.
if [[ -n "${ZAP_IMAGE:-}" ]]; then WRK=/zap/wrk; else WRK="$OUT"; fi
cp "$ROOT/docs/contracts/public-api/openapi.json" "$OUT/openapi.json"
sed -e "s#@WEB@#http://127.0.0.1:$WEB_PORT#g" -e "s#@API@#http://127.0.0.1:$API_PORT#g" \
    -e "s#@OPENAPI@#$WRK/openapi.json#g" -e "s#@OUT@#$WRK#g" \
    "$ROOT/scripts/dast/zap-plan.yaml" > "$OUT/zap-plan.yaml"

echo "── ZAP"
export ZAP_AUTH_HEADER=Authorization
ZAP_AUTH_HEADER_VALUE="Bearer $(cat "$OUT/dast.key")"
export ZAP_AUTH_HEADER_VALUE
export ZAP_AUTH_HEADER_SITE="127.0.0.1:$API_PORT"
set +e
if [[ -n "${ZAP_IMAGE:-}" ]]; then
  docker run --rm --network host -u "$(id -u):$(id -g)" -v "$OUT:/zap/wrk:rw" \
    -e ZAP_AUTH_HEADER -e ZAP_AUTH_HEADER_VALUE -e ZAP_AUTH_HEADER_SITE \
    "$ZAP_IMAGE" zap.sh -cmd -Xmx"$HEAP" -autorun /zap/wrk/zap-plan.yaml > "$OUT/zap.log" 2>&1
  ZAP_RC=$?
else
  "$ZAP_SH" -cmd -Xmx"$HEAP" -dir "$WORK/zap-home" -autorun "$OUT/zap-plan.yaml" > "$OUT/zap.log" 2>&1
  ZAP_RC=$?
fi
set -e
unset ZAP_AUTH_HEADER_VALUE
[[ -f "$OUT/zap-report.json" ]] || die "ZAP wrote no report (exit $ZAP_RC; see $OUT/zap.log)"

# The key must not survive in anything ZAP wrote.
KEY="$(cat "$OUT/dast.key")"
# grep finds nothing in a clean run, which is exit 1: not a failure here.
while read -r f; do sed -i "s/$KEY/${KEY:0:4}…[redacted]/g" "$f"; done < <(grep -rlF "$KEY" "$OUT" --exclude=dast.key 2>/dev/null || true)
unset KEY

node -e '
  const r = require(process.argv[1]);
  const risk = { 3: "High", 2: "Medium", 1: "Low", 0: "Informational" };
  const rows = [];
  for (const s of r.site ?? []) for (const a of s.alerts ?? []) rows.push({ site: s["@name"], id: a.pluginid, name: a.name, risk: Number(a.riskcode), confidence: a.confidence, count: Number(a.count ?? a.instances?.length ?? 0) });
  rows.sort((a, b) => b.risk - a.risk || a.site.localeCompare(b.site) || a.id - b.id);
  console.log(`ZAP ${r["@version"] ?? "?"}: ${rows.length} alert type(s)`);
  for (const x of rows) console.log(`  [${risk[x.risk]}] ${x.id} ${x.name} — ${x.site} (${x.count})`);
  process.exitCode = rows.some((x) => x.risk === 3) ? 1 : 0;
' "$OUT/zap-report.json"
