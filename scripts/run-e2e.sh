#!/usr/bin/env bash
# Every end-to-end suite, against one scratch database. CI runs this in the
# `e2e` job; it runs the same way locally:
#
#   DATABASE_URL=postgresql://…/<name containing scratch or test> scripts/run-e2e.sh
#
# Before it: `pnpm install`, `pnpm db:generate`, and a built API
# (`pnpm --filter @reboot-remote/api build`). It migrates and seeds the
# database itself, so a fresh empty database is the intended input.
#
# signed-release (0.37) needs Go itself and is skipped the same way without it.
#
# RELEASE_BIN and ACTION_SIM (built from tools/windows-installer) enable the
# suites that drive the Windows agent's decision code; without them those
# suites are reported as SKIPPED and the run fails — set E2E_ALLOW_SKIP=1 to
# accept that (never in CI). script-run also needs pwsh (PWSH, or on PATH).
#
# The browser suite (apps/web/scripts/e2e-ui.mjs, 0.34) is not run from here: it
# needs a web build and Playwright's browser, and CI runs it as its own step
# after this one, against the same database.
#
# E2E_ONLY="a b" (0.253.1, ops.e2e-alone-ci-sample) runs only the named
# suites, after the same migration, seed and preamble. It is how
# scripts/e2e-alone-sample.mjs runs one suite alone on a fresh database; a
# name that is not a suite here is refused before anything runs, and a run
# that matched nothing fails. Unset, every suite runs.
#
# The suites write fixtures. Never point this at a database you care about.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
API_DIR="$ROOT/apps/api"
DB="${DATABASE_URL:-}"
name="${DB##*/}"; name="${name%%\?*}"
if [[ -z "$DB" || ! "$name" =~ (scratch|test) ]]; then
  echo "Refusing: DATABASE_URL must name a database containing 'scratch' or 'test' (got '${name:-unset}')." >&2
  exit 2
fi
want() { [[ -z "${E2E_ONLY:-}" || " ${E2E_ONLY} " == *" $1 "* ]]; }
if [[ -n "${E2E_ONLY:-}" ]]; then
  for s in $E2E_ONLY; do
    if [[ ! "$s" =~ ^[a-z0-9-]+$ ]] || { [[ "$s" != secreg ]] && [[ ! -f "$API_DIR/scripts/e2e-$s.mjs" ]]; }; then
      echo "Refusing: E2E_ONLY names '$s', which is not a suite this script runs." >&2
      exit 2
    fi
  done
fi
OUT="${E2E_OUT:-$ROOT/.e2e-logs}"
mkdir -p "$OUT"
export DATABASE_URL="$DB" I_KNOW_THIS_IS_NOT_PRODUCTION=1 NODE_ENV=test
# 0.202 (§194): Legacy allowed is retired, and the API retires a stored one
# at start-up. Many suites drive standard agents through installs,
# rotations and updates, so every API here keeps 0.193's behaviour with the
# test switch (honoured only under NODE_ENV=test, exactly 'on'). Never in
# production. e2e-standard-agent-read-only (port 4891) runs its API without
# it and proves the retirement.
export LEGACY_AGENT_CODE_TEST=on
# The patch-policy sweep proposes plans for every active policy in the
# database. Off for every suite but the one that tests it (which turns it on
# for its own API).
export PATCH_POLICY_SWEEP=off
# 0.264: and the third-party patching sweep, which records each curated application's newest version and asks
# for automatic updates; e2e-third-party-patching turns it on for its own API.
export THIRD_PARTY_SWEEP=off
# Likewise the metric roll-up and retention sweep (0.33); the metric-history
# suite turns it on for its own API.
export METRIC_SWEEP=off
# And the data-retention sweep (0.34), which removes aged rows from the whole
# database: other suites' fixtures included. The retention suite turns it on
# for its own API (0.139: and e2e-security-retention, on port 4341, for the
# 400-day security history, with the webhook sweep after it; 0.144: and
# e2e-security-chain-retention, on port 4351, for the three chained histories).
export RETENTION_SWEEP=off
# And the scheduled-report sweep (0.34), which mails every due schedule in the
# database; the email suite turns it on for its own API.
export REPORT_SCHEDULE_SWEEP=off
# Chat (0.34): the retention sweep deletes ended transcripts. e2e-chat turns
# it on for its own API, with its own fixtures.
export CHAT_RETENTION_SWEEP=off
# Session recording (0.262, §265): the recording sweep expires and closes
# every recording in the database. e2e-session-recording turns it on for its
# own API (5781), every 5 seconds.
export SESSION_RECORDING_SWEEP=off
# And the script-output prune (0.34), which deletes every run's output past
# its age. The monitoring and client-update sweeps are deliberately NOT
# exported off here: the monitoring and ticket-workflow suites rely on the
# monitoring sweep's default (on, at MONITOR_SWEEP_SECONDS) for their own API,
# and every other suite that starts an API turns them off itself. Scratch APIs
# below get both off explicitly.
export SCRIPT_OUTPUT_SWEEP=off
# Automatic snapshots (0.35) stage a run on every heartbeat that finds a
# computer's process list, service list or network adapters stale — in every
# suite that heartbeats a current Windows agent, which would hand those
# suites runs they did not ask for. e2e-auto-snapshots turns it on for its
# own API.
export SNAPSHOT_SWEEP=off
# Scheduled security checks (0.120, §114) stage up to six runs a day on every
# heartbeat of an eligible Windows agent — every suite that heartbeats a
# current one would be handed runs it did not ask for. e2e-security-findings
# turns it on for its own API.
export SECURITY_SWEEP=off
# Daily security scores (0.122, §115) write a row for every assigned, active
# computer in the database — every other suite's fixtures included.
# e2e-security-scores turns it on, fast, for its own API.
export SCORE_SWEEP=off
# Automatic agent self-update (0.36) hands reinstallAgent to every outdated
# Windows heartbeat — in every suite that heartbeats an old agent version,
# which would hand those suites flags they did not ask for.
# e2e-agent-auto-update turns it on for its own API.
export AGENT_AUTO_UPDATE=off
# The tray sweep (0.36) deletes expired one-time chat codes and /assist
# sessions, prunes old self-help runs and fails runs never reported on.
# e2e-tray runs its own API with it off and drives every expiry itself.
export TRAY_SWEEP=off
# Automatic migration to the signed agent (0.37) asks standard Windows agents
# to migrate as soon as a signed agent is published — in every suite that
# publishes one and heartbeats a standard agent, which would hand those
# suites migration nonces they did not ask for. e2e-auto-migration turns it
# on for its own API.
export AUTO_MIGRATION_SWEEP=off
# 0.41: the winget index sweep would fetch cdn.winget.microsoft.com from a test stack.
export WINGET_INDEX_SWEEP=off
# 0.56: the warranty sweep asks a hardware vendor about every computer with a
# usable serial once a lookup is switched on. Off for every suite; e2e-warranty
# drives it against its own loopback stub.
export WARRANTY_SWEEP=off
# 0.81: the backup pull sweep reads every pull connection in the database.
# e2e-backups turns it on, fast, for its own API.
export BACKUP_SYNC_SWEEP=off
# 0.58: the automation sweep asks for a plan for every active automation
# schedule in the database. e2e-automation-schedule turns it on for its own API.
export AUTOMATION_SWEEP=off
# 0.60: the restart-window sweep asks for a restart plan for every computer a
# restart window governs. e2e-restart-window-settings turns it on for its own API.
export RESTART_WINDOW_SWEEP=off
# 0.116: the retry sweep asks for a retry of every job in the database that
# allows retries. e2e-action-retry turns it on, fast, for its own API.
export ACTION_RETRY_SWEEP=off
export INTEGRATION_REQUEST_SWEEP=off
# 0.59: the SSO session safety-net would ask a provider about every SSO session.
# e2e-sso-identity turns it on, fast, for its own API.
export SSO_SESSION_SWEEP=off
# 0.77: the terminal sweep ends expired terminals and prunes opt-in
# transcripts in the whole database (0.78: and ends stalled or expired file
# transfers). e2e-terminal and e2e-files turn it on, fast, for their own API.
export TERMINAL_SWEEP=off
# 0.272 (§275): the Agit8or Connect sync worker delivers queued events, runs
# reconciliation and catch-up for every active connection in the database.
# e2e-connect-sync (and from 0.307 e2e-connect-sync-soak, its ci profile)
# turns it on, fast, for its own API processes.
# 0.273 (§276): the same switch stops the scheduled customer-directory
# previews; e2e-connect-directory turns it on for its own API process.
# 0.274 (§277): e2e-connect-tickets turns it on, fast, for its own API, with
# its own monitoring sweep (MONITOR_SWEEP on, every 2 s, a 1 s offline hold).
export CONNECT_SYNC_SWEEP=off
# 0.283 (§290): the duplicate-device sweep (a step of the monitoring sweep)
# writes suggestion rows for every customer's computers in the database.
# Suites that run their own monitoring sweep would get suggestions they did not
# ask for; e2e-device-duplicates (port 5291, 5292 reserved) needs no sweep: it
# runs the same pass through POST /admin/device-duplicates/scan.
export DEVICE_DUPLICATE_SWEEP=off
# 0.285 (§292): the daily inventory snapshot (a step of the monitoring sweep)
# snapshots every customer in the database. Suites that run their own
# monitoring sweep would take snapshots of fixtures they did not ask for (and
# a snapshot is immutable). e2e-inventory-snapshots (port 5301, 5302 reserved)
# takes them through the service's own paths and turns the step on for one API.
export INVENTORY_SNAPSHOT_SWEEP=off
# 0.289 (§296): e2e-inventory-peer (ports 5321, 5322) proves PROPOSED P24 behind
# P19 against a loopback reference peer; it sets the proposed-features switch
# for its own API only, never here.
# 0.296 (§303): e2e-period-summary-peer (ports 5351, 5352) proves PROPOSED P32
# and P33 behind P19 against a loopback reference peer; it sets the
# proposed-features switch for its own API only, never here.
# 0.80: the MDM sync reads every enabled MDM connector in the database (only
# the loopback stand-in exists). e2e-mdm turns it on, fast, for its own API.
export MDM_SWEEP=off
# 0.125: the vulnerability feed sweep fetches the CISA KEV and FIRST EPSS
# feeds a Platform Admin switched on (none is on in a fresh database).
# e2e-vulnerabilities turns it on, fast, against its loopback stand-in.
export VULN_FEED_SWEEP=off
# 0.132: the security webhook sweep sends the Center's history to every
# enabled webhook (none in a fresh database). e2e-security-webhooks turns it
# on, fast, against its loopback receiver (0.134: and e2e-security-webhook-events,
# on port 4281, with the score sweep on too; 0.136: and e2e-security-kev-events,
# on port 4301, with the score sweep on and the KEV feed set by the suite).
# 0.137: e2e-kev-exposure-prompt (port 4311) keeps the score sweep off and
# turns the feed sweep on against its own KEV stand-in (4312), so every KEV
# exposure row it sees was recorded by a scan or a refresh.
# 0.143: e2e-vuln-sentry (port 4431) turns the feed sweep on against its own
# NVD, Security Update Guide and KEV stand-in (4432).
# 0.148: e2e-vuln-apps (port 4481) turns the feed sweep on against its own
# loopback NVD stand-in (4482) for the third-party application feed.
# 0.157: e2e-vuln-distro (port 4611) turns the feed sweep on against its own
# loopback NVD and OSV.dev stand-in (4612) for the distribution advisory feed.
export SECURITY_WEBHOOK_SWEEP=off
# 0.142: the security policy schedule sweep records scheduled assignment starts
# and expiries (whether one is in force is decided from its dates on every
# read). e2e-security-policy-lifecycle (port 4421) turns it on.
export SECURITY_POLICY_SWEEP=off
# 0.194: the rotate-after-use sweep stages a rotation some hours after the
# permanent password was handed out. Suites release passwords; only
# e2e-rotate-after-use (port 4861) turns it on.
export ROTATE_AFTER_USE_SWEEP=off
# 0.149: e2e-security-requests (port 4411, 4412–4413 reserved) needs no sweep:
# a PSA's re-check queues ordinary requester-less runs that its own
# heartbeats hand out, and a fix request is only a record.
# 0.153: e2e-remediation-act (port 4515, 4516–4517 reserved) needs no sweep
# either: a fix request closes when a stored judgement passes, which its own
# heartbeats and results drive through the ordinary path.
# 0.150: e2e-fleet-aggregates (port 4441, an SMTP sink on 4442) starts its own
# API with every sweep off but the scheduled reports', seeds a varied fleet in
# its own customers and removes them afterwards.
# 0.179: e2e-fleet-large (port 4541, 4542–4549 reserved) starts its own API
# with every sweep off, seeds its own customers (one of 10,001 computers and
# 50,001 alerts, for the refusals) and removes them afterwards.
# 0.299: e2e-alert-frequency-sql opens no port: it runs the API's ReportsService
# in its own process with every sweep off, seeds its own customers and alerts
# per seed, compares the SQL report with the in-memory one, and removes them.
# 0.174: e2e-report-workflows (port 4731, 4732–4739 reserved) starts its own
# API with every sweep off, seeds a small fleet in its own customers and
# removes it: saved filters, figure drill-downs and delivery diagnostics.
# 0.182: e2e-report-drilldowns-health (port 4571, 4572–4574 reserved) starts
# its own API with every sweep off, seeds its own customers with alerts,
# Offline monitors and a software catalog, and removes them: the health,
# alert, offline and software drill-downs against their figures.
# e2e-queue-ring-gate (port 4575, 4576 reserved) starts its own API and seeds
# canary deployments whose pilot ring's gate refuses the next ring.
# 0.152: e2e-remediation-retention (port 4511, 4512–4513 reserved) starts its
# own API with RETENTION_SWEEP on, as e2e-security-chain-retention does, and
# ages only its own business's remediation requests; e2e-fleet-aggregates
# also proves the health report's open alert counts.
# 0.156: e2e-remediation-webhooks (port 4601, a loopback receiver on 4602,
# 4603 reserved) starts its own API with the security webhook sweep on, fast,
# and closes its own business's remediation requests.
# 0.189: e2e-security-audit-0189 (port 4644, a loopback reference ClientSt0r
# peer on 4645, 4646–4649 reserved) starts its own API three times: with
# the proposed-feature switch absent, naming only an unknown word, and naming
# security_findings_v1. It writes its own business, launcher tokens and
# connector rows and removes them.
# 0.154: e2e-cs-security-share (port 4521, a loopback reference ClientSt0r
# peer on 4522, 4523 reserved) starts its own API with the score sweep off
# and writes its own findings, scores and connector rows.
# 0.199: e2e-logo-upload-only (port 4881, 4882–4883 reserved) starts its own
# API, changes the first tenant's branding and the Quick Connect switch while
# it runs and puts back what it found. It uploads nothing.
# 0.278: e2e-collaboration (port 4987, 4988 the SMTP sink) starts its own API
# with PRESENCE_TEST_SWEEP_MS=1000 (read only under NODE_ENV=test) and writes a
# loopback mail relay into the database while it runs (replacing any left
# there), then removes it.
# 0.284: e2e-period-summary (port 3741) starts its own API with the staleness
# and score sweeps ON (they write today's history rows) and waits for one
# tick, about a minute. The staleness sweep only marks its own fixtures'
# stale computers offline as it would anyone's; its fixtures are its own.
# 0.171: e2e-remote-health (port 4701, 4702–4709 reserved) starts its own
# API with stand-ins for hbbs's presence (4702) and the relay ports
# (4703/4704), and waits for one stale sweep (about a minute). It sets the
# first tenant's relay host to 127.0.0.1 while it runs and puts it back.
# 0.194: e2e-rotate-after-use (port 4861, 4862–4863 reserved) starts its own
# API with ROTATE_AFTER_USE_SWEEP on every second, removes the global remote
# access policy while it runs and puts it back, and simulates the device.
# 0.162: e2e-remote-access (port 4641, 4642–4643 reserved) starts its own
# API, removes the global remote access policy while it proves the default
# (off) and puts it back, and simulates the device for the offline rotation.
# 0.158: e2e-integration-r3 (port 4621, a loopback ClientSt0r events receiver
# on 4622 and an approval-signer stand-in answering only the policy read on
# 4623, 4624–4625 reserved) starts its own API with the integration worker
# inline and INTEGRATION_REQUEST_SWEEP on, and removes its own peer's rows.
# 0.163: e2e-panel-upgrade (ports 4651, and 4652 for the restored copy; 4653 reserved)
# creates two databases of its own, <name>_u103_test and <name>_u103r_test,
# from v0.103.0's migrations (the tag must be fetched), upgrades, backs up,
# restores and drops both.
# 0.165: e2e-work-queue (port 4661, 4662–4663 reserved) starts its own API,
# turns the KEV feed on and fresh for its own fixtures and puts it back.
# 0.164: e2e-credential-release (port 4711, 4712–4713 reserved) starts its own
# API, refuses the audit insert of each credential-releasing route for its own
# people with a scratch-only trigger, and proves each credential is withheld.
# 0.176: e2e-route-access (port 4771, 4772 for patched copies of dist in a
# temporary directory, 4773–4779 reserved) starts its own API, sweeps every GET
# route as its own people, and proves undeclared builds never listen.
# 0.173: e2e-ticket-subject-links (port 4723, 4724 reserved) starts its own
# API with no peers file, writes its own tickets, findings and links, and
# moves one of its own devices to another business to prove the links go.
# 0.166: e2e-invite-accept (port 4671, an SMTP sink on 4672, 4673 reserved)
# starts its own API, makes a tenant of its own for the MFA-required path,
# refuses its own person's audit insert with a scratch-only trigger, and puts
# the outbound mail settings back.
# 0.241: e2e-support-invitations (port 4961, 4962–4964 reserved) starts its
# own API, turns Quick Connect on at the platform, sets a relay key and an
# `ask` row for support.invitation while it runs, and puts all three back.
# 0.178: e2e-mfa-enrol (port 4531, 4532–4539 reserved): enrolment at sign-in
# and the tenant password rule on change-password and an owner's reset (§168).
# 0.323 (§342–§343): e2e-username-sign-in (port 4998) starts its own API:
# sign-in by username or email, the enumeration guard, the lockout, TOTP, the
# self and Platform Admin username changes and set-username; it removes its
# own tenant, business and people. e2e-username-upgrade opens no port: it
# creates and drops <name>_u410_test and <name>_u410b_test, migrated to the
# release before 0410, and proves 0410's backfill on accounts stored there.
# 0.200: e2e-launcher-report (port 4871, 4872–4879 reserved) starts its own
# API, sets the first tenant's relay host to 127.0.0.1 while it runs and puts
# it back, and makes the launcher's requests itself (no launcher or RustDesk).
# 0.207: e2e-revocation-rotation (port 4898, 4899 reserved) starts its own API
# with ROTATE_AFTER_USE_SWEEP off, writes its own business, people and
# computers, refuses chosen audit inserts with a scratch-only trigger and
# removes it, and waits for one expiry sweep (about a minute) (§201).
# 0.228: e2e-msa-revocation (port 4941, 4942 reserved) starts its own API
# with Managed Secure Access grants on, then off, makes a grant key (retiring the live ones and
# putting them back), writes its own businesses, people, groups and managed
# computers, waits for one expiry sweep (about a minute), and fails if any
# table but ActivityLog holds a row more or fewer afterwards (§201).
# 0.235: e2e-msa-policy-narrowing (port 4943, 4944 reserved) starts its own API
# with Managed Secure Access grants on, then off, makes a grant key (retiring the
# live ones and putting them back), loosens the platform access policy while it
# runs and puts it back, writes its own businesses, people, presets, temporary
# grants and managed computers, waits for two re-check sweeps (about two
# minutes), and fails if any table but ActivityLog holds a row more or fewer
# afterwards (§229).
# 0.320: e2e-session-authz-timing (port 4994, 4995 reserved) starts its own API,
# writes its own business, people and device, takes access away mid-session
# through four routes while the session's own requests run, and fails if any
# table but ActivityLog holds a row more or fewer afterwards (§334).
# 0.255: e2e-curated-catalog (ports 4971–4975: its API, the signer's two, the winget index and winget-pkgs stand-ins)
# runs with the simulators below: the curated catalog, the closed request and the device's publisher check (§257).
# 0.264: e2e-third-party-patching (ports 5141–5145, the same five stand-ins) runs with the simulators below:
# detection, the setting, a person's update verified by a later inventory, deferrals and the automatic sweep (§267).
# 0.317 (§328): e2e-third-party-signed-policy (ports 5151–5155) the same way: the curated version feed
# signed by rem0te-release, verified by the signer from its pinned root, and a policy approved once.
# 0.242: e2e-app-lifecycle (port 4981, 4982 reserved) starts its own API with
# every sweep off, seeds synthetic software inventories in its own businesses and
# a second tenant, reads the end-of-support views, and removes them (§238).
# 0.270: e2e-network-monitors (port 5091, 5092 reserved; its TCP listener, HTTP
# server, SNMP v2c/v3 responder and webhook receiver on loopback ports the system
# picks) starts its own API with MONITOR_SWEEP on and the network monitor sweep
# every second, refuses a database that already has a probe allowlist, sets one
# (127.0.0.0/8) while it runs and removes it, and removes its own businesses,
# people, computer and monitors. It never contacts an outside host (§273).
# 0.326: e2e-os-support (port 4963, a webhook receiver on a loopback port the
# system picks) starts its own API with MONITOR_SWEEP on, refuses a database with
# global monitors or a global notification policy, sets a global policy to its
# loopback webhook while it runs and removes it, turns the msrc feed's setting on
# with VULN_FEED_SWEEP off (nothing is fetched) and puts it back, and removes its
# own businesses, computers, guide months and saved view (§352).
# 0.239: e2e-disk-forecast (port 4951, a webhook receiver on a loopback port the
# system picks) starts its own API with MONITOR_SWEEP on (forecast every second),
# refuses a database with global monitors or a global notification policy, sets
# a global policy to its loopback webhook while it runs and removes it, and
# removes its own businesses, computers and volume history (§235).
# 0.211: e2e-rotation-alerts (port 4906, its SMTP sink 4907, a webhook receiver
# on a loopback port the system picks) starts its own API with MONITOR_SWEEP on
# and ROTATE_AFTER_USE_SWEEP off, refuses a database with global monitors or a
# global notification policy, sets a global policy to its loopback webhook
# while it runs and removes it, and removes its own businesses and computers
# (§206).
# 0.201: e2e-device-secret-rotation (port 4884, 4885–4886 reserved) starts its
# own API, writes its own businesses, people and computers, and runs the real
# Linux agent from a temporary directory and the Windows heartbeat's rotation
# blocks under pwsh (required when CI is set; the runner image has it) (§198).
# 0.205: e2e-rotation-queue (ports 4894 and 4895) starts two API instances of
# its own with ROTATE_AFTER_USE_SWEEP on every second (and a one-second retry
# base, a test-only setting), writes 3,001 computers of its own and removes
# them, refuses five of its own computers' staging audit rows with a
# scratch-only trigger, and puts the sweep's lease back free (§199).
# 0.202: e2e-standard-agent-read-only (port 4891, 4892–4893 reserved) starts
# its own API WITHOUT LEGACY_AGENT_CODE_TEST, with a signed repository of its
# own: a stored legacy_allowed is retired once and audited once, standard
# agents report but are handed nothing that runs code, and the migration to
# the signed agent is still offered (§194). It puts the database's mode back
# as it found it (legacy_allowed, for the suites after it). It runs in its own
# loop after the others, so the suites before it keep their mode.
# 0.208: e2e-isolation-review (port 4900, 4901 reserved) starts its own API
# WITHOUT LEGACY_AGENT_CODE_TEST and with no signed repository: a Business
# User, a technician named on one computer and an API key are refused another
# computer's and another customer's objects on every route family, no
# response or audit record carries a password, and windows.ps1 never serves
# the standard installer to a new computer (§202). It clears the stored trust
# mode while it runs and puts it back as it found it.
# 0.210: e2e-standard-agent-undeliverable (port 4904, 4905 reserved) starts
# its own API WITHOUT LEGACY_AGENT_CODE_TEST and with no signed repository, in
# Signed only: staged rollouts, the bulk RustDesk update and bulk rotation skip
# standard computers and name them as not delivered; work already staged on
# one is labelled not delivered and skipped, audited; offboarding reports it
# and never rotates it (§205). It writes Signed only and a pinned RustDesk
# version while it runs and puts both back as it found them.
# 0.214: e2e-route-object-scope (port 4912, 4913 reserved) starts its own API
# (Managed Secure Access grants switched on in that API only) and, from
# docs/route-inventory.json, asks every parameterised session route declared
# object-scoped for a record of another business as a Business Owner, a
# Business User and a one-computer technician: 404 or 403, never B's data,
# and no B row changed (§209). A new scoped route it cannot fill fails it.
export ENCRYPTION_KEY="${ENCRYPTION_KEY:-$(openssl rand -hex 32)}"
export SEED_ADMIN_EMAIL="${SEED_ADMIN_EMAIL:-e2e-admin@example.com}"
export SEED_ADMIN_PASSWORD="${SEED_ADMIN_PASSWORD:-$(openssl rand -base64 18)}"
cd "$API_DIR" || exit 1

echo "── migrate and seed"
npx prisma migrate deploy > "$OUT/migrate.log" 2>&1 || { cat "$OUT/migrate.log"; exit 1; }
# A relay host and key (placeholders: nothing dials them) — the Connect script,
# the installer and the signed-agent parameters all refuse to build without one.
RUSTDESK_RELAY_HOST="${RUSTDESK_RELAY_HOST:-relay.scratch.example.com}" \
RUSTDESK_PUBLIC_KEY="${RUSTDESK_PUBLIC_KEY:-$(openssl rand -base64 32)}" \
  npx prisma db seed > "$OUT/seed.log" 2>&1 || { cat "$OUT/seed.log"; exit 1; }
# 0.64: every "confirm it is you" function defaults to off, so a fresh
# database asks only at sign-in. The suites prove the step-ups, so the
# database asks for every function before any API starts (an `ask` row per
# catalog key). Suites that start their own API also write these rows
# themselves; the scratch-API suites below rely on this line.
node scripts/lib/confirm-asks.mjs > "$OUT/confirm-asks.log" 2>&1 || { cat "$OUT/confirm-asks.log"; exit 1; }
# 0.162 (§153): the permanent RustDesk password is handed out only where a
# remote access policy allows it, and no policy means off. This database was
# migrated empty, so 0147 allowed it for no business: the suites that connect
# the Legacy way need it allowed server-wide (one global row).
# e2e-remote-access proves the default by removing the row, and puts it back.
node scripts/lib/password-fallback.mjs > "$OUT/password-fallback.log" 2>&1 || { cat "$OUT/password-fallback.log"; exit 1; }
# 0.193: the update-trust mode is a choice, and with a signed repository an
# unchosen mode reads as signed_only. Many suites start their API with a
# repository and drive legacy agents, so this database chooses legacy_allowed,
# as every database read before. e2e-signed-updates proves the default.
node scripts/lib/update-trust-legacy.mjs > "$OUT/update-trust-legacy.log" 2>&1 || { cat "$OUT/update-trust-legacy.log"; exit 1; }

failed=(); skipped=(); ran=0
# A suite E2E_ONLY does not name is neither run nor reported as skipped.
skip() { want "$1" || return 0; printf '%-22s SKIPPED (%s)\n' "$1" "$2"; skipped+=("$1"); }
summary() { grep -aE '[0-9]+ passed|ALL PASSED|PROOF PASSED|All security regression checks passed|[0-9]+ FAILED' "$1" | tail -1 | sed 's/\x1b\[[0-9;]*m//g' | cut -c1-120; }
run() { # name, command...
  local t="$1"; shift
  want "$t" || return 0
  ran=$((ran + 1))
  timeout 900 "$@" > "$OUT/$t.log" 2>&1; local rc=$?
  printf '%-22s exit %-3s %s\n' "$t" "$rc" "$(summary "$OUT/$t.log")"
  # The failed checks first: a long suite's tail alone can miss them.
  if [[ $rc -ne 0 ]]; then failed+=("$t"); grep -a -A2 '✗' "$OUT/$t.log" | head -40 | sed 's/^/    /'; tail -40 "$OUT/$t.log" | sed 's/^/    /'; fi
}

echo "── self-starting suites"
for t in credentials vuln-apps vuln-distro app-lifecycle security-features presets automation-permissions device-read security-audit-0183 monitoring integration integration-r3 dashboard diagnostics-catalog diagnostics-palette system-inventory device-list endpoint-visibility device-views dynamic-groups add-device auto-updates group-policies event-log-search event-log-collection reports script-library linux-agent macos-agent enrol-stepup search metric-history retention presence-cache ai-timeline ai-psa local-ai email chat tray chat-attachments polish auto-snapshots agent-health agent-auto-update dual-agent software-browse confirm-policy sso-identity alert-tickets alert-quality alert-quality-rules warranty warranty-vendors backups backup-setup adoption msa-grants msa-readiness msa-managed msa-sessions remote-access remote-health launcher-report rotate-after-use host-security mdm security-audit-0185 mdm-setup mdm-android nav-prefs authz-matrix onboarding patch-references security-findings security-scores security-center security-exceptions vulnerabilities security-policies security-authority public-api-limits security-public-api security-reports security-webhooks security-alerts security-webhook-events report-exports report-workflows report-drilldowns-health security-kev-events kev-exposure-prompt security-retention security-chain-retention security-certificates security-device-control security-av-products security-score-weights security-policy-lifecycle security-policy-rollout vuln-sentry security-requests security-audit-0189 fleet-aggregates period-summary fleet-large alert-frequency-sql capabilities-pauses remediation-retention remediation-act cs-security-share security-audit-0186 ticket-subject-links remediation-webhooks credential-release route-access panel-upgrade apikey-identity invite-accept mfa-enrol username-sign-in username-upgrade work-queue queue-ring-gate logo-upload-only rotation-queue script-high-risk revocation-rotation msa-revocation msa-policy-narrowing session-authz-timing isolation-review standard-agent-undeliverable rotation-alerts disk-forecast os-support network-monitors route-object-scope linux-updates session-recording linux-maintenance device-duplicates inventory-snapshots inventory-peer period-summary-peer connect connect-sync connect-directory connect-sync-soak connect-audit connect-tickets collaboration user-deferral support-invitations device-secret-rotation; do run "$t" node "scripts/e2e-$t.mjs"; done
# shellcheck disable=SC2043 # one suite on its own line; §194 reads this loop as written
for t in standard-agent-read-only; do run "$t" node "scripts/e2e-$t.mjs"; done
for t in blackouts kb-holds containment approved-action staged-patching maintenance-actions patch-policies r05-races patch-assignment software-deploy software-catalog curated-catalog third-party-patching signed-updates third-party-signed-policy ticket-workflow agent-upgrade auto-migration service-process task-progress restart-windows action-retry; do
  if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]]; then run "$t" node "scripts/e2e-$t.mjs"
  else skip "$t" 'RELEASE_BIN / ACTION_SIM not set'; fi
done
# Automatic remediation (0.266, §269): the monitoring sweep drives a failing monitor through a remediation rule, the signer and the agent's real verifier and executor (simulated service manager) until the monitor clears.
if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]]; then run auto-remediation node scripts/e2e-auto-remediation.mjs
else skip auto-remediation 'RELEASE_BIN / ACTION_SIM not set'; fi
# Removing the agent from the console (0.250, §251): the simulator's removal over real directories, with its last report.
if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]]; then run agent-removal-console node scripts/e2e-agent-removal-console.mjs
else skip agent-removal-console 'RELEASE_BIN / ACTION_SIM not set'; fi
# Uninstalling an installed update (0.252, §253): the agent's decision code over a simulated servicing stack.
if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]]; then run update-uninstall node scripts/e2e-update-uninstall.mjs
else skip update-uninstall 'RELEASE_BIN / ACTION_SIM not set'; fi
# 0.267 (§270): removable storage through the approved action, the agent's decision code in rem0te-action-sim.
if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]]; then run removable-storage node scripts/e2e-removable-storage.mjs
else skip removable-storage 'RELEASE_BIN / ACTION_SIM not set'; fi
# Application control (0.269, §272): AppLocker through the approved actions, the agent's decision code over a simulated policy store.
if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]]; then run app-control node scripts/e2e-app-control.mjs
else skip app-control 'RELEASE_BIN / ACTION_SIM not set'; fi
# Headless Linux enrolment and the Linux management worker (0.256, §258): the worker's own poll loop and verifier (the simulator's linux-worker mode) against the real API and signer.
if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]]; then run linux-worker node scripts/e2e-linux-worker.mjs
else skip linux-worker 'RELEASE_BIN / ACTION_SIM not set'; fi
# The Linux worker's signed self-update (0.308, §312): asked by the portal, installed from the signed chain, committed after its first poll (the simulator's -update-root). Port 5401.
if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]]; then run linux-worker-update node scripts/e2e-linux-worker-update.mjs
else skip linux-worker-update 'RELEASE_BIN / ACTION_SIM not set'; fi
# The macOS management worker (0.310): its poll and signed self-update, the simulator's linux-worker -platform macos mode.
if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]]; then run macos-worker node scripts/e2e-macos-worker.mjs
else skip macos-worker 'RELEASE_BIN / ACTION_SIM not set'; fi
# Offline recovery (0.288, ClientSt0r feature 18, §295): the worker's result resend loop through a relay that drops the network, exactly once and in order; and the signed agent's offline metric buffer (the simulator's metric-buffer mode) through the real heartbeat. Ports 4851-4853.
if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]]; then run offline-recovery node scripts/e2e-offline-recovery.mjs
else skip offline-recovery 'RELEASE_BIN / ACTION_SIM not set'; fi
# The Linux worker's package actions (0.259, §261): preview, approval, install, verify, transaction_changed, cross-customer and duplicate refusals, the worker's real package code over transcribed fixtures (the simulator's -pkg-fixture).
if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]]; then run linux-packages node scripts/e2e-linux-packages.mjs
else skip linux-packages 'RELEASE_BIN / ACTION_SIM not set'; fi
# Linux reboots, service restarts and rings (0.261, §263): the worker's own code with a simulated computer.
if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]]; then run linux-reboot node scripts/e2e-linux-reboot.mjs
else skip linux-reboot 'RELEASE_BIN / ACTION_SIM not set'; fi
# Local administrator passwords (0.268, §271): policy, rotation with escrow, audited reveal and the schedule's rotation after it, the agent's own code over a simulated computer.
if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]]; then run local-admin node scripts/e2e-local-admin.mjs
else skip local-admin 'RELEASE_BIN / ACTION_SIM not set'; fi
# Proxmox VE (0.275, §278–§280): discovery, rolling node maintenance and LXC Method B, the worker's own code over transcribed pvesh/pvecm/ha-manager/ceph fixtures (the simulator's -pve-fixture).
if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]]; then run proxmox node scripts/e2e-proxmox.mjs
else skip proxmox 'RELEASE_BIN / ACTION_SIM not set'; fi
# The Linux patching overview, report and notices (0.277, §283, §284): its own API (port 4936) and a loopback SMTP sink (4937).
run linux-overview node scripts/e2e-linux-overview.mjs
# The verified Linux and macOS install (0.204, §197): a repository signed by the release tool, its own API (port 4887), the bootstrap under dash, bash and BusyBox sh.
if [[ -n "${RELEASE_BIN:-}" ]]; then run posix-verified-install node scripts/e2e-posix-verified-install.mjs
else skip posix-verified-install 'RELEASE_BIN not set'; fi
# The verified Windows first install (0.209, §204): a repository signed by the release tool, its own API (port 4902), the bootstrap under pwsh.
if [[ -n "${RELEASE_BIN:-}" ]] && { [[ -n "${PWSH:-}" ]] || command -v pwsh >/dev/null; }; then run windows-verified-install node scripts/e2e-windows-verified-install.mjs
else skip windows-verified-install 'RELEASE_BIN / pwsh not available'; fi
# Signed policy expiry (0.188, §178): the 90-day default, the never-expires exception, reviews, reminders, R05 races.
if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]]; then run policy-expiry node scripts/e2e-policy-expiry.mjs
else skip policy-expiry 'RELEASE_BIN / ACTION_SIM not set'; fi
# Script runs (0.34) also need real PowerShell: PowerShell 7 (pwsh) runs the
# script under the agent's decision code. PWSH, or pwsh on PATH (the CI image has it).
if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]] && { [[ -n "${PWSH:-}" ]] || command -v pwsh >/dev/null; }; then run script-run node scripts/e2e-script-run.mjs
else skip script-run 'RELEASE_BIN / ACTION_SIM / pwsh not available'; fi
# Signed revocation (0.36) runs scripts under the agent too, so it needs the same three.
if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]] && { [[ -n "${PWSH:-}" ]] || command -v pwsh >/dev/null; }; then run revocation node scripts/e2e-revocation.mjs
else skip revocation 'RELEASE_BIN / ACTION_SIM / pwsh not available'; fi
# Automation schedules (0.58) run a library script and a catalog package on a schedule, under the agent: the same three.
if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]] && { [[ -n "${PWSH:-}" ]] || command -v pwsh >/dev/null; }; then run automation-schedule node scripts/e2e-automation-schedule.mjs
else skip automation-schedule 'RELEASE_BIN / ACTION_SIM / pwsh not available'; fi
# Restart windows (0.60): business, group and computer windows, each restart a signed plan the sim decides. No pwsh.
if [[ -n "${RELEASE_BIN:-}" && -n "${ACTION_SIM:-}" ]]; then run restart-window-settings node scripts/e2e-restart-window-settings.mjs
else skip restart-window-settings 'RELEASE_BIN / ACTION_SIM not available'; fi

# The background terminal (0.77) drives the agent's real remote worker (REMOTE_SIM, built from tools/windows-installer/cmd/rem0te-remote-sim).
if [[ -n "${REMOTE_SIM:-}" ]]; then run terminal node scripts/e2e-terminal.mjs
else skip terminal 'REMOTE_SIM not set'; fi
# File transfer (0.78) drives the same worker, with -files-root a temporary directory.
if [[ -n "${REMOTE_SIM:-}" ]]; then run files node scripts/e2e-files.mjs
else skip files 'REMOTE_SIM not set'; fi
# The own Apple MDM (0.84) enrolls mdmb (github.com/jessepeterson/mdmb, a
# simulated iPhone) through a scratch step-ca, and pushes to a loopback HTTP/2
# APNs stub. CI builds mdmb at a pinned commit and downloads step-ca at a
# pinned SHA-256. Not a real device, not real APNs.
if [[ -n "${MDMB_BIN:-}" && -n "${STEP_CA_BIN:-}" ]] && command -v openssl >/dev/null; then run mdm-apple node scripts/e2e-mdm-apple.mjs
else skip mdm-apple 'MDMB_BIN / STEP_CA_BIN / openssl not available'; fi

# The tray's chat page through Caddy (0.190): a real Caddy on loopback with the
# shipped and installer Caddyfiles sends /assist/* straight to the API. CI
# downloads Caddy 2.11.9 at a pinned SHA-512.
if [[ -n "${CADDY_BIN:-}" && -x "${CADDY_BIN:-}" ]]; then run assist-caddy node scripts/e2e-assist-caddy.mjs
else skip assist-caddy 'CADDY_BIN not set'; fi

# Signed releases on one host (0.37) run deploy/release/ in a temporary prefix
# and build the agent with Go themselves: they need Go (GO, go on PATH, or
# /usr/local/go/bin/go), not RELEASE_BIN.
if [[ -n "${GO:-}" && -x "${GO:-}" ]] || command -v go >/dev/null || [[ -x /usr/local/go/bin/go ]]; then run signed-release node scripts/e2e-signed-release.mjs
else skip signed-release 'Go not available'; fi

echo "── suites against a scratch API (one API per suite: the login throttle is per process)"
PORT="${E2E_API_PORT:-3101}"
export API_BASE="http://127.0.0.1:$PORT/api/v1" FRONTEND_URL="http://scratch.example.com:3100"
for t in smoke full business-access offboarding public-api public-address rollouts security-audit session-mutations support-requests sso-passkeys candidate-password strict-booleans secreg; do
  want "$t" || continue
  if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then echo "port $PORT is busy" >&2; exit 1; fi
  # Empty the log before the API starts. The `>` below runs in the background
  # job, so the readiness grep can read the file before it is truncated; with
  # an E2E_OUT left over from an earlier run it then finds that run's
  # "listening on" and starts the suite before this API listens (0.36: full and
  # offboarding failed "fetch failed" this way on a re-run).
  : > "$OUT/api-$t.log"
  env PORT="$PORT" HBBS_PRESENCE_HOST=127.0.0.2 OIDC_ALLOW_INSECURE_LOOPBACK=true PUBLIC_API_URL="http://scratch.example.com:$PORT" \
    JWT_SECRET="$(openssl rand -hex 32)" LAUNCHER_TOKEN_SECRET="$(openssl rand -hex 32)" MONITOR_SWEEP=off NETWORK_MONITOR_SWEEP=off CLIENT_UPDATE_SWEEP=off PATCH_POLICY_SWEEP=off METRIC_SWEEP=off RETENTION_SWEEP=off REPORT_SCHEDULE_SWEEP=off CHAT_RETENTION_SWEEP=off TRAY_SWEEP=off SCRIPT_OUTPUT_SWEEP=off AUTO_MIGRATION_SWEEP=off WINGET_INDEX_SWEEP=off INTEGRATION_REQUEST_SWEEP=off WARRANTY_SWEEP=off AUTOMATION_SWEEP=off RESTART_WINDOW_SWEEP=off ACTION_RETRY_SWEEP=off SECURITY_WEBHOOK_SWEEP=off SSO_SESSION_SWEEP=off SECURITY_POLICY_SWEEP=off ROTATE_AFTER_USE_SWEEP=off BACKUP_SYNC_SWEEP=off SECURITY_SWEEP=off SCORE_SWEEP=off VULN_FEED_SWEEP=off TERMINAL_SWEEP=off MDM_SWEEP=off \
    VERSION_FILE="$ROOT/version.json" node dist/main.js > "$OUT/api-$t.log" 2>&1 &
  pid=$!
  for _ in $(seq 1 180); do grep -q "listening on" "$OUT/api-$t.log" 2>/dev/null && break; sleep 1; done
  if [[ "$t" == secreg ]]; then run "$t" node scripts/security-regression.mjs; else run "$t" node "scripts/e2e-$t.mjs"; fi
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
done

echo
if [[ -n "${E2E_ONLY:-}" && $ran -eq 0 && ${#skipped[@]} -eq 0 ]]; then echo "E2E_ONLY=$E2E_ONLY matched no suite this script runs" >&2; exit 1; fi
if [[ ${#failed[@]} -gt 0 ]]; then echo "FAILED: ${failed[*]}"; exit 1; fi
if [[ ${#skipped[@]} -gt 0 && "${E2E_ALLOW_SKIP:-}" != 1 ]]; then echo "SKIPPED (not allowed): ${skipped[*]}"; exit 1; fi
echo "All e2e suites passed${skipped:+ (skipped: ${skipped[*]})}"
