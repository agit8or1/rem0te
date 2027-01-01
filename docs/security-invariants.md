# Security invariants

Maintainer and agent reference: what `node scripts/check-security-invariants.mjs`
checks, section by section (§13 onwards), and why. CI runs the script on every
push and pull request, and the script reads the paragraphs below by their
`§n (0.x)` opening, so a release that adds or changes an invariant changes its
paragraph here in the same commit.

Until 0.194.1 this text was the *Security invariants* section of `CLAUDE.md`.
It moved here because `CLAUDE.md` is loaded into every agent session, and these
~370k characters were over 90% of it. `CLAUDE.md` keeps the command, the first
review's checks and the rules that apply to every session; this page is the
detail. A `§n` named anywhere in the repository refers to a section of this
page.

This page is not in the in-app docs bundle (`NOT_IN_APP` in
`apps/web/scripts/gen-docs-bundle.mjs`).

## The sections

The 0.18.22 review added four more: sudoers naming only the root-owned
wrappers in `deploy/sbin`, never `fail2ban-client` or `dpkg`; no first-sight
binding of a device secret on heartbeat; claim tokens consumed conditionally;
and device-reported names reduced to an inert charset before they reach the
Connect `.cmd`. Its behavioural proof is `apps/api/scripts/e2e-security-audit.mjs`.
It writes fixtures, so run it against a scratch API and database
(`API_BASE=http://127.0.0.1:3101/api/v1`), never port 3001.

0.26.0 added §14 for approved actions: the approval signer loads no Nest,
Prisma or portal module and the portal never imports it or loads its key; there
is no approve route; the agent catalog is closed (originally Spooler-only;
see 0.32 below) and journals before it executes; and no DTO array of objects lacks `@Type(() => Object)` —
class-transformer's implicit conversion silently turns those into `[[]]`, which
is how command-result events went missing in production. The signer is its own
install (`apps/api/scripts/build-approval-signer.mjs`), never run from the
portal's `dist`. Its behavioural proof is `apps/api/scripts/e2e-approved-action.mjs`
(needs `RELEASE_BIN` and `ACTION_SIM` built from `tools/windows-installer`).
Changed in 0.304.0 at the owner's decision of 2026-12-27
(pm.linux-schedule-signer-window): §14's signer import list adds
`actions/linux-schedule-doc.ts` and the pure `linux-maintenance/schedule.ts`
it reads windows with (zod, `node:crypto`, patch-policy's clock); both are on
`build-approval-signer.mjs`'s ALLOWED list. The signer is given no hold but
the signed excluded weekdays.
Changed in 0.317.0 at the owner's decisions of 2026-12-28 and 2026-12-29
(pm.third-party-signed-policy, §328): §14's signer import list adds
`actions/third-party-policy-doc.ts`, the shared `rem0te-third-party-policy/1`
document and the curated version feed's schema (zod, `node:crypto`, the
catalog and patch-policy's windows and expiry); it is on
`build-approval-signer.mjs`'s ALLOWED list. The signer's own TUF verifier
(`approval-signer/tuf.ts`) imports `node:crypto` only.

0.27.0 added §15 for staged patching: the agent's update params are closed
(`updates` + `reboot`, which from 0.34 is exactly `"never"` or
`"if_required_in_window"`, + an optional narrowing `allow`), its update risk is
always high, `wua.ps1` has no restart, `AcceptEula`, `Invoke-Expression` or download-and-run, the agent
checks other update managers before installing, the patching API has no
approve route, the canary gate requires *effective* (for a canary rollout;
0.62's all-at-once rollouts have no canary, §75), and updates cannot be
requested one computer at a time (`ACTION_NOT_DIRECT`). §14's agent-catalog
check now expects exactly the two actions. Its behavioural proof is
`apps/api/scripts/e2e-staged-patching.mjs` (same `RELEASE_BIN` / `ACTION_SIM`;
the sim takes `-wua` / `-registry` fixture files). An `ActionJob` is now one
signed plan with an `ActionTarget` row per computer; `endpointId` on the job is
only the first target, so per-computer state lives on the target.

0.42 widened §15's classification allowlist to exactly six classes, the same
GUIDs on the agent (`patch.Installable`) and in the portal (`CLASSIFICATIONS`):
Security, Critical, Update Rollups, Updates, Drivers and Definition Updates.
Upgrades, Feature Packs, Service Packs and Tools stay out, and §15 fails if
any of them reaches either list. `UserInput` refuses an update except in the
one tolerated class, Drivers (`UserInputTolerated` / `USER_INPUT_TOLERATED`,
exactly that one on both sides); `BrowseOnly` and an un-accepted EULA still
refuse every class. A patch policy may name the new classes but the UI never
ticks Drivers by default. An agent older than 0.42 refuses them
(`excluded_classification`), and the UI says to update the agent.

0.32 widened §14's catalog checks to an exact, ordered list of six actions —
the Spooler start, update install, and four maintenance actions
(`windows.service.restart`, `windows.reboot.schedule`, `windows.reboot.cancel`,
`windows.logs.collect`) — the same on the agent and in the portal. Every agent
entry's `ParamsOK` must be one of the known closed forms; the service restart's
allowlist (`RestartableServices` / `RESTARTABLE_SERVICES`) must agree on both
sides, pass the charset check first and hold no security or core service; the
restart delay floor is 5 minutes on both sides; every maintenance action is
`high` risk and the restart (and a RustDesk restart) waits for no open session,
"cannot tell" counting as open; an action's `Precheck` runs after the signed
pause and before the *executing* journal entry; the agent's action package runs
no process and the Windows side only `shutdown.exe` / `wevtutil.exe` from
System32; and the maintenance actions are not offered to ClientSt0r
(`integration: false`). Its behavioural proof is
`apps/api/scripts/e2e-maintenance-actions.mjs` (port 3251, same `RELEASE_BIN` /
`ACTION_SIM`; the sim takes `-sessions`, `-stop-fails`, `-events-dir`,
`-rustdesk-logs`). Adding an action, or a service to the allowlist, is a new
agent release and a review: change the invariant's list in the same commit.

**0.192 reverses the RustDesk restart's session rule for one signed form, at
the owner's request** ("We need a way to kill a 'locked' privacy session"), as
§67 did for the scheduled restart. RustDesk refuses every new connection while
any session holds privacy mode, so a technician locked out by their own
session elsewhere had no way back in. *Unlock remote desktop* is
`windows.service.restart@1` with exactly `{ service: "RustDesk",
ignoreRemoteSession: true }`:

- **Closed, the same on both sides.** The flag is present only when exactly
  `true` and only beside `RustDesk` (`UnlockService` / `RestartUnlocks` on the
  agent, `UNLOCK_SERVICE` and the zod union in `catalog.ts`, which the signer
  loads). Any other service, value or extra key is `params_not_allowed`.
- **Only it skips the session check.** `restartPrecheck` returns nil for the
  unlock form and asks `sessionCheck` for every other RustDesk restart, "cannot
  tell" still counting as open. The agent records `sessionOverride` and how
  many sessions it ended.
- **Nothing else is relaxed.** It stays high risk, one computer, never
  ClientSt0r, signed and approved like any restart, under the `actions` pause.
- **Old agents.** An agent before 0.192.0 would refuse the plan, so the portal
  refuses it first (`409 UNLOCK_NEEDS_NEWER_AGENT`). Publish the agent before
  relying on it.
- **The console** offers it beside the remote health card and in Tools, only
  where the Tools rule opens it, and asks with `useConfirm()` first.

Proof: `e2e-maintenance-actions.mjs` (its unlock section), unit
`unit-unlock-remote-desktop.mjs` (in CI) and the Go
`TestRustdeskUnlockIgnoresTheSession` / `TestRustdeskUnlockClosedForm`;
browser: `e2e-ui.mjs` (`unlockRemoteDesktopUi`). **It has never run on real
Windows.**

0.28.0 added §16 for containment and evidence: the signer has no HTTP route
that lifts a pause, lifting a portal pause needs `assertFresh`, the
customer-suspension and SAME_PERSON rules hold, every write path consults
containment (evaluateAction, evaluateLaunch, forHeartbeat, heartbeat update
flags and rollout dispatch, Quick Connect admission, integration submit and
worker, and from 0.158 the revision 3 intake and request-event delivery,
§150), the agent checks the signed pause before journaling *executing*, an
unreadable listed pause fails closed, the audit trigger is in migration 0027,
and `/healthz` gives no detail without `HEALTH_TOKEN`. Its behavioural proof is
`apps/api/scripts/e2e-containment.mjs` (same `RELEASE_BIN` / `ACTION_SIM`; the
sim takes `-pause`).

0.29.0 added §17 for monitoring: the agent's monitor block only reads
(`Get-Service`, `Get-WinEvent`) and checks every service name and log against
a charset before using it, the server keeps only the services and event keys
it asked about, event monitors must name ids, levels or a provider, the
monitor report needs the device secret and only an authenticated heartbeat is
handed monitor queries, monitoring never sets or lifts containment, changing
who is notified needs `assertFresh`, business destinations are public HTTPS
hosts, one open alert per problem is a partial unique index, and linking a
ClientSt0r ticket grants nothing. §18 checks that every capture script refuses
https and ports 3000/443, and that `screenshots.mjs` refuses any database but
`reboot_remote_docs`. Unit proof: `apps/api/scripts/unit-monitoring.mjs` (set
`PWSH` to also run the agent's monitor block under pwsh against stubs).
Behavioural proof: `apps/api/scripts/e2e-monitoring.mjs` — it refuses a
database that already has global monitors or a global notification policy,
because the sweep acts on everything in it.

0.34 added thirteen sections, §33 to §45, one per part of the release.

§32 (0.33) is the standard macOS agent: §24's rules plus macOS's own (no
`softwareupdate`, `launchctl`, `defaults write`; runs from `/Library/Rem0te`
with the system PATH).
Changed in 0.310.2 at the owner's decision of 2026-12-28: the installer's
`--worker` (root only) also installs the signed
macOS management worker, only with the SHA-256 the signed targets give, at
`/Library/Rem0te/rem0te-macos-worker` under the `com.rem0te.worker`
LaunchDaemon (root, KeepAlive, fixed paths); `--uninstall` removes it. The
release signs `macos/<arch>/rem0te-macos-worker` with the root built in.
The agent itself is unchanged. **No real Mac has run the worker.**

§33 is data retention. The retention sweep names no audit table (`ActivityLog`,
`AuditCheckpoint`, `AuditChainState`); its one audit entry per pass is an
insert. It deletes or trims only in seventeen allow-listed tables (nine until
0.139 added the four security history tables, §131, thirteen until 0.144
added the three chained security histories, §136, and sixteen until 0.152
added the dismissed remediation requests, §144). Every statement names
the finished states and keeps the newest command and diagnostic, is bounded,
and runs through the batch loop. `RETENTION_SWEEP=off` stops it and is
exported by `scripts/run-e2e.sh`. `GET /admin/retention` is one Platform Admin
read with no way to run or change the sweep. Behavioural proof:
`apps/api/scripts/e2e-retention.mjs` (port 3411); unit: `unit-retention.mjs`.

§34 is API keys and device-group membership. Creating *any* API key needs
`assertFresh`, after scope and validation and before the write, naming its
catalog key `apikey.create` (§62; until 0.49 it was not configurable). Keys are immutable: there are list, create and revoke routes
only, and nothing widens a key's scopes or clears `revokedAt`. Membership is
the `EndpointGroupMember` table (`Endpoint.endpointGroupId` is gone). Two 0049
triggers enforce the business rule: a cross-business insert is refused, and a
computer that changes business or tenant leaves the old business's groups.
Behavioural proof: `e2e-enrol-stepup.mjs` and `e2e-device-views.mjs`. From
0.161 a key, once made, is a machine principal and never its creator (§152).

0.121 throttles the public API per key. The global guard is
`KeyAwareThrottlerGuard`, a `ThrottlerGuard` with both named throttlers
unchanged. It counts a `@ThrottleByApiKey()` controller (only
`PublicApiController`) by the key's record id, looked up by its SHA-256.
Anything without a known key is counted by address. The bearer is never the
tracker and is never logged. `docs/contracts/public-api/openapi.json` is
generated from the compiled controller by `gen-public-openapi.mjs`, whose
`--check` runs in CI. Proof: `e2e-public-api-limits.mjs` (port 4151);
unit: `unit-public-api-limits.mjs`.

§35 is rule-based device groups. A rule group's members are computed on every
read as the rule AND the group's business AND `scopedWhere`, through the
device list's own `parseListFilters` / `filterConds`. A rule's values reach SQL
only as bound parameters. Nothing adds a computer to a rule group: not bulk,
an enrolment token, the claim, endpoint creation, or a direct insert (0053
trigger). A group's kind never changes. A rule on alerts is not evaluated for a
reader without `monitoring:alerts`. Bulk on a group (`targetGroupId`) resolves
the members as the caller at request time, refuses more than 200, then takes
the ordinary per-computer path. Behavioural proof: `e2e-dynamic-groups.mjs`
(port 3481); unit: `unit-dynamic-groups.mjs`.

§36 is the hbbs peer snapshot. `rustdeskRegistered` is answered from one shared
read of hbbs's peer table, and its window is the only staleness allowed. The
window is clamped to 30 s and measured from when the read started; a clock
that went backwards is stale. A failed read answers `null` and discards the
older snapshot. Digit IDs only, in the SQL and in the parser. Nothing else on
the heartbeat path spawns `sqlite3`. Behavioural proof:
`e2e-presence-cache.mjs` (port 3403, a counting `sqlite3` wrapper); unit:
`unit-hbbs-peer-snapshot.mjs`.

§37 is the update restart rule. Under `if_required_in_window` the agent
restarts only after something was installed and Windows reports a restart
required. It goes only through `scheduleWarnedRestart`, the one
`Maint.ScheduleRestart` call that `windows.reboot.schedule` also uses, with the
same fixed message. There is a fixed 15-minute warning (the same constant on
both sides). The window check runs first, then `sessionCheck` ("cannot tell"
counts as open). Anything else is `restart_deferred`, never a restart outside
the signed window. Every way to ask for an install defaults to `never`. The
signer refuses a plan asking for more than its policy (`rebootWithin` →
`reboot_not_allowed`). The database CHECKs `PatchDeployment.reboot`. The portal
keeps a `restart` report only from a plan whose rule allowed one. The UI and
`docs/staged-patching.md` say it has not run on real Windows. The portal asks
for a patch scan due just after the restart (`patchScanRequestedAt` may be in
the future; `patchScanDue` waits for it), so the canary gate opens only on a
post-restart scan. Behavioural proof: `e2e-staged-patching.mjs`
(`rem0te-action-sim -fire-restart` is the restart happening, `-clock-offset`
moves the agent's clock, `-sessions` opens a session) and
`e2e-patch-policies.mjs`.

§38 is agent-signed results. A patch policy's later ring opens only on results
and scans the computers signed with their own Ed25519 key. Two approvers
bound that key to the computer in the policy, and the signer pinned it
write-once in `device-keys/`; only the operator CLI's `device-key forget`
removes one. The statement prefixes live in one file (`actions/device-result.ts`),
which signs nothing. The signer verifies every previous-ring statement under
the *policy's* key, never the key a statement names, before `evaluateRingGate`,
and the gate reads only signed facts. A missing signature only counts against a
ring. The portal relays signatures as received, and a policy whose gating
computers have no key is refused (`RESULT_KEY_MISSING`); from 0.50 a
company-wide revision puts keyless computers only in its last ring (§63). The agent signs every
final result in one place (`final()`), with the verifier's prefixes; the
result-status table (`RESULT_STATUS`) is shared by the portal and the signer.
Behavioural proof: `e2e-patch-policies.mjs` (five forged canary successes
refused); unit: `unit-patch-policy.mjs`, `unit-approval-signer.mjs`. From
0.62 all of this holds for a canary policy only: an all-at-once policy (§75)
has no ring that opens another, so it needs no result key and the signer
refuses any evidence offered for it.

§39 is `windows.script.run@1`. There is no run without an APPROVED library
version and an ACTIVE entry on the approval signer's *own* allowlist. Only two
passkey approvals on the signer's origin make an entry ACTIVE. The portal can
propose, read and revoke, never write. Revocation is by content hash and
write-once, and the store's only deletion is the device-pin removal above.
The typed argument schema is checked by the portal, the signer and the agent,
with identical charsets. The agent runs one constant command line with a fixed
wrapper and never builds one from the plan. Output is redacted on the computer
and again by the portal, stored apart and pruned after 90 days
(`SCRIPT_OUTPUT_SWEEP=off` stops that). Behavioural proof:
`apps/api/scripts/e2e-script-run.mjs`. It needs `RELEASE_BIN`, `ACTION_SIM` and
PowerShell 7 (`PWSH`, or `pwsh` on PATH); the sim takes `-script`, `-pwsh`,
`-script-minute`. Unit: `unit-script-run.mjs`. Changed in 0.309.1 at the
owner's decision of 2026-12-28: `linux.script.run@1` (§313a) is held to the same
allowlist, at admission and at signing (`isScriptRunAction`).

§40 is software deployment (`windows.software.install@1` / `uninstall@1`). The
five closed parameters use the same charsets on the agent and in the portal; a
package id can never start with `-`. `internal/winget` is the only exec site:
an argument array, no shell, no override or hash-skipping flag, download and
uninstall always `--exact --source winget --scope machine`. The agent hashes
the downloaded installer and refuses a mismatch before installing; from 0.184
(§174) the install is `install --manifest` of that verified manifest, so
winget refuses any other bytes, and the agent only ever switches
`LocalManifestFiles` (back off afterwards). It refuses
`managed_elsewhere` before asking winget anything. The portal makes plans only
through `createPlan`. Catalog writes need `assertFresh`. There is no upload,
approve or sign route. Canary of one, rings of at most 25. The manifest fetch
is bounded, with a loopback-only `WINGET_MANIFEST_BASE`. Behavioural proof:
`e2e-software-deploy.mjs` (ports 3461–3464, same `RELEASE_BIN` / `ACTION_SIM`;
the sim takes `-winget STATE.json` and `-winget-timeout`); unit:
`unit-software.mjs`.

With §39, §40, §59 and §61, §14's exact, ordered catalog list is twelve
actions: the six through 0.32, then `windows.script.run`,
`windows.software.install`, `windows.software.uninstall`, (0.41)
`windows.software.remove`, and (0.45) `windows.service.control` and
`windows.process.stop`. It is the same on the agent and in the portal, with
`scriptParamsOK`, `softwareParamsOK`, `removeParamsOK`, `serviceControlParamsOK`
and `processStopParamsOK` among the closed forms and ten `integration: false`
entries. From 0.79 every entry also declares its rollback and whether it is
safe to repeat, the same on both sides (§89).

§41 (0.48, reversing 0.34's "AI without a provider key" at the owner's
request) is AI providers and PSA tickets. Provider endpoints, key headers and
names appear only in `apps/api/src/ai/`, and no provider SDK is a dependency.
The one call site is `ai/client.ts`, through `common/safe-https.ts`'s
`safePost`: a public DNS name, resolved and judged on every call, connected to
the checked address with SNI, certificates verified, redirects refused, 60 s
and a size cap; plain http only to 127.0.0.1 under `NODE_ENV=test`
(`testLoopbackAllowed`, which is the only way `AI_TEST_BASE_URL` is read).
From 0.263 a base URL whose exact scheme, host and port a Platform Admin
listed as a local AI endpoint goes through `common/safe-listed.ts`'s
`safeListedPost` instead, under §266's narrower rule (metadata, link-local and
unspecified never, every resolved address one the entry lists, connected to
the checked address); one that is not listed obeys this rule unchanged. The
key is AES-256-GCM (`common/secret-box.ts`, purpose `rem0te-ai-key-v1`), is in
no response, audit row or log line (nothing in `ai/` logs), and only its last
four characters are kept in the clear; a changed provider, base URL or auth
style drops it. Setting it is Platform Admin (class guard) with `assertFresh`
naming `ai.settings` (§62). Every prompt is the fixed system prompt plus a payload built by
`eventPayload` / `alertPayload` through `redactForAi` (which ends in
`redactForPeer`) from the server's own copy of the entry: the browser names an
entry with a strict source object and cannot supply text. Scope, then the
entry's capability (`computers:event_logs` / `monitoring:alerts`), before
anything is read; `AI_ASKED` is written with `logOrFail` before the request
leaves; audit meta never carries text; a per-user budget sits on top of the
route limit. PSA tickets need the same plus `tickets:create`, the budget and
no `notifications` pause before the send; their audit carries ids, the kind
and the reference, never the subject, note or body. Connector writes need
`assertFresh` naming `psa.connector` (§62). The webhook URL obeys the same typed-destination
rule, its secret is sealed, kept only for the same URL and never shown (only
the host is shown or audited). Email-to-ticket goes only to a confirmed
recipient of the connector's own scope, through `EmailService`. The ClientSt0r
connector is offered only when the peer's signed capabilities list
`ticket_create_request_v1` (proposed, §5C). 0070 CHECKs the provider, kind and
scope. A native PSA connector is one file in `apps/api/src/psa/connectors/`
implementing `PsaDriver`, plus `KINDS` and 0070's CHECK. The ClientSt0r
device-timeline summary keeps its 0.34 checks: it goes only `timeline.service
→ timeline.client → signer.signedPost(peer, 'inference')`, only when the
peer's signed capabilities list `device_timeline_v1`, after capabilities and
containment, audited before it leaves without text, from a snapshot with no
name, hostname, address, business, site, tag, author or RustDesk field, every
free-text field through `redactForPeer`. From 0.158 a revision 3 diagnostic
result goes through `redactForPeer` too, string by string, before it is bounded
and signed (§150). Behavioural proof: `e2e-ai-psa.mjs`
(ports 3751–3754, loopback stubs for the provider, the webhook and SMTP) and
`e2e-ai-timeline.mjs`; unit: `unit-ai-psa.mjs` and `unit-ai-timeline.mjs`.
**No real provider or PSA has been called from this server.** Never point a
test at one.

§42 is outbound email. The relay is Platform Admin only and saved with
`assertFresh`. Its host is a public DNS name, checked on save and resolved and
checked on every send, and the connection is made to the checked address (SSRF
and DNS rebinding). Plaintext goes only to loopback, certificates are verified,
STARTTLS is required, and nodemailer gets no file or URL access. Mail goes only
to mailbox-confirmed recipients of the policy's or schedule's own scope; the
token is consumed conditionally and there is no GET verify route. The relay
password appears in no audit row, view, log or error code, and moving the relay
drops it. A `notifications` pause stops every send. A scheduled report period
is claimed (unique) before it is sent, and the owner is rebuilt from the
database before the export. `REPORT_SCHEDULE_SWEEP=off` stops the sweep and is
exported by `run-e2e.sh`. Behavioural proof: `e2e-email.mjs` (ports
3491–3493, an SMTP server in the test); unit: `unit-email.mjs`.

§43 is agent upgrade from the console. A per-computer migration to the signed
agent never writes the update-trust mode. In *Signed only* it is refused, held
and served nothing. The served script pins the digest of
`windows/rem0te-agent.exe` in the signed targets, and is served only for an
open nonce handed to that computer's own authenticated heartbeat. A request
needs `computers:edit` and `assertFresh`, single or bulk, and is recorded only
with its audit entry. §29's bulk list is six actions (`agent.update`,
`agent.migrate` added). Behavioural proof: `e2e-agent-upgrade.mjs` (with
`RELEASE_BIN`); unit: `unit-agent-migration.mjs`.

§44 is the browser UI suite, `apps/web/scripts/e2e-ui.mjs`. It refuses ports
3000, 3001, 443, 4000 and 4001 and https before starting anything. It refuses a
database not named `test` or `scratch` before Prisma loads. It writes only to
its temporary copy of the standalone build, and stops if the build's baked-in
API destination (on this host, production's 3001) survives the patch. Its API
runs with every sweep off (eleven switches in 0.35, found from the API source;
`TRAY_SWEEP` and `AGENT_AUTO_UPDATE` joined them in 0.36).
§18 covers it too. CI runs it as the `UI suite (browser)` step of the `e2e`
job.

§45 is chat with the person at a computer. Every portal route names its
capability (`computers:view` to read, `support:chat` to start, write and end)
and reaches the computer through the visibility rule AND-ed with the id;
starting and sending consult the `remote` containment pause, whose label is
now "remote connections and chat". The two device routes need the device
secret (`authenticateDevice` / `secretMatches`), and the heartbeat offers chat
only to an authenticated signed agent. Audit rows carry ids and counts, never
message text, and chat never updates or deletes an `ActivityLog` row. The
2,000-character cap agrees in TS, SQL and Go, and `CHAT_RETENTION_SWEEP=off`
is exported by `run-e2e.sh` — a separate sweep from `RETENTION_SWEEP`, so
both switches are needed. On the agent (0.36: the tray replaced the 0.34 Win32
chat window and its host) the signed tray holds no secret and speaks no HTTP:
it talks only over two first-instance, local-only pipes whose DACL names
SYSTEM and the session user, with the client PID checked. Its chat window is a
WebView2 control that loads only `/assist` on the pinned portal, with dev
tools, host objects and web messages off, and the page draws text with
`textContent`. **The tray has never run on real Windows.** Behavioural proof:
`e2e-chat.mjs` (port 3531); unit: `unit-chat.mjs` and the Go `internal/tray`
tests.

0.44 extended §45 for emoji, files and the console's chat inbox. The 2,000 cap
is UTF-16 code units everywhere: TS `text.length`, Go `utf16Len`, the
textarea's `maxlength`, and 0067's CHECK (`char_length` plus the
astral-plane count; the old code-point CHECK let 1,500 emoji through that
both ends refused). The emoji pickers are built in, one 132-entry list that
must agree between `apps/api/src/chat/emoji.ts` and `apps/web/lib/emoji.ts`,
drawn with `textContent`. An attachment is an image only by its magic bytes
(`sniff`: PNG, JPEG, GIF, WebP; never SVG, never the declared type), and is
served inert: an image as its sniffed type inline, anything else
`application/octet-stream` + `attachment`, always nosniff and
`default-src 'none'; sandbox`, with a sanitised name. Reading a file needs
what reading the transcript needs (`computers:view` + `visibleEndpoint`, and
the id, conversation and endpoint together); sending needs `support:chat`,
the `remote` pause, the 10 MB multer limit in memoryStorage, and the
20-file / 50 MB caps claimed in one conditional update. Files are `bytea`
rows that cascade with their message and chat, so the prune and an
unrecorded chat's end take them; the prune's audit counts them. The audit
meta of `CHAT_ATTACHMENT_SENT` is ids, kind, type and size, never a name or
bytes. `GET /chat/inbox` is `computers:view`, lists only open chats through
`endpointVisibilityWhere`, and reads only the caller's own `ChatReadState`;
a read mark only moves forward. The web proxy's (`apps/web/proxy.ts`, 0.177) matcher excludes `api/`
and `assist/`, because Next buffers a proxied body and cuts it at 10 MB. On
Next 16 the rewrite cuts at 10 MB too, matched or not, so from 0.190 Caddy
sends `/assist/*` straight to the API as it does `/api/*` (§180).
Behavioural proof: `e2e-chat-attachments.mjs` (port 3703); unit:
`unit-chat.mjs`.

0.35 added five sections, §46 to §50, one per part of the release. §44 also
now requires every `*_SWEEP` / `*_SEALER` off switch the API reads to be
`'off'` in `e2e-ui.mjs`, found from the source rather than listed, because two
more arrived in 0.35 from two different branches.

§46 is device groups as a policy scope. Monitors and client-update policies
may be set for a group; membership is computed, never stored — the membership
service writes nothing and holds no Map between calls, and a rule group goes
through the device list's own `evaluateRuleGroups` as the business AND its
rule AND `endpointVisibilityWhere`, with an unreadable or alert-reading rule
matching nothing. The sweeps build membership once per tick, locally.
Precedence is computer > group > site > business > global, groups by priority
and then id, never row order. 0057 refuses priority ties (partial unique
indexes), mixed scopes, another business's group (trigger) and deleting a
group that carries a policy (NO ACTION). Another business's group is a 404;
enabling or removing a group client-update policy needs fresh authentication;
who is notified stays global or business (§17). Behavioural proof:
`e2e-group-policies.mjs` (port 3541); unit: `unit-group-policy.mjs`.

§47 is the browser coverage of the 0.34 screens. The Run panel offers
*Request a run* and *Revoke* only when an approval signer is configured.
Saving Email settings puts the saved relay into the cache before the form is
rebuilt, or it came back blank one Save away from switching mail off.
`e2e-ui.mjs`'s SMTP sink and reference ClientSt0r peer listen on loopback, on
ports inside its refusal loop (`UI_SMTP_PORT` 3503, `UI_PEER_PORT` 3504), and
it puts the global SMTP settings back.

§48 is groups on the device page. `GET /endpoints/:id` checks scope first and
takes its `groups` from `deviceList.groupsOfComputer`, which evaluates only
the computer's own business, as the caller, over that one computer, and drops
a rule the caller may not evaluate (the alert gate). It runs no rule-group
query of its own.

§49 is "reachable is not reporting". There is one heartbeat window,
`HEARTBEAT_STALE_MS` (30 minutes), in `apps/api/src/common/connectivity.ts`
and its web copy, which must agree; the stale sweep's default reads it and it
is called with no literal; the automatic-snapshot scheduler's "agent silent"
is the same constant. The device list's `online` filter needs a heartbeat
inside it and `silent` is the rest of `isOnline`; the dashboard and the map
count online from it, never from `isOnline`. Behavioural proof:
`e2e-polish.mjs` (port 3551); unit: `unit-polish.mjs`.

§50 is automatic snapshots. Only `process_list`, `service_list` and
`network_adapters` can be asked for with no requester (0059's CHECK, and the
scheduler iterating `SNAPSHOT_KEYS`); the scheduler runs only inside
`forHeartbeat`, which only an authenticated heartbeat reaches; a requester-less
run skips the requester re-check only for a snapshot key; a read marks a tab
"watched" only after the visibility and capability checks; automatic runs are
not audited one by one but a schedule change is, Platform Admin only; pruning
deletes only finished automatic runs and never touches `ActivityLog`; and
`SNAPSHOT_SWEEP=off` is exported by `run-e2e.sh` and set by `e2e-ui.mjs`.
Behavioural proof: `e2e-auto-snapshots.mjs` (ports 3571–3573); unit:
`unit-snapshot-schedule.mjs`.

**0.120 widens §50 at the owner's request** (decision D1 of 2026-12-03,
`docs/security-center-design.md`): the six read-only security keys
(`defender_status`, `firewall_status`, `bitlocker_status`, `secure_boot_tpm`,
`local_admins`, `security_baseline`) may also run with no requester, once a day
per computer at a minute taken from its id. The list of keys that may run with
no requester is now exactly nine, the same in `security-schedule.ts`
(`AUTOMATIC_KEYS`), in 0113's CHECK (`DiagnosticRun_automatic_keys_only`,
replacing 0059's) and in §50. There are two requester-less creates:
`scheduleAutomatic` for the snapshot keys and `scheduleSecurity` for the
security keys, both only from `forHeartbeat`. The delivery check is
`isAutomaticKey`. `SECURITY_SWEEP=off` is exact, exported by `run-e2e.sh`, set
by `e2e-ui.mjs` and named in §84's `OFF_SWITCHES`. Nothing else is relaxed: the
runs are still read-only catalog keys, not audited one by one, and pruned
without touching `ActivityLog`. §114 holds the findings. Changed in 0.303.2
at the owner's decision of 2026-12-27: `app_control_audit` is the tenth key
(0244's CHECK), staged by `scheduleSecurity` daily only on a computer a
`windows.applocker.apply` or `.enforce` plan succeeded on. Its result is still
withheld without `computers:event_logs`, and a read a review names is kept.

0.36 added §51 to §55, one per branch, numbered in merge order. Each branch
wrote its section as §51; the integrator renumbers, so a branch's own notes
and fragment say §51 whatever its final number.

§51 is agent health. The agent-silent monitor (`AGENT_SILENT`) is opt-in: it
is in `OPTIONAL`, never `RECOMMENDED`, `addRecommended` iterates only the
latter, and no code or migration creates such a rule. Its threshold floor is
`HEARTBEAT_STALE_MS`, so an alert never contradicts a header still saying
Online. It skips an agent that never checked in, clears when the silence is
under the threshold, holds (neither raises nor resolves) while the computer
is unreachable, and only then breaches; it is swept, not heartbeat-driven.
`AlertEventsService.emit` sends ClientSt0r only the kinds the contract's
`Alert.kind` names, so this one stays in Rem0te until a contract revision.
(0.294, §301, a check change disclosed for the owner's review: the one
exception is PROPOSED revision 5. A kind outside the revision 3 `Alert.kind`
now passes the early return only while `CLIENTST0R_PROPOSED_FEATURES` names
`alert_events_r5`, and `deliver` writes it only for a peer whose signed
capabilities list that feature and declare `contract_revision` 5, on that
peer's own revision 5 sequence. With the switch off, as by default, nothing
changed.)
The client-update sweep calls `reconcileQueued` first, unconditionally, every
tick, records `updatePolicyId` when it queues, and a withdraw or re-plan is
a conditional write audited with its reason (`CLIENT_UPDATE_AUTO_WITHDRAWN` /
`_REPLANNED`). The snapshot scheduler's quiet window only skips, is capped at
an hour and 50,000 computers, and is dropped by an open tab, a result, an
expiry or a schedule change. Behavioural proof: `e2e-agent-health.mjs` (ports
3601/3602); unit: `unit-agent-health.mjs`.

§52 is the signed revocation statement. The signer signs it under its own
prefix, `rem0te-revocations-v1\n`, and the agent verifies the same prefix
against `approval/keys.json` only, with `seq` equal to the entry count and at
most 5,000 entries on both sides. The published set is the union of the
ledger and what is on disk, so it never shrinks; software revocations are
write-once (`flag: 'wx'`) and nothing over HTTP or the CLI un-revokes. The
signer refuses `software_revoked` at admission and again at approval, and a
software plan naming no entry. The agent keeps the newest statement and
refuses a lower `seq` or one leaving out an entry it holds. Its check sits
after the signed pause and before Precheck and the *executing* journal: a
stale statement is `revocations_stale`, not final and not journaled; a
revoked plan is final. The Windows agent fetches the statement from the
pinned portal for every job, capped at 1 MB. The portal revokes on the signer
before it archives (`409 APPROVAL_SIGNER_REFUSED` otherwise), its relay is
one public GET passing the four envelope fields, and `dispatchBlock` cancels
an undelivered revoked target first. Behavioural proof: `e2e-revocation.mjs`
(needs `RELEASE_BIN`, `ACTION_SIM` and pwsh); unit: `unit-approval-signer.mjs`
and the Go `internal/action` tests.

§53 is automatic agent self-update. The heartbeat step runs only for an
authenticated heartbeat outside an `updates` pause, adds a flag only when
none is already going out, and comes before the containment override. It
sends only `reinstallAgent` or `updateRustdesk`, with no nonce. Nothing is
dispatched under a pause, a rollout, another queued install, a closed window
or an open session, and the attempt cap is checked first. One attempt hands
the flag out for 20 minutes, under the agent's 30-minute floor, and attempts
back off. The global pace is counted under `pg_advisory_xact_lock`, and the
node moves only from the state that heartbeat read. Linux and macOS agents,
and computers without a device secret, are never asked. Attempts are
`AgentAutoUpdateAttempt` history rows, not audit entries; the settings route
is Platform Admin, `assertFresh` and audited, and a policy agent mode other
than `OFF` needs fresh authentication. The signed heartbeat's daily check
runs only `rem0te-agent.exe update`, only when the portal allows it, and the
legacy channel has none. `AGENT_AUTO_UPDATE=off` is exact and set by
`run-e2e.sh` and `e2e-ui.mjs`. 0.46 added a per-computer setting,
`Endpoint.agentAutoUpdate`, which is null, `'on'` or `'off'` (0068's CHECK).
It sits above every policy: computer > group > site > business > default On.
`modesFor` reads it for every computer in one query and hands it to
`resolveMode`, and every dispatch decision goes through `modeFor`. Off always
wins. `resolveMode` returns OFF for it before looking at any policy. `decide()`
checks the platform and process switches before the mode, so either one, when
off, still beats a computer's On. On never yields OFF. It keeps a WINDOW the
governing policy sets. Changing the setting needs `computers:edit`
(`assertEndpointInScope`). Anything but Off needs `assertFresh` before the
write, and the write is conditional on the value read. It is audited
(`AGENT_AUTO_UPDATE_COMPUTER_SET`, before and after), and only
`setComputer` writes the column. The business page's selector
(`putAgentMode`) writes only the business policy's agent mode. It has the
same `assertEdit` and fresh rule, never sets `enabled`, and creates a missing
row with `enabled: false`. Behavioural proof: `e2e-agent-auto-update.mjs`
(ports 3641/3642); unit: `unit-agent-auto-update.mjs`.

§54 is test stacks and the GeoIP database. `GeoipService` falls back to the
production path when `GEOIP_DB_PATH` is unset, so on this host the browser
suite used to read production's file. `e2e-ui.mjs` now writes its own City
database with `apps/api/scripts/lib/mmdb-fixture.mjs` and hands it to its
API; the fixture's networks are RFC 5737 only; nothing under `apps/api/src`
imports the writer, which is IPv4-only. The login band and Quick Connect take
their ink on the accent from `inkOn()`, never a fixed `text-white`.

§55 is the tray. Three credentials, none of them the device secret in a
user's hands: the signed tray holds nothing and asks the SYSTEM tray host over
the pipes; the standard tray holds a tray key that opens only `/tray/*`,
paired by the SYSTEM heartbeat with the device secret, replaced on every
pairing (from 0.185 one key per signed-in Windows account, readable only by
that account, and the account is the key's, never the caller's: §175),
never able to run or report an elevated tool, while a standard
computer's device secret is refused there; and the chat page holds an
`HttpOnly; Secure; SameSite=Strict` cookie on `Path=/assist`, the only
credential the page accepts. The link the tray opens carries a one-time code
consumed by one conditional update with nothing read first, and no device
secret, tray key or code reaches the page. `/assist` has its own strict CSP,
the console's is not applied there, and page writes need `x-assist`. The
self-help catalog is the same six tools, elevated flags and containment kinds
in the API, the agent and 0062's CHECK; the tray host runs only `ipconfig` and
`ping` from System32 (and the RustDesk restart), under the containment kinds
each tool names, records refused runs, and starts only the tray whose SHA-256
the signed install recorded. Changing chat recording is owner or Platform
Admin, `assertFresh` and audited; an unrecorded chat keeps no text. Tray audit
rows hold ids, tools and outcomes only; screenshots and usage are served,
inert, only to someone who can see the computer; and `TRAY_SWEEP=off` is exact
and set by `run-e2e.sh` and `e2e-ui.mjs`. Behavioural proof: `e2e-tray.mjs` (port 3632);
unit: `unit-tray.mjs` and the Go `internal/tray` tests.

0.44 extended §55 for files on `/assist`: there are six `assertPageWrite`
calls, and the upload's `AssistUploadGuard` checks `x-assist` and the cookie
before multer reads a byte. A file is read only through the cookie's own
chat (`bound()`). The page loads pictures by same-origin URL, so
`ASSIST_CSP` keeps `img-src 'self'` with no `blob:`, `data:` or `https:`.
The page makes exactly one link, a file's download, built from its id. In an
unrecorded chat a file outlives `ack` and `purgeRead`
(`attachment: { is: null }`), because both sides load it from the server, and
goes when the chat ends. Nothing about files goes through the tray pipes.
WebView2's handling of pictures, the file picker and downloads has never run
on Windows.

0.51 extended §55 for support requests. The tray offers *Open a support
request* only when `/tray/status` says `supportRequests`, which is
`PsaService.trayOffered`: the business's *enabled* connector, or else the
global one. Go's `OffersSupport` needs it and `hasBusiness`, and the item is
hidden, never greyed. Without a connector a request is
`409 SUPPORT_REQUEST_NOT_CONFIGURED`, before anything is stored.
`trayPrecheck` runs in this order:

1. the connector;
2. the `notifications` pause, which now stops a tray request (`remote` and
   `actions` still do not);
3. `ready()`.

Then `agentSubmit` runs; it is called once, in the tray service. Then
`trayTicket` takes the per-computer budget and makes the only send.

- The ticket's audit meta holds ids, the connector, `source: 'tray'` and the
  reference, never text.
- `PsaTicket.createdById` is `'tray'` and `sourceRef` is `support:<id>`.
- No connector is sent the screenshot or usage.
- The request row is always kept, and a failed send is `502 PSA_SEND_FAILED`.
- The Go reply frame carries only `ticket`, cleaned by `CleanTicketRef`; the
  support frame's fields are unchanged.

Also in 0.51:

- The tray host has a second exec. A host that leaves because its binary was
  replaced starts its successor, `exec.Command(paths.AgentExe(), "tray-host")`,
  after releasing its lock.
- A tool reply goes through `FitReply` so it fits one frame.
- The tray and chat offer on the heartbeat need `mayAct` (§64).
- `identify` decides "signed" by `runsSignedAgent` (§64).

Behavioural proof: `e2e-tray.mjs` (webhook stub on `TRAY_PSA_HOOK_PORT`,
3633–3639). Unit: `unit-ai-psa.mjs` and the Go `internal/tray` tests.

0.37 added §56 for signed releases on one host (`deploy/release/`). The
keys live on the portal host under the `rem0te-release` system user, in
`/var/lib/rem0te-release` (0700), and the portal (`reboot`) must never be able
to read them. So: nothing in `apps/api/src` names that directory, a key file or
the `rem0te-signed-*` commands, or spawns `rem0te-release` — the one exception
is the three exported `*_COMMAND` strings in `agent-migration.ts` that the Full
agent page shows (§57), matched exactly;
`UPDATE_REPO_DIR` is read only by `UpdateTrustService`, which writes nothing.
Keys are generated only into `$KEY_DIR`, by the release user under umask 077.
Every other `.pem` path is under `$KEY_DIR`, except export-root's off-host copy,
and export-root deletes only after `yes`. A build is `git archive HEAD`
unpacked by the release user, never the working tree. The owner's root is
written only into `$BUILD/src/…/trustroot/root.json`, and the checkout's (and
HEAD's) copy must be `{}`; the tracked file is checked to be `{}`. The
checkout's JavaScript (the install.ps1 step) runs as the checkout's owner,
never as the key holder. The published repository is 2750/0640, staged,
verified and moved in by renames with `timestamp.json` last. Publish refuses a
downgrade or the same version from another commit. A RustDesk build needs
GitHub's published SHA-256. The refresh unit runs as `rem0te-release` with no
access to `/etc/reboot-remote`. Nothing under `.github` names these scripts.
Behavioural proof: `apps/api/scripts/e2e-signed-release.mjs` (ports 3901–3902,
needs Go; runs setup with `--prefix --no-user --no-systemd` in a temp dir);
unit: `unit-signed-release.mjs`.

§57 (0.37) is automatic migration to the signed agent. Its only effect on a
computer is an `AgentMigration` row written by
`AgentMigrationService.requestAutomatic`. That runs `block()` (the 0.34
`migrationBlock`: Signed only, an `updates` pause, a staged rollout…) before
it writes, records no requester and no audit entry, and the heartbeat hands
the row out and holds it exactly as it does a person's. The service writes no
migration, flag or command itself, never writes the update-trust mode, and
writes `PlatformSettings` once, with only its own two columns. In Signed only,
with or without portal migration, it does nothing (`gate()`, then `tick()`
returns). The rest move only after the canary was confirmed on the published
build's digest and soaked: `nextStep` has one `start_rolling`, after the soak
and a later check-in. There is one conditional write to `rolling`, from
`soaking`, and 0064's CHECK refuses `rolling` without `canaryConfirmedAt`.
Rolling is paced by `budget(perHour, usedLastHour)` over automatic requests,
at most 50 a pass, and takes only computers checking in. A halt stops only
automatic requests. Settings, resume and restart are Platform Admin.
`isWidening` (on, or a shorter soak) and resume/restart need `assertFresh`;
off never does. The Full agent page's `GET /agent-signing/overview` is
`computers:view`, reads computers only through `endpointVisibilityWhere`,
names the canary through the same where, and gives fleet progress only to
Platform Admins. Its commands are the four strings in `agent-migration.ts`, and
neither the page nor the API claims the timestamp timer runs.
`AUTO_MIGRATION_SWEEP=off` is exact and set by `run-e2e.sh` and `e2e-ui.mjs`.
Behavioural proof: `e2e-auto-migration.mjs` (ports 3911–3912, `RELEASE_BIN`);
unit: `unit-auto-migration.mjs`.

§58 (0.40) is direct mode, approved actions for a single operator. The
setting lives only in the approval signer's policy store, per business with a
`default`, and only the signer CLI writes it (`policy set --business <id|default>
--approval direct|signed`; absent means signed), logging each change to
`policy-changes.log`. No HTTP route on the signer or the portal writes it; the
portal mirrors it read-only. Direct and customer sign-off are mutually
exclusive in the CLI and in `policyFor`. Under direct the signer signs a plan at
admission, after every admission check and the signed-pause check, with no
approvers; the plan carries `policy.approval: "direct"` and `approvalsRequired:
0`, and a flag that disagrees with the signer's policy is `policy_mismatch`.
The agent relaxes its approver count and same-person rules only on that signed
field, and refuses any other value (`bad_plan`); older agents refuse direct
plans, so publish the agent before turning it on. Every portal request path
needs `assertFresh` under direct (rings under an already-approved policy
excepted), and ClientSt0r cannot make a direct request
(`DIRECT_MODE_PORTAL_ONLY`). Patch policies go ACTIVE at admission and count
only while their business stays direct; the script allowlist goes ACTIVE at
admission only when `default` is direct (author self-review is
`ScriptVersion.selfReviewed`, migration 0065). Behavioural proof:
`e2e-approved-action.mjs` (its direct section); unit: `unit-approval-signer.mjs`
and the Go `internal/action` direct tests.

§59 (0.41) is the winget catalog and removing installed programs.
`windows.software.remove@1` names an uninstall key, its view (`64`/`32`) and
the expected DisplayName, never a command; the key and name charsets are the
same regular expression on the agent and the portal. It is high risk, one
computer per plan, never direct and `integration: false`. The agent reads the
key itself, refuses one whose DisplayName changed (`program_changed`), decides
the command, journals, and only then runs it: System32 `msiexec /x {GUID} /qn
/norestart` for that key's own product, or the key's `QuietUninstallString` as
an absolute `.exe` with no shell characters and nothing on `NeverRun`, through
one exec site with no shell; an interactive-only key is `no_silent_uninstall`.
From 0.184 (§174) an uninstaller whose file or any folder above it a
non-administrator owns or could change is `uninstaller_not_protected`, decided
in the precheck and again just before it runs. It is succeeded only when the key is gone afterwards. The portal plans only a
program its inventory of that computer lists, through `createPlan`, and keeps
inventory keys only in the remove charset. One-click install writes a catalog
entry only for the Business Owner or a Platform Admin, after `assertFresh`,
audited, with hash source winget-pkgs, then requests through the ordinary
install path. The index comes from one fixed URL (a loopback-only test
override), by one bounded GET with no credentials and no redirects, read by
`sqlite3 -readonly` with an argument array and two fixed queries; ids that
could not be a `packageId` are skipped, and nothing outside the software module
imports it. `WINGET_INDEX_SWEEP=off` is exact, exported by `run-e2e.sh` and set
by `e2e-ui.mjs`. The host needs `sqlite3`. **The remove action has never run on
real Windows.** Behavioural proof: `e2e-software-catalog.mjs` (ports 3661–3665,
`RELEASE_BIN` / `ACTION_SIM`, `sqlite3`); unit: `unit-software.mjs` and the Go
`internal/action` remove tests.

0.42 widened §59 to a closed set of recognised silent forms, decided by
`RecognizeUninstall` from the key's own `UninstallString` (which first passes
the same checks as a `QuietUninstallString`): System32 msiexec `/I` or `/X` of
the key's *own* product code (the MSI path), Inno Setup (`_is1` key,
`unins###.exe`, no arguments) with fixed `InnoArgs`, NSIS (an `*unins*` or
Mozilla `uninstall\helper.exe`, at most `/allusers`/`/currentuser`, and the
file's first megabyte holding `NSISMarker`) with fixed `NSISArgs`, and Chromium
`setup.exe --uninstall … --system-level` plus `--force-uninstall`. Nothing else
is recognised: Office Click-to-Run is `office`, driver packages `driver`, both
refused. `FileHead` refuses a reparse point or a non-regular file. RustDesk and
Rem0te are protected first, on the agent (`ProtectedProgram`,
`protected_program`) and in the portal (`PROTECTED_PROGRAM_RE`,
`PROTECTED_PROGRAM`), the same pattern. The heartbeat collector reports a
`kind` by the same rules; it only reads, the portal keeps it only from the
closed `REMOVAL_KINDS`, and it is a hint — the agent decides again. Both sides
are tested against one fixture,
`tools/windows-installer/internal/action/testdata/removal-kinds.json` (Go, and
`unit-software.mjs` under pwsh). **None of the new forms has run on real
Windows.** The mutation harness for §15 and §59 is in the 0.42 changelog.

§60 (0.43) is building catalogs by selection. `GET software/winget/packages`
with `page` or `pageSize` is a browse: still View computers, a page of at most
100 (`BROWSE_MAX_PAGE_SIZE`, capped rather than refused), every parameter
checked by `parseBrowse` before Prisma sees it, each row marked only with
global entries and the one business looked at. `POST
software/winget/catalog/bulk` is Edit computers and `@RateLimit(3)`: the
25-package cap (`TOO_MANY_PACKAGES`), then who may change that catalog, then
`assertFresh` once, then the packages. Each one goes through `resolveWinget`
and `wingetEntry(…, 'bulk')`, so it is audited per entry exactly as one click
is, and the bulk path writes nothing itself. `catalogBusiness` makes another
business's catalog a 404 for both routes. Behavioural proof:
`e2e-software-browse.mjs` (ports 3721–3722, no signer, no Go); unit:
`unit-software.mjs`.

§61 (0.45) is service control and ending a process (`windows.service.control@1`,
`windows.process.stop@1`). (§60 is 0.43's.) Both are high risk on any computer,
one computer per plan, never from the Actions tab, never offered to ClientSt0r,
and requested only from the Services and Processes tabs
(`apps/api/src/device-control`, three `computers:view` routes) after the
portal's own refusal and a match in its latest `service_list` / `process_list`
snapshot, through `createPlan` with the fresh sign-in passed on (§58 lists both
callers). The service-name, display-name, process-name and start-time charsets
are the same regex source on both sides; so are the protected lists
(`ProtectedServices` / `PROTECTED_SERVICES`, the `Rem0te` prefix, RustDesk
keep-running, the Windows Update no-disable list, `ProtectedProcesses`, the
64-process tree cap), compared case-insensitively. The agent reads the service
or process itself in `Precheck`, after the signed pause and before *executing*:
a driver or a boot/system start type is `not_a_service`, another display name
`service_changed`, and a process whose name or start time (to the millisecond,
`SameCreation`) is not the plan's is `process_changed` — PID reuse. Every change
is journaled as a step first. A RustDesk restart waits for no open session
(from 0.192, except the signed *Unlock remote desktop* form above).
The Windows side (`svcproc_windows.go`) runs no process — no `sc.exe`,
`taskkill` or PowerShell; its one configuration write is `ChangeServiceConfig`
with `SERVICE_NO_CHANGE` and nil for everything but the start type (never
`UpdateConfig`, which rewrites the binary path and account), plus the delayed
flag; `TerminateProcess` is called once, on a handle whose creation time was
checked first. Nothing anywhere carries a binary path, account, password,
recovery action or dependency. **None of it has run on real Windows.**
Behavioural proof: `e2e-service-process.mjs` (ports 3711–3713; `RELEASE_BIN`,
`ACTION_SIM`, whose `-scm STATE.json` is the simulated service manager and
process table); unit: `unit-service-process.mjs` and the Go
`internal/action/svcproc_test.go`.

§62 (0.49, replacing 0.47's) is *Settings → Confirm it is you*: which functions
ask a signed-in person to confirm it is them again. **This reverses the "the
step-up is not configurable" rule at the owner's request** ("authenticator
challenge should be optional for features once you login"), as §41 was in
0.48. Every invariant that used to say a step-up could not be configured
(§16, §17, §27, §34, §42, §43, §53, §57, §59, §60 and the rest) now says the
site names its catalog key; whether that key asks is the policy's.

There is one catalog, `apps/api/src/security-controls/confirm-catalog.ts`,
plain data with no imports: about thirty functions in nine groups, each with a
stable key, a label, a description, a prompt and a default (`off` from 0.64,
below). The web
holds no copy. It reads `GET /security/confirm-policy` (`lib/confirm-policy.ts`,
`useAsks('key')`), and every key it words a prompt by must be in the catalog.
Every step-up site in the API names exactly one key: `assertFresh`'s required
`action`, `StepUpService.assert`'s action, and client updates' `FreshAuthNeeded`.
§62 holds the exact keys per file (`SITE_KEYS`), so adding a step-up, or moving
one to another key, changes that list in the same commit. Every catalog key
must be named by some site.

The policy is `ConfirmPolicy` rows (0071; CHECK `ask` / `off`, key charset).
`confirmRequired(key)` asks until the rows have been read, and for an
always-ask key or one the catalog does not name. A key's row skips only when
it is exactly `'off'`; a key with no row takes its catalog default
(`DEFAULTS` in `review.ts`, built from the catalog, never a literal). A
phishing-resistant check (a protected-device exception) always asks. The
policy is read at start and every 30 s, and set again after a change. Only
`ConfirmPolicyService` touches the rows. The always-ask set is exactly
`passkey.manage`, `fresh.auth.passkey` and `confirm.relax`. It is not in the
catalog, and `PUT` refuses it (`CONFIRM_ALWAYS_ASKS`) as it refuses an unknown
key (`UNKNOWN_CONFIRM_KEY`). Password and authenticator changes ask for the
current password or a code in their own forms. `PUT /security/confirm-policy`
is a Platform Admin's. Any change from `ask` to `off` needs `assertFresh` with
`confirm.relax` before the write; back to `ask` never does. It is audited
(`CONFIRM_POLICY_CHANGED`, the changed keys before and after, nothing else).

0071 sets 0.47's seven everyday keys to `off` only where `routineConfirm` was
`'off'`. Any of the five configurable `StepUpService` actions missing from
`stepUpActions` becomes an `off` row. Both columns are then dropped.

**0.64 reverses "every key defaults to ask" at the owner's request** ("2fa is
still enabled on all features, turn off by default, just on login"), as §41,
§62 itself, §67, §75 and §76 were. Every catalog key now defaults to `off`, so
a fresh install asks only at sign-in, and an install that never saved a
choice stops asking when it upgrades (saved rows are kept). The always-ask set
is unchanged, and so is everything that fails closed: an unread policy, an
unknown key, a phishing-resistant check and a row saying anything but exactly
`off` all ask. A fresh database therefore no longer proves the step-ups by
itself. Every suite that proves one writes an `ask` row per catalog key before
its API reads the policy, through `apps/api/scripts/lib/confirm-asks.mjs`
(scratch or test databases only), and `run-e2e.sh` runs it after the seed for
the scratch-API suites. Nothing under `apps/api/src`, and not the seed, writes
an `ask` row. `e2e-confirm-policy.mjs` (port 3761) starts from no rows, proves
the defaults, then proves every rule on `ask` rows, and restores the rows it
found. **0.322 (§340, the owner's decision of 2026-12-30)** makes four more
keys ask by default on a new installation (`credential.reveal`,
`apikey.create`, `monitoring.eventcollect` and `temporary.activate`), and
migration 0400 keeps an upgraded installation's values. Behavioural proof: `e2e-confirm-policy.mjs`; unit:
`apps/api/scripts/unit-confirm-policy.mjs`.

§63 (0.50) is company-wide patch policies and the per-computer Patch policy
setting. A series (`PatchPolicySeries`, `business` or `assigned`) exists only in
the portal. Each revision is an ordinary `PolicyDoc`, which is still a strict,
closed list of named computers. It is admitted only through
`PatchPolicyService.admit`, the one `submitPolicy` and the one
`patchPolicy.create`. The signer has no series code. `admit` calls
`heldElsewhere` for every computer before `validatePolicyDoc` and the signer
(`COMPUTER_IN_POLICY`). No document is ever rewritten. Member rows
(`PatchPolicyComputer`) are created only at admission. A running revision is
replaced, never widened. 0072 holds the one-live-row partial unique index, a
trigger allowing `live` only for an ACTIVE policy, a release trigger, one
active company-wide series per business, the setting's CHECK, and a trigger
refusing another business's or a non-assignable series. The sweep proposes
only under a series' running revision, and `notReady` requires the computer's
live row and honours Exclude. The setting is written only by
`PatchSeriesService.setOverride`, in this order: scope with `computers:edit`,
the capability, `assertFresh` (`patching.override`), a conditional write, then
`PATCH_POLICY_OVERRIDE_SET` with before and after. Re-proposal is bounded in
`revisionDecision`: `mid_ring`, then `settling`, then `rate_limited`, before
its one propose. `PATCH_POLICY_REVISION_MINUTES` defaults to 60 with a
1-minute floor outside tests. The per-business claim is one conditional upsert,
taken before `proposeRevision`, its only caller. The series runs only inside
`PATCH_POLICY_SWEEP`, with no timer of its own. Take-over waits for ACTIVE and
no open deployment, in one transaction. Revoking a revision retires its series.
§38 still holds for revisions: a keyless computer goes only in the last ring.
0.62 (§75), at the owner's request: a series made from the console installs
all at once (`planAllAtOnce`: no canary, at most five rings of 25 that wait
for nothing, keyless computers anywhere); a series stored without `staging`
keeps its canary (`seriesStaging`).
Behavioural proof: `e2e-patch-assignment.mjs` (ports 3741–3743, `RELEASE_BIN` /
`ACTION_SIM`); unit: `unit-patch-assignment.mjs`.

§64 (0.51) is which agent a computer runs. It is one rule,
`runsSignedAgent` in `apps/api/src/common/agent-identity.ts`: signed while an
authenticated signed heartbeat was seen within `SIGNED_STICKY_MS` (7 days,
`Endpoint.signedSeenAt`, 0073), else while the computer reports signed. The
signed install script's own check-ins (`Register`, `Test-Registered`) carry
the device secret but no channel. Before 0.51 they flipped a signed computer
to legacy, and it was handed standard installs, the old migration and
`standard_pre015` auto-updates, and its tray host was refused.

The heartbeat reads the computer's identity before it writes. `heartbeatKind`
names each report, and only `signed` and `standard` may act
(`heartbeatMayAct`). A report that may not act:

- writes no agent field (version, channel, build, actions, chat, tray,
  update check), clears nothing on the node and pairs no tray;
- returns right after the endpoint update, before any update step, with every
  flag null and `rustdeskRegistered` kept.

`signedSeenAt` is written only by a signed heartbeat, only in the heartbeat.
An installer check-in (`isInstallerCheckIn`) starts no automatic update on any
computer (§53). A leftover standard heartbeat on a signed computer sets
`legacySeenAt`. It is audited as `AGENT_DUAL_REPORT` at most once a day, and
answered `retireStandard`. The standard `heartbeat.ps1` acts on that only by
running the installed signed agent's own `update` (a signed build hash in
`agent-status.json`, at most every 30 minutes). `identify`, `pair` and the
Agent card's `kindOf` use the rule.

The signed agent removes the standard leftovers by exact name
(`internal/agent/retire.go`): `Rem0teEnrollment`, `retry-enroll.ps1`,
`enroll.dat`, `tray\tray.json`, and the HKLM Run value `Rem0teTray`. It never
deletes `Rem0teHeartbeat`, which both agents use. It runs System32
`schtasks.exe` as an argument array, with the allowlist checked in both
calls. It runs only after a successful stage 2, and once per tray-host start.
**None of it has run on real Windows.** Behavioural proof:
`e2e-dual-agent.mjs` (port 3771, in `run-e2e.sh`, with `AGENT_AUTO_UPDATE` on).
Unit: `unit-agent-identity.mjs` (with `PWSH`: four scripts parsed, the
hand-over run against a stub agent) and the Go `internal/agent/retire_test.go`.

§65 (0.52) is task progress and scheduled installs: the task views only read,
through `endpointVisibilityWhere`, and a schedule reaches a plan only as its
signed `notBefore`. §66 (0.53) is monthly patch windows: a closed window union,
one occurrence function shared by the portal and the signer, unknown kinds
refused, and weekly documents unchanged byte for byte.

§67 (0.54) is restart scheduling and restart windows. **It reverses part of §32
and §37 at the owner's request** ("there should be an override exception
checkbox"), as §41 and §62 were. A restart may carry `ignoreRemoteSession:
true`. The field is present only when true and is never ticked by default. The
agent honours it only from the signed plan, and it skips only the RustDesk
session check: the 15-minute warning always shows. The signer refuses it under
a policy that does not allow it, and agents older than 0.54 refuse the plan, so
publish the agent first. A signed-in Windows user never blocks a restart; only
an open RustDesk session (`rustdesk.exe --cm`) does, and the UI must never say
otherwise. Policy restart plans are proposed only inside the restart window,
only for policy computers reporting a required restart (unless the rule is
"always"). The signer checks the restart window with the shared occurrence
function. Older documents keep their bytes. Behavioural proof:
`e2e-restart-windows.mjs` (ports 3801–3803, `RELEASE_BIN` / `ACTION_SIM`,
`PRE054_ACTION_SIM`); unit: `unit-restart-windows.mjs` and the Go
`restart054_test.go`. From 0.192 the same signed field, beside `RustDesk` on
`windows.service.restart@1` and nothing else, is *Unlock remote desktop*
(see 0.32's paragraph above): no warning is shown there, because RustDesk is
restarted, not Windows.

§68 (0.55) is alert conditions and automatic PSA tickets. Four monitor kinds,
`DRIVE_FREE`, `UPTIME_LONG`, `UPDATES_MISSING` and `UPDATE_FAILED`, read only
what the server stores. They are `INVENTORY_KINDS`, evaluated by the sweep, and
`AGENT_KINDS` is unchanged, so there is no agent change.

- **Drive alerts** are one per drive, keyed `<rule>:<computer>:<letter>`. The
  letter must pass `DRIVE_LETTER` (`^[A-Z]:$`) first.
- **One ticket per alert.** `MonitorAlertTicket.alertId` is unique, with
  attempts `CHECK 1..4`, a closed status, and a retry time only on `failed`
  (0076).
- **Where it runs.** `AlertTicketsService.pass` is called once, from the
  monitoring sweep after `notifyPass`, and has no timer, so `MONITOR_SWEEP=off`
  stops it.
- **The order:**
  1. `autoTicketDecision`: the rule, the backlog (`enabledAt`), severity, kinds,
     `notifyFrom`, an open site outage, a maintenance window;
  2. the `notifications` pause;
  3. the per-business hourly budget (`PSA_AUTO_TICKETS_PER_HOUR`);
  4. `PsaService.alertTicket`: the claim (a unique insert, or a conditional
     update from `failed`), `PSA_AUTO_TICKET_REQUESTED` with `logOrFail`, then
     its one `drv.send`.
- **What is sent.** The draft is a manual alert ticket's, with detail null, no
  note and AI null. The audit meta carries ids only.
- **Changing the rule.** PUT and DELETE `ticket-policy` need `assertFresh`
  naming `monitoring.autoticket`, and are audited.
- **Recent alerts** on the dashboard is the alerts list's `active` where AND
  `endpointVisibilityWhere`.

Behavioural proof: `e2e-alert-tickets.mjs` (ports 3811–3812, a loopback
webhook stub, in `run-e2e.sh`). Unit: `unit-alert-conditions.mjs`. **No real
PSA has been called, and none of it has run against a real Windows
inventory.**

§69 (0.56) is hardware warranty and support links. (§68 is 0.55's.) The support-link
table is one pure module, `apps/api/src/warranty/vendors.ts`, with a byte-identical
web copy, `apps/web/lib/hardware-support.ts`. Every link in it is https to a host on
`VENDOR_HOSTS`. Only Dell puts the serial in a URL, after `DELL_TAG_RE` and
`encodeURIComponent`, and every vendor anchor in the console has `target="_blank"`
and `rel="noopener noreferrer"`. A virtual machine gets no links and is never
looked up.

The Dell and Lenovo lookups are called only from `warranty/client.ts`, only through
safe-https (`safeGet` / `safePost`, which share one `safeRequest`), with a 20 s
bound and a 256 KB cap. The client reads `WARRANTY_TEST_BASE_URL` only through
`testLoopbackAllowed`, which from 0.56 admits a query in `[A-Za-z0-9._~=&-]`.
`lookup()` takes the serial and nothing else about the computer, and the service
calls it in one place.

The credential is sealed (`rem0te-warranty-key-v1`) and appears in no response or
audit row; only its last four characters are kept. Settings are a Platform Admin's,
with `assertFresh` naming `warranty.settings`.

- **The sweep.** `WARRANTY_SWEEP=off` stops it, and `run-e2e.sh` and `e2e-ui.mjs`
  set it. It is bounded per hour (`WARRANTY_LOOKUPS_PER_HOUR`, at most 500) and asks
  each computer at most every 30 days. It skips an `integration` pause and claims
  each computer with a conditional write.
- **Check now** needs computers:edit, checks the same pause, and is audited.
- **Manual entries.** One needs computers:edit, is a conditional write, and is
  audited (`WARRANTY_SET`, before and after). A vendor answer never overwrites one.
- **Migration 0077** CHECKs the source, the dates, the coverage charset and the
  vendor list.
- **The report** reads through `devicesWhere`.
- **`WARRANTY_EXPIRING`** is opt-in, never in `RECOMMENDED`, and the 0.36
  `SWEEP_KINDS` set is unchanged.

**No real vendor API has been called from this server; never point a test at one.**
Behavioural proof: `e2e-warranty.mjs` (ports 3821–3823, a loopback vendor stub,
in `run-e2e.sh`). Unit: `unit-warranty.mjs`.

§74 (0.61) is the HP and Apple warranty lookups and "why is there no date".
§69 holds for every vendor; the lookup list is one constant,
`LOOKUP_VENDORS` in `vendors.ts` (`dell`, `lenovo`, `hp`, `apple`), which
the client re-exports and migration 0082's two CHECKs name exactly. HPE,
Microsoft, ASUS and Acer have no lookup, each with its reason in
`NO_LOOKUP_REASON`.

- **Hosts.** Every vendor URL in `client.ts` is https to one of its five
  `LOOKUP_HOSTS`. `warranty.api.hp.com`, `account.apple.com` and
  `api-business.apple.com` appear nowhere else in the API.
- **HP** is sent `[{ sn: serial }]` and nothing else: no product number
  (the inventory does not collect one) and no country. Its job id passes
  `JOB_ID_RE` before it is put in a URL. Polling is bounded by
  `HP_MAX_POLLS` (6), and an unfinished job is `VENDOR_PENDING`, transient.
- **Apple's** pasted key must be EC P-256 (`normaliseApplePrivateKey`) before
  it is sealed. Its client assertion is ES256 and lives five minutes. `keyId`
  is Apple's alone (0082 CHECK). A changed client id or key id drops the
  saved secret.
- **Tokens** live only in an unexported in-memory map, keyed by a SHA-256 of
  the credential.
- **Why no date.** One pure function, `warrantyGap`, gives the reason. The
  device card, the report (and its CSV) and the dashboard use it. The report
  and the dashboard read only enabled vendors' names, never a credential.
- **The console and `docs/warranty.md`** say HP and Apple were tested only
  against a stand-in.

**No real HP or Apple API has been called from this server.** Behavioural
proof: `e2e-warranty-vendors.mjs` (ports 3881–3883, a loopback stand-in for
HP's token, job, status and results and Apple's assertion token and
coverage, in `run-e2e.sh`). Unit: `unit-warranty-vendors.mjs`.

§75 (0.62) is patch staging: all at once, or one computer first. **It
reverses §15's and §38's "a canary first, then gated rings" at the owner's
request** ("remove the goofy canary thing in update policy"), as §41, §62 and
§67 were. Deployments, patch policies and company-wide policies all install
all at once by default; *Test on one computer first* is an option, never
ticked by default, and is the old behaviour.

- **One closed list.** `STAGINGS = ['none', 'canary']` in
  `actions/patch-policy.ts`, read only through `stagingOf`: absent is canary,
  anything else is null and refused (`staging_unknown`) by `validatePolicyDoc`
  first and by the evaluator.
- **The signed document.** `PolicyDoc.staging` is an optional enum. The portal
  writes it only for `'none'`, so a canary document is byte-for-byte 0.61's and
  every pre-0.62 policy keeps its digest and gate. It asks for the signer's
  `patchStaging: 1` capability first (`SIGNER_TOO_OLD`); an older signer's
  strict schema refuses the field anyway. The field is inside the digest, so a
  portal that edits it is `policy_digest_mismatch`.
- **What all at once skips.** Only ring order, the gate and the result keys.
  The evaluator reaches the staging branch after the standing, filter,
  display, requester, window, restart-rule and computer checks; under
  `'none'` it refuses any evidence (`bad_evidence`) and keeps
  `ring_already_signed` and `ring_retry_limit`. The signed pause and the
  ledger are unchanged, and the agent is unchanged.
- **Bounds.** Rings of at most 25, at most five: 125 computers
  (`MAX_ALL_AT_ONCE_COMPUTERS`, `planAllAtOnce`).
- **Deployments.** `PatchDeployment.staging` (0083, CHECK `none`/`canary`,
  default `canary`). `evaluateRingGate` skips its canary checks only when
  told `canary: false`, which `PatchingService.gate` says only for a `'none'`
  row. A single-computer install from the Patches tab stays canary.
- **Defaults.** Every API create (`CreatePolicyDto`, `CreateDeploymentDto`,
  `CreateSeriesDto`) defaults to `canary`, so a caller that leaves it out
  keeps the gate; the console always sends it.
- **Direct mode** (the same release): the policy, company-wide policy,
  deployment, automation schedule and restart window forms say *Create
  policy* / *Install* / *Save*, hide the approvers' reason and send
  `DIRECT_DEFAULT_REASON` ("Created in Rem0te (direct mode)"). Signed mode's
  wording and flow are unchanged, and the signer's checks are untouched.

Deploy: reinstall the approval signer from 0.62 before anyone makes an
all-at-once policy. Unit: `unit-patch-policy.mjs` (ungated rings, an old
document still gated, unknown values refused, a forged field caught) and
`unit-patch-assignment.mjs`. Behavioural: `e2e-patch-policies.mjs` and
`e2e-staged-patching.mjs`.

§76 (0.63) is policies that never expire. **It reverses "every approved
policy expires within 90 days" (the 0.32 patch policy, §63's revisions, §71's
automation schedules and §73's restart windows) at the owner's request**
("Does this mean the policy expires? Policies shouldnt expire"), as §41, §62,
§67 and §75 were. The console sends no expiry, and the forms and cards no
longer ask for or warn about one.

- **One signed value.** `EXPIRY_NEVER = 'never'` in `actions/patch-policy.ts`.
  `PolicyDoc` and `AutomationDoc` carry `expiresAt` optional and `expiry:
  z.literal('never')` optional, in strict schemas, so an older signer refuses
  the field. An old document's bytes, digest and expiry are unchanged.
- **One reader.** `expiryMsOf` returns Infinity only for exactly `"never"`
  with no date, the date for a date alone, and null for anything else. Every
  caller treats null as expired, never as "never". Nothing else parses a
  document's `expiresAt` (a missing one is NaN, which compares as never
  expired).
- **One admission rule.** `expiryProblem`, in `validatePolicyDoc` and
  `validateAutomationDoc`: an unknown value (`expiry_unknown`), both fields
  (`expiry_conflict`) or neither (`expiry_missing`) is refused, and a date
  keeps the 90-day cap (`expiry_too_far`).
- **The evaluators.** `policyStanding` and `evaluateAutomationPlan` refuse a
  null expiry (`expiry_unknown`) after revocation and before `policy_expired`,
  and bound the plan's `notAfter` by a date when there is one. The signer's
  effective statuses read null as `EXPIRED`. The field is in the digest, so a
  portal that adds or drops it is `policy_digest_mismatch`.
- **The portal.** `CreatePolicyDto`, `CreateAutomationDto` and `SetWindowDto`
  take an optional `expiresInDays` with no default; without it the document
  says `"never"`, and only after the signer's `neverExpires: 1` capability
  (`SIGNER_TOO_OLD`). `CreateSeriesDto` refuses one, and no revision carries
  one. An expiring revision made before 0.63 is renewed once more, into one
  that never expires.
- **The database.** 0084 makes `PatchPolicy.expiresAt` and
  `AutomationPolicy.expiresAt` nullable, null exactly for a `"never"`
  document (two CHECKs against the stored document). The sweeps read null as
  "never", never as expired.
- **Nothing else is relaxed.** Revocation, pause, window, computers, restart
  rules, the signed pause, the ledger and the retry limits are unchanged.
  Device result keys are pinned at approval and never tied to expiry.

Deploy: reinstall the approval signer from 0.63 before anyone saves a policy,
schedule or restart window. Unit: `unit-patch-policy.mjs` (signed 105 days
on, an old document still stops, unknown values refused, a forged field
caught), `unit-automation-schedule.mjs`, `unit-patch-assignment.mjs`,
`unit-approval-signer.mjs` and `unit-restart-window-settings.mjs`.
Behavioural: `e2e-patch-policies.mjs`, `e2e-patch-assignment.mjs`,
`e2e-automation-schedule.mjs` and `e2e-restart-window-settings.mjs`.

**0.188 reverses part of §76 at the owner's request** (R05, decided
2026-12-10: "secure default expiry, indefinite only as an explicit audited
exception"), as §41, §62, §67, §75 and §76 itself were. A new patch policy,
company-wide policy revision, automation schedule or restart window expires
after **90 days** unless the request asks for fewer (inside the unchanged
90-day cap). "Never expires" is no longer what an absent expiry means: it is
the explicit `neverExpires: true`, never ticked by default, which asks
`policy.neverexpire` (default `ask`), is audited and reviewed every 90 days
(§178). Everything else in §76 holds: `EXPIRY_NEVER`, `expiryMsOf`,
`expiryProblem`, the signer's checks and `neverExpires: 1`, the 0084
CHECKs, and every document already signed keeps its bytes and digest.

§70 (0.57) is device discovery and adoption. The unassigned pool is
`common/unassigned.ts`: `tenantId` null OR `customerId` null
(`UNASSIGNED_WHERE`, `isUnassigned`). `assertAssigned` refuses a pooled
computer with `403 ENDPOINT_UNASSIGNED`, even for a Platform Admin. It sits at
every remote and action choke point:

- `sessions.create`, `authorizeConnect` (`endpoint_unassigned`, which also
  covers Connect, the `.cmd` and the launcher), and `admitWrite` for WRITE
  (password, rotate, reinstall, agent update and migrate);
- `createPlan` (actions, scripts, patch rings) and diagnostics;
- device-control, software (four paths) and patch install;
- tray pair, self-help and support requests;
- Quick Connect (`refusePooled`, also on the launcher's ad-hoc path).

RustDesk update staging skips pooled computers. The device edit route refuses to
move one (`USE_ADOPTION`). An authenticated heartbeat from a pooled computer
takes the `if (authenticated && pooled)` branch before rotation. It records
live state, hands out only the automatic inventory commands, and returns every
flag null with `pending: true`.

The pool, assignment rules and deployment keys are Platform Admin only
(`assertPlatformAdmin` on every method). Three keys in §62 name their step-up:

- `devices.adopt` (adopt and forget);
- `adoption.mappings` (create a rule);
- `deployment.keys` (create a key).

Revoking a key and deleting a rule never ask. Adoption is a conditional
`updateMany` from `UNASSIGNED_WHERE` with `ENDPOINT_ADOPTED` (approver,
before/after, key, rule, groups) in the same transaction, and anything else
is `not_unassigned`. Forget is a conditional `deleteMany` with
`ENDPOINT_FORGOTTEN`.

Deployment keys are 96 hex characters. Every installer's existing 16–128 hex
token check accepts them, so no installer changed. The claim looks a token up
as a claim token first. Only the SHA-256 is stored, and the key is returned
once. 0078's CHECKs hold the limits: at most 90 days and 10,000 uses, mode
`review` (default) or `active`. A use is one conditional UPDATE
(`useCount < maxUses`), so parallel claims never pass the ceiling. A re-run on
an enrolled computer is a no-op and uses nothing. An existing node must prove
its device secret. A computer in another business is refused, and nothing
moves it. A review key pools the computer, tagged with the key. Only an
`active` key places a computer automatically, and only in its own business.

Assignment rules have four kinds: `deployment_key`, `domain`, `cidr` and
`hostname_prefix`. `PoolFacts` carries exactly the key, domain, source address
and hostname, never a signed-in user or an e-mail address, and the adoption
code names neither. Rules are suggestions only and nothing applies one. 0078
triggers keep keys and rules inside one business. `arrivedVia` is CHECKed, and
a NOT VALID CHECK refuses a business without a tenant.

The old `POST /admin/unassigned-devices/:id/assign` is gone. Behavioural proof:
`e2e-adoption.mjs` (port 3831, in `run-e2e.sh`). Unit: `unit-adoption.mjs`.
**No deployment method (GPO, Intune, RMM, the macOS MDM script) has been run on
a real fleet**; they run the existing installers with the key as the token.

§71 (0.58) is automation schedules. A recurring script run or software install is an automation policy:

- **The document** is one signer document (`actions/automation-policy.ts`, pure, on the signer's ALLOWED list), with
  its own digest and signing prefixes.
- **Its recurrence** is hourly (automation's own closed shape) or the patch policy's weekly or monthly window.
  `PolicyWindow` is not widened, so §66 and every patch document's bytes are unchanged, and `recurrenceKind` fails
  closed.
- **Approval.** Two passkey approvers on the signer's origin approve it, never its author
  (`requester_cannot_approve`) and never a script's contributor (`contributor_cannot_approve`). In direct mode it is
  active at admission, decided only by the signer's `policyFor`, and the portal asks `actions.direct` first.
- **Each run.** The signer signs a run only after the ordinary `admitPlan` (allowlist, software revocation, pauses)
  and `evaluateAutomationPlan`. Revocation is checked first, then:
  - the exact task;
  - the named computers bound to their identity, or the group's business and cap;
  - the window;
  - the offline rule as `notAfter`;
  - no overlap;
  - at most three plans per window.
- **Signer routes.** The internal routes are propose, read, revoke and plans only, and revocations are write-once.
- **Portal routes** are list, create, preview, read, pause, resume and revoke. There is no approve route. Create,
  resume and revoke need `assertFresh` naming `automation.policy`; pause never does, and cancels undelivered plans.
- **The sweep** (`AUTOMATION_SWEEP`; `=off` is exact, exported by `run-e2e.sh` and set by `e2e-ui.mjs`) makes one
  `ActionsService.createPlan` as the author with `underPolicy.kind: 'automation'`. It does so only after checking:
  1. no open plan;
  2. the `actions` containment pause;
  3. the author;
  4. the task still allowlisted or unarchived.
- **Disabled by default.** Only `AutomationService.create` writes an `AutomationPolicy` row, and 0079 keeps REVOKED
  final.
- **The agent is unchanged**: a run is an ordinary script or software plan.
- **This amends 0.34's wording, not §39.** A scheduled run is approved once per schedule, not per run, by two people
  who are still not the script's writers. §39's allowlist and constant-command-line checks hold as before. §65 and
  §66 are unchanged; one-time script and software schedules reuse `common/schedule.ts` as the signed `notBefore`.

Behavioural proof: `e2e-automation-schedule.mjs` (ports 3841–3843, `RELEASE_BIN` / `ACTION_SIM` / pwsh). Unit:
`unit-automation-schedule.mjs`.

§72 (0.59, "Agit8or Identity P0") is SSO identity: the groundwork for trusting
a self-hosted Keycloak. Every decision made from a provider's claims lives in
`apps/api/src/sso/identity-policy.ts`, which imports nothing. A sign-in's
level is its `acr`, lowered until `amr` agrees. A Platform Admin is refused
through SSO unless the provider has `allowPlatformAdmin` (off by default), and
then admitted only at the passkey level. `bindOrgId` is a gate on the
`organization` claim, never a grant.

The SSO step-up asks `max_age=0`, `prompt=login` and the acr. It is judged
against the login-state row's own start, user and session `iat`. It issues
`sso-passkey` only from a provider with `trustIdpPasskey`;
`PHISHING_RESISTANT_METHODS` is exactly `passkey` and `sso-passkey`, and
there is no catalog key for the step-up itself.

Back-channel logout (public, rate-limited) checks the signature against the
provider's JWKS (asymmetric algorithms only) before acting on any claim. It
refuses a `nonce`, then records the `jti` in `SsoLogoutReplay`, and only then
revokes. Revocation is per account. Refresh and ID tokens and the
private_key_jwt key are sealed under their own secret-box purposes; the
private key is in no view.

`SSO_SESSION_SWEEP=off` is exact, exported by `run-e2e.sh` and set by
`e2e-ui.mjs`. **Never set it in production**: no session ended at a provider
without back-channel logout would end here. `invalid_grant` ends a session;
an unreachable provider keeps it (`open`, with an alert) or ends it
(`closed`).

A link suggestion is never acted on automatically. The only ExternalIdentity
insert in `SsoIdentityService` is the admin's confirm (`sso.configure`). No
Platform Admin or break-glass account is ever suggested.

`ssoMode` (`Customer`, and `PlatformSettings.staffSsoMode`) `required`
refuses a *linked* account's password and passkey sign-in, only after the
credential verifies. It needs every active account in scope linked and
`sso.enforce` to tighten; lowering never asks. The recovery CLI's
`--sso-mode` only lowers.

`User.breakGlass` is Platform Admins only (0080 CHECK), at most two (0080
trigger), needs TOTP and a passkey, and changes under `breakglass.manage`.
Each use is a sealed `BREAK_GLASS_LOGIN` written with `logOrFail` before the
session, plus an alert and mail to confirmed Platform Admin recipients.

`JwtStrategy` accepts HS256 only and refuses any payload with integration or
IdP claims. The integration guard refuses any `Authorization` header. The
delegation check refuses an IdP-looking token.

The login lockout is the `LoginLockout` table, not memory. **No real identity
provider has been called**; `docs/sso-keycloak.md` is untried.

Behavioural proof: `e2e-sso-identity.mjs` (ports 3851–3853, a loopback mock
provider, `SSO_SESSION_SWEEP` on and fast); unit: `unit-sso-identity.mjs`.

§73 (0.60) is the simple restart window: "restart if Windows needs it (or
always), nightly 02:00–04:00" on a business, a device group or one computer,
which may instead say "no automatic restarts". Precedence is computer > group
(priority) > business through `restart-windows/resolve.ts` (pure, the 0.35
rule). A window not in force (awaiting approval, rejected, revoked, paused,
expired) governs nothing and the next one down applies. With nothing set,
nothing restarts a computer automatically.

A window is an automation policy (§71) whose task is `restart`. `RestartTask`
is strict: a rule of two and `ignoreRemoteSession` only as `true`, never by
default. Its targets are `business`, `group_members` or one named computer;
those two kinds are refused for a script or software task. It is never
hourly, always `run_when_online`, and at least 30 minutes long.

Each restart is one `windows.reboot.schedule@1` plan for one computer with
exactly `restartParamsFor(task)`. The signer decides it in
`evaluateAutomationRestart`, in order: `restart_rule_unknown`,
`action_not_in_policy`, `override_not_allowed`, `restart_params_not_allowed`,
`script_not_in_policy`, `bad_display`, `requester_mismatch`,
`computer_not_in_policy`, `outside_restart_window` (the shared occurrence
function), `restart_already_signed` and `restart_retry_limit`. The last two
are per computer, from its own ledger, three a window.

The portal asks only in `RestartWindowsService.proposeFor`, through one
`ActionsService.createPlan`. Containment (`actions`) comes before it reads a
computer. It skips a computer that a patch policy's own restart window
governs. Under "if required" it asks only when the last scan says a restart
is pending. A retry is 0.54's rule: 15 minutes apart, after a RustDesk session
or "cannot tell", or a plan that never arrived.

A window, and removing a group's or computer's own setting, need
`assertFresh` naming `restart.window`. "No automatic restarts" and removing a
business's window never do. 0081 holds the setting's CHECKs, the
same-business trigger and `attempt BETWEEN 1 AND 3`. A group carrying a window
cannot be deleted. `RESTART_WINDOW_SWEEP=off` is exact and set by `run-e2e.sh`
and `e2e-ui.mjs`. The signer must be 0.60 (`restartWindows: 1`); the agent is
unchanged. **No restart window has restarted a real Windows computer.**

Behavioural proof: `e2e-restart-window-settings.mjs` (ports 3871–3873,
`RELEASE_BIN` / `ACTION_SIM`); unit: `unit-restart-window-settings.mjs`.

§78 (0.66) is alert classification. The pre-0.66 recommended `disk-errors`
monitor named no level and no provider, so Kernel-General's informational
event 11 for a registry hive inside a read-only shadow copy (0xC00000A2) was
a critical disk alert on DS-HOME1. Every event-monitor match now goes through
`apps/api/src/monitoring/classify.ts`, which is pure (it imports only
`node:crypto`) and versioned (`CLASSIFIER_VERSION`).

- **Known-harmless patterns** (`KNOWN_BENIGN`) each name the log, provider,
  event id, levels 4 or 5 only, an 8-digit status code and a component.
  `benignMatch` compares all six and never message words. The status code
  and component come from the `0x…` code and the NT device path in the
  message, which Windows does not translate.
- **Never above the monitor.** The monitor's severity is the ceiling
  (`minSev(…, ruleSeverity)` everywhere). An unknown event keeps it. The
  Security log and level 0 are never lowered by level. Events counted but not
  sent keep an alert at WARNING at least.
- **Fingerprints** keep 8-digit status codes; only 9+ hex digits are taken
  out.
- **The recommended monitor** (`DISK_ERRORS_PARAMS`) asks for levels 1–3 and
  names no provider, on purpose: every storage controller driver logs its own
  event 11.
- **On start**, `AlertQualityService` corrects a `disk-errors` monitor only by
  a conditional write on the exact `DISK_ERRORS_PRE066_PARAMS`, audited
  (`MONITOR_RULE_CHANGED`, `op: corrected`). It reclassifies open event
  alerts conditionally on the version it read, audited
  (`MONITOR_ALERT_RECLASSIFIED`) and in the alert's history. It deletes
  nothing.
- **`ingestReport`** classifies, then records fingerprints
  (`MonitorEventFingerprint`, 0085), then evaluates the classified count,
  then raises. Similar alerts are read through `alertWhere`.
- **The agent** sends at most five samples of 300 characters. Older agents
  keep working with one.

Behavioural proof: `e2e-alert-quality.mjs` (port 3921, in `run-e2e.sh`);
unit: `unit-alert-classification.mjs` (in CI) and `unit-monitoring.mjs` with
`PWSH`. **The samples block has never run on real Windows.**

§79 (0.67) is false positives and alert quality rules. Reporting a false
positive is a record, never a change: `FalsePositiveService.report` writes the
report, may resolve that one alert and may count towards a recommendation; it
writes no monitor and no rule, and its audit meta carries no comment.
Recommendations rank by reports, reporters and computers and approve nothing.

- **One pure module**, `monitoring/quality-rules.ts` (node:crypto, zod,
  `./engine`, `./classify` only): the schemas, `RULE_TOO_BROAD`, risk,
  precedence (endpoint > group > business > monitor > os > platform, then
  conditions, then what keeps more), `inForce` (active and unexpired), and
  `scopeCovers`, which never crosses a business.
- **Only `QualityRulesService`** creates or changes an `AlertQualityRule`.
  `QualityEngineService` caches rules for 30 s and writes only match
  counters, conditionally. A pending rule is shadow: counted, never applied.
- **Approval**, in order: scope (`assertConfigure`), a simulation of the
  current revision under seven days old, `acceptDangerous` when it found
  dangerous matches, a different second approver for a high-risk rule, then
  `assertFresh` naming `monitoring.qualityrule` (default `off`), then the
  first write. A platform rule and `allowBroad` are a Platform Admin's.
  Reject and rollback never ask. Rollback restores a superseded predecessor.
- **Where rules apply**: in `ingestReport` after fingerprints are recorded
  and before the threshold, and in `raise()` for a threshold alert, so
  notifications and PSA tickets see the result. A rule only lowers.
- **Expiry** is a `MonitoringService.addSweepStep`; nothing in the quality
  services has its own timer, so `MONITOR_SWEEP=off` stops it.
- **Mail** goes only to confirmed recipients, stops under a `notifications`
  pause, and never throws.
- **Tickets**: `linkDuplicate` links one event signature on one computer to
  its ticket for 24 hours instead of sending another.
- **0086** holds one active rule per scope and conditions, the approval and
  distinct-second-approver CHECKs, `simulatedRevision = revision` and the
  same-business trigger.

Behavioural proof: `e2e-alert-quality-rules.mjs` (ports 3931–3933, a loopback
webhook and SMTP, `MONITOR_SWEEP` on, in `run-e2e.sh`); unit:
`unit-alert-quality-rules.mjs` (in CI); `e2e-ui.mjs` drives the dialog and
the page.

§80 (0.69) is Managed Secure Access readiness: build step 2 of
`docs/managed-secure-access.md`, **read-only**. Nothing changes on any
computer and nothing can be Managed.

- **The agent only reads.** `rem0te-agent.exe rustdesk-preflight` builds its
  argv only through `msa.ReadArgs` — exactly `{"--option", key}` for the
  eleven keys of `msa.Keys`, the same list as the portal's `PREFLIGHT_KEYS` —
  and nothing in the preflight names `--password`. From 0.72 `--option` is
  named only by the preflight and `internal/msa/enforce/args.go`, and
  `--password` only by `args.go` (§82). Changed in 0.309.0 at the owner's
  decision of 2026-12-28: and by `internal/linuxpkg/sysops.go`, the Linux
  worker's one `rustdesk --password` argv (§313).
- **One exec site** (`preflightRunner.Read`): the installed
  `%ProgramFiles%\RustDesk\rustdesk.exe` (`installedRustdeskExe()`) by
  absolute path, an argument array, no shell, no window, output capped. It
  runs only when that file is installed (no reparse point) and is what the
  RustDesk service runs; the service is opened with query rights only. The
  subcommand takes no path (only `--force`, never from the heartbeat).
- **The portal** accepts `rustdeskPreflight` only in the heartbeat's one
  `msa.recordPreflight` call, behind `authenticated && mayAct && kind ===
  'signed'` and after the not-may-act and pooled returns (§64, §70). The DTO
  only `@Allow`s it; a strict zod parse drops anything else and never fails
  the heartbeat. Only `MsaService` writes `RustdeskPreflight` (0087's CHECKs).
- **`msa/readiness.ts`** is pure (two pure imports) and returns only
  `PRODUCIBLE_STATES`; `managed`, `managed_verified` and
  `enforcement_failure` are in the type and unreachable, and every answer is
  `verified: false`. RustDesk below 1.4.1 is "not lab-tested", never "broken".
- **Routes** are two GETs under `computers:view`, reading computers only
  through `endpointVisibilityWhere`.

Behavioural proof: `e2e-msa-readiness.mjs` (port 3941, in `run-e2e.sh`);
unit: `unit-msa-readiness.mjs` (in CI) and the Go `internal/msa` tests; lab:
`TestLabRustdeskPreflight` in the Windows lab's RustDesk jobs (as the
administrator, and as SYSTEM through the real agent). **It has run only on
Windows Server in the lab**, never on a desktop or the fleet.

§81 (0.71) is Managed Secure Access grants and the long-poll: build step 3,
**behind `MSA_GRANTS`, off**. Nothing on a computer acts on a grant, and the
agent binary is unchanged.

- **The switch** is `msaGrantsEnabled()` in `msa/msa-grants-flag.ts`, exactly
  `MSA_GRANTS === 'on'`, read nowhere else. `MsaGrantsGate`, a middleware on
  both grant controllers, answers `404 MSA_NOT_ENABLED` before the throttler,
  the session guard or the handler. Every public `MsaGrantService` method
  asserts it again first. Nothing under `deploy/` and not `run-e2e.sh` sets it.
- **Writers.** Only `MsaGrantService` writes `MsaGrant` and `MsaGrantKey`, and
  only it uses the purposes `rem0te-msa-grant-key-v1`, `-pw-v1` and
  `-envelope-v1`. No audit meta, log line or answer carries the private key,
  the password or the envelope. `MSA_GRANT_KEY_CREATED` is the key id;
  `MSA_GRANT_ISSUED` is ids, mode, consent and key id.
- **Issuing** is `POST /msa/grants/test/:endpointId`, Platform Admin, then
  `assertFresh` naming `msa.grant`. The service then checks, in order:
  scope; `assertAssigned`; Windows and `runsSignedAgent`; the `remote`
  pause; the key. It writes the audit row (`logOrFail`) before the grant
  row. `issueTest` has one caller, and the module exports nothing. From
  0.73 there are exactly three issuers, each with one caller: `issueTest`
  (this route), `issueForConnect` (`MsaSessionService.connect`, after
  `authorizeConnect`, §83) and `issueVerification` (a cutover run, §83).
  The Legacy Connect, sessions and launcher code outside `msa/` reaches
  none of them.
- **The poll** (`POST /msa/agent/poll`, `@Public`, `@RateLimit(120)`) calls
  `authenticateDevice` before reading anything. It then admits only an
  assigned Windows computer whose identity is the signed agent. An ack is
  conditional on the computer's own issued, unexpired grants. A superseded
  poll hands nothing over.
- **The document.** `msa/grant.ts` imports only `node:crypto` and zod. Its
  `GRANT_PREFIX` (`rem0te-msa-grant-v1\n`) and `REASONS` order are the Go
  verifier's (`internal/msa/grant`). That package is pure (no clock, file,
  network or process). It lives outside `internal/msa` because the agent
  imports that package for the preflight; from 0.72 only
  `internal/msa/enforce` and `internal/agent` import it (§82).
- **0088** CHECKs the four states, the five-minute window, the limits and
  the sealed columns, and holds one active key (partial unique index).

Behavioural proof: `e2e-msa-grants.mjs` (port 3951, in `run-e2e.sh`). Unit:
`unit-msa-grants.mjs` (in CI), which rebuilds the shared fixture
`internal/msa/testdata/msa-grants.json` (`gen-msa-grant-fixture.mjs`,
test-only keys) and asserts every case, and the Go `internal/msa/grant`
tests, which assert the same file. **No agent polls, and none of it has run
on Windows.**

§82 (0.72) is Managed Secure Access enforcement, the managed test session,
cutover and rollback: build step 4, **behind `MSA_GRANTS`, off**. This is a
new signed agent build, but a computer changes only when a Platform Admin
moves that **one** computer; a Legacy computer behaves exactly as 0.71.

- **The heartbeat** says `msaPoll: true` only to an authenticated signed
  agent that may act, only with the switch on and a `MsaManagedComputer`
  row. The signed heartbeat starts `rem0te-agent.exe msa-poller` (no
  argument) only on that answer. One poller at a time (`poller.lock`); it
  exits when idle or told the computer is Legacy.
- **Writers.** Only `MsaManagedService` writes `MsaManagedComputer` (0089),
  except that the poll records `lastPollAt` (0.73, one field write in
  `MsaGrantService`, no state). Every public method asserts the switch first. `MsaManagedService`
  moves grants only by conditional `updateMany`; only `MsaGrantService`
  creates them.
- **Who.** Cutover and confirming verified are a Platform Admin's with
  `assertFresh` naming `msa.cutover`; revealing a test session's one-time
  password (once) names `msa.reveal`; rollback never asks. No route on
  `msa/managed` takes a group or a business; group and business cutover is
  the run controller's (§83), one computer at a time through `cutover`.
- **Cutover**, in order: scope, the pool, not already managed, every blocker
  (Compatible readiness, an agent that can enforce, no `remote` pause, a
  grant key in the published release), the audit row, then the row.
- **The ceiling** is, from 0.73, control with clipboard, file transfer and
  audio, never a tunnel or a remote restart (0.72's was view-only). It is
  the same on both sides (`enforce.Ceiling` compiled into the agent, the
  portal's `MANAGED_CEILING`), never taken from the portal, so widening it
  is a signed agent release.
- **What RustDesk enforces is the ceiling, not more (0.78.1, F1).**
  RustDesk's Flutter builds read `access-mode=full` as every permission on
  before any `enable-*` key, so agents 0.73.0–0.78.0, which set `full` for
  control, enforced none of it. Now:
  - no argument list, desired map or allowed value carries `full`
    (`args.go` `refused`, in `SetArgs` and `RestoreArgs`); control is
    `custom`, view is `view`, and a rollback puts a saved `full` back as
    RustDesk's default;
  - every RustDesk permission option is governed (`enforce.Permissions`,
    twelve). The six no grant names (`enforce.Locked` / `LOCKED_KEYS`:
    terminal, camera, remote printer, block-input, privacy mode,
    recording) are `N` on every grant, view and control alike, and read
    back. A disagreeing readback refuses the grant (`readback_mismatch`);
  - `Apply` refuses, before it writes, a grant whose desired values
    RustDesk's own rule (`enforce.Effective`) would widen beyond what the
    grant and the ceiling allow (`Beyond`);
  - `MANAGED_KEYS` is the preflight's eleven then the six. The preflight
    itself still reads eleven. 0098 widens the `failedKeys` CHECKs.

  `enable-privacy-mode` is honoured only from RustDesk 1.4.7. The person at
  the computer can still widen permissions in the accept window, a
  built-in option no `--option` sets.
- **The agent.** One enforcement exec site (`enforceRunner.Run`) runs only
  what `enforce.Valid` accepts, the installed `rustdesk.exe` by absolute
  path, an argument array, no shell, and only when the RustDesk service runs
  that file. Grant keys come only from the signed `msa/grant-keys.json`
  target of the verified update chain. The replay set is written before
  anything changes. Settings are saved (SYSTEM-only DACL) before the first
  apply, every value is read back, and a mismatch ends the session with a
  password nobody is told. No password reaches a log, journal or report.
- **A device report** is parsed strictly, then the device secret is checked,
  before any read.
- **Passwords.** A verified computer's legacy password is never revealed,
  launched, rotated or set, and a staged rotation waits (`rotationHeld`).
  After a pending test session ends, the portal re-establishes a password it
  knows through the existing rotation; rollback stages one too.
- **The release host** publishes grant keys (`rem0te-signed-grant-key
  add|list|retire`, then `rem0te-signed-publish`); the portal only shows the
  two commands, matched exactly in §56's allowlist
  (`msa/grant-key-commands.ts`).
- **Step 5 is §83 (0.73).** Turning the switch off with a verified
  computer still refuses its legacy password: roll back first.

Behavioural proof: `e2e-msa-managed.mjs` (port 3961, in `run-e2e.sh`). Unit:
`unit-msa-managed.mjs` (in CI) and the Go `internal/msa/enforce` tests (a
fake RustDesk runner). Lab: `TestLabRustdeskEnforce` in the Windows lab's
RustDesk jobs (save, apply, read back, password, end session, restore, as the
administrator and as SYSTEM; from 0.78.1 also `access-mode` reading
`custom` and the effective permissions by RustDesk's rule, `labEffective`,
which is derived from what RustDesk reports, never a connection). The F1
Go tests are `internal/msa/enforce/f1_test.go`. **It has run only on
Windows Server in the lab**, never on a desktop, with a real remote
connection, or on the fleet.

§83 (0.73) is Managed Secure Access sessions: build step 5, **behind
`MSA_GRANTS`, off**. Connect through grants, revocation, session evidence
and cutover runs. It is a new signed agent build (0.73.0); a Legacy
computer's Connect is unchanged.

- **Connect** on a verified managed computer is `POST
  /msa/sessions/connect/:endpointId`, whose body carries only `mode`.
  `MsaSessionService.connect` checks, in order:
  1. the computer is verified managed;
  2. its agent is at least `MIN_SESSION_AGENT` (0.73.0) and polling (a held
     poll, or `lastPollAt` within 90 s);
  3. nobody else has a live session there;
  4. `authorizeConnect({ managed: true })`, the ordinary launch policy.

  Then `managedGrantTerms` turns the policy's own facts into the grant,
  `MSA_SESSION_REQUESTED` is written with `logOrFail`, and
  `issueForConnect` signs. Only on this path are view-only and attended
  consent enforceable (`ctx.managed === true` in the access policy) and the
  Legacy credential gate skipped. Legacy Connect keeps refusing a verified
  computer and keeps refusing view-only on a Legacy one.
- **The password** goes once, to the grant's own technician, for an applied
  Connect grant: `MSA_PASSWORD_RELEASED` (`logOrFail`, ids only), a
  conditional claim, then it is opened into the Connect script. A Connect
  grant not applied within `CONNECT_APPLY_TIMEOUT_MS` (60 s) is revoked
  (`timeout`) and nothing is handed over. It never falls back to a Legacy
  password.
- **The ceiling** is control with clipboard, files and audio; never a
  tunnel or a restart (§82). Clipboard and files only when the access
  controls say `request` and, for a preset technician, the preset allows
  them.
- **Revocation** is signed under the grant key with its own prefix,
  `rem0te-msa-revoke-v1\n` (`msa/revocation.ts`, pure, and the Go
  `grant.VerifyRevocation`, the same reasons in order). Only
  `MsaGrantService.revoke` stores one. It moves only live grants to
  `revoked`, creates no key and is audited (`MSA_SESSION_REVOKED`). A
  `remote` pause revokes every delivered or applied grant. Who may revoke:
  - the grant's own technician;
  - a Platform Admin;
  - the business's own non-technician member with `computers:edit`.

  Revoking never asks for a fresh confirmation. The agent verifies before
  acting, and a revocation only ever ends a session.
- **Evidence.** `msa/session-timeline.ts` is pure: Requested → Authorized →
  Received → Applied → Launched → Connected → Disconnected / Expired /
  Revoked / Failed. Launched is never Connected, and every timeline says
  what the agent cannot see.
- **Cutover runs** (`msa/cutover-runs`) are a Platform Admin's. Start,
  advance and confirm name `msa.cutover`; halt and rollback never ask.
  - The canary must be verified before any batch.
  - Every computer goes through `MsaManagedService.cutover`, with its own
    blockers and audit row; a refused one is skipped with its code.
  - Batches are at most 25, the next waits for the last to read back (or an
    hour), and nothing runs on a timer.
  - Only the run service writes `MsaCutoverRun` / `MsaCutoverMember`.
- **0090** CHECKs `revoked`, the sources, the reasons, a revocation's shape
  and nine-hour window, one open run per business and a run in one
  business (trigger).

Behavioural proof: `e2e-msa-sessions.mjs` (port 3971, in `run-e2e.sh`).
Unit: `unit-msa-sessions.mjs` (in CI), which rebuilds and asserts the
shared fixture `internal/msa/testdata/msa-revocations.json`, and the Go
`internal/msa/grant` and `internal/msa/enforce` session tests. Lab:
`TestLabRustdeskEnforce` adds revocation → session end and the control
ceiling's apply and readback. **It has run only on Windows Server in the
lab**, never on a desktop, with a real remote connection, or on the fleet.

§84 (0.74) is Admin → Security (`docs/server-security.md`). The page reads
this host as `reboot` and changes it only through the sudoers lines the
installer already grants.

- **One exec site**, `admin/host-security/host-runner.ts`: `spawn` with
  `shell: false`, argv only from `argvFor`'s closed switch, fail2ban
  arguments through `f2bArgsOk` (the `rem0te-f2b` wrapper's own shapes).
  Nothing else in the module imports `child_process`.
- **Every sudo command** is `sudo -n` and a NOPASSWD line of
  `deploy/scripts/install.sh`, word for word; the runner never names
  `fail2ban-client`.
- **Every mutating route** is `assertPlatformAdmin`, then `assertFresh`
  naming `server.security` before the service call (the lockout:
  `login.lockout`, only when it weakens).
- **Every host change** records `HOST_SECURITY_CHANGED` with its outcome;
  a failed command is `502 HOST_COMMAND_FAILED`, never success. Lockout
  changes record `LOGIN_POLICY_CHANGED`.
- **Tests never touch the host.** `SECURITY_HOST_FIXTURE` is read only
  under `NODE_ENV=test`; a test process without one refuses every change
  (`503 HOST_CHANGES_OFF_IN_TEST`).
- **Removed for good**: `npm audit fix`, ESLint / semgrep on the server, the
  Caddy `/load` "renew". The posture's `OFF_SWITCHES` must name every
  `*_SWEEP` / `*_SEALER` the API reads, so a new switch adds a line there.
- Unknown is never OK: a check whose source cannot be read is `unknown`,
  and the score counts only decided checks. Release root keys are always
  unknown (§56); the web shows `sudo rem0te-signed-status`.

0.75.1 extended §84 for accepted risks and two false positives:

- **Accepting a finding** (`POST findings/:id/accept`) is Platform Admin,
  then `assertFresh` naming `server.security` (it hides a warning), then
  `acceptFinding`. **Re-opening** (`DELETE` on the same path) is Platform
  Admin and never asks. It is the one mutating route without a step-up.
- **One closed list.** Only `ACCEPTABLE_FINDINGS` in
  `admin/host-security/acceptance.ts` can be accepted; 0093's CHECK names the
  same ids in the same order. `NEVER_ACCEPTABLE` is disjoint from it and
  holds a Platform Admin without MFA, break-glass without both factors, the
  audit chain, empty SSH passwords, `NODE_ENV`, every `process.switch.*`
  and every `web.tls*`. `acceptance.ts` is pure (`node:crypto`, posture's
  types).
- **Audited.** An acceptance is written with `logOrFail`
  (`SECURITY_FINDING_ACCEPTED`), and closed again if the audit write fails.
  Every end of one is a conditional write audited as
  `SECURITY_FINDING_UNACCEPTED` with its cause (`unaccepted`, `expired`,
  `resolved`, `evidence_changed`). Only `SecurityService` writes
  `SecurityFindingAcceptance`, and no row is deleted.
- **It holds only on the same fingerprint** (sha256 of id, status and the
  finding's `basis`) and before its expiry (none by default, at most 365
  days). The basis never leaves the API. An accepted finding keeps its
  status, is never shown as OK, and carries no penalty; coverage is
  unchanged.
- **Listeners.** `ss -Htlnup` runs as `reboot`, never through sudo. An
  unconnected UDP socket inside `/proc/sys/net/ipv4/ip_local_port_range`
  is an ephemeral client socket (hbbs's), shown as information. TCP, and
  UDP outside the range, are judged as before; an unreadable range excuses
  nothing.
- **SSH** is first match wins: a value is Unknown only when an unreadable
  file comes before its first readable setting (`unreadableBefore`).

Behavioural proof: `e2e-host-security.mjs` (ports 3991–3994, in
`run-e2e.sh`; 3994 is the host after its evidence changed); unit:
`unit-host-security.mjs` (in CI); `e2e-ui.mjs` opens every tab against the
fixture host and drives the accept dialog.

§85 (0.75) is the device page's **Tools** panel: a menu of what can be done to
a computer that opens the flow that already does it, never a second way in.
`apps/web/lib/device-tools.ts` is pure (no import, no fetch, no clock) and
decides each tool's state (coming later, unsupported, inactive, not
permitted, not configured, checking, needs a newer agent, paused, offline,
needs approval, available). The panel (`tools-panel.tsx`) only reads what the
tabs already read — the action catalog, the diagnostics catalog and the
containment banner — with no mutation and no Managed Secure Access route.
Every action it names is an approved catalog id and every check a listed
diagnostics key; its one link is the existing diagnostics report. No API
route names "tools"; the server stays the authority. Unit:
`unit-device-tools.mjs` (in CI); browser: `e2e-ui.mjs`.

§86 (0.76) is the read-only diagnostics palette: thirteen more catalog keys
(Defender, firewall, BitLocker, Secure Boot / TPM, local administrators, a
DNS lookup, a TCP port test, routes, time sync, activation, unexpected
shutdowns, scheduled tasks, sessions) on §20's path unchanged. No new action,
nothing signed, no new route, nothing that changes the computer.

- **The agent block** (`# ---- Read-only palette (0.76)` in
  `windows-script.ts`) passes `assertPaletteBlockSafe`, which `template()`
  returns through. It allows only `Get-*` and a short read-only list, and no
  `Set-`/`Enable-`/`Disable-`/`Remove-`/`Start-`/`Stop-`/`Restart-`. It has
  no `Invoke-Expression`, no download and no script block, a fixed list of
  .NET calls, and one `New-Object` (the TCP client).
- **One process.** The call operator appears exactly once:
  System32's `w32tm.exe /query /status`. (0.282, §289: and once more, on
  its own fixed line, for System32's `dsregcmd.exe /status`; two in all.)
  **Changed in 0.321, at the owner's decision of 2026-12-29
  (`sec.device-control-citool`), disclosed in 0.321's changelog:** a third
  process, System32's `CiTool.exe` with the one fixed argument line
  `-lp -json` (list App Control policies; read only). It is the one process
  not started by the call operator, so that it can be bounded in time:
  `[Diagnostics.Process]::Start` of a `ProcessStartInfo` built on one fixed
  line (`PALETTE_CITOOL_LINES`: the absolute path, the arguments, no shell,
  standard output redirected), each once; `WaitForExit(15000)`, then `Kill`
  of that process only; output over 256 KB is not parsed; at most 64
  policies. The guard's static-call list gains `[Diagnostics.Process]::Start`
  and its method list `Kill`, `ReadToEndAsync`, `Wait` and `WaitForExit`, for
  this read only. Of each policy only its id, its base policy's id, signed,
  system, on disk, in effect, authorized, audit mode and user-mode code
  integrity leave the device; never its name, version or other options.
  A CiTool that is missing, did not finish, exited non-zero or answered
  something else is unread, and the server reads that as unknown.
- **Never read:** a recovery password, a protector id, a product key or a
  task's actions. §86 checks all of this again, independently of the guard.
- **Typed parameters** exist for `dns_lookup { name }` and
  `tcp_port { host, port, timeoutSeconds }` only.
  - They are checked by `parseDiagnosticParams` at request (before anything
    is read) and again at delivery (`bad_params`), by 0092's CHECK
    (`ELSE "params" IS NULL`), and by the agent (`Test-Rem0tePalKeys`).
  - The host-name rule is the same text in `catalog.ts`,
    `windows-script.ts` and both CHECK clauses.
  - Both keys need `computers:connect`.
- **Interpretation.** `interpret.ts` is pure. Unknown or Unsupported is never
  Healthy. OS support comes from a static table and goes Unknown after a
  year.
- **Agent version.** A palette key on an agent older than 0.76.0 is
  `DIAGNOSTIC_NEEDS_NEWER_AGENT`. It is the heartbeat script, not a Go
  build: signed agents get it at the next `rem0te-signed-publish`.

Unit: `unit-diagnostics-palette.mjs` (in CI; with `PWSH`, stub runs).
Behavioural: `e2e-diagnostics-palette.mjs` (port 4011, in `run-e2e.sh`).
Lab: `agent-lab-windows (diagnostics palette)`. **It has run only on GitHub's
Windows Server runner**, never on a desktop or the fleet.

§87 (0.77) is the background terminal (`docs/remote-terminal.md`). **It
reverses three rules for this feature only, at the owner's request**
("background terminal … both directions"), as §41, §62, §67, §75 and §76
were:

- §14's closed catalog: a terminal is not a catalog action and the approval
  signer never sees it;
- "the agent runs no process" (§14, §61): the remote worker starts
  `cmd.exe` or `powershell.exe`;
- §39's constant command line: the command line is still constant, but the
  shell's stdin is what the technician types.

Approved actions, scripts, patching and software are unchanged, and the
signer gains nothing. What contains it:

- **Who.** `computers:terminal` is in `PLATFORM_CAP`, never `CAP`, so no
  Business Owner, grant, preset or SSO mapping holds it (an owner holds every
  business capability, so a business capability would make default deny a
  setting the business could switch off). The opener is the only one who reads
  or types; others with `computers:view` see that it exists.
- **Opening**, in order: scope, the shell (`cmd` / `powershell`), a reason
  (3–500), `assertFresh` naming `terminal.open` — **the one catalog key whose
  default is `ask`** (§62; still relaxable through `confirm.relax`) — then
  `openRefusal`: the pool (§70), Windows + `runsSignedAgent`, a device
  secret, agent ≥ 0.77.0, a `remote` pause, reporting, one per technician,
  three per computer; `TERMINAL_OPENED` with `logOrFail`, then the row.
- **Clocks.** 15 minutes idle, 60 in all (`limits.ts`, Go `limits.go`, 0094's
  CHECK). Only input and Keep alive move the idle clock; reading or
  reconnecting never does; the hard limit is never extended. Every read,
  write and agent call settles first; `TERMINAL_SWEEP` (every 30 s) ends the
  rest; the worker enforces both from its own start and kills everything 90 s
  after losing the portal.
- **Ending.** The technician (`TERMINAL_CLOSED`), a Platform Admin or the
  business's own member with `computers:edit` (`TERMINAL_REVOKED`); never a
  fresh confirmation. A `remote` pause refuses new terminals and ends live
  ones (`paused`).
- **Transport.** Outbound only, independent of `MSA_GRANTS`: the heartbeat
  says `remotePoll` only to an authenticated signed agent that may act, the
  signed heartbeat starts `rem0te-agent.exe remote-worker` (no argument), and
  the worker long-polls `POST /remote/agent/poll` (20 s) and posts to
  `/remote/agent/terminal/output`, each with the device secret checked first.
  Nothing listens on the computer.
- **One exec site** (`internal/remote/spawn_windows.go`): System32's
  `cmd.exe /D` or `powershell.exe -NoLogo -NoProfile -NonInteractive -Command -`
  by absolute path, constant arguments, created suspended, in a Job Object
  with `KILL_ON_JOB_CLOSE` before it runs; ending terminates the job (the
  whole tree). The worker is told only the shell's name.
- **The record.** Audit rows carry ids, the shell, the reason, durations and
  byte counts, never input or output; nothing in `remote-ops/` or the worker
  logs content. Frames are deleted once delivered and with the session.
  Transcripts are opt-in per business (`RemoteOpsSetting`, a Platform Admin's,
  `REMOTE_OPS_SETTINGS_CHANGED`), 30 days by default.
- `TERMINAL_SWEEP=off` is exact, exported by `run-e2e.sh`, set by `e2e-ui.mjs`
  and in §84's `OFF_SWITCHES`. **Never set it in production.**

Publish the 0.77 agent before anyone relies on it; the server refuses older
agents. Behavioural proof: `e2e-terminal.mjs` (port 3975, `REMOTE_SIM`, the
worker's own code against `/bin/sh` — simulation, not Windows). Unit:
`unit-terminal.mjs` (in CI) and the Go `internal/remote` tests. Lab:
`TestLabTerminalAsAdministrator` / `TestLabTerminalAsSystem` (output,
`whoami`, the tree killed on end and on expiry). **It has run only on
Windows Server in the lab**, never on a desktop or the fleet.

§88 (0.78) is background file transfer (`docs/file-transfer.md`). **It
extends §87's reversal to files, at the owner's request**: the agent writes
and reads, as SYSTEM, a path a Platform Admin typed. It is the first time the
agent takes a path from the portal. Nothing else is relaxed, and it travels
over §87's worker and long-poll (no new exec site, no listener).

- **Who.** Two platform-only capabilities, `computers:files_upload` and
  `computers:files_download` (`PLATFORM_CAP`, never `CAP`), for the same
  reason as `computers:terminal`. Only the technician who asked moves bytes
  (`mine()`: their own transfer, in that direction).
- **Asking**, in order:
  1. scope with the direction's capability;
  2. `checkPath`, a reason (3–500), and for a send the size within the
     business's `fileMaxMb` (default 100, CHECK 1–2048) and the SHA-256;
  3. `assertFresh` naming `files.transfer` (default `off`);
  4. `fileRefusal`: the pool, Windows + `runsSignedAgent`, a device secret,
     agent ≥ 0.78.0, a `remote` pause, reporting, two live per computer;
  5. `FILE_TRANSFER_REQUESTED` with `logOrFail`, then the row.
- **The path rule** is one fixture, `internal/remote/testdata/file-paths.json`,
  asserted by Go's `CheckPath` and the portal's `checkPath`. It allows only a
  drive-letter absolute path with backslashes, and refuses UNC, device, `..`,
  streams, reserved names and trailing dots or spaces. 0095 refuses `..` and
  `/` too.
- **On the agent** (`files.go`, `fs_windows.go`):
  - only a fixed or removable drive;
  - a reparse point on any folder or the target is `reparse_point`, and no
    folder is ever created;
  - the target is an `O_EXCL` temporary file beside it, checked by handle
    (`GetFinalPathNameByHandle`);
  - the whole SHA-256 is checked before `MoveFileEx`, which gets
    `REPLACE_EXISTING` only when the transfer says overwrite;
  - a fetch is hashed, declared, re-read and refused if it changed.

  The file code runs no process and opens no socket. The worker logs ids,
  directions and codes only.
- **Bytes are temporary.**
  - Chunks are 512 KiB, each with its own SHA-256, at most eight waiting
    (0095 CHECKs).
  - Chunks are deleted as they are acknowledged and when a transfer ends, and
    a finished fetch's after 15 minutes.
  - Audit rows carry the path, size and SHA-256, never content.
  - Only `FileTransferService` writes the two tables.
- **Clocks.** 60 minutes in all (TS, Go, 0095), 10 minutes without progress,
  ended by every read and by `TERMINAL_SWEEP`. A `remote` pause ends live
  transfers. Cancelling (the technician; a Platform Admin or the business's
  own `computers:edit` revokes) never asks.

Publish the 0.78 agent before anyone relies on it; the server refuses older
agents. Behavioural proof: `e2e-files.mjs` (port 3977, `REMOTE_SIM` with
`-files-root`: a directory and symbolic links standing in for NTFS and
reparse points, not Windows). Unit: `unit-files.mjs` (in CI) and the Go
`internal/remote` file tests. Lab: `TestLabFilesAsAdministrator` and the
SYSTEM run inside `TestLabTerminalAsSystem` (send, exists then overwrite,
fetch with hashes, a junction and a UNC path refused). From 0.184 (§174) an
upload's folder is held by handle without `FILE_SHARE_DELETE`, the temporary
file is made relative to it with no sharing and a SYSTEM + Administrators
DACL, hashed back through its handle and renamed by handle
(`ReplaceIfExists` only for overwrite); `MoveFileEx` is gone. **It has run only on
Windows Server in the lab**, never on a desktop or the fleet.

§89 (0.79) is rollback and repeatability per catalog action (roadmap 2.1).
Every one of §14's twelve actions (thirteen from 0.250, §251) declares how it is undone and whether a
second run with the same parameters is harmless, as data in the closed
catalog on both sides:
Changed in 0.315.0 at the owner's decision of 2026-12-28: §324's two actions are each the other's inverse and safe to repeat (a repeat is refused before anything runs).

- **The agent**: `Action.Rollback` (`Rollback{Kind, Via}`) and
  `Action.Repeatable` in `internal/action/catalog.go`, with `RollbackKinds`.
- **The portal**: `CatalogAction.rollback` (`{ kind, via?, how }`) and
  `.repeat` (`{ safe, why }`) in `actions/catalog.ts`, with `ROLLBACK_KINDS`.

The kinds are a closed list, `none`, `inverse` and `read_only`, in that order
on both sides. An `inverse` names the catalog action that undoes it, and
nothing else names one. `read_only` is always safe to repeat. The two copies
agree action by action in §14's order, and with the shared fixture
`internal/action/testdata/rollback-repeat.json`, which the Go test and the
unit test both assert. Ten actions are safe to repeat; the scheduled restart
and the script run are not. **It is data only in 0.79**: nothing on the agent
reads either field, so no plan, envelope, heartbeat or result changes. It
ships inert in the next signed agent build, and an older agent is unaffected.
On the portal both are only served, by `GET /actions/catalog` and the job
view; nothing decides on them. Roadmap 2.2's bounded retry is the release
that may read `repeat.safe`, and it changes §89's last two checks in the same
commit. It did, in 0.116 (§110): `retryRefusal` in `actions/retry.ts` is the
one reader that decides, the signer's view and approval page serve `repeat`,
and the agent still reads neither field. Adding a catalog action means declaring both on both sides and in the
fixture and the `docs/approved-actions.md` table. The same release counts a
multi-computer plan's targets for the Actions tab (`actions/target-tally.ts`,
counts only) and marks it *Partial*. Unit: `unit-action-rollback.mjs` (in CI)
and the Go `internal/action/rollback_test.go`; browser: `e2e-ui.mjs`.

§90 (0.80) is mobile devices through an MDM provider
(`docs/mobile-devices.md`, roadmap 3.1). **Read-only, and no real provider
exists.** (§89 is 0.79's.)

- **The module.** `apps/api/src/mdm/` is the only place a provider is read.
  `model.ts` (no imports), `command-state.ts` (only `./model`) and
  `schemas.ts` (zod, `./model`, `common/text`) are pure. No MDM provider host
  (Microsoft Graph or Intune, the Android Management API, Apple's push or
  enrollment services) appears anywhere in `apps/api/src`, and the module
  holds no `https://` URL.
- **The driver** (`MdmDriver`, on the `PsaDriver` pattern) has `ready`,
  `listDevices` and `listCommands` only: no send, cancel or wipe. A new
  provider is one file in `mdm/drivers/`, its key in `PROVIDERS` and in
  0096's CHECK. Its HTTP goes through `common/safe-https.ts` only.
- **The stand-in is test-only and loopback-only.** `MDM_TEST_BASE_URL` is read
  once, in `standinBase()`, and only through `testLoopbackAllowed`
  (`NODE_ENV=test`, `http://127.0.0.1:<port>`). Otherwise `ready()` is false
  and a listing throws `not_ready` before any request.
- **The sweep.** `MDM_SWEEP=off` is exact. `run-e2e.sh` exports it (and passes
  it to the scratch-API suites), `e2e-ui.mjs` sets it, and §84's
  `OFF_SWITCHES` names it. It is bounded (20 connectors a pass, 20 device
  pages and 10 command pages of 100), skips an `integration` pause, claims a
  connector conditionally, and marks a device `not_reported` only after a
  complete listing.
- **Closed lists agree.** Providers, platforms, ownership, management scope,
  enrollment, compliance, command kinds, command states, origins and sync
  results are the same in `model.ts` and 0096's CHECKs, in order.
- **Accepted is not completed.** `providerAcceptedAt` and `deviceCompletedAt`
  are separate. The state machine refuses a completion without an acceptance
  (`not_accepted`), never back-fills one, and keeps final states final. 0096's
  CHECKs and the `MdmCommand_final_trg` trigger hold the same shape.
- **Scoped reads.** Four GETs under `mobile-devices`, each
  `@RequireCapability(CAP.MOBILE_VIEW)`. The service's `scope()` runs first in
  every read: a Platform Admin may name a business; a technician needs
  `mobile:view` on a whole-business grant; everyone else is pinned by
  `requireScope`. Another business's or tenant's device is a 404. There is no
  write route.
- **Who.** `mobile:view` is a business capability, not in
  `DEFAULT_BUSINESS_USER_CAPABILITIES` or any legacy role, and no preset
  produces it.
- **Writers.** Only `MdmSyncService` writes `MdmConnector` (its sync fields),
  `MobileDevice` and `MdmCommand`. Nothing in `apps/api/src` creates a
  connector. 0096's three triggers keep connector, device and command in one
  business and tenant.
- **What is kept.** No IMEI, phone number, MAC or user is in the schema. A
  BYOD device's serial is dropped in `parseDevice`, and 0096 refuses one.

Behavioural proof: `e2e-mdm.mjs` (ports 4021–4022, a loopback stand-in, in
`run-e2e.sh`). Unit: `unit-mdm.mjs` (in CI). Browser: `e2e-ui.mjs`
(`mobileDevicesUi`). **No real provider or device has been used.**

§91 (0.81) is backups: roadmap 4.1 and 4.2 (`docs/backups.md`), **read-only**.
Nothing starts a backup, a restore, a drill or a failover.

- **Reaching a provider.** No provider is reached from outside
  `apps/api/src/backups/drivers/`. There is no fetch or raw request in
  `backups/`, and safe-https is used only in the drivers. The one driver is
  the loopback stand-in, which reads `BACKUP_TEST_BASE_URL` only through
  `testLoopbackAllowed` (`NODE_ENV=test`, `127.0.0.1`). A real driver must
  take a public DNS name with valid TLS (decision 17). Comet is planned.
- **The St0r push** (`POST /backups/push`) is `@Public` and rate-limited. The
  token is `rbk_<connection>_<secret>`, stored only as SHA-256 and compared
  with `timingSafeEqual`. An unknown connection, a wrong secret and a revoked
  token all get the same 401. **The business is the token's connection's,
  never the body's**: the feed is strict and has no business field.
- **Completion, integrity and a verified restore are never collapsed.**
  - The feed has no `restoreTest` or `verified` field.
  - `deriveRestoreTests` decides a job's restore test from the newest
    non-simulated drill of its own recovery point.
  - 0097's CHECK and trigger refuse anything else.
  - A simulated drill never counts.
  - A successful job is never shown as verified.
- **Writers.** Only `BackupIngestService` writes asset, job, point and drill
  rows. Monitoring reads them and writes none.
- **Reads** go through `BackupsService.assetWhere`:
  - a Business Owner or Platform Admin sees the business;
  - anyone else needs `backups:view` (not a default). A Business User sees
    only assets on computers they can see, never an unlinked one. A
    technician needs an assignment that carries it.
- **Connections** are `PlatformAdminGuard`.
  - Create needs `assertFresh` naming `backup.connection` (§62, default
    `off`) and `logOrFail` before the row.
  - Revoke never asks.
  - RPO/RTO targets need `monitoring:configure` and are audited.
- **The monitor kinds** `BACKUP_STALE`, `BACKUP_FAILED`, `DRILL_FAILED` and
  `RPO_EXCEEDED` are opt-in, never in `RECOMMENDED`, and live in their own
  `BACKUP_KINDS`. 0.55's `INVENTORY_KINDS` is unchanged.
  - They are swept from stored rows on the inventory cadence, so
    `MONITOR_SWEEP=off` stops them.
  - Each alert is one per asset, keyed `<rule>:<computer>:<asset>`. An
    unlinked asset raises no alert.
- **The 4.2 templates** are `SERVICE_STOPPED` with `alertIfMissing: false`,
  each from a cited vendor source, added only on request through
  `createRule`. There is no event template, because no vendor documents a
  failure event.
- **`BACKUP_SYNC_SWEEP=off`** is exact, exported by `run-e2e.sh`, set by
  `e2e-ui.mjs` and named in §84's `OFF_SWITCHES`. A pull skips an
  `integration` pause; a push is accepted under one.

Behavioural proof: `e2e-backups.mjs` (ports 4051–4053, a loopback stand-in,
`MONITOR_SWEEP` on, in `run-e2e.sh`). Unit: `unit-backups.mjs` (in CI).
Browser: `e2e-ui.mjs`. **No real St0r push or Comet server has been seen.**

§92 (0.83) is Settings → Mobile devices: M1 of `docs/own-mdm.md`, the Apple
push certificate and the Google service-account key, **offline**. Nothing
enrolls and nothing calls Apple, Google or mdmcert.download.

- **Sealed.** Four purposes, each used only in `MdmSetupService`:
  `rem0te-apns-push-key-v1`, `rem0te-apns-push-cert-v1`,
  `rem0te-mdm-vendor-key-v1` and `rem0te-amapi-sa-key-v1`. The view names a
  sealed column only as a presence test. No return, audit meta or log line
  carries a key, a certificate body, a CSR or a sealed value. The CSR leaves
  only through `pushCsr()`, and the signed request only through
  `signPushRequest()`.
- **Offline.** No Apple or Google host and no HTTP client anywhere in
  `mdm/setup/`; the only URL is the plist DTD identifier in `pki.ts`. Links
  to Apple and Google live in the web page only.
- **Pure.** `setup/pki.ts` imports only `node:crypto`, and `setup-model.ts`
  imports nothing. Neither reads a clock. Both are tested in CI
  (`unit-mdm-setup.mjs`) with stand-ins made at run time
  (`scripts/lib/test-pki.mjs`); no key or certificate file is committed.
- **Who.** `PlatformAdminGuard` on the controller. The eight writes call
  `assertFresh` naming `mdm.setup` (§62, default `off`) first; the four
  deletes never ask. Only `MdmSetupService` writes `MdmPlatformSetup`, never
  creating or deleting it, and every write is conditional on the revision
  read (`409 MDM_SETUP_CHANGED`). Every credential change is `logOrFail`
  before its write.
- **The topic.** A certificate is matched to the sealed key, then to the
  topic rule: a renewal keeps the topic, a different one goes only through
  `replace` naming the current topic, and no new key is made while a
  certificate is installed.
- **Reminders** (30, 14, 3 days, and expiry) run only from the MDM sweep
  (`MDM_SWEEP=off` stops them), are held by a global `notifications` pause,
  and are claimed by a conditional write before the security alert.
- **0100** holds one row, never deleted, with the model's lists, sealed
  shapes, all-or-nothing credentials and the topic's form.

Behavioural proof: `e2e-mdm-setup.mjs` (ports 4071–4072, in `run-e2e.sh`).
Unit: `unit-mdm-setup.mjs` (in CI). Browser: `e2e-ui.mjs`
(`mdmSettingsUi`). **No real Apple or Google credential has been used.**

0.84 extended §92 for step 6. There are now five purposes
(`rem0te-mdm-profile-sign-v1` joins them), ten writes and six deletes. The two
in-memory openers, `openPushIdentity` and `openProfileSigner`, are the only
returns that carry a key, and §93 holds their callers.

0.85 extended §92 for Android. There are now eleven writes (the recorded
quota, `PUT android/quota`) and still six deletes. A third opener,
`openAndroidCredential`, returns the service-account key in memory for
Google's token exchange, and §94 holds its one caller. `mdm/setup/` still
calls nothing: Android's calls are `drivers/android/amapi.ts`'s.

§93 (0.84) is Rem0te as the Apple MDM server: M2 of `docs/own-mdm.md`,
enrollment, check-in and inventory. **Nothing has run on a real iPhone or
iPad, and no real APNs call has been made.** (§92 is 0.83's.)

- **Hosts.** §90's provider-host check is now an exact allowed list:
  `api.push.apple.com` once, as `APNS_ORIGIN` in `mdm/apple/apns.ts`, and
  nowhere else (no sandbox host).
- **One push site.** `apns.ts` is the only importer and caller of
  `common/safe-h2.ts`. safe-h2 is the only module that presents a client
  certificate, and it keeps every safe-https rule: a public name resolved and
  judged on connect, the checked address with SNI, TLS 1.2+, verified, h2
  only, no redirects, bounded. The body is exactly `{"mdm": PushMagic}`. The
  loopback stub is read only in `apns.ts`, through `testLoopbackH2Allowed`
  (`NODE_ENV=test`, `https://127.0.0.1:<port>`).
- **Sealed in memory.** The push identity is opened only by
  `AppleMdmService.pushPass`, the profile signer only by
  `AppleEnrollmentService.claim`. The profile key is sealed before the
  `logOrFail` and the write.
- **The CA is not the portal's.** Nothing in `apps/api/src` names step-ca,
  its directories or keys, and nothing in `mdm/` spawns a process. The CA is
  `deploy/mdm-ca/rem0te-mdm-ca-setup.sh`:
  - a pinned SHA-256 and its own user;
  - `127.0.0.1` only;
  - ACME with `device-attest-01` and Apple attestation only;
  - SCEP refused without `--prefix`;
  - keys never overwritten.

  The Caddyfile has exactly one step-ca route, `/acme/rem0te-mdm/*`, verified
  against the CA root, commented out until deploy. From 0.84.1 it must carry
  `header_up Host {host}`: Caddy sends an https upstream its own address as
  Host, and step-ca's directory then named `127.0.0.1:9451`.
- **Closed commands.** The request types (the five inventory commands, in
  order) and the command, device and link states are 0101's CHECKs, word for
  word. No lock, erase or other request type exists in `mdm/apple`.
  `ACCESS_RIGHTS` is one constant, 1309: erase (8) is granted at enrollment
  (decision 25) but never sendable, because no such request type exists. It is named only by
  `protocol.ts` and `profile.ts`. Every command body comes from its type
  (`commandFor`).
- **Verified first.** `checkin` and `server` call `verified()` (the detached
  CMS against the uploaded device CA) before parsing. A refusal is a 401
  with no body. Every message after `Authenticate` must match the UDID and
  the certificate SHA-256. `Authenticate` needs the push topic and iOS 16,
  and consumes a claimed link inside its transaction. The three device routes
  are `@Public` and rate-limited. The raw body is bounded (64 KB / 2 MB) and
  applied only to `AppleDeviceController`.
- **Links.** Creating one is Platform Admin, then `assertFresh` naming
  `mdm.enroll` (§62, default `off`); revoking never asks. The token is 32
  random bytes shown once, and only its SHA-256 is stored. The claim and the
  consume are single conditional updates, and only `AppleEnrollmentService`
  writes links. 0101 caps a link at 24 hours and makes its final states
  final.
- **No PKCS#12** anywhere. A SCEP identity comes only from
  `scepTestIdentity` (`NODE_ENV=test`, `127.0.0.1`), and production is ACME,
  hardware-bound and attested.
- **Writers.** Only `AppleMdmService` writes `AppleDevice` and
  `AppleCommand`. The Apple code writes no `MobileDevice`, `MdmCommand` or
  connector; the sync does. The only Apple connector it creates is an
  enabled `apple` one, in `ensureAppleConnectors` (0.85 adds `android`, §94).
- **Digest.** SHA-1 is accepted in `Mdm-Signature` for now (decision 28).
  Every verified message records its digest in `AppleDevice.signatureDigest`,
  and `SIGNATURE_DIGESTS` is 0101's CHECK. Revisit once real devices have
  checked in.
- **Kept.** No IMEI, MEID, phone number, MAC, user or UnlockToken column, and
  the check-in reads none of them. Links are corporate only. No push token or
  magic in an audit row, a log line or the admin view.
- **No new sweep.** `AppleMdmService.pass` runs only from
  `MdmSyncService.sweep`, so `MDM_SWEEP=off` stops pushes, re-queues and
  expiry. No Apple code consults a pause: check-ins are always answered and
  inventory is not held, as in the design's containment table.

Behavioural proof: `e2e-mdm-apple.mjs` (ports 4061–4064, in `run-e2e.sh`).
It needs `MDMB_BIN` (mdmb built at a pinned commit) and `STEP_CA_BIN`
(step-ca v0.30.2, SHA-256 pinned), which CI's e2e job provides. It runs a
scratch step-ca from the real setup script under `--prefix`, ACME on loopback
without attestation, mdmb through SCEP, and a loopback HTTP/2 APNs stand-in.
Unit: `unit-mdm-apple.mjs` (in CI). Browser: `e2e-ui.mjs`
(`mdmSettingsUi`).

§94 (0.85) is Rem0te as the EMM for Android, M3 of `docs/own-mdm.md`. It
covers enterprise sign-up and a read-only inventory through Google's Android
Management API. **No real Google API has been called, no enterprise has been
created and no device has enrolled.** (§93 is 0.84's.)

- **Hosts.** §90's allowed list adds `oauth2.googleapis.com` and
  `androidmanagement.googleapis.com` (and the scope identifier), each once,
  as constants in `mdm/drivers/android/amapi.ts`. §90's host pattern also
  catches any other `googleapis.com` or `enterprise.google.com`. The web
  builds the enrollment link, in `android-emm-steps.tsx` only.
- **One client.** `amapi.ts` is the only Google call site, and it uses only
  `safe-https`: `safeGet`, `safePost` and `safePatch`, which is new. The
  stand-in is `AMAPI_TEST_BASE_URL`, read once in `amapiTestBase()` through
  `testLoopbackAllowed`. Under `NODE_ENV=test` without one, every call is
  `not_ready` before any request. `TEST_QUERY` admits up to 800
  characters and only nine escapes (`: / ? = & , ( ) +`, for AMAPI's
  escaped queries); `%3C` and every other escape stay refused. `shape.ts` is pure: it imports
  `node:crypto` and `../../model`, and reads no clock.
- **No destructive command.** Nothing deletes a device or calls
  `safeDelete`. The client's writes are `signupUrls.create`,
  `enterprises.create`, the default policy's `policies.patch`,
  `enrollmentTokens.create` and, from 0.86, `devices.issueCommand` for the
  three lost-device commands only (§95).
- **The policy** is exactly `softwareInfoEnabled` and
  `applicationReportsEnabled`, and `networkInfoEnabled` appears nowhere.
  `devices.list` asks only `DEVICE_FIELDS`. Only `COMPANY_OWNED` is
  corporate, so a personal device is `byod` and its serial is dropped.
- **Sign-up.** The state is 32 random bytes, and only its SHA-256 is stored,
  for at most an hour (0102). The callback is `@Public` and rate-limited,
  because the session cookie is `SameSite=Strict`. It works in this order:
  1. it claims the state with **one conditional update**
     (`open → claimed`, unexpired), before reading anything;
  2. it re-checks the Platform Admin, the unbound business, the pause and
     the token, all before `enterprises.create`;
  3. it writes `logOrFail`;
  4. it writes `claimed → bound` and the enterprise in one transaction.

  It answers only a 303.
- **Who.** Every Platform Admin write calls `assertFresh` with a literal
  key. The test, the quota, a sign-up and the policy name `mdm.setup`. A
  token names `mdm.enroll`, now *Mobile enrollment links and tokens*.
- **Containment.** Every outbound call follows its `integration` pause
  check. The test checks the global pause; the rest check the business's.
- **Tokens.** Google's access tokens live in one unexported in-memory map,
  keyed by a SHA-256 of the credential. An enrollment token's value is shown
  once, after its `logOrFail`, and never stored. Audit rows carry ids.
- **Writers and openers.** Only `AndroidEmmService` writes `AndroidSignup`
  and `AndroidEnterprise`. `openAndroidCredential` is the third opener (§92),
  and only `AndroidEmmService` calls it. The sync creates connectors in
  exactly two places: `ensureAppleConnectors` and `ensureAndroidConnectors`,
  which makes one `android` connector per bound enterprise, named by its id.
- **No new sweep.** `AndroidEmmService.pass` and `ensureAndroidConnectors`
  run only from `MdmSyncService.sweep`.
- **Operations** were read for at most 250 devices a pass in 0.85. From
  0.86 (decision 30) none is listed: only the Operations of open commands
  Rem0te issued, each by its own name (§95).

Behavioural proof: `e2e-mdm-android.mjs` (ports 4081–4083, in `run-e2e.sh`).
It runs against an AMAPI-shaped loopback stand-in and simulates Google's
redirect without a cookie, including five racing callbacks. Unit:
`unit-mdm-android.mjs` (in CI). Browser: `e2e-ui.mjs` (`mdmSettingsUi`,
steps 3–6 from seeded rows).

§95 (0.86) is lost-device commands, M4 of `docs/own-mdm.md`: lock, start
lost mode and stop lost mode, on Rem0te's own Apple MDM and Android EMM.
It is the first time Rem0te sends anything to a phone or tablet. **No real
device has received a command, and nothing has called Apple or Google.**
(§94 is 0.85's.)

- **Three kinds, never more.** `mdm/lost-device.ts` is pure (it imports
  only `./model`, no clock) and holds `LOST_DEVICE_KINDS` (`lock`,
  `lost_mode_start`, `lost_mode_stop`), the request's checks (at most 160
  printable characters, no controls or bidi overrides, `PHONE_RE`; refused,
  never trimmed) and the device's refusals:
  - Apple lost mode only when the device reported `supervised === true`
    (unknown is not supervised), and only under device enrollment;
  - Android lost mode only on a `corporate` device;
  - a lock on every enrolled device;
  - no message where the platform shows none (an Android lock).

  The console's buttons are that function's answer (`actions`). Erase,
  wipe and retire are in no list, CHECK or command table (M5).
- **One sender.** `MdmActionService` is the only caller of a driver's
  `send()`. In order:
  1. `visibleForAct`: scope with `mobile:view`, then `mobile:act`
     (`MOBILE_ACT_REQUIRED`), then the scoped read (another business's
     device is a 404);
  2. the request;
  3. `assertFresh` naming `mdm.act`;
  4. the device's refusals;
  5. the `actions` pause, and for Android `integration`;
  6. `MDM_COMMAND_REQUESTED` with `logOrFail`;
  7. the `MdmCommand` row (`origin: portal`, queued, Rem0te's own id);
  8. `send()`;
  9. one conditional move from `queued` through the state machine.
- **Who.** `mobile:act` is a business capability. It is named only by
  `capabilities.ts`, the controller and `MdmService`. It is never a Business
  User default, a legacy role's or a preset's. `POST
  /mobile-devices/:id/commands` is the one write on the controller.
  `mdm.act` is a §62 key, default `off`.
- **Nothing kept.** The message and phone number reach only the driver. Audit
  meta says `hasMessage` / `hasPhoneNumber`. Nothing in the service logs, and
  `MdmCommand` has no column for them. Apple's queue holds them only on an
  open `DeviceLock` or `EnableLostMode`, and 0103's trigger clears them when
  the command is final.
- **Apple.** Only `queueLostDevice` queues the three lost types. It
  re-checks that the device is enrolled in that business and supervised for
  lost mode, and pushes at once. The device fetching the command is the
  acceptance; `Acknowledged` is completion. Under an `actions` pause,
  `next()` hands out only inventory and the push skips a device whose only
  work is held. This is the one pause the Apple code consults (§93 amended).
- **Android.** `devices.issueCommand` bodies are built only for `LOCK`,
  `START_LOST_MODE` and `STOP_LOST_MODE` (`commandBody`; anything else is no
  body and no request), and only the driver's `send()` calls it. The
  Operation is the acceptance, and its name is the command's id. Decision
  30: no Operations listing anywhere; the sync reads only the Operations of
  open commands Rem0te issued, each by name. `TEST_LOOPBACK` admits `:` in a
  path, for Google's custom methods on the stand-in.
- **0103** re-makes the Apple request-type CHECK with the three lost types
  (still no `EraseDevice`), CHECKs a portal command's kind, requester and
  id, holds one open portal command of a kind per device (partial unique
  index), and bounds and clears the lock-screen text.

Behavioural proof: `e2e-mdm-android.mjs` (the sends, the pauses, Operations
by name) and `e2e-mdm-apple.mjs` (the queue, held under a pause, mdmb's
`Error`), both in `run-e2e.sh`. Unit: `unit-mdm-lost-device.mjs` (in CI).
Browser: `e2e-ui.mjs` opens and cancels the lock dialog.

§96 (0.87) is navigation preferences, favourites and recent items
(`docs/NAVIGATION_ARCHITECTURE.md`). **Navigation is presentation, never
access control**: hiding a menu entry hides a link, and every page and route
still checks for itself. (§94 is 0.85's; §95 is 0.86's, #205.)

- **Own rows only.** `UserNavPreference` and `UserNavItem` are read and
  written only in `navigation/navigation.service.ts`, every call naming
  `userId: actor.userId`. No route names another person. One exception
  (0.89): `navigation/my-device-items.ts` reads the caller's own `device`
  items (one `findMany`, `take: 50`) for the device list's *My favourites* /
  *Recently opened* filter (`mine`), which the list ANDs with its own
  `scopedWhere`; unread is nothing, and `mine` is refused in a rule.
- **A workspace is a menu (0.90).** `workspace` (`all`, `l1`, `l2`, `l3`,
  0105's CHECK, model.ts `WORKSPACES`, the web's `lib/workspace-modes.ts`,
  in order) is stored and returned and read for nothing else.
  `workspace-modes.ts` is pure and names no capability or role, and
  `sidebarItems` only filters `visibleItems`, so a workspace never shows an
  entry `show` hides.
- **A kind and a reference, never a name or URL.** A record id, or a console
  path (`PAGE_REF` in `navigation/model.ts`, the same expression as 0104's
  CHECK, at most 120 characters). The web sends `{ kind, ref }` only.
- **Named through the record's own rule on every read**: the device list's
  `scopedWhere`, `GET /businesses`' and `GET /sites`' `listWhere`, the
  library's `libraryWhere` + `viewOf` (`script-library/access.ts`, pure, which
  only search, navigation and (0.112) the pending-approvals indicator import). Losing access hides an item; saving one
  not visible is a 404, as is a context customer the caller cannot list.
- **Bounded**: 50 favourites (`FAVORITES_FULL`) counted, and recent items
  trimmed to 15, inside the write's transaction, after a per-person
  `pg_advisory_xact_lock`. Not audited, nothing logged.
- **Closed lists agree** in order: `model.ts`'s modes, densities, nine group
  ids, lists and kinds, 0104's CHECKs, and the web menu's group ids.
- **Search's 0.87 groups.** Scripts through `anyRight`, `libraryWhere` +
  `listScope` and `viewOf`; policies (patch and automation, not restart
  windows) through `computers:view`, then each one's own `scoped()`, with a
  non-admin's candidates limited to `actor.businessId`.

Behavioural proof: `e2e-nav-prefs.mjs` (port 4101, in `run-e2e.sh`). Unit:
`unit-navigation.mjs` and `apps/web/scripts/unit-nav-model.mjs` (both in CI;
the second also proves every pre-0.87 URL in `docs/NAVIGATION_MIGRATION.md` is
reachable and Standard mode hides no page). Browser: `e2e-ui.mjs` (`navShell`).


§97 (0.92) is the eight questions every alert answers (directive §16), display
only. `monitoring/alert-questions.ts` is pure: it imports only
`common/connectivity` (itself import-free), reads no clock, and its one
caller is the alert detail. **Stale or missing telemetry is never healthy**:
an agent-sourced alert is *Current* only inside `HEARTBEAT_STALE_MS`, *Stale*
past it and *Unknown* with no report. **Only a measurement verifies**: a
person's resolve is *By a person*, a monitor's `Closed:` note and a clear with
no agent report inside the window are *Not verified*. The ticket question
exists only with a ticket or a configured connector, learnt from
`PsaService.configuredFor` (a read); the alert detail sends nothing. Unit:
`unit-alert-questions.mjs` (in CI); browser: `e2e-ui.mjs`
(`alertExplanation`).

§98 (0.93) is the background tools, presented (directive §13): display only,
and **nothing widens who may run a tool**. `apps/web/lib/tool-ops.ts` is pure
(no import, no clock, no fetch), and `tool-chrome.tsx` makes no request.
Deadlines come only from dates the server sent (`deadlineText` returns null
without one), and every `TOOL_FIXES` code is one the API returns. `GET /audit`
takes `resourceId` only after `resolveScope`, as an equality next to the scope.
It refuses a malformed id (`BAD_RESOURCE_ID`) and an unknown action
(`BAD_ACTION`, formerly a 500). 0106 indexes `(resource, resourceId)`. The
terminal and files tabs keep their capability checks. Unit:
`apps/web/scripts/unit-tool-ops.mjs` (in CI). Behavioural:
`e2e-terminal.mjs` (audit by record, other owner gets nothing). Browser:
`e2e-ui.mjs` (`terminalPanel`, `filesPanel`).

§99 (0.94) is patching, guided (directive §14), display only.
`apps/web/lib/patch-lifecycle.ts` is pure (no import, no clock). It holds the
eleven stages, the per-update labels (`UPDATE_STATE`, exactly the API's
`UpdateState` union), plain-English ownership (`OWNERSHIP`, exactly
`posture.ts`'s `MANAGERS`) and two policy templates. **A stage is marked only
from a fact**: *Downloaded* is Windows Update's scan-time flag, *Installation
started* is the plan handed out, *Restart completed* is a boot after the
result, and each says what Rem0te cannot see; *Not reported* never means done.
**A template never makes a policy install or restart**: it has no devices,
rings, reboot, restart, RustDesk exception or reason, applying one only fills
the form (no `setPicked`, `setReboot`, `setRestart`, `mutate`), and the picker
and the lifecycle card make no request. The device's `managed_elsewhere`
refusal is unchanged. Unit: `unit-patch-lifecycle.mjs` (in CI); browser:
`e2e-ui.mjs` (`patchLifecycleUi`, the policy form's template).

§100 (0.95) is software and automation, guided (directive §15), display
only. `apps/web/lib/automation-guide.ts` is pure (no import, no clock), and
`components/automation/guide.tsx` makes no request. Search and filters only
narrow what the catalog, library and schedule reads returned.
`SOFTWARE_FAILURES` explains exactly the reasons the agent's `software.go`
reports, and nothing it never reports; an unknown reason shows its own words.
**A script version's steps never claim the signer's allowlist**: `scriptStep`
reaches at most *Reviewed*, and the Run panel stays the one place that says
whether a version is allowlisted. The new schedule's review is text above the
unchanged button (one `create.mutate`, the same `disabled` rule). No
alert-triggered remediation builder is drawn (roadmap 2b, deferred). Unit:
`unit-automation-guide.mjs` (in CI); browser: `e2e-ui.mjs`
(`automationGuideUi`, the schedule review).

§101 (0.96) is guided setup (directive §18, UX P1-10a). `/setup` reads
`GET /setup/status` (`PlatformAdminGuard`) and writes only `PUT
/setup/steps/:step/skip`. `apps/api/src/setup/setup-steps.ts` is pure (no
import, no clock): the eighteen steps in the directive's order, each judged
from facts the existing reads already hold (the posture, the services, the
counts). **A step is done only from a fact**; what could not be read is
*Unknown*, never done. RustDesk reach from outside and backups of this server
are never done. `SetupService` writes only `PlatformSettings.setupSkipped`
(one conditional `updateMany`). Only `OPTIONAL_STEPS` may be skipped
(`STEP_NOT_OPTIONAL` before the write; 0107's CHECK names the same list in
order), and a skip is audited (`SETUP_STEP_SKIPPED` / `_RESUMED`). PSA and AI
are optional, and setup is complete with every optional step skipped (S-5).
The signer is asked only `configured()`, and no key or sealed value reaches
the reply. Monitoring is counted from `RECOMMENDED_KEYS`, because §51 lets
only the engine and the admin service read `RECOMMENDED`. Unit:
`apps/web/scripts/unit-guided-setup.mjs` (in CI); browser: `e2e-ui.mjs`
(`guidedSetupUi`). 0.97 (P1-10b): the page also posts to exactly three
existing routes, its steps' own checks (`/admin/public-address/check`,
`/email/settings/test`, `/ai/settings/test`), and nothing else. RustDesk reach
reads hbbs only through `EnrollmentService.peerRegisteredWithHbbs` (§36's
shared snapshot); setup spawns nothing and opens no socket. `install.sh`
deletes `SEED_ADMIN_PASSWORD` from `api.env` after the seed and prints `/setup`.


§109 (0.113) is Administration → Integrations (`/settings/integrations`), a
**read-only** page. `GET /admin/integration/overview` (Platform Admin) reads
the loaded peers file and the mappings: hosts, profiles, pinning and key
**ids**, never a key; it writes nothing and contacts no peer. `GET
/admin/integration/peers/:id/capabilities` answers only for a peer the file
names, checks the global `integration` pause first, then reads through the one
shared `peerCapabilities` cache (§16, 0.102), and writes nothing. The page has
no mutation. Peers stay in the root-owned file: nothing in the console adds or
changes one. With no peer it says so in one line (S-1), which `e2e-ui.mjs`'s
standalone walk allows only there. Unit: `unit-integrations-overview.mjs` (in
CI); browser: `e2e-ui.mjs` (`integrationsUi`, against the reference peer).

§110 (0.116) is bounded retry (roadmap 2.2, `docs/approved-actions.md`). A
request on the Actions tab may ask, never by default, for up to two retries
after a passing failure. The agent is unchanged: a retry is an ordinary
signed plan with its own job id.

- **One pure module**, `actions/retry.ts` (node:crypto, the canonical JSON,
  the script-run id, catalog types), on the signer build's ALLOWED list. It
  holds the bounds (`RETRY_MAX` 2, `RETRY_WITHIN_HOURS` 24), the closed list
  of passing failures (`window_closed`; `expired`, `remote_session_open`,
  `session_state_unknown`; `download_failed`), `retryRefusal` (not
  `repeat.safe`, or a script run), `retryDue` and `retryPlanProblem`.
- **Approval.** The allowance is `{ max: 1 | 2, withinHours: 24 }`, admitted
  by `admitRetryAllowance` after admission and the pause, portal requests
  only, and part of the proposal's identity. The approval page shows it, and
  the WebAuthn challenge and `/decide` use `approvalDigest` (the plan digest
  and the allowance under `rem0te-retry-v1\n`).
- **The signer decides.** `POST /internal/v1/plans/:id/retries` admits the
  plan like any other, checks the pause, then `signRetry`: an original job
  (never a retry) that is SIGNED with an allowance, `retryPlanProblem` (the
  same action, params, reason, requester, origin, policy and display;
  approved computers with their approved identity; at most `max` per
  computer from its own ledger; a window from now, no longer than the
  approved one, ending within 24 hours of it), and every approver still on
  the roster for the business (`approver_removed`). The retry carries the
  original approve decisions. The capability is `retries: 1`.
- **The portal decides when.** `ActionsService.createPlan` refuses an unsafe
  action (`RETRY_NOT_SAFE`) and anything but a person's plain portal request
  (`RETRY_NOT_ALLOWED`), needs the capability (`SIGNER_TOO_OLD`) and cancels
  a proposal whose echoed allowance differs. `ActionRetryService`
  (`ACTION_RETRY_SWEEP`, every 60 s) rolls up closed windows, waits 15
  minutes after an answered failure (shortened only under `NODE_ENV=test`)
  and for the device to report, waits out an `actions` pause, claims the
  target by one conditional update from null, then calls `createPlan` as the
  requester with `retryOf`. It never calls the signer itself and writes no
  `ActionJob`; only it writes a target's `retryState`. Every outcome is
  audited on the root job (`ACTION_RETRY_REQUESTED`, `_REFUSED`,
  `_EXHAUSTED`).
- **0111** bounds `retryMax` and `retryAttempt` to 1–2, keeps a retry from
  allowing retries, and closes `retryState` (`claimed`, `requested`,
  `refused`, `exhausted`).
- **The console** offers the option unticked, only for an action safe to
  repeat and only when `GET /actions/catalog` says `retries` (the signer's
  capability, read at most once a minute).
- `ACTION_RETRY_SWEEP=off` is exact, exported by `run-e2e.sh`, set by
  `e2e-ui.mjs` and named in §84's `OFF_SWITCHES`. **Never set it in
  production.**

Reinstall the approval signer from 0.116 before relying on it. Behavioural
proof: `e2e-action-retry.mjs` (ports 4111–4113, `RELEASE_BIN` / `ACTION_SIM`,
in `run-e2e.sh`). Unit: `unit-action-retry.mjs` (in CI) and
`unit-approval-signer.mjs`. **No retry has run on real Windows.**

§111 (0.117) is patch blackout windows (`docs/staged-patching.md`). **It is
the portal's hold, never a security boundary**: the signer and the agent know
nothing of it (§111 checks that neither names one), and nothing is relaxed.

- **One pure module**, `blackouts/blackout.ts` (no import, no clock).
  `heldPlan` holds every `windows.update.install`, every deployment and
  software-deployment ring, and every `underPolicy` plan. A person's own
  request on the Actions tab is not held. Changed in 0.303.4 at the owner's
  decision of 2026-12-27: every plan a rolling Proxmox VE maintenance makes
  for a step (`pveRollout`) too, so one approved before a blackout began is
  not delivered while it is in force.
- **Decided once.** `createPlan` refuses a held plan (`BLACKOUT_ACTIVE`)
  before the signer is asked, and stores the decision as
  `ActionJob.blackoutHeld`. `forHeartbeat` holds only a held PENDING
  target's first delivery, never a redelivery. Those are the only two
  `activeFor` calls in `ActionsService`. The patch policy, restart window and
  automation sweeps skip quietly. The retry sweep counts `BLACKOUT_ACTIVE` as
  "not yet".
- **Writers.** Only `BlackoutService` writes `PatchBlackout`, and nothing
  deletes one. 0112 CHECKs the name and the 31-day span, makes ending
  all-or-nothing, and its trigger refuses any change but ending an open one.
- **Who.** Every customer's blackout (`customerId` null) is a Platform
  Admin's. A customer's follows restart windows' `editRefusal`.
- **Setting never asks.** Ending one early, or cancelling one not yet
  started, names `patching.blackout` (§62, default `off`) before the one
  conditional write. Both are audited (`PATCH_BLACKOUT_SET` / `_ENDED`).

Unit: `unit-blackouts.mjs` (in CI). Behavioural: `e2e-blackouts.mjs` (ports
4121–4123, `RELEASE_BIN` / `ACTION_SIM`, in `run-e2e.sh`). It refuses a
database with an open blackout for every customer, because that would hold
every other suite's plans. **Never used on the fleet.**

§112 (0.118) is KB and CVE references (`docs/staged-patching.md`). A
reference only: nothing installs, refuses or alerts on one.

- **One pure module**, `patching/references.ts` (no import, no clock), with a
  byte-identical web copy, `apps/web/lib/patch-references.ts`: `KB_RE`,
  `CVE_RE`, `MAX_CVES` (20), the four link hosts (`REFERENCE_HOSTS`: Microsoft
  support, the Update Catalog, MSRC, NVD), `cleanCves` and `parseReference`.
  Every link is https to one of them, built only from a number that passed
  the pattern; the console's one anchor opens it with `noopener noreferrer`.
- **The agent** reads `IUpdate.CveIDs` in `wua.ps1`'s `Describe` and checks
  each id there and again in Go (`cleanCVEs`, `cveRE` the same source as
  `CVE_RE`, `MaxCVEs`); `Eligible` never reads it. The heartbeat script's
  scan does the same. `posture.ts` writes the pattern out, because the
  approval signer's build loads it and not `references.ts` (§14).
- **The search**, `GET /patching/references`, asserts `computers:view`,
  parses the query before any read, reads only under
  `endpointVisibilityWhere` AND ACTIVE, and writes nothing (no audit row).
  It counts Windows computers that never reported, so nothing missing is
  read as patched.

Publish the 0.118 agent for CVE ids; older agents report KB numbers only.
Unit: `unit-patch-references.mjs` (in CI). Behavioural:
`e2e-patch-references.mjs` (port 4131, in `run-e2e.sh`) and the Go
`TestScanKeepsOnlyWellFormedCVEs`. **No real Windows Update scan has
reported a CVE yet.**

§113 (0.119) is installed software from the Linux and macOS agents
(`docs/inventory.md`). They stay read-only (§24, §32).

- **Linux.** `software_list` asks only `dpkg-query -W` (leaving out what
  apt's `extended_states` marks automatic) and `rpm -qa`.
- **macOS.** It reads only the bundles under `APPS_DIR` and one folder
  below, skips symbolic links, and converts a binary `Info.plist` only
  through §32's one `plutil -convert xml1 -o - "$plist"`.
- **One emitter.** `software_fields` in `posix-agent.ts` reduces every field
  as `txt` does, caps at the server's 500 (`LIMITS.software`) and counts
  before the cap (`softwareTotal`). A platform that cannot list sends
  nothing, never an empty list.
- **The server** takes the total as `softwareCount` only when it is at least
  the list's length, and never diffs a cut list for change history.
- **The Software tab** shows a read-only agent's list with no Managed
  software and no Uninstall.

Behavioural: `e2e-linux-agent.mjs` and `e2e-macos-agent.mjs` (both in
`run-e2e.sh`). **Never run on a real server under systemd or on a Mac.**

§114 (0.120) is Windows security checks and stored findings
(`docs/security-findings.md`, roadmap `sec.assessment-windows`). Read-only: a
finding is the portal's judgement of evidence the computer reported, and
nothing changes on the computer.

- **The collector.** `security_baseline` is one more catalog key, inside §86's
  guarded palette block. It reads registry values from one closed list
  (`REG_VALUES` in `catalog.ts`, rendered into the agent by `psSpecLines`),
  SMB 1.0, Device Guard, the Guest account by its RID, Defender's preferences
  and the listening TCP ports. Exclusions are only counted
  (`Get-Rem0tePalCount`): their paths never leave the computer. No command
  line, executable path, account name or SID is read. An unreadable value is
  `unreadable`, never a default.
- **Pure.** `catalog.ts` stays import-free. `security-center/controls.ts`
  imports only `node:crypto`, `interpret.ts` and a type from `catalog.ts`, and
  reads no clock. `security-schedule.ts` imports only `./catalog`.
- **Unknown and stale are never pass.** A judge that cannot read its value is
  unknown, and a Windows default is used only where Windows documents it, with
  the evidence saying so. A finding older than its control's freshness limit
  (four days) reads as unknown, computed on read (`effectiveStatus`). The five
  0.76 keys are judged through `interpret.ts`.
- **One writer, one call site.** Only `SecurityFindingsService` writes
  `EndpointSecurityFinding` and `SecurityFindingEvent`. `assess` is called
  once, in `DiagnosticsCatalogService.report`, after the run's conditional
  COMPLETED write. Its updates are conditional on the `checkedAt` it read, so
  an older result never overwrites a newer one. It writes no audit row and
  logs no evidence. An event is a status change only.
- **The route.** `GET /endpoints/:id/security-findings` is `computers:view`,
  through `assertEndpointInScope` and `endpointVisibilityWhere`, and has no
  write twin.
- **0113** CHECKs the statuses, severities, categories, methods and
  managed-by values in `controls.ts`'s order. Its triggers keep a finding in
  its computer's business and tenant, and delete a computer's findings and
  their history when it changes business.

Behavioural proof: `e2e-security-findings.mjs` (ports 4141–4142, in
`run-e2e.sh`). Unit: `unit-security-findings.mjs` (in CI; with `PWSH`, the
collector against stub cmdlets in three worlds).
**It has never run on real Windows.**

§115 (0.122) is the Security Posture and Endpoint Health scores
(`docs/security-scores.md`, roadmap `sec.scores`). Two independent 0–100
numbers, display only: nothing is enforced, alerted or sent on a score.

- **Pure.** `security-center/scores.ts` has one import, a type-only import of
  `./controls`, and reads no clock, environment or database. Every time is
  epoch milliseconds passed in.
- **A missing fact is never a number.** Only `pass` and `fail` are decided,
  and only `pass` adds passed weight. Unknown, stale (past the control's
  freshness limit), excepted and unsupported controls count neither way:
  they only lower coverage. An exception is read before the stored status.
  An absent or stale health input lowers coverage, never the score.
- **No score below 50% coverage** (`MIN_COVERAGE`), for both scores: `score:
  null`, shown as *Not enough evidence*. **A failed critical control caps the
  posture score at 49** (`CRITICAL_CAP`); a stale or excepted one does not.
- **The route.** `GET /endpoints/:id/security-score` is `computers:view`,
  scoped exactly as the findings route (`assertEndpointInScope`, then
  `endpointVisibilityWhere`), and has no write twin. Backups and alerts are
  not health inputs, because they need `backups:view` and
  `monitoring:alerts`, and a score built from them would leak them.
- **One writer.** Only `SecurityScoresService` writes `EndpointScoreDaily`,
  in one upsert of today's (UTC) row; nothing audits or logs a score.
  0114's trigger refuses any other day, keeps a row in its computer's
  business (the 0113 function) and drops a moved computer's rows. Its
  CHECKs hold the ranges, the bands against the score, and no number under
  50% coverage.
- `SCORE_SWEEP=off` is exact. It is exported by `run-e2e.sh`, set by
  `e2e-ui.mjs` and named in §84's `OFF_SWITCHES`.

Behavioural proof: `e2e-security-scores.mjs` (ports 4161–4162, in
`run-e2e.sh`). Unit: `unit-security-scores.mjs` (in CI); browser:
`e2e-ui.mjs` opens the device's Security tab.
**No score has been computed from a real Windows fleet.**

§116 (0.123) is the Security & Compliance Center (`docs/security-center.md`,
roadmap `ux.security-center`, `sec.score-rollups`,
`sec.security-view-capability`): roll-ups per customer and site, findings
across devices and JSON/CSV reports. Read-only, display only.

- **Pure.** `security-center/rollups.ts` has one import, `./scores` (itself
  pure, §115), and reads no clock, environment or database. Every time is
  passed in.
- **A device with no number never moves a mean.** A level's figure is the
  mean of the devices with a number. *Not enough evidence*, no recent
  snapshot (newest row older than yesterday, UTC) and not applicable are
  counted apart, before the one place a score is summed. Coverage is the
  mean over devices the score applies to, a missing snapshot counting 0.
  **No roll-up figure below 50% coverage.** A trend point is one day's
  stored rows, or a gap; history is never recomputed.
- **`security:view`** is a business capability in no default, legacy role
  or preset, named only in `capabilities.ts`, the Center's service and controller and (0.124) the exceptions service and
  controller. A Business Owner and a Platform Admin hold it. A technician's
  computers come only from a grant carrying it
  (`endpointRestrictionWhere(actor, CAP.SECURITY_VIEW)`).
- **The routes.** Six GETs under `security/compliance`, each
  `@RequireCapability(CAP.SECURITY_VIEW)`; no write route. Every service read
  starts in `scope()`: `security:view`, then the business (another
  business's customer or site is a 404), then `endpointVisibilityWhere` AND
  the grant. The device routes (`security-findings`, `security-score`) keep
  `computers:view`: an existing route gets no new restriction in 0.123.
- **Exports** (findings and device scores, CSV and JSON) are refused above
  `EXPORT_MAX_ROWS`, never cut, and audited as `REPORT_EXPORTED` with
  `logOrFail` before they leave. The meta is the report, format, row count
  and filters (ids and closed-list values), never a name, evidence or score.
- **"compliant with"** appears nowhere in the Center's UI, API or doc; the
  statement says *aligned with*. PDF, branding and scheduling are
  `sec.reports`.
- **Navigation.** The two menu entries show only with `security:view`; that
  is presentation (§96).

Behavioural proof: `e2e-security-center.mjs` (port 4171, 4172–4173
reserved, in `run-e2e.sh`). Unit: `unit-security-rollups.mjs` (in CI);
browser: `e2e-ui.mjs` opens both pages with axe.
**No roll-up has been computed from a real fleet.**

§117 (0.124) is security finding exceptions (`docs/security-exceptions.md`,
roadmap `sec.exceptions`): accepting the risk of one failing security control
until a date. **An exception is never a pass.**

- **Pure.** `security-center/exceptions.ts` has one import, a type import of
  `./controls`, and reads no clock. It holds `NEVER_EXCEPTABLE` (every
  control the catalog marks `critical`), the reason (3–500) and expiry
  (1–365 whole days, default 90) rules, `exceptionStanding` /
  `exceptionHolds`, precedence (`pickException`: one computer, then a group,
  then the customer; then the latest expiry) and `endingFor`.
- **It holds only on its evidence.** An exception records the fingerprint of
  the finding it was granted from, and holds on a computer only while that
  computer's current, fresh, failing finding has exactly that fingerprint,
  inside its scope (`endpoint`, `group` membership, or the customer; never
  another business). Only `fail` can be excepted.
- **The effect.** The finding keeps its real status and shows *Excepted
  until …*. `scoredStatus` reads stale, then excepted, before the stored
  status, so an excepted control is neither decided nor passing: no penalty,
  lower coverage, the pass count unchanged. The score, the daily row
  (`postureExcepted`), the roll-ups and the Center count it apart; the
  Center's `fail` count still includes it.
- **`security:configure`** is a business capability in no default, legacy
  role, preset or seed. A Business Owner and a Platform Admin hold it; it
  implies nothing else. A group or customer-wide exception needs reach over
  every computer of the customer (`SCOPE_TOO_WIDE`).
- **Create**, in order: the capability, the scope (a finding the person
  cannot see is a 404), `CONTROL_NOT_EXCEPTABLE`, validation, `assertFresh`
  naming `security.exception` (§62, default `off`), `logOrFail`
  (`SECURITY_EXCEPTION_GRANTED`: ids, control, scope, expiry and
  `hasReason`, never the reason), then the one insert.
- **Ending.** Revoke is `security:configure` and never asks. Expiry
  (`expired`) and a changed fingerprint on a one-computer exception
  (`evidence_changed`) are ended by the score sweep's `reconcile`, and the
  latter also after a computer's findings are assessed. Every end is a
  conditional `updateMany` from `endedAt` null with `SECURITY_EXCEPTION_ENDED`
  in the same transaction. Only `SecurityExceptionsService` writes the table,
  and nothing deletes a row.
- **0115** CHECKs the scope's one target, the reason, the 365-day expiry and
  all-or-nothing ending; a trigger keeps the computer or group in the
  business, and another refuses any change but ending an open exception.

Behavioural proof: `e2e-security-exceptions.mjs` (port 4181, 4182–4183
reserved, `SCORE_SWEEP` on, in `run-e2e.sh`). Unit:
`unit-security-exceptions.mjs` (in CI); browser: `e2e-ui.mjs`
(`securityExceptionsUi`). **No exception has been used on a real fleet.**

§118 (0.125) is vulnerability exposure (`docs/vulnerabilities.md`, roadmap
`sec.vulnerabilities`): the CVE ids Windows Update attaches to the updates it
still offers a computer, ranked by the CISA KEV catalogue and FIRST EPSS when
a feed is on. **The feeds are off until a Platform Admin switches one on**
(owner decision D2), and **Unknown is never "not exposed"**.

- **Pure.** `security-center/vulnerabilities.ts` imports nothing and reads no
  clock or environment (`vulnFeedSweepEnabled` is handed `env`). Its
  `CVE_RE` is `patching/references.ts`'s and its 36-hour stale window is
  `patching/summary.ts`'s. `deviceExposure` decides, in order: not Windows
  (*Not assessed*), no agent version, an agent before 0.118 (CVE ids were
  added then), no scan, a stale scan (all *Unknown*, with the reason), then
  *Exposed* or *None reported*. Only an exposed or a stale scan's CVEs are
  carried; a stale scan's are *unconfirmed*, never exposed. Ranking is KEV,
  EPSS, CVSS (reserved, always null), computers exposed, unconfirmed.
- **One client.** The two hosts (`www.cisa.gov`, `api.first.org`) appear only
  in `feeds/client.ts`, as fixed constants. It makes one `safeGet`, bounded
  (30 s, 8 MB for KEV, 256 KB for EPSS), and nothing else in
  `security-center/` goes outbound. The stand-in is `VULN_FEED_TEST_BASE_URL`,
  read once through `testLoopbackAllowed`. EPSS is sent only batches of at
  most 35 ids that passed `CVE_RE`: CVE ids, never a computer, customer or
  count. KEV is one fixed download. Every row is parsed strictly; a bad row
  is dropped and counted, never repaired. (0.143 added the NVD and the
  Security Update Guide, §135; 0.157 adds `api.osv.dev` and one `safePost`,
  §149, so the client holds five hosts, six URLs, one `safeGet` and one
  `safePost`.)
- **Switching.** 0116 makes both `VulnFeedSetting` rows off and refuses
  deleting one. Only `VulnFeedService.setEnabled` writes `enabled`, Platform
  Admin only: on calls `assertFresh` naming `security.feeds` (§62, default
  `off`) before the conditional write; off never asks. Both are audited
  (`VULN_FEED_CHANGED`, the feed, before and after) in the same transaction.
  An off feed's stored rows are never read.
- **The sweep** (`VULN_FEED_SWEEP`; `=off` is exact, exported by
  `run-e2e.sh`, set by `e2e-ui.mjs`, in §84's `OFF_SWITCHES`) is the only
  fetcher. It fetches only a feed that is on and due (once a day, an hour
  after a failure) and checks the global `integration` pause first (it
  records `PAUSED` and asks nothing). Feed data older than three days is
  shown as stale with its age.
- **Reads.** Every route under `security/compliance/vulnerabilities` is a GET
  under `security:view` whose service method starts in the Center's
  `scope()` (§116). The device route keeps `computers:view` and the findings
  route's scope. The settings routes are `PlatformAdminGuard`. Both exports
  are audited with `logOrFail` (`REPORT_EXPORTED`: the report, the format,
  the closed filters and the row count, never a name or a CVE) before they
  leave.
- **Not in 0.125:** scores are unchanged, there are no vulnerability
  exceptions, no NVD or CVSS, no MSRC build matching and no third-party
  application CVEs (each a roadmap item). 0.143 (§135) adds the NVD, the
  Security Update Guide's build matches and exceptions; the hosts are four,
  each still only in `feeds/client.ts`.

Behavioural proof: `e2e-vulnerabilities.mjs` (port 4191, a loopback KEV and
EPSS stand-in on 4192, 4193–4194 reserved, `VULN_FEED_SWEEP` on every 2 s,
in `run-e2e.sh`). Unit: `unit-vulnerabilities.mjs` (in CI); browser:
`e2e-ui.mjs` (`vulnerabilitiesUi`).
**No real feed has been called from this server.** Never point a test at one.

§119 (0.126) is macOS and Linux security checks in the read-only agents
(`docs/security-findings.md`, roadmap `sec.assessment-posix`). The agents
report a closed set of security facts with the six-hourly inventory, and still
change nothing (§24, §32).

- **Exact, read-only commands.** Linux runs `ufw status`, `firewall-cmd
  --state`, `nft list chains` and `apt-config dump` (each through
  `sec_bounded`, a 10 s `timeout` when there is one), `findmnt -nvro SOURCE /`
  and `lsblk -nrso TYPE`, and reads `sshd_config` (and one level of
  `Include`), the dnf-automatic timer links, `automatic.conf` and the kernel's
  `lsm`, SELinux and AppArmor files, all under `SEC_ROOT` (empty outside the
  tests). macOS runs `fdesetup status`, `spctl --status`, `csrutil status`,
  the application firewall's `--getglobalstate` and `defaults read` of the
  Software Update settings, a configuration profile's first. No sudo; nothing
  is enabled, reloaded or written except `$TMPD`. §119 holds the exact list of
  what each block runs.
- **Omitted, never false.** A fact that cannot be read (no tool, not root, an
  unlisted answer, an unreadable sshd file before the value) prints nothing.
  Every line printed is a listed key and value; a value read into a variable
  is printed only from a case arm that matched. *Not set* is `default` /
  `unset` only when every file was read, and the judge names the documented
  default.
- **One emitter.** `security_fields` (posix-agent.ts) reduces each value like
  `txt`, takes letters-only keys once, at most 32 characters and `SEC_MAX`
  (24) facts, and sends nothing when nothing was read.
- **A closed parser.** `security-center/posix-facts.ts` imports nothing. It
  keeps only the reporting platform's listed keys and values and drops
  everything else. `assessInventory` is called once, from
  `EndpointInventoryService.completeCommand` after the SUCCEEDED write, and
  stores through the same conditional `store` as `assess`.
- **The controls** (`mac.*`, `linux.*`, method `inventory_v1`, 0117) live in
  `controls.ts`, whose imports §114 holds. `mac.filevault.enabled` and
  `linux.disk.root_encrypted` are critical (BitLocker's parity) and in
  `NEVER_EXCEPTABLE`. Scores and the Center count a computer's own
  platform's controls; the rest are unsupported.

Behavioural proof: `e2e-linux-agent.mjs` and `e2e-macos-agent.mjs` (in
`run-e2e.sh`). Unit: `unit-security-posix.mjs` (in CI; the generated blocks
run under sh against stubs).
**It has never run on a real Mac or a real Linux host.**

§120 (0.127) is security policies in audit mode (`docs/security-policies.md`,
roadmap `sec.policy-engine`): what each device should have, judged against
its security findings. **A policy reports and changes nothing on any
device**; enforcement is `sec.enforcement`, future scope (owner decision D3).

- **Audit only.** `POLICY_MODES` is `['audit']`, 0118 CHECKs the mode, the
  one policy insert writes `mode: 'audit'` literally and any other mode is
  `400 MODE_NOT_AVAILABLE`. No route, DTO or column can ask for enforce.
- **Pure.** `security-center/policies.ts` imports only `node:crypto`,
  `./controls` and `group-policy/precedence` (itself import-free) and reads
  no clock or environment. `policy-templates.ts` has one type import.
- **A revision** is `{ schema: 1, settings: [{ control, value }] }`, parsed
  strictly (`parseRevision`): only catalog controls that declare `desired`
  (an observation such as signature age never), `required` or
  `not_required`, nothing repaired. Its digest is a SHA-256 over the
  canonical JSON under `rem0te-security-policy-v1\n`. Revisions are never
  edited; the same document again is `409 REVISION_UNCHANGED`. Export, then
  import as a new revision, gives the same digest.
- **Precedence** is one device > device group > device type > OS > site >
  customer > every device (`WIDE_SCOPE_RANK`; the 0.35 `SCOPE_RANK` is
  unchanged). An exclusion takes a policy off a scope. Two assignments at
  the same level that disagree are a conflict: no value, judged `conflict`,
  never resolved in any input order. Every setting carries its reason in
  words and every candidate.
- **Compliant only from a current pass.** Unknown, stale, unsupported and a
  missing finding are `unknown`; an excepted failure (§117) is `excepted`;
  neither is ever compliant. A device with nothing required is "Nothing
  required", never compliant.
- **Writes.** Create, revise and assign run: `security:configure`
  (whole-customer reach, `SCOPE_TOO_WIDE`; a global policy is a Platform
  Admin's), validation, `assertFresh` naming `security.policy` (§62, default
  `off`), `logOrFail` (`SECURITY_POLICY_CREATED` / `_REVISED` /
  `_ASSIGNED`: ids, digests, scope and `hasReason`, never the reason or a
  name), then the one write. Removing an assignment never asks; it is a
  conditional `updateMany` with `SECURITY_POLICY_UNASSIGNED` in the same
  transaction. Only `SecurityPoliciesService` writes the three tables.
- **Reads** are six GETs under `security:view`, each starting in the
  Center's `scope()` (§116).
- **0118** CHECKs the mode, the name, the reason, the document's shape and
  each assignment's one target; its triggers keep a policy and its
  assignments in one business, refuse any edit of a policy or revision,
  allow an assignment only to be ended, and allow a delete only with the
  customer.

Behavioural proof: `e2e-security-policies.mjs` (port 4201, 4202–4203
reserved, in `run-e2e.sh`). Unit: `unit-security-policies.mjs` (in CI);
browser: `e2e-ui.mjs` (`securityPoliciesUi`).
**No policy has judged a real fleet.**

§121 (0.128) is management authority and policy drift, audit only
(`docs/security-policies.md`, `docs/security-findings.md`, roadmap
`sec.policy-authority`, `sec.policy-drift`). Who manages a setting (Group
Policy, MDM, Configuration Manager, the Defender portal) is read, shown and
flagged; **nothing changes a device and nothing fights another authority**.

- **Presence only.** The collector's `AUTHORITY_HINTS` (`catalog.ts`) is a
  closed list of Group Policy (`HKLM\SOFTWARE\Policies`) and MDM
  (`PolicyManager\current\device`, the firewall's MDM store) locations.
  `Get-Rem0tePalPresent` answers `nokey`, `unreadable`, `absent` or `set`
  and never reads a value; only the authority loop calls it. Defender's
  `TamperProtectionSource` arrives as a short word through
  `Get-Rem0tePalMatch`. The sanitiser keeps closed states and
  `TAMPER_SOURCES`. No SID, user, path or command line.
- **Unknown is never none, and never Rem0te.** `AUTHORITIES` (0119 CHECKs
  it) has no `rem0te`: Rem0te sets nothing. `detectAuthority` is pure: a
  present value names its authority (MDM, then Group Policy, ConfigMgr, the
  Defender portal); anything unread, an agent before 0.128, a control whose
  Group Policy is indistinguishable from a local change (`undetectable`) or
  with no source is `unknown`. A stale reading is `unknown`. Every settable
  Windows control declares its detection; from 0.145 every settable macOS
  and Linux control does too, from presence facts only (§137).
- **The finding** carries `authority` and `authorityCheckedAt`, written only
  by `SecurityFindingsService` (§114) with the judgement, and refreshed on
  other keys' findings when a baseline arrives, each by a conditional
  update over an older reading. It is not part of the basis or fingerprint,
  so no exception re-opens.
- **A policy's authority** per control is `rem0te`, `external_audit` (the
  default, never stored, so every 0.127 digest holds) or
  `external_ignore`. A different authority at one level is a conflict.
  `authorityCompliance` wraps the untouched `controlCompliance`:
  `external_ignore` under another authority is `external_ignored`, counted
  apart and never compliant, and with authority unknown a pass or a failure
  is `unknown`; `rem0te` under another authority, or a failure under one
  with `external_audit`, is a conflict, flagged.
- **Drift is history only.** Only `SecurityPolicyDriftService` writes
  `SecurityPolicyDrift`, one insert per change (`driftChange`), called once,
  from the score sweep for each computer it snapshots, because staleness,
  exception expiry, assignments and revisions change compliance without a
  new finding. It audits, alerts, mails and sends nothing
  (`sec.policy-drift-alerts` is planned). No route reaches `policyStates`.
- **0119** CHECKs the authority and drift states, a change and the chain
  (`previousId`, unique); its triggers keep a row in its business and
  policy, refuse any UPDATE, and drop a moved computer's rows.

Behavioural proof: `e2e-security-authority.mjs` (port 4211, 4212–4213
reserved, `SCORE_SWEEP` on, in `run-e2e.sh`). Unit:
`unit-security-authority.mjs` (in CI; with `PWSH`, the collector against
stub cmdlets); browser: `e2e-ui.mjs` (`securityPoliciesUi`).
**No authority has been read on a real Windows device.**

§122 (0.130) is the security read API for PSA tools (`docs/PUBLIC-API.md`,
roadmap `in.security-api`): ten reads under `pub/v1/security`. Read only:
nothing changes on a device, and nothing is written.

- **The routes** are ten GETs on `PublicApiController`, so they are counted
  per key (`@ThrottleByApiKey`, 0.121) and nothing skips the throttler.
  From 0.149 exactly two POSTs name `security` there, each with its own
  scope (§141); nothing else writes.
- **The scope.** Each requires exactly `security:read`
  (`@RequireScopes`). It is in `API_SCOPES` and grantable only when a key is
  created; keys are immutable (§34), so no existing key gains it. The only
  other security scopes are 0.149's `security:reassess` and
  `security:remediation:request` (§141). A missing scope is the public
  API's documented 401, as on every other public route. From 0.161 the
  security scopes are what give a key `security:view` (`SCOPE_CAPABILITIES`,
  §152); the key is no longer an owner who holds it anyway.
- **Scope bounding.** Every method of `SecurityReadService` starts in the
  Center's own `scope()` (§116) with `KEY_SCOPE` (no customer, no site: the
  key's business, pinned by `scope()` itself), and every device read is
  AND-ed with its `where`. A device named by id goes through `deviceIn`, so
  another business's is a 404. `customerId` is not a parameter.
- **What never leaves.** No select for output reads a basis, an
  exception's or a revision's reason, or who created or ended anything.
  The fingerprint is read only to hand `holdingFor` its finding rows. An
  exception says `hasReason: true`. The OpenAPI document lists none of
  these.
- **Unknown, stale and excepted** are fields of their own (`unknown`,
  `stale`, `staleAt`, `excepted`, `storedStatus`); `passing` is true only
  for a fresh, unexcepted pass.
- **Paging.** `public-api/security-query.ts` is pure (`node:crypto` only).
  The cursor is opaque and bound to the route and a digest of the filters
  (`BAD_CURSOR` otherwise). The limit is capped, never refused for being
  large: 200, or 50 for compliance. Every page reads `limit + 1`.
  `updatedSince` is strict ISO 8601 with a zone, an unknown or repeated
  parameter is a 400, and there are no page numbers.
- **No writes, no audit.** The service writes nothing and records no audit
  row, as for every public read, and there is no export.

Behavioural proof: `e2e-security-public-api.mjs` (port 4231, 4232–4233
reserved, in `run-e2e.sh`). Unit: `unit-security-public-api.mjs` (in CI).
**No real PSA has called these routes.**

§123 (0.131) is Security & Compliance reports as PDF, with MSP branding and
scheduled delivery (`docs/security-reports.md`, roadmap `sec.reports`).
Read-only, display only: a report changes nothing on any device.

- **No new dependency.** `reports/pdf/pdf.ts` is a small PDF 1.4 writer
  (Helvetica in WinAnsi, Flate streams, images) that imports only
  `node:zlib`. `reports/pdf/logo.ts` imports `node:zlib` and a type from
  `./pdf`. `security-center/security-report.ts`, the layout, imports only
  the writer. None reads a clock, the environment or the network, loads a
  font file or starts a browser. The same input gives the same bytes.
- **The route.** `GET /security/compliance/report/pdf` is the one route on
  `SecurityReportsController`, under `security:view`, rate-limited, sent as
  a `nosniff`, `no-store` attachment. It is a separate controller so §116's
  six GETs are unchanged. `reportData` starts in the Center's `scope()`
  (§116) and refuses, never cuts, a view over `PDF_MAX_DEVICES` (2,000)
  with `EXPORT_TOO_LARGE`.
- **The audit.** Every PDF, downloaded or scheduled, is `REPORT_EXPORTED`
  (resource `security-summary`, format `pdf`) with `logOrFail` after it is
  rendered and before it is returned. The meta is the report, the format,
  the device count, the filters (ids), `branded`, (0.156, §148)
  `thirdParty` and `thirdPartyRows`, `viaTechnicianAssignment` and, for a
  schedule, its id and recipient count.
  It is never a name, a score or evidence.
- **Unknown and stale are never pass.** The report counts them on rows of
  their own, a level without a number prints its words (*Not enough
  evidence*), an excepted failure is counted under fail and never as
  passing, and the statement says *aligned with*, never "compliant with".
- **Branding** is one MSP name and logo for every report (`ReportBranding`,
  0120), printed only in the header and footer. `report-branding` is
  `PlatformAdminGuard` on the class, so a non-admin's upload is refused
  before multer reads a byte. It is `memoryStorage`, one file, at most
  256 KB. A logo is a PNG or JPEG by its magic bytes (never SVG, GIF or
  WebP, whatever it is called or declared as). It is decoded in full on
  upload: CRCs checked, the inflate bounded by `maxOutputLength`, at most
  2,000 pixels a side. Nothing fetches a logo from a URL, and no route
  serves it: it appears only inside a report. Every change is
  `REPORT_BRANDING_CHANGED` with `logOrFail` before the write (a logo by
  its type, size and SHA-256, never its bytes). `ReportBrandingService` is
  the only writer. There is no §62 key: it is a Platform Admin's,
  low-risk and audited.
- **0120** CHECKs one row (`id = 'global'`), the name (1–80 characters, no
  control characters, trimmed) and the logo (all or nothing, the two types,
  the size and dimensions). A trigger refuses deleting the row. It re-makes
  `ReportSchedule_report` with `security-summary`, the same list, in order,
  as `SCHEDULABLE_REPORTS`.
- **Schedules** reuse §42 unchanged: fresh authentication, confirmed
  recipients of the schedule's own scope, the period claimed first, the
  `notifications` pause, and the owner rebuilt and checked by
  `ownerRefusal` before `exportPdf`. `REPORT_CAPABILITY['security-summary']`
  is `security:view`.

Behavioural proof: `e2e-security-reports.mjs` (port 4251, an SMTP sink on
4252, 4253 reserved, in `run-e2e.sh`). Unit: `unit-security-reports.mjs`
(in CI), with `scripts/lib/pdf-read.mjs` reading the file back. Browser:
`e2e-ui.mjs` (the Center's Download PDF and the branding card).
**No PDF report has been sent to a real customer.**

§124 (0.132) is security event webhooks for PSA tools
(`docs/security-webhooks.md`, roadmap `sec.webhooks`). Signed events go to
receivers a business sets up. **Off by default**: 0121 creates no webhook,
and nothing is sent until one is added.

- **Its own directory.** `apps/api/src/security-webhooks/` is a separate
  module, so §118's "nothing else in `security-center/` goes outbound"
  still holds. No file in `security-center/` mentions a webhook. The sweep
  reads the Center's history (`SecurityFindingEvent`, `SecurityException`,
  `SecurityPolicyDrift`; from 0.134 also `SecurityScoreBandChange`, from
  0.136 `SecurityKevExposureChange`, from 0.156 `SecurityRemediationClose`) through
  Prisma `findMany` only, never raw SQL, and writes only its own tables
  (three, and from 0.134 the resend record, §126). So no history writer
  changed, and
  a receiver can never slow or fail local work.
- **A closed event list.** `webhooks.ts` is pure: it imports `node:crypto`
  and the Center's pure lists, and reads no clock or environment. It lists
  four events: `finding.status_changed` (only into or out of `fail`),
  `exception.granted`, `exception.ended` and `policy.drift` (only into or
  out of `not_compliant` or `conflict`); 0.134 adds `exception.expiring`
  and `score.band_changed` (§126), and 0123 re-makes 0121's CHECKs with the
  six; 0.136 adds `kev.exposure_changed` (§128), and 0125 re-makes them with
  the seven; 0.156 adds `remediation.closed` (§148), and 0143 re-makes them
  with the eight. `webhook.test` exists only for Send test, and 0121 refuses it as a
  subscription and as a delivery.
- **What an event carries.** `eventData` builds each event key by key
  from ids, catalog values, listed states and times. It refuses the whole
  row on any unlisted value. No fingerprint, evidence, basis, reason,
  name, hostname or person ever enters one.
- **Who.** Every route is `security:configure`. The service then checks
  the business (another business's webhook or customer is a 404) and
  whole-business reach (`mayWiden`, `SCOPE_TOO_WIDE`).
  - Create order: validation, the cap of five, `assertFresh` naming
    `security.webhook` (§62, default `off`), the seal, `logOrFail`
    (`SECURITY_WEBHOOK_CREATED`), then the insert.
  - A change asks for the same confirmation before its audit row and its
    conditional write, and a new URL needs a new secret
    (`SECRET_REQUIRED`).
  - Switching off, deleting, Send test and (0.134) Resend never ask. Each
    is audited.
  - Audit meta carries ids, the host, the events and flags. It never
    carries the URL, the secret or the label.
- **The destination** is `checkPublicHttpsUrl`'s: a public HTTPS name
  (its loopback test address only under `NODE_ENV=test`). The secret
  (16–256 printable characters) is sealed under
  `rem0te-security-webhook-secret-v1` and is never in a view. Only the
  host is shown. Deleting nulls the URL and the secret and keeps the row
  and its delivery log. 0121's triggers refuse deleting either table while
  the business exists.
- **Sending.** Only Send test and the sweep post, each with one
  `safePost` (10 s, 4 KB, no redirect followed). The body is signed with
  `x-rem0te-signature: sha256=HMAC-SHA256(secret, "<timestamp>.<body>")`,
  the same construction as the PSA webhook, and carries an event id and a
  per-webhook sequence. A result is stored as a status or a code, never
  the receiver's text.
- **The outbox.** Each history row is marked seen
  (`SecurityWebhookScan`) and fanned out in one transaction to the
  webhooks of its own business that were on before it happened. Bounds:
  1,000 waiting per webhook (beyond that the event is counted as
  dropped), six tries backed off 1 m / 5 m / 15 m / 1 h / 4 h, expiry
  after 72 hours. Each delivery is claimed by a conditional write.
  Switching off, deleting, and a computer moving business (0121 trigger)
  cancel what was waiting.
- **Containment.** An `integration` or `notifications` pause on the
  business, or a global one, holds every delivery (no try spent) and
  refuses Send test (`409 PAUSED`).
- `SECURITY_WEBHOOK_SWEEP=off` is exact. It is exported by `run-e2e.sh`,
  set by `e2e-ui.mjs` and named in §84's `OFF_SWITCHES`.

Behavioural proof: `e2e-security-webhooks.mjs` (port 4261, a loopback
receiver on 4262, 4263 reserved, in `run-e2e.sh`). Unit:
`unit-security-webhooks.mjs` (in CI). Browser: `e2e-ui.mjs`
(`securityWebhooksUi`). **No security webhook has been sent to a real PSA.**

§125 (0.133) is security policy drift alerts and security exception expiry
reminders (`docs/security-policies.md`, `docs/security-exceptions.md`,
`docs/monitoring.md`; roadmap `sec.policy-drift-alerts`,
`sec.exception-reminders`). Neither changes what it reports on.

- **Pure.** `monitoring/drift-alerts.ts` and
  `security-center/exception-reminders.ts` import nothing and read no clock
  or environment.
- **Drift alerts are opt-in.** `SECURITY_POLICY_DRIFT` is never in
  `RECOMMENDED`, and no code or migration creates such a monitor. It lives in
  its own `SECURITY_KINDS`, as §91's `BACKUP_KINDS` does; 0.55's
  `INVENTORY_KINDS`, the 0.36 `SWEEP_KINDS` and `BACKUP_KINDS` are
  unchanged. Its params are `hours` (0–168, default 24, the grace period) and
  `conflicts` (default on). Configuring it is the ordinary monitor rule
  (`monitoring:configure`, audited). With the default grace period and no
  monitor by default, a policy change that puts a fleet out of compliance
  pages nobody.
- **Unknown and stale only hold.** `driftAlertVerdict` decides freshness
  first (no score-sweep visit within `DRIFT_VISIT_FRESH_MS`, 36 hours, from
  the newest `EndpointScoreDaily.computedAt`), then unknown, then a breach,
  then a clear. A hold never raises and never clears. It only rewrites an
  alert already open so its title says compliance is unknown or not
  re-checked. Compliant, excepted (accepted risk, and the note says it is
  not a pass), no requirement and not covered clear.
- **The history is only read.** Monitoring reads `SecurityPolicyDrift` with
  one `findMany`, in `evaluatePolicyDriftRules`, on the inventory cadence, so
  `MONITOR_SWEEP=off` stops it. There is one alert per computer and policy
  (`driftKeyOf`: `<rule>:<computer>:<policy>`). A policy whose history is
  gone closes its alert. The alert names the policy by id only, because names
  are behind `security:view`. Notifications, maintenance windows,
  auto-tickets (0122 adds the kind to the ticket rule's CHECK) and quality
  rules apply through `raise()`. Who sees it is `alertWhere`, and its
  evidence is `history` (`stored`), never fresh.
- **Reminders** are 14, 3 and 1 days before an exception expires
  (`REMINDER_DAYS`), the smallest threshold crossed and none the exception
  never lived past. `SecurityExceptionRemindersService.pass` is called once,
  from the score sweep after `reconcile`, with no timer or switch of its own,
  so `SCORE_SWEEP=off` stops it. In order:
  1. a `notifications` pause, or outbound mail off, holds it (nothing is
     claimed);
  2. the claim (`SecurityExceptionReminder`, unique per exception and
     threshold) and `SECURITY_EXCEPTION_REMINDED` in one transaction;
  3. the send through `EmailService.sendToRecipients`, only to confirmed
     addresses: Platform Admins on the global list, the business's Business
     Owners on its own list.

  Only that service writes the table. The mail and the audit meta carry ids,
  the control, the scope and the expiry, never the reason.
- **0122** CHECKs the thresholds and the recipient count. Its triggers allow
  a claim only for an open, unexpired exception of the same business and
  tenant, and refuse every UPDATE. 0115's exception trigger is unchanged.
- The `exception.expiring` webhook event came in 0.134 (§126). It takes
  the reminders' thresholds and rule but never their claim, so it is sent
  with mail off.

Behavioural proof: `e2e-security-alerts.mjs` (port 4271, an SMTP sink on
4272, 4273 reserved, `MONITOR_SWEEP` and `SCORE_SWEEP` on, in `run-e2e.sh`).
Unit: `unit-security-alerts.mjs` (in CI). Browser: `e2e-ui.mjs`
(`monitoringDriftKindUi`).
**No drift alert or exception reminder has been sent on a real fleet.**

§126 (0.134) is security webhook resend, `exception.expiring` and
`score.band_changed` (`docs/security-webhooks.md`, `docs/security-scores.md`,
`docs/security-exceptions.md`; roadmap `sec.webhooks-replay`,
`sec.webhook-exception-expiring`, `sec.webhooks-score-events`). §124's
checks widen with it.

- **Resend is a new attempt series on the same row.** The delivery id is the
  receiver's dedupe key and its body (with the sequence) is the signed bytes,
  and 0121's unique `(webhookId, sourceKey)` and `(webhookId, sequence)`
  allow one row per event, so a resend never makes a second delivery.
  `SecurityWebhooksService.resend` first copies the series before it (state,
  tries, last result, times) and who asked into `SecurityWebhookResend`
  (insert-only, kept as history), then moves the row back to `pending` with
  `series + 1`, `seriesStartedAt` now and tries reset, by one conditional
  `updateMany`, in one transaction. The 72-hour expiry counts from
  `seriesStartedAt`. The sweep sends the same body signed afresh, with
  `x-rem0te-resend: <series>`.
- **Who and when.** `POST security/webhooks/:id/deliveries/:deliveryId/resend`
  is `security:configure`, the business and whole-business reach (another
  business's webhook or delivery is a 404), `@RateLimit(10)`. In order:
  deleted, off, `openSecret`, the delivery of that webhook and business,
  `resendRefusal` (cancelled never; only `failed` or `expired`; at most
  `MAX_RESENDS`, 3; within `RESEND_WITHIN_MS`, 30 days; still subscribed),
  the computer still the business's, the queue cap, then `logOrFail`
  (`SECURITY_WEBHOOK_RESENT`, ids and closed values only), then the write.
  **It never asks for a fresh confirmation and adds no §62 key**: it widens
  nothing (the same approved receiver, the same bytes), as Send test asks
  nothing. It posts nothing itself, so both pauses hold it as any delivery.
- **0123 amends 0121's delivery trigger by one transition.** Every refusal
  stays. `failed`/`expired` → `pending` is allowed only as the next series,
  with tries reset, after its resend row exists, with the webhook on and not
  deleted and the computer still the business's. A new delivery must be
  series 0. Nothing else touches a delivery's series.
- **`exception.expiring`** is the exception's own moment, `expiresAt - days`
  for `REMINDER_DAYS` (14, 3, 1), by the pure `expiringAt`: none the
  exception never lived past, none once ended. It is never tied to the
  `SecurityExceptionReminder` claim, so it is sent with outbound mail off; a
  `notifications` pause holds it at send time. Its data is the exception
  base plus `threshold_days`, never the reason.
- **Band changes.** `security-center/band-changes.ts` is pure (one type
  import). `SecurityScoresService.snapshot` reads the newest earlier row,
  upserts today's and inserts one `SecurityScoreBandChange` per moved score,
  in one transaction under a per-computer advisory lock. A first row records
  nothing. A null band is `not_enough_evidence`, its own band, and any change
  touching it has direction `unknown`. Nothing audits or logs a band. 0123
  CHECKs the bands against `BANDS`, refuses the same band twice and every
  UPDATE, keeps a row in its computer's business and drops a moved
  computer's rows. KEV exposure events came in 0.136 (§128).

Behavioural proof: `e2e-security-webhook-events.mjs` (port 4281, a loopback
receiver on 4282, 4283 reserved, the score sweep on, in `run-e2e.sh`). Unit:
`unit-security-webhook-events.mjs` (in CI). Browser: `e2e-ui.mjs`
(`securityWebhooksUi`).
**No resent delivery, exception.expiring or score.band_changed event has been sent to a real PSA.**

§127 (0.135) is scheduled security exports and per-customer report
branding (`docs/security-reports.md`, roadmap
`sec.reports-scheduled-exports`, `sec.reports-customer-branding`; §126 is
0.134's). Read-only, display only: nothing changes on any device.

- **Pure.** `reports/schedule-formats.ts` and
  `reports/branding/precedence.ts` import nothing and read no clock.
- **One list, in order.** `SCHEDULABLE_REPORTS` is seven reports, the
  Center's `security-findings` and `security-devices` last, and 0124
  re-makes `ReportSchedule_report` as that list. `SCHEDULE_FORMATS` pairs
  each with exactly its formats (CSV for the 0.32 reports, PDF for
  `security-summary`, CSV or JSON for the two exports), word for word in
  0124's `ReportSchedule_format`. A format the report does not offer is
  `400 FORMAT_NOT_AVAILABLE`, never swapped. Findings filters are the four
  closed keys, through the Center's own `parseFindingsQuery`, stored in
  `params` and CHECKed there; any other report takes none.
- **The Center's own export.** `deliver` calls
  `SecurityComplianceService.export` once, as the owner, after the
  `notifications` pause, `ownerRefusal` and the confirmed recipients (§42
  unchanged, fresh authentication naming `reports.schedule`). The export
  refuses above `EXPORT_MAX_ROWS` before it audits, never cuts, neutralises
  every CSV cell with `csvCell`, and writes `REPORT_EXPORTED` with
  `logOrFail` before it returns. A schedule adds only `via`, `scheduleId`
  and `recipients` to that meta, through one spread; never a name or
  evidence. A refused export is the period recorded as `failed`
  (`EXPORT_TOO_LARGE`), the recipients told with no file,
  `REPORT_SCHEDULE_FAILED`, and nothing exported.
- **Customer branding** is `CustomerReportBranding` (0124), never
  `TenantBranding.logoUrl`. It is a Platform Admin's or that customer's own
  Business Owner's (`mayBrandCustomer`): a technician is refused before the
  role is read, whatever capabilities it holds, and a Business User never.
  `CustomerReportBrandingGuard` is on the class, so multer reads no byte for
  a refused caller (memoryStorage, one file, 256 KB); the service checks
  again. The logo is 0.131's rule (`decodeLogo`: PNG or JPEG by its bytes,
  fully decoded, 2,000 pixels a side). No route serves it. Every change is
  `CUSTOMER_REPORT_BRANDING_CHANGED` with `logOrFail` before its write, a
  logo by type, size and SHA-256. Only `CustomerReportBrandingService`
  writes the table. There is no §62 key, as for the MSP's (§123).
- **Precedence** (`chooseBranding`) is the customer's own, else the MSP's,
  else none, taken whole and never mixed. A report about one customer or its
  site uses that customer's; the all-customers report is the MSP's. A
  customer-branded report labels the name "Prepared for", draws no MSP logo,
  and **keeps the MSP's name in every footer as "Prepared by"**. An
  MSP-branded report is byte-identical to 0.131's, and the same input gives
  the same bytes.
- **0124** mirrors 0120's logo and name CHECKs word for word, keys the row
  by customer with `ON DELETE CASCADE`, and its trigger refuses moving a row
  to another customer or deleting one while its customer exists.
- **The card** on the customer's page previews only the chosen file's own
  bytes (an object URL, released) and loads no logo from the server.

Behavioural proof: `e2e-report-exports.mjs` (port 4291, an SMTP sink on
4292, 4293 reserved, in `run-e2e.sh`). Unit: `unit-report-exports.mjs` (in
CI), reading the PDF back with `scripts/lib/pdf-read.mjs`. Browser:
`e2e-ui.mjs` (`customerBrandingUi`).
**No scheduled export or customer-branded report has been sent to a real customer.**

§128 (0.136) is KEV exposure events and a device's score band history
(`docs/vulnerabilities.md`, `docs/security-webhooks.md`,
`docs/security-scores.md`; roadmap `sec.webhooks-kev-events`,
`sec.score-band-history-view`). Neither changes anything on a device. §124's
and §126's checks widen with it.

- **Pure.** `security-center/kev-exposure.ts` has one import,
  `./vulnerabilities` (itself import-free), and reads no clock or
  environment. `kevHold` decides first, in order: the KEV feed off
  (`feed_off`), not fresh (`feed_not_fresh`: never fetched, or older than
  §118's three days), a computer not assessed, then any exposure state but
  *Exposed* or *None reported* (`unknown`: no agent version, before 0.118,
  no scan, a stale scan). **A hold opens and ends nothing**, so unknown is
  never "no longer exposed". Otherwise `kevExposureChanges` opens each KEV
  CVE the decided scan names (`offered`) and ends each open one it no longer
  names (`not_offered`) or the catalogue dropped (`kev_removed`), ends
  first, at most `MAX_KEV_CHANGES` (200) a visit.
- **One writer.** Only `SecurityKevExposureService` writes
  `SecurityKevExposureChange`, by insert only. `record` is called once from
  the score sweep after the drift record (0.137 adds the service's own two
  prompt paths, §129, so `SCORE_SWEEP=off` no longer stops every write and a
  computer is no longer seen only every six hours). It reads the `kev` feed
  setting and decides the hold before it reads the catalogue. It writes no
  feed or catalogue row, audits and logs nothing, and makes no outbound call
  (no new host; the feeds stay off by default, D2). It records under a
  per-computer advisory lock, each row naming the newest row of its CVE as
  `previousId`.
- **0125** CHECKs the CVE id (§118's `CVE_RE`), the causes in
  `KEV_CAUSES`' order, an open (`offered`) with the catalogue's date added,
  due date and ransomware flag and an end with none of them, and that a
  first row opens. `previousId` is unique, and one first row per computer
  and CVE (a partial unique index). Its triggers make each row follow the
  newest of its chain with the opposite `exposed` and a later time, refuse
  every UPDATE, keep a row in its computer's business (the 0113 function)
  and drop a moved computer's rows. It re-makes 0121's event and source
  CHECKs with the seven events and sources (`kev_exposure` last); the test
  event stays refused.
- **The event.** `kev.exposure_changed` is built key by key: `device_id`, a
  `cve_id` that passed `CVE_RE`, `exposed` (true only with `offered`), a
  listed `cause`, the catalogue's dates and flag on an open and `null` on an
  end, `scanned_at`, `changed_at`. Never an update title, a KB, a hostname,
  an EPSS score or a CVE the catalogue does not list. The webhook sweep only
  reads the history (`findMany`).
- **The band history** is `GET endpoints/:id/security-score/band-changes`,
  on its own controller so §115's one score GET is unchanged:
  `computers:view`, then `SecurityScoreBandsService.forDevice`'s
  `assertEndpointInScope` and `endpointVisibilityWhere` AND the id, as the
  score route. It reads the last `BAND_HISTORY_DAYS` (90), newest first, at
  most `BAND_HISTORY_MAX` (100) with `more` when cut, writes nothing and has
  no write twin. The console's `lib/score-bands.ts` is pure and names every
  band and direction in words: *Not enough evidence*, *Direction unknown*.

Behavioural proof: `e2e-security-kev-events.mjs` (port 4301, a loopback
receiver on 4302, 4303 reserved, the score sweep on every 5 s, in
`run-e2e.sh`). It saves the global KEV setting and catalogue, puts in its
own made-up CVE ids and restores both. Unit: `unit-security-kev-events.mjs`
(in CI). Browser: `e2e-ui.mjs` (`scoreBandHistoryUi`, the picker in
`securityWebhooksUi`).
**No kev.exposure_changed event has been sent to a real PSA, and no KEV exposure has been recorded from a real fleet.**

§129 (0.137) is KEV exposure recorded promptly, and a device's KEV exposure
history (`docs/vulnerabilities.md`, `docs/security-webhooks.md`; roadmap
`sec.kev-exposure-on-scan`, `sec.kev-exposure-history-view`). §128 is
amended where its one call site became three; nothing on a device changes.

- **Three ways into one writer, exactly.** `SecurityKevExposureService.record`
  is reached only from the score sweep (`this.kev.record(e.id, now)`, §128),
  from `afterScan` and from `afterKevRefresh`, each of which calls it once.
  `afterScan` is called exactly twice, both in `EndpointInventoryService`:
  after `recordUpdateScan`'s store, and after `recordPatchPosture`'s store
  when the posture carried a scan (`if (!p.data.error)`). `afterKevRefresh`
  is called once, in `VulnFeedService.fetchKevNow`, after the catalogue is
  replaced and the success recorded, with the ids either side and whether
  the feed was fresh before. Nothing else names them.
- **The decision is unchanged.** `kev-exposure.ts` still decides, and every
  hold still holds on every path. Its one addition is `kevRefreshIds`: the
  ids that entered or left the catalogue, or every id on either side when
  the feed was not fresh before (every computer was held).
- **Never fails a scan or a refresh.** Neither prompt path throws. A failure
  is counted (`drainTally`) and left to the sweep, which logs the counts
  each pass. The feed logs counts only. No log line carries a CVE, a
  computer or a hostname.
- **Bounded.** A refresh asks at most `KEV_REFRESH_MAX_COMPUTERS` (500)
  assigned, active computers whose stored scan, or whose history, names one
  of those ids, in id order; the rest are left to the sweep. The ids reach
  SQL only as a bound parameter.
- **The race.** `record` decides a cheap hold without a lock. Otherwise it
  takes `pg_advisory_xact_lock(hashtext('kev-exposure:<id>'))` and reads
  every input again under it: the scan, the feed setting, the catalogue
  rows and the history. A caller that read an older scan before another
  path stored a newer one therefore decides from the newer one. A row's
  time is after the row it follows. **0126** re-makes 0125's chain trigger
  word for word, except that it first takes the same lock, so any writer is
  serialised and the check sees what the other just committed. It adds the
  `(endpointId, at)` index and nothing else. 0125's unique `previousId` and
  one-first-row indexes still refuse a copy.
- **The history view.** `GET endpoints/:id/security-vulnerabilities/kev-history`
  is on its own controller, so §118's device GET is unchanged. It is
  `computers:view`, then `SecurityKevHistoryService.forDevice`'s
  `assertEndpointInScope` and `endpointVisibilityWhere` AND the id, as the
  device vulnerabilities route. It returns:
  - the last `KEV_HISTORY_DAYS` (90), newest first, at most
    `KEV_HISTORY_MAX` (100), with `more` when cut;
  - the exposures open as last recorded;
  - `recording`, which is `kevHold`'s answer, or `unassigned`.

  It writes nothing, never reads the catalogue and has no write twin. The
  console's `lib/kev-history.ts` is pure and names every cause and hold in
  words. A held device "may be exposed now", and an empty list never means
  "not exposed".
- **Nothing prunes the history.** Retention waits for an owner decision
  (`sec.kev-exposure-retention`, planned).

Behavioural proof: `e2e-kev-exposure-prompt.mjs` (port 4311, a loopback KEV
stand-in on 4312, 4313 reserved, the score sweep off and the feed sweep on
every 2 s, in `run-e2e.sh`). It races the scan path against the sweep's own
call and two raw inserts, and saves and restores both feed settings and the
catalogue. Unit: `unit-kev-exposure-prompt.mjs` (in CI; an in-memory Prisma,
including the stale-input race). Browser: `e2e-ui.mjs` (`kevHistoryUi`).
**No KEV exposure has been recorded from a real Windows scan or a real KEV download.**

§130 (0.138) is "Schedule this export" and the schedule form's control
filter (`docs/security-reports.md`, roadmap
`sec.reports-export-schedule-link`, `sec.reports-schedule-control-filter`;
§129 is 0.137's). Display only: **the link only links and the form only
fills**. No API route, DTO or column changed.

- **Pure.** `apps/web/lib/schedule-export-link.ts` imports nothing and reads
  no clock, window, storage or network. Its closed lists are the API's, in
  order: the Center's `FINDING_FILTERS`, `controls.ts`'s `SEVERITIES` and
  `CATEGORIES`, the schedule's `FINDINGS_FILTER_KEYS` and each security
  report's `SCHEDULE_FORMATS`.
- **The link.** `exportScheduleHref` carries only the report, a business and
  site id, the four findings filters (findings only, listed values, a
  control id by its shape), a format the report offers (else its first) and
  `from=export`. `readExportPrefill` reads it back the same way and drops
  anything unknown, never repairs it.
- **Drawn on the server's word.** `ScheduleExportLink` (compliance-kit) is
  drawn only by `mayScheduleExport`: the view's own read succeeded and
  `GET /reports/schedules` for that business, the schedule page's own read
  and query key, said `may.create === true`. It makes no write. The findings
  page, the Center's device list and the PDF's *Schedule this report* use it.
- **The form only fills.** The schedule page reads the export prefill inside
  its own `readPrefill`, once, after mount. It saves only through its one
  Create or Save, which asks `reports.schedule` and is checked by the server
  as any other (§42, §127 unchanged).
- **The control picker** offers only `controlOptions(catalog, category)`,
  the catalog from the findings read's `facets.controls`. A prefilled control
  the catalog does not list is dropped once the catalog is read; an edit
  keeps what is stored. The server still refuses any control
  `parseFindingsQuery` does not list (`BAD_FILTER`), and 0124's params CHECK
  holds.
- **The hover shade** (`ux.button-hover-contrast`). The Button default
  variant and the default Badge hover onto the solid `--primary-hover`, the
  token draft's (light `#1D4ED8`, white 6.7:1; dark `#3B82F6`, dark ink
  5.1:1). Nothing in the console hovers onto a translucent primary.
  `check-design-tokens.mjs` maps both themes and `unit-a11y.mjs` checks the
  pair.

Unit: `unit-schedule-export-link.mjs` (in CI) and `unit-a11y.mjs`.
Behavioural: `e2e-report-exports.mjs` (its control-filter section, port 4291,
in `run-e2e.sh`). Browser: `e2e-ui.mjs` (`scheduleExportLinkUi`: the filled
form, unknown values dropped, nothing saved, a hovered primary button read
back and scanned in both themes).
**No scheduled export made from the link has been sent to a real customer.**

§131 (0.139) is 400-day retention for the security history
(`docs/data-retention.md`; roadmap `sec.finding-history-retention`,
`sec.score-history-retention`, `sec.webhooks-delivery-retention`). The owner
chose 400 days on 2026-12-08. Pruning deletes evidence, so it is exactly this
and nothing wider. §33's allow-list widens by the four tables, and §114's,
§115's and §124's single-writer checks admit the retention sweep's raw
DELETE and nothing else.

- **One constant.** `SECURITY_HISTORY_RETENTION_DAYS = 400` in
  `retention-policy.ts`. No environment variable or console setting reads or
  sets it. The four tables carry it as `fixedDays`, and the System status
  card shows it as *400 d (fixed)*.
- **One pruner**, the 0.34 retention sweep (`RETENTION_SWEEP`, no new switch),
  eleven bounded statements in all, one `RETENTION_PRUNED` entry per pass with
  counts only:
  - `SecurityFindingEvent` by `at`. The current finding
    (`EndpointSecurityFinding`) is never named;
  - `EndpointScoreDaily` by `day`, keeping each computer's newest row at any
    age, because band-change detection and drift-alert freshness read it;
  - `SecurityWebhookDelivery` only in a final state (`delivered`, `failed`,
    `expired`, `cancelled`; never `pending`), with its finish, creation and
    last try all past the window. Its `SecurityWebhookResend` records are
    deleted first, in one locked batch (`SKIP LOCKED`), in a transaction
    that sets `rem0te.security_prune` with `set_config(…, true)`. Nothing
    else names the flag.
- **0128 relaxes exactly that.** Two new trigger functions,
  `security_webhook_delivery_keep()` and `security_webhook_resend_keep()`,
  re-point the delivery and resend `BEFORE DELETE` triggers. Each still
  allows a delete once the business is gone, and otherwise only with the
  flag exactly `on`, the final state and 400 days (`interval '400 days'`,
  equal to the constant). A delivery must also have no resend record left; a
  resend record must be 400 days old itself and its delivery one the
  delivery rule would delete. Everything else gets 0121's message word for
  word. 0121's `security_webhook_keep()` and the `SecurityWebhook` trigger
  are untouched, and the scores and finding history never had a delete
  trigger.
- **Never re-sent.** The webhook sweep reads history only from
  `max(now - SCAN_WINDOW_MS, …)` (two hours). A delivery is made from an
  event inside that window, so the event behind a 400-day-old delivery is
  400 days outside it. Its seen-mark (`SecurityWebhookScan`, which retention
  never touches) was pruned by the webhook sweep hours after it was made.
  `RESEND_WITHIN_MS` (30 days) is far inside the window too.
- **Not in 0.139:** KEV exposure history (`SecurityKevExposureChange`,
  0.136) and score band changes are not pruned. 0.144 prunes them and the
  policy drift history, keeping each chain's newest row (§136).

Behavioural proof: `e2e-security-retention.mjs` (port 4341, a loopback
receiver on 4342, 4343 reserved, in `run-e2e.sh`): 401 days go and 399 stay
in every table, the current finding and a computer's only old score row
stay, a 500-day-old pending delivery stays, the database refuses a direct
delete without the flag and every other shape with it, and the webhook sweep
with every seen-mark gone queues a fresh event and nothing older. Unit:
`unit-retention.mjs` (in CI). Browser: `e2e-ui.mjs` (`retentionCard`).
**No security history has been pruned on a real server yet.**

§132 (0.140) is Windows machine certificate checks and the security baseline
in the Windows lab (`docs/security-findings.md`, `docs/lab-testing.md`;
roadmap `sec.certificates`, `sec.assessment-windows`, `sec.baseline-lab`).
Read-only: nothing about a certificate is changed, fetched or exported.

- **No new key.** The read is part of `security_baseline`, so §50's nine
  automatic keys, 0113's CHECKs and the schedule are unchanged, and no
  migration was needed. The catalog still says `simulated_only`.
- **Four stores, by fixed path.** `Get-Rem0tePalCerts`, inside §86's guarded
  palette block and called once by `Get-Rem0tePalBaseline`, reads
  `Cert:\LocalMachine\My`, `Root`, `AuthRoot` and `CA`, each once, with
  `-LiteralPath`. `assertPaletteBlockSafe` refuses any other `Cert:` path
  and any repeat (`PALETTE_CERT_STORES`), and `PALETTE_FORBIDDEN` refuses
  `.PrivateKey`, a `PrivateKey(` method, `.Export(` and `CurrentUser`.
- **What leaves the device** is `CERT_FIELDS`, in order: thumbprint, expiry,
  issuer, a private-key flag, how the chain ends (`CERT_CHAINS`) and
  whether a later certificate for the same subject and issuer renews it; at
  most `MAX_CERTS` (50), untrusted first. Of the trust stores, only counts.
  **No subject**, and no issuer for a self-signed certificate (it is the
  subject). `sanitizeCertificates` keeps exactly those fields, a 40-hex
  thumbprint (else the row is dropped) and a chain only when the trust
  stores were read.
- **Three observations.** `win.certs.expiring` (30 days), `.expired` and
  `.untrusted`: category `configuration`, never critical, no `desired`
  (no policy can require them), no `authority`. They are judged against the
  evidence time, never a clock. A renewed certificate is not counted.
- **Unknown is never pass.** These are unknown: nothing reported (an agent
  before 0.140), an unread store, no count, no evidence time, unread trust
  stores (for trust), and `issuer_not_found` / `too_deep`. A cut list and an
  unreadable expiry are unknown unless something already fails. Chains are
  traced by name only: no signature, revocation or download.
- **The lab.** `diagnostics-lab.mjs` runs `security_baseline` as the
  administrator and as SYSTEM on GitHub's Windows Server runner
  (`lab-windows.yml`). It judges the result with the portal's own
  `controls.ts` and records one line per control. It fails on:
  - a status outside the closed list;
  - a certificate pass without its stores read;
  - stores unread;
  - a Personal subject in the post.

  The fingerprint adds the baseline's registry values and the My and CA
  thumbprints. CI runs its `--dry-run` (plumbing, not Windows).

Behavioural proof: `e2e-security-certificates.mjs` (port 4401, 4402–4409
reserved, in `run-e2e.sh`). Unit: `unit-security-certificates.mjs` (in CI;
with `PWSH`, the agent's function against a stub certificate provider).
Lab: `agent-lab-windows (diagnostics palette)`, written by reading the job;
no run of it has been recorded.
**The certificate read has never run on real Windows.**

§133 (0.141) is security score weights, reader-gated health inputs, the KEV
factor and tenant roll-ups (`docs/security-scores.md`,
`docs/security-center.md`; roadmap `sec.score-weights`,
`sec.score-health-permissions`, `sec.vuln-score`, `sec.rollup-tenant-level`,
`sec.security-device-routes`). Display only, as §115 and §116.

- **A closed, bounded list.** `security-center/score-weights.ts` imports
  `node:crypto` and `./scores` only and reads no clock. Exactly the nine
  posture categories, whole numbers 0–50 summing to 100, and a critical cap
  0–49: the cap is only ever lowered. Anything else is refused, never
  repaired. The defaults are 0.122's `CATEGORY_WEIGHTS` and 49, so a customer
  that never set any scores exactly as before. `postureScore` applies a
  handed-in cap only below 49, after the unchanged 49 line.
- **One writer.** Only `SecurityScoreWeightsService` writes
  `SecurityScoreWeights`. `set()` runs, in order: `security:configure`,
  the business (another's is a 404), whole-customer reach (`mayWiden`,
  `SCOPE_TOO_WIDE`), `parseWeights` (or `default: true`), the revision read
  (`WEIGHTS_CHANGED`), the same weights again (`WEIGHTS_UNCHANGED`),
  `assertFresh` naming `security.weights` (§62, default `off`), `logOrFail`
  (`SECURITY_SCORE_WEIGHTS_CHANGED`: ids, the revision, both digests and the
  numbers), then the one insert. The controller is one GET under
  `security:view` (the Center's `scope()`) and one rate-limited PUT. 0130
  holds the list, the bounds and insert-only revisions in the customer's
  tenant (deleted only with the customer).
- **History is never recomputed.** Each daily row stores `weightsDigest`;
  null is a row from before 0.141, the defaults. 0114's trigger is unchanged,
  so nothing is back-filled.
- **Backups and alerts only for a reader who may see them, never stored.**
  `SecurityScoresService` asks `BackupsService.assetWhere` and
  `MonitoringAdminService.alertWhere` as the reader; a refusal leaves the
  input out (`notIncluded`), not an input at all. The daily row is computed
  with no reader, so roll-ups, band changes, webhooks, PDFs and the public API
  never carry a backup or an alert.
- **The KEV factor.** The feed setting is read first. Off: no input at all.
  Not fresh, or an undecided exposure: `unknown` (coverage only). The
  catalogue is read only for a fresh feed and an exposed scan. It weighs as
  critical severity in Patching but is never a named critical control: no
  cap, never exceptable.
- **Tenants.** `tenantId` is parsed only by `parseSummaryQuery`. It is a
  Platform Admin's level; anyone else naming one is a 404. Exports and
  reports never read one.
- **The device routes keep `computers:view`** (owner decision, 2026-12-08).

Behavioural proof: `e2e-security-score-weights.mjs` (port 4411, 4412–4413
reserved, `SCORE_SWEEP` on, in `run-e2e.sh`). Unit:
`unit-security-score-weights.mjs` (in CI). Browser: `e2e-ui.mjs`
(`scoreWeightsUi`). **No score weights have been used on a real fleet.**

§134 (0.142) is the security policy lifecycle (`docs/security-policies.md`,
roadmap `sec.policy-schedule`, `sec.policy-drift-grouping`,
`sec.policy-engine`, `sec.policy-authority`). It is still audit mode: nothing
changes on a device, and enforcement stays `sec.enforcement` (owner decision
D3).

- **Pure.**
  - `security-center/policy-schedule.ts` imports nothing and reads no clock.
  - `security-center/authority-signals.ts` has one type import of
    `./controls`.
  - `monitoring/drift-alerts.ts` still imports nothing.
- **Bounded dates.** An assignment may carry `startsAt` and `endsAt`
  (`{ local, timeZone }`, through `common/schedule.ts` `scheduleInstant`).
  - The start is from now (five minutes' grace) to 365 days ahead. A past
    start is `400 BAD_SCHEDULE`, never moved.
  - The end is 1 hour to 365 days after the start.
  - 0131 CHECKs the same.
  - `checkSchedule` runs in `assign` before the step-up, the `logOrFail` and
    the insert. The assign audit meta carries the dates, never a reason or a
    name.
- **Decided on every read.** `policyFacts` reads only `assignmentsInForce`,
  from the dates alone. An assignment whose end has passed judges nothing
  before anything records it, and cannot be removed (`409 ASSIGNMENT_ENDED`).
- **One writer for the history.** `transition()` is called only by
  `applySchedule`, which is called only by `SecurityPolicyScheduleService`.
  It runs one conditional `updateMany` and its audit row in one transaction:
  - start: open, not yet started, `startedAt = startsAt`;
  - expire: open, `endedAt = endsAt`, `endReason: 'expired'`, by nobody;
  - the audit rows are `SECURITY_POLICY_ASSIGNMENT_STARTED` / `_EXPIRED`,
    with ids, scope and the time.

  `SECURITY_POLICY_SWEEP=off` is exact, exported by `run-e2e.sh`, set by
  `e2e-ui.mjs` and named in §84's `OFF_SWITCHES`. Turning it off only delays
  the history.
- **0131.** It replaces 0118's end-only trigger. The trigger allows exactly:
  - a start, recorded once after it comes;
  - a removal (`endReason: 'removed'`, a person);
  - an expiry once the end has come.

  The dates are never edited and nothing is deleted. §120 now counts two
  conditional `updateMany` calls (`end`, `transition`) and five audit metas.
- **Grouping is opt-in.** `SECURITY_POLICY_DRIFT` takes optional `group` (0
  or 2–1000; absent or 0 is off) and `groupMinutes` (0–1440, read as 60). It
  has no default, so a 0.133 monitor's parameters are unchanged.
  `driftGroupDecision`:
  - raises only on devices in breach, at least `group` of them;
  - an open group holds while breaching plus unknown stay at
    `driftGroupClearBelow` (half, at least two);
  - a monitor that stops grouping clears it.
- **No device's drift is hidden.** Every device's own alert is decided
  exactly as in 0.133.
  - The group alert (`SECURITY_POLICY_DRIFT_GROUP`) is not a monitor kind and
    not in `RECOMMENDED`. It has no endpoint, is keyed
    `<rule>:policy-group:<customer>:<policy>` and names the policy by id.
  - It is kept out of the orphan loop.
  - It adopts only open alerts in breach of its own monitor and customer as
    children, and never raises or resolves one. `resolve()` releases them.
  - While grouping is on, `raise()` holds a new drift alert's `notifyFrom`
    by `groupMinutes`.
  - The group is never auto-ticketed. A Business User does not see it, but
    still sees each device's alert.
- **Signals only say "not known".** `readManagementSignals` (one SELECT of
  the stored scan's `managers` and `scannedAt` per chunk, nothing written)
  gives `mdm_enrolled` (`mdm_policy`) and `configmgr_client` (`configmgr`)
  from a scan at most four days old. `withSignals` turns only `none` into
  `unknown`, and never names an authority. The findings view, the effective
  policy and compliance apply it on read. What is stored is unchanged, and
  no collector changed. Reading enrolment itself is
  `sec.authority-enrolment-read`.

Behavioural proof: `e2e-security-policy-lifecycle.mjs` (port 4421, an SMTP
sink on 4422, 4423–4429 reserved, `MONITOR_SWEEP` and `SCORE_SWEEP` on, the
schedule sweep off then on, in `run-e2e.sh`). Unit:
`unit-security-policy-lifecycle.mjs` (in CI). Browser: `e2e-ui.mjs`
(`securityPoliciesUi`, `monitoringDriftKindUi`).
**No schedule, grouped alert or management signal has been used on a real fleet.**

§135 (0.143) is vulnerability management (`docs/vulnerabilities.md`; roadmap
`sec.vuln-cvss`, `sec.vuln-msrc-builds`, `sec.vuln-exceptions`,
`sec.kev-exposure-center-view`, `sec.vulnerabilities`). §118 widens to four
feeds (its host, route and FEEDS checks with it); nothing changes on a
device, and nothing touches scores, policies or retention.

- **Two more feeds, off.** 0132 makes `nvd` and `msrc` rows `enabled: false`.
  Switching either on is §118's `setEnabled` (`security.feeds`). The hosts
  (`services.nvd.nist.gov`, `api.msrc.microsoft.com`) appear only in
  `feeds/client.ts`, through one `safeGet`, bounded, with §118's loopback
  stand-in.
- **The NVD** is asked one CVE id that passed `CVE_RE` per request, paced at
  least `NVD_PACE_MS` apart under its public rate, at most
  `NVD_MAX_REQUESTS` (100) a pass, `PARTIAL` when more are due. An answer
  about another id is refused whole; only CVSS 3.x/4.0 is read, and a vector
  or band that disagrees with the score is dropped. It fills §118's reserved
  CVSS slot in the ranking.
- **The Security Update Guide** is asked only month ids that pass
  `MSRC_DOC_RE`, the newest six. Only Windows products' fixed builds are
  kept. `vuln-cvss.ts` and `vuln-msrc.ts` import only `./vulnerabilities`
  and read no clock.
- **A build match is its own dimension.** `buildExposure` decides every
  Unknown (feed off or not fresh, an agent before `MIN_REVISION_AGENT`
  0.143.0, no build or revision, an inventory older than 36 hours, a build
  the stored months do not list) before `no_match`. It is labelled as a
  build match and tallied only as `buildMatched`, never into Windows
  Update's exposed count, and never overrides a decided scan. The revision
  is one registry value (`UBR`) the inventory script reads, sanitised to
  0–999999 and CHECKed by 0132: publish the 0.143 agent for it.
- **Exceptions** (`VulnException`) follow §117's rules for a CVE on one
  computer, a group or the customer. `VulnExceptionsService.create`, in
  order: `security:configure`; the computer through
  `endpointVisibilityWhere` AND a grant carrying it (a group or customer
  needs whole-customer reach); the reason (3–500) and expiry (1–365 days);
  the current evidence (`NOT_EXPOSED_NOW`); the KEV acknowledgement
  (`KEV_ACK_REQUIRED` unless the CVE is known not listed); `assertFresh`
  naming `vulnerability.exception` (§62, default `off`); `logOrFail`
  (`VULN_EXCEPTION_GRANTED`: ids, CVE, scope, expiry, KEV state and
  `hasReason`, never the reason); the one insert. Revoking never asks.
  Every end is a conditional `updateMany` with `VULN_EXCEPTION_ENDED` in
  one transaction: `revoked`, `expired`, `evidence_changed` (one computer,
  decided evidence only) and `kev_listed` (an unacknowledged grant whose CVE
  entered the catalogue). The ending sweep runs on `VULN_FEED_SWEEP`'s
  cadence; `=off` stops it. Only that service writes the table, and nothing
  deletes a row.
- **An accepted risk is never "not exposed".** Every summary is Windows
  Update's exposure alone; accepted risks are counted beside it and shown as
  *Accepted risk until …*.
- **KEV changes across devices.** `GET
  security/compliance/vulnerabilities/kev-changes` is `security:view`,
  starts in the Center's `scope()`, reads §129's history over 7, 30 or 90
  days, at most 100 newest with `more`, says when recording is held and how
  many devices are Unknown, and writes nothing.
- **0132** CHECKs the closed lists, the acknowledgement, the reason, the
  365-day expiry, all-or-nothing ending and one open exception per target;
  its triggers keep a row in its business and allow only ending.

Behavioural proof: `e2e-vuln-sentry.mjs` (port 4431, a loopback NVD, guide
and KEV stand-in on 4432, 4433–4439 reserved, in `run-e2e.sh`). Unit:
`unit-vuln-sentry.mjs` (in CI). Browser: `e2e-ui.mjs` (`vulnerabilitiesUi`).
**No real NVD or Security Update Guide request has been made from this server.**

§136 (0.144) is 400-day retention for the chained security histories
(`docs/data-retention.md`; roadmap `sec.kev-exposure-retention`,
`sec.band-drift-history-retention`). The owner's 400 days of 2026-12-08 now
also cover `SecurityKevExposureChange` (0.136), `SecurityScoreBandChange`
(0.134) and `SecurityPolicyDrift` (0.128). Each is a chain, and its newest row
is read: `record` takes each (computer, CVE) chain's newest row as the open
set and names it as `previousId`; the drift writer, the drift alerts and
"changed from …" read each (computer, policy) chain's newest row, and 0119's
trigger makes a new row follow it. So a chain never loses its newest row, at
any age. §33's allow-list widens by the three tables, and §128's, §129's and
the drift writer checks admit the retention sweep's one raw DELETE per table
and nothing else.

- **One constant, one list.** The tables carry `SECURITY_HISTORY_RETENTION_DAYS`
  (§131) as `fixedDays`. `SECURITY_CHAINS` in `retention-policy.ts` names
  each table's chain columns: (`endpointId`, `cveId`), (`endpointId`,
  `score`) and (`endpointId`, `policyId`). `prunableChainRows` is the rule as
  a pure function, for the unit test.
- **One pruner**, the 0.34 retention sweep, fourteen bounded statements in
  all (fifteen from 0.152, §144). Each chained table is one statement in its own transaction that first
  sets `rem0te.security_prune` with `set_config(…, true)`. It deletes only
  rows whose `at` is past 400 days **and** that a strictly newer row of the
  same chain follows. A tie at the newest time keeps both. No writer's lock
  is taken: a writer only ever follows the newest row, which is never
  deleted.
- **0133 guards it.** One `BEFORE DELETE` trigger per table acts only when
  the flag is exactly `on`, and then allows exactly that shape (400 days, a
  newer row of the chain); anything else is refused with its own message.
  Without the flag a delete is what it was before: a computer's move (the
  forget triggers) and a computer's or policy's deletion (cascade) take whole
  chains. The `no_update` triggers, 0125/0126's chain check and 0119's
  same-policy check are untouched. 0133 also adds the band changes'
  `(endpointId, score, at)` index.
- **Chains still continue.** A deleted row may leave a newer row's
  `previousId` naming a gone id; nothing joins on it, the unique index still
  refuses a second follower, and the first-row index matters only for a
  chain with no row, which the prune never makes.
- **Never re-sent.** As §131: the webhook sweep reads only its two-hour
  scan window, so no pruned row is fanned out again.

Behavioural proof: `e2e-security-chain-retention.mjs` (port 4351, a
loopback receiver on 4352, 4353 reserved, in `run-e2e.sh`): old rows a newer
row follows go, each chain's newest (450, 420 and a lone 900 days old) and
399-day rows stay, the guards refuse a newest row and a young row under the
flag and change nothing without it, the device's KEV history still lists
every open exposure with its own start, new KEV and drift rows still follow
the kept rows, and the webhook sweep with every seen-mark gone queues only
the three fresh events. Unit: `unit-retention.mjs` (in CI). Browser:
`e2e-ui.mjs` (`retentionCard`).
**No chained security history has been pruned on a real server yet.**

§137 (0.145) is administrators, antivirus age and management authority on
macOS and Linux (`docs/security-findings.md`; roadmap
`sec.posix-admin-group`, `sec.posix-antivirus`, `sec.posix-authority`;
§136 is 0.144's). The read-only agents (§24, §32, §119) report three more
kinds of fact with the six-hourly inventory, and still change nothing.
§119's exact command lists widen with it.

- **Counts, never names.** Linux asks `sec_bounded getent group sudo
  wheel` into `$TMPD`; macOS pipes `dscl . -read /Groups/admin
  GroupMembership` into awk. Both print only `adminCount=`, the number of
  members besides root, capped to `more` above ten. `posix-facts.ts` keeps
  only `0`–`10` or `more` (`ADMIN_COUNTS`, the same on both platforms), so a
  name cannot pass the parser. No group read is not sent: unknown, never "no
  administrators". `mac.admins.count` and `linux.admins.count` fail above
  Windows' own threshold (`THRESHOLDS.adminUsersWarn`, 3).
- **An age, not a version.** XProtect's age is `find -mtime` on the newer of
  its two `Info.plist` copies (the system bundle, and macOS 15's
  `/var/protected/xprotect`), bucketed into 30 days, 60 days or older; up to
  60 days passes. ClamAV is looked up (`command -v freshclam`, never run) or
  its folder seen; its `daily.cld` or `daily.cvd` age passes within a week.
  ClamAV not installed is `clamav=absent`, judged *not applicable*, never a
  failure. An age that cannot be read is not sent. `find` only ever gets one
  file and `-mtime`; no `-exec` or `-delete`.
- **Authority from presence only.** `AuthoritySource` gains `profile` and
  `trace`, read from the parsed facts by `detectAuthority`:
  - `profile` (a macOS managed preference for the setting, in
    `/Library/Managed Preferences`) `yes` names `mdm`;
  - `trace` (`mdmEnrolled`, `profilesInstalled`, and Linux's `cmPuppet`,
    `cmChef`, `cmSalt`, `cmAnsible`, `cmLandscape`) `yes` only makes it
    `unknown`, never names an authority (the 0.142 signal rule);
  - `no` is read and absent; anything else is unread, so `unknown`. Every
    source read and absent is `none`.

  `profiles` runs only as `status -type enrollment` and `list`; its output
  is matched in the shell and never sent. The Linux traces are a closed list
  of files tested by `sec_any` under `$SEC_ROOT`, never read. No authority is
  added: `AUTHORITIES` and 0119's CHECK are unchanged, and there is no
  migration.
- **Who declares it.** Every settable macOS and Linux control declares its
  authority from those facts (`macAuthority(...)`, `LINUX_AUTHORITY`). The
  four new controls are observations: no desired state, no authority, not
  critical. `assessInventory` hands the parsed facts to the one `store` as
  the authority evidence; a Windows baseline still refreshes Windows
  findings only.
- Linux sends at most 21 of its keys and macOS 16, under `SEC_MAX` and
  `MAX_FACTS` (24). The presence facts are always readable, so a Linux or
  macOS report is no longer empty when nothing else could be read: the
  findings are judged again as unknown, never "off".

Behavioural proof: `e2e-linux-agent.mjs` and `e2e-macos-agent.mjs` (both
in `run-e2e.sh`; `profiles` is a stub that marks any other use). Unit:
`unit-security-posix.mjs` (in CI; the generated blocks run under sh against
stubs in hardened, weak, unreadable and empty worlds, and every authority
case) and `unit-security-authority.mjs`.
**None of it has run on a real Mac or a real Linux host.**

§138 (0.146) is tenant-level Center views and scheduled vulnerability exports
(`docs/security-center.md`, `docs/security-reports.md`; roadmap
`sec.rollup-tenant-views`, `sec.reports-vulnerability-exports-schedule`).
Read-only, display only: nothing changes on any device. §133's tenant rule
and §127's and §130's lists widen with it.

- **A tenant everywhere a level is read.** `parseLevelQuery` is the one
  parser of `tenantId`. The summary, customers, devices, findings, both
  exports and the PDF take it, and `scope()` decides: a Platform Admin's
  only (anyone else is a 404), a customer or site outside the tenant a 404,
  the computers AND-ed with the tenant. The export and PDF audit rows carry
  `tenantId` among their filters, never a name. A tenant's PDF is the MSP's
  branding and says *Tenant:*.
- **The console** draws the devices and Download PDF at a tenant's level.
  From 0.150 its three schedule links are drawn there too, carrying the
  tenant, because a schedule may name one (§142).
- **Two more schedulable reports.** `security-vulnerabilities` and
  `security-vulnerable-devices` are CSV or JSON, last in
  `SCHEDULABLE_REPORTS`, with one closed filter each (`VULN_FILTER_KEYS`:
  `kev` "only"; one `state` of `DEVICE_STATES`). A filter of another
  report is `INVALID_REQUEST`, an unknown value the vulnerability service's
  own `parseVulnQuery`'s `BAD_FILTER`. 0135 re-makes the report and format
  CHECKs and adds `ReportSchedule_vulnerability_params`.
- **Delivered as the owner.** `deliver` calls `SecurityVulnerabilitiesService.export`
  once, after the `notifications` pause, `ownerRefusal` and the confirmed
  recipients (§42 unchanged). The export starts in the Center's `scope()`,
  refuses above `EXPORT_MAX_ROWS` before its `logOrFail`, and names the
  schedule only through the one `via` spread.
- **Schedule this export** on the Vulnerabilities page goes through
  `ScheduleExportLink` and `lib/schedule-export-link.ts` (§130), whose
  `VULN_DEVICE_STATES` and `VULN_FILTER_KEYS` are the API's.

Behavioural proof: `e2e-security-center.mjs` (port 4171, a second tenant,
the PDF read back) and `e2e-report-exports.mjs` (port 4291, an SMTP sink on
4292), both in `run-e2e.sh`. Unit: `unit-report-exports.mjs` and
`unit-schedule-export-link.mjs` (in CI). Browser: `e2e-ui.mjs`
(`scheduleExportLinkUi`).
**No tenant-level view or scheduled vulnerability export has been used on a real fleet.**

§139 (0.147) is an optional NVD API key and MDM enrolment read directly
(`docs/vulnerabilities.md`, `docs/security-findings.md`; roadmap
`sec.vuln-nvd-api-key`, `sec.authority-enrolment-read`). §118's, §121's,
§134's and §135's rules hold; nothing changes on a device.

- **The key's form is closed.** `NVD_KEY_RE` (vuln-cvss.ts) is 16–64 letters,
  digits and hyphens. The client refuses a malformed key (`BAD_KEY`) before any
  request and sends a good one only in the NVD's `apiKey` header, never a URL.
  With a key the pass is paced `NVD_KEYED_PACE_MS` (700 ms, under the NVD's 50
  in 30 seconds) and bounded at `NVD_KEYED_MAX_REQUESTS` (1,000); without one,
  §135's pace and bound are unchanged.
- **One writer, sealed.** Only `NvdKeyService` writes `VulnFeedKey` and seals
  or opens the key, under its own purpose (`rem0te-nvd-api-key-v1`). Saving
  runs, in order: Platform Admin, the form, `assertFresh` naming
  `security.nvdkey` (§62, default `off`), the seal, `logOrFail`
  (`VULN_FEED_KEY_CHANGED`), then the one upsert. Clearing never asks and
  deletes the row. The audit meta is the feed and what happened (`set`,
  `replaced`, `cleared`), never the key or its last four. The view is whether a
  key is saved, its last four and when. Nothing in the service logs.
- **Opened once a pass.** `forSweep` is called once, by the NVD pass, and the
  key is handed only to `fetchNvd`. A saved key that does not open stops the
  pass (`KEY_UNREADABLE`) rather than quietly asking at the public rate.
- **Two routes**, `PUT` and `DELETE` on `security/vulnerability-feeds/nvd/key`,
  under `PlatformAdminGuard`. No route returns the key.
- **0136** keeps one row, the NVD's, a sealed value in secret-box's shape and
  four characters in the clear.
- **The enrolment read is presence only.** `Get-Rem0tePalEnrolment`, in §86's
  guarded block, looks only under `MDM_ENROLLMENT`'s key
  (`HKLM:\SOFTWARE\Microsoft\Enrollments`), only at GUID-named enrolments, at
  most 64. It asks `Get-Rem0tePalPresent` whether each has
  `DiscoveryServiceFullURL`. It never reads a value: no address, UPN, provider
  or id leaves the device through it. (From 0.282, §289's separate identity
  read sends the first MDM enrolment's key name, `ProviderID` and `EntDMID`,
  never the address or the UPN.) It reports one word (`set`, `absent`, `nokey`,
  `unreadable`), which the sanitiser keeps closed. An agent before 0.147 sends
  none, which is `unreadable`.
- **An enrolment only turns none into unknown.** `mdmEnrolment` (controls.ts)
  is `enrolled` only from a read section saying `set`. `detectAuthority` then
  reads a setting no listed location holds as unknown, never as `mdm`: an
  enrolment says the device is managed, not that this setting is. The
  management signals (§134) add `mdm_enrolled` from a fresh read, through the
  one SELECT. An unknown enrolment changes nothing.

Behavioural proof: `e2e-vuln-sentry.mjs` (its key section, port 4431, the
loopback NVD stand-in on 4432) and `e2e-security-authority.mjs` (its enrolment
section, port 4211), both in `run-e2e.sh`. Unit: `unit-vuln-sentry.mjs` and
`unit-security-authority.mjs` (in CI; with `PWSH`, the enrolment read against
stub cmdlets). Browser: `e2e-ui.mjs` (the key card).
**No NVD API key has been sent to the NVD, and no MDM enrolment has been read on a real Windows device.**

§140 (0.148) is possible CVEs for third-party applications
(`docs/vulnerabilities.md`, "Third-party applications"; roadmap
`sec.vuln-third-party`). A fifth vulnerability feed, `apps`, asks the NVD
which CVEs list a product guessed from the stored software inventory (§113's
Windows programs, Linux packages and macOS bundles). §118's, §135's and
§139's rules hold; nothing changes on a device. §139's "`forSweep` is called
once, by the NVD pass" now reads once per pass of each NVD feed: this pass
opens the key once too and hands it only to `fetchNvdApps`.

- **The source.** The NVD CVE API 2.0, at §135's `NVD_URL`: no new host and
  no new URL constant. OSV.dev was not chosen, because it has no ecosystem for
  Windows or macOS programs. It is asked `virtualMatchString=cpe:2.3:a:<vendor>:<product>`
  with the version as both bounds (`including`) and a page of 100, and nothing
  else. The key goes only in the header (§139). There is one more `safeGet` call
  shape, capped at `APPS_MAX_BYTES` (8 MB). From 0.157 OSV.dev is asked about
  Linux packages only, as a sixth feed, `osv` (§149), whose pure module
  `vuln-distro.ts` is the one other reader of `vuln-apps.ts`.
- **Pure.** `security-center/vuln-apps.ts` imports only `./vulnerabilities`
  and reads no clock or environment. A product key is `vendor:product:version`,
  each part a closed charset (`APP_NAME_RE` `[a-z0-9_.-]`, `APP_VERSION_RE`
  numeric and dotted), so a request carries no free text. A Windows vendor is
  the publisher's first non-corporate word. Microsoft's programs are skipped
  (Windows Update's), and so is a program with no numeric version. On Linux
  the epoch and the distribution revision are left out, which is one reason a
  match is only possible.
- **Only products leave.** A request names a guessed product and a version,
  never a computer, customer, tenant, hostname or a program's own display
  name. One request per distinct product across the fleet.
- **Off by default (D2).** 0137 makes the row off. Switching it on is a
  Platform Admin's, with `assertFresh` naming `security.appfeed` (§62, its own
  key, default `off`, because it sends what the fleet runs). Off never asks.
  Both are `VULN_FEED_CHANGED`, as for every feed.
- **The pass.** It runs only inside `VULN_FEED_SWEEP`, after §118's
  `integration` pause check, and in this order:
  1. it opens the NVD key once (`KEY_UNREADABLE` stops it);
  2. it picks the products due (`appsDue`: never asked first, an answer kept
     for 7 days, a refused one retried after a day, at most 50 a pass, 500
     with a key);
  3. it waits the NVD pace before every request;
  4. it stops on any failure but a refused answer.

  A refused answer is stored `ok: false` with no match. Every CVE the NVD
  returns is checked again against the version (`cpeMatchCovers`); a CVE
  whose range does not cover it is not kept.
- **One writer.** Only `VulnFeedService` writes `VulnAppQuery` and
  `VulnAppMatch`, which name products only. 0137 CHECKs every part, ties the
  key to its parts and refuses a match for a refused answer (a trigger).
- **Possible, never exposed.** `deviceAppExposure` decides Unknown first: the
  feed off or not fresh, no inventory, an inventory older than 36 hours. Only
  then is a device `possible`. It is `unknown` (`not_yet_asked`) while
  products are unanswered, and `none_found` only last, worded as not a
  statement that nothing is vulnerable. A stale inventory's matches are
  shown only as unconfirmed. Nothing in the scores, the KEV exposure history
  or the webhooks reads a match, and the Windows Update list and its exposed
  counts are unchanged.
- **Reads.** Two GETs, no write route:
  - `security/compliance/third-party-vulnerabilities` is `security:view` and
    starts in the Center's `scope()` (§116);
  - `endpoints/:id/security-vulnerabilities/third-party` is `computers:view`,
    `assertEndpointInScope`, then `endpointVisibilityWhere` AND the id.

  No export in 0.148.
- **0.258.1 (owner decision 2026-12-21).** The Linux update inventory
  (`linux-updates.service.ts`, §260) is a fourth reader of the view, through
  `VulnAppsService.forDevice` only: the caller's own scope, under §149's rules
  (only while the distribution feed is on and fresh, and only a well-formed
  "fixed" advisory). A CVE on an update row is shown as fixed in the installed
  build only when the distribution says exactly the installed version carries
  the fix. When the view fails or says nothing, every CVE stays possible.

Behavioural proof: `e2e-vuln-apps.mjs` (port 4481, a loopback NVD stand-in on
4482, 4483 reserved, `VULN_FEED_SWEEP` on every 2 s, in `run-e2e.sh`). Unit:
`unit-vuln-apps.mjs` (in CI). Browser: `e2e-ui.mjs` (the third-party view and
the device card).
**No third-party application has been looked up in the real NVD from this server.**

§141 (0.149) is the security request API for PSA tools
(`docs/PUBLIC-API.md`; roadmap `sec.api-reassess`,
`sec.api-remediation-request`). **A peer requests and records; Rem0te
authorizes, approves and executes**: a PSA may ask for a re-check or a fix,
and neither creates a plan, asks the signer or runs anything new.

- **Two routes, two scopes.** `POST pub/v1/security/devices/:id/reassess`
  needs exactly `security:reassess` and answers 202; `POST
  pub/v1/security/findings/:id/remediation-requests` needs exactly
  `security:remediation:request` and answers 201. Both are in `API_SCOPES`,
  grantable only when a key is created (§34). Each has its own per-key
  budget under `@ThrottleByApiKey` (6 and 30 a minute), tighter than the
  class's 300. The OpenAPI document lists both.
- **The order**, in `SecurityRequestsService`: the id's form, the Center's
  `scope()` with `KEY_SCOPE` (§116), the device or finding read AND-ed with
  its `where` (another business's is a 404), `assertAssigned` (§70), then
  the `integration` containment pause of the device's business
  (`403 CONTAINED`).
- **A re-check** asks `DiagnosticsCatalogService.reassessPlan` (Windows, a
  device secret, an agent with the keys; nothing an open run already asks).
  Nothing due answers `deduplicated` and writes nothing. Otherwise
  `SECURITY_REASSESS_REQUESTED` with `logOrFail` (ids and keys only), then
  `queueReassess`, which creates only `SECURITY_SCAN_KEYS` as requester-less
  runs. That is §50's third requester-less create; 0113's CHECK is
  unchanged, and the heartbeat hands them out as it does the daily checks.
- **A fix request is a record.** Only `SecurityRemediationRequestsService`
  writes `SecurityRemediationRequest`. In order: the reference and note
  (`remediation-request.ts`, pure, refused and never trimmed), a current
  failure (`FINDING_NOT_FAILING`; unknown and stale are not failures), one
  open request per computer and control (a second ask is the first), then
  `SECURITY_REMEDIATION_REQUESTED` with `logOrFail` (ids and flags, never
  the note or reference), then the insert. No answer echoes the note.
- **The console.** `GET security/remediation-requests` and `POST
  …/:id/dismiss` are `security:configure`, through the device scope.
  Dismissing never asks for a fresh confirmation; it is one conditional
  `updateMany` with `SECURITY_REMEDIATION_DISMISSED` in the same
  transaction. The device card is drawn only with an open request, and its
  one control is Dismiss. A resolved request is `409 REQUEST_RESOLVED`.
- **0138** CHECKs the ids, the control, the reference, the note and the
  states, holds one open request per computer and control, keeps a request
  in its computer's business, refuses any change but dismissing an open
  one, and drops a moved computer's requests. 0.153 (§145) adds a third
  state, `resolved`, and a third route, reading a request back: 0141
  re-makes the state CHECK and lets the trigger close an open request,
  dismissed or resolved, and nothing else.

Behavioural proof: `e2e-security-requests.mjs` (port 4411, 4412–4413
reserved, in `run-e2e.sh`). Unit: `unit-security-requests.mjs` (in CI);
browser: `e2e-ui.mjs` (`remediationRequestsUi`).
**No real PSA has asked for a re-check or a fix, and no re-check has run on a real Windows device.**

§142 (0.150) is the dashboard and the device reports counted in the
database, and report schedules at a tenant's level (`docs/server-sizing.md`,
`docs/security-reports.md`; roadmap `ux.large-fleet-aggregates`,
`sec.reports-schedule-tenant-level`). Visibility is unchanged, and nothing on
a device changes.

- **One reading module.** `reports/fleet-sql.ts` classifies and counts the
  overview's figures and the patch compliance, endpoint health and agent
  coverage reports in SQL. Every query is one `$queryRaw` of a `Prisma.sql`
  template. The ids enter once, as one bound `text[]`, and the alert counts as
  three bound arrays. There is no unsafe or raw fragment, no join helper, no
  model call and no write.
- **The shared rules, once more in SQL.** Connectivity is `connectivityOf`'s,
  so §49 holds: online only with a heartbeat inside `HEARTBEAT_STALE_MS`. The
  patch state is `deviceCompliance`'s (`STALE_AFTER_MS`). The others are
  `warrantyState`, `cleanSerial`'s pattern, `endpointHealth`'s reasons and the
  agent rules (`SIGNED_STICKY_MS`). Each window is imported, never written as a
  literal. A listed row is still judged by `endpointHealth` itself.
- **The caller's own ids.** The overview reads its `visible` where
  (`endpointVisibilityWhere` AND ACTIVE). The reports read `devicesWhere`
  (`visibleIds`, `healthInputs`). Only ids leave that read, and a named
  computer is read inside the same where. Only those two services import
  `fleet-sql.ts`.
- **The posture is read by its shape.** Its one writer, `recordPatchPosture`,
  stores only `Posture.safeParse`'s output, always with `patchScannedAt`.
  0139's `rem0te_try_timestamptz` reads only its argument.
- **A tenant's schedule** (`reportTenantId`) is a Platform Admin's. Anyone else
  naming one gets a 404 before any read. It names no customer or site, only the
  reports in `TENANT_LEVEL_REPORTS`, and never
  moves. It is delivered through the same `ownerRefusal`, then the Center's own
  export or PDF with the tenant, whose audit filters carry `tenantId`. Its
  recipients are the global list. The audit shape carries `reportTenantId`.
- **0139** adds the column (cascading with the tenant) and CHECKs its shape and
  the Center's three reports. It touches no row. Changed in 0.303.3 at the
  owner's decision of 2026-12-27: the two end-of-support exports join them,
  run with the tenant through `parseLifecycleQuery`; 0245 re-makes the CHECK.
- **The console** draws a tenant's link only on the server's `may.create`. It
  carries the tenant and never a business.

Benchmark: at 5,000 devices the overview fell from 1.31 s to 0.59 s, patch
compliance from 1.29 s to 0.51 s and agent coverage from 2.06 s to 0.76 s.
Endpoint health went from 1.45 s to 1.37 s, because its alert read is
unchanged. Every figure was equal (`FLEET_BENCH=5000`).

Behavioural proof: `e2e-fleet-aggregates.mjs` (port 4441, an SMTP sink on
4442, 4443 reserved, in `run-e2e.sh`). It proves every figure equal to the
0.149 reference for an admin, an owner and a restricted technician, and covers
the tenant schedules. Unit: `unit-fleet-aggregates.mjs` and
`unit-schedule-export-link.mjs` (in CI). Browser: `e2e-ui.mjs`
(`scheduleExportLinkUi`).
**No figure has been counted in the database from a real fleet, and no tenant-level schedule has been sent to a real customer.**

§143 (0.151) is a Unicode font in PDF reports (`docs/security-reports.md`;
roadmap `sec.reports-unicode`). §123's rules hold, widened by one import
and one committed font. A report still changes nothing on any device.

- **Pure.** `reports/pdf/truetype.ts`, the TrueType reader and subsetter,
  imports nothing and reads no clock, environment, file or URL. `pdf.ts`
  imports exactly `node:zlib` and `./truetype`. The same input gives the same
  bytes.
- **One font reader.** `reports/pdf/fonts-file.ts` is the only module under
  `apps/api/src` that names a font file. It reads exactly two,
  `DejaVuSans.ttf` and `DejaVuSans-Bold.ttf`, once at load, from beside itself
  (`join(__dirname, 'fonts')`). It never reads a system font directory, the
  environment or a URL. If it cannot read them, `REPORT_FONTS` is null and
  reports fall back to 0.131's Helvetica. The service logs that once, with
  the reason only.
- **Committed with its licence.** `reports/pdf/fonts/` holds exactly the two
  DejaVu 2.37 files and `LICENSE`. The licence names each file's SHA-256 and
  carries the Bitstream Vera licence; DejaVu's changes are public domain.
  `nest-cli.json` copies the folder into `dist`, so a deploy's `dist` rsync
  carries it.
- **Embedded only when needed.** A string WinAnsi can show is drawn in
  Helvetica as before (`fonts && needsUnicode(s)`), so a report whose text is
  all WinAnsi is byte-identical to 0.131's. Any other string is drawn whole
  in the embedded font: Type0, CIDFontType2, Identity-H, `/CIDToGIDMap
  /Identity`, a `FontFile2` subset and a ToUnicode map. Its objects are
  written only when one of its glyphs was drawn.
- **The subset** keeps each drawn glyph and every composite component at its
  original id, empties every other glyph, and carries no `cmap`.
- **Never dropped.** A character the font has no glyph for (Chinese, Japanese,
  Korean, most emoji) is drawn as U+FFFD and reads back as U+FFFD. There is
  no shaping and no bidirectional reordering (`sec.reports-complex-scripts`).
- **The report service** hands `REPORT_FONTS` to the layout once.

Behavioural proof: `e2e-security-reports.mjs` (its 0.151 section, port 4251,
in `run-e2e.sh`): a site named in Cyrillic, Greek and CJK, through the real
API. Unit: `unit-pdf-unicode.mjs` (in CI), with `scripts/lib/pdf-read.mjs`
reading text back through the ToUnicode map.
**No PDF with a non-Latin name has been sent to a real customer.**

§144 (0.152) is the endpoint health report's open alerts counted in the
database, dismissed remediation requests pruned after 400 days, and the
third-party possible matches exported and scheduled (`docs/server-sizing.md`,
`docs/data-retention.md`, `docs/vulnerabilities.md`,
`docs/security-reports.md`; roadmap `ux.health-report-alert-counts`,
`sec.remediation-request-retention`, `sec.vuln-third-party-exports`). §142,
§131, §136, §140 and §141 are amended where they counted. Nothing on a device
changes.

- **One alert rule.** `MonitoringAdminService.alertScope` holds
  `alertWhere`'s branches, and `alertWhere` is built only from it: a Business
  Owner's business; a technician's business and only the grants that carry
  `monitoring:alerts`; a Business User's business and the computers they can
  see. No `monitoring:alerts` is a 403 in both. Only the health report calls
  `alertScope` from outside.
- **The health report** reads its ids from `devicesWhere`, asks
  `alertsWhere` first for its refusal, then hands `fleet-sql.ts` the
  business, the granted computers and the report's site. `openAlerts`
  counts open and acknowledged alerts by severity on those ids only, each
  limit a bound value; no alert row is read into the API. With alerts hidden
  it counts none.
- **Remediation requests** are pruned by one bounded statement of the
  retention sweep, inside a transaction that sets `rem0te.security_prune`:
  only `dismissed` rows whose `dismissedAt` is past 400 days. An open request
  is never named, at any age. **0140** adds a `BEFORE DELETE` guard that,
  under the exact flag, refuses anything else; without the flag a delete is
  what it was (cascades and a computer's move). It adds one index and
  touches no row. `retention-policy.ts` lists the table at the fixed
  `SECURITY_HISTORY_RETENTION_DAYS`.
- **The third-party exports** are two GETs on `VulnAppsController`
  (`export`, `devices/export`), under `security:view` and `@RateLimit(10)`,
  through `parseAppsQuery` and `parseFormat`. `VulnAppsService.export`
  starts in the Center's `scope()`, refuses above `EXPORT_MAX_ROWS` (never
  cuts), puts `possible` (`MATCH_LABEL`) in every row and the statement in
  the JSON, passes every CSV cell through `csvCell`, and writes
  `REPORT_EXPORTED` with `logOrFail` before the body. Its meta is ids,
  closed filters and counts, never a CVE, product or name.
- **Schedules.** `security-third-party` and `security-third-party-devices`
  are the last two `SCHEDULABLE_REPORTS`, CSV or JSON, under
  `security:view`; the devices export keeps at most one `state`
  (`APP_FILTER_KEYS`). Delivery is `VulnAppsService.export` as the owner,
  after `ownerRefusal`. 0140 re-makes `ReportSchedule_report` and
  `_format` as the same lists and adds `ReportSchedule_third_party_params`.
- **The view** draws `ExportButtons` and `ScheduleExportLink` and makes no
  write; `schedule-export-link.ts` carries the same lists.

Behavioural proof: `e2e-fleet-aggregates.mjs` (every figure equal to the
in-memory reference for seven actors, alert drift included),
`e2e-remediation-retention.mjs` (port 4511, 4512–4513 reserved),
`e2e-vuln-apps.mjs` and `e2e-report-exports.mjs`, all in `run-e2e.sh`. Unit:
`unit-fleet-aggregates.mjs`, `unit-retention.mjs`, `unit-report-exports.mjs`
and `unit-schedule-export-link.mjs` (in CI). Browser: `e2e-ui.mjs`.
**No alert count, prune or third-party export has run on a real fleet.**

§145 (0.153) is acting on a remediation request (`docs/PUBLIC-API.md`;
roadmap `sec.remediation-request-act`). **A peer requests and records;
Rem0te authorizes, approves and executes**: the console links a person to the
flows that already fix a control, a request closes itself when the evidence
says it is fixed, and the PSA can read what became of it. Nothing here plans,
signs or runs anything.

- **Links, never a second way in.** `apps/web/lib/remediation-routes.ts` is
  pure (no import, no clock, no window or network). It names the existing
  flows for a Windows control (the device's Patches tab for antivirus
  signatures, Automation → Scripts, a new schedule for the request's
  customer) and, with `security:view`, the security policies page. It builds
  paths only from ids of the right shape and pre-fills only what those pages
  already read (`?tab=`, `?business=`). The card still has one mutation,
  Dismiss. Each flow asks for every approval, signature, fresh confirmation
  and containment check it always asks for. macOS and Linux controls get a
  note that the agent only reads.
- **Resolved only by a fresh pass.** `resolvesOn` (`remediation-request.ts`,
  still pure) needs an open request and a finding whose effective status
  (`effectiveStatus`, so stale is unknown) is `pass`, read after the request
  was made. A failure, an unknown, a stale reading and an excepted failure
  never resolve one, and a dismissed request stays dismissed.
- **One writer, one call site.** `SecurityRemediationRequestsService.
  resolvePassed` closes each such request by one conditional `updateMany`
  from `open`, with `SECURITY_REMEDIATION_RESOLVED` (no actor: ids, the
  control and the reading's time) in the same transaction. It is called once,
  from `SecurityFindingsService` after it stored a judgement. A failure there
  is logged and never fails the assessment; the next judgement asks again.
- **Read back.** `GET pub/v1/security/remediation-requests/:id` needs exactly
  `security:remediation:request` (the key that may ask may read what became
  of it), starts in the Center's `scope()` with `KEY_SCOPE`, and reads the
  request AND-ed with the key's device `where` (another business's is a 404).
  It answers `state` (`open`, `dismissed`, `resolved`), `closedAt` and
  `resolvedEvidenceAt`, never the note or who dismissed it, and writes and
  audits nothing. From 0.156 a close is also told to the PSA by the
  `remediation.closed` security webhook event (§148).
- **0141** adds the action, the two columns and `resolved` to 0138's state
  CHECK; each state carries exactly its own fields, a resolution's reading is
  after the request, and the trigger's function allows only closing an open
  request, once.

Behavioural proof: `e2e-remediation-act.mjs` (port 4515, 4516–4517 reserved,
in `run-e2e.sh`). Unit: `unit-remediation-act.mjs` (in CI); browser:
`e2e-ui.mjs` (`remediationRequestsUi` follows a link and sends nothing).
**No real PSA has read a request back, and no request has been resolved by a real Windows reading.**

§146 (0.154) is a device's security summary for ClientSt0r and "Open in
the PSA" ticket links (`docs/integration-clientst0r.md`,
`docs/ai-and-tickets.md`; roadmap `cs.security`, `ux.p1-12`). **The summary
is Rem0te's side of a proposal ClientSt0r has not agreed** (P17, contract
revision 7, `INTEGRATION_COORDINATION.md` §5D): nothing is offered or sent
until the peer's own signed capabilities list `security_findings_v1`, which
today's ClientSt0r does not. A peer only records; nothing changes on any
device.

- **Pure.** `integration/security-share.ts` imports only the Center's pure
  modules (`controls`, `rollups`, `scores`, `posix-facts`), the contract and
  the redaction, and reads no clock. A finding is its control id, the
  catalog's title (through `redactForPeer`), category, severity, critical,
  status as read now (stale is unknown, never pass), stale, excepted (only
  on a current failure) and passing (only a fresh, unexcepted pass). A score
  is the stored day's number, band, coverage and confidence, and a number
  only where the Center shows one. The device is its rem0te id and a
  platform word. Never evidence, basis, fingerprint, authority, an
  exception's reason or who granted it, a name, hostname, customer or site.
  At most 200 findings; the rest are counted and `truncated` says so.
- **Proposed, never agreed.** `SecuritySnapshotEvent` and its response are
  strict and in `PROPOSED_SCHEMAS` only, never in a `contract_revision`
  (`CONTRACT_REVISION` was 2 then, and is 3 from 0.158 for revision 3's
  agreed items, §150, which do not include it). The
  event is signed under its own prefix, `rem0te-security-event-v1\n`, and
  goes only through `signer.signedPost` to the peer's events URL. The
  response must be signed over rem0te's nonce and echo the event id.
- **The order.** `share()` runs scope (`assertEndpointInScope` with
  `security:view`; another business's device is a 404), `security:view`
  and `computers:edit` (`NO_CAPABILITY`), the gate, the snapshot,
  `SECURITY_SHARE_REQUESTED` with `logOrFail`, one send, then
  `SECURITY_SHARE_FINISHED`. Refusals are `SECURITY_SHARE_REFUSED`. The
  gate is: configured, a business, the `integration` pause (business or
  global, checked **before** the peer is asked anything), exactly one
  organization mapping, a `capabilitiesUrl`, and the feature. Audit meta is
  ids, counts and closed values, never a title or text. Nothing is written
  but audit rows, and nothing is sent on a timer.
- **The routes.** `GET` and `POST endpoints/:id/security-share`, on their
  own controller under `security:view`, the send `@RateLimit(10)`. The
  device's findings and score routes are unchanged. 0142 adds the three
  audit actions.
- **Standalone first.** The Security tab's card draws nothing when the
  integration is not configured; configured but unusable keeps it with the
  server's reason and no button. Sending asks with `useConfirm()`.
- **Ticket links.** A connector may name one `ticketLinkHost` (Business
  Owner or Platform Admin, under the existing `psa.connector` step-up,
  audited before and after; 0142 CHECKs it). `psa/ticket-link.ts` is pure,
  with a byte-identical web copy: a ticket's URL is a link only when https
  to exactly that host, with no user name, password or port. The server
  decides `link` per ticket from the connector the ticket was made through,
  now, and the console draws an anchor only from it; otherwise the URL stays
  text. From 0.156 (§148) the alerts list and detail do the same.
- **Not in 0.154**, as future scope with its reason: ClientSt0r accepting
  the snapshot (`cs.security-peer`, revision 7), diagnostics and fixes
  started from a ticket (`ux.p1-12-clientst0r`, revision 3 and CX-1/CX-2),
  the agreed ticket request (`cs.ticket-create-agreed`, revision 6) and the
  revision 5 events (`cs.revision5-events`).

Behavioural proof: `e2e-cs-security-share.mjs` (port 4521, a loopback
reference peer on 4522, 4523 reserved, in `run-e2e.sh`). Unit:
`unit-cs-security.mjs` (in CI). `unit-integration.mjs` also reproduces
every revision 2 example byte for byte with the TEST-ONLY keys and runs the
real request guard over them (`cs.ticket-analysis`).
**No security summary has been sent to a real ClientSt0r, and no ticket link has been opened on a real PSA.**

§147 (0.155) is the security lab proofs on real runners
(`docs/lab-testing.md`; roadmap `sec.posix-lab`, `sec.vuln-ubr-lab`,
`sec.authority-enrolment-lab`). Nothing in the product changes: the labs
run the agents' own code on GitHub's disposable runners and judge it with
the portal's own modules.

- **The agents' own code.** `tools/lab/windows/security-lab.mjs` cuts
  `Get-Rem0teInventory` (with its uninstall-kind helpers) and
  `Get-Rem0tePalEnrolment` out of `buildSignedWindowsScript()`.
  `tools/lab/posix/security-lab.mjs` cuts `security_list` and
  `security_fields` out of `buildLinuxAgentScript()` and
  `buildMacosAgentScript()`. Nothing in them is stubbed. Both load the pure
  modules (`vuln-msrc.ts`, `catalog.ts`, `controls.ts`, `posix-facts.ts`)
  from `apps/api/src` through `tools/lab/ts-hooks.mjs`, which only completes
  a relative, extensionless specifier with `.ts`.
- **Never production, never a real feed.** The three lab files import only
  node builtins and the hook. They name no network client, database, API
  port or secret, and nothing under `tools/lab` names the Security Update
  Guide's, the NVD's, CISA's or FIRST's host.
- **A recorded month, never fetched.** The build match runs against
  `apps/api/scripts/fixtures/msrc-cvrf-2026-Nov.json.gz`, a real CVRF month
  fetched once by hand and reduced to the fields `parseMsrcDoc` reads. Its
  record (`.source.json`) names the guide's URL, the full document's SHA-256
  and the digest of the rows. The lab and `unit-vuln-sentry.mjs` refuse the
  file unless it matches the record.
- **Only on a disposable runner.** For real, each lab refuses to run unless
  `GITHUB_ACTIONS=true` and `RUNNER_ENVIRONMENT=github-hosted`, checked
  before the first `sudo`, service or registry write.
- **The synthetic enrolment** is one new GUID key and one non-GUID key under
  `HKLM\SOFTWARE\Microsoft\Enrollments`, on `lab.invalid`. They are removed
  in a `finally` block and never written over a computer that already reads
  as enrolled.
- **The service contexts** are the agent's own: the Linux unit's eight
  hardening lines from `LINUX_AGENT_SERVICE` on a transient
  `systemd-run --wait --pipe` service, and the plist's PATH and umask on a
  LaunchDaemon that is booted out and deleted afterwards.
- **The jobs.** `lab-posix.yml` (ubuntu-latest, macos-latest) and
  `lab-windows.yml`'s fourth part, `agent-lab-windows (revision and
  enrolment)`, which the verdict needs. Both have read-only permissions and
  no secrets, and neither is a required check. CI runs both `--dry-run`s and
  the recorded month's checks in `unit-vuln-sentry.mjs`.

Fedora/RHEL, encrypted roots, FileVault on and a custom SIP are
`sec.posix-lab-variants` (future). Real Intune, Entra-joined and co-managed
devices are `sec.authority-enrolment-real-mdm` (future). The NVD is never
called from CI (`sec.vuln-third-party-lab` stays not started).
**No run of either lab has been recorded yet.**

§148 (0.156) is a security webhook event when a remediation request
closes, the third-party possible matches in the Security & Compliance PDF,
and alert ticket links decided by the server (`docs/security-webhooks.md`,
`docs/security-reports.md`, `docs/ai-and-tickets.md`; roadmap
`sec.webhooks-remediation-events`, `sec.vuln-third-party-pdf`,
`ux.alert-ticket-links`). Nothing changes on any device.

- **One close, one history row.** `SecurityRemediationClose` (0143) is
  written only by `SecurityRemediationRequestsService`, by exactly two
  creates: in `resolvePassed` and in `dismiss`, each after its conditional
  `updateMany` from `open` succeeded and before its audit row, inside the
  same transaction. A lost race writes nothing. The row is ids, the control,
  the state (`CLOSED_STATES`: `dismissed`, `resolved`) and three times: when
  it was asked, when it closed, and the passing reading's time on a
  resolution only. It has no column for the note, the reference, who
  dismissed it or the key. 0143's triggers keep it in its computer's
  business (the 0113 function), require it to match its request's stored
  close word for word, and refuse every UPDATE. It cascades with its
  request, so retention (§144) and a computer's move take it.
- **`remediation.closed`** is the eighth event, last in `WEBHOOK_EVENTS`,
  with its source `remediation_closed` last in `SOURCES`. `eventData` builds
  it key by key: `request_id` (32 hex), `device_id`, `control_id` (a catalog
  control, with its category, severity and critical flag), `state`,
  `requested_at`, `closed_at` and `pass_checked_at`, which is present on a
  resolution and `null` on a dismissal, or the row is refused. Never the
  note, the reference, a person or a name. The sweep reads the history with
  one `findMany` and writes nothing to it. 0143 re-makes 0121's event,
  delivery and source CHECKs with the eight, in order; the test event stays
  refused.
- **The PDF section.** `thirdPartySection` in `security-report.ts` (still
  importing only the writer) is drawn only when `thirdParty` is given; with
  it absent the bytes are 0.155's, MSP or customer branded. Every product
  row's first cell is `THIRD_PARTY_MATCH` (`possible`), each Unknown reason
  is printed in full as words, and no count is called exposed or "not
  vulnerable". `VulnAppsService.reportSection` returns null while the
  third-party feed is off, before it reads the scope; otherwise it starts in
  the Center's `scope()` and refuses, never cuts, above `PDF_MAX_DEVICES` or
  `PDF_MAX_THIRD_PARTY_PRODUCTS` (500) with `EXPORT_TOO_LARGE`.
  `SecurityReportsService.exportPdf` asks it once, after `reportData` and
  before the render, and the `REPORT_EXPORTED` meta gains only `thirdParty`
  (a flag) and `thirdPartyRows` (a count). Scheduled PDFs take the same path.
- **Alert ticket links.** `MonitoringAdminService.ticketLinks` decides
  `link` for the list, the detail and the device's Monitoring tab (three
  calls): an automatic ticket's through `PsaService.linksForAlertTickets`
  (one connector read, the connector that sent it, `ticketLink`), a
  ClientSt0r ticket's only to its peer's own events host and only when that
  host passes `parseTicketLinkHost`. `alerts.tsx` draws an anchor only from
  `link`, opening apart with `noopener noreferrer`, and otherwise the URL as
  text.

Behavioural proof: `e2e-remediation-webhooks.mjs` (port 4601, a loopback
receiver on 4602, 4603 reserved, in `run-e2e.sh`), `e2e-alert-tickets.mjs`
and `e2e-vuln-apps.mjs`. Unit: `unit-remediation-webhooks.mjs`,
`unit-third-party-pdf.mjs` and `unit-alert-ticket-links.mjs` (in CI);
browser: `e2e-ui.mjs` (the picker offers `remediation.closed`).
**No remediation.closed event has been sent to a real PSA, no PDF with a third-party section has reached a real customer, and no alert ticket link has been opened on a real PSA.**

§149 (0.157) is distribution advisories for Linux packages
(`docs/vulnerabilities.md`, roadmap `sec.vuln-third-party-backports`). A sixth
vulnerability feed, `osv`, asks OSV.dev what Debian, Ubuntu, AlmaLinux and
Rocky Linux say about the packages behind a third-party possible match (§140).
**It is off until a Platform Admin switches it on** (D2), and **no answer is
never "not vulnerable"**.

- **Pure.** `security-center/vuln-distro.ts` imports only `./vulnerabilities`
  and `./vuln-apps` and reads no clock, environment or network. The release
  comes from the inventory's os-release name (`distroEcosystem`): `Debian:N`,
  `Ubuntu:YY.MM[:LTS]`, `AlmaLinux:N`, `Rocky Linux:N`, nothing else. A
  package is asked with its full installed version, `:arch` dropped, every
  part in a closed charset (`DISTRO_NAME_RE`, `DISTRO_VERSION_RE`).
- **One host, one POST.** `api.osv.dev` appears only in `feeds/client.ts`, as
  `OSV_QUERY_URL`. `fetchOsv` refuses a key that fails `parseDistroKey` before
  any request, and its body is exactly `osvQueryBody`: the ecosystem, the
  package name and (once) the version. It is never a computer, customer,
  hostname or count. The one `safePost` is bounded (30 s, 8 MB). The stand-in
  is §118's `VULN_FEED_TEST_BASE_URL`.
- **Switching.** 0144 makes the row off. Switching on calls `assertFresh`
  naming `security.osvfeed` (§62, default `off`) and is audited
  (`VULN_FEED_CHANGED`); off never asks.
- **The pass** (§118's sweep, so `VULN_FEED_SWEEP=off` and a global
  `integration` pause stop it) runs only with the third-party feed on, else
  records `NEEDS_APPS_FEED`. It asks at most 100 due packages, each twice
  (with the version: the advisories affecting it; without: every advisory and
  whether it records a fix), once across the fleet. It stops on a failure
  but a refused answer, and a refused or malformed answer is stored with no
  verdict. Answers are kept 7 days, a refusal 1 day.
- **The verdict** (`decideDistro`): named by an affecting advisory is
  `affected`; otherwise, only when the version answer was whole (no page
  token), an advisory for this ecosystem and package that names the CVE and
  records a fix is `fixed`; otherwise none.
- **The effect** (`applyDistro`, read only while the feed is on and fresh):
  only Linux, only a recognised release. A `fixed` verdict with a well-formed
  advisory withdraws the CVE, shown as *Fixed by the distribution* with its
  advisory; a product left with none is withdrawn whole; `affected` stays
  possible and is never exposed. A device left with nothing is *none found*
  only when nothing is pending, else Unknown. Windows and macOS are never
  touched, and the Windows Update list, scores and webhooks are unchanged.
- **Writers.** Only `VulnFeedService` writes `VulnDistroQuery` and
  `VulnDistroVerdict`. 0144 CHECKs the closed forms, the key as its parts,
  the verdicts, the advisory pattern, and (trigger) a verdict only for a kept
  answer and `fixed` only from a whole one. Nothing about a computer is
  stored.

Behavioural proof: `e2e-vuln-distro.mjs` (port 4611, a loopback NVD and OSV
stand-in on 4612, 4613 reserved, in `run-e2e.sh`). Unit:
`unit-vuln-distro.mjs` (in CI). Browser: `e2e-ui.mjs` (the sixth feed and the
third-party view's distribution line).
**No distribution advisory has been fetched from the real OSV.dev from this server.**

§150 (0.158) is contract ticket-rmm-v1 revision 3, Rem0te's side
(`INTEGRATION_COORDINATION.md` §5, `docs/contracts/ticket-rmm-v1/README.md`,
`docs/integration-clientst0r.md`; roadmap `cs.revision3`). These are the items
ClientSt0r agreed on 2026-11-11: P1–P7, P9 and P10 (P8 is ClientSt0r's).
`CONTRACT_REVISION` is 3. **A peer requests and records; Rem0te authorizes,
approves, executes and reports**, through the path the console already uses.

- **Pure.** `integration/revision3.ts` imports only the diagnostics catalog,
  `common/connectivity`, the contract, the canonical JSON and the redaction,
  and reads no clock (`launchExpiry` is handed `now`).
- **P1.** `capabilityList` never lists `remote_view`; the launch path does
  not enforce view-only. `signed_actions` is listed only while something
  can be proposed. `diagnostics` is the catalog's read-only, parameterless,
  Windows keys (`peerDiagnostics`), and P2 accepts nothing else
  (`UNKNOWN_DIAGNOSTIC`). Both fields are optional in the schema.
- **One intake, in order.** Schema, the `Idempotency-Key` header
  (`IDEMPOTENCY_KEY_MISMATCH`), the delegation token bound to the body's
  hash, organization and technician against the token, idempotency replay,
  `REQUEST_ID_CONFLICT`, the spent token, the technician's live access, the
  **`integration` pause (423)**, the computer in scope, the token consumed.
  Only then the work. P9's header rule also runs on jobs and action
  proposals.
- **Nothing a peer asks for runs because it asked.** A diagnostic is
  `DiagnosticsCatalogService.request` as the technician. A fix naming an
  integration catalog action is `ActionsService.request` as the technician,
  `via: 'clientst0r'`: a plan awaiting the approval signer. Anything else is
  an `INTERNAL` note. A handoff is one `INTERNAL` note. A launch is a link to
  Rem0te's own page. A catalog refusal is a recorded `rejected` with
  Rem0te's code; any other fault is an error, never a rejection.
- **Results** are device output. `boundResult` runs every string through
  `redactForPeer`, then halves the longest list, then the longest string,
  until the result is within `max_result_bytes` (1024–65536); `truncated`
  says so.
- **Events.** Each is signed by `signEvent` (`rem0te-event-v1`). It is
  appended only by `IntegrationRevision3Service.appendEvent`, in the
  transaction that moves the state, with the sequence an atomic increment on
  the row. `fix.approved` follows the plan's own approval on the signer,
  never the peer. The sweep (`INTEGRATION_REQUEST_SWEEP`; `=off` is exact,
  exported by `run-e2e.sh`, set by `e2e-ui.mjs`, in §84's `OFF_SWITCHES`)
  moves a row only by a conditional `updateMany` from the state it read. The
  worker's `deliverRequestEvents` checks the `integration` pause before each
  `signedPost` (10 s, 16 KB) and holds without spending an attempt.
- **P6.** `mode: view` is refused (`VIEW_ONLY_NOT_ENFORCEABLE`) before the
  `remote` pause (423). The link names only the request, lasts ten minutes
  (0145 CHECKs a 15-minute ceiling) and opens only for its own
  `actorUserId`. `integration-launches/:id/open` is a conditional write,
  audited. Connect is the ordinary Connect, and `attach` records the session
  conditionally.
- **P10.** `computers:read`, through `assertEndpoint`. Every group carries
  `observed_at`, and `alerts` is null without `monitoring:alerts`.
- **Audit** rows carry ids and closed values, never a ticket's subject,
  summary, details or a result.
- **0145** CHECKs the kinds, the states per kind, each kind's fields, the
  result bound and the launch ceiling, and adds the six audit actions.

Behavioural proof: `e2e-integration-r3.mjs` (port 4621, a loopback events
receiver on 4622, an approval-signer stand-in on 4623, 4624–4625 reserved,
in `run-e2e.sh`). Unit: `unit-integration-r3.mjs` (in CI), which reproduces
the 13 examples in `examples/revision-3/` byte for byte with the TEST-ONLY
keys. ClientSt0r's remote-session events (R6, CX-7) are not part of revision
3 (`cs.remote-session-events`, future).
**No real ClientSt0r has called a revision 3 route.**

§151 (0.159) is the screen-reader lab (`docs/lab-testing.md`, roadmap
`ux.screen-reader-run`): NVDA on `windows-latest` and VoiceOver on
`macos-latest` read the real console through Guidepup, and what they said is
the evidence. Nothing in the product changes for it, and it is a test stack:
**it never touches production**.

- **The same refusals as `e2e-ui.mjs`.** `screen-reader/guards.mjs` is pure.
  `refusal` refuses ports 3000, 3001, 443, 4000 and 4001 and a database whose
  name lacks `test` or `scratch`, and `sr-lab.mjs` calls it before Prisma
  connects or anything starts. Its origins are loopback http (3511/3512).
- **Only on a disposable runner.** The real run calls `realRunRefusal`
  (`GITHUB_ACTIONS=true`, `RUNNER_ENVIRONMENT=github-hosted`, §147's rule),
  and refuses a reader on another operating system. Guidepup's setup changes
  the OS's settings, and the workflow alone runs it.
- **Its own API, never another.** A build is served `--in-place` only when
  its baked-in `/api` destination is the lab's own API. Otherwise a temporary
  copy is patched as `e2e-ui.mjs` patches its copy, and the build is never
  written. Either way it refuses to serve a build whose destination is not
  the lab's API. Its API runs with every `*_SWEEP` / `*_SEALER` the API reads
  set to `off` (found from the source, §44's pattern), `AGENT_AUTO_UPDATE`
  and `MSA_GRANTS` off, a fixture GeoIP database and the fixture host.
- **Dev dependencies only.** `@guidepup/guidepup` and `@guidepup/playwright`
  are web devDependencies. `@guidepup/setup` is run pinned through `npx`
  and is in no manifest, because its `ffmpeg-static` has a build script
  `allowBuilds` does not permit.
- **Nothing typed is recorded.** The spec types through the page. The lab
  deletes its fixture file after the run and redacts both passwords from the
  evidence.
- **The judge** (`judge.mjs`, pure) fails only on a clear defect: a control
  announced only by its role and states, a dialog or region with no name, a
  focused control with no name, focus lost to the document. Hints are never
  judged, and expected phrases are observations.
- **The workflow** has `contents: read`, no secret, and is not a required
  check. CI runs `sr-lab.mjs --dry-run`.

Proof: `sr-lab.mjs --dry-run` (in CI) and `--stack-check` (a scratch
database, headless Chromium, no reader). JAWS is `ux.screen-reader-jaws`
(future: licensed, cannot run on a hosted runner).
**No run of the screen-reader lab has been recorded yet.**

§152 (0.161) is API keys as machine principals (`docs/PUBLIC-API.md`,
roadmap `in.apikey-machine-identity`, `in.apikey-route-inventory`,
`in.apikey-invite-email`). Until 0.161 `ApiKeyAuthGuard` made a key its
creator as a Business Owner with `mfaVerified: true`, and a route with no
`@RequireScopes` let any key through. Neither is true now.

- **The key is the caller.** The request user is `apikey:<keyId>`
  (`machineUserId`), with `roleType` null, not MFA-verified, no session
  time and never a Platform Admin, its business and tenant from the key row
  and its creator kept apart (`machine.createdById`). Its capabilities are
  only its scopes' (`SCOPE_CAPABILITIES` in `apikeys/machine-principal.ts`,
  pure: one entry per `API_SCOPES`, none an owner, manage, audit, connect,
  action, configure or platform capability). It still sees exactly its
  business, and the creator must still be its active owner (0.6).
- **Nothing interactive passes, refused by name.** One AsyncLocalStorage
  (`common/machine-context.ts`), entered only by `MachineContextInterceptor`
  on `PublicApiController`, lets checks that are handed no actor know. These
  refuse a key with `403 MACHINE_CREDENTIAL_REFUSED`, first, whatever the
  confirm policy says: `assertFresh`, `StepUpService` (whose `read` is
  always null for a key), `assertIndependentReviewer`, `createPlan` (the
  approval signer's requester), `PlatformAdminGuard`, `assertBusinessOwner`,
  `assertPlatformAdmin`, `assertPlatformPermission`, `assertMayManage` and
  `addUser`. A key never reaches a computer for a connection
  (`canReachEndpoint`). `JwtAuthGuard` answers an API-key bearer on any
  session-only route `401 API_KEY_NOT_ACCEPTED`, and `JwtStrategy` refuses
  a token carrying a machine.
- **Deny by default.** Every route a key can reach declares
  `@RequireScopes(…)` with known scopes, or `@IdentityOnly(reason)`, which
  only the reviewed list allows (`IDENTITY_ONLY_ROUTES`: `whoami` alone;
  `apikeys/route-policy.ts`, pure). It is checked three times: by the guard
  on every request, before the key is looked up (`403 ROUTE_NOT_DECLARED`);
  by `ApiKeyRouteInventory` over Nest's controller table at bootstrap, which
  stops the API starting; and here, from the source
  (`scripts/lib/apikey-route-inventory.mjs`). `API_KEY_CONTROLLERS` is
  exactly `PublicApiController`. `gen-public-openapi.mjs` refuses an
  undeclared route and marks the identity-only one (`x-identity-only`).
- **Audited as the key.** `AuditService` writes every row of a key's
  request with no person as `actorId`, the key's business and tenant, and
  `principal: { kind: 'apikey', apiKeyId, businessId }` plus
  `apiKeyCreatedById` in the meta, after anything the caller put there
  (`audit/machine-attribution.ts`). Sealed rows are not touched; only new
  rows carry it.
- **users:write** (the owner's decision of 2026-12-09) is
  `inviteForApiKey`, never `addUser`: a Business User only
  (`API_KEY_OWNER_REFUSED`), the Business User defaults or fewer
  (`API_KEY_CAPABILITIES_REFUSED`, refused, never trimmed), outbound email
  on before any write (`EMAIL_NOT_CONFIGURED`), a new person only
  (`ACCOUNT_EXISTS`), `USER_INVITED` with `logOrFail`, then the email. The
  answer is the membership and the delivery, **never the token**.
  `@RateLimit(10)`. No accept-invite page exists yet
  (`in.invite-accept-flow`, planned).

Behavioural proof: `e2e-apikey-identity.mjs` (port 4631, an SMTP sink on
4632, 4633 reserved, in `run-e2e.sh`). Unit: `unit-apikey-identity.mjs` (in
CI), with a fixture controller whose undeclared route both inventories
catch. `e2e-security-requests.mjs` checks the attribution.
**No real integration has called the public API as a machine principal yet.**

§153 (0.162) is the remote access policy and rotation evidence
(`docs/connecting.md`, `docs/managed-secure-access.md`,
`docs/offboarding.md`; roadmap `security.remote-fallback-policy`,
`security.session-mode-table`, `security.rotation-evidence`). The owner's
decision of 2026-12-09: verified one-time access (Managed Secure Access,
managed and verified) is preferred, and the permanent RustDesk password is a
fallback, handed out only where a policy allows it.

- **One rule, for everyone.** `remote-access/fallback.ts` is pure (it imports
  only `group-policy/precedence`): site > customer > server, and no policy is
  off. An unknown value never allows. `authorizeConnect` withholds the
  password off the managed path unless the policy allows it, before the
  credential gate, with no Platform Admin, member or technician exception;
  the launch goes ahead without it (`passwordFallbackOff`). A reveal is
  refused before `admitWrite` (`PASSWORD_FALLBACK_OFF`, audited as
  `ENDPOINT_PASSWORD_FALLBACK_REFUSED`). A Platform Admin's way round it is
  to change the policy, which is audited.
- **0147** allows the fallback for every customer that existed, so nothing
  stopped working. A customer added later has none, unless a server-wide
  policy allows it. Test databases are migrated empty:
  `scripts/lib/password-fallback.mjs` (scratch or test databases only) allows
  it server-wide for `run-e2e.sh` and `e2e-ui.mjs`. It CHECKs the lists,
  holds one server-wide and one per-customer row, and keeps a site's policy
  in its own customer (trigger).
- **Changing it.** Only `RemoteAccessPolicyService` writes the table. The
  server-wide policy is a Platform Admin's; a customer's or a site's, its
  Business Owner's or a Platform Admin's. Allowing it (or removing a row that
  does not allow it) needs `assertFresh` naming `remote.fallback` (§62,
  default `off`); tightening never asks. Every change is
  `REMOTE_ACCESS_POLICY_CHANGED` with `logOrFail` before the conditional
  write.
- **Three defects fixed.**
  - `GET offboarding/pending-rotations` reads through
    `endpointVisibilityWhere`. It was scoped to the business, so a Business
    User saw computers they cannot see.
  - A member's or Platform Admin's view-only Connect is refused off the
    managed path (`ENDPOINT_CANNOT_ENFORCE_VIEW_ONLY`). It was recorded as
    view-only and handed the full-control password.
  - `msa/access-facts.ts` no longer says Legacy revocation ends a session, or
    that the password is never shown in full.
- **What each way enforces** is `remote-access/session-modes.ts`, pure, with
  a byte-identical web copy. Legacy ends no session and blocks new ones only
  partly; MSA ends a live one only once the agent polls. The device page and
  Settings → Security → Remote access draw it.
- **Rotation evidence.** Four `RustdeskNode` columns: disclosed (after every
  release's audit row), requested, delivered (the heartbeat's first hand-out,
  conditional) and acknowledged (only `confirm-rotation`, conditional on the
  staged password). Delivered is never done. Overdue is pending over 24
  hours, computed on read; `?overdue=1` is the read 0.165's work queue will
  use. Bulk rotation (`POST offboarding/rotate-disclosed`) is
  `computers:edit`, at most 50, only visible disclosed devices, `assertFresh`
  naming `credential.rotate`, then `CREDENTIALS_BULK_ROTATION_REQUESTED`
  with `logOrFail`, then each through `rotateCredential`.
- **MSA audit failure.** `e2e-msa-managed.mjs` and `e2e-msa-sessions.mjs`
  refuse the `MSA_PASSWORD_REVEALED` / `MSA_PASSWORD_RELEASED` write and
  prove nothing is released and the grant stays unclaimed. `MSA_GRANTS` stays
  off in production.

Behavioural proof: `e2e-remote-access.mjs` (port 4641, 4642–4643 reserved,
in `run-e2e.sh`; a simulated device for the offline rotation). Unit:
`unit-remote-access.mjs` (in CI).
**No real Windows endpoint has been tested against any of it.**

§154 (0.163) is release channels (`docs/updates.md`, `docs/releases.md`,
roadmap `ops.panel-updater-refuses`, `ops.versions-view`,
`ops.release-evidence`, `ops.upgrade-from-0103`). **The panel never upgrades
itself**, at the owner's decision of 2026-12-09: the old in-app updater
refused every published (lightweight) tag, deployed only the web app, and was
started by a GET with no fresh confirmation or audit row.

- **No GET mutates.** `GET admin/update/progress` only throws
  `410 PANEL_UPDATE_REFUSED`, naming `docs/updates.md#upgrading-the-panel`.
  No write route applies a panel update (only the RustDesk routes write), so
  there is no §62 key for one. The update service has no apply, checkout,
  build, rsync, web deploy, `version.json` rewrite or self-restart, and reads
  none of `ALLOW_IN_APP_UPDATE`, `SOURCE_DIR`,
  `UPDATE_SIGNING_KEY_FINGERPRINT` or `UPDATE_GNUPGHOME`. The installer no
  longer grants `systemctl restart reboot-remote-api reboot-remote-web`.
  `tag-signature.ts` stays, tested and unused.
- **The check tells the truth.** `admin/release-channel.ts` is pure (no
  import, no clock, no environment). It compares `version.json` with the
  newest of GitHub's latest release and the release label the signing
  process recorded on the published agent. Unknown is never "up to date",
  and a GitHub behind the panel is `github_behind`, not "no update".
- **Versions apart.** `GET admin/update/versions` (Platform Admin, read
  only) shows the panel (`version.json`), the server installer
  (`install-record.json`, which `install.sh` writes, read strictly), the
  signed Windows installer target and the published agent. The signed
  repository is read only through `UpdateTrustService`, which writes nothing
  (§56).
- **Evidence without keys.** `scripts/release-evidence.mjs` names no key
  directory or key file, signs nothing, imports only `node:child_process`,
  `crypto`, `fs`, `os`, `path` and `url`, and makes no network call. It reads
  the target with git (`git show`, `git archive`), never the working tree,
  and reads no clock, so the same inputs give the same bundle. It verifies a
  published repository from a pinned root, read only. The SBOM is CycloneDX
  1.5 from `pnpm-lock.yaml` and `go.sum`, offline. `release-evidence/` is
  gitignored.
- **The upgrade suite.** `e2e-panel-upgrade.mjs` refuses a database not
  named scratch or test and the production ports, creates and drops only
  `*_test` databases, and names no deploy target, systemd unit or sudo. CI
  fetches the `v0.103.0` tag before `run-e2e.sh`.

Behavioural proof: `e2e-panel-upgrade.mjs` (ports 4651–4652, in
`run-e2e.sh`): v0.103.0's 100 migrations, data, `migrate deploy` to HEAD,
HEAD's API and reads, then `pg_dump`/`pg_restore` into a second database and
the API again. Unit: `unit-release-channel.mjs` (in CI), and
`e2e-signed-release.mjs` verifies go-tuf's published repository with the
evidence script's own verifier. Browser: `e2e-ui.mjs` (`updatesPageUi`).
**No full install and upgrade from v0.103.0 has run on a disposable VM.**

§155 (0.164) is the security review history as evidence
(`docs/SECURITY-AUDIT.md`, roadmap `sec.audit-evidence`,
`sec.credential-release-audit`). Every finding of every review (the first
pass, 0.13.0, 0.18.22, and the 0.30.1 credential release) is one row of an
evidence table. **The history is never deleted**: the passes stay as written,
with dated notes where a statement stopped being true.

- **Every row names evidence or says none.** Evidence is a `§n` that exists
  here, a test file that exists and runs in CI (`ci.yml`, or a `run-e2e.sh`
  loop), or `ci:audit`. `none` needs a roadmap id that exists. `n/a` is only
  for the review's own "not a security issue". The CI column and the stated
  counts must agree with the table. A new finding is a new row in the same
  commit as its fix.
- **The static half of the old findings**, each named by its row:
  - the installer's ProgramData lockdown, before any write;
  - both `returnTo` checks (no other origin, no protocol-relative result, no
    control character);
  - `/download` matched exactly;
  - `ENCRYPTION_KEY` and placeholder secrets refused;
  - every API cookie HttpOnly and Secure in production;
  - trust proxy from `TRUSTED_PROXIES`, loopback by default;
  - recovery codes locked after five failures (not one);
  - installer values through `safeHost` and its siblings, https only;
  - a 12-byte GCM nonce, hashed launcher tokens, no `DELETED` sign-in, claims
    re-read;
  - the logo guard before the interceptor, DTO or `unknown` bodies on public
    routes, Next on loopback, the LAN redirect and ufw.
- **Credential release under audit failure.** Every Legacy path that hands
  out a credential writes its record with `logOrFail` before returning it:
  - the grant, the launcher token and the RustDesk password's three paths;
  - the invitation and Reset access token, and recovery codes (the record
    before MFA is switched on);
  - the enrolment token and the deployment key.

  A failed record withholds the credential and removes what it would have
  redeemed. API keys are 0.161's area (`sec.audit-release-apikey`), and the
  Managed Secure Access tests are 0.162's.
- **Three verification cases stay apart**: endpoint consent, session
  termination and previously disclosed credentials. Each has its own section
  and its own roadmap item, not started, because only a real endpoint or the
  owner's production record can prove it.

Proof: `e2e-credential-release.mjs` (port 4711, 4712–4713 reserved, in
`run-e2e.sh`; a scratch-only trigger refuses each action's audit insert for
the suite's own people), `unit-audit-findings.mjs` (in CI) and
`e2e-security-audit.mjs`'s headers section.
**No real endpoint has verified consent, session termination or the rotation of disclosed passwords.**

§156 (0.165) is the work queue's causes (`docs/technician-guide.md`, roadmap
`ux.queue-*`): Work on next on the dashboard gains seven causes and every row
says who, where, how stale and what to do. Read-only and display only:
nothing here changes a device, a record or a setting.

- **Pure.** `dashboard/queue.ts` imports nothing and reads no clock,
  environment or database. It holds the closed kind list, the ladder
  (`RANK`), priority in words, evidence (`evidenceOf`: never fresh without a
  time, Stale past the window, in words), grouping (`groupQueue`: two or more
  items of one cause at one site are one row with the devices it covers, the
  worst severity, the oldest start and the least current evidence; an owner
  only when shared, else Unassigned) and `scopedHref`.
- **Read-only.** `queue-causes.service.ts` has no create, update, upsert,
  delete, raw SQL, audit or log. `PatchingService.blockedRings` reads the ring
  plans itself, never through `ringJobs`/`ActionsService.load` (which may
  refresh a plan) and never the lazy pause or completion of `detail`.
- **Each cause through its own page's rule, and only for someone who can act.**
  - KEV exposure: the Center's `scope()` (§116), the feed on and fresh, and
    `kevHold` null (a hold is not a row, never "not exposed"); then
    `requestable` (actions:request through a grant, or the business's own
    owner or `actions:request`, or a Platform Admin).
  - Policy drift: `security:configure`, §125's `driftAlertVerdict` (breach
    only, the default grace, a fresh visit), then `configurable`.
  - Exceptions expiring within 14 days: `security:configure`, `configurable`
    for a computer's, `mayWiden` for a group's or the customer's. Never the
    reason.
  - Overdue rotation: Offboarding's `unresolvedRotations({ overdue })`, then
    `computers:edit` on the computer (the group link to Offboarding only for
    an owner or a Platform Admin).
  - Overdue reboot: a restart pending from a current scan and a last boot
    over seven days ago; an unknown boot is never overdue.
  - Stale critical coverage: the Center's `scope()`; a critical control of
    the device's own platform unknown or past its freshness limit.
  - Blocked rings: a deployment whose every computer is visible, managed by
    the caller (`mayManage`'s rule), whose ring gate blocks or which is paused.
  - Approvals from every queue: `PendingApprovalsService.forQueue`, each
    queue through its own read, a signer-decided one only for the requester,
    the business's owner or a Platform Admin. `pending()` still never hands
    out who asked.

  A row someone may see but not act on (a restart without actions:request)
  carries no next step; for the causes above it is not a row at all.
- **Links.** The overview returns its KPI and View all targets as URLs that
  keep the scope (`links`). The target pages (alerts, tasks, sessions, audit,
  exceptions, policies, offboarding) read `businessId` / `customerId` and pass
  it to their own API, which applies its own scope; a link never widens
  anything. No route, DTO or column changed, and there is no migration.

Proof: `e2e-work-queue.mjs` (port 4661, 4662–4663 reserved, in `run-e2e.sh`):
a technician restricted to one computer, a Business Owner and a Platform Admin
each see exactly what they may, nothing of another customer, one row for two
overdue reboots, a KEV hold that is no row, and no write. Unit:
`unit-dashboard-queue.mjs` (in CI); `e2e-dashboard.mjs` and `e2e-ui.mjs`
check the row fields and the links.
**No real fleet has worked from these causes yet.**

§157 (0.166) is accepting an invitation (`docs/access-control.md`
"Accepting an invitation", roadmap `in.invite-accept-flow`). The console's
setup link and 0.161's emailed API-key invitation open `/accept-invite`,
which until 0.166 nothing consumed. The token is a credential: whoever holds
it sets the invited person's first password.

- **At rest, a SHA-256.** Migration 0149 computes each pending invitation's
  hash from its own token, drops the clear column and CHECKs the hash. A link
  sent earlier still works once, until its expiry; nothing reads a clear
  token afterwards. Every create and delete in `businesses.service.ts` names
  `tokenHash: inviteTokenHash(…)`.
- **Pure.** `auth/invite-accept.ts` imports only `node:crypto` and reads no
  clock: the token shape, the hash, the password floor (12–256) and the
  tenant's own minimum, and `inviteDecision`.
- **One conditional consume, nothing read first.** `POST /auth/invite/accept`
  checks the token's shape and the password, and hashes the password, before
  any database call. Its first call is one `UPDATE "Invitation" … WHERE
  "tokenHash" = … AND "acceptedAt" IS NULL AND "expiresAt" > now()
  RETURNING`. No row is one answer, 410 `INVITE_NOT_VALID`. Nothing in the
  auth module reads an Invitation.
- **After it**, in order:
  1. the tenant's minimum (a refusal puts the invitation back, conditional on
     the time it set);
  2. the account and its membership in the invitation's tenant: no account,
     a suspended one, a removed or disabled membership or an archived
     business is a 403 and the invitation stays used;
  3. `USER_INVITE_ACCEPTED` with `logOrFail` (ids and closed values, never
     the email, token or password), whose failure puts the invitation back;
  4. a new or re-added person's password, by one conditional write from
     `INVITED` or `DELETED` to `ACTIVE`.

  An account that already signs in (`ACTIVE`) is never written: the link is
  in the inviter's hands for a console invite.
- **MFA.** Where the tenant requires it and the person has no authenticator,
  the answer sets `invite_enrol`: a 15-minute ticket under its own derived
  secret (`rem0te:invite-enrol:v1`), HttpOnly, SameSite=Strict, path
  `/api/v1/auth/invite`, refused for another purpose or when older than the
  account's revocation point. It opens `mfa/setup` and `mfa/confirm`, which
  enrols through `MfaService` and then signs in (`method: 'invite'`).
- **Public and rate-limited.** Three `@Public` POSTs, each `@RateLimit(10)`,
  with DTO bodies. `/accept-invite` is in the web proxy's
  `PUBLIC_EXACT`. Opening the page posts nothing, and it takes the token out
  of the address bar.

The same release's display fix (`ux.security-center-refusal-flash`):
every page that draws the 403 Refused box decides through
`lib/permission-gate.ts`, so it says *Checking your permissions…* until the
permission read settles.

Proof: `e2e-invite-accept.mjs` (port 4671, an SMTP sink on 4672, 4673
reserved, in `run-e2e.sh`), `unit-invite-accept.mjs` and
`apps/web/scripts/unit-invite-page.mjs` (in CI), and `e2e-ui.mjs`
(`acceptInviteUi`, `centerNoRefusalFlash`).
**No real invited person has accepted an invitation on a real server.**

§158 (0.167) is the technician home (`docs/technician-guide.md`, roadmap
`ux.home-*`): views, a site filter, a compact preview and five rows at
1366 × 768, on 0.165's queue. Display only, and **a view or a site only
narrows**: nothing here widens what anyone may see, and nothing is written.

- **Pure.** `narrowQueue`, `narrowParams` and `DASHBOARD_VIEWS` (`all`,
  `mine`) live in `dashboard/queue.ts`, still import-free (§156). A device row
  stays when its device is in the narrowed set; an approval stays in every
  view (it waits whatever is chosen); a device-less row stays only when it
  names the filtered site.
- **The overview.** `siteId` (an id) and `view` are checked before any read
  (`400 INVALID_REQUEST`). My devices is the caller's own favourites, read
  only through `myDeviceIds` (§96), and both are AND-ed with `baseVisible`
  (visibility AND ACTIVE); alerts are narrowed inside the alert scope. Live
  sessions and activity are never narrowed, and the site list is named only
  through `baseVisible`. The links carry `siteId` / `mine=favorite` where the
  target page reads them (the device list; tasks), and fall back to a device
  list filter where it cannot (critical alerts under My devices).
- **Targets.** `GET /tasks` takes `siteId` and `mine`, AND-ed with
  `endpointVisibilityWhere`. The alert list's `siteId` now also matches an
  alert on a device at that site, inside `alertWhere`, as the dashboard
  counts it. The pages say they are narrowed and offer the way back.
- **The page.** The view and site are in the URL. With what sits above the
  grid measured, `planLayout` gives the bottom tabs only the height that
  leaves Work on next five whole rows (links under 144 px). A row shows
  where, how many, priority (a `StatusBadge` with a word), the reason,
  owner, evidence in words, age and the next step only when the server sent
  one. The preview is built by `previewOf` from what the overview sent and
  makes no request; the selection is a key kept by `keepSelection` only
  while its row is in the queue. Phone rows stack the same facts.

Proof: `e2e-work-queue.mjs` (its 0.167 section: narrowing, refusals, links,
`/tasks`). Unit: `unit-dashboard-queue.mjs` and `unit-dashboard-layout.mjs`
(in CI). Browser: `e2e-ui.mjs` (`dashboardHome`: at 1366 × 768 the scope and
five rows for an administrator, a Business Owner and a restricted
technician, a refresh keeping focus and selection, My devices and the site
filter; phone rows).
**No real technician has worked from these views yet.**

§159 (0.169) is KB holds, the effective patch policy and per-device patch
states (`docs/staged-patching.md`, roadmap `patch.kb-hold`,
`patch.effective-policy`, `patch.device-states`,
`patch.external-exclusion-proof`). **A KB hold is the portal's hold, like a
blackout (§111), never a security boundary**, and nothing is relaxed: the
signer, the signed policy document and the agent know nothing of it.

- **Pure.** `kb-holds/kb-hold.ts` imports only `patching/references`
  (`KB_RE`); `patching/device-state.ts` and `patching/effective-policy.ts`
  import nothing. None reads a clock.
- **Never another business.** A hold names one device, a device group, a site
  or the whole customer. `holdCovers` never crosses a customer and an
  unknown scope covers nothing; 0150's trigger keeps the device, group and
  site in the customer. Another business's target is a 404.
- **One writer.** Only `KbHoldService` writes `PatchKbHold`. Create, in
  order: the parse (KB, reason 3–500, expiry 1–90 days), the customer, the
  target, `refusal` (the MSP; a Business Owner; a technician whose grant
  carries `computers:edit` and `actions:request` over the whole customer, or
  over the one device; a member with both on the one device), the open cap,
  `assertFresh` naming `patching.kbhold` (§62, default `off`),
  `PATCH_KB_HOLD_SET` with `logOrFail` (ids, KB, scope, expiry, `hasReason`;
  never the reason), then the one insert. Ending early never asks. Every end
  (`revoked`, or `expired` from the patch policy sweep) is a conditional
  `updateMany` with `PATCH_KB_HOLD_ENDED` in the same transaction. An expired
  hold already holds nothing, decided from its date.
- **Where it holds.** `createPlan` refuses an update install, after the
  blackout and before the signer is asked: `MANAGED_ELSEWHERE` for a device
  whose last scan names another update manager (posture's `MANAGERS`), then
  `KB_HELD` for a held KB on a held device (the KB from the device's scan,
  then the deployment's record). *Install updates* refuses before it builds a
  deployment. The policy sweep (`PATCH_POLICY_SWEEP`) leaves held KBs out of
  a new deployment (`withoutHeldKbs`: it only ever removes) and held devices
  out of a ring; a held canary stops the ring (`kb_held`). A delivered plan
  runs as signed.
- **Read-only views.** `GET endpoints/:id/effective-patch-policy` is one GET
  on its own controller, `computers:view`, `assertEndpointInScope` before any
  read, and writes nothing: the 0.50 precedence written out (which source won
  and why each lost), the next eligible window from `nextOccurrences` with
  blackouts taken out, the holds and the exclusion. Device states read jobs
  directly, never through `ActionsService.load`; **Verified** only when every
  update is effective (a later scan no longer offers it) or not offered.
- **0150** CHECKs the KB, the reason, the 1–90 day expiry, one target per
  scope and all-or-nothing ending, with one open hold per KB and target. Its
  triggers keep a hold in its business, allow only ending an open hold and
  refuse a delete while the customer exists.

Behavioural proof: `e2e-kb-holds.mjs` (port 4681, 4682–4689 reserved,
`RELEASE_BIN`, no signer, the policy sweep every 2 s, in `run-e2e.sh`). Unit:
`unit-kb-holds.mjs` (in CI). The pilot is `patch.pilot-real-windows` (not
started).
**No KB hold, effective policy or device state has been used against real Windows.**

§160 (0.170) is security policy rollouts in audit mode, the scores named
apart and findings in words (`docs/security-policies.md`,
`docs/security-center.md`; roadmap `sec.policy-rollout`,
`sec.score-names-distinct`, `sec.finding-kinds-words`,
`sec.posix-admin-group-partial`, `sec.posix-av-providers`). **A rollout
changes only what devices are judged against**: nothing reaches a device,
and enforcement stays `sec.enforcement` (owner decision D3). The console and
every rollout answer say enforcement is not available and goes through the
signed approval path when it is built.

- **Pure.** `security-center/policy-rollout.ts` imports only `./policies`
  and reads no clock: the closed lists (0151 CHECKs them in order), the
  diff, the stored prediction, `approvalNeeded`, `approveProblem` and the
  verification verdicts.
- **Nothing outbound.** The service and controller import no action,
  signer, diagnostic, command, remote, mail, webhook or HTTP module, and
  create no command, run or job. There is no mode but audit.
- **Order.** Preview writes nothing. Propose, approve and widen ask
  `security.policy` (§62) after their checks and before the transaction;
  decline and rollback never ask.
- **A second person.** Anything wider than one device (an assignment, any
  pilot, a revision of a widely assigned policy) waits, decided from scopes,
  never a device count. The proposer never approves (`same_person`; 0151's
  decision CHECK), a proposal expires after seven days, and one against an
  older revision is refused.
- **One transaction per move.** Each move's audit row (`SECURITY_POLICY_ROLLOUT_*`,
  plus the ordinary revised, assigned and unassigned rows) is written in the
  same transaction as the write: ids, counts and scopes, never the reason
  or a name. §120's writer check now admits this service, through the same
  inserts and the same conditional end of an assignment.
- **One writer.** Only `SecurityPolicyRolloutsService` writes
  `SecurityPolicyRollout`. 0151's triggers allow only the listed moves, keep
  what was proposed, and refuse a delete while the policy exists.
- **Verification** lists only the devices the reader can see; the rest are
  counted. Nothing is verified while a device waits to be assessed again.
- **Names.** `apps/web/lib/score-names.ts` and the PDF's `SCORE_NAMES` say
  Security Posture and Endpoint Health, never "Device health", which is the
  alert-based report, and that report says it is not the score.
- **Findings in words.** `apps/web/lib/finding-kinds.ts` (pure) draws never
  checked, stale, unknown, excepted, externally managed and partial results
  with their times on the device tab and the Center's findings. The POSIX
  admin counts carry `PARTIAL_ADMIN_COUNT`; `ANTIVIRUS_PROVIDERS` names
  XProtect, ClamAV and Microsoft Defender Antivirus. Neither moves a
  fingerprint.

Behavioural proof: `e2e-security-policy-rollout.mjs` (port 4691, 4692–4699
reserved, in `run-e2e.sh`). Unit: `unit-security-policy-rollout.mjs` and
`apps/web/scripts/unit-finding-kinds.mjs` (in CI).
**No policy rollout has been approved or verified on a real fleet.**

§161 (0.171) is remote support and agent health (`docs/connecting.md`,
`docs/troubleshooting.md`; roadmap `ra.remote-health-facts`,
`ra.connect-stages`, `ra.agent-local-repair`, `ra.session-status-truth`).
Reads and words, nothing that acts: no route sends anything to a computer.

- **Three facts, never one.** `remote-health/facts.ts` imports only
  `common/connectivity` and reads no clock. Agent check-in is
  `HEARTBEAT_STALE_MS` (§49). The relay is a TCP connect from this server to
  hbbs and hbbr. Transport is hbbs's presence answer. Each has its state, time
  and age, and there is no "online" state or field. hbbs not answering, an
  answer over three minutes old, a probe over five, no RustDesk ID and no
  relay host are all **Unknown**, never fine and never "not registered".
- **Evidence it already had.** The stale sweep's own `queryHbbsOnline` answer
  goes to `RemoteHealthService.recordPresence`, called once, from
  `markStaleEndpointsOffline`. It is kept in memory: a restart reads Unknown
  until the next sweep. `Endpoint.hbbsSeenAt` (0152) is history only,
  written only there, by one conditional `updateMany` at most every five
  minutes. The device page also asks hbbs about its one device (reused 15 s).
  The relay probe is reused a minute and runs one at a time. Its test ports
  (`REMOTE_HEALTH_TEST_PORTS`) are read only under `NODE_ENV=test` for a
  relay host of `127.0.0.1`. The module spawns nothing and makes no HTTP
  call.
- **Routes.** `GET endpoints/:id/remote-health` and `GET remote-health/relay`,
  both `computers:view`, no write twin. The device route runs
  `assertEndpointInScope`, then reads through `endpointVisibilityWhere` AND
  the id. The device list adds the two per-device facts to each row, and
  never "Online ·".
- **Repair is text.** `repair.ts` imports nothing. Steps come from facts: the
  agent kind (`runsSignedAgent`), check-in, transport, update trust, a fetched
  migration, a waiting secret and the tray. Every command is from the closed
  `REPAIR_COMMANDS` table, in `docs/troubleshooting.md` word for word, with no
  removal, download, code execution or protection switch. The one
  substitution is the portal host, only through `HOST_RE`. The card copies
  and does nothing else.
- **Connect stages on evidence.** `sessions/connect-timeline.ts` is pure:
  - "Connected" only with `connectionConfirmedAt`, labelled with who saw it;
  - consent is never enforced on Legacy and says so;
  - every timeline lists what Rem0te cannot see.

  The failure and transport reasons are closed lists, parsed exactly
  (`parseReason`), the same in 0152's CHECK and the web's technician list.
  The telemetry DTO refuses any other reason. `transport_reported` is stored
  once per reason, `applied: false`, and moves no state. A technician's reason
  is `BAD_REASON` unless listed and on "failed". What hbbs said at launch is
  a non-state event, from the sweep's answer, never a live query on the
  Connect path.
- **The Connect script's probe** of 21116 and 21117 only warns and reports;
  it never exits or throws.
- **Refusals are attempts.** `GET sessions/attempts` (`support:sessions_view`,
  the device through `assertEndpointInScope`) reads the refusal audit rows
  and writes nothing. They are the caller's own unless they may read
  colleagues' sessions.
- **Truthful counts.** Stats' `active` is agent-confirmed with a signal in
  the last ten minutes. The Sessions tab counts open sessions only. The
  terminal says *Shell started on the device*, never *Connected*.

Proof: `e2e-remote-health.mjs` (port 4701, a loopback hbbs presence
stand-in on 4702 and relay listeners on 4703–4704, 4705–4709 reserved, one
stale sweep, in `run-e2e.sh`). Unit: `unit-remote-health.mjs` (in CI). Browser:
`e2e-ui.mjs` (`remoteHealthUi`, with axe).
**No real RustDesk server, client or endpoint has been used, and no repair step has been run on a real computer.**

§162 (0.172) is template preview, per-device outcomes, effective permissions
and install detection (`docs/approved-actions.md`, `docs/access-control.md`,
`docs/install-detection.md`; roadmap `auto.template-preview`,
`auto.per-device-outcomes`, `rbac.effective-permissions`,
`ai.install-detection`). Everything new is a read, except one switch.

- **A preview is createPlan's own checks, writing nothing.**
  `POST /templates/preview` names an action and devices or a device group (a
  group is expanded by `groupForPolicy` and the membership snapshot, as a
  schedule's run is). `ActionsService.previewPlan` admits each device through
  `admitTarget` and judges it through `assertTargetReady` with `audit` false.
  `createPlan` calls the same function with `audit` true, so the two never
  disagree. A device the reader cannot see is counted, never named. It
  creates no job, asks the signer to sign nothing and writes no audit row.
  The blackout is reported by `heldPlan` (no third `activeFor`).
- **Who may approve is counts.** `GET /internal/v1/approvers/:businessId` on
  the signer returns `approverCounts`: the policy's mode, whether customer
  sign-off is required, and how many enabled approvers (and customer
  approvers) the roster holds, never a person. The capability is
  `approverCounts: 1`; an older signer gives the mode without the counts.
- **A schedule's preview** (`GET automation/schedules/:id/preview`) runs the
  sweep's `notReady` as the schedule's author (`actors.contextFor`) and shows
  only devices the reader can see. Its last run is each target's status,
  counted by §89's `targetTally`. The expected result is `expectedOf`, the
  one catalog reader of rollback and repeat in automation (§89 unchanged).
- **Per-device outcomes.** The job view carries `tally`; the Actions tab
  shows every device of a plan that named several, only through `GET
  actions/:id`, which still needs every target in scope.
- **Effective permissions** (`GET admin/effective-permissions`, `/people`,
  `/matrix`; GETs only). A Platform Admin may look at anyone; a Business
  Owner (not a technician) at their own customer's people; anyone else is
  `403 NOT_ALLOWED`, a machine actor refused. Another customer's person, or
  a Platform Admin asked about by a non-admin, is a 404. The answer rebuilds
  the person with `actors.contextFor` and asks the real rules as them:
  `acl.can`, `assertEndpointInScope` (with the capability for a technician,
  so one grant must carry both), `canReachEndpoint` and the device list's
  `endpointVisibilityWhere` AND `endpointRestrictionWhere`. It reports both
  `allowed` (one grant) and `addressable` (any grant), because a plain
  device read answers the second. `explain.ts` is pure (one import). It
  writes nothing.
- **Install detection is off by default and not AI.** 0153 makes one
  `InstallDetectSetting` row, `false`, refuses deleting it and CHECKs its id.
  Only `InstallDetectService.setEnabled` writes it: Platform Admin, then (to
  switch on) `assertFresh` naming `ai.installdetect` (§62, default `off`),
  then one conditional `updateMany` on the value read and
  `INSTALL_DETECT_CHANGED` in the same transaction. Off never asks.
  `signatures.ts` is pure, closed and versioned (`SIGNATURES_VERSION`): exact
  process names and program names over the newest process snapshot, the
  stored software list and 30 days of software changes. It collects nothing
  new, calls no provider, and runs, removes or blocks nothing; every match is
  a suggestion. Off, the device route reads nothing and the console draws no
  card.

Behavioural proof: `e2e-automation-permissions.mjs` (port 4711, 4712–4719
reserved, in `run-e2e.sh`): previews against a real request, no rows written,
the view against `GET /endpoints/:id` and the device list for every actor,
install detection's switch, step-up, audit and delete trigger. Unit:
`unit-template-preview.mjs`, `unit-effective-permissions.mjs` (the view
against `CapabilitiesGuard` and `assertEndpointInScope` over a matrix of
actors) and `unit-install-detect.mjs` (in CI). Browser: `e2e-ui.mjs`
(`effectivePermissionsUi`, `installDetectUi`). The schedule preview needs a
signer to make a schedule and is covered by the invariant only.
**No preview, permissions view or install observation has been used on a real fleet.**

§163 (0.173) is ClientSt0r integration and shared UX
(`docs/integration-clientst0r.md`, `docs/ux/CLIENTST0R_HANDOFF.md`,
`INTEGRATION_COORDINATION.md` §12; roadmap `cs.ticket-subject-links`,
`cs.shared-ux-alignment`, `cs.contract-verification`). Nothing in it sends
anything to a PSA or a peer, and the protocol is unchanged: what would
change it is a proposal (P18) first.

- **Ticket links carry ids and a time.** `psa/subject-links.ts` imports
  nothing and reads no clock. A link joins a ticket this computer already has
  (a `PsaTicket`, or an `IntegrationRequest` that reached it over revision 3)
  to a finding, named by the computer id and the catalog control id (§122's
  and §124's stable pair), or to the computer's connectivity. It keeps the
  observed status and the time it was checked. `FINDING_STATES` is
  `CONTROL_STATUSES` and `DEVICE_STATES` is connectivity's three, in order,
  and 0154 CHECKs the same. No column holds evidence, a basis, a
  fingerprint, a title, a reference or an address.
- **Freshness is decided on every read**: current, changed, stale (past the
  control's freshness limit is *unknown now*, never still failing and never
  fixed) or gone.
- **One writer.** Only `TicketSubjectLinksService` writes `TicketSubjectLink`.
  Linking, in order: scope (`computers:view`), the strict body, `tickets:create`,
  the ticket on this computer (`TICKET_NOT_FOUND`), the finding
  (`FINDING_NOT_FOUND`), an open identical link (returned as it is), then
  `TICKET_SUBJECT_LINKED` with `logOrFail` (ids and closed values), then the one
  create. A racer that loses the unique index gets the winner. Ending is one
  conditional `updateMany` from `unlinkedAt` null with
  `TICKET_SUBJECT_UNLINKED` in the same transaction. There is no step-up and no
  containment check, because a link sends nothing and changes no device.
- **0154's triggers** keep the ticket on the row's own computer and the row
  in its business, let a link only end (once), and drop a computer's links
  when it changes business.
- **Standalone.** The Security tab's card is drawn only when the device has a
  ticket or a link. The Integrations page draws one health badge per
  connection, from the capabilities answer's own read time (`checkedAt`, from
  `CapabilityCache`'s `at`). An answer over ten minutes old, or with no time,
  is *Status unknown*, never Connected. Unreachable is *Offline*, never
  *Disconnected* (CX-5).
- **The contract, verified against the reference peer.** `e2e-integration.mjs`
  has five sections:
  - identity mapping: a revoked organization or technician mapping refuses;
  - duplicate delivery and retries: every re-push of an `event_id` is
    byte-identical;
  - resync after a receiver outage: what is pulled equals what is pushed;
  - revocation of a peer key: removing it and restarting refuses, restoring
    it works.

  A real ClientSt0r is `cs.contract-live-peer`, not started.

Behavioural proof: `e2e-ticket-subject-links.mjs` (port 4723, 4724 reserved,
in `run-e2e.sh`) and `e2e-integration.mjs`. Unit:
`unit-ticket-subject-links.mjs`, `unit-integration-status.mjs`,
`apps/web/scripts/unit-integrations-overview.mjs` and
`apps/web/scripts/unit-nav-model.mjs` (the deep links other applications use),
all in CI.
**No real ClientSt0r has been run against this release, and no real ticket has been linked.**

§164 (0.174) is report workflows and the first customer (`docs/reports.md`,
`docs/setup.md`; roadmap `rep.saved-filters`, `rep.drilldowns`,
`rep.delivery-diagnostics`, `onb.first-customer`). Display and records only:
**a saved filter only fills a form, a drill only narrows the device list to
what a figure counts, and diagnostics only read.** Nothing changes on a
device and nothing is sent.

- **Pure.** `reports/saved-filters.ts`, `reports/delivery-diagnostics.ts` and
  `reports/drilldowns.ts` import nothing and read no clock.
  `apps/web/lib/report-drilldowns.ts` is a byte-identical copy.
- **A drill is the report's own rule.** `drill` (and `drillDays`, only with
  `agent.silent`, one of the report's windows) is parsed by `parseListQuery`
  and never by `parseListFilters`, so no saved view, rule group or stored
  filter holds one; an unknown value is a 400. `EndpointListService.ids`
  resolves it only through `fleet-sql.ts` `drillIds`: the list's own
  candidates (the caller's visibility, the link's customer and site, any
  other filter) AND ACTIVE, classified by the reports' own `classified` CTE,
  the drill a bound parameter. The figure and its list agree for whoever
  opens both. Endpoint health, alert frequency, offline time and software
  have no drill (`rep.drilldowns-health`, planned): health counts alerts
  under the reader's alert grants, which the list cannot apply.
- **Saved filters.** `SavedReportFilter` (0155) is written only by
  `SavedFiltersService`. In order: the report's own capability
  (`SAVED_FILTER_CAPABILITY`), the fields, the customer (`resolveScope`), who
  may share (a Platform Admin, or that customer's own Business Owner, never
  through a technician assignment), then every value through the report's own
  parser (`parseReportQuery`, `parseFindingsQuery`), a site only of the
  filter's customer, the caps (50 a person, 100 shared a customer) and one
  name per report. A personal filter is its owner's; another person's or
  another customer's is a 404. It grants nothing, so no fresh sign-in is
  asked. Creating and deleting are audited as `SAVED_REPORT_FILTER_CHANGED`
  with ids, the report, the scope and the keys, never the name. 0155 CHECKs
  each report's keys word for word, the scope, a shared filter's customer and
  the name, and a trigger keeps a filter in its customer's tenant.
- **Delivery diagnostics.** `GET /reports/schedules/:id/deliveries` writes
  and sends nothing. Each run is one closed code (`DELIVERY_CODES`), with the
  export's own code kept (`EXPORT_TOO_LARGE`); `told` is a notice, never a
  delivery; the current and next periods say whether they are claimed. A
  Platform Admin, or someone who may own the schedule (`mayOwn`), sees the
  masked addresses; anyone else in that customer with the report's own
  capability, never through a technician assignment, sees outcomes by
  position and counts. Anything else is a 404.
- **The first customer.** The checklist adds `signed_agent`
  (`runsSignedAgent`'s rule as a where), `first_alert` (an enabled monitor
  applying to the customer, counted only for a reader who may see alerts or
  configure monitoring; done when monitoring applies, whether or not an
  alert has fired) and `pilot_patch` (optional; a policy in force or a
  company-wide policy is done, one awaiting approval is `waiting`, counted
  only for a Platform Admin or the Business Owner, who see every device). An
  enrolment token is a way in. Unknown is never done. 0155 re-makes 0109's
  CHECK with the three optional steps.

Proof: `e2e-report-workflows.mjs` (port 4731, 4732–4739 reserved, in
`run-e2e.sh`: every drill against its figure for an administrator, an
owner and a Business User at three scopes) and `e2e-onboarding.mjs`. Unit:
`unit-report-workflows.mjs` and `unit-onboarding.mjs` (in CI). Browser:
`e2e-ui.mjs` (a figure's drill, Save filter, a schedule's Deliveries, nine
onboarding steps). Scale: `bench-console.mjs` at 10,000 and 25,000 devices,
in `docs/server-sizing.md`.
**No saved filter, drill-down or delivery diagnosis has been used by a real customer yet.**

§165 (0.175) is the device read rule (`docs/access-control.md`; roadmap
`rbac.split-grant-device-read`). **A device opens by id exactly where the
device list shows it.** Before 0.175, `GET /endpoints/:id` asked
`assertEndpointInScope` with no capability, so a technician whose only grant
on a computer carried `computers:connect` (with `computers:view` on another
grant) got the device page while the list hid it. Writes are unchanged.

- **Display reads ask for View devices through the grant on the device**:
  `findOne`, `endpointPatches`, `endpointSoftware`, the Actions tab's `list`
  and `approvalModeFor`, `install-detect.forDevice`, the access review,
  `diagnostics.run`, notes by device, the Services and Processes overview,
  the restart window read (`forComputer`) and the patch policy read
  (`series.effective`). The last two default to `computers:view`; the writes
  that answer with them pass `computers:edit`, which they already asked for.
  Every other per-device read already asked for `computers:view`.
- **Connect is unchanged.** `authorizeConnect` has always reached a
  technician's computer through a View devices grant (`canReachEndpoint`
  with `computers:view`, then the launch policy), so a connect-only grant
  never connected, and still does not.
- **Effective permissions** answers the device page by the same rule and
  Remote connect by Connect's: a capability allowed on a computer the page
  does not open for is `assignment_no_view`, and a technician's counts agree
  with the per-device answers.

Proof: `e2e-device-read.mjs` (port 4751, 4752–4753 reserved, in
`run-e2e.sh`: 29 display reads 404 on the connect-only device and open on the
view one; for six roles and four devices the page opens exactly when both
lists show the computer; the edit write still succeeds). Unit:
`unit-effective-permissions.mjs` (in CI) and `e2e-automation-permissions.mjs`.
**No technician with split grants has used this on a real fleet.**

§166 (0.176) is route access, deny by default (`docs/access-control.md`,
`docs/route-inventory.json`; roadmap `sec.permissions-guard-deny-default`,
`sec.route-inventory`, `sec.audit-release-apikey`). Until 0.176
PermissionsGuard allowed any route with no `@RequirePermissions`. **Every
route now declares how it is authorized, or it is refused.**

- **Five forms, one rule.** `common/route-access.ts` is pure (no import):
  `@RequirePermissions` naming one, `@Public`, `@RequireCapability` naming
  one, PlatformAdminGuard on the handler or class, or
  `@AuthorizedInHandler(kind)` (`service`, `platform-admin`, `own-account`,
  `signed-in`). `route-access-facts.ts` reads the metadata, handler over
  class, and recognises guards by identity, never by name.
- **The two trust-me decorators are reviewed.** `@AuthorizedInHandler`
  counts only on `IN_HANDLER_ROUTES`, under the same kind. `@Public` counts
  only under the real ApiKeyAuthGuard (`api-key`, §152) or
  IntegrationAuthGuard (`peer-signature`), or on `PUBLIC_ROUTES` with how
  it authenticates itself (`device`, `token`, `signature`, `sign-in`,
  `anonymous`); the list never names a guarded kind. Both lists are frozen
  and keyed by controller and handler, with a reason per controller; a new
  entry in the same commit as the route is the review. Only the two
  decorators set their metadata.
- **Refused three ways.** PermissionsGuard throws `403
  ROUTE_ACCESS_UNDECLARED` before anything else, even for a Platform Admin;
  `RouteAccessInventory` walks Nest's controller table at bootstrap and the
  API refuses to start with an undeclared route or a stale list entry; and
  `scripts/gen-route-inventory.mjs --check` (CI) fails on either.
- **The inventory** (`docs/route-inventory.json`, generated from `dist`)
  lists every route: method and paths, guards, principal, access form with
  its permissions, capabilities, kind or public kind, API-key scopes,
  tenant boundary and where object-level authorization happens. Step-up
  keys and signed approval were found statically, two calls deep, and said
  so: an empty list was not evidence of none (§62's `SITE_KEYS` is exact).
  From 0.203 those columns, and object scope, are each route's own
  declarations, checked against the code (§196).
  A route reviewed as `platform-admin` must show `assertPlatformAdmin` or
  `isPlatformAdmin` within those two calls, or the generator refuses.
- **Nothing lost access.** Every route that passed in 0.175 passes, by the
  route's own check; the marker changes no behaviour.
- **API keys** are withheld when `API_KEY_CREATED` cannot be written
  (`logOrFail`, the row removed; §155 CR-12).

Proof: `e2e-route-access.mjs` (port 4771, 4772 for patched copies of
`dist`, 4773–4779 reserved, in `run-e2e.sh`: the real API starts with every
route declared; every GET route answers a Platform Admin, a Business Owner
and a Business User with something other than `ROUTE_ACCESS_UNDECLARED`,
and nobody with 401 unless it is public; builds with a marker removed, a
wrong kind or an unreviewed `@Public` exit before listening). Unit:
`unit-route-access.mjs` (in CI) and `e2e-credential-release.mjs` for the
API key. **No route has been refused for want of a declaration on a real server.**

§167 (0.177) is release operations (`docs/updates.md`, `docs/releases.md`,
`docs/architecture.md`; roadmap `ops.installer-prod-manifest`,
`ops.unused-ioredis`, `ops.next-middleware-proxy`, `ops.agent-govulncheck`).
Nothing on a device changes.

- **The installer installs what npm resolved.** `install.sh` generates the
  API's production manifest with `scripts/make-prod-manifest.mjs` (what
  `pnpm deploy:manifest` runs) into a `mktemp -d`, and runs `npm install
  --omit=dev --package-lock-only` there, with `|| error`, **before anything
  under `${INSTALL_DIR}` is written**. It then copies that manifest and its
  lockfile to the target and runs `npm install --omit=dev`, whose exit code
  is checked. `apps/api/package.json` is never copied, no npm exit code is
  hidden behind a pipe, and nothing installs prisma separately (the manifest
  pins the CLI to `@prisma/client`'s range).
- **ioredis is gone.** No API source imports `ioredis` or `redis`; the
  dependency is out of `apps/api/package.json` and the lockfile. That is a
  production dependency change: regenerate the target's manifest and run
  `npm install --omit=dev` there. The Redis server itself is
  `ops.unused-redis-server`.
- **The console's one gate is `apps/web/proxy.ts`**, Next 16's `proxy`
  convention, exporting `proxy()` with no `runtime`. No `middleware.ts`
  remains. The public lists and the decision are unchanged, and §155's and
  §157's checks read `proxy.ts`. The matcher is the same string: it still
  leaves `api/` and `assist/` to the rewrites, because a matched body is cut
  at 10 MB (§44, §55). Next 16's rewrite also forwards a body through the
  same 10 MB clone, matched or not; that is `ops.next-rewrite-body-limit`,
  not the proxy's, and 0.190 fixed it in Caddy (§180).
- **govulncheck runs on the agent.** CI's required `audit` job runs a pinned
  govulncheck over `tools/windows-installer` for `GOOS` windows, linux and
  darwin, fails on a reachable vulnerability and uploads the three reports.
  `release-evidence.mjs --govulncheck` copies them into the bundle, believes
  only govulncheck's own summary lines (anything else is `unrecognised`,
  never a pass) and exits 1 on anything but `none`.

Unit: `unit-release-ops.mjs` (in CI; it runs `install.sh`'s manifest block as
written, so it needs npm and the registry). Browser: `e2e-ui.mjs` signs in
through the proxy. **install.sh has not been run on a real host with this change.**

§168 (0.178) is the tenant's password rule and enrolling an authenticator
at sign-in (`docs/access-control.md`, "Password rules" and "Requiring
multi-factor"; roadmap `sec.tenant-password-policy`,
`sec.mfa-enrol-at-sign-in`). Before 0.178 the tenant's mixed-case and
special-character settings were saved and enforced nowhere, and a person in
an MFA-required tenant with no authenticator was sent to `/mfa` for a code
they could not have.

- **One rule.** `auth/password-policy.ts` is pure (no import, no clock) with
  a byte-identical web copy, `apps/web/lib/password-policy.ts`. The floor is
  12–256 characters whatever a tenant says, and a tenant minimum is clamped
  to it. Only `true` asks for mixed case or a special character. A password
  is refused (`400 PASSWORD_POLICY` and the rule in words), never trimmed.
- **Every path that sets a password asks it first, in the same function:**
  `changePassword` and `register` (`auth.service.ts`), an admin's
  `resetPassword` (`users.service.ts`) and accepting an invitation that sets a
  password (the invitation's tenant, after the consume and before the record,
  putting the invitation back on a refusal; an existing account sets none). Those are the only hashes of a chosen password. The recovery CLI
  sets none. No DTO keeps its own minimum. Whose rule comes from
  `password-policy-read.ts`: a member's tenants (the strictest), anyone else
  the first active tenant. Existing passwords keep working.
- **The seed** checks a supplied first administrator's password against the
  floor, and generates one with every class from `randomInt`.
- **Enrolment, never a session.** `enrolmentAtSignIn` (`mfa-enrolment.ts`,
  pure) enrols only when the tenant requires MFA, the account has no
  authenticator and the sign-in passed no second factor. A break-glass
  account is refused (`MFA_ENROLMENT_REFUSED`). The token is signed under its
  own derived key (`rem0te:mfa-enrol:v1`), carries `partial: true` (which
  `JwtStrategy` refuses) and no role or capability, lives ten minutes, and
  travels only in the HttpOnly `partial_token` cookie; the login answer
  carries none. `/auth/mfa/verify` verifies only under the pre-MFA key.
- **Three public routes**, each `@RateLimit(10)`: `GET /auth/mfa/enrol`,
  `POST /auth/mfa/enrol/setup` and `/confirm` (a six-character code). Every
  call re-reads the account: active, not revoked since the token, not
  break-glass, not locked out. Setup is for the token's own account.
- **Only a verified first code signs in.** Confirm re-checks the sign-in
  rule (single sign-on required), counts a wrong code towards the account's
  lockout, and issues the session only after `confirmTotpEnrollment`.
  That claims the code's step by one conditional write (still off, the
  secret the code was checked against, an unused step), then writes
  `MFA_ENROLLED` (`via: sign-in`) with `logOrFail`, then turns it on only for
  that step. A lost race makes no record, recovery codes or session.
- **Trust on first use.** Whoever has the password of an account with no
  authenticator can enrol one, as with the invitation's enrolment; the
  documentation says so.

Proof: `e2e-mfa-enrol.mjs` (port 4531, 4532–4539 reserved, in
`run-e2e.sh`). Unit: `unit-password-mfa-policy.mjs` (in CI). Browser:
`e2e-ui.mjs` (`mfaEnrolUi`).
**No real person has enrolled an authenticator at sign-in on a real server.**

§169 (0.179) is the console's large-fleet reads (`docs/server-sizing.md`;
roadmap `perf.fleet-list-large`, `perf.dashboard-large`,
`perf.reports-large`, `perf.refusal-cost`). **Speed only: who sees what, and
every figure, is unchanged.**

- **Refused before the read.** An export with one row per visible device
  (`ONE_ROW_PER_DEVICE`: patch compliance, agent coverage, warranty, endpoint
  health) is refused on an `endpoint.count` under `devicesWhere`, first.
  Alert frequency and offline time count under their read's own where
  (`alertsWhere` AND the period, or AND `OFFLINE`) before reading; the alert
  frequency export counts once, over the report's cap as the report, over
  the export's as the export. The codes and messages are the old ones,
  defined once, and every check after the read stays. Nothing is audited for
  a refusal.
- **The device list** chooses its page first (`pageOf`: the ids and the
  total, by the same `derivedConds`, `derivedJoins` and `orderSql` over the
  same phase-one ids), then reads those rows whole (`rowsOf`, in that
  order). Its export refuses on the page's ids before a row is read whole.
- **One statement each** for the overview (`overviewCounts`), agent coverage
  (`agentCoverageFigures`) and device health (`healthCounts`), each
  classifying the computers once (`MATERIALIZED`). §142's call-site counts
  are exact.
- **The map** counts every visible computer and reads only those with an
  address, through the same visibility where; it reads customer names only
  for the computers it locates.
- **0162 indexes `MonitorAlert.parentId`** (`perf.alert-delete-cost`): an
  index only. Without it every deleted alert scanned the table for its
  children (`ON DELETE SET NULL`), which is what deleting a customer and the
  retention sweep do.

Proof: `e2e-fleet-large.mjs` (port 4541, 4542–4549 reserved, in
`run-e2e.sh`: for an admin, an owner and a restricted technician, every sort
both ways, the derived filters and several pages equal 0.178's single
statement built from the service's own pieces; a business of 10,001
computers and 50,001 alerts refused with the old codes and nothing
exported) and `e2e-fleet-aggregates.mjs` (the figures against 0.149's
reference). Unit: `unit-fleet-large.mjs` (in CI). Benchmark:
`bench-console.mjs` at 25,000 devices, every answer snapshotted and compared
(`BENCH_SNAPSHOT`). **None of it has been measured on a real fleet.**

0.197.4 adds two reads to the overview, still speed only. The work queue's
stale-coverage cause chooses the Security Center's computers through Prisma
(ids only, `sec` unchanged), then reads their critical findings, with the
device columns it uses, through `fleet-sql.ts`'s tenth reader,
`criticalFindings`. It is the one function `queue-causes.service.ts` may
import from there, and §156 still keeps raw SQL out of that file. The site
filter's list is a `groupBy` in the database instead of Prisma's in-memory
`distinct`. The finding-tables writer check exempts `fleet-sql.ts` by name,
because §142 refuses any write in it.

0.199 is speed only again (`perf.dashboard-large`, `perf.reports-large`). The
offline time report chooses its OFFLINE alerts through Prisma, ids only,
under the same where (alertsWhere AND OFFLINE AND the period), after the
same count and with the same cap, and reads what it uses of them, per
computer, through `fleet-sql.ts`'s eleventh reader, `offlineAlertsByDevice`.
§142 counts eleven statements and checks that the report hands that reader
only those ids, after the count and the cap. The offline drills check the
episodes' computers against devicesWhere as before (`inReport`); the
coverage's computers are not read a second time, because `offlineCoverage`
reads them under devicesWhere itself, and §172 checks both halves. Coverage
decides each distinct customer, site and group case once (`kindApplies`,
proved equal to `effectiveRules` on random rule sets in
`unit-fleet-large.mjs`). The overview's figures are one pass, and
`criticalFindings` returns the same findings grouped by computer; who sees
what is unchanged.

0.299 is speed only again (`perf.alert-frequency-sql`). The alert frequency
report chooses its alerts through Prisma, ids only, under the same where
(alertsWhere AND the period), after the same count and with the same cap
(`alertIds`), and counts them through `fleet-sql.ts`'s fourteenth reader,
`alertFrequencyFigures`: one statement over those ids, joined by id to the
customer, site and computer they name, grouped by the report's own key
strings. §142 counts fourteen statements and checks that the report hands
that reader only those ids, after the count and the cap, and that the
in-memory report (`alertFrequencyInMemory`, the code until 0.299) stays
callable: it is the reference `e2e-alert-frequency-sql.mjs` (run-e2e.sh)
compares the answer with as JSON text, and the report hands back to it when
the times to resolve are too large to add exactly in JavaScript. The
drills still pass `inReport` (devicesWhere); the CSV export and the alert
drill-down still read the rows. Who sees what is unchanged.

§170 (0.180) is every macOS and Linux administrator, counted
(`docs/security-findings.md`; roadmap `sec.posix-admin-group-complete`).
§137's counts take in every source, still as a count and never a name, and
the read-only agents still change nothing (§24, §32, §119). §119's exact
command lists widen with it.

- **Linux.** The count is the sudo and wheel groups' members, accounts whose
  primary group is one of them, and everyone a sudoers line lets run `ALL`:
  a user, a `%group`, `#uid`, `%#gid` and a `User_Alias`, each once; `ALL`
  as the user is more than ten. The sudoers files are `/etc/sudoers`,
  `/etc/sudoers.d` (sudo's own name rule) and what they `@include`, one
  level. All are under `$SEC_ROOT`, at most 64 files and 16 includes, read
  only by `sudoers_lines` (one awk). getent runs in exactly two forms, both
  through `sec_bounded`: the groups (sudo, wheel and those a grant names,
  by a closed charset), and `passwd`. Every name stays in `$TMPD`.
- **macOS.** The count is the admin group's direct members, local accounts
  whose primary group is admin's, and the members of every nested group.
  Nested groups are followed by GUID through the search path, at most four
  levels and 32 groups, with filename expansion off while the list is
  split. dscl runs in exactly four read forms.
- **Whether every source was read.** Each agent prints exactly
  `adminCount` and `adminSources` (`all`, `partial`, `unreadable`: a closed
  list in `posix-facts.ts`, the same on both platforms). `unreadable` is a
  sudoers file the agent could not read. `partial` is something named that
  could not be followed: a netgroup, a non-Unix or quoted group, a nested
  include, a directory group not found or listed only by GUID, the account
  list.
- **A floor is never a pass.** A count whose `adminSources` is not `all`,
  or is absent (an agent before 0.180), fails above the threshold and is
  otherwise unknown. The basis carries `adminSources` only when it was
  sent, so an older agent's fingerprint is unchanged.
- **The label is per reading.** `partialNote` reads the stored basis: none
  for `all`, else the reason. The basis is in no view or export, and a
  report line's title no longer says "partial count".

Behavioural proof: `e2e-linux-agent.mjs` and `e2e-macos-agent.mjs` (both
in `run-e2e.sh`). Unit: `unit-security-posix.mjs` (in CI; the generated
blocks run under sh against stub `getent`, `dscl` and sudoers trees) and
`unit-security-policy-rollout.mjs`.
**None of it has run on a real Mac or a real Linux host.**

§172 (0.182) is drill-downs for the other four device reports and a blocked
pilot ring proved end to end (`docs/reports.md`, `docs/technician-guide.md`;
roadmap `rep.drilldowns-health`, `rep.drilldowns`, `ux.queue-ring-gate-e2e`).
Display only: a drill is a link's parameter, and nothing is written.

- **The report decides, as the caller.** A `health.*`, `alerts.*`,
  `offline.*` or `software.*` drill is resolved by `ReportsService.drillSet`
  with the link's customer, site and window, and the list keeps only its own
  candidates (visible AND ACTIVE) that are in that set. 0.174's drills stay
  fleet-sql's `drillIds`. Neither side widens the other.
- **Health** reads `healthInputs` (devicesWhere, and the reader's own alert
  scope) and `healthDrillIds` over the report's own `health` CTE, the drill a
  bound parameter. Without *View alerts* no device is healthy, on the report
  and the list alike.
- **Alerts and offline** assert *View alerts* first, as their report routes
  do, and keep their sets inside `devicesWhere` (`inReport`). The reports'
  `drills` counts come from the same sets.
- **The list never imports the reports service at run time.** It asks for it
  by `DRILL_SET_TOKEN`; a static import closes a cycle through monitoring.
- **`drillEntry`** is an id, with a software drill only, and parsed only by
  `parseListQuery`, so no view or rule holds one.

Proof: `e2e-report-drilldowns-health.mjs` (port 4571, 4572–4574 reserved, in
`run-e2e.sh`): every figure against its link for a Platform Admin, an owner,
a Business User, a technician and a reader without alerts, and the sets
against the fixtures. `e2e-queue-ring-gate.mjs` (port 4575, in `run-e2e.sh`):
four blocked pilots are rows in the gate's own words, five others are not,
and reading the queue pauses nothing. Unit: `unit-report-drilldowns-health.mjs`
(in CI); browser: `e2e-ui.mjs` opens a health drill.
**No drill-down or blocked pilot ring has been used on a real fleet.**

§173 (0.183) is the security review of 2026-12-10 (`docs/SECURITY-AUDIT.md`;
roadmap `sec.audit-0183-*`). **A Business Owner can no longer take over an
account**, and the authorization and outbound findings are fixed. (The
integrator renumbers this section with 0.176–0.182's.)

- **Attaching.** `createMember` attaches an existing account only when a
  Platform Admin asks (`mayAttachExisting`). An owner adding an email that
  already has an account gets `409 ACCOUNT_EXISTS`; a new email is invited as
  before.
- **Managing.** `assertMayManage` is async. It keeps the role rules
  (`assertMayManageLevel`), then refuses, unless the caller is a Platform
  Admin or the person themselves, any account holding authority outside the
  caller's customer: `outsideAuthority` counts Platform Admin, platform
  permissions, a technician assignment in **any** state, a technician group
  and another membership (`403 PERSON_HAS_OUTSIDE_AUTHORITY`). Always on; no
  setting relaxes it. Every call in `users.service.ts` and
  `businesses.service.ts` awaits it. There is no database trigger: the rule
  depends on who asks.
- **Confirming.** Resetting another person's password, two-factor or access,
  or changing their email, names `permissions.change` (§62, default `off`).
- **Offboarding** reaches a non-member only through an active, approved,
  unexpired direct assignment (`assertMayManageLevel` for a member: it only
  takes access away). It suspends the account only when it is the
  customer's own member holding nothing elsewhere.
- **Reads.** The customer page's and the site page's computers go through
  `endpointVisibilityWhere` (the customer page with an explicit select).
  Notes go through `readableWhere`: the computer, the session's computer and
  `noteVisibilityWhere` (customer-visible, one's own, or by the customer's
  own members); a note is written with `computers:edit` on its computer.
  Session history, the support-request queue, the diagnostics catalog, AI
  alert explanations and PSA subject links ask their capability through the
  grant on the device. Automation schedules need `computers:view`; the
  detail names only visible computers and counts the rest (`hidden`,
  `targetsHidden`). A maintenance exception names only visible devices,
  answered as an unknown id.
- **Lockouts.** The TOTP and recovery-code counts live in `MfaLockout`
  (0156), one atomic upsert per failure, so a restart resets nothing.
- **Tokens.** `FOREIGN_SESSION_CLAIMS` includes `type` and `purpose`, and
  configuration refuses `LAUNCHER_TOKEN_SECRET` equal to `JWT_SECRET`: **the
  API will not start** with them equal. Check `api.env` before deploying.
- **Outbound.** Alert webhooks (monitoring, security alerts) go only through
  `common/alert-webhook.ts`: https by `safePost`, plain http only to loopback
  and only for Platform Admin destinations (the global policy, security
  alerts). `classifyAddress` judges 6to4 by its IPv4 (never public) and
  refuses Teredo, `fec0::/10`, `100::/64`, SIIT `::ffff:0:a.b.c.d` (judged as
  IPv4) and `192.88.99.0/24`. The JWKS read and the public-address check use
  `common/read-capped.ts`.

Behavioural proof: `e2e-security-audit-0183.mjs` (port 4581, 4582–4589
reserved, in `run-e2e.sh`; it restarts its API to prove the lockout). Unit:
`unit-security-audit-0183.mjs` (in CI; loopback servers only).
**None of it has been used on a real fleet.**

§174 (0.184) is four security fixes in the Windows agent
(`docs/SECURITY-AUDIT.md`, `docs/file-transfer.md`,
`docs/software-deployment.md`, `docs/approved-actions.md`; roadmap
`agent.state-dir-ownership`, `agent.tuf-local-root`,
`agent.files-handle-placement`, `agent.software-verified-bytes`,
`agent.remove-uninstaller-guard`). The portal is unchanged. Publish the agent
(`sudo rem0te-signed-publish`) before relying on any of it.

- **H1, state directories.** `internal/fsguard` is pure (`strings` only) and
  compares SIDs. `SecureDir` refuses a link, creates a missing directory with
  the protected SYSTEM + Administrators descriptor, and leaves one that is
  already `Locked` alone. Otherwise it reclaims it: every entry is opened as
  itself (`FILE_FLAG_OPEN_REPARSE_POINT`), set by handle with
  `SetKernelObjectSecurity` (no propagation through a planted junction), and
  a reparse point is never entered. Anything a non-administrator owns, or
  everything in a directory a non-administrator owned, is removed, and the
  directory is read back `Locked`. A state directory owned by an
  unrecognised SID is emptied, `heartbeat.dat` included, so such a computer
  enrols again.
- **H1, the local root.** `chooseRoot` trusts `tuf\metadata\root.json` only
  when it verifies forward from the embedded root by go-tuf's root-update
  rule (`nextRoot`: version N+1, signed by N's keys and its own), each step
  from the kept history, the file itself or the mirror. Anything else starts
  from the embedded root.
- **H2, uploads.** The folder is held by handle, the temporary file made in it
  by `NtCreateFile` (`FILE_CREATE`, share mode 0, the SYSTEM +
  Administrators DACL), the deciding SHA-256 read through that handle, and the
  file renamed by handle into the held folder, replacing only on overwrite
  (§88).
- **M2, software.** The install reads only the manifest the agent verified,
  hashed again just before (`manifest_changed`), and winget refuses an
  installer that is not its pinned hash (`hash_mismatch`, nothing run).
  If `LocalManifestFiles` cannot be turned on the install fails; it never falls back to `--id`
  (§40).
- **L2, removal.** `removalFor` is `removalForm`, then `guardUninstaller`:
  msiexec is not asked about; any other uninstaller is checked through
  `ProgramRegistry.Exposure` (`fsguard.Exposed` over the file and every
  folder to the drive root; unreadable is exposed) and refused as
  `uninstaller_not_protected` (§59).

Unit: the Go tests in CI (`internal/fsguard`, `internal/trust`,
`internal/remote/files_held_test.go`, `internal/action`). Behavioural:
`e2e-software-deploy.mjs` (an installer swapped upstream refused). Lab:
`TestLabSecureDir`, `TestLabUninstallerGuard` and `TestLabFilesHeldFolder`,
written for `lab-windows.yml`; no run of them has been recorded.
**None of it has run on real Windows.**

§175 (0.185) is the portal and host-deployment review of 2026-12-10
(`docs/server-security.md`, `docs/SECURITY-AUDIT.md`; roadmap
`sec.host-helper-sandbox`, `ra.tray-user-keys`, `dm.pool-limits`,
`ra.support-intake-business-match`, `ra.quick-connect-platform-list`,
`in.mtls-site-marker`, `dm.apple-attested-identity`,
`sec.input-hardening-0185`). It reverses §4b and §84's "sudoers lines":

- **No sudo; the API keeps its sandbox.** `NoNewPrivileges` stops sudo
  gaining root, so the shipped unit made every host feature fail and a
  working install ran unsandboxed. Root work is now one request to
  `deploy/sbin/rem0te-hostd` over `/run/rem0te-hostd.sock`
  (`rem0te-hostd.socket`, `root:reboot` 0660, `Accept=yes`, one root
  instance per connection). The helper takes one JSON line, exactly
  `{op, args}`, looks the operation up in a closed `Map` of eight (`f2b`,
  `fail2ban.install|enable|start`, `apt.update|upgrade`,
  `rustdesk-server.upgrade|restart`), checks every argument whole, spawns
  argv with no shell and a fixed environment, journals every request and
  refuses to run as anyone but root. Each operation is the old sudoers line
  word for word; `HOSTD_OPS` in `host-runner.ts` is the same list in order.
  `host-runner.ts` is still the one exec and IPC site; nothing in
  `apps/api/src` names sudo. `install.sh` installs the helper root-owned,
  enables the socket and deletes `/etc/sudoers.d/reboot-remote`.
- **The sandbox is checked.** `API_UNIT_SANDBOX` is the shipped unit's seven
  sandbox properties. `host.api_sandbox` (high, never acceptable) fails on any
  difference from `systemctl show` and is unknown with no answer, never a pass.
- **Per-user tray keys.** `TrayUserKey` (0163: account 1–64 characters, key
  id and SHA-256 only, unique per computer and account, cascading) is minted
  only by `/tray/pair` with a `localUser`, at most 200 a computer. A per-user
  key's account is the key's; the body's `localUser` is read only for the
  signed tray host. The per-computer key opens no chat
  (`TRAY_USER_KEY_REQUIRED`), a chat with no known account binds none, and a
  status shows a chat only to its own account. The standard script pairs per
  `explorer.exe` owner SID and writes `tray\users\<SID>.json` for that
  account alone (SYSTEM and Administrators besides), removing `tray.json`;
  its heartbeat reports `agentTray = 2` and is never asked to pair the
  per-computer key. The Go tray reads its own SID's file first.
- **The pool.** Token-less arrivals are counted and created under one
  advisory lock: at most `POOL_MAX_PENDING` (1,000) and
  `POOL_MAX_PENDING_PER_SOURCE` (50), else `429 POOL_FULL`. The
  `found: false` reply carries no hbbs answer. Refused device and tray
  authentications go through `auditRejected`: one row a minute per computer
  and reason (per reason alone for an unknown ID), with a `suppressed` count.
- **Intake** matches a typed RustDesk ID only within the request's business.
  **Quick Connect** names a platform only from `QUICK_CONNECT_PLATFORMS`,
  switched on with `=== true`.
- **mTLS.** `forwardedClientCert` trusts the fingerprint only from loopback
  with `INTEGRATION_MTLS_MARKER` (at least 32 characters, constant-time); the
  shipped Caddyfile strips both headers on the ordinary site.
- **Apple.** A PermanentIdentifier in the signer certificate must name the
  UDID or serial; another business's live enrollment refuses; supersede stays
  in the link's business; every refusal inside the transaction throws
  (`EnrollRefused`).
- **Input.** `installerBase` matches whole; `deviceText` strips bidi and
  zero-width characters; `CSV_FORMULA_RE` catches a formula after leading
  whitespace and a leading line feed.

Behavioural proof: `e2e-security-audit-0185.mjs` (port 4781, 4782–4789
reserved, in `run-e2e.sh`). Unit: `unit-security-audit-0185.mjs` and
`unit-host-security.mjs` (in CI), the Go `TestUserTrayFile`.
**None of it has run on a real host, Windows computer, Apple device or ClientSt0r mTLS site.**

§176 (0.186) is the 2026-12-10 audit's R01, R07 and R08
(`docs/SECURITY-AUDIT.md`, "Fourth pass"; roadmap
`security.audit-1210-r01-cross-grant`, `security.audit-1210-r07-outbound`,
`security.audit-1210-r08-step-up`). It closes three gaps that each behaved
correctly for an owner and failed only for a technician, a delayed send or a
second session.

- **One grant, every capability, this computer (R01).** A technician's
  capabilities are the union of their grants, so a check of the form
  "the grant on the computer gives view, and `acl.can` gives edit" let a
  grant on one computer lend its capability to another. Any action that
  needs several capabilities on one computer now goes through
  `AccessControlService.assertEndpointCapabilities` (a 404 from
  `assertEndpointInScope` for a computer the caller cannot see, then
  `403 NO_CAPABILITY`) or the yes/no `canOnEndpoint`. Both use
  `technicianGrantAllowsAll`: one active grant must carry every
  capability and reach the computer. A Platform Admin passes, and anyone
  else needs every capability on their membership. Security sharing needs
  `security:view` and `computers:edit` this way in its preview, status and
  send (`SHARE_REQUIRES`). The sweep fixed every other instance of the
  pattern:
  - access mode and the access review;
  - the Tactical RMM link and the re-enrolment token;
  - software reads and the deployment view;
  - the chat's support-request link, the support attachments and the
    tray's request list;
  - the PSA ticket and its flag, and `canLink`;
  - the patch policy's `mayEdit` and the restart window refusal;
  - the AI timeline and the R3 diagnostic result and alert counts;
  - the automation reads.

  §176 lists each one.
- **Revalidated before every send and retry (R07).** The pure
  `integration/outbound-guard.ts` decides in order: peer, mapping, the
  mapping's customer, the device's customer, the requester, then the
  pause.
  - The worker calls `revalidate` before every inference call. A failure
    finishes the job FAILED with its code and is never requeued.
  - Each of its three delivery loops reads the facts again before each push
    and retry.
  - A pause holds an event without spending a try.
  - A withheld event is parked for good and audited as
    `INTEGRATION_EVENT_WITHHELD` (ids and a closed reason).
  - A `401` or `403` from the peer is permanent and never retried.
  - A moved device's event goes to neither business.
  - The security summary rechecks after its snapshot and before
    `REQUESTED`, and is built only from the device's current customer's
    rows.
  - The ClientSt0r ticket connector re-reads the device's business right
    before it sends.
  - Snapshot and ticket request event ids are derived from their content
    (`stableEventIdOf`), so a resend is one event at the peer.
- **Step-up secrets and session binding (R08).**
  - No secret has an empty-string fallback.
  - `config/secret-rules.ts` fails boot on a missing secret, a
    `LAUNCHER_TOKEN_SECRET` under 32 characters, fewer than 8 distinct
    characters, `ENCRYPTION_KEY` reused as another secret, and an optional
    `HEALTH_TOKEN` / `AUDIT_EXPORT_TOKEN` that is short or reuses one. It
    extends, and does not duplicate, 0.183's
    `LAUNCHER_TOKEN_SECRET != JWT_SECRET`.
  - `common/purpose-keys.ts` derives one key per purpose:
    HMAC-SHA256(secret, `rem0te-purpose-key-v1\n<purpose>`) for
    `session-jwt`, `step-up` and `launcher-token`.
  - A session token carries a random `sid`.
  - A step-up proof (version 2) names the user, the session's `iat` and
    `sid`, its issue time and its expiry. It is refused for another session
    or user, after the user's revocation point (sign-out, password change,
    suspension: both suspension paths now set `sessionsValidAfter`), for an
    API key and for an integration peer.
  - Sign-out clears the cookie.
  - The SSO step-up stores the session id on its login state (0158 CHECKs
    it).

  **Deploying 0.186 signs everyone out once**, because the session key
  changed, and kills launcher tokens in flight.

Proof: `e2e-security-audit-0186.mjs` (port 4791, peer 4792, boot probes
4793, 4794–4799 reserved, in `run-e2e.sh`). Unit:
`unit-security-audit-0186.mjs` (in CI).
**No split-grant technician, withheld event or session-bound step-up has been seen on a real fleet or peer.**

§177 (0.187) is repository scanning and GitHub Actions hardening
(`docs/security-scans.md`, `.github/SECURITY.md`; roadmap `sec.full-scans`,
`sec.actions-pinning`, `sec.codeql`, `sec.dast`, `sec.sbom-release`). Nothing
in the product changes except the AES-GCM tag length below.

- **Pinned and least-privilege.** `scripts/lib/workflow-audit.mjs` is pure and
  checks every workflow: each non-local `uses:` is `owner/repo@<40 hex>` with
  its version in a comment (a container by `@sha256:` digest), the file has a
  top-level `permissions:` (always `contents: read`; a job widens only what it
  needs), no `${{ github.event.* }}` or `github.head_ref` inside `run:` (pass
  it through `env:`), and no `pull_request_target` or `workflow_run`.
  Dependabot's `github-actions` entry bumps the pins, with a seven-day
  cooldown on every ecosystem.
- **security-scans.yml** runs on a push to `main`, every pull request, weekly
  and on demand: CodeQL `security-extended` (JavaScript/TypeScript, and Go
  built for Linux and Windows), Gitleaks (the event's own commit range; the
  full history on the schedule), OSV-Scanner, Trivy fs, Semgrep (a digest-
  pinned image, `--metrics=off`) and govulncheck (both GOOS). Every
  downloaded binary is a pinned version with its SHA-256 checked
  (`sha256sum -c`). Each uploads SARIF; each job holds only its own
  `security-events: write`.
- **The gate** is `scripts/scan-gate.mjs`, one place: a high-confidence
  Gitleaks secret (any rule but `generic-api-key`), a Trivy HIGH/CRITICAL
  secret, and an OSV, Trivy or govulncheck finding of high or critical
  severity *with a fixed version* fail the job. Everything else reports. An
  unreadable report fails, never passes. It prints rule, file and line, never
  a secret.
- **Suppressions are narrow and dated.** `.gitleaks.toml` extends the default
  rules with path or exact-value allowlists, each naming its rule;
  `.trivyignore.yaml` names an id and a path with an expiry; `.semgrepignore`
  lists only tests, capture tooling and the contract's TEST-ONLY examples, and
  a false positive in shipped code is an inline `nosemgrep: <rule> -- <reason>`.
  None turns off a whole rule. Every one is in `docs/security-scans.md`.
- **AES-GCM tags are 16 bytes.** Every `createDecipheriv('aes-256-gcm', …)` in
  `apps/api/src` passes `authTagLength: 16`, so a stored value with a
  truncated tag is refused instead of verified against fewer bits
  (`unit-security-scans.mjs` holds the sites). Changed in 0.303.6 at the
  owner's decision of 2026-12-27: two named exceptions in
  `.scan-exceptions.json` (tool `decipher`, exact cipher and file, §219's
  fields, review 2027-06-27) and no others: SNMPv3 privacy's AES-128-CFB in
  `snmp.ts` (RFC 3826, no tag; the HMAC is checked first) and the vendored
  keystore's GCM (kept byte for byte; it always takes the last 16 bytes as
  the tag). A planted violation elsewhere still fails.
- **Releases** (`release-assets.yml`, on a published release) generate the
  CycloneDX SBOM of production dependencies at the tag (`scripts/sbom.mjs`:
  the pnpm importers' production closure and the Go agent's compiled modules
  for Windows, offline, reusing 0.163's generator), attest build provenance
  and the SBOM, and attach the SBOM and `SHA256SUMS`. Only that job has
  `contents: write`, with `id-token` and `attestations`.
- **DAST** is `scripts/dast-zap.sh` and `dast.yml` (weekly, on demand): a
  ZAP baseline of the console and an authenticated scan of the public API,
  against a stack it starts itself on ports 4621–4622, with a database whose
  name contains `test`, every sweep off and synthetic fixtures
  (`apps/api/scripts/dast-fixtures.mjs`; the API key goes to a 0600 file and
  never to output). It refuses ports 3000, 3001, 443, 4000 and 4001, a web
  build whose rewrite does not point at its own API, and an image not pinned
  by digest.

Unit: `scripts/unit-security-scans.mjs` (in CI): the audit against every
workflow and broken ones, the gate, the SBOM against the real lockfile, the
tag length. **No workflow added here has run on GitHub yet.**

§178 (0.188) is signed policy expiry (`docs/approved-actions.md`,
`docs/staged-patching.md`; roadmap `sec.policy-expiry-default`,
`sec.policy-never-expire-review`, `sec.r05-approval-races`). **It reverses
part of §76 at the owner's request** (R05, 2026-12-10). A policy that never
expires is an exception someone chose, confirmed, and reviews.

- **Pure.** `policy-expiry/policy-expiry.ts` imports nothing and reads no
  clock. It holds 90 days by default, a review every 90 days, 30 days for a
  policy kept at the upgrade, the 14, 3 and 1 day thresholds and
  `expiryChoice`: absent is 90 days, `neverExpires: true` alone is the
  exception, and both together are `EXPIRY_CONFLICT`.
- **The exception.** `PolicyExpiryService.grant` asks `policy.neverexpire`
  (§62, default `ask`, like `terminal.open`, and relaxable only through
  `confirm.relax`), then writes `POLICY_NEVER_EXPIRE_GRANTED` with
  `logOrFail`, before the document is built. A hand-made patch policy, an
  automation schedule and a restart window grant it in `admit` / `submit`. A
  company-wide policy asks before its series row and records after it, and
  its revisions sign "never" through `seriesExpiry` without asking again.
  The row keeps who and when (0160's CHECKs: all or nothing, only with no
  `expiresAt`), and every view shows it.
- **Reviews.** `GET /policy-reviews` lists never-expiring live policies a
  Platform Admin or the customer's Business Owner may review. `POST
  /policy-reviews/:kind/:id/reviewed` runs, in order: scope (404), who, the
  same step-up, then one conditional write on the review date read, with
  `POLICY_REVIEWED` in the same transaction (`409 REVIEW_CHANGED`).
  Replacing a policy is a new policy or revision, approved as before.
- **Reminders** follow §125. `PolicyExpiryService.pass` is called once, from
  the patch policy sweep (`PATCH_POLICY_SWEEP=off` stops it; no switch of
  its own). For an expiry of a hand-made policy or schedule, or a review, in
  order: the `notifications` pause, then outbound mail off, then the claim
  (`PolicyExpiryReminder`, unique per threshold, never updated) and
  `POLICY_EXPIRY_REMINDED` in one transaction, then the mail. It goes only to
  confirmed recipients of the policy's scope, and never throws. A series
  revision has no expiry reminder: its series renews it.
- **The upgrade (0160)** expires and deletes nothing. A live policy or series
  that never expired is kept, flagged `neverExpireLegacy` and due for review
  in 30 days. An active series' settings gain `neverExpires: true`, so its
  revisions keep signing "never".
- **The signer and the agent are unchanged**; neither names the exception,
  the review or the reminders.

Proof: `e2e-policy-expiry.mjs` (ports 4801–4804, 4805–4809 reserved,
`RELEASE_BIN` / `ACTION_SIM`, in `run-e2e.sh`). It covers the 90-day
default, the exception refused without a fresh sign-in and recorded with
one, reviews (two never write over one date), 0160's own statement on one row, and
reminders under a pause and once per threshold. It also runs the R05 races:
one prompt posted twice, one approver twice, approve against cancel, two
dispatching heartbeats with the journal, and a pause against dispatch.
Unit: `unit-policy-expiry.mjs` (in CI). Browser: `e2e-ui.mjs` (the
schedule editor's choice, the review card).
**No signed policy has expired, been reminded about or been reviewed on a real fleet.**

§179 (0.189) is RustDesk and remote access, the agent review's server-side
fixes, and ClientSt0r's proposed features (`docs/rustdesk-security.md`,
`docs/SECURITY-AUDIT.md`; roadmap `sec.audit-0189-connect-clipboard`,
`sec.audit-0189-client-verify`, `sec.audit-0189-launcher-id`,
`sec.audit-0189-posix-download`, `sec.audit-0189-access-log`,
`cs.proposed-feature-gate`). Rem0te authorizes; RustDesk transports. Nothing
here widens who may connect.

- **No clipboard.** No RustDesk script puts a password on the clipboard. The
  Connect script still hands it to `rustdesk.exe` in the URI argument, a
  documented limitation.
- **A client is checked before it runs.** The Connect and setup scripts check
  a downloaded or cached client against GitHub's published SHA-256
  (`windowsClientSha256`), or a valid Authenticode signature when there is
  none, through one `$rdVerify`. The elevated repair copies the installer to
  its own folder under `%SystemRoot%\Temp`, checks the copy and runs only that.
  `cachedWindowsClient` refuses and does not cache a file that disagrees with
  the digest. A digest reaches a script only after `SHA256_RE`.
- **The launcher takes only an ID.** `LAUNCH_PEER_ID_RE` (a letter or digit
  first, 6–32 of `[A-Za-z0-9_-]`) is checked on an ad-hoc ID and a computer's
  ID at issue, and on the stored target at redemption, before
  `recheckAuthorization`. No ID can become an option of `rustdesk --connect`.
  The Connect script uses the same pattern.
- **Linux and macOS installers** download into a private `mktemp -d` folder
  (`public/posix-download.ts`, pure) and run `rem0te_verify` against GitHub's
  SHA-256 for that asset before `dpkg -i` or `hdiutil attach`. With no digest
  the script stops before installing.
- **The access log.** The Caddyfile and `install.sh` replace one-time
  credentials in a logged URL with `REDACTED`: `token`, `updateNonce`, `c`
  and `code` in a query, and the token in `/public/install/<os>/`,
  `/public/support/status/` and `/mdm/apple/enroll/`. An existing install
  keeps its own Caddyfile until an operator copies the block.
- **The signed agent's `RestoreArgs`** never puts back a saved value that
  starts with `-`. That is a signed agent release: run
  `rem0te-signed-publish` before relying on it.
- **Proposed ClientSt0r features are off until switched on.**
  `integration/proposed-features.ts` is pure and names exactly
  `device_timeline_v1`, `ticket_create_request_v1` and
  `security_findings_v1`. Each is active only when
  `CLIENTST0R_PROPOSED_FEATURES` names it exactly **and** the peer's signed
  capabilities list it (`proposedFeatureActive`). Every gate checks the switch
  before it asks the peer, and every sender refuses while it is off
  (`FEATURE_OFF`). Rem0te never advertises a proposal in `PEER_CAPABILITIES`.
  No deploy file and not `run-e2e.sh` sets the switch; the three suites that
  drive a proposal set it themselves. It is not a console setting, as
  `MSA_GRANTS` is not. The proposal to ClientSt0r is P19
  (`INTEGRATION_COORDINATION.md` §12A).

Proof: `e2e-security-audit-0189.mjs` (port 4644, a loopback reference peer on
4645, 4646–4649 reserved, in `run-e2e.sh`): with the switch absent or naming
only an unknown word, every proposal is switched off and the peer is never
asked; switched on, the same peer is; the launcher refuses bad IDs at issue
and redemption; the served installers verify before installing. Unit:
`unit-security-audit-0189.mjs` (in CI; the installer prelude runs under bash
against a matching, a changed and an unpinned package) and the Go
`internal/msa/enforce/restore0189_test.go`. The Caddy filter was run against a
scratch Caddy on loopback.
**None of it has run on real Windows, a real Mac, a real Linux host, a real RustDesk session or a real ClientSt0r.**

§180 (0.190) is the cleanup release: Redis removed and the chat page sent
straight to the API (`docs/setup.md`, "Upgrading to 0.190"; roadmap
`ops.unused-redis-server`, `ops.next-rewrite-body-limit`).

- **Redis is neither used nor installed.** Nothing has read it since 0.177
  dropped ioredis. `configuration.ts` parses no `REDIS_URL` (the schema is
  not strict, so a leftover line in `api.env` is ignored), the services
  view lists no Redis, no file under `apps/api/src` names it, and the API
  unit neither waits for nor wants `redis.service`. `install.sh` installs,
  enables and configures nothing for it. On a host that already has
  `redis-server` it prints one line saying how to remove it, and never
  stops or removes it itself. Nothing else under `deploy/` names it.
- **`/assist/*` goes straight to the API.** Next 16 forwards a rewritten
  body through a 10 MB clone, so a chat file near its 10 MiB cap sent
  through the web app's rewrite arrived cut (0.177). The shipped
  Caddyfile and both of `install.sh`'s send `/assist/*` to the API as
  `/api/v1{uri}`, before the web app's catch-all, as `/api/*` always was.
  The web app keeps its rewrite and `proxy.ts` its matcher, for a server
  without Caddy. The same release escapes `install.sh`'s access-log
  filter (`\${1}REDACTED`): its unquoted heredoc wrote the domain in place
  of the capture group in 0.189.
- **Existing hosts change by hand.** The installer rewrites no Caddyfile on
  an upgrade; the steps are in `docs/setup.md`.

Unit: `unit-release-0190.mjs` (in CI; install.sh's Caddyfiles rendered by
bash, the note run with a stub `dpkg-query`). Behavioural:
`e2e-assist-caddy.mjs` (ports 4781–4784, a real Caddy 2.11.9 that CI fetches
at a pinned SHA-512, in `run-e2e.sh`): a 10 MiB − 1 KiB file from the page
arrives whole through both Caddyfiles, the page loads, and nothing under
`/assist` or `/api` reaches the web app.
**No production Caddyfile has been changed and no host has had Redis removed by this release.**

§181 (0.193) is legacy agent script trust and the Windows stub (the daily
audit of 2026-12-12, items 1 and 3; `docs/update-signing.md`,
`docs/SECURITY-AUDIT.md`; roadmap `sec.legacy-trust-default`,
`sec.legacy-installer-stub-go`). A standard (legacy) Windows agent cannot
verify a signature, so whatever the portal hands it to run is portal code as
SYSTEM. There is no second signing scheme: the signed agent is the trust
model, and the legacy path is a choice.

- **The mode is a choice.** `PlatformSettings.updateTrustMode` has no default
  (0164), and NULL means nobody chose. `UpdateTrustService.mode()` keeps a
  chosen mode. Nobody choosing reads as:
  - `signed_only` with a signed repository, recorded once by one conditional
    write from NULL (`recordSignedDefault`, or the first create) and audited
    as `PLATFORM_SETTINGS_UPDATED` with reason `signing_configured_default`
    and no actor;
  - `legacy_allowed` with no repository, `modeSource: 'unsigned'`, writing
    nothing.

  Once recorded it stays, even if the repository goes missing. Moving to
  `legacy_allowed` is the unchanged reviewed widening.
- **0164** drops the default, keeps a `legacy_allowed` the audit log shows
  someone chose, clears every other `legacy_allowed`, and CHECKs the two
  modes.
- **Only two writers.** `update-trust.service.ts` and the reviewed
  `trust-change.service.ts` write the column. The migration services never
  do (§43, §57).
- **No unsigned stub.** `windows.exe` is the signed agent target, or `503
  WINDOWS_EXE_NEEDS_SIGNED_AGENT`. Nothing is committed under `dist/`.
  `install.sh` copies no bootstrap binary and removes an old copy.
- **The shipped binary is scanned.** `security-scans.yml` builds the Windows
  agent as `rem0te-signed-publish` does, refuses one whose embedded Go version
  is not the go.mod toolchain, and gates govulncheck in binary mode.
- **Labelled.** Administration → Update signing says *Unsigned: no signing
  configured*, and warns while legacy is allowed.
- **Test databases choose legacy.** `run-e2e.sh`, `compat-agents.sh` and
  `e2e-ui.mjs` choose `legacy_allowed` through
  `apps/api/scripts/lib/update-trust-legacy.mjs` (scratch or test databases
  only), because many suites start with a repository and drive legacy agents.

Proof: `e2e-signed-updates.mjs` (its 0.193 section: unsigned and signed
defaults, two racing reads recording once, the `.exe` 503 and the
refusal). Unit: `unit-update-trust-default.mjs` (in CI).
**No real Windows computer has run a legacy or signed install against this release.**

§182 (0.194) is rotate after use and the truthful Legacy session table
(`docs/connecting.md` "Rotate after use", `docs/SECURITY-AUDIT.md`
2026-12-12; roadmap `security.rotate-after-use`,
`security.session-mode-table`). A handed-out permanent RustDesk password
stops working within hours instead of never. Nothing is relaxed.

- **One more setting on the remote access policy** (§153):
  `rotateAfterUseHours`, 0 (off) or 1–72, null inheriting from the next level
  up, at the same levels and precedence (site > customer > server). With no
  policy anywhere it is **24 hours**. A row may now leave the fallback null
  too; at least one setting is set (0165's CHECKs).
- **The upgrade changes nothing.** 0165 sets every existing server-wide and
  customer policy to 0 (off); a site's inherits. The owner turns it on.
- **Pure.** `remote-access/rotate-after-use.ts` imports only the shared
  precedence and reads no clock: `effectiveRotation` (an out-of-range stored
  value reads as the default, never off), `rotationLoosens` (off, or a longer
  hold, loosens) and `rotationDue` (the hold since the **last** release, none
  staged, no acknowledgement since).
- **Changing it.** Loosening where the row governs (off, a longer hold,
  removing a stricter row) asks `assertFresh` naming `remote.fallback`, in the
  same order as §153; tightening never asks. The write is conditional on both
  values read, and `REMOTE_ACCESS_POLICY_CHANGED` carries both before and
  after.
- **The sweep** (`RotateAfterUseService`, every 5 minutes) writes nothing
  itself. It reads release facts and `RemoteAccessPolicyService.rotationFor`.
  It skips any Managed Secure Access computer (any state), Linux and macOS,
  no device secret, unassigned and archived. A `remote` containment pause
  holds it. It calls `EndpointsService.stageRotationAfterUse`: one
  conditional write from the facts read (no rotation staged, the same last
  release, no acknowledgement since), then
  `ENDPOINT_CREDENTIAL_ROTATION_STAGED` (`source: after_use`, the hold and the
  governing level) with `logOrFail`, taken back if that fails. No record or
  log carries a password.
- `ROTATE_AFTER_USE_SWEEP=off` is exact. It is exported by `run-e2e.sh`, set
  by `e2e-ui.mjs` and `dast-zap.sh`, and named in §84's `OFF_SWITCHES`.
  **Never set it in production.**
- **The table tells the truth.** Both Legacy rows' `endCurrent` is
  `partial`: *Unlock remote desktop* (0.192) ends every session on the device
  once the agent runs it, cannot end one, and does nothing offline. §153's
  check now requires those words. The Sessions page's cancel and complete,
  Quick Connect's *Mark finished* and revoking an assignment say that nothing
  on the device is ended.

Proof: `e2e-rotate-after-use.mjs` (port 4861, 4862–4863 reserved, the sweep
every second, in `run-e2e.sh`): release → hold → staged once and audited,
acknowledged then not again, released again then again; MSA and macOS never;
a pause holds it; site beats customer; loosening asks. Unit:
`unit-rotate-after-use.mjs` and `unit-remote-access.mjs` (in CI).
**No rotation after use has run against a real Windows computer or RustDesk client.**

§183 (0.195) is the Semgrep gate, the patterns no longer built from a
variable, and test material kept out of what ships (`docs/security-scans.md`
"Semgrep gate" and "Secret scanner review, 2026-12-13"; roadmap
`security.semgrep-gate`, `quality.dynamic-regex`, `security.test-material`).
Nothing is relaxed.

  Two neighbouring checks follow 0.195's heartbeat change (audit phase 5):
  the monitoring step is one call, `heartbeatStep`. The check that only an
  authenticated heartbeat is handed monitor queries now names that call; the
  gate itself is unchanged. A new check holds the step's order: an ACTIVE
  computer only, with live alerts applied before the agent's block is built.

  Three more §183 checks (0.195, after the owner accepted the recommendations):
  - pnpm installs with `trustPolicy: no-downgrade`, excluding at most three
    versions, each named exactly;
  - `minimumReleaseAge` stays at least seven days (one day until 0.196.1).
    The 62 entries that were already locked and younger than seven days on
    2026-12-13 are excluded, each by exact version. All of them pass seven
    days by 2026-12-18. The list may shrink but never grow, and a range or
    wildcard fails;
  - `bench-console.mjs` builds no regular expression from `BENCH_ONLY`.

- **Semgrep blocks now, on a stated bar.** `scan-gate.mjs --semgrep`, in the
  `semgrep-gate` job, reads the report the scan job keeps. It blocks a result
  with no inline suppression whose rule is at `error` level and not tagged LOW
  or MEDIUM CONFIDENCE, unless `.semgrep-gate.json` accepts that rule at that
  path with a reason. It also blocks a run that did not complete, a file
  Semgrep could not fully read (syntax and internal matching errors count,
  though Semgrep reports them as warnings) that the same file does not list,
  and a report that
  is missing, unreadable, not SARIF 2.1.0, not Semgrep's, has no results
  array, or ran no rules. An exception names one rule at one path, never a
  directory or wildcard.
- **No pattern is assembled from a variable** in the sshd Include match
  (`starGlobMatch`, only `*` is special, no backtracking blow-up), the APT
  auto-upgrades parser (one literal per key), the MDM PEM and plist readers
  (string scanning, still inside `pki.ts`, which imports only `node:crypto`),
  or the installer address check (`isHostPort`, `isConfiguredBase`: the same
  strings as before, https only in production). `unit-text-match.mjs`
  compares each with the pattern it replaced over intended and malformed
  input. API and web lint run with `--max-warnings 0`.
- **Test material never ships.** The API build compiles only `src` and
  `prisma`; nothing under `apps/api/src` names a TEST-ONLY key; the agent
  embeds only its trust root, its icons and `wua.ps1`; the in-app docs bundle
  reads only `docs/*.md`, so the contract's TEST-ONLY keys and examples stay
  out. Every Gitleaks path allowlist is anchored at both ends. On 2026-12-13
  no private key committed to the repository matched a production public key
  (update root, approval signer, MDM intermediate CA).
**The Semgrep gate has not yet run on GitHub's runner at the time of writing; its first run is this release's pull request.**

§184 (0.195.1) is TOTP on otplib 13 (`deps.otplib-13`). otplib 13 replaces 12's
`authenticator` object with functions, and its default verification window
is not 12's. A port that took the new default would have accepted codes from
neighbouring 30-second steps without anyone noticing. The checks hold:
- `apps/api/src/mfa/totp.ts` verifies with `epochTolerance: 0`, 30-second
  steps, six digits and SHA-1, so only the current step is accepted, as 12's
  `window: 0` did;
- a malformed code or secret is a counted failure, not an exception;
- a new secret is 20 random bytes;
- only that module imports otplib, and the MFA service checks codes through
  `matchingTotpStep`, whose step number is what replay protection stores in
  `lastTotpStep`;
- CI runs `unit-totp.mjs`, which checks the module against an RFC 6238
  implementation written on `node:crypto` (the appendix B vectors, 200
  random secrets, and the steps either side).

Widening the tolerance and importing otplib in the service were each tried
and caught.

§185 (0.195.2) is target manifest parity (`releases.target-manifest-parity`).
CI tests the tree pnpm resolved, but the deploy target installs the API's
runtime dependencies with npm, from the manifest `make-prod-manifest.mjs`
generates. 0.195.1 took the production API down for about two minutes on
2026-12-13: the `path-to-regexp: '>=8.4.0'` override had no upper bound,
pnpm's lockfile held 8.4.2, and npm resolved the range fresh to 9.0.1, which
no longer exports `TokenData`. `@nestjs/core` 12 failed to load on its first
start at the target, after every suite had passed. The checks hold:
- CI's `check` job runs `scripts/check-target-manifest.mjs`. It generates the
  manifest, resolves it with `npm install --omit=dev --package-lock-only`, and
  fails when npm cannot resolve it, or would install a package at a major
  version (for 0.x, a minor) that pnpm's production tree for the API does not
  contain;
- the `path-to-regexp` override is bounded to `<9.0.0`.

Run against 0.195.1's tree, the script reported path-to-regexp 9.0.1, plus two
stale lockfile entries that had drifted unnoticed (`@tokenizer/inflate` 0.4
against npm's 0.6, `@types/body-parser` 1 against 2).

§186 (0.196.0) is one Node major (`releases.node-22`). Production ran Node
20.20.2, past its end of life on 2026-04-30, while CI and every local e2e
run used 22. helmet 9 requires 22, and a bump that installs cleanly with pnpm
on 22 would have failed on the production host's first restart, as
path-to-regexp 9 did in 0.195.1 (§185). The checks hold:
- `deploy/scripts/install.sh` installs NodeSource's `setup_22.x` and
  upgrades a host below 22;
- the root, API and web `package.json` declare `engines.node` `>=22`;
- no workflow tests on a Node older than 22;
- `docs/setup.md` names 22;
- helmet is on 9, so moving Node back would fail here rather than at the
  target.

A setup_20 installer, a node-version 20 workflow and helmet ^8 were each
tried and caught.

§187 (0.197) is automatic script approval (`scripts.auto-approval`), the
owner's decision of 2026-12-13. It **reverses** two earlier rules on purpose:
the library's second-person review (0035, §23's SAME_PERSON in `review()`),
and 0.111's rule that only L3 and above enable a script. A saved version is
now approved at once and proposed to the approval signer by a sweep. What
stays: the approval signer's own rule decides every entry (its passkey
approvers, or direct mode, which production uses), every run is a signed
plan the agent verifies (§39), and nothing is recorded as a review that did
not happen. The checks hold:
- an automatic approval is written only through `autoApprove`, with the
  approver `rem0te-auto-approval` and `autoApproved`. 0166 refuses the flag
  with any other approver and the approver without the flag, and lets the
  flag be set only by the approval itself;
- every save that approves (`create`, `newVersion`, `submit`) asks for a
  fresh sign-in (`scripts.review`) before it writes, so the person saving
  stands where the reviewer stood;
- editing, deleting and resolving a flag are a Platform Admin's. Anyone who
  can see a script may flag it, with a reason;
- deletion and flags are one-way in the database, and a deleted script is
  in no list, search or favourite, and no run or proposal finds it;
- the sweep proposes only through `sendProposal`, as `rem0te-auto-propose`.
  It proposes only the newest approved version with no entry yet, never a
  revoked one again, and it revokes a deleted script's live entries on the
  signer and tells the agents.

`SCRIPT_AUTO_PROPOSE=off` stops the sweep, for test stacks that propose by
hand. Mutations were tried: an approval by a person with the flag, the
system id without it, flipping the flag later, renaming a script without
deleting it, undeleting, and editing or deleting a flag. Each was refused.

§188 (0.197.1) is the patch policy sweep's status write (`patch.status-cas`).
A sweep pass read a policy as AWAITING_APPROVAL and asked the approval signer,
which still said ACTIVE because the revocation had not reached it yet.
Meanwhile the owner revoked it, and the pass then wrote ACTIVE over REVOKED and
went live under it. The signer already held it revoked, so it signed nothing
under it, and the next pass mirrored REVOKED back. Until then the portal showed
a revoked policy as active and its computers could not join another policy.
`setStatus` is now a compare-and-set on the status the pass read. When the row
moved meanwhile, it writes, audits and goes live with nothing.

The same race had a second, lasting form in the database. 0072's two triggers
keep `PatchPolicyComputer.live` true only under an ACTIVE policy: one refuses
`live = true` otherwise, and the other clears a policy's live rows when it
leaves ACTIVE. Under READ COMMITTED they missed each other when `goLive` and a
revoke ran at once. The new live row survived under a REVOKED policy, and
nothing would ever clear it, so its computers could join no other policy
(`COMPUTER_IN_POLICY`). `e2e-r05-races.mjs` hit it about once in eight runs;
production had none.

Migration 0167 reads the policy `FOR SHARE` in that trigger and clears any row
the race left. Tried with two sessions in both orders:
- going live first: the revoke waits, then clears the row;
- revoking first: going live waits, then is refused;
- the old trigger, for comparison, leaves the row live.

The checks hold the compare-and-set, the locking trigger, and that no later
migration replaces it.

§189 (0.197.2) is sign-in before hydration (`auth.login-prehydration-submit`).
The sign-in form had no `method` and only a React submit handler. The page is
server-rendered, so its button was clickable before React attached that
handler. A click (or Enter) in that gap submitted the form natively: a GET to
`/login?email=…&password=…`. The password went into the address bar, the
browser history and any proxy's log, and the page stayed on `/login`. The
accept-invite page's new-password form had the same gap. The screen-reader
lab's VoiceOver job hit it on GitHub's slow macOS runner, in about one run in
four: its sign-in timed out waiting to leave `/login`.

Both pages' forms now have `method="post"`, and their submit buttons stay
disabled until React has hydrated (`useSyncExternalStore`, false in the server
render). The check holds both on each page.

§190 (0.197.3) is the launcher's Rust lockfile (`sec.launcher-cargo-lock`).
`apps/launcher/src-tauri` had no committed `Cargo.lock`, so OSV-Scanner,
Trivy and Dependabot could not resolve which versions of its 449 crates a
build would use, and nothing compiled the Rust side at all. The lockfile is
now committed, OSV-Scanner's command names it (the §177 check holds that),
and CI's `launcher-rust` job builds the front end and then runs
`cargo check --locked`. That job's first run showed that the launcher had
never built from a clean checkout: none of the five bundle icons that
`tauri.conf.json` names had been committed. They are now. The checks hold
that the lockfile locks the launcher crate and tauri 2, that every named
icon exists, and that the job compiles against the lockfile.

§191 (0.198.0) is the remote-health card's "Registered, but not answering"
note (`ra.connect-not-answering`). It reads a support session, so it reads
only the caller's own: the one `supportSession.findFirst` in
`RemoteHealthService` is limited to `technicianId: actor.userId` and the last
two hours. It runs after the computer is scoped (§161), and the note is a
separate field, never a fourth transport state. The checks hold the
own-sessions filter, that there is exactly one session read in the module,
and that `connectNote` in `facts.ts` returns nothing unless the transport is
registered and no connection was confirmed.

§192 (0.198.1) is the web unit's system-call filter (`sec.web-unit-syscall-filter`).
`reboot-remote-web.service` had the API's sandbox but not its
`SystemCallFilter=@system-service`, so `systemd-analyze security` rated it
5.8 (MEDIUM) against the API's 4.5. It now has the filter, with
`SystemCallErrorNumber=EPERM`, as the API does. Before it went on, a copy of
the production server ran on a spare loopback port under
`SystemCallLog=~@system-service`: the sign-in page, redirects, static chunks,
the image optimiser and the `/api` rewrite logged no call outside the set. A
control run logging `@file-system` produced entries, so the empty log meant
nothing was called. Then the same copy ran with the filter enforced, with no
error. In production the unit rates 4.5 (OK). The check holds both lines in
the repository's unit, which the installer copies.

§193 (0.199.0) is the console's closed image origins (`sec.csp-image-origins`;
the owner's decision of 2026-12-14). The console's `img-src` was `'self'
data: blob: https:` only because Settings → Branding took a logo at any
address: the create DTO checked `@IsUrl`, and the update DTO only
`@IsString`. Now the portal logo is an upload to this server. Both DTOs
accept only the path the upload route returns (`UPLOADED_LOGO_RE` in
`tenants/logo-url.ts`, which covers both file names the handler has ever
given, production's own logo included), or nothing.
- `img-src` is `'self' data: blob:`.
- A link stored before 0.199 is kept in the database but never handed to a
  page. The platform read, the branding save, the public login branding and
  Quick Connect all pass through `publicBranding()`, which returns null in
  its place and `logoNeedsUpload: true`.
- Both branding forms say the logo must be uploaded again, and send
  `logoUrl` only when it was changed on the page. Saving the rest of the form
  never clears the stored link.

The checks hold the policy, the pattern, both DTOs, every reader and both
forms.

§195 (0.200.0) is the desktop launcher's report credential
(`ra.launcher-transport-report`; `docs/connecting.md` "What the launcher
reports"). The launcher's single-use launcher token is spent on redemption,
so until now it could say nothing afterwards. Redemption now hands it a
second, narrower credential, and the rules that keep it narrow are these:

- **Minted once, with the spend.** `LauncherService.validateToken` writes
  `reportTokenHash` and `reportExpiresAt` in the same conditional
  `updateMany` that sets `usedAt` (`where: usedAt null, revokedAt null`), so a
  second redemption mints nothing. Only for a token that names a session
  still open; never for a link with no session or a closed one.
- **Bound to one session, stored hashed, five minutes.** 32 random bytes, 64
  hex characters; only the SHA-256 is stored, on the launcher token's row,
  whose `supportSessionId` is unique. `REPORT_TTL_MS` is five minutes, and
  0168's `LauncherToken_report_bounded` CHECK refuses a hash without a
  session or a spend, and an expiry past `usedAt` plus five minutes.
  Revoking the launcher token revokes it.
- **One route, the header only.** `POST /launcher/report` (`@Public`, listed
  as `token` in `PUBLIC_ROUTES`, `@RateLimit(30)`) reads the bearer header,
  refuses anything not 64 lower-case hex, looks it up by hash and refuses it
  expired, revoked or unspent. The body names no session; the session is the
  row's. Nothing else accepts it: the Connect script's telemetry takes 48 hex
  on the session, validate takes a JWT signed with the launcher key, and the
  session guard takes a JWT signed with `JWT_SECRET`.
- **The Connect script's closed lists, and only what the launcher can see.**
  `LauncherReportDto` takes four events: `client_opened`,
  `client_launch_failed`, `transport_reported` and `client_process_observed`.
  Its reasons are `LAUNCH_FAILURE_REASONS` and `TRANSPORT_REASONS`, and
  `SessionEventsService.recordLauncherReport` parses them exactly per event
  and refuses a reason or field the event does not take. Every event is kept
  once per session (`launcher:` dedupe keys). The transport and process
  reports are facts (`applied: false`) and move no state; 0168's
  `SupportSessionEvent_client_process_listed` CHECK holds the process fact to
  the launcher, its two states and `applied` false.
- **No connection, consent or end from the launcher.** `ALLOWED_SOURCES`
  lets the launcher say only `launcher_acknowledged`, `client_opened` and
  `client_launch_failed`, and `applySessionEvent` now refuses a
  `client_launch_failed` after a confirmed connection (`already_confirmed`)
  instead of ending it. The timeline reads the launcher's observations only
  from events whose source is the launcher, in words from closed lists.
- **The launcher's side.** `report.rs` sends to `allowed_api_base()` (the
  launcher's own server, never the link's `api=`, which is still refused when
  it names another origin) and probes only the `relayHost` that server
  returned, held to a hostname's characters. Each probe, the watch and each
  send is bounded (2 s, 4 s, 5 s), and none of them can fail the launch.

Proof: `e2e-launcher-report.mjs` (port 4871, 4872–4879 reserved, in
`run-e2e.sh`). Unit: `unit-launcher-report.mjs` (in CI) and `report.rs`'s
`cargo test` (the `launcher-rust` job).
**No real launcher, RustDesk client or technician computer has sent a report.**

§198 (0.201) is device-secret rotation without re-enrolling
(`sec.agent-device-secret-rotation`). Until now a device secret was made
once, at install, and a leaked one meant re-enrolling the computer.
Whoever may edit a computer (`computers:edit`, through `admitWrite`, so
never an unassigned one) can now ask its agent to rotate
(`POST /endpoints/:id/rotate-device-secret`, withdrawn with `DELETE`),
audited as `ENDPOINT_DEVICE_SECRET_ROTATION_REQUESTED` / `_CANCELED`. No
step-up is asked, as for the comparable credential actions; this one takes
access away. Only an agent whose
heartbeat says `agentSecretRotation` is asked. The protocol
(`enrollment/secret-rotation.ts`): the agent's next authenticated
heartbeat, a real one from the agent that may act and with no signed plan
in flight to the computer, carries the flag `rotateSecret` and nothing
else. The agent makes the new secret itself from its own random source
(32 bytes on Windows, 43 characters of `/dev/urandom` on Linux and macOS,
as the installers do), stores it beside the current one before the server
hears of it, and sends only its SHA-256 to `/enrollment/rotate-secret`,
authenticated by the current secret. It then presents the new secret,
once, to `/enrollment/rotate-secret/confirm` (at least 32 characters).
Only there, and only while it is the pending digest, is it accepted. One
update, conditional on both the bound and the pending digest, makes it
the bound secret and retires the old one (`ENDPOINT_DEVICE_SECRET_ROTATED`).
Until then the old secret is the only one any route accepts. After it, the
old secret is refused everywhere. A heartbeat that offers it is audited as
`secret_retired` and is never recorded as a candidate, and
`acceptDeviceSecret` refuses it too. A lost answer is safe at either step.
The agent presents the pending secret first on its next run: a bound one
is confirmed again, a pending one is confirmed then, and an unknown one is
a 401, after which the agent drops it and keeps the current secret. No
column holds a secret (only digests, checked as 64 hex characters in
0169), and no answer, audit row or log line carries a secret or a digest.
On Windows, standard and signed alike, the heartbeat's two rotation blocks
pass a build-time guard (`assertSecretRotationBlockSafe`). It allows only
the two routes, one temporary copy of `heartbeat.dat` locked to SYSTEM and
Administrators and swapped in whole, nothing that prints or logs, and
nothing read from the answer but the flag. The signed agent's tray host
leaves when the secret in `heartbeat.dat` changes, so the next one speaks
with the new secret. The Linux and macOS agents keep a rotated secret in
a root-only 0700 directory (`/var/lib/rem0te-agent`, writable under the
unit's `ProtectSystem=full`; `/Library/Rem0te/rotation`). That makes this
the one thing besides their temporary directory these read-only agents
write, and only their own secret. Their installers fold it back into the
installed secret from a root-owned 0600 copy, and `--uninstall` removes
it. §24 and §32 now name `rotateSecret` as the one read added to the
response's command ids. Approvals were a known cost: signed plans, patch
policies, automation schedules and restart windows named a computer by its
secret's SHA-256, so after a rotation they skipped it until approved again.
From 0.215 (§210, `sec.agent-secret-rotation-approvals`) they name its
enrolment identity, which a signed agent that reports it carries across a
rotation; every other agent still pays the cost.
Changed in 0.305.1 at the owner's decision of 2026-12-28: the Linux agent
carries it too (§258), with one more read (the confirm's
`"keepEnrolment":true`, eight) and one more rename (`enrolment.sha256`, its
own current secret's digest). There is no bulk or
scheduled rotation (`sec.agent-secret-rotation-bulk`). The behavioural
proof is `apps/api/scripts/e2e-device-secret-rotation.mjs`, in
`scripts/run-e2e.sh`. It runs the real Linux agent and, under pwsh, the
Windows heartbeat's blocks, against a scratch API.
**It has never run on a real computer.** The Windows blocks have run only
under pwsh on Linux, the macOS agent's `shasum` path not at all, and the
tray-host change only through `go vet`.

§194 (0.202) is the standard agent read-only until migrated, and *Legacy
allowed* retired (`sec.standard-agent-portal-trust`, `docs/update-signing.md`
"Containment of the legacy path"; the owner's decision of 2026-12-14). A
standard (legacy) Windows agent cannot verify anything, so whatever the
portal hands it to run is portal code as SYSTEM. It now reports and nothing
else, until it is moved to the signed agent. Nothing signed, approved or
audited is relaxed, and no history is deleted.

- **The gate never passes a standard agent.** `standard-agent.ts` (pure)
  decides it: `migrate` under Signed only with portal migration and a
  published agent, `retired` once a stored Legacy allowed was retired, else
  `withhold`. `pass` only under the test switch with a stored legacy_allowed.
  An unsigned server (no repository) withholds too; its installer is still
  served to a person who runs it, never asked for by a heartbeat.
- **The last word.** The heartbeat reads the gate once, before the rotation
  step: a standard agent that may not run code is not handed a staged
  rotation, and it is not recorded as delivered. After the updates-pause
  block, `standardAgentHandout` drops any RustDesk update and rotation, and a
  reinstall unless it is the migration (portal migration's flag, or this
  computer's own open request by its nonce). A rollout nonce, an operator's
  reinstall or an automatic update is dropped. Approved actions, patch
  scans, the terminal and MSA polls were already signed-channel only.
- **The console says so first.** Rotate password and Reinstall agent
  (`EndpointsService.refuseOnStandardAgent`) and Update agent refuse a
  standard agent with `409 STANDARD_AGENT_READ_ONLY` unless the gate passes
  (a reinstall also under portal migration, where it fetches the migration).
  Rotate-after-use skips standard agents (§182's list gains them). The
  automatic update schedule treats `retired` as `withhold`.
- **Legacy allowed cannot be set.** `setMode` refuses it with
  `LEGACY_ALLOWED_RETIRED` before any review is requested;
  `TrustChangeService.decide` refuses to approve a review asking for it
  before anything is claimed, and `apply` refuses it whoever approved.
- **A stored one is retired once.** `mode()` (and `onApplicationBootstrap`,
  so an upgrade never waits for a read) moves it by one conditional write
  from `legacy_allowed` to `signed_only`, portal migration off,
  `legacyRetiredAt` stamped, and only the read that made the write audits
  it: `PLATFORM_SETTINGS_UPDATED`, no actor, reason `legacy_allowed_retired`,
  before and after (`logOrFail`; a failed audit is logged as an error and
  the tightening stands). Open reviews asking for it are superseded and
  audited (`TRUST_CHANGE_DECIDED`, `SUPERSEDED`). 0170 adds the column and a
  CHECK that it is set only with `signed_only`.
- **The migration stays offered.** A retired server keeps the per-computer
  migration Legacy allowed allowed: `migrationBlock`, `scriptForNonce` and the
  automatic migration's `gate` accept `legacyRetired`. This **changes** two
  earlier checks on purpose: §43/§57's "Signed only without portal
  migration: refused, held and served nothing" and 0.37's "Signed only: the
  sweep does nothing" now read "unless Legacy allowed was retired there".
  §181's `mode()` order check names the new return shape. A server that
  chose Signed only is unchanged.
- **Pushing migration.** The Agent card says *Needs migration* with the
  existing Upgrade to full agent action, and Platform Admins see the count of
  standard agents left on Devices and Devices → Full agent
  (`GET /admin/update-trust/standard-agents`).
- **The test switch** `LEGACY_AGENT_CODE_TEST=on` is honoured only under
  `NODE_ENV=test` (`legacyCodeForTests`), keeps a stored legacy_allowed as
  0.193 had it for the suites that drive standard agents, and is exported
  by `run-e2e.sh` and `compat-agents.sh` and set by `e2e-ui.mjs`. Nothing
  under `apps/api/src` reads it elsewhere, and nothing under `deploy/` sets it.

Proof: `e2e-standard-agent-read-only.mjs` (port 4891, 4892–4893 reserved, in
`run-e2e.sh`, without the switch): a stored legacy_allowed retired at
start-up and audited once across racing reads and a restart; setting it
refused, approving an old review refused; a standard heartbeat accepted with
its live sample and read-only collection; no update, reinstall or rotation
handed out (a staged one stays staged); the console refusals; a signed
agent still rotated; the migration offered and handed out by nonce. Unit:
`unit-update-trust-default.mjs`, `unit-agent-migration.mjs`,
`unit-auto-migration.mjs` (in CI).
**No real Windows computer has run a standard or signed agent against this release.**

§196 (0.203) is the per-route control declarations
(`sec.route-inventory-declared-controls`, `docs/access-control.md`,
`docs/route-inventory.json`). §166 made every route declare how it is
authorized. **Every route now also declares its step-up, its signed approval
and its object-level scope, and the declarations are checked against the
compiled code.**

- **Three declarations, each required**, on the handler or (as a default
  for every route of the class that declares none) on the class; a
  handler's replaces the class's. `@StepUp('key', …)` or `@NoStepUp()`: the
  confirm catalog keys the route may ask for, conditionally or not.
  `@SignedApproval('plan' | 'policy')` or `@NoSignedApproval()`: the route
  submits a job plan (`createPlan`, the signer's `submit` / `submitRetry`)
  or a patch policy (`submitPolicy`) for the approval signer.
  `@ObjectScope(kind, …)`: `endpoint`, `customer`, `user`, `filtered`,
  `owner`, `peer` and `platform` are what the code does;
  `own-account` and `credential` are declared exactly where the route's
  §166 access gives them, and `platform` must be declared wherever it does;
  `none` stands alone, and on a route with a path parameter only on
  `OBJECT_SCOPE_NONE_ROUTES` with its reason (twelve public routes from 0.204, whose
  parameter names a script, a download, a nonce, a slug, a platform or a signed file).
  The rule is `common/route-controls.ts`; only
  `decorators/route-controls.decorator.ts` sets the three metadata keys.
  The decorators change no behaviour.
- **The bootstrap half.** `RouteControlsInventory` walks Nest's controller
  table and the API refuses to start when a route lacks a declaration,
  names a key outside the catalog or an unknown kind, declares a
  structural kind its access does not give (or omits one it does), declares
  an unreviewed `none` on a parameterised route, or a reviewed entry names
  no route. It logs the count per control. It cannot read the code, only
  what the code says about itself.
- **The static half** (`scripts/lib/route-controls-analysis.mjs`, run by
  `gen-route-inventory.mjs` in CI and by `unit-route-controls.mjs`). It
  reads `dist` and follows each handler's calls up to twelve hops (past the
  fixed point; findings stop changing at five): `this.<svc>.<m>(` to the
  injected service by its constructor parameter type, `this.<m>(` to the
  class's own or inherited method, a bare call to a function at the top of
  the same compiled file, and `(0, mod_1.fn)(` to a function another file of
  the API exports. It does not descend into AccessControlService, whose
  calls are what it looks for. In what it reaches it finds the step-up
  keys (`assertFresh(… { action })`, `stepUp.assert(req, '…')`,
  `FreshAuthNeeded('…')`, a catalog key handed to a wrapper whose own body
  asserts with a variable action, and `fresh.auth.passkey` where
  `phishingResistant` is set), the signer calls and the scope calls and
  comparisons. **What it finds must equal what the route declares**, apart
  from `STATIC_REVIEWED`: `unseen` (a control the route has that the
  reading cannot see; the route must declare it) and `unreachable` (a
  control on the route's path that this route can never trigger; the route
  must not declare it). Each entry has its reason. 0.203 has three, all
  `unreachable`: a ClientSt0r proposal and fix are refused in direct mode
  before `actions.direct` would be asked, and the public API's enrolment
  passes `via: 'api-key'`, so `enrollment.create` is never asked.
- **What the static half cannot see, and so never claims.** A call through
  a variable, a callback or an object other than `this`; a provider
  injected by token or `forwardRef` (its parameter type is not a class); a
  module outside `dist`; code reached only by an event, a queue or the
  worker. A found call is *reachable*, not proof that it runs on every
  path or that its result constrains the lookup the route makes: a
  `resolveScope` computed and then ignored still counts as `filtered`, and
  `owner` is a pattern (a record compared with, or looked up by, the
  caller's business or user id), not a proof of ownership. An empty
  finding on a route is not proof of no check, only of none the reading
  recognises. The bootstrap half and the static half disagree only when a
  build is checked by one and not the other; CI runs both on the same
  `dist`.
- **Seeded from the reading.** 0.203's 880 decorator lines were written
  from the static half's own findings (majority value on the class, the
  rest on the handler), so on the day they were written the two agree by
  construction; what was read by hand is every difference the reading
  could not settle (`STATIC_REVIEWED`), every parameterised route with no
  scope call or comparison it recognises, and samples of the rest. The
  check earns its keep from here on: a route added, or a step-up, signer
  call or scope check added or removed, fails CI until the declaration
  moves with it. Against 0.198's two-calls-deep columns, 44 routes
  gained a step-up key; one lost one, by review (`enrollment.create` on the
  public API's enrolment, which can never ask it); and four gained signed approval:
  `SoftwareController.quickInstall` and `DeviceBulkController.run`
  (`plan`), `PatchingController.createPolicy` and `createSeries`
  (`policy`). Every confirm catalog key is declared by at least one route.
  Every parameterised route with no scope call or comparison the reading
  recognises was read: the ten on the reviewed list are public by design,
  and none was a missing check.

Proof: `unit-route-controls.mjs` (CI, the same step as the route
inventory): the rule, the bootstrap refusal, every route of the build
declared and equal to what its handler reaches, every catalog key
declared, and mutations of the real build caught (a step-up declaration
removed, a fake one added, a signed approval dropped or faked, an endpoint
scope undeclared, a declaration deleted outright, a reviewed-unreachable key
declared anyway). The API started against a scratch database with the
count line logged. **A declaration is a reading of the code, not a test of
it: no route's declared controls have been exercised on a real server.**

§197 (0.204) is the verified Linux and macOS install (`sec.posix-install-trust`).
Until 0.204 the only install was `curl … | sudo bash` from the portal, so
whoever could serve the portal's address and TLS ran code as root on every
Linux and macOS computer added. The Windows signed agent has refused that
since 0.24; the POSIX side had only the RustDesk package digest (§179).

Now the release signer signs three more targets from the release commit, with
`{version, commit}`: `linux/install.sh` and `macos/install.sh` (the existing
installers, built by `buildLinuxInstaller`/`buildMacosInstaller` in
`public/posix-installers.ts` with `{ mode: 'signed' }`), and
`posix/bootstrap.sh` (`tools/posix-installer/rem0te-install-verified.sh`, byte
for byte). `build-signed-posix-installers.mjs --from-source` builds them from
the `git archive` copy as the checkout's owner, transpiling only relative
modules in `src/public` and refusing any other import. Nothing about one server
or one computer is in a signed byte: the relay host and key and the enrolment
token are the command's arguments, and the RustDesk version and digests come
from `GET /public/install/posix/params/:platform` as data. The signed
installer's `paramsBlock` checks each value from the environment against a
spelled-out character set and length before its first use, and the runtime
digest prelude keeps only 64 lower-case hex characters. The embedded variant
the old routes serve is byte-identical to 0.198's.

The command the console shows pins two values: the SHA-256 of the bootstrap
(checked by `sha256sum -c` or `shasum -a 256 -c` before it runs) and the
SHA-256 of `1.root.json`, the root the Windows agent embeds. Both are printed
by `sudo rem0te-signed-status` from the published directory on the server, so
an operator can check them once without the portal. The bootstrap then: proves
its openssl verifies Ed25519 with an RFC 8032 vector and refuses one that
accepts a damaged signature; refuses a root whose SHA-256 is not the pin
before reading anything else; walks newer roots, each signed by a threshold of
the previous root's keys and of its own; verifies timestamp, snapshot and
targets each by a threshold of the keys the root names for that role, over the
canonical bytes `GET /public/updates/posix/<stem>.signed` serves
(`update-trust/posix-meta.ts`, pure: go-securesystemslib's cjson rules), each
unexpired, each the version its parent names, none older than the versions
it recorded last time (`/var/lib/rem0te/install-trust.state`,
`/Library/Rem0te/install-trust.state`); and only then downloads
`<platform>/install.sh`, refuses it unless its length and SHA-256 are the
signed ones, and runs it with the values in its environment. The portal is a
mirror: canonical bytes it gets wrong fail a signature. Refusing the old routes
server-side would add nothing against this threat (an attacker who serves the
portal's TLS serves those routes too), so the control is the command: Add
device and Deploy agents show the verified one whenever it is published, label
the one-liner as unverified, and in `signed_only` offer only the verified one
(`posixInfo`'s `legacyOffered`).

What the portal still chooses, and why it is data: the RustDesk version (the
package is fetched from github.com over HTTPS and must match GitHub's digest,
so at worst an older genuine release; `sec.posix-rustdesk-signed-digest` would
sign them). With no state file — the first install on a computer — a replay of
older signed metadata is bounded by the timestamp's lifetime (7 days), as for
any TUF client's first update. macOS's own `/usr/bin/openssl` (LibreSSL 3.3)
cannot verify Ed25519: the bootstrap uses Homebrew's `openssl@3` or `--openssl`,
and otherwise, from 0.229, its own JavaScript verifier under `osascript`
(below); with neither it stops before installing.
**It has never run on a real Linux or macOS endpoint**: the proof is
`unit-posix-verify.mjs` (no database, no Go: a repository signed with Node's
Ed25519, the bootstrap under dash, bash and BusyBox sh with mawk, gawk and
BusyBox awk, every refusal) and `e2e-posix-verified-install.mjs` (a scratch
API serving a repository the Go release tool signed with throwaway keys: the
served canonical bytes verify with the pinned root's keys, a genuine installer
runs as far as its root check, a changed installer, a wrong pin, an expired and
a rolled-back timestamp are refused, a root rotation is followed). The checks
hold the order of the bootstrap's steps, that it evaluates nothing it fetched,
the parameter checks, the purity of `posix-meta.ts`, the three signed targets,
`legacyOffered`, and that CI runs both suites.

§197 (0.229) adds macOS's verifier (`sec.posix-install-macos-verifier`). A
Mac without Homebrew's OpenSSL had no Ed25519 verifier, so the verified
install stopped there. Neither alternative was available: a notarised helper
needs an Apple Developer ID, and Swift/CryptoKit needs the Command Line
Tools, which stock macOS lacks. Stock macOS does have `/usr/bin/osascript`,
whose JavaScript for Automation is JavaScriptCore with BigInt (macOS 11 and
later). So the bootstrap carries an Ed25519 verifier in JavaScript, written
out from between its `REM0TE_ED25519_JS` markers, inside the bytes its pinned
SHA-256 covers. It is used only when no openssl passes the known-answer
check. `ed25519_ok` gives it the key, the signature and SHA-512(R || A || M)
as hex: LibreSSL computes the SHA-512, and no message byte passes through
`osascript`. A signature counts only when the output is exactly
`rem0te-ed25519: valid`. The verifier is strict RFC 8032. Key and signature
must be lower-case hex of exact length. S must be below L. A must decode: y
below p, on the curve, and not negative zero. The encoding of [S]B - [k]A
must equal R's 32 bytes, which is cofactorless, as OpenSSL and Go verify; a
non-canonical R can never equal an encoding. The one `true` is that final
comparison. Before use, the verifier, `osascript` and the openssl computing
the SHA-512 must together pass `verifier_works`, the same known answers as
openssl: RFC 8032 TEST 2 accepted, a damaged signature refused, and, new in
0.229 for both paths, the genuine signature over another message refused.
An `osascript` that accepts anything, one that errors, or a wrong SHA-512
is never used. `--openssl PATH` that fails is refused, with no fallback.
None of this changes the chain: every refusal above holds through either
verifier.

It differs from OpenSSL in one class only: keys that are not canonical (y
at or above p, or x = 0 with the sign bit). RFC 8032 5.1.3 refuses those and
so does this verifier, as the Windows bootstrap's does (§204). OpenSSL 3
accepts them, so this verifier is stricter there, never looser, and no
release key is one. The proof is `unit-posix-ed25519-js.mjs` (CI). It takes
the bootstrap's own lines and runs them under Node in an empty context,
against Node's crypto.verify. The cases are all five RFC 8032 Ed25519
vectors, 400 random keys and messages with a damaged copy of each, S = L, S
+ L, S + 2L, 2^256 - 1, the eight small-order points, mixed-order keys
(valid only cofactored, and valid cofactorless), non-canonical and off-curve
A and R, and malformed input. Every disagreement must be in that one class.
`unit-posix-verify.mjs` and `e2e-posix-verified-install.mjs` (the release
tool's signatures) run the bootstrap with a LibreSSL stand-in first on PATH
and Node standing in for `osascript` (`lib/posix-jxa-standin.mjs`): a
genuine install under every shell, and the refusals through it. **Node is not
`osascript`: the JavaScript has never run under real `osascript` on a real
Mac.** It ran once by hand under JavaScriptCore (Bun 1.2.21, all cases
agreeing, about 7 ms a verification). That is not osascript's JavaScriptCore,
and TCC and headless root have not been tried. The reasons they should not
bite: nothing here sends Apple events or touches a protected folder, and
`osascript -l JavaScript` is commonly run as root by MDM scripts. They are
reasons, not evidence.


§199 (0.205) is the rotate-after-use queue: every due computer is reached,
one instance sweeps, failures are retried and reported
(`sec.rotation-queue-fairness`; the owner's security audit of 2026-12-15,
finding 2; `docs/connecting.md` "Rotate after use"). Nothing is relaxed:
the conditions for staging a rotation, its one conditional write and its
audit row are §182's, unchanged.

- **The finding was real.** 0.194's sweep (`RotateAfterUseService.sweep`)
  read `take: 200` releases, oldest first, and only then dropped Linux and
  macOS computers, holds not yet passed, policies that are off, releases
  already acknowledged and paused customers. Each of those keeps matching,
  so 200 of them sorting first starved every eligible computer behind them
  for good, silently. The dashboard's overdue-rotation read had the same
  shape: `unresolvedRotations` read the first 1,000 pending rotations by name
  and filtered `overdue` afterwards.
- **The database decides first.** The sweep's page is one parameterised
  `$queryRaw` that keeps, before its `LIMIT`: a release at least an hour old,
  none staged, a device secret, no acknowledgement since the release
  (`rotationAckAt < passwordDisclosedAt`), assigned and not archived, no
  `MsaManagedComputer` row, not Linux or macOS (a pattern that may let
  through a name `readOnlyAgentOs` refuses, never the reverse), the §194
  standard-agent rule, and no job in back-off or given up for this release.
  The guard after the read (`readOnlyAgentOs`, the standard-agent rule,
  `jobWaits`) is kept.
- **Fair for the rest.** The policy's hours and a containment pause are
  decided page by page (`remote-access/rotation-queue.ts` `runPass`, pure)
  in id order from a persistent cursor (`RotateAfterUseSweep.cursor`) that
  wraps to the start. A pass visits at most 2,000 rows and stages at most
  200, and stops on the row that reached the cap, so every row the database
  lets through is visited within `passesToVisit(n)` passes.
- **One instance.** A pass first takes the sweep row's lease with one
  conditional `UPDATE` on the database's clock (free or expired), renews it
  every page only while it is still its own, saves the cursor only while it
  is still its own, and frees it at the end. A lease left by an instance that
  died runs out after two minutes. The staging write stays conditional, so
  even two sweeps could not stage one computer twice.
- **Retries, bounded, and the truth about them.** A staging that throws is
  recorded on `RotateAfterUseJob` (attempts, the last error, at most 200
  characters, when to try again) and retried after 5, 10, 20 and 40 minutes;
  the fifth failure is `failed` and that release is not tried again. A
  later release starts again. Migration 0171 holds the states, the five
  attempts and the error's length in CHECKs. Staged is not done: only the
  device's acknowledgement is (§153). The remote access overview counts
  pending, overdue, retrying, failed and held; the work queue's
  `rotation_overdue` reads overdue in the database, oldest first, and
  lists each failed rotation after use, never grouped under the words for a
  staged one. No email or webhook is sent for either yet
  (`sec.rotation-overdue-notify`).
- **What the sweep writes.** Only its own rows, `RotateAfterUseJob` and
  `RotateAfterUseSweep`. It writes no `RustdeskNode` and no password;
  staging is still `EndpointsService.stageRotationAfterUse`. §182's check
  says this in place of "writes nothing itself", and reads the database
  conditions from the query (0.205).
- `ROTATE_AFTER_USE_RETRY_BASE_SECONDS` is read only under `NODE_ENV=test`.

Proof: `unit-rotation-queue.mjs` (in CI: 3,000 modelled computers, 1,500
never-staged sorting first, every due one staged within the bound and once,
the cap, the wrap, a computer due behind the cursor, 200 failing ahead of
the rest, the back-off and its bound, the database pattern against
`readOnlyAgentOs`) and `e2e-rotation-queue.mjs` (ports 4894 and 4895, in
`run-e2e.sh`: 3,001 computers in a scratch database, 0.194's query reading
none of the due ones, two API instances, all 1,100 due staged once within
the bound, the wrap, five failing stagings backing off 1, 2, 4, 8 seconds and
stopping at five, the overview's counts, the work queue's overdue and failed
rows, and the lease holding both instances off until it runs out).
**No rotation has been staged by this queue on a real server or acknowledged by a real device.**

§200 (0.206) is independent review for high-risk scripts
(`sec.script-high-risk-review`) and the automatic proposal queue
(`sec.script-proposal-queue`). It **partly reverses §187** on the owner's
decision of 2026-12-15. A version that needs an independent review is no
longer approved when it is saved. That is a high-risk version, a version
whose exact content (SHA-256) was declared high risk in any version, or one
that lowers a script's risk from high (`reviewRequired`, migration 0172,
`definition.ts reviewReason`). It waits In review until someone who
contributed none of it approves it, over the hash their page showed. Direct
mode does not let its author review it. Any change is a new version that
needs its own approval. Low and medium risk are still approved on save, as
§187 decided. The checks hold:
- 0172 fixes `reviewRequired` when a version is written. Its trigger computes
  the same rule in SQL and refuses a version written with less, any change
  to the flag, and an automatic or self-reviewed approval of a version that
  has it. `autoApprove` stops such a version at IN_REVIEW, audited as
  `SCRIPT_VERSION_HELD_FOR_REVIEW`, and `approveWaiting` never touches one.
  `review()` refuses its contributors after the direct-mode probe
  (`same_person_review_required`). For such a version, the authors of an
  unreviewed base count as contributors (`reviewContributors`);
- the risk is in `definitionSha256`, and the approval binds `contentSha256`.
  Relabelling high-risk bytes as low, editing a high-risk version down to
  low, or editing from an older low version all need a second person;
- nothing already approved is revoked. A version approved automatically or
  self-reviewed before 0.206 that now needs review keeps its status and any
  live entry, so its runs and schedules keep going. It is shown as *not
  independently reviewed* (version page, list, pending approvals, the Run
  panel, `/healthz`) and is never proposed automatically. An independent
  reviewer may countersign it through the same review route: a
  `ScriptCountersign` row, written once by a non-contributor over its own
  hash (0172 trigger) and audited as `SCRIPT_VERSION_COUNTERSIGNED`. That
  makes it proposable, naming the countersigner to the signer;
- `proposable()` (access.ts) gates every proposal: the sweep's SQL
  (`proposal-sql.ts ELIGIBLE`), its re-read, `propose()` (409
  `INDEPENDENT_REVIEW_REQUIRED`, asked before the signer), and
  `sendProposal` itself;
- the approval signer refuses a high-risk proposal whose `reviewedBy` is the
  automatic approver or a contributor, in every mode
  (`independent_review_required`, `admitScriptProposal`). It holds even if
  the portal does not. The signer cannot verify the library's record: a
  portal that lies about the reviewer gets past this, as it could before,
  and in direct mode nothing else stops it. The agent verifies the signed
  plan's script block, the content hash, the arguments and SAME_PERSON
  against the plan's approvers (`internal/action/script.go scriptPrecheck`).
  It does not look at risk or review, by design, because older approvals
  must keep running;
- the queue: eligibility is decided in the database (the newest approved
  version of an undeleted script, no entry, proposable, not leased, not
  backing off, not given up). The sweep walks it from a persistent cursor
  (`ScriptSweepCursor`) in batches of 50, and the revocation of deleted
  scripts walks its own cursor. Nothing ahead in order can starve a version
  any more. Each proposal is a `ScriptProposalState` row, claimed by a
  conditional write under a lease. Its allowlist id and its exact bytes are
  chosen once and resent verbatim, so a proposal the signer stored but the
  portal never recorded is recognised (`recovered`), never duplicated. The
  entry's id is its primary key, so two instances record one entry.
  Refusals back off (1 minute doubling to 6 hours) and give up after 8
  attempts, or at once for a refusal that cannot change. Each attempt keeps
  its last error, and giving up is audited
  (`SCRIPT_ALLOWLIST_PROPOSAL_FAILED`). `/healthz` (with its token) and
  `rem0te-external-check.py` report waiting, retrying, failed, not
  independently reviewed and pending revocations.

`e2e-script-high-risk.mjs` proves each of these against a scratch database
and a loopback signer in direct mode: 630 superseded, backing-off and
unreviewed versions ahead of an eligible one, two sweeps at once, and an
interrupted proposal. A signer entry orphaned by the old bug before 0.206
cannot be found from the portal, because the signer's internal API has no
listing route. Its operator sees it with `script list`. No plan names it,
because the portal names only entries it recorded
(`sec.script-proposal-orphans`).

§201 (0.207) is rotation after access is revoked, the refusal of a revoked
person's credentials, and status from the device (`sec.offboarding-rotation`,
`sec.credential-release-audit-first`, `sec.session-termination-status`).
Until 0.207 a permanent RustDesk password shown to a technician kept working
after their access went, unless someone running the Offboarding page ticked
that computer: suspending a person, removing them, revoking or letting expire
a technician assignment or a per-computer grant, or removing them from a
technician group staged nothing. Now every one of those paths emits an
`AccessRevokedEvent` (`offboarding/access-revocation-events.ts`, eleven call
sites), and `RevocationRotationService` stages a rotation, through
`EndpointsService.stageRotationAfterRevocation` (one conditional write; the
`ENDPOINT_CREDENTIAL_ROTATION_STAGED` row, source `access_revoked`, with
`logOrFail`; the staging taken back if that row cannot be written), on every
computer whose password was disclosed to that person (their own non-denied
`ENDPOINT_PASSWORD_REVEALED` rows: a reveal, a Connect script, a launcher
grant that carried it) and that the device has not acknowledged a rotation
for since. Never on a computer they still reach another way
(`planRevocationRotation`, pure), a Managed Secure Access, Linux, macOS,
read-only standard-agent, unassigned or archived one, or one without a device
secret: those are recorded as *not staged* with the reason, and a `remote`
pause holds it. Offboarding stages these without being asked. What was
staged, failed, held or not rotatable is an automatic offboarding case per
customer, audited (`ACCESS_REVOCATION_ROTATIONS`). Its status is read from
the device: *staged*, *handed to the device*, *confirmed by the agent at*
(the acknowledgement), *failed* (a staging refused, or a confirmation whose
digest did not match, now recorded as `ENDPOINT_CREDENTIAL_ROTATION_FAILED`),
*overdue* after 24 hours. **Nothing says a rotation is done before the
agent's confirmation, and nothing says a session ended unless the agent
reported it**: a Managed Secure Access session of the person is revoked by
the MSA module's own listener (with `MSA_GRANTS=on` only; MSA still exports
nothing) and is shown as ended only from the grant's `endedAt`; a Legacy
session cannot be ended by Rem0te and the case says so, naming *Unlock remote
desktop* as the only way (all sessions on the device at once). Credentials are
refused at once after a revocation because every redemption re-authorizes
(grants, launcher tokens, MSA release) — proven again here, with a stolen
grant and launcher token. Audit before release: every path that hands out a
password, a one-time password or a grant writes its row with `logOrFail`
first (§155); the launcher's token redemption, which answered with its
session's report credential after a best-effort row, now writes
`LAUNCHER_TOKEN_USED` with `logOrFail` before it answers. **None of it has run
on a real Windows computer or a real RustDesk session**: the proof is
`unit-revocation-rotation.mjs` and `e2e-revocation-rotation.mjs` (a scratch
API and a simulated device).

§201 (0.228) is the end-to-end proof of the Managed Secure Access side of
§201 (`sec.offboarding-msa-revocation-proof`). `e2e-msa-revocation.mjs`
starts a scratch API with `MSA_GRANTS=on`, a grant key made through the real
route and a stand-in signed repository, gives each person a live grant
through the real Connect and a simulated polling agent, and drives every
trigger `AccessRevokedEvent` carries through its own route (the two expiries
through the sweep, with `expiresAt` written into the past). For each: the
grant is `revoked`, reason `technician`, by the system; the device's next
poll carries a signed revocation the agent's verifier accepts that ends
exactly that grant, and never the grant itself; every other grant is
exactly as it was. A computer the person still reaches company-wide, the
same technician's grant in a business they did not lose, and bystanders are
untouched. With the switch unset the same routes succeed and nothing in MSA
changes. It found one defect, fixed here: the `MSA_SESSION_REVOKED` row of
such a revocation had no actor and no reason beyond `technician`, so nothing
tied it to the suspension or offboarding that caused it. It now carries
`trigger`, `subjectUserId` and `causedById` (null for an expiry), and stays
the system's (no `actorId`, `revokedById` null). Changed in 0.303.5 at the
owner's decision of 2026-12-27: a session revoked because the launch policy
narrowed (§229) also records `exceeded`, the closed names of the terms it
exceeded (`control`, a permission, `consent`, `session_limit`,
`launch_refused`), and `launchRefusal`, a refusal's code. The check pins that call
and that audit, and requires an e2e case for every trigger in
`REVOCATION_TRIGGERS`, read from that list. **It proves what the portal and a
simulated agent's poll show; no real device or RustDesk session has been
through it.**

§201 (0.230) closes the gaps 0.228 found (`sec.access-loss-event-gaps`):
the paths that narrow a person's access rather than take it away outright
now emit `AccessRevokedEvent` too, twelve new triggers. `group_deleted`
(the delete cascades, so the group's assignments and members are read
first) and `group_narrowed` (a group's capabilities are what its custom
assignments with none of their own grant); `capabilities_narrowed`, from
both capability routes and from setting a Business User's level again, which
resets them; `owner_demoted`; `platform_admin_removed`; `access_reset` (the
account is back to invited); `access_mode_restricted` (company-wide to
assigned users only, for the customer's Business Users); `computer_access_narrowed`
(a per-computer grant re-granted with a window that does not hold now);
`computer_archived` (nobody connects to an archived computer, a Platform
Admin included); `business_disabled` and `business_archived` (for the
customer's members and technicians); and `preset_narrowed` (a preset that
stops granting inventory view, applied directly or through a reviewed trust
change). Each fires only on a real narrowing: a capability change only when
it loses `computers:view`, `computers:connect` or `computers:edit`
(`reachCapabilitiesLost`, the only capabilities either listener's reach
depends on), a level change only from owner to not, a mode change only from
company-wide, a customer or computer only when it was not disabled or
archived already. The event names whom and where; the listeners still decide
computer by computer from the person's live access after the change. To make
that decision right for a narrowing, `MsaSessionService.personStillReaches`
now asks what Connect itself asks of the person: nobody keeps a session on an
archived computer; a member needs `computers:view` and `computers:connect`;
a technician needs view from a grant on the computer and a grant there that
can start a session at all (a preset, or a custom grant with
`computers:connect`). A launch-policy refusal of the moment (a pause, a
schedule hour, a mode) is not a loss of access and revokes nothing.
`e2e-msa-revocation.mjs` drives every new trigger through its own route, each
first as a widening or a no-op that must change no grant, and shows what
must survive (a demoted owner's company-wide computer, a former Platform
Admin's company-wide computer of their own business, the same person's grant
on another computer or customer); `e2e-revocation-rotation.mjs` shows four
of them staging a disclosed password's rotation. Removing platform
permissions is not a trigger: none of them (`technicians:manage`,
`approvals:review`, `scripts:enable`) reaches a computer. **As in 0.228, only the portal and a simulated agent's poll are
evidence; no real device or RustDesk session has been through it.**

§202 (0.208) is the 2026-12-15 audit's findings 4 and 6: no new legacy
enrolment, and the customer and endpoint isolation review
(`sec.legacy-enrollment-closed`, `sec.isolation-review-1215`,
`docs/rustdesk-security.md` "Customer and endpoint isolation").

- **No new computer gets the standard agent.** §194 left one door: a server
  with no signed repository (*Unsigned*) still served the standard installer
  from `windows.ps1`, with a token or without, so a new Windows computer
  could be enrolled as an agent that verifies nothing, read-only from its
  first heartbeat with no signed agent to migrate to. Now `windows.ps1`
  builds the standard installer only when `gateForHeartbeat('legacy')`
  passes, which `standard-agent.ts` allows only under the NODE_ENV=test
  switch; otherwise it serves `STANDARD_INSTALL_CLOSED`, which runs nothing.
  A token with a published signed agent installs the signed agent (0.39), and
  the `.exe` and `.msi` were already signed-agent only. There is no override,
  explicit or not: the owner refused `legacy_allowed`, and an override would
  be that by another name. `GET /public/install/posix/info` carries
  `windowsSignedAgent`, and Add device draws no Windows command without it.
- **Reduced-security endpoints are marked.** A standard Windows agent reads
  *read-only, needs migration* in the device list's Agent column, its device
  page chip is a warning (*Standard agent (read-only)*, saying it cannot
  verify what the portal sends), and a Platform Admin's dashboard header
  counts them (the §194 notice, in one line), beside the Devices and Full
  agent notices.
- **What already held, read for finding 4.** The signed agent trusts only
  its embedded root (`internal/trust/client.go`: go-tuf, metadata persisted,
  so rollback and freeze fail across restarts; a RustDesk downgrade needs the
  signer's `allowDowngrade`, `agent.go` stage2); an approved action is run at
  most once per job (`internal/action/action.go`, the journal), inside its
  signed window, for this computer's device-secret hash and this agent's own
  SHA-256; revocations are sequenced (`revocation.go`); the portal, the
  approval signer and the release signer hold separate keys. No path falls
  back to unsigned execution: a verification failure is returned as an error
  (`trust.New`), the unsigned bootstrap stub is gone (0.193), the `.exe` and
  `.msi` refuse without a signed agent, and every code-running heartbeat
  answer to a standard agent passes `standardAgentHandout`.
- **No secret in a log line or an audit record.**
  `scripts/lib/secret-logging.mjs` reads every `this.log`, `this.logger`,
  `log`, `logger`, `Logger` and `console` call and every `meta: { … }` under
  `apps/api/src`, comments removed and string text dropped, and fails on an
  identifier whose last name is a secret's (password, token, secret, key,
  passphrase, OTP, cookie, credential and their forms) used as a value. Used
  as a yes/no (`!!x`, `!x`, `x ?`, `x === …`, `x && …`) it passes. A `meta`
  that is a whole object is a finding unless it is on `WHOLE_META_REVIEWED`
  with what it holds (six sites: three tenant DTOs, a site's, a note's, PSA
  ids, a support request's detail and a script version's summary); a name
  that matches but is not a secret is on `REVIEWED_VALUES` (one: a count of
  routes). No file or directory is excluded. The check proves itself on
  synthetic sources (a password in a log line and in meta, an unreviewed
  whole object, a yes/no that must pass) and fails on a stale review entry.
  On 0.208 it found nothing in 703 files. It cannot see a secret behind a
  variable with an innocent name, an `Error` whose message carries one, or a
  shorthand `{ meta }` built elsewhere.

Proof: `e2e-isolation-review.mjs` (port 4900, 4901 reserved, in `run-e2e.sh`
before `device-secret-rotation`, without the test switch and with no signed
repository): positive controls on the granted computer; a Business User
given one computer and a technician assigned one computer are refused the
other computer of their customer and another customer's on every route
family (23 routes each), a Business Owner another customer's; a transfer of
another computer addressed through a permitted one, another customer's
alerts, scripts and policies by id are 404s and in no list; moving a
computer across customers or sites is refused; an API key is refused every
console route and, on the public API, another customer's computers; no
response carries a password or a hidden computer's RustDesk ID, and no
audit row or API output a password; and `windows.ps1` on an Unsigned server
serves the refusal with a token, with the path token and without one.
**No real Windows computer has run against this release.** The isolation
suite runs against a scratch database; no route was refused on a real
server.

§203 (0.208.1) is the winget index CI found in its scratch database
(`ops.e2e-winget-index-leftover`): on 2026-12-14 e2e-software-catalog
refused to start because the database already held a winget index, thirty
minutes after e2e-software-browse had passed and removed its own.
`e2e-credential-release.mjs` (0.164) removed every inherited `*_SWEEP`
switch before starting its API and turned only four back off, so the
`WINGET_INDEX_SWEEP=off` that `run-e2e.sh` exports never reached that API.
Thirty seconds after it started, the index sweep downloaded the real winget
community index from the internet. The suite runs for about 40 seconds, so
whether the read finished and wrote its 10,000-odd rows before the suite
stopped the API was a matter of timing, which is why the next run passed.
That also broke the rule that no test reaches a real outside service. The
suite now turns every sweep the API reads off, as `e2e-route-access.mjs`
does. The check reads every script in `apps/api/scripts` that strips the
inherited switches and fails unless `WINGET_INDEX_SWEEP` is set off again
after the strip; it also checks `run-e2e.sh` still exports it and that the
index URL can still be replaced only by a loopback address. The proof is
CI's own e2e job: e2e-software-catalog runs after e2e-credential-release on
the same database and refuses a leftover index.

§204 (0.209) is the verified Windows first install
(`sec.windows-install-pinned-bootstrap`; the 2026-12-15 audit review,
finding 4: an independently trusted bootstrap). Until 0.209 a new Windows
computer's install came from the portal over TLS: `irm … | iex` served a
short script that downloads the signed agent and checks it against a
SHA-256, but the portal wrote that SHA-256 into the script, and the `.exe`
and `.msi` are downloads from the same address. Whoever could serve the
portal's address and TLS ran their own program as an administrator on
every Windows computer added. Once installed, the signed agent trusts only
its embedded root; the first step was the gap. Linux and macOS closed it in
0.204 (§197); this is the same for Windows.

The release signer now signs a fourth file from the release commit, with
`{version, commit}`: `windows/bootstrap.ps1`, which is
`tools/windows-bootstrap/rem0te-install-verified.ps1` byte for byte (built
by `build-signed-posix-installers.mjs` into `windows-bootstrap.ps1` and
added by `rem0te-signed-publish`). Nothing about one server or one computer
is in it. `GET /public/install/windows/bootstrap.ps1` serves the signed
target, and `GET /public/install/posix/info` adds `windowsVerified`,
`windowsBootstrapSha256` and `windowsLegacyOffered`. `sudo
rem0te-signed-status` prints, under *Windows*, the root pin (the same
`1.root.json` SHA-256 the POSIX command pins) and the bootstrap's SHA-256,
read from the published directory with no portal TLS in between.

The console's command is one line for an elevated PowerShell (Windows
PowerShell 5.1 or PowerShell 7; `windowsVerifiedCommand` in
`apps/web/lib/posix-verified.ts`). It downloads the bootstrap into memory,
compares its SHA-256 with the pinned one, and only if they match runs those
same bytes as a script block, with `-Portal`, `-RootSha256` and `-Token`:
nothing is written to disk between the check and the run, there is no `irm
| iex` and no execution-policy change, and a mismatch prints *Refused* and
runs nothing. The bootstrap then, in this order:

- **proves its verifier.** Windows PowerShell 5.1 (.NET Framework) has no
  Ed25519, so the bootstrap carries one: RFC 8032 verification in
  PowerShell with `System.Numerics.BigInteger`, cofactorless as Go's
  `crypto/ed25519` verifies (`[S]B - [k]A` must encode to exactly R), with
  S below L and A decoded strictly (y below p). Before it trusts it, it
  checks RFC 8032 tests 1 to 3 and two damaged signatures; any wrong answer
  stops the install. It is not constant-time, which verification of public
  data does not need;
- **refuses a root whose SHA-256 is not the pin** before it reads anything
  else, then walks newer roots (each signed by a threshold of the previous
  root's keys and of its own) and verifies timestamp, snapshot and targets
  each by a threshold of the keys the root names for that role, over the
  canonical bytes `GET /public/updates/posix/<stem>.signed` serves (§197's
  view, unchanged), each unexpired, of its own type, the version its parent
  names, and never older than the versions it recorded last time
  (`HKLM\SOFTWARE\Rem0te\InstallTrust`, which only administrators can
  write);
- **downloads `windows/rem0te-agent.exe` by its signed digest**, refusing it
  above the signed length and unless its length and SHA-256 are the signed
  ones;
- **only then runs it**, from a new folder under ProgramData whose ACL is set
  to SYSTEM and Administrators (inheritance removed) before the file is
  written, re-hashing the written file first: `rem0te-agent.exe install
  --portal <host> --token <token>`. The agent verifies everything after
  that against its embedded root, as since 0.24.

Every failure is a refusal that names its cause and ends with *nothing was
installed*; there is no fallback to an unverified download, and the script
evaluates nothing it fetched except, in the command, the pinned bootstrap
itself. Run as a file (`-File`, for Group Policy, Intune or an RMM) its exit
code is the result; run from the command it sets `$LASTEXITCODE` and never
calls `exit`, which would close the person's window. Add device and Deploy
agents show the verified command whenever it is published and label the
others *unverified*; in `signed_only` they offer only the verified command
for Windows (`windowsLegacyOffered`): no `irm | iex`, `.exe` or `.msi`, each
of which trusts the portal's TLS. As for §197, refusing those routes
server-side would add nothing against this threat (whoever serves the
portal's TLS serves them too), so the control is the command.

What the portal still chooses: the relay host and key the agent pins at
first install come from `windows-params.json`, from the portal
(`sec.windows-install-relay-pin`); the agent's own checks on the installer,
RustDesk and the tray are unchanged. With no record on the computer — the
first install — a replay of older signed metadata is bounded by the
timestamp's lifetime (7 days). The pins on the page arrive over the TLS the
command guards against: they are worth what comparing them once with
`rem0te-signed-status` makes them worth. **It has never run on a real
Windows endpoint**: the proof is `unit-windows-verify.mjs` (CI, under
PowerShell 7 on Linux: the RFC 8032 vectors, derived from the RFC's secret
keys, 40 Node signatures and 45 forgeries including S + L; the bootstrap
against a Node-signed repository through `posix-meta.ts` with every
refusal and a root rotation; the console's command, and a changed bootstrap
refused by it), the same suite in `lab-windows.yml` under Windows
PowerShell 5.1 on a GitHub Windows Server runner, where it also runs a
stand-in agent from the locked folder and refuses a rollback from the
registry record (that job is not a required check, and its first run is
the first time Windows PowerShell 5.1 has run this code), and
`e2e-windows-verified-install.mjs` (a scratch API serving a repository the
Go release tool signed: the route, the info pins and `signed_only`, the
PowerShell verifier accepting go-tuf's signatures, a changed agent, a wrong
pin, an expired and a rolled-back timestamp refused, a root rotation
followed). The checks hold the order of the bootstrap's steps, its
known-answer table, that it evaluates nothing it fetched, the command's
shape, `windowsLegacyOffered`, the signed target, and that CI runs both
suites.

§205 (0.210) is work staged for a read-only standard agent that can never be
delivered (`sec.standard-agent-undeliverable-staging`, `docs/update-signing.md`
"Containment of the legacy path"). §194 made the standard agent read-only:
the heartbeat drops any RustDesk update, rotation, rollout nonce or
operator's reinstall (`standardAgentHandout`). Until 0.210 some of that work
could still be staged, and then looked pending forever: a staged rollout
recorded its dispatch before the gate dropped it, the bulk RustDesk update
and the update policy queued standard computers, a reinstall was recorded as
dispatched, and a rotation staged before the upgrade stayed "pending".

- **One rule.** `standardWorkUndeliverable(gate, kind)` (pure,
  `standard-agent.ts`): undeliverable unless the gate passes, except a
  reinstall under portal migration, which goes out as the migration.
  `UpdateTrustService.undeliverableTo(kind)` reads the gate once and answers
  per computer with the sticky signed-agent rule (Windows, not
  `runsSignedAgent`), the same test `refuseOnStandardAgent` applies. The
  words are one constant: *Not delivered: standard agent, migrate to the
  signed agent.*
- **Not staged.** A rollout skips a standard computer at creation
  (`SKIPPED`, `standard_agent_read_only`; `UPDATE_ROLLOUT_CREATED` counts
  them). The bulk RustDesk update stages nothing for one and returns it in
  `notDelivered`, per computer; the device list's bulk client update refuses
  it with `STANDARD_AGENT_READ_ONLY` and the reason; the update policy sweep
  queues nothing for it. Bulk rotation of disclosed passwords stages nothing
  on one and names it (`notDelivered`, never `staged`). Offboarding lists it
  as not rotatable and, ticked or automatic, records it as *not staged* with
  §201's reason, never as an error and never as rotated. The single-computer
  rotate and reinstall were already refused (§194).
- **Already staged is cleared or labelled.** A rollout job open on a
  standard computer and not started on the device (`REQUESTED`, or
  `DISPATCHED` with no installer fetched) is moved to `SKIPPED` with the
  reason, by one conditional write, with a `not_delivered` job event and
  one `STAGED_WORK_NOT_DELIVERABLE` audit row per rollout (0175): on its
  heartbeat (before anything is dispatched), at Start, and by the minute
  sweep for an offline one. Until then the rollout view labels it. A
  RustDesk update, reinstall or rotation staged on the computer itself is
  kept and labelled *not delivered* on the device page, the Updates page,
  diagnostics, the pending-rotations list and an offboarding case (a row
  state `not_delivered`: not pending, not confirmed; the rotation step and
  the case stay open). The heartbeat records no reinstall as dispatched for
  it.
- **Nothing says a standard agent's password was rotated.** A rotation is
  never staged on one, a staged one is never handed out or counted delivered,
  and every view says the password that was shown still works there until
  the computer is migrated or the password is changed on the device. The
  departed technician's exposure stays listed (Previously disclosed
  passwords, the case) as exposed.
- **Signed agents are unchanged.** A signed computer in the same rollout is
  dispatched and handed its nonce unattended, its bulk update is staged, and
  its bulk rotation is staged and handed out at its next heartbeat.

Proof: `e2e-standard-agent-undeliverable.mjs` (port 4904, 4905 reserved, in
`run-e2e.sh` before `device-secret-rotation`, without the test switch and with
no signed repository): each path above, for standard and signed computers
side by side, including the minute sweep. `e2e-rollouts.mjs` constructs the
rollout engine directly and now hands it a stand-in that reports nothing
undeliverable, which is what the real one answers under the test switch it
runs with. A rollout job skipped this way is not re-created when the computer
is migrated: include it in a new rollout.
**No real Windows computer has run against this release.**

§206 (0.211) is notification when a credential rotation is overdue or an
automatic rotation failed (`sec.rotation-overdue-notify`, docs/monitoring.md
"Credential rotation", docs/connecting.md "Rotate after use"). Until 0.211 an
overdue or given-up rotation was counted on *Settings → Remote access* and
listed on the work queue, which are read only when someone opens them; a
handed-out password could keep working for days with nobody told. Now an
opt-in monitor kind, `CREDENTIAL_ROTATION`, raises one alert per computer
from what the server already stores, through the ordinary alert lifecycle,
so notification policies, maintenance windows, alert quality rules and
automatic tickets apply unchanged. The checks hold:
- **Opt-in.** It is never in `RECOMMENDED`, no code or migration creates one,
  and it is in `ROTATION_KINDS` alone (`SECURITY_KINDS` is unchanged).
- **Never earlier than the console says overdue.** `hours` is 24 to 720
  (default 24, the console's `ROTATION_OVERDUE_HOURS`), and the verdict
  clamps to the same bounds whatever is stored.
- **Staged is not done.** `rotation-alerts.ts` (pure) raises on an overdue
  staging or on a rotate-after-use job given up for the release in force
  (not one about an earlier release, not one acknowledged since). An open
  alert whose computer has a rotation staged again holds, and is never
  cleared by it. A clear says *the device acknowledged a new password* only
  when the device's acknowledgement is at or after the release; otherwise
  it says that no acknowledgement was recorded.
- **Nothing secret.** The sweep's read (`evaluateRotationRules`, one
  `findMany`, written nowhere but through `raise` and `resolveOpen`) selects
  no password, ciphertext, device secret, RustDesk ID or staging error, and
  `rotation-alerts.ts` names none of them, so none can reach the alert, the
  email or the webhook. The staging error stays out on purpose: its text is
  an exception's, not under the monitor's control.
- 0176 adds the enum value and re-makes the automatic-ticket kinds CHECK with
  it, and creates no monitor, column or table.

Proof: `unit-rotation-alerts.mjs` (CI) and `e2e-rotation-alerts.mjs` (port
4906, its SMTP sink 4907, in `run-e2e.sh` before `device-secret-rotation`):
no alert without the monitor; a Business User without monitoring:configure
and a threshold under 24 hours refused; an overdue staging and a given-up
rotation after use raise, a fresh staging and another customer's (no
monitor) do not; the customer's policy mails a loopback SMTP sink, the
global policy posts to a loopback webhook, and a maintenance window holds
one computer's alert; no password, ciphertext, device secret, RustDesk ID
or staging error is in any alert, API view, mail or webhook body; staging
again keeps an alert open; a refused confirmation clears nothing; the
device's acknowledgement through the real confirm-rotation route resolves
both alerts with the acknowledged note and the NOC is told; removing the
monitor closes the rest. **No real device, mail server or webhook receiver has been
through it.** The rotation rows are synthetic, written the way the services
write them.


§207 (0.212) is the RustDesk version signed into the release for the
verified Linux and macOS install (`sec.posix-rustdesk-signed-digest`), and
the verified command offered on the public download page and in the public
API's enrolment answer (`sec.posix-verified-everywhere`).

- **The finding was real.** 0.204's bootstrap (§197) verified the signed
  installer and then took the RustDesk version and GitHub's package digests
  from `GET /public/install/posix/params/<platform>`, which the portal
  answers from its own pin. The package comes from github.com and must match
  GitHub's digest, so a portal that is not the real one could not choose
  other bytes, but it could choose any genuine older RustDesk release.
- **Now every publish signs them.** `rem0te-signed-publish` writes
  `posix/rustdesk.txt` from the GitHub release document it already reads for
  the Windows build (same version: the portal's pin, else the latest;
  `rustdesk-asset.mjs posix`): `schema=rem0te-posix-rustdesk/1`, `version=`,
  and `linux_x86_64`, `linux_aarch64`, `macos_x86_64`, `macos_aarch64`, each
  GitHub's SHA-256 for that `.deb` or `.dmg`. It is signed with
  `{version, commit}` like the installers. Nothing is downloaded: the
  signature covers GitHub's own digest, which the installer checks the
  package against on the computer. An asset RustDesk did not publish is an
  empty line (with a warning; installs on that platform and architecture are
  refused); one published with no digest, or at another URL, refuses the
  publish, as for the Windows build; a release with none at all refuses it.
- **The bootstrap reads only the signed file.** After the installer, and
  before the state file is written, it finds `posix/rustdesk.txt` in the
  signed targets, fetches it by its signed length and SHA-256, checks the
  schema line, the version (`x.y.z`, closed character set) and the digest
  for this computer's architecture (`uname -m`, as the installer picks it),
  and passes those to the installer. It never fetches the params route. A
  release without the file is refused with the command to republish; there
  is no fallback to the portal's values. `--uninstall` installs no RustDesk
  and does not need it.
- **Rollback.** The version is in signed targets metadata, so the
  bootstrap's version floor (§197: timestamp, snapshot and targets never
  older than last time on this computer) covers it: replaying an earlier
  release's metadata to bring an older RustDesk back is refused. With no
  state file, the first install, a replay is bounded by the timestamp's
  lifetime (7 days), as for every other target. The owner can still pin an
  older RustDesk deliberately and republish; that is a signed choice.
- **Releases published before 0.212.** Their bootstrap (0.204–0.211) is what
  such a server serves and what the console's command pins, and it keeps
  reading the params route, which stays for that reason. The 0.212
  bootstrap and `posix/rustdesk.txt` are always published together; `sudo
  rem0te-signed-status` and `GET /public/install/posix/info`
  (`rustdeskVersion`) say whether the release signs a RustDesk version.
- **The verified command everywhere.** The public `/download` page shows it
  (without `--token`, which the bootstrap allows; the computer appears as
  Unassigned, as with the tokenless one-liner there) and shows the
  unverified one-liner only where the console would (`legacyOffered`), labelled
  *unverified*. `POST /pub/v1/enrollment/tokens` adds two fields to
  `install`: `verifiedCommand` (the console's text, built server-side by
  `public/posix-verified-command.ts`, every value checked against the
  bootstrap's own patterns, else null) and `commandVerified`. `command` and
  `url` are unchanged, except that in signed_only with the verified command
  available `command` is the verified command, as the console offers only
  that one there. The contract change is additive and documented in
  `docs/PUBLIC-API.md` and `docs/contracts/public-api/openapi.json`.

The proof: `unit-posix-verify.mjs` (the bootstrap under dash, bash and
BusyBox sh with three awks takes the signed version and digests while the
portal's params name an older release and are never requested; refused: a
release without the file, an older genuine file served in its place, one
changed digest character, a hostile signed version, no digest for this
architecture, no schema line), `e2e-posix-verified-install.mjs` (a
Go-signed repository through a scratch API: the signed 1.4.6 is used while
the portal pins 1.4.5; an older file is refused; release 2 signs 1.4.7 and
the replayed release-1 metadata is refused as a rollback; the public API's
answer is the console's command, is `command` in signed_only, and runs to a
verified result) and `e2e-signed-release.mjs` (the publish signs
`posix/rustdesk.txt` with GitHub's digests and downloads no package, an
asset without a digest refuses the publish, a missing one is an empty
line). **It has never run on a real Linux or macOS endpoint, and no real
GitHub RustDesk release has been signed by it**: the GitHub release
documents in the tests are loopback stand-ins.

§208 (0.213) is the independent reviewer's passkey attestation of a
high-risk script (`sec.script-review-attestation`) and the reconciliation
of the approval signer's allowlist (`sec.script-proposal-orphans`). It
closes the gap §200 named: the signer took the portal's word for who
reviewed a high-risk version, and in direct mode nothing else stood
between a lying portal and an ACTIVE entry. The checks hold:
- the reviewer signs on the signer's own origin (`/attest/script/<id>`),
  never the portal's, a WebAuthn assertion over `webauthnChallenge` of a
  `kind: 'review'` challenge whose digest is `reviewAttestationDigest`
  (the request id, the version id and the content hash the signer computed
  from the content it shows), decision `approve`. `recordReviewAttestation`
  accepts only the reviewer the request names, a roster member (the
  operator's fingerprint ceremony, the same registry as every approval) who
  is an approver for the business and no contributor. The portal asks for
  the request and reads the assertion back (`script-run` routes
  `review-attestation` and `review-attestation/record`) and stores it in
  `ScriptReviewAttestation` (0178: one per version and reviewer, over the
  version's own hash, by a non-contributor, never changed once attested);
- the signer believes none of it at admission. `verifyReviewAttestation`
  requires its own record of that request, attested, for this version and
  this content; the passkey on its roster now, not disabled, the reviewer
  the proposal names, an approver for the business, not a contributor; and
  the signature verified again with `@simplewebauthn/server` against the
  roster's public key, its origin, RP ID and user verification. The counter
  is not compared again (the passkey has signed other things since); a
  replay is stopped instead by `bindAttestation`: one entry per assertion,
  reused only after that entry was rejected (`review_attestation_replayed`).
  In direct mode `admitScriptProposal` refuses a high-risk proposal without
  a verified attestation by its named reviewer
  (`review_attestation_required`); one that is sent is verified in every
  mode (`review_attestation_invalid`). A resend may add the attestation
  under the same id (`proposalIdentity` leaves it out);
- the library refuses an approval or countersignature of a version that
  needs an independent review without the actor's attested row, after the
  hash and before the fresh sign-in (`REVIEW_ATTESTATION_REQUIRED`, or
  `PASSKEY_REQUIRED` with no passkey: no fallback). The sweep
  (`proposal-sql.ts REVIEW_ATTESTED`), `propose()` and `sendProposal` send
  no such version without the reviewer's attestation. Low and medium risk,
  existing entries and their runs are unchanged: the signer checks the
  attestation when it adds an entry, never when it signs a run;
- the listing: `GET /internal/v1/scripts` on the internal listener only,
  read only (every other method 405), paged by id, no content and nothing
  about the roster. The portal's reconciliation
  (`GET /script-runs/allowlist/orphans`) is a Platform Admin's and changes
  nothing; revoking an orphan (`POST
  /script-runs/allowlist/orphans/:id/revoke`) is a Platform Admin's, with a
  reason, only for an entry the portal has no record of, through the
  signer's one-way revocation, audited (`SCRIPT_ALLOWLIST_ORPHAN_REVOKED`),
  and the revocation statement relayed afresh.

What it does not cover: the signer asks for the attestation on a proposal
declared high risk. The library's wider rule (content once declared high,
a risk lowered from high) is the portal's, so a portal that relabels
high-risk bytes as low could still have them added in direct mode without
one (`sec.script-risk-relabel-signer`; closed for content by §211, 0.216).
The internal listener's only authentication is its loopback binding, as for
every internal route.

Proof: `unit-approval-signer.mjs` (a signer in direct mode with synthetic
passkeys through the real WebAuthn verification: a forged signature,
another key over the right challenge, another content hash, another
version, another reviewer, a request the signer never issued, a reviewer
not enrolled, enrolled for another business or disabled, another origin,
no user verification, a cross-origin call, a replay into a second entry;
the listing read only and absent from the public listener) and
`e2e-script-high-risk.mjs` (port 4896; the portal, its database and a
loopback signer in direct mode: no passkey, no signature and a portal
passkey the signer never enrolled are all refused; a planted attestation
for another version and a signature altered in the database are refused by
the signer; a review from before 0.213 waits until its reviewer signs it;
the orphan listing and revocation). **No real authenticator has signed an
attestation**; the passkeys are synthetic.


§209 (0.214) is the object scope of every parameterised route, asked
(`sec.route-object-scope-requests`, `sec.scope-record-customer-first`,
`docs/access-control.md`). §196 proves a scope call or comparison is
*reachable* from each route; it cannot prove the call constrains the record
the route looks up. **Every parameterised session route whose declared
object scope names `endpoint`, `customer`, `user`, `filtered` or `owner` is
now asked for another business's record, and must refuse it.**

- **Driven by the inventory, not a sample.** `e2e-route-object-scope.mjs`
  reads `docs/route-inventory.json`, takes every route whose principal is
  `session`, one of whose paths has a parameter and whose `objectScope`
  names one of those five kinds (297 of the 357 parameterised session
  routes in 0.214), and fills each path parameter from a fixture of
  business B: `:id` by the path before it, the rest by name or by
  `<first segment>:<name>`. Three principals of business A ask every path:
  a Business Owner, a Business User with every business capability given
  one computer, and a technician assigned one computer; each is stepped up
  first, so a step-up does not answer for a scope. Mutating routes carry a
  body that passes validation (`BODY`), so the request reaches the lookup.
- **What passes.** 404 or 403, with no B fixture's marker, B's computer's
  RustDesk ID or its password in the answer. A 400 fails (validation ran
  before the lookup, so the route was not asked), as does any 2xx. Three
  routes whose parameter is not a business's record, or whose answer is
  filtered to the caller, are on `FILTERED_LIST` with their reason and pass
  a 200 that carries nothing of B's. Every B fixture row, read back from the
  database, and the counts of B's and its computer's child rows must be
  unchanged after the run.
- **Nothing is skipped silently.** A scoped route the suite cannot fill
  fails it unless `UNASKED` names it with its reason (empty in 0.214: all
  297 are asked); an `UNASKED`, `BODY`, `NO_POSITIVE`, `FILTERED_LIST` or
  `QUERY` entry naming no scoped route fails it; it prints the routes asked
  against the inventory's total. Positive controls: B's own Business Owner
  must reach B's record (2xx) on every scoped GET route not on
  `NO_POSITIVE` (six, each with its reason), so a 404 to A is a refusal and
  not a broken fixture.
- **What it found.** `ActionsService`, `PatchingService` (deployments),
  `SoftwareService` (deployments) and `PatchPolicyService` decided access to
  a record only by asserting each computer it names is in scope, so a
  record naming no computer passed for anyone: `GET /actions/:id` answered
  another business's job to all three principals. The API never writes
  such a record, but the check failed open. Each `scoped()` now refuses a
  record whose `customerId` is not the caller's business (404, unless a
  Platform Admin) before the loop, and the routes declare `owner`. The
  suite asks all four record types naming no computer.
- **What it cannot see.** A 403 from a capability or role check refuses
  before the lookup, so for that principal and route the object scope
  itself did not answer (192 of the 936 answers in 0.214 were 403
  FORBIDDEN). Fixtures are synthetic rows written directly. API keys and
  peers are not asked here (§202, §5). **No route was asked on a real
  server.**

Proof: `e2e-route-object-scope.mjs` (port 4912, 4913 reserved, `MSA_GRANTS=on`
in its own scratch API only, in `run-e2e.sh` before `device-secret-rotation`):
297 routes, 312 paths, 936 requests (927 refused, 9 filtered to nothing of B's), the four target-less records
refused, nothing of B's changed.

§210 (0.215) is a computer's enrolment identity, separate from its device
secret (`sec.agent-secret-rotation-approvals`, `docs/rustdesk-security.md`
"The agents"). Signed plans, patch policies, automation schedules, restart
windows and the signed agent's scan and result statements name a computer
by its RustDesk ID and a digest (`deviceSecretSha256` in every signed
document, unchanged on the wire). Until now that digest was always the
current secret's, so a §198 rotation looked like a re-enrolment.

- **The digest is the enrolment identity.** The SHA-256 of the secret the
  computer was enrolled with, until a rotation carries it over; after one,
  the digest it held before (the one every approval already names).
  `enrolment-identity.ts` (pure) holds the rules. The server keeps it as
  `RustdeskNode.enrolmentSecretSha256` (0179: null means `agentSecretHash`,
  so every computer that never rotated this way is exactly as before; a
  CHECK holds it to 64 hex, never without a bound secret and never equal to
  it), and every place that binds or checks a computer reads
  `bindingDigest` / `identityDigest`, never `agentSecretHash` alone.
- **A rotation carries it only when both ends hold it.** The signed agent
  says it honours it (`agent-status.json` `enrolmentIdentity`, reported by
  heartbeat.ps1 as `agentEnrolmentIdentity` and recorded only from an
  authenticated live heartbeat that may act), and the confirm asks
  (`enrolmentIdentity: 1`). `confirmSecretRotation` answers `keepEnrolment`
  as a flag, never a value, and writes the identity in the same conditional
  update that binds the new secret. The heartbeat, told to keep it, records
  the SHA-256 of **its own** current secret (unless it already holds one)
  in the same write that replaces the secret, and removes it when told not
  to (`assertSecretRotationBlockSafe` refuses any other assignment and any
  other read of an answer). So no server, honest or not, can give one
  computer another's identity: the most a server chooses is which of the
  computer's own two digests it keeps.
- **One value on the computer.** The signed agent's `DeviceIdentity` is
  `IdentityFromState` (`internal/action/identity.go`): the carried digest
  if present, else the secret's digest; a malformed one is an error
  (`no_identity`), never a fallback; a plan naming any other digest is
  `wrong_target`, as before. Never "either".
- **A re-enrolment is a new identity.** A claim with a different secret
  (`enrolmentAfterBind`) and an accepted candidate clear it on the server;
  the installer keeps the record only with the same secret, so a new secret
  drops it on the computer. A re-enrolled computer is skipped by every
  standing approval and refuses every plan for its old identity, exactly as
  before. The same secret again (an installer re-run) keeps it.
- **Old agents and old approvals are unchanged.** An agent that does not
  report the protocol (the standard agent, a signed agent before 0.215,
  macOS, Linux before 0.305.1) never carries: its identity
  is its current secret's digest, as in 0.201. Approvals made before 0.215
  already name the enrolment digest, so a 0.215 agent's first carried
  rotation keeps them too.
- **The hold, relaxed only where it is safe.** §198's heartbeat held a
  rotation while a plan was in flight because the plan named the digest the
  rotation would change. For a heartbeat that reports the enrolment identity
  it does not change (it is the carried value on both sides), so
  `rotationHeldByPlans` lets the rotation through; every other heartbeat is
  still held, through the unchanged `rotationSignal`. The plan in flight is
  verified after the rotation against the same identity, and its result,
  sent under the new secret, is accepted (dispatch and result checks compare
  the same `bindingDigest`).
- **The signer is unchanged and still decides.** It never saw a secret: it
  compares each plan's target and each signed statement with the identity
  the approved document names, and pins result keys to
  `deviceIdentity(endpoint, RustDesk ID, digest)`. A carried rotation is
  invisible to it; an uncarried one, a re-enrolment or another computer is
  refused as before (`computer_not_in_policy`, `result_wrong_device`).

Proof: Go `internal/action/identity_test.go` (the identity from
heartbeat.dat; a plan approved before a rotation runs after a carried one,
and is refused after an uncarried one, a re-enrolment, another computer's
identity or a malformed record) and `GOOS=windows go vet`;
`unit-approval-signer.mjs` (§210 checks: a carried rotation verified, the
new secret's digest, another computer and a re-enrolled target refused, the
pin found under the same identity); `e2e-device-secret-rotation.mjs` (still
the last suite of its loop): the served heartbeat blocks under pwsh write
and keep the identity, drop it without the protocol, and finish a lost
confirm with it; with RELEASE_BIN and ACTION_SIM, a direct-mode automation
schedule (a standing approval, real signer and sweep, rem0te-action-sim
reading heartbeat.dat) survives a rotation made while its plan was in
flight, the next occurrence's plan names the same identity and runs, the
old agent is held and then left out as re-enrolled, another computer and a
pre-0.215 agent refuse, and a re-enrolment is left out and refused.
**It has never run on a real computer.** The heartbeat blocks have run
under pwsh on Linux and the verifier in the simulator, not on Windows.

§211 (0.216) is the approval signer judging a script's risk itself
(`sec.script-risk-relabel-signer`). It closes the gap §208 named: the
signer asked for the reviewer's passkey attestation only on a proposal
whose label said high, and the label is the portal's word. A portal under
an attacker's control could propose high-risk bytes labelled low, and in
direct mode the signer would add them with no attestation. The checks hold:
- one copy of the rules. The library's static checks (`RULES`, the hidden
  characters) moved unchanged to `actions/script-run.ts`, which the signer
  already loads, and `static-checks.ts` imports them. `classifyContentRisk`
  reads every line (no cap on findings) and is high on any `danger` rule or
  hidden character. No rule has a global or sticky flag, so `.test()` keeps
  no state and the same bytes always classify the same way, in the portal
  and in the signer;
- the signer remembers. Before anything else is decided about a proposal or
  a review request, `rememberHighRisk` writes each content hash it sees
  declared high, or classifies high, to `high-risk-content/<sha256>.json`,
  with `wx` (the first sighting stands). Nothing rewrites or removes one;
  the CLI only lists them (`script high-risk`). A refused proposal still
  counts, and a restart keeps them;
- a proposal is high risk by its label, by the signer's classification of
  its bytes, or by that memory (`contentRiskOf`). Labelled below high but
  high by the signer, it needs what a high-risk one needs
  (`assertContentRisk`): a review by someone other than the automatic
  approver and its contributors, in every mode
  (`independent_review_required`), and in direct mode that reviewer's
  verified passkey attestation (`review_attestation_required`).
  `admitScriptProposal` applies the classification, and the server applies
  the memory right after it, before the entry is saved. The label checks of
  §200 and §208 are unchanged. The entry records `signerHighRisk`;
- the library asks for the same review, so its own proposals are not
  refused. `reviewReason` gives `high_risk_patterns` to content with a
  danger finding whatever its declared risk, so such a version is saved In
  review and needs a non-contributor's passkey-signed approval, as a
  high-risk one does. Versions written before 0.216 are raised at start-up
  (`raisePatternReviews`, before the backlog is approved, audited as
  `SCRIPT_VERSION_REVIEW_RAISED`). 0180 replaces 0172's guard so that
  `reviewRequired` may be raised and never lowered; every other refusal is
  the same. Nothing is revoked: a raised version keeps its status and any
  live entry, and its runs and schedules keep going (the signer checks risk
  when it adds an entry, never when it signs a run).

What it does not cover: content the signer has never seen declared high
and that no rule matches (obfuscated code, a destructive command the rules
do not list) is still judged by its label; the library's per-script rule,
a risk lowered from high, needs the script's history, which the signer does
not keep; and the memory starts with the first proposal or review request
the upgraded signer sees.

Proof: `unit-approval-signer.mjs` (a signer in direct mode, then signed:
content it classifies high labelled low is refused without a review and
without an attestation and admitted with one; high-risk bytes relabelled
low or medium are refused, also when seen only in a review request; a
genuinely low script is still added at once; all of it again after a
restart; the classifier is the static checks' own, deterministic, and has
no cap) and `e2e-script-high-risk.mjs` (port 4896; the portal holds a low
script with `Invoke-Expression` for a passkey-signed review and the signer
admits it with that review; relabelled and classified-high bytes sent
straight to the signer are refused; versions written before the rule are
raised at start-up and audited, keep their live entries and runs, are
countersigned and proposed, and are raised once). **No real authenticator
or real portal has run it; not deployed.**

§212 (0.217) is the relay in the verified Windows command
(`sec.windows-install-relay-pin`). **The finding was real.** 0.209's
verified command (§204) ran only the signed agent, but `rem0te-agent.exe
install` then pinned the relay host and key `GET
/public/install/windows-params.json` named (`resolvePin` in
`tools/windows-installer/internal/agent/agent.go` took `prm.Host`/`prm.Key`
when the computer had no pin). Whoever could serve the portal's address and
TLS could not run code any more, but could choose the relay every new
Windows computer's RustDesk registered with, and its key. The Linux and
macOS command has passed them as arguments since 0.204 (§197).

Now:

- **the agent** (a new signed build) takes `install --relay-host <h>
  --relay-key <k>`. Both or neither, install only (`update` and `migrate`
  refuse them: an installed agent keeps its pin), the host as the portal
  stores it (`[A-Za-z0-9._-]`, 1 to 253, no leading dot, no `..`: no port,
  scheme or path) and the key as base64, 16 to 512 characters (`keyRE`, the
  same pattern the signed script checks again). Stage 1 passes them to stage
  2, which is the same signed build. Given them, the agent pins those values
  (`agent-pin.json`, `"source": "command"`) and writes them for the signed
  script; the relay fields of `windows-params.json` are not used, not even
  validated, only compared. The RustDesk version still comes from there, and
  the agent already refuses any build the release did not sign (and an older
  one not signed as a permitted rollback). Without the flags nothing
  changes: an older bootstrap, the `.exe`, the `.msi` and a GPO command line
  pin the portal's relay at first install, as before;
- **a mismatch is reported, never applied.** When the portal's relay differs
  from the pin, `relayChangeRequested` is set in `agent-status.json` and the
  last result reads `installer exit <n>; relay pin kept: the portal's relay
  host or key differs from it`, directly after the exit code the portal reads
  as a prefix (`rollout.ts`), so the heartbeat carries it to the device page's
  *Agent* card; the bootstrap prints a warning after a successful install.
  An existing pin always wins, also over an install's own flags (reported the
  same way). **What re-reads the relay later**: the heartbeat's `update`
  (stage 2 fetches `windows-params.json` again) keeps the pin and reports a
  difference, as since 0.24; the signed agent's heartbeat reads nothing else
  about the relay from the portal; the RustDesk2.toml rewrite in
  `rustdesk.service.ts` is the technician's own client, not an endpoint.
  The signed install script also claims and heartbeats to the pinned host
  (`$REM0TE_HOST`, kept as `host` in `heartbeat.dat`: Windows assumes the
  portal and the relay share a host name, as `portalHostFor` does), so the
  command's value also fixes where the computer reports;
- **the bootstrap** takes `-RelayHost`/`-RelayKey`, checks both before
  anything is fetched (`\z`-anchored, so a trailing newline is refused too),
  and passes them with `@relayArgs` on the one `& $exe` line;
- **the console** passes them only when the published bootstrap declares
  them: `GET /public/install/posix/info` adds `windowsRelayPin`, read from
  the bytes of the signed `windows/bootstrap.ps1` the command pins
  (`bootstrapTakesRelay`). A bootstrap from 0.209 to 0.216 binds its
  parameters strictly (`[CmdletBinding()]`) and would refuse them, so for one
  the command leaves them out. `windowsVerifiedCommand` writes them inside the
  branch that runs only the pinned bytes, and only values that match the
  bootstrap's own patterns.

What this does not do: the relay in the command arrives over the same TLS
as the page, as on Linux and macOS: it is worth what the operator's look at
it is worth (it is the relay *Settings → General → RustDesk* shows). It
reaches a computer only once a signed agent built from 0.217 is published
(`sudo rem0te-signed-publish`): an older published agent pins the portal's
relay whatever the command says, and its bootstrap is not offered the flags.
Changing a pinned computer's relay on purpose still needs a local step (the
pin file), as before. **It has never run on a real Windows endpoint**: the
proof is the agent's Go tests (`internal/agent/agent_test.go`: the
command's relay pinned over a hostile portal's, a later update keeping it,
the mismatch in the status and the last result, an existing pin kept, every
malformed flag refused before anything runs, no flags as before),
`unit-windows-verify.mjs` (the bootstrap under PowerShell 7: the flags
accepted, eleven malformed forms refused before any request, a bootstrap
without the parameters refusing them, the console's command carrying them),
`unit-posix-verified.mjs` (the web command with and without
`windowsRelayPin`, hostile relay values never written) and
`e2e-windows-verified-install.mjs` (the scratch API's `windowsRelayPin` for
the current bootstrap and for one re-signed without the parameters, the
bootstrap verifying with the relay from the info route).


§213 (0.218) is the credential rotation monitor raising, without waiting the
overdue hours, when the server refuses a device's confirmation of a rotation
and when a rotation after access was revoked could not be staged
(`sec.rotation-notify-refusals`, docs/monitoring.md "Credential rotation",
docs/connecting.md "Rotate after use"). Until 0.218 a confirmation refused
for a wrong digest (`ENDPOINT_CREDENTIAL_ROTATION_FAILED`, §201) raised
nothing until the rotation was 24 hours overdue, and a revocation rotation
that could not be staged was on the offboarding case only and raised nothing
at all. Two causes on the same `CREDENTIAL_ROTATION` monitor, same alert per
computer and lifecycle (§206); the checks hold:
- **Toggles, on by default, still opt-in.** `refused` and `notStaged` are
  booleans in the kind's strict params, defaulting on (a 0.211 monitor
  raises them too, documented). No code or migration creates the monitor;
  there is no migration in 0.218.
- **Refused counts for the rotation staged now only.** A refusal older than
  `pendingPasswordAt` raises nothing, and with nothing pending (acknowledged)
  nothing is raised. The sweep reads the refusals from the audit log only
  for computers with a rotation pending, selecting the time and the reason
  word (`digest_mismatch`, `decrypt_failed`), never a digest.
- **Not staged ends only in an acknowledgement.** Raised for a failed
  staging, a remote containment pause, no device secret and the read-only
  standard agent (`REVOCATION_ALERT_REASONS`), from the newest open
  offboarding case whose rotation row for the computer was not staged. It
  ends when the device acknowledges at or after the revocation; a rotation
  staged since holds it open. Linux, macOS, Managed Secure Access, archived
  and unassigned computers are not raised: nothing the server records could
  ever end that alert (`sec.rotation-notify-unrotatable`).
- **Nothing secret.** `revocationAlertReason` reads a staging error only as
  present or not, so its text cannot reach an alert; the case read selects
  the start time and the rotation rows only. The pure module still names no
  password, digest field, device secret or RustDesk ID.
- The §206 params check was rewritten in the same release to allow the two
  boolean toggles after `failed`; the 24-hour floor it asserts is unchanged.

Proof: `unit-rotation-alerts.mjs` (CI) and `e2e-rotation-alerts.mjs` (port
4906, its SMTP sink 4907, in `run-e2e.sh` before `device-secret-rotation`;
run for 0.218 on ports 4920 and 4921): a wrong digest through the real
confirm-rotation route raises cause *refused* an hour after staging and mails
the NOC; the owner suspending a member through the real route records a
computer without a device secret as not staged on an automatic case, which
raises cause *not staged*; a rotation staged after that holds the alert; the
acknowledgements through confirm-rotation resolve both as acknowledged; no
password, secret or RustDesk ID in either alert, its API view or the mail.
**No real device, mail server or webhook receiver has been through it.**

§214 (0.219) is the local relay re-pin (`sec.windows-relay-repin`). **The
gap was real.** `resolvePin` keeps an existing `agent-pin.json` for every
mode, so after a deliberate relay move nothing re-pinned a signed Windows
computer: `migrate`, which `docs/update-signing.md` named until 0.217, keeps
the pin like the rest, and the only working step was deleting the pin file by
hand. The pin exists so the portal cannot move the relay; the re-pin must not
give it a way to.

Now `rem0te-agent.exe repin --relay-host <h> --relay-key <k>`
(`ModeRepin`, `planRepin`, `repinOperator` in
`tools/windows-installer/internal/agent/agent.go`):

- **an elevated administrator at the computer, never SYSTEM.** Both stages
  ask the platform who runs the process (`LocalOperator`; Windows reads the
  process token: `IsElevated`, and the LocalSystem SID) before anything is
  fetched or written, and refuse a token that is not elevated, LocalSystem,
  or a platform that cannot say. The heartbeat task and everything it starts
  (`update`, approved actions, the background terminal) run as SYSTEM, and
  the heartbeat runs only fixed argument lists, none of them `repin`. What
  already runs as SYSTEM could always write the pin file itself; the command
  is not a defence against that, only never the portal's way in;
- **the relay only from its command line**: both flags, the same patterns
  as install (§212), no claim token and no update nonce; the portal's relay
  is not used for the pin and not validated, only compared. A computer with
  no pin is refused;
- **the signed chain, then the pin.** It runs as an update does (stops under
  a signed pause, verifies the agent's own digest in stage 2, refuses a
  RustDesk build the release did not sign) and writes the new pin
  (`"source": "repin"`, `repinnedBy`, `previous`) only after every check,
  immediately before the signed `install.ps1` reconfigures RustDesk from it
  (`mode` update). A failed check leaves the old pin;
- **reported, and audited by the portal.** The last result reads
  `installer exit <n>; relay re-pinned locally by <account>: <old> -> <new>`
  (the account name reduced to `[A-Za-z0-9 ._@$\-]`, 64 characters), before
  any `relay pin kept` note so the 200 characters the portal keeps carry it.
  `relayChangeRequested` clears when the new pin matches the portal. The
  heartbeat sends the result as before, and the API writes
  `AGENT_RELAY_REPINNED` (migration 0182) once, for an authenticated signed
  heartbeat whose check is newer than the one stored, as the computer's own
  report: no actor, nothing acted on (`relayRepinReported` in
  `enrollment.service.ts`). The same relay again rewrites nothing and is
  reported as `relay re-applied locally`.

The §212 check on `validate` changed form with it: the relay flags were
refused for every mode but install; they are now refused for `update` and
`migrate` (the same guarantee for every mode that existed) and required by
`repin`. The optional bootstrap `-Repin` switch was not built
(`sec.windows-repin-bootstrap`, future): the bootstrap keeps its one
`& $exe` line.

What this does not do: the account name is whatever the token says, and
the report is the computer's; a computer whose SYSTEM is compromised can
claim anything. It reaches a computer only once a signed agent built from
0.219 is published (`sudo rem0te-signed-publish`). **It has never run on a
real Windows endpoint**: the proof is the agent's Go tests
(`internal/agent/agent_test.go`, `TestRepin*`: the move with the previous
pin, the account and the cleared flag, a hostile portal relay ignored, a
non-elevated, SYSTEM or unnamed operator refused in stage 1 and in stage 2,
eight malformed flag sets refused, no pin refused, the pin unchanged when a
later check fails, the same relay not a move, the account name made inert)
and `e2e-agent-upgrade.mjs` (the audit written once, not repeated for the
same report, not for an ordinary update, an unauthenticated heartbeat or a
standard agent). The Windows `Operator` (token elevation, the LocalSystem
SID) is compiled by `GOOS=windows go vet` and has not run.

§215 (0.220) is approver enrolment on the approval signer's own page
(`sec.approval-rp-id-portal-passkeys`, `docs/approved-actions.md` step 3a).
A WebAuthn passkey signs only for the RP ID it was created for, so a
passkey from the portal's Passkeys page (its `WEBAUTHN_RP_ID`) can never
sign on the signer's page when `APPROVAL_RP_ID` is a sibling domain. An
approver can now create one under the signer's RP ID, and the roster stays
the operator's alone. The checks hold:
- **only the operator CLI makes an invite or a roster member.** `roster
  invite` writes the invite with `createInvite` (`wx`), holding exactly one
  person (user id, name) and their roles, checked as `roster add` checks
  them, an expiry of at most a day, and only the hash of its single-use
  code (`inviteCodeHash`). The serving process never calls `saveRoster` or
  `createInvite`, and no internal route reaches an invite: the public
  listener's `/enrol/<id>` records wrong codes and the passkey on the
  invite file only. `roster confirm` adds the member, with the invite's
  person and roles and nothing from the request, after the write-once
  outcome (`setInviteOutcome`, `wx`) and only with the fingerprint the
  approver reads from the signer's page (`--confirm-fingerprint`), within
  24 hours of the passkey being created;
- **without the code, nothing.** Both POST routes check the origin, then
  `inviteStatus` (only `OPEN` proceeds: not expired, not locked by
  `INVITE_MAX_FAILURES` wrong codes, not registered, confirmed or
  cancelled), then the code in constant time (`inviteCodeMatches`), each
  wrong one counted, all inside `store.exclusive`. The page names nobody
  before the code is proven;
- **the registration is the signer's to verify.** A `kind: 'enrol'`
  challenge bound to the invite (`enrolDigest`), single use and consumed
  before verification; `verifyRegistrationResponse` with the signer's
  origin and RP ID and user verification required; a discoverable
  credential is requested (the approval pages list no credentials). A
  passkey already on the roster is refused;
- **the RP ID is checked where a portal passkey enters.** From 0.220 the
  portal's `approvalExport` names its RP ID, and `roster add` refuses one
  for which `rpIdProblem` (equality, case aside) objects against
  `APPROVAL_RP_ID` or the `rp.json` the serving process writes at start,
  naming both RP IDs and the way out. An export with no RP ID (an older
  portal) is added with a warning.

What it does not cover: an approver who gives away both the link and the
code and then reads out the other person's fingerprint defeats it, as any
ceremony; the code travels however the operator sends it. **No real
authenticator has been enrolled through the page**; the passkeys are
synthetic, and the browsers' handling of the discoverable credential has
not been checked on a real device.

Proof: `unit-approval-signer.mjs` (a signer with its own directory and
clock: the CLI's refusals, the code stored only as a hash, the page naming
nobody, a wrong code counted, a cross-origin call, a forged origin, RP ID
and user verification, a wrong code with a live challenge, the passkey
recorded on the invite and not the roster, a replayed registration, single
use, an unconfirmed passkey approving nothing, a wrong read-back, a second
confirm, then the enrolled passkey approving a plan and attesting a 0.213
review that is admitted; expiry, lockout, cancellation, an intercepted
code, the confirm window; `roster add` refusing a sibling RP ID and
accepting the same one). The 18 e2e suites that run `roster add --export`
give the portal the signer's RP ID (`WEBAUTHN_RP_ID=127.0.0.1`), the
shared-RP-ID deployment.

§216 (0.221) is the approval signer's per-script risk history
(`sec.script-risk-lowered-signer`). It closes the gap §211 named: the
library asks for a second person once when a version lowers a script's
risk from high (`risk_lowered`), and the signer did not keep the script's
history, so in direct mode a lying portal could send a new version of a
high-risk script, with new bytes no rule matches, labelled low and approved
automatically, and the signer would add it. The checks hold:
- the signer remembers, per script id, write-once and never removed, in
  `script-history/<scriptId>/`: `high/<versionId>.json` for every version
  it judges high (`contentRiskOf`: the label, its classification or its
  content memory), written by the same `rememberHighRisk` that §211 runs
  before anything is decided, so a refused proposal and a review request
  count too; and `reviewed/<versionId>.json` for every independent review
  it verified itself, written on its own page when the reviewer's passkey
  attestation is recorded, only for a version it judges below high. Each
  mark takes a sequence number from `seq.json`, so *since* is the signer's
  own order, never the portal's version numbers or a clock;
- `riskLoweredOf` finds the newest high mark of the script and a review
  marked after it, of no version or content marked high; `assertRiskLowered`
  then refuses an uncovered version whose reviewer is the automatic
  approver or a contributor, in every mode (`independent_review_required`),
  and in direct mode one without that reviewer's verified attestation
  (`review_attestation_required`). One covering review admits every later
  low version, as the library's rule does; a new high mark needs a new one;
- the server applies it to a **new** entry judged below high, after a
  resend of an existing entry has been returned and before the entry is
  saved. Admitted entries, their resends and every run plan are unchanged
  (the signer checks risk when it adds an entry, never when it signs a
  run). The entry records `riskLowered`;
- at its first start the signer fills the history once (`seeded.json`,
  `wx`) from its own records: entries and review requests it judges high,
  attested reviews of versions below high, and ACTIVE entries below high
  whose reviewer was neither the automatic approver nor a contributor (the
  rule those entries were admitted under), in the order they happened. The
  CLI only lists the history (`script history`).

What it does not cover: the script id is the portal's word, so a version
sent under a new script id is a new script to the signer, as it would be to
the library's rule; content no rule matches and never declared high is
still judged by its label (§211); the seed takes the reviewer an entry
admitted before 0.221 named. **No real portal or authenticator has run it;
not deployed.**

Proof: `unit-approval-signer.mjs` (a signer in direct mode, then signed,
with synthetic passkeys through the real WebAuthn verification: a lowered
version approved automatically, by its author, or by an independent
reviewer with no attestation is refused; with a verified attestation it is
admitted; a later low version is admitted at once; a script never seen high
is unaffected; resends and runs of admitted versions are unchanged; a
script seen high only in a refused proposal or a review request is
recognised; all of it after a restart; made high again it needs a review
again; the seed from a 0.220 directory; the pure ordering by sequence)
and `e2e-script-high-risk.mjs` (port 4896; after the portal's downgrade of
a high-risk script, reviewed and signed by Rae, the next low version,
approved automatically, is admitted as covered by the review the signer
remembered, though the downgrade itself was never proposed; a low version of a script the signer saw high, with
new bytes and approved automatically, sent straight to the signer, is
refused).

§217 (0.222) is the credential rotation monitor raising for a password the
server can never rotate, and the attestation that ends it
(`sec.rotation-notify-unrotatable`, docs/monitoring.md "Credential
rotation", docs/offboarding.md "A password the server cannot rotate").
Until 0.222, when access was revoked from someone a Linux, macOS or Managed
Secure Access computer's permanent password had been shown to, revocation
rotation (§201) recorded it *not rotatable* on the offboarding case and
nothing raised (§213 left it out because nothing the server records could
end the alert). Now a fifth cause, `unrotatable`, on the same
`CREDENTIAL_ROTATION` monitor, same alert per computer and lifecycle
(§206), with an end the server can record. The checks hold:
- **Exactly two reasons, apart from §213's four.** `UNROTATABLE_ALERT_REASONS`
  is `read_only_agent` (Linux, macOS) and `msa_managed`; archived and
  unassigned still raise nothing, and `REVOCATION_ALERT_REASONS` is
  unchanged. It is governed by the existing `notStaged` toggle (it is a
  revocation rotation not staged); the params are unchanged and there is no
  new monitor.
- **The alert says the password must be changed on the device, never that
  it was rotated.** Title *password must be changed on the device after
  access was revoked*, a note that the server cannot change it, will not hear
  of a change made there and does not verify an attestation, and that
  changing a password does not end a session already open with it.
- **The end is a person's attestation, with the right permission, a step-up
  and the audit first.** `POST offboarding/:id/rotations/:endpointId/attest`:
  not a technician context, `computers:edit`, the case visible as `get`
  decides, the computer among `endpointVisibilityWhere`, a row not staged for
  one of the two reasons and not attested (`NOT_ATTESTABLE`,
  `ALREADY_ATTESTED`), then `assertFresh` naming `credential.attest` (a new
  catalog key, defaulting to off like every key but two, the owner's "just on
  login"), then `ENDPOINT_PASSWORD_CHANGE_ATTESTED` with `logOrFail`
  (`verifiedByServer: false`, the person's address), and only then the
  attestation (`attestedAt`, `attestedById`, `attestedBy`) written, with a
  conditional write, on this case's row and every other open case's
  unattested row for that computer. `unrotatableAlertReason` returns null for
  an attested row, so the sweep stops raising it, and the clear reads
  *attested by &lt;person&gt; at &lt;time&gt; … The server did not change it and cannot
  verify it*, from the audit row, read only for an open unrotatable alert.
  The case row reads *Changed on the device, attested by …*.
- **Managed Secure Access: only what the agent reported.**
  `msaPasswordKnowledge` reads the Managed row's state and `legacySecuredAt`
  (the agent's report that it set a permanent password nobody is told). A
  report at or after the disclosure (or the revocation, when the case did
  not record the disclosure) is *replaced_reported* and ends the alert,
  named as the agent's report; otherwise the alert says that, as far as the
  server knows, the disclosed password still opens the device, and that the
  server cannot read the RustDesk password back.
- **Also ended by the device.** An acknowledgement at or after the
  revocation ends it (a Managed computer rolled back to Legacy is rotated);
  a rotation staged since holds it.
- **Read only, nothing secret.** The sweep reads the open cases' rows (the
  same `revocationsNotStaged` read), the Managed rows' state and report time
  and the attestation rows' time and person; it writes nothing new. No
  password, digest, device secret or RustDesk ID reaches the alert.
- 0183 adds the audit action only.

Proof: `unit-rotation-alerts.mjs` (CI) and `e2e-rotation-alerts.mjs` (port
4906, its SMTP sink 4907, in `run-e2e.sh`): the owner suspending a member
through the real route records a Linux and a Managed computer not rotatable,
and both raise cause *unrotatable* (the Managed one stating it still opens
the device as far as the server knows) and the NOC is mailed, while a signed
Windows computer in the same revocation is staged and raises nothing and
cannot be attested; a Business User without `computers:edit` is refused, one
with it who is not the case's owner sees no case; with `credential.attest`
set to ask, the owner without a fresh step-up is refused and nothing is
written; with one, the attestation is audited and on the case row, a second
is refused, and the alert resolves *attested by* the owner; the Managed
computer's agent report resolves its alert; no alert, view, note or mail says
*rotated*. **No real device, mail server or webhook receiver has been
through it, and the server never checks a password changed on a device.**

§218 (0.223) is the signing commands being the release's own
(`ops.signed-tools-current`, docs/update-signing.md "Updating the signing
commands"). `rem0te-signed-setup.sh` installs the `rem0te-signed-*` commands
and their library from the checkout once; `rem0te-signed-publish` then
builds and signs whatever targets the *installed* command knows. Until
0.223 nothing compared the two. On the production host they dated from
0.40 (2026-11-13) while the checkout was at 0.204, so the deploy of 0.204
published no Linux or macOS installer and the console kept offering the
unverified one-liner, with no error anywhere. The checks hold:
- **One list.** `SIGNED_COMMANDS` and `SIGNED_LIB_FILES` in `lib.sh` are what
  setup installs, and `render_command` is how it renders `@LIB_DIR@` and
  `@CONF@`; setup and the check use the same three.
- **Publish refuses, before anything is built or signed.** Right after
  extracting HEAD, an installed `rem0te-signed-publish` runs `stale_install`
  over HEAD's `deploy/release` with the values it was installed with, and any
  command or library file that differs stops it: *the installed signing
  commands are not this release's (… differ)*, naming setup with
  `--no-publish` (which keeps every key and the repository), and *Nothing was
  published*. A copy run straight from a checkout has nothing installed to
  compare and skips it.

Proof: `e2e-signed-release.mjs` (in `run-e2e.sh`) installs into a prefix,
then commits a change to HEAD's `repo-info.mjs` and, separately, to
`rem0te-signed-publish` itself: each publish is refused with the file named
and setup asked for, and the published repository is byte-identical. The
check was also run read-only against the production host's install after
setup was re-run there on 2026-12-16 (nothing stale) and against the copy
of the 0.40 commands kept from before (every changed command named).

§219 (0.224) is the scanners the owner's engineering standards require for
what this repository ships (ENGINEERING_STANDARDS.md §5) and the register of
their exceptions (§9). Until 0.224 nothing linted a shell script, audited the
launcher's Rust dependencies against RustSec, or read the Python host tools,
although shell is what the release host signs with and what a Linux or macOS
customer computer runs. `.github/workflows/security-scans.yml` now has four
more jobs, each a pinned release checked against its SHA-256 (Bandit:
hash-pinned wheels, `.github/bandit-requirements.txt`) and each ending in a
`scripts/scan-gate.mjs` step that fails the job:
- **ShellCheck** reads every tracked shell script, by name or by shebang
  (`scripts/shell-files.mjs`; the extensionless release commands and
  `deploy/sbin` included), and the signed Linux and macOS installers built
  `--from-source` as the release host builds them, with the read-only agent
  each installs extracted byte for byte. An error or warning blocks. The
  gate refuses a run without its file list, or one missing the release
  commands, the bootstrap or the four shipped files.
- **cargo-audit** reads `apps/launcher/src-tauri/Cargo.lock` against a
  freshly fetched RustSec database. A vulnerability with a patched version
  blocks; a report showing no database or no lockfile blocks.
- **Bandit** blocks an issue of medium or high severity at medium or high
  confidence and any file it could not parse; **Ruff** blocks every result
  of `ruff.toml`'s rules (syntax, pyflakes, bugbear, pylint errors), which
  ignores nothing. Both refuse an empty file list.
- **Exceptions are one rule on one line**, inline, and every one is in
  `.scan-exceptions.json` with its reason, evidence, scope (tool, rule, file,
  how many lines), owner and a review date at most a year ahead; cargo-audit,
  with no inline form, names the advisory and lockfile there.
  `scripts/lib/scan-exceptions.mjs` reconciles the two: an unlisted or
  miscounted suppression, a stale entry, a blanket one (`disable=all`, a bare
  `# noqa` or `# nosec`, `# ruff: noqa`) or a passed review date fails this
  check, so an expired exception is triaged again rather than kept.
- **§177's list grows with them.** Its count of checksum-verified downloads
  goes from three (Gitleaks, OSV-Scanner, Trivy) to six, and it requires the
  three new SHA-256 pins too.

Proof: `unit-security-scans.mjs` (CI) feeds each gate blocking, listed and
unreadable reports, and reconciles the repository's register with every
inline suppression. Each tool was run on this tree before the release
(docs/security-scans.md, *ShellCheck, cargo-audit, Bandit and Ruff*): on the
tree before 0.224 the gates block on 18 ShellCheck findings, one Bandit and
two Ruff findings, and on 0.224 on none. **The jobs themselves had not run on
GitHub when this was written**; their first run is the evidence that the
installs and checksums work there.


§220 (0.225) brings the exceptions of the other scanners under the same
rule as §219's register (ENGINEERING_STANDARDS.md §9: every retained
exception has a justification, evidence, scope, review date and owner).
Before 0.225 `.semgrep-gate.json` had reasons and no owner or date,
`.trivyignore.yaml` statements and expiries and no owner, `.gitleaks.toml`
comments only, and the inline `nosemgrep` comments a short reason only;
none of them could expire into a failure except Trivy's.
- **One register.** `.scan-exceptions.json` now also lists every inline
  Semgrep suppression (one rule at one file, with how many lines, as for
  ShellCheck), every `.trivyignore.yaml` entry by section, id and path,
  every `.gitleaks.toml` allowlist by its description and the rules it
  targets, and every `.semgrepignore` pattern (Semgrep's restated defaults,
  dependencies and build output, aside). Each has a reason, evidence, an
  owner and a review date at most a year ahead. Trivy's review date is the
  entry's own `expired_at`: one date, in both files. The native files are
  what the tools read and are unchanged; the register is reconciled with
  them one to one, so an allowlist or ignore added without its entry, or an
  entry left behind, fails.
- **`.semgrep-gate.json` keeps its entries** and they carry the same fields
  in place; `scan-gate.mjs` refuses the file, and so blocks the Semgrep
  gate, when one is missing or its review date has passed.
- **A Semgrep suppression is found the way Semgrep finds it**: the word
  after a space, any case, anywhere on a line of any file
  `.semgrepignore` does not exclude (git's own ignore matching), Markdown
  and JSON included, because Semgrep does not check for a comment. One
  that names no rule suppresses every rule on its line and is refused as a
  blanket; so is one without its short reason inline. Documentation that
  only mentions the word writes it in backticks. 0.225 rewrote 58 such
  mentions in `docs/security-scans.md`, one comment in `scan-gate.mjs` and
  the roadmap note that named it; each had been a real, if harmless,
  suppression of its own line.
- **One shared validator.** `governanceProblems()` in
  `scripts/lib/scan-exceptions.mjs` decides the §9 fields for the register
  and `.semgrep-gate.json` alike, and the date check uses the day the check
  runs, so a review date passing fails the next run of CI's `check` job.

Proof: `unit-security-scans.mjs` (CI) feeds each reconciliation a missing,
stale, miscounted and mismatched entry, a passed and an absent review date,
an unreadable `.trivyignore.yaml`, bare and rule-less Semgrep marks, and
reads the repository's own files clean. Nothing was dropped or widened: the
65 new entries describe exactly what the files already held (37 Semgrep
rule-and-file pairs covering 42 comment lines and 46 rule suppressions, 4
Trivy, 9 Gitleaks, 15 `.semgrepignore` patterns), beside the nine of 0.224.


§221 (0.226) gives the pinned scanners an update path that keeps the hash
pinning (ENGINEERING_STANDARDS.md §2: current, supported versions;
reproducible builds). `security-scans.yml` downloads Gitleaks, OSV-Scanner,
Trivy, ShellCheck, cargo-audit and Ruff by version and SHA-256, installs
govulncheck by version and Bandit from hash-pinned wheels; Dependabot saw
none of them, so a scanner could age on old rules and keep passing.
- **The pins stay where the workflow reads them**, the `env:` block of
  `security-scans.yml` (and `.github/bandit-requirements.txt`), so §177's
  and §219's checks on them are untouched. `scripts/scanner-versions.mjs`
  holds, per tool, where it comes from upstream: the repository, tag and
  asset, and the project's own checksums file where it publishes one. This
  check requires that every `*_VERSION` pin in the workflow is one the
  script knows.
- **`scanner-versions.yml`** runs `scanner-versions.mjs check` weekly
  (Tuesday 05:43 UTC) and by hand: schedule and `workflow_dispatch` only,
  `contents: read` only, nothing written, no issue opened. It fails when a
  pinned SHA-256 disagrees with anything upstream publishes for that asset,
  or when a newer stable release has been out more than 14 days; a release
  under seven days old (Dependabot's cooldown) is not counted. CI's
  required `check` job runs only the offline unit tests: no network call.
- **An update never writes an unverified hash.** `scanner-versions.mjs
  update <tool> [<version>]` downloads the asset, hashes it, and writes the
  version and hash only when the hash equals every checksum upstream
  publishes: GitHub's asset digest, and Gitleaks', OSV-Scanner's, Trivy's and
  Ruff's own checksums files. A draft or pre-release, a missing checksums
  file, or a release with no checksum at all is refused. ShellCheck and
  cargo-audit publish no checksums file of their own; for them GitHub's
  asset digest is the only published checksum, as it was in 0.224.
- **Bandit's requirements** get a Dependabot pip entry, one group so the
  `--no-deps` set moves together, with the seven-day cooldown; the bandit
  job in `security-scans.yml` runs on that pull request.

Proof: `unit-scanner-versions.mjs` (CI) runs the decisions with every
upstream answer a fixture: the pins read and rewritten line for line, the
cooldown and window, a mismatched pin, a monorepo's tags, PyPI's yanked
and pre-releases, and an update refused for a substituted download, a wrong
checksums line, a wrong digest, a pre-release and a missing checksum. The
live check and the update path were run here against the real upstreams on
2026-12-17: every pin matched every published checksum, and re-downloading
Ruff 0.17.6, ShellCheck v0.12.0 and cargo-audit 0.23.0 reproduced the
pinned hashes. **The scheduled workflow and Dependabot's pip entry have not
run on GitHub yet.**


§222 (0.227) measures findings against the remediation targets of
ENGINEERING_STANDARDS.md §9: critical 48 hours, high 7 days, medium 30 days,
low 90 days. Until 0.227 nothing recorded when a finding was raised: a
fixable high or critical one blocked a scan gate outright, and everything
else was listed in code scanning or a job summary with no clock.
- **What is tracked.** Every row `scan-gate.mjs` reports for Gitleaks,
  OSV-Scanner, Trivy, govulncheck, Semgrep, cargo-audit and Bandit becomes
  a finding with a stable id (tool, rule, and where without the line,
  commit or installed version) and a severity on the standards' scale
  (`scripts/lib/findings.mjs`; an unknown severity counts as high, a
  Gitleaks format match as critical, an entropy-only `generic-api-key`
  match as medium). Each gated job writes them with `--findings-out` and
  keeps them as an artifact even when its gate fails.
- **The ledger.** `.scan-findings.json` records, per finding, when it was
  first raised (the time of the run that reported it) and when a full run
  no longer reported it. `scripts/findings-ledger.mjs record` writes it
  from a run's artifacts, on a branch; a fixed finding that returns keeps
  its first date. A partial run (Gitleaks on a pull request's or push's
  commit range) never marks anything fixed.
- **The check.** The `remediation` job of `security-scans.yml`, after every
  tracked job, fails when an open finding is past its target without a
  valid `finding` exception in `.scan-exceptions.json` (the §9 fields, a
  review date not passed), and when a tracked tool sent no report: its
  findings are unknown, not none. On a schedule, by hand and on pushes to
  main a finding the ledger does not hold fails too, so none stays undated;
  on a pull request it is listed. A register `finding` exception for a
  finding that is not open fails this check as stale.
- **What it cannot see**, said in the job summary as well: CodeQL (code
  scanning only), Dependabot alerts, the DAST run, external audits and
  anything found by hand; whether a vulnerability is actively exploited
  (the standards' immediate triage); ShellCheck and Ruff, whose blocking
  results stop the merge outright. A finding is dated from the first run
  whose findings were recorded, so a late `record` understates its age.

Proof: `unit-findings-ledger.mjs` (CI) maps each tool's rows, checks every
target at its boundary, an exception valid, expired and incomplete, a
severity that rose, unrecorded findings in both modes, a missing tool, full
and partial runs, recording and reopening, and runs `scan-gate.mjs
--findings-out` and `findings-ledger.mjs` end to end on fixture reports.
**The ledger starts empty and the job has not run on GitHub**: its first run
on main will fail listing every current finding as unrecorded, until a
maintainer records that run's artifacts.


§224 (0.232) adds the per-pull-request checks the owner's directive of
2026-12-17 asks for and this repository did not have: workflow validation, a
linter for the PowerShell the product ships, a review of the dependencies a
pull request changes, and a linter for the launcher's Rust. Each holds
`contents: read` and nothing else, and none soft-fails.
- **actionlint** (`security-scans.yml`) reads every tracked workflow with
  the pinned ShellCheck over each `run:` block; any finding blocks, and there
  is no actionlint config file or `-ignore`. Its first run here found four
  ShellCheck findings in three workflows; all four are fixed, none excepted.
- **PSScriptAnalyzer** reads the tracked PowerShell and what the server
  generates for Windows, built without a build by
  `scripts/powershell-files.mjs`: the signed installer as the release host
  signs it, the legacy installer and both heartbeats. An Error or
  ParseError blocks; the Warning count blocks when it rises above
  `.psscriptanalyzer-baseline.json` (313, measured here); a scan that left
  out a required or generated file, or a report that skipped one, blocks.
- **Dependency review** (`actions/dependency-review-action`, pinned by
  commit) runs on pull requests only and blocks a new or changed dependency
  with a high or critical advisory in any scope; no comment, no Scorecard
  lookup. It reads the diff, which `pnpm audit` and OSV-Scanner (the whole
  tree) do not, across npm, Go, Cargo, pip and Actions, and lists licences.
- **clippy** runs in `ci.yml`'s `launcher-rust` job over every target,
  locked. A compile error blocks; warnings may not rise above
  `apps/launcher/src-tauri/clippy-baseline.json`, which is `null` (never
  measured) in 0.232, and then any warning blocks.
- **Six states.** Each ends in `scripts/check-result.mjs`: PASS, FAIL,
  WARNING, NOT RUN, NOT APPLICABLE or UNAVAILABLE, in the job summary and a
  JSON artifact naming the repository, commit, date and tool. A failed
  install (a download, a checksum, the runner's `pwsh`) is UNAVAILABLE and
  fails the job; a skipped step is NOT RUN and fails it; only PASS, WARNING
  and NOT APPLICABLE exit 0.
- **Pinned like the rest.** actionlint and PSScriptAnalyzer are downloaded
  by version and SHA-256 from `security-scans.yml`'s `env:` block and known to
  `scanner-versions.mjs`, so §221's weekly check and `update` cover them;
  §177's count of checksum-verified downloads goes from six to nine
  (actionlint, PSScriptAnalyzer, and ShellCheck again for actionlint).

Proof: `unit-security-scans.mjs` (CI) feeds each gate blocking, passing and
malformed reports (an Error and a ParseError, a rise, a fall and an
unmeasured baseline, a missing generated file, a clippy warning reported for
two targets, a build that did not finish) and every state of
`check-result.mjs`, end to end for a failed install; `unit-scanner-versions.mjs`
updates both new pins from fixtures and refuses a substituted download.
Here, on 2026-12-17: actionlint 1.7.12 (checksum verified) found 4 and then
0; PSScriptAnalyzer 1.25.0 under PowerShell 7.7.1 read 10 files with 0
errors, 313 warnings and 176 information notes; the live
`scanner-versions.mjs check` matched both pins to every published checksum
and `update` reproduced them. Dependency review and clippy did not run here.
**None of the four has run on GitHub yet.**


§225 (0.233) is the weekly comprehensive run and the report it writes
(`quality.weekly-workflow`; `docs/quality-metrics.md`). Until 0.233 the
security scans ran weekly on their own and nothing measured coverage,
duplication, complexity or bundle size at all, so nothing could say whether
any of them was getting worse.
- **The workflow.** `.github/workflows/weekly-quality.yml` runs on a
  weekend cron that is not on the hour, and by hand, and on nothing else. It
  reads the repository only (`contents: read`; the called scans get
  `security-events: write` and `actions: read` for code scanning, as they
  have on their own). It calls `security-scans.yml` through `workflow_call`
  rather than copying its jobs, then measures dependencies (pnpm audit of
  production and development dependencies separately, deprecated packages
  in the lockfile, toolchain support), duplication and complexity, and runs
  every unit suite CI's `check` job runs under coverage, with the web
  bundle size from the same build.
- **The report never invents a pass.** `scripts/quality-report.mjs` gives
  a check PASS only when its job's result is `success` and the check itself
  wrote PASS. A job that was cancelled, skipped or is missing from `needs`
  is NOT RUN whatever file it left; one that failed is FAIL; one that
  succeeded without writing its result is UNAVAILABLE, as is an unknown
  state. The overall state is PASS only when every check is PASS or NOT
  APPLICABLE. The report job runs `if: always()`, is given `toJSON(needs)`,
  and keeps `quality-report.json` for 30 days.
- **The baselines are measured, not set.** `docs/quality-baseline.json`
  holds coverage, duplication, complexity and bundle figures, each with the
  date, the commit and how it was measured; API start-up time is NOT RUN
  with its reason. Coverage counts every compiled API file whether a suite
  loaded it or not, with c8's default exclusions replaced, and a run whose
  denominator is smaller than the compiled tree fails.

Proof: `unit-quality-report.mjs` (CI) runs every job result against every
file state, the overall rule, an empty run, a cancelled job, the report's
fields, the suite list against `ci.yml`'s check job, and each baseline
judgement at its boundary; this script runs the same matrix against the
module itself. **The workflow has not run on GitHub**: the baselines were
measured on the development host (`docs/quality-metrics.md` says how), and
the first scheduled run is the first evidence from a runner.

§226 (0.233.2) is a file transfer's ending and its audit row, written
together (`sec.file-transfer-end-audit-atomic`). Until 0.233.2,
`FileTransferService.end()` ended the transfer with a conditional update,
deleted its chunks, and only then called `AuditService.log`, which swallows a
failed write. So a crash or a refused insert between the two left an ended
transfer, cancelled, revoked, paused, expired or completed, with no
`FILE_TRANSFER_*` row, and nothing said so. The ending update, the read of its
size and SHA-256 and the `activityLog` row (`AuditService.entry()`) are now
one `$transaction`. A failed insert rolls the ending back, the transfer stays
live, and the caller gets `503 AUDIT_UNAVAILABLE`. The chunks are deleted after
the commit, and the sweep deletes any a failure leaves. In the sweep, one
transfer whose ending cannot be recorded does not stop the others: it is tried
on the next pass, and the first such error is rethrown at the end of the pass
for the sweep's one warning. The module still logs nothing else. The terminal
service has the same shape and is not yet changed
(`sec.terminal-end-audit-atomic`).

Proof: `e2e-files.mjs` (CI) puts a trigger on its scratch database that refuses
the audit insert for one transfer. A cancel then gets 503 `AUDIT_UNAVAILABLE`,
the transfer is still live and no ending is audited. Once the trigger is
dropped, the same cancel ends it with exactly one row. In the sweep, a second
transfer due at the same moment ends and is audited while the blocked one
stays live, and the blocked one then ends, audited once. Against 0.233.1's
code the same section fails five checks: the cancel returns 200 and leaves an
ended transfer with no audit row. This script checks that `end()` writes both
inside one transaction, never through `audit.log`, and that the sweep's loop
keeps going past a failure.

§227 (0.233.3) is a background terminal's ending and its audit row, written
together (`sec.terminal-end-audit-atomic`), as §226 does for file transfers.
Until 0.233.3, `TerminalService.end()` ended the session with a conditional
update, deleted its frames, and only then called `AuditService.log`, which
swallows a failed write. So a crash or a refused insert between the two left a
session that was closed, revoked, expired, paused or exited, with no `TERMINAL_*`
row. The ending update, the read of its byte counts and the `activityLog` row
(`AuditService.entry()`, built in `endEntry()`) are now one `$transaction`. A
failed insert rolls the ending back, the session stays live, and the caller gets
`503 AUDIT_UNAVAILABLE`. The frames are deleted after the commit, and the
sweep deletes the frames of any ended session. The sweep settles every live
session past one that fails and rethrows the first failure after the pass, for
its one warning. The module still logs nothing else.

Proof: `e2e-terminal.mjs` (CI) puts a trigger on its scratch database that
refuses the audit insert for one session. *End session* then gets 503
`AUDIT_UNAVAILABLE`, the session is still live and no ending is audited. Once
the trigger is dropped, the same close ends it with exactly one row. In the
sweep, a second session past its hard limit at the same moment ends and is
audited while the blocked one stays live, and the blocked one then ends,
audited once. Against 0.233.2's code the same section fails five checks: the
close returns 200 and leaves an ended session with no audit row. This script
checks that `end()` writes both inside one transaction, never through
`audit.log`, and that the sweep's loop keeps going past a failure.

§228 (0.234) is two checks that used to be conventions: markdown links
resolve (`docs.markdown-link-check`), and a migration that has shipped is never
edited (`quality.migration-integrity`).

- **Markdown links.** Until 0.234 nothing checked a markdown link, so a
  renamed page or heading broke its links silently. `check-markdown-links.mjs`
  reads every tracked `*.md` file. It checks inline, reference-style, image and
  raw-HTML links: each relative target must be a tracked file or directory, and
  each `#anchor` must be a heading slug by GitHub's rules or an explicit HTML
  `id`. It skips anything with a URI scheme, and everything inside code fences,
  inline code and HTML comments. It fetches nothing. Its first run over the
  repository found six broken links among 1,981, and five were fixed. The
  sixth is `/admin/sso` in `server-security.md`, a console route that only the
  in-app docs resolve. It is the one entry in
  `scripts/markdown-links-allowlist.json`, which lists each link by exact
  string with its reason; an entry that excuses nothing fails the run.
- **Migration integrity.** Prisma applies a migration once, by name. An edit
  to one that has shipped applies on every fresh install and on no upgraded
  server, so the two quietly stop having the same schema.
  `apps/api/prisma/migration-hashes.json` records the SHA-256 of each
  `migration.sql`'s exact bytes, as a list of `{ name, sha256 }` (a
  name-to-hash map pairs names like `…_device_secret` with 64 hex characters
  on one line, which Gitleaks reads as a key). `.gitattributes` keeps those
  files out of line-ending conversion. `check-migration-integrity.mjs` fails on a changed,
  deleted or unrecorded migration, and on a directory not named `NNNN_name`.
  With `--base`, as CI runs it, it also fails when a hash recorded at the base
  commit was changed or removed, so an edited migration cannot be passed off
  by rewriting its hash too. `--record` adds only new migrations: it never
  rewrites an existing hash, and it writes nothing while any recorded
  migration differs. What counts as a migration, and how it is hashed, live in
  `scripts/lib/migrations.mjs`. `release-evidence.mjs` imports only `node:`
  modules (§154), so it repeats the definition, and this script checks that
  the two agree name for name.

Proof: `unit-markdown-links.mjs` (CI) runs fixtures for a good and a missing
file, good and bad anchors in the same and another file, repeated headings
(`-1`, `-2`), GitHub's slug punctuation, reference-style links and undefined
labels, links in fences, inline code and comments (ignored), external links
(ignored), and the allowlist's rules. Against the repository as 0.233.3 left it,
the check fails on the six links above. `unit-migration-integrity.mjs` (CI)
builds temporary trees for a changed file (including a line-ending-only change),
a deleted migration, an unrecorded one, a stray directory, `--record` keeping a
hash and refusing to write over an edit, and `--base` catching a hash rewritten
together with its migration in a temporary git repository. This script checks
that both CI steps exist and run the scripts, that the record matches every
migration directory, and runs `--record` itself in a temporary tree to show
that it never rewrites an existing hash.

§229 (0.235) re-checks a live Managed Secure Access session when the launch
policy narrows what it may do (`sec.live-session-policy-narrowing`). §201
revokes a session when the person loses *reach*; what a session may do is
decided once, at Connect, by `AccessPolicyService.evaluateLaunch` and
`managedGrantTerms`, and until 0.235 nothing asked again: revoking a
temporary control grant (`TemporaryAccessService.revoke`), its lapse, and a
preset or access policy tightened in a session mode emitted nothing, so a
control session started under a temporary grant kept control until it ended.
Six paths now emit a `SessionTermsNarrowedEvent`
(`security-controls/session-narrowing.ts`): `temporary_grant_revoked` (an
activated grant only), `temporary_grant_expired` (a sweep in the MSA module,
once a minute, for a grant that lapsed after the session was issued, once per
lapse), `preset_session_narrowed` (`updatePreset`, and a reviewed preset
change), `access_policy_narrowed` (`setPlatformPolicy`, and a reviewed policy
change), `business_policy_narrowed` (`setBusinessPolicy`, compared as the
effective controls) and `device_class_protected` (`setDeviceClass` into a
protected class). A loss of access the person survives is the seventh path:
when `revokeForLostAccess` keeps a session because the person still reaches
the computer, it re-checks that session's terms under the loss's own trigger,
so a control session from a custom assignment that was revoked, with only a
preset left, is revoked as `assignment_revoked`. Each emits only on a narrowing (`presetSessionNarrowing`,
`controlsSessionNarrowing`, pure), so a widening never touches a live
session. `MsaSessionService.recheckLiveTerms` (with `MSA_GRANTS=on` only)
asks `evaluateLaunch` again for each live Connect grant in scope, for the
technician as they are now and the grant's own launch mode, builds the terms
a fresh Connect would sign, and revokes the session through
`MsaGrantService.revoke` (reason `technician`, the `MSA_SESSION_REVOKED` row
carrying the trigger, the person and who caused it, exactly as §201 does) when
`liveTermsVerdict` says it exceeds them: a refused launch, control where it
would be view, a permission or a longer limit it would no longer get, or no
consent where consent is now required. A signed grant cannot be narrowed in
place, so it is revoked, never downgraded. Three refusals are left to the
path that owns them: `contained` (the poll revokes), `identity_paused` (an
abuse pause does not end live sessions; `sec.abuse-pause-live-sessions`) and
`outside_technician_assignment` (reach, §201). Nothing says a session ended
before the agent reports it. No rotation is staged: a preset technician is
never handed the permanent password, and §201 already never stages one on a
managed computer. Proof: `unit-msa-live-terms.mjs` (CI) for the decision and
the narrowing detectors; `e2e-msa-policy-narrowing.mjs` (run-e2e.sh) drives
all six through their own routes, each first as a widening or a no-op, shows
a session that still fits survives each one, and that with the switch off the
same routes succeed and touch nothing in MSA. Against 0.233.3's code that
suite (before its `assignment_revoked` case was added) fails the revocation
checks of all six paths, 50 of 136. The script checks that
each path emits the event after its change, that the listener and sweep are
wired, and that the revocation goes through `grants.revoke` with the cause.
The §83 check's count of managed launch contexts in `MsaSessionService`
moves from two (Connect, the Connect script) to three, the third pinned to
this re-check's exact `evaluateLaunch` call.
**Only the portal and a simulated agent's poll are evidence; no real device
or RustDesk session has been through it.**

§230 (0.235.1) is the owner's licence policy for new dependencies
(`sec.dependency-review-licence-policy`, decided 2026-12-19). From 0.232 the
dependency review listed each changed dependency's licence and denied none.
From 0.235.1 its `deny-licenses` blocks a new or changed dependency under a
strong or network copyleft licence: GPL-1.0, GPL-2.0, GPL-3.0, AGPL-1.0 and
AGPL-3.0 in every `-only`/`-or-later` form and the deprecated bare ids, plus
SSPL-1.0, OSL-3.0, RPL-1.1, RPL-1.5 and CPAL-1.0. LGPL, MPL, EPL and the
permissive licences pass. The review reads only a pull request's diff, so
nothing already in the tree is failed retroactively.

Proof: this script reads the dependency-review job and checks that
`license-check` is on, that `deny-licenses` names every licence above, that it
names no LGPL, MPL or permissive licence (which would turn the policy into
something the owner did not choose), and that `allow-dependencies-licenses`
is absent (an exception is a change of its own, with §219's fields). **It has
not denied anything on GitHub yet**: no pull request since has added a
copyleft dependency.

§231 (0.236) is what Semgrep and PSScriptAnalyzer were not given
(`sec.semgrep-large-files`, `sec.psscriptanalyzer-runtime-powershell`).

**Semgrep.** It skipped every file over 1,000,000 bytes, and said so only in
a JSON report the workflow did not write; the SARIF the gate read has no
list of skipped files. A run of Semgrep 1.189 with the workflow's
configuration, whose SARIF was byte-identical to CI's, listed four files
with `--verbose`.

- The scan now sets `--max-target-bytes 8000000`,
  `--timeout 360 --timeout-threshold 0` and `--verbose`, and keeps
  `--json-output=semgrep.json`.
- `scan-gate.mjs --semgrep` refuses to run without that report. It blocks a
  file skipped for its size or after timeouts and any rule timeout.
  The repository requires an empty `knownTimeouts` list.
- The docs bundle, which ships, is scanned. The changelog, the basemap data
  and, by the owner's decision of 2026-12-19, this script (CI-only tooling)
  are excluded by name and registered under §220.

**PSScriptAnalyzer.** It now also reads the PowerShell the API assembles at
run time, built from the compiled API with synthetic inputs
(`scripts/powershell-runtime-files.mjs`):

- RustDesk setup, Connect, the technician check and the elevated repair;
- what `windows.ps1` serves;
- the console's commands;
- the starter catalog.

It is gated against its own baseline, measured at 119 warnings with the
pinned 1.25.0, and an Error or ParseError blocks.

Proof: this script pins the limit, the flags and the JSON report in the
workflow, and the gate's blocking rows. It checks that no tracked file
would be skipped for its size: each over the old default is scanned or
excluded by an exact `.semgrepignore` line. It also pins the
PSScriptAnalyzer job's build step, the second report and its baseline, and
the sources the extraction loads.

`unit-security-scans.mjs` drives the gate with the four files the 0.235 run
skipped, timeouts listed and unlisted, a report without `--verbose`, and the
command line without `--semgrep-json`. Its new gate tests fail against
0.235.1's `scan-gate.mjs`.

**Neither has run on GitHub yet.** PowerShell that nothing static holds (a
person's library script, terminal input, the Go agent's own strings) is not
read.

§232 (0.236.1) is two measurements that could report what did not happen:
API start-up time (`quality.startup-time`) and the in-app docs' heading
anchors (`docs.anchor-slug-parity`).

- **Start-up time.** Until 0.236.1 the weekly run (§225) wrote start-up as
  NOT RUN, because the API does not start without PostgreSQL and its secrets.
  Its `regression` job now has a PostgreSQL service, pinned by digest
  (`postgres:16.16@sha256:…`), whose URL only the start-up step is given, so
  no unit suite sees a database. `quality-measure.mjs startup --migrate`
  refuses a database whose name has neither `scratch` nor `test` in it (as
  `run-e2e.sh` does) and never listens on 443, 3000, 3001, 4000 or 4001. It
  runs `prisma migrate deploy`, then starts `node dist/main.js` five times.
  Each start gets new scratch secrets, checked against the API's own
  `secret-rules.ts` before use (the launcher secret is never the JWT secret,
  §173/§176), `NODE_ENV=test`, and every background switch the API's source
  reads turned off. The switches are found by name in `apps/api/src`, so a
  sweep added later is off too. Nothing but `PATH` and `HOME` is inherited.
  Each start is timed from spawn to the first 200 `{"status":"ok"}` from
  `/api/v1/healthz`, the route an outside monitor reads, and the median is the
  figure. A failed migration, or any start that exits or does not answer
  within 120 s, is FAIL, however fast the other starts were. A figure is
  compared only with a baseline from the same kind of environment (a CI
  runner's with a CI runner's); without one it is WARNING, never PASS.
  `quality-report.mjs` believes a start-up PASS or WARNING only when it
  carries its runs, no failed one and a median (`startupState`): a result
  that says PASS with a failed start is FAIL there, so a measuring script
  that misjudged still cannot report a failed start as a pass. The figure
  goes into the report's performance section and the step summary, with its
  state and where it was measured. The baseline's start-up entry stays
  NOT RUN until a CI run's result is recorded with `--record-from`, which
  refuses a result with a failed start or one measured anywhere but CI. The
  development host's figure is kept beside it, labelled local, and is never
  compared.
- **Docs anchors.** `gen-docs-bundle.mjs` made its own heading ids: it
  collapsed whitespace runs, cut at 80 characters and numbered a repeat `-2`,
  where GitHub turns each space into a hyphen, keeps the whole heading and
  numbers repeats `-1`. So 83 of the 1,394 bundled headings had a different
  anchor in the app, and a link written for one renderer was broken in the
  other: two in-doc links (in `troubleshooting.md` and `security-reports.md`)
  went nowhere in the app, and one search hit (`sso-keycloak.md`) pointed at
  no heading. From 0.236.1 the bundle takes its ids from
  `apps/web/scripts/lib/docs-anchors.mjs`, which uses the same `slugger` and
  `headingText` that `check-markdown-links.mjs` (§228) checks every markdown
  anchor with. A `page.md#anchor` link therefore means the same heading on
  GitHub and at `/docs/page#anchor`, and §228's check covers both. All 26
  hard-coded `/docs/<page>#<anchor>` links in the console and the API resolve
  under both rules, so none had to move.

Proof: `unit-quality-report.mjs` (CI) covers the start-up judgement. A failed
migration and any failed start are FAIL, checked across a matrix of runs,
baselines and environments. A missing or other-environment baseline is
WARNING, and the +50% tolerance is tested at its boundary. It also covers the
scratch-name refusal; the switches found in the source (a superset of every
sweep `run-e2e.sh` and `e2e-ui.mjs` turn off); the environment, which inherits
nothing; and the secrets, which pass `secret-rules.ts`, loaded from source.
The script itself runs with no database and with a non-scratch one, and is
UNAVAILABLE both times. `startupState` turns a PASS with a failed start into
FAIL. The figure reaches the performance section and the summary, and the
workflow's service and step are checked. Against 0.235.1's scripts those
tests fail. `unit-docs-anchors.mjs` (CI) runs the bundle into a temporary
file and checks, page by page, that its heading ids are exactly the anchors
`check-markdown-links.mjs` computes, in both directions. It also checks that
every contents entry and search section points at a heading, that every
`page.md#anchor` between bundled pages and every hard-coded `/docs/…#…`
resolves, and that the GitHub slug fixtures of `unit-markdown-links.mjs`
hold. With 0.235.1's slug rules it fails four of its ten tests. This script
runs the start-up judgement and the report's matrix itself, and checks the
workflow, the bundle's import and CI's steps. **The weekly workflow has not
run on GitHub yet, so no CI runner has measured start-up time**; the one
figure so far is the development host's.

§233 (0.237) is a Windows build out of servicing, shown where patching reads
as healthy (`pm.os-servicing-visible`). A computer whose release no longer
receives security updates is offered none by Windows Update, so a patch policy
over it recorded "nothing to install" every window, and nothing in patching said
why. Diagnostics knew (`OS_SUPPORT`, *Windows support*), but patching never asked.
From 0.237, `PatchPolicyService` adds the out-of-servicing computers to the
"nothing to install" result, on both the all-at-once and the canary path. It
names each computer and the date its updates ended, says what fixes it, and lists
them in `lastProposal.outOfServicing`. `GET /endpoints/:id/patches` carries
`osSupport`, which the device's Patch status card shows. Both use the same pure
`osSupport()` from `diagnostics-catalog/interpret.ts`: one table, one rule, no
lookup. Unknown, a build missing from the table or a table more than a year old,
is never reported as ended. The outcome stays an ok "nothing to install": no
deployment is proposed, and nothing is installed or refused because of it.

Proof: `unit-os-servicing.mjs` (CI) covers which builds count as ended, the
Enterprise date, Unknown never counting as ended, and the sentence.
`e2e-patch-policies.mjs` (CI) runs an approved all-at-once policy over a
Windows 11 21H2 Pro computer and a 25H2 one that are offered only a Defender
update. The window records nothing to install, names the 21H2 computer with
2023-10-10 and not the other, lists it in `outOfServicing` and proposes no
deployment; each device's Patching view reads critical and healthy. Against
0.236's code those five checks fail. This script checks that both paths add the
sentence and the list, and that the device route returns `osSupport`.

§234 (0.238) is the competitive-readiness documents, generated from data
(`docs.competitive-readiness`; the owner's directive of 2026-12-20). The
matrix, readiness, tracker, evidence, limitations and ClientSt0r pages are
written by `scripts/gen-competitive-docs.mjs` from `docs/competitive/*.json`
and never by hand, so a figure cannot be raised by editing a page. Before
writing, the script refuses data that would inflate a measure:
- a capability graded validated with no real-device evidence;
- a missing or planned one claiming real-device evidence;
- an unknown status or phase, or a duplicate;
- a competitor claim with no official https source.

The five measures (development, automated tests, integration, real device,
production) are computed shares and are never combined. A simulated test
counts toward integration and never toward real-device or production.

Proof: `unit-competitive-docs.mjs` (CI) runs each refusal and each measure,
plus a build over the committed data. ci.yml fails when a page differs from
its regenerated form. This script checks that the CI step runs both, and that
the generator still carries those refusals.

§235 (0.239) is the disk capacity forecast and the server sizing calculator
(`mon.disk-forecast`, `ops.sizing-calculator`). A forecast is a claim about the
future, so it must never be drawn from too little. `forecastDisk`
(`metrics/disk-forecast.ts`, pure) refuses before it computes a date: no
reading in 48 hours, fewer than 8 readings, under 3 days of them, a level or
falling line, or a rising one whose 95% interval reaches zero; a drop of 5
points that lasts restarts the window. The DISK_FORECAST monitor acts only on
evidence: a clean-up, a level or a shrinking drive clears; a missing or
uncertain forecast, or a low-confidence one, holds, so it neither raises nor
clears. It is opt-in (never in RECOMMENDED, created by no code or migration),
read-only over `EndpointDiskSample`, and raises and clears through `raise` and
`resolveOpen`, so notification policies, maintenance windows, quality rules
and tickets apply. From 0.292.1 (the owner's agreement of 2026-12-24)
the clear may pass a recovery observation built by `recovery()` or
`recoveryFrom()` (§288), so a forecast recovery may carry a value. The sizing calculator (`apps/web/lib/sizing.ts`, pure)
gives every figure a basis and a source, marks everything past the measured
5,000 devices as extrapolated, and takes relay bandwidth from RustDesk's own
documentation, saying Rem0te has not measured it.

Proof: `unit-disk-forecast.mjs` (CI) runs the forecast over linear growth,
noise, outliers, a clean-up step, flat, decreasing, too few readings, too
short a span, a silent device, a large disk and a nearly full one, and every
alert verdict. `e2e-disk-forecast.mjs` (run-e2e.sh) raises on a scratch API from
synthetic history, holds in a maintenance window, recovers after a clean-up
and closes when the monitor goes. Against 0.238's code both fail (there is no
forecast module and DISK_FORECAST is refused as a kind). `unit-sizing.mjs` (CI)
reproduces the measured figures at 1,000 and 5,000 devices. This script checks
the refusal order, the verdicts, opt-in, the read-only sweep and the
calculator's labels.

§236 (0.240) is printer inventory as configuration only, and removing the
Windows agent at the computer (`dm.printer-inventory`,
`dm.windows-agent-removal`). The inventory pass now lists printers: on Windows
seven `Win32_Printer` fields (name, driver, port, shared, default, network,
status and the offline flag), on Linux and macOS `lpstat -p -d -v`. No print
job is ever asked for (`Win32_PrintJob`, `Get-PrintJob`, `lpstat -o` or `-W`),
because a job name is whatever someone printed. `lpstat`'s device URI can carry
a user name and password, so only its scheme is sent. `sanitizePrinters`
keeps exactly the seven fields from whatever arrives, and no list is unknown,
never "no printers". Changed in 0.311.2 at the owner's decision of
2026-12-28: the SYSTEM inventory also reads each loaded user hive (a
`S-1-5-21` SID only, at most 20) for the key names under
`Printers\Connections` (at most 32, never their values) and its `Device`
default, with the SID's account name, in a guarded block of its own
(`assertUserPrintersBlockSafe`: three fixed registry paths, nothing written,
no credential, password or job). `sanitizeUserPrinters` keeps exactly SID,
account, server and printer names and the default, shown on the Printers
card with inventory's visibility (`unit-printers.mjs`).

`rem0te-agent.exe uninstall` removes the signed agent: its two scheduled
tasks, the tray's Run value, its running processes by exact path, its two
folders and the verified bootstrap's, and `HKLM\SOFTWARE\Rem0te` in both
views. Every name is a constant and the Windows side checks it again. A link
or junction inside is removed as a link and never followed, and a linked agent
folder is refused. Like `repin` (§214), it refuses SYSTEM and an unelevated
token before it touches anything, so the heartbeat and everything the portal
starts cannot run it. It is not an approved action, and the heartbeat never
names it. With nobody at the console it needs `--yes`. RustDesk stays unless
the administrator asks. Keeping RustDesk after Managed Secure Access changed
its settings is refused (fail closed), since the saved originals are in a
folder only SYSTEM reads. The agent's last report, `POST
/enrollment/agent-removed`, needs the device secret
(`agent_removed_unauthenticated` is audited) and is recorded as
`AGENT_REMOVED_AT_DEVICE`; the record and its history stay until someone
archives the computer. Changed in 0.303.0 at the owner's decision of
2026-12-27: in the same transaction as that row (or 503 and neither), the
report retires the secret it came with as a rotation does (§198,
`retireRemovedSecret`), on the console path too. A copy then authenticates
nothing: the heartbeat refuses it as `secret_retired` with no liveness, and
re-enrolment binds a new one. From 0.250 the
console removes the agent through the approved action `windows.agent.remove`,
a separate entry into the same removal that accepts only SYSTEM and a verified
plan's job; the command still refuses SYSTEM (§251).

Proof: the Go tests in `internal/agent/uninstall_test.go` (CI, Linux, Windows
and macOS) cover the refusals (SYSTEM, unelevated, an unreadable token, no
confirmation, no `--yes` without a console) and show they change nothing.
They check that RustDesk is kept by default and removed only when asked, the
Managed Secure Access refusal, that a symbolic link is never followed and a
linked state folder is refused, that the running program is left for the
restart, and that neighbouring tasks, Run values and folders survive. They
also cover the report's portal and identity. `TestLabAgentUninstall`
(`lab-windows.yml`, its own runner, not a required check) builds the agent and
runs `uninstall --yes --keep-rustdesk` from its installed path as the runner's
administrator, against a stand-in install made by the exact names. It checks
that nothing is left but the program's own file and folder, both on the
delete-at-restart list, and that a junction's target and the neighbours
survive. It has not run on GitHub at the time of writing. `e2e-agent-upgrade.mjs`
(CI) refuses a wrong secret, an unknown ID and five malformed bodies, records
one valid report as the computer's and its secret retired (refused at the
heartbeat, a device route and a second report).
`unit-printers.mjs` (CI) runs the served collector under PowerShell over
fixture `Win32_Printer` output and over a spooler that does not answer, then
through the sanitiser. `e2e-monitoring.mjs` covers ingest, history and the
device page. `e2e-linux-agent.mjs` and `e2e-macos-agent.mjs` stub `lpstat`
with credentials in its URIs and a marker on any other use. Against 0.238's
code the printer tests fail, because there is no collector or column, and so
do the removal tests, because there is no command or route. This script checks
each rule above in the source.

§237 (0.241) is single-use, expiring support invitations
(`ra.support-invitations`). A technician sends a link to a person with no
Rem0te agent, who uses it to start an attended RustDesk session. The link is
a credential, so each of its properties is pinned:
- **Entropy.** The token is 32 bytes from `crypto.randomBytes` (256 bits,
  43 base64url characters). Only its SHA-256 is stored; migration 0184
  CHECKs the column is a digest. A lookup is by that digest, and the digest
  found is compared again with `timingSafeEqual`.
- **Single use.** Sending the ID is one conditional update from a live
  status (`CREATED` or `OPENED`) and an in-date expiry to `USED`. Eight
  racing sends get one winner. After that, the link answers like an unknown
  one: 410 `INVITATION_NOT_VALID`, the same for used, expired, revoked and
  unavailable.
- **Expiry.** The technician chooses 5 to 120 minutes, 30 by default. A
  value outside that range is refused, never clamped. Migration 0184 refuses
  an `expiresAt` past `createdAt` plus 120 minutes.
- **Scoping.** The customer comes from `requireScope`, so a technician in one
  customer naming another is refused. Every technician route reads through
  `businessWhere`. Only the technician who made an invitation connects with
  it, and only for an hour after the person sent their ID. Making one needs
  the Quick Connect permission and switches, and a fresh confirmation under
  the new catalog key `support.invitation`. That key defaults to off, like
  every key but `terminal.open` and `policy.neverexpire`. An API key cannot
  make one.
- **Audit.** Every step (created, opened, used, revoked, expired, refused) is
  an `ActivityLog` row written in the same transaction as the step. A
  refused row rolls the step back with 503 `AUDIT_UNAVAILABLE`, as in §226.
  No row carries the token or its digest.
- **Rate limit.** The two public routes take the token in the body, never
  the path. They allow 20 opens and 5 sends a minute per address.
- **Fail closed.** Quick Connect switched off, a customer inactive, or the
  technician's account no longer active: a live link answers 410.

What RustDesk enforces is stated, not claimed: the person's consent (the
accept prompt on their screen) and the session itself. Rem0te cannot
observe either.

Proof: `unit-support-invitations.mjs` (CI) runs the token, the comparison,
the bounds, single use under a race, expiry, revocation, the audit rollback
and the step-up. `e2e-support-invitations.mjs` (run-e2e.sh) runs creation,
the public page by token, second use, expiry, revocation, cross-customer,
the audit rows, the database CHECKs and both rate limits. Against 0.240's
code neither runs: the module and the routes do not exist. This script checks
each property above in the code.

§238 (0.242) is installed-application end of support (`sec.app-lifecycle`).
The Vulnerabilities page's *End of support* view and each device's
*Application end of support* card say which installed applications are past
or within 90 days of their vendor's end-of-support date. The rules pinned:
- **Sourced and bundled.** The table is `app-lifecycle.ts`, which imports
  nothing; neither it nor its service reaches the network. Every product and
  every line has an https source (a literal, or Microsoft's https lifecycle
  base) and the checked date, `LIFECYCLE_TABLE_REVIEWED`, a real day. Every
  end date is a day or, where the vendor gives only that, a month.
- **Unknown is never "supported".** A program the table does not recognise
  gets no state at all and is only counted. A recognised product on a line
  the table does not list, or with no readable line, is `unknown`, and so is
  everything once the table is more than a year old. `supported` is decided
  last, once, after a sourced date. A device is `not_assessed` off Windows
  (a distribution backports fixes past upstream end of life), `unknown` with
  no or a stale inventory or a stale table, and `none_found` only last.
- **Scoped as its neighbours.** The fleet route is `security:view` through
  the Center's `scope()`; the device route is `computers:view` behind
  `assertEndpointInScope` and `endpointVisibilityWhere`. Neither has a write
  twin, and the service writes nothing.
- **Honest about what it is.** The statement every response carries says it
  is not a vulnerability finding and not a substitute for a
  vulnerability-management or EDR product; `docs/vulnerabilities.md` says the
  same.

Proof: `unit-app-lifecycle.mjs` (CI) runs the table's validator (and that it
refuses each defect), matching on the names the vendors' Windows installers
register and their look-alikes, the last day, the day after, 90 and 91 days
before, a month-precision date through and after its month, unknown lines, a
stale table, and every device state. `e2e-app-lifecycle.mjs` (run-e2e.sh)
reads both routes on a scratch database with synthetic inventories in two
businesses and a second tenant: each state, the sources, a business seeing
only its own, another business or a tenant by id refused, `security:view`
required for the fleet view and not for the device's. Against 0.241's code
neither runs: the module and the routes do not exist. No real computer's
inventory has been read by it. This script checks each rule above in the
source.

§239 (0.243) is device-control reporting: removable-storage policy and
application control on Windows (`sec.device-control`). It is **reporting
only**: Rem0te reads these settings and never sets, enforces or claims to
enforce them.

- **The collector only reads.** `Get-Rem0tePalDeviceControl` sits inside the
  guarded read-only palette block (§86), before the certificate read, and
  the baseline calls it once. Its only commands are `Get-Command`,
  `Get-AppLockerPolicy`, `Get-Service`, `Get-CimInstance`, `Select-Object`
  and the palette's own helpers. It contains no `Set-`, `New-`, `Remove-`,
  `Add-`, `Clear-`, `Enable-`, `Disable-`, `Start-`, `Stop-` or `Invoke-`
  command, no `-Value`, no call operator, no `reg.exe` and no CiTool.
- **It asks only for the listed values.** The registry values it reads are
  the spec lines rendered from `DEVICE_CONTROL_VALUES` (catalog.ts), each
  through `Get-Rem0tePalReg`, so an unread value is `unreadable`, never a
  default. From AppLocker's effective policy, only a collection's `Type`,
  `EnforcementMode` and its children's element names are touched. No rule,
  path, publisher, hash or user leaves the computer.
- **The sanitiser keeps the shape.** It keeps exactly the seventeen
  readings, a listed collection type, a listed mode or null, a rule count,
  a service state from the closed list, and Code Integrity 0–2 or null.
- **Unknown is never allowed or blocked.** `dcState` maps only `set` with a
  number to denied or not denied. Absent or no key is `not_set`, and
  anything else is `unknown`. Both judges return `unknown` before they can
  return `fail` when something deciding could not be read, and an agent
  before 0.243 is unknown. A denial or enforcement that was read decides.
- **No enforcement surface.** No route, catalog action or script sets a
  removable-storage, AppLocker or App Control policy. Both controls' fixes
  say Rem0te does not change the setting, and policies stay audit-only
  (§120).

Proof: `unit-security-device-control.mjs` (CI) covers the closed lists
against the signed script and the sanitiser on hostile input. It checks
every unknown and partial case of both judges, and that the palette guard
refuses a registry write, a key created, a value removed, an AppLocker
policy set, CiTool and a service started. Under pwsh it runs the Parser API
over the shipped installers and heartbeat, and the agent's function against
stubs in four worlds (locked, open, unreadable, partial), where nothing
that writes is called. `e2e-security-device-control.mjs` (run-e2e.sh) covers
storage, the sanitising, the report, tenant scoping, an older agent and
Linux. Against 0.241's code neither runs: the function, the controls and the
report do not exist. Nothing has run on a real Windows computer
(`sec.device-control-windows-validation`). This script checks each property
above in the code.

Changed in 0.313 (`sec.device-control-sources`), disclosed in its changelog:
the same function reads the sources 0.243 did not, still only reading, as
`deviceControl.sources`. Six more machine values through `Get-Rem0tePalReg`
(twenty-three in all): the second WPD class key
`{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}` (Deny_Read, Deny_Write), the Custom
Classes switches (`Custom\Deny_Read`, `Custom\Deny_Write`) and Defender for
Endpoint device control's `DeviceControlEnabled` and `DefaultEnforcement`
under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager`
(its policy groups and rules are not read). The two Custom Classes lists are
read by a new palette helper, `Get-Rem0tePalGuidList`, which keeps a value's
data only when it is a class GUID, at most 32, and never a value name. The
per-user policy is read from each signed-in account's loaded hive:
`Get-ChildItem` lists `Registry::HKEY_USERS` once, only user SIDs
(`S-1-5-21-…`, at most 20) are read, each for Deny_All and Removable Disks
Deny_Write only, and the result is counts of accounts; no SID or name leaves
the function. Those two commands join the guard's list for these reads only.
The removable-write judge uses them only when an agent sent them (from
0.313): the Custom Classes deny-write list naming the removable-disk class
is a denial; a switch, list or Defender value that could not be read is
unknown; Defender device control turned on is unknown, never fail, because
its rules are not read; a per-user denial is said in the evidence and is not
a device-wide pass. An agent before 0.313 is judged as before. CiTool's list
of App Control policies was still not read (it needed a palette change,
§86), nor any third-party tool. From 0.321 (the owner's decision of
2026-12-29) CiTool's list is read by its own palette function,
`Get-Rem0tePalCiPolicies`, outside `Get-Rem0tePalDeviceControl`, whose
command list and "no CiTool" rule above are unchanged. Proof: `unit-security-device-control.mjs`
(CI) covers the lists against the signed script, the sanitiser on hostile
input, every new judge case, and under pwsh the function against stub hives
and keys in the four worlds. **Nothing has run on a real Windows computer,
and the Custom Classes list key and Defender's policy values are named from
Microsoft's documentation, not read from a real one.**


§240 (0.244) is the agent removed at the computer, on the device page and in
the device list (`dm.agent-removed-on-device-page`). 0.240's report
(`POST /enrollment/agent-removed`, §236) writes one `AGENT_REMOVED_AT_DEVICE`
row (and from 0.303 retires the secret, leaving `agentSecretSetAt`). The marker is read from that
row (`endpoints/agent-removal.ts`), never stored beside it, so the page cannot
say "removed" without the evidence and cannot miss evidence that landed. It
counts only a row newer than `RustdeskNode.agentSecretSetAt`: the removal
deletes the device secret at the computer, so every way back (a claim token or
the page's reinstall link, an accepted device secret) binds
a new one and moves that time, and a removal reported under an earlier
enrolment is not shown. Restoring an archived computer is not a re-enrolment
and leaves it. Archiving from the notice is the existing
`PATCH /endpoints/:id/archive` (`computers:remove`, audited, grants revoked as
ever), asked with `useConfirm`, never `window.confirm`; the status is a
`StatusBadge` with a word. Changed in 0.303.1 at the owner's decision of
2026-12-27: the notice's archive passes the retired reason `agent_removed`
(it recorded *Archived*).

Proof: `e2e-agent-upgrade.mjs` (run-e2e.sh), section *0.244 (§240)*: no
marker before a report; after one, the page shows the audit row's time, the
operator and the RustDesk outcome, to an owner and a `computers:view` user,
never to another business; the list row carries it; a view-only user cannot
archive, the owner can, and an archived or restored computer still shows it;
a claim token made for the computer, and separately an accepted device
secret, clear it, while an offered secret alone does not; the audit rows stay.
Before 0.244 the section cannot pass (not run against the old code): neither the page
nor the list has the field. This script checks each rule above in the source.


§241 (0.244.1) is a departing technician's waiting support invitations
(`ra.support-invitations-offboarding`). Before it, an invitation failed
closed only when its maker's account stopped being active, so a technician
removed from a customer with the account left active left links that still
took a person's RustDesk ID. Three layers now:
- **Offboarding** revokes the subject's invitations in scope outright (live
  and in date, or used inside the hour of Connect), suspended or not, as its
  own case step (`support_invitations`), each a `SUPPORT_INVITATION_REVOKED`
  row with `reason: offboarding`, the technician and the state it left, by
  the person who offboarded. The preview counts them.
- **Every access-loss event** (§201, `access-revocation-events.ts`) makes the
  service ask again whether the maker could make the invitation now: the same
  actor every request is rebuilt with (`ActorResolverService.contextFor`), a
  way into that customer, and Quick Connect there. Where not, it is revoked
  with `reason: access_lost` and the trigger.
- **At use**, whatever path took the access away and whether or not it said
  so, `refuseOrPass` asks the same question and refuses (`unavailable`),
  audited. A refusal, not a revocation: access given back makes the link work
  until it expires.
Each revocation is `step()`: the conditional update and its audit row in one
transaction, as §237 requires. Connect was already the maker's only, through
`businessWhere` and Quick Connect's own permission check.

Proof: `e2e-support-invitations.mjs` (run-e2e.sh), section *0.244.1 (§241)*:
offboarding a technician with the account left active revokes their waiting,
opened and used invitations (preview 3, step done 3, each audited with the
reason and its prior state), the links answer 410 and the departed technician
cannot connect, another technician's link is untouched; moving a technician to
another customer revokes theirs through the listener (`access_lost`,
`user_moved`); a permission taken away in the database, which emits nothing,
leaves a link refused at open and accept that works again when it is given
back; a permissions change that keeps Quick Connect revokes nothing. Run
against 0.244.0's code the suite fails 8 checks (72/8); on 0.244.1 it passes
80/0. This script checks each rule above in the source.

§242 (0.245) is feature upgrade policies (`pm.feature-upgrade-policy`). A
feature upgrade (Windows 10 to 11, or to a later Windows 11 release) is never
installed by an ordinary policy, and now has its own, explicit kind of the
signed patch policy document: a signed `featureUpgrade` field (version 1,
`windows11`, 24H2 or 25H2) and an `allow` of the Upgrades class alone.
- **The kinds never mix.** `validatePolicyDoc`, run by the portal and by the
  signer, refuses the Upgrades class in a document without a target, and in a
  feature upgrade document anything else, a canary, a restart window, the
  RustDesk-session exception and "never expires". `PolicyAllow` (ordinary
  policies and series settings), `UpdateFilter` (plan filters) and the
  agent's `Installable` still have no Upgrades class.
- **Nothing runs under one.** `evaluatePolicyPlan`'s first statement refuses
  every plan under a feature upgrade document (`feature_upgrade_unvalidated`):
  no install of one has been validated on a real computer and the agent has
  no path that installs one. The sweep branches to `judgeFeatureUpgrade`
  before `propose`, and judging opens no deployment, plan or restart; it only
  records which computers are eligible and why the others are refused.
  `propose`, `proposeRestarts` and `goLive` refuse the kind again.
- **Authorization is any policy's.** The route asks for a fresh sign-in
  (`patching.policy`, and `policy.neverexpire` declared as on the ordinary
  create route; no step-up list changed) and the signer's approval;
  admission runs the scope and high-risk access checks on every computer,
  refuses a signer that does not know the kind, keeps one feature upgrade
  policy per computer, writes no member rows (it holds no computer's
  patching), and refuses any computer that is not eligible, judged only after
  the scope checks and before anything reaches the signer.
- **Unknown is never eligible.** `featureUpgradeEligibility` is eligible only
  when every check passes; a fact never collected or older than 30 days is
  unknown. Migration 0191 holds `kind` to two values and a feature upgrade
  policy out of every series.

Proof: `unit-feature-upgrade.mjs` (CI) and `e2e-patch-policies.mjs`
(run-e2e.sh), section *0.245 (§242)*: 63/0 and 180/0. The behaviour is new,
so neither was run against 0.244.1 (no route, module or document field to
load). This script checks
each rule above in the source.


§243 (0.246) is Linux and macOS volumes in the drive monitors
(`mon.disk-forecast-posix-volumes`). Before it, DRIVE_FREE and DISK_FORECAST
took drive letters only, so a filling `/` on a Linux server was forecast on
the Performance tab and never alerted. Both now judge the mount points the
Linux and macOS agents report, one alert per mount. The rules:
- **A Windows drive keeps its key.** `driveKeyOf` is unchanged (the 0.55
  check above still pins it), and `volumeKeyOf` hands every drive letter to
  it, so every alert open before 0.246 deduplicates, clears and escalates as
  before.
- **A mount reaches a key only through `mountSuffix`**: the mount itself when
  it is made of letters, digits, `.`, `_`, `-` and `/` and is at most 48
  characters, otherwise `~` and 16 hex characters of its SHA-256. The key is
  stable, bounded and carries no `:`; it starts with `/` or `~`, so it can
  never be a drive letter. A reported mount must be absolute printable ASCII
  (`MOUNT_INPUT`), or it is ignored.
- **Pseudo and system volumes are never judged**, even when a monitor names
  them: `tmpfs`, `squashfs`, `overlay`, `devfs`, the kernel pseudo-filesystems,
  `fuse.*`, optical media, the `/proc` `/sys` `/dev` `/run` trees and the
  macOS system volumes (`volume-keys.ts` `isPseudoVolume`).
- **A monitor narrowed before 0.246 stays narrowed**: one that names any
  volume covers only the named ones, so naming `D:` covers no mount.
  DRIVE_FREE leaves `/` to the system-disk monitor by default.
- **Nothing new is asked of an agent and nothing is written** but the alert;
  the sweep reads what the inventory pass and the volume history already hold.

Proof: `unit-disk-forecast.mjs` and `unit-alert-conditions.mjs` (CI): every
letter's key equals `driveKeyOf`'s, the 0.239 and 0.55 keys and titles
literally, mount keys plain, hashed, sanitised and bounded, the filter on
what the agents send, the parameters. `e2e-disk-forecast.mjs` (run-e2e.sh),
the *0.246 (§243)* sections: a Linux `/` filling raises one alert keyed
`disk-forecast:<computer>:/`, its tmpfs and a Mac's system volume never, a
maintenance window holds a Linux alert, a clean-up resolves it; DRIVE_FREE
keys WIN's D: by the letter and LINUX's `/home` by the mount, leaves `/` out
and resolves `/home` when it has room. Those checks fail against the code before 0.246
(a mount was not a volume). No real Linux or macOS computer has raised one.
This script checks each rule above in the source.


§245 (0.246.1) is the reason a support invitation was revoked, shown in the
list (`ra.support-invitations-revoke-reason-shown`). Before it, an invitation
revoked by offboarding or a loss of access (§241) read only *Revoked*; why,
and who did it, were in the audit log alone. Now:
- **On the row, in the same step.** `revokeReason` (`manual`,
  `offboarding`, `access_lost`) and `revokeTrigger` (the access-loss path) go
  in the same conditional update as `status: REVOKED` inside `step()`, the
  transaction that writes the `SUPPORT_INVITATION_REVOKED` row (§237). A
  refused audit row undoes both. Migration 0193 adds the columns with no
  backfill, and CHECKs the vocabulary: a reason only on a revoked row, one of
  the three, and a trigger only with offboarding or a loss of access.
- **No reason invented.** A row revoked before 0.246.1 has none and the list
  says *Revoked* with no reason; with nobody recorded either, nobody is named.
- **A name only where the viewer already sees that person**
  (`revokerFor`): the viewer (*you*), the maker (named on the same row), or,
  with `users:view`, a member of that invitation's business (a Platform
  Admin sees everyone), looked up in one query bounded by the list's 50 rows
  (`revokerNames`). Anyone else is *an administrator*; nobody, with a reason,
  is *the system*.

Proof: `unit-support-invitations.mjs` (CI) checks each write, the rollback,
every trigger's words and each viewer; `e2e-support-invitations.mjs`
(run-e2e.sh), section *0.246.1 (§245)*, shows each path's reason on a scratch
API and database: by hand (maker and owner), offboarding, `user_moved`, and an
expired assignment noticed by the sweep (*the system*), what a technician with
and without `users:view` sees, a pre-0.246.1 row with no reason, the 0193
CHECKs, and nothing of it in another business's list. This script checks each
rule above in the source.

§246 (0.247) is the Feature upgrades page (`pm.feature-upgrade-console`). It
draws 0.245's feature upgrade routes (§242), under which nothing is installed,
so the page must never say or suggest otherwise. The rules:
- **The server's sentence, wherever a policy is shown.** The list, the
  eligibility read and a feature upgrade policy's detail each carry
  `unvalidated` (`FEATURE_UPGRADE_UNVALIDATED`). The page draws that text, as
  sent, at the top, on every policy row, in the form, in the proposal's
  confirmation and on the policy's own page, and only once a response carried
  it. No web file holds a copy of the sentence.
- **No claim that an upgrade ran.** No text in the page, its component, its
  rules or the policy page reads as an upgrade done, under way or to come, and
  no control is named for one; the only action is a proposal to the approval
  signer. A feature upgrade policy's page has no class, staging, restart,
  device-state or deployment rows, and each window's outcome is the server's
  code and message.
- **Unknown is never a pass**, and an approved policy is not drawn as a success.
- **Proposing asks first** (`useConfirm`), then for the fresh sign-in the
  route asks, and sends no `allow`, restart window or never-expires. The form
  is drawn only to a Platform Admin, a Business Owner, a technician or someone
  with `actions:request`; the page itself needs View devices.

Proof: `unit-feature-upgrades.mjs` (CI) and `e2e-ui.mjs`'s `featureUpgradesUi`
(CI, axe on every page it opens), at both widths and in both themes. The page
is new, so neither was run against 0.246.1. This script checks each rule above
in the source.

§247 (0.248) is the capacity matrix (`ops.capacity-matrix`): one command,
`apps/api/scripts/capacity-matrix.mjs`, runs the named sizes (100, 500, 1,200
across 60 customers, 5,000, 10,000, 25,000 simulated endpoints) through the
existing `bench-heartbeat.mjs` and `bench-console.mjs` and writes a JSON
result and a markdown report. It is a load generator, so what it may touch,
and what its figures may claim, are the protections:
- **A scratch stack only** (`checkTarget`): the database name must contain
  `scratch` (a `test` database the benchmarks accept is not enough here); the
  benchmarks' API port may not be 3001, 3000, 443 or another production or
  shared port; an API URL must be http on loopback, so https (a deployed
  server) is refused. The harness checks before it opens a database
  connection or starts anything.
- **It never starves a shared host.** MemAvailable is read every second; below
  1.5 GB (a floor that can be raised, never lowered, and that fails closed
  when unreadable) the size's process group gets SIGTERM, each benchmark stops
  its API and removes its fixtures, the size is ABORTED and the rest are NOT
  RUN. Each size runs under `flock` on the heavy lock, `nice -n 19` and
  `ionice -c3`. 5,000 and up need `--dedicated-host`, enough memory and no
  production on the host (port 3001 answering, or `/opt/reboot-remote`);
  otherwise they are NOT RUN with the reason.
- **Every figure is labelled simulated**: the report's title, every figure
  table's Basis column and its closing section, and the JSON's `basis` and
  `realEndpoints: false`, on every size. A size not run is NOT RUN, never a
  pass. `docs/capacity-results.json`, the first runs, holds to the same.

Proof: `unit-capacity-matrix.mjs` (CI) refuses each bad target, holds the
floor, plans the large sizes NOT RUN on a shared host, and checks the
report's and the JSON's labels; the first runs (100, 500, 1,200 across 60 on
the shared 8 GB host) are recorded in server-sizing.md. This script checks
each rule above in the source and the recorded results.

§248 (0.248.1) is the built-in technician presets present before an
end-to-end suite reads one (`ops.e2e-preset-seed-precondition`). The API
writes them (`l1-help-desk`, `l2-technician`, `l3-senior`, …) at start-up, in
`ControlsStore.seed()`. Ten suites read one to build their fixtures before
their own API had started, so on a fresh scratch database the read returned
null and the suite crashed at set-up (`TypeError: Cannot read properties of
null (reading 'id')`). In `run-e2e.sh` an earlier suite's API had always
seeded them, so CI never showed it. Now:
- **One seed, the API's own.** `apps/api/scripts/lib/presets.mjs`
  `seedBuiltInPresets(prisma)` runs `ControlsStore.seed()` from the built
  `dist`, so it creates exactly what the API would at start-up, never
  overwrites a row that exists, and holds no preset list of its own to drift.
  It refuses a database whose name does not contain `scratch` or `test`.
- **Before the read.** `e2e-msa-sessions`, `e2e-containment`,
  `e2e-monitoring`, `e2e-action-retry`, `e2e-approved-action`,
  `e2e-blackouts`, `e2e-maintenance-actions`, `e2e-software-catalog`,
  `e2e-software-deploy` and `e2e-staged-patching` call it immediately before
  their first preset read. A suite that starts its API first (`e2e-presets`,
  `e2e-mdm`, `e2e-r05-races`, `e2e-policy-expiry` and others) does not: its
  check that the preset is there is what proves the API's start-up seeding,
  and seeding first would hide a regression in it.

Proof: each of the ten was run alone on a fresh scratch database before and
after (the evidence is in the roadmap item's note). This script checks that
the helper calls the API's own seed and lists no preset, that the seed is
still the create-only upsert over `BUILT_IN_PRESETS`, and that every
`e2e-*.mjs` that reads a technician preset calls the helper or starts its API
before its first read. Against 0.246.1's suites it names the ten.


§249 (0.248.2) is no merge-conflict marker in a tracked file
(`docs.changelog-stray-merge-markers`). Release branches stacked for review
were resolved with diff3 conflicts, and the resolution kept each conflict's
`||||||| parent of <sha> (vX …)` line: twenty reached `CHANGELOG.md`, nine of
them on main from 0.68.2 onwards, and shipped in the in-app changelog.
`check-versions.mjs` and `check-markdown-links.mjs` passed, because such a line
is neither a version heading nor a link. 0.248.2 removes them and adds
`scripts/check-conflict-markers.mjs`, which CI runs over every tracked file: a
line starting with exactly seven `<`, `|` or `>` followed by a space or the end
of the line fails it, and so does a bare `=======` in a file that also has a
`<<<<<<<` or `>>>>>>>` line (alone it is a Markdown heading underline). Binary
files are skipped. It runs its own self-test first. The check confirms the
script reads `git ls-files`, keeps those two patterns and its self-test, and
that CI runs it. Against 0.248.1's tree it names the twenty lines.

§250 (0.249) is no `window.prompt` in the console (`ux.patching-reason-prompts`).
Five patching actions asked for their audit reason with the browser's own
prompt: a patch policy's Revoke, a deployment's Pause, Resume and Cancel, and
a company-wide or assignable policy's Retire. It could not be themed, axe never
saw it, it could not mark Revoke, Retire or Cancel as destructive, and a
reason under three characters was dropped without a word (the page simply did
nothing). The design-drift check counted `window.confirm` but not
`window.prompt`. Now the one confirmation dialog (`useConfirm`) takes an
optional `reason` field and answers with the reason or null. Its bounds come
from `apps/web/lib/reason-field.ts` and are the API's own: the three services
parse `{ reason: z.string().trim().min(3).max(300) }`, and zod 4 counts code
points, so the console does too. The confirm button stays disabled until the
reason fits, and the provider checks it again before answering. Nothing on
the server changed: the API still refuses a reason outside those bounds.
`scripts/check-design-tokens.mjs` gains a `windowPrompt` measure at a ceiling
of 0. That is a new rule, added once the count was already 0, so it tightens
and loosens nothing.

Proof: `apps/web/scripts/unit-reason-field.mjs` (CI) compares the console's
rule with zod's for 28 inputs (whitespace, emoji, 300 and 301
characters) using the bounds read from the three services. The browser suite
(`e2e-ui.mjs`, `UI_SECTIONS=reason-prompts`) opens each dialog, runs axe on
it, enters a reason and sends it, then shows the server's refusal in its own
words. This script checks that no file in `apps/web` `app/`, `components/`,
`lib/` or `hooks/` calls `window.prompt`, `globalThis.prompt`, `self.prompt`
or a bare `prompt(` outside a comment. It also checks that the bounds match
the API's DTO, that the dialog and provider gate on them, that the five
actions ask through `useConfirm` (destructive for Revoke, Retire and Cancel),
and that the drift ceiling is 0. Against 0.248.2's tree it names the three
files.

§251 (0.250) is removing the Windows agent from the console, as the approved
action `windows.agent.remove@1` (`dm.windows-agent-removal-console`). It is the
thirteenth catalog action, in the portal's and signer's `actions/catalog.ts`
and the agent's compiled `internal/action/catalog.go`, so §14's list and §89's
list each gained it in the same commit. Its one parameter is RustDesk `keep`
or `remove`, nothing else, on both sides. It is high impact on any computer,
one computer per plan, never offered to ClientSt0r, never requested from the
Actions tab, never retried (`repeat.safe: false`) and has no rollback. **It is
never signed in direct mode**: `validatePlanAction` refuses a direct plan for
an action marked `neverDirect` (`direct_not_allowed`), which the portal and
the signer both run, `createPlan` refuses first (`DIRECT_MODE_NOT_ALLOWED`),
and the agent's precheck refuses a plan that carries any approval mode
(`direct_not_allowed`). So it always carries two distinct approvers, neither of
them the requester, checked again on the computer. Requesting it needs
`computers:remove` for the device and, when the confirm policy asks for the new
key `agent.remove` (off by default, like every key but `terminal.open` and
`policy.neverexpire`), a fresh confirmation. The Agent card draws nothing for
someone without the permission or on a device that is not Windows. The
approval page leads with a destructive warning (the catalog's `destructive`,
only this action has one) and says what happens to RustDesk.
Changed in 0.315.0 at the owner's decision of 2026-12-28: `linux.software.install@1` and `linux.software.uninstall@1` (§324) are `neverDirect` too, so the count is nine.

Why this is consistent with §236. `rem0te-agent.exe uninstall` still refuses
SYSTEM before anything else, so the heartbeat and everything the portal starts
still cannot run *the command*. The console path is a second entry into the
same removal (`removeInstall`, the names, order and link rules §236 checks):
`RemoveForApprovedAction`, which accepts **only** SYSTEM, a 32-hex job id and
the plan's RustDesk choice, and which only the action runner calls, after the
plan's signature, target, window and approvers are verified. Neither entry
reaches the other: an administrator at the computer cannot name a job, and the
action runner cannot pass the command's checks; no Go file but `cmdUninstall`
calls `agent.Uninstall`. Keeping RustDesk after Managed Secure Access changed
it is refused on both entries (`msaKeepRefusal`). §236's check that "it is not
an approved action" was written about the command; from 0.250 it checks
exactly that (the heartbeat never names `uninstall`, no catalog names an
`agent.uninstall`, and only `cmdUninstall` calls `agent.Uninstall`) instead of
the absence of any agent-removal action. With a job id, the last report
(`POST /enrollment/agent-removed`) now also records that job's outcome; without
one it changes nothing but the audit log, as before.

The result survives the agent deleting its own journal and reporting channel,
without a second channel. Before it removes anything the action writes a
`removal_started` result with what it will remove and waits (20 minutes at
most) for the heartbeat to deliver it and the portal to acknowledge it; the
portal records it in `ActionTarget.removalStartedAt` / `removalPlan`
(migration 0198) with an `ACTION_RESULT` row, in one transaction, and only then
acknowledges, so the agent removes nothing the portal has not recorded as
started. Unacknowledged, it removes nothing and ends `not_executed`
(`start_not_acknowledged`). Once started, the plan is never handed over again:
the journal that would answer a re-delivery is gone. After the removal, the agent's last report names
the job and the portal records the outcome from it (`succeeded`, or `partial`
when something failed), with the `AGENT_REMOVED_AT_DEVICE` row and an
`ACTION_RESULT` row, in one transaction or 503 `AUDIT_UNAVAILABLE`, and only
for a job this computer said it was starting. A removal with no last report
within 30 minutes of its start is set `UNKNOWN` with "outcome unknown — the
agent went silent after starting removal" by the every-minute stale sweep and
before the Agent card reads it: never `SUCCEEDED`. A late report still records
the outcome; until then the uncertain job blocks another removal.

Proof: `internal/action/agentremove_test.go` (CI) covers one approver, the same
approver twice, the requester approving, understated risk, direct mode, a third
RustDesk choice, an extra parameter and the Managed Secure Access refusal, each
refusing with nothing removed; the starting report written and acknowledged
before the removal runs; nothing removed without an acknowledgement, on a
replay too; and partial and refused outcomes. `internal/agent/uninstall_approved_test.go`
(CI) shows the approved entry removes what the command removes and names the
job, refuses an administrator, an unknown owner and a missing or malformed
job, and that the command as SYSTEM is still refused. `unit-approval-signer.mjs`
(CI) refuses a direct plan, a one-approver or low-risk plan and other
parameters, and shows the destructive banner on this action's page only.
`e2e-agent-removal-console.mjs` (`run-e2e.sh`) runs the whole path on a scratch
stack with the agent's real decision code and removal over real directories:
hidden without permission, refused in direct mode and without a fresh
confirmation when asked, two approvals, the starting report, the removal and
the last report recording the outcome; no acknowledgement; a silent agent
recorded as unknown; a forged report changing no job. Against 0.249's code each
fails, because there is no such action, route or column. This script checks
each rule above in the source. **None of it has run on real Windows**
(`lab.windows-agent-removal-console`).

§252 (0.251) is application end of support exported, scheduled and printed
(`sec.app-lifecycle-exports`). The End of support view (0.242, §238) had no
file, no schedule and no PDF section. 0.251 adds two GETs in a controller of
their own, `security/compliance/application-lifecycle/export` (product lines)
and `…/devices/export` (devices), CSV or JSON, under `security:view`,
rate-limited and sent no-store and nosniff, through the view's own parser
(`parseLifecycleQuery`: the business, site, a Platform Admin's tenant and the
device state, never the page). `AppLifecycleService.export` starts in the
Center's `scope()`, refuses above `EXPORT_MAX_ROWS` (`EXPORT_TOO_LARGE`), never
cuts, puts every CSV cell through `csvCell`, and writes `REPORT_EXPORTED` with
`logOrFail` before the body, its meta ids, the closed state and counts only.
Every row carries its state, dates and the vendor's https page; the JSON file
carries the statement, "This is lifecycle reporting, not vulnerability
management" and the table's checked date. **Unknown stays Unknown**: an
Unknown or Not assessed device has no ended or ending count (`null` in JSON,
blank in CSV, never 0), a count that was not read is `null`, and a stale
inventory's applications are marked unconfirmed. Both are schedulable
(`security-app-lifecycle`, `security-app-lifecycle-devices`, placed before the
third-party pair; from 0.303 also at a tenant's level, §142), the devices export keeping one
state through `parseLifecycleQuery`; migration 0199 re-makes the report and
format CHECKs and adds `ReportSchedule_app_lifecycle_params`. A scheduled one
is the view's own export, made as the owner after the pause, `ownerRefusal`
and the confirmed recipients. The Security & Compliance PDF has an
"Application end of support" section (`AppLifecycleService.reportSection`,
the same `scope()`, refused above `PDF_MAX_DEVICES`, writing and auditing
nothing): the reporting sentence, the checked date, the devices by state with
each Unknown reason in full, the product lines and each vendor page in full.
Its audit meta is unchanged (§123). The check reads the controller, the
export, the counts, the section, the schedule lists against 0199 and the web
link lists. Two older checks changed only where they enumerated the
schedulable reports: §144 now compares 0140's CHECK with the list less the two
new exports, and the `security:view` file list names the new controller.
**No end-of-support export, schedule or PDF section has run on a real fleet.**

§253 (0.252) is uninstalling an installed Windows update, as the approved
action `windows.update.uninstall@1` (`pm.update-rollback`). The plan's one
parameter is a KB number, `^KB[1-9][0-9]{5,7}$`, the same pattern on the
portal, the signer and the agent; never a package, path or command. It is
high impact anywhere, one device, not from the Actions tab, not offered to
ClientSt0r, safe to repeat and has no rollback (an update install's rollback
is now this action). It is not requested in direct mode: the Patches tab's
service says why and refuses, and the agent's precheck refuses any plan
carrying an approval mode before it reads anything. It does not carry the
catalog's `neverDirect` or `destructive`, which §251 keeps to
`windows.agent.remove`, so the signer would still sign a direct plan that
something other than the portal submitted; changing that is the owner's
(`pm.update-uninstall-never-direct-signer`). The agent decides from Windows
itself: DISM's package table and each candidate's servicing manifest
(`internal/action/updateuninstall.go`), refusing not found, not installed,
ambiguous, an unreadable manifest, not an update and permanent (servicing
stack updates and packages marked permanent) with nothing run. It never uses
wusa. It removes one package through `DismRemoveArgs` (`/English /Online
/Remove-Package /PackageName:<package> /Quiet /NoRestart`) from the one exec
site in `update_uninstall_windows.go`, System32's `dism.exe` with an argument
array and a package identity checked against `PackageIdentityRE` again there,
and never restarts. It says "succeeded" only after a fresh package list no
longer shows the package installed and DISM asked for no restart; a restart
asked for, or Uninstall Pending, is `restart_required`; a list it cannot read
afterwards is `uncertain`. The request needs a fresh confirmation when the new
key `update.uninstall` asks (off by default) and goes through `createPlan`
only. The check reads both catalog entries, the agent's precheck, decision and
verification order, the Windows exec site, the service and controller, the
confirm key, and that CI and run-e2e.sh run the tests. Three existing checks
changed only where they enumerate the catalog or the step-up files: §14's
catalog list, closed-parameter list and the count of actions not offered to
ClientSt0r (eleven to twelve), §89's catalog list, and §62's step-up file
list. **No update has been uninstalled by it on a real Windows computer.**


§254 (0.253) is notices to the person at the device before a patch policy
installs updates or restarts it, and deferral limits (`pm.user-deferral`). The
setting (notify before installs and/or restart-window restarts, 0-10
deferrals of 15 minutes to 3 days, a deadline 1-336 hours after the first
notice, and go ahead or wait for the deadline when no one could be notified)
is the portal's own, kept on the policy row (or its series) beside the signed
document and never in it: it can only hold a device back from a plan, never
widen what the signer signs. Anything unreadable is off, and off is every
policy before 0.253. Changing it needs the people who may revoke the policy
and a fresh sign-in (`patching.policy`), and is audited with before and after.
The sweep asks `UserNoticeService.gate` before each device goes into an
install ring plan and before each restart plan: it waits (at most 15 minutes a
round), leaves the device out while it is deferred or held, or lets it go
ahead; at the deadline it goes ahead and `PATCH_FORCED_AFTER_DEADLINE` is
written. **The API decides every deferral**, never the device: `POST
/tray/notice` (a device route on the reviewed list) is checked by
`decideDeferral` (shown this round, the count, the deadline, clamped to it)
and taken by one conditional update on the round the tray saw; 0201's CHECK
refuses a deferral past the deadline and its partial unique index a second
open notice per device and kind, so a new window cannot reset the count. **Not
notified is never notified**: a notice is offered only to a tray that names a
Windows account, is shown only on a tray's word (the tray reports it just
before drawing the box and takes it back with `cannot_show`), and a round no
tray showed is recorded as not notified with the reason and audited once
(`PATCH_USER_NOT_NOTIFIED`). Every deferral is audited (`PATCH_USER_DEFERRED`,
refusals `PATCH_USER_DEFERRAL_REFUSED`); the Windows account is on the deferral
row and never in an audit row. The tray's new `notice` frame carries only a
request id, a portal id, a round and one of four answers, and the signed tray
host answers with the session's account as it read it from the token. The
check reads the setting's storage, the route, the decision and its
conditional update, the gate's two call sites, the audit rows, the Go frame
rules and the tray's order of report and display. Tested by
`unit-user-deferral.mjs` (CI), `e2e-user-deferral.mjs` (`run-e2e.sh`, the gate
from dist and the tray simulated over its real routes) and Go tests in
`internal/tray`. The sweep's ring and restart proposals have not been driven
end to end with notices on (`pm.user-deferral-sweep-e2e`).
**No notice has been shown in a real Windows session.**
(`pm.user-deferral-windows-validation`)
§255 (0.253.1) is end-to-end suites alone, a weekly rotating sample
(`ops.e2e-alone-ci-sample`). `run-e2e.sh` runs every suite on one database,
so a suite relying on an earlier suite's leftovers passed there (0.236.2,
0.248.1, each found by hand). The weekly quality run's `alone-sample` job
runs `scripts/e2e-alone-sample.mjs`: six suites a week, each on a database of
its own (`<name>_alone<i>`, made and dropped by the script on the job's own
digest-pinned PostgreSQL service), migrated, seeded, given `run-e2e.sh`'s
preamble and then that suite alone (`E2E_ONLY`). The sample is decided by the
ISO week alone: the pool is read from `run-e2e.sh` (less two suites that need
tools only CI's `e2e` job fetches, named with the reason), sorted, cut into
groups of six, and week *N* takes group *N* mod the groups, so a failure is
reproduced with `--week`. A suite is PASS only when `run-e2e.sh` ran it and
it exited 0; skipped for a missing tool, or with no database, it is NOT RUN;
the check is never PASS unless every sampled suite passed, and the report
keeps §225's rule (a job that did not succeed is never PASS). Every database
name must contain `scratch` or `test`. `run-e2e.sh` refuses an `E2E_ONLY`
that names no suite before it migrates, and never reports a suite it was not
asked to run as skipped. The check reads the job, loads both scripts and
proves those states on fixtures, and reads `run-e2e.sh`'s filter. §225's two
job lists (the report's `needs` and the jobs that read the repository only)
gained `alone-sample` in the same commit; nothing else in §225 changed.
**The alone-sample job has not run on GitHub yet.**
§256 (0.254) is third-party antivirus through Windows Security Center
(`sec.edr-integrations`). Before it a device protected by another vendor's
antivirus, with Defender off, failed **Antivirus real-time protection** with
*Off.*, and Defender's stale signatures, tamper protection and scans failed
too; Security Center was read only when Defender answered. The Defender
check now reads `root/SecurityCenter2` (`AntiVirusProduct`,
`AntiSpywareProduct`, `FirewallProduct`; display name and `productState`
only) first, inside §86's guarded palette, and reports a Windows Server or a
missing namespace as `not_available`, never as none installed. `productState`
is decoded in one function (`decodeProductState`), whose comment says the
decoding is unofficial: Microsoft does not document the bit layout. A scanner
value other than 1 or 0, or a signature byte other than 0x00 or 0x10, is
unrecognised and never counted as on. A third-party product counts as
protecting only when it reports its scanner on and Defender's real-time
protection is not on; then the findings are judged on it and name it
(`providerOf`, on the device and in the Center's list). The check reads the
decoder, the rule, the three PowerShell functions (no empty catch), the
sanitiser, both views' provider and the not-an-EDR wording in the README,
`docs/security-center.md` and the device card. Tested by
`unit-security-av-products.mjs` (CI; synthesized `productState` values, the
agent's function under pwsh against stub cmdlets) and
`e2e-security-av-products.mjs` (`run-e2e.sh`). No vendor EDR API is read:
those need vendor accounts Rem0te does not have (`sec.edr-vendor-apis`).
**Nothing here has run on a real Windows computer with a third-party antivirus.**
(`sec.av-products-windows-validation`)


§257 (0.255) is the curated application catalog and publisher verification
(`sw.third-party-catalog`). `apps/api/src/software/curated-apps.json` is a
short reviewed list of named business applications (schema:
`docs/software-catalog-format.md`), validated when it is loaded and refused
whole when anything in it is malformed. Installing an entry is the one-click
path and nothing else: `curatedInstall` scopes, checks availability and
direct mode, reads the package's winget-pkgs manifest and pins its hash
(`resolveWinget`, with the entry's own detection rule), makes or reuses the
business's catalog entry (`wingetEntry`, audited `via: 'curated'`) and requests
`windows.software.install@1` for one computer through `single`; a device whose agent predates 0.255 (no
publisher check) is refused first (`AGENT_TOO_OLD_FOR_PUBLISHER_CHECK`). The request
names a catalog id, never a package id, URL, hash or signer
(`CuratedInstallDto`); an older version is accepted only for an entry whose
vendor and winget keep older ones. **The publisher is checked on the
computer.** The agent holds the catalog's signer names compiled in
(`internal/action/curated_publishers.go`, written by
`scripts/gen-curated-publishers.mjs` and compared with the JSON by a Go test
and by this section), so the expected signer arrives inside the signed agent
release and the plan's parameters are unchanged. For a package that list
names, `installSoftware` checks the downloaded installer after its SHA-256
and manifest checks and before winget's settings or install are touched:
`PublisherDecision` passes only a valid signature whose signer is one of the
names, compared exactly; unsigned, modified, untrusted, unverifiable or
another signer is refused and nothing runs, and an agent without a check
refuses a curated package. A package the list does not name installs as
before. The Windows check (`software_signature_windows.go`) is WinVerifyTrust
with no UI and whole-chain revocation, then the primary signer's simple
display name. Every entry is untested; the API's words and the console never
call an untested entry supported. No catalog list, closed parameter list,
step-up key or retry count changed; the 0.34 software checks' enumerations of
the module moved with the two routes (its route count, 21 to 23, and the
controller's fresh-sign-in pass count, 9 to 10).
**No curated application has been installed on a real Windows computer, and the Authenticode check has never run on Windows.**


§258 (0.256) is headless Linux enrolment and the Linux management worker
(`linux.headless-enrolment`, `linux.management-worker`,
`linux.health-check`). **A headless computer is named by a management ID,
never a made-up RustDesk ID.** Its installer (`install.sh --headless`, or
the verifying bootstrap's `--headless`) makes `rm-` and 32 lower-case hex
characters from `/dev/urandom`, keeps it in `/etc/rem0te-agent.conf`, and
claims with it and the device secret, with an enrolment token or deployment
key only (no token, no install; an unknown management ID never lands in the
unassigned pool). `RustdeskNode.rustdeskId` became nullable and
`managementId` is its own unique column; migration 0202's CHECKs hold that
every node has at least one name and that a management ID has exactly that
shape. Every device route that names a computer (`claim`, `heartbeat`,
`command-result`, `rotate-secret`, `rotate-secret/confirm`, the worker's
poll) takes exactly one of the two (`common/management-id.ts`
`deviceKeyOf`); both or neither is refused before anything is looked up, and
every enrolment refusal holds for either name (single-use token, secret
proof, another business's token or deployment key for a computer already
enrolled). The console shows "No remote control installed" where a Connect
button would be. **The read-only sh agent still never acts.** Its four
requests name the computer by `$IDJ` (its RustDesk ID or management ID; a
Mac's bytes on the wire are unchanged), it still reads only command ids and
three fixed names, and §24's checks are unchanged. **The worker is a separate
signed Go binary** (`tools/windows-installer/cmd/rem0te-linux-worker`, opt-in
with `--worker`) that polls `POST /enrollment/worker/poll` with the same
device secret and name; the portal hands it Linux actions only, through the
one delivery path (`ActionsService.forHeartbeat`, channel `linux_worker`), and
never hands a heartbeat a Linux plan. The poll records only what the worker
says about itself and moves no liveness; nothing passes between the two
agents. The worker runs every envelope through `internal/action.Run` (the
Windows agent's verifier, not a fork) with `Options.Worker`, which changes
three checks only: the artifact is the worker build's TUF target
(`linux/<arch>/rem0te-linux-worker`); its catalog is exactly the actions
marked `Linux` (the Windows agent refuses those, and it refuses the Windows
ones, as `unknown_action`); and the target must name its endpoint id
(pinned at its first authenticated poll, never moved by a later answer), its
enrolment identity and exactly one of its RustDesk ID or management ID.
Changed in 0.305.1 at the owner's decision of 2026-12-28: that identity is
the one the sh agent carried across a rotation
(`/var/lib/rem0te-agent/enrolment.sha256`, only this account's 0600 file of
64 hex, else an error), the poll reports `agentEnrolmentIdentity`, and a
Linux heartbeat's report counts only when a worker that polled reports it
too (`linuxHeartbeatIdentity`, migration 0255).
Changed in 0.309.0 at the owner's decision of 2026-12-28: the catalog adds
`linux.rustdesk.rotate@1` (§313), fifteen entries. Changed in 0.309.1 (same
decision): and `linux.script.run@1`, sixteen; the no-shell rule has one
exception, `internal/linuxhost/shell.go` (§313a).
Changed in 0.315.0 at the owner's decision of 2026-12-28: and `linux.software.install@1` and
`linux.software.uninstall@1` (§324), eighteen.
Changed in 0.310.0 at the owner's decision of 2026-12-28: the same loop
builds for macOS (`cmd/rem0te-macos-worker`, `workerOs: "macos"`). The poll
takes a Mac only from it and a Linux computer only from the Linux worker,
keeps a Mac's report in its own columns (migration 0300), hands a Mac no
plan and takes no result from it; `Worker.MacOS` refuses every plan after
its signature (`unknown_action`). The no-shell rule covers the macOS files.
**No shell.** Its one action in 0.256, `linux.health.check@1` (low risk,
read only, closed empty parameters), reads boot id, kernel, uptime, free
bytes and inodes on `/` and `/var`, the package manager's lock state from
`/proc/locks` and its pid files (never taking, deleting or breaking a lock,
never signalling a process), the package database's own check and the
competing automatic updaters; the worker's single start site dispatches literal paths for `dpkg --audit`,
`rpmdb --verifydb` or `systemctl is-enabled|is-active <listed unit>` from a
compiled-in list of absolute paths with fixed arguments. Unknown is null,
never fine. It is published by `rem0te-signed-publish` as two signed targets
with the owner's root built in at link time (`-X main.trustRootB64`;
§183's embed list is unchanged) and installed only when its SHA-256 is the
signed one. The pinned catalog lists of §14 and §89 grew by this one action
(fifteen), and §14's count of actions not offered to ClientSt0r from twelve to
thirteen; no other check changed. Tested by the Go tests
(`internal/action/worker_test.go`, `internal/linuxhost`,
`internal/linuxworker`), `unit-linux-worker.mjs` (CI) and
`e2e-linux-worker.mjs` (`run-e2e.sh`, the worker's own code as the
simulator's `linux-worker` mode against the real API and signer, with a
fixture for the health it reads).
**No real Linux server has enrolled headless or run the worker.**

§259 (0.257) is the Linux package library (`pm.linux-pkg-library`), the part
of the Linux management worker that reads and drives APT/dpkg, DNF 4, DNF 5,
Zypper and APK: `tools/windows-installer/internal/linuxpkg`. It is a library;
nothing in it installs on its own, and batch 11 wires it into actions. **No
shell**: every command is a `Cmd` built by `newCmd`/`buildCmd`, an executable
from the compiled-in absolute-path allowlist `ToolPaths` (no shell, `env`,
`sudo`, `pct` or `nsenter` in it; changed in 0.309.0 at the owner's
decision of 2026-12-28: `/usr/bin/rustdesk` for §313's one argv) that `ResolveTool` accepts only as a
root-owned file nobody else can write, and arguments that are literals or
validated tokens; `buildCmd` refuses an empty argument or one with a NUL or a
newline, and `ExecRunner` re-checks the path and runs it with
`exec.CommandContext` (literal executable paths, argv only, one process start in the package),
the forced environment `CommandEnv` (`LC_ALL=C`,
`DEBIAN_FRONTEND=noninteractive`, a fixed `PATH`, the proxy variables only;
`NEEDRESTART_SUSPEND=1` only for an install), no stdin and a timeout.
**Tokens** are the programme's: package names
`^[A-Za-z0-9][A-Za-z0-9+._:~-]{0,199}$`, versions
`^[A-Za-z0-9.+:~_-]{1,128}$` (and led by a letter or digit), CTIDs
`^[1-9][0-9]{2,8}$`; a plan's value reaches an argv only through
`NewPkgSpec`. **A simulated removal is refused**: every adapter's
`Simulate` ends in `checkSim`, which refuses any removal
(`simulation_removes_packages`) and any operation but an upgrade or a new
dependency, and `NewManifest` and `Manifest.Verify` refuse removals again.
The install argv builders name only upgrades at their simulated versions
(`apt-get --no-remove … --only-upgrade`, with `--force-confold` there and
nowhere else; `dnf upgrade NEVRA`; `zypper install name=edition`; `apk
upgrade name`, apk having no version selection). **Unknown stays null**:
security, severity, a reboot's need and the services to restart are
pointers, nil when the package manager or the repository cannot say (APK
always; a DNF or Zypper repository with no updateinfo; an APT candidate from
a repository with no security pocket), `SecurityOnly` counts them as unknown
rather than dropping them as not security, an unreadable lock is `unknown`
and `Preflight` refuses it as it refuses unknown disk space. Locks are probed
from `/proc/locks` and PID files without opening a lock file, deleting one or
signalling a process. The `rem0te-linux-txn/1` manifest is canonical JSON
(keys sorted, arrays ordered) with `manifestSha256` over it, and
`SameTransaction` compares every operation, version, repository and its
signing, so a dependency that changed between approval and install is
refused (`transaction_changed`, batch 11). Versions are compared natively
(dpkg, rpmvercmp, apk) and held to Rem0te's own vectors, constructed from
each project's documented rules. The unit tests run in CI's `installer` job over fixtures whose
command output is transcribed, not recorded (`testdata/README.md` says which
files were recorded from the official images). The real package managers run
in `.github/workflows/linux-packages.yml`: a static test binary
(`-tags linuxpkg_real`) inside debian:12, ubuntu:24.04, ubuntu:22.04, Rocky
9, AlmaLinux 9, Fedora 45 (DNF 5), openSUSE Leap 15.6 and Alpine 3.25, each
pinned by digest, as root in the throwaway container, refusing to run
anywhere else; it refreshes, scans, simulates twice, installs a downgraded
package through the library's own argv and reads the version back from the
package database. A container in CI is automated testing, never a lab.
**The real-distro job has not run on GitHub yet.**
Changed in 0.315.0 at the owner's decision of 2026-12-28: the update path still refuses every removal and every
new package that is not a dependency of an upgrade; the one other way the
library changes packages is `pkgchange.go` (`TxnEnv.Change`, §324), one
package at its exact edition through its own simulation, which refuses
anything but that package (an install's new dependencies aside), through the
same allowlisted argv and the one exec site.


§260 (0.258) is the Linux update inventory, approval rules and package
approvals (`pm.linux-scan-ingest`, `pm.linux-update-inventory`,
`pm.linux-approval-rules`, `pm.linux-package-approvals`;
`docs/linux-updates.md`). **The scan.** The Linux management worker posts
its `rem0te-linux-scan/1` statement to `POST /linux-updates/scan` with its
device secret, signed with its own device key in the `rem0te-device-signed/1`
envelope under the prefix `rem0te-device-linux-scan-v1\n` (devsig.Sign; the
prefix is only in `actions/device-result.ts`, beside §38's two, so a Linux
scan is never read as a Windows scan or a result). The secret is checked
first; the statement must name the computer's endpoint id and its enrolment
identity (§210 `identityDigest`); its signature is verified under the key
pinned for that identity, never the key it names. The first verified
statement for an identity pins its key (trust on first use, bound to the
authenticated secret) in the same transaction as its `LINUX_SCAN_KEY_PINNED`
row; another key is `scan_key_changed` until someone with `computers:edit`
forgets the pin (`LINUX_SCAN_KEY_FORGOTTEN`, which empties the inventory). A
scan older than the stored one, dated in the future or over seven days old
is refused; refusals are audited `LINUX_SCAN_REFUSED`, rate-limited. **Unknown
is never compliant.** `linuxCompliance` returns `compliant` only when every
fact is known: no scan, a failed scan or one with errors, a scan over 24
hours old, a failed or unknown repository refresh, security metadata that is
missing or partial (and every read-only agent inventory), and an unknown
restart state each make the state `unknown`. The read-only POSIX agent's
UPDATE_SCAN on a Linux device is mapped into the same inventory with security
and severity null (a CHECK holds it), its rows `not_managed`, and it never
replaces a signed inventory. **Rules** are a customer's own, edited from a
template and never a default: with none, a person approves every update.
Kernel, protected and essential packages and updates whose security is not
known are never approved by a rule, an emergency policy included; package
age counts from the server's own first sight of the exact candidate.
**Approvals** bind the exact version and repository: a different candidate is
not covered (shown with the version the old approval named), and a request or
decision naming any version but the current candidate is `version_changed`.
An approval answers a request by someone else (`self_approval`, and a
database CHECK); requesting needs `actions:request` on the device, deciding
needs approver reach over the whole customer (from 0.258.1 the
`patching:approve` permission, held by a Business Owner and the MSP; or its
Business Owners only, when its rules say so); a kernel package is approved only as a kernel
approval, on its own. Every request, decision, revocation and rule change is
audited in the transaction that makes it. The console draws no install,
download, scan, refresh or restart control for Linux: those arrive with the
worker's signed plans. Tested by `unit-linux-updates.mjs` (CI) and
`e2e-linux-updates.mjs` (`run-e2e.sh`, statements signed with a test key).
**No real Linux machine has sent a signed scan statement to this server; the management worker that signs one arrives in its own release.**

§261 (0.259) is the Linux management worker's package actions
(`pm.linux-packages-scan-action`, `pm.linux-packages-preview`,
`pm.linux-packages-install-action`, `pm.linux-packages-download-action`,
`pm.linux-packages-refresh-action`; `docs/linux-updates.md`).
`linux.packages.scan@1` (modes scan, preview and verify) and
`linux.packages.refresh@1` are low risk; `linux.packages.download@1` and
`linux.packages.install@1` are high (two approvers: the programme's
"medium" is folded up, never down). Each has closed parameters on both
sides, one computer, and is requested only through `createPlan`, from the
device's Patches tab, never the Actions tab or ClientSt0r. **No shell**: the
worker's bridge, the action layer and the library's transaction steps run
nothing but the library's `ExecRunner`, whose argv is re-checked against the
compiled-in allowlist. **Only the approved manifest**: an install or
download names exactly one completed preview of this device under a day old,
its `rem0te-linux-txn/1` hash, device and enrolment identity checked, every
upgrade in it approved now at exactly its version and not held or excluded
(`NOT_APPROVED`); on the device the manifest must verify again, then the
preflight runs in order (the package-manager lock, waited for a bounded time
and refused `pm_locked`, never deleted and no process signalled; disk and
inodes against the download; the package database; a competing updater),
holds are respected (`package_held`), and a **re-simulation** must equal the
approved manifest or nothing runs (`transaction_changed`). The install argv
is the adapter's, from the manifest's operations, pinned. **A package manager
is never killed**: an install command has no timeout and ignores
cancellation, so a closing window lets it finish. **Success is the package
database's**: every approved version must read back after the install, never
exit 0 alone (`verification_failed`); an interrupted transaction is
uncertain, never re-run, and names a technician's recovery procedure the
worker never runs (no `dpkg --configure -a`). Tested by the Go unit tests
over transcribed fixtures (`txnrun_test.go`, `linuxpkgs_test.go`,
`packages_test.go`, CI's installer job), `unit-linux-packages.mjs` (CI) and
`e2e-linux-packages.mjs` (`run-e2e.sh`, the worker's own code in the
simulator over the same fixtures). The real-distro job runs the worker's
install path through a locally signed plan in each image
(`real_worker_test.go`). **No real Linux machine has run a linux.packages action; the real-distro job has not run on GitHub.**
Changed in 0.315.0 at the owner's decision of 2026-12-28: the worker's Linux entries are eighteen with §324's `linux.software.install@1` and `uninstall@1`, which carry their result as `linuxPackages` (kinds `software_install` and `software_uninstall`) on the action job, never a transaction row.

§262 (0.260) is Linux maintenance schedules (`pm.linux-schedule-policy`,
`pm.linux-schedule-assignment`, `pm.linux-schedule-effective`,
`pm.linux-schedule-sweep`, `pm.linux-schedule-console`;
`docs/linux-maintenance.md`). **No second scheduler.** Nothing in
`apps/api/src/linux-maintenance/` keeps a timer; `LinuxMaintenanceService`
attaches itself to `PatchPolicyService` at start, and the patch policy sweep
calls its `tick` once per pass, after the company-wide revisions. **No
missed-window catch-up.** `schedule.ts` `step` is the whole rule: it returns
`dispatch` only while `now` is inside the open segment of the current
occurrence (blackouts and, for install and reboot, excluded weekdays cut
out); a run still waiting when its window closed is recorded `missed`; the
one dispatch outside a window is a scan whose last window was missed, when
the device is back online. The service calls `dispatch` from that branch
only, and migration 0205's CHECKs refuse a caught-up run of any phase but
scan (`LinuxMaintenanceRun_catchup_scan_only`) and a planned start outside
its window (`LinuxMaintenanceRun_planned_inside`). **Jitter from crypto.**
`jitteredStart` draws with `node:crypto` `randomInt` over at most
`jitterMinutes`, never closer than 15 minutes to the segment's end; no
`Math.random` or modulo in the directory. **Zones through Intl.**
`wallToInstant` resolves a wall time with the patch policy's own Intl-based
`localTime`: a repeated time is its earlier instant (a window opens once), a
skipped time is the first valid instant after the gap (02:30 on the US
spring-forward night is 03:00 EDT), and a window both of whose edges fall in
the gap does not happen. No `getTimezoneOffset`, zone abbreviation or
numeric offset appears in the code. **Never on unknown.** The reboot phase
plans a restart only when the device's scan says `rebootRequired: true`.
Retries are bounded (at most five) and never scheduled past the segment.
**Writes.** Policies, assignments and the customer's time zone are changed
only by the Linux approvers (`LinuxUpdatesService.approverRefusal`), each
audited in its transaction with what it replaced; the owner's template is
only offered, never applied. Tested by `unit-linux-maintenance.mjs` (CI,
with time travel over New York's and London's 2027 DST changes) and
`e2e-linux-maintenance.mjs` (`run-e2e.sh`, the real sweep at a 2-second
interval on a scratch database). The approval signer does not see a Linux
schedule; like a blackout it is the portal's own hold.
**No real Linux machine has run a scheduled maintenance window.** At batch 11's integration the sweep's dispatchers are registered (`linux-maintenance/linux-dispatchers.ts`): scan, download and install through 0.259's request path, the reboot through 0.261's with the 'schedule' trigger, each as the policy's last editor and approved by people; tested against a simulated worker only.


§263 (0.261) is Linux reboots, service restarts and Linux deployment
rings (`pm.linux-reboot`, `pm.linux-reboot-policy`, `pm.linux-reboot-verify`,
`pm.linux-services-restart`, `pm.linux-rings`; `docs/linux-updates.md`,
`docs/staged-patching.md`). **Unknown never reboots.** `linux.reboot@1` has
two bases: `required` (the computer must say a reboot is required at that
moment) and `authorized` (people approved a reboot whatever the detection
says). The worker refuses `required` with `reboot.required` unknown as
`not_executed`/`reboot_state_unknown` before it reads sessions or schedules
anything; the portal refuses to ask (`REBOOT_STATE_UNKNOWN`); automation asks
only on the `required` basis (`AUTOMATION_NEEDS_REQUIRED`), and two CHECKs in
0206 hold both. **Never a node or a container.** A Proxmox VE node (the scan's
`proxmox`) is refused, authorized or not, naming batch 12's rolling-maintenance
flow; an LXC container is refused with "restart the container from its host";
a computer that cannot tell whether it is a container is refused too. The
worker checks all of it again from its own detection. **Fixed argv.** The
only commands are `shutdown -r +N <message>`, N 1 to 240 and the message
`linuxpkg.RebootMessage` (a compiled-in sentence and the minutes),
`systemctl try-restart <unit>` (never `restart`, which would start a stopped
unit) for a unit that passes `RestartableUnit` (a `.service`; never the
worker, the bus, the journal, logind or a session unit), `systemctl
is-active`, and `loginctl list-sessions --output=json`, or `who` only where
loginctl is absent; each from linuxpkg's absolute-path allowlist and its one
exec site. Without systemd both actions are refused, not guessed. **One in
flight.** A partial unique index allows one requested or scheduled reboot per
computer; the worker refuses while a shutdown is pending or an earlier reboot
of its own is unchecked, and writes its record before `shutdown` runs. The
cooldown and the daily limit stop automation; a person overrides them only
explicitly, audited. Logged-in users or open technician sessions defer it;
past the policy's maximum it escalates (email to the customer's confirmed
recipients) and is never forced unless the policy lets a person. **The check
after.** The worker signs, with its device key and the prefix
`rem0te-device-linux-reboot-check-v1\n` (in `actions/device-result.ts`), what
a fresh read-only scan shows after the reboot; the portal verifies it under
the key the scan pinned and decides itself: a new boot id, the expected
kernel, the package database's own check (unknown fails) and each required
service active. A failure is recorded and left for a person. **Rings.** A
Linux deployment is a `PatchDeployment` with `platform` `linux` (0206); the
Windows routes never read one. A ring opens only when the one before passed
`evaluateLinuxRingGate`: every install verified by the package database
(`verified: true, verifiedBy: "package-db"`; anything else is unknown, which
blocks and counts against the threshold), a signed scan since and, when
asked, a passing health check. Too many failures suspend it; a redundancy
group never has two members in maintenance and a site never more than its
limit (enforced on reboot requests; `LinuxRingsService.mayStart` for the
install request). Tested by Go unit tests (`internal/action/linuxreboot_test.go`,
`internal/linuxpkg/sysops_test.go`, transcribed fixtures), `unit-linux-reboot.mjs`
(CI) and `e2e-linux-reboot.mjs` (`run-e2e.sh`, the worker's own code with a
simulated computer).
**No real Linux computer has rebooted, restarted a service or run a ring through this; every test is simulated or recorded.**

§265 (0.262) is session recording (`rec.*`; `docs/session-recording.md`; the
owner's decisions of 2026-12-22; the section number is a placeholder the
integrator may renumber). **Capture on the device, never the portal.**
RustDesk is end-to-end encrypted and is not modified; the signed Windows
agent's SYSTEM tray host decides when to ask (it counts `rustdesk.exe --cm`
connection managers) and the tray in the console session captures. **No
notice, no recording.** The host keeps a frame only after the tray said the
notice window is on the screen (`recnotice` `shown`); the tray checks the
window is still visible before every capture, and a hidden, lost or never
shown notice ends the recording (`notice_lost`, `notice_unavailable`); a
tray disconnecting ends it too. The frame's time is the host's, never the
tray's, and only the session that showed the notice is kept. The standard
agent records nothing. **Three statements, three prefixes.** Start, segment
and end are signed with the device key in the `rem0te-device-signed/1`
envelope under `rem0te-device-recording-start-v1\n`,
`rem0te-device-recording-segment-v1\n` and
`rem0te-device-recording-end-v1\n`, which appear in `apps/api/src` only in
`actions/device-result.ts` (and in Go only in `internal/devsig`). The start
must name the computer (RustDesk ID and the sha256 of its device secret,
authenticated by the secret on the signed channel) and be within ten
minutes of the server's clock; its key is pinned for the computer on first
use (`SESSION_RECORDING_KEY_PINNED`), and a start under another key is kept
but marked and can never be complete. Every segment and the end are verified
under the key the recording started with, never the key they name.
**Complete means proven.** A segment must agree with its signed statement
(size, sha256, frames, span) and chain to the one before (segment 0 to the
start statement's sha256); a gap, a break, a conflicting repeat, a failed
verification or a size limit makes the recording `INCOMPLETE` with that
first reason and is refused (never truncated); a repeat with the same bytes
is acknowledged. `COMPLETE` needs a verified end statement giving
`session_ended`, agreeing on the count and the last hash, with nothing
dropped and the key unchanged; a database CHECK refuses `COMPLETE` without a
verified end. A recording silent for 15 minutes is `no_end`. **At rest.**
Segments are encrypted with AES-256-GCM under `SESSION_RECORDING_KEY`
(64 hex, distinct from every other secret, checked at boot by
`config/secret-rules.ts`), bound by associated data to recording, position
and sha256, one file per (position, sha256); without both the key and
`SESSION_RECORDING_DIR` nothing is asked to record and the setting cannot be
turned on. **Watching.** `sessions:recordings:view` and `computers:view` on
the recording's computer (one grant for a technician); another customer's
recording is a 404. Every playback and download is a one-hour grant written
in the same transaction as its `SESSION_RECORDING_VIEWED` or
`SESSION_RECORDING_DOWNLOADED` row, and a segment or bundle is served only
with a live grant of the reader's own. Early deletion is the Platform
Admin's alone, with a reason, audited before the files go. **Retention.** The
sweep (`SESSION_RECORDING_SWEEP`, never `off` in production) expires
recordings at their own retention (90 days by default, 7–400) with a
`SESSION_RECORDING_EXPIRED` row in the transaction that marks them; turning
recording off or removing a customer or computer deletes nothing already
recorded (no foreign key from a recording to either). **Settings** are off by
default; a customer's own by its Business Owner or the MSP, the MSP's default
by a Platform Admin, audited before and after; no step-up key is named.
Tested by the Go tests (`internal/recording`, `internal/tray`), by
`unit-session-recording.mjs` (CI; it verifies the Go agent's own vector) and
`e2e-session-recording.mjs` (`run-e2e.sh`, a simulated agent).
**No real Windows computer has captured a frame or shown the notice; the lab job that would (`agent-lab-windows-recording`) is written and has not run.**


§266 (0.263) is local AI, the Ollama provider and AI per customer
(`in.ai-local`, `in.ai-ollama`, `in.ai-customer-policy`). It adds a second,
narrower door beside §41's public rule and leaves that rule as it was: a
custom base URL that is not listed must still be https on a public DNS name,
every address public. **The list.** Under Administration → AI a Platform
Admin lists a local endpoint as an exact scheme (http or https), host and
port (`common/safe-listed.ts` `checkListing`). A host given as an IP address
lists only itself; a host given as a name lists the one to eight addresses
it may resolve to. Every address must be loopback (127/8, ::1) or private
(RFC 1918, 100.64/10, fc00::/7). **Never, listed or not:** cloud metadata
(169.254.169.254, 169.254.170.2, 100.100.100.200, 192.0.0.192, AWS's
fd00:ec2::/32, and each in IPv4-mapped spellings), metadata names
(`metadata.google.internal` and others), link-local, 0.0.0.0, ::, multicast,
reserved and public addresses; 0211's CHECK refuses the commonest by text as
well. Adding needs fresh authentication naming `ai.settings`; removing never
does; each add and remove is written with its `AI_LOCAL_ENDPOINT_*` row in one
transaction, or not at all (503 `AUDIT_UNAVAILABLE`). **On save** a base URL
is local only when `matchListed` finds its exact origin; otherwise
`checkPublicHttpsUrl` decides, as before. **On every call** the listing is
read again (removing it stops the provider at once), `safeListedPost` checks
the URL is still the entry's origin, resolves the name, requires every
returned address to be one the entry lists and still pass
`checkLocalAddress`, and connects to that checked address with the name kept
for the Host header and, for https, SNI and certificate verification: DNS
rebinding gets nothing. Redirects refused, §41's 60 s and 256 KB, no pooling.
Only `ai/` imports it, and only `ai/client.ts` sends through it. **Ollama** is one more provider in
`ai/providers.ts`: its native `POST {base}/api/chat` with `stream: false` and
`options.num_predict`, no key unless one is given (then Bearer). Its prompt
is §41's: the fixed system prompt and `redactForAi`'s payload, exactly as for
a cloud provider. **AI per customer.** `AiCustomerPolicy` holds a customer's
own on or off; with none, `AiSettings.customerDefault` (true, so an upgraded
server behaves as before). `ai/customer-policy.ts` is asked before anything
leaves on every AI path: Ask AI's explain (after scope and capability, before
the budget, the cache and the provider; 403 `AI_OFF_FOR_CUSTOMER` and an
`AI_REFUSED` row with ids only), its preview, the cached answer a ticket may
include (none for that customer), the ClientSt0r device summary's gate
(before the pause and the peer) and ClientSt0r ticket analysis's
`revalidate` (before every paid call). Changes are Platform Admin only;
switching AI on needs fresh authentication, switching it off never does; each
change and its `AI_CUSTOMER_*` row are one transaction. Tested by
`unit-local-ai.mjs` (CI; the pure checks and `safeListedPost` against a
loopback stand-in) and `e2e-local-ai.mjs` (`run-e2e.sh`, ports 4741–4743: a
loopback Ollama stand-in on 127.0.0.2; refusals of metadata, link-local, a
public address and a non-listed private one; rebinding through `localhost`
listed as 127.0.0.2; per-customer refusal with nothing sent).
**No real Ollama server or self-hosted model has been called from this server; every test uses a loopback stand-in.**
§267 (0.264) is third-party application patching (`pm.third-party-patching`;
`docs/third-party-patching.md`). Windows only, over the curated catalog
(§257). **Off by default.** Migration 0212 writes no row; a customer with no
`ThirdPartyPatchSetting`, one switched off, or one that no longer validates
(`readSettings`) is off for every application, and nothing is requested for
it. Each application is `manual`, `auto` (after N days, 0 to 60) or
`excluded`; the rest take the default (`manual` or `excluded`, so an include
list is possible); `auto` needs a maintenance window. **Unknown is never
current.** `assessApp` decides every unknown first (no inventory, an
inventory more than 14 days old, a key rule over a keyless inventory, an
unreadable version, no index or one more than 7 days old, a newest version
the agent refuses, a rule this cannot compare) and only then compares the
inventoried version with the winget index's newest; the counts keep unknown
apart from current, and an unknown device is never updated (`STATE_UNKNOWN`).
**One path.** A person's update names the version they saw; it must still be
the index's newest (`LATEST_CHANGED`), and off, excluded, deferred, current
and unknown are refused before anything is written. It is
`SoftwareService.curatedUpdate`: the curated install path (scope, assignment,
an agent of 0.255 or later for the publisher check, availability, the
direct-mode check, the manifest read and SHA-256 pin, the business entry,
`single` → `requestRing` → `createPlan`), so the approval signer, the
actions pause, containment, blackouts, revocations and the agent's hash and
Authenticode checks apply unchanged. Nothing in third-party patching creates
a plan, writes an entry or signs. **Verified only by inventory.** An update
is `verified` only when an inventory collected after the agent's result
shows the new version; the agent's success alone is `awaiting_inventory`,
and a later inventory without it is `not_verified`. **The sweep.**
`THIRD_PARTY_SWEEP` (every `THIRD_PARTY_SWEEP_SECONDS`, default 300;
`THIRD_PARTY_SWEEP=off` stops it) records when the server first saw each
newest version, and for an `auto` application asks for an update only
inside the customer's maintenance window with an hour left, never under a
blackout, never in direct mode (the signer would sign at admission with no
person, §58), as the setting's author with their present reach (who must
still be able to change the customer's software catalog), for an online
device whose version has been the newest for N days (plus ring days per
patch policy ring), not deferred, with no plan of any kind at that version.
Each attempt is claimed first (a unique row), at most three a version, an
hour apart, and none once a plan exists: a failed automatic update waits for
a person. It is the only caller that writes the customer's catalog entry
without a fresh sign-in of its own (`standing`, still after `canEdit`): the
setting was saved by its author with one (`software.catalog`), and every
plan it asks for still waits for its approvers on the signer. Saving the
setting needs Approve updates (`patching:approve`) and whoever may change
the customer's software catalog, is revision-checked and is audited in the
same transaction (`THIRD_PARTY_SETTINGS_CHANGED`, before and after); a
deferral (1 to 90 days, a customer or one device) needs Approve updates and
is audited when made and ended. Possible CVEs from the third-party feed are
read through `VulnAppsService`'s own scoped reads (§140's reader list gains
this service, disclosed) and shown as possible, never confirmed. Tested by
`unit-third-party-patching.mjs` (CI) and `e2e-third-party-patching.mjs`
(`run-e2e.sh`, the signer and the agent's executor with a stub winget).
**No third-party application has been updated on a real Windows computer through this; every test is simulated.**

§268 (0.265) is central event-log search (`mon.event-log-search`;
`docs/event-log-search.md`). **Only what is stored, and never more than the
device's own tab would show.** `GET /event-logs/search` and its `/export`
read two stores the server already keeps, the events event-log monitors
received (`MonitorEventFingerprint`) and the pages technicians fetched
(`EndpointCommand` `EVENT_LOG_QUERY` results); nothing asks a device for
anything and nothing is collected. Both routes need `computers:event_logs`,
the capability that gates every per-device event-log read. The devices are
`endpointVisibilityWhere` for the customer asked about (a customer id goes
through `assertBusinessInScope` first, so another business's id is refused) AND `endpointRestrictionWhere` for
`computers:event_logs` (a technician sees only the computers of grants that
carry it) AND not archived; a group filter names a group of a customer the
caller can address, its members computed by `GroupMembershipService` and
intersected with the rest. Above 10,000 devices the search is refused, never
cut. The stored rows are read in one parameterised query for exactly those
device ids: every value a bound parameter, the text and provider filters
escaped with `likeEscape` before `ILIKE`, and a JSON value cast only after a
type and shape test, so a device-written sample cannot fail or widen the
query. **Exports.** Rate-limited (10 a minute; the search 60), refused above
`EXPORT_MAX_ROWS` (never cut), every CSV cell through `csvCell` (event text
is device-written), and audited as `REPORT_EXPORTED` with `logOrFail` before
the body leaves; the audit records ids, closed filters and counts, and free
text (text, provider, tag) only as present or not. **Searches too** (owner
decision 2026-12-22): every search request writes one `EVENT_LOG_SEARCHED`
row (migration 0213 adds only the action) with `logOrFail` after the read and
before the results leave, so a search whose record cannot be written is
refused (503 `AUDIT_UNAVAILABLE`). Its meta is the row, total and device
counts, the page and `auditFilters`: the same privacy rule as the export.
Each page is its own request and its own row: one insert, nothing more. The page and the API say,
in the server's one sentence (`STORED_STATEMENT`), that whole logs are not
collected. Tested by `unit-event-log-search.mjs` (CI),
`e2e-event-log-search.mjs` (`run-e2e.sh`: another customer, a Business User
not given a computer, a technician whose grant lacks the capability) and the
browser suite's `eventLogSearchUi` (axe). From 0.316 (§327, the owner's
decision of 2026-12-28) the same query also reads `CollectedEvent` for the
same device ids, and the check names three sources.

§269 (0.266) is automatic remediation (`au.remediation`;
`docs/auto-remediation.md`). **A rule is a closed catalog action, never a
command.** `actions/remediation-rule.ts` `RemediationTask` is a closed union
of three: `windows.service.start@1` with `{service:"Spooler"}`,
`windows.service.control@1` with a named service, its display name and `op`
`start` or `restart` only (never stop, never a start type; the catalog's
`serviceRefusal` refuses protected, Rem0te's own and RustDesk-stop services
in the portal and in `validateRemediationDoc`), or `windows.script.run@1`
of one allowlisted library version with fixed arguments. **Approved once, at
the action's tier, on the signer.** The document goes to the approval signer
(`POST /internal/v1/remediations`), which admits it with
`admitRemediation` and approves it with passkeys on its own origin
(`/approve/remediation/:id`). `remediationQuorum` needs
`APPROVALS_REQUIRED[ruleRisk(doc)]` approvers who are not the author (and,
for a script, did not write it): the catalog's own risk for the worst device
the rule may name, so one for the Print Spooler on workstations only and two
for anything else; customer sign-off where the signer requires it; none in
direct mode, which stops counting when the business leaves it. There is no
approve, edit or un-revoke route, and revocation is a write-once file. **The
signer admits a remediation plan only inside the rule.**
`signUnderRemediation` runs the ordinary `admitPlan` (catalog, mode,
sign-off, allowlist) and then `evaluateRemediationPlan`: not revoked or
expired, the stored approval verifies and still meets the quorum, exactly the
action id, version and canonical parameters (and script block), the plan
names this rule and digest and nothing else, requested on the author's
behalf through the portal as a technician, one computer of the rule's
business (a named computer by its enrolled identity; a workstation-only
rule only a workstation), the plan's risk the catalog's for that computer
and no higher than the rule's, the alert the portal names matches the
trigger, valid from now for at most an hour; and, **from the signer's own
ledger, never the portal's**: no open plan for that computer, the cooldown,
the rule's hourly limit, the computer's daily limit and the attempts per
alert. Its pauses refuse every plan. What it cannot know it says on the
approval page: whether the alert is real, and site or group membership.
**The portal's safety rules come first.** `AutoRemediationService` acts
only for a customer whose `AutoRemediationSetting` is on (no row is off,
nothing runs, not even a dry run); a new rule is a dry run that asks for
nothing; live needs the rule ACTIVE and a fresh sign-in. Before asking it
skips a device being offboarded (not ACTIVE, or a live agent removal), a
maintenance window, the `actions` containment pause, a blackout, a site
outage, an offline device, the cooldown and the limits, each recorded once
per alert, rule and reason; then it asks through `ActionsService.createPlan`
as the author, so scope, access level, containment and one-at-a-time apply
again. At delivery `policyNotInForce` refuses the plan unless the rule is
still ACTIVE and live, so a revoked rule, or one put back to a dry run,
reaches no device even with a plan already signed. **Success is the monitor clearing.** An attempt is `cleared` only when
the monitor resolved the alert (`resolvedById` null) after the action's
result and within the rule's verification window; otherwise "remediation
did not clear the alert". After the rule's attempts it escalates: the alert
stays open with the attempts listed on it. Migration 0214's checks keep a
note at attempt 0 and a run carrying its plan, with one run per attempt
number. Tested by `unit-auto-remediation.mjs` (CI; the evaluator's refusals
one by one and the signer in-process) and `e2e-auto-remediation.mjs`
(`run-e2e.sh`: the monitoring sweep, the signer and the agent's real
verifier and executor over a simulated service manager).
**No real Windows computer has been remediated through this; every test is simulated.**

§270 (0.267) is removable storage set through the approved action
`windows.storage.removable@1` (`sec.removable-storage`;
`docs/security-policies.md`, `docs/approved-actions.md`). **Closed
parameters.** The plan names a mode (`block`, `read_only`, `allow`, or
`restore`) and one to four classes from a fixed list (removable disks, CD
and DVD, WPD, tape), each once and in order; a restore adds, per class, the
two values to put back, each `absent`, `0` or `1`, and the portal builds those
only from the newest recorded run of the action on that device, never from the
request body. No key, value name, GUID, device or path is a parameter: the
agent's `StoragePolicyPath` maps the class to its ADMX GUID under
`HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices` and
allows `Deny_Read` and `Deny_Write` there and nothing else (`Deny_All` is only
read), and the Windows side writes through it alone. The portal's zod schema
and the agent's parser take the same values and refuse the same hostile ones.
**Conflict refusal, never fought.** Before anything is written the device
refuses where an MDM holds removable-storage settings (the PolicyManager's
Storage deny-write value or any `ADMX_RemovableStorage` value: `mdm_managed`),
where the local Group Policy object's `Registry.pol` has an entry for the key
(`gpo_managed`; a file it cannot parse is `gpo_unreadable`, nothing written),
where a value is set and Rem0te did not write it (`set_elsewhere`: a domain
GPO, an MDM, a script or a person) or wrote something else that has since
changed (`changed_elsewhere`), where `Deny_All` is set and the mode is not
block (`deny_all_set`), and where a value is of another type or number
(`unexpected_value`). What Rem0te wrote is kept in its own record in the
agent's SYSTEM-only state folder; a missing or unreadable record counts every
set value as someone else's. The portal also refuses before any plan where the
newest report shows the MDM deny-write value (`STORAGE_MANAGED_ELSEWHERE`).
**Read-back verification.** After writing, the device reads every value of
every class named back; "succeeded" only when each is exactly what the mode
sets. A value it cannot read back is `uncertain`/`unverified` (UNKNOWN, never
applied), one that differs is `failed`/`not_effective`, and a write that fails
part way puts back the values already written and says whether that held.
**Approval.** High impact on any device, one device per plan, two approvers on
the signer; the portal refuses direct mode, the signer refuses a direct plan at
admission (`neverDirect`, which `validatePlanAction` enforces at the portal and
the signer: the owner's decision of 2026-12-22, so §251's count of `neverDirect`
entries is two; `destructive` stays `windows.agent.remove`'s alone), and the
agent refuses a direct plan before reading anything (`direct_not_allowed`);
`createPlan` applies
containment and the actions pause, and the fresh confirmation
`storage.removable` is off by default. **Policy without enforcement.** The
three security-policy controls (`win.removable_storage.blocked`, `.read_only`,
`.allowed`) are policy-only: judged when a policy names one, from the newest
security baseline, never stored as findings or scored; unknown is never
compliant, a revision requires at most one, and two required on one device are
a conflict. Nothing applies a policy: a person asks for the mode as a plan.
Tested by `internal/action/removablestorage_test.go` (CI), `unit-removable-storage.mjs`
(CI) and `e2e-removable-storage.mjs` (`run-e2e.sh`, the agent's own code with
a simulated registry). The Windows lab's `TestLabRemovableStorageDryRun` is
written and has not run.
**No real Windows computer has blocked a USB drive through this; every test is simulated.**


§271 (0.268) is local administrator password rotation with escrow
(`sec.local-admin-passwords`; `docs/local-admin-passwords.md`). **No
plaintext at rest, in logs, audits or results.** `windows.localadmin.rotate@1`
draws the password on the device from `crypto/rand` (closed lengths and
character sets, every class present), encrypts it to the portal's escrow
public key named in the signed plan and writes only that ciphertext to its
SYSTEM-only state folder, all before it changes anything; then it sets the
password and checks it with a network logon (`LogonUser`,
`LOGON32_LOGON_NETWORK`, no session, token closed). The result carries the
ciphertext and a salted SHA-256 commitment; the signed statement carries the
commitment and the ciphertext's SHA-256. No Go code in the action logs or
prints, every Windows error text passes `scrub`, and the result, journal and
pending file have no password field. The portal seals the ciphertext again
(`rem0te-laps-escrow-sealed-v1`) before storing it, stores it before the result is
recorded or acknowledged, and keeps in the result and its audit row only the
hash and commitment; the device's result schema is strict, so a result with
a password field is refused. **Escrow-key encryption.** X25519, HKDF-SHA256
and AES-256-GCM, bound to the job, the device, the account and the key id,
the same in `localadmin.go` and `local-admin/escrow.ts`; a shared vector
sealed by the Go code opens in both tests. The escrow key's private half is
sealed (`rem0te-laps-escrow-key-v1`); both purposes, both tables and the
service are used only in `local-admin/`, whose module exports nothing. A
superseded row is erased (a CHECK holds it), one current row per computer.
**The reveal.** `computers:local_admin_reveal` (no preset yields it; not a
Business User default), a reason, MFA when the person has it, the
`localadmin.reveal` confirmation when the policy asks (off by default: the
owner's decision, not made here), five a minute per address and twenty a day
per person; its audit row (`logOrFail`, who, why, the account, never the
password) is written before anything is opened, and the response is
`no-store`. The policy's rotation after a reveal is requested by the
schedule as a normal plan. **Never direct.** The catalog entry is
`neverDirect` (§251's count is now two), so `validatePlanAction` refuses a
direct plan at the portal and the signer; the agent's precheck refuses one
before it reads anything. **Windows LAPS is never fought.** The device reads
the Windows LAPS CSP, Group Policy and local-configuration roots and legacy
LAPS's `AdmPwdEnabled`, refuses `windows_laps_configured` or
`legacy_laps_configured`, and refuses `laps_unreadable` when it cannot tell,
before it reads the account and again before it draws a password; the portal
and the schedule refuse what a reading shows. **Never exported.** No
integration, public API, report, webhook, PSA, AI, backup or export module
reads any of it, and `rem0te-backup` dumps both tables empty. Changed in
0.311.0 at the owner's decision of 2026-12-28: the escrow public keys may be
published in the signed update chain as `laps/escrow-keys.json`
(`rem0te-signed-publish --escrow-keys`, checked by `rem0te-release`; a
Platform Admin sees the list on the policy card). Until the verified targets
list it the agent uses the key the signed plan names, as before; once they
do, the precheck (before anything is read) and the rotation (before a
password is drawn) refuse a key not on the list (`escrow_key_not_published`,
the whole key compared), and a listed file that cannot be read refuses every
rotation (`escrow_keys_unreadable`). Tested by Go
unit tests (`internal/action/localadmin_test.go`, `escrowkeys_test.go`,
`internal/agent/escrowkeys_test.go`), `unit-local-admin.mjs`
(CI) and `e2e-local-admin.mjs` (`run-e2e.sh`, the agent's own code with a
simulated computer); `TestLabLocalAdminDryRun` is written, not run.
**No real Windows computer has had a password rotated or revealed through this; every test is simulated.**


§272 (0.269) is application control on Windows, AppLocker in audit mode
by default (`sec.application-control`; `docs/application-control.md`,
`docs/approved-actions.md`), through two approved actions,
`windows.applocker.apply@1` and `windows.applocker.enforce@1` (the owner's
decision of 2026-12-22). **Closed rule kinds.** A customer's rule set holds
rows of three kinds only (`apps/api/src/actions/applocker-policy.ts`
`RuleRow`): a publisher (a signer subject, product, binary and version
range; never `*` as the signer), a path (allow only, and only
`%WINDIR%\*`, `%PROGRAMFILES%\*`, a folder directly under
`%PROGRAMFILES%`, or `%WINDIR%\Installer\*` for Windows Installer files:
never a user-writable, temporary, removable, network or other root) and a
file hash; each allows or denies for Everyone or Administrators, at most 60.
The database holds the kinds and the allow-only path rule too (0216).
**Portal-composed XML with its hash.** Nobody sends XML: `composePolicy`
writes it byte for byte from the rows, adds the standard default rules to
every collection (Windows folder and Program Files for everyone,
administrators run anything, signed installers and packaged apps), and the
plan carries the rows, the collections and the composed policy's SHA-256 and
length. The catalog's parameters (`AppLockerApplyParams`,
`AppLockerEnforceParams`) compose it again and refuse a plan whose hash is
not that composition's, at the portal and at the approval signer, which
loads the composer as it loads the catalog. The XML travels beside the
envelope (the script courier), composed again from the signed plan at
delivery and handed over only when it hashes to the signed value.
**The agent re-validates.** `checkALContent` refuses content whose SHA-256
or length is not the plan's (`policy_mismatch`) before anything else, then
`ALPolicyProblem` holds it to a strict allowlist (`policy_invalid`): UTF-8
without a byte order mark, no `<!` or `<?` (DOCTYPE, comment, CDATA,
processing instruction), AppLocker's own elements and attributes only, the
same vocabulary as the portal character for character, every rule matching
one of the plan's rows or a default rule exactly (Id included) and nothing
else, the default rules (the lockout guard) present in every collection,
and the modes the plan says. **Audit by default.** `apply` sets every
collection `AuditOnly`; `enforce` sets `Enabled` only on the collections it
names, and the agent refuses it unless it holds exactly the audit-only policy
Rem0te applied, with the same rules (`not_audited`). **Enforce needs a
review.** The portal refuses enforcement (`ENFORCEMENT_NOT_READY`) unless the
device holds the current audited policy, read back since, the audit period
(7, 14 or 30 days) has passed, the events were collected after it, and a
person with `security:configure` and `computers:event_logs` recorded a review
of them for that policy (`AppControlReview`, append-only by a trigger,
audited `APP_CONTROL_REVIEW_RECORDED`). **Conflict refusal, never fought.**
The portal refuses before any plan where the newest audit read shows an MDM,
a domain Group Policy, another manager or someone else's rules
(`APPLOCKER_MANAGED_ELSEWHERE`); the agent refuses before writing where an
MDM holds AppLocker (`mdm_managed`), a domain GPO carries the AppLocker
extension or the effective policy is not the local one (`gpo_managed`), the
local policy has rules Rem0te did not write (`set_elsewhere`) or changed
since (`changed_elsewhere`); anything it cannot read is `not_executed`.
**Executable identity.** Refuse a missing or shadowed PowerShell before
starting any operation. The absolute path must match the System32 path
derived from Windows and both must identify the same regular file.
**Read-back.** After `Set-AppLockerPolicy` (on a file in the agent's
SYSTEM-only state folder, by System32's Windows PowerShell with a fixed
command and the validated path on standard input, without an execution
policy override) and the Application Identity service set to automatic and started,
the agent reads the local and effective policy back: "succeeded" only when
both are exactly the policy applied and the service runs; unreadable is
`uncertain`, different is `failed`, and a refused set puts the previous local
policy back. **neverDirect.** Both entries are `neverDirect` (the portal, the
signer and the agent's precheck refuse a direct plan; §251's count is three),
high impact on any device, one device per plan, two approvers, never offered
to ClientSt0r; enforce carries the destructive banner
(`APPLOCKER_ENFORCE_DESTRUCTIVE`). Both respect containment and the actions
pause through `createPlan`, and a blackout in force during the plan's window
refuses them. The confirm keys `appcontrol.rules`, `.apply` and `.enforce`
are off by default. `app_control_audit`, the read that says who sets AppLocker
and what would have been blocked (8003/8004, 8006/8007, 8021/8022), is a
read-only key inside §86's guarded palette, gated by `computers:event_logs`,
and replaces a user's folder
name in a path on the device and on the server. Unknown is never compliant
and never ready. Tested by `internal/action/applocker_test.go` (CI),
`unit-app-control.mjs` (CI), `unit-approval-signer.mjs` (the signer's §272
checks) and `e2e-app-control.mjs` (`run-e2e.sh`, the agent's own code over a
simulated policy store). The Windows lab's `TestLabAppLockerDryRun` is
written and has not run.
**No real Windows computer has applied or enforced an AppLocker policy through this; every test is simulated.**

§274 (0.271) is the Agit8or Connect host, release K1 of the Connect
programme (`connect.host-foundation` and the other `connect.*` items;
`docs/connected-applications.md`). **Off by default.** Nothing is served,
swept or drawn unless `AGIT8OR_CONNECT=on` in api.env, with a valid
`CONNECT_MASTER_KEY` and a canonical `CONNECT_PUBLIC_BASE` ending in
`/api/v1/connect`; every Connect route answers 404 otherwise, and the console
is told only `{ enabled: false }`. Switching it on is an operator's change to
api.env and the reverse proxy, never a console setting: no new network
service goes live without the owner's approval. **Verified SDK and catalog.**
The kit of agit8or-connect `34da9982e3990275e0b738a4558086252b5474b1`
(`tools/host_kit.py --app rem0te`; SDK 1.3.0-rc.1, catalog 0.4.0, protocol
1.1, MIT) is vendored byte for byte under
`apps/api/src/connect/vendor/agit8or-connect` with `VENDOR.json` (commit,
catalog digest, a SHA-256 per file); host adapters live outside it. The
catalog's manifest digest is pinned in `connect-catalog.ts`, separately from
the files, and `verifyCatalogRelease` checks every file before Connect
starts; a mismatch keeps it off. The vendored source is type-checked with
`strict` on its own (`tsconfig.connect-vendor.json`, CI). **Keys.** Each
connection has its own Ed25519 keys; the private halves are sealed with the
SDK's `PrivateKeyCipher` (AES-256-GCM) under `CONNECT_MASTER_KEY`, which
lives in api.env and never in the database and is validated by
`config/secret-rules.ts` (`connectProblems`: 64 hex characters, not
repetitive, no reuse of another secret); the associated data binds each
envelope to its row (`ConnectKey.privateKey#<id>`), and the database refuses
anything but an `a8ck1` envelope or NULL, and a retired or failed key that
still holds one. **Source policy first.** Every Connect route, discovery and
health included, admits a caller only when both layers do: the installation
layer (`CONNECT_SOURCE_ALLOW`, empty refuses everything) and the rules of the
connection the request names (an approved peer egress, or a pairing rule that
expires), before any verification; an unknown connection gets the same `403
source_not_authorised`. **Single-use values recorded last.** The SDK verifiers
are given a collecting replay store; every value they spend is inserted into
`ConnectReplay` (primary key = the check) in the same transaction as the
request's state change, so a replay refuses and rolls the whole change back.
**Pairing.** Quick Connect in both roles (signed invitation, PKCE, a
DPoP-bound exchange from the declared egress only, a 15-minute rule for that
egress) and the v1 code flow as responder (peppered HMAC of a 10-character
single-use code, five wrong codes burn every open one, a code valid only from
the address its invitation named) and initiator. Nothing is fetched from a
requester until an administrator verifies its identity; both sides show the
same verification code, and approval needs it confirmed. Nothing is granted
by default; only scopes this host offers and the peer asked for; there is no
elevated scope, because this host has no second-administrator approval.
Pairing, Quick Connect authorisation, invitation codes and approval ask
`connect.pair`, which defaults to ask: the protocol's host guidance requires
a fresh sign-in at pairing (the owner's decision, confirmed 2026-12-23).
**Host-side confirmation.** A connection becomes `active` only by an
administrator's Test and activate (or Resume) whose connection test passed in
that same action. **Tokens and events.** Access tokens are DPoP-bound, at most
300 seconds, checked against the live connection on every call (state and
`tokensNotBefore`), Bearer refused; events are verified Ed25519 signatures with
a time window, deduplicated by id, loop-guarded. **§10 of the owner's
directive: an inbound Connect message never authorizes anything on a device.**
Only `connect.test` and `connect.connection.revoked` (which only removes
access) are accepted; any other event type is refused
`event_type_not_allowed`, and nothing under `src/connect` imports actions,
scripts, patching, remote access, policies or device control. **Revocation**
is immediate (state, `tokensNotBefore`, every private key wiped, source rules
removed; rows and audit kept); a security failure (identity or destination
change, certificate) blocks the connection with its evidence and never
reconnects by itself. **Tenants.** Every connection belongs to one operator
tenant and every console query filters on the actor's tenant (another
tenant's connection is not found). Audit rows (`resource`
`connect_connection`) pass through the SDK's `redactAudit`; no token,
assertion, proof, code, signature or key is logged, stored in audit or
shown. Tested by `unit-connect.mjs` (CI) and `e2e-connect.mjs` (`run-e2e.sh`,
three synthetic loopback peers built from the vendored SDK on a scratch
database); the upstream SDK's own tests and the conformance suite were run
against the pinned commit.
**No live ClientSt0r has paired with or called this host; every test used synthetic peers on loopback.**

§275 (0.272) is the Agit8or Connect sync engine, release K2 of the Connect
programme (`connect.k2-sync-engine` and the `connect.sync-*` items;
`docs/connected-applications.md`, Synchronization). It is built on the
vendored SDK, never beside it: the kit's `integration/sync.sql` is migrated
column for column (0219), and every inbound tenant event goes through
`prepareSync` and `applySync(…, 'postgres', …)` on one host transaction;
the queue is the SDK's `PostgresEventQueue` (leases claimed with `FOR UPDATE
SKIP LOCKED`, creation-order drain, unreached attempts not counted, dead
letters, requeue with the original id, cancel without delete) and the
budgets its `PostgresRateLimitStore`, both over the API's Prisma connections
(`connect-sync-pg.ts`: a transaction per SDK transaction, or a savepoint of the
caller's). **Transactional outbox.** `ConnectSyncOutbox.publish` writes the
object's next source revision, the customer's revision and one queue row per
approved destination in the caller's business transaction; it runs inside its
own savepoint and never throws Connect's failures at the caller, so Connect
off, a paused or offline peer, a full queue or an engine error never block
local work. **Tenant ownership in every row.** A queue row's `owner_tenant`
is set by the database from its connection (a writer cannot choose it), and
its id, connection, owner, tenant, type and body never change (changed in
0.303.7 at the owner's decision of 2026-12-27: migration 0246 lets a pending
row's body, and nothing else, be re-sealed under the current master key, only
in a transaction that declared it and that key; the one caller,
`ConnectStore.rewrapQueued`, writes only after `reseal` opened the new body
to the same bytes and SHA-256, compare-and-set, audited in
`CONNECT_MASTER_KEY_REWRAPPED`, counted on the Connected applications page);
a receipt or
cursor row without its owner and connection, or with an owner that is not its
connection's tenant, cannot be committed (deferred constraint triggers); a
grant's connection and customer, and a sync state, review item, source
revision or customer revision, must belong to the same operator tenant; every
host query names the tenant. **No secrets.** A queued body is the `a8cq1`
AES-256-GCM envelope under a key derived from `CONNECT_MASTER_KEY`, bound to
its event id and connection (the database refuses anything else); a payload
with a member named like a credential or a value shaped like one is refused
before queuing, after the catalog's exact sender validation; receipts,
cursors and the review list keep digests only; audit rows (`CONNECT_SYNC`)
hold codes and counts. **Live re-check and revocation.** Before every send the
worker re-reads the connection (active), the grant (active, the event type
granted), the scope (`events:publish` granted by the peer) and the negotiated
route; anything else stops or dead-letters the event unsent. Revocation
cancels every queued event and makes every grant inactive in the same
transaction as the revocation itself; pause stops delivery at once.
**Receiving.** The binding is built only from the connection and grant rows
locked in the event's own transaction; a tenant not granted on that connection
is `403 tenant_not_granted`; duplicate, stale and unchanged are successful
no-ops; an equal revision with different data is recorded for review and the
domain left unchanged; a reused event id is `409` and quarantined after
rollback; a handler failure rolls back the write, receipt and cursor together
(`503`, quarantined). **Loop prevention.** A change caused by an inbound event
is published with its origin connection and is never sent back to it, and
reconciliation does not re-send an object to the connection that last gave it.
**§10 of the owner's directive.** A received change is applied as data; the
profile seam has no path to actions, scripts, patching, remote access,
policies or device control (nothing under `src/connect` imports them).
**Registration.** A profile must be in the trusted catalog with an extension
the kit lists as a candidate, and a route is usable only where the catalog,
the negotiated extension, the kit's candidate routes and a registered handler
agree. K2 registers no domain profile. The synthetic test profile registers
only when `NODE_ENV=test` and `CONNECT_SYNC_TEST_PROFILE=on`, as an overlay
that never changes the trusted catalog. **The switch.** `CONNECT_SYNC_SWEEP=off`
is exact, exported by `run-e2e.sh`, set by `e2e-ui.mjs`, listed in §84's
`OFF_SWITCHES` and in CLAUDE.md's never-in-production list. Tested by
`unit-connect-sync.mjs` (CI) and `e2e-connect-sync.mjs` (`run-e2e.sh`: two
synthetic loopback hubs built from the SDK, two API processes on one scratch
database), and the browser suite's `connectSyncUi`.
**No live ClientSt0r has exchanged a synchronized change with this host; every test used the synthetic test profile and synthetic peers on loopback.**

§276 (0.273) is Agit8or Connect customer-directory/1 in both directions,
release K3 of the Connect programme (`connect.k3-customer-directory` and the
other `connect.directory-*` items; `docs/connected-applications.md`,
Customers). It is built on the vendored SDK's directory helpers
(`customerDirectory`, `previewCustomers`, `applyCustomer`) and
CUSTOMER_DIRECTORY.md is the contract. **Advertised because implemented.**
`customer-directory/1` joins `OUR_EXTENSIONS` (discovery, and the extensions
signed into Quick Connect); the Quick Connect initiator now negotiates against
`OUR_EXTENSIONS` after the same no-downgrade check over the signed
acceptance. **The approved path.** `customers:discover` (read) and
`events:publish` (write) are available scopes now, granted only by an
administrator approving what the peer asked for, at pairing approval or with
Permissions afterwards (`POST …/permissions`), both asking `connect.pair`
(default ask, the owner's decision of 2026-12-22); nothing is granted by
default and there is still no elevated scope. **Export.** `GET
{api_base}/customer-directory` runs the K1 resource gate (both source layers
first, a DPoP-bound token, replay, the live connection and its scopes), then
requires an active connection, the negotiated version and the live
`customers:discover` (403 otherwise), and reads, on every request, the
intersection of the connection's explicit selection (empty by default, at
most 500, each business validated when offered) with the operator's current
businesses (not archived, not disabled), never a business the peer itself
names there; the SDK refuses an oversized or invalid selection (400), never
truncating, and only id and name leave. `Cache-Control: no-store`. Offering
is the exporter's explicit approval and asks `connect.pair`. **Import.** A
preview fetches the hub's offered rows, starts every row at Skip, and shows a
local business with the same name only as a suggestion (`name_only`), never
a link; it is recorded with a digest and bound to its administrator for 30
minutes. Apply (at most 500 decisions) re-fetches the selection, then in one
transaction locks the connection row, claims that administrator's unexpired
preview once, re-checks the connection (active, negotiated, the scope),
locks every link and each named local business, runs `applyCustomer` per
decision, and writes each business (through `BusinessesService.createImported`,
the operator's own tenant, name only), its link and its audit rows together; a
stale decision, a concurrent insert or any conflict rolls the whole batch back
(409). A link is unique per (operator, connection, peer installation, remote
id), per SDK link key and per (connection, business), in the database, and its
identity never changes. **One name authority per link.** The hub by default;
this server only by an explicit, stepped-up approval, which offers the
business so the hub can read the name; a business the hub names is never
offered back to it (refused in code and by two triggers), so a name never
bounces. A conflict (both names changed) is never applied as a rename.
Nothing is deleted, merged or unlinked because it is missing at the source.
**Operational access is separate.** An import never creates an operator
tenant, a person, a computer assignment or a tenant grant; a grant is its own
stepped-up approval on an existing link, limited to the event routes the
connection can use now and the `events:publish` granted in each direction, and
the database refuses an ACTIVE grant without the link to the same remote id
(`connect_tenant_grant_linked`); unlinking revokes it in the same transaction.
**Scheduled previews** only count (no apply) and run on `CONNECT_SYNC_SWEEP`.
**Audit.** Every link, unlink, rename, resolution, offer change, authority
change, grant, permission change and served directory is a `CONNECT_DIRECTORY`
row on the sealed ActivityLog with ids and counts and no company name
(`auditSafe` drops name-like fields, then `redactAudit`); a created business
has its `BUSINESS_CREATED` row with the source and no name. **§10 of the
owner's directive** holds: nothing under `src/connect` imports actions,
scripts, patching, remote access, policies or device control. Tested by
`unit-connect-directory.mjs` (CI) and `e2e-connect-directory.mjs` (`run-e2e.sh`:
three synthetic loopback hubs built from the SDK on a scratch database, two
operator tenants), K1's and K2's suites (K2's grants now made through this
path), and the browser suite's `connectDirectoryUi`.
**No live ClientSt0r has exchanged a customer directory with this host; every test used synthetic peers on loopback.**

§277 (0.274) is Agit8or Connect rem0te-clientst0r/1, release K4 of the
Connect programme (`connect.k4-rem0te-clientst0r` and the other
`connect.clientst0r-*` items; `docs/connected-applications.md`, Alerts and
tickets). The catalog's profile at the pinned commit is the contract:
`alert.raised`, `alert.updated` and `alert.resolved` (rem0te.alert/1,
realtime) and `rem0te.device.health` (rem0te.device.health/1, on the 5-minute
health schedule) out; `clientst0r.ticket.status` (msp.ticket/1) in.
**Advertised because implemented**: `rem0te-clientst0r/1` joins
`OUR_EXTENSIONS`, and the profile is registered with `registerSyncProfile`
only from the trusted catalog with the kit's candidate routes; it is the one
domain profile (`connect-clientst0r.ts`). **Only the contract's fields**: an
alert is its id (the incident id), its computer's id, a severity and a
condition, and only two monitor kinds are carried (OFFLINE as
`device_offline`, UPDATES_MISSING as `patch_overdue`; MSP_INTEROP.md: device
or patch only); health is a computer's id and online, offline or unknown, with
the time that state was first observed here. No name, address, user,
password, agent secret, local admin password, private key, API token or
session credential is ever in an item, and the outbox's credential scan still
runs. Local administrator passwords (LAPS, 0.268) exist on this stack: no
Connect file outside the vendored kit names the LocalAdmin models or the
local-admin module, and the outbox's credential refusal names `escrow` beside
`password` (the owner's list of 2026-12-23: never passwords, agent secrets,
local administrator passwords, private keys, API tokens or remote-session
credentials). **One path per alert, for its whole life** (the dedupe with
ticket-rmm-v1, which stays unchanged and is the default): a business's alerts
move to Agit8or Connect only by an explicit, audited (`CONNECT_ALERT_ROUTE`)
switch that asks `connect.pair` and needs the business linked on that
connection with an active grant carrying `alert.raised`; going back is
audited too. `AlertEventsService.emit` asks `ConnectAlertBridge` first, under
a per-business advisory lock: an alert already raised over Connect stays
there (ticket-rmm-v1 sends nothing for it, and ticket-rmm-v1's own write
transaction refuses a raise for it under the same lock); a raise goes over
Connect only when Connect is on, the business is switched, the kind is
carried, ticket-rmm-v1 has not raised it, and a connection can take it; every
other alert stays with ticket-rmm-v1. So the same alert is never sent over
both, and an alert is never dropped by the switch (no grant, Connect off: it
falls back to ticket-rmm-v1). **A maintenance window holds `alert.raised`**
on Connect exactly as on ticket-rmm-v1 (§17): emit is called for a raise only
after `notifyOne`'s suppression check; nothing here reads or writes a
containment pause. **A ticket is a view.** The inbound handler correlates a
ticket status by incident id with an alert of the granted business only
(refused in code and by the `connect_ticket_link_alert` trigger), writes a
`ConnectTicketLink` and a line in the alert's history, and nothing else: it
never acknowledges, resolves or reopens an alert, never changes an endpoint,
and a resolved or closed ticket never marks a computer healthy (health is
measured from the computer's own reports only) or closes an alert. **No
inbound event triggers anything**: the profile imports no action, script,
patch, remote-access, containment or policy service, and K1's import rule
still covers every file under `src/connect`. **Capabilities** now report the
connection's active tenant grants (`{remote_tenant, local_tenant, scopes}`,
this connection only). The endpoint, business and alert views show the
linked tickets through `alertWhere` (only alerts the person may see), and
draw nothing with Connect off. Tested by `unit-connect-clientst0r.mjs` (CI)
and `e2e-connect-tickets.mjs` (`run-e2e.sh`: a synthetic loopback hub built
from the SDK and ticket-rmm-v1 configured beside it, on a scratch database,
the real monitoring sweep), K1's, K2's and K3's suites, the ticket-rmm-v1
suites, and the browser suite's `connectTicketsUi`.
**No live ClientSt0r has exchanged an alert, a device health or a ticket status with this host; every test used synthetic peers on loopback.**



§278 (0.275) is Proxmox VE discovery (`pve.discovery`, `pve.cluster-model`;
`docs/proxmox.md`). **Proxmox's own tools, fixed argv, their own exec
site.** The Linux management worker reads a node with `pvesh`, `pvecm`,
`ha-manager` and `ceph` from internal/pve's compiled-in absolute-path
allowlist (`/usr/bin/pvesh`, `/usr/bin/pvecm`, `/usr/sbin/ha-manager`,
`/usr/bin/ceph`, `/usr/sbin/qm`, `/usr/sbin/pct`), never internal/linuxpkg's
(which §259 keeps free of every command runner, `pct` included). Every argv
is one of `checkArgv`'s closed shapes, built from validated tokens (a node
name is a DNS label, a VMID or CTID `^[1-9][0-9]{2,8}$`): `pvesh get` of five
API paths only, `pvecm status`, `ha-manager status`, `ceph status --format
json`; nothing that sets expected votes, removes a node, sets a Ceph flag,
fences or runs a guest agent command can be built. internal/pve has one exec
site, `ExecRunner.Run`, which checks the argv again first, runs with a forced
environment that carries no proxy setting from the worker, and never uses a
shell. **Signed, pinned, newer.** The discovery (`rem0te-pve-discovery/1`) is
signed with the node's device key under its own prefix
(`rem0te-device-pve-discovery-v1\n`, in `actions/device-result.ts` only) and
posted to `POST /proxmox/discovery`, authenticated by the device secret and
verified under the key the node's first signed Linux scan pinned; it must
name the device that posts it and be newer than the last one from that node.
Unknown is null and every safety rule refuses on it. Clusters, nodes and
guests are stored per customer. Tested by Go unit tests over transcribed
fixtures (`internal/pve`), `unit-proxmox.mjs` (CI) and `e2e-proxmox.mjs`
(`run-e2e.sh`, the worker's own code).
**No real Proxmox VE node has been discovered, maintained or patched through this; every test is simulated.**

§279 (0.275) is rolling Proxmox VE maintenance
(`pve.rolling-maintenance`, `pve.two-node-refusal`). **One node per
cluster.** A partial unique index allows one running or halted rollout per
cluster; a node's step refuses while another node is in HA maintenance mode,
so a node maintained by hand is seen too; and a Proxmox VE node's
`linux.packages.install@1` or `download@1` is refused unless its cluster's
rollout is at that node's install step (`proxmox/pve-gate.ts`), so no person
starts a second node's maintenance by installing on it. A node is still never
rebooted through `linux.reboot@1` (§263). **Safety first, twice.** Before
each step the portal decides from the latest signed discovery, which must be
newer than the previous step: quorate, quorum with the node's votes gone, no
two-node cluster without a QDevice (refused with that reason), every other
node online, HA quorum and no HA resource in error, fence or recovery, Ceph
`HEALTH_OK` with every placement group active+clean, no migration running,
no backup on the node, room on the other nodes for what moves (changed in
0.305.3 at the owner's decision of 2026-12-28: and a node with at least the
guest's vCPUs, and no volume on storage only its node has, decided from the
node's own discovery; not known refuses; replication jobs and HA groups are
not checked); the node
decides again from its own discovery when the step runs and changes nothing
if any rule fails. The rules are one list in two languages, held to the same
answers by `internal/pve/testdata/golden.json`. **Never direct, never
past a failure.** `linux.pve.node.maintenance@1` and `linux.pve.node.reboot@1`
are high risk and never signed in direct mode (the catalog's `neverDirect`,
the worker's precheck). Any step that does not succeed, a plan rejected or
expired, an unknown outcome or a failed rule halts the rollout and emails the
customer's confirmed recipients; a person resumes it, which asks for the
same step of the same node again. Containment and blackouts hold a step.
Quorum votes, fencing, corosync and Ceph flags are never touched; a running
container moves only with downtime authorized; a node reboots only in
maintenance mode with nothing running on it.
**No real Proxmox VE cluster has been maintained through this; every test is simulated.**

§280 (0.275) is LXC Method B and container identity (`pve.lxc-method-b`,
`pve.ct-identity`, `pve.lxc-method-dedup`). **pct exec of a package tool,
never a shell.** The node's worker reaches a container only as `pct exec
<ctid> -- <path> <args>`, where `<path>` is one of internal/linuxpkg's own
allowlisted tools (no shell, no command runner, §259), and reads the
container's files through `/proc/<init pid>/root` with `os.Root`, which
refuses any path or link that leads out of it, after checking the process's
cgroup names the container. Owners are translated through the container's
uid map. **Only a container that may be touched.** A container that is not
on this node (moved), not running (never started to be patched), a template,
locked, or on a node in maintenance is refused on the node; the portal
refuses the same from the latest discovery. **Identity.** A container's
fingerprint is sha256 over its CTID and its own machine id; an install or
restart names it and the node refuses another container under the CTID
(`ct_identity_changed`), and the portal then retires the old identity (a new
generation with no identity until a signed scan); a partial unique index
keeps one live identity per VMID. A VM's identity is its SMBIOS UUID and
creation time. **Never both methods.** A container with Rem0te's worker
inside it (its unit file, or linked or matched by MAC address to a device
with a worker) is Method A and Method B is refused, on the node and by the
portal; a container's own worker is held while its node is maintained or a
Method B change of it is in flight. One install or restart per container at a
time (a partial unique index). Never a kernel: a container shares its node's.
**No real Proxmox VE container has been patched through this; every test is simulated.**

§281 (0.276) is backup evidence and backup prerequisites (`pve.backup-evidence`,
`pve.backup-prerequisites`). **Read with the discovery's own argv.** The
node's signed `rem0te-pve-discovery/1` carries `backups`: its storages
(`pvesh get /nodes/<node>/storage`), every backup archive on each enabled
backup storage (`/nodes/<node>/storage/<id>/content`, a storage id token),
the guests no backup job covers (`/cluster/backup-info/not-backed-up`) and
the node's own guests' snapshots (`/nodes/<node>/<kind>/<vmid>/snapshot`),
all `pvesh get`, all closed shapes in `checkArgv` at §278's one exec site;
no new tool, no new exec site. **Three things kept apart.** A snapshot, a
successful backup (an archive that exists) and a backup Proxmox Backup
Server verified are separate fields and never stand in for one another;
none is a tested restore. **Unknown refuses.** A cluster's
`rem0te-pve-backup-policy/1` (set only by the Linux approvers, audited as
`PVE_BACKUP_POLICY_SET` in the same transaction) asks for a backup at most
`maxAgeHours` old, optionally verified, before each node's enter and install
steps of a rolling maintenance (every guest on the node and those moved off
it), before a Method B install in a container and before an install by the
worker inside a linked container. A guest whose evidence is missing, older
than the policy, unverified when required, or not known (no evidence, a
storage whose content could not be read, a discovery more than six hours
old, a backup time after the server's clock, a stored policy that does not
read) is refused: a rollout halts and is resumed only by a person; an
install is refused with the reason. **Never restore.** No catalog action,
argv shape, route, column or table restores, rolls back or deletes a backup
or a snapshot.
**No real Proxmox VE node or Proxmox Backup Server has been read through this; every test is simulated.**

§282 (0.276) is the snapshot before patching (`pve.pre-patch-snapshot`).
**An approved, signed, closed-parameter action.** `linux.pve.snapshot@1`
takes `{node, kind, vmid, name}` and nothing else, on the agent, the portal
and the signer; the name is always `rem0te-g<generation>-<n>` (a CHECK in
migration 0223 and the worker's own pattern). It is high risk (a snapshot
fills a thin pool, and a full pool stops every guest on it), never
offered to ClientSt0r, one guest per plan, one in flight per guest (a partial
unique index), and requested only for a live guest on a node with a worker,
not a template, not locked and not on a node under maintenance. **One
command, verified.** The worker runs exactly `pct snapshot <ctid> <name>` or
`qm snapshot <vmid> <name>`, only for a guest on its own node, not a
template, not locked and with no snapshot of that name; it is never killed
once started; it succeeds only when the node's own snapshot list then names
it, and the portal believes the result only for the name its row asked for.
**Never rolled back, deleted or restored.** `rollback`, `delsnapshot`,
`restore`, `vzdump`, `qmrestore` and `proxmox-backup-client` have no argv
shape and no allowlisted path. A policy may require a verified Rem0te
snapshot of a container identity within `snapshotHours` before an install
in it.
Changed in 0.305.2 at the owner's decision of 2026-12-28: the discovery
also reads `/storage` and `/nodes/<node>/disks/lvmthin` (closed `pvesh get`
shapes, §278's exec site), and the portal and the node refuse a snapshot
when any of the guest's storages, or its thin pool's data or metadata, would
keep under 15% free, or is not known (`space.go`).
**No real Proxmox VE guest has been snapshotted through this; every test is simulated.**

§283 (0.277) is the Linux patching overview and its report (`pm.linux-dashboard`,
`pm.linux-compliance-report`). **Scoped like the device list.** Every read
(`/linux-overview/summary`, `calendar`, `notices`, `report`) goes through
one scope: computers:view, the business (a Platform Admin may name any or
none; anyone else only their own, and another business is a 404),
`endpointVisibilityWhere` and the technician's per-capability restriction,
over Linux computers that are not archived. A Proxmox VE cluster counts only
when a node this person sees belongs to it; a Linux deployment only when
every computer it names is one this person sees; a notice about a computer
only when that computer is. **Unknown is counted apart.** Compliance is
`linuxCompliance`'s: a computer never scanned, scanned with errors or too long
ago, or whose security metadata or reboot state is unknown is not known,
counted as not compliant, and written "Not known", never blank. **Every
export is audited before it leaves.** The CSV, the JSON download and the
print view's one read are each `REPORT_EXPORTED` (`resourceId`
`linux-patching`, format `csv`, `json` or `print`) written with `logOrFail`
before the body is sent, with counts and closed values only; a report over
`EXPORT_MAX_ROWS` is refused, never cut, and a refused or unrecordable export
sends nothing. Every CSV cell goes through `csvCell`. Read only: no route
here changes anything.
**No real Linux computer or Proxmox VE node is evidence for any figure here; every test is simulated.**

§284 (0.277) is the Linux patching notices (`pm.linux-notices`). **One per
subject, mailed once.** A halted Proxmox VE rolling maintenance, a Linux
deployment paused automatically, a failed step (an install or download
failed, uncertain or unknown, a container change, a reboot, a snapshot), a
cluster whose backup policy one or more guests fail (unknown included), and
a required reboot overdue (72 hours, or escalated) are each one
`LinuxPatchNotice` per customer, kind and subject (a unique index), open
until the condition clears, and emailed once when it opens through the
existing `EmailService` to the customer's confirmed recipients: a
notifications containment pause holds it as it holds every mail, and a
customer with no recipient is recorded as told nobody, never as sent. A
halt is raised the moment it happens (`PveRolloutService` uses it instead of
its own mail), and the five-minute sweep keeps or closes; a test may shorten
the period only under `NODE_ENV=test`. Opening and closing are audited
(`LINUX_NOTICE_OPENED`, `LINUX_NOTICE_RESOLVED`). **It changes nothing.** A
notice never resumes, cancels, reboots, installs or acknowledges anything,
and its mail carries rem0te's words and the customer's own names, never a
manifest, a credential or a RustDesk ID. **Never a real destination in
tests**: the suite's only mail server is a loopback sink. A ClientSt0r ticket
per notice is proposed only (INTEGRATION_COORDINATION.md P23), not built.
**No real mail server, Linux computer or Proxmox VE node has been used through this; every test is simulated.**

§285 (0.278) is technician collaboration (`ra.technician-collaboration`;
`docs/connecting.md`): who else is on a device, and handoff notes on a device
or an alert. **Scoped as the views they sit on.** Every presence route and
every device note route asks `assertEndpointInScope` (computers:view; writing
asks `assertEndpointCapabilities` with computers:edit, from one grant for a
technician), and every alert note route asks `MonitoringAdminService.alertWhere`,
the alert view's own rule; anything else is the same 404. Then the side rule:
the MSP side (a Platform Admin, or someone acting through a technician
assignment) sees everyone; a customer's own people see only members of that
customer, as an INTERNAL note (§173). **Presence is bounded.** The console sends
one heartbeat every 30 s while the page is visible and none from a hidden tab;
the heartbeat carries no field (refused otherwise), so nothing per keystroke
exists to send. The server writes a row at most once every 20 s (one `INSERT …
ON CONFLICT … WHERE lastSeenAt < now − 20 s`), reads only rows newer than 75 s,
records nobody on more than 25 devices at once, and the route allows 240 a
minute per address. A sweep deletes rows older than ten minutes; it has no
off-switch (reads never depend on it), and `PRESENCE_TEST_SWEEP_MS` only
shortens it under `NODE_ENV=test`. A remote session is read from
`SupportSession` (an opened client or a confirmed connection, moved in the
last 30 minutes), never stored or claimed beyond that. **Notes are plain,
limited and append-only.** `cleanNoteText` removes control, C1, bidi and
zero-width characters, caps the text at 4,000 characters and redacts what
looks like a credential (`redactLog`) before it is stored; migration 0225's
CHECK refuses a control character or a longer text, and its trigger refuses
any UPDATE of a note or a version (but nulling a deleted author) and any
DELETE not made by a cascade from the device, alert or customer. An edit is a
new version by the author only. Each write is one transaction with its audit
row (`HANDOFF_NOTE_CREATED`, `HANDOFF_NOTE_EDITED`), which records lengths,
counts and ids, never the text. **Mentions.** A mentioned person must be able
to see the same device or alert now (their own actor, rebuilt by
`ActorResolverService.contextFor`, through the same check), and a customer's
own people may mention only that customer's members. The mail goes through
`EmailService.send` (mail off, a notifications pause and the relay checks
apply) after the commit, and says who and where, never the note. Nothing here
starts, joins or hands over a remote session: session approval, step-up,
consent and containment are untouched. Tested by `unit-collaboration.mjs` (CI),
`e2e-collaboration.mjs` and `e2e-route-object-scope.mjs` (`run-e2e.sh`), and
the browser suite's `collaborationUi`.
**No real technician has used presence or handoff notes in production; every test is on a scratch database.**

§287 (0.280) is the proposal path's correctness and recovery verification
(`cs.proposal-advertise-direct-only`, `au.recovery-verification`;
`docs/integration-clientst0r.md`). **What is advertised is what is
accepted.** One predicate, `peerProposable(a) = a.integration && a.direct`
(`actions/catalog.ts`), decides what ClientSt0r may propose: `proposable()`
(capabilities `features.actions`) returns `peerProposableIds()`, the proposal
check refuses anything else as `ACTION_NOT_IN_CATALOG` before anything is
looked up, and a revision 3 fix naming anything else is a referral note.
From 0.26 to 0.279 `windows.update.install@1` was advertised while the
Request path refused every proposal for it (`ACTION_NOT_DIRECT`); it is no
longer advertised, and it is not routed anywhere else: §15 forbids a
single-computer update install outside a patch deployment, and routing a
proposal to one is proposal P25. The §14 check's regex now reads the
predicate. **Completed is not resolved.** When a ClientSt0r proposal or fix
succeeds, `monitoring/recovery-verify.ts` decides from the monitor alone:
`verified` only when the monitor resolved the alert itself (a null
`resolvedById`); `unresolved` while the monitor still sees the problem after
the result, final when the window (`INTEGRATION_RECOVERY_MINUTES`, 1–1440,
15 by default) closes; `unavailable` when no open alert on that computer was
linked by this peer to the ticket the request names, a person closed it, it
is gone, or the monitor did not look again in time. A plan that did not
succeed gets no verdict. Automatic remediation (§269) reads the same
judgement through `remediationOutcome`, unchanged in effect. The alert is
bound at intake (`recoveryAlertFor`: same computer, same peer, the ticket
named, not resolved), never by a caller-supplied id. The verdict is written
by a monitoring-sweep step (so `MONITOR_SWEEP=off` stops it with the
monitor), by a conditional raw update that leaves the plan's `updatedAt`
alone, in one transaction with its `ACTION_RECOVERY_VERIFIED` audit row;
migration 0227's CHECKs hold the four words. **Local only**: no
ticket-rmm-v1 view, schema or event carries it, and `CONTRACT_REVISION` does
not change (P25/P28 would carry it; their not-agreed shapes in
contract.ts's P24–P33 block, filed in 0.278.1, are the only place the
check allows the words). Tested by `unit-recovery-verify.mjs`
(CI), `e2e-approved-action.mjs` (`run-e2e.sh` with `RELEASE_BIN` and
`ACTION_SIM`), `e2e-integration-r3.mjs` and `e2e-auto-remediation.mjs`.
**No real ClientSt0r has proposed through this and no real Windows computer has been verified by it; every test is simulated.**

§288 (0.281) is alert event reliability and evidence (`cs.alert-events-durable-emit`,
`mon.alert-evidence`; `docs/monitoring.md`, `docs/integration-clientst0r.md`).
**An alert event owed to ClientSt0r is never lost to a failed write.**
`AlertEventsService.emit` records an `AlertEventIntent` (migration 0228; an
alert and an event type, no body) before anything is signed. Each mapped
organization's event is written in its own transaction carrying the intent's
id, and the database allows one event per (intent, peer, organization) (a
unique index), so a retry, a restart or two API instances can never write an
organization a second event for one intent; a failed write takes no sequence,
so the per-organization sequence keeps no gap. Once every organization has
its event the intent is deleted. A write that fails (until 0.281 it was only
logged, and that event was lost) leaves the intent owed, and a step of the
existing monitoring sweep (`addSweepStep('alert-event-retry')`; the service
has no timer of its own, and `MONITOR_SWEEP=off` stops it with the sweep)
retries each alert's owed events oldest first, stopping at the first still
owed so none overtakes an older one, with backoff from 2 s doubling to an
hour. The Agit8or Connect route check (§277), the contract kinds (§51), the
signature, the push worker and its backoff are unchanged, and nothing new is
sent: `CONTRACT_REVISION` and the revision 3 `Alert` are unchanged. In 0.281
the intent was written just after the alert change, not in its transaction, so
a process that died between the two still lost that event; 0.292 closes that
window (§298).
**Structured evidence, written by the monitor.** Every monitor kind (the 20
`MonitorKind` values, `SITE_OUTAGE`, the drift group, `NETWORK_MONITOR`;
`EVIDENCE_BY_KIND`) writes `detail.evidence` from its own evaluator or sweep:
metric, value, threshold, unit (P26's list), subject (a volume, a service, a
log, a drill scope, a policy id, a network monitor's name; control characters
removed; never a password, secret or RustDesk ID), `observed_at` (never later
than when the server recorded it), source, freshness and `stale_after`.
`raise()` stores it only when it parses as `AlertEvidence`. A resolve merges
`detail.recovery` (`observed_at`, `value`, `by: monitor | person`, `basis`) in
the one statement that resolves; a person's resolve carries no reading and is
never a measurement. Existing detail keys are kept, so every reader works as
before. **A delayed observation never overwrites newer evidence.** An open
alert is bumped only by an observation not older than its `lastSeenAt` or
its evidence's `observed_at` (`observationOrder`), and the write is a
compare-and-set on `lastSeenAt` (raise, a network check, a site outage, a
drift group). Tested by `unit-alert-evidence.mjs` (CI: every kind through its
evaluator, the guard, the recovery), `e2e-monitoring.mjs` and
`e2e-integration.mjs` (`run-e2e.sh`: a scratch-database trigger refusing one
event insert, the loopback peer down and back, a reconnect, a delayed report).
**No real ClientSt0r or device has been used; every test used a loopback peer and a scratch database.**

§289 (0.282) is computer ↔ MDM device correlation (`mdm.endpoint-correlation`;
`docs/mobile-devices.md`). **Read on the device, never from Microsoft.**
security_baseline's `Get-Rem0tePalIdentity` reads the computer's own Entra join
state and device id from `dsregcmd.exe /status` and its MDM enrolment from the
enrolment registry. Rem0te makes no Microsoft Graph or Intune call and holds
no Intune or Graph host, client or token anywhere in `apps/api/src` (the owner's
decision of 2026-11-21: no second Microsoft 365 administration system). **The
palette's second process.** dsregcmd is System32's, by absolute path, with the
one fixed argument `/status`, on the one fixed line `PALETTE_DSREG_LINE`. The
palette guard (§86) now allows the call operator on exactly two fixed lines,
w32tm's and this one, each once. This widening of §86 is disclosed in 0.282's
changelog. Of dsregcmd's output only `AzureAdJoined`, `DomainJoined`,
`WorkplaceJoined` (YES or NO) and the first `DeviceId` (a GUID) are kept, each
by its exact label. The tenant, the user, the certificate and every other line
stay on the device. **Two named values.** Under §139's key (GUID-named
enrolments, at most 64), `ProviderID` (closed charset) and then `EntDMID`
under `DMClient\<ProviderID>` (a GUID) are read by name; an enrolment with
both is an MDM's, and the first one's GUID key name, provider and EntDMID are
kept. That is all: never the discovery address or the UPN, and §139's helper
`Get-Rem0tePalPresent` is not called.
This reverses the part of §139 that said no provider or id leaves the device,
for these three values only. §139's own presence read is unchanged.
`sanitizeIdentity` keeps the fields closed, and 0229's CHECKs keep them in
shape. Unknown is never "not joined" or "not enrolled": dsregcmd that did not
run or exited non-zero is `unknown`, and an agent before 0.282 overwrites
nothing. **Matched locally, within one customer, never by name.** `decideMatch`
(mdm-correlation/correlation.ts) takes no host name or name. It considers only
`MobileDevice` rows of the computer's own customer, even when handed more.
Identifiers come first (the Entra or MDM device id equal to a device's provider
id), then the serial cleaned by warranty's `cleanSerial`, so a placeholder is no
serial. One device, and no other live computer of the customer with the same
identifier or serial, is `exact`. Several devices, or another live computer
(a reimage whose old record is still live, a clone), is `ambiguous` and goes to
the review list. Nothing is `none`. 0229's insert trigger refuses a row whose
computer or device is in another customer. **History is kept.** One current row per
computer (a partial unique index). A changed decision ends it and adds one.
0229's trigger refuses any other UPDATE, any change to an ended row, and any
DELETE not made by a cascade from the customer. There is no foreign key to the
computer or the device, so archiving, re-enrolling or deleting either erases
nothing. Archiving a computer ends its row as `endpoint_retired` and evaluates
the customer's other computers, which is how a reimaged computer takes the
match (recording where it moved from). **A person's answer.** Confirm and
dismiss need computers:edit on the computer (`assertEndpointCapabilities`)
and View mobile devices on the whole customer (§90's rule). They are refused
unless the row is current and pending, and a confirmed device must be one of
its candidates. Each is one transaction with its audit row
(`MDM_CORRELATION_CONFIRMED`, `MDM_CORRELATION_DISMISSED`). An answer stands
while the same devices and computers are in question. No step-up, no signed
approval: nothing reaches a device, a provider or Microsoft. **P29 only behind
P19.** The P10 summary carries the `identity` group (P29, proposed, NOT
AGREED) only when `CLIENTST0R_PROPOSED_FEATURES` names `device_identity_v1`
and the peer's signed capabilities list it. With the switch off the peer is not
asked. `CONTRACT_REVISION` does not move and Rem0te advertises nothing. Tested
by `unit-mdm-correlation.mjs` (CI, with a pwsh run of the agent function
against a stubbed dsregcmd and registry), `e2e-mdm.mjs` and
`e2e-route-object-scope.mjs` (`run-e2e.sh`), and the browser suite's
`mdmCorrelationUi`.
**No real Windows computer, Entra tenant or MDM has been read through this; every test is simulated.**

§291 (0.284) is history that did not exist (`rep.patch-compliance-history`,
`rep.availability-history`, `dm.change-history-complete`,
`rep.period-summary`; `docs/reports.md`). **Unknown is never compliant or
available.** One patch-compliance row per computer per UTC day
(`EndpointPatchDaily`) is written by the score sweep on the same visit as
`EndpointScoreDaily` (`SecurityScoresService.recordPatchDay`, from
`reports/period-history.ts patchDayOf`): `compliant` only with a fresh scan
behind it and nothing pending that is a security update (Windows: nothing
pending, the dashboard's definition); a stale, failed or missing scan, an
update of unknown security, or a platform with no patch evidence is
`unknown`. Migration 0231 CHECKs the three words and refuses a compliant day
without a scan or with security updates pending. Availability
(`EndpointAvailabilityDaily`) is one minute a tick credited by the staleness
sweep, right after it decides who is offline (`recordAvailability`, one
statement, no scheduler of its own), to online, agent silent or offline
(`common/connectivity.ts`); `coverageMinutes` counts the minutes observed, a
second observation within 45 s is not credited again, and 0231 refuses minutes
that do not add up or pass 1,440. A day with no row is unobserved: the period
summary counts it as unknown minutes and unknown patch days, gives the online
and compliance shares of observed or known time only, and reports
completeness never above 100%. **History is scoped by customer.** Each row
carries the customer the computer had when the day was first written (a move
mid-day never hands the old customer's day to the new one), and the summary
reads rows by that customer AND the computers of it the reader may see now
(`endpointVisibilityWhere`).
Changed in 0.305.0 at the owner's decision of 2026-12-28: those are the
ACTIVE ones and the ones archived on or after the period's first day,
expected only up to `retiredAt`; figures as they stand now stay ACTIVE only. The customer
is resolved by `resolveScope` and `assertBusinessInScope` (a 403 or 404 for
anyone else's); a period summary names exactly one customer, as a schedule
does (0231's `ReportSchedule_period_summary` CHECK: a customer, no site, no
tenant, no filter, JSON only). Figures from data that needs more than
computers:view (alerts, session history, security scores and encryption) are
left out with the reason for a reader without it, never shown as zero. The
JSON export, by hand or by a schedule, is audited (`REPORT_EXPORTED`,
`logOrFail`) before it leaves. **Retention entries are present.** Both tables
are in `retention-policy.ts` at the owner's 400 days
(`SECURITY_HISTORY_RETENTION_DAYS`, the decision of 2026-12-08), pruned by the
retention sweep by day. **Change history.** `diffInventory` now compares the
hostname, each adapter's IPv4 address, gateway and DHCP setting (only when
both passes carried the field, so a missing reading is never a change) and the
warranty end date; rows for a console rename, a hostname the acting agent
reports and an agent replacement are written beside the audit rows those
paths already write (`endpoint-inventory/change-history.ts`), best effort,
never costing the change; a re-enrolment's row (category `agent`, change
`reenrolled`) is R2's lineage's one writer (§290), not a second one here. Nothing is sent to ClientSt0r (P32 is a proposal).
Tested by `unit-period-summary.mjs` and `unit-monitoring.mjs` (CI) and
`e2e-period-summary.mjs` (`run-e2e.sh`: the real sweeps write today's rows, a
day with no observation is unknown, the customer boundary, completeness).
**No real fleet has produced this history yet; every test is on a scratch database.**

§293 (0.286) is local feeds for ClientSt0r's 19-feature programme
(`rep.services-rollup`, `dm.device-class-suggest`, `mon.netmon-dependencies`,
`dm.network-facts`, `dm.device-protection-summary`; `docs/reports.md`,
`docs/technician-access.md`, `docs/network-monitoring.md`,
`docs/inventory.md`, `docs/backups.md`). Everything here is local: nothing is
sent to a peer (P24 and P33 stay proposals). **No network discovery or
scanning.** Network facts are read from the inventory pass the computer already
sent (`network-facts.ts` imports nothing: no socket, resolver or process) and
written only by `EndpointInventoryService`; a prefix and subnet are never
guessed. A network monitor's dependents are chosen by a person; nothing is
probed because of them. **A class suggestion is never applied on its own.**
`device-class.ts` and `class-facts.ts` write nothing; `offeredSuggestion`
offers only from UNKNOWN or towards a protected class, never out of one, never
RMM_HOST. Applying it is `PolicyAdminService.acceptDeviceClassSuggestion`:
Platform Admin, the suggestion recomputed on the server and refused when it
changed (409 `SUGGESTION_CHANGED`), then `setDeviceClass` (the trust review for
leaving a protected class, and `DEVICE_CLASS_CHANGED` with `source:
'suggestion'` and the basis). The console asks with `useConfirm()` first.
**Per-customer scoping.** The three device reads ask computers:view,
`assertEndpointInScope` and `endpointVisibilityWhere` AND the id; the backup
group asks `BackupsService.assetWhere` as the reader (without backups:view it
is withheld). A network monitor's site and dependents are the customer's own,
active and visible to the saver; migration 0233's triggers refuse another
customer's site or computer even written directly, and `netmonGrouping` groups
an alert only under an open network monitor alert of the same customer. The
services roll-up counts only the report's visible ids (`classified`).
**Children keep their evidence.** Grouping under a network monitor sets
`parentId` and writes a `grouped` event; a child is never resolved or
rewritten by it, `resolve()` releases it (told about on its own) when the
parent clears, and a child the site pass would count is left to the network
monitor. The contract's `outage_alert_id` names only a site outage, as it says.
**No restore claim.** `backupSummary` reads a restore only from the asset
state's verified drill (`restore` is `verified` only with `verified` set) and
reads no job's completion or restore test; no linked asset is `unknown`.
Unknown is never pass: `rollupStatus` makes a group pass only when every
decided control passes and none is unknown. Tested by `unit-local-feeds.mjs`
(CI), `e2e-fleet-aggregates.mjs`, `e2e-monitoring.mjs`, `e2e-network-monitors.mjs`,
`e2e-backups.mjs` and `e2e-route-object-scope.mjs` (`run-e2e.sh`), and the
browser suite's network monitors, reports and remote health sections.
**No real network, customer or ClientSt0r has been used through this; every test is on a scratch database.**

§295 (0.288) is vault separation and offline recovery (ClientSt0r features 17
and 18; `sec.integration-key-scopes`, `agent.offline-metric-buffer`;
`docs/integration-clientst0r.md`, `docs/PUBLIC-API.md`,
`docs/metric-history.md`). **ClientSt0r keeps its vault, rem0te keeps the
device side's.** Nothing that opens a computer (an install token, a device
secret or its digest, a RustDesk password in any form, a local administrator
escrow, a tray key, a private key, or decrypted vault contents) leaves for
ClientSt0r over ticket-rmm-v1, Agit8or Connect or the public API.
**The scopes.** `apikeys/integration-key-scopes.ts` names the API-key scopes
whose answers carry a credential: `enrollment:write`, whose `POST
/pub/v1/enrollment/tokens` answers a usable install token (§152). Every
public-API handler whose answer carries a token is under one of them. No
ClientSt0r-facing document (`docs/integration-clientst0r.md`,
`docs/CLIENTST0R_COMPATIBILITY.md`, `docs/connected-applications.md`,
`docs/contracts/ticket-rmm-v1/`, `INTEGRATION_COORDINATION.md`,
`docs/ux/CLIENTST0R_HANDOFF.md`) names such a scope except on a line saying
never to give it, and no setup screen or connector (the Integrations and PSA
settings pages, `src/integration`, `src/connect`, the ClientSt0r PSA
connector) names one at all. The API keys list marks a live key holding one
in a business mapped to ClientSt0r (a ticket-rmm-v1 organization mapping, an
active Agit8or Connect grant or customer link), decided from the server's
rows; the page draws the warning only from that field, and nothing at all for
a business with no mapping. It warns; it revokes nothing. **The answers.**
Until 0.288 the computer answers (`EndpointsService.findOne` and the lists)
carried `trayKeyId` and `trayKeyHash`, the standard tray's credential and its
SHA-256, to any API key with `computers:read` and to anyone who could view
the computer; `stripSecrets` now removes both, with the RustDesk password's
ciphertext as before. ticket-rmm-v1's `redactForPeer` also removes the sealed
envelope a RustDesk password or an escrow is stored in (its IV and short
ciphertext went through `LONG_HEX`) and a `tk_` key; Agit8or Connect's
`secretFindings` refuses an `rk_` API key, a `tk_` tray key and the sealed
envelope by value. The payload tests seed a sentinel in every credential
column of a computer (`scripts/lib/vault-sentinels.mjs`) and find none of
them, or any 16-character piece of one, in any answer an API key gets, any
ticket-rmm-v1 request, job, event or inference payload, or any Connect queue
row. **Exactly once.** An agent's action result and its `ACTION_RESULT` audit
row are one transaction in `ActionsService.recordResults`: before 0.288 the
row was written after the result with `AuditService.log`, which swallows a
failure, so a result could be recorded with no row. Now a row that cannot be
written leaves the result unrecorded and unacknowledged, and the agent sends
it again; a result already recorded is acknowledged with no second row. The
Linux worker and the Windows heartbeat send waiting results oldest first, in
the order their jobs finished. **The offline metric buffer.** The signed
Windows agent keeps the reading of each heartbeat that could not be sent
(`internal/metricbuf`: at most 480, the oldest dropped and counted, stamped
with the device's clock, one per 55 s) and sends at most 120 with the next
heartbeat that goes, with the device's clock then (`sentAt`). The server
takes them only in the heartbeat's authenticated branch, after the live
sample (§30), from a strict body (anything else is refused whole and nothing
is acknowledged); it moves each by the difference between its clock and
`sentAt`, places none later than now and drops (but acknowledges) any older
than 24 hours, keeps them a minimum interval apart from each other and from
the computer's own samples, and rolls again every complete hour they land in.
An older agent sends none and is answered as before (no `metricsAck`); the
standard channel's script is unchanged byte for byte. Remote launches keep
their authorization and temporary access, proved by `e2e-integration-r3.mjs`
(P6: no password, RustDesk ID or credential in the answer, ten minutes,
`view` refused, a remote pause refused, only its own user may open it, once,
audited, an expired one 410); the connection itself goes through the
console's own authorization when that user opens it. Tested by `unit-vault-separation.mjs` and
`unit-metric-buffer.mjs` (CI), Go's `internal/metricbuf` and
`internal/linuxworker` tests (CI `go test`), `e2e-offline-recovery.mjs` (the
worker's resend loop through a relay that drops the network, and the buffer
through the real heartbeat, on the action simulator), the vault sections of
`e2e-public-api.mjs`, `e2e-integration.mjs` and `e2e-connect-sync.mjs`
(`run-e2e.sh`), and the browser suite's `apiKeys`.
**No real ClientSt0r and no real computer that went offline have exercised any of this; every test is on a scratch database and the action simulator, and the buffering agent is not published.**


§273 (0.270) is basic network monitoring (`mon.snmp-network`;
`docs/network-monitoring.md`). **Every address judged, then only that
address.** A server-side check resolves its host and judges every address
(`net-guard.ts judgeAddresses`): link-local (every cloud metadata address),
unspecified, multicast, broadcast, reserved, documentation, NAT64, 6to4,
Teredo and site-local are refused whatever the allowlist says (the
`classifyAddress` of §42 and §173); loopback and private addresses only inside
a range a Platform Admin allowed; public addresses always. The probe then
connects to the judged address and never to the name again, so DNS rebinding
gets nothing; HTTPS verifies certificates (TLS 1.2+) against the typed name and
a redirect is reported as its status, never followed. A metadata literal or
name is refused when the monitor is saved, for an agent check too. **The
allowlist** takes only loopback and private ranges (a range's first and last
address both), at most 32, normalised; only a Platform Admin reads or sets it,
setting it needs a fresh confirmation (`network.allowlist`, which asks by
default: the owner's decision of 2026-12-23, the third default-on key after
`terminal.open` and `policy.neverexpire`), and each change is audited with
before and after. **One exec site.**
`probes.ts` runs `/usr/bin/ping` by `execFile` with `shell: false` and the
argv `-n -c 1 -W <1–10> -4|-6 -- <IP literal>`; nothing else in the module
spawns a process. Where the API may not send ICMP the check is unknown, never
down. **Secrets.** An SNMP community and v3 passphrases are sealed under
`rem0te-network-monitor-secret-v1`, used only by `NetworkMonitorsService`,
opened immediately before a GET, and never in a view (only `secretSet`), an
audit row, `params`, an alert, a webhook, a log line or the integration and
public API code; the database refuses a secret on anything but SNMP. SNMP from an agent stays forbidden (the owner approved agent ping
and HTTP on 2026-12-23, not built). **An
agent check is a diagnostic run.** It is the existing read-only `tcp_port`
run, staged with the canonical parameters of `parseDiagnosticParams`, its
requester the person who last saved the monitor (who needed
`computers:connect` on that computer to save it), and re-authorized by the
heartbeat like any requested run (§50's line is unchanged); 0217's CHECKs
allow a monitor-linked run only as a `tcp_port` run with a requester, and an
agent monitor only as TCP. Its runs are not audited one by one (the monitor's
changes are) and are kept to the newest ten. **The existing alerts.** A failure
is a `MonitorAlert` (kind `NETWORK_MONITOR`, the customer, no computer), raised
by the monitor after its threshold and resolved through
`MonitoringService.resolve` after two good checks; notification, maintenance
windows and escalation are MonitoringService's own pass, and nothing in the
module sends a webhook or a mail itself. Unknown never raises or clears. The
sweep claims each check by compare-and-set on `nextRunAt`, starts at most 50 a
tick and 8 at once; `NETWORK_MONITOR_SWEEP=off` is a test switch, never for
production. Tested by `unit-network-monitors.mjs` (CI: the guard, RFC 3414's
key vector, hand-assembled BER, the probes against loopback listeners) and
`e2e-network-monitors.mjs` (`run-e2e.sh`: the real API against a loopback TCP
listener, HTTP server and an independently written SNMP v2c/v3 responder).
**No network monitor has probed a real device or network; every test used loopback stand-ins.**

§286 (0.279) is a computer's inventory facts: its inventory state, its
retirement reason and its billing exclusion (`dm.inventory-state`,
`dm.billing-exclusion`; `docs/clients.md`, Inventory state, retirement and
billing exclusions). Release R1 of the ClientSt0r 19-feature programme,
local only. **One derivation of the state.** `active`, `offline`, `stale`,
`retired` and `pending` are derived in `common/inventory-state.ts`
`inventoryStateOf`, which reuses `connectivityOf` for "reachable now" and
never redefines the heartbeat window; nothing stores the state. Its SQL twin,
`reports/fleet-sql.ts` `inventoryStateSql`, is the same rule in the same order
with bound values only, read through `idSet` (`inventoryStates`), and is what
the device list's `inventory` filter runs; the list's rows and the device page
show `inventoryStateOf`. `e2e-fleet-aggregates.mjs` proves the two equal row by
row over the seeded fleet, boundary computers (exactly at the cutoff, a
millisecond either side, never seen) and three thresholds, and through the API
for three actors (each state filter returns only rows the TypeScript rule
calls that state, and the five partition what the actor sees), as §142 does
for connectivity. **Stale is not offline.** Offline is connectivity
(`HEARTBEAT_STALE_MS`, 30 minutes); stale is no report for the Settings
threshold, whole days from 1 to 3650 (default 14; CHECK in 0226), and
`inventoryStaleMs` never returns less than the heartbeat window. Only a
Platform Admin reads or sets it (`PlatformAdminGuard` and the service), and a
change and its `INVENTORY_STATE_SETTING_CHANGED` row are one transaction.
**Retirement.** Archive takes a closed reason (`archived`, `decommissioned`,
`replaced`, `agent_removed`; anything else is refused before anything changes)
and records it with the time; restore clears both; 0226's
`endpoint_retirement_facts` trigger keeps them with the status for every other
writer, and its backfill read the `ENDPOINT_ARCHIVED` audit rows without
writing to the log. A device's own report of its agent's removal still changes
nothing in the record (§236). **The billing exclusion** is a closed value and
an optional one-line note of at most 200 characters, stored after the
integration's `redactForPeer` (credentials, keys, e-mail and network
addresses, RustDesk IDs, profile paths) with control characters removed. It is
edited only with `computers:edit` on that computer through
`assertEndpointInScope` (another business's computer is a 404), and the update
of its three columns and its `ENDPOINT_BILLING_EXCLUSION_CHANGED` row are one
transaction; the row records the values and whether the note changed, never
the note. It writes those three columns and nothing else: it deletes nothing
and never changes management, monitoring, patching, access or the state. Rule
groups refuse both filters by name (group membership drives policies, patching
and actions). **Local only**: the public API's computer view leaves every one
of these fields out (`INVENTORY_FACT_KEYS`), and no ticket-rmm-v1 or Agit8or
Connect file reads them. Tested by `unit-inventory-state.mjs` (CI),
`e2e-fleet-aggregates.mjs` and `e2e-device-list.mjs` (`run-e2e.sh`, scratch
databases), `e2e-route-object-scope.mjs` (the new route refuses another
business) and the browser suite's `inventoryStateUi`.
**Rem0te computes no billable count, price or invoice; the exclusion is a fact for ClientSt0r, which owns eligibility and billing.**

§290 (0.283) is re-enrolment lineage and suggested duplicate computers
(`dm.reenrol-lineage`, `dm.duplicate-detection`; `docs/clients.md`,
Re-enrolment and duplicates). Release R2 of the ClientSt0r 19-feature
programme, local only. **Re-enrolment keeps the id.** A claim with a token
minted for a computer (`record.endpointId`) re-enrols that computer, whatever
device secret, RustDesk ID or management ID the installer brings, and now
records `agent` / `reenrolled` in its change history (`EndpointChange`) with
words only (a new or the same device secret, a new device name), never a
secret, hash or ID; the `ENDPOINT_CLAIMED` row says `reenrolled`. **A
suggestion never crosses customers.** The duplicate sweep is a step of the
monitoring sweep (`MonitoringService.addSweepStep`, at most every 15 minutes;
no scheduler of its own; `DEVICE_DUPLICATE_SWEEP=off` is a test switch, never
for production). `endpoints/duplicates.ts` `findDuplicatePairs` groups
candidates by customer before anything else, considers only computers that are
not retired and belong to a customer, matches by the warranty rule's cleaned
serial (`cleanSerial`: placeholders and one-character serials never match)
and skips a serial shared by more than four computers of one customer as a
placeholder; migration 0230's `device_duplicate_same_customer` trigger refuses
a suggestion whose two computers are not both in its customer. The management
and RustDesk IDs are unique per computer in the database, so in 0.283 the
serial is the one basis (0.291 adds two identifiers read on the device, §297).
**Never merge or delete.** The sweep writes suggestion rows only: it never
writes a computer, never deletes and writes no audit row. Confirming (a person,
`computers:remove` on the older computer and sight of the newer, re-checked
in the same customer, not retired and still matching) goes through
`EndpointsService.retireAsReplaced`: the older computer is archived with
`retiredReason` `replaced` and linked to the newer (`replacedById`, CHECK in
0230: only on a computer retired as replaced, never itself), its grants are
revoked as archive does, and nothing is merged into the newer, moved or
deleted. **Confirming is audited.** The conditional retirement, the
conditional decision (still open), the change history of both computers, and
the `ENDPOINT_ARCHIVED` (reason `replaced`) and `DEVICE_DUPLICATE_CONFIRMED`
rows are one transaction; dismissing (`computers:edit` on both) is a
conditional update and its `DEVICE_DUPLICATE_DISMISSED` row in one
transaction. A decision is final: the sweep reads only open and cleared rows,
and 0230's `device_duplicate_final` trigger refuses changing a dismissed or
confirmed row's state. Every read shows only suggestions whose two computers
the caller may see (`endpointVisibilityWhere`, the device list's rule); another
business's suggestion is a 404. **Counting.** A replaced computer is retired,
so R1's inventory state counts it as `retired` with reason `replaced`; no new
state exists. Restoring it clears the link (0230's version of
`endpoint_retirement_facts`); from 0.291 it also reopens the confirmed
suggestion for a person to decide again (§297).
**Local only**: no full-row read returns `replacedById`, so the public API's
computer view leaves it out, and no ticket-rmm-v1 or Agit8or Connect file
reads lineage or suggestions. Tested by `unit-device-duplicates.mjs` (CI),
`e2e-device-duplicates.mjs` (`run-e2e.sh`, a scratch database),
`e2e-route-object-scope.mjs` (the new routes refuse another business) and the
browser suite's `duplicatesUi`.
**Rem0te never merges or deletes a computer because it looks like another; a person confirms, and the older one is retired as replaced, traceable to its replacement.**

§292 (0.285) is inventory snapshots, count history and the reconciliation
reads (`dm.inventory-snapshots`, `dm.inventory-reconciliation-api`;
`docs/clients.md`, Inventory snapshots). Release R3 of the ClientSt0r
19-feature programme: local, plus additive public-API reads; nothing is signed
for or sent to ClientSt0r (P24 is proposed, not agreed; from 0.289 its
rem0te side is built behind P19's double opt-in, §296, and off by default; its
not-agreed shapes in `contract.ts`'s P24–P33 block and their lines of
`PROPOSED_SCHEMAS`, and `integration/inventory-peer.service.ts`, are the only
ticket-rmm-v1 text that names snapshots, and the local-only check reads the
rest; from 0.296, PROPOSED P32's two files behind P19 also read them, §303, a
narrowing disclosed for the owner's review). **A snapshot is
immutable.** Migration 0232's triggers refuse every UPDATE and TRUNCATE of
`InventorySnapshot` and `InventorySnapshotMember`; a snapshot is deleted only
with its customer (the customer row is already gone) or by the retention prune
under the transaction-local `rem0te.security_prune` flag (§131's), when it is
older than 400 days and a newer snapshot of the same customer exists, so a
customer's newest is kept at any age; a member only with its snapshot. The 400
days are `SECURITY_HISTORY_RETENTION_DAYS`, the owner's decision of 2026-12-08
(a `RETENTION_TABLES` entry with `fixedDays`). The service never updates or
deletes one. **Scoped per customer.** A snapshot is one customer's; 0232's
`inventory_snapshot_member_same_customer` refuses a member whose computer is
not in the snapshot's customer when it is written, and `replaced_by` /
`replaces` name only members of the same snapshot, never another customer's
id. A snapshot covers every computer of its customer, so it is read only by
someone who sees all of them (`InventorySnapshotsService.wholeCustomer`, §117's
rule): a Platform Admin, the customer's Business Owner, a technician assigned
to the whole customer with `computers:view`, or an API key of that customer
with `computers:read`; another customer's snapshot is a 404 and a Business
User who sees only part of it a 403. An API key reads; it never takes one.
**No secrets.** A member is P24's fields only (ids, closed values, versions,
times, `serial_present`): no hostname, address, user, serial, RustDesk id,
credential or free text, and the billing exclusion's value without its note.
**The digest is deterministic.** `inventory/inventory-snapshot.ts` (pure) sorts
members by id in code-unit order, builds each in a fixed key order and hashes
the JSON of the array with sha256; the public API serves members in exactly
that form and order, so a reader re-computes the digest from the pages it read,
and the console's verify re-hashes and re-counts the stored rows (replay).
Counts are by inventory state × device class × platform × excluded, and the
state is R1's `inventoryStateOf`, so offline and stale stay apart. **Taken by
the monitoring sweep.** The daily snapshot is a step of the monitoring sweep
(`MonitoringService.addSweepStep`, no scheduler of its own, a bounded budget
per tick); a partial unique index keeps one daily snapshot per customer per
UTC day; `INVENTORY_SNAPSHOT_SWEEP=off` is a test switch, never for
production. One taken on demand is audited `INVENTORY_SNAPSHOT_TAKEN` in the
same transaction; a CSV export `REPORT_EXPORTED` before it leaves. **Paging by
id.** `GET /pub/v1/computers` pages by id with `cursor` and `updated_since`
(P30's paging), so a reconciliation sweep sees each computer once; the old
`page` paging is kept and documented as unstable; the computer view still
leaves out every inventory fact (§286, §290: adding them is P30 and an owner
decision). Tested by `unit-inventory-snapshot.mjs` (CI),
`e2e-inventory-snapshots.mjs` (`run-e2e.sh`, a scratch database: the
directive's six acceptance tests), `e2e-retention.mjs`,
`e2e-route-object-scope.mjs` and the browser suite's `inventoryCountsUi`.
**A snapshot states facts and never changes; Rem0te decides no billing eligibility, price or invoice, and ClientSt0r counts from the members.**

§294 (0.287) is the Agit8or Connect items that are local to this host, release
R11 of the ClientSt0r programme (`connect.kill-switch`,
`connect.sync-conflict-resolution`, `connect.scheduled-health-rotation`,
`connect.asset-links`; `docs/connected-applications.md`). **The kill switch
stops both directions and deletes nothing.** One per operator tenant
(`ConnectKillSwitch`), because every connection belongs to one and an
administrator of one tenant must not stop another's. Engaged: the one
outbound choke point, `ConnectService.request`, refuses before the transport
(`kill_switch`, 503), so no event, test, directory read, JWKS fetch or
rotation leaves; the sync worker claims, schedules and rotates nothing for
that tenant (no attempt spent, no circuit opened) and gives back unspent a
send claimed before it; the scheduled directory preview skips; every inbound
route that names a connection (pairing, pairing status, Quick Connect
exchange, token, every DPoP resource, JWKS, events) answers 503 `kill_switch`
right after the source gate, before any verification, token, receipt or
state change; and each connection's `tokensNotBefore` moves to the moment of
engaging, so a token issued before is never accepted again. Nothing is
deleted, revoked or cancelled: states, links, grants, cursors, receipts, the
queue and history stay, and releasing it lets the queue drain from where it
stopped. Engaging and releasing are each one transaction with their
`CONNECT_KILL_SWITCH` audit row (who; never the reason text); the database
refuses an engaged switch without a person. Revoke and Pause stay available;
the console draws no control that would contact the peer. Discovery and
health name no connection or tenant and are unchanged. Releasing asked no
step-up until 0.297; from 0.297 it asks `connect.killswitch.release` (§304,
the owner's decision of 2026-12-24). **Conflicts never resolve
themselves.** Every preview (the administrator's or a scheduled one) records
what it saw in conflict as `ConnectSyncConflict` rows (one open row per
connection, remote id and field; superseded when either side changes again,
cleared when the names agree, untouched when the row is absent); nothing but
`resolve`, a person's request naming `keep_local` or `take_remote` (K3's
`source`) and the review digest of what they saw, resolves one, in the same
transaction as the change and the audit row; a stale review is refused
(409). The database allows a `resolved` row only with a resolution, a person
and a time, and a field only `name` (all customer-directory/1 carries).
Resolving asks no step-up: it changes a local record, as the import's own
rename does (the owner's map of 2026-12-23). **Asset links need a person.**
`ConnectAssetLink` (endpoint ↔ the hub's asset id) is groundwork for K5 and
written by nothing but `suggestAssetLink`, which K5 will call: a suggestion
only on a strong identifier that matches exactly (`serial`, with placeholder
serials ignored, `endpoint_ref` or `management_id`), never a hostname,
address or MAC alone, and never against a disagreeing strong identifier; the
database refuses a basis without a strong word, a computer of another
business, a business not linked on that connection, a changed identity, and
any state but `suggested` without the person who decided it; one confirmed
link per computer and per asset. Only `decide` (confirm, dismiss, unlink; a
dismissal is final, an unlink keeps the row) moves one, audited as
`CONNECT_ASSET_LINK` with ids. **No credential fields, ever.** No conflict
field, asset basis word or column added here can name a password, secret,
token, key, local administrator password, escrow or session (the owner's list
of 2026-12-23). **Scheduled rotation** runs in the existing sync worker:
one reminder per 90-day cycle from 14 days before `nextRotationAt` (an audit
row), then, for a connection with `autoRotate` (the default), the same
`rotateKeys` as the button (staged, proven with the peer, promoted, the old
key retiring after 24 hours), claimed by compare-and-set at most once a day,
never while the kill switch is engaged; a failure keeps the active key.
**Diagnostics** (last send and receive, cursors, queue depth, last error, the
peer's offered scopes and extensions) are read from this host's records only.
**Second-administrator approval** for elevated scopes is not built: this host
offers no `high_risk` or `admin` scope (`OUR_SCOPES`), so elevated scopes stay
unavailable as PROTOCOL.md §7.3 requires of such a host
(`connect.second-admin-elevated`, future). §10 of the owner's directive
holds: nothing here names a device-action, script, patch, remote-access or
policy service. Tested by `unit-connect-local.mjs` (CI) and
`e2e-connect-sync.mjs` and `e2e-connect-directory.mjs` (`run-e2e.sh`:
synthetic loopback hubs built from the SDK on a scratch database, two
operator tenants), and the browser suite's `connectLocalUi`.
**No live ClientSt0r has seen the kill switch, a recorded conflict, a scheduled rotation or an asset link; every test used synthetic peers on loopback.**

§296 (0.289) is PROPOSED P24's rem0te side: signed managed-device inventory
snapshots for ClientSt0r (`cs.billable-inventory-peer`;
INTEGRATION_COORDINATION.md §12F; `docs/integration-clientst0r.md`, Inventory
snapshots for ClientSt0r). Release R10 of the ClientSt0r 19-feature programme,
on §292's snapshots. **Both switches, everywhere.** It is active only when
`CLIENTST0R_PROPOSED_FEATURES` names `inventory_snapshots_v1` AND the peer's
signed capabilities document lists it (P19, §179; `proposed-features.ts` now
names four proposals). `integration/inventory-peer-gate.ts` checks the switch
before the peer is asked; the three reads (`GET
/api/integration/v1/inventory/snapshots`, `…/snapshots/{snapshot_id}`,
`…/inventory/events`) answer 404 before a token is touched, the event writer
writes nothing, the worker holds a written event without spending a try, and
rem0te's own `/capabilities` carries `proposed_features:
["inventory_snapshots_v1"]` only then (never in `PEER_CAPABILITIES`, so a
strict revision-3 validator is never handed it; `contract_revision` stays 3
and no P24 schema is in `CONTRACT_SCHEMAS`). **P24's fields and nothing
more.** What is served is the stored snapshot in P24's peer form
(`inventory/peer-form.ts`, pure): exactly the sixteen keys of the 0.278.1
proposal's strict member (no `identity`: P29 is not on this base), with five
documented mappings from §292's stored member (platform `unknown` → `other`;
enrolment active / pending / retired; one `replaces`; the device-reported
caption through `redactForPeer`; version words or null). Every list, page and
event is parsed against the proposed schema before it is signed; no hostname,
name, address, user, serial (only `serial_present`), RustDesk id, exclusion
note, price or eligibility verdict exists to be sent. The peer digest is
sha256 of ticket-rmm-v1's canonical JSON of the members in id order, written
with the snapshot with the peer counts (migration 0236 adds the two columns;
an older snapshot's are worked out from its members when read), and
`rule_version` (`1.p24-1`) names the counting rules and the mapping, so a
change to either is a new version, never a silent one; a pinned vector in the
unit test catches a mapping change. **The existing key and envelope.** Each
200 body is serialised once and signed `rem0te-http-resp-v1` over the
request's nonce and those bytes with rem0te's integration key
(`signer.signResponse`, the string a peer already signs its responses to
rem0te with; ClientSt0r's Q-2, for these routes only); the event
`inventory.snapshot_taken` is signed under its own prefix
`rem0te-inventory-event-v1\n` with the same key, on its own per-(peer,
organization) sequence (`IntegrationOrgMapping.lastInventorySequence`), one
per snapshot and organization (unique), its signed columns never rewritten
(0236's trigger), delivered by the integration worker under §176's rules
(the mapping must still name the snapshot's business; an `integration` pause
holds it; 401/403 withholds it) to the peer's events URL, the one transport,
with gap fill by `…/inventory/events?after=`. No new key, channel or
outbound call site. **Exactly the peer's mapped business, the whole of it.**
A read needs a single-use delegation token with scope `inventory:read`
whose `org` is the `organization_id` asked for, a live mapping of that
organization to THIS peer, the mapped technician re-checked now (never a
Platform Admin), `computers:view` over every computer of the business
(§292's `wholeCustomer`; a Business User who sees part of it is 403
`WHOLE_CUSTOMER_REQUIRED`), and no `integration` pause (403 `CONTAINED`);
another business's snapshot is 404, indistinguishable from none. A replayed
request is refused by the nonce and `jti` guards; a fresh read of the same
page is byte-identical. §292's "local only" check is narrowed for the
owner's review: no Agit8or Connect file reads snapshots, and in ticket-rmm-v1
only `contract.ts`'s proposed shapes and `inventory-peer.service.ts` do.
Tested by `unit-inventory-peer.mjs` (CI) and `e2e-inventory-peer.mjs`
(`run-e2e.sh`, a scratch database, a loopback reference peer: off with
either switch alone, advertised and signed with both, 103 → 103 re-computed
from the signed pages, replay, scope, gap fill, containment). Signed examples
are not in `docs/contracts/ticket-rmm-v1/examples/`: the generator verifies
examples only against `CONTRACT_SCHEMAS` and response signatures only with
the peer's key, and changing that check is its own change.
**Built behind P19 and NOT AGREED: nothing is served, advertised or sent unless both switches are on, and no real ClientSt0r has read it.**

§297 (0.291) is the owner's follow-ups of 2026-12-24 to suggested duplicates
(`dm.duplicate-detection`, `dm.duplicate-hardware-id`; `docs/clients.md`,
Re-enrolment and duplicates). Local only, like §290. **Two more bases, still
inside one customer.** `endpoints/duplicates.ts` matches the Entra device id
and the MDM enrolment id a computer reads about itself (0.282,
`EndpointInventory.entraDeviceId` / `mdmEnrollmentId`, from `dsregcmd` and
the enrolment registry; never from Graph or Intune) beside the serial: each is
a lower-cased GUID (`correlation.ts` `guid`), the all-zero GUID never matches,
and the group key is the customer first, then the basis and the value, so the
same id in another customer is never compared; the over-four placeholder skip
and older → newer order are §290's. Nothing matches by name or hostname, and
the MDM's own device id (EntDMID) is not a basis. Migration 0237 widens the
basis CHECK to the three closed values. **One suggestion per pair.** A pair
that matches several ways is returned strongest first (Entra id, MDM
enrolment id, serial) and 0237's partial unique index
`DeviceDuplicateSuggestion_pair_live_key` keeps at most one open, dismissed or
confirmed row per pair whatever its basis, so the strongest is the one written
(`createMany` with `skipDuplicates`), and a pair a person dismissed is never
suggested again another way; the sweep clears before it creates and reopens a
cleared row one at a time, leaving it cleared when the pair is already live or
decided. Confirming re-checks the match on the suggestion's own basis
(`duplicateKeyOf`). **Restoring reopens, never merges.**
`EndpointsService.restore` writes the restore, its `ENDPOINT_RESTORED` row and,
for each suggestion confirmed against the restored computer as the older one
with both computers still in its customer, a conditional `confirmed` → `open`
update recording `reopenedAt` and `reopenedById` and its
`DEVICE_DUPLICATE_REOPENED` row (the earlier decision in its metadata), all in
one transaction; the other computer is not written. 0237 replaces 0230's
`device_duplicate_final`: dismissed stays dismissed always, and a confirmed
row goes back to open only with a new `reopenedAt` while its older computer is
no longer retired; anything else is refused. The earlier
`DEVICE_DUPLICATE_CONFIRMED` row stays sealed. Tested by
`unit-device-duplicates.mjs` (CI) and `e2e-device-duplicates.mjs`
(`run-e2e.sh`, a scratch database).
**Every match stays inside one customer and is only a suggestion; restoring a replaced computer puts the pair back in front of a person and merges nothing.**

§298 (0.292) closes the crash window §288 left (`cs.alert-events-crash-window`;
`docs/integration-clientst0r.md`), the owner's decision of 2026-12-24 (R17).
**The change and the event it owes are one transaction.** `AlertEventsService.emit`
is gone. Every alert change that owes ClientSt0r an event calls
`owe(tx, alertId, type)` with the transaction that makes the change, and
`flush(alertId)` after it commits. There are eleven: a resolve (the raw
`UPDATE "MonitorAlert"`, its timeline row and `alert.resolved`), an
acknowledgement, a peer's ticket link, an escalation claim past the first
level, a quality rule's and a reclassification's severity change, a
false-positive report that leaves the alert open, and the three remediation
steps (an attempt, an escalation, an outcome). The raise is recorded in a
transaction of its own: the notification pass changes no alert row before it,
and decides it again on every pass until it moves `nextCheckAt`, after the
raise is recorded. `owe` writes only with the caller's client. A failure
there fails the transaction, so the change does not happen either (an
acknowledgement answers 500 and the alert stays open; a sweep's resolve is
tried again on the next pass), and the 0.281 fallback of one untracked try is
gone. `flush` never throws: what it could not write stays owed for the
monitoring sweep, which takes a new intent only after `FLUSH_GRACE_MS` (30 s)
so the two do not race. The Agit8or Connect path (§277) is now asked when an
owed event is delivered (`drain`), so an intent left by a process that died is
routed exactly as one delivered at once. With Connect off, `owe` records an
intent only where emit did (a trust file, a contract kind, a trusted mapping,
and for `updated` and `resolved` a `raised` written or owed). **Checked
statically.** `scripts/lib/alert-event-tx.mjs` refuses any
`events.emit(…, 'alert.…')`, any `owe` outside a `$transaction` callback or not
given its client, and any write of an alert's `state`, `ticketId` or
`escalationLevel` (Prisma or raw SQL) that is not on the transaction client
of a transaction that also calls `owe(tx, …)`. Creating an alert and bumping
its last-seen time, title, detail or severity owe no event and are not
covered. `unit-alert-evidence.mjs` (CI) feeds it code that breaks each rule;
`e2e-monitoring.mjs` (`run-e2e.sh`, a scratch database) forces a refused
intent after the acknowledgement's row was written (both rolled back, and the
same for a resolve) and a refused event after the commit (both kept, then the
sweep writes the event once).
**An alert change and the event it owes commit together or not at all; nothing changes an alert's state outside such a transaction.**

§299 (0.292.2) is presence for view-only users (`ra.technician-collaboration`;
`docs/connecting.md`), the owner's decision of 2026-12-24 (R17), which accepts
the behaviour 0.278 disclosed for review. **A view-only user shows and sends
presence.** The three presence routes (read, heartbeat, leave) ask
`computers:view` and nothing more, and `PresenceService` asks only
`assertEndpointInScope` with it; the device page draws `PresenceBar` for
anyone who may view the device and gates it on nothing else. The side rule
(§285) is unchanged: a customer's own people see only their own colleagues.
**The browser suite's exclusion stays narrow.** Its "looking writes nothing"
collectors still leave out only `POST` and `DELETE` on the anchored
`/api/v1/endpoints/:id/presence` path (`PRESENCE_RE`, `isPresenceBeat`),
defined once. Tested by `e2e-collaboration.mjs` (a user with `computers:view`
only sends a heartbeat, is seen by the owner and the MSP, and leaving removes
the row) and the browser suite's `collaborationUi` (that user's device page
sends the heartbeat and shows the owner, never the MSP's admin).
**Anyone who may view a device is shown on it and sees the others there; nothing else is excluded from the browser suite's write checks.**

§300 (0.293) is local disk cleanup and P25's gated actions
(`au.disk-cleanup`, `cs.actions-r8-peer`; `docs/approved-actions.md`,
`docs/integration-clientst0r.md`). **Disk cleanup is closed.**
`windows.disk.cleanup@1` (catalog.ts `DISK_CLEANUP`, catalog.go after
`windows.applocker.enforce`, `maintenance.go` `cleanDisk`) takes exactly
`{categories}`: one to four of `temp`, `windows_update_cache`, `recycle_bin`,
`delivery_optimization`, each once, in that order, the same rule on the
portal (`DiskCleanupParams`), the signer (`validatePlanAction`) and the agent
(`DiskCleanupCategories`). No path, pattern, drive or age is a parameter:
the directories are compiled into the agent (`winDiskCleaner.CleanupRoot`,
from the Windows directory it reads itself). Temp files and recycle bin items
younger than seven days stay; nothing in a user's profile is read except the
system drive's recycle bin. The walk (`cleanTree`) uses `Lstat` and skips links,
junctions and anything not a regular file or plain directory, never following
one; it never removes the category's own directory, and stops at 200,000
entries. The Windows Update service is stopped through the service manager
before its cache is emptied and started again only if it was running; if it
will not stop, the cache is left. **No process**: the action package still runs
none, and the Windows side still runs only `shutdown.exe` and `wevtutil.exe`.
High risk on any computer, one computer, two approvers, safe to repeat, no
rollback. §14's exact ordered catalog lists (the agent, the portal, §89's) grew
by this one action (thirty-three), the count of actions not offered to
ClientSt0r on their own from thirty to thirty-one, and the closed-parameter
forms by one. **P25 is built and switched off.** Six actions
(`windows.service.restart@1`, `windows.reboot.schedule@1`,
`windows.reboot.cancel@1`, `windows.disk.cleanup@1`,
`linux.services.restart@1`, `linux.reboot@1`) keep `integration: false` and
carry `peerGate: 'actions_r8_v1'`. `peerProposable(a, gates)` counts the gate
only when the caller passes it, and only the proposal service does, from P19's
double opt-in (`peerGates`: this server's `CLIENTST0R_PROPOSED_FEATURES`
names `actions_r8_v1`, checked before the peer is asked, AND the peer's signed
capabilities list it). With no gate the predicate is 0.280's exactly, so with
the switch off nothing beyond today's set is advertised or accepted,
`action_schemas` is absent, a revision 3 fix is unchanged, and
`CONTRACT_REVISION` stays 3. With both on, capabilities lists the six under
`features.actions` and adds `action_schemas` (`integration/action-schemas.ts`,
served only; the proposed `capabilities-r8` schema), and a proposal may carry
P25's list parameters (`ActionProposalRequestGated`: P25's request without the
unbuilt `alert_id`), parsed only while the feature is active. A proposal for a direct
gated action goes through `ActionsService.request` as any proposal; the two
Linux ones (not direct) go to `LinuxRebootService` as the delegated
technician, with the scan's units and the customer's reboot policy (a peer
proposes only the basis; never an override of the limits or logged-in users).
Every proposal still needs `actions:request`, rem0te's approvers and signer,
scope, containment, readiness and blackout rules; a ticket, an AI suggestion
or an integration credential is never authorization. The checks of §14, §287
and §179 learned the gated form in this commit (a check change for the owner's
review, disclosed in the changelog), and §89's list of files that read
`rollback`/`repeat` grew by `action-schemas.ts`, which serves them. **Maintenance windows and blackouts hold proposals** (the owner's decision of
2026-12-24): after the technician and the computer are checked and before any
plan is asked for, `admit` reads the active `MonitorSuppression` rows covering
the computer (MSP, customer, site or computer scope, any monitors) and the
active `PatchBlackout` for its customer (`proposal-hold.ts`, pure); either
holds the proposal: one `IntegrationHeldProposal` row (migration 0238, CHECKed
states held, released, refused), an `ACTION_DISPATCH_BLOCKED` audit row
(`PROPOSAL_HELD`) and `409 PROPOSAL_HELD`. No plan exists, so nothing is
approved or dispatched. A monitoring-sweep step (`integration-proposal-holds`)
or the peer re-asking the same key asks it again through `admit` once no
window holds it; only that path's own 4xx refuses it, a server failure leaves
it held. Nothing in it reads or writes a `ContainmentPause` (§17). Tested by the Go tests
(`internal/action/diskcleanup_test.go`), `unit-actions-r8.mjs` (CI),
`e2e-maintenance-actions.mjs` (`run-e2e.sh` with `RELEASE_BIN` and
`ACTION_SIM`: a cleanup on the simulator, and the gated proposal offered,
approved and run with the switch on and a loopback peer) and
`e2e-integration.mjs` (the gate refusing with the switch off and with a peer
that does not list it).
**No real Windows computer has run a disk cleanup, and no real ClientSt0r has proposed one of the gated actions; every test is simulated.**

§301 (0.294) is PROPOSED revision 5's alert kinds and evidence
(`cs.revision5-events`, `cs.alert-evidence-peer`; P13 and P26,
`INTEGRATION_COORDINATION.md` §5B and §12H; release R7 of the ClientSt0r
19-feature programme). **Built, switched off.** The eleven kinds revision 3
cannot carry (`AGENT_SILENT`, `DRIVE_FREE`, `UPTIME_LONG`, `UPDATES_MISSING`,
`UPDATE_FAILED`, `WARRANTY_EXPIRING`, `BACKUP_STALE`, `BACKUP_FAILED`,
`DISK_FORECAST`, `NETWORK_MONITOR`, `SECURITY_POLICY_DRIFT`; `ALERT_KINDS_R5_ONLY`
in the not-agreed block of `contract.ts`) are signed only while this server's
switch names `alert_events_r5` (P19), and written only for a peer that is a
revision 5 peer now: `integration/revision5.ts` `revision5Offered` checks the
switch before the peer is asked, then reads the peer's signed capabilities
document through the shared cache and needs **both** `alert_events_r5` in its
`features` and `contract_revision` of 5 or more (P13's declaration; the field
is added to the proposed P12 schema, where zod would otherwise have dropped
it). An unreadable document (unreachable, unsigned, breaker open) is `unknown`,
never yes: the event stays owed (§288) and is retried; a definite no skips that
peer. **Older peers see nothing.** A revision 5 event takes its sequence from
`IntegrationOrgMapping.lastAlertR5Sequence` and is stored with
`IntegrationAlertEvent.revision` 5 (migration 0239: the per-organization
uniqueness of a sequence now includes the revision; a CHECK holds 3 or 5; no
row rewritten); the revision 3 gap fill reads revision 3 only, so it has no
gap; `GET /alerts/events?revision=5` is a 404 for anyone but a revision 5 peer,
and reading a revision 5 alert is the same 404 as an unknown id. **The view is
a mapping**: `toContractAlertR5` adds P26's `evidence` (the five fields 0.281's
monitors record, the subject through `redactForPeer`), `observed_at`,
`freshness` computed at send time (no recorded evidence is `stale`, never
fresh), `recovery` and `maintenance`; `source`, `stale_after` and `basis` stay
local; it is parsed against the proposed `alert-event-r5` before signing. The
revision 3 path is unchanged for every peer, including a revision 5 one: its
eight kinds, its sequence, its strict `Alert` with no evidence. Not built:
P14/P15 (tray support requests), evidence for the eight revision 3 kinds at
revision 5, and advertising anything (`CONTRACT_REVISION` stays 3; rem0te never
lists `alert_events_r5` itself). Agit8or Connect is unchanged. The signed
example is under `docs/contracts/ticket-rmm-v1/proposed/examples/` only,
verified by `gen-integration-contracts.mjs`. Tested by `unit-alert-r5.mjs`
(CI) and `e2e-integration.mjs`'s *Revision 5 alert kinds* section (`run-e2e.sh`):
three loopback peers (revision 3 with the feature, revision 5 without it,
revision 5 with it) and the original peer with no capabilities document.
**Not agreed by ClientSt0r and off by default: no real ClientSt0r has received a revision 5 event; every test used loopback peers and a scratch database.**

§302 (0.295) is three items of ClientSt0r's R7–R9 answers (`cs.ticket-status-r9`,
`cs.proposal-status-events`, `cs.connect-ticket-suppression`; P27, P28 and
P31, `INTEGRATION_COORDINATION.md` §12I, §12J, §12M; release R8 of the
ClientSt0r 19-feature programme). **P27, built and switched off: a ticket
state is a view.** While `CLIENTST0R_PROPOSED_FEATURES` names `ticket_state_v1`
and the peer's signed capabilities list it (`integration/ticket-state.ts`, the
switch checked first), `POST /alerts/{id}/ticket` accepts the proposed
`alert-ticket-link-r9` body; otherwise it is revision 3's strict body and a
`ticket_state` field is refused as before. A state is written only on the
alert's own link (same peer, same ticket), only when its `state_at` is newer
than the one held (a compare-and-set), never more than five minutes ahead,
into `MonitorAlert.ticketState` / `ticketStateAt` (migration 0240 CHECKs the
four words and the pair) and the alert's history; nothing else is written —
never the alert's state, acknowledgement, resolution or hold — and no alert
event follows it (no loop). The alert page shows it as *ClientSt0r says the
ticket is …*, in words. **P28, built and switched off: status is reported,
never decided.** While the switch names `proposal_events_v1` and the peer lists
it, `ProposalEventsService.pass`, a step of the revision 3 progress sweep (no
timer of its own; it returns before reading anything while off), follows each
recent ClientSt0r proposal of that peer (`via: clientst0r`) and writes one
signed `rem0te-event-v1` `proposal.<step>` event for each step the plan passed
through since the last written (`proposal-events.ts` `stepsAfter`: never a
step twice; `succeeded` waits for the monitor's final verdict, §287, before
`verified` or `unresolved`; final steps write nothing more), each a
conditional update of `IntegrationProposalStream` from the step before, then
its event, in one transaction, on the proposal's own sequence from 1. It
never writes the plan. The event carries P25's view (`alert_id`,
`scheduled_for`, `verification`), the only ticket-rmm-v1-shaped message that
does, and only behind the switch. The worker delivers it (envelope
`proposal_event`) under the same outbound decision and pause hold as every
other stream; `GET /action-proposals/{job_id}/events?after=` is the same
delegated read as polling and a 404 unless the feature is offered; polling is
unchanged. **P31: the switch page asks.** ClientSt0r suppresses Connect
tickets for any customer with an active rem0te ticket integration, which
rem0te cannot see, so `switchToConnect` refuses a business ticket-rmm-v1 also
maps with `acknowledgement_required` until the request says
`acknowledgeTicketRmmPairing: true` (the JSON value true as sent, read from the raw body), before anything is written,
and the audit row records the acknowledgement; the page warns and enables the
button only once the box is ticked. Nothing else about the switch changed.
`CONTRACT_REVISION` stays 3 and rem0te advertises neither feature. Tested by
`unit-cs-r8.mjs` (CI), `e2e-integration.mjs`'s *Ticket state and proposal
events* section and `e2e-connect-tickets.mjs` (`run-e2e.sh`).
**Not agreed by ClientSt0r and off by default: no real ClientSt0r has sent a ticket state or received a proposal event; every test used loopback peers and a scratch database.**

§303 (0.296) is PROPOSED P32 and P33's rem0te side: period summaries and
device change history for ClientSt0r (`cs.period-summary-peer`), and
hardware, warranty, backup and protection in the P10 computer summary
(`cs.summary-assets-peer`; INTEGRATION_COORDINATION.md §12N, §12O;
`docs/integration-clientst0r.md`, Period summaries and summary groups).
Release R15b of the ClientSt0r 19-feature programme, on §291's period
summary, §292's snapshots and §293's protection read model. **Both switches,
everywhere.** Each is active only when `CLIENTST0R_PROPOSED_FEATURES` names
it (`period_summary_v1`, `summary_assets_v1`) AND the peer's signed
capabilities document lists it (P19, §179; `proposed-features.ts` now names
six proposals, a pinned-list change disclosed in the changelog).
`integration/period-summary-peer-gate.ts` checks the switch before the peer
is asked. With P32 off, `GET
/api/integration/v1/organizations/{organization_id}/period-summary` and `GET
/api/integration/v1/computers/{id}/changes` answer the contract's own 404
body before a delegation token is read or consumed; with P33 off the P10
summary is revision 3's, unchanged. rem0te's `/capabilities` names the
active ones in `proposed_features` only then (never in `PEER_CAPABILITIES`);
`contract_revision` stays 3 and no P32 or P33 schema is in
`CONTRACT_SCHEMAS`. **Nothing computed twice, nothing beyond the proposal.**
The figures are `PeriodSummaryService.summary`'s, run as the delegated
technician, so a figure that needs a permission the technician lacks is sent
with no number at all (no values, nothing observed, 0% complete), never a
zero; `device_counts` is the business's newest inventory snapshot taken in the
period, as stored (no snapshot: 0% complete, no count). The change history is
`EndpointChange` rows through `peerChangeOf` (`period-summary-peer.ts`, pure):
rem0te's categories mapped to P32's closed eight, re-enrolment and confirmed
duplicates as `lifecycle` rows with fixed subjects, the values of identity
rows (hostname, console name), serial numbers and domains withheld, every
other subject and value through `redactForPeer` (addresses become `[ip]`,
`[mac]`), a category P32 has no word for never sent. P33's groups are built
from the inventory row, the warranty columns and §293's protection read
model: `backup` is the verdict, last success, provider kind and age, never
`restore`; `protection` is P17's three closed values and the oldest evidence.
Every P32 answer is parsed against its proposed (strict) schema before it is
signed. **The existing key and envelope.** Each P32 200 body is serialised
once and signed `rem0te-http-resp-v1` over the request's nonce and those
bytes with rem0te's integration key (`signer.signResponse`; P24's reads on
another branch add the same function); the P10 summary stays unsigned, as
revision 3 has it. **Exactly the peer's mapped business.** A P32 read needs
a single-use delegation token (`reports:read` for the summary,
`computers:read` for the changes) whose `org` is the `organization_id` asked
for, a live mapping of it to THIS peer, the mapped technician re-checked now
(never a Platform Admin) and in that business, and no `integration` pause
(403 `CONTAINED`). The summary needs every computer of the business with
`computers:view` (§292's `wholeCustomer`; a partial reader is 403
`WHOLE_CUSTOMER_REQUIRED`); the changes need the computer in the business and
`computers:view` on it (else 404, the same as a computer that does not
exist), and read rows by the computer AND the business, so a row written
while it belonged to another business is never read. P33's groups need
`computers:view` on the computer and no `integration` pause; `protection`
needs `security:view` on it, and `backup` is null without `backups:view`
(DeviceFeedsService's rule). §292's "local only" check is narrowed for the
owner's review: besides `contract.ts`'s proposed shapes, only
`period-summary-peer.ts` and `period-summary-peer.service.ts` in
ticket-rmm-v1 read snapshots. Tested by `unit-period-summary-peer.mjs` (CI)
and `e2e-period-summary-peer.mjs` (`run-e2e.sh`, a scratch database, a
loopback reference peer: off with either switch alone and each feature on its
own, the token not consumed while off, signed pages verifying, scope,
redaction, backup hidden without backup view, pagination, replay,
containment). Signed examples are not recorded: this base's generator
verifies no proposed example (R7's proposed-examples check is on another
branch), and it would verify event signatures, not response signatures.
**Built behind P19 and NOT AGREED: nothing is served, added or advertised unless both switches are on, and no real ClientSt0r has read it.**

§304 (0.297) is the Agit8or Connect kill switch's release asking to confirm
it is you (`connect.kill-switch`; `docs/connected-applications.md`), the
owner's decision of 2026-12-24. **Engaging asks nothing; releasing asks.**
`POST /admin/connect/kill-switch/engage` stays `@NoStepUp()`: stopping every
send and receive is fail-safe and must never wait on a second factor in an
emergency. `POST /admin/connect/kill-switch/release` declares
`@StepUp('connect.killswitch.release')` and calls
`StepUpService.assert(req, 'connect.killswitch.release')` after Connect's
own switch and before `ConnectKillSwitch.release` reads or writes anything,
so a stale session is refused `403 STEP_UP_REQUIRED` with the switch still
engaged, nothing sent and no audit row. The key is a new catalog entry in
the *Integrations* group that defaults to `ask`, the fifth such key (after
`terminal.open`, `policy.neverexpire`, `network.allowlist` and
`connect.pair`); like them it can be set to `off` only through
`confirm.relax`, which always asks. It is in `STEP_UP_ACTIONS`, and the
per-file list of step-up keys gives `connect/connect-admin.controller.ts`
both `connect.killswitch.release` and `connect.pair`. Nothing else about the
switch changed: one per operator tenant (a Platform Admin of one tenant,
confirming or not, cannot release another's), audited
(`CONNECT_KILL_SWITCH`) in the same transaction, the 90-day scheduled
rotation unchanged. The console words the release button
`(re-authenticate)` and its confirmation from the policy
(`useAsks('connect.killswitch.release')`); the API decides either way.
Tested by `e2e-connect-sync.mjs` (`run-e2e.sh`: engaging without a step-up
proof, releasing without one refused and still engaged with no audit row,
with one released; another tenant's confirmed release changes nothing),
`unit-confirm-policy.mjs`, `unit-policy-expiry.mjs` (CI) and
`e2e-confirm-policy.mjs` (the five ask-by-default keys), and the browser
suite's `connectLocalUi` (the button's wording, the step-up dialog before
anything is released, axe on it).
**No live Agit8or Connect hub has seen a release asking for a step-up; every test used synthetic peers on loopback.**

§305 (0.297.1) is the services roll-up's customer-level flags shown only to
a reader who sees the whole customer (`rep.services-rollup`;
`docs/reports.md`), the owner's decision of 2026-12-24 on R14. The agent
coverage report's *Services by customer* (§293) carries two kinds of
figure. The per-device counts (agent type, signed actions, patch policy,
linked backups, escrowed LAPS passwords) count only the reader's visible
computers. The customer-level flags (monitor rules, MDM connectors and
mobile devices, session recording, LAPS policy, automatic remediation)
describe the whole customer; until 0.297.1 a technician granted some of a
customer's computers, or a Business User with limited access, read them too.
**Server-side.** `ReportsService.servicesView` passes every row through
`visibleServicesRow` (`reports/services-visibility.ts`, pure), with
`seesWholeCustomer`: a Platform Admin, the customer's Business Owner, a
technician whose grant carrying `computers:view` covers the whole customer
(`endpointIds` null), or an API key of the customer (§117's rule, as
`InventorySnapshotsService.wholeCustomer`). Anyone else gets
`customerLevel: 'withheld'` and every customer-level field null, never off
or zero, plus the report's `withheld` definition, which is sent only when a
row is withheld. A row with no customer is whole only for a Platform Admin.
A site filter narrows what a whole-customer reader looks at, not what they
may see. The page draws *Not shown* from the null; it hides nothing itself.
Tested by `unit-local-feeds.mjs` (CI: every reader kind, the five fields,
nothing else changed) and `e2e-fleet-aggregates.mjs` (`run-e2e.sh`: a
Platform Admin, a Business Owner with and without a site filter and a
technician on the whole customer see the flags; a Business User with a
quarter and a technician with a third see their own computers' counts and
null flags, each against a row-by-row reference).
**No real customer has read this report; every test is on a scratch database.**

§306 (0.297.2) is the `enrollment:write` warning staying on for any
Agit8or Connect peer (`sec.integration-key-scopes`;
`docs/integration-clientst0r.md`), the owner's decision of 2026-12-24 on
R15: the API keys page marks a live key holding a credential-bearing scope
in a business connected to ClientSt0r over ticket-rmm-v1 **or to any
application over Agit8or Connect**, not only ClientSt0r. It already did:
`clientSt0rChannels` reads a business's live ticket-rmm-v1 mapping, its
active Connect grants and its Connect customer links, and nothing in it or
in `keyScopeWarning` reads the peer's application type, name or
installation. This release proves it and keeps it so: the check refuses a
filter on the peer's application in either file, and `e2e-public-api.mjs`
links the key's business to two Connect peers that are not ClientSt0r (an
active grant and a customer link each), sees the mark on the `connect`
channel, then the link alone, then none once both are gone. Nothing in the
behaviour changed.
**No real Connect peer has been linked to a business with such a key; every test is on a scratch database.**

§307 (0.298) is the Linux and macOS agents' offline metric buffer
(`agent.offline-metric-buffer-posix`; `docs/metric-history.md`), brought
into current scope by the owner on 2026-12-24 (R15): build and test it;
publishing the agent needs the owner's word. The standard Linux and macOS
agents are read-only POSIX sh scripts (§24, §32), so the buffer is shell in
`POSIX_HEARTBEAT`, shared by both, and the server side is §295's, unchanged
(`metric-buffer.ts`: the device clock corrected by `sentAt`, never in the
future, never older than 24 hours, the minimum interval, a strict body).
**It reads nothing new from the server.** The heartbeat's response reads
stay exactly §198's (eight from 0.305.1); the buffer is cleared only after a heartbeat the
server took (200, and the `"authenticated":true` it already reads), and it
removes exactly the readings that heartbeat carried. It does not read
`metricsAck`, which would be an eighth response read: a batch the server
could not store is lost rather than resent (owner's call if that should
change). **It writes only its own file, in the one directory the agent may
write.** `$ROT_DIR/metric-buffer` (mode 600 under the agent's umask 077),
and only while `$ROT_DIR` is a directory this account owns with mode 700
and is not a link (`rot_dir_ok`, §198's own rule); a buffer that is a link,
not a regular file of this account, over 64 KiB or not in its format is set
aside as `.bad` by renaming it, never followed. Writes go through a
temporary file in the same directory and `mv`. **Bounded and inert.** At
most 480 readings (the oldest dropped and counted, the count clamped to the
server's 1,000,000), one every 55 seconds, 120 a heartbeat; each value
digits in range or kept as not read; the time is the agent's own `date`,
checked against the device-time pattern; nothing is evaluated, no new
command runs a server value, and `curl` is still called only by `post()`. A
failed send keeps the beat's reading (not a 401, which means the secret is
not bound). Tested by `unit-metric-buffer-posix.mjs` (CI: the functions cut
from the built module under `/bin/sh` and `bash --posix`, and the body
parsed by the server's own `placeBuffered`), `e2e-linux-agent.mjs` and
`e2e-macos-agent.mjs` (`run-e2e.sh`: the real generated agent against an
unreachable server and then the real API, a device clock ten minutes fast
corrected, the 24-hour drop and the 120 batch, hostile files, a directory
another account could read). The installer embeds the agent, so a server
running this version serves it to computers installed from it; installed
agents keep their script.
**No real Linux or Mac computer has run the buffering agent; every test ran the generated script in a sandbox on the server host.**

§308 (0.233.6) is computer answers without credential fields (numbered §228 on main in
0.233.6; renumbered §308 when main was merged into the stack, whose §228 is the markdown-link check)
(`sec.computer-answer-credential-fields`). `EndpointsService`'s reads (the
list, the detail, *My computers*, connected) and writes (create, update,
archive, restore) return the Endpoint row as Prisma reads it, every scalar
column, and Devices → Unassigned does the same. Until 0.233.6 that included
`trayKeyId` and `trayKeyHash`, the lookup id and SHA-256 digest of the
standard tray's device key, and the detail answer's support sessions carried
`telemetryTokenHash`, the digest of a Connect script's telemetry token. So
`GET /pub/v1/computers` and `GET /pub/v1/computers/:id` returned them to an
API key with `computers:read`, and the console to anyone who could see the
computer. No page and no documented integration reads them. A digest is not
the key: each route that accepts one hashes the secret it is given and
compares. `stripEndpointCredentials` (`endpoints/credential-columns.ts`)
now removes them, in place, inside `stripSecrets` and on every write's return
and the unassigned list. The RustDesk password was already reduced to
`hasPassword`, and the device-secret digests on `RustdeskNode` were never
selected by these answers.

Proof: `e2e-public-api.mjs` (scratch API) gives a computer in the key's
business sentinel values for the tray key id and digest and a support session
with a sentinel telemetry digest, and an unassigned computer its own. Ten
answers (the public list and detail; the console's list, detail, mine,
connected, update, archive, restore and unassigned) carry neither the field
names nor the values, and each fixture is first shown to be in the answers it
belongs in. Against the unchanged service (0.233.3's) the same section fails.
This script checks that the column lists name every Endpoint and
SupportSession column in the schema whose name says hash, SHA-256, token,
secret, password or key id, except those it lists with the reason each is not
a credential (`deploymentKeyId` is a row id, `agentSha256` the agent binary's
digest), that `stripSecrets`
and each write's return go through `stripEndpointCredentials`, and that the
unassigned list does too. Readiness: none until deployed.

§309 (0.233.7) is a boolean body field that accepts only `true` or `false`
(`sec.strict-boolean-fields`). It was §229 on main in 0.233.7 and became §309
when main was merged into the stack, whose §229 is the live Managed Secure Access re-check. The global `ValidationPipe` (`main.ts`) runs
with `transform` and `enableImplicitConversion`, so for a DTO property typed
`boolean` class-transformer converts the value before any validator runs,
so until 0.233.7 a value that was not a JSON boolean could be read as `true`
instead of being refused. The 45 such body fields included
settings that guard access: a person's Platform Admin rights, a single
sign-on provider's trust and provisioning switches, a customer's and a
membership's active flag, the support request intake, Quick Connect, tenant
password and MFA rules, chat recording, a rollout's signature-only
allowance, saving an unverified public address and the update-trust portal
migration. None of them crossed a privilege boundary: each route still
checked who was asking. From 0.299.2 the count is 51: the stack's Connect
administration fields (`allowPrivate` twice, `approve`, `autoRotate`, `sasConfirmed`) and the
ticket-rmm-v1 switch's `acknowledgeTicketRmmPairing` came in after main's fork with plain
`@IsBoolean()`, which this check caught once main was merged into the stack. `@StrictBoolean()` (`apps/api/src/common/strict-boolean.ts`) is
`@IsBoolean()` behind a `@Transform` that reads the field back from the
source object. class-transformer applies a property's `@Transform` after its
implicit conversion, so the validator sees what the client sent: a string
(including `"true"` and `"false"`), a number, an object or an array is
refused with 400, and an absent field stays absent, so `@IsOptional()` and
`@ValidateIf()` mean what they did. 0.104's `unknown` + `@IsIn([true, false])`
shape (setup, onboarding) stays as it is. The web console, the signed agent,
the tray and the generated PowerShell and POSIX agents already sent JSON
booleans for every one of these fields. The form-encoded body parser that
Nest registers by default is not changed in this release
(`sec.urlencoded-body-parser`): OIDC back-channel logout arrives form-encoded
and has to keep working.

This script refuses an `@IsBoolean()` on any field in `apps/api/src` typed
`boolean` (it must be `@StrictBoolean()`), a `@StrictBoolean()` on anything
else, and `@Type(() => Boolean)`, which is the same conversion made
explicit. §168's check on the tenant's two password-class flags now expects
`@StrictBoolean()` where it expected `@IsBoolean()`: a stricter form of the
same rule, changed in the same commit.

Proof: `unit-strict-boolean.mjs` (CI) builds the real `ValidationPipe` with
`main.ts`'s options (read from `main.ts`), shows that a plain `@IsBoolean()`
field still turns `"false"` into `true` there, and that `@StrictBoolean()`
refuses ten non-boolean values in either decorator order while passing JSON
`true` and `false` unchanged. It then loads every compiled module that uses
the decorator and, from class-validator's own metadata, sends each of the 51
fields `"false"`, `"0"`, `0` and `"true"` (refused) and `false` and `true`
(accepted as booleans). `e2e-strict-booleans.mjs` (run-e2e.sh, a scratch API)
sends `"false"` and `"0"` to every access-related setting above, expects 400
naming the field and reads the row back unchanged, starting each fixture at
the value the old conversion would have flipped, then sends JSON `true` and
`false` and reads each one back applied.

§312 (0.308) is the Linux management worker's signed self-update
(`dm.agent-update`, Linux). The read-only sh agent is still never asked
(§24, §53). The worker's poll answer may carry `"updateWorker":true`, only
under the Windows agent's rules (`AgentAutoUpdateService.forWorker`:
platform switch, policies, the computer's Off, attempt cap, back-off, global
pace) and never under an updates pause. The flag names nothing: the worker
fetches its architecture's target through the signed chain under the root
built into it (`agent.FetchTarget`), refuses under a signed pause covering
updates, and installs only bytes whose SHA-256 is the signed one, into a
regular root-owned file nobody else can write that is the build it runs. The
swap is a rename after `.prev` is kept; the worker exits 75 and systemd starts
the new build, which commits on its first authenticated poll or, after five
polls without one, renames `.prev` back. A build that cannot start at all is
not rolled back. It runs no program. Proof: `internal/linuxworker`
`selfupdate_test.go`, `agent_test.go`, `e2e-linux-worker-update.mjs`
(`run-e2e.sh`). **No real Linux server has updated its worker.**
Changed in 0.310.1 at the owner's decision of 2026-12-28: the macOS worker
updates itself the same way, from its own targets
(`macos/<arch>/rem0te-macos-worker`, `forWorker` with `platform`), and
launchd's KeepAlive restarts it. Proof: `macos_test.go`,
`e2e-macos-worker.mjs`. **No real Mac has updated its worker.**

§314 (0.310.3) is the signed macOS management worker
(`macos.management-worker`, the owner's decision of 2026-12-28; §32, §258,
§312 cover its install, poll and update). The darwin build
(`cmd/rem0te-macos-worker`, `//go:build darwin`) runs the shared loop only as
`Platform` macos: it reports no action, has no Linux backends, and finds the
RustDesk ID by reading files only (root's RustDesk preferences, then the
`/dev/console` owner's home under `/Users`, never through a link). The
computer page's `macosWorker` appears only once a Mac's worker polled and
never carries its digest. CI cross-compiles it for darwin/amd64 and
darwin/arm64 and vets it. Proof: `macos_test.go`, `unit-macos-worker.mjs`,
`e2e-macos-worker.mjs`. **No real Mac has run the macOS worker; it was cross-compiled only.**

§313 (0.309.0) is RustDesk password rotation on Linux (`ra.credentials`,
Linux). Changed in 0.309.0 at the owner's decision of 2026-12-28. On a Linux
computer whose management worker has checked in, Rotate credential is the
signed catalog action `linux.rustdesk.rotate@1` (high risk, one computer, the
customer's approval policy; never offered to ClientSt0r), whose only
parameters are §271's escrow public key and its id. The worker draws a
20-character password (`crypto/rand`), seals it to that key bound to the
job, the device and the label `rustdesk:permanent`, keeps the ciphertext
before anything changes, then runs exactly `rustdesk --password <pw>`
(`/usr/bin/rustdesk`, the one path added to §259's allowlist, through its one
exec site). The result and its signed statement carry only the ciphertext and
a commitment. The portal opens it with the key, checks the binding and the
commitment, and only for a `succeeded` run stores the password as the
computer's permanent password (ENCRYPTION_KEY), before the result is
acknowledged; the result keeps only the hash. A failed or interrupted run is
`ENDPOINT_CREDENTIAL_ROTATION_FAILED` and the stored password stays. Without
a worker the read-only refusal stands; the sh agent is handed no password
and runs nothing (§24). Proof: `linuxrustdesk_test.go`, `sysops_test.go`,
`e2e-linux-worker.mjs` (`run-e2e.sh`).
**No real Linux computer has rotated its RustDesk password this way.**
Changed in 0.315.1 at the owner's decision of 2026-12-28: `recordResults`
keeps a result's `rustdesk` for §325's `linux.rustdesk.reinstall@1` too (with
the version it installed), and `recordRustdeskResult` stores its password the
same way.

§313a (0.309.1) is script runs on Linux (`sc.run`, Linux), the §258
exception. Changed in 0.309.1 at the owner's decision of 2026-12-28. A library
version is PowerShell for Windows or POSIX sh for Linux, and a Linux one
declares no parameters (migration 0290's CHECK). A Linux run is
`linux.script.run@1`: high risk, one computer, never direct-requestable, the
same signer allowlist and SAME_PERSON rule as §39, and no argument at all.
The worker checks the signed block (sh, Linux, no parameters), the delivered
bytes' length and SHA-256 (again right before they run), then hands them to
exactly `/bin/sh -s` on stdin (`linuxhost/shell.go`, the worker's only shell:
no `-c`, no other argument, a fixed environment, its own folder, a process
group stopped at the timeout). Output is capped and redacted as on Windows,
again on receipt, and stored apart. Automation does not run Linux scripts.
Proof: `linuxscript_test.go`, `shell_test.go`, `e2e-linux-worker.mjs`
(`run-e2e.sh`).
**No real managed Linux server has run a script this way.**

§315 (0.311) is the program signers in the Windows software inventory
(`sec.application-control-inventory-rules`, the owner's decision of
2026-12-28). A guarded block of its own (`assertProgramSignersBlockSafe`)
reads, for programs whose uninstall entry names an `.exe` under Program
Files, the Authenticode status and signer subject, the file's SHA-256 and
AppLocker's publisher name and Authenticode hash. It may run only
`Get-Item`, `Get-AuthenticodeSignature`, `Get-FileHash`,
`Get-AppLockerFileInformation` and its helpers: no process, write, download
or environment. Bounds: 30 files, each a regular file (never a link) of at
most 100 MB, 25 seconds in all. Every field passes a charset helper, and
`sanitizeProgramSigners` keeps exactly those fields. A publisher rule is
proposed only for a Valid signature whose name parses, and a hash rule only
for a read hash; both are rows checked again when added. Proof:
`unit-app-control.mjs` (CI). **No real Windows computer has run it.**

§316 (0.311) is the standing Proxmox VE discovery schedule
(`pm.pve-discovery-schedule`, the owner's decision of 2026-12-28): an
automation policy whose task is `pve_discover`. It signs only
`linux.pve.discover@1`, with empty params, no script or software, for exactly
one node, named by its enrolled identity (a headless node by its management
ID, which no other task or remediation rule may use). It is the only Linux
worker action a standing approval may sign (changed in 0.315.2 at the owner's
decision of 2026-12-28: so is §326's `linux.script.run@1`). It is never activated in direct
mode: the signer counts two approvers who are not its author, also for a
customer in direct mode. It expires, is revoked and is audited like any
automation policy. The sweep asks for each run on the author's behalf through
`createPlan`. Proof: `unit-automation-schedule.mjs` (CI) and
`e2e-proxmox.mjs` (`run-e2e.sh`). **No real Proxmox VE node has run it.**

§317 (0.311) is the per-container rule and window for LXC Method B
(`pm.pve-ct-approval-rules`, the owner's decision of 2026-12-28). A
`PveCtPolicy` row (migration 0313) is bound to one container identity:
cluster, CTID and the container's creation time (`ctime`). A reused CTID has
another `ctime` and never inherits it, and a container with no known `ctime`
cannot have one. It decides SCAN and PREVIEW only: in its weekly window the
sweep asks, on the rule author's behalf, for a scan and then a preview of the
packages its rule names. Each is an ordinary plan with its own approver,
never a kernel or held package. Nothing in it asks for an install, which is
still a completed preview approved by two people. Setting one needs the
Linux approvers' reach and is audited (`PVE_CT_POLICY_SET`). Proof:
`unit-proxmox.mjs` (CI) and `e2e-proxmox.mjs` (`run-e2e.sh`; the fixture's
`ctime` is synthetic). **No real Proxmox VE container has run it.**

§322 (0.314) is the scheduled Agit8or Connect health check
(`connect.scheduled-health-rotation`, CONNECTION_HEALTH.md §4). Every active
connection's peer is asked `GET {health}` once a period (60 s by default,
`CONNECT_HEALTH_CHECK_SECONDS`, bounded 30–3600 s) through
`ConnectService.request`, the one outbound choke point, so the kill switch,
the pinned destination and the transport's 5 s connect and 15 s total bounds
apply. An engaged tenant is skipped before anything is claimed; one API
process checks each connection per period by compare-and-set on
`nextHealthCheckAt` (migration 0340). The check writes only reachability:
`health` on a row that is still active, and its own result row. It never
writes a state, a grant, a token cut-off, the kill switch, a rotation
setting or a closed circuit, so a reachable peer never activates, resumes or
unblocks anything. A transport security failure or another installation id
in the answer blocks the connection through `securityBlock`, as a delivery
does. It runs on its own timer, starts each check without waiting for it,
holds at most 8 in flight and catches each one's failure, so a silent peer
holds up only its own check. Proof: `unit-connect-sync.mjs` (CI) and
`e2e-connect-sync.mjs` (`run-e2e.sh`), against synthetic hubs only.
**No real ClientSt0r has answered it.**

§324 (0.315.0) is installing a package that is not installed, or removing
one, on Linux (`pm.linux-new-package-install`). Changed in 0.315.0 at the
owner's decision of 2026-12-28. Two signed catalog actions of the Linux
management worker, `linux.software.install@1` and
`linux.software.uninstall@1`: high risk, one computer, never direct
(`neverDirect` on the portal and the signer, the worker's precheck refuses a
direct plan), never offered to ClientSt0r, each the other's inverse. Their
parameters are exactly a package `name` and its `edition`, in the token rules,
never a name on the protected list (`LINUX_SOFTWARE_NEVER_NAMES` and
`_PREFIXES` in `catalog.ts`, the same list as the worker's
`softwareNeverNames`): checked by the portal, the signer (the catalog's
params) and the worker. The worker's package library (`linuxpkg/pkgchange.go`)
refuses the kernel and infrastructure again, a removal of a package the
package manager calls essential, required or protected, a held package, an
install of a package already there and a removal at another edition, then
simulates and refuses anything but exactly the plan (an install adds new
packages only and none of them protected; a removal removes the named package
and nothing else). The one command is the adapter's fixed argv through the
one exec site, no shell, the package reaching it only through `NewPkgSpec`;
success is read from the package database. APK is refused. Proof:
`pkgchange_test.go`, `linuxsoftware_test.go`, `e2e-linux-packages.mjs`
(`run-e2e.sh`). **No real Linux server has installed or removed a package
this way.**

§325 (0.315.1) is reinstalling RustDesk on a Linux computer from the console
(`ra.linux-reinstall`). Changed in 0.315.1 at the owner's decision of
2026-12-28. **Reinstall RustDesk** (Diagnostics) on a Linux computer whose
management worker reports it is the signed catalog action
`linux.rustdesk.reinstall@1`: high risk, one computer, never direct
(`neverDirect`; the worker's precheck refuses a direct plan), never offered to
ClientSt0r. Its only parameters are the RustDesk version and each
architecture's package SHA-256 exactly as the published signed release's
`posix/rustdesk.txt` names them (§207), and §271's escrow key; never a URL or a
path. The worker reads `posix/rustdesk.txt` again through the signed update
chain under its built-in root (refused under a signed pause covering updates)
and refuses a plan whose version or digest differs (`rustdesk_release_changed`).
It downloads only that version's `.deb` for its architecture from the one fixed
location the verified installer uses, keeps it only if its SHA-256 is the
signed one, and installs it with the package library's fixed APT argv (a
simulation that may only install or replace RustDesk and add new packages,
then `apt-get -y -q --no-remove install --reinstall <file>`, then the package
database). Only then does it draw a new password, escrow it and set it as
§313 does; the portal stores it only for a succeeded run whose escrow opens,
so the previous password stays stored until the device confirms. Proof:
`linuxrustdeskreinstall_test.go`, `rustdeskpkg_test.go`, `rustdeskdeb_test.go`,
`e2e-linux-worker.mjs` (`run-e2e.sh`, a loopback stand-in for the download and
the package manager). **No real Linux computer has reinstalled RustDesk this way.**

§326 (0.315.2) is scheduled and automated script runs on Linux
(`sc.linux-automation`). Changed in 0.315.2 at the owner's decision of
2026-12-28. An automation schedule's `script` task may name an approved POSIX
sh library version for Linux (no parameters, §313a), through the existing
automation-policy path: the signed standing schedule two people approve, with
its expiry, revocation and audit. Its plans are `linux.script.run@1` only
(`taskAction`), for exactly one computer, named by its enrolled identity (a
headless one by its management ID), with no argument. It is never activated in
direct mode (`neverDirectTask`): the signer counts two approvers who are not
its author or a contributor, also for a customer in direct mode. Each run is
an ordinary `linux.script.run` plan the signer admits under the schedule (the
script still ACTIVE on its allowlist) and the worker verifies as any other.
Remediation rules still take Windows scripts only. Proof:
`unit-automation-schedule.mjs` (CI) and `e2e-linux-worker.mjs` (`run-e2e.sh`).
**No real Linux server has run a scheduled script this way.**

§327 (0.316) is event log collection (`mon.event-log-collection`), built
to the owner's decision of 2026-12-28: a per-customer opt-in, off by
default; a policy of Windows logs and levels; agent batches under a
bandwidth cap; 30-day retention and a size cap per customer, oldest dropped
first and counted; the Security log only when named, then redacted on the
device and again on the server. No redaction existed on the monitor or fetch
paths (from 0.321 they use this one too, §337), so
`event-log-collection/redact.ts` is one rule table, run by
`redactSecurityEvent` and generated into the agent's
`Protect-Rem0teEventText`; the unit test compares both byte for byte under
pwsh. **A device cannot turn it on**: `eventCollect` goes only to an
authenticated ACTIVE Windows device of a collecting customer, and
`POST /enrollment/event-collect` needs the device secret and stores nothing
while off (§166's public list gains `EnrollmentController.eventCollect`,
`device`). `sanitizeBatch` keeps only the policy's logs and levels, inside
the window, 500 events and the byte cap; the cursor never passes what did not
fit. `PUT /event-logs/collection` needs `computers:event_logs`, the
monitoring configuration reach and a person; the change and its
`EVENT_COLLECTION_*` audit row are one transaction (no step-up key in 0.316;
from 0.321 `monitoring.eventcollect`, §338). Collected events are read only by §268's search, for its
device ids. `sweep.ts` deletes only `CollectedEvent` rows, never an audit row.
The agent block reads with `Get-WinEvent` only, checks each log name, stops at
500 events, 16-512 KB or 20 seconds, and posts once. Proof:
`unit-event-log-collection.mjs` (CI), `e2e-event-log-collection.mjs`
(`run-e2e.sh`). **No real Windows computer has forwarded an event log through
this; every test is simulated.**

§328 (0.317) is the curated third-party update policy, approved once on the
approval signer (`pm.third-party-signed-policy`). It follows the owner's
decisions of 2026-12-28 and 2026-12-29. In the owner's words of 2026-12-28:
"a customer's curated third-party update policy can be approved once on the
signer, like Windows patch policies. After that, the signer signs ring plans
inside it." On 2026-12-29 the owner added: "the version and installer hash of
each curated app come from a signed feed in the update repository's TUF
metadata."

The pieces:

- **The feed.** The release owner publishes `thirdparty/curated-versions.json`
  with `rem0te-signed-publish --curated-versions`. `rem0te-release` refuses a
  malformed or expired list, and any application, winget id or detection rule
  that is not the curated catalog compiled into the release build.
- **The signer's own check.** The signer verifies the feed with its own TUF
  walk (`approval-signer/tuf.ts`, `node:crypto` only). The walk starts from
  version 1 of the root, which the operator pins with the CLI
  (`update-root pin`, write-once, with the SHA-256 read out on the release
  machine). It refuses:
  - a role not signed by its threshold, or a root rotation not signed by the
    old keys and the new;
  - expired metadata, or a metadata version older than one already accepted;
  - a feed whose bytes are not the signed target's;
  - a lower feed sequence, or an application version older than in the feed
    last accepted.
  The serving process never writes the pin, and with no pin it accepts no feed.
- **The document.** The policy (`rem0te-third-party-policy/1`,
  `actions/third-party-policy-doc.ts`) names one customer, its curated
  applications with their days, the identity-bound devices of each ring, the
  days between rings, the window and an expiry. It needs the Windows patch
  policy's quorum: two approvers who are not its author, plus customer sign-off
  where required. The portal revision-checks and audits it
  (`THIRD_PARTY_SIGNED_POLICY_PROPOSED`/`_REVOKED`, migration 0370). Revoking
  it on the signer is one-way.
- **What gets signed.** The signer signs a plan under the policy only when all
  of these hold, each with its own refusal code:
  - the application is in the document and in the feed;
  - the version, installer hash, detection rule and manifest are exactly the
    feed's;
  - the plan is inside the window, and the days since the signer first saw the
    version have passed;
  - ring N comes after ring N-1 of the same version;
  - every device is the approved identity, of the document's customer;
  - the plan is requested for the document's author.
  With no feed, an expired feed or expired metadata, nothing is signed. The
  portal's sweep then asks for the same version as an ordinary plan that waits
  for approvers. A plan signed under the policy is delivered only while
  that revision is active and not revoked in the portal (as a patch policy's).
- **Direct mode** is exactly the Windows patch policy's: the document is active
  at admission with no approvals, and stops counting when the business leaves
  direct mode. In direct mode nothing falls back to an ordinary plan (§58).
- **The agent.** It accepts the plan only through the existing signed-plan
  verification. If the device has a newer version than the plan installs, it
  refuses a plan signed under a third-party policy as `older_than_installed`,
  before anything runs, and reports it refused.

`actions/third-party-policy-doc.ts` joins §14's import list (above). Proof:
`unit-third-party-signed-policy.mjs` (CI), the Go tests
`TestCuratedFeedRefusals` and `TestThirdPartyPolicyNeverInstallsOlder` (CI),
and `e2e-third-party-signed-policy.mjs` (`run-e2e.sh`), all simulated. **No
release owner has published a real feed, and no real Windows computer has run
it.**

§329 (0.318) is security transparency (`sec.trust-contract`,
`sec.outbound-inventory`; the owner's task of 2026-12-29). The owner asked
for "a common interchange file security/trust-v1.json in each product
repository, generated from reviewed inputs and validated in CI", and for a CI
check that fails when the code gains an external destination nobody listed.

- **The contract.** `scripts/gen-trust.mjs` builds `security/trust-v1.json`
  from `security/trust-inputs.json` and `security/outbound-inventory.json`,
  and renders `docs/outbound-connections.md` and `docs/security-evidence.md`
  from them. `scripts/lib/trust-v1.mjs` validates it strictly: the
  case-sensitive keys and no others, the enums, UTC dates, the exact
  repository, public HTTPS evidence hosts, and links into a repository at a
  full commit only. A `verified` item without evidence, an immutable link, a
  commit and a review date is refused. A check whose result is not `pass` is
  never `verified`. Tokens, private keys, private addresses and email
  addresses are refused anywhere in the file.
- **Live runs.** They are overlaid only at build time, into a file that is
  not tracked. Repository, head repository, workflow, an allowed event,
  scope and commit must all match. A pull request is never overlaid, and
  `gen-trust.mjs` refuses to overlay in a `pull_request` job. A current
  indicator reads stale 48 hours after its date, or after its cadence plus 48
  hours for a scheduled check. Release rows are historical and stay dated.
- **The outbound check.** `scripts/check-outbound.mjs` reads every URL in
  shipped code: the API, the console, the launcher, the agents, the
  installers and `deploy/`. It fails on a host the inventory does not list,
  on a listed host no code names any more, and on a code reference that does
  not exist. It cannot see destinations built from configuration, which the
  inventory lists as patterns.
- **Build-tool telemetry.** `deploy/scripts/install.sh` exports
  `NEXT_TELEMETRY_DISABLED=1` and `CHECKPOINT_DISABLE=1` before it builds, and
  `deploy/scripts/setup-db.sh` exports the latter. Before 0.318 an
  installation's `next build` sent Next.js's anonymous telemetry.

Proof: `scripts/unit-trust.mjs` (CI, with a synthetic fixture in
`security/fixtures/`), `gen-trust.mjs --check` and `check-outbound.mjs`, all
in the `check` job. **The inventory is a source review: no isolated network
observation has been run, and no result has been overlaid from a live run in
CI.**


§331 (0.319) is installation health (`sec.installation-health`,
`docs/installation-health.md`), the part of the Security & Compliance Center
that reads this installation's own configuration. It is kept apart from
endpoint compliance, policy scores and customer findings: it reads no device,
and they do not read it. This was the owner's task of 2026-12-29 (items 3 and
4), split into batch S2.

- **Who reads it.** Every route needs `security:view` (the guard). The
  service's `scope()` then refuses an API key, and any technician whatever
  their grant carries. A Platform Admin reads the whole installation, with
  the Server security posture as host details, or names one customer. A
  Business Owner reads only their own customer; another id is a 404. A
  Business User is refused, with or without `security:view`. Host details are
  built only at the installation scope, which only a Platform Admin reaches.
- **Read-only, and never sent.** The reads write only their own audit rows.
  One exception: an exception found past its expiry is ended on the next read
  (`expired`, audited), as Server security closes a lapsed acceptance. The
  service makes no outbound call and emits no webhook, integration or live
  event. The public API has no route for it.
- **Unknown is not pass.** A source that cannot be read is `unknown` with its
  reason. What Rem0te cannot observe (its own database backups, when its
  secrets were changed) is always `unknown`. What does not apply here is
  `not_applicable`. Neither is counted as passing.
- **Masking.** Every observed value and every host finding goes through
  `maskText` before it leaves: e-mail addresses, IPv4 and IPv6 addresses,
  host names, and long hex or base64 values. Secret values are never read
  into the result, only whether `secretProblems` accepts them. An export or
  report names people by masked address only.
- **Exceptions.** Each needs a reason (3–300 characters), an owner (an active
  Platform Admin for the installation, or an owner of the customer) and an
  expiry of 1–365 days. There is no default and no "never". Granting needs
  `security:configure` and names the step-up keys `server.security` (the
  installation) and `security.exception` (a customer). Ending one never asks.
  Migration 0380 holds the closed list of checks, keeps installation-only
  checks off a customer, caps the expiry at 365 days and allows one open
  exception per check and scope. Its trigger refuses any edit but the one
  write of an ending. Privileged-account MFA, the encryption key and secrets,
  and the unsafe switches are never exceptable. An excepted check keeps its
  status and is counted as excepted, never as pass.
- **Audit.** Every view is recorded as `INSTALLATION_HEALTH_VIEWED` (with
  `log`: a failed write does not refuse the read). The export and the
  printable report are `REPORT_EXPORTED`, written with `logOrFail` before they
  leave; their meta is the scope and counts only. Grants and endings are
  `INSTALLATION_HEALTH_EXCEPTION_GRANTED` and `_ENDED`.
- **Cache.** Facts are cached for 60 seconds, keyed by the scope `scope()`
  authorized and filled only after it. At most 256 scopes are kept, and no
  actor is stored. No schedule or job reads or sends it.

The reads declare `@NoStepUp()` and `@NoSignedApproval()` per handler, not on
the class, so no exemption reaches the grant route. Disclosed list changes,
each for this new reader: §116's list of files that may name `security:view`
and §117's list for `security:configure` add
`installation-health.(service|controller).ts`, and the confirm check's
per-file step-up keys add `installation-health.service.ts`
(`security.exception`, `server.security`).

Proof: `unit-installation-health.mjs` (CI) and the installation health part
of `e2e-security-center.mjs` (`run-e2e.sh`). The e2e covers every identity,
two customers and a second tenant, temporary, expired and revoked grants, an
API key, direct URLs, report downloads, export contents, the cache's scope,
exceptions and audit. `e2e-ui.mjs` opens both pages under axe at desktop and
phone widths. **It has run only on scratch databases, never on a live
installation.**


§334 (0.320) is authorization changed during a session
(`sec.session-authz-timing`, the owner's security transparency task of
2026-12-29). Two things are checked: what a session that is already signed in
can still do once access is taken away, and how quickly that takes effect.

- **The console.** Every request reads the person's status, their Platform
  Admin flag and their revocation point from the database. The token names the
  person, not their rights, so capabilities and scope are resolved again on
  every request. `e2e-session-authz-timing.mjs` (`run-e2e.sh`, port 4994)
  makes four changes while the session's own requests run back to back:
  - revoke a technician assignment;
  - narrow a member's capabilities;
  - remove a Platform Admin;
  - suspend a person.

  Each change goes through its route. The test fails if any request that
  started after the change was answered is allowed, and it records the
  timings.
- **Managed Secure Access.** A narrowing awaits each listener, so every live
  grant that exceeds a fresh launch decision is revoked before the narrowing
  is answered. `e2e-msa-policy-narrowing.mjs` now checks this for every path
  except the expiry sweep, and records the timings.
- **What this does not change, and the page says so.** A Legacy RustDesk
  session already open is not ended. `attendedConsent` binds preset
  technicians only. A terminal or file transfer is not ended when its
  technician loses access, though every further call is refused.
  [remote-access-trust.md](remote-access-trust.md) states each of these.
  New roadmap items track the last two gaps.

The proof is the two e2e suites, against a scratch database on a loopback
API. **No real device or RustDesk session was used.**

§335 (0.320) is release assets (`rel.release-assets-evidence`).
`release-assets.yml` has run once for real, for v0.191.2 on 2026-12-11. That
run attached the SBOM and its attestations, then failed: `gh release
download` ran outside the checkout and found no repository. `SHA256SUMS` was
never attached. 0.320 makes these changes:

- It sets `GH_REPO`.
- It attaches `rem0te-<tag>-source.tar.gz`, a `git archive` of the tag, with
  a provenance attestation and an SBOM attestation.
- It refuses to attach `SHA256SUMS` unless the file lists both assets it
  made, and it attests `SHA256SUMS` before attaching it. That attestation
  records digests the workflow saw. It does not claim the workflow built
  them.
- A manual run signs only when dispatched from `main`.

`release-evidence.mjs` writes `signed-targets.sha256` (`<sha256>  <target>`
lines), but only from a signed repository it verified from the pinned root,
and never from a partial one. A target name outside the target charset is
left out. `unit-release-channel.mjs` (CI) tests this. A local run on
2026-12-29 built a disposable repository with test keys and checked it.
[release-verification.md](release-verification.md) lists every distributed
format and how to check each one. **0.320's workflow has not run on a
release yet.**

§336 (0.320) is the source-evidence workflow (`rel.msz-source-evidence`,
`msz-source-evidence.yml`). Its triggers are pushes to `main`, pull
requests, a weekly schedule and manual runs.

- **Permissions.** They are read-only at the top. The evidence job has no
  permissions of its own and checks out without credentials. It keeps its
  artifact for 30 days.
- **Signing.** Only `attest-source` holds `id-token: write`, and it runs only
  on a push to `main`. Before it attests, it checks the checksums and that
  `commit.txt` is the pushed SHA.
- **Verified run.** Run 52568344583 (commit `7b7140b4`) was verified on
  2026-12-29 with `gh attestation verify`: the provenance and the SBOM
  predicate both passed, and a different file was refused.

§337 (0.321) is Security log redaction on the event monitor and the Event
logs tab's fetch (`mon.event-log-redaction-monitor-fetch`), at the owner's
decision of 2026-12-29: 0.316's redaction (§327, `redact.ts`) applies to
event-monitor matches and technician fetches too, on the device and again on
the server. **Technicians now see redacted Security log text** in an event
monitor's samples and alerts and in a fetched Security page: account, domain,
SID, logon id, workstation and address values, e-mail and IPv4 addresses,
credentials, long tokens and user-profile paths are replaced; the event's
shape (which fields, logon type, status codes) is kept. Other logs are
unchanged. **On the device**, the heartbeat defines
`Protect-Rem0teEventText` (`EVENT_REDACT_FUNCTION`, the collection block's
own text of redact.ts's table) before `Get-Rem0teEventLog` and the monitor
block, and both call it only when the log is `Security`: the fetch before its
2,000-character clamp, the monitor before cutting each sample to 300.
**On the server**, whatever an older device sent: `sanitizeEventLogPage`
(endpoint-inventory) redacts a page when the command's own validated
`logName` is `Security`, and `sanitizeReport` (monitoring/engine.ts) redacts
the samples of the keys `ingestReport` names from its own rules as monitors on
the Security log, each before its clamp; the device's word decides neither.
Rows stored before 0.321 (old fetched pages, fingerprints and alert details)
are not rewritten; they age out on their own retention. Proof:
`unit-event-log-redaction-paths.mjs` (CI; with pwsh the fetch and the monitor
block run against a stub `Get-WinEvent` and match `redactSecurityEvent` byte
for byte) and `e2e-event-log-collection.mjs` (`run-e2e.sh`: an unredacted
Security page and monitor report from a device stored redacted, other logs
not). **No real Windows computer has sent a redacted page or sample; every
test is simulated.**

§338 (0.321) is the step-up for event log collection policy changes, at the
owner's decision of 2026-12-29: changing a customer's event-collection policy
requires a fresh sign-in, like other monitoring-scope changes. It is a new
confirm catalog key, `monitoring.eventcollect` (Monitoring & notifications),
**off by default like every monitoring key** (the owner's 0.64 "just on
login"), so it asks only where a Platform Admin turns it to ask, or after the
fail-closed rules of §62. `PUT /event-logs/collection` declares
`@StepUp('monitoring.eventcollect')`, and `EventCollectionService.setPolicy`
calls `assertFresh` with it after scope and the configuration reach, before
the transaction reads or writes anything; a refused change writes no policy
and no audit row. Reading the policy (`GET`) never asks. §62's per-file list
gains `event-log-collection/event-collection.service.ts`:
`monitoring.eventcollect`, disclosed in 0.321's changelog. The console's Save
button says "(re-authenticate)" when the key asks. Proof:
`e2e-event-log-collection.mjs` (`run-e2e.sh`, every key set to ask): the
change without a fresh confirmation is `STEP_UP_REQUIRED` naming the key and
writes nothing, the read is not asked, and the same change after a password
step-up goes through. **From 0.322 the key asks by default on a new
installation** (§340, the owner's decision of 2026-12-30); §338's check now
pins `default: 'ask'`.

§340 (0.322) is four confirmations that ask by default on a new installation,
at the owner's decision of 2026-12-30: revealing a device password
(`credential.reveal`), creating an API key (`apikey.create`), changing a
customer's event-collection policy (`monitoring.eventcollect`, from 0.321) and
activating a temporary technician grant. Activation gets its own key,
`temporary.activate` (Security & access): until 0.322 `temporary.access`
covered both deciding a request and activating it. The owner's decision
names activation only, so `temporary.access` now covers deciding and stays
`off`. A protected-device exception still needs a passkey whatever either
key says. The activate route declares
`@StepUp('fresh.auth.passkey', 'temporary.activate')`, and
`TemporaryAccessService.activate` asserts `temporary.activate`. This narrows
the 0.64 "just on login" rule (§62) for these four keys only.

**Upgrade.** An installation that is upgraded must not change behaviour
silently. A key with no `ConfirmPolicy` row takes its catalog default, so
without help an upgraded server would start asking for the four. Migration
0400 (`0400_confirm_defaults_upgrade`) helps only where the installation
already has users. A fresh database has none when migrations run: the seed
or setup creates the first account afterwards. On such an installation it
gives each key with no row an explicit row holding the value it had before
0.322. That is `off` for the first three. For `temporary.activate` it is what
`temporary.access` said (`ask` unless that row was exactly `off`, as
`review.ts` reads a row), or `off` with no row. A saved row is never changed
(`ON CONFLICT DO NOTHING`). Like 0071's, these inserts are not audited as
`CONFIRM_POLICY_CHANGED`; 0.322's changelog records them as an upgrade note.
A Platform Admin turns any of them to *Ask* under *Settings → Confirm it is
you* (tightening never needs `confirm.relax`).

**Pinned lists changed in this commit, disclosed:** §62's ask-by-default list
grows from five keys to nine, with the off/ask counts. §62's per-file list
moves `security-controls/temporary-access.service.ts` from `temporary.access`
to `temporary.activate`. §338's catalog pattern moves from `default: 'off'`
to `default: 'ask'`. The proofs keep fresh install and upgrade apart.
`apps/api/scripts/unit-confirm-policy.mjs` checks that with no rows the four
ask and a fresh method passes, and that 0400's `off` rows keep them from
asking. `apps/api/scripts/e2e-confirm-policy.mjs` reads the defaults over
HTTP on a database with no rows (a stale API key creation is now
`STEP_UP_REQUIRED`). It then runs 0400's own SQL three times inside one
transaction that is always rolled back. The transaction uses a throwaway
schema holding only `User` and a copy of `ConfirmPolicy`. With no users,
0400 writes no row. With a user and no rows, it writes four `off` rows. With
saved `credential.reveal` and `temporary.access` rows set to `ask`, it keeps
the first and gives activation `ask`. A second run changes nothing.

§341 (0.322) covers two things from the owner's decision of 2026-12-30. The
first is four public commitments, in the approved wording.

- "Rem0te contains no intentional backdoor or hidden administrative access."
- "Rem0te sends no telemetry or usage data to the project."
- "The project does not collect or sell customer data."
- "Fixed vulnerabilities are published as GitHub Security Advisories."

They are in `.github/SECURITY.md` (*Commitments*), word for word and in
bold, and in `docs/security-transparency.md`'s commitments table in quotes.
Each is also a claim in `security/trust-inputs.json`
(`commitment.no-backdoor`, `commitment.no-telemetry`,
`commitment.no-customer-data-sale`, `commitment.security-advisories`). Each
claim's summary quotes its sentence, and its method begins "Owner's policy
statement" or "Owner's process statement". None is `verified`. The
"no telemetry" claim is bound to `scripts/check-outbound.mjs` and
`security/outbound-inventory.json` at a full commit, and its limitations say
it is bounded to the build it covers and that no isolated network
observation was run. The advisories claim stays below `verified` until a
published advisory (`/security/advisories/GHSA-…`) is its evidence. On
2026-12-30 the read-only `gh api repos/agit8or1/rem0te/security-advisories`
returned an empty list.

The second is release preparation that never publishes.
`scripts/release-notes.mjs` builds the notes for a version range from
`CHANGELOG.md`. Security fixes come first, then upgrade notes. Versions above
`--published-through`, and the `[Unreleased]` section, are labelled. It
imports no `child_process` or network module and reads no clock.
`scripts/unit-release-notes.mjs` tests it on a synthetic changelog
(`scripts/fixtures/release-notes-changelog.md`) in CI's check job. No script
or workflow under `scripts/`, `apps/*/scripts/`, `.github/workflows/` or
`deploy/` runs `gh release create`, `edit` or `delete`, or `gh workflow run`.
`docs/release-publishing.md` is a maintainer page (`NOT_IN_APP`) with the
owner's steps: a release comes from `main` after the stack merges,
`release-assets.yml` attaches the source archive, SBOM, attestations and
`SHA256SUMS`, `gh attestation verify` checks the result, and the page covers
the stale drafts. No pinned list of an earlier section changes for §341.

§342 (0.323) is sign-in by username (`sec.username-sign-in`), the owner's
request of 2026-12-30 ("change login to username versus current email, make
it like the other projects"): ClientSt0r's staff sign-in is Django's
username field, and Rem0te's now matches it. **The login DTO's field changed,
and this paragraph discloses it**: `LoginDto` takes `username` (1–254
characters) and still takes `email` as the same field's old name, neither
with `@IsEmail`, one of them required. `AuthService.login` reads the value
through `signInIdentifier` (trimmed, lowercased) and looks it up **as a
username first, then as an email** (`signInAccount`, two unique reads), so
existing accounts, scripts and suites that sign in by email keep working.
**Every protection is the account's, as before**: the lockout is keyed by the
account id (`recordLoginFailure(user.id)`) whichever name was typed, the
rate limit by address (`@RateLimit(10)` on the route), then status, the
password, SSO enforcement, TOTP and the pre-MFA token exactly as before;
passkeys and SSO are untouched. **An unknown username or email** verifies
the typed password against `UNKNOWN_ACCOUNT_HASH` (an argon2id hash, the
API's parameters, of thrown-away random bytes) before the same `Invalid
credentials` a wrong password gets, so the answer and the argon2 work are
the same; before 0.323 an unknown email returned without hashing. Usernames
(`User.username`, migration 0410) are 3–150 of `[a-z0-9@.+_-]`, stored
lowercased, unique, NOT NULL and CHECKed in the database; existing accounts
were given one from their email's local part, deterministically
(collisions numbered in order of creation), and an insert that names none
gets one from the same SQL (`User_username_default`). Password reset stays
by email. Proof: `unit-username.mjs` (CI: the rule, the derivation, the SQL
agreeing with username.ts, the identifier, the guard) and, in `run-e2e.sh`,
`e2e-username-sign-in.mjs` (the seeded administrator is `admin`; sign-in by
username, email and the old field in any case; unknown and wrong answer
byte for byte alike and in comparable time; the lockout across names; TOTP
after a username) and `e2e-username-upgrade.mjs` (0410 on a database at the
release before it: every name equals `assignUsernames` on the same rows,
nothing else changed, twice the same). **No real person has signed in by
username on a real server; every test is simulated.**

§343 (0.323) is changing a username, at the owner's request of 2026-12-30.
**Your own** goes through `PATCH /auth/profile` with your current password
(argon2-verified, like an email change); the same name in other capitals is
no change. **Anyone's**, by a Platform Admin only, through `PATCH
/users/:userId/username`, which declares `@StepUp('permissions.change')` and
asserts it before the service, which asserts Platform Admin before reading
anything. Both check username.ts's rule on the server, refuse a name another
account holds or that is another account's email (`assertUsernameFree`, so
sign-in's username-first lookup can never take someone's email sign-in), let
the unique index refuse the same under a race (`USERNAME_TAKEN`), and audit
`USER_USERNAME_CHANGED` with the old and new names. An email change is
refused when the address is another account's username. Sessions are
untouched (a token names the account by id). **From the server**,
`dist/cli/set-username.js --email <address> --username <name>` is a dry run
without `--yes`, refuses a name outside the rule, a taken name or another
account's email, and writes the name and its audit row
(`actorAgent: set-username`) in one transaction; it sets no password and ends
no session. The seed names a new install's first administrator `admin`
(`SEED_ADMIN_USERNAME` overrides it), only when it creates the account.
`users/users.controller.ts` keeps one key in §62's list,
`permissions.change`. Proof: `e2e-username-sign-in.mjs` (`run-e2e.sh`, every
key set to ask): without the password or with a wrong one refused; taken,
taken in capitals, another's email, outside the rule refused and nothing
written; the admin's change without a fresh confirmation is
`STEP_UP_REQUIRED` naming `permissions.change` and writes nothing, after one
it changes and audits; a confirmed Business User is refused; the CLI's dry
run, refusals and change. **No real account's username has been changed on
a real server; every test is simulated.**

§344 (0.324) is the feature security contract (`sec.feature-security-contract`,
the owner's security directive of 2026-12-30, its development-instructions
section). Every new feature, route, job, agent action, outbound call or
stored secret defines its authorization, input contract, side effects,
failure behaviour, secret handling and tests in its pull request.
[`feature-security-contract.md`](feature-security-contract.md) is the
template, with the approved interfaces, test commands, decision rules and
exception process; `.github/pull_request_template.md` has the *Security
contract* section. Generated code and AI edits get the same controls. The
check: both files exist and carry every heading of the contract;
`CLAUDE.md`, `AGENTS.md`, `CONTRIBUTING.md` and `.github/SECURITY.md` link
the template and the pull request template; the template page is in
`NOT_IN_APP`; and none of those six files names a private path. **It
cannot check that a pull request filled the contract in**; that stays the
reviewer's job.

§345 (0.324) is the release decision record (`sec.release-decision`).
`scripts/release-decision.mjs` writes a JSON decision for one commit: the
allowed actions (tag a release candidate, publish, deploy), the failed
controls, evidence references, an expiry, the exact reason and the next safe
action. It is bound to the repository, the commit and base, the workflow and
run, a policy digest (SHA-256 over the invariants script and page,
`.scan-exceptions.json` and every workflow file), the scanner pins, the
lockfile digests and the artifact digest. Workflow runs count only through
`overlayRun` (§329): same repository and head repository, workflow, an
allowed event, scope and commit; this run's jobs count only from `needs`
inside `ci.yml` on a push to `main`. Missing, skipped, cancelled,
unavailable, pending, stale (over 48 hours), failed or mismatched evidence
never allows anything. `--verify` refuses a record for another commit
(replay), a changed policy or lockfile, a missing or changed artifact, an
expired or an altered record (`decisionSha256` is an integrity digest, not a
signature). It refuses to run in a `pull_request` context and never writes a
tracked file. `unit-release-decision.mjs` (CI's `check` job) tests it on
synthetic fixtures. `ci.yml`'s `release-decision` job runs it **advisory
only**: on a push to `main`, after `check`, `audit` and `installer` whatever
their result, with `continue-on-error`, read-only permissions, no secrets and
no credentials persisted; nothing needs it and no ruleset requires it. The
security scans and source evidence run in other workflows, so that job
reports them missing and denies publishing: the honest answer it can give.
**It had not run on GitHub when 0.324 was written.**

§346 (0.324) is the stack profiles and the control-to-test matrix
(`sec.control-matrix`). `security/stack-profiles.json` maps each stack
(TypeScript, Go, Rust, PowerShell, POSIX sh, Python, SQL migrations,
workflows) to its tools, version pins, rules, file types, commands, CI jobs
and known limits; `security/control-matrix.json` maps each control area to
invariant sections, tests and CI steps, with a status (COMPLETE, PARTIAL,
BLOCKED, NOT APPLICABLE, NOT VERIFIED) and its reason.
`scripts/gen-security-matrix.mjs --check` (CI) fails when a pin is no longer
in the file that fixes it, a job or step is gone, a section or test does not
exist, COMPLETE names a test CI does not run (a test file proves only that a
test exists), or a short status lists no gaps; it writes
[`security-stack-profiles.md`](security-stack-profiles.md),
[`security-control-matrix.md`](security-control-matrix.md) and CSV and JSON
exports. Configured is not passed: results stay in `security-evidence.md`.

§347 (0.324) is the file inventory (`sec.file-inventory`).
`scripts/security-file-inventory.mjs` classifies every tracked file by
`security/file-inventory-rules.json` (first-party code by component, tests
and fixtures, documentation including documentation CI reads, generated files
with their generator, vendored code with its source, binaries and assets,
migrations, installers, workflows, infrastructure, configuration) and records,
per category, how many files a stack profile checks and why the rest are not.
`security/file-inventory.json` holds counts and a SHA-256 of each category's
sorted paths, never the paths. `--check` (CI) fails on a tracked file in no
category, a category with unchecked files and no reason, a generated category
with no generator, and on drift: add, move or remove a file and regenerate
the inventory in the same commit.

§348 (0.325) holds every process start in first-party code to a reviewed
list, the owner's defensive-coding directive of 2026-12-30 (its §13).
**Execution contract.** A site starts a fixed, trusted program by absolute
path (or one resolved from a fixed system directory), passes an argument
array and never a command string, never asks for a shell, gives the child a
controlled environment and working directory, bounds it in time and in
output, and reads its exit status. Sites that run a generated script (the
signed PowerShell and `/bin/sh -s` workers) hold the same contract at the
interpreter, and keep what reaches the script under their own sections.
**The inventory.** In the API, five files, one start each:
`admin/host-security/host-runner.ts` (§84, §175, the host's closed command
list and the helper socket), `common/fixed-exec.ts` (new: `runFixed`),
`network-monitors/probes.ts` (`/usr/bin/ping`, a fixed argument vector),
`public/windows-msi.ts` (§77, two fixed binaries) and
`software/winget-index.service.ts` (sqlite3 over the downloaded index, two
fixed queries). `runFixed` starts only an absolute program on
`FIXED_BINARIES` (`df`, `systemctl`, `hbbs` and `hbbr --version`,
`sqlite3`), refuses anything else and any argument that is not a bounded
string without NUL before a process exists, and runs with `shell: false`,
working directory `/`, the environment `FIXED_EXEC_ENV` (PATH, LANG, LC_ALL;
never the API's own, which carries its database URL and secrets), a timeout
that kills and an output cap; a missing, hung or over-talkative program is a
reason, never an exception. The server status page's `df` and `systemctl`
reads, the `hbbs`/`hbbr --version` reads and the heartbeat's hbbs peer
snapshot used to run by name through PATH, inherit the API's whole
environment and (the version reads) wait with no timeout or cap; they now go
through `runFixed`, and the winget index read uses the absolute tool and the
minimal environment. The web app's runtime starts nothing. In the Go agent and
workers, 25 files that import `os/exec`, each pinned with its count of
`exec.Command`/`exec.CommandContext` and of those with no context: the
detached remote worker (§87), the tray's chat window and tray host, the
script executor (its own timer, job object and output caps), schtasks (its
own 60-second timer), and the interactive bootstrap and installer runs. The
RustDesk identity read in `action_windows.go` and the RustDesk version read
in `platform_windows.go` waited with no bound; both now have a context
timeout. No Go code uses `os.StartProcess` or `syscall.Exec`;
`CreateProcessAsUser` is the tray host's alone and `ShellExecute` only
elevates the installer and opens the tray's validated chat link. The Rust
launcher starts RustDesk only, twice (`--config`, then `--connect`), in
`launch.rs`. From 0.325.1 it checks both values at that boundary: the
peer ID has the server's launch-ID shape and the config is one inert token
starting with a letter, so neither can be read as an option. Two semgrep exceptions for the moved API sites became one for
`common/fixed-exec.ts` in `.scan-exceptions.json`. **Changed in this
release, disclosed in 0.325.0's changelog:** the hbbs-snapshot check (one
sqlite3 call in `enrollment.service.ts`) now counts the one
`runFixed(SQLITE3_PATH, …)` call, and the winget index check requires the
absolute tool, the minimal environment and the killing timeout; both are
stricter than before. Proof: `unit-defensive-contracts.mjs` (CI): programs
by name, outside the list or with a NUL refused before a process starts;
shell syntax in an argument reaches the program as literal text; a non-zero
exit is a status; over-long output and a program that does not finish are
stopped. The Go timeouts are compiled for Windows (`go vet`) but have not
run on a real Windows computer.
Changed in 0.325.9: `applocker_windows.go`'s reviewed count is three, after
the owner's cs-r24 change that runs its three literal `powershell.exe`
commands each with a context.

§349 (0.325) is an API key's rights ending at once, the owner's
defensive-coding directive of 2026-12-30 (its §17). A key is its own machine
principal (§152): its rights are its scopes, and only while the person who
made it is still an active owner of the key's business (or a Platform Admin).
Owner is the highest business role, so this is the intersection of the
key's scopes and the creator's current rights. `ApikeysService.resolveBearer`
reads all of it from the database on every request, with no cache. It
refuses a revoked key, an expired key, a key whose business is inactive or
archived, a key whose platform container is disabled, and a key whose
creator is no longer active or no longer an owner, in that order. **Fixed in
0.325.2:** the disabled-container check was missing. A key kept working in a
disabled container while its business row stayed active, although that
container's people were already refused at sign-in and on every request
(`jwt.strategy`). Proof: `unit-defensive-contracts.mjs` (CI) runs
`resolveBearer` against a database double, with one case for each refusal.
From 0.325.6, `e2e-authz-matrix.mjs` (`run-e2e.sh`) is the authorization
regression library the directive's §27 asks for. It checks seven identities
(anonymous, an end user, a technician, a business owner, a Platform Admin,
an API key and a temporary grant) against their own and another business's
device. For every refused write (access mode, a tag, an action request,
cancelling another business's queued action), it proves the device row, the
tags and the action queue are unchanged. Each of these refuses the next
request: an API key's creator demoted, the key revoked, expired, or its
container disabled; a technician's capabilities removed; a sign-out; a
temporary grant's window closed. It also checks the safe-error cases of
§350 and §351 through the API.

§350 (0.325) is strict input on the list routes and the routes that took an
inline body type, the owner's defensive-coding directive of 2026-12-30 (its
§15). **Query values.** `common/query-params.ts` reads a page, a limit, a
bounded number, a date, an enum value or a bounded text value as exactly the
shape the route documents. A repeated key, a value that is not a whole
number, a page or limit below 1, an unreadable date and a value outside the
enum are refused with `400 BAD_QUERY`, and the message names the parameter.
A limit above the route's page size is still brought down to it, as
documented. The device list, notes, sessions and their statistics, the audit
log, Quick Connect history and the public computers list used `parseInt` or
`new Date` on the raw value, or cast the status. A malformed value then
reached the database as NaN, a negative offset, an Invalid Date or an
unknown enum value. The result was a 500, a reversed page or, for notes, a
page with no ceiling at all. **Bodies.** The device access mode, the device
password and the TRMM link took an inline type, which the ValidationPipe
does not check, so any JSON value reached the service. Each now takes a DTO
(`SetAccessModeDto`, `SetPasswordDto`, `TrmmLinkDto`). The device create,
update, tag and grant DTOs bound every text field. The TRMM resolve query
reads each value once, bounded. Still open, as a roadmap item: the global
ValidationPipe's implicit conversion turns a number or an object sent for a
string field into text before `@IsString()` sees it (`sec.implicit-string-conversion`).
Proof: `unit-defensive-contracts.mjs` (CI) runs the helpers, and runs the
real ValidationPipe with main.ts's options over the new DTOs.

§351 (0.325) covers what leaves the API through its errors and logs, the
owner's defensive-coding directive of 2026-12-30 (its §20). **Errors.** A
5xx log line, and the `path` of every error body, carries the request path
with its query string removed (`loggablePath`), bounded and with control
characters escaped. Install, enrolment, invite and MDM callback links carry
their token in the query string, and until 0.325.4 any 5xx on them wrote it
to the log, and every error body echoed it. Before that, only the search
route's query string was kept out of the log (0.33). That check now covers
every route. From 0.325.6 the router's own 404 message, which repeated the
URL, carries the path without its query string too. **Logs.** Both entry points log through `SafeConsoleLogger`
(`common/safe-logger.ts`), which writes each message as one line: CR, LF,
other control characters and the Unicode line separators become `\xNN`.
The log is plain text and often carries text a device or a peer supplied, so
a newline in that text could start a line that read like the API's own. A
stack trace is passed separately and keeps its lines. Proof:
`unit-defensive-contracts.mjs` (CI).

**Files (0.325.5, its §16 and §18).** The RustDesk client the server caches
and hands out (`cachedWindowsClient`) is now downloaded within limits. The
deadline is 10 minutes, each socket must make progress every 60 seconds,
and the size cap is 256 MB. The download goes to an exclusive temporary file
of its own at 0600, which becomes 0644 only after the digest check, before
the rename. A redirect is followed only to GitHub's download hosts over
https (`clientDownloadNext`), with no credentials and no other port. Until
0.325.5 it followed any `Location`, and it had no timeout and no size cap.
Two requests for one version shared one temporary file. A stream error was
unhandled. With no published digest the file is still cached unverified, as
§179 says, and the scripts' Authenticode check is what stands. The branding
logo upload is held in memory and judged by its bytes (`sniff`, as chat
attachments are). It is named by what it is, then written exclusively and
renamed into place. It used to be streamed to the served directory under the
extension of the type the browser claimed. Proof: `unit-defensive-contracts.mjs`
(CI) covers the redirect rule, the bounds and the sniff. The logo route has
no behavioural test of its own (Platform Admin only).

§352 (0.326) is out-of-support Windows across the fleet, the owner's
request of 2027-01-01 ("add the out-of-support warning"). §233 showed it
only on a computer's own Patches and Diagnostics tabs and in a patch
policy's "nothing to install" sentence, so three of four production
computers ran Windows with no security updates and nothing fleet-wide or
notifying said so. **Unknown is never ended.** The device list's badge and
`osSupport=ended|ending` filter, the dashboard's one-line count and the
device header's chip all come from `fleetOsSupport`
(`patching/os-support-fleet.ts`), which is osSupport() renamed: a build the
table does not know, no caption or build, a table older than a year and a
device that is not Windows never count. The filter's SQL
(`patching/os-support-sql.ts`) matches a computer's trimmed build and its
caption's channel against (build, channel) pairs that osSupport() itself
puts in that state now (`supportPairs`), bound as two arrays, so the list
and the count cannot disagree with the Patches tab. The filter is a closed
value (400 otherwise), may be stored in a saved view and is refused in a rule
group by name (`RULE_REFUSED`): a warning to act on never chooses what is
managed. **Notified once.** WINDOWS_SUPPORT is a monitor kind (migration
0420), opt-in like WARRANTY_EXPIRING: no code or migration creates one and
it is not in RECOMMENDED. On the inventory cadence it raises one alert per
computer for one cause: `ended`, `behind` (below) or `ending`, in that order.
Titles carry dates, never a day count. The sweep leaves an open alert alone
while its cause and title are the same. A changed cause (ending to ended)
resolves it and raises the new one, which is notified once. Unknown clears.
Every ended text says Extended Security Updates cannot be seen from here and
gives the fix. **A missed monthly update** (`behind`, and the Patch status
card's Monthly updates row) comes only from the Security Update Guide months
the msrc feed already stores (`VulnMsrcFix`, `VulnMsrcDoc`; §135) and the
revision the agent reports: a fix for the computer's build and family
released more than 45 days ago (30 to 180 on the monitor) above its revision.
The feed off or not fresh, an agent before 0.143, no revision, an inventory
older than 36 hours or a build no stored month covers is unknown with its
reason, never current. `patchPosture.history` is never read. The revision's
own history is not stored, so nothing claims how long it stood still. §288's
pinned count of monitor kinds is 21 from here, with WINDOWS_SUPPORT's
evidence entry. Proof: `unit-os-support-fleet.mjs` (CI) and
`e2e-os-support.mjs` (run-e2e.sh) on a scratch database.

CI runs it on every push and pull request, alongside `check-versions.mjs`.
