# Remote access: attended, unattended, and what changes mid-session

This page is for evaluators and administrators. It describes who can reach a
computer, when the person at that computer is asked or shown anything, what
happens when someone's access changes during a session, and what each server
can see.

**In short.** A technician's console session is authorized again on every
request, so access that is taken away stops the next request. That is
measured, not assumed (see [Measured](#measured-authorization-changed-during-a-session)).
A RustDesk session that is already open is a different matter. On a
standard (Legacy) computer, Rem0te cannot end that session, and the person
at the computer is **not** asked: the installer sets RustDesk to accept a
permanent password. Asking the person, and ending the session from the
server, happen only on a computer verified for Managed Secure Access, with
`MSA_GRANTS=on`, which is off by default. The background terminal and file
transfer run as SYSTEM, are for Platform Admins only, and show nothing on the
device's screen.

| | |
|---|---|
| Applies to | Server, Windows signed agent, Linux and macOS installers, RustDesk as configured by Rem0te |
| Reviewed revision | [`0c0c9af5`](https://github.com/agit8or1/rem0te/tree/0c0c9af58e09d4badd20d9d0283ae54d44eab15b) (0.317.2, **unreleased**). The latest release in production is v0.233.8 ([`edd87690`](https://github.com/agit8or1/rem0te/tree/edd87690cdd6c11f9c04415d069af3651b1df19d)) |
| Method | Source review of the revision above. Automated tests are named in each row. Each measured claim gives its date and the database the measurement ran against |
| Not verified here | RustDesk's own behaviour and cryptography: RustDesk is not part of this repository. Any real device. A production server's settings: their state is unknown because they were not observed |
| Review date / owner | 2026-12-29 UTC; repository owner |
| Retest when | Any change to `security-controls/`, `msa/`, `remote-ops/`, `quick-connect/`, `actions/actions.service.ts`, `auth/strategies/`, the installers' RustDesk options, or the RustDesk version |

Links point at the reviewed revision: `src/` means
`https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/`.

## Channels at a glance

| Channel | Who may start it | Asked on the device? | Shown on the device? | Ended from the server? | Limits |
|---|---|---|---|---|---|
| **Connect on a standard (Legacy) computer**: the Connect script, the launcher or a `rustdesk://` link | A member with *Remote connect*, a Business Owner, a pre-0.23 custom assignment or a Platform Admin is handed the permanent password, if the business's password fallback allows it. A preset technician (L1–L3) never is | **No.** The installer writes `verification-method = use-permanent-password` ([Windows](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/public/windows-script.ts#L1311), [Linux](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/public/posix-installers.ts#L332), [macOS](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/public/posix-installers.ts#L655)) | RustDesk's own connection window. Whether it is always visible is RustDesk's behaviour and is not verified here | **No.** Only "Unlock remote desktop", an approved action, ends every session by restarting RustDesk | `maxSessionMinutes` is calculated but **not enforced** on Legacy computers |
| **Managed Secure Access (MSA)** session | As above, through a signed one-time grant | **Only for preset technicians**, and only when the access policy says `attendedConsent: required` ([connect-terms.ts L66](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/msa/connect-terms.ts#L55-L71)). Members and Platform Admins are not asked | RustDesk's window | **Yes.** A signed revocation, applied at the agent's next poll | Session and idle limits are enforced by the agent. Off unless `MSA_GRANTS=on` ([flag](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/msa/msa-grants-flag.ts#L12-L14)); Windows signed agent only; lab-tested only |
| **Quick Connect** (a computer Rem0te does not manage) | A person with *Quick Connect*, where the platform and the business allow it. Presets can never grant it | The person gives the ID and password, or accepts on screen. That depends on the stock RustDesk client's settings, which Rem0te does not set | RustDesk's window | No: *End* only records the end | None from Rem0te |
| **Background terminal** | Platform Admin only, with a reason and a fresh sign-in (`terminal.open`, asks by default) | **No** | **No** ([remote-terminal.md](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/docs/remote-terminal.md)) | **Yes**: by the technician, a Platform Admin, a Business Owner or a member with *Edit devices*, and by a `remote` containment pause | 15 minutes idle, 60 minutes in all ([limits.ts](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/remote-ops/limits.ts#L11-L13)) |
| **Background file transfer** | Platform Admin only, with a reason. The fresh sign-in (`files.transfer`) is **off by default** ([confirm-catalog.ts](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/security-controls/confirm-catalog.ts#L191-L196)) | **No** | **No** | **Yes**, as for the terminal | 60 minutes; 100 MB by default |
| **Clipboard and file transfer inside RustDesk** | Whoever holds the session | Legacy: allowed by the installer. MSA: per grant | — | Only with the session | — |
| **Session recording** | Off by default ([service L96-L97](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/session-recordings/session-recordings.service.ts#L96-L97)). A business opts in | — | **Yes**: the tray records only while its notice is on screen | — | Records RustDesk sessions only. The terminal and file transfer are not recorded |
| **Scripts and catalog actions** | Through a signed plan. Approvers on the approval signer, or the signer's *direct* mode for one operator | **No** | A tray notice for patch and restart deferrals only | Cancelled before delivery; the agent refuses a plan outside its window | Window of at most 24 h, checked by the agent's clock |

## When access needs no one at the computer

Access without the user's interaction is possible in exactly these cases:

1. **Any Legacy computer, by anyone holding its permanent password.** The
   server hands the password to members with *Remote connect*, Business Owners,
   pre-0.23 custom assignments and Platform Admins. This happens when the
   business's remote-access fallback is `allowed`
   ([access-policy.service.ts](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/security-controls/access-policy.service.ts#L169-L180)).
   Whoever was shown a password keeps it until the device confirms a rotation.
   Losing access stages that rotation (§201).
2. **An MSA session by a member or a Platform Admin.** Their grant carries
   `consent: not_required`.
3. **The background terminal and file transfer**, by a Platform Admin.
4. **Signed actions and scripts**, once approved, or immediately in the
   signer's direct mode.

Who allows it: the business's password fallback setting (Business Owner), the
platform access policy and the presets (Platform Admin), each person's
capabilities (Business Owner or Platform Admin), and the signer's approval
mode (the signer's operator). The `unattendedAccess` setting refuses only a
launch explicitly asked for as `unattended`. With the setting on `request`,
that launch is handled exactly like control.

## What each server can observe

This table records data flows. It makes no claim about encryption.

| Party | Can see | Cannot see (by code path) |
|---|---|---|
| Rem0te API and its database | Who started what, when, where and why (audit). Legacy permanent passwords, stored encrypted under the server's `ENCRYPTION_KEY`, so the server can decrypt them. MSA one-time passwords and the MSA grant-signing key. Terminal input and output, and file-transfer contents, **in plain form while they pass through**: deleted once delivered, files after at most 15 minutes. Opt-in terminal transcripts (30 days by default). Recorded frames, if recording is on: encrypted at rest under a server-held key, so the server can decrypt them. Script output (90 days) | No code path in this repository carries a RustDesk session's screen, keystrokes or clipboard to the API |
| hbbs (rendezvous) and hbbr (relay), on this host | Which peers connect, when, and from which addresses. Relay traffic when a direct connection fails. They can drop or misroute connections | Whether session content is readable to them depends on RustDesk's encryption. RustDesk documents end-to-end encryption between peers. This repository does not contain or review it, so it is **unknown here** |
| A network path between the peers | Traffic metadata | As above |

Direct versus relay: RustDesk tries a direct connection first. Rem0te does not
force relay-only. [rustdesk-security.md](rustdesk-security.md) says how.

## When authorization changes mid-session

| Session | What happens | Enforced where | Evidence |
|---|---|---|---|
| Console (browser) session | Every request reads the person's status, Platform Admin flag and revocation point from the database. Capabilities and scope are resolved again on each request. The very next request is refused, with 403 or 404 while the person still has another way in, and 401 once nothing is left. Suspension also ends every session the person has (401) | [jwt.strategy.ts L90-L130](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/auth/strategies/jwt.strategy.ts#L90-L130) | `e2e-session-authz-timing.mjs` (new, measured below) |
| MSA session | The policy paths that narrow access emit `SessionTermsNarrowedEvent`, and the listener is awaited. Loss of access emits `AccessRevokedEvent`. MSA re-runs the launch decision for each live grant in scope and revokes the ones that exceed it, before the change is answered. An expiring temporary grant is caught by a sweep, once a minute. The session ends when the agent next polls | [session-narrowing.ts](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/security-controls/session-narrowing.ts#L47-L65), [msa-sessions.service.ts L94-L160](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/msa/msa-sessions.service.ts#L94-L160) | `unit-msa-live-terms.mjs` (CI); `e2e-msa-policy-narrowing.mjs`, now timed; `e2e-msa-revocation.mjs` |
| Legacy RustDesk session | **Nothing ends it.** New launches are refused at once, and a password rotation is staged | — | [rustdesk-security.md](rustdesk-security.md) threat model |
| Background terminal or file transfer | Every read, write and keep-alive re-checks scope and capability, so the person who lost access can do nothing more. **The shell or transfer itself is not ended by the loss**: it ends at its idle or hard limit, or when someone ends it | [terminal.service.ts L329-L338](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/remote-ops/terminal.service.ts#L329-L338) | `e2e-terminal.mjs` (revoke, pause, limits). Ending on loss: roadmap `sec.remote-ops-end-on-access-loss` |

### Measured: authorization changed during a session

Run on 2026-12-29 (UTC) by `apps/api/scripts/e2e-session-authz-timing.mjs`
against a loopback test API and a scratch database. While a second
person made each change through its own route, the test sent the session's
own requests back to back. The claim tested is ordering: no request that
started after the change was answered was allowed. The numbers below are from
one machine and are not a guarantee.

Console sessions, measured on scratch database `r24s3_scratch_2`. The suite
passed 30 of 30 checks. Every change was answered with 200.

| Change (route) | Change answered in | Requests allowed after the answer | First refusal | It came after the answer by |
|---|---|---|---|---|
| Technician assignment revoked | 91 ms | 0 | 401: no path into the business is left, so the request resolves to no one | 22 ms |
| Member's capabilities narrowed | 46 ms | 0 | 403 | 19 ms |
| Platform Admin removed (person has no business) | 48 ms | 0 | 401 | 17 ms |
| Account suspended | 42 ms | 0 | 401: every session ended | 9 ms |

Managed Secure Access, measured by `e2e-msa-policy-narrowing.mjs` on scratch
database `r24s3_scratch_1`. The suite passed 164 of 164 checks, with
`MSA_GRANTS=on` and a simulated polling agent:

- **Narrowings answered by a route.** There were 11 grants across 7
  triggers. Every one was already `revoked` when the narrowing's answer
  arrived. Each was revoked 44–76 ms after the request was sent. The answers
  took 86–305 ms.
- **The next poll.** The simulated agent's next poll received a signed
  revocation. The test sent that poll as soon as its checks were done, so how
  long a real device takes depends on the agent's polling interval.
- **A temporary grant that lapses.** No route call is involved. The sweep,
  which runs once a minute, revoked the grant 41 s after the expiry was
  written.

Run on the same day with the same build and simulators:
`e2e-msa-revocation.mjs` passed 267 of 267, `e2e-approved-action.mjs` 123 of
123 (it includes the requester who loses access) and `e2e-terminal.mjs` 87 of
87.

## Queued and scheduled work

A signed plan reaches a device only through
[`forHeartbeat`](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/actions/actions.service.ts#L1037-L1095).
At its first delivery to each device,
[`dispatchBlock`](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/actions/actions.service.ts#L1173-L1198)
authorizes it again. A plan that fails that check is cancelled for the device
and audited as `ACTION_DISPATCH_BLOCKED`, with its reason. The check covers:

- **Approval:** nothing is delivered while the plan is `AWAITING_APPROVAL`.
- **Requester re-authorized at execution:** `requester_no_longer_authorized`,
  `requester_paused` or `requester_lost_capability`.
- **Target scoping:** the computer is still in the plan, in the same
  business, not archived, and has the same device identity and class.
- **Scheduled actions:** the patch, automation, remediation or third-party
  policy that produced the plan must still be in force.
- **Offline computers:** a plan waits, and is cancelled as `window_closed`
  if its window ends first.
- **Containment pauses and blackouts:** delivery is held.
- **Cancellation:** the requester, a Business Owner or a Platform Admin can
  cancel a plan before delivery.

A plan already delivered is not re-checked by the server. The agent then
refuses it if it is outside its window, replayed, or revoked by the signer's
signed revocation statement. Each step writes an audit row
(`ACTION_REQUESTED`, `ACTION_DISPATCHED`, `ACTION_DISPATCH_BLOCKED`,
`ACTION_RESULT`). Evidence: `e2e-approved-action.mjs` (a requester who loses
their assignment: never delivered, audited), `e2e-maintenance-actions.mjs`,
`e2e-r05-races.mjs`, and `e2e-script-run.mjs` (it needs the simulators).

## Attribution, audit and retention

Every channel above writes `ActivityLog` rows naming the person, the computer,
the business, the reason where one is required, and the outcome. The rows hold
no terminal input or output and no file contents
([terminal.service.ts L40-L56](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/remote-ops/terminal.service.ts#L40-L56)).
`ActivityLog` is hash-chained and never swept by retention
([retention-policy.ts L317](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/retention/retention-policy.ts#L317)).
Session-event metadata is cleared after the configured window, 400 days by
default ([data-retention.md](data-retention.md)). A Legacy session's start
and end come from the agent's count of RustDesk connections or from the
technician's own report. Neither is proof of what happened in the session.

## Known limits (tracked)

- A Legacy session cannot be ended or time-limited from the server. Use MSA where this matters.
- `attendedConsent` binds preset technicians only.
- The terminal and file transfer have no device indicator, and are not ended when their technician loses access (`sec.remote-ops-end-on-access-loss`).
- A device-side signed stop for the terminal and file transfer does not exist yet (`agent.signed-pause-remote`). Containment for them is the server's `remote` pause.
- Nothing here has run against a real device in this review.
