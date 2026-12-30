# Automation schedules

From 0.58 an approved library script or a software catalog package can run **on a schedule**: every few hours,
daily, weekly, or monthly, on named devices or on a device group. The schedule is an **automation policy**.
Two people approve it once, with passkeys, on the [approval signer](approved-actions.md). After that the signer
signs each run under it and checks every run against what was approved: the same task, the same devices, inside
the schedule's window, one run at a time. Nothing in the portal can approve a schedule or run anything itself.

A single run at a chosen time doesn't need a schedule. The script **Run** panel, a device's **Software** tab and a
software deployment's rings all offer **Schedule** for one start time, up to 14 days ahead. That time becomes the
signed plan's `notBefore` (see [Tasks](#one-time-scheduling) below).

Everything here has been tested against a simulated agent (the agent's real verifier and executor, running
PowerShell 7 and a simulated winget on Linux). **None of it has run on a real Windows computer yet.**

### Linux scripts (0.315.2)

At the owner's decision of 2026-12-28 (`sc.linux-automation`, §326) a schedule may run an approved POSIX sh
version (no parameters) on **one** Linux device whose management worker reports `linux.script.run@1`. Each run is
a `linux.script.run` plan signed under the schedule and verified by the worker, as a run on request is. It always
needs two approvers, also in direct mode. Simulated only.

## What a schedule names

| Part | What it is |
|---|---|
| Task | One approved library script version, by its exact SHA-256, with typed arguments and a timeout. Or one software catalog entry at its current revision, to install or uninstall. |
| Where | Up to 25 named devices, each bound to its enrolled identity (RustDesk ID and enrolment digest: the device-secret hash, carried across a secret rotation by a 0.215+ signed agent, §210). Or a device group with a cap of at most 25 devices per run. |
| When | **Every N hours** (1, 2, 3, 4, 6, 8 or 12), at a minute past, open for 15 minutes up to the gap between runs, counted from local midnight in a time zone. Or a **daily, weekly or monthly window**, the same shapes as a patch policy's maintenance window. For daily, tick every day. |
| If offline | *Run it when it comes online* while the window is open. Or *skip it*: only devices online at the start are named, and the plan expires after 15 minutes. Or *run it for up to N hours* (1–24) from the start of the window, even after the window closes. |
| Plans per window | 1 to 3. Runs never overlap: a new plan is not signed while an earlier plan of the schedule is still open. A later plan in the same window names only devices no earlier plan named. More than one only helps when a plan closes before the window does. |
| Expires | After 90 days by default (0.188), or fewer if you choose; reminders go out 14, 3 and 1 days before. *Never expires* is an exception, never ticked by default: it asks you to confirm it is you, is audited and is reviewed every 90 days. A schedule that never expired before 0.188 is kept and flagged for review. |

The offline rule is not a portal setting. It becomes each run's **signed expiry** (`notAfter`), and the signer
refuses a plan that lasts longer than the rule allows. A device that checks in late has the plan refused by its
own agent. No plan is ever valid for more than 24 hours or, for a schedule made before 0.63, past its expiry.
A schedule's document carries either its `expiresAt` or a signed `expiry: "never"`, never both; see
[Staged patching → Policy expiry and the never-expires exception](staged-patching.md#policy-expiry-and-the-never-expires-exception-0188).

## How it runs

1. **Propose.** *Automation → Schedules → New schedule.* The portal checks everything as you, now. You must be
   able to run the script, or request the package, on every device (or on every current member of the group).
   It then sends the document to the signer. This step asks you to confirm it is you (*Settings → Confirm it is
   you*, key `automation.policy`).
2. **Approve on the signer.** The signer checks the document against its own rules, for example that the script is
   ACTIVE on *its* allowlist and the package has not been revoked there. Two approvers then approve it on the
   signer's own page with passkeys.
   - The author cannot approve.
   - Nor can anyone who wrote or edited the script, the same rule as a single run.
   - The page shows the script itself with its hash, or the package, version and installer hash. It also shows the
     devices, the schedule in words, the offline rule, and that the approvers are not asked again for each run.
3. **Each window.** The portal's sweep (`AUTOMATION_SWEEP`, every 60 s) finds the window that is open now, then
   checks, in order:
   - no earlier plan is still open;
   - containment doesn't pause actions for the customer;
   - the author is still active;
   - the script is still on the allowlist, or the catalog entry is unarchived and unchanged.

   It works out which devices are ready, leaving out any that cannot run it and saying why. Then it asks the
   signer for one plan, on the author's behalf, through the ordinary action path.
4. **The signer signs or refuses.** It runs its ordinary admission: the script allowlist, software revocation,
   pauses. Then it checks the plan against the approved policy, signs it, and records it in the policy's ledger.
   The agent verifies it exactly as it verifies any other signed plan.

If something stops a window, the history shows why: a refusal, containment, a revoked script, or no device ready.
The sweep tries again in that window only after ten minutes.

## Device groups

A group's members are worked out at **every run**, as the author would see them then, through the same rules a
device-group policy uses. A device added to the group later is picked up, and one removed is not.

**The approval signer cannot see the group.** For a group schedule it holds each run to the schedule's customer and
cap only. The approval page says so in those words. If that is not enough for a customer, name the devices.

## Direct mode

In [direct mode](approved-actions.md), which only the signer's operator can turn on for a customer, a schedule is
ACTIVE as soon as you create it, with no approvers. Creating it therefore also asks you to confirm it is you under
`actions.direct`. Its runs are signed with `approval: "direct"`. A direct schedule stops counting the moment its
customer leaves direct mode: the signer then refuses its runs (`policy_not_approved`).

## Finding and reviewing schedules (0.95)

The list has a search box (name, task, devices, customer) and filters by
state (active, paused, pending approval, or rejected / revoked / expired)
and by task (scripts or software). They only narrow what the list already
loaded.

Before *Propose the schedule* (or *Create policy* in direct mode), the form
shows a review: what it runs, where (named devices, or a group worked out at
every run with its cap), when and in which time zone (the preview above it
comes from the signer's own occurrence functions), what happens to an
offline device, who must approve it, and how to stop it. The review is text
only: the button, and what it needs before it is enabled, are unchanged.

![A new schedule for "Clear stuck print queue" on three named devices, with the review above Propose the schedule](screenshots/guide/schedule-review.png)

1. **Before you propose it**: what runs, where, when and in which time zone,
   what happens to an offline device, who must approve, and how to stop it.

The same release adds search to the software catalog and the script
library. A catalog entry's *Details* say what it pins, what a device needs
and how success is detected. A deployment explains each device's failure
from the reason its agent reported, with what to do
([Software deployment](software-deployment.md#refusals-and-results)). A
script version shows its steps (written, reviewed, on the signer's
allowlist, run) and how it runs ([Script library](script-library.md)).
Categories are not shown: neither the catalog nor the winget index carries
one, and Rem0te does not invent them.

## Pause, resume, revoke, revise

- **Pause** stops it at once. Runs not yet handed to a device are canceled, and nothing is asked for until it is
  resumed. Pausing never asks you to confirm it is you, because it only stops things.
- **Resume** asks you to confirm it is you (`automation.policy`).
- **Revoke** is one-way, and also asks you to confirm it is you. The portal stops at once and tells the signer, which
  writes a write-once revocation file. The portal keeps telling the signer until it confirms. The signer operator
  can also revoke a schedule on the signer host: `automation revoke --id <id> --reason "…"`.
- **Revise** makes a new schedule that replaces this one once the new one is ACTIVE. Changing what runs, where or
  when, including widening the devices, is always a revision, approved again from the start. Until then the old
  one keeps running.

Each of these is audited: `AUTOMATION_POLICY_CREATED`, `_PAUSED`, `_RESUMED`, `_REVOKED` and `_SUPERSEDED`, plus
`AUTOMATION_RUN_PROPOSED` / `_REFUSED`. Each run's job is audited as any action is (`ACTION_REQUESTED` carries
`automation: true`).

These stop every later run without touching the schedule:

- revoking the script on the allowlist;
- archiving the catalog entry (which revokes it on the signer);
- an `actions` containment pause, in the portal or on the signer.

## History

A schedule's page shows each window, its plans, and how each device did. It also shows the last and next runs,
the next five windows, the success and failure counts across every run, the approvals, how many plans the signer
has signed under it, and what the signer refused. Each run is also on the device's Actions history and in
*Automation → Tasks*.

## One-time scheduling

The script **Run** panel and a device's **Software** tab (install or uninstall of a catalog entry) offer *Run now*
or *Schedule*, the same picker as an update install or a restart. The date and time are a wall-clock time in a named
zone, up to 14 days ahead. They become the signed plan's `notBefore`, and the window starts there. Nothing is handed
to a device before then. Until it starts, the run can be canceled from *Automation → Tasks*. A deployment ring
takes a time too (*Schedule* on the ring).

## What the agent sees

Nothing new. A run is an ordinary `windows.script.run@1` or `windows.software.install@1` / `uninstall@1` plan
carrying the policy's name and digest in its display block, signed with the policy's approvers. **The agent needs no
change, and no agent release is needed.** The signer does change: it has a new document type, its own routes and
checks, and an `automation` CLI. It must be reinstalled from 0.58 (`apps/api/scripts/build-approval-signer.mjs`)
before schedules can be made. Until then the portal says *the approval signer is older than 0.58*.

## Refusals

| Code | Where | Meaning |
|---|---|---|
| `STEP_UP_REQUIRED` | portal | Create, resume and revoke ask you to confirm it is you. |
| `PARAMS_NOT_ALLOWED` | portal | The arguments don't match the script's declarations. |
| `SCRIPT_NOT_ALLOWLISTED` / `ENTRY_ARCHIVED` | portal | The task can't be scheduled. |
| `GROUP_NOT_REACHABLE` | portal | The group holds a device you can't act on. |
| `SIGNER_TOO_OLD` | portal | The signer answering is older than 0.58. |
| `script_not_allowlisted`, `script_revoked`, `software_revoked` | signer | Refused at admission and at every run. |
| `requester_cannot_approve`, `contributor_cannot_approve` | signer | The author, or a script's contributor, tried to approve. |
| `policy_not_active`, `policy_revoked`, `policy_expired`, `policy_not_approved`, `expiry_unknown` | signer | Nothing is signed. |
| `computer_not_in_policy`, `too_many_targets` | signer | A device not named (or re-enrolled since), another customer's, or over a group's cap. |
| `outside_schedule`, `offline_rule_mismatch` | signer | The plan starts outside the window, or lasts longer than the offline rule. |
| `previous_run_open`, `occurrence_run_limit`, `already_ran_this_occurrence` | signer | No overlap, the per-window limit, one plan per device per window. |

## Settings for test stacks

`AUTOMATION_SWEEP=off` stops the sweep. Nothing is proposed and the pages say so. `scripts/run-e2e.sh` exports it,
and the browser suite sets it. `AUTOMATION_SWEEP_SECONDS` changes the interval, with a floor of 2 seconds.

## What has been proven, and what hasn't

- `apps/api/scripts/unit-automation-schedule.mjs` covers:
  - the recurrence, including a skipped DST hour;
  - the offline rule as the expiry;
  - the document and its quorum;
  - every refusal of the signer's plan check;
  - the signer in-process: approval, occurrence plans, overlap, revocation, pause, direct mode, the CLI.
- `apps/api/scripts/e2e-automation-schedule.mjs` drives the real portal, the real signer and the agent's verifier and
  executor through a script schedule and two software schedules, one in direct mode on a device group. It covers:
  - approval, signing, running and reporting;
  - pause and resume;
  - a revoked script and an archived package stopping the next window;
  - a containment pause;
  - revocation;
  - isolation between customers.
- Not proven: anything on real Windows, or a schedule over days of real time. The e2e moves a window's portal records
  back an hour to stand in for "the next window".
