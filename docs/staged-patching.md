# Staged patching

rem0te 0.27 can install **Windows updates** on customer devices in stages. 0.32 adds
[installing from one device's Patches tab](#installing-from-one-devices-patches-tab) and
[patch policies](#patch-policies), which are approved once and then run inside a maintenance window. 0.34 adds a
[restart rule](#restarting-after-updates): restart, if Windows requires it, inside the plan's window. For production
setup, see [Patching setup](patching-setup.md).

**From 0.62 a rollout installs [all at once](#all-at-once-062) by default:** you tick the devices and every one of
them installs together in the window, with no canary and nothing waiting for anything else. **Test on one device
first** is an option, off by default, and gives the staged behaviour this page describes below: a **canary** device
goes first, then one or more **rings**. Each ring is a single signed plan that two people on the approval roster
authorize with a passkey (in direct mode it is signed at once). The next ring can't be requested until the canary
reports that the updates took effect.

The plan is approved, delivered and executed exactly like the [approved Print Spooler action](approved-actions.md):
the same approval signer, roster, signature and agent checks. This page covers only what is different for updates.

> **Warning.** An installed update may not stay installable *out*. Some can't be uninstalled. From 0.252 one installed
> update can be uninstalled from the device's Patches tab where Windows allows it, as its own approved action
> ([Approved actions → Uninstalling an installed update](approved-actions.md#uninstalling-an-installed-update-0252)). By default rem0te never restarts a device, so an update that needs a restart is reported as
> **restart required** until someone restarts it. With the 0.34 rule *restart if required, inside the window*, the
> device restarts itself after a fixed warning, unless a technician is connected through RustDesk or the window
> would close first. From 0.54 a policy can also have a [restart window](#restart-windows-054). A signed-in user does
> not stop the restart. They see the 15-minute warning, and unsaved work is lost.

## What can be installed

| Installed by a plan | Never installed by a plan |
|---|---|
| Security Updates, Critical Updates, Update Rollups, Updates | Upgrades (feature updates), Feature Packs, Service Packs, Tools, anything unclassified |
| **Drivers** and **Definition Updates** (0.42) | Optional / preview updates (`BrowseOnly`) |
| Only updates Windows Update **itself offers** that device at install time | Anything that needs a licence accepted |
| | Anything that says it needs someone at the keyboard (`CanRequestUserInput`), **except drivers** |
| | Third-party software, scripts, files, URLs. A plan names updates only by Windows Update ID and revision |
| | Devices whose updates are managed by **WSUS**, **Windows Update for Customer policy**, **MDM (Intune)** or **Configuration Manager** |

**Drivers and definition updates (0.42).** On a real Windows 10 device, 8 of 11 offered updates were drivers and
one was a Defender security-intelligence update, and none of them could be picked. They can be now. Windows Update
marks nearly every driver as one that *can* request user input (all eight there did), and drivers install unattended
as SYSTEM in practice, so for drivers only that flag no longer refuses the update. Every other classification still
refuses it, and optional, licence-bound and feature updates stay out whatever their class. A patch policy may name
**Drivers** or **Definition Updates** too, but they are never ticked by default. An agent older than 0.42 still
refuses them (`excluded_classification`); the deployment says so and tells you to update the agent.

**A Windows build out of servicing (0.237, §233).** Once a Windows release stops receiving security updates
(Windows 11 21H2 Home and Pro in October 2023, Windows 10 22H2 in October 2025, without Extended Security Updates),
Windows Update offers it no Security or Critical update at all, only definitions, the Malicious Software Removal
Tool and drivers. A policy over such a computer therefore finds nothing to install in every window. Its result now
says why: "Windows Update offers the 2 ready computer(s) nothing this policy installs. 1 of them run Windows that no
longer receives security updates…", naming each computer, its release and the date its updates ended, with
`outOfServicing` beside it in the policy's last result. The device's **Patch status** card shows a *Windows support*
row and the same sentence. The dates are Diagnostics' own end-of-servicing table (`OS_SUPPORT`, *Windows support* in
[diagnostics](diagnostics.md)), read from the inventory's caption and build, with no lookup anywhere. A build the
table does not know, or a table more than a year old, is never reported as ended. Extended Security Updates cannot be
seen from here, so a device enrolled in them is still named, and the sentence says so. The fix is on the device:
upgrade it to a supported release (a feature update, which no plan installs) or enrol it in Extended Security Updates.
A [feature upgrade policy](#feature-upgrade-policies-0245) (0.245) says which of those computers could take one.

These rules are enforced twice: by the portal, when you build a deployment, and again by **the device**, which
asks Windows Update for each named update and decides from that answer. The KBs and titles in a plan are what the
approvers *see*, and they are signed, but the agent never consults them. A misleading title can mislabel an update. It
can't widen what gets installed.

At most 20 updates per plan; ring 0 is exactly one device; later rings have up to 25 devices; at most five rings.

## All at once (0.62)

0.62 removes the canary as the default, at the owner's request ("remove the goofy canary thing in update policy").
Every way to start patching — a one-off deployment, a patch policy and a company-wide policy — now asks one question,
**Test on one device first**, and it is not ticked.

**All at once (the default).**

- You tick the devices (or **Select all**). They are split evenly into plans of at most 25 devices, at most five
  plans — so at most **125 devices** in one deployment or policy. A plan is still one signed document per 25
  devices; that limit is the agent's and the signer's, and it did not move.
- **No plan waits for another.** There is no canary, no soak and no gate. Requesting a deployment's rings is one
  press — **Install on every device** in direct mode — which requests every plan at once. A policy's sweep proposes
  every plan in the same window.
- One device's failure does not stop the others. A plan that is rejected, canceled, expired, or has more failures
  than its threshold can be requested again on its own.
- No device needs a [result key](#signed-results-034), because no result opens anything.

**Test on one device first (optional).** Everything below this section: a canary, gated rings, soak, a failure
threshold and signed results. A rollout made before 0.62, or by an API caller that does not say, is this kind.

**How it is signed.** The policy document carries a new field, `staging`, written only when it is `"none"`. A document
without it is a canary document, so every policy approved before 0.62 keeps its exact bytes, digest and gate. The
signer:

- refuses any other value (`staging_unknown`), at admission and again when it signs a plan;
- under `"none"`, still checks the policy's standing, the devices by identity, the filter, the window, the restart
  rule, the signed pause and its ledger; it skips only ring order and the gate, refuses any gate evidence
  (`bad_evidence`), and keeps one open plan per ring (`ring_already_signed`) and the retry limit
  (`ring_retry_limit`);
- can't be fooled by a portal that flips the field afterwards: the field is inside the signed digest, so an edited
  document is `policy_digest_mismatch`.

A signer older than 0.62 refuses a `"none"` document outright (its schema is strict), so the portal asks the signer
whether it knows the field (`patchStaging`) before proposing one, and says `SIGNER_TOO_OLD` if not. **Reinstall the
approval signer from 0.62 before anyone makes an all-at-once policy.** One-off deployments are signed by the portal's
own request path and need no signer change.

The agent is unchanged: an all-at-once plan is an ordinary update plan.

## How a deployment runs

```
create ──▶ request canary ──▶ 2 approvals ──▶ canary installs ──▶ (restart, scan) ──▶ effective?
                                                                                      │ yes
               ┌──────────────────────────────────────────────────────────────────────┘
               ▼
        request ring 1 ──▶ 2 approvals ──▶ ring installs ──▶ within threshold? reconciled? soaked? ──▶ ring 2 …
                                                                │ no
                                                                ▼
                                                     deployment PAUSES itself
```

1. **Create** (Patching → New deployment). Pick updates from what the customer's devices report being offered,
   assign devices to rings, and set the soak time, the failures allowed per ring and the window each ring may run in.
   The portal refuses a device that's managed elsewhere, isn't ready (legacy agent, unpublished build, protected
   class) or hasn't reported a scan, and refuses an update nobody is offered or that isn't installable.
2. **Request the canary.** This creates a signed plan **awaiting approval** and opens its approval page. Updates are
   always **high impact**, so they always need **two** approvers, even on a single workstation, and never the requester.
3. **The canary installs.** It downloads and installs the updates. Under the default rule it never restarts; under
   *restart if required, inside the window* it may schedule one ([below](#restarting-after-updates)). It reports a
   state for each update (below).
4. **Confirm.** After a restart, if one is needed, the device's next scan shows whether each update took effect.
5. **Request ring 1** once the gate passes, and so on. Each ring is a new plan with new approvals.

### The gate

A ring can be requested only when the ring before it passes:

| Gate reason | Meaning |
|---|---|
| `in_progress` | The previous ring is awaiting approval, approved or delivered |
| `ring_not_run` | Its plan was rejected, canceled or expired, or reached no device; request it again |
| `unreconciled` | A device's outcome is uncertain. Someone has to reconcile it first (below) |
| `too_many_failures` | More devices failed than the threshold allows. **The deployment pauses itself** |
| `canary_not_effective` | The canary hasn't confirmed every update effective. Usually it needs a restart and a scan |
| `canary_proved_nothing` | No update applied to the canary, so it proves nothing. Choose a canary that's offered them |
| `soaking` | The ring passed; the soak time hasn't elapsed |
| `passed` | The next ring may be requested |

A ring over its threshold isn't promoted past. **Resume** the deployment, then request the *same* ring again, leaving
out devices with a reason if you need to. The retry is a new plan and needs new approvals. When the last ring passes,
the deployment is **completed**.

**Pause**, **Resume** and **Cancel** on a deployment's page each ask for a reason in the console's confirmation
dialog. The reason must be 3 to 300 characters, the same limit the API applies, and the confirm button stays
disabled until it fits. The reason is recorded in the audit log, and a pause reason shows on the page while the
deployment is paused. **Cancel** is marked destructive because it can't be undone. If the server refuses, for
example because someone else already cancelled the deployment, the refusal appears in the server's own words.

## What each state means

These are the states shown for each update on each device on the deployment page:

| State | Meaning |
|---|---|
| **Pending approval** / **Approved, not yet handed out** / **Installation started** | The plan isn't approved, is approved but not yet taken, or the device has it and hasn't answered. The agent reports nothing between taking a plan and its result |
| **Installation succeeded** | Windows reported the install succeeded. **Not yet confirmed:** a later scan must show it took effect |
| **Restart required** | Installed. It takes effect after a restart: one a person makes, or one the in-window rule scheduled |
| **Verified after install** | A scan taken *after* the result no longer offers the update, Windows' own history records it installed (or the device said it already was), and no restart is pending |
| **Superseded** | Windows Update replaced it with a newer update before install. Nothing was installed for it |
| **No longer offered** | Windows Update didn't offer it to this device at install time (e.g. it doesn't apply) |
| **Excluded** | Windows Update offered it, but the agent refused it (a driver, optional, needs a licence or input) |
| **Failed** | Windows reported a failure, with its own HRESULT. Or a later scan offers it again, which means it didn't stay installed |
| **Refused by the device** | The device refused the whole plan (a signature, target, window or `managed_elsewhere` reason) |
| **Unknown** | Nobody knows. The installer died, or the device didn't answer within six hours. Never reported as failed |
| **Canceled** | That device was taken out before delivery (`device_identity_changed`, `requester_no_longer_authorized`, …) |

**Verified after install is what the device reports.** (Before 0.94 it was labelled *effective*.) It doesn't prove a vulnerability is fixed, and it doesn't cover a
device that was restored from a backup afterwards.

A device counts as **failed** for the threshold if it reported failed, partial, refused or not executed, if any of
its updates is failed or unknown, or if its outcome is uncertain, even after it has been reconciled.

### Uncertain outcomes

If the installer stops part-way (a crash, a power cut, a reboot by someone else), the agent can't say what happened.
It reports **uncertain** and never runs that plan again on that device. The deployment page shows **Reconcile** for
that device. Check **Settings → Windows Update → Update history** on it, then record what you found. The gate
doesn't move until you do.

## The update lifecycle, on screen (0.94)

A device's **Patches** tab has an **Update lifecycle** card listing eleven stages. Each one is marked only from
something the device or the approval signer reported. *What is this?* on a row says what the stage means and
what proves it.

| Stage | Marked from | What Rem0te cannot see |
|---|---|---|
| **Scan requested** | The scan request, until the device's next check-in | |
| **Scan completed** | The last scan's time, with no scan error | |
| **Approved** | The latest install plan's approval (two approvers, or direct mode) | |
| **Downloaded** | Windows Update's own *downloaded* flag at the last scan | Downloads while an install runs |
| **Installation started** | The plan being handed to the device | Progress before the result: the agent reports none |
| **Installation succeeded** | The agent's signed result | |
| **Restart required** | The result, or a later scan, saying Windows waits for a restart | |
| **Restart completed** | The device's last boot time being after the install result | The restart itself. With no boot time it says *Not reported* |
| **Verified after install** | A later scan: not offered again, recorded installed, no restart pending | |
| **Failed** | A failed result with Windows' error code, a failed scan, or a later scan offering the update again | |
| **Unknown** | An uncertain result, or no scan and no install | |

*Not reported* means Rem0te cannot see that stage; it never means something went wrong, and nothing is shown
as done without the fact behind it. A device on the standard agent shows every stage as *Not reported*: that
agent lists pending updates but reports no install lifecycle.

![The Update lifecycle card on HARB-DISPATCH-01's Patches tab: scan completed, downloads not reported, restart required now, one update failed](screenshots/guide/patch-lifecycle.png)

1. **Scan completed**, from the last scan's time.
2. **Downloaded** says *Not reported* when Windows had not downloaded anything at scan time: Rem0te cannot see
   downloads during an install, and *Not reported* never means a failure.
3. **Restart required** is *Now*: Windows is waiting for a restart to finish installing.
4. **Failed** counts the updates whose result failed. The install card below gives each one's Windows error.

Each row's *What is this?* explains the stage and what proves it.

### Who manages updates

When the signed agent finds another update manager, the Patches tab says so in plain English: what it is, what
Rem0te does, and where to change it.

| Manager | Found by | What Rem0te does |
|---|---|---|
| **WSUS** | Group Policy `WUServer` with `UseWUServer=1` | Shows what the device reports. It never installs there and never changes the setting |
| **Intune or another MDM** | An MDM update policy under `PolicyManager\current\device\Update` | The same; change the update ring in Intune |
| **Windows Update for Business** | A deferral, pause or target-release Group Policy | The same |
| **Configuration Manager** | The `CcmExec` service | The same |

The device itself refuses a Rem0te install while one of these manages it (`managed_elsewhere`), and policies,
company-wide policies and templates leave it out. When nothing has reported the policy (the standard agent),
the answer is *Not known*: Rem0te never treats an unknown device as free to patch.

### Templates

The patch policy form and the company-wide form offer an optional **Start from a template**. There are two
templates:

- **Workstations**: Security, Critical and Definition updates, weekdays 12:00–14:00, all devices together.
- **Servers**: Security and Critical updates, five days after the second Tuesday of each month, 02:00–05:00. One
  server goes first, and the rest follow after 24 hours.

Choosing a template only shows its preview. **Fill in the form** changes only the classes, severities, staging,
soak and window, and you can change any of them afterwards. A template never picks a device or a test device,
never sets a reboot or restart rule or the RustDesk exception, and never proposes or creates the policy. The
form's own button does that, with the same approval (or direct-mode) rules as before.

## On the device

- **Every agent shows updates (0.29.1).** The standard agent, on either channel, answers the inventory's update scan
  every 12 hours and on **Scan now**. A device without the signed agent shows that list on its **Patches** tab:
  offered updates with KB, severity and size, and whether a restart is pending. It is read-only. It never feeds a
  deployment, because installing needs the signed agent and its fuller scan below.
- **Patch status (0.30).** The Patches tab leads with a summary for every agent: the evidence (signed scan,
  standard read-only scan, or none) with its age and **fresh / stale / unknown** (stale is older than 36 hours), last
  successful scan, last boot, who manages patching (WSUS, Intune, WUfB, ConfigMgr, or *unknown* from the standard
  agent), relevant KBs, whether each update from a recent plan was **confirmed by a later scan**, and why deploying
  is or isn't available. Fields and test status: [What each agent can do](capabilities.md).
- **Posture.** The signed agent scans Windows Update (`rem0te-agent.exe patch-scan`) at most every 12 hours, when the
  portal asks (**Scan now** on the device's **Patches** tab, or **Refresh inventory**), and no more than once every 30
  minutes. The scan reports offered updates, the last 50 history entries, pending-restart signals (component servicing,
  Windows Update, pending file renames, the update agent) and which update manager, if any, owns the device. It
  installs nothing.
- **Install.** The heartbeat hands the signed envelope to `rem0te-agent.exe action`. That runs **detached**, so a
  download of several hundred megabytes doesn't hold up the heartbeat. A per-job lock means a re-delivery while it runs is
  answered `in_progress`; a lock on Windows Update means a scan and an install never run at once. The job is journaled
  before anything is installed. A re-delivered plan is answered from the journal, and Windows Update is not asked again.
- **What it runs.** A fixed script compiled into the signed agent, run with Windows PowerShell 5.1
  (`%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass`),
  using the Windows Update Agent COM API: search, download, install with `ForceQuiet`. It never calls
  `AcceptEula`, never restarts, and runs nothing it downloads. Scans time out after 15 minutes, installs after 4 hours.

## Refusal codes

Portal, when creating a deployment or requesting a ring:

| Code | Meaning |
|---|---|
| `ACTION_NOT_DIRECT` | Updates can't be requested from a device's Actions tab. Use a deployment |
| `BAD_RINGS` | Ring 0 isn't exactly one device, a device is in two rings, or a ring is empty or too large |
| `NO_PATCH_POSTURE` | A device hasn't reported a Windows Update scan yet |
| `MANAGED_ELSEWHERE` | A device's updates are managed by WSUS, WUfB policy, MDM or ConfigMgr (0.169: also when a ring is requested) |
| `KB_HELD` | A KB the plan names is held on one of its devices (0.169). End the hold or leave the device out |
| `UPDATE_NOT_OFFERED` | No device in the deployment is offered that update |
| `UPDATE_NOT_INSTALLABLE` | A driver, upgrade, optional update, or one that needs a licence or input |
| `RING_GATE` | That ring can't be requested now. The message says why (the gate reasons above) |
| `ACTION_NOT_GRANTED` | Your access level doesn't include high-impact requests (an L2 technician, for example) |

The agent adds `managed_elsewhere`, `update_agent_busy` (a scan held Windows Update for 20 minutes) and
`lookup_failed` to the refusal reasons listed in [Approved actions](approved-actions.md#refusal-codes).

## Installing from one device's Patches tab

Since 0.32, a device's **Patches** tab has an **Install updates** button when the device can be patched. You
pick from its installable updates, the [restart rule](#restarting-after-updates) (*never*, the default, or *restart
if required, inside the window*) and a window, and give a reason.

- The request becomes a **one-device deployment**: a single canary ring, marked *one device* in the list. Its plan
  awaits **two approvals** on the approval signer, like any ring.
- It isn't a direct request. `POST /endpoints/:id/actions` still refuses updates with `ACTION_NOT_DIRECT`.
- When the device can't be patched, the tab shows no button. It says why and what to do instead:

| Why | What to do |
|---|---|
| It runs the standard agent | Switch it to the signed channel ([Patching setup](patching-setup.md), step 2) |
| No signed build published, or it isn't on it | Publish a release, or let it update itself |
| No device identity | Re-enrol it |
| No signed scan yet | **Scan now** and wait |
| Managed by WSUS, WUfB, MDM or ConfigMgr | Patch it there |
| Offline | Wait until it checks in |
| No approval signer configured | [Patching setup](patching-setup.md), steps 3 to 5 |
| Your access doesn't include high-impact requests | Ask someone whose access does |
| An earlier install is pending or uncertain | Wait, cancel it, or reconcile it |
| Nothing installable is offered | Nothing to do |

The same checks run again when the request arrives, and once more when the deployment is built.

### Watching the install (0.52)

Until 0.52 the tab said nothing between the request and the next scan, so an install that was running looked the
same as one that had failed. On DEWEY-WKS2022 the plan was handed out at 23:33, delivered four times, and answered at
23:45 with eight updates installed and a restart required — and for those twelve minutes the owner saw no change.

Now the tab's **Latest install** card follows the install from the request to the scan after it:

- **Steps**: scheduled (when it was), approval (in signed mode), queued, handed out, running, done. The sentence under
  them says where it is in words: *Queued: it is handed to the device at its next check-in, about every 3 minutes*;
  *Handed to the device at 23:33 UTC (4 deliveries, the last at 23:42)*; and so on. It re-reads every 5 seconds
  while something is moving and shows when it last checked.
- **Overdue**: an install handed out more than 30 minutes ago with no answer says so, and what that usually means (a
  large update can take a long time; the agent may be busy or the device offline). Nothing is retried or canceled
  because of it.
- **Results**: one row per update, with Windows' own result and, for a failure, the HRESULT and its meaning
  (`0x80240022` *all updates failed*, `0x80070005` *access denied*, and so on).
- **Restart required**: *Installed 8 updates — restart required. The update list refreshes after the restart.* with
  **Schedule restart** and **Scan now**. Schedule restart is an ordinary `windows.reboot.schedule` plan, requested
  like the *Schedule a restart* action — its own approvals in signed mode, its fixed warning to whoever is signed in,
  and its RustDesk-session check (a technician connected through RustDesk holds it back; a signed-in user does not).
  From 0.54 it can be given a date and time, and the RustDesk exception (see
  [Restart windows](#restart-windows-054)). When that restart is reported scheduled, the portal asks for a patch scan two minutes after
  the restart time, so the list catches up without anyone pressing Scan now.
- **Installed, waiting for restart**: until a scan after the install, the updates it installed are listed with that
  badge instead of a checkbox — Windows keeps offering them until the device restarts and scans again, and
  installing them a second time would do nothing.

![The Latest install card on HARB-DISPATCH-01's Patches tab: three updates installed and one failed with 0x800f0922, a restart required, and the updates it installed marked as waiting for the restart](screenshots/guide/patch-latest-install.png)

1. **State** — *Restart required* here; *Queued*, *Handed to the device*, *Scheduled*, *Overdue* and so on while it
   moves.
2. **Steps** — scheduled, approval, queued, handed out, running, done, with the sentence under them saying where it is.
3. **The restart banner** — how many installed and failed, and that the list refreshes after the restart.
4. **Schedule restart** — a `windows.reboot.schedule` plan with the warning chosen beside it.
5. **Scan now** — asks the device for a new Windows Update scan.
6. **Results** — one row per update; a failure has its HRESULT and what it means.
7. **Installed, waiting for restart** — an update this install put on the device, no longer offered for install.

The same task appears in the device's **Tasks** panel and on **Automation → Tasks**; see
[Following a task](approved-actions.md#following-a-task-052).

## Scheduled installs

From 0.52, **Install updates** on the Patches tab and a deployment's **next ring** can start at a time instead of now.
Choose **Schedule**, a date and time, and a time zone. The form offers the device's site zone, your profile's zone,
this browser's and UTC, and says which one the time is in. Up to 14 days ahead; for a regular schedule, use a
[patch policy](#patch-policies) and its weekly or monthly maintenance window. From 0.53, when the device is covered
by a patch policy, the form also offers **Start at the next opening of this device's patch policy window**: it fills
in that opening's start, as a wall-clock time in the zone chosen in the form, and sets the run window to the policy
window's length (1–24 hours). It is offered greyed out, with the reason, while that window is open (install now) or
more than 14 days away. It is an ordinary one-device install that starts at that time, not a ring under the policy.

![Install updates on HARB-DISPATCH-01 set to Schedule, with the next opening of its patch policy window filled in: Tuesday 22:00 in America/Los_Angeles](screenshots/guide/patch-schedule.png)

1. **Schedule** — instead of *Install now*.
2. **Start at the next opening of this device's patch policy window** (0.53) — with that opening in brackets. It
   fills in the date and time below and sets the run window to the policy window's length.
3. **Date and time** — a wall-clock time, up to 14 days ahead.
4. **Time zone** — the device's site zone, your profile's, this browser's or UTC; the sentence under it repeats the
   time and the zone.
5. **Schedule 1 selected** — the button says *Schedule* rather than *Install* (in signed mode, *Request approval for
   the scheduled install*).

A deployment's next ring has the same choice:

![The page of a hand-made deployment, Defender and MSRT — depots, whose canary is about to be scheduled](screenshots/guide/deployment-schedule.png)

1. **Schedule** — instead of *Start now*.
2. **Date and time** and
3. **Time zone**, as above.
4. **Schedule install canary** — or *Schedule install ring n*. A ring proposed by a patch policy has no schedule: it
   runs in the policy's own window.

This server is in direct mode, so the plan is signed when the button is pressed. In signed mode the card also asks
**Why** (shown to the approvers, and recorded in the audit log), and the button reads *Schedule canary*.

What happens:

1. The portal turns the wall-clock time into an instant in that zone (`zonedToUtc`, the same arithmetic as policy
   windows, DST included). A time more than 5 minutes in the past is `SCHEDULE_IN_PAST`, beyond 14 days
   `SCHEDULE_TOO_FAR`, an unknown zone `INVALID_TIMEZONE`, a date that does not exist `INVALID_REQUEST`.
2. That instant is the plan's **`notBefore`**, and `notBefore` plus the deployment's window hours is its
   **`notAfter`**. Both are inside what is signed: the approvers see the window, and in direct mode the signer signs it
   at the request.
3. **Nothing is handed to the device before `notBefore`.** The heartbeat skips a plan whose start has not come, and
   the target stays *pending*, never delivered. If an envelope did reach the agent early, the agent refuses it
   (`not_yet_valid`) without consuming or journaling it, and takes it again at its first check-in after the start.
4. At the first check-in after `notBefore` (about every 3 minutes) it runs like any other ring, and the restart rule
   applies inside the scheduled window.

A scheduled install shows as **Scheduled for …** on the Patches tab, the ring, the Tasks panel and the Tasks page. Until
it starts it can be **canceled** — the existing `POST /actions/:id/cancel`, which cancels only targets that were never
handed out. In signed mode the two approvals can come at any time before `notAfter`; a plan approved after its start
runs at the next check-in. A ring under a patch policy cannot be given a schedule: it runs in the policy's own window
(`INVALID_REQUEST`), and a schedule together with *starts in minutes* is refused the same way.

**Scheduling has been tested against the simulated agent only** (`e2e-task-progress.mjs`, `rem0te-action-sim` with
its clock moved). It has not run on a real Windows computer.

Patch policies show their **next install window** — on the company-wide policy list and on each device's Patch
policy card — computed from the running revision's signed window. From 0.53 a window may be weekly or
[monthly](#monthly-windows-053).

## Patch policies

A **patch policy** (0.32) approves a bounded kind of patching once, so the nightly install doesn't need two people
every time. From 0.62 a policy installs [all at once](#all-at-once-062) unless *Test on one device first* is ticked;
the canary and ring rules in this section apply to a policy that tests first. Two approvers other than its author approve the policy on the approval signer. After that, **the signer
itself**, not the portal, signs each ring plan, but only if the plan falls inside the policy.

**What the policy binds** (the signer checks each one):

| Bound | Checked against |
|---|---|
| The customer and its devices, by enrolled identity (device, RustDesk ID, enrolment digest) | Every target in every plan. A re-enrolled device is a different device and is refused. The enrolment digest is the device-secret hash, kept across a secret rotation by a 0.215+ signed agent (§210, `docs/rustdesk-security.md`), so a rotation does not end a policy's hold on the device |
| 0.34: each device's **result key**, the key its agent signs its results with | Every result and scan that opens a later ring ([Signed results](#signed-results-034)) |
| The rings, in order. Ring 0 is one canary; later rings hold at most 25 | The signer's own ledger of what it signed. Ring *n* needs ring *n − 1* of the same deployment signed first |
| Classes, severities, excluded KBs | Each update shown in the plan. The plan also carries the filter as `params.allow`, and **each device applies it** to Windows Update's own answer, so a mislabelled update can't slip past |
| The maintenance window: weekly days, or (0.53) a monthly day; local start and end; IANA time zone | The plan's window must lie inside one occurrence. DST is honoured |
| Soak and failure threshold | The ring gate, re-run by the signer (below) |
| The restart rule: *never*, or *restart if required, inside the window* (0.34) | The plan's `params.reboot`. A plan may ask for no more than the policy: under a *never* policy, a plan asking to restart is refused (`reboot_not_allowed`); under an in-window policy, a plan may ask for either |
| Expiry: a date at most 90 days out (before 0.63), or (0.63) a signed `expiry: "never"` | Every plan, and the plan's window end, when it has a date. A document with neither, both, or another value signs nothing (`expiry_unknown`) |

**The canary must be effective.** For every ring after the canary, the portal hands the signer the previous ring's
results and scans, **as each device signed them** (0.34). The signer checks every signature, then re-runs the same
gate the portal uses (`evaluateRingGate`) over the signed facts only: every device answered, nothing uncertain left
unreconciled, failures within the threshold, the soak passed (counted from the time the device signed), and **for
the canary, every update effective in a later signed scan**.

**What a compromised portal still can't do:** widen the devices, classes or window, change the ring order, skip
the canary, or keep using a revoked or expired policy, or turn an expiring policy into one that never expires (the
field is inside the digest). It also can't approve a policy: there's no approve route, and
the passkeys are checked on the signer's own origin. From 0.34 it also can't forge a ring's results: a canary
success it writes, signs with a key of its own, edits, replays from another job or borrows from another device is
refused (below).

**What it can do** is withhold or delay results, so the next ring starts late or never; and, before a device's
first policy is approved, propose a result key that isn't the device's
([the trust-on-first-use window](#the-trust-on-first-use-window)).

### Policies that never expire (0.63)

> **0.188 changes the default.** New policies expire after 90 days again, and "never expires" is an exception
> someone chooses, confirms and reviews. See [Policy expiry and the never-expires exception (0.188)](#policy-expiry-and-the-never-expires-exception-0188).
> What follows is still how a signed document says how long it stands.

Until 0.63 every approved policy carried an expiry of at most 90 days, and the signer refused every plan after it,
so a working policy had to be approved again every few months. The owner asked for that to stop ("Policies shouldnt
expire"). From 0.63, patch policies, company-wide policy revisions, automation schedules and restart windows made in
the console **do not expire**. They stand until they are revoked, paused or replaced. The forms have no expiry field,
and the cards no longer warn about one.

**It is signed, not assumed.** A document says how long it stands in exactly one of two ways:

| The document carries | It means |
|---|---|
| `expiresAt` (every document before 0.63, and one made through the API with `expiresInDays`) | It stops at that time, as before: `policy_expired` |
| `expiry: "never"` and no `expiresAt` (0.63) | It never expires. Only revocation, a pause or a replacement stops it |
| Neither, both, or any other `expiry` value | Refused at admission by the portal and by the signer (`expiry_missing`, `expiry_conflict`, `expiry_unknown`), and if one were ever stored, every plan under it is refused (`expiry_unknown`). It is never read as "never" |

The field is inside the policy's digest, so a portal that adds `expiry: "never"` to an approved document, or removes
its date, has a document whose digest doesn't match (`policy_digest_mismatch`). An approval signer older than 0.63
refuses the field outright (its schema is strict); the portal asks for the signer's `neverExpires` capability first
and says *Install the 0.63 approval signer* (`SIGNER_TOO_OLD`).

**Nothing else is relaxed.** Revocation, pausing, the window, the devices and their identities, the update filter,
the restart rules, the signed containment pause, the ledger and the retry limits are checked exactly as before. The
per-plan window (`notAfter`) still bounds each plan. Device result keys are pinned when a policy is approved and are
not tied to its expiry.

**Policies approved before 0.63 keep their expiry.** Their bytes, digest and signature are unchanged, and they stop on
their date. To move to one that never expires:

- a patch policy: make it again (and revoke the old one);
- a company-wide or assignable policy: nothing to do. Its running revision is renewed once more before it expires,
  and every revision proposed from 0.63 never expires, so that renewal is the last;
- an automation schedule: make a revision of it;
- a restart window: **Change → Save**.

The portal's `expiresAt` columns (`PatchPolicy`, `AutomationPolicy`) are null exactly for a "never" document
(migration 0084 CHECKs that against the stored document).

### Policy expiry and the never-expires exception (0.188)

The owner decided this on 2026-12-10 (R05). It reverses part of 0.63: a signed approval that never ends should be an
exception someone chose, not what an empty form means.

- **The default is 90 days.** A new patch policy, company-wide policy revision, automation schedule or restart window
  expires 90 days after it is made, unless the form (or the API's `expiresInDays`) asks for fewer. The 90-day cap is
  unchanged. The signed document carries the date, exactly as before 0.63.
- **"Never expires" is an exception.** Each form offers *Never expires (an exception)*, never ticked by default
  (`neverExpires: true` in the API; `expiresInDays` and `neverExpires` together are `400 EXPIRY_CONFLICT`). It asks the
  person to confirm it is them (*Settings → Confirm it is you → Policies that never expire*, `policy.neverexpire`,
  which **asks by default**, as opening a terminal does). It is written to the audit log as
  `POLICY_NEVER_EXPIRE_GRANTED` (who, which policy, when) before the document goes to the signer, and the policy shows
  it. A company-wide policy asks once, when it is created; its revisions then sign "never" without asking again.
- **Renewing is approving again.** An expiring policy stops at its date; to keep it, make a new policy (or a revision
  of a schedule, or *Change → Save* on a restart window) before then. It is approved as before: two approvers on the
  signer in signed mode, at admission in direct mode. A company-wide policy's revisions renew themselves a week before
  they expire, through the same approval. Signed documents are never edited.
- **Reminders.** 14, 3 and 1 days before a hand-made policy, schedule or restart window expires, its customer's
  Business Owners and the Platform Admins are mailed, at their confirmed addresses on the customer's list and the
  global list. A `notifications` pause holds the reminders, and so does outbound mail being off; each threshold is
  sent once (`POLICY_EXPIRY_REMINDED`). The patch policy sweep sends them, so `PATCH_POLICY_SWEEP=off` stops them too.
- **Review.** A policy that never expires is due for review every 90 days. *Patching* and *Automation → Schedules*
  list them in *Policies that never expire* with their review date; a reminder goes out 14, 3 and 1 days before it.
  A Platform Admin or the customer's Business Owner records *Mark reviewed* (it confirms it is them and is audited
  as `POLICY_REVIEWED`), or replaces the policy with one that expires. A review is not an expiry: nothing stops when
  one is overdue.

**Upgrading to 0.188 expires nothing.** Migration 0160 keeps every live policy, schedule, restart window and
company-wide policy that never expired, unchanged, flags it *Needs review (kept from before 0.188)* and sets its review
due 30 days after the upgrade. An active company-wide policy keeps signing revisions that never expire. Review each one
within the 30 days: *Mark reviewed*, or replace it with one that expires. The approval signer and the agent are
unchanged (the signer has signed both forms since 0.63), so there is nothing to reinstall or publish.

### Monthly windows (0.53)

A policy's maintenance window is **weekly** (days of the week) or **monthly**. A monthly window opens once a month, on
one of:

- **the nth or last weekday** — *first*, *second*, *third*, *fourth* or *last* Monday…Sunday — plus an optional
  **offset of 0–14 days**. Patch Tuesday is *the second Tuesday*. *Second Tuesday + 2* is the Thursday after it, and
  *second Tuesday + 7* the Tuesday a week later, which gives the canary a week of other people's reports first. An
  offset may carry the window into the next month (*the last Saturday + 7*); that opening still belongs to the month
  it was counted from, so there is exactly one a month. *Last* is the fifth weekday in a month that has five, and the
  same as *fourth* in a month that has four.
- **a day of the month, 1 to 28.** There is no 29th to 31st: every month has a 28th, so a day-of-month window opens
  every month, February included, and nothing has to define what "the 31st" means in April.

The start, end and time zone work exactly as for a weekly window: wall-clock times in a named IANA zone, an end at or
before the start ends on the next day (so a window can cross midnight, and the end of a month), and the length follows
the local clock across a DST change. The editor (the policy form and the company-wide policy form) shows the window in
words and its **next three openings** in the chosen zone. They are not worked out in the browser:
they come from `POST /patching/window-preview`, which runs the same functions the approval signer holds every ring
plan to. The policy page and the signer's approval page show the next openings too.

![The patch policy form with a monthly window: the second Tuesday of each month plus 2 days, 22:00–04:00, and its next three openings](screenshots/guide/policy-window-monthly.png)

1. **Monthly** — instead of *Weekly*.
2. **On the second Tuesday** — the week (*first*…*fourth*, *last*) and the weekday.
3. **plus 2 day(s)** — 0 to 14; *second Tuesday + 2* is the Thursday after Patch Tuesday.
4. **On day …** — the other monthly kind, a day of the month from 1 to 28.
5. **The preview** — the window in words and its next three openings, from the server.

The company-wide and assignable policy form has the same editor:

![The assignable policy form with a monthly window on day 5 of each month, and its next three openings](screenshots/guide/company-policy-monthly.png)

1. **Monthly**.
2. **On day 5** of each month.
3. **Starts / Ends / Time zone** — as for a weekly window; an end at or before the start ends the next day.
4. **The preview** — the next three openings.

**A window must open.** A window that never opens is refused (`window_never_opens`) by the portal and by the
signer. From 0.63 a policy made in the console has no expiry, so any valid window opens; a policy that carries an
expiry (one made before 0.63, or through the API with `expiresInDays`) must open at least once before it.

**What it is in the signed document.** The window is a closed union of three shapes, each strict:

| Shape | Fields |
|---|---|
| Weekly (unchanged since 0.32) | `days`, `start`, `end`, `timezone` |
| Monthly, nth weekday | `kind: "monthly"`, `week` (`first`…`fourth`, `last`), `weekday` (`sun`…`sat`), `offsetDays` (0–14), `start`, `end`, `timezone` |
| Monthly, day of month | `kind: "monthly"`, `day` (1–28), `start`, `end`, `timezone` |

A weekly window carries no `kind`, so a weekly document's bytes, digest and approvals are exactly what they were
before 0.53: policies approved earlier keep verifying and running unchanged. Anything else — another `kind`, a weekly
window with a `kind`, a day and a weekday together, a day past 28, an offset past 14 — matches none of the three and
is refused by the portal (`400`) and by the signer at admission (`invalid_policy`). Every occurrence function also
treats an unknown shape as a window that never opens, so a stored document could not be read as weekly by mistake.
The occurrence arithmetic is one set of functions in `apps/api/src/actions/patch-policy.ts`, which the approval
signer's install includes; the portal's sweep, its preview and the signer's ring-plan check all call it
(security invariant §66).

**Deploying it.** The approval signer is a separate install: until it is rebuilt and redeployed from 0.53
(`apps/api/scripts/build-approval-signer.mjs`), it refuses a monthly policy at admission (`invalid_policy`, its schema
is still weekly-only), and weekly policies carry on as before. The agent needs nothing: it never reads a policy's
window, only its plan's own `notBefore` and `notAfter`, which the signer has already checked against the window.

Monthly windows are tested against the simulated agent and the signer (`unit-monthly-window.mjs`,
`e2e-patch-policies.mjs`, `e2e-patch-assignment.mjs`). Like every patch policy, they have not run on a real Windows
device.

### Company-wide policies and each device's Patch policy (0.50)

A policy made by hand names its devices ring by ring. A **company-wide** policy names them for you: every device
of the customer whose **Patch policy** setting is *Inherit* — Windows, on the signed agent, not archived. An
**assignable** policy covers only the devices set to use it, for example a separate policy for servers with its own
window and restart rule.

**The signed document does not change.** Each one is still a closed list of named devices in rings, bound to their
enrolled identity. A company-wide policy is a *series* of such documents, called **revisions**. Each revision goes
through the same admission as a policy made by hand: the same per-device checks, the same `validatePolicyDoc`, and
the same signer. The signer knows nothing about series. It signs a ring plan only inside the revision it holds,
exactly as before. The portal can't widen a running revision. It can only propose another one, which is admitted
(direct mode) or approved (signed mode) like any policy.

**How the portal builds the rings.** From 0.62 a company-wide policy installs [all at once](#all-at-once-062) unless
*Test on one device first* is ticked: every device, in at most five plans of 25 that wait for nothing (at most
125), with no canary and no result keys needed. A company-wide policy made before 0.62 keeps its canary. With *Test on
one device first*:

- **The canary** is the device you chose, while it is eligible. Otherwise it is the previous revision's canary.
  Failing both, it is the device that checks in most reliably: the most hours with a check-in in the last seven
  days. A canary needs the update action ready on the published signed build. With other devices after it, it
  also needs a result key (§38).
- **The rest** go in rings of at most 25, as even as possible, in a stable order: oldest enrolment first, so a new
  device joins at the end. A device whose agent can't sign its results (no result key) goes only in the last
  ring, whose results open nothing. At most 101 devices: a canary and four rings of 25.
- **Left out, with the reason**, on the policy and on each device's Patches tab:

| Code | Why |
|---|---|
| `not_windows` | It isn't Windows. Patch policies install Windows updates only |
| `no_signed_agent` | It runs the standard agent, which only reports updates |
| `no_identity` | It has no enrolled device identity |
| `in_other_policy` | A policy made by hand already patches it, or names it while awaiting approval |
| `not_allowed` | The access policy refuses high-impact requests on it for the policy's author |
| `no_result_key` | It can't sign its results, and the last ring, the only place it could go, is full |
| `policy_full` | The policy already names 101 devices. The newest are left out |

![Patching for Harbor Logistics: the company-wide policy with its rings and left-out devices, the assignable depots policy, and each device's Patch policy](screenshots/guide/company-wide-policy.png)

1. **Assignable policy** — a new policy for only the devices set to use it. *Company-wide policy* is offered here
   while the customer has none.
2. **company-wide** — this customer's one company-wide policy, active, with its window and restart rule.
3. **Last check** — what the next revision would name: how many devices, the ring sizes, and the canary with the
   reason it was chosen. Here a device moved back to *Inherit* a few minutes ago, so the change is *settling*.
4. **Left out** — each device it can't include, with the reason (the codes above).
5. **Revision 1 · running** — the signed revision the sweep patches under; its page shows the rings.
6. **Each device's Patch policy** — *Inherit*, *Exclude* or *Use* an assignable policy, with what that means for
   the device now.

**When a revision is proposed.** The sweep (`PATCH_POLICY_SWEEP`) works out the rings the next revision would have.
It proposes one when they differ from the running revision's (a device joined, left, changed its setting, was
re-enrolled, or its result key changed), or when a running revision made before 0.63 is near its expiry. "Near"
means seven days, or a third of a short policy's life. That renewal is the last: every revision proposed from 0.63
never expires, whatever the series was created with, so nothing is renewed again. Three bounds apply, checked in this order before anything is proposed:

1. **Never mid-ring.** While the running revision has a deployment that is active or paused, nothing is revised. The
   policy shows `mid_ring`.
2. **Debounced.** A change of devices must hold for `PATCH_POLICY_SETTLE_MINUTES` (10) before it is proposed
   (`settling`). Renewal doesn't wait for this.
3. **At most one revision pass per customer per `PATCH_POLICY_REVISION_MINUTES` (60).** The bound is a conditional
   claim row per customer, so two API processes can't both take it (`rate_limited`). One pass can revise several
   policies of the customer together. Moving a device from the company-wide policy to an assignable one is
   therefore one pass, not two.

A revision rejected by the approvers isn't proposed again for the same devices. A revision still awaiting approval
when the devices change again is replaced by the next one. Revoking a revision by hand, or on the signer, **retires**
the policy, so nothing proposes it again. **Retire** on the policy does the same and revokes every revision. It asks
why in the console's confirmation dialog (3 to 300 characters; marked destructive), then asks for a fresh sign-in, and
the reason shows on the retired policy.

**Taking over.** A revision goes live only once it is ACTIVE on the signer and the running revision has no
deployment in progress. In direct mode that is at admission. In signed mode it is after two approvals, and **the
previous revision keeps running until then**. Take-over is one transaction. The running revision's devices are
released first, then the new revision's are made live, then the policy's pointer moves. The replaced revision is
then revoked on the signer and audited as `PATCH_POLICY_SUPERSEDED`. The sweep proposes ring plans only under a
policy's running revision.

**One policy per device.** Each device has at most one *live* policy, the one the sweep may patch it under. This
is a partial unique index in the database (`PatchPolicyComputer_one_live`). A trigger allows a live row only for an
ACTIVE policy, and another trigger releases a policy's rows when it stops being ACTIVE. A policy made by hand can't
name a device another policy patches, one a company-wide or assignable policy covers, or one set to *Exclude*
(`COMPUTER_IN_POLICY`). The sweep plans a device only while it is live in that policy.

**The Patch policy setting** is on each device's Patches tab and in the customer's policy view (**Patching →
Company-wide patch policy → Each device's Patch policy**):

| Setting | Means |
|---|---|
| **Inherit** (the default) | The customer's company-wide policy, if it has one |
| **Exclude** | No automatic patching. The sweep leaves the device out at once, before any revision drops it. *Install updates* on its Patches tab still works |
| **Use policy X** | An assignable policy of the same customer |

Precedence is the device's own setting first, then the customer's company-wide policy. Device groups are not a
scope for patch policies. Group membership (§46) is computed on every read, and a signed policy names a fixed list,
so a group-scoped policy would be one more source of revisions without saving a step. Use an assignable policy and
set its devices.

Changing the setting needs **Edit devices** on that device and a fresh sign-in (`patching.override`; an everyday
change under *Confirm it is you*). The write is conditional on the value read. It is audited as
`PATCH_POLICY_OVERRIDE_SET` with the value before and after. The database CHECKs the value, and a trigger refuses a
policy of another customer or one that isn't assignable. A device moved to another customer goes back to
*Inherit*. The setting signs nothing. A revision follows under the bounds above, and the Patches tab says where that
stands: *patched automatically*, *pending a revision*, *left out* (and why), *excluded*, or *no automatic patching*.

![A device's Patches tab: its Patch policy card, inheriting the company-wide policy as ring 1 of revision 1](screenshots/guide/patch-policy-setting.png)

1. **State** — *Patched automatically* here, with which policy, revision and ring.
2. **Open the policy** — the running revision's page.
3. **Next install window** (0.52) — the next opening of the running revision's signed window, and (0.53) the window
   in words, weekly or monthly.
4. **The setting** — *Inherit* (naming the company-wide policy), *Exclude*, or *Use policy* for each assignable one.
5. **Save** — offered once the choice differs from the saved one; needs **Edit devices** and, unless *A device's
   patch policy* is set to *Don't ask*, a fresh sign-in.

A company-wide policy's settings (classes, window, soak, threshold, restart rule,
canary) are fixed for its life. (Until 0.63 they also set how long each revision lasted; from 0.63 no revision
expires.) To change them, retire it and create another.

### Signed results (0.34)

Before 0.34 a ring's results reached the signer only through the portal, so a compromised portal that wrote a whole
canary success could have ring 1 signed early. Now each signed agent signs its own results.

**The key.** The first time the 0.34 agent needs it, it generates an Ed25519 key from the operating system's random
source and keeps it in `C:\ProgramData\Rem0te\result-key.json` (SYSTEM and Administrators only, beside
`heartbeat.dat`). The file holds the private seed and nothing else. The key never leaves the device; only its public
half is sent, inside each signed statement. `rem0te-agent.exe status` prints it and its fingerprint
(`1a2b-3c4d-5e6f-7a8b`, the first 16 hex of its sha256).

**What is signed.** Two kinds of statement, each prefixed for its own purpose so one can't be passed off as the other:

| Statement | Signed when | It says |
|---|---|---|
| Result (`rem0te-device-result-v1`) | Every final result of every approved action, as it's journaled | The job id; the sha256 of the exact signed plan bytes the device verified; its RustDesk ID and device-secret hash; the outcome and reason; when it finished; each update's final state and HRESULT; whether a restart is pending |
| Scan (`rem0te-device-scan-v1`) | Every `patch-scan` | Its RustDesk ID and device-secret hash; when it scanned; whether the scan failed; which updates Windows Update offered; which ones its history records installed; whether a restart is pending |

The journal keeps the signed result, so a re-delivered plan is answered with the same signature. A result journaled
by an older agent is signed on replay, dated when it was recorded. A plan that isn't valid yet isn't consumed, and
nothing about it is signed.

**How the key becomes trusted.** The portal reads each device's key from that device's own signed scans, and
only from a scan that verifies under it and names the device's enrolled identity. It puts the key in the policy
document beside the identity. The signer's approval page shows each key's fingerprint. When two approvers approve
the policy, the signer trusts the key, and **pins it** to the device's enrolled identity in
`device-keys/<identity>.json` on its own disk. That file is created once and the serving process never changes it.

**What the signer checks**, for each device of the previous ring, before any later ring is signed:

| Code | Refused when |
|---|---|
| `result_key_not_pinned` | The policy names no result key for that device: it was approved before 0.34, or for an older agent |
| `result_signature_missing` | The canary has no signed result or no signed scan, or a device the portal reports as succeeded has no signed result |
| `result_signature_invalid` | A signature doesn't verify under the device's key: an edited statement, a forger's signature claiming the device's key, a scan signed as a result, a malformed envelope |
| `result_wrong_device` | It's signed by another key (a forger's own, or another device's genuine one), or names another enrolled identity |
| `result_wrong_plan` | It's about another job, or about plan bytes other than the ones this signer signed for the ring (a replay) |
| `result_stale` | The result is dated before its plan's window opened, more than four hours after it closed, or in the future; or the canary's newest signed scan is over 36 hours old |
| `device_key_changed` | The policy names a key other than the one pinned for that device (also refused when such a policy is proposed) |

A device in the previous ring with no signed result can only count **against** the ring. If the portal reports it
failed, refused, not executed, uncertain or canceled, it counts as failed. The signer can't tell a cancellation from a
hidden failure, so a canceled device in a policy ring counts too. If the portal reports it hasn't answered, the gate
waits. The portal's own copy of results and scans is still relayed for the record, and the decision never reads it.

**Older agents fail closed.** A device whose results open a later ring must sign them. That is the canary, and
every ring but the last. A policy that puts a device without a result key there is refused when it's created
(`RESULT_KEY_MISSING`), and by the signer (`result_key_missing`). The last ring opens nothing, so a pre-0.34 agent may
sit there. A policy approved under 0.32 or 0.33 carries no keys: it can still sign canaries, but every later ring is
refused with `result_key_not_pinned`. Approve a new policy once its devices run 0.34. **Manual deployments are
unaffected:** a person approves each ring, and the signer doesn't read evidence for those plans.

**When a device's key changes.** A re-enrolled device is a new identity, so it gets a new pin with its next
policy. A device that keeps its enrolment but loses `result-key.json` (its agent state was wiped, or the file was
damaged and set aside as `result-key.json.unusable`) makes a new key. The sweep then leaves it out of rings it would
gate, saying so, and the signer refuses a policy naming the new key with `device_key_changed`. Read the new
fingerprint on the device itself (`rem0te-agent.exe status`), have the signer's operator remove the old pin, then
approve a new policy:

```bash
$S device-key list                                                    # pinned computers, fingerprints, which policy pinned them
$S device-key forget --endpoint <endpointId> --reason 'agent state reset; new fingerprint read on the computer'
```

#### The trust-on-first-use window

The signer can't meet the device. Every byte between them passes through the portal, and the device's other
secret, its device secret, is one the portal also holds. So the **first** time a device's key reaches the signer,
the signer trusts it because two approvers approved the policy that names it, not because it can prove the key is the
device's. A portal that was already compromised when that first policy was proposed could put its own key there,
then forge that device's results.

The window is narrow:

- It's open only until the first policy naming that device is approved. After that the key is pinned, and a
  portal compromised later can't swap it. A policy naming another key is refused, and no HTTP route removes a pin.
- It covers keys only. A substituted key can't widen what a ring installs, add a device, or run anything on the
  device itself.
- **You can close it.** Before approving a device's first policy, compare the fingerprint the signer's approval
  page shows ("first time this signer sees it") with `rem0te-agent.exe status` on the device. This is the same
  read-back as the approver roster ceremony. The portal's policy page shows the fingerprints too, but that copy comes
  from the portal.

**The sweep.** Every 60 seconds (`PATCH_POLICY_SWEEP_SECONDS`), the API looks at each active policy whose window is
open:

- If a deployment from the policy is still active, the sweep moves it on by one ring when the gate allows.
- Otherwise it proposes one new deployment for this window: the canary's offered, installable, policy-allowed updates,
  at most 20.

It runs once per window. `(policy, window)` is unique in the database, so a restart or a second process can't propose
twice. Each attempt is recorded on the policy and audited (`PATCH_POLICY_PROPOSED`, `PATCH_POLICY_REFUSED`).

- A paused deployment is left alone, and nothing new is proposed while it exists.
- A containment pause stops it on both sides.
- Devices in a later ring that aren't ready are left out of that ring's plan, each with the reason.
- `PATCH_POLICY_SWEEP=off` disables the sweep.
- From 0.306 the same pass judges every active Windows deployment's gates, so one past its failure threshold
  suspends without anyone opening it. From 0.312 (`pm.windows-ring-sweep-plan-refresh`) it asks the approval signer
  about a ring plan still awaiting approval at most once every five minutes per plan and at most 50 times a pass,
  plans asked longest ago first; in between the plan is judged as last stored, as when the signer cannot be
  reached. Opening a deployment still asks the signer on every read, and only the signer's signed plan approves one.

**Revoking** is one-way and lives on the signer. **Revoke** on the policy's page asks why in the console's
confirmation dialog (3 to 300 characters, the API's limit; marked destructive), then asks for a fresh sign-in. It marks
the policy revoked in the portal at once, cancels what hasn't been delivered, and asks the signer to revoke. The sweep keeps asking until
the signer confirms. The signer's operator can also revoke with `patch-policy revoke`. Either way the signer writes
`revocations/<id>.json` once and never rewrites it, and refuses every later plan.

From 0.192.2 a plan signed under a policy is handed to a computer only while the policy is still in force in the
portal. A sweep that was already proposing when you revoked can get one more ring plan signed before the signer
hears of the revocation. That plan is never delivered: its computers' targets are cancelled `policy_revoked` at
delivery (audited `ACTION_DISPATCH_BLOCKED`), and the next sweep closes its deployment. The same holds for automation
schedules and restart windows. A plan a computer already has still runs to its own result.

Policy refusal codes, from the signer: `policy_revoked`, `policy_expired`, `expiry_unknown` (0.63), `policy_not_active`, `policy_not_approved`,
`policy_digest_mismatch`, `policy_signature_invalid`, `computer_not_in_policy`, `class_not_allowed`,
`severity_not_allowed`, `kb_excluded`, `filter_mismatch`, `outside_window`, `ring_out_of_order`,
`ring_already_signed`, `ring_retry_limit` (three signings of one ring), `canary_not_effective`,
`canary_proved_nothing`, `gate_not_passed`, `evidence_mismatch`, `updates_not_proven`, `requester_mismatch`,
`reboot_not_allowed`, `paused`. From 0.34: `result_key_missing`, `result_key_not_pinned`, `result_signature_missing`,
`result_signature_invalid`, `result_wrong_device`, `result_wrong_plan`, `result_stale`, `device_key_changed`
([Signed results](#signed-results-034)).

## Feature upgrade policies (0.245)

A feature upgrade (Windows 10 to Windows 11, or one Windows 11 release to a later one) is never installed by a
patch policy, a deployment or *Install updates*. It changes what the computer is, not how patched it is, so it has
its own policy kind, made on purpose and never on by default. **In 0.245 a feature upgrade policy installs nothing:
installing a feature update has not been validated on a real computer, so the run fails closed and says so.** It is
built so that the approvals, the eligibility and the refusals are real now, and the install is the one missing piece
(roadmap `pm.feature-upgrade-agent-install`, proven by `pm.feature-upgrade-lab-run`).

**What it is.** A patch policy document (`rem0te-patch-policy/1`) with one more signed field, `featureUpgrade`
(`{ version: 1, product: "windows11", release: "24H2" | "25H2" }`), and an `allow` that names the Upgrades
classification and nothing else. The two kinds never mix, and both the portal and the approval signer refuse a
document that tries: an ordinary policy, a company-wide or assignable policy's settings, a deployment's plan filter
(`UpdateFilter`) and the agent's own eligibility all refuse the Upgrades class as before
(a document naming it without a target is `invalid_policy`, as before 0.245); a feature upgrade document may
name only Upgrades (`feature_upgrade_allow`), has no canary (`feature_upgrade_staging`; each computer is judged on
its own), no separate restart window or RustDesk-session exception (`feature_upgrade_restart`; a restart is the
install window's own rule, *never* or *if required inside the window*), and always expires, at most 90 days out
(`feature_upgrade_expiry`). Every document without the field keeps its bytes and digest. Only Windows 11 24H2 and
25H2 are offered as targets, the releases still in servicing for Home and Pro on Diagnostics' end-of-servicing table.

**Who may create one.** `POST /patching/feature-upgrades` takes the business, a name, the release, the computers
(up to 25), the window, the restart rule, an expiry and a reason. It asks for the same as any patch policy: a fresh
sign-in (`patching.policy`), the author's reach and the high-risk access decision on every computer, the signed
channel and an enrolled identity, and **two approvers on the approval signer** (or the signer's direct mode, as for
any policy). It takes no `allow`, no `neverExpires` and no restart window: a request carrying one is refused. A
signer older than 0.245 refuses the document outright, and the portal says so first (`SIGNER_TOO_OLD`). The
signer's approval page says *Feature upgrade policy*, the target, and that nothing is signed under it. A computer may
be in one feature upgrade policy at a time (`COMPUTER_IN_POLICY`); it stays in whichever patch policy patches it, since
a feature upgrade policy holds no device's patching. Detail and revocation are the ordinary policy routes;
`GET /patching/feature-upgrades?businessId=` lists them, and they no longer appear in the patch policy list.

**Eligibility, from what each computer reported** (`patching/feature-upgrade.ts`). Nine checks, each *pass*,
*fail* or *unknown*, and a computer is eligible only when every one passes: **unknown is never eligible**.

| Check | Passes when | Read from |
|---|---|---|
| Windows release | A client Windows 10 version 2004 or later (build 19041+), or a Windows 11 build older than the target. Server, LTSC and the target or later fail | Inventory caption and build |
| Architecture | 64-bit x64. 32-bit fails; ARM64 is not covered in this release | Inventory |
| TPM 2.0 | A TPM present, ready, specification 2.x | The latest *Secure Boot and TPM* check |
| Secure Boot | On, or capable but off (Windows 11 needs the capability). Legacy BIOS fails | The same check |
| Memory | At least 3,800 MB as Windows reports it (a 4 GB computer reports a little under 4,096) | Live sample |
| Storage | A Windows drive of 64 GB or more, with 20 GB free | Live sample |
| Processor | At least 2 cores at 1 GHz | Inventory |
| Offered by Windows Update | Windows Update offers *Feature update to Windows 11, version* the target, in the Upgrades class | The signed agent's latest scan |
| Who manages its updates | Windows Update alone (no WSUS, Windows Update for Business, MDM or Configuration Manager) | The same scan |

A fact never collected, or older than 30 days, is unknown. Whether a processor is on Microsoft's supported list
cannot be judged from a model name, so it passes only on Windows Update's word: Windows offers the feature update
only to a computer its own compatibility check accepts. *Not offered* is unknown, never *fail*, because an
unsupported processor, a compatibility hold and an offer not made yet look the same from here.
`GET /patching/feature-upgrades/eligibility?businessId=&release=` returns every visible computer's checks, and
marks the ones whose Windows is out of servicing (the same table as above) as the computers a feature upgrade is for.

**What happens.** At creation every computer must be eligible: one that is not is refused with its reasons
(`FEATURE_UPGRADE_INELIGIBLE`) and nothing is proposed. After approval, the sweep runs the policy's window like any
other, with the same containment, blackout and author checks, judges each computer again from what it reports now,
and records the outcome once per window (`PATCH_POLICY_REFUSED`, code `feature_upgrade_unvalidated`): which are
eligible, which are refused and why, and *Nothing is proposed: installing a feature update has not yet been validated
on a real computer*. It never opens a deployment, never asks for a plan and never schedules a restart. Behind that,
the approval signer refuses every plan under a feature upgrade document before anything else
(`feature_upgrade_unvalidated`), so a portal that tried would get nothing signed, and the agent refuses the Upgrades
classification whatever a plan says (`excluded_classification`, `internal/patch.Eligible`).

**What it does not do yet.** It upgrades no computer. The agent has no path that installs a feature update; adding
one through the Windows Update Agent (download, install, the restarts a feature update needs, the rollback window)
needs a real Windows 10 to 11 run before it is trusted. A document is version 1: when a later release can run a
feature upgrade it will need a new document and a new approval, so a policy approved now never starts doing more than
its approvers were shown. From 0.247 the routes above have a console page (below). Tests: `unit-feature-upgrade.mjs` (CI) and the feature upgrade section of `e2e-patch-policies.mjs`
(scratch database, simulated agent); none on a real computer.

### The Feature upgrades page (0.247)

**Patching → Feature upgrades** (`/patching/feature-upgrades`, a tab of Patch management, Advanced mode, with *View
devices*) draws the routes above; it decides nothing itself (§246, `pm.feature-upgrade-console`).

- **What a policy does, in the server's words.** Every response of the three routes and the policy detail carries
  `unvalidated`, the server's own sentence that no feature update is installed (`FEATURE_UPGRADE_UNVALIDATED`). The
  page draws it at the top, on every policy row, in the form, in the confirmation and on the policy's own page, and
  only once a response has carried it: no sentence of the page's own says what happens to a device. No button
  starts anything but a proposal to the approval signer.
- **Policies.** Each row has its status as a word (*Awaiting approval*, *Approved*, *Expired*, *Revoked*,
  *Rejected*; *Approved* is not drawn as a success, since nothing runs under it), the target, the number of devices,
  the window, the expiry, the next window and the last window's outcome: the server's `code`
  (`feature_upgrade_unvalidated`), its message, and each device judged *Eligible* or *Not eligible* with its
  reasons. The name opens the ordinary policy page, which for this kind shows the target, the window, the reason, the
  approvers, the devices, the digest and the windows' outcomes, and leaves out the class, staging, restart,
  device-state and deployment rows an ordinary policy has. Revoke is the ordinary one-way route.
- **Eligibility.** For the target release chosen, every device the viewer can see, *Eligible* or *Not eligible*, an
  *Out of servicing* badge with the end date where it applies, and the nine checks, each *Pass*, *Fail* or *Unknown*
  with the server's reason. Unknown is never drawn as a pass.
- **Proposing one.** Drawn only to a Platform Admin, a Business Owner, a technician or someone with *Request
  actions* (`actions:request`); the high-risk access decision on each device is still the server's. Only devices
  eligible now can be ticked; *Add from group* reads a device group's members once and adds only the eligible ones,
  saying how many were left out. The form takes a name, the release, the window, an expiry of 1 to 90 days (no
  *never*) and a reason. It sends no restart rule, so the document carries `reboot: "never"`; the API still accepts
  the other rule from a direct caller. Proposing asks first (the console's confirmation, quoting the server's
  sentence), then for a fresh sign-in, as any policy. A refusal is shown as the server sent it: its code, its
  message, and for `FEATURE_UPGRADE_INELIGIBLE` each device's reasons.

Tests: `unit-feature-upgrades.mjs` (CI) holds the page's releases, checks and limits to the API's and the words it
draws; `e2e-ui.mjs`'s `featureUpgradesUi` (CI, axe on every page it opens) drives the page at both widths and in
both themes against a scratch API with no approval signer, so its proposal ends in `APPROVAL_SIGNER_NOT_CONFIGURED`.
No real Windows device and no real signer were involved.

## Restarting after updates

0.34 adds one restart rule to update plans. It is a closed parameter, `reboot`, with two values and nothing beside
them: no delay, time, message or command can be chosen.

| Rule | What the device does after installing |
|---|---|
| `never` (the default everywhere) | Nothing. A pending restart stays pending until someone restarts the device |
| `if_required_in_window` | Only if Windows then reports a restart is required, it schedules one through the same path as [`windows.reboot.schedule`](approved-actions.md#maintenance-actions-032): `shutdown.exe /r /t 900` with the same fixed warning, so the person at the device has **15 minutes** to save their work. Programs still open then are closed without saving |

You choose the rule on a deployment, on **Install updates** from a Patches tab, and on a patch policy. Every ring plan
carries it, the approval page shows it, and the approvers sign it.

**When the device does not restart.** It reports `restart: restart_deferred` with a reason, and leaves the device
as it is. The install plan itself does not retry; the update stays *restart required* and the next ring waits. From
0.54, a policy with a [restart window](#restart-windows-054) asks for the restart again in that window.

| Reason | When |
|---|---|
| `remote_session_open` | A technician was connected through RustDesk when the install finished (a signed-in Windows user never counts) |
| `session_state_unknown` | The agent could not tell whether one was. "Cannot tell" counts as open, as for maintenance actions |
| `window_closed` | The restart, 15 minutes after the install finished, would fall after the plan's signed window closes |
| `restart_already_scheduled` | Windows already had a restart or shutdown pending. It is not replaced |
| `install_uncertain` | The installer did not report every result. Restarting under it could interrupt it |
| `schedule_failed`, `no_maintenance` | Windows refused the schedule, or the agent can't schedule restarts |

It also reports `not_required` when Windows needs no restart, or when nothing was installed (a restart already
pending for something else isn't this plan's to make). The checks run in that order: outcome, pending restart,
window, sessions, then the schedule. The session check is made once, when the restart is scheduled; someone who
connects in the 15 minutes after sees the Windows warning.

**Proof the update took effect.** A scheduled restart is reported as scheduled, not as done. The portal then asks
the device for a patch scan due two minutes after the restart time, and the canary gate opens only when that scan
shows each update effective and no restart pending. A restart that never happened (canceled with
[*Cancel a scheduled restart*](approved-actions.md#maintenance-actions-032), or blocked by Windows) leaves the gate shut.

The **Windows Update script still never restarts** (`wua.ps1`, §15); the only restart is the agent's own
`shutdown.exe` call that `windows.reboot.schedule` uses.

> **Not proven on Windows.** The in-window restart has been tested against a simulated Windows only; it has not yet
> run on a real Windows computer. Try it on one canary you can watch before giving it to a policy.

## Restart windows (0.54)

> From 0.60 a restart window can also be set without a patch policy — on a customer, a device group or one
> device — for devices whose updates are installed some other way. See [Restart windows](restart-windows.md).
> A device in a patch policy with its own restart window is restarted by that policy only.

**Who stops a restart.** Only a technician connected through RustDesk (`rustdesk.exe --cm` running), or the agent
not being able to tell. **A signed-in user does not stop the restart. They see the 15-minute warning, and unsaved
work is lost.** People leave themselves signed in, so "someone is signed in" would mean "never restarts".

A patch policy, or a company-wide or assignable one, can have a **restart window** beside its install window. It is
part of the signed document, so the approvers approve it, and it uses the same three window shapes (weekly, monthly
weekday, day of the month).

| Restart rule | What happens inside the restart window |
|---|---|
| *No restart window* (the default) | Nothing. The install window's own rule (`never` / `if_required_in_window`) still applies |
| *Restart if required* (`if_required`) | Each device in the policy that Windows says needs a restart is asked to restart. The plan carries `onlyIfRequired`, so the device reads Windows' pending-restart state again when the plan runs and does nothing if none is pending (`no_change`, `no_restart_required`) |
| *Maintenance restart* (`always`) | Every device in the policy is restarted once per window, whether or not Windows asks |

**How it runs.** The policy sweep asks the approval signer for one `windows.reboot.schedule` plan per device,
signed under the policy, with no person approving it. The signer signs it only if all of these hold, and refuses
with the code otherwise:

- the policy has a restart window and a rule it knows (`restart_not_in_policy`, `restart_rule_unknown`);
- the warning is the fixed 15 minutes, and `onlyIfRequired` is there exactly for *if required*
  (`restart_params_not_allowed`);
- the exception below only if the policy has it (`override_not_allowed`);
- one device the policy names, unchanged since approval (`computer_not_in_policy`), requested as the policy's
  author (`requester_mismatch`), naming the policy and no deployment or update (`bad_display`);
- the restart — the plan's last moment plus the warning — falls inside the restart window, and the plan runs at most
  two hours (`outside_restart_window`);
- no other restart plan of that device is still open in this window, and at most three were signed in it
  (`restart_already_signed`, `restart_retry_limit`).

**A deferred restart is asked for again.** If a technician was connected through RustDesk (or the device could not
tell), the sweep asks again 15 minutes later in the same window, up to three attempts, and again in the next restart
window. Each policy restart plan is valid for 15 minutes, so the previous one has closed on the signer before the
next is asked for. A plan the device never picked up (asleep or off) is asked for again the same way: from 0.194.3 the
sweep closes the lapsed plan itself, where before it waited for the device's next heartbeat, often days later, and so
never asked again in that window. A device that is off for the whole window is tried in the next one. The policy page lists every
attempt (**Restarts under it**). The 0.34 install-window rule is unchanged: it does not retry by itself.

**The RustDesk exception.** At the owner's request ("there should be an override exception checkbox") a restart can
carry `ignoreRemoteSession: true`: *Restart even if a technician is connected through RustDesk (their session is
dropped)*. This reverses, for that one request, the 0.32/0.34 rule that a restart never happens while a RustDesk
session is open.

- It is never ticked by default, and is present in the plan only when ticked; plans without it keep their bytes.
- The agent honours it only from the signed plan, and only skips the session check. The 15-minute warning always
  shows.
- On a policy it covers the policy's restarts in the install window and in the restart window, and the approvers see
  it. The signer refuses it under a policy that does not have it.
- The audit records that it was asked for (`ACTION_REQUESTED`) and used (`ACTION_RESULT`, with how many sessions were
  open). Tasks and the policy page say *restarted although a technician was connected through RustDesk*.
- It does not apply to the RustDesk service restart (`windows.service.restart` / `windows.service.control`), which
  still waits for no session.
- It needs the 0.54 agent. An older agent refuses a plan carrying it (`params_not_allowed`), and the portal refuses
  the request first (`ENDPOINT_NOT_READY`). Publish the agent before anyone uses it.

**Where it is shown.** The policy list and the company-wide list say the schedule in words, for example *Installs:
2 days after the second Tuesday of each month 22:00–04:00 America/New_York · Restarts: if required, Sundays
02:00–04:00 America/New_York*. The policy page shows the next restart windows and the restarts asked for. Each
device's Patch policy card says *Restart planned for …*, or when the next restart window opens.

> **Not proven on Windows.** Restart windows, *only if required* and the exception have been tested against the
> simulated agent only.

## Notices to the person at the device, and deferral (0.253)

A patch policy can tell the person signed in at each device that it is about to install updates, or restart in its
restart window, and let them put it off a limited number of times. It is **off** for every policy until someone
turns it on: a policy made before 0.253, or without the setting, installs and restarts exactly as before.

**The setting.** On the policy form, or *Notices to the person at the device → Change* on the policy page:

| Field | What it means | Bounds |
|---|---|---|
| Before installing updates / before a restart | Which of the two the person is told about | either or both |
| Times the person may put it off | Deferrals of one notice; 0 is a notice with no choice | 0–10 |
| Each time, for | How long one deferral lasts | 15 minutes to 3 days |
| Deadline | Hours after the *first* notice; after it no deferral is accepted and the policy goes ahead | 1–336 |
| If no one could be notified | Go ahead as planned, or wait until the deadline | |

The setting is the portal's own, kept beside the signed policy document, not in it: it can only hold a device back
from a plan the policy would otherwise propose, never widen what the approval signer signs. So changing it needs a
fresh sign-in (*patching.policy*) and the same people as revoking the policy, but no new approval. It is audited
(`PATCH_USER_NOTICE_SETTINGS_CHANGED`, before and after). A company-wide or assignable policy keeps it on the series,
so every revision uses it.

**What happens on the device.** The tray (0.36) in each signed-in session shows a Windows message box:
*Acme IT is about to install Windows updates on this computer (Weekly patching). Save your work. Put it off for 4
hours? Yes: put it off (you can do this 2 more times, and not past Wed 23 Dec 09:00). No: go ahead as planned.* With
no deferrals left it only informs. The signed agent's tray asks its SYSTEM tray host, which answers the portal with
the device secret and the account the host read from the session's token (never the tray's word); the standard
agent's tray answers with its per-user tray key. A tray holding the per-computer key names no account, so it is
offered no notice: a deferral records who asked.

**Who decides.** The API, never the device. `POST /tray/notice` reports *shown*, *defer*, *continue* or *cannot show*;
each deferral is checked against the policy's count, length and deadline (`DEFERRAL_LIMIT`, `DEFERRAL_DEADLINE`,
`ALREADY_DEFERRED`, `NOT_SHOWN`, `NOTICE_STALE`) and taken by one conditional update, so two sessions cannot both defer
the same round. A deferral never runs past the deadline (also a database CHECK). One open notice per device and kind
carries across windows, deployments and revisions, so waiting for a new window does not reset the count or the
deadline.

**What the sweep does.** Before a ring plan, for each device that is otherwise ready:

- a notice is issued and the ring **waits**, at most 15 minutes a round, for the person (`awaiting_person` on the
  policy page);
- a device the person deferred, or one held because no one could be notified and the policy waits for the deadline,
  is **left out** of that plan with the reason, like any device not ready. It is offered the policy's next deployment.
  The canary cannot be left out, so a deferred canary holds the ring (`canary_deferred`);
- the device **goes ahead** when the person chose to, when the notice was shown and not answered by the end of the
  round, when no one could be notified and the policy goes ahead, or at the deadline. At the deadline it is audited
  as `PATCH_FORCED_AFTER_DEADLINE`.

The restart window does the same before each `windows.reboot.schedule` plan. Windows' own 15-minute restart warning
still shows after it.

**Not notified is never "notified".** A notice is counted as shown only when a tray in a signed-in session said so,
just before drawing it, and a tray whose window could not open takes that back (*cannot show*, with why). When no
tray shows the notice in its round (no one signed in, or the tray is not running) the notice is recorded as *Not
notified* with the reason and audited once (`PATCH_USER_NOT_NOTIFIED`), and the policy's choice applies. While a
device is held for the deadline, someone who signs in later is still shown the notice, and a new round starts for
them.

**Where it is shown.** The policy page lists its notices; each device's Patches tab has *Notices and deferrals*
(drawn only once a policy has notified someone there): who deferred, when, until when, how many remain, and how
each notice ended. Every deferral is audited (`PATCH_USER_DEFERRED`; a refused one `PATCH_USER_DEFERRAL_REFUSED`).
The Windows account is on the deferral record, never in the audit log.

**A changed setting.** An open notice follows the policy's setting as it is now: raising the deferrals from 2 to 3
gives the person one more. From 0.301 a notice keeps the limit and deadline rule it was issued under, and a
**closed** notice is shown against those (*Deferred 2 of 2 … The limit is the one it was issued under*), so a
setting changed afterwards does not rewrite what happened. A notice closed before 0.301 has none stored and says
its limit is the policy's setting now.

> **Not proven on Windows.** The notice has been tested with Go unit tests of the tray's protocol and words, and
> end to end against the API on a scratch database with the tray simulated over its real routes. From 0.255.1 the
> policy sweep itself is driven with notices on, through the approval signer and the simulated agent
> (`e2e-patch-policies.mjs`): a ring waiting for the person, a deferred canary holding it, a deferred device left out
> of the signed plan, a device no tray told held until the deadline under one policy and going ahead under another,
> both held devices in the next plan at the deadline, and the restart window waiting. The console's fields, the
> policy page's card and the device's *Notices and deferrals* run in a real browser with axe (`e2e-ui.mjs`). The
> message box has not been shown in a real Windows session (`pm.user-deferral-windows-validation`).

## Blackout windows (0.117)

A blackout is a date range in which nothing planned changes a customer's devices: a quarter close, a go-live, a
holiday when nobody is on call. Set one on the **Patching** page, in the *Blackout windows* card, for the customer
you're looking at. A Platform Admin can also tick *Every customer*.

While a blackout is in force, the portal holds:

- every Windows update install: a deployment ring, a patch policy's rings, a company-wide policy's revisions, and an
  install from a device's Patches tab;
- every software deployment ring;
- every plan made under an approved schedule: a patch policy, an automation schedule or a restart window.

Held means the portal neither asks the approval signer for the plan nor hands an already-signed one to the device. A
sweep skips quietly and says why on the policy or schedule (*The blackout "Year end" holds …*). A plan that was
signed before the blackout began waits and goes at the first check-in after it ends, if its window is still open. If
its window closes first, it expires unrun, as under a containment pause; ask for it again.

It does **not** hold:

- a person's own request for a single action on a device's Actions tab (a service restart, a restart, logs, one
  software install). Someone is deciding that now;
- a plan the device has already received. It runs as signed;
- anything on the approval signer or the agent. **The blackout is the portal's alone.** The signer and the agent
  have no idea it exists, so it is a scheduling guard, not a security boundary. Containment
  (*Pause actions*) is the control for "nothing may run".

Rules:

- At most 31 days each, starting within 400 days, at most 50 not yet over per customer. Times are entered in the
  browser's time zone and stored in UTC.
- A blackout is never edited. End it and set another.
- **Setting one never asks you to confirm it is you**: it only holds work back. **Ending one early, or cancelling
  one that hasn't started, may ask** (*Settings → Confirm it is you → Ending a blackout window*,
  `patching.blackout`, off by default), because what it held then goes ahead.
- Who: the people who may set the customer's restart window. That means a Business Owner, a technician whose
  assignment grants `computers:edit` and `actions:request` over the whole customer, or the MSP. A blackout for every
  customer is a Platform Admin's to set and to end.
- Both are audited: `PATCH_BLACKOUT_SET` and `PATCH_BLACKOUT_ENDED`.

| Code | Meaning |
|---|---|
| `BLACKOUT_ACTIVE` | A blackout holds this customer: the plan wasn't asked for. The message names it and when it ends |
| `BLACKOUT_TOO_LONG` | Longer than 31 days |
| `BAD_BLACKOUT_TIME` | The end isn't after the start, it's already over, or it starts more than 400 days ahead |
| `BAD_BLACKOUT_NAME` | The name is empty, over 120 characters, or holds a control character |
| `TOO_MANY_BLACKOUTS` | 50 not yet over for this customer already |
| `BLACKOUT_OVER` | Ending one that has already ended |

> **Not proven on the fleet.** `e2e-blackouts.mjs` holds a signed plan through two check-ins, releases it when the
> blackout ends, and shows a redelivery and a person's own request going through. It runs against the approval signer
> and the simulated agent. Recurring blackouts (every month-end) are not built.

## KB and CVE references (0.118)

Each update a device is offered shows its KB number and the CVE ids Microsoft attaches to it, as links:

- **KB5034441** opens Microsoft's support article, and *Catalog* opens the Microsoft Update Catalog entry;
- each **CVE** opens Microsoft's Security Update Guide (the NIST National Vulnerability Database is offered in the
  search below).

They appear on a device's **Patches** tab, wherever an update is listed. Links open in a new tab, and Rem0te fetches
nothing from those sites.

**Find an update by KB or CVE** (the first card on the **Patching** page) answers *which of my devices still need
this?* Type `KB5034441`, `5034441` or `CVE-2024-21351`. With a customer chosen it looks only there; without one, at
every customer you can see. It lists:

- **Still offered**: each device whose last Windows Update scan offered an update carrying that KB or CVE, with the
  update and when the device reported;
- **Installed** (KB only): each device whose Windows Update history records installing it. Only the signed agent
  reports history;
- **Unknown**: how many Windows devices have never reported Windows Update. They may need it too.

Where the numbers come from, and what they do not say:

- Windows Update's own answer on the device (`KBArticleIDs`, `CveIDs`). Rem0te keeps no vulnerability feed and asks
  no outside service.
- **A device missing from *Still offered* is not proof it is patched.** It may not have scanned since, or Windows
  Update may not offer the fix to it at all (another product, a superseding update, or WSUS deciding).
- An update that names no CVE is not "no vulnerability"; most non-security updates name none.
- A device reports CVE ids only from agent 0.118 on. Until its next scan after that, its updates show KB numbers
  only, and a CVE search does not find it.
- The search needs *View computers*, sees only the devices you can see, and changes nothing. At most 500 devices per
  list.

| Code | Meaning |
|---|---|
| `BAD_REFERENCE` | Not a KB number (`KB` and 4–10 digits) or a CVE id (`CVE-yyyy-nnnn`) |

> **Not proven on Windows.** Reading `CveIDs` has run only in tests and against a simulated agent: no real Windows
> Update scan has reported one yet.

## KB holds (0.169)

A KB hold says "do not install this update here until a date": one KB number,
a scope, a reason and an expiry. Use it when one update breaks something on
some devices and the rest of the month's updates should still go out. It is
**Patching → KB holds**, on the customer you pick.

- **Scope.** One device, a device group, a site, or every device of the
  customer. Never another customer: a group, site or device of another
  business is refused, and the database refuses it too.
- **Reason and expiry.** 3 to 500 characters, and 1 to 90 days. A hold is
  never edited: end it and set another.
- **Affected devices.** Each hold lists the devices it covers (that you can
  see) whose last scan offers the KB.

**What it holds.** The portal never asks the approval signer for an update
install that names a held KB on a device the hold covers:

| Where | What happens |
|---|---|
| A deployment ring | Refused with `KB_HELD` (which KB, on which device, until when). Leave the device out of the ring, or end the hold |
| *Install updates* on a device's Patches tab | Refused with `KB_HELD` before anything is stored |
| A patch policy window (and a company-wide policy's revisions) | A new deployment leaves every held KB out. One ring plan names one list of updates, so a KB held on one of the policy's devices waits this window for all of them. A later ring leaves a held device out, with the reason; a held canary stops the ring (`kb_held`) |

A plan already handed to a device runs as signed. **A hold never allows
anything that was not already allowed**: the approval signer, the signed
policy document and the agent know nothing of it, so it cannot widen what a
policy installs.

**Who.** A Business Owner over their customer; the MSP; a technician whose
grant carries Edit computers and Request actions over the whole customer (or,
for a one-device hold, over that device); a member with both on the one
device. Setting a hold may ask you to confirm it is you (*Settings → Confirm
it is you*, `patching.kbhold`, off by default). Ending one early never asks.
Both are in the activity log (`PATCH_KB_HOLD_SET`, `PATCH_KB_HOLD_ENDED`),
without the reason's text. An expired hold stops holding at its expiry; the
patch policy sweep records the end.

## Each device's effective patch policy (0.169)

A Windows device's Patches tab has an **Effective patch policy** card, read
only:

1. **Which source won, and why the others lost**, in order: the device's own
   setting (*Exclude*, or *Use policy X*), a policy made by hand that names
   the device, the customer's company-wide policy, nothing. A device set to a
   policy that was retired is patched by nothing until its setting changes.
2. **The next eligible window**: the covering policy's next windows, with any
   blackout taken out. A window wholly inside a blackout is skipped; one that
   overlaps one starts when it ends, or stops when it starts.
3. **The KB holds in force on the device.**
4. **Excluded: managed elsewhere**, when the device's last scan says WSUS, a
   Windows Update for Business policy, an MDM (Intune) update policy or
   Configuration Manager manages its updates. Rem0te makes no update plan for
   such a device: a deployment refuses it when it is made, and from 0.169 any
   later ring that still names it is refused too (`MANAGED_ELSEWHERE`), so no
   plan is stored. Its agent would refuse one anyway.

## Each device's state, in words (0.169)

A deployment's page shows each device's state with a word and a sentence, and
a count of each; a policy's page shows the same for its latest deployment.

| State | Means |
|---|---|
| Verified | A scan after the install no longer offers the updates, and no restart is pending |
| Installed, not verified | The device said it installed them; a later scan will verify it. **An install answer alone is never Verified** |
| Reboot pending | Installed; takes effect after a restart |
| Deferred | Not now: the window closed, a RustDesk session was open, a blackout or a hold held it, or the restart was deferred |
| Offline | Silent for more than 30 minutes while the plan waited, or when its window closed |
| Failed | An update failed, the device refused the plan, or it did not run for another reason |
| Managed elsewhere | Excluded: another tool manages its updates |
| Awaiting approval, In progress | On the approval signer; or handed over and waiting for the answer |
| Nothing applied, Canceled, Not planned, Unknown | None was offered; canceled before it ran; not in this ring's plan; or the outcome is uncertain (reconcile it) |

## Setting it up

Staged patching needs [approved actions](approved-actions.md#setting-it-up) to be set up already: the approval signer,
its roster, and `approval/keys.json` in the signed repository. [Patching setup](patching-setup.md) is the
production order, with a live pre-flight. On top of that:

1. Build and publish the **0.27 signed agent** (`windows/rem0te-agent.exe`) through the offline-signed update chain.
   Agents report `windows.update.install@1` in their heartbeat once they run it.
2. Give the devices time to scan, or press **Scan now** on a device's **Patches** tab.
3. Choose a canary that's representative, is offered the updates, and that someone can restart.

There are no new server settings.

## Linux rings (0.261)

A Linux deployment uses the same rings as a Windows one: a soak time, the
failures a ring may have, automatic suspension, and pause, resume and cancel
with a reason. It is a deployment record of its own platform: the Windows
pages and routes never show or change one, and **Patching → Linux patching →
Linux deployment rings** shows only Linux ones. What differs is what a ring
waits for, and three Linux settings.

**Ring kinds.** Each ring is a canary (at most five computers), a pilot, a
production ring or a custom ring with a name. The first ring is open when the
deployment is created; **Open ring N** opens the next one when the one before
passed its gate.

**The gate.** A ring passes when every computer in it:

1. installed, and its package database shows every version the transaction
   named (the install result's `verified: true`, `verifiedBy: "package-db"`;
   an exit status alone never counts);
2. sent a signed scan after that install; and
3. when the deployment asks for one, passed a Linux health check after it
   (the package database's own check is ok and no package manager lock is
   held);

and the soak time has passed since the last of those.

| Gate reason | Meaning |
|---|---|
| `in_progress` | A computer has not installed, been scanned again since, or passed a health check since |
| `verification_unknown` | A computer's install has no verification, or its health check could not tell. **Unknown never passes**: install again or look at the computer |
| `too_many_failures` | Failed and unknown computers together are more than the threshold. **The deployment suspends itself**, with the reason shown |
| `soaking` | Passed; the soak time has not elapsed (the console shows the time left) |
| `passed` | The next ring may be opened |

Resuming does not promote past the failed ring: still over its threshold, it
suspends again. From 0.306 the patch policy sweep applies this to unopened
deployments too, auditing it once.

**Per-site concurrency.** At most this many computers of one site in
maintenance at once (an install, a reboot or a service restart in flight).

**Redundancy groups.** A named group of computers that serve the same thing
(two database replicas, a pair of load balancers). Never two members of one
group in maintenance at once. Each computer of a ring shows whether it may
start now, and why not ("Redundancy group postgres: db1 is in maintenance").
A reboot request is refused while its computer is held
(`RING_HOLDS_REBOOT`), and so is an install request (`RING_HOLDS_INSTALL`,
`pm.linux-install-ring-wiring`).

**Manifests per distribution.** Each ring lists its computers grouped by
package manager, distribution, version and architecture (Debian 12 amd64 apart
from Debian 12 arm64 and Ubuntu 24.04), with the pending packages and the
candidate version each group's scans report. The exact transaction for each
computer is its install plan's manifest.

## What has been proven, and what hasn't

| Level | State |
|---|---|
| **Fixture-tested** | Yes. The Go packages `internal/patch` and `internal/action` test eligibility, manager detection, the parsers' refusal of answers for unrequested updates, every per-update state, crash → unknown, the Windows Update lock, replay, and a second process seeing `in_progress`. `wua.ps1` is parsed by PowerShell in the tests and checked for banned cmdlets. `e2e-staged-patching.mjs` (59 checks) runs the portal, the signer and the agent's real decision code against a simulated Windows Update and registry: posture, deployment refusals, the canary, restart → effective, a three-device ring with a crash and a failure, auto-pause, resume and retry, identity change, a tampered ring plan, and cancel |
| **Fixture-tested (0.32)** | Yes. `unit-patch-policy.mjs` (114 checks) covers every policy refusal, the window arithmetic across DST in several zones, and the signer's policy records. `e2e-patch-policies.mjs` (75 checks) covers: a one-device install through two approvals to effective; no button on a standard-agent device; a policy approved by passkey; the sweep proposing the canary inside the window; the agent installing only the policy's class; ring 1 signed automatically only after the canary was effective; the signer refusing widened rings, a disallowed class, a wider filter, out-of-window plans, a skipped canary, an altered digest, a non-author requester, expired and revoked policies, and a containment pause; and no duplicate after an API restart. Go tests cover the agent's `allow` filter |
| **Fixture-tested (0.34, restart rule)** | Yes, for the restart rule. Go tests: the closed rule, the shared scheduling path and fixed warning, never under *never*, and every deferral (session open, cannot tell, window closing first, a restart already pending, an uncertain install, nothing installed). `e2e-staged-patching.mjs` (94 checks) adds: restart in the window, scheduled, the simulated restart (`rem0te-action-sim -fire-restart`) and the post-restart scan to *effective* and a completed deployment; an open session and a closing window each deferring with nothing scheduled. `e2e-patch-policies.mjs` (84 checks) adds a *never* policy's signer refusing a restart plan (`reboot_not_allowed`), and an in-window policy signing one |
| **Fixture-tested (0.34, signed results)** | Yes. Go tests (`internal/devsig`, `internal/action`) cover creating the key once under concurrency, an unusable key file, signing and opening (forged, claimed key, altered, cross-domain), every journaled result signed, and replay returning the same signature. `unit-patch-policy.mjs` (151 checks) covers forged, replayed, cross-device, cross-plan, stale, malformed and missing signatures, an unsigned canceled target, a pre-0.34 policy, and `result_key_missing`. `unit-approval-signer.mjs` (99 checks) covers the pin on approval, `device_key_changed` at proposal and at signing, the ledger's plan hash, and `device-key list/forget`. `e2e-patch-policies.mjs` (89 checks) covers the portal refusing a canary without a key, the key bound from the agent's own scan, the stored signature equal to the agent's, five forged canary successes refused, and the genuine one opening ring 1 |
| **Fixture-tested (0.50, company-wide policies)** | Yes, against the simulated agent only. `unit-patch-assignment.mjs` (62 checks) covers the ring builder (canary choice, rings of at most 25, keyless devices only in the last ring, the 101 cap, stable order), the membership fingerprint, every revision decision and its bounds, and the setting's parser. `e2e-patch-assignment.mjs` (68 checks) covers a company-wide policy built from the customer's devices with the left-out reasons; a new device joining by revision no sooner than the per-customer bound, and no further revision when nothing changed; nothing revised mid-ring; Exclude dropping the device by revision; *Use policy X* moving a device to an assignable policy in one revision pass; another customer's policy refused by the API and by the database trigger; the one-live-row index and the setting's CHECK; the setting audited before and after and needing a fresh sign-in; a hand-made policy refused over a covered device (`COMPUTER_IN_POLICY`); signed mode, where the old revision keeps running until the new one is approved; renewal before expiry; and retirement. `e2e-patch-policies.mjs` (100 checks) and `e2e-staged-patching.mjs` (100 checks) still pass |
| **Fixture-tested (0.52, progress and scheduling)** | Yes, against the simulated agent only. `unit-task-progress.mjs` (59 checks) replays the DEWEY-WKS2022 timeline through the lifecycle builder (queued, handed out with four deliveries, overdue at 30 minutes, restart required with eight updates and the HRESULT text) and covers every task kind, the scheduled, approval, containment and quiet-device states, ordering and the schedule arithmetic. `e2e-task-progress.mjs` (58 checks) covers an install from request to restart required, overdue, the Tasks page's scope, Schedule restart as a `windows.reboot.schedule` plan and the scan requested after it, a scheduled install signed with its `notBefore`, nothing handed out before it, the agent refusing it early (`not_yet_valid`) and running it after, cancel touching only undelivered targets, and a scheduled ring |
| **Fixture-tested (0.169, holds and states)** | Yes, against scratch databases only. `unit-kb-holds.mjs` (73 checks) covers the hold's parsing, coverage never across a customer, the sweep's choice, every device state, precedence and the eligible window. `e2e-kb-holds.mjs` (50 checks) covers who may set a hold, the step-up, the audit row without the reason, the affected devices, `KB_HELD` on a ring and on *Install updates* with nothing stored, `MANAGED_ELSEWHERE` on a ring named before the device became managed with no plan stored, ending early, expiry, the database guards, the effective policy route and the deployment view's states. No real Windows device (`patch.pilot-real-windows`) |
| **Fixture-tested (0.253 and 0.255.1, notices and deferral)** | Yes, against scratch databases and the simulated agent only. `unit-user-deferral.mjs` (45 checks) covers the setting's bounds, every gate decision and every deferral refusal. `e2e-user-deferral.mjs` covers the setting's access and audit, the gate from `dist` and the tray over its real routes. `e2e-patch-policies.mjs` (0.255.1, 49 checks in its notices section) drives the sweep with notices on through the signer: `awaiting_person`, `canary_deferred`, a deferred device absent from the signed ring plan, *not notified* held until the deadline and going ahead under the other choice (each audited once), both held devices signed in the next plan at the deadline (`PATCH_FORCED_AFTER_DEADLINE`), and the restart window waiting. `e2e-ui.mjs` (0.255.1) opens the policy form's fields, the policy page's card (Change through the confirmation and step-up) and the device's *Notices and deferrals*, with axe, in all four combinations. Time is moved by shifting a notice's own timestamps, not by waiting. Never shown in a real Windows session (`pm.user-deferral-windows-validation`) |
| **Paired lab** (real Windows, real Windows Update, real authenticator) | **Not done.** The script hasn't run against a real Windows Update service. Classification IDs, result codes and pending-restart keys are as Microsoft documents them, not yet as observed |
| **Production-ready** | **No.** It needs the paired lab first: a canary, a WSUS-managed device, an update that needs a restart, and one that fails |

## Known limits

- Windows only, and Microsoft updates only. No third-party patching. Feature upgrades have their own policy (0.245),
  which judges eligibility and installs nothing yet (see above). Drivers (0.42) install as
  Windows Update offers them; there is no rollback of a driver from here.
- Installing a driver or a definition update (0.42) has been proven against the simulated Windows Update only. On a
  real device it is the same `IUpdateInstaller` call as any other update, unattended (`ForceQuiet`), but a driver
  that does stop to ask has not been seen yet.
- The in-window restart has not yet run on a real Windows computer. Its warning is Windows' own shutdown dialog. A
  policy can notify the person first and let them defer (0.253), for installs and for the restart window's restarts;
  the install window's own restart (`if_required_in_window`) is not asked about separately. A deferred install-window
  restart is retried only by a policy's restart window (0.54).
- A device the person deferred is left out of that ring's plan and installs with the policy's next deployment, which
  may be later than the deferral asked for (0.253).
- Uninstalling (0.252) is one KB on one device, where Windows allows it, and has not run on a real Windows computer.
  Servicing stack updates and permanent packages cannot be removed by anyone; a KB with more than one installed
  package is refused.
- Rings are chosen by hand for a deployment and for a hand-made policy. A company-wide or assignable policy (0.50)
  builds them in enrolment order. There is no grouping by model, site or role, and device groups are not a policy
  scope.
- A company-wide policy's settings are fixed for its life; to change them, retire it and create another. It names at
  most 101 devices.
- A change of a device's Patch policy reaches the signed policy only by revision, so it can take the debounce plus
  up to an hour (more if a deployment is running, and until two approvals in signed mode). Exclude takes effect at once.
- The Devices list doesn't show each device's patch policy; the Patches tab and the customer's policy view do.
- The session check sees RustDesk sessions only, once. A signed-in user, at the console or over Remote Desktop, does
  not stop a restart: they see the warning, and unsaved work is lost.
- A scheduled install (0.52) starts at the device's first check-in after its time, so up to a few minutes late, and
  not at all if the device is off for the whole window. Scheduling has not run on real Windows. (0.53 added monthly
  windows; 0.54 restart windows.)
- Under a policy, ring results are signed by the devices (0.34), and a forged result is refused. Each device's
  key is trusted on first use: the first time a policy names it, approvers vouch for it, and only a fingerprint
  read-back on the device proves it ([The trust-on-first-use window](#the-trust-on-first-use-window)).
- Under a policy, a device whose result is missing counts as failed, even one that was canceled before delivery.
- A device managed by WSUS or Intune is refused rather than coordinated with.
- Posture is device-reported, so a compromised device can misreport its own posture. It can't widen another
  device's plan, and it can't get anything installed that Windows Update doesn't offer it.
- A compromised portal can delay, cancel or withhold a ring, or misreport the gate *to you*. It can't sign a plan,
  add a device to a signed ring, or make a device install an update the plan doesn't name.
