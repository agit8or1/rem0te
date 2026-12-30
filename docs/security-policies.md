# Security policies

From 0.127 a **security policy** says what a device should have — antivirus on, the firewall on for every
network, the system disk encrypted, SMB 1.0 off and so on — and Rem0te reports whether each device it is
assigned to has it, from the device's [security findings](security-center.md).

**Policies run in audit mode only.** A policy reports; it changes nothing on any device. There is no
enforce mode to choose: the API refuses one (`MODE_NOT_AVAILABLE`) and the database refuses one (0118's
CHECK). Changing a device's settings from a policy is future work (roadmap `sec.enforcement`) and needs
the owner's decision first.

Open it at **Security → Security policies** (`/security/compliance/policies`), or from the *Security
policies* button on Security & Compliance. A device's **Security** tab shows the policy that applies to
it.

## A policy and its revisions

A policy is a name and a list of **settings**. Each setting names one security control from the catalog
and says *Required* or *Not required*. A control that is left out is not part of the policy.

Only controls that describe a setting can be named. A control that reports an observation, such as how
old Defender's signatures are, when it last scanned, whether the TPM is ready, how many local
administrators there are or how many Defender exclusions exist, cannot be required by a policy.

Every save is a new **revision**, numbered from 1, kept as it was saved and never edited. Each revision
has a digest: a SHA-256 over its settings in a fixed order. Saving the same settings again is refused
(*This revision says exactly what the current one says*). Every revision records who saved it, when and
why; the reason is kept with the revision and is not copied into the audit log.

**Export and import.** *Export revision* downloads a revision as JSON. *Import a revision file…* in the
editor loads one into the checklist; saving it makes a new revision through the same checks as any other,
with the same digest when nothing was changed.

### Templates

Two templates are offered as starting points. Choosing one fills the checklist; change anything before
saving. Neither is assigned to anything by itself.

| Template | What it requires |
|---|---|
| **Basic Endpoint Security** | Antivirus on and protected from tampering, the firewall on for every network, the system disk encrypted, User Account Control on, SMB 1.0 off, no Guest account and Secure Boot. On macOS: FileVault, the firewall and Gatekeeper. On Linux: an encrypted root filesystem and an active firewall. |
| **Standard Business Workstation** | All of the above, plus administrators prompted on the secure desktop, NTLMv2 only, Remote Desktop with Network Level Authentication, LSA protection, AutoRun off, no anonymous listing of accounts and shares, Defender's network protection, unwanted-app blocking and attack surface reduction rules, and PowerShell script block logging. On a Mac, System Integrity Protection and automatic security updates; on Linux, automatic security updates and SSH without root or password sign-in. |

The templates are written in Rem0te's own words and are aligned with Microsoft's public Windows security
baselines and Defender, firewall, BitLocker, SMB and LSA guidance, and Apple's Platform Security guide.
They reproduce no benchmark's text or numbering, and a device that meets one holds no certification.

## Assignments

A policy judges nothing until it is assigned. An assignment names where it applies:

| Assigned to | Which devices |
|---|---|
| Every device | Every device of every customer (a global policy only) |
| The whole customer | Every device of the policy's customer |
| A site | The customer's devices at that site |
| A device group | The group's members, static or rule-based, computed when read |
| An operating system | Windows, macOS or Linux devices (of the customer, or of every customer for a global policy) |
| A device type | Workstations, servers, domain controllers, hypervisors, backup servers or RMM hosts, from the device's class |
| One device | That device |

An **exclusion** is an assignment marked *Exclude*: it takes the policy off those devices, whatever else
assigns it. Removing an assignment or an exclusion ends it; it is kept in the policy's history and never
deleted.

A customer's policy is assigned only inside that customer. A global policy is a Platform Admin's and may be
assigned anywhere.

### Scheduled start and expiry (0.142)

An assignment or exclusion may **start later** and **end on a date**. Leave both empty and it starts when it
is added and lasts until someone removes it, as before. The dates are the wall-clock time in your browser's
time zone, and the server checks them:

| | Allowed |
|---|---|
| Start | From now (five minutes' grace) to a year ahead. A start in the past is refused, never moved. |
| End | At least an hour and at most a year after the start (or after now, with no start). |

Whether an assignment counts is decided **from its dates every time anything is read**: a scheduled
assignment judges no device until its start, and one whose end has passed judges nothing, even before
anything has recorded it. The schedule sweep (every minute) then **records** what happened, as history:
the moment a scheduled assignment started, and the end of an expired one (*Expired*, at its end time, by
nobody). Each is one conditional write with its audit row (`SECURITY_POLICY_ASSIGNMENT_STARTED`,
`SECURITY_POLICY_ASSIGNMENT_EXPIRED`), and an expired assignment stays listed with the removed ones; nothing
is deleted. `SECURITY_POLICY_SWEEP=off` stops only the recording (a test switch).

The policy's Assignments list shows each one as *Scheduled*, *In force*, *Expired* or *Removed*, with its
dates; the policy list counts scheduled ones apart; and a device's Security policy card lists the
assignments scheduled to reach it. A schedule is still **audit mode**: it changes which devices a policy
judges and when, and nothing on any device. The dates cannot be edited: remove the assignment and add it
again. The database refuses editing them, ending an assignment before its end as *Expired*, and recording
a start before it comes (0131).

## Which setting wins

On each device, each control is decided by the most specific assignment that reaches it:

**one device › a device group › a device type › an operating system › a site › the customer › every device**

Two assignments at the same level that agree are both shown. Two at the same level that **disagree** are a
**conflict**: the control has no value on that device and is shown as *Conflict* with both assignments,
until one of them changes. Rem0te never picks one. A more specific assignment ends a conflict below it.

A setting for another platform (a macOS control in a policy assigned to a Windows device) is not counted
on that device.

The device's Security tab says, for every control, which policy and assignment decided it and why, for
example: *Baseline (assigned to the customer) requires it; nothing else applies here.* Expand a control to
see every assignment that reached it.

## Compliance

For each control a policy requires on a device:

| State | When |
|---|---|
| **Compliant** | The device's current finding for the control is *Pass*. |
| **Not compliant** | The finding is *Fail*. |
| **Excepted** | The finding is *Fail* and an [exception](security-exceptions.md) holds on it. Never compliant. |
| **Unknown** | No finding, a stale one (older than its control's limit), or one that could not be read. Never compliant. |
| **Not applicable** | The control does not apply to this device. |
| **Not required** | The policy says Not required: nothing is judged. |
| **Conflict** | Two assignments at the same level disagree. |

| **Left to another authority** | (0.128) The policy says to ignore the control where another authority manages it, and one does. Counted apart; never compliant. |

A device's overall state is the worst of its controls, in this order: conflict, not compliant, unknown,
excepted, compliant. A device with nothing required of it is *Nothing required*, never *Compliant*, and a
control left to another authority counts neither way: a device whose only required control is left out is
*Nothing required*, not *Compliant*.

## Another authority (0.128)

Group Policy, an MDM such as Intune, Configuration Manager or the Defender portal may already manage a
setting a policy names. Rem0te reads which one does (see [Security findings](security-findings.md#who-manages-a-setting-0128))
and shows it: *Managed by Group Policy*, *Managed by MDM (Intune or another)*, *Managed by Configuration
Manager*, *Managed in the Defender portal*. When it cannot tell, it says *Authority not known*, never that
nothing manages it.

From 0.142 a device's own management is taken into account too. When the device's latest Windows Update
scan (no more than four days old) shows it is **enrolled in an MDM** (it has an MDM update policy) or
**running the Configuration Manager client**, a setting none of the listed locations holds reads as
*Authority not known* rather than unmanaged: an MDM or Configuration Manager can manage a setting through
locations Rem0te does not read. The Security tab and the Security policy card say why. A signal never names
an authority for a setting, only stops claiming there is none; a device with no recent scan keeps 0.128's
reading.

Each control in a policy says what to do about another authority:

| Setting | What happens where another authority manages the control |
|---|---|
| **Audit, another authority may manage it** (the default) | Judged as usual and shown as managed by it. A failure while it manages the setting is flagged as a **conflict with another authority**: the fix belongs there. |
| **Rem0te is the authority** | Judged as usual, and another authority managing it is flagged as a **conflict with another authority**. |
| **Ignore where another authority manages it** | Left out on that device: *Left to another authority*, counted apart, never compliant. Where it cannot be told whether another authority manages it, a pass or a failure reads as *Unknown*, because it might have been left out. |

A conflict with another authority is **flagged and never fought**: nothing is changed on the device, now
or by any later enforcement, to win it. The default is not stored in a revision, so every revision saved
before 0.128 keeps its document and its digest. Two assignments at the same level that give a control the
same value but a different authority setting are a conflict, like two different values.

## Drift (0.128)

Each device keeps a history of each policy's state on it. The score sweep (every ten minutes, each device
at most every six hours) works out every policy's state on the device, the same way the console does, and
writes a row only when it changed: the policy, its revision, the state before and after, and when. A
policy that stops reaching the device is recorded as *Not covered*. The device's Security policy card and
the policy's Devices view show the last change: *Changed from compliant to not compliant on 3 Dec 2026*.

The sweep is the one writer because compliance changes for more reasons than a new finding: evidence goes
stale, an exception expires, an assignment or a revision changes. A change is **history only**: it
writes no audit row, and by itself raises no alert and sends nothing. From 0.132 a security webhook may
send it (`policy.drift`, [security-webhooks.md](security-webhooks.md)), and from 0.133 an opt-in monitor
may alert on it (below). A device moved to another business leaves its drift history behind; nothing
edits a row. The history is kept for 400 days (0.144, the owner's decision; see
[data-retention.md](data-retention.md)): a change older than that is deleted, except the newest change of each
policy on each device, which the drift alerts and the next change read, kept at any age.

## Drift alerts (0.133)

**Settings → Monitoring → Monitors → New monitor → Security policy drift** adds a monitor that alerts when
a device stays out of a policy's compliance. **It is off until someone adds it.** It is never among the
recommended monitors, so a policy change that puts many devices out of compliance at once pages nobody
unless a monitor and a notification policy say so. Adding it needs `monitoring:configure`, like any other
monitor, and is audited (`MONITOR_RULE_CHANGED`).

| Setting | Default | |
|---|---|---|
| Hours out of compliance before alerting | 24 | 0 to 168. The device must stay *Not compliant* this long, counted from the drift change. |
| Also alert when assignments are in conflict | On | A *Conflict* cannot be judged until someone fixes the assignments. |

The monitoring sweep reads the newest drift change of each policy on each device, and when the score
sweep last visited the device. What it does:

| Drift state | The alert |
|---|---|
| *Not compliant* (or *Conflict*, with that setting on) | Raised once the hours have passed. One alert per device and policy. |
| *Compliant* | Cleared. |
| *Excepted* | Cleared, with a note saying the failure is accepted risk, not a pass. |
| *No requirement*, *Not covered* | Cleared: the policy no longer asks for anything here, or no longer reaches the device. |
| *Unknown* | **Held.** Unknown is never compliant, so an open alert is not cleared; and it is never a certain drift, so nothing is raised. An open alert's title changes to *compliance unknown*. |
| No score-sweep visit for 36 hours | **Held** the same way, with the title *not re-checked (last checked …)*. Old history is never read as current. |

The alert names the device and the policy **by id only**. The policy's name, settings and failing
controls are on the Security & Compliance Center, which needs `security:view`; an alert reader may not
have it. Everything else is the ordinary monitoring path ([monitoring.md](monitoring.md)): notifications
and escalation, maintenance windows, automatic tickets and alert quality rules apply, and who sees the
alert is the ordinary alert rule (`monitoring:alerts`, and a Business User only for devices they can see).
`MONITOR_SWEEP=off` stops it, and the drift history itself still comes from the score sweep.

### Grouping a mass drift (0.142)

A revision, a new assignment or one shared change can put many devices out of compliance at once. Give the
monitor a **group size** (2 to 1,000) and, when at least that many of one customer's devices drift from the
same policy, they are folded into **one grouped alert**: *7 computers not compliant with one security
policy*, naming the policy by id and the count. It is the one notification, and the one automatic ticket
is not made for it (it names no single computer).

| Setting | Default | |
|---|---|---|
| Group into one alert from this many devices | Off | 2 to 1,000; empty or 0 is off, and the monitor behaves exactly as in 0.133. |
| While grouping, wait this many minutes before notifying for one device | 60 | 0 to 1,440. A device's new alert waits this long, so devices that drift within the window become one notification. |

**No device's drift is hidden.** Every device keeps its own alert, raised, cleared and listed exactly as
before; grouping only decides who is told. While the group is open its devices' alerts are listed under it
and wait. A Business User does not see the group (it names no device they can see) but still sees the
alert of each device they can see. The group clears when fewer than half its size (and fewer than two)
are still drifting or unknown, and the devices still drifting are then told about on their own. Unknown
and not re-checked devices only hold a group, exactly as they hold their own alert: they never raise one
and never clear one. A group whose monitor stops grouping, or is removed, clears.

The Security policies page counts the devices you can see in each state, for every policy together and
for each policy, and lists a policy's devices worst first when it is opened.

## Rolling out a change (0.170)

A change to a policy can be made directly (Save revision, Add assignment), as before, or **rolled out**: previewed,
approved by a second person when it reaches more than one device, staged through a pilot group, verified against what
the devices report next, and rolled back. A rollout is still audit mode. **Enforcement is not available. Rolling out
a policy changes only what devices are judged against; when enforcement is built it goes through the signed approval
path** (owner decision D3, `sec.enforcement`). The console says so on every policy and every rollout.

**Preview.** *Preview the effect* on the revision editor or the assign form reads today's findings and shows, for
every device the change can reach that you can see, its compliance now and after the change, named by where it ends
up: *Would become not compliant*, *Would be in conflict*, *Would become unknown*, *Would become compliant*, *Would no
longer be covered*, *Would change otherwise* and *No change*. Every device is counted; the 200 worst are named. A
preview saves nothing and records nothing. More than 5,000 devices in reach is refused (`TOO_MANY_DEVICES`): name a
narrower scope.

**Propose and approve.** Proposing stores the change, its reason (3–500 characters, kept with the rollout, never in
the audit log) and the prediction. Who must approve is decided from scopes, never from a device count, because a
group, site or customer can grow after approval:

| Change | Second person |
|---|---|
| An assignment or exclusion for one device | No: applied when proposed |
| Any wider assignment, and any assignment through a pilot group | Yes |
| A revision of a policy assigned to at most one device | No |
| A revision of a policy assigned more widely | Yes |

The person who proposed a rollout can never approve it (`APPROVE_SAME_PERSON`, and 0151's CHECK). A proposal waits
seven days; after that, and after any newer revision of the policy, it can only be declined
(`APPROVE_EXPIRED`, `APPROVE_STALE_REVISION`): propose it again with a fresh preview. Declining is a rejection by
someone else or a withdrawal by the proposer, and never asks to confirm it is you.

**Staged.** An assignment to a customer, a site, an operating system or a device type may name one of the customer's
device groups as its pilot. Once approved, only the pilot group is assigned. *Widen to everyone* ends the pilot
assignment and starts the full one. A staged rollout takes no start or end date; widening may.

**Verify.** An applied rollout shows predicted against observed for each device you can see: *Not assessed since the
change* until one of the policy's checks reports after it, then *As predicted* or *Differs from the prediction*. It
says *Verified* only when every device in your view was assessed again and is as predicted. Devices out of your view
are counted, never listed.

**Roll back.** Rolling back an assignment rollout ends what it assigned (it never asks). A revision is never edited,
so a revision rollout is rolled back by a new revision with the earlier settings, proposed and previewed like any
other; *Go back to these settings* on an earlier revision does the same.

Every move is audited in the same transaction (`SECURITY_POLICY_ROLLOUT_PROPOSED`, `_APPROVED`, `_DECLINED`,
`_WIDENED`, `_ROLLED_BACK`, with the ordinary `SECURITY_POLICY_REVISED`, `_ASSIGNED` and `_UNASSIGNED` for what was
written): ids, counts and scopes, never the reason or a device name. Proposing, approving and widening name
`security.policy` (§62, default off); previewing, declining and rolling back never ask. The rollout history is kept:
0151 refuses changing what was proposed, any move but the listed ones, and any delete while the policy exists.

The direct routes stay, without a preview or a second person, because the public API and existing tools use them.
**The owner decided on 2026-12-10 to keep both paths** (`sec.policy-rollout-required`): the reviewed rollout is the
recommended path in the console, and the direct revise and assign routes stay for the public API and single changes.
Making a rollout the only way remains a possible later change of its own. **No rollout has been approved or verified
on a real fleet.**

## Device control: removable storage and application control (0.243)

From 0.243 the Windows security checks also **report** two device-control settings. Reading them changes
nothing. No policy sets a removable-storage, AppLocker or App Control policy on its own. From 0.267 one
approved action, `windows.storage.removable@1`, sets removable storage when a person asks for it and two
approvers sign it ([Removable storage](#removable-storage-0267) below). (From 0.269 an AppLocker policy can be applied, in audit
mode first, through the approved actions of [Application control](application-control.md); a security policy
still only reports.) Nothing sets App Control. Two controls carry them, and
a policy can require either one in audit mode, like any other setting:

| Control | Category, severity | Pass | Fail |
|---|---|---|---|
| `win.removable_storage.write_denied` *Writing to removable storage denied by policy* | Hardening, low | `Deny_All` is 1, or Removable Disks' `Deny_Write` is 1, or the MDM Storage policy `RemovableDiskDenyWriteAccess` is 1, or the USB mass-storage driver is disabled (`USBSTOR` `Start` 4; memory-card readers that are not USB storage are not covered) | All four were read and none of them denies it |
| `win.app_control.enforced` *An application control policy enforced* | Applications, low | An AppLocker rule collection is `Enabled` **and** the Application Identity service is running, or App Control for Business (WDAC) enforces user-mode code integrity | AppLocker was read and enforces nothing (not configured, audit only, or enforced with Application Identity stopped, so it blocks nothing), and user-mode code integrity is off or in audit mode |

**Unknown is never "allowed" or "blocked".** A value that could not be read, an AppLocker policy that could
not be read, a mode outside AppLocker's three, a Code Integrity state that is not 0, 1 or 2, and an agent
older than 0.243 are all *Unknown*. A denial or an enforcement that *was* read still decides: what was read is
enough to say a policy denies it. A failure is a statement about the values read, not proof that the device
allows USB writes. From 0.313 (`sec.device-control-sources`) the agent also reads the second WPD class key,
the Custom Classes deny switches and their lists (class GUIDs only), Defender for Endpoint device control's
on/off and default enforcement (its rules are not read), and the per-user policy of each signed-in account
(counts of accounts, never a name). A Custom Classes deny-write list naming removable disks passes; Defender
device control turned on is *Unknown* (its rules decide); a per-user denial is said in the evidence but covers
only those accounts. Third-party tools are still **not read**, and a
device one of them restricts can still read *Not set*; an agent before 0.313 is judged as before. Who manages either setting cannot be read reliably, so neither control claims an authority.

**What is read** (security_baseline, `Get-Rem0tePalDeviceControl` in the agent's read-only palette):

- **Removable storage:** under `HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`,
  `Deny_All` and each class's `Deny_Read`, `Deny_Write` and `Deny_Execute`, for Removable disks, CD and DVD,
  phones and media players (WPD; read and write only), Tape and Floppy, by the GUIDs RemovableStorage.admx
  uses. It also reads the MDM value under `PolicyManager\current\device\Storage` and `USBSTOR`'s `Start`. Each value is
  *set*, *absent*, *no key* or *unreadable*. The Security tab shows *Denied*, *Not denied* (set to 0),
  *Not set* or *Unknown* for each.
- **AppLocker:** `Get-AppLockerPolicy -Effective -Xml`. Only each rule collection's type (Exe, Msi, Script,
  Dll, Appx), its enforcement mode and its rule count leave the computer. No rule, path, publisher, hash or
  user does. The Application Identity service (`AppIDSvc`) is read for its state and start type.
- **App Control for Business (WDAC):** `Win32_DeviceGuard`'s `CodeIntegrityPolicyEnforcementStatus` (kernel)
  and `UsermodeCodeIntegrityPolicyEnforcementStatus` (user mode): 0 off, 1 audit, 2 enforced. Kernel mode
  alone is not counted as an allow list, because Microsoft's own policies (such as the vulnerable driver
  block list) enforce it.
- **App Control policies (0.321, the owner's decision of 2026-12-29):** System32's `CiTool.exe -lp -json`
  (read only; 15 seconds, 256 KB, 64 policies). Per policy only its id, base or supplemental, signed, in effect,
  audit or enforced, and user mode; never its name. The card lists those in effect besides Windows' own. With
  `Win32_DeviceGuard` unread, one in effect, enforced and covering user mode passes; the two disagreeing is
  *Unknown*, and so is an unread list, never "none".

**Where it shows.** A Windows device's **Security** tab has a *Device control* card: each class and right,
`Deny_All`, the MDM value, the USB driver, each AppLocker collection, the Application Identity service and
both Code Integrity states, with when they were read. A reading older than four days says it may no longer
be true. The same data is in `GET /endpoints/:id/security-findings` as `deviceControl`. macOS and Linux
devices say **Not collected**: nothing is read there, and nothing is simulated or assumed.

**Fleet effect.** The two controls are new, so every Windows device's first reading after the upgrade
creates two findings and one finding event each (`finding.status_changed` for a webhook that listens). Most
devices without a USB or allow-list policy will show two low-severity failures. That moves the Security
Posture score a little in Hardening and Applications. An agent before 0.243 reports neither control:
both are *Unknown* until it updates.

**Not validated on Windows.** The collector has run only against stubs under PowerShell 7 on Linux
(`unit-security-device-control.mjs`) and through the API on a scratch database
(`e2e-security-device-control.mjs`). It has not run on a real Windows computer
(`sec.device-control-windows-validation`).

## Removable storage (0.267)

A policy can say which **mode** removable disks must be in, with one of three settings, listed in the policy
editor like any other:

| Control | Passes when the newest security check read |
|---|---|
| `win.removable_storage.blocked` *Removable storage: block* | reading and writing removable disks denied (by the class's `Deny_Read` and `Deny_Write`, the MDM's deny-write with `Deny_Read`, `Deny_All`, or the USB mass-storage driver disabled) |
| `win.removable_storage.read_only` *Removable storage: read-only* | writing denied, reading not |
| `win.removable_storage.allowed` *Removable storage: allow* | neither denied, and the USB mass-storage driver not disabled |

**Policy only, off by default.** These three are judged only where a policy names one, from the device's newest
security baseline, when compliance is asked. They are never stored as findings, never listed on the Security tab's
findings and never scored, because one of the three always fails whatever the device is meant to be. No policy
names them until someone adds one. **A policy requires at most one** (`conflicting_choice`), and where two
assignments would require different modes on one device, both are a **conflict**, never judged.

**Unknown is never compliant.** A value that could not be read (`Deny_All`, the class's two values, the MDM's
deny-write, the USB driver), an agent before 0.243, or no security check at all is *Unknown*. A denial that was read
still decides *block*. Reading denied without writing is none of the three modes, and fails all three.

**Never applied on its own.** Policies stay in audit mode (owner decision D3). Where a device does not comply, the
Security tab's *Removable storage* card offers the policy's mode as an approved action, `windows.storage.removable@1`
([Approved actions](approved-actions.md#removable-storage-0267)): a person asks, two approvers sign, and the device
refuses where an MDM, Group Policy or anything but Rem0te sets the policy. The card also shows who set the values now:
*Set by Rem0te* (they are what its last change read back), *Changed since Rem0te set it*, *Set by something other
than Rem0te*, *Not set*, *Not read since Rem0te's last change*, or *Not known*, and an MDM's deny-write value as a
conflict.

**Not validated on Windows.** Proven against a simulated registry and stored baselines only
(`unit-removable-storage.mjs`, `e2e-removable-storage.mjs`); no USB drive has been blocked by it
(`sec.removable-storage-windows-validation`). Recently connected removable volumes are not reported yet
(`sec.removable-storage-volumes`), and an allow-list of approved devices is not built
(`sec.removable-storage-device-allowlist`).

## Who can do what

| | Needs |
|---|---|
| See policies, the effective policy on a device, compliance counts; export a revision | `security:view` (*See the Security & Compliance Center*) |
| Create a policy, save a revision, add an assignment or exclusion | `security:configure` with every device of the customer (a Business Owner, or a Platform Admin); a global policy is a Platform Admin's |
| Remove an assignment | The same; it never asks to confirm it is you |

Creating, revising and assigning name *Security policies* (`security.policy`) in **Settings → Confirm it
is you**, off by default. Every write is recorded in the audit log as `SECURITY_POLICY_CREATED`,
`SECURITY_POLICY_REVISED`, `SECURITY_POLICY_ASSIGNED` or `SECURITY_POLICY_UNASSIGNED`, with ids, the
revision's digest and the scope (and, from 0.142, an assignment's start and end); never the reason or the
settings' text. A scheduled start or expiry is recorded with no person as
`SECURITY_POLICY_ASSIGNMENT_STARTED` or `SECURITY_POLICY_ASSIGNMENT_EXPIRED`.

## API

| Route | Needs |
|---|---|
| `GET /security/policies` | `security:view` |
| `GET /security/policies/catalog` | `security:view` — the settable controls and the templates |
| `GET /security/policies/compliance` | `security:view` — `customerId`, `siteId`, `policyId` |
| `GET /security/policies/devices/:endpointId/effective` | `security:view` |
| `GET /security/policies/:id` | `security:view` |
| `GET /security/policies/:id/revisions/:number/export` | `security:view` |
| `POST /security/policies` | `security:configure` — `{ name, customerId?, document, reason }` |
| `POST /security/policies/:id/revisions` | `security:configure` — `{ document, reason }` |
| `POST /security/policies/:id/assignments` | `security:configure` — `{ scope, customerId?, siteId?, groupId?, endpointId?, value?, exclude?, startsAt?, endsAt? }`; a date is `{ "local": "YYYY-MM-DDTHH:MM", "timeZone": "<IANA>" }` (0.142), refused with `BAD_SCHEDULE` outside the bounds |
| `POST /security/policies/assignments/:assignmentId/remove` | `security:configure` |

A revision document is exactly `{ "schema": 1, "settings": [{ "control": "<id>", "value": "required" | "not_required" }] }`,
and from 0.128 a setting may also carry `"authority": "rem0te" | "external_audit" | "external_ignore"`
(`external_audit`, the default, is not stored). Anything else — another field, an unknown control, an observation, a repeated control — is refused with
`BAD_REVISION`, never repaired.

The effective policy and compliance routes carry, from 0.128, each control's `authoritySetting`,
`authority` and `authorityConflict`, the counts of controls left out and of conflicts with another
authority, and each policy's `lastChange` on a device. No route was added.

From 0.142 an assignment in `GET /security/policies/:id` carries `startsAt`, `endsAt`, `startedAt`,
`endReason` (`removed` or `expired`) and `phase`; the list carries `scheduled`; the effective view carries
`upcoming` and `managementSignals`, and each candidate its `endsAt`. No route was added.

Rollouts (0.170): `GET /security/policy-rollouts?policyId=` and `GET /security/policy-rollouts/:id` (`security:view`);
`POST /security/policy-rollouts/preview`, `POST /security/policy-rollouts` (`{ policyId, change, reason }`, where
`change` is `{ kind: "revision", document | toRevision | rollbackOf }` or `{ kind: "assignment", scope, …,
pilotGroupId? }`), and `POST /security/policy-rollouts/:id/approve`, `/decline`, `/widen` and `/rollback`
(`security:configure`).

## Not built yet

- **Enforcement** (`sec.enforcement`): changing a device's settings from a policy.
- **Authority on macOS and Linux** came in 0.145 (`sec.posix-authority`): a macOS managed preference names an
  MDM; enrollment, any configuration profile and the Linux configuration management traces only make a
  setting *Authority not known* ([Security findings](security-findings.md#who-manages-a-setting-0128)).
- **Reading MDM enrolment directly** (`sec.authority-enrolment-read`): the management signals come from the
  Windows Update scan, so a device enrolled in an MDM that sets no update policy is not seen as enrolled.
  Reading the enrolment itself is a collector change.
- **Editing an assignment's dates**: remove it and add it again.
- **Enforcing device control** (0.243 reports it only): no policy sets removable storage on its own (0.267 adds the
  approved action a person requests), and a security policy never sets an AppLocker or App Control policy. AppLocker is applied and enforced only through
  [Application control](application-control.md) (0.269), a person's approved request; App Control (WDAC) is not
  managed (`sec.application-control-wdac`); CiTool's policy list is read from 0.321, never changed;
  Defender for Endpoint device control's rules are not read (`sec.device-control-sources`, 0.313 reads the rest).

No policy has judged a real fleet yet, and no authority has been read on a real Windows device.
