# Approved actions

rem0te 0.26 can make one change on a customer device outside a remote session: **start the Windows Print Spooler,
once**. It happens only after people on an approval roster have authorized that exact plan with a passkey, on a page
the portal does not serve, and only on a device whose agent checks all of it again before anything runs.

From 0.27 the catalog has a second action, **installing named Windows updates**, which is requested only through a
staged deployment of a canary and rings. See [Staged patching](staged-patching.md).

From 0.32 it has four **maintenance actions**, each on one device: restart one service from a fixed list, schedule
a warned restart, cancel a pending restart, and collect a fixed set of logs. See
[Maintenance actions (0.32)](#maintenance-actions-032).

From 0.34 it has a seventh, **running an approved script-library version** (`windows.script.run@1`) on up to 25
devices. It runs only bytes whose SHA-256 two approvers have added to the signer's own allowlist, and each run is
approved again by two approvers who did not write the script. See [Script runs (0.34)](#script-runs-034) and
[Script library](script-library.md).

Also from 0.34, the eighth and ninth are the **software actions**: install and uninstall one allowlisted winget
package, pinned by version and installer SHA-256, requested only from the software catalog (one device, or a
canary and rings). See [Software deployment](software-deployment.md). From 0.41 the tenth removes a program from a
device's installed-software list (`windows.software.remove@1`).

From 0.184 the agent runs only bytes it verified for an install, and only protected uninstallers for a removal:
the install is `winget install --manifest` of the manifest whose pinned hash it checked (an installer that is not
that hash is refused `hash_mismatch` and nothing runs), and a removal refuses an uninstaller that a non-administrator
owns or could change, in its file or any folder above it (`uninstaller_not_protected`). Neither has run on real
Windows yet. See [Software deployment](software-deployment.md) and `docs/SECURITY-AUDIT.md` (W-M2, W-L2).

From 0.45 the eleventh and twelfth are **controlling a service** (`windows.service.control@1`: start, stop, restart,
or change its startup type) and **ending a process** (`windows.process.stop@1`), each on one device, requested from
that device's Services and Processes tabs. See [Services and Task Manager (0.45)](#services-and-task-manager-045).
From 0.250 the thirteenth is **removing the agent itself** (`windows.agent.remove@1`), from the device page's Agent
card, always with two approvers and never in direct mode. See
[Removing the agent from the console (0.250)](#removing-the-agent-from-the-console-0250).
The rest of this page describes the Print Spooler action, and the machinery every action shares.

Those thirteen are the whole catalog. You can't request a command, a script that isn't an allowlisted library version,
a path, a URL, a service's binary path, logon account, password, recovery actions or dependencies, a restart message
of your own, or a log file or time range of your own. Credential extraction, removing backups, disabling defenses, granting admin rights and wiping
disks aren't in the catalog and never will be. Nor can you request a package outside the catalog, an installer of
your own, installer switches, or a per-user install. They aren't switched off; nothing exists to request them.

> **Warning.** Documents already waiting in the print queue may print as soon as the spooler starts. They can't be
> recalled once they reach the printer. The requester confirms this, and the approval page shows it.

## Direct mode (the default for a single operator)

If you run the portal alone, there is nobody to be the second person this page is built around. From 0.40 the
approval signer's operator can turn approvals off, per customer or for every customer, with one command on the
signer:

```bash
$S policy set --business default --approval direct      # every business without its own entry, and the script allowlist
$S policy set --business <businessId> --approval direct  # one business
$S policy set --business <businessId> --approval signed  # back to approvals
$S policy show
```

(`$S` is the signer CLI from [Setting it up](#setting-it-up), step 2.) Nothing else sets it: no route on the portal or
the signer writes the policy, and every change is appended to `policy-changes.log` in the signer's directory. Without
an entry a customer is in **signed** mode, the rest of this page.

**What happens in direct mode.** A request goes through every check it always has — your permissions, the catalog and
its parameters, the device's readiness, containment pauses, the signer's own pauses, the script allowlist,
software and script revocations — and then the signer signs it at once, with no approvers. The plan says so in a
signed field (`policy.approval: "direct"`) and names who asked. The portal never shows an approval page: the job goes
straight to *Approved*, labelled **Approved automatically (direct mode) by *you*, *time***, and runs when the device
next checks in. Patch policies and software rings work the same way: a patch policy is active as soon as it is
proposed, and its rings are signed inside its window as before.

**Confirming it is you (0.49).** Whether a direct request also asks you to confirm it is you is set per function under
**Settings → Confirm it is you** ([sign-in.md](sign-in.md#which-functions-ask-049)): `actions.direct` covers every
direct-mode request (actions, patch and software rings, uninstalls, service and process changes, script runs) and
`scripts.direct` a direct-mode allowlist proposal. *Ask* (the default for a new installation): each request asks for a
fresh sign-in, and the confirmation lasts 10 minutes. *Don't ask* (where 0.47's *Confirm before everyday changes* was
Off, as on this installation): signing in, with its MFA, is enough. Turning a confirmation off asks once, and every
change is in the audit log.

**What it gives up: a second person.** In signed mode a compromised portal can propose a plan but cannot make it
run. In direct mode it can: anyone who fully takes over the portal (its code or its sign-ins) can run catalog actions
on that customer's devices — what an RMM's own agent normally allows, and what the standard agent already allows
through remote sessions. Turn it on only where that is the trade you want.

**What still protects:**

- Your **sign-in** (with its MFA), plus a fresh confirmation for each request while `actions.direct` is set to
  *Ask* under **Settings → Confirm it is you**, and the permission for the action (`actions:request`, and the action's own
  capability where it has one).
- The **catalog**: still closed parameters (twelve actions from 0.45, with service control and ending a process).
  Direct mode makes nothing new requestable.
- The **audit log**: every request, with who asked; the signer logs each plan it signed in direct mode.
- **Containment pauses**, in the portal and on the signer, and **revocations** of scripts and software.
- The agent's own checks: **maintenance windows** and **session rules**, its own risk computation, the window, the
  target, the agent build, and the **signer's signature**. The portal still holds no key a device accepts.

**What it cannot be combined with.** Customer sign-off needs a customer to approve before signing, so the signer
refuses `--approval direct` for a customer that requires it, and refuses turning sign-off on while a customer is
direct; each says why. **ClientSt0r proposals are refused** in direct mode (`DIRECT_MODE_PORTAL_ONLY`): there is
nobody signed in behind them, and a proposal would otherwise run unseen.

**Scripts follow the signer's `default` setting.** The script allowlist is the signer's own, for every customer, so
whether a proposed version is added at once is decided by `--business default`. In that mode the library also lets
the author review their own version, recorded as *self-reviewed*. A run of an allowlisted script follows its
customer's setting, like any plan.

**Turning it off.** Set `--approval signed`. A new request then waits for approvals again. A plan signed in direct
mode before that stays signed until its window closes; cancel it on the Actions tab if it must not run. A patch policy
activated in direct mode carries no approvals, so the signer signs nothing more under it once the customer is signed
again (`policy_not_approved`): approve a new one.

**Devices need the 0.40 agent.** An older agent cannot read the signed direct field and refuses the plan
(`bad_plan`); the Actions tab says so. Nothing runs on it, and nothing else changes: update it, then request again.

## Who does what

| Step | Who | Where | What it can and cannot do |
|---|---|---|---|
| **Request** | A technician whose access level allows it, a Business Owner, a Business User granted `actions:request`, a Platform Admin. Or ClientSt0r, as a mapped technician | The device's **Actions** tab, or `POST /api/integration/v1/action-proposals` | Proposes a plan. Authorizes nothing |
| **Approve** | People on the **approval signer's roster**, each with a user-verified passkey | The signer's own origin (e.g. `https://approve.example.com/approve/<job>`) | Signs the exact plan. Never the requester |
| **Customer sign-off** | A Business Owner on the roster for *that* customer, where its policy requires it | The same page | Must be a different person from every approver |
| **Deliver** | The portal | Heartbeat | A courier only. It rechecks access and device first, and cannot alter or forge a plan |
| **Execute** | `rem0te-agent.exe` on the device | The device | Verifies everything itself, runs the job at most once, reports what it saw |

**How many approvals:**

| Device | Approvals | Who decides the risk |
|---|---|---|
| A standard workstation (`deviceClass` WORKSTATION, and Windows reports a workstation product type) | 1 | The catalog, at the portal, the signer *and* the agent |
| Anything else: server, unknown class, a "workstation" whose Windows says it's a server | 2, from different people | The agent recomputes it from its own product type, so a plan that understates risk is refused |
| Protected device classes (domain controllers, hypervisors, backup servers, RMM hosts) | Not possible in this release | Refused at request time |

**An AI suggestion gets no shortcut.** A ClientSt0r proposal with `origin: ai_suggestion` needs exactly the approvals
a person's request needs. The approval page labels it as an AI suggestion and names the ticket.

## Why a compromised portal can't do this

The portal and its database are what an attacker is most likely to get. So neither of them holds anything that can
make a device act:

- **The signing key isn't the portal's.** Job approvals are signed by the **approval signer**. It's a separate process
  under its own Unix user (`rem0te-approver`), with its own state directory, key, roster and policy. It runs from a
  root-owned install the portal's user cannot write. It loads no Nest, no Prisma and no portal module, and
  `build-approval-signer.mjs` and the security invariants check that.
- **Approval is a passkey assertion the signer verifies itself.** The roster holds each approver's passkey public
  key, added by an operator after a fingerprint read-back. The signer never reads the roster from the portal. Every
  decision needs a fresh, single-use challenge, user verification, the signer's own origin and RP ID, and a counter
  that has moved forward. The challenge is derived from the plan's digest, the decision and the role, so the
  passkey's signature itself covers the exact plan the approver was shown.
- **The agent trusts approval keys only from the offline-rooted update chain.** `approval/keys.json` is a signed
  target, like the agent binary ([update-signing.md](update-signing.md)). The portal mirrors it but can't change it.
- **Three key holders, kept apart.** Release signing keys sit offline with the release machine. The job-approval key
  sits with the approval signer. Portal administration is a role in the portal. None of them can act as another.

The end-to-end test proves this by planting envelopes straight into the database. One is signed by an attacker's key.
The other is a real envelope with an altered plan. The portal delivers both, as a courier would, and the agent
refuses both (`unknown_key`, `bad_signature`).

What a compromised portal *can* still do is deny service. It can refuse to deliver, cancel plans awaiting approval,
or withhold results. It can also re-deliver an envelope the agent has already consumed, which the agent answers from
its journal without running anything.

## What is signed

The plan an approver sees, and the signature covers:

- the catalog action and its version (`windows.service.start@1`) and parameters (`{"service":"Spooler"}`);
- the **agent build** that may run it (the sha256 of the signed `windows/rem0te-agent.exe` target);
- the **target**: customer, hostname, device class, RustDesk ID and the sha256 of the device secret. These are the
  identifiers the device was enrolled with, not a hostname alone;
- the requester and where the request came from (portal or ClientSt0r; technician or AI suggestion; ticket);
- the **policy**: risk, approvals required and customer sign-off, re-derived by the signer and refused if the portal
  claims otherwise;
- every approver: user, role, passkey credential hash and time;
- the **window** (`notBefore`–`notAfter`, at most 24 hours) and a **single-use job id**.

The signed bytes are canonical JSON, prefixed `rem0te-action-plan-v1\n`, signed with Ed25519.

## What the device checks

Before it touches anything, `rem0te-agent.exe action --job <id> --envelope <file>` checks, in order:

1. **Its journal.** A job id runs at most once, ever. A re-delivered envelope gets the recorded result. A job the
   journal shows as *executing* (the agent died mid-action) is reported **uncertain**, with the service state seen
   now, and is never run again.
2. The envelope's signature, against `approval/keys.json` fetched through the signed update chain.
3. A strict parse of the plan. Any field it doesn't know is a refusal.
4. The action and parameters, against the catalog compiled into this agent.
5. That it is the target: its own RustDesk ID and the sha256 of the secret in `heartbeat.dat`.
6. The window, by its own clock. A plan that isn't valid yet isn't consumed, so clocks that disagree only delay it.
7. That it is the named agent build.
8. The approvals: enough distinct approvers for the risk *it* computes from its own Windows product type, none of
   them the requester, plus a distinct customer sign-off when the plan's policy requires one.

Only then does it write *executing* to the journal (fsync, then rename), start the service, and check it again
10 seconds and 30 seconds later. The startup type isn't changed, so a disabled spooler stays disabled and the start
fails.

## What the result means, and what it doesn't

| Outcome | Meaning |
|---|---|
| **Succeeded** | The spooler was started and was still running at both checks |
| **Succeeded** (*already running*) | It was already running; nothing was changed |
| **Failed** | It wouldn't start, or it didn't stay running |
| **Refused by the device** | A check above failed, and the reason is given. Nothing ran |
| **Not executed** | The window closed before the device saw the plan |
| **Outcome uncertain** | No result within 30 minutes, or the agent was interrupted mid-action |

A result is the service state the agent saw. **It isn't evidence that any document printed**, that the printer works,
or why the spooler had stopped. rem0te never claims any of those.

**Uncertain outcomes are reconciled before any retry.** While a job is uncertain, no new request for that action on
that device is accepted. The requester, a Business Owner of that customer or a Platform Admin checks the device
and records what they found under **Reconcile** on the Actions tab. That's possible only once the device can no
longer run the job: either it answered from its journal, or the signed window has closed. A reconciled job can never
run alongside a retry.

### A result from a device that was offline (0.288)

The device journals every result before it reports it and keeps sending it until the server acknowledges it,
across restarts and outages. From 0.288 the server records a result and its `ACTION_RESULT` audit row in one
transaction: if the row cannot be written, the result is not recorded and not acknowledged, and the device sends
it again. A result the server already has is acknowledged with no second row, so a reply lost on the way back
costs nothing. Waiting results go oldest first, in the order the jobs finished (the Linux worker and the Windows
heartbeat both). `e2e-offline-recovery.mjs` runs this on the simulator: the network drops after two jobs ran,
stays down, comes back for one poll whose answer is lost, then returns; each result is recorded once, with one
row, no job is run or made twice, and they arrive in order.

## Rollback and repeating an action (0.79)

Every catalog action says how it is undone and whether running it again is harmless. Both are data in the closed
catalog, the same on the portal (`apps/api/src/actions/catalog.ts`, `rollback` and `repeat`) and on the agent
(`internal/action/catalog.go`, `Rollback` and `Repeatable`), and a security invariant (§89) fails the build if the two
disagree. The console shows them on the **Actions** tab before you request, in the **Tools** panel beside each
action, and on every job in the history.

- **Rollback** is one of three kinds. *Inverse*: another catalog action, or the same one with other parameters, undoes
  it. *None*: nothing Rem0te can send undoes it, and the text says what a person can do. *Read-only*: it changes
  nothing.
- **Safe to repeat** means a second run of the same action with the same parameters changes nothing the first did not.
  It is what decides whether an action may be retried (0.116, [below](#retrying-after-a-passing-failure-0116)). An
  uncertain outcome is still reconciled by a person before any new request, as above, and is never retried.

| Action | Rollback | How | Safe to repeat | Why |
|---|---|---|---|---|
| `windows.service.start` | inverse, `windows.service.control` | Stop the spooler again from the Services tab. Anything that printed when it started can't be recalled | Yes | Starting a running spooler changes nothing: the device reports *already running* |
| `windows.update.install` | inverse, `windows.update.uninstall` | Uninstall it from the device's Patches tab (Update history), one KB at a time, where Windows allows it (0.252). Servicing stack updates and permanent packages can't be removed by anyone | Yes | Windows Update skips an installed update, so a second run installs nothing and so restarts nothing for that plan |
| `windows.service.restart` | none | Usually nothing to undo: the service ends running, as it was. If it had been stopped, stop it again from the Services tab (not RustDesk, which is kept running) | Yes | It always ends with the service running. Each run interrupts the service once more, and a RustDesk restart still waits for no open session (except *Unlock remote desktop*, 0.192, which ends them) |
| `windows.reboot.schedule` | inverse, `windows.reboot.cancel` | Cancel it before the warning runs out. Once the device has restarted there is nothing to undo, and unsaved work doesn't come back | **No** | After the first restart, a second run restarts the device again. While the first is pending, Windows refuses the second (`restart_already_scheduled`) |
| `windows.reboot.cancel` | inverse, `windows.reboot.schedule` | Schedule a new restart. It can't bring back the canceled one at its original time or with its original message | Yes | With no restart pending the device reports *no change* |
| `windows.logs.collect` | read-only | Nothing to undo: it only reads | Yes | It only reads; a second run collects a newer copy |
| `windows.script.run` | none | What a script changes is its own. Its library version should say how to undo it, and undoing it is another approved script | **No** | The catalog can't know whether a script does the same thing twice, so a run is never treated as safe to repeat |
| `windows.software.install` | inverse, `windows.software.uninstall` | Uninstall the same package from the Software tab. An install that upgraded an older version doesn't bring that version back | Yes | The detection rule is checked first: already installed is *no change*, and nothing runs |
| `windows.software.uninstall` | inverse, `windows.software.install` | Install the catalog's pinned version again. It may not be the version removed, and settings or data the uninstaller deleted don't come back | Yes | The detection rule is checked first: not installed is *no change*, and nothing runs |
| `windows.software.remove` | none | The program's own uninstaller ran. Reinstall it from its vendor, or install its package if it is in the software catalog. What the uninstaller deleted doesn't come back | Yes | The uninstall key is read first: once it is gone a second run is *no change*, and a key whose name changed is refused (`program_changed`) |
| `windows.service.control` | inverse, `windows.service.control` | The opposite operation from the Services tab: stop after a start, start after a stop, or the earlier startup type, which the result shows | Yes | Starting a running service, stopping a stopped one and an unchanged startup type are *no change*. A restart interrupts the service once more |
| `windows.process.stop` | none | An ended process can't be resumed, and what it hadn't saved is lost. Start the program again, or restart its service | Yes | The plan names the process id and start time: once it has ended a second run reports *not running*, and a new process given the same id is refused (`process_changed`) |
| `windows.agent.remove` | none | Nothing Rem0te sends can undo it. Reinstall the agent at the device from the device page's reinstall link; it enrols with a new device secret | **No** | A second plan can't reach an agent that removed itself, and after a part-way removal a retry would act on what is left without anyone looking. It is never retried |
| `windows.update.uninstall` | none | Install the update again with a patch deployment when Windows Update offers it (remove any KB hold first) | Yes | The device reads its package list first: once the update is gone, a second run is refused as *not found* and runs nothing |
| `windows.storage.removable` | inverse, `windows.storage.removable` | Restore from the device's Security tab puts back the values the device recorded before Rem0te changed them (0.267) | Yes | The device reads the values first: once they are as the mode sets them, a second run writes nothing |
| `windows.localadmin.rotate` | none | A rotation can't be undone: the old password is not kept once the new one is confirmed. Reveal the new one, or rotate again (0.268) | Yes | A second run draws another password and escrows it the same way; nothing else changes |
| `windows.applocker.apply` | inverse, `windows.applocker.apply` | Applying the audit-only policy again returns enforced collections to audit mode; removing the policy altogether is done at the device (0.269) | Yes | The device reads the local policy first: once it is exactly this policy and the service runs, a second run changes nothing |
| `windows.applocker.enforce` | inverse, `windows.applocker.apply` | Return to audit mode: apply the audit-only policy again, with its own approvals (0.269) | Yes | The device reads the local policy first: once it is exactly this policy, a second run changes nothing |
| `windows.disk.cleanup` | none | Nothing to bring back: deleted cache and temporary files are recreated by Windows as needed; deleted recycle bin items are gone (0.293) | Yes | A second run removes only what has appeared in the chosen categories since the first |
| `linux.health.check` | read-only | Nothing to undo: the health check only reads (0.256, the Linux management worker) | Yes | It only reads, so a second run changes nothing the first did not |
| `linux.packages.scan` | read-only | Nothing to undo: a scan, a preview (a simulation) and a verification only read (0.259) | Yes | It only reads, so a second run changes nothing the first did not |
| `linux.packages.refresh` | none | Nothing to undo: only the repository metadata changed; no package was installed or removed (0.259) | Yes | Refreshing twice only fetches the same metadata again |
| `linux.packages.download` | none | Nothing is installed. The downloaded files stay in the package manager's cache until it cleans it (0.259) | Yes | The worker simulates again before every run and downloads only the same transaction |
| `linux.packages.install` | none | Package managers have no safe automatic downgrade: a technician follows the recovery procedure ([linux-updates.md](linux-updates.md#recovery)) (0.259) | **No** | A second install is previewed and approved again (*Retry safely*), never re-run from the old plan: the transaction may have changed |
| `linux.services.restart` | none | Nothing to undo: a restarted service runs the libraries now installed (0.261) | Yes | try-restart restarts only what is running and still listed as needing it |
| `linux.reboot` | none | A reboot cannot be undone; one still in its warning can be cancelled on the computer with `shutdown -c` (0.261) | **No** | A second run reboots the computer again |
| `linux.pve.discover` | read-only | Nothing to undo: the discovery only reads (0.275) | Yes | It only reads |
| `linux.pve.node.maintenance` | inverse, `linux.pve.node.maintenance` | Entering is undone by the exit step, and the exit by entering again (0.275) | **No** | A step moves guests; a rolling maintenance asks for it again (*Resume*), never re-run from the old plan |
| `linux.pve.node.reboot` | none | A reboot cannot be undone; one still in its warning can be cancelled on the node with `shutdown -c` (0.275) | **No** | A second run reboots the node again |
| `linux.pve.ct.packages.scan` | read-only | Nothing to undo: it only reads and simulates (0.275) | Yes | It only reads and simulates |
| `linux.pve.ct.packages.install` | none | No safe automatic downgrade; follow the recovery procedure for the container's package manager ([linux-updates.md](linux-updates.md#recovery)) (0.275) | **No** | A second install is previewed and approved again |
| `linux.pve.ct.restart` | none | A restart cannot be undone (0.275) | **No** | A second run restarts the container again |
| `linux.pve.snapshot` | none | A person removes the snapshot on the node; Rem0te never deletes a recovery point (0.276) | **No** | Each snapshot has its own name: another is asked for |
| `linux.rustdesk.rotate` | none | Rotate again, or set a password on the computer (0.309) | Yes | Another password is drawn and escrowed the same way |
| `linux.script.run` | none | What a script changes is its own; undoing it is another approved script (0.309) | **No** | The catalog cannot know whether a script does the same thing twice |

"Safe to repeat" is about the device, not about the request. The portal still refuses a second request while the
first is pending or uncertain, whatever the flag says.

**Which build carries it.** The agent's copy is compiled into the signed agent, so it ships with the next signed
build, but the agent reads neither field in 0.79: no plan, envelope, heartbeat or result changes, and an older agent
behaves exactly as before. The portal's copy is what the console shows. The approval signer loads the same
`catalog.ts`, and ignores both fields; it needs no reinstall for 0.79.

**Several devices, one plan.** An update ring, a script run or a software deployment can name up to 25 devices.
From 0.79, a job on one device's Actions tab also counts how every device of that plan stands (succeeded, failed,
refused, not executed, uncertain, waiting, canceled) and marks it **Partial** when some succeeded and some did not.
Counts only: the other devices' names and results stay on the deployment or Tasks page.

## Rechecked at dispatch

Between approval and the first delivery, the portal rechecks everything that may have changed:

- the device is still in that customer, with the same device identity and device class;
- the requester still has access to it, and their access level still allows the request;
- the requester isn't paused by a fleet limit, and a write is admitted.

If any check fails, the plan is canceled with the reason, and the cancellation is audited (`ACTION_DISPATCH_BLOCKED`).
A plan whose window has closed expires undelivered.

## Evidence

Each step is in the activity log, against the job:

`ACTION_REQUESTED` (with the digest) → `ACTION_APPROVAL_UPDATED` → `ACTION_DISPATCHED` → `ACTION_RESULT` (with the
outcome and what was observed). Refusals and blocks are recorded as `ACTION_DISPATCH_BLOCKED`, cancellations as
`ACTION_CANCELED`, reconciliations as `ACTION_RECONCILED`.

The signer keeps its own record of every decision in its state directory, outside the portal's database: who, with
which credential, when, and over which digest.

## Maintenance actions (0.32)

Four more catalog actions, each requested from the device's **Actions** tab (**Run action** at the top of its page
opens it), each naming one device. They use everything above unchanged: the separate signer, passkey approvals,
the agent's own checks, the journal, the dispatch rechecks, containment and the audit trail. What is different:

- **Two different approvers, always.** All four are high impact on any device, workstation or not. The portal, the
  signer and the agent each derive that independently; a plan that claims `low` is refused (`risk_mismatch` at the
  signer, `risk_understated` at the agent).
- **Closed parameters.** One allowlisted service name, one whole number of minutes, or nothing at all.
- **Not offered to ClientSt0r.** `capabilities` lists only the Print Spooler start (from 0.280; update install
  was listed until 0.279 but its proposals always failed `ACTION_NOT_DIRECT`), and a proposal naming a
  maintenance action is `ACTION_NOT_IN_CATALOG`. Offering them is a change to the ticket-rmm
  contract that ClientSt0r has not agreed to.

| Action | Parameters | What the agent does |
|---|---|---|
| `windows.service.restart@1` | `{"service": <one of the list below>}`, or from 0.192 exactly `{"service": "RustDesk", "ignoreRemoteSession": true}` ([Unlock remote desktop](#unlock-remote-desktop-0192)) | Re-checks the name against a charset (`^[A-Za-z0-9_]{1,64}$`) and its own allowlist. Journals *executing*, then *stopping*, asks the service manager to stop it and waits up to 60 s, journals *starting*, starts it, and checks it 10 and 30 seconds later. A stopped service is only started. A service with running dependents is refused by Windows, and nothing else is stopped. The startup type is never changed |
| `windows.reboot.schedule@1` | `{"delayMinutes": 5…1440}` (the page offers 5, 15, 30 min; 1, 2, 4 h), and from 0.54 optionally `"onlyIfRequired": true` and `"ignoreRemoteSession": true` ([below](#scheduling-a-restart-054)) | Runs `%SystemRoot%\System32\shutdown.exe /r /t <seconds> /d p:4:1 /c <fixed warning>`. Never immediate. If Windows already has a restart or shutdown pending, it changes nothing (`restart_already_scheduled`) |
| `windows.reboot.cancel@1` | none | Runs `shutdown.exe /a`. Reports `no_change` when nothing was pending |
| `windows.logs.collect@1` | none | Collects the fixed sources below, redacts them, and returns them in its result. Also needs `computers:event_logs` |

**The service list** is `Spooler`, `wuauserv` (Windows Update), `BITS`, `W32Time` (Windows Time), `WinRM` and
`RustDesk`. Each is an ordinary service whose restart is a routine repair and whose absence for a few seconds harms
nothing permanent. Left off deliberately:

- security products and the security subsystem: Defender (`WinDefend`, `WdNisSvc`, `Sense`), the firewall
  (`mpssvc`, `BFE`), Security Center, `lsass`, `SamSs`, `KeyIso`, `VaultSvc`, `Netlogon`. Restarting them is what
  an intruder wants, and a failed restart leaves the device unprotected;
- `EventLog`: restarting the event log is how activity is hidden;
- `RpcSs`, `DcomLaunch`, `RpcEptMapper`: Windows will not stop them, or stops everything with them;
- `Dnscache` (DNS Client): Windows 10 and later refuse to stop it, so the action could only fail;
- `LanmanWorkstation` (Workstation): stopping it drops every open file and mapped drive, and Netlogon depends on it
  on a domain member.

The list is compiled into the agent and repeated in the portal's catalog; the security invariants check the two
agree and that no security or core service is on it. Changing it is a new agent release and a review.

**The restart warning** is fixed text. Its only inputs are the time and delay the agent computed itself and the job id
it verified:

> Your IT support provider has scheduled a restart of this device for 14:30 on Tue 10 Nov (in 30 minutes). Please
> save your work and close your programs before then: programs still open will be closed without saving. Approved
> maintenance, reference 1a2b3c4d.

The delay counts from when the device receives the approved plan, at its first check-in after approval. So a
restart plan's signed window is at most **2 hours** (the portal refuses longer with `WINDOW_TOO_LONG`, and the signer
and the agent refuse it too): a restart must not land many hours after the time its approvers had in mind.

**Canceling** is a second action with its own two approvals. If you may need to cancel, request and approve the
cancel early; a restart whose delay ends first is not stopped. It cancels whatever is pending on the device,
including a restart someone else scheduled there — and, from 0.34, one an update plan scheduled.

**Update restarts use the same path (0.34).** An update plan with the restart rule `if_required_in_window`
([Staged patching → Restarting after updates](staged-patching.md#restarting-after-updates)) schedules its restart
through the code `windows.reboot.schedule` runs: the same `shutdown.exe /r` call, the same fixed warning, the same
reboot record for the cancel, after a fixed 15 minutes. The session rule is the same too, but its result differs: the
updates are already installed, so an open session (or "cannot tell") does not end the job `not_executed`. The
install's result stands, and the restart is reported `restart_deferred`. It also defers if the restart would fall
after the plan's window. It has not yet run on a real Windows computer.

**Open sessions.** Before scheduling a restart, and before restarting the RustDesk service, the agent counts
incoming RustDesk sessions (the `rustdesk.exe --cm` connection-manager processes, the same signal the heartbeat
reports). If one is open, the job ends `not_executed` (`remote_session_open`); if the agent cannot tell, it ends
`not_executed` (`session_state_unknown`). Either way nothing changed and it is final: request it again. The check runs
after the signed pause and before the job is journaled *executing*. It is made **once, when the restart is
scheduled**: someone who connects during the warning period sees the Windows warning on screen but does not stop the
restart. **A signed-in user does not stop the restart. They see the 15-minute warning, and unsaved work is lost.**
Console and Remote Desktop sessions are not checked, deliberately: people leave themselves signed in, so a rule
that waited for them would mean a device that never restarts. The warning is the safeguard.

### Unlock remote desktop (0.192)

RustDesk refuses every new connection while any open session has privacy mode on (the client says *Someone turns on
privacy mode, exit*). A technician who left privacy mode on from one computer cannot connect from another, and the
ordinary RustDesk restart will not help, because it waits until nobody is connected. **Unlock remote desktop**, at the
owner's request ("We need a way to kill a 'locked' privacy session"), is the one exception:

- It is `windows.service.restart@1` with exactly `{"service": "RustDesk", "ignoreRemoteSession": true}`. The flag is
  accepted only when exactly `true` and only beside `RustDesk`, the same on the agent, the portal and the approval
  signer. Any other service, value or extra field is refused (`params_not_allowed`).
- The agent skips the open-session check for that form only, restarts the RustDesk service, and so **ends every
  RustDesk session on the device**. Privacy mode ends with them, and the next connection is accepted. The result
  records `sessionOverride` and how many sessions were open (or `unknown`).
- Everything else is unchanged: high risk, one device, signed and approved like any restart (two approvers, or
  direct mode), refused under an `actions` pause, never offered to ClientSt0r. The approval page says it ends every
  session.
- It needs the 0.192 agent. The portal refuses it for a device reporting an older agent
  (`409 UNLOCK_NEEDS_NEWER_AGENT`); an older agent would refuse the plan anyway.
- The console offers it on the device page, beside the remote health card on the Overview, and in **Tools**, only
  where the Tools panel would open it (a signed Windows agent 0.192 or later, a person who may request higher-risk
  actions there, an approval signer, no `actions` pause). It asks first, in plain words, and runs at the device's
  next check-in.

It has not run on real Windows.

### Scheduling a restart (0.54)

**At a date and time.** The restart form (Actions tab, the Patches tab's restart banner, and **Schedule restart…** in
the device list's bulk bar) offers *At the next check-in* or *Schedule*: a date and time in a named zone (the
device's site, your profile, this browser, or UTC), up to **14 days** ahead (`SCHEDULE_TOO_FAR`, `SCHEDULE_IN_PAST`,
`INVALID_TIMEZONE`). The portal sends it as `restartAt` and signs the plan's `notBefore` as that time minus the
warning, so the device restarts at the time chosen; the plan runs for at most 2 hours after that. Nothing is
handed out before `notBefore`, the agent refuses it early by its own clock, and until it reaches the device it is
canceled with the existing cancel (**Automation → Tasks**, or the device's Tasks panel).

**Only if a restart is required** (`onlyIfRequired: true`). The device decides when the plan runs, from Windows'
own pending-restart state (Component Based Servicing, Windows Update's `RebootRequired`, pending file renames). If
nothing is pending it reports `no_change` (`no_restart_required`) and does not restart; if it cannot read the
registry it reports `not_executed` (`reboot_state_unknown`).

**The RustDesk exception** (`ignoreRemoteSession: true`), at the owner's request: *Restart even if a technician is
connected through RustDesk (their session is dropped)*. It reverses, for that one request, the rule above that an
open RustDesk session stops a restart.

- The checkbox is never ticked by default. The flag is in the plan only when ticked, so every other plan keeps its
  bytes and digest.
- The agent honours it only from the signed plan and skips only the session check. The warning always shows.
- The result records `sessionOverride` and how many sessions were open. The audit has it on the request and the
  result, and Tasks says *restarted although a technician was connected through RustDesk*.
- It applies to `windows.reboot.schedule` and to a patch policy's restarts
  ([Staged patching → Restart windows](staged-patching.md#restart-windows-054)). Restarting the RustDesk service
  has its own form of it, *Unlock remote desktop* (0.192, below).

**Both flags need the 0.54 agent.** An older agent refuses a plan carrying either (`params_not_allowed`: its parameter
check allows only `delayMinutes`). The portal refuses the request first, for a device reporting an older agent
(`ENDPOINT_NOT_READY`). Publish the 0.54 agent before using them.

**Bulk and device groups.** **Schedule restart…** in the Devices list acts on the selection, or on a device group's
members as you see them when you click (at most 200). Each device gets its own plan, exactly as if requested from
its Actions tab: its own scope, readiness, containment and one-at-a-time checks, its own approval in signed mode, and
its own audit entry. One that cannot take it is refused on its own with the reason. In direct mode the fresh sign-in
is asked once for the whole request.

**Collected logs.** Fixed sources, in this order, at most 12 KB from each and 40 KB in all:

| Source | What |
|---|---|
| `system_errors`, `application_errors` | Critical and Error events from the System and Application logs in the last 24 hours, at most 50 each, newest first (`wevtutil qe … /f:text`), with the device, user, task, opcode and keyword lines dropped |
| `agent_journal` | One line per recent approved action on this device, from the agent's journal |
| `agent_log` | The end of the agent's own log |
| `rustdesk_log` | The end of the newest `.log` under the RustDesk service profiles' log directories. A person's own profile is never read; links are not followed |

The agent redacts before anything leaves the device: control characters, user-profile paths (`C:\Users\<name>`
becomes `%USERPROFILE%`), opaque tokens of 40 characters or more, and anything written as `password=`, `secret:`,
`token=`, `api_key=`, `Authorization: Bearer …`. The portal does not trust that copy: it applies the diagnostics
catalog's redaction and the same credential rule again, and the size caps, before storing it. Names of people,
devices, files and network addresses can remain; the requester confirms that before asking.

Who sees it: requesting a log collection needs `computers:event_logs` as well as permission to request actions (for a
technician, from the same grant as the device, as for the Event Log tab). Anyone viewing the job without it sees
that text was collected and withheld, never the text. A requester who loses that permission between approval and
delivery has the plan canceled at dispatch (`requester_lost_capability`). The activity log records each source's size,
not its text.

**Results.** The service restart reports the state before, after the stop and at both checks. The restart schedule
reports the time it scheduled the restart for; **it cannot report the restart itself**, which shows afterwards as a
new boot time in the inventory. An interrupted job (the agent stopped mid-action) is reported uncertain with how far
it got (`stopping`, `starting`, `scheduling`, `canceling`, `collecting`) and, for a service restart, the service's
state now; reconcile it as for the spooler (`running`, `stopped`, `restart_scheduled`, `no_restart_scheduled`,
`other`).

**Where it is inert.** Like the first two actions, these need an approval signer installed and a device on a 0.32+
signed agent build. Production has no signer installed, so the Actions tab says "no approval signer is configured"
and requests nothing; a device whose agent does not report an action shows that action as not available on it.

## Services and Task Manager (0.45)

> **Not yet run on real Windows.** Both actions are proven against a simulated service manager and process table,
> through the real portal, signer and agent decision code. The Windows calls are compiled and vetted, but have not run
> on a Windows device. The tabs say so too.

Two actions, each on one device, requested from the device's own tabs and never from the Actions tab
(`ACTION_NOT_DIRECT`):

| Action | What it does | Requested from |
|---|---|---|
| `windows.service.control@1` | Start, stop or restart one service, or set its startup type to Automatic, Automatic (delayed start), Manual or Disabled | **Services** tab: the row's *Start*, *Stop*, *Restart* and *Startup type…* buttons |
| `windows.process.stop@1` | End one process, optionally with the processes it started (children first, at most 64) | **Processes** tab: the row's *End process* button |

Both are **high impact on any device**, need an approval signer, a device on a 0.45+ signed agent that reports the
action, and the device online. They are never offered to ClientSt0r. Only one service change and one *End process*
can be open per device at a time.

**Direct mode.** In a customer in direct mode the request is signed as soon as you make it, with no approval step, so
the button asks you to confirm it is you while `actions.direct` is set to *Ask* (Settings → Confirm it is you), and the dialog says *it runs as soon as you request it*. In
signed mode it waits for two approvers as any other action does. The containment *actions* pause stops both: the tabs
show the pause and request nothing, and the agent refuses a plan under a signed pause before it asks Windows anything.

**Editing a service is its startup type only.** Nothing in rem0te changes a service's program (binary path), the
account it runs as or its password, its recovery actions or its dependencies. Each of those would let whoever
changes it run a program of their choice as SYSTEM, so the action has no parameter for them, the portal's request has
no field for them, and the agent's only configuration call passes *no change* for everything but the start type. Do
those on the device itself, in a remote session.

### What the plan names, and what the device checks

A service plan names the service's key name, the display name the latest service list showed, the operation and (for
a startup-type change) the start type. A process plan names the process id, its image name and its start time, from
the latest process list, to the millisecond. The portal refuses anything its own latest snapshot doesn't list
(`SERVICE_NOT_IN_SNAPSHOT`, `PROCESS_NOT_IN_SNAPSHOT`): refresh the tab and try again.

On the device, after the signed pause and before anything is journaled as executing, the agent reads the service or
process itself:

- **A service** must exist, be a service (a kernel or file-system driver, or a boot or system start type, is refused
  `not_a_service`) and still have the display name the plan names (`service_changed` otherwise). It then starts,
  stops or reconfigures it through the service control manager only — never `sc.exe` or PowerShell — reads it back,
  and reports both the state and the startup type it found. Starting a running service, or setting the startup type
  it already has, is `no_change`.
- **A process** must still have that id **and** that name **and** that start time. Windows reuses process ids: if
  the id now belongs to a process started later, or with another name, the plan is refused `process_changed` and
  nothing is ended. The agent opens the process, checks its start time again on the very handle it will end it
  through, then calls `TerminateProcess` — never `taskkill` — and reports whether it is still running. A process that
  is already gone is `no_change`. Ending is immediate: the program isn't asked to close, and anything unsaved is lost.

### What is protected

Refused by the portal and again by the device, compared case-insensitively. The tabs show *Protected* on these rows
with the reason, and no buttons.

- **Services, never changed in any way:** Defender and Defender for Device, Windows Security, the firewall and its
  filtering engine, System Guard, web threat defence, the event log, the security accounts manager, key isolation, the
  credential vault, Netlogon, cryptographic services, Group Policy; RPC, the DCOM launcher, the session manager, Plug
  and Play, Power, the user profile service, WMI, the Windows Modules Installer, the broker and event services the
  shell depends on, Application Information; **Task Scheduler** (the agent's heartbeat is a scheduled task); and DHCP
  Client, DNS Client, Network Store Interface and Workstation, which the device needs to be reached. Any service whose
  name begins `Rem0te` is rem0te's own and is never touched.
- **RustDesk** can be started, restarted or set to Automatic, never stopped or set to Manual or Disabled. A RustDesk
  restart waits for no open RustDesk session: with one open, or when the agent can't tell, it is `not_executed`
  (`remote_session_open`, `session_state_unknown`) and nothing is restarted. To end the sessions on purpose, use
  [Unlock remote desktop](#unlock-remote-desktop-0192).
- **Windows Update, the Update Orchestrator, Windows Update Medic and BITS** can be stopped and restarted, never
  disabled.
- **Processes, never ended:** System and Idle (process ids 0 and 4), Registry, Memory Compression, Secure System,
  `smss`, `csrss`, `wininit`, `winlogon`, `services`, `fontdrvhost`, `dwm`, `lsass`, `lsaiso`, Defender's
  `MsMpEng`, `NisSrv` and `MpDefenderCoreService`, `MsSense`, `SecurityHealthService`, `SgrmBroker`, and rem0te's and
  RustDesk's own processes. **`svchost`** is refused with *stop the service instead*: a service host runs several
  services, and ending it stops all of them. If any process in a tree is protected, nothing in it is ended.

### The tabs

The **Processes** tab is a task manager: name, process id, user, CPU time, memory and start time, sortable and
filterable, with the total memory. *Keep refreshing* asks for a new process list at most once a minute while the tab is
open; the automatic snapshots (§50) keep their own five-minute cadence while anyone has the tab open. Command lines
are not shown: the process list never collects them.

The **Services** tab shows each row's buttons only when that operation is allowed for that service, and *Startup
type…* offers only the start types allowed for it. After a request finishes, the tab asks for a new list so the row
shows what the device now reports; the last result for the row (what the device saw, or why it refused) is shown
beside it.

![Startup type… on a stopped Print Spooler: what the latest list says, the start types allowed, the reason, the window and the confirmation](screenshots/guide/service-control.png)

1. **What the latest list says** — the service's state and startup type, and that the device checks its display
   name again before changing anything.
2. **New startup type** — only the types allowed for this service; the current one is not offered. Below it, what is
   never changed: the program, account, password, recovery actions and dependencies.
3. **The warnings** — what stops while the service is stopped, when a startup type change takes effect, what is
   refused, and that this has been tested only against a simulated Windows.
4. **Why** — optional, recorded in the audit log (shown to the approvers in signed mode).
5. **The confirmation** — tick it to enable the button.
6. **Run it** — in direct mode the plan is signed at once and runs at the device's next check-in; in signed mode
   the button is *Request it*.

![End process on SearchIndexer.exe: the process id, name and start time the device checks, the tree option, the reason and the confirmation](screenshots/guide/process-stop.png)

1. **What the device checks** — when the process started and as whom. It ends it only if that process id still
   has that name and that start time.
2. **And the processes it started** — ends the tree, children first, at most 64; nothing if any of them is
   protected.
3. **Why** — optional, recorded in the audit log.
4. **The confirmation** — the process ends at once, and anything unsaved is lost.
5. **Run it** — as for a service.


## Removing the agent from the console (0.250)

> **Not yet run on real Windows.** The removal is the agent's own (`internal/agent`, the same code as
> `rem0te-agent.exe uninstall`), proven against real directories and a simulated Task Scheduler, registry, process
> table and RustDesk uninstaller, through the real portal, signer and agent decision code. The Windows calls are
> compiled and vetted, but haven't run on a Windows device as SYSTEM from a heartbeat.

`windows.agent.remove@1` removes the signed agent from one Windows device: its two scheduled tasks, the tray's Run
value, its running processes by exact path, `C:\Program Files\Rem0te`, `C:\ProgramData\Rem0te` (its state, keys,
logs, journal and results) and `HKLM\SOFTWARE\Rem0te`, exactly as the command at the device does
([Clients](clients.md), *Removing the Windows agent*). The one parameter is RustDesk **kept** or **removed**
(the command's `--keep-rustdesk` and `--remove-rustdesk`). Keeping RustDesk where Managed Secure Access changed its
settings is refused on the device, as at the command.

**Who and how.** The device page's **Agent** card shows *Remove agent* only on a Windows device, and only to someone
with *Remove/revoke devices* (`computers:remove`) for it who may request higher-risk actions there; anyone else sees
nothing. It asks for a reason, asks you to confirm with the consequences (`useConfirm`), and, when Settings → Confirm
it is you sets `agent.remove` to *Ask*, for a fresh sign-in (off by default, like every key but two). It is never
requested from the Actions tab (`ACTION_NOT_DIRECT`), never offered to ClientSt0r, and **never in direct mode**: it
always needs two distinct approvers, and a customer in direct mode is told so and requests nothing
(`AGENT_REMOVAL_NOT_POSSIBLE`). The signer refuses a direct plan for it (`direct_not_allowed`) and so does the agent.
The approval page leads with a destructive warning and says what happens to RustDesk.

**Why it is not the command.** `rem0te-agent.exe uninstall` refuses SYSTEM, so nothing the portal starts can run it
(§236). The approved action is a separate entry, `RemoveForApprovedAction`, that accepts **only** SYSTEM and a job
id, and only the action runner calls it, after the plan's signature, target, window and two approvers are checked.
Neither entry can be reached through the other.

**The result survives the removal.** The removal deletes the journal, the results folder and the heartbeat task that
would carry a result, so the device reports twice, through channels it already has:

1. Before it removes anything, it writes a `removal_started` result with what it will remove (tasks, folders,
   RustDesk) and waits for the heartbeat to deliver it and the portal to acknowledge it. The portal records it as
   *Removal started*, not as a result. Without an acknowledgement within 20 minutes it removes nothing and ends
   `not_executed` (`start_not_acknowledged`). Once it has started, the plan is never handed over again: the
   journal that would answer a second delivery is gone.
2. Afterwards its last report (`POST /enrollment/agent-removed`, the command's) names the job. The portal records
   the outcome from it: *succeeded*, or *partial* when something could not be removed, with what happened to
   RustDesk and how many items wait for a restart. The device page's *Agent removed* notice names the approved action.

If the last report doesn't arrive within 30 minutes of the start, the device is recorded **outcome unknown — the
agent went silent after starting removal**, never as removed. Check the device and reconcile it on the Actions tab;
a last report that arrives later is still recorded. The device's record, history and device secret stay in the
console until someone archives or forgets it (whether a console removal should also retire the device secret is
an open question).

## Uninstalling an installed update (0.252)

> **Not yet run on real Windows.** The decisions are the agent's own (`internal/action/updateuninstall.go`), proven
> against a simulated servicing stack through the real portal, signer and agent decision code. DISM and the
> servicing folder are reached from one compiled, vetted exec site (`update_uninstall_windows.go`) that has not run
> on a Windows device; the Windows lab's dry run reads DISM's list and manifests and removes nothing.

`windows.update.uninstall@1` uninstalls one installed Windows update from one Windows device, **where Windows allows
it**. The one parameter is the KB number (`KB` and six to eight digits, nothing else): never a package name, a path
or a command.

**Who and how.** The device's **Patches** tab lists, under *Installed updates (from Windows Update history)*, every
KB whose latest history entry is a successful install, each with **Uninstall…** where it is offered: on a Windows
device, to someone who may request higher-risk actions there. Defender definition updates, the Malicious Software
Removal Tool and Office updates are listed with why they are not uninstalled here (they are not Windows servicing
packages). It asks for a reason, asks you to confirm with the consequences (`useConfirm`), and, when Settings →
Confirm it is you sets `update.uninstall` to *Ask*, for a fresh sign-in (off by default). It is never requested from
the Actions tab (`ACTION_NOT_DIRECT`), never offered to ClientSt0r, and **not in direct mode**: two distinct
approvers sign it, a customer in direct mode is told so (`UPDATE_UNINSTALL_NOT_POSSIBLE`), and the agent refuses a
plan signed in direct mode (`direct_not_allowed`). The approval signer itself does not yet refuse one: the catalog's
`neverDirect` flag is held to `windows.agent.remove` by §251, and changing that is the owner's decision
(`pm.update-uninstall-never-direct-signer`).

**What the device decides.** It never trusts the portal's list:

1. It lists its servicing packages with `dism.exe /English /Online /Get-Packages /Format:Table` and reads each
   candidate's manifest (`%SystemRoot%\servicing\Packages\<package>.mum`) for the KB it belongs to, its release
   type and whether it is marked permanent. A cumulative update's package name does not carry its KB, so the
   manifest is what names it.
2. It refuses, and runs nothing, when: no package names the KB (*not found*: removed already, or not a Windows
   update); the package is superseded, staged or still installing (*not installed*); more than one installed package
   names the KB (*ambiguous*: remove it at the device); its manifest cannot be read; it is a feature, language or
   foundation package (*not an update*); or it is a servicing stack update or marked permanent (*permanent*). A
   package already marked for removal is reported *restart pending*.
3. It removes the one package with `dism.exe /English /Online /Remove-Package /PackageName:<package> /Quiet
   /NoRestart`, an argument array with no shell, and never restarts the device.
4. It lists the packages again. **Uninstalled** only when that list no longer shows the package installed and DISM
   did not ask for a restart. DISM's 3010, or the package left *Uninstall Pending*, is **restart pending**: the
   update stays in effect until the device restarts. A list it cannot read afterwards is **outcome unknown**, never
   uninstalled; check the device and reconcile it on the Actions tab.

**Why DISM and not wusa.** Since February 2021 Windows 10 and 11 cumulative updates ship combined with the servicing
stack update. Microsoft's cumulative update notes say a combined package cannot be removed with
`wusa.exe /uninstall`, because the servicing stack cannot be removed once installed; the cumulative update is
removed with DISM's `/Remove-Package` naming the cumulative update's own package, which is what this does. The
servicing stack half is permanent and refused. `wusa /uninstall /quiet` has also been reported to fail silently on
current Windows Server releases. After `DISM /Cleanup-Image /StartComponentCleanup /ResetBase`, Windows refuses to
remove updates installed before it; DISM's refusal is reported as *not uninstalled*, with its exit code.

**Afterwards.** Windows Update offers the update again at the next scan, and a patch policy or deployment may install
it again: add a [KB hold](staged-patching.md#kb-holds-0169) to keep it off. Uninstalling it removes its security fixes.

## Removable storage (0.267)

> **Not yet run on real Windows.** The decisions are the agent's own (`internal/action/removablestorage.go`), proven
> against a simulated registry through the real portal, signer and agent decision code. The registry is reached from
> `removable_storage_windows.go`, which has not run on a Windows device; the Windows lab's step
> (`TestLabRemovableStorageDryRun`) is written and has not run. No USB drive has been blocked by it.

`windows.storage.removable@1` sets Windows' own **Removable Storage Access** policy on one Windows device: the
`Deny_Read` and `Deny_Write` values under
`HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{class GUID}`, the values the Group Policy
settings *Removable Disks: Deny read access* and *Deny write access* (and the same for the other classes) write.
Nothing else is written: not *All Removable Storage classes: Deny all access* (`Deny_All`, read only), not
`Deny_Execute`, not a custom class, not a device or its instance ID.

| Mode | `Deny_Read` | `Deny_Write` |
|---|---|---|
| **Block** | 1 | 1 |
| **Read-only** | removed | 1 |
| **Allow** | removed | removed |
| **Restore** | as recorded | as recorded |

The parameters are closed: the mode, and one to four classes from *removable disks* (USB drives, memory cards),
*CD and DVD*, *WPD* (phones, cameras and media players) and *tape*, each once, in that order. A restore also names the
two values per class to put back (`absent`, `0` or `1`), and the portal builds those only from the newest change
Rem0te made on that device, exactly as the device read them before it wrote. No key, value, GUID, device or path is
a parameter.

**Who and how.** The device's **Security** tab has a *Removable storage* card: what the newest security check read
(the mode, each class, who set it), what a security policy requires there and whether the device complies, and the
request. It is drawn on a Windows device for someone who may request higher-risk actions there. It asks for a
reason, confirms with the consequences (`useConfirm`), and asks for a fresh sign-in when Settings → Confirm it is
you sets `storage.removable` to *Ask* (off by default). It is never requested from the Actions tab
(`ACTION_NOT_DIRECT`), never offered to ClientSt0r, and **not in direct mode**: two distinct approvers sign it, a
customer in direct mode is told so (`REMOVABLE_STORAGE_NOT_POSSIBLE`), and the agent refuses a plan signed in direct
mode (`direct_not_allowed`). The approval signer refuses a direct plan for it too, at admission (`neverDirect`,
the owner's decision of 2026-12-22, as for `windows.agent.remove`, without the destructive banner). Containment
and the actions pause stop it as they stop every action. Because a second run writes nothing once the values are in
place, the bounded automatic retry (§110) may repeat it; the owner kept that on (2026-12-22).

**Another manager is never fought.** Before it writes anything the device refuses, with the reason, where:

- an MDM holds removable-storage settings (the PolicyManager's `Storage/RemovableDiskDenyWriteAccess`, or any
  `ADMX_RemovableStorage` value): *mdm_managed*;
- the local Group Policy object's `Registry.pol` has an entry for the key: *gpo_managed*;
- a value is set and Rem0te did not set it (a domain Group Policy, an MDM, a script or a person did): *set_elsewhere*;
  or Rem0te set it and something has changed it since: *changed_elsewhere*;
- `Deny_All` is set and the mode is not Block: *deny_all_set*;
- a value is of another type or number: *unexpected_value*; anything it cannot read: *not executed*.

What Rem0te wrote is recorded in the agent's SYSTEM-only state folder, which is how it tells its own values from
anyone else's. The portal also refuses before any plan where the newest report shows the MDM's deny-write value
(`STORAGE_MANAGED_ELSEWHERE`). A domain Group Policy that sets the same values later replaces Rem0te's at its next
refresh; the card then says *changed since Rem0te set it*.

**Verified, never assumed.** After writing, the device reads every value back. **Applied** only when each is exactly
what the mode sets; a value it cannot read back is **outcome unknown** (reconcile it on the Actions tab), one that
differs is **not applied**, and a write that fails part way puts back the values already written. A request for what
is already in place writes nothing and says so. The device is not restarted, and drives already connected may keep
their access until they are reconnected. Removing the agent leaves the policy as it is: allow removable storage
first if it should not stay.

**Policy.** A security policy may require one of *Removable storage: block*, *read-only* or *allow* (see
[Security policies](security-policies.md#removable-storage-0267)). Nothing applies it on its own: the card offers
the policy's mode as this same request.

## Rotating a local administrator password (0.268)

`windows.localadmin.rotate@1` gives one Windows device's managed local
administrator account a new password, drawn on the device and escrowed
encrypted to this server's key. It is requested from the device's Security tab
(**Local administrator password → Rotate now**) or by the customer's schedule,
never from the Actions tab. **High risk, one device, two approvers, never in
direct mode** (the portal, the signer and the agent each refuse a direct plan),
not offered to ClientSt0r. The plan names the customer policy's account,
whether a missing one is created, the length and character set (closed values)
and the escrow public key with its id; never a password. The device refuses
where Windows LAPS or legacy LAPS manages the password or where it cannot tell
(`windows_laps_configured`, `legacy_laps_configured`, `laps_unreadable`), a
missing account the policy does not create (`account_missing`), an account
that is not an administrator (`not_administrator`) and a domain controller
(`domain_controller`). It succeeds only when a network logon check accepts the
new password. The whole flow, the reveal and the escrow are in
[local-admin-passwords.md](local-admin-passwords.md). Tested against a
simulated Windows computer only.

## Application control (0.269)

> **Not yet run on real Windows.** Proven against a simulated AppLocker policy store through the real portal, signer
> and agent decision code; the Windows lab's step reads and writes nothing.

`windows.applocker.apply@1` applies a customer's AppLocker rule set to one Windows device with **every collection in
audit mode**, and `windows.applocker.enforce@1` switches chosen collections of that same audited policy to
**Enabled**. Both are high risk on any device, one device per plan, two approvers, **never in direct mode** (the
catalog's `neverDirect`: the portal, the signer and the agent refuse a direct plan), never from the Actions tab and
never offered to ClientSt0r. Enforce carries the destructive warning on the approval page. Both are rolled back
through `windows.applocker.apply` with the audit-only policy (*Return to audit mode*).

The parameters are closed: the collections, the rule rows (publisher, a safe allow path, a file hash), and the
SHA-256 and length of the policy composed from them by `applocker-policy.ts`; enforce adds the collections to
enforce and the audited policy's hash. The portal and the signer compose the policy again and refuse a plan whose
hash differs; the XML travels beside the envelope, and the agent refuses it unless it hashes to the signed value and
passes its own strict allowlist. The portal refuses enforcement without an elapsed audit period, a fresh events read
and a recorded review. The full workflow is [Application control](application-control.md).

## Cleaning up disk space (0.293)

> **Not yet run on real Windows.** Proven against a simulated Windows (the agent's own decision and deletion code,
> with a directory standing in for each cache) through the real portal, signer and agent verifier.

`windows.disk.cleanup@1` deletes files from **system caches you choose, and nothing else**, on one Windows device.
Pick it on the device's **Actions** tab and tick the categories; none is ticked by default.

| Category | What is deleted |
|---|---|
| `temp` | Files in `%SystemRoot%\Temp` last modified more than 7 days ago, then folders left empty |
| `windows_update_cache` | Everything in `%SystemRoot%\SoftwareDistribution\Download`. The Windows Update service is stopped first and started again afterwards if it was running; if it will not stop, the cache is left alone and the category is reported failed |
| `recycle_bin` | Items in the system drive's `$Recycle.Bin` that were deleted more than 7 days ago (by the deletion time Windows records). Newer items and `desktop.ini` stay |
| `delivery_optimization` | Everything in the Delivery Optimization cache (the NetworkService profile's `DeliveryOptimization\Cache`) |

- **Closed parameters.** The plan is exactly `{"categories": [...]}`: one to four of the names above, each once, in
  that order. There is no path, pattern, drive or age to choose; where each category lives is compiled into the agent.
  The portal, the signer and the agent each refuse anything else (`params_not_allowed`).
- **Never your documents.** Nothing in a user's profile is read or deleted, except the recycle bin's week-old items.
  Links and junctions are skipped, never followed, so nothing outside a category's folder is reached through one.
  Files in use are left and counted as skipped.
- **High risk on any device**, one device per plan, two approvers. It is safe to repeat (a second run removes only
  what appeared since) and cannot be rolled back: deleted items do not come back.
- **No process.** The agent removes files itself and stops and starts the Windows Update service through the service
  manager; it runs no program for this.
- **What the result says.** Per category: `cleaned`, `partly_cleaned` (the walk stopped at its limit of 200,000
  entries), `missing` (no such folder on this device) or `failed` with the reason; files and bytes removed and files
  skipped; the Windows Update service's state before and after; and the system drive's free space before and after.
  `succeeded` means files were removed and every category was handled. `no_change` means nothing was old enough or
  present. `failed` (`category_failed`) means at least one category was not done. None of it proves the space stays free.
- **ClientSt0r.** It is not offered to ClientSt0r unless P25 is switched on (see
  [integration-clientst0r.md](integration-clientst0r.md), *More proposable actions*), and even then a proposal only
  creates a plan your approvers decide on.

## Linux: the health check (0.256)

On Linux, approved actions run on the **Linux management worker**, a signed
binary installed only with the installer's `--worker` option. The read-only
agent never runs one (see [inventory.md](inventory.md#the-linux-management-worker-0256)).
The worker verifies a plan exactly as the Windows agent does (the same code),
except that the plan must name the worker's own signed build and this
computer's endpoint, enrolment identity and management ID or RustDesk ID; a
Windows action is refused there, and a Linux action is refused by the Windows
agent. Its one action in 0.256 is **Check Linux health**
(`linux.health.check@1`): low risk on any computer, one computer, no
parameters, read only. It reports the boot id, kernel and uptime, free space
and inodes on `/` and `/var`, whether a package manager holds its lock (never
taking or breaking one), the package database's own check and the automatic
updaters that would compete with patching. Anything it cannot read is shown
as unknown. A Linux device's Actions tab offers only the worker's actions; with
no worker installed it says so. It has not run on a real Linux server.

## Linux: package actions (0.259)

The worker also runs `linux.packages.scan@1` (scan, preview and verify; low
risk), `linux.packages.refresh@1` (low), `linux.packages.download@1` and
`linux.packages.install@1` (high: two approvers). They are requested from the
device's Patches tab, not the Actions tab, and an install names exactly one
previewed and approved transaction manifest. See
[linux-updates.md](linux-updates.md#signed-package-actions-0259). None has run on a
real Linux server.

**From 0.261** the worker also restarts services (`linux.services.restart@1`)
and reboots (`linux.reboot@1`), both high risk (two approvers) and requested
only from the device's *Reboot and services* card, never from the Actions tab.
The rules are in [Linux updates](linux-updates.md#reboots-and-service-restarts-0261).

**From 0.275** the worker also acts on Proxmox VE (`linux.pve.*`): it
discovers a node and its cluster (`linux.pve.discover@1`, low risk), takes a
node into and out of maintenance (`linux.pve.node.maintenance@1`) and
reboots a node in maintenance (`linux.pve.node.reboot@1`), both high risk and
**never signed in direct mode**, requested only by a rolling maintenance one
node at a time; and it scans, installs in and restarts one container from its
node (LXC Method B: `linux.pve.ct.packages.scan@1` low,
`linux.pve.ct.packages.install@1` and `linux.pve.ct.restart@1` high). The
rules are in [Proxmox VE](proxmox.md). None has run on a real Proxmox VE node.
**From 0.276** it also takes one named snapshot of a guest on its node before
patching (`linux.pve.snapshot@1`, high risk, two approvers, verified in the
node's own snapshot list). Nothing rolls back, deletes or restores.

## Script runs (0.34)

`windows.script.run@1` runs one approved [script-library](script-library.md) version as SYSTEM in Windows
PowerShell, with typed arguments and a timeout. It uses everything above unchanged — the separate signer, passkey
approvals, the agent's checks, the journal, the dispatch rechecks, containment, the audit trail — and adds:

- **An allowlist on the signer.** The signer keeps its own list of approved script hashes in its state directory
  (`scripts/`, `script-revocations/`). An entry is added only by two passkey approvals on the signer's page, after
  the approvers read the content the signer holds and the hash it computed. The portal can propose an entry and
  revoke one; it can't add, activate or edit one. Revocation is by content SHA-256 and permanent.
- **The library's independent review, signed (0.213).** A high-risk version's reviewer signs their approval with
  their passkey on the signer's own page (`/attest/script/<request>`), over the content and hash the signer
  holds. The passkey must be on the roster, as an approver for the script's customer, and belong to the reviewer
  the request names, who wrote none of it. The portal keeps the signature with the review and forwards it with
  the proposal, and the signer verifies it again against the roster's public key before it adds the entry. In
  direct mode it refuses a high-risk proposal without one. Internal routes: `POST /internal/v1/script-reviews`
  and `GET /internal/v1/script-reviews/:id` (ask for one, read it back; nothing over HTTP signs), and the
  read-only `GET /internal/v1/scripts` listing (no content), which the portal reconciles against its own
  records. See [Script library → The review is signed](script-library.md#the-review-is-signed-with-the-reviewers-passkey-0213).
- **The signer judges a script's risk itself (0.216).** It does not take the portal's risk label on trust. A
  proposal is high risk if its label says so, if the signer's own run of the library's static-check danger rules
  over the bytes matches (`classifyContentRisk`, the same code the library runs), or if the signer has ever seen
  the same content hash declared or classified high: it writes each such hash once to `high-risk-content/` in its
  state directory, before deciding anything else about the proposal, and never removes it. A high-risk proposal
  needs an independent library review in every mode and, in direct mode, the reviewer's passkey attestation,
  whatever its label. `script high-risk` lists the remembered hashes. See
  [Script library → The signer judges the risk itself](script-library.md#the-signer-judges-the-risk-itself-0216).
- **The signer remembers a script's risk history (0.221).** Per script id, write-once in `script-history/`, the
  versions it has seen high and the independent reviews it verified on its own page since. A new entry below high
  for a script it has seen high needs an independent review verified after the newest high mark, or its own (with
  the passkey attestation in direct mode): the library's *a second person once* rule for a risk lowered from high.
  `script history` lists it. See
  [Script library → The signer remembers a script's risk history](script-library.md#the-signer-remembers-a-scripts-risk-history-0221).
- **Revocation reaches signed runs (0.36).** The signer publishes a signed revocation statement (every revoked script
  hash and archived software entry), the portal relays it at `GET /api/v1/public/approval/revocations.json`, and a
  0.36 signed agent refuses a revoked run before journaling it, and runs nothing signed after the newest statement it
  holds. See [Script library → Revocation](script-library.md#revocation).
- **Closed parameters.** `{"scriptVersionId", "sha256", "parameters", "timeoutMinutes"}`: a version id, its content
  hash, arguments checked against the version's declared parameters (by the portal, the signer and the agent), and a
  timeout of 1, 5, 10, 15 or 30 minutes. The plan carries a `script` block that must be exactly the signer's entry.
- **Always high risk.** Two different approvers on any device. Neither may be the requester or anyone who wrote or
  edited the script (`contributor_cannot_approve` at the signer, `contributor_approved` at the agent).
- **Up to 25 devices** of one customer per plan, each with its own result.
- **Requested from the script library**, not the Actions tab: `POST /endpoints/:id/actions` with this action is
  `ACTION_NOT_DIRECT`. Results appear on each device's Actions tab.
- **The content travels beside the envelope**, on the heartbeat. The agent refuses it unless it is exactly the signed
  length and SHA-256.
- **Bounded execution.** A fresh temporary folder, a constant command line
  (`powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File run.ps1`), arguments read from a JSON
  file and splatted, a job object with a 1 GiB memory limit that is terminated at the timeout, and the first 64 KB of
  stdout and stderr kept, redacted on the device and again by the portal. Output is kept 90 days.
- **Not offered to ClientSt0r.**

Results: `succeeded` (exit code 0), `failed` with `exit_code`, `timed_out` (stopped with everything it started; it may
have done part of its work), `failed` with `start_failed` or `workdir_failed`. Refusals before anything runs:
`script_missing`, `script_mismatch`, `bad_declarations`, `arguments_not_allowed`, `contributor_approved`,
`no_content`, `content_mismatch`, and `no_script_host` from an agent built without the runner.

**Not yet run on a real Windows computer.** The decision code and real PowerShell 7 on Linux are tested end to end
(`e2e-script-run.mjs`); Windows PowerShell 5.1, the SYSTEM context and the job object are not.

## Patch policies: approved once, signed by the signer

From 0.32, a person can approve a bounded **patch policy** instead of each update ring
([Staged patching → Patch policies](staged-patching.md#patch-policies)). It is the one case where a plan is signed
without its own two approvals, so the design keeps the decision on the signer:

- **The policy is approved like a plan**, on the signer's own origin at `/approve/policy/<id>`, by two people on the
  roster other than its author, with their passkeys. Customer sign-off applies if the customer requires it. On
  quorum the signer signs `rem0te-patch-policy-approved-v1` over the policy's digest and the approvals.
- **Each ring plan is evaluated by the signer** against the stored, signature-checked policy. The check is
  `evaluatePolicyPlan`, a pure function in `apps/api/src/actions/patch-policy.ts` that loads no Nest, Prisma or
  portal module. It checks:
  - every target's enrolled identity;
  - the ring order, against the signer's own ledger;
  - classes, severities and KBs;
  - the window, the expiry and the requester;
  - the restart rule: a plan may ask for no more than the policy allows (0.34, `reboot_not_allowed`);
  - the previous ring's gate, including canary-effective, computed only from results and scans **the devices
    signed themselves** (0.34).

  Only then is the plan signed, carrying the policy's approvers.
- **Ring results are signed by the devices (0.34).** Each 0.34 agent has an Ed25519 result key it generated and
  never exports. The policy names each device's key, so two approvers vouch for it, and on approval the signer pins
  it write-once to the device's enrolled identity (`device-keys/`). Before a later ring is signed, the signer checks
  every previous-ring result and the canary's scan under that key. A result that is missing, forged, from another
  device, about another plan or stale is refused with a named code. The portal relays the agents' signatures as
  received; it holds no device key and has no code that signs a device statement. The first time a device's key is
  named is trusted on first use: compare the fingerprint on the approval page with `rem0te-agent.exe status`. See
  [Staged patching → Signed results](staged-patching.md#signed-results-034).
- **The portal can propose a policy and ask for it to be revoked.** It can't approve a policy, un-revoke one, or sign
  under one. `POST /internal/v1/policies/:id/plans` is a request for the signer to decide; a refusal comes back as
  `409` with the code, and the signer keeps the last 50 with the policy.
- **Revocation** is a write-once file on the signer (`revocations/<id>.json`), merged into the policy on every read.
  Neither the portal nor the signer's own server rewrites it.
- A containment pause on the signer refuses new policies, policy decisions and every plan under a policy.
- **Policies expire after 90 days by default (0.188).** A patch policy, company-wide policy revision, automation
  schedule or restart window carries a signed date at most 90 days on, and the signer refuses every plan after it
  (`policy_expired`). *Never expires* is an exception: the portal asks the person to confirm it is them
  (`policy.neverexpire`, which asks by default), records `POLICY_NEVER_EXPIRE_GRANTED` before the document goes to
  the signer, shows it on the policy, and asks for a review every 90 days. The approvers see *Expires: Never* on the
  approval page, so they approve the exception too. Renewing an expiring policy is a new policy or revision,
  approved as before. The signer and the agent did not change for this: the signer has accepted a date or
  `expiry: "never"` since 0.63. See
  [Staged patching → Policy expiry and the never-expires exception](staged-patching.md#policy-expiry-and-the-never-expires-exception-0188).

  **Upgrading to 0.188** keeps every policy that never expired: migration 0160 flags it *Needs review* with a review
  due 30 days after the upgrade, and expires or revokes nothing. Review each one on *Patching* or *Automation →
  Schedules* (*Mark reviewed*), or replace it with one that expires.

The signer operator's CLI:

```bash
$S patch-policy list                                   # status, signature check, approvals, plans signed, last refusals
$S patch-policy revoke --id <policyId> --reason 'why'  # one-way
$S device-key list                                     # 0.34: pinned result keys, fingerprints, the policy that pinned each
$S device-key forget --endpoint <endpointId> --reason 'why'  # remove a pin after reading the new fingerprint on the computer
$S third-party list                                    # 0.317: third-party update policies, signature check, approvals, plans signed
$S third-party revoke --id <policyId> --reason 'why'   # one-way
$S update-root pin --file 1.root.json --sha256 <hex>   # 0.317: pin the update repository's root (version 1)
$S update-root show                                    # the pinned root, the metadata versions accepted, the curated feed held
```

**Third-party update policies (0.317, §328)** take versions and hashes only from the curated
version feed, which this signer verifies from a root you pin once: read the SHA-256 of
`metadata/1.root.json` on the release machine (`sudo rem0te-signed-status`), copy the file here
and run `update-root pin`. Never take the hash from the portal. Until then nothing is signed
under such a policy.

## Setting it up

For the full production order, including patching, see [Patching setup](patching-setup.md).

You need a working signed update chain first ([update-signing.md](update-signing.md)). That's how devices learn
the approval key.

**1. Install the signer (root, once).**

```bash
cd apps/api && npx nest build
node scripts/build-approval-signer.mjs --out /tmp/rem0te-approver
(cd /tmp/rem0te-approver && npm install --omit=dev) && echo ok     # must print ok
sudo useradd --system --home /var/lib/rem0te-approver --shell /usr/sbin/nologin rem0te-approver
sudo rsync -a --delete /tmp/rem0te-approver/ /opt/rem0te-approver/
sudo chown -R root:root /opt/rem0te-approver && sudo chmod -R go-w /opt/rem0te-approver
sudo install -d -m 0750 -o root -g rem0te-approver /etc/rem0te-approver
sudo tee /etc/rem0te-approver/signer.env >/dev/null <<'ENV'
APPROVAL_SIGNER_DIR=/var/lib/rem0te-approver
APPROVAL_ORIGIN=https://approve.example.com
APPROVAL_RP_ID=approve.example.com
APPROVAL_PUBLIC_PORT=3201
APPROVAL_INTERNAL_PORT=3202
ENV
sudo cp deploy/systemd/rem0te-approval-signer.service /etc/systemd/system/
```

Give it its **own hostname**, not a path on the portal's. Uncomment the `approve.` site at the end of
`deploy/caddy/Caddyfile`. On the same origin as the portal, any script the portal served could drive the approval
page.

**2. Generate the key, and publish its public half through the release chain.**

```bash
S="sudo -u rem0te-approver env APPROVAL_SIGNER_DIR=/var/lib/rem0te-approver node /opt/rem0te-approver/dist/approval-signer/main.js"
sudo systemctl start rem0te-approval-signer   # creates the state directory
$S keygen > approval-keys.json                # refuses to overwrite an existing key
```

Take `approval-keys.json` (public keys only) to the release machine, and sign it in with the next release:

```bash
rem0te-release release -repo DIR ... -add approval/keys.json=./approval-keys.json
```

`rem0te-release` refuses a key list the agent would reject.

**3. Enrol the approvers.** Each approver adds a passkey to their account (**Account → Passkeys**). Under it they
see an **approval fingerprint** and an export. They send the export to the operator, then read the fingerprint
aloud **from their own screen**:

```bash
$S roster add --export '<export>' --approve '*' --confirm-fingerprint 1a2b-3c4d-5e6f-7a8b   # MSP approvers: every business, or a list of business ids
$S roster add --export '<export>' --customer <businessId> --confirm-fingerprint ...      # a customer's own sign-off
$S roster list
$S roster disable --user <userId>                                                          # takes effect on the next decision
```

A mismatched fingerprint is refused. That step is what stops a tampered export: the export travels through the
portal, but the fingerprint is read from the approver's own screen.

This works only when the portal's passkeys can sign on the signer's page, which needs both to use the **same RP
ID** (see *Sibling domains* below). From 0.220 the export names the RP ID its passkey was created for, and `roster
add` refuses one the signer's page cannot use, naming both and the way out. An export from an older portal carries
no RP ID: it is added with a warning, and you check `WEBAUTHN_RP_ID` against `APPROVAL_RP_ID` yourself.

**3a. Sibling domains: enrol approvers on the signer's own page (0.220).** A WebAuthn passkey signs only for the
RP ID it was created for. With the portal on `remote.example.com` (its `WEBAUTHN_RP_ID`) and the signer on
`approve.example.com` (`APPROVAL_RP_ID`), a passkey from the portal's Passkeys page can never sign on the signer's
page: the browser will not offer it, and the signer would refuse its RP ID hash anyway. There are two ways out:

- **A shared parent RP ID.** Set `WEBAUTHN_RP_ID=example.com` on the portal and `APPROVAL_RP_ID=example.com` on the
  signer, keeping each on its own hostname. Passkeys made on the portal then work on both, and `roster add
  --export` works as above. Changing the portal's RP ID **invalidates every passkey already registered on it**:
  every user re-registers.
- **The signer's own enrolment**, with no domain change. The operator issues a one-time invite for exactly one
  person and their roles; the approver creates a passkey on the signer's page, under its RP ID; the operator
  confirms it after the approver reads its fingerprint aloud:

```bash
$S roster invite --user <portal user id> --name 'Rhea Doe' --approve '*'            # or --approve <businessId,...> and/or --customer <businessId,...>
#   invite 3f9c…  for Rhea Doe <cmabc…>  approve=* customer=-  expires …
#   page: https://approve.example.com/enrol/3f9c…
#   code: K7QM2-XW9PA-…                                                           # shown only now; the file keeps its hash
$S roster invites                                                                 # OPEN, REGISTERED, CONFIRMED, CANCELLED, LOCKED or EXPIRED
$S roster confirm --invite 3f9c… --confirm-fingerprint 1a2b-3c4d-5e6f-7a8b         # the fingerprint the approver reads from the signer's page
$S roster cancel --invite 3f9c… --reason 'not created by Rhea'
```

Send the link however you like, but give the **code** apart from it: in person, by phone, or in a message you sent
the approver yourself. `--user` is the approver's portal user id (the requester and reviewer checks compare it with
the portal's), and `--minutes` sets the invite's life (default 30, 5 to 1440).

What holds it together:

- **Only the operator CLI creates an invite or adds a roster member.** No route on the internal listener reaches an
  invite, and the serving process never writes `roster.json`: it records the passkey on the invite file
  (`/var/lib/rem0te-approver/invites/<id>.json`), and `roster confirm` copies it to the roster with exactly the
  invite's person and roles. So a compromised portal cannot add anyone.
- **Without the code, nothing.** The page names nobody until the code is proven. Each wrong code is counted; the
  fifth locks the invite for good. The code is single use: once a passkey has been created with it, the invite
  accepts nothing more, and the page says so.
- **An intercepted code is caught at the read-back.** Whoever uses the code first creates the passkey. If that was
  not the approver, their own attempt fails ("a passkey has already been created with this invite"), and the
  fingerprint they read out cannot match. `roster confirm` refuses a mismatched fingerprint; cancel the invite and
  issue a new one.
- The passkey must be **user-verified and discoverable** (the approval pages ask for any passkey of this RP ID) and
  created on the signer's own origin and RP ID; the registration prompt is single use and lasts five minutes, and
  the operator must confirm within 24 hours of the passkey being created.

`roster list` shows each member's RP ID (`rp=?` for one added from an older export) and flags any that cannot sign on
this signer's page; the signer also logs those when it starts. The CLI takes the signer's RP ID from
`APPROVAL_RP_ID` when it is set, otherwise from `rp.json`, which the signer writes each time it starts.

**4. Set customer sign-off, per customer.** This lives on the signer, not in the portal:

```bash
$S policy set --business <businessId> --customer-signoff required
$S policy set --business default --customer-signoff not_required
```

**4a. Or, for a single operator, direct mode** (0.40, [above](#direct-mode-the-default-for-a-single-operator)):

```bash
$S policy set --business default --approval direct
```

Steps 3 and 4 are then not needed for the customers it covers.

**5. Point the portal at it.** In `/etc/reboot-remote/api.env`, set
`APPROVAL_SIGNER_INTERNAL_URL=http://127.0.0.1:3202`, then restart the API. The portal accepts only a loopback URL
here.

**6. Update the agents** to a 0.26+ signed build. The heartbeat then reports `windows.service.start@1` and the
build's digest. A device isn't offered the action until it runs the currently published build, because any other
build would refuse the plan.

## Requesting one

On the device's page, open **Actions**. Read the warning, give a reason, tick the confirmation, and choose the
button. In **signed mode** the reason is shown to the approvers and the button is **Request approval**: the page then
shows the status and an **Open approval page** link while the plan awaits approval. Send that link to the approvers.
Nobody can approve from the portal; there is no approve route. In **direct mode** the reason goes to the audit log,
the button is **Run it**, and the plan is signed at once.

**The service's state, before you ask (0.47.1).** When you pick *Start the Windows Print Spooler* or *Restart a
Windows service*, the panel shows that service's state and startup type from the device's latest service list, and
when that list was taken. It is the same read the **Services** tab makes, so the two never disagree. **Refresh** asks
the device for a new list (it arrives at its next check-in).

- If the list says the Print Spooler is **Running**, the request is replaced with **Nothing to do**. The list may be
  out of date, so a *start it anyway* link stays; the device checks again before it acts and changes nothing if
  the Spooler is running.
- With no service list yet, or no such service in it, the panel says so and you can request as before.

This is only what the page shows. The agent's own check, the catalog and what is signed are unchanged.

![The Actions tab on a device whose Spooler is stopped: the action picker, the direct-mode note, the Spooler's state with Refresh, and the request form](screenshots/guide/actions-spooler.png)

1. **The action picker** — the actions this device can be asked for from here. Service control, ending a process,
   software and updates are requested from their own tabs.
2. **Direct mode** — this customer signs at once. In signed mode this line says who must approve instead.
3. **The service's state** — from the latest service list, with its time and **Refresh**.
4. **Why** — recorded in the audit log (shown to the approvers in signed mode).
5. **The button** — *Run it* in direct mode, *Request approval* in signed mode. It stays disabled until there is a
   reason and the box is ticked.

![The same action on a device whose Spooler is already running: Nothing to do](screenshots/guide/actions-nothing-to-do.png)

1. **Running** — the latest service list says the Spooler is already running.
2. **Nothing to do** — the request is replaced by this note, with *start it anyway* for a list you think is stale.

The approval page shows the customer, the device (hostname, class, RustDesk ID), the action and its parameters, the
warning, who asked and why, the window, the agent build and the plan digest. **Approve** and **Reject** each ask for
a passkey. A rejection is final.

## Following a task (0.52)

Every task sent or queued to a device — an approved action, an update install or restart, software, a script,
service or process control, a snapshot, a diagnostic, an update scan, an agent upgrade, a migration or a reinstall —
has the same lifecycle, shown in three places: the device page's **Tasks** panel, **Automation → Tasks** (every
device you can see, filterable by state and type), and a toast when one you started finishes.

| Step | What it means |
|---|---|
| **Scheduled** | Its start (`notBefore`) has not come. Nothing is handed out before it. It can be canceled |
| **Waiting for approval** | Signed mode: two approvers have not both approved it on the signer. It can be canceled |
| **Queued** | Approved, waiting for the device's next check-in (about every 3 minutes). The sentence says if it is held instead — by a containment pause, or because the device has not checked in for a while |
| **Handed out** | Given to the device at its check-in, with how many times it was delivered and when last |
| **Running** | The agent reported it started (not every kind reports this) |
| **Done** | The result, with one row per item where there are items (updates, with Windows' HRESULT text) |

A task handed out with no answer for longer than its kind usually takes (10 minutes for a restart, a service or a
snapshot; 15 for a script; 20 for software and a scan; 30 for an update install or an agent upgrade) is marked
**Overdue** with what that usually means. Nothing is retried, canceled or changed because of it.

The pages re-read every 5 seconds while something is moving and every minute otherwise, and show when they last
checked. The toast is a small poll of `GET /tasks/mine`, which returns only tasks you started.

All three are reads: `GET /tasks`, `GET /tasks/mine` and `GET /endpoints/:id/tasks`, each needing View devices and
reaching devices only through the same visibility rule as the device list. They change nothing a device is sent.
The one thing a read does is the pull every job read makes: a plan still awaiting approval is checked with the signer,
so a plan approved there shows as approved here. **Cancel**, on a scheduled or still-unapproved plan, is the existing
`POST /actions/:id/cancel`, which cancels only targets that were never handed out.

Snapshots taken automatically and the 12-hourly inventory scan are not listed: nobody asked for them.

![The Tasks panel on HARB-GATEHOUSE's page: an update install handed to the device two deliveries ago, with its steps](screenshots/guide/device-tasks.png)

1. **In progress** — how many of this device's tasks are moving; *None in progress* otherwise.
2. **Steps** — where each task is.
3. **The sentence** — where it is in words: when it was handed out, how many deliveries, what it waits for.
4. **Last checked** — when the panel last read, and how often it reads.
5. **Show recent** — the last two weeks, finished ones included; *Show in progress only* folds them away.
6. **All tasks** — Automation → Tasks.

![Automation → Tasks: tasks across every Harbor device, queued, overdue, handed out, scheduled, held and done](screenshots/guide/tasks-page.png)

1. **Tasks** — under Automation.
2. **Show** — in progress, scheduled, failed or overdue, finished, or everything in the last 14 days.
3. **Type** — update installs, restarts, software, services and processes, scripts, logs, snapshots and the rest.
4. **In progress** — with how many are scheduled and overdue beside it.
5. **Overdue** — longer than its kind usually takes, with what that usually means underneath.
6. **Cancel** — on a task scheduled or awaiting approval that has reached no device.
7. **The outcome** — here *Restart required*; *Results* opens the per-update rows.

The count beside the chat icon in the top bar is your own tasks in progress, and links to this page filtered to
them.

## Retrying after a passing failure (0.116)

A request on the **Actions** tab can ask, before anyone approves it, for up to **two retries** if it fails for a
passing reason. The option is **never ticked by default**, and it is offered only:

- for an action that is safe to repeat (the table above): service start and restart, cancelling a restart and
  collecting logs on this tab. A scheduled restart and a script run never are;
- when the approval signer answering is 0.116 or later. With an older one the option isn't shown.

**What the approvers see.** The approval page says, above *Needs*, that the signer may retry the plan up to twice on
each device within 24 hours of its window closing, without asking them again, and which failures count. Their
passkey signs that allowance with the plan: the WebAuthn challenge covers a digest of the plan digest **and** the
allowance (`rem0te-retry-v1`), so an approval given without it can't be stretched to one with it, and the reverse.
In direct mode the request is signed at once, as any direct request is.

**What counts as passing.** A closed list (`actions/retry.ts`, shared by the portal and the signer):

| Ended as | Why it passes |
|---|---|
| Canceled, `window_closed` | Nobody delivered the plan before its window closed (the device was offline) |
| Not executed, `expired` | The device received it after its window had closed |
| Not executed, `remote_session_open` / `session_state_unknown` | A technician was connected through RustDesk, or the device could not tell |
| Failed, `download_failed` | A download failed |

**Everything else is never retried**: a failure the device reported for any other reason, a refusal, an uncertain
outcome (still reconciled by a person, as above), a cancellation, and anything on another tab (patch rings, policies,
automation schedules, software deployments and ClientSt0r requests have their own rules).

**When.** The retry sweep runs every minute. A failure the device reported waits 15 minutes first (a session to close,
a network to return); a plan nobody delivered waits for the device to report again. Either way the device must be
reporting. The retry is the same request, a new job on the same device, with a window from now as long as the
original's, ending at most 24 hours after the original window closed. It is checked like any request (your access to
the device now, its class, its agent, one request at a time) and then sent to the signer, which decides.

**What the signer holds a retry to.** It signs a retry only of a job it signed with an allowance, never of a retry,
and only when the retry is the same action, parameters, reason, requester, origin, policy and display, names devices
of the approved plan with the identity they had when approved, opens now, is no longer than the approved window, and
ends within 24 hours of it. At most two per device, counted in its own record of the job. Every approver must still
be on its roster for that customer: an approver removed since voids the allowance (`approver_removed`). The retry
carries the original approvals; nobody is asked again.

**What the console shows.** The job says *Retries allowed*. When it ends for a passing reason the device's row says
*Retried* (and the retry appears above it as *Retry 1 of an earlier request*), *Not retried* with the signer's or the
portal's reason, or *Not retried: retried 2 times, the most allowed*. Each is in the audit log on the original job:
`ACTION_RETRY_REQUESTED`, `ACTION_RETRY_REFUSED` or `ACTION_RETRY_EXHAUSTED`.

**Containment.** A pause on approved actions holds every retry until it is lifted (the retry is made then, if the
24 hours have not run out). The signer's own pause refuses them.

**The agent is unchanged.** A retry is an ordinary signed plan with its own job id; the agent's journal still never
runs one job twice. `ACTION_RETRY_SWEEP=off` stops the sweep (test stacks set it); never set it in production.

**Deploy.** Reinstall the approval signer from 0.116 before anyone relies on retries. Until then the option isn't
offered, and a request that asks for it anyway is refused (`SIGNER_TOO_OLD`).

**What the signer can't know.** Whether a failure really was passing is the portal's word. A compromised portal
could ask for a retry of an action the approvers allowed retries for, after a failure that was not passing: the same
approved, safe-to-repeat action, on the approved device, at most twice more, within a day. That is the bound.

## Previewing a request, and each device's outcome (0.172)

Before anyone asks for an action, **Preview** on a device's Actions tab (and
*Preview the devices* on a new schedule) shows what the request would be:

- **The devices.** Named devices, or a device group expanded as a run would
  expand it now. Each is judged by the same code the request uses
  (`admitTarget` and `assertTargetReady`), so a device the preview says *No*
  for is one the request would refuse, for the same reason. A device you
  cannot see is counted, not named.
- **The risk** of the plan on those devices, and **the expected result**:
  what the agent's report proves and does not prove, how it is undone and
  whether running it twice is harmless (the catalog's rollback and repeat,
  §89).
- **Who approves.** Direct mode, or how many approvals are needed, whether
  the customer must sign off and how many approvers the signer's roster holds
  for that customer. The signer answers with numbers only
  (`GET /internal/v1/approvers/:businessId`, an approval signer from 0.172);
  an older signer gives the mode and no counts. Seeing the counts is a deploy
  step: reinstall the approval signer from 0.172 or later
  (`build-approval-signer.mjs`); nothing else depends on it.
- Whether a patch blackout would hold it.

**A preview requests nothing.** It creates no task, asks the signer to sign
nothing and writes no audit entry. A schedule's page shows its next run the
same way, judged as the schedule's author, because the sweep asks as them.

**Each device's outcome.** A task that named several devices has *Each
device* on the Actions tab: every target with its status in words
(*Succeeded*, *Failed*, *Refused by the device*, *Not executed*, *Unknown*,
*Canceled*, waiting) and when it reported. A schedule's page shows the last
run's devices the same way. The list is the task view's own, so it is shown
only to someone who can see every device the task names.

## Refusal codes

| Code | Meaning |
|---|---|
| `ACTION_NOT_IN_CATALOG` | Not a catalog action. Commands, scripts and the blocked categories are always this |
| `ACTION_NOT_DIRECT` | Requested through its own workflow, not the Actions tab: update install (a patch deployment) and, from 0.34, software install and uninstall (the software catalog) |
| `PARAMS_NOT_ALLOWED` | The parameters aren't the catalog's (another service, an extra field) |
| `ACTION_NOT_GRANTED` | Your role or access level doesn't include requesting this, on this device |
| `PROTECTED_DEVICE_CLASS` | The device is a protected class |
| `ENDPOINT_NOT_READY` | No enrolled identity, a legacy agent, an agent that doesn't report the action, or a build other than the published one |
| `WINDOW_TOO_LONG` | 0.32: the requested window is longer than the action allows (a restart schedule: 2 hours) |
| `ACTION_PENDING` | An earlier request for this action on this device is still unresolved |
| `ACTION_UNRECONCILED` | An earlier outcome is uncertain. Reconcile it first |
| `ACTION_NOT_DIRECT` | Updates are requested through a patch deployment, and (0.34) script runs from the script library |
| `NOT_APPROVED`, `SCRIPT_NOT_ALLOWLISTED`, `SCRIPT_REVOKED`, `SCRIPT_WRONG_BUSINESS` | 0.34 script runs: see [Script library](script-library.md#refusals) |
| `APPROVAL_SIGNER_ERROR`, `APPROVAL_SIGNER_REFUSED`, `APPROVAL_SIGNER_UNREACHABLE` | The signer didn't answer, or refused the plan (e.g. `policy_mismatch` after a policy change, `paused` while the signer holds a pause, or for a script run `script_not_allowlisted`) |
| `STEP_UP_REQUIRED` | 0.40 direct mode: confirm it is you (a fresh sign-in) before a request that is signed at once |
| `DIRECT_MODE_PORTAL_ONLY` | 0.40: a ClientSt0r proposal for a customer in direct mode. Only a person signed in to the portal can request one |
| `RETRY_NOT_SAFE`, `RETRY_NOT_ALLOWED` | 0.116: retries were asked for an action not safe to repeat, or on anything but a request made on the Actions tab |
| `SIGNER_TOO_OLD` | 0.116: retries were asked for, and the approval signer is older than 0.116 |
| `RETRY_REFUSED` | 0.116: the signer refused a retry (`retry_mismatch`, `retry_target_not_in_plan`, `retry_target_changed`, `retry_limit`, `retry_window`, `retry_not_allowed`, `approver_removed`); shown on the device's row as *Not retried* |
| `PROTECTED_SERVICE`, `PROTECTED_PROCESS` | 0.45: a service or process that is never changed from here (see [What is protected](#what-is-protected)). The device refuses it again (`protected_service`, `protected_process`) |
| `SERVICE_NOT_IN_SNAPSHOT`, `PROCESS_NOT_IN_SNAPSHOT` | 0.45: the device's latest service or process list doesn't show that service (with that display name) or that process (that id, name and start time). Refresh the tab |
| `SERVICE_CONTROL_NOT_POSSIBLE`, `PROCESS_STOP_NOT_POSSIBLE` | 0.45: the tab's reason: an agent without the action, offline, no signer, a pause, your access, or an earlier request on the device still open |
| `AGENT_REMOVAL_NOT_POSSIBLE` | 0.250: the Agent card's reason: an agent without the action, offline, no signer, direct mode, a pause, or an earlier removal still open or uncertain |
| `DIRECT_MODE_NOT_ALLOWED` | 0.250: an action that always needs two approvers (removing the agent; from 0.268 rotating a local administrator password) asked for a customer in direct mode |
| `CONTAINED` | Actions are paused for this customer, or globally ([Containment](containment.md)). An approved plan is held, not canceled, and is delivered when the pause is lifted |

Agent refusal reasons: `bad_signature`, `unknown_key`, `bad_plan`, `job_mismatch`, `not_signed`, `unknown_action`,
`params_not_allowed`, `bad_targets`, `wrong_target`, `not_yet_valid`, `expired`, `artifact_mismatch`,
`risk_understated`, `too_few_approvals`, `requester_approved`, `no_customer_signoff`, `paused` (0.28: a signed
`control/pause.json` covers this customer or device. Like every refusal it is final: lifting the pause doesn't revive
the job; request it again), `bad_window` (from 0.32 also a restart plan whose window is over 2 hours). From 0.40
`bad_plan` is also what an agent older than 0.40 answers to a direct-mode plan, and what a 0.40 agent answers to a
direct plan that asks for customer sign-off.

`wrong_target` is a plan that names another computer: another RustDesk ID, or another **enrolment identity**. From
0.215 (§210) a target's `deviceSecretSha256` is the computer's enrolment digest: the SHA-256 of its device secret,
or, after a rotation that carried it over, the digest it held before. The agent reads it from `heartbeat.dat`
(`internal/action/identity.go`) and compares the one value; a malformed one is `no_identity`. A secret rotation
by a 0.215+ signed agent therefore leaves every plan and approval valid, and a re-enrolment (a new secret from an
installer) still makes them `wrong_target` ([Device secret](rustdesk-security.md#the-agents)).

Signer codes added in 0.40: `policy_mismatch` (a plan that says direct for a customer in signed mode, or the other
way), `direct_with_customer_signoff`, and `policy_not_approved` for a ring under a patch policy that was activated in
direct mode after the customer left it.

0.32 maintenance results that are not refusals: `remote_session_open` and `session_state_unknown` (not executed,
nothing changed), `restart_already_scheduled`, `stop_failed`, `start_failed`, `did_not_remain_running`,
`schedule_failed`, `cancel_failed`, `no_maintenance` (an agent built without the maintenance surface).

0.34 software results: `managed_elsewhere`, `hash_mismatch` and `manifest_hash_mismatch` (refused, nothing installed),
`winget_unavailable`, `winget_too_old` and `detection_failed` (not executed), `download_failed`,
`installer_not_found`, `install_failed`, `uninstall_failed` and `not_effective` (failed), `timeout` (uncertain),
`no_software` (an agent built without the software surface). See
[Software deployment](software-deployment.md#refusals-and-results).

0.45 service and process results: `service_not_found`, `service_changed` (another display name now), `not_a_service`
(a driver, or a boot or system start type), `protected_service`, `process_changed` (the process id now belongs to a
process with another name or start time), `protected_process`, `tree_too_large` (all refused, nothing changed);
`not_running` and `no_change` (nothing to do); `did_not_stop`, `did_not_remain_running`, `start_type_not_applied`,
`still_running`, `terminate_failed` and `verify_failed` (failed); `no_service_control` / `no_process_control` (an
agent built without them).

0.250 agent removal: `direct_not_allowed` (a direct plan), `removal_refused` (keeping RustDesk after Managed Secure
Access changed it, or not run as SYSTEM: nothing removed), `start_not_acknowledged` and `start_not_reported` (not
executed, nothing removed), `removal_incomplete` (partial), `no_removal` (an agent built without it).

## What has been proven, and what hasn't

| Level | State |
|---|---|
| **Fixture-tested** | Yes. `internal/action` Go tests cover every refusal, replay, crash and verification path. `unit-approval-signer.mjs` (99 checks from 0.34; 79 in 0.32) covers synthetic passkeys through the real WebAuthn verification: forged origin and RP ID, missing user verification, reused and cross-decision challenges, counter regression, the requester approving, quorum, customer sign-off and restart. `e2e-approved-action.mjs` (76 checks) runs the portal, the signer and the agent's real decision code against a simulated Windows, including the compromised-database envelopes |
| **Fixture-tested, 0.40** | Direct mode: `internal/action` Go tests (`direct_test.go`: no approvers accepted only under the signed field, still refused under a signed pause, for a revoked script, for understated risk, with customer sign-off or an unknown mode, and when the field is added after signing). `unit-approval-signer.mjs` (252 checks) adds the CLI, the read-only policy route, admission, signing at admission, patch-policy and allowlist activation, and the customer sign-off exclusion. `e2e-approved-action.mjs` (92 checks) requests on a server in direct mode, runs it on the agent's real decision code with no approval step, and checks the fresh sign-in, ClientSt0r refusal, the pause, Birch's isolation, the return to signed mode and an agent from 0.38 refusing (`bad_plan`) |
| **Fixture-tested, 0.32** | `internal/action` Go tests for the maintenance actions (allowlist, charset, delay bounds, session check, journal steps, interruption, redaction and size caps); `unit-approval-signer.mjs` adds the maintenance admission and two-approver cases; `e2e-maintenance-actions.mjs` runs all four through the portal, the signer and the agent's real decision code against a simulated Windows (service manager, `shutdown.exe`, `wevtutil` and the session count are simulated) |
| **Fixture-tested, 0.34** | `internal/action` Go tests for script runs (every refusal, at-most-once, interruption, exit code, timeout, output cap), including runs under real **PowerShell 7 on Linux**; `unit-approval-signer.mjs` adds the script allowlist and script-run cases; `e2e-script-run.mjs` runs the whole path through the portal, the signer and the agent's real decision code with PowerShell 7 |
| **Fixture-tested, 0.34** | `internal/action` Go tests for the software actions against a stub winget run through the agent's real exec path (success, already installed, hash and manifest mismatch, winget missing or too old, managed elsewhere, timeout, not effective, restart required, argument injection in every field); `unit-approval-signer.mjs` adds the software admission, two-approver and 25-device cases; `e2e-software-deploy.mjs` runs the catalog, single installs and uninstalls, rings, compliance and isolation through the portal, the signer and the agent's real decision code. winget, App Installer under SYSTEM, the uninstall registry and file versions are simulated |
| **Fixture-tested, 0.45** | Service control and ending a process: `internal/action` Go tests (`svcproc_test.go`: closed parameters, the refusal lists, every operation with read-back, no change, failures, the RustDesk session check, a reused process id, trees, the signed pause, interruption, direct plans). `unit-service-process.mjs` (109 checks) compares the portal's parameters, charsets and protected lists with the agent's Go source. `e2e-service-process.mjs` (96 checks) runs every operation in direct and signed mode through the portal, the signer and the agent's real decision code against a simulated service manager and process table, including plans a compromised portal would forge. **The service control manager and OpenProcess / TerminateProcess calls have not run on real Windows** |
| **Fixture-tested, 0.250** | Removing the agent: `internal/action` Go tests (`agentremove_test.go`: two approvers, the requester, direct mode, understated risk, the closed choice, the Managed Secure Access refusal, the starting report before anything is removed, nothing removed without an acknowledgement, partial and refused outcomes) and `internal/agent` (`uninstall_approved_test.go`: SYSTEM only with a job id, the same removal as the command, the command still refusing SYSTEM, held files left for a restart). `e2e-agent-removal-console.mjs` runs it through the portal, the signer and the agent's real decision code and removal over real directories, with a simulated Task Scheduler, registry and RustDesk uninstaller. **It has not run on real Windows** |
| **Fixture-tested, 0.52** | Task progress and scheduled installs: `unit-task-progress.mjs` and `e2e-task-progress.mjs` (see [Staged patching](staged-patching.md#what-has-been-proven-and-what-hasnt)), against the simulated agent. Scheduling has not run on real Windows |
| **Fixture-tested, 0.116** | Bounded retry: `unit-action-retry.mjs` (the shared rules: which actions, which failures pass, when a retry is due, what the signer holds a retry to, and the sweep's static rules) and `unit-approval-signer.mjs` (the allowance on admission, on the approval page and in the passkey challenge; every retry refusal; two retries and no third; an approver removed). `e2e-action-retry.mjs` runs a RustDesk restart that waits for an open session, its signed retry on the agent's real decision code, exhaustion, and the refusals, through the portal, the signer and the simulated agent. **No retry has run on real Windows** |
| **Paired lab** (real Windows workstation, real authenticator, real ClientSt0r) | **Not done.** (0.34: nor Windows PowerShell 5.1, the SYSTEM context or the job object for script runs, nor winget under SYSTEM for the software actions.) The Windows calls (service control manager, registry product type, `rustdesk --get-id`, and from 0.32 `shutdown.exe`, `wevtutil.exe` and the RustDesk process count) are compiled and vetted for Windows but haven't run on a lab machine |
| **Production-ready** | **No.** It needs the paired lab first, and an operator who has done the key and roster ceremonies |

## Known limits

- Thirteen actions, on Windows only. Every action but update install, script run and the two software actions names one
  device per plan; an update ring, a script run or a software ring names up to 25.
- 0.45: a service is controlled only by a key name in the `ServiceNameRE` charset (letters, digits, underscore), so
  per-instance services with `$` or `.` in their name (`MSSQL$SQLEXPRESS`) are listed but can't be controlled. The
  process list never collects command lines, so the Processes tab doesn't show them.
- The RustDesk session check is made once, when a restart is scheduled, and sees RustDesk sessions only.
- A scheduled restart is reported as scheduled. Whether it happened is seen only from the next boot time (and, after
  an update restart, from the next patch scan).
- A compromised portal can delay, cancel or withhold delivery. It can't sign or alter a plan.
- Under a patch policy, ring results are signed by the agents (0.34), but each device's result key is trusted on
  first use: the first approved policy that names it is what vouches for it. Comparing the fingerprint with
  `rem0te-agent.exe status` is the only proof. A portal can still withhold results, so the next ring starts late or
  never.
- The signer is a single process with file state. Back up `/var/lib/rem0te-approver`; losing the key means
  generating a new one and publishing a new `approval/keys.json`. Plans signed by the old key are then refused.
- Roster membership is managed by the operator CLI. The portal neither shows nor changes it.
- 0.220: enrolment on the signer's page has been exercised only with synthetic passkeys (`unit-approval-signer.mjs`).
  **No real authenticator has been enrolled through it**, and browsers' handling of a discoverable credential for the
  signer's RP ID has not been checked on a real device.
- The first agent download is trusted as downloaded, as for signed updates; there's no Authenticode signature yet.
