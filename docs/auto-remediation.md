# Automatic remediation

From 0.266 a **remediation rule** fixes a known problem automatically when a monitor fires. A rule says: *when this
monitor (or an alert of these kinds, at least this severity) is open on a device in this scope, run this catalog
action with these exact parameters.* People approve it once, with passkeys, on the
[approval signer](approved-actions.md). After that the signer signs each remediation plan under it. It checks
every plan against what was approved and counts the rule's limits from its own records. Nothing in the portal can
approve a rule or run anything itself.

Find it under **Automation → Remediation rules**. An alert's detail lists every attempt made on it.

Everything here has been tested against a simulated agent (the agent's real verifier and executor, with a simulated
Windows service manager) and a scratch database. **None of it has run on a real Windows computer yet.**

## Off until a customer turns it on

Automatic remediation is **off for every customer** until a Business Owner of that customer, or a Platform Admin,
turns it on from the rules list. Turning it on asks you to confirm it is you; turning it off does not, because it
only narrows. While it is off, no rule of that customer does anything, not even a dry run.

## What a rule names

| Part | What it is |
|---|---|
| When | A monitor's key (the same key at every scope), or up to five alert kinds, or both (both must match). A minimum severity: info, warning or critical. A site outage is never a trigger: it has no device to act on. |
| Where | The whole customer, one site, one device group, or up to 25 named devices bound to their enrolled identity. *Workstations only* narrows any of them. |
| Does | One catalog action with fixed parameters, **never a command**: start the Print Spooler (`windows.service.start@1`), start or restart one named Windows service (`windows.service.control@1`, never stop, never its startup type), or one approved library script version with fixed arguments (`windows.script.run@1`). Protected security and core services, Rem0te's own and stopping RustDesk are refused, as on the Services tab. There is no "clear a temp folder" action in the catalog, so no rule can do that. |
| Limits | Minutes between attempts on one device (cooldown, 5–1,440), attempts per alert before a person takes over (1–5), at most per hour for the whole rule (1–20), at most per device per day (1–12). |
| Verification | How long the monitor has after the action's result to clear the alert (2–120 minutes). |
| Expires | 1 to 90 days. There is no "never" for a rule that acts on its own. Make a new rule before it expires. |

The console makes service and Print Spooler rules. A script rule is made through the API
(`POST /api/v1/automation/remediation-rules` with `task: { kind: "script", … }`); the console has no script picker
for rules yet (`au.remediation-script-picker`).

## Approval: once, at the action's risk

A rule is approved at the catalog's own risk for the worst device it may name, with the same approval tiers as
any request:

- **Start the Print Spooler, workstations only:** low risk, **one approver**.
- **Everything else** (a service on any device, a script, the Print Spooler where a server may be named): high
  risk, **two approvers**.

The rule's author never counts, nor does anyone who wrote the script it runs. Customer sign-off applies where the
signer requires it for the customer. In **direct mode** (§58) the signer makes the rule active when it is
proposed, with no approvers. That asks the author for a fresh sign-in, and the rule stops counting if the customer
leaves direct mode.

The approval page says what the signer **cannot** check. It cannot tell whether the alert is real, because the
portal names the alert. It cannot see sites or device groups, because the portal decides membership. So a
compromised portal could at most ask for the approved action, with the approved parameters, on a device of the
approved customer (or the named devices), at the approved rate. Name the devices where that matters.

## Dry run, then live

A new rule is a **dry run**. When its alert opens on a device it covers, it records what it *would* have run
("Dry run: would restart the Windows service Spooler on FRONT-1") and asks for nothing. It can be a dry run
while it waits for approval.

**Go live** on the rule's page once the signer has approved it; it asks you to confirm it is you. **Back to a dry
run** needs no confirmation. A rule that is revoked, rejected or expires goes back to a dry run on its own.

## What happens when an alert opens

The monitoring sweep runs remediation as one of its steps, so `MONITOR_SWEEP=off` stops it with the rest. For
each open alert that matches a live rule, on a device in its scope, it checks, in this order, and records the
first reason it stops (once per alert, rule and reason; a repeat is counted):

1. The device is **leaving**: it is not active, or an agent removal is waiting, running, done or uncertain
   (`offboarding`).
2. A **maintenance window** covers the alert (`maintenance`).
3. **Containment** pauses actions for the customer (`contained`).
4. A **blackout** holds the customer (`blackout`).
5. The alert is part of a **site outage** (`grouped_outage`), or the device is **not online** (`offline`).
6. The **cooldown**, the **per-device daily** limit and the rule's **hourly** limit (`cooldown`,
   `device_rate_limit`, `rule_rate_limit`).

An acknowledged alert is left alone: a person has it.

Then, in live mode, it asks for the plan through the same request path as everyone else (`ActionsService.createPlan`),
on the author's behalf. That checks the device's scope, the access level, containment, the agent's readiness and
one-at-a-time again. The signer decides the plan under the rule (§269). A plan is valid for at most an hour.
Anything refused is recorded with the signer's or the portal's own code (`refused`).

## Success means the monitor cleared

An action that exits 0 is **not** success. After the device reports the action's result, the attempt waits for
the monitor:

| State | Meaning |
|---|---|
| Running | Signed; waiting for the device's result. |
| Waiting for the monitor | The action succeeded; the verification window has started. |
| Cleared the alert | The monitor resolved the alert within the window. |
| Did not clear the alert | The window passed with the alert open, or a person resolved it before the monitor confirmed. |
| Action did not succeed | The action failed, was refused or not run by the device, its outcome is unknown, or the plan expired or was canceled. |
| Left for a person | The rule's attempts are used up and none cleared the alert. The alert **stays open** with the attempts listed on it, and its notification is looked at again at once. |

The alert's history shows each attempt, its outcome and the escalation.

## Revoking

**Revoke** on the rule's page is one-way. It tells the signer, cancels plans that have not reached a device (one
delivered runs to its own result), and nothing more is signed under it. The signer's operator can revoke a rule
on the signer host: `node dist/approval-signer/main.js remediation revoke --id <id> --reason '<why>'`
(`remediation list` lists them and checks each approval's signature). A rule revoked on the signer is revoked in
the portal at its next look.

## What is audited

| Action | When |
|---|---|
| `AUTO_REMEDIATION_SETTING_CHANGED` | A customer turned on or off. |
| `AUTO_REMEDIATION_RULE_CREATED` | A rule proposed: its action and parameters, trigger, scope, limits and digest. |
| `AUTO_REMEDIATION_RULE_UPDATED` | Its status on the signer changed, or dry run ↔ live. |
| `AUTO_REMEDIATION_RULE_REVOKED` | Revoked, in the portal or on the signer. |
| `AUTO_REMEDIATION_TRIGGERED` | A dry run recorded, or a live plan signed (with its job id and action). |
| `AUTO_REMEDIATION_SKIPPED` | The first time a reason stopped it for an alert, or a plan was refused. |
| `AUTO_REMEDIATION_OUTCOME` | Each attempt's outcome: cleared, did not clear, did not succeed. |
| `AUTO_REMEDIATION_ESCALATED` | Attempts used up; left for a person, with the attempts. |

Each signed plan is also an ordinary `ACTION_REQUESTED` with `remediation: true`.

## What it does not prove

The tests drive a failing monitor through the sweep, the rule, the signer and the agent's real code against a
simulated service manager, and see the monitor clear. They do not show a real Windows service, a real outage or
behaviour over hours. Readiness is **none**.
