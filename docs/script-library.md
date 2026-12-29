# Script library

rem0te has a **script library**: PowerShell scripts that are written and versioned in the portal. From 0.197 a
saved version is **approved automatically** and proposed to the approval signer by itself; see
[Approved automatically, flags and deleting](#approved-automatically-flags-and-deleting-0197). From 0.206 a
**high-risk** version is the exception: it waits for a **second person** who did not write it; see
[High risk needs a second person](#high-risk-needs-a-second-person-0206). An approved version
runs on Windows devices only as a signed approved action (`windows.script.run@1`), under the approval signer's own
rule: its passkey approvers, or direct mode.

> **Not yet run on a real Windows computer.** The run path is tested end to end with the agent's real decision code
> and real PowerShell, but that is **PowerShell 7 on Linux**, not Windows PowerShell 5.1, through the simulator. The
> Windows job object, the SYSTEM context and Windows PowerShell's own behaviour haven't been run on a lab machine.
> See [What has been proven](#what-has-been-proven-and-what-hasnt).

## What this release does

| | |
|---|---|
| **Scripts** | Name, scope (**global**, set by a Platform Admin, or **one customer**), and a list of versions |
| **Versions** | Immutable. Each holds the content, its SHA-256, description, language and target OS (PowerShell for Windows, or from 0.309.1 POSIX sh for Linux, with no parameters), risk level and declared parameters. Editing makes a new version; nothing changes a version once it is written, and the database refuses to change it too |
| **Approval (0.197)** | **Automatic** for low and medium risk. Saving a version approves it, after a fresh sign-in, recorded as *Rem0te: approved automatically, not reviewed*, never as a review. Before 0.197 a second person reviewed each version (Draft → In review → Approved or Rejected) |
| **High risk (0.206)** | **A second person.** A high-risk version, high-risk content saved again at a lower risk, or an edit that lowers a script's risk from high waits **In review** until someone who wrote none of it approves it, over the exact hash they read. Its author can't, even in direct mode |
| **Flag, edit, delete (0.197)** | Anyone who can see a script may **flag** it with a reason. Only **Platform Admins** edit it (each edit is a new version, approved automatically) or **delete** it (with a reason; it stops running and disappears, its history stays) |
| **Static checks** | Shown to the reviewer as warnings: `Invoke-Expression`, download-and-run, `-EncodedCommand`, credential material, disabling Defender, `Set-ExecutionPolicy`, restarts, hidden Unicode and more. They **flag**; they never block and never mean a script is safe |
| **Diff** | Any two versions of a script, line by line |
| **Running (0.34)** | An approved version's page has a **Run this version** panel: propose it to the approval signer's allowlist, then request runs on up to 25 Windows devices with typed arguments and a timeout. Results, with the exit code and redacted output, appear on each device's **Actions** tab |
| **Scheduling (0.58)** | **Once:** the Run panel takes a date and time in a named zone, up to 14 days ahead, as the signed plan's `notBefore`. **Recurring:** *Run it on a schedule* makes an [automation schedule](automation.md) — every few hours, daily, weekly or monthly — that two signer approvers (not the author, not anyone who wrote the script) approve once, and under which the signer signs each run |
| **Audit** | Every create, submit, withdraw, approval, rejection and refused review attempt, every allowlist proposal and revocation, and every run (requested, approved, dispatched, result), with the hashes |

It doesn't run a script on Linux or macOS, run one outside a signed plan, or collect more than 64 KB of output per
stream.

![The script library: how a script runs, the scope filter, a script and New script](screenshots/guide/script-library.png)

1. **How a script runs** — only an approved version runs, as a signed action approved twice on the signer; what is
   proven, and that it has not yet run on a real Windows computer.
2. **Scope** — global scripts, or one customer's.
3. **A script** — its latest version and review state.
4. **New script** — writes version 1 as a draft.

![A version in review: its card, its hash, the static checks, the content and Approve](screenshots/guide/script-review.png)

1. **Version 2** — in review, written by someone other than the reviewer, edited from v1. *Compare* below it shows
   any two versions line by line.
2. **Content SHA-256** — the hash an approval records. (Shown as a placeholder here: the capture masks every long
   hex string. The Review box repeats it in short form.)
3. **Static checks** — warnings for the reviewer; they flag, never block.
4. **The content** — exactly the bytes the hash is of.
5. **Approve** — offered only to someone who did not write the content, and it asks for a fresh sign-in.

## Approved automatically, flags and deleting (0.197)

The owner's decision of 2026-12-13: *"auto approve all, have a way to edit, flag, delete scripts. Only admins can
edit or delete. If a tech flags a script, have a text box for reasons why."*

**Saving approves.** Adding a script, saving an edit, or using an old draft approves that version at once. Saving
asks for a fresh sign-in (*Confirm it is you*, the same check approving needed), because the version can run soon
afterwards. The approval is recorded as exactly what it is: the approver is *Rem0te: approved automatically, not
reviewed* (`rem0te-auto-approval`, never a person), the version is marked `autoApproved`, and the audit trail has
`SCRIPT_VERSION_AUTO_APPROVED` with whoever saved it. The database refuses an automatic mark with any other
approver, the system approver without the mark, and any later change to it (migration 0166).

Versions that were waiting **In review** when 0.197 was installed are approved the same way, once, at start-up
(audited as the backlog). **Drafts are left as they are**: open one and choose *Approve and use this draft*.

**Proposed by itself.** About once a minute the API sends every newest approved version that has no allowlist entry
yet to the approval signer, as *Rem0te: proposed automatically*. What happens next is the **signer's rule**,
unchanged:

- **Direct mode** (the signer's default policy; production uses it): the entry is active at once, so a saved script
  can be run within about a minute.
- **Passkeys**: the entry waits on the signer's page for its approvers, who see that nobody reviewed it.

Every run is still a signed plan the agent verifies. A version that was revoked is never proposed again.
`SCRIPT_AUTO_PROPOSE=off` stops the proposals, for test stacks only.

**Flag.** Anyone who can see a script can press **Flag** on its page and say why. A reason of at least 3
characters is required. The script's page shows how many flags are open. Platform Admins read every reason and
who gave it, and **Resolve** each with what was done. Anyone else sees only their own. A flag is never deleted,
and its reason never changes.

**Edit and delete: Platform Admins only.** Editing makes a new version, approved automatically. **Delete** asks
for a reason and a fresh sign-in. The script disappears from the library, search and favourites, no run or
proposal of it is accepted, and within a minute its live allowlist entries are revoked on the signer, so agents
refuse it. Its versions, run history, flags and audit trail stay, and its name is freed for a new script.
Deleting can't be undone.

## High risk needs a second person (0.206)

The owner's decision of 2026-12-15 (*independent review for high risk*), which partly reverses 2026-12-13's.

**What waits.** A version is **not** approved when it is saved if any of these is true:

- it is declared **high** risk;
- its exact content (its SHA-256) was declared high risk in any version, so saving the same bytes again as low
  or medium doesn't skip the review;
- (0.216) its content has a **danger** finding in the [static checks](#static-checks), whatever risk it was
  declared. The approval signer runs the same rules itself and treats such a proposal as high risk (see
  [The signer judges the risk itself](#the-signer-judges-the-risk-itself-0216)), so the library asks for the
  review the signer will ask for;
- the script has a high-risk version and nothing after the newest of them has been independently approved. So
  lowering a script's risk from high needs a second person once. After that, low-risk edits are approved on
  save again.

Such a version is saved **In review** and its page says **Waiting for a second person**. The library list and the
pending-approvals menu show the same. Low and medium risk are otherwise approved on save, exactly as in 0.197.

**Who approves it.** Anyone with the review right for the script (a customer's `scripts:review`; for a global
script a Platform Admin or an independent reviewer) who **contributed none of it**. That excludes its author and
anyone who wrote an unreviewed version it was edited from. The comparison is on the person, so it holds whether
they act as a Platform Admin, in another customer, or through a technician assignment. **Direct mode doesn't
change this**: the 0.40 self-review is never offered for such a version. Approving asks for a fresh sign-in and
records the content hash the reviewer's page showed. Any later edit is a new version that needs its own approval.
The database (migration 0172) refuses an automatic or self-reviewed approval of such a version, and refuses a
version written without the flag the rule gives it.

**Proposing it.** Nothing proposes a high-risk version to the approval signer until it has that approval: not the
automatic sweep, not *Enable* (`INDEPENDENT_REVIEW_REQUIRED`, before the signer is asked), and not the signer
itself. The signer refuses a high-risk proposal whose reviewer is the automatic approver or one of its
contributors (`independent_review_required`), in direct mode too.

**Versions approved before 0.206.** A high-risk version that 0.197 approved automatically (or that its author
self-reviewed in direct mode) **was not revoked**. If it was already on the signer's allowlist it keeps running,
and so do the schedules that use it. It is marked **Not independently reviewed** on its page, in the library list
and in pending approvals. It isn't proposed automatically, so a version that never reached the signer stays off
it. A reviewer who wrote none of it can approve it from its page. Because an approved version can't change, this
is recorded as a **countersignature** (who, when, the hash, the note). The version can then be proposed, and the
signer is told who reviewed it. It can't be rejected: flag it, or a Platform Admin deletes the script.

### The review is signed with the reviewer's passkey (0.213)

Until 0.213 the approval signer took the portal's word for who reviewed a high-risk version. It refused the
automatic approver and the script's contributors, but a portal under an attacker's control could name anyone,
and in direct mode nothing else stood between that proposal and an active entry. From 0.213 the reviewer's
approval is **signed with their own passkey, on the approval signer's page**, and the signer checks that
signature itself.

**What the reviewer does.** On the version page, *Sign with passkey* opens the approval signer's own page for this
version (`/attest/script/<request>`, on the signer's origin). It shows the content as the signer holds it and the
SHA-256 the signer computed from it. *Approve with passkey* signs a challenge that binds that request, the
version's id, that content hash and the decision. Back in the portal, *Check signature* reads the signature back
and keeps it with the review; then *Approve* (or, for a version approved before 0.206, the countersignature)
works as before. A reviewer who already approved a version before 0.213 signs it the same way from its page, and
only they can.

**Who can sign.** Only the reviewer the request names, whose passkey is **enrolled on the signer's roster** (the
operator's [fingerprint ceremony](approved-actions.md#setting-it-up)) as an approver for the script's customer
(or every customer, for a master catalog script), and who wrote none of it. A portal passkey the signer's
operator never enrolled is refused on the signer's page.

**No passkey, no review.** A reviewer with no passkey is told so on the version page, and the version can't be
independently reviewed by them until they add one (**My account → Passkeys**) and the signer's operator enrols
it. Approving without a signature is refused (`REVIEW_ATTESTATION_REQUIRED`, or `PASSKEY_REQUIRED`). Nothing
falls back to an unsigned review. Without an approval signer configured, a version that needs an independent
review can't be approved, which changes nothing that could run: without a signer nothing runs.

**What the signer checks**, when the version is proposed, whatever the portal says: the request is one it
issued and recorded as signed, for this version and this content; the passkey is on its roster now (not
disabled), belongs to the reviewer the proposal names, is an approver for the business and isn't a
contributor; and the WebAuthn signature verifies against the roster's public key, with the signer's own origin,
RP ID and user verification. Each signature is good for one allowlist entry
(`review_attestation_replayed`). In **direct mode** a high-risk proposal without a valid one is refused
(`review_attestation_required`, `review_attestation_invalid`). In signed mode two roster approvers still decide
on the signer, and a signature that is sent is checked all the same. The sweep, *Enable* and the proposal itself
don't send a version whose review isn't signed. The Run panel says so, and `/healthz` counts them
(`reviewNotAttested`).

**What doesn't change.** Low and medium risk are approved and proposed as before. Entries already on the
allowlist, their runs and their schedules keep running: the signer checks the signature when it adds an entry,
never when it signs a run.

**What it didn't cover until 0.216.** In 0.213 the signer asked for the signature only on a proposal **declared
high risk**, so a portal that relabelled high-risk bytes as low could have them added in direct mode without one.
0.216 closes that: see the next section.

### The signer judges the risk itself (0.216)

The risk on a proposal is the portal's label, and a portal under an attacker's control can write any label. From
0.216 the approval signer **does not rely on it**. It treats a proposal as high risk when any of these says so:

- **the label** (high, as before);
- **its own classification of the bytes**: the static checks' danger rules, run by the signer over the content
  it was sent. They are the same code the library runs (`actions/script-run.ts classifyContentRisk`; the
  library's static checks re-export it), deterministic line patterns with no state, so the portal and the signer
  give the same bytes the same answer. Every line is read, with no cap on findings;
- **its memory**: every content hash the signer has seen declared high (in a proposal or a review request) or
  classified high is written once to `high-risk-content/<sha256>.json` in its directory, before anything else is
  decided about the proposal, and never removed. A restart keeps it. So the same bytes proposed later as low or
  medium are still high risk to the signer.

Such a proposal then needs what a high-risk one needs: a library review by someone who contributed none of it,
in every mode (`independent_review_required`), and in direct mode that reviewer's passkey attestation
(`review_attestation_required`). The refusal says which applied (*seen this exact content declared or classified
high risk before*, or the rules it matched). An entry admitted this way records it (`signerHighRisk` on the
signer's internal view). The operator lists the remembered hashes with `script high-risk` on the signer's host
(read only; nothing forgets one).

**What changes for operators.**

- A version whose content has a danger finding is **saved In review**, waiting for a second person who signs with
  their passkey, even when its author declared it low or medium. Before 0.216 it was approved on save with a
  *Declared risk is low* warning. Scripts with no danger finding are approved on save and proposed as before, with
  no signature. None of the starter catalog has a danger finding.
- **Versions saved before 0.216** whose content has a danger finding are raised to need an independent review at
  start-up, each audited as `SCRIPT_VERSION_REVIEW_RAISED` (migration 0180 lets the flag be raised, never
  lowered). **Nothing is revoked**: a version with a live allowlist entry keeps it, and its runs and schedules
  keep going (the signer checks risk when it adds an entry, never when it signs a run). It is shown as **Not
  independently reviewed**, and one without an entry isn't proposed until a reviewer countersigns it with a
  passkey signature, as for a pre-0.206 high-risk version.
- Content that was **ever declared high risk to the signer** is high risk to it for good. If a script with such
  content is deleted, so that the library no longer knows the content was high, a new low-risk version of the same
  bytes is approved on save but refused by the signer. The proposal fails with the signer's reason; declare it
  high (or have it reviewed) and it goes through.

**What it doesn't cover.** High-risk content the signer has never seen declared high and that no rule matches
(for example obfuscated code, or a destructive command the rules don't list) is still judged by its label. The
library's per-script rule, *a risk lowered from high*, needed the script's history, which the signer didn't keep
until 0.221: see the next section.

### The signer remembers a script's risk history (0.221)

The library asks for a second person **once** when a version lowers a script's risk from high (*It lowers the
script's risk from high*, `risk_lowered`). Before 0.221 the signer checked that rule nowhere: a portal under an
attacker's control could send a new version of a high-risk script, with new bytes the rules don't flag, labelled
low and approved automatically, and in direct mode the signer would add it.

From 0.221 the signer keeps its own history **per script** (by the script id the proposals and review requests
name), written once and never removed, in `script-history/<scriptId>/` in its directory:

- **`high/`** — every version it has seen **high risk**, by its label, its own classification or its memory of
  the content, in a proposal or a review request, whether that proposal was admitted or refused;
- **`reviewed/`** — every **independent review it verified itself**: a reviewer's passkey attestation made on the
  signer's own page, of a version the signer judges below high.

Each mark carries a sequence number the signer assigns, so *since* means the signer's own order of events, not
the version numbers or dates the portal sends. A new allowlist entry for a script with a high mark, judged below
high, is admitted when **an independent review was verified after the newest high mark** (one review covers every
later low version: *a second person once*). Otherwise it needs its own: a library review by someone who wrote
none of it, in every mode (`independent_review_required`), and in direct mode that reviewer's passkey attestation
(`review_attestation_required`). The refusal names the version the signer saw high. An entry admitted this way
records it (`riskLowered` on the signer's internal view). If the script is made high again, the next version that
lowers it needs a review again, as in the library.

The library already asks for exactly this, so its own proposals pass: a version that lowers the risk waits for a
second person who signs on the signer's page, and the signer remembers that signature when it is made, so the
next low versions pass even when only the newest approved version is proposed. **Nothing already admitted
changes**: a resend of an entry the signer holds returns that entry, and runs and schedules of allowlisted
versions never reach this check (the signer checks when it adds an entry, never when it signs a run).

At its first start on 0.221 the signer fills the history once from what it already holds (`script-history/seeded.json`
records it): its entries and review requests that were high, and the independent reviews of versions below high
(an attested review, or an active entry admitted with a reviewer who was neither the automatic approver nor
a contributor, the rule those entries were admitted under). The operator lists the history with
`script history [--script <id>]` on the signer's host (read only).

**What it doesn't cover.** The script id is the portal's word: a portal that sends the lowered version under a
new script id presents a new script, which the library's rule doesn't cover either (a new script's first version
at low risk needs no second person). Content no rule matches and never declared high is still judged by its label,
as above.

### Signer entries the portal never recorded (0.213)

Before 0.206, when the signer stored a proposal but the portal lost the answer, the next pass proposed the same
version again under a new id, and the first entry stayed on the signer with no record in the portal. No run the
portal requests names such an entry, but it stays on the signer until it is revoked.

The script library page shows a Platform Admin **Signer entries the portal has no record of**. It appears only
when an approval signer is configured and can list its entries (0.213 or later). The list is read only: the
signer's `GET /internal/v1/scripts` on its loopback-only internal listener, paged, with no script content. Each
row says whether the portal still has the version it names. **Revoke** takes a reason and goes through the
signer's existing one-way revocation (`SCRIPT_ALLOWLIST_ORPHAN_REVOKED` in the audit log). Agents are told with
the next revocation statement, and that content can never be allowlisted again. An entry the portal did record is
revoked from its version's Run panel, as before (`NOT_AN_ORPHAN`).

### The proposal queue (0.206)

The automatic proposals are a queue the database keeps, so none is starved, duplicated or forgotten:

- **Who is next** is decided in the database: the newest approved version of each undeleted script with no
  allowlist entry, that may be proposed, isn't being sent by another API instance and isn't waiting out a retry.
  Each pass takes 50, in order, from where the last pass stopped. Before 0.206 one query took the first 200
  approved versions in script order, superseded and refused ones included, so 200 of those could keep a new
  script off the signer for good.
- **Each proposal is recorded before it is sent**: its allowlist id and exact bytes are chosen once. If the signer
  stores it and the answer is lost, the next attempt sends the same bytes and the signer returns the entry it
  already has, so there is never a second entry. Two API instances can't send the same one at once.
- **A refusal is retried** after 1, 2, 4 … minutes, at most 6 hours apart. After 8 attempts, or at once for a
  refusal that can't change (revoked content, a malformed proposal), it **gives up**. That is audited
  (`SCRIPT_ALLOWLIST_PROPOSAL_FAILED`) and shown in the Run panel with the last error. *Enable* tries again.
- **Monitoring**: `/healthz` with its token, and so `rem0te-external-check.py`, reports how many versions are
  waiting, retrying, given up, not independently reviewed, and how many deleted scripts' entries aren't revoked
  yet, with the oldest wait.

## The master catalog and enabling (0.111)

Global scripts are now called the **master catalog**: scripts written once for every customer. Rem0te ships a
**starter set** in it, so a new install's library isn't empty:

| Script | Risk | What it does |
|---|---|---|
| Flush the DNS resolver cache | low | `Clear-DnsClientCache`, then counts what is left |
| Clear a stuck print queue | medium | Stops the Print Spooler, deletes the job files in the spool folder, starts it again |
| Clear old temporary files | medium | Deletes files older than *Days* (1–365) from the Windows and profile temporary folders; never follows a junction or link |
| Refresh Group Policy for the computer | low | `gpupdate /target:computer /force /wait:120`; never logs anyone off or restarts |
| Resynchronise the clock | low | `w32tm /resync`, then `w32tm /query /status` |
| Report disk health | low | Read-only: each physical disk's health and each lettered volume's free space |
| Report system information and uptime | low | Read-only: OS, build, model, serial, BIOS, CPU, memory, last boot and uptime (0.197) |
| Check for a pending restart | low | Read-only; exit 1 if Component Based Servicing, Windows Update or a pending file rename wants a restart |
| List automatic services that are stopped | low | Read-only; starts nothing; exit 1 if one without a start trigger is stopped |
| Report network configuration | low | Read-only: adapters, addresses, gateways, DNS servers |
| Report battery health | low | Read-only; says plainly when there is no battery; exit 1 under half the design capacity |
| Summarise recent event log errors | low | Read-only: System and Application errors in the last *Hours* (1–168), counted by source |
| List local Administrators group members | low | Read-only; finds the group by its SID |
| Report BitLocker status of fixed drives | low | Read-only status fields, never keys or protectors; exit 1 if a drive is unprotected |
| Check free disk space | low | Read-only; exit 1 when a volume is under *MinFreePercent* (1–50) free |
| List top processes by memory and CPU | low | Read-only; the top *Top* (1–50) |
| Report Windows activation status | low | Read-only; never reads a product key; exit 1 if not activated |
| List listening TCP ports | low | Read-only, with the owning process |
| List startup programs | low | Read-only: Run and RunOnce keys and the Startup folders |
| Report Windows Update status | low | Read-only: service states, last install success or failure, updates in the last *Days* (1–365) |
| Reset the Windows Update download cache | medium | Clears `SoftwareDistribution\Download` only and restarts the services; refuses while an update is installing |
| Renew DHCP leases | medium | `ipconfig /renew` only, never `/release`; a remote session may drop briefly |
| Re-register the computer in DNS | low | `ipconfig /registerdns` |
| Verify the WMI repository | low | `winmgmt /verifyrepository` only; never salvages or resets it |
| Verify system files with SFC (scan only) | low | `sfc /verifyonly`; choose a long timeout |
| Scan the component store with DISM (scan only) | low | `DISM /Online /Cleanup-Image /ScanHealth`, never repairs; choose a long timeout |

None of them downloads anything, restarts the computer or touches security software. **Not one has run on a real
Windows computer**: each passes the library's own rules and parses under PowerShell 7 in CI
(`unit-script-catalog.mjs`), which is not Windows PowerShell 5.1.

The API adds each starter script once, when no master-catalog script has its name, written by *Rem0te starter
catalog* (not a person). It never changes or re-adds one. **From 0.197 each is approved automatically and proposed
to the signer** like any saved script (from 0.206 a high-risk one would wait In review for a second person; none of
the starter set is high risk), so with the signer in direct mode the starter set can be run within a
minute of the upgrade. Before 0.197 each arrived In review and waited for a reviewer and an L3 enabler. Delete
one you don't want, or flag it.

### Only L3 and above enable a script

Enabling is proposing an approved version to the signer's allowlist, and revoking it. From 0.111 it has its own
permission, **Enable scripts** (`scripts:enable`), at the owner's request ("only L3 techs and above should be able to
enable scripts for use"). Reviewing a script no longer carries it:

- **A customer's script.** The business capability `scripts:enable`. A Business Owner holds it. A Business User
  holds it only if given it; it is not a default. Of the technician presets only **L3 — Senior Technician**
  produces it (`scripts: enable`), on an assignment covering the whole customer. Turning it on for another tier is
  a widening, so it goes to independent review. 0110 gives it to the shipped L3 preset only if that preset's
  scripts setting is still the shipped *off*. A preset an admin changed keeps their choice.
- **A master-catalog script.** The platform permission **Enable master catalog scripts** (`scripts:enable`), set by
  a Platform Admin on *Administration → Technicians*, or a Platform Admin. It is a platform permission because an
  enabled global script can run for every customer.

The signer's rules are unchanged (§39): enabling decides nothing on the signer, and a run is still a signed plan
the agent verifies.

## Where a version stands (0.95)

A version's card shows four steps: **Written**, **Reviewed** (someone other
than its author approved that exact content), **On the signer's allowlist**
and **Run**. The library knows only the first two; whether the approved
content is an ACTIVE allowlist entry is the Run panel's to say, so the steps
never mark it from the library alone. *How it runs on a device* lists the
platform (Windows), the language (Windows PowerShell 5.1), the identity
(SYSTEM), the timeout, the 64 KB redacted output and its 90-day retention,
and that an exit code shows the script ran, not that it did what it was for.
The library list has a search box and filters by review state, risk and
scope.

![Version 2 of "Clear stuck print queue": Written done, Reviewed not yet, the allowlist left to the Run panel, and How it runs on a device open](screenshots/guide/script-steps.png)

1. The version's steps. *Written* and *Reviewed* come from the library.
2. **On the signer's allowlist** is never marked here. The device's Run panel says whether the version is
   allowlisted.
3. **How it runs on a device**: platform, language, identity, parameters, timeout, output and what an exit
   code proves.

## How a script runs

**On Linux (0.309.1).** A POSIX sh version runs as `linux.script.run@1` through the management worker, one
computer per plan, with the same allowlist and approvals: its exact bytes go to `/bin/sh -s` on stdin, with no
argument, in a fresh folder, as root; output is capped and redacted the same way. From 0.315.2 an
[automation schedule](automation.md#linux-scripts-03152) may run one too. Tested with the worker's code and `/bin/sh`
on a test host only.

Only one way: as the catalog action `windows.script.run@1`, through the same chain that starts the Print Spooler,
installs Windows updates and runs the maintenance actions ([approved-actions.md](approved-actions.md)). There is no
second path. The portal holds no key the agent accepts.

1. **Library review.** An author writes a version; someone else with the review permission approves it with a fresh
   sign-in, over the hash they saw.
2. **Proposal to the signer's allowlist (enabling).** Someone with **Enable scripts** (L3 and above; for a
   master-catalog script, a Platform Admin or the platform permission, 0.111) chooses **Enable: propose to the
   approval signer**. The portal sends the signer the content, its declared parameters, its
   contributors and who reviewed it. The signer **hashes the content itself** and refuses the proposal if it isn't
   the SHA-256 the portal named.
3. **Allowlist approval, on the signer.** Two different people on the approval roster open the signer's page for the
   entry (`/approve/script/<id>` on the signer's origin). It shows **the content as the signer holds it**, the hash
   the signer computed, the arguments it accepts and who wrote it. Each approves with a passkey. Neither may be the
   person who proposed it, nor anyone who wrote or edited the content. After the second approval the entry is
   **ACTIVE**. The entry lives on the signer's disk, not in the portal's database.

   **Direct mode (0.40).** If the signer's operator set the signer's **default** policy to direct mode
   (`policy set --business default --approval direct`), proposing a version adds it to the allowlist at once, after a
   fresh sign-in, with no approvals; the library then also lets the author review their own version, recorded as
   *self-reviewed*. The allowlist follows `default` because it is the signer's own, for every customer. A run follows
   its customer's setting, like any plan. See
   [Approved actions → Direct mode](approved-actions.md#direct-mode-the-default-for-a-single-operator).
4. **Run request.** A technician with `actions:request` on every device named, who can also see the script in the
   library, picks up to 25 devices of one customer, fills in the arguments, picks a timeout (1, 5, 10, 15 or 30
   minutes), gives a reason and confirms. The portal checks the version is approved, the entry is ACTIVE, the
   arguments match the declared parameters, a customer's script names only that customer's devices, and
   everything it checks for any action: scope, access level, containment, readiness, one open run per device.
5. **Plan.** `windows.script.run@1` with closed parameters `{scriptVersionId, sha256, parameters, timeoutMinutes}`,
   and a `script` block the signer checks is **exactly** its allowlist entry (ids, hashes, declared parameters,
   contributors, reviewer). The content isn't in the plan; its SHA-256 is.

**Without an approval signer** (`APPROVAL_SIGNER_INTERNAL_URL` unset) the Run panel on an approved version says
scripts cannot be run on this server and offers no **Propose**, **Request a run** or **Revoke**: all three go through
the signer. That holds even when the portal's mirror last recorded the entry as ACTIVE — the panel still shows the
entry's state, but before 0.35 it also offered Request a run and Revoke beside the "cannot be run here" notice, and
both failed when used.
6. **Run approval, on the signer.** Always high risk: two different approvers, never the requester and **never a
   contributor** to the script (`contributor_cannot_approve`). The signer refuses the plan unless its allowlist entry
   is ACTIVE (`script_not_allowlisted`), not revoked (`script_revoked`), matches the plan's block (`script_mismatch`)
   and the arguments fit (`arguments_not_allowed`), and checks the entry again before it signs. The approval page
   shows the script from the signer's own copy.
7. **Delivery.** On its heartbeat the agent receives the envelope and, beside it, the content (base64). The portal is
   only a courier: the bytes come from the immutable version row, and the agent decides whether they are the right
   ones.
8. **Verification on the device.** The agent checks the envelope as it checks every plan (key, signature, strict
   parse, target, window, build, approvals, journal, the signed pause), then:
   - the parameters are the closed four, the timeout is on the list, the plan's block names the same hash and
     version;
   - the declared parameters are well formed and **every argument fits them** (the same rule as the portal and the
     signer);
   - **no approver is a contributor**;
   - the delivered content is **exactly the signed length and SHA-256** (`content_mismatch` otherwise; nothing runs).
9. **Run.** The agent journals *executing*, then:
   - makes a fresh temporary folder, writes the script (`script.ps1`), the arguments as JSON (`params.json`) and a
     fixed wrapper (`run.ps1`);
   - starts `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy
     Bypass -File run.ps1`, as SYSTEM, in that folder, with `TEMP`/`TMP` pointing at it. The command line is constant:
     nothing from a plan is on it. The wrapper reads `params.json` with `ConvertFrom-Json` and calls the script with
     the values splatted (`& script.ps1 @bound`), so an argument is a value, never PowerShell;
   - on Windows the process runs inside a **job object** (started suspended, assigned, then resumed) with a 1 GiB
     memory limit for the whole job, so everything it starts is stopped with it;
   - at the timeout the agent terminates the job, the whole process tree, and reports **timed out**;
   - stdout and stderr: the first **64 KB** of each are kept and the rest counted, invalid UTF-8 is replaced, and both
     are **redacted** (user-profile paths, long tokens, `key=value` credentials, as for collected logs) before they
     leave the device;
   - the exit code is recorded, the temporary folder is removed (and whether that worked is reported), and the result
     is journaled and reported once, like every action.
10. **Receipt.** The portal decodes the output, **redacts it again** with its own copy of the rules, caps it again,
    and stores it apart from the job (`ScriptRunOutput`). The job's own record keeps only a summary: exit code,
    whether it timed out, duration and byte counts.

**Full PowerShell, not Constrained Language Mode.** Many admin scripts need .NET and COM, so the script runs with
the full language, as SYSTEM. The timeout, the output caps, the temporary folder and the job object limit
accidents. They don't stop a script that means harm. The real control is the people who read the exact bytes before
anything is signed: one library reviewer, two allowlist approvers, two run approvers, none of them the author.

## On a schedule (0.58)

An [automation schedule](automation.md) names one approved version by its hash, its arguments and its timeout. The
signer admits the schedule only if that version is ACTIVE on its allowlist with exactly those bytes and the
arguments pass the declarations, and it checks the same again for every run it signs under the schedule. Nobody who
wrote or edited the script can approve the schedule, as for a single run, so every scheduled run still satisfies
the agent's own contributor rule. Revoking the version from the allowlist stops every later run of every schedule
that names it: the portal stops asking (*task revoked* in the schedule's history), and the signer would refuse
(`script_revoked`).

This amends what this page said up to 0.57, that each run is approved by two people. A scheduled run is approved by
the two people who approved the schedule, once, for that version, those arguments, those devices and that
schedule. The signer and the agent check each run against it.

## Revocation

A reviewer chooses **Revoke from the allowlist** with a reason. The signer records the revocation **by content
SHA-256, write-once**: those exact bytes can never be allowlisted again, under any entry, even if the portal forgets
it revoked them. From then on the signer refuses every new run and every run not yet signed. To run a fix, edit it
into a new version and have that reviewed and allowlisted.

**A run already signed is refused too (0.36)**, once the device runs a signed agent from 0.36 on. The signer
publishes a **signed revocation statement**: every revoked script content hash and every archived
[software catalog entry](software-deployment.md#archiving-an-entry-revokes-it), signed with its job-approval key under
its own prefix (`rem0te-revocations-v1`). The portal relays it, unauthenticated, at
`GET /api/v1/public/approval/revocations.json`; the agent fetches it before each job and checks it against
`approval/keys.json` from the offline-rooted update chain, the same keys it checks plans with. The portal can delay it
or withhold it. It can't forge it, drop an entry, or pass an older one off as newer.

| Field | Meaning |
|---|---|
| `seq` | How many revocations it lists. Revocations are permanent, so a genuine statement never lists fewer. The agent keeps the newest it has seen and refuses a lower `seq`, or one that leaves out an entry it already holds (rollback) |
| `asOf` | When the signer signed it, on the signer's clock — the same clock that wrote the plan's `signedAt`. The statement is signed fresh on every request |
| `scripts`, `software` | Revoked script content SHA-256s; revoked software catalog entry ids |

The agent's rule, after the signature, the target, the window, the build, the approvals and the signed pause, and
**before the job is journaled "executing"**:

1. **Freshness — fail closed.** A plan runs only with a statement whose `asOf` is no older than the plan's
   `signedAt`. Such a statement lists every revocation made before the plan was signed. Without one the device
   refuses with `revocations_stale` and **nothing is consumed**: like a window that hasn't opened, the job stays
   queued and the next delivery tries again. The Actions tab shows it waiting, not failed.
2. **Revocation — final.** A script run whose content hash is in the statement is refused `revoked`, journaled done
   and reported. It can never run later on that device.

The portal also refuses a run it hasn't delivered yet once its entry is revoked: those devices show **Canceled**
with the reason *revoked* on the Actions tab, without the agent being asked. A run delivered before the revocation is
**Refused by the device** with the reason *revoked*, and the device's detail names the statement's `seq`.

**Why fail closed.** Failing open (run if the device has no fresh statement) would let a portal that withholds the
statement run anything that was ever signed, which is the attack this exists for. Failing closed costs availability
only when the signer or the relay is down — and then no new plan can be signed either. A device that can't reach
the relay decides from the newest statement it already holds (kept at `actions\revocations.json` in the agent's state
directory), so a plan signed before that statement still runs.

**What it doesn't stop.** A portal that withholds the newest statement can still have a device run a plan that was
signed before the revocation and that the device has never refused, until that plan's window closes (at most 24
hours). Cancel such a run from the Actions tab as well. Agents older than 0.36 ignore the statement entirely.

The statement lists at most 5,000 revocations; past that the signer refuses to sign it and every new plan waits. The
signer keeps every revocation it has ever published in `revocations.json`, so a revocation file that goes missing
from its directory stays revoked.

The signer's operator can do the same on the signer host:

```bash
S="sudo -u rem0te-approver env APPROVAL_SIGNER_DIR=/var/lib/rem0te-approver node /opt/rem0te-approver/dist/approval-signer/main.js"
$S script list                                   # every entry: id, status, content SHA-256, name and version
$S script revoke --id <entry id> --reason "why"  # one-way, by content SHA-256
$S revocations show                              # the statement agents get now, and its key id
```

There is no command, and no route, that adds or re-activates an entry. Entries are added only by two passkey
approvals on the signer's page.

## Output and retention

Each device's **Actions** tab shows the run: the script's name and version, the exit code (or that it was stopped
at its timeout), how long it ran, and its output and errors, each the first 64 KB, redacted twice. Whoever can see
the job on that device sees the output.

Output is kept **90 days**, then deleted by the script-output sweep (every six hours; `SCRIPT_OUTPUT_SWEEP=off`
stops it). The run itself, its status and its exit code stay; the page then says the output was pruned.

Redaction is pattern matching. A script that prints personal details in a form it doesn't recognise has them kept
for 90 days. Write scripts that print what the technician needs, not everything they can find.

## Why the portal can never run one directly

- **The portal holds no key the agent accepts.** The agent runs only plans signed by the approval signer's key,
  which it learns through the offline-rooted update chain. A portal, or someone holding its database, can mark a
  library version *Approved* or write an *ACTIVE* allowlist row. That gets them rows in tables, not a signature: the
  signer decides from its own entry, and refuses (`script_not_allowlisted`) a plan for an entry it doesn't hold.
- **The portal can't write the allowlist.** The signer's internal listener takes a proposal (always born *awaiting
  approval*), answers status, and takes a revocation. It has no route that approves, activates or edits an entry; a
  proposal under an existing id with different content is refused (`script_id_reused`).
- **The standard agent never executes.** The heartbeat agent (`heartbeat.ps1`) reports and reads. It only hands a
  delivered envelope and its content to the signed agent, which decides.
- **There's no other route for it.** The script-library module creates no `ActionJob` and reaches no dispatcher,
  signer or heartbeat. The only routes that touch running are the four of `/script-runs`, and a run is requested
  nowhere else: `POST /endpoints/:id/actions` with `windows.script.run` is `ACTION_NOT_DIRECT`. The security
  invariants (§14, §23, §39) check all of this in CI.

## Threat model

| Threat | What stops it | What doesn't |
|---|---|---|
| **A compromised portal or database** marks a malicious version *Approved*, writes an ACTIVE allowlist row, or swaps content after approval | The signer decides from its own allowlist, shows its approvers the content it holds and hashes it itself. The agent refuses bytes that don't match the signed hash and length. In the database, a trigger refuses any change to a version's content, hash, parameters, risk or author | The library's *Approved* flag and the portal's allowlist mirror. They're evidence, not a boundary against someone who owns the database |
| **Argument injection** (`x"; Remove-Item …`, `$(…)`) | Arguments are typed and checked against closed charsets by the portal, the signer and the agent. None admits a quote, `$`, a backtick, `;`, `|`, `&`, parentheses or a newline. They reach the script as JSON values splatted into parameters, never as command-line text | A script that itself passes an argument to `Invoke-Expression`. The static checks flag that; the reviewers decide |
| **A malicious author** hides harmful code in a useful script | A different person approves the version after reading it and the warnings; two more add it to the signer's allowlist after reading the signer's copy; two more approve each run. None of them may be a contributor | Static checks are pattern matches. Obfuscated code passes them. Approvers who don't read the script approve whatever is in it |
| **Self-approval** | Approval compares user ids. Contributors (the author of the version and of any unapproved version it was edited from) can't review it in the library, can't approve its allowlist entry, and can't approve a run of it. The agent checks the last again from the signed plan (`contributor_approved`) | Two separate accounts held by one human |
| **A runaway script** | The timeout kills the whole job object; the job's memory limit is 1 GiB; output is capped at 64 KB per stream; it runs in a fresh temporary folder that is removed afterwards | Anything a script does before the timeout. Full PowerShell as SYSTEM can do anything an administrator can |
| **Retracting a bad script** | Revocation is one-way and keyed by content hash on the signer | A run already signed and delivered before the revocation |
| **Cross-customer access** | Every route resolves the customer from the actor. Another customer's script, run or device is a 404. A customer's script runs only on that customer's devices | — |

## Who can do what

| | Customer script | Global script |
|---|---|---|
| **See** | `scripts:author`, `scripts:review` or `scripts:enable` in that customer, a Business Owner, a Platform Admin | Platform Admins, independent reviewers (`approvals:review`) and catalog enablers (platform `scripts:enable`) see every version; a customer's authors, reviewers and enablers see approved versions only |
| **Add a script** (approved on save, 0.197) | `scripts:author` (a Business Owner holds it), with a fresh sign-in | A Platform Admin, with a fresh sign-in |
| **Edit, delete, resolve a flag** (0.197) | A Platform Admin | A Platform Admin |
| **Flag** (0.197) | Anyone who can see it | Anyone who can see it |
| **Approve, reject** | Automatic from 0.197 for low and medium risk. High risk (0.206), and before 0.197: `scripts:review`, not a contributor | Automatic from 0.197 for low and medium risk. High risk (0.206), and before 0.197: a Platform Admin or an independent reviewer, not a contributor |
| **Enable (propose to the signer), revoke** | `scripts:enable` (0.111: L3 and above; a Business Owner holds it) | A Platform Admin, or the platform permission `scripts:enable` (0.111) |
| **Request a run** | Library visibility **and** `actions:request` (higher risk) on every device named, of that customer | Library visibility and `actions:request` on every device named, of one customer |
| **Add to the allowlist, approve a run** | Two people on the approval signer's roster for that customer, not the proposer or requester, not a contributor. 0.40 direct mode: nobody — the proposal (signer's `default` direct) or the request (the customer direct) is the decision, after a fresh sign-in | Two roster approvers for every customer (`*`); likewise |

A technician working in a customer through an assignment needs the capability on a grant that covers the **whole
customer**. A grant for named devices doesn't confer library rights, because a script isn't scoped to a device.
A preset-backed grant takes its capabilities from the preset. The only library right a preset grants is
`scripts:enable`, and only L3 — Senior Technician's (0.111).

## Parameters

A version declares up to 10 parameters, each with a name, a type and limits:

| Type | Limits |
|---|---|
| `string` | A **charset** (`alphanumeric`, `identifier` `[A-Za-z0-9_.-]`, `hostname` `[A-Za-z0-9.-]`, `safe_text` letters, digits, space and `_.,:@-`) and a maximum length (1–256) |
| `integer` | Minimum and maximum (32-bit) |
| `boolean` | — |
| `choice` | 1–20 fixed values, each an identifier |

Charsets are a closed list, not author-supplied regular expressions, so the portal, the signer and the agent
(TypeScript and Go) apply exactly the same rule. Every argument key must be declared (exact name), every required
parameter present, and nothing is coerced: `"5"` is not an integer.

## Hashes

- **Content SHA-256**: SHA-256 of the exact UTF-8 bytes of the script. What the agent verifies before running. Line
  endings aren't normalised, so what's hashed is what's shown and what runs. Content is 1 byte to 64 KiB; a NUL or
  other control character (except tab, CR and LF) is refused.
- **Definition SHA-256**: SHA-256 of `rem0te-script-definition-v1\n` followed by canonical JSON of the language,
  target OS, risk, parameters and content SHA-256. What the allowlist approvers' passkeys sign over, and what the
  plan's script block carries.

## Static checks

Each rule is a pattern with a severity (`caution` or `danger`) and a reason, reported per line. They catch the
obvious and help a reviewer find the lines worth reading. **No warnings doesn't mean safe.** The list:

| Rule | Severity |
|---|---|
| `Invoke-Expression` / `iex` | danger |
| Download (`Invoke-WebRequest`, `Invoke-RestMethod`, `Net.WebClient`, `DownloadString`, BITS, `certutil -urlcache`) | danger |
| `-EncodedCommand` / `FromBase64String` | danger |
| Credential material (plaintext `SecureString`, password literals, private-key blocks, LSASS, `mimikatz`, `cmdkey`) | danger |
| Disabling Defender (`Set-MpPreference -Disable…`, exclusions, stopping `WinDefend`) | danger |
| `Set-ExecutionPolicy`, `-ExecutionPolicy Bypass` | danger |
| Restart or shutdown (`Restart-Computer`, `Stop-Computer`, `shutdown /r`) | caution, or danger when forced |
| Clearing event logs or audit policy | danger |
| Deleting shadow copies or backups | danger |
| Adding local administrators | danger |
| Loading code at runtime (`Add-Type`, `[Reflection.Assembly]::Load`, `Invoke-Command`, `Start-Process`) | caution |
| Hidden Unicode (bidirectional overrides, zero-width characters, BOM inside the text) | danger |
| Declared risk *low* with a danger finding | caution |

From 0.216 a **danger** finding is no longer only a warning: the version needs an independent review whatever its
declared risk, and the approval signer runs the same rules over the bytes it is asked to add and treats a match as
high risk ([The signer judges the risk itself](#the-signer-judges-the-risk-itself-0216)). The rules are one copy,
in `apps/api/src/actions/script-run.ts`, shared by the library and the signer. Its approvers still read the content
on the signer's page.

## Refusals

| Where | Code | Meaning |
|---|---|---|
| Portal | `NOT_APPROVED` | The version isn't approved in the library |
| Portal | `NOT_A_REVIEWER` | Reviewing needs the review permission (global: Platform Admin or independent reviewer) |
| Portal | `SAME_PERSON` | You wrote or edited this content. A high-risk version needs someone else, even in direct mode (0.206) |
| Portal | `INDEPENDENT_REVIEW_REQUIRED` | The version needs an independent review and has none, so it isn't proposed to the signer (0.206) |
| Portal | `APPROVE_ONLY`, `ALREADY_REVIEWED` | A version approved before 0.206 can be countersigned, once, but not rejected (0.206) |
| Portal | `PROPOSAL_IN_PROGRESS` | Another API instance is proposing this version right now (0.206) |
| Portal | `REVIEW_ATTESTATION_REQUIRED` | The independent review isn't signed with the reviewer's passkey on the approval signer yet, so it can't be approved or proposed (0.213) |
| Portal | `PASSKEY_REQUIRED` | You have no passkey, so you can't sign, and so can't make, an independent review (0.213) |
| Portal | `REVIEW_NOT_SIGNED`, `REVIEW_ATTESTATION_MISMATCH` | The signer has no signature for your request yet, or its record isn't for this version, content or you (0.213) |
| Portal | `PLATFORM_ADMIN_REQUIRED`, `NOT_AN_ORPHAN`, `NOT_LIVE` | Reconciling the signer's allowlist (0.213) |
| Portal | `SCRIPTS_ENABLE_REQUIRED` | Enabling (proposing) or revoking needs Enable scripts, L3 and above (master catalog: Platform Admin or the platform permission) (0.111) |
| Portal | `SCRIPT_NOT_ALLOWLISTED` | The version has no ACTIVE entry on the signer's allowlist |
| Portal | `SCRIPT_REVOKED` | The version's content was revoked; propose a new version |
| Portal | `PARAMS_NOT_ALLOWED` | The arguments don't fit the declared parameters, or the timeout isn't on the list |
| Portal | `SCRIPT_WRONG_BUSINESS` | A customer's script named another customer's device |
| Portal | `ACTION_NOT_DIRECT` | A script run was requested from the Actions tab route |
| Portal | `ENDPOINT_NOT_READY` | The device's agent doesn't report `windows.script.run@1` (a signed agent from 0.34 on) |
| Signer | `hash_mismatch`, `script_id_reused`, `script_revoked` | On a proposal |
| Signer | `independent_review_required` | A high-risk proposal whose reviewer is the automatic approver or a contributor, in every mode (0.206). From 0.216 also a proposal labelled low or medium whose content the signer classifies high or has seen declared high. From 0.221 also a version below high of a script the signer has seen high, with no independent review verified since |
| Signer | `review_attestation_required` | Direct mode: a high-risk proposal without its reviewer's passkey signature (0.213), high risk by its label, the signer's classification or its memory (0.216), or a version that lowers a script's risk from high with no independent review verified since (0.221) |
| Signer | `review_attestation_invalid`, `review_attestation_replayed` | The signature doesn't verify, isn't for this version, content or reviewer, the reviewer isn't enrolled, or it was used for another entry (0.213) |
| Signer | `contributor_cannot_approve`, `requester_cannot_approve`, `already_decided`, `not_authorized` | On an allowlist or run decision |
| Signer | `script_not_allowlisted`, `script_revoked`, `script_mismatch`, `arguments_not_allowed` | On a run plan (admission and signing) |
| Agent | `script_missing`, `script_mismatch`, `bad_declarations`, `arguments_not_allowed`, `contributor_approved`, `no_content`, `content_mismatch` | Refused before anything runs |
| Agent | `no_script_host` | An agent built without the script runner |
| Agent | `revoked` | The script's content hash was revoked after the run was signed (0.36). Final |
| Agent | `revocations_stale` | No revocation statement as new as the run's signature yet (0.36). Not final: retried on the next delivery |
| Portal | `revoked` (target canceled) | The entry was revoked before the run was delivered to that device (0.36) |
| Agent result | `succeeded` (exit 0), `failed` / `exit_code`, `timed_out`, `failed` / `start_failed`, `failed` / `workdir_failed` | After it ran |

An agent that stops while a script is running reports the run **uncertain** on its next start and never runs it
again. Reconcile it on the device's Actions tab before requesting another run there.

## Upgrading to 0.221

- No migration: the history is the signer's, on its own disk.
- **Signer first:** rebuild and redeploy the approval signer. It adds `script-history/` to its directory and the
  `script history` command, and at its first start fills the history from its entries and review requests (see
  [The signer remembers a script's risk history](#the-signer-remembers-a-scripts-risk-history-0221)); the log says
  how many marks it found.
- Nothing for the portal: it already asks for the second person on a version that lowers a script's risk.

## Upgrading to 0.216

- Migration `0180_script_review_raise` lets a version's review requirement be raised (never lowered) and adds
  the `SCRIPT_VERSION_REVIEW_RAISED` audit action.
- **Signer first:** rebuild and redeploy the approval signer. It adds `high-risk-content/` to its directory and the
  `script high-risk` command. It starts remembering from its first proposal or review request after the upgrade:
  content declared high only before then is recognised by the library's rule and by the classification, not by
  the signer's memory.
- At the portal's first start, versions whose content has a danger finding are raised to need an independent
  review (see [What changes for operators](#the-signer-judges-the-risk-itself-0216)). Check the start-up log
  (`script version(s) whose content has high-risk patterns now need an independent review`) and the pending
  approvals menu: those without an allowlist entry need a countersignature before they can be enabled.

## Upgrading to 0.213

- Migration `0178_script_review_attestation` adds the review attestations.
- **Signer first:** rebuild and redeploy the approval signer. It adds `script-reviews/` and
  `review-attestations/` to its directory, the reviewer's page and the read-only listing. Until it is redeployed
  the portal can't ask for a signature, so a high-risk version can't be approved.
- **Reviewers** need a passkey on their account, enrolled on the signer's roster by its operator, as approvers are.
- A high-risk version independently approved between 0.206 and 0.213 and not yet on the allowlist waits until its
  reviewer signs it from its page. Entries already on the allowlist are untouched.

## Upgrading to 0.34

- Migration `0050_script_run` adds the allowlist mirror and run output tables.
- **Signer:** rebuild and redeploy the approval signer (`apps/api/scripts/build-approval-signer.mjs`); it creates
  `scripts/` and `script-revocations/` in its directory. Its roster is unchanged; allowlist approvers are the roster's
  approvers.
- **Agents:** a device is offered script runs only once it runs a 0.34 signed agent build that reports
  `windows.script.run@1`.
- Nothing runs until a reviewer proposes a version and two approvers add it on the signer.

## Upgrading to 0.36

- **Signer first:** rebuild and redeploy the approval signer. It adds `software-revocations/` and `revocations.json`
  to its directory and `GET /internal/v1/revocations`; nothing else about it changes.
- **Then the portal.** It relays the statement; it fails with 503 until the signer answers.
- **Agents:** the protection takes effect only on devices running a **0.36 signed agent build, published with the
  owner's release keys**. Until that is published nothing changes on any device. Once a device runs it, it runs
  nothing new without a fresh statement, so deploy the signer and portal before publishing the agent.

## What has been proven, and what hasn't

| Level | State |
|---|---|
| **Fixture-tested** | Go tests in `internal/action` cover every refusal (hash mismatch, wrong length, injection, undeclared or mistyped arguments, author as approver, missing content, no host, the signed pause), at-most-once, interruption, exit codes, the timeout and the output cap. `unit-script-run.mjs` covers the argument rule against the same table as the Go tests, the shared plan rule and the portal's second redaction. `unit-approval-signer.mjs` covers the allowlist: the signer's own hash, two distinct approvals, proposer and contributors refused, global scripts, revocation by content hash, runs refused unless ACTIVE and exact |
| **Real PowerShell, not Windows** | The Go tests and `e2e-script-run.mjs` run scripts under **PowerShell 7 on Linux** through the agent's real decision code: arguments arrive as data (a hostile `$(...)` is never evaluated), the timeout kills the whole process group, output is capped and redacted. The e2e runs the full path: library review, proposal, two passkey approvals on the signer, a run on two devices, delivery, verification, execution, double redaction, the device history, revocation, customer isolation and the 90-day prune |
| **Real Windows** | **Not done.** Windows PowerShell 5.1, the SYSTEM context, the job object (suspended start, memory limit, kill on timeout) and `%SystemRoot%` paths are compiled and vetted for Windows but have not run on a Windows device |
| **Production-ready** | **No.** It needs a paired lab run on real Windows first |
