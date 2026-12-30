# Application control (0.269)

> **Not yet run on real Windows.** Every decision is the agent's own (`internal/action/applocker.go`), proven
> against a simulated AppLocker policy store and service manager through the real portal, approval signer and agent
> decision code. The PowerShell calls that read and set AppLocker (`applocker_windows.go`) and the audit collector in
> the heartbeat have not run on a Windows device; the Windows lab's step reads the policy and writes nothing.
> Readiness is none until a lab run proves it (`sec.application-control-windows-validation`).

Application control decides which programs may run on a Windows device. Rem0te does it with Windows' own
**AppLocker**, and **always in audit mode first**: nothing is blocked, and every program the rules would not have
allowed is logged on the device. Enforcement is a separate, deliberate step, after an audit period and a recorded
review of what would have been blocked.

> **Warning: enforcement can block software.** When a collection is enforced, every program, installer, script or
> packaged app in it that no rule allows is blocked for every user of the device, from the moment the policy is
> applied. Something that did not run during the audit period (a quarterly tool, a new version signed differently, a
> program in a user's folder) can stop working. To roll back, use **Return to audit mode** (below).

## Where

- **Security → Application control** (`/security/compliance/application-control`): a customer's rule set, each
  Windows device's state and how far it is from enforcement, and the would-have-been-blocked events across the
  customer. Reading needs *See the Security & Compliance Center* (`security:view`); changing the rule set needs
  *Accept security risks and set security policies* (`security:configure`) with access to every device of the
  customer; the events need *Read event logs* (`computers:event_logs`).
- **The device's Security tab → Application control**: who sets AppLocker there, each collection's mode, the
  Application Identity service, enforcement readiness, the device's events (each with **Allow by publisher…** or
  **Allow this file (hash)…**), and the requests: **Apply in audit mode…**, **Record the review**, **Enforce…**,
  **Return to audit mode…**. Nothing is drawn on a device that is not Windows, or for someone who cannot see the
  Security & Compliance Center there; a request button is drawn only for someone who may make it.

## The rule set: closed rule kinds only

A customer has one rule set: the AppLocker **collections** it covers (programs, Windows Installer files, scripts,
DLLs, packaged apps; DLLs are opt-in because they slow devices down) and an **audit period** of 7, 14 or 30 days.
Its rules are of three kinds, and nothing else:

| Kind | What it names | Limits |
|---|---|---|
| Publisher | the signer's subject exactly as AppLocker reports it (`O=…, L=…, S=…, C=…`), a product and a program file (or `*`), and a version range | the signer is never `*`; a program file needs a product |
| Path | a location | **allow only**, and only `%WINDIR%\*`, `%PROGRAMFILES%\*`, a folder directly under `%PROGRAMFILES%`, or (Windows Installer files) `%WINDIR%\Installer\*`. Never a user profile, temp, removable, network or other root |
| Hash | a file's SHA-256 Authenticode hash, its name and length | `0x` and 64 hex digits |

Each rule allows or denies, for **Everyone** or **Administrators**. A rule set holds at most 60 rules.

**Nobody writes XML.** Rem0te composes the AppLocker policy itself, byte for byte, from the rules
(`apps/api/src/actions/applocker-policy.ts`). Every collection the rule set covers also gets the **standard default
rules**, so Windows and administrators are never locked out: everyone may run what is in the Windows folder and
Program Files, administrators may run anything, and signed Windows Installer files and signed packaged apps are
allowed. Every rule Rem0te writes carries the description *Managed by Rem0te*.

**Where rules come from.** Type one in, or turn a would-have-been-blocked event into one: a publisher rule for
that signer, product and program from that version up (only when the file is signed with a subject Rem0te can name
exactly), or a hash rule for exactly that file. The event is read again from the device's newest audit, never from
the request. A rule added or removed reaches a device only with the **next approved apply**.

From 0.311 the Windows inventory also reads, for at most 30 installed programs whose uninstall entry names an
`.exe` under Program Files, the Authenticode status and signer, the SHA-256, and AppLocker's own publisher name and
Authenticode hash (read only; 100 MB per file, 25 seconds in all). *Proposed from the software inventory* offers a
publisher rule only for a valid signature, and a hash rule only where the hash was read. The curated catalog still
yields no rules. AppLocker's events carry no file length; a hash rule made from one records 0, which is
informational in the rule.

## Who sets AppLocker on a device

The device's audit read (the diagnostic **Application control audit**, `app_control_audit`, collected with
**Collect audit** on the device card) reads: the local and effective AppLocker policy per collection (mode, rule
count, how many are Rem0te's; never a rule), whether an MDM sets AppLocker (the CSP's folder), whether a domain Group
Policy does (its history, an LDAP path), and the Application Identity service. From that and Rem0te's own last change the card says:

| | |
|---|---|
| Set by Rem0te | the local policy is the one Rem0te last applied and read back, and nothing else sets AppLocker |
| Changed since Rem0te set it | Rem0te's rules are there, but not as it last applied them |
| Domain Group Policy / MDM | another manager sets AppLocker. **Rem0te never fights it**: a request is refused before any plan, and the device refuses too |
| Another manager | the effective policy is not the local one, and the source could not be identified |
| Set at the device | the local policy has rules Rem0te did not write |
| Not set | no AppLocker policy |
| Not read since the change | collect the audit again |
| Unknown | not read, or part of the read failed. **Unknown is never compliant and never ready for enforcement** |

The audit read returns event-log content, so reading its result needs `computers:event_logs`. From 0.303 it is
also collected daily, like the security checks, on a device Rem0te applied a policy to.

## Applying in audit mode

**Apply in audit mode…** requests `windows.applocker.apply@1` for one device: the customer's current rule set,
**every collection `AuditOnly`**. It is an approved action: two distinct approvers sign it on the approval signer,
**never in direct mode** (the portal, the signer and the agent all refuse a direct plan), it respects the actions
pause and containment, and a blackout in force for the customer during the plan's window refuses it. A fresh
sign-in is asked when Settings → Confirm it is you sets `appcontrol.apply` to *Ask* (off by default).

The plan signs the rule rows, the collections, and the **SHA-256 and length of the policy composed from them**. The
portal and the signer both compose it again and refuse a plan whose hash is not that composition's. The policy XML
travels beside the envelope (the courier a script's content uses), composed again from the signed plan at delivery.

On the device, before anything is changed, the agent:

1. refuses the policy unless it hashes to the signed SHA-256 and length (`policy_mismatch`);
2. checks it against its own strict allowlist (`policy_invalid`): only AppLocker's own elements and attributes, no
   DOCTYPE, comment, processing instruction or namespace, every rule matching one of the plan's rows or a default
   rule and nothing else, the default rules present in every collection, and every collection `AuditOnly`;
3. refuses where an MDM (`mdm_managed`) or a domain Group Policy (`gpo_managed`) sets AppLocker, where the effective
   policy is not the local one (`gpo_managed`), where the local policy has rules Rem0te did not write
   (`set_elsewhere`) or that changed since Rem0te applied them (`changed_elsewhere`); a policy it cannot read is
   *not executed*.

Then it applies the policy as the local AppLocker policy (`Set-AppLockerPolicy`), sets the Application Identity
service (`AppIDSvc`) to start automatically and starts it, and reads the local and effective policy back.
**Applied** only when both read back exactly as applied and the service is running; a policy that cannot be read
back is **outcome unknown**, never applied. If Windows refuses the policy, the previous local policy is put back.

## Audit period, events and review

Once applied, the device logs every program the rules would have blocked (AppLocker events **8003** programs and
DLLs, **8006** Windows Installer files and scripts, **8021** packaged apps). **Collect audit** reads the last 30 days
of them, grouped by file, signer and hash with a count (the most frequent groups that fit the stored result: up to 100 from the device, fewer when the stored result is cut to its 32 KB cap, which the read says); a user's folder name in a path is replaced on the device and
again on the server, and the user is never read. Blocked runs (**8004**, **8007**, **8022**) are collected the same
way once a collection is enforced.

Enforcement readiness, on the device card and the customer page:

| State | Meaning |
|---|---|
| Not applied / Earlier rule set | apply the current rule set in audit mode; a new rule set restarts the audit period |
| Auditing | in audit mode until the period ends |
| Collect events | the period is over; collect the audit again so the review covers it |
| Review needed | look at the would-have-been-blocked list, turn what should run into allow rules (then apply again), and **Record the review** |
| Ready to enforce | the period passed, its events were read after it, and a review was recorded for this exact policy |
| Enforced | collections are enforced; **Return to audit mode** is offered |
| Managed elsewhere / Unknown | never ready |

**Record the review** needs `security:configure` for the whole customer and `computers:event_logs` on the device,
and is recorded with your name, the policy's hash, the audit run it covers and the counts (`AppControlReview`,
append-only; audited as `APP_CONTROL_REVIEW_RECORDED`).

## Enforcing

**Enforce…** requests `windows.applocker.enforce@1` for the collections you choose. **The portal refuses it** unless
the device holds the current audited policy (read back since), the audit period has passed, the events were
collected after it, and a review was recorded for that policy (`ENFORCEMENT_NOT_READY`). Two approvers sign it, it
is never direct, and the approval page shows the destructive warning above everything else. The device refuses it
unless it holds exactly the audited policy Rem0te applied (`not_audited`): enforcement changes the chosen
collections' modes to `Enabled` and nothing else, never a rule. It is applied and read back like an apply.

## Rolling back

**Return to audit mode…** (on the device card, while Rem0te enforces collections there) requests
`windows.applocker.apply@1` with the enforced policy's own rules, every collection `AuditOnly` again. It needs its own
two approvals, and the device must be online to receive it. In an emergency at the device, an administrator can set
the collections to *Audit only* in Local Security Policy → Application Control Policies → AppLocker (administrators
are always allowed to run programs by the default rules).

To remove application control altogether, clear the rules at the device (Local Security Policy, AppLocker). Removing
the Rem0te agent leaves the policy as it is, and the Application Identity service stays automatic.

## What it does not do

- It never changes AppLocker where a domain Group Policy, an MDM or someone at the device sets it.
- It never enforces on its own: no policy, schedule or AI suggestion requests enforcement.
- It does not manage App Control for Business (WDAC) (`sec.application-control-wdac`, future), macOS or Linux.
- The Windows folder has a few user-writable subfolders that Microsoft's own default rules accept; a program copied
  there by a user would be allowed by the default *Windows folder* rule.
- It does not prove that every program in use was seen: only what ran during the audit period is logged.

See also: [Approved actions](approved-actions.md#application-control-0269),
[Security policies](security-policies.md), [Security invariants §272](security-invariants.md).
