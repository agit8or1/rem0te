# Linux updates: inventory, approval rules and approvals

Release 0.258 (*Keel*) adds three things for Linux devices:

- a per-device **update inventory**;
- **approval rules**, which each customer edits from a template;
- **package approvals** that people request and decide.

This is the server and console half of Linux patch management. **Nothing here
installs, downloads, refreshes, scans or restarts anything on a Linux device.**
Those actions come with the Linux management worker's signed plans in a later
release, and the console shows no button for them until they work.

## Where the inventory comes from

Two sources fill the inventory. The device page always says which one it shows.

| Source | What it reports | Security metadata |
|---|---|---|
| **The Linux management worker** (signed, opt-in) | A signed `rem0te-linux-scan/1` statement: every available update with its installed and available version, architecture, repository and origin, size, security flag, severity, CVEs and advisories, and whether it is a kernel, essential, held or protected package. It also reports holds, the restart requirement and its mechanism, services to restart, automatic updaters, disk and package-database health, and errors. | Whatever the package manager reports (`full`, `partial` or `none`). If it reports none, every update's security is **not known**. |
| **The read-only agent** (the default install) | Its existing update scan (UPDATE_SCAN), every 12 hours: package name, available version and, for apt and zypper, the installed version. | **Never known.** Security and severity are always empty, and the repository and architecture read `unknown`. The agent's apt `-security` pocket hint is not treated as security metadata. |

A read-only agent scan never replaces an inventory the worker signed. The
signed one is authoritative, and it goes stale on its own if the worker stops
reporting. Rows from the read-only agent are labelled **Not managed**: nothing
can approve or install them until the worker reports the device.

### The signed scan statement

The worker signs the statement with its own device key, generated on the device
and never sent to the server, in the same envelope the Windows signed agent
uses (`rem0te-device-signed/1`, `internal/devsig`). It uses its own prefix,
`rem0te-device-linux-scan-v1\n`, so a Linux scan can never be read as a
Windows scan or as an action result, and neither of those as a Linux scan.

The worker posts it to `POST /api/v1/linux-updates/scan` as
`{ endpointId, agentSecret, signed }`. The server then:

1. **Authenticates the device secret.** A wrong secret is refused and
   audited (`LINUX_SCAN_REFUSED`, rate-limited).
2. **Binds the statement to this device.** It must name this device's
   endpoint id and its **enrolment identity**: the §210 digest that signed
   plans and approvals use, not a RustDesk ID.
3. **Verifies the signature under the key pinned for that identity**, never
   under the key the statement names. The first verified statement for an
   identity pins its key, audited as `LINUX_SCAN_KEY_PINNED`. This is trust
   on first use, bound to the authenticated device secret.
4. **Refuses a statement signed with any other key** (`scan_key_changed`).
   This lasts until someone who may edit the device chooses **Forget the
   pinned worker key** on its Patches tab (audited `LINUX_SCAN_KEY_FORGOTTEN`).
   That clears the inventory, and the next signed scan pins its key. Use it
   only after the worker has been reinstalled.
5. **Refuses a stale or replayed statement:** a scan older than the stored
   one, dated in the future, or more than seven days old. The same statement
   sent twice is acknowledged and stored once.
6. **Bounds every field strictly.** Package names match
   `^[A-Za-z0-9][A-Za-z0-9+._:~-]{0,199}$` and versions match
   `^[A-Za-z0-9.+:~_-]{1,128}$`. The statement carries at most 2,000 updates,
   the same package and architecture may appear only once, and advisory links
   must be https. One field outside the contract refuses the whole statement.

The statement's fields are the programme's contract, `rem0te-linux-scan/1`:
`schema`, `endpointId`, `identity`, `scannedAt`, `bootId`, `uptimeSec`, `os`,
`arch`, `kernel`, `virt`, `proxmox`, `pm`, `refresh`, `updates`, `holds`,
`reboot`, `restartServices`, `autoUpdaters`, `health` and `errors`.
**Unknown is `null`, never `false`.**

## Compliance: unknown is never compliant

A Linux device is **compliant** only when every one of these facts is known
and none counts against it. A device that fails one of them for lack of
information is **unknown**, and unknown is not compliant.

| Reason | State |
|---|---|
| No scan received | unknown |
| The last scan failed or reported errors | unknown |
| The last scan is more than 24 hours old | unknown |
| The repositories could not be refreshed, or whether they were is not known | unknown |
| Security metadata is missing or partial, an update's security is not known, or the inventory is the read-only agent's | unknown |
| Whether a restart is needed is not known | unknown |
| A restart is required | not compliant |
| Security updates are available | not compliant |

Ordinary (non-security) updates alone do not make a device non-compliant.

## CVEs, advisories and backports

Each CVE the scan lists against an update is shown as a **possible match**,
never a confirmed one. The advisory names the update's version as the
version in which the distribution fixed it, and that is the version compared.
It is never the upstream version, because distributions backport fixes into
older upstream versions. A CVE on the CISA Known Exploited Vulnerabilities
list is marked **known exploited**, only while the KEV feed is on.

Rem0te's distribution advisory feed (OSV.dev, `docs/vulnerabilities.md`)
might say that the installed build already carries a fix. It is not read
here: §140 and §149 keep that feed's tables to the feed and the third-party
vulnerability view. Letting the update inventory read it, and ask the feed
about the packages it lists, needs the owner's decision
(`pm.linux-cve-osv-candidates`).

## Approval rules

A customer's rules decide when an update is approved without a person. Rules
are **edited from a template, never applied by default**. A customer with no
rules has every update approved by a person.

Set them under **Patching → Linux patching**. The templates are:

| Template | Critical security | Other security | Ordinary |
|---|---|---|---|
| Security first, ordinary updates held a week | 24 hours after first seen | 72 hours | held 7 days |
| A person approves every update | a person | a person | a person |

Each rule can be edited, and each can be left blank so that a person approves
those updates. The rules also hold:

- **How long a person's approval stands:** 1 to 90 days (14 in the
  templates).
- **Who approves:** anyone who may approve for this customer, or **only its
  Business Owners**. This is a customer-specific approval requirement.
- **A person approves every update:** no rule approves anything for this
  customer.
- **Excluded packages:** excluded indefinitely, or until a date. An excluded
  package is never approved. On the date, the rules apply to it again.
- **Repository rules:** updates from a named repository either always need a
  person (`manual`) or are never approved (`exclude`).
- **An emergency policy:** until a date (at most 30 days ahead), security
  updates are approved this many hours (0 to 24) after they are first seen.

**Never approved by a rule**, whatever the rules say, emergency policy
included:

- kernel updates;
- protected (infrastructure) packages;
- essential packages;
- updates whose security is not known.

A customer that requires a person for every update keeps that requirement
under an emergency policy too.

**Package age** counts from when the server first saw this exact available
version on the device, by the server's own clock, never the device's. A new
available version starts its own count.

Saving or removing the rules is audited with the rules before and after
(`LINUX_APPROVAL_RULES_CHANGED`). A save over rules someone else changed in
the meantime is refused (`RULES_CHANGED`).

## Requests and approvals

Every update on a device page or in **Pending Linux approvals** has a decision
in words:

| State | Means |
|---|---|
| **Needs approval** | A person must approve it, and the reason is given: no rules, a kernel update, a protected or essential package, security not known, the customer requires a person, or a repository rule. |
| **Waiting for its rule** | A rule approves it at the time shown. |
| **Approved by rule** | Its rule's delay has passed. |
| **Pending approval** | Someone requested it, and someone else must decide. |
| **Approved** | A person approved this exact version, until the date shown. |
| **Denied** / **Deferred** | A person denied it, or deferred it until a date. Both carry a reason. |
| **Excluded** | Excluded by a package or repository rule. |
| **Held on the device** | The package manager holds or pins it. Rem0te respects that. |
| **Not managed** | It was reported by the read-only agent. |

**Who may do what.** Requesting and approving are separate permissions:

| Action | Who |
|---|---|
| Read | Anyone with View devices on the device. |
| Request an approval | `actions:request` on the device. |
| Approve, deny, defer, revoke, set the rules | Approver reach over the whole customer: a Business Owner, the MSP, or a technician whose whole-customer assignment grants `computers:edit` and `actions:request`. If the customer's rules say so, its Business Owners only. |

An API key does none of these.

- **No one approves their own request.** An approval answers a request made
  by someone else. The API refuses it (`self_approval`), and a database check
  refuses an approval whose decider is its requester.
- **An approval binds the exact version and repository.** It never covers a
  later version. When the device reports a new version, the update shows the
  version the old approval named and needs a new approval. A request or
  decision that names any version other than the one the device now reports
  is refused (`version_changed`).
- **Kernel updates are approved separately.** A kernel package is approved
  only as a kernel approval, with kernel packages alone.
- **Bulk.** Up to 200 updates, on one customer's devices, in one call. Each
  update is checked on its own and refused ones are listed with why. A device
  you cannot see refuses the whole call.
- **Deny and defer** need a reason. A deferral ends in the future, at most 90
  days ahead. When it ends, the rules or a person decide the update again.
- **Expiry and revocation.** An approval expires after the rules' validity
  (14 days without rules). An approver may revoke an approval, a denial, a
  deferral or a request, with a reason.

Each request, approval, denial, deferral and revocation is audited in the
transaction that makes it:

- `LINUX_UPDATE_APPROVAL_REQUESTED`
- `LINUX_UPDATE_APPROVED`
- `LINUX_UPDATE_DENIED`
- `LINUX_UPDATE_DEFERRED`
- `LINUX_UPDATE_APPROVAL_REVOKED`

Each row records the version, the repository, the reason and, for an
approval, who requested it.

**What an approval does in this release:** it records the decision. Installing
an approved version needs the worker's signed install plan (a later release).
That plan is bound to the exact transaction, and the approval signer still
signs it.

## Routes

| Route | Access |
|---|---|
| `GET /endpoints/:id/linux-updates` | View devices on the device |
| `POST /endpoints/:id/linux-updates/forget-key` | `computers:edit` on the device |
| `GET /linux-updates/pending?businessId=` | View devices; the devices you see |
| `GET /linux-updates/rule-templates` | signed in |
| `GET /linux-updates/rules?businessId=` | the customer in scope |
| `PUT /linux-updates/rules` | approver reach |
| `POST /linux-updates/decisions` | request: `actions:request`; the rest: approver reach |
| `POST /linux-updates/revoke` | approver reach |
| `POST /linux-updates/scan` | the device secret, and a statement signed by the pinned key |

## Known limits

- **No real Linux machine has sent a signed scan.** The worker that signs one
  ships in its own release. Testing is automated: a unit suite, and an
  end-to-end suite on a scratch database with statements signed by a test
  key. Readiness is none (`pm.linux-scan-real-machine`).
- **Trust on first use.** The first statement for an enrolment identity pins
  its key. Anyone who held the device secret before the worker first
  reported could pin their own key; the device secret is what authenticates
  that first statement (`docs/staged-patching.md`, "Signed results", has
  the same window for Windows).
- **Who may approve** (0.258.1, `pm.linux-approver-capability`): approving,
  denying, deferring, revoking and editing the rules is its own permission,
  *Approve Linux updates* (`patching:approve`), apart from requesting
  (`actions:request`) and from `computers:edit`. A Business Owner and the MSP
  hold it. A Business User holds it only when granted. No technician preset
  produces it, and a technician needs it on an assignment covering the whole
  customer. A customer's rules can still narrow approving to its Business
  Owners only. Nobody approves their own request.
- **Pending approvals are not in the header's pending-approvals indicator**
  (`pm.linux-pending-indicator`).
