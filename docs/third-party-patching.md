# Third-party application patching

From 0.264, Rem0te keeps the applications of its [curated catalog](software-catalog-format.md)
up to date on Windows devices: Google Chrome, Mozilla Firefox, Adobe Acrobat Reader (64-bit),
Zoom Workplace, Notepad++, VLC, Visual Studio Code, PuTTY, WinSCP, LibreOffice, KeePassXC and
Citrix Workspace. It is **Windows only**, it covers those **twelve applications** and nothing
else, and **no third-party application has been updated on a real Windows computer through it**:
every test so far runs the agent's own code against a simulated Windows (stub winget, stub
Authenticode check). Its roadmap item is `pm.third-party-patching`; the security rules are
[§267](security-invariants.md).

It is not a second deployment system. An update is the curated install path that already
exists ([software deployment](software-deployment.md)), asked for at one exact version.

## What you see

**Patching → Third-party updates** (one customer at a time) and the **Third-party
applications** card on each Windows device's **Patches** tab. For every curated application
installed on a device:

| State | Means |
|---|---|
| **Update available** | The device's inventory lists an older version than the newest one the server's copy of the winget index names. |
| **Current** | The inventory lists that version or a newer one. |
| **Unknown** | It cannot be decided, and the reason is shown. Unknown is never counted as current, and an unknown device is never updated. |

An application is **Unknown** when:

- the device has not reported a software inventory, or its inventory is more than 14 days old;
- the application's detection rule reads an uninstall key and the device's agent does not report keys;
- the inventory lists the application without a version that can be compared;
- the server's winget index has not been read, does not name the package, or was last read more
  than 7 days ago;
- the newest version has characters the agent refuses;
- the rule compares the version the installer registers, which the index does not carry (no
  shipped entry does this today).

The newest version comes from the winget community index the server already reads (refreshed
daily; **Automation → Software catalog**). "Available since" is when **this server** first saw
that version as the newest, not the vendor's release date, which nothing here knows.

Where the third-party application vulnerability feed is on and you may read it (Security →
Vulnerabilities), each application shows its **possible** CVE matches. They are possible
matches, labelled so, never counted as confirmed or exposed.

## Turning it on

Third-party patching is **off for every customer** until someone turns it on. The setting is
per customer:

- **On or off.** Off: nothing is updated, by a person or automatically; detection is still shown.
- **Each application's rule**:
  - *A person requests each update* (manual);
  - *Request automatically in the window* after N days (0 to 60) from when the version was first
    seen;
  - *Excluded*: never updated by third-party patching.
- **Applications not listed** take the default: included (manual) or excluded. A default of
  *excluded* with a few applications set to manual or automatic is an include list.
- **Extra days per patch policy ring** (0 to 14): a device in ring 2 of an active patch policy
  waits N + 2 × this many days.
- **A maintenance window** (the same weekly or monthly windows patch policies use). Automatic
  requests need one; a person may also schedule an update for its next opening.

Changing it needs **Approve updates** (`patching:approve`) and the right to change the
customer's software catalog (its Business Owner in person, or a Platform Admin), because an
update moves the customer's catalog entry to the new version. It asks you to confirm it is you
when *software.catalog* is set to ask, is revision-checked (two people editing at once cannot
overwrite each other) and is audited with what it was before and after
(`THIRD_PARTY_SETTINGS_CHANGED`).

## Updating

**Update** on a device (or **Update selected** for several devices of a customer, at most 25,
one plan each) asks for the version the page showed. The request is refused, before anything
is written, when third-party patching is off for the customer, the application is excluded or
deferred, the device is current or unknown, or the index's newest has moved since the page was
read (`LATEST_CHANGED`: reload and check again). Then it is exactly the curated install:

1. The server reads that version's installer manifest from winget-pkgs and pins the installer's
   SHA-256 for the device's architecture.
2. The customer's catalog entry for the package is created or moved to that version (audited
   `via third_party`).
3. A `windows.software.install@1` plan is requested for the one device, high risk, and goes to
   the approval signer. In signed mode it waits for two approvers; in direct mode it is signed at
   once after a fresh sign-in, as any direct request.
4. The device hashes what winget downloads, refuses a mismatch, and refuses the installer unless
   its Authenticode signature is valid and signed by the catalog's publisher.

**It counts as done only when an inventory collected after the agent's result shows the new
version.** Until then the update says *Awaiting inventory*; a later inventory that still shows
the old version says *Not verified*. An installer that exits 0 and changes nothing is not
success: the agent's own detection fails it, and the inventory would not show it either.

A person may defer one application for the whole customer or one device, for 1 to 90 days,
with a reason. While a deferral lasts, nothing is requested automatically and a person's request
is refused; ending it early is audited (`THIRD_PARTY_UPDATE_DEFERRED`, `THIRD_PARTY_DEFERRAL_ENDED`).

## Automatic requests

For an application set to *automatic*, the server's sweep (`THIRD_PARTY_SWEEP`, every five
minutes) asks for an update on a device when **all** of these hold:

- the customer's maintenance window is open, with at least an hour left (the plan's window is
  whole hours inside it, at most eight);
- no blackout holds the customer;
- the customer is **not** in direct mode on the approval signer. In direct mode the signer signs
  at admission with no person, so automatic requests are never made there, except under a
  third-party update policy (below): request each update by hand;
- whoever last saved the setting can still change the customer's software catalog (the request
  is made on their behalf, with their present reach);
- the device is online, its agent is 0.255 or later (the publisher check), and its inventory says
  *Update available*;
- the version has been the newest for the application's N days (plus the ring days);
- the application is not deferred for it;
- no plan of any kind exists for that version on that device. A failed automatic update is not
  tried again automatically: it waits for a person.

"Automatic" means **requested** automatically. Every plan still waits for its approvers on the
approval signer, exactly like one a person asked for; nothing in Rem0te approves a plan. Each
attempt is claimed first, so two sweeps never ask twice; at most three attempts a version, an
hour apart. The customer's page says why nothing is being requested when something holds it.

`THIRD_PARTY_SWEEP=off` stops the sweep; `THIRD_PARTY_SWEEP_SECONDS` changes its interval (test
stacks only).

## Approved once on the approval signer (0.317)

A **third-party update policy** lets two people approve a customer's automatic updates once on
the approval signer's page, as a Windows patch policy. The signer then signs each update inside it.

- **Contents**: the applications set to automatic with their days, the Windows devices with a
  signed agent by patch policy ring (enrolled identity), the ring days, the window, an expiry of
  30 to 90 days. A Business Owner (in person) or Platform Admin with Approve updates proposes it on
  *Patching → Third-party updates*; a new revision revokes the previous one. Audited.
- **Versions and hashes** come only from the **curated version feed** the release owner signs into
  the update repository ([update-signing.md](update-signing.md)). The signer verifies it from its
  own pinned root ([approved-actions.md](approved-actions.md)) and refuses expired, rolled-back or
  altered metadata and a lower sequence or older version.
- **The signer signs** only the feed's version, hash, rule and manifest, for an application in
  the policy, inside the window and ring order once its days have passed, for the policy's
  approved devices. Anything else, or no usable feed, falls back to an ordinary plan that waits
  for approvers.
- **Direct mode**: active at once, as a Windows patch policy; refusals do not fall back.
- **The device** refuses an update older than the version it has (*older than installed*,
  reported refused). A person's own requests are not held to this.

## What is not proven

- No third-party application has been updated on a real Windows computer through this. The
  curated entries are all *untested* ([software-catalog-format.md](software-catalog-format.md)),
  and the Authenticode check has not run on Windows.
- That each application's inventoried DisplayVersion equals its winget package version is a
  reading of the manifests, not a device observation.
- The policy approved once on the signer, the curated version feed, the signer's TUF check and
  the agent's *older than installed* refusal have run only in simulation: a synthetic update
  repository from `rem0te-release`, the signer and the agent's executor with a stub winget. No
  release owner has published a real feed, and no signer in production has pinned a root.
- Twelve applications. Others can be deployed from the winget catalog (software deployment) but
  are not tracked here.
