# Software deployment

From 0.34 rem0te can install and uninstall software on Windows devices, from a **software catalog** of
allowlisted [winget](https://learn.microsoft.com/windows/package-manager/) packages. Each catalog entry pins one
package id, one exact version and one installer SHA-256. Installing or uninstalling it is a signed
[approved action](approved-actions.md) that two people approve with a passkey on the approval signer, or, in
[direct mode](approved-actions.md) (0.40), that the signer signs as soon as it is asked. Each device downloads
the installer itself with winget, hashes it, and installs only if the hash is the pinned one.

**Linux (0.309.2).** There is no winget on Linux. On a Linux computer with the management worker, Install software
opens the Linux updates (`linux.packages.install`, [linux-updates.md](linux-updates.md)): upgrades of installed
packages only, never a new package or a removal.

From 0.41 you don't have to build the catalog by hand: [search the winget catalog](#searching-the-winget-catalog-041)
and click **Install**, and [uninstall anything](#uninstalling-any-installed-program-041) the device lists in
Programs and Features. From 0.43 the whole index is a [table you pick from](#building-a-catalog-by-selection-043): tick packages and
add them to the global catalog or a customer's in one go.

Nothing is uploaded to the portal. It never holds an installer, so it can't hand a device one.

> **Not run on real Windows.** Everything on this page is fixture-tested. The agent's real decision code runs
> against a stub winget, a simulated uninstall registry and simulated file versions. winget itself, App Installer
> under the SYSTEM account, the Windows registry and file-version calls, and (0.41) msiexec and the uninstallers
> programs register — including (0.42) Inno Setup's `/VERYSILENT`, NSIS's `/S`, Chromium's `--force-uninstall`
> and the NSIS header read — have **not** run on a Windows device under test. Treat it as unproven on Windows until the paired lab in
> [Approved actions](approved-actions.md#what-has-been-proven-and-what-hasnt) is done.

## What is in the catalog

**Automation → Software catalog** lists the entries you can use:

- **global** entries, which a Platform Admin maintains for every customer;
- entries of **your customer**, which its Business Owner maintains. Another customer's entries are never shown;
  asking for one by id answers 404.

Each entry has:

| Field | What it is | Checked |
|---|---|---|
| Package id | The winget id, e.g. `7zip.7zip`, `Notepad++.Notepad++` | Dot-separated segments of letters, digits, `+`, `_` and `-`, at most 128 characters. It can't start with `-`, so winget can never read it as an option. No spaces, quotes, slashes or shell characters |
| Version | One exact version, e.g. `24.08` | Letters, digits, `.`, `+`, `_` and `-`, not starting with `-` |
| Installer SHA-256 | The hash of the one installer a device may run | 64 lower-case hex characters |
| Where the hash came from | **winget-pkgs**, read from the package's manifest; or **pasted** by whoever added the entry | The approval page shows which |
| Scope | Always **machine**: installed for every user of the device | Per-user installs are not offered |
| Detection rule | How a device tells whether the package is there, and at what version | One of three closed forms (below) |

### Pinning the hash from winget-pkgs

**Read the manifest** fetches the package's installer manifest from the public
[winget-pkgs](https://github.com/microsoft/winget-pkgs) repository at
`raw.githubusercontent.com/microsoft/winget-pkgs/master/manifests/<letter>/<Publisher>/<Package>/<version>/<id>.installer.yaml`.
It is one GET, sent with no credentials or cookies. It follows no redirects, times out after 10 seconds, reads at
most 256 KB, and builds the URL only from a package id and version that passed the charset check. The page lists
the manifest's installers by architecture, scope and type. **Pin this installer** records:

- the installer's SHA-256;
- the manifest's URL and its own SHA-256, so the entry says exactly which manifest the hash came from;
- the installer URL and architecture, for reference.

When a manifest has more than one machine-scope installer for the architecture with different hashes, the server
refuses with `AMBIGUOUS_INSTALLER` and lists them; choose one by its hash. A package with only per-user installers is
`NO_MACHINE_INSTALLER`. A manifest that names a different package or version is `MANIFEST_MISMATCH`, and is never
used.

**Pasting a hash** is for a package whose manifest you checked yourself, or one winget-pkgs can't be reached for. The
entry, the audit log and the approval page all say *typed in by the catalog's editor*.

The manifest read is a record of what winget-pkgs said. It is not what makes an install safe. The device's own
check, below, does that.

### Detection rules

A detection rule is data, not a script. There are exactly three forms:

| Kind | Fields | What the device reads |
|---|---|---|
| **Display name** | name, match `exact` or `prefix` (case-insensitive), compare `gte` or `eq`, version | The Programs and Features entries in both registry views. When several match, the highest `DisplayVersion` decides |
| **Uninstall key** | key (one subkey name, no backslash), compare, version | Whether `HKLM\…\Uninstall\<key>` exists in either view, and its `DisplayVersion` |
| **File version** | base `ProgramFiles` or `ProgramFilesX86`, a file under it (plain segments, ending `.exe` or `.dll`, no `..`, no drive), compare, version | The file's version resource. Nothing is run |

A rule gives one of three states. **Installed** means found, and the version meets the rule. **Outdated** means found,
at a version the rule doesn't accept. **Absent** means not found. Versions are compared segment by segment, split on
`.`, `-`, `+` and `_`. Numbers compare as numbers, anything else as case-insensitive text, and a missing segment is
`0`. The portal and the agent compare the same way, and `unit-software.mjs` and the Go tests share the cases.

### Who can change the catalog

| Change | Who | Also needs |
|---|---|---|
| A customer's entries: add, change, archive | That customer's **Business Owner**, signed in as themselves (not through a technician assignment), or a **Platform Admin** | A **fresh sign-in** (step-up) |
| Global entries | A **Platform Admin** | A fresh sign-in |
| Read the catalog | Anyone with **View devices** in the customer | — |

Technicians, including L3, read the catalog and deploy from it, but never change it. Which software a customer runs
is the customer's own decision.

Each change is audited:

- **`SOFTWARE_CATALOG_CREATED`** records the pinned hash, where it came from, and the manifest digest.
- **`SOFTWARE_CATALOG_UPDATED`** records the version, hash, source and rule before and after.
- **`SOFTWARE_CATALOG_ARCHIVED`** records the reason.

A change names the revision it was made against, and a stale one is refused with `ENTRY_CHANGED`. The package id,
scope and customer of an entry never change. To change them, archive the entry and add a new one.

## Installing or uninstalling

### On one device

On the device's **Software** tab, **Managed software** lists the catalog entries with what the device is known to
have (see [Compliance](#version-compliance)), the last plan, and **Install** / **Uninstall**. Either one makes a
one-device deployment and requests it at once.

- The dialog shows the action's warnings, the reason you give, and an approval window of 1 to 24 hours (8 by default).
- The plan is **high impact**, so **two different approvers** must approve it on the signer, whatever the device.
  In direct mode it is signed when you ask (after a fresh sign-in) and the dialog says so instead.
- The **Approve** link opens the signer's page. There is no approve button in the portal.

When a button is missing, the tab says why:

| Shown | Why |
|---|---|
| *not available on macOS / Linux* | Those agents only report |
| *does not report support for this action* | The agent is older than 0.34. Update it |
| *legacy agent* | The device is on the standard channel. See [Patching setup](patching-setup.md) |
| *managed by Configuration Manager* | Its patch posture shows ConfigMgr, which also manages applications |
| *managed by intune* (after a plan was refused) | The agent found the Intune Management Extension service and refused with `managed_elsewhere` |
| *offline* | A plan is delivered only while the device checks in |
| *the approval signer is not set up* | Nothing can be approved on this server |
| *higher-risk requests* | Your access doesn't include high-risk actions. An L2 technician is refused; L3, a Business Owner or a Business User with **Request actions** can ask |
| *already awaiting approval / an uncertain outcome* | One software plan at a time per device. Reconcile an uncertain one first |
| warning: *winget not available last time* | The last software plan here answered `winget_unavailable`. It can be requested again, but will not run until App Installer is provisioned |

### On many devices: a canary, then rings

From a catalog entry, **Deploy to devices** makes a deployment. It works like [staged patching](staged-patching.md):

- **Ring 0 is the canary, exactly one device.** Up to four more rings follow, each of at most 25 devices, all in
  one customer.
- Making the deployment requests nothing. Each ring is requested separately, becomes **one signed plan** naming its
  devices, and is approved on the signer by two approvers.
- Every device is checked as if requested alone (scope, customer, access, readiness, not managed elsewhere). A
  ring including one that can't take it is refused, naming the device.
- **The canary is judged by its own detection rule.** "winget said it worked" isn't enough: the agent must find the
  package afterwards (`effective`). A canary that already had it proves nothing (`canary_proved_nothing`), so choose
  another.
- More failed devices in a ring than the **failure threshold** (0 by default) **pause** the deployment. A person
  resumes it, and the failed ring is retried; it is never promoted past.
- After a ring passes it **soaks** (24 hours by default, 0 to 168) before the next may be requested.
- An unreconciled uncertain device holds the gate.
- **The catalog entry is frozen into the deployment.** If the entry is changed or archived afterwards, no further ring
  can be requested (`ENTRY_CHANGED`, `ENTRY_ARCHIVED`). Make a new deployment from the current entry.

There is no way to install from the device's Actions tab or by `POST /endpoints/:id/actions`. That route answers
`ACTION_NOT_DIRECT`.

### Archiving an entry revokes it

From 0.36, **Archive** first revokes the entry on the approval signer, for good (by entry id, write-once; nothing
un-revokes it). The signer then refuses any install from it that isn't signed yet (`software_revoked`), and its signed
revocation statement names the entry, so a 0.36 signed agent refuses an install from it that was signed **before** the
archive and is still inside its window (`revoked`, final, before anything runs). An install not yet delivered is
canceled by the portal with the reason *revoked*. **Uninstalls are not refused**: removing a withdrawn package is
usually why it was archived.

If a signer is configured and doesn't confirm the revocation, nothing is archived (`APPROVAL_SIGNER_REFUSED`): archiving
in the portal alone would leave delivered plans runnable. Every software plan now names its entry
(`display.software.entryId`); the signer refuses one that doesn't (`software_entry_missing`), and so does the agent.

The statement, its freshness rule (a plan runs only with a statement at least as new as its signature; otherwise it
waits, `revocations_stale`) and why it fails closed are in
[Script library → Revocation](script-library.md#revocation). It takes effect only on devices running a 0.36 signed
agent build published with the owner's keys.

**Entries archived before 0.36 were never revoked on the signer.** Revoke them there once after upgrading:

```bash
$S software list                                     # revoked entries on the signer
$S software revoke --entry <entry id> --reason "why"  # one-way
```

(`$S` as in [Script library → Revocation](script-library.md#revocation).)

### At a time, or on a schedule (0.58)

Installing or uninstalling an entry on one device, and requesting a deployment's ring, take **Schedule**: a date
and time in a named zone, up to 14 days ahead, as the signed plan's `notBefore`. To keep a package installed on a
schedule (every few hours, daily, weekly or monthly), choose **On a schedule…** on the entry and make an
[automation schedule](automation.md). It is approved once on the signer for that entry's revision. Archiving the
entry, which revokes it on the signer, stops every later run, and changing the entry needs a new revision of the
schedule.

## Searching the winget catalog (0.41)

The server keeps a read-only copy of the winget community source's own package index, the file winget itself
downloads: `https://cdn.winget.microsoft.com/cache/source2.msix`, an MSIX (a zip) of about 4 MB whose
`Public/index.db` is a SQLite database with one row per package and its latest version.

- It is read **at most once a day** (a failed read is retried after an hour), by one bounded GET of that fixed URL:
  no credentials or cookies, **no redirects followed**, 60 seconds, at most 32 MB downloaded and 128 MB unpacked,
  the database's CRC checked. The database is written to a private temporary directory, read with the `sqlite3`
  tool (read-only, two fixed queries, an argument array) and deleted. The server needs `sqlite3` installed
  (`apt install sqlite3`); without it the read fails and says so.
- The rows replace the stored copy in one transaction, so a failed read leaves the previous copy searchable, with
  the reason on the catalog page. Package ids that could not be a plan's `packageId` are skipped and counted; a
  version the agent would refuse is listed but **not installable from here**.
- Nothing in the index is installed or trusted. It is only what you search.
- A Platform Admin can read it now with **Read the index now** on Automation → Software catalog (refused within an
  hour of the last read, `INDEX_FRESH`, and audited). `WINGET_INDEX_SWEEP=off` stops the daily read in that
  process; the test suites set it, so a test stack never fetches the public index.

Search is on the device's Software tab (**Managed software**) and on Automation → Software catalog. It needs
View devices, and takes letters, digits, spaces and `. + _ -`.

Both places show where the index stands (0.42): when it was last read, how many packages, the last error, and when
the sweep will next read it — with **Read the index now** right there for a Platform Admin. An index that has never
been read says *the winget catalog is empty on this server*, and a search against it says the index is empty rather
than that nothing matched. (In production the index first filled with 0.41.1; 0.41.0 refused the real file, and the
page said nothing useful.)

Results are ranked (0.42): an exact name, moniker or id first; then a name that **starts with the query as a whole
word** (*Notepad++* for `notepad`); then the query as a whole word anywhere in the name (*Windows Notepad*); then a
name that merely starts with it (*Notepad2*); then an id segment or moniker; then any substring. Ties go to the
shorter name, then the id. 0.41 put Notepad2, NotepadsApp and Notepad3 ahead of Notepad++ for `notepad`.

### One click: Install

**Install** on a search result does, in one request:

1. **Reads the version's installer manifest** from winget-pkgs, as [Pinning](#pinning-the-hash-from-winget-pkgs) does.
2. **Chooses the installer winget would choose** for `--scope machine` on this device's architecture (from its
   inventory; x64 when unknown): the best architecture that has one (x64, then neutral, then x86; arm64 devices
   also take x64), an explicit machine scope over an unstated one, en-US over another locale, and then **the first in
   the manifest**, which is what winget picks when two are equally good. Per-user, portable and Store installers are
   never chosen (`NO_MACHINE_INSTALLER`). If winget on the device picks a different one anyway, its hash is not the
   pinned one and the agent refuses before installing (`hash_mismatch`).
3. **Derives the detection rule** from what the manifest says the installer registers: its `ProductCode` (from
   `AppsAndFeaturesEntries`, the installer, or the manifest root) as an uninstall-key rule at the entry's
   `DisplayVersion` or the package version; for an MSI product code with no `DisplayVersion`, presence alone (an MSI's
   product code changes with its version). With no product code, an exact display-name rule. With neither, it is
   refused (`NO_DETECTION`): add it by hand with a rule you write.
4. **Uses or makes the catalog entry.** An entry already pinned to exactly that version and installer (global or the
   customer's own) is used as it is. Otherwise the customer's own entry is created, or moved to that version, with
   the hash source **winget-pkgs**. That is a catalog change: only the customer's Business Owner or a Platform Admin,
   with a fresh sign-in, audited as `SOFTWARE_CATALOG_CREATED` / `_UPDATED` with `via: one_click`. A technician can
   one-click a package the catalog already has, not add one. The customer's entry for the **same version** is never
   repinned to another installer (another architecture, or over a pasted hash): `ENTRY_PINS_ANOTHER_INSTALLER`.
5. **Requests the install** exactly as **Install** on the entry does: a one-device deployment, high risk, approved
   on the signer (or signed at once in direct mode, after a fresh sign-in).

The agent's side is unchanged: it downloads with winget, hashes the installer itself and refuses a mismatch.

**Add to catalog** on Automation → Software catalog does steps 1 to 4 for the x64 installer, without installing.

## Building a catalog by selection (0.43)

Automation → Software catalog lists **the whole winget index as a table**, filled as soon as the page opens. You no
longer have to guess a name to search for.

- **Columns:** name, publisher, package id, latest version, and **In catalog**. *In catalog* says which catalog
  already holds the package and the version pinned there: *in global catalog · 24.09*, or *in Acme catalog · 24.08*.
  It covers the global catalog and the catalog you are building. Another customer's entries are never shown.
- **50 a page**, with Previous / Next, the page number and the total count.
- **Filter** narrows the table as you type, with the same ranking as search (best match first). Click **Name** to
  sort by name instead, A–Z or Z–A. A query matching more than 2,000 packages is listed by name rather than ranked,
  and the page says so.
- **A–Z** shows only names starting with that letter. **#** shows names starting with anything else, such as *7-Zip*.
- **Publisher:** click a publisher in a row to show only that publisher's packages. The index stores publishers in
  normalised form: lower case, letters and digits only.

**Catalog to build** picks the target:

- A Platform Admin chooses **Global catalog** or any customer.
- A Business Owner always builds their own customer's catalog.
- Anyone else who can view devices sees the table and its marks, but has no checkboxes.

**Tick rows, then choose Add N selected to *target***. That sends one request (`POST software/winget/catalog/bulk`)
of at most **25 packages**. It needs one fresh sign-in, and is limited to three a minute, because each package means
one manifest read from raw.githubusercontent.com. Each package goes through the same path as *Add to catalog*: its
manifest is read, the machine-wide x64 installer is chosen, a detection rule is derived, and the entry is written. Each
entry added is audited as `SOFTWARE_CATALOG_CREATED` with `via: bulk`.

![Automation → Software catalog: the winget table with three packages ticked and Add 3 selected to the global catalog](screenshots/guide/winget-browse.png)

1. **Catalog to build** — *Global catalog* or a customer (a Business Owner always builds their own).
2. **Filter** — name, publisher or package id, best match first.
3. **A–Z** — only names starting with that letter; **#** for the rest.
4. **A ticked row** — the header box ticks the whole page.
5. **Add N selected** — one request for up to 25 packages, after confirming it is you. (*Remove N* sits beside it
   when ticked rows are already in the catalog.)

The documentation server holds a small sample of the index, so its table is short; a real one lists every package
winget's community source does, about 16,000.

The answer lists each package, and the table shows the result on its row:

- **added** at the pinned version.
- **already in the global / customer catalog**, at its version. For a customer, an entry in the global catalog
  already applies, so no customer copy is made. No manifest is read for these.
- **refused**, with the same code a single add gives: `NO_DETECTION`, `NO_MACHINE_INSTALLER`,
  `VERSION_NOT_INSTALLABLE`, `MANIFEST_NOT_FOUND`, `PACKAGE_NOT_IN_INDEX`…, and the reason. A refused package changes
  nothing. Add it by hand with the form if you can supply a detection rule.

**Remove N from *target*** archives the target catalog's entries for the ticked rows, one at a time, through the
ordinary archive route. It asks for one reason. With an approval signer configured, each entry is revoked there
first, as [Archiving](#archiving-an-entry-revokes-it) describes. The archive route allows ten a minute, so remove at
most ten at a time.

The rules are the existing catalog rules:

- the global catalog is the Platform Admin's;
- a customer's catalog is its own Business Owner's (not a technician's) or a Platform Admin's;
- naming another customer's catalog, to add to it or to mark the table with it, is `404`, as if the customer did not
  exist.

If the index has never been read, or was last read more than two days ago, the banner above the table says so. An
empty table always says why: the index is empty, or nothing matches the filter.

On a device's **Software tab** (0.43), *Managed software* now lists the device's catalog first: the customer's
entries and the global ones, each marked *this customer* or *global*. Each has **Install** (and **Uninstall**), with a
filter once there are more than eight. The winget search is below the list, for anything not yet in the catalog.

## Uninstalling any installed program (0.41)

The **Installed software** list on a device's Software tab (what Programs and Features shows) has **Uninstall** on
each program that can be removed without someone at the device:

- A program a **catalog entry describes** (its detection rule names the program's display name or uninstall key) is
  uninstalled through that entry: `windows.software.uninstall@1`, winget.
- Anything else is removed with **`windows.software.remove@1`**. The plan names three things and never a command: the
  uninstall key's name, its registry view (`64` or `32`) and the DisplayName the inventory showed. On the device
  the agent reads that key itself, after the signed pause and before it journals *executing*, and decides:

| What the key says | What runs |
|---|---|
| It is gone | Nothing: `no_change` |
| Its DisplayName is not the one in the plan | Nothing: refused, `program_changed` (the key now names another program) |
| A Windows Installer product (`{GUID}` key, `WindowsInstaller = 1`) | `System32\msiexec.exe /x {GUID} /qn /norestart` |
| A `QuietUninstallString` | That program with the arguments the installer registered, as one process with no shell. It must be an absolute path to an `.exe`, with no environment variables or shell characters, and not an interpreter or system tool (`cmd`, PowerShell, `mshta`, `rundll32`, `msiexec` other than `/x` of this key's own product…): otherwise refused, `uninstall_command_refused` |
| Only an interactive `UninstallString`, of a form the agent recognises (0.42) | The silent form that installer type defines, decided on the device from the key's own `UninstallString`, which goes through the same checks as a `QuietUninstallString` first. **msiexec `/I` or `/X` of this key's own product code** → the MSI row above. **Inno Setup** (a key ending `_is1`, `unins###.exe`, no arguments registered) → `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART`. **NSIS** (an uninstaller named `*unins*` or Mozilla's `uninstall\helper.exe`, at most `/allusers` or `/currentuser` registered, **and** whose file carries the NSIS header — the agent reads the first megabyte) → `/S`. **Chromium** (`…\Installer\setup.exe --uninstall … --system-level`) → the same arguments plus `--force-uninstall` |
| Any other interactive `UninstallString` | Nothing: refused, `no_silent_uninstall`. It would wait for someone to click. That includes Microsoft 365 / Office Click-to-Run (remove it in Settings → Apps or with Microsoft's tool) and driver packages (`Windows Driver Package - …`, keys of 40 hex characters; use Device Manager) |
| An uninstaller (any row but msiexec) whose file, or any folder above it up to the drive root, is owned by or writable by anyone but SYSTEM, Administrators or TrustedInstaller (0.184) | Nothing: refused, `uninstaller_not_protected`. A standard user could have replaced it, and it would run as SYSTEM. Typical: a program installed under `C:\` outside Program Files, or in a user profile. Remove it at the computer. Checked in the precheck and again just before it runs; anything whose permissions cannot be read counts as exposed. **Not yet run on real Windows** |
| **RustDesk** or **Rem0te** (0.42) | Nothing, whatever the key registers: refused, `protected_program`. Removing RustDesk is how a device is cut off from remote help. The portal refuses first (`PROTECTED_PROGRAM`) and never offers it |

  The result is **succeeded only if the key is gone afterwards** (an NSIS uninstaller returns at once, so the agent
  waits up to two minutes for the key to go). msiexec's 3010 / 1641 is `restart_required`; the device is not
  restarted. A key that stays is `not_effective`, a non-zero exit with the key still there `uninstall_failed`, and an
  uninstaller still running after 30 minutes is stopped and reported `uncertain` (`timeout`).
- It is **high impact**, one device per plan, never from the Actions tab (`ACTION_NOT_DIRECT`) and never offered to
  ClientSt0r. Two approvers, or direct mode, as for any software plan. Devices whose applications ConfigMgr or Intune
  manage refuse it (`managed_elsewhere`).
- What the program's own uninstaller does is the program's. rem0te did not write it and cannot vouch for it; the
  dialog says so. It may remove settings and data for every user.

The inventory reports each program's key, view, and whether it registers a silent uninstall or is an MSI from agents
built from 0.41. Until a device sends its next full inventory (about every six hours), programs show *cannot
uninstall from here* with the reason. The console only offers; the device reads the key again and decides.

From 0.42 the inventory collector also reports the **removal kind** it recognises for each key — `msi`, `quiet`,
`inno`, `nsis`, `chromium`, or `office`, `driver`, `none` when there is no silent form — by the same rules as the
agent. Both are tested against one fixture of real-world keys (`tools/windows-installer/internal/action/testdata/removal-kinds.json`),
so **Uninstall** appears exactly where the device would act. The kind is a hint: the device reads the key again
and decides itself.

When the inventory predates that — no keys at all (an agent before 0.41) or keys without kinds (the 0.41 collector) —
the list shows **one banner with Refresh inventory** instead of the same reason on every row. The collector arrives
with the agent install, so if a refresh does not change the banner, update the agent on that device.

## Curated applications (0.255)

**Automation → Software catalog** and each device's **Software** tab list the **curated applications**: twelve
named business applications (Chrome, Firefox, Adobe Acrobat Reader, Zoom Workplace, Notepad++, VLC, Visual Studio
Code, PuTTY, WinSCP, LibreOffice, KeePassXC, Citrix Workspace), each with:

- its winget id and where it was checked;
- the **Authenticode publisher** its installer must be signed by;
- how a device detects it, and at which version;
- how it is uninstalled (the winget uninstall above);
- whether the vendor lets it **go back** to an older version, or *no vendor rollback* and why;
- its **validation state**, in words. Every entry is **Untested**: none has been installed on a real device, so
  none is advertised as supported.

The list is a reviewed data file in the repository; its schema, and how to add an entry, are in
[Curated application catalog format](software-catalog-format.md).

**Install** on a device's Software tab is the [one-click install](#one-click-install) and nothing else: the server
reads the package's manifest, pins the installer's SHA-256, makes or reuses this customer's catalog entry (with the
curated detection rule and name; audited `via: curated`) and requests `windows.software.install@1` for that device,
approved like any other. The request names a catalog id, never a package id or URL. A device whose agent is older
than 0.255 has no publisher check, so a curated install there is refused (`AGENT_TOO_OLD_FOR_PUBLISHER_CHECK`). For an entry whose vendor and
winget keep older versions, **Install an older version…** names one; installing an older version over a newer one
is reported as already installed, so uninstall the newer one first (two requests, each approved). Like any one-click
install of another version, it moves this customer's catalog entry for the package to that version. An entry with no
vendor rollback refuses an older version (`NO_VENDOR_ROLLBACK`).

**The publisher is checked on the device.** The agent holds the curated list's signer names compiled in, so the
expected signer arrives in the signed agent release and the plan's five parameters are unchanged. For a package the
list names, after the hash and manifest checks (step 5 below) and before winget's settings or install are touched,
the agent checks the downloaded installer's Authenticode signature: it must be valid (WinVerifyTrust: unmodified,
chaining to a trusted root, not revoked, the whole chain checked) and signed by one of the entry's names, compared
exactly. Anything else is refused and nothing runs. This applies to that package however it was requested,
including from the winget search or a catalog entry made before 0.255. A package the list does not name is
installed as before, hash-pinned only.

> **Not run on Windows.** The Authenticode check is Windows code (`software_signature_windows.go`) that has been
> compiled and vetted for Windows but never run there; the decision is tested on Linux against a simulated check.
> Each entry's detection rule is a reading of its manifest, not a device observation. Real-device validation of
> each entry is a roadmap item of its own.

## What the device does

The plan carries exactly five parameters: `packageId`, `version`, `installerSha256`, `scope` (`machine`) and
`detection`. The agent ([`internal/action/software.go`](../tools/windows-installer/internal/action/software.go))
verifies the signed plan as for every action: signature, approvals, targets, window, signed pause and journal. It then
checks every parameter against the same charsets again, before using any of them:

1. **Is something else managing applications?** The ConfigMgr client (`CcmExec`) or the Intune Management Extension
   means **refused, `managed_elsewhere`**. winget is not asked anything.
2. **Find winget for SYSTEM.** App Installer is an MSIX package, so SYSTEM has no `winget` on its PATH. The agent
   looks for the provisioned `Microsoft.DesktopAppInstaller_*_8wekyb3d8bbwe` folder under
   `%ProgramFiles%\WindowsApps`, takes the newest, refuses a reparse point, and runs that `winget.exe` by its absolute
   path. If it isn't there, the answer is **not executed, `winget_unavailable`**: the agent installs nothing to get
   it. winget older than 1.7 (no `winget download`) is `winget_too_old`.
3. **Detect before.** If the package is already installed at an accepted version, the outcome is **`no_change`** and
   nothing else runs. For an uninstall, the same happens when it is absent.
4. **Download** into `…\actions\software\<job>` under the agent's SYSTEM-only state directory:
   `winget download --id <id> --version <v> --exact --source winget --scope machine --skip-dependencies --download-directory <dir> --accept-package-agreements --accept-source-agreements --disable-interactivity`.
5. **Verify.** The directory must hold exactly one installer (plus winget's manifest YAML), regular files only. The
   agent computes the installer's SHA-256 itself:
   - if it isn't the pinned hash, the outcome is **refused, `hash_mismatch`**, with the hash it found;
   - if the downloaded manifest doesn't list the pinned hash, the outcome is **refused, `manifest_hash_mismatch`**.

   Nothing has been installed at this point.

   **Publisher (0.255).** For a package the [curated list](#curated-applications-0255) names, the agent then
   checks the installer's Authenticode signature (step `verifying_publisher` in the journal): unsigned is
   **refused, `publisher_unsigned`**; modified, untrusted, expired or revoked is **refused, `signature_invalid`**;
   a check that cannot be made, or an agent without one, is **refused, `signature_unverifiable`**; another signer
   is **refused, `publisher_mismatch`**, naming it. Observed: `publisherExpected`, `signature`, `signer` and
   `publisherVerified`.
6. **Install, from the verified manifest (0.184):**
   `winget install --manifest <dir>\<manifest>.yaml --silent --scope machine --skip-dependencies --accept-package-agreements --disable-interactivity`.
   The download must hold exactly one manifest, and it is hashed when it is verified and again just before the
   install (a change is **refused, `manifest_changed`**). winget downloads the installer that manifest names and
   refuses it unless its SHA-256 is the pinned one the manifest declares: **refused, `hash_mismatch`**, nothing run.
   Before 0.184 the install was `winget install --id … --version … --exact --source winget`, which looked the
   version up in the source again; winget-pkgs edits manifests in place, so a manifest changed between the download
   and the install would have installed bytes nobody approved (`docs/SECURITY-AUDIT.md`, W-M2).

   Installing from a local manifest needs winget's `LocalManifestFiles` admin setting. The agent reads it
   (`winget settings export`); when it is off, the agent turns it on for this install only
   (`winget settings --enable LocalManifestFiles`) and back off afterwards (observed as `localManifests`). If it
   cannot be turned on (a policy forbids it), the outcome is **failed, `install_failed`** and nothing is installed:
   the agent never falls back to installing by id. **Not yet run against a real winget.**
7. **Detect after.** Installed means **`succeeded`**, `effective: true`. Not installed means **failed, `not_effective`**.
   If winget asked for a restart (`0x8A150109` / `0x8A15010A`), the outcome is **`restart_required`** instead. A
   later inventory that finds it then confirms it for the ring gate. The plan never restarts the device.

Uninstall runs `winget uninstall --id <id> --exact --source winget --silent --scope machine --accept-source-agreements --disable-interactivity`
and then detection. It succeeds only when the rule no longer finds the package. It has no `--version`: it removes
whatever version winget finds installed, and the warning says so.

**How winget is run.** Each argument list is a fixed array built from checked values. One package
([`internal/winget`](../tools/windows-installer/internal/winget/winget.go)) starts the process,
`exec.CommandContext(ctx, path, args...)`, and that is the only exec site in the software path. No `cmd.exe`, no
PowerShell, no joined command line. The agent never passes `--override`, `--custom`, `--location`, `--force`,
`--manifest`, `--header` or `--ignore-security-hash`, and `check-security-invariants.mjs` §40 fails the build if one
appears.

**Timeouts.** `--version` 30 s, download 20 min, install 30 min, uninstall 20 min.

- An install or uninstall that times out is killed and reported **uncertain, `timeout`**, with what detection sees
  then. The installer may have changed the device, so a person checks it and **reconciles** before anything more is
  requested there.
- A download that times out is **failed, `download_failed`**: nothing was installed.

The journal records each step (`downloading`, `verifying`, `installing`, `detecting`), and a re-delivered plan is
answered from the journal. A [containment](containment.md) pause holds an approved plan at the portal. The agent
refuses with `paused` under a signed pause, before winget is asked anything.

### Who verifies what

| What | Checked by | How |
|---|---|---|
| The hash an entry pins | The **catalog editor**, and the **approvers**, who see it with its source and the manifest digest | Read from the winget-pkgs manifest, or pasted |
| That the plan is exactly that package, version and hash | The **signer** (admission, closed params) and the **agent** (signature, same charsets) | Ed25519 signature over the canonical plan |
| That the downloaded installer is the pinned one | The **agent** | SHA-256 of the file `winget download` wrote |
| That the source's manifest still declares it | The **agent** | The pinned hash must be among the downloaded manifest's `InstallerSha256` values |
| That the bytes `winget install` runs match the source manifest | **winget** | Its own hash check, which the agent never overrides |
| That the package is installed afterwards | The **agent** | The detection rule |

**The residual gap.** `winget install` downloads the installer again from the source. The agent hashed the copy that
`winget download` fetched moments earlier; winget checks the copy it installs against the source's manifest. Between
those two steps, an edit to the source manifest pointing at different bytes, with a matching hash, would be installed
by winget, and the agent would not have hashed those bytes. Installing the agent's own verified copy
(`winget install --manifest`) would close the window. It needs winget's `LocalManifestFiles` admin setting turned on
machine-wide, which lets anyone with admin rights install from any local manifest, so it wasn't used. The window is
seconds long and needs a change to the winget community repository. The detection rule still has to confirm the
result. **This gap is accepted as documented (0.36.1 decision)**, and `LocalManifestFiles` stays off: turning it on
would trade a seconds-long window that needs a repository compromise for a standing, machine-wide way for any local
administrator to install from an arbitrary manifest.

**Dependencies are not installed** (`--skip-dependencies`). A package that needs another one needs that one as its
own catalog entry, installed first.

**Agreements.** The plan passes `--accept-package-agreements --accept-source-agreements`: the approvers accept them on
the customer's behalf, and the acknowledgement says so.

## Version compliance

**Reports → Software compliance** shows each catalog entry against the Windows devices it applies to: a customer's
entries against that customer's devices, global entries against every device. It counts each device as
**compliant**, **outdated**, **missing** or **unknown**, from the newest of:

- the inventory's installed-software list (0.29), only for a **display name** rule (the inventory doesn't carry
  uninstall key names or file versions);
- the detection the device reported when a software plan ran there (before, after, or at a timeout), for any rule.
  Only a plan for the same package under the same rule counts.

No evidence, or none newer than **14 days**, is **unknown**. Nothing is guessed: an uninstall-key rule on a device
that never ran a plan is unknown, even if the inventory lists the program. The report also gives the devices that
need attention, a non-Windows count, and an audited CSV export ([Reports](reports.md#software-compliance)).

The device's Software tab shows the same state per entry, with its evidence and age.

## Refusals and results

From 0.95 a deployment's page explains each device's result in words, from
the reason its agent reported: what happened, and what to do (for example,
*the installer's hash did not match: nothing was installed; confirm the new
hash from winget-pkgs and change the catalog entry*). Every reason in the
agent's `software.go` has an explanation, checked by
`unit-automation-guide.mjs`; a reason it does not know is shown in its own
words. The catalog gains a search box, filters (scope, hash source,
detection rule) and per-entry *Details*.

![The catalog searched for Firefox, with the entry's details open: pinned version, publisher, installer hash and where it came from, compatibility, prerequisites, detection rule and approval](screenshots/guide/catalog-details.png)

1. Search by name, package id, publisher or version.
2. Filters for scope, where the hash came from and the detection rule. They only narrow the list the page has
   already loaded.
3. How many entries are shown out of how many.
4. **Details**: the pinned version, the installer's SHA-256 and where it came from, what a device needs, how
   success is detected, and that adding an entry approves nothing.


| Code | Where | Meaning |
|---|---|---|
| `STEP_UP_REQUIRED` | Catalog change | Sign in again first |
| `ENTRY_EXISTS` | Catalog | That package is already a live entry in this catalog |
| `ENTRY_CHANGED` | Catalog change, ring request | The entry changed since you (or the deployment) read it |
| `ENTRY_ARCHIVED` | Deployment, ring request | The entry is archived |
| `MANIFEST_NOT_FOUND`, `MANIFEST_UNREACHABLE`, `MANIFEST_TOO_LARGE`, `MANIFEST_UNREADABLE`, `MANIFEST_MISMATCH` | Reading the manifest | As named. Paste the hash instead, or check the id and version |
| `NO_MACHINE_INSTALLER`, `AMBIGUOUS_INSTALLER`, `HASH_NOT_IN_MANIFEST` | Pinning from the manifest | See [Pinning](#pinning-the-hash-from-winget-pkgs) |
| `SOFTWARE_NOT_POSSIBLE` | Install, uninstall, deployment | The device can't take a software plan now; the message says why and what to do |
| `BAD_RINGS`, `BAD_TARGETS` | Deployment | The canary isn't one device, a device is in two rings, or the devices are in different customers |
| `RING_GATE` | Ring request | Not this ring now: the previous one hasn't passed, is soaking, or the deployment is paused |
| `ACTION_NOT_DIRECT` | `POST /endpoints/:id/actions` | Software is deployed from the catalog only |
| `APPROVAL_SIGNER_REFUSED` | Archive | The approval signer didn't revoke the entry, so it wasn't archived (0.36) |
| `INDEX_NOT_READ`, `INDEX_FRESH`, `INDEX_REFRESHING` | Reading the winget index (0.41) | The read failed (the reason is shown; the previous copy stays), was done less than an hour ago, or is running |
| `PACKAGE_NOT_IN_INDEX`, `VERSION_NOT_INSTALLABLE` | One-click install (0.41) | The id is not in the index (name a version to use it anyway), or its latest version has characters the agent refuses |
| `NO_DETECTION` | One-click install (0.41) | The manifest doesn't say what the installer registers; add the entry by hand |
| `ENTRY_PINS_ANOTHER_INSTALLER` | One-click install (0.41) | The customer's entry for that version pins another installer (architecture or pasted hash) |
| `NOT_ALLOWED` | One-click install (0.41) | The package isn't in the catalog, and adding it is the Business Owner's or a Platform Admin's |
| `PROGRAM_NOT_IN_INVENTORY`, `NO_SILENT_UNINSTALL` | Uninstall a program (0.41) | The last inventory doesn't list that key, or its uninstaller is interactive only, of no form the agent recognises |
| `PROTECTED_PROGRAM` | Uninstall a program (0.42) | RustDesk and Rem0te are never removed from here |
| `CURATED_NOT_FOUND`, `NO_VENDOR_ROLLBACK` | Curated install (0.255) | That id is not in the curated catalog, or an older version was asked for an entry with no vendor rollback |
| `AGENT_TOO_OLD_FOR_PUBLISHER_CHECK` | Curated install (0.255) | The device's agent predates 0.255 and has no publisher check; it is refused rather than installed unchecked. Let it update |
| `CURATED_CATALOG_INVALID` | Curated catalog (0.255) | The shipped `curated-apps.json` is malformed; none of it is offered (503) |

Agent outcomes:

| Outcome | Reason | Meaning |
|---|---|---|
| refused | `managed_elsewhere` | ConfigMgr or Intune manages applications here |
| refused | `revoked` | The entry was archived after the install was signed (0.36). Nothing installed |
| refused | `software_entry_missing` | The plan names no catalog entry (0.36) |
| waiting | `revocations_stale` | No revocation statement as new as the plan yet (0.36); retried on the next delivery, not reported |
| refused | `hash_mismatch`, `manifest_hash_mismatch`, `manifest_changed` | The installer (or the manifest the install reads) is not the pinned one. Nothing installed |
| refused | `publisher_unsigned`, `publisher_mismatch`, `signature_invalid`, `signature_unverifiable` | A curated package's installer is not signed by the curated publisher, or that could not be checked (0.255). Nothing installed |
| not executed | `winget_unavailable`, `winget_too_old`, `detection_failed` | Nothing ran |
| no change | — | Already installed (install) or already absent (uninstall). Only `winget --version` ran |
| failed | `download_failed`, `installer_not_found`, `install_failed`, `uninstall_failed` | winget's exit code is in `exitCode` |
| failed | `not_effective` | winget reported success, the detection rule disagrees |
| restart required | — | winget asked for a restart and the rule doesn't confirm the change yet |
| uncertain | `timeout` | Killed at the timeout. Check and reconcile |
| succeeded | — | Installed (or removed) and confirmed by the rule |

`windows.software.remove@1` (0.41) outcomes: `no_change` (the key was not there), refused `program_changed`,
`no_silent_uninstall`, `uninstall_command_refused`, `uninstaller_not_protected` (0.184) or `managed_elsewhere`, not executed `registry_unreadable`,
failed `uninstall_failed` or `not_effective`, `restart_required`, uncertain `timeout`, and succeeded (the key is
gone). Its observed fields: `key`, `view`, `presentBefore`, `versionBefore`, `method` (`msi` or `quiet`),
`program` (the uninstaller's file name), `exitCode`, `presentAfter`, `effective`, `rebootRequired`, `displayNameNow`.

Observed fields (strings): `wingetVersion`, `detectedBefore`, `versionBefore`, `detectedAfter`, `versionAfter`,
`detectedNow`, `versionNow`, `installerSha256`, `exitCode`, `effective`, `rebootRequired`, `managers`, `packageId`;
from 0.255, for a curated package, `publisherExpected`, `signature`, `signer`, `publisherVerified`.

## Not done

- **Running on real Windows.** See the note at the top.
- **Upload of your own installers.** There is deliberately no upload route. Only packages in the winget community
  source can be deployed.
- **The winget `msstore` source**, per-user installs, install switches or locations: not offered.
- **Dependencies.** See above.
- **Automatic remediation** (installing on whatever the compliance report shows missing): every install is a person's
  request through rings and approvals, or an [automation schedule](automation.md) two people approved for named
  devices or a capped device group.
- **Updating an entry in place on the devices.** A new version is a changed entry and a new deployment.
- **ClientSt0r** is not offered the software actions. Offering them is a change to the ticket-rmm contract.
- **Other sources** (Chocolatey, the `msstore` source, a private winget source): the search is the community source only.
- **Removing per-user programs** (HKCU uninstall keys) and programs without a silent uninstall: not offered.
- **Publisher checks for packages outside the curated list.** Only the curated packages are publisher-checked
  (however they were requested); any other package is hash-pinned only. Extending the list is a reviewed change to the file
  and a new signed agent release.
- **One-step rollback.** Going back to an older version is an uninstall and an install, each approved; nothing
  restores the previous version automatically.
- **A mixed-architecture customer from one entry**: an entry pins one installer. One-click refuses to repin it for a
  device of another architecture rather than change what the others are told to install.

## API

All under `/api/v1`, all with a session:

| Route | Capability |
|---|---|
| `GET software/catalog`, `GET software/catalog/:id` | View devices |
| `POST software/catalog`, `POST software/catalog/:id`, `POST software/catalog/:id/archive`, `POST software/manifest-preview` | Edit devices, and then Business Owner / Platform Admin and a fresh sign-in |
| `GET software/deployments`, `GET software/deployments/:id`, `POST software/deployments` | View devices, then the high-risk action check per device |
| `POST software/deployments/:id/rings/:ring/request`, `…/pause`, `…/resume`, `…/cancel` | View devices, then as above; pausing, resuming and canceling need the deployment's creator, the Business Owner or a Platform Admin |
| `GET endpoints/:id/software/catalog`, `POST endpoints/:id/software/:entryId/install\|uninstall` | View devices, then as above |
| `GET software/winget/packages?q=` (0.41); with `page`, `pageSize` (at most 100), `sort`, `publisher`, `letter`, `businessId` (0.43) one page of the index, marked with the catalogs holding each package | View devices; another customer is 404 |
| `POST software/winget/refresh` (0.41) | Edit devices, then Platform Admin |
| `POST software/winget/catalog` (0.41) | Edit devices, then Business Owner / Platform Admin and a fresh sign-in |
| `POST software/winget/catalog/bulk` (0.43): up to 25 packages, a result each; three a minute | Edit devices, then Business Owner / Platform Admin and a fresh sign-in; another customer is 404 |
| `POST endpoints/:id/software/winget-install` (0.41) | View devices, then the high-risk action check; a catalog write needs Business Owner / Platform Admin and a fresh sign-in |
| `POST endpoints/:id/software/remove-program` (0.41) | View devices, then the high-risk action check |
| `GET software/curated` (0.255) | View devices |
| `POST endpoints/:id/software/curated-install` (0.255): `{ curatedId, version?, reason?, windowHours? }` | View devices, then the high-risk action check; a catalog write needs Business Owner / Platform Admin and a fresh sign-in |
| `GET reports/software-compliance`, `…/export.csv` | View devices |

See the [API reference](API-REFERENCE.md).
