# Vulnerabilities

From 0.125 the Security & Compliance Center has a **Vulnerabilities** page: the CVEs named by the updates Windows
Update still offers your computers, and which computers they are on. It is part of phase S3 of the Security &
Compliance Center ([design](https://github.com/agit8or1/rem0te/blob/main/docs/security-center-design.md), §3.9).

Open it from **Security → Vulnerabilities**, or from the *Vulnerabilities* button on
[Security & Compliance](security-center.md). Each device also has a *Vulnerabilities* card on its **Security** tab.

**This is not a vulnerability scan.** Rem0te reads one fact: the CVE ids that Windows Update attaches to an update it
offers and that is not installed yet ([KB and CVE references](staged-patching.md), 0.118). A CVE no pending Windows
update names (an application from another vendor, a missing configuration, an update Windows Update does not offer)
is not seen at all.

**No real feed has been called from this server.** The feeds were tested against a stand-in on the loopback address,
never against CISA, FIRST, the NVD or Microsoft, and the CVE ids have never come from a real Windows Update scan in
testing either.

## What "exposed" means

A computer is **exposed** to a CVE when the last scan of a current agent, less than 36 hours old, lists a pending
update that names that CVE. Installing that update removes the exposure at the next scan.

Every Windows computer is in exactly one of four states:

| State | Meaning |
|---|---|
| **Exposed** | A fresh scan names at least one CVE. |
| **None reported** | A fresh scan from an agent that reports CVE ids (0.118 or later) names none. This is not a statement that the computer has no vulnerabilities. |
| **Unknown** | Rem0te cannot say, and says why: no agent version, an agent older than 0.118 (which reports KB numbers but no CVE ids), never scanned, or a scan older than 36 hours. |
| **Not assessed** | Not Windows. Linux and macOS agents report installed software, not CVEs. |

**Unknown is never counted as not exposed.** It is counted apart, with its reason, on the page, in the exports and on
the device card. A computer whose last scan is stale keeps the CVEs it reported, shown as **unconfirmed**: they are
listed beside the CVE and on the device, never counted as exposed.

## Ranking

The list is ranked by, in order:

1. **Known exploited** — the CVE is in the CISA KEV catalogue (only when that feed is on). Its date added, the federal
   due date and whether it is known to be used in ransomware campaigns are shown.
2. **EPSS** — FIRST's estimate of the probability of exploitation in the next 30 days (only when that feed is on),
   shown with its percentile ("top 3%").
3. **CVSS** — the NVD's base score (only when that feed is on, 0.143), CVSS 4.0 or 3.x, with its severity and vector.
4. **How many computers are exposed**, then how many are unconfirmed, then the newer CVE.

With every feed off the page says so in one line and ranks by how many computers are exposed.

## Windows build matches (0.143)

When the **Microsoft Security Update Guide** feed is on, Rem0te also compares each Windows computer's build and
revision (for example `10.0.22631.4890`; the revision is the `UBR` registry value, reported from agent 0.143) with the
fixed builds the guide lists for each CVE, over its six newest months. A computer on a lower revision of a listed
build is a **build match** for that CVE.

- A build match is **labelled as one** and counted in its own column. It is never counted as *exposed*, which stays
  Windows Update's own answer, and it never overrides a decided scan: a computer whose fresh scan names nothing is
  still *None reported* by Windows Update, with its build match shown beside it.
- **Unknown is never "no match".** A build is *Unknown*, with its reason, when the feed is off or not fresh, the agent
  is older than 0.143 or did not report a revision, the inventory is older than 36 hours, or the stored months do not
  list that build. *No match* means only that the stored months list no fix this build is missing.

**How far it has been tested (0.155).** The parser and the decision run in CI against a **recorded real month**,
`apps/api/scripts/fixtures/msrc-cvrf-2026-Nov.json.gz`: the November 2026 CVRF document, fetched once by hand and
reduced to the fields the parser reads (its source and digests are in the `.source.json` beside it). It parses to
8,046 rows for 733 CVEs, the same as the full document. It also shows why client and server are kept apart: in that
month Windows Server 2025's fixes are revisions 26100.33222–33822 and Windows 11 24H2's are 26100.9106–9974, on the
same build number. The [Windows lab](lab-testing.md) runs the agent's inventory on GitHub's Windows Server runner,
compares the revision it reports with `reg.exe` and `ver`, and decides that build against the recorded month; no
run of it has been recorded yet. Neither the lab nor CI contacts the guide, and **the server itself has still never
fetched a month.**

## Accepted risk (vulnerability exceptions, 0.143)

A person with **Configure security** (`security:configure`) can accept the risk of one CVE on one computer, a device
group or a whole customer, until a date, from the CVE's detail (*Accept risk*) or the device's Vulnerabilities card.
It follows the rules of [security exceptions](security-exceptions.md):

- **A reason** (3–500 characters) and **an expiry** of 1–365 days (default 90). A group or customer needs reach over
  every computer of the customer.
- **Only an exposure that exists now** can be accepted: a fresh Windows Update exposure or a build match.
- **A known-exploited CVE needs an explicit acknowledgement.** If the CVE is in the CISA KEV catalogue, or the KEV feed
  is off or stale so Rem0te cannot tell, the dialog asks you to tick that you accept a CVE that may be exploited.
- Granting may ask you to confirm it is you (*Settings → Confirm it is you*, **Vulnerability exceptions**, off by
  default). It is recorded in the audit log (`VULN_EXCEPTION_GRANTED`) with ids and the expiry, never the reason.
- **An accepted risk is never "not exposed".** The exposure stays counted everywhere, with *Accepted risk until …*
  beside it.
- **It ends** when you end it early (*Accepted risks* view, never asks you to confirm it is you), when it expires, when
  the evidence it was granted on changes on that computer, or, if it was granted without the acknowledgement, when its
  CVE enters the KEV catalogue. Every end is recorded (`VULN_EXCEPTION_ENDED`) with its cause. Nothing is deleted.

## KEV changes across devices (0.143)

The page's **KEV changes** view lists the recorded known-exploited exposure changes (see below) across every device in
view, newest first, over 7, 30 or 90 days, at most 100 (with a note when there are more). It says when recording is
held (the KEV feed off or not fresh) and how many devices are Unknown, so an empty list never reads as "nothing
changed".

## Third-party applications (0.148)

The page's **Third-party (possible)** view, and a card on each device's Security tab, list **possible** CVEs for the
third-party programs a device's inventory reports: Windows programs, Linux packages and macOS application bundles (see
[Inventory](inventory.md)). It comes from its own feed, the NVD's *third-party applications* feed, which is **off by
default** like every other feed (see below).

How a match is found:

1. Each program is turned into a guessed product: a vendor, a product and a numeric version (`mozilla:firefox:115.0.2`).
   On Windows the vendor is the publisher's first word that is not a company word ("Inc", "LLC" and so on). On Linux
   and macOS the vendor is the product's own name. Programs published by **Microsoft** are left out (Windows Update
   covers them), and so is a program with no numeric version. On Linux the package's epoch and the distribution's
   revision are left out (`3.0.2-0ubuntu1.15` is asked as `3.0.2`).
2. The NVD is asked, once per product across the whole fleet, which CVEs list that CPE product at that version
   (`virtualMatchString`, with the version as both ends of the range).
3. Every CVE in the answer is checked again here against the version, and only those whose range covers it are kept.

A match is **possible**, not confirmed. The product name is a guess, and the NVD's names do not always agree with a
program's. A Linux distribution often fixes a CVE without changing the upstream version (a backport); with the
[distribution advisory feed](#fixed-by-the-distribution-0157) on, Rem0te asks the distribution's own advisories about
that. Treat a match as a lead to check against the vendor or the distribution's advisory.

| State | Meaning |
|---|---|
| **Possible matches** | A fresh inventory (under 36 hours) and a fresh feed, and at least one product has a CVE whose range covers its version. |
| **Unknown** | Rem0te cannot say, and says why: the feed is off or not current, no software inventory, an inventory older than 36 hours (its matches are shown only as unconfirmed), products not looked up yet, or no program could be named as a product. |
| **No possible match found** | Every named product was looked up and none matched. This is **not** a statement that the device has no vulnerable software. |
| **Not assessed** | Not a Windows, Linux or macOS device. |

**A possible match is never counted as exposed.** It is shown apart from Windows Update's CVEs, is not in the page's
Exposed count, the exports, the [security scores](security-scores.md), the KEV exposure history or the security
webhooks. When the NVD says it has more than 100 CVEs for a product, the row says "at least".

The view reads under `security:view`, as the rest of the page. The device card needs only View computers, as the
device's Vulnerabilities card does.

**Exporting them (0.152).** Each grouping has **Export CSV** and **Export JSON**: by product, and by device with its
third-party state (optionally one state: *Possible*, *None found*, *Unknown* or *Not applicable*). Every row of the
file says `possible` in its first column (JSON: `"match": "possible"`, and the file carries the view's statement), so
a match lifted out of the file still says what it is. A device whose programs could not be judged stays *Unknown*
with its reason, never "none found". The export reads under `security:view` as the view does, is refused above
10,000 rows rather than cut, writes every cell as text (a name starting `=` cannot become a formula) and is recorded
in the audit log (*Report exported*) before it leaves, with counts and filters only, never a CVE, product or name.
**Schedule this export** sends the same file on a schedule ([security reports](security-reports.md)). From 0.156 the
Security & Compliance PDF has a third-party section while this feed is on, every row labelled possible
([security reports](security-reports.md)).

### Fixed by the distribution (0.157)

With the **OSV.dev distribution advisories** feed on (and the third-party feed on, since it asks only about packages
behind a possible match), Rem0te asks OSV.dev what the distribution itself says about each Linux package behind a
possible match, on **Debian, Ubuntu, AlmaLinux and Rocky Linux**. The release is read from the computer's os-release
name (`Debian GNU/Linux 12` is `Debian:12`, `Ubuntu 22.04.4 LTS` is `Ubuntu:22.04:LTS`); any other release (Fedora,
RHEL, Debian testing) is not asked about, and its matches stay as they are, said in words.

Each package is asked twice, once across the fleet: with the **full installed version** (`3.0.2-0ubuntu1.15`, which
lists the advisories that affect it) and without a version (which lists every advisory for the package and whether
each records a fixed version). Then, for each possible CVE:

| The distribution says | What Rem0te shows |
|---|---|
| An advisory naming the CVE affects the installed version | It **stays possible**, with the advisory id. It is never upgraded to exposed. |
| An advisory for the package names the CVE and records a fix, and it does not affect the installed version | It is **withdrawn** and shown as **Fixed by the distribution** with the advisory id (`DSA-5600-1`, `UBUNTU-CVE-…`). |
| Nothing, or the answer was cut short or malformed | **Unchanged.** No answer is never "not vulnerable". |

A product whose possible CVEs are all fixed is listed under **Fixed by the distribution**, not as a possible product.
A device left with no possible match is "no possible match found" only when every product was looked up; otherwise it
stays Unknown. With the feed off, stale or switched off again, every match is shown as the NVD gave it. Windows and
macOS matches are never touched. An rpm version is reported without its epoch, so a fixed version compared at a higher
epoch reads as affected (the safe direction).

## Application end of support (0.242)

The **End of support** view of the Vulnerabilities page, and the *Application end of support* card on each device's
**Security** tab, list installed applications whose vendor has stopped, or within 90 days will stop, releasing
security fixes for the installed release line.

**This is lifecycle reporting, not a vulnerability finding.** It says the vendor has published a date after which a
version gets no more fixes. It does not say a computer is vulnerable, it is counted in no CVE figure and no score, and
it does not see paid extended support (Microsoft's Extended Security Updates). Like the rest of this page, it is RMM
reporting from an inventory, not a vulnerability-management or EDR product.

**Where the dates come from.** A table bundled with Rem0te (`apps/api/src/security-center/app-lifecycle.ts`), never
fetched at runtime: nothing is asked of any outside service. Every product and release line in it carries the vendor's
own page and the day the date was checked against that page. From 0.302 the weekly quality run warns when the
table (or the Windows end-of-servicing table) was last checked more than 180 days ago, and fails past the 365 days
after which every match turns Unknown ([quality-metrics.md](quality-metrics.md)), so the dates are re-checked
before they lapse. It covers Windows installs of:

| Product | Lines | Vendor page |
|---|---|---|
| Microsoft Office (perpetual) | 2010, 2013, 2016, 2019, 2021 / LTSC 2021, 2024 / LTSC 2024 | Microsoft Lifecycle, one page per version |
| Microsoft SQL Server | 2012, 2014, 2016, 2017, 2019, 2022, 2025 | Microsoft Lifecycle, one page per version |
| Microsoft .NET (Core) runtimes | .NET Core 2.1 and 3.1, .NET 5 to 10 | [.NET support policy](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core) |
| Python (python.org installer) | 2.7, 3.5 to 3.15 | [Python devguide: versions](https://devguide.python.org/versions/) |
| Node.js | 12 to 26 | [nodejs/Release](https://github.com/nodejs/Release) |
| PHP (an installer that registers it) | 5.6, 7.0 to 8.5 | [php.net supported versions](https://www.php.net/supported-versions.php) and [end of life](https://www.php.net/eol.php) |

The view lists the whole table under *What the table covers*, with every date and source.

**What is left out, and why.** Adobe Acrobat and Reader (the vendor's matrix refused an automated read when the table
was checked), Java (Oracle publishes paid-support tiers to the month, and Temurin publishes "at least" dates),
Microsoft 365 Apps (a servicing channel, not a dated version) and 7-Zip (no published policy) are not in the table.
No date was invented for anything.

**How a program is matched.** By its display name and version as the software inventory already reports them (0.29;
no new collector): `Microsoft Office Professional Plus 2016`, `Microsoft SQL Server 2019 (64-bit)`,
`Microsoft .NET Runtime - 8.0.11 (x64)`, `Python 3.11.4 (64-bit)`, `Node.js` 20.11.0. Look-alikes are not matched:
Microsoft 365 Apps, Visio and Project, Office proofing tools, SQL Server's client components and Management Studio, the
.NET SDKs and the .NET Framework, Python's Launcher and its installer parts.

| State | Means |
|---|---|
| **End of support** | The vendor's last day of fixes for this line has passed. |
| **Ends within 90 days** | It ends within 90 days. Where the vendor gives only a month (Python's future lines), the line is ending from 90 days before the month starts, and ended only once the month is over. |
| **Supported (vendor date)** | The line is in the table with a date more than 90 days away. |
| **Unknown** | The product is recognised but its line is not in the table (a release newer or older than it), or no line could be read. |

**Unknown is never "supported".** A program the table does not recognise is given no state at all: the card counts
it as *not in the table* and never calls it supported. A device is:

- **Unknown** when it has no software inventory, when its inventory is more than 36 hours old (its matches are shown,
  marked unconfirmed, and not counted), or when the table itself was last checked more than a year ago;
- **Not assessed** on Linux and macOS. The dates are upstream vendors'. A Linux distribution backports security fixes
  to the Python, Node.js or PHP it ships long after the upstream end of life, so applying upstream dates there would
  be wrong;
- **None found** only when its inventory is fresh and no recognised program is past or near its end. That says
  nothing about programs the table does not cover.

**Who can see it.** The view needs **See the Security & Compliance Center** (`security:view`) and the Center's scope:
only computers you can see, another business's id is *not found*, and a tenant is a Platform Admin's level only. The
device card needs **View computers**. Both are read-only, write nothing and are not audited reads.

### Exporting and scheduling it (0.251)

Each grouping of the view has **Export CSV** and **Export JSON**, and **Schedule this export** for someone who may own
a schedule:

- **By product line** (`GET /security/compliance/application-lifecycle/export`, report `security-app-lifecycle`):
  one row per product line past or near its end of support, with its state, the end date in words and as a date,
  whether the vendor gives a day or only a month, how many devices, the names as installed, the **vendor's page**
  and the day it was checked.
- **By device** (`GET /security/compliance/application-lifecycle/devices/export`, report
  `security-app-lifecycle-devices`): one row per device with its state, why it is Unknown or Not assessed, when its
  inventory was read, its counts, and every recognised application with its state, end date and vendor page.

**The same filters and scope as the view**: the customer, site, a Platform Admin's tenant and (devices) the state,
never the page. A file holds at most 10,000 rows; a larger one is refused (`EXPORT_TOO_LARGE`), never cut. Every
export needs **See the Security & Compliance Center**, is rate-limited, and is audited (*Report exported*, with ids,
the filters and the row count; never a name, a program or a date) before it leaves. Every CSV cell that could start
a spreadsheet formula (`=`, `+`, `-` or `@`, even after leading spaces, or a leading tab or line break) is written with a
leading `'`.

**Unknown stays Unknown in every format.** An Unknown or Not assessed device has its state and reason in words and
no "past end of support" or "ending soon" count: blank in CSV, `null` in JSON, never 0. A count that was not read
(no inventory, not Windows) is blank or `null` too. A stale inventory's applications are listed and marked
*unconfirmed*. A program the table does not recognise is never written as supported. The JSON file carries the
statement, the sentence *This is lifecycle reporting, not vulnerability management*, the table's checked date and
the counts by state.

A **scheduled** export (Reports → Scheduled reports, CSV or JSON, weekly or monthly) is the same export made as the
schedule's owner; the devices export may keep one state. See [Security reports](security-reports.md). The Security
& Compliance PDF has an **Application end of support** section with the same counts and product lines.

**Evidence.** The matcher is unit-tested (`unit-app-lifecycle.mjs`) and the routes are tested end to end on a scratch
database with synthetic inventories (`e2e-app-lifecycle.mjs`). It has not been run against a real computer's
inventory: the display names above are the ones those vendors' Windows installers register, not names read from a
managed fleet.

## The feeds (off by default)

Six public feeds can rank the list, match builds or look up third-party applications. **Each is off until a Platform Admin switches it on** in
*Settings → Vulnerability feeds* (`/settings/security/vulnerability-feeds`). The page works without them.

| Feed | Fetched from | What this server sends |
|---|---|---|
| CISA Known Exploited Vulnerabilities | `www.cisa.gov` | Nothing about this server or its computers: one fixed download of the whole catalogue. |
| FIRST EPSS | `api.first.org` | The CVE ids Windows Update named on this server's computers, at most 35 to a request. No computer, customer or count. |
| NVD (CVSS, 0.143) | `services.nvd.nist.gov` | One CVE id per request, paced under the NVD's public rate limit (one every 6.5 s), at most 100 a pass; the rest are asked an hour later. With an [API key](#an-nvd-api-key-0147), one every 0.7 s and at most 1,000 a pass. No computer, customer or count. |
| Microsoft Security Update Guide (0.143) | `api.msrc.microsoft.com` | Nothing about this server: the list of monthly documents, then the newest six months' documents. |
| NVD (third-party applications, 0.148) | `services.nvd.nist.gov` | One guessed product name and version per request (`cpe:2.3:a:mozilla:firefox`, `115.0.2`), once per product across the fleet, paced as the CVSS feed, at most 50 a pass (500 with an API key). Never a computer, customer, hostname or count, and never a program's own display name. An answer is kept 7 days; a refused one is asked again after a day. |
| OSV.dev distribution advisories (0.157) | `api.osv.dev` | The ecosystem (`Debian:12`), the package name and its installed version, two POSTs per package, once per package across the fleet, at most 100 packages a pass, only for packages behind a stored third-party possible match. Never a computer, customer, hostname or count. An answer is kept 7 days; a refused one is asked again after a day. Needs the third-party feed on. |

Sending CVE ids to FIRST or the NVD tells them which CVEs your fleet is missing patches for, in aggregate. That is the
reason every feed is off by default. The third-party feed tells the NVD which products and versions your fleet runs,
and the distribution advisory feed tells OSV.dev which Linux packages and versions it runs.

- **Switching one on** may ask you to confirm it is you (*Settings → Confirm it is you*, **Vulnerability feeds**,
  off by default; the third-party feed has its own, **Third-party application feed**, and the distribution advisory
  feed its own, **Distribution advisory feed**). Switching one off never asks. Both are recorded in the audit log (`VULN_FEED_CHANGED`).
- **When.** A feed that is on is fetched at the next sweep, then once a day, and an hour after a failure. Data older
  than three days is shown as **stale**, with its age. A feed switched off keeps its stored rows but they are not used.
- **Containment.** A global *integration* pause (Settings → Containment) stops both feeds: the card says the fetch was
  skipped and nothing is requested.
- **Strict.** Every row is checked: a CVE id must match the pattern, KEV dates must be real dates, EPSS scores must be
  between 0 and 1, and EPSS must answer only the ids it was asked. A bad row is dropped and counted ("Rows dropped" on
  the card), never repaired. An answer larger than the cap (8 MB for KEV, 256 KB for an EPSS request) is refused and the
  data fetched before is kept.

The settings card shows, for each feed: on or off, the data's age, the last fetch and its result in words, how many
rows are kept and how many were dropped at the last fetch.

### An NVD API key (0.147)

Without a key the NVD allows five requests in 30 seconds, so a fleet with thousands of distinct CVEs takes days to
score at first. With a free key ([requested from the NVD](https://nvd.nist.gov/developers/request-an-api-key)) it
allows 50, so Rem0te asks one CVE about every 0.7 s and at most 1,000 a pass. A pass is still bounded, and still asks
only the CVE ids it would ask without a key.

- **Saving.** *Settings → Vulnerability feeds → NVD API key*, Platform Admin only. Saving or replacing a key may ask
  you to confirm it is you (*Settings → Confirm it is you*, **NVD API key**, off by default). Clearing it never asks.
  A key is 16 to 64 letters, digits and hyphens (the NVD's are UUIDs); anything else is refused.
- **What is kept.** The key is sealed on this server (AES-256-GCM under `ENCRYPTION_KEY`, its own purpose) and is never
  shown again: the card shows only that a key is saved, its last four characters and when. Clearing it deletes it.
- **What is sent.** The key goes to `services.nvd.nist.gov` in the `apiKey` request header of each CVSS request, and
  nowhere else: never in a URL, a response, the audit log or a log line.
- **Audit.** Each save, replacement and clearing is recorded (`VULN_FEED_KEY_CHANGED`), saying only which of the three
  it was.
- **When it cannot be read.** If `ENCRYPTION_KEY` changed since the key was saved, the NVD pass stops and the card says
  so (*the saved NVD API key cannot be read*); save the key again or clear it. Rem0te does not fall back to the public
  rate silently.

No key has been sent to the real NVD from this server: the key path has run only against the test suite's loopback
stand-in.

## Who can see it

- The page and its exports need **See the Security & Compliance Center** (`security:view`), as the rest of the Center
  does, and show only computers you can see. Another business's id is *not found*. A CVE's detail lists only your
  computers.
- The device card needs **View computers**, as the device's other Security cards do.
- The feed settings are a Platform Admin's.

## Exports

*Export CSV* and *Export JSON* give every row of the current view (the CVE list, or the computers with their state),
filtered as shown. Each export is recorded in the audit log (`REPORT_EXPORTED`) with the report, the format, the
filters and the number of rows, never a computer name or a CVE.

**Schedule this export (0.146)** beside each list's export buttons opens Scheduled reports with the list, its
customer and its one filter filled in (known exploited only for the CVE list, one exposure for the computers). Nothing
is saved until you create the schedule. The file is then sent on that schedule, made as the schedule's owner, and
each one is audited as above, naming the schedule ([Security reports](security-reports.md#the-vulnerability-exports-0146)).

## KEV exposure history (0.136)

While the KEV feed is on, the server keeps a history of when each device became exposed to a KEV CVE and when that
ended, and sends each change to any [security webhook](security-webhooks.md) subscribed to `kev.exposure_changed`.
It is recorded only from what this page already decides:

- **Begins** when a device's decided scan (*Exposed*, above) offers a fix for a CVE that is on the KEV list.
- **Ends** when a later decided scan no longer offers one (`not_offered`), or the CVE leaves the KEV list
  (`kev_removed`).
- **Nothing happens** while the KEV feed is off, has never been fetched or is stale (more than three days old), or
  while the device is *Unknown* (no scan, a scan more than 36 hours old, an agent before 0.118) or *Not assessed*. An
  exposure is never ended because the evidence went missing: it stays open until a fresh scan says otherwise.

The first time a fresh KEV feed meets a device's scan, each KEV CVE it is exposed to begins, so switching the feed on
can record (and send) many at once. The history is kept, never edited, and leaves with a device that moves to another
customer. It holds the device, the CVE, the cause, the KEV list's dates and ransomware flag, and when; never an update
title, a KB number or a device name. It is kept for 400 days (0.144, the owner's decision; see
[data-retention.md](data-retention.md)): a change older than that is deleted, except the newest change of each device
and CVE, which is kept at any age, so an exposure still open never loses its start.

### When a change is recorded (0.137)

The same rules are checked at three moments, so a change is usually recorded within seconds rather than hours:

- **Right after a Windows Update scan** arrives for a device (the standard agent's update scan, or the signed agent's
  patch scan). If recording fails, the scan is still stored; the failure is counted and the next visit below records
  the change.
- **Right after the KEV list is downloaded**, for the devices whose last scan (or history) names a CVE that joined or
  left the list, at most 500 a download. When the feed was not fresh before the download, every device naming any
  KEV CVE counts. The rest are left to the next point.
- **On the daily score sweep's visit** to each device, at most every six hours, as in 0.136. This is the backstop.

Two of these can reach the same device at once; the server records each change once. Each check takes a lock on the
device and reads the scan, the feed and the history again under it, and the database refuses a second copy of the
same change. Every rule above still holds at all three moments: a feed that is off, unfetched or stale, and a device
that is *Unknown* or *Not assessed*, record nothing either way.

### Known-exploited exposure history on the device (0.137)

A device's **Security** tab shows a **Known-exploited exposure history** card, below *Vulnerabilities*: each change
in the last 90 days, newest first, at most 100 (it says when older ones were left out), with the CVE, whether exposure
began or ended and why, and CISA's due date. Anyone who can view the device can read it; there is nothing to change.

The card's badge says **Recording** or **Held**. *Held* names the reason in words: the KEV feed is off or not fresh,
the device's exposure is unknown (and why), it is not a Windows device, or it is not assigned to a customer. While held,
what the card shows is as last recorded and the device may be exposed now. An empty list is never "not exposed": it
says only that no change was recorded, and when recording is held, that it means nothing about exposure.

## What it does not do (yet)

- **Scores are unchanged.** The [security posture score](security-scores.md) does not count vulnerabilities.
- **Third-party matches are only possible.** They come from a guessed product name (0.148) and never count as exposed.
  A Linux distribution's backported fixes are checked only on Debian, Ubuntu, AlmaLinux and Rocky Linux, and only with
  the distribution advisory feed on (0.157); no real OSV.dev request has been made from this server.
- **Application end of support covers a short, sourced list** (0.242): six product families on Windows. Everything
  else is not assessed, and no real computer's inventory has been read by it. Its exports, schedule and PDF section
  (0.251) have run only on a scratch database with synthetic inventories.

Each is an item on the [roadmap](https://github.com/agit8or1/rem0te/blob/main/ROADMAP.md).

## For operators

- `VULN_FEED_SWEEP=off` stops the feed sweep in an API process (tests set it). Never set it in production if a feed is
  meant to be on: the card says so when it is.
- `VULN_FEED_SWEEP_SECONDS` changes how often the sweep looks (default 3600). A feed is still fetched at most once a
  day.
