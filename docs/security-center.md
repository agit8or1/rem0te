# Security & Compliance Center

From 0.123 **Security → Security & Compliance** rolls the per-device [security and health scores](security-scores.md)
up by customer and site, lists every [security finding](security-findings.md) across the devices you can see, and
exports both as JSON or CSV. It is the second part of phase S2 of the Center
([design](https://github.com/agit8or1/rem0te/blob/main/docs/security-center-design.md), §3.4, §3.11, §3.12 and §3.14).

It is read-only. Nothing on these pages changes a device, raises an alert, opens a ticket or enforces anything.

The installation's own configuration: [Installation health](installation-health.md).

**It is not an EDR, MDR or antivirus**, and does not replace one. It reports what Windows, macOS and Linux say about
their own protection (Defender, the products Windows Security Center lists, XProtect, ClamAV, the firewall,
encryption and settings); it detects no threat, contains nothing and connects to no security vendor's console.

**No roll-up has been computed from a real fleet.** The findings and scores underneath have never run on real
Windows either.

## Who sees it

The pages need the **See the Security & Compliance Center** permission (`security:view`):

- A **Business Owner** and a **Platform Admin** hold it, as they hold every customer permission.
- A **Business User** does not by default. Their Business Owner turns it on under *Users*, and they then see only
  the devices they already can.
- No legacy role and no technician preset produces it. A **technician** sees only the devices of an assignment that
  carries it: an assignment giving *View devices* on every computer and *security:view* on one server shows that one
  server here.
- Naming another customer, or a site of another customer, is a 404.

The menu entry appears only with the permission. That is presentation; every route checks the permission and the
visibility rule itself.

While the session's permissions are still being read, the Center's pages (and the reports and backups pages, which
use the same check) say *Checking your permissions…*. They say a page is not available only once that read has
answered. Before 0.166 a Platform Admin saw "This report is not available to you" for under a second on every visit,
because the page decided before the read came back.

The device's own **Security** tab, and its two routes (`/endpoints/:id/security-findings` and
`/endpoints/:id/security-score`), stay under *View devices* (`computers:view`). The owner decided this on 2026-12-08
(roadmap `sec.security-device-routes`): moving them under `security:view` would take the tab away from everyone who
can see a device today, and what it shows is that one device, which they can already see. The Center's pages, its
roll-ups across devices and its exports need `security:view`. The tab's backups and open alerts follow their own
permissions ([Security and health scores](security-scores.md)).

## Vulnerabilities

From 0.125 **Security → Vulnerabilities** (and the *Vulnerabilities* button on this page) lists the CVEs that
updates Windows Update still offers your computers name, ranked, with each computer's exposure: *Exposed*, *None
reported*, *Unknown* (with its reason, never counted as not exposed) or *Not assessed*. The CISA KEV and FIRST EPSS
feeds rank it when a Platform Admin has switched them on; they are off by default. See [vulnerabilities](vulnerabilities.md).

## Policies

From 0.127 **Security → Security policies** (and the *Security policies* button on this page) says what each device
should have and reports whether it has it, in audit mode only: nothing is changed on any device. A device's Security
tab shows its effective policy. See [security policies](security-policies.md).

## Exceptions

From 0.124 a failing finding can carry an [exception](security-exceptions.md). The findings list keeps its real status
(*Fail*) with an *Excepted until <date>* badge, the *Excepted* filter lists them, and the summary, the roll-ups and the
exports count excepted controls apart; they are never counted as passing. **Security → Security exceptions** lists
them.

## The pages

### Security & Compliance (`/security/compliance`)

A drill-down: **all customers → a customer → a site → a device** (the device's Security tab, with its findings and
evidence). A Platform Admin starts at all customers; everyone else starts at their own customer. The level is kept in
the address, so a view can be bookmarked.

**Tenants (0.141).** A Platform Admin whose devices span more than one tenant also sees a **By tenant** table at the
top level, one roll-up per tenant, and can open a tenant: **all customers → a tenant → a customer**. A tenant's level
shows its roll-ups, trend and customers. Only a Platform Admin has a tenant level: anyone else naming one is a 404,
and a customer or site outside the tenant named is a 404 too.

**Everything at a tenant's level (0.146).** A tenant's level also lists its devices, and **Download PDF**, **Export
CSV** and **Export JSON** give that tenant's devices and findings; the findings page keeps the tenant too, and its
customer list offers only the tenant's customers. Each export and PDF is audited with the tenant's id among its
filters, never its name. A tenant's PDF carries the MSP's branding (it covers several customers) and says *Tenant:*
with the tenant's name. From 0.150, **Schedule this report** and **Schedule this export** are shown there too, for
a Platform Admin. They open a schedule for that one tenant
([One tenant's report](security-reports.md#one-tenants-report-0150)).

**Score weights (0.141).** A customer's level shows its score weights and lets someone with *Configure security*
over the whole customer change them ([Score weights](security-scores.md#score-weights)). Above a customer, the page
says how many customers set their own.

Each level shows:

- **One summary row per score**, Security Posture and Endpoint Health: the figure and its band in words, coverage,
  confidence, how many devices have a score, how many have *Not enough evidence*, how many have no recent snapshot,
  and the oldest snapshot. Each row says why, in words.
- **A 90-day trend** for each score, on the same hand-drawn chart as the device's tab.
- **Its children**: customers at the top, sites in a customer, each with its own figures and a link one level down.
- **Its devices**, 50 a page, each with both scores (or the reason it has none) and a link to its Security tab.
  The list exports as JSON or CSV.

### Security findings (`/security/compliance/findings`)

Every stored finding across the devices you can see, 50 a page, filtered by status, severity, category, control and
(for a Platform Admin) customer, with a count per status. A **stale** finding (older than its control's freshness
limit, four days) is shown as *Stale* and counts as unknown. What it said is kept beside it in words; it is never
shown, filtered or exported as a pass or a fail. The list exports as JSON or CSV with the same filters.

### Two scores, never one (0.170)

The **Security Posture** score (how a device's security controls judge) and the **Endpoint Health** score (whether
it is running well: reporting, disk, load, agent, services, restarts, crashes) are separate figures with their own
coverage and confidence, and are never added together or averaged. Before 0.170 the console and the PDF called the
second *Device health*, the same words as the alert-based **Device health** report under Reports, which gives one
state per device and is not a score. Every Center, device and report screen now uses the scores' own names, and the
Device health report says it is not the Endpoint Health score. The JSON fields (`posture`, `health`) and CSV
columns are unchanged.

### What kind of finding it is, in words (0.170)

Every findings view (the device's Security tab and Security findings here) says in words what kind of result each
finding is, with its times:

- **Not checked**: the device has never reported it. Unknown, never passing.
- **Stale**: when it was checked, since when it has been too old to count (its control's freshness limit, four days),
  and what it said then. It counts as unknown.
- **Unknown**: the evidence could not decide it, and when it was read.
- **Excepted until** a date: someone accepted the risk of this failure for one device, a group or the customer. It
  keeps its real status (Fail) and is counted apart, never as passing.
- **Managed by** Group Policy, an MDM, Configuration Manager or the Microsoft Defender portal, and when that was read.
  Rem0te reports it and changes nothing. An MDM or ConfigMgr on the device makes an unlisted setting *Authority not
  known*, never "none", here as on the device.
- **Partial count**: the macOS and Linux administrator counts leave members out. On macOS only direct members of the
  admin group are counted, not nested groups; on Linux only the sudo and wheel member lists, not accounts whose
  primary group is sudo or wheel, sudoers lines or nested groups (`sec.posix-admin-group-complete`).
- The **antivirus product** a control reads: XProtect on macOS, ClamAV on Linux, Microsoft Defender Antivirus on
  Windows, or from 0.254 the third-party antivirus Windows Security Center lists when it was judged in Defender's
  place ([Security findings](security-findings.md#third-party-antivirus-windows-security-center-0254)). Other macOS
  and Linux products are not read.

## How a roll-up is computed

From the stored daily snapshots, never by recomputing a device's history (design §3.4). For each device the newest
daily row from today or yesterday (UTC) stands for it now; anything older is *no recent snapshot*.

- **A device with no number never moves a mean.** A level's figure is the mean of the devices that have a number.
  A device with *Not enough evidence*, one with no recent snapshot and one the score does not apply to (a Mac or a
  Linux computer, for posture) are each counted on their own line and never averaged in as 0, or as anything else.
- **Coverage** is the mean coverage of the devices the score applies to, with a device that has no recent snapshot
  counted as 0, because nothing about it was measured. A device it does not apply to is left out.
- **No figure below 50% coverage.** The level then shows *Not enough evidence* too, as a device does.
- **Bands** are counted over the devices with a number, with the device bands (Excellent 90–100, Good 80–89, Needs
  Attention 70–79, Poor 50–69, Critical 0–49).
- **Confidence** is high with at least 80% coverage and four in five scored devices at high confidence; medium with
  at least 65% and four in five at high or medium; low otherwise, and always without a figure. The page says which,
  and why.
- **The oldest snapshot** is the earliest computed time of the rows that counted. Each device's own confidence
  already reflects how old its evidence was.
- **The trend** is one point a day: the mean of that day's stored numbers. A day with no row is a gap, a day where no
  device had a number breaks the line, and so does a day whose rows' mean coverage is under 50%. It covers the devices
  you can see now; a device moved to another customer took its history with it.

## Reports: JSON and CSV

Both lists export from the page, or from the API:

| Export | Route |
|---|---|
| Findings | `GET /api/v1/security/compliance/findings/export?format=csv\|json` with the list's filters |
| Device scores | `GET /api/v1/security/compliance/devices/export?format=csv\|json` with `customerId` and `siteId` |

- Every row, up to 10,000; above that the export is refused and asks for a narrower filter, never cut short.
- A CSV cell that starts with `=`, `+`, `-`, `@` or a tab is neutralised, as in every other report.
- Each export is written to the audit log (*Report exported*) **before** it is sent, and refused if that cannot be
  written. The entry holds the report, the format, the row count and the filters (ids and status, severity, category
  or control values), never a device name, evidence or a score.
- The JSON carries a statement: findings are Rem0te's judgement of the evidence each device reported; where a control
  is mapped to a framework it is *aligned with* that framework's guidance; it is not a certification or an audit
  opinion.

From 0.131 the same view is also a PDF report, with your MSP's name and logo, that can be emailed on a schedule:
see [Security reports](security-reports.md). From 0.135 a customer's report can carry the customer's own name and
logo, and both exports above can be emailed on a schedule as CSV or JSON, made as the schedule's owner, refused (never
cut) above 10,000 rows and audited before they are sent.

## For a PSA: the public API (0.130)

A PSA or reporting tool reads the same data with an API key instead of a session: ten `GET` routes under
`/api/v1/pub/v1/security`, each needing the key scope `security:read` (findings, device scores and their history,
customer roll-ups, exceptions, vulnerabilities per CVE and per device, policies and compliance). They read through this
page's own scope, so a key sees its own business and nothing else. They page by an opaque cursor with a capped limit,
take a strict `updatedSince`, and carry unknown, stale and excepted as fields of their own, never as passing. No
fingerprint, basis or exception reason leaves. Reads are not audited, as for every public read, and nothing is
exported. See [the public API](PUBLIC-API.md#security-read-only-for-psa-tools). From 0.132 a PSA can also be told
when something changes, by signed [security webhooks](security-webhooks.md) carrying the ids to look up here.

## The API

All `GET`, all under `security:view`, all scoped as above:

| Route | Returns |
|---|---|
| `/security/compliance/summary?customerId=&siteId=&tenantId=` | One level: both roll-ups, the 90-day trend, its children; for a Platform Admin, one row per tenant (`tenants`) and, with `tenantId`, a tenant level; the weights the level was computed with (`weights`) |
| `/security/compliance/customers?tenantId=` | One roll-up row per customer you can see (in the tenant, when one is named) |
| `/security/compliance/devices?tenantId=&customerId=&siteId=&page=&pageSize=` | Devices with their latest daily scores |
| `/security/compliance/findings?status=&severity=&category=&controlId=&tenantId=&customerId=&siteId=&page=&pageSize=` | Findings, with counts per status |

`tenantId` (0.146) is a Platform Admin's only, on every route above, on both exports and on the PDF.

`status` is `fail`, `pass`, `unknown` or `not_applicable` (each read fresh) or `stale`. An unknown value is a 400,
never widened into "everything". Page size is at most 100.

## How far this has been tested

| | Real devices | Simulated | Integration |
|---|---|---|---|
| The roll-up rules on this page | — | Every rule, at its edges (`unit-security-rollups.mjs`, in CI) | — |
| The routes, the permission, scoping, the roll-up figures over seeded rows, the exports and their audit | **No** | — | Real API and database, with daily rows and findings written as the API writes them (`e2e-security-center.mjs`) |
| The two pages | **No** | — | The browser suite opens both, with an accessibility check (`e2e-ui.mjs`) |
| The PDF report, branding and its schedule (0.131) | **No**; no PDF has been sent to a real customer | The writer and logo rule (`unit-security-reports.mjs`, in CI) | Real API and database, a loopback mail server (`e2e-security-reports.mjs`) |
| Scheduled exports and branding per customer (0.135) | **No**; none has been sent to a real customer | Formats, precedence and the PDF read back (`unit-report-exports.mjs`, in CI) | Real API and database, a loopback mail server (`e2e-report-exports.mjs`) |
| The public API's security routes (0.130) | **No**; no real PSA has called them | — | Real API and database, API keys as the console makes them (`e2e-security-public-api.mjs`); the cursor and parsing in `unit-security-public-api.mjs` (in CI) |

| Tenant roll-ups and the weights card (0.141) | **No** | — | Real API and database, two tenants (`e2e-security-score-weights.mjs`); the browser suite drives the card (`e2e-ui.mjs`) |
| Devices, findings, exports and the PDF at a tenant's level (0.146) | **No** | — | Real API and database, two tenants, the PDF read back (`e2e-security-center.mjs`); the browser suite opens a tenant's level (`e2e-ui.mjs`) |

`check-security-invariants.mjs` §116, §133 and §138 check the rules on this page.
