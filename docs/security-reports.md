# Security reports (PDF)

From 0.131 the [Security & Compliance Center](security-center.md) can make its view into a PDF report: download it,
print your MSP's name and logo on it, or email it weekly or monthly to a customer's confirmed addresses. From 0.135 a
customer can have its own name and logo on its own reports, and a schedule can also send the findings or device-score
export as CSV or JSON. A report only reads. It changes nothing on any device.

## What a report holds

One level of the Center: every customer, one customer, or one site. That is the level you are looking at when you
press **Download PDF**, or the customer and site a schedule names.

- **The header.** Your MSP's name ("Prepared by") and logo, if a Platform Admin set them. Then the title, the level,
  and when the report was made and from what.
- **Summary.** For each score (Security posture, Device health): the figure and its band, coverage, confidence, how
  many devices have a number, and the devices counted apart (*Not enough evidence*, *No recent snapshot*, excepted
  controls). A level without a number prints its words, never a number.
- **Findings by status.** Fail, Excepted (of the failures), Pass, Unknown, Stale and Not applicable, each on its own
  row with what it means. Only a fresh pass is counted as a pass. Unknown and stale are never passes. An excepted
  failure is counted under fail and never as passing.
- **Failing controls.** Each control with a current failure, most severe first: how many devices fail it and how many
  of those are excepted.
- **By customer** (or by site): the same figures one level down.
- **Devices.** Every device in the view with both scores, coverage, its count of failing controls and the day of its
  latest snapshot. Long lists continue over pages with the header repeated.
- **Third-party applications: possible matches (0.156).** Only while the [third-party application feed](vulnerabilities.md)
  is on. The devices by state (possible matches, no possible match found, Unknown, not assessed), each Unknown reason
  in words with its count, then one row per possible match: the program names, the guessed product and version, how
  many devices and how many CVEs (a "+" when the NVD listed more than it returned). **Every row says "possible" in
  its first column**: a possible match is a lead to check, never counted as exposed and never added to the counts
  above, and Unknown is never "not vulnerable". It is read through the same scope as the rest of the report. A view
  with more than 500 possible matches is refused, never cut: pick a customer or site, or use the third-party export.
  With the feed off there is no section at all, and the file is exactly what 0.155 produced.
- **Application end of support (0.251).** Always there: the table is bundled with Rem0te, so there is nothing to
  switch on. It starts with the sentence **"This is lifecycle reporting, not vulnerability management"** and the
  day the lifecycle table was checked, then the devices by state (past end of support, ending within 90 days, none
  found, Unknown, not assessed), each Unknown reason in words with its count, then the product lines past or near
  their end with their state, date and number of devices, then each vendor's page in full. Unknown is never read as
  supported, and nothing in it is added to a count or score above. It is read through the same scope as the rest of
  the report. See [Application end of support](vulnerabilities.md#application-end-of-support-0242).
- **The statement.** Findings are Rem0te's judgement of the evidence each device reported. Where a control is mapped
  to a framework it is *aligned with* that framework's guidance. The report is not a certification or an audit opinion.
- Every page has its number and the level in the footer.

A report covers at most 2,000 devices. A larger view is refused (*This report would list more than 2,000 devices*)
and asks you to pick a customer or a site. It is never cut short.

### Names in other alphabets (0.151)

Text that the PDF built-in Helvetica font can show (English and the Western European letters) is drawn in it, as
before. A line with any other character, for example a customer, site or device name in Cyrillic or Greek, is drawn
in **DejaVu Sans**, embedded in the PDF. Only the letters the report uses are embedded, so the file stays small, and
the embedded font carries a map back to the characters, so the names can be searched for and copied out of the PDF.

- **Covered:** Latin with every diacritic, Greek, Cyrillic, Armenian, Georgian, and most symbols and punctuation.
- **Not covered:** Chinese, Japanese and Korean, Thai, the Indic scripts and most emoji. DejaVu Sans has no letters
  for them, so each such character is printed as the replacement character (a question mark in a diamond, U+FFFD),
  one per character, and copies out as U+FFFD. It is never left out silently.
- **Not shaped:** Arabic and Hebrew letters are in the font but are drawn one at a time, left to right, without
  joining or right-to-left reordering, so they will not read correctly. Shaping and a CJK font are roadmap
  `sec.reports-complex-scripts`.

The two font files and their licence (Bitstream Vera; DejaVu's changes are public domain) are in the repository,
in `apps/api/src/reports/pdf/fonts/`, and are copied into the API's build. The API reads them once, when it starts,
and never fetches a font or reads one from the system. If they cannot be read, reports are still made with Helvetica
alone, a character it cannot show prints as `?`, and the API logs a warning once.

## Downloading one

On **Security → Compliance**, at any level, press **Download PDF**. You need **View security** (`security:view`), the
same permission the Center needs. A Business Owner and a Platform Admin have it. A technician sees only the devices
a grant carrying it gives them. The report shows exactly what the Center shows you, and nothing more.

From the API: `GET /api/v1/security/compliance/report/pdf?customerId=&siteId=` (both optional). The PDF is sent as an
attachment.

Every report is written to the audit log (*Report exported*, report `security-summary`, format `pdf`) **before** it
is sent, and refused if that cannot be written. The entry holds the format, the device count, the filters (ids),
whether it was branded and, for a schedule, the schedule and its recipient count. It never holds a device or customer
name, a score or evidence.

## Branding (Settings → Branding)

A Platform Admin sets one name and one logo for every report, under **Report branding**:

- **Name on reports**: 1 to 80 characters, no line breaks. Save it empty to print no name.
- **Logo on reports**: a **PNG or JPEG**, at most **256 KB** and **2,000 pixels** a side. The file is judged by its
  content, not its name or type: an SVG, a GIF, a WebP, or anything else is refused, whatever it is called. It is
  read in full when you upload it, so a damaged or oversized file is refused there rather than breaking a report
  later. Interlaced or 16-bit PNGs and CMYK JPEGs are not accepted; save the logo again as an ordinary PNG or JPEG.
- The logo is **stored by Rem0te**. It is never loaded from a web address, now or when a report is made, and nothing
  serves it except the reports themselves. The PDF from the Center is the preview.
- Each change is audited (*Report branding changed*): the name before and after, or the logo's type, size, dimensions
  and SHA-256, never the image.

Branding appears on reports only. The console's own name and colours stay under the rest of Settings → Branding.

Changing report branding does not ask you to confirm it is you: it is a Platform Admin's, prints only on reports and
is audited.

## Branding per customer (the customer's page)

From 0.135 a customer's page has a **Report branding for this customer** card, at the end of its Overview. Its name
and logo replace the MSP's at the top of that customer's reports.

- **Who may set it**: a Platform Admin, or a Business Owner of that customer. Never a technician, whatever their
  assignment allows, and never a Business User. For anyone else the card is not drawn, and the server refuses the
  request before it reads an uploaded file.
- **The logo** follows the same rule as the MSP's: a PNG or JPEG judged by its content, at most 256 KB and 2,000
  pixels a side, stored by Rem0te and never loaded from a web address. Nothing serves it except the reports.
- **The preview** in the card is drawn in your browser from the file you chose, before it is uploaded. Once
  uploaded, **Download PDF** in the Center on that customer is the preview.
- Each change is audited (*Customer report branding changed*), on that customer: the name before and after, or the
  logo's type, size, dimensions and SHA-256, never the image. It does not ask you to confirm it is you.
- **Remove logo** removes the logo; saving the name empty removes the name. The branding is deleted with the
  customer.

**Which branding a report uses:**

| The report is about | It prints |
|---|---|
| One customer, or one of its sites, with a name or logo of its own | The customer's name and logo, taken together. A customer name with no logo prints no logo (never the MSP's). |
| One customer, or one of its sites, with nothing of its own | The MSP's name and logo |
| Every customer | The MSP's name and logo |
| Anything, with no branding set anywhere | No name and no logo |

**Does the MSP's name still appear?** Yes. On a customer-branded report the name at the top is labelled *Prepared
for*, and every page's footer says *Prepared by* the MSP's name, then *Rem0te* and the level. The MSP's logo is not
drawn. If the MSP has no name set, the footer is the ordinary one. This holds for downloaded and scheduled reports
alike, and the same report data still gives the same file.

## Scheduling one (Reports → Scheduled reports)

**Security & Compliance (PDF)** is one of the [scheduled reports](email.md#scheduled-reports-reports--scheduled-reports),
offered to anyone who has View security. **Schedule this report** on the Center opens the form with the report and
the level chosen. Everything about schedules holds as for the other reports:

- set up by a Business Owner of the customer, or a Platform Admin; creating or changing one asks you to confirm it
  is you;
- sent only to **confirmed** addresses of the schedule's own customer;
- each period claimed before anything is sent, so a restart never sends it twice;
- a `notifications` containment pause stops the send, and the period is recorded as blocked;
- at every send the owner's access is rebuilt from the database. If they lost it, or no longer have View security,
  nothing of the report is sent, the recipients are told, and the schedule switches off.

With **Attach the report as PDF** ticked, the email carries the same PDF **Download PDF** gives, made as the owner and
audited as above, naming the schedule. Unticked, the email only links to the Center. The report is the current
scores and findings when it is sent, not a period: the email's period is when it was sent.

### The findings and device-score exports (0.135)

The same form also offers **Security findings (CSV or JSON)** and **Security device scores (CSV or JSON)**: the files
the Center's **Export CSV** and **Export JSON** buttons give, sent on a schedule. Everything above holds, plus:

- **Format**: CSV (the default) or JSON. Each report offers only its own formats: the PDF report is PDF, the other
  scheduled reports are CSV, and asking for anything else is refused, never swapped.
- **Filters** (findings only): status, severity, category and (0.138) control, the same as on the Center's findings
  page. The **Control** list is the Center's own list of controls, narrowed to the category when one is chosen;
  choosing another category clears a control outside it. Device scores take none; choose a site to narrow them.
- The file is made **as the owner**, through the Center's own export: every row, formula-looking cells made safe for
  a spreadsheet, the JSON's *aligned with* statement.
- **Never cut short.** An export over 10,000 rows is refused, as a download is. That period is recorded as failed,
  the recipients get a note that it had more than 10,000 rows, with no file, and the schedule stays on. Narrow it with
  a filter or a site.
- Each one sent is audited (*Report exported*) before the email leaves: the report, format, row count, filters, the
  schedule and how many addresses it went to, never a name or evidence.

### The vulnerability exports (0.146)

The form also offers **Vulnerabilities by CVE (CSV or JSON)** (`security-vulnerabilities`) and **Vulnerabilities by
device (CSV or JSON)** (`security-vulnerable-devices`): the files the Vulnerabilities page's **Export CSV** and
**Export JSON** give, sent on a schedule. Everything above holds, and:

- **One filter each.** The CVE list may be narrowed to **known exploited only** (the CISA KEV catalogue, when that
  feed is on); the device list to one exposure: *Exposed*, *None reported*, *Unknown* or *Not assessed*. Nothing
  else is taken: a filter of the other export, a findings filter or an unknown value is refused, never repaired, and
  the database refuses them too.
- The file is made **as the owner**, through the Vulnerabilities page's own export, and is refused above 10,000 rows
  as a download is. A device whose exposure is not known stays *Unknown* in the file, never "none reported".
- Each one sent is audited (*Report exported*) before the email leaves, naming the schedule, and the email links to
  the Vulnerabilities page with the same view.

The Vulnerabilities page has **Schedule this export** beside each list's export buttons, as below.

### The third-party exports (0.152)

The form also offers **Third-party applications: possible CVEs by product** (`security-third-party`) and **by
device** (`security-third-party-devices`), CSV or JSON: the files the Third-party (possible) view's export buttons
give ([vulnerabilities](vulnerabilities.md)). Everything above holds, and:

- **Every row says `possible`.** The matches come from a guessed product name and version and are never counted as
  exposed; the file says so in every row and, as JSON, in its statement.
- **One filter**, on the device list only: one third-party state (*Possible*, *None found*, *Unknown*, *Not
  applicable*). The product list takes none. Anything else is refused, never repaired, and the database refuses it
  too.
- The file is made **as the owner**, through the view's own export, refused above 10,000 rows, and audited before
  the email leaves, naming the schedule. The email links to the Vulnerabilities page.

### The end-of-support exports (0.251)

The form also offers **Application end of support by product line** (`security-app-lifecycle`) and **by device**
(`security-app-lifecycle-devices`), CSV or JSON: the files the End of support view's export buttons give
([vulnerabilities](vulnerabilities.md#exporting-and-scheduling-it-0251)). Everything above holds, and:

- **Lifecycle reporting, not vulnerability management.** Each row has its state, dates and the vendor's page.
  Unknown stays Unknown (no count, never 0 and never supported).
- **One filter**, on the device list only: one state (*Past end of support*, *Ending soon*, *None found*,
  *Unknown*, *Not assessed*). The product-line list takes none. Anything else is refused, never repaired, and the
  database refuses it too (migration 0199).
- **A customer or every customer**, not a tenant: the tenant level stays the Center's three reports.
- The file is made **as the owner**, through the view's own export, refused above 10,000 rows, and audited before
  the email leaves, naming the schedule. The email links to the Vulnerabilities page.

### Schedule this export (0.138)

The Center's findings page has **Schedule this export** beside **Export CSV** and **Export JSON**, and so does the
device list on the Center's main page. It opens Scheduled reports with the form already filled in from what you are
looking at:

- the report (findings or device scores) and its customer and site;
- for findings, the status, severity, category and control you filtered by;
- CSV, the first of the export buttons (choose JSON in the form), with **Attach the export** ticked.

It only fills the form. **Nothing is saved** until you choose who receives it and select **Create**, which asks you
to confirm it is you and is checked by the server like any other schedule. Anything in the address that is not one
of the Center's own values (an unknown status, a control the Center does not list, a format the report does not
offer) is left out of the form, never kept.

The link is shown only to someone who may create that schedule, as the server says: the same answer the Scheduled
reports page reads for that customer. A technician or a Business User, who cannot own a schedule, does not see it.
**Schedule this report** beside **Download PDF** works the same way.

### One tenant's report (0.150)

A Platform Admin may also schedule one **tenant's** report. In the **Customer** list, choose **One tenant** and then
the tenant. **Schedule this report** and **Schedule this export** at a tenant's level on the Center fill this in for
you. Everything above holds, and:

- **Only the Center's three reports**: Security & Compliance (PDF), Security findings and Security device scores. A
  tenant's schedule names no customer and no site. The vulnerability exports and the 0.32 reports are not offered
  for a tenant, because their reads take none. The server refuses each of these, and so does the database.
- **A Platform Admin's only.** Anyone else who names a tenant gets "Tenant not found", whether listing or creating.
  At every send the owner is checked again. If they are no longer a Platform Admin, nothing is sent, the recipients
  are told, and the schedule switches off.
- **The same file as the Center's own** at that tenant's level, made as the owner: every customer of that tenant,
  and nothing of another tenant's. Its audit row (*Report exported*) carries the tenant id among its filters. A
  tenant's PDF uses the MSP's branding and says *Tenant:*.
- **Sent to the platform-wide confirmed list**, as every-customer schedules are.
- **It never moves.** A schedule cannot change between a tenant, a customer and every customer; create a new one.

### Saved findings filters and delivery history (0.174)

The findings page has **Saved filters** for its status, severity, category and control (checked by the Center's
own rules, View security needed), and a scheduled findings export can fill its filters from one. Each schedule's
**Deliveries** shows its recent runs and why one failed, including `EXPORT_TOO_LARGE`, read-only; addresses only
for someone who may set the schedule up. See [Reports](reports.md#saved-filters-0174).

## How far this has been tested

| | Real devices | Simulated | Integration |
|---|---|---|---|
| The PDF writer, the logo rule and the report layout | — | Every rule (`unit-security-reports.mjs`, in CI), the file read back by a small reader with no PDF library | — |
| The embedded font (0.151): Cyrillic, Greek and other non-Latin names, a missing letter as U+FFFD, Latin-only reports unchanged | **No** | The font reader and subsetter, the text read back through the font's map (`unit-pdf-unicode.mjs`, in CI) | Real API and database, a site named in Cyrillic, Greek and Chinese (`e2e-security-reports.mjs`) |
| The route, the permission, scoping, branding, the audit, a scheduled delivery with the PDF attached, the pause and an owner who lost access | **No** | — | Real API and database, a loopback mail server (`e2e-security-reports.mjs`) |
| The third-party section (0.156): "possible" on every row, Unknown in words, the same bytes with no section, the 500-row refusal; the download with the feed on and off and its audit flag and count | **No** | The layout and the bound (`unit-third-party-pdf.mjs`, in CI) | Real API and database, a loopback NVD stand-in (`e2e-vuln-apps.mjs`) |
| The end-of-support section (0.251): the reporting sentence, the checked date, Unknown in words, every vendor page; the download through the same scope | **No** | The layout (`unit-app-lifecycle-exports.mjs`, in CI) | Real API and database, synthetic inventories (`e2e-app-lifecycle.mjs`) |
| Scheduled end-of-support exports (0.251: formats, the one state, refusals past the API, the delivery and its audit) | **No** | The formats and filters (`unit-app-lifecycle-exports.mjs`, `unit-report-exports.mjs`, `unit-schedule-export-link.mjs`, in CI) | Real API and database, a loopback mail server (`e2e-report-exports.mjs`) |
| The button and the branding card | **No** | — | The browser suite (`e2e-ui.mjs`), with an accessibility check |
| Scheduled CSV and JSON exports (formats, filters, the 10,000-row refusal, the audit) and branding per customer (who may set it, the logo rule, which branding a report uses) | **No** | Formats, precedence and the PDF read back (`unit-report-exports.mjs`, in CI) | Real API and database, a loopback mail server (`e2e-report-exports.mjs`) |
| The customer branding card and the export choices in the schedule form | **No** | — | The browser suite (`e2e-ui.mjs`), with an accessibility check |
| Schedule this export and the control filter (who sees the link, the filled form, unknown values dropped, the control saved, edited and refused) | **No** | The link and the picker (`unit-schedule-export-link.mjs`, in CI) | Real API and database (`e2e-report-exports.mjs`); the browser suite (`e2e-ui.mjs`), with an accessibility check |
| Scheduled vulnerability exports (0.146: formats, the one filter each, refusals, the delivery and its audit) and their link | **No** | The formats and filters (`unit-report-exports.mjs`, `unit-schedule-export-link.mjs`, in CI) | Real API and database, a loopback mail server (`e2e-report-exports.mjs`); the browser suite (`e2e-ui.mjs`) |
| Saved findings filters and the delivery history (0.174: who sees which, refusals, the audit, addresses hidden from readers) | **No** | The rules and the closed codes (`unit-report-workflows.mjs`, in CI) | Real API and database (`e2e-report-workflows.mjs`); the browser suite (`e2e-ui.mjs`) |
| One tenant's schedule (0.150: who may, the three reports, refusals, the delivery with only that tenant's devices, an owner who lost access) and its link | **No** | The link and the reports (`unit-schedule-export-link.mjs`, `unit-fleet-aggregates.mjs`, in CI) | Real API and database, a loopback mail server (`e2e-fleet-aggregates.mjs`); the browser suite (`e2e-ui.mjs`) |

The PDFs were also opened in Chromium's PDF viewer during development, including (0.151) one with Cyrillic, Greek
and Chinese names. **No PDF report has been sent to a real
customer, and no scheduled export or customer-branded report either.** `check-security-invariants.mjs` §123, §127,
§130, §138, §143 and §148 check the rules on this page.
