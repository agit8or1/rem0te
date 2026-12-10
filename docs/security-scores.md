# Security and health scores

From 0.122 every device has two scores out of 100, shown on its **Security** tab: the **Security Posture Score** (how
its security controls judge) and the **Endpoint Health Score**, named *Endpoint Health* in the console from 0.170, *Device health* before it (whether it is
reporting, has disk, is not overloaded, runs a current agent and has not been crashing). They are independent and
are never added together. This is the first part of phase S2 of the Security & Compliance Center
([design](https://github.com/agit8or1/rem0te/blob/main/docs/security-center-design.md)). From 0.123 the
[Security & Compliance Center](security-center.md) rolls them up per customer and site; configurable weights come
later.

A score is shown, never acted on. Nothing alerts, ticks, enforces or sends anything because of a score.

**No score has been computed from a real Windows fleet.** The security findings behind the posture score have never
run on real Windows either ([Security findings](security-findings.md)).

## The one rule: a missing fact is never a number

- A control that is **unknown**, **stale** (older than its freshness limit, four days), **excepted** or
  **unsupported** never counts as passing, and never as failing. It only lowers **coverage**. An excepted control
  is a failing one someone accepted the risk of until a date ([security exceptions](security-exceptions.md), 0.124);
  the score and its daily row count excepted controls apart.
- [Vulnerabilities](vulnerabilities.md) (0.125) are not part of either score.
- A health fact the server does not have, or has only an old copy of, is left out. It lowers coverage, never the
  score.
- **Below 50% coverage there is no score.** The console says *Not enough evidence*, not a low number.

## Security Posture Score

Each of the security controls in [Security findings](security-findings.md) belongs to one of nine categories. A
category's score is the severity weight of its passing controls divided by the severity weight of its decided
(passing or failing) controls. A critical control weighs 10, high 6, medium 3 and low 1.

The overall score is the weighted mean of the category scores, over only the categories that decided anything, with
their weights scaled back up to 100. A category with nothing decided is left out; it does not count as zero.

| Category | Default weight |
|---|---|
| Antivirus and protection (`endpoint_protection`) | 18 |
| Identity and accounts | 15 |
| Patching | 15 |
| Network | 12 |
| Encryption | 12 |
| Hardening | 10 |
| Logging | 6 |
| Applications | 6 |
| Configuration | 6 |

The weights are Rem0te's defaults: the directive names the categories but not the numbers. From 0.141 a customer
can set its own (see [Score weights](#score-weights)); a customer that never did scores exactly as before.

**A failed critical control caps the score at 49**, the top of the Critical band, whatever the rest says (a customer
may lower that cap, never raise it). The
critical controls are Defender real-time protection, the Public firewall profile, BitLocker on the Windows volume and
User Account Control. A critical control that is stale does not cap the score, because it is not known to be failing
now. A critical control can never be excepted (0.124).

Only Windows is assessed. On a Mac or a Linux computer every control is *unsupported*, so nothing applies and there
is no posture score. That is not a failure.

### Known exploited vulnerabilities (0.141)

When a Platform Admin has switched the CISA KEV feed on ([Vulnerabilities](vulnerabilities.md)), one more input
counts in the **Patching** category: *Known exploited vulnerabilities (CISA KEV)*. It weighs as a critical-severity
control (10), because a known exploited CVE is the one most likely to be used against a customer, but it is not one
of the named critical controls: it never caps the score and cannot be excepted.

| The feed and the device | The factor |
|---|---|
| The KEV feed is off (the default) | **Not a factor.** No input at all: the score, coverage and confidence are exactly what they were |
| On, but not fetched yet or older than three days | Unknown: it lowers coverage, never the score |
| On and fresh; no Windows Update scan in the last 36 hours, or an agent before 0.118 | Unknown |
| On and fresh; the scan names at least one CVE the catalogue lists | **Fail** |
| On and fresh; the scan names none the catalogue lists | Pass |
| Not Windows | Not assessed (unsupported) |

Only a fresh scan counts, and only the CVEs it names that the catalogue lists; a stale scan's CVEs are unconfirmed
and never counted. EPSS does not move the score. The device's Security tab shows the factor and why, in words.

## Score weights

From 0.141 a customer can set how much each of the nine categories counts, and lower the critical cap. On
*Security & Compliance*, open the customer: the **Score weights** card shows the weights in force, whether they are
Rem0te's defaults, and the cap.

- **A closed list.** Exactly the nine categories, each a whole number from 0 to 50, adding up to exactly 100. A missing
  or unknown category, a fraction, or a total other than 100 is refused, never adjusted. No category may carry more
  than 50, so at least two always count. A category weighed 0 neither raises nor lowers the score.
- **The cap only goes down.** It is a whole number from 0 to 49; 49 is the default.
- **Who.** Anyone with *See the Security & Compliance Center* reads them. Changing them needs *Configure security*
  (`security:configure`) over every device of the customer (a Business Owner or a Platform Admin, or a technician
  whose assignment reaches the whole customer), may ask you to confirm it is you (*Settings → Confirm it is you*,
  *Security score weights*, off by default), and is recorded in the audit log as
  `SECURITY_SCORE_WEIGHTS_CHANGED` with the revision, the digests before and after and the numbers (never a name).
- **Revisions.** Each change is a new revision; a revision is never edited or deleted. *Use the defaults* is a
  revision too. If someone else changed them since you opened the card, saving is refused (`WEIGHTS_CHANGED`).
- **History is never recomputed.** Every daily row from 0.141 stores the digest of the weights it was computed with
  (`weightsDigest`; rows from before are null, which means the defaults). A change applies from the next snapshot.
  The Security tab notes when the weights changed inside its 90 days, and the customer's roll-up says how many
  devices' latest snapshot was scored with other weights. The roll-up itself is unchanged: it averages each device's
  stored score.

`GET /api/v1/security/score-weights?customerId=` (security:view) and `PUT /api/v1/security/score-weights`
(security:configure) are the routes; the body is `{ customerId?, categories, criticalCap, expectedRevision }` or
`{ customerId?, default: true, expectedRevision }`.

## Endpoint Health Score

Built only from what the server already stores:

| Input | Weight | Counted when | Score |
|---|---|---|---|
| Reporting | 25 | it has ever reported | 100 inside the 30-minute heartbeat window, 60 within a day, 25 within a week, 0 after |
| System disk space | 20 | the live sample is under a day old | 100 at 20% free or more, 75 at 10%, 30 at 5%, 0 below |
| Processor and memory | 15 | a sample in the last day | the mean over the last day: processor above 90% is 20, above 75% is 60; memory above 95% is 20, above 85% is 60; the worse of the two |
| Agent version | 15 | the version is known, and reported within a week | 100 at this server's minor version or newer, 75 up to five minor versions behind, 40 up to twenty, 10 beyond |
| Watched services | 10 | a monitor watches a service, reported within a day (Windows) | the share of watched services that are running (missing and disabled ones are left out) |
| Pending restart | 10 | Windows Update said, within a week (Windows) | 100 if no restart is pending, 40 if one is |
| Unexpected shutdowns | 5 | the *Unexpected shutdowns* check ran within a week (Windows) | 100 if none, 50 for some, 0 for repeated ones or blue screens |

The score is the weighted mean of the inputs that were counted. On a Mac or a Linux computer the three Windows inputs
do not apply, so they do not lower coverage.

### Backups and open alerts: only for someone who may see them (0.141)

Two more inputs count, but only in the score shown to a person who may see them:

| Input | Weight | Counted for | Score |
|---|---|---|---|
| Backups | 10 | someone with *View backups*, when a backup is linked to the device and its provider reported within two days | per linked backup: 100 backed up inside its window, 25 stale, 0 failing, at most 60 after a failed restore drill; the worst one |
| Open alerts | 10 | someone with *View alerts*, when the device has reported within a day | 100 with none open, 90 information only, 60 a warning, 20 a critical alert |

They are read through the backups and monitoring pages' own rules, as the person reading: the same backups and
alerts that person can open. For anyone else they are **not included**: not an input, no weight, no coverage, and the
tab says they are not included and which permission they need. A device with no linked backup has no backup input; a
backup with no result yet lowers coverage, never the score.

**They are never stored.** The score is shown to anyone with *View devices*, and the daily row feeds the roll-ups,
the band changes, the security webhooks, the PDF reports and the public API, which reach people who may not see
backups or alerts. So the daily row is always the score **without** them, and the Security tab, when it includes them,
also shows the stored figure. A backup or an alert can never be read back out of history.

**What is not measured yet:**

- **Disk health (SMART), battery and temperature.** No collector reads them.
- **Unexpected shutdowns** are counted only when someone has run the check in the last week: it is not on a schedule.

## Bands

| Band | Score |
|---|---|
| Excellent | 90–100 |
| Good | 80–89 |
| Needs Attention | 70–79 |
| Poor | 50–69 |
| Critical | 0–49 |

## Coverage, freshness and confidence

- **Coverage** is what was measured out of what applies. For posture it is decided controls ÷ applicable controls
  (not applicable and unsupported controls are neither). For health it is the weight of the counted inputs ÷ the
  weight of the inputs that apply.
- **Freshness** is the age of the oldest evidence that counted. Reporting is the server's own knowledge and is always
  current.
- **Confidence** is:
  - **high** with at least 80% coverage and nothing that counted older than two days;
  - **medium** with at least 65% coverage and nothing older than four days;
  - **low** otherwise, and always when there is no score.

  The console shows the reason in words, for example *Medium: 72% of what applies was measured, and the oldest
  evidence that counted is 5 hours old.*

## History

Once a day per device the server keeps both scores, their bands, coverage and confidence, one row per UTC day. The
row is written by a sweep every ten minutes and refreshed when it is six hours old, and only today's row is ever
written: a past day is never changed, and the database refuses it. A device with not enough evidence that day keeps
a row with no number. The Security tab draws the last 90 days with the same chart as Performance: a day with no row
is a gap, and a day with no number breaks the line.

A device moved to another customer, or back into the unassigned pool, leaves its score history behind, as it leaves
its findings. A device in the pool has no history.

The history is kept for 400 days (0.139, the owner's decision): the [retention sweep](data-retention.md) deletes
days older than that, except each device's newest row, which is kept at any age because the next day's band change
and the drift alerts' freshness read it. The window is fixed in the code and cannot be changed from the console.
Band changes are kept for the same 400 days (0.144): a move older than that is deleted, except the newest move of
each device's posture and health score, which is kept at any age.

### Band changes (0.134)

When the sweep writes a device's row and its posture or health band differs from the device's newest earlier row,
the server also records the band change: which score, the band before, the band after, and when. *Not enough
evidence* is a band of its own here: a device losing its evidence is recorded as moving to *not enough evidence*,
never as passing and never as a certain drop. A device's first row is not a change. The record is kept, never
edited, and leaves with a device that moves to another customer, like the rest of its history.

The device's Security tab lists them under **Score band changes** (0.136): the last 90 days, newest first, at most
100 (it says so when older ones were left out). Each row names the score, the band before and after in words (*Not
enough evidence* included) and the direction: *Better*, *Worse*, or *Direction unknown* whenever *not enough
evidence* is on either side. A move inside a band is not listed. They are also sent as
`score.band_changed` to any [security webhook](security-webhooks.md) that asks for it, with direction `better`,
`worse`, or `unknown` whenever *not enough evidence* is on either side.

`SCORE_SWEEP=off` in the API's environment stops the daily rows in that API; the live scores still work, and the
trend has gaps. It is meant for test stacks. *Admin → Security* flags it when it is set.

## Reading them

`GET /api/v1/endpoints/:id/security-score` returns both scores with their bands, coverage, freshness, confidence
and reasons, the posture score's categories and the health score's inputs, and the last 90 daily rows. From 0.141 it
also returns the weights used (`weights`), the KEV factor (`vulnerability`), the health score as stored
(`storedHealth`), the inputs this reader may not see (`health.notIncluded`), and each history row's weights. It needs
*View devices* and sees only devices you can see; any other device is a 404, exactly as for its findings. There is
no write route.

`GET /api/v1/endpoints/:id/security-score/band-changes` (0.136) returns the band changes the Security tab lists, with
the same rule: *View devices*, only devices you can see, any other a 404, no write route.

## How far this has been tested

| | Real devices | Simulated | Integration |
|---|---|---|---|
| The rules on this page | — | Every rule, at its edges (`unit-security-scores.mjs`, in CI) | — |
| The live scores, the daily rows, the database's refusals and scoping | **No** | — | Real API and database, with findings and health facts written as the API writes them (`e2e-security-scores.mjs`) |
| The Security tab | **No** | — | The browser suite opens it, with an accessibility check (`e2e-ui.mjs`) |
| The band change list (0.136): its scope, bound and words | **No** | — | Real API and database (`e2e-security-kev-events.mjs`); the browser suite opens it (`e2e-ui.mjs`) |
| Band changes (0.134) | **No** | Every rule (`unit-security-webhook-events.mjs`, in CI) | The real score sweep, with findings written as the API writes them (`e2e-security-webhook-events.mjs`) |
| Score weights, the KEV factor, backups and alerts (0.141) | **No**; no weights have been used on a real fleet | Every rule (`unit-security-score-weights.mjs`, in CI) | Real API and database: weights changed and refused, the daily digest, the factor with the feed off, fresh and stale, alerts for one reader and not another (`e2e-security-score-weights.mjs`); the browser suite drives the card (`e2e-ui.mjs`) |

`check-security-invariants.mjs` §115, §126, §128 and §133 check the rules on this page.
