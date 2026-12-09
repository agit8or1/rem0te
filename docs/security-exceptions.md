# Security exceptions

From 0.124 a failing [security finding](security-findings.md) can carry an **exception**: a recorded decision that
its risk is accepted, by whom, why, where and until when. It is part of phase S2 of the Security & Compliance Center
([design](https://github.com/agit8or1/rem0te/blob/main/docs/security-center-design.md), §3.3 and §3.11).

An exception is a record, never a fix. **An excepted finding keeps its real status (Fail)** and is shown with an
*Excepted until &lt;date&gt;* badge beside it. It is never shown as passing and never counted as passing.

**No exception has been used on a real fleet.** The findings underneath have never run on real Windows either.

## What an exception does

- **The finding keeps its status.** The device's Security tab and *Security findings* still say *Fail*, with the badge
  beside it. The Center's *Fail* count still includes it; the *Excepted* filter and count show how many of those
  failures someone accepted.
- **The posture score leaves it out.** An excepted control is neither passed nor failed: it carries no penalty, and it
  is not passing either, so the pass count does not move and **coverage falls** (an excepted control is one the score
  has no verdict on). A device with many exceptions can drop to *Not enough evidence*. See
  [security and health scores](security-scores.md).
- **It is counted apart.** The live score, the daily history row, the Center's roll-ups by customer and site, and the
  exports each carry an *excepted* count.
- **It ends on its own.** When it expires, or (for one device) when the evidence changes, it ends. Nothing extends an
  exception: grant a new one.

## What can be excepted

- **Only a failing finding.** An unknown or stale finding needs evidence, not acceptance; run the checks again. A
  passing one needs nothing.
- **Never a critical control.** These are fixed, not accepted:

  | Control | Why |
  |---|---|
  | Antivirus real-time protection | A computer with it off runs whatever it is given. |
  | Firewall on: Public profile | The profile Windows uses on networks it does not trust. |
  | Windows volume encrypted with BitLocker | A lost or stolen computer gives up everything on it. |
  | User Account Control on | Without it every program a user starts runs with their full rights. |

  The console does not offer *Accept risk…* on them, and the server refuses them (`CONTROL_NOT_EXCEPTABLE`).

## Where it applies

An exception is granted from one finding and records that finding's **evidence fingerprint**: the control, the status
and the exact facts the check decided on, nothing about which computer. It holds on a device only while that device's
current, fresh, failing finding has exactly that fingerprint.

| Applies to | Holds on | Ends when the evidence changes? |
|---|---|---|
| **This device** | that device | Yes: a changed fingerprint ends it (*Evidence changed*). |
| **A device group** | each member whose evidence is the same | No: it stops holding on a device whose evidence differs. |
| **The whole customer** | each device of the customer whose evidence is the same | No, as for a group. |

An exception never crosses a customer. When several hold on one finding, the device's own is shown first, then a
group's, then the customer's; within one scope, the one that lasts longest.

## Who may grant and end one

Reading exceptions needs **See the Security & Compliance Center** (`security:view`), and shows only the devices you can
already see. A group or customer-wide exception is listed only to someone who can see the whole customer.

Granting and ending need **Accept security risks and set security policies** (`security:configure`):

- A **Business Owner** and a **Platform Admin** hold it. It implies nothing else.
- It is in no default, legacy role or technician preset. A Business Owner can turn it on for a Business User under
  *Users*; that user may then except only a device they can see, never a group or the whole customer
  (`SCOPE_TOO_WIDE`). A technician needs an assignment that carries it, on every computer of the customer for a group
  or customer-wide exception.

## Granting one

On the device's **Security** tab, or on **Security → Security findings**, *Accept risk…* appears beside a failing
finding when you may grant one and the control can be excepted. The dialog asks for:

- **why the risk is acceptable**, 3–500 characters;
- **when it expires**: 90 days by default, a year at most;
- **where it applies** (when you can see the whole customer): this device, a group the device is in, or every device of
  the customer.

It may then ask you to confirm it is you (*Settings → Confirm it is you*, **Security finding exceptions**, off by
default). The grant is recorded in the audit log as `SECURITY_EXCEPTION_GRANTED` with the ids, the control, the scope,
the expiry and the fact that a reason was given; **the reason itself is kept with the exception, never in the audit
log**.

One exception per control and scope at a time: end the current one before granting another.

## Ending one

**Security → Security exceptions** lists active exceptions (and, with *Show*, ended ones), with the reason, the scope,
the expiry and who granted each. *End early* asks you to confirm and ends it at once; it never asks you to confirm it is
you. The server ends the others:

| Ended | When |
|---|---|
| *Ended early* | someone with `security:configure` ended it. |
| *Expired* | its expiry passed. It stops holding at that moment, and the score sweep records the end within minutes. |
| *Evidence changed* | a one-device exception whose device now reports different evidence. Checked after the device's findings are assessed, and by the score sweep. |

Each end is recorded as `SECURITY_EXCEPTION_ENDED` with its cause. An exception is never edited and never deleted; the
database refuses both.

## Reminders before it expires (0.133)

Rem0te e-mails a reminder **14, 3 and 1 days** before an exception expires, so someone can fix the control or grant a
new exception before the failure counts again. The rules:

- one reminder per threshold, and only the smallest one crossed: an exception first seen two days before it expires
  gets the 3-day reminder, not three at once;
- none for a threshold the exception never lived past: one granted for two days gets only the 1-day reminder;
- never twice. Each threshold is claimed in the database before the mail is sent, so it goes once per exception
  whatever the number of API processes;
- an exception that has ended or expired gets none.

**Who gets it.** Confirmed addresses only (**Settings → Email**, *Recipients*): the Platform Admins' addresses on the
global list, and the business's Business Owners' addresses on that business's list. An address that is not confirmed,
an address on the list that is not a Platform Admin's or an owner's, and another business's list get nothing.

**What it says.** The exception's id, the control, the scope (with the device or group id) and when it expires. It
**never includes the reason** recorded for the exception. Each claim is recorded in the audit log as
`SECURITY_EXCEPTION_REMINDED`, with the same ids, the threshold and how many people were sent it, never the reason.

**When it is held.** A `notifications` containment pause on the business (or a global one) holds reminders, and so does
outbound e-mail being switched off: nothing is claimed, and the reminder goes once that ends, if it is still due. The
reminders run from the score sweep, right after it ends expired exceptions; `SCORE_SWEEP=off` stops both. There is no
separate switch.

**The webhook event (0.134).** The same three moments are also sent as `exception.expiring` to any
[security webhook](security-webhooks.md) that asks for it, with the exception's ids, control, scope, expiry and
`threshold_days`, never the reason. It follows the same rules for which thresholds count (none the exception never
lived past, none once it has ended), but it does not depend on the e-mail: **it is sent even when outbound e-mail is
off**, because the webhook is a destination of its own and holding it for a mail server nobody configured would
hide it. A `notifications` pause holds it, as it holds every webhook delivery.

## API

| Route | Needs |
|---|---|
| `GET /api/v1/security/exceptions?state=active\|ended\|all&customerId=&page=` | `security:view` |
| `POST /api/v1/security/exceptions` `{ findingId, scope?, groupId?, reason, expiresInDays? }` | `security:configure`; may ask to confirm it is you |
| `POST /api/v1/security/exceptions/:id/revoke` | `security:configure`; never asks |

Refusals: `CONTROL_NOT_EXCEPTABLE`, `FINDING_NOT_FAILING`, `BAD_REASON`, `BAD_EXPIRY`, `BAD_SCOPE`, `SCOPE_TOO_WIDE`,
`NOT_IN_GROUP`, `EXCEPTION_EXISTS`, `EXCEPTION_ENDED`. Another customer's finding or exception is a 404.

## Not yet

- No approval by a second person.
- Exceptions on Linux and macOS findings wait for those checks (S3).
- Exceptions for a vulnerability (a CVE) are separate, with the same rules: see [Accepted risk](vulnerabilities.md#accepted-risk-vulnerability-exceptions-0143) (0.143).
