# Security webhooks

From 0.132 Rem0te can send security events to a PSA or another tool you run: a control that starts failing on a
device, an exception granted, about to expire or ended, a device that drifts out of a security policy, a device's
security score moving to another band. Each event is a small JSON
document signed with a secret only you and the receiver know. It is the push side of the
[security read API](PUBLIC-API.md): the API answers questions, webhooks tell you when something changed.

Webhooks are **off until you add one**. Nothing is sent before that. Nothing that happened before a webhook was
added or switched on is sent to it.

## Who can set one up

**Security → Security webhooks**. It needs the *Configure security* permission (`security:configure`) over the whole
customer: a Business Owner, a Platform Admin, or a technician whose grant covers every device of the customer and
carries the permission. A grant that names some devices only is refused (*SCOPE_TOO_WIDE*), because a webhook sends
events about every device of the customer.

A customer has at most five webhooks. Adding one, or changing its address, secret, events or label, can ask you to
confirm it is you (*Settings → Confirm it is you → Security webhooks*, off by default). Switching one off, deleting
one, **Send test** and **Resend** never ask. Every change is in the audit log, recorded by the receiver's host name. The URL, the
secret and the label are never recorded there.

## The address and the secret

- **The URL** must be `https://` with a public host name: no IP address, no `localhost` or internal name, no user
  name or password in it. It is checked again on every send: the name is resolved and the address judged each time,
  the connection is made to the address that was checked, the certificate must be valid, and a redirect is never
  followed.
- **The signing secret** is 16 to 256 printable characters with no spaces. **Generate** makes a random 64-character
  one in your browser. Give the same secret to the receiver before you save, because Rem0te never shows it again. It
  is stored encrypted.
- **A new URL needs a new secret.** You can replace the secret on its own at any time.
- After saving, the page shows only the host. Deleting a webhook erases its URL and secret. Its delivery log and
  the audit log are kept.

## The events

| Event | Sent when | `data` carries |
|---|---|---|
| `finding.status_changed` | A security control on a device starts failing, or stops failing (to pass, unknown or not applicable). Changes between pass and unknown are not sent. | `device_id`, `control_id`, `category`, `severity`, `critical`, `from_status`, `to_status`, `checked_at` |
| `exception.granted` | Someone accepts the risk of a failing control ([exceptions](security-exceptions.md)). | `exception_id`, `control_id`, `scope`, `device_id`, `group_id`, `expires_at` |
| `exception.ended` | An exception ends: `revoked`, `expired` or `evidence_changed`. | the same, plus `cause` and `ended_at` |
| `policy.drift` | A device becomes, or stops being, *not compliant* or *in conflict* under a [security policy](security-policies.md). A policy first covering a compliant device is not sent. | `policy_id`, `revision`, `device_id`, `from_state`, `to_state` |
| `exception.expiring` (0.134) | An open exception reaches 14, 3 or 1 days before it expires: the same three moments as the [mail reminder](security-exceptions.md). One that was granted for less than a threshold is not sent for it; an ended one is not sent. | the same as `exception.granted`, plus `threshold_days` (14, 3 or 1) |
| `score.band_changed` (0.134) | A device's posture or health [score](security-scores.md) moves to another band at the daily score snapshot. | `device_id`, `score` (`posture` or `health`), `from_band`, `to_band`, `direction`, `scores_version`, `changed_at` |
| `kev.exposure_changed` (0.136) | A device becomes exposed to a CVE on CISA's [Known Exploited Vulnerabilities](vulnerabilities.md) list, or stops being exposed to one. Only while the KEV feed is on and fresh, and only from a decided Windows Update scan. | `device_id`, `cve_id`, `exposed`, `cause`, `kev_date_added`, `kev_due_date`, `known_ransomware`, `scanned_at`, `changed_at` |
| `remediation.closed` (0.156) | A PSA's [fix request](PUBLIC-API.md) closes: someone dismisses it in the console, or it resolves itself because its finding next reads a fresh pass. | `request_id`, `device_id`, `control_id`, `category`, `severity`, `critical`, `state` (`dismissed` or `resolved`), `requested_at`, `closed_at`, `pass_checked_at` |
| `webhook.test` | You press **Send test**. It cannot be subscribed to. | nothing (`{}`) |

Why only these eight: each is a change someone is likely to want a ticket for, and each is already recorded by the
Security & Compliance Center as history, so a webhook is a copy of that history and never a second judgement.

### `exception.expiring`

`occurred_at` is the threshold moment itself (`expires_at` minus 14, 3 or 1 days), and the event id is fixed by the
exception and the threshold, so it is sent once per threshold. It is **not** tied to the mail reminder: it is sent
even when outbound mail is off or nobody is subscribed to mail, because a webhook is its own destination. A
`notifications` pause holds it as it holds every delivery (it waits, and expires after 72 hours like any other).
It never carries the reason, who granted it or the evidence fingerprint.

### `score.band_changed`

The bands are `excellent`, `good`, `needs_attention`, `poor` and `critical`, plus **`not_enough_evidence`** when a score has
less than half its evidence (see [scores](security-scores.md)). `direction` is `better` or `worse` between two real
bands, and **`unknown` whenever either side is `not_enough_evidence`**: losing evidence is never a pass and never a
certain drop. A device's first snapshot is not a change and sends nothing. The event never carries the score number,
the coverage or the device name.

### `kev.exposure_changed`

Sent when the server records that a device's KEV exposure began or ended (see
[vulnerabilities](vulnerabilities.md#kev-exposure-history-0136)). `exposed` is `true` with `cause` `offered`: Windows
Update offers the device an update that fixes the CVE, and the CVE is on the KEV list. It is `false` with `cause`
`not_offered` (a fresh scan no longer offers a fix for it, usually because the update was installed) or
`kev_removed` (CISA took the CVE off the list). `kev_date_added`, `kev_due_date` (`YYYY-MM-DD`) and
`known_ransomware` are the KEV list's own facts, sent only when exposure begins, and `null` when it ends.
`scanned_at` is when the device's scan was taken; `changed_at` is when the server noticed.

**Nothing is sent while the KEV feed is off, has never been fetched, or is more than three days old, and nothing is
sent for a device whose scan is missing, more than 36 hours old or from an agent before 0.118.** Unknown is never "no
longer exposed": a device that stops reporting keeps its exposure open until a fresh scan says otherwise. The first
time a fresh feed meets a device's scan, every KEV CVE it is exposed to is sent as beginning, so switching the KEV feed
on can send a burst. From 0.137 the server notices right after a Windows Update scan arrives and right after the KEV
list is downloaded (for at most 500 devices a download), with the daily score sweep's visit (a device is visited when
its daily row is more than six hours old) as the backstop, so expect an event within the webhook sweep's next pass
after the scan or download, and at most about six hours later. Each change is sent once, whichever of those noticed
it. The event never carries the update's title, its KB number, the device's name or any CVE not on the KEV list.

### `remediation.closed`

Sent once when a fix request a PSA made (`POST pub/v1/security/findings/:id/remediation-requests`) closes. `state` is
`dismissed` when someone with *Configure security* dismissed it in the console, and `resolved` when the server closed
it because the finding read a fresh pass taken after the request (see [the public API](PUBLIC-API.md)).
`pass_checked_at` is that passing reading's time on a resolution and always `null` on a dismissal. `closed_at` is when
the request closed; `requested_at` when the PSA asked. Each close is recorded once, in the same database transaction
as the close itself, in an insert-only history the sending sweep reads, so an event is never sent for a close that did
not happen and a close is never sent twice. **It never carries the note or the reference the PSA sent, who dismissed
it, the device's name or the evidence.** A PSA that wants the request itself reads it back with the key that made it
(`GET pub/v1/security/remediation-requests/:id`). A request deleted by retention (400 days after it closed) takes its
close record with it.

**An event carries ids, listed values and times only.** It never carries a device name, a customer name, a person,
the evidence a finding was judged from, an exception's reason or a policy's name. Use the
[security read API](PUBLIC-API.md) with the ids to look those up, under its own key and scope. Each webhook gets
only its own customer's events.

## What a request looks like

```http
POST /hooks/rem0te HTTP/1.1
Content-Type: application/json
User-Agent: rem0te-security-webhooks/1
X-Rem0te-Event: finding.status_changed
X-Rem0te-Event-Id: 7d3c3b8e-7b7a-4c62-9d2e-2f4b9f1b3a10
X-Rem0te-Timestamp: 1765015200
X-Rem0te-Signature: sha256=5f0c…
X-Rem0te-Attempt: 1

{"id":"7d3c3b8e-7b7a-4c62-9d2e-2f4b9f1b3a10","type":"finding.status_changed","version":1,"sequence":42,
 "occurred_at":"2026-12-06T10:00:00.000Z","business_id":"cm…","data":{"device_id":"cm…",
 "control_id":"win.firewall.domain","category":"firewall","severity":"high","critical":false,
 "from_status":"pass","to_status":"fail","checked_at":"2026-12-06T09:59:41.000Z"}}
```

- `id` is the event id. Every try of the same event sends the same id and the same body, and so does a
  **Resend** (below), which adds `X-Rem0te-Resend: 1` (2, 3) and counts `X-Rem0te-Attempt` from 1 again.
- `sequence` counts up by one per event for each webhook. A gap means an event was dropped because the queue was
  full or it expired; the webhook's card counts both.
- Answer with any `2xx` within 10 seconds. Anything else, a timeout or a redirect is a failed try. Rem0te keeps the
  status code (or a short reason such as `TIMEOUT`), never the text of your answer.

## Checking the signature

The signature is HMAC-SHA256, keyed with your secret, over the timestamp, a full stop and the raw body:

```
X-Rem0te-Signature: sha256=<hex of HMAC-SHA256(secret, "<X-Rem0te-Timestamp>.<raw body>")>
```

A receiver should:

1. compute it over the **raw bytes** of the body, before parsing the JSON, and compare it in constant time;
2. refuse a timestamp more than five minutes from its own clock;
3. remember the event ids it has seen for at least as long and ignore a repeat. A retry after a lost answer sends the
   same id again, with a new timestamp and signature.

Node.js:

```js
import { createHmac, timingSafeEqual } from 'node:crypto';

export function verify(secret, headers, rawBody) {
  const ts = headers['x-rem0te-timestamp'];
  if (!/^\d{1,12}$/.test(ts ?? '') || Math.abs(Date.now() / 1000 - Number(ts)) > 300) return false;
  const want = Buffer.from(`sha256=${createHmac('sha256', secret).update(`${ts}.${rawBody}`).digest('hex')}`);
  const got = Buffer.from(headers['x-rem0te-signature'] ?? '');
  return got.length === want.length && timingSafeEqual(got, want);
}
```

Python:

```python
import hashlib, hmac, time

def verify(secret: bytes, headers, raw_body: bytes) -> bool:
    ts = headers.get('X-Rem0te-Timestamp', '')
    if not ts.isdigit() or abs(time.time() - int(ts)) > 300:
        return False
    want = 'sha256=' + hmac.new(secret, ts.encode() + b'.' + raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, headers.get('X-Rem0te-Signature', ''))
```

This is the same construction as the [PSA webhook connector](ai-and-tickets.md), so a receiver that already checks one can
check the other.

## Delivery, retries and pauses

Events go into a queue and are sent within a few seconds. Nothing waits on a receiver: a slow or broken receiver never
slows down assessments, exceptions or policies.

- **Retries.** A failed try is repeated after 1 minute, 5 minutes, 15 minutes, 1 hour and 4 hours. After the sixth
  try the event is marked *Failed*. A webhook that fails stops for the rest of that pass, so one broken receiver
  costs one try a pass.
- **Expiry.** An event still waiting after 72 hours is marked *Expired* and never sent late.
- **A full queue.** A webhook with 1,000 events waiting takes no more. Further events are counted as *not queued*
  on its card until it catches up.
- **Containment.** An `integration` or `notifications` [containment pause](containment.md) on the customer, or a
  global one, holds every delivery. Nothing is tried, no try is spent, and **Send test** is refused. Lifting the pause
  sends what was held (unless it expired).
- **Switching off** cancels what was waiting. Events that happen while a webhook is off are never sent to it.
- **A device that moves** to another customer takes no waiting event with it: those events are cancelled.

**Kept for 400 days** (0.139, the owner's decision). A finished delivery (delivered, failed, expired or cancelled)
whose last activity is older than 400 days is deleted, with its resend records, by the
[retention sweep](data-retention.md#the-security-webhook-delivery-log-0139). A waiting delivery never is. Pruning
never sends an event again: the sending sweep only reads events from its last two hours. The window is fixed in the
code and cannot be changed from the console.

The card shows the last result in words, the queue (waiting, delivered, failed, expired) and **Deliveries**: the newest
50 with their state, tries and result. It never shows a body.

## Resend (0.134)

A delivery that ended *Failed* or *Expired* has a **Resend…** button in **Deliveries**, for when the receiver was down
and is back. It asks once on the page, and never asks you to confirm it is you: it sends the same event, already
approved, to the same receiver.

- **What is sent.** The same event id and the same body bytes (including its `sequence`), signed afresh with the
  current timestamp, with `X-Rem0te-Resend: <n>`. A receiver that already processed the event recognises the id.
- **A new attempt series on the same delivery.** The delivery goes back in the queue with six new tries and a new
  72 hours, counted from the resend. What the series before it ended as (failed or expired, its tries, its last
  result) and who resent it are kept in a record of their own and shown under the delivery. Nothing is lost and no
  second delivery is made: the event id is the receiver's key for spotting a repeat, so there is exactly one row per
  event.
- **Limits.** At most three resends per delivery, only within 30 days of the event, and ten requests a minute per
  person. A cancelled delivery is never resent (it was cancelled because the webhook was switched off or the device
  moved). Nor is one still waiting or already delivered.
- **Refused** when the webhook is off or deleted, its secret cannot be read on this server, the webhook no longer
  subscribes to that event, the device has moved to another customer, or the queue is full.
- **Pauses.** Resend only puts the delivery back in the queue; the sending sweep sends it. Under an `integration` or
  `notifications` pause it waits like any other delivery, and the page says so.
- **Who.** The same *Configure security* permission over the whole customer as the rest of the page. Another
  customer's webhook or delivery is not found. Every resend is in the audit log (*Security webhook delivery resent*),
  with ids only.

## For the server's operator

The sending sweep runs every 15 seconds. `SECURITY_WEBHOOK_SWEEP=off` stops it. That is a test switch: with it set,
nothing is ever sent. *Admin → Security* reports it when it is set. Migration 0121 adds the tables; 0123 (0.134)
widens the event list, adds the resend record and the score band history, and allows a final delivery back to
*waiting* only through a resend; 0125 (0.136) adds `kev.exposure_changed` and the KEV exposure history; 0143 (0.156) adds
`remediation.closed` and the remediation close history; 0128
(0.139) lets the retention sweep, and nothing else, delete a final delivery and its resend records 400 days after
their last activity. There is no
new dependency and no new outbound host.

## How far this has been tested

| | Real receivers | Simulated | Integration |
|---|---|---|---|
| The event list, what an event may carry, the signature, retry timing, the off switch | — | Every rule (`unit-security-webhooks.mjs`, in CI) | — |
| Permissions, scoping, the fresh sign-in, the audit, signed delivery, retries, pauses, the queue cap, expiry, a device that moves, deleting | **No** | — | Real API and database, a loopback receiver (`e2e-security-webhooks.mjs`) |
| Resend, `exception.expiring`, `score.band_changed` (0.134): the pure rules | — | Every rule (`unit-security-webhook-events.mjs`, in CI) | — |
| Resend (permissions, limits, refusals, pauses, the database rules), the expiring moment with mail off, band changes from the real score sweep | **No** | — | Real API and database, a loopback receiver (`e2e-security-webhook-events.mjs`) |
| `kev.exposure_changed` (0.136): when exposure begins and ends, the holds, what the event carries, the database rules | — | Every rule (`unit-security-kev-events.mjs`, in CI) | — |
| `kev.exposure_changed` from the real score sweep, with the feed off, unfetched, stale and fresh, a stale scan, business isolation | **No** | — | Real API and database, a loopback receiver (`e2e-security-kev-events.mjs`) |
| KEV exposure recorded after a Windows Update scan and after a KEV download (0.137), the holds on both, the scan path and the sweep at once, the history card's route | **No** | Which CVEs a download moves, the bound, never throwing, the lock (`unit-kev-exposure-prompt.mjs`, in CI) | Real API and database, a loopback KEV stand-in, the score sweep off (`e2e-kev-exposure-prompt.mjs`) |
| `remediation.closed` (0.156): the list, what the event may carry, the close row written inside each close's transaction | — | Every rule (`unit-remediation-webhooks.mjs`, in CI) | — |
| `remediation.closed` from a real dismissal and a real resolution through the ordinary path, business isolation, the database rules | **No** | — | Real API and database, a loopback receiver (`e2e-remediation-webhooks.mjs`) |
| The page, including Resend and the new events | **No** | — | The browser suite (`e2e-ui.mjs`), with an accessibility check |

**No security webhook has been sent to a real PSA.** `check-security-invariants.mjs` §124, §126, §128 and §148 check
the rules on this page.
