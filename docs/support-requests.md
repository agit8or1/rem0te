# Support requests

*Added in v0.20.*

A customer who needs help can ask for it without an account, and the request lands in a queue that the right technicians work. This is a lightweight intake and queue, not a ticketing system. There are no comments, SLAs or integrations, and requests are erased after a month.

## For the customer: the support link

A Business Owner turns this on at **Customer Settings → Customer support link**. That creates a link of the form

```
https://<your server>/support/<16 random characters>
```

which can be shared with the customer's staff, put on an intranet page or a desktop shortcut. **The link is the only thing that picks the customer**, so anyone with the link can submit a request to that customer. Regenerating it invalidates the old one at once. Turning it off makes the link answer exactly as an unknown link does, so a disabled link cannot be told apart from one that never existed.

Signed-in members of a customer can also ask from **Devices → My devices → Request support**, which can name one of their own devices.

## From the tray on a Windows device (0.36)

The [tray icon](tray.md) on a managed Windows device has **Open a support request…**. A request sent from it:

- arrives in the same queue, labelled *The tray on the device*;
- is already linked to the device;
- is signed with the Windows account that sent it.

The person can tick two boxes, both unticked by default: one attaches their current **resource usage** and the
other a **screenshot**, which they see before sending and can remove. Starting a chat from the tray also puts a
request in the queue.

The limits are 3 requests an hour per device, 2 an hour per Windows account, and 3 open at a time per device.
Containment never blocks a request.

**Attachments are shown only to someone who can see the device** as well as the queue. Anyone else sees the
request and a note such as *2 attachments are hidden because you cannot see this device*. Attachments are deleted
when the request is anonymised, and in any case **45 days** after they were sent, even if the request is still
open.

Requests from the tray are **not sent to ClientSt0r**. No support request is today, from any origin. A signed
`support_request.created` event (ids, the device, the customer, a short redacted subject and whether usage or a
screenshot was attached; attachments only by a separate authenticated read) is proposed to ClientSt0r as contract
revision 5 and is not agreed or built (`INTEGRATION_COORDINATION.md` §5B, 0.36.1).

## What the customer sees

The form asks for a name, contact details, a description, and optionally the RustDesk ID on their screen. After submitting, they get a **status link** to keep. It shows only the status in plain words ("waiting for a technician", "a technician is on it") and the technician's first name. It never shows a computer name, an email address or anything about any other request. The customer can cancel while the request is still waiting or claimed. Status links stop working after 7 days.

## Abuse limits

The form is unauthenticated, so it is limited in layers:

- 5 submissions per minute per address (HTTP 429 beyond that);
- at most 3 open requests per address, and 25 per customer;
- a hidden honeypot field, plus a minimum time to fill the form. A bot that trips either is told it succeeded, and nothing is stored;
- the address is stored only as a keyed hash, used for the per-address cap.

## For technicians: the queue

**Remote support → Support requests** (needs `support:requests`) lists the customer's requests. A technician working through an assignment sees the queue for the customer they are switched into.

- **Claim** a request to take it. Claiming is atomic: if two people claim at once, one wins and the other is told who has it.
- **Hand off** to someone else who can handle requests in that customer. Only people who hold `support:requests` there, as members or through an assignment, are offered.
- **Release** puts it back in the queue. **Complete** or **Cancel** closes it.
- **Matched devices**: when the description or RustDesk ID matches devices in the customer, they are listed, but only devices *you* can connect to.
- **Connect** is offered to the claimer only, through the normal Connect button for a managed device or Quick Connect (which records the request on the session).

A request still `WAITING` after 24 hours expires. Closed requests are anonymized after 30 days, which removes the name, contact details and description, and deletes any screenshot or usage attachment.

## Support invitations (0.241)

A support request is the customer asking. A **support invitation** is the other way round: a technician sends one person a link, and that person, who has no Rem0te agent and no account, uses it to start an attended RustDesk session.

**Making one.** *Remote support → Quick Connect → Support invitations*. It needs what Quick Connect needs: the platform switch, the customer's switch and the **Use Quick Connect** permission. The invitation belongs to the customer you are working in and to you. A technician scoped to one customer cannot make one for another. Choose how long the link lives, from 5 minutes to 2 hours (30 by default). The server refuses anything longer, and so does the database. Making one asks you to confirm it is you when *Settings → Confirm it is you → Support invitations* is set to ask. It is off by default, like every key but two.

The link is shown **once**. It is `https://<your server>/support/invite#<token>`, and the token is 32 random bytes. The server keeps only its SHA-256, and the token sits after `#`, which a browser never sends to a server. So it is not in any access log, `Referer` or audit row. Each technician can have 10 invitations waiting at a time.

**What the person sees.** Your name (never your email address), your organization and their company. Then what will happen:

1. They download RustDesk, set up for this server. It is the same download as `/quick`. The relay's address and public key are shown too, for someone who already has RustDesk. The key is public, and no password or secret is on the page.
2. They enter the ID RustDesk shows, and tick a box saying they understand you will see and control their screen once they accept, and that they can disconnect at any time.
3. Sending the ID **uses the link up**. A second visit, a second send, an expired link and a revoked link all get the same answer: *This support link is not valid*. Nothing tells someone probing it which of those applies.

**Connecting.** Once the person has sent their ID, the invitation shows **Used** with that ID, and **Connect** appears, for you only, for an hour. It is the normal Quick Connect launch: a session record, `rustdesk://connection/new/<id>`, and nothing enrolled. You do not need their password. RustDesk on their screen asks them to **accept** the connection. If their RustDesk asks for a password instead, they read the one-time password to you, and you type it beside Connect. It goes straight to RustDesk and is never stored, as with typed Quick Connect.

**Statuses.** *Created*, *Opened* (the person's page loaded), *Used*, *Expired*, *Revoked*. Revoke one at any time before it expires, including after it was used. That ends its hour of Connect. It does **not** end a RustDesk session already open. Close that in RustDesk. You or a Business Owner of the customer can revoke an invitation.

**Audit.** Every step is a row in the audit log: `SUPPORT_INVITATION_CREATED`, `_OPENED` (the first time), `_USED` (with the ID), `_REVOKED`, `_EXPIRED`, and `_REFUSED` (a known link tried after it stopped working, with the reason). Each row is written in the same transaction as the step, so a step whose row cannot be written does not happen (503 `AUDIT_UNAVAILABLE`). An unknown token writes nothing, because it names no customer. Connecting is also recorded as `QUICK_CONNECT_INITIATED`, with the invitation named.

**Limits.** The person's page and its send are rate-limited per address: 20 page loads and 5 sends a minute. If Quick Connect is switched off for the platform or the customer, or the technician's account is no longer active, a live link answers *not valid* (fail closed). Invitation rows are deleted 30 days after they were made, and the audit rows stay.

**When the technician leaves (0.244.1).** An invitation lives only as long as its maker could make it:

- **Offboarding** (*Users → Offboarding*) revokes the person's waiting invitations in the customer being offboarded from (every customer, offboarding from the platform): those not yet used and in date, and those used within their hour of Connect. It does so whether or not the account is suspended. The preview counts them (*Waiting support invitations*), the case lists the step, and each revocation is a `SUPPORT_INVITATION_REVOKED` row by the person who ran the offboarding, with `reason: offboarding`.
- **Every other loss of access** revokes them too, as soon as it happens: a membership removed, suspended or moved to another customer, a technician assignment revoked or expired, a Platform Admin removed, access reset, and the rest of the paths that already end a person's remote access (the [access-loss events](rustdesk-security.md#when-someone-loses-access-0207-201)). Each such path makes the server ask again whether the person could make that invitation now (an active account, a way into that customer, **Use Quick Connect** there). Where the answer is no, the invitation is revoked with `reason: access_lost` and the path that triggered it (for example `trigger: user_moved`). A permissions change that keeps Quick Connect revokes nothing.
- **Whatever the path**, even one that does not announce itself, the link checks the same thing every time it is opened or used. If its maker could not make it now, it answers *not valid* and the refusal is audited as `unavailable`. That is a refusal, not a revocation: if the access comes back, the link works again until it expires.

A revoked or refused link never takes the person's ID. A departed technician cannot **Connect** with a used one either, because Connect is for the maker only and needs their access to the customer.

**Why it was revoked (0.246.1).** Under a *Revoked* status the list says why, who and when, the way an offboarding case states each step:

| Reason | What the list says |
|---|---|
| Revoked by hand | *Revoked from the invitations list.* |
| Offboarding | *Revoked when the technician who made it was offboarded.* |
| A loss of access | *Revoked when the technician who made it lost access:* and the path in words, for example *they were moved to another business* or *their technician assignment expired*. |

Then *By …, <date and time>.* The name of the person who revoked it is shown only where you can already see that person: **you**, the technician who made the invitation (named on the same row), or, with **View business users**, a member of that business (a Platform Admin sees everyone). Anyone else who revoked it reads *an administrator*. A revocation nobody performed, such as an assignment expiry noticed by the server, reads *the system*.

The reason is stored on the invitation itself, in the same transaction as the revocation and its audit row, so the list never reads the audit log for it. An invitation revoked before 0.246.1 has no stored reason and shows *Revoked* with no reason: none is guessed. If who revoked it is on the row, that is still said, and if nobody is recorded, nobody is named. The `GET /api/v1/support-invitations` answer carries the same as `revocation`: `reason` (`manual`, `offboarding`, `access_lost` or null), `trigger`, `reasonText`, `by` (`kind` `you`, `maker`, `person`, `administrator` or `system`, with `name` set only for `maker` and `person`, and `text` the words shown) and `at`.

### What RustDesk enforces, and what Rem0te does

| | Who enforces it |
|---|---|
| The person accepts the connection on their screen | **RustDesk**, on their machine. Rem0te cannot see whether they did. |
| The person can end the session at any time | **RustDesk** (Disconnect, or closing it) |
| What you can do once connected (control, files, clipboard) | **RustDesk**, as with typed Quick Connect. None of [Managed Secure Access](managed-secure-access.md)'s session controls apply. |
| Who may make an invitation, for which customer | Rem0te |
| The link works once, expires, can be revoked | Rem0te |
| Who may connect with the ID, and for how long | Rem0te, in the console. Anyone who has the ID and the password could still connect with RustDesk directly, as with any RustDesk. |
| The audit trail | Rem0te |

Nothing on the person's machine reports back to Rem0te, so a session started from an invitation never gets past *Authorization granted* on evidence. This has been tested only against the API and a browser in CI, never by a person on a real machine (`ra.support-invitations`).

## See also

- [The tray icon](tray.md)
- [Technician guide](technician-guide.md)
- [Access control](access-control.md)
