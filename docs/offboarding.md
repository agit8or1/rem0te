# Access review and offboarding

*Added in v0.20.*

When someone leaves, two questions matter: who can still reach a device, and what did the person who left already have. Rem0te answers both from the same rules that decide every connection, and is explicit about what it **cannot** undo.

## What revocation can and cannot do

This is the most important part of the page.

- **Removing access stops new connections through Rem0te at once.** Memberships, grants and assignments are re-read on every request and every token redemption.
- **It does nothing to a RustDesk password the person already saw.** RustDesk accepts the permanent password directly, from any RustDesk client, with no Rem0te involvement. If the person revealed a device's password, or connected in a way that released it, that password keeps working until it is changed.
- **Rotation is how it is changed.** A new password is staged; the device applies it on its next check-in (every 3 minutes) and confirms. **Until it confirms, the old password still works**, and Rem0te shows the rotation as *pending*, never as done. An offline device stays pending until it comes back.
- **Rotation is automatic when access goes (0.207).** Every device whose password the person was shown, and that has not been rotated since, gets a rotation staged when they lose access: offboarding, suspension, removal, moving them to another customer, a technician assignment or per-device grant revoked or expired, or leaving a technician group; from 0.230 also when access is narrowed: a technician group deleted or narrowed, a member losing View, Remote connect or Edit computers, a Business Owner demoted, Platform Admin removed, a person's access reset, a device switched to assigned users only, a per-device grant re-granted with a window that does not hold now, a device archived, a customer disabled or archived, or a technician preset that stops granting inventory view. Not where they still reach the device another way; never on a Managed, Linux, macOS, read-only standard-agent or secretless device (listed as *not staged*, with the reason: the password they saw still works there). On a Linux, macOS or Managed Secure Access device the server can never rotate it; from 0.222 that raises a Credential rotation alert and the case offers *Attest password changed* (below).
- **Neither ends a Legacy RustDesk session that is already open.** A connection already established with a permanent password continues until it ends. Rem0te cannot end one Legacy session; *Unlock remote desktop* (an approved action) restarts RustDesk and ends every session on that device once the agent runs it. The case says so and never says a Legacy session was terminated. (A verified [Managed Secure Access](managed-secure-access.md) session is revoked by a signed revocation and shown as ended only when its agent reports that it ended; MSA is off in production.)
- **Handed to the device is not done (0.162).** Rem0te records, for each device, when the password was last handed out, when a rotation was requested, when the device was last *handed* the staged password and when it last *acknowledged* one. Only the acknowledgement completes a rotation. A rotation pending for more than a day is marked **overdue**.

## Access review

Every device has an **Access review** panel, *Who can connect to this device* on its **History** tab (needs `users:view`). It lists everyone who can connect, and how:

| Shown as | Meaning |
|---|---|
| Platform Admin | every device on the server |
| Business Owner | every device in the customer |
| Granted access | a per-device grant |
| Company-wide | the device is company-wide and the person has `computers:connect` |
| Technician (direct / via group) | an [MSP technician assignment](technicians.md) |

Each entry says whether it works **right now**. If not, it gives the reason: membership disabled, no connect permission, not started, expired, outside its schedule, or pending approval. Temporary entries show their end.

## Offboarding someone

**Offboarding** (Business Owners in their own customer, and Platform Admins). Pick a person; the preview shows, before anything changes:

- what will be revoked: membership, per-device grants, technician assignments, group memberships, unredeemed launcher tokens and connection grants;
- **the credentials they obtained**: every device whose password they revealed (refused reveals are excluded), or that released its credential when they connected, with when and how;
- **shared passwords**: other devices in the customer that use the same password as one they had, including devices they never touched;
- whether the account itself can be suspended.

Running it (needs step-up, `permissions.change`) does, in order: disable the membership, optionally suspend the account and end every signed-in session, remove grants, revoke assignments, revoke unredeemed tokens, stage rotation on every device whose password they were shown and that has not been rotated since (0.207, whether ticked or not), stage rotation for any other device you ticked, revoke their live managed sessions (with `MSA_GRANTS=on`), make a local administrator password rotation due now on every Windows device whose escrowed password they revealed and that has not been rotated since (0.302, [local-admin-passwords.md](local-admin-passwords.md); it still needs two approvers), and record any Legacy session still open with the warning above. Everything that will be rejected (a suspension not allowed, a device not on the list) is refused **before** anything changes.

### Scope

- **A Business Owner** offboards a person from **their** customer only. The account is suspended only if this customer is all the person has. Someone who also works elsewhere keeps their account, and only a Platform Admin can suspend it.
- **A Platform Admin** (or a holder of `technicians:manage`, for a technician account) can offboard everywhere: every membership, assignment and group, and every token.
- Access through a **technician group** is not removed by a customer-level offboarding. The preview says so; remove the person from the group, or revoke the group's assignment.

### Afterwards

The case page shows each step and the **live** status of every rotation, in words from the device's own records: *staged* (and whether it was handed to the device), *confirmed by the agent at* a time, *failed* (the staging was refused, or the device sent back a password that did not match the staged one — it is offered again), *not staged* with the reason, and *overdue* after a day. Offline: the old password works there until it returns. It also shows **sessions already open**, Managed Secure Access and Legacy separately. The case is marked complete only when every rotation is confirmed.

### A password the server cannot rotate (0.222)

On a Linux or macOS device (the agent only reports) or one in Managed Secure Access, a rotation is never staged: the row reads *Change on the device*, with the reason. The password this person saw keeps working there until someone changes it **on the device**. If the customer has the **Credential rotation** monitor ([monitoring.md](monitoring.md#credential-rotation-0211)), an alert says so (cause *cannot be rotated*), and the case shows *Alert open* beside the row.

Once the password has been changed on the device, a person with `computers:edit` on it chooses **Attest password changed** on the row. It asks to confirm, and to confirm it is you when `credential.attest` is on. The attestation is audited first (`ENDPOINT_PASSWORD_CHANGE_ATTESTED`), then written on this case's row and on any other open case's row for the same device, under their name and time. The row then reads *Attested changed: attested by &lt;person&gt; at &lt;time&gt;*, and the alert clears on the next monitoring pass. **Rem0te does not change or check the password there**: it records the person's word, and never says *rotated* or *verified*. Attesting does not end a session already open with the old password.

For a **Managed Secure Access** device the row also says what the server knows, from the agent's own report only. If the agent reported replacing the permanent password with one nobody is told after it was shown, then as far as the server knows the disclosed password no longer opens the device, and no alert is raised. Otherwise, as far as it knows, the password still opens the device. RustDesk is never read back. Only a device recorded as not staged for one of those two reasons can be attested; an archived or unassigned one, or a Windows device (which is rotated and acknowledged), cannot.

### Automatic cases (0.207)

When access goes any other way than through this page (a suspension on the People page, a revoked or expired technician assignment, a removed per-device grant, …), the rotations it staged, and any device it could not rotate, are recorded as an **automatic** case for that customer, labelled with what caused it. It reads exactly like a case started here. **Offboarding → Pending rotations** lists every device **you can see** whose staged password has not been acknowledged, whoever staged it, with when it was handed to the device, its last acknowledged rotation and whether it is overdue. (Until 0.162 it listed every device in the customer, including ones a Business User cannot see.) `GET /offboarding/pending-rotations?overdue=1` returns only the overdue ones.

### Rotating previously disclosed passwords (0.162)

**Offboarding → Previously disclosed passwords** lists every device you can see whose permanent password was handed to someone since its last acknowledged rotation. *Rotate previously disclosed passwords* stages a new password on up to 50 of them in one request (needs `computers:edit`; it may ask you to confirm it is you, *Rotating disclosed passwords* in *Settings → Confirm it is you*, off by default). It is audited once as `CREDENTIALS_BULK_ROTATION_REQUESTED` with the device ids, and each device is then rotated exactly as from its own page. Each one stays pending until the device acknowledges; an offline device stays pending, and its old password keeps working, until it comes back.

**Standard agents (0.210).** A device that still runs the read-only standard agent is handed no rotation, so none is staged on it: the list shows it as *Not delivered: standard agent*, the request reports it per device as not delivered (never as staged or rotated), and it stays listed, because the password that was handed out still works there. The same holds in an offboarding: it is shown as not rotatable, recorded as *not staged* with the reason, and the case stays open. A rotation staged on such a device before 0.210 reads *not delivered*, not *pending*. Migrate the device to the signed agent (*Agent → Upgrade to full agent*), then rotate it, or change the password on the device.

The acknowledgement says the agent applied the password; RustDesk itself is not read back. **This has been proved against a simulated device only; no real Windows endpoint has applied a rotation in a test.**

## See also

- [Access control](access-control.md)
- [Technicians](technicians.md)
