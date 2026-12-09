# Access review and offboarding

*Added in v0.20.*

When someone leaves, two questions matter: who can still reach a device, and what did the person who left already have. Rem0te answers both from the same rules that decide every connection, and is explicit about what it **cannot** undo.

## What revocation can and cannot do

This is the most important part of the page.

- **Removing access stops new connections through Rem0te at once.** Memberships, grants and assignments are re-read on every request and every token redemption.
- **It does nothing to a RustDesk password the person already saw.** RustDesk accepts the permanent password directly, from any RustDesk client, with no Rem0te involvement. If the person revealed a device's password, or connected in a way that released it, that password keeps working until it is changed.
- **Rotation is how it is changed.** A new password is staged; the device applies it on its next check-in (every 3 minutes) and confirms. **Until it confirms, the old password still works**, and Rem0te shows the rotation as *pending*, never as done. An offline device stays pending until it comes back.
- **Neither ends a RustDesk session that is already open.** End it on the device. (A verified [Managed Secure Access](managed-secure-access.md) session is ended by a signed revocation once its agent polls; MSA is off in production.)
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

Running it (needs step-up, `permissions.change`) does, in order: disable the membership, optionally suspend the account and end every signed-in session, remove grants, revoke assignments, revoke unredeemed tokens, and stage rotation for each device you ticked. Everything that will be rejected (a suspension not allowed, a device not on the list) is refused **before** anything changes.

### Scope

- **A Business Owner** offboards a person from **their** customer only. The account is suspended only if this customer is all the person has. Someone who also works elsewhere keeps their account, and only a Platform Admin can suspend it.
- **A Platform Admin** (or a holder of `technicians:manage`, for a technician account) can offboard everywhere: every membership, assignment and group, and every token.
- Access through a **technician group** is not removed by a customer-level offboarding. The preview says so; remove the person from the group, or revoke the group's assignment.

### Afterwards

The case page shows each step and the **live** status of every rotation: pending (online, waiting for a check-in), pending (offline: the old password works there until it returns), confirmed, or failed. The case is marked complete only when every rotation is confirmed. **Offboarding → Pending rotations** lists every device **you can see** whose staged password has not been acknowledged, whoever staged it, with when it was handed to the device, its last acknowledged rotation and whether it is overdue. (Until 0.162 it listed every device in the customer, including ones a Business User cannot see.) `GET /offboarding/pending-rotations?overdue=1` returns only the overdue ones.

### Rotating previously disclosed passwords (0.162)

**Offboarding → Previously disclosed passwords** lists every device you can see whose permanent password was handed to someone since its last acknowledged rotation. *Rotate previously disclosed passwords* stages a new password on up to 50 of them in one request (needs `computers:edit`; it may ask you to confirm it is you, *Rotating disclosed passwords* in *Settings → Confirm it is you*, off by default). It is audited once as `CREDENTIALS_BULK_ROTATION_REQUESTED` with the device ids, and each device is then rotated exactly as from its own page. Each one stays pending until the device acknowledges; an offline device stays pending, and its old password keeps working, until it comes back.

The acknowledgement says the agent applied the password; RustDesk itself is not read back. **This has been proved against a simulated device only; no real Windows endpoint has applied a rotation in a test.**

## See also

- [Access control](access-control.md)
- [Technicians](technicians.md)
