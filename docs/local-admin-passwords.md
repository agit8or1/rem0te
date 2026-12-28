# Local administrator passwords

From 0.268 Rem0te can give each Windows device's managed local administrator
account its own password, change it on a schedule and after it is used, and
keep it escrowed so that someone allowed to can reveal it when a device needs
local administrator access. It is off until a customer's policy turns it on.

**Status: built and tested against a simulated Windows computer only.** No
real Windows computer has had a password rotated or revealed through it yet.
The roadmap item is `sec.local-admin-passwords`; what is still unproven is
`sec.local-admin-passwords-windows-validation`.

## What it does, and what it never does

- **The device makes the password.** Rem0te's server never chooses, sends or
  sees a password on its way to a device. The agent draws it from the
  operating system's cryptographic random generator, with the length and
  characters the customer's policy names.
- **Only an encrypted copy leaves the device.** Before the agent changes
  anything, it encrypts the new password to this server's escrow key and keeps
  only that ciphertext. The server stores it encrypted again at rest. The
  password itself is never written to a log, an audit entry, a job result, an
  export, a report, a webhook, a ticket, an AI prompt, a backup or another
  application (Agit8or Connect included).
- **Every rotation is approved.** A rotation is the approved action
  `windows.localadmin.rotate@1`: high risk, one device, two approvers on the
  approval signer, never in direct mode (the portal, the signer and the agent
  each refuse a direct plan). Scheduled rotations are requested the same way
  and wait for the same two approvers. The actions pause and containment stop
  them like any other approved action.
- **Windows LAPS wins.** If Microsoft's Windows LAPS (backing up to Microsoft
  Entra ID or Active Directory) or legacy Microsoft LAPS manages local
  administrator passwords on a device, Rem0te reports it and refuses to manage
  that device. If the device cannot tell, Rem0te refuses too: unknown is never
  treated as "not configured".

## Turning it on for a customer

On the customer's page (**Customers → the customer → Overview → Local
administrator passwords**), a Business Owner or Platform Admin sets:

| Setting | Values | Default |
|---|---|---|
| Manage the local administrator password | on / off | off |
| Managed account | a local account name: a letter, then letters, digits, `.`, `_` or `-`, at most 20 characters; never Guest, DefaultAccount, WDAGUtilityAccount or krbtgt | `rem0te-admin` |
| Create it where it is missing | on / off (a created account is added to the local Administrators group) | off |
| Password length | 16, 20, 24 or 32 characters | 20 |
| Characters | letters and digits, or letters, digits and symbols (`! # % + - = ? @ ^ _ ~ *`); easily misread characters (`O 0 I l 1`) are left out, and every class appears at least once | with symbols |
| Rotate every | 7, 14, 30, 60 or 90 days | 30 |
| Rotate after each reveal | on / off, requested 1, 4, 8, 24 or 72 hours after the reveal | on, 24 hours |

Saving asks you to confirm it is you when the **Local administrator password
policy and rotation** confirmation is on (Settings → Confirm it is you; off by
default). Every change is audited (`LOCAL_ADMIN_POLICY_CHANGED`, before and
after).

Without the policy nothing is drawn on a device's Security tab, unless Rem0te
already holds a password for that device.

## The device's Security tab

The **Local administrator password** card shows:

- **Who manages the password**: what the device last reported, from its last
  rotation attempt or its last security check, whichever is newer. Windows
  LAPS (with the root that configures it: MDM, Group Policy or local), legacy
  LAPS, not configured, or unknown.
- **Whether a password is escrowed**: the account, when it was set and
  confirmed, how many times it was revealed. An *unconfirmed* password is one
  the device may have set but could not confirm (see below).
- **The schedule**: the next scheduled rotation, a rotation due after a
  reveal, and why the last scheduled request could not be made.
- **Rotate now**: for someone allowed to request higher-risk actions on the
  device, with a reason the approvers see. The first rotation of each device
  is always asked for here; the schedule only renews passwords Rem0te already
  holds.
- **Reveal password**: only for someone with the **Reveal local administrator
  passwords** permission.

## Revealing a password

Revealing needs, in this order:

1. the device in your scope and the **Reveal local administrator passwords**
   permission (`computers:local_admin_reveal`). It is not a Business User
   default and no technician preset grants it; a Business Owner holds it, as
   they hold every business permission, and can grant it to named people;
2. a reason (3 to 500 characters), recorded with the reveal;
3. a session that passed multi-factor sign-in, if you have an authenticator;
4. a fresh confirmation when **Revealing a local administrator password** is
   set to ask (Settings → Confirm it is you). **It is off by default**, like
   every confirmation except the two the owner chose; the owner decided on
   2026-12-22 that it stays off by default (0.268 changelog);
5. at most five reveals a minute from one address and twenty a day per person.

The audit entry (`LOCAL_ADMIN_PASSWORD_REVEALED`: who, when, the device, the
account and the reason — never the password) is written first; if it cannot
be written, nothing is revealed. The password is shown once, hidden until you
choose Show, with a Copy button, and removed from the page after 60 seconds.
The response is never cached.

When the customer's policy rotates after a reveal, a rotation is requested
automatically that many hours later and runs once two approvers sign it. Until
then the revealed password keeps working.

**When the person loses access (0.302).** Offboarding, suspension, removal and
every other path that takes access away or narrows it (the same events that
rotate a disclosed RustDesk password, [offboarding.md](offboarding.md)) make the
reveal's rotation due **now** on every device whose password that person was
shown, that has not been confirmed rotated since, and that they can no longer
reveal. The schedule then asks for it on its next pass, exactly as after a
reveal: a plan in the name of whoever last saved the policy, which two approvers
sign. Nothing is signed or run on its own, and a customer whose policy is off
gets the due date recorded and no request until the policy is on. Each device
is audited (`LOCAL_ADMIN_ROTATION_DUE_AFTER_REVOCATION`, the person, the event
and when they last revealed it), and an offboarding case lists *Local
administrator passwords this person was shown* with the count. A request
refused or cancelled in the last six hours delays the next one, as it does for
any scheduled rotation.

## What the device does

On the device, as SYSTEM, the agent:

1. refuses a plan signed in direct mode, and a domain controller;
2. reads the Windows LAPS policy roots (MDM `HKLM\Software\Microsoft\Policies\LAPS`,
   Group Policy `HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS`,
   local `HKLM\Software\Microsoft\Windows\CurrentVersion\LAPS\Config`) and
   legacy LAPS's `AdmPwdEnabled`, and refuses where either manages passwords
   or the reading fails;
3. reads the account: it must exist and be in the local Administrators group
   (found by its well-known SID), or be missing with *create where missing* on.
   Rem0te never adds an existing account to Administrators;
4. reads the LAPS roots again, draws the password, encrypts it to the escrow
   key and writes only the ciphertext to its own SYSTEM-only folder;
5. sets the password (or creates the account with it and adds it to
   Administrators; if that fails, no account is left behind);
6. checks it with a network logon that opens no session and loads no profile.
   A logon restriction Windows applies only after accepting the password (a
   disabled account, a logon type not granted, logon hours) counts as accepted.

The job **succeeds** only when that check accepted the password. If the check
cannot tell, or refuses the password Windows said it set, the outcome is
*unknown* and the encrypted copy is kept as **unconfirmed** beside the previous
password; a reveal then shows both, labelled. If the agent stops halfway, it
reports the ciphertext it kept, as unconfirmed. No new rotation is requested on
that device until someone reconciles the job (Actions tab).

Once a new password is confirmed, the previous ones are erased from the
server.

## The escrow

- The escrow key is an X25519 key pair made on first use. Its private half is
  encrypted under the server's `ENCRYPTION_KEY` and opened only to check or
  reveal a password.
- The device encrypts with a one-time X25519 key, HKDF-SHA256 and AES-256-GCM,
  bound to the job, the device, the account and the key, so a ciphertext cannot
  be moved to another device or job. Beside it is a salted SHA-256 commitment
  to the password; the server checks it when the result arrives, and the
  agent's signed result statement carries the commitment and the ciphertext's
  hash.
- The escrow public key travels in the signed plan (the approval page shows
  its id). Pinning it through the signed update chain, so the agent would
  refuse any other key, is planned (`sec.local-admin-escrow-key-pinned`).

## Backups and exports

`rem0te-backup` dumps the escrow tables empty: its archive also holds
`ENCRYPTION_KEY`, which would open them. After restoring a backup Rem0te holds
no local administrator password for any device until each is rotated again (the
devices keep the passwords they have). No export, report, webhook, PSA ticket,
AI request or Agit8or Connect contract carries these passwords or their
ciphertexts.

## Limitations

- Windows only. macOS and Linux are not offered (`sec.local-admin-posix`).
- One managed account per customer.
- Each scheduled rotation needs two approvers per device
  (`sec.local-admin-rotation-under-policy`).
- Just-in-time elevation (a timed Administrators membership) is not built
  (`sec.local-admin-jit-elevation`).
- Losing access makes a rotation due (0.302); it still waits for two
  approvers, and the revealed password works until the device confirms one.
- The security check's LAPS reading cannot tell an empty policy key from one
  with other values; the device's own check, which can, decides.
- Never run on a real Windows computer (`sec.local-admin-passwords-windows-validation`).
