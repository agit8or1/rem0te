# Access Control

Rem0te has exactly three access levels. There is no reseller hierarchy, and no separate role for
billing, read-only or portal access.

```
              PLATFORM ADMIN
              Full platform access
                     |
                     v
            BUSINESS OWNER / ADMIN
            Full business control
                     |
                     v
               BUSINESS USER
          Permissions assigned by owner
```

---

## The three levels

### Platform Admin

The Rem0te operator. Identified by `User.isPlatformAdmin`, not by a role row — there is no
"Platform Admin" membership to forge.

Can create, edit, disable and delete customers; view every customer, user and device;
adopt an unassigned device into a customer and make deployment keys and assignment rules
(0.57, [deployment.md](deployment.md)); manage Business Owners and Business Users; manage
platform settings, RustDesk infrastructure, installers and updates; view global audit logs and
active sessions; and use Quick Connect whenever the master switch is on.

A Platform Admin bypasses customer-level restrictions **explicitly** — `AccessControlService`
short-circuits for them and the bypass is auditable, rather than being an emergent property of a
missing filter.

### Business Owner / Admin

Full administrative rights **inside their own customer only**.

| Can | Cannot |
|---|---|
| View and manage their customer profile | See any other customer |
| View, add, remove, rename and organise their devices | Query another customer's devices |
| Initiate remote connections | Reach another customer through an altered URL or API call |
| Manage, invite, disable and remove Business Users | Change platform settings |
| Assign permissions to Business Users | Create Platform Admins |
| View their customer's sessions and audit history | Access global audit logs |
| Download installers bound to their customer | Access global infrastructure configuration |
| Use Quick Connect, if enabled for their customer | Promote anyone (including themselves) to Business Owner |

### Business User

Access is determined by permissions assigned by the Business Owner. A Business User gets **only**
explicitly granted permissions.

---

## Permissions

Stored on `Membership.capabilities` as an allowlisted string array. The vocabulary lives in
`apps/api/src/rbac/capabilities.ts` and is served to the UI at
`GET /api/v1/businesses/capability-catalog`, so the checkboxes can never drift from the server.

| Group | Key | Meaning |
|---|---|---|
| Devices | `computers:view` | See the devices belonging to this customer |
| | `computers:connect` | Start a remote session to a device they can see |
| | `computers:add` | Create enrollment links and add new devices |
| | `computers:remove` | Archive devices and revoke their access |
| | `computers:edit` | Rename, tag and re-organise devices; reveal, set or rotate a device's password — on devices they have been given access to |
| | `computers:event_logs` | Read Windows event log entries from a device they can see |
| Support | `support:quick_connect` | Use Quick Connect |
| | `support:sessions_view` | See sessions currently in progress |
| | `support:history_view` | See past sessions for this customer — read only, see below |
| | `support:requests` | See the [support request](support-requests.md) queue, claim requests, hand them off and close them |
| | `support:chat` | Start a [chat](chat.md) with the person at a device they can see, write in it, send files and pictures, and end it (0.34, files 0.44). Reading transcripts and files needs only `computers:view` |
| | `tickets:create` | *Create PSA tickets* (0.48): send an event-log entry or alert from a device they can see to the customer's PSA, or the platform default, as a ticket. An event-log entry also needs `computers:event_logs`, an alert `monitoring:alerts`. See [AI and tickets](ai-and-tickets.md) |
| Users | `users:view` | See the other people in this customer |
| | `users:manage` | Invite, disable and remove business users; set their permissions |
| Audit | `audit:view` | See this customer's audit history |
| Integration | `integration:ticket_analysis` | Submit read-only ClientSt0r ticket analysis for this customer and read its staff-only findings ([integration-clientst0r.md](integration-clientst0r.md)). Grants no remote access and no actions |
| Backups | `backups:view` | *See backup status* (0.81): the Backups page — assets, last job, last verified restore, RPO/RTO — for the devices they can see; never an asset linked to no device. Not a default ([backups.md](backups.md)) |
| Monitoring | `monitoring:alerts` | See monitoring alerts for the devices they can see, and acknowledge or resolve them ([monitoring.md](monitoring.md)) |
| | `monitoring:configure` | Add and change monitors and maintenance windows for this customer. Who gets notified is set by a Business Owner |
| Actions | `actions:request` | Ask for a catalog action on a device they can reach ([approved-actions.md](approved-actions.md)). It never approves anything |
| Automation | `scripts:author` | Add scripts to this customer's library, edit them (each edit is a new version) and submit versions for review |
| | `scripts:review` | Approve or reject someone else's script version, never one they wrote or edited. Approving needs a fresh sign-in. Neither capability runs anything ([script-library.md](script-library.md)) |

**Defaults for a new Business User:** `computers:view` and `computers:connect`. Everything more
administrative is off until granted.

`computers:event_logs` is separate from `computers:view` on purpose. Somebody else's System and
Security logs are a different kind of access from a name and an online dot, and plenty of people
who should see a device's inventory should not see every failed logon on it. Every request is
audited as `ENDPOINT_EVENT_LOG_REQUESTED` with the log, the window and the requester — see
[inventory.md](inventory.md).

A **Business Owner** implicitly holds every customer capability — the column is left empty for them
so there is exactly one source of truth and no stale grant can survive a demotion. A **Platform
Admin** holds everything.

**Nobody can edit their own permissions or their own level**, owner or not.

Three rules that are easy to assume the other way round:

- **`computers:edit` does not widen reach.** Revealing, setting or rotating a device's password,
  and minting a launcher token for it, take the same per-device access as connecting: a grant on
  that device, or the device being company-wide. Before 0.18.22 the capability alone was
  enough, which let a Business User read the password of a machine they had been given no access to.
- **`computers:edit` does not let a Business User manage device groups or shared views** (0.33).
  Both are about the whole customer, and a Business User may see only some of its devices, so they
  are for a Business Owner, a technician whose assignment grants `computers:edit` over the whole
  customer, or the MSP — the same rule as the client-update policy. A saved view never widens
  anything: it is a set of list parameters, run as whoever opens it.
- **A device group holds only its own customer's devices, and that is enforced by the database**
  (0.34). A device may be in any number of its customer's groups. Adding one to another
  customer's group is refused by the service (`OTHER_BUSINESS`) and, underneath, by a trigger on
  the membership table, whatever code path writes it. A device that changes customer — moved by
  a Platform Admin, or re-enrolled with a token of another customer — leaves every group of the
  old customer in the same statement (a second trigger); the move's audit entry lists them.
  Membership grants nothing.
- **A rule group's members are computed as the reader, never stored** (0.34). Its rule is the
  device list's own filters, AND-ed with the group's customer AND-ed with the reader's own
  visibility, every time it is read — so a Business User sees only their devices in it, a
  technician only the ones their grant names, and another customer's rule group lists nothing and
  is a 404 to edit or act on. A rule that selects by alerts is not evaluated for a reader without
  `monitoring:alerts` (filtering by it is a 403: membership would disclose alert state). A rule's
  values reach the database only as bound parameters. Nothing adds a device to a rule group by
  hand — the service refuses it and a trigger refuses the row — and a group's kind cannot change.
  Bulk on a rule group resolves its members at request time as the caller, then runs each
  device's own checks.
- **Making a device company-wide needs `users:manage`**, the capability that grants access to one
  person, because it grants access to everyone in the customer at once.
- **`support:history_view` reads sessions; it never changes them.** Completing, cancelling or
  posting an event to a session — and binding a launcher token to it — is for the technician who
  ran it, a Business Owner of its customer, or a Platform Admin. Anyone else who can see the session
  gets a 403 and nothing is written. Before 0.19.12 the write paths reused the read filter, so
  `computers:connect` plus `support:history_view` was enough to close a colleague's session or
  write events into it.
- **Membership alone shows the customer's profile, not its inventory.** `GET /businesses/:id`
  includes the device list only with `computers:view`.

An **API key** acts as a Business Owner of its customer, and only while the person who created it
still is one (or is a Platform Admin). Suspending, demoting or removing that person stops their
keys working. Creating a key needs `api_keys:write` (Business Owner or Platform Admin) **and a fresh
re-authentication**, whatever its scopes (0.34; `apikey.create`). Keys cannot be edited or
un-revoked; revoking needs only `api_keys:write`.

---

## The customer is the security boundary

Enforcement lives in the service layer, not the controller, so a forged path parameter, a swapped
query string and a direct API call all hit the same check.

Every customer-scoped operation resolves through `AccessControlService`:

```ts
// Which business does this request operate on?
const scope = this.acl.resolveScope(actor, requestedBusinessId);
//   Platform Admin  → the requested business, or null for "all businesses"
//   Everyone else   → their own business; a different one is a 403
//   No business     → 403. Fail closed.
```

Lookups by id go one step further and confirm the object itself is in scope before anything is read
from it:

```ts
await this.acl.assertEndpointInScope(actor, endpointId);   // 404 if it isn't
await this.acl.assertBusinessInScope(actor, businessId);
await this.acl.assertUserInScope(actor, targetUserId);
```

These deliberately raise **404, not 403**, for objects in another customer — a caller probing ids
learns nothing about whether they exist.

**Customer scope is not the whole rule for a device.** `assertEndpointInScope` is the per-id form
of `endpointVisibilityWhere`, the rule the device list uses, and every `:id` route goes through it:

| Caller | Sees by id |
|---|---|
| Platform Admin | any device |
| Business Owner | any device in their customer |
| Technician | the devices their assignment names |
| Business User | a device in their customer that is company-wide, or granted to them (inside the grant's start and end dates) |

A device a Business User cannot see answers **404 Device not found**, the same as a device in
another customer or one that does not exist. A grant's weekly schedule is not part of seeing: a
person with a weekday-only grant still sees the device at the weekend, and is refused when they try
to connect, reveal its password or open a session — that is `canReachEndpoint`. Before 0.31.2 the
per-id check stopped at customer scope, so a Business User could read and change, by id, devices
in their customer granted only to someone else; `apps/api/scripts/e2e-endpoint-visibility.mjs` is
the proof that they no longer can, and §26 of `scripts/check-security-invariants.mjs` keeps the
check in place.

The JWT is not trusted as a cache: `JwtStrategy.validate()` re-reads role, customer and capabilities
from the database on every request. Revoking a capability, moving someone between customers, or
disabling a customer takes effect on the very next request.

### What this covers

Customers · users · devices · sessions · remote connections · audit logs · installers ·
enrollment tokens · launcher tokens · credentials · Quick Connect · notes · sites ·
API keys · dashboard counts.

The dashboard (`GET /dashboard/overview`, 0.31) adds nothing new to this: each
section reuses the rule of the page it summarises — devices use the device
list's visibility (a Business User's granted and company-wide devices, a
technician's assignment), alerts call the alerts list's own `alertWhere`, an
approved-action plan is shown only when every device it names is visible,
sessions follow the sessions list (narrowed, for anyone but an owner, to
devices they can see or their own sessions), and activity follows the audit
page. A section the caller lacks the capability for is `null`, not zero.
Proven by `apps/api/scripts/e2e-dashboard.mjs`.

Global search (`GET /search`, 0.33) works the same way. Each group is built
from its own list route's where builder — the device list's `scopedWhere`,
`listWhere` for customers and sites, `memberWhere` for people, `alertWhere`
for alerts — with the search AND-ed onto it, and is gated by that list's
capability (`computers:view`, none, `computers:view`, `users:view`,
`monitoring:alerts`). A group the caller may not use is `null`. Another
customer's devices, sites and people are not found by any query, including
an exact hostname or RustDesk ID. The older `GET /admin/search` was removed in
0.31.2: it scoped devices by customer alone, so a Business User found
devices assigned only to others and a technician restricted to named
devices found the whole customer. Proven by
`apps/api/scripts/e2e-search.mjs`; the rules are §28 of the security
invariants.

Proven by `apps/api/scripts/e2e-business-access.mjs` — 83 server-side checks including direct-URL
and direct-API cross-customer probing in both directions.

---

## MSP technicians (v0.20)

A technician who supports several customers is not a fourth level. They are
given **technician assignments**: per customer, per capability, optionally per
device and time-limited or scheduled, re-checked on every request. Acting in
a customer through an assignment, a person is never that customer's
owner, whatever they are in their own. Full rules: [technicians.md](technicians.md).

The `technicians:manage` **platform permission** lets someone other than a
Platform Admin create and revoke assignments and manage technician groups. Only
a Platform Admin can grant it. It does not make them a Platform Admin and gives
them no access to any customer.

## Presets, protected devices and abuse limits (v0.23)

Technician assignments can be created from **presets** (L1/L2/L3) that grant
read-side capabilities only. Sessions for preset-backed technicians come from
the **launch policy**: view-only only where the device can enforce it,
control only by an independently approved, freshly activated temporary
grant, and never the permanent password. **Protected device classes**
(domain controllers, hypervisors, backup servers, the RMM host) are denied
interactively to everyone, Platform Admin included. **Fleet-abuse limits**
count distinct devices and customers per identity across every entry
point and pause the identity on a trip. Changes that widen trust go to
**independent review**. Full rules: [technician-access.md](technician-access.md).

## Step-up (v0.20)

Revealing a device password, changing permissions, managing technicians, SSO
configuration and passkey changes need a recent re-authentication on top of a
valid session. Access is checked first, then step-up. See
[sign-in.md](sign-in.md#step-up).

From 0.33, `computers:add` alone no longer makes an enrolment link: making one
also needs a fresh re-authentication, for every role, and so does creating an
API key (any key from 0.34). See
[sign-in.md](sign-in.md#install-links-and-api-keys).

## Accepting an invitation (0.166)

Adding a person (**Users → Add person**, a customer's people page, or an API
key's `POST /pub/v1/users/invite`) creates their account and membership and
an **invitation**: a one-time link to `/accept-invite?token=…`. The console
shows the link to whoever added the person; an API key's invitation is
emailed to the person and never shown to the key. Until 0.166 nothing
consumed the link, so an invited person could not get in.

On `/accept-invite` the person chooses a password and presses **Set password
and join**. Opening the page uses nothing up (mail scanners follow links);
only the button does.

- **Once, and for 7 days.** The link works once. A link that has been used,
  has expired, or was replaced by **Reset access** gets one answer: *not
  valid*. Ask whoever invited you for a new one.
- **The password rule.** The tenant's own rule (see *Password rules* below),
  checked after the link is read because the tenant is the invitation's. A
  refused password does not use the link up.
- **Removed in the meantime.** If the person was removed from the business,
  their access was turned off, or the business was archived after the link
  was sent, the link is refused and is used up.
- **Someone who already has an account.** When the email address already
  had a Rem0te account (a Platform Admin with no membership, or someone added
  back), the console attaches that account and the link only confirms it:
  **their password and second factor are not changed**, and they sign in
  with the password they already use. The link is in the inviter's hands, so
  it must never be able to set an existing account's password.
- **Multi-factor.** When the tenant requires multi-factor (*Settings →
  Require MFA*) and the person has no authenticator yet, the page goes
  straight on to set one up: scan the QR code, enter the first code, save the
  recovery codes, and the person is signed in. That step lasts 15 minutes; if
  it lapses, the person signs in with the new password later and sets the
  authenticator up there (*Requiring multi-factor* below).
- **Recorded.** Every acceptance, and every refusal of a valid link, is one
  `USER_INVITE_ACCEPTED` audit entry with ids and the outcome, never the
  email, the token or the password.

**At rest** only the SHA-256 of the token is stored (migration 0149). Links
made before 0.166 were migrated, not dropped: each pending invitation's hash
was computed from its own token, so a link sent earlier still works, once,
until its own expiry. The security rules are §157 in
`scripts/check-security-invariants.mjs`.

## Password rules (0.178)

Every path that sets a person's password applies one rule
(`apps/api/src/auth/password-policy.ts`, §168): changing your own password
(*Account → Password*), an administrator's **Reset password**, accepting an
invitation and the API's registration path. The rule is:

- **A fixed floor**: 12 to 256 characters, whatever a tenant says. A tenant
  minimum below 12 is read as 12.
- **The tenant's own settings** on top (*Settings → Security*): the minimum
  length, **Require upper- and lower-case letters** (at least one of each, in
  any alphabet) and **Require a character that is not a letter or a digit** (a
  space counts). Both boxes are on by default: that was the database's default
  before 0.178, but nothing enforced it, so from 0.178 a new password in an
  existing tenant needs both unless an administrator turns them off.
- **Whose tenant.** A person with memberships: the strictest of their
  tenants' rules. A Platform Admin or a technician with no membership: the
  platform's own tenant. An invitation: the invitation's tenant (an invitation
  that attaches an existing account sets no password, so none is checked).
- **Refused, never changed.** A password that breaks the rule is refused with
  `400 PASSWORD_POLICY` and a sentence naming the whole rule (never the
  password). It is never trimmed.
- **Existing passwords keep working.** The rule is applied when a password is
  set, not at sign-in.

The first administrator is created by the seed before any tenant exists, so
its password (`SEED_ADMIN_PASSWORD`, or a generated one with every character
class) is checked against the floor only. The recovery CLI sets no password,
and there is no self-service password reset by email. `GET
/auth/password-policy` gives a signed-in person the rule that applies to them;
the change-password form shows it.

## Requiring multi-factor (0.178)

With *Settings → Require MFA* on, a sign-in that did not itself pass a second
factor (a password, or SSO below the passkey level) asks for one:

- **Someone with an authenticator** enters its code on `/mfa`, as before.
- **Someone with none** sets one up there before they get in: scan the QR
  code, enter the first code, save the recovery codes. Until 0.178 the page
  asked for a code they could not have, and they could not sign in at all.
- **The enrolment step is not a session.** The sign-in leaves a ten-minute
  enrolment token in the HttpOnly `partial_token` cookie, never in the page.
  It is signed under its own key, so it is not a session and not the pre-MFA
  token `/auth/mfa/verify` accepts, and it opens only `GET /auth/mfa/enrol`,
  `POST /auth/mfa/enrol/setup` and `POST /auth/mfa/enrol/confirm`, each
  limited to ten requests a minute from one address. Every call re-reads the
  account the token names: an account suspended, locked out, or signed out
  everywhere since the token was issued is refused.
- **Only the first verified code signs in.** The code's time step is
  claimed by one conditional write, so two racing confirmations of the same
  code go on once; then `MFA_ENROLLED` (with `via: sign-in`) is written, and
  only if it was recorded is the authenticator turned on and a full session
  issued, marked as having passed a second factor. A wrong code is a
  `LOGIN_FAILURE` and counts towards the account's own sign-in lockout. If
  the organisation moved to single sign-on in the meantime, the password
  route is refused here too.
- **A break-glass account is refused** (`403 MFA_ENROLMENT_REFUSED`): it must
  already hold a passkey and an authenticator, so a missing one is never set
  up by whoever has its password.
- **What this does not stop.** Whoever knows the password of an account with
  no authenticator, in a tenant that requires one, can set one up: that is
  trust on first use, the same as the invitation's enrolment. Turning *Require
  MFA* on does not make existing passwords stronger. An administrator who
  wants to be sure should check **Users** for people without two-factor before
  turning it on, and reset any password that may be known to someone else.

---

## Effective permissions (0.172)

*Administration → Effective permissions* answers "what can this person do
here, and why". Choose a customer (a Platform Admin; a Business Owner sees
their own), then optionally a person, a site and a device.

- **Everyone here** is a table of each person against each permission they
  hold on the customer, or on the chosen device.
- **One person** lists every permission with its answer on the customer
  (and how many devices it reaches), at the site and on the device, and why:
  Platform Admin, Business Owner, the membership's own permissions, a legacy
  role, or a technician assignment (direct or through a group, with its
  preset). Assignments that do not count now are listed with the reason
  (expired, not yet started, outside their weekly schedule, waiting for
  approval).
- **On a device**, *Yes* means one grant carries both the permission and the
  device, which is what a credential or a command needs. *Remote connect*
  also needs a grant carrying *View devices* on the device, because Connect
  reaches a technician's computer that way. *Partly* means the person can
  open the device's page, but anything needing that permission there is
  refused: their grants split the permission and the device. A *Yes* whose
  note says the device page does not open means the permission is allowed
  but no grant carries *View devices* on the device (0.175).

Every answer is the server's: it rebuilds the person as their own sign-in
would be and asks the same rules every route uses. The page changes nothing;
change access in Users, Technicians or a device's Access tab. A Platform
Admin can look at anyone. A Business Owner sees only their own customer's
people, never a Platform Admin. The security rules are §162 in
`scripts/check-security-invariants.mjs`.

---

## Seeing a device by id (0.175)

A device opens by id exactly where the device list shows it. The list shows
a technician only the devices a grant carrying **View devices** names, and
from 0.175 the device page (`GET /endpoints/:id`) and every read its tabs
make of that one device (patches, the patch policy, software, actions,
install observations, the access review, diagnostics, notes, services and
processes, the restart window, and the security, health and ticket reads
that already asked) ask the same: *View devices* through the grant on that
device. Before 0.175 the page asked only that some grant reach the device,
so a technician whose only grant on a computer carried *Remote connect*
(with *View devices* on another computer) could open its page by typing the
address while the list hid it.

Writes are unchanged: each still asks for its own permission on the device
(an edit grant can rename a device whose page it cannot open). **Connect is
unchanged** too: it has always reached a technician's computer through a
*View devices* grant and then the launch policy, so a grant carrying only
*Remote connect* never connected, and still does not. To let a technician
connect to a computer, give them one assignment that carries both *View
devices* and *Remote connect* on it (or a preset whose policy allows seeing
the inventory and connecting).

**From 0.196.4 such an assignment is refused when it is made.** An assignment
whose permissions (chosen, or copied from a group's defaults) include
*Remote connect* but not *View devices* is answered `400 CONNECT_NEEDS_VIEW`,
and the form says so before you submit. Nothing is added for you: add *View
devices*, or leave *Remote connect* out. Assignments made before 0.196.4 are
left as they are; *Effective permissions* explains them.

---

## Every route declares how it is authorized (0.176)

Until 0.176 the server's permission check allowed any route that did not
name a permission, and relied on each route checking for itself. Now every
route must declare how it is authorized, or the server refuses it (`403
ROUTE_ACCESS_UNDECLARED`) and, at start-up, refuses to start at all. A route
is authorized in exactly one of five ways:

| Declared as | Who decides |
|---|---|
| a permission (`@RequirePermissions`) | the permission check, on every request |
| a capability (`@RequireCapability`) | the capability check, on every request |
| Platform Admin only (`PlatformAdminGuard`) | the Platform Admin guard |
| public (`@Public`) | the route authenticates itself: an API key (with its scopes), a paired peer's signature, a computer's device secret, a one-time token, a verified signature, a sign-in step, or nothing at all for what is public by design (health, installers, the relay's public key, signed update metadata) |
| authorized in its handler (`@AuthorizedInHandler`) | the route's own service: the caller's scope, Platform Admin, the caller's own account, or any signed-in person for a route that reads nothing about a customer |

The last two are the only declarations a developer could add without the
server checking anything, so both are reviewed: a public route counts only
under the API-key or peer guard, or on a reviewed list with how it
authenticates itself, and an in-handler route only on a reviewed list with
its kind. A route that gains either marker without its list entry is refused.

The whole table is generated from the running code as
[`route-inventory.json`](https://github.com/agit8or1/rem0te/blob/main/docs/route-inventory.json):
for each of the API's routes, its guards, who may call it (a signed-in
person, an API key, a peer, a computer, a token holder), how it is
authorized, the API-key scopes, where the customer boundary is decided, and
(from 0.203) the step-up keys it may ask for, whether it sends a plan or a
policy for signed approval, and how it keeps to the caller's own records
(its object scope). CI fails when it is out of date or names an undeclared
route. Nobody lost access in 0.176: every route that answered before answers
the same.

From 0.203 each route also declares those three controls itself
(`@StepUp`, `@SignedApproval`, `@ObjectScope`, or their explicit "none"),
and the API refuses to start when one is missing. CI then reads the
compiled code and fails when a declaration differs from what the route's
code actually calls: a step-up it asks for but does not declare, or a scope
check it declares but no longer makes. That reading follows calls through
the route's own services; it cannot see a call made through a variable or a
callback, so a few reviewed exceptions are listed with their reasons.

From 0.214 each of those declarations is also asked. A test reads the
inventory and, for every route that takes a record id and is declared
scoped to the caller's computers, customer, people or own records (297
routes), asks for a record of another customer as a Business Owner, a
Business User given one computer, and a technician assigned one computer.
Every answer must be "not found" or "not allowed", never the other
customer's data, and nothing of theirs may change. A new route of that kind
that the test cannot ask fails the build until it is asked or listed with a
reason. It found one gap, now closed: an action, a patch or software
deployment or a patch policy that named no computer was readable by anyone
signed in, because only its computers were checked. Each now checks its own
customer first.

---

## Accounts that are not only one customer's (0.183)

An account is a person, not a membership. A technician's assignments at
other customers, technician groups, platform permissions and Platform Admin
all belong to the account, so whoever controls its sign-in holds every one
of them. So:

- A Business Owner can invite a new email, but **only a Platform Admin can
  add an email that already has a Rem0te account** to a customer. The owner
  is told *That email already has a rem0te account* (`ACCOUNT_EXISTS`).
- A Business Owner cannot change the profile, password, two-factor, access,
  status, level or permissions of a member whose account holds anything
  outside the customer, including a revoked or pending technician
  assignment (`PERSON_HAS_OUTSIDE_AUTHORITY`). A Platform Admin can. The
  owner can still remove them from the customer through Offboarding, which
  never suspends such an account.
- Resetting another person's password, two-factor or access, or changing
  their email, asks you to confirm it is you when *Permissions, roles and
  other people's sign-in* is set to ask (Settings → Confirm it is you).

## Access review and offboarding (v0.20)

Each device lists who can reach it and why; offboarding removes a person's
access and reports which RustDesk credentials they obtained, so those can be
rotated. Revocation alone never changes a password someone already saw. See
[offboarding.md](offboarding.md).

**Narrowing access counts as losing it (0.230).** Every change on this page
that takes reach away, not only removing or suspending someone, stages a
rotation of the passwords the person was shown on the devices they no longer
reach and, with Managed Secure Access on, revokes their live managed
sessions there: a member losing View, Remote connect or Edit computers;
setting a Business User's level again (it resets their permissions); a
Business Owner demoted; Platform Admin removed; a person's access reset; a
device switched to assigned users only, re-granted with a window that does
not hold now, or archived; a customer disabled or archived; a technician
group deleted or narrowed, or a preset that stops granting inventory view.
Widening someone, or changing a permission no device reach depends on,
changes nothing. Platform permissions reach no device, so removing one
changes nothing either.

**Narrowing what a session may do ends a live managed session that no longer
fits (0.235).** With Managed Secure Access on, revoking or letting lapse a
temporary control grant, tightening a preset's session permissions or
limit, tightening the platform or a customer's access policy, or moving a
device into a protected class re-checks the live managed sessions it covers,
and revokes one whose terms are wider than a fresh Connect would now get.
Widening changes nothing. See
[managed-secure-access.md](managed-secure-access.md) §3.12.

---

## Quick Connect

Quick Connect is a **permission, not a role**. Three things must all be true:

1. **Platform master switch** — `PlatformSettings.quickConnectEnabled` (Settings → Quick Connect).
   Off here means unavailable everywhere, whatever anything else says.
2. **Per-customer switch** — `Customer.quickConnectEnabled`. Platform Admin sets it.
3. **Per-user permission** — `support:quick_connect`. Business Owners hold it implicitly *if* the
   customer is enabled; Business Users need it granted; Platform Admins always have it when the
   master switch is on.

`GET /api/v1/quick-connect/status` returns which of the three failed, so the UI can say why rather
than showing an unexplained disabled button. Denied attempts are audited as
`QUICK_CONNECT_DENIED` with the failing condition.

---

## Migration from the old model

Migration `0009_business_access_model` remapped every membership. Least privilege was preserved:

| Legacy role | Becomes | Capabilities |
|---|---|---|
| Platform Admin | Platform Admin | everything |
| Tenant Owner | **Business Owner** | all customer capabilities |
| Tenant Admin | **Business Owner** | all customer capabilities |
| Technician | **Business User** | view · connect · sessions · history |
| Billing Admin | **Business User** | users:view · audit:view — **no device access** |
| Read Only | **Business User** | view · sessions · history · audit — **no connect** |
| Customer Portal | **Business User** | view · connect · sessions · history |

An old **Read Only** user does *not* come out of the migration able to start a remote session, and an
old **Billing Admin** — who never had `endpoints:read` — gets no device capabilities at all.

### Why legacy values still exist

`RoleType` still contains `TENANT_OWNER`, `TENANT_ADMIN`, `TECHNICIAN`, `BILLING_ADMIN`,
`READ_ONLY` and `CUSTOMER`. PostgreSQL cannot drop an enum value that historical rows may
reference, and `Role` rows are referenced by `Invitation.roleId` and by historical audit joins.

They are **tombstones**: no membership points at them, nothing in the application assigns them, and
the `Role` rows themselves were renamed `(retired) …` and marked non-system so they cannot be picked
from any selector. `capabilities.ts` retains a read-only translation table so a membership that
somehow predates the migration is still resolved at least-privilege rather than silently granted
nothing.

The `Customer` table likewise keeps its name — renaming it would mean rewriting every foreign key
for no behavioural gain. The domain, the API and the UI all call it a Customer.
