# Technician Guide

Day-to-day use of Rem0te: finding a device, connecting to it, helping someone
who is not enrolled, and keeping the remote-control client current.

Screenshots are captured from a seeded demo instance. Every customer, person and
device in them is fictional.

> **Terminology.** A **Customer** is a customer organisation and the security
> boundary: a Business User only ever sees their customer's devices. A
> **Device** (or enrolled client) is a machine with the Rem0te agent
> permanently installed. See
> [access-control.md](access-control.md) for who can do what.

---

## 1. Sign in

![Sign in](screenshots/guide/tech-01-signin.png)

1. Your username. Your email address works in the same field too (0.323;
   the picture above predates the change and still says *Email*).
2. Your password.
3. Sign in.

With two-factor authentication you are asked for a code next. Single-use
recovery codes work here too.

### On a phone or a narrow window (0.34)

Below 768 px wide (a phone, or a tablet held upright) the **☰ menu button** at
the left of the top bar opens the sidebar as a panel over the page. The
customer switcher, Help and your profile menu (theme, *Sign out*) stay in the
top bar. Choosing a page, **Esc**, tapping outside or the **✕** closes it.
While open, the keyboard stays inside it and a screen reader treats it as a
dialog named *Main menu*.

Wide tables (the device list, reports, API keys) and the device workspace's
tabs scroll sideways inside their own box; swipe the table, not the page.

### Finding your way (0.87)

The menu is nine groups: **Dashboard, Devices, Remote support, Monitoring,
Patching, Automation, Reports, Security** and **Administration**. The group
holding the page you are on opens by itself; pin one to keep it open.

- **Standard** mode (the default) lists the everyday pages. Every other page
  is a tab on one of them and is in Ctrl+K. **Advanced**, in the profile menu
  at the top right, lists them all.
- **Workspace** (0.90), also in the profile menu, puts a role's pages in
  front. *All pages* is the default. *L1 support* lists the dashboard,
  devices, alerts, remote support (sessions, Quick Connect, support
  requests, the technician client) and Tasks. *L2 support* adds patching,
  the software catalog, the script library and the patch and software
  compliance reports. *L3* adds schedules, client updates and rollouts,
  monitoring policies and alert rules, backups, agent deployment and
  migration, mobile devices, managed sessions and the Security group.
  Administration is in *All pages* only. A group with none of the
  workspace's pages leaves the menu; the page you are on is always listed;
  the menu's foot names the workspace, with *Show every page*. On a
  device's page a workspace orders the tab groups (L1 puts Health, Tools and
  Remote first) and removes none. **A workspace is a menu, not a
  permission**: every page is still in Ctrl+K, opens from a link and checks
  what you may do as before. Escalation and PSA tickets have no page of their own:
  alerts escalate through a monitoring policy's notification steps, and
  tickets show on the alert and the device when a PSA is set up.
- **The toggle** at the top left collapses the menu to icons. Hover or focus
  one for its name; click it for its pages. It stays as you left it, on any
  browser you sign in on.
- **The top bar** holds the breadcrumbs, the customer you are working in,
  search, quick actions, your **favourites and recent items** (the star),
  critical alerts, chat, tasks, Help and the profile menu (theme Light, Dark or
  System; density; mode; workspace; *Sign out*).
- **Favourites.** The star on a device or customer page adds it; the star menu
  adds the page you are on. At most 50. Something you can no longer see drops
  out of the list by itself.

No address changed: an old bookmark still opens its page.
[Where things moved](NAVIGATION_MIGRATION.md) lists every old menu entry.

### The dashboard: what to work on (0.31)

Signing in lands you on the **Dashboard**: from stored data, what is broken,
for which customers and devices, what is being worked on, and what to do next.
It covers only what you can see (a Business User their granted devices, a
technician their assignment, a Platform Admin every customer). A section you
have no permission for is not shown, never shown as a zero.

![The dashboard at 1366×768 as a Platform Admin: the customer, view and site pickers, the summary strip, five Work on next rows and the bottom tabs](screenshots/guide/home-admin-dark.png)

1. **Customer** — *All permitted customers*, or one customer. A Business Owner or technician with one customer sees its name instead of a picker.
2. **View** — *Every device* you may see, or *My devices*: the devices you have made favourites.
3. **Site** — *Every site*, or one site of the customer.
4. **The summary strip** — each figure opens its list, already narrowed to the customer, site and view above.
5. **A Work on next row** — where, the issue and why, owner and how current the evidence is, priority and age.
6. **The next step** — a button only when you may take it.
7. **Activity | Alerts | Recent devices | Locations** — the bottom tabs, which give up their height to Work on next first.

The light theme is the same page:
![The same dashboard in the light theme](screenshots/guide/home-admin.png)

**Views, site and selection (0.167, *Hearth*).** The three pickers are in
the address bar (`?customer=…&site=…&view=mine`), so a refresh, bookmark or
shared link keeps them. They only narrow what you may already see: a
technician restricted to three computers sees at most those three under any
view, and another customer's site shows nothing. Every figure and *View all*
link carries the narrowing (the device list, alerts and tasks read `siteId`
and `mine` from the URL and say so above the list).

At 1366×768 and 100% zoom the scope and at least five Work on next rows (when
there are five) fit without scrolling: the page lowers the bottom tabs, or
turns them into links, until five whole rows fit.

![A row selected: its compact preview over the side column](screenshots/guide/home-preview-dark.png)

1. **The row's arrow** — selects the row (Enter or click) and opens its preview; hovering it briefly shows the preview without selecting.
2. **The preview** — every issue of the row with its reason, owner, evidence and next step. It is built from what the page already loaded and makes no request of its own. Escape or × closes it.

Selection, preview and focus survive the 30-second refresh and a reload; a
row that has gone is deselected.

![A Business Owner's dashboard: their customer by name, and Work on next](screenshots/guide/home-owner-dark.png)

1. **The customer** — a Business Owner sees their own customer by name, with no picker.
2. **Work on next** — only that customer's rows.

![A technician restricted to three computers](screenshots/guide/home-technician-dark.png)

1. **The scope** — the customer of the technician's assignment.
2. **Devices online** — counts only the computers the assignment names.
3. **Work on next** — rows for those computers only; a row the technician cannot act on has no next step.

On a phone each row stacks priority, issue, reason, and where and whose,
within the screen width.

From 0.129 (*Lookout*) the page reads top to bottom as:

- **One header**: *Dashboard*, the customer it covers, how old the data is,
  *Panels*, *Hide device locations* and, for Platform Admins, *Server health*.
- **The summary strip**: four figures — *Devices online* (online / total,
  with agent silent and offline under it), *Critical alerts* (open critical
  alerts, with how many are open at any severity under it), *Restart
  pending* and *Patch compliance* — and four small counters: *Failed
  actions*, *Pending approval*, *Active sessions* and *Warranty*. Each
  opens its filtered list.
- **Work on next**, the largest card: one row per device — device, customer,
  its issues, the worst severity and how long — most urgent first. A device
  with a failed update and a pending restart is one row with both issues,
  each with its own reason (hover it) and detail. The customers it touches
  are named in the card's header.
- **Patch status** and **Being worked on** on the right: compliance and scan
  coverage side by side ("0% compliant · 4 of 4 scanned"), then pending, too
  old and never scanned; and one short row per job in hand (what, which
  device, its state), or *Nothing in progress.*
- **Activity | Alerts | Recent devices | Locations** along the bottom, as
  tabs. Activity opens first; then the tab you last chose (in this browser).
  *Locations* is the device map, fitted to the devices in scope.

| Part | What it is built from |
|---|---|
| **Site outage** strip | An open site-outage alert: several devices at one site stopped reporting together |
| **Devices** | Active devices (archived and not-yet-enrolled ones excluded): online, offline, and *agent silent* — reachable through RustDesk but the agent has not checked in for 30 minutes, so nothing it reports is current |
| **Critical alerts** | Open critical alerts; the line under it counts alerts open at any severity. Alerts in a maintenance window are counted apart, not as critical |
| **Failed actions** | Approved-action and patch targets that failed, were refused or did not run in the last 7 days, plus any whose outcome is unknown (those block new requests until someone records what they found) |
| **Awaiting approval** | Plans waiting for the approval roster. Approval happens on the signer, never here; expired requests are not counted |
| **Restart pending** | Devices whose latest update scan says the system (Windows, or a Linux package manager) is waiting for a restart, or that have a *restart pending* alert. A scan older than 36 hours is flagged stale |
| **Patch compliance** | Of the devices with an update scan under 36 hours old, the share that list no pending updates; with no fresh scan at all it says *No data*. The **Patch status** card breaks it down (up to date, updates pending, stale scan, never scanned) with coverage and scan ages |
| **Active sessions** | Sessions connected now, and ones still launching. A session row that has not moved for 12 hours is not shown as live |
| **Work on next** | One row per device, most urgent first (below), each issue with the reason it is there. From 0.129 it also holds what *Devices needing attention* (offline and agent-silent devices) and *Customers affected* (named in its header) showed |
| **Being worked on** | Live sessions, acknowledged alerts (and who acknowledged them), actions in flight, patch deployments in progress |
| **Alerts** tab (0.55, *Recent alerts* until 0.129) | The newest open and acknowledged alerts: severity, device, customer, how long, and the automatic PSA ticket's reference. Each links to the alert. Needs *View alerts*, and lists only devices you can see. With no monitor configured it says so and links to **Monitoring → Monitoring policies** (*Add recommended*) |
| **Recent devices** tab | The devices of your own most recent sessions |
| **Activity** tab | Alert, action, patch, session, device and support-request events from the audit log, last 7 days. Needs *View customer audit log* |

**How "Work on next" is ordered.** A fixed ladder, then oldest first: site
outages, critical alerts, actions with an unknown outcome, known-exploited
vulnerabilities, failed actions, blocked or paused patch rings, warning
alerts, offline devices, security policy drift, overdue password rotations,
failed client rollouts (Platform Admins), security exceptions about to
expire, approval requests, agent-silent devices, overdue reboots, stale
critical security checks, restarts pending from a fresh scan, then info
alerts. Each step has a priority in words: *Urgent*, *High*, *Normal* or
*Low*. A device's row takes the place of its most urgent issue,
its worst severity and its oldest age. Acknowledged alerts are
not in it (someone has them), nor are alerts in a maintenance window or offline
alerts grouped under a site outage. Nothing is ranked by anything the dashboard
cannot see, such as a customer's contract.

**What a row says (0.165).** Customer and site, the device or how many it
covers, priority, the reason in plain words, owner (*Unassigned* when nobody),
age, and how current the evidence is: *Current*, *Stale* or *Unknown*, never a
guess. The next step is a link only when you may take it. Several items of one
cause at one site are one row with a count (thirty restarts, one row).

**What is in it, and for whom.** Each cause follows its own page's rule and
appears only to someone who can act on it:

| Cause | Shown when | Who sees it |
|---|---|---|
| Known-exploited vulnerability | The KEV feed is on and current, and the device's latest update scan still offers a fix for a CVE on CISA's list. A device whose exposure cannot be decided now (a stale scan, an old agent) is not a row — that is unknown, never "not exposed" | *View security* over the device, and may request an approved action on it |
| Security policy drift | Not compliant, or two assignments in conflict, past the 24-hour grace period, from a current score visit | *Configure security* over the device |
| Exception expiring | An accepted risk ends within 14 days | *Configure security* over its device, or the whole customer for a wider one |
| Password rotation overdue | A staged RustDesk password the device has not acknowledged for a day; or (0.205) an automatic rotation after use that failed five times and is no longer retried | *Edit computers* over the device |
| Reboot overdue | A restart pending from a current scan, and the device last started over 7 days ago (an unknown start is never overdue) | Anyone who sees the device; *Schedule a restart* only with the right to request one |
| Critical security checks unknown | A critical control of the device's platform has no result newer than four days | *View security* over the device |
| Patch ring blocked | A deployment paused, or, under *Test on one computer first*, a pilot ring whose gate will not open by waiting: too many failures, an uncertain outcome to reconcile, a canary that has not confirmed its updates took effect, or one that proved nothing. A pilot still soaking, a later ring already requested and an all-at-once deployment are not rows. The row gives the gate's own words; reading the queue never pauses or completes a deployment (opening the deployment still pauses one with too many failures, and the row then says *paused*) | Its creator, the customer's Business Owner, a Platform Admin |
| Approval waiting | Every approval queue: approved actions, patch policies, schedules, scripts, technician access | Someone who can decide it here, or for signer-approved work its requester, the Business Owner or a Platform Admin |

The page a figure or *View all* opens (alerts, tasks, sessions, the audit
log, exceptions, policies, offboarding) shows that one customer, with a way
back to every customer you can see, and applies its own permissions.

Every item and figure links to where you act on it (the device's Monitoring,
Patches or Actions tab, the patch deployment, the alerts list). The page polls
every 30 seconds and says how old its data is. Server health (CPU, memory,
disk, relay) is under **Settings → System status** for Platform Admins.

**What a number means (0.101).** Each figure and card has an ⓘ button saying
exactly what is counted and left out, linking to the records behind it
(*Devices* the device list, *Patch compliance* the patch report, *Activity*
the audit log). A figure nobody could measure says so rather than showing a
reassuring zero: with no monitor, *Critical alerts* reads **No monitors**;
with no recent update scan *Patch compliance* reads **No data**.

**Which cards you see (0.101).** **Panels** (top right). *Your role* is the
default: technicians and Platform Admins see every card; a Business Owner
sees the same queue (titled *Devices needing attention*), patch status, the
alerts and activity tabs and the map, without *Being worked on*. Or pick
*Technician*, *Owner*, or tick cards (*My choice*). The choice is saved to
your account and changes only this page; a card you have no permission for
is never shown. *Hide device locations* is the same choice for the map.

**Layout (0.129).** In a window at least 1024 wide and about 520 tall the
dashboard fits without scrolling, also with a red containment strip showing.
Every list shows only the whole rows that fit, with *Showing 1–5 of 18*,
previous and next, and *View all*; nothing scrolls inside a card and nothing
is shrunk. Shorter, the padding tightens first, then the bottom tabs become
buttons (*Locations* opens the map in a dialog) so *Work on next* keeps the
room. A refresh keeps the tab, the page and the focus. On a phone or at high
zoom the cards stack and the page scrolls. (0.101 to 0.128 fitted only
windows of 1280 × 1000 or more.)

![The device map on the dashboard, with clustered markers per city](screenshots/guide/dashboard-map.png)

1. **Device locations** — placed from the address each device last checked in from, clustered by city with a
   count. Green while an agent there checks in, amber when the only devices there are reachable through RustDesk
   with their agent silent (south of Portland), grey when all are offline. Drawn from a bundled outline; no tile
   server is asked where your customers are.
2. **Hide device locations** — folds the map away; saved to your account with **Panels** (0.101). From 0.129 the
   map is the *Locations* tab, zoomed to the customer in scope.

---

## 2. Find a device

**Devices** lists every machine you can see: for a Business User only those
assigned to you or shared company-wide; for a technician only those your
assignment names.

![Devices list](screenshots/guide/tech-02-computers.png)

1. **Devices** — the menu group: *All devices*, *My devices*, *Customers*, *Add device* (for anyone with *Add
   devices*) and the others.
2. **Search** — matches name, hostname, public (WAN) IP address, OS, alias, RustDesk ID, customer,
   site and the signed-in user, on the server, across every page.
3. **The table** — online devices first, then by name; click a column heading to sort (again to reverse).
4. **Add device** — enrol a new machine (§5). Until 0.32 there were two buttons
   here, *Enroll Client* and *Generate Enrollment Link*; both became this one.

### What the columns mean

| Column | What it shows |
|---|---|
| **Device** | Name, hostname, and a dot: green online (the agent is checking in), amber reachable through RustDesk with the agent silent, grey offline. A star marks a favourite (0.89). **When another device you can see has the same name**, the cell also says its customer and site, at every width (0.89). On a phone every row says them there, because the Customer column is hidden. |
| **Customer / Site** | Who the machine belongs to and where. |
| **OS** | An icon and the reported Windows edition or platform. |
| **Health** | The worst *open* monitoring alert, in words (0.68): **Issues** (critical), **Warning**, **Healthy** (none, or informational only, and the agent is reporting) or **Unknown** (no warning or critical, but the agent is silent or the device offline: a silent agent raises nothing). Healthy only means no monitor says otherwise. The label opens the device's **Monitoring** tab (0.70). **Clear**, beside Warning or Issues, resolves every open alert on the device after you confirm; it changes no monitor, so anything still wrong is raised again at the next check. Each cleared alert is audited. |
| **Agent** | *Signed* (the 0.27+ signed agent), *Standard*, or *No agent report*, with when it last checked in. |
| **Last seen** | *Online*, *Reachable (RustDesk) · agent silent …* in amber, or how long ago it was last heard from. |
| **Logged-in user** | Who the last heartbeat said was signed in. |
| **CPU / RAM / disk** | The last resource sample and its age. |
| **Pending patches** | From the last update scan: how many are waiting, and a *restart* tag if Windows wants one. |
| **Alerts** | How many monitoring alerts are open (or acknowledged). Click it for the device's Monitoring tab. |

**Narrower windows show fewer columns (0.47.1, 0.48.1)**, so the list never scrolls sideways: **Last seen** from 1440
pixels, **Agent** from 1536, **OS** from 1700, **Site** from 1860 and **Logged-in user** from 2000. At 1280 to 1439
pixels that leaves Device, Customer, Health, CPU / RAM / disk and Pending patches; 1920 shows everything but
Logged-in user. The column picker shows each one's width, e.g. *(1700 px and wider)*; a column you chose is only
hidden while the window is narrower. **Alerts** is off by default (**Health** already shows the worst open alert);
turn it on under **Columns**. A browser that saved its own column choice keeps it. Device names never wrap on a
desktop; long customer and site names are cut short (full name on hover); **Connect** stays pinned on the right.
**On a phone (0.89)** the Customer column is hidden and a long name wraps, at its hyphens first.

**Every number says how old it is, and an old one is greyed**: what the machine last said, not what it is doing
now. A resource sample is stale after 15 minutes (five missed heartbeats); an update scan after 36 hours.

Health and Alerts need **monitoring:alerts**. Without it those columns are not offered and cannot be filtered or
sorted on; the list says so at the bottom.


### Filters, columns and saved views

- **Filters** — customer (when you can see more than one), site, device group,
  online (*Online (agent checking in)*, *Reachable, agent silent* or *Offline*), open or critical alerts, *Restart pending*, agent type, and
  archived devices. **More filters** (0.34) adds platform (Windows, Linux,
  macOS, other), **Windows role** (0.89: *Server* when the reported OS name says
  Server; *Workstation* when it names another Windows edition; a device that reports
  no edition — only "Windows NT 10.0…", which Windows 11 24H2 and Server 2025
  share, or nothing — is in neither, never guessed), **device type** (0.301: the
  device's class — workstation, server, domain controller, hypervisor, backup server,
  RMM host or unclassified; a rule group may use it), OS name contains, tag (exact),
  update state (pending, none pending, scan stale, never scanned, and from 0.89
  *security or critical updates pending*, which only a signed agent's scan can
  say because only it records each update's classification), a RustDesk version range (dotted numbers,
  compared numerically — 1.10 is above 1.9; a device with no reported version
  or a non-numeric one such as a nightly never matches a range) and last seen
  (not seen for N days, which includes never; seen within N days).
  They combine; *Clear* resets them. The address bar carries the view, so you
  can bookmark it; whoever opens the link sees only their own devices.
  On a phone (0.35) a **Filters** button beside the search (with how many are
  set) opens a sheet of the same controls, each applying at once; *Show N
  devices* closes it. From 0.89 the phone's toolbar is one row: search,
  **Filters**, **Views** and **⋯** (compact rows, Export CSV).
- **Columns** — which columns show (a *Groups* column lists every group the
  device is in; so does the CSV's, separated by `; `). **Compact rows** is a
  toggle (pressed means compact; until 0.89 it showed the current state).
  Both are remembered in this browser.
- **Built-in views** (0.89, at the top of **Views**) — *My favourites*,
  *Recently opened*, *Critical alerts* (with *monitoring:alerts*), *Offline*,
  *Windows servers*, *Windows workstations*, *Linux*, *macOS*, *Restart
  pending*, *Security or critical updates pending*, *Agent needs an update* and
  *Warranty ending* (within 90 days). Each only sets the list's own filters
  (your customer and site stay), scoped to you; nothing is stored, and the
  line above the table says which view is open. The menu also names the
  directive's views not offered yet, and why: failed automation and backup
  failures (the list does not read task or backup results yet) and aging
  hardware (no purchase or manufacture date is collected).
- **Favourites** (0.89) — *Add to favourites* in a row's **⋯** menu, or the
  star on a device's page, adds it to *My favourites* (the sidebar's
  favourites, 0.87; at most 50, yours alone). *Recently opened* lists the
  last 15 devices you opened. Both can be saved in a view (each person sees
  their own) but never used in a rule group. A favourite you can no longer
  see is not listed.
- **Views** (0.33) — the current filters, sort, columns and density under a
  name, stored on your account; never the devices. **Personal** (only you) or
  **shared** with everyone in one customer who can see devices. Sharing, and
  changing or deleting a shared view, is for a Business Owner, a technician
  with *computers:edit* over the whole customer, or the MSP, and is audited. A
  shared view's filters cannot name another customer or its site or group.
  **Opening a view shows only the devices you can see**: a Business User
  opening the owner's "everything" view gets their own devices, and a view
  filtering on alerts is refused without *monitoring:alerts*. Views saved in a
  browser by 0.31 or 0.32 are offered for import once (*Import N views saved
  in this browser*). Deleting a shared view
  asks first, in a dialog (0.89).
- **Device groups** (0.33, *Views → Device groups…*) — named, static groups of
  one customer's devices, for filtering and acting together. From 0.34 a
  device can be in **several** groups of its customer; adding, removing or
  deleting a group touches only that membership. A group's count counts a
  device once per group it is in. An enrolment link can name a group: the new
  device joins it on install (re-enrolling adds that group and keeps the
  others). A device moved to another customer leaves all the old customer's
  groups. Creating, renaming, deleting and changing members is for a Business
  Owner, a technician with *computers:edit* over the whole customer, or the
  MSP — never a Business User, whatever they hold, because a Business User may
  see only some of the customer's devices. A group cannot hold another
  customer's device and grants no access. Every change is audited. Groups
  made before 0.33 that span customers (or have no members) belong to no
  customer: they still filter, and cannot be edited here.
- **Rule groups** (0.34, *Views → Save filters as a rule group…*) — a group
  whose members are whichever of its customer's devices match a rule **right
  now**. The rule is the list's own filters: set them, then save. It can use
  site, online/offline, alerts, *Restart pending*, agent type and everything
  under *More filters*; search, customer, group and the archived filter are
  never part of a rule (the group already belongs to one customer, and the
  list's own Archived filter still applies). No members are stored: the server
  works them out every time the group is read, so a device that goes offline
  has left an "Online" group the next time anyone looks. Everyone sees only
  members they can already see, and a rule on alerts is not offered to, and
  refused for, someone without *monitoring:alerts*. A rule group appears in
  the group filter (marked *rule*), the *Groups* column and the CSV. It cannot
  be edited by hand, named by an enrolment link, or turned into a static group
  (or back); to change it, set the filters and use *Device groups… → Use
  current filters*. Who may manage one is as for a static group; each change
  is audited with the rule before and after. At most 50 rule groups per
  customer. A stored rule that can no longer be read matches nothing (never
  the whole customer) and the groups dialog says so.
- **Select and act on many** (0.33) — tick rows (the header box ticks the page;
  the selection survives paging and filtering) and a bar offers: **Add / Remove**
  from a group, **Refresh inventory** (also re-checks Windows Update),
  **Queue client update** (Platform Admin only) and **Export selection**. At
  most 200 devices per request. The server checks each device as if acted on
  alone and lists every refusal and why: not visible to you, no permission,
  archived, Linux, no device secret, under an *updates* containment pause, in
  another customer than the group, already current. A bulk refresh counts
  toward your limit on distinct devices per window (the fleet-abuse guard);
  the list stops at that limit and says so rather than pausing you. There is
  deliberately no bulk connect, archive, delete or approved action. Each bulk
  request is audited once per customer it touched, beside each device's own
  entry.
  **Filtered by a rule group** (0.34), the bar acts on the group itself: its
  members are worked out when you click, as you see them, at most 200 (more
  is refused, never cut short), then each is checked as above. *Copy into*
  puts the devices that match now into a static group. The audit entry
  records the group and how many it resolved to.
- **Export CSV** — every device in the current filtered view (not just this
  page), up to 10,000. It needs *computers:view*, contains exactly what you
  can see, and **each export is recorded in the audit log** with its filters
  and row count. *Export selection* limits it to the ticked devices.
![Three devices ticked: the filters, Views, Columns and the bulk-action bar](screenshots/guide/device-list.png)

1. **Search** — the device list's own search, across every page.
2. **Group** — one of the filters; the others are customer, site, online, alerts, agent, *Restart pending* and archived.
3. **Views** — saved filters, sort, columns and density, personal or shared (below).
4. **Columns** — which columns show; *Comfortable / Compact* beside it sets the row height.
5. **The row's box** — ticks the device; the header box ticks the page.
6. **The bulk bar** — appears while anything is ticked: group membership, *Refresh inventory*, *Queue client update*, *Update agent*, *Upgrade to full agent…*, *Export selection*.

![The Views menu: personal views, views shared in a customer, Save current view and Device groups](screenshots/guide/device-views.png)

1. **Views** — shows the active view's name once one is open.
2. **A shared view** — with the customer it belongs to. Opening it still shows only the devices you can see.
3. **Save current view…** — the filters, sort, columns and density, under a name; *Save filters as a rule group…* and *Device groups…* below it make and manage groups.

- **Connect** on a row works exactly as it does on the device page. **⋯** opens the
  device, or its Patches, Monitoring or Test connection tab, or copies its hostname.

There is no RustDesk ID column any more. The ID is still on the device's page,
and search still finds a device by it.

**Online means the agent checked in within the last 30 minutes** (it
heartbeats every 3 minutes, so a dropped machine shows Offline a few minutes
later). A machine RustDesk can still reach whose agent has gone quiet is
neither (0.35): amber, **Reachable (RustDesk) · agent silent** with how long;
remote control should work but monitoring, patching and actions are not
reporting — try **Update agent** on its Agent card. The dashboard counts these
apart.

### Search everything — Ctrl+K (0.33)

The **Search** box at the top of every page, or **Ctrl+K** (**⌘K** on a Mac)
from anywhere, searches devices, customers, sites, people, open alerts,
scripts, patch policies and automation schedules (scripts and policies from
0.87), and the console's pages by name. Empty, it offers recent items and
quick actions. Type 2 to 100 characters; results appear when you pause.
**↑ / ↓** move, **Enter** opens, **Esc** closes; Ctrl/⌘-click opens a new tab.

![Ctrl+K with "harb" typed: eight devices, then a customer](screenshots/guide/search.png)

1. **The search box** — at least two characters; the matched part is highlighted in each result.
2. **Devices** — at most eight, online first among equals, with a link to the device list's own search for the rest.
3. **Customers** — then sites, people and open alerts, each group only if you have its list page's permission.

| Group | Matches on | Opens | Needs |
|---|---|---|---|
| **Devices** | Name, hostname, RustDesk ID, serial number, signed-in user, public (WAN) IP address, a network adapter's IPv4, alias | The device's page | *View devices* |
| **Customers** | Name, code, email, city | The customer's page | Nothing beyond being in it (as the Customers list) |
| **Sites** | Name, city, address | The device list filtered to that site | *View devices* |
| **People** | First name, last name, email — "jane doe" finds Jane Doe | The Users list, filtered to that person | *View business users* |
| **Open alerts** | Title (open and acknowledged only) | The device's Monitoring tab, or the alerts list | *See and work alerts* |

**What a device result shows.** Name, online or offline, customer and site,
and (unless the name matched) *which* field matched and its value (*Serial:
5CG1234XYZ*, *RustDesk ID: 123456789*, *Adapter IP: 10.0.4.17*). Only that
field is sent, and it is already on the device's page for anyone who can open
it, the only devices search can find.

**Order and limits.** Exact match, then starts-with, then contains; among
equals, online first, then by name. At most **8** per group; more says
*first 8*, and devices link to the device list's own search, which pages
through everything (matching OS, customer and site names, but not serial
numbers or adapter addresses).

Archived devices and inactive sites are not found, as on their lists.

**You only find what you could already open.** Each group uses its own list
page's rule, not a copy: devices from the device list's scope, customers,
sites and people from their list routes, alerts from the alerts list. A group
you have no permission for is **left out**, never shown as empty. Another
customer's device, site or person is never found, not even by exact hostname
or RustDesk ID. Search grants nothing: opening a result applies that page's
own check again.

**Privacy and limits.** Searches are not audited (a keystroke is not an
event), and the API does not log the query text (an error logs the path
only); a reverse proxy's own access log does record each request's address.
Results are sent with `Cache-Control: no-store`. Searching is limited to **120
requests a minute per client address**, then *Too many searches* until the
minute is up; a request fires after a 200 ms typing pause, so ordinary typing
stays well inside it.

**How fast.** End to end through the API on a shared scratch Postgres 16
(Platform Admin, every device in scope): 50–70 ms over 2,000 devices and
300–450 ms over 20,000, in line with the device list's search (56 ms and
320 ms). A two-letter query matching nearly every device (*pc*) is the slow
case, about 0.3 s and 1 s, because every match is ranked. There is no search
index; the trade-off is in the 0.33 changelog.

### The device workspace (0.31)

Opening a device gives you one page for it.

**The header**: name, status (*Online*, *Offline since …*, or, in amber,
*Reachable (RustDesk) · agent silent 12 d*), customer, site and **last seen**
(*stale* when check-ins were missed). Under it, the **attention strip** links
each thing to look at to its tab: open alerts with the worst severity (→ Monitoring), *Restart
pending* and pending updates with the age of the scan (→ Patches), a refused
heartbeat or an out-of-date agent (→ Overview), and which agent the device runs
— *Standard agent*, *Signed agent* or *RustDesk only* (see
[What each agent can do](capabilities.md)).

**Naming it (0.68).** **Rename** sets the device's name everywhere in Rem0te
and a short description under it. The agent never overwrites the name; the
hostname is kept, shown beside it when different, searchable, and *Use
hostname* restores it. **Aliases** (Overview's Assignment card) are other
searchable names. The **Notes** card shows the latest three notes and takes a
new one; all of them, and editing, are on History. All of it needs
*Rename/edit devices*; renames and alias changes are audited.

**The actions:** **Connect**, **Terminal** (Windows), **Tools** (below), **Diagnose** (opens Diagnostics), **Run action**
(opens Actions; disabled, with the reason as its description, when the device
lacks the signed agent or no approval signer is configured), **Patch** (opens
Patches) and **More**: view-only connect (technicians), the diagnostics report,
*Reinstall agent* and *Archive device*, each behind a confirmation. On a
phone, Diagnose, Run action and Patch move into **More** too.

**The agent's buttons (0.88).** A standard agent shows *Upgrade to full agent*
and *Update agent* beside them. A signed agent's *Check for update now* is in
**More**; when the agent is out of date, the *Agent out of date* chip runs it.
The attention strip names the agent and its version, so there is no separate
"Full agent" badge.

**How old it is (0.88).** Every tab showing something the device reported
says its age at the end of the tab row: *Inventory collected* (Overview,
Software), *Last check-in* (Performance), *Last monitoring report*
(Monitoring), *Update scan* (Patches) and *Snapshot taken* (Processes,
Services, Network). It is *stale* only where a rule says so: the 30-minute
check-in window, the server's verdict on the update scan, and a snapshot over
a day old. Nothing reported is *not reported yet*, never fresh. Diagnostics,
Actions, Event logs, Terminal, Files, Chat and History date each row instead.

**Tools (0.75).** **Tools**, beside Connect, lists what can be done to this
device in eight groups: Diagnostics, PowerShell / Scripts, Services &
Processes, Software, Windows Updates, Networking, Security and Maintenance.
Each tool opens an existing flow with the right thing chosen (the diagnostic
marked, the action picked, the Security log selected) or, for scripts, the
script library. Nothing runs from the panel: the tab's own button and
confirmation do, and the server checks access, containment and the approval
signer as before.

| Group | Tools, and the flow each opens |
|---|---|
| Diagnostics | Test connection (Diagnostics tab), Refresh inventory, Disk space, Service health, Top processes, Recent system errors (Diagnostics checks), Download diagnostics report |
| PowerShell / Scripts | Run an approved script (Automation → Scripts; `windows.script.run`) |
| Services & Processes | Services and Processes (their tabs), Start/stop/restart a service (`windows.service.control`, from a row), Restart an allowlisted service and Start the Print Spooler (Actions), End a process (`windows.process.stop`, from a row) |
| Software | Installed software, Install software (`windows.software.install`), Remove a program (`windows.software.remove`) — the Software tab |
| Windows Updates | Check for updates now and Restart pending? (Patches), Restart signals (a Diagnostics check), Install updates (`windows.update.install`, Patches) |
| Networking | Network adapters (Network tab), Network connectivity, DNS resolution, DNS lookup, TCP port test and Routes (Diagnostics checks; the lookup and port test need *Remote connect*), *Flush DNS / renew DHCP — coming later* |
| Security | Windows support (from the inventory), Microsoft Defender, Firewall, BitLocker, Secure Boot and TPM, Local administrators (Diagnostics checks, 0.76), Security event log (Event logs, with Security and Information chosen) |
| Maintenance | Time sync, Windows activation, Unexpected shutdowns, Scheduled tasks, Signed-in sessions (Diagnostics checks, 0.76), Schedule a restart, Cancel a scheduled restart, Collect diagnostic logs (Actions) |

Each tool says whether it can work here, and why not:

| State | Means |
|---|---|
| Available | Opens and can be used now (in direct mode an action is signed when you request it, after a fresh sign-in) |
| Needs approval | An approved action: two approvers authorize it on the approval page before the device runs it |
| Needs a newer agent | The device's agent does not report the action, is older than the release that added it, or is the standard agent and the action needs the full (signed) agent |
| Unsupported here | Linux, macOS (read-only agents) or RustDesk only: nothing on the device can run it |
| Paused | A containment pause on approved actions covers this customer |
| Not reporting | The device is offline or its agent is silent: the request waits for its next check-in (a diagnostic expires after fifteen minutes) |
| Not permitted | Your role does not allow it — it is shown without a button, so nothing you can click would be refused |
| Not set up | No approval signer is configured on this server, so no action can be approved |
| Unavailable | Archived, not enrolled, in the unassigned pool, or never bound to a device secret |
| Coming later | No flow does it yet; listed so the gap is visible — unknown is never healthy |

![The Tools panel for HARB-DISPATCH-01: the customer, the Diagnostics group, each tool's state and what can be undone](screenshots/guide/device-tools.png)

1. Which customer the device belongs to, so a tool is never used on the wrong one.
2. A group of tools. Each one opens the flow that already does it.
3. The tool's state, from the table above.
4. For an approved action: whether it can be undone, and whether a second run is safe.

The 0.76 checks (security posture, networking, maintenance) are read-only and
need agent 0.76.0 or later; findings are Healthy, Warning, Critical, Unknown or
Unsupported, and the last two are never drawn as Healthy. They have run for
real only on GitHub's Windows Server runner — see
[diagnostics.md](diagnostics.md#the-read-only-palette-076).

*Restart pending?* says **Yes**, **No** or **Unknown** (until a scan has
answered) from the last update scan. The panel decides only what it shows
(`apps/web/lib/device-tools.ts`, unit-tested by
`apps/web/scripts/unit-device-tools.mjs`); it adds no route and no action. Its
links can be shared: `?tab=diagnostics&check=dns_resolution`,
`?tab=actions&action=windows.logs.collect`, `?tab=events&log=Security`.

![A device's page: status, actions, the attention strip and the tabs, on Overview](screenshots/guide/device-overview.png)

1. **Status** — *Online*, *Offline since …*, or *Reachable (RustDesk) · agent silent …* when the agent has gone quiet.
2. **Actions** — with the reason underneath when one is unavailable (here: no approval signer on this server).
3. **Attention strip** — open alerts, pending updates with the scan's age, and which agent it runs; each a link to its tab.
4. **The tabs** — below.
5. **Patch status** — the Overview's summary of the Patches tab: what the evidence is and how old.

**The tabs**, each linkable with `?tab=`:

| Tab | What is on it |
|---|---|
| Overview | Assignment (from 0.35 with every **group** the device is in — static groups and the rule groups it matches right now, as you would see them in the list; each links to the list filtered by it), key alerts, patch status, the **Agent** card, recent activity, then the hardware, utilisation, storage, network and update cards, each with its age |
| Monitoring | Alerts first (acknowledge and resolve here), then what is watched on this device in words, the agent's last report, and what changed |
| Software | Installed software with a filter, and recent software changes (Windows agents only); **Uninstall** on a program asks the full agent to remove it as an approved action (0.41 — [software-deployment.md](software-deployment.md)) |
| Processes | Every running process, as a snapshot with its age and a Refresh (0.33); from 0.45 **End process** on a row asks the full agent to end it as an approved action ([approved-actions.md](approved-actions.md)) |
| Services | Every service with state, start mode and run-as account; snapshot with age and Refresh (0.33); from 0.45 **Start**, **Stop**, **Restart** and **Startup type** on a row, as approved actions on the full agent, with protected services marked *Protected* |
| Network | Every network connection: addresses, gateway, DNS, DHCP, MAC; snapshot with age and Refresh (0.33) |
| Patches | Patch status, updates offered, Windows Update history |
| Event logs | A page of one Windows event log, on request (Windows agents only); from 0.48 **Ask AI** and **Create ticket** on an entry ([ai-and-tickets.md](ai-and-tickets.md)) |
| Diagnostics | Test connection: server, device and your own RustDesk |
| Actions | Request an approved action and see past requests; from 0.47.1 the Print Spooler's last known state, with **Refresh**, and *Nothing to do* when it is already running |
| Chat | Chat with the person at the device, receipts and earlier transcripts; emoji, files and pictures from 0.44 (signed Windows agent; elsewhere it says why not — [chat.md](chat.md)) |
| History | Remote sessions, technician notes, the AI-written summary (labelled as such) and who can connect |

**The Agent card** (Overview, 0.34): which agent (*Standard*, *Signed*, or the
read-only Linux/macOS agent), its version and whether it is current, the
update channel and the portal's update mode, and for a signed agent its last
update check. Its buttons:

- **Update agent** (standard Windows agent): re-runs the current installer at
  the next check-in, exactly as *Reinstall agent* (same permission, refused
  while updates are paused for the customer, audited).
- **Check for update now** (signed agent): runs its own signed update at the
  next check-in, installing only what the signed repository lists.
- On Linux and macOS the card prints the exact command to re-run on the
  device; those agents act on nothing the portal sends.
- **Upgrade to full agent** (standard Windows agent): asks for a reason and a
  fresh sign-in, then moves the device to the full (signed) agent at its next
  check-in, keeping its enrolment and RustDesk ID. From 0.37 it is also beside
  Connect, and the *Agent out of date* chip opens it. When it can't be used it
  is disabled and says why: no signed release published, no device secret,
  the portal in *Signed only* mode, updates paused, a rollout running. A
  request can be cancelled until it completes. **Devices → Agent migrations**
  (from 0.35; needs only View devices, linked from every Agent card) lists
  pending, held, not confirmed and completed requests. For several devices,
  select them on **All devices** and use **Upgrade to full agent…** (at most
  200; each refused with its own reason). See
  [Update signing → Moving existing agents](update-signing.md#moving-existing-agents).

Processes, Services and Network are dated snapshots; **Refresh** asks for a
new one at the next check-in. They have no buttons that change the device —
restarting a service is a signed maintenance action on Actions, and ending a process is not offered
([diagnostics.md](diagnostics.md#the-processes-services-and-network-tabs)). Old links
(`?tab=notes`, `?tab=timeline`, `?tab=access-review`) open History.

The Performance tab is described in [metric-history.md](metric-history.md), with its
screenshot; Processes, Services and Network in
[diagnostics.md](diagnostics.md#the-processes-services-and-network-tabs).

![The Patches tab: patch status, Install updates, Windows Update and the updates offered](screenshots/guide/device-patches.png)

1. **Patches** — the tab.
2. **Patch status** — the evidence (which agent's scan, how old), restart pending, and who manages patching where the signed agent can tell.
3. **Install updates** — deploying from Rem0te; here it says why it is not available on this device.
4. **Scan now** — asks the device for a new Windows Update scan on its next check-in.
5. **Offered** — the updates the last scan listed, with KB, severity and size.

---

## 3. Connect to a device

Use **Connect** on a device's card in **Devices → My devices**, on its row in **All devices**, or at the top of
its page.

![My devices, with Connect](screenshots/guide/tech-03-connect.png)

1. **My devices** — the devices this account may connect to.
2. **Connect** — hands the machine's ID and password to your local RustDesk
   client and starts the session.

You never type a password: Rem0te passes each machine's credential to RustDesk.
If you are prompted for one, something is wrong — see Troubleshooting below.

Your workstation needs RustDesk installed and configured for **this** server.
Pointed at the public RustDesk network, it looks the ID up there and either
fails to find it or reaches an unrelated machine.

Every connection is audited with who connected, to what, and when.


### Managed devices (0.73, not switched on by default)

Managed Secure Access is off on every production server; this applies only
where an administrator switched it on. **It has been tested only in a Windows
Server lab, never on a desktop or with a real connection.**

A device marked **Managed and verified** has no standing password.
**Connect** (or **View only**) asks its agent to open one session for you:

1. The dialog shows *Authorized*, *Received by the agent*, *Applied*, waiting
   up to 60 seconds. If the agent does not answer (offline, or busy), the
   session is cancelled and the dialog says why; nothing was handed over.
   There is no fallback to an old password.
2. At *Applied*, **Download Connect script** and run it. It carries a one-time
   password for this session only.
3. Your role or preset decides what you may do, not the button: a view-only
   preset gets a view-only session, and if your customer requires consent the
   person at the device must accept. Clipboard and file transfer are on only
   when your customer allows them. A TCP tunnel and a remote restart are never
   available on a managed device.
4. The session ends when you disconnect, at your session limit, after 15
   idle minutes, or when someone disconnects it from the console.

The device's page lists its managed sessions with a timeline. *Launched*
(the script was downloaded) is **not** *Connected*, which appears only when
the agent saw RustDesk accept a connection. The agent cannot see who
connected or whether consent was accepted, and the timeline says so.

**Disconnect** ends your own session. A customer's Owner or Admin, and
Platform Admins, can disconnect any session there, all of a technician's, or
all of a device's (**Remote support → Managed sessions**). A containment pause
on remote access ends open sessions too.

---

## 4. Help someone who is not enrolled

Use **Remote support → Quick Connect** for one-off help where nothing should be installed
permanently — a machine you do not manage, or a person you are helping once.

![Quick Connect](screenshots/guide/tech-04-quick-connect.png)

1. **Remote ID** — the 9-digit number their Quick Connect client shows.
2. **Password** — the short code shown next to it.
3. **Who are you helping** — optional label for the session record.

Send them to the public download page (shown on the right); they run the
client and read you the two values. Nothing is installed as a service and no
managed device is created; closing the client ends their availability.

Rem0te does not store the Quick Connect password and never displays it again.

---

## 5. Enrol a new device

**Devices → Add device** (the *Add device* link under *Devices* in the menu, from 0.64; the button on the Devices
page; or the *Add device* tab) walks through it in six steps on one page:

![Add device, step 1: customer, site and who may connect](screenshots/guide/add-device-1.png)

1. **Customer** — only the customers you manage are offered.
2. **Site** — or *No site*; only that customer's sites.
3. **Who may connect** — specific people, or everyone in the customer.
4. **Continue** — the three choices are fixed into the link when it is made.
5. **Wait for the device** — like every later step, greyed until it is its turn; it is where this page watches the
   new device arrive (step 4, below).

![Add device, step 2: the operating system](screenshots/guide/add-device-2.png)

1. **Step 1, done** — what was chosen.
2. **Operating system** — Windows, Linux or macOS, each saying which agent it installs.
3. **The step-up note** — making the link asks you to confirm it is you.
4. **Make the install command** — makes the single-use link.

![Add device, step 3: the install command, and step 4 waiting for the device](screenshots/guide/add-device-3.png)

1. **Run the installer** — shown once, on two tabs: *Download installer* and *Command*, described below. (The token is replaced with a placeholder in this screenshot.)
2. **Wait for the device** — checks every few seconds; *Revoke this link* cancels an unused one.
3. **First health** — fills in from what the server actually receives once the device checks in.

1. **Customer and site.** Customer, site or *No site*, and who may connect
   (specific people, or everyone in the customer), all fixed into the link:
   the machine that runs it cannot pick another. The server refuses a customer
   you do not manage and a site that is not that customer's.
2. **Operating system.** Windows gets RustDesk and the Rem0te agent (heartbeat,
   inventory, monitoring, update scans). Linux (0.32) and macOS (0.33, run with
   `sudo`) get RustDesk and the read-only agent: heartbeat, inventory and
   pending updates, and nothing the console sends is acted on
   ([inventory.md](inventory.md)).
3. **Run the installer.** Two tabs (0.64). *Download installer* is a button:
   on Windows **Download .exe**, a one-click installer (run it, accept the
   administrator prompt), with the same link to copy and send to the person at
   the machine; on Linux and macOS the install script as a file, run with
   `sudo bash install-rustdesk.sh` (or `install-rustdesk-macos.sh`). *Command*
   is the one-line command (PowerShell as Administrator, or a root shell).
   Windows also has **Download .msi** (0.65) and the silent line
   `msiexec /i rem0te.msi TOKEN=… /qn`; the .msi needs the server to publish
   the signed agent (it says so when it cannot be built), leaves the agent in
   place when uninstalled, and has never been run on real Windows. There is no
   .pkg; for many devices see [deployment.md](deployment.md). Every choice
   carries the same single-use enrolment token, expiring in 24 hours; the
   device's first check-in uses it up, not downloading. It is shown **once**:
   after a reload only the waiting continues; if lost, revoke the link and make
   a new one. Making it asks you to confirm it is you (password, authenticator
   code or passkey) unless you did in the last 10 minutes (0.33): a link adds a
   device to the customer, so a session left open must not be enough. Your
   choices are kept while you confirm; cancel and nothing is made.
4. **Wait for the device.** Checked every few seconds; *enrolled* only when a
   device has used this link. An unused link can be revoked here.
5. **First health** — what the server has actually received: customer and
   site, online, the agent and its version (after its first heartbeat, which
   the installer starts), whether its device identity is bound, and whether
   its first inventory has arrived (or been asked for, and the agent's reason
   if the pass failed). Each line says *waiting* until true; nothing is assumed.
6. **Next** — open the device, its Monitoring tab, or the customer's monitoring
   policies, with the monitors that already apply to it listed.

A Business User who adds a machine for *specific people* not including
themselves is told it enrolled but not shown it, as in the list.

The installer is safe to re-run: it reconfigures an existing install. To
re-enrol a machine whose identity is not bound, use *Make an enrollment link
for this device* on its page.

**It will refuse to report success if the machine never reaches the server.**
Its error prints the service state, whether ports 443 and 21116 are
reachable, and RustDesk's own log: what tells a firewall problem from a
stopped service.

**Already running RustDesk, and only want it listed?** *Register it by RustDesk
ID* (linked at the bottom of Add device) adds it without installing anything. It
then has no agent: no heartbeat, inventory or monitoring.

---

## 6. Review sessions

![Sessions](screenshots/guide/tech-05-sessions.png)

1. **Remote Support** — Sessions is its first tab.
2. **Connected** — open sessions, then the enrolled clients currently online.
3. **Session History** — past sessions with duration and disposition.
4. **Connect** — start a session with that machine.
5. **Quick Connect** — for a machine that is not enrolled; a session can no longer be recorded by hand.

Each session's status says what is known, in eight stages
(0.91): *Launch requested*, *Authorization granted* (a credential was
released; no session yet), *Client opened* (RustDesk started on your device,
not a connection), *Device connection confirmed*, *Session active* (only
while the remote device's agent still sees the connection, within 10
minutes), *Session ended*, *Session failed* and *Connection state unknown*.
*I'm connected* makes it *Connection confirmed by you*, never *Session
active*. Details list each step with its time. The Sessions page's first tab
is **Open now** (open sessions at every stage, and reachable devices). A
launch with no further signal reads **Connection state unknown** after 30
minutes, never failed or succeeded, and duration is shown only when measured.
See [connecting.md](connecting.md#what-the-session-status-means-v020).

---

## 7. Keep RustDesk current

**Updates** covers two separate things: Rem0te itself, and the RustDesk client
installed on each managed device.

![Updates](screenshots/guide/tech-06-updates.png)

1. **Administration → Updates** — Rem0te's own version, then the RustDesk server and clients.
2. **Update all outdated** — queues every machine that is behind.
3. **Check** — re-reads the latest RustDesk release.

Per-machine status reads:

| Status | Meaning |
| --- | --- |
| **Current** | On the latest release. |
| **Outdated** | Behind; an update can be queued. |
| **Unknown** | The machine has not reported a version yet. Devices enrolled before v0.8.2 only start reporting after their next installer run. |
| **Queued** | An update is staged and applies on the next check-in. |

A queued update applies at the next heartbeat (about 3 minutes), or whenever
an offline machine next checks in. It clears only once the machine reports
the target version, so a failed install retries rather than disappearing.


---

## 8. Support requests

Customers can ask for help through their customer's support link, without an
account. Requests appear under **Remote support → Support requests** if you hold
`support:requests`.

1. **Claim** a request to take it. If someone beat you to it, you are told who.
2. Check **Matched devices**: devices in the customer that match what the
   customer wrote, limited to ones you can connect to.
3. **Connect** through the device's Connect button or Quick Connect.
4. **Complete** it, or **Hand off** to a colleague, or **Release** it back.

The customer's status page shows your first name and the status, nothing else.
See [support-requests.md](support-requests.md).

## 9. Working for several customers

If you have technician assignments, the top bar shows a **customer switcher**.
Pick the customer you are working in; everything you see is then that
customer, limited to what your assignment allows. **All assigned** gives an
overview across all of them, and lists access that is not active right now and
why (expired, outside its hours, awaiting approval). Ask for access to another
customer from there. See [technicians.md](technicians.md).

---

## Troubleshooting

**Start with Test connection.** Every device's page has it, on the
**Diagnostics** tab (the **Diagnose** button opens it). It checks the
server, the device and, with *Check my device*, your own RustDesk, and says
which one is wrong. See [connecting.md](connecting.md#test-connection-v020).

**A device shows Offline but the person says it is on.**
Online is driven by the agent's 3-minute heartbeat, which can break while the
machine runs fine. RustDesk-reachable with a broken heartbeat is amber
*Reachable (RustDesk) · agent silent*; seen by neither is Offline. Re-running
the installer reinstalls the task and tells you if the machine cannot reach
the server.

**Connect says "wrong password".**
The credential Rem0te holds and the machine's are out of step, or your own
RustDesk resolved the ID on the public network and reached a different
machine. Check first that your RustDesk points at this server — the more
common and more serious cause.

**Connect says "ID does not exist".**
The machine is not registered with this server's rendezvous service: it is
offline, or its RustDesk cannot reach the server though the agent can. Re-run
the installer; its verification step reports which.


**A machine was reported "installed successfully" but never appears.**
That was possible before v0.8.2 and is not any more — the installer now refuses
to claim success unless the server confirms it has seen the machine.
