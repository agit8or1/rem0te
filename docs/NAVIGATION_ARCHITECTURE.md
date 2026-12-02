# Navigation architecture

How the console's menu, header, Ctrl+K palette, favourites, recent items and
device tabs are built (0.87 *Compass*), what decides what a person sees, and
the rules that keep all of it presentation only. Where each pre-0.87 entry went
is in [NAVIGATION_MIGRATION.md](NAVIGATION_MIGRATION.md); the colours, type and
spacing are in [UI_DESIGN_SYSTEM.md](UI_DESIGN_SYSTEM.md).

**Navigation is not access control.** Hiding an entry hides a link; the page
and every API route behind it check for themselves, exactly as before. A person
who types a URL they may not use gets the page's own refusal. Nothing in this
page relaxes a server check.

## The pieces

| Piece | File | What it does |
|---|---|---|
| The menu model | `apps/web/components/layout/nav-model.ts` | The one list of groups and pages. Pure: no fetch, no React state |
| The sidebar | `components/layout/sidebar.tsx` | Draws the model: expanded (232 px) or collapsed (60 px), and the phone drawer |
| The header | `components/layout/top-bar.tsx`, `header-menus.tsx` | Toggle, breadcrumbs, customer context, search, quick actions, favourites, alerts, pending approvals (0.112), chat, tasks, help, profile |
| Section tabs | `components/layout/section-tabs.tsx` | The tab row above a hub's pages, from `hubTabs()`; one row, the rest under *More* (`fitTabs()`, 0.112) |
| Pending approvals | `apps/api/src/pending-approvals/`, `apps/web/lib/pending-approvals.ts` | `GET /approvals/pending`, read-only: what waits for an approval that this person may see (0.112) |
| The palette | `components/search/command-palette.tsx` | Ctrl/Cmd+K: server search plus pages, recent items and quick actions |
| Per-person state | `apps/web/lib/navigation.ts` | Reads and writes `/me/navigation`; mirrors it in `localStorage` (`nav.prefs`) so the first paint is right |
| Shell effects | `components/layout/shell-effects.tsx` | Records visits; applies density (`html[data-density]`) |
| Record bars | `components/layout/record-bar.tsx` | The star on a device or customer page; *Keep in view* for a Platform Admin |
| The API | `apps/api/src/navigation/` | Preferences, favourites and recent items, each person's own |

## The menu model

`NAV` is nine groups, in this order: **Dashboard, Devices, Remote support,
Monitoring, Patching, Automation, Reports, Security, Administration.** The ids
(`dashboard`, `devices`, `remote`, `monitoring`, `patching`, `automation`,
`reports`, `security`, `admin`) are also the API's `GROUP_IDS` and migration
0104's CHECK on pinned groups; §96 fails if the three disagree.

Each page (a *leaf*) has:

- `href` — the page. **No URL changed in 0.87**; every leaf is a page that
  existed before, and the unit test checks each one has a `page.tsx`.
- `show(ctx)` — whether this person is offered it: their capabilities, Platform
  Admin, Business Owner, technician assignments. It mirrors the page's own
  gate; it is not the gate.
- `tier` — `standard` or `advanced` (below).
- `hub` — the section-tab row the page belongs to, if any.
- `keywords` — extra words the palette matches.
- `menu: false` (0.113) — no sidebar row of its own. Only the five integration
  set-up pages (AI, Email, Warranty, Backup connections, Mobile device setup)
  carry it: each is still a tab of the Administration hub, found by *Find a
  page* and Ctrl+K, and linked from **Administration → Integrations**, which
  took their place in the menu. `unit-nav-model.mjs` checks all four.

`locate(path)` finds the group and leaf for any path (the longest matching
`href`, then a group's `also` list), which drives the highlighted row, the
auto-expanded group and the breadcrumbs. `allPages(ctx)` is what the palette
searches. `hubTabs(path, ctx)` gives the tab row.

## Standard and Advanced

Each person chooses a mode in the profile menu; it is stored with their
preferences. **Standard** lists only `tier: 'standard'` pages in the sidebar
(Integrations joined them in 0.113). **Advanced** lists everything but the `menu: false`
entries.

Standard mode never makes a page unreachable. Every advanced page has a `hub`,
so it is a section tab on a standard page's tab row, and every page is in the
palette's *Pages* group whatever the mode. `unit-nav-model.mjs` checks both for
every role.

## Technician workspaces (0.90)

A second preference, `workspace` (`all`, `l1`, `l2`, `l3`; 0105's CHECK), is
the UX directive's §11. `apps/web/lib/workspace-modes.ts` (pure, no imports)
names each workspace's pages as menu hrefs and its order for the device
page's seven tab groups. In a workspace, `sidebarItems` lists exactly the
visible entries (`show`) that the workspace names, whatever the mode; a group
with none is left out, and the current page is still listed. *All pages* is
the 0.87 behaviour.

A workspace is presentation only. It never adds an entry `show` hides, and
nothing on the server reads it except to store and return it (§96). The
palette, the hub tabs and every URL are unchanged, and each page and route
still checks permissions. `unit-nav-model.mjs` checks every workspace for
every role and mode.

## The sidebar

- **Expanded**, 232 px: group rows 36 px, page rows 32 px (compact density:
  32 and 28), icons 18 px. The group holding the current page opens by
  itself; others open on a click (`aria-expanded`, `aria-controls`). A group
  can be **pinned** open (the pin on hover or focus); pins are stored.
- **Collapsed**, 60 px: one icon per group. Hover or focus shows the name in a
  tooltip; a click opens a **flyout** (a Radix menu) with the group's pages.
- **A one-page group** (Dashboard) is a link, not a button.
- **1080p**: with every group of a Platform Admin open in Standard mode, the
  menu fits a 1,080-pixel-high window without scrolling. The unit test adds up
  the rows (header 48, footer 37, rows) and fails above 950 px; in practice
  groups are closed and it is far shorter. It scrolls inside itself if a
  window is smaller.
- **Phones and narrow tablets** (below 768 px): the same component inside a
  modal drawer from the header's menu button (focus kept inside, Esc and a tap
  outside close it, following a link closes it).
- **Find a page** (0.112, expanded and in the drawer): a box at the top of
  the menu. Typing lists the menu's own entries whose label, group or
  keywords contain every word (`findPages()`), with each one's group, in
  place of the groups; Esc or the clear button brings them back. It lists
  every page this person may see whatever the mode or workspace, and never
  one the menu hides. It searches pages only; Ctrl+K also searches devices,
  customers and the rest. The collapsed rail has no box.
- The footer is the version line. Help, Documentation, About, My account and
  sign out moved to the header.

## The header

From the left: the drawer button (phones) or the collapse toggle
(`aria-pressed`), breadcrumbs (group › page › record, from `locate()`), the
**customer context**, the search button (Ctrl/Cmd+K), quick actions, favourites,
the critical-alerts bell, pending approvals (only when something waits), chat,
tasks, help, and the profile menu.

- **Customer context.** A technician switches the customer they work in (the
  0.20 cookie, as before). A Platform Admin can *keep a customer in view*: the
  choice is stored (`contextBusinessId`) and offered on the header and the
  customer's page. It is a label and a shortcut to that customer's devices; it
  narrows no query by itself.
- **Profile menu.** Theme (Light, Dark, **System**; the theme store is still
  `localStorage.theme` through `ThemeProvider`), density (Comfortable,
  Compact), mode (Standard, Advanced), workspace (0.90), My account, About, sign out, and —
  for staff only (Platform Admins and MSP technicians, owner decision 2b) —
  *Support Rem0te*.
- **Alerts bell.** Critical active alerts the person can see (the alerts list's
  own query, limit 10), polled every 60 s and not while the tab is hidden.
- **Pending approvals** (0.112). An hourglass with a count, drawn only when
  something waits, from `GET /approvals/pending`, polled every 60 s and not in
  a hidden tab. Its menu lists, per kind, the count and the five oldest, each
  a link to the page that already shows it, and says where it is decided.
  The kinds, each read through its own page's rule:

  | Kind | Read through | Decided |
  |---|---|---|
  | Requested actions | `computers:view`; every device the plan names visible (the dashboard tile's rule) | On the approval signer |
  | Patch policies | `computers:view`; the policy page's `scoped()` | On the approval signer |
  | Automation schedules (not restart windows) | `computers:view`; the schedule page's `scoped()` | On the approval signer |
  | Scripts proposed for use | The script seen in full (`viewOf`) | On the approval signer |
  | Script versions to review | The library's review rule, less versions the person wrote or edited | On the script's page |
  | Technician access requests | `TechniciansService.pendingApprovals` (the customer's owner, or a Platform Admin) | On Technician approvals |

  It approves nothing and has no write route. Each count stops at 50 ("50+").
  Restart windows awaiting approval are not counted (their page is the
  customer's). In direct mode an author may review their own script version;
  the indicator still leaves it out. Below 640 px it is not drawn; the
  dashboard's *Pending approval* tile remains.
- **Section tabs** (0.112). One row: the tabs that fit, the current page always
  among them, and the rest under *More*. Widths come from an inert copy of
  the row, so the choice follows the real labels. Before 0.112 the row
  scrolled sideways, and Administration's sixteen tabs drew a scroll bar
  under the header.
- **Polling.** The task watcher no longer polls in a hidden tab, and the chat
  inbox slows to a quarter of its rate (UX_AUDIT.md F-9).

## The palette

Ctrl+K (Cmd+K on a Mac) or the search button. With nothing typed it shows
recent items and quick actions. Typing searches, at once:

- **The server** (`GET /search`), as before for devices, customers, sites,
  people and alerts, plus two groups new in 0.87:
  - **Scripts** — the script library's own gate (`anyRight`), its list rule
    (`libraryWhere` with `listScope`) with the name AND-ed, and `viewOf` on
    every row, so a reviewer-only person sees only scripts they may see.
  - **Policies** — patch policies and automation schedules (not restart
    windows), each through its detail page's own `scoped()`; a non-admin's
    candidates are their own customer's only. Needs `computers:view`.
- **Pages** — `allPages(ctx)`, labels and keywords, at most six.

Every server group starts from its list page's where builder, so the palette
can never show a record the list would not (§28, §96). `e2e-nav-prefs.mjs` and
`e2e-ui.mjs` check that Customer B's devices, customer record, script, patch policy
and schedule never reach Customer A's owner, user or technician, by a shared
word or by B's exact name, while a Platform Admin finds them.

## Favourites and recent items

Stored on the server (migration 0104), so they follow a person between
browsers.

- **What is kept** is a kind (`device`, `business`, `site`, `script`, `page`)
  and a reference: a record's id, or a console path. **Never a name or a
  URL.** A page reference must be a console path (`/a/b`, lower case, at most
  six segments, no query, no `..`, no `//`); the API and 0104's CHECK use the
  same expression.
- **Named on every read** through the record's own page's rule (the device
  list's `scopedWhere`, `GET /businesses`' and `GET /sites`' `listWhere`, the
  library's rule). A record the person can no longer see drops out of both
  lists on the next read; the row is kept and comes back with the access.
  Saving one the person cannot see is a 404, the same as a missing one.
- **Bounded**: 50 favourites (`409 FAVORITES_FULL`), 15 recent items (older
  ones deleted), counted inside the write's transaction.
- **Own rows only**: every query names `userId: actor.userId`; no route takes
  another person's id. Not audited: it is presentation, like a theme.
- Recent items are recorded by the shell 800 ms after a device, customer, site
  or script page is opened.

## The device page

The 15 tabs are seven groups, a row of buttons above a tab list that shows only
the open group's tabs:

| Group | Tabs |
|---|---|
| Overview | Overview, Performance |
| Health | Monitoring, Events |
| Software | Software, Patches |
| System | Processes, Services, Network |
| Tools | Diagnostics, Actions |
| Remote | Terminal, Files, Chat |
| History | History |

`?tab=<id>` still opens any tab directly and opens its group. Remote control
(Connect) and **Terminal** are buttons in the header. The action menu and the
Tools panel (§85, `lib/device-tools.ts`) are unchanged; destructive actions stay
in their own section with their confirmations. When no approval signer is set,
the reason is the disabled Run button's description and the Tools panel's
(owner decision 5b), not a line under every header.

## Standalone

Rem0te runs on its own. The application switcher renders nothing; no link to
another product is drawn in the header; *Ask AI* is not drawn when no AI
provider is set (owner decision 3b). See
[ux/STANDALONE_REQUIREMENTS.md](https://github.com/agit8or1/rem0te/blob/main/docs/ux/STANDALONE_REQUIREMENTS.md).

## Tests

| Suite | What it proves |
|---|---|
| `apps/web/scripts/unit-nav-model.mjs` (CI) | Every leaf is a page; no duplicates; nine groups agreeing with the API and 0104; every pre-0.87 URL in the migration table is reachable and in the group it says; Standard mode hides no page; role visibility; the 1080p budget; *Find a page* never lists a hidden entry (0.112); `fitTabs` (0.112) |
| `apps/web/scripts/unit-pending-approvals.mjs` (CI) | The indicator's kinds agree with the API's; wording; read-only from the source (one GET, no write, each kind through its page's rule) |
| `apps/api/scripts/unit-navigation.mjs` (CI) | The closed lists, the page and record reference rules, the strict request bodies |
| `apps/api/scripts/e2e-nav-prefs.mjs` (port 4101, `run-e2e.sh`) | Preferences, favourites, caps, own rows only, losing access hides, recent items, nothing stored is a name, not audited, search scripts and policies isolated |
| `apps/web/scripts/e2e-ui.mjs` (CI) | Collapse and its persistence after a reload with the browser copy cleared, the flyout, the palette with no other customer, favourites, the drawer, every old route, standalone; *Find a page*, the Settings tabs on one row with *More*, the pending-approvals indicator drawn exactly when something waits (0.112) |
| `scripts/check-security-invariants.mjs` §96 | The rules above, statically |

## What it looks like

Captured on the scratch docs stack (demo data, masked), 0.87.0.

![The shell at 1920 × 1080, light: nine groups, the compact header](screenshots/navigation/shell-1920-light.png)

![A device at 1280 × 720: Connect and Terminal in the header, the tab groups](screenshots/navigation/device-1280-light.png)

![Collapsed to icons at 1366 × 768, dark, with the Monitoring flyout open](screenshots/navigation/collapsed-flyout-1366-dark.png)

![Ctrl+K at 1366 × 768, dark](screenshots/navigation/palette-1366-dark.png)

![The profile menu: theme with System, density, mode](screenshots/navigation/profile-menu-1280-light.png)

![The drawer on a 390-pixel phone](screenshots/navigation/drawer-390-light.png)
