# UI design system

The console's colour tokens, type, spacing, density, focus and motion, as they
are in the code from 0.87 *Compass*. The planning values and their reasoning
are in [ux/design-tokens.json](https://github.com/agit8or1/rem0te/blob/main/docs/ux/design-tokens.json) and
[ux/SHARED_DESIGN_SYSTEM.md](https://github.com/agit8or1/rem0te/blob/main/docs/ux/SHARED_DESIGN_SYSTEM.md); this page is what
shipped. How the menu is built is in
[NAVIGATION_ARCHITECTURE.md](NAVIGATION_ARCHITECTURE.md).

## Where the values live

`apps/web/app/globals.css`, as the HSL triples the shadcn variables take
(`--background`, `--foreground`, `--card`, `--primary`, `--muted-foreground`,
`--border`, `--ring` and the rest), plus three families of our own:

- `--status-{info,success,warning,critical,pending,unknown}` — one hue per
  meaning, in each theme.
- `--nav-*` — the menu's colours, the same in both themes, and its row
  heights (`--nav-row`, `--nav-child-row`).
- Density — `html[data-density="compact"]` lowers the row heights.

Components keep using Tailwind's `bg-background`, `text-muted-foreground` and so
on; the values under them changed, not the class names. **The theme** is still
`localStorage.theme` through `ThemeProvider` (`light`, `dark` or `system`),
which sets `<html class="dark">`. Branding (the portal name, logo and accent a
Platform Admin sets) is unchanged and drawn over these.

## Colour

| Token | Light | Dark |
|---|---|---|
| background | `#F4F7FB` | `#0B1220` |
| foreground | `#172033` | `#E2E8F0` |
| card | `#FFFFFF` | `#152033` |
| popover | `#FFFFFF` | `#1C2A40` |
| primary | `#2563EB`, white ink | `#60A5FA`, dark ink |
| primary-hover (0.138) | `#1D4ED8`, white ink | `#3B82F6`, dark ink |
| muted / secondary | `#EEF2F7` | `#1C2A40` |
| muted-foreground | `#5B6B82` | `#94A3B8` |
| destructive | `#B91C1C`, white ink | `#F87171`, dark ink |
| border | `#D8E0EA` (decorative) | `#2A3A52` |
| input | `#8A9BB0` | `#56677F` |
| navigation | `#14243A`, text white and `#A9B8CC` | the same |

**Destructive changed in 0.98.** It was `#DC2626` in both themes. As text
(error lines, a red ghost button) that is 4.49:1 on the light page background
and 3.9:1 on the dark one, both under AA, and the browser suite's axe scan
found it on every page with an error or a destructive row action. Light now
takes `#B91C1C` (the draft's *critical text-light*); dark takes `#F87171` with
dark ink, as dark `--primary` already did. A red button is darker in light
mode and lighter, with dark text, in dark mode.

**One deliberate difference from the token draft:** dark `--primary` is the
draft's *primary-text* (`#60A5FA`) with dark ink, not `#3B82F6` with white.
shadcn uses one variable for a button's fill and a link's colour; `#3B82F6`
with white ink is 3.7:1, and as a link on a dark card it is 4.0:1, both under
AA. `#60A5FA` is 7.4:1 with dark ink and 6.4:1 as a link.

**A primary button's hover (0.138).** The Button used `hover:bg-primary/90`,
which blends the fill toward whatever is behind it: over the light page that
was about `#3B73ED` under white, 4.3:1. It now hovers onto a solid
`--primary-hover`: the draft's light *primary-hover* (`#1D4ED8`, white 6.7:1)
and, in dark, the draft's dark *primary* (`#3B82F6`, one step darker than
`--primary`, dark ink 5.1:1). The default Badge's `primary/80` (3.6:1 on a
light card) uses it too. Use `bg-primary-hover`, never a translucent primary,
for a filled control's hover; `unit-a11y.mjs` refuses one.

### Contrast

Computed (WCAG 2.x relative luminance), not estimated. Every text pair is at
least 4.5:1.

| Theme | Pair | Ratio |
|---|---|---|
| Light | foreground on background | 15.2 |
| Light | foreground on card | 16.3 |
| Light | muted-foreground on card | 5.4 |
| Light | muted-foreground on muted | 4.8 |
| Light | muted-foreground on background | 5.1 |
| Light | white on primary | 5.2 |
| Light | white on primary-hover | 6.7 |
| Light | primary on card (links) | 5.2 |
| Light | white on destructive | 6.5 |
| Light | destructive on background (error text) | 6.0 |
| Light | status info / success / warning / critical / pending on card | 5.9 / 5.0 / 5.0 / 6.5 / 7.1 |
| Dark | foreground on background | 15.2 |
| Dark | foreground on card | 13.3 |
| Dark | foreground on popover | 11.7 |
| Dark | muted-foreground on card | 6.4 |
| Dark | muted-foreground on popover | 5.6 |
| Dark | dark ink on primary | 7.4 |
| Dark | dark ink on primary-hover | 5.1 |
| Dark | primary on card (links) | 6.4 |
| Dark | dark ink on destructive | 6.8 |
| Dark | destructive on background / card (error text) | 6.8 / 5.9 |
| Dark | status info / success / warning / critical / pending on card | 7.6 / 9.4 / 9.8 / 5.9 / 6.0 |
| Both | menu: white on navigation | 15.6 |
| Both | menu: muted on navigation | 7.8 |
| Both | menu: white on the current row | 10.5 |
| Both | menu: focus ring on navigation (non-text, needs 3:1) | 8.7 |

`border` is decorative (1.3:1) and never the only cue: inputs carry `input`
and a background change. The status hues are for words and icons with a label;
colour is never the only signal.

**Status classes (0.98, three per status from 0.99).** Each of info,
success, warning, critical, pending and unknown has three variables and three
Tailwind classes:

| Class | Variable | For | Contrast |
|---|---|---|---|
| `text-status-warning` | `--status-warning` | words, and an icon beside them | 4.5:1 on background, card and its own tint |
| `bg-status-warning-soft` | `--status-warning-soft` | the tint behind status words | the words on it 4.5:1 |
| `bg-status-warning-base` | `--status-warning-base` | a fill, an icon alone, a 3 px bar | 3:1 on background, card and popover (non-text) |

Use them for anything that carries a status, never a palette colour (`amber`,
`yellow`, `orange`, `emerald`, `green`). A status is never colour alone: it has
a word or an accessible name. A tinted box takes `bg-destructive/10
text-status-critical`, not `text-destructive`. The Badge's `success` and
`warning` variants use the soft and text pair.

**Six deviations from the token draft (0.99, 0.100)**, each because the draft value
fails its own contrast floor. `scripts/check-design-tokens.mjs` lists them with
their reasons and fails if one stops differing:

| Variable | Draft | Shipped | Why |
|---|---|---|---|
| dark `--primary-foreground` | `#FFFFFF` | dark ink | dark primary is `#60A5FA` (see below) |
| dark `--status-pending-base` | `#7C3AED` | `#8B5CF6` | 2.86:1 on the dark card |
| dark `--status-critical-base` | `#DC2626` | `#EF4444` | 2.99:1 on a dark popover |
| light `--status-warning-base` | `#D97706` | `#CA6A05` | 2.97:1 on the light page background |
| light `--status-warning-soft` | `#FEF3C7` | `#FFF7E0` | warning text on it is 4.50:1, no margin for rounding |
| light `--status-critical-soft` (0.100) | `#FEE2E2` | `#FEEAEA` | muted text on it (a tinted banner's second line) is 4.44:1 |

**The drift check (0.99).** `node scripts/check-design-tokens.mjs` runs in CI.
Every surface, text, border, focus, primary, destructive, navigation and status
variable must match `docs/ux/design-tokens.json` in both themes, apart from the
deviations above. The counts the component inventory tracks may not rise:

- hex literals;
- `amber`, `yellow`, `orange` and `emerald` classes;
- text under 12 px;
- `window.confirm`;
- `window.prompt` (0.249, added with its ceiling at 0).

The ceilings are in `scripts/design-drift.json`. After a sweep, `--lower`
holds the gain; nothing raises one.

**The showcase (0.99).** `/admin/ux`, for Platform Admins, found from Ctrl+K.
It draws:

- every variable with the value this theme renders and its measured contrast;
- the six statuses in all three forms;
- every shared component (buttons, badges, form controls, dialog, confirm,
  menu, toast, meter, progress, tabs, a scrolling table, type).

It switches the theme (the console's own setting) and previews density, all
in fixture text, with no request of its own.

**Checked in CI (0.98).** `unit-a11y.mjs` computes every text pair above from
`globals.css` and fails under 4.5:1. The browser suite runs axe on every page
it opens (see [the accessibility baseline](#accessibility-in-ci)).

**Not yet done** (UX_ROADMAP.md P0-2 and P0-3): the sweep of the 116 files that use `amber`, `yellow`, `orange`,
`green` and `emerald` directly, the showcase page, and the drift check against
the shared ClientSt0r specification (which was not published when this was
written).

## Type

**Inter**, variable weight, served from the build: `apps/web/app/fonts/`
holds the latin and latin-ext subsets under the SIL Open Font License
(`OFL.txt`). Until 0.87 `next/font/google` fetched it from Google on every
build, so an offline build host could not build the console (UX_AUDIT.md
F-18). Fallbacks: the system UI fonts.

Sizes are Tailwind's: page titles `text-xl`/`text-2xl`, body `text-sm`, the
menu `text-sm`. Nothing new in the shell is under 12 px.

## Spacing and density

The shell's measurements:

| | Comfortable | Compact |
|---|---|---|
| Header | 48 px | 48 px |
| Menu group row | 36 px | 32 px |
| Menu page row | 32 px | 28 px |
| Menu icons | 18 px | 18 px |
| Sidebar | 232 px expanded, 60 px collapsed | the same |

Density is a per-person preference in the profile menu, stored with the
navigation preferences. In 0.87 it changes the menu; tables and cards follow in
a later release.

## Focus and keyboard

- A **skip link** is the first thing on every page (*Skip to content*),
  to `main#main-content`.
- Every control shows a visible focus ring: `--ring` on the page, `--nav-focus`
  (`#93C5FD`) in the menu.
- The menu is a `nav` named *Main*; groups are buttons with `aria-expanded`
  and `aria-controls`; the current page has `aria-current="page"`. Collapsed,
  the names are tooltips on focus as well as hover, and flyouts are Radix menus
  (arrow keys, Esc).
- The phone drawer is a modal dialog named *Main menu*; focus stays inside and
  returns to the button.
- The palette is a dialog; arrow keys move, Enter opens, Esc closes.

## Motion

`prefers-reduced-motion: reduce` stops transitions and animations (one frame)
and smooth scrolling everywhere.

## Icons

Lucide (`lucide-react`), 18 px in the menu, `aria-hidden` beside a visible
label and named (`aria-label`) when alone.

## Words

From 0.87.1 the console uses one word for each thing (UX_ROADMAP.md P1-1,
owner decision 1a). The words are what a person reads; codes, routes, API
fields, database models, audit action names and the ClientSt0r contract keep
their names (`businessId`, `/endpoints`, `computers:view`, `BUSINESS_OWNER`).

| Say | Not | Means |
|---|---|---|
| **Customer** | business, company, organisation | One of the MSP's clients: its devices, sites, people and settings |
| **Device** | computer, endpoint, machine | A Windows, macOS or Linux machine Rem0te manages. Phones and tablets are **mobile devices** |
| **Site** | location, office | A place within a customer |
| **Device group** | computer group | A static or rule-based set of a customer's devices |
| **Pending approval** | awaiting approval, waiting for approval | A request, policy or rule no approver has decided yet |
| **Critical alert** | P1, sev 1 | An alert at the Critical severity |
| **Maintenance window** | quiet hours, suppression | Hours set aside for work: monitoring holds notifications in one, and client updates install only inside one. It is not containment |
| **Restart pending** | needs reboot, reboot pending | The OS reports it needs a restart. An update's result keeps Windows' own words, *restart required* |
| **Platform Admin** | super admin, root | The MSP's administrator, across every customer |

Kept on purpose, each for its reason:

- **Business Owner** and **Business User**, the role names: they are stored
  (`User.role`), mapped from SSO groups and named in the audit log and the
  security documents. Renaming them is its own decision.
- **Computer name**, **Computer Management**, **Computer Configuration**,
  **Domain Computers**, **Apple Business Manager**, **line-of-business app**,
  **Software Update** (macOS): other vendors' names.
- **A real Windows computer** in "has not yet run on a real Windows
  computer": an evidence statement about a physical machine, repeated word for
  word by the API, the approval signer and the security invariants.
- **Your own computer** and *Set up this computer for Connect*: the
  technician's own workstation, which Rem0te does not manage.
- **API endpoint**, **token endpoint**: an HTTP endpoint, not a device.
- The pages for the person at the device (`/download`, `/quick`, the tray and
  `/assist`) say *computer*: that person is not signed in to the console, and
  "customer" is what they are, not what they read.

**Sentence case** for every label, button, heading and menu entry: *Add
customer*, *Save changes*, *Network / ports*. Product and feature names keep
their capitals: *Quick Connect*, *RustDesk*, *Windows Update*, *Managed Secure
Access*. A sentence that sends someone somewhere uses the menu they see:
*Security → Containment*, not *Settings → Security → Containment*.

`apps/web/scripts/check-terminology.mjs` (CI) fails on *business*, *computer*
or *endpoint* in any text the console shows, and on a retired menu path; the
kept phrases and the files it leaves alone are listed in it, each with its
reason.

## Shared status, feedback and confirmation (0.100)

All of these live in `components/common` unless named otherwise, and the
showcase at `/admin/ux` draws each one.

- **`StatusBadge`** (`tone`, `label`): `tone` is one of the six statuses or
  `neutral`, which is for a plain fact such as a kind or a source, never a
  status. `label` is required, because a status is never colour alone.
  `TONE_TEXT` and `TONE_FILL` give the same tones for a word or a dot. A
  page's own badge function decides the tone from its own state and draws
  this; it never picks a colour.
- **Confirming:** `const confirmAsk = useConfirm()`, then
  `if (await confirmAsk({ title, description, confirmLabel, destructive }))`.
  It is one dialog for the whole console (`providers/confirm-provider`, in
  `app/layout.tsx`). Escape, Cancel and clicking outside all answer no. It
  opens on the next tick, so asking from a menu item is safe. There is no
  `window.confirm` anywhere, and the drift check keeps it that way.
- **Asking for a reason (0.249):** the same dialog, with a `reason` field:
  `const why = await confirmAsk({ title, description, confirmLabel, destructive, reason: { label, hint, required, minLength, maxLength } })`.
  The answer is the reason, trimmed, or `null` if the person did not confirm.
  The field is labelled and says its limits and count. The confirm button stays
  disabled until the reason fits (`lib/reason-field.ts`). Take the limits from
  the route's DTO (`PATCHING_REASON_BOUNDS` for patching), never looser. There
  is no `window.prompt` anywhere, and the drift check and §250 keep it that way.
- **`EmptyState`:** what is empty, why that may be, and one next step. It
  has no status colour: empty is not an error.
- **`ErrorState`:** what failed, whether trying again is safe, and what to do
  next. *Try again* appears only when the caller says `retrySafe`, meaning a
  read, never a write whose outcome is unknown.
- **`Skeleton`, `SkeletonRows`:** placeholders in the shape of what is
  loading. They pulse only with `motion-safe`, and say "Loading" once to a
  screen reader.
- **`Spinner`:** stands still under reduced motion, and always says what it
  is waiting for.

## Accessibility in CI

From 0.98 the browser suite (`apps/web/scripts/e2e-ui.mjs`) runs axe-core over
every page it opens through `go()`. That is once per route, viewport (desktop,
phone) and theme, about 240 page views a run. It checks the WCAG 2.0, 2.1 and
2.2 A and AA rules.

What a run finds is compared with `apps/web/scripts/a11y-baseline.json`:

- A rule not in the baseline for that page fails, and so does any violation on
  a page the baseline has never seen.
- A count above the baseline fails past a small tolerance (two nodes, or a
  fifth). The tolerance covers lists whose length depends on timing.

The baseline went in at **zero** in 0.98: 82 violations across five rules were
fixed in the same release instead of being recorded. Keep it there.

- **Fix the page, never the baseline.** `A11Y_BASELINE=write` rewrites it from a
  run, but only ever lowers a count or drops a rule; it cannot raise one.
- A box that scrolls on its own (a wide table, a long command) is a
  `ScrollRegion` (`components/common/scroll-region.tsx`): a named region the
  keyboard can reach.
- A Select or input needs a name: a `Label` with `htmlFor` and the control's
  `id`, or an `aria-label` when there is no visible label.
- Do not fade text to show it is stale or inactive (`opacity-60`): say so in
  words. A faded muted line falls under 4.5:1.
- `A11Y=off` skips the scan for a debugging run and fails the run.

