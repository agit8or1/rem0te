# Templates and presets

*Ctrl+K → Templates and presets*, or the button at the top of Settings and
Monitoring policies (0.109). The page is a map. It shows where Rem0te has a
template for each area of the UI/UX directive (§20), and where it has none
yet. It also gives a short starting order for five kinds of organisation.

**Nothing on the page changes a setting.** Each template is applied on the
page that owns the setting, where you preview it and confirm it, with that
page's own approval and audit. A template never grants access, never runs
anything on a device and never skips an approval. One that would change an
existing setting keeps that setting and tells you instead.

## Starting presets

Choose the kind of organisation that is closest to yours:

| Preset | For |
|---|---|
| Solo IT professional | one person looking after a few small offices or families |
| Small MSP | a few technicians, a few hundred devices across many customers |
| Medium MSP | tiered support (L1, L2, L3), a few thousand devices |
| Internal IT department | one organisation, several offices, its own servers |
| Larger MSP | many technicians and devices, staff sign-in through an identity provider |

Each is a numbered list of steps, and each step links to the page where you
make that choice. A step that points at an area with no template yet says so;
you set that one by hand.

## Templates by area

| Area | Today |
|---|---|
| Technician roles | Access presets, under Security → Technician access |
| Device groups | Rule group templates in *Devices → Save filters as a rule group* (0.114, [below](#form-templates-0114)) |
| Workstation, server and critical infrastructure monitoring | Monitoring profiles ([Monitoring](monitoring.md#monitoring-profiles-0109)) |
| Patch policies | The Workstations and Servers templates in the policy form ([Patching](patching-setup.md)) |
| Restart windows, maintenance windows, notifications | Templates in each form (0.114, [below](#form-templates-0114)) |
| Alert escalation | Nothing to template: Rem0te notifies and can open a PSA ticket, and escalation belongs to the PSA |
| Customer onboarding | The onboarding checklist on each customer's Overview |
| Customer offboarding | Nothing to template: there is no customer offboarding flow yet |
| Software deployment | Software bundles in the winget catalog (0.115, [below](#software-bundles-0115)) |
| Approved scripts | From 0.111 the master catalog ships a starter set of scripts, each in review until someone approves it and an L3 or above enables it ([Script library](script-library.md)) |
| Reports | The ready-made reports, four of which can be sent on a schedule |
| NOC wallboards | Nothing to template yet (a later phase) |
| Security reporting | The Security centre |

The page counts how many areas have a template. The areas without one are
listed in the roadmap item `ux.p1-14`: the three areas with no feature to
template.

## Form templates (0.114)

Four forms have an optional *Start from a template* box. Choose a template to
see exactly what it would fill in, then use **Fill in the form**. Filling in
changes the form and nothing else. Nothing is saved, approved or sent until
you use the form's own button, which asks for confirmation and approval as it
always has.

| Form | Templates | What a template never fills |
|---|---|---|
| Rule group (Devices → *Save filters as a rule group*) | Servers, Workstations, Not seen for a week, Updates pending, Restart pending, Agent out of date, Warranty ends within 90 days | The customer. The group belongs to the customer the list is filtered to. Other rule filters already on the list are cleared, and the site filter stays. The list behind the dialog shows who the group would hold today. |
| Restart window (a customer, group or device) | Workstations: nightly, Weekend, Servers: Sunday after Patch Tuesday | "Always restart", the RustDesk exception, priority and "No automatic restarts". Every template restarts only when Windows says it is needed. The window keeps the form's time zone, and it is still approved like any other. |
| Maintenance window (Monitoring policies) | Planned server work, Patch night, Network change | When it starts (blank is now) and its scope |
| Notifications (Monitoring policies) | Critical at once then everything, Escalate if nobody acknowledges, Critical only | Every destination and the ticket setting. Each level gets an empty destination, so nobody is told until you name who. Shown only to someone who may change the policy. |

`apps/web/lib/form-templates.ts` holds the templates. It names, for each
form, the fields a template may fill and the fields it never fills.
`apps/web/scripts/unit-form-templates.mjs` (in CI) holds every template to
both lists. It also checks that each value is one the server accepts, and
that filling in only sets form state.

## Software bundles (0.115)

*Automation → Software → winget catalog* has a *Start from a template* box
for whoever may add to the catalog chosen above it (a Platform Admin for the
global catalog, the Business Owner or a Platform Admin for a customer's).

| Bundle | Packages |
|---|---|
| Workstation basics | Google.Chrome, Mozilla.Firefox, 7zip.7zip, Adobe.Acrobat.Reader.64-bit, VideoLAN.VLC |
| Meetings and chat | Zoom.Zoom, Microsoft.Teams, SlackTechnologies.Slack |
| Runtimes | Microsoft.VCRedist.2015+.x64, Microsoft.DotNet.DesktopRuntime.8, Microsoft.DotNet.DesktopRuntime.9 |
| Technician tools | Notepad++.Notepad++, Microsoft.PowerShell, WinSCP.WinSCP, PuTTY.PuTTY, WiresharkFoundation.Wireshark |

**Fill in the form** looks each package up in this server's copy of the
winget index (the same read the table makes) and ticks it. It says what it
did not tick, and why:

- the package is already in the target catalog (or, for a customer's
  catalog, in the global one);
- the index has no installable version of it;
- this server's copy of the index does not list it.

Nothing is added until you use **Add N selected**. That is the ordinary bulk
add: at most 25 packages, a fresh sign-in where your policy asks for one,
each package's installer and SHA-256 read from its winget-pkgs manifest, and
one audit entry per package. A bundle names package ids only. It never names
a version, a hash, an installer or a catalog. Adding a package to a catalog
installs it nowhere; a deployment does that, with its own approval.
