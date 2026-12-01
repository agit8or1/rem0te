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
| Device groups | No template yet; groups are made per customer from the device list |
| Workstation, server and critical infrastructure monitoring | Monitoring profiles ([Monitoring](monitoring.md#monitoring-profiles-0109)) |
| Patch policies | The Workstations and Servers templates in the policy form ([Patching](patching-setup.md)) |
| Restart windows, maintenance windows, notifications | No template yet |
| Alert escalation | Nothing to template: Rem0te notifies and can open a PSA ticket, and escalation belongs to the PSA |
| Customer onboarding | The onboarding checklist on each customer's Overview |
| Customer offboarding | Nothing to template: there is no customer offboarding flow yet |
| Software deployment, approved scripts | No template. From 0.111 the master catalog ships a starter set of scripts, each in review until someone approves it and an L3 or above enables it ([Script library](script-library.md)) |
| Reports | The ready-made reports, four of which can be sent on a schedule |
| NOC wallboards | Nothing to template yet (a later phase) |
| Security reporting | The Security centre |

The page counts how many areas have a template. The areas without one are
listed in the roadmap item `ux.p1-14`.
