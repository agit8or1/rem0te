# Rem0te walkthrough — script and transcript

The walkthrough is **caption-led**: the on-screen captions below are what the
recording shows, word for word. **No narration was produced**, and the video
has no audio track.

Recorded against the isolated demo stack described in
[docs/screenshots.md](../screenshots.md#regenerating-these), on v0.160.0. Every
customer, person and device in it is fictitious, and the devices report
through a **simulated agent**: none of the device actions shown ran on a real
Windows PC. The AI provider and the PSA are loopback stand-ins on the demo
server, and the security findings and scores are demo data
(`prisma/_docs-demo-compliance.ts`), not read from any computer.

**Length:** 16:21 · highlight cut: 1:51

## Chapters

| Time | Chapter |
|---|---|
| 0:08 | Sign in |
| 0:23 | Dashboard |
| 0:51 | Devices |
| 1:33 | A device |
| 7:18 | Tasks |
| 8:26 | Connect |
| 8:45 | Reinstall link |
| 9:10 | Add device |
| 9:38 | Security & Compliance |
| 10:39 | Patching |
| 11:43 | Monthly windows |
| 12:28 | Scheduled installs |
| 12:51 | Patching |
| 12:57 | Software catalog |
| 13:21 | Scripts |
| 13:35 | Monitoring and alerts |
| 13:57 | Reports |
| 14:08 | Customers |
| 14:22 | Settings |
| 15:22 | Audit log |
| 15:28 | Docs and help |
| 16:11 | Rem0te |

## Captions

| # | Time | Chapter | On-screen caption |
|---|---|---|---|
| 1 | 0:02 | Title card | Rem0te — Self-hosted remote support and management for the devices of your customers, built on RustDesk. — A captioned tour of the console · v0.160 |
| 2 | 0:08 | Sign in | A demo environment: every customer, person and device here is fictitious |
| 3 | 0:20 | Sign in | The devices report through a simulated agent: nothing shown here ran on a real Windows PC |
| 4 | 0:27 | Dashboard | The dashboard: what needs attention now, across every customer |
| 5 | 0:31 | Dashboard | A site outage is grouped into one alert instead of one per device |
| 6 | 0:36 | Dashboard | Counts and patch status, each a link into the detail |
| 7 | 0:40 | Dashboard | Being worked on: the tasks and deployments in flight |
| 8 | 0:45 | Dashboard | Search finds a device, a customer or a page from anywhere (Ctrl K) |
| 9 | 0:54 | Devices | Devices: every enrolled device you may see, with health, resources and patches |
| 10 | 0:59 | Devices | Search by name, host, IP, user or customer |
| 11 | 1:06 | Devices | Filters for customer, site, group, online state, alerts and agent |
| 12 | 1:13 | Devices | Views save a filter set, private or shared with the team |
| 13 | 1:18 | Devices | Columns, row density and a CSV export of what is listed |
| 14 | 1:23 | Devices | Tick devices for bulk actions: update, reinstall, tags, groups, export |
| 15 | 1:36 | A device | One device's workspace: its status, what you may do, and its sections in groups |
| 16 | 1:42 | A device | The header says what is wrong at a glance: alerts, pending updates, which agent |
| 17 | 1:48 | A device | Connect, a background Terminal, Tools, Diagnose, Run action and Patch, one click away |
| 18 | 1:55 | A device | Tools lists everything you can do to this device, and opens the flow that already does it |
| 19 | 2:02 | A device | Each one says whether it is available here, and why not when it is not |
| 20 | 2:05 | A device | The Tasks panel: everything sent to this device, and where each one is |
| 21 | 2:15 | A device | Recent tasks stay listed for two weeks, each with its steps and its result |
| 22 | 2:26 | A device | The Agent card: version, channel, and automatic agent updates |
| 23 | 2:32 | A device | Automatic updates can be set per device: Inherit, On or Off |
| 24 | 2:38 | A device | This demo server runs with automatic agent updates switched off, which wins over the device's On |
| 25 | 2:48 | A device | Performance: processor, memory and disk over up to 30 days |
| 26 | 2:56 | A device | Software: the catalog, ready to install, and every installed program |
| 27 | 2:57 | A device | Install a package from the catalog: one signed plan for this device |
| 28 | 3:06 | A device | Remove an installed program: the agent reads the uninstall entry itself and decides how |
| 29 | 3:16 | A device | Rem0te and RustDesk are protected and never offered for removal |
| 30 | 3:27 | A device | Services: start, stop, restart, or change the startup type |
| 31 | 3:37 | A device | Each change is a signed plan; the agent checks the service again before it acts |
| 32 | 3:48 | A device | Processes: end one process, matched by name and start time, never a reused PID |
| 33 | 4:03 | A device | Event logs, with Ask AI and Create ticket on any entry |
| 34 | 4:08 | A device | Ask AI explains an entry in plain language. Here the provider is a local stand-in |
| 35 | 4:15 | A device | Create ticket sends the entry to your PSA, with the AI explanation if you want it |
| 36 | 4:29 | A device | The ticket number comes back from the PSA (a loopback stand-in in this demo) |
| 37 | 4:38 | A device | Patches: the signed agent's last Windows Update scan, and what it offers |
| 38 | 4:43 | A device | The Latest install follows an install from the request to the scan after it |
| 39 | 4:52 | A device | One row per update, with Windows' own error code and what it means |
| 40 | 4:57 | A device | Windows wants a restart: Schedule restart warns the signed-in user first, and never interrupts a session |
| 41 | 5:02 | A device | Scan now, or let the scan two minutes after the restart refresh the list |
| 42 | 5:07 | A device | Updates that install put on the device wait for the restart instead of being offered again |
| 43 | 5:12 | A device | Tick the update that failed to try it again |
| 44 | 5:15 | A device | Install now, or Schedule it: a date, a time and a time zone, up to 14 days ahead |
| 45 | 5:27 | A device | Or start at the next opening of this device's patch policy window |
| 46 | 5:38 | A device | Nothing is handed to the device before then, and until it starts it can be canceled |
| 47 | 5:45 | A device | Each device's Patch policy: Inherit the company-wide policy, Exclude, or use another policy |
| 48 | 5:51 | A device | It says when the policy's window next opens |
| 49 | 5:59 | A device | Exclude stops automatic patching at once; Install updates on this tab still works |
| 50 | 6:09 | A device | Monitoring: this device's alerts, and which monitors apply to it |
| 51 | 6:17 | A device | Actions: approved maintenance, like starting the Print Spooler, with its current state |
| 52 | 6:25 | A device | Diagnostics: a fixed catalog of read-only checks, run on the device |
| 53 | 6:32 | A device | Chat with the person at the device, in the tray on their screen |
| 54 | 6:34 | A device | Pictures and files go both ways; a picture is shown only if its bytes really are one |
| 55 | 6:38 | A device | A built-in emoji picker |
| 56 | 7:01 | A device | Unread replies from every device collect in the header's chat inbox |
| 57 | 7:15 | A device | History: sessions, changes and actions on this device, newest first |
| 58 | 7:18 | Tasks | The number in the top bar is your tasks in progress, on every page |
| 59 | 7:29 | Tasks | Automation → Tasks: every task on every device you can see |
| 60 | 7:40 | Tasks | Queued for the next check-in, handed out, scheduled, held, or done |
| 61 | 7:47 | Tasks | Overdue when it takes longer than its kind usually does, with what that usually means |
| 62 | 7:54 | Tasks | A scheduled install, held until its time; it can be canceled until then |
| 63 | 8:01 | Tasks | Filter by state and by type |
| 64 | 8:07 | Tasks | Now the gatehouse install answers. A task you started finishing shows a toast, wherever you are |
| 65 | 8:21 | Tasks | Done, with each update's result |
| 66 | 8:30 | Connect | Connect opens RustDesk on your computer, configured for this server |
| 67 | 8:35 | Connect | Whether it first asks you to confirm it is you is a setting, function by function |
| 68 | 8:37 | Connect | Light and dark themes ship with the product, under your account menu |
| 69 | 8:48 | Reinstall link | A device that has gone quiet says so under its buttons, with a link to reinstall its agent |
| 70 | 8:54 | Reinstall link | The same is under More → Reinstall manually (download link) |
| 71 | 9:04 | Reinstall link | The link re-attaches to the same record: history, site and settings kept, no duplicate |
| 72 | 9:13 | Add device | Add device: choose where the device lands, and who may connect to it |
| 73 | 9:22 | Add device | The customer is fixed into the link; the device that runs it cannot choose another |
| 74 | 9:28 | Add device | Then pick the operating system and make a one-time install link |
| 75 | 9:31 | Add device | Back to dark for the rest of the tour |
| 76 | 9:43 | Security & Compliance | The Security & Compliance Center: security posture and device health, rolled up from each device's daily snapshot |
| 77 | 9:49 | Security & Compliance | A device without enough evidence is counted apart, never averaged in as zero |
| 78 | 9:54 | Security & Compliance | Every figure has a trend: one point a day, from the stored snapshots |
| 79 | 9:59 | Security & Compliance | By customer, then by site and by device |
| 80 | 10:07 | Security & Compliance | Security findings: every control's judgement across the devices you can see, with its evidence |
| 81 | 10:12 | Security & Compliance | Unknown and stale are never counted as passing |
| 82 | 10:17 | Security & Compliance | A failure can be accepted as a risk until a date: it keeps its real status and never counts as a pass |
| 83 | 10:22 | Security & Compliance | Exports as CSV or JSON, a PDF report, and a schedule that emails them |
| 84 | 10:30 | Security & Compliance | On each device, its Security tab: the posture and health scores and what they were made from |
| 85 | 10:36 | Security & Compliance | Read-only: a finding judges what the device reported, and changes nothing on it |
| 86 | 10:42 | Patching | Patching: Windows updates for the devices you choose, installing together inside a maintenance window |
| 87 | 10:47 | Patching | The pre-flight reads what signed patching needs and says what is missing |
| 88 | 10:52 | Patching | A company-wide policy covers every device set to Inherit |
| 89 | 10:57 | Patching | This one tests on one device first, then rings of at most 25; all at once is the default |
| 90 | 11:03 | Patching | A device that cannot be patched is listed with the reason |
| 91 | 11:08 | Patching | When devices join or leave, a new revision is proposed and signed like any policy |
| 92 | 11:12 | Patching | An assignable policy covers only the devices set to use it: here the depots, monthly |
| 93 | 11:18 | Patching | Two days after Patch Tuesday, and it says when its window next opens |
| 94 | 11:23 | Patching | Every device's setting in one place: Inherit, Exclude or Use policy |
| 95 | 11:29 | Patching | A new policy chooses its classes, window and restart rule, and whether to test on one device first |
| 96 | 11:43 | Monthly windows | A policy's maintenance window is weekly or monthly |
| 97 | 11:58 | Monthly windows | The nth or last weekday of the month, plus up to 14 days: second Tuesday + 2 is the Thursday after Patch Tuesday |
| 98 | 12:06 | Monthly windows | Its next three openings come from the server, worked out exactly as the approval signer checks them |
| 99 | 12:13 | Monthly windows | Or a day of the month, 1 to 28, so it opens every month, February included |
| 100 | 12:22 | Monthly windows | Policies do not expire: each stands until it is revoked |
| 101 | 12:31 | Scheduled installs | A deployment can install now or at a time too |
| 102 | 12:39 | Scheduled installs | The time becomes the signed plan's start, and the agent refuses it early. Not sent in this demo |
| 103 | 12:46 | Scheduled installs | A scheduled install shows when it starts, and can be canceled until then |
| 104 | 12:51 | Scheduled installs | The patch compliance report, by customer and by device |
| 105 | 13:00 | Software catalog | The software catalog: approved packages with the installer's hash pinned |
| 106 | 13:02 | Software catalog | Browse the winget community index and add packages by selection |
| 107 | 13:24 | Scripts | The script library: versioned PowerShell, reviewed before it can run anywhere |
| 108 | 13:30 | Scripts | Each version shows its content hash and static checks, and needs approving |
| 109 | 13:38 | Monitoring and alerts | Alerts from every monitor, grouped and filtered |
| 110 | 13:45 | Monitoring and alerts | An outage lists the devices in it; acknowledge or resolve it with a note |
| 111 | 13:51 | Monitoring and alerts | Monitors are set globally, per customer, site, group or device, the most specific winning |
| 112 | 13:59 | Reports | Reports: patch status, offline time, alerts, agent coverage, software and warranty |
| 113 | 14:05 | Reports | Each one can be exported as CSV, or emailed on a schedule |
| 114 | 14:11 | Customers | Customers: each one owns its devices, people, sites and history |
| 115 | 14:16 | Customers | Automatic agent updates per customer: Inherit, On, Off or in its maintenance window |
| 116 | 14:26 | Settings | Confirm it is you: choose, function by function, which changes ask again after sign-in |
| 117 | 14:31 | Settings | Out of the box only sign-in asks; turn on the functions you want asked again |
| 118 | 14:35 | Settings | Some always ask: your password, authenticator and passkeys, and turning a confirmation off |
| 119 | 14:45 | Settings | AI: your own provider and key. This demo answers from a local stand-in, with a fake key |
| 120 | 14:51 | Settings | PSA / ticketing: a connector per customer or for the whole platform |
| 121 | 14:57 | Settings | Email: your SMTP relay for alerts and scheduled reports, to confirmed recipients only |
| 122 | 15:03 | Settings | Access control: Platform Admin, Business Owner and Business User |
| 123 | 15:08 | Settings | Each user holds exactly the capabilities granted to them |
| 124 | 15:13 | Settings | Users: invitations, roles, MFA status and offboarding |
| 125 | 15:19 | Settings | Server security: what protects the server, read from the server itself |
| 126 | 15:25 | Audit log | Every change is in the audit log, in a hash chain that shows any deletion |
| 127 | 15:31 | Docs and help | The full documentation is built into the app, with search |
| 128 | 15:46 | Docs and help | The tray runs on Windows. These are its generated icons; its menu has not been photographed on Windows |
| 129 | 15:54 | Docs and help | Its menu opens with the customer and its IT provider, and offers a support request only when a PSA is set up |
| 130 | 16:05 | Docs and help | Help: short answers for technicians, in the app |
| 131 | 16:11 | Rem0te | Self-hosted. Open source. No RustDesk Pro required. |
| 132 | 16:15 | Title card | Rem0te — Self-hosted remote support and management, built on RustDesk. Install guide, docs and source on GitHub. — github.com/agit8or1/rem0te  ·  mspreboot.com |

## How it was made

- `apps/web/scripts/capture-video.mjs` drives the real application with
  Playwright at 1920 × 1080 and records WebM. A red ring marks what is about
  to be read or clicked, and a drawn pointer moves to it (headless Chromium
  records no pointer of its own). `CUT=highlight` records the short cut.
- `scripts/build-video.sh` encodes the MP4s and the poster;
  `scripts/video-captions.mjs` writes this page and `walkthrough.vtt` from
  the recorder's caption log.
- Masking (`apps/web/scripts/capture-masks.mjs`) runs in the page before
  anything is painted: enrolment tokens, long hex secrets, RustDesk IDs, public
  IP addresses and host names outside a small allowlist are replaced in the
  DOM, so no frame carries them. Nothing is written back to the database.
- No remote session is established: Connect is pointed at, never pressed.
  The service, process, uninstall, install and catalog dialogs are opened and
  cancelled, and the Tools panel is opened and closed. The only writes are one
  chat message, one ticket sent to the loopback PSA stand-in, the demo's
  running update install answered as the agent would (`TASK_FINISH_CMD`), and
  the device's Patch policy set to Exclude and back to Inherit.
