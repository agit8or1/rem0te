# Windows lab testing

Most of what the Windows agent does has been tested only against simulators: `rem0te-action-sim` fakes the
service control manager, the process table, the registry and Windows Update, and the `agent-real-os` CI job
runs only the agent's portable Go tests on Windows. The **Windows lab** (0.68.3) is the one place where the
agent's Windows code, and RustDesk's command line, meet a real Windows computer under our control.

That computer is GitHub's `windows-latest` hosted runner: a fresh Windows Server virtual machine with
administrator rights, created for one job and thrown away afterwards. The lab changes it freely — installs
RustDesk, creates and deletes a service, ends processes, removes programs, points Windows Update at a server
that does not exist — because nothing survives the job.

The lab is the `Windows lab` workflow (`.github/workflows/lab-windows.yml`). It runs on every pull request, on
every push to `main`, and by hand (*Actions → Windows lab → Run workflow*). It is **not a required check**: a red
run is a finding about Windows or RustDesk (or a broken lab), and it never blocks a merge.

## What runs

### RustDesk's command line as SYSTEM (`agent-lab-windows (RustDesk …)`)

The question it answers: can a process running as **SYSTEM** — as the signed agent does, in session 0 — change
an installed RustDesk's settings while it runs, read them back, set its permanent password, and turn its
service off and on again, all through `rustdesk.exe`'s own command line? And did that change in 1.4.7, which
restricted who may talk to RustDesk's local IPC pipe?

One fresh runner per RustDesk release: **1.3.9, 1.4.1, 1.4.6, 1.4.7, 1.4.9 and 1.5.3**. On each,
`tools/lab/windows/rustdesk-lab.ps1`:

1. **Keeps RustDesk off its public servers before it ever runs.** The rustdesk.com names it uses resolve to
   127.0.0.1 through the hosts file; Windows Firewall blocks outbound connections by the installer and the
   installed `rustdesk.exe`; and its configuration (rendezvous, relay and API server all `127.0.0.1`) is
   written for the installing user and both service profiles before installation and again after.
2. **Downloads the official `rustdesk-<version>-x86_64.exe`** from github.com/rustdesk/rustdesk and checks its
   SHA-256 against the digest GitHub's release API publishes for that asset. A release with no published
   digest is **not installed**: it is recorded as a failed `download` test, "unverified download". (GitHub
   began recording asset digests in 2025; 1.3.9 and everything older have none. 1.4.1 is the oldest release
   that does.)
3. **Installs it as a service** with `--silent-install` and waits for the service's final `--service` form.
4. **Runs `rustdesk-probe.ps1` as SYSTEM**, from a scheduled task (`/RU SYSTEM`, session 0), then resets the
   service and runs it again **as the runner's elevated administrator** for comparison.

For each option the Managed Secure Access design uses — `access-mode`, `enable-keyboard`,
`enable-clipboard`, `enable-file-transfer`, `enable-audio`, `enable-tunnel`, `enable-remote-restart`,
`approve-mode`, `verification-method`, `allow-auto-disconnect` and `auto-disconnect-timeout` — the probe:

- reads the value (`rustdesk.exe --option <key>`), sets a non-default one (`--option <key> <value>`) and reads
  it back at once;
- records what each `RustDesk2.toml` says (the LocalService service profile, SYSTEM's profile and the
  caller's own);
- reads it again 5 seconds later, and again after restarting the RustDesk service;
- sets a second value and reads that back, so a value left over from the other caller can never pass for a
  change.

It also sets a random permanent password with `--password` and records the exit code, the output (with the
password removed) and whether the stored password line in each `RustDesk.toml` changed — compared by a
truncated hash of the encrypted line. The password itself is never written anywhere. Then it sets
`stop-service` to `Y`, records what the service and its processes did, sets it back to `N` and records whether
RustDesk's server process came back.

**Did the running server take it?** A readback and a file can agree while the running server never heard of
the change: when RustDesk's IPC pipe refuses a caller, its command line falls back to writing its own
process's configuration, and for SYSTEM that is the same LocalService file the service reads at start. So the
probe also checks something only the running server does. With `direct-server` set to `Y` the server opens a
TCP listener on port 21118; with `stop-service` `Y` it stops serving and closes it; with `N` it opens it again;
with `direct-server` `N` it closes it. The probe times each of these from the outside
(`Get-NetTCPConnection`). Nothing connects to the listener, and the firewall keeps inbound closed.

**The negative control.** The same probe step is repeated with a copy of the whole RustDesk install in another
directory (`C:\lab\rdcopy`, blocked outbound by the firewall too), run as the same caller. RustDesk 1.4.7
restricted its IPC pipe to callers running the same executable; a copy is the same files at a different path.
If the copy's change reaches the running server, the pipe accepted it; if not, it was refused. The control's
row is `fail` when the copy did **not** reach the server — on 1.4.7 and later that is the expected answer, and
it is what shows the live check above can tell an accepted change from a refused one.

A refusal by RustDesk is a result, not an error: the job stays green whatever RustDesk refused. It goes red
only when the lab itself broke — RustDesk did not install, or a probe produced no result.

### The agent's RustDesk preflight (0.69, in the same RustDesk jobs)

After the probe, on every release the lab installs (1.4.1, 1.4.6, 1.4.7, 1.4.9, 1.5.3; not 1.3.9, which is never
installed), the RustDesk job builds the real `rem0te-agent.exe` and runs `TestLabRustdeskPreflight` (tagged
`windows && labwindows`, gated by `REM0TE_LAB=1` and `REM0TE_LAB_RUSTDESK=<version>`). The preflight only reads —
`rustdesk.exe --option <key>` with no value for the eleven Managed Secure Access keys, the service's configuration
and state with query rights, the exe's version resource and two file names beside it — so running it after the
probe changes nothing.

- **`admin`**: the preflight in the test process, as the runner's elevated administrator.
- **`system`**: the real agent's `rustdesk-preflight` subcommand as SYSTEM in session 0, from a scheduled task, with
  no `--force`. It waits for `C:\ProgramData\Rem0te\msa\preflight.json`, then starts the task again and checks
  the file is not rewritten: the 6-hour rate limit holds.

Both require: installed, the service running that same exe (RustDesk writes the service's path as
`"C:\Program Files\RustDesk\RustDesk.exe" --service`, in mixed case; the comparison ignores case), service
running, build `flutter`, a version beginning with the release (`1.4.7+65`), and all eleven reads answered. Ids:
`agent/rustdesk-preflight/<version>/admin` and `…/system`. The Flutter/Sciter check is a heuristic
(`flutter_windows.dll` or `sciter.dll` beside the exe): the lab can confirm only the Flutter half, since every
official x64 build is Flutter.

### The agent's Managed Secure Access enforcement (0.72, in the same RustDesk jobs)

After the preflight, on the same releases, the job runs `TestLabRustdeskEnforce` (same tag and gates). Unlike the
preflight it **changes RustDesk's settings** on the throwaway runner, and puts them back. Through the agent's own
enforcement exec site (`enforceRunner`, the only code that may pass a value to `--option` or name `--password`) and
`enforce.Enforcer`, one cycle:

1. save every one of the eleven settings (seventeen from 0.78.1, below);
2. apply a view-only grant: every setting written and read back, then the one-time password, which must print
   `Done`;
3. read every setting back again;
4. end the session: a random password nobody is told, `stop-service Y`, a pause, `N`, and `stop-service` read back
   as `N`;
5. restore the saved settings and read every one back.

- **`admin`**: in the test process, as the runner's elevated administrator.
- **`system`**: the same test binary started by a scheduled task as SYSTEM in session 0 with
  `-lab-enforce-out`, which writes the cycle's result to `C:\ProgramData\Rem0te\lab-msa-enforce.json`.

0.73 adds two steps to the same cycle, as the administrator and as SYSTEM:

6. apply a **control** grant at the 0.73 ceiling (control, clipboard, file transfer and audio; tunnel and remote
   restart off) and read every setting back;
7. through the agent's own `enforce.Poller` with a stand-in portal, apply a control grant, then hand the poller a
   signed **revocation** naming it: the poller must verify it under the same test key, end the session (a random
   password, `stop-service Y` then `N`) and report `ended` with outcome `revoked`.

0.78.1 (finding F1) changes and adds, for both the view-only and the control grant:

- the cycle saves and restores seventeen settings: the eleven, plus the six permissions no grant turns on
  (`enable-terminal`, `-camera`, `-remote-printer`, `-block-input`, `-privacy-mode`, `-record-session`), which
  every grant writes as `N` and reads back;
- the control grant's `access-mode` must read back `custom`, never `full`;
- **the effective state**: after apply, `access-mode` and all twelve RustDesk permission options are read from
  the running RustDesk and evaluated with `enforce.Effective`, the port of RustDesk's own rule (`full` every
  permission, `view` none, anything else each `enable-*` key, on unless `N`). The result must be exactly the
  grant's: nothing for the view-only grant; keyboard, clipboard, file transfer and audio for the control grant.

That effective state is **derived from what RustDesk reports, not observed in a connection.** RustDesk
1.4.1–1.5.3 has no command line or documented interface that answers what a connection would be allowed
(`--option KEY` answers from the service's option table, the one its connection code reads), and the lab has no
second RustDesk that can log in without a person, so no connection is made. `enable-privacy-mode` reads back `N`
on every release, but RustDesk honours it only from 1.4.7.

Ids: `agent/msa-enforce/<version>/admin` and `…/system`, in `enforce-evidence-<version>.jsonl`; a release whose
download verified but has no such file is a broken lab. It does not cover the portal, the real long-poll over the
network, grant verification beyond the one revocation (the `internal/msa/grant` and `internal/msa/enforce` unit
tests) or a real remote connection: nobody connects through RustDesk in the lab, so *Connected*, consent and the
idle and session limits ending a live connection are untested on Windows.

### The agent's Windows code (`agent-lab-windows (agent Go tests)`)

Go tests tagged `windows && labwindows` — never built by `go test ./...` — and skipped again unless
`REM0TE_LAB=1`, so they run nowhere but here. They drive the real Windows implementations through
`internal/action`'s whole `Run`: a signed envelope, the verifier, the journal, the precheck and the action.
Only the approval key (generated by the test), the computer's identity (RustDesk ID and device secret) and the
agent's own hash are stand-ins; those are what `verify()` compares, and nothing the action does depends on
them.

| Tests | What is real |
|---|---|
| `agent/service-control/*` (`lab_windows_test.go`) | A throwaway service (the test binary itself) registered with the real service control manager; start, stop, restart, every startup type including *automatic (delayed)*, start refused while disabled, only the start type changing (binary path, account, display name and error control compared before and after); a protected service (`EventLog`, in two cases), RustDesk's stop, a driver and an unknown name refused |
| `agent/process-stop/*` | A child process ended through `OpenProcess` / `TerminateProcess`; refused with a creation time one second off (`process_changed`); the handle-level PID-reuse check refusing a time 5 ms off; a tree of two ended together; `svchost` refused |
| `agent/program-remove/*` | Real HKLM uninstall keys: a `QuietUninstallString` run through the agent's one exec site until its key is gone; `cmd.exe` refused and not run; a renamed program and `RustDesk` refused; the 64-bit and 32-bit (`WOW6432Node`) views kept apart; an MSI built with the WiX Toolset, installed and removed with `msiexec /x`; and an Inno Setup program built with `ISCC`, removed once by its `QuietUninstallString` and once, with that value deleted, by the recognised Inno form (`unins000.exe` with the agent's fixed arguments) — each **only when the runner has the tool** |
| `agent/windows-update/scan-offline` | `wua.ps1` under Windows PowerShell 5.1 and the Windows Update Agent COM API, with Windows Update **pointed at a WSUS server on localhost that does not exist** — see below |
| `agent/script-run/*` (`internal/action/lab_windows_test.go`) | `windows.script.run` under System32's `powershell.exe` (5.1, Desktop edition): arguments arriving as data, the wrapper never evaluating them, the job object killing a child `powershell.exe` at the timeout, the job memory limit refusing a 700 MB allocation (and, as the control, the same allocation succeeding under a 2 GB limit), and the output cap |

**Windows Update is scanned offline on purpose.** An online scan asks Microsoft Update, and the lab contacts
nothing but GitHub and localhost. Before it scans, the test:

- sets Windows Update's policy (`HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`) to a WSUS server at
  `http://127.0.0.1:8530`, where nothing listens, with `DoNotConnectToWindowsUpdateInternetLocations` and
  automatic updates off — this is the part that works;
- blocks outbound traffic for `wuauserv`, `BITS`, `DoSvc`, `UsoSvc` and `WaaSMedicSvc` in Windows Firewall
  (by service) and points the Windows Update host names at 127.0.0.1;
- stops and disables `wuauserv` directly through the service manager (the agent itself never does), to record
  what Windows does with that.

The scan then fails where Windows Update cannot reach its server (`0x80240438`), and the test requires exactly
that: a well-formed posture with the error in it, no updates, `wsus` read from the policy as the update manager.
It proves the agent's scan path runs under PowerShell 5.1 and fails cleanly. It does **not** prove that an
online scan returns the right updates.

**Two earlier runs of this test did reach Microsoft Update** while the lab was being built (both on
2026-11-19, recorded in the 0.68.3 changelog). Stopping and disabling `wuauserv` did not hold — Windows
had it running again, start type *Manual*, by the time the scan finished — and the firewall rules and hosts
entries alone still let a scan return an update. Only the policy stopped it. The finding that a disabled
`wuauserv` is turned back on during a scan is recorded on every run.

### The read-only diagnostics palette (0.76, `agent-lab-windows (diagnostics palette)`)

`tools/lab/windows/diagnostics-lab.mjs` cuts the heartbeat's diagnostics region out of the signed installer
exactly as the portal serves it (`buildSignedWindowsScript('0.76.0')`) and runs it under Windows PowerShell 5.1,
first as the runner's administrator and then as SYSTEM from a one-off scheduled task, through the agent's own
dispatcher, three runs per heartbeat. Only `Invoke-RestMethod` is replaced, by a file write, so nothing leaves the
runner. All thirteen palette keys run: `dns_lookup` looks up `localhost`; `tcp_port` dials 127.0.0.1:135, which
must be open, and 127.0.0.1:1, which must be refused. A configuration fingerprint taken before and after each
caller (service start types, firewall profiles, scheduled-task state, BitLocker volumes, the W32Time parameters)
must not change. Each result then goes through the portal's own `sanitizeResult()`, `capResult()` and
`interpret()`, and a Healthy finding built on a value the agent could not read fails the run. Windows Update is
pointed by policy at a WSUS on 127.0.0.1:8530 that does not exist before anything runs, as in the agent job
(only the policy part of `wuBlockScript`), although no palette check touches it. The evidence summary shows the
worst finding per check and caller. It proves the palette on Windows Server only, never on a desktop or the
fleet. `--dry-run` parses and runs the harness under pwsh off Windows, which proves the plumbing, not Windows.

**Who changed a fact (0.192.3, `lab.diagnostics-readonly-attribution`).** On 2026-12-12 the SYSTEM run on main saw
`\Microsoft\Windows\Printing\PrintJobCleanupTask` go from enabled to disabled while nothing in the collector
touches tasks, printing or the spooler. The task is not excluded and the check is not loosened. Instead the lab
turns on auditing of *Other Object Access Events* (`auditpol`, by GUID) before either caller, and the runner records
its own process id, a fingerprint after every batch, every process it saw, and Task Scheduler's own audit events
(4698 created, 4699 deleted, 4700 enabled, 4701 disabled, 4702 updated) for its window. A changed fact still fails,
except a scheduled task whose change Windows recorded for exactly that task, by a known client process that is not
the runner, nothing the runner started, nor PowerShell, the WMI provider host behind the ScheduledTasks cmdlets,
`w32tm` or `conhost` (`tools/lab/windows/readonly-attribution.mjs`, tested by `scripts/unit-lab-attribution.mjs` in
CI). If any matching event points at the collector's reach, or there is no event or no client process, it fails.
Services, firewall, BitLocker, registry, certificates and Windows Time have no such record and always fail on a
change. The read-only line names the batch window each fact moved in and every attribution, with the process and
the event.

From 0.140 (`sec.baseline-lab`) the same job also runs `security_baseline`, with its certificate read, under both
callers. Its result goes through the portal's sanitizer and then every security control's judge (`controls.ts`,
loaded the same way), and each control is recorded as its own line (`diagnostics/<caller>/security_baseline/<control>`)
with the status the portal would store. The run fails if a control is judged outside the closed statuses, if a
certificate control passes without the stores it needs having been read, if the certificate stores could not be
read at all (the administrator and SYSTEM can both read them), or if any Personal certificate's subject appears in
the post. A control that *fails* is a finding about the runner, not a broken lab. The fingerprint also covers the
registry values the baseline reads and the thumbprints in the LocalMachine Personal and Intermediate stores;
Trusted Root and Third-Party Root are reported but not compared, because Windows adds roots itself when it builds a
chain. CI runs the lab's `--dry-run` on every push, which proves the plumbing (every file parses, every control is
judged), not Windows. **No lab run of the baseline has been recorded yet**: it was written by reading the existing job.

### The Windows revision and the MDM enrolment read (0.155, `agent-lab-windows (revision and enrolment)`)

`tools/lab/windows/security-lab.mjs` (§147) cuts two pieces of the served heartbeat out of
`buildSignedWindowsScript()` and runs them under Windows PowerShell 5.1, as the administrator and as SYSTEM from a
one-off scheduled task:

- **The Windows revision** (`sec.vuln-ubr-lab`). `Get-Rem0teInventory` and the uninstall-kind helpers it calls. The
  whole inventory is serialised as the agent posts it (`ConvertTo-Json -Depth 8`), `osRevision` is kept through the
  server's own bounds (0–999999), and it must equal the UBR `reg.exe` reads and the fourth number `ver` prints;
  `osBuild` must equal the third. Neither comparison source is PowerShell.
- **The build match.** `vuln-msrc.ts` decides the runner's build, family and revision against a **recorded** Security
  Update Guide month, `apps/api/scripts/fixtures/msrc-cvrf-2026-Nov.json.gz`: the November 2026 CVRF document,
  fetched once by hand on 2026-12-09 and reduced to the fields `parseMsrcDoc` reads. Its source, the full document's
  SHA-256 and the digest of the rows it parses to are in `msrc-cvrf-2026-Nov.source.json`, and the lab checks all
  three before using it. **Nothing is fetched**, in the lab or in CI. The decision must be *Build match* or *No
  missing fix found*, never *Unknown*, and must agree with a count the lab makes from the rows itself. The month's
  rows show Windows Server 2025 fixed at revisions 26100.33222–33822 and Windows 11 24H2 at 26100.9106–9974, so
  the server and client families are kept apart for a reason.
- **The MDM enrolment read** (`sec.authority-enrolment-lab`). `Get-Rem0tePalEnrolment` and the presence read it
  calls. On the runner, which no MDM has enrolled, it must say `absent` or `nokey` (*not enrolled* once the portal
  has sanitised and judged it). The lab then writes a synthetic enrolment, a new GUID-named key under
  `HKLM\SOFTWARE\Microsoft\Enrollments` with a `DiscoveryServiceFullURL` on `lab.invalid`, and both callers must
  read `set`. The same key without the value, and a key not named by a GUID that has it, must read `absent`. The
  keys are removed in a `finally` block and the read must return to what it was. The lab refuses to write anything
  unless it runs on a GitHub-hosted runner, and writes nothing over a computer that already reads as enrolled.

`--dry-run` (CI, every push) parses and runs the PowerShell under pwsh and decides every build of the recorded
month both ways; it proves the plumbing, not Windows. A real Intune, Entra-joined or co-managed device is
`sec.authority-enrolment-real-mdm` (future). **No lab run of it has been recorded yet.**

### Install detection (0.181, `agent-lab-windows (install detection)`)

`tools/lab/windows/install-detect-lab.mjs` (`ai.install-detection-windows`) takes a real process snapshot and
installed-software list the way the agent does and runs the portal's own install detection over them. It cuts
`Get-Rem0teSnapProcesses` (what the Processes tab's `process_list` runs) and `Get-Rem0teInventory` out of
`buildSignedWindowsScript()` and runs them under Windows PowerShell 5.1, as the administrator and as SYSTEM from a
one-off scheduled task. Each result goes the server's way, loaded from the built API (`apps/api/dist`, so the job
installs the workspace and builds the API first): `sanitizeResult('process_list')`, `sanitizeSoftware`,
`diffInventory` for the change history's *added* programs, and `detectInstallActivity`, the one matcher the device
route calls. Three stages, each read by both callers:

1. **The runner as it is.** Every observation is recorded, with how many kept process names end in `.exe` (none
   should: `Get-Process` reports `ProcessName` without the extension) and what the 0.172 matcher would have found.
2. **Activity.** Real `msiexec.exe` and `TrustedInstaller.exe`, started as Windows starts them (the `msiserver`
   and `TrustedInstaller` services). Stand-ins for remote-access tools: the runner's own `node.exe` copied as
   `tvnserver.exe`, `ScreenConnect.ClientService.exe` and `AnyDesk.exe` and left waiting, and uninstall keys whose
   DisplayName is *TightVNC 2.8.85* (64-bit view) and *ScreenConnect Client (…)* (32-bit view). Each must give its
   signature from the process list, and the two programs must read as newly installed against the first pass. Two
   process names (`nottvnserver.exe`, `tvnviewer.exe`) and one program (*Remote Desktop Helper for AnyDesk*) must
   match nothing.
3. **Removed.** The stand-ins ended, the keys deleted in a `finally` block, the services put back as they were;
   the remote-access observations must be gone.

Nothing is downloaded, so the stand-ins prove what Windows reports for those names and what the matcher makes of
it, not that the real products use them (`ai.install-detection-real-products`). The lab refuses to run off a
GitHub-hosted runner. Writing it found that 0.172 could never match a real snapshot (it compared `msiexec.exe` with
the stored `msiexec`); 0.181 fixes the matcher. `--dry-run` (CI, every push) runs the same portal pipeline over
Windows-shaped posts written in the script, and parses and runs the PowerShell under pwsh; it proves the plumbing,
not Windows. **No lab run of it has been recorded yet.**

### Removing the agent (0.240, `agent-lab-windows (agent removal)`)

`TestLabAgentUninstall` (`tools/windows-installer/lab_uninstall_windows_test.go`, `dm.windows-agent-removal`, §236)
runs on its own runner, because it deletes `C:\Program Files\Rem0te` and `C:\ProgramData\Rem0te`. It builds
`rem0te-agent.exe` from the checkout into its installed path and makes a **stand-in install** by the exact names the
signed install uses. A real signed install needs a portal and a signed release, and the runner has neither. The
stand-in has:

- the `Rem0teHeartbeat` and `Rem0teEnrollment` tasks, and the `Rem0teTray` Run value;
- two running trays;
- state files, a SYSTEM-only `msa\enforce` folder, and a junction to a folder outside;
- a verified-bootstrap folder;
- `HKLM\SOFTWARE\Rem0te\InstallTrust` in both registry views;
- a neighbouring task, Run value, registry key and look-alike folder that must survive.

It then runs the real command, `rem0te-agent.exe uninstall --yes --keep-rustdesk`, from its installed path as the
runner's elevated administrator. Afterwards it checks:

- the tasks, Run value, both registry views, the state folder, the tray and the bootstrap folder are gone, and both
  trays were ended;
- the junction's target and every neighbour are still there;
- the program's own file and folder are on Windows' delete-at-restart list (`PendingFileRenameOperations`);
- the summary names the operator and says the portal was not told (the lab has no portal).

RustDesk is not installed there, so `--remove-rustdesk` and the Managed Secure Access refusal are proven only by the
Go unit tests. **No lab run of it has been recorded yet.**

**The console's path, dry run only (0.250, §251).** A second step of the same job runs
`TestLabApprovedRemovalDryRun`. It creates the two real task names and a stand-in state folder in a temporary
folder, then asks the console's entry (`RemovalPlan` and `RemoveForApprovedAction`) through the real Windows
operations. It proves two things on real Windows: the starting report's contents are read from the real Task
Scheduler without changing anything, and the approved entry reads the runner's real token (an elevated
administrator, not SYSTEM) and refuses it before it touches anything. It removes nothing, so it does **not**
prove a removal as SYSTEM started by a real heartbeat, the starting report's round trip through a real portal,
the agent's last report, or RustDesk removal (`lab.windows-agent-removal-console`). **No lab run of it has been
recorded yet.**

**Uninstalling an update, dry run only (0.252, §253).** The `agent-lab-windows-go` job's `^TestLab` run includes
`TestLabUpdateServicingDryRun` (`lab_update_uninstall_windows_test.go`). It runs System32's `dism.exe` through the
agent's one exec site with the closed list arguments, parses the runner's real `/English` package table and up to 40
real servicing manifests, and checks that a KB no package names is refused *not found* and that an installed
servicing stack update, when the runner lists one, is refused *permanent*. It never removes anything, so it does
**not** prove a real removal, DISM's exit codes or the *Uninstall Pending* state after one, or the restart that
finishes it (`lab.update-uninstall-real-device`). **No lab run of it has been recorded yet.**

### Session recording (0.262, `agent-lab-windows (session recording)`)

`cmd/rem0te-tray/lab_recording_windows_test.go`, `TestLabRecordingCaptureAndNotice`
(evidence id `tray/session-recording`): the tray's GDI capture of the runner's
desktop and its JPEG encoding within the 700 KiB frame cap; the recording notice
window created topmost with no close button, still visible after `WM_CLOSE`; and
the capture loop sending frames only while the notice is visible, then reporting
the notice `lost` and stopping once it is hidden. The tray host is a stand-in
backend in the test and no RustDesk session is connected, so what starts a
recording on a real computer is not exercised. **Written in 0.262 and not yet
run.** See [session-recording.md](session-recording.md).

## The macOS and Linux lab (0.155, `POSIX lab`)

The `POSIX lab` workflow (`.github/workflows/lab-posix.yml`) runs `tools/lab/posix/security-lab.mjs` (§147,
`sec.posix-lab`) on GitHub's `ubuntu-latest` and `macos-latest` runners, on every pull request and push to `main`.
Like the Windows lab it is not a required check. It cuts the read-only agents' own `security_list` and
`security_fields` (with the helpers and variables they read) out of `buildLinuxAgentScript()` and
`buildMacosAgentScript()`, stubs nothing, and runs them three times:

| Caller | Linux | macOS |
|---|---|---|
| `user` | the runner's account | the runner's account |
| `root` | `sudo -n sh` | `sudo -n sh`, with the agent's PATH |
| service | `systemd`: a transient service (`systemd-run --wait --pipe`) with the agent unit's eight hardening lines (`ProtectSystem=full`, `ProtectHome=read-only`, `PrivateTmp`, `NoNewPrivileges`, …) | `launchd`: a LaunchDaemon in the system domain with the agent plist's PATH, umask and working directory, booted out and deleted afterwards |

Each output is judged by the portal's own `posix-facts.ts` and `controls.ts`: every line printed must be a key and
value the platform's lists name, nothing `security_fields` sends may be dropped by `parsePosixFacts`, and every
control is recorded with the status the portal would store. Root must read at least what the user read, and the
service at least what `sudo`'s root read. A fingerprint of the files the block reads (mode, size, modification
time) must be unchanged; macOS's Software Update preferences are reported, not compared, because macOS rewrites
them itself. No API is started (macOS runners have no service containers): the path from heartbeat to stored
finding is `e2e-linux-agent.mjs`'s and `e2e-macos-agent.mjs`'s. The run's summary tabulates every control per caller
and the facts each runner reported, and the artifact `lab-evidence-posix-<os>` keeps the evidence for 90 days.

It cannot show Fedora or RHEL (firewalld, dnf-automatic, SELinux), a LUKS or ZFS root, FileVault turned on, a custom
SIP configuration or a configuration profile: GitHub has no such runners, and FileVault and SIP need a reboot into
recovery. Those are `sec.posix-lab-variants` (future). **No lab run of it has been recorded yet.**

## The screen-reader lab (0.159, `Screen-reader lab`)

The `Screen-reader lab` workflow (`.github/workflows/lab-screen-reader.yml`, §151, `ux.screen-reader-run`) has
real screen readers read the console: **NVDA on `windows-latest`** and **VoiceOver on `macos-latest`**, on every
pull request and push to `main`. It is not a required check. axe and the keyboard walk in `e2e-ui.mjs` prove names,
roles, focus and contrast; this proves what a person using a screen reader actually hears.

Each job installs PostgreSQL on the runner (the Windows image's own service; Homebrew's `postgresql@16` on macOS),
builds the API and the web app with the lab's own API baked in (`INTERNAL_API_URL=http://127.0.0.1:3512`), and
prepares the runner with Guidepup's setup (`@guidepup/setup`, pinned, run with `npx`: it changes the operating
system's settings so a screen reader can be automated, which is why it runs only on a disposable runner). Then
`apps/web/scripts/screen-reader/sr-lab.mjs --reader nvda|voiceover --in-place` starts the API (with every
background sweep off) and the standalone web build on 127.0.0.1:3511/3512 against `rem0te_sr_scratch`, seeds its
own customer, Platform Admin, two Windows devices, an event alert and security findings, and runs `sr.spec.mjs`
under Playwright with `@guidepup/playwright` (Chromium, headed, one test at a time). The walk:

| Scenario | What the reader does |
|---|---|
| `sign-in` | next heading; focus on Email; Tab to Password; Enter with a wrong password (the error must be announced and focus must stay on a control); Enter with the right one |
| `device-list` | two headings, three landmarks, 14 Tab stops |
| `device-page` | four headings, 16 Tab stops |
| `patch-policy-form` | the customer chosen, Enter on **New policy** (the form must take focus), 30 Tab stops through the form |
| `alert` | nine headings (the eight questions), ten Tab stops, Enter on **Report false positive** (a named dialog), four Tab stops in it, Escape (focus must come back) |
| `security-tab` | six headings, 14 Tab stops |

Every step records what the reader said during it (Guidepup's spoken phrase log, hints included) and what the page
held at that moment: whether focus is on the document, the focused element's accessibility snapshot, and every
open dialog's and region's. `judge.mjs` fails the job on a **clear defect** only: a phrase that is nothing but a
control's role and states ("button", "edit, blank", "edit text"), a dialog or region with no name, a focused
control with no name, or focus lost to the document after a keyboard step. Whether an expected phrase was heard
(the sign-in error, a field's label) is an observation in the summary, never a failure, because wording differs
between readers and versions. Usage hints are never judged. Typed text is never recorded, and the lab's passwords
are redacted from the evidence.

Each job's summary and artifact (`sr-part-nvda`, `sr-part-voiceover`) hold `steps.jsonl` (every step),
`phrases.txt` (the spoken phrase log), `result.json` and `summary.md`; the last job merges both into
`sr-evidence` (`sr-evidence.json`, `summary.md`) and fails if a reader's part is missing or broken.

Off the runners: `sr-lab.mjs --dry-run` (in CI) proves the refusals, every scenario against the console's routes
and the spec, the judge against recorded phrasing of both readers and the workflow's wiring; `--stack-check` runs
the same stack and fixtures with headless Chromium and no screen reader, walking every scenario's pages, selectors
and keyboard steps under the page half of the judge. Both refuse ports 3000, 3001, 443, 4000 and 4001 and any
database whose name lacks `test` or `scratch`; the real run also refuses anywhere but a GitHub-hosted runner.

**The notifications region (0.192.3, `ux.notifications-region-tab`).** VoiceOver's landmark navigation can put
keyboard focus on the empty *Notifications (F8)* region, the last element of every page. Tab from there used to
leave the page for the browser's address bar, and the device list's first Tab was judged focus lost. From the empty
region, Tab now goes to *Skip to content*; with a toast showing, Radix's own focus handling is unchanged.

JAWS is licensed and cannot run on a hosted runner (`ux.screen-reader-jaws`, future). Neither reader has been run
with a person listening, and the walk covers six flows, not every page. **No run of the screen-reader lab has been
recorded yet.**

## Reading the evidence

Every run uploads one artifact, **`lab-evidence-windows`**:

```bash
gh run download <run id> -n lab-evidence-windows
```

- **`summary.md`** — the same summary as the run page: the Windows build of every runner, the RustDesk table
  (one row per release and caller; `ok` means the value read back is the value set), and every result.
- **`lab-evidence.json`** — machine-readable:
  - `runners`: each job's Windows caption, version, build and update revision;
  - `results`: one entry per test — `id`, `status` (`pass`, `fail` or `skip`), `detail` (what was observed),
    `real` (false only for a skip) and the `os` it ran on;
  - `problems`: anything that means the lab broke rather than Windows or RustDesk answering;
  - `rustdesk`: each release's full probe output, per caller: every command's arguments (password redacted),
    exit code, output, and every file readback.

For RustDesk rows, `fail` means RustDesk did not do what was asked. That is a finding, and an important one;
it is not a defect in the lab. Ids look like `rustdesk/1.4.7/system/option/enable-keyboard`.

## What it found (2026-11-19)

On Windows Server 2025 Datacenter 10.0.26100, the runner GitHub calls `windows-latest`:

- **RustDesk 1.4.1, 1.4.6, 1.4.7, 1.4.9 and 1.5.3, as SYSTEM and as an elevated administrator:** every one of the
  eleven options was set, read back, still held 5 seconds later and after a service restart, and took a second
  value. `--password` exited 0 saying `Done!` and changed the stored password line in the LocalService profile
  (and, for the administrator, in its own profile too). `stop-service` `Y` closed the server's listener within
  about 1.3 s with the service itself still running, and `N` brought it back. `direct-server` reached the
  running server every time, within 1.3 s. So **SYSTEM can change a running RustDesk's settings with its command
  line on every release tested, 1.4.7 and later included.**
- **The 1.4.7 IPC restriction is real, and is about the executable, not the account.** A copy of RustDesk in
  another directory reached the running server on 1.4.1 and 1.4.6 and was refused on 1.4.7, 1.4.9 and 1.5.3,
  as SYSTEM and as the administrator. Refused, its command line still exited 0 and still wrote the
  LocalService file when run as SYSTEM, so the change would apply at the next service start, not now. The agent
  calls the installed `rustdesk.exe`, which is accepted.
- **RustDesk 1.3.9 was not tested.** GitHub publishes no digest for its assets, so it was not downloaded.
- **The agent's service control, process ending (with the PID-reuse guard), program removal (quiet string, MSI
  and both Inno forms), PowerShell 5.1 script runs and the offline Windows Update scan all behaved as the
  simulators say they do.** Two Windows details the simulators do not have: `Tcpip` is reported as a
  boot-start driver, and Windows turns a disabled `wuauserv` back on (*Manual*, running) during a scan.

## What it cannot prove

- **It is Windows Server, not Windows 10 or 11.** The runner's edition and build are in the evidence. Service
  control, the process table, the registry, msiexec and PowerShell 5.1 behave the same way on both, but a
  desktop's defaults (UAC prompts, Defender settings, Store-installed components) are not tested.
- **The diagnostics palette is not run on a desktop.** BitLocker is not installed on the runner and it has no
  Secure Boot or TPM that a desktop would, so those come back Unsupported or Unknown there; Security Center
  (antivirus products) does not exist on Server. A desktop's answers are proven only against stubs
  (`unit-diagnostics-palette.mjs`).
- **There is no real user session.** Nobody is signed in at the console. Anything that depends on the person
  at the computer — RustDesk's connection-approval prompt, the tray, chat, a restart warning someone reads — is
  untested here. The RustDesk server process runs in whatever session the service starts it in, and the
  evidence records which.
- **No RustDesk connection is made.** There is no second machine and no rendezvous server. The lab proves
  what the settings *say* after a change, and — for `direct-server` and `stop-service` — that the running
  server acted on it. It does not prove that a live session obeys the other options: that keyboard input is
  actually refused with `enable-keyboard` off, for instance.
- **Windows Update is not contacted** (see above; two runs while the lab was built did reach it), and no
  update is installed.
- **The MSI and Inno removals run only when the runner has the WiX Toolset and Inno Setup.** Otherwise each is
  a recorded skip: nothing is downloaded to build one.
- **The signed agent itself is not installed.** The tests call the same code the agent's `action` command
  calls, compiled into a test binary; the agent's installation, update chain, heartbeat and tray host are not
  exercised.
