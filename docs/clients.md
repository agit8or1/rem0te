# Clients

Every RustDesk client Rem0te hands out, who it is for, and how it learns where
this server is.

There is exactly one thing a RustDesk client needs from you: **the ID/relay host
and the server's public key.** Everything on this page is a different way of
delivering those two values.

---

## Which one do I want?

| You are… | Use | Where |
|---|---|---|
| Connecting to a device, from anything | **Just click Connect** | Rem0te → Devices |
| Setting a machine up ahead of time | **Set up this computer for Connect** | Rem0te → Downloads |
| A technician on a machine with no RustDesk | **Preconfigured client** | Rem0te → Downloads |
| Deploying to a device to be supported | **Managed installer** | Rem0te → Devices → Add device |
| Helping someone with no account and no install | **Quick Connect** | Send them `/quick` |
| Wanting stock RustDesk, unmodified | **Unconfigured client** | Rem0te → Downloads |

---

## Connect — the zero-setup path

**Connect** on a device's page hands you a single file, named for the machine
you are connecting to. Run it and it:

1. Uses the RustDesk already on the device — or, if there is none,
   fetches a portable copy once into `%LOCALAPPDATA%\Rem0te` and reuses it
   every time after
2. Points it at this server
3. Opens the session, with the password already applied

**Nothing is installed**, so there is no UAC prompt and no elevation. Only the
first run on a machine without RustDesk pays the ~24 MB download; every connect
after that starts immediately.

It assumes nothing about the machine it runs on, which is the point: it works on
a technician's laptop that has never seen Rem0te before, and on one whose
RustDesk auto-updated to a stock build this morning.

It carries a live credential and **deletes itself when it finishes**. Do not
keep or forward it; click Connect again if you need another.

Once a machine has been through this once, its RustDesk is configured and the
Connect button's `rustdesk://` link would work directly too.

---

## Technician clients — Rem0te → Downloads

![The Downloads page](screenshots/guide/downloads.png)

1. **Remote support → Technician client**. Separate from *Devices → Add device*, which prepares
   the machine being supported rather than the one supporting it.
2. **Set up this computer for Connect** — the one to reach for. Points this
   machine's RustDesk at the server, fetching a portable copy first if there is
   none.
3. **Preconfigured client** — a full client that configures itself from its own
   filename. For a machine with no RustDesk at all.
4. **Unconfigured client** — stock RustDesk, pointed at nothing.


These are for the device you connect **from**. They are authenticated; only
signed-in users can fetch them.

### Set up this computer for Connect *(start here)*

`rem0te-setup-rustdesk.cmd` — finds the RustDesk already on the machine, or
fetches a portable copy into `%LOCALAPPDATA%\Rem0te`, and makes sure it uses
this server and key. An installed RustDesk that is out of date, or whose
server or key is wrong, is upgraded and repaired in one elevated step — Windows
asks for administrator permission once, and only when something actually needs
fixing (log: `%LOCALAPPDATA%\Rem0te\repair.log`). A machine with no RustDesk
gets a portable copy; nothing is installed.

Use it to prepare a machine ahead of time. Clicking **Connect** does the same
work plus the connection, so this is for the case where you want the setup done
before someone needs it.

A `.cmd` and not a `.ps1` on purpose: PowerShell scripts do not run on
double-click under the default execution policy, and someone whose remote
support just broke should not also have to learn about `Set-ExecutionPolicy`.

**Quit RustDesk completely before running it** — tray icon, not just the
window. A running client will not pick up the change.

### Preconfigured client

The stock RustDesk executable, renamed:

```
rustdesk-host=remote.example.net,key=<base64>,.exe
```

RustDesk parses its own filename on first run and configures itself from it.
Use it on a machine with no RustDesk at all.

**Do not rename it.** The filename *is* the configuration. The trailing comma
before `.exe` is deliberate: a browser that already has the file saves the next
one as `… (1).exe`, and without the comma RustDesk read the key as
`<base64> (1)`. The installer then wrote that key into the installed client's
settings and every Connect from that machine failed with **Key mismatch**
(before 0.19.7). If a browser renames it beyond a suffix, use the setup `.cmd`
instead, which cannot be defeated this way.

### Unconfigured client

Stock RustDesk exactly as published upstream, pointed at nothing. It will not
reach this server until you configure it. Provided for the cases where you want
a known-clean binary — comparing behaviour, or configuring by hand afterwards.

---

<a id="managed-installer"></a>

## Managed installer — Rem0te → Devices → Add device

For a device that will be supported on an ongoing basis. This is the only
client that does more than configure RustDesk:

- Installs RustDesk as a service and applies this server's config
- Sets a permanent password and reports it to Rem0te, encrypted
- Installs a scheduled task that heartbeats every ~3 minutes, which is what
  drives the online dot, the credential-rotation channel, the RustDesk client
  update channel, and the inventory the device's Overview tab shows
- Claims the machine into a customer if given an enrolment token — and, from
  0.32, into the site the token names. Customer and site are fixed when the
  token is made on Add device, never chosen by the machine

**Many devices at once** (0.57): a Platform Admin makes a multi-use
*deployment key* on **Devices → Deploy agents** and the same installers take it
in place of the single-use code — from a Group Policy startup script, Intune,
another RMM, or a Linux or macOS script. By default a device that enrols with
a key waits under **Devices → Unassigned** until a Platform Admin assigns it,
and nothing can connect to or act on it before then. The customer still comes
only from the code or the key, never from the device. See
[deployment.md](deployment.md).

Add device offers the installer two ways (0.64): **Download installer** (a
one-click `.exe` on Windows, the install script as a file on Linux and macOS)
and **Command** (the one-line command). From 0.65 Windows also has
**Download .msi**, a Windows Installer package that runs the signed agent's
own install silently (`msiexec /i rem0te.msi TOKEN=… /qn`); it has never been
run on real Windows, and uninstalling it leaves the agent in place. There is no
`.pkg`; see [setup.md](setup.md#enrolling-a-device) and
[deployment.md](deployment.md#windows-installer-package-msi-065). It then shows the device arriving and
its first health (online, agent, inventory) as the server receives it; see
[technician-guide.md](technician-guide.md) §5.

It is **idempotent** — safe to re-run, and re-running is the supported way to
repair a broken install, apply a staged upgrade, or replace the heartbeat
script with a newer agent. Only installers from **v0.14.0** onward collect
system specs, pending Windows updates and event logs; older ones report
liveness and a version and nothing else. See [inventory.md](inventory.md).

On **Linux** (0.32+) the installer installs a read-only agent instead of the
scheduled task: a `sh` script under a systemd timer, every 3 minutes, with the
device secret in `/etc/rem0te-agent.secret` (0600). It reports heartbeat,
inventory and pending package updates and acts on nothing the server sends, so
password rotation, reinstall and client updates are done by re-running the
installer on the device. The one exception is its own device secret (0.201):
asked from the device page, the agent makes a new one itself and keeps it in
`/var/lib/rem0te-agent` (root-only, 0700), which a re-run installer folds
back into `/etc/rem0te-agent.secret`. Run the installer as root; `--uninstall` removes the
agent. See [inventory.md](inventory.md#linux-devices-032).

**Linux servers without RustDesk: `--headless` (0.256).** A Linux computer can
be enrolled and managed with no RustDesk at all, for a server nobody needs a
desktop on. From 0.300 Add device offers it for Linux: tick **--headless** under
*Linux options* in step 3, and the command, the verified command and the
downloaded file's run line all carry it (the public API's enrolment answer
takes `"headless": true`, see [PUBLIC-API.md](PUBLIC-API.md)). By hand it is
the option at the end:

```bash
curl -fsSL '<the installer URL>' | sudo bash -s -- --headless
# or the verified command (Add device, Command), with --headless at the end:
sudo sh rem0te-install-verified.sh --portal https://… --root-sha256 … \
  --relay-host … --relay-key … --token … --headless
```

Nothing is installed for remote control. The computer is named by a
*management ID* (`rm-` and 32 hex characters, made from `/dev/urandom` and
kept in `/etc/rem0te-agent.conf`), never by a made-up RustDesk ID, and it
enrols only with an enrolment link or deployment key (a headless install with
no token is refused before anything changes; it never lands in Unassigned on
its own). The same read-only agent reports heartbeat and inventory by the
management ID and the device secret. The console says **No remote control
installed** where the Connect button would be. Re-running the installer keeps
the management ID; running it again without `--headless` makes the computer a
RustDesk computer again (named by its RustDesk ID).

**The Linux management worker: `--worker` (0.256).** Approved actions on Linux
need the signed management worker, installed only when asked for, with or
without `--headless` (Add device's **--worker** under *Linux options* from
0.300, or `"worker": true` in the public API):

```bash
curl -fsSL '<the installer URL>' | sudo bash -s -- --headless --worker
```

The installer downloads `rem0te-linux-worker` for the computer's architecture
(amd64 or arm64) from this server's mirror of the signed release and installs
it only if its SHA-256 is the one the signed release gives (the verified
command's bootstrap reads it from the signed targets itself). It runs as
`rem0te-linux-worker.service`, as root, polls for approved plans about once a
minute with the same device secret, and runs only signed catalog actions; in
0.256 that is one, **Check Linux health** (read only). The read-only agent is
unchanged: it still never acts. To update the worker, re-run the installer
with `--worker`; `--uninstall` removes it too. Nothing here has run on a real
Linux server yet. See [inventory.md](inventory.md#the-linux-management-worker-0256).

On **macOS** (0.33+), run with `sudo`, the installer adds the same read-only
agent: a `sh` script in `/Library/Rem0te`, run by the `com.rem0te.agent`
LaunchDaemon every 3 minutes, with the device secret in
`/Library/Rem0te/agent.secret` (`root:wheel`, 0600). Pending updates are the
ones macOS itself last found; the agent never runs `softwareupdate`. Without
`sudo` the installer registers the device once, as before. `--uninstall`
removes the agent and leaves RustDesk. A rotated device secret (0.201) is kept
in `/Library/Rem0te/rotation`. See
[inventory.md](inventory.md#macos-devices-033).

**Removing the Windows agent (0.240): `rem0te-agent.exe uninstall`.** At the computer, in an elevated
console (*Run as administrator*):

```powershell
& 'C:\Program Files\Rem0te\rem0te-agent.exe' uninstall
```

It asks before it removes anything, then asks whether to remove RustDesk too;
the default keeps it, because RustDesk may have been installed before Rem0te.
For a script, `--yes` skips the first question and `--keep-rustdesk` or
`--remove-rustdesk` answers the second; with no one at the console and no
`--yes` it refuses and removes nothing. It runs only as an elevated
administrator and **refuses SYSTEM**: the heartbeat and everything the portal
starts (updates, approved actions, the background terminal) run as SYSTEM, so
nothing the portal drives can uninstall the agent (§236, as `repin` in §214).
It removes, by exact name:

- the scheduled tasks `Rem0teHeartbeat` and `Rem0teEnrollment` (a running
  heartbeat is ended first), and the HKLM Run value `Rem0teTray`;
- the running agent and tray processes, by their installed paths;
- `C:\Program Files\Rem0te` and `C:\ProgramData\Rem0te` (state, the device
  secret, the result-signing key, logs, journals), and the verified
  bootstrap's `C:\ProgramData\Rem0te-install-<32 hex>` folders;
- `HKLM\SOFTWARE\Rem0te` in the 64- and 32-bit views, with `InstallTrust`
  (the verified bootstrap's rollback floor; a later verified install pins the
  root of trust again from its command) and the `.msi`'s `Installer` marker.
  The `.msi`'s own *Programs and Features* entry is left; remove it there.

A symbolic link or junction met inside those folders is removed as a link and
never followed. RustDesk, when asked, is removed by its own uninstaller
(`rustdesk.exe --uninstall`). If a Managed Secure Access grant has changed
RustDesk's settings on the computer, keeping RustDesk is refused, since it
would keep them: end the grant first, or add `--remove-rustdesk`. The running
program's own file and folder cannot be deleted while it runs, so they are put
on Windows' delete-at-restart list and go at the next restart; the summary
lists them.

Last, with the identity it read before removing anything, the agent tells the
portal (`POST /enrollment/agent-removed`, with its device secret), and the
audit log records **Agent removed at the device** with the local account, what
happened to RustDesk and how many items were left. If the portal cannot be
reached the removal still happens and the summary says the portal was not
told. The report changes nothing in the computer's record: archive or forget
the computer in the console when you no longer need it (re-installing needs a
new enrolment link).

**The device page and the device list say so (0.244).** From 0.244 the device
page shows an **Agent removed** notice under its header: when the report
arrived, the local account that ran the command (as the computer reported it)
and whether RustDesk was kept. With `computers:remove` (archive devices) it
offers **Archive device…**, which asks first and is the same archive as
*More → Archive device* (it leaves the list, nobody can connect, its history
is kept); with `computers:add` it links to **Reinstall the agent**, the
enrolment link made for this computer. The device list marks the row
**Agent removed** under its name. Both read the audit row the report wrote,
so neither can say "removed" without it. A later re-enrolment clears the
notice: the removal deleted the device secret at the computer, so every way
back binds a new one (the reinstall link or another claim token, a deployment
key, or accepting the new device secret the reinstalled agent offers), and a
removal reported before the current secret was bound is not shown. Archiving
or restoring the computer is not a re-enrolment and leaves it in place; the
audit row itself always stays.
The command has run in GitHub's Windows lab job against a stand-in install,
and **has not yet run on a real Windows computer**.

**Removing it from the console (0.250): Remove agent.** On a Windows device's
page, the **Agent** card offers **Remove agent** to someone with
`computers:remove` (archive devices) for it who may request higher-risk
actions there; nobody else sees it. It is the approved action
`windows.agent.remove@1`: you choose whether RustDesk is kept or removed and
give a reason, confirm the consequences, confirm it is you when *Settings →
Confirm it is you* asks for `agent.remove` (off by default), and **two
approvers** sign it on the approval signer, whose page leads with a destructive
warning. It is never signed in direct mode: a customer in direct mode is told
so and nothing is requested. At its next check-in the signed agent removes
exactly what the command removes, with the same RustDesk rule, **as SYSTEM from
the action runner**. That is a separate entry from the command, which still
refuses SYSTEM: the console path accepts only SYSTEM carrying a verified plan's
job, and the command accepts only an administrator at the computer (§251).

The removal deletes the journal and the heartbeat that would carry a result,
so the agent first reports that it is **starting**, with what it will remove,
and waits for the portal to acknowledge it (no acknowledgement in 20 minutes:
nothing is removed). Then its last report (`POST /enrollment/agent-removed`)
names the job, and the card shows **Agent removed** (or *Removed in part*)
with what happened to RustDesk. If that report doesn't arrive within 30 minutes
of the start, the card and the job say **outcome unknown — the agent went
silent after starting removal**, never removed: check the device and reconcile
it. The device's record, history and device secret stay until it is archived.
The console path has run only against a simulated Windows
([Approved actions](approved-actions.md#removing-the-agent-from-the-console-0250));
it **has not run on a real Windows computer**.

**Rotating a device secret (0.201).** On the device page, *Rotate device
secret* asks the agent (Windows standard or signed, Linux, macOS) to replace
its device secret at its next heartbeat, without re-enrolling: it makes the
new secret itself, the server records only its SHA-256, and the old one stops
working once the agent proves it holds the new one. It needs an agent from
0.201 or later (the page says when the agent cannot), and anyone who may edit
the computer can ask or withdraw it. Approved patch policies, automation
schedules and restart windows skip the computer afterwards until they are
approved again, because they name it by its secret's digest.
[rustdesk-security.md](rustdesk-security.md#the-agents) has the detail.

**Verified Linux and macOS installs (0.204).** The one-line
`curl … | sudo bash` runs, as root, whatever this portal's address serves: it
trusts the portal's TLS. When the server's signed release includes the Linux
and macOS installers (any `sudo rem0te-signed-publish` from 0.204 on), Add
device and Deploy agents show a **verified command** instead:

```sh
curl -fsSLo rem0te-install-verified.sh 'https://<portal>/api/v1/public/install/posix/bootstrap.sh' \
  && echo '<bootstrap sha256>  rem0te-install-verified.sh' | sha256sum -c - \
  && sudo sh rem0te-install-verified.sh --portal 'https://<portal>' --root-sha256 <root sha256> \
     --relay-host '<relay>' --relay-key '<key>' --token '<token>'
```

(`shasum -a 256 -c -` on a Mac.) The bootstrap is signed; the command refuses
any other bytes. It then checks the signed release from the root of trust
whose SHA-256 you pinned — the same root the Windows signed agent embeds —
through timestamp, snapshot and targets, downloads `linux/install.sh` or
`macos/install.sh`, refuses it unless it is exactly the signed file, and only
then runs it. The relay, its key and the enrolment token are arguments, never
part of the signed file, which is the same for every server. It also remembers
the versions it verified (`/var/lib/rem0te/install-trust.state`,
`/Library/Rem0te/install-trust.state`) and refuses older ones next time.

The two pinned values change only when the root of trust or the bootstrap
does. The page that shows them arrives over the same connection the command
guards against, so **compare them once with `sudo rem0te-signed-status` on
the server** (it prints `root pin` and `bootstrap` under *Linux/macOS*) and
keep them. On a **signed only** server (Administration → Update signing)
the console offers only the verified command; otherwise it also shows the
one-liner, labelled *unverified*.

**On a Mac (0.229).** macOS's own `/usr/bin/openssl` is LibreSSL 3.3, which
cannot verify Ed25519. The bootstrap uses Homebrew's `openssl@3` when it is
there (or `--openssl PATH`); otherwise it now uses its own Ed25519 verifier,
written in JavaScript inside the bootstrap (so the bootstrap's pinned SHA-256
covers it) and run by macOS's `/usr/bin/osascript`, with LibreSSL computing
only the SHA-512. **macOS 11 or later** is needed (the verifier uses
JavaScript's BigInt). Like openssl, it must first accept an RFC 8032
signature and refuse a damaged one and one over another message; if it
cannot, or `osascript` is missing or fails, the bootstrap stops before
installing anything, exactly as before, and `brew install openssl@3` is the
way forward. The output's `verifier:` line says which was used. **Honest
caveat:** the JavaScript is proved against OpenSSL on Linux in CI (under
Node; once by hand under JavaScriptCore, by way of Bun), and the whole
install path has run with Node standing in for `osascript`; real `osascript`
on a real Mac has not run it yet.
`--verify-only` checks and runs nothing; `--uninstall` checks and then runs
the signed installer's uninstall. It has not yet run on a real Linux or macOS
endpoint; see `docs/security-invariants.md` §197.

**Verified Windows installs (0.209).** The Windows command (`irm … | iex`)
and the `.exe` and `.msi` downloads come from this portal: the short script
checks the signed agent's SHA-256, but the portal supplies both, so they
trust the portal's address and TLS. When the server's signed release
includes the Windows bootstrap (any `sudo rem0te-signed-publish` from 0.209
on), Add device and Deploy agents show a **verified command** for Windows, one
line for an elevated PowerShell (Windows PowerShell 5.1 or PowerShell 7):

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12; $b = (New-Object Net.WebClient).DownloadData('https://<portal>/api/v1/public/install/windows/bootstrap.ps1'); $h = -join ([Security.Cryptography.SHA256]::Create().ComputeHash($b) | ForEach-Object { $_.ToString('x2') }); if ($h -ne '<bootstrap sha256>') { Write-Host ('Refused: …') -ForegroundColor Red; $global:LASTEXITCODE = 1 } else { & ([scriptblock]::Create([Text.Encoding]::UTF8.GetString($b))) -Portal 'https://<portal>' -RootSha256 '<root sha256>' -Token '<token>' -RelayHost '<relay>' -RelayKey '<key>' }
```

It downloads the bootstrap into memory, refuses it unless its SHA-256 is the
pinned one, and runs those same bytes; nothing is written to disk between the
check and the run, and the execution policy is not changed. The bootstrap
(`rem0te-install-verified.ps1`, signed as `windows/bootstrap.ps1`) first
checks its own Ed25519 verifier against RFC 8032 test vectors — Windows
PowerShell 5.1 has no Ed25519, so it carries a small one written in
PowerShell — then checks the signed release from the root of trust whose
SHA-256 you pinned (the same root the Linux and macOS command pins and the
signed agent embeds), through timestamp, snapshot and targets, downloads
`windows/rem0te-agent.exe`, refuses it unless its length and SHA-256 are the
signed ones, writes it into a new folder only SYSTEM and Administrators can
write, and only then runs `rem0te-agent.exe install --portal <host> --token
<token> --relay-host <relay> --relay-key <key>`. From there the agent verifies everything else against its embedded
root, as before. It remembers the versions it verified in
`HKLM\SOFTWARE\Rem0te\InstallTrust` and refuses older ones next time. Any
failure prints *refused* and installs nothing; there is no fallback to an
unverified download.

The two pinned values are printed under *Windows* by `sudo
rem0te-signed-status` (the root pin is the same as under *Linux/macOS*):
compare them once and keep them, as for Linux and macOS. On a **signed only**
server the console offers only the verified command for Windows — not the
`irm … | iex` line, the `.exe` or the `.msi`, each of which trusts this
portal's TLS; otherwise those are still shown, labelled *unverified*. Saved
as a file, the bootstrap also runs from Group Policy, Intune or an RMM
(`powershell -NoProfile -ExecutionPolicy Bypass -File
rem0te-install-verified.ps1 -Portal … -RootSha256 … -Token … -RelayHost …
-RelayKey …`; its exit code is the result), and `-VerifyOnly` checks a
release and runs nothing.

**The relay is in the command (0.217, `sec.windows-install-relay-pin`).** As
in the Linux and macOS command, the relay host and key are arguments: the
bootstrap checks them (a host name with no port, scheme or path; the key as
*Settings → General → RustDesk* holds it) and passes them to the agent as
`--relay-host`/`--relay-key`. The agent pins those in
`C:\ProgramData\Rem0te\agent-pin.json` (with `"source": "command"`) and
writes them for the signed install script; from `windows-params.json` it
then uses only the RustDesk version, which it already refuses unless the
release signed that build. If the portal's relay differs, the install still
uses the command's, and says so: the bootstrap prints a warning,
`rem0te-agent.exe status` shows `relayChangeRequested: true`, and the
agent's last result (the device page's *Agent* card, *Last update result*) includes `relay pin kept:
the portal's relay host or key differs from it`. Nothing the portal drives changes the
pin: the heartbeat's `update` keeps it and reports a differing portal relay
the same way, and an install on a computer that already has a pin keeps that
pin, whatever its command says. After a deliberate relay move, an
administrator at the computer runs `rem0te-agent.exe repin --relay-host …
--relay-key …` in an elevated console (0.219, never as SYSTEM; see
[update-signing.md](update-signing.md), *Moving a computer to another relay*). The command passes the relay only when the
published bootstrap takes it (a release published with 0.217 or later); a
server still publishing an older release shows the command without it, and
the agent takes the relay from the portal as before. The agent half reaches a
computer only with a signed agent built from 0.217 or later, so run `sudo
rem0te-signed-publish` after upgrading. `rem0te-agent.exe install` from
Group Policy or Intune takes the same two flags; without them it behaves as
before. It has not yet run on a real
Windows endpoint: CI runs it under PowerShell 7 on Linux, and the Windows lab
under Windows PowerShell 5.1; see `docs/security-invariants.md` §204 and §212.

**The RustDesk version is signed too (0.212).** Each publish signs the
RustDesk version it pins for Windows (Settings → Updates, else the latest)
and the SHA-256 GitHub publishes for each Linux `.deb` and macOS `.dmg` of
that version, as `posix/rustdesk.txt`. The verified install reads the version
and digest from that signed file and never from the portal, so a portal (or
whoever serves its address) cannot make a computer install an older RustDesk.
`sudo rem0te-signed-status` shows the signed version under *Linux/macOS*. To
change it, pin another version and run `sudo rem0te-signed-publish
--republish`. **A release published before 0.212 has no such file**: the
0.212 bootstrap stops before installing and says to republish, rather than
fall back to the portal. (The bootstrap of a 0.204–0.211 release, which is
what such a server still serves and pins, keeps reading the version from the
portal as before.) If RustDesk published no package for an architecture,
that line is empty and verified installs on it are refused; a package
published without a digest refuses the whole publish. See §207.

**The public download page and the public API (0.212).** The verified command
is also on the public `/download` page (without a token: the computer appears under Unassigned Devices until
someone assigns it, as with the one-liner there) and in the public API's enrolment answer,
`install.verifiedCommand` ([PUBLIC-API.md](PUBLIC-API.md)). In *signed only*
the download page shows only the verified command, and the API's
`install.command` is the verified command.

> **Installs from before v0.8.2 need to be re-run.** They wrote the RustDesk
> service config to a path the service never reads, so the service ran on
> defaults pointing at the public `rustdesk.com` rendezvous while every check
> passed. Those machines were reachable by strangers on public infrastructure.
> Re-running the installer is the fix; rotate any credential that predates it.

---

## Inventory state, retirement and billing exclusions (0.279)

Every device has an **inventory state**, derived by the server from its
record and never stored (`common/inventory-state.ts`, §286):

| State | Meaning |
|---|---|
| **Active** | Reachable now (its agent checking in, or RustDesk reaching it with the agent briefly silent), and it reported within the stale threshold. |
| **Offline** | Not reachable now, but it reported within the stale threshold. |
| **Stale** | No report from its agent for longer than the stale threshold (a device that never reported counts from when it was added). |
| **Retired** | Archived. Its record and history are kept; it is listed under *Archived* with its reason and date. |
| **Pending enrolment** | Waiting for enrolment or for a customer. |

**Offline is not stale.** Offline is about right now: a device drops to
offline when it misses the 30-minute heartbeat window. Stale is about days:
the threshold is *Settings → Monitoring & API → Inventory state*, 14 days by
default, a whole number of days from 1 to 3650 (so it can never be shorter
than the heartbeat window). A laptop shut for a weekend stays Offline; a
machine abandoned for three weeks becomes Stale, even if RustDesk still
reaches it. Only a Platform Admin can change the threshold, and the change is
audited (`INVENTORY_STATE_SETTING_CHANGED`).

**Retirement.** *More → Archive device…* asks why the device is leaving:
**Archived** (the default), **Decommissioned**, **Replaced by another device**
or **Agent removed**. (The *Agent removed* notice's own **Archive device…**
asks without a choice and records *Archived*; choose *Agent removed* from
*More → Archive device…*.) The reason and the date are stored with the device and in
the `ENDPOINT_ARCHIVED` audit row; **Restore** clears both. Devices archived
before 0.279 were given the reason *Archived* and the time of their
`ENDPOINT_ARCHIVED` audit row; one with no such row shows its time as not
recorded. An agent that reports its own removal still changes nothing in the
record (§236): it is retired only when someone archives it.

**Billing exclusion.** The device page's **Billing** row is a note for
whoever counts billable devices: **Lab or test device**, **Spare**,
**Customer owned, not managed** or **Other**, with an optional one-line note of
up to 200 characters. The note is stored redacted: anything that looks like a
password, key, token, e-mail or network address, RustDesk ID or user profile
path is removed. Changing it needs `computers:edit` on that device and is
audited (`ENDPOINT_BILLING_EXCLUSION_CHANGED`, with the before and after
values and whether the note changed, never the note). It **never deletes
anything and never changes management**: monitoring, patching, access and the
inventory state are exactly as before. Rem0te does not decide what is billed,
price anything or produce an invoice; that is ClientSt0r's.

**In the device list**, *More filters* chooses by **Inventory state** and by
**Billing exclusion** (any, none or one reason), and the **Inventory** column
(off by default; *Columns*) shows the state, a retired device's reason and any
exclusion. Choosing *Retired* looks in the archive. Saved views can keep both
filters; rule groups cannot (a group decides policies, patching and actions,
and these are billing facts). The CSV export carries all three. Everything is
scoped exactly as the device list is: a customer never sees another
customer's devices in any state.

In 0.279 these facts are console-only. They are **not** in the public API's
computer view (`/pub/v1/computers`) and are not sent to ClientSt0r over
ticket-rmm-v1 or Agit8or Connect; the reconciliation fields for ClientSt0r are
proposed separately.

## Re-enrolment and duplicates (0.283)

**Re-enrolling the same device keeps it.** Running the installer again with
an enrollment link made *for that device* (its page, *More → Reinstall
manually (download link)…*) re-enrols it: it keeps its id, its history, its notes and its customer, whatever device
secret, RustDesk ID or management ID the fresh install brings. Its change
history (the Monitoring tab and the Overview's recent activity) records
**Agent reenrolled**, with a new or the same device secret and, when it now
goes by another RustDesk ID or management ID, "under a new device name". No
secret, hash or ID is written into that history.

**A re-imaged machine enrolled with a new link is a second device**, as it
always was: Rem0te cannot know it is the same machine. From 0.283 it
**suggests** it instead of leaving both counted. Every few minutes (a step of
the monitoring sweep, at most every 15 minutes) it looks, **inside each
customer only**, for two devices that are not retired and report the same
serial number, read the way the warranty lookup reads it (trimmed, any case;
firmware placeholders such as *To be filled by O.E.M.*, *Default string*,
*System Serial Number*, *0000000* or *123456789* never match). A serial shared
by more than four devices of one customer is treated as a placeholder and not
suggested. The same serial in another customer is never compared, and the
database refuses a suggestion whose two devices are not in one customer.
(The RustDesk ID and the management ID are unique per device, so they cannot
repeat.)

**From 0.291 two more identifiers count**, both read *on the device itself*
by the security baseline (0.282, never from Microsoft Graph or Intune): the
**Entra device ID** and the **MDM enrolment ID**. Two devices of one customer
reporting the same one are suggested the same way, inside that customer only.
The all-zero ID and anything that is not an ID never match. When the same two
devices match in several ways (say the serial and the Entra device ID) you see
**one** suggestion, named by the strongest match (Entra device ID, then MDM
enrolment ID, then serial number), and a pair you marked *Not a duplicate* is
not suggested again in another way. Confirming re-checks the match it was
suggested on.

A suggestion **changes nothing by itself**: it never merges, moves, retires
or deletes a device. You decide:

- **Devices → Possible duplicates** lists them (only pairs whose two devices
  you can see), with *Open*, *Dismissed*, *Confirmed* and *No longer matching*.
  A Platform Admin can **Run a scan** there instead of waiting.
- The device page shows **Possible duplicate of …** with the other device,
  both enrolment dates and when each was last seen.
- **Retire older as replaced…** (needs *Remove devices*): after you confirm,
  the **older** device (the one enrolled first) is archived with the reason
  **Replaced by another device** and linked to the newer one. Its history
  stays with it; nothing is copied into the newer device and nothing is
  deleted. Both devices' change history records it, and the audit log has
  `ENDPOINT_ARCHIVED` (reason replaced) and `DEVICE_DUPLICATE_CONFIRMED`,
  written in the same transaction as the change. The retired device says
  **Replaced by …**; the newer one says **Replaces …**.
- **Not a duplicate** (needs *Edit devices*): the pair is dismissed for good
  and never suggested again (`DEVICE_DUPLICATE_DISMISSED` in the audit log).

**Counting.** A replaced device is retired, so its inventory state is
*Retired* with the reason *Replaced*: it is not counted as active, offline or
stale, and it stays listed under *Archived*. If the two devices stop matching
before anyone decides (one archived, moved, or reporting another serial), the
suggestion becomes *No longer matching*, and returns if they match again;
confirming one that no longer matches is refused and changes nothing.
**Restore** on a replaced device brings it back and removes its link. From
0.291 it also **reopens** the confirmed suggestion: the pair is back under
*Open*, marked *Reopened* with who restored it and when, for a person to
decide again. Nothing is merged, moved or retired by that: the newer device is
untouched, and the audit log keeps the earlier `DEVICE_DUPLICATE_CONFIRMED`
row and adds `DEVICE_DUPLICATE_REOPENED`, written in the same transaction as
the restore.

These facts are console-only in 0.283: the public API's computer view does
not carry the link, and nothing about lineage or suggestions is sent to
ClientSt0r.

## Inventory snapshots (0.285)

**A snapshot is a record of every device of one business at one moment**:
active, offline, stale, retired and waiting ones, each with its state, device
class, platform, agent, last check-in, retirement reason and exclusion. Rem0te
takes one for every business with a device **once a day, just after midnight
UTC** (a step of the monitoring sweep), and you can take one at any time in
**Reports → Inventory counts** (*Take a snapshot now*; recorded in the audit
log). A snapshot **never changes**: the database refuses edits and deletes, so
a count can be checked months later against the same devices. They are kept
for **400 days** (the owner's retention decision of 2026-12-08), and each
business's newest is kept longer.

**What you see.** *Reports → Inventory counts* lists the business's snapshots,
newest first, with how many devices were active, offline, stale and retired,
and what changed since the previous one (*added*, *left the business*,
*retired*, *changed state*). A snapshot's detail has the counts by state,
device class (from the device's own classification) and platform, split by
exclusion; its **digest** (a sha256 fingerprint of the device list); **Verify**,
which re-computes the digest and the counts from the stored devices and says
whether they match; and **Export devices (CSV)** (recorded in the audit log;
no device names or hostnames, only ids). The page needs *View devices* over
**every** device of the business: a Business Owner, the MSP, or a technician
assigned to the whole business. Someone who sees only some of its devices is
told so.

**How devices are counted.** The state is the device list's own
(*Inventory state* above): offline is "not reachable now", stale is "no report
for the stale threshold", and they are never mixed. A re-enrolled device keeps
its id, so it is one entry. A re-imaged machine that someone confirmed as a
duplicate is a retired entry, reason *Replaced*, naming its replacement: one
machine, counted once. A retired device stays in every later snapshot with its
reason and date. A lab or spare device is listed with its exclusion; what that
means for billing is decided outside Rem0te (ClientSt0r), never here.

**Reading them from another system.** The public API serves the same
snapshots read only (`GET /pub/v1/inventory/snapshots`, scope
`computers:read`, the key's own business only), with each device's facts in
the field names proposed to ClientSt0r (P24), and the device list itself can
now be paged by id with `cursor` and `updated_since` for an incremental sync.
See [Public API](PUBLIC-API.md) for the fields and how to re-compute a digest.
Nothing is signed for or sent to ClientSt0r yet: that waits for ClientSt0r to
agree the proposal.

## Quick Connect — the unattended customer

Public, no account, nothing installed. Send them to:

```
https://<your-host>/quick
```

They download and run a client whose configuration travels in its filename,
then read you the 9-digit ID it shows. You connect from **Rem0te → Quick
Connect**.

Nothing on that page exposes the console, customer names, user identities, or
any enrolled device. It answers two questions: is Quick Connect on, and give
me the client.

Platform Admins turn it on per-platform and per-OS under **Settings**. Windows
gets the real binary; macOS and Linux get a launcher script, because the
config-in-filename trick is specific to the Windows executable and repackaging
a signed `.app` would break its signature.

---

## Configuring a client by hand

All the automated paths above end in the same place, and you can do it directly:

```bat
"C:\Program Files\RustDesk\rustdesk.exe" --config host=<your-host>,key=<public-key>,api=,relay=<your-host>,
```

Two things RustDesk does not tell you when they are wrong:

- **Run it from an elevated prompt, against an installed RustDesk.** Otherwise
  it prints "Installation and administrative privileges required!" — where you
  will not see it — and changes nothing.
- **Plain text, not base64.** RustDesk only parses a string containing
  `host=` (or a reversed-base64 licence). Rem0te sent plain base64 until 0.19.7
  and every one of those `--config` calls was silently ignored.

Or set it in the UI: RustDesk → **Settings → Network → ID/Relay Server**.
ID Server and Relay Server both take the host; Key takes the public key.

### Where the values live

| Value | Source of truth |
|---|---|
| Host | Rem0te **Settings → RustDesk → Relay Host** |
| Public key | `/var/lib/rustdesk-server/id_ed25519.pub` |

**These must match.** Rem0te's stored key is what every generated installer and
download embeds; hbbs and hbbr are started with `-k _`, which reads
`id_ed25519.pub` and rejects any client presenting a different key with
`LICENSE_MISMATCH`. Regenerating the server keypair invalidates every client
configured before that moment.

---

## Client versions

The client version served by every download is the latest RustDesk release,
resolved from GitHub once an hour and cached on disk so a support call does not
depend on GitHub being reachable at that moment.

Devices report their installed version on each heartbeat, and
**Updates → RustDesk Clients** shows current versus latest per machine and
stages upgrades. Only installers from v0.8.2 onward report a version; older
ones show as *Unknown* rather than *Outdated*, and will not apply a staged
upgrade — re-run the installer on those. See [updates.md](updates.md).

---

## See also

- [connecting.md](connecting.md) — what happens after you click Connect
- [inventory.md](inventory.md) — what the managed agent collects, and the
  event-log viewer
- [updates.md](updates.md) — keeping clients and the server current
- [troubleshooting.md](troubleshooting.md)
