# Install detection

*Administration → AI → Install detection* (0.172). **Off until a Platform
Admin switches it on.**

Install detection points out installers, package managers, Windows servicing
and remote-access tools in what devices already report. It is meant for
"something was installed on this machine and nobody said so" and "is there a
second remote-access tool here".

## What it is, and what it is not

- **A fixed list of signatures, not a model.** No AI provider is asked, with
  or without one configured under *AI*. The list is in the server's code and
  has a version (shown on the card); it changes only with a release.
- **Nothing new is collected.** It reads three things the server already
  holds for each device: the newest process snapshot (the Processes tab), the
  installed-software list from the inventory, and the last 30 days of
  software changes (the device's History).
- **Nothing is done.** Nothing is run, removed, blocked or changed on a
  device, and no policy changes. Each finding is a suggestion for a person
  to look at.

## The signatures (version 1)

| Kind | Signatures |
|---|---|
| Installer | Windows Installer (msiexec), Ninite |
| Package manager | Windows Package Manager (winget), Chocolatey |
| Windows servicing | Windows Modules Installer, feature update setup, DISM |
| Remote-access tool | AnyDesk, TeamViewer, ScreenConnect, Splashtop, LogMeIn, UltraVNC, TightVNC |

A process matches by its exact name, with or without `.exe`: Windows reports
a running process without its extension (`msiexec`,
`ScreenConnect.ClientService`), and that is what the Processes tab stores.
(0.172 compared only the image file name, `msiexec.exe`, so it never matched
a real process list; fixed in 0.181.) A program matches when its name is the
signature's or starts with it followed by a space. A change in the last 30
days is reported as *newly installed*; otherwise a program in the list is
*in the installed-software list*. A process seen in a snapshot older than a
day is marked *Older*.

## Switching it on

A Platform Admin switches it on under *Administration → AI*. Switching on
asks you to confirm it is you when *Settings → Confirm it is you* says so for
*Install detection* (`ai.installdetect`, off by default); switching off never
asks. Both are recorded in the audit log (`INSTALL_DETECT_CHANGED`). The
setting cannot be deleted, only switched off.

Once on, a device's *Software* tab shows **Install activity (suggestions)**
to anyone who can view that device: each match, where it was seen and when,
and what you might check. While it is off, the card is not drawn and the
server reads nothing.

## Limits

- Nothing found is not proof that nothing was installed: a tool not on the
  list, or one that ran between snapshots, is not seen.
- A Windows lab job (0.181, `agent-lab-windows (install detection)` in
  [lab testing](lab-testing.md)) takes a real process list and software list
  on GitHub's Windows Server runner, as the agent does, and runs this
  matcher over them, with real Windows Installer and servicing processes and
  stand-ins for remote-access tools. **No run of it has been recorded yet**,
  and it does not install the real remote-access products, so whether each
  one reports the names in the list is not yet checked. **No install
  observation has been made from a customer's device.**
- The security rules are §162 in `scripts/check-security-invariants.mjs`.
