# Agent trust: enrolment, identity, revocation, updates, and a compromised server

This page is for evaluators. For each component Rem0te puts on a computer it
answers five questions. How does the computer join? What proves it is that
computer? What happens when it is removed? How does it check its updates?
What could a compromised server make it do?

**In short.** The signed agents check every update and every action against
keys that are not on the portal. The Windows agent and the Linux and macOS
management workers do this. Updates are checked against a TUF repository
signed on the release host. Actions are checked against Ed25519 plans from the
approval signer. A compromised portal therefore cannot install code of its own
or run an action nobody approved. It **can**:

- use the background terminal and file transfer on signed Windows agents;
- hand out the Legacy RustDesk passwords it holds;
- serve its own scripts to anyone who installs from it without a pinned
  root.

No binary carries an operating-system code signature (Authenticode or Apple
notarization). The integrity of a download comes from TUF signatures and
SHA-256 pins, and is separate from that question.

| | |
|---|---|
| Reviewed revision | [`0c0c9af5`](https://github.com/agit8or1/rem0te/tree/0c0c9af58e09d4badd20d9d0283ae54d44eab15b) (0.317.2, **unreleased**). Production runs v0.233.8. A production server's trust mode was not observed, so it is unknown |
| Method | Source review. The signed chain has automated fixture tests only. The project's own record says it has not run end to end on real Windows ([update-signing.md](update-signing.md)) |
| Review date / owner | 2026-12-29 UTC; repository owner |
| Retest when | Any change to `tools/windows-installer/`, `tools/posix-installer/`, `tools/windows-bootstrap/`, `apps/api/src/enrollment/`, `apps/api/src/public/`, `deploy/release/` |

`go/` below means
`https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/tools/windows-installer/`.

## Three kinds of signature

| Kind | In use? | What it proves | What it does not prove |
|---|---|---|---|
| **OS code signing**: Windows Authenticode, Apple Developer ID and notarization | **No.** It needs a certificate the owner has not obtained | — | — |
| **Package checksums**: SHA-256 | Yes. The RustDesk client is checked against the SHA-256 that RustDesk's GitHub release publishes, before it is signed into a release. Installers pin the agent's and workers' digests. GitHub releases carry `SHA256SUMS` | The bytes match the digest you were given | Who made the bytes. A digest is only as trustworthy as where you got it |
| **TUF signatures**: the update repository | Yes. The roles are signed on the release host. In the single-host mode that host is the portal's, under a separate user, and the root keys should be exported off it right after setup ([update-signing.md](update-signing.md#the-trade-off-stated-plainly)) | The file is one the release keys published, not rolled back, and not frozen past its expiry | How it was built. The build runs on the release host, not in CI |
| **Build attestations**: Sigstore through GitHub | For the GitHub release's SBOM and source archive, and for the source snapshot on each push to `main`. See [release-verification.md](release-verification.md) | Which workflow run, on which commit, produced the file | Anything about the signed agent binaries, which CI does not build |

## Per component

| Component | Enrolment and identity | Key custody on the computer | Updates verified by | Revocation and disconnect |
|---|---|---|---|---|
| **Windows signed agent** (`rem0te-agent.exe`) | A 24-hour, single-use claim token, or a deployment key with use and expiry limits. The server stores only their SHA-256. The agent makes a random 32-byte device secret; the server stores its SHA-256 and compares it in constant time. A RustDesk ID alone is never trusted ([enrollment.service.ts L852-L895](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/enrollment/enrollment.service.ts#L852-L895)) | `C:\ProgramData\Rem0te`, ACL limited to SYSTEM and Administrators; not DPAPI-protected | go-tuf from the root built into the binary. A local root is used only if it chains forward. Rollback and freeze protection. Fails closed. HTTPS mirror only ([trust/client.go](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/tools/windows-installer/internal/trust/client.go#L62-L130)) | Archiving refuses actions, MSA and the terminal, but does not retire the secret. Removing the agent (an approved action) retires it ([removal-retire.ts](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/enrollment/removal-retire.ts)). Rotating the secret retires the old one. Server unreachable: nothing new runs, because each action and update needs a fresh TUF refresh |
| **Windows tray** (`rem0te-tray.exe`) | None of its own: no secret | — | A signed target. The SYSTEM host starts it only if its SHA-256 matches what the signed install recorded | With the agent |
| **`install.ps1` / `bootstrap.ps1`** | Carries the claim token | — | `install.ps1` is a signed target. `bootstrap.ps1` runs its own TUF walk from a pinned root SHA-256 | — |
| **Linux and macOS verified install** (`bootstrap.sh`, `install.sh`) | As for Windows. The secret is in `/etc/rem0te-agent.secret` or `/Library/Rem0te/agent.secret`, mode 600, and refused otherwise | File permissions | `bootstrap.sh` runs a full TUF walk from a pinned root, with anti-rollback state | — |
| **Linux and macOS sh agent** | Device secret, as above | File permissions | Re-running the installer | Read-only: the server cannot use it to run code |
| **Linux and macOS management workers** | The device secret | As above | TUF from a root built in at link time. A build without one runs nothing ([cmd/rem0te-linux-worker](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/tools/windows-installer/cmd/rem0te-linux-worker/main.go)). Self-updates only from TUF, honours the signed pause, and keeps the previous copy | As for Windows. The macOS catalog is empty, so every plan is refused |
| **Standard (legacy) Windows agent** | Device secret | `heartbeat.dat` (ACL) | None: it trusts the portal over TLS | Read-only since 0.202. A compromised portal can still serve it a reinstall. Move these computers to the signed agent |
| **RustDesk client** (installed by Rem0te) | Its RustDesk ID. Identity on the server comes from the device secret, not this ID | The permanent password, for Legacy computers | Signed target on Windows. The version and digests are signed in `posix/rustdesk.txt` for Linux and macOS | See [remote-access-trust.md](remote-access-trust.md) |
| **Launcher** (Tauri, the technician's computer) | Not an agent. Single-use launcher tokens, re-authorized on redemption | — | Not distributed as a binary by this repository. CI builds and tests it | — |

Plans: a signed agent runs an action only if all of these hold
([action.go](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/tools/windows-installer/internal/action/action.go#L500-L620)):

- the plan carries approval-signer signatures, under keys that came through TUF;
- it names this computer's RustDesk ID and device-secret hash;
- it names this agent's build;
- it is within a window of at most 24 hours, by the computer's own clock;
- it is not in the replay journal;
- a revocation statement at least as new as the plan has been seen ([revocation.go](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/tools/windows-installer/internal/action/revocation.go#L24-L38)).

**Old agents.** Signed agents are not refused for being old. Features that
need a newer agent check its version and refuse. Auto-update is on by
default, but the portal triggers it, so it can be withheld.

## If the server is compromised

This section is about a compromised portal **application**: its code, its
database or its web sessions. That application cannot read the release keys
(§56). **Root on a single-host release host can sign releases.** With the
root keys exported off the host, such an attacker cannot rewrite the root of
trust. With the root keys left on the host, recovery means reinstalling
every agent ([update-signing.md](update-signing.md#the-trade-off-stated-plainly)).


| Could | Could not |
|---|---|
| Use the background terminal or file transfer, as SYSTEM, on signed Windows agents (0.77+) | Install an update that the release keys did not sign, or roll the update metadata back |
| Hand out the Legacy permanent passwords it holds, which it can decrypt | Run a catalog action that the approval signer did not sign for that computer, outside its window, or after a revocation it has seen |
| Withhold updates, and freeze them until the metadata expires | Re-target a plan to another computer |
| Serve tampered installers to anyone installing without a pinned root, and send commands to standard (legacy) agents | Make a signed agent trust a new root that does not chain from the old one |
| Request actions in the signer's direct mode, for businesses whose signer operator chose it | |

**Containment and recovery** (detail: [incident-recovery.md](incident-recovery.md)):

1. Pause the approval signer.
2. Publish a signed pause for actions and updates. This step needs the
   release host, not the portal.
3. Stop hbbs and hbbr.
4. Rotate the secrets [incident-recovery.md](incident-recovery.md) lists,
   then the RustDesk passwords.

The terminal and file transfer have **no device-side signed stop yet**. The
portal's `remote` pause is their only stop, and a compromised portal controls
it. While the portal cannot be trusted, take it offline or block the agents'
access to it. Roadmap: `agent.signed-pause-remote`. Losing two of the three
root keys means reinstalling every agent
([update-signing.md](update-signing.md)).
