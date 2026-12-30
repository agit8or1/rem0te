# Session recording

Since 0.262 the signed Windows agent can record a computer's screen while
someone is connected with RustDesk, as evidence of what was done in a remote
session. It is **off by default**.

**Readiness:** the pipeline (chunking, hashing, signing, upload, the server's
verification, storage, retention, playback and audit rows) is built and tested
in CI on Linux with a simulated agent. The Windows screen capture and notice
window are compiled for Windows and have **not run on a real Windows
computer**; their lab job (`lab-windows.yml`, `session-recording`) is written
and has not run. Nothing here is production-ready until it has.

## What a recording is

Timed **JPEG still frames**, captured 1 to 5 times a second (1 by default),
unchanged frames skipped and at least one every ten seconds: **not video, no
audio**, no codec. The browser player shows frames at their capture times.
H.264 through Media Foundation is a later item (`rec.h264-media-foundation`),
not built. Segments hold at most 30 seconds or 4 MiB:

```
segment = "R0SEG1\n" · ( offsetMs (uint32, big-endian, ms from the recording's start)
                        · length (uint32, big-endian) · JPEG bytes )+
```

A frame is at most 900 KiB (the tray scales the screen to at most 1,600
pixels wide and lowers its JPEG quality until it fits). A recording ends
after 8 hours at most.

## When it records

| Setting | Records |
|---|---|
| **Off** (the default) | Nothing. |
| **All sessions** | Every incoming RustDesk session to a signed Windows computer of the customer. |
| **Unattended sessions only** | Every incoming session **except** one started from a support request the person at the computer opened. A session Rem0te did not launch, or one it cannot attribute to a single launch, **is** recorded. |

The setting is per customer, with an MSP default for customers that have not
chosen. Retention is **90 days by default**, 7 to 400 days per customer; a
recording keeps the retention it was made under, so shortening it later does
not shorten existing recordings. Turning recording off, or removing a customer
or computer, **deletes nothing already recorded**: each recording is kept until
its own retention ends (see *Owner decisions*).

A customer's setting is changed by its Business Owner or the MSP (a Platform
Admin); the MSP's default by a Platform Admin. Every change is audited
(`SESSION_RECORDING_SETTING_CHANGED`, before and after). No step-up prompt is
asked (the owner's rule: step-up prompts are off by default). Until server
storage (below) is configured the setting cannot be turned on, and the card
says why.

## How the computer knows a session started and ended

The audit at the start of this work (0.262) found:

- **The portal cannot record.** RustDesk is end-to-end encrypted; the relay
  sees only ciphertext. The technician's own client could record, but that is
  under the technician's control and weak evidence, so it is not used.
  RustDesk is not modified (AGPL; the owner's licence policy).
- **Incoming sessions are counted on the computer.** RustDesk starts one
  `rustdesk.exe --cm` connection-manager process per incoming session. The
  heartbeat (`public/windows-script.ts`) reports that count as
  `rustdeskSessions` every ~3 minutes, and the portal uses it to confirm or
  end a launch (`sessions/session-events.service.ts`,
  `reconcileEndpointSignal`: someone is connected, never who). The signed
  agent's own Go code counts the same processes (`winActions.RemoteSessions`).
- **The screen can only be captured in the user's session**, not by the
  SYSTEM service in session 0. The tray
  (`rem0te-tray.exe`, started by the SYSTEM tray host in every signed-in
  session over ACL'd named pipes, `trayhost_windows.go`, `internal/tray`)
  already captures the screen for support requests (GDI `BitBlt`).
- **The device can already sign.** Each signed agent has an Ed25519 key
  (`internal/devsig`) it uses for action results and patch scans; the Linux
  worker's scans are verified under a key pinned on first use (0.258).
- **Retention patterns exist.** Security history is kept 400 days; the
  activity log is sealed (0.28); chat transcripts have their own sweep.

So recording runs in two places:

- the **tray host** (SYSTEM) checks the incoming-session count every 3
  seconds. When it goes from none to some and the customer's setting (in the
  tray status) is not off, it signs a **start statement**; the portal decides
  (setting, unattended or not, storage, quota) and answers with a recording
  id. When the count returns to none, the recording ends.
- the **tray in the console session** shows the notice and, only while it is
  on screen, captures frames and hands them to the host over its pipe. The
  host timestamps them (its own clock, never the tray's), seals segments,
  hashes, chains, signs and uploads them with the device secret only it holds.

Only the console session (the one RustDesk shows) is recorded. The sign-in
screen, a locked screen or the secure desktop cannot be captured; the
recording stops after 45 seconds without frames (`capture_stalled`).

## The notice

For the whole recording the person at the computer sees a small always-on-top
window with no close button:

> **This session is being recorded**
>
> *Provider* is connected to this computer and is recording the screen.
>
> Recording stops when the remote session ends. This notice stays on the
> screen for as long as recording continues.

The tray icon's tooltip also says *Recording this session*.

**Privacy fails closed.** The host keeps no frame before the tray reports the
window shown. Before every capture the tray checks it is still visible; if not,
the recording ends (`notice_lost`). If the notice cannot be shown at all
(nobody signed in, no tray, the window cannot be created), **nothing is
recorded** and the recording is marked
*Not recorded: the recording notice could not be shown* (`notice_unavailable`)
within 30 seconds. The standard (unsigned) agent records nothing.

## Integrity

Each statement is signed with the device key under its own prefix, so none
can be read as another (nor as a result or a scan):

| Statement | Prefix | Says |
|---|---|---|
| start (`rem0te-recording-start/1`) | `rem0te-device-recording-start-v1\n` | the computer's RustDesk ID and the sha256 of its device secret, a random nonce, when, how many sessions |
| segment (`rem0te-recording-segment/1`) | `rem0te-device-recording-segment-v1\n` | the recording, its position, the segment's sha256 and size, **the sha256 of the segment before it** (segment 0: the sha256 of the start statement), its frame count and span |
| end (`rem0te-recording-end/1`) | `rem0te-device-recording-end-v1\n` | how many segments, the last one's sha256, why it ended, frames kept and frames dropped |

The portal verifies the start under the key it names and pins that key on
first use (`SESSION_RECORDING_KEY_PINNED`); every segment and the end must
verify under the recording's start key. A start signed by another key than the
pinned one is kept, marked, and never complete; a Business Owner or the MSP
can *forget* the pinned key (audited) after looking into it.

A recording is **Complete** only when every segment verified, matched its body
(size, sha256, frames, span) and chained to the one before; a verified end
agrees with the count and last hash; no frame was dropped; and the key never
changed. A database
CHECK refuses *Complete* without a verified end. Anything else is
**Incomplete**, with the first reason found:

| Reason | Meaning |
|---|---|
| `notice_unavailable` | Not recorded: the notice could not be shown. |
| `notice_lost` | Stopped: the notice went away. |
| `capture_stalled` | Stopped: no frames (a locked screen or the sign-in screen). |
| `max_duration` | Stopped at 8 hours. |
| `upload_backlog` | Stopped: more than 64 MB waiting to upload; stopped rather than leave a hole. |
| `refused_by_portal` | Stopped: the server refused a segment. |
| `host_stopping` | Stopped: the agent restarted (an update, its daily restart). |
| `policy_off` | Stopped: recording was turned off during the session. |
| `gap`, `chain_broken`, `chain_conflict` | A segment is missing, does not chain, or arrived twice with different bytes. |
| `verification_failed` | A statement did not verify, or a segment did not match its statement. |
| `end_mismatch`, `dropped_frames`, `no_frames` | The end does not agree, frames were lost, or none arrived. |
| `device_key_changed` | Signed by a key other than the pinned one. |
| `size_limit` | A size limit was reached; the server refused rather than cut. |
| `no_end` | The computer went silent for 15 minutes without sending the end. |

While the portal is unreachable the computer keeps up to 64 MB of segments in
memory, retried with back-off for up to 30 minutes, never on its disk.

## Storage and retention

Segments are stored on the server's disk, **encrypted at rest** with
AES-256-GCM, one file per segment, bound by its associated data to its
recording, position and sha256 (a file moved or swapped does not decrypt).
Reading checks the sha256 again.

| Variable (`api.env`) | |
|---|---|
| `SESSION_RECORDING_DIR` | An absolute directory owned by the API's user. |
| `SESSION_RECORDING_KEY` | 64 hex characters (`openssl rand -hex 32`), different from every other secret; the API refuses to start with a weak or reused one (`config/secret-rules.ts`). **Losing it makes every recording unreadable.** |
| `SESSION_RECORDING_KEY_PREVIOUS` | Optional, from 0.302: the key or keys (comma-separated, at most four) recordings written before a change of key are still read with. Each is held to the same rule, and none may repeat the current key or another secret. |
| `SESSION_RECORDING_MAX_BYTES` | Per recording, default 2 GiB. |
| `SESSION_RECORDING_CUSTOMER_MAX_BYTES` | Per customer, default 50 GiB. A start past it is refused (`quota_full`, audited). |
| `SESSION_RECORDING_SWEEP` | `off` stops the retention sweep. **Never set it in production**: recordings would never expire and silent ones never close. Test stacks only. |

Without the first two, recording stays unavailable. A segment over 4 MiB, a
recording past its limit or a customer past its quota is **refused, never
truncated**.

Every ten minutes the sweep marks silent recordings incomplete (`no_end`) and
expires those past retention: *Expired* and `SESSION_RECORDING_EXPIRED` in one
transaction, then the files are removed (retried next sweep on failure). The
recording's facts and audit rows stay.

### Changing the key (0.302)

Each segment file written from 0.302 names its key by id (`R0ENC2`, the
first 8 bytes of a SHA-256 of the key: it identifies the key without
revealing it); files written by 0.262–0.301 (`R0ENC1`) name none. To change
the key:

1. Set a new key as `SESSION_RECORDING_KEY`, move the old one to
   `SESSION_RECORDING_KEY_PREVIOUS`, and restart the API. New segments use the
   new key; old ones still play.
2. The ten-minute sweep re-encrypts stored segments, at most 2,000 a sweep,
   each through a temporary file renamed over the old one (the associated data
   is unchanged, so a file still cannot move). A sweep that changed anything
   writes one `SESSION_RECORDING_REKEYED` audit row with counts and key ids,
   never a key.
3. **Settings → General → Session recording** shows how many segments are
   still under a previous key. When it says none, remove
   `SESSION_RECORDING_KEY_PREVIOUS` and restart.

A file the server cannot open (unknown key, damaged or missing) is counted
unreadable on the card, marked and **left as it is**: never deleted, retried
only once a previous key with its header's id is configured. Losing every key
a recording is sealed under loses it; keep the old key until the card says
none are left.

## Who can watch

**View session recordings** (`sessions:recordings:view`) is held by Business
Owners and the MSP (Platform Admins), can be granted to a Business User or on
a technician's assignment, and no preset produces it. It also needs
`computers:view` on the computer (for a technician, both from one assignment).
Another customer's recording is a 404.

Playback streams through the API; there are no public links. Opening the player
writes `SESSION_RECORDING_VIEWED` with a one-hour grant, in one transaction,
before a byte is read; downloading the evidence bundle writes
`SESSION_RECORDING_DOWNLOADED` the same way. Segments are served only with the
reader's own live grant. The JSON bundle (facts, signed start, each segment's
signed statement and bytes, signed end) can be verified away from the server.

Deleting a recording before its retention ends is the **Platform Admin's
alone**, with a reason, audited (`SESSION_RECORDING_DELETED`) before the files
are removed.

Where: **Remote support → Session recordings** (`/sessions/recordings`, a
tab of Sessions: every recording you can watch), the *Session recordings* card
on a device's **History** tab (with its pinned recording key), the player at
`/sessions/recordings/<id>`, and **Settings → General → Session recording**.

## Owner decisions

The owner chose (2026-12-22): capture on the device by the signed Windows
agent; off by default, per customer, *all* or *unattended only*, 90 days by
default; a notice at the computer that cannot be dismissed into "not
recording"; the capability held by the MSP and Business Owners.

The owner accepted the four follow-up recommendations (2026-12-22), as built:

1. **"Unattended" means** every session except one started from a support
   request the person opened (not "nobody signed in or the screen locked",
   which cannot be recorded at all).
2. **Recordings outlive a customer's or computer's removal** until their
   retention ends (built, as evidence), rather than being deleted with it.
3. **Early deletion** is the Platform Admin's alone (built), not a Business
   Owner's for their own customer.
4. **A changed device key** keeps recording, marked incomplete (built), rather
   than refusing to record until the pin is forgotten.

## What has and has not been proven

| | |
|---|---|
| Chunking, hashing, chaining, signing, the upload client, the host's state machine, the notice's words, the frame filter | Go unit tests (`internal/recording`, `internal/tray`), CI |
| The server's verifier against bytes the Go agent produced | `internal/recording/testdata/vector.json`, verified by `apps/api/scripts/unit-session-recording.mjs`, CI |
| Ingest, verification, chain breaks, scope refusals, playback and download audit, deletion, retention expiry, a change of key and the sweep's re-encryption | `apps/api/scripts/e2e-session-recording.mjs`, a simulated agent uploading synthetic segments, CI |
| Reading `R0ENC1` and `R0ENC2` files under current and previous keys, rewrap, refusal of an unknown key, the previous-key secret rule | `apps/api/scripts/unit-session-recording.mjs`, CI |
| The console | the browser suite's session recording section, with axe |
| **Capture and the notice on a real Windows desktop** | **Not run.** `lab-windows.yml` job `session-recording` is written, not run. |
| A real RustDesk session triggering a recording end to end | **Not run.** No real Windows machine here. |

macOS and Linux recording are future items (`rec.macos-capture`,
`rec.linux-capture`): the signed agent there has no tray host to show a
notice yet.
