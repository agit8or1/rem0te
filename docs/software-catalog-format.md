# Curated application catalog: the format

From 0.255 rem0te ships a short, reviewed list of named business applications: the **curated application catalog**.
It lives in the repository as
[`apps/api/src/software/curated-apps.json`](../apps/api/src/software/curated-apps.json). This page is its schema,
and how to extend it. What installing an entry does is in
[Software deployment](software-deployment.md#curated-applications-0255).

> **Every entry is untested.** No curated application has been installed on a real Windows computer, and the
> agent's Authenticode check has never run on Windows. The console shows each entry as **Untested** and never
> calls one supported. An entry becomes **validated** only with a dated record of a real device on which its
> detection, deployment and verification were all run.

## Where it is read, and what happens when it is wrong

- **The API** compiles the file in (`resolveJsonModule`; `nest build` writes it to `dist/software/`) and validates
  the whole of it the first time the catalog is asked for. If anything in it is malformed (an unknown or missing
  field, a value outside its form, a duplicate), the **whole file is refused**: `GET /software/curated` and every
  curated install answer `503 CURATED_CATALOG_INVALID` with the first problems, and nothing from the file is
  offered. A partial catalog is never served.
- **The agent** holds each entry's winget id and Authenticode signer names compiled in
  ([`internal/action/curated_publishers.go`](../tools/windows-installer/internal/action/curated_publishers.go)),
  written from this file by `node scripts/gen-curated-publishers.mjs`. A Go test and
  `check-security-invariants.mjs` §257 fail when the two differ. The signer names reach the device inside the
  signed agent release, never in a plan.
- `node apps/api/scripts/unit-curated-catalog.mjs` (CI) validates the shipped file and proves the refusals.

## The file

```json
{
  "$comment": "optional, at most 600 characters",
  "schema": 1,
  "catalogVersion": "2026.12.21",
  "reviewedAt": "2026-12-21",
  "entries": [ { … }, … ]
}
```

| Field | Form |
|---|---|
| `schema` | `1`. Anything else is refused. |
| `catalogVersion` | `YYYY.MM.DD`, optionally `.n`. The agent records it as `CuratedCatalogVersion`. |
| `reviewedAt` | `YYYY-MM-DD`: when the list was last reviewed as a whole. |
| `entries` | 1 to 100 entries. Ids are unique; winget ids are unique ignoring case. |

## An entry

| Field | Form | What it is |
|---|---|---|
| `id` | lower-case letters, digits and hyphens, 2–48 | The catalog id. An install request names this and nothing else. |
| `name`, `publisher` | text, 80 and 120 at most | What people see. Never sent to a device. |
| `category` | `browser`, `communication`, `documents`, `media`, `developer`, `remote-access`, `security`, `utility` | |
| `wingetId` | a winget package id, the agent's charset | The package in the winget community source. |
| `authenticode.signers` | 1–4 names, letters, digits, spaces and `.,&'()+-`, 100 at most | The installer's Authenticode signer must be one of these, **exactly** (case, spaces and accents included): the signing certificate's simple display name, as Windows shows *Verified publisher*. |
| `authenticode.evidence` | text, 600 at most | How the names were established. |
| `detection` | see below | How a device tells the application is installed, and at which version. |
| `uninstall` | `{ "via": "winget", "note": … }` | Uninstalling is the existing `windows.software.uninstall@1` from the device's managed software list. |
| `vendorRollback` | see below | Whether the vendor and winget keep older versions. |
| `source` | see below | Where the entry came from and how it was checked. |
| `validation` | see below | **untested** or **validated**. |

### `detection`

One of:

```json
{ "kind": "display_name", "name": "Mozilla Firefox", "match": "prefix", "version": "package" }
{ "kind": "uninstall_key", "key": "VLC media player", "version": "package" }
```

`name` and `key` use the agent's charsets for detection rules. `version` says what the rule's "at least" version
is when an install is requested: `package`, the winget package version; or `apps_and_features`, the
`DisplayVersion` the package's manifest says the chosen installer registers (if the manifest gives none, the
install is refused, `NO_DETECTION`, rather than guessed). The comparison is always "at least". A rule that runs
anything does not exist.

### `vendorRollback`

```json
{ "supported": true, "method": "uninstall_then_install_older", "note": "…" }
{ "supported": false, "reason": "…" }
```

`supported: true` only where the vendor keeps older installers at the URLs winget-pkgs' older manifests name, and
winget-pkgs keeps those manifests. Going back is then two requests, each approved like any other: uninstall the
current version, then install the older one (an install request may name a version only for such an entry).
`supported: false` gives the reason, and the console says **no vendor rollback**.

### `source`

| Field | Form |
|---|---|
| `kind` | `winget-pkgs` |
| `manifests` | `https://github.com/microsoft/winget-pkgs/tree/master/manifests/` followed by exactly this package's folder (`m/Mozilla/Firefox` for `Mozilla.Firefox`) |
| `vendor` | an `https://` link to the vendor's own page |
| `verifiedAt` | `YYYY-MM-DD` |
| `verifiedHow` | text, 600 at most: how the winget id and manifest were checked |

### `validation`

```json
{ "state": "untested", "note": "…" }
{ "state": "validated", "at": "2027-01-15", "device": "…", "evidence": "…",
  "detection": true, "deployment": true, "verification": true }
```

There is no other state. `validated` needs all three `true`, the date, the device and the evidence.

## Adding an entry

1. Find the package in [winget-pkgs](https://github.com/microsoft/winget-pkgs/tree/master/manifests) and read its
   newest installer manifest. Note the machine-scope installer winget would choose for an x64 device.
2. Download that installer, check its SHA-256 against the manifest, and read its Authenticode signer: on Windows,
   *Properties → Digital Signatures*, or `Get-AuthenticodeSignature`'s `SignerCertificate`, the subject's CN. An
   unsigned installer cannot be curated (7-Zip's, for example), because nothing could be checked on the device.
3. Write the entry, with `validation.state` `untested`.
4. `node scripts/gen-curated-publishers.mjs`, then `node apps/api/scripts/unit-curated-catalog.mjs` and
   `go test ./internal/action/` in `tools/windows-installer`.
5. Build and publish a signed agent release from that commit: until a device runs an agent built with the new
   entry, its installer is not publisher-checked there (it installs hash-pinned only, as before 0.255).

## How the 0.255 entries were checked

On 2026-12-21, for each of the twelve: `gh api repos/microsoft/winget-pkgs/contents/manifests/<folder>` listed the
version folders; the newest installer and locale manifests were read from `raw.githubusercontent.com`; the installer
winget would choose for an x64 device was downloaded, its SHA-256 matched the manifest, and its Authenticode primary
signer (the PKCS#7 SignerInfo's issuer and serial number matched to the certificate set) was read on Linux. Each
entry's `authenticode.evidence` and `source.verifiedHow` record what was found. None of this was done with
WinVerifyTrust on Windows.

Left out, and why: **7-Zip** (its installer is not Authenticode signed), **Microsoft Teams** (winget-pkgs offers it
as MSIX and a portable zip, which this install path does not install and which registers no Programs and Features
entry to detect), **Microsoft Edge** (installed and updated by Windows itself), **Git** (dropped to keep the list
to business applications; its installer is signed with a short-lived certificate in a person's name).
