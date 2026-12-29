# Security claims and their evidence

The before/after inventory for the 0.318 transparency review (2026-12-29,
internal). Each row is one published sentence with a security implication. It
gives the wording before and after the review, where the behaviour lives in
the source at a full commit, its default, what kind of evidence exists, and
the dated result.

How to read it:
- **Before** links point at the reviewed text, commit
  [`0c0c9af5`](https://github.com/agit8or1/rem0te/commit/0c0c9af58e09d4badd20d9d0283ae54d44eab15b)
  (0.317.2, unreleased).
- **Source** links point at
  [`edd87690`](https://github.com/agit8or1/rem0te/commit/edd87690cdd6c11f9c04415d069af3651b1df19d)
  (0.233.8, the release in production), unless marked unreleased.

The kinds of evidence, kept apart:
- **source**: source review.
- **unit**: a unit test CI runs.
- **integration**: an end-to-end suite CI runs against a disposable database.
- **CI run**: a passing run of that suite on the stated commit.
- **lab**: a hosted runner or lab machine.
- **none**: not evidenced.

A test file proves only that a test exists; a CI run is the result.
No row is an independent assessment.

Production settings were **not observed** for this review: where a claim
depends on them, the result is *unknown (not observed)*.

## Changed

| # | Claim and where | Before → after | Source | Default and setup | Evidence | Result (UTC) |
|---|---|---|---|---|---|---|
| 1 | Revealing a computer's password asks for a fresh confirmation ([security-model.md](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/docs/security-model.md#L42)) | "needs a fresh step-up (`credential.reveal`)" → needs an MFA-verified session from anyone with an authenticator; a fresh confirmation only where *Confirm it is you* asks | [review.ts L60-L95](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/apps/api/src/security-controls/review.ts#L60-L95), [confirm-catalog.ts](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/apps/api/src/security-controls/confirm-catalog.ts) | **Off** on a new installation (0.64, the owner's "just on login"); an upgraded server keeps its stored rows | source | Corrected 2026-12-29. Production value unknown (not observed) |
| 2 | A temporary grant is activated with a fresh sign-in (README [L159](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/README.md#L159), [L171](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/README.md#L171); [security-model.md L76](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/docs/security-model.md#L76)) | → approved by someone else, then activated by the technician; a fresh confirmation where `temporary.access` asks | [security-controls.controller.ts L84](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/apps/api/src/security-controls/security-controls.controller.ts#L84), [review.ts L47](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/apps/api/src/security-controls/review.ts#L47) | `temporary.access` off by default | source | Corrected 2026-12-29 |
| 3 | Direct mode needs a fresh sign-in for every request (README [L222](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/README.md#L222)) | → where *Confirm it is you* asks (off by default) | [confirm-catalog.ts](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/apps/api/src/security-controls/confirm-catalog.ts) (`actions.direct`) | Off by default | source | Corrected 2026-12-29 |
| 4 | Creating an API key needs fresh re-authentication ([security-model.md L169](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/docs/security-model.md#L169)) | → can be set to need it (`apikey.create`, off on a new installation) | [confirm-catalog.ts](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/apps/api/src/security-controls/confirm-catalog.ts) | Off by default | source | Corrected 2026-12-29 |
| 5 | AI provider keys stay in ClientSt0r and rem0te has no provider key at all ([security-model.md L173](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/docs/security-model.md#L173)) | → reversed in 0.48 (§41): a Platform Admin may set a provider and key, off by default | [ai/providers.ts](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/apps/api/src/ai/providers.ts) | Off | source | Contradicted claim withdrawn 2026-12-29 |
| 6 | The approved-action catalog has two actions ([security-model.md L165](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/docs/security-model.md#L165)) | → a closed catalog, twelve actions in 0.233.8, Windows only | [approved-actions.md L35](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/docs/approved-actions.md#L35) | Off until a signer is configured | source, integration (simulated endpoint), lab (some actions) | Corrected 2026-12-29 |
| 7 | Update trust defaults to *Legacy allowed* ([security-model.md L164](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/docs/security-model.md#L164)) | → *Signed only* from 0.202 (§194); the standard agent is read-only but trusts the portal on TLS | [update-signing.md L341-L380](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/docs/update-signing.md#L341-L380) | Signed only | source | Corrected 2026-12-29 |
| 8 | Staged patching never restarts ([security-model.md L166](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/docs/security-model.md#L166)) | → by default never restarts; an opt-in rule restarts inside the window | [staged-patching.md L20-L24](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/docs/staged-patching.md#L20-L24) | No restart by default | source | Corrected 2026-12-29 |
| 9 | Terminal, MDM and backup "not built" ([security-model.md L175-L190](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/docs/security-model.md#L175)) and "It is a design: nothing below has changed yet" ([L3](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/docs/security-model.md#L3)) | → removed; points to the pages of the features that now exist; MSA built but off | [remote-terminal.md](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/docs/remote-terminal.md) | — | source | Stale text removed 2026-12-29 |
| 10 | "RustDesk encrypts the stream end to end"; hbbs/hbbr cannot see content ([rustdesk-security.md L22, L71, L74](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/docs/rustdesk-security.md#L71-L74)) | → addresses, timing and volume are visible; content encryption is RustDesk's design, not verified by this project | [windows-script.ts](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/apps/api/src/public/windows-script.ts) (key pinning) | Key pinned by the installer | none (no capture or crypto review) | Narrowed 2026-12-29; **unknown** |
| 11 | Every release gets an SBOM, provenance and attestations ([SECURITY.md L122](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/.github/SECURITY.md#L122)) | → the workflow ran once (v0.191.2): SBOM and attestations made, the checksums failed to attach; no release since; the source snapshot is attested on every push to `main` | [release-assets.yml](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/.github/workflows/release-assets.yml), [msz-source-evidence.yml](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/.github/workflows/msz-source-evidence.yml) | Runs on a published release | CI run ([48832114626](https://github.com/agit8or1/rem0te/actions/runs/48832114626), failure) | Narrowed 2026-12-29 |
| 12 | Supported versions and how to follow fixes ([SECURITY.md L77-L84](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/.github/SECURITY.md#L77-L84)) | → adds the dated gap (latest release v0.191.2, `main` 0.238.10), fixed versions, upgrading, following updates and confidentiality | [version.json at main](https://github.com/agit8or1/rem0te/blob/7b7140b4892bd00fdfad24756b88135daaf29ae7/version.json) | — | public records | Observed 2026-12-29 |
| 13 | Private reporting ([SECURITY.md L7-L11](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/.github/SECURITY.md#L7-L11)) | → adds: enabled (API, 2026-12-29); needs a GitHub account (signed-out request redirects to sign-in); email fallback kept | repository setting | Enabled | public records | Observed 2026-12-29; nothing submitted |
| 14 | README "Security" and "Security assurance" sections ([L605](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/README.md#L605), [L663](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/README.md#L663)) | → consolidated into *Security & Transparency* below the introduction; old anchors `#security` and `#security-assurance` kept | — | — | — | Done 2026-12-29 |
| 15 | No telemetry (new) | → "no telemetry, licence check or crash reporting was found in the code"; the build tools' telemetry turned off by the installer | `scripts/check-outbound.mjs` and the [outbound inventory](outbound-connections.md) (this change, unreleased 0.318); e.g. [feeds/client.ts L66-L74](https://github.com/agit8or1/rem0te/blob/0c0c9af58e09d4badd20d9d0283ae54d44eab15b/apps/api/src/security-center/feeds/client.ts#L66-L74) | Before 0.318, `next build` sent Next.js telemetry from the installer | source, unit (CI) | Partial: no network observation |

## Kept, with their evidence

| # | Claim and where | Source | Default and setup | Evidence | Result (UTC) |
|---|---|---|---|---|---|
| 16 | Another customer's computer answers *404 not found*, audited (README, security-model.md) | [actions.service.ts L319-L320](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/apps/api/src/actions/actions.service.ts#L319-L320), [e2e-isolation-review.mjs](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/apps/api/scripts/e2e-isolation-review.mjs) | On | integration; CI run | [Pass](https://github.com/agit8or1/rem0te/actions/runs/51991506708) on `edd87690`, 2026-12-26 20:46 |
| 17 | The password release is audited before it leaves, and refused if the audit write fails | [endpoints.service.ts L817-L830](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/apps/api/src/endpoints/endpoints.service.ts#L817-L830) | On | source, integration | CI pass as row 16 |
| 18 | Preset technicians are refused interactive launches on shipped endpoints | [access-policy.service.ts L195-L220](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/apps/api/src/security-controls/access-policy.service.ts#L195-L220), [e2e-presets.mjs](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/apps/api/scripts/e2e-presets.mjs) | On | integration (simulated enforcing device) | CI pass as row 16; not on a real RustDesk session |
| 19 | The audit log is hash-chained, sealed by a trigger and verified hourly | [migration 0027 L95-L114](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/apps/api/prisma/migrations/0027_containment_audit_chain/migration.sql#L95-L114), [audit-chain.service.ts L18-L60](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/apps/api/src/audit/audit-chain.service.ts#L18-L60) | Sealing on; export off until configured | source, integration | CI pass as row 16 |
| 20 | The API refuses a weak or reused secret | [secret-rules.ts L24-L60](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/apps/api/src/config/secret-rules.ts#L24-L60) | On | source, unit | CI pass as row 16 |
| 21 | MSA is off (`MSA_GRANTS`) | [security.service.ts L709](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/apps/api/src/admin/security.service.ts#L709) | Off | source | Production value unknown (not observed) |
| 22 | Anyone who has seen a permanent password can connect without the portal (a limitation) | [rustdesk-security.md](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/docs/rustdesk-security.md#L29-L46) | — | source | Kept as stated |
| 23 | Remediation targets and response times (SECURITY.md) | [SECURITY.md](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/.github/SECURITY.md) | Owner-approved 2026-12-14 and 2026-12-16 | source; held by an invariant | Kept |
| 24 | Internal reviews are not an independent audit (README, SECURITY.md) | [SECURITY-AUDIT.md](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/docs/SECURITY-AUDIT.md) | — | records | True: no independent assessment exists |
| 25 | Security scans run on pushes and pull requests (README *Security & Code Quality*) | [security-scans.yml](https://github.com/agit8or1/rem0te/blob/edd87690cdd6c11f9c04415d069af3651b1df19d/.github/workflows/security-scans.yml) | — | CI run | [Pass](https://github.com/agit8or1/rem0te/actions/runs/51991506756) on `edd87690`; the weekly full-history run of 2026-12-28 [failed](https://github.com/agit8or1/rem0te/actions/runs/52301451490) |

## Not reviewed here

- Session and authorization traces (attended or unattended, consent, expiry,
  mid-session changes) are batch S3's
  [remote access trust](https://github.com/agit8or1/rem0te/blob/main/docs/remote-access-trust.md).
- Agent enrolment and update verification per OS are S3's
  [agent trust](https://github.com/agit8or1/rem0te/blob/main/docs/agent-trust.md).
- Installation health is S2's
  [installation health](https://github.com/agit8or1/rem0te/blob/main/docs/installation-health.md).
