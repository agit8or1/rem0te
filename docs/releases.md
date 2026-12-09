# Releases

How a Rem0te release is cut, what records it, and who publishes it. For
upgrading a server to one, see [updates.md](updates.md#upgrading-the-panel).

## The channel

There is one channel, `stable`, and it is `main`.

- **Every change is a release.** Each merge to `main` bumps the version in
  `version.json`, the three `package.json` files and a `CHANGELOG.md` section,
  in the same commit (`node scripts/check-versions.mjs` holds them together).
  A merge that touches only devDependencies is folded into the next release.
- **`version.json` is the panel's version.** It drives the version shown in
  the console, the release check on the Updates page, and what an endpoint
  compares before re-running its installer.
- **The signed agent is published separately**, by
  `sudo rem0te-signed-publish` on the release host, as the `rem0te-release`
  user, from the committed HEAD (§56). Its targets carry
  `{"version", "commit"}` of the release they were published with. The panel
  itself is not a signed target.
- **A GitHub release** is a tag `v<version>` on the release commit, with the
  CHANGELOG section as its notes.

The Updates page shows the panel, installer and agent versions separately,
because they move separately: a panel upgraded by hand moves `version.json`,
a re-run installer writes its own record, and the agent moves only when
`rem0te-signed-publish` runs.

## The gap after v0.103.0

GitHub's latest published release is **v0.103.0** (2026-11-30), while `main`
and production moved on through every release after it.

**This was unintentional.** It was recorded as such by the owner on
2026-12-09. Releases were cut by hand: tags v0.100.1 to v0.103.0 were all
created on 2026-11-30 within a few seconds of each other, as a backfill, and
the manual step stopped after that while production kept being deployed by
the documented rsync path. Nothing in the repository creates a tag or a
release (there is no release workflow), and no rule required one per merge.
It had happened before: 0.18.2 backfilled five missing releases, and
0.22–0.28 were never backfilled.

Before 0.163 the Updates page read this gap as "up to date", because the
panel was never older than GitHub. It now says GitHub is behind the panel.

## From now on: draft, then publish

1. **The integrator prepares** each release: the merge with its version bump,
   then an evidence bundle (below), then a **draft** GitHub release on the tag
   `v<version>`, with the bundle's `release-notes.md` as its notes and
   `evidence.json`, `sbom.cdx.json` and `SHA256SUMS` attached.
2. **The owner publishes** the draft. Nothing publishes a release
   automatically, and the agent tooling does not create or publish one.
3. **The backlog is backfilled the same way**: a draft per release from
   0.104.0 onward, each with its own evidence, oldest first, published by the
   owner.

Tags are lightweight today. The removed in-app updater could only accept
signed annotated tags (`git tag -s` with a pinned key), which is one reason it
never worked (`apps/api/src/admin/tag-signature.ts` keeps the check, unused).

## Release evidence

```bash
node scripts/release-evidence.mjs 0.163.0
node scripts/release-evidence.mjs 0.163.0 --repo /var/lib/rem0te-updates \
  --root-sha256 <sha256 of the root you pinned at setup>
```

It takes a version (a `v` tag if one exists, otherwise the commit that set
`version.json` to it) or a commit, and writes `release-evidence/<version>/`,
which is gitignored:

| File | What it holds |
|---|---|
| `evidence.json` | the target commit and tree; the version files at that commit; the migrations added since the previous release (the CHANGELOG section after it, or `--previous`), each classed from its own SQL as **additive**, **constraining** (can refuse existing data or an older release's writes) or **destructive** (can lose or rewrite data), with the statements that decided it; the SHA-256 of the installer and backup scripts at the commit, and of built installers and agents given with `--artifacts`; the signed repository as verified; the checks' results; the dependency counts |
| `sbom.cdx.json` | CycloneDX 1.5: every package in `pnpm-lock.yaml` (with its integrity hash) and every module in the agent's `go.sum`, at the target commit. Built offline from the lockfiles; it is not a scan of installed files |
| `release-notes.md` | the draft notes: the CHANGELOG section and a summary of the evidence |
| `checks/*.log` | `check-versions`, the security invariants and `dev-status --check`, run on the target's own tree (`git archive`), never the working tree |
| `SHA256SUMS` | of the files above |

The same inputs give the same bytes: nothing reads the clock (the SBOM's time
and serial number come from the commit), so two runs can be compared with
`SHA256SUMS`.

**The signed repository is verified, read only.** With `--repo`, it verifies
the root chain from a trusted root (each newer root signed by the previous
root's keys at threshold and by its own), then the timestamp, snapshot and
targets signatures at their thresholds and the versions and hashes each
names, and records the published agent's version, commit and digest. The
trusted root is `--trusted-root`, or the repository's own `1.root.json`;
**pin it with `--root-sha256`**, or the bundle says it was trust on first
use. Expiry is recorded, not judged, so the bundle does not depend on the
clock; `sudo rem0te-signed-status` reports expiry.

**It never signs and never touches a key.** Signing stays the isolated
`rem0te-signed-publish`, as the `rem0te-release` user whose keys the portal
user cannot read (§56). The script names no key directory or key file, opens
no network connection, and writes only its output directory and a temporary
directory it removes (§154).

What the bundle does not prove: that the release was deployed anywhere, that
an upgrade from an older release works on a real server (the database half is
tested on every pull request by `e2e-panel-upgrade.mjs`; a full install
and upgrade on a disposable VM is roadmap `ops.upgrade-vm-from-0103`), or
that a dependency is free of known vulnerabilities (`pnpm audit` runs in CI's
`audit` job; `govulncheck` for the agent is not run yet).
