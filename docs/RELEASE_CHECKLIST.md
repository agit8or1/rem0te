# Release checklist

The steps of a Rem0te release, in order. Every change is a release (each one
bumps the version), so this list applies to every merge except a
devDependency-only one. The reasons behind each step are in
[`CLAUDE.md`](https://github.com/agit8or1/rem0te/blob/main/CLAUDE.md), how
releases are published in [Releases](releases.md), and the standards in
[`ENGINEERING_STANDARDS.md`](https://github.com/agit8or1/rem0te/blob/main/ENGINEERING_STANDARDS.md).
When this page and those disagree, they are right and this page is stale.

Merging, deploying and publishing happen only when the owner says so.

## 1. In the commit

- [ ] **Version, in five places that agree:** `version.json` (with `codename`
      and `releaseDate`), `package.json`, `apps/api/package.json`,
      `apps/web/package.json`, and the version badge in `README.md`. Patch for a
      fix, minor (with a new codename) for anything new.
- [ ] **Changelog:** a `## [x.y.z] — YYYY-MM-DD · *Codename*` section in
      `CHANGELOG.md`, written for someone debugging the change in six months:
      what broke, what the symptom looked like, why the fix is what it is, what
      was tested and what was not.
- [ ] **Roadmap line:** that section names every roadmap item it added or
      moved, in backticks (``Roadmap: `area.item` (complete)``), or says
      `Roadmap: no item moved`.
- [ ] **Roadmap grades** in `docs/roadmap.json` changed by hand, with the
      evidence in the item's note; a gap found along the way is a new item.
- [ ] **Generated files:** `node scripts/dev-status.mjs`, and the files it
      writes committed with the work.
- [ ] **Documentation** that describes changed behaviour changed in the same
      commit; a new `docs/*.md` page is added to
      `apps/web/scripts/gen-docs-bundle.mjs` (`ORDER`, or `NOT_IN_APP` for
      maintainer pages).
- [ ] **Security invariants:** a new or changed protection has its §n
      paragraph in `docs/security-invariants.md` and its check, in this commit.
- [ ] **A new migration** is recorded in
      `apps/api/prisma/migration-hashes.json` in this commit:
      `node scripts/check-migration-integrity.mjs --record`. A migration that
      has shipped is never edited; the change goes in a new one (§228).

## 2. Checks before pushing

- [ ] `node scripts/check-versions.mjs`
- [ ] `node scripts/dev-status.mjs --check`
- [ ] `node scripts/roadmap-reconcile.mjs`
- [ ] `node scripts/check-security-invariants.mjs`
- [ ] `node scripts/check-design-tokens.mjs` when the console changed
- [ ] `node scripts/check-markdown-links.mjs` and
      `node scripts/check-migration-integrity.mjs`
- [ ] ESLint on the changed API and web files, and `pnpm typecheck`
- [ ] The unit, end-to-end and browser suites the change touches, on scratch
      databases only ([Testing](TESTING.md)), with pass and fail counts and
      skips listed separately
- [ ] The scanners for the technology touched (standards §5); one that did
      not run is reported as not run
- [ ] **A production dependency moved:** `node scripts/check-target-manifest.mjs`,
      and the target manifest resolves with npm (step 5)

## 3. Pull request and CI

- [ ] A branch and a pull request; `main` refuses direct pushes.
- [ ] `gh pr checks --watch`: the required `check`, `audit` and `installer`
      jobs pass, and every other job's failure is understood and resolved, not
      merged past.
- [ ] The owner merges (squash).

## 4. Release targets

A release meets all of these, or its changelog entry says which it does not
and why (standards §13.5):

- [ ] Zero unresolved critical vulnerabilities.
- [ ] Zero unapproved high vulnerabilities (an approved one is a registered
      exception with its review date).
- [ ] Zero confirmed exposed credentials.
- [ ] Zero unexpected failures of required tests.
- [ ] Zero new unexplained warnings or lint violations.
- [ ] Install, upgrade and migration tests pass (`installer`, `e2e`, the
      compatibility jobs).
- [ ] No unexplained drop in coverage: the last weekly quality run's
      coverage is not below `docs/quality-baseline.json` (API unit suites
      only; anything it does not measure is recorded as not measured).

## 5. Deploy (only when the owner says so)

- [ ] Build in the checkout and rsync to the target as `CLAUDE.md` describes.
      The target is not a git checkout.
- [ ] **A schema change:** `prisma migrate deploy`, then copy `prisma/` and
      regenerate the Prisma client at the target.
- [ ] **A production dependency changed:** regenerate the target manifest
      (`pnpm deploy:manifest`), check that npm resolves it with
      `npm install --omit=dev --package-lock-only` and a zero exit code, then
      install it at the target with `npm install --omit=dev`.
- [ ] **`deploy/release/` changed:** re-install the signing commands first
      (`sudo ./deploy/release/rem0te-signed-setup.sh --no-publish`); publishing
      refuses until you do (§218).
- [ ] **Signed publish:** `sudo rem0te-signed-publish`, which builds the
      committed HEAD, signs, verifies and publishes; then
      `sudo rem0te-signed-status`.

## 6. Evidence and the draft release

- [ ] `node scripts/release-evidence.mjs <version>`, with `--govulncheck` for
      each of the three reports from the merge commit's `audit` job, and with
      `--repo` and `--root-sha256` where the signed repository is on hand. It
      exits non-zero on a failed check or an unrecognised report.
- [ ] A **draft** GitHub release on the tag `v<version>`, with the bundle's
      `release-notes.md` as its notes and `evidence.json`, `sbom.cdx.json` and
      `SHA256SUMS` attached ([Releases](releases.md)).
- [ ] The owner publishes the draft. Nothing publishes a release
      automatically.
