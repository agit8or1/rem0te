# Agent instructions

Instructions for any coding agent working in this repository. `CLAUDE.md`
holds the full working notes (deploying, security invariants, the design
rules); everything in it applies to you too. This file repeats the rules no
change may skip.

## Every change bumps the version

Bump `version.json`, `package.json`, `apps/api/package.json` and
`apps/web/package.json` together, and write a `## [x.y.z] — YYYY-MM-DD ·
*Codename*` section in `CHANGELOG.md`, in the same commit as the change. Patch
for a fix, minor for anything new. `node scripts/check-versions.mjs` must
pass. The one exception, devDependency-only merges, is described in
`CLAUDE.md`.

## The roadmap moves with the work (permanent)

A permanent requirement, set by the owner on 2026-11-30, for every session
and every change: features, bug fixes, security fixes, dependency changes and
releases. **No task is done until the roadmap is reconciled and the checks
below pass.**

`docs/roadmap.json` is the one authoritative roadmap. `ROADMAP.md`,
`docs/dev-status.svg`, `docs/dev-status.json`, README.md's status block and
`apps/web/lib/dev-status.generated.ts` are generated from it and never edited
by hand.

**Before every push:**

1. **Reconcile the change against the roadmap.** A new feature is a new item
   in its area. A deficiency or outstanding work you find is a new item, even
   when this change does not fix it.
2. **Move statuses honestly**, in the same commit as the work. Nothing
   unverified is complete: *complete* needs `production` or `lab` evidence;
   simulation, API, pwsh and unit evidence reach `awaiting_verification` at
   most. An item on several platforms is complete only on all of them.
3. **Name every move in the changelog**: each release's section has a
   `Roadmap:` line naming, in backticks, the item ids it added or moved, or
   `Roadmap: no item moved`.
4. **Regenerate** with `node scripts/dev-status.mjs` and commit the generated
   files in the same commit as the work.
5. **Check**, and do not push until both pass:

   ```bash
   node scripts/dev-status.mjs --check
   node scripts/roadmap-reconcile.mjs
   ```

**An item is never removed.** Work no longer pursued is marked `deferred`
with a `reason` and stays in the total, so dropping unfinished work cannot
raise the percentage. Completed items stay as history, and a completed item
that goes lower needs a `reopened` reason. Never edit a validator, threshold
or rule to make a change pass; fix the roadmap.

CI recalculates all of it independently on every push and pull request (the
required `check` job and `.github/workflows/dev-status.yml`) and fails when the
roadmap or a generated figure is out of date or inconsistent. The
reconciliation report is in the job summary.

## Getting a change onto `main`

`main` is protected: no direct pushes, and `check`, `audit` and `installer`
must pass. Work on a branch, open a pull request, and merge or deploy only
when the owner says so.

## Never

- Commit `tools/windows-installer/trustroot/root.json` as anything but `{}`.
- Run a test against a live database or ports 3000, 3001, 443, 4000 or 4001.
- Run `pkill -f 'node dist/main.js'`; it matches the production API.
