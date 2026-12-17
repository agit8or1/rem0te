# Contributing to Rem0te

Thank you for helping. This page is the short version of how a change gets into
Rem0te. The binding rules are in [`ENGINEERING_STANDARDS.md`](ENGINEERING_STANDARDS.md)
(security, code quality, testing and reporting) and in [`CLAUDE.md`](CLAUDE.md)
and [`AGENTS.md`](AGENTS.md) (how this repository works day to day). They apply
the same way to people and to AI coding agents.

## Security issues: report them privately

**Do not open a public issue, pull request or discussion for a security
problem.** Use GitHub's
[private vulnerability reporting](https://github.com/agit8or1/rem0te/security/advisories/new),
or the email address in the [Security Policy](.github/SECURITY.md), which also
says what to include and how quickly you will hear back.

## Getting a change onto `main`

`main` is protected: direct pushes and force pushes are refused, and the
required checks must pass. Every change goes through a branch and a pull
request:

```bash
git switch -c some-change
# … work, bump the version, write the changelog, move the roadmap (below) …
git push -u origin some-change
gh pr create --fill
gh pr checks --watch
```

The maintainer merges. Keep a pull request to one change, and do not mix
unrelated work into it.

## Every change bumps the version

A change is committed together with its version bump and changelog entry,
never "at release time":

- `version.json`, `package.json`, `apps/api/package.json`,
  `apps/web/package.json` and the version badge in `README.md` all carry the
  same version;
- `CHANGELOG.md` has a `## [x.y.z] — YYYY-MM-DD · *Codename*` section for it,
  written for someone debugging the change six months from now;
- patch for a fix, minor for anything new a user would notice.

`node scripts/check-versions.mjs` checks it. The one exception, merges that
touch only devDependencies, is described in [`CLAUDE.md`](CLAUDE.md).

## The roadmap moves with the work

[`docs/roadmap.json`](docs/roadmap.json) is the one roadmap. A new feature, or
a gap you find along the way, is a new item; an item whose implementation,
testing or readiness changed gets its new grades, with the evidence in its
note. The changelog section names every item moved on its `Roadmap:` line.
Then regenerate and check:

```bash
node scripts/dev-status.mjs
node scripts/dev-status.mjs --check
node scripts/roadmap-reconcile.mjs
```

How the three figures are graded, and what the validators refuse, is in
[`docs/development-status.md`](docs/development-status.md). Grades are claims
about evidence: tested means a test CI runs, and lab or production means a real
machine.

## Standards

Read [`ENGINEERING_STANDARDS.md`](ENGINEERING_STANDARDS.md) before your first
change. In short:

- validate input and check authorization on the server; keep customers
  isolated; never log or expose a credential;
- keep existing behaviour, conventions and security controls; add no
  unnecessary dependency, duplication or complexity;
- resolve every new warning; ESLint runs with `--max-warnings 0`;
- an exception to a scanner is one rule at one place, registered with its
  reason, evidence, owner and review date (`.scan-exceptions.json`);
- the console follows the shared design rules in
  [`docs/ux/SHARED_DESIGN_SYSTEM.md`](docs/ux/SHARED_DESIGN_SYSTEM.md):
  design tokens only, no text under 12 px, and every page passes axe;
- Rem0te works on its own: no feature may come to need an integration.

At the end of a change, report what changed, its security implications, the
tests and scans run with their results (a check that did not run is never
"passed"), and what remains open. The standards' §11 lists the headings.

## Tests

Every meaningful change carries tests, and a security fix carries a regression
test that shows the original problem cannot happen again.
[`docs/TESTING.md`](docs/TESTING.md) describes every test layer and how to run
it safely. The essentials:

- the end-to-end and browser suites write fixtures, so they run only against a
  **scratch database** whose name contains `scratch` or `test`, never a live
  one;
- never point a test at a real outside service; each has a loopback stand-in;
- `node scripts/check-security-invariants.mjs` must pass.

## Releases

Cutting and publishing a release is the maintainer's job, in the order of
[`docs/RELEASE_CHECKLIST.md`](docs/RELEASE_CHECKLIST.md).

## Licence

Rem0te is MIT-licensed ([LICENSE](LICENSE)). Contributions to it are made under the same
licence, as GitHub's terms of service provide for a public repository.
