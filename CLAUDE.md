# Working in this repo

## Engineering standards (the owner's, 2026-12-16)

Every change follows [`ENGINEERING_STANDARDS.md`](ENGINEERING_STANDARDS.md):
secure development, dependency and CVE management, the scanners for the
technology touched (a scanner that did not run is never reported as
passing), regression tests, and exceptions only with a justification,
evidence, scope, owner and review date (`.scan-exceptions.json`, §219). Its
last subsection maps each standard to where this repository enforces it and
says what is not in place.

The owner's Security & Code Quality program (2026-12-17) is binding and
permanent, and lives in the same file, §13: the engineering requirements, the
Rem0te-specific requirements, release and coverage targets, the six report
states (a check that did not run is NOT RUN or UNAVAILABLE, never PASS) and
the rules for public statements (only verifiable claims; never exact schedules,
internal configuration, exceptions, findings, infrastructure, certifications
or invented results). It is not repeated here. `CONTRIBUTING.md`,
`docs/TESTING.md` and `docs/RELEASE_CHECKLIST.md` apply it.

At the end of every meaningful task, report under its §11 headings: what
changed; security implications; vulnerabilities found and fixed (confirmed
vulnerabilities kept apart from potential issues and false positives);
dependencies added or updated; tests and scans run, with results (skipped or
not run is never "passed"); new warnings or technical debt; performance
implications; remaining limitations.

## Every change bumps the version

**Do not commit a change without bumping the version and writing the changelog
entry in the same commit.** Not "at release time" — every change.

This is not bookkeeping. `version.json` drives the version banner, the in-app
update check, and what the Updates page reports; an endpoint decides whether to
re-run its installer by comparing versions. A version that does not move makes
all of that lie. It happened: a long run of work shipped under `0.8.2` while it
piled up under an `## [Unreleased]` heading nobody converted.

Five files, and they must agree:

| File | What it is |
|---|---|
| `version.json` | Source of truth — also carries `codename` and `releaseDate` |
| `package.json` | Workspace root |
| `apps/api/package.json` | |
| `apps/web/package.json` | |
| `CHANGELOG.md` | A `## [x.y.z] — YYYY-MM-DD · *Codename*` section for that exact version |

Then:

```bash
node scripts/check-versions.mjs
```

It fails if the four version strings disagree, or if `CHANGELOG.md` has no
section for the current version. CI runs it on every push and pull request.

**Which number to move:**

- **Patch** (`0.9.0` → `0.9.1`) — a fix, no new surface.
- **Minor** (`0.9.0` → `0.10.0`) — a new page, route, capability, or anything a
  user would notice as new.
- **Codename** changes with the minor version, not every patch.

Write the changelog entry for someone debugging this six months from now: what
broke, what the symptom looked like, and why the fix is what it is. The existing
entries set the bar.

### The one exception: development-only dependency bumps

**A merge that touches only devDependencies does not get its own release.**
These accumulate on `main` and are folded into the next release — the next one
that ships anything, or a batched one at most weekly if nothing else is due.

The reason is that a release for a devDependency records a change that cannot
reach production. The API's production manifest is generated with no
devDependencies at all (`pnpm deploy:manifest`), so `dist` and the target's
`node_modules` are byte-identical before and after. Two of these were cut an
hour apart on 2026-09-18 — 0.18.14 for fifteen dev bumps and 0.18.15 for a
single `eslint-config-next` patch — each costing a branch, a pull request,
three CI jobs, a tag, a release and an API restart to record nothing a user or
an endpoint can observe. `version.json` is read by the update check and by
endpoints deciding whether to re-run their installer; moving it for a lint
plugin makes those consultations meaningless.

So for a devDependency-only merge:

- Let Dependabot's commit land as it is. `check-versions.mjs` still passes —
  it asserts the five version strings agree and that the changelog documents
  the current one, and a dev bump changes none of that.
- Note it in the *next* release's entry, in one line, alongside whatever else
  ships.
- If a month of them piles up with no other release due, cut one batched
  entry listing them.

**This exception is narrow.** It is devDependencies only. A production
dependency reaches the target and gets the full treatment — bump, changelog,
release, deploy with the manifest regenerated and `npm install --omit=dev` run
at the target. If a change touches both, it is a production change.

Dependabot already batches the pull requests themselves: the npm entry runs
`monthly` with devDependencies in one `development` group, so this policy is
about the release cadence, not the PR cadence. A second dev group PR appearing
days after the first usually means someone rewrote the first one's branch, as
happened with #34 and #35 — Dependabot re-raises whatever it still wants.

## The roadmap moves with the work (permanent)

This is a permanent requirement of the repository, set by the owner on
2026-11-30. It applies to every session and every change: features, bug
fixes, security fixes, dependency changes and releases. **No task is done
until the roadmap is reconciled and the checks below pass.**

`docs/roadmap.json` is the one authoritative roadmap (0.103). `ROADMAP.md`,
`docs/dev-status.svg`, `docs/dev-status.json`, README.md's status block and
`apps/web/lib/dev-status.generated.ts` are generated from it by
`node scripts/dev-status.mjs` and never edited by hand.

**Before every push:**

1. **Reconcile the change against the roadmap.** For each thing the change
   does, find its item. A new feature is a new item, in its area, in the
   commit that starts it. A deficiency or outstanding work found along the
   way (a gap, a known bug, something not verified, a follow-up) is a new
   item too, even when this change does not fix it.
2. **Grade honestly.** An item whose implementation, testing or readiness
   changed gets its new grades, and the evidence in its `note`, in the same
   commit. Built is graded as built; tested and ready only on evidence
   (below).
3. **Name every move in the changelog.** From 0.106.1 each release's section
   has a `Roadmap:` line naming the item ids it added or moved in backticks
   (``Roadmap: `ux.p1-14` (complete), `security.foo` (new, planned)``), or
   `Roadmap: no item moved`.
4. **Regenerate**, then commit the generated files in the same commit as the
   work: `node scripts/dev-status.mjs`.
5. **Check**, and do not push until both pass:

   ```bash
   node scripts/dev-status.mjs --check
   node scripts/roadmap-reconcile.mjs      # against origin/main's merge base
   ```

**CI recalculates everything independently** on every push and pull request,
in the required `check` job and in `.github/workflows/dev-status.yml`:
`dev-status.mjs --check` fails when a generated file disagrees with the
roadmap, and `roadmap-reconcile.mjs --base` compares the roadmap with the
commit the push builds on and writes its report to the job summary. Either
one failing fails the push.

**How progress is measured** (0.107, the owner's methodology of 2026-11-30;
the full text is [`docs/development-status.md`](docs/development-status.md)).
Three indicators, **never combined into one figure**:

- **Development completion** grades what is built: complete 100%,
  substantially built 75%, partly built 50%, early 25%, not started 0%. A
  feature is complete when it is fully built, even if untested, unreviewed,
  unaccepted or with minor or cosmetic bugs. A feature with missing
  functionality or a major defect gets partial credit. Placeholders, mocks,
  empty interfaces and stubs are *not started*.
- **Testing and validation**: validated on a real machine (production or a
  lab run) 100%; automated tests that CI runs 50%; none 0%.
- **Production readiness**: in production use 100%; lab-proven 50%; neither 0%.

Each figure is the mean over the current release's items. An item on several
platforms counts once, as the mean of its current platforms. Future
releases, optional enhancements and long-term phases are `scope: "future"`
with a `scopeReason`. They stay listed but are left out of every figure.

**What the validators refuse**, so no figure can be inflated:

- `automated` testing that names no test file, a file that does not exist,
  or one CI does not run (`ci.yml` or `scripts/run-e2e.sh`);
- `validated` testing without lab or production readiness, and the reverse.
  Only a real machine is evidence of either;
- a `not_started` item carrying tests or readiness (a stub counted as
  tested), or readiness on less than a substantial build;
- future scope with no reason, two items with the same title (a feature
  counted twice), and leftover schema 1 fields;
- **an item removed.** An item is never removed: work not pursued now gets
  future scope with its reason and stays listed. Completed items are history
  and stay;
- **completed work quietly undone.** An item, or a platform of one, that was
  built in full or in production and goes lower needs a `reopened` reason;
- an item added or regraded since the base that no `Roadmap:` line names,
  or a `Roadmap:` line naming an id that does not exist.

The automation calculates and refuses, and never grades. Grades change by
hand, in the same commit as the work or the evidence, with the evidence in
the item's `note`.

Never edit a validator, a threshold or `ROADMAP_LINE_FROM` to make a change
pass; fix the roadmap. Changing the rules themselves is a change of its own,
in its own commit, with the owner's agreement. `AGENTS.md` repeats this rule
for agents that do not read this file.

## Getting a change onto `main`

`main` is protected by a repository ruleset: deletions and force pushes are
blocked, and `check`, `audit` and `installer` must pass. **Direct pushes are
refused** — CI runs on push, so a new commit has no checks to read and the push
is rejected.

```bash
git switch -c some-change
# … work, and bump the version as above …
git push -u origin some-change
gh pr create --fill
gh pr checks --watch
gh pr merge --squash --delete-branch
```

There are no bypass actors, deliberately: an owner exemption restores direct
pushes for emergencies and makes the rule advisory, which is how most branch
protection ends up meaning nothing. `docs/github-about.md` holds the settings
and the reasoning.

## Deploying

Build in the checkout, rsync to `/opt/reboot-remote`, restart the units:

```bash
cd apps/api && npx nest build
cd ../web && npx next build
sudo rsync -a --delete apps/api/dist/ /opt/reboot-remote/api/dist/
sudo rsync -a --delete --exclude 'apps/web/.next/static/' \
  apps/web/.next/standalone/ /opt/reboot-remote/web/standalone/
sudo rsync -a apps/web/.next/static/ \
  /opt/reboot-remote/web/standalone/apps/web/.next/static/
# `public/` is NOT part of the standalone output and must be copied too —
# without it every documentation screenshot 404s.
sudo rsync -a --delete apps/web/public/ \
  /opt/reboot-remote/web/standalone/apps/web/public/
sudo cp version.json CHANGELOG.md /opt/reboot-remote/
sudo chown -R reboot:reboot /opt/reboot-remote/api/dist /opt/reboot-remote/web/standalone \
  /opt/reboot-remote/version.json /opt/reboot-remote/CHANGELOG.md
sudo systemctl restart reboot-remote-api reboot-remote-web
```

**A schema change needs two more steps**, or the API throws
`Unknown field ... on model ...` at runtime: the deploy target has its own
`node_modules`, so the Prisma client there is generated from the schema that was
present at install time, and `dist/` does not carry it.

```bash
cd apps/api && DATABASE_URL=... npx prisma migrate deploy   # apply the migration
sudo rsync -a apps/api/prisma/ /opt/reboot-remote/api/prisma/
cd /opt/reboot-remote/api && sudo npx prisma generate       # regenerate the client there
sudo chown -R reboot:reboot /opt/reboot-remote/api/prisma /opt/reboot-remote/api/node_modules/.prisma
```

**Once signed releases are set up on the host** (`deploy/release/rem0te-signed-setup.sh`,
0.37), the last step of every deploy is:

```bash
sudo rem0te-signed-publish     # builds HEAD via git archive, signs, verifies, publishes
```

**When a release changes `deploy/release/`**, re-install the signing commands
first: `sudo ./deploy/release/rem0te-signed-setup.sh --no-publish` (it keeps
every key and the repository). From 0.223 publish refuses until you do (§218);
before that an old command published without the new targets — 0.204's Linux
and macOS installers went unsigned that way.

It builds the agent from the checkout's **committed** HEAD, so commit (and
bump the version) before deploying. The same version and commit again is a
no-op; an older version is refused. `sudo rem0te-signed-status` shows what is
published and when the timestamp expires.

Client chunks are **added, never deleted** — that is what the `--exclude` and the
second rsync are for. Next.js requests chunks by content hash, and deleting the
previous build's files 404s every browser that already had the app open.

## Things that will bite you

- **The deploy target is not a git checkout.** `/opt/reboot-remote` has no
  `.git`. Build in the source tree.
- **The API's runtime dependencies live at the target, installed by npm**, in
  `/opt/reboot-remote/api/node_modules` with its own `package.json` and
  `package-lock.json`. `dist/` carries none of them. So when a production
  dependency moves, rsyncing `dist` alone ships new code onto old libraries —
  and it only breaks on the *next restart*, which may be an unattended reboot
  hours later.

  This is the same trap as the Prisma client below, one level up. That target
  manifest is **generated, not copied** — `apps/api/package.json` cannot be
  used as-is, because its devDependencies carry an eslint 9 / `@eslint/js` 10
  peer conflict that pnpm tolerates and npm refuses, so `npm install
  --omit=dev` dies on dependencies the target will never install. When
  `apps/api/package.json` dependencies change:

  ```bash
  pnpm deploy:manifest -o /tmp/prod-package.json          # generate
  cd /tmp && npm install --omit=dev --package-lock-only   # must exit 0
  sudo cp /tmp/prod-package.json /opt/reboot-remote/api/package.json
  cd /opt/reboot-remote/api && sudo npm install --omit=dev
  ```

  `scripts/check-target-manifest.mjs` (CI, §185) does that resolution and
  compares it with pnpm's tree: an open-ended override let npm take
  path-to-regexp 9 where pnpm had 8, and 0.195.1 failed to start at the
  target. Run it before a deploy that moves a production dependency.

  **Check that npm can resolve the tree before rsyncing anything**, because
  pnpm and npm disagree: pnpm is lenient about peer ranges and npm is not. A
  NestJS 12 bump passed all of CI under pnpm and was refused outright by npm at
  the target. And check the exit code, not the output — `npm install | tail`
  exits 0 whatever npm thought of it.

  The manifest was hand-maintained until v0.18.13 and had drifted a long way:
  the target was running zod 3.25, ioredis 5.10, helmet 7.2 and
  `@anthropic-ai/sdk` 0.52 while `dist` was compiled against zod 4, ioredis 6,
  helmet 8 and sdk 0.125. It also claimed `version: 0.3.6`. Nothing failed,
  because nothing compares the two. Generating it is what stops that.
- **Never `pkill -f 'node dist/main.js'`** — it matches the production API.
  Use PIDs.
- **Never commit `tools/windows-installer/trustroot/root.json`.** The tracked
  file is the `{}` placeholder. The owner's root of trust is written only into
  the `git archive` copy `rem0te-signed-publish` builds from. The command
  refuses to run if the checkout's copy, or HEAD's, is anything else, and §56
  fails CI on it. A committed root goes to GitHub with the next push.
- **Every capture script seeds demo businesses and computers.** Point them at a
  scratch database, never a live one — see *Capturing media* below. `output:
  'standalone'` bakes the Next rewrite destination in at build time, so
  `INTERNAL_API_URL` at runtime is ignored; patch `server.js` and
  `routes-manifest.json` in a **copy** of the build, not the build itself.
  From Next 16.5 (0.168) only `routes-manifest.json` carries it; patch every
  file that does.
- **The API sweeps `isOnline` from staleness.** A demo database seeded twenty
  minutes before a capture has already drifted: machines seeded online start
  reporting Offline and the dashboard stops agreeing with the inventory. Run
  `prisma/_docs-demo-refresh.ts` immediately before capturing.
- **`EndpointStatus.OFFLINE` is a dead enum value.** Nothing in the API writes
  it. Enrolment lifecycle is `status`, connectivity is `isOnline`, and the
  dashboard counts `ACTIVE` rows and derives offline from the flag — so marking
  a disconnected machine OFFLINE hides it from the totals entirely.
- **Generated PowerShell has no PowerShell to check it on the host.**
  `RustdeskService.joinPs()` refuses the mistakes that are not visible to a
  brace count; add to it rather than eyeballing. For a real parse, unpack the
  portable `powershell-<v>-linux-x64.tar.gz` release into a scratch directory
  (nothing is installed) and run
  `[System.Management.Automation.Language.Parser]::ParseFile()` over a script
  generated from `dist`. 0.18.22's installer changes were checked this way.
- **`ActivityLog` rows are sealed (0.28).** A trigger refuses any UPDATE of a
  sealed row except nulling `tenantId` / `customerId` / `actorId`, and
  `seq` is a BigInt — `JSON.stringify` on a raw Prisma row throws unless
  `common/bigint-json` is imported (the API and worker entry points do).
  Test clean-ups that `DELETE` audit rows are detected as deletions: on a
  scratch database the chain reports them for good, which is expected; never
  run them against production.
- **The monitoring sweep acts on every alert in the database** (every 60 s;
  `MONITOR_SWEEP=off` stops it). A scratch API pointed at a database with
  demo or fixture alerts will resolve, group and notify them. Run the docs
  stack's API with `MONITOR_SWEEP=off`, and never give a scratch database a
  notification policy with a real destination.
- **`STALE_SWEEP=off` must never be set in production.** It stops the
  every-minute sweep that marks computers offline, so no machine would ever go
  offline again. It exists for test stacks whose agent-silent fixtures need a
  lasting `isOnline` with no hbbs to keep it (`e2e-polish.mjs`, `e2e-ui.mjs`).
  From 0.284 the same tick writes the daily availability history (§291), so
  with it off every day reads as unobserved.
  The same goes for `SNAPSHOT_SWEEP=off`, which silently stops the automatic
  Processes / Services / Network snapshots.
- **`AGENT_AUTO_UPDATE=off` and `SNAPSHOT_QUIET=off` are test or diagnostic
  switches (0.36).** `AGENT_AUTO_UPDATE=off` stops the heartbeat handing
  outdated agents an update flag. `run-e2e.sh` and `e2e-ui.mjs` set it so other
  suites' outdated fixture agents are not asked to reinstall; in production
  the setting belongs in *Settings → Client updates*, which is audited, not in
  a unit file nobody reads. Using it to defer the first round after a deploy
  is fine, but take it out afterwards. `SNAPSHOT_QUIET=off` restores 0.35's
  three snapshot-schedule reads on every heartbeat; it exists to benchmark the
  quiet window (`bench-heartbeat.mjs`) and costs about three transactions per
  heartbeat for nothing.
- **A maintenance window is not containment.** `MonitorSuppression` only
  holds notifications (and ClientSt0r's `alert.raised`); it never touches
  `ContainmentPause`. Keep them apart — §17 checks it.
- **`MSA_GRANTS=on` must not be set in production until build step 4
  ships (0.71).** It turns on Managed Secure Access grants: a Platform Admin
  can then issue a signed session grant (with a one-time RustDesk password)
  and hand it to a computer's signed agent over `POST /msa/agent/poll`. No
  agent in 0.71 polls or enforces one, and the grant key is not yet in the
  signed release metadata, so on a live server it only creates a key and rows
  that mean nothing. It is exact (`'on'`, nothing else) and is not a console
  setting. Test stacks set it per suite (`e2e-msa-grants.mjs`).
- **The browser suite runs axe on every page it opens (0.98)**, against
  `apps/web/scripts/a11y-baseline.json`, which is zero. Fix the page, never
  the baseline: a new rule on a page fails the run. A scrolling box is a
  `ScrollRegion`, a control needs a linked label or `aria-label`, and stale
  or inactive text says so in words rather than fading (`opacity-60` puts
  muted text under 4.5:1). `unit-a11y.mjs` fails a token text pair under
  4.5:1.
- **hbbs logs nothing when a connection fails.** Use
  `deploy/scripts/hbbs-probe.py <id>`. Note it sends a real punch-hole, so the
  endpoint will dial the relay as a side effect.

## Standalone first, shared design, optional integration

This is permanent (the owner's UI/UX directive of 2026-11-25, §2 and §35), and
standalone operation is release-blocking. The detail is in `docs/ux/`; the
rules a change is checked against are
[`docs/ux/STANDALONE_REQUIREMENTS.md`](docs/ux/STANDALONE_REQUIREMENTS.md).

- **Rem0te is complete on its own.** Installer, database, sign-in and
  recovery, users, customers, permissions, endpoints, monitoring, remote
  support, automation, patching, the approval signer, agent updates, the API,
  AI settings, notifications, reports and docs never come to need ClientSt0r,
  a PSA, MSPZero, Agit8or Connect or a shared identity provider. Nothing is held
  back to encourage pairing.
- **Nothing that cannot work is drawn.** With an integration not configured
  at all, its controls are absent: no disabled button on every row, no empty
  card, no "not configured" banner, no upsell. Configured but unusable right
  now (paused, unmapped, unreachable, not offered by the peer) keeps the
  control with its reason. Decide from the server's own status (`connector`,
  the timeline `code`, AI `enabled`), never a browser guess. Every integration
  stays findable in Settings.
- **A peer's failure never blocks local work.** Bounded timeouts on every
  outbound call, no page waiting on a peer to render, one error in the section
  that asked, stale external data labelled with its age. Disabling or removing
  an integration deletes no local history or audit evidence.
- **A peer requests and records; Rem0te authorizes, approves, executes and
  reports.** No UI change may suggest otherwise, and no outage relaxes
  approval, signing, revocation or containment.
- **Shared design is a development-time reference.** ClientSt0r publishes the
  MSPZero specification (`docs/ux` in its repository); record the adopted
  commit in `docs/ux/CLIENTST0R_HANDOFF.md`. Never load CSS, fonts, icons or
  scripts from another application or a CDN at runtime, never edit
  ClientSt0r's repository, and file anything that touches the protocol in
  `INTEGRATION_COORDINATION.md` as a proposal first. New code adds no hex
  colour, no `amber`/`yellow`/`orange`/`emerald` status colour (use
  `text-status-*`, `bg-status-*-soft`, `bg-status-*-base`), no text under
  12 px and no `window.confirm` (ask with `useConfirm()`; a status is a
  `StatusBadge` with a word) (`docs/ux/SHARED_DESIGN_SYSTEM.md` §3). From
  0.99 `scripts/check-design-tokens.mjs` (CI) enforces it: those counts sit
  under ceilings in `scripts/design-drift.json` that may fall, never rise,
  and `globals.css` must agree with `docs/ux/design-tokens.json` except the
  deviations it lists with their reasons. The showcase is `/admin/ux`.
- **Usability never removes a security step.** Click counts in
  `docs/ux/WORKFLOW_BENCHMARKS.md` count step-up, approvals and consent
  separately; none is skipped to meet a target. A UI that works is not
  evidence that a feature is production-ready (`docs/readiness.md`).

`docs/ux/` is maintainer and cross-project material and is not in the in-app
docs bundle (`gen-docs-bundle.mjs` reads only `docs/*.md`); a bundled page that
links into it uses the GitHub URL.

## Every feature carries a security contract (0.324, §344)

Every new feature, and every change that adds a route, a job, an agent
action, an outbound call or a stored secret, defines in its pull request:
its **authorization** (capability, object scope, step-up or signed
approval), its **input contract**, its **side effects** and audit, its
**failure behaviour**, its **secret handling**, and the **tests** that prove
them, with where CI runs them. The template is
[`docs/feature-security-contract.md`](docs/feature-security-contract.md),
which also lists the approved interfaces (`@RequireCapability`,
`@ObjectScope`, `@StepUp`, `@RateLimit`, `common/secret-box.ts`, the signed
action catalog, `security/outbound-inventory.json`), the test commands and
the decision rules (deny by default, the server decides, fail closed). The
pull request template, [`.github/pull_request_template.md`](.github/pull_request_template.md),
has the section to fill in.

- **Generated code and AI edits get the same controls**: the same contract,
  tests, scanners and review. Nothing is exempt because a tool wrote it.
- **Exceptions** are one rule at one place in `.scan-exceptions.json`, with
  justification, evidence, scope, owner and review date (§219). An invariant
  is changed only with the owner's agreement, in its own commit.
- **What CI checks**: §344 that the templates exist and are referenced;
  `security/stack-profiles.json` and `security/control-matrix.json`
  (`node scripts/gen-security-matrix.mjs --check`, §346) which checks run for
  each stack and which tests CI runs for each control; every tracked file is
  in a category of `security/file-inventory.json`
  (`node scripts/security-file-inventory.mjs --check`, §347: regenerate it
  when you add, move or remove a file). `scripts/release-decision.mjs`
  (§345) writes an advisory release decision record on pushes to `main`; it
  gates nothing.
- **Public files** name no private paths, hosts, other projects' internals,
  findings or provider details.

## Security invariants

```bash
node scripts/check-security-invariants.mjs
```

Static checks for protections that have failed silently before: a rate-limit
decorator naming a throttler that is not configured, a pre-MFA token being
accepted as a session, the device heartbeat trusting a RustDesk ID, an
unrestricted `fail2ban-client` sudo grant, the launcher trusting a link's API
address, and read-test-write on single-use tokens. Each one was a real finding
in the 0.13.0 review; none of them threw, logged, or failed a test.

**The detail is [`docs/security-invariants.md`](docs/security-invariants.md)**:
every section from the 0.18.22 review's checks to the newest `§n`, the reversals
the owner asked for, and each section's behavioural proof. A `§n` named in this
file, a changelog or a comment is a section of that page. Read the section
before changing anything it covers, and add or change a release's `§n
(0.x)` paragraph there, in the same commit as the check: the script reads
those paragraphs from that page, by their opening.

Rules from those sections that apply to every session, wherever you are working:

- **Never set these in production**: `STALE_SWEEP=off`, `SNAPSHOT_SWEEP=off`,
  `SSO_SESSION_SWEEP=off` (§72), `TERMINAL_SWEEP=off` (§87),
  `ACTION_RETRY_SWEEP=off` (§110), `SESSION_RECORDING_SWEEP=off` (§265:
  recordings would never expire), `NETWORK_MONITOR_SWEEP=off` (§273: no
  network monitor would ever be checked again),
  `CONNECT_SYNC_SWEEP=off` (§275), with which no Agit8or Connect event would
  be delivered and no scheduled preview run, and `DEVICE_DUPLICATE_SWEEP=off`
  (§290: a re-imaged machine would never again be suggested as a duplicate),
  and `INVENTORY_SNAPSHOT_SWEEP=off` (§292: no daily inventory snapshot, so the
  device-count history would stop). `MSA_GRANTS=on` stays off in
  production (§81–§83).
- **Never point a test at a real outside service**: an AI provider, a PSA, a
  warranty vendor, a vulnerability feed, an MDM provider or a real ClientSt0r.
  Every one has a loopback stand-in, read only under `NODE_ENV=test`.
- **Run fixture-writing suites against a scratch API and database**, never port
  3001 or a live database.
- **The API refuses to start** with `LAUNCHER_TOKEN_SECRET` equal to
  `JWT_SECRET`, or with any secret that breaks `config/secret-rules.ts` (§173,
  §176). Check `api.env` before deploying.
- **Changing an invariant's list** (a catalog action, an allowlisted service,
  a step-up key) changes the script's list in the same commit. Never edit a
  check to make a change pass.

CI runs it on every push and pull request, alongside `check-versions.mjs`.

## Docs

`docs/README.md` is the index, and the same pages are compiled into the app at
`/docs` by `apps/web/scripts/gen-docs-bundle.mjs`, which runs as `prebuild`.
**A new page must be added to that script's `ORDER` list or the build fails** —
deliberately, because a page that silently never appears is how the
documentation came to be invisible in the first place.

`docs/API-REFERENCE.md` is generated: `node scripts/gen-api-reference.mjs`.
Verify it with `--check <file of RouterExplorer lines>`; it must match the
runtime route table exactly. When behaviour changes, the page that describes
it changes in the same commit — `docs/connecting.md`, `docs/clients.md`,
`docs/updates.md`, `docs/troubleshooting.md`, `docs/architecture.md`. The in-app
copy at `/help` is separate and also needs updating.

## Capturing media

Two audiences, two toolchains, and they do not share files:

| Script | Writes | Consumed by |
|---|---|---|
| `apps/web/scripts/screenshots.mjs` | `docs/screenshots/` | The in-app docs at `/docs` — numbered-callout guide images (each one followed by a numbered key in the markdown) |
| `apps/web/scripts/capture-media.mjs` | `docs/images/github/` | The GitHub gallery, `docs/screenshots.md` |
| `apps/web/scripts/capture-video.mjs` | `media/raw/*.webm` | `scripts/build-video.sh` |
| `scripts/build-video.sh` | `media/*.mp4`, `media/poster*.png` | GitHub **release assets** |

**`media/` is gitignored and must stay that way.** Video binaries do not belong
in Git history; publish the finished files as release assets and link to them.
The rule is root-anchored (`/media/`) on purpose — a bare `media/` also matches
`docs/media/`, which holds the walkthrough transcript and captions and *is*
tracked.

**Never capture against production.** All three capture scripts refuse an
`https://` target or port 3000/443 outright (§18), `screenshots.mjs` also
refuses any database but `reboot_remote_docs`, and `prisma/_docs-demo-data.ts`
and `_docs-demo-monitoring.ts` refuse any database whose name is not
`reboot_remote_docs`. Masking is shared: `apps/web/scripts/capture-masks.mjs`. Those guards are the safety
net, not the plan — stand up the isolated stack described in
`docs/screenshots.md` ("Regenerating these").

**Themes come from the application's own store**, `localStorage.theme`, which
`ThemeProvider` turns into `<html class="dark">`. Never simulate a theme with a
CSS filter: the point of a theme screenshot is that it is the shipped theme.

**Masking happens in the DOM immediately before the shutter** and never writes
back to the database. It covers enrollment tokens, long hex secrets, RustDesk
IDs, public IP addresses, and any FQDN outside a small allowlist
(`mspreboot.com`, `github.com`, `rustdesk.com`, `example.com` are kept
deliberately). This is not belt-and-braces: the demo API reads the *real* host,
so the Security page names the live deployment's certificate domain and the
audit log shows whatever addresses the demo data carries. Both were caught by
masking, not by review.

Credentials are passed as environment variables — never written into a script,
a manifest, or the repository. `docs/images/github/manifest.json` records the
route, theme and viewport behind every image and is safe to commit.

`docs/screenshots.md` is excluded from the in-app docs bundle (`NOT_IN_APP` in
`gen-docs-bundle.mjs`) because its images live in `docs/images/github/`, which
that script does not mirror — bundling it would put 31 broken images inside
`/docs`.

## Security assurance

Follow [MSZ-SDS v1.0](SECURITY-ASSURANCE.md) alongside existing project engineering requirements. Do not weaken security gates or accept findings without documented scope, compensating controls and expiry. Treat AI-generated changes as untrusted until reviewed and tested. Record commit-specific evidence and disclose limitations; never claim independent certification or binary provenance from a source-only scan.
