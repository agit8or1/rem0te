# Development status: how it is measured

Rem0te reports its progress as **three separate indicators**, each from the
same feature inventory, [`docs/roadmap.json`](https://github.com/agit8or1/rem0te/blob/main/docs/roadmap.json).
They are never combined into one figure, because they answer different
questions:

| Indicator | Answers | Counts |
|---|---|---|
| **Development completion** | How much of the current release is built? | The implementation, whether or not it has been tested |
| **Testing and validation** | How much evidence is there that it works? | Automated tests CI runs, and runs on real machines |
| **Production readiness** | How much of it is proven where it matters? | Lab runs on real machines, and production use |

The figures appear in the README's card, [ROADMAP.md](https://github.com/agit8or1/rem0te/blob/main/ROADMAP.md),
`docs/dev-status.json` and *Admin → System status* in the console. All of
them are generated from the inventory by `scripts/dev-status.mjs`. None is
edited by hand.

## Grading one feature

Each roadmap item is one feature, counted once. An item that runs on the
agents is graded separately on each platform it names (Windows, Linux,
macOS). Each item, or each platform of one, carries three grades.

**Implementation:**

| Grade | Credit | When |
|---|---|---|
| Complete | 100% | Fully built. Not yet tested, not yet reviewed or accepted, or with minor or cosmetic bugs: still complete |
| Substantially built | 75% | Built, but a real piece of functionality is missing or there is a major defect |
| Partly built | 50% | About half of it is built |
| Early | 25% | A first part is built |
| Not started | 0% | Nothing is built. Placeholders, mock implementations, empty interfaces and stubs count as not started |

A feature is **never** graded down because it has not been tested,
security-reviewed, documented or formally accepted. Those are the other two
indicators.

**Testing:**

| Grade | Credit | When |
|---|---|---|
| Validated | 100% | Proven on a real machine: in production use, or a recorded lab run |
| Automated tests | 50% | Unit, API, simulation or browser tests exercise it, and CI runs them on every push |
| Not tested | 0% | Nothing exercises it |

**Readiness:**

| Grade | Credit | When |
|---|---|---|
| In production | 100% | In production use, with evidence |
| Lab-proven | 50% | Proven in a controlled lab run on a real machine, not yet in production use |
| Not ready | 0% | Neither |

The evidence levels are [readiness.md](readiness.md)'s. "Lab" is a
controlled run on a real machine; simulation, API and unit tests are
automated tests, not validation.

## The figures

- **Each indicator is the mean credit over the current release's items.** An
  item on several platforms counts once, as the mean of its current
  platforms: a feature built on Windows and half built on Linux is 75%.
- **Platform and area figures** use the same means, over that platform's
  (item, platform) pairs or that area's items.
- **Percentages are rounded down.**

## The current release and the future

An item, or one platform of one, is either `current` or `future`. Future
work is listed in the roadmap with its reason and left out of all three
figures, so writing down long-term plans never lowers the current release's
numbers. It covers future releases, optional enhancements, aspirational
features and long-term roadmap phases.

Moving an item to the future is a roadmap change like any other. It needs a
`scopeReason`, and it is named in the changelog's `Roadmap:` line, so a
reviewer sees it. The reconciliation check does not allow an item to be
removed at all.

## Checks that keep it honest

The validator in `scripts/dev-status.mjs` refuses a roadmap whose claims are
not supported:

- **Automated tests** must name their test files. Each must exist, and CI
  must run it: named in `.github/workflows/ci.yml` or `scripts/run-e2e.sh`.
- **Validated** testing needs lab or production readiness, and lab or
  production readiness needs validated testing. A real machine is the only
  evidence for either.
- **Not started** carries no tests and no readiness, so a stub cannot be
  counted as tested.
- **Lab or production readiness** needs at least a substantial build.
- **Future scope** needs a reason. Two items may not share a title, so a
  feature is not counted twice.

`scripts/roadmap-reconcile.mjs` compares every push with the commit it builds
on:

- no item is removed;
- an item built in full, or in production, that goes lower needs a
  `reopened` reason;
- every item added or regraded is named in the changelog's `Roadmap:` line.

## Automation

On every push and pull request, CI's required `check` job and the
*Development status* workflow validate the inventory, recalculate every
figure and fail when a generated file (README, ROADMAP.md, the card, the
JSON, the console's copy) disagrees with it. On `main`, out-of-date files
are opened as a pull request by the workflow, never pushed directly.

The automation calculates, and it does not grade. It cannot tell from the
code whether a feature works on a real machine, so a person changes a
grade, in the same commit as the work, with the evidence named. The
automation only refuses grades the evidence does not support.

## Changing a grade

1. Edit the item in `docs/roadmap.json`: `implementation`, `testing`
   (with `tests`), `readiness`, a `note` saying what the evidence is.
2. Run `node scripts/dev-status.mjs` and commit the generated files with the
   work.
3. Name the item in the release's `Roadmap:` changelog line.
4. `node scripts/dev-status.mjs --check` and `node scripts/roadmap-reconcile.mjs`
   must pass before you push.

## History

Before 0.107 the roadmap had one status per item, and an item counted only
when it was *verified complete* on a real machine. Built and tested features
awaiting a real machine counted as 0, so the one figure (38% at 0.106.1)
measured validation rather than development. 0.107 split it into these three
indicators and regraded every item from the code and its evidence.
