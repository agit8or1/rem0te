# Publishing a release (maintainer page)

*0.322, §341. A maintainer page: it is not in the in-app documentation
(`NOT_IN_APP` in `apps/web/scripts/gen-docs-bundle.mjs`).*

The owner publishes releases; nothing else does. No script, workflow or
agent in this repository creates, tags, drafts, edits or publishes a GitHub
release. This page gives the owner the exact steps, from choosing the commit
to checking what the release ended up with. [releases.md](releases.md)
describes the channel and the evidence bundle.
[release-verification.md](release-verification.md) lists every distributed
format and how a user checks each one.

## Where things stand (read-only, 2026-12-30)

| What | State | How it was read |
|---|---|---|
| Production | v0.233.8, commit `edd87690cdd6c11f9c04415d069af3651b1df19d` | The deployed version (not observed directly for this page) |
| Latest published release | v0.191.2 (2026-12-11), tag at `9bd8bf31704b946d16980787063b5f2dc19b8f6e`. Assets: its SBOM and five videos. No `SHA256SUMS`: the only `release-assets.yml` run failed at that step | `gh release list`, `gh release view v0.191.2` |
| Drafts | 157, from v0.104.0 to v0.224.0, created 2026-12-17. Each has `evidence.json`, `sbom.cdx.json` and `SHA256SUMS` from `release-evidence.mjs`. A draft has no tag: `v0.224.0` does not exist as a tag | `gh release list --limit 200`, `gh api repos/agit8or1/rem0te/git/ref/tags/v0.224.0` (404) |
| `main` | 0.238.10 | `version.json` on `main` |
| The `cs-r*` integration stack | 0.322 and earlier, **unreleased**, not merged into `main` | This branch |
| Security advisories | None published | `gh api repos/agit8or1/rem0te/security-advisories` (empty list) |

## 1. Choose the commit

**A release comes from `main`, after the stack has merged.** Never publish
from a `cs-r*` branch, a feature branch or a draft's old target. Every one of
these fixes needs the merge first. The fixed `release-assets.yml` (0.320), the
release-notes generator (0.322) and the 0.322 step-up defaults all live only
on the stack until then.

1. Wait until the stack's pull request is merged into `main` and its required
   checks (`check`, `audit`, `installer`) have passed on the merge.
2. Read the commit and its version from GitHub, not from a working tree:

   ```bash
   SHA=$(gh api repos/agit8or1/rem0te/commits/main --jq .sha)
   gh api "repos/agit8or1/rem0te/contents/version.json?ref=$SHA" --jq .content | base64 -d
   ```

3. In a clean checkout of exactly that commit, check that the five version
   strings agree and that the changelog has the section:

   ```bash
   git fetch origin && git switch --detach "$SHA"
   node scripts/check-versions.mjs
   ```

The tag is `v<version>` from that `version.json`, for example `v0.322.0`. The
target is the full `$SHA`, never a branch name: a branch moves.

## 2. Build the evidence bundle and the notes

Both run offline and write only under the directory you give them:

```bash
V=0.322.0                                  # from version.json at $SHA
node scripts/release-evidence.mjs "$V"     # release-evidence/<V>/ (releases.md)
node scripts/release-notes.mjs --from 0.191.2 --to "$V" \
  --published-through 0.191.2 --headings-only --out "/tmp/rem0te-$V-notes.md"
```

`release-notes.mjs` reads `CHANGELOG.md` and covers every version after
`--from` up to `--to`. It puts **security fixes first**: each `### Security`
subsection, and each paragraph naming a GHSA or CVE identifier or starting
"**Security". **Upgrade notes** come next. Then come the versions themselves.
It marks every version above `--published-through` as *(unreleased)*.
`--include-unreleased` adds the changelog's `[Unreleased]` section, labelled as
not part of the release. A GitHub release body holds at most 125,000
characters. From v0.191.2 the full text is over 1 MB, so `--headings-only`
lists each version by its heading and leaves the full entries to
`CHANGELOG.md`. Read the notes before using them: the grouping matches words
and markers, not meaning.

## 3. Create and publish the release (the owner)

```bash
gh release create "v$V" --repo agit8or1/rem0te --target "$SHA" \
  --title "v$V <Codename>" --notes-file "/tmp/rem0te-$V-notes.md" --draft
gh release upload "v$V" --repo agit8or1/rem0te \
  "release-evidence/$V/evidence.json" "release-evidence/$V/sbom.cdx.json"
```

Look at the draft on GitHub, then press **Publish**. Publishing creates the
tag `v$V` at `$SHA`. A tag created in advance must point at `$SHA`:
`git rev-parse "v$V^{commit}"`. Tags are lightweight today
([releases.md](releases.md)). Mark it *Latest* only if `$V` is newer than every
published release.

Do not attach the evidence bundle's own `SHA256SUMS`. The workflow below
replaces `SHA256SUMS` with one covering every asset on the release.

## 4. What `release-assets.yml` attaches

Publishing fires `.github/workflows/release-assets.yml` (`release:
published`). For a release event GitHub runs the copy of the workflow **at
the tagged commit**. A release from `main` after the merge therefore runs the
0.320 copy. The job:

1. refuses a tag that is not `vX.Y.Z`;
2. checks out the tag;
3. writes the CycloneDX SBOM of the production dependencies,
   `rem0te-<tag>.cdx.json` (`scripts/sbom.mjs`);
4. writes the source archive, `rem0te-<tag>-source.tar.gz`, with `git
   archive` of the tag, and checks that the tag is the checked-out commit;
5. records a build-provenance attestation and an SBOM attestation (Sigstore,
   keyless, through GitHub's attestations API) for both files;
6. uploads both, then downloads every asset on the release and writes
   `SHA256SUMS` over all of them, refusing to continue unless both of its own
   files are listed;
7. attests `SHA256SUMS` and attaches it. That attestation records which
   digests the workflow saw; it does not mean the workflow built the videos or
   anything else a person uploaded.

It runs with `contents: read` except this one job (`contents: write`,
`id-token: write`, `attestations: write`). A manual run is allowed only from
`main`:

```bash
gh workflow run release-assets.yml --repo agit8or1/rem0te --ref main -f tag="v$V"
```

Use the manual run when the release event's run failed, or for a release
whose tagged commit carries an older copy of the workflow.

**Static check on 2026-12-30 (0.322, local, not a CI result).** The YAML
parses. Every `uses:` is pinned to a full commit, and every `run:` block
passes `bash -n`. No `run:` block puts an expression into the shell. The
upload, download and checksum steps ran against a stub `gh` on a throwaway
repository with an extra uploaded file: `SHA256SUMS` listed all three and
`sha256sum -c` passed. actionlint was **not run**, because it is not
installed on the host. The workflow has not run on a real release since
v0.191.2.

## 5. Verify the published release

```bash
T="v$V"; W=agit8or1/rem0te/.github/workflows/release-assets.yml
mkdir "/tmp/verify-$T" && cd "/tmp/verify-$T"
gh release download "$T" --repo agit8or1/rem0te
sha256sum -c SHA256SUMS
gh attestation verify SHA256SUMS --repo agit8or1/rem0te --signer-workflow "$W"
gh attestation verify "rem0te-$T-source.tar.gz" --repo agit8or1/rem0te --signer-workflow "$W"
gh attestation verify "rem0te-$T-source.tar.gz" --repo agit8or1/rem0te --predicate-type https://cyclonedx.org/bom
gh attestation verify "rem0te-$T.cdx.json" --repo agit8or1/rem0te --signer-workflow "$W"
```

Every line must succeed. Then check that the source archive is the tag:

```bash
mkdir a b && tar -xzf "rem0te-$T-source.tar.gz" -C a
git -C /path/to/checkout archive --prefix="rem0te-$T/" "$T" | tar -x -C b
diff -r a b && echo identical
```

If the release event's run is missing or failed, see *Actions → Release
assets*, then rerun it by hand from `main` (above) and verify again. Record the
run in `security/trust-inputs.json` (`release.assets-workflow`) with its run
URL, and regenerate with `node scripts/gen-trust.mjs`.

## 6. The stale drafts

The 157 drafts (v0.104.0 to v0.224.0) were made by the backfill of
2026-12-17. What happens to them is the owner's decision. Whatever is decided:

- **Do not publish one by accident.** Publishing a draft creates its tag at
  its old target. It also becomes *Latest* unless `--latest=false` is given,
  and it fires `release-assets.yml` from that old commit. Before 0.187 that
  commit has no such workflow. From 0.187 to 0.319 its copy fails at the
  `SHA256SUMS` step. Each of these versions is older than production
  (v0.233.8).
- **To keep one as history**, publish it with `--latest=false`, then attach
  its assets with the manual run from `main`.
- **To remove them** (the changelog keeps every entry, and each draft's
  evidence can be rebuilt with `release-evidence.mjs`). This is irreversible
  for the drafts themselves. No tag exists, so no tag is removed:

  ```bash
  gh release list --repo agit8or1/rem0te --limit 300 --json tagName,isDraft \
    --jq '.[] | select(.isDraft) | .tagName'          # review the list first
  gh release delete v0.104.0 --repo agit8or1/rem0te --yes   # one at a time
  ```

## 7. After publishing

- If the release fixes a reported vulnerability, publish its GitHub Security
  Advisory with the affected and fixed versions, once the reporter agrees.
  That is the owner's commitment of 2026-12-30
  ([SECURITY.md](../.github/SECURITY.md#commitments)). The first one moves
  `commitment.security-advisories` in `security/trust-inputs.json` from
  *unknown* to evidenced.
- Update the release rows of `security/trust-inputs.json` and regenerate
  (`node scripts/gen-trust.mjs`).
- The *Updates* page and the in-app update check compare installed versions
  with the latest published release, so they change only after publishing.
