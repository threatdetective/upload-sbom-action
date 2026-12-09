# Releasing

Consumers run this action straight from a git ref, so **the commit a tag
points at is the release**. The process below makes sure that commit has
passed CI, contains a `dist/` built from its own source, and was reviewed
on `main` before any tag exists.

## Versioning

- `vX.Y.Z` tags are immutable. A version is never re-tagged or reused.
- The major tag (`v1`) is moved to the newest `v1.Y.Z` by the release
  workflow. Never move it by hand.
- Bump the **major** version for anything that can break an existing
  workflow: removing or renaming an input or output, changing a default,
  or rejecting input that used to be accepted.

## Steps

1. **Open a pull request** that sets the new version in `package.json`
   (`npm version <X.Y.Z> --no-git-tag-version`) and adds a section for it
   to `CHANGELOG.md`, written for people who use the action. Run
   `npm run all` and commit `dist/` if it changed.
2. **Merge it** once the `check` (CI) and `test` (integration) jobs pass.
3. **Run the Release workflow** from the Actions tab, on `main`, entering
   the version without the `v`. It re-runs CI on that commit and checks
   that the version matches `package.json` and has not been released
   before. It then creates a **draft** release. No tag exists yet.
4. **Review and publish the draft** on the Releases page. Replace the
   generated notes with the version's `CHANGELOG.md` section and tick *Publish this Action to the GitHub
   Marketplace*. Publishing creates the `vX.Y.Z` tag.
5. **Confirm the Release workflow ran again** for the published release.
   It re-verifies the tagged commit (CI, on `main`, version matches) and
   then moves `v1`. Check that `v1` now points at the new commit.

Pre-releases (for example `v1.2.0-rc.1`) can be published by hand; the
workflow leaves the major tag alone for anything that is not `vX.Y.Z`.

## If something goes wrong

- **The draft step fails**: nothing was published. Fix the cause and run
  the workflow again.
- **Verification fails after publishing**: `v1` was not moved, so
  consumers on `@v1` are unaffected. Do not re-tag. Fix forward with a
  new patch version, and mark the bad release as a pre-release or delete
  it.
- **A bad release reached `v1`**: ship a fixed patch release, which moves
  `v1` forward. This is the only supported way to correct `v1`; tags are
  not moved backwards or reused.

## Repository settings this process relies on

These are configured in GitHub, not in this repository:

- **Branch ruleset for `main`**: require a pull request with at least one
  approval, and require both the `check` and `test` status checks.
- **Tag ruleset for `v*.*.*`**: block updates and deletions.
- **Tag ruleset for major tags (`v1`, `v2`, ...)**: restrict updates to
  the GitHub Actions app and repository admins.
- **Immutable releases**: enabled, so a published release and its tag
  cannot be altered.
- **Threat Detective trust policy for the integration test project**:
  limited to this repository.
