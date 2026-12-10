# Releasing mero-tee

mero-tee is on the platform line of the release process (v3.2): **cut, staging, promote**.
A release is built once, as a candidate; staging runs it; production runs only
what was promoted, and a promotion changes no file.

## 1. Cut a candidate

A candidate is cut by merging a version bump to `master`: `mero-tee/versions.json`
`imageVersion` (with `mero-kms/Cargo.toml` and `Cargo.lock`, which the version sync
guard keeps equal) and usually `merodVersion`. core's fleet-bump opens this PR
(`chore(image): bundle merod X.Y.Z-rc.N and cut a new image version`) after a core cut.

On merge:

- **Release mero-tee** (`release-node-image-gcp.yaml`) allocates the image number
  under the lock `mero-tee-image-number`
  (`scripts/release/node-image-gcp/allocate-image-version.sh`): `imageVersion` must be
  above every number a release has taken (`X.Y.Z`, `mero-tee-vX.Y.Z`, `mero-kms-vX.Y.Z`,
  candidates included) and is reserved by creating the tag `X.Y.Z` at the commit. A
  number already published is refused, so nothing replaces a published image; the run
  fails before building and names the number to set. The number is baked into the
  image and measured, so it is the commit's, never renamed.
- It builds, measures and attests the three profiles and publishes
  `mero-tee-vX.Y.Z` as a **GitHub pre-release**.
- **Release mero-kms** (`release-kms.yaml`) builds and probes the KMS images and
  publishes `mero-kms-vX.Y.Z` as a pre-release; the umbrella `X.Y.Z` is a pre-release too.
- Latest does not move and `compatibility-catalog.json` does not change.
- The release workflow that finishes last, when `X.Y.Z`, `mero-tee-vX.Y.Z` and
  `mero-kms-vX.Y.Z` are all published, proposes the staging pin in core
  (`propose-core-pin.yaml`, `scripts/release/propose-core-pin.sh`). It runs core's
  `scripts/release/pins.py stage` on core master and opens the PR
  `chore(pins): stage mero-tee X.Y.Z with core A.B.C-rc.K on staging` from
  `chore/pins-staging-X.Y.Z`. A second run updates that PR. If staging already has it,
  or staging is frozen on another branch, it only leaves a notice. Merging the PR runs
  core's `pin.yml`.

A failed run is re-run (it reuses its reservation while nothing is published). A run
cancelled while it waited for the lock is re-run the same way. A
candidate that is dropped is never promoted; the next bump takes the next number.

## 2. Staging

Staging's manager (`manager.staging.cloud.calimero.network`) pins the candidate:
operator console, Releases, pin `X.Y.Z` (`POST /api/ops/releases/X.Y.Z/approve` pins it and
schedules the rollout). Each mdma has its own database, so this pin is staging's only.
This manual pin stays until core's `pin.yml` applies the staging pin PR above.
Production's manager lists the candidate too, but must not pin it before promotion.

## 3. Promote

After staging ran the candidate and core promoted the merod it bundles:

```bash
gh workflow run promote.yaml -R calimero-network/mero-tee --ref X.Y.Z
```

- `Promote - check the candidate` checks the tag is on master, the three releases are
  published, the bundled merod's core release is promoted on the same commit, and
  verifies every signed asset (`scripts/release/verify-release-assets.sh`).
- `Promote - release` waits in the `release-promotion` environment. A second release
  owner approves it after checking staging ran the candidate. It makes the three
  releases non-pre-releases, setting only `prerelease=false` and an explicit `make_latest`
  (the umbrella Latest when it is the highest), never uploading, and fails if
  any asset digest changed. Signatures still name the master push run that built them.
- `Promote - catalog` writes production's row in `compatibility-catalog.json`.
- `Promote - propose the production pin in core` checks that `mero-tee-vX.Y.Z` and
  `mero-kms-vX.Y.Z` are releases, runs core's `pins.py promote`, and opens the PR
  `chore(pins): promote mero-tee X.Y.Z with core A.B.C to production` from
  `chore/pins-production-X.Y.Z`. Merging it runs core's `pin.yml`.

Until core's `pin.yml` pins it, pin `X.Y.Z` in production's manager by hand. A re-run of a
half-finished promotion resumes it.

## Settings this needs

- Environment `release-promotion`: required reviewers (the release owners), prevent
  self-review, deployment tag policy `[0-9]*.[0-9]*.[0-9]*`.
- `RELEASE_TOKEN` must be able to create tags (the reservation) and edit releases.
- The pin proposals: a GitHub App installed on `calimero-network/core` only, with
  contents: write and pull requests: write. Its App ID in the variable
  `RELEASE_PINS_APP_ID` and its private key in the secret `RELEASE_PINS_APP_PRIVATE_KEY`
  of this repository. Core must have `scripts/release/pins.py` on master.
