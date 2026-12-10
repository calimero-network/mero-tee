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

A failed run is re-run (it reuses its reservation while nothing is published). A run
cancelled while it waited for the lock is re-run the same way. A
candidate that is dropped is never promoted; the next bump takes the next number.

### Release branches

A push of a version bump to `release/X.Y` cuts a candidate the same way: the number comes
from the same allocation, and the images keep the release names (no `-dev` family). Its
signatures name `refs/heads/release/X.Y`, which mdma and merod accept only once they pin
`^refs/heads/(master|release/[0-9]+\.[0-9]+)$` (release process phase 0 item 14); until
then a release-branch candidate cannot be booted or pinned. Release mero-kms refuses a node
release of its number built on another branch (`check-node-release-commit.sh`).

## 2. Staging

Staging's manager (`manager.staging.cloud.calimero.network`) pins the candidate:
operator console, Releases, pin `X.Y.Z` (`POST /api/ops/releases/X.Y.Z/approve` pins it and
schedules the rollout). Each mdma has its own database, so this pin is staging's only.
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
  releases non-pre-releases (the umbrella Latest when it is the highest) and fails if
  any asset digest changed. Signatures still name the master push run that built them.
- `Promote - catalog` writes production's row in `compatibility-catalog.json`.

Then pin `X.Y.Z` in production's manager. A re-run of a half-finished promotion resumes it.

## Settings this needs

- Environment `release-promotion`: required reviewers (the release owners), prevent
  self-review, deployment tag policy `[0-9]*.[0-9]*.[0-9]*`.
- `RELEASE_TOKEN` must be able to create tags (the reservation) and edit releases.
