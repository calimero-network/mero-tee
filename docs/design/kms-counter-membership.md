# Design note: fixed membership for the KMS rollback counters

Status: **open, not implemented.** The attack below works against the current
mero-kms; `extra_genuine_replicas_cannot_acknowledge_a_raise_the_cluster_never_sees`
in `mero-kms/src/handlers/rollback_tests.rs` reproduces it and is `#[ignore]`d
until this ships. Builds on [the KMS design](gcp-tdx-kms.md) and the counters in
`mero-kms/src/counters.rs`.

## What merod relies on

merod 1.0 asks the KMS for `rollback/v1` and, when it is advertised, opens its
store only if the store's mark is at least the counter the KMS returns. The
counter defends against a host restarting a node on an older copy of its disk.
That holds only if **every read of the counter meets every raise the KMS
acknowledged**: a write acknowledged by a majority, and a read merged from a
majority, of one fixed set of replicas.

## The gap

The set is not fixed. A replica counts the answers of the URLs in
`MERO_KMS_PEERS`, and `kms-init` takes those from the `kms-peers` instance
metadata, which whoever runs the VMs writes. `MERO_KMS_REPLICAS` (baked, 5) fixes
only the **size** of a majority, not its **members**. Three facts make that
exploitable:

1. **Any number of genuine replicas can hold the root.** The join gives the root
   to any TD that measures "same as me". The image is public, so the host can
   start as many as it likes.
2. **Every root holder speaks for the cluster.** Counter messages are MACed under
   a key derived from the root, and each replica answers with a random replica id
   it picks at startup. Distinct ids prevent one replica behind two URLs from
   counting twice; they do not say that a replica belongs to the cluster.
3. **The host routes.** It writes `kms-peers`, the node's `kms-url`, the private
   DNS record behind it, and the VPC firewall.

## The attack

1. The cluster R0..R4 runs; a node raises its counter to mark 5.
2. The host starts S0..S2 from the release image, with `kms-peers` naming three
   R replicas and each other. They join (get the root) and sync their counters
   from the R majority, so they are ready.
3. The host cuts S from R and points the node's `kms-url` at S. The node keeps
   raising: 9, 10, … Each raise reaches S0..S2: 3 of 5, a majority, so it is
   acknowledged, and it never reaches R.
4. The host snapshots the node's disk at mark 9 (or keeps the one from step 1),
   lets the node run on, then restores the old disk and points `kms-url` back at
   R. A majority of R reads 5. The node accepts a store older than one it had
   acknowledged.

The same lets a host run a clone of a node against a fork of the counters.
Confidentiality is untouched (every party is genuine code); what fails is
freshness, which is the whole point of `rollback/v1`.

## Design

The fix is fixed, attested membership: a majority counts only the members of a
membership record, and the record changes only with the agreement of the old
majority.

### Replica identity

- Each replica generates an Ed25519 **replica key** in the TD at startup. It
  never leaves the TD; a replica that restarts is a new replica (replicas never
  restart in place today).
- The join binds it: the joiner's quote commits to `SHA-256(nonce ‖ joiner_pub ‖
  replica_pub)`, and the giver's to its own replica key. A replica key is
  therefore known to belong to a genuine TD of this image.
- Counter answers are **signed** with the replica key in addition to the root
  MAC. The root MAC stays (it scopes messages to the cluster); the signature
  says which member answered.

### The membership record

`Membership { cluster: H(root commitment), version: u64, members: [replica_pub; N] }`
with `N = MERO_KMS_REPLICAS`, signed by the replicas that agreed to it.

- **Genesis (version 1).** Only the bootstrap replica admits members, and only
  during genesis. It adds itself, then each joiner it attested itself, until it
  has `N`; it then signs version 1 and hands it to every member (and to every
  later joiner with the root). A replica that joined through another giver gets
  the root but is not a member. Which genuine replicas become members does not
  matter; that the set is fixed does.
- **Counting.** A read or write round carries the membership version. A replica
  answers only for the version it holds. An answer counts only if its signer is
  in `members` and has not been counted already, and a majority is
  `members.len() / 2 + 1`. `MERO_KMS_PEERS` stays what it should be: addresses to
  try, untrusted.
- **Replacing a lost member (version v → v+1).** A new replica y (holding the
  root) proposes `members(v) − {x} + {y}`. Each member of v signs **at most one**
  proposal per version and remembers it (in memory, which is never lost: a
  replica that restarts is no longer a member). The proposal commits with a
  majority of v's signatures. A member that signed v+1 refuses version-v writes.
  y then syncs counters from a majority of v and only then answers counter
  requests. One member changes per version.
- **Why it is safe.** Two proposals for the same v cannot both commit (two
  majorities of v share a member, who signed only one). Every write acknowledged
  in v is held by a majority of v; y syncs from a majority of v after the commit,
  so it holds them too; any majority of v+1 either contains y or is a majority of
  the four members v and v+1 share, which meets any majority of v. The host can
  still choose who replaces whom, and still stop VMs (availability), but it can
  no longer make two disjoint majorities.
- **Losing a majority of members at once** stops the counters for good, as it
  stops a cluster that loses its root today: recover by the release rollover
  (new cluster, new nodes, sync), as in [the KMS design](gcp-tdx-kms.md), "Risks".

### What changes where

| Where | Change |
| --- | --- |
| mero-kms `cluster` | replica key; join quotes bind it on both sides; genesis admission by the bootstrap replica |
| mero-kms `counters` | membership record, signed answers, version in every round, majority from the record, reconfiguration with single-vote-per-version and sync before serving |
| mero-kms HTTP | `/cluster/membership` (read the record), `/cluster/membership/propose` (vote) |
| mdma | drive replacement: start the replacement, call propose, wait for it to report ready, then delete the old VM |
| merod | none: the wire to nodes is unchanged |

## Why it is not in this change

It is not contained: it changes the join protocol (new quote binding on both
sides), adds a small consensus protocol for membership with its own failure
modes (lost votes on crash are fine only because replicas never restart, which
must be enforced, not assumed), changes how mdma replaces replicas, and needs
its own multi-replica tests (concurrent proposals, a replacement during a write,
a stale-version replica). It changes the KMS measurements and needs no merod
change, so it can ship in a later KMS release: every release is a new cluster.

## Until then

- `rollback/v1` assumes the replica set the deployer configured is honest: the
  `kms-peers` of every replica name the cluster's own replicas, and nothing else
  of that image is started in the KMS project. Core's documentation of
  `rollback/v1` should say so.
- Limit who can start VMs or edit metadata in the KMS project (the release CI
  service account should not reach it; see the release workflows' environment),
  and alert on more than `MERO_KMS_REPLICAS` replicas of one release.
