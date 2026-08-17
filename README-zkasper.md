# zkasper consensus for Helios

A Helios consensus adaptor that takes Ethereum finality from **zkasper** proofs —
Casper FFG finality proved over the full validator set with Zisk — instead of
from a 512-validator sync committee.

This is a fork of [a16z/helios](https://github.com/a16z/helios) v0.11.1. All
zkasper code lives in `ethereum/src/zkasper/`. **`helios-core` is unmodified.**

```
scripts/demo.sh      # runs offline, no RPC credentials needed
```

---

## Why hybrid

zkasper proves *finality*. On Ethereum finality lags the head by two epochs,
about 12.8 minutes. Helios gates `eth_call` and every `latest` query on the head
being under 60 seconds old:

```rust
// core/src/client/node.rs
let delay = timestamp.checked_sub(block_timestamp).unwrap_or_default();
if delay > 60 {
    return Err(ClientError::OutOfSync(delay));
}
```

A zkasper-only client could therefore never answer `eth_call` or `latest`. Rather
than weaken that gate, this client runs both sources and splits the work along
the line each can actually defend:

| query | source | trust |
|-------|--------|-------|
| `latest`, `eth_call`, optimistic head | sync committee | 512 randomly sampled validators |
| `finalized` | **zkasper** | proof over the full validator set |

**The 60-second gate was not touched and did not need to be.** It is reached only
through `check_blocktag_age`, which matches on the block tag:

```rust
BlockNumberOrTag::Latest => self.check_head_age().await,
_ => Ok(()),
```

`Finalized` falls through to `Ok(())`. Serving proof-backed finality needs no
change to `helios-core` at all.

---

## Architecture

```
                  ┌───────────────────────────┐
   beacon RPC ───►│ sync-committee light      │──► latest / optimistic head
                  │ client (upstream Helios)  │
                  └───────────────────────────┘
                                                    HybridConsensusClient
                  ┌───────────────────────────┐     impl Consensus<Block>
   proof feed ───►│ ZkasperStore              │
                  │  bootstrap → epoch diffs  │──► finalized
                  │  → finalization + confirm │
                  └─────────────┬─────────────┘
                                │ finalized beacon root
                                ▼
                  beacon RPC: get_block_by_root
                  SSZ-hash it, compare to the proved root
                                │
                                ▼
                  execution payload ──► alloy Block
```

| file | role |
|------|------|
| `ethereum/src/zkasper/proof.rs` | Zisk proof wire format; VK and public-output binding |
| `ethereum/src/zkasper/store.rs` | the state machine and the confirmation rule |
| `ethereum/src/zkasper/rpc.rs` | proof feed client (HTTP or `file://`) |
| `ethereum/src/zkasper/consensus.rs` | `impl Consensus<Block>`, the polling task |

### Changes outside `zkasper/`

Four, all inside `helios-ethereum`:

1. `ConsensusRpc::get_block_by_root(B256)` — a finalization proof names a block
   *root*, never a slot. The beacon API's `block_id` already accepts a root, so
   this is one `format!` plus impls for `HttpRpc` and `MockRpc`.
2. `payload_to_block` made `pub` (was private) so the zkasper path reuses the
   exact conversion the sync-committee path uses.
3. `EthereumClientBuilder::zkasper(config)` selects hybrid mode. Without it the
   client is stock Helios.
4. `ethereum/testdata/blocks_by_root/` — the existing finalized testdata block,
   addressable by root.

### The trait fit

`helios_core::consensus::Consensus<B>` is seven methods and mentions no beacon
types, no slots and no sync committee. It is a stream of verified execution
blocks plus a finalized watch channel. The adaptor implements it directly, with
`block_recv` forwarded from the inner sync-committee client and
`finalized_block_recv` served by zkasper. Nothing had to be bent.

---

## Trust model, honestly

### What is proof-backed

- The **finalization proof** commits to the accumulator commitment it was proven
  under, and the client checks it against the accumulator it tracks. Properly
  bound.
- The **beacon block → execution payload** step. The block arrives from an
  untrusted RPC; the client SSZ-hashes it and compares against the proved root
  before using its payload. A lying RPC is caught.
- `eth_getBalance(addr, "finalized")` then verifies a Merkle proof against that
  block's state root.

### The open soundness gap

**The epoch-diff proof does not bind the chain it extends.** Two compounding
problems, both in the zkasper circuits, neither fixable from the client:

1. **It does not commit to its starting state.** `crates/epoch-diff-guest/src/main.rs`
   commits only the new side — commitment, `acc_root`, `total_active_balance`,
   `state_root_2`, `epoch_2`. The witness fields `state_root_1`, `acc_root_1`,
   `total_active_balance_1` and `epoch_1` are consumed inside the circuit but
   never published. A verifier holding accumulator A has **no cryptographic way**
   to check a given proof started from A.

2. **Nothing binds the two endpoints to the same chain.**
   `crates/epoch-diff-guest/src/lib.rs` contains no `parent_root`, `block_root`
   or `slot` check anywhere. It proves only "these two SSZ state roots have
   validator sets differing by these mutations". A prover can branch to a
   fabricated validator set and satisfy the circuit.

Together: **the accumulator chain is prover-trusted, not proof-backed.** A
malicious feed can walk the client onto an arbitrary validator set and then
produce a perfectly valid finalization proof under it.

### The mitigation, and what it is worth

zkasper's `FinalizationOutput` publishes `finalized_state_root`, opened from the
finalized block's header inside the finalization circuit and therefore bound to
`finalized_root`. That state root is one that two thirds of the *real* validator
set attested to.

This client turns that into an enforced rule: **every state root the accumulator
passes through must later be named by a finalization proof.** Concretely, in
`ZkasperStore`:

- an epoch diff records `(epoch, state_root)` as **unconfirmed**;
- `finalized_root()` returns `None` while the chain is unconfirmed, so nothing
  unconfirmed is ever served;
- a finalization naming the *same* state root for that epoch confirms the chain;
- a finalization naming a **different** state root is a hard error —
  `ACCUMULATOR BRANCHED` — and the store refuses.

An attacker who branches cannot get past this without a real supermajority naming
their fabricated state, which is the assumption the system already rests on. The
branch is still transiently *accepted* by `apply_epoch_diff`; it simply can never
be confirmed, and nothing unconfirmed is ever served.

Two further layers, both weaker but cheap:

- **Beacon anchoring.** The feed supplies the block root whose post-state a
  claimed `state_root` should be. The client fetches that block, re-hashes it,
  and checks its `state_root` matches. This is unproven metadata, but it forces
  claimed states onto blocks that exist.
- **Sync-committee cross-check.** When both halves finalize the same height and
  disagree on the hash, the client logs `DIVERGENCE` loudly.

`cargo test -p helios-ethereum --lib zkasper` covers all of this, including
`a_branched_accumulator_is_detected_at_finalization`.

### The proper fix, on the zkasper side

Commit the old-side values in the epoch-diff public outputs, and bind
`state_root_2` to a block whose `parent_root` chains back to `state_root_1`. The
public output is currently 112 bytes of a 256-byte capacity, so there is room.

---

## What is stubbed

| piece | status |
|-------|--------|
| `Consensus` impl, store, binding, confirmation rule | **real**, and tested |
| `get_block_by_root`, beacon-root → execution block | **real** |
| Zisk cryptographic verification | **real code**, `zisk_verifier::verify_vadcop_final_proof`, compiled in and on by default |
| Zisk proof *bodies* in the demo | **empty fixtures** — no mainnet zkasper prover exists yet |
| accumulator commitments, program VKs in the demo | **fixture values** |
| the proof feed server | **does not exist**; this is a client for a wire format defined here |

`ProofVerification` has two modes. `Cryptographic` is the default and rejects
empty proof bodies outright. `FixtureStructuralOnly` skips **only** the
`verify_vadcop_final_proof` call — VK binding, public-output binding, epoch
contiguity, monotonicity and the confirmation rule all still run. The demo uses
fixture mode and says so on every run.

The demo's beacon block is **real mainnet data**: slot 7109344, the finalized
checkpoint in Helios's own `ethereum/testdata`. Its root is recomputed by SSZ
hashing, and the execution payload (block 17923026, 167 transactions) is
extracted from it. Only the proofs are fixtures.

---

## Wire format the zkasper side must honour

No proof-serving code exists in zkasper today, so this fork **defines** the
format and zkasper must match it (or `ethereum/src/zkasper/rpc.rs` must change).

### Encoding

Every scalar here exceeds `2^53`, which JSON numbers cannot represent exactly:
Goldilocks limbs run to nearly `2^64`, and mainnet `total_active_balance` is
about `3.3e16` Gwei against a `2^53` ceiling of `9.0e15`.

- **u64 scalars**: decimal **strings**.
- **Digests / program VKs** (`[u64; 4]`): arrays of four decimal strings, least
  significant limb first.
- **Proof bodies**: one `0x` hex string, u64 words little-endian. Empty string
  means no body (fixture mode only).
- **Roots**: `0x`-prefixed 32-byte hex.

### Endpoints

| path | payload |
|------|---------|
| `GET /zkasper/v1/vks` | the three program VKs |
| `GET /zkasper/v1/bootstrap` | accumulator proof |
| `GET /zkasper/v1/epoch-diff/{epoch}` | accumulator proof |
| `GET /zkasper/v1/finalization/latest` | finalization proof |

A `file://` URL reads the same payloads from `vks.json`, `bootstrap.json`,
`epoch_diff/{epoch}.json`, `finalization/latest.json`.

### Assumptions zkasper must confirm

1. **Proof layout** is `[minimal][n_publics][program_vk(4)][publics(64)][proof..][vadcop_vk(4)]`,
   with `n_publics = 68`, and the recursion hash family is `Poseidon1`. Mirrored
   in `proof.rs`; Helios cannot depend on `zkasper-common` because it pulls in
   `ziskos`.
2. **Public output field order** matches `PublicWriter` exactly:
   - bootstrap and epoch-diff: `commitment, acc_root, total_active_balance, state_root, epoch`
   - finalization: `commitment, finalized_epoch, finalized_root, finalized_state_root`
3. **The confirmation rule equates two values from different circuits**:
   `FinalizationOutput::finalized_state_root` for epoch E, and the `state_root_2`
   an epoch-diff proof committed when advancing into epoch E. These must name the
   **same beacon state**. If epoch-diff commits an epoch-boundary state root while
   finalization commits the finalized block's post-state, they differ whenever the
   epoch boundary is a skipped slot, and confirmation fails closed. **This is the
   most important assumption to check.**
4. **`beacon_block_root`** on accumulator payloads is the root of the block whose
   post-state is `state_root`. Optional, unproven, used only for anchoring.
5. **One epoch per diff.** The client requires `epoch_2 == epoch_1 + 1`.
6. **Program VKs are operator-configured**, not adopted from the feed. The client
   warns and keeps its own if the feed disagrees.

---

## Usage

```rust
use helios_ethereum::EthereumClientBuilder;
use helios_ethereum::zkasper::{ZkasperConfig, ZkasperVks};

let client = EthereumClientBuilder::new()
    .network(Network::Mainnet)
    .execution_rpc("https://...")?
    .consensus_rpc("https://...")?
    .zkasper(ZkasperConfig::new(
        "https://proofs.zkasper.example",
        ZkasperVks { bootstrap: [..], epoch_diff: [..], finalization: [..] },
        trusted_state_root,
    ))
    .build()?;
```

`wait_synced()` returns only once **both** halves are ready: the sync committee
has a head, and zkasper has served a confirmed finalized block. If the proof feed
cannot bootstrap, the finalized channel stays empty and the error is logged — the
client never silently falls back to sync-committee finality.
