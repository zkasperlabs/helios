//! The zkasper light client state machine.
//!
//! The store tracks a validator-set accumulator and a Casper FFG finalized
//! checkpoint, advanced by three kinds of Zisk proof:
//!
//! | step           | proves                                              |
//! |----------------|-----------------------------------------------------|
//! | `bootstrap`    | an accumulator built from a beacon state's validators |
//! | `epoch_diff`   | the accumulator after applying one epoch's validator mutations |
//! | `finalization` | a Casper FFG finalized checkpoint under that accumulator |
//!
//! Only `finalization` output is consumed downstream; `bootstrap` and
//! `epoch_diff` exist to keep the accumulator current so finalization proofs can
//! be checked against the right validator set.

use alloy::primitives::B256;
use eyre::{eyre, Result};
use tracing::{info, warn};

use super::proof::{Digest, ProgramVk, ProofVerification, PublicWriter, ZiskProof};

/// Verification keys pinning which guest programs the client will accept proofs
/// from. Without these a valid proof of a *different* program would be accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZkasperVks {
    pub bootstrap: ProgramVk,
    pub epoch_diff: ProgramVk,
    pub finalization: ProgramVk,
}

/// The accumulator side of the state, carried identically by bootstrap and
/// epoch-diff proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccumulatorState {
    pub accumulator_commitment: Digest,
    pub acc_root: Digest,
    pub total_active_balance: u64,
    pub state_root: B256,
    pub epoch: u64,
}

impl AccumulatorState {
    /// Re-encode as zkasper's `PublicWriter` would.
    ///
    /// Mirrors `crates/bootstrap-guest/src/main.rs` and
    /// `crates/epoch-diff-guest/src/main.rs`, which commit the identical field
    /// order: commitment, acc_root, total_active_balance, state_root, epoch.
    fn public_bytes(&self) -> Vec<u8> {
        PublicWriter::new()
            .digest(&self.accumulator_commitment)
            .digest(&self.acc_root)
            .u64(self.total_active_balance)
            .bytes32(&self.state_root.0)
            .u64(self.epoch)
            .finish()
    }
}

/// A Casper FFG finalized checkpoint.
///
/// Mirrors `FinalizationOutput::public_bytes` in zkasper's
/// `crates/common/src/types.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalizationState {
    pub accumulator_commitment: Digest,
    pub finalized_epoch: u64,
    pub finalized_root: B256,
    /// Beacon state root of the finalized block, opened from its header inside
    /// the finalization circuit and therefore bound to `finalized_root`.
    ///
    /// This is the value the accumulator confirmation rule turns on. See
    /// [`ZkasperStore::apply_finalization`].
    pub finalized_state_root: B256,
}

impl FinalizationState {
    fn public_bytes(&self) -> Vec<u8> {
        PublicWriter::new()
            .digest(&self.accumulator_commitment)
            .u64(self.finalized_epoch)
            .bytes32(&self.finalized_root.0)
            .bytes32(&self.finalized_state_root.0)
            .finish()
    }
}

/// Outcome of applying a finalization proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finalized {
    /// The proof named a state root the accumulator actually passed through.
    /// The accumulator chain is confirmed up to this epoch and the finalized
    /// root may be served.
    Confirmed,
    /// The proof is valid but names an epoch the accumulator has not reached
    /// yet, so it confirms nothing. The root is recorded but **not** served.
    Unconfirmed,
}

/// The zkasper light client store.
#[derive(Debug)]
pub struct ZkasperStore {
    vks: ZkasperVks,
    verification: ProofVerification,
    /// `None` until a bootstrap proof is applied.
    accumulator: Option<AccumulatorState>,
    finalized: Option<FinalizationState>,
    /// Every `(epoch, state_root)` the accumulator has passed through that no
    /// finalization proof has named yet. This is the evidence the confirmation
    /// rule is checked against; entries are pruned as they are confirmed.
    unconfirmed: Vec<(u64, B256)>,
    /// Highest accumulator epoch confirmed by a finalization proof.
    confirmed_epoch: Option<u64>,
}

impl ZkasperStore {
    pub fn new(vks: ZkasperVks, verification: ProofVerification) -> Self {
        if verification.is_fixture() {
            warn!(
                target: "helios::zkasper",
                "store built in FIXTURE mode: zisk proofs are NOT cryptographically verified"
            );
        }
        Self {
            vks,
            verification,
            accumulator: None,
            finalized: None,
            unconfirmed: Vec::new(),
            confirmed_epoch: None,
        }
    }

    pub fn accumulator(&self) -> Option<&AccumulatorState> {
        self.accumulator.as_ref()
    }

    pub fn finalized(&self) -> Option<&FinalizationState> {
        self.finalized.as_ref()
    }

    /// The finalized block root, **only** once the accumulator chain that
    /// produced it has been confirmed against the canonical chain.
    ///
    /// Returns `None` while the chain is unconfirmed, which is what stops an
    /// unbound epoch-diff branch from ever being served.
    pub fn finalized_root(&self) -> Option<B256> {
        let finalized = self.finalized?;
        if self.confirmed_epoch? >= finalized.finalized_epoch {
            Some(finalized.finalized_root)
        } else {
            None
        }
    }

    /// Highest accumulator epoch a finalization proof has confirmed.
    pub fn confirmed_epoch(&self) -> Option<u64> {
        self.confirmed_epoch
    }

    /// Accumulator epochs advanced through but not yet confirmed.
    pub fn unconfirmed_epochs(&self) -> Vec<u64> {
        self.unconfirmed.iter().map(|(e, _)| *e).collect()
    }

    pub fn is_bootstrapped(&self) -> bool {
        self.accumulator.is_some()
    }

    pub fn verification(&self) -> ProofVerification {
        self.verification
    }

    /// Seed the accumulator from a bootstrap proof.
    ///
    /// `trusted_state_root` is the caller's out-of-band checkpoint. A bootstrap
    /// proof asserts "these validators hash to this accumulator under this state
    /// root", but nothing in the proof says *which* state root is the real chain.
    /// The caller must pin it, exactly as the sync-committee light client pins a
    /// weak-subjectivity checkpoint.
    pub fn apply_bootstrap(
        &mut self,
        proof: &ZiskProof,
        claimed: AccumulatorState,
        trusted_state_root: B256,
    ) -> Result<()> {
        if self.accumulator.is_some() {
            return Err(eyre!("store is already bootstrapped"));
        }
        if claimed.state_root != trusted_state_root {
            return Err(eyre!(
                "bootstrap state root {} does not match the trusted checkpoint {}",
                claimed.state_root,
                trusted_state_root
            ));
        }

        proof.verify_bound(
            &self.vks.bootstrap,
            &claimed.public_bytes(),
            self.verification,
        )?;

        info!(
            target: "helios::zkasper",
            epoch = claimed.epoch,
            state_root = %claimed.state_root,
            "bootstrap proof accepted"
        );
        // The bootstrap state root is pinned by the operator out of band, so it
        // needs no finalization proof to be considered confirmed.
        self.confirmed_epoch = Some(claimed.epoch);
        self.accumulator = Some(claimed);
        Ok(())
    }

    /// Advance the accumulator by one epoch.
    ///
    /// # UNSOUND LINKAGE — read before trusting this chain
    ///
    /// This is the weakest joint in the whole system, and the client cannot fix
    /// it. Two separate gaps compound here:
    ///
    /// 1. **The epoch-diff proof does not commit to its starting state.**
    ///    `crates/epoch-diff-guest/src/main.rs` commits only the *new* side —
    ///    commitment, acc_root, total_active_balance, state_root_2, epoch_2. The
    ///    witness fields `state_root_1`, `acc_root_1`, `total_active_balance_1`
    ///    and `epoch_1` are consumed inside the circuit but never appear in the
    ///    public outputs. So a verifier holding accumulator A has **no
    ///    cryptographic way** to check that a given epoch-diff proof started from
    ///    A rather than from some unrelated state the prover chose.
    ///
    /// 2. **Even given both endpoints, nothing binds them to the same chain.**
    ///    `crates/epoch-diff-guest/src/lib.rs` contains no `parent_root`,
    ///    `block_root` or `slot` checks whatsoever. It proves only "these two
    ///    SSZ state roots have validator sets differing by these mutations". A
    ///    prover can branch to a fabricated validator set, prove a
    ///    well-formed diff into it, and the circuit is satisfied.
    ///
    /// Together these mean the accumulator chain is **prover-trusted, not
    /// proof-backed**. A malicious feed can walk the client onto an arbitrary
    /// validator set, then produce a perfectly valid finalization proof under it.
    ///
    /// ## What this function does about it
    ///
    /// It cannot restore soundness. It only narrows the attack surface:
    ///
    /// - **epoch contiguity**: `epoch_2` must be exactly `epoch + 1`, so a feed
    ///   cannot skip or rewind epochs to hide a branch.
    /// - **beacon anchoring** (in `consensus.rs`): the claimed `state_root` is
    ///   checked against the `state_root` of a real beacon block whose
    ///   `hash_tree_root` the sync-committee path independently vouches for. That
    ///   forces the diff onto states that actually exist on the canonical chain.
    ///
    /// Anchoring is the substantive mitigation, and it is why this client is
    /// hybrid rather than zkasper-only. **The fix belongs on the zkasper side:**
    /// commit the old-side values in the epoch-diff public outputs, and bind
    /// `state_root_2` to a block whose `parent_root` chains back to
    /// `state_root_1`. There are 112 bytes of the 256-byte public capacity in use,
    /// so there is room.
    pub fn apply_epoch_diff(&mut self, proof: &ZiskProof, claimed: AccumulatorState) -> Result<()> {
        let current = self
            .accumulator
            .ok_or_else(|| eyre!("cannot apply an epoch diff before bootstrap"))?;

        if claimed.epoch != current.epoch + 1 {
            return Err(eyre!(
                "epoch diff is not contiguous: store is at epoch {}, proof claims epoch {}",
                current.epoch,
                claimed.epoch
            ));
        }

        proof.verify_bound(
            &self.vks.epoch_diff,
            &claimed.public_bytes(),
            self.verification,
        )?;

        // The proof commits to no part of `current`, so there is nothing further
        // to compare here. Record the state root as unconfirmed; a later
        // finalization proof must name it before anything derived from this
        // accumulator is served. Logged at warn so it never passes unnoticed.
        warn!(
            target: "helios::zkasper",
            from_epoch = current.epoch,
            to_epoch = claimed.epoch,
            state_root = %claimed.state_root,
            "extending accumulator across an UNBOUND epoch diff: the proof does not \
             commit to its starting state, so this transition is prover-trusted \
             until a finalization proof names this state root"
        );

        self.unconfirmed.push((claimed.epoch, claimed.state_root));
        self.accumulator = Some(claimed);
        Ok(())
    }

    /// Accept a Casper FFG finalized checkpoint, and use it to confirm the
    /// accumulator chain.
    ///
    /// Two independent checks happen here.
    ///
    /// **Binding.** Unlike the epoch diff, this proof commits to the accumulator
    /// commitment it was proven under, so the client checks it against the
    /// accumulator it tracks. That part is sound.
    ///
    /// **Confirmation.** This is the mitigation for the unbound epoch diff
    /// documented on [`Self::apply_epoch_diff`], and it is the rule zkasper's
    /// `FinalizationOutput::finalized_state_root` exists to support. The
    /// finalization circuit opens the finalized block's header and publishes its
    /// beacon state root, so `finalized_state_root` is a state root that two
    /// thirds of the real validator set attested to. The client therefore
    /// requires that **every state root the accumulator passed through is later
    /// named by a finalization proof**:
    ///
    /// - names the state root the accumulator recorded for that epoch → the
    ///   chain is confirmed through that epoch, and everything up to it is pruned;
    /// - names a *different* state root for an epoch the accumulator did reach →
    ///   the accumulator is on a branch. Hard error.
    /// - names an epoch the accumulator has not reached → nothing is confirmed;
    ///   the checkpoint is recorded but [`Self::finalized_root`] keeps returning
    ///   `None`.
    ///
    /// An attacker who branches the accumulator onto a fabricated validator set
    /// cannot get past this without a real supermajority naming their fabricated
    /// state, which is the assumption the system already rests on. The branch is
    /// still *accepted* transiently by `apply_epoch_diff`; it simply can never be
    /// confirmed, and nothing unconfirmed is ever served.
    ///
    /// # Wire-format assumption
    ///
    /// This equates two values that zkasper produces in different circuits:
    /// `FinalizationOutput::finalized_state_root` for epoch E, and the
    /// `state_root_2` an epoch-diff proof committed when advancing the
    /// accumulator into epoch E. The rule only works if both name the **same
    /// beacon state**. If epoch-diff commits an epoch-boundary state root while
    /// finalization commits the finalized block's post-state, these differ and
    /// every confirmation will fail closed. The zkasper side must confirm they
    /// agree.
    pub fn apply_finalization(
        &mut self,
        proof: &ZiskProof,
        claimed: FinalizationState,
    ) -> Result<Finalized> {
        let current = self
            .accumulator
            .ok_or_else(|| eyre!("cannot apply a finalization before bootstrap"))?;

        if claimed.accumulator_commitment != current.accumulator_commitment {
            return Err(eyre!(
                "finalization proof was produced under accumulator {:?}, but the store tracks {:?}",
                claimed.accumulator_commitment,
                current.accumulator_commitment
            ));
        }

        if let Some(previous) = self.finalized {
            if claimed.finalized_epoch <= previous.finalized_epoch {
                return Err(eyre!(
                    "finalization is not monotonic: store is finalized at epoch {}, proof claims {}",
                    previous.finalized_epoch,
                    claimed.finalized_epoch
                ));
            }
        }

        proof.verify_bound(
            &self.vks.finalization,
            &claimed.public_bytes(),
            self.verification,
        )?;

        let outcome = self.confirm(&claimed)?;
        self.finalized = Some(claimed);
        Ok(outcome)
    }

    /// Apply the confirmation rule described on [`Self::apply_finalization`].
    fn confirm(&mut self, claimed: &FinalizationState) -> Result<Finalized> {
        let epoch = claimed.finalized_epoch;

        match self.unconfirmed.iter().find(|(e, _)| *e == epoch) {
            Some(&(_, recorded)) if recorded == claimed.finalized_state_root => {
                self.unconfirmed.retain(|(e, _)| *e > epoch);
                self.confirmed_epoch = Some(epoch);
                info!(
                    target: "helios::zkasper",
                    epoch,
                    state_root = %recorded,
                    still_unconfirmed = self.unconfirmed.len(),
                    "accumulator chain confirmed against the canonical chain"
                );
                Ok(Finalized::Confirmed)
            }
            Some(&(_, recorded)) => Err(eyre!(
                "ACCUMULATOR BRANCHED: at epoch {epoch} the accumulator passed through state \
                 root {recorded}, but the finalization proof names {}. The epoch-diff chain \
                 left the canonical chain and must not be trusted.",
                claimed.finalized_state_root
            )),
            None if self.confirmed_epoch.map(|c| epoch <= c).unwrap_or(false) => {
                // Already confirmed and pruned; nothing further to do.
                Ok(Finalized::Confirmed)
            }
            None => {
                warn!(
                    target: "helios::zkasper",
                    epoch,
                    "finalization names an epoch the accumulator has not reached; \
                     confirming nothing and withholding the finalized root"
                );
                Ok(Finalized::Unconfirmed)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zkasper::proof::ZiskProof;

    const VKS: ZkasperVks = ZkasperVks {
        bootstrap: [1, 0, 0, 0],
        epoch_diff: [2, 0, 0, 0],
        finalization: [3, 0, 0, 0],
    };

    fn root(byte: u8) -> B256 {
        B256::repeat_byte(byte)
    }

    /// Fixture mode: an empty proof body passes the cryptographic step, so these
    /// tests exercise the binding and confirmation logic in isolation.
    fn store() -> ZkasperStore {
        ZkasperStore::new(VKS, ProofVerification::FixtureStructuralOnly)
    }

    fn acc(epoch: u64, state_root: B256) -> AccumulatorState {
        AccumulatorState {
            accumulator_commitment: [9, 9, 9, 9],
            acc_root: [8, 8, 8, 8],
            total_active_balance: 32_000_000_000,
            state_root,
            epoch,
        }
    }

    fn fin(epoch: u64, block_root: B256, state_root: B256) -> FinalizationState {
        FinalizationState {
            accumulator_commitment: [9, 9, 9, 9],
            finalized_epoch: epoch,
            finalized_root: block_root,
            finalized_state_root: state_root,
        }
    }

    fn bootstrapped() -> ZkasperStore {
        let mut s = store();
        s.apply_bootstrap(&ZiskProof::default(), acc(100, root(0xaa)), root(0xaa))
            .unwrap();
        s
    }

    #[test]
    fn bootstrap_requires_the_trusted_state_root() {
        let mut s = store();
        let err = s
            .apply_bootstrap(&ZiskProof::default(), acc(100, root(0xbb)), root(0xaa))
            .unwrap_err();
        assert!(err
            .to_string()
            .contains("does not match the trusted checkpoint"));
        assert!(!s.is_bootstrapped());
    }

    #[test]
    fn epoch_diff_must_be_contiguous() {
        let mut s = bootstrapped();
        let err = s
            .apply_epoch_diff(&ZiskProof::default(), acc(102, root(0xcc)))
            .unwrap_err();
        assert!(err.to_string().contains("not contiguous"));
    }

    #[test]
    fn finalization_must_match_the_tracked_accumulator() {
        let mut s = bootstrapped();
        let mut claimed = fin(100, root(0xf0), root(0xaa));
        claimed.accumulator_commitment = [7, 7, 7, 7];
        let err = s
            .apply_finalization(&ZiskProof::default(), claimed)
            .unwrap_err();
        assert!(err.to_string().contains("but the store tracks"));
    }

    #[test]
    fn a_proof_from_the_wrong_program_is_rejected() {
        // A non-empty proof body forces the vk check; word 2..6 is the program vk.
        let mut words = vec![0u64; 128];
        words[2] = 999;
        let mut s = store();
        let err = s
            .apply_bootstrap(
                &ZiskProof::from_words(words),
                acc(100, root(0xaa)),
                root(0xaa),
            )
            .unwrap_err();
        assert!(err.to_string().contains("program vk mismatch"));
    }

    #[test]
    fn cryptographic_mode_rejects_an_empty_proof() {
        let mut s = ZkasperStore::new(VKS, ProofVerification::Cryptographic);
        let err = s
            .apply_bootstrap(&ZiskProof::default(), acc(100, root(0xaa)), root(0xaa))
            .unwrap_err();
        assert!(err.to_string().contains("empty proof body rejected"));
    }

    #[test]
    fn an_unconfirmed_chain_is_never_served() {
        let mut s = bootstrapped();
        s.apply_epoch_diff(&ZiskProof::default(), acc(101, root(0xcc)))
            .unwrap();

        // Finalization for an epoch the accumulator passed through confirms it.
        // One for an epoch it has not reached confirms nothing.
        let outcome = s
            .apply_finalization(&ZiskProof::default(), fin(105, root(0xf0), root(0xdd)))
            .unwrap();
        assert_eq!(outcome, Finalized::Unconfirmed);
        assert_eq!(
            s.finalized_root(),
            None,
            "unconfirmed root must not be served"
        );
        assert_eq!(s.unconfirmed_epochs(), vec![101]);
    }

    #[test]
    fn a_confirmed_chain_is_served() {
        let mut s = bootstrapped();
        s.apply_epoch_diff(&ZiskProof::default(), acc(101, root(0xcc)))
            .unwrap();

        let outcome = s
            .apply_finalization(&ZiskProof::default(), fin(101, root(0xf0), root(0xcc)))
            .unwrap();
        assert_eq!(outcome, Finalized::Confirmed);
        assert_eq!(s.finalized_root(), Some(root(0xf0)));
        assert_eq!(s.confirmed_epoch(), Some(101));
        assert!(s.unconfirmed_epochs().is_empty());
    }

    /// The mitigation for the unbound epoch diff.
    ///
    /// A prover branches the accumulator onto a fabricated state at epoch 101.
    /// The epoch-diff proof itself cannot catch this — it commits nothing about
    /// where it started. The finalization proof names the *real* state root for
    /// epoch 101, which does not match the branch, and the store refuses.
    #[test]
    fn a_branched_accumulator_is_detected_at_finalization() {
        let mut s = bootstrapped();

        let fabricated = root(0xba);
        s.apply_epoch_diff(&ZiskProof::default(), acc(101, fabricated))
            .expect("the unbound epoch diff is accepted; nothing in it can be checked");

        let canonical = root(0xcc);
        let err = s
            .apply_finalization(&ZiskProof::default(), fin(101, root(0xf0), canonical))
            .unwrap_err();

        assert!(err.to_string().contains("ACCUMULATOR BRANCHED"));
        assert_eq!(s.finalized_root(), None, "a branch must never be served");
    }

    #[test]
    fn finalization_must_be_monotonic() {
        let mut s = bootstrapped();
        s.apply_epoch_diff(&ZiskProof::default(), acc(101, root(0xcc)))
            .unwrap();
        s.apply_finalization(&ZiskProof::default(), fin(101, root(0xf0), root(0xcc)))
            .unwrap();

        let err = s
            .apply_finalization(&ZiskProof::default(), fin(101, root(0xf1), root(0xcc)))
            .unwrap_err();
        assert!(err.to_string().contains("not monotonic"));
    }
}
