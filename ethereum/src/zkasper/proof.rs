//! Wire format for zkasper Zisk proofs.
//!
//! This module is a **host-side mirror** of `crates/common/src/recursion.rs` and
//! the `PublicWriter` encodings in `crates/common/src/types.rs` in the zkasper
//! repository. Helios cannot depend on `zkasper-common` directly because that
//! crate pulls in `ziskos`, which targets the zkVM. The layout is therefore
//! duplicated here.
//!
//! **If the zkasper side changes any of the following, this file must change in
//! lockstep or proofs will be silently misparsed:**
//!
//! 1. The serialized proof word layout:
//!    `[minimal][n_publics][program_vk(4)][publics(64)][proof..][vadcop_vk(4)]`
//! 2. `PublicWriter`'s field encoding: `u64` and `Digest` limbs little-endian,
//!    `bytes32` verbatim, fields concatenated in declaration order.
//! 3. The per-program public output field order (see `outputs` below).
//! 4. The recursion hash family, `Poseidon1`.

use eyre::{eyre, Result};

/// Length of a program verification key, in u64 words.
pub const PROGRAM_VK_LEN: usize = 4;
/// Number of public values a Zisk proof carries.
pub const ZISK_PUBLICS: usize = 64;
/// Public values are committed as u32 slots, so this many bytes fit.
pub const MAX_PUBLIC_BYTES: usize = ZISK_PUBLICS * 4;
/// Length of the Vadcop final verification key appended to a serialized proof.
pub const VADCOP_VK_LEN_WORDS: usize = 4;
/// Hash family the recursion was proven with.
pub const RECURSION_HASH: &str = "Poseidon1";

const VK_OFFSET: usize = 2;
const PUBLICS_OFFSET: usize = VK_OFFSET + PROGRAM_VK_LEN;
const MIN_PROOF_WORDS: usize = PUBLICS_OFFSET + ZISK_PUBLICS;

/// Identifies which guest program produced a proof.
pub type ProgramVk = [u64; PROGRAM_VK_LEN];

/// Poseidon2-Goldilocks digest, four field limbs.
pub type Digest = [u64; 4];

/// How rigorously a proof is checked before its outputs are trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofVerification {
    /// Full check: structural binding **and** `zisk_verifier::verify_vadcop_final_proof`.
    Cryptographic,
    /// Structural binding only; the cryptographic check is skipped and empty
    /// proof bodies are accepted.
    ///
    /// This mirrors the `cfg!(not(target_os = "zkvm"))` escape hatch in zkasper's
    /// own `recursion::verify_child`. It exists so the demo can run against
    /// fixtures before a real mainnet prover exists. **A store in this mode
    /// provides no cryptographic guarantee whatsoever.**
    FixtureStructuralOnly,
}

impl ProofVerification {
    pub fn is_fixture(&self) -> bool {
        matches!(self, ProofVerification::FixtureStructuralOnly)
    }
}

/// A serialized Zisk VADCOP final proof.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZiskProof {
    words: Vec<u64>,
}

impl ZiskProof {
    pub fn from_words(words: Vec<u64>) -> Self {
        Self { words }
    }

    pub fn words(&self) -> &[u64] {
        &self.words
    }

    /// An empty proof body. Only ever acceptable under
    /// [`ProofVerification::FixtureStructuralOnly`].
    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }

    /// The program verification key this proof commits to.
    pub fn program_vk(&self) -> Result<ProgramVk> {
        if self.words.len() < MIN_PROOF_WORDS {
            return Err(eyre!(
                "zisk proof too short: {} words, need at least {}",
                self.words.len(),
                MIN_PROOF_WORDS
            ));
        }
        Ok([
            self.words[VK_OFFSET],
            self.words[VK_OFFSET + 1],
            self.words[VK_OFFSET + 2],
            self.words[VK_OFFSET + 3],
        ])
    }

    /// The byte stream the guest committed with `ziskos::io::commit_slice`.
    pub fn public_bytes(&self) -> Result<[u8; MAX_PUBLIC_BYTES]> {
        if self.words.len() < MIN_PROOF_WORDS {
            return Err(eyre!(
                "zisk proof too short: {} words, need at least {}",
                self.words.len(),
                MIN_PROOF_WORDS
            ));
        }
        let mut out = [0u8; MAX_PUBLIC_BYTES];
        for i in 0..ZISK_PUBLICS {
            let word = self.words[PUBLICS_OFFSET + i];
            if word > u32::MAX as u64 {
                return Err(eyre!(
                    "public value {i} exceeds u32 range: {word}; proof is malformed"
                ));
            }
            out[4 * i..4 * i + 4].copy_from_slice(&(word as u32).to_le_bytes());
        }
        Ok(out)
    }

    /// Run the Zisk recursive verifier over this proof.
    ///
    /// The trailing [`VADCOP_VK_LEN_WORDS`] words are the Vadcop final
    /// verification key, exactly as `ziskos::zisklib::verify_zisk_proof` splits
    /// them.
    pub fn verify_cryptographic(&self) -> Result<()> {
        if self.words.len() < VADCOP_VK_LEN_WORDS {
            return Err(eyre!("zisk proof too short to carry a vadcop key"));
        }
        let (proof, vadcop_vk) = self.words.split_at(self.words.len() - VADCOP_VK_LEN_WORDS);
        if zisk_verifier::verify_vadcop_final_proof(proof, vadcop_vk, RECURSION_HASH) {
            Ok(())
        } else {
            Err(eyre!("zisk proof failed cryptographic verification"))
        }
    }

    /// Verify this proof and bind it to the program and outputs the caller expects.
    ///
    /// A valid proof of *some* statement says nothing about *which* statement, so
    /// both the program VK and the committed public bytes are checked. Anything
    /// past the expected outputs must be zero, otherwise a prover could smuggle
    /// unconstrained data through the public values.
    pub fn verify_bound(
        &self,
        expected_vk: &ProgramVk,
        expected_publics: &[u8],
        mode: ProofVerification,
    ) -> Result<()> {
        if expected_publics.len() > MAX_PUBLIC_BYTES {
            return Err(eyre!(
                "expected public outputs exceed the {MAX_PUBLIC_BYTES}-byte proof capacity"
            ));
        }

        if self.is_empty() {
            return match mode {
                ProofVerification::FixtureStructuralOnly => Ok(()),
                ProofVerification::Cryptographic => Err(eyre!(
                    "empty proof body rejected: this store requires cryptographic verification"
                )),
            };
        }

        let vk = self.program_vk()?;
        if vk != *expected_vk {
            return Err(eyre!(
                "program vk mismatch: proof was produced by {vk:?}, expected {expected_vk:?}"
            ));
        }

        let publics = self.public_bytes()?;
        if &publics[..expected_publics.len()] != expected_publics {
            return Err(eyre!(
                "public output mismatch: proof does not commit to the values the client expects"
            ));
        }
        if publics[expected_publics.len()..].iter().any(|&b| b != 0) {
            return Err(eyre!(
                "proof carries non-zero padding past its declared outputs"
            ));
        }

        match mode {
            ProofVerification::Cryptographic => self.verify_cryptographic(),
            ProofVerification::FixtureStructuralOnly => Ok(()),
        }
    }
}

/// Fixed-width little-endian decoder mirroring zkasper's `PublicWriter`.
pub struct PublicReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> PublicReader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.pos + n > self.bytes.len() {
            return Err(eyre!(
                "public output truncated: wanted {n} bytes at offset {}, have {}",
                self.pos,
                self.bytes.len()
            ));
        }
        let out = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    pub fn bytes32(&mut self) -> Result<[u8; 32]> {
        Ok(self.take(32)?.try_into().unwrap())
    }

    pub fn digest(&mut self) -> Result<Digest> {
        let mut d = [0u64; 4];
        for limb in d.iter_mut() {
            *limb = self.u64()?;
        }
        Ok(d)
    }

    pub fn consumed(&self) -> usize {
        self.pos
    }
}

/// Fixed-width little-endian encoder mirroring zkasper's `PublicWriter`.
///
/// The client re-encodes the outputs it expects and compares them against the
/// proof's committed bytes, so the two sides can never disagree on layout
/// without the comparison failing loudly.
#[derive(Default)]
pub struct PublicWriter {
    bytes: Vec<u8>,
}

impl PublicWriter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn u64(mut self, v: u64) -> Self {
        self.bytes.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub fn bytes32(mut self, v: &[u8; 32]) -> Self {
        self.bytes.extend_from_slice(v);
        self
    }

    pub fn digest(mut self, v: &Digest) -> Self {
        for limb in v {
            self.bytes.extend_from_slice(&limb.to_le_bytes());
        }
        self
    }

    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }
}
