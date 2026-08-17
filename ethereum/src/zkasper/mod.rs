//! zkasper consensus: Casper FFG finality proved with Zisk, not attested by a
//! sync committee.
//!
//! # Why this is hybrid
//!
//! zkasper proves *finality*, which on Ethereum lags the head by two epochs —
//! roughly 12.8 minutes. Helios gates `eth_call` and every `latest` query on the
//! head being under 60 seconds old (`helios_core::client::node::check_head_age`),
//! so a zkasper-only client could never answer them.
//!
//! Rather than weaken that gate, this client runs both sources and splits the
//! work along the line each one can actually defend:
//!
//! - the **sync committee** light client drives `latest` and the optimistic head,
//!   exactly as upstream Helios does;
//! - **zkasper** drives `finalized`, replacing a 512-validator committee's
//!   signature with a proof over the full validator set.
//!
//! The 60-second gate is untouched, because it only ever applies to
//! `BlockNumberOrTag::Latest`; `Finalized` falls through it.
//!
//! # What is proved and what is not
//!
//! See [`store::ZkasperStore::apply_epoch_diff`] for the one place where the
//! chain is extended on the prover's word rather than on a proof, and
//! [`store::ZkasperStore::apply_finalization`] for the confirmation rule that
//! keeps an unconfirmed branch from ever being served.

pub mod consensus;
pub mod proof;
pub mod rpc;
pub mod store;

pub use consensus::{HybridConsensusClient, ZkasperConfig};
pub use proof::{ProgramVk, ProofVerification, ZiskProof};
pub use rpc::{HttpProofFeed, ProofFeed};
pub use store::{Finalized, ZkasperStore, ZkasperVks};
