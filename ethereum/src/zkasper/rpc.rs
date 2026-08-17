//! Client for a zkasper proof feed.
//!
//! # Wire format
//!
//! **This format is defined here, by the consumer. The zkasper side must honour
//! it (or this module must be changed to match).** It is not derived from any
//! existing zkasper serializer — no proof-serving code exists there yet.
//!
//! ## Encoding rules
//!
//! Every scalar in these payloads is a `u64` whose real values exceed
//! `2^53`, which JSON numbers cannot represent exactly: Goldilocks digest limbs
//! run to nearly `2^64`, and mainnet `total_active_balance` is roughly
//! `3.3e16` Gwei against a `2^53` ceiling of `9.0e15`. Therefore:
//!
//! - **u64 scalars** are decimal **strings** (`"32000000000"`). Plain JSON
//!   numbers are also accepted on input for convenience, but a compliant server
//!   must emit strings.
//! - **Digests and program VKs** (`[u64; 4]`) are arrays of four decimal strings,
//!   least significant limb first, matching the in-memory limb order that
//!   zkasper's `PublicWriter::digest` serializes.
//! - **Proof bodies** are a single `0x`-prefixed hex string holding the u64 words
//!   little-endian, so the byte length is always a multiple of 8. An empty
//!   string means "no proof body", accepted only in fixture mode.
//! - **Block roots and state roots** are `0x`-prefixed 32-byte hex.
//!
//! ## Endpoints
//!
//! | path | payload |
//! |------|---------|
//! | `GET {feed}/zkasper/v1/vks`                  | [`VksResponse`] |
//! | `GET {feed}/zkasper/v1/bootstrap`            | [`AccumulatorProofResponse`] |
//! | `GET {feed}/zkasper/v1/epoch-diff/{epoch}`   | [`AccumulatorProofResponse`] |
//! | `GET {feed}/zkasper/v1/finalization/latest`  | [`FinalizationProofResponse`] |
//!
//! A `file://` URL reads the same payloads from disk instead, at `vks.json`,
//! `bootstrap.json`, `epoch_diff/{epoch}.json` and `finalization/latest.json`.

use std::path::PathBuf;

use alloy::primitives::B256;
use async_trait::async_trait;
use eyre::{eyre, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::proof::{Digest, ProgramVk, ZiskProof};
use super::store::{AccumulatorState, FinalizationState, ZkasperVks};

// ---------------------------------------------------------------------------
// Serde helpers
// ---------------------------------------------------------------------------

/// A `u64` carried as a decimal string, tolerating a JSON number on input.
mod u64_str {
    use super::*;

    pub fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Either {
            Str(String),
            Num(u64),
        }
        match Either::deserialize(d)? {
            Either::Num(n) => Ok(n),
            Either::Str(s) => s.parse().map_err(serde::de::Error::custom),
        }
    }
}

/// A `[u64; 4]` carried as four decimal strings, least significant limb first.
mod u64x4_str {
    use super::*;

    pub fn serialize<S: Serializer>(v: &[u64; 4], s: S) -> Result<S::Ok, S::Error> {
        let strs: Vec<String> = v.iter().map(|l| l.to_string()).collect();
        strs.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u64; 4], D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Either {
            Str(String),
            Num(u64),
        }
        let limbs = Vec::<Either>::deserialize(d)?;
        if limbs.len() != 4 {
            return Err(serde::de::Error::custom(format!(
                "expected 4 limbs, got {}",
                limbs.len()
            )));
        }
        let mut out = [0u64; 4];
        for (slot, limb) in out.iter_mut().zip(limbs) {
            *slot = match limb {
                Either::Num(n) => n,
                Either::Str(s) => s.parse().map_err(serde::de::Error::custom)?,
            };
        }
        Ok(out)
    }
}

/// A `Vec<u64>` carried as `0x`-prefixed little-endian hex.
mod hex_words {
    use super::*;

    pub fn serialize<S: Serializer>(v: &Vec<u64>, s: S) -> Result<S::Ok, S::Error> {
        let mut bytes = Vec::with_capacity(v.len() * 8);
        for word in v {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        s.serialize_str(&format!("0x{}", hex::encode(bytes)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u64>, D::Error> {
        let s = String::deserialize(d)?;
        let s = s.strip_prefix("0x").unwrap_or(&s);
        if s.is_empty() {
            return Ok(Vec::new());
        }
        let bytes = hex::decode(s).map_err(serde::de::Error::custom)?;
        if bytes.len() % 8 != 0 {
            return Err(serde::de::Error::custom(format!(
                "proof body is {} bytes, not a multiple of 8",
                bytes.len()
            )));
        }
        Ok(bytes
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect())
    }
}

// ---------------------------------------------------------------------------
// Payloads
// ---------------------------------------------------------------------------

/// The program verification keys the feed produces proofs with.
///
/// These pin *which* guest programs the client accepts. A client that trusts the
/// feed to name its own VKs gains nothing from checking them, so these are meant
/// to be compared against operator-configured values, not adopted blindly.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VksResponse {
    #[serde(with = "u64x4_str")]
    pub bootstrap: ProgramVk,
    #[serde(with = "u64x4_str")]
    pub epoch_diff: ProgramVk,
    #[serde(with = "u64x4_str")]
    pub finalization: ProgramVk,
}

impl From<VksResponse> for ZkasperVks {
    fn from(v: VksResponse) -> Self {
        ZkasperVks {
            bootstrap: v.bootstrap,
            epoch_diff: v.epoch_diff,
            finalization: v.finalization,
        }
    }
}

/// A bootstrap or epoch-diff proof with the accumulator state it commits to.
///
/// The two share a payload because the two guest programs commit an identical
/// public output layout.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccumulatorProofResponse {
    #[serde(with = "hex_words")]
    pub proof: Vec<u64>,
    #[serde(with = "u64x4_str")]
    pub accumulator_commitment: Digest,
    #[serde(with = "u64x4_str")]
    pub acc_root: Digest,
    #[serde(with = "u64_str")]
    pub total_active_balance: u64,
    pub state_root: B256,
    #[serde(with = "u64_str")]
    pub epoch: u64,
    /// Root of the beacon block whose post-state is `state_root`.
    ///
    /// **Unproven metadata.** Nothing in the epoch-diff circuit commits to a
    /// block root; the feed supplies this so the client can anchor the claimed
    /// state root to a real block (see `ZkasperStore::apply_epoch_diff`). If the
    /// feed omits it the client cannot anchor, and says so.
    #[serde(default)]
    pub beacon_block_root: Option<B256>,
}

impl AccumulatorProofResponse {
    pub fn state(&self) -> AccumulatorState {
        AccumulatorState {
            accumulator_commitment: self.accumulator_commitment,
            acc_root: self.acc_root,
            total_active_balance: self.total_active_balance,
            state_root: self.state_root,
            epoch: self.epoch,
        }
    }

    pub fn zisk_proof(&self) -> ZiskProof {
        ZiskProof::from_words(self.proof.clone())
    }
}

/// A finalization proof and the checkpoint it commits to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinalizationProofResponse {
    #[serde(with = "hex_words")]
    pub proof: Vec<u64>,
    #[serde(with = "u64x4_str")]
    pub accumulator_commitment: Digest,
    #[serde(with = "u64_str")]
    pub finalized_epoch: u64,
    pub finalized_root: B256,
    /// Beacon state root of the finalized block, bound to `finalized_root` by
    /// the finalization circuit. Drives the accumulator confirmation rule.
    pub finalized_state_root: B256,
}

impl FinalizationProofResponse {
    pub fn state(&self) -> FinalizationState {
        FinalizationState {
            accumulator_commitment: self.accumulator_commitment,
            finalized_epoch: self.finalized_epoch,
            finalized_root: self.finalized_root,
            finalized_state_root: self.finalized_state_root,
        }
    }

    pub fn zisk_proof(&self) -> ZiskProof {
        ZiskProof::from_words(self.proof.clone())
    }
}

// ---------------------------------------------------------------------------
// Feed
// ---------------------------------------------------------------------------

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
pub trait ProofFeed: Send + Sync + 'static {
    async fn get_vks(&self) -> Result<VksResponse>;
    async fn get_bootstrap(&self) -> Result<AccumulatorProofResponse>;
    async fn get_epoch_diff(&self, epoch: u64) -> Result<AccumulatorProofResponse>;
    async fn get_latest_finalization(&self) -> Result<FinalizationProofResponse>;
}

/// Reads proofs over HTTP, or from a directory when given a `file://` URL.
///
/// Every method returns `Err` when the feed is unreachable or the payload does
/// not parse. Callers must not treat that as "no new proof yet" — an
/// unavailable feed is a hard failure, not a reason to fall back.
pub struct HttpProofFeed {
    inner: FeedTransport,
}

enum FeedTransport {
    Http {
        client: reqwest::Client,
        base: String,
    },
    File(PathBuf),
}

impl HttpProofFeed {
    pub fn new(url: &str) -> Self {
        let inner = if let Some(path) = url.strip_prefix("file://") {
            FeedTransport::File(PathBuf::from(path))
        } else {
            FeedTransport::Http {
                client: reqwest::Client::new(),
                base: url.trim_end_matches('/').to_string(),
            }
        };
        Self { inner }
    }

    async fn fetch<T: serde::de::DeserializeOwned>(&self, route: &str, file: &str) -> Result<T> {
        match &self.inner {
            FeedTransport::Http { client, base } => {
                let url = format!("{base}/zkasper/v1/{route}");
                let response = client
                    .get(&url)
                    .send()
                    .await
                    .map_err(|e| eyre!("zkasper proof feed unreachable at {url}: {e}"))?;
                let status = response.status();
                let bytes = response
                    .bytes()
                    .await
                    .map_err(|e| eyre!("zkasper proof feed read failed at {url}: {e}"))?;
                if !status.is_success() {
                    return Err(eyre!(
                        "zkasper proof feed returned {} for {url}",
                        status.as_u16()
                    ));
                }
                serde_json::from_slice(&bytes)
                    .map_err(|e| eyre!("zkasper proof feed sent a malformed payload at {url}: {e}"))
            }
            FeedTransport::File(dir) => {
                let path = dir.join(file);
                let text = std::fs::read_to_string(&path).map_err(|e| {
                    eyre!("zkasper proof fixture missing at {}: {e}", path.display())
                })?;
                serde_json::from_str(&text).map_err(|e| {
                    eyre!(
                        "zkasper proof fixture is malformed at {}: {e}",
                        path.display()
                    )
                })
            }
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl ProofFeed for HttpProofFeed {
    async fn get_vks(&self) -> Result<VksResponse> {
        self.fetch("vks", "vks.json").await
    }

    async fn get_bootstrap(&self) -> Result<AccumulatorProofResponse> {
        self.fetch("bootstrap", "bootstrap.json").await
    }

    async fn get_epoch_diff(&self, epoch: u64) -> Result<AccumulatorProofResponse> {
        self.fetch(
            &format!("epoch-diff/{epoch}"),
            &format!("epoch_diff/{epoch}.json"),
        )
        .await
    }

    async fn get_latest_finalization(&self) -> Result<FinalizationProofResponse> {
        self.fetch("finalization/latest", "finalization/latest.json")
            .await
    }
}
