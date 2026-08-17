//! The hybrid consensus client.
//!
//! Implements [`helios_core::consensus::Consensus`] by combining two sources:
//! the upstream sync-committee light client for the optimistic head, and a
//! zkasper proof feed for finality. See the module docs on [`super`] for why
//! both are needed.

use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

use alloy::primitives::B256;
use alloy::rpc::types::{Block, Transaction};
use eyre::{eyre, Result};
use tokio::sync::mpsc::Receiver;
use tokio::sync::watch;
use tracing::{error, info, warn};
use tree_hash::TreeHash;
use url::Url;

use helios_consensus_core::consensus_spec::ConsensusSpec;
use helios_core::consensus::Consensus;
use helios_core::time::interval;

use crate::config::Config;
use crate::consensus::{payload_to_block, ConsensusClient};
use crate::database::Database;
use crate::rpc::ConsensusRpc;

use super::proof::ProofVerification;
use super::rpc::{HttpProofFeed, ProofFeed};
use super::store::{Finalized, ZkasperStore, ZkasperVks};

/// Configuration for the zkasper half of the hybrid client.
#[derive(Debug, Clone)]
pub struct ZkasperConfig {
    /// Proof feed base URL. `file://` reads fixtures from a directory.
    pub feed_url: String,
    /// Program verification keys the client will accept proofs from.
    ///
    /// Operator-configured on purpose. Adopting the VKs the feed advertises
    /// would make the check meaningless.
    pub vks: ZkasperVks,
    /// Beacon state root pinning the bootstrap, supplied out of band. This is
    /// zkasper's weak-subjectivity checkpoint.
    pub trusted_state_root: B256,
    /// Whether Zisk proofs are cryptographically verified.
    pub verification: ProofVerification,
    /// How often the feed is polled.
    pub poll_interval: Duration,
}

impl ZkasperConfig {
    pub fn new(feed_url: impl Into<String>, vks: ZkasperVks, trusted_state_root: B256) -> Self {
        Self {
            feed_url: feed_url.into(),
            vks,
            trusted_state_root,
            verification: ProofVerification::Cryptographic,
            poll_interval: Duration::from_secs(12),
        }
    }

    /// Skip cryptographic proof verification. Structural binding still applies.
    ///
    /// Only for running against fixtures before a mainnet prover exists.
    pub fn fixture_mode(mut self) -> Self {
        self.verification = ProofVerification::FixtureStructuralOnly;
        self
    }

    pub fn poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }
}

/// Sync-committee optimistic head plus zkasper-proved finality.
pub struct HybridConsensusClient<S: ConsensusSpec, R: ConsensusRpc<S>, DB: Database> {
    inner: ConsensusClient<S, R, DB>,
    /// Finalized blocks from zkasper, replacing the sync committee's.
    zkasper_finalized_recv: Option<watch::Receiver<Option<Block<Transaction>>>>,
    /// Set once the zkasper task has served its first confirmed finalized block.
    ready_recv: watch::Receiver<bool>,
}

impl<S: ConsensusSpec, R: ConsensusRpc<S>, DB: Database> HybridConsensusClient<S, R, DB> {
    pub fn new(rpc: &Url, config: Arc<Config>, zkasper: ZkasperConfig) -> Result<Self> {
        let mut inner = ConsensusClient::<S, R, DB>::new(rpc, config.clone())?;

        // Take the sync committee's finalized stream so it is not published.
        // zkasper owns `finalized` in hybrid mode; this stream is kept only as a
        // divergence cross-check.
        let sync_committee_finalized = inner
            .finalized_block_recv
            .take()
            .ok_or_else(|| eyre!("inner consensus client has no finalized stream"))?;

        let (finalized_send, finalized_recv) = watch::channel(None);
        let (ready_send, ready_recv) = watch::channel(false);

        let mut task = ZkasperTask {
            feed: HttpProofFeed::new(&zkasper.feed_url),
            beacon: R::new(rpc.as_str()),
            store: ZkasperStore::new(zkasper.vks, zkasper.verification),
            config: zkasper.clone(),
            finalized_send,
            ready_send,
            sync_committee_finalized,
            last_served: None,
            phantom: PhantomData,
        };

        #[cfg(not(target_arch = "wasm32"))]
        let run = tokio::spawn;
        #[cfg(target_arch = "wasm32")]
        let run = wasm_bindgen_futures::spawn_local;

        run(async move {
            if let Err(e) = task.bootstrap().await {
                // A proof feed that cannot bootstrap is fatal. Failing here
                // leaves the finalized channel empty, so nothing is ever served
                // rather than silently falling back to the sync committee.
                error!(
                    target: "helios::zkasper",
                    error = %e,
                    "zkasper bootstrap failed; finality will NOT be served"
                );
                return;
            }

            let mut ticker = interval(task.config.poll_interval);
            loop {
                ticker.tick().await;
                if let Err(e) = task.advance().await {
                    error!(target: "helios::zkasper", error = %e, "failed to advance zkasper");
                }
            }
        });

        Ok(Self {
            inner,
            zkasper_finalized_recv: Some(finalized_recv),
            ready_recv,
        })
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl<S: ConsensusSpec, R: ConsensusRpc<S>, DB: Database> Consensus<Block>
    for HybridConsensusClient<S, R, DB>
{
    /// Optimistic head: sync committee.
    fn block_recv(&mut self) -> Option<Receiver<Block<Transaction>>> {
        self.inner.block_recv.take()
    }

    /// Finality: zkasper.
    fn finalized_block_recv(&mut self) -> Option<watch::Receiver<Option<Block<Transaction>>>> {
        self.zkasper_finalized_recv.take()
    }

    fn checkpoint_recv(&self) -> Option<watch::Receiver<Option<B256>>> {
        Some(self.inner.checkpoint_recv.clone())
    }

    fn expected_highest_block(&self) -> u64 {
        u64::MAX
    }

    fn chain_id(&self) -> u64 {
        Consensus::<Block>::chain_id(&self.inner)
    }

    fn shutdown(&self) -> Result<()> {
        Consensus::<Block>::shutdown(&self.inner)
    }

    /// Synced means both halves are: the sync committee has a head, and zkasper
    /// has served a confirmed finalized block.
    async fn wait_synced(&self) -> Result<()> {
        Consensus::<Block>::wait_synced(&self.inner).await?;

        let mut ready = self.ready_recv.clone();
        while !*ready.borrow() {
            ready.changed().await?;
        }
        Ok(())
    }
}

/// The zkasper polling task.
struct ZkasperTask<S: ConsensusSpec, R: ConsensusRpc<S>> {
    feed: HttpProofFeed,
    /// Beacon API, used to resolve proved roots into execution payloads.
    beacon: R,
    store: ZkasperStore,
    config: ZkasperConfig,
    finalized_send: watch::Sender<Option<Block<Transaction>>>,
    ready_send: watch::Sender<bool>,
    sync_committee_finalized: watch::Receiver<Option<Block<Transaction>>>,
    last_served: Option<B256>,
    phantom: PhantomData<S>,
}

impl<S: ConsensusSpec, R: ConsensusRpc<S>> ZkasperTask<S, R> {
    /// Seed the store from the feed's bootstrap proof.
    async fn bootstrap(&mut self) -> Result<()> {
        let advertised = self.feed.get_vks().await?;
        for (name, feed_vk, ours) in [
            ("bootstrap", advertised.bootstrap, self.config.vks.bootstrap),
            (
                "epoch_diff",
                advertised.epoch_diff,
                self.config.vks.epoch_diff,
            ),
            (
                "finalization",
                advertised.finalization,
                self.config.vks.finalization,
            ),
        ] {
            if feed_vk != ours {
                warn!(
                    target: "helios::zkasper",
                    program = name,
                    "feed advertises a different {name} vk than the client is configured with; \
                     the configured key wins and proofs from the feed's program will be rejected"
                );
            }
        }

        let response = self.feed.get_bootstrap().await?;
        self.store.apply_bootstrap(
            &response.zisk_proof(),
            response.state(),
            self.config.trusted_state_root,
        )
    }

    /// Pull whatever the feed has, then publish if finality advanced.
    async fn advance(&mut self) -> Result<()> {
        self.pull_epoch_diffs().await;

        let finalization = self.feed.get_latest_finalization().await?;
        let claimed = finalization.state();

        // Nothing to do if this is the checkpoint already served.
        if self.last_served == Some(claimed.finalized_root) {
            return Ok(());
        }

        let already_at = self
            .store
            .finalized()
            .map(|f| f.finalized_epoch >= claimed.finalized_epoch)
            .unwrap_or(false);

        if !already_at {
            match self
                .store
                .apply_finalization(&finalization.zisk_proof(), claimed)?
            {
                Finalized::Confirmed => {}
                Finalized::Unconfirmed => {
                    info!(
                        target: "helios::zkasper",
                        epoch = claimed.finalized_epoch,
                        unconfirmed = ?self.store.unconfirmed_epochs(),
                        "finalization accepted but the accumulator chain is not confirmed yet; \
                         withholding the finalized block"
                    );
                    return Ok(());
                }
            }
        }

        let Some(root) = self.store.finalized_root() else {
            return Ok(());
        };
        if self.last_served == Some(root) {
            return Ok(());
        }

        let block = self.resolve_block(root).await?;
        self.cross_check(&block);

        info!(
            target: "helios::zkasper",
            beacon_root = %root,
            execution_block = block.header.inner.number,
            "serving PROOF-BACKED finalized block"
        );

        self.finalized_send.send_replace(Some(block));
        self.last_served = Some(root);
        let _ = self.ready_send.send(true);
        Ok(())
    }

    /// Apply every contiguous epoch diff the feed can supply.
    ///
    /// A missing diff is normal — it just means the feed has not produced the
    /// next epoch yet — so this stops quietly rather than erroring.
    async fn pull_epoch_diffs(&mut self) {
        loop {
            let Some(current) = self.store.accumulator() else {
                return;
            };
            let next = current.epoch + 1;

            let Ok(response) = self.feed.get_epoch_diff(next).await else {
                return;
            };

            if let Err(e) = self.anchor(&response).await {
                error!(
                    target: "helios::zkasper",
                    epoch = next,
                    error = %e,
                    "epoch diff failed beacon anchoring; refusing to extend the accumulator"
                );
                return;
            }

            if let Err(e) = self
                .store
                .apply_epoch_diff(&response.zisk_proof(), response.state())
            {
                error!(target: "helios::zkasper", epoch = next, error = %e, "epoch diff rejected");
                return;
            }
        }
    }

    /// Tie an epoch diff's claimed state root to a real beacon block.
    ///
    /// The epoch-diff proof commits to a state root but nothing that identifies
    /// *whose* state it is, so on its own a prover may name a fabricated state.
    /// The feed therefore supplies the block root whose post-state that should
    /// be; this fetches the block, re-hashes it to prove the server returned the
    /// block that root names, and checks the block's `state_root` matches the
    /// proof's.
    ///
    /// This does not make the diff sound — the block root itself is unproven
    /// metadata — but it forces claimed states onto blocks that actually exist.
    /// The binding check is [`ZkasperStore::apply_finalization`]'s confirmation
    /// rule.
    async fn anchor(&self, response: &super::rpc::AccumulatorProofResponse) -> Result<()> {
        let Some(block_root) = response.beacon_block_root else {
            warn!(
                target: "helios::zkasper",
                epoch = response.epoch,
                "epoch diff carries no beacon_block_root; cannot anchor it to a real block"
            );
            return Ok(());
        };

        let block = self.beacon.get_block_by_root(block_root).await?;
        let computed = block.tree_hash_root();
        if computed != block_root {
            return Err(eyre!(
                "beacon server returned a block hashing to {computed}, not the requested {block_root}"
            ));
        }
        if block.state_root != response.state_root {
            return Err(eyre!(
                "epoch diff claims state root {}, but block {block_root} has state root {}",
                response.state_root,
                block.state_root
            ));
        }
        Ok(())
    }

    /// Resolve a proved beacon block root into an execution block.
    ///
    /// The beacon block arrives untrusted from an RPC that could return
    /// anything; hashing it and comparing against the proved root is what makes
    /// the resulting execution payload trustworthy.
    async fn resolve_block(&self, root: B256) -> Result<Block<Transaction>> {
        let block = self.beacon.get_block_by_root(root).await?;
        let computed = block.tree_hash_root();
        if computed != root {
            return Err(eyre!(
                "beacon block hashes to {computed}, but the proof finalized {root}"
            ));
        }
        Ok(payload_to_block::<S>(
            block.body.execution_payload().clone(),
        ))
    }

    /// Compare zkasper's finalized block against the sync committee's.
    ///
    /// Purely advisory: the two finalize at different rates so a mismatch is
    /// usually just skew. A same-height hash disagreement is not, and is loud.
    fn cross_check(&self, zkasper_block: &Block<Transaction>) {
        let Some(sync_block) = self.sync_committee_finalized.borrow().clone() else {
            return;
        };
        if sync_block.header.inner.number != zkasper_block.header.inner.number {
            return;
        }
        if sync_block.header.hash != zkasper_block.header.hash {
            error!(
                target: "helios::zkasper",
                number = zkasper_block.header.inner.number,
                zkasper = %zkasper_block.header.hash,
                sync_committee = %sync_block.header.hash,
                "DIVERGENCE: zkasper and the sync committee finalized different blocks \
                 at the same height"
            );
        }
    }
}
