pub mod http_rpc;
pub mod mock_rpc;

use alloy::primitives::B256;
use async_trait::async_trait;
use eyre::Result;

use helios_consensus_core::{
    consensus_spec::ConsensusSpec,
    types::{BeaconBlock, Bootstrap, FinalityUpdate, OptimisticUpdate, Update},
};

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
pub trait ConsensusRpc<S: ConsensusSpec>: Send + Sync + 'static {
    fn new(path: &str) -> Self;
    async fn get_bootstrap(&self, checkpoint: B256) -> Result<Bootstrap<S>>;
    async fn get_updates(&self, period: u64, count: u8) -> Result<Vec<Update<S>>>;
    async fn get_finality_update(&self) -> Result<FinalityUpdate<S>>;
    async fn get_optimistic_update(&self) -> Result<OptimisticUpdate<S>>;
    async fn get_block(&self, slot: u64) -> Result<BeaconBlock<S>>;
    /// Fetch a beacon block by its root rather than its slot.
    ///
    /// The beacon API's `block_id` already accepts a root, so this is the same
    /// endpoint as [`Self::get_block`] with a different identifier. zkasper
    /// needs it because a finalization proof names a block *root*, never a slot.
    ///
    /// The returned block is untrusted: the caller must hash it and compare
    /// against the root it asked for.
    async fn get_block_by_root(&self, root: B256) -> Result<BeaconBlock<S>>;
    async fn chain_id(&self) -> Result<u64>;
}
