//! zkasper hybrid consensus demo.
//!
//! Drives a [`ZkasperStore`] through a full bootstrap → epoch-diff →
//! finalization cycle against a fixture proof feed, then resolves the proved
//! beacon root into a real execution block.
//!
//! # What is real here
//!
//! - The **beacon block** is real mainnet data (slot 7109344, the finalized
//!   checkpoint in Helios's own `ethereum/testdata`). Its root is recomputed by
//!   SSZ-hashing the block, and the execution payload is extracted from it.
//! - The **store logic** is the real adaptor: binding, contiguity, monotonicity
//!   and the accumulator confirmation rule all run exactly as in production.
//!
//! # What is fixture
//!
//! - The **Zisk proof bodies are empty**, because no mainnet zkasper prover
//!   exists yet. The store runs in [`ProofVerification::FixtureStructuralOnly`],
//!   which skips only `verify_vadcop_final_proof`. Everything else still runs.
//! - The **accumulator commitments and program VKs** are fixture values.
//!
//! Run via `scripts/demo.sh`.

use std::path::{Path, PathBuf};

use alloy::primitives::B256;
use eyre::{eyre, Result};
use tree_hash::TreeHash;

use helios_consensus_core::consensus_spec::MainnetConsensusSpec;
use helios_ethereum::consensus::payload_to_block;
use helios_ethereum::rpc::{mock_rpc::MockRpc, ConsensusRpc};
use helios_ethereum::zkasper::proof::{ProofVerification, ZiskProof};
use helios_ethereum::zkasper::rpc::{HttpProofFeed, ProofFeed};
use helios_ethereum::zkasper::store::{Finalized, ZkasperStore, ZkasperVks};

/// Slot of the finalized checkpoint in Helios's mainnet testdata.
const FINALIZED_SLOT: u64 = 7_109_344;
/// 7109344 / 32 — an exact epoch boundary, so the block's post-state is the
/// epoch-boundary state the accumulator advances into.
const FINALIZED_EPOCH: u64 = FINALIZED_SLOT / 32;

const VKS: ZkasperVks = ZkasperVks {
    bootstrap: [11, 0, 0, 0],
    epoch_diff: [22, 0, 0, 0],
    finalization: [33, 0, 0, 0],
};

fn rule(title: &str) {
    println!(
        "\n\x1b[1m── {title} {}\x1b[0m",
        "─".repeat(58usize.saturating_sub(title.len()))
    );
}

fn proved(msg: &str) {
    println!("  \x1b[32m[PROOF-BACKED]\x1b[0m {msg}");
}

fn fixture(msg: &str) {
    println!("  \x1b[33m[FIXTURE]\x1b[0m      {msg}");
}

fn sync_committee(msg: &str) {
    println!("  \x1b[36m[SYNC-CTTEE]\x1b[0m   {msg}");
}

fn detail(msg: &str) {
    println!("                  {msg}");
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let testdata = PathBuf::from(
        std::env::var("ZKASPER_TESTDATA").unwrap_or_else(|_| "ethereum/testdata".into()),
    );
    let fixtures = PathBuf::from(
        std::env::var("ZKASPER_FIXTURES").unwrap_or_else(|_| "/tmp/zkasper-fixtures".into()),
    );
    // Defaults to reading the fixture directory directly; demo.sh overrides this
    // with an HTTP URL so the network path is exercised too.
    let feed_url =
        std::env::var("ZKASPER_FEED").unwrap_or_else(|_| format!("file://{}", fixtures.display()));

    if !testdata
        .join("blocks")
        .join(format!("{FINALIZED_SLOT}.json"))
        .exists()
    {
        return Err(eyre!(
            "mainnet testdata not found at {}; run this from the repository root",
            testdata.display()
        ));
    }

    // ---------------------------------------------------------------------
    rule("1. Build the fixture proof feed from real mainnet data");
    // ---------------------------------------------------------------------
    let beacon = <MockRpc as ConsensusRpc<MainnetConsensusSpec>>::new(testdata.to_str().unwrap());
    let block =
        <MockRpc as ConsensusRpc<MainnetConsensusSpec>>::get_block(&beacon, FINALIZED_SLOT).await?;
    let block_root = block.tree_hash_root();
    let state_root = block.state_root;

    proved(&format!(
        "beacon block slot {FINALIZED_SLOT} SSZ-hashes to {block_root}"
    ));
    detail(&format!("its post-state root is {state_root}"));
    detail(&format!(
        "epoch {FINALIZED_EPOCH} (slot is an exact epoch boundary)"
    ));

    build_fixtures(&fixtures, &testdata, block_root, state_root)?;
    fixture(&format!("proof feed written to {}", fixtures.display()));
    detail(&format!("serving from {feed_url}"));

    let feed = HttpProofFeed::new(&feed_url);

    // A missing feed is fatal, never a silent fall back to the sync committee.
    let vks = feed
        .get_vks()
        .await
        .map_err(|e| eyre!("zkasper proof feed is unavailable, refusing to continue: {e}"))?;
    if ZkasperVks::from(vks) != VKS {
        return Err(eyre!(
            "feed advertises unexpected program verification keys"
        ));
    }
    proved("feed reachable; advertised program VKs match the configured ones");

    // ---------------------------------------------------------------------
    rule("2. Happy path: bootstrap → epoch diff → finalization");
    // ---------------------------------------------------------------------
    let mut store = ZkasperStore::new(VKS, ProofVerification::FixtureStructuralOnly);
    fixture("store in FixtureStructuralOnly mode: proof bodies are empty and the");
    detail("Zisk cryptographic check is SKIPPED. All binding logic still runs.");

    let bootstrap = feed.get_bootstrap().await?;
    let trusted = bootstrap.state_root;
    store.apply_bootstrap(&bootstrap.zisk_proof(), bootstrap.state(), trusted)?;
    proved(&format!("bootstrap accepted at epoch {}", bootstrap.epoch));
    detail(&format!(
        "pinned to the operator-supplied state root {trusted}"
    ));

    let diff = feed.get_epoch_diff(FINALIZED_EPOCH).await?;

    // Anchor: prove the claimed state root belongs to a block that exists.
    let anchor_root = diff.beacon_block_root.expect("fixture supplies an anchor");
    let anchor =
        <MockRpc as ConsensusRpc<MainnetConsensusSpec>>::get_block_by_root(&beacon, anchor_root)
            .await?;
    if anchor.tree_hash_root() != anchor_root {
        return Err(eyre!(
            "anchor block does not hash to the root it was fetched by"
        ));
    }
    if anchor.state_root != diff.state_root {
        return Err(eyre!(
            "epoch diff state root does not match the anchor block"
        ));
    }
    proved(&format!("epoch diff anchored to real block {anchor_root}"));
    detail("re-hashed the block and matched its state_root against the proof");

    store.apply_epoch_diff(&diff.zisk_proof(), diff.state())?;
    println!("  \x1b[31m[UNBOUND]\x1b[0m      epoch diff applied, but the proof commits NOTHING");
    detail("about its starting state. This transition is prover-trusted.");
    detail(&format!(
        "unconfirmed epochs: {:?}",
        store.unconfirmed_epochs()
    ));
    assert_eq!(store.finalized_root(), None);
    detail("finalized_root() is None: nothing unconfirmed is ever served.");

    let finalization = feed.get_latest_finalization().await?;
    let outcome = store.apply_finalization(&finalization.zisk_proof(), finalization.state())?;
    assert_eq!(outcome, Finalized::Confirmed);
    proved(&format!(
        "finalization accepted at epoch {}",
        finalization.finalized_epoch
    ));
    detail("bound to the accumulator commitment the store tracks");
    proved("ACCUMULATOR CONFIRMED: the finalization names the same state root the");
    detail("epoch diff passed through, so the chain is on the canonical chain.");

    let finalized_root = store
        .finalized_root()
        .ok_or_else(|| eyre!("expected a confirmed finalized root"))?;
    detail(&format!("finalized beacon root: {finalized_root}"));

    // ---------------------------------------------------------------------
    rule("3. Attack path: a branched accumulator is refused");
    // ---------------------------------------------------------------------
    let mut attacked = ZkasperStore::new(VKS, ProofVerification::FixtureStructuralOnly);
    attacked.apply_bootstrap(&bootstrap.zisk_proof(), bootstrap.state(), trusted)?;

    // The prover branches: same epoch, a fabricated validator-set state root.
    let mut branched = diff.state();
    branched.state_root = B256::repeat_byte(0xba);
    branched.accumulator_commitment = [1, 3, 3, 7];
    attacked
        .apply_epoch_diff(&ZiskProof::default(), branched)
        .expect("the branch is ACCEPTED: nothing in an epoch-diff proof can catch it");
    println!("  \x1b[31m[UNBOUND]\x1b[0m      branched epoch diff ACCEPTED into the accumulator");
    detail(&format!("fabricated state root {}", branched.state_root));

    // The finalization proof names the real state root, and the store notices.
    let mut real = finalization.state();
    real.accumulator_commitment = [1, 3, 3, 7]; // attacker matches the commitment
    let err = attacked
        .apply_finalization(&ZiskProof::default(), real)
        .expect_err("the branch must be caught here");
    proved("REFUSED at finalization:");
    for line in err.to_string().lines() {
        detail(&format!("\x1b[31m{}\x1b[0m", line.trim()));
    }
    assert_eq!(attacked.finalized_root(), None);
    detail("finalized_root() stays None. The branch is never served.");

    // ---------------------------------------------------------------------
    rule("4. Resolve the proved root down to an execution block");
    // ---------------------------------------------------------------------
    let finalized_block =
        <MockRpc as ConsensusRpc<MainnetConsensusSpec>>::get_block_by_root(&beacon, finalized_root)
            .await?;
    let recomputed = finalized_block.tree_hash_root();
    if recomputed != finalized_root {
        return Err(eyre!(
            "beacon block hashes to {recomputed}, but the proof finalized {finalized_root}"
        ));
    }
    proved("beacon block re-hashed and matched against the proved root");
    detail("the block came from an untrusted RPC; this hash is what makes it usable");

    let execution =
        payload_to_block::<MainnetConsensusSpec>(finalized_block.body.execution_payload().clone());
    proved(&format!(
        "execution block #{} extracted from the proved beacon block",
        execution.header.inner.number
    ));
    detail(&format!("hash       {}", execution.header.hash));
    detail(&format!("state root {}", execution.header.inner.state_root));
    detail(&format!("txs        {}", execution.transactions.len()));

    // ---------------------------------------------------------------------
    rule("5. What a full node would serve");
    // ---------------------------------------------------------------------
    proved("eth_getBalance(addr, \"finalized\") verifies a Merkle proof against");
    detail(&format!(
        "state root {} above,",
        execution.header.inner.state_root
    ));
    detail("which this client accepted only because a zkasper finalization proof");
    detail("named it and the accumulator chain was confirmed.");
    sync_committee("eth_getBalance(addr, \"latest\") and eth_call take the sync-committee");
    detail("path unchanged. zkasper finality lags ~12.8 min, and helios-core gates");
    detail("`latest` on a 60s head age, so the sync committee still drives the head.");
    println!();
    println!("  Run the hybrid client for real with:");
    println!("    EthereumClientBuilder::new().zkasper(ZkasperConfig::new(feed, vks, root))");
    println!();
    Ok(())
}

/// Write a fixture proof feed derived from the real testdata block.
///
/// The accumulator values are invented; the state root, block root and the
/// beacon block itself are real.
fn build_fixtures(dir: &Path, testdata: &Path, block_root: B256, state_root: B256) -> Result<()> {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir.join("epoch_diff"))?;
    std::fs::create_dir_all(dir.join("finalization"))?;

    // The beacon block is already addressable by root in the testdata tree, at
    // `blocks_by_root/{root}.json`, so `get_block_by_root` resolves it there.
    debug_assert!(testdata
        .join("blocks_by_root")
        .join(format!("{block_root}.json"))
        .exists());

    let commitment = ["1", "2", "3", "4"];
    let acc_root = ["5", "6", "7", "8"];

    std::fs::write(
        dir.join("vks.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "bootstrap": ["11", "0", "0", "0"],
            "epoch_diff": ["22", "0", "0", "0"],
            "finalization": ["33", "0", "0", "0"],
        }))?,
    )?;

    // Bootstrap one epoch before the finalized one, at a pinned state root.
    std::fs::write(
        dir.join("bootstrap.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "proof": "",
            "accumulator_commitment": commitment,
            "acc_root": acc_root,
            "total_active_balance": "32000000000000000",
            "state_root": B256::repeat_byte(0x11),
            "epoch": (FINALIZED_EPOCH - 1).to_string(),
        }))?,
    )?;

    // The epoch diff into the finalized epoch, carrying the real state root and
    // the real block root to anchor against.
    std::fs::write(
        dir.join("epoch_diff")
            .join(format!("{FINALIZED_EPOCH}.json")),
        serde_json::to_string_pretty(&serde_json::json!({
            "proof": "",
            "accumulator_commitment": commitment,
            "acc_root": acc_root,
            "total_active_balance": "32000000000000000",
            "state_root": state_root,
            "epoch": FINALIZED_EPOCH.to_string(),
            "beacon_block_root": block_root,
        }))?,
    )?;

    std::fs::write(
        dir.join("finalization").join("latest.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "proof": "",
            "accumulator_commitment": commitment,
            "finalized_epoch": FINALIZED_EPOCH.to_string(),
            "finalized_root": block_root,
            "finalized_state_root": state_root,
        }))?,
    )?;

    Ok(())
}
