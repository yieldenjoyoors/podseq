//! podseq library: sequencer and full-node building blocks.
//!
//! The `podseq` binary drives these modules; the fuzz workspace exercises
//! the force-inclusion decision core through its seam traits.

#![forbid(unsafe_code)]

pub mod block_signer;
pub mod bridge;
pub mod carrier;
pub mod config;
pub mod full_node;
pub mod gas;
pub mod inbox;
pub mod keyring;
pub mod mcp;
pub mod metrics;
pub mod rotation;
pub mod rpc_proxy;
pub mod runner;
pub mod settlement;
pub mod store;
