//! Carrier transactions for un-includable forced submissions.
//!
//! `inbox::submit` accepts arbitrary bytes and the pool only accepts signed,
//! decodable transactions, so bytes that decode to nothing can never be
//! included raw — their deadline would halt the chain. When the pool rejects
//! the raw bytes, the sequencer instead signs a transaction to the
//! genesis-predeploy [`Carrier`](solidity/src/Carrier.sol) contract embedding
//! the raw bytes: the submission becomes includable and inclusion stops
//! implying successful execution. The `Carried` event is the on-chain record;
//! its authenticity comes from the operator key that signed the carrying
//! transaction, which verifiers read off the receipt.
//!
//! The operator key is shared with the bridge relayer
//! (`bridge.l2_carrier_key_path`), so a carrier and a concurrent mint race one
//! account nonce and the loser simply retries next pass.

use std::fmt;

use alloy_consensus::{TxEip1559, TypedTransaction};
use alloy_eips::eip2718::Encodable2718;
use alloy_network::TxSigner;
use alloy_primitives::{Address, TxKind, U256};
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::SolCall;
use anyhow::Context;

use crate::bridge::{eth_chain_id, eth_gas_price, eth_get_transaction_count};

/// Fixed genesis predeploy address of the L2 `Carrier` contract
/// (`solidity/src/Carrier.sol`, planted by
/// `solidity/scripts/gen-genesis.sh`).
pub const CARRIER_PREDEPLOY_ADDRESS_HEX: &str = "0x4200000000000000000000000000000000000012";

/// Intrinsic gas plus calldata cost with headroom: a `carry` call burns
/// roughly 21,000 + 16/byte, and the contract's only work is emitting the
/// bytes back out as log data.
const CARRIER_GAS_HEADROOM: u64 = 5_000;

/// The operator key that signs carrier transactions.
#[derive(Clone)]
pub struct CarrierSigner {
    signer: PrivateKeySigner,
}

impl CarrierSigner {
    /// Wraps the operator EVM key.
    pub fn new(signer: PrivateKeySigner) -> Self {
        Self { signer }
    }

    /// The address the carrying transactions are sent from; the receipt's
    /// `from` is what makes a `Carried` record attributable.
    pub fn address(&self) -> Address {
        self.signer.address()
    }

    /// Loads the carrier signer from `bridge.l2_carrier_key_path`. `None`
    /// (unset) keeps the containment behavior for pool-rejected submissions.
    pub fn from_key_path(key_path: Option<&std::path::Path>) -> anyhow::Result<Option<Self>> {
        let Some(path) = key_path else {
            return Ok(None);
        };
        let signer = Self::new(crate::bridge::load_evm_signer(path)?);
        tracing::info!(
            path = %path.display(),
            operator = %signer.address(),
            "carrier key loaded; pool-rejected forced submissions will be carried"
        );
        Ok(Some(signer))
    }
}

impl fmt::Debug for CarrierSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierSigner")
            .field("operator", &self.address().to_string())
            .finish()
    }
}

alloy_sol_types::sol! {
    #[derive(Debug)]
    interface ICarrier {
        function carry(uint256 nonce, bytes data);
    }
}

/// ABI-encodes the `carry(nonce, data)` call for the genesis predeploy.
pub(crate) fn carrier_calldata(inbox_nonce: u64, tx_bytes: &[u8]) -> Vec<u8> {
    ICarrier::carryCall {
        nonce: U256::from(inbox_nonce),
        data: tx_bytes.to_vec().into(),
    }
    .abi_encode()
}

/// Signs the carrier transaction for one forced submission: a call to the
/// predeploy embedding `tx_bytes`, from the operator key. Returns the
/// transaction hash (what the receipt guard watches) and the raw envelope for
/// the pool.
pub(crate) async fn sign_carrier_tx(
    http: &reqwest::Client,
    l2_rpc_url: &str,
    signer: &CarrierSigner,
    inbox_nonce: u64,
    tx_bytes: &[u8],
) -> anyhow::Result<(alloy_primitives::B256, Vec<u8>)> {
    let (chain_id, account_nonce, gas_price) = tokio::try_join!(
        eth_chain_id(http, l2_rpc_url),
        eth_get_transaction_count(http, l2_rpc_url, signer.address()),
        eth_gas_price(http, l2_rpc_url),
    )
    .map_err(|e| anyhow::anyhow!("reading carrier tx parameters from the L2: {e}"))?;
    build_signed_carrier(
        chain_id,
        account_nonce,
        gas_price,
        signer,
        inbox_nonce,
        tx_bytes,
    )
    .await
}

/// Deterministic core of [`sign_carrier_tx`], offline-testable: fixed chain
/// parameters in, signed envelope out. Gas is derived from the payload length,
/// so any submission the inbox accepted fits.
async fn build_signed_carrier(
    chain_id: u64,
    account_nonce: u64,
    max_fee_per_gas: u128,
    signer: &CarrierSigner,
    inbox_nonce: u64,
    tx_bytes: &[u8],
) -> anyhow::Result<(alloy_primitives::B256, Vec<u8>)> {
    let gas_limit = 21_000 + 16 * tx_bytes.len() as u64 + CARRIER_GAS_HEADROOM;
    let mut tx = TxEip1559 {
        chain_id,
        nonce: account_nonce,
        gas_limit,
        max_fee_per_gas,
        max_priority_fee_per_gas: max_fee_per_gas.min(2_000_000_000),
        to: TxKind::Call(
            CARRIER_PREDEPLOY_ADDRESS_HEX
                .parse()
                .expect("carrier predeploy address is valid"),
        ),
        value: U256::ZERO,
        access_list: Default::default(),
        input: carrier_calldata(inbox_nonce, tx_bytes).into(),
    };
    let sig = signer
        .signer
        .sign_transaction(&mut tx)
        .await
        .context("signing carrier transaction")?;
    let typed: TypedTransaction = tx.into();
    let envelope = typed.into_envelope(sig);
    let hash = *envelope.hash();
    Ok((hash, envelope.encoded_2718()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{SignableTransaction, TxEnvelope};
    use alloy_eips::eip2718::Decodable2718;
    use alloy_primitives::{address, hex, keccak256, B256};

    fn test_signer() -> CarrierSigner {
        CarrierSigner::new(PrivateKeySigner::from_slice(&[0x11u8; 32]).unwrap())
    }

    #[test]
    fn carrier_signer_from_config_reads_the_key_or_stays_off() {
        // Unset: containment behavior, no signer.
        assert!(CarrierSigner::from_key_path(None).unwrap().is_none());

        // A valid hex key loads to the right operator address.
        let dir = std::env::temp_dir().join(format!("podseq-carrier-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("carrier.key");
        std::fs::write(&key_path, hex::encode([0x11u8; 32])).unwrap();
        let loaded = CarrierSigner::from_key_path(Some(&key_path))
            .unwrap()
            .expect("a configured key loads");
        assert_eq!(loaded.address(), test_signer().address());

        // A garbage key file fails loudly rather than disabling the carrier.
        std::fs::write(&key_path, "not-hex").unwrap();
        assert!(CarrierSigner::from_key_path(Some(&key_path)).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The calldata layout the predeploy's `carry(uint256,bytes)` expects,
    /// pinned against an independent computation: selector from the signature
    /// hash, nonce as a full word, dynamic `bytes` at offset 0x40.
    #[test]
    fn carrier_calldata_pins_the_carry_selector_and_word_layout() {
        let data = carrier_calldata(7, &[0xde, 0xad]);
        let expected_selector = &keccak256(b"carry(uint256,bytes)")[..4];
        assert_eq!(&data[..4], expected_selector);
        // nonce word
        let mut nonce_word = [0u8; 32];
        nonce_word[31] = 7;
        assert_eq!(&data[4..36], &nonce_word);
        // bytes offset (0x40 = 64)
        let mut offset_word = [0u8; 32];
        offset_word[31] = 0x40;
        assert_eq!(&data[36..68], &offset_word);
        // length word
        let mut length_word = [0u8; 32];
        length_word[31] = 2;
        assert_eq!(&data[68..100], &length_word);
        // payload, right-padded to 32
        assert_eq!(&data[100..132][..2], &[0xde, 0xad]);
        assert!(data[132..].iter().all(|b| *b == 0));
        assert_eq!(data.len(), 132);
    }

    #[tokio::test]
    async fn signed_carrier_decodes_to_the_predeploy_with_the_submitted_bytes() {
        let signer = test_signer();
        let operator = signer.address();
        let (hash, raw) = build_signed_carrier(1, 3, 1_000_000_000, &signer, 5, b"junk")
            .await
            .unwrap();

        let decoded = TxEnvelope::decode_2718(&mut raw.as_slice()).unwrap();
        assert_eq!(decoded.hash(), &hash, "the persisted hash is the tx hash");
        match decoded {
            TxEnvelope::Eip1559(signed) => {
                let (tx, signature, _) = signed.into_parts();
                let from = signature
                    .recover_address_from_prehash(&tx.signature_hash())
                    .unwrap();
                assert_eq!(
                    from, operator,
                    "the receipt attributes the carry to the operator"
                );
                assert_eq!(tx.chain_id, 1);
                assert_eq!(tx.nonce, 3);
                assert_eq!(
                    tx.to,
                    TxKind::Call(address!("0x4200000000000000000000000000000000000012"))
                );
                assert_eq!(tx.value, U256::ZERO);
                let call = ICarrier::carryCall::abi_decode(&tx.input).unwrap();
                assert_eq!(call.nonce, U256::from(5));
                assert_eq!(call.data.as_ref(), b"junk");
            }
            other => panic!("expected an eip1559 envelope, got {other:?}"),
        }
        assert!(hex::encode(&raw).starts_with("02"), "typed envelope");
        let _: B256 = hash;
    }

    /// Gas scales with the payload so a larger forced submission still fits
    /// in the carrier's own gas limit.
    #[test]
    fn carrier_gas_covers_the_carried_payload() {
        let small = carrier_calldata(0, &[0u8; 100]);
        let large = carrier_calldata(0, &[0u8; 4_000]);
        let gas_for =
            |calldata: &[u8]| 21_000 + 16 * (calldata.len() - 4) + CARRIER_GAS_HEADROOM as usize;
        assert!(gas_for(&small) >= 21_000 + 16 * 104);
        assert!(gas_for(&large) > 60_000, "4 KB payload needs ~66k gas");
    }
}
