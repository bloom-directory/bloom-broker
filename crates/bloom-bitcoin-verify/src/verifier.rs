use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use bitcoin::consensus::encode::{deserialize_hex, serialize};
use bitcoin::hashes::Hash as _;
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{Address, Amount, CompressedPublicKey, Network, ScriptBuf, Transaction, Txid};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::evidence::BitcoinTransferEvidence;

/// Maximum inputs per Bitcoin transaction, matching local Signer's
/// `maximum_batch_size` (32) and Broker's `BATCH_CHILD_MAX_COUNT` (32).
pub const MAX_INPUTS: usize = 32;
/// Minimum relayable fee rate enforced by the verifier (sat/vB).
pub const MIN_FEE_RATE_SAT_VB: u64 = 1;
/// Maximum fee rate enforced by the verifier (sat/vB).
pub const MAX_FEE_RATE_SAT_VB: u64 = 500;
/// Hard absolute fee ceiling in satoshis (0.01 BTC). Allows a 32-input P2WPKH
/// sweep (~2,218 vB) up to ~450 sat/vB while blocking catastrophic fee bugs.
pub const MAX_FEE_SATS: u64 = 1_000_000;

/// Conservative P2WPKH witness byte size per input: item count (1) +
/// sig length (1) + max DER sig with sighash byte (72) + pubkey length (1) +
/// compressed pubkey (33) = 108 bytes.
const P2WPKH_WITNESS_BYTES_PER_INPUT: u64 = 108;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedBitcoinTransfer {
    pub sender_address: String,
    pub destination: String,
    pub amount_sats: u64,
    pub change_sats: u64,
    pub fee_sats: u64,
    pub estimated_vbytes: u64,
    pub input_count: usize,
    pub payload_digest: [u8; 32],
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum VerifyError {
    #[error("payload digest does not match evidence bytes")]
    PayloadDigestMismatch,
    #[error("malformed evidence JSON: {0}")]
    MalformedEvidence(String),
    #[error("malformed unsigned Bitcoin transaction: {0}")]
    MalformedTransaction(String),
    #[error("unsigned transaction is not canonically encoded")]
    NonCanonicalTransaction,
    #[error("input count must be between 1 and {MAX_INPUTS}, got {0}")]
    InvalidInputCount(usize),
    #[error("prev_txs_hex count ({prev_txs}) must be between 1 and input count ({inputs})")]
    InvalidPrevTxCount { prev_txs: usize, inputs: usize },
    #[error("malformed previous transaction {index}: {reason}")]
    MalformedPrevTx { index: usize, reason: String },
    #[error("previous transaction {0} is not canonically encoded")]
    NonCanonicalPrevTx(usize),
    #[error("duplicate previous transaction {0}")]
    DuplicatePrevTx(String),
    #[error("missing previous transaction for input {0}")]
    MissingPrevTx(usize),
    #[error("unused previous transaction in evidence")]
    UnusedPrevTx,
    #[error("input {index} references out-of-bounds vout {vout}")]
    InvalidPrevOutIndex { index: usize, vout: u32 },
    #[error("input {0} previous output scriptPubKey does not belong to the signer's P2WPKH key")]
    InputScriptMismatch(usize),
    #[error("ordered_hashes length ({hashes}) does not match input count ({inputs})")]
    OrderedHashesLengthMismatch { hashes: usize, inputs: usize },
    #[error("duplicate input outpoint in transaction")]
    DuplicateInputOutpoint,
    #[error("input {0} must have empty script_sig and witness")]
    NonEmptyInputScriptOrWitness(usize),
    #[error("invalid compressed secp256k1 signer public key")]
    InvalidSignerPublicKey,
    #[error("input {0} BIP-143 sighash does not match ordered_hashes")]
    SighashMismatch(usize),
    #[error("invalid Bitcoin mainnet destination address: {0}")]
    InvalidDestinationAddress(String),
    #[error("output {index} is below dust limit ({value} < {dust})")]
    DustOutput { index: usize, value: u64, dust: u64 },
    #[error("unexpected output layout: {0}")]
    UnexpectedOutputs(String),
    #[error("arithmetic overflow computing transaction totals")]
    AmountOverflow,
    #[error("transaction outputs ({total_out}) must be strictly less than inputs ({total_in})")]
    InsufficientInputs { total_in: u64, total_out: u64 },
    #[error("declared fee ({declared}) does not match computed fee ({computed})")]
    FeeMismatch { declared: u64, computed: u64 },
    #[error("fee {fee_sats} sats exceeds hard ceiling of {MAX_FEE_SATS} sats")]
    FeeExceedsCeiling { fee_sats: u64 },
    #[error(
        "fee {fee_sats} sats for {vbytes} vB is outside {MIN_FEE_RATE_SAT_VB}-{MAX_FEE_RATE_SAT_VB} sat/vB"
    )]
    FeeRateOutOfBounds { fee_sats: u64, vbytes: u64 },
}

/// Independently parse and verify a native Bitcoin mainnet P2WPKH transfer.
pub fn verify_native_transfer(
    evidence_bytes: &[u8],
    expected_compressed_pubkey: [u8; 33],
    expected_destination: &str,
    expected_amount_sats: u64,
    expected_fee_sats: u64,
    expected_ordered_hashes: &[[u8; 32]],
    expected_payload_digest: Option<[u8; 32]>,
) -> Result<VerifiedBitcoinTransfer, VerifyError> {
    let payload_digest: [u8; 32] = Sha256::digest(evidence_bytes).into();
    if let Some(expected) = expected_payload_digest
        && payload_digest != expected
    {
        return Err(VerifyError::PayloadDigestMismatch);
    }

    let evidence: BitcoinTransferEvidence = serde_json::from_slice(evidence_bytes)
        .map_err(|error| VerifyError::MalformedEvidence(error.to_string()))?;

    let raw_tx = hex::decode(&evidence.unsigned_tx_hex)
        .map_err(|error| VerifyError::MalformedTransaction(error.to_string()))?;
    let tx: Transaction = deserialize_hex(&evidence.unsigned_tx_hex)
        .map_err(|error| VerifyError::MalformedTransaction(error.to_string()))?;
    if serialize(&tx) != raw_tx {
        return Err(VerifyError::NonCanonicalTransaction);
    }

    let input_count = tx.input.len();
    if input_count == 0 || input_count > MAX_INPUTS {
        return Err(VerifyError::InvalidInputCount(input_count));
    }
    if evidence.prev_txs_hex.is_empty() || evidence.prev_txs_hex.len() > input_count {
        return Err(VerifyError::InvalidPrevTxCount {
            prev_txs: evidence.prev_txs_hex.len(),
            inputs: input_count,
        });
    }
    if expected_ordered_hashes.len() != input_count {
        return Err(VerifyError::OrderedHashesLengthMismatch {
            hashes: expected_ordered_hashes.len(),
            inputs: input_count,
        });
    }

    let mut prev_txs: HashMap<Txid, Transaction> =
        HashMap::with_capacity(evidence.prev_txs_hex.len());
    for (index, prev_hex) in evidence.prev_txs_hex.iter().enumerate() {
        let raw_prev = hex::decode(prev_hex).map_err(|error| VerifyError::MalformedPrevTx {
            index,
            reason: error.to_string(),
        })?;
        let prev_tx: Transaction =
            deserialize_hex(prev_hex).map_err(|error| VerifyError::MalformedPrevTx {
                index,
                reason: error.to_string(),
            })?;
        if serialize(&prev_tx) != raw_prev {
            return Err(VerifyError::NonCanonicalPrevTx(index));
        }
        let txid = prev_tx.compute_txid();
        if prev_txs.insert(txid, prev_tx).is_some() {
            return Err(VerifyError::DuplicatePrevTx(txid.to_string()));
        }
    }

    let signer_pubkey = CompressedPublicKey::from_slice(&expected_compressed_pubkey)
        .map_err(|_| VerifyError::InvalidSignerPublicKey)?;
    let wpkh = signer_pubkey.wpubkey_hash();
    let expected_p2wpkh = ScriptBuf::new_p2wpkh(&wpkh);
    let sender_address = Address::p2wpkh(&signer_pubkey, Network::Bitcoin).to_string();

    let mut seen_outpoints = HashSet::with_capacity(input_count);
    let mut used_prev_txids = HashSet::with_capacity(prev_txs.len());
    let mut verified_input_values = Vec::with_capacity(input_count);
    for (index, input) in tx.input.iter().enumerate() {
        if !seen_outpoints.insert(input.previous_output) {
            return Err(VerifyError::DuplicateInputOutpoint);
        }
        if !input.script_sig.is_empty() || !input.witness.is_empty() {
            return Err(VerifyError::NonEmptyInputScriptOrWitness(index));
        }
        let prev_tx = prev_txs
            .get(&input.previous_output.txid)
            .ok_or(VerifyError::MissingPrevTx(index))?;
        used_prev_txids.insert(input.previous_output.txid);
        let prev_out = prev_tx
            .output
            .get(input.previous_output.vout as usize)
            .ok_or(VerifyError::InvalidPrevOutIndex {
                index,
                vout: input.previous_output.vout,
            })?;
        if prev_out.script_pubkey != expected_p2wpkh {
            return Err(VerifyError::InputScriptMismatch(index));
        }
        verified_input_values.push(prev_out.value.to_sat());
    }
    if used_prev_txids.len() != prev_txs.len() {
        return Err(VerifyError::UnusedPrevTx);
    }

    let mut sighash_cache = SighashCache::new(&tx);
    for (index, (&value_sats, expected_hash)) in verified_input_values
        .iter()
        .zip(expected_ordered_hashes.iter())
        .enumerate()
    {
        let sighash = sighash_cache
            .p2wpkh_signature_hash(
                index,
                &expected_p2wpkh,
                Amount::from_sat(value_sats),
                EcdsaSighashType::All,
            )
            .map_err(|_| VerifyError::SighashMismatch(index))?;
        if sighash.to_byte_array() != *expected_hash {
            return Err(VerifyError::SighashMismatch(index));
        }
    }

    let destination_addr = Address::from_str(expected_destination)
        .map_err(|error| VerifyError::InvalidDestinationAddress(error.to_string()))?
        .require_network(Network::Bitcoin)
        .map_err(|error| VerifyError::InvalidDestinationAddress(error.to_string()))?;
    let expected_dest_script = destination_addr.script_pubkey();

    if tx.output.is_empty() || tx.output.len() > 2 {
        return Err(VerifyError::UnexpectedOutputs(format!(
            "expected 1 or 2 outputs, got {}",
            tx.output.len()
        )));
    }

    for (index, output) in tx.output.iter().enumerate() {
        let dust = output.script_pubkey.minimal_non_dust().to_sat();
        let value = output.value.to_sat();
        if value < dust {
            return Err(VerifyError::DustOutput { index, value, dust });
        }
    }

    let mut matched_dest = false;
    let mut change_sats: u64 = 0;
    let mut change_count = 0usize;
    let is_self_transfer = expected_dest_script == expected_p2wpkh;

    for output in &tx.output {
        let value = output.value.to_sat();
        if is_self_transfer {
            if output.script_pubkey != expected_p2wpkh {
                return Err(VerifyError::UnexpectedOutputs(
                    "self-transfer contains an output to another script".to_owned(),
                ));
            }
            if !matched_dest && value == expected_amount_sats {
                matched_dest = true;
            } else {
                change_count += 1;
                change_sats = change_sats
                    .checked_add(value)
                    .ok_or(VerifyError::AmountOverflow)?;
            }
        } else if output.script_pubkey == expected_dest_script {
            if matched_dest {
                return Err(VerifyError::UnexpectedOutputs(
                    "duplicate destination output".to_owned(),
                ));
            }
            if value != expected_amount_sats {
                return Err(VerifyError::UnexpectedOutputs(format!(
                    "destination output value {value} does not match declared {expected_amount_sats}"
                )));
            }
            matched_dest = true;
        } else if output.script_pubkey == expected_p2wpkh {
            change_count += 1;
            change_sats = change_sats
                .checked_add(value)
                .ok_or(VerifyError::AmountOverflow)?;
        } else {
            return Err(VerifyError::UnexpectedOutputs(
                "transaction contains an undeclared recipient output".to_owned(),
            ));
        }
    }

    if !matched_dest {
        return Err(VerifyError::UnexpectedOutputs(
            "declared destination output was not found".to_owned(),
        ));
    }
    if change_count > 1 {
        return Err(VerifyError::UnexpectedOutputs(
            "at most one change output is allowed".to_owned(),
        ));
    }

    let total_in = verified_input_values
        .iter()
        .try_fold(0u64, |acc, &v| acc.checked_add(v))
        .ok_or(VerifyError::AmountOverflow)?;
    let total_out = tx
        .output
        .iter()
        .try_fold(0u64, |acc, out| acc.checked_add(out.value.to_sat()))
        .ok_or(VerifyError::AmountOverflow)?;
    if total_in <= total_out {
        return Err(VerifyError::InsufficientInputs {
            total_in,
            total_out,
        });
    }
    let fee_sats = total_in - total_out;
    if fee_sats != expected_fee_sats {
        return Err(VerifyError::FeeMismatch {
            declared: expected_fee_sats,
            computed: fee_sats,
        });
    }
    if fee_sats > MAX_FEE_SATS {
        return Err(VerifyError::FeeExceedsCeiling { fee_sats });
    }

    let base_size = tx.base_size() as u64;
    let witness_bytes = 2 + P2WPKH_WITNESS_BYTES_PER_INPUT * (input_count as u64);
    let weight = base_size
        .checked_mul(4)
        .and_then(|w| w.checked_add(witness_bytes))
        .ok_or(VerifyError::AmountOverflow)?;
    let estimated_vbytes = weight.div_ceil(4);

    let min_fee = estimated_vbytes
        .checked_mul(MIN_FEE_RATE_SAT_VB)
        .ok_or(VerifyError::AmountOverflow)?;
    let max_fee = estimated_vbytes
        .checked_mul(MAX_FEE_RATE_SAT_VB)
        .ok_or(VerifyError::AmountOverflow)?;
    if fee_sats < min_fee || fee_sats > max_fee {
        return Err(VerifyError::FeeRateOutOfBounds {
            fee_sats,
            vbytes: estimated_vbytes,
        });
    }

    Ok(VerifiedBitcoinTransfer {
        sender_address,
        destination: destination_addr.to_string(),
        amount_sats: expected_amount_sats,
        change_sats,
        fee_sats,
        estimated_vbytes,
        input_count,
        payload_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::consensus::encode::serialize_hex;
    use bitcoin::transaction::Version;
    use bitcoin::{OutPoint, Sequence, TxIn, TxOut, Witness};

    fn test_pubkey() -> [u8; 33] {
        // Official BIP-84 vector pubkey for m/84'/0'/0'/0/0
        hex::decode("0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c")
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn funding_tx(tag: u32, script_pubkey: ScriptBuf, value_sats: u64) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_consensus(tag),
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(value_sats),
                script_pubkey,
            }],
        }
    }

    fn build_valid_tx(
        inputs: Vec<(u32, u64)>,
        dest_addr: &str,
        amount_sats: u64,
        change_sats: Option<u64>,
    ) -> (Vec<u8>, Vec<[u8; 32]>) {
        let signer_pk = CompressedPublicKey::from_slice(&test_pubkey()).unwrap();
        let change_script = ScriptBuf::new_p2wpkh(&signer_pk.wpubkey_hash());
        let dest_script = Address::from_str(dest_addr)
            .unwrap()
            .assume_checked()
            .script_pubkey();

        let prev_txs: Vec<Transaction> = inputs
            .iter()
            .map(|(tag, val)| funding_tx(*tag, change_script.clone(), *val))
            .collect();

        let tx_inputs: Vec<TxIn> = prev_txs
            .iter()
            .map(|prev| TxIn {
                previous_output: OutPoint {
                    txid: prev.compute_txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect();

        let mut outputs = vec![TxOut {
            value: Amount::from_sat(amount_sats),
            script_pubkey: dest_script,
        }];
        if let Some(change) = change_sats {
            outputs.push(TxOut {
                value: Amount::from_sat(change),
                script_pubkey: change_script.clone(),
            });
        }

        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: tx_inputs,
            output: outputs,
        };

        let mut cache = SighashCache::new(&tx);
        let hashes: Vec<[u8; 32]> = inputs
            .iter()
            .enumerate()
            .map(|(i, (_, val))| {
                cache
                    .p2wpkh_signature_hash(
                        i,
                        &change_script,
                        Amount::from_sat(*val),
                        EcdsaSighashType::All,
                    )
                    .unwrap()
                    .to_byte_array()
            })
            .collect();

        let evidence = BitcoinTransferEvidence {
            unsigned_tx_hex: serialize_hex(&tx),
            prev_txs_hex: prev_txs.iter().map(serialize_hex).collect(),
        };
        (serde_json::to_vec(&evidence).unwrap(), hashes)
    }

    #[test]
    fn verifies_valid_p2wpkh_transfer_with_change_and_taproot_recipient() {
        let dest = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
        let (evidence, hashes) =
            build_valid_tx(vec![(1, 100_000), (2, 50_000)], dest, 120_000, Some(28_000));
        let digest: [u8; 32] = Sha256::digest(&evidence).into();
        let verified = verify_native_transfer(
            &evidence,
            test_pubkey(),
            dest,
            120_000,
            2_000,
            &hashes,
            Some(digest),
        )
        .unwrap();
        assert_eq!(
            verified.sender_address,
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        );
        assert_eq!(verified.amount_sats, 120_000);
        assert_eq!(verified.change_sats, 28_000);
        assert_eq!(verified.fee_sats, 2_000);
        assert_eq!(verified.input_count, 2);
    }

    #[test]
    fn rejects_sighash_mismatch_dust_absurd_fees_and_testnet_destinations() {
        let dest = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
        let (evidence, mut hashes) = build_valid_tx(vec![(1, 100_000)], dest, 90_000, Some(8_000));
        hashes[0][0] ^= 0xff;
        assert_eq!(
            verify_native_transfer(&evidence, test_pubkey(), dest, 90_000, 2_000, &hashes, None)
                .unwrap_err(),
            VerifyError::SighashMismatch(0)
        );

        // Testnet/signet destination must be rejected on mainnet.
        let tb1 = Address::p2wpkh(
            &CompressedPublicKey::from_slice(&test_pubkey()).unwrap(),
            Network::Testnet,
        )
        .to_string();
        let (tb1_ev, tb1_hashes) = build_valid_tx(vec![(1, 100_000)], &tb1, 90_000, Some(8_000));
        assert!(matches!(
            verify_native_transfer(
                &tb1_ev,
                test_pubkey(),
                &tb1,
                90_000,
                2_000,
                &tb1_hashes,
                None
            ),
            Err(VerifyError::InvalidDestinationAddress(_))
        ));

        // P2WPKH dust limit is 294 sats; 293 sats change must fail.
        let (dust_ev, dust_hashes) = build_valid_tx(vec![(1, 100_000)], dest, 98_000, Some(293));
        assert!(matches!(
            verify_native_transfer(
                &dust_ev,
                test_pubkey(),
                dest,
                98_000,
                1_707,
                &dust_hashes,
                None
            ),
            Err(VerifyError::DustOutput {
                index: 1,
                value: 293,
                dust: 294
            })
        ));

        // Absurd fee (> 500 sat/vB) must fail.
        let (high_fee_ev, high_fee_hashes) =
            build_valid_tx(vec![(1, 500_000)], dest, 100_000, Some(100_000));
        assert!(matches!(
            verify_native_transfer(
                &high_fee_ev,
                test_pubkey(),
                dest,
                100_000,
                300_000,
                &high_fee_hashes,
                None
            ),
            Err(VerifyError::FeeRateOutOfBounds { .. })
        ));
    }

    #[test]
    fn rejects_spoofed_prev_tx_value_for_fee_hiding() {
        let dest = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
        let signer_pk = CompressedPublicKey::from_slice(&test_pubkey()).unwrap();
        let change_script = ScriptBuf::new_p2wpkh(&signer_pk.wpubkey_hash());

        // Real inputs: 100,000 + 100,000,000 (1 BTC)
        let (evidence_bytes, hashes) =
            build_valid_tx(vec![(1, 100_000), (2, 100_000_000)], dest, 90_000, None);
        // Attacker swaps prev_tx[1] with a fake 10,000-sat funding tx to hide the 1 BTC fee.
        let mut evidence: BitcoinTransferEvidence =
            serde_json::from_slice(&evidence_bytes).unwrap();
        evidence.prev_txs_hex[1] = serialize_hex(&funding_tx(2, change_script, 10_000));
        let tampered = serde_json::to_vec(&evidence).unwrap();
        assert_eq!(
            verify_native_transfer(
                &tampered,
                test_pubkey(),
                dest,
                90_000,
                20_000,
                &hashes,
                None
            )
            .unwrap_err(),
            VerifyError::MissingPrevTx(1)
        );
    }

    #[test]
    fn allows_32_input_sweep_and_rejects_33_inputs() {
        let dest = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
        let inputs_32: Vec<(u32, u64)> = (1..=32).map(|i| (i, 10_000)).collect();
        let (ev32, hashes32) = build_valid_tx(inputs_32, dest, 100_000, None);
        let verified = verify_native_transfer(
            &ev32,
            test_pubkey(),
            dest,
            100_000,
            220_000,
            &hashes32,
            None,
        )
        .unwrap();
        assert_eq!(verified.input_count, 32);

        let inputs_33: Vec<(u32, u64)> = (1..=33).map(|i| (i, 10_000)).collect();
        let (ev33, hashes33) = build_valid_tx(inputs_33, dest, 100_000, None);
        assert_eq!(
            verify_native_transfer(
                &ev33,
                test_pubkey(),
                dest,
                100_000,
                230_000,
                &hashes33,
                None
            )
            .unwrap_err(),
            VerifyError::InvalidInputCount(33)
        );
    }
}
