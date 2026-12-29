use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::{deserialize_hex, serialize};
use bitcoin::hashes::Hash as _;
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, CompressedPublicKey, Network, ScriptBuf, Sequence, Transaction, Txid,
};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::evidence::BitcoinTransferEvidence;

/// Bitcoin mainnet genesis block hash (display byte order).
pub const BITCOIN_MAINNET_GENESIS_HASH: &str =
    "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";

/// Maximum inputs per Bitcoin transaction, matching local Signer's
/// `maximum_batch_size` (32) and Broker's `BATCH_CHILD_MAX_COUNT` (32).
pub const MAX_INPUTS: usize = 32;
/// Maximum serialized JSON evidence size in bytes (192 KiB).
///
/// `claim_assurance_evidence` is sent as a single base64url JSON string on the
/// Machine–Broker wire, where `bloom-rpc-wire` enforces a 256 KiB JSON string
/// limit (`262,144 * 3 / 4 = 196,608` raw bytes).
pub const MAX_EVIDENCE_BYTES: usize = 196_608;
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
    #[error("evidence payload ({bytes} bytes) exceeds maximum size of {MAX_EVIDENCE_BYTES} bytes")]
    EvidenceTooLarge { bytes: usize },
    #[error("payload digest does not match evidence bytes")]
    PayloadDigestMismatch,
    #[error("malformed evidence JSON: {0}")]
    MalformedEvidence(String),
    #[error("malformed unsigned Bitcoin transaction: {0}")]
    MalformedTransaction(String),
    #[error("unsigned transaction is not canonically encoded")]
    NonCanonicalTransaction,
    #[error("unsigned transaction version must be 2, got {0}")]
    InvalidVersion(i32),
    #[error("unsigned transaction lock_time must be 0, got {0}")]
    NonZeroLockTime(u32),
    #[error("input {index} sequence must be 0xfffffffd (RBF), got 0x{sequence:08x}")]
    UnexpectedSequence { index: usize, sequence: u32 },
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
    if evidence_bytes.len() > MAX_EVIDENCE_BYTES {
        return Err(VerifyError::EvidenceTooLarge {
            bytes: evidence_bytes.len(),
        });
    }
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
    if tx.version != Version::TWO {
        return Err(VerifyError::InvalidVersion(tx.version.0));
    }
    if tx.lock_time != LockTime::ZERO {
        return Err(VerifyError::NonZeroLockTime(
            tx.lock_time.to_consensus_u32(),
        ));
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
        if input.sequence != Sequence::ENABLE_RBF_NO_LOCKTIME {
            return Err(VerifyError::UnexpectedSequence {
                index,
                sequence: input.sequence.0,
            });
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
    for output in &tx.output {
        let value = output.value.to_sat();
        if !matched_dest
            && output.script_pubkey == expected_dest_script
            && value == expected_amount_sats
        {
            matched_dest = true;
        } else if output.script_pubkey == expected_p2wpkh {
            change_count += 1;
            change_sats = change_sats
                .checked_add(value)
                .ok_or(VerifyError::AmountOverflow)?;
        } else {
            return Err(VerifyError::UnexpectedOutputs(
                "transaction contains an undeclared recipient or mismatched output".to_owned(),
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
    let total_out = expected_amount_sats
        .checked_add(change_sats)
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

    // Weight = 4 * non_witness_bytes + 2 (segwit marker+flag) + N * witness_bytes.
    let base_bytes = raw_tx.len() as u64;
    let witness_bytes = (input_count as u64)
        .checked_mul(P2WPKH_WITNESS_BYTES_PER_INPUT)
        .ok_or(VerifyError::AmountOverflow)?;
    let weight = base_bytes
        .checked_mul(4)
        .and_then(|b| b.checked_add(2))
        .and_then(|b| b.checked_add(witness_bytes))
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
