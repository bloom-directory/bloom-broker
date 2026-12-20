use serde::{Deserialize, Serialize};

/// Canonical evidence payload submitted by Machine for Broker's independent
/// Bitcoin mainnet P2WPKH semantic verification.
///
/// The serialized JSON payload is carried over the RPC wire as a single
/// base64url string (`claim_assurance_evidence`), whose encoded length is
/// bounded by `bloom-rpc-wire`'s 256 KiB JSON string limit. Serialized evidence
/// is therefore capped at [`crate::MAX_EVIDENCE_BYTES`] (196,608 bytes).
/// Machine strips SegWit witness bytes from `prev_txs_hex` (txid is invariant)
/// and enforces the same ceiling before requesting owner approval.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BitcoinTransferEvidence {
    /// Consensus-serialized unsigned Bitcoin transaction (hex). Every input
    /// must carry an empty `script_sig` and empty `witness`.
    pub unsigned_tx_hex: String,
    /// Consensus-serialized previous transactions (hex) supplying every input
    /// outpoint. The verifier checks `prev_tx.compute_txid()` against each
    /// input's `previous_output.txid` and reads both the scriptPubKey and value
    /// from `prev_tx.output[vout]` so untrusted input amounts cannot be spoofed
    /// across multi-approval splice attacks.
    pub prev_txs_hex: Vec<String>,
}
