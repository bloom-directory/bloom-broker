use serde::{Deserialize, Serialize};

/// Canonical evidence payload submitted by Machine for Broker's independent
/// Bitcoin P2WPKH semantic verification.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BitcoinTransferEvidence {
    /// Consensus-serialized unsigned Bitcoin transaction (hex). Every input
    /// must carry an empty `script_sig` and empty `witness`.
    pub unsigned_tx_hex: String,
    /// Value in satoshis of each input's previous output, in exact input order.
    pub input_values_sats: Vec<u64>,
    /// Target Bitcoin network: `"bitcoin"`, `"signet"`, or `"regtest"`.
    pub network: String,
}
