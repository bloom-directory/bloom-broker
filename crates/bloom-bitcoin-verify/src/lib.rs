//! Independent Bitcoin Native SegWit (BIP-84 P2WPKH) transaction verifier.
//!
//! Independently deserializes unsigned Bitcoin transaction evidence, recomputes
//! every BIP-143 `SIGHASH_ALL` digest against the approved signer's P2WPKH
//! scriptPubKey, separates external recipients from verified self-change,
//! enforces per-script dust rules and size-aware fee ceilings, and proves every
//! economic field before Broker authorizes signing.

#![forbid(unsafe_code)]

pub mod artifact;
pub mod evidence;
pub mod verifier;

pub use evidence::BitcoinTransferEvidence;
pub use verifier::{
    BITCOIN_MAINNET_GENESIS_HASH, MAX_EVIDENCE_BYTES, MAX_FEE_RATE_SAT_VB, MAX_FEE_SATS,
    MAX_INPUTS, MIN_FEE_RATE_SAT_VB, VerifiedBitcoinTransfer, VerifyError, verify_native_transfer,
};
