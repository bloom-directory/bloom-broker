//! Verifier source digest for `bitcoin-system-transfer-v1`.

use sha2::{Digest, Sha256};

const COVERED_SOURCES: [(&str, &str); 3] = [
    ("lib.rs", include_str!("lib.rs")),
    ("evidence.rs", include_str!("evidence.rs")),
    ("verifier.rs", include_str!("verifier.rs")),
];

/// SHA-256 over the covered semantic sources.
pub fn compute() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"bloom.bitcoin_system_transfer_verifier.v1");
    for (name, source) in COVERED_SOURCES {
        hasher.update((name.len() as u64).to_be_bytes());
        hasher.update(name.as_bytes());
        hasher.update((source.len() as u64).to_be_bytes());
        hasher.update(source.as_bytes());
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    #[test]
    fn artifact_digest_matches_published_constant() {
        let computed = super::compute();
        assert_eq!(
            computed,
            bloom_broker_api::BITCOIN_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES,
            "update BITCOIN_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES to {:02x?}",
            computed
        );
    }
}
