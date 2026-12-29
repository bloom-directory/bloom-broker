//! Compiled-in assurance verifiers.
//!
//! Verifiers are deliberately *compiled into* Broker — there is no path,
//! library name, or runtime loading API (see [`crate::authority`]). This
//! module holds the `solana-system-transfer-v1` semantic verifier, the first
//! `ProofVerified` assurance implementation: it independently re-parses the
//! exact message bytes and establishes destination and lamports, so a bug in
//! Solana's own construction code cannot redefine what is being signed.

use bloom_broker_api::{
    BITCOIN_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES, BITCOIN_SYSTEM_TRANSFER_VERIFIER_ID,
    ClaimAssuranceLevel, CryptoSuite, DeclaredFee, Digest32, PetalUseClaim,
    SOLANA_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES, SOLANA_SYSTEM_TRANSFER_VERIFIER_ID,
    SystemUseClaim, Token,
};
use bloom_solana_verify::Pubkey;
use std::str::FromStr;

use crate::authority::{AssuranceVerifier, VerifierCapability};

/// The `solana-system-transfer-v1` semantic verifier.
///
/// Its published source digest (`SOLANA_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES`)
/// is SHA-256 over the verifier crate's semantic sources, recomputed by
/// `bloom_solana_verify::artifact::compute` and asserted equal below. That is what
/// makes "a changed verifier is a changed `ProofVerified` identity" true
/// rather than aspirational: the digest cannot stay put while the code it
/// names changes.
pub struct SolanaSystemTransferVerifier;

impl SolanaSystemTransferVerifier {
    pub fn compiled() -> std::sync::Arc<dyn AssuranceVerifier> {
        std::sync::Arc::new(Self)
    }
}

impl AssuranceVerifier for SolanaSystemTransferVerifier {
    fn capability(&self) -> VerifierCapability {
        VerifierCapability {
            verifier_id: Token::new(SOLANA_SYSTEM_TRANSFER_VERIFIER_ID).expect("valid token"),
            artifact_digest: Digest32::from_bytes(SOLANA_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES),
            assurance: ClaimAssuranceLevel::ProofVerified,
            // The fields this verifier independently establishes from the
            // message evidence. Provenance/identity fields (package_hash,
            // route, operation_class, crypto_suite, ordered_hashes, nonce)
            // are bound by Broker's own claim-mismatch checks and are not
            // verifier-proven. The fee is computed from the message (bloom#305).
            established_fields: vec![
                Token::new("declared_destinations").expect("valid token"),
                Token::new("declared_debits").expect("valid token"),
                Token::new("declared_fee").expect("valid token"),
                Token::new("payload_digest").expect("valid token"),
                Token::new("recent_blockhash").expect("valid token"),
            ],
        }
    }

    fn verify(&self, _claim: &PetalUseClaim, _evidence: Option<&[u8]>) -> Result<(), String> {
        // Unreachable in any correct configuration, and now explicit rather
        // than dead code that looks live. A Petal claim requiring
        // above-MachineAsserted assurance must establish ten authority
        // fields; this verifier advertises four, so such a claim always fails
        // the contract check before reaching here. Native transfers use the
        // system-claim path and its own four-field contract.
        Err("solana-system-transfer-v1 verifies native system claims, not Petal claims".to_owned())
    }

    fn verify_system(
        &self,
        claim: &SystemUseClaim,
        evidence: Option<&[u8]>,
        expected_signer: Option<&[u8]>,
    ) -> Result<(), String> {
        let message = evidence.ok_or("solana transfer requires message evidence")?;
        if claim.component_id.as_str() != "bloom-machine"
            || claim.action_class.as_str() != "solana.transfer.confirm"
            || claim.operation_class.as_str() != "solana.native-transfer"
            || claim.crypto_suite != CryptoSuite::Ed25519Message
            || claim.chain_context.chain_family.as_str() != "solana"
        {
            return Err("system claim identity, class, suite, or chain is invalid".to_owned());
        }
        let [destination] = claim.declared_destinations.as_slice() else {
            return Err("expected exactly one declared destination".to_owned());
        };
        let [debit] = claim.declared_debits.as_slice() else {
            return Err("expected exactly one declared debit".to_owned());
        };
        if destination.chain.as_str() != "solana"
            || debit.asset.chain.as_str() != "solana"
            || debit.asset.asset != "native"
        {
            return Err(
                "native Solana transfer requires solana destination and solana:native debit labels"
                    .to_owned(),
            );
        }
        let destination_key = Pubkey::from_str(&destination.destination)
            .map_err(|error| format!("declared destination is not base58: {error}"))?;
        let lamports: u64 = debit
            .amount
            .as_str()
            .parse()
            .map_err(|_| "declared lamports do not fit u64".to_owned())?;
        // Bind the payer to the account the approval pinned.
        //
        // The signature alone does not establish it: the Signer signs with
        // the key the terms name regardless of what `account_keys[0]`
        // contains, so a mismatch only surfaces when the cluster rejects the
        // transaction — long after Broker has approved it, reserved wallet
        // quota against it, and journaled a `ProofVerified` transfer. This
        // verifier advertises `declared_debits` as proven, so the debited
        // account has to be established here or that claim is not true.
        let expected_signer: [u8; 32] = expected_signer
            .ok_or("native Solana verification requires the approved account's public key")?
            .try_into()
            .map_err(|_| "native Solana verification requires a 32-byte Ed25519 public key")?;
        let verified = bloom_solana_verify::verify_native_transfer(
            message,
            Pubkey::from_bytes(expected_signer),
            destination_key,
            lamports,
            Some(claim.payload_digest.to_bytes()),
        )
        .map_err(|reason| format!("{reason:?}"))?;
        if verified.recent_blockhash != claim.chain_context.recent_blockhash {
            return Err("signed message blockhash differs from system claim".to_owned());
        }
        // The owner is shown this fee and it is charged to the wallet's limits,
        // so it must match the message, not just the RPC that priced it.
        let DeclaredFee::Fee {
            chain,
            asset,
            amount,
        } = &claim.declared_fee
        else {
            return Err("native Solana transfer requires a solana:native fee".to_owned());
        };
        let declared_lamports = match amount.as_str().parse::<u64>() {
            Ok(lamports) if chain.as_str() == "solana" && asset == "native" => lamports,
            _ => return Err("native Solana transfer requires a solana:native fee".to_owned()),
        };
        bloom_solana_verify::verify_fee(&verified, declared_lamports)
            .map_err(|reason| format!("{reason:?}"))?;
        // Belt and braces: `verify_native_transfer` already rejects a payer
        // mismatch, so this asserts the verified identity we carry forward is
        // the one that was checked rather than re-deriving trust from it.
        if verified.fee_payer != Pubkey::from_bytes(expected_signer).to_string() {
            return Err("verified fee payer differs from the approved account".to_owned());
        }
        Ok(())
    }
}

/// The `bitcoin-system-transfer-v1` semantic verifier.
pub struct BitcoinSystemTransferVerifier;

impl BitcoinSystemTransferVerifier {
    pub fn compiled() -> std::sync::Arc<dyn AssuranceVerifier> {
        std::sync::Arc::new(Self)
    }
}

impl AssuranceVerifier for BitcoinSystemTransferVerifier {
    fn capability(&self) -> VerifierCapability {
        VerifierCapability {
            verifier_id: Token::new(BITCOIN_SYSTEM_TRANSFER_VERIFIER_ID).expect("valid token"),
            artifact_digest: Digest32::from_bytes(BITCOIN_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES),
            assurance: ClaimAssuranceLevel::ProofVerified,
            established_fields: vec![
                Token::new("declared_destinations").expect("valid token"),
                Token::new("declared_debits").expect("valid token"),
                Token::new("payload_digest").expect("valid token"),
                Token::new("ordered_hashes").expect("valid token"),
                Token::new("declared_fee").expect("valid token"),
            ],
        }
    }

    fn verify(&self, _claim: &PetalUseClaim, _evidence: Option<&[u8]>) -> Result<(), String> {
        Err("bitcoin-system-transfer-v1 verifies native system claims, not Petal claims".to_owned())
    }

    fn verify_system(
        &self,
        claim: &SystemUseClaim,
        evidence: Option<&[u8]>,
        expected_signer: Option<&[u8]>,
    ) -> Result<(), String> {
        let evidence = evidence.ok_or("bitcoin transfer requires transaction evidence")?;
        if claim.component_id.as_str() != "bloom-machine"
            || claim.action_class.as_str() != "bitcoin.transfer.confirm"
            || claim.operation_class.as_str() != "bitcoin.native-transfer"
            || claim.crypto_suite != CryptoSuite::Secp256k1Sha256Recoverable
            || claim.chain_context.chain_family.as_str() != "bitcoin"
        {
            return Err("system claim identity, class, suite, or chain is invalid".to_owned());
        }
        let [destination] = claim.declared_destinations.as_slice() else {
            return Err("expected exactly one declared destination".to_owned());
        };
        let [debit] = claim.declared_debits.as_slice() else {
            return Err("expected exactly one declared debit".to_owned());
        };
        if destination.chain.as_str() != "bitcoin"
            || debit.asset.chain.as_str() != "bitcoin"
            || debit.asset.asset != "native"
        {
            return Err(
                "native Bitcoin transfer requires bitcoin destination and bitcoin:native debit labels"
                    .to_owned(),
            );
        }
        let DeclaredFee::Fee {
            chain: fee_chain,
            asset: fee_asset,
            amount: fee_amount,
        } = &claim.declared_fee
        else {
            return Err("native Bitcoin transfer requires an explicit declared fee".to_owned());
        };
        if fee_chain.as_str() != "bitcoin" || fee_asset != "native" {
            return Err("native Bitcoin transfer fee must be bitcoin:native".to_owned());
        }
        let amount_sats: u64 = debit
            .amount
            .as_str()
            .parse()
            .map_err(|_| "declared satoshis do not fit u64".to_owned())?;
        let fee_sats: u64 = fee_amount
            .as_str()
            .parse()
            .map_err(|_| "declared fee satoshis do not fit u64".to_owned())?;
        let expected_signer: [u8; 33] = expected_signer
            .ok_or("native Bitcoin verification requires the approved account's public key")?
            .try_into()
            .map_err(|_| {
                "native Bitcoin verification requires a 33-byte compressed secp256k1 public key"
            })?;
        let ordered_hashes: Vec<[u8; 32]> = claim
            .ordered_hashes
            .iter()
            .map(Digest32::to_bytes)
            .collect();
        bloom_bitcoin_verify::verify_native_transfer(
            evidence,
            expected_signer,
            &destination.destination,
            amount_sats,
            fee_sats,
            &ordered_hashes,
            Some(claim.payload_digest.to_bytes()),
        )
        .map_err(|reason| reason.to_string())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bloom_broker_api::CryptoSuite;
    use bloom_broker_api::{
        AssetId, ClaimAssurance, DecimalU64, DeclaredDebit, DeclaredDestination, DeclaredFee,
        SystemChainContext,
    };
    use bloom_solana_verify::system_transfer::transfer_message;

    fn solana_claim(destination: &str, lamports: u64, digest: [u8; 32]) -> PetalUseClaim {
        PetalUseClaim {
            package_hash: Digest32::from_bytes([0x11; 32]),
            route: "transfer.stage.json".to_string(),
            operation_class: Token::new("solana.native-transfer").unwrap(),
            crypto_suite: CryptoSuite::Ed25519Message,
            payload_digest: Digest32::from_bytes(digest),
            ordered_hashes: vec![],
            declared_debits: vec![DeclaredDebit {
                asset: AssetId {
                    chain: Token::new("solana").unwrap(),
                    asset: "native".to_string(),
                },
                amount: bloom_broker_api::DecimalU256::parse(lamports.to_string()).unwrap(),
            }],
            declared_destinations: vec![DeclaredDestination {
                chain: Token::new("solana").unwrap(),
                destination: destination.to_string(),
            }],
            declared_fee: native_fee(5_000),
            nonce: bloom_broker_api::RequestNonce::new("00".repeat(16)).unwrap(),
            claim_assurance: ClaimAssurance::ProofVerified {
                verifier_id: Token::new(SOLANA_SYSTEM_TRANSFER_VERIFIER_ID).unwrap(),
                verifier_digest: Digest32::from_bytes(SOLANA_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES),
                proof_digest: Digest32::from_bytes([0x22; 32]),
            },
        }
    }

    fn native_fee(lamports: u64) -> DeclaredFee {
        DeclaredFee::Fee {
            chain: Token::new("solana").unwrap(),
            asset: "native".into(),
            amount: bloom_broker_api::DecimalU256::parse(lamports.to_string()).unwrap(),
        }
    }

    /// bloom#305: Machine takes this fee from its RPC. The owner sees it and
    /// it counts against the wallet's limits, so a figure other than one base
    /// fee per signature is refused, high or low, whatever genesis is claimed.
    #[test]
    fn declared_fee_must_equal_the_message_signature_fee() {
        let payer = Pubkey::from_bytes([1u8; 32]);
        let dest = Pubkey::from_bytes([2u8; 32]);
        let bytes = transfer_message(payer, dest, 42, [7u8; 32])
            .unwrap()
            .serialize();
        let mut claim = system_claim(
            &dest,
            42,
            bloom_solana_verify::message_digest(&bytes),
            [7u8; 32],
        );
        let verify = |claim: &SystemUseClaim| {
            SolanaSystemTransferVerifier.verify_system(claim, Some(&bytes), Some(&payer.to_bytes()))
        };
        for genesis in [
            "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
            "local-validator-genesis",
        ] {
            claim.chain_context.genesis_hash = genesis.into();
            claim.declared_fee = native_fee(5_000);
            verify(&claim).unwrap();
            for wrong in [native_fee(0), native_fee(4_999), native_fee(10_000)] {
                claim.declared_fee = wrong.clone();
                let error = verify(&claim).unwrap_err();
                assert!(
                    error.contains("FeeMismatch"),
                    "{genesis} {wrong:?}: {error}"
                );
            }
        }
        for wrong in [
            DeclaredFee::None,
            DeclaredFee::Fee {
                chain: Token::new("solana").unwrap(),
                asset: "usdc".into(),
                amount: bloom_broker_api::DecimalU256::parse("5000").unwrap(),
            },
        ] {
            claim.declared_fee = wrong.clone();
            let error = verify(&claim).unwrap_err();
            assert!(error.contains("solana:native fee"), "{wrong:?}: {error}");
        }
    }

    fn system_claim(
        destination: &Pubkey,
        lamports: u64,
        digest: [u8; 32],
        blockhash: [u8; 32],
    ) -> SystemUseClaim {
        let petal = solana_claim(&destination.to_string(), lamports, digest);
        SystemUseClaim {
            component_id: Token::new("bloom-machine").unwrap(),
            action_class: Token::new("solana.transfer.confirm").unwrap(),
            operation_class: petal.operation_class,
            crypto_suite: petal.crypto_suite,
            payload_digest: petal.payload_digest,
            ordered_hashes: petal.ordered_hashes,
            declared_debits: petal.declared_debits,
            declared_destinations: petal.declared_destinations,
            declared_fee: petal.declared_fee,
            nonce: petal.nonce,
            chain_context: SystemChainContext {
                chain_family: Token::new("solana").unwrap(),
                genesis_hash: "local-validator-genesis".into(),
                recent_blockhash: bs58::encode(blockhash).into_string(),
                last_valid_block_height: DecimalU64::new(123),
            },
            claim_assurance: petal.claim_assurance,
        }
    }

    /// Promote a Petal-shaped fixture claim onto the native system path,
    /// which is the only path this verifier serves.
    fn as_system_claim(petal: PetalUseClaim, blockhash: [u8; 32]) -> SystemUseClaim {
        SystemUseClaim {
            component_id: Token::new("bloom-machine").unwrap(),
            action_class: Token::new("solana.transfer.confirm").unwrap(),
            operation_class: petal.operation_class,
            crypto_suite: petal.crypto_suite,
            payload_digest: petal.payload_digest,
            ordered_hashes: petal.ordered_hashes,
            declared_debits: petal.declared_debits,
            declared_destinations: petal.declared_destinations,
            declared_fee: petal.declared_fee,
            nonce: petal.nonce,
            chain_context: SystemChainContext {
                chain_family: Token::new("solana").unwrap(),
                genesis_hash: "devnet-genesis".into(),
                recent_blockhash: bs58::encode(blockhash).into_string(),
                last_valid_block_height: DecimalU64::new(123),
            },
            claim_assurance: petal.claim_assurance,
        }
    }

    /// The gap this closes: the Signer signs with whatever key the approval
    /// terms name, regardless of `account_keys[0]`. A message payed by some
    /// other account therefore carries a perfectly valid signature, and the
    /// mismatch only surfaces when the cluster rejects it — after Broker has
    /// approved, reserved wallet quota, and journaled a `ProofVerified`
    /// transfer whose debited account was never established.
    #[test]
    fn a_transfer_paid_by_another_account_is_refused() {
        let approved = Pubkey::from_bytes([1u8; 32]);
        let someone_else = Pubkey::from_bytes([5u8; 32]);
        let dest = Pubkey::from_bytes([2u8; 32]);
        let lamports = 1_000_000_000u64;

        // A well-formed message that simply pays from a different account.
        let message = transfer_message(someone_else, dest, lamports, [7u8; 32]).unwrap();
        let bytes = message.serialize();
        let claim = as_system_claim(
            solana_claim(
                &dest.to_string(),
                lamports,
                bloom_solana_verify::message_digest(&bytes),
            ),
            [7u8; 32],
        );

        let err = SolanaSystemTransferVerifier
            .verify_system(&claim, Some(&bytes), Some(&approved.to_bytes()))
            .unwrap_err();
        assert!(err.contains("FeePayerMismatch"), "{err}");

        // The same message verifies for the account that actually pays it,
        // so the refusal is about binding, not a malformed message.
        SolanaSystemTransferVerifier
            .verify_system(&claim, Some(&bytes), Some(&someone_else.to_bytes()))
            .unwrap();
    }

    /// Without a resolved account there is nothing to bind to, so
    /// verification refuses rather than treating the payer as unconstrained.
    #[test]
    fn verification_refuses_when_no_account_was_resolved() {
        let payer = Pubkey::from_bytes([1u8; 32]);
        let dest = Pubkey::from_bytes([2u8; 32]);
        let message = transfer_message(payer, dest, 42, [7u8; 32]).unwrap();
        let bytes = message.serialize();
        let claim = as_system_claim(
            solana_claim(
                &dest.to_string(),
                42,
                bloom_solana_verify::message_digest(&bytes),
            ),
            [7u8; 32],
        );
        let err = SolanaSystemTransferVerifier
            .verify_system(&claim, Some(&bytes), None)
            .unwrap_err();
        assert!(err.contains("requires the approved account"), "{err}");
    }

    #[test]
    fn verifies_golden_shaped_transfer() {
        let payer = Pubkey::from_bytes([1u8; 32]);
        let dest = Pubkey::from_bytes([2u8; 32]);
        let lamports = 1_000_000_000u64;
        let message = transfer_message(payer, dest, lamports, [7u8; 32]).unwrap();
        let bytes = message.serialize();
        let digest = bloom_solana_verify::message_digest(&bytes);

        let verifier = SolanaSystemTransferVerifier;
        let claim = solana_claim(&dest.to_string(), lamports, digest);
        // The Petal path is unreachable in any correct configuration and now
        // says so, rather than looking like a live second entry point.
        assert!(
            verifier
                .verify(&claim, Some(&bytes))
                .unwrap_err()
                .contains("not Petal claims")
        );
    }

    #[test]
    fn verifies_native_system_claim_and_binds_recent_blockhash() {
        let payer = Pubkey::from_bytes([1u8; 32]);
        let dest = Pubkey::from_bytes([2u8; 32]);
        let blockhash = [7u8; 32];
        let message = transfer_message(payer, dest, 42, blockhash).unwrap();
        let bytes = message.serialize();
        let petal = solana_claim(
            &dest.to_string(),
            42,
            bloom_solana_verify::message_digest(&bytes),
        );
        let mut claim = SystemUseClaim {
            component_id: Token::new("bloom-machine").unwrap(),
            action_class: Token::new("solana.transfer.confirm").unwrap(),
            operation_class: petal.operation_class,
            crypto_suite: petal.crypto_suite,
            payload_digest: petal.payload_digest,
            ordered_hashes: petal.ordered_hashes,
            declared_debits: petal.declared_debits,
            declared_destinations: petal.declared_destinations,
            declared_fee: petal.declared_fee,
            nonce: petal.nonce,
            chain_context: SystemChainContext {
                chain_family: Token::new("solana").unwrap(),
                genesis_hash: "devnet-genesis".into(),
                recent_blockhash: bs58::encode(blockhash).into_string(),
                last_valid_block_height: DecimalU64::new(123),
            },
            claim_assurance: petal.claim_assurance,
        };
        SolanaSystemTransferVerifier
            .verify_system(&claim, Some(&bytes), Some(&payer.to_bytes()))
            .unwrap();
        claim.chain_context.recent_blockhash = bs58::encode([8u8; 32]).into_string();
        assert!(
            SolanaSystemTransferVerifier
                .verify_system(&claim, Some(&bytes), Some(&payer.to_bytes()))
                .unwrap_err()
                .contains("blockhash")
        );
    }

    #[test]
    fn generated_transfers_and_adversarial_claim_mutations_fail_closed() {
        for case in 0u8..64 {
            let payer = Pubkey::from_bytes([case.wrapping_add(1); 32]);
            let destination = Pubkey::from_bytes([case.wrapping_add(2); 32]);
            let lamports = 1_000 + u64::from(case);
            let blockhash = [case.wrapping_add(7); 32];
            let message = transfer_message(payer, destination, lamports, blockhash)
                .unwrap()
                .serialize();
            let digest = bloom_solana_verify::message_digest(&message);
            let verifier = SolanaSystemTransferVerifier;
            let claim = system_claim(&destination, lamports, digest, blockhash);
            verifier
                .verify_system(&claim, Some(&message), Some(&payer.to_bytes()))
                .unwrap();

            let mut wrong_destination = claim.clone();
            wrong_destination.declared_destinations[0].destination =
                Pubkey::from_bytes([0xee; 32]).to_string();
            assert!(
                verifier
                    .verify_system(&wrong_destination, Some(&message), Some(&payer.to_bytes()))
                    .is_err()
            );

            let mut wrong_amount = claim.clone();
            wrong_amount.declared_debits[0].amount =
                bloom_broker_api::DecimalU256::parse((lamports + 1).to_string()).unwrap();
            assert!(
                verifier
                    .verify_system(&wrong_amount, Some(&message), Some(&payer.to_bytes()))
                    .is_err()
            );

            let mut wrong_destination_chain = claim.clone();
            wrong_destination_chain.declared_destinations[0].chain =
                Token::new("ethereum").unwrap();
            assert!(
                verifier
                    .verify_system(
                        &wrong_destination_chain,
                        Some(&message),
                        Some(&payer.to_bytes())
                    )
                    .is_err()
            );

            let mut wrong_debit_chain = claim.clone();
            wrong_debit_chain.declared_debits[0].asset.chain = Token::new("ethereum").unwrap();
            assert!(
                verifier
                    .verify_system(&wrong_debit_chain, Some(&message), Some(&payer.to_bytes()))
                    .is_err()
            );

            let mut wrong_asset = claim.clone();
            wrong_asset.declared_debits[0].asset.asset = "usdc".to_owned();
            assert!(
                verifier
                    .verify_system(&wrong_asset, Some(&message), Some(&payer.to_bytes()))
                    .is_err()
            );

            let mut wrong_blockhash = claim.clone();
            wrong_blockhash.chain_context.recent_blockhash = bs58::encode([0xdd; 32]).into_string();
            assert!(
                verifier
                    .verify_system(&wrong_blockhash, Some(&message), Some(&payer.to_bytes()))
                    .is_err()
            );

            let mut wrong_digest = claim.clone();
            wrong_digest.payload_digest = Digest32::from_bytes([0xcc; 32]);
            assert!(
                verifier
                    .verify_system(&wrong_digest, Some(&message), Some(&payer.to_bytes()))
                    .is_err()
            );

            let mut wrong_suite = claim;
            wrong_suite.crypto_suite = CryptoSuite::Secp256k1Keccak256Recoverable;
            assert!(
                verifier
                    .verify_system(&wrong_suite, Some(&message), Some(&payer.to_bytes()))
                    .is_err()
            );
        }
    }

    #[test]
    fn rejects_lying_destination() {
        let payer = Pubkey::from_bytes([1u8; 32]);
        let dest = Pubkey::from_bytes([2u8; 32]);
        let lamports = 1_000_000_000u64;
        let message = transfer_message(payer, dest, lamports, [7u8; 32]).unwrap();
        let bytes = message.serialize();
        let digest = bloom_solana_verify::message_digest(&bytes);

        let lying = Pubkey::from_bytes([9u8; 32]);
        let claim = as_system_claim(
            solana_claim(&lying.to_string(), lamports, digest),
            [7u8; 32],
        );
        let err = SolanaSystemTransferVerifier
            .verify_system(&claim, Some(&bytes), Some(&payer.to_bytes()))
            .unwrap_err();
        assert!(err.contains("DestinationMismatch"), "{err}");
    }

    #[test]
    fn rejects_lying_amount() {
        let payer = Pubkey::from_bytes([1u8; 32]);
        let dest = Pubkey::from_bytes([2u8; 32]);
        let lamports = 1_000_000_000u64;
        let message = transfer_message(payer, dest, lamports, [7u8; 32]).unwrap();
        let bytes = message.serialize();
        let digest = bloom_solana_verify::message_digest(&bytes);

        let claim = as_system_claim(
            solana_claim(&dest.to_string(), lamports + 1, digest),
            [7u8; 32],
        );
        let err = SolanaSystemTransferVerifier
            .verify_system(&claim, Some(&bytes), Some(&payer.to_bytes()))
            .unwrap_err();
        assert!(err.contains("LamportsMismatch"), "{err}");
    }

    #[test]
    fn requires_evidence_and_ed25519_suite() {
        let dest = Pubkey::from_bytes([2u8; 32]);
        let claim = solana_claim(&dest.to_string(), 1, [0u8; 32]);
        assert!(SolanaSystemTransferVerifier.verify(&claim, None).is_err());

        let mut wrong_suite = claim;
        wrong_suite.crypto_suite = CryptoSuite::Secp256k1Keccak256Recoverable;
        assert!(
            SolanaSystemTransferVerifier
                .verify(&wrong_suite, Some(b"x"))
                .is_err()
        );
    }
}

#[cfg(test)]
mod artifact_digest_tests {
    /// The published digest must equal the one recomputed from the verifier's
    /// sources. Without this the constant is a hand-assigned version tag:
    /// `verifier.rs` could be rewritten entirely and the `ProofVerified`
    /// identity, the wallet's `required_verifiers` pins, and the audit
    /// journal entries would all be unchanged.
    ///
    /// When this fails after a deliberate verifier change, recompute with
    /// `cargo test -p bloom-solana-verify artifact_digest_is_reproducible -- --nocapture`
    /// and update the constant as part of the same change.
    #[test]
    fn published_digest_matches_the_verifier_sources() {
        assert_eq!(
            bloom_solana_verify::artifact::compute(),
            bloom_broker_api::SOLANA_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES,
            "the published verifier artifact digest no longer matches its sources"
        );
    }
}
