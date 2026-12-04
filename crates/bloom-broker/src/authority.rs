use crate::journal::{
    BrokerJournal, BudgetLimits, JournalError, NewApprovalRecord, ReservationRequest,
    SlidingBudgetLimit, SlidingValueLimit, UnsupportedStoreVersion,
};
use bloom_broker_api::address;
use bloom_broker_api::{
    ApprovalLifecycleState, ApprovalPublicStatus, ApprovalSelector, ApprovalSubject,
    ApprovalTombstone, Base64UrlBytes, ClaimAssurance, ClaimAssuranceLevel, CryptoSuite,
    CustodyResult, DeclaredDestination, DeclaredFee, Digest32, KeyRef, MachineSignRequest,
    OperationId, PROVENANCE_RECORD_SIGNATURE_DOMAIN, PetalKeyScope, PetalUseClaim,
    PolicyUpdateRequest, ProtocolErrorCode, RevocationState, SealedApprovalTerms,
    SignedPolicySnapshot, SigningPayloads, SystemUseClaim, Token,
};
pub use bloom_broker_api::{CanonicalWalletPolicy, PolicyDestination, RequiredVerifier};
pub use bloom_broker_api::{
    ProvenanceCatalog, ProvenanceFeeAsset as PolicyAsset, ProvenanceOperationClass,
    ProvenanceRecord, ProvenanceSubject,
};
use bloom_signer_api::SignerActivationReceipt;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use num_bigint::BigUint;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sha3::Keccak256;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
};

const POLICY_SIGNATURE_DOMAIN: &[u8] = b"bloom-policy-snapshot/v1";
const CEREMONY_GRANT_DOMAIN: &[u8] = b"bloom-broker-ceremony-grant/v1";
const SIGNER_CEREMONY_RECEIPT_DOMAIN: &[u8] = b"bloom-signer-ceremony-receipt/v1";
const REVOCATION_STATE_DOMAIN: &[u8] = b"bloom-revocation-state/v1";
const APPROVAL_TOMBSTONE_DOMAIN: &[u8] = b"bloom-approval-tombstone/v1";
const WALLET_TOMBSTONE_DOMAIN: &[u8] = b"bloom-wallet-tombstone/v1";
const POLICY_AUTHORITY_DIFF_DOMAIN: &[u8] = b"bloom-policy-authority-diff/v1";
const SIGN_OPERATION_DOMAIN: &[u8] = b"bloom-sign-operation/v1";
pub const BROKER_STATE_VERSION: i64 = 3;

#[derive(Serialize)]
struct MachineSignOperationIdentity {
    operation_id: OperationId,
    approval_id: Digest32,
    key_ref: KeyRef,
    crypto_suite: CryptoSuite,
    ordered_payload_digests: Vec<Digest32>,
    ordered_hashes: Vec<Digest32>,
    petal_use_claim_digest: Option<Digest32>,
    claim_assurance_digest: Option<Digest32>,
    policy_version: bloom_broker_api::DecimalU64,
    policy_digest: Digest32,
}

impl MachineSignOperationIdentity {
    fn digest(&self) -> Result<Digest32, AuthorityError> {
        let mut hasher = Sha256::new();
        hasher.update(SIGN_OPERATION_DOMAIN);
        hasher.update(serde_jcs::to_vec(self).map_err(storage)?);
        Ok(Digest32::from_bytes(hasher.finalize().into()))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyAuthorityDiff {
    pub maximum_approval_lifetime_ms_before: bloom_broker_api::DecimalU64,
    pub maximum_approval_lifetime_ms_after: bloom_broker_api::DecimalU64,
    pub added_petal_packages: Vec<Digest32>,
    pub removed_petal_packages: Vec<Digest32>,
    pub added_destinations: Vec<PolicyAuthorityDestination>,
    pub removed_destinations: Vec<PolicyAuthorityDestination>,
    pub added_required_verifiers: Vec<PolicyAuthorityVerifier>,
    pub removed_required_verifiers: Vec<PolicyAuthorityVerifier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_legacy_clear_signing: Option<bloom_broker_api::LegacyClearSigningPolicy>,
}

impl PolicyAuthorityDiff {
    pub fn digest(&self) -> Result<Digest32, bloom_broker_api::ProtocolError> {
        let mut hasher = Sha256::new();
        hasher.update(POLICY_AUTHORITY_DIFF_DOMAIN);
        hasher.update(serde_jcs::to_vec(self).map_err(|error| {
            bloom_broker_api::ProtocolError::new(
                ProtocolErrorCode::MalformedFrame,
                format!("policy canonicalization failed: {error}"),
            )
        })?);
        Ok(Digest32::from_bytes(hasher.finalize().into()))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyAuthorityDestination {
    pub chain: Token,
    pub destination: String,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyAuthorityVerifier {
    pub verifier_id: Token,
    pub verifier_digest: Digest32,
}

pub fn canonical_policy_authority_diff(
    current: &CanonicalWalletPolicy,
    proposed: &CanonicalWalletPolicy,
) -> PolicyAuthorityDiff {
    fn set_diff<T: Ord + Clone>(
        before: impl IntoIterator<Item = T>,
        after: impl IntoIterator<Item = T>,
    ) -> (Vec<T>, Vec<T>) {
        let before = before.into_iter().collect::<BTreeSet<_>>();
        let after = after.into_iter().collect::<BTreeSet<_>>();
        (
            after.difference(&before).cloned().collect(),
            before.difference(&after).cloned().collect(),
        )
    }

    let (added_petal_packages, removed_petal_packages) = set_diff(
        current.allowed_petal_packages.iter().cloned(),
        proposed.allowed_petal_packages.iter().cloned(),
    );
    let (added_destinations, removed_destinations) = set_diff(
        current
            .allowed_destinations
            .iter()
            .map(|value| PolicyAuthorityDestination {
                chain: value.chain.clone(),
                destination: value.destination.clone(),
            }),
        proposed
            .allowed_destinations
            .iter()
            .map(|value| PolicyAuthorityDestination {
                chain: value.chain.clone(),
                destination: value.destination.clone(),
            }),
    );
    let (added_required_verifiers, removed_required_verifiers) = set_diff(
        current
            .required_verifiers
            .iter()
            .map(|value| PolicyAuthorityVerifier {
                verifier_id: value.verifier_id.clone(),
                verifier_digest: value.verifier_digest.clone(),
            }),
        proposed
            .required_verifiers
            .iter()
            .map(|value| PolicyAuthorityVerifier {
                verifier_id: value.verifier_id.clone(),
                verifier_digest: value.verifier_digest.clone(),
            }),
    );

    PolicyAuthorityDiff {
        maximum_approval_lifetime_ms_before: bloom_broker_api::DecimalU64::new(
            current.maximum_approval_lifetime_ms,
        ),
        maximum_approval_lifetime_ms_after: bloom_broker_api::DecimalU64::new(
            proposed.maximum_approval_lifetime_ms,
        ),
        added_petal_packages,
        removed_petal_packages,
        added_destinations,
        removed_destinations,
        added_required_verifiers,
        removed_required_verifiers,
        removed_legacy_clear_signing: (current.clear_signing != proposed.clear_signing)
            .then(|| current.clear_signing.clone())
            .flatten(),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AuthorityError {
    #[error("authorization denied ({code}): {message}")]
    Denied { code: &'static str, message: String },
    #[error("authority storage failure: {0}")]
    Storage(String),
    #[error(transparent)]
    Journal(#[from] JournalError),
    #[error(transparent)]
    UnsupportedStoreVersion(#[from] UnsupportedStoreVersion),
}

impl From<rusqlite::Error> for AuthorityError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Storage(error.to_string())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CeremonyApprovalGrant {
    pub activation_operation_id: OperationId,
    pub approval_id: Digest32,
    pub approval_digest: Digest32,
    pub review_manifest_digest: Digest32,
    pub replacement_approval_id: Option<Digest32>,
    pub wallet_revocation_epoch: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub ceremony_key_id: Token,
    pub ceremony_signature: Base64UrlBytes,
}

#[derive(Clone, Debug)]
pub struct AuthorizationInput {
    pub request: MachineSignRequest,
    /// Canonical public key of the account named by the approval terms,
    /// resolved from the Signer projection before authorization. Native
    /// Solana claims bind their fee payer to it.
    pub expected_signer_public_key: Option<[u8; 32]>,
    pub reserved_at_ms: u64,
    pub observed_utc_ms: Option<u64>,
    pub monotonic_anchor_ns: u64,
    pub clock_boot_epoch: bloom_broker_api::BootEpoch,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationDecision {
    pub approval_id: Digest32,
    pub ordered_payload_digests: Vec<Digest32>,
    pub ordered_hashes: Vec<Digest32>,
    pub reserved_values: BTreeMap<String, bloom_broker_api::DecimalU256>,
    pub effective_assurance: Option<ClaimAssurance>,
    pub reservation_ids: Vec<Digest32>,
    pub session_accounting: Option<bloom_broker_api::SessionAccounting>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EpochReconciliation {
    Converged,
    AdoptedSignerEpoch,
    PushLocalEpoch,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifierCapability {
    pub verifier_id: Token,
    pub artifact_digest: Digest32,
    pub assurance: ClaimAssuranceLevel,
    pub established_fields: Vec<Token>,
}

/// Implementations are compiled into Broker and supplied at construction.
/// There is deliberately no path, library name, or runtime loading API.
pub trait AssuranceVerifier: Send + Sync {
    fn capability(&self) -> VerifierCapability;
    fn verify(&self, claim: &PetalUseClaim, evidence: Option<&[u8]>) -> Result<(), String>;
    /// Verify a native system claim.
    ///
    /// `expected_signer` is the canonical public key of the account the
    /// approval pinned, resolved from `SealedApprovalTerms::key_ref`. A
    /// verifier that binds a payer must require it: without it the Broker
    /// approves, reserves quota, and journals a `ProofVerified` transfer
    /// whose debited account was never established.
    fn verify_system(
        &self,
        _claim: &SystemUseClaim,
        _evidence: Option<&[u8]>,
        _expected_signer: Option<&[u8; 32]>,
    ) -> Result<(), String> {
        Err("verifier does not accept native system claims".to_owned())
    }
}

#[derive(Default)]
pub struct AssuranceRegistry {
    verifiers: BTreeMap<(String, String), Arc<dyn AssuranceVerifier>>,
}

impl AssuranceRegistry {
    pub fn compiled(verifiers: Vec<Arc<dyn AssuranceVerifier>>) -> Result<Self, AuthorityError> {
        let mut registry = Self::default();
        for verifier in verifiers {
            let capability = verifier.capability();
            let key = (
                capability.verifier_id.as_str().to_owned(),
                capability.artifact_digest.as_str().to_owned(),
            );
            if registry.verifiers.insert(key, verifier).is_some() {
                return Err(denied(
                    "ASSURANCE_REGISTRY_INVALID",
                    "duplicate verifier identity",
                ));
            }
        }
        Ok(registry)
    }

    pub fn capabilities(&self) -> Vec<VerifierCapability> {
        self.verifiers
            .values()
            .map(|verifier| verifier.capability())
            .collect()
    }

    fn verify(
        &self,
        claim: &PetalUseClaim,
        evidence: Option<&[u8]>,
    ) -> Result<Option<VerifierCapability>, AuthorityError> {
        match &claim.claim_assurance {
            ClaimAssurance::MachineAsserted => Ok(None),
            ClaimAssurance::ProofVerified {
                verifier_id,
                verifier_digest,
                ..
            } => {
                let verifier = self
                    .verifiers
                    .get(&(
                        verifier_id.as_str().to_owned(),
                        verifier_digest.as_str().to_owned(),
                    ))
                    .ok_or_else(|| {
                        denied(
                            "ASSURANCE_UNAVAILABLE",
                            "claim names no compiled digest-pinned verifier",
                        )
                    })?;
                if verifier.capability().assurance != ClaimAssuranceLevel::ProofVerified {
                    return Err(denied(
                        "ASSURANCE_MISMATCH",
                        "compiled verifier does not establish proof_verified assurance",
                    ));
                }
                verifier
                    .verify(claim, evidence)
                    .map_err(|message| denied("ASSURANCE_VERIFICATION_FAILED", message))?;
                Ok(Some(verifier.capability()))
            }
            ClaimAssurance::InvariantAttested {
                attestor_id,
                attestation_digest,
            } => {
                let verifier = self
                    .verifiers
                    .get(&(
                        attestor_id.as_str().to_owned(),
                        attestation_digest.as_str().to_owned(),
                    ))
                    .ok_or_else(|| {
                        denied(
                            "ASSURANCE_UNAVAILABLE",
                            "claim names no compiled digest-pinned attestor",
                        )
                    })?;
                if verifier.capability().assurance != ClaimAssuranceLevel::InvariantAttested {
                    return Err(denied(
                        "ASSURANCE_MISMATCH",
                        "compiled verifier does not establish invariant_attested assurance",
                    ));
                }
                verifier
                    .verify(claim, evidence)
                    .map_err(|message| denied("ASSURANCE_VERIFICATION_FAILED", message))?;
                Ok(Some(verifier.capability()))
            }
        }
    }

    fn verify_system(
        &self,
        claim: &SystemUseClaim,
        evidence: Option<&[u8]>,
        expected_signer: Option<&[u8; 32]>,
    ) -> Result<Option<VerifierCapability>, AuthorityError> {
        match &claim.claim_assurance {
            ClaimAssurance::MachineAsserted => Ok(None),
            ClaimAssurance::ProofVerified {
                verifier_id,
                verifier_digest,
                proof_digest,
            } => {
                let evidence = evidence.ok_or_else(|| {
                    denied(
                        "ASSURANCE_EVIDENCE_REQUIRED",
                        "proof-verified system claim requires exact evidence bytes",
                    )
                })?;
                if proof_digest.to_bytes() != Sha256::digest(evidence).as_slice() {
                    return Err(denied(
                        "ASSURANCE_EVIDENCE_MISMATCH",
                        "system claim proof digest does not match its evidence",
                    ));
                }
                let verifier = self
                    .verifiers
                    .get(&(
                        verifier_id.as_str().to_owned(),
                        verifier_digest.as_str().to_owned(),
                    ))
                    .ok_or_else(|| {
                        denied(
                            "ASSURANCE_UNAVAILABLE",
                            "system claim names no compiled digest-pinned verifier",
                        )
                    })?;
                if verifier.capability().assurance != ClaimAssuranceLevel::ProofVerified {
                    return Err(denied(
                        "ASSURANCE_MISMATCH",
                        "compiled verifier does not establish proof_verified assurance",
                    ));
                }
                verifier
                    .verify_system(claim, Some(evidence), expected_signer)
                    .map_err(|message| denied("ASSURANCE_VERIFICATION_FAILED", message))?;
                Ok(Some(verifier.capability()))
            }
            ClaimAssurance::InvariantAttested { .. } => Err(denied(
                "ASSURANCE_MISMATCH",
                "native system claims require a compiled proof verifier",
            )),
        }
    }
}

pub struct BrokerAuthority {
    connection: Arc<Mutex<Connection>>,
    authorization_barrier: Mutex<()>,
    journal: Arc<BrokerJournal>,
    policy_keys: Mutex<BTreeMap<String, (Token, VerifyingKey)>>,
    installer_key_id: Token,
    installer_key: VerifyingKey,
    ceremony_key_id: Token,
    ceremony_key: VerifyingKey,
    revocation_key_id: Token,
    revocation_key: VerifyingKey,
    assurance: AssuranceRegistry,
    #[cfg(test)]
    race_hooks: PolicyRaceHooks,
}

#[cfg(test)]
#[derive(Default)]
struct PolicyRaceHooks {
    verified: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    barrier_contended: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

#[derive(Clone, Debug, Default)]
pub struct PolicyInstallCorrelation {
    pub operation_id: Option<OperationId>,
    pub ceremony_receipt_digest: Option<Digest32>,
    pub validation_receipt_digest: Option<Digest32>,
    pub commit_receipt_digest: Option<Digest32>,
}

impl BrokerAuthority {
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        path: impl AsRef<Path>,
        journal: Arc<BrokerJournal>,
        policy_keys: BTreeMap<String, (Token, VerifyingKey)>,
        installer_key_id: Token,
        installer_key: VerifyingKey,
        ceremony_key_id: Token,
        ceremony_key: VerifyingKey,
        revocation_key_id: Token,
        revocation_key: VerifyingKey,
        assurance: AssuranceRegistry,
    ) -> Result<Self, AuthorityError> {
        // Only a legacy store that is actually there is opened, and never
        // created; the real tables live in the journal. A dangling link, a
        // vanished target or a mistyped directory fails startup instead of
        // reading as a home with nothing to migrate.
        let legacy = crate::legacy_store::open(path.as_ref(), "authority")
            .map_err(AuthorityError::Storage)?;
        Self::from_connection(
            legacy,
            journal,
            policy_keys,
            installer_key_id,
            installer_key,
            ceremony_key_id,
            ceremony_key,
            revocation_key_id,
            revocation_key,
            assurance,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_in_memory(
        journal: Arc<BrokerJournal>,
        policy_keys: BTreeMap<String, (Token, VerifyingKey)>,
        installer_key_id: Token,
        installer_key: VerifyingKey,
        ceremony_key_id: Token,
        ceremony_key: VerifyingKey,
        revocation_key_id: Token,
        revocation_key: VerifyingKey,
        assurance: AssuranceRegistry,
    ) -> Result<Self, AuthorityError> {
        Self::from_connection(
            None,
            journal,
            policy_keys,
            installer_key_id,
            installer_key,
            ceremony_key_id,
            ceremony_key,
            revocation_key_id,
            revocation_key,
            assurance,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_connection(
        legacy_connection: Option<Connection>,
        journal: Arc<BrokerJournal>,
        policy_keys: BTreeMap<String, (Token, VerifyingKey)>,
        installer_key_id: Token,
        installer_key: VerifyingKey,
        ceremony_key_id: Token,
        ceremony_key: VerifyingKey,
        revocation_key_id: Token,
        revocation_key: VerifyingKey,
        assurance: AssuranceRegistry,
    ) -> Result<Self, AuthorityError> {
        let connection = journal.shared_connection();
        let retired_policy_keys;
        let cleanup_committed;
        {
            let mut connection = connection
                .lock()
                .map_err(|_| AuthorityError::Storage("authority mutex poisoned".into()))?;
            enforce_authority_state_floor(&connection)?;
            connection.pragma_update(None, "foreign_keys", "ON")?;
            connection.execute_batch(
                "
            CREATE TABLE IF NOT EXISTS store_compatibility (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                minimum_state_version INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS policies (
                wallet_id TEXT PRIMARY KEY,
                version TEXT NOT NULL,
                digest TEXT NOT NULL,
                snapshot_jcs TEXT NOT NULL,
                policy_jcs TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS wallet_epochs (
                wallet_id TEXT PRIMARY KEY,
                epoch TEXT NOT NULL,
                reconciled INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS key_stops (
                wallet_id TEXT NOT NULL,
                key_ref TEXT NOT NULL,
                operation_id TEXT NOT NULL,
                stopped_at_ms INTEGER NOT NULL,
                PRIMARY KEY (wallet_id, key_ref)
            );
            CREATE TABLE IF NOT EXISTS provenance_catalog (
                subject_jcs TEXT PRIMARY KEY,
                record_digest TEXT NOT NULL,
                record_jcs TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS mutation_quota (
                principal TEXT PRIMARY KEY,
                window_started_ms TEXT NOT NULL,
                mutations TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS signer_approval_tombstones (
                approval_id TEXT PRIMARY KEY,
                wallet_id TEXT NOT NULL,
                tombstone_jcs TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pending_petal_key_scopes (
                custody_operation_id TEXT PRIMARY KEY,
                scope_digest TEXT NOT NULL,
                scope_jcs TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS committed_account_terms (
                custody_operation_id TEXT PRIMARY KEY,
                terms_digest TEXT NOT NULL,
                terms_jcs TEXT NOT NULL,
                state TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS adopted_account_terms (
                custody_operation_id TEXT PRIMARY KEY,
                terms_digest TEXT NOT NULL,
                receipt_digest TEXT NOT NULL,
                adopted_at_ms TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS petal_key_scopes (
                key_ref_jcs TEXT PRIMARY KEY,
                scope_digest TEXT NOT NULL,
                scope_jcs TEXT NOT NULL,
                activated_at_ms TEXT NOT NULL,
                expires_at_ms TEXT NOT NULL,
                custody_receipt_digest TEXT NOT NULL
            );
            ",
            )?;
            if let Some(legacy) = &legacy_connection {
                migrate_legacy_authority(&mut connection, legacy, &journal)?;
            }
            enforce_authority_state_floor(&connection)?;
            (retired_policy_keys, cleanup_committed) =
                recover_legacy_deleted_policies(&mut connection, &journal)?;
        }
        if cleanup_committed {
            journal.checkpoint_committed_head()?;
        }
        let mut policy_keys = policy_keys;
        for wallet in retired_policy_keys {
            policy_keys.remove(&wallet);
        }
        {
            let connection = connection
                .lock()
                .map_err(|_| AuthorityError::Storage("authority mutex poisoned".into()))?;
            let mut statement =
                connection.prepare("SELECT snapshot_jcs FROM policies ORDER BY wallet_id")?;
            let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
            for row in rows {
                let snapshot: SignedPolicySnapshot =
                    serde_json::from_str(&row?).map_err(storage)?;
                enroll_policy_key_from_snapshot(&snapshot, &mut policy_keys)?;
            }
        }
        Ok(Self {
            connection,
            authorization_barrier: Mutex::new(()),
            journal,
            policy_keys: Mutex::new(policy_keys),
            installer_key_id,
            installer_key,
            ceremony_key_id,
            ceremony_key,
            revocation_key_id,
            revocation_key,
            assurance,
            #[cfg(test)]
            race_hooks: PolicyRaceHooks::default(),
        })
    }

    pub fn verifier_capabilities(&self) -> Vec<VerifierCapability> {
        self.assurance.capabilities()
    }

    pub(crate) fn policy_verification_key(
        &self,
        wallet_id: &Token,
    ) -> Result<(Token, VerifyingKey), AuthorityError> {
        self.policy_keys
            .lock()
            .map_err(|_| storage("policy key registry lock poisoned"))?
            .get(wallet_id.as_str())
            .cloned()
            .ok_or_else(|| denied("POLICY_KEY_UNKNOWN", "wallet policy key is not pinned"))
    }

    pub fn install_policy(&self, snapshot: &SignedPolicySnapshot) -> Result<(), AuthorityError> {
        let _barrier = self.lock_authorization_barrier()?;
        self.install_policy_locked(snapshot, &PolicyInstallCorrelation::default())
    }

    pub fn install_policy_with_correlation(
        &self,
        snapshot: &SignedPolicySnapshot,
        correlation: &PolicyInstallCorrelation,
    ) -> Result<(), AuthorityError> {
        let _barrier = self.lock_authorization_barrier()?;
        self.install_policy_locked(snapshot, correlation)
    }

    /// Enrolls the per-wallet policy verification key only from the signed
    /// initial snapshot carried by completed wallet registration/import.
    /// Ordinary policy reads cannot call this path.
    pub fn install_initial_policy(
        &self,
        snapshot: &SignedPolicySnapshot,
    ) -> Result<(), AuthorityError> {
        self.install_initial_policy_correlated(snapshot, &PolicyInstallCorrelation::default())
    }

    fn install_initial_policy_correlated(
        &self,
        snapshot: &SignedPolicySnapshot,
        correlation: &PolicyInstallCorrelation,
    ) -> Result<(), AuthorityError> {
        let _barrier = self.lock_authorization_barrier()?;
        if snapshot.version.get() != 1 {
            return Err(denied(
                "POLICY_INVALID",
                "initial wallet custody must install policy version 1",
            ));
        }
        // A repeated completion of an earlier registration/import must not
        // recreate its policy after a later deletion or replace a new incarnation.
        // It still finishes the post-commit effects an earlier attempt may have
        // missed, for whatever row is current. A degraded journal refuses.
        if let (Some(operation), Some(receipt)) = (
            &correlation.operation_id,
            &correlation.ceremony_receipt_digest,
        ) {
            let connection = self.lock_for_mutation()?;
            let adopted: bool = connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM audit_chain WHERE event_type = 'policy.installed'
                 AND json_extract(payload_jcs, '$.wallet_id') = ?1
                 AND json_extract(payload_jcs, '$.operation_id') = ?2
                 AND json_extract(payload_jcs, '$.ceremony_receipt_digest') = ?3)",
                params![
                    snapshot.wallet_id.as_str(),
                    operation.as_str(),
                    receipt.as_str()
                ],
                |row| row.get(0),
            )?;
            if adopted {
                let current = connection
                    .query_row(
                        "SELECT snapshot_jcs FROM policies WHERE wallet_id = ?1",
                        [snapshot.wallet_id.as_str()],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?
                    .map(|stored| serde_json::from_str::<SignedPolicySnapshot>(&stored))
                    .transpose()
                    .map_err(storage)?;
                drop(connection);
                return self.finish_initial_policy(current.as_ref());
            }
        }
        let mut candidate_keys = self
            .policy_keys
            .lock()
            .map_err(|_| storage("policy key registry lock poisoned"))?
            .clone();
        enroll_policy_key_from_snapshot(snapshot, &mut candidate_keys)?;
        let policy = verify_policy_snapshot(snapshot, &candidate_keys)?;
        self.persist_verified_policy(snapshot, &policy, correlation)?;
        self.finish_initial_policy(Some(snapshot))
    }

    /// Post-commit effects of an initial policy, shared by first execution
    /// and receipt replay: pin the key of the committed row, then checkpoint.
    /// Both steps are idempotent. The authorization barrier must be held.
    fn finish_initial_policy(
        &self,
        committed: Option<&SignedPolicySnapshot>,
    ) -> Result<(), AuthorityError> {
        if let Some(snapshot) = committed {
            let mut keys = self
                .policy_keys
                .lock()
                .map_err(|_| storage("policy key registry lock poisoned"))?;
            let mut candidate_keys = keys.clone();
            enroll_policy_key_from_snapshot(snapshot, &mut candidate_keys)?;
            *keys = candidate_keys;
        }
        self.journal.checkpoint_committed_head()?;
        Ok(())
    }

    fn install_policy_locked(
        &self,
        snapshot: &SignedPolicySnapshot,
        correlation: &PolicyInstallCorrelation,
    ) -> Result<(), AuthorityError> {
        let keys = self
            .policy_keys
            .lock()
            .map_err(|_| storage("policy key registry lock poisoned"))?;
        let policy = verify_policy_snapshot(snapshot, &keys)?;
        drop(keys);
        #[cfg(test)]
        {
            let hook = self.race_hooks.verified.lock().unwrap().clone();
            if let Some(hook) = hook {
                hook();
            }
        }
        if self.persist_verified_policy(snapshot, &policy, correlation)? {
            self.journal.checkpoint_committed_head()?;
        }
        Ok(())
    }

    /// Commits the policy row and its `policy.installed` event. Returns false
    /// when nothing was written. The caller checkpoints after a commit.
    fn persist_verified_policy(
        &self,
        snapshot: &SignedPolicySnapshot,
        policy: &CanonicalWalletPolicy,
        correlation: &PolicyInstallCorrelation,
    ) -> Result<bool, AuthorityError> {
        // A correlated version-1 install is the durable marker of a new wallet
        // incarnation, which startup cleanup relies on. Record it even when
        // the row is already byte-identical (for example a preserved row).
        let new_incarnation = snapshot.version.get() == 1
            && correlation.operation_id.is_some()
            && correlation.ceremony_receipt_digest.is_some()
            && correlation.validation_receipt_digest.is_none()
            && correlation.commit_receipt_digest.is_none();
        for required in &policy.required_verifiers {
            // Retain the released verifier pin for inspection/migration.
            // The signing guard refuses it; it never becomes a substitute verifier.
            if required.verifier_id.as_str() == "evm-clear-signing-v1" {
                continue;
            }
            if !self.assurance.verifiers.contains_key(&(
                required.verifier_id.as_str().to_owned(),
                required.verifier_digest.as_str().to_owned(),
            )) {
                return Err(denied(
                    "POLICY_VERIFIER_UNAVAILABLE",
                    "wallet policy requires a verifier absent from this build",
                ));
            }
        }
        let snapshot_jcs = serde_jcs::to_string(snapshot).map_err(storage)?;
        let policy_jcs = serde_jcs::to_string(&policy).map_err(storage)?;
        let connection = self.lock()?;
        let exact: Option<(u64, String)> = connection
            .query_row(
                "SELECT version, snapshot_jcs FROM policies WHERE wallet_id = ?1",
                [snapshot.wallet_id.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?
            .map(|(version, stored)| {
                version
                    .parse()
                    .map(|version| (version, stored))
                    .map_err(storage)
            })
            .transpose()?;
        if !new_incarnation
            && exact.as_ref().is_some_and(|(version, stored)| {
                *version == snapshot.version.get() && stored == &snapshot_jcs
            })
        {
            return Ok(false);
        }
        drop(connection);
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let existing: Option<(u64, String)> = transaction
            .query_row(
                "SELECT version, snapshot_jcs FROM policies WHERE wallet_id = ?1",
                [snapshot.wallet_id.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?
            .map(|(version, stored)| {
                version
                    .parse()
                    .map(|version| (version, stored))
                    .map_err(storage)
            })
            .transpose()?;
        if let Some((version, stored)) = existing {
            let identical = snapshot.version.get() == version && snapshot_jcs == stored;
            if identical && !new_incarnation {
                return Ok(false);
            }
            if !identical && snapshot.version.get() <= version {
                return Err(denied(
                    "POLICY_ROLLBACK",
                    "policy version must advance monotonically",
                ));
            }
        }
        transaction.execute(
            "INSERT INTO policies(wallet_id, version, digest, snapshot_jcs, policy_jcs)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(wallet_id) DO UPDATE SET
                version=excluded.version, digest=excluded.digest,
                snapshot_jcs=excluded.snapshot_jcs, policy_jcs=excluded.policy_jcs",
            params![
                snapshot.wallet_id.as_str(),
                snapshot.version.get().to_string(),
                snapshot.policy_digest.as_str(),
                snapshot_jcs,
                policy_jcs
            ],
        )?;
        transaction.execute(
            "INSERT OR IGNORE INTO wallet_epochs(wallet_id, epoch, reconciled)
             VALUES (?1, '0', 1)",
            [snapshot.wallet_id.as_str()],
        )?;
        self.journal.append_external_audit(
            &transaction,
            "policy.installed",
            &serde_json::json!({
                "wallet_id": snapshot.wallet_id,
                "version": snapshot.version,
                "policy_digest": snapshot.policy_digest,
                "policy_signing_key_id": snapshot.policy_signing_key_id,
                "operation_id": correlation.operation_id,
                "ceremony_receipt_digest": correlation.ceremony_receipt_digest,
                "validation_receipt_digest": correlation.validation_receipt_digest,
                "commit_receipt_digest": correlation.commit_receipt_digest
            }),
        )?;
        transaction.commit()?;
        Ok(true)
    }

    /// Verifies and adopts a completed Signer custody receipt. The outer
    /// ceremony signature is the trust bridge for an initial policy key; the
    /// policy snapshot's self-signature alone is never sufficient to enroll it.
    pub fn adopt_custody_receipt(
        &self,
        receipt: &CustodyResult,
        now_ms: u64,
    ) -> Result<(), AuthorityError> {
        if receipt.signer_key_id != self.ceremony_key_id
            || Some(receipt.public_status) != receipt.ceremony_kind.successful_terminal_state()
        {
            return Err(denied(
                "CUSTODY_RECEIPT_INVALID",
                "Signer custody receipt key or completion state is invalid",
            ));
        }
        let signature =
            Signature::from_slice(&receipt.signer_signature.decode()).map_err(|_| {
                denied(
                    "CUSTODY_RECEIPT_INVALID",
                    "Signer custody receipt signature is malformed",
                )
            })?;
        self.ceremony_key
            .verify(
                &[
                    SIGNER_CEREMONY_RECEIPT_DOMAIN,
                    receipt
                        .unsigned_canonical_bytes()
                        .map_err(|error| denied("CUSTODY_RECEIPT_INVALID", error.to_string()))?
                        .as_slice(),
                ]
                .concat(),
                &signature,
            )
            .map_err(|_| {
                denied(
                    "CUSTODY_RECEIPT_INVALID",
                    "Signer custody receipt signature is invalid",
                )
            })?;

        if receipt.ceremony_kind == bloom_broker_api::CeremonyKind::WalletDelete {
            let wallet_id = receipt.wallet_id.as_ref().ok_or_else(|| {
                denied(
                    "CUSTODY_RECEIPT_INVALID",
                    "wallet deletion receipt omitted its wallet identity",
                )
            })?;
            if !receipt.public_key_refs.is_empty()
                || !receipt.credential_summaries.is_empty()
                || receipt.initial_policy.is_some()
            {
                return Err(denied(
                    "CUSTODY_RECEIPT_INVALID",
                    "wallet deletion receipt retained public custody projections",
                ));
            }
            // Keep verification/persistence and deletion in the same ordering
            // domain. Unpinning alone cannot invalidate an already-verified read.
            let _barrier = self.lock_authorization_barrier()?;
            let mut connection = self.lock_for_mutation()?;
            let adopted: bool = connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM audit_chain
                 WHERE event_type = 'wallet.projection_deleted'
                   AND json_extract(payload_jcs, '$.wallet_id') = ?1
                   AND json_extract(payload_jcs, '$.custody_operation_id') = ?2
                   AND json_extract(payload_jcs, '$.receipt_digest') = ?3)",
                params![
                    wallet_id.as_str(),
                    receipt.custody_operation_id.as_str(),
                    receipt.receipt_digest.as_str()
                ],
                |row| row.get(0),
            )?;
            if adopted {
                // Retry the checkpoint a failed first attempt may have missed.
                // Leave the key registry alone: the wallet may since have been
                // registered again.
                drop(connection);
                self.journal.checkpoint_committed_head()?;
                return Ok(());
            }
            let transaction = connection.transaction()?;
            transaction.execute(
                "DELETE FROM policies WHERE wallet_id = ?1",
                [wallet_id.as_str()],
            )?;
            // Also retain deletion evidence when the policy was not cached.
            self.journal.append_external_audit(
                &transaction,
                "wallet.projection_deleted",
                &serde_json::json!({
                    "wallet_id": wallet_id,
                    "custody_operation_id": receipt.custody_operation_id,
                    "receipt_digest": receipt.receipt_digest,
                    "observed_at_ms": now_ms.to_string()
                }),
            )?;
            transaction.commit()?;
            drop(connection);
            self.policy_keys
                .lock()
                .map_err(|_| storage("policy key registry lock poisoned"))?
                .remove(wallet_id.as_str());
            self.journal.checkpoint_committed_head()?;
            return Ok(());
        }

        if !matches!(
            receipt.ceremony_kind,
            bloom_broker_api::CeremonyKind::WalletRegistration
                | bloom_broker_api::CeremonyKind::WalletImport
        ) {
            if receipt.initial_policy.is_some() {
                return Err(denied(
                    "CUSTODY_RECEIPT_INVALID",
                    "only wallet registration or import may carry an initial policy",
                ));
            }
            if receipt.ceremony_kind == bloom_broker_api::CeremonyKind::KeyDerive {
                self.adopt_petal_key_scope(receipt, now_ms)?;
            }
            if receipt.ceremony_kind == bloom_broker_api::CeremonyKind::AccountAllocate {
                self.adopt_account_allocation(receipt, now_ms)?;
            }
            if receipt.ceremony_kind == bloom_broker_api::CeremonyKind::AccountRetire {
                self.adopt_account_retirement(receipt, now_ms)?;
            }
            return Ok(());
        }
        let snapshot = receipt.initial_policy.as_ref().ok_or_else(|| {
            denied(
                "CUSTODY_RECEIPT_INVALID",
                "initial wallet custody omitted its initial signed policy",
            )
        })?;
        if receipt.wallet_id.as_ref() != Some(&snapshot.wallet_id) {
            return Err(denied(
                "CUSTODY_RECEIPT_INVALID",
                "registration receipt wallet differs from its initial policy",
            ));
        }
        self.install_initial_policy_correlated(
            snapshot,
            &PolicyInstallCorrelation {
                operation_id: Some(receipt.custody_operation_id.clone()),
                ceremony_receipt_digest: Some(receipt.receipt_digest.clone()),
                validation_receipt_digest: None,
                commit_receipt_digest: None,
            },
        )?;
        Ok(())
    }

    /// Record the exact terms an account ceremony commits to. Replaying the
    /// identical prepare is idempotent; binding one custody operation to
    /// different terms is a hard conflict.
    pub fn record_account_terms(
        &self,
        terms: &bloom_broker_api::AccountTerms,
        now_ms: u64,
    ) -> Result<(), AuthorityError> {
        terms
            .validate()
            .map_err(|error| denied("ACCOUNT_TERMS_INVALID", error.to_string()))?;
        let terms_digest = terms
            .request_digest()
            .map_err(|error| denied("ACCOUNT_TERMS_INVALID", error.to_string()))?;
        let terms_jcs = serde_jcs::to_string(terms).map_err(storage)?;
        let mut connection = self.journal.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let existing: Option<(String, String)> = transaction
            .query_row(
                "SELECT terms_digest, terms_jcs FROM committed_account_terms
                 WHERE custody_operation_id = ?1",
                [terms.replay_id.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        if let Some((existing_digest, existing_jcs)) = existing {
            if existing_digest == terms_digest.as_str() && existing_jcs == terms_jcs {
                return Ok(());
            }
            return Err(denied(
                "OPERATION_ID_CONFLICT",
                "custody operation is already bound to different account terms",
            ));
        }
        transaction.execute(
            "INSERT INTO committed_account_terms(
                custody_operation_id, terms_digest, terms_jcs, state
             ) VALUES (?1, ?2, ?3, 'COMMITTED')",
            params![terms.replay_id.as_str(), terms_digest.as_str(), terms_jcs],
        )?;
        self.journal.append_external_audit(
            &transaction,
            "account.terms_committed",
            &serde_json::json!({
                "custody_operation_id": terms.replay_id,
                "wallet_id": terms.wallet_id,
                "terms_digest": terms_digest,
                "observed_at_ms": now_ms.to_string()
            }),
        )?;
        transaction.commit()?;
        drop(connection);
        self.journal.checkpoint_committed_head()?;
        Ok(())
    }

    /// Fail-closed adoption of an allocation receipt: the returned children
    /// must be exactly the children the committed terms asked for — one per
    /// committed request, same wallet, same derivation profile, a path shape
    /// matching the profile's frozen template, and, for a multi-family
    /// request, one shared account number across the families. The requested
    /// roles are reviewed by the owner through the terms, which the digest
    /// binds; the receipt itself carries no role to check here.
    fn adopt_account_allocation(
        &self,
        receipt: &CustodyResult,
        now_ms: u64,
    ) -> Result<(), AuthorityError> {
        let (terms, state) = self.committed_account_terms(&receipt.custody_operation_id)?;
        if state == "ADOPTED" {
            return Ok(());
        }
        let requests = &terms.derivations;
        if requests.is_empty() {
            return Err(denied(
                "CUSTODY_RECEIPT_INVALID",
                "committed allocation terms carry no derivation request",
            ));
        }
        if receipt.wallet_id.as_ref() != Some(&terms.wallet_id)
            || receipt.public_key_refs.len() != requests.len()
        {
            return Err(denied(
                "CUSTODY_RECEIPT_INVALID",
                "allocation receipt wallet or child count contradicts the committed terms",
            ));
        }
        let mut by_profile: std::collections::HashMap<
            bloom_broker_api::DerivationProfile,
            (&bloom_broker_api::KeyRef, String),
        > = std::collections::HashMap::new();
        for child in &receipt.public_key_refs {
            let Some(bloom_broker_api::DerivationRef::Bip39Multicurve {
                wallet_seed_ref,
                profile,
                path,
            }) = child.derivation.clone()
            else {
                return Err(denied(
                    "CUSTODY_RECEIPT_INVALID",
                    "allocated child is not a bip39 derived account",
                ));
            };
            if wallet_seed_ref != terms.wallet_id {
                return Err(denied(
                    "CUSTODY_RECEIPT_INVALID",
                    "allocated child belongs to a different wallet",
                ));
            }
            if by_profile.insert(profile, (child, path)).is_some() {
                return Err(denied(
                    "CUSTODY_RECEIPT_INVALID",
                    "allocation receipt repeats a derivation profile",
                ));
            }
        }
        let mut adopted: Vec<(&bloom_broker_api::KeyRef, u32)> = Vec::new();
        for request in requests {
            let profile = request.derivation_profile;
            let Some((child, path)) = by_profile.get(&profile) else {
                return Err(denied(
                    "CUSTODY_RECEIPT_INVALID",
                    "allocation receipt is missing a requested derivation profile",
                ));
            };
            if child.key_spec != profile.key_spec()
                || !path_matches_committed_account(profile, path, request.account)
            {
                return Err(denied(
                    "CUSTODY_RECEIPT_INVALID",
                    "allocated child does not match the committed derivation request",
                ));
            }
            let number = committed_path_number(profile, path).ok_or_else(|| {
                denied(
                    "CUSTODY_RECEIPT_INVALID",
                    "allocated child path carries no account number",
                )
            })?;
            adopted.push((child, number));
        }
        if adopted.len() > 1 && !adopted.iter().all(|(_, number)| *number == adopted[0].1) {
            return Err(denied(
                "CUSTODY_RECEIPT_INVALID",
                "multi-family allocation children disagree on the account number",
            ));
        }
        let mut connection = self.journal.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        transaction.execute(
            "UPDATE committed_account_terms SET state = 'ADOPTED'
             WHERE custody_operation_id = ?1",
            [receipt.custody_operation_id.as_str()],
        )?;
        transaction.execute(
            "INSERT INTO adopted_account_terms(
                custody_operation_id, terms_digest, receipt_digest, adopted_at_ms
             ) VALUES (?1, ?2, ?3, ?4)",
            params![
                receipt.custody_operation_id.as_str(),
                terms.request_digest().map_err(storage)?.as_str(),
                receipt.receipt_digest.as_str(),
                now_ms.to_string()
            ],
        )?;
        self.journal.append_external_audit(
            &transaction,
            "account.allocation_adopted",
            &serde_json::json!({
                "custody_operation_id": receipt.custody_operation_id,
                "wallet_id": terms.wallet_id,
                "children": adopted.iter().map(|(child, number)| serde_json::json!({
                    "child_fingerprint": child.public_key_fingerprint,
                    "account_number": number,
                })).collect::<Vec<_>>(),
                "observed_at_ms": now_ms.to_string()
            }),
        )?;
        transaction.commit()?;
        drop(connection);
        self.journal.checkpoint_committed_head()?;
        Ok(())
    }

    /// Fail-closed adoption of a retirement receipt: the terms Broker
    /// committed to must exist, and the receipt must agree with them. The
    /// retired child's live shape was verified against Signer's registry at
    /// prepare time; the receipt itself carries no key material.
    fn adopt_account_retirement(
        &self,
        receipt: &CustodyResult,
        now_ms: u64,
    ) -> Result<(), AuthorityError> {
        let (terms, state) = self.committed_account_terms(&receipt.custody_operation_id)?;
        if state == "ADOPTED" {
            return Ok(());
        }
        if receipt.wallet_id.as_ref() != Some(&terms.wallet_id)
            || !receipt.public_key_refs.is_empty()
            || terms.retire_key_fingerprint.is_none()
        {
            return Err(denied(
                "CUSTODY_RECEIPT_INVALID",
                "retirement receipt contradicts the committed terms",
            ));
        }
        let mut connection = self.journal.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        transaction.execute(
            "UPDATE committed_account_terms SET state = 'ADOPTED'
             WHERE custody_operation_id = ?1",
            [receipt.custody_operation_id.as_str()],
        )?;
        transaction.execute(
            "INSERT INTO adopted_account_terms(
                custody_operation_id, terms_digest, receipt_digest, adopted_at_ms
             ) VALUES (?1, ?2, ?3, ?4)",
            params![
                receipt.custody_operation_id.as_str(),
                terms.request_digest().map_err(storage)?.as_str(),
                receipt.receipt_digest.as_str(),
                now_ms.to_string()
            ],
        )?;
        let retired_fingerprint = terms
            .retire_key_fingerprint
            .clone()
            .expect("validated retirement terms");
        self.journal.append_external_audit(
            &transaction,
            "account.retirement_adopted",
            &serde_json::json!({
                "custody_operation_id": receipt.custody_operation_id,
                "wallet_id": terms.wallet_id,
                "retired_fingerprint": retired_fingerprint,
                "observed_at_ms": now_ms.to_string()
            }),
        )?;
        transaction.commit()?;
        drop(connection);
        self.journal.checkpoint_committed_head()?;
        Ok(())
    }

    fn committed_account_terms(
        &self,
        operation_id: &bloom_broker_api::OperationId,
    ) -> Result<(bloom_broker_api::AccountTerms, String), AuthorityError> {
        let connection = self.lock()?;
        let row = connection
            .query_row(
                "SELECT terms_jcs, state FROM committed_account_terms
                 WHERE custody_operation_id = ?1",
                [operation_id.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        drop(connection);
        let Some((terms_jcs, state)) = row else {
            return Err(denied(
                "CUSTODY_RECEIPT_INVALID",
                "account custody completed without Broker-committed terms",
            ));
        };
        let terms: bloom_broker_api::AccountTerms =
            serde_json::from_str(&terms_jcs).map_err(storage)?;
        terms
            .validate()
            .map_err(|error| denied("ACCOUNT_TERMS_INVALID", error.to_string()))?;
        Ok((terms, state))
    }

    /// Validate and durably freeze a Petal-scoped derivation before Broker
    /// originates its exact custody ceremony. Exact retries are idempotent;
    /// an operation identity can never be rebound to another Petal.
    pub fn prepare_petal_key_scope(&self, scope: &PetalKeyScope) -> Result<(), AuthorityError> {
        scope
            .validate()
            .map_err(|error| denied("PETAL_KEY_SCOPE_INVALID", error.to_string()))?;
        let (_snapshot, policy) = self.current_policy(&scope.wallet_id)?;
        ensure_policy_signing_enabled(&policy)?;
        if scope.maximum_lifetime_ms.get() > policy.maximum_approval_lifetime_ms {
            return Err(denied(
                "POLICY_LIFETIME_EXCEEDED",
                "Petal key scope exceeds the wallet policy approval lifetime",
            ));
        }

        let subject = ProvenanceSubject::Petal {
            package_hash: scope.package_hash.clone(),
            route: scope.route.clone(),
        };
        let record = self.catalog_provenance(&subject)?;
        let record_digest = record.digest().map_err(storage)?;
        verify_provenance(
            &record,
            &self.installer_key_id,
            &self.installer_key,
            &record_digest,
        )?;
        let lineage = record.petal_lineage.as_ref().ok_or_else(|| {
            denied(
                "PROVENANCE_LINEAGE_MISSING",
                "Petal package has no installer-verified lineage membership",
            )
        })?;
        if !lineage.active || lineage.lineage_id != scope.lineage_id {
            return Err(denied(
                "PROVENANCE_LINEAGE_MISMATCH",
                "Petal package is not the active member of the requested lineage",
            ));
        }
        if !policy.allowed_petal_packages.contains(&scope.package_hash)
            && !lineage
                .predecessor_package_hashes
                .iter()
                .any(|predecessor| policy.allowed_petal_packages.contains(predecessor))
        {
            return Err(denied(
                "PROVENANCE_MISMATCH",
                "wallet policy permits neither this Petal package nor a signed predecessor",
            ));
        }
        if !scope.allowed_routes.contains(&scope.route)
            || scope
                .allowed_operation_classes
                .iter()
                .any(|operation_class| {
                    !record
                        .operation_classes
                        .iter()
                        .any(|declared| &declared.operation_class == operation_class)
                })
        {
            return Err(denied(
                "PROVENANCE_CLASS_MISMATCH",
                "Petal key routes or operation classes exceed installer-signed provenance",
            ));
        }

        let scope_digest = scope.digest().map_err(storage)?;
        let scope_jcs = serde_jcs::to_string(scope).map_err(storage)?;
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let existing = transaction
            .query_row(
                "SELECT scope_digest, scope_jcs FROM pending_petal_key_scopes
                 WHERE custody_operation_id = ?1",
                [scope.custody_operation_id.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        if let Some((existing_digest, existing_jcs)) = existing {
            if existing_digest == scope_digest.as_str() && existing_jcs == scope_jcs {
                return Ok(());
            }
            return Err(denied(
                "OPERATION_ID_CONFLICT",
                "custody operation is already bound to a different Petal key scope",
            ));
        }
        transaction.execute(
            "INSERT INTO pending_petal_key_scopes(
                custody_operation_id, scope_digest, scope_jcs
             ) VALUES (?1, ?2, ?3)",
            params![
                scope.custody_operation_id.as_str(),
                scope_digest.as_str(),
                scope_jcs
            ],
        )?;
        self.journal.append_external_audit(
            &transaction,
            "petal_key_scope.prepared",
            &serde_json::json!({
                "custody_operation_id": scope.custody_operation_id,
                "scope_digest": scope_digest
            }),
        )?;
        transaction.commit()?;
        drop(connection);
        self.journal.checkpoint_committed_head()?;
        Ok(())
    }

    fn adopt_petal_key_scope(
        &self,
        receipt: &CustodyResult,
        now_ms: u64,
    ) -> Result<(), AuthorityError> {
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let pending = transaction
            .query_row(
                "SELECT scope_digest, scope_jcs FROM pending_petal_key_scopes
                 WHERE custody_operation_id = ?1",
                [receipt.custody_operation_id.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        let Some((scope_digest, scope_jcs)) = pending else {
            // Legacy/unscoped key derivation remains distinguishable and gains
            // no Petal-only signing authority.
            return Ok(());
        };
        let scope: PetalKeyScope = serde_json::from_str(&scope_jcs).map_err(storage)?;
        if receipt.wallet_id.as_ref() != Some(&scope.wallet_id)
            || receipt.public_key_refs.len() != 1
            || receipt.public_key_refs[0].key_spec != scope.parent_key_ref.key_spec
        {
            return Err(denied(
                "CUSTODY_RECEIPT_INVALID",
                "scoped Petal derivation receipt has a different wallet or child key shape",
            ));
        }
        let expires_at_ms = now_ms
            .checked_add(scope.maximum_lifetime_ms.get())
            .ok_or_else(|| {
                denied(
                    "PETAL_KEY_SCOPE_INVALID",
                    "Petal key scope expiry overflowed",
                )
            })?;
        let key_ref_jcs = serde_jcs::to_string(&receipt.public_key_refs[0]).map_err(storage)?;
        let existing = transaction
            .query_row(
                "SELECT scope_digest, scope_jcs, custody_receipt_digest
                 FROM petal_key_scopes WHERE key_ref_jcs = ?1",
                [&key_ref_jcs],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?;
        if let Some((existing_digest, existing_scope, existing_receipt)) = existing {
            if existing_digest == scope_digest
                && existing_scope == scope_jcs
                && existing_receipt == receipt.receipt_digest.as_str()
            {
                return Ok(());
            }
            return Err(denied(
                "CUSTODY_RECEIPT_INVALID",
                "derived KeyRef is already bound to different Petal authority",
            ));
        }
        transaction.execute(
            "INSERT INTO petal_key_scopes(
                key_ref_jcs, scope_digest, scope_jcs, activated_at_ms,
                expires_at_ms, custody_receipt_digest
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                key_ref_jcs,
                scope_digest,
                scope_jcs,
                now_ms.to_string(),
                expires_at_ms.to_string(),
                receipt.receipt_digest.as_str()
            ],
        )?;
        self.journal.append_external_audit(
            &transaction,
            "petal_key_scope.activated",
            &serde_json::json!({
                "custody_operation_id": receipt.custody_operation_id,
                "scope_digest": scope_digest,
                "custody_receipt_digest": receipt.receipt_digest
            }),
        )?;
        transaction.commit()?;
        drop(connection);
        self.journal.checkpoint_committed_head()?;
        Ok(())
    }

    fn scoped_key_record(
        &self,
        key_ref: &KeyRef,
    ) -> Result<Option<(PetalKeyScope, u64)>, AuthorityError> {
        let key_ref_jcs = serde_jcs::to_string(key_ref).map_err(storage)?;
        let connection = self.lock()?;
        let record = connection
            .query_row(
                "SELECT scope_jcs, expires_at_ms FROM petal_key_scopes
                 WHERE key_ref_jcs = ?1",
                [&key_ref_jcs],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        record
            .map(|(scope_jcs, expires)| {
                Ok((
                    serde_json::from_str(&scope_jcs).map_err(storage)?,
                    expires.parse::<u64>().map_err(storage)?,
                ))
            })
            .transpose()
    }

    fn validate_scoped_key_terms(&self, terms: &SealedApprovalTerms) -> Result<(), AuthorityError> {
        let Some((scope, expires_at_ms)) = self.scoped_key_record(&terms.key_ref)? else {
            return Ok(());
        };
        let identity_matches = matches!(
            &terms.subject,
            ApprovalSubject::Petal { package_hash, route, agent_id }
                if scope.allowed_routes.contains(route)
                    && agent_id.as_deref().is_none_or(|agent| agent == scope.key_slot.as_str())
        );
        // The scope's expiry caps automation: a reusable Petal approval may
        // not outlast it. An Exact approval is reviewed by the owner payload by
        // payload and stays available after the scope expires, so the funds
        // behind a delegated key remain recoverable. Signer applies the same
        // rule in its own validator.
        //
        // Exhaustive on purpose: only Exact is exempt, so a selector added
        // later stays scope-bound until this validator is changed to say
        // otherwise.
        let scope_bound = match terms.selector {
            ApprovalSelector::Exact { .. } => false,
            ApprovalSelector::Petal { .. } | ApprovalSelector::NativeSession { .. } => true,
        };
        let outlives_scope = scope_bound && terms.expires_at_ms.get() > expires_at_ms;
        if !identity_matches
            || terms.wallet_id != scope.wallet_id
            || outlives_scope
            || terms
                .allowed_crypto_suites
                .iter()
                .any(|suite| !scope.allowed_crypto_suites.contains(suite))
            || matches!(
                &terms.selector,
                ApprovalSelector::Petal { allowed_operation_classes, route_grants, .. }
                    if allowed_operation_classes.iter().any(|class| {
                        !scope.allowed_operation_classes.contains(class)
                    }) || route_grants.iter().any(|grant| {
                        !scope.allowed_routes.contains(&grant.route)
                            || grant.allowed_operation_classes.iter().any(|class| {
                                !scope.allowed_operation_classes.contains(class)
                            })
                    })
            )
        {
            return Err(denied(
                "PETAL_KEY_SCOPE_MISMATCH",
                "approval exceeds or changes the derived Petal key scope",
            ));
        }
        let (package_hash, route) = match &terms.subject {
            ApprovalSubject::Petal {
                package_hash,
                route,
                ..
            } => (package_hash, route),
            _ => unreachable!("identity_matches requires a Petal subject"),
        };
        match &terms.selector {
            ApprovalSelector::NativeSession { .. } => {
                return Err(denied(
                    "SELECTOR_MISMATCH",
                    "native sessions cannot use Petal-scoped keys",
                ));
            }
            ApprovalSelector::Exact { .. } => {
                self.validate_scoped_route_lineage(&scope, package_hash, route, &[])?;
            }
            ApprovalSelector::Petal {
                allowed_operation_classes,
                route_grants,
                ..
            } => {
                self.validate_scoped_route_lineage(
                    &scope,
                    package_hash,
                    route,
                    allowed_operation_classes,
                )?;
                for grant in route_grants {
                    self.validate_scoped_route_lineage(
                        &scope,
                        package_hash,
                        &grant.route,
                        &grant.allowed_operation_classes,
                    )?;
                }
            }
        }
        Ok(())
    }

    fn validate_scoped_route_lineage(
        &self,
        scope: &PetalKeyScope,
        package_hash: &Digest32,
        route: &str,
        allowed_operation_classes: &[Token],
    ) -> Result<(), AuthorityError> {
        let provenance = self.catalog_provenance(&ProvenanceSubject::Petal {
            package_hash: package_hash.clone(),
            route: route.to_owned(),
        })?;
        let active_lineage = provenance.petal_lineage.as_ref().is_some_and(|membership| {
            membership.active && membership.lineage_id == scope.lineage_id
        });
        let declared_classes: BTreeSet<_> = provenance
            .operation_classes
            .iter()
            .map(|declared| &declared.operation_class)
            .collect();
        if !active_lineage
            || allowed_operation_classes
                .iter()
                .any(|operation_class| !declared_classes.contains(operation_class))
        {
            return Err(denied(
                "PROVENANCE_LINEAGE_MISMATCH",
                "every granted route must remain an active member of the derived-key lineage",
            ));
        }
        Ok(())
    }

    pub fn prepare_approval(
        &self,
        terms: &SealedApprovalTerms,
        review_manifest_digest: &Digest32,
    ) -> Result<Digest32, AuthorityError> {
        self.prepare_approval_with_claim(terms, review_manifest_digest, None)
    }

    pub fn prepare_approval_with_claim(
        &self,
        terms: &SealedApprovalTerms,
        review_manifest_digest: &Digest32,
        approved_claim_digest: Option<&Digest32>,
    ) -> Result<Digest32, AuthorityError> {
        let _barrier = self.lock_authorization_barrier()?;
        terms
            .validate()
            .map_err(|error| denied("APPROVAL_INVALID", error.to_string()))?;
        self.validate_scoped_key_terms(terms)?;
        self.ensure_key_not_stopped(terms)?;
        let (snapshot, policy) = self.current_policy(&terms.wallet_id)?;
        ensure_policy_signing_enabled(&policy)?;
        let approval_id = terms
            .approval_id()
            .map_err(|error| denied("APPROVAL_INVALID", error.to_string()))?;
        if let ApprovalSelector::NativeSession { scope } = &terms.selector
            && scope.any_erc20_recipient
            && scope.chains.iter().any(|chain| {
                !policy.allowed_destinations.iter().any(|d| {
                    &d.chain == chain.chain()
                        && d.destination == bloom_broker_api::ERC20_ANY_RECIPIENT
                })
            })
        {
            return Err(denied(
                "DESTINATION_NOT_ALLOWED",
                "wallet policy does not permit any-recipient ERC20 sessions on every selected chain",
            ));
        }
        if let Some(existing) = self.journal.approval_record(&approval_id)? {
            let existing_terms: SealedApprovalTerms =
                serde_json::from_str(&existing.terms_jcs).map_err(storage)?;
            if existing_terms == *terms
                && existing.review_manifest_digest == review_manifest_digest.as_str()
                && existing.approved_claim_digest.as_deref()
                    == approved_claim_digest.map(Digest32::as_str)
            {
                if terms.expires_at_ms.get() == u64::MAX
                    && matches!(
                        terms.activation_mode,
                        bloom_broker_api::ActivationMode::DurableLocal { .. }
                    )
                    && self.journal.approval_state(&approval_id)?
                        == Some(ApprovalLifecycleState::Active)
                {
                    self.journal
                        .prepare_standing_rearm(&approval_id, review_manifest_digest)?;
                }
                return Ok(approval_id);
            }
            if existing_terms == *terms
                && terms.expires_at_ms.get() == u64::MAX
                && matches!(
                    terms.activation_mode,
                    bloom_broker_api::ActivationMode::DurableLocal { .. }
                )
                && self.journal.approval_state(&approval_id)?
                    == Some(ApprovalLifecycleState::Active)
                && existing.approved_claim_digest.as_deref()
                    == approved_claim_digest.map(Digest32::as_str)
                && snapshot.version == terms.policy_version
                && snapshot.policy_digest == terms.policy_digest
                && policy.maximum_approval_lifetime_ms
                    == bloom_broker_api::STANDING_APPROVAL_POLICY_LIFETIME_MS
                && !self.is_tombstoned(&approval_id)?
            {
                let (epoch, reconciled) = self.epoch_state(&terms.wallet_id)?;
                if !reconciled || epoch != terms.wallet_revocation_epoch.get() {
                    return Err(denied(
                        "REVOCATION_EPOCH_UNRECONCILED",
                        "standing permission epoch changed",
                    ));
                }
                self.journal
                    .prepare_standing_rearm(&approval_id, review_manifest_digest)?;
                return Ok(approval_id);
            }
            return Err(denied(
                "OPERATION_ID_CONFLICT",
                "approval identity is already bound to different prepared bytes",
            ));
        }
        if self.is_tombstoned(&approval_id)? {
            return Err(denied(
                "APPROVAL_REVOKED",
                "approval ID is durably tombstoned",
            ));
        }
        if terms.policy_version != snapshot.version || terms.policy_digest != snapshot.policy_digest
        {
            return Err(denied(
                "POLICY_SNAPSHOT_MISMATCH",
                "approval is not bound to Broker's verified current policy",
            ));
        }
        let standing = terms.expires_at_ms.get() == u64::MAX;
        if (standing
            && policy.maximum_approval_lifetime_ms
                != bloom_broker_api::STANDING_APPROVAL_POLICY_LIFETIME_MS)
            || (!standing
                && terms
                    .expires_at_ms
                    .get()
                    .saturating_sub(terms.not_before_ms.get())
                    > policy.maximum_approval_lifetime_ms)
        {
            return Err(denied(
                "POLICY_LIFETIME_EXCEEDED",
                "approval exceeds wallet policy lifetime or lacks standing-permission opt-in",
            ));
        }

        let (local_epoch, reconciled) = self.epoch_state(&terms.wallet_id)?;
        if !reconciled || terms.wallet_revocation_epoch.get() != local_epoch {
            return Err(denied(
                "REVOCATION_EPOCH_UNRECONCILED",
                "approval epoch differs from Broker's reconciled wallet epoch",
            ));
        }
        let record = self.catalog_provenance(&subject_for(&terms.subject))?;
        verify_provenance(
            &record,
            &self.installer_key_id,
            &self.installer_key,
            &terms.provenance_digest,
        )?;
        if !provenance_subject_matches(&terms.subject, &record.subject) {
            return Err(denied(
                "PROVENANCE_MISMATCH",
                "provenance subject differs from the approval subject",
            ));
        }
        if let ApprovalSubject::Petal { package_hash, .. } = &terms.subject {
            if !policy.allowed_petal_packages.contains(package_hash) {
                return Err(denied(
                    "PROVENANCE_MISMATCH",
                    "wallet policy does not permit this Petal package",
                ));
            }
            if let ApprovalSelector::Petal {
                allowed_operation_classes,
                route_grants,
                ..
            } = &terms.selector
            {
                if terms
                    .session_budget
                    .as_ref()
                    .is_some_and(|b| b.token_policy.is_some())
                    && allowed_operation_classes.iter().any(|class| {
                        !record.operation_classes.iter().any(|entry| {
                            entry.operation_class == *class
                                && entry.economic_effects_schema == Some(1)
                        })
                    })
                {
                    return Err(denied(
                        "EFFECTS_UNSUPPORTED",
                        "Installer provenance must certify effects v1 for every token session class",
                    ));
                }
                let declared: BTreeSet<_> = record
                    .operation_classes
                    .iter()
                    .map(|entry| entry.operation_class.as_str())
                    .collect();
                if allowed_operation_classes
                    .iter()
                    .any(|class| !declared.contains(class.as_str()))
                {
                    return Err(denied(
                        "PROVENANCE_CLASS_MISMATCH",
                        "approval class is absent from installer-signed provenance",
                    ));
                }
                for grant in route_grants {
                    let granted = self.catalog_provenance(&ProvenanceSubject::Petal {
                        package_hash: package_hash.clone(),
                        route: grant.route.clone(),
                    })?;
                    verify_provenance(
                        &granted,
                        &self.installer_key_id,
                        &self.installer_key,
                        &grant.provenance_digest,
                    )?;
                    if terms
                        .session_budget
                        .as_ref()
                        .is_some_and(|b| b.token_policy.is_some())
                        && grant.allowed_operation_classes.iter().any(|class| {
                            !granted.operation_classes.iter().any(|entry| {
                                entry.operation_class == *class
                                    && entry.economic_effects_schema == Some(1)
                            })
                        })
                    {
                        return Err(denied(
                            "EFFECTS_UNSUPPORTED",
                            "Route provenance must certify effects v1 for every token session class",
                        ));
                    }
                    let granted_classes: BTreeSet<_> = granted
                        .operation_classes
                        .iter()
                        .map(|entry| entry.operation_class.as_str())
                        .collect();
                    if grant
                        .allowed_operation_classes
                        .iter()
                        .any(|class| !granted_classes.contains(class.as_str()))
                    {
                        return Err(denied(
                            "PROVENANCE_CLASS_MISMATCH",
                            "route grant class is absent from installer-signed provenance",
                        ));
                    }
                }
            }
        }
        if let Some(persona) = terms
            .session_budget
            .as_ref()
            .and_then(|budget| budget.petal_policy.as_ref())
            && let ApprovalSelector::Petal {
                package_hash,
                route,
                allowed_operation_classes,
                route_grants,
                ..
            } = &terms.selector
        {
            for class in &persona.zero_spend_classes {
                let scopes: Vec<_> = if route_grants.is_empty() {
                    vec![(route, allowed_operation_classes)]
                } else {
                    route_grants
                        .iter()
                        .map(|grant| (&grant.route, &grant.allowed_operation_classes))
                        .collect()
                };
                let mut certified = false;
                for (route, classes) in scopes {
                    if classes.contains(class) {
                        let record = self.catalog_provenance(&ProvenanceSubject::Petal {
                            package_hash: package_hash.clone(),
                            route: route.clone(),
                        })?;
                        if !record.operation_classes.iter().any(|entry| {
                            entry.operation_class == *class
                                && entry.zero_spend
                                && entry.economic_effects_schema == Some(1)
                        }) {
                            return Err(denied(
                                "PROVENANCE_MISMATCH",
                                "zero-spend class lacks certified route opt-in",
                            ));
                        }
                        certified = true;
                    }
                }
                if !certified {
                    return Err(denied(
                        "PROVENANCE_MISMATCH",
                        "zero-spend class is outside the grant selector",
                    ));
                }
            }
        }
        let provenance_jcs = serde_jcs::to_string(&record).map_err(storage)?;
        if let Some(predecessor) = &terms.renewal_of {
            let predecessor_terms = self
                .approval_terms(predecessor)?
                .ok_or_else(|| denied("APPROVAL_NOT_FOUND", "renewal predecessor is missing"))?;
            if predecessor_terms.wallet_id != terms.wallet_id
                || self.journal.approval_state(predecessor)? != Some(ApprovalLifecycleState::Active)
            {
                return Err(denied(
                    "RENEWAL_PREDECESSOR_INVALID",
                    "renewal predecessor must be an active approval for the same wallet",
                ));
            }
        }
        let terms_jcs = serde_jcs::to_string(terms).map_err(storage)?;
        self.journal.create_approval_record(
            &approval_id,
            &NewApprovalRecord {
                terms_jcs: &terms_jcs,
                review_manifest_digest,
                approved_claim_digest,
                provenance_jcs: Some(&provenance_jcs),
                renewal_of: terms.renewal_of.as_ref(),
            },
        )?;
        Ok(approval_id)
    }

    /// Replace the current installer-owned catalog entry for one exact
    /// provenance subject. Machine callers cannot reach this method; the
    /// installer supplies records out of band and Broker verifies them before
    /// making them current.
    pub fn install_provenance(
        &self,
        record: &ProvenanceRecord,
    ) -> Result<Digest32, AuthorityError> {
        let _barrier = self.lock_authorization_barrier()?;
        ProvenanceCatalog {
            schema: bloom_broker_api::PROVENANCE_CATALOG_SCHEMA.into(),
            records: vec![record.clone()],
        }
        .validate_shape()
        .map_err(storage)?;
        let digest = Digest32::from_bytes(
            Sha256::digest(serde_jcs::to_vec(record).map_err(storage)?).into(),
        );
        verify_catalog_provenance(record, &self.installer_key_id, &self.installer_key, &digest)?;
        let subject_jcs = serde_jcs::to_string(&record.subject).map_err(storage)?;
        let record_jcs = serde_jcs::to_string(record).map_err(storage)?;
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        transaction.execute(
            "INSERT INTO provenance_catalog(subject_jcs, record_digest, record_jcs)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(subject_jcs) DO UPDATE SET
                record_digest=excluded.record_digest,
                record_jcs=excluded.record_jcs",
            params![subject_jcs, digest.as_str(), record_jcs],
        )?;
        self.journal.append_external_audit(
            &transaction,
            "provenance.installed",
            &serde_json::json!({"record_digest": digest}),
        )?;
        transaction.commit()?;
        drop(connection);
        self.journal.checkpoint_committed_head()?;
        Ok(digest)
    }
}

impl BrokerAuthority {
    /// Atomically replace the complete installer-owned provenance catalog.
    /// Records absent from the root-owned package catalog are withdrawals,
    /// not stale grants retained in Broker's durable cache.
    pub fn synchronize_provenance_catalog(
        &self,
        catalog: &ProvenanceCatalog,
    ) -> Result<(), AuthorityError> {
        let _barrier = self.lock_authorization_barrier()?;
        catalog.validate_shape().map_err(storage)?;
        let mut verified = Vec::with_capacity(catalog.records.len());
        for record in &catalog.records {
            let record_digest = record.digest().map_err(storage)?;
            verify_catalog_provenance(
                record,
                &self.installer_key_id,
                &self.installer_key,
                &record_digest,
            )?;
            verified.push((
                serde_jcs::to_string(&record.subject).map_err(storage)?,
                record_digest,
                serde_jcs::to_string(record).map_err(storage)?,
            ));
        }

        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        transaction.execute("DELETE FROM provenance_catalog", [])?;
        for (subject_jcs, record_digest, record_jcs) in verified {
            transaction.execute(
                "INSERT INTO provenance_catalog(subject_jcs, record_digest, record_jcs)
                 VALUES (?1, ?2, ?3)",
                params![subject_jcs, record_digest.as_str(), record_jcs],
            )?;
        }
        self.journal.append_external_audit(
            &transaction,
            "provenance.synchronized",
            &serde_json::json!({
                "catalog_digest": Digest32::from_bytes(
                    Sha256::digest(serde_jcs::to_vec(catalog).map_err(storage)?).into()
                )
            }),
        )?;
        transaction.commit()?;
        drop(connection);
        self.journal.checkpoint_committed_head()?;
        Ok(())
    }

    pub fn activate_approval(
        &self,
        grant: &CeremonyApprovalGrant,
        now_ms: u64,
    ) -> Result<(), AuthorityError> {
        let _barrier = self.lock_authorization_barrier()?;
        if grant.ceremony_key_id != self.ceremony_key_id
            || now_ms < grant.issued_at_ms
            || now_ms > grant.expires_at_ms
        {
            return Err(denied(
                "CEREMONY_GRANT_INVALID",
                "ceremony grant key or validity interval is invalid",
            ));
        }
        verify_zeroed_signature(
            grant,
            |unsigned| &mut unsigned.ceremony_signature,
            CEREMONY_GRANT_DOMAIN,
            &self.ceremony_key,
        )?;
        let record = self
            .journal
            .approval_record(&grant.approval_id)?
            .ok_or_else(|| denied("APPROVAL_NOT_FOUND", "approval is not prepared"))?;
        if self.is_tombstoned(&grant.approval_id)? {
            return Err(denied(
                "APPROVAL_REVOKED",
                "tombstoned approval cannot be activated",
            ));
        }
        let terms: SealedApprovalTerms =
            serde_json::from_str(&record.terms_jcs).map_err(storage)?;
        self.ensure_key_not_stopped(&terms)?;
        let (_, policy) = self.current_policy(&terms.wallet_id)?;
        ensure_policy_signing_enabled(&policy)?;
        let review_digest = Digest32::new(record.review_manifest_digest)
            .map_err(|error| denied("STORAGE_CORRUPTION", error.to_string()))?;
        let (current_epoch, reconciled) = self.epoch_state(&terms.wallet_id)?;
        if !reconciled || current_epoch != terms.wallet_revocation_epoch.get() {
            return Err(denied(
                "REVOCATION_EPOCH_UNRECONCILED",
                "ceremony cannot activate authority from an old or unreconciled epoch",
            ));
        }
        if grant.approval_digest != grant.approval_id
            || grant.approval_id
                != terms
                    .approval_id()
                    .map_err(|error| denied("APPROVAL_INVALID", error.to_string()))?
            || grant.review_manifest_digest != review_digest
            || grant.replacement_approval_id != terms.renewal_of
            || grant.wallet_revocation_epoch != terms.wallet_revocation_epoch.get()
        {
            return Err(denied(
                "CEREMONY_GRANT_MISMATCH",
                "ceremony grant changed immutable reviewed authority",
            ));
        }
        let grant_jcs = serde_jcs::to_string(grant).map_err(storage)?;
        self.journal.activate_approval_record(
            &grant.approval_id,
            &grant.activation_operation_id,
            &grant_jcs,
        )?;
        Ok(())
    }

    /// Adopt the exact Signer receipt returned by the production ceremony RPC.
    /// This is the process-separated activation path; it verifies the Signer
    /// ceremony key and every immutable prepared field before making Broker
    /// authority active.
    pub fn activate_signer_receipt(
        &self,
        receipt: &SignerActivationReceipt,
        now_ms: u64,
    ) -> Result<(), AuthorityError> {
        let _barrier = self.lock_authorization_barrier()?;
        if receipt.signer_key_id != self.ceremony_key_id
            || now_ms < receipt.activated_at_ms.get()
            || now_ms > receipt.expires_at_ms.get()
        {
            return Err(denied(
                "CEREMONY_GRANT_INVALID",
                "Signer activation receipt key or validity interval is invalid",
            ));
        }
        let signature =
            Signature::from_slice(&receipt.signer_signature.decode()).map_err(|_| {
                denied(
                    "CEREMONY_GRANT_INVALID",
                    "Signer activation receipt signature is malformed",
                )
            })?;
        self.ceremony_key
            .verify(
                &[
                    SIGNER_CEREMONY_RECEIPT_DOMAIN,
                    receipt
                        .unsigned_canonical_bytes()
                        .map_err(|error| denied("CEREMONY_GRANT_INVALID", error.to_string()))?
                        .as_slice(),
                ]
                .concat(),
                &signature,
            )
            .map_err(|_| {
                denied(
                    "CEREMONY_GRANT_INVALID",
                    "Signer activation receipt signature is invalid",
                )
            })?;
        let record = self
            .journal
            .approval_record(&receipt.approval_id)?
            .ok_or_else(|| denied("APPROVAL_NOT_FOUND", "approval is not prepared"))?;
        if self.is_tombstoned(&receipt.approval_id)? {
            return Err(denied(
                "APPROVAL_REVOKED",
                "tombstoned approval cannot be activated",
            ));
        }
        let terms: SealedApprovalTerms =
            serde_json::from_str(&record.terms_jcs).map_err(storage)?;
        let signer_terms = crate::translation::approval::validated_terms_to_signer(terms.clone())
            .map_err(|e| denied("SELECTOR_MISMATCH", e.to_string()))?;
        let (_, policy) = self.current_policy(&terms.wallet_id)?;
        ensure_policy_signing_enabled(&policy)?;
        let review_digest = Digest32::new(record.review_manifest_digest)
            .map_err(|error| denied("STORAGE_CORRUPTION", error.to_string()))?;
        let (current_epoch, reconciled) = self.epoch_state(&terms.wallet_id)?;
        if !reconciled || current_epoch != terms.wallet_revocation_epoch.get() {
            return Err(denied(
                "REVOCATION_EPOCH_UNRECONCILED",
                "Signer receipt cannot activate authority at an unreconciled epoch",
            ));
        }
        if receipt.approval_digest != receipt.approval_id
            || receipt.approval_id
                != terms
                    .approval_id()
                    .map_err(|error| denied("APPROVAL_INVALID", error.to_string()))?
            || receipt.review_manifest_digest != review_digest
            || receipt.replaced_approval_id != signer_terms.renewal_of
            || receipt.wallet_revocation_epoch != signer_terms.wallet_revocation_epoch
            || receipt.key_ref != signer_terms.key_ref
            || receipt.allowed_crypto_suites != signer_terms.allowed_crypto_suites
            || receipt.activation_mode != signer_terms.activation_mode
            || receipt.expires_at_ms != signer_terms.expires_at_ms
        {
            return Err(denied(
                "CEREMONY_GRANT_MISMATCH",
                "Signer receipt changed immutable reviewed authority",
            ));
        }
        let receipt_jcs = serde_jcs::to_string(receipt).map_err(storage)?;
        self.journal.activate_approval_record(
            &receipt.approval_id,
            &receipt.activation_operation_id,
            &receipt_jcs,
        )?;
        Ok(())
    }

    pub fn approval_terms(
        &self,
        approval_id: &Digest32,
    ) -> Result<Option<SealedApprovalTerms>, AuthorityError> {
        self.journal
            .approval_record(approval_id)?
            .map(|record| serde_json::from_str(&record.terms_jcs).map_err(storage))
            .transpose()
    }

    pub fn approval_public_status(
        &self,
        approval_id: &Digest32,
    ) -> Result<ApprovalPublicStatus, AuthorityError> {
        let terms = self
            .approval_terms(approval_id)?
            .ok_or_else(|| denied("APPROVAL_NOT_FOUND", "approval does not exist"))?;
        let state = self
            .journal
            .approval_state(approval_id)?
            .ok_or_else(|| denied("APPROVAL_NOT_FOUND", "approval state does not exist"))?;
        Ok(ApprovalPublicStatus {
            approval_id: approval_id.clone(),
            wallet_id: terms.wallet_id,
            state,
            effective_claim_assurance: match terms.selector {
                ApprovalSelector::Petal {
                    required_claim_assurance,
                    ..
                } => Some(required_claim_assurance),
                ApprovalSelector::Exact { .. } | ApprovalSelector::NativeSession { .. } => None,
            },
            ceremony_url: None,
            ceremony_expires_at_ms: None,
        })
    }

    /// Every approval in the journal whose terms bind `key_ref` under
    /// `wallet_id`, with its current lifecycle state. This is the set a
    /// by-key revocation acts on; it comes from Broker's journal, never from a
    /// caller's list of approval ids.
    pub fn approvals_for_key(
        &self,
        wallet_id: &Token,
        key_ref: &KeyRef,
    ) -> Result<Vec<(Digest32, ApprovalLifecycleState)>, AuthorityError> {
        let mut bound = Vec::new();
        for (approval_id, record) in self.journal.approval_records()? {
            let terms: SealedApprovalTerms =
                serde_json::from_str(&record.terms_jcs).map_err(storage)?;
            if &terms.wallet_id != wallet_id || &terms.key_ref != key_ref {
                continue;
            }
            let Some(state) = self.journal.approval_state(&approval_id)? else {
                continue;
            };
            bound.push((approval_id, state));
        }
        Ok(bound)
    }

    /// Admit a stop while excluding approval preparation/activation. Identity,
    /// targets, the stop marker and pending-ceremony fences commit atomically.
    /// Replays return the original targets without stopping fresh Exact recovery.
    pub fn admit_key_revocation(
        &self,
        request: &bloom_broker_api::RevokeForKeyRequest,
        stopped_at_ms: u64,
    ) -> Result<(Vec<(Digest32, OperationId)>, bool), AuthorityError> {
        let _barrier = self.lock_authorization_barrier()?;
        let parameters_digest = Digest32::from_bytes(
            Sha256::digest(
                serde_jcs::to_vec(&serde_json::json!({
                    "wallet_id": request.wallet_id,
                    "key_ref": request.key_ref,
                    "reason": request.reason,
                }))
                .map_err(storage)?,
            )
            .into(),
        );
        if let Some(targets) = self
            .journal
            .key_revocation_targets(&request.operation_id, &parameters_digest)?
        {
            return Ok((targets, false));
        }
        let bound = self.approvals_for_key(&request.wallet_id, &request.key_ref)?;
        let mut targets: Vec<_> = bound
            .iter()
            .map(|(id, _)| {
                let mut hasher = Sha256::new();
                hasher.update(b"bloom.broker.key-revocation.v1");
                hasher.update(request.operation_id.to_bytes());
                hasher.update(id.to_bytes());
                (
                    id.clone(),
                    OperationId::from_bytes(hasher.finalize().into()),
                )
            })
            .collect();
        targets.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        let key_ref_jcs = serde_jcs::to_string(&request.key_ref).map_err(storage)?;
        let stopped_at = i64::try_from(stopped_at_ms)
            .map_err(|_| storage("key stop timestamp is out of range"))?;
        let first = self.journal.begin_key_revocation_with_effects(
            &request.operation_id,
            &parameters_digest,
            &targets,
            |transaction| {
                transaction.execute(
                    "INSERT INTO key_stops(wallet_id, key_ref, operation_id, stopped_at_ms)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(wallet_id, key_ref) DO UPDATE SET
                     operation_id=excluded.operation_id, stopped_at_ms=excluded.stopped_at_ms",
                    params![
                        request.wallet_id.as_str(),
                        key_ref_jcs,
                        request.operation_id.as_str(),
                        stopped_at
                    ],
                )?;
                self.journal.append_external_audit(
                    transaction,
                    "approval.key_stopped",
                    &serde_json::json!({"wallet_id": request.wallet_id,
                        "key_ref_jcs": key_ref_jcs, "operation_id": request.operation_id,
                        "stopped_at_ms": stopped_at_ms}),
                )?;
                for (id, _) in &bound {
                    let state: String = transaction.query_row(
                        "SELECT state FROM approvals WHERE approval_id = ?1",
                        [id.as_str()],
                        |row| row.get(0),
                    )?;
                    if state == "PREPARED" || state == "AWAITING_CEREMONY" {
                        transaction.execute(
                            "UPDATE approvals SET state = 'FAILED' WHERE approval_id = ?1",
                            [id.as_str()],
                        )?;
                        self.journal.append_external_audit(
                            transaction,
                            "approval.transition",
                            &serde_json::json!({"approval_id": id, "from": state, "to": "FAILED"}),
                        )?;
                    }
                }
                Ok(())
            },
        )?;
        if first {
            Ok((targets, true))
        } else {
            Ok((
                self.journal
                    .key_revocation_targets(&request.operation_id, &parameters_digest)?
                    .ok_or_else(|| storage("admitted key stop is missing"))?,
                false,
            ))
        }
    }

    /// Apply a local stop without RPC operation admission. Production by-key
    /// requests use `admit_key_revocation` to bind their identity atomically.
    /// Reusable automation stays stopped; fresh Exact recovery remains allowed.
    pub fn stop_key(
        &self,
        wallet_id: &Token,
        key_ref: &KeyRef,
        operation_id: &str,
        stopped_at_ms: u64,
    ) -> Result<Vec<(Digest32, ApprovalLifecycleState)>, AuthorityError> {
        let _barrier = self.lock_authorization_barrier()?;
        let key_ref_jcs = serde_jcs::to_string(key_ref).map_err(storage)?;
        let stopped_at = i64::try_from(stopped_at_ms)
            .map_err(|_| storage("key stop timestamp is out of range"))?;
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        transaction.execute(
            "INSERT INTO key_stops(wallet_id, key_ref, operation_id, stopped_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(wallet_id, key_ref) DO UPDATE SET
                operation_id=excluded.operation_id,
                stopped_at_ms=excluded.stopped_at_ms",
            params![wallet_id.as_str(), &key_ref_jcs, operation_id, stopped_at],
        )?;
        self.journal.append_external_audit(
            &transaction,
            "approval.key_stopped",
            &serde_json::json!({
                "wallet_id": wallet_id,
                "key_ref_jcs": key_ref_jcs,
                "operation_id": operation_id,
                "stopped_at_ms": stopped_at_ms
            }),
        )?;
        transaction.commit()?;
        drop(connection);
        self.journal.checkpoint_committed_head()?;
        let bound = self.approvals_for_key(wallet_id, key_ref)?;
        // Fence every ceremony that was still pending when the stop was
        // recorded, under the same barrier hold as the marker: it can never
        // activate now, whatever its selector, and no owner proof produced
        // for it later can revive it. Active approvals are left to the
        // caller, which revokes them at Signer first and locally after.
        for (approval_id, state) in &bound {
            if matches!(
                state,
                ApprovalLifecycleState::Prepared | ApprovalLifecycleState::AwaitingCeremony
            ) {
                self.journal
                    .transition_approval(approval_id, ApprovalLifecycleState::Failed)?;
            }
        }
        Ok(bound)
    }

    /// A stopped key admits no more automation: no reusable Petal approval
    /// is prepared or activated on it again. The owner is not automation:
    /// a fresh Exact approval, reviewed payload by payload in a new
    /// ceremony, still proceeds so the funds behind the key stay
    /// recoverable. Approvals that existed when the stop was recorded are
    /// not "fresh": `stop_key` fenced the pending ones locally under the
    /// same barrier hold, so they cannot activate whatever their selector.
    /// Both Broker chokepoints call this while holding the barrier.
    fn ensure_key_not_stopped(&self, terms: &SealedApprovalTerms) -> Result<(), AuthorityError> {
        // Exhaustive on purpose: only Exact is exempt, so a selector added
        // later stays stopped until this check is changed to say otherwise.
        let automation = match terms.selector {
            ApprovalSelector::Exact { .. } => false,
            ApprovalSelector::Petal { .. } | ApprovalSelector::NativeSession { .. } => true,
        };
        if !automation {
            return Ok(());
        }
        let key_ref_jcs = serde_jcs::to_string(&terms.key_ref).map_err(storage)?;
        let connection = self.lock()?;
        let stopped = connection
            .query_row(
                "SELECT operation_id FROM key_stops WHERE wallet_id = ?1 AND key_ref = ?2",
                params![terms.wallet_id.as_str(), &key_ref_jcs],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        if stopped.is_some() {
            return Err(denied(
                "KEY_STOPPED",
                "key was durably stopped and admits no approval preparation or activation",
            ));
        }
        Ok(())
    }

    pub fn approval_public_list(
        &self,
        wallet_id: &Token,
    ) -> Result<Vec<ApprovalPublicStatus>, AuthorityError> {
        self.journal
            .approval_records()?
            .into_iter()
            .filter_map(|(approval_id, record)| {
                match serde_json::from_str::<SealedApprovalTerms>(&record.terms_jcs) {
                    Ok(terms) if &terms.wallet_id == wallet_id => {
                        Some(self.approval_public_status(&approval_id))
                    }
                    Ok(_) => None,
                    Err(error) => Some(Err(storage(error))),
                }
            })
            .collect()
    }

    pub fn policy_snapshot(
        &self,
        wallet_id: &Token,
    ) -> Result<SignedPolicySnapshot, AuthorityError> {
        self.current_policy(wallet_id).map(|(snapshot, _)| snapshot)
    }

    pub fn validate_policy_update(
        &self,
        request: &PolicyUpdateRequest,
    ) -> Result<PolicyAuthorityDiff, AuthorityError> {
        let (baseline, current) = self.current_policy(&request.wallet_id)?;
        if baseline.version != request.baseline_version
            || baseline.policy_digest != request.baseline_digest
        {
            return Err(denied(
                "POLICY_BASELINE_STALE",
                "policy update baseline differs from Broker's verified snapshot",
            ));
        }
        let proposed_bytes = request.proposed_canonical_policy.decode();
        if Digest32::from_bytes(Sha256::digest(&proposed_bytes).into())
            != request.proposed_policy_digest
        {
            return Err(denied(
                "POLICY_INVALID",
                "proposed policy digest does not match its canonical bytes",
            ));
        }
        let proposed: CanonicalWalletPolicy = serde_json::from_slice(&proposed_bytes)
            .map_err(|error| denied("POLICY_INVALID", error.to_string()))?;
        if serde_jcs::to_vec(&proposed).map_err(storage)? != proposed_bytes
            || proposed.wallet_id != request.wallet_id
            || proposed.maximum_approval_lifetime_ms == 0
        {
            return Err(denied(
                "POLICY_INVALID",
                "proposed policy is noncanonical, names another wallet, or has invalid limits",
            ));
        }
        for required in &proposed.required_verifiers {
            if !self.assurance.verifiers.contains_key(&(
                required.verifier_id.as_str().to_owned(),
                required.verifier_digest.as_str().to_owned(),
            )) {
                return Err(denied(
                    "POLICY_VERIFIER_UNAVAILABLE",
                    "proposed policy requires a verifier absent from this build",
                ));
            }
        }
        ensure_policy_signing_enabled(&proposed)?;
        let authority_diff = canonical_policy_authority_diff(&current, &proposed);
        if authority_diff.digest().map_err(storage)? != request.authority_diff_digest {
            return Err(denied(
                "POLICY_INVALID",
                "authority diff digest does not match Broker-derived policy changes",
            ));
        }
        Ok(authority_diff)
    }

    pub fn wallet_ids(&self) -> Result<Vec<Token>, AuthorityError> {
        let connection = self.lock()?;
        let mut statement =
            connection.prepare("SELECT wallet_id FROM policies ORDER BY wallet_id")?;
        statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .map(|wallet_id| Token::new(wallet_id).map_err(|error| storage(error.to_string())))
            .collect()
    }

    pub fn revoke_local_approval(&self, approval_id: &Digest32) -> Result<(), AuthorityError> {
        let _barrier = self.lock_authorization_barrier()?;
        self.stop_approval(approval_id)
    }

    pub fn wallet_epoch(&self, wallet_id: &Token) -> Result<u64, AuthorityError> {
        self.local_epoch(wallet_id)
    }

    /// Recompute identity from actual request bytes before returning a stored
    /// result. This supplies no authority to produce a new signature.
    pub fn request_operation_digest(
        &self,
        request: &MachineSignRequest,
    ) -> Result<Digest32, AuthorityError> {
        request
            .payloads
            .validate()
            .map_err(|e| denied("OPERATION_IDENTITY_INVALID", e.to_string()))?;
        let terms = self
            .approval_terms(&request.approval_id)?
            .ok_or_else(|| denied("APPROVAL_NOT_FOUND", "approval is missing"))?;
        let provenance_matches = match (
            &terms.subject,
            &request.provenance,
            request.petal_use_claim.as_ref(),
        ) {
            (
                ApprovalSubject::Petal { package_hash, .. },
                ProvenanceSubject::Petal {
                    package_hash: actual,
                    route,
                },
                Some(claim),
            ) => package_hash == actual && actual == &claim.package_hash && route == &claim.route,
            (_, actual, None) => subject_for(&terms.subject) == *actual,
            _ => false,
        };
        if !provenance_matches {
            return Err(denied(
                "PROVENANCE_MISMATCH",
                "replayed request changed its producing authority",
            ));
        }
        let payloads = payload_bytes(&request.payloads);
        let claim_digest = request
            .petal_use_claim
            .as_ref()
            .map(jcs_digest)
            .transpose()?
            .or(request
                .system_use_claim
                .as_ref()
                .map(jcs_digest)
                .transpose()?)
            .or(
                if request.petal_use_claim.is_none() && request.system_use_claim.is_none() {
                    request
                        .session_use
                        .as_ref()
                        .map(bloom_broker_api::session_native_claim_digests)
                        .transpose()
                        .map_err(|e| denied("OPERATION_IDENTITY_INVALID", e.to_string()))?
                        .map(|pair| pair.0)
                } else {
                    None
                },
            );
        let assurance_digest = request
            .petal_use_claim
            .as_ref()
            .map(|c| jcs_digest(&c.claim_assurance))
            .transpose()?
            .or(request
                .system_use_claim
                .as_ref()
                .map(|c| jcs_digest(&c.claim_assurance))
                .transpose()?)
            .or(
                if request.petal_use_claim.is_none() && request.system_use_claim.is_none() {
                    request
                        .session_use
                        .as_ref()
                        .map(bloom_broker_api::session_native_claim_digests)
                        .transpose()
                        .map_err(|e| denied("OPERATION_IDENTITY_INVALID", e.to_string()))?
                        .map(|pair| pair.1)
                } else {
                    None
                },
            );
        MachineSignOperationIdentity {
            operation_id: request.operation_id.clone(),
            approval_id: request.approval_id.clone(),
            key_ref: request.key_ref.clone(),
            crypto_suite: request.crypto_suite,
            ordered_payload_digests: payloads
                .iter()
                .map(|p| Digest32::from_bytes(Sha256::digest(p).into()))
                .collect(),
            ordered_hashes: payloads
                .iter()
                .map(|p| suite_hash(request.crypto_suite, p))
                .collect(),
            petal_use_claim_digest: claim_digest,
            claim_assurance_digest: assurance_digest,

            policy_version: terms.policy_version,
            policy_digest: terms.policy_digest,
        }
        .digest()
    }

    pub fn authorize(
        &self,
        input: &AuthorizationInput,
    ) -> Result<AuthorizationDecision, AuthorityError> {
        self.authorize_for_clock_profile(input, true)
    }

    fn verified_request_provenance(
        &self,
        terms: &SealedApprovalTerms,
        request: &MachineSignRequest,
    ) -> Result<ProvenanceRecord, AuthorityError> {
        let current_provenance = self.catalog_provenance(&request.provenance)?;
        let multi_route = matches!(
            &terms.selector,
            ApprovalSelector::Petal { route_grants, .. } if !route_grants.is_empty()
        );
        let expected_provenance_digest = if multi_route {
            let ProvenanceSubject::Petal { route, .. } = &request.provenance else {
                return Err(denied(
                    "PROVENANCE_MISMATCH",
                    "multi-route approval requires Petal provenance",
                ));
            };
            let ApprovalSelector::Petal { route_grants, .. } = &terms.selector else {
                unreachable!("multi_route requires a Petal selector")
            };
            route_grants
                .iter()
                .find(|grant| &grant.route == route)
                .map(|grant| grant.provenance_digest.clone())
                .ok_or_else(|| denied("PROVENANCE_MISMATCH", "executing route is not granted"))?
        } else {
            terms.provenance_digest.clone()
        };
        verify_provenance(
            &current_provenance,
            &self.installer_key_id,
            &self.installer_key,
            &expected_provenance_digest,
        )?;
        if !multi_route && current_provenance != self.frozen_provenance_for(terms)? {
            return Err(denied(
                "PROVENANCE_MISMATCH",
                "current installer catalog record differs from the approval-frozen record",
            ));
        }
        let subject_matches = if multi_route {
            matches!(
                (&terms.subject, &current_provenance.subject),
                (
                    ApprovalSubject::Petal { package_hash, .. },
                    ProvenanceSubject::Petal { package_hash: current_hash, .. }
                ) if package_hash == current_hash
            )
        } else {
            provenance_subject_matches(&terms.subject, &current_provenance.subject)
        };
        if current_provenance.subject != request.provenance || !subject_matches {
            return Err(denied(
                "PROVENANCE_MISMATCH",
                "current provenance differs from the frozen approval record",
            ));
        }
        Ok(current_provenance)
    }

    /// Validate generic automatic coverage without reserving anything. Exact
    /// selectors never use this path. Admission repeats provenance, claims
    /// and declared-effects validation under the authorization barrier. The
    /// no-budget refusal here is eligibility at the authenticated RPC boundary;
    /// existing individually reviewed standard scopes are dispatched separately.
    pub(crate) fn validate_automatic_petal_request(
        &self,
        input: &AuthorizationInput,
    ) -> Result<(), AuthorityError> {
        let request = &input.request;
        let terms = self
            .approval_terms(&request.approval_id)?
            .ok_or_else(|| denied("APPROVAL_NOT_FOUND", "approval does not exist"))?;
        let ApprovalSelector::Petal {
            package_hash,
            route,
            allowed_operation_classes,
            route_grants,
            required_claim_assurance,
        } = &terms.selector
        else {
            return Ok(());
        };
        if request.key_ref != terms.key_ref {
            return Err(denied(
                "KEYREF_MISMATCH",
                "automatic request changed its approved key",
            ));
        }
        if self.request_operation_digest(request)? != request.operation_digest {
            return Err(denied(
                "OPERATION_ID_CONFLICT",
                "automatic request changed its identity",
            ));
        }
        if self
            .journal
            .operation(&request.operation_id)?
            .is_some_and(|stored| stored.operation_digest != request.operation_digest)
        {
            return Err(denied(
                "OPERATION_ID_CONFLICT",
                "automatic request reuses an operation with changed immutable identity",
            ));
        }
        let provenance = self.verified_request_provenance(&terms, request)?;
        let claim = request.petal_use_claim.as_ref().ok_or_else(|| {
            denied(
                "PETAL_CLAIM_MISMATCH",
                "automatic Petal request requires its claim",
            )
        })?;
        let (route, classes) = if route_grants.is_empty() {
            (route, allowed_operation_classes)
        } else {
            let grant = route_grants
                .iter()
                .find(|grant| grant.route == claim.route)
                .ok_or_else(|| denied("PROVENANCE_MISMATCH", "executing route is not granted"))?;
            (&grant.route, &grant.allowed_operation_classes)
        };
        let (snapshot, policy) = self.current_policy(&terms.wallet_id)?;
        ensure_policy_signing_enabled(&policy)?;
        if snapshot.version != terms.policy_version || snapshot.policy_digest != terms.policy_digest
        {
            return Err(denied(
                "POLICY_SNAPSHOT_MISMATCH",
                "automatic request uses a stale policy",
            ));
        }
        if !policy.allowed_petal_packages.contains(package_hash) {
            return Err(denied(
                "PROVENANCE_MISMATCH",
                "wallet policy does not permit this package",
            ));
        }
        let payloads = payload_bytes(&request.payloads);
        let hashes: Vec<_> = payloads
            .iter()
            .map(|payload| suite_hash(request.crypto_suite, payload))
            .collect();
        self.validate_petal_claim(
            &terms,
            &policy,
            input,
            claim,
            package_hash,
            route,
            classes,
            *required_claim_assurance,
            &payloads,
            &hashes,
        )?;
        if terms.session_budget.is_none() {
            return Err(denied(
                "EFFECTS_UNSUPPORTED",
                "automatic Petal actions require a declared-effects persona grant",
            ));
        }
        self.validate_declared_session_effects(&terms, &provenance, claim, payloads.len())?;
        Ok(())
    }

    pub fn authorize_for_clock_profile(
        &self,
        input: &AuthorizationInput,
        durable_clock_guard: bool,
    ) -> Result<AuthorizationDecision, AuthorityError> {
        let _barrier = self.lock_authorization_barrier()?;
        let terms = self
            .approval_terms(&input.request.approval_id)?
            .ok_or_else(|| denied("APPROVAL_NOT_FOUND", "approval does not exist"))?;
        if self.is_tombstoned(&input.request.approval_id)? {
            return Err(denied(
                "APPROVAL_REVOKED",
                "tombstoned approval cannot authorize signing",
            ));
        }
        if self.journal.approval_state(&input.request.approval_id)?
            != Some(ApprovalLifecycleState::Active)
        {
            return Err(denied("APPROVAL_INACTIVE", "approval is not active"));
        }
        if input.reserved_at_ms < terms.not_before_ms.get()
            || input.reserved_at_ms > terms.expires_at_ms.get()
        {
            return Err(denied(
                "APPROVAL_OUTSIDE_VALIDITY",
                "approval is not valid at reservation time",
            ));
        }
        if input.request.key_ref != terms.key_ref {
            return Err(denied(
                "KEYREF_MISMATCH",
                "request changed the approved KeyRef",
            ));
        }
        self.validate_scoped_key_terms(&terms)?;
        if !terms
            .allowed_crypto_suites
            .contains(&input.request.crypto_suite)
        {
            return Err(denied(
                "SUITE_NOT_ALLOWED",
                "request suite is outside the immutable allowed set",
            ));
        }
        let (snapshot, policy) = self.current_policy(&terms.wallet_id)?;
        ensure_policy_signing_enabled(&policy)?;
        if snapshot.version != terms.policy_version || snapshot.policy_digest != terms.policy_digest
        {
            return Err(denied(
                "POLICY_SNAPSHOT_MISMATCH",
                "frozen approval policy no longer matches current verified policy",
            ));
        }
        let (local_epoch, reconciled) = self.epoch_state(&terms.wallet_id)?;
        if !reconciled || local_epoch != terms.wallet_revocation_epoch.get() {
            return Err(denied(
                "APPROVAL_REVOKED",
                "approval predates the current wallet revocation epoch",
            ));
        }
        let payloads = payload_bytes(&input.request.payloads);
        let payload_digests: Vec<_> = payloads
            .iter()
            .map(|payload| Digest32::from_bytes(Sha256::digest(payload).into()))
            .collect();
        let ordered_hashes: Vec<_> = payloads
            .iter()
            .map(|payload| suite_hash(input.request.crypto_suite, payload))
            .collect();
        let current_provenance = self.verified_request_provenance(&terms, &input.request)?;
        if input.request.session_use.is_some()
            && !matches!(terms.selector, ApprovalSelector::NativeSession { .. })
        {
            return Err(denied(
                "SELECTOR_MISMATCH",
                "non-session approval cannot accept typed session claims",
            ));
        }
        let zero_spend_class = if let Some(claim) = &input.request.petal_use_claim {
            self.validate_declared_session_effects(
                &terms,
                &current_provenance,
                claim,
                payloads.len(),
            )?
        } else {
            None
        };
        let (values, assurance, fee_asset) = match (
            &terms.selector,
            &input.request.petal_use_claim,
            &input.request.system_use_claim,
        ) {
            (ApprovalSelector::NativeSession { scope }, None, system_claim) => {
                let use_ = input.request.session_use.as_ref().ok_or_else(|| {
                    denied(
                        "SELECTOR_MISMATCH",
                        "typed session requires semantic transfer projection",
                    )
                })?;
                scope
                    .validate_use(use_)
                    .map_err(|e| denied("SELECTOR_MISMATCH", e.to_string()))?;
                if payloads.len() != 1 || ordered_hashes.len() != 1 {
                    return Err(denied(
                        "SELECTOR_MISMATCH",
                        "typed session authorizes one transfer per operation",
                    ));
                }
                match &use_.chain {
                    bloom_broker_api::SystemSessionChain::Evm { .. } => {
                        if system_claim.is_some() {
                            return Err(denied(
                                "SELECTOR_MISMATCH",
                                "EVM sessions cannot carry a Solana claim",
                            ));
                        }
                        crate::system_session::verify_evm(
                            &payloads[0],
                            input.request.crypto_suite,
                            use_,
                        )
                        .map_err(|e| denied("SYSTEM_CLAIM_MISMATCH", e.to_string()))?;
                    }
                    bloom_broker_api::SystemSessionChain::Solana {
                        chain,
                        genesis_hash,
                    } => {
                        let claim = system_claim.as_ref().ok_or_else(|| {
                            denied(
                                "ASSURANCE_EVIDENCE_REQUIRED",
                                "Solana session requires compiled-verifier evidence",
                            )
                        })?;
                        if use_.action != bloom_broker_api::SystemSessionAction::NativeTransfer
                            || claim.chain_context.genesis_hash != *genesis_hash
                        {
                            return Err(denied(
                                "SYSTEM_CLAIM_MISMATCH",
                                "Solana session cluster or action mismatch",
                            ));
                        }
                        let classes: Vec<_> = current_provenance
                            .operation_classes
                            .iter()
                            .map(|c| c.operation_class.clone())
                            .collect();
                        self.validate_system_claim(
                            &terms,
                            &policy,
                            input,
                            claim,
                            &scope.component_id,
                            &claim.action_class,
                            &classes,
                            &payloads,
                            &ordered_hashes,
                            &payload_digests,
                        )?;
                        let declared = claim.declared_debits.iter().find(|d| {
                            (d.asset.chain == *chain
                                || (chain.as_str() == "solana-mainnet"
                                    && d.asset.chain.as_str() == "solana"))
                                && d.asset.asset == "native"
                        });
                        if claim.declared_debits.len() != 1
                            || declared.is_none_or(|d| d.amount != use_.amount)
                            || claim.declared_destinations.len() != 1
                            || claim.declared_destinations[0].destination != use_.recipient
                            || !matches!(&claim.declared_fee,DeclaredFee::Fee{chain:fee_chain,asset,amount} if (fee_chain==chain || (chain.as_str()=="solana-mainnet" && fee_chain.as_str()=="solana")) && asset=="native" && amount==&use_.maximum_fee)
                        {
                            return Err(denied(
                                "SYSTEM_CLAIM_MISMATCH",
                                "Solana session projection changed reviewed economics",
                            ));
                        }
                    }
                }
                let any_recipient = scope.any_erc20_recipient
                    && policy.allowed_destinations.iter().any(|d| {
                        &d.chain == use_.chain.chain()
                            && d.destination == bloom_broker_api::ERC20_ANY_RECIPIENT
                    });
                if !any_recipient
                    && !policy.allowed_destinations.iter().any(|d| {
                        (&d.chain == use_.chain.chain()
                            || (use_.chain.chain().as_str() == "solana-mainnet"
                                && d.chain.as_str() == "solana"))
                            && match use_.chain {
                                bloom_broker_api::SystemSessionChain::Evm { .. } => {
                                    d.destination.eq_ignore_ascii_case(&use_.recipient)
                                }
                                bloom_broker_api::SystemSessionChain::Solana { .. } => {
                                    d.destination == use_.recipient
                                }
                            }
                    })
                {
                    return Err(denied(
                        "DESTINATION_NOT_ALLOWED",
                        "session destination is outside current wallet policy",
                    ));
                }
                let accounting = use_
                    .accounting(terms.session_budget.as_ref())
                    .map_err(|e| denied("VALUE_ASSET_NOT_ALLOWED", e.to_string()))?;
                let allowed: BTreeSet<_> = terms
                    .limits
                    .value_limits
                    .iter()
                    .map(|l| asset_id(l.asset.chain.as_str(), &l.asset.asset))
                    .chain(
                        terms
                            .session_budget
                            .iter()
                            .filter_map(|b| b.token_policy.as_ref())
                            .flat_map(|p| p.assets.iter())
                            .map(|a| asset_id(a.asset.chain.as_str(), &a.asset.asset)),
                    )
                    .collect();
                let mut values = BTreeMap::new();
                for v in accounting.values {
                    let id = asset_id(v.asset.chain.as_str(), &v.asset.asset);
                    if !allowed.contains(&id) {
                        return Err(denied(
                            "VALUE_ASSET_NOT_ALLOWED",
                            "native session asset is absent from approval limits",
                        ));
                    }
                    values.insert(id, v.amount);
                }
                (
                    values,
                    system_claim.as_ref().map(|c| c.claim_assurance.clone()),
                    Some(asset_id(use_.chain.chain().as_str(), "native")),
                )
            }
            (
                ApprovalSelector::Exact {
                    ordered_payload_digests,
                    ordered_hashes: approved_hashes,
                },
                petal_claim,
                system_claim,
            ) => {
                if ordered_payload_digests != &payload_digests || approved_hashes != &ordered_hashes
                {
                    return Err(denied(
                        "SELECTOR_MISMATCH",
                        "payload bytes, digest, hash, order, count, or algorithm changed",
                    ));
                }
                match (petal_claim, system_claim) {
                    (None, None) => (BTreeMap::new(), None, None),
                    (Some(claim), None) => {
                        let ApprovalSubject::Petal {
                            package_hash,
                            route,
                            ..
                        } = &terms.subject
                        else {
                            return Err(denied(
                                "SELECTOR_MISMATCH",
                                "only an exact Petal approval may carry a Petal claim",
                            ));
                        };
                        if !policy.allowed_petal_packages.contains(package_hash) {
                            return Err(denied(
                                "PROVENANCE_MISMATCH",
                                "wallet policy does not permit this Petal package",
                            ));
                        }
                        let declared_classes: Vec<_> = current_provenance
                            .operation_classes
                            .iter()
                            .map(|entry| entry.operation_class.clone())
                            .collect();
                        self.validate_petal_claim(
                            &terms,
                            &policy,
                            input,
                            claim,
                            package_hash,
                            route,
                            &declared_classes,
                            ClaimAssuranceLevel::MachineAsserted,
                            &payloads,
                            &ordered_hashes,
                        )?;
                        (
                            account_claim_values(&terms, claim, &current_provenance)?,
                            Some(claim.claim_assurance.clone()),
                            declared_fee_asset(claim),
                        )
                    }
                    (None, Some(claim)) => {
                        let ApprovalSubject::System {
                            component_id,
                            operation_class,
                        } = &terms.subject
                        else {
                            return Err(denied(
                                "SELECTOR_MISMATCH",
                                "only an exact System approval may carry a system claim",
                            ));
                        };
                        let declared_classes: Vec<_> = current_provenance
                            .operation_classes
                            .iter()
                            .map(|entry| entry.operation_class.clone())
                            .collect();
                        self.validate_system_claim(
                            &terms,
                            &policy,
                            input,
                            claim,
                            component_id,
                            operation_class,
                            &declared_classes,
                            &payloads,
                            &ordered_hashes,
                            &payload_digests,
                        )?;
                        (
                            account_system_claim_values(&terms, claim, &current_provenance)?,
                            Some(claim.claim_assurance.clone()),
                            declared_system_fee_asset(claim),
                        )
                    }
                    (Some(_), Some(_)) => {
                        return Err(denied(
                            "SELECTOR_MISMATCH",
                            "one signing request cannot carry both Petal and system claims",
                        ));
                    }
                }
            }
            (
                ApprovalSelector::Petal {
                    package_hash,
                    route,
                    allowed_operation_classes,
                    route_grants,
                    required_claim_assurance,
                },
                Some(claim),
                None,
            ) => {
                let (approved_route, approved_classes) = if route_grants.is_empty() {
                    (route.as_str(), allowed_operation_classes.as_slice())
                } else {
                    let grant = route_grants
                        .iter()
                        .find(|grant| grant.route == claim.route)
                        .ok_or_else(|| {
                            denied("PETAL_CLAIM_MISMATCH", "claim route is not granted")
                        })?;
                    (
                        grant.route.as_str(),
                        grant.allowed_operation_classes.as_slice(),
                    )
                };
                self.validate_petal_claim(
                    &terms,
                    &policy,
                    input,
                    claim,
                    package_hash,
                    approved_route,
                    approved_classes,
                    *required_claim_assurance,
                    &payloads,
                    &ordered_hashes,
                )?;
                (
                    account_claim_values(&terms, claim, &current_provenance)?,
                    Some(claim.claim_assurance.clone()),
                    declared_fee_asset(claim),
                )
            }
            _ => {
                return Err(denied(
                    "SELECTOR_MISMATCH",
                    "Petal selectors require a Petal claim",
                ));
            }
        };
        let claim_digest = input
            .request
            .petal_use_claim
            .as_ref()
            .map(jcs_digest)
            .transpose()?
            .or(input
                .request
                .system_use_claim
                .as_ref()
                .map(jcs_digest)
                .transpose()?);
        let assurance_digest = match (
            input.request.petal_use_claim.as_ref(),
            input.request.system_use_claim.as_ref(),
        ) {
            (Some(claim), None) => Some(jcs_digest(&claim.claim_assurance)?),
            (None, Some(claim)) => Some(jcs_digest(&claim.claim_assurance)?),
            (None, None) => None,
            (Some(_), Some(_)) => {
                return Err(denied(
                    "SELECTOR_MISMATCH",
                    "one signing request cannot carry both Petal and system claims",
                ));
            }
        };
        let native_digests = if input.request.petal_use_claim.is_none()
            && input.request.system_use_claim.is_none()
        {
            input
                .request
                .session_use
                .as_ref()
                .map(bloom_broker_api::session_native_claim_digests)
                .transpose()
                .map_err(|e| denied("OPERATION_IDENTITY_INVALID", e.to_string()))?
        } else {
            None
        };
        let claim_digest = claim_digest.or_else(|| native_digests.as_ref().map(|p| p.0.clone()));
        let assurance_digest = assurance_digest.or_else(|| native_digests.map(|p| p.1));
        let approved_claim_digest = self
            .journal
            .approval_record(&input.request.approval_id)?
            .ok_or_else(|| denied("APPROVAL_NOT_FOUND", "approval metadata is missing"))?
            .approved_claim_digest;
        if matches!(terms.selector, ApprovalSelector::Exact { .. })
            && approved_claim_digest.as_deref() != claim_digest.as_ref().map(Digest32::as_str)
        {
            return Err(denied(
                "SYSTEM_CLAIM_MISMATCH",
                "signing claim differs from the claim committed by the reviewed approval manifest",
            ));
        }
        let session_accounting = if let Some(use_) = &input.request.session_use {
            Some(
                use_.accounting(terms.session_budget.as_ref())
                    .map_err(|e| denied("SYSTEM_CLAIM_MISMATCH", e.to_string()))?,
            )
        } else if terms.session_budget.is_some() {
            Some(
                bloom_broker_api::SessionAccounting::from_petal_claim(
                    input.request.petal_use_claim.as_ref().ok_or_else(|| {
                        denied(
                            "SELECTOR_MISMATCH",
                            "shared budget requires an accounted typed/Petal use",
                        )
                    })?,
                    terms.session_budget.as_ref(),
                )
                .map_err(|e| denied("VALUE_ASSET_NOT_ALLOWED", e.to_string()))?,
            )
        } else {
            None
        };
        let operation_digest = MachineSignOperationIdentity {
            operation_id: input.request.operation_id.clone(),
            approval_id: input.request.approval_id.clone(),
            key_ref: input.request.key_ref.clone(),
            crypto_suite: input.request.crypto_suite,
            ordered_payload_digests: payload_digests.clone(),
            ordered_hashes: ordered_hashes.clone(),
            petal_use_claim_digest: claim_digest,
            claim_assurance_digest: assurance_digest,

            policy_version: terms.policy_version.clone(),
            policy_digest: terms.policy_digest.clone(),
        }
        .digest()
        .map_err(|error| denied("OPERATION_IDENTITY_INVALID", error.to_string()))?;
        if input.request.operation_digest != operation_digest {
            return Err(denied(
                "OPERATION_ID_CONFLICT",
                "operation digest does not match the authorized payload and claim identity",
            ));
        }
        let reservation = self.journal.reserve_for_clock_profile(
            &ReservationRequest {
                approval_id: input.request.approval_id.clone(),
                operation_id: input.request.operation_id.clone(),
                operation_digest,
                signature_count: ordered_hashes.len() as u64,
                reserved_at_ms: input.reserved_at_ms,
                observed_utc_ms: input.observed_utc_ms,
                monotonic_anchor_ns: input.monotonic_anchor_ns,
                clock_boot_epoch: input.clock_boot_epoch.clone(),
                values: values.clone(),
                zero_spend_class: zero_spend_class.clone(),
            },
            &budget_limits(&terms),
            durable_clock_guard,
        );
        if let Err(JournalError::Protocol(error)) = &reservation
            && error.code == ProtocolErrorCode::LimitExceededValue
            && fee_asset
                .as_ref()
                .is_some_and(|asset| error.message.contains(asset))
        {
            return Err(denied(
                "FEE_LIMIT_EXCEEDED",
                format!("declared network fee exhausted its native-asset budget: {error}"),
            ));
        }
        reservation?;
        let reservation_id = Digest32::from_bytes(
            Sha256::digest(
                [
                    b"bloom-broker-reservation/v1".as_slice(),
                    input.request.approval_id.as_str().as_bytes(),
                    input.request.operation_id.as_str().as_bytes(),
                    input.request.operation_digest.as_str().as_bytes(),
                ]
                .concat(),
            )
            .into(),
        );
        Ok(AuthorizationDecision {
            approval_id: input.request.approval_id.clone(),
            ordered_payload_digests: payload_digests,
            ordered_hashes,
            reserved_values: values,
            effective_assurance: assurance,
            reservation_ids: vec![reservation_id],
            session_accounting,
        })
    }

    fn validate_declared_session_effects(
        &self,
        terms: &SealedApprovalTerms,
        provenance: &ProvenanceRecord,
        claim: &PetalUseClaim,
        payload_count: usize,
    ) -> Result<Option<Token>, AuthorityError> {
        let Some(budget) = &terms.session_budget else {
            return Ok(None);
        };
        let policy = budget.token_policy.as_ref().ok_or_else(|| {
            denied(
                "EFFECTS_UNSUPPORTED",
                "automatic coverage requires a token policy",
            )
        })?;
        policy
            .validate_member(terms)
            .map_err(JournalError::Protocol)?;
        let entry = provenance
            .operation_classes
            .iter()
            .find(|entry| entry.operation_class == claim.operation_class)
            .ok_or_else(|| denied("PROVENANCE_MISMATCH", "operation class is not certified"))?;
        if entry.economic_effects_schema != Some(1) {
            return Err(denied(
                "EFFECTS_UNSUPPORTED",
                "route does not enable declared effects",
            ));
        }
        let effects = claim
            .economic_effects
            .as_ref()
            .ok_or_else(|| denied("EFFECTS_UNSUPPORTED", "action does not declare its spend"))?;
        if effects.schema_version != 1
            || effects.permission_effect != bloom_broker_api::SessionPermissionEffect::None
            || effects.payload_contexts.len() != payload_count
        {
            return Err(denied(
                "PETAL_CLAIM_MISMATCH",
                "invalid effects schema, permission or payload contexts",
            ));
        }
        let zero = effects.spend == bloom_broker_api::DeclaredSpendKind::None;
        if zero && (!claim.declared_debits.is_empty() || claim.declared_fee != DeclaredFee::None) {
            return Err(denied(
                "PETAL_CLAIM_MISMATCH",
                "zero spend cannot declare a debit or fee",
            ));
        }
        if !zero
            && (claim.declared_debits.is_empty()
                || claim
                    .declared_debits
                    .iter()
                    .any(|debit| debit.amount.as_str() == "0"))
        {
            return Err(denied(
                "PETAL_CLAIM_MISMATCH",
                "bounded spend requires positive debits",
            ));
        }
        for (index, context) in effects.payload_contexts.iter().enumerate() {
            if context.payload_index as usize != index
                || context.spending_accounts != [terms.key_ref.clone()]
            {
                return Err(denied(
                    "PETAL_CLAIM_MISMATCH",
                    "effects payload/account binding differs from grant",
                ));
            }
            if !zero
                && !policy
                    .assets
                    .iter()
                    .any(|asset| asset.asset.chain == context.network)
            {
                return Err(denied(
                    "EFFECTS_UNSUPPORTED",
                    "declared network is outside the grant",
                ));
            }
        }
        for debit in &claim.declared_debits {
            if !effects
                .payload_contexts
                .iter()
                .any(|context| context.network == debit.asset.chain)
            {
                return Err(denied(
                    "PETAL_CLAIM_MISMATCH",
                    "debit has no payload network context",
                ));
            }
            if !policy.assets.iter().any(|asset| asset.asset == debit.asset) {
                return Err(denied(
                    "EFFECTS_UNSUPPORTED",
                    "declared asset is outside the grant",
                ));
            }
        }
        if let DeclaredFee::Fee { chain, .. } = &claim.declared_fee
            && !effects
                .payload_contexts
                .iter()
                .any(|context| context.network == *chain)
        {
            return Err(denied(
                "PETAL_CLAIM_MISMATCH",
                "fee has no payload network context",
            ));
        }
        let persona = budget.petal_policy.as_ref().ok_or_else(|| {
            denied(
                "EFFECTS_UNSUPPORTED",
                "automatic grant lacks its persona policy",
            )
        })?;
        persona.validate().map_err(JournalError::Protocol)?;
        if zero {
            if !entry.zero_spend
                || !persona.zero_spend_classes.contains(&claim.operation_class)
                || persona.zero_spend_rate_limit.is_none()
            {
                return Err(denied(
                    "EFFECTS_UNSUPPORTED",
                    "zero-spend class is outside owner-reviewed coverage",
                ));
            }
            Ok(Some(claim.operation_class.clone()))
        } else {
            Ok(None)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_petal_claim(
        &self,
        terms: &SealedApprovalTerms,
        policy: &CanonicalWalletPolicy,
        input: &AuthorizationInput,
        claim: &PetalUseClaim,
        package_hash: &Digest32,
        route: &str,
        allowed_operation_classes: &[Token],
        required_assurance: ClaimAssuranceLevel,
        payloads: &[Vec<u8>],
        ordered_hashes: &[Digest32],
    ) -> Result<(), AuthorityError> {
        if &claim.package_hash != package_hash
            || claim.route != route
            || !allowed_operation_classes.contains(&claim.operation_class)
            || claim.crypto_suite != input.request.crypto_suite
            || !terms.allowed_crypto_suites.contains(&claim.crypto_suite)
            || claim.payload_digest != petal_payload_batch_digest(payloads)
            || claim.ordered_hashes != ordered_hashes
        {
            return Err(denied(
                "PETAL_CLAIM_MISMATCH",
                "claim package, route, class, suite, payload, hashes, or nonce changed",
            ));
        }
        if assurance_rank(claim.claim_assurance.level()) < assurance_rank(required_assurance) {
            return Err(denied(
                "ASSURANCE_TOO_WEAK",
                "claim assurance is below the approved minimum",
            ));
        }
        if !policy.required_verifiers.is_empty()
            && !policy
                .required_verifiers
                .iter()
                .any(|required| assurance_matches(&claim.claim_assurance, required))
        {
            return Err(denied(
                "POLICY_ASSURANCE_REQUIRED",
                "claim does not use a verifier required by wallet policy",
            ));
        }
        let evidence = input
            .request
            .claim_assurance_evidence
            .as_ref()
            .map(Base64UrlBytes::decode);
        let capability = self.assurance.verify(claim, evidence.as_deref())?;
        if (required_assurance != ClaimAssuranceLevel::MachineAsserted
            || !policy.required_verifiers.is_empty())
            && capability
                .as_ref()
                .is_none_or(|capability| !establishes_authority_fields(capability))
        {
            return Err(denied(
                "ASSURANCE_CONTRACT_INCOMPLETE",
                "verifier contract does not establish every selector and accounting field",
            ));
        }
        if let Some(declared) = destination_outside_policy(policy, &claim.declared_destinations) {
            return Err(denied(
                "DESTINATION_NOT_ALLOWED",
                destination_policy_violation("claim", declared, &policy.allowed_destinations),
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_system_claim(
        &self,
        terms: &SealedApprovalTerms,
        policy: &CanonicalWalletPolicy,
        input: &AuthorizationInput,
        claim: &SystemUseClaim,
        component_id: &Token,
        action_class: &Token,
        allowed_operation_classes: &[Token],
        payloads: &[Vec<u8>],
        ordered_hashes: &[Digest32],
        payload_digests: &[Digest32],
    ) -> Result<(), AuthorityError> {
        if payloads.len() != 1
            || payload_digests.len() != 1
            || &claim.component_id != component_id
            || &claim.action_class != action_class
            || !allowed_operation_classes.contains(&claim.operation_class)
            || claim.crypto_suite != input.request.crypto_suite
            || !terms.allowed_crypto_suites.contains(&claim.crypto_suite)
            || claim.payload_digest != payload_digests[0]
            || claim.ordered_hashes != ordered_hashes
            || claim.chain_context.chain_family.as_str() != "solana"
            || claim.chain_context.genesis_hash.is_empty()
            || claim.chain_context.recent_blockhash.is_empty()
        {
            return Err(denied(
                "SYSTEM_CLAIM_MISMATCH",
                "system claim identity, class, payload, hashes, or chain context changed",
            ));
        }
        if assurance_rank(claim.claim_assurance.level())
            < assurance_rank(ClaimAssuranceLevel::ProofVerified)
        {
            return Err(denied(
                "ASSURANCE_TOO_WEAK",
                "native Solana system operations require proof-verified assurance",
            ));
        }
        if !policy.required_verifiers.is_empty()
            && !policy
                .required_verifiers
                .iter()
                .any(|required| assurance_matches(&claim.claim_assurance, required))
        {
            return Err(denied(
                "POLICY_ASSURANCE_REQUIRED",
                "system claim does not use a verifier required by wallet policy",
            ));
        }
        let evidence = input
            .request
            .claim_assurance_evidence
            .as_ref()
            .map(Base64UrlBytes::decode);
        let capability = self
            .assurance
            .verify_system(
                claim,
                evidence.as_deref(),
                input.expected_signer_public_key.as_ref(),
            )?
            .ok_or_else(|| {
                denied(
                    "ASSURANCE_CONTRACT_INCOMPLETE",
                    "native Solana system operation was not proof verified",
                )
            })?;
        if !establishes_system_authority_fields(&capability) {
            return Err(denied(
                "ASSURANCE_CONTRACT_INCOMPLETE",
                "system verifier does not establish every semantic transfer field",
            ));
        }
        if let Some(declared) = destination_outside_policy(policy, &claim.declared_destinations) {
            return Err(denied(
                "DESTINATION_NOT_ALLOWED",
                destination_policy_violation(
                    "system claim",
                    declared,
                    &policy.allowed_destinations,
                ),
            ));
        }
        Ok(())
    }

    pub fn consume_mutation_quota(
        &self,
        principal: &str,
        now_ms: u64,
        window_ms: u64,
        maximum: u64,
    ) -> Result<(), AuthorityError> {
        if window_ms == 0 || maximum == 0 {
            return Err(denied("QUOTA_INVALID", "quota bounds must be positive"));
        }
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let current: Option<(u64, u64)> = transaction
            .query_row(
                "SELECT window_started_ms, mutations FROM mutation_quota WHERE principal = ?1",
                [principal],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?
            .map(|(start, count)| -> Result<(u64, u64), AuthorityError> {
                Ok((
                    start.parse().map_err(storage)?,
                    count.parse().map_err(storage)?,
                ))
            })
            .transpose()?;
        let (start, next) = match current {
            Some((start, count)) if now_ms.saturating_sub(start) < window_ms => (
                start,
                count
                    .checked_add(1)
                    .ok_or_else(|| denied("MUTATION_QUOTA_EXCEEDED", "mutation quota overflow"))?,
            ),
            _ => (now_ms, 1),
        };
        if next > maximum {
            return Err(denied(
                "MUTATION_QUOTA_EXCEEDED",
                "mutation quota is exhausted; read methods remain available",
            ));
        }
        transaction.execute(
            "INSERT INTO mutation_quota(principal, window_started_ms, mutations)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(principal) DO UPDATE SET
                window_started_ms=excluded.window_started_ms,
                mutations=excluded.mutations",
            params![principal, start.to_string(), next.to_string()],
        )?;
        self.journal.append_external_audit(
            &transaction,
            "mutation_quota.consumed",
            &serde_json::json!({
                "principal": principal,
                "window_started_ms": start,
                "mutations": next
            }),
        )?;
        transaction.commit()?;
        drop(connection);
        self.journal.checkpoint_committed_head()?;
        Ok(())
    }

    pub fn reconcile_revocation(
        &self,
        state: &RevocationState,
        tombstones: &[ApprovalTombstone],
    ) -> Result<EpochReconciliation, AuthorityError> {
        let _barrier = self.lock_authorization_barrier()?;
        if state.key_id != self.revocation_key_id
            || state.issuer_service_id.as_str() != "bloom-signer"
        {
            return Err(denied(
                "REVOCATION_STATE_INVALID",
                "revocation state uses an untrusted key",
            ));
        }
        verify_zeroed_signature(
            state,
            |unsigned| &mut unsigned.signature,
            REVOCATION_STATE_DOMAIN,
            &self.revocation_key,
        )?;
        if let Some(wallet_tombstone) = &state.wallet_tombstone {
            if wallet_tombstone.wallet_id != state.wallet_id
                || wallet_tombstone.wallet_revocation_epoch != state.wallet_revocation_epoch
                || wallet_tombstone.key_id != self.revocation_key_id
                || wallet_tombstone.issuer_service_id.as_str() != "bloom-signer"
            {
                return Err(denied(
                    "REVOCATION_STATE_INVALID",
                    "wallet tombstone binding differs from revocation state",
                ));
            }
            verify_zeroed_signature(
                wallet_tombstone,
                |unsigned| &mut unsigned.signature,
                WALLET_TOMBSTONE_DOMAIN,
                &self.revocation_key,
            )?;
        }
        let mut sorted = tombstones.to_vec();
        sorted.sort_by(|left, right| left.approval_id.cmp(&right.approval_id));
        if sorted
            .windows(2)
            .any(|pair| pair[0].approval_id == pair[1].approval_id)
            || sorted.len() as u64 != state.approval_tombstone_count.get()
            || jcs_digest(&sorted)? != state.approval_tombstone_digest
        {
            return Err(denied(
                "REVOCATION_STATE_INVALID",
                "approval tombstone union does not match signed summary",
            ));
        }
        for tombstone in &sorted {
            if tombstone.wallet_id != state.wallet_id
                || tombstone.wallet_revocation_epoch.get() > state.wallet_revocation_epoch.get()
                || tombstone.key_id != self.revocation_key_id
                || tombstone.issuer_service_id.as_str() != "bloom-signer"
            {
                return Err(denied(
                    "REVOCATION_STATE_INVALID",
                    "approval tombstone binding differs from revocation state",
                ));
            }
            verify_zeroed_signature(
                tombstone,
                |unsigned| &mut unsigned.signature,
                APPROVAL_TOMBSTONE_DOMAIN,
                &self.revocation_key,
            )?;
        }
        self.store_signer_tombstones(&state.wallet_id, &sorted)?;
        for tombstone in &sorted {
            self.stop_approval(&tombstone.approval_id)?;
        }
        let local = self.local_epoch(&state.wallet_id)?;
        let signer = state.wallet_revocation_epoch.get();
        if signer < local {
            self.store_epoch_reconciliation(&state.wallet_id, local, false, "push_local")?;
            return Ok(EpochReconciliation::PushLocalEpoch);
        }
        if signer == local {
            self.store_epoch_reconciliation(&state.wallet_id, local, true, "converged")?;
            return Ok(EpochReconciliation::Converged);
        }
        self.store_epoch_reconciliation(&state.wallet_id, signer, true, "adopt_signer")?;
        self.revoke_older_approvals(&state.wallet_id, signer)?;
        Ok(EpochReconciliation::AdoptedSignerEpoch)
    }

    fn store_epoch_reconciliation(
        &self,
        wallet_id: &Token,
        epoch: u64,
        reconciled: bool,
        outcome: &str,
    ) -> Result<(), AuthorityError> {
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        transaction.execute(
            "INSERT INTO wallet_epochs(wallet_id, epoch, reconciled) VALUES (?1, ?2, ?3)
             ON CONFLICT(wallet_id) DO UPDATE SET
                epoch=excluded.epoch, reconciled=excluded.reconciled",
            params![
                wallet_id.as_str(),
                epoch.to_string(),
                if reconciled { 1_i64 } else { 0_i64 }
            ],
        )?;
        self.journal.append_external_audit(
            &transaction,
            "revocation.epoch_reconciled",
            &serde_json::json!({
                "wallet_id": wallet_id,
                "epoch": epoch,
                "reconciled": reconciled,
                "outcome": outcome
            }),
        )?;
        transaction.commit()?;
        drop(connection);
        self.journal.checkpoint_committed_head()?;
        Ok(())
    }

    fn store_signer_tombstones(
        &self,
        wallet_id: &Token,
        tombstones: &[ApprovalTombstone],
    ) -> Result<(), AuthorityError> {
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let mut statement = transaction.prepare(
            "SELECT approval_id, tombstone_jcs FROM signer_approval_tombstones
             WHERE wallet_id = ?1",
        )?;
        let rows = statement.query_map([wallet_id.as_str()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let incoming: BTreeMap<_, _> = tombstones
            .iter()
            .map(|tombstone| {
                Ok((
                    tombstone.approval_id.as_str().to_owned(),
                    serde_jcs::to_string(tombstone).map_err(storage)?,
                ))
            })
            .collect::<Result<_, AuthorityError>>()?;
        for row in rows {
            let (approval_id, canonical) = row?;
            if incoming.get(&approval_id) != Some(&canonical) {
                return Err(denied(
                    "REVOCATION_STATE_INVALID",
                    "signed tombstone union attempted to delete durable history",
                ));
            }
        }
        drop(statement);
        for tombstone in tombstones {
            let canonical = incoming
                .get(tombstone.approval_id.as_str())
                .expect("incoming map was built from tombstones");
            let existing: Option<String> = transaction
                .query_row(
                    "SELECT tombstone_jcs FROM signer_approval_tombstones
                     WHERE approval_id = ?1",
                    [tombstone.approval_id.as_str()],
                    |row| row.get(0),
                )
                .optional()?;
            if existing.as_ref().is_some_and(|value| value != canonical) {
                return Err(denied(
                    "REVOCATION_STATE_INVALID",
                    "approval tombstone conflicts with durable Broker union",
                ));
            }
            transaction.execute(
                "INSERT OR IGNORE INTO signer_approval_tombstones(
                    approval_id, wallet_id, tombstone_jcs
                 ) VALUES (?1, ?2, ?3)",
                params![
                    tombstone.approval_id.as_str(),
                    wallet_id.as_str(),
                    canonical
                ],
            )?;
        }
        self.journal.append_external_audit(
            &transaction,
            "revocation.tombstones_reconciled",
            &serde_json::json!({
                "wallet_id": wallet_id,
                "tombstones": tombstones
                    .iter()
                    .map(|tombstone| serde_json::json!({
                        "approval_id": tombstone.approval_id,
                        "operation_id": tombstone.operation_id
                    }))
                    .collect::<Vec<_>>()
            }),
        )?;
        transaction.commit()?;
        drop(connection);
        self.journal.checkpoint_committed_head()?;
        Ok(())
    }

    pub fn advance_local_epoch(
        &self,
        wallet_id: &Token,
        expected_epoch: u64,
        next_epoch: u64,
    ) -> Result<(), AuthorityError> {
        let _barrier = self.lock_authorization_barrier()?;
        if next_epoch <= expected_epoch {
            return Err(denied(
                "REVOCATION_EPOCH_ROLLBACK",
                "wallet revocation epoch must increase",
            ));
        }
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let current: u64 = transaction
            .query_row(
                "SELECT epoch FROM wallet_epochs WHERE wallet_id = ?1",
                [wallet_id.as_str()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .ok_or_else(|| denied("POLICY_NOT_FOUND", "wallet epoch is not initialized"))?
            .parse()
            .map_err(storage)?;
        if current != expected_epoch {
            return Err(denied(
                "REVOCATION_EPOCH_STALE",
                "wallet revocation epoch changed concurrently",
            ));
        }
        transaction.execute(
            "UPDATE wallet_epochs SET epoch = ?2, reconciled = 0 WHERE wallet_id = ?1",
            params![wallet_id.as_str(), next_epoch.to_string()],
        )?;
        self.journal.append_external_audit(
            &transaction,
            "revocation.epoch_advanced",
            &serde_json::json!({
                "wallet_id": wallet_id,
                "from": expected_epoch,
                "to": next_epoch
            }),
        )?;
        transaction.commit()?;
        drop(connection);
        self.journal.checkpoint_committed_head()?;
        self.revoke_older_approvals(wallet_id, next_epoch)
    }

    fn revoke_older_approvals(&self, wallet_id: &Token, epoch: u64) -> Result<(), AuthorityError> {
        let approval_ids: Vec<Digest32> = {
            let mut ids = Vec::new();
            for (id, record) in self.journal.approval_records()? {
                let terms: SealedApprovalTerms =
                    serde_json::from_str(&record.terms_jcs).map_err(storage)?;
                if &terms.wallet_id == wallet_id && terms.wallet_revocation_epoch.get() < epoch {
                    ids.push(id);
                }
            }
            ids
        };
        for approval_id in approval_ids {
            self.stop_approval(&approval_id)?;
        }
        Ok(())
    }

    fn stop_approval(&self, approval_id: &Digest32) -> Result<(), AuthorityError> {
        let next = match self.journal.approval_state(approval_id)? {
            Some(ApprovalLifecycleState::Prepared | ApprovalLifecycleState::AwaitingCeremony) => {
                Some(ApprovalLifecycleState::Failed)
            }
            Some(ApprovalLifecycleState::Orphaned | ApprovalLifecycleState::Active) => {
                Some(ApprovalLifecycleState::Revoked)
            }
            _ => None,
        };
        if let Some(next) = next {
            self.journal.transition_approval(approval_id, next)?;
        }
        Ok(())
    }

    fn current_policy(
        &self,
        wallet_id: &Token,
    ) -> Result<(SignedPolicySnapshot, CanonicalWalletPolicy), AuthorityError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT snapshot_jcs, policy_jcs FROM policies WHERE wallet_id = ?1",
                [wallet_id.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?
            .ok_or_else(|| denied("POLICY_NOT_FOUND", "wallet has no verified policy"))
            .and_then(|(snapshot, policy)| {
                Ok((
                    serde_json::from_str(&snapshot).map_err(storage)?,
                    serde_json::from_str(&policy).map_err(storage)?,
                ))
            })
    }

    fn frozen_provenance_for(
        &self,
        terms: &SealedApprovalTerms,
    ) -> Result<ProvenanceRecord, AuthorityError> {
        let approval_id = terms
            .approval_id()
            .map_err(|error| denied("APPROVAL_INVALID", error.to_string()))?;
        self.journal
            .approval_record(&approval_id)?
            .ok_or_else(|| denied("APPROVAL_NOT_FOUND", "approval has no durable record"))?
            .provenance_jcs
            .ok_or_else(|| denied("PROVENANCE_REQUIRED", "approval has no frozen provenance"))
            .and_then(|value| serde_json::from_str(&value).map_err(storage))
    }

    pub(crate) fn package_display_name(
        &self,
        terms: &SealedApprovalTerms,
    ) -> Result<Option<String>, AuthorityError> {
        if !matches!(terms.subject, ApprovalSubject::Petal { .. }) {
            return Ok(None);
        }
        let record = self.catalog_provenance(&subject_for(&terms.subject))?;
        verify_provenance(
            &record,
            &self.installer_key_id,
            &self.installer_key,
            &terms.provenance_digest,
        )?;
        Ok(record.package_display_name)
    }

    pub(crate) fn subject_declares_operation_class(
        &self,
        subject: &ApprovalSubject,
        class: &str,
    ) -> Result<bool, AuthorityError> {
        if let ApprovalSubject::Petal { package_hash, .. } = subject {
            let connection = self.lock()?;
            let mut query = connection.prepare("SELECT record_jcs FROM provenance_catalog")?;
            let rows = query.query_map([], |r| r.get::<_, String>(0))?;
            for row in rows {
                let record: ProvenanceRecord = serde_json::from_str(&row?).map_err(storage)?;
                if matches!(&record.subject,ProvenanceSubject::Petal{package_hash:hash,..} if hash==package_hash)
                    && record
                        .operation_classes
                        .iter()
                        .any(|entry| entry.operation_class.as_str() == class)
                {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        Ok(self
            .catalog_provenance(&subject_for(subject))?
            .operation_classes
            .iter()
            .any(|entry| entry.operation_class.as_str() == class))
    }

    fn catalog_provenance(
        &self,
        subject: &ProvenanceSubject,
    ) -> Result<ProvenanceRecord, AuthorityError> {
        let subject_jcs = serde_jcs::to_string(subject).map_err(storage)?;
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT record_jcs FROM provenance_catalog WHERE subject_jcs = ?1",
                [subject_jcs],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .ok_or_else(|| {
                denied(
                    "PROVENANCE_REQUIRED",
                    "subject is absent from Broker's installer-owned current catalog",
                )
            })
            .and_then(|value| serde_json::from_str(&value).map_err(storage))
    }

    fn local_epoch(&self, wallet_id: &Token) -> Result<u64, AuthorityError> {
        self.epoch_state(wallet_id).map(|(epoch, _)| epoch)
    }

    fn is_tombstoned(&self, approval_id: &Digest32) -> Result<bool, AuthorityError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT 1 FROM signer_approval_tombstones WHERE approval_id = ?1",
                [approval_id.as_str()],
                |_| Ok(()),
            )
            .optional()
            .map(|value| value.is_some())
            .map_err(Into::into)
    }

    fn epoch_state(&self, wallet_id: &Token) -> Result<(u64, bool), AuthorityError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT epoch, reconciled FROM wallet_epochs WHERE wallet_id = ?1",
                [wallet_id.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?)),
            )
            .optional()?
            .map(|(value, reconciled)| {
                value
                    .parse()
                    .map(|epoch| (epoch, reconciled))
                    .map_err(storage)
            })
            .transpose()
            .map(|value| value.unwrap_or((0, false)))
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>, AuthorityError> {
        self.connection
            .lock()
            .map_err(|_| AuthorityError::Storage("authority mutex poisoned".into()))
    }

    fn lock_for_mutation(&self) -> Result<MutexGuard<'_, Connection>, AuthorityError> {
        self.journal.lock_for_mutation().map_err(Into::into)
    }

    fn lock_authorization_barrier(&self) -> Result<MutexGuard<'_, ()>, AuthorityError> {
        #[cfg(test)]
        {
            let hook = self.race_hooks.barrier_contended.lock().unwrap().clone();
            if let Some(hook) = hook {
                match self.authorization_barrier.try_lock() {
                    Ok(guard) => return Ok(guard),
                    Err(std::sync::TryLockError::WouldBlock) => hook(),
                    Err(_) => return Err(storage("authorization barrier poisoned")),
                }
            }
        }
        self.authorization_barrier
            .lock()
            .map_err(|_| AuthorityError::Storage("authorization barrier poisoned".into()))
    }
}

/// Remove only rows proven to have been reinstalled by a released late read
/// or policy update.
/// The journal is verified before using its event order as migration authority.
/// A later initial policy with custody-receipt correlation starts a new wallet
/// incarnation; policy updates and ordinary reads cannot do that.
fn recover_legacy_deleted_policies(
    connection: &mut Connection,
    journal: &BrokerJournal,
) -> Result<(BTreeSet<String>, bool), AuthorityError> {
    if journal.audit_degraded() {
        return Ok((BTreeSet::new(), false));
    }
    journal.verify_migration_target(connection)?;
    // wallet -> (latest deletion sequence, latest post-deletion install proof)
    type ReadProof = (i64, String, String);
    let mut deleted: BTreeMap<String, (i64, Option<ReadProof>)> = BTreeMap::new();
    {
        let mut statement = connection.prepare(
            "SELECT sequence, event_type, payload_jcs FROM audit_chain
             WHERE event_type IN ('wallet.projection_deleted', 'policy.installed')
             ORDER BY sequence",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (sequence, event, encoded) = row?;
            let value: serde_json::Value = serde_json::from_str(&encoded).map_err(storage)?;
            let Some(wallet) = value["wallet_id"].as_str() else {
                continue;
            };
            if event == "wallet.projection_deleted" {
                deleted.insert(wallet.to_owned(), (sequence, None));
                continue;
            }
            let initial_custody = value["version"].as_str() == Some("1")
                && value["operation_id"].as_str().is_some()
                && value["ceremony_receipt_digest"].as_str().is_some()
                && value["validation_receipt_digest"].is_null()
                && value["commit_receipt_digest"].is_null();
            if initial_custody {
                // This correlation is emitted only after adopting the verified
                // registration/import receipt, not by an ordinary policy read.
                deleted.remove(wallet);
            } else if let Some((_, latest)) = deleted.get_mut(wallet) {
                // Any other install after deletion belongs to the deleted
                // incarnation, including a correlated policy update that
                // committed after the deletion in released builds.
                *latest = match (value["version"].as_str(), value["policy_digest"].as_str()) {
                    (Some(version), Some(digest)) => {
                        Some((sequence, version.to_owned(), digest.to_owned()))
                    }
                    _ => None,
                };
            }
        }
    }
    let mut unpin = BTreeSet::new();
    let mut stale = Vec::new();
    for (wallet, (deletion_sequence, proof)) in deleted {
        let current: Option<(String, String)> = connection
            .query_row(
                "SELECT version, digest FROM policies WHERE wallet_id = ?1",
                [&wallet],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match (current, proof) {
            (None, _) => {
                unpin.insert(wallet);
            }
            (Some((version, digest)), Some((install_sequence, proven_version, proven_digest)))
                if version == proven_version && digest == proven_digest =>
            {
                stale.push((wallet, deletion_sequence, install_sequence, version, digest));
            }
            _ => {
                // Incomplete or contradictory history is not authority to
                // delete a row. Preserve it for explicit investigation.
                tracing::warn!(
                    event = "wallet.legacy_projection_unclassified",
                    "Retained a wallet policy without conclusive late-read evidence"
                );
            }
        }
    }
    if stale.is_empty() {
        return Ok((unpin, false));
    }
    let transaction = connection.transaction()?;
    for (wallet, deletion_sequence, install_sequence, version, digest) in stale {
        transaction.execute("DELETE FROM policies WHERE wallet_id = ?1", [&wallet])?;
        journal.append_external_audit(
            &transaction,
            "wallet.legacy_projection_removed",
            &serde_json::json!({
                "wallet_id": wallet, "deletion_sequence": deletion_sequence,
                "policy_install_sequence": install_sequence, "version": version,
                "policy_digest": digest,
            }),
        )?;
        unpin.insert(wallet);
    }
    transaction.commit()?;
    Ok((unpin, true))
}

fn petal_payload_batch_digest(payloads: &[Vec<u8>]) -> Digest32 {
    let mut digest = Sha256::new();
    digest.update(b"bloom.petal.payload-batch.v1\0");
    digest.update((payloads.len() as u64).to_be_bytes());
    for payload in payloads {
        digest.update((payload.len() as u64).to_be_bytes());
        digest.update(payload);
    }
    Digest32::from_bytes(digest.finalize().into())
}

// AC-18 requires Broker authority effects and the Broker audit record to share
// one SQLite commit. Older packages stored authority tables in a second file.
// On first open, copy that file into the journal database and record the source
// path so subsequent starts are idempotent. The legacy file is intentionally
// left untouched as a rollback artifact; all subsequent reads and writes use
// the consolidated database.
fn migrate_legacy_authority(
    target: &mut Connection,
    legacy: &Connection,
    journal: &BrokerJournal,
) -> Result<(), AuthorityError> {
    if !crate::legacy_store::has_table(legacy, "policies")? {
        return Ok(());
    }
    let legacy_path: String = legacy.query_row(
        "SELECT file FROM pragma_database_list WHERE name='main'",
        [],
        |row| row.get(0),
    )?;
    let target_path: String = target.query_row(
        "SELECT file FROM pragma_database_list WHERE name='main'",
        [],
        |row| row.get(0),
    )?;
    if legacy_path.is_empty() || legacy_path == target_path {
        return Ok(());
    }
    target.execute_batch(
        "CREATE TABLE IF NOT EXISTS broker_store_migrations (
            source_kind TEXT NOT NULL,
            source_path TEXT NOT NULL,
            PRIMARY KEY(source_kind, source_path)
        );",
    )?;
    let migrated: bool = target.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM broker_store_migrations
            WHERE source_kind='authority' AND source_path=?1
        )",
        [&legacy_path],
        |row| row.get(0),
    )?;
    if migrated {
        return Ok(());
    }
    crate::legacy_store::attach(target, &legacy_path, "authority_legacy", "authority")
        .map_err(AuthorityError::Storage)?;
    journal.verify_migration_target(target)?;
    let migration = (|| -> Result<(), AuthorityError> {
        let transaction = target.transaction()?;
        transaction.execute_batch(
            "INSERT INTO policies SELECT * FROM authority_legacy.policies;
             INSERT INTO wallet_epochs SELECT * FROM authority_legacy.wallet_epochs;
             INSERT INTO provenance_catalog SELECT * FROM authority_legacy.provenance_catalog;
             INSERT INTO mutation_quota SELECT * FROM authority_legacy.mutation_quota;
             INSERT INTO signer_approval_tombstones
                SELECT * FROM authority_legacy.signer_approval_tombstones;
             INSERT INTO pending_petal_key_scopes
                SELECT * FROM authority_legacy.pending_petal_key_scopes;
             INSERT INTO petal_key_scopes SELECT * FROM authority_legacy.petal_key_scopes;",
        )?;
        transaction.execute(
            "INSERT INTO broker_store_migrations(source_kind, source_path)
             VALUES ('authority', ?1)",
            [&legacy_path],
        )?;
        journal.append_external_audit(
            &transaction,
            "storage.authority_migrated",
            &serde_json::json!({"legacy_path": legacy_path}),
        )?;
        transaction.commit()?;
        Ok(())
    })();
    let detach = target.execute_batch("DETACH DATABASE authority_legacy;");
    migration?;
    detach?;
    Ok(())
}

/// The allocated path must match the profile's frozen template. An explicit
/// account is pinned exactly. An omitted EVM account means account zero, while
/// an omitted Solana account delegates selection of the next canonical account
/// to Signer's authoritative derivation registry.
/// The account number a committed derived-account path encodes: the EVM
/// address index under hardened account zero, or the Solana hardened
/// account. Callers run the frozen-template shape check first.
fn committed_path_number(profile: bloom_broker_api::DerivationProfile, path: &str) -> Option<u32> {
    let digits = match profile {
        bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1 => {
            path.strip_prefix("m/44'/60'/0'/0/")?
        }
        bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1 => {
            path.strip_prefix("m/44'/501'/")?.strip_suffix("'/0'")?
        }
    };
    digits.parse::<u32>().ok()
}

fn path_matches_committed_account(
    profile: bloom_broker_api::DerivationProfile,
    path: &str,
    committed_account: Option<u32>,
) -> bool {
    let account = match (committed_account, profile) {
        (Some(account), _) => Some(account),
        (None, bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1) => Some(0),
        (None, bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1) => None,
    };
    let template = profile.path_template();
    let expected: Vec<&str> = template.split('/').collect();
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() != expected.len() {
        return false;
    }
    for (actual, expected) in segments.iter().zip(expected.iter()) {
        match *expected {
            "<account>'" => match account {
                Some(account) if *actual != format!("{account}'") => return false,
                None if !is_canonical_hardened_index(actual) => return false,
                _ => {}
            },
            "<index>" if !is_canonical_index(actual) => return false,
            "<index>" => {}
            _ if actual != expected => return false,
            _ => {}
        }
    }
    true
}

fn is_canonical_hardened_index(segment: &str) -> bool {
    let Some(index) = segment.strip_suffix('\'') else {
        return false;
    };
    is_canonical_index(index)
        && index
            .parse::<u32>()
            .is_ok_and(|index| index < (1_u32 << 31))
}

/// A BIP-44 index segment in canonical form: plain ASCII digits, no sign, no
/// leading zeros, and in range.
///
/// `u32::from_str` accepts `+0` and `007`, which parse to the same number as
/// `0` but are different path strings. Accepting them would let one committed
/// account be addressed by several distinct paths, so an approval pinned to
/// one spelling could be satisfied by another.
fn is_canonical_index(segment: &str) -> bool {
    if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if segment.len() > 1 && segment.starts_with('0') {
        return false;
    }
    segment.parse::<u32>().is_ok()
}

fn enforce_authority_state_floor(connection: &Connection) -> Result<(), AuthorityError> {
    let exists: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='store_compatibility')",
        [], |row| row.get(0),
    )?;
    if exists {
        let floor: Option<i64> = connection
            .query_row(
                "SELECT minimum_state_version FROM store_compatibility WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(floor) = floor.filter(|floor| *floor > BROKER_STATE_VERSION) {
            return Err(UnsupportedStoreVersion::StateFloor {
                floor,
                supported: BROKER_STATE_VERSION,
            }
            .into());
        }
    }
    Ok(())
}

fn ensure_policy_signing_enabled(policy: &CanonicalWalletPolicy) -> Result<(), AuthorityError> {
    if policy.clear_signing.is_some()
        || policy
            .required_verifiers
            .iter()
            .any(|required| required.verifier_id.as_str() == "evm-clear-signing-v1")
    {
        return Err(denied(
            "POLICY_MIGRATION_REQUIRED",
            "legacy catalog trust, freshness, verifier and refusal rules require an owner-approved policy replacement before signing",
        ));
    }
    Ok(())
}

fn verify_policy_snapshot(
    snapshot: &SignedPolicySnapshot,
    keys: &BTreeMap<String, (Token, VerifyingKey)>,
) -> Result<CanonicalWalletPolicy, AuthorityError> {
    let (key_id, key) = keys
        .get(snapshot.wallet_id.as_str())
        .ok_or_else(|| denied("POLICY_KEY_UNKNOWN", "wallet policy key is not pinned"))?;
    if &snapshot.policy_signing_key_id != key_id {
        return Err(denied(
            "POLICY_KEY_MISMATCH",
            "policy snapshot key ID differs from pinned wallet key",
        ));
    }
    if snapshot.policy_verifying_key.decode() != key.to_bytes() {
        return Err(denied(
            "POLICY_KEY_MISMATCH",
            "policy snapshot public key differs from the pinned wallet key",
        ));
    }
    verify_zeroed_signature(
        snapshot,
        |unsigned| &mut unsigned.signer_signature,
        POLICY_SIGNATURE_DOMAIN,
        key,
    )?;
    let bytes = snapshot.canonical_policy.decode();
    let policy: CanonicalWalletPolicy = serde_json::from_slice(&bytes)
        .map_err(|error| denied("POLICY_INVALID", error.to_string()))?;
    let canonical = serde_jcs::to_vec(&policy).map_err(storage)?;
    if canonical != bytes
        || Digest32::from_bytes(Sha256::digest(&bytes).into()) != snapshot.policy_digest
        || policy.wallet_id != snapshot.wallet_id
        || policy.maximum_approval_lifetime_ms == 0
    {
        return Err(denied(
            "POLICY_INVALID",
            "policy bytes, digest, wallet, or lifetime are invalid",
        ));
    }
    Ok(policy)
}

fn enroll_policy_key_from_snapshot(
    snapshot: &SignedPolicySnapshot,
    keys: &mut BTreeMap<String, (Token, VerifyingKey)>,
) -> Result<(), AuthorityError> {
    let bytes: [u8; 32] = snapshot
        .policy_verifying_key
        .decode()
        .try_into()
        .map_err(|_| {
            denied(
                "POLICY_KEY_MISMATCH",
                "policy verification key must contain 32 bytes",
            )
        })?;
    let key = VerifyingKey::from_bytes(&bytes)
        .map_err(|_| denied("POLICY_KEY_MISMATCH", "policy verification key is invalid"))?;
    if let Some((key_id, pinned)) = keys.get(snapshot.wallet_id.as_str()) {
        if key_id != &snapshot.policy_signing_key_id || pinned != &key {
            return Err(denied(
                "POLICY_KEY_MISMATCH",
                "registration policy key differs from the pinned wallet key",
            ));
        }
    } else {
        keys.insert(
            snapshot.wallet_id.as_str().to_owned(),
            (snapshot.policy_signing_key_id.clone(), key),
        );
    }
    verify_policy_snapshot(snapshot, keys)?;
    Ok(())
}

fn verify_provenance(
    record: &ProvenanceRecord,
    expected_key_id: &Token,
    key: &VerifyingKey,
    expected_digest: &Digest32,
) -> Result<(), AuthorityError> {
    verify_catalog_provenance(record, expected_key_id, key, expected_digest)?;
    if record.operation_classes.is_empty() {
        return Err(denied(
            "PROVENANCE_INVALID",
            "lineage-only provenance cannot authorize an operation",
        ));
    }
    Ok(())
}

fn verify_catalog_provenance(
    record: &ProvenanceRecord,
    expected_key_id: &Token,
    key: &VerifyingKey,
    expected_digest: &Digest32,
) -> Result<(), AuthorityError> {
    if &record.installer_key_id != expected_key_id {
        return Err(denied(
            "PROVENANCE_KEY_MISMATCH",
            "provenance uses an untrusted installer key",
        ));
    }
    verify_zeroed_signature(
        record,
        |unsigned| &mut unsigned.installer_signature,
        PROVENANCE_RECORD_SIGNATURE_DOMAIN,
        key,
    )?;
    let digest =
        Digest32::from_bytes(Sha256::digest(serde_jcs::to_vec(record).map_err(storage)?).into());
    if &digest != expected_digest {
        return Err(denied(
            "PROVENANCE_MISMATCH",
            "approval provenance digest does not match verified record",
        ));
    }
    let mut classes = BTreeSet::new();
    let lineage_only =
        matches!(record.subject, ProvenanceSubject::Petal { .. }) && record.petal_lineage.is_some();
    if record.package_display_name.as_ref().is_some_and(|name| {
        name.trim().is_empty() || name.len() > 128 || name.chars().any(char::is_control)
    }) || record
        .operation_classes
        .iter()
        .any(|entry| entry.zero_spend && entry.economic_effects_schema != Some(1))
        || matches!(&record.subject, ProvenanceSubject::Petal { route, .. } if route.is_empty())
        || (record.operation_classes.is_empty() && !lineage_only)
        || record
            .operation_classes
            .iter()
            .any(|entry| !classes.insert(entry.operation_class.as_str()))
    {
        return Err(denied(
            "PROVENANCE_INVALID",
            "provenance route/classes are empty or duplicated",
        ));
    }
    Ok(())
}

fn provenance_subject_matches(approval: &ApprovalSubject, provenance: &ProvenanceSubject) -> bool {
    match (approval, provenance) {
        (
            ApprovalSubject::Petal {
                package_hash,
                route,
                ..
            },
            ProvenanceSubject::Petal {
                package_hash: installed_hash,
                route: installed_route,
            },
        ) => package_hash == installed_hash && route == installed_route,
        (
            ApprovalSubject::Cli {
                client_id,
                command_class,
            },
            ProvenanceSubject::Cli {
                client_id: installed_id,
                command_class: installed_class,
            },
        ) => client_id == installed_id && command_class == installed_class,
        (
            ApprovalSubject::System {
                component_id,
                operation_class,
            },
            ProvenanceSubject::System {
                component_id: installed_id,
                operation_class: installed_class,
            },
        ) => component_id == installed_id && operation_class == installed_class,
        _ => false,
    }
}

fn subject_for(approval: &ApprovalSubject) -> ProvenanceSubject {
    match approval {
        ApprovalSubject::Petal {
            package_hash,
            route,
            ..
        } => ProvenanceSubject::Petal {
            package_hash: package_hash.clone(),
            route: route.clone(),
        },
        ApprovalSubject::Cli {
            client_id,
            command_class,
        } => ProvenanceSubject::Cli {
            client_id: client_id.clone(),
            command_class: command_class.clone(),
        },
        ApprovalSubject::System {
            component_id,
            operation_class,
        } => ProvenanceSubject::System {
            component_id: component_id.clone(),
            operation_class: operation_class.clone(),
        },
    }
}

fn verify_zeroed_signature<T: Clone + Serialize>(
    value: &T,
    signature_field: fn(&mut T) -> &mut Base64UrlBytes,
    domain: &[u8],
    key: &VerifyingKey,
) -> Result<(), AuthorityError> {
    let mut unsigned = value.clone();
    let signature_bytes = signature_field(&mut unsigned).decode();
    *signature_field(&mut unsigned) = Base64UrlBytes::from_bytes(&[]);
    let signature: [u8; 64] = signature_bytes.try_into().map_err(|_| {
        denied(
            "SIGNATURE_INVALID",
            "signature must contain exactly 64 bytes",
        )
    })?;
    let mut message = domain.to_vec();
    message.extend_from_slice(&serde_jcs::to_vec(&unsigned).map_err(storage)?);
    key.verify(&message, &Signature::from_bytes(&signature))
        .map_err(|_| denied("SIGNATURE_INVALID", "signature verification failed"))
}

fn payload_bytes(payloads: &SigningPayloads) -> Vec<Vec<u8>> {
    match payloads {
        SigningPayloads::Single { payload } => vec![payload.decode()],
        SigningPayloads::Batch { children } => {
            children.iter().map(Base64UrlBytes::decode).collect()
        }
    }
}

fn suite_hash(suite: CryptoSuite, payload: &[u8]) -> Digest32 {
    match suite {
        CryptoSuite::Secp256k1Keccak256Recoverable => {
            Digest32::from_bytes(Keccak256::digest(payload).into())
        }
        CryptoSuite::Secp256k1Sha256Recoverable | CryptoSuite::Ed25519Message => {
            Digest32::from_bytes(Sha256::digest(payload).into())
        }
    }
}

fn assurance_rank(level: ClaimAssuranceLevel) -> u8 {
    match level {
        ClaimAssuranceLevel::MachineAsserted => 0,
        ClaimAssuranceLevel::ProofVerified => 1,
        ClaimAssuranceLevel::InvariantAttested => 2,
    }
}

fn assurance_matches(assurance: &ClaimAssurance, required: &RequiredVerifier) -> bool {
    match assurance {
        ClaimAssurance::ProofVerified {
            verifier_id,
            verifier_digest,
            ..
        } => verifier_id == &required.verifier_id && verifier_digest == &required.verifier_digest,
        ClaimAssurance::InvariantAttested {
            attestor_id,
            attestation_digest,
        } => {
            attestor_id == &required.verifier_id && attestation_digest == &required.verifier_digest
        }
        ClaimAssurance::MachineAsserted => false,
    }
}

fn establishes_authority_fields(capability: &VerifierCapability) -> bool {
    const REQUIRED: [&str; 10] = [
        "package_hash",
        "route",
        "operation_class",
        "crypto_suite",
        "payload_digest",
        "ordered_hashes",
        "declared_debits",
        "declared_destinations",
        "declared_fee",
        "nonce",
    ];
    REQUIRED.iter().all(|required| {
        capability
            .established_fields
            .iter()
            .any(|field| field.as_str() == *required)
    })
}

fn establishes_system_authority_fields(capability: &VerifierCapability) -> bool {
    const REQUIRED: [&str; 4] = [
        "payload_digest",
        "declared_debits",
        "declared_destinations",
        "recent_blockhash",
    ];
    REQUIRED.iter().all(|required| {
        capability
            .established_fields
            .iter()
            .any(|field| field.as_str() == *required)
    })
}

fn account_claim_values(
    terms: &SealedApprovalTerms,
    claim: &PetalUseClaim,
    provenance: &ProvenanceRecord,
) -> Result<BTreeMap<String, bloom_broker_api::DecimalU256>, AuthorityError> {
    account_declared_values(
        terms,
        &claim.operation_class,
        &claim.declared_debits,
        &claim.declared_fee,
        provenance,
    )
}

fn account_system_claim_values(
    terms: &SealedApprovalTerms,
    claim: &SystemUseClaim,
    provenance: &ProvenanceRecord,
) -> Result<BTreeMap<String, bloom_broker_api::DecimalU256>, AuthorityError> {
    account_declared_values(
        terms,
        &claim.operation_class,
        &claim.declared_debits,
        &claim.declared_fee,
        provenance,
    )
}

fn account_declared_values(
    terms: &SealedApprovalTerms,
    operation_class: &Token,
    declared_debits: &[bloom_broker_api::DeclaredDebit],
    declared_fee: &DeclaredFee,
    provenance: &ProvenanceRecord,
) -> Result<BTreeMap<String, bloom_broker_api::DecimalU256>, AuthorityError> {
    let class = provenance
        .operation_classes
        .iter()
        .find(|entry| &entry.operation_class == operation_class)
        .ok_or_else(|| denied("PROVENANCE_CLASS_MISMATCH", "claim class is not catalogued"))?;
    let mut values: BTreeMap<String, BigUint> = BTreeMap::new();
    for debit in declared_debits {
        add_value(
            &mut values,
            asset_id(debit.asset.chain.as_str(), &debit.asset.asset),
            debit.amount.as_str(),
        )?;
    }
    match (&class.fee_asset, declared_fee) {
        (None, DeclaredFee::None) => {}
        (
            Some(expected),
            DeclaredFee::Fee {
                chain,
                asset,
                amount,
            },
        ) if &expected.chain == chain && &expected.asset == asset => {
            add_value(
                &mut values,
                asset_id(chain.as_str(), asset),
                amount.as_str(),
            )?;
        }
        (Some(_), DeclaredFee::None) => {
            return Err(denied(
                "FEE_REQUIRED",
                "fee-bearing operation class must declare its native fee",
            ));
        }
        (None, DeclaredFee::Fee { .. }) => {
            return Err(denied(
                "FEE_NOT_ALLOWED",
                "non-fee operation class must declare fee none",
            ));
        }
        _ => {
            return Err(denied(
                "FEE_ASSET_MISMATCH",
                "declared fee does not match provenance fee asset",
            ));
        }
    }
    let allowed: BTreeSet<_> = terms
        .limits
        .value_limits
        .iter()
        .map(|limit| asset_id(limit.asset.chain.as_str(), &limit.asset.asset))
        .chain(
            terms
                .session_budget
                .iter()
                .filter_map(|b| b.token_policy.as_ref())
                .flat_map(|p| p.assets.iter())
                .map(|a| asset_id(a.asset.chain.as_str(), &a.asset.asset)),
        )
        .collect();
    if values.keys().any(|asset| !allowed.contains(asset)) {
        return Err(denied(
            "VALUE_ASSET_NOT_ALLOWED",
            "declared debit or fee asset is absent from approval limits",
        ));
    }
    values
        .into_iter()
        .map(|(asset, value)| {
            let decimal = bloom_broker_api::DecimalU256::parse(value.to_string())
                .map_err(|error| denied("VALUE_OVERFLOW", error.to_string()))?;
            Ok((asset, decimal))
        })
        .collect()
}

fn declared_fee_asset(claim: &PetalUseClaim) -> Option<String> {
    match &claim.declared_fee {
        DeclaredFee::Fee { chain, asset, .. } => Some(asset_id(chain.as_str(), asset)),
        DeclaredFee::None => None,
    }
}

fn declared_system_fee_asset(claim: &SystemUseClaim) -> Option<String> {
    match &claim.declared_fee {
        DeclaredFee::Fee { chain, asset, .. } => Some(asset_id(chain.as_str(), asset)),
        DeclaredFee::None => None,
    }
}

fn jcs_digest(value: &impl Serialize) -> Result<Digest32, AuthorityError> {
    Ok(Digest32::from_bytes(
        Sha256::digest(serde_jcs::to_vec(value).map_err(storage)?).into(),
    ))
}

fn add_value(
    values: &mut BTreeMap<String, BigUint>,
    asset: String,
    amount: &str,
) -> Result<(), AuthorityError> {
    let amount: BigUint = amount.parse().map_err(storage)?;
    let value = values.entry(asset).or_default();
    *value += amount;
    if value.bits() > 256 {
        return Err(denied(
            "VALUE_OVERFLOW",
            "aggregated debit and fee exceed unsigned 256-bit range",
        ));
    }
    Ok(())
}

fn budget_limits(terms: &SealedApprovalTerms) -> BudgetLimits {
    let operation_windows = terms
        .limits
        .operation_rate_limits
        .iter()
        .map(|window| (window.duration_ms.get(), (window.maximum.get(), u64::MAX)));
    let signature_windows = terms
        .limits
        .signature_rate_limits
        .iter()
        .map(|window| (window.duration_ms.get(), (u64::MAX, window.maximum.get())));
    let mut windows: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
    for (duration, (operations, signatures)) in operation_windows.chain(signature_windows) {
        let entry = windows.entry(duration).or_insert((u64::MAX, u64::MAX));
        entry.0 = entry.0.min(operations);
        entry.1 = entry.1.min(signatures);
    }
    BudgetLimits {
        max_operations: terms.limits.max_operations.get(),
        max_signatures: terms.limits.max_signatures.get(),
        rate_limits: windows
            .into_iter()
            .map(
                |(duration_ms, (max_operations, max_signatures))| SlidingBudgetLimit {
                    max_operations,
                    max_signatures,
                    duration_ms,
                },
            )
            .collect(),
        value_limits: terms
            .limits
            .value_limits
            .iter()
            .map(|limit| {
                (
                    asset_id(limit.asset.chain.as_str(), &limit.asset.asset),
                    limit.lifetime.clone(),
                )
            })
            .chain(terms.session_budget.iter().filter_map(|b|b.token_policy.as_ref()).flat_map(|p|p.assets.iter()).filter(|asset|!terms.limits.value_limits.iter().any(|v|v.asset==asset.asset)).map(|asset|(asset_id(asset.asset.chain.as_str(),&asset.asset.asset),bloom_broker_api::DecimalU256::parse("115792089237316195423570985008687907853269984665640564039457584007913129639935").expect("U256 max"))))
            .collect(),
        rolling_value_limits: terms
            .limits
            .value_limits
            .iter()
            .flat_map(|limit| {
                limit
                    .rolling_windows
                    .iter()
                    .map(|window| SlidingValueLimit {
                        asset_id: asset_id(limit.asset.chain.as_str(), &limit.asset.asset),
                        maximum: window.maximum.clone(),
                        duration_ms: window.duration_ms.get(),
                    })
            })
            .collect(),
    }
}

fn asset_id(chain: &str, asset: &str) -> String {
    format!("{chain}:{asset}")
}

/// The first declared destination the wallet policy does not allow.
///
/// Compared by decoded value rather than by spelling: one account has several
/// spellings on most chains, and only the chain's own rules say which of them
/// name the same account. Entries this build cannot decode still compare
/// verbatim, so this can widen a policy's reach but never narrow it.
fn destination_outside_policy<'a>(
    policy: &CanonicalWalletPolicy,
    declared: &'a [DeclaredDestination],
) -> Option<&'a DeclaredDestination> {
    let allowed: BTreeSet<_> = policy
        .allowed_destinations
        .iter()
        .map(|entry| {
            (
                entry.chain.clone(),
                address::comparable(&entry.chain, &entry.destination),
            )
        })
        .collect();
    declared.iter().find(|destination| {
        !allowed.contains(&(
            destination.chain.clone(),
            address::comparable(&destination.chain, &destination.destination),
        ))
    })
}

fn destination_policy_violation(
    subject: &str,
    declared: &DeclaredDestination,
    allowed: &[PolicyDestination],
) -> String {
    let mut message = format!(
        "{subject} names destination {} for chain \"{}\" outside wallet policy",
        declared.destination,
        declared.chain.as_str()
    );
    let declared_target = address::comparable(&declared.chain, &declared.destination);
    // A set, so a policy that lists one entry twice names its chain once.
    let conflicting: BTreeSet<&str> = allowed
        .iter()
        .filter(|entry| {
            // Same spelling, or the same account spelled differently. This is
            // a diagnostic, so it leans towards saying too much: the literal
            // arm still reports chains whose addresses nothing here decodes.
            entry.chain != declared.chain
                && (entry.destination == declared.destination
                    || address::comparable(&entry.chain, &entry.destination) == declared_target)
        })
        .map(|entry| entry.chain.as_str())
        .collect();
    if !conflicting.is_empty() {
        let chains = conflicting
            .iter()
            .map(|chain| format!("\"{chain}\""))
            .collect::<Vec<_>>()
            .join(", ");
        message.push_str(&format!(
            "; policy carries this destination under chain {chains}, but a destination entry only matches the declared chain \"{}\"",
            declared.chain.as_str()
        ));
    }
    message
}

fn denied(code: &'static str, message: impl Into<String>) -> AuthorityError {
    AuthorityError::Denied {
        code,
        message: message.into(),
    }
}

fn storage(error: impl ToString) -> AuthorityError {
    AuthorityError::Storage(error.to_string())
}

/// Refuse to open a store whose recorded floor is above this build.
#[cfg(test)]
mod lineage_only_provenance_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn lineage_only_record_cannot_authorize_an_operation() {
        let signing = SigningKey::from_bytes(&[7; 32]);
        let key_id = Token::new("installer-key").unwrap();
        let mut record = ProvenanceRecord {
            package_display_name: None,
            subject: ProvenanceSubject::Petal {
                package_hash: Digest32::new("00".repeat(32)).unwrap(),
                route: "r000001".into(),
            },
            publisher: Token::new("bloom-release-pins").unwrap(),
            petal_lineage: Some(bloom_broker_api::PetalLineageMembership {
                lineage_id: "pln1_6etojfshqyk6bzm257kzv7noj3perfz4siioiuhj74xosznyzhka".into(),
                release_sequence: bloom_broker_api::DecimalU64::new(1),
                predecessor_package_hashes: vec![],
                controller_key_id: key_id.clone(),
                controller_signature: Base64UrlBytes::from_bytes(&[1; 64]),
                active: true,
            }),
            operation_classes: vec![],
            installer_key_id: key_id.clone(),
            installer_signature: Base64UrlBytes::from_bytes(&[]),
        };
        let mut message = PROVENANCE_RECORD_SIGNATURE_DOMAIN.to_vec();
        message.extend_from_slice(&record.unsigned_canonical_bytes().unwrap());
        record.installer_signature = Base64UrlBytes::from_bytes(&signing.sign(&message).to_bytes());
        let digest = record.digest().unwrap();
        let error = verify_provenance(&record, &key_id, &signing.verifying_key(), &digest)
            .expect_err("a lineage-only record grants no operation class");
        assert!(error.to_string().contains("PROVENANCE_INVALID"), "{error}");
    }
}

#[cfg(test)]
mod path_index_tests {
    use super::*;

    /// A BIP-44 index segment must have exactly one spelling. `u32::from_str`
    /// accepts `+0` and `007`, which parse to the same number as `0` but are
    /// different path strings — so one committed account could be addressed
    /// by several distinct paths, and an approval pinned to one spelling
    /// satisfied by another.
    #[test]
    fn only_canonical_index_spellings_are_accepted() {
        for ok in ["0", "1", "9", "42", "4294967295"] {
            assert!(is_canonical_index(ok), "{ok} is canonical");
        }
        for bad in [
            "+0",         // signed
            "-1",         // negative
            "007",        // leading zeros
            "00",         //
            "",           // empty
            " 1",         // whitespace
            "1 ",         //
            "0x1",        // radix prefix
            "1_000",      // separator
            "४२",         // non-ASCII digits
            "4294967296", // out of range
        ] {
            assert!(!is_canonical_index(bad), "{bad:?} must be rejected");
        }
    }

    /// The whole point of rejecting them: a non-canonical spelling must not
    /// satisfy a path pinned to the canonical one.
    #[test]
    fn a_non_canonical_index_does_not_match_a_committed_account() {
        let profile = bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1;
        assert!(path_matches_committed_account(
            profile,
            "m/44'/60'/0'/0/0",
            Some(0)
        ));
        for spelling in [
            "m/44'/60'/0'/0/+0",
            "m/44'/60'/0'/0/00",
            "m/44'/60'/0'/0/007",
        ] {
            assert!(
                !path_matches_committed_account(profile, spelling, Some(0)),
                "{spelling} must not match the committed account"
            );
        }
    }

    #[test]
    fn automatic_solana_accounts_accept_only_canonical_signer_allocations() {
        let profile = bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1;
        for account in [0, 1, 42, (1_u32 << 31) - 1] {
            assert!(path_matches_committed_account(
                profile,
                &format!("m/44'/501'/{account}'/0'"),
                None,
            ));
        }
        for path in [
            "m/44'/501'/+1'/0'",
            "m/44'/501'/01'/0'",
            "m/44'/501'/2147483648'/0'",
            "m/44'/501'/1/0'",
        ] {
            assert!(!path_matches_committed_account(profile, path, None));
        }
        assert!(path_matches_committed_account(
            profile,
            "m/44'/501'/0'/0'",
            Some(0),
        ));
        assert!(!path_matches_committed_account(
            profile,
            "m/44'/501'/1'/0'",
            Some(0),
        ));
    }
}

#[cfg(test)]
mod legacy_attach_tests {
    use super::*;
    use crate::legacy_store::TestAuditSigner;

    /// The startup probe opens the legacy store without the create flag, but
    /// the migration attaches it afresh on the journal connection, which does
    /// create. A store that disappears between the two would come back as an
    /// empty file, and every later start would read that file as a home with
    /// nothing to migrate, even where the store sits behind a link that would
    /// otherwise fail startup.
    #[test]
    fn a_legacy_store_that_vanishes_before_the_attach_is_not_recreated() {
        let directory = tempfile::tempdir().unwrap();
        let legacy_path = directory.path().join("authority.sqlite");
        let legacy = Connection::open(&legacy_path).unwrap();
        legacy
            .execute_batch("CREATE TABLE policies(wallet_id TEXT PRIMARY KEY);")
            .unwrap();
        // The open connection keeps the file; only its directory entry goes,
        // which is what the migration sees when the store vanishes after the
        // probe.
        std::fs::remove_file(&legacy_path).unwrap();

        let journal = BrokerJournal::open(
            directory.path().join("journal.sqlite"),
            Arc::new(TestAuditSigner),
        )
        .unwrap();
        let connection = journal.shared_connection();
        let mut target = connection.lock().unwrap();

        let error = migrate_legacy_authority(&mut target, &legacy, &journal)
            .expect_err("a legacy store that is gone cannot be migrated");
        assert!(
            error
                .to_string()
                .contains("cannot attach the legacy authority store"),
            "the error must say which store could not be attached: {error}"
        );
        assert!(
            !legacy_path.exists(),
            "the attach must not recreate a vanished legacy store"
        );
    }
}

#[cfg(test)]
#[path = "authority/deletion_tests.rs"]
mod deletion_tests;
