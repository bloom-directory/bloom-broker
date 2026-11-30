#[test]
fn legacy_removal_diff_matches_machine_vector_without_other_authority_changes() {
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/legacy-policy-removal.json")).unwrap();
    let current: bloom_broker_api::CanonicalWalletPolicy =
        serde_json::from_value(vector["current"].clone()).unwrap();
    let proposed: bloom_broker_api::CanonicalWalletPolicy =
        serde_json::from_value(vector["proposed"].clone()).unwrap();
    let diff = canonical_policy_authority_diff(&current, &proposed);
    assert_eq!(
        serde_json::to_value(&diff).unwrap(),
        vector["authority_diff"]
    );
    assert_eq!(
        diff.digest().unwrap().as_str(),
        "65f348e08a8ded736ad13843456a1afbaacf16bf5518147b1d7d900f703e7401"
    );
    assert_eq!(proposed.allowed_destinations, current.allowed_destinations);
    assert_eq!(
        proposed.allowed_petal_packages,
        current.allowed_petal_packages
    );
    assert_eq!(proposed.required_verifiers.len(), 1);
}

use bloom_broker::{
    assurance_verifiers::SolanaSystemTransferVerifier,
    authority::{
        AssuranceRegistry, AssuranceVerifier, AuthorizationInput, BrokerAuthority,
        CanonicalWalletPolicy, CeremonyApprovalGrant, EpochReconciliation, PolicyAsset,
        PolicyDestination, ProvenanceOperationClass, ProvenanceRecord, ProvenanceSubject,
        VerifierCapability, canonical_policy_authority_diff,
    },
    journal::{AuditSigner, BrokerJournal},
};
use bloom_broker_api::{
    AccountTerms, ActivationMode, ApprovalLimits, ApprovalSelector, ApprovalSubject,
    ApprovalTombstone, AssetId, Base64UrlBytes, BootEpoch, CeremonyKind, CeremonyState,
    ClaimAssurance, ClaimAssuranceLevel, CryptoSuite, CustodyResult, DecimalU64, DecimalU256,
    DeclaredDebit, DeclaredDestination, DeclaredFee, DerivationProfile, DerivedAccountRequest,
    Digest32, KeyRef, KeySpec, MachineSignRequest, OperationId, PROVENANCE_CATALOG_SCHEMA,
    PetalKeyScope, PetalLineageMembership, PetalRouteGrant, PetalUseClaim, PolicyUpdateRequest,
    ProvenanceCatalog, RequestNonce, RevocationState, SOLANA_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES,
    SOLANA_SYSTEM_TRANSFER_VERIFIER_ID, SealedApprovalTerms, SignedPolicySnapshot, SigningPayloads,
    SystemChainContext, SystemUseClaim, Token, ValueLimit,
};
use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};

const POLICY_DOMAIN: &[u8] = b"bloom-policy-snapshot/v1";
const PROVENANCE_DOMAIN: &[u8] = b"bloom-provenance-record/v1";
const CEREMONY_DOMAIN: &[u8] = b"bloom-broker-ceremony-grant/v1";
const REVOCATION_DOMAIN: &[u8] = b"bloom-revocation-state/v1";
const APPROVAL_TOMBSTONE_DOMAIN: &[u8] = b"bloom-approval-tombstone/v1";
const SIGNER_RECEIPT_DOMAIN: &[u8] = b"bloom-signer-ceremony-receipt/v1";
const SIGN_OPERATION_DOMAIN: &[u8] = b"bloom-sign-operation/v1";

#[derive(serde::Serialize)]
struct TestSignOperationIdentity {
    operation_id: OperationId,
    approval_id: Digest32,
    key_ref: KeyRef,
    crypto_suite: CryptoSuite,
    ordered_payload_digests: Vec<Digest32>,
    ordered_hashes: Vec<Digest32>,
    petal_use_claim_digest: Option<Digest32>,
    claim_assurance_digest: Option<Digest32>,
    policy_version: DecimalU64,
    policy_digest: Digest32,
}

impl TestSignOperationIdentity {
    fn digest(&self) -> Digest32 {
        let mut hasher = Sha256::new();
        hasher.update(SIGN_OPERATION_DOMAIN);
        hasher.update(serde_jcs::to_vec(self).unwrap());
        Digest32::from_bytes(hasher.finalize().into())
    }
}

#[derive(Clone)]
struct TestAuditSigner;

impl AuditSigner for TestAuditSigner {
    fn key_id(&self) -> Token {
        token("audit-key")
    }

    fn sign(&self, message: &[u8]) -> Result<Base64UrlBytes, String> {
        Ok(Base64UrlBytes::from_bytes(&Sha256::digest(message)))
    }

    fn verify(
        &self,
        key_id: &Token,
        message: &[u8],
        signature: &Base64UrlBytes,
    ) -> Result<(), String> {
        if key_id == &self.key_id() && signature.decode() == Sha256::digest(message).as_slice() {
            Ok(())
        } else {
            Err("audit signature mismatch".into())
        }
    }
}

struct SwitchableAuditSigner(Arc<AtomicBool>);

impl AuditSigner for SwitchableAuditSigner {
    fn key_id(&self) -> Token {
        token("audit-key")
    }

    fn sign(&self, message: &[u8]) -> Result<Base64UrlBytes, String> {
        if self.0.load(Ordering::SeqCst) {
            Err("forced authority audit failure".into())
        } else {
            Ok(Base64UrlBytes::from_bytes(&Sha256::digest(message)))
        }
    }

    fn verify(
        &self,
        key_id: &Token,
        message: &[u8],
        signature: &Base64UrlBytes,
    ) -> Result<(), String> {
        if key_id == &self.key_id() && signature.decode() == Sha256::digest(message).as_slice() {
            Ok(())
        } else {
            Err("audit signature mismatch".into())
        }
    }
}

struct TestProofVerifier {
    fields: Vec<Token>,
}

struct BlockingProofVerifier {
    entered: Arc<Barrier>,
    release: Arc<Barrier>,
}

impl AssuranceVerifier for BlockingProofVerifier {
    fn capability(&self) -> VerifierCapability {
        VerifierCapability {
            verifier_id: token("test-proof"),
            artifact_digest: digest(2),
            assurance: ClaimAssuranceLevel::ProofVerified,
            established_fields: authority_fields(),
        }
    }

    fn verify(&self, claim: &PetalUseClaim, _evidence: Option<&[u8]>) -> Result<(), String> {
        if !matches!(claim.claim_assurance, ClaimAssurance::ProofVerified { .. }) {
            return Err("proof required".into());
        }
        self.entered.wait();
        self.release.wait();
        Ok(())
    }
}

impl AssuranceVerifier for TestProofVerifier {
    fn capability(&self) -> VerifierCapability {
        VerifierCapability {
            verifier_id: token("test-proof"),
            artifact_digest: digest(2),
            assurance: ClaimAssuranceLevel::ProofVerified,
            established_fields: self.fields.clone(),
        }
    }

    fn verify(&self, claim: &PetalUseClaim, evidence: Option<&[u8]>) -> Result<(), String> {
        if evidence != Some(b"proof-evidence".as_slice()) {
            return Err("proof evidence was not forwarded intact".into());
        }
        match &claim.claim_assurance {
            ClaimAssurance::ProofVerified { proof_digest, .. } if proof_digest == &digest(3) => {
                Ok(())
            }
            _ => Err("proof does not bind the reviewed claim".into()),
        }
    }
}

fn authority_fields() -> Vec<Token> {
    [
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
    ]
    .into_iter()
    .map(token)
    .collect()
}

struct Harness {
    authority: BrokerAuthority,
    journal: Arc<BrokerJournal>,
    policy_key: SigningKey,
    installer_key: SigningKey,
    ceremony_key: SigningKey,
    revocation_key: SigningKey,
    wallet: Token,
}

impl Harness {
    fn new() -> Self {
        Self::new_with_verifiers(vec![])
    }

    fn new_with_verifiers(verifiers: Vec<Arc<dyn AssuranceVerifier>>) -> Self {
        Self::build(None, verifiers)
    }

    /// A file-backed harness at `directory`, so a test can drop it and open
    /// the same stores again. The policy is installed only on the first
    /// open; a reopen finds it persisted.
    fn open_at(directory: &std::path::Path) -> Self {
        Self::build(Some(directory), vec![])
    }

    fn build(
        directory: Option<&std::path::Path>,
        verifiers: Vec<Arc<dyn AssuranceVerifier>>,
    ) -> Self {
        let policy_key = SigningKey::from_bytes(&[1; 32]);
        let installer_key = SigningKey::from_bytes(&[2; 32]);
        let ceremony_key = SigningKey::from_bytes(&[3; 32]);
        let revocation_key = SigningKey::from_bytes(&[4; 32]);
        let wallet = token("wallet-1");
        // Authority state lives in the journal, so a home is new exactly when
        // its journal does not exist yet. The legacy `authority.sqlite` is
        // only a migration source and is never created, so it cannot say.
        let first_open =
            directory.is_none_or(|directory| !directory.join("journal.sqlite").exists());
        let journal = Arc::new(match directory {
            None => BrokerJournal::open_in_memory(Arc::new(TestAuditSigner)).expect("journal"),
            Some(directory) => {
                BrokerJournal::open(directory.join("journal.sqlite"), Arc::new(TestAuditSigner))
                    .expect("journal")
            }
        });
        let mut policy_keys = BTreeMap::new();
        policy_keys.insert(
            wallet.as_str().to_owned(),
            (token("policy-key"), policy_key.verifying_key()),
        );
        let registry = AssuranceRegistry::compiled(verifiers).unwrap();
        let authority = match directory {
            None => BrokerAuthority::open_in_memory(
                journal.clone(),
                policy_keys,
                token("installer-key"),
                installer_key.verifying_key(),
                token("ceremony-key"),
                ceremony_key.verifying_key(),
                token("revocation-key"),
                revocation_key.verifying_key(),
                registry,
            )
            .unwrap(),
            Some(directory) => BrokerAuthority::open(
                directory.join("authority.sqlite"),
                journal.clone(),
                policy_keys,
                token("installer-key"),
                installer_key.verifying_key(),
                token("ceremony-key"),
                ceremony_key.verifying_key(),
                token("revocation-key"),
                revocation_key.verifying_key(),
                registry,
            )
            .unwrap(),
        };
        let harness = Self {
            authority,
            journal,
            policy_key,
            installer_key,
            ceremony_key,
            revocation_key,
            wallet,
        };
        if first_open {
            harness
                .authority
                .install_policy(&harness.policy_snapshot(1))
                .unwrap();
        }
        harness
    }

    fn policy_snapshot(&self, version: u64) -> SignedPolicySnapshot {
        let policy = CanonicalWalletPolicy {
            wallet_id: self.wallet.clone(),
            maximum_approval_lifetime_ms: 100_000,
            allowed_petal_packages: vec![digest(9)],
            allowed_destinations: vec![
                PolicyDestination {
                    chain: token("ethereum"),
                    destination: "0xrecipient".into(),
                },
                PolicyDestination {
                    chain: token("solana"),
                    destination: solana_destination(),
                },
            ],
            required_verifiers: vec![],
            clear_signing: None,
        };
        signed_policy_snapshot(self, version, &policy)
    }

    fn provenance(&self) -> ProvenanceRecord {
        let mut record = ProvenanceRecord {
            package_display_name: None,
            subject: ProvenanceSubject::Petal {
                package_hash: digest(9),
                route: "/sign".into(),
            },
            publisher: token("publisher"),
            petal_lineage: Some(PetalLineageMembership {
                lineage_id: "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                release_sequence: DecimalU64::new(1),
                predecessor_package_hashes: vec![],
                controller_key_id: token("controller-key"),
                controller_signature: Base64UrlBytes::from_bytes(&[1]),
                active: true,
            }),
            operation_classes: vec![
                ProvenanceOperationClass {
                    zero_spend: false,
                    economic_effects_schema: None,
                    operation_class: token("transfer"),
                    fee_asset: Some(PolicyAsset {
                        chain: token("ethereum"),
                        asset: "eth".into(),
                    }),
                },
                ProvenanceOperationClass {
                    zero_spend: false,
                    economic_effects_schema: None,
                    operation_class: token("authenticate"),
                    fee_asset: None,
                },
            ],
            installer_key_id: token("installer-key"),
            installer_signature: Base64UrlBytes::from_bytes(&[]),
        };
        sign_zeroed(
            &mut record,
            |value| &mut value.installer_signature,
            PROVENANCE_DOMAIN,
            &self.installer_key,
        );
        record
    }

    fn system_provenance(&self) -> ProvenanceRecord {
        let mut record = ProvenanceRecord {
            package_display_name: None,
            subject: ProvenanceSubject::System {
                component_id: token("cli"),
                operation_class: token("sign"),
            },
            publisher: token("publisher"),
            petal_lineage: None,
            operation_classes: vec![ProvenanceOperationClass {
                zero_spend: false,
                economic_effects_schema: None,
                operation_class: token("sign"),
                fee_asset: None,
            }],
            installer_key_id: token("installer-key"),
            installer_signature: Base64UrlBytes::from_bytes(&[]),
        };
        sign_zeroed(
            &mut record,
            |value| &mut value.installer_signature,
            PROVENANCE_DOMAIN,
            &self.installer_key,
        );
        record
    }

    fn solana_provenance(&self) -> ProvenanceRecord {
        let mut record = ProvenanceRecord {
            package_display_name: None,
            subject: ProvenanceSubject::System {
                component_id: token("bloom-machine"),
                operation_class: token("solana.transfer.confirm"),
            },
            publisher: token("bloom-installer"),
            petal_lineage: None,
            operation_classes: vec![ProvenanceOperationClass {
                zero_spend: false,
                economic_effects_schema: None,
                operation_class: token("solana.native-transfer"),
                fee_asset: Some(PolicyAsset {
                    chain: token("solana"),
                    asset: "native".into(),
                }),
            }],
            installer_key_id: token("installer-key"),
            installer_signature: Base64UrlBytes::from_bytes(&[]),
        };
        sign_zeroed(
            &mut record,
            |value| &mut value.installer_signature,
            PROVENANCE_DOMAIN,
            &self.installer_key,
        );
        record
    }

    fn activate(&self, terms: &SealedApprovalTerms, provenance: Option<&ProvenanceRecord>) {
        let review = digest(7);
        self.authority
            .install_provenance(provenance.expect("test approval provenance"))
            .unwrap();
        let approval_id = self.authority.prepare_approval(terms, &review).unwrap();
        let grant = self.signed_grant(terms, approval_id, operation(3));
        self.authority.activate_approval(&grant, 1_500).unwrap();
        self.authority.activate_approval(&grant, 1_500).unwrap();
    }

    fn activate_with_system_claim(
        &self,
        terms: &SealedApprovalTerms,
        provenance: &ProvenanceRecord,
        claim: &SystemUseClaim,
    ) {
        let review = digest(7);
        self.authority.install_provenance(provenance).unwrap();
        let claim_digest =
            Digest32::from_bytes(Sha256::digest(serde_jcs::to_vec(claim).unwrap()).into());
        let approval_id = self
            .authority
            .prepare_approval_with_claim(terms, &review, Some(&claim_digest))
            .unwrap();
        let grant = self.signed_grant(terms, approval_id, operation(3));
        self.authority.activate_approval(&grant, 1_500).unwrap();
    }

    fn signed_grant(
        &self,
        terms: &SealedApprovalTerms,
        approval_id: Digest32,
        activation_operation_id: OperationId,
    ) -> CeremonyApprovalGrant {
        let mut grant = CeremonyApprovalGrant {
            activation_operation_id,
            approval_id: approval_id.clone(),
            approval_digest: approval_id,
            review_manifest_digest: digest(7),
            replacement_approval_id: terms.renewal_of.clone(),
            wallet_revocation_epoch: terms.wallet_revocation_epoch.get(),
            issued_at_ms: 1_000,
            expires_at_ms: 2_000,
            ceremony_key_id: token("ceremony-key"),
            ceremony_signature: Base64UrlBytes::from_bytes(&[]),
        };
        sign_zeroed(
            &mut grant,
            |value| &mut value.ceremony_signature,
            CEREMONY_DOMAIN,
            &self.ceremony_key,
        );
        grant
    }
}

#[test]
fn ac18_wallet_delete_fails_closed_under_audit_degradation() {
    let harness = Harness::new();
    let baseline = harness
        .authority
        .policy_snapshot(&harness.wallet)
        .expect("baseline policy");
    let mut receipt = CustodyResult {
        surface: Some(bloom_broker_api::CeremonySurfaceRef {
            surface_id: Token::new("local").unwrap(),
            identity_digest: digest(91),
        }),
        credential_authority_generation: Some(DecimalU64::new(0)),
        ceremony_kind: CeremonyKind::WalletDelete,
        custody_operation_id: operation(90),
        public_status: CeremonyState::Completed,
        wallet_id: Some(harness.wallet.clone()),
        public_key_refs: Vec::new(),
        credential_summaries: Vec::new(),
        initial_policy: None,
        receipt_digest: digest(90),
        encrypted_browser_result: None,
        signer_key_id: token("ceremony-key"),
        signer_signature: Base64UrlBytes::from_bytes(&[]),
    };
    sign_custody_receipt(&mut receipt, &harness.ceremony_key);
    harness.journal.latch_audit_degradation();

    assert!(
        harness
            .authority
            .adopt_custody_receipt(&receipt, 1_000)
            .is_err()
    );
    assert_eq!(
        harness.authority.policy_snapshot(&harness.wallet).unwrap(),
        baseline,
        "audit degradation must not delete the public policy projection"
    );
}

#[test]
fn ac18_forced_authority_audit_write_failure_rolls_back_quota_effect() {
    let fail = Arc::new(AtomicBool::new(true));
    let journal = Arc::new(
        BrokerJournal::open_in_memory(Arc::new(SwitchableAuditSigner(fail.clone()))).unwrap(),
    );
    let authority = BrokerAuthority::open_in_memory(
        journal.clone(),
        BTreeMap::new(),
        token("installer-key"),
        SigningKey::from_bytes(&[2; 32]).verifying_key(),
        token("ceremony-key"),
        SigningKey::from_bytes(&[3; 32]).verifying_key(),
        token("revocation-key"),
        SigningKey::from_bytes(&[4; 32]).verifying_key(),
        AssuranceRegistry::compiled(vec![]).unwrap(),
    )
    .unwrap();

    assert!(
        authority
            .consume_mutation_quota("machine-501", 1_000, 60_000, 1)
            .is_err()
    );
    assert!(journal.audit_entries().unwrap().is_empty());

    fail.store(false, Ordering::SeqCst);
    authority
        .consume_mutation_quota("machine-501", 1_000, 60_000, 1)
        .unwrap();
    assert_eq!(journal.audit_entries().unwrap().len(), 1);
    assert!(
        authority
            .consume_mutation_quota("machine-501", 1_001, 60_000, 1)
            .is_err(),
        "the failed audited mutation must not have consumed quota"
    );
}

/// Authority state lives in the journal; the legacy store exists only as a
/// migration source. Creating an empty one puts a plausible-looking but always
/// empty database exactly where someone debugging authority state looks first.
#[test]
fn a_home_with_nothing_to_migrate_grows_no_legacy_authority_file() {
    let directory = tempfile::tempdir().unwrap();
    let journal_path = directory.path().join("journal.sqlite");
    let legacy_path = directory.path().join("authority.sqlite");

    let journal =
        Arc::new(BrokerJournal::open(&journal_path, Arc::new(TestAuditSigner)).expect("journal"));
    let authority = BrokerAuthority::open(
        &legacy_path,
        journal,
        BTreeMap::new(),
        token("installer-key"),
        SigningKey::from_bytes(&[2; 32]).verifying_key(),
        token("ceremony-key"),
        SigningKey::from_bytes(&[3; 32]).verifying_key(),
        token("revocation-key"),
        SigningKey::from_bytes(&[4; 32]).verifying_key(),
        AssuranceRegistry::compiled(vec![]).unwrap(),
    )
    .unwrap();

    assert!(
        !legacy_path.exists(),
        "opening a fresh home must not create an empty legacy authority store"
    );
    drop(authority);
}

/// Legacy authority files with nothing to migrate open, and are left exactly
/// as they were, with no migration recorded. Every release before this one
/// created the file on every start and never wrote to it, so an empty file is
/// the shape most upgraded homes have; only the `policies` check keeps them
/// starting. An empty database, or one with other tables only, has nothing to
/// migrate either.
#[test]
fn a_legacy_authority_file_without_policies_is_left_untouched() {
    let directory = tempfile::tempdir().unwrap();
    fn older_release(path: &std::path::Path) {
        std::fs::write(path, b"").unwrap();
    }
    fn empty_database(path: &std::path::Path) {
        rusqlite::Connection::open(path)
            .unwrap()
            .execute_batch("PRAGMA user_version = 1;")
            .unwrap();
    }
    fn other_tables(path: &std::path::Path) {
        rusqlite::Connection::open(path)
            .unwrap()
            .execute_batch("CREATE TABLE ceremony_sessions(ceremony_id TEXT PRIMARY KEY);")
            .unwrap();
    }
    let shapes = [
        (
            "an older release's empty file",
            older_release as fn(&std::path::Path),
        ),
        ("an empty database", empty_database),
        ("a file with other tables only", other_tables),
    ];

    for (index, (shape, write)) in shapes.into_iter().enumerate() {
        let legacy_path = directory.path().join(format!("authority-{index}.sqlite"));
        write(&legacy_path);
        let before = std::fs::read(&legacy_path).unwrap();
        let journal = Arc::new(
            BrokerJournal::open(
                directory.path().join(format!("journal-{index}.sqlite")),
                Arc::new(TestAuditSigner),
            )
            .unwrap(),
        );

        let authority = BrokerAuthority::open(
            &legacy_path,
            journal.clone(),
            BTreeMap::new(),
            token("installer-key"),
            SigningKey::from_bytes(&[2; 32]).verifying_key(),
            token("ceremony-key"),
            SigningKey::from_bytes(&[3; 32]).verifying_key(),
            token("revocation-key"),
            SigningKey::from_bytes(&[4; 32]).verifying_key(),
            AssuranceRegistry::compiled(vec![]).unwrap(),
        )
        .unwrap_or_else(|error| panic!("{shape} means nothing to migrate: {error}"));
        drop(authority);

        assert_eq!(
            std::fs::read(&legacy_path).unwrap(),
            before,
            "{shape} must not be written to"
        );
        assert!(
            !journal
                .audit_entries()
                .unwrap()
                .iter()
                .any(|entry| entry.event_type == "storage.authority_migrated"),
            "{shape} must not record a migration"
        );
    }
}

#[cfg(unix)]
fn open_authority_at(
    legacy_path: &std::path::Path,
    journal_path: &std::path::Path,
) -> Result<BrokerAuthority, bloom_broker::authority::AuthorityError> {
    let journal =
        Arc::new(BrokerJournal::open(journal_path, Arc::new(TestAuditSigner)).expect("journal"));
    BrokerAuthority::open(
        legacy_path,
        journal,
        BTreeMap::new(),
        token("installer-key"),
        SigningKey::from_bytes(&[2; 32]).verifying_key(),
        token("ceremony-key"),
        SigningKey::from_bytes(&[3; 32]).verifying_key(),
        token("revocation-key"),
        SigningKey::from_bytes(&[4; 32]).verifying_key(),
        AssuranceRegistry::compiled(vec![]).unwrap(),
    )
}

/// A legacy store reached through a symlink whose target is missing is not
/// "nothing to migrate": the entry is there, its state is not. Starting
/// without it would drop the authority state the upgrade was meant to carry
/// over, so startup fails and no empty store is created at the target.
///
/// The target's directory exists, as for a mounted volume whose file is
/// gone. Inside a missing directory the open could not create the file
/// anyway, and the last assertion would hold whatever the code did.
#[cfg(unix)]
#[test]
fn a_dangling_legacy_store_symlink_fails_startup_instead_of_skipping_migration() {
    let directory = tempfile::tempdir().unwrap();
    let journal_path = directory.path().join("journal.sqlite");
    let legacy_path = directory.path().join("authority.sqlite");
    let volume = directory.path().join("mounted-volume");
    std::fs::create_dir(&volume).unwrap();
    let target = volume.join("authority.sqlite");
    std::os::unix::fs::symlink(&target, &legacy_path).unwrap();

    let error = open_authority_at(&legacy_path, &journal_path)
        .err()
        .expect("a dangling legacy store symlink must fail startup");
    assert!(
        error.to_string().contains("authority.sqlite"),
        "the error must name the legacy store: {error}"
    );
    assert!(
        !target.exists(),
        "a missing target must not be created by the open"
    );
}

/// A missing directory in the configured path is a misconfiguration, not a
/// home with nothing to migrate: the store the Broker was told to carry over
/// can never be found there. Startup fails and nothing is created.
#[cfg(unix)]
#[test]
fn a_missing_legacy_store_directory_fails_startup_instead_of_skipping_migration() {
    let directory = tempfile::tempdir().unwrap();
    let journal_path = directory.path().join("journal.sqlite");
    let legacy_path = directory
        .path()
        .join("no-such-dir")
        .join("authority.sqlite");

    let error = open_authority_at(&legacy_path, &journal_path)
        .err()
        .expect("a legacy store path inside a missing directory must fail startup");
    assert!(
        error.to_string().contains("no-such-dir"),
        "the error must name the missing directory: {error}"
    );
    assert!(!legacy_path.parent().unwrap().exists());
}

/// Only a missing entry means there is nothing to migrate. When the entry
/// cannot be inspected at all, because a component of the path is a file or
/// a symlink loop, the Broker cannot tell whether a store is there, and
/// reading that as "absent" would skip the migration. Startup fails instead.
#[cfg(unix)]
#[test]
fn an_uninspectable_legacy_store_path_fails_startup_instead_of_skipping_migration() {
    let directory = tempfile::tempdir().unwrap();
    let plain_file = directory.path().join("plain-file");
    std::fs::write(&plain_file, b"not a directory").unwrap();
    let looping = directory.path().join("loop");
    std::os::unix::fs::symlink(&looping, &looping).unwrap();

    for (index, parent) in [&plain_file, &looping].into_iter().enumerate() {
        let legacy_path = parent.join("authority.sqlite");
        let journal_path = directory.path().join(format!("journal-{index}.sqlite"));
        let error = open_authority_at(&legacy_path, &journal_path)
            .err()
            .unwrap_or_else(|| panic!("{} must fail startup", legacy_path.display()));
        assert!(
            error
                .to_string()
                .contains("cannot tell whether the legacy authority store"),
            "{error}"
        );
    }
}

/// A directory the Broker may not search hides whether a store is there, so
/// startup fails rather than reading the store as absent. Root can search any
/// directory, so the case cannot be set up as root and is skipped there.
#[cfg(unix)]
#[test]
fn a_legacy_store_in_an_unsearchable_directory_fails_startup() {
    use std::os::unix::fs::PermissionsExt as _;
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: root can search a mode 000 directory");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let locked = directory.path().join("locked");
    std::fs::create_dir(&locked).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

    let result = open_authority_at(
        &locked.join("authority.sqlite"),
        &directory.path().join("journal.sqlite"),
    );
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();

    let error = result
        .err()
        .expect("a legacy store in an unsearchable directory must fail startup");
    assert!(
        error
            .to_string()
            .contains("cannot tell whether the legacy authority store"),
        "{error}"
    );
}

/// The symlink itself is not the problem: a legacy store that is reachable
/// through one opens and migrates exactly as a regular file does.
#[cfg(unix)]
#[test]
fn a_legacy_store_reached_through_a_symlink_is_migrated() {
    let directory = tempfile::tempdir().unwrap();
    let journal_path = directory.path().join("journal.sqlite");
    let target = directory.path().join("volume").join("authority.sqlite");
    seed_legacy_store(&target);
    let legacy_path = directory.path().join("authority.sqlite");
    std::os::unix::fs::symlink(&target, &legacy_path).unwrap();

    let authority = open_authority_at(&legacy_path, &journal_path)
        .expect("a legacy store behind a live symlink must open");
    drop(authority);

    assert_eq!(
        migrated_quota(&journal_path),
        "2",
        "the legacy row must be carried over through the symlink"
    );
}

/// The migration attaches the legacy store through a `file:` URI, where `%`,
/// `?` and `#` are syntax. A store whose path contains them must still be the
/// one that is attached, as must one whose path has a space, `+` or non-ASCII
/// text, which a form-style encoder would rewrite.
#[cfg(unix)]
#[test]
fn a_legacy_store_whose_path_contains_uri_syntax_is_migrated() {
    let directory = tempfile::tempdir().unwrap();
    let journal_path = directory.path().join("journal.sqlite");
    let legacy_path = directory
        .path()
        .join("odd %41?#+é dir")
        .join("authority.sqlite");
    seed_legacy_store(&legacy_path);

    let authority = open_authority_at(&legacy_path, &journal_path)
        .expect("a legacy store at an unusual path must open");
    drop(authority);

    assert_eq!(migrated_quota(&journal_path), "2");
}

/// Writes a legacy authority store with the old schema and one row that a
/// migration has to carry over.
#[cfg(unix)]
fn seed_legacy_store(path: &std::path::Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let legacy = rusqlite::Connection::open(path).unwrap();
    legacy
        .execute_batch(
            "CREATE TABLE policies(wallet_id TEXT PRIMARY KEY, version TEXT NOT NULL, digest TEXT NOT NULL, snapshot_jcs TEXT NOT NULL, policy_jcs TEXT NOT NULL);
             CREATE TABLE wallet_epochs(wallet_id TEXT PRIMARY KEY, epoch TEXT NOT NULL, reconciled INTEGER NOT NULL);
             CREATE TABLE provenance_catalog(subject_jcs TEXT PRIMARY KEY, record_digest TEXT NOT NULL, record_jcs TEXT NOT NULL);
             CREATE TABLE mutation_quota(principal TEXT PRIMARY KEY, window_started_ms TEXT NOT NULL, mutations TEXT NOT NULL);
             CREATE TABLE signer_approval_tombstones(approval_id TEXT PRIMARY KEY, wallet_id TEXT NOT NULL, tombstone_jcs TEXT NOT NULL);
             CREATE TABLE pending_petal_key_scopes(custody_operation_id TEXT PRIMARY KEY, scope_digest TEXT NOT NULL, scope_jcs TEXT NOT NULL);
             CREATE TABLE petal_key_scopes(key_ref_jcs TEXT PRIMARY KEY, scope_digest TEXT NOT NULL, scope_jcs TEXT NOT NULL, activated_at_ms TEXT NOT NULL, expires_at_ms TEXT NOT NULL, custody_receipt_digest TEXT NOT NULL);
             INSERT INTO mutation_quota VALUES ('linked-principal', '100', '2');",
        )
        .unwrap();
}

/// The `linked-principal` row from [`seed_legacy_store`], read back from the
/// journal it was migrated into.
#[cfg(unix)]
fn migrated_quota(journal_path: &std::path::Path) -> String {
    rusqlite::Connection::open(journal_path)
        .unwrap()
        .query_row(
            "SELECT mutations FROM mutation_quota WHERE principal='linked-principal'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn ac18_authority_reads_survive_latched_audit_tamper_while_mutations_fail() {
    let directory = tempfile::tempdir().unwrap();
    let journal_path = directory.path().join("journal.sqlite");
    let authority_path = directory.path().join("authority.sqlite");
    let open = || {
        let journal = Arc::new(
            BrokerJournal::open(&journal_path, Arc::new(TestAuditSigner)).expect("journal"),
        );
        let authority = BrokerAuthority::open(
            &authority_path,
            journal.clone(),
            BTreeMap::new(),
            token("installer-key"),
            SigningKey::from_bytes(&[2; 32]).verifying_key(),
            token("ceremony-key"),
            SigningKey::from_bytes(&[3; 32]).verifying_key(),
            token("revocation-key"),
            SigningKey::from_bytes(&[4; 32]).verifying_key(),
            AssuranceRegistry::compiled(vec![]).unwrap(),
        )
        .unwrap();
        (journal, authority)
    };
    let (journal, authority) = open();
    authority
        .consume_mutation_quota("machine-501", 1_000, 60_000, 2)
        .unwrap();
    drop(authority);
    drop(journal);

    rusqlite::Connection::open(&journal_path)
        .unwrap()
        .execute(
            "UPDATE audit_chain SET signing_key_id='foreign-key' WHERE sequence=0",
            [],
        )
        .unwrap();
    let (degraded_journal, degraded_authority) = open();
    assert!(degraded_journal.audit_degraded());
    assert_eq!(
        degraded_authority
            .wallet_epoch(&token("wallet-read-only"))
            .unwrap(),
        0
    );
    assert!(
        degraded_authority
            .consume_mutation_quota("machine-501", 1_001, 60_000, 2)
            .is_err()
    );
}

#[test]
fn ac18_populated_authority_migration_is_atomic_idempotent_and_retains_source() {
    let directory = tempfile::tempdir().unwrap();
    let legacy_path = directory.path().join("legacy-authority.sqlite");
    let journal_path = directory.path().join("journal.sqlite");
    let legacy = rusqlite::Connection::open(&legacy_path).unwrap();
    legacy
        .execute_batch(
            "CREATE TABLE policies(wallet_id TEXT PRIMARY KEY, version TEXT NOT NULL, digest TEXT NOT NULL, snapshot_jcs TEXT NOT NULL, policy_jcs TEXT NOT NULL);
             CREATE TABLE wallet_epochs(wallet_id TEXT PRIMARY KEY, epoch TEXT NOT NULL, reconciled INTEGER NOT NULL);
             CREATE TABLE provenance_catalog(subject_jcs TEXT PRIMARY KEY, record_digest TEXT NOT NULL, record_jcs TEXT NOT NULL);
             CREATE TABLE mutation_quota(principal TEXT PRIMARY KEY, window_started_ms TEXT NOT NULL, mutations TEXT NOT NULL);
             CREATE TABLE signer_approval_tombstones(approval_id TEXT PRIMARY KEY, wallet_id TEXT NOT NULL, tombstone_jcs TEXT NOT NULL);
             CREATE TABLE pending_petal_key_scopes(custody_operation_id TEXT PRIMARY KEY, scope_digest TEXT NOT NULL, scope_jcs TEXT NOT NULL);
             CREATE TABLE petal_key_scopes(key_ref_jcs TEXT PRIMARY KEY, scope_digest TEXT NOT NULL, scope_jcs TEXT NOT NULL, activated_at_ms TEXT NOT NULL, expires_at_ms TEXT NOT NULL, custody_receipt_digest TEXT NOT NULL);
             INSERT INTO mutation_quota VALUES ('legacy-principal', '100', '2');",
        )
        .unwrap();
    drop(legacy);
    let source_before = std::fs::read(&legacy_path).unwrap();

    let failed_target_path = directory.path().join("failed-journal.sqlite");
    let fail = Arc::new(AtomicBool::new(false));
    let failed_journal = Arc::new(
        BrokerJournal::open(
            &failed_target_path,
            Arc::new(SwitchableAuditSigner(fail.clone())),
        )
        .unwrap(),
    );
    fail.store(true, Ordering::SeqCst);
    assert!(
        BrokerAuthority::open(
            &legacy_path,
            failed_journal.clone(),
            BTreeMap::new(),
            token("installer-key"),
            SigningKey::from_bytes(&[2; 32]).verifying_key(),
            token("ceremony-key"),
            SigningKey::from_bytes(&[3; 32]).verifying_key(),
            token("revocation-key"),
            SigningKey::from_bytes(&[4; 32]).verifying_key(),
            AssuranceRegistry::compiled(vec![]).unwrap(),
        )
        .is_err()
    );
    let failed_target = rusqlite::Connection::open(&failed_target_path).unwrap();
    assert_eq!(
        failed_target
            .query_row("SELECT COUNT(*) FROM mutation_quota", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        failed_target
            .query_row("SELECT COUNT(*) FROM broker_store_migrations", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        0
    );
    assert!(failed_journal.audit_entries().unwrap().is_empty());
    assert_eq!(std::fs::read(&legacy_path).unwrap(), source_before);
    drop(failed_target);
    drop(failed_journal);

    let open = || {
        let journal =
            Arc::new(BrokerJournal::open(&journal_path, Arc::new(TestAuditSigner)).unwrap());
        let authority = BrokerAuthority::open(
            &legacy_path,
            journal.clone(),
            BTreeMap::new(),
            token("installer-key"),
            SigningKey::from_bytes(&[2; 32]).verifying_key(),
            token("ceremony-key"),
            SigningKey::from_bytes(&[3; 32]).verifying_key(),
            token("revocation-key"),
            SigningKey::from_bytes(&[4; 32]).verifying_key(),
            AssuranceRegistry::compiled(vec![]).unwrap(),
        )
        .unwrap();
        (journal, authority)
    };
    let (journal, authority) = open();
    assert!(
        authority
            .consume_mutation_quota("legacy-principal", 101, 1_000, 2)
            .is_err()
    );
    assert_eq!(std::fs::read(&legacy_path).unwrap(), source_before);
    let migration_events = journal
        .audit_entries()
        .unwrap()
        .into_iter()
        .filter(|entry| entry.event_type == "storage.authority_migrated")
        .count();
    assert_eq!(migration_events, 1);
    drop(authority);
    drop(journal);
    let (journal, _authority) = open();
    assert_eq!(
        journal
            .audit_entries()
            .unwrap()
            .into_iter()
            .filter(|entry| entry.event_type == "storage.authority_migrated")
            .count(),
        1
    );

    let conflict_legacy_path = directory.path().join("conflict-authority.sqlite");
    std::fs::copy(&legacy_path, &conflict_legacy_path).unwrap();
    let target = rusqlite::Connection::open(&journal_path).unwrap();
    target
        .execute(
            "INSERT OR REPLACE INTO mutation_quota VALUES ('legacy-principal', '999', '9')",
            [],
        )
        .unwrap();
    drop(target);
    let journal = Arc::new(BrokerJournal::open(&journal_path, Arc::new(TestAuditSigner)).unwrap());
    assert!(
        BrokerAuthority::open(
            &conflict_legacy_path,
            journal.clone(),
            BTreeMap::new(),
            token("installer-key"),
            SigningKey::from_bytes(&[2; 32]).verifying_key(),
            token("ceremony-key"),
            SigningKey::from_bytes(&[3; 32]).verifying_key(),
            token("revocation-key"),
            SigningKey::from_bytes(&[4; 32]).verifying_key(),
            AssuranceRegistry::compiled(vec![]).unwrap(),
        )
        .is_err()
    );
    let target = rusqlite::Connection::open(&journal_path).unwrap();
    let marker: i64 = target
        .query_row(
            "SELECT COUNT(*) FROM broker_store_migrations WHERE source_kind='authority' AND source_path=?1",
            [conflict_legacy_path.to_string_lossy().as_ref()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(marker, 0);
}

#[test]
fn active_approval_survives_broker_authority_and_journal_restart() {
    let fixture = Harness::new();
    let directory = tempfile::tempdir().unwrap();
    let authority_path = directory.path().join("authority.sqlite");
    let journal_path = directory.path().join("journal.sqlite");
    let policy_snapshot = fixture.policy_snapshot(1);
    let provenance = fixture.system_provenance();
    let terms = exact_terms(&fixture, b"restart-persistent approval");
    let approval_id = terms.approval_id().unwrap();

    let open = || {
        let journal = Arc::new(
            BrokerJournal::open(&journal_path, Arc::new(TestAuditSigner)).expect("journal"),
        );
        let mut policy_keys = BTreeMap::new();
        policy_keys.insert(
            fixture.wallet.as_str().to_owned(),
            (token("policy-key"), fixture.policy_key.verifying_key()),
        );
        BrokerAuthority::open(
            &authority_path,
            journal,
            policy_keys,
            token("installer-key"),
            fixture.installer_key.verifying_key(),
            token("ceremony-key"),
            fixture.ceremony_key.verifying_key(),
            token("revocation-key"),
            fixture.revocation_key.verifying_key(),
            AssuranceRegistry::compiled(vec![]).unwrap(),
        )
        .expect("authority")
    };

    {
        let authority = open();
        authority.install_policy(&policy_snapshot).unwrap();
        authority.install_provenance(&provenance).unwrap();
        authority.prepare_approval(&terms, &digest(7)).unwrap();
        authority
            .activate_approval(
                &fixture.signed_grant(&terms, approval_id.clone(), operation(3)),
                1_500,
            )
            .unwrap();
        assert_eq!(
            authority
                .approval_public_status(&approval_id)
                .unwrap()
                .state,
            bloom_broker_api::ApprovalLifecycleState::Active
        );
    }

    let restarted = open();
    assert_eq!(restarted.approval_terms(&approval_id).unwrap(), Some(terms));
    assert_eq!(
        restarted
            .approval_public_status(&approval_id)
            .unwrap()
            .state,
        bloom_broker_api::ApprovalLifecycleState::Active
    );
}

#[test]
fn signed_policy_is_canonical_monotonic_and_frozen() {
    let harness = Harness::new();
    harness
        .authority
        .install_policy(&harness.policy_snapshot(1))
        .expect("an identical authenticated policy reread is idempotent");
    let mut forged = harness.policy_snapshot(2);
    forged.policy_digest = digest(6);
    assert!(harness.authority.install_policy(&forged).is_err());

    let terms = exact_terms(&harness, b"approved");
    let provenance = harness.system_provenance();
    harness.activate(&terms, Some(&provenance));
    harness
        .authority
        .install_policy(&harness.policy_snapshot(2))
        .unwrap();
    let input = exact_input(&harness, &terms, operation(10), b"approved");
    assert!(
        error_code(harness.authority.authorize(&input).unwrap_err())
            .contains("POLICY_SNAPSHOT_MISMATCH")
    );
}

#[test]
fn initial_policy_adoption_requires_outer_receipt_and_does_not_poison_key_pin() {
    let harness = Harness::new();
    let wallet = token("new-wallet");
    let rejected_key = SigningKey::from_bytes(&[41; 32]);
    let accepted_key = SigningKey::from_bytes(&[42; 32]);

    let mut invalid_snapshot =
        initial_policy_snapshot(&wallet, &rejected_key, token("rejected-policy-key"));
    invalid_snapshot.signer_signature = Base64UrlBytes::from_bytes(&[0; 64]);
    assert!(
        harness
            .authority
            .install_initial_policy(&invalid_snapshot)
            .is_err()
    );

    let accepted_snapshot =
        initial_policy_snapshot(&wallet, &accepted_key, token("accepted-policy-key"));
    let mut receipt = CustodyResult {
        surface: Some(bloom_broker_api::CeremonySurfaceRef {
            surface_id: Token::new("local").unwrap(),
            identity_digest: digest(91),
        }),
        credential_authority_generation: Some(DecimalU64::new(0)),
        ceremony_kind: CeremonyKind::WalletRegistration,
        custody_operation_id: operation(91),
        public_status: CeremonyState::Completed,
        wallet_id: Some(wallet.clone()),
        public_key_refs: Vec::new(),
        credential_summaries: Vec::new(),
        initial_policy: Some(accepted_snapshot.clone()),
        receipt_digest: digest(92),
        encrypted_browser_result: None,
        signer_key_id: token("ceremony-key"),
        signer_signature: Base64UrlBytes::from_bytes(&[]),
    };
    sign_custody_receipt(&mut receipt, &harness.ceremony_key);

    let mut tampered = receipt.clone();
    tampered.receipt_digest = digest(93);
    assert!(
        harness
            .authority
            .adopt_custody_receipt(&tampered, 1_000)
            .is_err()
    );
    assert!(harness.authority.policy_snapshot(&wallet).is_err());

    let mut wrong_kind = receipt.clone();
    wrong_kind.ceremony_kind = CeremonyKind::CredentialAdd;
    sign_custody_receipt(&mut wrong_kind, &harness.ceremony_key);
    assert!(
        harness
            .authority
            .adopt_custody_receipt(&wrong_kind, 1_000)
            .is_err()
    );
    assert!(harness.authority.policy_snapshot(&wallet).is_err());

    harness
        .authority
        .adopt_custody_receipt(&receipt, 1_000)
        .unwrap();
    assert_eq!(
        harness.authority.policy_snapshot(&wallet).unwrap(),
        accepted_snapshot
    );
    harness
        .authority
        .adopt_custody_receipt(&receipt, 1_000)
        .unwrap();
}

#[test]
fn lineage_only_petal_record_loads_but_cannot_prepare_approval() {
    let harness = Harness::new();
    let mut record = harness.provenance();
    record.subject = ProvenanceSubject::Petal {
        package_hash: digest(9),
        route: "__lineage__".into(),
    };
    record.operation_classes.clear();
    record.installer_signature = Base64UrlBytes::from_bytes(&[]);
    sign_zeroed(
        &mut record,
        |value| &mut value.installer_signature,
        PROVENANCE_DOMAIN,
        &harness.installer_key,
    );
    let catalog = ProvenanceCatalog {
        schema: PROVENANCE_CATALOG_SCHEMA.into(),
        records: vec![record.clone()],
    };
    catalog.validate_shape().unwrap();
    harness
        .authority
        .synchronize_provenance_catalog(&catalog)
        .expect("lineage-only catalog record loads");
    harness
        .authority
        .install_provenance(&record)
        .expect("single-record install also accepts lineage-only metadata");
    let terms = petal_terms(&harness, &record);
    let error = harness
        .authority
        .prepare_approval(&terms, &digest(7))
        .expect_err("no operation class may be approved");
    assert!(error_code(error).contains("PROVENANCE_INVALID"));
}

#[test]
fn petal_scoped_key_is_frozen_to_installer_provenance_and_petal_approvals() {
    let harness = Harness::new();
    let provenance = harness.provenance();
    harness.authority.install_provenance(&provenance).unwrap();
    let scope = PetalKeyScope {
        wallet_id: harness.wallet.clone(),
        parent_key_ref: key_ref(),
        package_hash: digest(9),
        route: "/sign".into(),
        lineage_id: "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        key_slot: token("advisory"),
        allowed_routes: vec!["/other".into(), "/sign".into()],
        allowed_operation_classes: vec![token("transfer")],
        allowed_crypto_suites: vec![CryptoSuite::Secp256k1Sha256Recoverable],
        maximum_lifetime_ms: DecimalU64::new(10_000),
        custody_operation_id: operation(94),
    };
    harness.authority.prepare_petal_key_scope(&scope).unwrap();
    harness
        .authority
        .prepare_petal_key_scope(&scope)
        .expect("an exact custody retry is idempotent");

    let mut rebound = scope.clone();
    rebound.route = "/other".into();
    assert!(
        error_code(
            harness
                .authority
                .prepare_petal_key_scope(&rebound)
                .unwrap_err()
        )
        .contains("PROVENANCE")
    );
    let mut undeclared = scope.clone();
    undeclared.allowed_operation_classes = vec![token("undeclared-purpose")];
    assert!(
        error_code(
            harness
                .authority
                .prepare_petal_key_scope(&undeclared)
                .unwrap_err()
        )
        .contains("PROVENANCE_CLASS_MISMATCH")
    );

    let mut child = key_ref();
    child.locator = "petal-child-1".into();
    child.public_key_fingerprint = digest(95);
    let mut receipt = CustodyResult {
        surface: Some(bloom_broker_api::CeremonySurfaceRef {
            surface_id: Token::new("local").unwrap(),
            identity_digest: digest(91),
        }),
        credential_authority_generation: Some(DecimalU64::new(0)),
        ceremony_kind: CeremonyKind::KeyDerive,
        custody_operation_id: scope.custody_operation_id.clone(),
        public_status: CeremonyState::Succeeded,
        wallet_id: Some(harness.wallet.clone()),
        public_key_refs: vec![child.clone()],
        credential_summaries: vec![],
        initial_policy: None,
        receipt_digest: digest(96),
        encrypted_browser_result: None,
        signer_key_id: token("ceremony-key"),
        signer_signature: Base64UrlBytes::from_bytes(&[]),
    };
    sign_custody_receipt(&mut receipt, &harness.ceremony_key);
    harness
        .authority
        .adopt_custody_receipt(&receipt, 1_000)
        .unwrap();

    let mut non_petal = exact_terms(&harness, b"approved");
    non_petal.key_ref = child.clone();
    assert!(
        error_code(
            harness
                .authority
                .prepare_approval(&non_petal, &digest(7))
                .unwrap_err()
        )
        .contains("PETAL_KEY_SCOPE_MISMATCH")
    );

    let mut terms = petal_terms(&harness, &provenance);
    terms.key_ref = child.clone();
    terms.allowed_crypto_suites = vec![CryptoSuite::Secp256k1Sha256Recoverable];
    if let ApprovalSelector::Petal {
        allowed_operation_classes,
        ..
    } = &mut terms.selector
    {
        *allowed_operation_classes = vec![token("transfer")];
    }

    let mut secondary = provenance.clone();
    secondary.subject = ProvenanceSubject::Petal {
        package_hash: digest(9),
        route: "/other".into(),
    };
    secondary.operation_classes = vec![ProvenanceOperationClass {
        zero_spend: false,
        economic_effects_schema: None,
        operation_class: token("transfer"),
        fee_asset: None,
    }];
    secondary.petal_lineage.as_mut().unwrap().active = false;
    sign_zeroed(
        &mut secondary,
        |value| &mut value.installer_signature,
        PROVENANCE_DOMAIN,
        &harness.installer_key,
    );
    harness.authority.install_provenance(&secondary).unwrap();

    let mut multi_route = terms.clone();
    let secondary_digest =
        Digest32::from_bytes(Sha256::digest(serde_jcs::to_vec(&secondary).unwrap()).into());
    if let ApprovalSelector::Petal { route_grants, .. } = &mut multi_route.selector {
        *route_grants = vec![
            PetalRouteGrant {
                route: "/other".into(),
                allowed_operation_classes: vec![token("transfer")],
                provenance_digest: secondary_digest,
            },
            PetalRouteGrant {
                route: "/sign".into(),
                allowed_operation_classes: vec![token("transfer")],
                provenance_digest: multi_route.provenance_digest.clone(),
            },
        ];
    }
    assert!(
        error_code(
            harness
                .authority
                .prepare_approval(&multi_route, &digest(7))
                .unwrap_err()
        )
        .contains("PROVENANCE_LINEAGE_MISMATCH"),
        "an inactive secondary grant must not inherit the origin route's lineage"
    );

    // The scope was adopted at 1_000 with a 10_000 ms lifetime, so it expires
    // at 11_000. A reusable approval may not outlast it; an Exact approval,
    // reviewed by the owner payload by payload, may, so the funds behind a
    // delegated key stay recoverable after the scope lapses.
    let mut late_reusable = terms.clone();
    late_reusable.issued_at_ms = DecimalU64::new(11_400);
    late_reusable.not_before_ms = DecimalU64::new(11_500);
    late_reusable.expires_at_ms = DecimalU64::new(12_000);
    assert!(
        error_code(
            harness
                .authority
                .prepare_approval(&late_reusable, &digest(7))
                .unwrap_err()
        )
        .contains("PETAL_KEY_SCOPE_MISMATCH"),
        "a reusable approval must not outlast the key scope"
    );
    let mut late_exact = late_reusable.clone();
    let recovery_hash = Digest32::from_bytes(Sha256::digest(b"sweep").into());
    late_exact.selector = ApprovalSelector::Exact {
        ordered_payload_digests: vec![recovery_hash.clone()],
        ordered_hashes: vec![recovery_hash],
    };
    late_exact.limits.max_operations = DecimalU64::new(1);
    late_exact.limits.max_signatures = DecimalU64::new(1);
    harness
        .authority
        .prepare_approval(&late_exact, &digest(7))
        .expect("an Exact approval outlives the key scope");

    harness.activate(&terms, Some(&provenance));

    // A by-key revocation acts on every journalled approval bound to the key
    // and on nothing else: the activated approval is listed under the child,
    // the refused non-Petal terms are not, and the parent key's list does not
    // contain the child's approval.
    let bound = harness
        .authority
        .approvals_for_key(&harness.wallet, &child)
        .unwrap();
    assert!(bound.iter().any(|(id, state)| {
        *id == terms.approval_id().unwrap()
            && *state == bloom_broker_api::ApprovalLifecycleState::Active
    }));
    assert!(
        bound
            .iter()
            .all(|(id, _)| *id != non_petal.approval_id().unwrap())
    );
    assert!(
        harness
            .authority
            .approvals_for_key(&harness.wallet, &key_ref())
            .unwrap()
            .iter()
            .all(|(id, _)| *id != terms.approval_id().unwrap())
    );
    harness
        .authority
        .authorize(&petal_input(
            &terms,
            &provenance,
            operation(97),
            CryptoSuite::Secp256k1Sha256Recoverable,
        ))
        .unwrap();

    let mut wrong_provenance = petal_input(
        &terms,
        &provenance,
        operation(98),
        CryptoSuite::Secp256k1Sha256Recoverable,
    );
    wrong_provenance.request.provenance = ProvenanceSubject::Petal {
        package_hash: digest(8),
        route: "/sign".into(),
    };
    assert!(
        error_code(harness.authority.authorize(&wrong_provenance).unwrap_err())
            .contains("PROVENANCE")
    );

    let mut invalid_replacement = harness.system_provenance();
    invalid_replacement.installer_signature = Base64UrlBytes::from_bytes(&[0; 64]);
    assert!(
        harness
            .authority
            .synchronize_provenance_catalog(&ProvenanceCatalog {
                schema: PROVENANCE_CATALOG_SCHEMA.into(),
                records: vec![invalid_replacement],
            })
            .is_err()
    );
    harness
        .authority
        .authorize(&petal_input(
            &terms,
            &provenance,
            operation(99),
            CryptoSuite::Secp256k1Sha256Recoverable,
        ))
        .expect("an invalid replacement must leave the current catalog intact");

    harness
        .authority
        .synchronize_provenance_catalog(&ProvenanceCatalog {
            schema: PROVENANCE_CATALOG_SCHEMA.into(),
            records: vec![harness.system_provenance()],
        })
        .unwrap();
    assert!(
        error_code(
            harness
                .authority
                .authorize(&petal_input(
                    &terms,
                    &provenance,
                    operation(100),
                    CryptoSuite::Secp256k1Sha256Recoverable,
                ))
                .unwrap_err()
        )
        .contains("PROVENANCE")
    );
}

#[test]
fn ac08_exact_selector_rejects_payload_hash_order_count_key_and_suite_changes() {
    let harness = Harness::new();
    let terms = exact_terms(&harness, b"approved");
    let provenance = harness.system_provenance();
    harness.activate(&terms, Some(&provenance));

    harness
        .authority
        .authorize(&exact_input(&harness, &terms, operation(11), b"approved"))
        .unwrap();
    let changed = exact_input(&harness, &terms, operation(12), b"changed");
    assert!(
        error_code(harness.authority.authorize(&changed).unwrap_err())
            .contains("SELECTOR_MISMATCH")
    );
    let mut wrong_suite = exact_input(&harness, &terms, operation(13), b"approved");
    wrong_suite.request.crypto_suite = CryptoSuite::Secp256k1Keccak256Recoverable;
    assert!(
        error_code(harness.authority.authorize(&wrong_suite).unwrap_err())
            .contains("SUITE_NOT_ALLOWED")
    );
    let mut wrong_key = exact_input(&harness, &terms, operation(14), b"approved");
    wrong_key.request.key_ref.locator = "other".into();
    assert!(
        error_code(harness.authority.authorize(&wrong_key).unwrap_err())
            .contains("KEYREF_MISMATCH")
    );

    let batch_harness = Harness::new();
    let provenance = batch_harness.system_provenance();
    let mut batch_terms = exact_terms(&batch_harness, b"first");
    let first = Digest32::from_bytes(Sha256::digest(b"first").into());
    let second = Digest32::from_bytes(Sha256::digest(b"second").into());
    batch_terms.selector = ApprovalSelector::Exact {
        ordered_payload_digests: vec![first.clone(), second.clone()],
        ordered_hashes: vec![first, second],
    };
    batch_terms.limits.max_signatures = DecimalU64::new(2);
    batch_harness.activate(&batch_terms, Some(&provenance));
    let valid_batch = exact_batch_input(
        &batch_harness,
        &batch_terms,
        operation(15),
        &[b"first".as_slice(), b"second".as_slice()],
    );
    batch_harness.authority.authorize(&valid_batch).unwrap();
    let reversed = exact_batch_input(
        &batch_harness,
        &batch_terms,
        operation(16),
        &[b"second".as_slice(), b"first".as_slice()],
    );
    assert!(batch_harness.authority.authorize(&reversed).is_err());
    let shortened = exact_batch_input(
        &batch_harness,
        &batch_terms,
        operation(17),
        &[b"first".as_slice()],
    );
    assert!(batch_harness.authority.authorize(&shortened).is_err());
}

#[test]
fn catalog_upgrade_retains_predecessor_but_refuses_its_existing_grant() {
    let (harness, predecessor, _scope, child) = scoped_petal_child();
    let terms = scoped_petal_terms(&harness, &predecessor, &child);
    harness.activate(&terms, Some(&predecessor));
    let mut retired = predecessor.clone();
    retired.petal_lineage.as_mut().unwrap().active = false;
    sign_zeroed(
        &mut retired,
        |value| &mut value.installer_signature,
        PROVENANCE_DOMAIN,
        &harness.installer_key,
    );
    let mut successor = predecessor.clone();
    successor.subject = ProvenanceSubject::Petal {
        package_hash: digest(10),
        route: "/sign".into(),
    };
    let lineage = successor.petal_lineage.as_mut().unwrap();
    lineage.release_sequence = DecimalU64::new(2);
    lineage.predecessor_package_hashes = vec![digest(9)];
    sign_zeroed(
        &mut successor,
        |value| &mut value.installer_signature,
        PROVENANCE_DOMAIN,
        &harness.installer_key,
    );
    harness
        .authority
        .synchronize_provenance_catalog(&ProvenanceCatalog {
            schema: PROVENANCE_CATALOG_SCHEMA.into(),
            records: vec![retired, successor],
        })
        .unwrap();
    let request = petal_input(
        &terms,
        &predecessor,
        operation(121),
        CryptoSuite::Secp256k1Sha256Recoverable,
    );
    assert!(error_code(harness.authority.authorize(&request).unwrap_err()).contains("PROVENANCE"));
    assert!(
        error_code(
            harness
                .authority
                .prepare_approval(&terms, &digest(7))
                .unwrap_err()
        )
        .contains("PROVENANCE")
    );
}

#[test]
fn expired_petal_authority_cannot_reserve_a_signature() {
    let harness = Harness::new();
    let provenance = harness.provenance();
    let terms = petal_terms(&harness, &provenance);
    harness.activate(&terms, Some(&provenance));
    let mut input = petal_input(
        &terms,
        &provenance,
        operation(20),
        CryptoSuite::Secp256k1Sha256Recoverable,
    );
    input.reserved_at_ms = terms.expires_at_ms.get() + 1;
    input.observed_utc_ms = Some(input.reserved_at_ms);
    assert!(
        error_code(harness.authority.authorize(&input).unwrap_err())
            .contains("APPROVAL_OUTSIDE_VALIDITY")
    );
    // A failed expired use cannot consume the grant or claim nonce.
    input.reserved_at_ms = terms.expires_at_ms.get();
    input.observed_utc_ms = Some(input.reserved_at_ms);
    harness.authority.authorize(&input).unwrap();
}

#[test]
fn authorization_rechecks_broker_owned_current_provenance_catalog() {
    let harness = Harness::new();
    let provenance = harness.provenance();
    let terms = petal_terms(&harness, &provenance);
    harness.activate(&terms, Some(&provenance));

    let mut replacement = provenance.clone();
    replacement.publisher = token("replacement-publisher");
    replacement.installer_signature = Base64UrlBytes::from_bytes(&[]);
    sign_zeroed(
        &mut replacement,
        |value| &mut value.installer_signature,
        PROVENANCE_DOMAIN,
        &harness.installer_key,
    );
    harness.authority.install_provenance(&replacement).unwrap();

    let input = petal_input(
        &terms,
        &provenance,
        operation(20),
        CryptoSuite::Secp256k1Sha256Recoverable,
    );
    assert!(
        error_code(harness.authority.authorize(&input).unwrap_err())
            .contains("PROVENANCE_MISMATCH")
    );
}

#[test]
fn provenance_rotation_linearizes_with_authorization_reservation() {
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let harness = Harness::new_with_verifiers(vec![Arc::new(BlockingProofVerifier {
        entered: entered.clone(),
        release: release.clone(),
    })]);
    let provenance = harness.provenance();
    let mut terms = petal_terms(&harness, &provenance);
    if let ApprovalSelector::Petal {
        required_claim_assurance,
        ..
    } = &mut terms.selector
    {
        *required_claim_assurance = ClaimAssuranceLevel::ProofVerified;
    }
    harness.activate(&terms, Some(&provenance));
    let mut input = petal_input(
        &terms,
        &provenance,
        operation(19),
        CryptoSuite::Secp256k1Sha256Recoverable,
    );
    input
        .request
        .petal_use_claim
        .as_mut()
        .unwrap()
        .claim_assurance = ClaimAssurance::ProofVerified {
        verifier_id: token("test-proof"),
        verifier_digest: digest(2),
        proof_digest: digest(3),
    };
    bind_operation_digest(&mut input, &terms);

    let mut replacement = provenance.clone();
    replacement.publisher = token("replacement-publisher");
    replacement.installer_signature = Base64UrlBytes::from_bytes(&[]);
    sign_zeroed(
        &mut replacement,
        |value| &mut value.installer_signature,
        PROVENANCE_DOMAIN,
        &harness.installer_key,
    );
    let authority = Arc::new(harness.authority);
    let authorizing = {
        let authority = authority.clone();
        std::thread::spawn(move || authority.authorize(&input))
    };
    entered.wait();
    let (rotated_tx, rotated_rx) = mpsc::channel();
    let rotating = {
        let authority = authority.clone();
        std::thread::spawn(move || {
            let result = authority.install_provenance(&replacement);
            rotated_tx.send(()).unwrap();
            result
        })
    };
    assert!(
        rotated_rx.recv_timeout(Duration::from_millis(25)).is_err(),
        "catalog rotation must wait for the in-flight authorization reservation"
    );
    release.wait();
    authorizing.join().unwrap().unwrap();
    rotating.join().unwrap().unwrap();
    rotated_rx.recv().unwrap();

    let denied = petal_input(
        &terms,
        &provenance,
        operation(18),
        CryptoSuite::Secp256k1Sha256Recoverable,
    );
    assert!(error_code(authority.authorize(&denied).unwrap_err()).contains("PROVENANCE_MISMATCH"));
}

#[test]
fn ac09_ac29_ac30_petal_claim_fee_and_multi_suite_are_fail_closed() {
    let harness = Harness::new();
    let provenance = harness.provenance();
    let terms = petal_terms(&harness, &provenance);
    harness.activate(&terms, Some(&provenance));
    let input = petal_input(
        &terms,
        &provenance,
        operation(21),
        CryptoSuite::Secp256k1Sha256Recoverable,
    );
    let decision = harness.authority.authorize(&input).unwrap();
    assert_eq!(decision.reserved_values["ethereum:eth"].as_str(), "4");
    assert_eq!(decision.reserved_values["ethereum:token"].as_str(), "5");
    assert_eq!(
        decision.effective_assurance,
        Some(ClaimAssurance::MachineAsserted)
    );
    let mut conflicting_retry = input.clone();
    conflicting_retry
        .request
        .petal_use_claim
        .as_mut()
        .unwrap()
        .nonce = nonce(99);
    bind_operation_digest(&mut conflicting_retry, &terms);
    assert!(
        error_code(harness.authority.authorize(&conflicting_retry).unwrap_err())
            .contains("OPERATION_ID_CONFLICT")
    );

    let second_suite = petal_input(
        &terms,
        &provenance,
        operation(22),
        CryptoSuite::Secp256k1Keccak256Recoverable,
    );
    harness.authority.authorize(&second_suite).unwrap();
    let fee_exhausted = petal_input(
        &terms,
        &provenance,
        operation(26),
        CryptoSuite::Secp256k1Sha256Recoverable,
    );
    assert!(
        error_code(harness.authority.authorize(&fee_exhausted).unwrap_err())
            .contains("FEE_LIMIT_EXCEEDED")
    );

    let mut wrong_route = petal_input(
        &terms,
        &provenance,
        operation(23),
        CryptoSuite::Secp256k1Sha256Recoverable,
    );
    wrong_route.request.petal_use_claim.as_mut().unwrap().route = "/other".into();
    assert!(harness.authority.authorize(&wrong_route).is_err());

    let mut missing_fee = petal_input(
        &terms,
        &provenance,
        operation(24),
        CryptoSuite::Secp256k1Sha256Recoverable,
    );
    missing_fee
        .request
        .petal_use_claim
        .as_mut()
        .unwrap()
        .declared_fee = DeclaredFee::None;
    assert!(
        error_code(harness.authority.authorize(&missing_fee).unwrap_err()).contains("FEE_REQUIRED")
    );

    let mut uncompiled_proof = petal_input(
        &terms,
        &provenance,
        operation(25),
        CryptoSuite::Secp256k1Sha256Recoverable,
    );
    uncompiled_proof
        .request
        .petal_use_claim
        .as_mut()
        .unwrap()
        .claim_assurance = ClaimAssurance::ProofVerified {
        verifier_id: token("absent"),
        verifier_digest: digest(2),
        proof_digest: digest(3),
    };
    assert!(
        error_code(harness.authority.authorize(&uncompiled_proof).unwrap_err())
            .contains("ASSURANCE_UNAVAILABLE")
    );
    assert!(harness.authority.verifier_capabilities().is_empty());
}

#[test]
fn assurance_contract_fields_and_proof_evidence_are_enforced() {
    let incomplete = Harness::new_with_verifiers(vec![Arc::new(TestProofVerifier {
        fields: vec![token("payload_digest")],
    })]);
    let provenance = incomplete.provenance();
    let mut terms = petal_terms(&incomplete, &provenance);
    if let ApprovalSelector::Petal {
        required_claim_assurance,
        ..
    } = &mut terms.selector
    {
        *required_claim_assurance = ClaimAssuranceLevel::ProofVerified;
    }
    incomplete.activate(&terms, Some(&provenance));
    let mut input = petal_input(
        &terms,
        &provenance,
        operation(61),
        CryptoSuite::Secp256k1Sha256Recoverable,
    );
    input
        .request
        .petal_use_claim
        .as_mut()
        .unwrap()
        .claim_assurance = ClaimAssurance::ProofVerified {
        verifier_id: token("test-proof"),
        verifier_digest: digest(2),
        proof_digest: digest(3),
    };
    input.request.claim_assurance_evidence = Some(Base64UrlBytes::from_bytes(b"proof-evidence"));
    bind_operation_digest(&mut input, &terms);
    assert!(
        error_code(incomplete.authority.authorize(&input).unwrap_err())
            .contains("ASSURANCE_CONTRACT_INCOMPLETE")
    );

    let complete = Harness::new_with_verifiers(vec![Arc::new(TestProofVerifier {
        fields: authority_fields(),
    })]);
    let provenance = complete.provenance();
    let mut terms = petal_terms(&complete, &provenance);
    if let ApprovalSelector::Petal {
        required_claim_assurance,
        ..
    } = &mut terms.selector
    {
        *required_claim_assurance = ClaimAssuranceLevel::ProofVerified;
    }
    complete.activate(&terms, Some(&provenance));
    let mut verified = petal_input(
        &terms,
        &provenance,
        operation(62),
        CryptoSuite::Secp256k1Sha256Recoverable,
    );
    verified
        .request
        .petal_use_claim
        .as_mut()
        .unwrap()
        .claim_assurance = ClaimAssurance::ProofVerified {
        verifier_id: token("test-proof"),
        verifier_digest: digest(2),
        proof_digest: digest(3),
    };
    verified.request.claim_assurance_evidence = Some(Base64UrlBytes::from_bytes(b"proof-evidence"));
    bind_operation_digest(&mut verified, &terms);
    complete.authority.authorize(&verified).unwrap();
    let mut altered = petal_input(
        &terms,
        &provenance,
        operation(63),
        CryptoSuite::Secp256k1Sha256Recoverable,
    );
    altered
        .request
        .petal_use_claim
        .as_mut()
        .unwrap()
        .claim_assurance = ClaimAssurance::ProofVerified {
        verifier_id: token("test-proof"),
        verifier_digest: digest(2),
        proof_digest: digest(4),
    };
    altered.request.claim_assurance_evidence = Some(Base64UrlBytes::from_bytes(b"proof-evidence"));
    bind_operation_digest(&mut altered, &terms);
    assert!(
        error_code(complete.authority.authorize(&altered).unwrap_err())
            .contains("ASSURANCE_VERIFICATION_FAILED")
    );
}

#[test]
fn native_solana_system_claim_reaches_the_compiled_verifier() {
    let harness = Harness::new_with_verifiers(vec![SolanaSystemTransferVerifier::compiled()]);
    let provenance = harness.solana_provenance();
    let (message, claim) = solana_message_and_claim(ClaimAssurance::ProofVerified {
        verifier_id: token(SOLANA_SYSTEM_TRANSFER_VERIFIER_ID),
        verifier_digest: Digest32::from_bytes(SOLANA_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES),
        proof_digest: digest(0),
    });
    let claim = with_evidence_digest(claim, &message);
    let terms = solana_terms(&harness, &provenance, &message, 81);
    harness.activate_with_system_claim(&terms, &provenance, &claim);

    let input = solana_input(
        &terms,
        &provenance,
        operation(81),
        &message,
        claim.clone(),
        &message,
        // The account the approval pins is the message\'s payer.
        Some([0x01; 32]),
    );
    let decision = harness.authority.authorize(&input).unwrap();
    assert_eq!(decision.effective_assurance, Some(claim.claim_assurance));
    assert_eq!(
        decision.reserved_values["solana:native"].as_str(),
        "1005000"
    );
}

#[test]
fn native_solana_machine_asserted_claim_is_denied() {
    let harness = Harness::new_with_verifiers(vec![SolanaSystemTransferVerifier::compiled()]);
    let provenance = harness.solana_provenance();
    let (message, claim) = solana_message_and_claim(ClaimAssurance::MachineAsserted);
    let terms = solana_terms(&harness, &provenance, &message, 82);
    harness.activate_with_system_claim(&terms, &provenance, &claim);
    let input = solana_input(
        &terms,
        &provenance,
        operation(82),
        &message,
        claim,
        &message,
        // The account the approval pins is the message\'s payer.
        Some([0x01; 32]),
    );

    assert!(
        error_code(harness.authority.authorize(&input).unwrap_err()).contains("ASSURANCE_TOO_WEAK")
    );
}

#[test]
fn native_solana_mismatched_assurance_evidence_is_denied() {
    let harness = Harness::new_with_verifiers(vec![SolanaSystemTransferVerifier::compiled()]);
    let provenance = harness.solana_provenance();
    let (message, claim) = solana_message_and_claim(ClaimAssurance::ProofVerified {
        verifier_id: token(SOLANA_SYSTEM_TRANSFER_VERIFIER_ID),
        verifier_digest: Digest32::from_bytes(SOLANA_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES),
        proof_digest: digest(0),
    });
    let claim = with_evidence_digest(claim, &message);
    let terms = solana_terms(&harness, &provenance, &message, 83);
    harness.activate_with_system_claim(&terms, &provenance, &claim);
    let input = solana_input(
        &terms,
        &provenance,
        operation(83),
        &message,
        claim,
        b"different-message-evidence",
        Some([0x01; 32]),
    );

    assert!(
        error_code(harness.authority.authorize(&input).unwrap_err())
            .contains("ASSURANCE_EVIDENCE_MISMATCH")
    );
}

#[test]
fn native_solana_destination_outside_policy_is_denied() {
    let harness = Harness::new_with_verifiers(vec![SolanaSystemTransferVerifier::compiled()]);
    let provenance = harness.solana_provenance();
    let destination = bloom_solana_verify::Pubkey::from_bytes([0x44; 32]);
    let blockhash = [0x07; 32];
    let message = bloom_solana_verify::system_transfer::transfer_message(
        bloom_solana_verify::Pubkey::from_bytes([0x01; 32]),
        destination,
        1_000_000,
        blockhash,
    )
    .unwrap()
    .serialize();
    let claim = solana_claim_for(
        &message,
        &destination.to_string(),
        blockhash,
        ClaimAssurance::ProofVerified {
            verifier_id: token(SOLANA_SYSTEM_TRANSFER_VERIFIER_ID),
            verifier_digest: Digest32::from_bytes(SOLANA_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES),
            proof_digest: Digest32::from_bytes(Sha256::digest(&message).into()),
        },
    );
    let terms = solana_terms(&harness, &provenance, &message, 84);
    harness.activate_with_system_claim(&terms, &provenance, &claim);
    let input = solana_input(
        &terms,
        &provenance,
        operation(84),
        &message,
        claim,
        &message,
        // The account the approval pins is the message\'s payer.
        Some([0x01; 32]),
    );

    let error = error_code(harness.authority.authorize(&input).unwrap_err());
    assert!(error.contains("DESTINATION_NOT_ALLOWED"));
    assert!(error.contains(&destination.to_string()));
    assert!(error.contains("chain \"solana\""));
}

#[test]
fn native_solana_destination_refusal_names_the_conflicting_policy_chain() {
    let harness = Harness::new_with_verifiers(vec![SolanaSystemTransferVerifier::compiled()]);
    let provenance = harness.solana_provenance();
    let destination = bloom_solana_verify::Pubkey::from_bytes([0x44; 32]);
    let blockhash = [0x07; 32];
    let message = bloom_solana_verify::system_transfer::transfer_message(
        bloom_solana_verify::Pubkey::from_bytes([0x01; 32]),
        destination,
        1_000_000,
        blockhash,
    )
    .unwrap()
    .serialize();
    let mut policy: CanonicalWalletPolicy =
        serde_json::from_slice(&harness.policy_snapshot(1).canonical_policy.decode()).unwrap();
    policy.allowed_destinations.push(PolicyDestination {
        chain: token("localnet"),
        destination: destination.to_string(),
    });
    let snapshot = signed_policy_snapshot(&harness, 2, &policy);
    harness.authority.install_policy(&snapshot).unwrap();
    let claim = solana_claim_for(
        &message,
        &destination.to_string(),
        blockhash,
        ClaimAssurance::ProofVerified {
            verifier_id: token(SOLANA_SYSTEM_TRANSFER_VERIFIER_ID),
            verifier_digest: Digest32::from_bytes(SOLANA_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES),
            proof_digest: Digest32::from_bytes(Sha256::digest(&message).into()),
        },
    );
    let mut terms = solana_terms(&harness, &provenance, &message, 85);
    terms.policy_version = snapshot.version.clone();
    terms.policy_digest = snapshot.policy_digest;
    harness.activate_with_system_claim(&terms, &provenance, &claim);
    let input = solana_input(
        &terms,
        &provenance,
        operation(85),
        &message,
        claim,
        &message,
        // The account the approval pins is the message's payer.
        Some([0x01; 32]),
    );

    let error = error_code(harness.authority.authorize(&input).unwrap_err());
    assert!(error.contains("DESTINATION_NOT_ALLOWED"));
    assert!(error.contains(&destination.to_string()));
    assert!(error.contains("chain \"localnet\""));
    assert!(error.contains("only matches the declared chain \"solana\""));
}

/// Letter case means different things on different chains, and the Broker has
/// to read each chain's own rule rather than compare strings. EIP-55 spells a
/// checksum in case, so the mixed-case and lowercase forms of one EVM account
/// are one destination. Base58 spells data in case, so two Solana spellings
/// are two accounts. A string comparison gets exactly one of these right.
/// The refusal's "policy carries this destination under chain X" hint has
/// two arms: identical spelling, and the same account spelled differently.
/// The existing conflicting-chain test uses identical strings, so the
/// literal arm short-circuits and the decoded arm could regress to never
/// firing with everything still green. This pins it, and pins that a policy
/// listing the entry twice names the chain once.
#[test]
fn destination_refusal_hint_fires_across_spellings_and_names_each_chain_once() {
    const CHECKSUMMED: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
    const LOWERCASE: &str = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";

    let harness = Harness::new();
    let provenance = harness.provenance();
    let mut policy: CanonicalWalletPolicy =
        serde_json::from_slice(&harness.policy_snapshot(1).canonical_policy.decode()).unwrap();
    // Twice, deliberately: the hint must not repeat the chain.
    for _ in 0..2 {
        policy.allowed_destinations.push(PolicyDestination {
            chain: token("base"),
            destination: CHECKSUMMED.into(),
        });
    }
    let snapshot = signed_policy_snapshot(&harness, 2, &policy);
    harness.authority.install_policy(&snapshot).unwrap();

    let mut terms = petal_terms(&harness, &provenance);
    terms.policy_version = snapshot.version.clone();
    terms.policy_digest = snapshot.policy_digest.clone();
    harness.activate(&terms, Some(&provenance));

    // The lowercase spelling, declared under a chain the policy does not
    // carry it on: refused, and the hint must find the checksummed entry.
    let mut input = petal_input(
        &terms,
        &provenance,
        operation(95),
        CryptoSuite::Secp256k1Sha256Recoverable,
    );
    input
        .request
        .petal_use_claim
        .as_mut()
        .unwrap()
        .declared_destinations = vec![DeclaredDestination {
        chain: token("optimism"),
        destination: LOWERCASE.into(),
    }];
    bind_operation_digest(&mut input, &terms);

    let error = error_code(harness.authority.authorize(&input).unwrap_err());
    assert!(error.contains("DESTINATION_NOT_ALLOWED"), "{error}");
    assert!(
        error.contains("policy carries this destination under chain \"base\""),
        "the decoded arm must find the checksummed entry: {error}"
    );
    assert!(
        error.contains("only matches the declared chain \"optimism\""),
        "{error}"
    );
    assert_eq!(
        error.matches("\"base\"").count(),
        1,
        "a duplicated policy entry must name its chain once: {error}"
    );
}

#[test]
fn destination_case_is_read_by_each_chains_own_rule() {
    const EVM_CHECKSUMMED: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
    const EVM_LOWERCASE: &str = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
    // Two valid 32-byte Solana addresses that differ only in case.
    const SOLANA_MIXED: &str = "CktRuQ2mttgRGkXJtyksdKHjUdc2C4TgDzyB98oEzy8";
    const SOLANA_LOWERCASE: &str = "cktruq2mttgrgkxjtyksdkhjudc2c4tgdzyb98oezy8";

    let harness = Harness::new();
    let provenance = harness.provenance();
    let mut policy: CanonicalWalletPolicy =
        serde_json::from_slice(&harness.policy_snapshot(1).canonical_policy.decode()).unwrap();
    policy.allowed_destinations.extend([
        PolicyDestination {
            chain: token("ethereum"),
            destination: EVM_CHECKSUMMED.into(),
        },
        // Stored the other way round, so this cannot pass by lowercasing the
        // claim and comparing against a policy that is lowercase already.
        PolicyDestination {
            chain: token("base"),
            destination: EVM_LOWERCASE.into(),
        },
        PolicyDestination {
            chain: token("solana"),
            destination: SOLANA_MIXED.into(),
        },
    ]);
    let snapshot = signed_policy_snapshot(&harness, 2, &policy);
    harness.authority.install_policy(&snapshot).unwrap();

    let mut terms = petal_terms(&harness, &provenance);
    terms.policy_version = snapshot.version.clone();
    terms.policy_digest = snapshot.policy_digest.clone();
    // Four authorizations, so the approval needs headroom in the limits this
    // test is not about.
    terms.limits.max_operations = DecimalU64::new(8);
    terms.limits.max_signatures = DecimalU64::new(8);
    terms.limits.value_limits = vec![
        value_limit("ethereum", "token", "1000"),
        value_limit("ethereum", "eth", "1000"),
    ];
    harness.activate(&terms, Some(&provenance));

    let declaring = |operation_id, chain: &str, destination: &str| {
        let mut input = petal_input(
            &terms,
            &provenance,
            operation_id,
            CryptoSuite::Secp256k1Sha256Recoverable,
        );
        input
            .request
            .petal_use_claim
            .as_mut()
            .unwrap()
            .declared_destinations = vec![DeclaredDestination {
            chain: token(chain),
            destination: destination.into(),
        }];
        bind_operation_digest(&mut input, &terms);
        input
    };

    // One EVM account in two spellings, in both storage directions.
    harness
        .authority
        .authorize(&declaring(operation(91), "ethereum", EVM_LOWERCASE))
        .expect("the lowercase spelling of a checksummed policy entry is the same account");
    harness
        .authority
        .authorize(&declaring(operation(92), "base", EVM_CHECKSUMMED))
        .expect("and the checksummed spelling of a lowercase policy entry is too");

    // Two Solana accounts that differ only in case stay two accounts.
    let error = error_code(
        harness
            .authority
            .authorize(&declaring(operation(93), "solana", SOLANA_LOWERCASE))
            .unwrap_err(),
    );
    assert!(error.contains("DESTINATION_NOT_ALLOWED"), "{error}");

    // ...and the spelling the policy does carry is still allowed, so the
    // refusal above is about the case and not about Solana in general.
    harness
        .authority
        .authorize(&declaring(operation(94), "solana", SOLANA_MIXED))
        .expect("the exact policy spelling is allowed");
}

/// A policy entry allows a destination on its own chain only. The comparison
/// key is `(chain, decoded destination)` for every kind of entry, and the
/// decoded value carries no chain: the same 20 bytes, the same bech32 string
/// or the same `petal:` class reduce alike under any chain. Dropping the chain
/// from the key for any one family would widen every policy entry of that
/// family to every other chain, so each family is pinned here, each with its
/// own-chain control. For EVM that matters most: the same 20 bytes on another
/// chain can be an undeployed address or someone else's contract.
#[test]
fn a_destination_allowed_on_one_chain_is_refused_on_another() {
    const EVM_CHECKSUMMED: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
    const EVM_LOWERCASE: &str = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
    const COSMOS: &str = "cosmos1w508d6qejxtdg4y5r3zarvary0c5xw7k6ah60c";
    const PETAL_CLASS: &str = "petal:near-intents";
    // Undecodable on a chain this build does not know, so compared by its
    // exact spelling.
    const LITERAL: &str = "Whatever-This-Is";

    // (entry chain, entry, other chain, declared spellings, family)
    let cases = [
        (
            "base",
            EVM_CHECKSUMMED,
            "optimism",
            &[EVM_CHECKSUMMED, EVM_LOWERCASE][..],
            "EVM",
        ),
        ("cosmos", COSMOS, "osmosis", &[COSMOS][..], "Cosmos"),
        (
            "base",
            PETAL_CLASS,
            "solana",
            &[PETAL_CLASS][..],
            "petal class",
        ),
        ("localnet", LITERAL, "devnet", &[LITERAL][..], "literal"),
    ];

    let harness = Harness::new();
    let provenance = harness.provenance();
    let mut policy: CanonicalWalletPolicy =
        serde_json::from_slice(&harness.policy_snapshot(1).canonical_policy.decode()).unwrap();
    for (chain, destination, ..) in cases {
        policy.allowed_destinations.push(PolicyDestination {
            chain: token(chain),
            destination: destination.into(),
        });
    }
    let snapshot = signed_policy_snapshot(&harness, 2, &policy);
    harness.authority.install_policy(&snapshot).unwrap();

    let mut terms = petal_terms(&harness, &provenance);
    terms.policy_version = snapshot.version.clone();
    terms.policy_digest = snapshot.policy_digest.clone();
    terms.limits.max_operations = DecimalU64::new(16);
    terms.limits.max_signatures = DecimalU64::new(16);
    terms.limits.value_limits = vec![
        value_limit("ethereum", "token", "1000"),
        value_limit("ethereum", "eth", "1000"),
    ];
    harness.activate(&terms, Some(&provenance));

    let declaring = |operation_id, chain: &str, destination: &str| {
        let mut input = petal_input(
            &terms,
            &provenance,
            operation_id,
            CryptoSuite::Secp256k1Sha256Recoverable,
        );
        input
            .request
            .petal_use_claim
            .as_mut()
            .unwrap()
            .declared_destinations = vec![DeclaredDestination {
            chain: token(chain),
            destination: destination.into(),
        }];
        bind_operation_digest(&mut input, &terms);
        input
    };

    let mut operation_id = 100;
    for (chain, _, other_chain, spellings, family) in cases {
        for spelling in spellings {
            operation_id += 1;
            let error = error_code(
                harness
                    .authority
                    .authorize(&declaring(operation(operation_id), other_chain, spelling))
                    .unwrap_err(),
            );
            assert!(
                error.contains("DESTINATION_NOT_ALLOWED"),
                "a {family} entry under {chain} must not allow {spelling} under {other_chain}: {error}"
            );
        }
        // The chain the entry names still allows it, so the refusals above
        // are about the chain and nothing else.
        operation_id += 1;
        harness
            .authority
            .authorize(&declaring(
                operation(operation_id),
                chain,
                spellings.last().unwrap(),
            ))
            .unwrap_or_else(|error| panic!("a {family} entry must allow its own chain: {error:?}"));
    }
}

#[test]
fn concurrent_renewal_has_one_atomic_winner_and_never_reactivates_predecessor() {
    let harness = Harness::new();
    let provenance = harness.system_provenance();
    let original = exact_terms(&harness, b"original");
    harness.activate(&original, Some(&provenance));
    let original_id = original.approval_id().unwrap();

    let mut first = exact_terms(&harness, b"renewed");
    first.renewal_of = Some(original_id.clone());
    first.request_nonce = nonce(10);
    let mut second = first.clone();
    second.request_nonce = nonce(11);
    let first_id = harness
        .authority
        .prepare_approval(&first, &digest(7))
        .unwrap();
    let second_id = harness
        .authority
        .prepare_approval(&second, &digest(7))
        .unwrap();
    let first_grant = harness.signed_grant(&first, first_id, operation(70));
    let second_grant = harness.signed_grant(&second, second_id, operation(71));
    harness
        .authority
        .activate_approval(&first_grant, 1_500)
        .unwrap();
    assert!(
        harness
            .authority
            .activate_approval(&second_grant, 1_500)
            .is_err()
    );
    assert!(
        harness
            .authority
            .authorize(&exact_input(
                &harness,
                &original,
                operation(72),
                b"original"
            ))
            .is_err()
    );
    harness
        .authority
        .authorize(&exact_input(&harness, &first, operation(73), b"renewed"))
        .unwrap();
}

#[test]
fn revocation_and_authorization_linearize_without_post_revoke_reservation() {
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let harness = Harness::new_with_verifiers(vec![Arc::new(BlockingProofVerifier {
        entered: entered.clone(),
        release: release.clone(),
    })]);
    let provenance = harness.provenance();
    let mut terms = petal_terms(&harness, &provenance);
    if let ApprovalSelector::Petal {
        required_claim_assurance,
        ..
    } = &mut terms.selector
    {
        *required_claim_assurance = ClaimAssuranceLevel::ProofVerified;
    }
    harness.activate(&terms, Some(&provenance));
    let mut input = petal_input(
        &terms,
        &provenance,
        operation(90),
        CryptoSuite::Secp256k1Sha256Recoverable,
    );
    input
        .request
        .petal_use_claim
        .as_mut()
        .unwrap()
        .claim_assurance = ClaimAssurance::ProofVerified {
        verifier_id: token("test-proof"),
        verifier_digest: digest(2),
        proof_digest: digest(3),
    };
    bind_operation_digest(&mut input, &terms);
    let tombstone = signed_approval_tombstone(&harness, terms.approval_id().unwrap());
    let state = signed_revocation_with_tombstones(&harness, 0, std::slice::from_ref(&tombstone));
    let mut denied_after = petal_input(
        &terms,
        &provenance,
        operation(91),
        CryptoSuite::Secp256k1Sha256Recoverable,
    );
    denied_after
        .request
        .petal_use_claim
        .as_mut()
        .unwrap()
        .claim_assurance = ClaimAssurance::ProofVerified {
        verifier_id: token("test-proof"),
        verifier_digest: digest(2),
        proof_digest: digest(3),
    };
    bind_operation_digest(&mut denied_after, &terms);

    let authority = Arc::new(harness.authority);
    let authorizing = {
        let authority = authority.clone();
        std::thread::spawn(move || authority.authorize(&input))
    };
    entered.wait();
    let reconciling = {
        let authority = authority.clone();
        std::thread::spawn(move || authority.reconcile_revocation(&state, &[tombstone]))
    };
    release.wait();
    authorizing.join().unwrap().unwrap();
    assert_eq!(
        reconciling.join().unwrap().unwrap(),
        EpochReconciliation::Converged
    );
    assert!(authority.authorize(&denied_after).is_err());
}

#[test]
fn quotas_leave_reads_available_and_revocation_reconciliation_is_monotonic() {
    let harness = Harness::new();
    let terms = exact_terms(&harness, b"approved");
    let provenance = harness.system_provenance();
    harness.activate(&terms, Some(&provenance));
    harness
        .authority
        .consume_mutation_quota("machine", 1_000, 1_000, 1)
        .unwrap();
    assert!(
        harness
            .authority
            .consume_mutation_quota("machine", 1_001, 1_000, 1)
            .is_err()
    );
    assert_eq!(
        harness
            .authority
            .approval_terms(&terms.approval_id().unwrap())
            .unwrap(),
        Some(terms.clone())
    );
    let tombstone = signed_approval_tombstone(&harness, terms.approval_id().unwrap());
    let same_epoch =
        signed_revocation_with_tombstones(&harness, 0, std::slice::from_ref(&tombstone));
    assert_eq!(
        harness
            .authority
            .reconcile_revocation(&same_epoch, std::slice::from_ref(&tombstone))
            .unwrap(),
        EpochReconciliation::Converged
    );
    assert!(
        harness
            .authority
            .authorize(&exact_input(&harness, &terms, operation(30), b"approved"))
            .is_err()
    );

    let higher = signed_revocation_with_tombstones(&harness, 2, std::slice::from_ref(&tombstone));
    assert_eq!(
        harness
            .authority
            .reconcile_revocation(&higher, std::slice::from_ref(&tombstone))
            .unwrap(),
        EpochReconciliation::AdoptedSignerEpoch
    );
    assert!(
        harness
            .authority
            .authorize(&exact_input(&harness, &terms, operation(31), b"approved"))
            .is_err()
    );
    assert_eq!(
        harness
            .authority
            .reconcile_revocation(&higher, std::slice::from_ref(&tombstone))
            .unwrap(),
        EpochReconciliation::Converged
    );
    assert_eq!(
        harness
            .authority
            .reconcile_revocation(
                &signed_revocation_with_tombstones(&harness, 1, std::slice::from_ref(&tombstone),),
                std::slice::from_ref(&tombstone),
            )
            .unwrap(),
        EpochReconciliation::PushLocalEpoch
    );
    let mut epoch_two_terms = exact_terms(&harness, b"next");
    epoch_two_terms.wallet_revocation_epoch = DecimalU64::new(2);
    epoch_two_terms.request_nonce = nonce(9);
    assert!(
        error_code(
            harness
                .authority
                .prepare_approval(&epoch_two_terms, &digest(7))
                .unwrap_err()
        )
        .contains("REVOCATION_EPOCH_UNRECONCILED")
    );
    assert_eq!(
        harness
            .authority
            .reconcile_revocation(&higher, std::slice::from_ref(&tombstone))
            .unwrap(),
        EpochReconciliation::Converged
    );
    harness
        .authority
        .prepare_approval(&epoch_two_terms, &digest(7))
        .unwrap();
    let mut forged =
        signed_revocation_with_tombstones(&harness, 3, std::slice::from_ref(&tombstone));
    forged.signature = Base64UrlBytes::from_bytes(&[0; 64]);
    assert!(
        harness
            .authority
            .reconcile_revocation(&forged, std::slice::from_ref(&tombstone))
            .is_err()
    );

    let reverse = Harness::new();
    reverse
        .authority
        .advance_local_epoch(&reverse.wallet, 0, 1)
        .unwrap();
    let mut epoch_one_terms = exact_terms(&reverse, b"reverse");
    epoch_one_terms.wallet_revocation_epoch = DecimalU64::new(1);
    assert!(
        reverse
            .authority
            .prepare_approval(&epoch_one_terms, &digest(7))
            .is_err()
    );
    assert_eq!(
        reverse
            .authority
            .reconcile_revocation(&signed_revocation(&reverse, 1), &[])
            .unwrap(),
        EpochReconciliation::Converged
    );
    reverse
        .authority
        .prepare_approval(&epoch_one_terms, &digest(7))
        .unwrap();

    let stale = Harness::new();
    let stale_terms = exact_terms(&stale, b"stale");
    let stale_id = stale
        .authority
        .prepare_approval(&stale_terms, &digest(7))
        .unwrap();
    let stale_grant = stale.signed_grant(&stale_terms, stale_id, operation(77));
    stale
        .authority
        .advance_local_epoch(&stale.wallet, 0, 1)
        .unwrap();
    assert!(
        stale
            .authority
            .activate_approval(&stale_grant, 1_500)
            .is_err()
    );

    let preempted = Harness::new();
    let preempted_terms = exact_terms(&preempted, b"preempted");
    let preemptive_tombstone =
        signed_approval_tombstone(&preempted, preempted_terms.approval_id().unwrap());
    let preemptive_state = signed_revocation_with_tombstones(
        &preempted,
        0,
        std::slice::from_ref(&preemptive_tombstone),
    );
    preempted
        .authority
        .reconcile_revocation(
            &preemptive_state,
            std::slice::from_ref(&preemptive_tombstone),
        )
        .unwrap();
    assert!(
        preempted
            .authority
            .prepare_approval(&preempted_terms, &digest(7))
            .is_err()
    );
}

#[test]
fn policy_update_rejects_a_machine_claimed_diff_that_broker_did_not_derive() {
    let harness = Harness::new();
    let baseline_snapshot = harness.policy_snapshot(1);
    let baseline: CanonicalWalletPolicy =
        serde_json::from_slice(&baseline_snapshot.canonical_policy.decode()).unwrap();
    let mut proposed = baseline.clone();
    proposed.maximum_approval_lifetime_ms += 1;
    proposed.allowed_destinations.push(PolicyDestination {
        chain: token("ethereum"),
        destination: "0xexpanded-authority".into(),
    });
    let proposed_bytes = serde_jcs::to_vec(&proposed).unwrap();

    let stale_benign_diff = canonical_policy_authority_diff(&baseline, &baseline);
    let mut request = PolicyUpdateRequest {
        operation_id: operation(90),
        wallet_id: harness.wallet.clone(),
        baseline_version: baseline_snapshot.version,
        baseline_digest: baseline_snapshot.policy_digest,
        proposed_canonical_policy: Base64UrlBytes::from_bytes(&proposed_bytes),
        proposed_policy_digest: Digest32::from_bytes(Sha256::digest(&proposed_bytes).into()),
        authority_diff_digest: stale_benign_diff.digest().unwrap(),
        assurance_level: token("user_verified"),
    };
    assert!(
        error_code(
            harness
                .authority
                .validate_policy_update(&request)
                .unwrap_err()
        )
        .contains("authority diff digest")
    );

    let exact_diff = canonical_policy_authority_diff(&baseline, &proposed);
    request.authority_diff_digest = exact_diff.digest().unwrap();
    assert_eq!(
        harness.authority.validate_policy_update(&request).unwrap(),
        exact_diff
    );
}

fn legacy_policy(harness: &Harness) -> CanonicalWalletPolicy {
    let mut legacy: CanonicalWalletPolicy =
        serde_json::from_slice(&harness.policy_snapshot(1).canonical_policy.decode()).unwrap();
    legacy.clear_signing = Some(bloom_broker_api::LegacyClearSigningPolicy {
        catalog_id: token("bloom-tokens"),
        trusted_keys: vec![bloom_broker_api::LegacyCatalogTrustedKey {
            key_id: token("publisher"),
            verifying_key: Base64UrlBytes::from_bytes(&[7; 32]),
        }],
        signature_threshold: 1,
        maximum_observation_age_ms: 86_400_000,
        opaque_exact_allowed: false,
        unlimited_allowance_allowed: false,
        verifier: bloom_broker_api::RequiredVerifier {
            verifier_id: token("evm-clear-signing-v1"),
            verifier_digest: digest(42),
        },
    });
    legacy.required_verifiers = vec![legacy.clear_signing.as_ref().unwrap().verifier.clone()];
    legacy
}

/// An approval made before an upgrade cannot be activated or used while the
/// wallet still carries the retired restrictions.
#[test]
fn legacy_restrictions_block_activation_and_authorization_of_existing_approvals() {
    let harness = Harness::new();
    let provenance = harness.system_provenance();
    harness.authority.install_provenance(&provenance).unwrap();
    let pending = exact_terms(&harness, b"pending");
    let approval_id = harness
        .authority
        .prepare_approval(&pending, &digest(7))
        .unwrap();
    let grant = harness.signed_grant(&pending, approval_id, operation(3));
    let active = exact_terms(&harness, b"active");
    harness.activate(&active, Some(&provenance));

    let snapshot = signed_policy_snapshot(&harness, 2, &legacy_policy(&harness));
    harness.authority.install_policy(&snapshot).unwrap();
    assert!(
        error_code(
            harness
                .authority
                .activate_approval(&grant, 1_500)
                .unwrap_err()
        )
        .contains("POLICY_MIGRATION_REQUIRED")
    );
    let input = exact_input(&harness, &active, operation(10), b"active");
    assert!(
        error_code(harness.authority.authorize(&input).unwrap_err())
            .contains("POLICY_MIGRATION_REQUIRED")
    );

    // The Signer-receipt activation path applies the same gate.
    let mut receipt: bloom_signer_api::SignerActivationReceipt =
        serde_json::from_value(serde_json::json!({
            "activation_operation_id": operation(4),
            "ceremony_id": digest(8),
            "approval_id": grant.approval_id,
            "approval_digest": grant.approval_id,
            "review_manifest_digest": digest(7),
            "key_ref": pending.key_ref,
            "allowed_crypto_suites": pending.allowed_crypto_suites,
            "activation_mode": pending.activation_mode,
            "wallet_revocation_epoch": pending.wallet_revocation_epoch,
            "replaced_approval_id": pending.renewal_of,
            "activated_at_ms": "1000",
            "expires_at_ms": "2000",
            "signer_key_id": "ceremony-key",
            "signer_signature": "",
        }))
        .unwrap();
    let mut message = SIGNER_RECEIPT_DOMAIN.to_vec();
    message.extend_from_slice(&receipt.unsigned_canonical_bytes().unwrap());
    receipt.signer_signature =
        Base64UrlBytes::from_bytes(&harness.ceremony_key.sign(&message).to_bytes());
    assert!(
        error_code(
            harness
                .authority
                .activate_signer_receipt(&receipt, 1_500)
                .unwrap_err()
        )
        .contains("POLICY_MIGRATION_REQUIRED")
    );
}

#[test]
fn legacy_restrictions_survive_reload_and_block_grants_until_explicit_policy_replacement() {
    let directory = tempfile::tempdir().unwrap();
    let harness = Harness::open_at(directory.path());
    let baseline = harness.policy_snapshot(1);
    let mut legacy: CanonicalWalletPolicy =
        serde_json::from_slice(&baseline.canonical_policy.decode()).unwrap();
    legacy.clear_signing = Some(bloom_broker_api::LegacyClearSigningPolicy {
        catalog_id: token("bloom-tokens"),
        trusted_keys: vec![bloom_broker_api::LegacyCatalogTrustedKey {
            key_id: token("publisher"),
            verifying_key: Base64UrlBytes::from_bytes(&[7; 32]),
        }],
        signature_threshold: 1,
        maximum_observation_age_ms: 86_400_000,
        opaque_exact_allowed: false,
        unlimited_allowance_allowed: false,
        verifier: bloom_broker_api::RequiredVerifier {
            verifier_id: token("evm-clear-signing-v1"),
            verifier_digest: digest(42),
        },
    });
    legacy.required_verifiers = vec![legacy.clear_signing.as_ref().unwrap().verifier.clone()];
    let snapshot = signed_policy_snapshot(&harness, 2, &legacy);
    harness.authority.install_policy(&snapshot).unwrap();
    let mut terms = exact_terms(&harness, b"legacy");
    terms.policy_version = snapshot.version.clone();
    terms.policy_digest = snapshot.policy_digest.clone();
    assert!(
        error_code(
            harness
                .authority
                .prepare_approval(&terms, &digest(7))
                .unwrap_err()
        )
        .contains("POLICY_MIGRATION_REQUIRED")
    );
    let mut proposed = legacy.clone();
    proposed.clear_signing = None;
    proposed.required_verifiers.clear();
    let bytes = serde_jcs::to_vec(&proposed).unwrap();
    let diff = canonical_policy_authority_diff(&legacy, &proposed);
    assert_eq!(diff.removed_legacy_clear_signing, legacy.clear_signing);
    assert_eq!(diff.removed_required_verifiers.len(), 1);
    let request = PolicyUpdateRequest {
        operation_id: operation(90),
        wallet_id: harness.wallet.clone(),
        baseline_version: snapshot.version.clone(),
        baseline_digest: snapshot.policy_digest.clone(),
        proposed_canonical_policy: Base64UrlBytes::from_bytes(&bytes),
        proposed_policy_digest: Digest32::from_bytes(Sha256::digest(&bytes).into()),
        authority_diff_digest: diff.digest().unwrap(),
        assurance_level: token("user_verified"),
    };
    assert_eq!(
        harness.authority.validate_policy_update(&request).unwrap(),
        diff
    );
    // Preparing/cancelling the migration must not mutate the stored policy.
    assert_eq!(
        harness.authority.policy_snapshot(&harness.wallet).unwrap(),
        snapshot
    );
    drop(harness);
    let reopened = Harness::open_at(directory.path());
    assert_eq!(
        reopened
            .authority
            .policy_snapshot(&reopened.wallet)
            .unwrap(),
        snapshot
    );
    assert!(
        reopened
            .authority
            .prepare_approval(&terms, &digest(7))
            .is_err()
    );
    let committed = signed_policy_snapshot(&reopened, 3, &proposed);
    reopened.authority.install_policy(&committed).unwrap();
    assert!(
        reopened
            .authority
            .prepare_approval(&terms, &digest(7))
            .is_err(),
        "old policy-bound grants stay invalid"
    );
    terms.policy_version = committed.version;
    terms.policy_digest = committed.policy_digest;
    reopened
        .authority
        .prepare_approval(&terms, &digest(7))
        .unwrap();
}

fn exact_terms(harness: &Harness, payload: &[u8]) -> SealedApprovalTerms {
    harness
        .authority
        .install_provenance(&harness.system_provenance())
        .unwrap();
    let hash = Digest32::from_bytes(Sha256::digest(payload).into());
    SealedApprovalTerms {
        subject: ApprovalSubject::System {
            component_id: token("cli"),
            operation_class: token("sign"),
        },
        wallet_id: harness.wallet.clone(),
        key_ref: key_ref(),
        allowed_crypto_suites: vec![CryptoSuite::Secp256k1Sha256Recoverable],
        selector: ApprovalSelector::Exact {
            ordered_payload_digests: vec![hash.clone()],
            ordered_hashes: vec![hash],
        },
        limits: ApprovalLimits {
            max_operations: DecimalU64::new(1),
            max_signatures: DecimalU64::new(1),
            operation_rate_limits: vec![],
            signature_rate_limits: vec![],
            value_limits: vec![],
        },
        activation_mode: ActivationMode::BootBound,
        wallet_revocation_epoch: DecimalU64::new(0),
        policy_version: DecimalU64::new(1),
        policy_digest: harness.policy_snapshot(1).policy_digest,
        provenance_digest: Digest32::from_bytes(
            Sha256::digest(serde_jcs::to_vec(&harness.system_provenance()).unwrap()).into(),
        ),
        request_nonce: nonce(1),
        issued_at_ms: DecimalU64::new(900),
        not_before_ms: DecimalU64::new(1_000),
        expires_at_ms: DecimalU64::new(2_000),
        renewal_of: None,
        session_budget: None,
    }
}

fn solana_destination() -> String {
    bloom_solana_verify::Pubkey::from_bytes([0x02; 32]).to_string()
}

fn signed_policy_snapshot(
    harness: &Harness,
    version: u64,
    policy: &CanonicalWalletPolicy,
) -> SignedPolicySnapshot {
    let canonical = serde_jcs::to_vec(policy).unwrap();
    let mut snapshot = SignedPolicySnapshot {
        wallet_id: harness.wallet.clone(),
        version: DecimalU64::new(version),
        canonical_policy: Base64UrlBytes::from_bytes(&canonical),
        policy_digest: Digest32::from_bytes(Sha256::digest(&canonical).into()),
        policy_signing_key_id: token("policy-key"),
        policy_verifying_key: Base64UrlBytes::from_bytes(
            &harness.policy_key.verifying_key().to_bytes(),
        ),
        signer_signature: Base64UrlBytes::from_bytes(&[]),
    };
    sign_zeroed(
        &mut snapshot,
        |value| &mut value.signer_signature,
        POLICY_DOMAIN,
        &harness.policy_key,
    );
    snapshot
}

fn solana_message_and_claim(assurance: ClaimAssurance) -> (Vec<u8>, SystemUseClaim) {
    let blockhash = [0x07; 32];
    let destination = bloom_solana_verify::Pubkey::from_bytes([0x02; 32]);
    let message = bloom_solana_verify::system_transfer::transfer_message(
        bloom_solana_verify::Pubkey::from_bytes([0x01; 32]),
        destination,
        1_000_000,
        blockhash,
    )
    .unwrap()
    .serialize();
    let claim = solana_claim_for(&message, &destination.to_string(), blockhash, assurance);
    (message, claim)
}

fn solana_claim_for(
    message: &[u8],
    destination: &str,
    blockhash: [u8; 32],
    claim_assurance: ClaimAssurance,
) -> SystemUseClaim {
    let payload_digest = Digest32::from_bytes(Sha256::digest(message).into());
    SystemUseClaim {
        component_id: token("bloom-machine"),
        action_class: token("solana.transfer.confirm"),
        operation_class: token("solana.native-transfer"),
        crypto_suite: CryptoSuite::Ed25519Message,
        payload_digest: payload_digest.clone(),
        ordered_hashes: vec![payload_digest],
        declared_debits: vec![DeclaredDebit {
            asset: AssetId {
                chain: token("solana"),
                asset: "native".into(),
            },
            amount: DecimalU256::parse("1000000").unwrap(),
        }],
        declared_destinations: vec![DeclaredDestination {
            chain: token("solana"),
            destination: destination.into(),
        }],
        declared_fee: DeclaredFee::Fee {
            chain: token("solana"),
            asset: "native".into(),
            amount: DecimalU256::parse("5000").unwrap(),
        },
        nonce: nonce(81),
        chain_context: SystemChainContext {
            chain_family: token("solana"),
            genesis_hash: "local-validator-genesis".into(),
            recent_blockhash: bs58::encode(blockhash).into_string(),
            last_valid_block_height: DecimalU64::new(123),
        },
        claim_assurance,
    }
}

fn with_evidence_digest(mut claim: SystemUseClaim, evidence: &[u8]) -> SystemUseClaim {
    let ClaimAssurance::ProofVerified { proof_digest, .. } = &mut claim.claim_assurance else {
        panic!("test claim must be proof verified");
    };
    *proof_digest = Digest32::from_bytes(Sha256::digest(evidence).into());
    claim
}

fn solana_terms(
    harness: &Harness,
    provenance: &ProvenanceRecord,
    message: &[u8],
    nonce_byte: u8,
) -> SealedApprovalTerms {
    let payload_digest = Digest32::from_bytes(Sha256::digest(message).into());
    let mut derived_key = key_ref();
    derived_key.key_spec = KeySpec::Ed25519;
    derived_key.locator = "wallet/derived/solana-0".into();
    SealedApprovalTerms {
        subject: ApprovalSubject::System {
            component_id: token("bloom-machine"),
            operation_class: token("solana.transfer.confirm"),
        },
        wallet_id: harness.wallet.clone(),
        key_ref: derived_key,
        allowed_crypto_suites: vec![CryptoSuite::Ed25519Message],
        selector: ApprovalSelector::Exact {
            ordered_payload_digests: vec![payload_digest.clone()],
            ordered_hashes: vec![payload_digest],
        },
        limits: ApprovalLimits {
            max_operations: DecimalU64::new(1),
            max_signatures: DecimalU64::new(1),
            operation_rate_limits: vec![],
            signature_rate_limits: vec![],
            value_limits: vec![value_limit("solana", "native", "2000000")],
        },
        activation_mode: ActivationMode::BootBound,
        wallet_revocation_epoch: DecimalU64::new(0),
        policy_version: DecimalU64::new(1),
        policy_digest: harness.policy_snapshot(1).policy_digest,
        provenance_digest: Digest32::from_bytes(
            Sha256::digest(serde_jcs::to_vec(provenance).unwrap()).into(),
        ),
        request_nonce: nonce(nonce_byte),
        issued_at_ms: DecimalU64::new(900),
        not_before_ms: DecimalU64::new(1_000),
        expires_at_ms: DecimalU64::new(2_000),
        renewal_of: None,
        session_budget: None,
    }
}

fn solana_input(
    terms: &SealedApprovalTerms,
    provenance: &ProvenanceRecord,
    operation_id: OperationId,
    message: &[u8],
    claim: SystemUseClaim,
    evidence: &[u8],
    expected_signer_public_key: Option<[u8; 32]>,
) -> AuthorizationInput {
    let mut input = AuthorizationInput {
        expected_signer_public_key,
        request: MachineSignRequest {
            session_use: None,
            operation_id,
            operation_digest: digest(5),
            approval_id: terms.approval_id().unwrap(),
            key_ref: terms.key_ref.clone(),
            crypto_suite: CryptoSuite::Ed25519Message,
            payloads: SigningPayloads::Single {
                payload: Base64UrlBytes::from_bytes(message),
            },
            petal_use_claim: None,
            system_use_claim: Some(claim),
            claim_assurance_evidence: Some(Base64UrlBytes::from_bytes(evidence)),
            provenance: provenance.subject.clone(),
        },
        reserved_at_ms: 1_500,
        observed_utc_ms: Some(1_500),
        monotonic_anchor_ns: 1_000_000,
        clock_boot_epoch: BootEpoch::from_bytes([1; 16]),
    };
    bind_operation_digest(&mut input, terms);
    input
}

fn petal_terms(harness: &Harness, provenance: &ProvenanceRecord) -> SealedApprovalTerms {
    harness.authority.install_provenance(provenance).unwrap();
    let (package_hash, route) = match &provenance.subject {
        ProvenanceSubject::Petal {
            package_hash,
            route,
        } => (package_hash.clone(), route.clone()),
        _ => panic!("expected Petal provenance"),
    };
    SealedApprovalTerms {
        subject: ApprovalSubject::Petal {
            package_hash: package_hash.clone(),
            route: route.clone(),
            agent_id: Some("advisory".into()),
        },
        wallet_id: harness.wallet.clone(),
        key_ref: key_ref(),
        allowed_crypto_suites: vec![
            CryptoSuite::Secp256k1Sha256Recoverable,
            CryptoSuite::Secp256k1Keccak256Recoverable,
        ],
        selector: ApprovalSelector::Petal {
            package_hash,
            route,
            allowed_operation_classes: vec![token("authenticate"), token("transfer")],
            route_grants: Vec::new(),
            required_claim_assurance: ClaimAssuranceLevel::MachineAsserted,
        },
        limits: ApprovalLimits {
            max_operations: DecimalU64::new(4),
            max_signatures: DecimalU64::new(4),
            operation_rate_limits: vec![],
            signature_rate_limits: vec![],
            value_limits: vec![
                value_limit("ethereum", "token", "100"),
                value_limit("ethereum", "eth", "10"),
            ],
        },
        activation_mode: ActivationMode::BootBound,
        wallet_revocation_epoch: DecimalU64::new(0),
        policy_version: DecimalU64::new(1),
        policy_digest: harness.policy_snapshot(1).policy_digest,
        provenance_digest: Digest32::from_bytes(
            Sha256::digest(serde_jcs::to_vec(provenance).unwrap()).into(),
        ),
        request_nonce: nonce(2),
        issued_at_ms: DecimalU64::new(900),
        not_before_ms: DecimalU64::new(1_000),
        expires_at_ms: DecimalU64::new(2_000),
        renewal_of: None,
        session_budget: None,
    }
}

fn exact_input(
    harness: &Harness,
    terms: &SealedApprovalTerms,
    operation_id: OperationId,
    payload: &[u8],
) -> AuthorizationInput {
    let mut input = AuthorizationInput {
        expected_signer_public_key: None,
        request: MachineSignRequest {
            session_use: None,
            operation_id,
            operation_digest: digest(5),
            approval_id: terms.approval_id().unwrap(),
            key_ref: terms.key_ref.clone(),
            crypto_suite: CryptoSuite::Secp256k1Sha256Recoverable,
            payloads: SigningPayloads::Single {
                payload: Base64UrlBytes::from_bytes(payload),
            },
            petal_use_claim: None,
            system_use_claim: None,
            claim_assurance_evidence: None,
            provenance: harness.system_provenance().subject,
        },
        reserved_at_ms: 1_500,
        observed_utc_ms: Some(1_500),
        monotonic_anchor_ns: 1_000_000,
        clock_boot_epoch: BootEpoch::from_bytes([1; 16]),
    };
    bind_operation_digest(&mut input, terms);
    input
}

fn exact_batch_input(
    harness: &Harness,
    terms: &SealedApprovalTerms,
    operation_id: OperationId,
    payloads: &[&[u8]],
) -> AuthorizationInput {
    let mut input = AuthorizationInput {
        expected_signer_public_key: None,
        request: MachineSignRequest {
            session_use: None,
            operation_id,
            operation_digest: digest(5),
            approval_id: terms.approval_id().unwrap(),
            key_ref: terms.key_ref.clone(),
            crypto_suite: CryptoSuite::Secp256k1Sha256Recoverable,
            payloads: SigningPayloads::Batch {
                children: payloads
                    .iter()
                    .map(|payload| Base64UrlBytes::from_bytes(payload))
                    .collect(),
            },
            petal_use_claim: None,
            system_use_claim: None,
            claim_assurance_evidence: None,
            provenance: harness.system_provenance().subject,
        },
        reserved_at_ms: 1_500,
        observed_utc_ms: Some(1_500),
        monotonic_anchor_ns: 1_000_000,
        clock_boot_epoch: BootEpoch::from_bytes([1; 16]),
    };
    bind_operation_digest(&mut input, terms);
    input
}

fn petal_input(
    terms: &SealedApprovalTerms,
    provenance: &ProvenanceRecord,
    operation_id: OperationId,
    suite: CryptoSuite,
) -> AuthorizationInput {
    let (package_hash, route) = match &provenance.subject {
        ProvenanceSubject::Petal {
            package_hash,
            route,
        } => (package_hash.clone(), route.clone()),
        _ => panic!("expected Petal provenance"),
    };
    let payload = b"transfer";
    let mut claim_digest = Sha256::new();
    claim_digest.update(b"bloom.petal.payload-batch.v1\0");
    claim_digest.update(1u64.to_be_bytes());
    claim_digest.update((payload.len() as u64).to_be_bytes());
    claim_digest.update(payload);
    let payload_digest = Digest32::from_bytes(claim_digest.finalize().into());
    let payload_hash = Digest32::from_bytes(Sha256::digest(payload).into());
    let ordered_hash = match suite {
        CryptoSuite::Secp256k1Keccak256Recoverable => {
            use sha3::{Digest as _, Keccak256};
            Digest32::from_bytes(Keccak256::digest(payload).into())
        }
        _ => payload_hash,
    };
    let claim_nonce = nonce(operation_id.to_bytes()[31]);
    let mut input = AuthorizationInput {
        expected_signer_public_key: None,
        request: MachineSignRequest {
            session_use: None,
            operation_id,
            operation_digest: digest(5),
            approval_id: terms.approval_id().unwrap(),
            key_ref: terms.key_ref.clone(),
            crypto_suite: suite,
            payloads: SigningPayloads::Single {
                payload: Base64UrlBytes::from_bytes(payload),
            },
            petal_use_claim: Some(PetalUseClaim {
                economic_effects: None,
                package_hash,
                route,
                operation_class: token("transfer"),
                crypto_suite: suite,
                payload_digest,
                ordered_hashes: vec![ordered_hash],
                declared_debits: vec![
                    DeclaredDebit {
                        asset: AssetId {
                            chain: token("ethereum"),
                            asset: "token".into(),
                        },
                        amount: DecimalU256::parse("5").unwrap(),
                    },
                    DeclaredDebit {
                        asset: AssetId {
                            chain: token("ethereum"),
                            asset: "eth".into(),
                        },
                        amount: DecimalU256::parse("1").unwrap(),
                    },
                ],
                declared_destinations: vec![DeclaredDestination {
                    chain: token("ethereum"),
                    destination: "0xrecipient".into(),
                }],
                declared_fee: DeclaredFee::Fee {
                    chain: token("ethereum"),
                    asset: "eth".into(),
                    amount: DecimalU256::parse("3").unwrap(),
                },
                nonce: claim_nonce.clone(),
                claim_assurance: ClaimAssurance::MachineAsserted,
            }),
            system_use_claim: None,
            claim_assurance_evidence: None,
            provenance: provenance.subject.clone(),
        },
        reserved_at_ms: 1_500,
        observed_utc_ms: Some(1_500),
        monotonic_anchor_ns: 1_000_000,
        clock_boot_epoch: BootEpoch::from_bytes([1; 16]),
    };
    bind_operation_digest(&mut input, terms);
    input
}

fn bind_operation_digest(input: &mut AuthorizationInput, terms: &SealedApprovalTerms) {
    let payloads = match &input.request.payloads {
        SigningPayloads::Single { payload } => vec![payload.decode()],
        SigningPayloads::Batch { children } => {
            children.iter().map(Base64UrlBytes::decode).collect()
        }
    };
    let payload_digests: Vec<_> = payloads
        .iter()
        .map(|payload| Digest32::from_bytes(Sha256::digest(payload).into()))
        .collect();
    let ordered_hashes: Vec<_> = payloads
        .iter()
        .map(|payload| match input.request.crypto_suite {
            CryptoSuite::Secp256k1Keccak256Recoverable => {
                use sha3::{Digest as _, Keccak256};
                Digest32::from_bytes(Keccak256::digest(payload).into())
            }
            _ => Digest32::from_bytes(Sha256::digest(payload).into()),
        })
        .collect();
    let claim_digest = input
        .request
        .petal_use_claim
        .as_ref()
        .map(|claim| Digest32::from_bytes(Sha256::digest(serde_jcs::to_vec(claim).unwrap()).into()))
        .or_else(|| {
            input.request.system_use_claim.as_ref().map(|claim| {
                Digest32::from_bytes(Sha256::digest(serde_jcs::to_vec(claim).unwrap()).into())
            })
        });
    let assurance_digest = input
        .request
        .petal_use_claim
        .as_ref()
        .map(|claim| &claim.claim_assurance)
        .or_else(|| {
            input
                .request
                .system_use_claim
                .as_ref()
                .map(|claim| &claim.claim_assurance)
        })
        .map(|assurance| {
            Digest32::from_bytes(Sha256::digest(serde_jcs::to_vec(assurance).unwrap()).into())
        });
    let (claim_digest, assurance_digest) = if let Some(use_) = &input.request.session_use {
        let (claim, assurance) = bloom_broker_api::session_native_claim_digests(use_).unwrap();
        (Some(claim), Some(assurance))
    } else {
        (claim_digest, assurance_digest)
    };
    input.request.operation_digest = TestSignOperationIdentity {
        operation_id: input.request.operation_id.clone(),
        approval_id: input.request.approval_id.clone(),
        key_ref: input.request.key_ref.clone(),
        crypto_suite: input.request.crypto_suite,
        ordered_payload_digests: payload_digests,
        ordered_hashes,
        petal_use_claim_digest: claim_digest,
        claim_assurance_digest: assurance_digest,
        policy_version: terms.policy_version.clone(),
        policy_digest: terms.policy_digest.clone(),
    }
    .digest();
}

fn signed_revocation(harness: &Harness, epoch: u64) -> RevocationState {
    signed_revocation_with_tombstones(harness, epoch, &[])
}

fn signed_revocation_with_tombstones(
    harness: &Harness,
    epoch: u64,
    tombstones: &[ApprovalTombstone],
) -> RevocationState {
    let mut sorted = tombstones.to_vec();
    sorted.sort_by(|left, right| left.approval_id.cmp(&right.approval_id));
    let mut state = RevocationState {
        wallet_id: harness.wallet.clone(),
        wallet_revocation_epoch: DecimalU64::new(epoch),
        wallet_tombstone: None,
        approval_tombstone_digest: Digest32::from_bytes(
            Sha256::digest(serde_jcs::to_vec(&sorted).unwrap()).into(),
        ),
        approval_tombstone_count: DecimalU64::new(sorted.len() as u64),
        observed_at_ms: DecimalU64::new(1_500),
        issuer_service_id: token("bloom-signer"),
        key_id: token("revocation-key"),
        signature: Base64UrlBytes::from_bytes(&[]),
    };
    sign_zeroed(
        &mut state,
        |value| &mut value.signature,
        REVOCATION_DOMAIN,
        &harness.revocation_key,
    );
    state
}

fn signed_approval_tombstone(harness: &Harness, approval_id: Digest32) -> ApprovalTombstone {
    let mut tombstone = ApprovalTombstone {
        approval_id,
        wallet_id: harness.wallet.clone(),
        wallet_revocation_epoch: DecimalU64::new(0),
        reason: "panic revoke".into(),
        operation_id: operation(88),
        revoked_at_ms: DecimalU64::new(1_500),
        issuer_service_id: token("bloom-signer"),
        key_id: token("revocation-key"),
        signature: Base64UrlBytes::from_bytes(&[]),
    };
    sign_zeroed(
        &mut tombstone,
        |value| &mut value.signature,
        APPROVAL_TOMBSTONE_DOMAIN,
        &harness.revocation_key,
    );
    tombstone
}

fn sign_zeroed<T: Clone + serde::Serialize>(
    value: &mut T,
    signature: fn(&mut T) -> &mut Base64UrlBytes,
    domain: &[u8],
    key: &SigningKey,
) {
    *signature(value) = Base64UrlBytes::from_bytes(&[]);
    let mut message = domain.to_vec();
    message.extend_from_slice(&serde_jcs::to_vec(value).unwrap());
    *signature(value) = Base64UrlBytes::from_bytes(&key.sign(&message).to_bytes());
}

fn initial_policy_snapshot(
    wallet: &Token,
    key: &SigningKey,
    key_id: Token,
) -> SignedPolicySnapshot {
    let policy = CanonicalWalletPolicy {
        wallet_id: wallet.clone(),
        maximum_approval_lifetime_ms: 86_400_000,
        allowed_petal_packages: Vec::new(),
        allowed_destinations: Vec::new(),
        required_verifiers: Vec::new(),
        clear_signing: None,
    };
    let canonical = serde_jcs::to_vec(&policy).unwrap();
    let mut snapshot = SignedPolicySnapshot {
        wallet_id: wallet.clone(),
        version: DecimalU64::new(1),
        canonical_policy: Base64UrlBytes::from_bytes(&canonical),
        policy_digest: Digest32::from_bytes(Sha256::digest(&canonical).into()),
        policy_signing_key_id: key_id,
        policy_verifying_key: Base64UrlBytes::from_bytes(&key.verifying_key().to_bytes()),
        signer_signature: Base64UrlBytes::from_bytes(&[]),
    };
    sign_zeroed(
        &mut snapshot,
        |value| &mut value.signer_signature,
        POLICY_DOMAIN,
        key,
    );
    snapshot
}

fn sign_custody_receipt(receipt: &mut CustodyResult, key: &SigningKey) {
    receipt.signer_signature = Base64UrlBytes::from_bytes(&[]);
    let mut message = SIGNER_RECEIPT_DOMAIN.to_vec();
    message.extend_from_slice(&receipt.unsigned_canonical_bytes().unwrap());
    receipt.signer_signature = Base64UrlBytes::from_bytes(&key.sign(&message).to_bytes());
}

fn value_limit(chain: &str, asset: &str, lifetime: &str) -> ValueLimit {
    ValueLimit {
        asset: AssetId {
            chain: token(chain),
            asset: asset.into(),
        },
        lifetime: DecimalU256::parse(lifetime).unwrap(),
        rolling_windows: vec![],
    }
}

fn key_ref() -> KeyRef {
    KeyRef {
        backend: token("local"),
        backend_instance: token("primary"),
        locator: "key-1".into(),
        key_spec: KeySpec::Secp256k1,
        public_key_fingerprint: digest(4),
        derivation: None,
    }
}

fn token(value: &str) -> Token {
    Token::new(value).unwrap()
}

fn digest(byte: u8) -> Digest32 {
    Digest32::from_bytes([byte; 32])
}

fn operation(byte: u8) -> OperationId {
    OperationId::from_bytes([byte; 32])
}

fn nonce(byte: u8) -> RequestNonce {
    RequestNonce::from_bytes([byte; 16])
}

fn error_code(error: impl ToString) -> String {
    error.to_string()
}

fn multi_family_child_key_ref(profile: DerivationProfile, path: &str) -> KeyRef {
    KeyRef {
        backend: token("local"),
        backend_instance: token("wallet-1"),
        locator: path.to_owned(),
        key_spec: profile.key_spec(),
        public_key_fingerprint: digest(u8::try_from(path.len()).unwrap_or(9)),
        derivation: Some(bloom_broker_api::DerivationRef::Bip39Multicurve {
            wallet_seed_ref: token("wallet-1"),
            profile,
            path: path.to_owned(),
        }),
    }
}

fn multi_family_terms(
    requests: Vec<DerivedAccountRequest>,
    replay_id: OperationId,
) -> AccountTerms {
    let anchor = requests
        .iter()
        .find(|request| request.derivation_profile == DerivationProfile::Bip44EvmSecp256k1V1)
        .unwrap_or(&requests[0]);
    let profile = anchor.derivation_profile;
    AccountTerms {
        schema: token("bloom.account_terms.v1"),
        wallet_id: token("wallet-1"),
        seed_profile: bloom_broker_api::WalletSeedProfile::Bip39MulticurveV1,
        derivations: requests,
        retire_key_fingerprint: None,
        path_template: profile.path_template().to_owned(),
        key_spec: profile.key_spec(),
        allowed_crypto_suites: profile.frozen_crypto_suites().to_vec(),
        policy_version: DecimalU64::new(1),
        revocation_epoch: DecimalU64::new(0),
        replay_id,
        expires_at_ms: DecimalU64::new(60_000),
        audit_purpose: token("allocate-derived-account"),
    }
}

fn evm_family_request() -> DerivedAccountRequest {
    DerivedAccountRequest {
        derivation_profile: DerivationProfile::Bip44EvmSecp256k1V1,
        requested_role: token("primary-evm"),
        account: None,
    }
}

fn solana_family_request() -> DerivedAccountRequest {
    DerivedAccountRequest {
        derivation_profile: DerivationProfile::Bip44SolanaSlip10Ed25519V1,
        requested_role: token("solana-account"),
        account: None,
    }
}

fn signed_allocation_receipt(
    harness: &Harness,
    replay_id: &OperationId,
    children: Vec<KeyRef>,
) -> CustodyResult {
    let mut receipt = CustodyResult {
        surface: Some(bloom_broker_api::CeremonySurfaceRef {
            surface_id: Token::new("local").unwrap(),
            identity_digest: digest(91),
        }),
        credential_authority_generation: Some(DecimalU64::new(0)),
        ceremony_kind: CeremonyKind::AccountAllocate,
        custody_operation_id: replay_id.clone(),
        public_status: CeremonyState::Succeeded,
        wallet_id: Some(harness.wallet.clone()),
        public_key_refs: children,
        credential_summaries: Vec::new(),
        initial_policy: None,
        receipt_digest: digest(91),
        encrypted_browser_result: None,
        signer_key_id: token("ceremony-key"),
        signer_signature: Base64UrlBytes::from_bytes(&[]),
    };
    sign_custody_receipt(&mut receipt, &harness.ceremony_key);
    receipt
}

#[test]
fn ac_multi_family_allocation_receipt_matching_number_is_adopted() {
    let harness = Harness::new();
    let replay = operation(91);
    let terms = multi_family_terms(
        vec![evm_family_request(), solana_family_request()],
        replay.clone(),
    );
    harness
        .authority
        .record_account_terms(&terms, 1_000)
        .unwrap();

    let receipt = signed_allocation_receipt(
        &harness,
        &replay,
        vec![
            multi_family_child_key_ref(DerivationProfile::Bip44EvmSecp256k1V1, "m/44'/60'/0'/0/3"),
            multi_family_child_key_ref(
                DerivationProfile::Bip44SolanaSlip10Ed25519V1,
                "m/44'/501'/3'/0'",
            ),
        ],
    );
    harness
        .authority
        .adopt_custody_receipt(&receipt, 1_000)
        .unwrap();
    // Re-adoption of the same receipt is idempotent.
    harness
        .authority
        .adopt_custody_receipt(&receipt, 1_100)
        .unwrap();

    // The receipt's child order is not meaningful: matching is by profile.
    let swapped_replay = operation(95);
    let swapped_terms = multi_family_terms(
        vec![evm_family_request(), solana_family_request()],
        swapped_replay.clone(),
    );
    harness
        .authority
        .record_account_terms(&swapped_terms, 1_000)
        .unwrap();
    let swapped = signed_allocation_receipt(
        &harness,
        &swapped_replay,
        vec![
            multi_family_child_key_ref(
                DerivationProfile::Bip44SolanaSlip10Ed25519V1,
                "m/44'/501'/4'/0'",
            ),
            multi_family_child_key_ref(DerivationProfile::Bip44EvmSecp256k1V1, "m/44'/60'/0'/0/4"),
        ],
    );
    harness
        .authority
        .adopt_custody_receipt(&swapped, 1_000)
        .unwrap();
}

#[test]
fn ac_multi_family_allocation_receipt_rejections_fail_closed() {
    let harness = Harness::new();
    let two_family = operation(91);
    let terms = multi_family_terms(
        vec![evm_family_request(), solana_family_request()],
        two_family.clone(),
    );
    harness
        .authority
        .record_account_terms(&terms, 1_000)
        .unwrap();

    let evm_child =
        multi_family_child_key_ref(DerivationProfile::Bip44EvmSecp256k1V1, "m/44'/60'/0'/0/3");
    let solana_child = multi_family_child_key_ref(
        DerivationProfile::Bip44SolanaSlip10Ed25519V1,
        "m/44'/501'/3'/0'",
    );
    let mismatched_solana = multi_family_child_key_ref(
        DerivationProfile::Bip44SolanaSlip10Ed25519V1,
        "m/44'/501'/4'/0'",
    );
    let substituted_evm =
        multi_family_child_key_ref(DerivationProfile::Bip44EvmSecp256k1V1, "m/44'/60'/5'/0/3");

    // A single child cannot satisfy two committed families.
    let single = signed_allocation_receipt(&harness, &two_family, vec![evm_child.clone()]);
    assert!(
        harness
            .authority
            .adopt_custody_receipt(&single, 1_000)
            .is_err()
    );

    // An extra child is refused outright.
    let extra = signed_allocation_receipt(
        &harness,
        &two_family,
        vec![
            evm_child.clone(),
            solana_child.clone(),
            solana_child.clone(),
        ],
    );
    assert!(
        harness
            .authority
            .adopt_custody_receipt(&extra, 1_000)
            .is_err()
    );

    // Families that disagree on the number are refused.
    let diverged = signed_allocation_receipt(
        &harness,
        &two_family,
        vec![evm_child.clone(), mismatched_solana],
    );
    assert!(
        harness
            .authority
            .adopt_custody_receipt(&diverged, 1_000)
            .is_err()
    );

    // A substituted EVM child outside hardened account zero is refused.
    let substituted = signed_allocation_receipt(
        &harness,
        &two_family,
        vec![substituted_evm, solana_child.clone()],
    );
    assert!(
        harness
            .authority
            .adopt_custody_receipt(&substituted, 1_000)
            .is_err()
    );

    // Two children of the same profile cannot stand in for both families.
    let duplicate =
        signed_allocation_receipt(&harness, &two_family, vec![evm_child.clone(), evm_child]);
    assert!(
        harness
            .authority
            .adopt_custody_receipt(&duplicate, 1_000)
            .is_err()
    );
}

#[test]
fn ac_single_family_allocation_receipt_still_adopts_one_child() {
    let harness = Harness::new();
    let replay = operation(92);
    let terms = multi_family_terms(vec![evm_family_request()], replay.clone());
    harness
        .authority
        .record_account_terms(&terms, 1_000)
        .unwrap();

    let receipt = signed_allocation_receipt(
        &harness,
        &replay,
        vec![multi_family_child_key_ref(
            DerivationProfile::Bip44EvmSecp256k1V1,
            "m/44'/60'/0'/0/0",
        )],
    );
    harness
        .authority
        .adopt_custody_receipt(&receipt, 1_000)
        .unwrap();
}

/// The scoped-key setup the by-key revocation tests need: an installed petal
/// provenance, an adopted derived child, and terms binding that child.
fn scoped_petal_child() -> (Harness, ProvenanceRecord, PetalKeyScope, KeyRef) {
    let harness = Harness::new();
    let (provenance, scope, child) = scoped_petal_child_on(&harness);
    (harness, provenance, scope, child)
}

/// A reusable Petal approval on the scoped child: the automation a stop
/// must end.
fn scoped_petal_terms(
    harness: &Harness,
    provenance: &ProvenanceRecord,
    child: &KeyRef,
) -> SealedApprovalTerms {
    let mut terms = petal_terms(harness, provenance);
    terms.key_ref = child.clone();
    terms.allowed_crypto_suites = vec![CryptoSuite::Secp256k1Sha256Recoverable];
    if let ApprovalSelector::Petal {
        allowed_operation_classes,
        ..
    } = &mut terms.selector
    {
        *allowed_operation_classes = vec![token("transfer")];
    }
    terms
}

/// An owner-reviewed Exact approval on the scoped child: the recovery
/// sweep a stop must leave possible.
fn scoped_exact_terms(
    harness: &Harness,
    provenance: &ProvenanceRecord,
    child: &KeyRef,
    payload: &[u8],
    nonce_byte: u8,
) -> SealedApprovalTerms {
    let mut terms = scoped_petal_terms(harness, provenance, child);
    let hash = Digest32::from_bytes(Sha256::digest(payload).into());
    terms.selector = ApprovalSelector::Exact {
        ordered_payload_digests: vec![hash.clone()],
        ordered_hashes: vec![hash],
    };
    terms.limits.max_operations = DecimalU64::new(1);
    terms.limits.max_signatures = DecimalU64::new(1);
    terms.limits.value_limits = vec![];
    terms.request_nonce = nonce(nonce_byte);
    terms
}

fn scoped_petal_child_on(harness: &Harness) -> (ProvenanceRecord, PetalKeyScope, KeyRef) {
    let provenance = harness.provenance();
    harness.authority.install_provenance(&provenance).unwrap();
    let scope = PetalKeyScope {
        wallet_id: harness.wallet.clone(),
        parent_key_ref: key_ref(),
        package_hash: digest(9),
        route: "/sign".into(),
        lineage_id: "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        key_slot: token("advisory"),
        allowed_routes: vec!["/sign".into()],
        allowed_operation_classes: vec![token("transfer")],
        allowed_crypto_suites: vec![CryptoSuite::Secp256k1Sha256Recoverable],
        maximum_lifetime_ms: DecimalU64::new(10_000),
        custody_operation_id: operation(94),
    };
    harness.authority.prepare_petal_key_scope(&scope).unwrap();
    let mut child = key_ref();
    child.locator = "petal-child-1".into();
    child.public_key_fingerprint = digest(95);
    let mut receipt = CustodyResult {
        surface: Some(bloom_broker_api::CeremonySurfaceRef {
            surface_id: Token::new("local").unwrap(),
            identity_digest: digest(91),
        }),
        credential_authority_generation: Some(DecimalU64::new(0)),
        ceremony_kind: CeremonyKind::KeyDerive,
        custody_operation_id: scope.custody_operation_id.clone(),
        public_status: CeremonyState::Succeeded,
        wallet_id: Some(harness.wallet.clone()),
        public_key_refs: vec![child.clone()],
        credential_summaries: vec![],
        initial_policy: None,
        receipt_digest: digest(96),
        encrypted_browser_result: None,
        signer_key_id: token("ceremony-key"),
        signer_signature: Base64UrlBytes::from_bytes(&[]),
    };
    sign_custody_receipt(&mut receipt, &harness.ceremony_key);
    harness
        .authority
        .adopt_custody_receipt(&receipt, 1_000)
        .unwrap();
    (provenance, scope, child)
}

#[test]
fn ac_by_key_revocation_fails_a_pending_ceremony_so_it_cannot_complete_afterwards() {
    let (harness, provenance, _scope, child) = scoped_petal_child();
    let mut terms = petal_terms(&harness, &provenance);
    terms.key_ref = child.clone();
    terms.allowed_crypto_suites = vec![CryptoSuite::Secp256k1Sha256Recoverable];
    if let ApprovalSelector::Petal {
        allowed_operation_classes,
        ..
    } = &mut terms.selector
    {
        *allowed_operation_classes = vec![token("transfer")];
    }
    let approval_id = harness
        .authority
        .prepare_approval(&terms, &digest(7))
        .unwrap();
    // The approval is journalled for the key while its ceremony is pending.
    assert!(
        harness
            .authority
            .approvals_for_key(&harness.wallet, &child)
            .unwrap()
            .iter()
            .any(|(id, _)| *id == approval_id)
    );

    // What `sealed_approval.revoke_for_key` does to each pending approval.
    harness
        .authority
        .revoke_local_approval(&approval_id)
        .unwrap();

    // A ceremony opened before the stop cannot complete afterwards.
    let grant = harness.signed_grant(&terms, approval_id.clone(), operation(3));
    assert!(
        harness.authority.activate_approval(&grant, 1_500).is_err(),
        "a pre-stop ceremony grant must not activate"
    );
    let states = harness
        .authority
        .approvals_for_key(&harness.wallet, &child)
        .unwrap();
    assert!(states.iter().any(|(id, state)| {
        *id == approval_id && *state == bloom_broker_api::ApprovalLifecycleState::Failed
    }));
    // Stopping is idempotent and authorize refuses the stopped key.
    let again = approval_id.clone();
    harness.authority.revoke_local_approval(&again).unwrap();
    assert!(
        harness
            .authority
            .authorize(&petal_input(
                &terms,
                &provenance,
                operation(96),
                CryptoSuite::Secp256k1Sha256Recoverable,
            ))
            .is_err()
    );
}

#[test]
fn ac_a_key_stop_refuses_approvals_prepared_after_it() {
    let (harness, provenance, _scope, child) = scoped_petal_child();
    // The stop marker is durable before any enumeration happens; an
    // approval prepared afterwards must be refused at the Broker's single
    // preparation chokepoint, so the stop cannot be outrun.
    harness
        .authority
        .stop_key(&harness.wallet, &child, operation(41).as_str(), 2_000)
        .unwrap();
    let mut terms = petal_terms(&harness, &provenance);
    terms.key_ref = child.clone();
    terms.allowed_crypto_suites = vec![CryptoSuite::Secp256k1Sha256Recoverable];
    if let ApprovalSelector::Petal {
        allowed_operation_classes,
        ..
    } = &mut terms.selector
    {
        *allowed_operation_classes = vec![token("transfer")];
    }
    let error = harness
        .authority
        .prepare_approval(&terms, &digest(8))
        .unwrap_err();
    assert!(
        matches!(
            &error,
            bloom_broker::authority::AuthorityError::Denied { code, .. } if *code == "KEY_STOPPED"
        ),
        "preparation after the stop must be refused with KEY_STOPPED, got {error:?}"
    );
    // The owner is not automation. A fresh Exact approval, reviewed payload
    // by payload in a new ceremony, prepares and activates on the stopped
    // key so the funds behind it stay recoverable; every other scope check
    // still applies to it.
    let recovery = scoped_exact_terms(&harness, &provenance, &child, b"sweep after stop", 7);
    let recovery_id = harness
        .authority
        .prepare_approval(&recovery, &digest(7))
        .unwrap();
    let grant = harness.signed_grant(&recovery, recovery_id.clone(), operation(43));
    harness.authority.activate_approval(&grant, 1_600).unwrap();
    assert_eq!(
        harness.journal.approval_state(&recovery_id).unwrap(),
        Some(bloom_broker_api::ApprovalLifecycleState::Active)
    );
    let mut off_scope = scoped_exact_terms(&harness, &provenance, &child, b"other route", 8);
    off_scope.subject = ApprovalSubject::Petal {
        package_hash: digest(9),
        route: "/elsewhere".into(),
        agent_id: Some("advisory".into()),
    };
    assert!(
        harness
            .authority
            .prepare_approval(&off_scope, &digest(8))
            .is_err(),
        "the stop exemption does not relax the scope's own checks"
    );
}

#[test]
fn ac_a_key_stop_fences_a_pending_exact_ceremony_but_not_a_fresh_one() {
    let (harness, provenance, _scope, child) = scoped_petal_child();
    // An Exact ceremony opened before the stop is not fresh: the stop
    // fences it under the barrier, so an owner proof produced for it later
    // cannot activate it, even though a fresh Exact approval on the same
    // stopped key can.
    let pending = scoped_exact_terms(&harness, &provenance, &child, b"pre-stop sweep", 7);
    let pending_id = harness
        .authority
        .prepare_approval(&pending, &digest(7))
        .unwrap();
    let pending_grant = harness.signed_grant(&pending, pending_id.clone(), operation(3));
    let targets = harness
        .authority
        .stop_key(&harness.wallet, &child, operation(42).as_str(), 1_500)
        .unwrap();
    assert!(targets.iter().any(|(id, _)| *id == pending_id));
    assert_eq!(
        harness.journal.approval_state(&pending_id).unwrap(),
        Some(bloom_broker_api::ApprovalLifecycleState::Failed),
        "the stop fences the pending ceremony durably"
    );
    assert!(
        harness
            .authority
            .activate_approval(&pending_grant, 1_600)
            .is_err(),
        "a ceremony opened before the stop cannot activate after it"
    );
    assert_eq!(
        harness.journal.approval_state(&pending_id).unwrap(),
        Some(bloom_broker_api::ApprovalLifecycleState::Failed)
    );
    let fresh = scoped_exact_terms(&harness, &provenance, &child, b"post-stop sweep", 8);
    let fresh_id = harness
        .authority
        .prepare_approval(&fresh, &digest(7))
        .unwrap();
    let fresh_grant = harness.signed_grant(&fresh, fresh_id.clone(), operation(44));
    harness
        .authority
        .activate_approval(&fresh_grant, 1_700)
        .unwrap();
    assert_eq!(
        harness.journal.approval_state(&fresh_id).unwrap(),
        Some(bloom_broker_api::ApprovalLifecycleState::Active)
    );
}

#[test]
fn ac_a_key_stop_survives_restart_and_still_admits_fresh_exact_recovery() {
    let directory = tempfile::tempdir().unwrap();
    let child = {
        let harness = Harness::open_at(directory.path());
        let (_provenance, _scope, child) = scoped_petal_child_on(&harness);
        harness
            .authority
            .stop_key(&harness.wallet, &child, operation(41).as_str(), 1_200)
            .unwrap();
        child
    };
    // Reopened from disk: the marker still ends automation on the key and
    // still admits owner recovery.
    let harness = Harness::open_at(directory.path());
    let provenance = harness.provenance();
    let error = harness
        .authority
        .prepare_approval(
            &scoped_petal_terms(&harness, &provenance, &child),
            &digest(8),
        )
        .unwrap_err();
    assert!(matches!(
        &error,
        bloom_broker::authority::AuthorityError::Denied { code, .. } if *code == "KEY_STOPPED"
    ));
    let recovery = scoped_exact_terms(&harness, &provenance, &child, b"sweep after restart", 7);
    let recovery_id = harness
        .authority
        .prepare_approval(&recovery, &digest(7))
        .unwrap();
    let grant = harness.signed_grant(&recovery, recovery_id.clone(), operation(45));
    harness.authority.activate_approval(&grant, 1_500).unwrap();
    assert_eq!(
        harness.journal.approval_state(&recovery_id).unwrap(),
        Some(bloom_broker_api::ApprovalLifecycleState::Active)
    );
}

#[test]
fn ac_a_key_stop_refuses_activation_of_a_ceremony_prepared_before_it() {
    let (harness, provenance, _scope, child) = scoped_petal_child();
    let mut terms = petal_terms(&harness, &provenance);
    terms.key_ref = child.clone();
    terms.allowed_crypto_suites = vec![CryptoSuite::Secp256k1Sha256Recoverable];
    if let ApprovalSelector::Petal {
        allowed_operation_classes,
        ..
    } = &mut terms.selector
    {
        *allowed_operation_classes = vec![token("transfer")];
    }
    let approval_id = harness
        .authority
        .prepare_approval(&terms, &digest(7))
        .unwrap();
    // The grant was issued while the key was live; the stop happens after
    // the ceremony was prepared but before it completes.
    let grant = harness.signed_grant(&terms, approval_id.clone(), operation(3));
    harness
        .authority
        .stop_key(&harness.wallet, &child, operation(42).as_str(), 1_500)
        .unwrap();
    let error = harness
        .authority
        .activate_approval(&grant, 1_600)
        .unwrap_err();
    assert!(
        matches!(
            &error,
            bloom_broker::authority::AuthorityError::Denied { code, .. } if *code == "KEY_STOPPED"
        ),
        "activation after the stop must be refused with KEY_STOPPED, got {error:?}"
    );
    // The stop fenced the pending ceremony when it recorded the marker, so
    // the approval is durably dead, never active.
    assert_eq!(
        harness.journal.approval_state(&approval_id).unwrap(),
        Some(bloom_broker_api::ApprovalLifecycleState::Failed)
    );
}

#[test]
fn ac_ceremony_completion_racing_by_key_revocation_ends_unusable() {
    let (harness, provenance, _scope, child) = scoped_petal_child();
    let mut terms = petal_terms(&harness, &provenance);
    terms.key_ref = child.clone();
    terms.allowed_crypto_suites = vec![CryptoSuite::Secp256k1Sha256Recoverable];
    if let ApprovalSelector::Petal {
        allowed_operation_classes,
        ..
    } = &mut terms.selector
    {
        *allowed_operation_classes = vec![token("transfer")];
    }
    let approval_id = harness
        .authority
        .prepare_approval(&terms, &digest(7))
        .unwrap();
    let grant = harness.signed_grant(&terms, approval_id, operation(3));
    let wallet = harness.wallet.clone();
    let authority = Arc::new(harness.authority);
    let completing = {
        let authority = authority.clone();
        let grant = grant.clone();
        std::thread::spawn(move || authority.activate_approval(&grant, 1_500))
    };
    let stopping = {
        let authority = authority.clone();
        let wallet = wallet.clone();
        let child = child.clone();
        std::thread::spawn(move || {
            for (id, _) in authority.approvals_for_key(&wallet, &child).unwrap() {
                authority.revoke_local_approval(&id).unwrap();
            }
        })
    };
    // Both interleavings are legitimate: the ceremony may complete just
    // before the stop revokes the approval, or the stop may fail it first
    // so completion then errors. The outcome of the completing thread is
    // therefore not asserted; the end state is, either way.
    let _ = completing.join().unwrap();
    stopping.join().unwrap();

    // Whatever the interleaving, the stop runs to the end and the key ends
    // with no live reusable authority.
    let states = authority.approvals_for_key(&wallet, &child).unwrap();
    assert!(states.iter().all(|(_, state)| !matches!(
        state,
        bloom_broker_api::ApprovalLifecycleState::Active
            | bloom_broker_api::ApprovalLifecycleState::Prepared
            | bloom_broker_api::ApprovalLifecycleState::AwaitingCeremony
    )));
    assert!(
        authority
            .authorize(&petal_input(
                &terms,
                &provenance,
                operation(95),
                CryptoSuite::Secp256k1Sha256Recoverable,
            ))
            .is_err()
    );
}

#[test]
fn concurrent_key_stops_bind_identity_before_any_authority_effect() {
    let directory = tempfile::tempdir().unwrap();
    let harness = Harness::open_at(directory.path());
    let (_, _, child) = scoped_petal_child_on(&harness);
    let mut other = child.clone();
    other.public_key_fingerprint = digest(99);
    let requests = [child, other].map(|key_ref| bloom_broker_api::RevokeForKeyRequest {
        operation_id: operation(71),
        wallet_id: harness.wallet.clone(),
        key_ref,
        reason: "stop session".into(),
    });
    let start = Barrier::new(2);
    let results = std::thread::scope(|scope| {
        let handles: Vec<_> = requests
            .iter()
            .map(|request| {
                let start = &start;
                let authority = &harness.authority;
                scope.spawn(move || {
                    start.wait();
                    authority.admit_key_revocation(request, 2_000)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    let winner = results.iter().position(|result| result.is_ok()).unwrap();
    assert!(
        results[1 - winner]
            .as_ref()
            .unwrap_err()
            .to_string()
            .contains("OPERATION_ID_CONFLICT")
    );
    let connection = rusqlite::Connection::open(directory.path().join("journal.sqlite")).unwrap();
    let stopped: Vec<String> = connection
        .prepare("SELECT key_ref FROM key_stops")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        stopped,
        vec![serde_jcs::to_string(&requests[winner].key_ref).unwrap()]
    );
}

#[test]
fn key_stop_admission_rolls_back_and_replay_preserves_fresh_exact() {
    let directory = tempfile::tempdir().unwrap();
    let harness = Harness::open_at(directory.path());
    let (provenance, _, child) = scoped_petal_child_on(&harness);
    let pending = scoped_exact_terms(&harness, &provenance, &child, b"pending", 71);
    let pending_id = harness
        .authority
        .prepare_approval(&pending, &digest(7))
        .unwrap();
    let request = bloom_broker_api::RevokeForKeyRequest {
        operation_id: operation(72),
        wallet_id: harness.wallet.clone(),
        key_ref: child.clone(),
        reason: "stop session".into(),
    };
    let connection = rusqlite::Connection::open(directory.path().join("journal.sqlite")).unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER fail_stop_fence BEFORE UPDATE ON approvals
        BEGIN SELECT RAISE(ABORT, 'injected stop fence failure'); END;",
        )
        .unwrap();
    assert!(
        harness
            .authority
            .admit_key_revocation(&request, 1_500)
            .is_err()
    );
    assert!(
        harness
            .journal
            .operation(&request.operation_id)
            .unwrap()
            .is_none()
    );
    let count: i64 = connection
        .query_row("SELECT COUNT(*) FROM key_stops", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
    assert_eq!(
        harness.journal.approval_state(&pending_id).unwrap(),
        Some(bloom_broker_api::ApprovalLifecycleState::AwaitingCeremony)
    );
    connection
        .execute_batch("DROP TRIGGER fail_stop_fence")
        .unwrap();
    let (targets, first) = harness
        .authority
        .admit_key_revocation(&request, 1_500)
        .unwrap();
    assert!(first);
    assert_eq!(
        harness.journal.approval_state(&pending_id).unwrap(),
        Some(bloom_broker_api::ApprovalLifecycleState::Failed)
    );
    let fresh = scoped_exact_terms(&harness, &provenance, &child, b"fresh", 72);
    let fresh_id = harness
        .authority
        .prepare_approval(&fresh, &digest(7))
        .unwrap();
    drop(harness);
    let reopened = Harness::open_at(directory.path());
    let (replayed, first) = reopened
        .authority
        .admit_key_revocation(&request, 1_600)
        .unwrap();
    assert!(!first);
    assert_eq!(replayed, targets);
    assert!(!replayed.iter().any(|(id, _)| id == &fresh_id));
    assert_eq!(
        reopened.journal.approval_state(&fresh_id).unwrap(),
        Some(bloom_broker_api::ApprovalLifecycleState::AwaitingCeremony)
    );
}

#[test]
fn generic_token_authority_checks_evm_svm_effects_and_independent_assets() {
    use bloom_broker_api::{
        EconomicEffectsV1, SessionBudget, SessionMemberAllocation, SessionPayloadContext,
        SessionPermissionEffect, SessionTokenPolicy, approved_session_asset,
        session_member_scope_digest,
    };
    let harness = Harness::new();
    let policy = CanonicalWalletPolicy {
        wallet_id: harness.wallet.clone(),
        maximum_approval_lifetime_ms: 100_000,
        allowed_petal_packages: vec![digest(8), digest(9)],
        allowed_destinations: vec![],
        required_verifiers: vec![],
        clear_signing: None,
    };
    let snapshot = signed_policy_snapshot(&harness, 2, &policy);
    harness.authority.install_policy(&snapshot).unwrap();
    let pusd = AssetId {
        chain: token("evm-137"),
        asset: "0xc011a7e12a19f7b1f670d46f03b03f3342e82dfb".into(),
    };
    let pol = AssetId {
        chain: token("evm-137"),
        asset: "native".into(),
    };
    let sol = AssetId {
        chain: token("solana-mainnet"),
        asset: "native".into(),
    };
    let svm_token = AssetId {
        chain: token("solana-mainnet"),
        asset: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v".into(),
    };
    let mut provenances = vec![];
    let mut templates = vec![];
    for svm in [false, true] {
        let mut provenance = harness.provenance();
        provenance.subject = ProvenanceSubject::Petal {
            package_hash: digest(if svm { 8 } else { 9 }),
            route: "/sign".into(),
        };
        provenance.petal_lineage = None;
        provenance.operation_classes = vec![ProvenanceOperationClass {
            zero_spend: false,
            economic_effects_schema: Some(1),
            operation_class: token(if svm { "svm.swap" } else { "evm.swap" }),
            fee_asset: Some(PolicyAsset {
                chain: if svm {
                    sol.chain.clone()
                } else {
                    pol.chain.clone()
                },
                asset: "native".into(),
            }),
        }];
        sign_zeroed(
            &mut provenance,
            |p| &mut p.installer_signature,
            PROVENANCE_DOMAIN,
            &harness.installer_key,
        );
        let mut terms = petal_terms(&harness, &provenance);
        terms.policy_version = snapshot.version.clone();
        terms.policy_digest = snapshot.policy_digest.clone();
        terms.limits.value_limits.clear();
        if svm {
            terms.key_ref.key_spec = KeySpec::Ed25519;
            terms.key_ref.locator = "svm-key".into();
            terms.key_ref.public_key_fingerprint = digest(88);
        }
        terms.allowed_crypto_suites = vec![if svm {
            CryptoSuite::Ed25519Message
        } else {
            CryptoSuite::Secp256k1Sha256Recoverable
        }];
        if let ApprovalSelector::Petal {
            allowed_operation_classes,
            ..
        } = &mut terms.selector
        {
            *allowed_operation_classes =
                vec![provenance.operation_classes[0].operation_class.clone()];
        }
        provenances.push(provenance);
        templates.push(terms);
    }
    let mut paired = templates
        .iter()
        .cloned()
        .map(|t| (session_member_scope_digest(&t).unwrap(), t))
        .collect::<Vec<_>>();
    paired.sort_by_key(|(d, _)| d.as_str().to_owned());
    let mut budget = SessionBudget {
        petal_policy: Some(bloom_broker_api::PetalSessionPolicy {
            persona: bloom_broker_api::PetalSessionPersona::Trader,
            zero_spend_classes: vec![],
            zero_spend_rate_limit: None,
        }),
        token_policy: Some(SessionTokenPolicy {
            schema_version: 3,
            budget_nonce: nonce(90),
            member_scope_digests: paired.iter().map(|(d, _)| d.clone()).collect(),
            member_templates: paired.iter().map(|(_, t)| t.clone()).collect(),
            member_backstop_allocations: paired
                .iter()
                .map(|(d, t)| SessionMemberAllocation {
                    scope_digest: d.clone(),
                    limits: t.limits.clone(),
                })
                .collect(),
            assets: vec![
                approved_session_asset(&pusd).unwrap(),
                approved_session_asset(&pol).unwrap(),
                approved_session_asset(&sol).unwrap(),
                approved_session_asset(&svm_token).unwrap(),
            ],
        }),
        wallet_id: harness.wallet.clone(),
        policy_version: snapshot.version.clone(),
        policy_digest: snapshot.policy_digest.clone(),
        wallet_revocation_epoch: DecimalU64::new(0),
        member_keys: templates.iter().map(|t| t.key_ref.clone()).collect(),
        limits: ApprovalLimits {
            max_operations: DecimalU64::new(8),
            max_signatures: DecimalU64::new(8),
            operation_rate_limits: vec![],
            signature_rate_limits: vec![],
            value_limits: vec![],
        },
        per_action_value_limits: vec![],
        not_before_ms: DecimalU64::new(1000),
        expires_at_ms: DecimalU64::new(2000),
    };
    for asset in budget.token_policy.as_ref().unwrap().assets.iter() {
        budget
            .per_action_value_limits
            .push(bloom_broker_api::SessionValueCeiling {
                asset: asset.asset.clone(),
                maximum: DecimalU256::parse("10000000000000000000").unwrap(),
            });
        budget
            .limits
            .value_limits
            .push(bloom_broker_api::ValueLimit {
                asset: asset.asset.clone(),
                lifetime: DecimalU256::parse("10000000000000000000").unwrap(),
                rolling_windows: vec![],
            });
    }
    for terms in &mut templates {
        terms.session_budget = Some(budget.clone());
    }
    for (i, terms) in templates.iter().enumerate() {
        let id = harness
            .authority
            .prepare_approval(terms, &digest(7))
            .unwrap();
        let grant = harness.signed_grant(terms, id, operation(80 + i as u8));
        harness.authority.activate_approval(&grant, 1500).unwrap();
    }
    let make_input = |index: usize, op: u8| {
        let terms = &templates[index];
        let svm = index == 1;
        let suite = terms.allowed_crypto_suites[0];
        let mut input = petal_input(terms, &provenances[index], operation(op), suite);
        let claim = input.request.petal_use_claim.as_mut().unwrap();
        claim.operation_class = provenances[index].operation_classes[0]
            .operation_class
            .clone();
        claim.declared_destinations.clear();
        claim.declared_debits = vec![DeclaredDebit {
            asset: if svm { svm_token.clone() } else { pusd.clone() },
            amount: DecimalU256::parse(if svm { "100000" } else { "1000000" }).unwrap(),
        }];
        claim.declared_fee = DeclaredFee::Fee {
            chain: if svm {
                sol.chain.clone()
            } else {
                pol.chain.clone()
            },
            asset: "native".into(),
            amount: DecimalU256::parse(if svm { "5000" } else { "10000000000000000" }).unwrap(),
        };
        claim.economic_effects = Some(EconomicEffectsV1 {
            spend: bloom_broker_api::DeclaredSpendKind::Bounded,
            schema_version: 1,
            payload_contexts: vec![SessionPayloadContext {
                payload_index: 0,
                network: if svm {
                    sol.chain.clone()
                } else {
                    pusd.chain.clone()
                },
                spending_accounts: vec![terms.key_ref.clone()],
            }],
            permission_effect: SessionPermissionEffect::None,
        });
        bind_operation_digest(&mut input, terms);
        input
    };
    let first = make_input(0, 91);
    for permission in [false, true] {
        let mut changed = first.clone();
        let effects = changed
            .request
            .petal_use_claim
            .as_mut()
            .unwrap()
            .economic_effects
            .as_mut()
            .unwrap();
        if permission {
            effects.permission_effect = SessionPermissionEffect::RequiresSeparateApproval;
        } else {
            effects.payload_contexts.clear();
        }
        bind_operation_digest(&mut changed, &templates[0]);
        assert!(harness.authority.authorize(&changed).is_err());
    }
    let decision = harness.authority.authorize(&first).unwrap();
    assert_eq!(
        decision.reserved_values[&format!("{}:{}", pusd.chain.as_str(), pusd.asset)].as_str(),
        "1000000"
    );
    let second = make_input(1, 92);
    harness.authority.authorize(&second).unwrap();
    assert!(
        harness
            .journal
            .session_budget_state(&first.request.approval_id, 1501)
            .unwrap()
            .is_some()
    );
    // Independent exact assets do not consume one another's allowance.
    harness.authority.authorize(&make_input(1, 93)).unwrap();
    let mut uncertified = provenances[0].clone();
    uncertified.operation_classes[0].economic_effects_schema = None;
    sign_zeroed(
        &mut uncertified,
        |p| &mut p.installer_signature,
        PROVENANCE_DOMAIN,
        &harness.installer_key,
    );
    harness.authority.install_provenance(&uncertified).unwrap();
    assert!(harness.authority.authorize(&make_input(0, 94)).is_err());
    harness.journal.verify_audit_chain().unwrap();
}

#[test]
fn native_evm_token_authority_binds_structural_scope_bytes_and_operation_identity() {
    typed_transfer_authority(false, true);
}
#[test]
fn any_recipient_erc20_authority_binds_bytes_and_accounts_for_token_and_gas() {
    typed_transfer_authority(true, true);
}
#[test]
fn any_recipient_erc20_requires_signed_wallet_policy_opt_in() {
    typed_transfer_authority(true, false);
}
fn typed_transfer_authority(erc20: bool, opt_in: bool) {
    use alloy::{
        consensus::{SignableTransaction, TxLegacy},
        primitives::{Address, TxKind, U256},
    };
    use bloom_broker_api::{
        SessionBudget, SessionMemberAllocation, SessionTokenPolicy, SessionValueCeiling,
        SystemSessionAction, SystemSessionChain, SystemSessionScope, SystemSessionUse,
        approved_session_asset, session_member_scope_digest,
    };
    let harness = Harness::new();
    let recipient = Address::repeat_byte(0x11);
    let native = AssetId {
        chain: token("evm-1"),
        asset: "native".into(),
    };
    let token_asset = AssetId {
        chain: native.chain.clone(),
        asset: "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48".into(),
    };
    let policy = CanonicalWalletPolicy {
        wallet_id: harness.wallet.clone(),
        maximum_approval_lifetime_ms: 100_000,
        allowed_petal_packages: vec![],
        allowed_destinations: vec![PolicyDestination {
            chain: native.chain.clone(),
            destination: if erc20 {
                if opt_in {
                    bloom_broker_api::ERC20_ANY_RECIPIENT.into()
                } else {
                    "0x9999999999999999999999999999999999999999".into()
                }
            } else {
                format!("{recipient:#x}")
            },
        }],
        required_verifiers: vec![],
        clear_signing: None,
    };
    let snapshot = signed_policy_snapshot(&harness, 2, &policy);
    harness.authority.install_policy(&snapshot).unwrap();
    let mut calldata = vec![0xa9, 0x05, 0x9c, 0xbb];
    calldata.extend_from_slice(&[0; 12]);
    calldata.extend_from_slice(recipient.as_slice());
    calldata.extend_from_slice(&U256::from(100u64).to_be_bytes::<32>());
    let tx = TxLegacy {
        chain_id: Some(1),
        nonce: 0,
        gas_price: 2,
        gas_limit: 21000,
        to: TxKind::Call(if erc20 {
            token_asset.asset.parse().unwrap()
        } else {
            recipient
        }),
        value: if erc20 {
            U256::ZERO
        } else {
            U256::from(1_000_000_000_000_000_000u64)
        },
        input: if erc20 {
            calldata.into()
        } else {
            Default::default()
        },
    };
    let bytes = tx.encoded_for_signing();
    let chain = SystemSessionChain::Evm {
        chain: native.chain.clone(),
        chain_id: DecimalU64::new(1),
    };
    let mut provenance = harness.system_provenance();
    provenance.subject = ProvenanceSubject::System {
        component_id: token("bloom-machine"),
        operation_class: token("evm.native-transfer"),
    };
    provenance.operation_classes = vec![ProvenanceOperationClass {
        zero_spend: false,
        economic_effects_schema: None,
        operation_class: token("evm.native-transfer"),
        fee_asset: Some(PolicyAsset {
            chain: native.chain.clone(),
            asset: "native".into(),
        }),
    }];
    sign_zeroed(
        &mut provenance,
        |p| &mut p.installer_signature,
        PROVENANCE_DOMAIN,
        &harness.installer_key,
    );
    let mut terms = exact_terms(&harness, &bytes);
    terms.subject = ApprovalSubject::System {
        component_id: token("bloom-machine"),
        operation_class: token("evm.native-transfer"),
    };
    terms.policy_version = snapshot.version.clone();
    terms.policy_digest = snapshot.policy_digest.clone();
    terms.provenance_digest = provenance.digest().unwrap();
    terms.allowed_crypto_suites = vec![CryptoSuite::Secp256k1Keccak256Recoverable];
    terms.limits.value_limits.clear();
    terms.selector = ApprovalSelector::NativeSession {
        scope: SystemSessionScope {
            any_erc20_recipient: erc20,
            component_id: token("bloom-machine"),
            actions: vec![if erc20 {
                SystemSessionAction::Erc20Transfer
            } else {
                SystemSessionAction::NativeTransfer
            }],
            chains: vec![chain.clone()],
            destinations: if erc20 {
                vec![]
            } else {
                vec![bloom_broker_api::PolicyDestination {
                    chain: native.chain.clone(),
                    destination: format!("{recipient:#x}"),
                }]
            },
            tokens: if erc20 {
                vec![token_asset.clone()]
            } else {
                vec![]
            },
            per_action_value_limits: vec![SessionValueCeiling {
                asset: native.clone(),
                maximum: DecimalU256::parse("2000000000000000000").unwrap(),
            }],
        },
    };
    if erc20 {
        terms.limits.max_operations = DecimalU64::new(10);
        terms.limits.max_signatures = DecimalU64::new(10);
        let ApprovalSelector::NativeSession { scope } = &mut terms.selector else {
            unreachable!()
        };
        scope.per_action_value_limits.push(SessionValueCeiling {
            asset: token_asset.clone(),
            maximum: DecimalU256::parse("150").unwrap(),
        });
    }
    let scope = session_member_scope_digest(&terms).unwrap();
    let template = terms.clone();
    terms.session_budget = Some(SessionBudget {
        petal_policy: None,
        token_policy: Some(SessionTokenPolicy {
            schema_version: 3,
            budget_nonce: nonce(95),
            member_scope_digests: vec![scope.clone()],
            member_templates: vec![template],
            member_backstop_allocations: vec![SessionMemberAllocation {
                scope_digest: scope,
                limits: terms.limits.clone(),
            }],
            assets: vec![approved_session_asset(&native).unwrap()],
        }),
        wallet_id: terms.wallet_id.clone(),
        policy_version: terms.policy_version.clone(),
        policy_digest: terms.policy_digest.clone(),
        wallet_revocation_epoch: terms.wallet_revocation_epoch.clone(),
        member_keys: vec![terms.key_ref.clone()],
        limits: terms.limits.clone(),
        per_action_value_limits: vec![],
        not_before_ms: terms.not_before_ms.clone(),
        expires_at_ms: terms.expires_at_ms.clone(),
    });
    let budget = terms.session_budget.as_mut().unwrap();
    budget.per_action_value_limits.push(SessionValueCeiling {
        asset: native.clone(),
        maximum: DecimalU256::parse("2000000000000000000").unwrap(),
    });
    budget
        .limits
        .value_limits
        .push(bloom_broker_api::ValueLimit {
            asset: native.clone(),
            lifetime: DecimalU256::parse("2000000000000000000").unwrap(),
            rolling_windows: vec![],
        });
    if erc20 {
        let budget = terms.session_budget.as_mut().unwrap();
        budget
            .token_policy
            .as_mut()
            .unwrap()
            .assets
            .push(approved_session_asset(&token_asset).unwrap());
        budget.per_action_value_limits.push(SessionValueCeiling {
            asset: token_asset.clone(),
            maximum: DecimalU256::parse("150").unwrap(),
        });
        budget
            .limits
            .value_limits
            .push(bloom_broker_api::ValueLimit {
                asset: token_asset.clone(),
                lifetime: DecimalU256::parse("1000").unwrap(),
                rolling_windows: vec![bloom_broker_api::ValueWindow {
                    maximum: DecimalU256::parse("200").unwrap(),
                    duration_ms: DecimalU64::new(604800000),
                }],
            });
    }
    let south_bytes = terms.signer_canonical_bytes().unwrap();
    let south: bloom_signer_api::SealedApprovalTerms =
        serde_json::from_slice(&south_bytes).unwrap();
    south.validate().unwrap();
    assert_eq!(south.approval_id().unwrap(), terms.approval_id().unwrap());
    let projected: serde_json::Value = serde_json::from_slice(&south_bytes).unwrap();
    assert_eq!(
        projected["selector"],
        serde_json::json!({"kind":"system","component_id":"bloom-machine","allowed_operation_classes":["evm.native-transfer"]})
    );
    assert!(projected.get("session_budget").is_none());
    if erc20 && !opt_in {
        let err = harness
            .authority
            .prepare_approval(&terms, &digest(44))
            .unwrap_err();
        assert!(err.to_string().contains("DESTINATION_NOT_ALLOWED"));
        return;
    }
    harness.activate(&terms, Some(&provenance));
    let mut input = exact_input(&harness, &terms, operation(96), &bytes);
    input.request.crypto_suite = CryptoSuite::Secp256k1Keccak256Recoverable;
    input.request.provenance = provenance.subject.clone();
    input.request.session_use = Some(SystemSessionUse {
        action: if erc20 {
            SystemSessionAction::Erc20Transfer
        } else {
            SystemSessionAction::NativeTransfer
        },
        chain,
        token: if erc20 {
            Some(token_asset.clone())
        } else {
            None
        },
        recipient: format!("{recipient:#x}"),
        amount: DecimalU256::parse(if erc20 { "100" } else { "1000000000000000000" }).unwrap(),
        maximum_fee: DecimalU256::parse("42000").unwrap(),
    });
    bind_operation_digest(&mut input, &terms);
    assert_eq!(
        harness
            .authority
            .request_operation_digest(&input.request)
            .unwrap(),
        input.request.operation_digest
    );
    let mut changed = input.clone();
    changed.request.session_use.as_mut().unwrap().amount = DecimalU256::parse("1").unwrap();
    bind_operation_digest(&mut changed, &terms);
    assert!(harness.authority.authorize(&changed).is_err());
    let decision = harness.authority.authorize(&input).unwrap();
    assert_eq!(
        decision.reserved_values["evm-1:native"].as_str(),
        if erc20 {
            "42000"
        } else {
            "1000000000000042000"
        }
    );
    if erc20 {
        assert_eq!(
            decision.reserved_values["evm-1:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"].as_str(),
            "100"
        );
        // Another unlisted recipient reuses the same grant and rolling pool.
        let mut data = tx.input.to_vec();
        data[16..36].copy_from_slice(Address::repeat_byte(0x22).as_slice());
        let next = TxLegacy {
            nonce: 1,
            input: data.into(),
            ..tx.clone()
        };
        let mut second = exact_input(&harness, &terms, operation(97), &next.encoded_for_signing());
        second.request.crypto_suite = input.request.crypto_suite;
        second.request.provenance = provenance.subject.clone();
        let mut use_ = input.request.session_use.clone().unwrap();
        use_.recipient = format!("{:#x}", Address::repeat_byte(0x22));
        second.request.session_use = Some(use_);
        bind_operation_digest(&mut second, &terms);
        harness.authority.authorize(&second).unwrap();
        let third_tx = TxLegacy { nonce: 2, ..next };
        let mut third = exact_input(
            &harness,
            &terms,
            operation(98),
            &third_tx.encoded_for_signing(),
        );
        third.request.crypto_suite = second.request.crypto_suite;
        third.request.provenance = provenance.subject.clone();
        third.request.session_use = second.request.session_use.clone();
        bind_operation_digest(&mut third, &terms);
        assert!(
            harness.authority.authorize(&third).is_err(),
            "third spend must exceed the shared rolling token cap"
        );
    }
    harness.journal.verify_audit_chain().unwrap();
}

#[test]
fn explicit_zero_spend_requires_certified_classes_persona_and_bound_contexts() {
    use bloom_broker_api::*;
    let harness = Harness::new();
    let mut provenance = harness.provenance();
    provenance.package_display_name = Some("Reviewed test package".into());
    provenance.operation_classes = vec!["example.first", "example.second"]
        .into_iter()
        .map(|class| ProvenanceOperationClass {
            zero_spend: true,
            economic_effects_schema: Some(1),
            operation_class: token(class),
            fee_asset: None,
        })
        .collect();
    sign_zeroed(
        &mut provenance,
        |r| &mut r.installer_signature,
        PROVENANCE_DOMAIN,
        &harness.installer_key,
    );
    let mut terms = petal_terms(&harness, &provenance);
    terms.limits.value_limits.clear();
    if let ApprovalSelector::Petal {
        allowed_operation_classes,
        ..
    } = &mut terms.selector
    {
        *allowed_operation_classes = vec![token("example.first"), token("example.second")];
    }
    let template = terms.clone();
    let scope = session_member_scope_digest(&terms).unwrap();
    terms.session_budget = Some(SessionBudget {
        petal_policy: Some(PetalSessionPolicy {
            persona: PetalSessionPersona::Trader,
            zero_spend_classes: vec![token("example.first"), token("example.second")],
            zero_spend_rate_limit: Some(SlidingWindow {
                maximum: DecimalU64::new(2),
                duration_ms: DecimalU64::new(3_600_000),
            }),
        }),
        token_policy: Some(SessionTokenPolicy {
            schema_version: 3,
            budget_nonce: nonce(98),
            member_scope_digests: vec![scope.clone()],
            member_templates: vec![template.clone()],
            member_backstop_allocations: vec![SessionMemberAllocation {
                scope_digest: scope,
                limits: template.limits.clone(),
            }],
            assets: vec![],
        }),
        wallet_id: terms.wallet_id.clone(),
        policy_version: terms.policy_version.clone(),
        policy_digest: terms.policy_digest.clone(),
        wallet_revocation_epoch: terms.wallet_revocation_epoch.clone(),
        member_keys: vec![terms.key_ref.clone()],
        limits: terms.limits.clone(),
        per_action_value_limits: vec![],
        not_before_ms: terms.not_before_ms.clone(),
        expires_at_ms: terms.expires_at_ms.clone(),
    });
    harness.activate(&terms, Some(&provenance));
    let make = |op, class| {
        let mut input = petal_input(
            &terms,
            &provenance,
            operation(op),
            CryptoSuite::Secp256k1Keccak256Recoverable,
        );
        let claim = input.request.petal_use_claim.as_mut().unwrap();
        claim.operation_class = token(class);
        claim.declared_debits.clear();
        claim.declared_destinations.clear();
        claim.declared_fee = DeclaredFee::None;
        claim.economic_effects = Some(EconomicEffectsV1 {
            spend: DeclaredSpendKind::None,
            schema_version: 1,
            payload_contexts: vec![SessionPayloadContext {
                payload_index: 0,
                network: token("message"),
                spending_accounts: vec![terms.key_ref.clone()],
            }],
            permission_effect: SessionPermissionEffect::None,
        });
        bind_operation_digest(&mut input, &terms);
        input
    };
    for mutation in 0..5 {
        let mut input = make(101, "example.first");
        let claim = input.request.petal_use_claim.as_mut().unwrap();
        match mutation {
            0 => claim.economic_effects = None,
            1 => claim.declared_debits.push(DeclaredDebit {
                asset: AssetId {
                    chain: token("evm-1"),
                    asset: "native".into(),
                },
                amount: DecimalU256::parse("1").unwrap(),
            }),
            2 => claim.economic_effects.as_mut().unwrap().payload_contexts[0]
                .spending_accounts
                .clear(),
            3 => {
                claim.economic_effects.as_mut().unwrap().permission_effect =
                    SessionPermissionEffect::RequiresSeparateApproval
            }
            _ => claim.economic_effects.as_mut().unwrap().payload_contexts[0].payload_index = 1,
        };
        bind_operation_digest(&mut input, &terms);
        assert!(
            harness
                .authority
                .authorize_for_clock_profile(&input, false)
                .is_err(),
            "mutation {mutation}"
        );
    }
    let mut first = make(101, "example.first");
    first
        .request
        .petal_use_claim
        .as_mut()
        .unwrap()
        .economic_effects
        .as_mut()
        .unwrap()
        .payload_contexts[0]
        .network = token("evm-99999");
    bind_operation_digest(&mut first, &terms);
    let decision = harness
        .authority
        .authorize_for_clock_profile(&first, false)
        .unwrap();
    assert!(decision.reserved_values.is_empty());
    harness
        .authority
        .authorize_for_clock_profile(&first, false)
        .unwrap();
    harness
        .authority
        .authorize_for_clock_profile(&make(102, "example.second"), false)
        .unwrap();
    let error = harness
        .authority
        .authorize_for_clock_profile(&make(103, "example.first"), false)
        .unwrap_err();
    assert!(error.to_string().contains("LIMIT_EXCEEDED_RATE"), "{error}");
    let mut institutional = terms.clone();
    institutional
        .session_budget
        .as_mut()
        .unwrap()
        .petal_policy
        .as_mut()
        .unwrap()
        .persona = PetalSessionPersona::Institutional;
    assert!(
        harness
            .authority
            .prepare_approval(&institutional, &digest(7))
            .is_err()
    );
    let mut uncertified = provenance.clone();
    uncertified.operation_classes[0].zero_spend = false;
    sign_zeroed(
        &mut uncertified,
        |r| &mut r.installer_signature,
        PROVENANCE_DOMAIN,
        &harness.installer_key,
    );
    harness.authority.install_provenance(&uncertified).unwrap();
    assert!(
        harness
            .authority
            .authorize_for_clock_profile(&make(103, "example.first"), false)
            .is_err()
    );
}

fn delete_fixture_wallet(harness: &Harness) {
    let mut receipt = CustodyResult {
        surface: Some(bloom_broker_api::CeremonySurfaceRef {
            surface_id: token("local"),
            identity_digest: digest(91),
        }),
        credential_authority_generation: Some(DecimalU64::new(0)),
        ceremony_kind: CeremonyKind::WalletDelete,
        custody_operation_id: operation(90),
        public_status: CeremonyState::Succeeded,
        wallet_id: Some(harness.wallet.clone()),
        public_key_refs: Vec::new(),
        credential_summaries: Vec::new(),
        initial_policy: None,
        receipt_digest: digest(90),
        encrypted_browser_result: None,
        signer_key_id: token("ceremony-key"),
        signer_signature: Base64UrlBytes::from_bytes(&[]),
    };
    sign_custody_receipt(&mut receipt, &harness.ceremony_key);
    harness
        .authority
        .adopt_custody_receipt(&receipt, 1_000)
        .unwrap();
}

#[test]
fn deleted_wallet_policy_cannot_be_reinstalled_by_a_late_read() {
    let directory = tempfile::tempdir().unwrap();
    let harness = Harness::open_at(directory.path());
    let stale = harness.authority.policy_snapshot(&harness.wallet).unwrap();
    delete_fixture_wallet(&harness);
    assert!(harness.authority.wallet_ids().unwrap().is_empty());
    assert!(
        harness.authority.install_policy(&stale).is_err(),
        "a signed snapshot obtained before deletion must not resurrect its wallet"
    );
    drop(harness);
    let reopened = Harness::open_at(directory.path());
    assert!(reopened.authority.install_policy(&stale).is_err());
    assert!(reopened.authority.wallet_ids().unwrap().is_empty());
}

#[test]
fn legacy_policy_row_without_late_read_evidence_is_preserved() {
    let directory = tempfile::tempdir().unwrap();
    let harness = Harness::open_at(directory.path());
    let connection = rusqlite::Connection::open(directory.path().join("journal.sqlite")).unwrap();
    let row: (String, String, String, String, String) = connection
        .query_row(
            "SELECT wallet_id,version,digest,snapshot_jcs,policy_jcs FROM policies",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .unwrap();
    delete_fixture_wallet(&harness);
    // A row alone is not proof of a released late read: deliberately omit
    // its policy.installed audit entry and require non-destructive handling.
    connection
        .execute(
            "INSERT INTO policies VALUES (?1,?2,?3,?4,?5)",
            rusqlite::params![row.0, row.1, row.2, row.3, row.4],
        )
        .unwrap();
    drop(connection);
    drop(harness);
    let reopened = Harness::open_at(directory.path());
    assert_eq!(
        reopened.authority.wallet_ids().unwrap(),
        vec![reopened.wallet.clone()]
    );
    assert!(reopened.authority.policy_snapshot(&reopened.wallet).is_ok());
}

#[test]
fn deletion_without_a_cached_policy_still_prevents_late_installation() {
    let directory = tempfile::tempdir().unwrap();
    let harness = Harness::open_at(directory.path());
    let connection = rusqlite::Connection::open(directory.path().join("journal.sqlite")).unwrap();
    connection
        .execute(
            "DELETE FROM policies WHERE wallet_id = ?1",
            [harness.wallet.as_str()],
        )
        .unwrap();
    drop(connection);
    delete_fixture_wallet(&harness);
    assert!(
        harness
            .authority
            .install_policy(&harness.policy_snapshot(1))
            .is_err()
    );
}

#[test]
fn deletion_allows_a_later_authorized_registration_or_import() {
    for kind in [CeremonyKind::WalletRegistration, CeremonyKind::WalletImport] {
        let directory = tempfile::tempdir().unwrap();
        let harness = Harness::open_at(directory.path());
        delete_fixture_wallet(&harness);
        let policy = harness.policy_snapshot(1);
        let mut receipt = CustodyResult {
            surface: Some(bloom_broker_api::CeremonySurfaceRef {
                surface_id: token("local"),
                identity_digest: digest(91),
            }),
            credential_authority_generation: Some(DecimalU64::new(0)),
            ceremony_kind: kind,
            custody_operation_id: operation(91),
            public_status: kind.successful_terminal_state().unwrap(),
            wallet_id: Some(harness.wallet.clone()),
            public_key_refs: Vec::new(),
            credential_summaries: Vec::new(),
            initial_policy: Some(policy.clone()),
            receipt_digest: digest(91),
            encrypted_browser_result: None,
            signer_key_id: token("ceremony-key"),
            signer_signature: Base64UrlBytes::from_bytes(&[]),
        };
        sign_custody_receipt(&mut receipt, &harness.ceremony_key);
        harness
            .authority
            .adopt_custody_receipt(&receipt, 2_000)
            .expect("a new authorized custody incarnation must not be blocked by an old deletion");
        assert_eq!(
            harness.authority.policy_snapshot(&harness.wallet).unwrap(),
            policy
        );
        drop(harness);
        let reopened = Harness::open_at(directory.path());
        assert_eq!(
            reopened
                .authority
                .policy_snapshot(&reopened.wallet)
                .unwrap(),
            policy
        );
    }
}
