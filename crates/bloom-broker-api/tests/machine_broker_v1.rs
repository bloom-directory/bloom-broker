use bloom_broker_api::*;
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest as _, Sha256};
use std::fmt::Debug;

fn token(value: &str) -> Token {
    Token::new(value).unwrap()
}

fn digest(value: u8) -> Digest32 {
    Digest32::from_bytes([value; 32])
}

fn operation(value: u8) -> OperationId {
    OperationId::from_bytes([value; 32])
}

fn key_ref() -> KeyRef {
    KeyRef {
        backend: token("local"),
        backend_instance: token("default"),
        locator: "key-1".into(),
        key_spec: KeySpec::Secp256k1,
        public_key_fingerprint: digest(1),
        derivation: None,
    }
}

fn approval_terms() -> SealedApprovalTerms {
    SealedApprovalTerms {
        subject: ApprovalSubject::Cli {
            client_id: token("cli"),
            command_class: token("wallet.sign"),
        },
        wallet_id: token("wallet"),
        key_ref: key_ref(),
        allowed_crypto_suites: vec![CryptoSuite::Secp256k1Keccak256Recoverable],
        selector: ApprovalSelector::Exact {
            ordered_payload_digests: vec![digest(2)],
            ordered_hashes: vec![digest(3)],
        },
        limits: ApprovalLimits {
            max_operations: DecimalU64::new(1),
            max_signatures: DecimalU64::new(1),
            operation_rate_limits: Vec::new(),
            signature_rate_limits: Vec::new(),
            value_limits: Vec::new(),
        },
        activation_mode: ActivationMode::BootBound,
        wallet_revocation_epoch: DecimalU64::new(0),
        policy_version: DecimalU64::new(1),
        policy_digest: digest(4),
        provenance_digest: digest(5),
        request_nonce: RequestNonce::from_bytes([6; 16]),
        issued_at_ms: DecimalU64::new(10),
        not_before_ms: DecimalU64::new(10),
        expires_at_ms: DecimalU64::new(20),
        renewal_of: None,
        session_budget: None,
    }
}

fn hello() -> HelloChallenge {
    HelloChallenge {
        service_id: token("bloom-machine"),
        boot_epoch: BootEpoch::from_bytes([7; 16]),
        protocol: BROKER_API_CURRENT,
        challenge: digest(8),
        application_key_id: token("app-key"),
        signature: Base64UrlBytes::from_bytes(&[9; 64]),
    }
}

fn readiness() -> Readiness {
    Readiness {
        service_id: token("bloom-broker"),
        service_version: "0.1.0".into(),
        build_digest: digest(10),
        boot_epoch: BootEpoch::from_bytes([11; 16]),
        state: ReadinessState::Ready,
        conditions: Vec::new(),
    }
}

fn capabilities() -> ServiceCapabilities {
    ServiceCapabilities {
        service_id: token("bloom-broker"),
        service_version: "0.1.0".into(),
        build_digest: digest(12),
        protocol_major: BROKER_API_MAJOR,
        protocol_minor_min: BROKER_API_MINOR_MIN,
        protocol_minor_max: BROKER_API_MINOR_MAX,
        methods: vec![token("system.hello")],
        schemas: vec![token("bloom.rpc-envelope.1")],
        backends: vec![BackendPublicCapability {
            backend_id: token("local"),
            backend_instance_id: token("default"),
            crypto_suites: vec![CryptoSuite::Secp256k1Keccak256Recoverable],
            derivation_schemes: vec![token("bip32")],
            networked: false,
        }],
        assurance_verifiers: vec![VerifierPublicCapability {
            verifier_id: token("webauthn"),
            verifier_digest: digest(13),
        }],
        frame_max_bytes: DecimalU64::new(FRAME_MAX_BYTES as u64),
    }
}

fn custody_prepare() -> CustodyPrepareRequest {
    CustodyPrepareRequest {
        ceremony_kind: CeremonyKind::WalletRegistration,
        surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
        custody_operation_id: operation(14),
        wallet_id: Some(token("wallet")),
        key_ref: Some(key_ref()),
        exact_terms_digest: digest(15),
        expected_input_class: token("none"),
        browser_output_recipient_key: None,
        petal_key_scope: None,
        legacy_passkey_migration: None,
        wallet_seed_profile: None,
        derivation_requests: Vec::new(),
        account_terms: None,
    }
}

fn policy_snapshot() -> SignedPolicySnapshot {
    SignedPolicySnapshot {
        wallet_id: token("wallet"),
        version: DecimalU64::new(1),
        canonical_policy: Base64UrlBytes::from_bytes(b"{}"),
        policy_digest: digest(16),
        policy_signing_key_id: token("policy-key"),
        policy_verifying_key: Base64UrlBytes::from_bytes(&[17; 32]),
        signer_signature: Base64UrlBytes::from_bytes(&[18; 64]),
    }
}

fn custody_result() -> CustodyResult {
    CustodyResult {
        surface: Some(CeremonySurfaceRef {
            surface_id: token("local"),
            identity_digest: digest(75),
        }),
        credential_authority_generation: Some(DecimalU64::new(0)),
        ceremony_kind: CeremonyKind::WalletRegistration,
        custody_operation_id: operation(14),
        public_status: CeremonyState::Completed,
        wallet_id: Some(token("wallet")),
        public_key_refs: vec![key_ref()],
        credential_summaries: vec![CredentialSummary {
            credential_id: Base64UrlBytes::from_bytes(&[19]),
            surface: Some(CeremonySurfaceRef {
                surface_id: token("local"),
                identity_digest: digest(75),
            }),
            rp_id: RpId::new("localhost").unwrap(),
            active: true,
        }],
        initial_policy: Some(policy_snapshot()),
        receipt_digest: digest(20),
        encrypted_browser_result: None,
        signer_key_id: token("signer-key"),
        signer_signature: Base64UrlBytes::from_bytes(&[21; 64]),
    }
}

fn policy_update() -> PolicyUpdateRequest {
    PolicyUpdateRequest {
        operation_id: operation(22),
        wallet_id: token("wallet"),
        baseline_version: DecimalU64::new(1),
        baseline_digest: digest(23),
        proposed_canonical_policy: Base64UrlBytes::from_bytes(b"{}"),
        proposed_policy_digest: digest(24),
        authority_diff_digest: digest(25),
        assurance_level: token("hardened"),
    }
}

fn policy_commit_receipt() -> PolicyCommitReceipt {
    PolicyCommitReceipt {
        operation_id: operation(22),
        wallet_id: token("wallet"),
        previous_version: DecimalU64::new(1),
        committed: policy_snapshot(),
        authority_diff_digest: digest(25),
        signer_key_id: token("signer-key"),
        signer_signature: Base64UrlBytes::from_bytes(&[29; 64]),
    }
}

fn signing_result() -> SigningResult {
    SigningResult {
        operation_id: operation(30),
        operation_digest: digest(31),
        signatures: vec![NormalizedSignature {
            crypto_suite: CryptoSuite::Secp256k1Keccak256Recoverable,
            bytes: Base64UrlBytes::from_bytes(&[32; 65]),
        }],
        signer_receipt_digest: digest(33),
        broker_receipt_digest: digest(34),
    }
}

fn machine_sign() -> MachineSignRequest {
    MachineSignRequest {
        session_use: None,
        operation_id: operation(30),
        operation_digest: digest(31),
        approval_id: digest(35),
        key_ref: key_ref(),
        crypto_suite: CryptoSuite::Secp256k1Keccak256Recoverable,
        payloads: SigningPayloads::Single {
            payload: Base64UrlBytes::from_bytes(&[36]),
        },
        petal_use_claim: None,
        system_use_claim: None,
        claim_assurance_evidence: None,
        provenance: ProvenanceSubject::Cli {
            client_id: token("cli"),
            command_class: token("wallet.sign"),
        },
    }
}
fn approval_status() -> ApprovalPublicStatus {
    ApprovalPublicStatus {
        approval_id: digest(35),
        wallet_id: token("wallet"),
        state: ApprovalLifecycleState::Active,
        effective_claim_assurance: Some(ClaimAssuranceLevel::MachineAsserted),
        ceremony_url: None,
        ceremony_expires_at_ms: None,
    }
}

fn revocation_state() -> RevocationState {
    RevocationState {
        wallet_id: token("wallet"),
        wallet_revocation_epoch: DecimalU64::new(1),
        wallet_tombstone: None,
        approval_tombstone_digest: digest(44),
        approval_tombstone_count: DecimalU64::new(0),
        observed_at_ms: DecimalU64::new(10),
        issuer_service_id: token("bloom-signer"),
        key_id: token("signer-key"),
        signature: Base64UrlBytes::from_bytes(&[45; 64]),
    }
}

fn ceremony_status() -> CeremonyPublicStatus {
    CeremonyPublicStatus {
        ceremony_id: digest(46),
        ceremony_kind: CeremonyKind::WalletRegistration,
        operation_id: operation(14),
        state: CeremonyState::AwaitingUser,
        expires_at_ms: DecimalU64::new(20),
        ceremony_url: Some("http://localhost:18734/ceremony/token".into()),
        receipt_digest: None,
    }
}
fn machine_requests() -> Vec<MachineBrokerRequest> {
    let id = IdRequest { id: digest(35) };
    let wallet = WalletRequest {
        wallet_id: token("wallet"),
    };
    let operation_request = OperationRequest {
        operation_id: operation(30),
    };
    vec![
        MachineBrokerRequest::SessionStop(SessionStopRequest {
            budget_id: digest(76),
            operation_id: operation(77),
            reason: "owner stopped".into(),
        }),
        MachineBrokerRequest::SystemHello(historical_hello()),
        MachineBrokerRequest::CardList(Empty {}),
        MachineBrokerRequest::TravelerList(Empty {}),
        MachineBrokerRequest::TravelerSave(TravelerSaveRequest {
            operation_id: operation(90),
            traveler_id: token("wife"),
            label: "Wife".into(),
        }),
        MachineBrokerRequest::TravelerDelete(TravelerDeleteRequest {
            operation_id: operation(91),
            traveler_id: token("wife"),
        }),
        MachineBrokerRequest::CardAdd(CardAddRequest {
            operation_id: operation(1),
            card_id: token("card-one"),
            label: "Synthetic card".into(),
        }),
        MachineBrokerRequest::CardDelete(CardDeleteRequest {
            operation_id: operation(2),
            card_id: token("card-one"),
        }),
        MachineBrokerRequest::CardStatus(OperationRequest {
            operation_id: operation(3),
        }),
        MachineBrokerRequest::CardCancel(OperationRequest {
            operation_id: operation(4),
        }),
        MachineBrokerRequest::BrokerReadiness(Empty {}),
        MachineBrokerRequest::BrokerCapabilities(Empty {}),
        MachineBrokerRequest::CeremonySurfaceStatus(Empty {}),
        MachineBrokerRequest::ActionValidate(digest(58)),
        MachineBrokerRequest::SealedApprovalPrepare(ApprovalPrepareRequest {
            evm_reported_token: None,
            evm_review_payloads: Vec::new(),
            message_review_payloads: Vec::new(),
            safe_review_payloads: Vec::new(),
            operation_id: operation(54),
            surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
            terms: approval_terms(),
            canonical_plan_facts_digest: digest(59),
            petal_use_claim: None,
            system_use_claim: None,
        }),
        MachineBrokerRequest::SealedApprovalStatus(id.clone()),
        MachineBrokerRequest::SealedApprovalList(wallet.clone()),
        MachineBrokerRequest::SealedApprovalLimitState(id.clone()),
        MachineBrokerRequest::SealedApprovalRevoke(RevokeRequest {
            operation_id: operation(60),
            approval_id: digest(35),
            wallet_id: token("wallet"),
            reason: "reviewed".into(),
        }),
        MachineBrokerRequest::SealedApprovalRevokeForKey(RevokeForKeyRequest {
            operation_id: operation(63),
            wallet_id: token("wallet"),
            key_ref: key_ref(),
            reason: "session stopped".into(),
        }),
        MachineBrokerRequest::SealedApprovalRevokeAll(WalletOperationRequest {
            operation_id: operation(61),
            wallet_id: token("wallet"),
        }),
        MachineBrokerRequest::SealedApprovalRenew(ApprovalRenewRequest {
            operation_id: operation(62),
            old_approval_id: digest(35),
            replacement_terms: approval_terms(),
        }),
        MachineBrokerRequest::SigningSign(machine_sign()),
        MachineBrokerRequest::SigningSignBatch(machine_sign()),
        MachineBrokerRequest::OperationStatus(operation_request.clone()),
        MachineBrokerRequest::OperationCancel(operation_request.clone()),
        MachineBrokerRequest::PolicyRead(wallet.clone()),
        MachineBrokerRequest::PolicyValidateUpdate(policy_update()),
        MachineBrokerRequest::PolicyCommitUpdate(PolicyCommitUpdateRequest {
            operation_id: operation(22),
            ceremony_receipt: custody_result(),
        }),
        MachineBrokerRequest::WalletListPublic(Empty {}),
        MachineBrokerRequest::WalletGetPublic(wallet.clone()),
        MachineBrokerRequest::WalletRegistrationPrepare(custody_prepare()),
        MachineBrokerRequest::WalletUnlockPrepare(custody_prepare()),
        MachineBrokerRequest::WalletImportPrepare(custody_prepare()),
        MachineBrokerRequest::WalletExportPrepare(custody_prepare()),
        MachineBrokerRequest::WalletDeletePrepare(custody_prepare()),
        MachineBrokerRequest::WalletAccounts(wallet.clone()),
        MachineBrokerRequest::KeyListPublic(wallet.clone()),
        MachineBrokerRequest::KeyGetPublic(KeyRequest { key_ref: key_ref() }),
        MachineBrokerRequest::KeyDerivationCapabilities(KeyRequest { key_ref: key_ref() }),
        MachineBrokerRequest::KeyDerivePrepare(custody_prepare()),
        MachineBrokerRequest::KeyListDerived(KeyRequest { key_ref: key_ref() }),
        MachineBrokerRequest::KeyEnrollPrepare(custody_prepare()),
        MachineBrokerRequest::AccountAllocatePrepare(account_allocate_prepare()),
        MachineBrokerRequest::AccountRetirePrepare(account_retire_prepare()),
        MachineBrokerRequest::CredentialListPublic(wallet),
        MachineBrokerRequest::CredentialAddPrepare(custody_prepare()),
        MachineBrokerRequest::CredentialCrossSurfacePrepare(CeremonyCrossSurfacePrepareRequest {
            operation_id: operation(64),
            wallet_id: token("wallet"),
            destination: bloom_broker_api::CeremonySurfaceSelection::Remote,
        }),
        MachineBrokerRequest::CredentialReplacePrepare(custody_prepare()),
        MachineBrokerRequest::CredentialRemovePrepare(custody_prepare()),
        MachineBrokerRequest::RecoveryPrepare(custody_prepare()),
        MachineBrokerRequest::CeremonyStatus(id.clone()),
        MachineBrokerRequest::CeremonyCancel(id),
        MachineBrokerRequest::CustodyResult(operation_request),
    ]
}

fn wallet_public() -> WalletPublic {
    WalletPublic {
        wallet_id: token("wallet"),
        wallet_kind: token("local"),
        root_key_ref: Some(key_ref()),
        key_refs: vec![key_ref()],
        policy_version: DecimalU64::new(1),
        policy_digest: digest(16),
        wallet_revocation_epoch: DecimalU64::new(0),
    }
}

fn key_public() -> KeyPublic {
    KeyPublic {
        key_ref: key_ref(),
        role: KeyRole::WalletRoot,
        canonical_public_key: Base64UrlBytes::from_bytes(&[63; 33]),
        addresses: vec!["0x1".into()],
        supported_crypto_suites: vec![CryptoSuite::Secp256k1Keccak256Recoverable],
    }
}

fn credential_public() -> CredentialPublic {
    CredentialPublic {
        credential_id: Base64UrlBytes::from_bytes(&[64]),
        wallet_id: token("wallet"),
        surface: Some(CeremonySurfaceRef {
            surface_id: token("local"),
            identity_digest: digest(75),
        }),
        created_at_ms: DecimalU64::new(10),
        state: CredentialState::Active,
    }
}

fn account_allocate_terms() -> AccountTerms {
    AccountTerms {
        schema: token("bloom.account_terms.v1"),
        wallet_id: token("wallet"),
        seed_profile: WalletSeedProfile::Bip39MulticurveV1,
        derivations: vec![DerivedAccountRequest {
            derivation_profile: DerivationProfile::Bip44EvmSecp256k1V1,
            requested_role: token("primary-evm"),
            account: None,
        }],
        retire_key_fingerprint: None,
        path_template: DerivationProfile::Bip44EvmSecp256k1V1
            .path_template()
            .to_owned(),
        key_spec: KeySpec::Secp256k1,
        allowed_crypto_suites: DerivationProfile::Bip44EvmSecp256k1V1
            .frozen_crypto_suites()
            .to_vec(),
        policy_version: DecimalU64::new(1),
        revocation_epoch: DecimalU64::new(1),
        replay_id: operation(70),
        expires_at_ms: DecimalU64::new(120),
        audit_purpose: token("allocate-derived-account"),
    }
}

fn account_allocate_prepare() -> CustodyPrepareRequest {
    let terms = account_allocate_terms();
    CustodyPrepareRequest {
        ceremony_kind: CeremonyKind::AccountAllocate,
        surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
        custody_operation_id: operation(70),
        wallet_id: Some(token("wallet")),
        key_ref: None,
        exact_terms_digest: terms.request_digest().unwrap(),
        expected_input_class: token("generic-custody-v1"),
        browser_output_recipient_key: None,
        petal_key_scope: None,
        legacy_passkey_migration: None,
        wallet_seed_profile: None,
        derivation_requests: terms.derivations.clone(),
        account_terms: Some(terms),
    }
}

fn account_retire_prepare() -> CustodyPrepareRequest {
    let mut terms = account_allocate_terms();
    terms.derivations.clear();
    terms.retire_key_fingerprint = Some(digest(74));
    CustodyPrepareRequest {
        ceremony_kind: CeremonyKind::AccountRetire,
        surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
        custody_operation_id: operation(72),
        wallet_id: Some(token("wallet")),
        key_ref: Some(key_ref()),
        exact_terms_digest: terms.request_digest().unwrap(),
        expected_input_class: token("generic-custody-v1"),
        browser_output_recipient_key: None,
        petal_key_scope: None,
        legacy_passkey_migration: None,
        wallet_seed_profile: None,
        derivation_requests: Vec::new(),
        account_terms: Some(terms),
    }
}

fn wallet_accounts() -> WalletAccountsPublic {
    WalletAccountsPublic {
        wallet_id: token("wallet"),
        seed_profile: WalletSeedProfile::Bip39MulticurveV1,
        accounts: vec![],
    }
}

fn machine_responses() -> Vec<MachineBrokerResponse> {
    let operation_status = OperationPublicStatus {
        operation_id: operation(30),
        operation_digest: digest(31),
        state: OperationState::Succeeded,
        result: Some(signing_result()),
        error: None,
    };
    let custody_prepared = CustodyPrepareResponse {
        ceremony_kind: CeremonyKind::WalletRegistration,
        custody_operation_id: operation(14),
        state: CustodyPrepareState::AwaitingUser,
        ceremony_url: "http://localhost:18734/ceremony/token".into(),
        ceremony_expires_at_ms: DecimalU64::new(20),
        signer_contribution_digest: digest(55),
    };
    vec![
        MachineBrokerResponse::SessionStop(SessionStopResponse {
            budget_id: digest(76),
            revoked: vec![],
            pending: vec![],
        }),
        MachineBrokerResponse::SystemHello(historical_hello()),
        MachineBrokerResponse::BrokerReadiness(readiness()),
        MachineBrokerResponse::BrokerCapabilities(historical_capabilities()),
        MachineBrokerResponse::CeremonySurfaceStatus(CeremonyExposureStatus {
            desired_mode: CeremonyExposureMode::LocalhostOnly,
            desired_revision: DecimalU64::new(1),
            effective_mode: CeremonyExposureMode::LocalhostOnly,
            effective_revision: DecimalU64::new(1),
            local_origin: "http://localhost:18734".into(),
            remote_origin: None,
            remote_tls_ready: false,
            remote_routing_ready: false,
            stage: CeremonyExposureStage::LocalhostOnly,
        }),
        MachineBrokerResponse::ActionValidate(digest(58)),
        MachineBrokerResponse::SealedApprovalPrepare(SealedApprovalPrepareResponse {
            approval_id: digest(35),
            state: ApprovalPrepareState::AwaitingCeremony,
            ceremony_url: "http://localhost:18734/ceremony/token".into(),
            ceremony_expires_at_ms: DecimalU64::new(20),
            review_manifest_digest: digest(27),
        }),
        MachineBrokerResponse::SealedApprovalStatus(approval_status()),
        MachineBrokerResponse::SealedApprovalList(vec![approval_status()]),
        MachineBrokerResponse::SealedApprovalLimitState(ApprovalLimitState {
            approval_id: digest(35),
            committed_operations: DecimalU64::new(0),
            reserved_operations: DecimalU64::new(0),
            quarantined_operations: DecimalU64::new(0),
            committed_signatures: DecimalU64::new(0),
            reserved_signatures: DecimalU64::new(0),
            quarantined_signatures: DecimalU64::new(0),
            session_budget_state: None,
        }),
        MachineBrokerResponse::SealedApprovalRevoke(approval_status()),
        MachineBrokerResponse::SealedApprovalRevokeForKey(vec![approval_status()]),
        MachineBrokerResponse::SealedApprovalRevokeAll(revocation_state()),
        MachineBrokerResponse::SealedApprovalRenew(SealedApprovalPrepareResponse {
            approval_id: digest(35),
            state: ApprovalPrepareState::AwaitingCeremony,
            ceremony_url: "http://localhost:18734/ceremony/token".into(),
            ceremony_expires_at_ms: DecimalU64::new(20),
            review_manifest_digest: digest(27),
        }),
        MachineBrokerResponse::SigningSign(signing_result()),
        MachineBrokerResponse::SigningSignBatch(signing_result()),
        MachineBrokerResponse::OperationStatus(operation_status.clone()),
        MachineBrokerResponse::OperationCancel(operation_status),
        MachineBrokerResponse::PolicyRead(policy_snapshot()),
        MachineBrokerResponse::PolicyValidateUpdate(PolicyUpdatePrepareResponse {
            operation_id: operation(22),
            ceremony_kind: CeremonyKind::PolicyUpdate,
            ceremony_url: "http://localhost:18734/ceremony/token".into(),
            ceremony_expires_at_ms: DecimalU64::new(20),
            review_manifest_digest: digest(27),
        }),
        MachineBrokerResponse::PolicyCommitUpdate(policy_commit_receipt()),
        MachineBrokerResponse::WalletListPublic(vec![wallet_public()]),
        MachineBrokerResponse::WalletGetPublic(wallet_public()),
        MachineBrokerResponse::WalletRegistrationPrepare(custody_prepared.clone()),
        MachineBrokerResponse::WalletUnlockPrepare(custody_prepared.clone()),
        MachineBrokerResponse::WalletImportPrepare(custody_prepared.clone()),
        MachineBrokerResponse::WalletExportPrepare(custody_prepared.clone()),
        MachineBrokerResponse::WalletDeletePrepare(custody_prepared.clone()),
        MachineBrokerResponse::WalletAccounts(wallet_accounts()),
        MachineBrokerResponse::KeyListPublic(vec![key_public()]),
        MachineBrokerResponse::KeyGetPublic(key_public()),
        MachineBrokerResponse::KeyDerivationCapabilities(vec![token("bip32")]),
        MachineBrokerResponse::KeyListDerived(vec![key_public()]),
        MachineBrokerResponse::KeyDerivePrepare(custody_prepared.clone()),
        MachineBrokerResponse::KeyEnrollPrepare(custody_prepared.clone()),
        MachineBrokerResponse::AccountAllocatePrepare(custody_prepared.clone()),
        MachineBrokerResponse::AccountRetirePrepare(custody_prepared.clone()),
        MachineBrokerResponse::CredentialListPublic(vec![credential_public()]),
        MachineBrokerResponse::CredentialAddPrepare(custody_prepared.clone()),
        MachineBrokerResponse::CredentialCrossSurfacePrepare(CeremonyCrossSurfacePrepareResponse {
            operation_id: operation(64),
            ceremony_id: digest(65),
            state: CeremonyState::AwaitingUser,
            destination_url: "https://abcdefghijklmnopqrstuv2345.relay.bloom.directory/#cap=token"
                .into(),
            expires_at_ms: DecimalU64::new(20),
        }),
        MachineBrokerResponse::CredentialReplacePrepare(custody_prepared.clone()),
        MachineBrokerResponse::CredentialRemovePrepare(custody_prepared.clone()),
        MachineBrokerResponse::TravelerList(vec![TravelerPublic {
            traveler_id: token("wife"),
            label: "Wife".into(),
            fields: vec![TravelerField::GivenName, TravelerField::FamilyName],
        }]),
        MachineBrokerResponse::TravelerSave(custody_prepared.clone()),
        MachineBrokerResponse::TravelerDelete(custody_prepared.clone()),
        MachineBrokerResponse::CardList(vec![CardPublic {
            card_id: token("card-one"),
            label: "Synthetic card".into(),
            brand: "Card".into(),
            last4: "4242".into(),
        }]),
        MachineBrokerResponse::CardAdd({
            let mut p = custody_prepared.clone();
            p.ceremony_kind = CeremonyKind::CardAdd;
            p
        }),
        MachineBrokerResponse::CardDelete({
            let mut p = custody_prepared.clone();
            p.ceremony_kind = CeremonyKind::CardDelete;
            p
        }),
        MachineBrokerResponse::CardStatus(CardOperationStatus {
            operation_id: operation(3),
            state: CardOperationState::Prepared,
        }),
        MachineBrokerResponse::CardCancel(CardOperationStatus {
            operation_id: operation(4),
            state: CardOperationState::Cancelled,
        }),
        MachineBrokerResponse::RecoveryPrepare(custody_prepared),
        MachineBrokerResponse::CeremonyStatus(ceremony_status()),
        MachineBrokerResponse::CeremonyStatus({
            let mut s = ceremony_status();
            s.ceremony_kind = CeremonyKind::CardCheckout;
            s
        }),
        MachineBrokerResponse::CeremonyCancel(ceremony_status()),
        MachineBrokerResponse::CustodyResult(custody_result()),
    ]
}

fn assert_wire_digest<T>(name: &str, values: Vec<T>, expected: &str)
where
    T: Clone + Debug + DeserializeOwned + Eq + Serialize,
{
    let mut aggregate = Sha256::new();
    for value in values {
        let frame = encode_frame(&value).unwrap();
        assert_eq!(decode_frame::<T>(&frame).unwrap(), value, "{name}");
        aggregate.update(frame);
    }
    assert_eq!(hex::encode(aggregate.finalize()), expected, "{name}");
}

#[test]
fn every_machine_broker_variant_matches_frozen_v1_frames() {
    // The generic session release's 1.10 fixture includes token allowances and scope stop.
    // Existing optional session fields are omitted from these baseline frames.
    // The signing fixture combines the remote-ceremony methods and
    // surface selection with native and Safe review fields, cards and private
    // travelers. Empty review vectors remain omitted from pre-existing frames.
    assert_eq!(MachineBrokerMethod::ALL.len(), 54);
    assert_wire_digest(
        "machine requests",
        machine_requests(),
        "b94da5ff3c899179f27e7f2c316c8140382e283cb8d8ab1b5dc5b3d76a9c09a0",
    );
    assert_wire_digest(
        "machine responses",
        machine_responses(),
        "3797ee68ca1332e0c8d21b0b7e4de92c42958d65508ea63d5a1cfe5069fca028",
    );
}

#[test]
fn legacy_signed_custody_result_keeps_its_original_canonical_bytes() {
    let mut legacy = custody_result();
    legacy.surface = None;
    legacy.credential_authority_generation = None;
    for credential in &mut legacy.credential_summaries {
        credential.surface = None;
    }
    let stored = serde_json::to_value(&legacy).unwrap();
    assert!(stored.get("surface").is_none());
    assert!(stored.get("credential_authority_generation").is_none());
    assert!(stored["credential_summaries"][0].get("surface").is_none());
    let reloaded: CustodyResult = serde_json::from_value(stored.clone()).unwrap();
    assert_eq!(reloaded, legacy);
    let mut unsigned = stored.as_object().unwrap().clone();
    unsigned.remove("signer_signature");
    assert_eq!(
        reloaded.unsigned_canonical_bytes().unwrap(),
        serde_jcs::to_vec(&unsigned).unwrap(),
        "reloading a historic receipt must not change its signed bytes"
    );
}

#[test]
fn fake_machine_peer_is_compatible_and_unknown_fields_fail_closed() {
    fn framed(json: &[u8]) -> Vec<u8> {
        let mut frame = (json.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(json);
        frame
    }
    let json = br#"{"body":{"wallet_id":"wallet"},"method":"wallet.get_public"}"#;
    let frame = framed(json);
    let request: MachineBrokerRequest = decode_frame(&frame).unwrap();
    assert_eq!(
        request,
        MachineBrokerRequest::WalletGetPublic(WalletRequest {
            wallet_id: token("wallet")
        })
    );
    assert_eq!(encode_frame(&request).unwrap(), frame);
    assert!(
        decode_frame::<MachineBrokerRequest>(&framed(
            br#"{"body":{"extra":true,"wallet_id":"wallet"},"method":"wallet.get_public"}"#
        ))
        .is_err()
    );
    assert!(MachineBrokerMethod::parse("signer.sign").is_err());
}

#[test]
fn capabilities_advertise_only_the_broker_owned_api_range() {
    let advertised = capabilities();
    assert_eq!(advertised.protocol_major, BROKER_API_RANGE.major);
    assert_eq!(advertised.protocol_minor_min, BROKER_API_RANGE.minor_min);
    assert_eq!(advertised.protocol_minor_max, BROKER_API_RANGE.minor_max);
    assert_eq!(advertised.protocol_major, BROKER_API_CURRENT.major);
    assert_eq!(advertised.protocol_minor_max, BROKER_API_CURRENT.minor);
}

// Freeze the historical vectors separately from current strict negotiation.
// Optional session fields must remain omitted to preserve old signed bytes.
fn historical_hello() -> HelloChallenge {
    let mut hello = hello();
    hello.protocol.minor = 7;
    hello
}
fn historical_capabilities() -> ServiceCapabilities {
    let mut capabilities = capabilities();
    capabilities.protocol_minor_min = 7;
    capabilities.protocol_minor_max = 7;
    capabilities
}
