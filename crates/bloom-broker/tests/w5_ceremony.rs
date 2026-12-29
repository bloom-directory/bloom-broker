#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires disposable store produced by the released Broker/Signer fixture binary"]
async fn released_legacy_policy_migrates_through_the_real_signer_boundary() {
    let authenticator = VirtualAuthenticator::from_seed(b"pm80-disposable-policy-owner");
    let directory = tempfile::tempdir().unwrap();
    let fixture = std::path::PathBuf::from(
        std::env::var_os("BLOOM_PM80_RELEASED_STORE").expect("set released fixture path"),
    );
    for entry in std::fs::read_dir(&fixture).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            std::fs::copy(entry.path(), directory.path().join(entry.file_name())).unwrap();
        }
    }
    let signer_database = directory.path().join("signer.sqlite");
    let registry = Arc::new(BackendRegistry::from_compiled(Vec::new()).unwrap());
    let signer_engine = Arc::new(
        SignerEngine::open(
            &signer_database,
            Token::new("broker-app-1").unwrap(),
            SigningKey::from_bytes(&[7; 32]).verifying_key(),
            SigningKey::from_bytes(&[6; 32]).verifying_key(),
            Token::new("signer-revocation-key").unwrap(),
            SigningKey::from_bytes(&[4; 32]),
            signer_audit_keys(),
            registry,
        )
        .unwrap(),
    );
    let signer_ceremony = Arc::new(
        SignerCeremonyService::new(
            signer_engine.clone(),
            Token::new("signer-ceremony-key").unwrap(),
            SigningKey::from_bytes(&[9; 32]),
        )
        .unwrap(),
    );
    let socket_path = directory.path().join("signer.sock");
    let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
    let effective_uid = fs::metadata(directory.path()).unwrap().uid();
    let broker_identity = local_identity("bloom-broker", [0x31; 32], "31");
    let signer_identity = local_identity("bloom-signer", [0x32; 32], "32");
    let signer_acl = peer_acl(&signer_identity, effective_uid);
    let broker_acl = peer_acl(&broker_identity, effective_uid);
    let broker_journal_path = directory.path().join("broker-journal.sqlite");
    let broker_authority_path = directory.path().join("broker-authority.sqlite");
    let journal = Arc::new(
        BrokerJournal::open(&broker_journal_path, Arc::new(ServiceTestAuditSigner)).unwrap(),
    );
    let signer_rpc = Arc::new(SignerRpcService::new(
        signer_engine.clone(),
        signer_ceremony.clone(),
        Arc::new(
            SignerClock::new(
                signer_engine.clone(),
                test_time_source(),
                signer_identity.boot_epoch.clone(),
            )
            .unwrap(),
        ),
        signer_identity.boot_epoch.clone(),
        digest("e2"),
        "test",
    ));
    let signer_server = tokio::spawn({
        let signer_identity = signer_identity.clone();
        let signer_rpc = signer_rpc.clone();
        let signer_journals = TestSignerJournalExchange(signer_engine.clone());
        async move {
            let quota = EndpointQuota::new(16, 1_000, 60_000, 1_000, 60_000).unwrap();
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                bloom_triad_local_transport::dispatch_connection_with_journal_heads::<
                    BrokerSignerRequest,
                    BrokerSignerResponse,
                    bloom_signer_api::ProtocolError,
                    _,
                    _,
                >(
                    &mut stream,
                    &signer_identity,
                    &broker_acl,
                    bloom_signer_api::SIGNER_API_CURRENT,
                    bloom_signer_api::SIGNER_API_RANGE,
                    &quota,
                    &signer_journals,
                    |request| BrokerSignerService::dispatch(signer_rpc.as_ref(), request),
                )
                .await
                .unwrap();
            }
        }
    });
    let signer_client = BrokerSignerClient::connect_unix(
        &socket_path,
        broker_identity.clone(),
        signer_acl.clone(),
        journal.clone(),
        Arc::new(AcceptingCheckpointSink),
    )
    .unwrap();
    let authority = Arc::new(
        BrokerAuthority::open(
            &broker_authority_path,
            journal.clone(),
            BTreeMap::new(),
            Token::new("installer-key").unwrap(),
            SigningKey::from_bytes(&[5; 32]).verifying_key(),
            Token::new("signer-ceremony-key").unwrap(),
            SigningKey::from_bytes(&[9; 32]).verifying_key(),
            Token::new("signer-revocation-key").unwrap(),
            SigningKey::from_bytes(&[4; 32]).verifying_key(),
            AssuranceRegistry::compiled(Vec::new()).unwrap(),
        )
        .unwrap(),
    );
    let ceremony = CeremonyBroker::open_with_manifest_signer(
        directory.path().join("ceremony.sqlite"),
        Arc::new(signer_client.clone()),
        Token::new("broker-app-1").unwrap(),
        SigningKey::from_bytes(&[7; 32]),
        journal.clone(),
    )
    .unwrap();
    let broker = BrokerRpcService::new(
        authority.clone(),
        journal.clone(),
        Arc::new(
            BrokerClock::new(
                journal.clone(),
                test_time_source(),
                broker_identity.boot_epoch.clone(),
            )
            .unwrap(),
        ),
        ceremony,
        signer_client.clone(),
        Token::new("broker-app-1").unwrap(),
        SigningKey::from_bytes(&[7; 32]),
        broker_identity.boot_epoch.clone(),
        digest("e3"),
        "test",
    )
    .unwrap();

    let wallet_id = Token::new("quiet-lilac").unwrap();
    let original: SignedPolicySnapshot =
        serde_json::from_slice(&std::fs::read(fixture.join("policy-snapshot.json")).unwrap())
            .unwrap();
    let baseline = authority.policy_snapshot(&wallet_id).unwrap();
    assert_eq!(
        baseline, original,
        "upgrade must preserve signed canonical policy bytes"
    );
    let old: CanonicalWalletPolicy =
        serde_json::from_slice(&baseline.canonical_policy.decode()).unwrap();
    let mut terms: SealedApprovalTerms =
        serde_json::from_value(serde_json::to_value(approval_request().terms).unwrap()).unwrap();
    terms.wallet_id = wallet_id.clone();
    terms.policy_version = baseline.version.clone();
    terms.policy_digest = baseline.policy_digest.clone();
    let current = if old.clear_signing.is_none() {
        let observed = MachineBrokerService::dispatch(
            &broker,
            MachineBrokerRequest::PolicyRead(WalletRequest {
                wallet_id: wallet_id.clone(),
            }),
        )
        .await
        .unwrap();
        assert!(
            matches!(observed, MachineBrokerResponse::PolicyRead(snapshot) if snapshot == original)
        );
        // A plain released policy requires no owner migration. Continue through
        // the same real approval/signing path as the migrated policy below.
        baseline.clone()
    } else {
        let denied = authority
            .prepare_approval(&terms, &digest("a1"))
            .unwrap_err();
        assert!(
            denied.to_string().contains("POLICY_MIGRATION_REQUIRED"),
            "{denied}"
        );
        let mut proposed = old.clone();
        proposed.clear_signing = None;
        let authority_diff = canonical_policy_authority_diff(&old, &proposed);
        assert_eq!(
            authority_diff.removed_legacy_clear_signing,
            old.clear_signing
        );
        let bytes = serde_jcs::to_vec(&proposed).unwrap();
        let mut update = PolicyUpdateRequest {
            operation_id: operation("f1"),
            wallet_id: wallet_id.clone(),
            baseline_version: baseline.version.clone(),
            baseline_digest: baseline.policy_digest.clone(),
            proposed_canonical_policy: Base64UrlBytes::from_bytes(&bytes),
            proposed_policy_digest: Digest32::from_bytes(sha2::Sha256::digest(&bytes).into()),
            authority_diff_digest: authority_diff.digest().unwrap(),
            assurance_level: Token::new("user_verified").unwrap(),
        };
        // Cancelling a real owner migration must leave the signed policy intact.
        MachineBrokerService::dispatch(
            &broker,
            MachineBrokerRequest::PolicyValidateUpdate(update.clone()),
        )
        .await
        .unwrap();
        MachineBrokerService::dispatch(
            &broker,
            MachineBrokerRequest::CeremonyCancel(bloom_broker_api::IdRequest {
                id: Digest32::from_bytes(update.operation_id.to_bytes()),
            }),
        )
        .await
        .unwrap();
        assert_eq!(authority.policy_snapshot(&wallet_id).unwrap(), original);
        update.operation_id = operation("f2");
        tokio::time::sleep(std::time::Duration::from_millis(2_100)).await;
        let prepared = match MachineBrokerService::dispatch(
            &broker,
            MachineBrokerRequest::PolicyValidateUpdate(update.clone()),
        )
        .await
        .unwrap()
        {
            MachineBrokerResponse::PolicyValidateUpdate(prepared) => prepared,
            other => panic!("unexpected prepare: {other:?}"),
        };
        assert_eq!(authority.policy_snapshot(&wallet_id).unwrap(), original);
        let token = url_token(&prepared.ceremony_url);
        let session_response = broker
            .ceremony()
            .router()
            .oneshot(
                Request::builder()
                    .uri("/api/session")
                    .header(header::HOST, "localhost:18734")
                    .header("x-bloom-ceremony-token", token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let session: serde_json::Value = serde_json::from_slice(
            &session_response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes(),
        )
        .unwrap();
        assert_eq!(
            session["review_manifest"]["authority_diff"],
            serde_json::to_value(&authority_diff).unwrap()
        );
        let challenge: CeremonyChallenge =
            serde_json::from_value(session["challenges"][0]["binding"].clone()).unwrap();
        let contribution: CustodySignerContribution =
            serde_json::from_value(session["signer_contribution"].clone()).unwrap();
        let assertion = authenticator.assertion(&challenge.canonical_bytes().unwrap(), 3);
        let aad = CustodyHpkeAad {
            surface: bloom_signer_api::legacy_local_surface(),
            ceremony_id: contribution.ceremony_id.clone(),
            ceremony_kind: CeremonyKind::PolicyUpdate,
            custody_operation_id: update.operation_id.clone(),
            signer_nonce: contribution.signer_nonce.clone(),
            signer_contribution_digest: contribution.digest().unwrap(),
            wallet_id: Some(wallet_id.clone()),
            key_ref: None,
            credential_id: Some(assertion.credential_id.clone()),
            expected_input_class: Token::new("policy_update_credential_prf").unwrap(),
        }
        .canonical_bytes()
        .unwrap();
        let plaintext = serde_jcs::to_vec(&serde_json::json!({
            "credential_prf": Base64UrlBytes::from_bytes(&authenticator.deterministic_prf()),
            "effect": {"kind": "policy_update"},
        }))
        .unwrap();
        let encrypted_input = seal_hpke(
            &contribution.hpke_recipient_key,
            b"bloom-custody-input/v1",
            &aad,
            &plaintext,
        )
        .unwrap();
        let completed = signer_ceremony
            .complete_policy_update(
                PolicyUpdateCeremonyCompleteRequest {
                    custody: CustodyCompleteRequest {
                        ceremony_kind: CeremonyKind::PolicyUpdate,
                        custody_operation_id: update.operation_id.clone(),
                        ceremony_id: contribution.ceremony_id,
                        proof: WebAuthnCeremonyProof::Assertion { assertion },
                        encrypted_input: Some(encrypted_input),
                        public_binding_digest: update.terms_digest().unwrap(),
                    },
                },
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis()
                    .try_into()
                    .unwrap(),
            )
            .unwrap();

        broker
            .ceremony()
            .expire_sessions(contribution.expires_at_ms.get() + 1)
            .unwrap();
        let _recovered = broker_custody_result(&broker, update.operation_id.clone()).await;
        let committed = match MachineBrokerService::dispatch(
            &broker,
            MachineBrokerRequest::PolicyCommitUpdate(PolicyCommitUpdateRequest {
                operation_id: update.operation_id.clone(),
                ceremony_receipt: custody_result_to_machine(&completed),
            }),
        )
        .await
        .unwrap()
        {
            MachineBrokerResponse::PolicyCommitUpdate(receipt) => receipt,
            other => panic!("unexpected commit: {other:?}"),
        };
        assert_eq!(
            committed.committed.version.get(),
            original.version.get() + 1
        );
        let migrated: CanonicalWalletPolicy =
            serde_json::from_slice(&committed.committed.canonical_policy.decode()).unwrap();
        assert_eq!(migrated, proposed);
        assert!(
            authority.prepare_approval(&terms, &digest("a1")).is_err(),
            "old policy-bound grants remain invalid"
        );
        assert_eq!(
            rusqlite::Connection::open(&broker_journal_path)
                .unwrap()
                .pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))
                .unwrap(),
            3
        );
        committed.committed
    };
    let reopened = BrokerAuthority::open(
        &broker_authority_path,
        journal.clone(),
        BTreeMap::new(),
        Token::new("installer-key").unwrap(),
        SigningKey::from_bytes(&[5; 32]).verifying_key(),
        Token::new("signer-ceremony-key").unwrap(),
        SigningKey::from_bytes(&[9; 32]).verifying_key(),
        Token::new("signer-revocation-key").unwrap(),
        SigningKey::from_bytes(&[4; 32]).verifying_key(),
        AssuranceRegistry::compiled(Vec::new()).unwrap(),
    )
    .unwrap();
    assert_eq!(reopened.policy_snapshot(&wallet_id).unwrap(), current);
    let authority = Arc::new(reopened);
    let broker = BrokerRpcService::new(
        authority.clone(),
        journal.clone(),
        Arc::new(
            BrokerClock::new(
                journal.clone(),
                test_time_source(),
                broker_identity.boot_epoch.clone(),
            )
            .unwrap(),
        ),
        broker.ceremony().clone(),
        signer_client.clone(),
        Token::new("broker-app-1").unwrap(),
        SigningKey::from_bytes(&[7; 32]),
        broker_identity.boot_epoch.clone(),
        digest("e3"),
        "test",
    )
    .unwrap();
    let public = match MachineBrokerService::dispatch(
        &broker,
        MachineBrokerRequest::WalletGetPublic(WalletRequest {
            wallet_id: wallet_id.clone(),
        }),
    )
    .await
    .unwrap()
    {
        MachineBrokerResponse::WalletGetPublic(public) => public,
        other => panic!("unexpected wallet projection: {other:?}"),
    };
    let accounts = match MachineBrokerService::dispatch(
        &broker,
        MachineBrokerRequest::WalletAccounts(WalletRequest {
            wallet_id: wallet_id.clone(),
        }),
    )
    .await
    .unwrap()
    {
        MachineBrokerResponse::WalletAccounts(accounts) => accounts,
        other => panic!("unexpected accounts: {other:?}"),
    };
    let account_key = accounts
        .accounts
        .iter()
        .find(|account| {
            account.path == "m/44'/60'/0'/0/0"
                && account.derivation_profile
                    == bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1
        })
        .expect("registered EVM account zero")
        .key_ref
        .clone();
    let mut provenance = ProvenanceRecord {
        package_display_name: None,
        subject: ProvenanceSubject::Cli {
            client_id: Token::new("bloom-cli").unwrap(),
            command_class: Token::new("wallet-sign").unwrap(),
        },
        publisher: Token::new("fixture-publisher").unwrap(),
        petal_lineage: None,
        operation_classes: vec![ProvenanceOperationClass {
            zero_spend: false,
            economic_effects_schema: None,
            operation_class: Token::new("wallet-sign").unwrap(),
            fee_asset: None,
        }],
        installer_key_id: Token::new("installer-key").unwrap(),
        installer_signature: Base64UrlBytes::from_bytes(&[]),
    };
    sign_provenance(&mut provenance, &SigningKey::from_bytes(&[5; 32]));
    authority.install_provenance(&provenance).unwrap();
    let payload = b"disposable software-owner migration proof";
    let payload_digest = Digest32::from_bytes(sha2::Sha256::digest(payload).into());
    let current_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let mut approval_terms = terms.clone();
    approval_terms.key_ref = account_key;
    approval_terms.policy_version = current.version.clone();
    approval_terms.policy_digest = current.policy_digest.clone();
    approval_terms.wallet_revocation_epoch = public.wallet_revocation_epoch;
    approval_terms.provenance_digest =
        Digest32::from_bytes(sha2::Sha256::digest(serde_jcs::to_vec(&provenance).unwrap()).into());
    approval_terms.activation_mode = ActivationMode::BootBound;
    approval_terms.issued_at_ms = DecimalU64::new(current_ms);
    approval_terms.not_before_ms = DecimalU64::new(current_ms);
    approval_terms.expires_at_ms = DecimalU64::new(current_ms + 60_000);
    approval_terms.request_nonce = RequestNonce::from_bytes([0x77; 16]);
    approval_terms.selector = ApprovalSelector::Exact {
        ordered_payload_digests: vec![payload_digest.clone()],
        ordered_hashes: vec![payload_digest],
    };
    let approval_operation = operation("f3");
    let approval_prepared = match MachineBrokerService::dispatch(
        &broker,
        MachineBrokerRequest::SealedApprovalPrepare(ApprovalPrepareRequest {
            operation_id: approval_operation.clone(),
            terms: approval_terms.clone(),
            canonical_plan_facts_digest: approval_terms.approval_digest().unwrap(),
            surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
            evm_reported_token: None,
            evm_review_payloads: vec![],
            message_review_payloads: vec![],
            safe_review_payloads: vec![],
            petal_use_claim: None,
            system_use_claim: None,
        }),
    )
    .await
    .unwrap()
    {
        MachineBrokerResponse::SealedApprovalPrepare(prepared) => prepared,
        other => panic!("unexpected approval: {other:?}"),
    };
    let child_key = key_to_signer(&approval_terms.key_ref);
    let approval_token = url_token(&approval_prepared.ceremony_url);
    let approval_status = broker
        .ceremony()
        .public_status(&approval_operation)
        .unwrap();
    let approval_id = approval_status.ceremony_id.to_string();
    let approval_app = broker.ceremony().router();
    let approval_session_response = approval_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", &approval_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let approval_session: serde_json::Value = serde_json::from_slice(
        &approval_session_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let approval_challenge: CeremonyChallenge =
        serde_json::from_value(approval_session["challenges"][0]["binding"].clone()).unwrap();
    let approval_contribution: SignerCeremonyContribution =
        serde_json::from_value(approval_session["signer_contribution"].clone()).unwrap();
    let approval_assertion =
        authenticator.assertion(&approval_challenge.canonical_bytes().unwrap(), 4);
    let approval_aad = LocalPrfHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: approval_contribution.ceremony_id.clone(),
        signer_nonce: approval_contribution.signer_nonce.clone(),
        approval_id: approval_terms.approval_id().unwrap(),
        approval_digest: approval_terms.approval_digest().unwrap(),
        review_manifest_digest: approval_prepared.review_manifest_digest.clone(),
        key_ref: child_key.clone(),
        allowed_crypto_suites: approval_terms
            .allowed_crypto_suites
            .iter()
            .cloned()
            .map(crypto_suite_to_signer)
            .collect(),
        credential_id: approval_assertion.credential_id.clone(),
        activation_mode: activation_mode_to_signer(approval_terms.activation_mode.clone()),
        wallet_revocation_epoch: approval_terms.wallet_revocation_epoch.clone(),
    }
    .canonical_bytes()
    .unwrap();
    let approval_encrypted = seal_hpke(
        approval_contribution
            .ephemeral_encryption_public_key
            .as_ref()
            .unwrap(),
        b"bloom-local-prf/v1",
        &approval_aad,
        &authenticator.deterministic_prf(),
    )
    .unwrap();
    let approval_complete_response = approval_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/session/{approval_id}/complete"))
                .header(header::HOST, "localhost:18734")
                .header(header::ORIGIN, "http://localhost:18734")
                .header("x-bloom-ceremony-token", &approval_token)
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "proof": {"kind": "assertion", "assertion": approval_assertion},
                        "encrypted_input": approval_encrypted,
                        "public_binding_digest": approval_terms.approval_digest().unwrap()
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approval_complete_response.status(), StatusCode::OK);
    let approval_receipt: SignerActivationReceipt = serde_json::from_slice(
        &approval_complete_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(
        approval_receipt.approval_id,
        approval_terms.approval_id().unwrap()
    );

    let mut signing = exact_petal_sign_request(
        &approval_terms,
        operation("f4"),
        digest("d1"),
        "/unused",
        payload,
    );
    signing.provenance = provenance.subject;
    let result =
        MachineBrokerService::dispatch(&broker, MachineBrokerRequest::SigningSign(signing))
            .await
            .unwrap();
    match result {
        MachineBrokerResponse::SigningSign(result) => assert_eq!(result.signatures.len(), 1),
        other => panic!("unexpected signing result: {other:?}"),
    }
    if let Some(output) = std::env::var_os("BLOOM_PM80_UPGRADED_STORE_OUT") {
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        for entry in std::fs::read_dir(directory.path()).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_file()
                && entry.file_name().to_string_lossy().ends_with(".sqlite")
            {
                let destination = output
                    .join(entry.file_name())
                    .to_string_lossy()
                    .replace('\'', "''");
                rusqlite::Connection::open(entry.path())
                    .unwrap()
                    .execute_batch(&format!("VACUUM INTO '{destination}'"))
                    .unwrap();
            }
        }
    }
    signer_server.abort();
}

use axum::{
    body::Body,
    http::{Request, StatusCode, Version, header},
};
use bloom_audit_checkpoint::{AppendOutcome, CheckpointError, CheckpointSink};
use bloom_broker::{
    authority::{AssuranceRegistry, BrokerAuthority, canonical_policy_authority_diff},
    ceremony::{
        CEREMONY_ADDR_V4, CEREMONY_OWNER_HEADER, CEREMONY_OWNER_VALUE, CeremonyBroker,
        CeremonyCompletionObserver, CeremonyEndpoint, CeremonyLimits, CeremonySigner,
        ReviewManifestContext,
    },
    clock::BrokerClock,
    journal::{AuditSigner, BrokerJournal, NewApprovalRecord},
    service::BrokerRpcService,
    signer_client::BrokerSignerClient,
};
use bloom_broker_api::{
    ActivationMode, ApprovalLifecycleState, ApprovalLimits, ApprovalPrepareRequest,
    ApprovalSelector, ApprovalSubject, AssetId, Base64UrlBytes, BootEpoch, CanonicalWalletPolicy,
    CeremonyState, ClaimAssurance, ClaimAssuranceLevel, CryptoSuite, CustodyPrepareResponse,
    DecimalU64, DecimalU256, DeclaredDebit, DeclaredDestination, DeclaredFee, Digest32, KeyRef,
    KeySpec, MachineBrokerRequest, MachineBrokerResponse, MachineBrokerService, MachineSignRequest,
    OperationId, OperationRequest, PROVENANCE_RECORD_SIGNATURE_DOMAIN, PetalKeyScope,
    PetalLineageMembership, PetalUseClaim, PolicyCommitUpdateRequest, PolicyDestination,
    PolicyUpdateRequest, ProtocolError, ProtocolErrorCode, ProvenanceOperationClass,
    ProvenanceRecord, ProvenanceSubject, RateLimitDetails, RequestNonce, RevokeRequest,
    SealedApprovalTerms, SignedJournalHead, SignedPolicySnapshot, SigningPayloads, Token,
    WalletRequest,
};
use bloom_broker_debug_driver::{VirtualAuthenticator, seal_hpke};
use bloom_signer::{
    ceremony::SignerCeremonyService,
    clock::SignerClock,
    engine::{SignerAuditKeys, SignerEngine},
    hpke::{CUSTODY_OUTPUT_INFO, HpkeRecipient},
    registry::BackendRegistry,
    service::SignerRpcService,
};
use bloom_signer_api::{
    BrokerSignerRequest, BrokerSignerResponse, BrokerSignerService, CeremonyChallenge,
    CeremonyCompleteRequest, CeremonyKind, CeremonyPhase, CeremonyPrepareRequest,
    CeremonyWebAuthnOptions, ControlRequest, ControlResponse, CustodyCompleteRequest,
    CustodyHpkeAad, CustodyOutputHpkeAad, CustodyPrepareRequest, CustodyResult,
    CustodySignerContribution, LegacyPasskeyMigrationPublic, LocalPrfHpkeAad,
    PolicyUpdateCeremonyCompleteRequest, PolicyUpdateCeremonyPrepareRequest,
    RevocationControlService, SignerActivationReceipt, SignerCeremonyContribution,
    SignerCeremonyStatus, SignerPreparedApproval, SignerPreparedCustody, WalletOperationRequest,
    WebAuthnCeremonyProof,
};
use bloom_triad_local_transport::{EndpointQuota, JournalExchange, LocalIdentity, PeerAcl};
use ed25519_dalek::{Signer as _, SigningKey, Verifier as _, VerifyingKey};
use http_body_util::BodyExt as _;
use sha2::Digest as _;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tower::ServiceExt as _;

static EPHEMERAL_PORT_GUARD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn card_test_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

async fn card_session_json(
    broker: &CeremonyBroker,
    prepared: &CustodyPrepareResponse,
) -> serde_json::Value {
    let response = broker
        .router()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", url_token(&prepared.ceremony_url))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

async fn card_approve(
    broker: &CeremonyBroker,
    prepared: &CustodyPrepareResponse,
    auth: &VirtualAuthenticator,
    input: serde_json::Value,
    count: u32,
) -> (StatusCode, serde_json::Value) {
    let session = card_session_json(broker, prepared).await;
    let contribution: CustodySignerContribution =
        serde_json::from_value(session["signer_contribution"].clone()).unwrap();
    let challenges: Vec<CeremonyChallenge> = session["challenges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| serde_json::from_value(v["binding"].clone()).unwrap())
        .collect();
    let proof = if challenges.len() == 2 {
        WebAuthnCeremonyProof::Registration {
            attestation: auth.attestation(&challenges[0].canonical_bytes().unwrap()),
            prf_assertion: Some(auth.assertion(&challenges[1].canonical_bytes().unwrap(), count)),
        }
    } else {
        WebAuthnCeremonyProof::Assertion {
            assertion: auth.assertion(&challenges[0].canonical_bytes().unwrap(), count),
        }
    };
    let aad = CustodyHpkeAad {
        surface: contribution.surface.clone(),
        ceremony_id: contribution.ceremony_id.clone(),
        ceremony_kind: contribution.ceremony_kind,
        custody_operation_id: contribution.custody_operation_id.clone(),
        signer_nonce: contribution.signer_nonce.clone(),
        signer_contribution_digest: contribution.digest().unwrap(),
        wallet_id: None,
        key_ref: None,
        credential_id: Some(auth.credential_id().clone()),
        expected_input_class: contribution.expected_input_class.clone(),
    };
    let envelope = seal_hpke(
        &contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad.canonical_bytes().unwrap(),
        &serde_json::to_vec(&input).unwrap(),
    )
    .unwrap();
    let response = broker.router().oneshot(Request::builder().method("POST").uri(format!("/api/session/{}/complete",contribution.ceremony_id))
        .header(header::HOST,"localhost:18734").header(header::ORIGIN,"http://localhost:18734").header("sec-fetch-site","same-origin")
        .header("x-bloom-ceremony-token",url_token(&prepared.ceremony_url)).header(header::CONTENT_TYPE,"application/json")
        .body(Body::from(serde_json::to_vec(&serde_json::json!({"proof":proof,"encrypted_input":envelope,"public_binding_digest":contribution.review_manifest_digest})).unwrap())).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn failed_verifying_write_leaves_card_ceremony_retryable() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("journal.sqlite");
    let journal = Arc::new(BrokerJournal::open(&path, Arc::new(ServiceTestAuditSigner)).unwrap());
    let broker = CeremonyBroker::open(
        directory.path().join("ceremonies.sqlite"),
        real_ceremony_signer(),
        journal,
    )
    .unwrap();
    let id = operation("b1");
    let prepared = broker
        .prepare_card(
            id.clone(),
            bloom_signer_api::CardEffect::SaveTraveler {
                traveler_id: Token::new("self").unwrap(),
                label: "Me".into(),
            },
            card_test_now(),
        )
        .unwrap();
    let session = card_session_json(&broker, &prepared).await;
    let auth = VirtualAuthenticator::generate_for_registration(
        serde_json::from_value(session["webauthn_options"]["registration_user_handle"].clone())
            .unwrap(),
        "http://localhost:18734",
    );
    let input = serde_json::json!({
        "credential_prf": Base64UrlBytes::from_bytes(&auth.deterministic_prf()),
        "traveler": {"given_name":"Synthetic", "family_name":"Traveler"}
    });
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER fail_verifying BEFORE INSERT ON pending_card_sessions
        BEGIN SELECT RAISE(ABORT, 'injected write failure'); END;",
    )
    .unwrap();
    assert_eq!(
        card_approve(&broker, &prepared, &auth, input.clone(), 1)
            .await
            .0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(broker.status(&id), Some(CeremonyState::AwaitingUser));
    assert!(broker.traveler_list().unwrap().is_empty());
    db.execute_batch("DROP TRIGGER fail_verifying").unwrap();
    assert_eq!(
        card_approve(&broker, &prepared, &auth, input, 1).await.0,
        StatusCode::OK
    );
    assert_eq!(broker.traveler_list().unwrap().len(), 1);
}

#[tokio::test]
async fn private_traveler_save_and_release_use_real_signer_and_hide_values() {
    use bloom_broker::ceremony::{
        CheckoutIntakeRequest, CheckoutIntakeResponse, bind_checkout_intake,
        serve_checkout_listener,
    };
    use bloom_signer_api::{CardEffect, TravelerField, TravelerFillScope};
    use std::os::unix::fs::PermissionsExt;
    let broker = CeremonyBroker::new(real_ceremony_signer());
    let first = broker
        .prepare_card(
            operation("b1"),
            CardEffect::SaveTraveler {
                traveler_id: Token::new("wife").unwrap(),
                label: "Wife".into(),
            },
            card_test_now(),
        )
        .unwrap();
    let session = card_session_json(&broker, &first).await;
    let auth = VirtualAuthenticator::generate_for_registration(
        serde_json::from_value(session["webauthn_options"]["registration_user_handle"].clone())
            .unwrap(),
        "http://localhost:18734",
    );
    let prf = Base64UrlBytes::from_bytes(&auth.deterministic_prf());
    for (prepared, given, count) in [(&first, "SyntheticWife", 1)] {
        let input = serde_json::json!({"credential_prf":prf,"traveler":{"given_name":given,"family_name":"SyntheticFamily","born_on":"1992-02-29","nationality":"CA"}});
        assert_eq!(
            card_approve(&broker, prepared, &auth, input, count).await.0,
            StatusCode::OK
        );
    }
    let second = broker
        .prepare_card(
            operation("b2"),
            CardEffect::SaveTraveler {
                traveler_id: Token::new("self").unwrap(),
                label: "Me".into(),
            },
            card_test_now(),
        )
        .unwrap();
    assert_eq!(
        card_approve(
            &broker,
            &second,
            &auth,
            serde_json::json!({"credential_prf":prf,
        "traveler":{"given_name":"SyntheticSelf","family_name":"SyntheticFamily"}}),
            2
        )
        .await
        .0,
        StatusCode::OK
    );
    let public = serde_json::to_string(&broker.traveler_list().unwrap()).unwrap();
    for secret in [
        "SyntheticWife",
        "SyntheticSelf",
        "SyntheticFamily",
        "1992-02-29",
    ] {
        assert!(!public.contains(secret));
    }
    assert!(broker.card_list().unwrap().is_empty());
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o710)).unwrap();
    let socket = dir.path().join("traveler.sock");
    let listener = bind_checkout_intake(&socket).unwrap();
    let service = tokio::spawn(serve_checkout_listener(
        broker.clone(),
        listener,
        fs::metadata(dir.path()).unwrap().uid(),
    ));
    let recipient = HpkeRecipient::generate();
    let saved = card_intake(&socket, CheckoutIntakeRequest::Saved).await;
    match saved {
        CheckoutIntakeResponse::Saved { cards, travelers } => {
            assert!(cards.is_empty());
            assert_eq!(travelers.len(), 2);
            let projection = serde_json::to_string(&travelers).unwrap();
            assert!(!projection.contains("SyntheticWife"));
            assert!(!projection.contains("SyntheticSelf"));
        }
        _ => panic!("saved metadata unavailable"),
    }
    let prepared = match card_intake(
        &socket,
        CheckoutIntakeRequest::Traveler {
            operation_id: operation("b3"),
            traveler_id: Token::new("wife").unwrap(),
            scope: TravelerFillScope {
                origin: "https://airline.example".into(),
                frame_origins: vec!["https://airline.example".into()],
                document_binding: Digest32::from_bytes([3; 32]),
                fields: vec![TravelerField::GivenName, TravelerField::FamilyName],
            },
            recipient_key: recipient.public_key().clone(),
            challenge_url: "http://127.0.0.1:28740/private?token=synthetic".into(),
        },
    )
    .await
    {
        CheckoutIntakeResponse::Prepared(prepared) => prepared,
        _ => panic!("private traveler prepare failed"),
    };
    let session = card_session_json(&broker, &prepared).await;
    assert_eq!(session["review_manifest"]["traveler"]["label"], "Wife");
    assert!(!session.to_string().contains("SyntheticWife"));
    assert_eq!(
        card_approve(
            &broker,
            &prepared,
            &auth,
            serde_json::json!({"credential_prf":prf}),
            3
        )
        .await
        .0,
        StatusCode::OK
    );
    let (receipt, aad) = match card_intake(
        &socket,
        CheckoutIntakeRequest::Result {
            operation_id: operation("b3"),
        },
    )
    .await
    {
        CheckoutIntakeResponse::Result {
            receipt: Some(receipt),
            output_aad: Some(aad),
            ..
        } => (receipt, aad),
        _ => panic!("missing private traveler output"),
    };
    let plaintext = recipient
        .open(
            receipt.encrypted_browser_result.as_ref().unwrap(),
            CUSTODY_OUTPUT_INFO,
            &aad.canonical_bytes().unwrap(),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(plaintext.expose_to_backend()).unwrap(),
        serde_json::json!({"given_name":"SyntheticWife","family_name":"SyntheticFamily"})
    );
    service.abort();
}

#[tokio::test]
async fn card_checkout_private_delivery_replays_and_manual_has_no_release() {
    use bloom_broker::ceremony::{
        CheckoutIntakeRequest, CheckoutIntakeResponse, bind_checkout_intake,
        serve_checkout_listener,
    };
    use bloom_signer_api::{CardEffect, CheckoutFacts};
    use std::os::unix::fs::PermissionsExt;
    let broker = CeremonyBroker::new(real_ceremony_signer());
    let card_id = Token::new("private-card").unwrap();
    let added = broker
        .prepare_card(
            operation("a1"),
            CardEffect::Add {
                card_id: card_id.clone(),
                label: "Test card".into(),
            },
            card_test_now(),
        )
        .unwrap();
    let session = card_session_json(&broker, &added).await;
    let auth = VirtualAuthenticator::generate_for_registration(
        serde_json::from_value(session["webauthn_options"]["registration_user_handle"].clone())
            .unwrap(),
        "http://localhost:18734",
    );
    let prf = Base64UrlBytes::from_bytes(&auth.deterministic_prf());
    assert_eq!(
        card_approve(
            &broker,
            &added,
            &auth,
            serde_json::json!({
                "credential_prf":prf,"card":{"number":"4242424242424242",
                "expiry_month":12,"expiry_year":2034,"name":"Synthetic Card"}
            }),
            1
        )
        .await
        .0,
        StatusCode::OK
    );
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("facts.sock");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o710)).unwrap();
    let listener = bind_checkout_intake(&socket).unwrap();
    let uid = fs::metadata(dir.path()).unwrap().uid();
    let service = tokio::spawn(serve_checkout_listener(broker.clone(), listener, uid));
    let key = HpkeRecipient::generate();
    let challenge = "http://localhost:28740/private?token=test-capability";
    let not_jpeg = card_intake(
        &socket,
        CheckoutIntakeRequest::Prepare {
            operation_id: operation("a9"),
            card_id: card_id.clone(),
            facts: CheckoutFacts {
                origin: "https://merchant.example".into(),
                payment_frame_origins: vec!["https://js.stripe.com".into()],
                total_minor: 399,
                currency: "USD".into(),
                installments: 1,
                recurring: false,
                renewal_minor: None,
                renewal_period: None,
                renewal_starts_on: None,
            },
            recipient_key: key.public_key().clone(),
            agent_description: "Unverified description".into(),
            challenge_url: challenge.into(),
            order_preview: Some(Base64UrlBytes::from_bytes(b"<svg/>")),
            order_fields: vec![],
        },
    )
    .await;
    assert!(matches!(not_jpeg, CheckoutIntakeResponse::Error { .. }));
    // A realistic full-page JPEG is far larger than the other intake fields.
    let mut jpeg = vec![0xff, 0xd8, 0xff, 0xe0];
    jpeg.resize(900_000, 7);
    let prepared = match card_intake(
        &socket,
        CheckoutIntakeRequest::Prepare {
            operation_id: operation("a2"),
            card_id: card_id.clone(),
            facts: CheckoutFacts {
                origin: "https://merchant.example".into(),
                payment_frame_origins: vec!["https://js.stripe.com".into()],
                total_minor: 399,
                currency: "USD".into(),
                installments: 1,
                recurring: false,
                renewal_minor: None,
                renewal_period: None,
                renewal_starts_on: None,
            },
            recipient_key: key.public_key().clone(),
            agent_description: "Unverified description".into(),
            challenge_url: challenge.into(),
            order_preview: Some(Base64UrlBytes::from_bytes(&jpeg)),
            order_fields: vec![bloom_broker::ceremony::OrderField {
                label: "Nombres *".into(),
                value: "Synthetic Traveler".into(),
            }],
        },
    )
    .await
    {
        CheckoutIntakeResponse::Prepared(p) => p,
        _ => panic!("prepare rejected"),
    };
    let session = card_session_json(&broker, &prepared).await;
    let preview_uri = format!(
        "/api/session/{}/order-preview",
        session["ceremony_id"].as_str().unwrap()
    );
    let preview = |token: Option<String>| {
        let mut request = Request::builder()
            .uri(&preview_uri)
            .header(header::HOST, "localhost:18734");
        if let Some(token) = token {
            request = request.header("x-bloom-ceremony-token", token);
        }
        broker
            .router()
            .oneshot(request.body(Body::empty()).unwrap())
    };
    let shown = preview(Some(url_token(&prepared.ceremony_url)))
        .await
        .unwrap();
    assert_eq!(shown.status(), StatusCode::OK);
    assert_eq!(shown.headers()[header::CONTENT_TYPE], "image/jpeg");
    let shown = axum::body::to_bytes(shown.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(shown.as_ref(), jpeg.as_slice());
    assert_eq!(preview(None).await.unwrap().status(), StatusCode::FORBIDDEN);
    // Entered details reach the review page only, never the session projection.
    let fields = broker
        .router()
        .oneshot(
            Request::builder()
                .uri(preview_uri.replace("order-preview", "order-fields"))
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", url_token(&prepared.ceremony_url))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fields.status(), StatusCode::OK);
    let fields: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(fields.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        fields,
        serde_json::json!([{"label":"Nombres *","value":"Synthetic Traveler"}])
    );
    assert!(!session.to_string().contains("Synthetic Traveler"));
    assert!(
        !session
            .to_string()
            .contains(&Base64UrlBytes::from_bytes(&jpeg).encoded()[..64])
    );
    let contribution: CustodySignerContribution =
        serde_json::from_value(session["signer_contribution"].clone()).unwrap();
    assert!(!session.to_string().contains("test-capability"));
    let (status, private_response) = card_approve(
        &broker,
        &prepared,
        &auth,
        serde_json::json!({"credential_prf":prf,"cvc":"937"}),
        2,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(private_response["challenge_url"], challenge);
    let public = serde_json::to_string(&broker.public_status(&operation("a2")).unwrap()).unwrap();
    assert!(!public.contains("test-capability"));
    assert!(!public.contains("encrypted_browser_result"));
    let receipt = match card_intake(
        &socket,
        CheckoutIntakeRequest::Result {
            operation_id: operation("a2"),
        },
    )
    .await
    {
        CheckoutIntakeResponse::Result {
            receipt: Some(r), ..
        } => r,
        _ => panic!("missing private receipt"),
    };
    let contribution_digest = contribution.digest().unwrap();
    let public_binding_digest = contribution.review_manifest_digest.clone();
    let aad = CustodyOutputHpkeAad {
        surface: contribution.surface,
        ceremony_id: contribution.ceremony_id,
        ceremony_kind: contribution.ceremony_kind,
        custody_operation_id: operation("a2"),
        signer_contribution_digest: contribution_digest,
        public_binding_digest,
    };
    let plaintext = key
        .open(
            receipt.encrypted_browser_result.as_ref().unwrap(),
            CUSTODY_OUTPUT_INFO,
            &aad.canonical_bytes().unwrap(),
        )
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(plaintext.expose_to_backend()).unwrap();
    assert!(value["number"] == "4242424242424242" && value["cvc"] == "937");
    // A second read has only a public receipt, never the one-use CVC.
    match card_intake(
        &socket,
        CheckoutIntakeRequest::Result {
            operation_id: operation("a2"),
        },
    )
    .await
    {
        CheckoutIntakeResponse::Result {
            receipt: Some(again),
            output_aad: Some(again_aad),
            ..
        } => {
            assert!(again.encrypted_browser_result.is_none());
            assert_eq!(again.receipt_digest, receipt.receipt_digest);
            assert_eq!(*again_aad, aad);
        }
        _ => panic!("public receipt missing"),
    }
    // Machine's status never carries the sealed receipt.
    let public = broker.card_status(&operation("a2")).unwrap();
    assert!(public.receipt.is_none() && public.output_aad.is_none());
    let completed_session = broker
        .router()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", url_token(&prepared.ceremony_url))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(completed_session.status(), StatusCode::FORBIDDEN);
    let manual = match card_intake(
        &socket,
        CheckoutIntakeRequest::Manual {
            operation_id: operation("a3"),
            card_id: Some(card_id),
            agent_description: "Manual review".into(),
            challenge_url: challenge.into(),
        },
    )
    .await
    {
        CheckoutIntakeResponse::Prepared(p) => p,
        _ => panic!("manual rejected"),
    };
    assert_eq!(
        card_approve(
            &broker,
            &manual,
            &auth,
            serde_json::json!({"credential_prf":prf}),
            4
        )
        .await
        .0,
        StatusCode::OK
    );
    let manual_receipt = card_intake(
        &socket,
        CheckoutIntakeRequest::Result {
            operation_id: operation("a3"),
        },
    )
    .await;
    assert!(matches!(manual_receipt, CheckoutIntakeResponse::Result {
        receipt:Some(ref receipt),..
    } if receipt.encrypted_browser_result.is_none()));
    service.abort();
    let denied_socket = dir.path().join("denied.sock");
    let listener = bind_checkout_intake(&denied_socket).unwrap();
    let denied = tokio::spawn(serve_checkout_listener(broker, listener, uid + 1));
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::UnixStream::connect(&denied_socket)
        .await
        .unwrap();
    let _ = stream
        .write_all(b"{\"method\":\"result\",\"operation_id\":\"a2\"}\n")
        .await;
    let mut output = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.read_to_end(&mut output),
    )
    .await
    .unwrap();
    assert!(output.is_empty());
    denied.abort();
}

/// Signer commits before Broker publishes the one-time output. A `Result`
/// arriving in that gap must wait for the output, not report bare success.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn card_result_never_reports_success_before_its_private_output() {
    use bloom_broker::ceremony::{
        CheckoutIntakeRequest, CheckoutIntakeResponse, bind_checkout_intake,
        serve_checkout_listener,
    };
    use bloom_signer_api::{CardEffect, CheckoutFacts};
    use std::os::unix::fs::PermissionsExt;
    let signer = real_ceremony_signer();
    let broker = CeremonyBroker::new(signer.clone());
    let card_id = Token::new("private-card").unwrap();
    let added = broker
        .prepare_card(
            operation("e1"),
            CardEffect::Add {
                card_id: card_id.clone(),
                label: "Test card".into(),
            },
            card_test_now(),
        )
        .unwrap();
    let session = card_session_json(&broker, &added).await;
    let auth = VirtualAuthenticator::generate_for_registration(
        serde_json::from_value(session["webauthn_options"]["registration_user_handle"].clone())
            .unwrap(),
        "http://localhost:18734",
    );
    let prf = Base64UrlBytes::from_bytes(&auth.deterministic_prf());
    let input = serde_json::json!({"credential_prf":prf,"card":{"number":"4242424242424242",
        "expiry_month":12,"expiry_year":2034,"name":"Synthetic Card"}});
    assert_eq!(
        card_approve(&broker, &added, &auth, input, 1).await.0,
        StatusCode::OK
    );
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o710)).unwrap();
    let socket = dir.path().join("facts.sock");
    let listener = bind_checkout_intake(&socket).unwrap();
    let service = tokio::spawn(serve_checkout_listener(
        broker.clone(),
        listener,
        fs::metadata(dir.path()).unwrap().uid(),
    ));
    let recipient = HpkeRecipient::generate();
    let prepared = match card_intake(
        &socket,
        CheckoutIntakeRequest::Prepare {
            operation_id: operation("e2"),
            card_id,
            facts: CheckoutFacts {
                origin: "https://merchant.example".into(),
                payment_frame_origins: vec!["https://js.stripe.com".into()],
                total_minor: 399,
                currency: "USD".into(),
                installments: 1,
                recurring: false,
                renewal_minor: None,
                renewal_period: None,
                renewal_starts_on: None,
            },
            recipient_key: recipient.public_key().clone(),
            agent_description: "Unverified description".into(),
            challenge_url: "http://localhost:28740/private?token=test-capability".into(),
            order_preview: None,
            order_fields: Vec::new(),
        },
    )
    .await
    {
        CheckoutIntakeResponse::Prepared(prepared) => prepared,
        _ => panic!("checkout prepare rejected"),
    };
    let (committed_tx, committed) = std::sync::mpsc::channel();
    let (go, go_rx) = std::sync::mpsc::channel();
    *signer.pause_after_card_commit.lock() = Some((committed_tx, go_rx));
    let approving = tokio::spawn({
        let broker = broker.clone();
        async move {
            card_approve(
                &broker,
                &prepared,
                &auth,
                serde_json::json!({"credential_prf":prf,"cvc":"937"}),
                2,
            )
            .await
            .0
        }
    });
    tokio::task::spawn_blocking(move || committed.recv().unwrap())
        .await
        .unwrap();
    let result = tokio::spawn({
        let socket = socket.clone();
        async move {
            card_intake(
                &socket,
                CheckoutIntakeRequest::Result {
                    operation_id: operation("e2"),
                },
            )
            .await
        }
    });
    // A `Result` for another operation does not wait for this Signer call.
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        card_intake(
            &socket,
            CheckoutIntakeRequest::Result {
                operation_id: operation("e1"),
            },
        ),
    )
    .await
    .expect("Result for another operation waited on a paused Signer call");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    go.send(()).unwrap();
    assert_eq!(approving.await.unwrap(), StatusCode::OK);
    match result.await.unwrap() {
        CheckoutIntakeResponse::Result {
            receipt: Some(receipt),
            output_aad: Some(_),
            ..
        } => assert!(receipt.encrypted_browser_result.is_some()),
        _ => panic!("Result reported success without the private output"),
    }
    service.abort();
}

#[test]
fn a_failed_card_projection_read_releases_the_signer_reservation() {
    use bloom_signer_api::CardEffect;
    let signer = real_ceremony_signer();
    let broker = CeremonyBroker::new(signer.clone());
    let save = |id: &str| CardEffect::SaveTraveler {
        traveler_id: Token::new(id).unwrap(),
        label: "Synthetic".into(),
    };
    signer.fail_card_list.store(true, Ordering::SeqCst);
    assert!(
        broker
            .prepare_card(operation("f1"), save("one"), card_test_now())
            .is_err()
    );
    signer.fail_card_list.store(false, Ordering::SeqCst);
    broker
        .prepare_card(operation("f2"), save("two"), card_test_now())
        .unwrap();
}

/// Take-over and the merchant's saved payment method release no card.
#[tokio::test]
async fn card_takeover_and_site_checkout_release_no_card() {
    use bloom_broker::ceremony::{
        CheckoutIntakeRequest, CheckoutIntakeResponse, bind_checkout_intake,
        serve_checkout_listener,
    };
    use bloom_signer_api::{CardEffect, CheckoutFacts};
    use std::os::unix::fs::PermissionsExt;
    let broker = CeremonyBroker::new(real_ceremony_signer());
    let added = broker
        .prepare_card(
            operation("b1"),
            CardEffect::Add {
                card_id: Token::new("private-card").unwrap(),
                label: "Test card".into(),
            },
            card_test_now(),
        )
        .unwrap();
    let session = card_session_json(&broker, &added).await;
    let auth = VirtualAuthenticator::generate_for_registration(
        serde_json::from_value(session["webauthn_options"]["registration_user_handle"].clone())
            .unwrap(),
        "http://localhost:18734",
    );
    let prf = Base64UrlBytes::from_bytes(&auth.deterministic_prf());
    let card = serde_json::json!({"credential_prf":prf,"card":{"number":"4242424242424242",
        "expiry_month":12,"expiry_year":2034,"name":"Synthetic Card"}});
    assert_eq!(
        card_approve(&broker, &added, &auth, card, 1).await.0,
        StatusCode::OK
    );
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("facts.sock");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o710)).unwrap();
    let listener = bind_checkout_intake(&socket).unwrap();
    let uid = fs::metadata(dir.path()).unwrap().uid();
    let service = tokio::spawn(serve_checkout_listener(broker.clone(), listener, uid));
    let challenge = "http://localhost:28740/private?token=test-capability";
    let requests = [
        CheckoutIntakeRequest::Manual {
            operation_id: operation("b4"),
            card_id: None,
            agent_description: "Log in to the shop".into(),
            challenge_url: challenge.into(),
        },
        CheckoutIntakeRequest::Site {
            operation_id: operation("b5"),
            facts: CheckoutFacts {
                origin: "https://merchant.example".into(),
                payment_frame_origins: vec![],
                total_minor: 4990,
                currency: "CHF".into(),
                installments: 1,
                recurring: false,
                renewal_minor: None,
                renewal_period: None,
                renewal_starts_on: None,
            },
            agent_description: "Shop's saved card".into(),
            challenge_url: challenge.into(),
            order_preview: None,
            order_fields: vec![],
        },
    ];
    for (count, (id, request)) in (2..).zip(["b4", "b5"].into_iter().zip(requests)) {
        let prepared = match card_intake(&socket, request).await {
            CheckoutIntakeResponse::Prepared(prepared) => prepared,
            CheckoutIntakeResponse::Error { message } => panic!("{id} rejected: {message}"),
            _ => panic!("{id} rejected"),
        };
        let approved = card_approve(
            &broker,
            &prepared,
            &auth,
            serde_json::json!({"credential_prf":prf}),
            count,
        )
        .await;
        assert_eq!(approved.0, StatusCode::OK);
        assert_eq!(approved.1["challenge_url"], challenge);
        assert!(
            matches!(card_intake(&socket, CheckoutIntakeRequest::Result {
            operation_id: operation(id),
        }).await, CheckoutIntakeResponse::Result {
            receipt: Some(ref receipt), ..
        } if receipt.encrypted_browser_result.is_none())
        );
    }
    service.abort();
}

#[tokio::test]
async fn card_intake_reclaims_only_owned_stale_sockets() {
    use bloom_broker::ceremony::bind_checkout_intake;
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o710)).unwrap();
    let socket = dir.path().join("facts.sock");
    let listener = bind_checkout_intake(&socket).unwrap();
    assert!(bind_checkout_intake(&socket).is_err());
    // Close the descriptor synchronously before probing a stale endpoint;
    // Tokio can otherwise retain its I/O resource until the reactor runs.
    drop(listener.into_std().unwrap());
    let replacement = bind_checkout_intake(&socket).unwrap();
    drop(replacement.into_std().unwrap());
    fs::remove_file(&socket).unwrap();
    fs::write(&socket, "preserved fixture file").unwrap();
    assert!(bind_checkout_intake(&socket).is_err());
    assert_eq!(
        fs::read_to_string(&socket).unwrap(),
        "preserved fixture file"
    );
}

async fn card_intake(
    path: &std::path::Path,
    request: bloom_broker::ceremony::CheckoutIntakeRequest,
) -> bloom_broker::ceremony::CheckoutIntakeResponse {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut stream = tokio::net::UnixStream::connect(path).await.unwrap();
    let mut bytes = serde_json::to_vec(&request).unwrap();
    bytes.push(b'\n');
    stream.write_all(&bytes).await.unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).await.unwrap();
    serde_json::from_str(&line).unwrap()
}

#[tokio::test]
async fn card_add_delete_and_expiry_use_real_signer_proofs() {
    use bloom_signer_api::CardEffect;
    let signer = real_ceremony_signer();
    let broker = CeremonyBroker::new(signer.clone());
    let prepared_at = card_test_now();
    let prepared = broker
        .prepare_card(
            operation("91"),
            CardEffect::Add {
                card_id: Token::new("card-one").unwrap(),
                label: "Synthetic card".into(),
            },
            prepared_at,
        )
        .unwrap();
    let session = card_session_json(&broker, &prepared).await;
    assert_eq!(
        session["expires_at_ms"].as_u64().unwrap(),
        prepared.ceremony_expires_at_ms.get()
    );
    let handle: Base64UrlBytes =
        serde_json::from_value(session["webauthn_options"]["registration_user_handle"].clone())
            .unwrap();
    let auth = VirtualAuthenticator::generate_for_registration(handle, "http://localhost:18734");
    let input = serde_json::json!({"credential_prf":Base64UrlBytes::from_bytes(&auth.deterministic_prf()),"card":{"number":"4242424242424242","expiry_month":12,"expiry_year":2034,"name":"Synthetic Card"}});
    assert_eq!(
        card_approve(&broker, &prepared, &auth, input, 1).await.0,
        StatusCode::OK
    );
    let cards = broker.card_list().unwrap();
    assert_eq!(cards.len(), 1);
    assert_eq!(cards[0].last4, "4242");
    assert!(
        !serde_json::to_string(&broker.public_status(&operation("91")).unwrap())
            .unwrap()
            .contains("4242424242424242")
    );
    let expired = broker
        .prepare_card(
            operation("92"),
            CardEffect::Delete {
                card_id: Token::new("card-one").unwrap(),
            },
            card_test_now(),
        )
        .unwrap();
    broker
        .expire_sessions(expired.ceremony_expires_at_ms.get() + 1)
        .unwrap();
    assert_eq!(broker.card_list().unwrap().len(), 1);
    let deletion = broker
        .prepare_card(
            operation("93"),
            CardEffect::Delete {
                card_id: Token::new("card-one").unwrap(),
            },
            card_test_now(),
        )
        .unwrap();
    assert_eq!(card_approve(&broker,&deletion,&auth,serde_json::json!({"credential_prf":Base64UrlBytes::from_bytes(&auth.deterministic_prf())}),2).await.0,StatusCode::OK);
    assert!(broker.card_list().unwrap().is_empty());
    let again = broker
        .prepare_card(
            operation("94"),
            CardEffect::Add {
                card_id: Token::new("card-two").unwrap(),
                label: "Second card".into(),
            },
            card_test_now(),
        )
        .unwrap();
    let session = card_session_json(&broker, &again).await;
    assert!(session["webauthn_options"]["registration_user_handle"].is_null());
}

#[tokio::test]
async fn cancelling_a_card_operation_the_signer_already_closed_succeeds() {
    use bloom_signer_api::CardEffect;
    let signer = real_ceremony_signer();
    let broker = CeremonyBroker::new(signer.clone());
    let operation_id = operation("95");
    let now = card_test_now();
    broker
        .prepare_card(
            operation_id.clone(),
            CardEffect::Add {
                card_id: Token::new("released-card").unwrap(),
                label: "Synthetic card".into(),
            },
            now,
        )
        .unwrap();
    signer.card_cancel(&operation_id).unwrap();
    broker.cancel(&operation_id, now + 1).unwrap();
    assert_eq!(broker.status(&operation_id), Some(CeremonyState::Cancelled));
}

/// The released Broker (v0.3.2, 85e9a999) has no card ceremony kinds and
/// refuses to start on a non-terminal row it cannot decode. Pending card
/// sessions must stay out of the table it reads; terminal ones go there so it
/// keeps their replay protection.
#[tokio::test]
async fn released_broker_never_reads_a_pending_card_session() {
    use bloom_signer_api::CardEffect;
    let directory = tempfile::tempdir().unwrap();
    let journal_path = directory.path().join("journal.sqlite");
    let journal =
        Arc::new(BrokerJournal::open(&journal_path, Arc::new(ServiceTestAuditSigner)).unwrap());
    let signer = real_ceremony_signer();
    let open = || {
        CeremonyBroker::open(
            directory.path().join("ceremony.sqlite"),
            signer.clone(),
            journal.clone(),
        )
        .unwrap()
    };
    let broker = open();
    let (pending, cancelled) = (operation("96"), operation("97"));
    for id in [&cancelled, &pending] {
        let card_id = Token::new(format!("card-{}", &id.as_str()[..4])).unwrap();
        broker
            .prepare_card(
                id.clone(),
                CardEffect::Add {
                    card_id,
                    label: "Synthetic card".into(),
                },
                card_test_now(),
            )
            .unwrap();
        if id == &cancelled {
            broker.cancel(&cancelled, card_test_now()).unwrap();
        }
    }
    let released_rows = || -> Vec<(String, String)> {
        let db = rusqlite::Connection::open(&journal_path).unwrap();
        let mut statement = db
            .prepare(
                "SELECT json_extract(session_jcs, '$.operation_id'),
                        json_extract(session_jcs, '$.state')
                 FROM ceremony_sessions",
            )
            .unwrap();
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let rows = released_rows();
    assert_eq!(
        rows,
        vec![(cancelled.as_str().to_string(), "CANCELLED".to_string())]
    );
    drop(broker);
    let restarted = open();
    // Restart closes the prepared card operation in Signer too, so Broker,
    // Signer and a later cancel all agree.
    assert_eq!(restarted.status(&pending), Some(CeremonyState::Cancelled));
    assert_eq!(
        signer.card_status(&pending).unwrap().state,
        bloom_signer_api::CardOperationState::Cancelled
    );
    assert_eq!(
        restarted
            .card_cancel(&pending, card_test_now())
            .unwrap()
            .state,
        bloom_signer_api::CardOperationState::Cancelled
    );
    assert_eq!(restarted.status(&cancelled), Some(CeremonyState::Cancelled));
    assert_eq!(released_rows().len(), 2);
}

/// Signer commits a card change but its response is lost. Broker asks Signer
/// what happened, so the owner's page says it succeeded instead of "Card not
/// saved".
#[tokio::test]
async fn a_lost_card_completion_response_is_reconciled_as_success() {
    use bloom_signer_api::CardEffect;
    let signer = real_ceremony_signer();
    signer.lose_card_response.store(true, Ordering::SeqCst);
    let broker = CeremonyBroker::new(signer.clone());
    let prepared = broker
        .prepare_card(
            operation("98"),
            CardEffect::Add {
                card_id: Token::new("card-one").unwrap(),
                label: "Synthetic card".into(),
            },
            card_test_now(),
        )
        .unwrap();
    let session = card_session_json(&broker, &prepared).await;
    let handle: Base64UrlBytes =
        serde_json::from_value(session["webauthn_options"]["registration_user_handle"].clone())
            .unwrap();
    let auth = VirtualAuthenticator::generate_for_registration(handle, "http://localhost:18734");
    let input = serde_json::json!({"credential_prf":Base64UrlBytes::from_bytes(&auth.deterministic_prf()),"card":{"number":"4242424242424242","expiry_month":12,"expiry_year":2034,"name":"Synthetic Card"}});
    let (status, body) = card_approve(&broker, &prepared, &auth, input, 1).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["state"], "SUCCEEDED");
    assert_eq!(
        broker.status(&operation("98")),
        Some(CeremonyState::Succeeded)
    );
    assert_eq!(broker.card_list().unwrap().len(), 1);
}

#[tokio::test]
async fn a_lost_card_response_and_status_leave_the_outcome_unknown() {
    use bloom_signer_api::CardEffect;
    let signer = real_ceremony_signer();
    signer.lose_card_response.store(true, Ordering::SeqCst);
    signer.lose_card_status.store(true, Ordering::SeqCst);
    let broker = CeremonyBroker::new(signer.clone());
    let prepared = broker
        .prepare_card(
            operation("99"),
            CardEffect::Add {
                card_id: Token::new("card-one").unwrap(),
                label: "Synthetic card".into(),
            },
            card_test_now(),
        )
        .unwrap();
    let session = card_session_json(&broker, &prepared).await;
    let handle: Base64UrlBytes =
        serde_json::from_value(session["webauthn_options"]["registration_user_handle"].clone())
            .unwrap();
    let auth = VirtualAuthenticator::generate_for_registration(handle, "http://localhost:18734");
    let input = serde_json::json!({"credential_prf":Base64UrlBytes::from_bytes(&auth.deterministic_prf()),"card":{"number":"4242424242424242","expiry_month":12,"expiry_year":2034,"name":"Synthetic Card"}});
    let (status, _) = card_approve(&broker, &prepared, &auth, input, 1).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        broker.status(&operation("99")),
        Some(CeremonyState::Verifying)
    );
    broker.expire_sessions(card_test_now() + 1_000_000).unwrap();
    assert_eq!(
        broker.status(&operation("99")),
        Some(CeremonyState::Verifying)
    );
    signer.lose_card_status.store(false, Ordering::SeqCst);
    broker.expire_sessions(card_test_now() + 1_000_000).unwrap();
    assert_eq!(
        broker.status(&operation("99")),
        Some(CeremonyState::Succeeded)
    );
    assert_eq!(
        signer.card_status(&operation("99")).unwrap().state,
        bloom_signer_api::CardOperationState::Succeeded
    );
}

/// Bind IPv4 on port 0, hold it, bind IPv6 on the same selected port, and
/// return the held pair plus its explicit nonzero endpoint. Retries selection
/// if the second bind collides. Test setup only, never 18734.
fn ephemeral_endpoint_pair() -> (
    std::net::TcpListener,
    std::net::TcpListener,
    CeremonyEndpoint,
) {
    loop {
        let v4 = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral IPv4");
        let port = v4.local_addr().expect("ephemeral v4 port").port();
        assert_ne!(port, 0);
        assert_ne!(port, 18_734);
        let endpoint = CeremonyEndpoint::new(port).expect("ephemeral port valid");
        match std::net::TcpListener::bind(endpoint.addr_v6()) {
            Ok(v6) => return (v4, v6, endpoint),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => panic!("bind ephemeral IPv6: {error}"),
        }
    }
}

fn test_time_source() -> &'static str {
    #[cfg(target_os = "linux")]
    return "linux-system-clock";
    #[cfg(target_os = "macos")]
    return "macos-managed-timed";
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    panic!("W5 ceremony tests require a reviewed trusted-time platform");
}

#[derive(Clone)]
struct ServiceTestAuditSigner;

impl AuditSigner for ServiceTestAuditSigner {
    fn key_id(&self) -> Token {
        Token::new("broker-audit-key").unwrap()
    }

    fn sign(&self, message: &[u8]) -> Result<Base64UrlBytes, String> {
        Ok(Base64UrlBytes::from_bytes(&sha2::Sha256::digest(message)))
    }

    fn verify(
        &self,
        key_id: &Token,
        message: &[u8],
        signature: &Base64UrlBytes,
    ) -> Result<(), String> {
        if key_id == &self.key_id()
            && signature.decode() == sha2::Sha256::digest(message).as_slice()
        {
            Ok(())
        } else {
            Err("audit signature mismatch".into())
        }
    }
}

struct AcceptingCheckpointSink;

impl CheckpointSink for AcceptingCheckpointSink {
    fn append_peer_head(
        &self,
        _peer_head: &SignedJournalHead,
    ) -> Result<AppendOutcome, CheckpointError> {
        Ok(AppendOutcome::Appended)
    }
}

struct SwitchableAuditSigner(Arc<AtomicBool>);

struct TestSignerJournalExchange(Arc<SignerEngine>);

impl JournalExchange<bloom_signer_api::ProtocolError> for TestSignerJournalExchange {
    fn checkpoint_request_head(
        &self,
        _method: &Token,
        _peer_head: &SignedJournalHead,
    ) -> Result<(), bloom_signer_api::ProtocolError> {
        Ok(())
    }

    fn local_journal_head(
        &self,
        _method: &Token,
    ) -> Result<(u64, Digest32), bloom_signer_api::ProtocolError> {
        self.0.verified_audit_head()
    }
}

impl AuditSigner for SwitchableAuditSigner {
    fn key_id(&self) -> Token {
        Token::new("broker-audit-key").unwrap()
    }

    fn sign(&self, message: &[u8]) -> Result<Base64UrlBytes, String> {
        if self.0.load(Ordering::SeqCst) {
            Err("forced ceremony audit failure".into())
        } else {
            Ok(Base64UrlBytes::from_bytes(&sha2::Sha256::digest(message)))
        }
    }

    fn verify(
        &self,
        key_id: &Token,
        message: &[u8],
        signature: &Base64UrlBytes,
    ) -> Result<(), String> {
        if key_id == &self.key_id()
            && signature.decode() == sha2::Sha256::digest(message).as_slice()
        {
            Ok(())
        } else {
            Err("audit signature mismatch".into())
        }
    }
}

/// Every custody ceremony the Broker can prepare must be completable in the
/// shipped page.
///
/// `account_allocate` and `account_retire` were missing from the page's kind
/// handling while the Broker, Signer, and Machine CLI all supported them, so
/// `bloom wallet account-allocate` produced a ceremony URL that could never be
/// completed: the page sent no custody input and the Broker rejected the
/// completion while parsing it. Nothing caught that, because every test
/// completed these ceremonies through the API rather than the page.
#[test]
fn the_shipped_page_handles_every_custody_ceremony_kind() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );

    // Kinds whose completion is PRF plus a typed effect, with no operator
    // input. The page must list them, or it sends nothing at all.
    for kind in [
        "wallet_export",
        "wallet_delete",
        "backend_enrollment",
        "key_derive",
        "policy_update",
        "account_allocate",
        "account_retire",
    ] {
        assert!(
            asset.contains(&format!("\"{kind}\"")),
            "the ceremony page does not handle the {kind} ceremony, so it cannot be completed"
        );
    }

    // Kinds the page handles through their own branches.
    for kind in [
        "sealed_approval",
        "wallet_registration",
        "wallet_import",
        "wallet_recovery",
        "credential_add",
        "credential_replace",
    ] {
        assert!(
            asset.contains(&format!("\"{kind}\"")),
            "the ceremony page does not mention the {kind} ceremony"
        );
    }
}

#[test]
fn browser_crypto_self_test_executes_the_shipped_asset() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    let executable = asset
        .split_once("\nload().catch")
        .expect("asset must invoke load")
        .0;
    let script = format!(
        r#"
globalThis.crypto = require("node:crypto").webcrypto;
globalThis.document = {{getElementById: () => ({{}})}};
globalThis.location = {{hash: "", search: "", pathname: "/"}};
globalThis.history = {{replaceState: () => {{}}}};
{executable}
cryptoSelfTest().then(
  () => process.stdout.write("browser-crypto-ok"),
  error => {{ console.error(error); process.exit(1); }}
);
"#
    );
    let output = run_node(&script);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "browser-crypto-ok");
}

/// A Petal's declared destination is where its transaction may reach (a swap
/// names the program it routes through), so the page must not call it a
/// recipient. A system transfer's destination is a recipient.
#[test]
fn petal_destinations_are_not_shown_as_recipients() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    let executable = asset
        .split_once("\nload().catch")
        .expect("asset must invoke load")
        .0;
    let script = format!(
        r#"
globalThis.document = {{getElementById: () => ({{}})}};
globalThis.location = {{hash: "", search: "", pathname: "/"}};
globalThis.history = {{replaceState: () => {{}}}};
{executable}
const claim = {{
  declared_debits: [{{amount: "1", asset: {{chain: "solana", asset: "SOL"}}}}],
  declared_destinations: [{{chain: "solana", destination: "PumpProgram111"}}],
}};
const petal = describeTransfer({{petal_use_claim: claim}});
const system = describeTransfer({{system_use_claim: claim}});
const label = view => view.facts.find(([, value]) => value === "PumpProgram111")[0];
if (petal.sentence.includes("address below")) throw new Error(petal.sentence);
if (label(petal) !== "Declared destinations") throw new Error(label(petal));
if (system.intent?.action !== "send") throw new Error(JSON.stringify(system.intent));
if (system.parties.find(party => party.role === "recipient")?.value !== "PumpProgram111") throw new Error("no recipient");
if (label(system) !== "To") throw new Error(label(system));
// Only a review bound to the mainnet genesis hash links to a mainnet explorer.
const solanaAddress = "GWGW3TzM5dEDV38xK1F8chQJptJ6aywQkwksgfhKztEu";
const mainnet = describeTransfer({{system_use_claim: {{...claim,
  chain_context: {{chain_family: "solana", genesis_hash: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"}}}}}});
if (addressExplorer(mainnet.chainId, solanaAddress)?.url !== `https://solscan.io/account/${{solanaAddress}}`) throw new Error(mainnet.chainId);
if (addressExplorer(system.chainId, solanaAddress)) throw new Error("unbound cluster links to mainnet");
process.stdout.write("ok");
"#
    );
    let output = run_node(&script);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "ok");
}

/// A SOL send once said "to the address below" with no address below. It now
/// uses the EVM native-send layout: amount card, then sender → recipient.
#[test]
fn system_transfer_recipient_is_on_the_primary_review_surface() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    let executable = asset
        .split_once("\nload().catch")
        .expect("asset must invoke load")
        .0;
    let script = format!(
        r#"
class Node {{
  constructor(name) {{ this.tagName = name.toUpperCase(); this.name = name; this.children = []; this.textContent = ""; this.innerHTML = ""; this.className = ""; }}
  setAttribute() {{}}
  append(...children) {{ this.children.push(...children); }}
  replaceChildren(...children) {{ this.children = children; }}
}}
const nodes = {{}};
globalThis.document = {{
  getElementById: id => nodes[id] ||= new Node(id),
  createElement: name => new Node(name),
  createElementNS: (_, name) => new Node(name),
  createTextNode: text => String(text)
}};
globalThis.location = {{hash: "", search: "", pathname: "/"}};
globalThis.history = {{replaceState: () => {{}}}};
globalThis.setInterval = () => 1;
globalThis.clearInterval = () => {{}};
{executable}
const recipient = "GWGW3TzM5dEDV38xK1F8chQJptJ6aywQkwksgfhKztEu";
renderReview({{
  ceremony_kind: "sealed_approval",
  expires_at_ms: Date.now() + 60000,
  signer_contribution: {{wallet_id: "main", key_ref: {{derivation: {{path: "m/44'/501'/0'/0'"}}}}}},
  review_manifest: {{canonical_plan: JSON.stringify({{asset_amounts: [{{kind: "declared_debit", display: "0.001 SOL"}}]}}),
    system_use_claim: {{
    declared_debits: [{{amount: "1000000", asset: {{chain: "solana", asset: "native"}}}}],
    declared_destinations: [{{chain: "solana", destination: recipient}}]
  }}}}
}});
// Walk the review, skipping collapsed <details>, and find a recipient row.
const shown = node => typeof node === "string" ? node
  : node.name === "details" ? "" : `${{node.textContent}} ${{node.children.map(shown).join(" ")}}`;
const rows = [];
const find = node => {{
  if (typeof node === "string" || node.name === "details") return;
  if (node.className === "ceremony-party") rows.push(node);
  node.children.forEach(find);
}};
find(nodes.review);
// Same layout as an EVM native send: sender above recipient, no separate
// "Signing account" block.
if (!rows.some(row => shown(row).includes("Recipient") && shown(row).includes(recipient))) {{
  throw new Error(`recipient missing from the main review: ${{shown(nodes.review)}}`);
}}
if (!rows.some(row => shown(row).includes("Sender") && shown(row).includes("main · Solana account 0"))) {{
  throw new Error(`sender missing from the main review: ${{shown(nodes.review)}}`);
}}
if (shown(nodes.review).includes("Signing account")) throw new Error("separate signing account block");
// The real claim names the asset "native"; the card must name the network's coin.
if (!shown(nodes.review).includes("Solana") || / native /.test(shown(nodes.review))) {{
  throw new Error(`asset card does not name Solana: ${{shown(nodes.review)}}`);
}}
process.stdout.write("ok");
"#
    );
    let output = run_node(&script);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "ok");
}

#[test]
fn browser_handoff_preserves_instructions_and_disables_expired_requests() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = std::process::Command::new("node")
        .arg(root.join("tests/browser_handoff.cjs"))
        .arg(root.join("src/ceremony_assets/app.js"))
        .output()
        .expect("Node.js is required to validate the shipped ceremony asset");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "browser-handoff-ok"
    );
}

#[test]
fn custody_manifest_is_rendered_on_the_primary_review_surface() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    let executable = asset
        .split_once("\nload().catch")
        .expect("asset must invoke load")
        .0;
    let script = format!(
        r#"
class Node {{
  constructor(name) {{ this.tagName = name.toUpperCase(); this.name = name; this.children = []; this.textContent = ""; this.innerHTML = ""; }}
  setAttribute() {{}}
  append(...children) {{ this.children.push(...children); }}
  replaceChildren(...children) {{ this.children = children; }}
}}
const nodes = {{}};
globalThis.document = {{
  getElementById: id => nodes[id] ||= new Node(id),
  createElement: name => new Node(name),
  createElementNS: (_, name) => new Node(name),
  createTextNode: text => String(text)
}};
globalThis.location = {{hash: "", search: "", pathname: "/"}};
globalThis.history = {{replaceState: () => {{}}}};
globalThis.setInterval = () => 1;
globalThis.clearInterval = () => {{}};
{executable}
function allText(node) {{
  if (typeof node === "string") return node;
  return `${{node.textContent}} ${{node.innerHTML}} ${{node.children.map(allText).join(" ")}}`;
}}
const operation = "op_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
renderReview({{
  ceremony_kind: "credential_remove",
  expires_at_ms: Date.now() + 60000,
  signer_contribution: {{wallet_id: "wallet-primary"}},
  review_manifest: {{
    schema: "bloom.custody_ceremony_review.v1",
    title: "Remove a passkey from a wallet",
    summary: "This credential stops being an authority for this wallet.",
    canonical_plan: `Remove a passkey\n\nOperation     ${{operation}}`
  }}
}});
const rendered = [nodes["page-title"], nodes["panel-title"], nodes.review].map(allText).join(" ");
if (nodes["page-title"].textContent !== "Remove a passkey from a wallet" ||
    !rendered.includes("This credential stops being an authority") ||
    !rendered.includes(operation)) {{
  throw new Error(`custody manifest was not rendered: ${{rendered}}`);
}}
"#
    );
    let output = run_node(&script);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A wallet registration commits custody before the page draws anything. On
/// 2026-10-26 an owner's registration completed, the wallet existed, and the
/// page still said "the result could not be recovered or acknowledged": the
/// created wallet was read once, that read lost the race with the account's
/// own address projection, and the throw skipped the acknowledgement. The
/// session then sat in AWAITING_RECOVERY_ACK until it lapsed to failed, and
/// the Bloom recovery code was never offered, because it was rendered inside
/// the same wallet read.
#[test]
fn a_registration_is_acknowledged_even_when_the_new_wallet_cannot_be_read() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    let executable = asset
        .split_once("\nload().catch")
        .expect("asset must invoke load")
        .0;
    let script = format!(
        r#"
class Node {{
  constructor(name) {{ this.tagName = name.toUpperCase(); this.name = name; this.children = []; this.textContent = ""; this.innerHTML = ""; }}
  setAttribute() {{}}
  append(...children) {{ this.children.push(...children); }}
  replaceChildren(...children) {{ this.children = children; }}
}}
const nodes = {{}};
globalThis.document = {{
  getElementById: id => nodes[id] ||= new Node(id),
  createElement: name => new Node(name),
  createElementNS: (_, name) => new Node(name),
  createTextNode: text => String(text)
}};
globalThis.location = {{hash: "", search: "", pathname: "/"}};
globalThis.history = {{replaceState: () => {{}}}};
globalThis.setInterval = () => 1;
globalThis.clearInterval = () => {{}};
{executable}
let walletReads = 0;
let walletReadable = false;
globalThis.fetch = async url => {{
  if (!String(url).startsWith("/api/wallet/")) throw new Error(`unexpected fetch ${{url}}`);
  walletReads++;
  // An unreadable wallet is what a read sees while the account's address is
  // still being projected.
  return walletReadable
    ? {{ok: true, json: async () => ({{wallet_id: "wallet-primary", accounts: [{{key_ref: {{}},
        chain_projections: [{{chain_family: "evm", address: "0xabc"}}]}}]}})}}
    : {{ok: false, status: 404}};
}};
let acknowledged = [];
mutate = async url => {{ acknowledged.push(url); return {{}}; }};
clearBrowserState = async () => {{}};
hpkeOpen = async () => new TextEncoder().encode(JSON.stringify({{
  recovery_id: "rec_1", recovery_secret: "s3cret"
}}));
outputRecipient = {{}};
ceremonyId = "a".repeat(64);
function allText(node) {{
  if (typeof node === "string") return node;
  return `${{node.textContent}} ${{node.innerHTML}} ${{node.children.map(allText).join(" ")}}`;
}}
const ack = `/api/session/${{ceremonyId}}/ack`;
const finish = kind => finishBrowserResult({{
  ceremony_kind: kind,
  signer_contribution: {{
    wallet_id: "wallet-primary",
    ceremony_id: ceremonyId,
    ceremony_kind: kind,
    custody_operation_id: "op_1"
  }},
  challenges: [{{binding: {{exact_terms_digest: "d1", signer_contribution_digest: "d2"}}}}]
}}, {{encrypted_browser_result: "sealed"}});
(async () => {{
  await finish("wallet_registration");
  if (!acknowledged.includes(ack)) throw new Error("a committed registration was not acknowledged");
  if (walletReads < 2) throw new Error(`the wallet read was not retried: ${{walletReads}}`);
  if (!allText(nodes.review).includes("Download Bloom recovery code")) {{
    throw new Error("the recovery code was not offered");
  }}
  if (!nodes.status.textContent.includes("Wallet created")) {{
    throw new Error(`unexpected status: ${{nodes.status.textContent}}`);
  }}

  // The normal path: the wallet view replaces the review contents, and the
  // recovery code must still be on the page afterwards.
  walletReadable = true; acknowledged = []; nodes.review.children = [];
  await finish("wallet_registration");
  const page = allText(nodes.review);
  if (!acknowledged.includes(ack)) throw new Error("a readable registration was not acknowledged");
  if (!page.includes("0xabc")) throw new Error("the created wallet was not shown");
  if (!page.includes("Download Bloom recovery code")) {{
    throw new Error("the wallet view erased the recovery code");
  }}

  // Other sensitive results are acknowledged only after they are drawn.
  acknowledged = [];
  renderResult = () => {{ throw new Error("render failed"); }};
  const failed = await finish("wallet_export").then(() => false, () => true);
  if (!failed || acknowledged.length) throw new Error("an export was acknowledged before it was drawn");
  process.stdout.write("registration-acknowledged");
}})().catch(error => {{ console.error(error); process.exit(1); }});
"#
    );
    let output = run_node(&script);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "registration-acknowledged"
    );
}

#[test]
fn evm_manifest_is_rendered_as_primary_review_facts() {
    let asset = concat!(
        "const REVIEWED_ENSO_ROUTER = ",
        include_str!("../../bloom-evm-clear-signing/catalogs/enso/router-v2.json"),
        ";\n",
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    let executable = asset
        .split_once("\nload().catch")
        .expect("asset must invoke load")
        .0;
    let tokens = serde_json::to_string(bloom_broker_api::known_tokens()).unwrap();
    let script = format!(
        r#"
class Node {{
  constructor(name) {{ this.tagName = name.toUpperCase(); this.name = name; this.children = []; this.textContent = ""; this.innerHTML = ""; }}
  setAttribute(name, value) {{ this[name] = value; }}
  append(...children) {{ this.children.push(...children); }}
  replaceChildren(...children) {{ this.children = children; }}
}}
const nodes = {{}};
globalThis.document = {{
  getElementById: id => nodes[id] ||= new Node(id),
  createElement: name => new Node(name),
  createElementNS: (_, name) => new Node(name),
  createTextNode: text => String(text)
}};
globalThis.location = {{hash: "", search: "", pathname: "/"}};
globalThis.history = {{replaceState: () => {{}}}};
globalThis.setInterval = () => 1;
globalThis.clearInterval = () => {{}};
{executable}
function allText(node) {{
  if (typeof node === "string") return node;
  return `${{node.textContent}} ${{node.innerHTML}} ${{node.children.map(allText).join(" ")}}`;
}}
function session(payload) {{
  return {{
    ceremony_kind: "sealed_approval",
    expires_at_ms: Date.now() + 60000,
    signer_contribution: {{wallet_id: "wallet-primary"}},
    review_manifest: {{
      schema: "bloom.review-manifest.v1",
      canonical_plan: JSON.stringify({{evm_review: {{payloads: [payload]}}}}),
      attributed_advisory_items: []
    }}
  }};
}}
renderReview(session({{
  chain_id: "8453", chain: "base",
  sender: "0x1111111111111111111111111111111111111111",
  destination: "0x2222222222222222222222222222222222222222",
  value: "300000000000000", value_display: "0.0003 ETH",
  nonce: "7", gas_limit: "21000",
  fee: {{kind: "eip1559", max_fee_per_gas: "1500000000",
    max_fee_per_gas_display: "1.5 Gwei", max_priority_fee_per_gas: "1000000000",
    max_priority_fee_per_gas_display: "1 Gwei"}},
  payload_keccak: "0xabc",
  calldata_bytes: "0"
}}));
let rendered = [nodes["page-title"], nodes["panel-title"], nodes.review].map(allText).join(" ");
for (const expected of ["0x2222222222222222222222222222222222222222", "0.0003 ETH",
  "Base", "Maximum fee rate", "1.5 Gwei", "Priority fee cap",
  "Transaction destination, value and bytes checked", "Contract behavior not verified",
  "Data", "None — plain transfer"]) {{
  if (!rendered.includes(expected)) throw new Error(`missing ${{expected}}: ${{rendered}}`);
}}
for (const stale of ["Native value (wei)", "per gas (wei)", "Some("]) {{
  if (rendered.includes(stale)) throw new Error(`stale EVM rendering ${{stale}}: ${{rendered}}`);
}}

// A non-ETH network shows its own native asset, chosen by chain ID, in the
// header, the primary amount card, and beside the gas fee.
for (const [chainId, chain, name, artKey] of [
  ["137", "polygon", "POL", "1:0x455e53cbb86018ac2b8092fdcd39d8444affc3f6"],
  ["5042", "evm-5042", "USDC", "1:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"],
  ["56", "bsc", "BNB", "56:0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c"],
  ["43114", "avalanche", "AVAX", "43114:0xb31f66aa3c1e785363f0875a1b74e27b85fd66c7"],
  ["100", "gnosis", "xDAI", "100:0xe91d153e0b41518a2ce8dd3d7944fa863463a97d"],
  ["999", "hyperevm", "HYPE", "999:0x5555555555555555555555555555555555555555"],
]) {{
  renderReview(session({{
    chain_id: chainId, chain,
    sender: "0x1111111111111111111111111111111111111111",
    destination: "0x2222222222222222222222222222222222222222",
    value: "10000000000000000", value_display: `0.01 ${{name}}`,
    nonce: "0", gas_limit: "26250",
    fee: {{kind: "eip1559", max_fee_per_gas: "549987553048",
      max_fee_per_gas_display: "549.99 Gwei", max_priority_fee_per_gas: "27499377652",
      max_priority_fee_per_gas_display: "27.5 Gwei"}},
    maximum_execution_gas_fee_display: `0.014799 ${{name}}`,
    payload_keccak: "0xabd",
    calldata_bytes: "0"
  }}));
  const art = `/assets/tokens/${{REVIEWED_TOKEN_ARTWORK[artKey].file}}`;
  const marked = node => walk(node).some(child => child.tagName === "IMG" && child.src === art);
  const byClass = name => walk(nodes.review).find(node => String(node.className).includes(name));
  const card = byClass("ceremony-asset");
  if (!marked(nodes["page-title"])) throw new Error(`${{chain}} header is missing the ${{name}} mark`);
  if (!marked(card) || !allText(card).includes(name) || allText(card).includes("Native asset")) {{
    throw new Error(`${{chain}} amount card is not ${{name}}: ${{allText(card)}}`);
  }}
  if (!marked(byClass("ceremony-fee-amount"))) throw new Error(`${{chain}} gas fee is missing the ${{name}} mark`);
}}

renderReview(session({{
  chain_id: "999999", chain: "evm-999999",
  sender: "0x1111111111111111111111111111111111111111",
  destination: "0x2222222222222222222222222222222222222222",
  value: "300000000000000",
  value_display: "300000000000000 raw native units on evm-999999 (token decimals unknown)",
  nonce: "8", gas_limit: "22000",
  fee: {{kind: "legacy", gas_price: "2000000000", gas_price_display: "2 Gwei"}},
  payload_keccak: "0xdef",
  calldata_bytes: "0"
}}));
rendered = [nodes["page-title"], nodes["panel-title"], nodes.review].map(allText).join(" ");
if (!rendered.includes("300000000000000 raw native units on evm-999999") ||
    rendered.includes("0.0003 ETH") || rendered.includes("0.0003 POL")) {{
  throw new Error(`unknown chain invented asset metadata: ${{rendered}}`);
}}

// A contract call must not render like a dust transfer: the sentence names
// it a call and the facts disclose the calldata size and commitment.
renderReview(session({{
  chain_id: "1", chain: "ethereum",
  sender: "0x1111111111111111111111111111111111111111",
  destination: "0x0909090909090909090909090909090909090909",
  value: "1", value_display: "0.000000000000000001 ETH",
  nonce: "3", gas_limit: "21000",
  fee: {{kind: "legacy", gas_price: "1000000000", gas_price_display: "1 Gwei"}},
  payload_keccak: "0x47e9",
  calldata_bytes: "1234", calldata_keccak: "0x1234"
}}));
rendered = [nodes["page-title"], nodes["panel-title"], nodes.review].map(allText).join(" ");
// An uninterpretable call says so, and still discloses the exact input.
for (const expected of ["Approve a call Bloom cannot read", "1,234 bytes", "0x1234"]) {{
  if (!rendered.includes(expected)) throw new Error(`contract call not disclosed ${{expected}}: ${{rendered}}`);
}}

// Creation carries initcode: the page shows the deploy action with the
// initcode size, never a blank recipient.
renderReview(session({{
  chain_id: "31337", chain: "anvil",
  sender: "0x1111111111111111111111111111111111111111",
  value: "123", value_display: "0.000000000000000123 ETH",
  nonce: "3", gas_limit: "100000",
  fee: {{kind: "eip1559", max_fee_per_gas: "10000000000",
    max_fee_per_gas_display: "10 Gwei", max_priority_fee_per_gas: "1000000000",
    max_priority_fee_per_gas_display: "1 Gwei"}},
  payload_keccak: "0xbeef",
  calldata_bytes: "5", calldata_keccak: "0xcafe"
}}));
rendered = [nodes["page-title"], nodes["panel-title"], nodes.review].map(allText).join(" ");
for (const expected of ["Deploy a contract", "Initcode", "5 bytes", "0xcafe"]) {{
  if (!rendered.includes(expected)) throw new Error(`creation not disclosed ${{expected}}: ${{rendered}}`);
}}

// A Safe review is the headline.
renderReview({{
  ceremony_kind: "sealed_approval",
  expires_at_ms: Date.now() + 60000,
  signer_contribution: {{wallet_id: "wallet-primary"}},
  review_manifest: {{
    schema: "bloom.review-manifest.v1",
    canonical_plan: JSON.stringify({{safe_review: {{
      chain_id: "1", chain: "ethereum",
      safe: "0x1000000000000000000000000000000000000000",
      owner: "0x3000000000000000000000000000000000000000",
      nonce: "4", operation: "call",
      destination: "0x5000000000000000000000000000000000000000",
      value: "0", value_display: "0 ETH",
      action: ["Action: ERC-20 transfer", "Token: 0x5000000000000000000000000000000000000000",
        "Recipient: 0x6000000000000000000000000000000000000000", "Token amount (base units): 123",
        "Warning: this removes this Bloom wallet from the Safe's owners"],
      safe_tx_hash: "0x9565"
    }}, security_disclosures: ["Safe transaction rebuilt from the exact signing bytes."]}}),
    attributed_advisory_items: []
  }}
}});
rendered = [nodes["panel-title"], nodes.review].map(allText).join(" ");
for (const expected of ["Send 123 base units", "ERC-20 transfer",
  "0x6000000000000000000000000000000000000000", "Token amount (base units)", "123",
  "Nonce", "0x9565", "rebuilt from the exact signing bytes"]) {{
  if (!rendered.includes(expected)) throw new Error(`Safe review not disclosed ${{expected}}: ${{rendered}}`);
}}
const safeFactText = (nodes.review.children.find(node => node.tagName === "DETAILS")?.children || [])
  .filter(node => node && node.tagName === "DL" && node.className === "facts")
  .map(allText).join(" ");
if (safeFactText.includes("Token amount (base units): 123") || safeFactText.includes("What changes") || safeFactText.includes("; ")) {{
  throw new Error(`Safe review still dumps action lines: ${{safeFactText}}`);
}}
const openTags = nodes.review.children.map(node => node.tagName);
// The amount sits in the centred hero, then the parties table.
if (openTags.join(",") !== "P,DIV,DIV,ASIDE,DETAILS" || nodes.review.children[1].className !== "ceremony-hero"
    || nodes.review.children[2].className !== "ceremony-rows") {{
  throw new Error(`Safe open view is not summary, decision, warning, details: ${{openTags}}`);
}}
const banners = node => !node || typeof node === "string" ? [] : [
  ...(node.className === "ceremony-warning" ? [node] : []),
  ...(node.children || []).flatMap(banners)
];
if (!banners(nodes.review).some(node => allText(node).includes("removes this Bloom wallet"))) {{
  throw new Error("Safe owner removal warning missing from the warning banner");
}}

// Safe self-calls use the change itself as the heading, not a Solidity
// function name or the generic "Requested action" placeholder.
renderReview({{
  ceremony_kind: "sealed_approval",
  expires_at_ms: Date.now() + 60000,
  signer_contribution: {{wallet_id: "wallet-primary"}},
  review_manifest: {{
    schema: "bloom.review-manifest.v1",
    canonical_plan: JSON.stringify({{safe_review: {{
      chain_id: "8453", chain: "base",
      safe: "0x1000000000000000000000000000000000000000",
      owner: "0x3000000000000000000000000000000000000000",
      nonce: "2", operation: "call",
      destination: "0x1000000000000000000000000000000000000000",
      value: "0", value_display: "0 ETH",
      action: ["Action: addOwnerWithThreshold on Safe 0x1000000000000000000000000000000000000000",
        "New owner: 0x7000000000000000000000000000000000000007",
        "Signatures required: 1"],
      safe_tx_hash: "0x9566"
    }}}}),
    attributed_advisory_items: []
  }}
}});
if (nodes["panel-title"].textContent !==
    "Add owner 0x7000…0007; 1 signature still required") {{
  throw new Error(`Safe owner heading stayed technical: ${{nodes["panel-title"].textContent}}`);
}}
if (allText(nodes.review).includes("Calls   0x1000000000000000000000000000000000000000")) {{
  throw new Error("Safe self-call repeated the Safe as a Calls row");
}}

// Safe deployment helpers are implementation details, not approval language.
renderReview({{
  ceremony_kind: "sealed_approval",
  expires_at_ms: Date.now() + 60000,
  signer_contribution: {{wallet_id: "wallet-primary"}},
  review_manifest: {{
    schema: "bloom.review-manifest.v1",
    canonical_plan: JSON.stringify({{safe_review: {{
      chain_id: "8453", chain: "base",
      safe: "0x1000000000000000000000000000000000000000",
      owner: "0x3000000000000000000000000000000000000000",
      nonce: "3", operation: "delegatecall",
      destination: "0x9b35af71d77eaf8d7e40252370304687390a1a52",
      value: "0", value_display: "0 ETH",
      action: ["Action: performCreate on Safe CreateCall 0x9b35Af71d77eaf8d7e40252370304687390A1A52",
        "Value: 0 ETH", "Initcode: 5 bytes"],
      safe_tx_hash: "0x9567"
    }}}}),
    attributed_advisory_items: []
  }}
}});
if (nodes["panel-title"].textContent !== "Create a contract") {{
  throw new Error(`Safe deployment heading stayed technical: ${{nodes["panel-title"].textContent}}`);
}}

// A Morpho deposit has to show the amount, vault, and shares recipient
// before details are opened, and details are rows rather than one dump.
// The fixture is the non-authorizing /preview/morpho session.
const morphoPreview = previewSession("morpho");
if (!morphoPreview.is_preview || morphoPreview.ceremony_id) {{
  throw new Error("morpho preview is a ceremony");
}}
renderReview(morphoPreview);
if (nodes["panel-title"].textContent !== "Deposit 2.5 USDC into a Morpho vault") {{
  throw new Error(`Morpho heading hid the amount: ${{nodes["panel-title"].textContent}}`);
}}
const morphoSummary = allText(nodes.review.children[0]);
for (const expected of ["2.5 USDC", "0xc125…A2Ca", "0x86dB…5864", "Base"]) {{
  if (!morphoSummary.includes(expected)) throw new Error(`Morpho summary hid ${{expected}}: ${{morphoSummary}}`);
}}
if (morphoSummary.includes("0xc1256Ae5FF1cf2719D4937adb3bbCCab2E00A2Ca") ||
    morphoSummary.includes("erc4626Deposit") || morphoSummary.includes("; ")) {{
  throw new Error(`Morpho summary dumped technical detail: ${{morphoSummary}}`);
}}
function walk(node, out = []) {{
  if (!node || typeof node === "string") return out;
  out.push(node);
  for (const child of node.children || []) walk(child, out);
  return out;
}}
function pairs(list) {{
  const out = [];
  const children = (list?.children || []).filter(child => child && typeof child !== "string");
  for (let i = 0; i + 1 < children.length; i += 2) out.push([allText(children[i]).trim(), allText(children[i + 1]).trim()]);
  return out;
}}
const morphoLists = walk(nodes.review).filter(node => node.tagName === "DL");
const morphoFacts = pairs(morphoLists.find(node => node.className === "facts"));
const morphoTechnical = pairs(morphoLists.find(node => String(node.className).includes("technical")));
const factValue = label => morphoFacts.find(([name]) => name === label)?.[1] || "";
for (const [label, expected] of [
  ["Amount", "2.5 USDC"],
  ["Token", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"],
  ["Vault", "0xc1256Ae5FF1cf2719D4937adb3bbCCab2E00A2Ca"],
  ["Shares recipient", "0x86dB2acbF74856fd3286Cb5B755A5a05Ba445864"],
  ["Safe", "0x032649E1cb74393A8cC9dA390Af43a5D1eebDF61"],
  ["Network", "Base"],
  ["Nonce", "2"]
]) {{
  if (!factValue(label).includes(expected)) {{
    throw new Error(`Morpho detail ${{label}} was ${{JSON.stringify(factValue(label))}}`);
  }}
}}
if (!factValue("Share bound").includes("share decimals") || factValue("Share bound") === "1097016817869820") {{
  throw new Error(`Morpho share bound stayed raw: ${{factValue("Share bound")}}`);
}}
const factText = morphoFacts.map(pair => pair.join(" ")).join(" | ");
if (factText.includes("erc4626Deposit") || factText.includes("erc20TransferFrom") ||
    factText.includes("2500000") || factText.includes("; ")) {{
  throw new Error(`Morpho decision rows include technical dump: ${{factText}}`);
}}
const technicalText = morphoTechnical.map(pair => pair.join(" ")).join(" | ");
for (const expected of ["erc4626Deposit", "erc20TransferFrom", "2500000",
  "0xb98c948CFA24072e58935BC004a8A7b376AE746A",
  "0x5160acd8c69384337afae5de65027a3fef41f5ba421060d78f9d0c87fa1b3d17",
  "cannot check that"]) {{
  if (!technicalText.includes(expected)) throw new Error(`Morpho technical detail hid ${{expected}}: ${{technicalText}}`);
}}
const morphoBanner = banners(nodes.review).map(allText).join(" ");
if (!morphoBanner.includes("different contract") || morphoBanner.includes("cannot check that")) {{
  throw new Error(`Morpho warning did not state the Safe-identity risk: ${{morphoBanner}}`);
}}

// Calling Bundler3 alone does not establish a deposit. Do not invent one
// when the bundle only pulls tokens or reaches more than one vault.
for (const extraVault of [false, true]) {{
  const variant = previewSession("morpho");
  const plan = JSON.parse(variant.review_manifest.canonical_plan);
  if (extraVault) {{
    plan.safe_review.action.push("Action 3: erc4626Deposit on Morpho GeneralAdapter1 0xb98c948CFA24072e58935BC004a8A7b376AE746A",
      "Action 3 · Vault: 0x4000000000000000000000000000000000000000");
  }} else {{
    plan.safe_review.action = plan.safe_review.action.filter(line => !line.startsWith("Action 2"));
  }}
  variant.review_manifest.canonical_plan = JSON.stringify(plan);
  renderReview(variant);
  if (nodes["panel-title"].textContent !== "Review calls through Morpho") {{
    throw new Error("Morpho bundle was mislabeled as a single deposit");
  }}
}}

// A pull's ticker/amount cannot establish the vault's underlying identity.
for (const mismatch of ["amount", "asset", "missing"]) {{
  const variant = previewSession("morpho");
  const plan = JSON.parse(variant.review_manifest.canonical_plan);
  plan.safe_review.action = plan.safe_review.action.flatMap(line => {{
    if (mismatch === "amount" && line.startsWith("Action 2 · Assets: ")) return ["Action 2 · Assets: 3 USDC"];
    if (line.startsWith("Action 2 · Assets asset: ")) {{
      return mismatch === "missing" ? [] : mismatch === "asset"
        ? ["Action 2 · Assets asset: 0x4000000000000000000000000000000000000000"] : [line];
    }}
    return [line];
  }});
  variant.review_manifest.canonical_plan = JSON.stringify(plan);
  renderReview(variant);
  if (nodes["panel-title"].textContent !== "Review calls through Morpho") {{
    throw new Error(`Morpho deposit borrowed an unbound amount/asset: ${{mismatch}}`);
  }}
}}

// A Safe batch states each movement in the heading and keeps one row per fact.
renderReview({{
  ceremony_kind: "sealed_approval",
  expires_at_ms: Date.now() + 60000,
  signer_contribution: {{wallet_id: "wallet-primary"}},
  review_manifest: {{
    schema: "bloom.review-manifest.v1",
    canonical_plan: JSON.stringify({{safe_review: {{
      chain_id: "8453", chain: "base",
      safe: "0x032649E1cb74393A8cC9dA390Af43a5D1eebDF61",
      owner: "0x86dB2acbF74856fd3286Cb5B755A5a05Ba445864",
      nonce: "3", operation: "delegatecall",
      destination: "0x9641d764fc13c8B624c04430C7356C1C7C8102e2",
      value: "0", value_display: "0 ETH",
      action: [
        "Action: multiSend on Safe batch 0x9641d764fc13c8B624c04430C7356C1C7C8102e2",
        "Safe transaction · Transaction 1: transfer on USD Coin 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "Safe transaction · Transaction 1 · To: 0x4000000000000000000000000000000000000000",
        "Safe transaction · Transaction 1 · Amount: 5 USDC",
        "Safe transaction · Transaction 2: Send 0.0001 ETH to 0x6000000000000000000000000000000000000000",
        "Warning: Bloom cannot check that 0x032649E1cb74393A8cC9dA390Af43a5D1eebDF61 is a Safe; it reads it as one."
      ],
      safe_tx_hash: "0xaaaa"
    }}}}),
    attributed_advisory_items: []
  }}
}});
if (nodes["panel-title"].textContent !== "Send 5 USDC and 0.0001 ETH") {{
  throw new Error(`Safe batch heading hid the amounts: ${{nodes["panel-title"].textContent}}`);
}}
const batchSummary = allText(nodes.review.children[0]);
if (!batchSummary.includes("5 USDC to 0x4000…0000") || !batchSummary.includes("0.0001 ETH to 0x6000…0000")) {{
  throw new Error(`Safe batch summary hid a movement: ${{batchSummary}}`);
}}

// An approval in a Safe batch is a permission, not a second payment. A
// mixed approval/Morpho bundle must not be headed as two USDC sends.
const mixedSafe = previewSession("morpho");
const mixedPlan = JSON.parse(mixedSafe.review_manifest.canonical_plan);
mixedPlan.safe_review.action = [
  "Action: multiSend on Safe batch 0x9641d764fc13c8B624c04430C7356C1C7C8102e2",
  "Transaction 1: approve on USD Coin 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  "Transaction 1 · Spender: 0xb98c948CFA24072e58935BC004a8A7b376AE746A",
  "Transaction 1 · Amount: 2.5 USDC",
  "Transaction 2: multicall on Morpho Bundler3 0x6BFd8137e702540E7A42B74178A4a49Ba43920C4",
  "Transaction 2 · Action 1 · Amount: 2.5 USDC",
  "Transaction 2 · Action 2 · Vault: 0xc1256Ae5FF1cf2719D4937adb3bbCCab2E00A2Ca"
];
mixedSafe.review_manifest.canonical_plan = JSON.stringify(mixedPlan);
renderReview(mixedSafe);
if (nodes["panel-title"].textContent !== "Review 2 Safe actions") {{
  throw new Error("a spending permission was mislabeled as a payment");
}}
renderReview(previewSession("safe-morpho-batch"));
const mixedPrimary = nodes.review.children.filter(node => node.tagName !== "DETAILS").map(allText).join(" ");
for (const expected of ["Token spending permission", "Spending limit", "2.5 USDC", "Calls through Morpho", "Tokens supplied", "Vault", "Shares recipient"]) {{
  if (!mixedPrimary.includes(expected)) throw new Error(`Safe action hidden before disclosure: ${{expected}}`);
}}
const mixedCards = nodes.review.children.filter(node => node.className === "ceremony-card");
if (mixedCards.length !== 2 || mixedCards.some(card =>
    !walk(card).some(node => node.tagName === "IMG" && node.src === "/assets/tokens/usdc.svg"))) {{
  throw new Error("Safe approval/deposit cards lost their USDC artwork");
}}

// Safe's real ERC-20 reader puts the token contract in the action heading,
// not in a separate Token field. Its artwork and permission still belong
// beside the decision, including zero and maximum allowances.
for (const amount of ["25 USDC", "0 USDC", "115792089237316195423570985008687907853269984665640564039457584007913129.639935 USDC"]) {{
  const variant = previewSession("morpho");
  const plan = JSON.parse(variant.review_manifest.canonical_plan);
  plan.safe_review.action = [
    "Action: approve on USD Coin 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    "Spender: 0xb98c948CFA24072e58935BC004a8A7b376AE746A", `Amount: ${{amount}}`
  ];
  variant.review_manifest.canonical_plan = JSON.stringify(plan);
  renderReview(variant);
  const primary = nodes.review.children.filter(node => node.tagName !== "DETAILS");
  const text = primary.map(allText).join(" ");
  if (!primary.some(node => walk(node).some(child => child.tagName === "IMG" && child.src === "/assets/tokens/usdc.svg")) ||
      !text.includes("Spending limit") || !text.includes("Spender")) {{
    throw new Error("Safe allowance identity or spending limit is hidden");
  }}
  if (amount.startsWith("115792") && (!text.includes("Unlimited") || text.includes("115792"))) {{
    throw new Error("Safe maximum allowance is not shown as Unlimited");
  }}
  if (amount === "0 USDC" && !nodes["panel-title"].textContent.includes("Clear spending permission")) {{
    throw new Error("Safe zero allowance did not explain revocation");
  }}
}}

// Decoder-backed PM80 examples must retain the scope that the owner reviews.
for (const [name, expected] of [
  ["enso-swap", ["0.001 ETH", "2.985 USDC", "Receiver"]],
  ["enso-output", ["2.5 USDC", "1.25 USDC", "Output receiver"]],
  ["enso-shortcut", ["Encoded command 1", "Encoded command 2", "runtime"]],
  ["enso-allowance", ["Spending limit", "2.5 USDC", "Spender"]],
]) {{
  const preview = previewSession(name);
  if (!preview.is_preview || preview.ceremony_id) throw new Error("PM80 fixture gained ceremony authority");
  renderReview(preview);
  const text = [nodes["panel-title"], nodes.review].map(allText).join(" ");
  for (const field of expected) if (!text.includes(field)) throw new Error(`${{name}} omitted ${{field}}`);
  const primary = nodes.review.children.filter(node => node.tagName !== "DETAILS").map(allText).join(" ");
  if (!primary.includes("Signing account") || !primary.includes("EVM account 1")) {{
    throw new Error(`${{name}} hides the numbered signing account inside technical details`);
  }}
}}

// Roles and identities must be visible without expanding technical details.
for (const [name, expected] of [
  ["safe-token-transfer", ["Sender · Safe address", "Signing owner · EOA", "Recipient", "25 USDC"]],
  ["safe-allowance-unlimited", ["Token holder · Safe address", "Signing owner · EOA", "Spender · allowed to use these tokens"]],
  ["transfer-dai", ["Dai Stablecoin", "12.5 DAI", "Sender"]],
  ["native-send", ["Ether", "0.01 ETH", "Sender"]],
  ["structural-transfer", ["Token identity and decimals are unverified", "250000000 raw units"]],
]) {{
  renderReview(previewSession(name));
  const primary = nodes.review.children.filter(node => node.tagName !== "DETAILS").map(allText).join(" ");
  for (const field of expected) if (![nodes["panel-title"].textContent, primary].join(" ").includes(field)) throw new Error(`${{name}} hides ${{field}}`);
}}
renderReview(previewSession("safe-token-transfer"));
if (!walk(nodes.review).some(node => node.href === "https://basescan.org/token/0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")) {{
  throw new Error("Token card does not link to the token explorer page");
}}
renderReview(previewSession("enso-output"));
for (const empty of [false, true]) {{
  const noMinimum = structuredClone(PREVIEW_PM80_READINGS["enso-output"]);
  noMinimum.fields = noMinimum.fields.filter(field => !empty || !field.label.startsWith("Requested minimum balance increase"));
  if (!empty) noMinimum.fields.find(field => field.label.startsWith("Requested minimum balance increase")).raw = "0x" + "0".repeat(128);
  if (ensoHasMinimum(noMinimum) || callIntent(noMinimum).heading.includes("swap")) throw new Error("Empty or zero output checks falsely protected");
}}
const outputCard = walk(nodes.review).find(node => node.className === "ceremony-asset" && allText(node).includes("1.25 USDC"));
if (!outputCard || !allText(outputCard).includes("Minimum output") || !allText(outputCard).includes("+1.25 USDC") ||
    !walk(outputCard).some(node => String(node.className).includes("incoming")) ||
    !allText(nodes.review).includes("reverts if it is not met") || !allText(nodes.review).includes("not a quote or proof of receipt") ||
    walk(outputCard).some(node => String(node.className).includes("outgoing"))) {{
  throw new Error("Enso requested output is presented as money leaving or guaranteed receipt");
}}
createdWalletView({{wallet_id:"new-wallet", accounts:[{{key_ref:{{derivation:{{path:"m/44'/60'/0'/0/0"}}}},chain_projections:[{{chain_family:"evm",address:"0x1111111111111111111111111111111111111111"}}]}}]}});
if (!allText(nodes.review).includes("Back up wallet") || !allText(nodes.review).includes("EVM account 0") || !allText(nodes.review).includes("Later")) throw new Error("Wallet onboarding omitted identity or next steps");
const unknownOutput = previewSession("enso-output");
const unknownPlan = JSON.parse(unknownOutput.review_manifest.canonical_plan);
const unknownMinimum = unknownPlan.evm_review.payloads[0].contract_call.fields.find(field => field.label === "Requested minimum balance increase");
delete unknownMinimum.asset;
unknownMinimum.value = "7 raw units of an unverified token";
unknownOutput.review_manifest.canonical_plan = JSON.stringify(unknownPlan);
renderReview(unknownOutput);
const unknownPrimary = nodes.review.children.filter(node => node.tagName !== "DETAILS").map(allText).join(" ");
if (!unknownPrimary.includes("7 raw units") || !unknownPrimary.includes("Token identity and decimals are unverified") || unknownPrimary.includes("7 USDC")) {{
  throw new Error("Unknown Enso output was hidden or borrowed an identified token's units");
}}
if (!unknownPrimary.includes("No output protection")) {{
  throw new Error("A minimum in an unrecognised output token was presented as protection");
}}
// Every output needs a positive minimum, not just one of them.
const multiMinimum = structuredClone(PREVIEW_PM80_READINGS["enso-output"]);
const firstMinimum = multiMinimum.fields.find(field => field.label.startsWith("Requested minimum balance increase"));
multiMinimum.fields.push({{...firstMinimum, label: "Requested minimum balance increase 2", raw: "0x" + "0".repeat(128)}});
if (ensoHasMinimum(multiMinimum)) throw new Error("A zero minimum on a second output was treated as protection");
// Output sent to another address is called out beside the decision.
const stranger = previewSession("enso-output");
const strangerPlan = JSON.parse(stranger.review_manifest.canonical_plan);
strangerPlan.evm_review.payloads[0].contract_call.fields.find(field => field.label === "Output receiver").value =
  "0x000000000000000000000000000000000000dEaD";
stranger.review_manifest.canonical_plan = JSON.stringify(strangerPlan);
renderReview(stranger);
if (!nodes.review.children.filter(node => node.tagName !== "DETAILS").map(allText).join(" ").includes("Output goes to another address")) {{
  throw new Error("An Enso swap paying a stranger was not flagged");
}}
// An Enso call in a batch does not hide the other transactions' warnings.
const mixed = previewSession("enso-output");
const mixedBatch = JSON.parse(mixed.review_manifest.canonical_plan);
const allowance = JSON.parse(previewSession("enso-allowance").review_manifest.canonical_plan).evm_review.payloads[0];
const allowanceWarning = "Distinct batch warning that only the banner shows.";
allowance.contract_call.warnings = [allowanceWarning];
mixedBatch.evm_review.payloads[0].contract_call.warnings.push(allowanceWarning);
mixedBatch.evm_review.payloads.unshift(allowance);
mixed.review_manifest.canonical_plan = JSON.stringify(mixedBatch);
renderReview(mixed);
if (!nodes.review.children.filter(node => node.tagName !== "DETAILS").map(allText).join(" ").includes(allowanceWarning)) {{
  throw new Error("An Enso call in a batch hid another transaction's warning");
}}
renderReview(previewSession("safe-token-transfer"));
const safeFlow = walk(nodes.review).find(node => String(node.className).includes("ceremony-transfer-path"));
if (!safeFlow || !allText(safeFlow).includes("−25 USDC") || !allText(safeFlow).includes("+25 USDC")) {{
  throw new Error("Safe transfer omitted requested sender and recipient deltas");
}}
renderReview(previewSession("enso-allowance"));
if (!nodes["panel-title"].textContent.includes("Enso Router V2") || !allText(nodes.review).includes("Enso Router V2")) {{
  throw new Error("Enso allowance hides the catalogued spender name");
}}
if (catalogPartyName("123456", PREVIEW_PM80_READINGS["enso-output"].contract)) throw new Error("Enso label leaked onto an unlisted chain");
renderReview(previewSession("enso-shortcut"));
const shortcutPrimary = nodes.review.children.filter(node => node.tagName !== "DETAILS").map(allText).join(" ");
if (!shortcutPrimary.includes("No output protection") || !shortcutPrimary.includes("cannot be determined before execution") || shortcutPrimary.includes("selector 0xa9059cbb") ||
    shortcutPrimary.includes("Send 2.5 USDC") || shortcutPrimary.includes("Called contract") ||
    shortcutPrimary.includes("0 raw native units") || shortcutPrimary.includes("Execution mode") || shortcutPrimary.includes("Call details")) {{
  throw new Error("Enso shortcut still dumps encoded commands instead of their bounded reading");
}}
const riskyShortcut = previewSession("enso-shortcut");
const riskyPlan = JSON.parse(riskyShortcut.review_manifest.canonical_plan);
const programField = riskyPlan.evm_review.payloads[0].contract_call.fields.find(field => field.format === "ensoShortcut");
const program = JSON.parse(programField.value);
program.steps[1].native_value = "17 raw native units";
program.steps[1].call_type = "DELEGATECALL";
programField.value = JSON.stringify(program);
riskyShortcut.review_manifest.canonical_plan = JSON.stringify(riskyPlan);
renderReview(riskyShortcut);
const riskyPrimary = nodes.review.children.filter(node => node.tagName !== "DETAILS").map(allText).join(" ");
if (!riskyPrimary.includes("17 raw native units") || !riskyPrimary.includes("DELEGATECALL")) {{
  throw new Error("Simplified Enso view hid nonzero native value or privileged execution");
}}
program.steps[1].reconstructed_calldata = "0xabcdef01";
programField.value = JSON.stringify(program);
riskyShortcut.review_manifest.canonical_plan = JSON.stringify(riskyPlan);
renderReview(riskyShortcut);
const unreadPrimary = nodes.review.children.filter(node => node.tagName !== "DETAILS").map(allText).join(" ");
if (!unreadPrimary.includes("Bloom cannot interpret every call") || unreadPrimary.includes("cannot be determined before execution")) {{
  throw new Error("An undecodable static call was falsely labelled runtime-dependent");
}}
// Neither step individually exceeds the payment, but together they do.
riskyPlan.evm_review.payloads[0].value = "10";
for (const step of program.steps) step.native_value = "6 raw native units";
programField.value = JSON.stringify(program);
riskyShortcut.review_manifest.canonical_plan = JSON.stringify(riskyPlan);
renderReview(riskyShortcut);
if (!nodes.review.children.filter(node => node.tagName !== "DETAILS").map(allText).join(" ").includes("12 raw native units")) {{
  throw new Error("Native instruction values were not summed across the route");
}}
for (const step of program.steps) step.native_value = "5 raw native units";
programField.value = JSON.stringify(program);
riskyShortcut.review_manifest.canonical_plan = JSON.stringify(riskyPlan);
renderReview(riskyShortcut);
if (nodes.review.children.filter(node => node.tagName !== "DETAILS").map(allText).join(" ").includes("Total instruction value")) {{
  throw new Error("Forwarding the transaction value was shown as excess value");
}}
for (const token of {tokens}) {{
  const preview = previewCatalogToken(token);
  if (!preview.is_preview || preview.ceremony_id) throw new Error("Catalog preview gained authority");
  renderReview(preview);
  const text = allText(nodes.review);
  if (!text.includes(token.symbol) || !text.includes(token.name) || !nodes["panel-title"].textContent.includes(`1 ${{token.symbol}}`)) {{
    throw new Error(`Catalog renderer omitted ${{token.chain_id}}:${{token.address}}`);
  }}
}}

// A batch member Bloom could not read is never shown as a plain send, and a
// batch spanning two networks is not headed with the first one alone.
const unread = (chain_id, chain) => ({{
  chain_id, chain,
  sender: "0x1111111111111111111111111111111111111111",
  destination: "0x0909090909090909090909090909090909090909",
  value: "0", value_display: "0 ETH",
  nonce: "3", gas_limit: "60000",
  fee: {{kind: "legacy", gas_price: "1000000000", gas_price_display: "1 Gwei"}},
  payload_keccak: "0x47e9",
  calldata_bytes: "68", calldata_keccak: "0x1234", calldata_hex: "0x095ea7b3"
}});
const batch = session(unread("1", "ethereum"));
batch.review_manifest.canonical_plan = JSON.stringify({{evm_review: {{payloads: [
  unread("1", "ethereum"), unread("8453", "base")]}}}});
renderReview(batch);
rendered = [nodes["page-title"], nodes["panel-title"], nodes.review].map(allText).join(" ");
if (!rendered.includes("Approve a call Bloom cannot read") || rendered.includes("Send 0 ETH") ||
    rendered.includes("transactions on Ethereum") ||
    !rendered.includes("Approve 2 transactions on more than one network")) {{
  throw new Error(`unread batch misdescribed: ${{rendered}}`);
}}
(async () => {{
  globalThis.fetch = async () => ({{ok: true, json: async () => {tokens}}});
  document.querySelector = () => null;
  await renderTokenCatalog();
  if (!walk(nodes.review).some(node => node.tagName === "IMG" && node.src === "/assets/tokens/usdc.svg") ||
      !allText(nodes.review).includes("Neutral icon · no bundled logo")) throw new Error("Catalog omitted bundled logos or misrepresented neutral icons");
  const input = walk(nodes.review).find(node => node.tagName === "INPUT");
  input.value = "WBTC";
  input.oninput();
  const text = allText(nodes.review);
  if (!text.includes("WBTC") || text.includes("USD Coin")) throw new Error("Token catalog search did not filter symbols");
  walk(nodes.review).find(node => node.tagName === "BUTTON").onclick();
  if (!nodes["panel-title"].textContent.includes("1 WBTC") || !approve.hidden || !cancel.hidden) throw new Error("Catalog selection is not a non-authorizing transfer preview");
}})().catch(error => {{ console.error(error); process.exitCode = 1; }});
"#
    );
    let output = run_node(&script);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn policy_page_states_the_numeric_chain_exact_opt_in_scope() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    let executable = asset
        .split_once("\nload().catch")
        .expect("asset must invoke load")
        .0;
    let script = format!(
        r#"
class Node {{
  constructor(name) {{ this.tagName = name.toUpperCase(); this.name = name; this.children = []; this.textContent = ""; this.innerHTML = ""; }}
  setAttribute() {{}}
  append(...children) {{ this.children.push(...children); }}
  replaceChildren(...children) {{ this.children = children; }}
}}
const nodes = {{}};
globalThis.document = {{
  getElementById: id => nodes[id] ||= new Node(id),
  createElement: name => new Node(name),
  createElementNS: (_, name) => new Node(name),
  createTextNode: text => String(text)
}};
globalThis.location = {{hash: "", search: "", pathname: "/"}};
globalThis.history = {{replaceState: () => {{}}}};
globalThis.setInterval = () => 1;
globalThis.clearInterval = () => {{}};
{executable}
function allText(node) {{
  if (typeof node === "string") return node;
  return `${{node.textContent}} ${{node.innerHTML}} ${{node.children.map(allText).join(" ")}}`;
}}
renderReview({{
  ceremony_kind: "policy_update",
  expires_at_ms: Date.now() + 60000,
  signer_contribution: {{wallet_id: "wallet-primary"}},
  review_manifest: {{
    schema: "bloom.review-manifest.v1",
    authority_diff: {{
      added_destinations: [
        {{chain: "evm-31337", destination: "exact"}},
        {{chain: "anvil", destination: "0x000000000000000000000000000000000000dEaD"}}
      ],
      removed_destinations: [
        {{chain: "evm-1", destination: "exact"}}
      ]
    }}
  }}
}});
const rendered = [nodes["page-title"], nodes["panel-title"], nodes.review].map(allText).join(" ");
for (const expected of [
  "Allow exact transactions on evm-31337",
  "Any address through the deployment workflow, including contract creation",
  "every transaction still needs its own approval",
  "Allow sending to",
  "0x000000000000000000000000000000000000dEaD",
  "Stop allowing exact transactions on evm-1"
]) {{
  if (!rendered.includes(expected)) throw new Error(`missing ${{expected}}: ${{rendered}}`);
}}
// The old label understated the grant by calling it only a deploy permission.
for (const stale of ["Allow deploying contracts on", "Stop allowing contract deployment on"]) {{
  if (rendered.includes(stale)) throw new Error(`stale policy wording ${{stale}}: ${{rendered}}`);
}}
// Each rule is listed on the page with a name, not only in technical details.
const named = describePolicy({{authority_diff: {{added_destinations: [
  {{chain: "base", destination: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"}}]}}}});
if (named.rules[0]?.name !== "USD Coin (USDC) on Base") throw new Error(`unnamed rule: ${{JSON.stringify(named.rules)}}`);
const migration = describePolicy({{authority_diff: {{
  removed_legacy_clear_signing: {{
    catalog_id: "old-catalog", signature_threshold: 1,
    trusted_keys: [{{key_id: "publisher-one"}}],
    maximum_observation_age_ms: 86400000,
    verifier: {{verifier_id: "old-reader", verifier_digest: "old-digest"}},
    opaque_exact_allowed: false, unlimited_allowance_allowed: false
  }}
}}}});
const migrationText = migration.rules.map(rule => [rule.label, rule.name, rule.value]).flat().join(" ");
for (const expected of ["old-catalog", "publisher-one", "observation limit",
  "old-reader", "old-digest", "Allow opaque exact review", "Allow unlimited allowance review",
  "do not enforce the removed rules"]) {{
  if (!migrationText.includes(expected)) throw new Error(`missing migration explanation ${{expected}}`);
}}
// Swapping a verifier's artifact under the same ID must show both digests.
const oldDigest = "11".repeat(32), newDigest = "22".repeat(32);
const swap = describePolicy({{authority_diff: {{
  added_required_verifiers: [{{verifier_id: "reader", verifier_digest: newDigest}}],
  removed_required_verifiers: [{{verifier_id: "reader", verifier_digest: oldDigest}}]
}}}});
const swapRules = swap.rules.map(rule => [rule.label, rule.name, rule.value].join(" "));
if (swapRules.join() !== [`Require verifier reader ${{shortDigest(newDigest)}}`, `Drop verifier reader ${{shortDigest(oldDigest)}}`].join())
  throw new Error(`verifier rules hide the digest: ${{JSON.stringify(swapRules)}}`);
if (JSON.stringify(swap.facts) !== JSON.stringify([
  ["Require verifier · reader digest", newDigest, true],
  ["Drop verifier · reader digest", oldDigest, true]]))
  throw new Error(`verifier digests missing from technical facts: ${{JSON.stringify(swap.facts)}}`);
"#
    );
    let output = run_node(&script);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn browser_cancel_disables_approve_before_awaiting_and_reports_the_outcome() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    // The approval page's handler; paired enrollment installs its own, which
    // disables both buttons synchronously through `terminate` instead.
    let start = asset
        .find("cancel.onclick = async () => {\n    // Both buttons stop accepting input")
        .expect("asset must install a cancel handler");
    let end = asset[start..]
        .find("\n  };")
        .map(|offset| &asset[start..start + offset]);
    let handler = end.expect("cancel handler must close");
    // A slow cancel response must not leave an approve button live next to a
    // ceremony being cancelled: both buttons disable before the first await.
    let first_await = handler.find("await").expect("handler awaits the cancel");
    let approve_off = handler
        .find("approve.disabled = true;")
        .expect("handler disables approve");
    assert!(
        approve_off < first_await,
        "approve must be disabled before the cancel request is awaited"
    );
    for (needle, why) in [
        (
            "statusNode.textContent = \"Cancelling…\";",
            "immediate feedback",
        ),
        ("Cancelled — nothing was signed", "terminal outcome message"),
        (
            "statusNode.textContent = \"\";",
            "the in-progress status cleared on success",
        ),
        (
            "document.getElementById(\"review-deadline\").textContent = \"\";",
            "no frozen countdown beside the outcome",
        ),
        (
            "document.getElementById(\"ceremony-actions\").hidden = true;",
            "buttons and time-left footer removed on success",
        ),
    ] {
        assert!(
            handler.contains(needle),
            "cancel handler must provide {why}: {needle}"
        );
    }
}

#[test]
fn hyperliquid_expiry_beyond_date_range_shows_exact_unix_milliseconds() {
    let helper = include_str!("../src/ceremony_assets/app.js")
        .split_once("\nfunction unixMsLabel")
        .and_then(|(_, rest)| rest.split_once("\nfunction el("))
        .expect("asset must define unixMsLabel before el")
        .0;
    let script = format!(
        r#"
const assert = require("node:assert/strict");
function unixMsLabel{helper}
assert.equal(unixMsLabel("8640000000000000"), new Date(8640000000000000).toLocaleString());
assert.equal(unixMsLabel("1794018223895"), new Date(1794018223895).toLocaleString());
for (const value of ["8640000000000001", "18446744073709551615"]) {{
  assert.equal(unixMsLabel(value), `${{value}} Unix milliseconds`);
}}
"#
    );
    let output = run_node(&script);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn key_derive_primary_review_explains_the_session_without_internal_scope_json() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    let executable = asset
        .split_once("\nload().catch")
        .expect("asset must invoke load")
        .0;
    let script = format!(
        r#"
class Node {{
  constructor(name) {{ this.tagName = name.toUpperCase(); this.name = name; this.children = []; this.textContent = ""; this.innerHTML = ""; }}
  setAttribute() {{}}
  append(...children) {{ this.children.push(...children); }}
  replaceChildren(...children) {{ this.children = children; }}
}}
const nodes = {{}};
globalThis.document = {{
  getElementById: id => nodes[id] ||= new Node(id),
  createElement: name => new Node(name),
  createElementNS: (_, name) => new Node(name),
  createTextNode: text => String(text)
}};
globalThis.location = {{hash: "", search: "", pathname: "/"}};
globalThis.history = {{replaceState: () => {{}}}};
globalThis.setInterval = () => 1;
globalThis.clearInterval = () => {{}};
{executable}
function allText(node) {{
  if (typeof node === "string") return node;
  return `${{node.textContent}} ${{node.innerHTML}} ${{node.children.map(allText).join(" ")}}`;
}}
const scope = {{
  allowed_operation_classes: ["pumpfun.buy", "pumpfun.sell", "pumpfun.sweep"],
  allowed_routes: ["r000010", "r000011", "r000020"],
  custody_operation_id: "internal-operation-id",
  allowed_crypto_suites: ["ed25519-message"],
  maximum_lifetime_ms: "3600000",
  package_hash: "b868911206a002dd48c11fb59e8aaa8bd8b4716f70b671e10be18bd24bf7c738"
}};
// The key is named by the scope's suites: EVM for secp256k1/keccak, generic
// when the suites are mixed or missing, Solana only for Ed25519.
for (const [suites, expected, forbidden] of [
  [["secp256k1-keccak256-recoverable"], "temporary EVM session key", "Solana"],
  [["secp256k1-sha256-recoverable"], "temporary session key", "Solana"],
  [undefined, "temporary session key", "Solana"],
]) {{
  const sentence = describePetalScope({{...scope, allowed_crypto_suites: suites}}).sentence;
  if (!sentence.includes(expected) || sentence.includes(forbidden)) {{
    throw new Error(`wrong session key wording for ${{suites}}: ${{sentence}}`);
  }}
}}
if (!describePetalScope(scope).sentence.includes("temporary Solana session key")) {{
  throw new Error("an Ed25519 scope must still say Solana");
}}
renderReview({{
  ceremony_kind: "key_derive",
  expires_at_ms: Date.now() + 300000,
  signer_contribution: {{
    wallet_id: "main",
    key_ref: {{key_spec: "ed25519", derivation: {{path: "m/44'/501'/0'/0'"}}}},
    petal_key_scope: scope
  }},
  review_manifest: {{
    schema: "bloom.custody_ceremony_review.v1",
    title: "Create a temporary Petal key",
    summary: "technical fallback",
    canonical_plan: "internal-operation-id",
    petal_key_scope: scope
  }}
}});
const primary = allText({{textContent: "", innerHTML: "", children:
  nodes.review.children.filter(child => child?.name !== "details")}});
const technical = allText(nodes.review.children.find(child => child?.name === "details"));
for (const phrase of ["Reviewed package", "no funds move", "main wallet key stays inside Bloom", "1h 0m"]) {{
  if (!primary.includes(phrase)) throw new Error(`primary review omitted ${{phrase}}: ${{primary}}`);
}}
for (const internal of ["allowed_routes", "custody_operation_id", "package_hash", "r000010"]) {{
  if (primary.includes(internal)) throw new Error(`primary review exposed ${{internal}}: ${{primary}}`);
}}
for (const phrase of [scope.package_hash, "allowed_routes", "buy tokens", "sell tokens",
                      "return unused SOL", "Up to 1h 0m"]) {{
  if (!technical.includes(phrase)) throw new Error(`technical details omitted ${{phrase}}: ${{technical}}`);
}}
if (!technical.includes(scope.package_hash) || !technical.includes("allowed_routes")) {{
  throw new Error(`technical details omitted the exact signed scope: ${{technical}}`);
}}
if (nodes.approve.textContent !== "Create temporary key") {{
  throw new Error(`unexpected approval label: ${{nodes.approve.textContent}}`);
}}
"#
    );
    let output = run_node(&script);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn reusable_package_approval_is_neutral_with_raw_grants_collapsed() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    let executable = asset
        .split_once("\nload().catch")
        .expect("asset must invoke load")
        .0;
    let script = format!(
        r#"
class Node {{
  constructor(name) {{ this.tagName = name.toUpperCase(); this.name = name; this.children = []; this.textContent = ""; this.innerHTML = ""; }}
  setAttribute() {{}}
  append(...children) {{ this.children.push(...children); }}
  replaceChildren(...children) {{ this.children = children; }}
}}
const nodes = {{}};
globalThis.document = {{
  getElementById: id => nodes[id] ||= new Node(id),
  createElement: name => new Node(name),
  createElementNS: (_, name) => new Node(name),
  createTextNode: text => String(text)
}};
globalThis.location = {{hash: "", search: "", pathname: "/"}};
globalThis.history = {{replaceState: () => {{}}}};
globalThis.setInterval = () => 1;
globalThis.clearInterval = () => {{}};
{executable}
function allText(node) {{
  if (typeof node === "string") return node;
  return `${{node.textContent}} ${{node.innerHTML}} ${{node.children.map(allText).join(" ")}}`;
}}
const packageHash = "b868911206a002dd48c11fb59e8aaa8bd8b4716f70b671e10be18bd24bf7c738";
const plan = {{
  security_disclosures: ["The displayed limits are asserted by the named Petal."],
  terms: {{
    wallet_id: "main",
    subject: {{kind: "petal", package_hash: packageHash, route: "r000007", agent_id: null}},
    limits: {{max_operations: "256", max_signatures: "256", value_limits: [
      {{asset: {{chain: "solana", asset: "native"}}, lifetime: "500000000", rolling_windows: []}}
    ]}},
    selector: {{
      kind: "petal",
      package_hash: packageHash,
      route: "r000007",
      allowed_operation_classes: ["pumpfun.buy", "pumpfun.sell", "pumpfun.sweep"],
      required_claim_assurance: "machine_asserted",
      route_grants: [{{route: "r000010", allowed_operation_classes: ["pumpfun.buy"]}}]
    }}
  }},
  asset_amounts: [{{kind: "value_limit", chain: "solana", asset: "native", display: "0.5 SOL",
                    base_units: "500000000", decimals: 9}}]
}};
renderReview({{
  ceremony_kind: "sealed_approval",
  expires_at_ms: Date.now() + 300000,
  signer_contribution: {{wallet_id: "main"}},
  review_manifest: {{
    wallet_id: "main",
    canonical_plan: JSON.stringify(plan),
    approval_id: "internal-approval-id"
  }}
}});
const primary = allText({{textContent: "", innerHTML: "", children:
  nodes.review.children.filter(child => child?.name !== "details")}});
const technical = allText(nodes.review.children.find(child => child?.name === "details"));
for (const phrase of ["Allow repeated", "Reviewed package", "Amounts are reported by"]) {{
  if (!primary.includes(phrase)) throw new Error(`primary review omitted ${{phrase}}: ${{primary}}`);
}}
for (const internal of ["route_grants", "machine_asserted", "r000010",
                        "limits are asserted by the named Petal"]) {{
  if (primary.includes(internal)) throw new Error(`primary review exposed ${{internal}}: ${{primary}}`);
}}
for (const phrase of [packageHash, "route_grants", "pumpfun.buy", "pumpfun.sell", "256", "0.5 SOL"]) {{
  if (!technical.includes(phrase)) throw new Error(`technical details omitted ${{phrase}}: ${{technical}}`);
}}
if (nodes["page-title"].textContent !== "Review package permissions" ||
    nodes.approve.textContent !== "Review these permissions") {{
  throw new Error(`unexpected title or button: ${{nodes["page-title"].textContent}} / ${{nodes.approve.textContent}}`);
}}
// No value limits: the Broker refuses every debit and fee, and the owner is
// told so rather than shown nothing.
plan.terms.limits.value_limits = [];
plan.asset_amounts = [];
renderReview({{
  ceremony_kind: "sealed_approval",
  expires_at_ms: Date.now() + 300000,
  signer_contribution: {{wallet_id: "main"}},
  review_manifest: {{
    wallet_id: "main",
    canonical_plan: JSON.stringify(plan),
    approval_id: "internal-approval-id"
  }}
}});
const unbudgeted = allText(nodes.review.children.find(child => child?.name === "details"));
if (!unbudgeted.includes("No persona budget is present; each action needs exact review") || unbudgeted.includes("0.5 SOL")) {{
  throw new Error(`an empty spending ceiling was not stated in details: ${{unbudgeted}}`);
}}
"#
    );
    let output = run_node(&script);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Owners hold imported secp256k1 scalars as hex; Signer decodes base64url.
/// The shipped page must normalize every realistic hex spelling itself —
/// asking an owner to hand-convert a private key is both hostile and
/// error-prone (the mismatch previously surfaced as an opaque
/// `MALFORMED_FRAME: Invalid last symbol` from deep inside Signer).
#[test]
fn browser_page_accepts_hex_private_keys_and_converts_them_to_base64url() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    let executable = asset
        .split_once("\nload().catch")
        .expect("asset must invoke load")
        .0;
    let script = format!(
        r#"
globalThis.crypto = require("node:crypto").webcrypto;
globalThis.document = {{getElementById: () => ({{}})}};
globalThis.location = {{hash: "", search: "", pathname: "/"}};
globalThis.history = {{replaceState: () => {{}}}};
{executable}
const scalar = "01".repeat(32);
const expected = Buffer.from(scalar, "hex").toString("base64url");
const cases = [
  ["0x" + scalar, expected],
  [scalar, expected],
  ["0x" + scalar.toUpperCase(), expected],
  [expected, expected],
];
for (const [input, want] of cases) {{
  const got = normalizePrivateKey(input);
  if (got !== want) {{
    console.error("normalizePrivateKey(" + JSON.stringify(input) + ") => " + got + ", wanted " + want);
    process.exit(1);
  }}
}}
for (const bad of ["", "0x1234", "zz".repeat(32), "0x" + "0".repeat(63)]) {{
  try {{
    normalizePrivateKey(bad);
    console.error("normalizePrivateKey accepted invalid input " + JSON.stringify(bad));
    process.exit(1);
  }} catch (error) {{ /* rejected by name: expected */ }}
}}
process.stdout.write("hex-normalization-ok");
"#
    );
    let output = run_node(&script);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "hex-normalization-ok"
    );
}

#[test]
fn browser_ceremony_state_survives_reload_and_reuses_one_output_key() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    for required in [
        "tokenFromPath || readSessionToken()",
        "writeSessionToken(tokenFromPath)",
        "bloom-ceremony-browser-state-v1",
        "database.transaction(browserStateStore, \"readwrite\")",
        "store.get(session.ceremony_id)",
        "{name: \"X25519\"}, false, [\"deriveBits\"]",
        "const browserStatePurged = purgeExpiredBrowserState()",
        "await browserStatePurged",
        "await clearBrowserState(ceremonyId)",
    ] {
        assert!(
            asset.contains(required),
            "browser state flow omitted {required}"
        );
    }
    let persisted_key_flow = asset
        .split_once("async function outputRecipientFor(")
        .expect("asset must define persisted browser output-key state")
        .1
        .split_once("async function clearBrowserState(id)")
        .expect("asset must bound persisted browser output-key state")
        .0;
    assert!(
        !persisted_key_flow.contains("{name: \"X25519\"}, true, [\"deriveBits\"]"),
        "the persisted browser private key must be non-extractable"
    );
}

#[test]
fn browser_reload_recovers_the_ceremony_token_from_tab_storage() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    let executable = asset
        .split_once("\nload().catch")
        .expect("asset must invoke load")
        .0;
    let encoded_token = serde_json::to_value(Base64UrlBytes::from_bytes(&[31; 32])).unwrap();
    let token = encoded_token.as_str().unwrap();
    let script = format!(
        r#"
globalThis.crypto = require("node:crypto").webcrypto;
globalThis.document = {{getElementById: () => ({{}})}};
globalThis.location = {{pathname: "/"}};
let resumedPath;
globalThis.history = {{replaceState: (_state, _title, path) => {{ resumedPath = path; }} }};
const stored = new Map([["bloom.ceremony.token.v1", {token:?}]]);
globalThis.sessionStorage = {{
  getItem: key => stored.get(key) || null,
  setItem: (key, value) => stored.set(key, value),
  removeItem: key => stored.delete(key)
}};
{executable}
if (token !== {token:?} || authHeaders["x-bloom-ceremony-token"] !== {token:?} || resumedPath !== "/ceremony/") {{
  throw new Error("reload did not recover the ceremony token");
}}
process.stdout.write("browser-reload-ok");
"#
    );
    let output = run_node(&script);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "browser-reload-ok");
}

#[test]
fn browser_approval_failure_is_logged_displayed_and_retryable() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    let executable = asset
        .split_once("\nload().catch")
        .expect("asset must invoke load")
        .0;
    let script = format!(
        r#"
globalThis.crypto = require("node:crypto").webcrypto;
const elements = new Map();
globalThis.document = {{getElementById: id => {{
  if (!elements.has(id)) elements.set(id, {{disabled: true}});
  return elements.get(id);
}}}};
globalThis.location = {{pathname: "/"}};
globalThis.history = {{replaceState: () => {{}}}};
const logged = [];
globalThis.console = {{error: (...args) => logged.push(args)}};
{executable}
const failure = new Error("Signer rejected completion");
reportApprovalFailure(failure);
if (statusNode.textContent !== "Passkey verification failed. Please try again.") {{
  throw new Error(`failure was not displayed: ${{statusNode.textContent}}`);
}}
if (!formError.hidden || formError.textContent) {{
  throw new Error(`failure duplicated into formError: ${{formError.textContent}}`);
}}
if (approve.disabled) throw new Error("approval retry was not enabled");
const prfFailure = new Error("This passkey did not return required PRF output");
reportApprovalFailure(prfFailure);
if (!statusNode.textContent.includes("PRF extension")) {{
  throw new Error(`PRF failure was not displayed: ${{statusNode.textContent}}`);
}}
if (!formError.hidden || formError.textContent) {{
  throw new Error(`PRF failure duplicated into formError: ${{formError.textContent}}`);
}}
if (logged.length !== 2 || logged[0][0] !== "Bloom ceremony failed" ||
    logged[0][1] !== failure || logged[1][1] !== prfFailure) {{
  throw new Error("full ceremony failure was not logged");
}}
const cancellationFailure = new Error("internal cancellation detail");
reportCeremonyError(cancellationFailure, "Cancellation failed. Please try again.");
if (statusNode.textContent !== "Cancellation failed. Please try again.") {{
  throw new Error("safe cancellation failure was not displayed");
}}
if (logged.length !== 3 || logged[2][1] !== cancellationFailure) {{
  throw new Error("full cancellation failure was not logged");
}}
// Verify renderDone clears deadline/actions and does not duplicate the title.
const reviewChildren = [];
reviewNode.replaceChildren = (...nodes) => {{ reviewChildren.length = 0; reviewChildren.push(...nodes); }};
globalThis.document.createTextNode = text => ({{text}});
globalThis.document.createElement = tag => ({{
  tag,
  attrs: {{}},
  children: [],
  setAttribute(k, v) {{ this.attrs[k] = v; }},
  append(...kids) {{ this.children.push(...kids); }},
}});
document.getElementById("review-deadline").textContent = "Approve by: soon";
document.getElementById("action-expiry").textContent = "Time left: 4m";
document.getElementById("ceremony-actions").hidden = false;
renderDone({{ceremony_kind: "policy_update"}}, {{receipt_digest: "abcd"}});
if (panelTitle.textContent !== "Change wallet rules — done") {{
  throw new Error(`unexpected done title: ${{panelTitle.textContent}}`);
}}
if (document.getElementById("review-deadline").textContent !== "" ||
    document.getElementById("action-expiry").textContent !== "" ||
    document.getElementById("ceremony-actions").hidden !== true) {{
  throw new Error("renderDone left deadline or actions visible");
}}
if (reviewChildren.some(n => n && n.tag === "h3")) {{
  throw new Error("renderDone duplicated the done title as h3");
}}
process.stdout.write("browser-error-feedback-ok");
"#
    );
    let output = run_node(&script);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "browser-error-feedback-ok"
    );
    assert!(asset.contains("approve.onclick = () => run(session).catch(error => {"));
    assert!(asset.contains("try { requireLiveApproval(session); }"));
    assert!(asset.contains("reportApprovalFailure(error);"));
    assert!(asset.contains("Cancellation failed. Please try again."));
    assert!(asset.contains("This link couldn’t be opened"));
}

#[test]
fn transfer_review_promises_later_verification_without_claiming_it_already_happened() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    assert!(asset.contains("Estimated network fee"));
    assert!(asset.contains("Required before signing"));
    assert!(asset.contains("Bloom will decode the transaction"));
    assert!(!asset.contains("Bloom decoded the transaction and it matches this summary"));
    assert!(!asset.contains("transfer.verified"));
}

#[test]
fn ceremony_shell_preserves_bloom_review_layout_and_required_controls() {
    let shell = include_str!("../src/ceremony_assets/index.html");
    for required in [
        "href=\"/assets/style.css\"",
        "href=\"/assets/bloom-primary.svg\"",
        // Paint under the Dynamic Island and home indicator; .page insets content.
        "viewport-fit=cover",
        "src=\"/assets/bloom-primary.svg\"",
        // The shell carries structure and controls; every word of the review
        // comes from the renderer, so no marketing copy is asserted here.
        "id=\"panel-title\"",
        "id=\"action-expiry\"",
        "id=\"ceremony-page\"",
        "id=\"ceremony-panel\"",
        "id=\"status\"",
        "id=\"review\"",
        "id=\"approve\"",
        "id=\"cancel\"",
        "id=\"recovery-fields\"",
        "id=\"generic-fields\"",
    ] {
        assert!(
            shell.contains(required),
            "ceremony shell omitted {required}"
        );
    }
    assert!(
        !shell.contains("<style>"),
        "the ceremony shell must not contain CSP-blocked inline styles"
    );
    // The desktop introduction column is gone: one review column, and no
    // reassurance competing with the decision.
    for removed in [
        "class=\"layout\"",
        "class=\"intro\"",
        "trust-item",
        "Nothing leaves this computer",
    ] {
        assert!(
            !shell.contains(removed),
            "the ceremony shell still carries {removed}"
        );
    }

    let stylesheet = include_str!("../src/ceremony_assets/style.css");
    for required in [
        // One centred column with a documented measure, the stable component
        // hooks a theme may target, and the narrow-width behaviour.
        "--ceremony-width:840px",
        "--ceremony-accent:",
        ".ceremony-intent{",
        ".ceremony-party{",
        ".ceremony-warning{",
        ".ceremony-actions{",
        // Catalog artwork is a 56px image; compact rows must size it too.
        ".panel-context svg,.panel-context img{width:22px;height:22px",
        ".ceremony-fee-amount svg,.ceremony-fee-amount img{width:14px;height:14px",
        "env(safe-area-inset-top,0px)",
        "env(safe-area-inset-right,0px)",
        "env(safe-area-inset-bottom,0px)",
        "env(safe-area-inset-left,0px)",
        "@media(max-width:560px)",
        "@media(prefers-reduced-motion:reduce)",
    ] {
        assert!(
            stylesheet.contains(required),
            "ceremony stylesheet omitted {required}"
        );
    }

    let logo = include_str!("../src/ceremony_assets/bloom-primary.svg");
    assert_eq!(logo.matches("<path ").count(), 7);
    assert!(logo.contains("fill=\"#9d2d3f\""));
    assert!(logo.contains("stroke=\"#7a2230\""));
}

#[test]
fn scoped_petal_key_browser_flow_never_collects_a_namespace_grant() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    assert!(asset.contains("session.signer_contribution?.petal_key_scope"));
    assert!(asset.contains("&& !scopedPetalKey"));
    assert!(asset.contains("Boolean(scopedPetalKey)"));
    assert!(asset.contains("if (!scopedPetalKey && !genericFields.hidden)"));
    let run = asset
        .split_once("async function run(session)")
        .expect("asset must define the ceremony runner")
        .1;
    let definition = run
        .find("const scopedPetalKey")
        .expect("the runner must derive its own scoped-petal-key state");
    let use_site = run
        .find("if (!scopedPetalKey && !genericFields.hidden)")
        .expect("the runner must guard generic input");
    assert!(
        definition < use_site,
        "runner state must be defined before use"
    );
}

#[test]
fn legacy_passkey_browser_flow_uses_assertion_prf_and_hides_raw_key_input() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    assert!(asset.contains("legacy_passkey_v1_prf"));
    assert!(asset.contains("const assertion = await getCredential(session, 0)"));
    assert!(asset.contains("credential_prf: encodeUrl(credentialPrf)"));
    assert!(asset.contains(
        "importFields.hidden = !(session.ceremony_kind === \"wallet_import\" && !legacyPasskeyImport)"
    ));
    assert!(asset.contains("wallet_import\" && !legacyPasskeyImport"));
}

#[test]
fn bip39_browser_import_uses_profile_to_control_serialization() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    let html = include_str!("../src/ceremony_assets/index.html");
    let css = include_str!("../src/ceremony_assets/style.css");
    let load = asset
        .split_once("async function load() {")
        .expect("browser asset must define load")
        .1
        .split_once("\nfunction fromHex")
        .expect("load must end before the crypto helpers")
        .0;
    let run = asset
        .split_once("async function run(session) {")
        .expect("browser asset must define run")
        .1;

    // Both browser phases must make their decision from the signed Signer
    // contribution. Keeping these assertions scoped catches a declaration in
    // run() that leaves load() with an undefined variable.
    for scope in [load, run] {
        assert!(scope.contains("const bip39Import = "));
        assert!(scope.contains("wallet_seed_profile === \"bip39-multicurve-v1\""));
    }
    assert!(load.contains("document.getElementById(\"mnemonic-label\").hidden = !bip39Import"));
    assert!(load.contains("document.getElementById(\"raw-key-label\").hidden = bip39Import"));

    // The serialization branch follows the profile; it never infers the
    // profile from whichever property the operator supplied.
    assert!(run.contains("if (bip39Import)"));
    assert!(run.contains("const mnemonic = mnemonicInput.value"));
    // Import and export must gate on the same shared word-count set, so a
    // 15, 18, or 21-word phrase renders as a recovery phrase on export too.
    assert!(asset.contains("const MNEMONIC_WORD_COUNTS = [12, 15, 18, 21, 24];"));
    assert!(run.contains("!MNEMONIC_WORD_COUNTS.includes(count)"));
    assert!(asset.contains("!parsed && MNEMONIC_WORD_COUNTS.includes(words.length)"));
    assert!(run.contains("Enter a 12, 15, 18, 21, or 24 word recovery phrase"));
    assert!(run.contains("credential_prf: encodeUrl(prf.prf),\n          mnemonic\n"));
    assert!(!run.contains("passphrase:"));
    assert!(!run.contains("passphraseInput"));
    assert!(!run.contains("supplied.passphrase"));
    assert!(!load.contains("passphrase"));
    assert!(run.contains("normalizePrivateKey(rawKeyInput.value.trim())"));
    assert!(run.contains("raw_private_key: rawKey"));
    assert!(!run.contains("if (supplied.mnemonic)"));
    assert!(!run.contains("if (supplied.raw_private_key)"));

    // v1 has no BIP-39 passphrase input. The ceremony must not ask the
    // operator for an unsupported second secret, and fields for the other
    // import profile must stay hidden despite label styling.
    assert!(!html.contains("passphrase-input"));
    assert!(!html.contains("passphrase-label"));
    assert!(css.contains("[hidden]{display:none!important}"));
}

#[test]
fn bip39_browser_export_uses_the_length_neutral_signer_format() {
    let html = include_str!("../src/ceremony_assets/index.html");

    // This value is encrypted into GenericCustodyEffect and parsed by Signer.
    // Imported roots retain their original 12/15/18/21/24-word length, so the
    // browser must use Signer's length-neutral token instead of the obsolete
    // 24-word-only spelling.
    assert!(html.contains("value=\"bip39_mnemonic\""));
    assert!(!html.contains("bip39_mnemonic24"));
    assert!(!html.contains("the 24 words that restore this wallet"));
}

fn digest(byte: &str) -> Digest32 {
    Digest32::new(byte.repeat(32)).unwrap()
}

fn signer_audit_keys() -> SignerAuditKeys {
    SignerAuditKeys {
        current_key_id: Token::new("signer-audit-key").unwrap(),
        current_signing_key: SigningKey::from_bytes(&[14; 32]),
        historical_verifying_keys: BTreeMap::new(),
    }
}

fn operation(byte: &str) -> OperationId {
    OperationId::new(byte.repeat(32)).unwrap()
}

#[derive(serde::Serialize)]
struct MachineSignOperationIdentity {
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

impl MachineSignOperationIdentity {
    fn digest(&self) -> Digest32 {
        let mut hasher = sha2::Sha256::new();
        hasher.update(b"bloom-sign-operation/v1");
        hasher.update(serde_jcs::to_vec(self).unwrap());
        Digest32::from_bytes(hasher.finalize().into())
    }
}

fn sign_provenance(record: &mut ProvenanceRecord, key: &SigningKey) {
    let mut message = PROVENANCE_RECORD_SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(&record.unsigned_canonical_bytes().unwrap());
    record.installer_signature = Base64UrlBytes::from_bytes(&key.sign(&message).to_bytes());
}

fn typed_order_input(
    _owner: alloy::primitives::Address,
    quantity: &str,
    salt: &str,
) -> (Vec<u8>, Vec<u8>) {
    use serde_json::json;
    let fields = |signature: &str| {
        serde_json::Value::Array(
            signature
                .split(',')
                .map(|s| {
                    let (kind, name) = s.split_once(' ').unwrap();
                    json!({"name":name,"type":kind})
                })
                .collect(),
        )
    };
    let funder = "0x6c625c75652cf2cdf2bfe94ad59cb6f79b899a18";
    let salt = u64::from_str_radix(salt, 16).unwrap().to_string();
    let typed = json!({
        "domain":{"name":"Polymarket CTF Exchange","version":"2","chainId":137,"verifyingContract":"0xe111180000d2663c0091e4f400237545b87b996b"},
        "types":{"EIP712Domain":fields("string name,string version,uint256 chainId,address verifyingContract"),
            "Order":fields("uint256 salt,address maker,address signer,uint256 tokenId,uint256 makerAmount,uint256 takerAmount,uint8 side,uint8 signatureType,uint256 timestamp,bytes32 metadata,bytes32 builder"),
            "TypedDataSign":fields("Order contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt")},
        "primaryType":"TypedDataSign", "message":{"contents":{"salt":salt,"maker":funder,"signer":funder,"tokenId":"42","makerAmount":quantity,"takerAmount":"20000000","side":0,"signatureType":3,"timestamp":"1765432100000","metadata":format!("0x{}","00".repeat(32)),"builder":format!("0x{}","00".repeat(32))},
            "name":"DepositWallet","version":"1","chainId":137,"verifyingContract":funder,"salt":format!("0x{}","00".repeat(32))}
    });
    let witness = serde_json::to_vec(
        &json!({"schema":"bloom.message.review.v1","kind":"eip712","typed_data":typed}),
    )
    .unwrap();
    let typed: alloy_dyn_abi::eip712::TypedData = serde_json::from_value(typed.clone()).unwrap();
    let mut payload = vec![0x19, 0x01];
    payload.extend_from_slice(typed.domain.separator().as_slice());
    payload.extend_from_slice(typed.hash_struct().unwrap().as_slice());
    (payload, witness)
}

fn petal_sign_request(
    terms: &SealedApprovalTerms,
    operation_id: OperationId,
    package_hash: Digest32,
    route: &str,
    payload: &[u8],
) -> MachineSignRequest {
    let payload_digest = Digest32::from_bytes(sha2::Sha256::digest(payload).into());
    let mut claim_payload_digest = sha2::Sha256::new();
    claim_payload_digest.update(b"bloom.petal.payload-batch.v1\0");
    claim_payload_digest.update(1u64.to_be_bytes());
    claim_payload_digest.update((payload.len() as u64).to_be_bytes());
    claim_payload_digest.update(payload);
    let claim = PetalUseClaim {
        economic_effects: None,
        package_hash: package_hash.clone(),
        route: route.into(),
        operation_class: Token::new("exchange-order").unwrap(),
        crypto_suite: CryptoSuite::Secp256k1Sha256Recoverable,
        payload_digest: Digest32::from_bytes(claim_payload_digest.finalize().into()),
        ordered_hashes: vec![payload_digest.clone()],
        declared_debits: Vec::new(),
        declared_destinations: Vec::new(),
        declared_fee: DeclaredFee::None,
        nonce: RequestNonce::from_bytes([operation_id.to_bytes()[31]; 16]),
        claim_assurance: ClaimAssurance::MachineAsserted,
    };
    let claim_digest =
        Digest32::from_bytes(sha2::Sha256::digest(serde_jcs::to_vec(&claim).unwrap()).into());
    let assurance_digest = Digest32::from_bytes(
        sha2::Sha256::digest(serde_jcs::to_vec(&claim.claim_assurance).unwrap()).into(),
    );
    let identity = MachineSignOperationIdentity {
        operation_id: operation_id.clone(),
        approval_id: terms.approval_id().unwrap(),
        key_ref: terms.key_ref.clone(),
        crypto_suite: CryptoSuite::Secp256k1Sha256Recoverable,
        ordered_payload_digests: vec![payload_digest.clone()],
        ordered_hashes: vec![payload_digest],
        petal_use_claim_digest: Some(claim_digest),
        claim_assurance_digest: Some(assurance_digest),
        policy_version: terms.policy_version.clone(),
        policy_digest: terms.policy_digest.clone(),
    };
    MachineSignRequest {
        session_use: None,
        operation_id,
        operation_digest: identity.digest(),
        approval_id: terms.approval_id().unwrap(),
        key_ref: terms.key_ref.clone(),
        crypto_suite: CryptoSuite::Secp256k1Sha256Recoverable,
        payloads: SigningPayloads::Single {
            payload: Base64UrlBytes::from_bytes(payload),
        },
        petal_use_claim: Some(claim),
        system_use_claim: None,
        claim_assurance_evidence: None,
        provenance: ProvenanceSubject::Petal {
            package_hash,
            route: route.into(),
        },
    }
}

fn exact_petal_sign_request(
    terms: &SealedApprovalTerms,
    operation_id: OperationId,
    package_hash: Digest32,
    route: &str,
    payload: &[u8],
) -> MachineSignRequest {
    let payload_digest = Digest32::from_bytes(sha2::Sha256::digest(payload).into());
    let identity = MachineSignOperationIdentity {
        operation_id: operation_id.clone(),
        approval_id: terms.approval_id().unwrap(),
        key_ref: terms.key_ref.clone(),
        crypto_suite: CryptoSuite::Secp256k1Sha256Recoverable,
        ordered_payload_digests: vec![payload_digest.clone()],
        ordered_hashes: vec![payload_digest],
        petal_use_claim_digest: None,
        claim_assurance_digest: None,
        policy_version: terms.policy_version.clone(),
        policy_digest: terms.policy_digest.clone(),
    };
    MachineSignRequest {
        session_use: None,
        operation_id,
        operation_digest: identity.digest(),
        approval_id: terms.approval_id().unwrap(),
        key_ref: terms.key_ref.clone(),
        crypto_suite: CryptoSuite::Secp256k1Sha256Recoverable,
        payloads: SigningPayloads::Single {
            payload: Base64UrlBytes::from_bytes(payload),
        },
        petal_use_claim: None,
        system_use_claim: None,
        claim_assurance_evidence: None,
        provenance: ProvenanceSubject::Petal {
            package_hash,
            route: route.into(),
        },
    }
}

fn approval_request() -> CeremonyPrepareRequest {
    let key_ref = bloom_signer_api::KeyRef {
        backend: Token::new("local").unwrap(),
        backend_instance: Token::new("local-default").unwrap(),
        key_spec: bloom_signer_api::KeySpec::Secp256k1,
        locator: "root-key".into(),
        derivation: None,
        public_key_fingerprint: digest("11"),
    };
    let terms = bloom_signer_api::SealedApprovalTerms {
        subject: bloom_signer_api::ApprovalSubject::Cli {
            client_id: Token::new("bloom-cli").unwrap(),
            command_class: Token::new("wallet-sign").unwrap(),
        },
        wallet_id: Token::new("wallet-review").unwrap(),
        key_ref,
        allowed_crypto_suites: vec![bloom_signer_api::CryptoSuite::Secp256k1Sha256Recoverable],
        selector: bloom_signer_api::ApprovalSelector::Exact {
            ordered_payload_digests: vec![digest("12")],
            ordered_hashes: vec![digest("13")],
        },
        limits: bloom_signer_api::ApprovalLimits {
            max_operations: DecimalU64::new(1),
            max_signatures: DecimalU64::new(1),
            operation_rate_limits: vec![],
            signature_rate_limits: vec![],
            value_limits: vec![],
        },
        activation_mode: bloom_signer_api::ActivationMode::BackendManaged,
        wallet_revocation_epoch: DecimalU64::new(1),
        policy_version: DecimalU64::new(1),
        policy_digest: digest("14"),
        provenance_digest: digest("15"),
        request_nonce: RequestNonce::new("16".repeat(16)).unwrap(),
        issued_at_ms: DecimalU64::new(1_000),
        not_before_ms: DecimalU64::new(1_000),
        expires_at_ms: DecimalU64::new(u64::MAX - 1),
        renewal_of: None,
    };
    CeremonyPrepareRequest {
        surface: bloom_signer_api::legacy_local_surface(),
        activation_operation_id: operation("17"),
        terms,
        review_manifest_digest: digest("00"),
        exact_ordered_payload_digests: vec![digest("12")],
        exact_ordered_hashes: vec![digest("13")],
        replacement_approval_id: None,
    }
}

struct MockSigner {
    remote_enabled: bool,
    remote_assigned: bool,
    remote_ready: bool,
    completions: AtomicUsize,
    cancellations: AtomicUsize,
    custody_preparations: AtomicUsize,
    custody_prepare_events: Option<std::sync::mpsc::Sender<usize>>,
    first_custody_release: parking_lot::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    pending: parking_lot::Mutex<HashSet<OperationId>>,
    completed_custody: parking_lot::Mutex<Option<(OperationId, CustodyResult)>>,
    reject_completion: bool,
    completion_error: Option<bloom_signer_api::ProtocolErrorCode>,
    sensitive_result: bool,
    cancellation_fails: AtomicBool,
    /// A Signer that no longer holds the operation at all, which answers the
    /// documented `APPROVAL_NOT_FOUND` rather than the transient outage above.
    cancellation_forgotten: bool,
    /// Surfaces holding one active passkey for every wallet.
    passkey_surfaces: Vec<&'static str>,
}

struct RealSigner {
    service: Arc<SignerCeremonyService>,
    engine: Option<Arc<SignerEngine>>,
    /// Commit card completions but lose the response, as a dropped socket would.
    lose_card_response: AtomicBool,
    lose_card_status: AtomicBool,
    fail_card_list: AtomicBool,
    /// After a card completion commits, report it and wait for the go signal.
    pause_after_card_commit: CardCommitPause,
}
type CardCommitPause =
    parking_lot::Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>;

fn real_ceremony_signer() -> Arc<RealSigner> {
    let registry = Arc::new(BackendRegistry::from_compiled(Vec::new()).unwrap());
    let engine = Arc::new(
        SignerEngine::open_in_memory(
            Token::new("broker-app-1").unwrap(),
            SigningKey::from_bytes(&[7; 32]).verifying_key(),
            SigningKey::from_bytes(&[6; 32]).verifying_key(),
            Token::new("signer-revocation-key").unwrap(),
            SigningKey::from_bytes(&[4; 32]),
            signer_audit_keys(),
            registry,
        )
        .unwrap(),
    );
    let service = Arc::new(
        SignerCeremonyService::new(
            engine.clone(),
            Token::new("signer-ceremony-key").unwrap(),
            SigningKey::from_bytes(&[9; 32]),
        )
        .unwrap(),
    );
    Arc::new(RealSigner {
        service,
        engine: Some(engine),
        lose_card_response: AtomicBool::new(false),
        lose_card_status: AtomicBool::new(false),
        fail_card_list: AtomicBool::new(false),
        pause_after_card_commit: Default::default(),
    })
}

struct FailOnceAdoptionObserver {
    authority: Arc<BrokerAuthority>,
    custody_attempts: AtomicUsize,
}

fn custody_result_to_machine(value: &CustodyResult) -> bloom_broker_api::CustodyResult {
    fn kind(value: CeremonyKind) -> bloom_broker_api::CeremonyKind {
        match value {
            CeremonyKind::SealedApproval => bloom_broker_api::CeremonyKind::SealedApproval,
            CeremonyKind::WalletRegistration => bloom_broker_api::CeremonyKind::WalletRegistration,
            CeremonyKind::WalletImport => bloom_broker_api::CeremonyKind::WalletImport,
            CeremonyKind::WalletExport => bloom_broker_api::CeremonyKind::WalletExport,
            CeremonyKind::WalletDelete => bloom_broker_api::CeremonyKind::WalletDelete,
            CeremonyKind::WalletRecovery => bloom_broker_api::CeremonyKind::WalletRecovery,
            CeremonyKind::CredentialAdd => bloom_broker_api::CeremonyKind::CredentialAdd,
            CeremonyKind::CredentialReplace => bloom_broker_api::CeremonyKind::CredentialReplace,
            CeremonyKind::CredentialRemove => bloom_broker_api::CeremonyKind::CredentialRemove,
            CeremonyKind::BackendEnrollment => bloom_broker_api::CeremonyKind::BackendEnrollment,
            CeremonyKind::KeyDerive => bloom_broker_api::CeremonyKind::KeyDerive,
            CeremonyKind::AccountAllocate => bloom_broker_api::CeremonyKind::AccountAllocate,
            CeremonyKind::AccountRetire => bloom_broker_api::CeremonyKind::AccountRetire,
            CeremonyKind::PolicyUpdate => bloom_broker_api::CeremonyKind::PolicyUpdate,
            CeremonyKind::CardAdd => bloom_broker_api::CeremonyKind::CardAdd,
            CeremonyKind::CardDelete => bloom_broker_api::CeremonyKind::CardDelete,
            CeremonyKind::CardCheckout => bloom_broker_api::CeremonyKind::CardCheckout,
        }
    }
    fn state(value: bloom_signer_api::CeremonyState) -> CeremonyState {
        match value {
            bloom_signer_api::CeremonyState::Prepared => CeremonyState::Prepared,
            bloom_signer_api::CeremonyState::AwaitingUser => CeremonyState::AwaitingUser,
            bloom_signer_api::CeremonyState::Verifying => CeremonyState::Verifying,
            bloom_signer_api::CeremonyState::WalletCommitted => CeremonyState::WalletCommitted,
            bloom_signer_api::CeremonyState::AwaitingRecoveryAck => {
                CeremonyState::AwaitingRecoveryAck
            }
            bloom_signer_api::CeremonyState::Completed => CeremonyState::Completed,
            bloom_signer_api::CeremonyState::ApprovingRootChange => {
                CeremonyState::ApprovingRootChange
            }
            bloom_signer_api::CeremonyState::CreatingCredential => {
                CeremonyState::CreatingCredential
            }
            bloom_signer_api::CeremonyState::Committing => CeremonyState::Committing,
            bloom_signer_api::CeremonyState::Succeeded => CeremonyState::Succeeded,
            bloom_signer_api::CeremonyState::Cancelled => CeremonyState::Cancelled,
            bloom_signer_api::CeremonyState::Expired => CeremonyState::Expired,
            bloom_signer_api::CeremonyState::Failed => CeremonyState::Failed,
            bloom_signer_api::CeremonyState::AlreadyRegistered => CeremonyState::AlreadyRegistered,
        }
    }
    fn key(value: &bloom_signer_api::KeyRef) -> KeyRef {
        KeyRef {
            backend: value.backend.clone(),
            backend_instance: value.backend_instance.clone(),
            locator: value.locator.clone(),
            key_spec: match value.key_spec {
                bloom_signer_api::KeySpec::Secp256k1 => KeySpec::Secp256k1,
                bloom_signer_api::KeySpec::Ed25519 => KeySpec::Ed25519,
            },
            public_key_fingerprint: value.public_key_fingerprint.clone(),
            derivation: value
                .derivation
                .as_ref()
                .map(|derivation| match derivation {
                    bloom_signer_api::DerivationRef::Bip32Secp256k1 { root_key_id, path } => {
                        bloom_broker_api::DerivationRef::Bip32Secp256k1 {
                            root_key_id: root_key_id.clone(),
                            path: path.clone(),
                        }
                    }
                    bloom_signer_api::DerivationRef::Bip39Multicurve {
                        wallet_seed_ref,
                        profile,
                        path,
                    } => bloom_broker_api::DerivationRef::Bip39Multicurve {
                        wallet_seed_ref: wallet_seed_ref.clone(),
                        profile: match profile {
                            bloom_signer_api::DerivationProfile::Bip44EvmSecp256k1V1 => {
                                bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1
                            }
                            bloom_signer_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1 => {
                                bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1
                            }
                        },
                        path: path.clone(),
                    },
                }),
        }
    }
    bloom_broker_api::CustodyResult {
        surface: value
            .surface
            .as_ref()
            .map(|surface| bloom_broker_api::CeremonySurfaceRef {
                surface_id: surface.surface_id.clone(),
                identity_digest: surface.identity_digest.clone(),
            }),
        credential_authority_generation: value.credential_authority_generation.clone(),
        ceremony_kind: kind(value.ceremony_kind),
        custody_operation_id: value.custody_operation_id.clone(),
        public_status: state(value.public_status),
        wallet_id: value.wallet_id.clone(),
        public_key_refs: value.public_key_refs.iter().map(key).collect(),
        credential_summaries: value
            .credential_summaries
            .iter()
            .map(|credential| bloom_broker_api::CredentialSummary {
                credential_id: credential.credential_id.clone(),
                surface: credential.surface.as_ref().map(|surface| {
                    bloom_broker_api::CeremonySurfaceRef {
                        surface_id: surface.surface_id.clone(),
                        identity_digest: surface.identity_digest.clone(),
                    }
                }),
                rp_id: bloom_broker_api::RpId::new(credential.rp_id.as_str()).unwrap(),
                active: credential.active,
            })
            .collect(),
        initial_policy: value
            .initial_policy
            .as_ref()
            .map(|policy| SignedPolicySnapshot {
                wallet_id: policy.wallet_id.clone(),
                version: policy.version.clone(),
                canonical_policy: policy.canonical_policy.clone(),
                policy_digest: policy.policy_digest.clone(),
                policy_signing_key_id: policy.policy_signing_key_id.clone(),
                policy_verifying_key: policy.policy_verifying_key.clone(),
                signer_signature: policy.signer_signature.clone(),
            }),
        receipt_digest: value.receipt_digest.clone(),
        encrypted_browser_result: value.encrypted_browser_result.as_ref().map(|encrypted| {
            bloom_broker_api::EncryptedBrowserResult {
                kem_output: encrypted.kem_output.clone(),
                ciphertext: encrypted.ciphertext.clone(),
            }
        }),
        signer_key_id: value.signer_key_id.clone(),
        signer_signature: value.signer_signature.clone(),
    }
}

async fn broker_custody_result(
    broker: &BrokerRpcService,
    operation_id: OperationId,
) -> bloom_broker_api::CustodyResult {
    match MachineBrokerService::dispatch(
        broker,
        MachineBrokerRequest::CustodyResult(OperationRequest { operation_id }),
    )
    .await
    .unwrap()
    {
        MachineBrokerResponse::CustodyResult(result) => result,
        response => panic!("unexpected response: {response:?}"),
    }
}

fn key_to_signer(value: &KeyRef) -> bloom_signer_api::KeyRef {
    bloom_signer_api::KeyRef {
        backend: value.backend.clone(),
        backend_instance: value.backend_instance.clone(),
        locator: value.locator.clone(),
        key_spec: match value.key_spec {
            KeySpec::Secp256k1 => bloom_signer_api::KeySpec::Secp256k1,
            KeySpec::Ed25519 => bloom_signer_api::KeySpec::Ed25519,
        },
        public_key_fingerprint: value.public_key_fingerprint.clone(),
        derivation: value
            .derivation
            .as_ref()
            .map(|derivation| match derivation {
                bloom_broker_api::DerivationRef::Bip32Secp256k1 { root_key_id, path } => {
                    bloom_signer_api::DerivationRef::Bip32Secp256k1 {
                        root_key_id: root_key_id.clone(),
                        path: path.clone(),
                    }
                }
                bloom_broker_api::DerivationRef::Bip39Multicurve {
                    wallet_seed_ref,
                    profile,
                    path,
                } => bloom_signer_api::DerivationRef::Bip39Multicurve {
                    wallet_seed_ref: wallet_seed_ref.clone(),
                    profile: match profile {
                        bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1 => {
                            bloom_signer_api::DerivationProfile::Bip44EvmSecp256k1V1
                        }
                        bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1 => {
                            bloom_signer_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1
                        }
                    },
                    path: path.clone(),
                },
            }),
    }
}

fn crypto_suite_to_signer(value: CryptoSuite) -> bloom_signer_api::CryptoSuite {
    match value {
        CryptoSuite::Secp256k1Sha256Recoverable => {
            bloom_signer_api::CryptoSuite::Secp256k1Sha256Recoverable
        }
        CryptoSuite::Secp256k1Keccak256Recoverable => {
            bloom_signer_api::CryptoSuite::Secp256k1Keccak256Recoverable
        }
        CryptoSuite::Ed25519Message => bloom_signer_api::CryptoSuite::Ed25519Message,
    }
}

fn activation_mode_to_signer(value: ActivationMode) -> bloom_signer_api::ActivationMode {
    match value {
        ActivationMode::BootBound => bloom_signer_api::ActivationMode::BootBound,
        ActivationMode::DurableLocal {
            provider_tier,
            maximum_rearm_until_ms,
        } => bloom_signer_api::ActivationMode::DurableLocal {
            provider_tier,
            maximum_rearm_until_ms,
        },
        ActivationMode::BackendManaged => bloom_signer_api::ActivationMode::BackendManaged,
    }
}

fn petal_scope_to_signer(value: &PetalKeyScope) -> bloom_signer_api::PetalKeyScope {
    bloom_signer_api::PetalKeyScope {
        wallet_id: value.wallet_id.clone(),
        parent_key_ref: key_to_signer(&value.parent_key_ref),
        package_hash: value.package_hash.clone(),
        route: value.route.clone(),
        lineage_id: value.lineage_id.clone(),
        key_slot: value.key_slot.clone(),
        allowed_routes: value.allowed_routes.clone(),
        allowed_operation_classes: value.allowed_operation_classes.clone(),
        allowed_crypto_suites: value
            .allowed_crypto_suites
            .iter()
            .cloned()
            .map(crypto_suite_to_signer)
            .collect(),
        maximum_lifetime_ms: value.maximum_lifetime_ms.clone(),
        custody_operation_id: value.custody_operation_id.clone(),
    }
}

impl CeremonyCompletionObserver for FailOnceAdoptionObserver {
    fn approval_completed(
        &self,
        receipt: &SignerActivationReceipt,
        now_ms: u64,
    ) -> Result<(), ProtocolError> {
        self.authority
            .activate_signer_receipt(receipt, now_ms)
            .map_err(|error| {
                ProtocolError::new(ProtocolErrorCode::ServiceUnavailable, error.to_string())
            })
    }

    fn custody_completed(&self, receipt: &CustodyResult, now_ms: u64) -> Result<(), ProtocolError> {
        if self.custody_attempts.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err(ProtocolError::new(
                ProtocolErrorCode::ServiceUnavailable,
                "injected transient initial-policy storage failure",
            ));
        }
        self.authority
            .adopt_custody_receipt(&custody_result_to_machine(receipt), now_ms)
            .map_err(|error| {
                ProtocolError::new(ProtocolErrorCode::ServiceUnavailable, error.to_string())
            })
    }
}

impl CeremonySigner for RealSigner {
    fn traveler_list(
        &self,
    ) -> Result<Vec<bloom_signer_api::TravelerPublic>, bloom_signer_api::ProtocolError> {
        self.service.traveler_list()
    }
    fn card_list(
        &self,
    ) -> Result<Vec<bloom_signer_api::CardPublic>, bloom_signer_api::ProtocolError> {
        if self.fail_card_list.load(Ordering::SeqCst) {
            return Err(bloom_signer_api::ProtocolError::new(
                bloom_signer_api::ProtocolErrorCode::ServiceUnavailable,
                "card listing unavailable",
            ));
        }
        self.service.card_list()
    }
    fn prepare_card(
        &self,
        request: bloom_signer_api::CardPrepareRequest,
        now_ms: u64,
    ) -> Result<SignerPreparedCustody, bloom_signer_api::ProtocolError> {
        // Real RPC samples Signer's clock after transport. Exercise that skew.
        self.service
            .prepare_card(request, now_ms.saturating_add(250))
    }
    fn complete_card(
        &self,
        request: CustodyCompleteRequest,
        now_ms: u64,
    ) -> Result<CustodyResult, bloom_signer_api::ProtocolError> {
        let result = self.service.complete_card(request, now_ms)?;
        if let Some((committed, go)) = self.pause_after_card_commit.lock().take() {
            committed.send(()).unwrap();
            let _ = go.recv_timeout(std::time::Duration::from_secs(10));
        }
        if self.lose_card_response.load(Ordering::SeqCst) {
            return Err(bloom_signer_api::ProtocolError::new(
                bloom_signer_api::ProtocolErrorCode::ServiceUnavailable,
                "card response lost",
            ));
        }
        Ok(result)
    }
    fn card_status(
        &self,
        operation_id: &OperationId,
    ) -> Result<bloom_signer_api::CardOperationStatus, bloom_signer_api::ProtocolError> {
        if self.lose_card_status.load(Ordering::SeqCst) {
            return Err(bloom_signer_api::ProtocolError::new(
                bloom_signer_api::ProtocolErrorCode::ServiceUnavailable,
                "card status unavailable",
            ));
        }
        self.service.card_status(operation_id, card_test_now())
    }
    fn card_cancel(
        &self,
        operation_id: &OperationId,
    ) -> Result<bloom_signer_api::CardOperationStatus, bloom_signer_api::ProtocolError> {
        self.service.card_cancel(operation_id, card_test_now())
    }
    fn derived_accounts_public(
        &self,
        request: bloom_signer_api::WalletRequest,
    ) -> Result<Vec<bloom_signer_api::DerivedAccountDescriptor>, bloom_signer_api::ProtocolError>
    {
        self.engine
            .as_ref()
            .expect("account-capable test signer")
            .derived_account_descriptors(&request.wallet_id)
    }
    fn surface_status(
        &self,
    ) -> Result<bloom_signer_api::SurfaceStatus, bloom_signer_api::ProtocolError> {
        self.service.surface_status()
    }

    fn prepare_approval(
        &self,
        request: CeremonyPrepareRequest,
        now_ms: u64,
    ) -> Result<SignerPreparedApproval, bloom_signer_api::ProtocolError> {
        let wallet_id = request.terms.wallet_id.clone();
        let prepared = self.service.prepare_approval(request, now_ms)?;
        let verification_credentials = prepared
            .webauthn_options
            .allowed_credentials
            .iter()
            .map(|allowed| self.service.credential(&wallet_id, &allowed.credential_id))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(SignerPreparedApproval {
            contribution: prepared.contribution,
            challenges: prepared.challenges,
            webauthn_options: prepared.webauthn_options,
            verification_credentials,
        })
    }

    fn complete_approval(
        &self,
        request: CeremonyCompleteRequest,
        now_ms: u64,
    ) -> Result<SignerActivationReceipt, bloom_signer_api::ProtocolError> {
        futures::executor::block_on(self.service.complete_approval(request, now_ms))
    }

    fn prepare_custody(
        &self,
        request: CustodyPrepareRequest,
        now_ms: u64,
    ) -> Result<SignerPreparedCustody, bloom_signer_api::ProtocolError> {
        let prepared = self.service.prepare_custody(request, now_ms)?;
        let verification_credentials = prepared
            .contribution
            .wallet_id
            .as_ref()
            .map(|wallet_id| {
                prepared
                    .webauthn_options
                    .allowed_credentials
                    .iter()
                    .map(|allowed| self.service.credential(wallet_id, &allowed.credential_id))
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?
            .unwrap_or_default();
        Ok(SignerPreparedCustody {
            contribution: prepared.contribution,
            challenges: prepared.challenges,
            webauthn_options: prepared.webauthn_options,
            verification_credentials,
        })
    }

    fn complete_custody(
        &self,
        request: CustodyCompleteRequest,
        now_ms: u64,
    ) -> Result<CustodyResult, bloom_signer_api::ProtocolError> {
        self.service.complete_custody(request, now_ms)
    }

    fn cancel(&self, operation_id: &OperationId) -> Result<(), bloom_signer_api::ProtocolError> {
        self.service.cancel(operation_id)
    }

    fn bind_custody_output_recipient(
        &self,
        operation_id: &OperationId,
        recipient_key: Base64UrlBytes,
        now_ms: u64,
    ) -> Result<SignerPreparedCustody, bloom_signer_api::ProtocolError> {
        let prepared =
            self.service
                .bind_custody_output_recipient(operation_id, recipient_key, now_ms)?;
        let verification_credentials = prepared
            .contribution
            .wallet_id
            .as_ref()
            .map(|wallet_id| {
                prepared
                    .webauthn_options
                    .allowed_credentials
                    .iter()
                    .map(|allowed| self.service.credential(wallet_id, &allowed.credential_id))
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?
            .unwrap_or_default();
        Ok(SignerPreparedCustody {
            contribution: prepared.contribution,
            challenges: prepared.challenges,
            webauthn_options: prepared.webauthn_options,
            verification_credentials,
        })
    }

    fn prepare_policy_update(
        &self,
        request: PolicyUpdateCeremonyPrepareRequest,
        now_ms: u64,
    ) -> Result<SignerPreparedCustody, bloom_signer_api::ProtocolError> {
        let prepared = self.service.prepare_policy_update(request, now_ms)?;
        let verification_credentials = prepared
            .contribution
            .wallet_id
            .as_ref()
            .map(|wallet_id| {
                prepared
                    .webauthn_options
                    .allowed_credentials
                    .iter()
                    .map(|allowed| self.service.credential(wallet_id, &allowed.credential_id))
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?
            .unwrap_or_default();
        Ok(SignerPreparedCustody {
            contribution: prepared.contribution,
            challenges: prepared.challenges,
            webauthn_options: prepared.webauthn_options,
            verification_credentials,
        })
    }

    fn complete_policy_update(
        &self,
        request: PolicyUpdateCeremonyCompleteRequest,
        now_ms: u64,
    ) -> Result<CustodyResult, bloom_signer_api::ProtocolError> {
        self.service.complete_policy_update(request, now_ms)
    }

    fn status(
        &self,
        operation_id: &OperationId,
    ) -> Result<SignerCeremonyStatus, bloom_signer_api::ProtocolError> {
        Ok(match self.service.status(operation_id)? {
            bloom_signer::ceremony::SignerCeremonyStatus::Pending => SignerCeremonyStatus::Pending,
            bloom_signer::ceremony::SignerCeremonyStatus::CompletedApproval(receipt) => {
                SignerCeremonyStatus::CompletedApproval(receipt)
            }
            bloom_signer::ceremony::SignerCeremonyStatus::CompletedCustody(result) => {
                SignerCeremonyStatus::CompletedCustody(result)
            }
            bloom_signer::ceremony::SignerCeremonyStatus::Terminal(state) => {
                SignerCeremonyStatus::Terminal(state)
            }
            bloom_signer::ceremony::SignerCeremonyStatus::Missing => SignerCeremonyStatus::Missing,
        })
    }
}

impl MockSigner {
    fn new() -> Self {
        Self {
            remote_enabled: false,
            remote_assigned: false,
            remote_ready: false,
            completions: AtomicUsize::new(0),
            cancellations: AtomicUsize::new(0),
            custody_preparations: AtomicUsize::new(0),
            custody_prepare_events: None,
            first_custody_release: parking_lot::Mutex::new(None),
            pending: parking_lot::Mutex::new(HashSet::new()),
            completed_custody: parking_lot::Mutex::new(None),
            reject_completion: false,
            completion_error: None,
            sensitive_result: false,
            cancellation_fails: AtomicBool::new(false),
            cancellation_forgotten: false,
            passkey_surfaces: vec!["local"],
        }
    }

    /// A Signer that has already let go of the prepared operation — expired or
    /// failed closed before the browser ever paired — and so answers the
    /// documented `APPROVAL_NOT_FOUND` to a cancel.
    fn forgetting_prepared_operations() -> Self {
        Self {
            cancellation_forgotten: true,
            ..Self::new()
        }
    }

    fn with_sensitive_result() -> Self {
        Self {
            sensitive_result: true,
            ..Self::new()
        }
    }

    fn with_remote_surface() -> Self {
        Self {
            remote_enabled: true,
            remote_assigned: true,
            remote_ready: true,
            ..Self::new()
        }
    }

    fn with_remote_degraded() -> Self {
        Self {
            remote_enabled: true,
            remote_assigned: true,
            ..Self::new()
        }
    }

    fn with_remote_disabled() -> Self {
        Self {
            remote_assigned: true,
            ..Self::new()
        }
    }

    fn with_remote_unassigned() -> Self {
        Self {
            remote_enabled: true,
            ..Self::new()
        }
    }

    /// A Signer that refuses the browser proof with `UnauthenticatedPeer`, the
    /// stale-signature-counter rejection that leaves its operation pending.
    fn rejecting_proof(cancellation_fails: bool) -> Self {
        Self {
            reject_completion: true,
            cancellation_fails: AtomicBool::new(cancellation_fails),
            ..Self::new()
        }
    }

    fn blocking_first_custody() -> (
        Self,
        std::sync::mpsc::Receiver<usize>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (events_tx, events_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let mut signer = Self::new();
        signer.custody_prepare_events = Some(events_tx);
        *signer.first_custody_release.lock() = Some(release_rx);
        (signer, events_rx, release_tx)
    }

    /// End a transient cancellation outage so the next reconciliation attempt
    /// releases the still-pending Signer operation.
    fn restore_cancellation(&self) {
        self.cancellation_fails.store(false, Ordering::SeqCst);
    }
}

impl CeremonySigner for MockSigner {
    fn credential_list_public(
        &self,
        request: bloom_signer_api::WalletRequest,
    ) -> Result<Vec<bloom_signer_api::CredentialPublic>, bloom_signer_api::ProtocolError> {
        let status = self.surface_status()?;
        Ok(status
            .surfaces
            .iter()
            .filter(|surface| {
                self.passkey_surfaces
                    .contains(&surface.identity.surface_id.as_str())
            })
            .map(|surface| bloom_signer_api::CredentialPublic {
                credential_id: bloom_signer_api::Base64UrlBytes::from_bytes(&[1; 16]),
                wallet_id: request.wallet_id.clone(),
                surface: surface.reference(),
                created_at_ms: DecimalU64::new(1),
                state: bloom_signer_api::CredentialState::Active,
            })
            .collect())
    }

    fn surface_status(
        &self,
    ) -> Result<bloom_signer_api::SurfaceStatus, bloom_signer_api::ProtocolError> {
        let identity = bloom_signer_api::SurfaceIdentity::local(0);
        let reference = identity.reference()?;
        let remote_identity = bloom_signer_api::SurfaceIdentity::remote(
            "abcdefghijklmnopqrstuv2345.relay.bloom.directory",
            1,
        )?;
        let remote_reference = remote_identity.reference()?;
        let mut surfaces = vec![bloom_signer_api::SurfaceDescriptor {
            identity,
            identity_digest: reference.identity_digest,
            lifecycle: bloom_signer_api::SurfaceLifecycle::Active,
            lifecycle_revision: DecimalU64::new(0),
        }];
        if self.remote_assigned {
            surfaces.push(bloom_signer_api::SurfaceDescriptor {
                identity: remote_identity,
                identity_digest: remote_reference.identity_digest,
                lifecycle: bloom_signer_api::SurfaceLifecycle::Active,
                lifecycle_revision: DecimalU64::new(1),
            });
        }
        Ok(bloom_signer_api::SurfaceStatus {
            surfaces,
            installation_id: None,
            installation_admin_key_sha256: None,
            desired_mode: if self.remote_enabled {
                bloom_signer_api::ExposureMode::RemoteEnabled
            } else {
                bloom_signer_api::ExposureMode::LocalhostOnly
            },
            desired_revision: DecimalU64::new(u64::from(self.remote_enabled)),
            effective_mode: if self.remote_ready {
                bloom_signer_api::ExposureMode::RemoteEnabled
            } else {
                bloom_signer_api::ExposureMode::LocalhostOnly
            },
            effective_revision: DecimalU64::new(u64::from(self.remote_ready)),
            remote_tls_ready: self.remote_ready,
            remote_routing_ready: self.remote_ready,
        })
    }

    fn prepare_approval(
        &self,
        request: CeremonyPrepareRequest,
        now_ms: u64,
    ) -> Result<SignerPreparedApproval, bloom_signer_api::ProtocolError> {
        self.pending
            .lock()
            .insert(request.activation_operation_id.clone());
        let mut contribution = SignerCeremonyContribution {
            surface: request.surface.clone(),
            credential_authority_generation: DecimalU64::new(0),
            ceremony_id: Digest32::from_bytes(
                sha2::Sha256::digest(request.activation_operation_id.to_bytes()).into(),
            ),
            signer_nonce: digest("21"),
            approval_digest: request.terms.approval_digest()?,
            review_manifest_digest: request.review_manifest_digest.clone(),
            key_ref: request.terms.key_ref.clone(),
            allowed_crypto_suites: request.terms.allowed_crypto_suites.clone(),
            activation_mode: request.terms.activation_mode.clone(),
            wallet_revocation_epoch: request.terms.wallet_revocation_epoch.clone(),
            required_user_verification: true,
            ephemeral_encryption_public_key: None,
            expires_at_ms: DecimalU64::new(now_ms + 10_000),
            signer_key_id: Token::new("mock-signer").unwrap(),
            signer_signature: Base64UrlBytes::from_bytes(&[]),
        };
        contribution.signer_signature = Base64UrlBytes::from_bytes(&[8; 64]);
        let challenge = CeremonyChallenge {
            surface: request.surface,
            schema: Token::new("bloom.ceremony.challenge.v1").unwrap(),
            ceremony_id: contribution.ceremony_id.clone(),
            ceremony_kind: bloom_signer_api::CeremonyKind::SealedApproval,
            operation_id: request.activation_operation_id,
            signer_nonce: contribution.signer_nonce.clone(),
            review_manifest_digest: request.review_manifest_digest,
            signer_contribution_digest: contribution.digest()?,
            exact_terms_digest: request.terms.approval_digest()?,
            phase: CeremonyPhase::Approve,
        };
        Ok(SignerPreparedApproval {
            contribution,
            challenges: vec![challenge],
            webauthn_options: CeremonyWebAuthnOptions {
                allowed_credentials: vec![],
                registration_user_handle: None,
                registration_prf_salt: None,
            },
            verification_credentials: Vec::new(),
        })
    }

    fn complete_approval(
        &self,
        _request: CeremonyCompleteRequest,
        _now_ms: u64,
    ) -> Result<SignerActivationReceipt, bloom_signer_api::ProtocolError> {
        Err(bloom_signer_api::ProtocolError::new(
            bloom_signer_api::ProtocolErrorCode::BackendUnsupported,
            "mock exposes only the custody path used by this test",
        ))
    }

    fn prepare_custody(
        &self,
        request: CustodyPrepareRequest,
        now_ms: u64,
    ) -> Result<SignerPreparedCustody, bloom_signer_api::ProtocolError> {
        let preparation = self.custody_preparations.fetch_add(1, Ordering::SeqCst);
        if let Some(events) = &self.custody_prepare_events {
            events.send(preparation).unwrap();
        }
        if preparation == 0
            && let Some(release) = self.first_custody_release.lock().take()
        {
            release.recv().unwrap();
        }
        let effective_wallet_id = request.wallet_id.clone().or_else(|| {
            request
                .legacy_passkey_migration
                .as_ref()
                .map(|migration| migration.wallet_name.clone())
        });
        self.pending
            .lock()
            .insert(request.custody_operation_id.clone());
        let ceremony_id = Digest32::from_bytes(
            sha2::Sha256::digest(request.custody_operation_id.to_bytes()).into(),
        );
        let mut contribution = CustodySignerContribution {
            surface: request.surface.clone(),
            credential_authority_generation: DecimalU64::new(0),
            ceremony_id: ceremony_id.clone(),
            ceremony_kind: request.ceremony_kind,
            custody_operation_id: request.custody_operation_id.clone(),
            signer_nonce: digest("22"),
            review_manifest_digest: request.exact_terms_digest.clone(),
            wallet_id: effective_wallet_id,
            key_ref: request.key_ref,
            expected_input_class: request.expected_input_class,
            required_user_verification: true,
            hpke_recipient_key: Base64UrlBytes::from_bytes(&[7; 32]),
            browser_output_recipient_key: request.browser_output_recipient_key,
            petal_key_scope: request.petal_key_scope,
            wallet_seed_profile: request.wallet_seed_profile,
            expires_at_ms: DecimalU64::new(now_ms + 10_000),
            signer_key_id: Token::new("mock-signer").unwrap(),
            signer_signature: Base64UrlBytes::from_bytes(&[]),
        };
        // A signature is opaque to Broker. Non-empty bytes make accidental
        // dropping or reconstruction observable in the relay test.
        contribution.signer_signature = Base64UrlBytes::from_bytes(&[9; 64]);
        let challenge = CeremonyChallenge {
            surface: request.surface,
            schema: Token::new("bloom.ceremony.challenge.v1").unwrap(),
            ceremony_id,
            ceremony_kind: request.ceremony_kind,
            operation_id: request.custody_operation_id,
            signer_nonce: digest("22"),
            review_manifest_digest: request.exact_terms_digest.clone(),
            signer_contribution_digest: contribution.digest().unwrap(),
            exact_terms_digest: request.exact_terms_digest,
            phase: CeremonyPhase::Approve,
        };
        Ok(SignerPreparedCustody {
            contribution,
            challenges: vec![challenge],
            webauthn_options: CeremonyWebAuthnOptions {
                allowed_credentials: vec![],
                registration_user_handle: None,
                registration_prf_salt: None,
            },
            verification_credentials: Vec::new(),
        })
    }

    fn complete_custody(
        &self,
        request: CustodyCompleteRequest,
        _now_ms: u64,
    ) -> Result<CustodyResult, bloom_signer_api::ProtocolError> {
        if let Some(code) = self.completion_error {
            return Err(bloom_signer_api::ProtocolError::new(
                code,
                "distinct internal recovery reason that must not reach browser",
            ));
        }
        if self.reject_completion {
            return Err(bloom_signer_api::ProtocolError::new(
                bloom_signer_api::ProtocolErrorCode::UnauthenticatedPeer,
                "stale webauthn signature counter",
            ));
        }
        self.completions.fetch_add(1, Ordering::SeqCst);
        Ok(CustodyResult {
            surface: Some(bloom_signer_api::legacy_local_surface()),
            credential_authority_generation: Some(DecimalU64::new(0)),
            ceremony_kind: request.ceremony_kind,
            custody_operation_id: request.custody_operation_id,
            public_status: request.ceremony_kind.successful_terminal_state().unwrap(),
            wallet_id: None,
            public_key_refs: Vec::new(),
            credential_summaries: Vec::new(),
            initial_policy: None,
            receipt_digest: digest("44"),
            encrypted_browser_result: self.sensitive_result.then(|| {
                serde_json::from_value(serde_json::json!({
                    "kem_output": "a2Vt",
                    "ciphertext": "Y2lwaGVydGV4dA"
                }))
                .unwrap()
            }),
            signer_key_id: Token::new("mock-signer-key").unwrap(),
            signer_signature: Base64UrlBytes::from_bytes(&[0; 64]),
        })
    }

    fn prepare_policy_update(
        &self,
        request: PolicyUpdateCeremonyPrepareRequest,
        now_ms: u64,
    ) -> Result<SignerPreparedCustody, bloom_signer_api::ProtocolError> {
        let review_manifest_digest = request
            .broker_validation_receipt
            .review_manifest_digest
            .clone();
        let mut prepared = self.prepare_custody(request.custody, now_ms)?;
        prepared.contribution.review_manifest_digest = review_manifest_digest.clone();
        prepared.contribution.signer_signature = Base64UrlBytes::from_bytes(&[9; 64]);
        let contribution_digest = prepared.contribution.digest()?;
        for challenge in &mut prepared.challenges {
            challenge.review_manifest_digest = review_manifest_digest.clone();
            challenge.signer_contribution_digest = contribution_digest.clone();
        }
        Ok(prepared)
    }

    fn complete_policy_update(
        &self,
        request: PolicyUpdateCeremonyCompleteRequest,
        now_ms: u64,
    ) -> Result<CustodyResult, bloom_signer_api::ProtocolError> {
        self.complete_custody(request.custody, now_ms)
    }

    fn cancel(&self, operation_id: &OperationId) -> Result<(), bloom_signer_api::ProtocolError> {
        if self
            .completed_custody
            .lock()
            .as_ref()
            .is_some_and(|(completed, _)| completed == operation_id)
        {
            return Err(bloom_signer_api::ProtocolError::new(
                bloom_signer_api::ProtocolErrorCode::OperationIdConflict,
                "completed ceremonies cannot be cancelled",
            ));
        }
        self.cancellations.fetch_add(1, Ordering::SeqCst);
        if self.cancellation_fails.load(Ordering::SeqCst) {
            // The operation stays pending: the Signer still holds the wallet's
            // concurrency quota until a later cancel succeeds.
            return Err(bloom_signer_api::ProtocolError::new(
                bloom_signer_api::ProtocolErrorCode::ServiceUnavailable,
                "mock cancellation is unavailable",
            ));
        }
        self.pending.lock().remove(operation_id);
        if self.cancellation_forgotten {
            // Nothing was left to release, and the Signer says so rather than
            // reporting a release it never performed. The operation is gone
            // either way, which is the state the cancel asked for.
            return Err(bloom_signer_api::ProtocolError::new(
                bloom_signer_api::ProtocolErrorCode::ApprovalNotFound,
                "mock signer no longer holds this operation",
            ));
        }
        Ok(())
    }

    fn bind_custody_output_recipient(
        &self,
        _operation_id: &OperationId,
        _recipient_key: Base64UrlBytes,
        _now_ms: u64,
    ) -> Result<SignerPreparedCustody, bloom_signer_api::ProtocolError> {
        Err(bloom_signer_api::ProtocolError::new(
            bloom_signer_api::ProtocolErrorCode::BackendUnsupported,
            "mock does not expose output-key binding",
        ))
    }

    fn status(
        &self,
        operation_id: &OperationId,
    ) -> Result<SignerCeremonyStatus, bloom_signer_api::ProtocolError> {
        if let Some((completed_operation, result)) = self.completed_custody.lock().as_ref()
            && completed_operation == operation_id
        {
            return Ok(SignerCeremonyStatus::CompletedCustody(Box::new(
                result.clone(),
            )));
        }
        Ok(if self.pending.lock().contains(operation_id) {
            SignerCeremonyStatus::Pending
        } else {
            SignerCeremonyStatus::Missing
        })
    }
}

fn try_prepare(
    broker: &CeremonyBroker,
    operation_id: OperationId,
    wallet_id: Option<Token>,
    now_ms: u64,
) -> Result<CustodyPrepareResponse, ProtocolError> {
    broker.prepare_custody(
        CustodyPrepareRequest {
            surface: bloom_signer_api::legacy_local_surface(),
            ceremony_kind: CeremonyKind::WalletDelete,
            custody_operation_id: operation_id,
            wallet_id,
            key_ref: None,
            exact_terms_digest: digest("33"),
            expected_input_class: Token::new("policy-document").unwrap(),
            browser_output_recipient_key: None,
            petal_key_scope: None,
            legacy_passkey_migration: None,
            wallet_seed_profile: None,
            derivation_requests: Vec::new(),
        },
        now_ms,
    )
}

fn prepare(
    broker: &CeremonyBroker,
    operation_id: OperationId,
    wallet_id: Option<Token>,
    now_ms: u64,
) -> CustodyPrepareResponse {
    try_prepare(broker, operation_id, wallet_id, now_ms).unwrap()
}

/// An anonymous registration: the quota class that is unauthenticated by any
/// existing wallet credential, so it is counted separately from the wallet
/// rolling quota that also judges it.
fn try_register(
    broker: &CeremonyBroker,
    operation_id: OperationId,
    wallet_id: Token,
    now_ms: u64,
) -> Result<CustodyPrepareResponse, ProtocolError> {
    broker.prepare_custody(
        CustodyPrepareRequest {
            surface: bloom_signer_api::legacy_local_surface(),
            ceremony_kind: CeremonyKind::WalletRegistration,
            custody_operation_id: operation_id,
            wallet_id: Some(wallet_id),
            key_ref: None,
            exact_terms_digest: digest("34"),
            expected_input_class: Token::new("passkey-prf").unwrap(),
            browser_output_recipient_key: None,
            petal_key_scope: None,
            legacy_passkey_migration: None,
            wallet_seed_profile: Some(bloom_signer_api::WalletSeedProfile::Bip39MulticurveV1),
            derivation_requests: Vec::new(),
        },
        now_ms,
    )
}

/// Assert the structured retry contract on a rolling-quota rejection: callers
/// act on these values, never on the human-readable message.
fn assert_retry_contract(error: &ProtocolError, retry_after_ms: u64, limit: u64, window_ms: u64) {
    assert_eq!(error.code, ProtocolErrorCode::CeremonyRateLimited);
    assert!(error.has_valid_contract());
    let details = error
        .rate_limit
        .expect("a rolling-quota rejection must carry structured retry metadata");
    assert_eq!(
        details,
        RateLimitDetails::new(retry_after_ms, limit, window_ms).unwrap(),
        "unexpected retry contract in {}",
        error.message
    );
}

/// Prepare an approval on the scoped key through the Machine RPC.
async fn prepare_scoped_approval(
    broker: &BrokerRpcService,
    terms: &SealedApprovalTerms,
    operation_id: OperationId,
) -> Result<bloom_broker_api::SealedApprovalPrepareResponse, ProtocolError> {
    match MachineBrokerService::dispatch(
        broker,
        MachineBrokerRequest::SealedApprovalPrepare(ApprovalPrepareRequest {
            evm_reported_token: None,
            surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
            operation_id,
            terms: terms.clone(),
            canonical_plan_facts_digest: digest("e7"),
            petal_use_claim: None,
            system_use_claim: None,
            evm_review_payloads: Vec::new(),
            message_review_payloads: Vec::new(),
            safe_review_payloads: Vec::new(),
        }),
    )
    .await?
    {
        MachineBrokerResponse::SealedApprovalPrepare(prepared) => Ok(prepared),
        response => panic!("unexpected response: {response:?}"),
    }
}

/// Drive a prepared scoped-key approval's browser ceremony to completion
/// with the owner's authenticator, through the Broker's ceremony router and
/// the real Signer. Returns the completion status and body so a refusal is
/// as assertable as a receipt.
async fn complete_scoped_ceremony(
    broker: &BrokerRpcService,
    authenticator: &VirtualAuthenticator,
    terms: &SealedApprovalTerms,
    prepared: &bloom_broker_api::SealedApprovalPrepareResponse,
    operation_id: &OperationId,
    child_key: &bloom_signer_api::KeyRef,
    sign_count: u32,
) -> (StatusCode, Vec<u8>) {
    let token = url_token(&prepared.ceremony_url);
    let ceremony_id = broker
        .ceremony()
        .public_status(operation_id)
        .unwrap()
        .ceremony_id
        .to_string();
    let app = broker.ceremony().router();
    let session_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let session_status = session_response.status();
    let session_body = session_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    if session_status != StatusCode::OK {
        return (session_status, session_body.to_vec());
    }
    let session: serde_json::Value = serde_json::from_slice(&session_body).unwrap();
    let challenge: CeremonyChallenge =
        serde_json::from_value(session["challenges"][0]["binding"].clone()).unwrap();
    let contribution: SignerCeremonyContribution =
        serde_json::from_value(session["signer_contribution"].clone()).unwrap();
    let assertion = authenticator.assertion(&challenge.canonical_bytes().unwrap(), sign_count);
    let aad = LocalPrfHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: contribution.ceremony_id.clone(),
        signer_nonce: contribution.signer_nonce.clone(),
        approval_id: terms.approval_id().unwrap(),
        approval_digest: terms.approval_digest().unwrap(),
        review_manifest_digest: prepared.review_manifest_digest.clone(),
        key_ref: child_key.clone(),
        allowed_crypto_suites: terms
            .allowed_crypto_suites
            .iter()
            .cloned()
            .map(crypto_suite_to_signer)
            .collect(),
        credential_id: assertion.credential_id.clone(),
        activation_mode: activation_mode_to_signer(terms.activation_mode.clone()),
        wallet_revocation_epoch: terms.wallet_revocation_epoch.clone(),
    }
    .canonical_bytes()
    .unwrap();
    let encrypted = seal_hpke(
        contribution
            .ephemeral_encryption_public_key
            .as_ref()
            .unwrap(),
        b"bloom-local-prf/v1",
        &aad,
        &authenticator.deterministic_prf(),
    )
    .unwrap();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/session/{ceremony_id}/complete"))
                .header(header::HOST, "localhost:18734")
                .header(header::ORIGIN, "http://localhost:18734")
                .header("x-bloom-ceremony-token", &token)
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "proof": {"kind": "assertion", "assertion": assertion},
                        "encrypted_input": encrypted,
                        "public_binding_digest": terms.approval_digest().unwrap()
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, body)
}

fn url_token(url: &str) -> String {
    url.rsplit_once("/ceremony/").unwrap().1.to_owned()
}

fn local_identity(service_id: &str, seed: [u8; 32], epoch: &str) -> LocalIdentity {
    LocalIdentity {
        service_id: Token::new(service_id).unwrap(),
        boot_epoch: BootEpoch::new(epoch.repeat(16)).unwrap(),
        application_key_id: Token::new(format!("{service_id}-app")).unwrap(),
        signing_key: Arc::new(SigningKey::from_bytes(&seed)),
    }
}

fn peer_acl(identity: &LocalIdentity, effective_uid: u32) -> PeerAcl {
    PeerAcl {
        effective_uid,
        service_id: identity.service_id.clone(),
        boot_epoch: identity.boot_epoch.clone(),
        application_key_id: identity.application_key_id.clone(),
        application_public_key: identity.signing_key.verifying_key().to_bytes(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn card_and_policy_services_complete_over_authenticated_rpc() {
    let authenticator = VirtualAuthenticator::generate();
    let directory = tempfile::tempdir().unwrap();
    let signer_database = directory.path().join("signer.sqlite");
    let registry = Arc::new(BackendRegistry::from_compiled(Vec::new()).unwrap());
    let signer_engine = Arc::new(
        SignerEngine::open(
            &signer_database,
            Token::new("broker-app-1").unwrap(),
            SigningKey::from_bytes(&[7; 32]).verifying_key(),
            SigningKey::from_bytes(&[6; 32]).verifying_key(),
            Token::new("signer-revocation-key").unwrap(),
            SigningKey::from_bytes(&[4; 32]),
            signer_audit_keys(),
            registry,
        )
        .unwrap(),
    );
    let signer_ceremony = Arc::new(
        SignerCeremonyService::new(
            signer_engine.clone(),
            Token::new("signer-ceremony-key").unwrap(),
            SigningKey::from_bytes(&[9; 32]),
        )
        .unwrap(),
    );
    let now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let socket_path = directory.path().join("signer.sock");
    let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
    let effective_uid = fs::metadata(directory.path()).unwrap().uid();
    let broker_identity = local_identity("bloom-broker", [0x31; 32], "31");
    let signer_identity = local_identity("bloom-signer", [0x32; 32], "32");
    let signer_acl = peer_acl(&signer_identity, effective_uid);
    let broker_acl = peer_acl(&broker_identity, effective_uid);
    let broker_journal_path = directory.path().join("broker-journal.sqlite");
    let broker_authority_path = directory.path().join("broker-authority.sqlite");
    let journal = Arc::new(
        BrokerJournal::open(&broker_journal_path, Arc::new(ServiceTestAuditSigner)).unwrap(),
    );
    let signer_rpc = Arc::new(SignerRpcService::new(
        signer_engine.clone(),
        signer_ceremony.clone(),
        Arc::new(
            SignerClock::new(
                signer_engine.clone(),
                test_time_source(),
                signer_identity.boot_epoch.clone(),
            )
            .unwrap(),
        ),
        signer_identity.boot_epoch.clone(),
        digest("e2"),
        "test",
    ));
    let signer_server = tokio::spawn({
        let signer_identity = signer_identity.clone();
        let signer_rpc = signer_rpc.clone();
        let signer_journals = TestSignerJournalExchange(signer_engine.clone());
        async move {
            let quota = EndpointQuota::new(16, 1_000, 60_000, 1_000, 60_000).unwrap();
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                bloom_triad_local_transport::dispatch_connection_with_journal_heads::<
                    BrokerSignerRequest,
                    BrokerSignerResponse,
                    bloom_signer_api::ProtocolError,
                    _,
                    _,
                >(
                    &mut stream,
                    &signer_identity,
                    &broker_acl,
                    bloom_signer_api::SIGNER_API_CURRENT,
                    bloom_signer_api::SIGNER_API_RANGE,
                    &quota,
                    &signer_journals,
                    |request| BrokerSignerService::dispatch(signer_rpc.as_ref(), request),
                )
                .await
                .unwrap();
            }
        }
    });
    let signer_client = BrokerSignerClient::connect_unix(
        &socket_path,
        broker_identity.clone(),
        signer_acl.clone(),
        journal.clone(),
        Arc::new(AcceptingCheckpointSink),
    )
    .unwrap();
    // Exercise the card-specific BrokerSignerClient methods against the real
    // Signer service over the authenticated Unix socket, including completion.
    let card_broker = CeremonyBroker::new(Arc::new(signer_client.clone()));
    let card_id = Token::new("socket-test-card").unwrap();
    let card_add = card_broker
        .prepare_card(
            operation("c1"),
            bloom_signer_api::CardEffect::Add {
                card_id: card_id.clone(),
                label: "Synthetic socket card".into(),
            },
            now_ms,
        )
        .unwrap();
    let session = card_session_json(&card_broker, &card_add).await;
    let card_auth = VirtualAuthenticator::generate_for_registration(
        serde_json::from_value(session["webauthn_options"]["registration_user_handle"].clone())
            .unwrap(),
        "http://localhost:18734",
    );
    assert_eq!(card_approve(&card_broker, &card_add, &card_auth, serde_json::json!({
        "credential_prf":Base64UrlBytes::from_bytes(&card_auth.deterministic_prf()),
        "card":{"number":"4242424242424242","expiry_month":12,"expiry_year":2034,"name":"Synthetic Test"}
    }), 1).await.0, StatusCode::OK);
    assert_eq!(signer_client.card_list().unwrap()[0].card_id, card_id);
    assert_eq!(
        signer_client.card_status(&operation("c1")).unwrap().state,
        bloom_signer_api::CardOperationState::Succeeded
    );
    let delete = signer_client
        .prepare_card(
            bloom_signer_api::CardPrepareRequest {
                operation_id: operation("c2"),
                surface: bloom_signer_api::legacy_local_surface(),
                effect: bloom_signer_api::CardEffect::Delete { card_id },
            },
            now_ms,
        )
        .unwrap();
    assert_eq!(delete.contribution.ceremony_kind, CeremonyKind::CardDelete);
    assert_eq!(
        signer_client.card_cancel(&operation("c2")).unwrap().state,
        bloom_signer_api::CardOperationState::Cancelled
    );
    assert_eq!(signer_client.card_list().unwrap().len(), 1);
    drop(card_broker);
    let authority = Arc::new(
        BrokerAuthority::open(
            &broker_authority_path,
            journal.clone(),
            BTreeMap::new(),
            Token::new("installer-key").unwrap(),
            SigningKey::from_bytes(&[5; 32]).verifying_key(),
            Token::new("signer-ceremony-key").unwrap(),
            SigningKey::from_bytes(&[9; 32]).verifying_key(),
            Token::new("signer-revocation-key").unwrap(),
            SigningKey::from_bytes(&[4; 32]).verifying_key(),
            AssuranceRegistry::compiled(Vec::new()).unwrap(),
        )
        .unwrap(),
    );
    let ceremony = CeremonyBroker::open_with_manifest_signer(
        directory.path().join("ceremony.sqlite"),
        Arc::new(signer_client.clone()),
        Token::new("broker-app-1").unwrap(),
        SigningKey::from_bytes(&[7; 32]),
        journal.clone(),
    )
    .unwrap();
    let broker = BrokerRpcService::new(
        authority.clone(),
        journal.clone(),
        Arc::new(
            BrokerClock::new(
                journal.clone(),
                test_time_source(),
                broker_identity.boot_epoch.clone(),
            )
            .unwrap(),
        ),
        ceremony,
        signer_client.clone(),
        Token::new("broker-app-1").unwrap(),
        SigningKey::from_bytes(&[7; 32]),
        broker_identity.boot_epoch.clone(),
        digest("e3"),
        "test",
    )
    .unwrap();
    let adoption_observer = Arc::new(FailOnceAdoptionObserver {
        authority: authority.clone(),
        custody_attempts: AtomicUsize::new(0),
    });
    broker
        .ceremony()
        .set_completion_observer(adoption_observer.clone(), now_ms)
        .unwrap();

    let registration_operation = operation("e1");
    let registration = match MachineBrokerService::dispatch(
        &broker,
        MachineBrokerRequest::WalletRegistrationPrepare(bloom_broker_api::CustodyPrepareRequest {
            surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
            ceremony_kind: bloom_broker_api::CeremonyKind::WalletRegistration,
            custody_operation_id: registration_operation.clone(),
            wallet_id: Some(Token::new("quiet-lilac").unwrap()),
            key_ref: None,
            exact_terms_digest: digest("a1"),
            expected_input_class: Token::new("passkey-prf").unwrap(),
            browser_output_recipient_key: None,
            petal_key_scope: None,
            legacy_passkey_migration: None,
            wallet_seed_profile: None,
            derivation_requests: Vec::new(),
            account_terms: None,
        }),
    )
    .await
    .unwrap()
    {
        MachineBrokerResponse::WalletRegistrationPrepare(prepared) => prepared,
        response => panic!("unexpected response: {response:?}"),
    };
    let registration_token = url_token(&registration.ceremony_url);
    let registration_status = broker
        .ceremony()
        .public_status(&registration_operation)
        .unwrap();
    assert_eq!(
        registration_status.ceremony_url.as_deref(),
        Some(registration.ceremony_url.as_str())
    );
    let registration_id = registration_status.ceremony_id.to_string();
    let registration_app = broker.ceremony().router();
    let session_response = registration_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", &registration_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let session: serde_json::Value = serde_json::from_slice(
        &session_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let first_challenge: CeremonyChallenge =
        serde_json::from_value(session["challenges"][0]["binding"].clone()).unwrap();
    let second_challenge: CeremonyChallenge =
        serde_json::from_value(session["challenges"][1]["binding"].clone()).unwrap();
    let contribution: CustodySignerContribution =
        serde_json::from_value(session["signer_contribution"].clone()).unwrap();
    let attestation = authenticator.attestation(&first_challenge.canonical_bytes().unwrap());
    let assertion = authenticator.assertion(&second_challenge.canonical_bytes().unwrap(), 1);
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::WalletRegistration,
        custody_operation_id: registration_operation,
        signer_nonce: contribution.signer_nonce.clone(),
        signer_contribution_digest: contribution.digest().unwrap(),
        wallet_id: contribution.wallet_id.clone(),
        key_ref: None,
        credential_id: Some(attestation.credential_id.clone()),
        expected_input_class: Token::new("passkey-prf").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let encrypted_input = seal_hpke(
        &contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &authenticator.deterministic_prf(),
    )
    .unwrap();
    let registration_request = || {
        Request::builder()
            .method("POST")
            .uri(format!("/api/session/{registration_id}/complete"))
            .header(header::HOST, "localhost:18734")
            .header(header::ORIGIN, "http://localhost:18734")
            .header("x-bloom-ceremony-token", &registration_token)
            .header(header::CONTENT_TYPE, "application/json")
            .header("sec-fetch-site", "same-origin")
            .body(Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "proof": {
                        "kind": "registration",
                        "attestation": attestation,
                        "prf_assertion": assertion
                    },
                    "encrypted_input": encrypted_input,
                    "public_binding_digest": digest("a1")
                }))
                .unwrap(),
            ))
            .unwrap()
    };
    let first_registration_response = registration_app
        .clone()
        .oneshot(registration_request())
        .await
        .unwrap();
    assert_eq!(
        first_registration_response.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        broker.ceremony().status(&operation("e1")),
        Some(CeremonyState::WalletCommitted)
    );
    assert_eq!(adoption_observer.custody_attempts.load(Ordering::SeqCst), 1);

    let restarted_ceremony = CeremonyBroker::open(
        directory.path().join("ceremony.sqlite"),
        Arc::new(signer_client.clone()),
        journal.clone(),
    )
    .unwrap();
    restarted_ceremony
        .set_completion_observer(adoption_observer.clone(), now_ms)
        .unwrap();
    assert_eq!(
        restarted_ceremony.status(&operation("e1")),
        Some(CeremonyState::Completed)
    );
    assert!(
        restarted_ceremony
            .public_status(&operation("e1"))
            .unwrap()
            .ceremony_url
            .is_none()
    );
    assert_eq!(adoption_observer.custody_attempts.load(Ordering::SeqCst), 2);

    let registration_response = registration_app
        .oneshot(registration_request())
        .await
        .unwrap();
    assert_eq!(registration_response.status(), StatusCode::OK);
    assert_eq!(adoption_observer.custody_attempts.load(Ordering::SeqCst), 3);
    let registration_result: CustodyResult = serde_json::from_slice(
        &registration_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let machine_registration_result = custody_result_to_machine(&registration_result);
    let persisted_registration_result = broker_custody_result(&broker, operation("e1")).await;
    assert_eq!(
        restarted_ceremony
            .public_status(&operation("e1"))
            .unwrap()
            .receipt_digest,
        Some(persisted_registration_result.receipt_digest),
        "a persisted custody status must expose the signed receipt digest after restart"
    );
    let wallet_id = machine_registration_result.wallet_id.clone().unwrap();
    let baseline = machine_registration_result.initial_policy.clone().unwrap();
    assert_eq!(authority.policy_snapshot(&wallet_id).unwrap(), baseline);

    let baseline_policy: CanonicalWalletPolicy =
        serde_json::from_slice(&baseline.canonical_policy.decode()).unwrap();
    let petal_package = digest("d1");
    let petal_route = "/petals/fixture/sign";
    let mut proposed_policy = baseline_policy.clone();
    proposed_policy.maximum_approval_lifetime_ms += 1;
    proposed_policy
        .allowed_petal_packages
        .push(petal_package.clone());
    proposed_policy.allowed_petal_packages.push(digest("d5"));
    proposed_policy
        .allowed_destinations
        .push(PolicyDestination {
            chain: Token::new("evm-31337").unwrap(),
            destination: "exact".into(),
        });
    proposed_policy
        .allowed_destinations
        .push(PolicyDestination {
            chain: Token::new("ethereum").unwrap(),
            destination: "0xexpanded-authority".into(),
        });
    let proposed_bytes = serde_jcs::to_vec(&proposed_policy).unwrap();
    let authority_diff = canonical_policy_authority_diff(&baseline_policy, &proposed_policy);
    let update = PolicyUpdateRequest {
        operation_id: operation("e4"),
        wallet_id: wallet_id.clone(),
        baseline_version: baseline.version.clone(),
        baseline_digest: baseline.policy_digest.clone(),
        proposed_canonical_policy: Base64UrlBytes::from_bytes(&proposed_bytes),
        proposed_policy_digest: Digest32::from_bytes(sha2::Sha256::digest(&proposed_bytes).into()),
        authority_diff_digest: authority_diff.digest().unwrap(),
        assurance_level: Token::new("user_verified").unwrap(),
    };
    let prepared = match MachineBrokerService::dispatch(
        &broker,
        MachineBrokerRequest::PolicyValidateUpdate(update.clone()),
    )
    .await
    .unwrap()
    {
        MachineBrokerResponse::PolicyValidateUpdate(prepared) => prepared,
        response => panic!("unexpected response: {response:?}"),
    };
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    let retried = match MachineBrokerService::dispatch(
        &broker,
        MachineBrokerRequest::PolicyValidateUpdate(update.clone()),
    )
    .await
    .unwrap()
    {
        MachineBrokerResponse::PolicyValidateUpdate(prepared) => prepared,
        response => panic!("unexpected response: {response:?}"),
    };
    assert_eq!(
        retried, prepared,
        "exact retries must recover the durable prepare response"
    );

    let mut conflicting_update = update.clone();
    conflicting_update.proposed_policy_digest = digest("ef");
    assert_eq!(
        MachineBrokerService::dispatch(
            &broker,
            MachineBrokerRequest::PolicyValidateUpdate(conflicting_update),
        )
        .await
        .unwrap_err()
        .code,
        ProtocolErrorCode::OperationIdConflict
    );
    let premature = CustodyResult {
        surface: Some(bloom_signer_api::legacy_local_surface()),
        credential_authority_generation: Some(DecimalU64::new(0)),
        ceremony_kind: CeremonyKind::PolicyUpdate,
        custody_operation_id: update.operation_id.clone(),
        public_status: bloom_signer_api::CeremonyState::Succeeded,
        wallet_id: Some(wallet_id.clone()),
        public_key_refs: Vec::new(),
        credential_summaries: Vec::new(),
        initial_policy: None,
        receipt_digest: digest("e5"),
        encrypted_browser_result: None,
        signer_key_id: Token::new("signer-ceremony-key").unwrap(),
        signer_signature: Base64UrlBytes::from_bytes(&[0; 64]),
    };
    assert!(
        MachineBrokerService::dispatch(
            &broker,
            MachineBrokerRequest::PolicyCommitUpdate(PolicyCommitUpdateRequest {
                operation_id: update.operation_id.clone(),
                ceremony_receipt: custody_result_to_machine(&premature),
            }),
        )
        .await
        .is_err()
    );

    let token = url_token(&prepared.ceremony_url);
    let session_response = broker
        .ceremony()
        .router()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let session: serde_json::Value = serde_json::from_slice(
        &session_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(
        session["review_manifest"]["authority_diff"],
        serde_json::to_value(&authority_diff).unwrap()
    );
    let challenge: CeremonyChallenge =
        serde_json::from_value(session["challenges"][0]["binding"].clone()).unwrap();
    let contribution: CustodySignerContribution =
        serde_json::from_value(session["signer_contribution"].clone()).unwrap();
    let assertion = authenticator.assertion(&challenge.canonical_bytes().unwrap(), 2);
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::PolicyUpdate,
        custody_operation_id: update.operation_id.clone(),
        signer_nonce: contribution.signer_nonce.clone(),
        signer_contribution_digest: contribution.digest().unwrap(),
        wallet_id: Some(wallet_id.clone()),
        key_ref: None,
        credential_id: Some(assertion.credential_id.clone()),
        expected_input_class: Token::new("policy_update_credential_prf").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let plaintext = serde_jcs::to_vec(&serde_json::json!({
        "credential_prf": Base64UrlBytes::from_bytes(&authenticator.deterministic_prf()),
        "effect": {"kind": "policy_update"},
    }))
    .unwrap();
    let encrypted_input = seal_hpke(
        &contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &plaintext,
    )
    .unwrap();
    let completed = signer_ceremony
        .complete_policy_update(
            PolicyUpdateCeremonyCompleteRequest {
                custody: CustodyCompleteRequest {
                    ceremony_kind: CeremonyKind::PolicyUpdate,
                    custody_operation_id: update.operation_id.clone(),
                    ceremony_id: contribution.ceremony_id,
                    proof: WebAuthnCeremonyProof::Assertion { assertion },
                    encrypted_input: Some(encrypted_input),
                    public_binding_digest: update.terms_digest().unwrap(),
                },
            },
            now_ms + 1_000,
        )
        .unwrap();
    broker
        .ceremony()
        .expire_sessions(contribution.expires_at_ms.get() + 1)
        .unwrap();
    let policy_result = broker_custody_result(&broker, update.operation_id.clone()).await;
    assert_eq!(
        broker
            .ceremony()
            .public_status(&update.operation_id)
            .unwrap()
            .receipt_digest,
        Some(policy_result.receipt_digest),
        "policy-update status must identify the same signed receipt as custody.result"
    );
    let commit_request = PolicyCommitUpdateRequest {
        operation_id: update.operation_id,
        ceremony_receipt: custody_result_to_machine(&completed),
    };
    let expected_policy_ceremony_receipt_digest =
        commit_request.ceremony_receipt.receipt_digest.clone();
    let committed = match MachineBrokerService::dispatch(
        &broker,
        MachineBrokerRequest::PolicyCommitUpdate(commit_request.clone()),
    )
    .await
    .unwrap()
    {
        MachineBrokerResponse::PolicyCommitUpdate(receipt) => receipt,
        response => panic!("unexpected response: {response:?}"),
    };
    let replay = match MachineBrokerService::dispatch(
        &broker,
        MachineBrokerRequest::PolicyCommitUpdate(commit_request),
    )
    .await
    .unwrap()
    {
        MachineBrokerResponse::PolicyCommitUpdate(receipt) => receipt,
        response => panic!("unexpected response: {response:?}"),
    };
    assert_eq!(replay, committed);
    assert_eq!(committed.committed.version.get(), 2);
    assert_eq!(
        authority.policy_snapshot(&wallet_id).unwrap(),
        committed.committed
    );

    // Exercise the complete generic Petal sub-key path over the production
    // Broker and Signer services. No venue-specific derivation or signing
    // branch participates in this flow.
    let installer_key = SigningKey::from_bytes(&[5; 32]);
    let mut petal_provenance = ProvenanceRecord {
        package_display_name: None,
        subject: ProvenanceSubject::Petal {
            package_hash: petal_package.clone(),
            route: petal_route.into(),
        },
        publisher: Token::new("fixture-publisher").unwrap(),
        petal_lineage: Some(PetalLineageMembership {
            lineage_id: "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            release_sequence: DecimalU64::new(1),
            predecessor_package_hashes: vec![],
            controller_key_id: Token::new("controller-key").unwrap(),
            controller_signature: Base64UrlBytes::from_bytes(&[1]),
            active: true,
        }),
        operation_classes: vec![ProvenanceOperationClass {
            zero_spend: false,
            economic_effects_schema: None,
            operation_class: Token::new("exchange-order").unwrap(),
            fee_asset: None,
        }],
        installer_key_id: Token::new("installer-key").unwrap(),
        installer_signature: Base64UrlBytes::from_bytes(&[]),
    };
    sign_provenance(&mut petal_provenance, &installer_key);
    authority.install_provenance(&petal_provenance).unwrap();

    let parent_key = machine_registration_result.public_key_refs[0].clone();
    let derive_operation = operation("d2");
    // This real-service fixture now includes Safe review and multiple restarts.
    // Keep its authorization live while testing replay and revocation; the
    // expired-term case below must not mask those separate rejection checks.
    let scope_lifetime_ms = 10 * 60_000;
    let approval_lifetime_ms = 5 * 60_000;
    let scope = PetalKeyScope {
        wallet_id: wallet_id.clone(),
        parent_key_ref: parent_key.clone(),
        package_hash: petal_package.clone(),
        route: petal_route.into(),
        lineage_id: "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        key_slot: Token::new("fixture-instance").unwrap(),
        allowed_routes: vec![petal_route.into()],
        allowed_operation_classes: vec![Token::new("exchange-order").unwrap()],
        allowed_crypto_suites: vec![CryptoSuite::Secp256k1Sha256Recoverable],
        maximum_lifetime_ms: DecimalU64::new(scope_lifetime_ms),
        custody_operation_id: derive_operation.clone(),
    };
    let derive_prepared = match MachineBrokerService::dispatch(
        &broker,
        MachineBrokerRequest::KeyDerivePrepare(bloom_broker_api::CustodyPrepareRequest {
            surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
            ceremony_kind: bloom_broker_api::CeremonyKind::KeyDerive,
            custody_operation_id: derive_operation.clone(),
            wallet_id: Some(wallet_id.clone()),
            key_ref: Some(parent_key.clone()),
            exact_terms_digest: scope.request_digest().unwrap(),
            expected_input_class: Token::new("petal-key-scope-v1").unwrap(),
            browser_output_recipient_key: None,
            petal_key_scope: Some(scope.clone()),
            legacy_passkey_migration: None,
            wallet_seed_profile: None,
            derivation_requests: Vec::new(),
            account_terms: None,
        }),
    )
    .await
    .unwrap()
    {
        MachineBrokerResponse::KeyDerivePrepare(prepared) => prepared,
        response => panic!("unexpected response: {response:?}"),
    };
    let derive_token = url_token(&derive_prepared.ceremony_url);
    let derive_status = broker.ceremony().public_status(&derive_operation).unwrap();
    let derive_id = derive_status.ceremony_id.to_string();
    let derive_app = broker.ceremony().router();
    let derive_session_response = derive_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", &derive_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let derive_session: serde_json::Value = serde_json::from_slice(
        &derive_session_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    // The scope is still carried verbatim, but it is no longer the whole
    // manifest: a key derivation now also renders a title, a sentence naming
    // the consequence, and a `canonical_plan` the page shows as prose, so the
    // owner is not authorizing against a bare object.
    assert_eq!(
        derive_session["review_manifest"]["petal_key_scope"],
        serde_json::to_value(&scope).unwrap()
    );
    assert_eq!(
        derive_session["review_manifest"]["ceremony_kind"],
        "key_derive"
    );
    assert_eq!(
        derive_session["review_manifest"]["title"],
        "Create a temporary Petal key"
    );
    assert!(
        derive_session["review_manifest"]["canonical_plan"]
            .as_str()
            .is_some_and(|plan| plan.contains("Petal scope")),
        "the plan must name what the derived key is bound to"
    );
    let derive_challenge: CeremonyChallenge =
        serde_json::from_value(derive_session["challenges"][0]["binding"].clone()).unwrap();
    let derive_contribution: CustodySignerContribution =
        serde_json::from_value(derive_session["signer_contribution"].clone()).unwrap();
    let derive_assertion = authenticator.assertion(&derive_challenge.canonical_bytes().unwrap(), 3);
    let derive_aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: derive_contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::KeyDerive,
        custody_operation_id: derive_operation.clone(),
        signer_nonce: derive_contribution.signer_nonce.clone(),
        signer_contribution_digest: derive_contribution.digest().unwrap(),
        wallet_id: Some(wallet_id.clone()),
        key_ref: Some(key_to_signer(&parent_key)),
        credential_id: Some(derive_assertion.credential_id.clone()),
        expected_input_class: Token::new("petal-key-scope-v1").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let derive_plaintext = serde_jcs::to_vec(&serde_json::json!({
        "credential_prf": Base64UrlBytes::from_bytes(&authenticator.deterministic_prf()),
        "effect": {"kind": "key_derive"}
    }))
    .unwrap();
    let derive_encrypted = seal_hpke(
        &derive_contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &derive_aad,
        &derive_plaintext,
    )
    .unwrap();
    let scope_started_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let derive_complete_response = derive_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/session/{derive_id}/complete"))
                .header(header::HOST, "localhost:18734")
                .header(header::ORIGIN, "http://localhost:18734")
                .header("x-bloom-ceremony-token", &derive_token)
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "proof": {"kind": "assertion", "assertion": derive_assertion},
                        "encrypted_input": derive_encrypted,
                        "public_binding_digest": scope.request_digest().unwrap()
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(derive_complete_response.status(), StatusCode::OK);
    let derive_result: CustodyResult = serde_json::from_slice(
        &derive_complete_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert!(derive_result.encrypted_browser_result.is_none());
    assert_eq!(derive_result.public_key_refs.len(), 1);
    let child_key = derive_result.public_key_refs[0].clone();
    assert!(child_key.derivation.is_some());
    let projected_result = match MachineBrokerService::dispatch(
        &broker,
        MachineBrokerRequest::CustodyResult(OperationRequest {
            operation_id: derive_operation.clone(),
        }),
    )
    .await
    .unwrap()
    {
        MachineBrokerResponse::CustodyResult(result) => result,
        response => panic!("unexpected response: {response:?}"),
    };
    assert_eq!(projected_result, custody_result_to_machine(&derive_result));

    let approval_now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let approval_expires_at_ms = scope_started_ms + approval_lifetime_ms;
    let approval_terms = SealedApprovalTerms {
        subject: ApprovalSubject::Petal {
            package_hash: petal_package.clone(),
            route: petal_route.into(),
            agent_id: Some(scope.key_slot.as_str().into()),
        },
        wallet_id: wallet_id.clone(),
        key_ref: custody_result_to_machine(&derive_result).public_key_refs[0].clone(),
        allowed_crypto_suites: scope.allowed_crypto_suites.clone(),
        selector: ApprovalSelector::Petal {
            package_hash: petal_package.clone(),
            route: petal_route.into(),
            allowed_operation_classes: scope.allowed_operation_classes.clone(),
            route_grants: Vec::new(),
            required_claim_assurance: ClaimAssuranceLevel::MachineAsserted,
        },
        limits: ApprovalLimits {
            max_operations: DecimalU64::new(8),
            max_signatures: DecimalU64::new(8),
            operation_rate_limits: Vec::new(),
            signature_rate_limits: Vec::new(),
            value_limits: Vec::new(),
        },
        activation_mode: ActivationMode::BootBound,
        wallet_revocation_epoch: DecimalU64::new(authority.wallet_epoch(&wallet_id).unwrap()),
        policy_version: committed.committed.version.clone(),
        policy_digest: committed.committed.policy_digest.clone(),
        provenance_digest: petal_provenance.digest().unwrap(),
        request_nonce: RequestNonce::from_bytes([0xd3; 16]),
        issued_at_ms: DecimalU64::new(approval_now_ms),
        not_before_ms: DecimalU64::new(approval_now_ms),
        expires_at_ms: DecimalU64::new(approval_expires_at_ms),
        renewal_of: None,
        session_budget: None,
    };
    // A native EVM review reads the creation opt-in from the policy the terms
    // are bound to: terms naming another policy are refused before review.
    let creation = alloy::consensus::TxEip1559 {
        chain_id: 31337,
        to: alloy::primitives::TxKind::Create,
        input: vec![0x60, 0, 0x60, 0, 0xf3].into(),
        ..Default::default()
    };
    let creation =
        alloy::consensus::SignableTransaction::<alloy::primitives::Signature>::encoded_for_signing(
            &creation,
        );
    let stale_policy_error = MachineBrokerService::dispatch(
        &broker,
        MachineBrokerRequest::SealedApprovalPrepare(ApprovalPrepareRequest {
            evm_reported_token: None,
            surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
            evm_review_payloads: vec![Base64UrlBytes::from_bytes(&creation)],
            message_review_payloads: Vec::new(),
            safe_review_payloads: Vec::new(),
            operation_id: operation("d9"),
            terms: SealedApprovalTerms {
                subject: ApprovalSubject::Cli {
                    client_id: Token::new("machine").unwrap(),
                    command_class: Token::new("transaction.confirm").unwrap(),
                },
                allowed_crypto_suites: vec![CryptoSuite::Secp256k1Keccak256Recoverable],
                selector: ApprovalSelector::Exact {
                    ordered_payload_digests: vec![Digest32::from_bytes(
                        sha2::Sha256::digest(&creation).into(),
                    )],
                    ordered_hashes: vec![Digest32::from_bytes(
                        alloy::primitives::keccak256(&creation).0,
                    )],
                },
                policy_version: DecimalU64::new(1),
                request_nonce: RequestNonce::from_bytes([0xd9; 16]),
                ..approval_terms.clone()
            },
            canonical_plan_facts_digest: digest("d9"),
            petal_use_claim: None,
            system_use_claim: None,
        }),
    )
    .await
    .unwrap_err();
    assert!(
        stale_policy_error
            .message
            .contains("not bound to Broker's verified current policy"),
        "{stale_policy_error:?}"
    );
    // A package declaring the Safe class signs opaque preimages: Broker refuses
    // its exact approvals without an envelope and its reusable approvals.
    let safe_package = digest("d5");
    let safe_route = "/petals/safe/confirm";
    let mut safe_provenance = petal_provenance.clone();
    safe_provenance.subject = ProvenanceSubject::Petal {
        package_hash: safe_package.clone(),
        route: safe_route.into(),
    };
    safe_provenance.operation_classes = vec![ProvenanceOperationClass {
        zero_spend: false,
        economic_effects_schema: None,
        operation_class: Token::new(bloom_broker_api::SAFE_CONFIRM_OPERATION_CLASS).unwrap(),
        fee_asset: None,
    }];
    sign_provenance(&mut safe_provenance, &installer_key);
    authority.install_provenance(&safe_provenance).unwrap();
    let safe_terms = SealedApprovalTerms {
        key_ref: parent_key.clone(),
        provenance_digest: safe_provenance.digest().unwrap(),
        limits: ApprovalLimits {
            max_operations: DecimalU64::new(1),
            max_signatures: DecimalU64::new(1),
            operation_rate_limits: Vec::new(),
            signature_rate_limits: Vec::new(),
            value_limits: Vec::new(),
        },
        subject: ApprovalSubject::Petal {
            package_hash: safe_package.clone(),
            route: safe_route.into(),
            agent_id: None,
        },
        allowed_crypto_suites: vec![CryptoSuite::Secp256k1Keccak256Recoverable],
        selector: ApprovalSelector::Exact {
            ordered_payload_digests: vec![digest("d6")],
            ordered_hashes: vec![digest("d7")],
        },
        request_nonce: RequestNonce::from_bytes([0xd8; 16]),
        ..approval_terms.clone()
    };
    let safe_prepare = |terms: SealedApprovalTerms, envelope: Option<Vec<u8>>| {
        MachineBrokerService::dispatch(
            &broker,
            MachineBrokerRequest::SealedApprovalPrepare(ApprovalPrepareRequest {
                evm_reported_token: None,
                surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
                evm_review_payloads: Vec::new(),
                message_review_payloads: Vec::new(),
                safe_review_payloads: envelope
                    .map(|bytes| vec![Base64UrlBytes::from_bytes(&bytes)])
                    .unwrap_or_default(),
                operation_id: operation("da"),
                terms,
                canonical_plan_facts_digest: digest("d4"),
                petal_use_claim: None,
                system_use_claim: None,
            }),
        )
    };
    let blind = safe_prepare(safe_terms.clone(), None).await.unwrap_err();
    assert!(
        blind.message.contains("requires the review envelope"),
        "{blind:?}"
    );

    authority.install_provenance(&safe_provenance).unwrap();
    let envelope = serde_jcs::to_vec(&serde_json::json!({
        "schema": "bloom.safe.review.v1", "chain_id": "31337",
        "safe_address": "0x1000000000000000000000000000000000000000", "safe_version": "1.4.1",
        "singleton": "0x41675c099f32341bf84bfc5382af534df5c7461a",
        "singleton_code_hash": "0x1fe2df852ba3299d6534ef416eefa406e56ced995bca886ab7a553e6d0c5e1c4",
        "owner": "0x3000000000000000000000000000000000000000",
        "owners": ["0x3000000000000000000000000000000000000000"], "threshold": "1",
        "guard": "0x0000000000000000000000000000000000000000", "modules": [],
        "fallback_handler": "0x0000000000000000000000000000000000000000",
        "safe_tx": {"to": "0x4000000000000000000000000000000000000000", "value": "7", "data": "0x",
            "operation": 0, "safe_tx_gas": "0", "base_gas": "0", "gas_price": "0",
            "gas_token": "0x0000000000000000000000000000000000000000",
            "refund_receiver": "0x0000000000000000000000000000000000000000", "nonce": "4"}
    }))
    .unwrap();
    let wrong_subject = safe_prepare(
        SealedApprovalTerms {
            subject: approval_terms.subject.clone(),
            ..safe_terms.clone()
        },
        Some(envelope.clone()),
    )
    .await
    .unwrap_err();
    assert!(
        wrong_subject.message.contains("Safe Petal subject"),
        "{wrong_subject:?}"
    );
    // The envelope names another owner than the Signer-held key.
    let wrong_owner = safe_prepare(safe_terms.clone(), Some(envelope.clone()))
        .await
        .unwrap_err();
    assert!(
        wrong_owner.message.contains("owner differs"),
        "{wrong_owner:?}"
    );
    // A valid review goes through the real Broker/Signer boundary and its
    // decoded facts and disclosure survive into the signed review manifest.
    let public = match MachineBrokerService::dispatch(
        &broker,
        MachineBrokerRequest::KeyGetPublic(bloom_broker_api::KeyRequest {
            key_ref: parent_key.clone(),
        }),
    )
    .await
    .unwrap()
    {
        MachineBrokerResponse::KeyGetPublic(public) => public,
        other => panic!("unexpected public key response: {other:?}"),
    };
    let public = public.canonical_public_key.decode();
    use k256::elliptic_curve::sec1::ToEncodedPoint as _;
    use k256::pkcs8::DecodePublicKey as _;
    let public = k256::PublicKey::from_public_key_der(&public)
        .unwrap()
        .to_encoded_point(false);
    let owner = alloy::primitives::Address::from_raw_public_key(&public.as_bytes()[1..]);
    let mut valid: serde_json::Value = serde_json::from_slice(&envelope).unwrap();
    valid["owner"] = serde_json::json!(owner.to_string());
    valid["owners"] = serde_json::json!([owner.to_string()]);
    let token_contract = "0x1111111111111111111111111111111111111111";
    let mut calldata = vec![0xa9, 0x05, 0x9c, 0xbb];
    calldata.extend_from_slice(&[0; 12]);
    calldata.extend_from_slice(&[0x22; 20]);
    calldata.extend_from_slice(&alloy::primitives::U256::from(1_000_000).to_be_bytes::<32>());
    valid["safe_tx"]["to"] = serde_json::json!(token_contract);
    valid["safe_tx"]["value"] = serde_json::json!("0");
    valid["safe_tx"]["data"] = serde_json::json!(format!("0x{}", hex::encode(&calldata)));
    let word = |n: u64| alloy::primitives::U256::from(n).to_be_bytes::<32>();
    let address_word = |address: &str| {
        let mut result = [0u8; 32];
        result[12..].copy_from_slice(
            address
                .parse::<alloy::primitives::Address>()
                .unwrap()
                .as_slice(),
        );
        result
    };
    let mut domain =
        alloy::primitives::keccak256("EIP712Domain(uint256 chainId,address verifyingContract)")
            .to_vec();
    domain.extend_from_slice(&word(31337));
    domain.extend_from_slice(&address_word(valid["safe_address"].as_str().unwrap()));
    let mut transaction = alloy::primitives::keccak256("SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)").to_vec();
    transaction.extend_from_slice(&address_word(valid["safe_tx"]["to"].as_str().unwrap()));
    transaction.extend_from_slice(&word(0));
    transaction.extend_from_slice(alloy::primitives::keccak256(&calldata).as_slice());
    for _ in 0..6 {
        transaction.extend_from_slice(&word(0));
    }
    transaction.extend_from_slice(&word(4));
    let mut preimage = vec![0x19, 0x01];
    preimage.extend_from_slice(alloy::primitives::keccak256(domain).as_slice());
    preimage.extend_from_slice(alloy::primitives::keccak256(transaction).as_slice());
    let catalog_terms = SealedApprovalTerms {
        selector: ApprovalSelector::Exact {
            ordered_payload_digests: vec![Digest32::from_bytes(
                sha2::Sha256::digest(&preimage).into(),
            )],
            ordered_hashes: vec![Digest32::from_bytes(
                alloy::primitives::keccak256(&preimage).0,
            )],
        },
        ..safe_terms
    };
    let response = safe_prepare(
        catalog_terms.clone(),
        Some(serde_jcs::to_vec(&valid).unwrap()),
    )
    .await
    .unwrap();
    let response = match response {
        MachineBrokerResponse::SealedApprovalPrepare(response) => response,
        other => panic!("unexpected approval response: {other:?}"),
    };
    let session = broker
        .ceremony()
        .router()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", url_token(&response.ceremony_url))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let projection: serde_json::Value =
        serde_json::from_slice(&session.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let manifest = &projection["review_manifest"];
    let plan: serde_json::Value =
        serde_json::from_str(manifest["canonical_plan"].as_str().unwrap()).unwrap();
    assert_eq!(plan["safe_review"]["owner"], owner.to_string());
    assert_eq!(manifest["safe_review"], plan["safe_review"]);
    // Broker's catalog describes Safes on the chains Safe deploys to, not
    // this test chain, so the transaction is shown as bytes Bloom cannot
    // read, with the reason.
    let action = plan["safe_review"]["action"].to_string();
    assert!(
        action.contains("Bloom cannot read") && action.contains("no description"),
        "{action}"
    );
    assert!(
        plan["security_disclosures"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| {
                value
                    .as_str()
                    .unwrap()
                    .contains("rebuilt the Safe transaction")
            })
    );
    broker
        .ceremony()
        .cancel(&operation("da"), approval_now_ms)
        .unwrap();
    // Cancellation intentionally backs this wallet off for two seconds.
    // Fast hosts must observe that guard before preparing its next ceremony.
    tokio::time::sleep(std::time::Duration::from_millis(2_100)).await;
    let approval_operation = operation("d3");
    let approval_prepared = match MachineBrokerService::dispatch(
        &broker,
        MachineBrokerRequest::SealedApprovalPrepare(ApprovalPrepareRequest {
            evm_reported_token: None,
            surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
            evm_review_payloads: Vec::new(),
            message_review_payloads: Vec::new(),
            safe_review_payloads: Vec::new(),
            operation_id: approval_operation.clone(),
            terms: approval_terms.clone(),
            canonical_plan_facts_digest: digest("d4"),
            petal_use_claim: None,
            system_use_claim: None,
        }),
    )
    .await
    .unwrap()
    {
        MachineBrokerResponse::SealedApprovalPrepare(prepared) => prepared,
        response => panic!("unexpected response: {response:?}"),
    };
    let approval_token = url_token(&approval_prepared.ceremony_url);
    let approval_status = broker
        .ceremony()
        .public_status(&approval_operation)
        .unwrap();
    let approval_id = approval_status.ceremony_id.to_string();
    let approval_app = broker.ceremony().router();
    let approval_session_response = approval_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", &approval_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let approval_session: serde_json::Value = serde_json::from_slice(
        &approval_session_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let approval_challenge: CeremonyChallenge =
        serde_json::from_value(approval_session["challenges"][0]["binding"].clone()).unwrap();
    let approval_contribution: SignerCeremonyContribution =
        serde_json::from_value(approval_session["signer_contribution"].clone()).unwrap();
    let approval_assertion =
        authenticator.assertion(&approval_challenge.canonical_bytes().unwrap(), 4);
    let approval_aad = LocalPrfHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: approval_contribution.ceremony_id.clone(),
        signer_nonce: approval_contribution.signer_nonce.clone(),
        approval_id: approval_terms.approval_id().unwrap(),
        approval_digest: approval_terms.approval_digest().unwrap(),
        review_manifest_digest: approval_prepared.review_manifest_digest.clone(),
        key_ref: child_key.clone(),
        allowed_crypto_suites: approval_terms
            .allowed_crypto_suites
            .iter()
            .cloned()
            .map(crypto_suite_to_signer)
            .collect(),
        credential_id: approval_assertion.credential_id.clone(),
        activation_mode: activation_mode_to_signer(approval_terms.activation_mode.clone()),
        wallet_revocation_epoch: approval_terms.wallet_revocation_epoch.clone(),
    }
    .canonical_bytes()
    .unwrap();
    let approval_encrypted = seal_hpke(
        approval_contribution
            .ephemeral_encryption_public_key
            .as_ref()
            .unwrap(),
        b"bloom-local-prf/v1",
        &approval_aad,
        &authenticator.deterministic_prf(),
    )
    .unwrap();
    let approval_complete_response = approval_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/session/{approval_id}/complete"))
                .header(header::HOST, "localhost:18734")
                .header(header::ORIGIN, "http://localhost:18734")
                .header("x-bloom-ceremony-token", &approval_token)
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "proof": {"kind": "assertion", "assertion": approval_assertion},
                        "encrypted_input": approval_encrypted,
                        "public_binding_digest": approval_terms.approval_digest().unwrap()
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approval_complete_response.status(), StatusCode::OK);
    let approval_receipt: SignerActivationReceipt = serde_json::from_slice(
        &approval_complete_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(
        approval_receipt.approval_id,
        approval_terms.approval_id().unwrap()
    );

    // An exact one-shot selector may use the same scoped child under its
    // pinned Petal subject. Exact requests intentionally carry no reusable
    // PetalUseClaim or assurance evidence.
    let exact_payload = b"fixture-exact-petal-action";
    let exact_payload_digest = Digest32::from_bytes(sha2::Sha256::digest(exact_payload).into());
    let mut exact_terms = approval_terms.clone();
    exact_terms.expires_at_ms = DecimalU64::new(scope_started_ms + scope_lifetime_ms);
    exact_terms.selector = ApprovalSelector::Exact {
        ordered_payload_digests: vec![exact_payload_digest.clone()],
        ordered_hashes: vec![exact_payload_digest],
    };
    exact_terms.limits.max_operations = DecimalU64::new(1);
    exact_terms.limits.max_signatures = DecimalU64::new(1);
    exact_terms.request_nonce = RequestNonce::from_bytes([0xe0; 16]);
    let exact_approval_operation = operation("e0");
    let exact_prepared = match MachineBrokerService::dispatch(
        &broker,
        MachineBrokerRequest::SealedApprovalPrepare(ApprovalPrepareRequest {
            evm_reported_token: None,
            surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
            message_review_payloads: Vec::new(),
            safe_review_payloads: Vec::new(),
            operation_id: exact_approval_operation.clone(),
            terms: exact_terms.clone(),
            canonical_plan_facts_digest: digest("e7"),
            petal_use_claim: None,
            system_use_claim: None,
            evm_review_payloads: Vec::new(),
        }),
    )
    .await
    .unwrap()
    {
        MachineBrokerResponse::SealedApprovalPrepare(prepared) => prepared,
        response => panic!("unexpected response: {response:?}"),
    };
    let exact_token = url_token(&exact_prepared.ceremony_url);
    let exact_status = broker
        .ceremony()
        .public_status(&exact_approval_operation)
        .unwrap();
    let exact_ceremony_id = exact_status.ceremony_id.to_string();
    let exact_app = broker.ceremony().router();
    let exact_session_response = exact_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", &exact_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let exact_session: serde_json::Value = serde_json::from_slice(
        &exact_session_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let exact_challenge: CeremonyChallenge =
        serde_json::from_value(exact_session["challenges"][0]["binding"].clone()).unwrap();
    let exact_contribution: SignerCeremonyContribution =
        serde_json::from_value(exact_session["signer_contribution"].clone()).unwrap();
    let exact_assertion = authenticator.assertion(&exact_challenge.canonical_bytes().unwrap(), 5);
    let exact_aad = LocalPrfHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: exact_contribution.ceremony_id.clone(),
        signer_nonce: exact_contribution.signer_nonce.clone(),
        approval_id: exact_terms.approval_id().unwrap(),
        approval_digest: exact_terms.approval_digest().unwrap(),
        review_manifest_digest: exact_prepared.review_manifest_digest.clone(),
        key_ref: child_key.clone(),
        allowed_crypto_suites: exact_terms
            .allowed_crypto_suites
            .iter()
            .cloned()
            .map(crypto_suite_to_signer)
            .collect(),
        credential_id: exact_assertion.credential_id.clone(),
        activation_mode: activation_mode_to_signer(exact_terms.activation_mode.clone()),
        wallet_revocation_epoch: exact_terms.wallet_revocation_epoch.clone(),
    }
    .canonical_bytes()
    .unwrap();
    let exact_encrypted = seal_hpke(
        exact_contribution
            .ephemeral_encryption_public_key
            .as_ref()
            .unwrap(),
        b"bloom-local-prf/v1",
        &exact_aad,
        &authenticator.deterministic_prf(),
    )
    .unwrap();
    let exact_complete_response = exact_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/session/{exact_ceremony_id}/complete"))
                .header(header::HOST, "localhost:18734")
                .header(header::ORIGIN, "http://localhost:18734")
                .header("x-bloom-ceremony-token", &exact_token)
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "proof": {"kind": "assertion", "assertion": exact_assertion},
                        "encrypted_input": exact_encrypted,
                        "public_binding_digest": exact_terms.approval_digest().unwrap()
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let exact_complete_status = exact_complete_response.status();
    let exact_complete_body = exact_complete_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(
        exact_complete_status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&exact_complete_body)
    );
    let exact_receipt: SignerActivationReceipt =
        serde_json::from_slice(&exact_complete_body).unwrap();
    assert_eq!(
        exact_receipt.approval_id,
        exact_terms.approval_id().unwrap()
    );

    let exact_sign = exact_petal_sign_request(
        &exact_terms,
        operation("e8"),
        petal_package.clone(),
        petal_route,
        exact_payload,
    );
    assert!(exact_sign.petal_use_claim.is_none());
    assert!(exact_sign.claim_assurance_evidence.is_none());
    let exact_result = MachineBrokerService::dispatch(
        &broker,
        MachineBrokerRequest::SigningSign(exact_sign.clone()),
    )
    .await
    .unwrap();
    assert!(matches!(
        exact_result,
        MachineBrokerResponse::SigningSign(_)
    ));
    assert!(
        MachineBrokerService::dispatch(
            &broker,
            MachineBrokerRequest::SigningSign(exact_sign.clone()),
        )
        .await
        .is_err()
    );
    let changed_exact = exact_petal_sign_request(
        &exact_terms,
        exact_sign.operation_id.clone(),
        petal_package.clone(),
        petal_route,
        b"changed-exact-payload",
    );
    assert!(
        MachineBrokerService::dispatch(&broker, MachineBrokerRequest::SigningSign(changed_exact),)
            .await
            .is_err()
    );

    for (index, mut denied_terms) in [
        {
            let mut terms = approval_terms.clone();
            terms.subject = ApprovalSubject::Petal {
                package_hash: digest("c1"),
                route: petal_route.into(),
                agent_id: Some(scope.key_slot.as_str().into()),
            };
            if let ApprovalSelector::Petal { package_hash, .. } = &mut terms.selector {
                *package_hash = digest("c1");
            }
            terms
        },
        {
            let mut terms = approval_terms.clone();
            let route = "/petals/other/sign";
            terms.subject = ApprovalSubject::Petal {
                package_hash: petal_package.clone(),
                route: route.into(),
                agent_id: Some(scope.key_slot.as_str().into()),
            };
            if let ApprovalSelector::Petal {
                route: selector_route,
                ..
            } = &mut terms.selector
            {
                *selector_route = route.into();
            }
            terms
        },
        {
            let mut terms = approval_terms.clone();
            terms.wallet_id = Token::new("another-wallet").unwrap();
            terms
        },
        {
            let mut terms = approval_terms.clone();
            terms.subject = ApprovalSubject::System {
                component_id: Token::new("machine").unwrap(),
                operation_class: Token::new("sign").unwrap(),
            };
            terms.selector = ApprovalSelector::Exact {
                ordered_payload_digests: vec![digest("c2")],
                ordered_hashes: vec![digest("c3")],
            };
            terms.limits.max_operations = DecimalU64::new(1);
            terms.limits.max_signatures = DecimalU64::new(1);
            terms
        },
        {
            let mut terms = approval_terms.clone();
            terms.subject = ApprovalSubject::Cli {
                client_id: Token::new("bloom-cli").unwrap(),
                command_class: Token::new("wallet-sign").unwrap(),
            };
            terms.selector = ApprovalSelector::Exact {
                ordered_payload_digests: vec![digest("c4")],
                ordered_hashes: vec![digest("c5")],
            };
            terms.limits.max_operations = DecimalU64::new(1);
            terms.limits.max_signatures = DecimalU64::new(1);
            terms
        },
    ]
    .into_iter()
    .enumerate()
    {
        denied_terms.request_nonce = RequestNonce::from_bytes([0xc0 + index as u8; 16]);
        assert!(
            MachineBrokerService::dispatch(
                &broker,
                MachineBrokerRequest::SealedApprovalPrepare(ApprovalPrepareRequest {
                    evm_reported_token: None,
                    surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
                    evm_review_payloads: Vec::new(),
                    message_review_payloads: Vec::new(),
                    safe_review_payloads: Vec::new(),
                    operation_id: operation(&format!("{:02x}", 0xc0 + index)),
                    terms: denied_terms,
                    canonical_plan_facts_digest: digest("c9"),
                    petal_use_claim: None,
                    system_use_claim: None,
                }),
            )
            .await
            .is_err()
        );
    }

    // Opaque recurring grants without declared-effects persona terms no longer
    // sign. The exact owner-reviewed action above still exercises the signed
    // validation receipt, replay fencing, restart and key-stop boundaries.
    let opaque = petal_sign_request(
        &approval_terms,
        operation("d5"),
        petal_package.clone(),
        petal_route,
        b"fixture-petal-action-1",
    );
    assert_eq!(
        MachineBrokerService::dispatch(&broker, MachineBrokerRequest::SigningSign(opaque))
            .await
            .unwrap_err()
            .code,
        ProtocolErrorCode::EffectsUnsupported
    );
    let first_sign = exact_sign.clone();
    let first_result = match &exact_result {
        MachineBrokerResponse::SigningSign(result) => result.clone(),
        other => panic!("unexpected exact result: {other:?}"),
    };
    assert_eq!(first_result.signatures.len(), 1);
    assert_eq!(first_result.signatures[0].bytes.decode().len(), 65);
    let validation_receipt = journal
        .validation_receipt(&first_sign.operation_id)
        .unwrap()
        .expect("production sign flow must retain its signed validation receipt");
    assert_eq!(validation_receipt.approval_id, first_sign.approval_id);
    assert_eq!(
        validation_receipt.operation_digest,
        first_result.operation_digest
    );
    assert!(!validation_receipt.reservation_ids.is_empty());
    assert_eq!(validation_receipt.broker_key_id.as_str(), "broker-app-1");
    let validation_signature: [u8; 64] = validation_receipt
        .broker_signature
        .decode()
        .try_into()
        .unwrap();
    SigningKey::from_bytes(&[7; 32])
        .verifying_key()
        .verify(
            &validation_receipt.signature_message().unwrap(),
            &ed25519_dalek::Signature::from_bytes(&validation_signature),
        )
        .unwrap();

    // A consumed operation cannot issue another signature; a changed replay,
    // cross-Petal provenance, and first-party provenance fail closed too.
    assert!(
        MachineBrokerService::dispatch(
            &broker,
            MachineBrokerRequest::SigningSign(first_sign.clone()),
        )
        .await
        .is_err()
    );
    let mut changed_replay = petal_sign_request(
        &approval_terms,
        first_sign.operation_id.clone(),
        petal_package.clone(),
        petal_route,
        b"changed-replay",
    );
    let replay_error = MachineBrokerService::dispatch(
        &broker,
        MachineBrokerRequest::SigningSign(changed_replay.clone()),
    )
    .await
    .unwrap_err();
    assert_eq!(
        replay_error.code,
        ProtocolErrorCode::OperationIdConflict,
        "{replay_error:?}"
    );
    changed_replay.operation_id = operation("d6");
    changed_replay.operation_digest = petal_sign_request(
        &approval_terms,
        operation("d6"),
        digest("d7"),
        petal_route,
        b"changed-replay",
    )
    .operation_digest;
    changed_replay.provenance = ProvenanceSubject::Petal {
        package_hash: digest("d7"),
        route: petal_route.into(),
    };
    if let Some(claim) = &mut changed_replay.petal_use_claim {
        claim.package_hash = digest("d7");
    }
    assert!(
        MachineBrokerService::dispatch(&broker, MachineBrokerRequest::SigningSign(changed_replay),)
            .await
            .is_err()
    );
    let cross_route = petal_sign_request(
        &approval_terms,
        operation("d7"),
        petal_package.clone(),
        "/petals/other/sign",
        b"cross-route",
    );
    assert!(
        MachineBrokerService::dispatch(&broker, MachineBrokerRequest::SigningSign(cross_route),)
            .await
            .is_err()
    );
    for provenance in [
        ProvenanceSubject::System {
            component_id: Token::new("machine").unwrap(),
            operation_class: Token::new("sign").unwrap(),
        },
        ProvenanceSubject::Cli {
            client_id: Token::new("bloom-cli").unwrap(),
            command_class: Token::new("wallet-sign").unwrap(),
        },
    ] {
        let mut denied = petal_sign_request(
            &approval_terms,
            operation("d8"),
            petal_package.clone(),
            petal_route,
            b"first-party-reuse",
        );
        denied.provenance = provenance;
        assert!(
            MachineBrokerService::dispatch(&broker, MachineBrokerRequest::SigningSign(denied))
                .await
                .is_err()
        );
    }

    // Reopen Signer from its durable database and use a fresh authenticated
    // transport and Broker service. The restored process retains the public
    // child and immutable scope, but correctly starts with private signing
    // inactive until an unlock ceremony; Machine owns neither state.
    let restarted_signer_engine = Arc::new(
        SignerEngine::open(
            &signer_database,
            Token::new("broker-app-1").unwrap(),
            SigningKey::from_bytes(&[7; 32]).verifying_key(),
            SigningKey::from_bytes(&[6; 32]).verifying_key(),
            Token::new("signer-revocation-key").unwrap(),
            SigningKey::from_bytes(&[4; 32]),
            signer_audit_keys(),
            Arc::new(BackendRegistry::from_compiled(Vec::new()).unwrap()),
        )
        .unwrap(),
    );
    let restarted_signer_ceremony = Arc::new(
        SignerCeremonyService::new(
            restarted_signer_engine.clone(),
            Token::new("signer-ceremony-key").unwrap(),
            SigningKey::from_bytes(&[9; 32]),
        )
        .unwrap(),
    );
    let restarted_signer_rpc = Arc::new(SignerRpcService::new(
        restarted_signer_engine.clone(),
        restarted_signer_ceremony,
        Arc::new(
            SignerClock::new(
                restarted_signer_engine.clone(),
                test_time_source(),
                signer_identity.boot_epoch.clone(),
            )
            .unwrap(),
        ),
        signer_identity.boot_epoch.clone(),
        digest("e2"),
        "test-restarted",
    ));
    let restarted_signer_socket = directory.path().join("signer-restarted.sock");
    let restarted_signer_listener =
        tokio::net::UnixListener::bind(&restarted_signer_socket).unwrap();
    let restarted_broker_acl = peer_acl(&broker_identity, effective_uid);
    let restarted_signer_server = tokio::spawn({
        let signer_identity = signer_identity.clone();
        let signer_rpc = restarted_signer_rpc;
        let signer_journals = TestSignerJournalExchange(restarted_signer_engine.clone());
        async move {
            let quota = EndpointQuota::new(16, 1_000, 60_000, 1_000, 60_000).unwrap();
            loop {
                let (mut stream, _) = restarted_signer_listener.accept().await.unwrap();
                bloom_triad_local_transport::dispatch_connection_with_journal_heads::<
                    BrokerSignerRequest,
                    BrokerSignerResponse,
                    bloom_signer_api::ProtocolError,
                    _,
                    _,
                >(
                    &mut stream,
                    &signer_identity,
                    &restarted_broker_acl,
                    bloom_signer_api::SIGNER_API_CURRENT,
                    bloom_signer_api::SIGNER_API_RANGE,
                    &quota,
                    &signer_journals,
                    |request| BrokerSignerService::dispatch(signer_rpc.as_ref(), request),
                )
                .await
                .unwrap();
            }
        }
    });
    let restarted_journal = Arc::new(
        BrokerJournal::open(&broker_journal_path, Arc::new(ServiceTestAuditSigner)).unwrap(),
    );
    let restarted_signer_client = BrokerSignerClient::connect_unix(
        &restarted_signer_socket,
        broker_identity.clone(),
        signer_acl.clone(),
        restarted_journal.clone(),
        Arc::new(AcceptingCheckpointSink),
    )
    .unwrap();
    let policy_key_bytes: [u8; 32] = committed
        .committed
        .policy_verifying_key
        .decode()
        .try_into()
        .unwrap();
    let mut restarted_policy_keys = BTreeMap::new();
    restarted_policy_keys.insert(
        wallet_id.as_str().to_owned(),
        (
            committed.committed.policy_signing_key_id.clone(),
            VerifyingKey::from_bytes(&policy_key_bytes).unwrap(),
        ),
    );
    let restarted_authority = Arc::new(
        BrokerAuthority::open(
            &broker_authority_path,
            restarted_journal.clone(),
            restarted_policy_keys,
            Token::new("installer-key").unwrap(),
            SigningKey::from_bytes(&[5; 32]).verifying_key(),
            Token::new("signer-ceremony-key").unwrap(),
            SigningKey::from_bytes(&[9; 32]).verifying_key(),
            Token::new("signer-revocation-key").unwrap(),
            SigningKey::from_bytes(&[4; 32]).verifying_key(),
            AssuranceRegistry::compiled(Vec::new()).unwrap(),
        )
        .unwrap(),
    );
    let replay_authority = restarted_authority.clone();
    let restarted_scoped_broker = BrokerRpcService::new(
        restarted_authority,
        restarted_journal.clone(),
        Arc::new(
            BrokerClock::new(
                restarted_journal.clone(),
                test_time_source(),
                broker_identity.boot_epoch.clone(),
            )
            .unwrap(),
        ),
        CeremonyBroker::open_with_manifest_signer(
            directory.path().join("scoped-restart-ceremony.sqlite"),
            Arc::new(restarted_signer_client.clone()),
            Token::new("broker-app-1").unwrap(),
            SigningKey::from_bytes(&[7; 32]),
            restarted_journal.clone(),
        )
        .unwrap(),
        restarted_signer_client,
        Token::new("broker-app-1").unwrap(),
        SigningKey::from_bytes(&[7; 32]),
        broker_identity.boot_epoch.clone(),
        digest("e3"),
        "test",
    )
    .unwrap();
    let restored_backup = restarted_signer_engine
        .export_backup(&wallet_id, None, Vec::new())
        .unwrap();
    assert!(restored_backup.petal_key_scopes.iter().any(|stored| {
        stored.key_ref == child_key && stored.scope == petal_scope_to_signer(&scope)
    }));
    let restarted_sign = petal_sign_request(
        &approval_terms,
        operation("d9"),
        petal_package.clone(),
        petal_route,
        b"fixture-petal-action-after-restart",
    );
    assert!(
        MachineBrokerService::dispatch(
            &restarted_scoped_broker,
            MachineBrokerRequest::SigningSign(restarted_sign),
        )
        .await
        .is_err()
    );
    // Stopping a session revokes every approval bound to its key, resolved
    // from Broker's own journal rather than a caller's list. A key with no
    // approvals stops successfully with an empty set: stopping an idle
    // session must not be an error. The single revoke afterwards is the
    // idempotent path over an already revoked approval, through Broker and
    // Signer alike.
    let mut unknown_key = approval_terms.key_ref.clone();
    unknown_key.locator = "petal-child-unbound".into();
    let unbound = MachineBrokerService::dispatch(
        &restarted_scoped_broker,
        MachineBrokerRequest::SealedApprovalRevokeForKey(bloom_broker_api::RevokeForKeyRequest {
            operation_id: operation("dd"),
            wallet_id: wallet_id.clone(),
            key_ref: unknown_key,
            reason: "fixture session stop".into(),
        }),
    )
    .await
    .unwrap();
    assert!(
        matches!(unbound, MachineBrokerResponse::SealedApprovalRevokeForKey(list) if list.is_empty())
    );
    let revoked_for_key = MachineBrokerService::dispatch(
        &restarted_scoped_broker,
        MachineBrokerRequest::SealedApprovalRevokeForKey(bloom_broker_api::RevokeForKeyRequest {
            operation_id: operation("e0"),
            wallet_id: wallet_id.clone(),
            key_ref: approval_terms.key_ref.clone(),
            reason: "fixture session stop".into(),
        }),
    )
    .await
    .unwrap();
    let MachineBrokerResponse::SealedApprovalRevokeForKey(statuses) = revoked_for_key else {
        panic!("revoke_for_key answers with the affected approvals");
    };
    assert!(statuses.iter().any(|status| {
        status.approval_id == approval_terms.approval_id().unwrap()
            && status.state == bloom_broker_api::ApprovalLifecycleState::Revoked
    }));
    let repeated = MachineBrokerService::dispatch(
        &restarted_scoped_broker,
        MachineBrokerRequest::SealedApprovalRevokeForKey(bloom_broker_api::RevokeForKeyRequest {
            operation_id: operation("e0"),
            wallet_id: wallet_id.clone(),
            key_ref: approval_terms.key_ref.clone(),
            reason: "fixture session stop".into(),
        }),
    )
    .await
    .unwrap();
    assert!(matches!(
        repeated,
        MachineBrokerResponse::SealedApprovalRevokeForKey(again) if again == statuses
    ));
    // The outer operation id owns the whole stop. An approval that reaches
    // the journal after the first execution enumerated its target set —
    // the race the durable stop marker closes at the service edge — must
    // not be swept by the replay: it acts only on the stored targets.
    let mut raced_terms = approval_terms.clone();
    raced_terms.request_nonce = RequestNonce::from_bytes([0xed; 16]);
    let raced_approval_id = raced_terms.approval_id().unwrap();
    let raced_terms_jcs = serde_jcs::to_string(&raced_terms).unwrap();
    restarted_journal
        .create_approval_record(
            &raced_approval_id,
            &NewApprovalRecord {
                terms_jcs: &raced_terms_jcs,
                review_manifest_digest: &digest("ee"),
                approved_claim_digest: None,
                provenance_jcs: None,
                renewal_of: None,
            },
        )
        .unwrap();
    assert!(
        replay_authority
            .approvals_for_key(&wallet_id, &approval_terms.key_ref)
            .unwrap()
            .iter()
            .any(|(id, _)| *id == raced_approval_id),
        "fixture: the raced approval is journalled on the stopped key"
    );
    let replayed = MachineBrokerService::dispatch(
        &restarted_scoped_broker,
        MachineBrokerRequest::SealedApprovalRevokeForKey(bloom_broker_api::RevokeForKeyRequest {
            operation_id: operation("e0"),
            wallet_id: wallet_id.clone(),
            key_ref: approval_terms.key_ref.clone(),
            reason: "fixture session stop".into(),
        }),
    )
    .await
    .unwrap();
    assert!(
        matches!(&replayed, MachineBrokerResponse::SealedApprovalRevokeForKey(again) if again == &statuses),
        "a replay returns the stored target statuses"
    );
    assert_eq!(
        restarted_journal
            .approval_state(&raced_approval_id)
            .unwrap(),
        Some(bloom_broker_api::ApprovalLifecycleState::AwaitingCeremony),
        "a replay must not revoke an approval created after the first call"
    );
    // Reuse of the outer id for a different stop is refused outright.
    let mismatched = MachineBrokerService::dispatch(
        &restarted_scoped_broker,
        MachineBrokerRequest::SealedApprovalRevokeForKey(bloom_broker_api::RevokeForKeyRequest {
            operation_id: operation("e0"),
            wallet_id: wallet_id.clone(),
            key_ref: approval_terms.key_ref.clone(),
            reason: "a different reason".into(),
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(
        mismatched.code.as_str(),
        "OPERATION_ID_CONFLICT",
        "reusing the outer id with different parameters must be refused"
    );
    // A stop is irreversible once its marker is durable, so it is not a
    // cancellable operation: cancel is refused and the status keeps
    // reporting the real state.
    let stop_status = |id: &str| {
        MachineBrokerService::dispatch(
            &restarted_scoped_broker,
            MachineBrokerRequest::OperationStatus(bloom_broker_api::OperationRequest {
                operation_id: operation(id),
            }),
        )
    };
    let stop_cancel = |id: &str| {
        MachineBrokerService::dispatch(
            &restarted_scoped_broker,
            MachineBrokerRequest::OperationCancel(bloom_broker_api::OperationRequest {
                operation_id: operation(id),
            }),
        )
    };
    assert!(matches!(
        stop_status("e0").await.unwrap(),
        MachineBrokerResponse::OperationStatus(status)
            if status.state == bloom_broker_api::OperationState::Succeeded
    ));
    // An execution that crashed, or hit a transient Signer error, after
    // binding the outer id leaves the stop RECEIVED with its target set
    // stored. That is the state a retry finds; reproduce it directly.
    let crashed_stop = operation("e4");
    let crashed_targets: Vec<(Digest32, OperationId)> = replay_authority
        .stop_key(
            &wallet_id,
            &approval_terms.key_ref,
            crashed_stop.as_str(),
            1_000,
        )
        .unwrap()
        .into_iter()
        .enumerate()
        .map(|(index, (approval_id, _state))| {
            (
                approval_id,
                OperationId::from_bytes([0xe4 + index as u8; 32]),
            )
        })
        .collect();
    assert!(
        crashed_targets
            .iter()
            .any(|(id, _)| *id == raced_approval_id),
        "fixture: the raced approval is in the crashed stop's target set"
    );
    // The same parameter binding the service computes: JCS sorts keys, so
    // the field order here does not matter.
    let crashed_parameters = Digest32::from_bytes(
        sha2::Sha256::digest(
            serde_jcs::to_vec(&serde_json::json!({
                "wallet_id": wallet_id,
                "key_ref": approval_terms.key_ref,
                "reason": "fixture session stop",
            }))
            .unwrap(),
        )
        .into(),
    );
    restarted_journal
        .begin_key_revocation(&crashed_stop, &crashed_parameters, &crashed_targets)
        .unwrap();
    assert!(matches!(
        stop_status("e4").await.unwrap(),
        MachineBrokerResponse::OperationStatus(status)
            if status.state == bloom_broker_api::OperationState::Received
    ));
    let cancel_received = stop_cancel("e4").await.unwrap_err();
    assert_eq!(
        cancel_received.code.as_str(),
        "OPERATION_ID_CONFLICT",
        "a by-key stop awaiting completion cannot be cancelled"
    );
    assert!(matches!(
        stop_status("e4").await.unwrap(),
        MachineBrokerResponse::OperationStatus(status)
            if status.state == bloom_broker_api::OperationState::Received
    ));
    // The retry takes the stored branch, revokes every stored target, and
    // must complete the durable operation even though it is not the first
    // execution.
    let retried = MachineBrokerService::dispatch(
        &restarted_scoped_broker,
        MachineBrokerRequest::SealedApprovalRevokeForKey(bloom_broker_api::RevokeForKeyRequest {
            operation_id: crashed_stop.clone(),
            wallet_id: wallet_id.clone(),
            key_ref: approval_terms.key_ref.clone(),
            reason: "fixture session stop".into(),
        }),
    )
    .await
    .unwrap();
    assert!(matches!(
        &retried,
        MachineBrokerResponse::SealedApprovalRevokeForKey(list)
            if list.iter().any(|status| status.approval_id == raced_approval_id)
    ));
    assert_ne!(
        restarted_journal
            .approval_state(&raced_approval_id)
            .unwrap(),
        Some(bloom_broker_api::ApprovalLifecycleState::AwaitingCeremony),
        "the retry revokes the stored targets"
    );
    assert!(matches!(
        stop_status("e4").await.unwrap(),
        MachineBrokerResponse::OperationStatus(status)
            if status.state == bloom_broker_api::OperationState::Succeeded
    ));
    let cancel_succeeded = stop_cancel("e4").await.unwrap();
    assert!(matches!(
        cancel_succeeded,
        MachineBrokerResponse::OperationCancel(status)
            if status.state == bloom_broker_api::OperationState::Succeeded
    ));
    // Stopping a session ends its automation, not the owner's reach. On the
    // stopped key, through the real Signer: a reusable Petal approval is
    // refused at preparation; a fresh owner-reviewed Exact approval
    // prepares, completes its ceremony and signs the recovery sweep; an
    // Exact ceremony opened before a stop is fenced by it and cannot
    // activate afterwards; and recovery stays open after that second stop.
    let current_epoch = DecimalU64::new(replay_authority.wallet_epoch(&wallet_id).unwrap());
    let mut reusable_again = approval_terms.clone();
    reusable_again.request_nonce = RequestNonce::from_bytes([0xe5; 16]);
    reusable_again.wallet_revocation_epoch = current_epoch.clone();
    // A short window issued now, inside the still-live scope, so the only
    // thing that can refuse it is the stop.
    let reusable_now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    reusable_again.issued_at_ms = DecimalU64::new(reusable_now_ms);
    reusable_again.not_before_ms = DecimalU64::new(reusable_now_ms);
    reusable_again.expires_at_ms = DecimalU64::new(reusable_now_ms + 5_000);
    let reusable_refused =
        prepare_scoped_approval(&restarted_scoped_broker, &reusable_again, operation("e5"))
            .await
            .unwrap_err();
    assert_eq!(
        reusable_refused.code,
        ProtocolErrorCode::ApprovalRevoked,
        "reusable automation on a stopped key is refused: {reusable_refused:?}"
    );
    assert!(
        reusable_refused.message.contains("stopped"),
        "{reusable_refused:?}"
    );
    // A refused preparation cancels its ceremony, which puts the wallet
    // into the ceremony cancellation backoff; wait it out before the next
    // preparation so a rate limit cannot masquerade as a refusal.
    let cancellation_backoff = || tokio::time::sleep(std::time::Duration::from_millis(2_100));
    cancellation_backoff().await;
    let recovery_terms = |payload: &[u8], nonce: u8| {
        let payload_digest = Digest32::from_bytes(sha2::Sha256::digest(payload).into());
        let mut terms = approval_terms.clone();
        terms.selector = ApprovalSelector::Exact {
            ordered_payload_digests: vec![payload_digest.clone()],
            ordered_hashes: vec![payload_digest],
        };
        terms.limits.max_operations = DecimalU64::new(1);
        terms.limits.max_signatures = DecimalU64::new(1);
        terms.request_nonce = RequestNonce::from_bytes([nonce; 16]);
        terms.wallet_revocation_epoch = current_epoch.clone();
        // The fresh recovery window remains inside the scope's maximum lifetime;
        // the ceremony's own validity must fit inside this approval's window.
        let now_ms: u64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
            .try_into()
            .unwrap();
        terms.issued_at_ms = DecimalU64::new(now_ms);
        terms.not_before_ms = DecimalU64::new(now_ms);
        terms.expires_at_ms = DecimalU64::new(now_ms + 50_000);
        terms
    };
    let sweep_payload = b"fixture-recovery-sweep";
    let sweep = recovery_terms(sweep_payload, 0xe6);
    let sweep_operation = operation("e6");
    let sweep_prepared =
        prepare_scoped_approval(&restarted_scoped_broker, &sweep, sweep_operation.clone())
            .await
            .unwrap();
    let (sweep_status, sweep_body) = complete_scoped_ceremony(
        &restarted_scoped_broker,
        &authenticator,
        &sweep,
        &sweep_prepared,
        &sweep_operation,
        &child_key,
        6,
    )
    .await;
    assert_eq!(
        sweep_status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&sweep_body)
    );
    let sweep_receipt: SignerActivationReceipt = serde_json::from_slice(&sweep_body).unwrap();
    assert_eq!(sweep_receipt.approval_id, sweep.approval_id().unwrap());
    let sweep_sign = exact_petal_sign_request(
        &sweep,
        operation("e7"),
        petal_package.clone(),
        petal_route,
        sweep_payload,
    );
    assert!(matches!(
        MachineBrokerService::dispatch(
            &restarted_scoped_broker,
            MachineBrokerRequest::SigningSign(sweep_sign),
        )
        .await
        .unwrap(),
        MachineBrokerResponse::SigningSign(_)
    ));
    // A second Exact ceremony is opened and left pending, then the key is
    // stopped again: the stop revokes the active recovery approval and
    // fences the pending one, and the owner's proof for the pending one
    // no longer activates anything.
    let fenced = recovery_terms(b"fixture-pre-stop-sweep", 0xe8);
    let fenced_operation = operation("e8");
    let fenced_prepared =
        prepare_scoped_approval(&restarted_scoped_broker, &fenced, fenced_operation.clone())
            .await
            .unwrap();
    let second_stop = MachineBrokerService::dispatch(
        &restarted_scoped_broker,
        MachineBrokerRequest::SealedApprovalRevokeForKey(bloom_broker_api::RevokeForKeyRequest {
            operation_id: operation("e9"),
            wallet_id: wallet_id.clone(),
            key_ref: approval_terms.key_ref.clone(),
            reason: "fixture session stop again".into(),
        }),
    )
    .await
    .unwrap();
    let MachineBrokerResponse::SealedApprovalRevokeForKey(second_statuses) = second_stop else {
        panic!("revoke_for_key answers with the affected approvals");
    };
    assert!(second_statuses.iter().any(|status| {
        status.approval_id == sweep.approval_id().unwrap()
            && status.state == bloom_broker_api::ApprovalLifecycleState::Revoked
    }));
    assert_eq!(
        restarted_journal
            .approval_state(&fenced.approval_id().unwrap())
            .unwrap(),
        Some(bloom_broker_api::ApprovalLifecycleState::Failed),
        "the stop fences the pending Exact ceremony"
    );
    let (fenced_status, fenced_body) = complete_scoped_ceremony(
        &restarted_scoped_broker,
        &authenticator,
        &fenced,
        &fenced_prepared,
        &fenced_operation,
        &child_key,
        7,
    )
    .await;
    assert_ne!(
        fenced_status,
        StatusCode::OK,
        "a ceremony opened before the stop must not activate after it: {}",
        String::from_utf8_lossy(&fenced_body)
    );
    assert_ne!(
        restarted_journal
            .approval_state(&fenced.approval_id().unwrap())
            .unwrap(),
        Some(bloom_broker_api::ApprovalLifecycleState::Active)
    );
    let revoked_sweep_sign = exact_petal_sign_request(
        &sweep,
        operation("ea"),
        petal_package.clone(),
        petal_route,
        sweep_payload,
    );
    assert!(
        MachineBrokerService::dispatch(
            &restarted_scoped_broker,
            MachineBrokerRequest::SigningSign(revoked_sweep_sign),
        )
        .await
        .is_err(),
        "the stop revoked the earlier recovery approval"
    );
    cancellation_backoff().await;
    // Recovery is still open after the second stop: a fresh Exact approval
    // completes and signs.
    let again_payload = b"fixture-recovery-sweep-again";
    let again = recovery_terms(again_payload, 0xeb);
    let again_operation = operation("eb");
    let again_prepared =
        prepare_scoped_approval(&restarted_scoped_broker, &again, again_operation.clone())
            .await
            .unwrap();
    let (again_status, again_body) = complete_scoped_ceremony(
        &restarted_scoped_broker,
        &authenticator,
        &again,
        &again_prepared,
        &again_operation,
        &child_key,
        8,
    )
    .await;
    assert_eq!(
        again_status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&again_body)
    );
    assert!(matches!(
        MachineBrokerService::dispatch(
            &restarted_scoped_broker,
            MachineBrokerRequest::SigningSign(exact_petal_sign_request(
                &again,
                operation("ec"),
                petal_package.clone(),
                petal_route,
                again_payload,
            )),
        )
        .await
        .unwrap(),
        MachineBrokerResponse::SigningSign(_)
    ));
    let revoked = MachineBrokerService::dispatch(
        &restarted_scoped_broker,
        MachineBrokerRequest::SealedApprovalRevoke(RevokeRequest {
            operation_id: operation("da"),
            approval_id: approval_terms.approval_id().unwrap(),
            wallet_id: wallet_id.clone(),
            reason: "fixture Petal teardown".into(),
        }),
    )
    .await
    .unwrap();
    assert!(matches!(
        revoked,
        MachineBrokerResponse::SealedApprovalRevoke(_)
    ));
    let after_revoke = petal_sign_request(
        &approval_terms,
        operation("db"),
        petal_package.clone(),
        petal_route,
        b"after-revoke",
    );
    assert!(
        MachineBrokerService::dispatch(
            &restarted_scoped_broker,
            MachineBrokerRequest::SigningSign(after_revoke),
        )
        .await
        .is_err()
    );

    // A new owner-reviewed group on the ordinary account shares one
    // collateral budget across independent grants. Two distinct actions under
    // the first grant need no intervening ceremony; another grant cannot get
    // a second copy of the advertised cap. Everything is disposable/local.
    {
        use bloom_broker_api::{SessionBudget, SessionValueCeiling};
        let now: u64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
            .try_into()
            .unwrap();
        let n = |v: &str| DecimalU256::parse(v).unwrap();
        let collateral = AssetId {
            chain: Token::new("evm-137").unwrap(),
            asset: "0xc011a7e12a19f7b1f670d46f03b03f3342e82dfb".into(),
        };
        let group_limits = ApprovalLimits {
            max_operations: DecimalU64::new(16),
            max_signatures: DecimalU64::new(16),
            operation_rate_limits: vec![],
            signature_rate_limits: vec![],
            value_limits: vec![bloom_broker_api::ValueLimit {
                asset: collateral.clone(),
                lifetime: n("3000000"),
                rolling_windows: vec![],
            }],
        };
        let mut budget = SessionBudget {
            petal_policy: Some(bloom_broker_api::PetalSessionPolicy {
                persona: bloom_broker_api::PetalSessionPersona::Trader,
                zero_spend_classes: vec![],
                zero_spend_rate_limit: None,
            }),
            token_policy: None,
            wallet_id: wallet_id.clone(),
            policy_version: committed.committed.version.clone(),
            policy_digest: committed.committed.policy_digest.clone(),
            wallet_revocation_epoch: DecimalU64::new(authority.wallet_epoch(&wallet_id).unwrap()),
            member_keys: vec![parent_key.clone()],
            limits: group_limits,
            per_action_value_limits: vec![SessionValueCeiling {
                asset: collateral.clone(),
                maximum: n("2000000"),
            }],
            not_before_ms: DecimalU64::new(now),
            expires_at_ms: DecimalU64::new(now + 60000),
        };
        let group_route = "/petals/fixture/typed-order";
        let mut group_provenance = petal_provenance.clone();
        group_provenance.subject = ProvenanceSubject::Petal {
            package_hash: petal_package.clone(),
            route: group_route.into(),
        };
        group_provenance.operation_classes = vec![ProvenanceOperationClass {
            zero_spend: false,
            economic_effects_schema: Some(1),
            operation_class: Token::new("fixture.typed-order").unwrap(),
            fee_asset: None,
        }];
        sign_provenance(&mut group_provenance, &installer_key);
        authority.install_provenance(&group_provenance).unwrap();
        let mut grant = approval_terms.clone();
        grant.provenance_digest = group_provenance.digest().unwrap();
        grant.allowed_crypto_suites = vec![CryptoSuite::Secp256k1Keccak256Recoverable];
        grant.selector = ApprovalSelector::Petal {
            package_hash: petal_package.clone(),
            route: group_route.into(),
            allowed_operation_classes: vec![Token::new("fixture.typed-order").unwrap()],
            route_grants: vec![],
            required_claim_assurance: ClaimAssuranceLevel::MachineAsserted,
        };
        grant.key_ref = parent_key.clone();
        grant.subject = ApprovalSubject::Petal {
            package_hash: petal_package.clone(),
            route: group_route.into(),
            agent_id: None,
        };
        grant.not_before_ms = DecimalU64::new(now);
        grant.issued_at_ms = DecimalU64::new(now);
        grant.expires_at_ms = DecimalU64::new(now + 60000);
        grant.request_nonce = RequestNonce::from_bytes([0xaa; 16]);
        grant.session_budget = Some(budget.clone());
        grant.limits.max_operations = DecimalU64::new(8);
        grant.limits.max_signatures = DecimalU64::new(8);
        grant.limits.value_limits = vec![bloom_broker_api::ValueLimit {
            asset: collateral.clone(),
            lifetime: n("10000000"),
            rolling_windows: vec![],
        }];
        let mut other = grant.clone();
        other.request_nonce = RequestNonce::from_bytes([0xab; 16]);
        other.limits.max_operations = DecimalU64::new(7);
        other.limits.max_signatures = DecimalU64::new(7);
        grant.session_budget = None;
        other.session_budget = None;
        let mut templates = vec![grant.clone(), other.clone()];
        templates.sort_by_key(|terms| {
            bloom_broker_api::session_member_scope_digest(terms)
                .unwrap()
                .as_str()
                .to_owned()
        });
        budget.token_policy = Some(bloom_broker_api::SessionTokenPolicy {
            schema_version: 3,
            budget_nonce: RequestNonce::from_bytes([0xac; 16]),
            member_scope_digests: templates
                .iter()
                .map(|terms| bloom_broker_api::session_member_scope_digest(terms).unwrap())
                .collect(),
            member_templates: templates.clone(),
            member_backstop_allocations: templates
                .iter()
                .map(|terms| bloom_broker_api::SessionMemberAllocation {
                    scope_digest: bloom_broker_api::session_member_scope_digest(terms).unwrap(),
                    limits: terms.limits.clone(),
                })
                .collect(),
            assets: vec![bloom_broker_api::approved_session_asset(&collateral).unwrap()],
        });
        grant.session_budget = Some(budget.clone());
        other.session_budget = Some(budget.clone());

        for (terms, id, count) in [(&grant, operation("aa"), 50), (&other, operation("ab"), 51)] {
            let prepared = prepare_scoped_approval(&restarted_scoped_broker, terms, id.clone())
                .await
                .unwrap();
            let (status, body) = complete_scoped_ceremony(
                &restarted_scoped_broker,
                &authenticator,
                terms,
                &prepared,
                &id,
                &key_to_signer(&parent_key),
                count,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        }
        let signed_request =
            |terms: &SealedApprovalTerms, id: &str, _payload: &[u8], quantity: &str| {
                let (payload, witness) = typed_order_input(owner, quantity, id);
                let mut request = petal_sign_request(
                    terms,
                    operation(id),
                    petal_package.clone(),
                    group_route,
                    &payload,
                );
                request.crypto_suite = CryptoSuite::Secp256k1Keccak256Recoverable;
                request.claim_assurance_evidence = Some(Base64UrlBytes::from_bytes(&witness));
                let claim = request.petal_use_claim.as_mut().unwrap();
                claim.crypto_suite = request.crypto_suite;
                claim.operation_class = Token::new("fixture.typed-order").unwrap();
                claim.ordered_hashes = vec![Digest32::from_bytes(
                    alloy::primitives::keccak256(&payload).into(),
                )];
                claim.economic_effects = Some(bloom_broker_api::EconomicEffectsV1 {
                    spend: bloom_broker_api::DeclaredSpendKind::Bounded,
                    schema_version: 1,
                    payload_contexts: vec![bloom_broker_api::SessionPayloadContext {
                        payload_index: 0,
                        network: collateral.chain.clone(),
                        spending_accounts: vec![terms.key_ref.clone()],
                    }],
                    permission_effect: bloom_broker_api::SessionPermissionEffect::None,
                });
                claim.declared_debits = vec![DeclaredDebit {
                    asset: collateral.clone(),
                    amount: n(quantity),
                }];
                request.operation_digest = authority.request_operation_digest(&request).unwrap();
                request
            };
        let first = signed_request(&grant, "ac", b"group action one", "1000000");
        let first_result = match MachineBrokerService::dispatch(
            &restarted_scoped_broker,
            MachineBrokerRequest::SigningSign(first.clone()),
        )
        .await
        .unwrap()
        {
            MachineBrokerResponse::SigningSign(result) => result,
            response => panic!("{response:?}"),
        };
        let second = signed_request(&grant, "ad", b"group action two", "1000000");
        let second_result = match MachineBrokerService::dispatch(
            &restarted_scoped_broker,
            MachineBrokerRequest::SigningSign(second),
        )
        .await
        .unwrap()
        {
            MachineBrokerResponse::SigningSign(result) => result,
            response => panic!("{response:?}"),
        };
        assert_ne!(first_result.signatures, second_result.signatures);
        assert_eq!(
            restarted_scoped_broker.ceremony().status(&operation("aa")),
            Some(CeremonyState::Completed)
        );
        let before = journal
            .session_budget_state(&grant.approval_id().unwrap(), now)
            .unwrap()
            .unwrap();
        assert_eq!(before.operations.get(), 2);
        assert_eq!(
            before
                .asset_usage
                .iter()
                .find(|v| v.asset == collateral)
                .unwrap()
                .amount,
            n("2000000")
        );
        let replay = match MachineBrokerService::dispatch(
            &restarted_scoped_broker,
            MachineBrokerRequest::SigningSign(first.clone()),
        )
        .await
        .unwrap()
        {
            MachineBrokerResponse::SigningSign(result) => result,
            response => panic!("{response:?}"),
        };
        assert_eq!(replay, first_result);
        let after = journal
            .session_budget_state(&grant.approval_id().unwrap(), now)
            .unwrap()
            .unwrap();
        assert_eq!(before, after, "retry must not reserve or spend twice");
        let mut mutated = first.clone();
        mutated.payloads = SigningPayloads::Single {
            payload: Base64UrlBytes::from_bytes(b"different replay bytes"),
        };
        assert!(
            MachineBrokerService::dispatch(
                &restarted_scoped_broker,
                MachineBrokerRequest::SigningSign(mutated)
            )
            .await
            .is_err()
        );
        let too_much = signed_request(&other, "ae", b"different child grant action", "2000000");
        assert!(
            MachineBrokerService::dispatch(
                &restarted_scoped_broker,
                MachineBrokerRequest::SigningSign(too_much)
            )
            .await
            .is_err(),
            "second grant must share the first grant's spent budget"
        );
        MachineBrokerService::dispatch(
            &restarted_scoped_broker,
            MachineBrokerRequest::SealedApprovalRevoke(RevokeRequest {
                operation_id: operation("af"),
                approval_id: grant.approval_id().unwrap(),
                wallet_id: wallet_id.clone(),
                reason: "end disposable session".into(),
            }),
        )
        .await
        .unwrap();
        assert!(
            MachineBrokerService::dispatch(
                &restarted_scoped_broker,
                MachineBrokerRequest::SigningSign(signed_request(
                    &grant,
                    "b0",
                    b"after group grant revoke",
                    "1"
                ))
            )
            .await
            .is_err()
        );
    }

    let expired_at_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let mut expired_terms = approval_terms.clone();
    expired_terms.request_nonce = RequestNonce::from_bytes([0xdc; 16]);
    expired_terms.issued_at_ms = DecimalU64::new(expired_at_ms - 30_000);
    expired_terms.not_before_ms = expired_terms.issued_at_ms.clone();
    expired_terms.expires_at_ms = DecimalU64::new(expired_at_ms - 1);
    expired_terms.validate().unwrap();
    let expired = MachineBrokerService::dispatch(
        &restarted_scoped_broker,
        MachineBrokerRequest::SealedApprovalPrepare(ApprovalPrepareRequest {
            evm_reported_token: None,
            surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
            evm_review_payloads: Vec::new(),
            message_review_payloads: Vec::new(),
            safe_review_payloads: Vec::new(),
            operation_id: operation("dc"),
            terms: expired_terms,
            canonical_plan_facts_digest: digest("dd"),
            petal_use_claim: None,
            system_use_claim: None,
        }),
    )
    .await
    .unwrap_err();
    // The terms are well formed, but a current review manifest cannot fit
    // inside their already-ended lifetime.
    assert_eq!(expired.code, ProtocolErrorCode::SelectorMismatch);

    // Stop Broker before panic-revoking through Signer's independently
    // authenticated control socket. Recreate Broker afterwards and prove its
    // first reconciliation adopts the higher Signer epoch.
    drop(broker);
    drop(restarted_ceremony);
    let control_socket_path = directory.path().join("signer-control.sock");
    let control_listener = tokio::net::UnixListener::bind(&control_socket_path).unwrap();
    let revoke_identity = local_identity("bloom-revoke-client", [0x33; 32], "33");
    let revoke_acl = peer_acl(&revoke_identity, effective_uid);
    let control_server = tokio::spawn({
        let signer_identity = signer_identity.clone();
        let signer_rpc = signer_rpc.clone();
        async move {
            let (mut stream, _) = control_listener.accept().await.unwrap();
            let quota = EndpointQuota::new(16, 1_000, 60_000, 1_000, 60_000).unwrap();
            bloom_triad_local_transport::dispatch_connection::<
                ControlRequest,
                ControlResponse,
                bloom_signer_api::ProtocolError,
                _,
                _,
            >(
                &mut stream,
                &signer_identity,
                &revoke_acl,
                bloom_signer_api::SIGNER_CONTROL_CURRENT,
                bloom_signer_api::SIGNER_CONTROL_RANGE,
                &quota,
                |request| RevocationControlService::dispatch(signer_rpc.as_ref(), request),
            )
            .await
            .unwrap();
        }
    });
    let mut control_stream = tokio::net::UnixStream::connect(&control_socket_path)
        .await
        .unwrap();
    let signer_only_revoke: ControlResponse = bloom_triad_local_transport::call::<
        ControlRequest,
        ControlResponse,
        bloom_signer_api::ProtocolError,
    >(
        &mut control_stream,
        &revoke_identity,
        &signer_acl,
        bloom_signer_api::SIGNER_CONTROL_CURRENT,
        bloom_signer_api::SIGNER_CONTROL_RANGE,
        ControlRequest::RevokeAll(WalletOperationRequest {
            operation_id: operation("e6"),
            wallet_id: wallet_id.clone(),
        }),
        5_000,
    )
    .await
    .unwrap();
    control_server.await.unwrap();
    let ControlResponse::RevokeAll(signer_only_state) = signer_only_revoke else {
        panic!("unexpected Signer control response");
    };
    assert_eq!(signer_only_state.wallet_revocation_epoch.get(), 1);
    assert_eq!(authority.wallet_epoch(&wallet_id).unwrap(), 0);

    let restarted_broker = BrokerRpcService::new(
        authority.clone(),
        journal.clone(),
        Arc::new(
            BrokerClock::new(
                journal.clone(),
                test_time_source(),
                broker_identity.boot_epoch.clone(),
            )
            .unwrap(),
        ),
        CeremonyBroker::open(
            directory.path().join("restarted-ceremony.sqlite"),
            Arc::new(signer_client.clone()),
            journal.clone(),
        )
        .unwrap(),
        signer_client,
        Token::new("broker-app-1").unwrap(),
        SigningKey::from_bytes(&[7; 32]),
        broker_identity.boot_epoch,
        digest("e3"),
        "test",
    )
    .unwrap();
    restarted_broker.reconcile_all().await.unwrap();
    assert_eq!(authority.wallet_epoch(&wallet_id).unwrap(), 1);
    assert_eq!(
        signer_engine
            .revocation_state(&wallet_id, now_ms + 2_000)
            .unwrap()
            .wallet_revocation_epoch
            .get(),
        1
    );

    authority.advance_local_epoch(&wallet_id, 1, 2).unwrap();
    restarted_broker.reconcile_all().await.unwrap();
    assert_eq!(authority.wallet_epoch(&wallet_id).unwrap(), 2);
    assert_eq!(
        signer_engine
            .revocation_state(&wallet_id, now_ms + 3_000)
            .unwrap()
            .wallet_revocation_epoch
            .get(),
        2
    );

    let policy_install = journal
        .audit_entries()
        .unwrap()
        .into_iter()
        .rev()
        .find(|entry| {
            entry.event_type == "policy.installed"
                && serde_json::from_str::<serde_json::Value>(&entry.payload_jcs)
                    .is_ok_and(|payload| payload["version"] == serde_json::json!("2"))
        })
        .expect("policy commit must have a correlated install audit record");
    let policy_install: serde_json::Value =
        serde_json::from_str(&policy_install.payload_jcs).unwrap();
    assert_eq!(
        policy_install["operation_id"],
        serde_json::json!(operation("e4"))
    );
    assert_eq!(
        policy_install["ceremony_receipt_digest"],
        serde_json::json!(expected_policy_ceremony_receipt_digest)
    );
    assert!(!policy_install["validation_receipt_digest"].is_null());
    assert!(!policy_install["commit_receipt_digest"].is_null());

    journal.latch_audit_degradation();
    let read_policy = MachineBrokerService::dispatch(
        &restarted_broker,
        MachineBrokerRequest::PolicyRead(WalletRequest {
            wallet_id: wallet_id.clone(),
        }),
    )
    .await
    .unwrap();
    assert!(matches!(read_policy, MachineBrokerResponse::PolicyRead(_)));
    let read_wallet = MachineBrokerService::dispatch(
        &restarted_broker,
        MachineBrokerRequest::WalletGetPublic(WalletRequest { wallet_id }),
    )
    .await
    .unwrap();
    let MachineBrokerResponse::WalletGetPublic(read_wallet) = read_wallet else {
        panic!("wrong wallet projection response");
    };
    assert!(
        read_wallet.root_key_ref.is_none(),
        "a BIP-39 seed is not a signable root key"
    );
    assert!(
        !read_wallet.key_refs.is_empty()
            && read_wallet
                .key_refs
                .iter()
                .all(|key_ref| key_ref.derivation.is_some()),
        "BIP-39 wallet projection must contain only derived account keys"
    );
    restarted_signer_server.abort();
    signer_server.abort();
}

#[test]
fn stable_url_single_live_wallet_and_cancellation_backoff_hold() {
    let signer = Arc::new(MockSigner::new());
    let broker = CeremonyBroker::new(signer);
    let first = prepare(
        &broker,
        operation("01"),
        Some(Token::new("wallet-1").unwrap()),
        1_000,
    );
    let retry = prepare(
        &broker,
        operation("01"),
        Some(Token::new("wallet-1").unwrap()),
        1_001,
    );
    assert_eq!(first, retry);
    let conflicting = broker
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletDelete,
                custody_operation_id: operation("01"),
                wallet_id: Some(Token::new("wallet-1").unwrap()),
                key_ref: None,
                exact_terms_digest: digest("99"),
                expected_input_class: Token::new("policy-document").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: None,
                derivation_requests: Vec::new(),
            },
            1_001,
        )
        .unwrap_err();
    assert_eq!(conflicting.code, ProtocolErrorCode::OperationIdConflict);
    let live = broker
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletDelete,
                custody_operation_id: operation("02"),
                wallet_id: Some(Token::new("wallet-1").unwrap()),
                key_ref: None,
                exact_terms_digest: digest("33"),
                expected_input_class: Token::new("policy-document").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: None,
                derivation_requests: Vec::new(),
            },
            1_001,
        )
        .unwrap_err();
    // A live ceremony is a time-based bound, not Broker request exhaustion:
    // the wallet admits one creation once the ceremony ends or expires.
    assert_eq!(live.code, ProtocolErrorCode::CeremonyRateLimited);
    let details = live
        .rate_limit
        .expect("live ceremony refusal carries a retry hint");
    assert_eq!(details.limit, 1);
    assert_eq!(details.retry_after_ms, details.window_ms - 1);
    assert_eq!(
        broker.status(&operation("01")),
        Some(CeremonyState::AwaitingUser)
    );
    broker.cancel(&operation("01"), 1_100).unwrap();
    assert_eq!(
        broker.status(&operation("01")),
        Some(CeremonyState::Cancelled)
    );
    assert_eq!(
        broker
            .prepare_custody(
                CustodyPrepareRequest {
                    surface: bloom_signer_api::legacy_local_surface(),
                    ceremony_kind: CeremonyKind::WalletDelete,
                    custody_operation_id: operation("03"),
                    wallet_id: Some(Token::new("wallet-1").unwrap()),
                    key_ref: None,
                    exact_terms_digest: digest("33"),
                    expected_input_class: Token::new("policy-document").unwrap(),
                    browser_output_recipient_key: None,
                    petal_key_scope: None,
                    legacy_passkey_migration: None,
                    wallet_seed_profile: None,
                    derivation_requests: Vec::new(),
                },
                1_101,
            )
            .unwrap_err()
            .code,
        ProtocolErrorCode::CeremonyRateLimited
    );
}

#[tokio::test]
async fn legacy_passkey_prepare_renders_only_digest_bound_public_migration_terms() {
    let signer = Arc::new(MockSigner::new());
    let broker = CeremonyBroker::new(signer);
    let now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let operation_id = operation("81");
    let migration = LegacyPasskeyMigrationPublic {
        schema: Token::new("bloom.legacy_passkey_migration_receipt.v1").unwrap(),
        wallet_name: Token::new("wallet").unwrap(),
        address: "0x1111111111111111111111111111111111111111".into(),
        public_key_fingerprint: digest("82"),
        credential_id_fingerprint: digest("83"),
        legacy_format_version: 1,
        bundle_digest: digest("84"),
        policy_mode: Token::new("restrictive_current_policy").unwrap(),
    };
    let exact_terms_digest = migration.terms_digest(&operation_id).unwrap();
    let response = broker
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletImport,
                custody_operation_id: operation_id,
                wallet_id: None,
                key_ref: None,
                exact_terms_digest,
                expected_input_class: Token::new("legacy_passkey_v1_prf").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: Some(migration),
                wallet_seed_profile: None,
                derivation_requests: Vec::new(),
            },
            now_ms,
        )
        .unwrap();
    let session = broker
        .router()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", url_token(&response.ceremony_url))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let projection: serde_json::Value =
        serde_json::from_slice(&session.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        projection["review_manifest"]["schema"],
        "bloom.legacy_passkey_migration_review.v1"
    );
    assert_eq!(projection["review_manifest"]["wallet_name"], "wallet");
    assert_eq!(
        projection["review_manifest"]["creates_current_wkek_custody"],
        true
    );
    assert!(
        projection["review_manifest"]
            .get("raw_private_key")
            .is_none()
    );
}

#[tokio::test]
async fn broker_constructs_and_signs_the_review_plan_from_immutable_terms() {
    let signer = Arc::new(MockSigner::new());
    let now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let broker = CeremonyBroker::new_with_manifest_signer(
        signer,
        Token::new("broker-review-key").unwrap(),
        SigningKey::from_bytes(&[31; 32]),
    );
    let response = broker
        .prepare_approval(
            approval_request(),
            ReviewManifestContext {
                attributed_advisory_items: vec![
                    "machine supplied descriptions are advisory".into(),
                ],
                ..ReviewManifestContext::default()
            },
            now_ms,
        )
        .unwrap();
    assert_ne!(response.review_manifest_digest, digest("00"));
    let token = url_token(&response.ceremony_url);
    let session = broker
        .router()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let projection: serde_json::Value =
        serde_json::from_slice(&session.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let manifest = projection["review_manifest"].clone();
    let canonical_plan = manifest["canonical_plan"].as_str().unwrap();
    assert!(manifest.get("evm_review").is_none());
    assert!(!canonical_plan.contains("evm_review"));
    assert!(canonical_plan.to_lowercase().contains("sha256"));
    assert!(canonical_plan.contains("max_operations"));
    assert!(canonical_plan.contains("root-key"));
    assert!(canonical_plan.contains("Bloom has not established the execution effects"));
    let broker_signature: Base64UrlBytes =
        serde_json::from_value(manifest["broker_signature"].clone()).unwrap();
    assert_eq!(broker_signature.decode().len(), 64);
    assert_eq!(
        Digest32::from_bytes(sha2::Sha256::digest(serde_jcs::to_vec(&manifest).unwrap()).into()),
        response.review_manifest_digest
    );
}

#[tokio::test]
async fn independently_read_message_fields_are_bound_into_the_signed_manifest() {
    let broker = CeremonyBroker::new_with_manifest_signer(
        Arc::new(MockSigner::new()),
        Token::new("message-review-key").unwrap(),
        SigningKey::from_bytes(&[31; 32]),
    );
    let message = serde_json::json!({
        "kind":"personal", "title":"Sign a personal message",
        "signer":"0x0000000000000000000000000000000000000007",
        "payload_keccak":format!("0x{}", "11".repeat(32)),
        "domain":[], "fields":[{"path":"message","value":"Exact signed text"}],
        "warnings":["Execution effects remain unverified."]
    });
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let response = broker
        .prepare_approval(
            approval_request(),
            ReviewManifestContext {
                message_review: Some(serde_json::from_value(message.clone()).unwrap()),
                ..ReviewManifestContext::default()
            },
            now_ms,
        )
        .unwrap();
    let session = broker
        .router()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", url_token(&response.ceremony_url))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let projection: serde_json::Value =
        serde_json::from_slice(&session.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let mut manifest = projection["review_manifest"].clone();
    assert_eq!(manifest["message_review"], message);
    let plan: serde_json::Value =
        serde_json::from_str(manifest["canonical_plan"].as_str().unwrap()).unwrap();
    assert_eq!(plan["message_review"], message);
    assert!(
        plan["security_disclosures"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value.as_str().unwrap().contains("exact signing hash"))
    );
    assert_eq!(
        Digest32::from_bytes(sha2::Sha256::digest(serde_jcs::to_vec(&manifest).unwrap()).into()),
        response.review_manifest_digest
    );
    manifest["message_review"]["fields"][0]["value"] = serde_json::json!("Changed text");
    assert_ne!(
        Digest32::from_bytes(sha2::Sha256::digest(serde_jcs::to_vec(&manifest).unwrap()).into()),
        response.review_manifest_digest
    );
}

#[tokio::test]
async fn an_approval_whose_only_ceremony_expired_is_reported_expired() {
    let signer = Arc::new(MockSigner::new());
    let now_ms: u64 = 1_700_000_000_000;
    let broker = CeremonyBroker::new_with_manifest_signer(
        signer.clone(),
        Token::new("broker-review-key").unwrap(),
        SigningKey::from_bytes(&[33; 32]),
    );
    let response = broker
        .prepare_approval(approval_request(), ReviewManifestContext::default(), now_ms)
        .unwrap();
    let approval_id = response.approval_id.clone();

    assert!(
        broker.pending_approval_ceremony(&approval_id).is_some(),
        "a live ceremony hands the owner a URL to complete"
    );
    assert_eq!(
        broker.unreachable_approval_ending(&approval_id),
        None,
        "an approval the owner can still complete is not unreachable"
    );

    broker.expire_sessions(now_ms + 10_001).unwrap();
    assert!(
        broker.pending_approval_ceremony(&approval_id).is_none(),
        "an expired ceremony must not hand out a URL"
    );
    assert_eq!(
        broker.unreachable_approval_ending(&approval_id),
        Some(ApprovalLifecycleState::Expired),
        "once the ceremony expires the owner has no way to reach this approval, so the caller \
         must be told to start a fresh lineage rather than poll AwaitingCeremony with no URL"
    );
    assert_eq!(
        signer.completions.load(Ordering::SeqCst),
        0,
        "nothing was signed"
    );
}

#[tokio::test]
async fn an_approval_the_owner_cancelled_is_reported_cancelled_not_expired() {
    let signer = Arc::new(MockSigner::new());
    let now_ms: u64 = 1_700_000_000_000;
    let broker = CeremonyBroker::new_with_manifest_signer(
        signer.clone(),
        Token::new("broker-review-key").unwrap(),
        SigningKey::from_bytes(&[35; 32]),
    );
    let response = broker
        .prepare_approval(approval_request(), ReviewManifestContext::default(), now_ms)
        .unwrap();

    broker.cancel(&operation("17"), now_ms + 1).unwrap();

    broker.expire_sessions(now_ms + 2).unwrap();
    assert!(
        broker
            .pending_approval_ceremony(&response.approval_id)
            .is_none(),
        "a cancelled ceremony must not hand out a URL"
    );
    assert_eq!(
        broker.unreachable_approval_ending(&response.approval_id),
        Some(ApprovalLifecycleState::Cancelled),
        "the owner refused before the deadline; reporting EXPIRED hides that refusal"
    );
    assert_eq!(
        signer.completions.load(Ordering::SeqCst),
        0,
        "nothing was signed"
    );
}

#[tokio::test]
async fn a_rolled_back_approval_ceremony_is_not_reported_cancelled() {
    let broker = CeremonyBroker::new_with_manifest_signer(
        Arc::new(MockSigner::new()),
        Token::new("broker-review-key").unwrap(),
        SigningKey::from_bytes(&[37; 32]),
    );
    let now_ms: u64 = 1_700_000_000_000;
    let response = broker
        .prepare_approval(approval_request(), ReviewManifestContext::default(), now_ms)
        .unwrap();

    broker.roll_back(&operation("17"), now_ms + 1).unwrap();

    assert_eq!(broker.status(&operation("17")), Some(CeremonyState::Failed));
    assert_eq!(
        broker.unreachable_approval_ending(&response.approval_id),
        Some(ApprovalLifecycleState::Expired),
        "the Broker abandoned its own preparation; nobody refused"
    );
}

#[tokio::test]
async fn ceremonies_ending_in_the_same_millisecond_report_one_ending_across_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("ceremony.sqlite");
    let journal = Arc::new(
        BrokerJournal::open(
            directory.path().join("journal.sqlite"),
            Arc::new(ServiceTestAuditSigner),
        )
        .unwrap(),
    );
    let open = || {
        CeremonyBroker::open_with_manifest_signer(
            &path,
            Arc::new(MockSigner::new()),
            Token::new("broker-review-key").unwrap(),
            SigningKey::from_bytes(&[36; 32]),
            journal.clone(),
        )
        .unwrap()
    };
    let now_ms: u64 = 1_700_000_000_000;
    let tie_ms = now_ms + 10_001;
    let broker = open();
    let first = broker
        .prepare_approval(approval_request(), ReviewManifestContext::default(), now_ms)
        .unwrap();
    // The retry's prepare sweeps the first ceremony to `Expired` at `tie_ms`,
    // and the owner cancels the retry in that same millisecond.
    let mut retry = approval_request();
    retry.activation_operation_id = operation("18");
    let second = broker
        .prepare_approval(retry, ReviewManifestContext::default(), tie_ms)
        .unwrap();
    assert_eq!(first.approval_id, second.approval_id);
    broker.cancel(&operation("18"), tie_ms).unwrap();
    assert_eq!(
        broker.status(&operation("17")),
        Some(CeremonyState::Expired)
    );

    // Both rows end at `tie_ms`; the later-created retry is the last word.
    assert_eq!(
        broker.unreachable_approval_ending(&first.approval_id),
        Some(ApprovalLifecycleState::Cancelled)
    );
    drop(broker);
    assert_eq!(
        open().unreachable_approval_ending(&first.approval_id),
        Some(ApprovalLifecycleState::Cancelled),
        "reloading the same rows in another order must not change the answer"
    );
}

#[tokio::test]
async fn cancelling_a_ceremony_that_already_died_succeeds_instead_of_stranding_the_caller() {
    let signer = Arc::new(MockSigner::new());
    let now_ms: u64 = 1_700_000_000_000;
    let broker = CeremonyBroker::new_with_manifest_signer(
        signer,
        Token::new("broker-review-key").unwrap(),
        SigningKey::from_bytes(&[34; 32]),
    );
    broker
        .prepare_approval(approval_request(), ReviewManifestContext::default(), now_ms)
        .unwrap();
    let operation_id = operation("17");

    // No status/browser read sweeps the session first: cancel itself must
    // recognize that the deadline has elapsed.
    broker
        .cancel(&operation_id, now_ms + 10_001)
        .expect("cancelling an already-dead ceremony is what the caller asked for");

    assert_eq!(
        broker.status(&operation_id),
        Some(CeremonyState::Expired),
        "cancel is a no-op here and must not relabel how the ceremony actually ended"
    );
}

#[test]
fn cancelling_an_operation_the_signer_already_forgot_frees_the_wallets_ceremony_slot() {
    let signer = Arc::new(MockSigner::forgetting_prepared_operations());
    let broker = CeremonyBroker::new(signer.clone());
    let wallet = Token::new("wallet-cancel-forgotten").unwrap();
    let operation_id = operation("c6");
    prepare(&broker, operation_id.clone(), Some(wallet.clone()), 10_000);

    // The Signer answers the documented `APPROVAL_NOT_FOUND`: it let the
    // operation go before the cancel arrived, so there is nothing left to
    // release — which is precisely the state the caller asked for.
    broker
        .cancel(&operation_id, 10_000)
        .expect("a Signer with nothing left to release is a cancel that succeeded");
    assert_eq!(signer.cancellations.load(Ordering::SeqCst), 1);
    assert_eq!(
        broker.status(&operation_id),
        Some(CeremonyState::Cancelled),
        "the cancel must latch terminal; a live session keeps holding the wallet's slot"
    );
    // Terminal and clean: cancelling again is a no-op success rather than a
    // second attempt at a release, so it adds no further backoff strike.
    broker
        .cancel(&operation_id, 10_001)
        .expect("a cancelled ceremony is already what a repeated cancel asks for");
    assert_eq!(
        signer.cancellations.load(Ordering::SeqCst),
        1,
        "the repeated cancel must not reach the Signer again"
    );

    // Only the one-cancellation cooldown stands between the wallet and its
    // next ceremony now. While this cancel failed, the session stayed live
    // and every later prepare was refused for the whole session lifetime
    // with `wallet already has a live ceremony`, with no way to clear it.
    let cooling = try_prepare(&broker, operation("c7"), Some(wallet.clone()), 10_002).unwrap_err();
    assert_eq!(cooling.code, ProtocolErrorCode::CeremonyRateLimited);
    assert_eq!(
        cooling.message, "wallet ceremony is in cancellation backoff; retry after 1998 ms",
        "the only remaining refusal must be the cancellation cooldown, not a live session"
    );

    // Same operation retried once the cooldown elapses, which is how Machine
    // follows a rate-limited prepare.
    prepare(&broker, operation("c7"), Some(wallet), 12_000);
    assert_eq!(
        broker.status(&operation("c7")),
        Some(CeremonyState::AwaitingUser),
        "the wallet must be able to start a fresh ceremony after the cooldown"
    );
}

#[tokio::test]
async fn cancelling_a_failed_session_with_a_committed_sensitive_result_is_rejected() {
    let signer = Arc::new(MockSigner::with_sensitive_result());
    let broker = CeremonyBroker::new(signer);
    let now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let operation_id = operation("18");
    let prepared = prepare(
        &broker,
        operation_id.clone(),
        Some(Token::new("wallet-sensitive-result").unwrap()),
        now_ms,
    );
    let status = broker.public_status(&operation_id).unwrap();
    let ceremony_id = status.ceremony_id.to_string();
    let token = url_token(&prepared.ceremony_url);
    let completed = broker
        .router()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/session/{ceremony_id}/complete"))
                .header(header::HOST, "localhost:18734")
                .header(header::ORIGIN, "http://localhost:18734")
                .header("x-bloom-ceremony-token", token)
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "proof": {
                            "kind": "assertion",
                            "assertion": {
                                "credential_id": "Y3JlZGVudGlhbA",
                                "authenticator_data": "YXV0aA",
                                "client_data_json": "e30",
                                "signature": "c2ln",
                                "user_handle": null
                            }
                        },
                        "encrypted_input": null,
                        "public_binding_digest": digest("33")
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(completed.status(), StatusCode::OK);
    let awaiting_ack = broker.public_status(&operation_id).unwrap();
    assert_eq!(awaiting_ack.state, CeremonyState::AwaitingRecoveryAck);

    broker
        .expire_sessions(awaiting_ack.expires_at_ms.get() + 1)
        .unwrap();
    let failed = broker.public_status(&operation_id).unwrap();
    assert_eq!(failed.state, CeremonyState::Failed);
    assert!(
        failed.receipt_digest.is_some(),
        "the committed wallet result must survive acknowledgement expiry"
    );
    let error = broker
        .cancel(&operation_id, awaiting_ack.expires_at_ms.get() + 2)
        .unwrap_err();
    assert_eq!(error.code, ProtocolErrorCode::OperationIdConflict);
}

#[tokio::test]
async fn review_plan_formats_known_asset_base_units_without_hiding_raw_authority_amount() {
    let signer = Arc::new(MockSigner::new());
    let now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let broker = CeremonyBroker::new_with_manifest_signer(
        signer,
        Token::new("broker-review-key").unwrap(),
        SigningKey::from_bytes(&[32; 32]),
    );
    let claim = PetalUseClaim {
        economic_effects: None,
        package_hash: digest("91"),
        route: "/mainnet/exchange/wallet/usd_send.json".into(),
        operation_class: Token::new("hyperliquid.usd_send").unwrap(),
        crypto_suite: CryptoSuite::Secp256k1Sha256Recoverable,
        payload_digest: digest("92"),
        ordered_hashes: vec![digest("93")],
        declared_debits: vec![DeclaredDebit {
            asset: AssetId {
                chain: Token::new("hyperliquid").unwrap(),
                asset: "usdc".into(),
            },
            amount: DecimalU256::parse("10000").unwrap(),
        }],
        declared_destinations: vec![DeclaredDestination {
            chain: Token::new("hyperliquid").unwrap(),
            destination: "0xe2b000d7650543f5df13183c089e02d6d8b2145c".into(),
        }],
        declared_fee: DeclaredFee::None,
        nonce: RequestNonce::from_bytes([94; 16]),
        claim_assurance: ClaimAssurance::MachineAsserted,
    };
    let response = broker
        .prepare_approval(
            approval_request(),
            ReviewManifestContext {
                petal_use_claim: Some(claim),
                claim_assurance: Some(ClaimAssurance::MachineAsserted),
                ..ReviewManifestContext::default()
            },
            now_ms,
        )
        .unwrap();
    let session = broker
        .router()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", url_token(&response.ceremony_url))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let projection: serde_json::Value =
        serde_json::from_slice(&session.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let plan = projection["review_manifest"]["canonical_plan"]
        .as_str()
        .unwrap();
    let plan: serde_json::Value = serde_json::from_str(plan).unwrap();
    assert_eq!(plan["asset_amounts"][0]["display"], "0.01 USDC");
    assert_eq!(plan["asset_amounts"][0]["base_units"], "10000");
    assert_eq!(plan["asset_amounts"][0]["decimals"], 6);
}

#[tokio::test]
async fn unreadable_safe_call_carries_a_signed_inability_to_explain_disclosure() {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let broker = CeremonyBroker::new_with_manifest_signer(
        Arc::new(MockSigner::new()),
        Token::new("broker-review-key").unwrap(),
        SigningKey::from_bytes(&[32; 32]),
    );
    let safe = serde_json::from_value(serde_json::json!({
        "chain_id":"1", "chain":"ethereum", "safe":"0x1000000000000000000000000000000000000000",
        "owner":"0x3000000000000000000000000000000000000000", "nonce":"4", "operation":"call",
        "destination":"0x4000000000000000000000000000000000000000", "value":"0", "value_display":"0 ETH",
        "action":["Action: Contract call Bloom cannot read", "Reason: no description of 0x4000000000000000000000000000000000000000 on chain 1"], "safe_tx_hash":"0x1234"
    })).unwrap();
    let prepared = broker
        .prepare_approval(
            approval_request(),
            ReviewManifestContext {
                safe_review: Some(safe),
                ..ReviewManifestContext::default()
            },
            now_ms,
        )
        .unwrap();
    let session = broker
        .router()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", url_token(&prepared.ceremony_url))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let projection: serde_json::Value =
        serde_json::from_slice(&session.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let plan: serde_json::Value = serde_json::from_str(
        projection["review_manifest"]["canonical_plan"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert!(
        plan["security_disclosures"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value.as_str().unwrap().contains("Bloom cannot explain"))
    );
    assert!(
        projection["review_manifest"]["broker_signature"]
            .as_str()
            .is_some_and(|signature| !signature.is_empty())
    );
    let mut unsigned = projection["review_manifest"].clone();
    let signature: Base64UrlBytes = serde_json::from_value(
        unsigned
            .as_object_mut()
            .unwrap()
            .remove("broker_signature")
            .unwrap(),
    )
    .unwrap();
    let signature = ed25519_dalek::Signature::from_slice(&signature.decode()).unwrap();
    SigningKey::from_bytes(&[32; 32])
        .verifying_key()
        .verify(
            &[
                b"bloom-broker-review-manifest/v1".as_slice(),
                serde_jcs::to_vec(&unsigned).unwrap().as_slice(),
            ]
            .concat(),
            &signature,
        )
        .unwrap();
}

#[tokio::test]
async fn review_plan_formats_an_approvals_spending_ceiling() {
    let signer = Arc::new(MockSigner::new());
    let now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let broker = CeremonyBroker::new_with_manifest_signer(
        signer,
        Token::new("broker-review-key").unwrap(),
        SigningKey::from_bytes(&[32; 32]),
    );
    let mut request = approval_request();
    request.terms.limits.value_limits = vec![bloom_signer_api::ValueLimit {
        asset: bloom_signer_api::AssetId {
            chain: Token::new("solana").unwrap(),
            asset: "native".into(),
        },
        lifetime: DecimalU256::parse("500000000").unwrap(),
        rolling_windows: Vec::new(),
    }];
    let response = broker
        .prepare_approval(request, ReviewManifestContext::default(), now_ms)
        .unwrap();
    let session = broker
        .router()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", url_token(&response.ceremony_url))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let projection: serde_json::Value =
        serde_json::from_slice(&session.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let plan: serde_json::Value = serde_json::from_str(
        projection["review_manifest"]["canonical_plan"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(plan["asset_amounts"][0]["kind"], "value_limit");
    assert_eq!(plan["asset_amounts"][0]["display"], "0.5 SOL");
    assert_eq!(plan["asset_amounts"][0]["base_units"], "500000000");
    assert_eq!(plan["asset_amounts"][0]["decimals"], 9);
}

#[tokio::test]
async fn petal_key_scope_is_the_exact_human_review_and_tampering_fails_closed() {
    let signer = Arc::new(MockSigner::new());
    let broker = CeremonyBroker::new(signer);
    let parent = approval_request().terms.key_ref;
    let scope = bloom_signer_api::PetalKeyScope {
        wallet_id: Token::new("wallet-review").unwrap(),
        parent_key_ref: parent.clone(),
        package_hash: digest("91"),
        route: "/petals/exchange/sign".into(),
        lineage_id: "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        key_slot: Token::new("account-a").unwrap(),
        allowed_routes: vec!["/petals/exchange/sign".into()],
        allowed_operation_classes: vec![Token::new("exchange-order").unwrap()],
        allowed_crypto_suites: vec![bloom_signer_api::CryptoSuite::Secp256k1Sha256Recoverable],
        maximum_lifetime_ms: DecimalU64::new(60_000),
        custody_operation_id: operation("92"),
    };
    let request = CustodyPrepareRequest {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_kind: CeremonyKind::KeyDerive,
        custody_operation_id: scope.custody_operation_id.clone(),
        wallet_id: Some(scope.wallet_id.clone()),
        key_ref: Some(parent),
        exact_terms_digest: scope.request_digest().unwrap(),
        expected_input_class: Token::new("petal-key-scope-v1").unwrap(),
        browser_output_recipient_key: None,
        petal_key_scope: Some(scope.clone()),
        legacy_passkey_migration: None,
        wallet_seed_profile: None,
        derivation_requests: Vec::new(),
    };
    let now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let prepared = broker.prepare_custody(request.clone(), now_ms).unwrap();
    let token = url_token(&prepared.ceremony_url);
    let response = broker
        .router()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let projection: serde_json::Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        projection["review_manifest"]["petal_key_scope"],
        serde_json::to_value(&scope).unwrap()
    );
    assert_eq!(projection["review_manifest"]["ceremony_kind"], "key_derive");
    assert!(
        projection["review_manifest"]["canonical_plan"]
            .as_str()
            .is_some_and(|plan| plan.contains("Petal scope")),
        "the exact human review must describe the scope, not just carry it"
    );
    assert_eq!(
        projection["signer_contribution"]["petal_key_scope"],
        serde_json::to_value(&scope).unwrap()
    );
    assert!(projection["signer_contribution"]["browser_output_recipient_key"].is_null());

    let mut tampered = request.clone();
    tampered.custody_operation_id = operation("93");
    assert_eq!(
        broker
            .prepare_custody(tampered, now_ms + 1)
            .unwrap_err()
            .code,
        ProtocolErrorCode::OperationIdConflict
    );

    let mut wrong_kind = request;
    wrong_kind.custody_operation_id = operation("94");
    wrong_kind.ceremony_kind = CeremonyKind::WalletDelete;
    assert_eq!(
        broker
            .prepare_custody(wrong_kind, now_ms + 2)
            .unwrap_err()
            .code,
        ProtocolErrorCode::CeremonyKindMismatch
    );
}

#[tokio::test]
async fn machine_asserted_reusable_plan_carries_primary_surface_warning() {
    let signer = Arc::new(MockSigner::new());
    let broker = CeremonyBroker::new_with_manifest_signer(
        signer,
        Token::new("broker-review-key").unwrap(),
        SigningKey::from_bytes(&[31; 32]),
    );
    let mut request = approval_request();
    request.activation_operation_id = operation("18");
    request.terms.subject = bloom_signer_api::ApprovalSubject::Petal {
        package_hash: digest("19"),
        route: "wallet/send".into(),
        agent_id: None,
    };
    request.terms.selector = bloom_signer_api::ApprovalSelector::Petal {
        package_hash: digest("19"),
        route: "wallet/send".into(),
        allowed_operation_classes: vec![Token::new("transfer").unwrap()],
        route_grants: Vec::new(),
        required_claim_assurance: bloom_signer_api::ClaimAssuranceLevel::MachineAsserted,
    };
    request.exact_ordered_payload_digests.clear();
    request.exact_ordered_hashes.clear();
    let now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let response = broker
        .prepare_approval(
            request,
            ReviewManifestContext {
                claim_assurance: Some(ClaimAssurance::MachineAsserted),
                ..ReviewManifestContext::default()
            },
            now_ms,
        )
        .unwrap();
    let token = url_token(&response.ceremony_url);
    let session = broker
        .router()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let projection: serde_json::Value =
        serde_json::from_slice(&session.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let plan = projection["review_manifest"]["canonical_plan"]
        .as_str()
        .unwrap();
    assert!(plan.contains("Amounts are reported by the named reviewed Bloom package"));
    assert!(!plan.contains("compromised Petal or Machine"));
    assert!(plan.contains("does not independently verify"));
}

#[tokio::test]
async fn remote_fragment_is_single_use_and_cookie_is_ceremony_scoped() {
    let signer = Arc::new(MockSigner::with_remote_surface());
    let broker = CeremonyBroker::new(signer);
    let now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let selected = broker
        .select_surface(bloom_broker_api::CeremonySurfaceSelection::Default)
        .unwrap();
    let origin = selected.identity.origin.clone();
    for invalid in [
        "https://relay.bloom.directory",
        "http://abcdefghijklmnopqrstuv2345.relay.bloom.directory",
        "https://ABCDEFGHIJKLMNOP.relay.bloom.directory",
        "https://abcdefghijklmnopqrstuv2345.relay.bloom.directory:443",
        "https://abcdefghijklmnopqrstuv2345.relay.bloom.directory.evil.example",
    ] {
        assert!(broker.for_remote_origin(invalid).is_err(), "{invalid}");
    }
    let prepared = broker
        .prepare_custody(
            CustodyPrepareRequest {
                surface: selected.reference(),
                ceremony_kind: CeremonyKind::WalletDelete,
                custody_operation_id: operation("ac"),
                wallet_id: Some(Token::new("remote-wallet").unwrap()),
                key_ref: None,
                exact_terms_digest: digest("33"),
                expected_input_class: Token::new("policy-document").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: None,
                derivation_requests: Vec::new(),
            },
            now_ms,
        )
        .unwrap();
    assert!(
        prepared
            .ceremony_url
            .starts_with(&format!("{origin}/ceremony/#cap="))
    );
    let capability = prepared.ceremony_url.split("#cap=").nth(1).unwrap();
    let host = origin.strip_prefix("https://").unwrap();
    let app = broker.for_remote_origin(&origin).unwrap().router();
    let root = app
        .clone()
        .oneshot(
            Request::builder()
                .version(Version::HTTP_2)
                .uri(format!("{origin}/"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(root.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        root.headers()[header::LOCATION],
        "https://bloom.directory/#"
    );
    let asset = app
        .clone()
        .oneshot(
            Request::builder()
                .version(Version::HTTP_2)
                .uri(format!("{origin}/assets/style.css"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(asset.status(), StatusCode::OK);
    let conflicting_authority = app
        .clone()
        .oneshot(
            Request::builder()
                .version(Version::HTTP_2)
                .uri(format!("{origin}/"))
                .header(header::HOST, "sibling.relay.bloom.directory")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflicting_authority.status(), StatusCode::FORBIDDEN);
    let matching_authority = app
        .clone()
        .oneshot(
            Request::builder()
                .version(Version::HTTP_2)
                .uri(format!("{origin}/"))
                .header(header::HOST, host)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(matching_authority.status(), StatusCode::SEE_OTHER);
    let duplicate_host = app
        .clone()
        .oneshot(
            Request::builder()
                .version(Version::HTTP_2)
                .uri(format!("{origin}/"))
                .header(header::HOST, host)
                .header(header::HOST, host)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(duplicate_host.status(), StatusCode::FORBIDDEN);
    let missing_authority = app
        .clone()
        .oneshot(
            Request::builder()
                .version(Version::HTTP_2)
                .uri("/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_authority.status(), StatusCode::FORBIDDEN);
    let wrong_authority = app
        .clone()
        .oneshot(
            Request::builder()
                .version(Version::HTTP_2)
                .uri("https://sibling.relay.bloom.directory/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_authority.status(), StatusCode::FORBIDDEN);
    let http1_missing_host = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(http1_missing_host.status(), StatusCode::FORBIDDEN);
    let health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/bloom/relay-health")
                .header(header::HOST, host)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::NO_CONTENT);
    let wrong_host_health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/bloom/relay-health")
                .header(header::HOST, "sibling.relay.bloom.directory")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_host_health.status(), StatusCode::NOT_FOUND);
    let exchange_request = || {
        Request::builder()
            .version(Version::HTTP_2)
            .method("POST")
            .uri(format!("{origin}/api/session/exchange"))
            .header(header::ORIGIN, &origin)
            .header(header::CONTENT_TYPE, "application/json")
            .header("sec-fetch-site", "same-origin")
            .body(Body::from(
                serde_json::json!({"capability": capability}).to_string(),
            ))
            .unwrap()
    };
    // An exchange now carries review data: hostile or incomplete browser
    // metadata must neither disclose that projection nor consume the link.
    for (name, replacement) in [
        ("origin", None),
        ("origin", Some("https://sibling.relay.bloom.directory")),
        ("sec-fetch-site", None),
        ("sec-fetch-site", Some("cross-site")),
        ("host", Some("sibling.relay.bloom.directory")),
        ("content-type", Some("application/json; charset=utf-8")),
    ] {
        let mut request = exchange_request();
        request.headers_mut().remove(name);
        if let Some(value) = replacement {
            request.headers_mut().insert(name, value.parse().unwrap());
        }
        let denied = app.clone().oneshot(request).await.unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN, "{name}");
        assert!(!denied.headers().contains_key(header::SET_COOKIE));
        assert_eq!(denied.headers()[header::CACHE_CONTROL], "no-store");
        assert!(
            denied
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
    }
    let (first, second) = tokio::join!(
        app.clone().oneshot(exchange_request()),
        app.clone().oneshot(exchange_request())
    );
    let (first, second) = (first.unwrap(), second.unwrap());
    let (exchange, denied) = if first.status() == StatusCode::OK {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(!denied.headers().contains_key(header::SET_COOKIE));
    assert!(
        denied
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
    assert_eq!(exchange.status(), StatusCode::OK);
    assert_eq!(exchange.headers()[header::CACHE_CONTROL], "no-store");
    let cookie = exchange.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert!(
        exchange.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Secure; HttpOnly; SameSite=Strict; Path=/")
    );
    let body: serde_json::Value =
        serde_json::from_slice(&exchange.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let ceremony_id = body["ceremony_id"].as_str().unwrap();
    let csrf = body["csrf"].as_str().unwrap();
    assert_eq!(
        app.clone()
            .oneshot(exchange_request())
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let read = app
        .clone()
        .oneshot(
            Request::builder()
                .version(Version::HTTP_2)
                .uri(format!("{origin}/api/session/{ceremony_id}"))
                .header(header::COOKIE, "__Host-bloom-ceremony-old=unrelated")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(read.status(), StatusCode::OK);
    let projection: serde_json::Value =
        serde_json::from_slice(&read.into_body().collect().await.unwrap().to_bytes()).unwrap();
    // The exchange may embed only the existing browser-safe projection, never
    // BrowserSession (which also contains internal authorization material).
    assert_eq!(body["session"], projection);
    assert_eq!(body.as_object().unwrap().len(), 3);
    let pending_result = app
        .clone()
        .oneshot(
            Request::builder()
                .version(Version::HTTP_2)
                .uri(format!("{origin}/api/session/{ceremony_id}/result"))
                .header(header::COOKIE, "__Host-bloom-ceremony-old=unrelated")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pending_result.status(), StatusCode::CONFLICT);
    let duplicate_current_cookie = app
        .clone()
        .oneshot(
            Request::builder()
                .version(Version::HTTP_2)
                .uri(format!("{origin}/api/session/{ceremony_id}"))
                .header(header::COOKIE, &cookie)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(duplicate_current_cookie.status(), StatusCode::FORBIDDEN);
    let duplicate_different_cookie = app
        .clone()
        .oneshot(
            Request::builder()
                .version(Version::HTTP_2)
                .uri(format!("{origin}/api/session/{ceremony_id}"))
                .header(header::COOKIE, &cookie)
                .header(
                    header::COOKIE,
                    format!("__Host-bloom-ceremony-{ceremony_id}={}", "a".repeat(43)),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(duplicate_different_cookie.status(), StatusCode::FORBIDDEN);
    let duplicate_current_cookie_joined = app
        .clone()
        .oneshot(
            Request::builder()
                .version(Version::HTTP_2)
                .uri(format!("{origin}/api/session/{ceremony_id}"))
                .header(header::COOKIE, format!("{cookie}; {cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        duplicate_current_cookie_joined.status(),
        StatusCode::FORBIDDEN
    );
    let cross_host = broker
        .router()
        .oneshot(
            Request::builder()
                .uri(format!("/api/session/{ceremony_id}"))
                .header(header::HOST, "localhost:18734")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_host.status(), StatusCode::FORBIDDEN);
    let mutation = |proof: Option<&str>| {
        let mut request = Request::builder()
            .version(Version::HTTP_2)
            .method("POST")
            .uri(format!("{origin}/api/session/{ceremony_id}/cancel"))
            .header(header::ORIGIN, &origin)
            .header(header::CONTENT_TYPE, "application/json")
            .header("sec-fetch-site", "same-origin")
            .header(header::COOKIE, "__Host-bloom-ceremony-old=unrelated")
            .header(header::COOKIE, &cookie);
        if let Some(proof) = proof {
            request = request.header("x-bloom-csrf", proof);
        }
        request.body(Body::empty()).unwrap()
    };
    assert_eq!(
        app.clone().oneshot(mutation(None)).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.oneshot(mutation(Some(csrf))).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
}

#[test]
fn rejected_relay_credentials_report_their_stage_and_never_hand_out_a_dead_link() {
    use bloom_broker_api::{CeremonyExposureStage, CeremonySurfaceSelection};
    let broker = CeremonyBroker::new(Arc::new(MockSigner::with_remote_surface()));
    assert_eq!(
        broker.exposure_status().unwrap().stage,
        CeremonyExposureStage::Enabled
    );
    assert!(!broker.set_remote_credentials_rejected(true));
    assert!(
        broker.set_remote_credentials_rejected(true),
        "reports the previous value"
    );
    assert_eq!(
        broker.exposure_status().unwrap().stage,
        CeremonyExposureStage::CredentialsExpired
    );
    for selection in [
        CeremonySurfaceSelection::Default,
        CeremonySurfaceSelection::Remote,
    ] {
        let error = broker.select_surface(selection).unwrap_err();
        assert_eq!(error.code, ProtocolErrorCode::ServiceUnavailable);
        assert!(
            error.message.contains("bloom-signer admin provision"),
            "{}",
            error.message
        );
    }
    assert_eq!(
        broker
            .select_surface(CeremonySurfaceSelection::Local)
            .unwrap()
            .identity
            .surface_id
            .as_str(),
        "local"
    );
    // Re-provisioning restores the hosted surface on the next renewal round.
    assert!(broker.set_remote_credentials_rejected(false));
    assert_eq!(
        broker.exposure_status().unwrap().stage,
        CeremonyExposureStage::Enabled
    );

    // An owner who chose localhost-only still sees that choice.
    let local_only = CeremonyBroker::new(Arc::new(MockSigner::with_remote_disabled()));
    local_only.set_remote_credentials_rejected(true);
    assert_eq!(
        local_only.exposure_status().unwrap().stage,
        CeremonyExposureStage::LocalhostOnly
    );
}

#[test]
fn assigned_remote_outage_never_silently_changes_default_to_local() {
    let pending = CeremonyBroker::new(Arc::new(MockSigner::with_remote_unassigned()));
    assert_eq!(
        pending
            .select_surface(bloom_broker_api::CeremonySurfaceSelection::Default)
            .unwrap()
            .identity
            .surface_id
            .as_str(),
        "local"
    );
    assert!(
        pending
            .select_surface(bloom_broker_api::CeremonySurfaceSelection::Remote)
            .is_err()
    );

    let degraded = CeremonyBroker::new(Arc::new(MockSigner::with_remote_degraded()));
    assert!(
        degraded
            .select_surface(bloom_broker_api::CeremonySurfaceSelection::Default)
            .is_err()
    );
    assert!(
        degraded
            .select_surface(bloom_broker_api::CeremonySurfaceSelection::Remote)
            .is_err()
    );
    assert_eq!(
        degraded
            .select_surface(bloom_broker_api::CeremonySurfaceSelection::Local)
            .unwrap()
            .identity
            .surface_id
            .as_str(),
        "local"
    );

    let disabled = CeremonyBroker::new(Arc::new(MockSigner::with_remote_disabled()));
    assert_eq!(
        disabled
            .select_surface(bloom_broker_api::CeremonySurfaceSelection::Default)
            .unwrap()
            .identity
            .surface_id
            .as_str(),
        "local"
    );
    assert!(
        disabled
            .select_surface(bloom_broker_api::CeremonySurfaceSelection::Remote)
            .is_err()
    );
}

#[test]
fn default_wallet_surface_is_one_where_the_wallet_has_a_passkey() {
    use bloom_broker_api::CeremonySurfaceSelection::{Default, Local, Remote};
    let wallet = Token::new("main").unwrap();
    let chosen = |signer: MockSigner, selection| {
        CeremonyBroker::new(Arc::new(signer))
            .select_wallet_surface(selection, &wallet)
            .map(|surface| surface.identity.surface_id.as_str().to_owned())
    };
    let with_passkeys = |signer: MockSigner, passkey_surfaces| MockSigner {
        passkey_surfaces,
        ..signer
    };
    // The live defect: hosted mode on, the wallet's only passkey on localhost.
    assert_eq!(
        chosen(MockSigner::with_remote_surface(), Default).unwrap(),
        "local"
    );
    // A hosted passkey keeps the hosted default.
    for passkeys in [vec!["remote"], vec!["local", "remote"]] {
        assert_eq!(
            chosen(
                with_passkeys(MockSigner::with_remote_surface(), passkeys),
                Default
            )
            .unwrap(),
            "remote"
        );
    }
    // No passkey on any usable surface is refused before a link exists.
    for signer in [
        MockSigner::with_remote_surface(),
        MockSigner::with_remote_disabled(),
    ] {
        let error = chosen(with_passkeys(signer, Vec::new()), Default).unwrap_err();
        assert_eq!(error.code, ProtocolErrorCode::ApprovalNotFound);
        assert!(error.message.contains("no active passkey"), "{error:?}");
    }
    // A hosted-only wallet keeps the outage error instead of moving to localhost.
    let error = chosen(
        with_passkeys(MockSigner::with_remote_degraded(), vec!["remote"]),
        Default,
    )
    .unwrap_err();
    assert_eq!(error.code, ProtocolErrorCode::ServiceUnavailable);
    let rejected = CeremonyBroker::new(Arc::new(with_passkeys(
        MockSigner::with_remote_surface(),
        vec!["remote"],
    )));
    rejected.set_remote_credentials_rejected(true);
    let error = rejected
        .select_wallet_surface(Default, &wallet)
        .unwrap_err();
    assert!(
        error.message.contains("bloom-signer admin provision"),
        "{error:?}"
    );
    // Explicit selections are honored whatever the wallet holds.
    assert_eq!(
        chosen(MockSigner::with_remote_surface(), Remote).unwrap(),
        "remote"
    );
    assert_eq!(
        chosen(
            with_passkeys(MockSigner::with_remote_surface(), vec!["remote"]),
            Local
        )
        .unwrap(),
        "local"
    );
}

#[tokio::test]
async fn bare_root_redirects_while_ceremonies_remain_available_and_public_recovery_is_absent() {
    let remote = "https://abcdefghijklmnopqrstuv2345.relay.bloom.directory";
    let host = remote.strip_prefix("https://").unwrap();
    let broker = CeremonyBroker::new(Arc::new(MockSigner::with_remote_surface()));
    let remote_app = broker.for_remote_origin(remote).unwrap().router();
    for (app, expected_host) in [(remote_app, host), (broker.router(), "localhost:18734")] {
        for uri in ["/", "/?cap=untrusted"] {
            let root = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(header::HOST, expected_host)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(root.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                root.headers()[header::LOCATION],
                "https://bloom.directory/#"
            );
            assert!(
                root.into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .is_empty()
            );
        }
        let wrong_host = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::HOST, "unapproved.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_host.status(), StatusCode::FORBIDDEN);
        let resume = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ceremony/")
                    .header(header::HOST, expected_host)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resume.status(), StatusCode::OK);
        let public = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/recovery/bootstrap")
                    .header(header::HOST, expected_host)
                    .header(
                        header::ORIGIN,
                        if expected_host == host {
                            remote
                        } else {
                            "http://localhost:18734"
                        },
                    )
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("sec-fetch-site", "same-origin")
                    .body(Body::from(
                        r#"{"wallet_id":"candidate-wallet","recovery_id":"recovery-test"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(public.status(), StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn browser_recovery_completion_hides_distinct_signer_failures() {
    let mut responses = Vec::new();
    for code in [
        bloom_signer_api::ProtocolErrorCode::BackendInvalidRequest,
        bloom_signer_api::ProtocolErrorCode::UnauthenticatedPeer,
    ] {
        let signer = Arc::new(MockSigner {
            completion_error: Some(code),
            ..MockSigner::new()
        });
        let broker = CeremonyBroker::new(signer);
        let prepared = broker
            .prepare_custody(
                CustodyPrepareRequest {
                    surface: broker
                        .select_surface(bloom_broker_api::CeremonySurfaceSelection::Local)
                        .unwrap()
                        .reference(),
                    ceremony_kind: CeremonyKind::WalletRecovery,
                    custody_operation_id: operation("e1"),
                    wallet_id: Some(Token::new("candidate-wallet").unwrap()),
                    key_ref: None,
                    exact_terms_digest: digest("e2"),
                    expected_input_class: Token::new("recovery-factor-v1").unwrap(),
                    browser_output_recipient_key: None,
                    petal_key_scope: None,
                    legacy_passkey_migration: None,
                    wallet_seed_profile: None,
                    derivation_requests: Vec::new(),
                },
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis()
                    .try_into()
                    .unwrap(),
            )
            .unwrap();
        let app = broker.router();
        let token = url_token(&prepared.ceremony_url);
        let session = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/session")
                    .header(header::HOST, "localhost:18734")
                    .header("x-bloom-ceremony-token", &token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(session.status(), StatusCode::OK);
        let projection: serde_json::Value =
            serde_json::from_slice(&session.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let ceremony_id = projection["ceremony_id"].as_str().unwrap();
        let response = app.oneshot(Request::builder()
            .method("POST")
            .uri(format!("/api/session/{ceremony_id}/complete"))
            .header(header::HOST, "localhost:18734")
            .header(header::ORIGIN, "http://localhost:18734")
            .header("x-bloom-ceremony-token", token)
            .header(header::CONTENT_TYPE, "application/json")
            .header("sec-fetch-site", "same-origin")
            .body(Body::from(serde_json::json!({
                "proof": {"kind": "recovery_credential_change",
                    "new_credential_attestation": {
                        "credential_id": "Y3JlZA",
                        "client_data_json": "e30",
                        "attestation_object": "YXR0",
                        "transports": []
                    },
                    "new_credential_prf_assertion": null},
                "encrypted_input": null,
                "public_binding_digest": projection["signer_contribution"]["review_manifest_digest"]
            }).to_string())).unwrap()).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert!(!String::from_utf8_lossy(&body).contains("distinct internal"));
        responses.push(body);
    }
    assert_eq!(responses[0], responses[1]);
}

#[test]
fn explicit_cross_surface_prepare_binds_existing_origins_and_operation() {
    let now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let unavailable = CeremonyBroker::new(Arc::new(MockSigner::new()));
    let request = bloom_broker_api::CeremonyCrossSurfacePrepareRequest {
        operation_id: operation("dc"),
        wallet_id: Token::new("cross-wallet").unwrap(),
        destination: bloom_broker_api::CeremonySurfaceSelection::Remote,
    };
    let unavailable_error = unavailable
        .prepare_cross_surface(request.clone(), now_ms)
        .unwrap_err();
    assert_eq!(
        unavailable_error.code,
        ProtocolErrorCode::ServiceUnavailable,
        "{unavailable_error:?}"
    );

    let broker = CeremonyBroker::new(Arc::new(MockSigner::with_remote_surface()));
    let prepared = broker
        .prepare_cross_surface(request.clone(), now_ms)
        .unwrap();
    assert_eq!(prepared.operation_id, request.operation_id);
    assert_eq!(prepared.state, CeremonyState::AwaitingUser);
    assert!(
        prepared
            .destination_url
            .starts_with("https://abcdefghijklmnopqrstuv2345.relay.bloom.directory/ceremony/#cap=")
    );
    assert_eq!(
        broker
            .prepare_cross_surface(request.clone(), now_ms)
            .unwrap(),
        prepared
    );
    let mut changed = request;
    changed.destination = bloom_broker_api::CeremonySurfaceSelection::Local;
    assert_eq!(
        broker
            .prepare_cross_surface(changed, now_ms)
            .unwrap_err()
            .code,
        ProtocolErrorCode::OperationIdConflict
    );
    let status = broker.public_status(&prepared.operation_id).unwrap();
    assert_eq!(status.ceremony_id, prepared.ceremony_id);

    // `Default` resolves to the effective hosted surface like other ceremonies.
    let defaulted = bloom_broker_api::CeremonyCrossSurfacePrepareRequest {
        operation_id: operation("dd"),
        wallet_id: Token::new("default-wallet").unwrap(),
        destination: bloom_broker_api::CeremonySurfaceSelection::Default,
    };
    assert!(
        broker
            .prepare_cross_surface(defaulted, now_ms)
            .unwrap()
            .destination_url
            .starts_with("https://abcdefghijklmnopqrstuv2345.relay.bloom.directory/")
    );

    // A wallet with no passkey that could approve never reaches AWAITING_USER:
    // the refusal happens at prepare and leaves no ceremony behind.
    let broker = CeremonyBroker::new(Arc::new(MockSigner {
        passkey_surfaces: Vec::new(),
        ..MockSigner::with_remote_surface()
    }));
    let refused = bloom_broker_api::CeremonyCrossSurfacePrepareRequest {
        operation_id: operation("de"),
        wallet_id: Token::new("main").unwrap(),
        destination: bloom_broker_api::CeremonySurfaceSelection::Remote,
    };
    let error = broker.prepare_cross_surface(refused, now_ms).unwrap_err();
    assert_eq!(error.code, ProtocolErrorCode::ApprovalNotFound);
    assert!(
        error
            .message
            .contains("main has no active passkey that can approve"),
        "{error:?}"
    );
    assert!(broker.public_status(&operation("de")).is_err());
}

/// The local surface's persisted Signer identity keeps the shipping origin, so
/// a paired enrollment to `local` on a Broker with another ceremony port must
/// still mint, and serve, its link on that Broker's own origin.
#[tokio::test]
async fn local_cross_surface_enrollment_uses_the_configured_ceremony_port() {
    let (_v4, _v6, endpoint) = ephemeral_endpoint_pair();
    let now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let broker =
        CeremonyBroker::new_with_endpoint(Arc::new(MockSigner::with_remote_surface()), endpoint);
    let prepared = broker
        .prepare_cross_surface(
            bloom_broker_api::CeremonyCrossSurfacePrepareRequest {
                operation_id: operation("df"),
                wallet_id: Token::new("cross-wallet").unwrap(),
                destination: bloom_broker_api::CeremonySurfaceSelection::Local,
            },
            now_ms,
        )
        .unwrap();
    assert!(
        prepared
            .destination_url
            .starts_with(&format!("{}/ceremony/", endpoint.origin())),
        "{}",
        prepared.destination_url
    );
    assert_eq!(
        broker
            .public_status(&operation("df"))
            .unwrap()
            .ceremony_url
            .as_deref(),
        Some(prepared.destination_url.as_str())
    );
    let response = broker
        .clone()
        .router()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, endpoint.host())
                .header(
                    "x-bloom-ceremony-token",
                    url_token(&prepared.destination_url),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let projection: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        projection["cross_surface"]["destination_origin"],
        endpoint.origin()
    );
}

/// Design previews exist only in developer-harness builds. A build without
/// the harness serves no preview path at all.
#[cfg(not(feature = "triad-dev-harness"))]
#[tokio::test]
async fn previews_are_absent_without_the_developer_harness() {
    let broker = CeremonyBroker::new(Arc::new(MockSigner::new()));
    for path in ["/preview", "/preview/enso-swap", "/preview/tokens.json"] {
        let response = broker
            .router()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(header::HOST, "localhost:18734")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn assets_headers_host_origin_token_and_opaque_relay_are_enforced() {
    let signer = Arc::new(MockSigner::new());
    let broker = CeremonyBroker::new(signer.clone());
    let now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let prepared = prepare(
        &broker,
        operation("11"),
        Some(Token::new("wallet-2").unwrap()),
        now_ms,
    );
    let ceremony_id = broker
        .public_status(&operation("11"))
        .unwrap()
        .ceremony_id
        .to_string();
    let token = url_token(&prepared.ceremony_url);
    assert_eq!(token.len(), 43);
    assert!(!prepared.ceremony_url.contains(['?', '#']));
    let app = broker.router();

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/ceremony/{token}"))
                .header(header::HOST, "localhost:18734")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()["x-frame-options"], "DENY");
    assert_eq!(
        response.headers()[CEREMONY_OWNER_HEADER],
        CEREMONY_OWNER_VALUE
    );
    assert!(
        response
            .headers()
            .contains_key(header::CONTENT_SECURITY_POLICY)
    );
    let stylesheet = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/style.css")
                .header(header::HOST, "localhost:18734")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stylesheet.status(), StatusCode::OK);
    assert_eq!(
        stylesheet.headers()[header::CONTENT_TYPE],
        "text/css; charset=utf-8"
    );
    let stylesheet_body = stylesheet.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        stylesheet_body.as_ref(),
        include_bytes!("../src/ceremony_assets/style.css"),
        "the route must serve the complete compiled-in default stylesheet"
    );
    let logo = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/bloom-primary.svg")
                .header(header::HOST, "localhost:18734")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logo.status(), StatusCode::OK);
    assert_eq!(
        logo.headers()[header::CONTENT_TYPE],
        "image/svg+xml; charset=utf-8"
    );
    let logo_body = logo.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        logo_body.as_ref(),
        include_bytes!("../src/ceremony_assets/bloom-primary.svg")
    );
    // Bundled token artwork. Only the reviewed names exist, and the route is
    // a fixed match rather than a path lookup, so no other file is reachable
    // through it and a request for one is a plain 404.
    for (name, bytes) in [
        (
            "usdc.svg",
            include_bytes!("../src/ceremony_assets/tokens/usdc.svg").as_slice(),
        ),
        (
            "dai.svg",
            include_bytes!("../src/ceremony_assets/tokens/dai.svg").as_slice(),
        ),
    ] {
        let artwork = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/assets/tokens/{name}"))
                    .header(header::HOST, "localhost:18734")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(artwork.status(), StatusCode::OK, "{name} must be served");
        assert_eq!(
            artwork.headers()[header::CONTENT_TYPE],
            "image/svg+xml; charset=utf-8"
        );
        let body = artwork.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), bytes, "{name} must be the compiled-in file");
    }
    for name in [
        "unknown.svg",
        "0000000000000000000000000000000000000000000000000000000000000000.png",
        "usdc.svg.bak",
        "style.css",
        "..%2Fstyle.css",
        "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    ] {
        let refused = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/assets/tokens/{name}"))
                    .header(header::HOST, "localhost:18734")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            refused.status(),
            StatusCode::NOT_FOUND,
            "{name} must not resolve through the token artwork route"
        );
    }
    let manifest: serde_json::Value =
        serde_json::from_str(include_str!("../src/ceremony_assets/tokens/artwork.json")).unwrap();
    let pngs: std::collections::BTreeSet<_> = manifest["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["file"].as_str().filter(|name| name.ends_with(".png")))
        .collect();
    for name in pngs {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/assets/tokens/{name}"))
                    .header(header::HOST, "localhost:18734")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "missing bundled PNG {name}"
        );
        assert_eq!(response.headers()[header::CONTENT_TYPE], "image/png");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let expected = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("src/ceremony_assets/tokens/generated")
                .join(name),
        )
        .unwrap();
        assert_eq!(
            bytes.as_ref(),
            expected.as_slice(),
            "wrong bundled PNG {name}"
        );
    }
    let wrong_host_artwork = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/tokens/usdc.svg")
                .header(header::HOST, "attacker.invalid:18734")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        wrong_host_artwork.status(),
        StatusCode::FORBIDDEN,
        "token artwork must enforce the same Host check as every other asset"
    );

    let unknown_token = Base64UrlBytes::from_bytes(&[99; 32]);
    let unknown = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/ceremony/{}", unknown_token.encoded()))
                .header(header::HOST, "localhost:18734")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        unknown.status(),
        StatusCode::NOT_FOUND,
        "another local user cannot discover a ceremony without its 256-bit token"
    );

    for host in ["attacker.invalid:18734", "127.0.0.1:18734", "[::1]:18734"] {
        let wrong_host = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::HOST, host)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_host.status(), StatusCode::FORBIDDEN);
    }
    for origin in [
        "http://127.0.0.1:18734",
        "http://[::1]:18734",
        "http://attacker.invalid:18734",
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/session/{ceremony_id}/cancel"))
                    .header(header::HOST, "localhost:18734")
                    .header(header::ORIGIN, origin)
                    .header("x-bloom-ceremony-token", &token)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("sec-fetch-site", "same-origin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    let no_token = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/session/{ceremony_id}"))
                .header(header::HOST, "localhost:18734")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_token.status(), StatusCode::FORBIDDEN);

    let session_by_launch_token = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(session_by_launch_token.status(), StatusCode::OK);

    let session = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/session/{ceremony_id}"))
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(session.status(), StatusCode::OK);
    let session_json: serde_json::Value =
        serde_json::from_slice(&session.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(session_json["ceremony_kind"], "wallet_delete");
    assert!(session_json["challenges"][0]["challenge"].is_string());

    let body = serde_json::json!({
        "proof": {
            "kind": "assertion",
            "assertion": {
                "credential_id": "Y3JlZGVudGlhbA",
                "authenticator_data": "YXV0aA",
                "client_data_json": "e30",
                "signature": "c2ln",
                "user_handle": null
            }
        },
        "encrypted_input": {
            "kem_output": "a2Vt",
            "ciphertext": "Y2lwaGVydGV4dA"
        },
        "public_binding_digest": digest("33")
    });
    let missing_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/session/{ceremony_id}/complete"))
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", &token)
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_origin.status(), StatusCode::FORBIDDEN);

    let completed = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/session/{ceremony_id}/complete"))
                .header(header::HOST, "localhost:18734")
                .header(header::ORIGIN, "http://localhost:18734")
                .header("x-bloom-ceremony-token", &token)
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(completed.status(), StatusCode::OK);
    assert_eq!(signer.completions.load(Ordering::SeqCst), 1);
    assert_eq!(signer.cancellations.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn prebound_canonical_listener_is_a_fatal_no_fallback_failure() {
    let _guard = EPHEMERAL_PORT_GUARD.lock().await;
    let (held_v4, held_v6, endpoint) = ephemeral_endpoint_pair();
    // A second bind while the first pair is still held must fail; never
    // close-probe-and-assume.
    let error = CeremonyBroker::bind_canonical_loopback_for(endpoint)
        .map(|(v4, _)| v4)
        .unwrap_err();
    assert_eq!(error.code, ProtocolErrorCode::ServiceUnavailable);
    assert!(error.message.contains(&endpoint.port().to_string()));
    drop(held_v4);
    drop(held_v6);
}

#[test]
fn ceremony_endpoint_formats_host_origin_and_urls_without_sockets() {
    let default = CeremonyEndpoint::default();
    assert_eq!(default.port(), 18_734);
    assert_eq!(default.host(), "localhost:18734");
    assert_eq!(default.origin(), "http://localhost:18734");
    assert_eq!(default.addr_v4(), CEREMONY_ADDR_V4);
    let port80 = CeremonyEndpoint::new(80).unwrap();
    assert_eq!(port80.host(), "localhost");
    assert_eq!(port80.origin(), "http://localhost");
    assert!(CeremonyEndpoint::new(0).is_err());
    assert_eq!(CeremonyEndpoint::new(28_735).unwrap().port(), 28_735);
    // The hosted-relay upstream defaults to the installed port and moves with
    // configuration, so a second Triad can serve a relay surface beside it.
    assert_eq!(default.remote_upstream_port(), 18_735);
    assert_eq!(
        default.remote_upstream_addr(),
        "127.0.0.1:18735".parse().unwrap()
    );
    let candidate = CeremonyEndpoint::new(28_735)
        .unwrap()
        .with_remote_upstream_port(38_735)
        .unwrap();
    assert_eq!(candidate.remote_upstream_port(), 38_735);
    assert_eq!(
        candidate.remote_upstream_addr(),
        "127.0.0.1:38735".parse().unwrap()
    );
    assert_eq!(candidate.origin(), "http://localhost:28735");
    assert!(default.with_remote_upstream_port(0).is_err());
    assert!(
        CeremonyEndpoint::new(28_735)
            .unwrap()
            .with_remote_upstream_port(28_735)
            .is_err(),
        "the relay upstream must never share the ceremony port"
    );
    // Out-of-range JSON values never reach the endpoint: the protected
    // config declares `ceremony_port` and `remote_upstream_port` as
    // `Option<u16>`, so serde rejects non-integers and values above 65535
    // while parsing.
}

#[test]
fn login_session_disconnect_terminalizes_every_live_browser_session() {
    let signer = Arc::new(MockSigner::new());
    let broker = CeremonyBroker::new(signer.clone());
    let operation_id = operation("af");
    let wallet = Token::new("wallet-logout").unwrap();
    prepare(&broker, operation_id.clone(), Some(wallet.clone()), 10_000);

    broker.terminate_live_sessions(10_001).unwrap();

    let status = broker.public_status(&operation_id).unwrap();
    // Nobody refused: logout is cleanup, so it must not read as a cancel.
    assert_eq!(status.state, CeremonyState::Expired);
    assert!(status.ceremony_url.is_none());
    assert_eq!(signer.cancellations.load(Ordering::SeqCst), 1);
    prepare(&broker, operation("b0"), Some(wallet), 10_002);
}

#[tokio::test]
async fn paired_loopback_servers_validate_serve_both_families_and_shutdown() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let _guard = EPHEMERAL_PORT_GUARD.lock().await;
    let signer = Arc::new(MockSigner::new());
    // Select a free port (never 18734), then bind the pair through the
    // product helper. Retries on a lost race; the held-pair collision case
    // is covered by the prebound test above.
    let (broker, endpoint, v4, v6) = loop {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral IPv4");
        let port = probe.local_addr().expect("ephemeral port").port();
        drop(probe);
        if port == 0 || port == 18_734 {
            continue;
        }
        let endpoint = CeremonyEndpoint::new(port).expect("ephemeral port valid");
        match CeremonyBroker::bind_canonical_loopback_for(endpoint) {
            Ok((v4, v6)) => {
                break (
                    CeremonyBroker::new_with_endpoint(signer.clone(), endpoint),
                    endpoint,
                    v4,
                    v6,
                );
            }
            Err(error) if error.message.contains("already in use") => continue,
            Err(error) => panic!("bind ephemeral pair: {error}"),
        }
    };
    for (first, second) in [
        (
            std::net::TcpListener::bind("0.0.0.0:0").unwrap(),
            v6.try_clone().unwrap(),
        ),
        (
            v4.try_clone().unwrap(),
            std::net::TcpListener::bind("[::1]:0").unwrap(),
        ),
        (v6.try_clone().unwrap(), v4.try_clone().unwrap()),
    ] {
        assert_eq!(
            broker
                .clone()
                .serve_loopback_listeners_until(first, second, async {})
                .await
                .unwrap_err()
                .code,
            ProtocolErrorCode::ServiceUnavailable
        );
    }
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let server = broker.serve_loopback_listeners_until(v4, v6, async {
        let _ = stopped.await;
    });
    let client = async {
        let host = endpoint.host();
        for address in [
            endpoint.addr_v4().to_string(),
            endpoint.addr_v6().to_string(),
        ] {
            let mut stream = tokio::net::TcpStream::connect(&address).await.unwrap();
            stream
                .write_all(
                    format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).await.unwrap();
            assert!(
                response.starts_with("HTTP/1.1 303"),
                "{address}: {response}"
            );
        }
        stop.send(()).unwrap();
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (result, ()) = tokio::join!(server, client);
        result
    })
    .await
    .expect("paired listeners must not strand shutdown")
    .unwrap();
}

#[test]
fn ac18_forced_ceremony_audit_write_failure_rolls_back_session() {
    let directory = tempfile::tempdir().unwrap();
    let fail = Arc::new(AtomicBool::new(false));
    let journal = Arc::new(
        BrokerJournal::open(
            directory.path().join("journal.sqlite"),
            Arc::new(SwitchableAuditSigner(fail.clone())),
        )
        .unwrap(),
    );
    let signer = Arc::new(MockSigner::new());
    let broker = CeremonyBroker::open_with_manifest_signer_audited(
        directory.path().join("ceremonies.sqlite"),
        signer,
        Token::new("broker-review-key").unwrap(),
        SigningKey::from_bytes(&[7; 32]),
        journal.clone(),
        CeremonyLimits::default(),
    )
    .unwrap();
    let operation_id = operation("30");
    let request = CustodyPrepareRequest {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_kind: CeremonyKind::WalletDelete,
        custody_operation_id: operation_id.clone(),
        wallet_id: Some(Token::new("wallet-audit-rollback").unwrap()),
        key_ref: None,
        exact_terms_digest: digest("33"),
        expected_input_class: Token::new("policy-document").unwrap(),
        browser_output_recipient_key: None,
        petal_key_scope: None,
        legacy_passkey_migration: None,
        wallet_seed_profile: None,
        derivation_requests: Vec::new(),
    };

    fail.store(true, Ordering::SeqCst);
    assert!(broker.prepare_custody(request.clone(), 40_000).is_err());
    assert_eq!(broker.status(&operation_id), None);
    assert!(journal.audit_entries().unwrap().is_empty());

    fail.store(false, Ordering::SeqCst);
    broker.prepare_custody(request, 40_001).unwrap();
    assert_eq!(
        broker.status(&operation_id),
        Some(CeremonyState::AwaitingUser)
    );
    assert_eq!(journal.audit_entries().unwrap().len(), 1);

    fail.store(true, Ordering::SeqCst);
    assert!(broker.cancel(&operation_id, 40_002).is_err());
    assert_eq!(
        broker.status(&operation_id),
        Some(CeremonyState::AwaitingUser),
        "a failed session+journal transaction must not publish cancellation in memory"
    );
    assert_eq!(journal.audit_entries().unwrap().len(), 1);
}

#[test]
fn ac18_populated_ceremony_migration_is_atomic_idempotent_and_retains_source() {
    let directory = tempfile::tempdir().unwrap();
    let legacy_path = directory.path().join("legacy-ceremony.sqlite");
    let legacy_journal =
        Arc::new(BrokerJournal::open(&legacy_path, Arc::new(ServiceTestAuditSigner)).unwrap());
    let operation_id = operation("39");
    let legacy_broker = CeremonyBroker::open_with_manifest_signer_audited(
        &legacy_path,
        Arc::new(MockSigner::new()),
        Token::new("broker-review-key").unwrap(),
        SigningKey::from_bytes(&[7; 32]),
        legacy_journal,
        CeremonyLimits::default(),
    )
    .unwrap();
    legacy_broker
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletDelete,
                custody_operation_id: operation_id.clone(),
                wallet_id: Some(Token::new("wallet-migrated").unwrap()),
                key_ref: None,
                exact_terms_digest: digest("39"),
                expected_input_class: Token::new("policy-document").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: None,
                derivation_requests: Vec::new(),
            },
            50_000,
        )
        .unwrap();
    legacy_broker.cancel(&operation_id, 50_001).unwrap();
    drop(legacy_broker);
    let source = rusqlite::Connection::open(&legacy_path).unwrap();
    let source_jcs: String = source
        .query_row(
            "SELECT session_jcs FROM ceremony_sessions WHERE operation_id=?1",
            [operation_id.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    drop(source);

    let failed_target_path = directory.path().join("failed-target-journal.sqlite");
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
        CeremonyBroker::open(
            &legacy_path,
            Arc::new(MockSigner::new()),
            failed_journal.clone(),
        )
        .is_err()
    );
    let failed_target = rusqlite::Connection::open(&failed_target_path).unwrap();
    assert_eq!(
        failed_target
            .query_row("SELECT COUNT(*) FROM ceremony_sessions", [], |row| {
                row.get::<_, i64>(0)
            })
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
    let source = rusqlite::Connection::open(&legacy_path).unwrap();
    assert_eq!(
        source
            .query_row(
                "SELECT session_jcs FROM ceremony_sessions WHERE operation_id=?1",
                [operation_id.as_str()],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
        source_jcs
    );
    drop(source);
    drop(failed_target);
    drop(failed_journal);

    let target_path = directory.path().join("target-journal.sqlite");
    let target_journal =
        Arc::new(BrokerJournal::open(&target_path, Arc::new(ServiceTestAuditSigner)).unwrap());
    let migrated = CeremonyBroker::open(
        &legacy_path,
        Arc::new(MockSigner::new()),
        target_journal.clone(),
    )
    .unwrap();
    assert_eq!(
        migrated.status(&operation_id),
        Some(CeremonyState::Cancelled)
    );
    assert_eq!(
        target_journal
            .audit_entries()
            .unwrap()
            .iter()
            .filter(|entry| entry.event_type == "storage.ceremony_migrated")
            .count(),
        1
    );
    drop(migrated);
    let reopened = CeremonyBroker::open(
        &legacy_path,
        Arc::new(MockSigner::new()),
        target_journal.clone(),
    )
    .unwrap();
    assert_eq!(
        reopened.status(&operation_id),
        Some(CeremonyState::Cancelled)
    );
    assert_eq!(
        target_journal
            .audit_entries()
            .unwrap()
            .iter()
            .filter(|entry| entry.event_type == "storage.ceremony_migrated")
            .count(),
        1
    );
    let source = rusqlite::Connection::open(&legacy_path).unwrap();
    assert_eq!(
        source
            .query_row(
                "SELECT session_jcs FROM ceremony_sessions WHERE operation_id=?1",
                [operation_id.as_str()],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
        source_jcs
    );
    drop(source);

    let conflict_path = directory.path().join("conflict-ceremony.sqlite");
    std::fs::copy(&legacy_path, &conflict_path).unwrap();
    assert!(
        CeremonyBroker::open(
            &conflict_path,
            Arc::new(MockSigner::new()),
            target_journal.clone(),
        )
        .is_err()
    );
    let target = rusqlite::Connection::open(&target_path).unwrap();
    let marker: i64 = target
        .query_row(
            "SELECT COUNT(*) FROM broker_store_migrations WHERE source_kind='ceremony' AND source_path=?1",
            [conflict_path.to_string_lossy().as_ref()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(marker, 0);
}

fn open_ceremony_at(
    legacy_path: &std::path::Path,
    journal_path: &std::path::Path,
) -> Result<CeremonyBroker, ProtocolError> {
    let journal =
        Arc::new(BrokerJournal::open(journal_path, Arc::new(ServiceTestAuditSigner)).unwrap());
    CeremonyBroker::open(legacy_path, Arc::new(MockSigner::new()), journal)
}

/// Writes a legacy ceremony store holding one cancelled session and returns
/// that session's operation.
fn seed_legacy_ceremony_store(path: &std::path::Path) -> OperationId {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    // Older packages kept sessions in their own file. A broker whose journal
    // is that file writes real sessions there; the file then also holds the
    // journal's other tables, which the migration ignores.
    let journal = Arc::new(BrokerJournal::open(path, Arc::new(ServiceTestAuditSigner)).unwrap());
    let broker = CeremonyBroker::open_with_manifest_signer_audited(
        path,
        Arc::new(MockSigner::new()),
        Token::new("broker-review-key").unwrap(),
        SigningKey::from_bytes(&[7; 32]),
        journal,
        CeremonyLimits::default(),
    )
    .unwrap();
    let operation_id = operation("3a");
    broker
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletDelete,
                custody_operation_id: operation_id.clone(),
                wallet_id: Some(Token::new("wallet-legacy-store").unwrap()),
                key_ref: None,
                exact_terms_digest: digest("3a"),
                expected_input_class: Token::new("policy-document").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: None,
                derivation_requests: Vec::new(),
            },
            50_000,
        )
        .unwrap();
    broker.cancel(&operation_id, 50_001).unwrap();
    operation_id
}

/// Ceremony state lives in the journal; the legacy file is only a migration
/// source. Creating it puts an empty store exactly where someone debugging
/// ceremony state looks first.
#[test]
fn a_home_with_nothing_to_migrate_grows_no_legacy_ceremony_file() {
    let directory = tempfile::tempdir().unwrap();
    let legacy_path = directory.path().join("ceremonies.sqlite");

    let broker = open_ceremony_at(&legacy_path, &directory.path().join("journal.sqlite"))
        .expect("a fresh home opens");
    drop(broker);

    assert!(
        !legacy_path.exists(),
        "opening a fresh home must not create an empty legacy ceremony store"
    );
}

/// Legacy ceremony files with nothing to migrate open, and are left exactly
/// as they were, with no migration recorded. Every release before this one
/// gave the file an empty `ceremony_sessions` table, so that is the shape most
/// upgraded homes have; a file without the table, empty or not, has nothing
/// to migrate either.
#[test]
fn a_legacy_ceremony_file_without_sessions_is_left_untouched() {
    let directory = tempfile::tempdir().unwrap();
    fn older_release(path: &std::path::Path) {
        rusqlite::Connection::open(path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE ceremony_sessions (
                    ceremony_id TEXT PRIMARY KEY,
                    operation_id TEXT NOT NULL UNIQUE,
                    session_jcs TEXT NOT NULL
                );",
            )
            .unwrap();
    }
    fn other_tables(path: &std::path::Path) {
        rusqlite::Connection::open(path)
            .unwrap()
            .execute_batch("CREATE TABLE policies(wallet_id TEXT PRIMARY KEY);")
            .unwrap();
    }
    fn empty_file(path: &std::path::Path) {
        std::fs::write(path, b"").unwrap();
    }
    let shapes = [
        (
            "an older release's empty table",
            older_release as fn(&std::path::Path),
        ),
        ("a file with other tables only", other_tables),
        ("an empty file", empty_file),
    ];

    for (index, (shape, write)) in shapes.into_iter().enumerate() {
        let legacy_path = directory.path().join(format!("ceremonies-{index}.sqlite"));
        write(&legacy_path);
        let before = std::fs::read(&legacy_path).unwrap();
        let journal = Arc::new(
            BrokerJournal::open(
                directory.path().join(format!("journal-{index}.sqlite")),
                Arc::new(ServiceTestAuditSigner),
            )
            .unwrap(),
        );

        let broker =
            CeremonyBroker::open(&legacy_path, Arc::new(MockSigner::new()), journal.clone())
                .unwrap_or_else(|error| panic!("{shape} means nothing to migrate: {error}"));
        drop(broker);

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
                .any(|entry| entry.event_type == "storage.ceremony_migrated"),
            "{shape} must not record a migration"
        );
    }
}

/// A legacy store reached through a symlink whose target is missing is not
/// "nothing to migrate": the entry is there, its sessions are not. The
/// target's directory exists, as for a mounted volume whose file is gone, so
/// an open that could create would succeed and leave an empty store there.
#[test]
fn a_dangling_legacy_ceremony_symlink_fails_startup_and_creates_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let legacy_path = directory.path().join("ceremonies.sqlite");
    let volume = directory.path().join("mounted-volume");
    std::fs::create_dir(&volume).unwrap();
    let target = volume.join("ceremonies.sqlite");
    std::os::unix::fs::symlink(&target, &legacy_path).unwrap();

    let error = open_ceremony_at(&legacy_path, &directory.path().join("journal.sqlite"))
        .err()
        .expect("a dangling legacy ceremony symlink must fail startup");
    assert!(
        error.to_string().contains("ceremonies.sqlite"),
        "the error must name the legacy store: {error}"
    );
    assert!(
        !target.exists(),
        "a missing target must not be created by the open"
    );
}

/// A missing directory in the configured path, or a path that cannot be
/// inspected because a component is a file or a symlink loop, cannot be read
/// as a home with nothing to migrate.
#[test]
fn an_unreachable_legacy_ceremony_path_fails_startup() {
    let directory = tempfile::tempdir().unwrap();
    let plain_file = directory.path().join("plain-file");
    std::fs::write(&plain_file, b"not a directory").unwrap();
    let looping = directory.path().join("loop");
    std::os::unix::fs::symlink(&looping, &looping).unwrap();

    for (index, (parent, expected)) in [
        (
            directory.path().join("no-such-dir"),
            "cannot read the legacy ceremony store's directory",
        ),
        (plain_file, "cannot tell whether the legacy ceremony store"),
        (looping, "cannot tell whether the legacy ceremony store"),
    ]
    .into_iter()
    .enumerate()
    {
        let legacy_path = parent.join("ceremonies.sqlite");
        let journal_path = directory.path().join(format!("journal-{index}.sqlite"));
        let error = open_ceremony_at(&legacy_path, &journal_path)
            .err()
            .unwrap_or_else(|| panic!("{} must fail startup", legacy_path.display()));
        assert!(error.to_string().contains(expected), "{error}");
    }
    assert!(!directory.path().join("no-such-dir").exists());
}

/// A directory the Broker may not search hides whether a store is there, so
/// startup fails rather than reading the store as absent. Root can search any
/// directory, so the case cannot be set up as root and is skipped there.
#[test]
fn a_legacy_ceremony_store_in_an_unsearchable_directory_fails_startup() {
    use std::os::unix::fs::PermissionsExt as _;
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: root can search a mode 000 directory");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let locked = directory.path().join("locked");
    std::fs::create_dir(&locked).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

    let result = open_ceremony_at(
        &locked.join("ceremonies.sqlite"),
        &directory.path().join("journal.sqlite"),
    );
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();

    let error = result
        .err()
        .expect("a legacy store in an unsearchable directory must fail startup");
    assert!(
        error
            .to_string()
            .contains("cannot tell whether the legacy ceremony store"),
        "{error}"
    );
}

/// A populated legacy store behind a live symlink, in a directory whose name
/// is URI syntax for the migration's `file:` attach or would be rewritten by a
/// form-style encoder, still has its sessions carried over.
#[test]
fn a_legacy_ceremony_store_behind_a_symlink_at_an_unusual_path_is_migrated() {
    let directory = tempfile::tempdir().unwrap();
    let target = directory
        .path()
        .join("volume %41?#+é dir")
        .join("ceremonies.sqlite");
    let operation_id = seed_legacy_ceremony_store(&target);
    let legacy_path = directory.path().join("ceremonies.sqlite");
    std::os::unix::fs::symlink(&target, &legacy_path).unwrap();

    let migrated = open_ceremony_at(&legacy_path, &directory.path().join("journal.sqlite"))
        .expect("a legacy store behind a live symlink must open");
    assert_eq!(
        migrated.status(&operation_id),
        Some(CeremonyState::Cancelled),
        "the legacy session must be carried over"
    );
}

#[test]
fn schema1_release_state_migrates_pending_and_preserves_completed_receipt() {
    const SCHEMA1_BROKER_COMMIT: &str = "dd2add2b9d41540521d08c77d19fb467a2d8029e";
    const FIXTURE_SHA256: &str = "27772833a792ddcfb1d1493fa56bd6c7efdd06bcbc2b12edd749aea2dc8bb825";
    let directory = tempfile::tempdir().unwrap();
    let journal_path = directory.path().join("broker-journal.sqlite");
    let fixture = fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/schema1/broker-journal.sqlite"
    ))
    .unwrap();
    assert_eq!(hex::encode(sha2::Sha256::digest(&fixture)), FIXTURE_SHA256);
    fs::write(&journal_path, fixture).unwrap();

    let source = rusqlite::Connection::open(&journal_path).unwrap();
    assert_eq!(
        source
            .pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        source
            .query_row("SELECT COUNT(*) FROM policies", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        1,
        "the {SCHEMA1_BROKER_COMMIT} fixture must remain populated authority state"
    );
    let completed_jcs_before: String = source
        .query_row(
            "SELECT session_jcs FROM ceremony_sessions WHERE operation_id=?1",
            [operation("e1").as_str()],
            |row| row.get(0),
        )
        .unwrap();
    drop(source);

    let journal =
        Arc::new(BrokerJournal::open(&journal_path, Arc::new(ServiceTestAuditSigner)).unwrap());
    let authority = BrokerAuthority::open(
        directory.path().join("authority.sqlite"),
        journal.clone(),
        BTreeMap::new(),
        Token::new("installer-key").unwrap(),
        SigningKey::from_bytes(&[5; 32]).verifying_key(),
        Token::new("signer-ceremony-key").unwrap(),
        SigningKey::from_bytes(&[9; 32]).verifying_key(),
        Token::new("signer-revocation-key").unwrap(),
        SigningKey::from_bytes(&[4; 32]).verifying_key(),
        AssuranceRegistry::compiled(Vec::new()).unwrap(),
    )
    .unwrap();
    let policy = authority
        .policy_snapshot(&Token::new("quiet-lilac").unwrap())
        .expect("current startup must preserve schema-1 authority state");
    assert_eq!(policy.wallet_id.as_str(), "quiet-lilac");

    let pending_operation = operation("31");
    let completed_operation = operation("e1");
    let signer = Arc::new(MockSigner::new());
    signer.pending.lock().insert(pending_operation.clone());
    let migrated = CeremonyBroker::open(
        directory.path().join("ceremony.sqlite"),
        signer.clone(),
        journal.clone(),
    )
    .unwrap();
    assert_eq!(signer.cancellations.load(Ordering::SeqCst), 1);
    assert_eq!(
        migrated.status(&pending_operation),
        Some(CeremonyState::Expired),
        "a schema-1 pending operation must be invalidated during current startup"
    );
    assert!(
        migrated
            .public_status(&pending_operation)
            .unwrap()
            .ceremony_url
            .is_none(),
        "migration must not revive the old browser capability"
    );
    assert!(matches!(
        try_prepare(
            &migrated,
            pending_operation.clone(),
            Some(Token::new("schema1-pending-wallet").unwrap()),
            60_000,
        )
        .unwrap_err()
        .code,
        ProtocolErrorCode::CeremonyReplay | ProtocolErrorCode::OperationIdConflict
    ));
    assert_eq!(
        migrated.status(&completed_operation),
        Some(CeremonyState::Completed)
    );
    let receipt_digest = migrated
        .public_status(&completed_operation)
        .unwrap()
        .receipt_digest
        .expect("schema-1 completed receipt digest must survive migration");
    drop(migrated);

    let reopened = CeremonyBroker::open(
        directory.path().join("ceremony.sqlite"),
        Arc::new(MockSigner::new()),
        journal,
    )
    .unwrap();
    assert_eq!(
        reopened
            .public_status(&completed_operation)
            .unwrap()
            .receipt_digest,
        Some(receipt_digest),
        "receipt identity must remain stable after the migrated store reopens"
    );
    let migrated_store = rusqlite::Connection::open(&journal_path).unwrap();
    assert_eq!(
        migrated_store
            .pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))
            .unwrap(),
        3
    );
    let completed_jcs_after: String = migrated_store
        .query_row(
            "SELECT session_jcs FROM ceremony_sessions WHERE operation_id=?1",
            [completed_operation.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        completed_jcs_after, completed_jcs_before,
        "migration must retain the exact signed completed projection"
    );
}

#[test]
fn schema1_receipt_reconciliation_preserves_committed_and_awaiting_delivery() {
    let completed_operation = operation("e1");
    let fixture = fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/schema1/broker-journal.sqlite"
    ))
    .unwrap();
    let prepare = |state: &str, expires_at_ms: Option<u64>| {
        let directory = tempfile::tempdir().unwrap();
        let journal_path = directory.path().join("broker-journal.sqlite");
        fs::write(&journal_path, &fixture).unwrap();
        let database = rusqlite::Connection::open(&journal_path).unwrap();
        let completed_jcs: String = database
            .query_row(
                "SELECT session_jcs FROM ceremony_sessions WHERE operation_id=?1",
                [completed_operation.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        let completed_value: serde_json::Value = serde_json::from_str(&completed_jcs).unwrap();
        assert!(completed_value["projection"]["signer_contribution"]["surface"].is_null());
        let receipt_value = completed_value["terminal_result"].clone();
        let receipt: CustodyResult = serde_json::from_value(receipt_value.clone()).unwrap();
        database
            .execute(
                "UPDATE ceremony_sessions
                 SET session_jcs=json_set(session_jcs, '$.state', ?1, '$.terminal_at_ms', NULL)
                 WHERE operation_id=?2",
                [state, completed_operation.as_str()],
            )
            .unwrap();
        if let Some(expires_at_ms) = expires_at_ms {
            database
                .execute(
                    "UPDATE ceremony_sessions
                     SET session_jcs=json_set(session_jcs, '$.expires_at_ms', ?1)
                     WHERE operation_id=?2",
                    rusqlite::params![expires_at_ms as i64, completed_operation.as_str()],
                )
                .unwrap();
        }
        drop(database);
        (directory, journal_path, receipt_value, receipt)
    };

    let (commit_directory, commit_path, receipt_value, receipt) = prepare("VERIFYING", None);
    let journal =
        Arc::new(BrokerJournal::open(&commit_path, Arc::new(ServiceTestAuditSigner)).unwrap());
    let signer = Arc::new(MockSigner::new());
    *signer.completed_custody.lock() = Some((completed_operation.clone(), receipt));
    let committed = CeremonyBroker::open(
        commit_directory.path().join("ceremony.sqlite"),
        signer.clone(),
        journal,
    )
    .unwrap();
    assert_eq!(signer.cancellations.load(Ordering::SeqCst), 0);
    assert_eq!(
        committed.status(&completed_operation),
        Some(CeremonyState::WalletCommitted),
        "a Signer receipt committed before Broker persistence must be recovered"
    );
    drop(committed);

    let committed_store = rusqlite::Connection::open(&commit_path).unwrap();
    let committed_jcs: String = committed_store
        .query_row(
            "SELECT session_jcs FROM ceremony_sessions WHERE operation_id=?1",
            [completed_operation.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&committed_jcs).unwrap()["terminal_result"],
        receipt_value,
        "reconciliation must retain the exact schema-1 receipt"
    );
    drop(committed_store);

    let (wallet_directory, wallet_path, wallet_receipt_value, wallet_receipt) =
        prepare("WALLET_COMMITTED", None);
    let wallet_journal =
        Arc::new(BrokerJournal::open(&wallet_path, Arc::new(ServiceTestAuditSigner)).unwrap());
    let wallet_signer = Arc::new(MockSigner::new());
    *wallet_signer.completed_custody.lock() = Some((completed_operation.clone(), wallet_receipt));
    let wallet = CeremonyBroker::open(
        wallet_directory.path().join("ceremony.sqlite"),
        wallet_signer.clone(),
        wallet_journal,
    )
    .unwrap();
    assert_eq!(wallet_signer.cancellations.load(Ordering::SeqCst), 0);
    assert_eq!(
        wallet.status(&completed_operation),
        Some(CeremonyState::WalletCommitted)
    );
    let wallet_jcs: String = rusqlite::Connection::open(&wallet_path)
        .unwrap()
        .query_row(
            "SELECT session_jcs FROM ceremony_sessions WHERE operation_id=?1",
            [completed_operation.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&wallet_jcs).unwrap()["terminal_result"],
        wallet_receipt_value
    );

    let (awaiting_directory, awaiting_path, awaiting_receipt_value, awaiting_receipt) =
        prepare("AWAITING_RECOVERY_ACK", Some(9_999_999_999_999));
    let awaiting_journal =
        Arc::new(BrokerJournal::open(&awaiting_path, Arc::new(ServiceTestAuditSigner)).unwrap());
    let awaiting_signer = Arc::new(MockSigner::new());
    *awaiting_signer.completed_custody.lock() =
        Some((completed_operation.clone(), awaiting_receipt));
    let awaiting = CeremonyBroker::open(
        awaiting_directory.path().join("ceremony.sqlite"),
        awaiting_signer.clone(),
        awaiting_journal,
    )
    .unwrap();
    assert_eq!(awaiting_signer.cancellations.load(Ordering::SeqCst), 0);
    assert_eq!(
        awaiting.status(&completed_operation),
        Some(CeremonyState::AwaitingRecoveryAck),
        "an undelivered schema-1 receipt must remain available after startup"
    );
    assert!(
        awaiting
            .public_status(&completed_operation)
            .unwrap()
            .receipt_digest
            .is_some()
    );
    let awaiting_jcs: String = rusqlite::Connection::open(&awaiting_path)
        .unwrap()
        .query_row(
            "SELECT session_jcs FROM ceremony_sessions WHERE operation_id=?1",
            [completed_operation.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&awaiting_jcs).unwrap()["terminal_result"],
        awaiting_receipt_value
    );
}

#[test]
fn ac18_ceremony_status_survives_latched_audit_tamper_while_new_sessions_fail() {
    let directory = tempfile::tempdir().unwrap();
    let journal_path = directory.path().join("journal.sqlite");
    let ceremony_path = directory.path().join("ceremonies.sqlite");
    let journal =
        Arc::new(BrokerJournal::open(&journal_path, Arc::new(ServiceTestAuditSigner)).unwrap());
    let broker = CeremonyBroker::open_with_manifest_signer_audited(
        &ceremony_path,
        Arc::new(MockSigner::new()),
        Token::new("broker-review-key").unwrap(),
        SigningKey::from_bytes(&[7; 32]),
        journal,
        CeremonyLimits::default(),
    )
    .unwrap();
    let existing_operation = operation("39");
    prepare(
        &broker,
        existing_operation.clone(),
        Some(Token::new("wallet-audit-status").unwrap()),
        41_000,
    );
    drop(broker);

    rusqlite::Connection::open(&journal_path)
        .unwrap()
        .execute(
            "UPDATE audit_chain SET payload_jcs='{}' WHERE sequence=0",
            [],
        )
        .unwrap();
    let degraded_journal =
        Arc::new(BrokerJournal::open(&journal_path, Arc::new(ServiceTestAuditSigner)).unwrap());
    assert!(degraded_journal.audit_degraded());
    let restarted = CeremonyBroker::open_with_manifest_signer_audited(
        &ceremony_path,
        Arc::new(MockSigner::new()),
        Token::new("broker-review-key").unwrap(),
        SigningKey::from_bytes(&[7; 32]),
        degraded_journal,
        CeremonyLimits::default(),
    )
    .unwrap();
    assert_eq!(
        restarted.status(&existing_operation),
        Some(CeremonyState::AwaitingUser)
    );
    assert!(
        restarted
            .prepare_custody(
                CustodyPrepareRequest {
                    surface: bloom_signer_api::legacy_local_surface(),
                    ceremony_kind: CeremonyKind::WalletDelete,
                    custody_operation_id: operation("3a"),
                    wallet_id: Some(Token::new("wallet-audit-new").unwrap()),
                    key_ref: None,
                    exact_terms_digest: digest("33"),
                    expected_input_class: Token::new("policy-document").unwrap(),
                    browser_output_recipient_key: None,
                    petal_key_scope: None,
                    legacy_passkey_migration: None,
                    wallet_seed_profile: None,
                    derivation_requests: Vec::new(),
                },
                41_001,
            )
            .is_err()
    );
}

#[test]
fn restart_expires_nonterminal_session_and_persists_only_token_hash() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("ceremonies.sqlite");
    let signer = Arc::new(MockSigner::new());
    let journal = Arc::new(BrokerJournal::open(&path, Arc::new(ServiceTestAuditSigner)).unwrap());
    let broker = CeremonyBroker::open(&path, signer.clone(), journal.clone()).unwrap();
    let prepared = prepare(
        &broker,
        operation("31"),
        Some(Token::new("wallet-restart").unwrap()),
        50_000,
    );
    let token = url_token(&prepared.ceremony_url);
    drop(broker);

    let bytes = std::fs::read(&path).unwrap();
    assert!(
        !bytes
            .windows(token.len())
            .any(|window| window == token.as_bytes()),
        "launch token plaintext must not be durable"
    );

    let restarted = CeremonyBroker::open(&path, signer.clone(), journal).unwrap();
    assert_eq!(signer.cancellations.load(Ordering::SeqCst), 1);
    assert_eq!(
        restarted.status(&operation("31")),
        Some(CeremonyState::Expired)
    );
    let error = restarted
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletDelete,
                custody_operation_id: operation("31"),
                wallet_id: Some(Token::new("wallet-restart").unwrap()),
                key_ref: None,
                exact_terms_digest: digest("33"),
                expected_input_class: Token::new("policy-document").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: None,
                derivation_requests: Vec::new(),
            },
            50_001,
        )
        .unwrap_err();
    assert_eq!(error.code, ProtocolErrorCode::CeremonyReplay);
}

/// A stale WebAuthn signature counter is rejected as `UnauthenticatedPeer`
/// while the Signer keeps its operation pending, so Broker must cancel that
/// operation before the session may become terminal. When the cancel itself
/// fails the browser still gets the structured rejection, the session stays
/// nonterminal so a later sweep or restart retries the cancel, and only the
/// successful retry burns the launch token and frees the wallet.
#[tokio::test]
async fn rejected_proof_stays_verifying_until_a_retried_cancel_releases_the_signer() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("ceremonies.sqlite");
    let signer = Arc::new(MockSigner::rejecting_proof(true));
    let journal = Arc::new(BrokerJournal::open(&path, Arc::new(ServiceTestAuditSigner)).unwrap());
    let broker = CeremonyBroker::open(&path, signer.clone(), journal.clone()).unwrap();
    let wallet = Token::new("wallet-stale-counter").unwrap();
    // The browser completion path stamps itself from the real clock, so the
    // session has to be staged against it to still be live when it posts.
    let now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let prepared = prepare(&broker, operation("41"), Some(wallet.clone()), now_ms);
    let ceremony_id = broker
        .public_status(&operation("41"))
        .unwrap()
        .ceremony_id
        .to_string();
    let token = url_token(&prepared.ceremony_url);
    let app = broker.router();
    let body = serde_json::json!({
        "proof": {
            "kind": "assertion",
            "assertion": {
                "credential_id": "Y3JlZGVudGlhbA",
                "authenticator_data": "YXV0aA",
                "client_data_json": "e30",
                "signature": "c2ln",
                "user_handle": null
            }
        },
        "encrypted_input": {
            "kem_output": "a2Vt",
            "ciphertext": "Y2lwaGVydGV4dA"
        },
        "public_binding_digest": digest("33")
    });

    let rejected = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/session/{ceremony_id}/complete"))
                .header(header::HOST, "localhost:18734")
                .header(header::ORIGIN, "http://localhost:18734")
                .header("x-bloom-ceremony-token", &token)
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    // Deserialising through `ProtocolError` also proves the rejection kept its
    // real retry and durable-effect contract rather than an empty failure.
    let error: ProtocolError =
        serde_json::from_slice(&rejected.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(error.code, ProtocolErrorCode::UnauthenticatedPeer);
    assert_eq!(error.message, "stale webauthn signature counter");
    assert_eq!(signer.completions.load(Ordering::SeqCst), 0);
    assert_eq!(
        signer.cancellations.load(Ordering::SeqCst),
        1,
        "the rejected proof has to release the still-pending Signer operation"
    );
    assert_eq!(
        broker.status(&operation("41")),
        Some(CeremonyState::Verifying),
        "a failed cancel must leave the session nonterminal so the cancel is retried"
    );
    let live = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        live.status(),
        StatusCode::OK,
        "a nonterminal session keeps its launch token usable"
    );

    let sweep = broker.expire_sessions(now_ms + 10_001).unwrap_err();
    assert_eq!(sweep.code, ProtocolErrorCode::ServiceUnavailable);
    assert_eq!(signer.cancellations.load(Ordering::SeqCst), 2);
    assert_eq!(
        broker.status(&operation("41")),
        Some(CeremonyState::Verifying),
        "an expiry sweep that cannot reach the Signer must not strand the operation"
    );

    signer.restore_cancellation();
    drop(app);
    drop(broker);
    let restarted = CeremonyBroker::open(&path, signer.clone(), journal).unwrap();
    assert_eq!(
        signer.cancellations.load(Ordering::SeqCst),
        3,
        "restart reconciliation retries the cancel the browser path could not complete"
    );
    assert_eq!(
        restarted.status(&operation("41")),
        Some(CeremonyState::Expired)
    );
    let public = restarted.public_status(&operation("41")).unwrap();
    assert_eq!(public.state, CeremonyState::Expired);
    assert!(
        public.ceremony_url.is_none(),
        "a terminal session must not hand out a ceremony URL"
    );
    let burned = restarted
        .router()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        burned.status(),
        StatusCode::FORBIDDEN,
        "terminalising burns the token hash, so the launch token stops authorising"
    );
    assert!(
        !std::fs::read(&path)
            .unwrap()
            .windows(token.len())
            .any(|window| window == token.as_bytes()),
        "launch token plaintext must not be durable"
    );

    // The released Signer operation no longer holds the wallet, so the owner
    // can stage a fresh ceremony with a token unrelated to the burned one.
    let fresh = prepare(&restarted, operation("42"), Some(wallet), now_ms + 13_000);
    assert_eq!(
        restarted.status(&operation("42")),
        Some(CeremonyState::AwaitingUser)
    );
    assert_ne!(url_token(&fresh.ceremony_url), token);
}

#[test]
fn rolling_creation_limits_survive_terminal_sessions_and_bound_anonymous_registration() {
    let signer = Arc::new(MockSigner::new());
    let broker = CeremonyBroker::new(signer);
    let wallet = Token::new("wallet-rate-bound").unwrap();
    // Twelve creations spread across the compiled five-minute window, each
    // cancelled at once: a terminal session keeps occupying the slot it
    // consumed, so cancelling cannot be used to mint extra creations.
    for index in 0..12_u8 {
        let now_ms = 1_000 + u64::from(index) * 20_000;
        let operation_id = operation(&format!("{index:02x}"));
        prepare(&broker, operation_id.clone(), Some(wallet.clone()), now_ms);
        broker.cancel(&operation_id, now_ms).unwrap();
    }
    let error = try_prepare(&broker, operation("f1"), Some(wallet.clone()), 240_000).unwrap_err();
    // The oldest counted creation is at 1_000, so a wallet slot frees at
    // 301_000: 61_000 ms after the rejected attempt.
    assert_retry_contract(&error, 61_000, 12, 300_000);

    for index in 0..4_u8 {
        let operation_id = operation(&format!("a{index}"));
        try_register(
            &broker,
            operation_id.clone(),
            Token::new(format!("wallet-a{index}")).unwrap(),
            500_000 + u64::from(index),
        )
        .unwrap();
        broker
            .cancel(&operation_id, 500_000 + u64::from(index))
            .unwrap();
    }
    let error = try_register(
        &broker,
        operation("af"),
        Token::new("wallet-af").unwrap(),
        500_010,
    )
    .unwrap_err();
    // The anonymous class has its own tighter quota and its own hint, taken
    // from the oldest of the four registrations rather than from the wallet
    // creations that preceded them.
    assert_retry_contract(&error, 299_990, 4, 300_000);

    // The wallet quota is unchanged by the anonymous traffic: once the window
    // has rolled past all twelve creations, the same wallet is admitted again.
    prepare(&broker, operation("f2"), Some(wallet), 522_000);
}

#[test]
fn configured_ceremony_limits_replace_the_defaults_for_every_admission_class() {
    let limits = CeremonyLimits::new(2, 60_000, 3, 2).unwrap();
    let broker = CeremonyBroker::new_with_limits(Arc::new(MockSigner::new()), limits);
    assert_eq!(broker.limits(), limits);

    // Concurrency is the configured 2, not the compiled 16, and it carries no
    // retry hint: nothing ages out on a schedule, only when a ceremony ends.
    prepare(
        &broker,
        operation("e0"),
        Some(Token::new("wallet-live-0").unwrap()),
        1_000,
    );
    prepare(
        &broker,
        operation("e1"),
        Some(Token::new("wallet-live-1").unwrap()),
        2_000,
    );
    let error = try_prepare(
        &broker,
        operation("e2"),
        Some(Token::new("wallet-live-2").unwrap()),
        3_000,
    )
    .unwrap_err();
    assert_eq!(error.code, ProtocolErrorCode::QuotaExceeded);
    assert_eq!(
        error.message,
        "Broker ceremony concurrency quota is exhausted"
    );
    assert!(error.rate_limit.is_none());
    broker.cancel(&operation("e0"), 3_000).unwrap();
    broker.cancel(&operation("e1"), 3_000).unwrap();

    // The configured per-wallet quota of 3 in a 60-second window binds well
    // before the compiled default of 12 in five minutes would.
    let wallet = Token::new("wallet-configured").unwrap();
    for (index, now_ms) in [10_000_u64, 25_000, 41_000].into_iter().enumerate() {
        let operation_id = operation(&format!("f{index}"));
        prepare(&broker, operation_id.clone(), Some(wallet.clone()), now_ms);
        broker.cancel(&operation_id, now_ms).unwrap();
    }
    let error = try_prepare(&broker, operation("fa"), Some(wallet.clone()), 50_000).unwrap_err();
    assert_retry_contract(&error, 20_000, 3, 60_000);

    // The configured anonymous quota of 2 is tighter still, and reports its
    // own limit and window rather than the wallet quota's.
    for index in 0..2_u8 {
        let operation_id = operation(&format!("c{index}"));
        try_register(
            &broker,
            operation_id.clone(),
            Token::new(format!("wallet-anon-{index}")).unwrap(),
            51_000 + u64::from(index) * 1_000,
        )
        .unwrap();
        broker
            .cancel(&operation_id, 51_000 + u64::from(index) * 1_000)
            .unwrap();
    }
    let error = try_register(
        &broker,
        operation("cf"),
        Token::new("wallet-anon-f").unwrap(),
        53_000,
    )
    .unwrap_err();
    assert_retry_contract(&error, 58_000, 2, 60_000);
}

#[test]
fn concurrent_prepares_cannot_oversubscribe_the_configured_session_limit() {
    let (signer, events, release_first) = MockSigner::blocking_first_custody();
    let signer = Arc::new(signer);
    let limits = CeremonyLimits::new(1, 60_000, 12, 4).unwrap();
    let broker = CeremonyBroker::new_with_limits(signer.clone(), limits);

    let first_broker = broker.clone();
    let first = std::thread::spawn(move || {
        try_prepare(
            &first_broker,
            operation("d0"),
            Some(Token::new("wallet-concurrent-0").unwrap()),
            1_000,
        )
    });
    assert_eq!(
        events
            .recv_timeout(std::time::Duration::from_secs(1))
            .unwrap(),
        0
    );

    let second_broker = broker.clone();
    let second = std::thread::spawn(move || {
        try_prepare(
            &second_broker,
            operation("d1"),
            Some(Token::new("wallet-concurrent-1").unwrap()),
            1_000,
        )
    });

    // While the first prepare is blocked inside Signer, the second must remain
    // behind Broker's admission decision rather than reaching Signer too.
    let second_reached_signer = events
        .recv_timeout(std::time::Duration::from_secs(1))
        .is_ok();
    release_first.send(()).unwrap();

    assert!(first.join().unwrap().is_ok());
    let second_error = second.join().unwrap().unwrap_err();
    assert_eq!(second_error.code, ProtocolErrorCode::QuotaExceeded);
    assert!(!second_reached_signer);
    assert_eq!(signer.custody_preparations.load(Ordering::SeqCst), 1);
}

#[test]
fn rolling_quota_retry_hint_names_the_blocking_creation_and_clears_at_the_boundary() {
    let defaults = CeremonyLimits::default();
    let limits = CeremonyLimits::new(
        defaults.maximum_concurrent_sessions(),
        60_000,
        3,
        defaults.maximum_anonymous_registrations(),
    )
    .unwrap();
    let broker = CeremonyBroker::new_with_limits(Arc::new(MockSigner::new()), limits);
    let wallet = Token::new("wallet-boundary").unwrap();
    // Three creations at distinct, unevenly spaced timestamps: the hint must
    // track the creation whose expiry frees the next slot — here, with the
    // quota exactly at capacity, the oldest — not the newest and not an
    // average.
    for (index, now_ms) in [10_000_u64, 25_000, 41_000].into_iter().enumerate() {
        let operation_id = operation(&format!("{index:02x}"));
        prepare(&broker, operation_id.clone(), Some(wallet.clone()), now_ms);
        broker.cancel(&operation_id, now_ms).unwrap();
    }

    // The blocking creation is the one at 10_000, so the slot frees at 70_000
    // however late in the window the caller asks.
    let error = try_prepare(&broker, operation("b1"), Some(wallet.clone()), 50_000).unwrap_err();
    assert_retry_contract(&error, 20_000, 3, 60_000);
    let error = try_prepare(&broker, operation("b2"), Some(wallet.clone()), 69_999).unwrap_err();
    assert_retry_contract(&error, 1, 3, 60_000);

    // Waiting exactly the advertised hint is enough: the contract is exact,
    // so an honest caller never has to guess an extra margin.
    prepare(&broker, operation("b3"), Some(wallet.clone()), 70_000);
    broker.cancel(&operation("b3"), 70_000).unwrap();

    // That admission consumed the freed slot, and the quota is now held by the
    // creation at 25_000, which frees at 85_000.
    let error = try_prepare(&broker, operation("b4"), Some(wallet), 71_000).unwrap_err();
    assert_retry_contract(&error, 14_000, 3, 60_000);
}

#[test]
fn zero_effective_time_fails_closed_before_anonymous_creation_quota() {
    let signer = Arc::new(MockSigner::new());
    let broker = CeremonyBroker::new(signer);
    for index in 0..4_u8 {
        let operation_id = operation(&format!("b{index}"));
        broker
            .prepare_custody(
                CustodyPrepareRequest {
                    surface: bloom_signer_api::legacy_local_surface(),
                    ceremony_kind: CeremonyKind::WalletRegistration,
                    custody_operation_id: operation_id.clone(),
                    wallet_id: Some(Token::new(format!("wallet-b{index}")).unwrap()),
                    key_ref: None,
                    exact_terms_digest: digest("34"),
                    expected_input_class: Token::new("passkey-prf").unwrap(),
                    browser_output_recipient_key: None,
                    petal_key_scope: None,
                    legacy_passkey_migration: None,
                    wallet_seed_profile: Some(
                        bloom_signer_api::WalletSeedProfile::Bip39MulticurveV1,
                    ),
                    derivation_requests: Vec::new(),
                },
                1 + u64::from(index),
            )
            .unwrap();
        broker.cancel(&operation_id, 1 + u64::from(index)).unwrap();
    }

    let error = broker
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletRegistration,
                custody_operation_id: operation("bf"),
                wallet_id: Some(Token::new("wallet-bf").unwrap()),
                key_ref: None,
                exact_terms_digest: digest("34"),
                expected_input_class: Token::new("passkey-prf").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: Some(bloom_signer_api::WalletSeedProfile::Bip39MulticurveV1),
                derivation_requests: Vec::new(),
            },
            0,
        )
        .unwrap_err();
    assert_eq!(error.code, ProtocolErrorCode::ClockUntrusted);
    assert_eq!(
        error.message,
        "trusted platform time is required to create a ceremony"
    );
}

#[test]
fn cancellation_backoff_reports_remaining_cooldown_and_resets_after_expiry() {
    let signer = Arc::new(MockSigner::new());
    let broker = CeremonyBroker::new(signer);
    let wallet = Token::new("wallet-cancellation-backoff").unwrap();
    let first_operation = operation("c1");
    prepare(
        &broker,
        first_operation.clone(),
        Some(wallet.clone()),
        10_000,
    );
    broker.cancel(&first_operation, 10_000).unwrap();

    let error = broker
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletDelete,
                custody_operation_id: operation("c2"),
                wallet_id: Some(wallet.clone()),
                key_ref: None,
                exact_terms_digest: digest("35"),
                expected_input_class: Token::new("policy-document").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: None,
                derivation_requests: Vec::new(),
            },
            10_001,
        )
        .unwrap_err();
    assert_eq!(error.code, ProtocolErrorCode::CeremonyRateLimited);
    assert_eq!(
        error.message,
        "wallet ceremony is in cancellation backoff; retry after 1999 ms"
    );

    prepare(&broker, operation("c3"), Some(wallet), 12_000);
}

#[tokio::test]
async fn browser_cancellation_uses_monotonic_backoff_despite_trusted_clock_skew() {
    let signer = Arc::new(MockSigner::new());
    let broker = CeremonyBroker::new(signer);
    let wallet = Token::new("wallet-browser-cancellation-clock").unwrap();
    let trusted_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 100_000;
    let prepared = prepare(&broker, operation("c4"), Some(wallet.clone()), trusted_now);
    let token = prepared.ceremony_url.rsplit('/').next().unwrap();
    let app = broker.router();
    let projection = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(projection.status(), StatusCode::OK);
    let projection: serde_json::Value =
        serde_json::from_slice(&projection.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let ceremony_id = projection["ceremony_id"].as_str().unwrap();
    let cancelled = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/session/{ceremony_id}/cancel"))
                .header(header::HOST, "localhost:18734")
                .header(header::ORIGIN, "http://localhost:18734")
                .header("x-bloom-ceremony-token", token)
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cancelled.status(), StatusCode::NO_CONTENT);

    let error = try_prepare(&broker, operation("c5"), Some(wallet), trusted_now + 1).unwrap_err();
    assert_eq!(error.code, ProtocolErrorCode::CeremonyRateLimited);
    let remaining_ms = error
        .message
        .strip_prefix("wallet ceremony is in cancellation backoff; retry after ")
        .and_then(|value| value.strip_suffix(" ms"))
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap();
    assert!((1..=2_000).contains(&remaining_ms), "{}", error.message);
}

#[test]
fn automatic_expiry_does_not_impose_cancellation_backoff() {
    let signer = Arc::new(MockSigner::new());
    let broker = CeremonyBroker::new(signer);
    let wallet = Token::new("wallet-expired-review").unwrap();
    prepare(&broker, operation("e1"), Some(wallet.clone()), 10_000);

    // A direct cancellation must sweep expiry itself, without treating the
    // elapsed review as an owner cancellation that throttles the next one.
    broker.cancel(&operation("e1"), 20_001).unwrap();
    assert_eq!(
        broker.status(&operation("e1")),
        Some(CeremonyState::Expired)
    );

    prepare(&broker, operation("e2"), Some(wallet), 20_002);
}

#[test]
fn status_sweeps_an_elapsed_ceremony_before_reporting_it() {
    let signer = Arc::new(MockSigner::new());
    let broker = CeremonyBroker::new(signer);
    let wallet = Token::new("wallet-status-expiry").unwrap();
    prepare(&broker, operation("e1"), Some(wallet), 10_000);

    broker.expire_sessions(10_001).unwrap();
    let live = broker.public_status(&operation("e1")).unwrap();
    assert_eq!(live.state, CeremonyState::AwaitingUser);
    assert!(live.ceremony_url.is_some());

    // Nobody opened the page, so only the status request can observe expiry.
    broker
        .expire_sessions(live.expires_at_ms.get() + 1)
        .unwrap();
    let elapsed = broker.public_status(&operation("e1")).unwrap();
    assert_eq!(elapsed.state, CeremonyState::Expired);
    assert!(elapsed.ceremony_url.is_none());
}

#[test]
fn requested_wallet_ids_still_count_as_new_registration_attempts() {
    let registry = Arc::new(BackendRegistry::from_compiled(Vec::new()).unwrap());
    let engine = Arc::new(
        SignerEngine::open_in_memory(
            Token::new("broker-app-1").unwrap(),
            SigningKey::from_bytes(&[7; 32]).verifying_key(),
            SigningKey::from_bytes(&[6; 32]).verifying_key(),
            Token::new("signer-revocation-key").unwrap(),
            SigningKey::from_bytes(&[4; 32]),
            signer_audit_keys(),
            registry,
        )
        .unwrap(),
    );
    let service = Arc::new(
        SignerCeremonyService::new(
            engine,
            Token::new("signer-ceremony-key").unwrap(),
            SigningKey::from_bytes(&[9; 32]),
        )
        .unwrap(),
    );
    let broker = CeremonyBroker::new(Arc::new(RealSigner {
        service,
        engine: None,
        lose_card_response: AtomicBool::new(false),
        lose_card_status: AtomicBool::new(false),
        fail_card_list: AtomicBool::new(false),
        pause_after_card_commit: Default::default(),
    }));
    for index in 0..4_u8 {
        let operation_id = operation(&format!("d{index}"));
        broker
            .prepare_custody(
                CustodyPrepareRequest {
                    surface: bloom_signer_api::legacy_local_surface(),
                    ceremony_kind: CeremonyKind::WalletRegistration,
                    custody_operation_id: operation_id.clone(),
                    wallet_id: Some(Token::new(format!("wallet-d{index}")).unwrap()),
                    key_ref: None,
                    exact_terms_digest: digest("d8"),
                    expected_input_class: Token::new("passkey-prf").unwrap(),
                    browser_output_recipient_key: None,
                    petal_key_scope: None,
                    legacy_passkey_migration: None,
                    wallet_seed_profile: Some(
                        bloom_signer_api::WalletSeedProfile::Bip39MulticurveV1,
                    ),
                    derivation_requests: Vec::new(),
                },
                100_000 + u64::from(index),
            )
            .unwrap();
        broker
            .cancel(&operation_id, 100_000 + u64::from(index))
            .unwrap();
    }
    assert_eq!(
        broker
            .prepare_custody(
                CustodyPrepareRequest {
                    surface: bloom_signer_api::legacy_local_surface(),
                    ceremony_kind: CeremonyKind::WalletRegistration,
                    custody_operation_id: operation("df"),
                    wallet_id: Some(Token::new("wallet-df").unwrap()),
                    key_ref: None,
                    exact_terms_digest: digest("d8"),
                    expected_input_class: Token::new("passkey-prf").unwrap(),
                    browser_output_recipient_key: None,
                    petal_key_scope: None,
                    legacy_passkey_migration: None,
                    wallet_seed_profile: Some(
                        bloom_signer_api::WalletSeedProfile::Bip39MulticurveV1,
                    ),
                    derivation_requests: Vec::new(),
                },
                100_010,
            )
            .unwrap_err()
            .code,
        ProtocolErrorCode::CeremonyRateLimited
    );
}

#[tokio::test]
async fn bip39_import_session_projects_the_authoritative_signer_profile() {
    let broker = CeremonyBroker::new(real_ceremony_signer());
    let now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let response = broker
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletImport,
                custody_operation_id: operation("40"),
                wallet_id: Some(Token::new("imported-wallet").unwrap()),
                key_ref: None,
                exact_terms_digest: digest("50"),
                expected_input_class: Token::new("passkey-prf").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: Some(bloom_signer_api::WalletSeedProfile::Bip39MulticurveV1),
                derivation_requests: Vec::new(),
            },
            now_ms,
        )
        .unwrap();
    let session_response = broker
        .router()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", url_token(&response.ceremony_url))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(session_response.status(), StatusCode::OK);
    let session: serde_json::Value = serde_json::from_slice(
        &session_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();

    assert_eq!(
        session["signer_contribution"]["wallet_seed_profile"],
        "bip39-multicurve-v1"
    );
    let contribution: CustodySignerContribution =
        serde_json::from_value(session["signer_contribution"].clone()).unwrap();
    assert_eq!(
        contribution.wallet_seed_profile,
        Some(bloom_signer_api::WalletSeedProfile::Bip39MulticurveV1)
    );
}

#[tokio::test]
async fn browser_to_broker_to_signer_registration_keeps_prf_ciphertext_opaque() {
    let broker = CeremonyBroker::new(real_ceremony_signer());
    let now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let operation_id = operation("41");
    let prepared = broker
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletRegistration,
                custody_operation_id: operation_id.clone(),
                wallet_id: Some(Token::new("quiet-lilac").unwrap()),
                key_ref: None,
                exact_terms_digest: digest("51"),
                expected_input_class: Token::new("passkey-prf").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: Some(bloom_signer_api::WalletSeedProfile::Bip39MulticurveV1),
                derivation_requests: Vec::new(),
            },
            now_ms,
        )
        .unwrap();
    let ceremony_id = broker
        .public_status(&operation_id)
        .unwrap()
        .ceremony_id
        .to_string();
    let token = url_token(&prepared.ceremony_url);
    let app = broker.router();
    let session_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/session/{ceremony_id}"))
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let session: serde_json::Value = serde_json::from_slice(
        &session_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let first_challenge: CeremonyChallenge =
        serde_json::from_value(session["challenges"][0]["binding"].clone()).unwrap();
    let second_challenge: CeremonyChallenge =
        serde_json::from_value(session["challenges"][1]["binding"].clone()).unwrap();
    let contribution: CustodySignerContribution =
        serde_json::from_value(session["signer_contribution"].clone()).unwrap();
    let authenticator = VirtualAuthenticator::generate();
    let attestation = authenticator.attestation(&first_challenge.canonical_bytes().unwrap());
    let assertion = authenticator.assertion(&second_challenge.canonical_bytes().unwrap(), 1);
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::WalletRegistration,
        custody_operation_id: operation_id,
        signer_nonce: contribution.signer_nonce.clone(),
        signer_contribution_digest: contribution.digest().unwrap(),
        wallet_id: contribution.wallet_id.clone(),
        key_ref: None,
        credential_id: Some(attestation.credential_id.clone()),
        expected_input_class: Token::new("passkey-prf").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let prf = authenticator.deterministic_prf();
    let envelope = seal_hpke(
        &contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &prf,
    )
    .unwrap();
    let body = serde_json::to_vec(&serde_json::json!({
        "proof": {
            "kind": "registration",
            "attestation": attestation,
            "prf_assertion": assertion
        },
        "encrypted_input": envelope,
        "public_binding_digest": digest("51")
    }))
    .unwrap();
    assert!(
        !body
            .windows(prf.len())
            .any(|window| window == prf.as_slice()),
        "Broker request body must never contain plaintext PRF"
    );
    let completed = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/session/{ceremony_id}/complete"))
                .header(header::HOST, "localhost:18734")
                .header(header::ORIGIN, "http://localhost:18734")
                .header("x-bloom-ceremony-token", &token)
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(completed.status(), StatusCode::OK);
    // Registration capabilities are spent at completion: the link can no
    // longer read, acknowledge or replay the result.
    for (method, path, body) in [
        ("GET", format!("/api/session/{ceremony_id}/result"), ""),
        ("POST", format!("/api/session/{ceremony_id}/ack"), "{}"),
    ] {
        let spent = broker
            .router()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::HOST, "localhost:18734")
                    .header(header::ORIGIN, "http://localhost:18734")
                    .header("x-bloom-ceremony-token", &token)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("sec-fetch-site", "same-origin")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(spent.status(), StatusCode::FORBIDDEN, "{method}");
    }

    let app = broker.router();
    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/wallet/quiet-lilac")
                .header(header::HOST, "localhost:18734")
                .header("sec-fetch-site", "cross-site")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let remote = broker
        .for_remote_origin("https://abcdefghijklmnopqrstuv2345.relay.bloom.directory")
        .unwrap()
        .router();
    let denied = remote
        .oneshot(
            Request::builder()
                .uri("/api/wallet/quiet-lilac")
                .header(
                    header::HOST,
                    "abcdefghijklmnopqrstuv2345.relay.bloom.directory",
                )
                .header("sec-fetch-site", "same-origin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let token = url_token(&prepared.ceremony_url);
    let summary = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/wallet/quiet-lilac")
                .header(header::HOST, "localhost:18734")
                .header("sec-fetch-site", "same-origin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(summary.status(), StatusCode::OK);
    let summary: serde_json::Value =
        serde_json::from_slice(&summary.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(summary["wallet_id"], "quiet-lilac");
    assert_eq!(summary["accounts"].as_array().unwrap().len(), 2);
    assert!(
        summary["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|account| account["chain_projections"][0]["address"]
                .as_str()
                .is_some_and(|address| !address.is_empty()))
    );
    let backup_request = |origin: &str, body: &str| {
        Request::builder()
            .method("POST")
            .uri("/api/wallet/quiet-lilac/backup")
            .header(header::HOST, "localhost:18734")
            .header(header::ORIGIN, origin)
            .header("x-bloom-ceremony-token", &token)
            .header(header::CONTENT_TYPE, "application/json")
            .header("sec-fetch-site", "same-origin")
            .body(Body::from(body.to_owned()))
            .unwrap()
    };
    assert_eq!(
        app.clone()
            .oneshot(backup_request("https://other.invalid", "{}"))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.clone()
            .oneshot(backup_request(
                "http://localhost:18734",
                r#"{"wallet_id":"other"}"#
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let exported = app
        .clone()
        .oneshot(backup_request("http://localhost:18734", "{}"))
        .await
        .unwrap();
    assert_eq!(exported.status(), StatusCode::OK);
    let export: bloom_broker_api::CustodyPrepareResponse =
        serde_json::from_slice(&exported.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let repeated = app
        .clone()
        .oneshot(backup_request("http://localhost:18734", "{}"))
        .await
        .unwrap();
    let repeated: bloom_broker_api::CustodyPrepareResponse =
        serde_json::from_slice(&repeated.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(export, repeated);
    let export_operation = OperationId::new(export.custody_operation_id.as_str()).unwrap();
    let export_id = broker
        .public_status(&export_operation)
        .unwrap()
        .ceremony_id
        .to_string();
    let export_token = url_token(&export.ceremony_url);
    let output_recipient = HpkeRecipient::generate();
    let export_app = broker.router();
    let bound = export_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/session/{export_id}/output-key"))
                .header(header::HOST, "localhost:18734")
                .header(header::ORIGIN, "http://localhost:18734")
                .header("x-bloom-ceremony-token", &export_token)
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "recipient_key": output_recipient.public_key()
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bound.status(), StatusCode::OK);
    let projection: serde_json::Value =
        serde_json::from_slice(&bound.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let export_contribution: CustodySignerContribution =
        serde_json::from_value(projection["signer_contribution"].clone()).unwrap();
    assert_eq!(
        export_contribution.browser_output_recipient_key.as_ref(),
        Some(output_recipient.public_key())
    );
    let export_challenge: CeremonyChallenge =
        serde_json::from_value(projection["challenges"][0]["binding"].clone()).unwrap();
    let export_terms = export_challenge.exact_terms_digest.clone();
    let export_assertion = authenticator.assertion(&export_challenge.canonical_bytes().unwrap(), 2);
    let export_aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: export_contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::WalletExport,
        custody_operation_id: export_operation.clone(),
        signer_nonce: export_contribution.signer_nonce.clone(),
        signer_contribution_digest: export_contribution.digest().unwrap(),
        wallet_id: export_contribution.wallet_id.clone(),
        key_ref: None,
        credential_id: Some(export_assertion.credential_id.clone()),
        expected_input_class: Token::new("generic-custody-v1").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let export_html = include_str!("../src/ceremony_assets/index.html");
    let export_format = export_html
        .split_once("name=\"export-format\" value=\"")
        .expect("the shipped browser must offer an export format")
        .1
        .split_once('"')
        .expect("the shipped export format must be quoted")
        .0;
    let export_input = serde_jcs::to_vec(&serde_json::json!({
        "credential_prf": Base64UrlBytes::from_bytes(&prf),
        "effect": {"kind": "wallet_export", "format": export_format}
    }))
    .unwrap();
    let export_envelope = seal_hpke(
        &export_contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &export_aad,
        &export_input,
    )
    .unwrap();
    let exported = export_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/session/{export_id}/complete"))
                .header(header::HOST, "localhost:18734")
                .header(header::ORIGIN, "http://localhost:18734")
                .header("x-bloom-ceremony-token", &export_token)
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "proof": {
                            "kind": "assertion",
                            "assertion": export_assertion
                        },
                        "encrypted_input": export_envelope,
                        "public_binding_digest": export_terms
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exported.status(), StatusCode::OK);
    let export_result: CustodyResult =
        serde_json::from_slice(&exported.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let recovered = export_app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/session/{export_id}/result"))
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", &export_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(recovered.status(), StatusCode::OK);
    let recovered_result: CustodyResult =
        serde_json::from_slice(&recovered.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(recovered_result, export_result);
    let export_contribution_digest = export_contribution.digest().unwrap();
    let output_aad = CustodyOutputHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: export_contribution.ceremony_id,
        ceremony_kind: CeremonyKind::WalletExport,
        custody_operation_id: export_operation,
        signer_contribution_digest: export_contribution_digest,
        public_binding_digest: export_terms,
    }
    .canonical_bytes()
    .unwrap();
    let plaintext = output_recipient
        .open(
            export_result.encrypted_browser_result.as_ref().unwrap(),
            CUSTODY_OUTPUT_INFO,
            &output_aad,
        )
        .unwrap();
    let exported_mnemonic = std::str::from_utf8(plaintext.expose_to_backend()).unwrap();
    assert_eq!(export_format, "bip39_mnemonic");
    assert_eq!(exported_mnemonic.split_whitespace().count(), 24);
    let acknowledged = export_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/session/{export_id}/ack"))
                .header(header::HOST, "localhost:18734")
                .header(header::ORIGIN, "http://localhost:18734")
                .header("x-bloom-ceremony-token", &export_token)
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(acknowledged.status(), StatusCode::NO_CONTENT);
    let replay_after_ack = export_app
        .oneshot(
            Request::builder()
                .uri(format!("/api/session/{export_id}/result"))
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", export_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_after_ack.status(), StatusCode::FORBIDDEN);

    // The wallet API refuses requests that are not from the page itself.
    for (host, site, content_type) in [
        ("evil.invalid", "same-origin", "application/json"),
        ("localhost:18734", "", "application/json"),
        ("localhost:18734", "same-origin", "text/plain"),
    ] {
        let mut request = Request::builder()
            .method("POST")
            .uri("/api/wallet/quiet-lilac/backup")
            .header(header::HOST, host)
            .header(header::ORIGIN, "http://localhost:18734")
            .header(header::CONTENT_TYPE, content_type);
        if !site.is_empty() {
            request = request.header("sec-fetch-site", site);
        }
        let status = app
            .clone()
            .oneshot(request.body(Body::from("{}")).unwrap())
            .await
            .unwrap()
            .status();
        assert!(
            status.is_client_error(),
            "{host} / {site:?} / {content_type} was accepted: {status}"
        );
    }

    // A backup whose output key another caller already bound is not handed
    // back: the next request gets a fresh backup instead of a stuck one.
    let first: bloom_broker_api::CustodyPrepareResponse = serde_json::from_slice(
        &app.clone()
            .oneshot(backup_request("http://localhost:18734", "{}"))
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let first_operation = OperationId::new(first.custody_operation_id.as_str()).unwrap();
    let first_id = broker
        .public_status(&first_operation)
        .unwrap()
        .ceremony_id
        .to_string();
    let parked = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/session/{first_id}/output-key"))
                .header(header::HOST, "localhost:18734")
                .header(header::ORIGIN, "http://localhost:18734")
                .header("x-bloom-ceremony-token", url_token(&first.ceremony_url))
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "recipient_key": HpkeRecipient::generate().public_key()
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(parked.status(), StatusCode::OK);
    // Replacing it cancels the parked session; the wallet's short cancellation
    // backoff then applies before the fresh one.
    let replaced = app
        .clone()
        .oneshot(backup_request("http://localhost:18734", "{}"))
        .await
        .unwrap();
    assert_eq!(replaced.status(), StatusCode::CONFLICT);
    tokio::time::sleep(std::time::Duration::from_millis(2_100)).await;
    let fresh = app
        .clone()
        .oneshot(backup_request("http://localhost:18734", "{}"))
        .await
        .unwrap();
    let status = fresh.status();
    let fresh_bytes = fresh.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&fresh_bytes)
    );
    let fresh: bloom_broker_api::CustodyPrepareResponse =
        serde_json::from_slice(&fresh_bytes).unwrap();
    assert_ne!(fresh.custody_operation_id, first.custody_operation_id);
}

/// Bundled token artwork is chosen by chain id and full contract address, and
/// by nothing else. The attack this defends against is a lookalike token:
/// same name, same ticker, one hex digit different. If a familiar logo could
/// be obtained with publisher-supplied text, or with the right address on the
/// wrong chain, the picture would manufacture confidence the wallet has not
/// earned. The logo is decorative; the address stays the identity.
#[test]
fn token_artwork_is_selected_by_chain_and_contract_and_nothing_else() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    let executable = asset
        .split_once("\nload().catch")
        .expect("asset must invoke load")
        .0;
    let script = format!(
        r#"
class Node {{
  constructor(name) {{ this.tagName = name.toUpperCase(); this.name = name; this.children = []; this.textContent = ""; this.innerHTML = "";
                       this.attrs = {{}}; this.hidden = false; }}
  setAttribute(key, value) {{ this.attrs[key] = value; }}
  append(...children) {{ this.children.push(...children); }}
  replaceChildren(...children) {{ this.children = children; }}
  replaceWith(node) {{ this.replacedWith = node; }}
}}
const nodes = {{}};
globalThis.document = {{
  getElementById: id => nodes[id] ||= new Node(id),
  createElement: name => new Node(name),
  createElementNS: (_, name) => new Node(name),
  createTextNode: text => String(text)
}};
globalThis.location = {{hash: "", search: "", pathname: "/"}};
globalThis.history = {{replaceState: () => {{}}}};
globalThis.setInterval = () => 1;
globalThis.clearInterval = () => {{}};
{executable}

const USDC = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
const DAI = "0x6B175474E89094C44Da98b954EedeAC495271d0F";
const src = node => node.attrs && node.attrs.src;
const isGeneric = node => node.tagName === "SVG" || src(node) === undefined;

// The two reviewed deployments resolve, in either hex case: an address is
// not case-sensitive and the renderer must not depend on how it arrived.
for (const address of [USDC, USDC.toLowerCase(), USDC.toUpperCase().replace("0X", "0x")]) {{
  const icon = tokenReviewIcon("1", address);
  if (src(icon) !== "/assets/tokens/usdc.svg") {{
    throw new Error(`USDC artwork missing for ${{address}}: ${{src(icon)}}`);
  }}
}}
if (src(tokenReviewIcon("1", DAI)) !== "/assets/tokens/dai.svg") {{
  throw new Error("DAI artwork missing");
}}

// A lookalike contract must not borrow a familiar mark. These differ from
// USDC by a single hex digit at each end.
for (const lookalike of [
  "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB49",
  "0xB0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
  "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB4",
  "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB480"
]) {{
  if (!isGeneric(tokenReviewIcon("1", lookalike))) {{
    throw new Error(`a lookalike contract received real artwork: ${{lookalike}}`);
  }}
}}

// The same address on another chain is another deployment, and this bundle
// speaks only for Ethereum. USDC exists at different addresses elsewhere.
for (const chain of ["8453", "137", "42161", "31337", "10", "", null, undefined]) {{
  if (!isGeneric(tokenReviewIcon(chain, USDC))) {{
    throw new Error(`USDC artwork leaked onto chain ${{chain}}`);
  }}
}}

// Nothing a publisher writes can reach the selection. A catalog naming an
// arbitrary contract "USDC" gets the generic icon.
for (const hostile of ["usdc", "USDC", "dai", "1:usdc", "../usdc.svg", "usdc.svg",
                       "/assets/tokens/usdc.svg", "__proto__", "constructor", "toString"]) {{
  if (!isGeneric(tokenReviewIcon("1", hostile))) {{
    throw new Error(`artwork selected from publisher text: ${{hostile}}`);
  }}
}}
// Inherited object properties must not resolve as entries either.
if (!isGeneric(tokenReviewIcon("constructor", "prototype"))) {{
  throw new Error("prototype chain leaked into artwork selection");
}}

// Circle's USDC on Base gets the artwork; Binance-pegged "USDC" does not.
if (src(tokenReviewIcon("8453", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")) !== "/assets/tokens/usdc.svg") {{
  throw new Error("Base USDC lost its artwork");
}}
if (!isGeneric(tokenReviewIcon("56", "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d"))) {{
  throw new Error("a pegged copy took Circle's artwork");
}}

// Artwork is decorative: it carries no alternative text that could be read
// as an identity, and the wrapper is hidden from assistive technology.
const usdcIcon = tokenReviewIcon("1", USDC);
if (usdcIcon.attrs.alt !== "") throw new Error("artwork must have empty alt text");

// An image that fails to load falls back to the generic icon rather than
// leaving an empty frame where an identity cue belongs.
if (typeof usdcIcon.onerror !== "function") {{
  throw new Error("artwork has no load-failure fallback");
}}
usdcIcon.onerror();
if (!usdcIcon.replacedWith || !isGeneric(usdcIcon.replacedWith)) {{
  throw new Error("a failed artwork load did not fall back to the generic icon");
}}
"#
    );
    let mut child = std::process::Command::new("node")
        .arg("--input-type=module")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("Node.js is required to validate the shipped ceremony asset");
    use std::io::Write as _;
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(script.as_bytes())
        .expect("write script");
    let output = child.wait_with_output().expect("run node");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Upgradeability is one fact about one contract. It used to arrive twice —
/// once from the verifier's per-call `warnings` and once from the page's walk
/// over the selected catalog entries — so a single-entry review printed the
/// same sentence in two consecutive paragraphs. The catalog entries are now
/// the only source, and the caveat lives in the details section with the rest
/// of the provenance.
#[test]
fn the_upgradeable_warning_is_stated_once_per_contract_and_keeps_its_caveat_in_details() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    let executable = asset
        .split_once("\nload().catch")
        .expect("asset must invoke load")
        .0;
    let script = format!(
        r#"
class Node {{
  constructor(name) {{ this.tagName = name.toUpperCase(); this.name = name; this.children = []; this.textContent = ""; this.innerHTML = "";
                       this.attrs = {{}}; this.hidden = false; }}
  setAttribute(key, value) {{ this.attrs[key] = value; }}
  append(...children) {{ this.children.push(...children); }}
  replaceChildren(...children) {{ this.children = children; }}
  replaceWith(node) {{ this.replacedWith = node; }}
}}
const nodes = {{}};
globalThis.document = {{
  getElementById: id => nodes[id] ||= new Node(id),
  createElement: name => new Node(name),
  createElementNS: (_, name) => new Node(name),
  createTextNode: text => String(text)
}};
globalThis.location = {{hash: "", search: "", pathname: "/"}};
globalThis.history = {{replaceState: () => {{}}}};
globalThis.setInterval = () => 1;
globalThis.clearInterval = () => {{}};
{executable}
function allText(node) {{
  if (typeof node === "string") return node;
  return `${{node.textContent}} ${{node.innerHTML}} ${{node.children.map(allText).join(" ")}}`;
}}
function count(haystack, needle) {{
  let seen = 0;
  let at = haystack.indexOf(needle);
  while (at !== -1) {{ seen += 1; at = haystack.indexOf(needle, at + needle.length); }}
  return seen;
}}
const SECOND = "0x1111111111111111111111111111111111111111";
// `name` picks the preview; `addresses` become the upgradeable entries.
function render(name, addresses) {{
  const session = previewSession(name);
  const plan = JSON.parse(session.review_manifest.canonical_plan);
  const clear = plan.evm_review.clear_signing;
  const template = clear.entries[0];
  clear.entries = clear.entries.map(entry => ({{...entry, upgradeable: false}}));
  for (const [index, address] of addresses.entries()) {{
    if (index < clear.entries.length) {{
      clear.entries[index] = {{...clear.entries[index], contract_address: address, upgradeable: true}};
    }} else {{
      clear.entries.push({{...template, contract_address: address, upgradeable: true}});
    }}
  }}
  session.review_manifest.canonical_plan = JSON.stringify(plan);
  renderReview(session);
  const children = nodes.review.children;
  const details = children.filter(child => child?.name === "details");
  return {{
    primary: allText({{textContent: "", innerHTML: "", children:
      children.filter(child => child?.name !== "details")}}),
    details: details.map(allText).join(" ")
  }};
}}
const TOKEN = "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512";
const SENTENCE = "Upgradeable contract — its behavior can change.";

// One affected contract: the exact short sentence, once, and nothing of the
// long form it replaced anywhere on the page.
let view = render("transfer", [TOKEN]);
if (count(view.primary, SENTENCE) !== 1) {{
  throw new Error(`one upgradeable contract produced ${{count(view.primary, SENTENCE)}} warnings: ${{view.primary}}`);
}}
for (const stale of ["can be upgraded", "The publisher observed it at"]) {{
  if (`${{view.primary}} ${{view.details}}`.includes(stale)) {{
    throw new Error(`the superseded wording survived: ${{stale}}`);
  }}
}}
// The decision carries no timestamp; the details section has the caveat, once.
if (/\d{{4}}-\d{{2}}-\d{{2}} \d{{2}}:\d{{2}}:\d{{2}} UTC/.test(view.primary)) {{
  throw new Error(`an observation timestamp is still beside the decision: ${{view.primary}}`);
}}
if (count(view.details, "its code may have changed since this Bloom release described it") !== 1) {{
  throw new Error(`the upgrade caveat is not stated exactly once in details: ${{view.details}}`);
}}
if (!view.details.includes(TOKEN)) {{
  throw new Error("details do not say which contract is upgradeable");
}}

// Two affected contracts: two warnings, each naming its own deployment, so
// they are not two identical lines the reader cannot tell apart.
view = render("transfer", [TOKEN, SECOND]);
if (count(view.primary, "its behavior can change.") !== 2) {{
  throw new Error(`two upgradeable contracts did not produce two warnings: ${{view.primary}}`);
}}
if (count(view.primary, SENTENCE) !== 0) {{
  throw new Error("an unqualified sentence appeared while several contracts were affected");
}}
for (const address of [TOKEN, SECOND]) {{
  const short = `${{address.slice(0, 6)}}…${{address.slice(-4)}}`;
  if (!view.primary.includes(`Upgradeable contract ${{short}} — its behavior can change.`)) {{
    throw new Error(`no warning names ${{short}}: ${{view.primary}}`);
  }}
}}

// A contract the publisher did not mark upgradeable says nothing at all.
view = render("transfer", []);
if (view.primary.includes("Upgradeable") || view.details.includes("Upgradeable")) {{
  throw new Error(`a direct deployment was described as upgradeable: ${{view.primary}}`);
}}

// Removing the duplicate must not remove the warnings that come from the
// call itself. The allowance advisory is one of those and is unrelated.
view = render("allowance-finite", [TOKEN]);
if (count(view.primary, SENTENCE) !== 1) {{
  throw new Error("the upgradeable warning is missing from an allowance review");
}}
if (!view.primary.includes("not added to any existing allowance")) {{
  throw new Error("a call warning was lost with the duplicate");
}}
if (!view.primary.includes("can move your tokens later without another approval")) {{
  throw new Error("the allowance advisory was lost with the duplicate");
}}
"#
    );
    let mut child = std::process::Command::new("node")
        .arg("--input-type=module")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("Node.js is required to validate the shipped ceremony asset");
    use std::io::Write as _;
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(script.as_bytes())
        .expect("write script");
    let output = child.wait_with_output().expect("run node");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The review's semantics come from the typed intent Broker froze, not from
/// anything a publisher controls. These assertions are the boundary: rename
/// every label, reverse the field order, put markup in the names, and the
/// heading, the roles and the classification must not move.
#[test]
fn the_clear_signed_review_reads_its_meaning_only_from_the_typed_intent() {
    let asset = concat!(
        include_str!("../src/ceremony_assets/token-artwork.js"),
        include_str!("../src/ceremony_assets/app.js")
    );
    let executable = asset
        .split_once("\nload().catch")
        .expect("asset must invoke load")
        .0;
    let script = format!(
        r#"
class Node {{
  constructor(name) {{ this.tagName = name.toUpperCase(); this.name = name; this.children = []; this.textContent = ""; this.innerHTML = "";
                       this.attrs = {{}}; this.hidden = false; }}
  setAttribute(key, value) {{ this.attrs[key] = value; }}
  append(...children) {{ this.children.push(...children); }}
  replaceChildren(...children) {{ this.children = children; }}
}}
const nodes = {{}};
globalThis.document = {{
  getElementById: id => nodes[id] ||= new Node(id),
  createElement: name => new Node(name),
  createElementNS: (_, name) => new Node(name),
  createTextNode: text => String(text)
}};
globalThis.location = {{hash: "", search: "", pathname: "/"}};
globalThis.history = {{replaceState: () => {{}}}};
globalThis.setInterval = () => 1;
globalThis.clearInterval = () => {{}};
{executable}
function allText(node) {{
  if (typeof node === "string") return node;
  return `${{node.textContent}} ${{node.innerHTML}} ${{node.children.map(allText).join(" ")}}`;
}}
function find(node, predicate) {{
  if (typeof node === "string") return null;
  if (predicate(node)) return node;
  for (const child of node.children) {{
    const hit = find(child, predicate);
    if (hit) return hit;
  }}
  return null;
}}
function show(name) {{
  const session = previewSession(name);
  renderReview(session);
  const root = {{textContent: "", innerHTML: "", children: nodes.review.children}};
  const intent = find(root, n => String(n.className || "").includes("ceremony-intent"));
  const details = nodes.review.children.filter(child => child?.name === "details");
  return {{
    all: allText(root),
    primary: allText({{textContent: "", innerHTML: "", children:
      nodes.review.children.filter(child => child?.name !== "details")}}),
    technical: details.map(allText).join(" "),
    heading: allText(nodes["panel-title"])
      .replace(/\s+/g, " ").trim(),
    action: nodes["panel-title"].attrs["data-action"],
    magnitude: nodes["panel-title"].attrs["data-magnitude"],
    roles: [].concat(...nodes.review.children.map(function collect(n) {{
      if (typeof n === "string") return [];
      const here = String(n.className || "").includes("ceremony-party") && n.attrs?.["data-role"]
        ? [n.attrs["data-role"]] : [];
      return here.concat(...n.children.map(collect));
    }})),
    button: nodes.approve.textContent
  }};
}}

// A transfer names the amount and the recipient, and the recipient is a
// recipient — never the contract, never a generic "To".
let view = show("transfer");
if (view.heading !== "Send 250 USDC") throw new Error(`transfer heading: ${{view.heading}}`);
if (view.primary.includes(view.heading)) throw new Error("action title was printed twice");
if (!view.primary.includes("−250 USDC") || !view.primary.includes("+250 USDC")) {{
  throw new Error("requested sender/recipient movements are missing");
}}
if (!view.technical.includes("Contract behavior has not been verified")) {{
  throw new Error("the interpretation limitation disappeared from details");
}}
// The header names the network in plain words; the exact chain ID is in
// the technical details.
if (!allText(nodes["page-title"]).includes("Base") || allText(nodes["page-title"]).includes("Chain ID")
    || !view.technical.includes("8453")) {{
  throw new Error(`network name or exact chain ID missing: ${{allText(nodes["page-title"])}}`);
}}
if (!view.primary.includes("USD Coin") || !view.primary.includes("USDC")) {{
  throw new Error("the token's full name is missing from the decision");
}}
const tokenImage = find(nodes.review, n => n.tagName === "IMG" && n.attrs.src === "/assets/tokens/usdc.svg");
if (!tokenImage) throw new Error("Base USDC artwork is missing from the decision");
if (view.action !== "transfer") throw new Error(`transfer action: ${{view.action}}`);
if (!view.roles.includes("recipient")) throw new Error(`transfer roles: ${{view.roles}}`);
if (view.roles.includes("spender")) throw new Error("a transfer must not name a spender");
if (view.button !== "Approve transfer") throw new Error(`transfer button: ${{view.button}}`);
// Identity is the address. A name may accompany it and must never stand in.
if (!view.primary.includes("0x9fE46736679d2d9a65F0992F2272dE9f3c7fa6e0")) {{
  throw new Error("the recipient address is not on the page");
}}
if (!view.primary.includes("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")) {{
  throw new Error("the token contract address is not on the page");
}}
// The envelope's zero native value must not read as the thing being sent.
if (view.primary.includes("  0 ETH")) throw new Error(`primary showed the native zero: ${{view.primary}}`);
// The potential cost stays with the decision, labelled as a ceiling.
if (!view.primary.includes("Gas fee") ||
    !view.primary.includes("Up to 0.000199 ETH")) {{
  throw new Error(`the execution gas ceiling is not in details: ${{view.technical}}`);
}}
if (!view.technical.includes("0.000198510751634520 ETH")) {{
  throw new Error("the exact execution cap disappeared");
}}
for (const [input, expected] of [
  ["0.999999999 ETH", "1 ETH"],
  ["0.000000001 ETH", "0.000001 ETH"],
  ["9007199254740993.1234567 ETH", "9007199254740993.123457 ETH"],
  ["1.2345000 ETH", "1.2345 ETH"]
]) {{
  if (compactFeeCap(input) !== expected) throw new Error(`fee rounded incorrectly: ${{input}}`);
}}
// A chain whose units Bloom cannot authenticate must say the cost cannot be
// shown. Silently dropping the row would read as "no fee".
const noUnits = previewSession("transfer");
const unitless = JSON.parse(noUnits.review_manifest.canonical_plan);
delete unitless.evm_review.payloads[0].maximum_execution_gas_fee_display;
noUnits.review_manifest.canonical_plan = JSON.stringify(unitless);
renderReview(noUnits);
const shown = nodes.review.children.filter(node => node.tagName !== "DETAILS").map(allText).join(" ");
if (!shown.includes("Gas fee") || !shown.includes("Not available in this review")) {{
  throw new Error(`an unpriceable fee vanished instead of saying so: ${{shown}}`);
}}
renderReview(previewSession("transfer"));
if (view.primary.includes("3.03 gwei")) throw new Error("gas rates leaked into the primary facts");
if (!view.technical.includes("3.03 gwei")) throw new Error("gas rates are missing from technical details");
for (const detail of ["5f2a1c6b8d4e0937ab55c1e8d0f34721aa9c6b5e4d3f2a1908b7c6d5e4f302915", "65410"]) {{
  if (view.primary.includes(detail)) throw new Error(`primary exposed ${{detail}}`);
  if (!view.technical.includes(detail)) throw new Error(`technical details omitted ${{detail}}`);
}}

// A finite allowance states the cap and that it is a total, and the
// counterparty is a spender.
view = show("allowance-finite");
if (!view.heading.includes("to spend up to 100 USDC")) throw new Error(`finite heading: ${{view.heading}}`);
if (view.magnitude !== "finite") throw new Error(`finite magnitude: ${{view.magnitude}}`);
if (!view.roles.includes("spender")) throw new Error(`finite roles: ${{view.roles}}`);
if (view.button !== "Approve allowance") throw new Error(`finite button: ${{view.button}}`);
if (!view.primary.includes("not added to any existing allowance")) {{
  throw new Error("the total-not-increment warning is not visible");
}}

// Zero is a revocation, not a cap of zero.
view = show("allowance-zero");
if (!view.heading.includes("allowance to zero")) throw new Error(`zero heading: ${{view.heading}}`);
if (view.magnitude !== "zero") throw new Error(`zero magnitude: ${{view.magnitude}}`);
if (view.heading.includes("spend up to")) throw new Error("zero read as a spending cap");

// Unlimited says so in the heading, and does not lead with the U256 maximum.
view = show("allowance-unlimited");
if (view.heading !== "Allow unlimited USDC spending") throw new Error(`unlimited heading: ${{view.heading}}`);
if (view.magnitude !== "unlimited") throw new Error(`unlimited magnitude: ${{view.magnitude}}`);
if (view.heading.includes("115792089")) throw new Error("the U256 maximum led the heading");
// Deciding must never require reading the raw integer.
if (view.primary.includes("115792089")) throw new Error("the U256 maximum is still a primary fact");
if (!view.technical.includes("115792089")) throw new Error("the exact maximum left technical details");
if (!view.primary.includes("all your current and future USDC")) throw new Error("the unlimited warning is not visible");
const unfamiliar = previewSession("allowance-unlimited");
const unfamiliarPlan = JSON.parse(unfamiliar.review_manifest.canonical_plan);
unfamiliarPlan.evm_review.payloads[0].contract_call.warnings.push("A new warning the renderer does not recognise");
unfamiliar.review_manifest.canonical_plan = JSON.stringify(unfamiliarPlan);
renderReview(unfamiliar);
const unfamiliarPrimary = nodes.review.children.filter(child => child.name !== "details").map(allText).join(" ");
if (!unfamiliarPrimary.includes("A new warning the renderer does not recognise")) {{
  throw new Error("grouping warnings hid an unfamiliar warning");
}}
// The exact value is still recoverable, at full precision, further down.
if (!view.all.includes("115792089237316195423570985008687907853269984665640564039457584007913129639")) {{
  throw new Error("the exact maximum lost precision");
}}

// A structural transfer is useful without borrowing a token identity or
// decimals from the selector. Raw units and the unverified-contract warning
// stay beside the decision.
view = show("structural-transfer");
if (view.heading !== "Review transfer-shaped call for 250000000 raw units") throw new Error(`structural heading: ${{view.heading}}`);
if (view.primary.includes("−250000000 raw units") || view.primary.includes("+250000000 raw units")) {{
  throw new Error(`a structural reading claimed token balance changes: ${{view.primary}}`);
}}
if (!view.primary.includes("has not verified that this contract is a token")) {{
  throw new Error("the structural assurance warning is not visible");
}}
if (view.primary.includes("Bloom Demo Token") || view.primary.includes(" USDC")) {{
  throw new Error("a structural reading borrowed catalog token identity");
}}
if (!view.technical.includes("Decoded from the standard ERC-20 calldata shape")) {{
  throw new Error("the structural assurance explanation disappeared");
}}
if (view.action !== "call" || view.button !== "Approve call" || !view.roles.includes("recipient")) {{
  throw new Error("a structural transfer was not presented as a decoded call");
}}

view = show("structural-allowance-unlimited");
if (view.heading !== "Review approval-shaped call for maximum uint256") throw new Error(`structural unlimited heading: ${{view.heading}}`);
if (!view.primary.includes("maximum uint256") || !view.primary.includes("current and future tokens")) {{
  throw new Error("the structural unlimited warning is not visible");
}}
if (view.primary.includes("115792089")) throw new Error("raw maximum led the structural decision");
if (!view.technical.includes("115792089237316195423570985008687907853269984665640564039457584007913129639")) {{
  throw new Error("the exact structural allowance left the signed details");
}}

// An uninterpretable call says so instead of drawing a transfer.
view = show("deposit-native-opaque");
if (!view.technical.includes("Native value sent") || !view.technical.includes("1 ETH")) {{
  throw new Error("an opaque payable call hid the native value it sends");
}}
for (const name of ["deposit-static", "stake-static", "operator-approval"]) {{
  view = show(name);
  if (view.action !== "call") throw new Error(`generic function became a transfer: ${{name}}`);
  if (view.primary.includes("Requested movements")) throw new Error(`invented balance changes: ${{name}}`);
}}
view = show("opaque-call");
if (!view.technical.includes("0xa9059cbb")) throw new Error("opaque calldata is not in details");
if (view.action !== "opaque") throw new Error(`opaque action: ${{view.action}}`);
if (!view.heading.includes("Bloom cannot read")) throw new Error(`opaque heading: ${{view.heading}}`);
view = show("operator-approval");
if (!view.primary.includes("Function arguments") ||
    !view.primary.includes("setApprovalForAll(address operator, bool approved)") ||
    !view.primary.includes("true")) throw new Error("generic call arguments lost their function context");

// A batch keeps every member, in order, under one approval.
view = show("batch");
if (view.action !== "batch") throw new Error(`batch action: ${{view.action}}`);
if (allText(nodes["page-title"]).includes("Wallet settings")) {{
  throw new Error("a transaction batch was labelled as wallet settings");
}}
if (!view.primary.includes("Transaction 1") || !view.primary.includes("Transaction 2")) {{
  throw new Error("batch members are not listed in order");
}}
if (view.primary.indexOf("Transaction 1") > view.primary.indexOf("Transaction 2")) {{
  throw new Error("batch members are out of order");
}}
if (view.button !== "Approve all transactions") throw new Error(`batch button: ${{view.button}}`);
if (!view.roles.includes("spender") || !view.roles.includes("recipient")) {{
  throw new Error("batch members lost their distinct spender and recipient roles");
}}

// One catalogued member cannot lend its assurance to a structural member.
view = show("mixed-assurance");
if (!view.technical.includes("mixes trusted catalog descriptions with structural calldata readings")) {{
  throw new Error("a mixed batch borrowed the first member's stronger assurance");
}}
if (!view.primary.includes("has not verified that this contract is a token")) {{
  throw new Error("the mixed batch hid its structural member's warning");
}}

// Markup in a publisher's name is text, not markup, and does not reach innerHTML.
view = show("long-identity");
if (view.all.includes("<script>alert(1)</script>") === false) {{
  throw new Error("the publisher name was dropped rather than shown inertly");
}}
if (nodes.review.children.some(function live(n) {{
  if (typeof n === "string") return false;
  return String(n.innerHTML || "").includes("<script>") || n.children.some(live);
}})) {{
  throw new Error("publisher text reached innerHTML");
}}

// Relabelling and reordering every descriptor field cannot move the meaning.
const renamed = previewSession("transfer");
const plan = JSON.parse(renamed.review_manifest.canonical_plan);
const call = plan.evm_review.payloads[0].contract_call;
call.fields = call.fields.slice().reverse().map((field, index) => Object.assign({{}}, field, {{
  label: index === 0 ? "Beneficiary" : "Quantity of value"
}}));
call.intent = "Totally different publisher story";
renamed.review_manifest.canonical_plan = JSON.stringify(plan);
renderReview(renamed);
const relabelled = allText({{textContent: "", innerHTML: "", children: nodes.review.children}});
if (nodes["panel-title"].textContent !== "Send 250 USDC") {{
  throw new Error(`relabelling changed the heading: ${{relabelled}}`);
}}
if (!relabelled.includes("Beneficiary")) {{
  throw new Error("the publisher's own label stopped being shown beside its argument");
}}
"#
    );
    let output = run_node(&script);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A preview is a drawing, not a ceremony. Removing the buttons is the
/// cosmetic half; this is the half that matters — a preview name reaches no
/// session, no approval operation and no completion path, and the whole
/// preview surface exists only in a developer-harness build.
#[tokio::test]
async fn a_preview_name_reaches_no_session_and_cannot_be_completed() {
    let signer = Arc::new(MockSigner::new());
    let broker = CeremonyBroker::new(signer);
    let app = broker.router();
    let get = |uri: &str, token: Option<&str>| {
        let mut builder = Request::builder()
            .uri(uri.to_owned())
            .header(header::HOST, "localhost:18734");
        if let Some(token) = token {
            builder = builder.header("x-bloom-ceremony-token", token);
        }
        builder.body(Body::empty()).unwrap()
    };

    // Only harness builds serve previews. Release builds must refuse them.
    let page = app
        .clone()
        .oneshot(get("/preview/transfer", None))
        .await
        .unwrap();
    assert_eq!(
        page.status(),
        if cfg!(feature = "triad-dev-harness") {
            StatusCode::OK
        } else {
            StatusCode::NOT_FOUND
        }
    );

    // The browser reads the same catalog compiled into the decoder.
    let tokens = app
        .clone()
        .oneshot(get("/preview/tokens.json", None))
        .await
        .unwrap();
    assert_eq!(
        tokens.status(),
        if cfg!(feature = "triad-dev-harness") {
            StatusCode::OK
        } else {
            StatusCode::NOT_FOUND
        }
    );
    if cfg!(feature = "triad-dev-harness") {
        let bytes = axum::body::to_bytes(tokens.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let listed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            listed,
            serde_json::to_value(bloom_broker_api::known_tokens()).unwrap()
        );
    }

    // Every approval path refuses a preview name. It is not a token, so it
    // resolves to nothing: there is no session to read and none to complete.
    for name in [
        "transfer",
        "tokens",
        "tokens.json",
        "transfer-dai",
        "allowance-unlimited",
        "batch",
        "index",
        "enso-output",
        "enso-shortcut",
        "enso-allowance",
        "polymarket-auth",
        "polymarket-order",
    ] {
        let session = app
            .clone()
            .oneshot(get("/api/session", Some(name)))
            .await
            .unwrap();
        assert_ne!(
            session.status(),
            StatusCode::OK,
            "preview name `{name}` resolved to a session"
        );
        let by_id = app
            .clone()
            .oneshot(get(&format!("/api/session/{name}"), Some(name)))
            .await
            .unwrap();
        assert_ne!(
            by_id.status(),
            StatusCode::OK,
            "preview name `{name}` resolved to a session by id"
        );
        let complete = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/session/{name}/complete"))
                    .header(header::HOST, "localhost:18734")
                    .header("x-bloom-ceremony-token", name)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("origin", "http://localhost:18734")
                    .header("sec-fetch-site", "same-origin")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(
            complete.status(),
            StatusCode::OK,
            "preview name `{name}` completed a ceremony"
        );
    }
}

/// Two differently configured Brokers in one process isolate Host, Origin,
/// generated URLs, and completion: each mints URLs under its own origin,
/// refuses the other's Host/Origin, and the default broker still completes a
/// real registration through its router with the software authenticator.
/// Alternate-port real-Signer completion awaits the Signer ceremony_port
/// change (pinned Signer still pins `http://localhost:18734`), so the
/// alternate instance proves routing isolation while completion there runs
/// through the mock-backed router path below at the Host/Origin layer.
#[tokio::test]
async fn two_differently_configured_brokers_isolate_ceremony_origin() {
    let (_a_v4, _a_v6, endpoint_a) = ephemeral_endpoint_pair();
    let (_b_v4, _b_v6, endpoint_b) = ephemeral_endpoint_pair();
    assert_ne!(endpoint_a, endpoint_b);
    assert_ne!(endpoint_a.port(), 18_734);
    assert_ne!(endpoint_b.port(), 18_734);

    let broker_a = CeremonyBroker::new_with_endpoint(Arc::new(MockSigner::new()), endpoint_a);
    let broker_b = CeremonyBroker::new_with_endpoint(Arc::new(MockSigner::new()), endpoint_b);

    // Router auth enforces expiry against the real clock, so prepare with
    // real wall-clock time (as the browser path does).
    let now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let prepared_a = prepare(
        &broker_a,
        operation("a1"),
        Some(Token::new("wallet-iso-a").unwrap()),
        now_ms,
    );
    let prepared_b = prepare(
        &broker_b,
        operation("b1"),
        Some(Token::new("wallet-iso-b").unwrap()),
        now_ms,
    );
    assert!(
        prepared_a
            .ceremony_url
            .starts_with(&format!("{}/ceremony/", endpoint_a.origin())),
        "broker A must mint its own origin URL: {}",
        prepared_a.ceremony_url
    );
    assert!(
        prepared_b
            .ceremony_url
            .starts_with(&format!("{}/ceremony/", endpoint_b.origin())),
        "broker B must mint its own origin URL: {}",
        prepared_b.ceremony_url
    );
    // public_status serves the same instance URL while awaiting the user.
    let status_a = broker_a.public_status(&operation("a1")).unwrap();
    assert_eq!(
        status_a.ceremony_url.as_deref(),
        Some(prepared_a.ceremony_url.as_str())
    );

    let token_a = url_token(&prepared_a.ceremony_url);
    let app_a = broker_a.clone().router();

    // Correct Host succeeds.
    let ok = app_a
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, endpoint_a.host())
                .header("x-bloom-ceremony-token", &token_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    // Wrong Host values fail: the other instance, an attacker host, and IP
    // literals never authenticate.
    for wrong_host in [
        endpoint_b.host(),
        "localhost:18734".to_owned(),
        "attacker.invalid:18734".to_owned(),
        format!("127.0.0.1:{}", endpoint_a.port()),
        format!("[::1]:{}", endpoint_a.port()),
    ] {
        let denied = app_a
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/session")
                    .header(header::HOST, wrong_host.clone())
                    .header("x-bloom-ceremony-token", &token_a)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            denied.status(),
            StatusCode::FORBIDDEN,
            "wrong Host {wrong_host} must be refused"
        );
    }

    // Static assets enforce the same instance Host.
    let asset_ok = app_a
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/app.js")
                .header(header::HOST, endpoint_a.host())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(asset_ok.status(), StatusCode::OK);
    let asset_denied = app_a
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/app.js")
                .header(header::HOST, endpoint_b.host())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(asset_denied.status(), StatusCode::FORBIDDEN);

    // A token minted by B is unknown to A even with A's correct Host.
    let token_b = url_token(&prepared_b.ceremony_url);
    let cross = app_a
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/session")
                .header(header::HOST, endpoint_a.host())
                .header("x-bloom-ceremony-token", &token_b)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross.status(), StatusCode::FORBIDDEN);

    // Mutations with the wrong Origin fail on the alternate instance.
    let ceremony_id_a = broker_a
        .public_status(&operation("a1"))
        .unwrap()
        .ceremony_id
        .to_string();
    let wrong_origin = app_a
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/session/{ceremony_id_a}/cancel"))
                .header(header::HOST, endpoint_a.host())
                .header(header::ORIGIN, endpoint_b.origin())
                .header("x-bloom-ceremony-token", &token_a)
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_origin.status(), StatusCode::FORBIDDEN);

    // The software authenticator signs the instance origin it is given.
    let driver = VirtualAuthenticator::from_seed_with_origin(b"iso-seed", &endpoint_a.origin());
    let probe = driver.assertion(b"iso-challenge", 1);
    let client_data: serde_json::Value =
        serde_json::from_slice(&probe.client_data_json.decode()).unwrap();
    assert_eq!(client_data["origin"], endpoint_a.origin());

    // Real Signer completion still works on the default broker in the same
    // process, through its router, with the default-origin authenticator.
    let broker_d = CeremonyBroker::new(real_ceremony_signer());
    let now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let operation_id = operation("c1");
    let prepared = broker_d
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletRegistration,
                custody_operation_id: operation_id.clone(),
                wallet_id: Some(Token::new("wallet-iso-default").unwrap()),
                key_ref: None,
                exact_terms_digest: digest("51"),
                expected_input_class: Token::new("passkey-prf").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: Some(bloom_signer_api::WalletSeedProfile::Bip39MulticurveV1),
                derivation_requests: Vec::new(),
            },
            now_ms,
        )
        .unwrap();
    assert!(
        prepared
            .ceremony_url
            .starts_with("http://localhost:18734/ceremony/"),
        "default broker keeps the default origin: {}",
        prepared.ceremony_url
    );
    let ceremony_id = broker_d
        .public_status(&operation_id)
        .unwrap()
        .ceremony_id
        .to_string();
    let token = url_token(&prepared.ceremony_url);
    let app = broker_d.router();
    let session_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/session/{ceremony_id}"))
                .header(header::HOST, "localhost:18734")
                .header("x-bloom-ceremony-token", &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(session_response.status(), StatusCode::OK);
    let session: serde_json::Value = serde_json::from_slice(
        &session_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let first_challenge: CeremonyChallenge =
        serde_json::from_value(session["challenges"][0]["binding"].clone()).unwrap();
    let second_challenge: CeremonyChallenge =
        serde_json::from_value(session["challenges"][1]["binding"].clone()).unwrap();
    let contribution: CustodySignerContribution =
        serde_json::from_value(session["signer_contribution"].clone()).unwrap();
    let authenticator = VirtualAuthenticator::generate();
    let attestation = authenticator.attestation(&first_challenge.canonical_bytes().unwrap());
    let assertion = authenticator.assertion(&second_challenge.canonical_bytes().unwrap(), 1);
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::WalletRegistration,
        custody_operation_id: operation_id,
        signer_nonce: contribution.signer_nonce.clone(),
        signer_contribution_digest: contribution.digest().unwrap(),
        wallet_id: contribution.wallet_id.clone(),
        key_ref: None,
        credential_id: Some(attestation.credential_id.clone()),
        expected_input_class: Token::new("passkey-prf").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let envelope = seal_hpke(
        &contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &authenticator.deterministic_prf(),
    )
    .unwrap();
    let completed = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/session/{ceremony_id}/complete"))
                .header(header::HOST, "localhost:18734")
                .header(header::ORIGIN, "http://localhost:18734")
                .header("x-bloom-ceremony-token", token)
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "proof": {
                            "kind": "registration",
                            "attestation": attestation,
                            "prf_assertion": assertion
                        },
                        "encrypted_input": envelope,
                        "public_binding_digest": digest("51")
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(completed.status(), StatusCode::OK);
}

/// Answers the four cross-surface Signer calls with fixed, self-consistent
/// values and delegates every other method to [`MockSigner`], so a test can
/// drive the paired-enrollment HTTP routes without WebAuthn material.
struct CrossSurfaceSigner {
    inner: MockSigner,
    pairing: parking_lot::Mutex<Option<bloom_signer_api::CrossSurfacePairing>>,
    reported_capability: parking_lot::Mutex<Option<bloom_signer_api::Base64UrlBytes>>,
}

impl CrossSurfaceSigner {
    fn new() -> Self {
        Self {
            inner: MockSigner::new(),
            pairing: parking_lot::Mutex::new(None),
            reported_capability: parking_lot::Mutex::new(None),
        }
    }

    fn challenge(
        pairing: &bloom_signer_api::CrossSurfacePairing,
        phase: CeremonyPhase,
    ) -> CeremonyChallenge {
        CeremonyChallenge {
            surface: pairing.destination_surface.clone(),
            schema: Token::new("bloom.ceremony.challenge.v1").unwrap(),
            ceremony_id: pairing.pairing_id.clone(),
            ceremony_kind: CeremonyKind::CredentialAdd,
            operation_id: pairing.operation_id.clone(),
            signer_nonce: pairing.destination_challenge.clone(),
            review_manifest_digest: pairing.exact_terms_digest.clone(),
            signer_contribution_digest: pairing.pairing_id.clone(),
            exact_terms_digest: pairing.exact_terms_digest.clone(),
            phase,
        }
    }
}

impl CeremonySigner for CrossSurfaceSigner {
    fn surface_status(
        &self,
    ) -> Result<bloom_signer_api::SurfaceStatus, bloom_signer_api::ProtocolError> {
        self.inner.surface_status()
    }

    fn credential_list_public(
        &self,
        request: bloom_signer_api::WalletRequest,
    ) -> Result<Vec<bloom_signer_api::CredentialPublic>, bloom_signer_api::ProtocolError> {
        self.inner.credential_list_public(request)
    }

    fn cross_surface_pair_start(
        &self,
        request: bloom_signer_api::CrossSurfacePairStartRequest,
    ) -> Result<bloom_signer_api::CrossSurfacePairing, bloom_signer_api::ProtocolError> {
        let pairing = bloom_signer_api::CrossSurfacePairing {
            pairing_id: digest("c1"),
            destination_surface: request.destination_surface,
            operation_id: request.operation_id,
            exact_terms_digest: request.exact_terms_digest,
            destination_hpke_public_key: request.destination_hpke_public_key,
            destination_challenge: digest("c2"),
            confirmation_code: "123456".into(),
            expires_at_ms: request.expires_at_ms,
        };
        *self.pairing.lock() = Some(pairing.clone());
        Ok(pairing)
    }

    fn cross_surface_prepare_source(
        &self,
        request: bloom_signer_api::CrossSurfacePrepareSourceRequest,
    ) -> Result<bloom_signer_api::CrossSurfaceSourcePrepared, bloom_signer_api::ProtocolError> {
        let pairing = self.pairing.lock().clone().unwrap();
        let bytes = |fill: u8| bloom_signer_api::Base64UrlBytes::from_bytes(&[fill; 32]);
        Ok(bloom_signer_api::CrossSurfaceSourcePrepared {
            source_challenge: Self::challenge(&pairing, CeremonyPhase::Approve),
            destination_challenges: vec![
                Self::challenge(&pairing, CeremonyPhase::RegisterCredential),
                Self::challenge(&pairing, CeremonyPhase::ConfirmPrf),
            ],
            pairing,
            source_surface: request.source_surface,
            wallet_id: request.wallet_id,
            source_credentials: Vec::new(),
            source_prf_inputs: Vec::new(),
            destination_user_handle: bytes(3),
            destination_prf_salt: bytes(4),
            source_hpke_recipient_key: bytes(5),
            destination_hpke_recipient_key: bytes(6),
            credential_authority_generation: DecimalU64::new(1),
            destination_existing_credentials: vec![bytes(1)],
            signer_signature: bloom_signer_api::Base64UrlBytes::from_bytes(&[7; 64]),
        })
    }

    fn cross_surface_complete_source(
        &self,
        request: bloom_signer_api::CrossSurfaceCompleteSourceRequest,
    ) -> Result<bloom_signer_api::CrossSurfaceHandoff, bloom_signer_api::ProtocolError> {
        let pairing = self.pairing.lock().clone().unwrap();
        Ok(bloom_signer_api::CrossSurfaceHandoff {
            pairing_id: request.pairing_id,
            encrypted_capability: bloom_signer_api::HpkeEnvelope {
                kem_output: bloom_signer_api::Base64UrlBytes::from_bytes(&[8; 32]),
                ciphertext: bloom_signer_api::Base64UrlBytes::from_bytes(&[9; 48]),
            },
            expires_at_ms: pairing.expires_at_ms,
        })
    }

    fn cross_surface_already_registered(
        &self,
        request: bloom_signer_api::CrossSurfaceAlreadyRegisteredRequest,
    ) -> Result<bloom_signer_api::CeremonyPublicStatus, bloom_signer_api::ProtocolError> {
        let pairing = self.pairing.lock().clone().unwrap();
        *self.reported_capability.lock() = Some(request.capability);
        Ok(bloom_signer_api::CeremonyPublicStatus {
            ceremony_id: request.pairing_id,
            ceremony_kind: CeremonyKind::CredentialAdd,
            operation_id: request.operation_id,
            state: bloom_signer_api::CeremonyState::AlreadyRegistered,
            expires_at_ms: pairing.expires_at_ms,
            ceremony_url: None,
            receipt_digest: None,
        })
    }

    fn prepare_approval(
        &self,
        request: CeremonyPrepareRequest,
        now_ms: u64,
    ) -> Result<SignerPreparedApproval, bloom_signer_api::ProtocolError> {
        self.inner.prepare_approval(request, now_ms)
    }

    fn complete_approval(
        &self,
        request: CeremonyCompleteRequest,
        now_ms: u64,
    ) -> Result<SignerActivationReceipt, bloom_signer_api::ProtocolError> {
        self.inner.complete_approval(request, now_ms)
    }

    fn prepare_custody(
        &self,
        request: CustodyPrepareRequest,
        now_ms: u64,
    ) -> Result<SignerPreparedCustody, bloom_signer_api::ProtocolError> {
        self.inner.prepare_custody(request, now_ms)
    }

    fn complete_custody(
        &self,
        request: CustodyCompleteRequest,
        now_ms: u64,
    ) -> Result<CustodyResult, bloom_signer_api::ProtocolError> {
        self.inner.complete_custody(request, now_ms)
    }

    fn bind_custody_output_recipient(
        &self,
        operation_id: &OperationId,
        recipient_key: bloom_signer_api::Base64UrlBytes,
        now_ms: u64,
    ) -> Result<SignerPreparedCustody, bloom_signer_api::ProtocolError> {
        self.inner
            .bind_custody_output_recipient(operation_id, recipient_key, now_ms)
    }

    fn cancel(&self, operation_id: &OperationId) -> Result<(), bloom_signer_api::ProtocolError> {
        self.inner.cancel(operation_id)
    }

    fn status(
        &self,
        operation_id: &OperationId,
    ) -> Result<SignerCeremonyStatus, bloom_signer_api::ProtocolError> {
        self.inner.status(operation_id)
    }
}

#[tokio::test]
async fn destination_reports_an_already_registered_device_over_http() {
    let now_ms: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let signer = Arc::new(CrossSurfaceSigner::new());
    let broker = CeremonyBroker::new(signer.clone());
    let prepared = broker
        .prepare_cross_surface(
            bloom_broker_api::CeremonyCrossSurfacePrepareRequest {
                operation_id: operation("e1"),
                wallet_id: Token::new("main").unwrap(),
                destination: bloom_broker_api::CeremonySurfaceSelection::Local,
            },
            now_ms,
        )
        .unwrap();
    let app = broker.router();
    let call = |method: &str, uri: String, token: &str, body: Option<serde_json::Value>| {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, "localhost:18734")
            .header("x-bloom-ceremony-token", token);
        if body.is_some() {
            request = request
                .header(header::ORIGIN, "http://localhost:18734")
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin");
        }
        let request = request
            .body(Body::from(body.map(|b| b.to_string()).unwrap_or_default()))
            .unwrap();
        let app = app.clone();
        async move {
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_default(),
            )
        }
    };
    let destination_token = url_token(&prepared.destination_url);
    let destination_id = prepared.ceremony_id.to_string();
    let capability = serde_json::json!({
        "capability": bloom_signer_api::Base64UrlBytes::from_bytes(&[10; 32]),
    });

    // Before the existing passkey approves there is no handoff, so the
    // destination cannot claim a match.
    let (status, _) = call(
        "POST",
        format!("/api/cross/{destination_id}/pair"),
        &destination_token,
        Some(serde_json::json!({
            "destination_hpke_public_key": bloom_signer_api::Base64UrlBytes::from_bytes(&[2; 32]),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        "POST",
        format!("/api/cross/{destination_id}/already-registered"),
        &destination_token,
        Some(capability.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "no handoff yet");
    assert!(signer.reported_capability.lock().is_none());

    // The existing passkey approves on the source page.
    let (_, paired) = call(
        "POST",
        format!("/api/cross/{destination_id}/pair"),
        &destination_token,
        Some(serde_json::json!({
            "destination_hpke_public_key": bloom_signer_api::Base64UrlBytes::from_bytes(&[2; 32]),
        })),
    )
    .await;
    let source_token = url_token(paired["source_url"].as_str().unwrap());
    let (status, source) = call("GET", "/api/session".into(), &source_token, None).await;
    assert_eq!(status, StatusCode::OK);
    let source_id = source["ceremony_id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        "POST",
        format!("/api/cross/{source_id}/authorize"),
        &source_token,
        Some(serde_json::json!({
            "authority_assertion": {
                "credential_id": "AQ", "authenticator_data": "Ag",
                "client_data_json": "Aw", "signature": "BA", "user_handle": null
            },
            "encrypted_authority_prf": {"kem_output": "BQ", "ciphertext": "Bg"},
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // The destination's provider already holds a wallet passkey: Signer is
    // told with the handoff capability and the ceremony ends, unchanged.
    let (status, body) = call(
        "POST",
        format!("/api/cross/{destination_id}/already-registered"),
        &destination_token,
        Some(capability.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, serde_json::json!({"state": "already_registered"}));
    assert_eq!(
        signer
            .reported_capability
            .lock()
            .as_ref()
            .map(|c| c.encoded().to_owned()),
        capability["capability"].as_str().map(str::to_owned)
    );
    let status_view = broker.public_status(&operation("e1")).unwrap();
    assert_eq!(status_view.state, CeremonyState::AlreadyRegistered);
    assert!(status_view.ceremony_url.is_none());
    assert!(status_view.receipt_digest.is_none());

    // The terminal session no longer accepts its token.
    let (status, _) = call(
        "POST",
        format!("/api/cross/{destination_id}/already-registered"),
        &destination_token,
        Some(capability),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// Runs a CommonJS script in Node, fed on stdin: the shipped asset alone is
/// larger than Linux's 128 KiB limit on a single `node -e` argument.
fn run_node(script: &str) -> std::process::Output {
    use std::io::Write as _;
    let mut child = std::process::Command::new("node")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("Node.js is required to validate the shipped ceremony asset");
    let mut stdin = child.stdin.take().expect("node stdin");
    let script = script.to_owned();
    // Write from another thread so a chatty script cannot block on a full
    // stdout pipe while its input is still being written.
    let writer = std::thread::spawn(move || stdin.write_all(script.as_bytes()));
    let output = child.wait_with_output().expect("node output");
    writer
        .join()
        .expect("node stdin writer")
        .expect("write node script");
    output
}

#[test]
fn key_scope_and_grouped_session_review_helpers_execute_without_scope_errors() {
    let source = include_str!("../src/ceremony_assets/app.js");
    let start = source.find("const PETAL_ACTIONS").unwrap();
    let end = source[start..].find("// Policy updates:").unwrap() + start;
    let functions = &source[start..end];
    let script = format!(
        r#"
const fmtRemaining = value => String(value);
const shortDigest = value => String(value);
const escapeHtml = value => String(value);
const canonicalJson = value => JSON.stringify(value);
{functions}
const key=describePetalScope({{allowed_operation_classes:["polymarket.order"],maximum_lifetime_ms:"60000",package_hash:"abc"}});
if (!key || !key.facts.some(f=>f[0]==="Session lasts")) throw new Error("key-scope review failed");
const asset={{chain:"evm-137",asset:"pusd"}};
const budget={{per_action_value_limits:[{{asset,maximum:"100000000"}}],limits:{{value_limits:[{{asset,lifetime:"999999999999999999999999999999",rolling_windows:[{{maximum:"1000000000",duration_ms:"86400000"}}]}}]}},token_policy:{{schema_version:3,assets:[{{asset,decimals:6,symbol:"pUSD"}}],member_templates:[{{subject:{{kind:"petal",package_hash:"reviewed-package",route:"reviewed-route"}},provenance_digest:"reviewed-provenance"}}]}}}};
const terms={{subject:{{package_hash:"abc"}},selector:{{kind:"petal",package_hash:"abc",allowed_operation_classes:["example.action"]}},limits:{{max_operations:"18446744073709551615"}},session_budget:budget,not_before_ms:"1000",expires_at_ms:"18446744073709551615",activation_mode:{{kind:"durable_local"}}}};
const session=describePetalApproval({{canonical_plan:JSON.stringify({{terms,package_display_name:"Reviewed package",session_budget_id:"budget-identity",asset_amounts:[]}})}});
const facts=JSON.stringify(session.facts);
for(const needle of ["budget-identity","100 pUSD","1000 pUSD","24 hours","Until you revoke","reviewed-package","reviewed-route","reviewed-provenance","Token limits are shared by approvals using this budget"]) {{if(!facts.includes(needle)) throw new Error("token review omitted "+needle);}}
if(facts.includes("CoinGecko") || facts.includes("nominal") || facts.includes("USD caps")) throw new Error("retired pricing shown");
const generic=describePetalApproval({{canonical_plan:JSON.stringify({{terms:{{...terms,selector:{{kind:"petal",allowed_operation_classes:["generic.action"]}}}}}})}});
if(!generic.warning.includes("Amounts are reported by") || !generic.warning.includes("does not independently verify")) throw new Error("generic assurance overstated");
const nativeScope={{actions:["native_transfer"],chains:[{{chain:"solana-mainnet",genesis_hash:"reviewed-genesis"}}],destinations:[{{chain:"solana-mainnet",destination:"reviewed-recipient"}}],per_action_value_limits:[{{asset:{{chain:"solana-mainnet",asset:"native"}},maximum:"123456789"}}]}};
const nativeReview=describePetalApproval({{canonical_plan:JSON.stringify({{terms:{{...terms,selector:{{kind:"native_session",scope:nativeScope}}}},session_budget_id:"budget-identity"}})}});
for(const needle of ["reviewed-genesis","reviewed-recipient","123456789"]) {{if(!JSON.stringify(nativeReview.facts).includes(needle))throw new Error("native scope omitted "+needle);}}
process.stdout.write("session-review-ok");
"#
    );
    let output = run_node(&script);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "session-review-ok");
}

#[tokio::test]
async fn onboarding_page_is_local_and_host_bound_with_a_narrow_bridge_csp() {
    let broker = CeremonyBroker::new(Arc::new(MockSigner::new()));
    let app = broker.router();
    let get = |path: &str, host: &str| {
        Request::builder()
            .uri(path)
            .header(header::HOST, host)
            .body(Body::empty())
            .unwrap()
    };
    let page = app
        .clone()
        .oneshot(get("/onboarding/", "localhost:18734"))
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let csp = page.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(csp.contains("connect-src 'self' http://127.0.0.1:*"));
    assert!(csp.contains("frame-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert_eq!(page.headers()["x-frame-options"], "DENY");
    assert_eq!(page.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        !page
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    );
    let html = String::from_utf8(
        page.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("/assets/style.css"));
    assert!(html.contains("/assets/theme.css"));
    for path in [
        "/onboarding/",
        "/onboarding/app.js",
        "/onboarding/style.css",
    ] {
        let wrong_host = app
            .clone()
            .oneshot(get(path, "attacker.example"))
            .await
            .unwrap();
        assert_eq!(wrong_host.status(), StatusCode::NOT_FOUND);
        assert!(
            wrong_host.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("frame-ancestors 'none'")
        );
    }
    let remote = broker
        .for_remote_origin("https://abcdefghijklmnopqrstuv2345.relay.bloom.directory")
        .unwrap()
        .router();
    for path in [
        "/onboarding/",
        "/onboarding/app.js",
        "/onboarding/style.css",
    ] {
        let denied = remote
            .clone()
            .oneshot(get(
                path,
                "abcdefghijklmnopqrstuv2345.relay.bloom.directory",
            ))
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn onboarding_framing_requires_a_valid_local_ceremony_capability_and_explicit_opt_in() {
    let broker = CeremonyBroker::new_with_manifest_signer(
        Arc::new(MockSigner::new()),
        Token::new("broker-review-key").unwrap(),
        SigningKey::from_bytes(&[31; 32]),
    );
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let prepared = broker
        .prepare_approval(approval_request(), ReviewManifestContext::default(), now_ms)
        .unwrap();
    let token = url_token(&prepared.ceremony_url);
    let app = broker.router();
    for query in ["", "?onboarding=0", "?onboarding=1"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/ceremony/{token}{query}"))
                    .header(header::HOST, "localhost:18734")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let embed = query == "?onboarding=1";
        assert_eq!(
            response.headers()["x-frame-options"],
            if embed { "SAMEORIGIN" } else { "DENY" }
        );
        assert!(
            response.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains(if embed {
                    "frame-ancestors 'self'"
                } else {
                    "frame-ancestors 'none'"
                })
        );
    }
    let invalid = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ceremony/invalid?onboarding=1")
                .header(header::HOST, "localhost:18734")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid.status(), StatusCode::NOT_FOUND);
    assert_eq!(invalid.headers()["x-frame-options"], "DENY");
    let remote = broker
        .for_remote_origin("https://abcdefghijklmnopqrstuv2345.relay.bloom.directory")
        .unwrap()
        .router();
    let denied = remote
        .oneshot(
            Request::builder()
                .uri(format!("/ceremony/{token}?onboarding=1"))
                .header(
                    header::HOST,
                    "abcdefghijklmnopqrstuv2345.relay.bloom.directory",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(denied.headers()["x-frame-options"], "DENY");
    let hosted_shell = broker
        .for_remote_origin("https://abcdefghijklmnopqrstuv2345.relay.bloom.directory")
        .unwrap()
        .router()
        .oneshot(
            Request::builder()
                .uri("/ceremony/?onboarding=1")
                .header(
                    header::HOST,
                    "abcdefghijklmnopqrstuv2345.relay.bloom.directory",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hosted_shell.status(), StatusCode::OK);
    assert_eq!(hosted_shell.headers()["x-frame-options"], "DENY");
}
