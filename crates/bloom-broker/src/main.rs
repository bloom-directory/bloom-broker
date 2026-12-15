//! OS-activated Bloom Broker service process.

#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{ErrorKind, Read as _, Write as _},
    os::unix::fs::{MetadataExt, OpenOptionsExt as _, PermissionsExt as _, chown},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use bloom_audit_checkpoint::{
    AppendOutcome, AuthorityEdgeHistory, CheckpointDecision, CheckpointDecisionOutcome,
    CheckpointError, CheckpointSink, CheckpointStore, PinnedAuditKey,
};
use bloom_broker::{
    assurance_verifiers::SolanaSystemTransferVerifier,
    authority::{AssuranceRegistry, AuthorityError, BrokerAuthority},
    ceremony::{
        CeremonyBroker, CeremonyEndpoint, DEFAULT_CEREMONY_PORT, DEFAULT_REMOTE_UPSTREAM_PORT,
    },
    clock::BrokerClock,
    journal::{AuditSigner, BrokerJournal, JournalError, UnsupportedStoreVersion},
    service::BrokerRpcService,
    signer_client::BrokerSignerClient,
};
use bloom_broker_api::{
    Base64UrlBytes, Digest32, MachineBrokerRequest, MachineBrokerResponse, MachineBrokerService,
    ProtocolError, ProtocolErrorCode, ProvenanceCatalog, SignedJournalHead, Token,
    is_read_only_method,
};
use bloom_platform_containment::NetworkContainmentGuard;
use bloom_relay_client::{TunnelClient, TunnelConfig, probe_public_health};
use bloom_signer_api::{
    BrokerSignerRequest, BrokerSignerResponse, ControlRequest, ControlResponse,
    Empty as SignerEmpty, ExposureMode, ProtocolError as SignerProtocolError,
    ProtocolErrorCode as SignerProtocolErrorCode, RevocationControlService, SurfaceEffectiveReport,
};
#[cfg(feature = "triad-dev-harness")]
use bloom_triad_local_transport::load_developer_identity_and_manifest;
use bloom_triad_local_transport::{
    AuthenticatedRequestContext, EndpointQuota, JournalExchange, LocalIdentity, PeerAcl,
    load_identity_and_manifest,
};
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use rustls::{ClientConfig as RustlsClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::{
    io::AsyncReadExt as _,
    net::{UnixListener, UnixStream},
    sync::{Semaphore, watch},
};
use tracing::Instrument as _;
use zeroize::Zeroize;

mod remote_material;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BrokerConfig {
    journal_path: PathBuf,
    authority_path: PathBuf,
    ceremony_path: PathBuf,
    #[serde(default)]
    remote_tls: Option<RemoteTlsConfig>,
    signer_socket_path: PathBuf,
    broker_signing_key_id: String,
    broker_signing_seed_hex: String,
    audit_key_id: String,
    audit_signing_seed_hex: String,
    #[serde(default)]
    audit_historical_public_keys: Vec<AuditPublicKeyConfig>,
    #[serde(default)]
    audit_rotation_previous_key: Option<AuditPreviousSigningKeyConfig>,
    review_manifest_key_id: String,
    review_manifest_signing_seed_hex: String,
    installer_key_id: String,
    installer_public_key_hex: String,
    signer_ceremony_key_id: String,
    signer_ceremony_public_key_hex: String,
    signer_revocation_key_id: String,
    signer_revocation_public_key_hex: String,
    provenance_catalog_path: PathBuf,
    /// Optional path to an owner-installed ceremony stylesheet. It is read
    /// once here and served at `/assets/theme.css` after the default sheet;
    /// no other file is reachable through that route. It is trusted UI code:
    /// arbitrary CSS can obscure a warning or a control, so it comes from the
    /// owner's configuration and never from a request, a descriptor or a URL.
    #[serde(default)]
    ceremony_theme_css_path: Option<PathBuf>,
    policy_keys: Vec<PolicyKeyConfig>,
    build_digest: String,
    /// Non-secret global ceremony admission limits. Kept as a raw document so
    /// the secret-bearing configuration never enters the layered merge; see
    /// [`bloom_broker::config`].
    #[serde(default)]
    ceremony_limits: Option<serde_json::Value>,
    #[serde(default)]
    ceremony_port: Option<u16>,
    #[serde(default)]
    checkout_socket_path: Option<PathBuf>,
    #[serde(default)]
    checkout_uid: Option<u32>,
    /// Optional loopback port for the hosted-relay upstream, so a second
    /// development Triad can serve a relay surface beside the installed one.
    /// Missing keeps the default 18735; an explicit integer 1 through 65535
    /// that differs from the ceremony port is validated before listeners open.
    #[serde(default)]
    remote_upstream_port: Option<u16>,
    network_containment: Option<NetworkContainmentConfig>,
    maximum_connections: usize,
    maximum_in_flight_mutations: usize,
    maximum_requests_per_window: usize,
    request_window_ms: u64,
    maximum_journal_admissions_per_window: usize,
    journal_window_ms: u64,
    control_maximum_connections: usize,
    control_maximum_in_flight_mutations: usize,
    control_maximum_requests_per_window: usize,
    control_request_window_ms: u64,
    control_maximum_journal_admissions_per_window: usize,
    control_journal_window_ms: u64,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteTlsConfig {
    bundle_path: PathBuf,
    #[serde(default)]
    gateway: Option<std::net::SocketAddr>,
    control_ca_path: PathBuf,
    tunnel_credential_path: PathBuf,
    #[serde(default)]
    dns_credential_path: Option<PathBuf>,
}

impl RemoteTlsConfig {
    fn defaults(config_dir: &Path) -> Self {
        Self {
            bundle_path: config_dir.join("relay-tls-bundle.json"),
            gateway: None,
            control_ca_path: config_dir.join("relay-control-ca.pem"),
            tunnel_credential_path: config_dir.join("relay-tunnel.credential"),
            dns_credential_path: Some(config_dir.join("relay-dns.credential")),
        }
    }

    fn dns_credential_path(&self) -> PathBuf {
        self.dns_credential_path.clone().unwrap_or_else(|| {
            self.tunnel_credential_path
                .parent()
                .unwrap_or(Path::new("/etc/bloom/broker"))
                .join("relay-dns.credential")
        })
    }

    fn resolve(mut self, config_dir: &Path) -> Self {
        fn path(base: &Path, candidate: PathBuf) -> PathBuf {
            if candidate.is_absolute() {
                candidate
            } else {
                base.join(candidate)
            }
        }
        self.bundle_path = path(config_dir, self.bundle_path);
        self.control_ca_path = path(config_dir, self.control_ca_path);
        self.tunnel_credential_path = path(config_dir, self.tunnel_credential_path);
        self.dns_credential_path = self
            .dns_credential_path
            .map(|candidate| path(config_dir, candidate));
        self
    }
}

const RELAY_STATE_DIR_ENV: &str = "BLOOM_BROKER_RELAY_STATE_DIR";

fn resolve_remote_tls_config(
    configured: Option<RemoteTlsConfig>,
    config_dir: &Path,
    relay_state_dir: Option<PathBuf>,
) -> Result<RemoteTlsConfig, std::io::Error> {
    if let Some(configured) = configured {
        return Ok(configured.resolve(config_dir));
    }

    let Some(relay_state_dir) = relay_state_dir else {
        return Ok(RemoteTlsConfig::defaults(config_dir));
    };
    if !relay_state_dir.is_absolute() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "{RELAY_STATE_DIR_ENV} must be an absolute path, got {}",
                relay_state_dir.display()
            ),
        ));
    }
    Ok(RemoteTlsConfig::defaults(&relay_state_dir))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditPublicKeyConfig {
    key_id: String,
    public_key_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditPreviousSigningKeyConfig {
    key_id: String,
    signing_seed_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkContainmentConfig {
    status_path: PathBuf,
    login_uid: u32,
    maximum_age_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyKeyConfig {
    wallet_id: String,
    key_id: String,
    public_key_hex: String,
}

#[derive(Serialize)]
struct StartupFailure<'a> {
    schema: &'static str,
    state: &'static str,
    incident: &'static str,
    address: &'a str,
    message: &'static str,
    observed_at_ms: u64,
}

impl Drop for BrokerConfig {
    fn drop(&mut self) {
        self.broker_signing_seed_hex.zeroize();
        self.audit_signing_seed_hex.zeroize();
        if let Some(previous) = &mut self.audit_rotation_previous_key {
            previous.signing_seed_hex.zeroize();
        }
        self.review_manifest_signing_seed_hex.zeroize();
    }
}

const OBSERVABILITY_INIT_FAILURE_MESSAGE: &str =
    "Bloom Broker logging initialization failed; exiting safely";

#[derive(Debug)]
struct TrustedTerminalError(Box<dyn std::error::Error>);

impl std::fmt::Display for TrustedTerminalError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Bloom Broker failed after trusted service metadata was loaded")
    }
}

impl std::error::Error for TrustedTerminalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    if std::env::args_os().len() == 2
        && std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--version"))
    {
        println!("bloom-broker {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    // Broker uses AWS-LC for browser TLS and ACME. Relay dependencies also
    // enable ring, so rustls cannot infer a process-wide provider from features.
    if rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .is_err()
    {
        eprintln!("Bloom Broker TLS provider initialization failed");
        std::process::exit(1);
    }
    if init_observability().is_err() {
        eprintln!("{OBSERVABILITY_INIT_FAILURE_MESSAGE}");
        std::process::exit(1);
    }
    if let Err(error) = run().await {
        log_unreported_run_failure(error.as_ref());
        std::process::exit(1);
    }
}

fn log_unreported_run_failure(error: &(dyn std::error::Error + 'static)) {
    if error.downcast_ref::<TrustedTerminalError>().is_none() {
        let reason = FailureReason::of(error);
        tracing::error!(
            event = "service.fatal",
            service = "broker",
            error_kind = "bootstrap_failure",
            reason = reason.code,
            reason_detail = reason.detail,
            found_version = reason.found_version,
            supported_version = reason.supported_version,
            reason_message = reason.message,
            "Bloom Broker exited before trusted service metadata was loaded"
        );
    }
}

/// A bounded, secret-free account of why the Broker stopped. Error text is
/// logged only for types whose messages are built from version numbers;
/// everything else contributes a fixed code, because config, protocol and
/// storage messages can carry paths, payload fragments or rejected values.
#[derive(Debug, Default, PartialEq)]
struct FailureReason {
    code: &'static str,
    detail: Option<&'static str>,
    found_version: Option<i64>,
    supported_version: Option<i64>,
    message: Option<String>,
}

impl FailureReason {
    fn of(error: &(dyn std::error::Error + 'static)) -> Self {
        let fixed = |code, detail| Self {
            code,
            detail,
            ..Self::default()
        };
        if let Some(version) = error.downcast_ref::<UnsupportedStoreVersion>() {
            return Self::version(version);
        }
        if let Some(error) = error.downcast_ref::<AuthorityError>() {
            return match error {
                AuthorityError::UnsupportedStoreVersion(version) => Self::version(version),
                AuthorityError::Denied { code, .. } => fixed("authority_denied", Some(*code)),
                AuthorityError::Storage(_) => fixed("authority_storage", None),
                AuthorityError::Journal(_) => fixed("journal", None),
            };
        }
        if error.downcast_ref::<JournalError>().is_some() {
            return fixed("journal", None);
        }
        if let Some(error) = error.downcast_ref::<ProtocolError>() {
            return fixed("protocol_error", Some(error.code.as_str()));
        }
        if let Some(error) = error.downcast_ref::<CheckpointError>() {
            return fixed("checkpoint_store", Some(checkpoint_error_kind(error)));
        }
        if error.downcast_ref::<std::io::Error>().is_some() {
            return fixed("io", None);
        }
        if let Some(error) = error.downcast_ref::<CheckoutConfigError>() {
            return Self {
                message: Some(error.to_string()),
                ..fixed("checkout_config", Some(error.code()))
            };
        }
        fixed("unclassified", None)
    }

    fn version(error: &UnsupportedStoreVersion) -> Self {
        let (code, found, supported) = match *error {
            UnsupportedStoreVersion::CeremonyStorage { found, supported } => {
                ("unsupported_ceremony_storage_version", found, supported)
            }
            UnsupportedStoreVersion::StateFloor { floor, supported } => {
                ("unsupported_state_floor", floor, supported)
            }
        };
        Self {
            code,
            detail: None,
            found_version: Some(found),
            supported_version: Some(supported),
            message: Some(error.to_string()),
        }
    }
}

fn init_observability() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "macos")]
    let output = bloom_service_observability::LogOutput::JsonFile(
        bloom_service_observability::SecureLogFile::new(
            PathBuf::from(
                std::env::var_os("BLOOM_BROKER_LOG_PATH")
                    .ok_or("BLOOM_BROKER_LOG_PATH is required by the macOS service profile")?,
            ),
            required_env_u32("BLOOM_BROKER_LOG_OWNER_UID")?,
            required_env_u32("BLOOM_BROKER_LOG_READER_GID")?,
        ),
    );
    #[cfg(not(target_os = "macos"))]
    let output = bloom_service_observability::LogOutput::JsonStderr;
    bloom_service_observability::init("broker", env!("CARGO_PKG_VERSION"), output)?;
    Ok(())
}

fn log_service_terminal(
    service_span: &tracing::Span,
    error: Option<&(dyn std::error::Error + 'static)>,
) {
    service_span.in_scope(|| {
        if let Some(error) = error {
            let reason = FailureReason::of(error);
            tracing::error!(
                event = "service.fatal",
                service = "broker",
                error_kind = "startup_or_runtime",
                reason = reason.code,
                reason_detail = reason.detail,
                found_version = reason.found_version,
                supported_version = reason.supported_version,
                reason_message = reason.message,
                "Bloom Broker exited with an error"
            );
        } else {
            tracing::info!(
                event = "service.shutdown",
                service = "broker",
                outcome = "clean",
                "Bloom Broker stopped"
            );
        }
    });
}

#[cfg(target_os = "macos")]
fn required_env_u32(name: &str) -> Result<u32, Box<dyn std::error::Error>> {
    Ok(std::env::var(name)
        .map_err(|_| format!("{name} is required by the macOS service profile"))?
        .parse()
        .map_err(|_| format!("{name} must be an unsigned integer"))?)
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    run_with_paths(
        env_path(
            "BLOOM_BROKER_IDENTITY",
            "/var/run/bloom/broker-identity.json",
        ),
        env_path("BLOOM_EDGE_MANIFEST", "/etc/bloom/edge-manifest.json"),
        env_path("BLOOM_BROKER_CONFIG", "/etc/bloom/broker.json"),
    )
    .await
}

async fn run_with_paths(
    identity_path: PathBuf,
    manifest_path: PathBuf,
    config_path: PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "triad-dev-harness")]
    let loaded_identity = match std::env::var_os("BLOOM_TRIAD_DEVELOPER_ROOT") {
        Some(root) => load_developer_identity_and_manifest(
            Path::new(&root),
            &identity_path,
            &manifest_path,
            "bloom-broker",
        )?,
        None => load_identity_and_manifest(&identity_path, &manifest_path, "bloom-broker")?,
    };
    #[cfg(not(feature = "triad-dev-harness"))]
    let loaded_identity =
        load_identity_and_manifest(&identity_path, &manifest_path, "bloom-broker")?;
    let (identity, manifest) = loaded_identity;
    let broker_effective_uid = manifest.broker.effective_uid;
    tracing::info!(
        event = "service.identity_loaded",
        service = "broker",
        service_id = identity.service_id.as_str(),
        application_key_id = identity.application_key_id.as_str(),
        effective_uid = broker_effective_uid,
        "Bloom Broker identity loaded"
    );
    let trusted_time_source = manifest.trusted_time_source.clone();
    let signer_uid = manifest.signer.effective_uid;
    let signer_acl = manifest.signer.clone().into_acl()?;
    let session_entry = manifest
        .session
        .clone()
        .ok_or("edge manifest has no login-session identity")?;
    let session_uid = session_entry.effective_uid;
    let session_acl = session_entry.into_acl()?;
    let machine_uid = manifest.machine.effective_uid;
    let machine_acl = manifest.machine.into_acl()?;
    let revoke_client_uid = manifest.revoke_client.effective_uid;
    let service_uids = [
        ("broker", broker_effective_uid),
        ("machine", machine_uid),
        ("signer", signer_uid),
        ("session", session_uid),
        ("revoke_client", revoke_client_uid),
    ];
    let revoke_client_acl = manifest.revoke_client.into_acl()?;
    if machine_acl.service_id.as_str() != "bloom-machine"
        || revoke_client_acl.service_id.as_str() != "bloom-revoke-client"
        || session_acl.service_id.as_str() != "bloom-session"
    {
        return Err("edge manifest has the wrong Broker endpoint principals".into());
    }
    let session_socket_path = env_path(
        "BLOOM_SESSION_SOCKET",
        "/var/run/bloom/session/session.sock",
    );
    let startup_status_path = std::env::var_os("BLOOM_BROKER_STARTUP_STATUS").map(PathBuf::from);
    let mut config = load_config(&config_path)?;
    (config.checkout_socket_path, config.checkout_uid) = checkout_intake(
        (config.checkout_socket_path.take(), config.checkout_uid),
        (
            std::env::var_os("BLOOM_CHECKOUT_INTAKE_SOCKET"),
            std::env::var_os("BLOOM_CHECKOUT_UID"),
        ),
        &service_uids,
        developer_triad(std::env::var_os("BLOOM_TRIAD_DEVELOPER_ROOT")),
    )?;
    // Merge and validate admission limits before any durable state is opened,
    // so a mistyped quota fails startup instead of silently widening
    // admission. The four values are non-secret, so the effective policy is
    // reported without the secret-bearing configuration around it.
    let ceremony_limits = bloom_broker::config::ceremony_limits(config.ceremony_limits.as_ref())?;
    let build_digest = Digest32::new(config.build_digest.clone())?;
    let containment = config
        .network_containment
        .as_ref()
        .map(|containment| {
            NetworkContainmentGuard::new(
                containment.status_path.clone(),
                containment.login_uid,
                build_digest.clone(),
                containment.maximum_age_ms,
            )
        })
        .transpose()?;
    let service_span = bloom_service_observability::service_span(
        "broker",
        env!("CARGO_PKG_VERSION"),
        identity.service_id.as_str(),
        config
            .network_containment
            .as_ref()
            .map(|containment| containment.login_uid),
        Some(config.build_digest.as_str()),
    );
    let terminal_span = service_span.clone();
    let result = async move {
        // A monitor restart can race with removal of the installed sentinel.
        // Resolve that startup prerequisite before opening authority state or
        // waiting on Signer readiness. No request can have been accepted yet.
        let startup_session = if let Some(wait) = session_startup_wait(
            cfg!(target_os = "macos"),
            developer_triad(std::env::var_os("BLOOM_TRIAD_DEVELOPER_ROOT")),
        ) {
            match connect_authenticated_session(
                &session_socket_path,
                &identity,
                &session_acl,
                Some(wait),
            )
            .await?
            {
                Some(stream) => Some(stream),
                None => {
                    tracing::info!(
                        event = "broker.session_startup_abandoned",
                        reason = "session_unavailable",
                        "Broker startup ended before the login sentinel became available"
                    );
                    abandon_startup(startup_status_path.as_deref(), broker_effective_uid)?;
                    return Ok(());
                }
            }
        } else {
            None
        };
        tracing::info!(
            event = "broker.ceremony_limits_configured",
            maximum_concurrent_sessions = ceremony_limits.maximum_concurrent_sessions(),
            creation_window_ms = ceremony_limits.creation_window_ms(),
            maximum_creations_per_wallet = ceremony_limits.maximum_creations_per_wallet(),
            maximum_anonymous_registrations = ceremony_limits.maximum_anonymous_registrations(),
            "Broker ceremony admission limits configured"
        );
        let ceremony_endpoint =
            CeremonyEndpoint::new(config.ceremony_port.unwrap_or(DEFAULT_CEREMONY_PORT))
                .map_err(|error| {
                    Box::<dyn std::error::Error>::from(format!(
                        "Broker ceremony_port configuration is invalid: {error}"
                    ))
                })?
                .with_remote_upstream_port(
                    config
                        .remote_upstream_port
                        .unwrap_or(DEFAULT_REMOTE_UPSTREAM_PORT),
                )
                .map_err(|error| {
                    Box::<dyn std::error::Error>::from(format!(
                        "Broker remote_upstream_port configuration is invalid: {error}"
                    ))
                })?;
        tracing::info!(
            event = "broker.ceremony_endpoint_configured",
            ceremony_port = ceremony_endpoint.port(),
            ceremony_origin = ceremony_endpoint.origin(),
            remote_upstream_port = ceremony_endpoint.remote_upstream_port(),
            "Broker ceremony endpoint configured"
        );
        // Own the configured origin before opening or mutating any durable Broker
        // authority state. A losing AC-31 contender must die without racing the
        // owning Broker's journal or checkpoint store.
        let (ceremony_listener_v4, ceremony_listener_v6) =
            match acquire_ceremony_listeners(ceremony_endpoint) {
                Ok(listeners) => {
                    if let Some(path) = startup_status_path.as_deref() {
                        clear_startup_failure(path, broker_effective_uid)?;
                    }
                    listeners
                }
                Err(error) => {
                    tracing::error!(%error, "cannot acquire ceremony listener pair");
                    if let Some(path) = startup_status_path.as_deref() {
                        write_listener_failure(path, broker_effective_uid, ceremony_endpoint)?;
                    }
                    return Err(error);
                }
            };
        let broker_signing_key = take_signing_key(&mut config.broker_signing_seed_hex)?;
        let audit_signing_key = take_signing_key(&mut config.audit_signing_seed_hex)?;
        let previous_audit_signing_key = config
            .audit_rotation_previous_key
            .as_mut()
            .map(|previous| -> Result<(Token, SigningKey), ProtocolError> {
                Ok((
                    Token::new(previous.key_id.clone())?,
                    take_signing_key(&mut previous.signing_seed_hex)?,
                ))
            })
            .transpose()?;
        let review_manifest_signing_key =
            take_signing_key(&mut config.review_manifest_signing_seed_hex)?;
        let policy_keys = config
            .policy_keys
            .iter()
            .map(|entry| {
                Ok((
                    entry.wallet_id.clone(),
                    (
                        Token::new(entry.key_id.clone())?,
                        verifying_key(&entry.public_key_hex)?,
                    ),
                ))
            })
            .collect::<Result<BTreeMap<_, _>, ProtocolError>>()?;

        let journal = Arc::new(open_operational_audit_journal(
            &config.journal_path,
            Token::new(config.audit_key_id.clone())?,
            audit_signing_key,
            &config.audit_historical_public_keys,
            previous_audit_signing_key,
        )?);
        bloom_broker::ceremony::require_supported_ceremony_storage(&journal)?;
        if signer_acl.service_id.as_str() != "bloom-signer" {
            return Err("edge manifest does not pin bloom-signer for the Broker edge".into());
        }
        let authority_history_path = env_path(
            "BLOOM_AUTHORITY_EDGE_HISTORY",
            "/etc/bloom/authority-edge-history.json",
        );
        #[cfg(feature = "triad-dev-harness")]
        let history_owner = if std::env::var_os("BLOOM_TRIAD_DEVELOPER_ROOT").is_some() {
            broker_effective_uid
        } else {
            0
        };
        #[cfg(not(feature = "triad-dev-harness"))]
        let history_owner = 0;
        let checkpoint_store = (|| -> Result<CheckpointStore, CheckpointError> {
            let authority_history =
                AuthorityEdgeHistory::load_trusted(&authority_history_path, history_owner)?;
            let checkpoint_services = [
                &machine_acl.service_id,
                &signer_acl.service_id,
                &identity.service_id,
            ];
            let historical_checkpoint_keys =
                authority_history.historical_pins_for(&checkpoint_services)?;
            let authority_handovers = authority_history.handovers_for(&checkpoint_services);
            CheckpointStore::open_with_history(
                env_path(
                    "BLOOM_BROKER_AUDIT_CHECKPOINT_DIR",
                    "/var/db/bloom/broker/audit-checkpoints",
                ),
                broker_effective_uid,
                identity.service_id.clone(),
                [
                    PinnedAuditKey {
                        service_id: machine_acl.service_id.clone(),
                        key_id: machine_acl.application_key_id.clone(),
                        verifying_key: VerifyingKey::from_bytes(
                            &machine_acl.application_public_key,
                        )
                        .map_err(|_| CheckpointError::InvalidSignature)?,
                    },
                    PinnedAuditKey {
                        service_id: signer_acl.service_id.clone(),
                        key_id: signer_acl.application_key_id.clone(),
                        verifying_key: VerifyingKey::from_bytes(&signer_acl.application_public_key)
                            .map_err(|_| CheckpointError::InvalidSignature)?,
                    },
                    PinnedAuditKey {
                        service_id: identity.service_id.clone(),
                        key_id: identity.application_key_id.clone(),
                        verifying_key: identity.signing_key.verifying_key(),
                    },
                ],
                historical_checkpoint_keys,
                authority_handovers,
            )
        })();
        let signer_checkpoints: Arc<dyn CheckpointSink> = match checkpoint_store {
            Ok(store) => Arc::new(store),
            Err(error) => {
                journal.latch_audit_degradation();
                tracing::error!(
                    event = "checkpoint.store_unavailable",
                    service = "broker",
                    error_kind = checkpoint_error_kind(&error),
                    mutations_disabled = true,
                    "Broker checkpoint store is unavailable"
                );
                Arc::new(UnavailableCheckpointSink {
                    reason: error.to_string(),
                })
            }
        };
        journal.install_self_checkpoint(identity.clone(), signer_checkpoints.clone())?;
        let clock = Arc::new(BrokerClock::new(
            journal.clone(),
            &trusted_time_source,
            identity.boot_epoch.clone(),
        )?);
        if let Some(accepted_utc_ms) = clock_repair_request()? {
            if !clock.uses_durable_clock_guard() {
                return Err(
                    "clock repair is unavailable when the host wall clock is authoritative".into(),
                );
            }
            let expiring = journal.active_approvals_expiring_by(accepted_utc_ms)?;
            require_clock_repair_confirmation(accepted_utc_ms, &expiring)?;
            let decision = journal.repair_clock(accepted_utc_ms)?;
            tracing::info!(
                event = "broker.clock_repair_committed",
                effective_utc_ms = decision.effective_now_ms,
                condition = ?decision.condition,
                expiring_approval_count = expiring.len(),
                "Broker clock repair committed"
            );
            return Ok(());
        }
        let authority = Arc::new(BrokerAuthority::open(
            &config.authority_path,
            journal.clone(),
            policy_keys,
            Token::new(config.installer_key_id.clone())?,
            verifying_key(&config.installer_public_key_hex)?,
            Token::new(config.signer_ceremony_key_id.clone())?,
            verifying_key(&config.signer_ceremony_public_key_hex)?,
            Token::new(config.signer_revocation_key_id.clone())?,
            verifying_key(&config.signer_revocation_public_key_hex)?,
            compiled_assurance_registry()?,
        )?);
        #[cfg(feature = "triad-dev-harness")]
        let provenance_catalog = match std::env::var_os("BLOOM_TRIAD_DEVELOPER_ROOT") {
            Some(root) => {
                load_developer_provenance_catalog(Path::new(&root), &config.provenance_catalog_path)
            }
            None => load_provenance_catalog(&config.provenance_catalog_path),
        }?;
        #[cfg(not(feature = "triad-dev-harness"))]
        let provenance_catalog = load_provenance_catalog(&config.provenance_catalog_path)?;
        if !journal.audit_degraded() {
            authority.synchronize_provenance_catalog(&provenance_catalog)?;
        }
        if let Some(path) = &config.ceremony_theme_css_path {
            bloom_broker::ceremony::install_owner_theme_css(load_theme_css(
                path,
                broker_effective_uid,
            )?);
        }
        let signer = BrokerSignerClient::connect_unix(
            &config.signer_socket_path,
            identity.clone(),
            signer_acl,
            journal.clone(),
            signer_checkpoints.clone(),
        )?;
        if !journal.audit_degraded()
            || signer_checkpoints
                .latest_peer_head(&identity.service_id)?
                .is_some()
        {
            attempt_initial_signer_head_exchange(&signer).await;
        }
        let signer_head_exchange = signer.clone();
        let ceremony = CeremonyBroker::open_with_manifest_signer_audited_and_endpoint(
            &config.ceremony_path,
            Arc::new(signer.clone()),
            Token::new(config.review_manifest_key_id.clone())?,
            review_manifest_signing_key,
            journal.clone(),
            ceremony_limits,
            ceremony_endpoint,
        )?;
        let machine_journal = journal.clone();
        let _checkout_intake = match (&config.checkout_socket_path, config.checkout_uid) {
            (Some(path), Some(uid)) => {
                let listener = bloom_broker::ceremony::bind_checkout_intake(path)?;
                let ceremony = ceremony.clone();
                Some(tokio::spawn(async move {
                    if let Err(error) =
                        bloom_broker::ceremony::serve_checkout_listener(ceremony, listener, uid)
                            .await
                    {
                        tracing::error!(%error, "checkout intake stopped; restarting Broker");
                        std::process::exit(1);
                    }
                }))
            }
            (None, None) => None,
            _ => return Err(CheckoutConfigError::Unpaired.into()),
        };
        let mut service = BrokerRpcService::new(
            authority,
            journal,
            clock,
            ceremony.clone(),
            signer,
            Token::new(config.broker_signing_key_id.clone())?,
            broker_signing_key,
            identity.boot_epoch.clone(),
            build_digest,
            env!("CARGO_PKG_VERSION"),
        )?;
        if let Some(containment) = containment.clone() {
            service = service.with_network_containment(containment);
        }
        let service = Arc::new(service);
        if !service.journal_is_audit_degraded() {
            service.reconcile_all().await?;
        }

        let rpc_listener = UnixListener::from_std(acquire_unix_listener(
            "BLOOM_BROKER_SOCKET",
            "BLOOM_BROKER_ACTIVATION_NAME",
            "broker",
        )?)?;
        let control_listener = UnixListener::from_std(acquire_unix_listener(
            "BLOOM_BROKER_CONTROL_SOCKET",
            "BLOOM_BROKER_CONTROL_ACTIVATION_NAME",
            "broker-control",
        )?)?;
        let rpc_quota = Arc::new(EndpointQuota::new(
            config.maximum_in_flight_mutations,
            config.maximum_requests_per_window,
            config.request_window_ms,
            config.maximum_journal_admissions_per_window,
            config.journal_window_ms,
        )?);
        let control_quota = Arc::new(EndpointQuota::new(
            config.control_maximum_in_flight_mutations,
            config.control_maximum_requests_per_window,
            config.control_request_window_ms,
            config.control_maximum_journal_admissions_per_window,
            config.control_journal_window_ms,
        )?);
        if config.maximum_connections == 0 || config.control_maximum_connections == 0 {
            return Err("Broker connection quotas must be nonzero".into());
        }
        let mut session_stream = match startup_session {
            Some(stream) => stream,
            None => {
                connect_authenticated_session(&session_socket_path, &identity, &session_acl, None)
                    .await?
                    .ok_or("unbounded session startup unexpectedly ended")?
            }
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut rpc_shutdown = shutdown_rx.clone();
        let mut control_shutdown = shutdown_rx.clone();
        let mut head_exchange_shutdown = shutdown_rx.clone();
        let mut ceremony_shutdown = shutdown_rx;
        let mut remote_shutdown = ceremony_shutdown.clone();
        let ceremony_for_shutdown = ceremony.clone();
        let ceremony_for_remote = ceremony.clone();
        let config_dir = config_path
            .parent()
            .unwrap_or(Path::new("/etc/bloom/broker"));
        let remote_tls = resolve_remote_tls_config(
            config.remote_tls.clone(),
            config_dir,
            std::env::var_os(RELAY_STATE_DIR_ENV).map(PathBuf::from),
        )?;
        let machine_journals = Arc::new(BrokerMachineJournals {
            journal: machine_journal,
            checkpoints: signer_checkpoints.clone(),
            identity: identity.clone(),
        });
        tracing::info!(
            event = "service.ready",
            service = "broker",
            rpc_endpoint = "machine",
            control_endpoint = "revocation",
            ceremony_endpoint = true,
            audit_degraded = service.journal_is_audit_degraded(),
            "Bloom Broker listeners ready"
        );
        tokio::try_join!(
            serve_rpc(
                rpc_listener,
                identity.clone(),
                machine_acl,
                rpc_quota,
                service.clone(),
                machine_journals,
                config.maximum_connections,
                &mut rpc_shutdown,
            ),
            serve_control(
                control_listener,
                identity,
                revoke_client_acl,
                control_quota,
                service,
                config.control_maximum_connections,
                &mut control_shutdown,
            ),
            periodically_exchange_signer_head(signer_head_exchange, &mut head_exchange_shutdown),
            async move {
                ceremony_for_shutdown
                    .serve_loopback_listeners_until(
                        ceremony_listener_v4,
                        ceremony_listener_v6,
                        async move {
                            wait_for_shutdown(&mut ceremony_shutdown).await;
                        },
                    )
                    .await
                    .map_err(std::io::Error::other)
            },
            async move {
                serve_remote_tls_reconciled(
                    ceremony_for_remote,
                    remote_tls,
                    broker_effective_uid,
                    &mut remote_shutdown,
                )
                .await
            },
            async move {
                let mut unexpected = [0_u8; 1];
                match session_stream.read(&mut unexpected).await {
                    Ok(0) => shutdown_tx.send(true).map_err(|_| {
                        std::io::Error::other("Broker shutdown receivers disappeared")
                    }),
                    Err(error) if is_session_disconnect(&error) => {
                        shutdown_tx.send(true).map_err(|_| {
                            std::io::Error::other("Broker shutdown receivers disappeared")
                        })
                    }
                    Ok(_) => Err(std::io::Error::other(
                        "session sentinel sent unexpected channel data",
                    )),
                    Err(error) => Err(std::io::Error::new(
                        error.kind(),
                        format!("monitor login-session sentinel: {error}"),
                    )),
                }
            },
        )?;
        ceremony.terminate_live_sessions(unix_time_ms()?)?;
        Ok(())
    }
    .instrument(service_span)
    .await;
    complete_trusted_service_run(&terminal_span, result)
}

async fn serve_remote_tls_reconciled(
    ceremony: CeremonyBroker,
    config: RemoteTlsConfig,
    broker_uid: u32,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), std::io::Error> {
    let mut active: Option<RemoteRuntime> = None;
    let mut material_worker: Option<(String, tokio::task::JoinHandle<()>)> = None;
    loop {
        if *shutdown.borrow() {
            if let Some(runtime) = active.take() {
                runtime.stop().await;
            }
            if let Some((_, worker)) = material_worker.take() {
                worker.abort();
            }
            return Ok(());
        }
        match ceremony.signer_surface_status() {
            Ok(status) => {
                let assigned = status
                    .surfaces
                    .iter()
                    .find(|surface| surface.identity.surface_id.as_str() == "remote");
                let desired_remote = status.desired_mode == ExposureMode::RemoteEnabled;
                let hostname = assigned.and_then(|surface| {
                    surface.validate().ok()?;
                    Some(surface.identity.rp_id.as_str().to_owned())
                });
                let installation_id = status
                    .installation_id
                    .as_deref()
                    .and_then(|value| uuid::Uuid::parse_str(value).ok());
                let worker_key = hostname
                    .as_ref()
                    .zip(installation_id)
                    .map(|(name, id)| format!("{name}/{id}/{desired_remote}"));
                if material_worker.as_ref().is_some_and(|(key, worker)| {
                    Some(key) != worker_key.as_ref() || worker.is_finished()
                }) {
                    material_worker.take().unwrap().1.abort();
                }
                if material_worker.is_none()
                    && let (Some(key), Some(name), Some(id)) =
                        (worker_key, hostname.clone(), installation_id)
                {
                    let material_config = config.clone();
                    let material_ceremony = ceremony.clone();
                    let worker = tokio::spawn(async move {
                        let mut fast_rounds = FAST_CERTIFICATE_ROUNDS;
                        loop {
                            let mut relay_not_ready = false;
                            if let Err(error) =
                                remote_material::ensure_acme_account(&material_config, broker_uid)
                                    .await
                            {
                                tracing::warn!(event = "broker.acme_account_pending", %error);
                            }
                            if desired_remote {
                                match remote_material::maintain_scoped_credentials(
                                    &material_config,
                                    id,
                                    broker_uid,
                                )
                                .await
                                {
                                    Ok(()) => {
                                        if material_ceremony.set_remote_credentials_rejected(false)
                                        {
                                            tracing::info!(
                                                event = "broker.remote_credentials_restored"
                                            );
                                        }
                                    }
                                    // Past the relay's renewal grace (or revoked): retrying
                                    // cannot help, so report it once and keep the tunnel
                                    // down until the Signer administrator re-provisions.
                                    Err(error) if remote_material::credentials_rejected(&error) => {
                                        if !material_ceremony.set_remote_credentials_rejected(true)
                                        {
                                            tracing::error!(
                                                event = "broker.remote_credentials_expired",
                                                %error,
                                                repair = "sudo bloom-signer admin provision --login-uid <uid>",
                                                "relay refuses to renew the scoped credentials; remote ceremonies are off until the Signer administrator re-provisions"
                                            );
                                        }
                                    }
                                    Err(error) => {
                                        tracing::warn!(event = "broker.remote_credential_maintenance_pending", %error);
                                    }
                                }
                                let certificate = remote_material::maintain_certificate(
                                    &material_config,
                                    &name,
                                    id,
                                    broker_uid,
                                )
                                .await;
                                relay_not_ready = certificate
                                    .as_ref()
                                    .is_err_and(remote_material::relay_not_ready);
                                if let Err(error) = certificate {
                                    tracing::warn!(event = "broker.remote_certificate_pending", %error);
                                }
                            }
                            tokio::time::sleep(material_round_pause(
                                relay_not_ready,
                                &mut fast_rounds,
                            ))
                            .await;
                        }
                    });
                    material_worker = Some((key, worker));
                }
                let material_ready = hostname.as_deref().is_some_and(|name| {
                    remote_material::load_published_bundle(&config.bundle_path, name, broker_uid)
                        .is_ok()
                });
                let material_digest = remote_material_digest(&config).ok();
                // A tunnel with rejected credentials would only be refused
                // every few seconds; wait for re-provisioning instead.
                let can_run = desired_remote
                    && !ceremony.remote_credentials_rejected()
                    && hostname.is_some()
                    && installation_id.is_some()
                    && material_ready
                    && material_digest.is_some();
                if active.as_ref().is_some_and(|runtime| {
                    !can_run
                        || Some(runtime.hostname.as_str()) != hostname.as_deref()
                        || runtime.tls.is_finished()
                        || runtime.tunnel.is_finished()
                        || Some(runtime.material_digest) != material_digest
                }) {
                    active.take().unwrap().stop().await;
                }
                if can_run && active.is_none() {
                    match RemoteRuntime::start(
                        ceremony.clone(),
                        &config,
                        hostname.as_deref().unwrap(),
                        installation_id.unwrap(),
                        broker_uid,
                    )
                    .await
                    {
                        Ok(runtime) => active = Some(runtime),
                        Err(error) => tracing::warn!(event = "broker.remote_unavailable", %error),
                    }
                }
                let tunnel_ready = active
                    .as_ref()
                    .is_some_and(|runtime| *runtime.ready.borrow());
                let externally_ready = if tunnel_ready {
                    probe_public_health(hostname.as_deref().unwrap(), None)
                        .await
                        .is_ok()
                } else {
                    false
                };
                let tls_ready = active.is_some() && material_ready && externally_ready;
                let routing_ready = tunnel_ready && externally_ready;
                let remote_closed = active.is_none();
                if (status.desired_revision != status.effective_revision
                    || status.remote_tls_ready != tls_ready
                    || status.remote_routing_ready != routing_ready
                    || (desired_remote
                        && status.effective_mode != ExposureMode::RemoteEnabled
                        && externally_ready)
                    || (!desired_remote && status.effective_mode != ExposureMode::LocalhostOnly))
                    && let Err(error) = ceremony.report_surface_effective(SurfaceEffectiveReport {
                        desired_revision: status.desired_revision,
                        remote_tls_ready: tls_ready,
                        remote_routing_ready: routing_ready,
                        remote_closed,
                    })
                {
                    tracing::warn!(event = "broker.remote_readiness_report_failed", %error);
                }
            }
            Err(error) => tracing::warn!(event = "broker.remote_surface_unavailable", %error),
        }
        tokio::select! {
            () = wait_for_shutdown(shutdown) => {
                if let Some(runtime) = active.take() { runtime.stop().await; }
                if let Some((_, worker)) = material_worker.take() { worker.abort(); }
                return Ok(());
            },
            () = tokio::time::sleep(Duration::from_secs(5)) => {},
        }
    }
}

struct RemoteRuntime {
    hostname: String,
    material_digest: [u8; 32],
    stop: watch::Sender<bool>,
    ready: watch::Receiver<bool>,
    tls: tokio::task::JoinHandle<()>,
    tunnel: tokio::task::JoinHandle<()>,
}

impl RemoteRuntime {
    async fn start(
        ceremony: CeremonyBroker,
        config: &RemoteTlsConfig,
        hostname: &str,
        installation_id: uuid::Uuid,
        broker_uid: u32,
    ) -> Result<Self, std::io::Error> {
        let before = remote_material_digest(config)?;
        let bundle =
            remote_material::load_published_bundle(&config.bundle_path, hostname, broker_uid)
                .map_err(std::io::Error::other)?;
        let material_digest = remote_material_digest(config)?;
        if before != material_digest {
            return Err(std::io::Error::other(
                "remote TLS material rotated during listener startup",
            ));
        }
        let control_ca = remote_material::read_control_ca(&config.control_ca_path, broker_uid)
            .map_err(std::io::Error::other)?;
        let mut roots = RootCertStore::empty();
        for certificate in
            remote_material::control_roots(&control_ca).map_err(std::io::Error::other)?
        {
            roots.add(certificate).map_err(std::io::Error::other)?;
        }
        let mut tls_config = RustlsClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_config.alpn_protocols.push(b"h2".to_vec());
        let gateway = match config.gateway {
            Some(gateway) => gateway,
            None => tokio::net::lookup_host("relay-control.bloom.directory:443")
                .await?
                .next()
                .ok_or_else(|| std::io::Error::other("relay control DNS has no address"))?,
        };
        let tunnel = TunnelClient::new(
            TunnelConfig {
                gateway,
                control_server_name: "relay-control.bloom.directory".to_owned(),
                hostname: hostname.to_owned(),
                installation_id,
                credential_path: config.tunnel_credential_path.clone(),
                tls: Arc::new(tls_config),
            },
            ceremony.endpoint().remote_upstream_addr(),
        )
        .map_err(std::io::Error::other)?;
        let (stop, stop_rx) = watch::channel(false);
        let (ready_tx, ready) = watch::channel(false);
        let origin = format!("https://{hostname}");
        let cert = bundle.cert_pem.as_bytes().to_vec();
        let key = bundle.key_pem.as_bytes().to_vec();
        let tls_stop = stop_rx.clone();
        let tls = tokio::spawn(async move {
            let mut stop = tls_stop;
            if let Err(error) = ceremony
                .serve_remote_tls_until(&origin, cert, key, async move {
                    wait_for_shutdown(&mut stop).await
                })
                .await
            {
                tracing::warn!(event = "broker.remote_tls_unavailable", %error);
            }
        });
        let tunnel = tokio::spawn(async move {
            let mut stop = stop_rx;
            if let Err(error) = tunnel
                .run_until_ready(async move { wait_for_shutdown(&mut stop).await }, ready_tx)
                .await
            {
                tracing::warn!(event = "broker.remote_tunnel_unavailable", %error);
            }
        });
        Ok(Self {
            hostname: hostname.to_owned(),
            material_digest,
            stop,
            ready,
            tls,
            tunnel,
        })
    }

    async fn stop(self) {
        self.stop.send_replace(true);
        let mut tls = self.tls;
        let mut tunnel = self.tunnel;
        if tokio::time::timeout(Duration::from_secs(12), &mut tls)
            .await
            .is_err()
        {
            tls.abort();
        }
        if tokio::time::timeout(Duration::from_secs(12), &mut tunnel)
            .await
            .is_err()
        {
            tunnel.abort();
        }
    }
}

fn remote_material_digest(config: &RemoteTlsConfig) -> Result<[u8; 32], std::io::Error> {
    let mut digest = Sha256::new();
    let mut bundle = fs::read(&config.bundle_path)?;
    digest.update(&bundle);
    bundle.zeroize();
    digest.update(fs::read(&config.tunnel_credential_path)?);
    Ok(digest.finalize().into())
}

fn complete_trusted_service_run(
    service_span: &tracing::Span,
    result: Result<(), Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    log_service_terminal(
        service_span,
        result.as_ref().err().map(|error| error.as_ref()),
    );
    result.map_err(|error| Box::new(TrustedTerminalError(error)) as Box<dyn std::error::Error>)
}

async fn require_signer_head_exchange(
    signer: &BrokerSignerClient,
) -> Result<(), SignerProtocolError> {
    match signer
        .request_async(BrokerSignerRequest::SignerReadiness(SignerEmpty {}))
        .await?
    {
        BrokerSignerResponse::SignerReadiness(_) => Ok(()),
        _ => Err(SignerProtocolError::new(
            SignerProtocolErrorCode::ServiceUnavailable,
            "Signer returned the wrong journal-head readiness response",
        )),
    }
}

async fn attempt_initial_signer_head_exchange(signer: &BrokerSignerClient) {
    if let Err(error) = require_signer_head_exchange(signer).await {
        // Signer may still be starting. Transport/authentication failure fails
        // readiness and every Signer-backed mutation, but is not evidence that
        // Broker's local audit journal is corrupt. Actual checkpoint failures
        // latch degradation at the append site.
        tracing::warn!(
            event = "checkpoint.exchange_deferred",
            peer_service = "bloom-signer",
            protocol_error_code = error.code.as_str(),
            "Broker deferred initial Signer checkpoint exchange"
        );
    }
}

const AUTHORITY_HEAD_EXCHANGE_CADENCE: Duration = Duration::from_secs(45);
const AUTHORITY_HEAD_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

async fn run_periodic_signer_head_exchange<F, Fut>(
    shutdown: &mut watch::Receiver<bool>,
    mut exchange: F,
) -> std::io::Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), SignerProtocolError>>,
{
    let mut interval = tokio::time::interval(AUTHORITY_HEAD_EXCHANGE_CADENCE);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval.tick().await;
    loop {
        tokio::select! {
            _ = wait_for_shutdown(shutdown) => return Ok(()),
            _ = interval.tick() => {
                match tokio::time::timeout(AUTHORITY_HEAD_EXCHANGE_TIMEOUT, exchange()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        tracing::warn!(
                            event = "checkpoint.exchange_failed",
                            peer_service = "bloom-signer",
                            protocol_error_code = error.code.as_str(),
                            "Broker periodic Signer checkpoint exchange failed"
                        );
                    }
                    Err(_) => {
                        tracing::warn!(
                            event = "checkpoint.exchange_failed",
                            peer_service = "bloom-signer",
                            error_kind = "timeout",
                            "Broker periodic Signer checkpoint exchange timed out"
                        );
                    }
                }
            }
        }
    }
}

fn checkpoint_error_kind(error: &CheckpointError) -> &'static str {
    match error {
        CheckpointError::InvalidRoot => "invalid_root",
        CheckpointError::WrongOwner { .. } => "wrong_owner",
        CheckpointError::InsecurePermissions => "insecure_permissions",
        CheckpointError::Malformed(_) => "malformed",
        CheckpointError::SequenceRollback => "sequence_rollback",
        CheckpointError::SequenceConflict => "sequence_conflict",
        CheckpointError::InvalidSignature => "invalid_signature",
        CheckpointError::UnpinnedPeer => "unpinned_peer",
        CheckpointError::Io(_) => "io",
    }
}

async fn periodically_exchange_signer_head(
    signer: BrokerSignerClient,
    shutdown: &mut watch::Receiver<bool>,
) -> std::io::Result<()> {
    run_periodic_signer_head_exchange(shutdown, || {
        let signer = signer.clone();
        async move { require_signer_head_exchange(&signer).await }
    })
    .await
}

fn is_session_disconnect(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::NotConnected
            | ErrorKind::UnexpectedEof
    )
}

fn write_listener_failure(
    path: &Path,
    broker_uid: u32,
    endpoint: CeremonyEndpoint,
) -> Result<(), Box<dyn std::error::Error>> {
    let address = endpoint.address_string();
    write_startup_failure(
        path,
        broker_uid,
        &StartupFailure {
            schema: "bloom.broker-startup.1",
            state: "fatal",
            incident: "ceremony_listeners_unavailable",
            address: address.as_str(),
            message: "could not acquire both ceremony loopback listeners; see Broker service logs",
            observed_at_ms: unix_time_ms()?,
        },
    )
}

fn write_startup_failure(
    path: &Path,
    broker_uid: u32,
    failure: &StartupFailure<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (parent, parent_gid) = verified_status_parent(path, broker_uid)?;
    let bytes = serde_json::to_vec(failure)?;
    if bytes.len() > 1024 {
        return Err("Broker startup diagnostic exceeds its bounded size".into());
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_file()
                || metadata.file_type().is_symlink()
                || metadata.uid() != broker_uid
                || metadata.gid() != parent_gid
                || metadata.mode() & 0o777 != 0o640
                || metadata.nlink() != 1
            {
                return Err("refusing to replace a substituted Broker startup diagnostic".into());
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let temporary = parent.join(format!(".broker-startup.new.{}", std::process::id()));
    if temporary.exists() {
        let metadata = fs::symlink_metadata(&temporary)?;
        if !metadata.file_type().is_file()
            || metadata.file_type().is_symlink()
            || metadata.uid() != broker_uid
            || metadata.nlink() != 1
        {
            return Err("refusing to replace a substituted Broker startup temporary".into());
        }
        fs::remove_file(&temporary)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o640))?;
    chown(&temporary, None, Some(parent_gid))?;
    file.sync_all()?;
    fs::rename(&temporary, path)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// A startup that ends before the listeners has not failed, so a diagnostic
/// an earlier run left must not be reported as the current cause.
fn abandon_startup(path: Option<&Path>, broker_uid: u32) -> Result<(), Box<dyn std::error::Error>> {
    match path {
        Some(path) => clear_startup_failure(path, broker_uid),
        None => Ok(()),
    }
}

fn clear_startup_failure(path: &Path, broker_uid: u32) -> Result<(), Box<dyn std::error::Error>> {
    let (parent, parent_gid) = verified_status_parent(path, broker_uid)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_file()
                || metadata.file_type().is_symlink()
                || metadata.uid() != broker_uid
                || metadata.gid() != parent_gid
                || metadata.mode() & 0o777 != 0o640
                || metadata.nlink() != 1
            {
                return Err("refusing to remove a substituted Broker startup diagnostic".into());
            }
            fs::remove_file(path)?;
            fs::File::open(parent)?.sync_all()?;
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn verified_status_parent(
    path: &Path,
    broker_uid: u32,
) -> Result<(&Path, u32), Box<dyn std::error::Error>> {
    let parent = path
        .parent()
        .ok_or("Broker startup diagnostic has no parent directory")?;
    let metadata = fs::symlink_metadata(parent)?;
    // Directory hard links are forbidden by POSIX, so `is_dir` already rules
    // out substitutes; a link-count floor is not portable (btrfs reports
    // nlink=1 for empty directories) and adds no guarantee beyond `is_dir`.
    if !metadata.file_type().is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != broker_uid
        || metadata.mode() & 0o7777 != 0o750
    {
        return Err("Broker startup status directory has unsafe metadata".into());
    }
    Ok((parent, metadata.gid()))
}

#[cfg(target_os = "macos")]
fn acquire_unix_listener(
    path_variable: &str,
    _activation_variable: &str,
    _default_activation_name: &str,
) -> Result<std::os::unix::net::UnixListener, Box<dyn std::error::Error>> {
    let path = std::env::var_os(path_variable)
        .map(PathBuf::from)
        .ok_or_else(|| format!("{path_variable} is required by the macOS service profile"))?;
    Ok(bloom_service_activation::bind_owned_unix_listener(&path)?)
}

/// Acquire both canonical loopback ceremony listeners (IPv4 + IPv6).
///
/// The platform logic lives in `CeremonyBroker::acquire_canonical_loopback_listeners`
/// so the Linux inherited-listener path is covered by a regression rather than
/// only by running the service. Two activation names are read: one for the
/// IPv4 socket and one for the IPv6 socket. The systemd `.socket` unit must
/// publish exactly one descriptor under each name. macOS ignores the names
/// and binds both loopback families directly.
fn acquire_ceremony_listeners(
    endpoint: CeremonyEndpoint,
) -> Result<(std::net::TcpListener, std::net::TcpListener), Box<dyn std::error::Error>> {
    let v4_name = std::env::var("BLOOM_BROKER_CEREMONY_ACTIVATION_NAME_IPV4")
        .unwrap_or_else(|_| "broker-ceremony-ipv4".to_string());
    let v6_name = std::env::var("BLOOM_BROKER_CEREMONY_ACTIVATION_NAME_IPV6")
        .unwrap_or_else(|_| "broker-ceremony-ipv6".to_string());
    Ok(CeremonyBroker::acquire_canonical_loopback_listeners(
        &v4_name, &v6_name, endpoint,
    )?)
}

#[cfg(not(target_os = "macos"))]
fn acquire_unix_listener(
    path_variable: &str,
    _activation_variable: &str,
    _default_activation_name: &str,
) -> Result<std::os::unix::net::UnixListener, Box<dyn std::error::Error>> {
    let path = std::env::var_os(path_variable)
        .map(PathBuf::from)
        .ok_or_else(|| format!("{path_variable} is required by the Linux service profile"))?;
    Ok(bloom_service_activation::bind_owned_unix_listener(&path)?)
}

fn require_clock_repair_confirmation(
    accepted_utc_ms: u64,
    expiring: &[Digest32],
) -> Result<(), Box<dyn std::error::Error>> {
    if expiring.is_empty() {
        return Ok(());
    }
    let mut hasher = Sha256::new();
    hasher.update(b"bloom-clock-repair-confirmation/v1");
    hasher.update(accepted_utc_ms.to_be_bytes());
    hasher.update(serde_jcs::to_vec(expiring)?);
    let expected = Digest32::from_bytes(hasher.finalize().into());
    let supplied = std::env::var("BLOOM_OPERATOR_CONFIRM_EXPIRING_APPROVALS_DIGEST").ok();
    if supplied.as_deref() != Some(expected.as_str()) {
        let affected_approval_ids = expiring
            .iter()
            .map(Digest32::as_str)
            .collect::<Vec<_>>()
            .join(",");
        tracing::warn!(
            event = "broker.clock_repair_confirmation_required",
            accepted_utc_ms,
            expiring_approval_count = expiring.len(),
            affected_approval_ids,
            confirmation_digest = expected.as_str(),
            "Broker clock repair requires operator confirmation"
        );
        return Err(
            "clock repair not committed; set BLOOM_OPERATOR_CONFIRM_EXPIRING_APPROVALS_DIGEST to the reported digest"
                .into(),
        );
    }
    Ok(())
}

fn clock_repair_request() -> Result<Option<u64>, Box<dyn std::error::Error>> {
    std::env::var("BLOOM_OPERATOR_ACCEPT_CLOCK_UTC_MS")
        .ok()
        .map(|value| {
            value.parse::<u64>().map_err(|error| {
                format!("invalid BLOOM_OPERATOR_ACCEPT_CLOCK_UTC_MS: {error}").into()
            })
        })
        .transpose()
}

#[allow(clippy::too_many_arguments)]
async fn serve_rpc(
    listener: UnixListener,
    identity: LocalIdentity,
    machine_acl: PeerAcl,
    quota: Arc<EndpointQuota>,
    service: Arc<BrokerRpcService>,
    journals: Arc<BrokerMachineJournals>,
    maximum_connections: usize,
    shutdown: &mut watch::Receiver<bool>,
) -> std::io::Result<()> {
    let connections = Arc::new(Semaphore::new(maximum_connections));
    loop {
        let permit = tokio::select! {
            _ = wait_for_shutdown(shutdown) => return Ok(()),
            permit = connections.clone().acquire_owned() => {
                permit.map_err(|_| std::io::Error::other("Broker RPC connection gate closed"))?
            }
        };
        let (mut stream, _) = tokio::select! {
            _ = wait_for_shutdown(shutdown) => return Ok(()),
            accepted = listener.accept() => accepted?,
        };
        let identity = identity.clone();
        let machine_acl = machine_acl.clone();
        let quota = quota.clone();
        let service = service.clone();
        let journals = journals.clone();
        let service_span = tracing::Span::current();
        tokio::spawn(
            async move {
                let _permit = permit;
                let _ =
                bloom_triad_local_transport::dispatch_connection_with_journal_heads_and_context::<
                    MachineBrokerRequest,
                    MachineBrokerResponse,
                    ProtocolError,
                    _,
                    _,
                >(
                    &mut stream,
                    &identity,
                    &machine_acl,
                    bloom_broker_api::BROKER_API_CURRENT,
                    bloom_broker_api::BROKER_API_RANGE,
                    &quota,
                    journals.as_ref(),
                    |request, context| async move {
                        tracing::info!(
                            event = "rpc.admitted",
                            method = context.method.as_str(),
                            operation_id = context.operation_id.as_str(),
                            peer_service = context.caller_service_id.as_str(),
                            peer_key_id = context.caller_application_key_id.as_str(),
                            "Broker admitted authenticated request"
                        );
                        let started = Instant::now();
                        let result =
                            MachineBrokerService::dispatch(service.as_ref(), request).await;
                        log_machine_rpc_completion(&context, started, &result);
                        result
                    },
                )
                .await;
            }
            .instrument(service_span),
        );
    }
}

struct BrokerMachineJournals {
    journal: Arc<BrokerJournal>,
    checkpoints: Arc<dyn CheckpointSink>,
    identity: LocalIdentity,
}

impl JournalExchange<ProtocolError> for BrokerMachineJournals {
    fn checkpoint_request_head(
        &self,
        method: &Token,
        peer_head: &SignedJournalHead,
    ) -> Result<(), ProtocolError> {
        self.checkpoint_request_head_inner(method, None, peer_head)
    }

    fn checkpoint_request_head_with_context(
        &self,
        context: &AuthenticatedRequestContext,
        peer_head: &SignedJournalHead,
    ) -> Result<(), ProtocolError> {
        self.checkpoint_request_head_inner(
            &context.method,
            Some(context.operation_id.as_str()),
            peer_head,
        )
    }

    fn local_journal_head(&self, _method: &Token) -> Result<(u64, Digest32), ProtocolError> {
        self.journal.verified_audit_head().or_else(|_| {
            self.checkpoints
                .latest_peer_head(&self.identity.service_id)
                .map_err(|error| {
                    ProtocolError::new(
                        ProtocolErrorCode::ServiceUnavailable,
                        format!("load retained Broker audit head: {error}"),
                    )
                })?
                .map(|head| (head.sequence.get(), head.head_hash))
                .ok_or_else(|| {
                    ProtocolError::new(
                        ProtocolErrorCode::ServiceUnavailable,
                        "no independently retained Broker audit head is available",
                    )
                })
        })
    }
}

impl BrokerMachineJournals {
    fn checkpoint_request_head_inner(
        &self,
        method: &Token,
        operation_id: Option<&str>,
        peer_head: &SignedJournalHead,
    ) -> Result<(), ProtocolError> {
        match self.checkpoints.append_peer_head_diagnosed(peer_head) {
            Ok(decision) => {
                log_checkpoint_decision(&decision, method, operation_id, false);
                Ok(())
            }
            Err(failure) => {
                let decision = &failure.decision;
                // Machine requests are served concurrently, so a request carrying
                // head N can arrive after another request has retained N+1. That
                // reordering is not evidence that Machine's live state rolled
                // back; retaining N+1 already preserves the stronger checkpoint.
                if matches!(
                    decision.outcome,
                    CheckpointDecisionOutcome::SequenceRollback
                ) {
                    log_checkpoint_decision(decision, method, operation_id, false);
                    return Ok(());
                }
                self.journal.latch_checkpoint_degradation(
                    checkpoint_outcome(decision.outcome),
                    decision.attempted.sequence,
                    Digest32::new(decision.attempted.head_digest.clone())
                        .expect("checkpoint metadata preserves a validated digest"),
                    decision.retained.as_ref().map(|retained| {
                        (
                            retained.sequence,
                            Digest32::new(retained.head_digest.clone())
                                .expect("checkpoint metadata preserves a validated digest"),
                        )
                    }),
                );
                log_checkpoint_decision(decision, method, operation_id, true);
                if !is_read_only_method(method) {
                    return Err(ProtocolError::new(
                        ProtocolErrorCode::ServiceUnavailable,
                        format!(
                            "persist Machine audit checkpoint before Broker mutation dispatch: {}",
                            failure.source
                        ),
                    ));
                }
                Ok(())
            }
        }
    }
}

struct UnavailableCheckpointSink {
    reason: String,
}

impl CheckpointSink for UnavailableCheckpointSink {
    fn append_peer_head(
        &self,
        _peer_head: &SignedJournalHead,
    ) -> Result<AppendOutcome, CheckpointError> {
        Err(CheckpointError::Malformed(self.reason.clone()))
    }
}

async fn serve_control(
    listener: UnixListener,
    identity: LocalIdentity,
    revoke_client_acl: PeerAcl,
    quota: Arc<EndpointQuota>,
    service: Arc<BrokerRpcService>,
    maximum_connections: usize,
    shutdown: &mut watch::Receiver<bool>,
) -> std::io::Result<()> {
    let connections = Arc::new(Semaphore::new(maximum_connections));
    loop {
        let permit = tokio::select! {
            _ = wait_for_shutdown(shutdown) => return Ok(()),
            permit = connections.clone().acquire_owned() => {
                permit.map_err(|_| std::io::Error::other("Broker control connection gate closed"))?
            }
        };
        let (mut stream, _) = tokio::select! {
            _ = wait_for_shutdown(shutdown) => return Ok(()),
            accepted = listener.accept() => accepted?,
        };
        let identity = identity.clone();
        let revoke_client_acl = revoke_client_acl.clone();
        let quota = quota.clone();
        let service = service.clone();
        let service_span = tracing::Span::current();
        tokio::spawn(
            async move {
                let _permit = permit;
                let _ = bloom_triad_local_transport::dispatch_connection_with_context::<
                    ControlRequest,
                    ControlResponse,
                    SignerProtocolError,
                    _,
                    _,
                >(
                    &mut stream,
                    &identity,
                    &revoke_client_acl,
                    bloom_signer_api::SIGNER_CONTROL_CURRENT,
                    bloom_signer_api::SIGNER_CONTROL_RANGE,
                    &quota,
                    |request, context| async move {
                        tracing::info!(
                            event = "rpc.admitted",
                            method = context.method.as_str(),
                            operation_id = context.operation_id.as_str(),
                            peer_service = context.caller_service_id.as_str(),
                            peer_key_id = context.caller_application_key_id.as_str(),
                            "Broker admitted authenticated control request"
                        );
                        let started = Instant::now();
                        let result =
                            RevocationControlService::dispatch(service.as_ref(), request).await;
                        log_control_rpc_completion(&context, started, &result);
                        result
                    },
                )
                .await;
            }
            .instrument(service_span),
        );
    }
}

fn checkpoint_outcome(outcome: CheckpointDecisionOutcome) -> &'static str {
    match outcome {
        CheckpointDecisionOutcome::Appended => "appended",
        CheckpointDecisionOutcome::AlreadyPresent => "already_present",
        CheckpointDecisionOutcome::SequenceRollback => "sequence_rollback",
        CheckpointDecisionOutcome::SequenceConflict => "sequence_conflict",
        CheckpointDecisionOutcome::InvalidSignature => "invalid_signature",
        CheckpointDecisionOutcome::UnpinnedPeer => "unpinned_peer",
        CheckpointDecisionOutcome::StorageOrConfigurationFailure => {
            "storage_or_configuration_failure"
        }
    }
}

fn log_checkpoint_decision(
    decision: &CheckpointDecision,
    method: &Token,
    operation_id: Option<&str>,
    mutations_disabled: bool,
) {
    let retained_sequence = decision.retained.as_ref().map(|head| head.sequence);
    let retained_head = decision
        .retained
        .as_ref()
        .map(|head| head.head_digest.as_str());
    tracing::info!(
        event = "checkpoint.decision",
        recipient_service = decision.recipient_service_id.as_ref().map(Token::as_str),
        peer_service = decision.attempted.service_id.as_str(),
        peer_key_id = decision.attempted.key_id.as_str(),
        method = method.as_str(),
        operation_id,
        attempted_sequence = decision.attempted.sequence,
        attempted_head = decision.attempted.head_digest.as_str(),
        retained_sequence,
        retained_head,
        outcome = checkpoint_outcome(decision.outcome),
        mutations_disabled,
        "Broker checkpoint decision"
    );
}

fn log_machine_rpc_completion(
    context: &AuthenticatedRequestContext,
    started: Instant,
    result: &Result<MachineBrokerResponse, ProtocolError>,
) {
    let (outcome, code) = match result {
        Ok(_) => ("ok", None),
        Err(error) => ("error", Some(error.code.as_str())),
    };
    tracing::info!(
        event = "rpc.completed",
        method = context.method.as_str(),
        operation_id = context.operation_id.as_str(),
        peer_service = context.caller_service_id.as_str(),
        peer_key_id = context.caller_application_key_id.as_str(),
        duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        outcome,
        protocol_error_code = code,
        "Broker authenticated request completed"
    );
}

fn log_control_rpc_completion(
    context: &AuthenticatedRequestContext,
    started: Instant,
    result: &Result<ControlResponse, SignerProtocolError>,
) {
    let (outcome, code) = match result {
        Ok(_) => ("ok", None),
        Err(error) => ("error", Some(error.code.as_str())),
    };
    tracing::info!(
        event = "rpc.completed",
        method = context.method.as_str(),
        operation_id = context.operation_id.as_str(),
        peer_service = context.caller_service_id.as_str(),
        peer_key_id = context.caller_application_key_id.as_str(),
        duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        outcome,
        protocol_error_code = code,
        "Broker authenticated control request completed"
    );
}

fn session_startup_wait(macos: bool, developer_profile: bool) -> Option<Duration> {
    (macos && !developer_profile).then_some(Duration::from_secs(3))
}

async fn connect_authenticated_session(
    path: &Path,
    identity: &LocalIdentity,
    session_acl: &PeerAcl,
    startup_wait: Option<Duration>,
) -> Result<Option<UnixStream>, ProtocolError> {
    let deadline = startup_wait.map(|wait| tokio::time::Instant::now() + wait);
    loop {
        if deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
            return Ok(None);
        }
        let connected = if let Some(deadline) = deadline {
            tokio::time::timeout_at(deadline, UnixStream::connect(path))
                .await
                .map_err(|_| {
                    ProtocolError::new(
                        ProtocolErrorCode::ServiceUnavailable,
                        "login-session connection exceeded the startup deadline",
                    )
                })?
        } else {
            UnixStream::connect(path).await
        };
        match connected {
            Ok(mut stream) => {
                let authenticate = bloom_triad_local_transport::authenticate_client(
                    &mut stream,
                    identity,
                    session_acl,
                    bloom_service_activation::SESSION_PROTOCOL_CURRENT,
                    bloom_service_activation::SESSION_PROTOCOL_RANGE,
                );
                if let Some(deadline) = deadline {
                    tokio::time::timeout_at(deadline, authenticate)
                        .await
                        .map_err(|_| {
                            ProtocolError::new(
                                ProtocolErrorCode::ServiceUnavailable,
                                "login-session authentication exceeded the startup deadline",
                            )
                        })??;
                } else {
                    authenticate.await?;
                }
                return Ok(Some(stream));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::NotFound | ErrorKind::ConnectionRefused
                ) =>
            {
                let retry_at = tokio::time::Instant::now() + Duration::from_millis(500);
                tokio::time::sleep_until(deadline.map_or(retry_at, |end| end.min(retry_at))).await;
            }
            Err(error) => {
                return Err(ProtocolError::new(
                    ProtocolErrorCode::ServiceUnavailable,
                    format!("connect login-session sentinel {}: {error}", path.display()),
                ));
            }
        }
    }
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    while !*shutdown.borrow() {
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

fn unix_time_ms() -> Result<u64, ProtocolError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| {
            ProtocolError::new(
                ProtocolErrorCode::ServiceUnavailable,
                "system clock is before Unix epoch",
            )
        })?
        .as_millis()
        .try_into()
        .map_err(|_| {
            ProtocolError::new(
                ProtocolErrorCode::ServiceUnavailable,
                "system clock does not fit the protocol range",
            )
        })
}

struct Ed25519AuditSigner {
    key_id: Token,
    signing_key: SigningKey,
    verifying_keys: BTreeMap<String, VerifyingKey>,
}

impl AuditSigner for Ed25519AuditSigner {
    fn key_id(&self) -> Token {
        self.key_id.clone()
    }

    fn sign(&self, message: &[u8]) -> Result<Base64UrlBytes, String> {
        Ok(Base64UrlBytes::from_bytes(
            &self.signing_key.sign(message).to_bytes(),
        ))
    }

    fn verify(
        &self,
        key_id: &Token,
        message: &[u8],
        signature: &Base64UrlBytes,
    ) -> Result<(), String> {
        let verifying_key = self
            .verifying_keys
            .get(key_id.as_str())
            .ok_or_else(|| "audit key ID is not retained in the configured keyring".to_owned())?;
        let signature =
            Signature::from_slice(&signature.decode()).map_err(|error| error.to_string())?;
        verifying_key
            .verify(message, &signature)
            .map_err(|error| error.to_string())
    }
}

fn open_operational_audit_journal(
    path: &Path,
    current_key_id: Token,
    current_signing_key: SigningKey,
    historical: &[AuditPublicKeyConfig],
    previous: Option<(Token, SigningKey)>,
) -> Result<BrokerJournal, ProtocolError> {
    let mut verifying_keys = BTreeMap::new();
    insert_audit_verifying_key(
        &mut verifying_keys,
        current_key_id.as_str(),
        current_signing_key.verifying_key(),
    )?;
    for entry in historical {
        let key_id = Token::new(entry.key_id.clone())?;
        insert_audit_verifying_key(
            &mut verifying_keys,
            key_id.as_str(),
            verifying_key(&entry.public_key_hex)?,
        )?;
    }
    if let Some((previous_key_id, previous_signing_key)) = &previous {
        if previous_key_id == &current_key_id {
            return Err(ProtocolError::new(
                ProtocolErrorCode::MalformedFrame,
                "audit rotation previous key must differ from the current key",
            ));
        }
        insert_audit_verifying_key(
            &mut verifying_keys,
            previous_key_id.as_str(),
            previous_signing_key.verifying_key(),
        )?;
    }

    let current_signer = Arc::new(Ed25519AuditSigner {
        key_id: current_key_id,
        signing_key: current_signing_key,
        verifying_keys: verifying_keys.clone(),
    });
    let journal = BrokerJournal::open(path, current_signer.clone()).map_err(audit_startup)?;
    if !journal.audit_degraded() {
        return Ok(journal);
    }

    let Some((previous_key_id, previous_signing_key)) = previous else {
        return Ok(journal);
    };
    let previous_signer = Arc::new(Ed25519AuditSigner {
        key_id: previous_key_id,
        signing_key: previous_signing_key,
        verifying_keys,
    });
    let journal = BrokerJournal::open(path, previous_signer).map_err(audit_startup)?;
    if journal.audit_degraded() {
        // Preserve status/read-only startup on corrupted history. Reopening
        // with the configured current signer produces the same durable view
        // with a mutation-denial latch and cannot publish a rotation.
        return BrokerJournal::open(path, current_signer).map_err(audit_startup);
    }
    journal
        .rotate_audit_key(current_signer)
        .map_err(audit_startup)?;
    journal.verify_audit_chain().map_err(audit_startup)?;
    Ok(journal)
}

fn insert_audit_verifying_key(
    keys: &mut BTreeMap<String, VerifyingKey>,
    key_id: &str,
    key: VerifyingKey,
) -> Result<(), ProtocolError> {
    if let Some(existing) = keys.insert(key_id.to_owned(), key)
        && existing != key
    {
        return Err(ProtocolError::new(
            ProtocolErrorCode::MalformedFrame,
            format!("audit key ID {key_id} has conflicting public keys"),
        ));
    }
    Ok(())
}

fn audit_startup(error: impl std::fmt::Display) -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorCode::ServiceUnavailable,
        format!("open Broker audit journal: {error}"),
    )
}

fn env_path(name: &str, default: &str) -> PathBuf {
    std::env::var_os(name)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

fn load_config(path: &Path) -> Result<BrokerConfig, ProtocolError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        ProtocolError::new(
            ProtocolErrorCode::UnauthenticatedPeer,
            format!("inspect {}: {error}", path.display()),
        )
    })?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.mode() & 0o077 != 0
    {
        return Err(ProtocolError::new(
            ProtocolErrorCode::UnauthenticatedPeer,
            "Broker config must be a non-symlink regular file with mode 0600 or stricter",
        ));
    }
    let mut bytes = fs::read(path).map_err(|error| {
        ProtocolError::new(
            ProtocolErrorCode::UnauthenticatedPeer,
            format!("read {}: {error}", path.display()),
        )
    })?;
    let decoded: Result<BrokerConfig, _> = serde_json::from_slice(&bytes).map_err(|error| {
        ProtocolError::new(
            ProtocolErrorCode::MalformedFrame,
            format!("parse Broker config: {error}"),
        )
    });
    bytes.zeroize();
    decoded
}

/// The single-user developer Triad. Release builds never take this path,
/// whatever the environment says.
fn developer_triad(root: Option<std::ffi::OsString>) -> bool {
    cfg!(feature = "triad-dev-harness") && root.is_some()
}

/// Why Broker refused Checkout's intake settings. The messages carry no
/// paths, so the startup log can print them.
#[derive(Debug, PartialEq)]
enum CheckoutConfigError {
    Unpaired,
    InvalidUid,
    RelativePath,
    UidZero,
    UidEqualsService { service: &'static str, uid: u32 },
}

impl CheckoutConfigError {
    fn code(&self) -> &'static str {
        match self {
            Self::Unpaired => "unpaired",
            Self::InvalidUid => "invalid_uid",
            Self::RelativePath => "relative_path",
            Self::UidZero => "uid_zero",
            Self::UidEqualsService { .. } => "uid_equals_service",
        }
    }
}

impl std::fmt::Display for CheckoutConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unpaired => f.write_str("checkout intake and UID must be configured together"),
            Self::InvalidUid => f.write_str("invalid BLOOM_CHECKOUT_UID or checkout_uid"),
            Self::RelativePath => f.write_str("checkout intake path must be absolute"),
            Self::UidZero => f.write_str("BLOOM_CHECKOUT_UID or checkout_uid must not be zero"),
            Self::UidEqualsService { service, uid } => write!(
                f,
                "BLOOM_CHECKOUT_UID or checkout_uid must not equal {service}'s effective UID ({uid}); run Checkout under its own account"
            ),
        }
    }
}

impl std::error::Error for CheckoutConfigError {}

/// Checkout's intake socket and UID, from the environment when set, else from
/// the config. The socket trusts every peer whose UID is `checkout_uid`. Root
/// or another Bloom service's UID would let any process under that account act
/// as Checkout. The developer Triad runs every service as one user, so there
/// Checkout may share a service UID.
fn checkout_intake(
    configured: (Option<PathBuf>, Option<u32>),
    env: (Option<std::ffi::OsString>, Option<std::ffi::OsString>),
    service_uids: &[(&'static str, u32)],
    developer: bool,
) -> Result<(Option<PathBuf>, Option<u32>), CheckoutConfigError> {
    let (path, uid) = match env {
        (None, None) => configured,
        (Some(path), Some(uid)) => {
            let uid = uid
                .to_str()
                .and_then(|v| v.parse::<u32>().ok())
                .ok_or(CheckoutConfigError::InvalidUid)?;
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                return Err(CheckoutConfigError::RelativePath);
            }
            (Some(path), Some(uid))
        }
        _ => return Err(CheckoutConfigError::Unpaired),
    };
    let (path, uid) = match (path, uid) {
        (None, None) => return Ok((None, None)),
        (Some(path), Some(uid)) => (path, uid),
        _ => return Err(CheckoutConfigError::Unpaired),
    };
    match uid {
        0 => Err(CheckoutConfigError::UidZero),
        uid if !developer => {
            if let Some((service, _)) = service_uids.iter().find(|(_, s_uid)| *s_uid == uid) {
                return Err(CheckoutConfigError::UidEqualsService { service, uid });
            }
            Ok((Some(path), Some(uid)))
        }
        uid => Ok((Some(path), Some(uid))),
    }
}

/// The theme can restyle the approval page, including hiding a warning, so
/// only root or Broker's own account may be able to write it.
fn load_theme_css(path: &Path, broker_uid: u32) -> Result<String, ProtocolError> {
    const THEME_MAX_BYTES: u64 = 64 * 1024;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| {
            ProtocolError::new(
                ProtocolErrorCode::UnauthenticatedPeer,
                format!("open {}: {error}", path.display()),
            )
        })?;
    let metadata = file.metadata().map_err(|error| {
        ProtocolError::new(
            ProtocolErrorCode::UnauthenticatedPeer,
            format!("inspect {}: {error}", path.display()),
        )
    })?;
    if !metadata.file_type().is_file()
        || ![0, broker_uid].contains(&metadata.uid())
        || metadata.mode() & 0o022 != 0
        || metadata.len() > THEME_MAX_BYTES
    {
        return Err(ProtocolError::new(
            ProtocolErrorCode::UnauthenticatedPeer,
            "ceremony theme must be a non-symlink regular file of at most 64 KiB, owned by root \
             or Broker's account and not writable by group or other",
        ));
    }
    let mut css = String::new();
    file.take(THEME_MAX_BYTES + 1)
        .read_to_string(&mut css)
        .map_err(|error| {
            ProtocolError::new(
                ProtocolErrorCode::UnauthenticatedPeer,
                format!("read {}: {error}", path.display()),
            )
        })?;
    if css.len() as u64 > THEME_MAX_BYTES {
        return Err(ProtocolError::new(
            ProtocolErrorCode::UnauthenticatedPeer,
            "ceremony theme exceeds 64 KiB",
        ));
    }
    Ok(css)
}

fn load_provenance_catalog(path: &Path) -> Result<ProvenanceCatalog, ProtocolError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        ProtocolError::new(
            ProtocolErrorCode::UnauthenticatedPeer,
            format!("inspect {}: {error}", path.display()),
        )
    })?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
    {
        return Err(ProtocolError::new(
            ProtocolErrorCode::UnauthenticatedPeer,
            "provenance catalog must be a root-owned, non-symlink regular file not writable by group or other",
        ));
    }
    decode_provenance_catalog(path)
}

#[cfg(feature = "triad-dev-harness")]
fn load_developer_provenance_catalog(
    root: &Path,
    path: &Path,
) -> Result<ProvenanceCatalog, ProtocolError> {
    bloom_triad_local_transport::validate_developer_security_file(
        root,
        path,
        "provenance catalog",
    )?;
    decode_provenance_catalog(path)
}

fn decode_provenance_catalog(path: &Path) -> Result<ProvenanceCatalog, ProtocolError> {
    let bytes = fs::read(path).map_err(|error| {
        ProtocolError::new(
            ProtocolErrorCode::UnauthenticatedPeer,
            format!("read {}: {error}", path.display()),
        )
    })?;
    if bytes.len() > 1024 * 1024 {
        return Err(ProtocolError::new(
            ProtocolErrorCode::LimitExceededFrame,
            "provenance catalog exceeds 1 MiB",
        ));
    }
    let catalog: ProvenanceCatalog = serde_json::from_slice(&bytes).map_err(|error| {
        ProtocolError::new(
            ProtocolErrorCode::MalformedFrame,
            format!("parse provenance catalog: {error}"),
        )
    })?;
    catalog.validate_shape()?;
    Ok(catalog)
}

fn take_signing_key(encoded: &mut String) -> Result<SigningKey, ProtocolError> {
    let decoded = hex::decode(encoded.as_bytes()).map_err(|_| {
        ProtocolError::new(
            ProtocolErrorCode::UnauthenticatedPeer,
            "signing seed is not hexadecimal",
        )
    })?;
    encoded.zeroize();
    let mut seed: [u8; 32] = decoded.try_into().map_err(|_| {
        ProtocolError::new(
            ProtocolErrorCode::UnauthenticatedPeer,
            "signing seed must contain 32 bytes",
        )
    })?;
    let key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    Ok(key)
}

fn verifying_key(encoded: &str) -> Result<VerifyingKey, ProtocolError> {
    let bytes: [u8; 32] = hex::decode(encoded)
        .map_err(|_| {
            ProtocolError::new(
                ProtocolErrorCode::UnauthenticatedPeer,
                "public key is not hexadecimal",
            )
        })?
        .try_into()
        .map_err(|_| {
            ProtocolError::new(
                ProtocolErrorCode::UnauthenticatedPeer,
                "public key must contain 32 bytes",
            )
        })?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| {
        ProtocolError::new(
            ProtocolErrorCode::UnauthenticatedPeer,
            "public key is not canonical Ed25519",
        )
    })
}

fn compiled_assurance_registry()
-> Result<AssuranceRegistry, bloom_broker::authority::AuthorityError> {
    AssuranceRegistry::compiled(vec![SolanaSystemTransferVerifier::compiled()])
}

/// While the relay answers "not ready yet" (its serving DNS is still being
/// published), certificate rounds run every 10 s so the first certificate
/// follows DNS readiness within seconds. Any other failure, including an ACME
/// validation failure, keeps the 60 s cadence so Let's Encrypt's failed
/// validation limit is never spent quickly. Bounded per worker.
const FAST_CERTIFICATE_ROUNDS: u32 = 30;

fn material_round_pause(relay_not_ready: bool, fast_rounds: &mut u32) -> Duration {
    if relay_not_ready && *fast_rounds > 0 {
        *fast_rounds -= 1;
        Duration::from_secs(10)
    } else {
        Duration::from_secs(60)
    }
}

#[cfg(test)]
mod startup_failure_tests {
    use super::*;

    #[test]
    fn checkout_uid_must_differ_from_root_and_services() {
        let socket = || Some(PathBuf::from("/run/intake.sock"));
        let env = |uid: &str| (Some("/run/intake.sock".into()), Some(uid.into()));
        let services = [
            ("broker", 1000),
            ("machine", 1002),
            ("signer", 1003),
            ("session", 1004),
            ("revoke_client", 1005),
        ];
        assert_eq!(
            checkout_intake((None, None), (None, None), &services, false),
            Ok((None, None))
        );
        assert_eq!(
            checkout_intake((socket(), None), (None, None), &services, false),
            Err(CheckoutConfigError::Unpaired)
        );
        assert_eq!(
            checkout_intake((None, Some(1001)), (None, None), &services, false),
            Err(CheckoutConfigError::Unpaired)
        );
        assert_eq!(
            checkout_intake((None, None), env("1001"), &services, false),
            Ok((socket(), Some(1001)))
        );
        for developer in [false, true] {
            assert!(
                checkout_intake((socket(), Some(0)), (None, None), &services, developer).is_err()
            );
            assert!(checkout_intake((None, None), env("0"), &services, developer).is_err());
        }
        for (service, uid) in services {
            let uid_str = uid.to_string();
            for (configured, env_pair) in [
                ((socket(), Some(uid)), (None, None)),
                ((None, None), env(&uid_str)),
            ] {
                assert_eq!(
                    checkout_intake(configured, env_pair, &services, false),
                    Err(CheckoutConfigError::UidEqualsService { service, uid })
                );
            }
            // The single-user developer Triad runs Checkout as the same user.
            assert_eq!(
                checkout_intake((None, None), env(&uid_str), &services, true),
                Ok((socket(), Some(uid)))
            );
        }
    }

    #[test]
    fn developer_exemption_needs_the_harness_build() {
        assert!(!developer_triad(None));
        assert_eq!(
            developer_triad(Some("/tmp/root".into())),
            cfg!(feature = "triad-dev-harness")
        );
    }

    #[test]
    fn refused_checkout_settings_are_logged_by_name() {
        let (events, output) = fatal_events_for(
            CheckoutConfigError::UidEqualsService {
                service: "broker",
                uid: 1000,
            }
            .into(),
        );
        assert_eq!(events.len(), 1, "{output}");
        let fields = &events[0]["fields"];
        assert_eq!(fields["reason"], "checkout_config");
        assert_eq!(fields["reason_detail"], "uid_equals_service");
        assert_eq!(
            fields["reason_message"],
            "BLOOM_CHECKOUT_UID or checkout_uid must not equal broker's effective UID (1000); run Checkout under its own account"
        );
    }

    #[test]
    fn certificate_rounds_are_fast_only_while_the_relay_is_not_ready_and_bounded() {
        let mut fast = 2;
        assert_eq!(
            material_round_pause(true, &mut fast),
            Duration::from_secs(10)
        );
        assert_eq!(
            material_round_pause(false, &mut fast),
            Duration::from_secs(60)
        );
        assert_eq!(
            material_round_pause(true, &mut fast),
            Duration::from_secs(10)
        );
        // The fast budget is spent: a long outage settles to the normal cadence.
        assert_eq!(
            material_round_pause(true, &mut fast),
            Duration::from_secs(60)
        );
        assert_eq!(fast, 0);
    }
    use bloom_broker_api::{ApprovalLifecycleState, BootEpoch, ReadinessState};
    use tracing_subscriber::prelude::*;

    fn session_identity(service: &str, seed: u8) -> LocalIdentity {
        LocalIdentity {
            service_id: Token::new(service).unwrap(),
            boot_epoch: BootEpoch::from_bytes([seed; 16]),
            application_key_id: Token::new(format!("{service}-app")).unwrap(),
            signing_key: Arc::new(SigningKey::from_bytes(&[seed; 32])),
        }
    }

    fn session_peer(identity: &LocalIdentity, uid: u32) -> PeerAcl {
        PeerAcl {
            effective_uid: uid,
            service_id: identity.service_id.clone(),
            boot_epoch: identity.boot_epoch.clone(),
            application_key_id: identity.application_key_id.clone(),
            application_public_key: identity.signing_key.verifying_key().to_bytes(),
        }
    }

    #[test]
    fn session_startup_deadline_applies_only_to_installed_macos() {
        assert_eq!(
            session_startup_wait(true, false),
            Some(Duration::from_secs(3))
        );
        assert_eq!(session_startup_wait(true, true), None);
        assert_eq!(session_startup_wait(false, false), None);
        assert_eq!(session_startup_wait(false, true), None);
    }

    #[tokio::test(start_paused = true)]
    async fn missing_and_refused_sessions_end_startup_cleanly_at_the_deadline() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("session.sock");
        let uid = fs::metadata(directory.path()).unwrap().uid();
        let broker = session_identity("bloom-broker", 71);
        let session = session_identity("bloom-session", 72);
        for refused in [false, true] {
            if refused {
                drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
            }
            let started = tokio::time::Instant::now();
            assert!(
                connect_authenticated_session(
                    &path,
                    &broker,
                    &session_peer(&session, uid),
                    Some(Duration::from_secs(3)),
                )
                .await
                .unwrap()
                .is_none()
            );
            assert_eq!(started.elapsed(), Duration::from_secs(3));
        }
    }

    #[tokio::test]
    async fn a_returning_session_authenticates_before_startup_deadline_and_keeps_its_channel() {
        use tokio::io::AsyncWriteExt as _;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("session.sock");
        let uid = fs::metadata(directory.path()).unwrap().uid();
        let broker = session_identity("bloom-broker", 73);
        let session = session_identity("bloom-session", 74);
        let broker_acl = session_peer(&broker, uid);
        let session_acl = session_peer(&session, uid);
        let client_path = path.clone();
        let client = tokio::spawn(async move {
            connect_authenticated_session(
                &client_path,
                &broker,
                &session_acl,
                Some(Duration::from_secs(2)),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let listener = UnixListener::bind(&path).unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        bloom_triad_local_transport::authenticate_server(
            &mut server,
            &session,
            &broker_acl,
            bloom_service_activation::SESSION_PROTOCOL_CURRENT,
            bloom_service_activation::SESSION_PROTOCOL_RANGE,
        )
        .await
        .unwrap();
        let mut client = client.await.unwrap().unwrap().unwrap();
        // The deadline ends at authentication, never an accepted session's
        // lifetime or the time allowed to drain an accepted operation.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(3)).await;
        server.write_all(b"x").await.unwrap();
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn a_session_appearing_after_abandonment_cannot_resume_the_worker() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("session.sock");
        let uid = fs::metadata(directory.path()).unwrap().uid();
        let broker = session_identity("bloom-broker", 75);
        let session = session_identity("bloom-session", 76);
        assert!(
            connect_authenticated_session(
                &path,
                &broker,
                &session_peer(&session, uid),
                Some(Duration::from_millis(30)),
            )
            .await
            .unwrap()
            .is_none()
        );
        let listener = UnixListener::bind(&path).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn an_untrusted_session_remains_a_fatal_authentication_error() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("session.sock");
        let uid = fs::metadata(directory.path()).unwrap().uid();
        let broker = session_identity("bloom-broker", 77);
        let session = session_identity("bloom-session", 78);
        let broker_acl = session_peer(&broker, uid);
        let wrong_acl = session_peer(&session_identity("bloom-session", 79), uid);
        let listener = UnixListener::bind(&path).unwrap();
        let client = tokio::spawn(async move {
            connect_authenticated_session(&path, &broker, &wrong_acl, Some(Duration::from_secs(1)))
                .await
        });
        let (mut server, _) = listener.accept().await.unwrap();
        let _ = bloom_triad_local_transport::authenticate_server(
            &mut server,
            &session,
            &broker_acl,
            bloom_service_activation::SESSION_PROTOCOL_CURRENT,
            bloom_service_activation::SESSION_PROTOCOL_RANGE,
        )
        .await;
        let error = client.await.unwrap().unwrap_err();
        assert_eq!(error.code, ProtocolErrorCode::UnauthenticatedPeer);
    }

    #[tokio::test]
    async fn a_connected_but_silent_session_is_not_clean_absence() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("session.sock");
        let uid = fs::metadata(directory.path()).unwrap().uid();
        let broker = session_identity("bloom-broker", 80);
        let session = session_identity("bloom-session", 81);
        let listener = UnixListener::bind(&path).unwrap();
        let client = tokio::spawn(async move {
            connect_authenticated_session(
                &path,
                &broker,
                &session_peer(&session, uid),
                Some(Duration::from_millis(30)),
            )
            .await
        });
        let (_server, _) = listener.accept().await.unwrap();
        let error = client.await.unwrap().unwrap_err();
        assert_eq!(error.code, ProtocolErrorCode::ServiceUnavailable);
        assert!(error.message.contains("authentication"));
    }

    #[test]
    fn relay_state_directory_selects_implicit_remote_tls_material() {
        let config = resolve_remote_tls_config(
            None,
            Path::new("/etc/bloom/broker"),
            Some(PathBuf::from("/var/lib/bloom/501/broker/relay")),
        )
        .unwrap();

        assert_eq!(
            config.bundle_path,
            Path::new("/var/lib/bloom/501/broker/relay/relay-tls-bundle.json")
        );
        assert_eq!(
            config.control_ca_path,
            Path::new("/var/lib/bloom/501/broker/relay/relay-control-ca.pem")
        );
        assert_eq!(
            config.tunnel_credential_path,
            Path::new("/var/lib/bloom/501/broker/relay/relay-tunnel.credential")
        );
        assert_eq!(
            config.dns_credential_path.as_deref(),
            Some(Path::new(
                "/var/lib/bloom/501/broker/relay/relay-dns.credential"
            ))
        );
    }

    #[test]
    fn relay_state_directory_must_be_absolute_for_implicit_material() {
        let error = resolve_remote_tls_config(
            None,
            Path::new("/etc/bloom/broker"),
            Some(PathBuf::from("relative/relay")),
        )
        .err()
        .unwrap();

        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "BLOOM_BROKER_RELAY_STATE_DIR must be an absolute path, got relative/relay"
        );
    }

    #[test]
    fn explicit_remote_tls_paths_ignore_relay_state_directory() {
        let configured = RemoteTlsConfig {
            bundle_path: PathBuf::from("custom/bundle.json"),
            gateway: Some("127.0.0.1:9443".parse().unwrap()),
            control_ca_path: PathBuf::from("custom/control-ca.pem"),
            tunnel_credential_path: PathBuf::from("custom/tunnel.credential"),
            dns_credential_path: Some(PathBuf::from("custom/dns.credential")),
        };
        let config = resolve_remote_tls_config(
            Some(configured),
            Path::new("/etc/bloom/broker"),
            Some(PathBuf::from("relative/ignored")),
        )
        .unwrap();

        assert_eq!(
            config.bundle_path,
            Path::new("/etc/bloom/broker/custom/bundle.json")
        );
        assert_eq!(config.gateway, Some("127.0.0.1:9443".parse().unwrap()));
        assert_eq!(
            config.control_ca_path,
            Path::new("/etc/bloom/broker/custom/control-ca.pem")
        );
        assert_eq!(
            config.tunnel_credential_path,
            Path::new("/etc/bloom/broker/custom/tunnel.credential")
        );
        assert_eq!(
            config.dns_credential_path.as_deref(),
            Some(Path::new("/etc/bloom/broker/custom/dns.credential"))
        );
    }

    #[test]
    fn absent_relay_state_directory_keeps_config_directory_defaults() {
        let config = resolve_remote_tls_config(None, Path::new("/etc/bloom/broker"), None).unwrap();

        assert_eq!(
            config.bundle_path,
            Path::new("/etc/bloom/broker/relay-tls-bundle.json")
        );
        assert_eq!(
            config.dns_credential_path.as_deref(),
            Some(Path::new("/etc/bloom/broker/relay-dns.credential"))
        );
    }

    #[test]
    fn a_theme_others_can_write_or_substitute_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("theme.css");
        fs::write(&path, "body { color: red; }").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let uid = fs::metadata(&path).unwrap().uid();
        assert_eq!(load_theme_css(&path, uid).unwrap(), "body { color: red; }");
        if uid != 0 {
            // Owned by an account that is neither root nor Broker.
            assert!(load_theme_css(&path, uid + 1).is_err());
        }

        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(load_theme_css(&path, uid).is_err());

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&path, vec![b' '; 64 * 1024 + 1]).unwrap();
        assert!(load_theme_css(&path, uid).is_err());

        let link = directory.path().join("link.css");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(load_theme_css(&link, uid).is_err());
    }

    #[test]
    fn production_registry_contains_the_digest_pinned_solana_verifier() {
        let capabilities = compiled_assurance_registry().unwrap().capabilities();
        assert_eq!(capabilities.len(), 1);
        assert_eq!(
            capabilities[0].verifier_id.as_str(),
            bloom_broker_api::SOLANA_SYSTEM_TRANSFER_VERIFIER_ID
        );
        assert_eq!(
            capabilities[0].artifact_digest.to_bytes(),
            bloom_broker_api::SOLANA_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES
        );
    }

    #[test]
    fn observability_init_fallback_is_fixed_and_sanitized() {
        assert_eq!(
            OBSERVABILITY_INIT_FAILURE_MESSAGE,
            "Bloom Broker logging initialization failed; exiting safely"
        );
    }

    #[test]
    fn clock_repair_warning_names_every_affected_approval() {
        let capture = bloom_service_observability::CapturedWriter::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(capture.clone()),
        );
        let accepted_utc_ms = 1_725_000_000_123;
        let approvals = [
            Digest32::from_bytes([0x11; 32]),
            Digest32::from_bytes([0x22; 32]),
        ];
        tracing::subscriber::with_default(subscriber, || {
            assert!(require_clock_repair_confirmation(accepted_utc_ms, &approvals).is_err());
        });

        let output = capture.text();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(
            event["fields"]["event"],
            "broker.clock_repair_confirmation_required"
        );
        assert_eq!(event["fields"]["accepted_utc_ms"], accepted_utc_ms);
        assert_eq!(event["fields"]["expiring_approval_count"], 2);
        assert_eq!(
            event["fields"]["affected_approval_ids"],
            format!("{},{}", approvals[0].as_str(), approvals[1].as_str())
        );
        let confirmation_digest = event["fields"]["confirmation_digest"].as_str().unwrap();
        assert_eq!(confirmation_digest.len(), 64);
        assert!(
            confirmation_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        );
    }

    #[test]
    fn terminal_lifecycle_events_retain_trusted_service_metadata() {
        let capture = bloom_service_observability::CapturedWriter::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(capture.clone()),
        );
        tracing::subscriber::with_default(subscriber, || {
            let span = bloom_service_observability::service_span(
                "broker",
                "test-version",
                "bloom-broker",
                Some(501),
                Some("test-build-digest"),
            );
            log_service_terminal(&span, None);
        });

        let events = capture
            .text()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| matches!(event["fields"]["event"].as_str(), Some("service.shutdown")))
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 1);
        for event in events {
            assert_eq!(event["span"]["service_id"], "bloom-broker");
            assert_eq!(event["span"]["enrolled_login_uid"], 501);
            assert_eq!(event["span"]["release_digest"], "test-build-digest");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn real_bootstrap_failure_emits_one_safe_root_fatal_event() {
        let temporary = tempfile::tempdir().unwrap();
        let capture = bloom_service_observability::CapturedWriter::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(capture.clone()),
        );
        let dispatch = tracing::Dispatch::new(subscriber);
        let _guard = tracing::dispatcher::set_default(&dispatch);

        let error = run_with_paths(
            temporary.path().join("missing-identity.json"),
            temporary.path().join("missing-manifest.json"),
            temporary.path().join("missing-config.json"),
        )
        .await
        .unwrap_err();
        log_unreported_run_failure(error.as_ref());

        let output = capture.text();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| event["fields"]["event"] == "service.fatal")
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 1, "{output}");
        assert_eq!(events[0]["fields"]["error_kind"], "bootstrap_failure");
        assert!(events[0].get("span").is_none(), "{output}");
    }

    #[test]
    fn trusted_service_failure_is_logged_once_with_metadata() {
        let capture = bloom_service_observability::CapturedWriter::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(capture.clone()),
        );
        let marker_secret = "MARKER_RUN_ERROR_MUST_NOT_BE_LOGGED";
        tracing::subscriber::with_default(subscriber, || {
            let span = bloom_service_observability::service_span(
                "broker",
                "test-version",
                "bloom-broker",
                Some(501),
                Some("test-build-digest"),
            );
            let error = complete_trusted_service_run(
                &span,
                Err(std::io::Error::other(marker_secret).into()),
            )
            .unwrap_err();
            log_unreported_run_failure(error.as_ref());
        });

        let output = capture.text();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| event["fields"]["event"] == "service.fatal")
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 1, "{output}");
        assert_eq!(events[0]["span"]["service_id"], "bloom-broker");
        assert_eq!(events[0]["span"]["enrolled_login_uid"], 501);
        assert_eq!(events[0]["span"]["release_digest"], "test-build-digest");
        assert!(!output.contains(marker_secret), "{output}");
    }

    fn fatal_events_for(error: Box<dyn std::error::Error>) -> (Vec<serde_json::Value>, String) {
        let capture = bloom_service_observability::CapturedWriter::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(capture.clone()),
        );
        tracing::subscriber::with_default(subscriber, || {
            let span = bloom_service_observability::service_span(
                "broker",
                "test-version",
                "bloom-broker",
                None,
                None,
            );
            let error = complete_trusted_service_run(&span, Err(error)).unwrap_err();
            log_unreported_run_failure(error.as_ref());
        });
        let output = capture.text();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| event["fields"]["event"] == "service.fatal")
            .collect();
        (events, output)
    }

    #[test]
    fn journal_written_by_a_newer_broker_logs_the_version_refusal() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("journal.db");
        let open = || {
            open_operational_audit_journal(
                &path,
                Token::new("broker-audit-1").unwrap(),
                SigningKey::from_bytes(&[61; 32]),
                &[],
                None,
            )
            .unwrap()
        };
        drop(open());
        rusqlite::Connection::open(&path)
            .unwrap()
            .pragma_update(None, "user_version", 4)
            .unwrap();

        let error = bloom_broker::ceremony::require_supported_ceremony_storage(&open())
            .expect_err("a journal at ceremony storage version 4 must be refused");
        let (events, output) = fatal_events_for(error);

        assert_eq!(events.len(), 1, "{output}");
        let fields = &events[0]["fields"];
        assert_eq!(fields["error_kind"], "startup_or_runtime");
        assert_eq!(fields["reason"], "unsupported_ceremony_storage_version");
        assert_eq!(fields["found_version"], 4);
        assert_eq!(fields["supported_version"], 3);
        let message = fields["reason_message"].as_str().unwrap();
        assert!(message.contains("written by a newer Broker"), "{message}");
        assert!(message.contains("restore a backup"), "{message}");
    }

    #[test]
    fn state_floor_refusal_is_named_with_its_versions() {
        let reason =
            FailureReason::of(&AuthorityError::from(UnsupportedStoreVersion::StateFloor {
                floor: 3,
                supported: 2,
            }));
        assert_eq!(reason.code, "unsupported_state_floor");
        assert_eq!(
            (reason.found_version, reason.supported_version),
            (Some(3), Some(2))
        );
        assert!(
            reason
                .message
                .unwrap()
                .contains("written by a newer Broker")
        );
    }

    #[test]
    fn failure_reasons_never_echo_error_text_of_unvetted_types() {
        let marker = "MARKER_SEED_0123456789abcdef_MUST_NOT_BE_LOGGED";
        let errors: Vec<(Box<dyn std::error::Error>, &str, Option<&str>)> = vec![
            (
                ProtocolError::new(ProtocolErrorCode::UnauthenticatedPeer, marker).into(),
                "protocol_error",
                Some("UNAUTHENTICATED_PEER"),
            ),
            (
                AuthorityError::Storage(marker.to_owned()).into(),
                "authority_storage",
                None,
            ),
            (
                AuthorityError::Denied {
                    code: "KEY_STOPPED",
                    message: marker.to_owned(),
                }
                .into(),
                "authority_denied",
                Some("KEY_STOPPED"),
            ),
            (
                format!("config value {marker}").into(),
                "unclassified",
                None,
            ),
        ];
        for (error, code, detail) in errors {
            let (events, output) = fatal_events_for(error);
            assert_eq!(events.len(), 1, "{output}");
            assert_eq!(events[0]["fields"]["reason"], code, "{output}");
            assert_eq!(events[0]["fields"]["reason_detail"].as_str(), detail);
            assert!(!output.contains(marker), "{output}");
        }
    }

    #[tokio::test]
    async fn initial_signer_absence_does_not_latch_local_audit_degradation() {
        let temporary = tempfile::tempdir().unwrap();
        let journal = Arc::new(
            open_operational_audit_journal(
                &temporary.path().join("broker.sqlite"),
                Token::new("broker-audit-1").unwrap(),
                SigningKey::from_bytes(&[61; 32]),
                &[],
                None,
            )
            .unwrap(),
        );
        let identity = LocalIdentity {
            service_id: Token::new("bloom-broker").unwrap(),
            boot_epoch: BootEpoch::from_bytes([62; 16]),
            application_key_id: Token::new("broker-app-1").unwrap(),
            signing_key: Arc::new(SigningKey::from_bytes(&[63; 32])),
        };
        let checkpoint_root = temporary.path().join("checkpoints");
        fs::create_dir(&checkpoint_root).unwrap();
        fs::set_permissions(&checkpoint_root, fs::Permissions::from_mode(0o700)).unwrap();
        let checkpoints: Arc<dyn CheckpointSink> = Arc::new(
            CheckpointStore::open(
                &checkpoint_root,
                fs::metadata(&checkpoint_root).unwrap().uid(),
                identity.service_id.clone(),
                [PinnedAuditKey {
                    service_id: identity.service_id.clone(),
                    key_id: identity.application_key_id.clone(),
                    verifying_key: identity.signing_key.verifying_key(),
                }],
            )
            .unwrap(),
        );
        journal
            .install_self_checkpoint(identity.clone(), checkpoints.clone())
            .unwrap();
        assert!(!journal.audit_degraded());
        let signer_key = SigningKey::from_bytes(&[64; 32]);
        let signer_acl = PeerAcl {
            effective_uid: fs::metadata(temporary.path()).unwrap().uid(),
            service_id: Token::new("bloom-signer").unwrap(),
            boot_epoch: BootEpoch::from_bytes([65; 16]),
            application_key_id: Token::new("signer-app-1").unwrap(),
            application_public_key: signer_key.verifying_key().to_bytes(),
        };
        let signer = BrokerSignerClient::connect_unix(
            temporary.path().join("missing-signer.sock"),
            identity,
            signer_acl,
            journal.clone(),
            checkpoints,
        )
        .unwrap();

        attempt_initial_signer_head_exchange(&signer).await;

        assert!(!journal.audit_degraded());
    }

    #[test]
    fn reordered_machine_heads_remain_admissible_without_degradation() {
        let temporary = tempfile::tempdir().unwrap();
        let journal = Arc::new(
            open_operational_audit_journal(
                &temporary.path().join("broker.sqlite"),
                Token::new("broker-audit-1").unwrap(),
                SigningKey::from_bytes(&[71; 32]),
                &[],
                None,
            )
            .unwrap(),
        );
        let checkpoint_root = temporary.path().join("machine-checkpoints");
        fs::create_dir(&checkpoint_root).unwrap();
        fs::set_permissions(&checkpoint_root, fs::Permissions::from_mode(0o700)).unwrap();

        let machine = LocalIdentity {
            service_id: Token::new("bloom-machine").unwrap(),
            boot_epoch: BootEpoch::new("11".repeat(16)).unwrap(),
            application_key_id: Token::new("machine-app-1").unwrap(),
            signing_key: Arc::new(SigningKey::from_bytes(&[72; 32])),
        };
        let broker = LocalIdentity {
            service_id: Token::new("bloom-broker").unwrap(),
            boot_epoch: BootEpoch::new("22".repeat(16)).unwrap(),
            application_key_id: Token::new("broker-app-1").unwrap(),
            signing_key: Arc::new(SigningKey::from_bytes(&[73; 32])),
        };
        let checkpoints = CheckpointStore::open(
            &checkpoint_root,
            fs::metadata(&checkpoint_root).unwrap().uid(),
            broker.service_id.clone(),
            [PinnedAuditKey {
                service_id: machine.service_id.clone(),
                key_id: machine.application_key_id.clone(),
                verifying_key: machine.signing_key.verifying_key(),
            }],
        )
        .unwrap();
        let exchange = BrokerMachineJournals {
            journal,
            checkpoints: Arc::new(checkpoints),
            identity: broker,
        };
        let head = bloom_triad_local_transport::sign_journal_head(
            &machine,
            7,
            Digest32::from_bytes([7; 32]),
        );
        let readiness = Token::new("broker.readiness").unwrap();

        // bloom-audit-checkpoint tests the unchanged-head fast path without a
        // history rescan. This integration test verifies Broker repeatedly
        // admits that path without relying on shared-runner wall-clock speed.
        for _ in 0..1_000 {
            exchange.checkpoint_request_head(&readiness, &head).unwrap();
        }
        let newer = bloom_triad_local_transport::sign_journal_head(
            &machine,
            9,
            Digest32::from_bytes([9; 32]),
        );
        exchange
            .checkpoint_request_head(&readiness, &newer)
            .unwrap();
        exchange.checkpoint_request_head(&readiness, &head).unwrap();
        assert!(!exchange.journal.audit_degraded());
    }

    #[tokio::test(start_paused = true)]
    async fn idle_broker_signer_exchange_completes_with_margin_inside_sixty_seconds() {
        let completions = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = completions.clone();
        let (_shutdown_tx, mut shutdown) = watch::channel(false);
        let task = tokio::spawn(async move {
            run_periodic_signer_head_exchange(&mut shutdown, move || {
                let observed = observed.clone();
                async move {
                    observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(())
                }
            })
            .await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(44)).await;
        tokio::task::yield_now().await;
        assert_eq!(completions.load(std::sync::atomic::Ordering::SeqCst), 0);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(completions.load(std::sync::atomic::Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_secs(45)).await;
        tokio::task::yield_now().await;
        assert_eq!(completions.load(std::sync::atomic::Ordering::SeqCst), 2);
        task.abort();
    }

    #[test]
    fn production_audit_rotation_is_restartable_with_retained_public_keys() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("broker.sqlite");
        let old = SigningKey::from_bytes(&[81; 32]);
        let new = SigningKey::from_bytes(&[82; 32]);
        let old_id = Token::new("broker-audit-old").unwrap();
        let new_id = Token::new("broker-audit-new").unwrap();

        let journal =
            open_operational_audit_journal(&path, old_id.clone(), old.clone(), &[], None).unwrap();
        journal
            .create_approval(
                &Digest32::from_bytes([1; 32]),
                ApprovalLifecycleState::Prepared,
            )
            .unwrap();
        drop(journal);

        let retained = vec![AuditPublicKeyConfig {
            key_id: old_id.as_str().to_owned(),
            public_key_hex: hex::encode(old.verifying_key().to_bytes()),
        }];
        let rotated = open_operational_audit_journal(
            &path,
            new_id.clone(),
            new.clone(),
            &retained,
            Some((old_id, old)),
        )
        .unwrap();
        rotated
            .create_approval(
                &Digest32::from_bytes([2; 32]),
                ApprovalLifecycleState::Prepared,
            )
            .unwrap();
        assert_eq!(
            rotated
                .audit_entries()
                .unwrap()
                .iter()
                .filter(|entry| entry.event_type == "audit.key_rotated")
                .count(),
            1
        );
        drop(rotated);

        let restarted =
            open_operational_audit_journal(&path, new_id, new, &retained, None).unwrap();
        restarted.verify_audit_chain().unwrap();
        assert!(!restarted.audit_degraded());
    }

    #[test]
    fn production_startup_preserves_reads_on_signing_mismatch_but_refuses_conflicting_pins() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("broker.sqlite");
        let old = SigningKey::from_bytes(&[83; 32]);
        let new = SigningKey::from_bytes(&[84; 32]);
        let old_id = Token::new("broker-audit-old").unwrap();
        let new_id = Token::new("broker-audit-new").unwrap();
        let journal = open_operational_audit_journal(&path, old_id, old, &[], None).unwrap();
        journal
            .create_approval(
                &Digest32::from_bytes([3; 32]),
                ApprovalLifecycleState::Prepared,
            )
            .unwrap();
        drop(journal);
        let degraded =
            open_operational_audit_journal(&path, new_id.clone(), new.clone(), &[], None).unwrap();
        assert!(degraded.audit_degraded());
        assert_eq!(
            degraded
                .approval_state(&Digest32::from_bytes([3; 32]))
                .unwrap(),
            Some(ApprovalLifecycleState::Prepared)
        );
        assert!(
            degraded
                .transition_approval(
                    &Digest32::from_bytes([3; 32]),
                    ApprovalLifecycleState::AwaitingCeremony,
                )
                .is_err()
        );
        let clock = BrokerClock::new(
            Arc::new(degraded),
            test_time_source(),
            BootEpoch::new("01".repeat(16)).unwrap(),
        )
        .expect("degraded production clock construction must not mutate");
        let readiness = clock.readiness().unwrap();
        assert_eq!(readiness.0, ReadinessState::DegradedReadOnly);
        assert_eq!(
            readiness.1,
            vec![Token::new("audit_journal_degraded").unwrap()]
        );
        let conflicting = vec![AuditPublicKeyConfig {
            key_id: new_id.as_str().to_owned(),
            public_key_hex: hex::encode(SigningKey::from_bytes(&[85; 32]).verifying_key()),
        }];
        assert!(open_operational_audit_journal(&path, new_id, new, &conflicting, None).is_err());
    }

    #[test]
    fn production_startup_preserves_reads_after_audit_payload_tamper() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("broker.sqlite");
        let signing_key = SigningKey::from_bytes(&[86; 32]);
        let key_id = Token::new("broker-audit-current").unwrap();
        let approval_id = Digest32::from_bytes([4; 32]);
        let journal =
            open_operational_audit_journal(&path, key_id.clone(), signing_key.clone(), &[], None)
                .unwrap();
        journal
            .create_approval(&approval_id, ApprovalLifecycleState::Prepared)
            .unwrap();
        drop(journal);
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute(
                "UPDATE audit_chain SET payload_jcs='{}' WHERE sequence=0",
                [],
            )
            .unwrap();

        let degraded =
            open_operational_audit_journal(&path, key_id, signing_key, &[], None).unwrap();
        assert!(degraded.audit_degraded());
        assert_eq!(
            degraded.approval_state(&approval_id).unwrap(),
            Some(ApprovalLifecycleState::Prepared)
        );
        assert!(
            degraded
                .transition_approval(&approval_id, ApprovalLifecycleState::AwaitingCeremony,)
                .is_err()
        );
    }

    fn test_time_source() -> &'static str {
        #[cfg(target_os = "linux")]
        return "linux-system-clock";
        #[cfg(target_os = "macos")]
        return "macos-managed-timed";
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        panic!("Broker startup tests require a reviewed trusted-time platform");
    }

    #[test]
    fn session_disconnect_errors_exit_cleanly_without_keepalive_retry() {
        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
            ErrorKind::NotConnected,
            ErrorKind::UnexpectedEof,
        ] {
            assert!(is_session_disconnect(&std::io::Error::from(kind)));
        }
        assert!(!is_session_disconnect(&std::io::Error::from(
            ErrorKind::PermissionDenied
        )));
    }

    #[test]
    fn startup_failure_is_bounded_atomic_and_substitution_safe() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o750))
            .expect("set status directory permissions");
        let metadata = fs::symlink_metadata(temporary.path()).expect("status directory metadata");
        let path = temporary.path().join("broker-startup.json");
        let failure = StartupFailure {
            schema: "bloom.broker-startup.1",
            state: "fatal",
            incident: "foreign_or_unverifiable_process",
            address: "127.0.0.1:18734",
            message: "a foreign or unverifiable process owns the Bloom ceremony listener",
            observed_at_ms: 1,
        };

        write_startup_failure(&path, metadata.uid(), &failure).expect("write startup failure");
        let written = fs::symlink_metadata(&path).expect("startup failure metadata");
        assert_eq!(written.uid(), metadata.uid());
        assert_eq!(written.gid(), metadata.gid());
        assert_eq!(written.mode() & 0o777, 0o640);
        assert_eq!(written.nlink(), 1);
        let value: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).expect("read startup failure"))
                .expect("parse startup failure");
        assert_eq!(value["incident"], "foreign_or_unverifiable_process");

        clear_startup_failure(&path, metadata.uid()).expect("clear startup failure");
        assert!(!path.exists());

        // An abandoned startup does not leave the earlier failure as its cause.
        write_startup_failure(&path, metadata.uid(), &failure).expect("write startup failure");
        abandon_startup(Some(&path), metadata.uid()).expect("abandon startup");
        assert!(!path.exists());
        abandon_startup(None, metadata.uid()).expect("abandon without a status path");

        std::os::unix::fs::symlink("/dev/null", &path).expect("substitute status path");
        assert!(write_startup_failure(&path, metadata.uid(), &failure).is_err());
    }

    #[test]
    fn status_directory_is_accepted_regardless_of_link_count() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o750))
            .expect("set status directory permissions");
        let metadata = fs::symlink_metadata(temporary.path()).expect("status directory metadata");
        let path = temporary.path().join("broker-startup.json");
        assert!(verified_status_parent(&path, metadata.uid()).is_ok());
    }
}
