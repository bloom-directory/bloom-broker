use bloom_audit_checkpoint::{CheckpointDecision, CheckpointDecisionOutcome, CheckpointSink};
use bloom_broker_api::{
    ApprovalLifecycleState, ApprovalLimitState, Base64UrlBytes, BootEpoch, DecimalU64, DecimalU256,
    Digest32, OperationId, OperationState, ProtocolError, ProtocolErrorCode, SealedApprovalTerms,
    SigningResult, Token,
};
use bloom_signer_api::{BrokerValidationReceipt, UnsignedSignRequest};
use bloom_triad_local_transport::{LocalIdentity, sign_journal_head};
use bloom_trusted_time::{DurableClockCondition, PersistedClockState, evaluate_durable_clock};
use num_bigint::BigUint;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeMap,
    path::Path,
    str::FromStr,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
};

const AUDIT_DOMAIN: &[u8] = b"bloom-broker-audit/v1";
const AUDIT_SIGNATURE_DOMAIN: &[u8] = b"bloom-broker-audit-signature/v1";
const AUDIT_ROTATION_DOMAIN: &[u8] = b"bloom-broker-audit-key-rotation/v1";
const ATTEMPT_BINDING_DOMAIN: &[u8] = b"bloom-broker-attempt-binding/v1";
const BATCH_CHILD_DOMAIN: &[u8] = b"bloom-batch-child/v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DurablePoint {
    ApprovalTransition,
    OperationReceived,
    OperationTransition,
    ReservationCreated,
    ReservationFinalized,
    BatchPublished,
}

pub trait FaultHook: Send + Sync {
    fn after_durable(&self, point: DurablePoint) -> Result<(), String>;
}

pub trait AuditSigner: Send + Sync {
    fn key_id(&self) -> Token;
    fn sign(&self, message: &[u8]) -> Result<Base64UrlBytes, String>;
    fn verify(
        &self,
        key_id: &Token,
        message: &[u8],
        signature: &Base64UrlBytes,
    ) -> Result<(), String>;
}

struct ActiveAuditSigner {
    current: Mutex<Arc<dyn AuditSigner>>,
    trusted: Mutex<Vec<Arc<dyn AuditSigner>>>,
}

impl ActiveAuditSigner {
    fn new(current: Arc<dyn AuditSigner>) -> Self {
        Self {
            current: Mutex::new(current.clone()),
            trusted: Mutex::new(vec![current]),
        }
    }

    fn install(&self, signer: Arc<dyn AuditSigner>) -> Result<(), JournalError> {
        self.trusted
            .lock()
            .map_err(|_| storage("audit signer registry mutex poisoned"))?
            .push(signer.clone());
        *self
            .current
            .lock()
            .map_err(|_| storage("active audit signer mutex poisoned"))? = signer;
        Ok(())
    }
}

impl AuditSigner for ActiveAuditSigner {
    fn key_id(&self) -> Token {
        self.current
            .lock()
            .expect("audit signer mutex poisoned")
            .key_id()
    }

    fn sign(&self, message: &[u8]) -> Result<Base64UrlBytes, String> {
        self.current
            .lock()
            .map_err(|_| "audit signer mutex poisoned".to_owned())?
            .sign(message)
    }

    fn verify(
        &self,
        key_id: &Token,
        message: &[u8],
        signature: &Base64UrlBytes,
    ) -> Result<(), String> {
        self.trusted
            .lock()
            .map_err(|_| "audit signer registry mutex poisoned".to_owned())?
            .iter()
            .find_map(|signer| signer.verify(key_id, message, signature).ok())
            .ok_or_else(|| "unknown or invalid audit signing key".to_owned())
    }
}

/// A store this build refuses because a newer Broker wrote it. Carries only
/// version numbers, so its text is safe to log.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum UnsupportedStoreVersion {
    #[error(
        "unsupported ceremony storage version {found} (this Broker supports up to {supported}); \
         the store was written by a newer Broker: restore a backup or run a compatible Broker"
    )]
    CeremonyStorage { found: i64, supported: i64 },
    #[error(
        "this Broker interprets durable state version {supported}, but the store requires at \
         least {floor}; the store was written by a newer Broker: restore a backup or run a \
         compatible Broker instead of downgrading, which would have to drop a security field"
    )]
    StateFloor { floor: i64, supported: i64 },
}

#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    #[error("{0}")]
    Protocol(#[from] ProtocolError),
    #[error("durable transition completed before injected crash at {point:?}: {message}")]
    InjectedCrash {
        point: DurablePoint,
        message: String,
    },
    #[error("journal storage failure: {0}")]
    Storage(String),
}

impl From<bloom_triad_local_transport::TransportError> for JournalError {
    fn from(error: bloom_triad_local_transport::TransportError) -> Self {
        Self::Protocol(error.into())
    }
}

impl From<rusqlite::Error> for JournalError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Storage(error.to_string())
    }
}

/// `operations.kind` for a signing or policy operation.
pub const OPERATION_KIND: &str = "operation";
/// `operations.kind` for a by-key stop: irreversible, never cancellable.
pub const KEY_REVOCATION_KIND: &str = "key_revocation";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationSnapshot {
    pub operation_id: OperationId,
    pub operation_digest: Digest32,
    pub state: OperationState,
    pub is_batch: bool,
    pub retry_binding_digest: Digest32,
    pub result: Option<SigningResult>,
    /// `OPERATION_KIND` or `KEY_REVOCATION_KIND`.
    pub kind: String,
}

/// Everything an approval record freezes at preparation, in one argument so
/// the fields are named at the call site instead of counted.
pub struct NewApprovalRecord<'a> {
    pub terms_jcs: &'a str,
    pub review_manifest_digest: &'a Digest32,
    pub approved_claim_digest: Option<&'a Digest32>,
    pub provenance_jcs: Option<&'a str>,
    pub renewal_of: Option<&'a Digest32>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovalRecord {
    pub terms_jcs: String,
    pub review_manifest_digest: String,
    pub approved_claim_digest: Option<String>,
    pub provenance_jcs: Option<String>,
    pub renewal_of: Option<String>,
    pub activation_operation_id: Option<String>,
    pub ceremony_grant_jcs: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReservationState {
    Reserved,
    Committed,
    Released,
    Quarantined,
}

impl ReservationState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Reserved => "RESERVED",
            Self::Committed => "COMMITTED",
            Self::Released => "RELEASED",
            Self::Quarantined => "QUARANTINED",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReservationRequest {
    pub zero_spend_class: Option<Token>,
    pub approval_id: Digest32,
    pub operation_id: OperationId,
    pub operation_digest: Digest32,
    pub signature_count: u64,
    pub reserved_at_ms: u64,
    pub observed_utc_ms: Option<u64>,
    pub monotonic_anchor_ns: u64,
    pub clock_boot_epoch: BootEpoch,
    pub values: BTreeMap<String, DecimalU256>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BudgetLimits {
    pub max_operations: u64,
    pub max_signatures: u64,
    pub rate_limits: Vec<SlidingBudgetLimit>,
    pub value_limits: BTreeMap<String, DecimalU256>,
    pub rolling_value_limits: Vec<SlidingValueLimit>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlidingBudgetLimit {
    pub max_operations: u64,
    pub max_signatures: u64,
    pub duration_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlidingValueLimit {
    pub asset_id: String,
    pub maximum: DecimalU256,
    pub duration_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimeReading {
    pub utc_ms: Option<u64>,
    pub monotonic_elapsed_ms: u64,
    pub monotonic_anchor_ns: u64,
    pub boot_epoch: BootEpoch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClockCondition {
    Healthy,
    ForwardJumpRejected,
    Untrusted,
    RollbackFrozen,
    Repaired,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClockDecision {
    pub effective_now_ms: u64,
    pub condition: ClockCondition,
    pub observed_utc_ms: Option<u64>,
    pub monotonic_anchor_ns: u64,
    pub boot_epoch: BootEpoch,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    pub sequence: u64,
    pub event_type: String,
    pub payload_jcs: String,
    pub previous_hash: Digest32,
    pub entry_hash: Digest32,
    pub signing_key_id: Token,
    pub signature: Base64UrlBytes,
}

pub struct BrokerJournal {
    connection: Arc<Mutex<Connection>>,
    audit_signer: Arc<ActiveAuditSigner>,
    verified_audit_tail: Arc<Mutex<Option<VerifiedAuditTail>>>,
    degradation: Arc<OnceLock<DegradationCause>>,
    fault_hook: Option<Arc<dyn FaultHook>>,
    self_checkpoint: Arc<Mutex<Option<SelfCheckpoint>>>,
}

/// The first safe, operator-visible reason security mutations were disabled.
///
/// This is deliberately small and in-memory. It contains only allowlisted
/// operational identifiers and never retains an error string or domain value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DegradationCause {
    pub code: &'static str,
    pub attempted_sequence: Option<u64>,
    pub attempted_head: Option<Digest32>,
    pub retained_sequence: Option<u64>,
    pub retained_head: Option<Digest32>,
}

impl DegradationCause {
    fn journal(code: &'static str) -> Self {
        Self {
            code,
            attempted_sequence: None,
            attempted_head: None,
            retained_sequence: None,
            retained_head: None,
        }
    }
}

#[derive(Clone)]
struct VerifiedAuditTail {
    sequence: u64,
    head_hash: Digest32,
    data_version: i64,
    total_changes: u64,
}

#[derive(Clone)]
struct SelfCheckpoint {
    identity: LocalIdentity,
    checkpoints: Arc<dyn CheckpointSink>,
}

impl BrokerJournal {
    pub fn open(
        path: impl AsRef<Path>,
        audit_signer: Arc<dyn AuditSigner>,
    ) -> Result<Self, JournalError> {
        Self::from_connection(Connection::open(path)?, audit_signer)
    }

    pub fn open_in_memory(audit_signer: Arc<dyn AuditSigner>) -> Result<Self, JournalError> {
        Self::from_connection(Connection::open_in_memory()?, audit_signer)
    }

    fn from_connection(
        connection: Connection,
        audit_signer: Arc<dyn AuditSigner>,
    ) -> Result<Self, JournalError> {
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS approvals (
                approval_id TEXT PRIMARY KEY,
                state TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS approval_metadata (
                approval_id TEXT PRIMARY KEY REFERENCES approvals(approval_id),
                terms_jcs TEXT NOT NULL,
                review_manifest_digest TEXT NOT NULL,
                approved_claim_digest TEXT,
                provenance_jcs TEXT,
                renewal_of TEXT REFERENCES approvals(approval_id),
                activation_operation_id TEXT UNIQUE,
                ceremony_grant_jcs TEXT
            );
            CREATE TABLE IF NOT EXISTS operations (
                operation_id TEXT PRIMARY KEY,
                operation_digest TEXT NOT NULL,
                retry_binding_digest TEXT NOT NULL,
                state TEXT NOT NULL,
                is_batch INTEGER NOT NULL,
                result_jcs TEXT,
                validation_receipt_jcs TEXT
            );
            CREATE TABLE IF NOT EXISTS operation_attempts (
                operation_id TEXT NOT NULL REFERENCES operations(operation_id),
                attempt_id TEXT NOT NULL,
                attempt_digest TEXT NOT NULL,
                PRIMARY KEY (operation_id, attempt_id),
                UNIQUE (operation_id, attempt_digest)
            );
            CREATE TABLE IF NOT EXISTS batch_children (
                parent_operation_id TEXT NOT NULL REFERENCES operations(operation_id),
                child_operation_id TEXT NOT NULL,
                ordinal INTEGER NOT NULL,
                result_jcs TEXT NOT NULL,
                PRIMARY KEY (parent_operation_id, child_operation_id),
                UNIQUE (parent_operation_id, ordinal),
                UNIQUE (child_operation_id)
            );
            CREATE TABLE IF NOT EXISTS session_pools (budget_id TEXT PRIMARY KEY, descriptor_jcs TEXT NOT NULL, state TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS session_stops (operation_id TEXT PRIMARY KEY,budget_id TEXT NOT NULL,reason TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS session_members (budget_id TEXT NOT NULL,scope_digest TEXT NOT NULL,approval_id TEXT NOT NULL,PRIMARY KEY(budget_id,scope_digest),UNIQUE(approval_id));
            CREATE TABLE IF NOT EXISTS session_uses (approval_id TEXT NOT NULL, operation_id TEXT NOT NULL, budget_id TEXT NOT NULL, record_jcs TEXT NOT NULL, PRIMARY KEY(approval_id,operation_id));
            CREATE TABLE IF NOT EXISTS reservations (
                approval_id TEXT NOT NULL,
                operation_id TEXT NOT NULL,
                operation_digest TEXT NOT NULL,
                signature_count TEXT NOT NULL,
                reserved_at_ms TEXT NOT NULL,
                observed_utc_ms TEXT,
                monotonic_anchor_ns TEXT NOT NULL,
                clock_boot_epoch TEXT NOT NULL,
                state TEXT NOT NULL,
                PRIMARY KEY (approval_id, operation_id)
            );
            CREATE TABLE IF NOT EXISTS reservation_values (
                approval_id TEXT NOT NULL,
                operation_id TEXT NOT NULL,
                asset_id TEXT NOT NULL,
                amount TEXT NOT NULL,
                PRIMARY KEY (approval_id, operation_id, asset_id),
                FOREIGN KEY (approval_id, operation_id)
                    REFERENCES reservations(approval_id, operation_id)
            );
            CREATE TABLE IF NOT EXISTS audit_chain (
                sequence INTEGER PRIMARY KEY,
                event_type TEXT NOT NULL,
                payload_jcs TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                signing_key_id TEXT NOT NULL,
                signature TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS clock_state (
                singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                last_effective_ms TEXT NOT NULL,
                condition TEXT NOT NULL,
                observed_utc_ms TEXT,
                monotonic_anchor_ns TEXT NOT NULL,
                boot_epoch TEXT NOT NULL
            );
            ",
        )?;
        let has_approved_claim_digest = {
            let mut statement = connection.prepare("PRAGMA table_info(approval_metadata)")?;
            let columns = statement.query_map([], |row| row.get::<_, String>(1))?;
            let mut found = false;
            for column in columns {
                found |= column? == "approved_claim_digest";
            }
            found
        };
        if !has_approved_claim_digest {
            connection.execute(
                "ALTER TABLE approval_metadata ADD COLUMN approved_claim_digest TEXT",
                [],
            )?;
        }
        ensure_column(&connection, "reservations", "observed_utc_ms", "TEXT")?;
        ensure_column(
            &connection,
            "reservations",
            "monotonic_anchor_ns",
            "TEXT NOT NULL DEFAULT '0'",
        )?;
        ensure_column(
            &connection,
            "reservations",
            "clock_boot_epoch",
            "TEXT NOT NULL DEFAULT '00000000000000000000000000000000'",
        )?;
        ensure_column(&connection, "clock_state", "observed_utc_ms", "TEXT")?;
        ensure_column(&connection, "operations", "validation_receipt_jcs", "TEXT")?;
        // A by-key stop is irreversible once its marker is durable, so its
        // row is a different kind from a signing operation: it never takes
        // the generic transitions (cancel included) and completes only
        // through `complete_key_revocation`.
        ensure_column(
            &connection,
            "operations",
            "kind",
            "TEXT NOT NULL DEFAULT 'operation'",
        )?;
        ensure_column(
            &connection,
            "clock_state",
            "monotonic_anchor_ns",
            "TEXT NOT NULL DEFAULT '0'",
        )?;
        ensure_column(
            &connection,
            "clock_state",
            "boot_epoch",
            "TEXT NOT NULL DEFAULT '00000000000000000000000000000000'",
        )?;
        let journal = Self {
            connection: Arc::new(Mutex::new(connection)),
            audit_signer: Arc::new(ActiveAuditSigner::new(audit_signer)),
            verified_audit_tail: Arc::new(Mutex::new(None)),
            degradation: Arc::new(OnceLock::new()),
            fault_hook: None,
            self_checkpoint: Arc::new(Mutex::new(None)),
        };
        if journal.verify_audit_chain().is_err() {
            journal.latch_degradation(DegradationCause::journal("journal_verification_failed"));
        }
        Ok(journal)
    }

    pub fn with_fault_hook(mut self, fault_hook: Arc<dyn FaultHook>) -> Self {
        self.fault_hook = Some(fault_hook);
        self
    }

    /// Install the independently durable sink for Broker's own authenticated
    /// audit head. Every subsequently appended security event is checkpointed
    /// before its enclosing transaction may report success.
    pub fn install_self_checkpoint(
        &self,
        identity: LocalIdentity,
        checkpoints: Arc<dyn CheckpointSink>,
    ) -> Result<(), JournalError> {
        *self
            .self_checkpoint
            .lock()
            .map_err(|_| storage("Broker self-checkpoint mutex poisoned"))? =
            Some(SelfCheckpoint {
                identity,
                checkpoints,
            });
        Ok(())
    }

    pub fn audit_degraded(&self) -> bool {
        self.degradation.get().is_some()
    }

    pub fn degradation_cause(&self) -> Option<DegradationCause> {
        self.degradation.get().cloned()
    }

    /// Return the startup-verified, incrementally maintained local audit head.
    /// `(0, 00..00)` is the explicit empty-chain convention. The externally
    /// reported sequence is the entry count, so DB sequence `N` is exposed as
    /// `N + 1` and the first mutation advances the checkpoint from 0 to 1.
    pub fn verified_audit_head(&self) -> Result<(u64, Digest32), JournalError> {
        let connection = self.lock()?;
        match self.cached_audit_head(&connection) {
            Ok(head) => Ok(head),
            Err(error) => {
                self.latch_degradation(DegradationCause::journal(
                    "journal_head_verification_failed",
                ));
                Err(error)
            }
        }
    }

    /// Latch local security mutations after a required peer/OS checkpoint
    /// cannot be persisted. Read and status methods intentionally remain live.
    pub fn latch_audit_degradation(&self) {
        self.latch_degradation(DegradationCause::journal("required_checkpoint_unavailable"));
    }

    pub fn latch_checkpoint_degradation(
        &self,
        code: &'static str,
        attempted_sequence: u64,
        attempted_head: Digest32,
        retained: Option<(u64, Digest32)>,
    ) {
        self.latch_degradation(DegradationCause {
            code,
            attempted_sequence: Some(attempted_sequence),
            attempted_head: Some(attempted_head),
            retained_sequence: retained.as_ref().map(|(sequence, _)| *sequence),
            retained_head: retained.map(|(_, head)| head),
        });
    }

    fn latch_degradation(&self, cause: DegradationCause) {
        let first = self.degradation.set(cause.clone()).is_ok();
        tracing::error!(
            event = "broker.mutations_disabled",
            cause_code = cause.code,
            attempted_sequence = cause.attempted_sequence,
            attempted_head = cause.attempted_head.as_ref().map(Digest32::as_str),
            retained_sequence = cause.retained_sequence,
            retained_head = cause.retained_head.as_ref().map(Digest32::as_str),
            first_cause = first,
            "Broker security mutations disabled"
        );
    }

    /// Append an old-key-signed transition containing proof of possession of
    /// the replacement key, then atomically select it for subsequent entries.
    /// The supplied signer must remain capable of verifying the historical
    /// key set when used to reopen a rotated journal.
    pub fn rotate_audit_key(&self, replacement: Arc<dyn AuditSigner>) -> Result<(), JournalError> {
        let old_key_id = self.audit_signer.key_id();
        let new_key_id = replacement.key_id();
        if old_key_id == new_key_id {
            return Err(JournalError::Storage(
                "replacement audit key ID must differ".into(),
            ));
        }
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let previous_hash = transaction
            .query_row(
                "SELECT entry_hash FROM audit_chain ORDER BY sequence DESC LIMIT 1",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .unwrap_or_else(|| "00".repeat(32));
        let previous_hash = Digest32::new(previous_hash)?;
        let confirmation_message = audit_rotation_message(&old_key_id, &new_key_id, &previous_hash);
        let new_key_confirmation = replacement.sign(&confirmation_message).map_err(storage)?;
        self.append_audit_transaction(
            &transaction,
            "audit.key_rotated",
            &serde_json::json!({
                "old_key_id": old_key_id,
                "new_key_id": new_key_id,
                "prior_head": previous_hash,
                "new_key_confirmation": new_key_confirmation
            }),
            self.audit_signer.as_ref(),
        )?;
        let final_old_head = transaction.query_row(
            "SELECT entry_hash FROM audit_chain ORDER BY sequence DESC LIMIT 1",
            [],
            |row| row.get::<_, String>(0),
        )?;
        let final_old_head = Digest32::new(final_old_head)?;
        self.append_audit_transaction(
            &transaction,
            "audit.key_rotation_completed",
            &serde_json::json!({
                "old_key_id": old_key_id,
                "new_key_id": new_key_id,
                "final_old_head": final_old_head
            }),
            replacement.as_ref(),
        )?;
        transaction.commit()?;
        drop(connection);
        // The committed completion entry is signed by the replacement key, so
        // install it before verifying and checkpointing the committed chain.
        // A checkpoint failure still latches mutations and suppresses success,
        // but the durable rotation remains readable and restart-reconcilable.
        self.audit_signer.install(replacement)?;
        self.checkpoint_committed_head()
    }

    pub fn create_approval(
        &self,
        approval_id: &Digest32,
        state: ApprovalLifecycleState,
    ) -> Result<(), JournalError> {
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        transaction.execute(
            "INSERT INTO approvals(approval_id, state) VALUES (?1, ?2)",
            params![approval_id.as_str(), approval_state_text(state)?],
        )?;
        self.append_audit_transaction(
            &transaction,
            "approval.created",
            &serde_json::json!({"approval_id": approval_id, "state": state}),
            self.audit_signer.as_ref(),
        )?;
        transaction.commit()?;
        drop(connection);
        self.checkpoint_committed_head()?;
        self.after_durable(DurablePoint::ApprovalTransition)
    }

    pub fn create_approval_record(
        &self,
        approval_id: &Digest32,
        new: &NewApprovalRecord<'_>,
    ) -> Result<(), JournalError> {
        let review_manifest_digest = new.review_manifest_digest;
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        transaction.execute(
            "INSERT INTO approvals(approval_id, state) VALUES (?1, 'AWAITING_CEREMONY')",
            [approval_id.as_str()],
        )?;
        transaction.execute(
            "INSERT INTO approval_metadata(
                approval_id, terms_jcs, review_manifest_digest, approved_claim_digest,
                provenance_jcs, renewal_of
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                approval_id.as_str(),
                new.terms_jcs,
                review_manifest_digest.as_str(),
                new.approved_claim_digest.map(Digest32::as_str),
                new.provenance_jcs,
                new.renewal_of.map(Digest32::as_str)
            ],
        )?;
        let terms: SealedApprovalTerms = serde_json::from_str(new.terms_jcs).map_err(storage)?;
        if let Some(budget) = terms
            .session_budget
            .as_ref()
            .filter(|b| b.token_policy.is_some())
        {
            let id = budget.budget_id().map_err(JournalError::Protocol)?;
            let descriptor = serde_jcs::to_string(budget).map_err(storage)?;
            transaction.execute("INSERT OR IGNORE INTO session_pools(budget_id,descriptor_jcs,state) VALUES(?1,?2,'PENDING')",params![id.as_str(),descriptor])?;
            let scope = bloom_broker_api::session_member_scope_digest(&terms)
                .map_err(JournalError::Protocol)?;
            transaction.execute(
                "INSERT INTO session_members(budget_id,scope_digest,approval_id) VALUES(?1,?2,?3)",
                params![id.as_str(), scope.as_str(), approval_id.as_str()],
            )?;
        }
        self.append_audit_transaction(
            &transaction,
            "approval.prepared",
            &serde_json::json!({
                "approval_id": approval_id,
                "state": ApprovalLifecycleState::AwaitingCeremony,
                "review_manifest_digest": review_manifest_digest
            }),
            self.audit_signer.as_ref(),
        )?;
        transaction.commit()?;
        drop(connection);
        self.checkpoint_committed_head()?;
        self.after_durable(DurablePoint::ApprovalTransition)
    }

    pub fn prepare_standing_rearm(
        &self,
        id: &Digest32,
        review: &Digest32,
    ) -> Result<(), JournalError> {
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let (terms,state):(String,String)=transaction.query_row("SELECT terms_jcs,state FROM approval_metadata JOIN approvals USING(approval_id) WHERE approval_id=?1",[id.as_str()],|r|Ok((r.get(0)?,r.get(1)?)))?;
        let terms: SealedApprovalTerms = serde_json::from_str(&terms).map_err(storage)?;
        if state != "ACTIVE"
            || terms.expires_at_ms.get() != u64::MAX
            || !matches!(
                terms.activation_mode,
                bloom_broker_api::ActivationMode::DurableLocal { .. }
            )
        {
            return Err(protocol(
                ProtocolErrorCode::ApprovalRevoked,
                "standing permission is not active",
            )
            .into());
        }
        if let Some(budget) = terms
            .session_budget
            .as_ref()
            .filter(|b| b.token_policy.is_some())
        {
            check_session_pool(
                &transaction,
                &budget.budget_id().map_err(JournalError::Protocol)?,
                budget,
                budget.not_before_ms.get(),
            )?;
        }
        transaction.execute(
            "UPDATE approval_metadata SET review_manifest_digest=?2 WHERE approval_id=?1",
            params![id.as_str(), review.as_str()],
        )?;
        self.append_audit_transaction(
            &transaction,
            "approval.rearm_prepared",
            &serde_json::json!({"approval_id":id,"review_manifest_digest":review}),
            self.audit_signer.as_ref(),
        )?;
        transaction.commit()?;
        drop(connection);
        self.checkpoint_committed_head()?;
        Ok(())
    }

    pub fn approval_record(
        &self,
        approval_id: &Digest32,
    ) -> Result<Option<ApprovalRecord>, JournalError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT terms_jcs, review_manifest_digest, approved_claim_digest,
                        provenance_jcs, renewal_of,
                        activation_operation_id, ceremony_grant_jcs
                 FROM approval_metadata WHERE approval_id = ?1",
                [approval_id.as_str()],
                |row| {
                    Ok(ApprovalRecord {
                        terms_jcs: row.get(0)?,
                        review_manifest_digest: row.get(1)?,
                        approved_claim_digest: row.get(2)?,
                        provenance_jcs: row.get(3)?,
                        renewal_of: row.get(4)?,
                        activation_operation_id: row.get(5)?,
                        ceremony_grant_jcs: row.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn approval_records(&self) -> Result<Vec<(Digest32, ApprovalRecord)>, JournalError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT approval_id, terms_jcs, review_manifest_digest, approved_claim_digest,
                    provenance_jcs, renewal_of,
                    activation_operation_id, ceremony_grant_jcs
             FROM approval_metadata ORDER BY approval_id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                ApprovalRecord {
                    terms_jcs: row.get(1)?,
                    review_manifest_digest: row.get(2)?,
                    approved_claim_digest: row.get(3)?,
                    provenance_jcs: row.get(4)?,
                    renewal_of: row.get(5)?,
                    activation_operation_id: row.get(6)?,
                    ceremony_grant_jcs: row.get(7)?,
                },
            ))
        })?;
        let mut records = Vec::new();
        for row in rows {
            let (approval_id, record) = row?;
            records.push((
                Digest32::new(approval_id).map_err(|error| JournalError::Protocol(error.into()))?,
                record,
            ));
        }
        Ok(records)
    }

    pub fn activate_approval_record(
        &self,
        approval_id: &Digest32,
        activation_operation_id: &OperationId,
        ceremony_grant_jcs: &str,
    ) -> Result<(), JournalError> {
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let (state, existing_operation, renewal_of): (String, Option<String>, Option<String>) =
            transaction
                .query_row(
                    "SELECT approvals.state, approval_metadata.activation_operation_id,
                        approval_metadata.renewal_of
                 FROM approvals JOIN approval_metadata USING (approval_id)
                 WHERE approval_id = ?1",
                    [approval_id.as_str()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?
                .ok_or_else(|| {
                    protocol(ProtocolErrorCode::ApprovalNotFound, "approval not found")
                })?;
        let rearm = if let Some(existing_operation) = existing_operation {
            if existing_operation == activation_operation_id.as_str()
                && parse_approval_state(&state)? == ApprovalLifecycleState::Active
            {
                transaction.commit()?;
                drop(connection);
                self.checkpoint_committed_head()?;
                return Ok(());
            }
            let terms: String = transaction.query_row(
                "SELECT terms_jcs FROM approval_metadata WHERE approval_id=?1",
                [approval_id.as_str()],
                |r| r.get(0),
            )?;
            let terms: SealedApprovalTerms = serde_json::from_str(&terms).map_err(storage)?;
            if parse_approval_state(&state)? != ApprovalLifecycleState::Active
                || terms.expires_at_ms.get() != u64::MAX
                || !matches!(
                    terms.activation_mode,
                    bloom_broker_api::ActivationMode::DurableLocal { .. }
                )
            {
                return Err(protocol(
                    ProtocolErrorCode::OperationIdConflict,
                    "approval activation conflicts with existing authority",
                )
                .into());
            }
            true
        } else {
            if parse_approval_state(&state)? != ApprovalLifecycleState::AwaitingCeremony {
                return Err(protocol(
                    ProtocolErrorCode::OperationIdConflict,
                    "approval is not awaiting activation",
                )
                .into());
            }
            false
        };
        if let Some(replacement) = &renewal_of {
            let replacement_state: String = transaction
                .query_row(
                    "SELECT state FROM approvals WHERE approval_id = ?1",
                    [replacement],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or_else(|| {
                    protocol(
                        ProtocolErrorCode::ApprovalNotFound,
                        "renewal predecessor is missing",
                    )
                })?;
            if parse_approval_state(&replacement_state)? != ApprovalLifecycleState::Active {
                return Err(protocol(
                    ProtocolErrorCode::OperationIdConflict,
                    "renewal predecessor is no longer active",
                )
                .into());
            }
            transaction.execute(
                "UPDATE approvals SET state = 'REVOKED' WHERE approval_id = ?1",
                [replacement],
            )?;
        }
        transaction.execute(
            "UPDATE approval_metadata
             SET activation_operation_id = ?2, ceremony_grant_jcs = ?3
             WHERE approval_id = ?1",
            params![
                approval_id.as_str(),
                activation_operation_id.as_str(),
                ceremony_grant_jcs
            ],
        )?;
        transaction.execute(
            "UPDATE approvals SET state = 'ACTIVE' WHERE approval_id = ?1",
            [approval_id.as_str()],
        )?;
        refresh_approval_session_pool(&transaction, approval_id)?;
        let signer_receipt_digest =
            Digest32::from_bytes(Sha256::digest(ceremony_grant_jcs.as_bytes()).into());
        let signer_receipt: serde_json::Value =
            serde_json::from_str(ceremony_grant_jcs).map_err(storage)?;
        self.append_audit_transaction(
            &transaction,
            "approval.transition",
            &serde_json::json!({
                "approval_id": approval_id,
                "from": if rearm {ApprovalLifecycleState::Active} else {ApprovalLifecycleState::AwaitingCeremony},
                "to": ApprovalLifecycleState::Active,
                "activation_operation_id": activation_operation_id,
                "renewal_of": renewal_of,
                "correlation_schema": "v1",
                "signer_activation_receipt_digest": signer_receipt_digest,
                "ceremony_id": signer_receipt.get("ceremony_id"),
                "review_manifest_digest": signer_receipt.get("review_manifest_digest"),
                "signer_key_id": signer_receipt.get("signer_key_id")
            }),
            self.audit_signer.as_ref(),
        )?;
        transaction.commit()?;
        drop(connection);
        self.checkpoint_committed_head()?;
        self.after_durable(DurablePoint::ApprovalTransition)
    }

    pub fn transition_approval(
        &self,
        approval_id: &Digest32,
        next: ApprovalLifecycleState,
    ) -> Result<(), JournalError> {
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let current_text: String = transaction
            .query_row(
                "SELECT state FROM approvals WHERE approval_id = ?1",
                [approval_id.as_str()],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| protocol(ProtocolErrorCode::ApprovalNotFound, "approval not found"))?;
        let current = parse_approval_state(&current_text)?;
        if !valid_approval_transition(current, next) {
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                format!(
                    "invalid approval transition {current_text} -> {}",
                    approval_state_text(next)?
                ),
            )
            .into());
        }
        transaction.execute(
            "UPDATE approvals SET state = ?2 WHERE approval_id = ?1",
            params![approval_id.as_str(), approval_state_text(next)?],
        )?;
        if next == ApprovalLifecycleState::Active {
            refresh_approval_session_pool(&transaction, approval_id)?;
        }
        self.append_audit_transaction(
            &transaction,
            "approval.transition",
            &serde_json::json!({"approval_id": approval_id, "from": current, "to": next}),
            self.audit_signer.as_ref(),
        )?;
        transaction.commit()?;
        drop(connection);
        self.checkpoint_committed_head()?;
        self.after_durable(DurablePoint::ApprovalTransition)?;
        tracing::info!(
            event = "approval.transition_committed",
            approval_id = approval_id.as_str(),
            from = approval_state_text(current)?.as_str(),
            to = approval_state_text(next)?.as_str(),
            "Broker approval transition committed"
        );
        Ok(())
    }

    pub fn approval_state(
        &self,
        approval_id: &Digest32,
    ) -> Result<Option<ApprovalLifecycleState>, JournalError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT state FROM approvals WHERE approval_id = ?1",
                [approval_id.as_str()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .map(|state| parse_approval_state(&state))
            .transpose()
    }

    pub fn approval_limit_state(
        &self,
        approval_id: &Digest32,
    ) -> Result<ApprovalLimitState, JournalError> {
        let connection = self.lock()?;
        let mut statement = connection
            .prepare("SELECT state, signature_count FROM reservations WHERE approval_id = ?1")?;
        let rows = statement.query_map([approval_id.as_str()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut committed_operations = 0_u64;
        let mut reserved_operations = 0_u64;
        let mut quarantined_operations = 0_u64;
        let mut committed_signatures = 0_u64;
        let mut reserved_signatures = 0_u64;
        let mut quarantined_signatures = 0_u64;
        for row in rows {
            let (state, signatures) = row?;
            let signatures = signatures.parse::<u64>().map_err(storage)?;
            match state.as_str() {
                "COMMITTED" => {
                    committed_operations += 1;
                    committed_signatures = committed_signatures.saturating_add(signatures);
                }
                "RESERVED" => {
                    reserved_operations += 1;
                    reserved_signatures = reserved_signatures.saturating_add(signatures);
                }
                "QUARANTINED" => {
                    quarantined_operations += 1;
                    quarantined_signatures = quarantined_signatures.saturating_add(signatures);
                }
                "RELEASED" => {}
                _ => {
                    return Err(JournalError::Storage(
                        "reservation contains an unknown state".into(),
                    ));
                }
            }
        }
        Ok(ApprovalLimitState {
            approval_id: approval_id.clone(),
            committed_operations: DecimalU64::new(committed_operations),
            reserved_operations: DecimalU64::new(reserved_operations),
            quarantined_operations: DecimalU64::new(quarantined_operations),
            committed_signatures: DecimalU64::new(committed_signatures),
            reserved_signatures: DecimalU64::new(reserved_signatures),
            quarantined_signatures: DecimalU64::new(quarantined_signatures),
            session_budget_state: None,
        })
    }

    pub fn stop_session_pool(
        &self,
        budget_id: &Digest32,
        operation_id: &OperationId,
        reason: &str,
        _now: u64,
    ) -> Result<Vec<(Digest32, bloom_broker_api::Token)>, JournalError> {
        if reason.len() > 512 {
            return Err(protocol(
                ProtocolErrorCode::MalformedFrame,
                "session stop reason too long",
            )
            .into());
        }
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let descriptor: Option<String> = transaction
            .query_row(
                "SELECT descriptor_jcs FROM session_pools WHERE budget_id=?1",
                [budget_id.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        let descriptor = descriptor.ok_or_else(|| {
            protocol(
                ProtocolErrorCode::ApprovalNotFound,
                "session pool not found",
            )
        })?;
        let budget: bloom_broker_api::SessionBudget =
            serde_json::from_str(&descriptor).map_err(storage)?;
        let prior: Option<(String, String)> = transaction
            .query_row(
                "SELECT budget_id,reason FROM session_stops WHERE operation_id=?1",
                [operation_id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((id, old_reason)) = prior
            && (id != budget_id.as_str() || old_reason != reason)
        {
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                "stop operation identity changed",
            )
            .into());
        }
        transaction.execute(
            "INSERT OR IGNORE INTO session_stops(operation_id,budget_id,reason) VALUES(?1,?2,?3)",
            params![operation_id.as_str(), budget_id.as_str(), reason],
        )?;
        transaction.execute(
            "UPDATE session_pools SET state='STOPPED' WHERE budget_id=?1",
            [budget_id.as_str()],
        )?;
        let ids = {
            let mut q = transaction.prepare(
                "SELECT approval_id FROM session_members WHERE budget_id=?1 ORDER BY approval_id",
            )?;
            let rows = q.query_map([budget_id.as_str()], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        self.append_audit_transaction(
            &transaction,
            "session.stopped",
            &serde_json::json!({"budget_id":budget_id,"operation_id":operation_id,"reason":reason}),
            self.audit_signer.as_ref(),
        )?;
        transaction.commit()?;
        drop(connection);
        self.checkpoint_committed_head()?;
        ids.into_iter()
            .map(|id| {
                Digest32::new(id)
                    .map(|id| (id, budget.wallet_id.clone()))
                    .map_err(|e| {
                        JournalError::Protocol(protocol(
                            ProtocolErrorCode::MalformedFrame,
                            e.to_string(),
                        ))
                    })
            })
            .collect()
    }
    pub fn session_budget_state(
        &self,
        approval_id: &Digest32,
        now: u64,
    ) -> Result<Option<bloom_broker_api::SessionBudgetState>, JournalError> {
        let connection = self.lock()?;
        let terms: Option<String> = connection
            .query_row(
                "SELECT terms_jcs FROM approval_metadata WHERE approval_id=?1",
                [approval_id.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        let Some(terms) = terms else {
            return Ok(None);
        };
        let terms: SealedApprovalTerms = serde_json::from_str(&terms).map_err(storage)?;
        let Some(budget) = terms.session_budget else {
            return Ok(None);
        };
        let id = budget.budget_id().map_err(JournalError::Protocol)?;
        let mut statement=connection.prepare("SELECT session_uses.approval_id,session_uses.operation_id,session_uses.record_jcs,reservations.state FROM session_uses JOIN reservations USING(approval_id,operation_id) WHERE session_uses.budget_id=?1")?;
        let rows = statement.query_map([id.as_str()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        let mut previous = Vec::new();
        for row in rows {
            let (approval, operation, record, state) = row?;
            if budget.token_policy.is_some() {
                verify_session_use_evidence(
                    &connection,
                    &approval,
                    &operation,
                    &record,
                    Some(self.audit_signer.as_ref()),
                )?;
            }
            if state == "RELEASED" {
                continue;
            }
            previous.push(
                serde_json::from_str::<bloom_broker_api::SessionRecordedUse>(&record)
                    .map_err(storage)?,
            );
        }
        let mut usage = budget
            .usage_state(&previous, now)
            .map_err(JournalError::Protocol)?;
        if budget.token_policy.is_some() {
            let state: String = connection.query_row(
                "SELECT state FROM session_pools WHERE budget_id=?1",
                [id.as_str()],
                |r| r.get(0),
            )?;
            usage.pool_state = Some(if state == "STOPPED" {
                bloom_broker_api::SessionPoolState::Stopped
            } else if now >= budget.expires_at_ms.get() {
                bloom_broker_api::SessionPoolState::Expired
            } else if state == "ACTIVE" {
                bloom_broker_api::SessionPoolState::Active
            } else {
                bloom_broker_api::SessionPoolState::Pending
            });
        }
        Ok(Some(usage))
    }

    pub fn begin_sign_attempt(
        &self,
        request: &UnsignedSignRequest,
        is_batch: bool,
        validation_receipt: &BrokerValidationReceipt,
    ) -> Result<OperationSnapshot, JournalError> {
        if request.operation_digest
            != request
                .operation_identity()
                .digest()
                .map_err(signer_protocol)?
            || request.attempt_digest
                != request.computed_attempt_digest().map_err(signer_protocol)?
            || request.validation_receipt_digest
                != validation_receipt.digest().map_err(signer_protocol)?
            || validation_receipt.approval_id != request.approval_id
            || validation_receipt.operation_digest != request.operation_digest
            || validation_receipt.policy_version != request.policy_version
            || validation_receipt.policy_digest != request.policy_digest
            || validation_receipt.claim_digest != request.petal_use_claim_digest
            || validation_receipt.assurance_digest != request.claim_assurance_digest
            || validation_receipt.broker_key_id != request.broker_signing_key_id
            || validation_receipt.broker_signature.decode().len() != 64
        {
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                "operation or attempt digest does not match its canonical preimage",
            )
            .into());
        }
        let retry_binding_digest = attempt_retry_binding_digest(request)?;
        let validation_receipt_jcs = jcs_string(validation_receipt)?;
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let existing = read_operation(&transaction, &request.operation_id)?;
        let is_retry = existing.is_some();
        let snapshot = if let Some(existing) = existing {
            if existing.operation_digest != request.operation_digest {
                return Err(protocol(
                    ProtocolErrorCode::OperationIdConflict,
                    "operation ID was reused with a different stable digest",
                )
                .into());
            }
            if existing.is_batch != is_batch {
                return Err(protocol(
                    ProtocolErrorCode::OperationIdConflict,
                    "operation ID changed between single and batch semantics",
                )
                .into());
            }
            if existing.retry_binding_digest != retry_binding_digest {
                return Err(protocol(
                    ProtocolErrorCode::OperationIdConflict,
                    "retry changed a field outside the permitted attempt envelope",
                )
                .into());
            }
            let retained: String = transaction.query_row(
                "SELECT validation_receipt_jcs FROM operations WHERE operation_id=?1",
                [request.operation_id.as_str()],
                |row| row.get(0),
            )?;
            if retained != validation_receipt_jcs {
                return Err(protocol(
                    ProtocolErrorCode::OperationIdConflict,
                    "retry changed the signed Broker validation receipt",
                )
                .into());
            }
            existing
        } else {
            transaction.execute(
                "INSERT INTO operations(
                    operation_id, operation_digest, retry_binding_digest, state, is_batch,
                    validation_receipt_jcs
                 ) VALUES (?1, ?2, ?3, 'RECEIVED', ?4, ?5)",
                params![
                    request.operation_id.as_str(),
                    request.operation_digest.as_str(),
                    retry_binding_digest.as_str(),
                    is_batch,
                    validation_receipt_jcs
                ],
            )?;
            self.append_audit_transaction(
                &transaction,
                "operation.received",
                &serde_json::json!({
                    "correlation_schema": "v1",
                    "operation_id": request.operation_id,
                    "operation_digest": request.operation_digest,
                    "validation_receipt_digest": request.validation_receipt_digest,
                    "is_batch": is_batch
                }),
                self.audit_signer.as_ref(),
            )?;
            OperationSnapshot {
                operation_id: request.operation_id.clone(),
                operation_digest: request.operation_digest.clone(),
                state: OperationState::Received,
                is_batch,
                retry_binding_digest,
                result: None,
                kind: OPERATION_KIND.to_owned(),
            }
        };
        let prior_attempt: Option<String> = transaction
            .query_row(
                "SELECT attempt_digest FROM operation_attempts
                 WHERE operation_id = ?1 AND attempt_id = ?2",
                params![request.operation_id.as_str(), request.attempt_id.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        if prior_attempt
            .as_deref()
            .is_some_and(|digest| digest != request.attempt_digest.as_str())
        {
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                "attempt ID was reused with a different attempt digest",
            )
            .into());
        }
        transaction.execute(
            "INSERT OR IGNORE INTO operation_attempts(operation_id, attempt_id, attempt_digest)
             VALUES (?1, ?2, ?3)",
            params![
                request.operation_id.as_str(),
                request.attempt_id.as_str(),
                request.attempt_digest.as_str()
            ],
        )?;
        transaction.commit()?;
        drop(connection);
        self.checkpoint_committed_head()?;
        self.after_durable(DurablePoint::OperationReceived)?;
        tracing::info!(
            event = "operation.received_committed",
            operation_id = request.operation_id.as_str(),
            attempt_id = request.attempt_id.as_str(),
            retry = is_retry,
            is_batch,
            state = operation_state_text(snapshot.state)?.as_str(),
            "Broker operation admission committed"
        );
        Ok(snapshot)
    }

    /// The target set a by-key revocation recorded for `operation_id`,
    /// when that id was already used for one with the same
    /// `parameters_digest`. `None` means the id is fresh; reuse for
    /// different parameters is refused.
    pub fn key_revocation_targets(
        &self,
        operation_id: &OperationId,
        parameters_digest: &Digest32,
    ) -> Result<Option<Vec<(Digest32, OperationId)>>, JournalError> {
        let connection = self.lock()?;
        let stored: Option<(String, String)> = connection
            .query_row(
                "SELECT operation_digest, kind FROM operations WHERE operation_id = ?1",
                [operation_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((stored, kind)) = stored else {
            return Ok(None);
        };
        if kind != KEY_REVOCATION_KIND || stored != parameters_digest.as_str() {
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                "by-key revocation operation ID was reused with a different wallet, key, or reason",
            )
            .into());
        }
        let mut statement = connection.prepare(
            "SELECT attempt_id, attempt_digest FROM operation_attempts
             WHERE operation_id = ?1 ORDER BY attempt_id",
        )?;
        let stored: Vec<(String, String)> = statement
            .query_map([operation_id.as_str()], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut targets = Vec::with_capacity(stored.len());
        for (approval_id, revocation_id) in stored {
            targets.push((
                Digest32::new(approval_id)?,
                OperationId::new(revocation_id)?,
            ));
        }
        Ok(Some(targets))
    }

    /// Bind a by-key revocation to the caller's outer operation id and
    /// persist the enumerated target set. One operation id may only ever
    /// name one `(wallet_id, key_ref, reason)` triple: `parameters_digest`
    /// refuses reuse for different parameters, and the returned target set
    /// is exactly the approvals recorded by the first execution, so a
    /// delayed replay can never sweep an approval created later. The
    /// per-target revocation id is deterministic over
    /// `(outer operation id, approval id)`.
    pub fn begin_key_revocation(
        &self,
        operation_id: &OperationId,
        parameters_digest: &Digest32,
        targets: &[(Digest32, OperationId)],
    ) -> Result<(), JournalError> {
        self.begin_key_revocation_with_effects(operation_id, parameters_digest, targets, |_| Ok(()))
            .map(|_| ())
    }

    /// Admission and authority effects share one commit. The callback is never
    /// run for a replay or a conflicting operation ID.
    pub(crate) fn begin_key_revocation_with_effects(
        &self,
        operation_id: &OperationId,
        parameters_digest: &Digest32,
        targets: &[(Digest32, OperationId)],
        effects: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<(), JournalError>,
    ) -> Result<bool, JournalError> {
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let existing: Option<(String, String)> = transaction
            .query_row(
                "SELECT operation_digest, kind FROM operations WHERE operation_id = ?1",
                [operation_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((stored, kind)) = existing {
            if kind != KEY_REVOCATION_KIND || stored != parameters_digest.as_str() {
                return Err(protocol(
                    ProtocolErrorCode::OperationIdConflict,
                    "by-key revocation operation ID was reused with a different wallet, key, or reason",
                )
                .into());
            }
            return Ok(false);
        }
        transaction.execute(
            "INSERT INTO operations(
                operation_id, operation_digest, retry_binding_digest, state, is_batch,
                validation_receipt_jcs, kind
             ) VALUES (?1, ?2, ?2, 'RECEIVED', 0, NULL, ?3)",
            params![
                operation_id.as_str(),
                parameters_digest.as_str(),
                KEY_REVOCATION_KIND
            ],
        )?;
        for (approval_id, revocation_id) in targets {
            transaction.execute(
                "INSERT INTO operation_attempts(operation_id, attempt_id, attempt_digest)
                 VALUES (?1, ?2, ?3)",
                params![
                    operation_id.as_str(),
                    approval_id.as_str(),
                    revocation_id.as_str()
                ],
            )?;
        }
        self.append_audit_transaction(
            &transaction,
            "key.revocation.received",
            &serde_json::json!({
                "operation_id": operation_id,
                "parameters_digest": parameters_digest,
                "targets": targets.iter().map(|(approval_id, revocation_id)| {
                    serde_json::json!({
                        "approval_id": approval_id,
                        "revocation_id": revocation_id
                    })
                }).collect::<Vec<_>>()
            }),
            self.audit_signer.as_ref(),
        )?;
        effects(&transaction)?;
        transaction.commit()?;
        drop(connection);
        self.checkpoint_committed_head()?;
        self.after_durable(DurablePoint::OperationReceived)?;
        Ok(true)
    }

    /// Mark a by-key revocation complete. Idempotent: completing an
    /// already-completed stop succeeds without touching durable state.
    pub fn complete_key_revocation(&self, operation_id: &OperationId) -> Result<(), JournalError> {
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let changed = transaction.execute(
            "UPDATE operations SET state = 'SUCCEEDED'
             WHERE operation_id = ?1 AND state = 'RECEIVED'",
            [operation_id.as_str()],
        )?;
        if changed > 0 {
            self.append_audit_transaction(
                &transaction,
                "key.revocation.succeeded",
                &serde_json::json!({"operation_id": operation_id}),
                self.audit_signer.as_ref(),
            )?;
            transaction.commit()?;
            drop(connection);
            self.checkpoint_committed_head()?;
            self.after_durable(DurablePoint::OperationTransition)?;
        } else {
            transaction.commit()?;
            drop(connection);
        }
        Ok(())
    }

    pub fn operation(
        &self,
        operation_id: &OperationId,
    ) -> Result<Option<OperationSnapshot>, JournalError> {
        let connection = self.lock()?;
        read_operation(&connection, operation_id)
    }

    pub fn validation_receipt(
        &self,
        operation_id: &OperationId,
    ) -> Result<Option<BrokerValidationReceipt>, JournalError> {
        self.lock()?
            .query_row(
                "SELECT validation_receipt_jcs FROM operations WHERE operation_id=?1",
                [operation_id.as_str()],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten()
            .map(|canonical| serde_json::from_str(&canonical).map_err(storage))
            .transpose()
    }

    pub fn transition_operation(
        &self,
        operation_id: &OperationId,
        next: OperationState,
    ) -> Result<(), JournalError> {
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let current = read_operation(&transaction, operation_id)?
            .ok_or_else(|| protocol(ProtocolErrorCode::ApprovalNotFound, "operation not found"))?;
        if current.kind == KEY_REVOCATION_KIND {
            // The stop marker behind a by-key revocation cannot be undone,
            // so the operation cannot be cancelled or moved through the
            // signing states; it completes only through
            // `complete_key_revocation`.
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                "a by-key revocation is irreversible and cannot be cancelled",
            )
            .into());
        }
        if current.result.is_some() || !valid_operation_transition(current.state, next) {
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                "invalid or post-publication operation transition",
            )
            .into());
        }
        transaction.execute(
            "UPDATE operations SET state = ?2 WHERE operation_id = ?1",
            params![operation_id.as_str(), operation_state_text(next)?],
        )?;
        self.append_audit_transaction(
            &transaction,
            "operation.transition",
            &serde_json::json!({"operation_id": operation_id, "from": current.state, "to": next}),
            self.audit_signer.as_ref(),
        )?;
        transaction.commit()?;
        drop(connection);
        self.checkpoint_committed_head()?;
        self.after_durable(DurablePoint::OperationTransition)?;
        tracing::info!(
            event = "operation.transition_committed",
            operation_id = operation_id.as_str(),
            from = operation_state_text(current.state)?.as_str(),
            to = operation_state_text(next)?.as_str(),
            terminal = matches!(
                next,
                OperationState::Denied
                    | OperationState::Cancelled
                    | OperationState::Failed
                    | OperationState::Succeeded
            ),
            "Broker operation transition committed"
        );
        Ok(())
    }

    pub fn reserve(
        &self,
        request: &ReservationRequest,
        limits: &BudgetLimits,
    ) -> Result<(), JournalError> {
        self.reserve_for_clock_profile(request, limits, true)
    }

    pub fn reserve_for_clock_profile(
        &self,
        request: &ReservationRequest,
        limits: &BudgetLimits,
        durable_clock_guard: bool,
    ) -> Result<(), JournalError> {
        if request.signature_count == 0 {
            return Err(protocol(
                ProtocolErrorCode::BackendInvalidRequest,
                "reservation signature count must be positive",
            )
            .into());
        }
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let approval_state: Option<String> = transaction
            .query_row(
                "SELECT approvals.state
                 FROM approvals JOIN approval_metadata USING (approval_id)
                 WHERE approvals.approval_id = ?1",
                [request.approval_id.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        if approval_state.as_deref() != Some("ACTIVE") {
            return Err(protocol(
                ProtocolErrorCode::ApprovalRevoked,
                "reservation requires an active canonical approval",
            )
            .into());
        }
        if durable_clock_guard {
            validate_reservation_clock(
                &transaction,
                request.reserved_at_ms,
                !limits.rate_limits.is_empty() || !limits.rolling_value_limits.is_empty(),
            )?;
        }
        // Pool stop fences even retries of reserved operations before dispatch.
        let session_terms: Option<String> = transaction
            .query_row(
                "SELECT terms_jcs FROM approval_metadata WHERE approval_id=?1",
                [request.approval_id.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(terms) = session_terms {
            let terms: SealedApprovalTerms = serde_json::from_str(&terms).map_err(storage)?;
            if let Some(budget) = terms.session_budget.filter(|b| b.token_policy.is_some()) {
                check_session_pool(
                    &transaction,
                    &budget.budget_id().map_err(JournalError::Protocol)?,
                    &budget,
                    request.reserved_at_ms,
                )?;
            }
        }
        if let Some(existing) = reservation_state(&transaction, request)? {
            if existing == ReservationState::Reserved {
                if reservation_matches(&transaction, request)? {
                    transaction.commit()?;
                    drop(connection);
                    self.checkpoint_committed_head()?;
                    return Ok(());
                }
                return Err(protocol(
                    ProtocolErrorCode::OperationIdConflict,
                    "same reservation operation changed immutable accounting",
                )
                .into());
            }
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                "reservation operation is already finalized",
            )
            .into());
        }
        let operations: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM reservations
             WHERE approval_id = ?1 AND state != 'RELEASED'",
            [request.approval_id.as_str()],
            |row| row.get(0),
        )?;
        let operations = u64::try_from(operations).map_err(storage)?;
        let mut signatures = 0_u64;
        {
            let mut statement = transaction.prepare(
                "SELECT signature_count FROM reservations
                 WHERE approval_id = ?1 AND state != 'RELEASED'",
            )?;
            let rows = statement.query_map([request.approval_id.as_str()], |row| {
                row.get::<_, String>(0)
            })?;
            for row in rows {
                signatures = signatures
                    .checked_add(row?.parse::<u64>().map_err(storage)?)
                    .ok_or_else(|| {
                        protocol(
                            ProtocolErrorCode::LimitExceededSignatures,
                            "signature counter overflow",
                        )
                    })?;
            }
        }
        if operations
            .checked_add(1)
            .is_none_or(|value| value > limits.max_operations)
        {
            return Err(protocol(
                ProtocolErrorCode::LimitExceededOperations,
                "operation lifetime limit exceeded",
            )
            .into());
        }
        if signatures
            .checked_add(request.signature_count)
            .is_none_or(|value| value > limits.max_signatures)
        {
            return Err(protocol(
                ProtocolErrorCode::LimitExceededSignatures,
                "signature lifetime limit exceeded",
            )
            .into());
        }
        reserve_session_budget(&transaction, request, self.audit_signer.as_ref())?;
        validate_rate_limits(&transaction, request, limits)?;
        validate_value_limits(&transaction, request, limits)?;
        validate_rolling_value_limits(&transaction, request, limits)?;
        transaction.execute(
            "INSERT INTO reservations(
                approval_id, operation_id, operation_digest,
                signature_count, reserved_at_ms, observed_utc_ms,
                monotonic_anchor_ns, clock_boot_epoch, state
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'RESERVED')",
            params![
                request.approval_id.as_str(),
                request.operation_id.as_str(),
                request.operation_digest.as_str(),
                request.signature_count.to_string(),
                request.reserved_at_ms.to_string(),
                request.observed_utc_ms.map(|value| value.to_string()),
                request.monotonic_anchor_ns.to_string(),
                request.clock_boot_epoch.as_str(),
            ],
        )?;
        for (asset_id, amount) in &request.values {
            transaction.execute(
                "INSERT INTO reservation_values(approval_id, operation_id, asset_id, amount)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    request.approval_id.as_str(),
                    request.operation_id.as_str(),
                    asset_id,
                    amount.as_str()
                ],
            )?;
        }
        let session_record:Option<(String,String)>=transaction.query_row("SELECT budget_id,record_jcs FROM session_uses WHERE approval_id=?1 AND operation_id=?2",params![request.approval_id.as_str(),request.operation_id.as_str()],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        let session_binding = session_record
            .map(|(id, record)| -> Result<_, JournalError> {
                let record: bloom_broker_api::SessionRecordedUse =
                    serde_json::from_str(&record).map_err(storage)?;
                Ok((id, session_use_record_digest(&record)?))
            })
            .transpose()?;
        self.append_audit_transaction(
            &transaction,
            "reservation.created",
            &serde_json::json!({
                "approval_id": request.approval_id,
                "operation_id": request.operation_id,
                "operation_digest": request.operation_digest,
                "signature_count": request.signature_count,
                "values": request.values,
                "reserved_at_ms": request.reserved_at_ms,
                "correlation_schema": if session_binding.is_some(){Some("v1")}else{None},
                "budget_id": session_binding.as_ref().map(|b| &b.0),
                "session_record_digest": session_binding.as_ref().map(|b| &b.1)
            }),
            self.audit_signer.as_ref(),
        )?;
        transaction.commit()?;
        drop(connection);
        self.checkpoint_committed_head()?;
        self.after_durable(DurablePoint::ReservationCreated)
    }

    pub fn finalize_reservation(
        &self,
        approval_id: &Digest32,
        operation_id: &OperationId,
        next: ReservationState,
    ) -> Result<(), JournalError> {
        if next == ReservationState::Reserved {
            return Err(protocol(
                ProtocolErrorCode::BackendInvalidRequest,
                "reservation finalization requires a terminal ledger state",
            )
            .into());
        }
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let current: Option<String> = transaction
            .query_row(
                "SELECT state FROM reservations
                 WHERE approval_id = ?1 AND operation_id = ?2",
                params![approval_id.as_str(), operation_id.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        match current.as_deref() {
            Some("RESERVED") => {}
            Some(value) if value == next.as_str() => {
                transaction.commit()?;
                drop(connection);
                self.checkpoint_committed_head()?;
                return Ok(());
            }
            _ => {
                return Err(protocol(
                    ProtocolErrorCode::OperationIdConflict,
                    "reservation is missing or already finalized differently",
                )
                .into());
            }
        }
        self.finalize_reservation_in_transaction(&transaction, approval_id, operation_id, next)?;
        transaction.commit()?;
        drop(connection);
        self.checkpoint_committed_head()?;
        self.after_durable(DurablePoint::ReservationFinalized)
    }

    /// Keep the state change and its authenticated evidence in the same
    /// transaction, including when successful signing publishes its result.
    /// Callers validate the transition (or require a RESERVED row) first.
    fn finalize_reservation_in_transaction(
        &self,
        transaction: &Transaction<'_>,
        approval_id: &Digest32,
        operation_id: &OperationId,
        next: ReservationState,
    ) -> Result<(), JournalError> {
        transaction.execute(
            "UPDATE reservations SET state = ?3
             WHERE approval_id = ?1 AND operation_id = ?2",
            params![approval_id.as_str(), operation_id.as_str(), next.as_str()],
        )?;
        self.append_audit_transaction(
            transaction,
            "reservation.finalized",
            &serde_json::json!({
                "approval_id": approval_id,
                "operation_id": operation_id,
                "state": next.as_str()
            }),
            self.audit_signer.as_ref(),
        )?;
        Ok(())
    }

    pub fn reservation_status(
        &self,
        approval_id: &Digest32,
        operation_id: &OperationId,
    ) -> Result<Option<ReservationState>, JournalError> {
        let connection = self.lock()?;
        let value: Option<String> = connection
            .query_row(
                "SELECT state FROM reservations
                 WHERE approval_id = ?1 AND operation_id = ?2",
                params![approval_id.as_str(), operation_id.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        value
            .map(|value| parse_reservation_state(&value))
            .transpose()
    }

    pub fn reservation_signature_count(
        &self,
        approval_id: &Digest32,
        operation_id: &OperationId,
    ) -> Result<Option<u64>, JournalError> {
        self.lock()?
            .query_row(
                "SELECT signature_count FROM reservations
                 WHERE approval_id = ?1 AND operation_id = ?2",
                params![approval_id.as_str(), operation_id.as_str()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .map(|value| value.parse::<u64>().map_err(storage))
            .transpose()
    }

    pub fn publish_result(
        &self,
        approval_id: &Digest32,
        result: &SigningResult,
    ) -> Result<(), JournalError> {
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let operation = read_operation(&transaction, &result.operation_id)?
            .ok_or_else(|| protocol(ProtocolErrorCode::ApprovalNotFound, "operation not found"))?;
        if operation.operation_digest != result.operation_digest {
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                "result changed the stable operation digest",
            )
            .into());
        }
        let result_jcs = jcs_string(result)?;
        if let Some(prior) = operation.result {
            if jcs_string(&prior)? == result_jcs
                && reservation_state_by_id(&transaction, approval_id, &result.operation_id)?
                    == Some(ReservationState::Committed)
            {
                transaction.commit()?;
                drop(connection);
                self.checkpoint_committed_head()?;
                return Ok(());
            }
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                "a different result is already published",
            )
            .into());
        }
        if operation.state != OperationState::Committed {
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                "result publication requires COMMITTED state",
            )
            .into());
        }
        require_reserved(&transaction, approval_id, &result.operation_id)?;
        let validation_receipt = retained_validation_receipt(&transaction, &result.operation_id)?;
        if validation_receipt.approval_id != *approval_id
            || validation_receipt.operation_digest != result.operation_digest
        {
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                "published result differs from its retained Broker validation receipt",
            )
            .into());
        }
        transaction.execute(
            "UPDATE operations SET state = 'SUCCEEDED', result_jcs = ?2
             WHERE operation_id = ?1",
            params![result.operation_id.as_str(), result_jcs],
        )?;
        self.finalize_reservation_in_transaction(
            &transaction,
            approval_id,
            &result.operation_id,
            ReservationState::Committed,
        )?;
        self.append_audit_transaction(
            &transaction,
            "operation.published",
            &serde_json::json!({
                "approval_id": approval_id,
                "operation_id": result.operation_id,
                "operation_digest": result.operation_digest,
                "result_digest": Digest32::from_bytes(Sha256::digest(result_jcs.as_bytes()).into()),
                "signer_receipt_digest": result.signer_receipt_digest,
                "broker_receipt_digest": result.broker_receipt_digest,
                "validation_receipt_digest": validation_receipt.digest().map_err(signer_protocol)?,
                "reservation_state": "COMMITTED"
                ,"correlation_schema": "v1"
            }),
            self.audit_signer.as_ref(),
        )?;
        transaction.commit()?;
        drop(connection);
        self.checkpoint_committed_head()?;
        self.after_durable(DurablePoint::OperationTransition)
    }

    pub fn publish_batch(
        &self,
        approval_id: &Digest32,
        parent_result: &SigningResult,
        child_results: &[SigningResult],
    ) -> Result<(), JournalError> {
        if child_results.is_empty() || child_results.len() > 32 {
            return Err(protocol(
                ProtocolErrorCode::BackendInvalidRequest,
                "batch publication requires 1-32 children",
            )
            .into());
        }
        for (ordinal, child) in child_results.iter().enumerate() {
            if child.operation_id
                != derive_batch_child_operation_id(&parent_result.operation_id, ordinal)?
            {
                return Err(protocol(
                    ProtocolErrorCode::OperationIdConflict,
                    "batch child operation ID is not the deterministic parent/index derivation",
                )
                .into());
            }
        }
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let parent =
            read_operation(&transaction, &parent_result.operation_id)?.ok_or_else(|| {
                protocol(
                    ProtocolErrorCode::ApprovalNotFound,
                    "batch parent operation not found",
                )
            })?;
        if parent.operation_digest != parent_result.operation_digest {
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                "batch result changed the stable operation digest",
            )
            .into());
        }
        let prior: Option<String> = transaction
            .query_row(
                "SELECT result_jcs FROM operations WHERE operation_id = ?1",
                [parent_result.operation_id.as_str()],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        let parent_jcs = jcs_string(parent_result)?;
        if let Some(prior) = prior {
            let mut statement = transaction.prepare(
                "SELECT result_jcs FROM batch_children
                 WHERE parent_operation_id = ?1 ORDER BY ordinal",
            )?;
            let rows = statement.query_map([parent_result.operation_id.as_str()], |row| {
                row.get::<_, String>(0)
            })?;
            let existing_children = rows.collect::<Result<Vec<_>, _>>()?;
            let requested_children = child_results
                .iter()
                .map(jcs_string)
                .collect::<Result<Vec<_>, _>>()?;
            if prior == parent_jcs
                && existing_children == requested_children
                && reservation_state_by_id(&transaction, approval_id, &parent_result.operation_id)?
                    == Some(ReservationState::Committed)
            {
                drop(statement);
                transaction.commit()?;
                drop(connection);
                self.checkpoint_committed_head()?;
                return Ok(());
            }
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                "a different batch result is already published",
            )
            .into());
        }
        if !parent.is_batch || parent.state != OperationState::Committed {
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                "batch publication requires a committed batch parent",
            )
            .into());
        }
        require_reserved(&transaction, approval_id, &parent_result.operation_id)?;
        let validation_receipt =
            retained_validation_receipt(&transaction, &parent_result.operation_id)?;
        if validation_receipt.approval_id != *approval_id
            || validation_receipt.operation_digest != parent_result.operation_digest
        {
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                "batch result differs from its retained Broker validation receipt",
            )
            .into());
        }
        for (ordinal, child) in child_results.iter().enumerate() {
            transaction.execute(
                "INSERT INTO batch_children(
                    parent_operation_id, child_operation_id, ordinal, result_jcs
                 ) VALUES (?1, ?2, ?3, ?4)",
                params![
                    parent_result.operation_id.as_str(),
                    child.operation_id.as_str(),
                    i64::try_from(ordinal).map_err(storage)?,
                    jcs_string(child)?
                ],
            )?;
        }
        transaction.execute(
            "UPDATE operations SET state = 'SUCCEEDED', result_jcs = ?2
             WHERE operation_id = ?1",
            params![parent_result.operation_id.as_str(), parent_jcs],
        )?;
        self.finalize_reservation_in_transaction(
            &transaction,
            approval_id,
            &parent_result.operation_id,
            ReservationState::Committed,
        )?;
        self.append_audit_transaction(
            &transaction,
            "batch.published",
            &serde_json::json!({
                "approval_id": approval_id,
                "parent_operation_id": parent_result.operation_id,
                "parent_operation_digest": parent_result.operation_digest,
                "parent_result_digest": Digest32::from_bytes(Sha256::digest(parent_jcs.as_bytes()).into()),
                "parent_signer_receipt_digest": parent_result.signer_receipt_digest,
                "parent_broker_receipt_digest": parent_result.broker_receipt_digest,
                "validation_receipt_digest": validation_receipt.digest().map_err(signer_protocol)?,
                "children": child_results.iter().enumerate().map(|(ordinal, child)| {
                    let canonical = jcs_string(child).expect("validated SigningResult serializes");
                    serde_json::json!({
                        "ordinal": ordinal,
                        "operation_id": child.operation_id,
                        "operation_digest": child.operation_digest,
                        "result_digest": Digest32::from_bytes(Sha256::digest(canonical.as_bytes()).into()),
                        "signer_receipt_digest": child.signer_receipt_digest,
                        "broker_receipt_digest": child.broker_receipt_digest
                    })
                }).collect::<Vec<_>>(),
                "child_count": child_results.len(),
                "reservation_state": "COMMITTED",
                "correlation_schema": "v1"
            }),
            self.audit_signer.as_ref(),
        )?;
        transaction.commit()?;
        drop(connection);
        self.checkpoint_committed_head()?;
        self.after_durable(DurablePoint::BatchPublished)
    }

    pub fn batch_children(
        &self,
        parent_operation_id: &OperationId,
    ) -> Result<Vec<SigningResult>, JournalError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT result_jcs FROM batch_children
             WHERE parent_operation_id = ?1 ORDER BY ordinal",
        )?;
        let rows = statement.query_map([parent_operation_id.as_str()], |row| {
            row.get::<_, String>(0)
        })?;
        let mut results = Vec::new();
        for row in rows {
            results.push(serde_json::from_str(&row?).map_err(storage)?);
        }
        Ok(results)
    }

    pub fn batch_child(
        &self,
        child_operation_id: &OperationId,
    ) -> Result<Option<SigningResult>, JournalError> {
        let connection = self.lock()?;
        let value: Option<String> = connection
            .query_row(
                "SELECT result_jcs FROM batch_children WHERE child_operation_id = ?1",
                [child_operation_id.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        value
            .map(|value| serde_json::from_str(&value).map_err(storage))
            .transpose()
    }

    pub fn audit_entries(&self) -> Result<Vec<AuditEntry>, JournalError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT sequence, event_type, payload_jcs, previous_hash, entry_hash,
                    signing_key_id, signature
             FROM audit_chain ORDER BY sequence",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
            ))
        })?;
        let mut entries = Vec::new();
        for row in rows {
            let (
                sequence,
                event_type,
                payload_jcs,
                previous_hash,
                entry_hash,
                signing_key_id,
                signature,
            ) = row?;
            entries.push(AuditEntry {
                sequence: u64::try_from(sequence).map_err(storage)?,
                event_type,
                payload_jcs,
                previous_hash: Digest32::new(previous_hash)?,
                entry_hash: Digest32::new(entry_hash)?,
                signing_key_id: Token::new(signing_key_id)?,
                signature: Base64UrlBytes::parse(signature)?,
            });
        }
        Ok(entries)
    }

    pub fn verify_audit_chain(&self) -> Result<(), JournalError> {
        let connection = self.lock()?;
        let result = verify_audit_chain_connection(&connection, self.audit_signer.as_ref());
        if result.is_err() {
            self.latch_degradation(DegradationCause::journal("journal_verification_failed"));
        } else {
            self.refresh_verified_audit_tail(&connection)?;
        }
        result
    }

    pub fn observe_time(
        &self,
        reading: TimeReading,
        max_forward_step_ms: u64,
        rate_limited_mutation: bool,
    ) -> Result<ClockDecision, JournalError> {
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let decision = |effective_now_ms, condition| ClockDecision {
            effective_now_ms,
            condition,
            observed_utc_ms: reading.utc_ms,
            monotonic_anchor_ns: reading.monotonic_anchor_ns,
            boot_epoch: reading.boot_epoch.clone(),
        };
        let stored: Option<(String, String, String, String)> = transaction
            .query_row(
                "SELECT last_effective_ms, condition, monotonic_anchor_ns, boot_epoch
                 FROM clock_state WHERE singleton = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let initializing = stored.is_none();
        let stored_condition = stored
            .as_ref()
            .map(|(_, condition, _, _)| condition.as_str());
        let previous = stored
            .as_ref()
            .map(|(value, _, anchor, persisted_epoch)| {
                Ok::<_, JournalError>(PersistedClockState {
                    last_effective_ms: value.parse().map_err(storage)?,
                    monotonic_anchor_ns: anchor.parse().map_err(storage)?,
                    // The absolute anchor is only comparable within the boot it
                    // was sampled in, and the epoch was already persisted here.
                    boot_epoch: comparable_boot_epoch(
                        &BootEpoch::new(persisted_epoch.clone()).map_err(|_| {
                            protocol(
                                ProtocolErrorCode::ClockUntrusted,
                                "persisted clock state has a malformed boot epoch",
                            )
                        })?,
                    ),
                })
            })
            .transpose()?;
        let platform_reading = bloom_trusted_time::PlatformTimeReading {
            utc_ms: reading.utc_ms,
            monotonic_anchor_ns: reading.monotonic_anchor_ns,
            monotonic_elapsed_ms: reading.monotonic_elapsed_ms,
        };
        let shared = evaluate_durable_clock(
            previous,
            &platform_reading,
            comparable_boot_epoch(&reading.boot_epoch),
            max_forward_step_ms,
        )
        .map_err(|cause| protocol(ProtocolErrorCode::ClockUntrusted, cause.to_string()))?;
        let condition = broker_clock_condition(shared.condition);
        let effective_now_ms = shared.effective_now_ms;

        if shared.condition == DurableClockCondition::Untrusted {
            write_clock_state(&transaction, effective_now_ms, condition, &reading)?;
            if stored_condition != Some("UNTRUSTED") {
                self.append_audit_transaction(
                    &transaction,
                    "clock.untrusted",
                    &serde_json::json!({
                        "effective_now_ms": effective_now_ms.to_string(),
                        "observed_utc_ms": null,
                        "monotonic_anchor_ns": reading.monotonic_anchor_ns.to_string(),
                        "boot_epoch": reading.boot_epoch
                    }),
                    self.audit_signer.as_ref(),
                )?;
            }
            transaction.commit()?;
            drop(connection);
            self.checkpoint_committed_head()?;
            if rate_limited_mutation {
                return Err(protocol(
                    ProtocolErrorCode::ClockUntrusted,
                    "trusted platform time source is unavailable",
                )
                .into());
            }
            return Ok(decision(effective_now_ms, condition));
        }

        let utc_ms = reading.utc_ms.ok_or_else(|| {
            protocol(
                ProtocolErrorCode::ClockUntrusted,
                "durable clock returned a trusted decision without UTC",
            )
        })?;
        match shared.condition {
            DurableClockCondition::Healthy => {
                write_clock_state(&transaction, effective_now_ms, condition, &reading)?;
                if initializing {
                    self.append_audit_transaction(
                        &transaction,
                        "clock.initialized",
                        &serde_json::json!({
                            "effective_now_ms": effective_now_ms.to_string(),
                            "observed_utc_ms": utc_ms.to_string(),
                            "monotonic_anchor_ns": reading.monotonic_anchor_ns.to_string(),
                            "boot_epoch": reading.boot_epoch
                        }),
                        self.audit_signer.as_ref(),
                    )?;
                }
                transaction.commit()?;
                drop(connection);
                self.checkpoint_committed_head()?;
                Ok(decision(effective_now_ms, condition))
            }
            DurableClockCondition::RollbackFrozen => {
                write_clock_state(&transaction, effective_now_ms, condition, &reading)?;
                if stored_condition != Some("ROLLBACK_FROZEN") {
                    self.append_audit_transaction(
                        &transaction,
                        "clock.rollback",
                        &serde_json::json!({
                            "observed_utc_ms": utc_ms.to_string(),
                            "effective_now_ms": effective_now_ms.to_string(),
                            "monotonic_anchor_ns": reading.monotonic_anchor_ns.to_string(),
                            "boot_epoch": reading.boot_epoch
                        }),
                        self.audit_signer.as_ref(),
                    )?;
                }
                transaction.commit()?;
                drop(connection);
                self.checkpoint_committed_head()?;
                if rate_limited_mutation {
                    return Err(protocol(
                        ProtocolErrorCode::ClockRollback,
                        "UTC rollback detected; effective time is frozen",
                    )
                    .into());
                }
                Ok(decision(effective_now_ms, condition))
            }
            DurableClockCondition::ForwardJumpRejected => {
                write_clock_state(&transaction, effective_now_ms, condition, &reading)?;
                if stored_condition != Some("FORWARD_JUMP_REJECTED") {
                    self.append_audit_transaction(
                        &transaction,
                        "clock.forward_jump",
                        &serde_json::json!({
                            "observed_utc_ms": utc_ms.to_string(),
                            "effective_now_ms": effective_now_ms.to_string(),
                            "monotonic_anchor_ns": reading.monotonic_anchor_ns.to_string(),
                            "boot_epoch": reading.boot_epoch
                        }),
                        self.audit_signer.as_ref(),
                    )?;
                }
                transaction.commit()?;
                drop(connection);
                self.checkpoint_committed_head()?;
                Ok(decision(effective_now_ms, condition))
            }
            DurableClockCondition::Untrusted => unreachable!("handled above"),
        }
    }

    pub fn repair_clock(&self, accepted_utc_ms: u64) -> Result<ClockDecision, JournalError> {
        let mut connection = self.lock_for_mutation()?;
        let transaction = connection.transaction()?;
        let prior: Option<(String, String, String)> = transaction
            .query_row(
                "SELECT last_effective_ms, monotonic_anchor_ns, boot_epoch
                 FROM clock_state WHERE singleton = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let (prior, monotonic_anchor_ns, boot_epoch) = prior.ok_or_else(|| {
            protocol(
                ProtocolErrorCode::ClockUntrusted,
                "clock repair requires an initialized durable clock",
            )
        })?;
        let prior = prior.parse::<u64>().map_err(storage)?;
        let reading = TimeReading {
            utc_ms: Some(accepted_utc_ms),
            monotonic_elapsed_ms: 0,
            monotonic_anchor_ns: monotonic_anchor_ns.parse::<u64>().map_err(storage)?,
            boot_epoch: BootEpoch::new(boot_epoch)?,
        };
        if accepted_utc_ms < prior {
            return Err(protocol(
                ProtocolErrorCode::ClockRollback,
                "clock repair cannot move effective time backwards",
            )
            .into());
        }
        write_clock_state(
            &transaction,
            accepted_utc_ms,
            ClockCondition::Repaired,
            &reading,
        )?;
        self.append_audit_transaction(
            &transaction,
            "clock.repaired",
            &serde_json::json!({
                "prior_effective_ms": prior.to_string(),
                "accepted_utc_ms": accepted_utc_ms.to_string(),
                "monotonic_anchor_ns": reading.monotonic_anchor_ns.to_string(),
                "boot_epoch": reading.boot_epoch
            }),
            self.audit_signer.as_ref(),
        )?;
        transaction.commit()?;
        drop(connection);
        self.checkpoint_committed_head()?;
        Ok(ClockDecision {
            effective_now_ms: accepted_utc_ms,
            condition: ClockCondition::Repaired,
            observed_utc_ms: reading.utc_ms,
            monotonic_anchor_ns: reading.monotonic_anchor_ns,
            boot_epoch: reading.boot_epoch,
        })
    }

    pub fn active_approvals_expiring_by(
        &self,
        accepted_utc_ms: u64,
    ) -> Result<Vec<Digest32>, JournalError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT approvals.approval_id, approval_metadata.terms_jcs
             FROM approvals JOIN approval_metadata USING(approval_id)
             WHERE approvals.state = 'ACTIVE' ORDER BY approvals.approval_id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut expiring = Vec::new();
        for row in rows {
            let (approval_id, terms_jcs) = row?;
            let terms: SealedApprovalTerms = serde_json::from_str(&terms_jcs).map_err(storage)?;
            if terms.expires_at_ms.get() <= accepted_utc_ms {
                expiring.push(Digest32::new(approval_id)?);
            }
        }
        Ok(expiring)
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>, JournalError> {
        self.connection
            .lock()
            .map_err(|_| JournalError::Storage("journal mutex poisoned".into()))
    }

    pub(crate) fn lock_for_mutation(&self) -> Result<MutexGuard<'_, Connection>, JournalError> {
        if self.audit_degraded() {
            return Err(audit_degraded());
        }
        let connection = self.lock()?;
        if let Err(error) = self.cached_audit_head(&connection) {
            self.latch_degradation(DegradationCause::journal(
                "journal_head_verification_failed",
            ));
            return Err(error);
        }
        Ok(connection)
    }

    pub(crate) fn shared_connection(&self) -> Arc<Mutex<Connection>> {
        self.connection.clone()
    }

    /// Verify the already-locked journal target used during legacy migration.
    /// Reuses the chain verification from `open` while no write has touched
    /// the journal since; otherwise re-verifies the whole chain. Runtime
    /// mutations must obtain a verified guard through `lock_for_mutation`.
    pub(crate) fn verify_migration_target(
        &self,
        connection: &Connection,
    ) -> Result<(), JournalError> {
        if self.audit_degraded() {
            return Err(audit_degraded());
        }
        if let Err(error) = self.cached_audit_head(connection) {
            self.latch_degradation(DegradationCause::journal("journal_verification_failed"));
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn append_external_audit(
        &self,
        transaction: &Transaction<'_>,
        event_type: &str,
        payload: &impl Serialize,
    ) -> Result<(), JournalError> {
        self.append_audit_transaction(transaction, event_type, payload, self.audit_signer.as_ref())
    }

    fn append_audit_transaction(
        &self,
        transaction: &Transaction<'_>,
        event_type: &str,
        payload: &impl Serialize,
        audit_signer: &dyn AuditSigner,
    ) -> Result<(), JournalError> {
        append_audit(transaction, event_type, payload, audit_signer)?;
        Ok(())
    }

    /// Persist the fully committed local head. This must run only after the
    /// SQLite transaction commits: checkpointing a speculative transaction
    /// can retain a head for a rollback and permanently reject the next
    /// legitimate mutation as a sequence rollback.
    pub(crate) fn checkpoint_committed_head(&self) -> Result<(), JournalError> {
        // Keep the journal mutex until the independently durable append has
        // completed. Otherwise mutation A can read head N, mutation B can
        // commit and checkpoint N+1, and then A can publish stale head N. The
        // checkpoint store correctly rejects that ordering as a rollback.
        let connection = self.lock()?;
        let data_version = audit_data_version(&connection)?;
        let cache_matches_database_owner = self
            .verified_audit_tail
            .lock()
            .map_err(|_| storage("Broker verified audit tail mutex poisoned"))?
            .as_ref()
            .is_some_and(|tail| tail.data_version == data_version);
        let (sequence, head_hash) = if cache_matches_database_owner {
            self.refresh_verified_audit_tail(&connection)?
        } else {
            self.cached_audit_head(&connection)?
        };
        let installed = self
            .self_checkpoint
            .lock()
            .map_err(|_| storage("Broker self-checkpoint mutex poisoned"))?
            .clone();
        if let Some(installed) = installed {
            let signed_head = sign_journal_head(&installed.identity, sequence, head_hash.clone());
            match installed
                .checkpoints
                .append_peer_head_diagnosed(&signed_head)
            {
                Ok(decision) => log_self_checkpoint_decision(&decision, false),
                Err(failure) => {
                    let decision = &failure.decision;
                    self.latch_degradation(DegradationCause {
                        code: "self_checkpoint_rejected",
                        attempted_sequence: Some(decision.attempted.sequence),
                        attempted_head: Some(
                            Digest32::new(decision.attempted.head_digest.clone())
                                .map_err(storage)?,
                        ),
                        retained_sequence: decision.retained.as_ref().map(|head| head.sequence),
                        retained_head: decision
                            .retained
                            .as_ref()
                            .map(|head| Digest32::new(head.head_digest.clone()))
                            .transpose()
                            .map_err(storage)?,
                    });
                    log_self_checkpoint_decision(decision, true);
                    return Err(storage(format!(
                        "persist Broker self-checkpoint before publishing mutation success: {}",
                        failure.source
                    )));
                }
            }
        }
        tracing::info!(
            event = "broker.mutation_committed",
            journal_sequence = sequence,
            journal_head = head_hash.as_str(),
            "Broker durable mutation committed and checkpointed"
        );
        Ok(())
    }

    fn cached_audit_head(&self, connection: &Connection) -> Result<(u64, Digest32), JournalError> {
        let data_version = audit_data_version(connection)?;
        let total_changes = connection.total_changes();
        if let Some(tail) = self
            .verified_audit_tail
            .lock()
            .map_err(|_| storage("Broker verified audit tail mutex poisoned"))?
            .as_ref()
            .filter(|tail| tail.data_version == data_version && tail.total_changes == total_changes)
            .cloned()
        {
            return Ok((tail.sequence, tail.head_hash));
        }
        verify_audit_chain_connection(connection, self.audit_signer.as_ref())?;
        self.refresh_verified_audit_tail(connection)
    }

    fn refresh_verified_audit_tail(
        &self,
        connection: &Connection,
    ) -> Result<(u64, Digest32), JournalError> {
        let (sequence, head_hash) = audit_head(connection)?;
        *self
            .verified_audit_tail
            .lock()
            .map_err(|_| storage("Broker verified audit tail mutex poisoned"))? =
            Some(VerifiedAuditTail {
                sequence,
                head_hash: head_hash.clone(),
                data_version: audit_data_version(connection)?,
                total_changes: connection.total_changes(),
            });
        Ok((sequence, head_hash))
    }

    fn after_durable(&self, point: DurablePoint) -> Result<(), JournalError> {
        if let Some(hook) = &self.fault_hook {
            hook.after_durable(point)
                .map_err(|message| JournalError::InjectedCrash { point, message })?;
        }
        Ok(())
    }
}

fn ensure_column(
    connection: &Connection,
    table: &str,
    column: &str,
    definition: &str,
) -> Result<(), JournalError> {
    let mut statement = connection.prepare(&format!("PRAGMA table_info({table})"))?;
    let columns = statement
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(statement);
    if !columns.iter().any(|candidate| candidate == column) {
        connection.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"),
            [],
        )?;
    }
    Ok(())
}

fn audit_data_version(connection: &Connection) -> Result<i64, JournalError> {
    connection
        .query_row("PRAGMA data_version", [], |row| row.get(0))
        .map_err(Into::into)
}

fn audit_head(connection: &Connection) -> Result<(u64, Digest32), JournalError> {
    connection
        .query_row(
            "SELECT sequence, entry_hash FROM audit_chain ORDER BY sequence DESC LIMIT 1",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?
        .map(|(sequence, hash)| -> Result<_, JournalError> {
            Ok((
                u64::try_from(sequence)
                    .map_err(storage)?
                    .checked_add(1)
                    .ok_or_else(|| JournalError::Storage("audit head overflow".into()))?,
                Digest32::new(hash)?,
            ))
        })
        .transpose()
        .map(|head| {
            head.unwrap_or_else(|| {
                (
                    0,
                    Digest32::new("00".repeat(32)).expect("fixed zero digest is valid"),
                )
            })
        })
}

pub fn derive_batch_child_operation_id(
    parent_operation_id: &OperationId,
    ordinal: usize,
) -> Result<OperationId, JournalError> {
    let ordinal = u32::try_from(ordinal).map_err(storage)?;
    let mut hasher = Sha256::new();
    hasher.update(BATCH_CHILD_DOMAIN);
    hasher.update(parent_operation_id.as_str().as_bytes());
    hasher.update(ordinal.to_be_bytes());
    OperationId::new(hex::encode(hasher.finalize())).map_err(Into::into)
}

fn protocol(code: ProtocolErrorCode, message: impl Into<String>) -> ProtocolError {
    ProtocolError::new(code, message)
}

fn storage(error: impl std::fmt::Display) -> JournalError {
    JournalError::Storage(error.to_string())
}

fn signer_protocol(error: bloom_signer_api::ProtocolError) -> JournalError {
    JournalError::Protocol(crate::translation::error::signer_error_to_machine(error))
}

fn jcs_string(value: &impl Serialize) -> Result<String, JournalError> {
    String::from_utf8(serde_jcs::to_vec(value).map_err(storage)?).map_err(storage)
}

fn attempt_retry_binding_digest(request: &UnsignedSignRequest) -> Result<Digest32, JournalError> {
    let mut value = serde_json::to_value(request).map_err(storage)?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| JournalError::Storage("sign attempt must serialize as an object".into()))?;
    for permitted_retry_field in [
        "attempt_id",
        "attempt_digest",
        "issuer_boot_epoch",
        "issued_at_ms",
        "not_before_ms",
        "expires_at_ms",
    ] {
        object.remove(permitted_retry_field);
    }
    let mut hasher = Sha256::new();
    hasher.update(ATTEMPT_BINDING_DOMAIN);
    hasher.update(serde_jcs::to_vec(&value).map_err(storage)?);
    Ok(Digest32::from_bytes(hasher.finalize().into()))
}

fn append_audit(
    transaction: &Transaction<'_>,
    event_type: &str,
    payload: &impl Serialize,
    audit_signer: &dyn AuditSigner,
) -> Result<(u64, Digest32), JournalError> {
    let (sequence, previous_hash) = transaction
        .query_row(
            "SELECT sequence, entry_hash FROM audit_chain ORDER BY sequence DESC LIMIT 1",
            [],
            |row| Ok((row.get::<_, i64>(0)? + 1, row.get::<_, String>(1)?)),
        )
        .optional()?
        .unwrap_or((0_i64, "00".repeat(32)));
    let sequence = u64::try_from(sequence).map_err(storage)?;
    let previous_hash = Digest32::new(previous_hash)?;
    let payload_jcs = jcs_string(payload)?;
    let entry_hash = compute_audit_hash(sequence, event_type, &payload_jcs, &previous_hash);
    let signing_key_id = audit_signer.key_id();
    let signature = audit_signer
        .sign(&audit_signature_message(&entry_hash))
        .map_err(storage)?;
    transaction.execute(
        "INSERT INTO audit_chain(
            sequence, event_type, payload_jcs, previous_hash, entry_hash,
            signing_key_id, signature
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            i64::try_from(sequence).map_err(storage)?,
            event_type,
            payload_jcs,
            previous_hash.as_str(),
            entry_hash.as_str(),
            signing_key_id.as_str(),
            signature.encoded()
        ],
    )?;
    Ok((sequence + 1, entry_hash))
}

fn verify_audit_chain_connection(
    connection: &Connection,
    audit_signer: &dyn AuditSigner,
) -> Result<(), JournalError> {
    let mut statement = connection.prepare(
        "SELECT sequence, event_type, payload_jcs, previous_hash, entry_hash,
                signing_key_id, signature
         FROM audit_chain ORDER BY sequence",
    )?;
    let mut rows = statement.query([])?;
    #[derive(Deserialize)]
    struct ActivationEvidence {
        approval_id: Digest32,
        activation_operation_id: OperationId,
        signer_activation_receipt_digest: Digest32,
    }
    let mut latest_activations = BTreeMap::<String, (u64, ActivationEvidence)>::new();
    let mut expected_sequence = 0_u64;
    let mut expected_previous = Digest32::new("00".repeat(32))?;
    let mut expected_key_id: Option<Token> = None;
    let mut pending_rotation: Option<(Token, Token, Digest32)> = None;
    while let Some(row) = rows
        .next()
        .map_err(|_| audit_verification_failure(expected_sequence, "row_extraction"))?
    {
        let stored_sequence = row
            .get::<_, i64>(0)
            .map_err(|_| audit_verification_failure(expected_sequence, "row_extraction"))?;
        let sequence = u64::try_from(stored_sequence)
            .map_err(|_| audit_verification_failure(expected_sequence, "sequence"))?;
        let event_type = row
            .get::<_, String>(1)
            .map_err(|_| audit_verification_failure(sequence, "row_extraction"))?;
        let payload_jcs = row
            .get::<_, String>(2)
            .map_err(|_| audit_verification_failure(sequence, "row_extraction"))?;
        let previous_hash = row
            .get::<_, String>(3)
            .map_err(|_| audit_verification_failure(sequence, "row_extraction"))?;
        let entry_hash = row
            .get::<_, String>(4)
            .map_err(|_| audit_verification_failure(sequence, "row_extraction"))?;
        let key_id = row
            .get::<_, String>(5)
            .map_err(|_| audit_verification_failure(sequence, "row_extraction"))?;
        let signature = row
            .get::<_, String>(6)
            .map_err(|_| audit_verification_failure(sequence, "row_extraction"))?;
        let previous_hash = Digest32::new(previous_hash)
            .map_err(|_| audit_verification_failure(sequence, "predecessor_link"))?;
        let entry_hash = Digest32::new(entry_hash)
            .map_err(|_| audit_verification_failure(sequence, "content_hash"))?;
        let key_id =
            Token::new(key_id).map_err(|_| audit_verification_failure(sequence, "signing_key"))?;
        let signature = Base64UrlBytes::parse(signature)
            .map_err(|_| audit_verification_failure(sequence, "signature"))?;
        if expected_key_id.is_none() {
            expected_key_id = Some(key_id.clone());
        }
        if sequence != expected_sequence {
            return Err(audit_verification_failure(sequence, "sequence"));
        }
        if previous_hash != expected_previous {
            return Err(audit_verification_failure(sequence, "predecessor_link"));
        }
        if compute_audit_hash(sequence, &event_type, &payload_jcs, &previous_hash) != entry_hash {
            return Err(audit_verification_failure(sequence, "content_hash"));
        }
        if expected_key_id.as_ref() != Some(&key_id) {
            return Err(audit_verification_failure(sequence, "signing_key"));
        }
        if audit_signer
            .verify(&key_id, &audit_signature_message(&entry_hash), &signature)
            .is_err()
        {
            return Err(audit_verification_failure(sequence, "signature"));
        }
        let payload: serde_json::Value = serde_json::from_str(&payload_jcs)
            .map_err(|_| audit_verification_failure(sequence, "durable_state_correlation"))?;
        if event_type == "approval.transition"
            && payload.get("correlation_schema").and_then(|v| v.as_str()) == Some("v1")
            && payload.get("to").and_then(|v| v.as_str()) == Some("ACTIVE")
        {
            // Every event's signature and receipt commitment remain verified.
            // The mutable metadata row represents only the latest activation,
            // so reconcile it after replay rather than against historical receipts.
            let evidence: ActivationEvidence = serde_json::from_value(payload)
                .map_err(|_| audit_verification_failure(sequence, "durable_state_correlation"))?;
            latest_activations.insert(
                evidence.approval_id.as_str().to_owned(),
                (sequence, evidence),
            );
        } else if verify_audit_correlation(connection, &event_type, &payload_jcs).is_err() {
            return Err(audit_verification_failure(
                sequence,
                "durable_state_correlation",
            ));
        }
        if pending_rotation.is_some() && event_type != "audit.key_rotation_completed" {
            return Err(audit_verification_failure(sequence, "key_rotation"));
        }
        if event_type == "audit.key_rotated" {
            #[derive(Deserialize)]
            struct Rotation {
                old_key_id: Token,
                new_key_id: Token,
                prior_head: Digest32,
                new_key_confirmation: Base64UrlBytes,
            }
            let rotation: Rotation = serde_json::from_str(&payload_jcs)
                .map_err(|_| audit_verification_failure(sequence, "key_rotation"))?;
            if rotation.old_key_id != key_id
                || rotation.prior_head != previous_hash
                || rotation.new_key_id == rotation.old_key_id
                || audit_signer
                    .verify(
                        &rotation.new_key_id,
                        &audit_rotation_message(
                            &rotation.old_key_id,
                            &rotation.new_key_id,
                            &rotation.prior_head,
                        ),
                        &rotation.new_key_confirmation,
                    )
                    .is_err()
            {
                return Err(audit_verification_failure(sequence, "key_rotation"));
            }
            pending_rotation = Some((
                rotation.old_key_id.clone(),
                rotation.new_key_id.clone(),
                entry_hash.clone(),
            ));
            expected_key_id = Some(rotation.new_key_id);
        } else if event_type == "audit.key_rotation_completed" {
            #[derive(Deserialize)]
            struct Completion {
                old_key_id: Token,
                new_key_id: Token,
                final_old_head: Digest32,
            }
            let completion: Completion = serde_json::from_str(&payload_jcs)
                .map_err(|_| audit_verification_failure(sequence, "key_rotation"))?;
            let Some((old_key_id, new_key_id, final_old_head)) = pending_rotation.take() else {
                return Err(audit_verification_failure(sequence, "key_rotation"));
            };
            if completion.old_key_id != old_key_id
                || completion.new_key_id != new_key_id
                || completion.new_key_id != key_id
                || completion.old_key_id == completion.new_key_id
                || completion.final_old_head != final_old_head
                || completion.final_old_head != previous_hash
            {
                return Err(audit_verification_failure(sequence, "key_rotation"));
            }
        }
        expected_sequence = expected_sequence
            .checked_add(1)
            .ok_or_else(|| JournalError::Storage("audit sequence overflow".into()))?;
        expected_previous = entry_hash;
    }
    if pending_rotation.is_some()
        || expected_key_id
            .as_ref()
            .is_some_and(|expected| expected != &audit_signer.key_id())
    {
        return Err(audit_verification_failure(
            expected_sequence,
            "key_rotation",
        ));
    }
    for (approval_id, (sequence, evidence)) in latest_activations {
        let (operation_id, receipt_jcs): (String, String) = connection
            .query_row(
                "SELECT activation_operation_id, ceremony_grant_jcs
                 FROM approval_metadata WHERE approval_id=?1",
                [approval_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|_| audit_verification_failure(sequence, "durable_state_correlation"))?;
        if operation_id != evidence.activation_operation_id.as_str()
            || Digest32::from_bytes(Sha256::digest(receipt_jcs.as_bytes()).into())
                != evidence.signer_activation_receipt_digest
        {
            return Err(audit_verification_failure(
                sequence,
                "durable_state_correlation",
            ));
        }
    }

    Ok(())
}

fn verify_audit_correlation(
    connection: &Connection,
    event_type: &str,
    payload_jcs: &str,
) -> Result<(), JournalError> {
    let payload: serde_json::Value =
        serde_json::from_str(payload_jcs).map_err(|_| audit_degraded())?;
    if payload
        .get("correlation_schema")
        .and_then(|value| value.as_str())
        != Some("v1")
    {
        return Ok(());
    }
    let correlated = match event_type {
        "reservation.created" if payload.get("session_record_digest").is_some() => {
            let approval_id = payload
                .get("approval_id")
                .and_then(|v| v.as_str())
                .ok_or_else(audit_degraded)?;
            let operation_id = payload
                .get("operation_id")
                .and_then(|v| v.as_str())
                .ok_or_else(audit_degraded)?;
            let record_jcs: String = connection
                .query_row(
                    "SELECT record_jcs FROM session_uses WHERE approval_id=?1 AND operation_id=?2",
                    params![approval_id, operation_id],
                    |row| row.get(0),
                )
                .map_err(|_| audit_degraded())?;
            verify_session_use_evidence(connection, approval_id, operation_id, &record_jcs, None)?;
            true
        }
        "operation.received" => {
            let operation_id = payload
                .get("operation_id")
                .and_then(|value| value.as_str())
                .ok_or_else(audit_degraded)?;
            let operation_id =
                OperationId::new(operation_id.to_owned()).map_err(|_| audit_degraded())?;
            let validation_receipt = retained_validation_receipt(connection, &operation_id)?;
            payload.get("operation_digest")
                == Some(&serde_json::json!(validation_receipt.operation_digest))
                && payload.get("validation_receipt_digest")
                    == Some(&serde_json::json!(
                        validation_receipt.digest().map_err(signer_protocol)?
                    ))
        }
        "operation.published" => {
            let operation_id = payload
                .get("operation_id")
                .and_then(|value| value.as_str())
                .ok_or_else(audit_degraded)?;
            let result_jcs: String = connection
                .query_row(
                    "SELECT result_jcs FROM operations WHERE operation_id=?1",
                    [operation_id],
                    |row| row.get(0),
                )
                .map_err(|_| audit_degraded())?;
            let result: SigningResult =
                serde_json::from_str(&result_jcs).map_err(|_| audit_degraded())?;
            let validation_receipt = retained_validation_receipt(
                connection,
                &OperationId::new(operation_id.to_owned()).map_err(|_| audit_degraded())?,
            )?;
            payload.get("operation_digest") == Some(&serde_json::json!(result.operation_digest))
                && payload.get("result_digest")
                    == Some(&serde_json::json!(Digest32::from_bytes(
                        Sha256::digest(result_jcs.as_bytes()).into()
                    )))
                && payload.get("signer_receipt_digest")
                    == Some(&serde_json::json!(result.signer_receipt_digest))
                && payload.get("broker_receipt_digest")
                    == Some(&serde_json::json!(result.broker_receipt_digest))
                && payload.get("validation_receipt_digest")
                    == Some(&serde_json::json!(
                        validation_receipt.digest().map_err(signer_protocol)?
                    ))
        }
        "batch.published" => {
            let parent_id = payload
                .get("parent_operation_id")
                .and_then(|value| value.as_str())
                .ok_or_else(audit_degraded)?;
            let parent_jcs: String = connection
                .query_row(
                    "SELECT result_jcs FROM operations WHERE operation_id=?1",
                    [parent_id],
                    |row| row.get(0),
                )
                .map_err(|_| audit_degraded())?;
            let parent: SigningResult =
                serde_json::from_str(&parent_jcs).map_err(|_| audit_degraded())?;
            let validation_receipt = retained_validation_receipt(
                connection,
                &OperationId::new(parent_id.to_owned()).map_err(|_| audit_degraded())?,
            )?;
            let mut statement = connection
                .prepare(
                    "SELECT ordinal, result_jcs FROM batch_children
                     WHERE parent_operation_id=?1 ORDER BY ordinal",
                )
                .map_err(|_| audit_degraded())?;
            let rows = statement
                .query_map([parent_id], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|_| audit_degraded())?;
            let mut children = Vec::new();
            for row in rows {
                let (ordinal, canonical) = row.map_err(|_| audit_degraded())?;
                let child: SigningResult =
                    serde_json::from_str(&canonical).map_err(|_| audit_degraded())?;
                children.push(serde_json::json!({
                    "ordinal": ordinal,
                    "operation_id": child.operation_id,
                    "operation_digest": child.operation_digest,
                    "result_digest": Digest32::from_bytes(Sha256::digest(canonical.as_bytes()).into()),
                    "signer_receipt_digest": child.signer_receipt_digest,
                    "broker_receipt_digest": child.broker_receipt_digest
                }));
            }
            payload.get("parent_operation_digest")
                == Some(&serde_json::json!(parent.operation_digest))
                && payload.get("parent_result_digest")
                    == Some(&serde_json::json!(Digest32::from_bytes(
                        Sha256::digest(parent_jcs.as_bytes()).into()
                    )))
                && payload.get("parent_signer_receipt_digest")
                    == Some(&serde_json::json!(parent.signer_receipt_digest))
                && payload.get("parent_broker_receipt_digest")
                    == Some(&serde_json::json!(parent.broker_receipt_digest))
                && payload.get("validation_receipt_digest")
                    == Some(&serde_json::json!(
                        validation_receipt.digest().map_err(signer_protocol)?
                    ))
                && payload.get("children") == Some(&serde_json::Value::Array(children))
        }
        _ => true,
    };
    if correlated {
        Ok(())
    } else {
        Err(audit_degraded())
    }
}

/// Authenticated reservation events bind the complete immutable use, including
/// window timing, canonical quantities and the selected provider observations.
fn session_use_record_digest(
    record: &bloom_broker_api::SessionRecordedUse,
) -> Result<Digest32, JournalError> {
    let mut hasher = Sha256::new();
    hasher.update(b"bloom-session-use-record/v1");
    hasher.update(serde_jcs::to_vec(record).map_err(storage)?);
    Ok(Digest32::from_bytes(hasher.finalize().into()))
}

/// Called after the journal's existing audit authentication, both on startup
/// correlation and before historic records are used for admission/recovery.
fn verify_session_use_evidence(
    connection: &Connection,
    approval_id: &str,
    operation_id: &str,
    record_jcs: &str,
    audit_signer: Option<&dyn AuditSigner>,
) -> Result<(), JournalError> {
    struct Event {
        payload: String,
        sequence: i64,
        previous_hash: String,
        entry_hash: String,
        key_id: String,
        signature: String,
    }
    fn verify_event(
        event: &Event,
        event_type: &str,
        audit_signer: Option<&dyn AuditSigner>,
    ) -> Result<(), JournalError> {
        if let Some(signer) = audit_signer {
            let sequence = u64::try_from(event.sequence).map_err(|_| audit_degraded())?;
            let previous =
                Digest32::new(event.previous_hash.clone()).map_err(|_| audit_degraded())?;
            let entry_hash =
                Digest32::new(event.entry_hash.clone()).map_err(|_| audit_degraded())?;
            let key = Token::new(event.key_id.clone()).map_err(|_| audit_degraded())?;
            let signature =
                Base64UrlBytes::parse(event.signature.clone()).map_err(|_| audit_degraded())?;
            if compute_audit_hash(sequence, event_type, &event.payload, &previous) != entry_hash {
                return Err(audit_degraded());
            }
            signer
                .verify(&key, &audit_signature_message(&entry_hash), &signature)
                .map_err(|_| audit_degraded())?;
        }
        Ok(())
    }
    let mut statement = connection
        .prepare(
            "SELECT payload_jcs,sequence,previous_hash,entry_hash,signing_key_id,signature FROM audit_chain WHERE event_type='reservation.created'
         AND json_extract(payload_jcs,'$.approval_id')=?1
         AND json_extract(payload_jcs,'$.operation_id')=?2",
        )
        .map_err(|_| audit_degraded())?;
    let events = statement
        .query_map(params![approval_id, operation_id], |row| {
            Ok(Event {
                payload: row.get(0)?,
                sequence: row.get(1)?,
                previous_hash: row.get(2)?,
                entry_hash: row.get(3)?,
                key_id: row.get(4)?,
                signature: row.get(5)?,
            })
        })
        .map_err(|_| audit_degraded())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| audit_degraded())?;
    let terms_jcs: String = connection
        .query_row(
            "SELECT terms_jcs FROM approval_metadata WHERE approval_id=?1",
            [approval_id],
            |row| row.get(0),
        )
        .map_err(|_| audit_degraded())?;
    let terms: SealedApprovalTerms =
        serde_json::from_str(&terms_jcs).map_err(|_| audit_degraded())?;
    let budget = terms.session_budget.as_ref().ok_or_else(audit_degraded)?;
    let payload = match events.as_slice() {
        [event] => {
            verify_event(event, "reservation.created", audit_signer)?;
            serde_json::from_str::<serde_json::Value>(&event.payload)
                .map_err(|_| audit_degraded())?
        }
        // Non-generic legacy raw-unit records predate correlated evidence.
        // A v3 token record must always have one authenticated bound event.
        [] if budget.token_policy.is_none() => return Ok(()),
        _ => return Err(audit_degraded()),
    };
    if budget.token_policy.is_none()
        && payload.get("correlation_schema").and_then(|v| v.as_str()) != Some("v1")
    {
        return Ok(());
    }
    // A released row cannot free capacity unless the authenticated terminal
    // event says it was released. Validate it before callers filter usage rows.
    let state: String = connection
        .query_row(
            "SELECT state FROM reservations WHERE approval_id=?1 AND operation_id=?2",
            params![approval_id, operation_id],
            |r| r.get(0),
        )
        .map_err(|_| audit_degraded())?;
    let mut finalized = connection.prepare(
        "SELECT payload_jcs,sequence,previous_hash,entry_hash,signing_key_id,signature FROM audit_chain WHERE event_type='reservation.finalized'
         AND json_extract(payload_jcs,'$.approval_id')=?1
         AND json_extract(payload_jcs,'$.operation_id')=?2",
    ).map_err(|_| audit_degraded())?;
    let finals = finalized
        .query_map(params![approval_id, operation_id], |row| {
            Ok(Event {
                payload: row.get(0)?,
                sequence: row.get(1)?,
                previous_hash: row.get(2)?,
                entry_hash: row.get(3)?,
                key_id: row.get(4)?,
                signature: row.get(5)?,
            })
        })
        .map_err(|_| audit_degraded())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| audit_degraded())?;
    match finals.as_slice() {
        [] if state == "RESERVED" => {}
        [event] if event.sequence > events[0].sequence => {
            verify_event(event, "reservation.finalized", audit_signer)?;
            let final_payload: serde_json::Value =
                serde_json::from_str(&event.payload).map_err(|_| audit_degraded())?;
            if !matches!(state.as_str(), "COMMITTED" | "QUARANTINED" | "RELEASED")
                || final_payload.get("state").and_then(|v| v.as_str()) != Some(state.as_str())
            {
                return Err(audit_degraded());
            }
        }
        _ => return Err(audit_degraded()),
    }
    let record: bloom_broker_api::SessionRecordedUse =
        serde_json::from_str(record_jcs).map_err(|_| audit_degraded())?;
    let (budget_id, reserved_at, signatures): (String, String, String) = connection
        .query_row(
            "SELECT session_uses.budget_id,reservations.reserved_at_ms,reservations.signature_count
         FROM session_uses JOIN reservations USING(approval_id,operation_id)
         WHERE approval_id=?1 AND operation_id=?2",
            params![approval_id, operation_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(|_| audit_degraded())?;
    if payload.get("correlation_schema").and_then(|v| v.as_str()) != Some("v1")
        || payload.get("budget_id").and_then(|v| v.as_str()) != Some(budget_id.as_str())
        || budget.budget_id().map_err(|_| audit_degraded())?.as_str() != budget_id
        || reserved_at != record.accepted_at_ms.to_string()
        || signatures != record.signature_count.to_string()
        || payload.get("reserved_at_ms") != Some(&serde_json::json!(record.accepted_at_ms))
        || payload.get("session_record_digest")
            != Some(&serde_json::json!(session_use_record_digest(&record)?))
    {
        return Err(audit_degraded());
    }
    let mut values = connection.prepare(
        "SELECT asset_id,amount FROM reservation_values WHERE approval_id=?1 AND operation_id=?2 ORDER BY asset_id",
    ).map_err(|_| audit_degraded())?;
    let rows = values
        .query_map(params![approval_id, operation_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|_| audit_degraded())?
        .collect::<Result<BTreeMap<_, _>, _>>()
        .map_err(|_| audit_degraded())?;
    let canonical = bloom_broker_api::SessionAccounting::canonical_values(&record.values)
        .map_err(|_| audit_degraded())?;
    let expected: BTreeMap<String, String> = canonical
        .iter()
        .map(|v| {
            (
                format!("{}:{}", v.asset.chain.as_str(), v.asset.asset),
                v.amount.as_str().to_owned(),
            )
        })
        .collect();
    if rows != expected {
        return Err(audit_degraded());
    }
    budget
        .check_action_values(&record.values)
        .map_err(|_| audit_degraded())?;
    Ok(())
}

fn audit_degraded() -> JournalError {
    protocol(
        ProtocolErrorCode::MalformedFrame,
        "Broker audit chain verification failed; security mutations are disabled",
    )
    .into()
}

fn audit_verification_failure(sequence: u64, invariant: &'static str) -> JournalError {
    tracing::error!(
        event = "journal.verification_failed",
        service = "broker",
        sequence,
        invariant,
        mutations_disabled = true,
        "Broker audit journal verification failed"
    );
    audit_degraded()
}

fn log_self_checkpoint_decision(decision: &CheckpointDecision, mutations_disabled: bool) {
    tracing::info!(
        event = "checkpoint.decision",
        edge = "broker_self",
        recipient_service = decision.recipient_service_id.as_ref().map(Token::as_str),
        peer_service = decision.attempted.service_id.as_str(),
        peer_key_id = decision.attempted.key_id.as_str(),
        attempted_sequence = decision.attempted.sequence,
        attempted_head = decision.attempted.head_digest.as_str(),
        retained_sequence = decision.retained.as_ref().map(|head| head.sequence),
        retained_head = decision
            .retained
            .as_ref()
            .map(|head| head.head_digest.as_str()),
        outcome = checkpoint_outcome(decision.outcome),
        mutations_disabled,
        "Broker self-checkpoint decision"
    );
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

fn audit_signature_message(entry_hash: &Digest32) -> Vec<u8> {
    [AUDIT_SIGNATURE_DOMAIN, entry_hash.as_str().as_bytes()].concat()
}

fn audit_rotation_message(
    old_key_id: &Token,
    new_key_id: &Token,
    prior_head: &Digest32,
) -> Vec<u8> {
    [
        AUDIT_ROTATION_DOMAIN,
        old_key_id.as_str().as_bytes(),
        new_key_id.as_str().as_bytes(),
        prior_head.as_str().as_bytes(),
    ]
    .concat()
}

fn broker_clock_condition(condition: DurableClockCondition) -> ClockCondition {
    match condition {
        DurableClockCondition::Healthy => ClockCondition::Healthy,
        DurableClockCondition::Untrusted => ClockCondition::Untrusted,
        DurableClockCondition::RollbackFrozen => ClockCondition::RollbackFrozen,
        DurableClockCondition::ForwardJumpRejected => ClockCondition::ForwardJumpRejected,
    }
}

/// A boot epoch usable for comparing monotonic domains, or `None` when the
/// domain is unknown. The all-zero sentinel means "not recorded" and must not
/// compare equal to itself, or two unknown boots would look like one.
fn comparable_boot_epoch(epoch: &BootEpoch) -> Option<[u8; 16]> {
    let bytes = epoch.to_bytes();
    (bytes != [0; 16]).then_some(bytes)
}

fn write_clock_state(
    transaction: &Transaction<'_>,
    effective_now_ms: u64,
    condition: ClockCondition,
    reading: &TimeReading,
) -> Result<(), JournalError> {
    transaction.execute(
        "INSERT INTO clock_state(
             singleton, last_effective_ms, condition, observed_utc_ms,
             monotonic_anchor_ns, boot_epoch
         )
         VALUES (1, ?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(singleton) DO UPDATE SET
             last_effective_ms = excluded.last_effective_ms,
             condition = excluded.condition,
             observed_utc_ms = excluded.observed_utc_ms,
             monotonic_anchor_ns = excluded.monotonic_anchor_ns,
             boot_epoch = excluded.boot_epoch",
        params![
            effective_now_ms.to_string(),
            match condition {
                ClockCondition::Healthy => "HEALTHY",
                ClockCondition::ForwardJumpRejected => "FORWARD_JUMP_REJECTED",
                ClockCondition::Untrusted => "UNTRUSTED",
                ClockCondition::RollbackFrozen => "ROLLBACK_FROZEN",
                ClockCondition::Repaired => "REPAIRED",
            },
            reading.utc_ms.map(|value| value.to_string()),
            reading.monotonic_anchor_ns.to_string(),
            reading.boot_epoch.as_str(),
        ],
    )?;
    Ok(())
}

fn compute_audit_hash(
    sequence: u64,
    event_type: &str,
    payload_jcs: &str,
    previous_hash: &Digest32,
) -> Digest32 {
    let mut hasher = Sha256::new();
    hasher.update(AUDIT_DOMAIN);
    hasher.update(sequence.to_be_bytes());
    hasher.update(previous_hash.as_str().as_bytes());
    hasher.update(event_type.as_bytes());
    hasher.update(payload_jcs.as_bytes());
    Digest32::from_bytes(hasher.finalize().into())
}

fn read_operation(
    connection: &Connection,
    operation_id: &OperationId,
) -> Result<Option<OperationSnapshot>, JournalError> {
    let row = connection
        .query_row(
            "SELECT operation_digest, retry_binding_digest, state, is_batch, result_jcs, kind
             FROM operations WHERE operation_id = ?1",
            [operation_id.as_str()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, bool>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, String>(5)?,
                ))
            },
        )
        .optional()?;
    row.map(
        |(digest, retry_binding_digest, state, is_batch, result, kind)| {
            Ok(OperationSnapshot {
                operation_id: operation_id.clone(),
                operation_digest: Digest32::new(digest)?,
                state: parse_operation_state(&state)?,
                is_batch,
                retry_binding_digest: Digest32::new(retry_binding_digest)?,
                result: result
                    .map(|value| serde_json::from_str(&value).map_err(storage))
                    .transpose()?,
                kind,
            })
        },
    )
    .transpose()
}

fn retained_validation_receipt(
    connection: &Connection,
    operation_id: &OperationId,
) -> Result<BrokerValidationReceipt, JournalError> {
    let canonical: String = connection
        .query_row(
            "SELECT validation_receipt_jcs FROM operations WHERE operation_id=?1",
            [operation_id.as_str()],
            |row| row.get(0),
        )
        .map_err(|_| audit_degraded())?;
    serde_json::from_str(&canonical).map_err(|_| audit_degraded())
}

fn reservation_state(
    transaction: &Transaction<'_>,
    request: &ReservationRequest,
) -> Result<Option<ReservationState>, JournalError> {
    let value: Option<String> = transaction
        .query_row(
            "SELECT state FROM reservations WHERE approval_id = ?1 AND operation_id = ?2",
            params![request.approval_id.as_str(), request.operation_id.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    value
        .map(|value| parse_reservation_state(&value))
        .transpose()
}

fn reservation_state_by_id(
    transaction: &Transaction<'_>,
    approval_id: &Digest32,
    operation_id: &OperationId,
) -> Result<Option<ReservationState>, JournalError> {
    let value: Option<String> = transaction
        .query_row(
            "SELECT state FROM reservations WHERE approval_id = ?1 AND operation_id = ?2",
            params![approval_id.as_str(), operation_id.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    value
        .map(|value| parse_reservation_state(&value))
        .transpose()
}

fn require_reserved(
    transaction: &Transaction<'_>,
    approval_id: &Digest32,
    operation_id: &OperationId,
) -> Result<(), JournalError> {
    if reservation_state_by_id(transaction, approval_id, operation_id)?
        != Some(ReservationState::Reserved)
    {
        return Err(protocol(
            ProtocolErrorCode::OperationIdConflict,
            "result publication requires an active accounting reservation",
        )
        .into());
    }
    Ok(())
}

fn parse_reservation_state(value: &str) -> Result<ReservationState, JournalError> {
    match value {
        "RESERVED" => Ok(ReservationState::Reserved),
        "COMMITTED" => Ok(ReservationState::Committed),
        "RELEASED" => Ok(ReservationState::Released),
        "QUARANTINED" => Ok(ReservationState::Quarantined),
        _ => Err(JournalError::Storage("invalid reservation state".into())),
    }
}

fn validate_value_limits(
    transaction: &Transaction<'_>,
    request: &ReservationRequest,
    limits: &BudgetLimits,
) -> Result<(), JournalError> {
    for (asset_id, requested) in &request.values {
        let limit = limits.value_limits.get(asset_id).ok_or_else(|| {
            protocol(
                ProtocolErrorCode::LimitExceededValue,
                format!("asset {asset_id} is not approved"),
            )
        })?;
        let mut statement = transaction.prepare(
            "SELECT value.amount
             FROM reservation_values value
             JOIN reservations reservation
               ON reservation.approval_id = value.approval_id
              AND reservation.operation_id = value.operation_id
             WHERE value.approval_id = ?1 AND value.asset_id = ?2
               AND reservation.state != 'RELEASED'",
        )?;
        let rows = statement.query_map(params![request.approval_id.as_str(), asset_id], |row| {
            row.get::<_, String>(0)
        })?;
        let mut total = BigUint::from(0_u8);
        for row in rows {
            total += BigUint::from_str(&row?).map_err(storage)?;
        }
        total += BigUint::from_str(requested.as_str()).map_err(storage)?;
        if total > BigUint::from_str(limit.as_str()).map_err(storage)? {
            return Err(protocol(
                ProtocolErrorCode::LimitExceededValue,
                format!("value limit exceeded for asset {asset_id}"),
            )
            .into());
        }
    }
    Ok(())
}

fn validate_reservation_clock(
    transaction: &Transaction<'_>,
    reserved_at_ms: u64,
    trusted_time_required: bool,
) -> Result<(), JournalError> {
    let clock: Option<(String, String)> = transaction
        .query_row(
            "SELECT last_effective_ms, condition FROM clock_state WHERE singleton = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if trusted_time_required && clock.is_none() {
        return Err(protocol(
            ProtocolErrorCode::ClockUntrusted,
            "rate-limited reservation requires initialized trusted time",
        )
        .into());
    }
    if let Some((effective, condition)) = clock {
        if trusted_time_required
            && !matches!(
                condition.as_str(),
                "HEALTHY" | "FORWARD_JUMP_REJECTED" | "REPAIRED"
            )
        {
            return Err(protocol(
                ProtocolErrorCode::ClockUntrusted,
                format!("rate-limited reservation denied while clock is {condition}"),
            )
            .into());
        }
        if effective != reserved_at_ms.to_string() {
            return Err(protocol(
                ProtocolErrorCode::ClockUntrusted,
                "reservation timestamp is not the journal's durable effective time",
            )
            .into());
        }
    }
    Ok(())
}

fn reservation_matches(
    transaction: &Transaction<'_>,
    request: &ReservationRequest,
) -> Result<bool, JournalError> {
    let header: (String, String) = transaction.query_row(
        "SELECT operation_digest, signature_count
         FROM reservations
         WHERE approval_id = ?1 AND operation_id = ?2",
        params![request.approval_id.as_str(), request.operation_id.as_str()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if header.0 != request.operation_digest.as_str()
        || header.1 != request.signature_count.to_string()
    {
        return Ok(false);
    }
    let record: Option<String> = transaction
        .query_row(
            "SELECT record_jcs FROM session_uses WHERE approval_id=?1 AND operation_id=?2",
            params![request.approval_id.as_str(), request.operation_id.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    let zero = record
        .map(|record| {
            serde_json::from_str::<bloom_broker_api::SessionRecordedUse>(&record)
                .map(|record| record.zero_spend_class)
                .map_err(storage)
        })
        .transpose()?
        .flatten();
    if zero != request.zero_spend_class {
        return Ok(false);
    }
    let mut statement = transaction.prepare(
        "SELECT asset_id, amount FROM reservation_values
         WHERE approval_id = ?1 AND operation_id = ?2 ORDER BY asset_id",
    )?;
    let rows = statement.query_map(
        params![request.approval_id.as_str(), request.operation_id.as_str()],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
    )?;
    let stored = rows.collect::<Result<BTreeMap<_, _>, _>>()?;
    Ok(stored
        == request
            .values
            .iter()
            .map(|(asset, amount)| (asset.clone(), amount.as_str().to_owned()))
            .collect())
}

fn validate_rate_limits(
    transaction: &Transaction<'_>,
    request: &ReservationRequest,
    limits: &BudgetLimits,
) -> Result<(), JournalError> {
    if limits.rate_limits.is_empty() {
        return Ok(());
    }
    let mut statement = transaction.prepare(
        "WITH RECURSIVE lineage(approval_id) AS (
            VALUES (?1)
            UNION ALL
            SELECT metadata.renewal_of
            FROM approval_metadata metadata
            JOIN lineage ON metadata.approval_id = lineage.approval_id
            WHERE metadata.renewal_of IS NOT NULL
         )
         SELECT signature_count, reserved_at_ms FROM reservations
         WHERE approval_id IN (SELECT approval_id FROM lineage)
           AND state != 'RELEASED'",
    )?;
    let rows = statement.query_map([request.approval_id.as_str()], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let existing = rows
        .map(|row| {
            let (signatures, reserved_at) = row?;
            Ok((
                signatures.parse::<u64>().map_err(storage)?,
                reserved_at.parse::<u64>().map_err(storage)?,
            ))
        })
        .collect::<Result<Vec<_>, JournalError>>()?;
    for limit in &limits.rate_limits {
        if limit.duration_ms == 0 || limit.max_operations == 0 || limit.max_signatures == 0 {
            return Err(protocol(
                ProtocolErrorCode::BackendInvalidRequest,
                "sliding-window limits must be positive",
            )
            .into());
        }
        let window_start = request.reserved_at_ms.saturating_sub(limit.duration_ms);
        let mut operations = 0_u64;
        let mut signatures = 0_u64;
        for (entry_signatures, reserved_at) in &existing {
            if *reserved_at > window_start && *reserved_at <= request.reserved_at_ms {
                operations = operations.checked_add(1).ok_or_else(|| {
                    protocol(
                        ProtocolErrorCode::LimitExceededRate,
                        "rolling operation counter overflow",
                    )
                })?;
                signatures = signatures.checked_add(*entry_signatures).ok_or_else(|| {
                    protocol(
                        ProtocolErrorCode::LimitExceededRate,
                        "rolling signature counter overflow",
                    )
                })?;
            }
        }
        if operations
            .checked_add(1)
            .is_none_or(|value| value > limit.max_operations)
            || signatures
                .checked_add(request.signature_count)
                .is_none_or(|value| value > limit.max_signatures)
        {
            return Err(protocol(
                ProtocolErrorCode::LimitExceededRate,
                "exact continuous sliding-window limit exceeded",
            )
            .into());
        }
    }
    Ok(())
}

fn validate_rolling_value_limits(
    transaction: &Transaction<'_>,
    request: &ReservationRequest,
    limits: &BudgetLimits,
) -> Result<(), JournalError> {
    for limit in &limits.rolling_value_limits {
        if limit.duration_ms == 0 {
            return Err(protocol(
                ProtocolErrorCode::BackendInvalidRequest,
                "rolling value-window duration must be positive",
            )
            .into());
        }
        let Some(requested) = request.values.get(&limit.asset_id) else {
            continue;
        };
        let window_start = request.reserved_at_ms.saturating_sub(limit.duration_ms);
        let mut statement = transaction.prepare(
            "WITH RECURSIVE lineage(approval_id) AS (
                VALUES (?1)
                UNION ALL
                SELECT metadata.renewal_of
                FROM approval_metadata metadata
                JOIN lineage ON metadata.approval_id = lineage.approval_id
                WHERE metadata.renewal_of IS NOT NULL
             )
             SELECT value.amount, reservation.reserved_at_ms
             FROM reservation_values value
             JOIN reservations reservation
               ON reservation.approval_id = value.approval_id
              AND reservation.operation_id = value.operation_id
             WHERE value.approval_id IN (SELECT approval_id FROM lineage)
               AND value.asset_id = ?2
               AND reservation.state != 'RELEASED'",
        )?;
        let rows = statement.query_map(
            params![request.approval_id.as_str(), limit.asset_id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )?;
        let mut total = BigUint::from_str(requested.as_str()).map_err(storage)?;
        for row in rows {
            let (amount, reserved_at) = row?;
            let reserved_at = reserved_at.parse::<u64>().map_err(storage)?;
            if reserved_at > window_start && reserved_at <= request.reserved_at_ms {
                total += BigUint::from_str(&amount).map_err(storage)?;
            }
        }
        if total > BigUint::from_str(limit.maximum.as_str()).map_err(storage)? {
            return Err(protocol(
                ProtocolErrorCode::LimitExceededValue,
                format!("rolling value limit exceeded for asset {}", limit.asset_id),
            )
            .into());
        }
    }
    Ok(())
}

fn approval_state_text(state: ApprovalLifecycleState) -> Result<String, JournalError> {
    json_enum_text(state)
}

fn operation_state_text(state: OperationState) -> Result<String, JournalError> {
    json_enum_text(state)
}

fn json_enum_text(value: impl Serialize) -> Result<String, JournalError> {
    serde_json::to_value(value)
        .map_err(storage)?
        .as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| JournalError::Storage("enum did not serialize as a string".into()))
}

fn parse_approval_state(value: &str) -> Result<ApprovalLifecycleState, JournalError> {
    serde_json::from_value(serde_json::Value::String(value.into())).map_err(storage)
}

fn parse_operation_state(value: &str) -> Result<OperationState, JournalError> {
    serde_json::from_value(serde_json::Value::String(value.into())).map_err(storage)
}

fn valid_approval_transition(
    current: ApprovalLifecycleState,
    next: ApprovalLifecycleState,
) -> bool {
    use ApprovalLifecycleState as State;
    matches!(
        (current, next),
        (
            State::Prepared,
            State::AwaitingCeremony | State::Cancelled | State::Failed | State::Expired
        ) | (
            State::AwaitingCeremony,
            State::Active | State::Orphaned | State::Cancelled | State::Failed | State::Expired
        ) | (
            State::Orphaned,
            State::Active | State::Revoked | State::Failed
        ) | (
            State::Active,
            State::Exhausted | State::Expired | State::Revoked
        )
    )
}

fn valid_operation_transition(current: OperationState, next: OperationState) -> bool {
    use OperationState as State;
    matches!(
        (current, next),
        (
            State::Received,
            State::Validated | State::Denied | State::Cancelled | State::Failed
        ) | (
            State::Validated,
            State::Reserved | State::Denied | State::Cancelled | State::Failed
        ) | (
            State::Reserved,
            State::Dispatched | State::Denied | State::Cancelled | State::Failed
        ) | (
            State::Dispatched,
            State::DownstreamAccepted | State::Failed | State::Quarantined
        ) | (
            State::DownstreamAccepted,
            State::Committed | State::Failed | State::Quarantined
        ) | (
            State::Committed,
            State::Succeeded | State::Failed | State::Quarantined
        )
    )
}

fn reserve_session_budget(
    transaction: &Transaction<'_>,
    request: &ReservationRequest,
    audit_signer: &dyn AuditSigner,
) -> Result<(), JournalError> {
    use bloom_broker_api::{SessionAssetAmount, SessionRecordedUse};
    let terms: Option<String> = transaction
        .query_row(
            "SELECT terms_jcs FROM approval_metadata WHERE approval_id=?1",
            [request.approval_id.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    let Some(terms) = terms else {
        return Ok(());
    };
    let terms: SealedApprovalTerms = serde_json::from_str(&terms).map_err(storage)?;
    let Some(budget) = &terms.session_budget else {
        return Ok(());
    };
    let id = budget.budget_id().map_err(JournalError::Protocol)?;
    if budget.token_policy.is_some() {
        check_session_pool(transaction, &id, budget, request.reserved_at_ms)?;
    }
    let mut zero_uses = Vec::new();
    let previous = {
        let mut statement=transaction.prepare("SELECT session_uses.approval_id,session_uses.operation_id,session_uses.record_jcs,reservations.state FROM session_uses JOIN reservations USING(approval_id,operation_id) WHERE session_uses.budget_id=?1")?;
        let rows = statement.query_map([id.as_str()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        let mut records = Vec::new();
        for row in rows {
            let (approval, operation, record, state) = row?;
            if budget.token_policy.is_some() {
                verify_session_use_evidence(
                    transaction,
                    &approval,
                    &operation,
                    &record,
                    Some(audit_signer),
                )?;
            }
            if state == "RELEASED" {
                continue;
            }
            let record: SessionRecordedUse = serde_json::from_str(&record).map_err(storage)?;
            if approval == request.approval_id.as_str() && record.zero_spend_class.is_some() {
                zero_uses.push(record.accepted_at_ms);
            }
            records.push(record);
        }
        records
    };
    let values = request
        .values
        .iter()
        .map(|(name, amount)| {
            let asset = budget
                .per_action_value_limits
                .iter()
                .map(|v| &v.asset)
                .chain(
                    budget
                        .token_policy
                        .iter()
                        .flat_map(|p| p.assets.iter().map(|a| &a.asset)),
                )
                .find(|a| format!("{}:{}", a.chain.as_str(), a.asset) == *name)
                .ok_or_else(|| {
                    JournalError::Protocol(protocol(
                        ProtocolErrorCode::LimitExceededValue,
                        "asset is outside the shared session budget",
                    ))
                })?;
            Ok(SessionAssetAmount {
                asset: asset.clone(),
                amount: amount.clone(),
            })
        })
        .collect::<Result<Vec<_>, JournalError>>()?;
    if let Some(class) = &request.zero_spend_class {
        let policy = budget.petal_policy.as_ref().ok_or_else(|| {
            protocol(
                ProtocolErrorCode::ClaimInvalid,
                "zero spend requires a persona grant",
            )
        })?;
        let cap = policy
            .zero_spend_rate_limit
            .as_ref()
            .filter(|_| policy.zero_spend_classes.contains(class) && request.values.is_empty())
            .ok_or_else(|| {
                protocol(
                    ProtocolErrorCode::ClaimInvalid,
                    "zero spend is outside its grant",
                )
            })?;
        let start = request.reserved_at_ms.saturating_sub(cap.duration_ms.get());
        let count = zero_uses
            .iter()
            .filter(|time| **time > start && **time <= request.reserved_at_ms)
            .try_fold(0u64, |n, _| n.checked_add(1))
            .ok_or_else(|| {
                protocol(
                    ProtocolErrorCode::LimitExceededRate,
                    "zero-spend counter overflow",
                )
            })?;
        if count >= cap.maximum.get() {
            return Err(protocol(
                ProtocolErrorCode::LimitExceededRate,
                "zero-spend grant rate cap exceeded; exact review is required",
            )
            .into());
        }
    }
    let current = SessionRecordedUse {
        zero_spend_class: request.zero_spend_class.clone(),
        accepted_at_ms: request.reserved_at_ms,
        signature_count: request.signature_count,
        values,
    };
    budget
        .check_reservation(&previous, &current)
        .map_err(JournalError::Protocol)?;
    transaction.execute("INSERT INTO session_uses(approval_id,operation_id,budget_id,record_jcs) VALUES(?1,?2,?3,?4)",params![request.approval_id.as_str(),request.operation_id.as_str(),id.as_str(),serde_jcs::to_string(&current).map_err(storage)?])?;
    Ok(())
}

fn check_session_pool(
    transaction: &Transaction<'_>,
    id: &Digest32,
    budget: &bloom_broker_api::SessionBudget,
    now: u64,
) -> Result<(), JournalError> {
    let stopped:bool=transaction.query_row("SELECT EXISTS(SELECT 1 FROM audit_chain WHERE event_type='session.stopped' AND json_extract(payload_jcs,'$.budget_id')=?1)",[id.as_str()],|r|r.get(0))?;
    if stopped {
        return Err(protocol(
            ProtocolErrorCode::PoolInactive,
            "session pool is durably stopped",
        )
        .into());
    }
    let ledger_count: i64 = transaction.query_row(
        "SELECT count(*) FROM session_uses WHERE budget_id=?1",
        [id.as_str()],
        |r| r.get(0),
    )?;
    let reservation_count:i64=transaction.query_row("SELECT count(*) FROM reservations JOIN session_members USING(approval_id) WHERE budget_id=?1",[id.as_str()],|r|r.get(0))?;
    let witnessed_count:i64=transaction.query_row("SELECT count(*) FROM audit_chain WHERE event_type='reservation.created' AND json_extract(payload_jcs,'$.budget_id')=?1",[id.as_str()],|r|r.get(0))?;
    if ledger_count != reservation_count || ledger_count != witnessed_count {
        return Err(audit_degraded());
    }
    let state: Option<String> = transaction
        .query_row(
            "SELECT state FROM session_pools WHERE budget_id=?1",
            [id.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    if state.as_deref() == Some("STOPPED") || state.is_none() || now >= budget.expires_at_ms.get() {
        return Err(protocol(
            ProtocolErrorCode::PoolInactive,
            "session pool stopped, expired or missing",
        )
        .into());
    }
    let policy = budget.token_policy.as_ref().expect("token scope");
    let mut q=transaction.prepare("SELECT session_members.scope_digest,approvals.state,approval_metadata.terms_jcs FROM session_members JOIN approvals USING(approval_id) JOIN approval_metadata USING(approval_id) WHERE budget_id=?1")?;
    let rows = q.query_map([id.as_str()], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    let mut live = Vec::new();
    for row in rows {
        let (scope, state, terms) = row?;
        if state != "ACTIVE" {
            return Err(protocol(
                ProtocolErrorCode::PoolInactive,
                "all session members must be active",
            )
            .into());
        }
        let terms: SealedApprovalTerms = serde_json::from_str(&terms).map_err(storage)?;
        terms.validate().map_err(JournalError::Protocol)?;
        if terms.session_budget.as_ref() != Some(budget)
            || terms.not_before_ms.get() > now
            || terms.expires_at_ms.get() <= now
            || bloom_broker_api::session_member_scope_digest(&terms)
                .map_err(JournalError::Protocol)?
                .as_str()
                != scope
        {
            return Err(protocol(
                ProtocolErrorCode::PoolInactive,
                "session member scope changed",
            )
            .into());
        }
        live.push(scope);
    }
    if live.len() != policy.member_scope_digests.len()
        || !policy
            .member_scope_digests
            .iter()
            .all(|d| live.iter().any(|v| v == d.as_str()))
    {
        return Err(protocol(
            ProtocolErrorCode::PoolInactive,
            "session member set incomplete",
        )
        .into());
    }
    transaction.execute(
        "UPDATE session_pools SET state='ACTIVE' WHERE budget_id=?1 AND state='PENDING'",
        [id.as_str()],
    )?;
    Ok(())
}

fn refresh_approval_session_pool(
    transaction: &Transaction<'_>,
    approval_id: &Digest32,
) -> Result<(), JournalError> {
    let terms: Option<String> = transaction
        .query_row(
            "SELECT terms_jcs FROM approval_metadata WHERE approval_id=?1",
            [approval_id.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    let Some(terms) = terms else {
        return Ok(());
    };
    let terms: SealedApprovalTerms = serde_json::from_str(&terms).map_err(storage)?;
    let Some(budget) = terms.session_budget.filter(|b| b.token_policy.is_some()) else {
        return Ok(());
    };
    let id = budget.budget_id().map_err(JournalError::Protocol)?;
    let start = budget
        .token_policy
        .as_ref()
        .unwrap()
        .member_templates
        .iter()
        .map(|m| m.not_before_ms.get())
        .max()
        .unwrap_or(budget.not_before_ms.get());
    match check_session_pool(transaction, &id, &budget, start) {
        Ok(()) => Ok(()),
        Err(JournalError::Protocol(e)) if e.code == ProtocolErrorCode::PoolInactive => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
#[path = "generic_session_journal_tests.rs"]
mod generic_session_tests;
