/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
//! ChronosMesh sidecar: seals executions into Ed25519-signed, hash-chained
//! receipts over a Unix Domain Socket (no TCP exposure by default).
//!
//! Environment:
//!   CHRONOS_UDS_PATH              socket path (default /tmp/chronos_sidecar.sock)
//!   CHRONOS_SIGNER_KEY_ID         key id stamped on receipts (default sidecar-ed25519-v1)
//!   CHRONOS_SIGNING_KEY_SEED_HEX  64-hex-char Ed25519 seed (use a secret manager)
//!   CHRONOS_SIGNING_KEY_SEED_FILE file containing that hex seed (preferred)
//!   CHRONOS_PUBLIC_KEY_PATH       write the hex public key here for the verifier
//!   CHRONOS_STATE_PATH            persist chain heads + idempotency cache (JSON, fsync)
//!   CHRONOS_TCP_ADDR              optional plaintext TCP gRPC (dev only; no TLS)
//!   RUST_LOG                      tracing filter (default info)
//!
//! Without a configured seed the key is ephemeral: receipts sealed before a
//! restart cannot be verified afterward. That mode logs a loud warning and
//! exists only for local evaluation. Production keys belong in a KMS/HSM or
//! enclave-sealed seed — see docs/SECURITY.md.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use parking_lot::Mutex;
use prost_types::Timestamp;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{transport::Server, Request, Response, Status, Streaming};
use uuid::Uuid;

pub mod chronos_mesh {
    tonic::include_proto!("chronos.mesh.v1");
}

use chronos_mesh::attestation_service_server::{AttestationService, AttestationServiceServer};
use chronos_mesh::{ExecutionReceipt, ExecutionRequest, StreamAck, VerifyRequest, VerifyResponse};

const RECEIPT_DOMAIN: &[u8] = b"chronosmesh.receipt.v1\0";
const SIGNATURE_DOMAIN: &[u8] = b"chronosmesh.signature.v1\0";
const METADATA_DOMAIN: &[u8] = b"chronosmesh.metadata.v1\0";
const MAX_ID_LEN: usize = 128;
const MAX_METADATA_ENTRIES: usize = 32;
const MAX_METADATA_VALUE_LEN: usize = 256;
const MAX_IDEMPOTENCY_ENTRIES: usize = 10_000;
const BACKPRESSURE_STREAM_LEN: u64 = 10_000;

// --- canonical hashing (byte-identical to Go verifier + Python SDK) ----------

fn write_lp(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u32).to_be_bytes());
    hasher.update(value.as_bytes());
}

pub fn metadata_hash(metadata: &HashMap<String, String>) -> [u8; 32] {
    let mut keys: Vec<&String> = metadata.keys().collect();
    keys.sort();
    let mut hasher = Sha256::new();
    hasher.update(METADATA_DOMAIN);
    for key in keys {
        write_lp(&mut hasher, key);
        write_lp(&mut hasher, &metadata[key]);
    }
    hasher.finalize().into()
}

#[allow(clippy::too_many_arguments)]
pub fn compute_receipt_hash(
    tenant_id: &str,
    workflow_id: &str,
    receipt_id: &str,
    signer_key_id: &str,
    sequence_num: u64,
    prev_hash: &[u8],
    input_hash: &[u8],
    output_hash: &[u8],
    meta_hash: &[u8],
    seconds: i64,
    nanos: i32,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(RECEIPT_DOMAIN);
    write_lp(&mut hasher, tenant_id);
    write_lp(&mut hasher, workflow_id);
    write_lp(&mut hasher, receipt_id);
    write_lp(&mut hasher, signer_key_id);
    hasher.update(sequence_num.to_be_bytes());
    hasher.update(prev_hash);
    hasher.update(input_hash);
    hasher.update(output_hash);
    hasher.update(meta_hash);
    hasher.update(seconds.to_be_bytes());
    hasher.update(nanos.to_be_bytes());
    hasher.finalize().into()
}

pub fn signature_message(current_hash: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIGNATURE_DOMAIN.len() + current_hash.len());
    msg.extend_from_slice(SIGNATURE_DOMAIN);
    msg.extend_from_slice(current_hash);
    msg
}

// --- small hex helpers (no extra dependency) ----------------------------------

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("odd-length hex string".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

// --- persistent state ----------------------------------------------------------

#[derive(Clone, Default, Serialize, Deserialize)]
struct WorkflowState {
    sequence_num: u64,
    last_hash: Vec<u8>,
}

/// Serde mirror of ExecutionReceipt for the idempotency cache on disk.
#[derive(Clone, Serialize, Deserialize)]
struct StoredReceipt {
    receipt_id: String,
    tenant_id: String,
    workflow_id: String,
    sequence_num: u64,
    prev_receipt_hash: Vec<u8>,
    current_hash: Vec<u8>,
    attested_seconds: i64,
    attested_nanos: i32,
    signer_key_id: String,
    ed25519_signature: Vec<u8>,
    input_payload_hash: Vec<u8>,
    output_payload_hash: Vec<u8>,
    metadata_hash: Vec<u8>,
    idempotency_key: String,
}

impl From<&ExecutionReceipt> for StoredReceipt {
    fn from(r: &ExecutionReceipt) -> Self {
        let ts = r.attested_at.clone().unwrap_or_default();
        Self {
            receipt_id: r.receipt_id.clone(),
            tenant_id: r.tenant_id.clone(),
            workflow_id: r.workflow_id.clone(),
            sequence_num: r.sequence_num,
            prev_receipt_hash: r.prev_receipt_hash.clone(),
            current_hash: r.current_hash.clone(),
            attested_seconds: ts.seconds,
            attested_nanos: ts.nanos,
            signer_key_id: r.signer_key_id.clone(),
            ed25519_signature: r.ed25519_signature.clone(),
            input_payload_hash: r.input_payload_hash.clone(),
            output_payload_hash: r.output_payload_hash.clone(),
            metadata_hash: r.metadata_hash.clone(),
            idempotency_key: r.idempotency_key.clone(),
        }
    }
}

impl From<&StoredReceipt> for ExecutionReceipt {
    fn from(r: &StoredReceipt) -> Self {
        Self {
            receipt_id: r.receipt_id.clone(),
            tenant_id: r.tenant_id.clone(),
            workflow_id: r.workflow_id.clone(),
            sequence_num: r.sequence_num,
            prev_receipt_hash: r.prev_receipt_hash.clone(),
            current_hash: r.current_hash.clone(),
            attested_at: Some(Timestamp {
                seconds: r.attested_seconds,
                nanos: r.attested_nanos,
            }),
            signer_key_id: r.signer_key_id.clone(),
            ed25519_signature: r.ed25519_signature.clone(),
            input_payload_hash: r.input_payload_hash.clone(),
            output_payload_hash: r.output_payload_hash.clone(),
            metadata_hash: r.metadata_hash.clone(),
            idempotency_key: r.idempotency_key.clone(),
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct PersistedState {
    workflows: HashMap<String, WorkflowState>,
    idempotency: HashMap<String, StoredReceipt>,
    idempotency_order: VecDeque<String>,
}

struct Inner {
    workflows: HashMap<String, WorkflowState>,
    idempotency: HashMap<String, StoredReceipt>,
    idempotency_order: VecDeque<String>,
}

pub struct ChronosSidecar {
    signer_key_id: String,
    signing_key: SigningKey,
    inner: Arc<Mutex<Inner>>,
    state_path: Option<PathBuf>,
}

impl ChronosSidecar {
    pub fn new(signer_key_id: String, signing_key: SigningKey, state_path: Option<PathBuf>) -> Self {
        let mut inner = Inner {
            workflows: HashMap::new(),
            idempotency: HashMap::new(),
            idempotency_order: VecDeque::new(),
        };
        if let Some(path) = &state_path {
            match std::fs::read(path) {
                Ok(body) => match serde_json::from_slice::<PersistedState>(&body) {
                    Ok(state) => {
                        tracing::info!(
                            workflows = state.workflows.len(),
                            idempotency_entries = state.idempotency.len(),
                            "restored sidecar state from {}",
                            path.display()
                        );
                        inner.workflows = state.workflows;
                        inner.idempotency = state.idempotency;
                        inner.idempotency_order = state.idempotency_order;
                    }
                    Err(e) => {
                        // Refusing to start beats silently forking every chain.
                        panic!("corrupt sidecar state {}: {e}", path.display());
                    }
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    tracing::info!("no prior sidecar state at {}; starting fresh", path.display());
                }
                Err(e) => panic!("cannot read sidecar state {}: {e}", path.display()),
            }
        }
        Self {
            signer_key_id,
            signing_key,
            inner: Arc::new(Mutex::new(inner)),
            state_path,
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Atomic persist: write temp file in the same directory, fsync, rename.
    fn persist_locked(&self, inner: &Inner) -> Result<(), Status> {
        let Some(path) = &self.state_path else {
            return Ok(());
        };
        let state = PersistedState {
            workflows: inner.workflows.clone(),
            idempotency: inner.idempotency.clone(),
            idempotency_order: inner.idempotency_order.clone(),
        };
        let body = serde_json::to_vec(&state)
            .map_err(|e| Status::internal(format!("serialize state: {e}")))?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, &body)
            .map_err(|e| Status::internal(format!("write state: {e}")))?;
        let file = std::fs::File::open(&tmp)
            .map_err(|e| Status::internal(format!("open state tmp: {e}")))?;
        file.sync_all()
            .map_err(|e| Status::internal(format!("fsync state: {e}")))?;
        drop(file);
        std::fs::rename(&tmp, path)
            .map_err(|e| Status::internal(format!("rename state: {e}")))?;
        Ok(())
    }

    fn verify_own_receipt(&self, r: &ExecutionReceipt) -> Result<(), String> {
        if r.signer_key_id != self.signer_key_id {
            return Err(format!("unknown signer_key_id {}", r.signer_key_id));
        }
        let ts = r.attested_at.as_ref().ok_or("missing attested_at")?;
        let recomputed = compute_receipt_hash(
            &r.tenant_id,
            &r.workflow_id,
            &r.receipt_id,
            &r.signer_key_id,
            r.sequence_num,
            &r.prev_receipt_hash,
            &r.input_payload_hash,
            &r.output_payload_hash,
            &r.metadata_hash,
            ts.seconds,
            ts.nanos,
        );
        if recomputed.as_slice() != r.current_hash.as_slice() {
            return Err("current_hash does not recompute".into());
        }
        let sig_bytes: [u8; 64] = r
            .ed25519_signature
            .as_slice()
            .try_into()
            .map_err(|_| "ed25519_signature must be 64 bytes".to_string())?;
        let signature = Signature::from_bytes(&sig_bytes);
        self.verifying_key()
            .verify(&signature_message(&r.current_hash), &signature)
            .map_err(|_| "bad ed25519 signature".to_string())
    }
}

fn validate_id(name: &str, value: &str) -> Result<(), Status> {
    if value.trim().is_empty() || value.len() > MAX_ID_LEN {
        return Err(Status::invalid_argument(format!(
            "{name} must be 1..={MAX_ID_LEN} chars"
        )));
    }
    Ok(())
}

fn validate_hash(name: &str, value: &[u8]) -> Result<(), Status> {
    if value.len() != 32 {
        return Err(Status::invalid_argument(format!(
            "{name} must be exactly 32 bytes, got {}",
            value.len()
        )));
    }
    Ok(())
}

#[tonic::async_trait]
impl AttestationService for ChronosSidecar {
    async fn seal_execution(
        &self,
        request: Request<ExecutionRequest>,
    ) -> Result<Response<ExecutionReceipt>, Status> {
        let req = request.into_inner();
        validate_id("tenant_id", &req.tenant_id)?;
        validate_id("workflow_id", &req.workflow_id)?;
        validate_hash("input_payload_hash", &req.input_payload_hash)?;
        validate_hash("output_payload_hash", &req.output_payload_hash)?;
        if !req.prev_receipt_hash.is_empty() {
            validate_hash("prev_receipt_hash", &req.prev_receipt_hash)?;
        }
        if req.metadata.len() > MAX_METADATA_ENTRIES {
            return Err(Status::invalid_argument(format!(
                "metadata exceeds {MAX_METADATA_ENTRIES} entries"
            )));
        }
        for (k, v) in &req.metadata {
            if k.len() > MAX_METADATA_VALUE_LEN || v.len() > MAX_METADATA_VALUE_LEN {
                return Err(Status::invalid_argument("metadata key/value too long"));
            }
        }
        if req.idempotency_key.len() > MAX_ID_LEN {
            return Err(Status::invalid_argument("idempotency_key too long"));
        }

        let workflow_key = format!("{}\0{}", req.tenant_id, req.workflow_id);
        let idem_key = if req.idempotency_key.is_empty() {
            None
        } else {
            Some(format!("{}\0{}", req.tenant_id, req.idempotency_key))
        };

        let mut inner = self.inner.lock();

        // Idempotent retry: return the original receipt, seal nothing new.
        if let Some(key) = &idem_key {
            if let Some(stored) = inner.idempotency.get(key) {
                return Ok(Response::new(ExecutionReceipt::from(stored)));
            }
        }

        let state = inner.workflows.entry(workflow_key.clone()).or_insert(WorkflowState {
            sequence_num: 0,
            last_hash: vec![0u8; 32],
        });
        // The sidecar chain head is authoritative. A client asserting a
        // different prev hash is stale or forking: reject, never rebase.
        if !req.prev_receipt_hash.is_empty() && req.prev_receipt_hash != state.last_hash {
            return Err(Status::failed_precondition(
                "prev_receipt_hash does not match chain head (stale head or fork attempt)",
            ));
        }
        let sequence_num = state.sequence_num + 1;
        let prev_hash = state.last_hash.clone();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| Status::internal(format!("system clock before epoch: {e}")))?;
        let seconds = now.as_secs() as i64;
        let nanos = now.subsec_nanos() as i32;
        let receipt_id = Uuid::now_v7().to_string();
        let meta_hash = metadata_hash(&req.metadata);
        let current_hash = compute_receipt_hash(
            &req.tenant_id,
            &req.workflow_id,
            &receipt_id,
            &self.signer_key_id,
            sequence_num,
            &prev_hash,
            &req.input_payload_hash,
            &req.output_payload_hash,
            &meta_hash,
            seconds,
            nanos,
        );
        let signature = self.signing_key.sign(&signature_message(&current_hash));

        let receipt = ExecutionReceipt {
            receipt_id,
            tenant_id: req.tenant_id.clone(),
            workflow_id: req.workflow_id.clone(),
            sequence_num,
            prev_receipt_hash: prev_hash,
            current_hash: current_hash.to_vec(),
            attested_at: Some(Timestamp { seconds, nanos }),
            signer_key_id: self.signer_key_id.clone(),
            ed25519_signature: signature.to_bytes().to_vec(),
            input_payload_hash: req.input_payload_hash.clone(),
            output_payload_hash: req.output_payload_hash.clone(),
            metadata_hash: meta_hash.to_vec(),
            idempotency_key: req.idempotency_key.clone(),
        };

        // Advance state, then persist before acknowledging: a crash after
        // the reply must never resurrect an older chain head.
        let state = inner.workflows.get_mut(&workflow_key).expect("workflow state exists");
        state.sequence_num = sequence_num;
        state.last_hash = current_hash.to_vec();
        if let Some(key) = idem_key {
            inner.idempotency.insert(key.clone(), StoredReceipt::from(&receipt));
            inner.idempotency_order.push_back(key);
            while inner.idempotency_order.len() > MAX_IDEMPOTENCY_ENTRIES {
                if let Some(old) = inner.idempotency_order.pop_front() {
                    inner.idempotency.remove(&old);
                }
            }
        }
        self.persist_locked(&inner)?;
        Ok(Response::new(receipt))
    }

    async fn stream_receipts(
        &self,
        request: Request<Streaming<ExecutionReceipt>>,
    ) -> Result<Response<StreamAck>, Status> {
        let mut stream = request.into_inner();
        let mut accepted: u64 = 0;
        let mut rejected: u64 = 0;
        while let Some(receipt) = stream.message().await? {
            match self.verify_own_receipt(&receipt) {
                Ok(()) => accepted += 1,
                Err(reason) => {
                    rejected += 1;
                    tracing::warn!(receipt_id = %receipt.receipt_id, %reason, "rejected streamed receipt");
                }
            }
        }
        Ok(Response::new(StreamAck {
            batch_id: Uuid::now_v7().to_string(),
            accepted_count: accepted,
            backpressure_signal: accepted + rejected > BACKPRESSURE_STREAM_LEN,
            rejected_count: rejected,
        }))
    }

    async fn verify_receipt(
        &self,
        request: Request<VerifyRequest>,
    ) -> Result<Response<VerifyResponse>, Status> {
        let req = request.into_inner();
        let Some(receipt) = req.receipt else {
            return Err(Status::invalid_argument("receipt is required"));
        };
        // Merkle inclusion proofs are served by the Go verifier's proof
        // store; the sidecar attests to hash + signature validity.
        let (is_valid, failure_reason) = match self.verify_own_receipt(&receipt) {
            Ok(()) => (true, String::new()),
            Err(reason) => (false, reason),
        };
        Ok(Response::new(VerifyResponse {
            is_valid,
            failure_reason,
            merkle_root: Vec::new(),
            merkle_path: Vec::new(),
            receipt_id: receipt.receipt_id.clone(),
            sequence_num: receipt.sequence_num,
        }))
    }
}

fn load_signing_key() -> SigningKey {
    let seed_hex = std::env::var("CHRONOS_SIGNING_KEY_SEED_HEX").ok().filter(|v| !v.trim().is_empty());
    let seed_file = std::env::var("CHRONOS_SIGNING_KEY_SEED_FILE").ok().filter(|v| !v.trim().is_empty());
    let raw = match (seed_hex, seed_file) {
        (Some(hex), _) => Some(hex),
        (None, Some(path)) => Some(
            std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("cannot read CHRONOS_SIGNING_KEY_SEED_FILE {path}: {e}")),
        ),
        (None, None) => None,
    };
    match raw {
        Some(hex) => {
            let seed = from_hex(&hex).unwrap_or_else(|e| panic!("signing key seed is not valid hex: {e}"));
            let seed: [u8; 32] = seed
                .try_into()
                .unwrap_or_else(|_| panic!("signing key seed must be exactly 32 bytes (64 hex chars)"));
            SigningKey::from_bytes(&seed)
        }
        None => {
            tracing::warn!(
                "EPHEMERAL SIGNING KEY: no CHRONOS_SIGNING_KEY_SEED_HEX/FILE configured; \
                 receipts sealed now will not verify after a restart. Local evaluation only."
            );
            SigningKey::generate(&mut OsRng)
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let signer_key_id = std::env::var("CHRONOS_SIGNER_KEY_ID")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "sidecar-ed25519-v1".to_string());
    let state_path = std::env::var("CHRONOS_STATE_PATH")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from);
    if state_path.is_none() {
        tracing::warn!("CHRONOS_STATE_PATH unset: chain heads are in-memory only; a restart forks every workflow");
    }

    let sidecar = ChronosSidecar::new(signer_key_id.clone(), load_signing_key(), state_path);
    let public_hex = to_hex(sidecar.verifying_key().as_bytes());
    tracing::info!(signer_key_id = %signer_key_id, public_key_hex = %public_hex, "chronosmesh sidecar identity");
    if let Ok(path) = std::env::var("CHRONOS_PUBLIC_KEY_PATH") {
        if !path.trim().is_empty() {
            std::fs::write(&path, format!("{public_hex}\n"))?;
            tracing::info!("wrote public key to {path}");
        }
    }

    let (mut health_reporter, health_service) = tonic_health::server::health_reporter();
    health_reporter
        .set_serving::<AttestationServiceServer<ChronosSidecar>>()
        .await;

    let service = AttestationServiceServer::new(sidecar);

    if let Ok(addr) = std::env::var("CHRONOS_TCP_ADDR") {
        if !addr.trim().is_empty() {
            tracing::warn!(%addr, "CHRONOS_TCP_ADDR set: serving plaintext gRPC over TCP (no TLS) — development only");
            let addr: std::net::SocketAddr = addr.parse()?;
            Server::builder()
                .add_service(health_service)
                .add_service(service)
                .serve_with_shutdown(addr, shutdown_signal())
                .await?;
            return Ok(());
        }
    }

    let uds_path = std::env::var("CHRONOS_UDS_PATH")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "/tmp/chronos_sidecar.sock".to_string());
    let path = PathBuf::from(&uds_path);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    // Remove a stale socket from a previous run. If a live sidecar owned it,
    // the bind below still succeeds only after unlink — operators must run
    // exactly one sidecar per socket path (documented in OPERATIONS.md).
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))?;
    }
    tracing::info!(uds_path = %uds_path, "chronosmesh sidecar listening on Unix socket");

    Server::builder()
        .add_service(health_service)
        .add_service(service)
        .serve_with_incoming_shutdown(UnixListenerStream::new(listener), shutdown_signal())
        .await?;
    let _ = std::fs::remove_file(&path);
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_hash_is_order_independent_and_unambiguous() {
        let mut a = HashMap::new();
        a.insert("b".to_string(), "2".to_string());
        a.insert("a".to_string(), "1".to_string());
        let mut b = HashMap::new();
        b.insert("a".to_string(), "1".to_string());
        b.insert("b".to_string(), "2".to_string());
        assert_eq!(metadata_hash(&a), metadata_hash(&b));

        let mut c = HashMap::new();
        c.insert("ab".to_string(), "c".to_string());
        let mut d = HashMap::new();
        d.insert("a".to_string(), "bc".to_string());
        assert_ne!(metadata_hash(&c), metadata_hash(&d));
    }

    #[test]
    fn receipt_hash_binds_identity_fields() {
        let zero = [0u8; 32];
        let base = compute_receipt_hash(
            "tenant-a", "wf", "r1", "k1", 1, &zero, &zero, &zero, &zero, 100, 5,
        );
        let other_tenant = compute_receipt_hash(
            "tenant-b", "wf", "r1", "k1", 1, &zero, &zero, &zero, &zero, 100, 5,
        );
        let other_seq = compute_receipt_hash(
            "tenant-a", "wf", "r1", "k1", 2, &zero, &zero, &zero, &zero, 100, 5,
        );
        assert_ne!(base, other_tenant);
        assert_ne!(base, other_seq);
    }
}
/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
