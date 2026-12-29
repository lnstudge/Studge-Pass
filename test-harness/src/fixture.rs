//! Shared test fixture for evil-relay integration tests.
//!
//! One `Fixture` has two certified devices, a vault key, and helpers to make
//! signed ops.  It is the same setup used by the engine unit tests, pulled up
//! to the harness crate so every test file can reuse it.

use studge_core::crypto::keys::VaultKey;
use studge_core::crypto::signing::{DeviceCertificate, SigningKeyPair, Timestamp};
use studge_core::oplog::dag::Dag;
use studge_core::oplog::devices::DeviceRegistry;
use studge_core::oplog::op::{Op, OpHash, OpKind, StoredOp};
use studge_core::sync::engine::{SyncEngine, SyncResult, VaultSyncState};
use studge_core::sync::transport::{SyncError, Transport};

pub const ACCOUNT: [u8; 16] = [0xAA; 16];
pub const VAULT: [u8; 16] = [0xBB; 16];
pub const ITEM: [u8; 16] = [0xCC; 16];
pub const DEV1: [u8; 16] = [0xD1; 16];
pub const DEV2: [u8; 16] = [0xD2; 16];

pub fn at(s: &str) -> Result<Timestamp, String> {
    Timestamp::parse(s).map_err(|e| format!("bad test timestamp {s:?}: {e}"))
}

/// Fixed "now" timestamp for all test syncs.
pub fn now() -> Result<Timestamp, String> {
    at("2026-11-15T10:00:00Z")
}

/// Convenience wrapper: sync with the fixed test timestamp.
pub fn sync(
    engine: &SyncEngine,
    vault_id: [u8; 16],
    state: &mut VaultSyncState,
    transport: &mut dyn Transport,
    key: &SigningKeyPair,
    dev: [u8; 16],
) -> Result<SyncResult, SyncError> {
    // The fixed test timestamp is a constant, so this never fails; map into
    // SyncError to keep the test call sites' error comparisons unchanged.
    let now = now().map_err(|_| SyncError::MalformedPayload)?;
    engine.sync(vault_id, state, transport, key, dev, now)
}

/// Two-device test fixture.
pub struct Fixture {
    pub identity: SigningKeyPair,
    pub dev1_key: SigningKeyPair,
    pub dev2_key: SigningKeyPair,
    pub registry: DeviceRegistry,
    pub vk: VaultKey,
}

impl Fixture {
    pub fn new() -> Result<Self, String> {
        let identity = SigningKeyPair::from_seed([1u8; 32]);
        let dev1_key = SigningKeyPair::from_seed([2u8; 32]);
        let dev2_key = SigningKeyPair::from_seed([3u8; 32]);
        let mut registry = DeviceRegistry::new(ACCOUNT, identity.public_bytes());
        let cert1 = DeviceCertificate::create(
            &identity,
            ACCOUNT,
            DEV1,
            dev1_key.public_bytes(),
            at("2026-11-05T09:00:00Z")?,
        )
        .map_err(|e| format!("cert1: {e}"))?;
        registry
            .certify(&cert1, &at("2026-11-05T09:30:00Z")?)
            .map_err(|e| format!("certify cert1: {e}"))?;
        let cert2 = DeviceCertificate::create(
            &identity,
            ACCOUNT,
            DEV2,
            dev2_key.public_bytes(),
            at("2026-11-05T09:00:00Z")?,
        )
        .map_err(|e| format!("cert2: {e}"))?;
        registry
            .certify(&cert2, &at("2026-11-05T09:30:00Z")?)
            .map_err(|e| format!("certify cert2: {e}"))?;
        Ok(Self {
            identity,
            dev1_key,
            dev2_key,
            registry,
            vk: VaultKey::from_bytes([3u8; 32]),
        })
    }

    /// Creates a signed op.
    #[allow(clippy::too_many_arguments)]
    pub fn make_op(
        &self,
        op_idx: u8,
        device_id: [u8; 16],
        key: &SigningKeyPair,
        parents: Vec<OpHash>,
        lamport: u64,
        kind: OpKind,
        body: &[u8],
    ) -> Result<StoredOp, String> {
        let payload = Op::seal_payload(&self.vk, &VAULT, &ITEM, kind, body)
            .map_err(|e| format!("seal_payload: {e}"))?;
        let op = Op::new(
            VAULT,
            [op_idx; 16],
            parents,
            lamport,
            device_id,
            at("2026-11-05T10:00:00Z")?,
            kind,
            Some(ITEM),
            payload,
            studge_core::crypto::keys::vault_key_id(&self.vk, &VAULT),
        )
        .map_err(|e| format!("op new: {e}"))?;
        op.sign(key).map_err(|e| format!("sign: {e}"))
    }

    /// Genesis op for device 1.
    pub fn genesis(&self) -> Result<StoredOp, String> {
        self.make_op(1, DEV1, &self.dev1_key, vec![], 1, OpKind::Create, b"v1")
    }

    /// Returns the engine backed by this fixture's device registry.
    pub fn engine(&self) -> SyncEngine {
        SyncEngine::new(self.registry.clone())
    }

    /// Returns a fresh empty sync state for VAULT.
    pub fn state1() -> VaultSyncState {
        VaultSyncState::new(VAULT)
    }

    pub fn state2() -> VaultSyncState {
        VaultSyncState::new(VAULT)
    }
}

// No `Default`: `Fixture::new` returns `Result` so this test-only module never
// panics on the production path (repo policy: no unwrap/expect outside tests).

/// Builds a two-op linear history on `transport`, leaves device1's state
/// pinned at the second op.  Returns `(hash1, hash2, state1)`.
pub fn two_op_history(
    fix: &Fixture,
    transport: &mut dyn Transport,
) -> Result<(OpHash, OpHash, VaultSyncState), String> {
    let engine = fix.engine();
    let mut state1 = Fixture::state1();
    let op1 = fix.genesis()?;
    let hash1 = op1.hash().map_err(|e| format!("hash op1: {e}"))?;
    state1.enqueue(op1);
    sync(&engine, VAULT, &mut state1, transport, &fix.dev1_key, DEV1)
        .map_err(|e| format!("sync: {e}"))?;

    let op2 = fix.make_op(
        2,
        DEV1,
        &fix.dev1_key,
        vec![hash1],
        2,
        OpKind::Update,
        b"v2",
    )?;
    let hash2 = op2.hash().map_err(|e| format!("hash op2: {e}"))?;
    state1.enqueue(op2);
    sync(&engine, VAULT, &mut state1, transport, &fix.dev1_key, DEV1)
        .map_err(|e| format!("sync: {e}"))?;

    Ok((hash1, hash2, state1))
}

/// Builds a pre-loaded `Dag` with two ops (for use in `VaultSyncState::with_pin`).
pub fn loaded_dag(fix: &Fixture, op1: &StoredOp, op2: &StoredOp) -> Result<Dag, String> {
    let mut dag = Dag::new(VAULT);
    dag.add(op1.clone(), &fix.registry)
        .map_err(|e| format!("dag add op1: {e}"))?;
    dag.add(op2.clone(), &fix.registry)
        .map_err(|e| format!("dag add op2: {e}"))?;
    Ok(dag)
}
