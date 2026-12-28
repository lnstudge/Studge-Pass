//! 1.9b (founder): migrate a REAL v1 database file written by the real
//! code at main 56462664 (commit 5646266, fake demo data only — demo keys
//! from fixed seeds, no secrets), then prove the migrated vault syncs and
//! a second device gets every item.
//!
//! The fixture `tests/fixtures/v1-real-database.sqlite` was produced by
//! the real v1 `SqliteStore` (schema version 1) with six chained ops
//! (three items, each created then updated) and one head, all signed by
//! the demo device key `SigningKeyPair::from_seed([2u8; 32])` and sealed
//! under the demo vault key `VaultKey::from_bytes([3u8; 32])`.

use std::collections::BTreeSet;

use studge_core::crypto::keys::VaultKey;
use studge_core::crypto::signing::{DeviceCertificate, SigningKeyPair, Timestamp};
use studge_core::oplog::{materialise, Dag, DeviceRegistry, OpHash};
use studge_core::storage::{LocalStore, SqliteStore, SCHEMA_VERSION};
use studge_core::sync::engine::VaultSyncState;
use studge_core::sync::{MemoryTransport, SyncEngine, SyncStateRecord};

const VAULT: [u8; 16] = [0x22; 16];
const ACCOUNT: [u8; 16] = [0xA1; 16];
const DEVICE_A: [u8; 16] = [0xD1; 16];
const DEVICE_B: [u8; 16] = [0xD2; 16];

fn at(text: &str) -> Timestamp {
    Timestamp::parse(text).expect("timestamp")
}

fn demo_registry() -> (DeviceRegistry, SigningKeyPair, SigningKeyPair) {
    let identity = SigningKeyPair::from_seed([1u8; 32]);
    let device_a = SigningKeyPair::from_seed([2u8; 32]);
    let device_b = SigningKeyPair::from_seed([4u8; 32]);
    let mut registry = DeviceRegistry::new(ACCOUNT, identity.public_bytes());
    for (id, key) in [(DEVICE_A, &device_a), (DEVICE_B, &device_b)] {
        let cert = DeviceCertificate::create(
            &identity,
            ACCOUNT,
            id,
            key.public_bytes(),
            at("2026-11-05T09:00:00Z"),
        )
        .expect("cert");
        registry
            .certify(&cert, &at("2026-11-05T09:30:00Z"))
            .expect("certify");
    }
    (registry, device_a, device_b)
}

fn expected_titles(state: &studge_core::oplog::VaultState) -> Vec<String> {
    let mut titles: Vec<String> = state
        .items()
        .map(|item| item.field("title").unwrap_or("<none>").to_string())
        .collect();
    titles.sort();
    titles
}

#[test]
fn real_v1_database_migrates_and_syncs_to_a_second_device() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/v1-real-database.sqlite"
    );
    let mut tmp = std::env::temp_dir();
    tmp.push(format!(
        "studge-migrate-fixture-{}.sqlite",
        std::process::id()
    ));
    std::fs::copy(fixture, &tmp).expect("copy fixture");

    // 1. The real v1 file opens with this build and is stamped v3; all
    //    v1 data (ops, head) is kept; no sync record existed in v1.
    let (registry, device_a, device_b) = demo_registry();
    let vk = VaultKey::from_bytes([3u8; 32]);
    let mut dag = Dag::new(VAULT);
    let mut accepted: BTreeSet<OpHash> = BTreeSet::new();
    {
        let store = SqliteStore::open(&tmp).expect("migrated open");
        assert_eq!(store.schema_version().expect("schema"), SCHEMA_VERSION);
        assert_eq!(SCHEMA_VERSION, 3, "this build writes schema v3 (K2)");
        assert_eq!(
            store.count_ops(&VAULT).expect("count"),
            6,
            "all v1 ops kept"
        );
        assert!(
            store.get_head(&VAULT).expect("head").is_some(),
            "v1 head kept"
        );
        assert!(
            store.get_sync_state(&VAULT).expect("sync").is_none(),
            "v1 had no sync record"
        );
        // 2. Every op verifies against the demo registry and materialises
        //    to the three fixture items.
        for op in store.list_ops(&VAULT).expect("list ops") {
            let hash = op.hash().expect("hash");
            dag.add(op, &registry).expect("op verifies after migration");
            accepted.insert(hash);
        }
    }
    let state = materialise(&dag, &vk).expect("materialise migrated vault");
    assert_eq!(
        expected_titles(&state),
        vec![
            "Fixture Item 0".to_string(),
            "Fixture Item 1".to_string(),
            "Fixture Item 2".to_string()
        ],
        "all three items readable after migration"
    );
    assert_eq!(state.conflicts().len(), 0, "linear fixture history");

    // 3. The migrated vault syncs: device A pushes every op and a head,
    //    device B pulls them and materialises the same three items.
    let engine = SyncEngine::new(registry);
    let mut transport = MemoryTransport::new();
    let record = SyncStateRecord {
        pending: vec![],
        clock_held: vec![],
        last_pull_cursor: None,
        is_tofu: true,
        pinned_head: None,
        head_unpublished: false,
    };
    let mut state_a = VaultSyncState::from_record(record, dag, accepted);
    // 1.3: the queue must hold every local op the relay has not confirmed.
    state_a.enqueue_unconfirmed(&BTreeSet::new());
    let r_a = engine
        .sync(
            VAULT,
            &mut state_a,
            &mut transport,
            &device_a,
            DEVICE_A,
            at("2026-11-05T11:00:00Z"),
        )
        .expect("device A sync");
    assert_eq!(r_a.pushed, 6, "all six migrated ops pushed");
    assert!(r_a.head_advanced, "head published");

    let mut state_b = VaultSyncState::new(VAULT);
    let r_b = engine
        .sync(
            VAULT,
            &mut state_b,
            &mut transport,
            &device_b,
            DEVICE_B,
            at("2026-11-05T11:01:00Z"),
        )
        .expect("device B sync");
    assert_eq!(r_b.pulled, 6, "second device pulled every op");
    let state_b_materialised = materialise(state_b.dag(), &vk).expect("materialise on B");
    assert_eq!(
        expected_titles(&state_b_materialised),
        vec![
            "Fixture Item 0".to_string(),
            "Fixture Item 1".to_string(),
            "Fixture Item 2".to_string()
        ],
        "second device gets every item"
    );

    let _ = std::fs::remove_file(&tmp);
}
