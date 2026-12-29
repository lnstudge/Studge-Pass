//! K7 (founder): the member-removal test matrix at the core/store level.
//!
//! Scope note: the public CLI/desktop removal entries are OFF (K8 — K6
//! showed a removed member's post-removal ops still verify, R-0120), so
//! these tests exercise the removal machinery directly (build_removal_ops,
//! commit_removal, load_vault_keyring, materialise), which is what the
//! CLI/desktop wrappers call. The store-level fault-at-each-write case is
//! covered by `commit_removal_fault_injection_leaves_state_old_or_new`
//! (core/src/storage/sqlite.rs, K3).
//!
//! All keys are demo keys from fixed seeds; no secrets.

use std::collections::BTreeSet;
use studge_core::crypto::hpke::XwingRecipient;
use studge_core::crypto::keys::{vault_key_id, wrap_vault_key, AccountKey, VaultKey};
use studge_core::crypto::signing::{DeviceCertificate, SigningKeyPair, Timestamp};
use studge_core::kt::KtEntry;
use studge_core::oplog::{
    load_vault_keyring, materialise, Dag, DeviceRegistry, KeySource, Op, OpHash, OpKind, StoredOp,
    VaultHead, VaultKeyRing, VaultState,
};
use studge_core::share::capability::{Capability, Role, SignedCapability};
use studge_core::share::ops::{build_membership_op, build_removal_ops, build_rotation_op};
use studge_core::share::rotate::VkShareWrap;

use studge_core::storage::{LocalStore, SqliteStore};
use studge_core::sync::engine::VaultSyncState;
use studge_core::sync::{MemoryTransport, SyncEngine, SyncStateRecord};
use studge_core::vault::{Item, ItemKind};
use studge_core::CoreError;

const VAULT: [u8; 16] = [0x22; 16];
const ACCOUNT: [u8; 16] = [0xA1; 16];
const MEMBER_ACCOUNT: [u8; 16] = [0xB1; 16];
const OWNER_DEVICE: [u8; 16] = [0xD1; 16];
const MEMBER_DEVICE: [u8; 16] = [0xD2; 16];
const ITEM_OLD: [u8; 16] = [0x33; 16];
const ITEM_NEW: [u8; 16] = [0x44; 16];

fn at(text: &str) -> Timestamp {
    Timestamp::parse(text).expect("timestamp")
}

fn now() -> Timestamp {
    at("2026-12-20T10:00:00Z")
}

fn identity() -> SigningKeyPair {
    SigningKeyPair::from_seed([1u8; 32])
}

fn owner_device() -> SigningKeyPair {
    SigningKeyPair::from_seed([2u8; 32])
}

fn member_device() -> SigningKeyPair {
    SigningKeyPair::from_seed([4u8; 32])
}

fn vk1() -> VaultKey {
    VaultKey::from_bytes([3u8; 32])
}

fn vk2() -> VaultKey {
    VaultKey::from_bytes([6u8; 32])
}

fn vk3() -> VaultKey {
    VaultKey::from_bytes([7u8; 32])
}

fn ak() -> AccountKey {
    AccountKey::from_bytes([5u8; 32])
}

fn registry() -> DeviceRegistry {
    let id = identity();
    let mut r = DeviceRegistry::new(ACCOUNT, id.public_bytes());
    for (dev_id, key) in [
        (OWNER_DEVICE, owner_device()),
        (MEMBER_DEVICE, member_device()),
    ] {
        let cert = DeviceCertificate::create(
            &id,
            ACCOUNT,
            dev_id,
            key.public_bytes(),
            at("2026-12-01T09:00:00Z"),
        )
        .expect("cert");
        r.certify(&cert, &at("2026-12-01T09:30:00Z"))
            .expect("certify");
    }
    r
}

fn cap(member: [u8; 16], role: Role, epoch: u64) -> SignedCapability {
    let c = Capability {
        vault_id: VAULT,
        member_account_id: member,
        member_key_fingerprint: KtEntry::key_fingerprint(&identity().public_bytes()),
        role,
        key_epoch: epoch,
        issued_at: now(),
    };
    let signature = c.sign(&identity()).expect("sign cap");
    SignedCapability {
        capability: c,
        signature,
    }
}

/// A full-snapshot item op sealed under `vk`, signed by the owner device.
/// (Eight inputs: the whole op shape is explicit at each call site, which
/// keeps the histories in these tests readable.)
#[allow(clippy::too_many_arguments)]
fn item_op(
    vk: &VaultKey,
    item_id: [u8; 16],
    title: &str,
    op_id: [u8; 16],
    parents: Vec<OpHash>,
    lamport: u64,
    kind: OpKind,
    ts: &Timestamp,
) -> StoredOp {
    let mut item = Item::new(item_id, VAULT, ItemKind::Login, ts.clone()).expect("item");
    item.set_field("title", title, ts).expect("title");
    let payload = item.to_payload_bytes().expect("payload");
    let sealed = Op::seal_payload(vk, &VAULT, &item_id, kind, &payload).expect("seal");
    Op::new(
        VAULT,
        op_id,
        parents,
        lamport,
        OWNER_DEVICE,
        ts.clone(),
        kind,
        Some(item_id),
        sealed,
        vault_key_id(vk, &VAULT),
    )
    .expect("op")
    .sign(&owner_device())
    .expect("sign")
}

fn titles(state: &VaultState) -> Vec<String> {
    let mut t: Vec<String> = state
        .items()
        .map(|i| i.field("title").unwrap_or("<none>").to_string())
        .collect();
    t.sort();
    t
}

fn temp_path(name: &str) -> std::path::PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("studge-k7-{}-{}.sqlite", name, std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

/// Build a dag from every stored op (parents before children: list_ops is
/// ordered by (lamport, hash)).
fn dag_from_store(store: &SqliteStore, reg: &DeviceRegistry) -> Dag {
    let mut dag = Dag::new(VAULT);
    for op in store.list_ops(&VAULT).expect("list ops") {
        dag.add(op, reg).expect("op verifies");
    }
    dag
}

/// K7: add items, add a member, remove the member, close, reopen, read every
/// old item, edit an old item, add a new item, reopen again. The removed
/// member's old key must not open anything written after the removal.
#[test]
fn k7_lifecycle_add_member_remove_reopen_read_edit_add_reopen() {
    let reg = registry();
    let ak = ak();
    let kid1 = vault_key_id(&vk1(), &VAULT);
    let kid2 = vault_key_id(&vk2(), &VAULT);
    let path = temp_path("lifecycle");

    // --- Session 1: genesis item, add a member, remove the member.
    {
        let mut store = SqliteStore::open(&path).expect("open");
        let genesis = item_op(
            &vk1(),
            ITEM_OLD,
            "Old Item",
            [1u8; 16],
            vec![],
            1,
            OpKind::Create,
            &at("2026-12-20T09:00:00Z"),
        );
        let genesis_hash = genesis.hash().expect("hash");
        store.put_op(&genesis).expect("put genesis");
        store
            .mark_op_accepted(&VAULT, &genesis_hash)
            .expect("mark genesis");
        store
            .put_vault_key(
                &VAULT,
                &kid1,
                &wrap_vault_key(&ak, &VAULT, &vk1()).expect("wrap vk1"),
            )
            .expect("key row vk1");

        let mut dag = Dag::new(VAULT);
        dag.add(genesis, &reg).expect("add genesis");

        // Add a member: membership op at epoch 2. It hands over NO key
        // (the K5 finding) and creates no new key.
        let add = build_membership_op(
            VAULT,
            [2u8; 16],
            dag.heads(),
            2,
            OWNER_DEVICE,
            &now(),
            &vk1(),
            vec![
                cap(ACCOUNT, Role::Owner, 2),
                cap(MEMBER_ACCOUNT, Role::Editor, 2),
            ],
            2,
            &owner_device(),
        )
        .expect("add member");
        let add_hash = add.hash().expect("hash");
        store.put_op(&add).expect("put add");
        store.mark_op_accepted(&VAULT, &add_hash).expect("mark add");
        dag.add(add, &reg).expect("add membership op");

        // Remove the member: the K3 pair, committed in ONE transaction
        // together with the new key vk2.
        let recipient = XwingRecipient::from_seed([0x36; 32]);
        let wraps = vec![VkShareWrap::wrap(
            &VAULT,
            ACCOUNT,
            KtEntry::key_fingerprint(&identity().public_bytes()),
            &recipient.public_bytes().expect("pub"),
            3,
            &vk2(),
        )
        .expect("wrap vk2")];
        let (mop, rop, head) = build_removal_ops(
            &dag,
            &reg,
            VAULT,
            OWNER_DEVICE,
            &now(),
            &vk1(),
            vec![cap(ACCOUNT, Role::Owner, 3)],
            3,
            wraps,
            &owner_device(),
        )
        .expect("build removal");
        store
            .commit_removal(
                &VAULT,
                &[mop, rop],
                &head,
                (
                    &kid2,
                    &wrap_vault_key(&ak, &VAULT, &vk2()).expect("wrap vk2 env"),
                ),
            )
            .expect("commit removal");
    };

    // --- Reopen 1: every old item reads; the write key is the new key.
    {
        let mut store = SqliteStore::open(&path).expect("reopen 1");
        let dag = dag_from_store(&store, &reg);
        let ring = load_vault_keyring(&mut store, &ak, &VAULT, &dag).expect("keyring");
        assert_eq!(
            vault_key_id(ring.write_key().expect("write key"), &VAULT),
            kid2,
            "K4: after the rotation the new key writes"
        );
        let state = materialise(&dag, &ring).expect("materialise");
        assert_eq!(titles(&state), vec!["Old Item"], "old item readable");
        assert_eq!(state.conflicts().len(), 0, "linear history");
    }

    // --- Session 2: edit the old item and add a new item, both under vk2.
    let (edit_hash, new_hash) = {
        let mut store = SqliteStore::open(&path).expect("open 2");
        let dag = dag_from_store(&store, &reg);
        let ring = load_vault_keyring(&mut store, &ak, &VAULT, &dag).expect("keyring");
        let wk = ring.write_key().expect("write key");

        let edit = item_op(
            wk,
            ITEM_OLD,
            "Old Item edited",
            [3u8; 16],
            dag.heads(),
            dag.lamport_max() + 1,
            OpKind::Update,
            &at("2026-12-20T11:00:00Z"),
        );
        let edit_hash = edit.hash().expect("hash");
        store.put_op(&edit).expect("put edit");
        store
            .mark_op_accepted(&VAULT, &edit_hash)
            .expect("mark edit");

        let mut dag2 = dag.clone();
        dag2.add(edit, &reg).expect("add edit");
        let new_op = item_op(
            wk,
            ITEM_NEW,
            "New Item",
            [4u8; 16],
            dag2.heads(),
            dag2.lamport_max() + 1,
            OpKind::Create,
            &at("2026-12-20T11:05:00Z"),
        );
        let new_hash = new_op.hash().expect("hash");
        store.put_op(&new_op).expect("put new");
        store.mark_op_accepted(&VAULT, &new_hash).expect("mark new");

        let head = VaultHead::create(
            &owner_device(),
            VAULT,
            OWNER_DEVICE,
            vec![new_hash],
            6,
            6,
            at("2026-12-20T11:06:00Z"),
        )
        .expect("head");
        store.put_head(&head).expect("put head");
        (edit_hash, new_hash)
    };

    // --- Reopen 2: both items read; the old key cannot open new writes.
    {
        let mut store = SqliteStore::open(&path).expect("reopen 2");
        let dag = dag_from_store(&store, &reg);
        let ring = load_vault_keyring(&mut store, &ak, &VAULT, &dag).expect("keyring");
        assert_eq!(
            vault_key_id(ring.write_key().expect("write key"), &VAULT),
            kid2,
            "write key stays the new key"
        );
        let state = materialise(&dag, &ring).expect("materialise");
        assert_eq!(
            titles(&state),
            vec!["New Item".to_string(), "Old Item edited".to_string()],
            "edited old item and new item both readable"
        );

        let edit = store
            .get_op(&VAULT, &edit_hash)
            .expect("get edit")
            .expect("edit present");
        let new_op = store
            .get_op(&VAULT, &new_hash)
            .expect("get new")
            .expect("new present");

        // The removed member holds only the OLD key: it must not open
        // anything written after the removal (R-0105: rotation protects
        // future data).
        assert!(matches!(
            edit.op().open_payload(&vk1(), &VAULT),
            Err(CoreError::VaultKeyUnavailable)
        ));
        assert!(matches!(
            new_op.op().open_payload(&vk1(), &VAULT),
            Err(CoreError::VaultKeyUnavailable)
        ));
        assert!(edit.op().open_payload(&vk2(), &VAULT).is_ok());
        assert!(new_op.op().open_payload(&vk2(), &VAULT).is_ok());

        // A keyring holding only the old key refuses to select a key for
        // the post-removal ops — a clear error, not damaged data.
        let old_only =
            VaultKeyRing::from_pairs(&VAULT, vec![(kid1, vk1())]).expect("old-only ring");
        assert!(matches!(
            old_only.key_for(edit.op()),
            Err(CoreError::VaultKeyUnavailable)
        ));

        // Old ops still open with the old key (history stays readable).
        let all = store.list_ops(&VAULT).expect("ops");
        let first = &all[0];
        assert!(first.op().open_payload(&vk1(), &VAULT).is_ok());
    }

    let _ = std::fs::remove_file(&path);
}

/// K7: remove two members one after the other. Each removal rotates the
/// key; after reopen the newest key writes and every old item still reads.
#[test]
fn k7_two_sequential_removals() {
    let reg = registry();
    let ak = ak();
    let kid1 = vault_key_id(&vk1(), &VAULT);
    let kid2 = vault_key_id(&vk2(), &VAULT);
    let kid3 = vault_key_id(&vk3(), &VAULT);
    let path = temp_path("two-removals");

    {
        let mut store = SqliteStore::open(&path).expect("open");
        let genesis = item_op(
            &vk1(),
            ITEM_OLD,
            "Old Item",
            [1u8; 16],
            vec![],
            1,
            OpKind::Create,
            &at("2026-12-20T09:00:00Z"),
        );
        store.put_op(&genesis).expect("put genesis");
        store
            .put_vault_key(
                &VAULT,
                &kid1,
                &wrap_vault_key(&ak, &VAULT, &vk1()).expect("wrap vk1"),
            )
            .expect("key row vk1");
        let mut dag = Dag::new(VAULT);
        dag.add(genesis, &reg).expect("add genesis");

        let recipient = XwingRecipient::from_seed([0x36; 32]);
        let wrap_to = |epoch: u64, vk: &VaultKey| {
            vec![VkShareWrap::wrap(
                &VAULT,
                ACCOUNT,
                KtEntry::key_fingerprint(&identity().public_bytes()),
                &recipient.public_bytes().expect("pub"),
                epoch,
                vk,
            )
            .expect("wrap")]
        };

        // Removal 1: member A out, key rotates vk1 -> vk2 (epoch 2).
        let (mop1, rop1, head1) = build_removal_ops(
            &dag,
            &reg,
            VAULT,
            OWNER_DEVICE,
            &now(),
            &vk1(),
            vec![cap(ACCOUNT, Role::Owner, 2)],
            2,
            wrap_to(2, &vk2()),
            &owner_device(),
        )
        .expect("removal 1");
        store
            .commit_removal(
                &VAULT,
                &[mop1.clone(), rop1.clone()],
                &head1,
                (
                    &kid2,
                    &wrap_vault_key(&ak, &VAULT, &vk2()).expect("wrap vk2"),
                ),
            )
            .expect("commit removal 1");
        dag.add(mop1, &reg).expect("mop1");
        dag.add(rop1, &reg).expect("rop1");

        // Removal 2: member B out, key rotates vk2 -> vk3 (epoch 3).
        let (mop2, rop2, head2) = build_removal_ops(
            &dag,
            &reg,
            VAULT,
            OWNER_DEVICE,
            &at("2026-12-20T10:30:00Z"),
            &vk2(),
            vec![cap(ACCOUNT, Role::Owner, 3)],
            3,
            wrap_to(3, &vk3()),
            &owner_device(),
        )
        .expect("removal 2");
        store
            .commit_removal(
                &VAULT,
                &[mop2.clone(), rop2.clone()],
                &head2,
                (
                    &kid3,
                    &wrap_vault_key(&ak, &VAULT, &vk3()).expect("wrap vk3"),
                ),
            )
            .expect("commit removal 2");
        dag.add(mop2, &reg).expect("mop2");
        dag.add(rop2, &reg).expect("rop2");
    }

    // Reopen: three key rows kept, the newest key writes, old items read.
    {
        let mut store = SqliteStore::open(&path).expect("reopen");
        assert_eq!(
            store.list_vault_keys(&VAULT).expect("keys").len(),
            3,
            "all three key rows kept"
        );
        let dag = dag_from_store(&store, &reg);
        let ring = load_vault_keyring(&mut store, &ak, &VAULT, &dag).expect("keyring");
        assert_eq!(
            vault_key_id(ring.write_key().expect("write key"), &VAULT),
            kid3,
            "K4: the newest key writes after two rotations"
        );
        let state = materialise(&dag, &ring).expect("materialise");
        assert_eq!(titles(&state), vec!["Old Item"], "old item still readable");
    }

    let _ = std::fs::remove_file(&path);
}

/// K7: two rotations at the same time (neither having seen the other).
/// Both new keys are kept for READING; writes are refused with the clear
/// ConcurrentRotations message until a new rotation resolves it (K4).
#[test]
fn k7_concurrent_rotations_keep_both_keys_for_reading_and_refuse_writes() {
    let reg = registry();
    let ak = ak();
    let kid1 = vault_key_id(&vk1(), &VAULT);
    let kid2 = vault_key_id(&vk2(), &VAULT);
    let kid3 = vault_key_id(&vk3(), &VAULT);
    let path = temp_path("concurrent");

    let (op_a_hash, op_b_hash) = {
        let mut store = SqliteStore::open(&path).expect("open");
        let genesis = item_op(
            &vk1(),
            ITEM_OLD,
            "Base",
            [1u8; 16],
            vec![],
            1,
            OpKind::Create,
            &at("2026-12-20T09:00:00Z"),
        );
        let genesis_hash = genesis.hash().expect("hash");
        store.put_op(&genesis).expect("put genesis");

        // Two concurrent rotations, both retiring vk1, on two offline
        // owner machines: same parent, same lamport, different op ids.
        let rot_a = build_rotation_op(
            VAULT,
            [0x0A; 16],
            vec![genesis_hash],
            2,
            OWNER_DEVICE,
            &now(),
            &vk1(),
            2,
            vec![],
            &owner_device(),
        )
        .expect("rotA");
        let rot_a_hash = rot_a.hash().expect("hash");
        let rot_b = build_rotation_op(
            VAULT,
            [0x0B; 16],
            vec![genesis_hash],
            2,
            OWNER_DEVICE,
            &now(),
            &vk1(),
            2,
            vec![],
            &owner_device(),
        )
        .expect("rotB");
        let rot_b_hash = rot_b.hash().expect("hash");
        store.put_op(&rot_a).expect("put rotA");
        store.put_op(&rot_b).expect("put rotB");

        // One item op under each new key (what each offline machine wrote
        // before the histories met).
        let op_a = item_op(
            &vk2(),
            ITEM_OLD,
            "Edited under vk2",
            [0x0C; 16],
            vec![rot_a_hash],
            3,
            OpKind::Update,
            &at("2026-12-20T10:00:00Z"),
        );
        let op_a_hash = op_a.hash().expect("hash");
        let op_b = item_op(
            &vk3(),
            ITEM_NEW,
            "New under vk3",
            [0x0D; 16],
            vec![rot_b_hash],
            3,
            OpKind::Create,
            &at("2026-12-20T10:00:00Z"),
        );
        let op_b_hash = op_b.hash().expect("hash");
        store.put_op(&op_a).expect("put opA");
        store.put_op(&op_b).expect("put opB");

        for (kid, vk) in [(kid1, vk1()), (kid2, vk2()), (kid3, vk3())] {
            store
                .put_vault_key(
                    &VAULT,
                    &kid,
                    &wrap_vault_key(&ak, &VAULT, &vk).expect("wrap"),
                )
                .expect("key row");
        }
        (op_a_hash, op_b_hash)
    };

    // Reopen: writes refused with the clear message; both keys read.
    {
        let mut store = SqliteStore::open(&path).expect("reopen");
        let dag = dag_from_store(&store, &reg);
        let ring = load_vault_keyring(&mut store, &ak, &VAULT, &dag).expect("keyring");

        let err = ring.write_key().expect_err("writes must be refused");
        assert!(
            matches!(err, CoreError::ConcurrentRotations),
            "clear ConcurrentRotations error, got {err:?}"
        );
        assert!(
            err.to_string().contains("concurrent key rotations"),
            "the message tells the user what to do, got: {err}"
        );

        // Both keys are kept for reading: each op opens with the key it
        // names, and materialise shows both items.
        let op_a = store
            .get_op(&VAULT, &op_a_hash)
            .expect("get")
            .expect("opA present");
        let op_b = store
            .get_op(&VAULT, &op_b_hash)
            .expect("get")
            .expect("opB present");
        assert_eq!(
            vault_key_id(ring.key_for(op_a.op()).expect("key for opA"), &VAULT),
            kid2
        );
        assert_eq!(
            vault_key_id(ring.key_for(op_b.op()).expect("key for opB"), &VAULT),
            kid3
        );
        let state = materialise(&dag, &ring).expect("materialise");
        assert_eq!(
            titles(&state),
            vec!["Edited under vk2".to_string(), "New under vk3".to_string()],
            "both concurrent branches readable"
        );
    }

    let _ = std::fs::remove_file(&path);
}

/// K7: a synced second device of the owner ends with the same items.
///
/// Scope note: device B's key rows are placed directly (as if received)
/// because the wrap receive path is the K5 proposal and is not built yet;
/// the retired-set/write-key load path is covered by the store-level tests
/// above. What this test proves is the sync itself: every op — including
/// the removal pair — reaches B, and B materialises the same items.
#[test]
fn k7_synced_second_device_ends_with_the_same_items() {
    let reg = registry();
    let ak = ak();
    let kid1 = vault_key_id(&vk1(), &VAULT);
    let kid2 = vault_key_id(&vk2(), &VAULT);
    let path = temp_path("second-device");

    // Device A: genesis item + removal (key rotates to vk2), as in the
    // lifecycle test.
    let (dag_a, accepted_a, titles_a) = {
        let mut store = SqliteStore::open(&path).expect("open");
        let genesis = item_op(
            &vk1(),
            ITEM_OLD,
            "Old Item",
            [1u8; 16],
            vec![],
            1,
            OpKind::Create,
            &at("2026-12-20T09:00:00Z"),
        );
        let genesis_hash = genesis.hash().expect("hash");
        store.put_op(&genesis).expect("put genesis");
        store
            .mark_op_accepted(&VAULT, &genesis_hash)
            .expect("mark genesis");
        store
            .put_vault_key(
                &VAULT,
                &kid1,
                &wrap_vault_key(&ak, &VAULT, &vk1()).expect("wrap vk1"),
            )
            .expect("key row vk1");
        let mut dag = Dag::new(VAULT);
        dag.add(genesis, &reg).expect("add genesis");

        let recipient = XwingRecipient::from_seed([0x36; 32]);
        let wraps = vec![VkShareWrap::wrap(
            &VAULT,
            ACCOUNT,
            KtEntry::key_fingerprint(&identity().public_bytes()),
            &recipient.public_bytes().expect("pub"),
            2,
            &vk2(),
        )
        .expect("wrap vk2")];
        let (mop, rop, head) = build_removal_ops(
            &dag,
            &reg,
            VAULT,
            OWNER_DEVICE,
            &now(),
            &vk1(),
            vec![cap(ACCOUNT, Role::Owner, 2)],
            2,
            wraps,
            &owner_device(),
        )
        .expect("build removal");
        store
            .commit_removal(
                &VAULT,
                &[mop.clone(), rop.clone()],
                &head,
                (
                    &kid2,
                    &wrap_vault_key(&ak, &VAULT, &vk2()).expect("wrap vk2 env"),
                ),
            )
            .expect("commit removal");
        dag.add(mop, &reg).expect("mop");
        dag.add(rop, &reg).expect("rop");

        let accepted: BTreeSet<OpHash> = store
            .list_accepted_ops(&VAULT)
            .expect("accepted")
            .into_iter()
            .collect();
        let ring = load_vault_keyring(&mut store, &ak, &VAULT, &dag).expect("keyring");
        let titles_a = titles(&materialise(&dag, &ring).expect("materialise A"));
        (dag, accepted, titles_a)
    };

    // Sync: A pushes every op and the head; B pulls them all.
    let engine = SyncEngine::new(reg);
    let mut transport = MemoryTransport::new();
    let record = SyncStateRecord {
        pending: vec![],
        clock_held: vec![],
        last_pull_cursor: None,
        is_tofu: true,
        pinned_head: None,
        head_unpublished: false,
    };
    let mut state_a = VaultSyncState::from_record(record, dag_a, accepted_a);
    // 1.3: the queue holds every local op the relay has not confirmed.
    state_a.enqueue_unconfirmed(&BTreeSet::new());
    let r_a = engine
        .sync(
            VAULT,
            &mut state_a,
            &mut transport,
            &owner_device(),
            OWNER_DEVICE,
            at("2026-12-20T12:00:00Z"),
        )
        .expect("device A sync");
    assert_eq!(r_a.pushed, 3, "genesis + removal pair pushed");
    assert!(r_a.head_advanced, "head published");

    let mut state_b = VaultSyncState::new(VAULT);
    let r_b = engine
        .sync(
            VAULT,
            &mut state_b,
            &mut transport,
            &member_device(),
            MEMBER_DEVICE,
            at("2026-12-20T12:01:00Z"),
        )
        .expect("device B sync");
    assert_eq!(r_b.pulled, 3, "second device pulled every op");

    // B materialises the same items (keys placed as if received — see the
    // scope note above).
    let ring_b =
        VaultKeyRing::from_pairs(&VAULT, vec![(kid1, vk1()), (kid2, vk2())]).expect("ring B");
    let titles_b = titles(&materialise(state_b.dag(), &ring_b).expect("materialise B"));
    assert_eq!(titles_b, titles_a, "second device ends with the same items");

    let _ = std::fs::remove_file(&path);
}
