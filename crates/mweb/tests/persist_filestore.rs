//! Parallel MWEB coin persistence via `bdk_file_store` (feature `persist`).

#![cfg(feature = "persist")]

use bdk_core::Merge;
use bdk_file_store::Store;
use bdk_mweb::{MwebCoin, MwebCoinDatabase};
use bitcoin::secp256k1::Secp256k1;

const MAGIC: &[u8] = bdk_mweb::MWEB_STORE_MAGIC_V3;

fn sample_coin(id: u8, amount: u64) -> MwebCoin {
    let mut output_id = [0u8; 32];
    output_id[0] = id;
    MwebCoin {
        output_id,
        // Loading drops coins whose commitment does not open (when built with `zkp`).
        commitment: bdk_mweb::crypto::switch_commit(&[0x0b; 32], amount, &Secp256k1::new())
            .unwrap_or([0x02; 33]),
        amount,
        address_index: 2,
        blind: [0x0b; 32],
        shared_secret: [0x0c; 32],
        spend_key: Some([0x0d; 32]),
        block_height: Some(100),
        is_pegin: false,
        leaf_index: None,
        spend_keychain: bdk_mweb::SpendKeychain::External,
    }
}

#[test]
fn insert_persist_reload_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mweb.db");

    let mut db = MwebCoinDatabase::new();
    let c1 = sample_coin(1, 50_000);
    let c2 = sample_coin(2, 75_000);
    db.insert(c1.clone());
    db.insert(c2.clone());
    assert_eq!(db.balance(), 125_000);

    let staged = db.take_staged();
    assert!(!staged.is_empty());
    {
        let mut store = Store::create(MAGIC, &path).unwrap();
        store.append(&staged).unwrap();
    }

    let (_store, aggregated) = Store::load(MAGIC, &path).unwrap();
    let cs = aggregated.expect("aggregated changeset");
    let loaded = MwebCoinDatabase::from_changeset(cs);
    assert_eq!(loaded.balance(), 125_000);
    assert_eq!(loaded.get(&c1.output_id), Some(&c1));
    assert_eq!(loaded.get(&c2.output_id).unwrap().blind, c2.blind);
    assert_eq!(loaded.get(&c2.output_id).unwrap().spend_key, c2.spend_key);
}

#[test]
fn mark_spent_persists_across_reload() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mweb_spend.db");

    let mut db = MwebCoinDatabase::new();
    let c1 = sample_coin(1, 50_000);
    db.insert(c1.clone());
    {
        let mut store = Store::create(MAGIC, &path).unwrap();
        store.append(&db.take_staged()).unwrap();
    }

    // Session 2: spend and append.
    {
        let (mut store, aggregated) = Store::load(MAGIC, &path).unwrap();
        let mut db = MwebCoinDatabase::from_changeset(aggregated.unwrap());
        assert!(db.mark_spent(&c1.output_id));
        assert_eq!(db.balance(), 0);
        assert!(db.is_spent(&c1.output_id));
        store.append(&db.take_staged()).unwrap();
    }

    // Session 3: reload — unspent empty, spent retained.
    let (_store, aggregated) = Store::load(MAGIC, &path).unwrap();
    let db = MwebCoinDatabase::from_changeset(aggregated.unwrap());
    assert_eq!(db.balance(), 0);
    assert!(db.get(&c1.output_id).is_none());
    assert!(db.is_spent(&c1.output_id));
    assert_eq!(db.get_spent(&c1.output_id).unwrap().amount, 50_000);
}

#[test]
fn v2_store_loads_as_external_without_a_change_counter() {
    use bdk_mweb::{ChangeSetV2, MwebCoinV2, MWEB_STORE_MAGIC_V2};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mweb_v2.db");
    let coin = sample_coin(3, 9_000);
    let v2_coin = MwebCoinV2 {
        output_id: coin.output_id,
        commitment: coin.commitment,
        amount: coin.amount,
        address_index: coin.address_index,
        blind: coin.blind,
        shared_secret: coin.shared_secret,
        spend_key: coin.spend_key,
        block_height: coin.block_height,
        is_pegin: coin.is_pegin,
        leaf_index: coin.leaf_index,
    };
    let mut staged = ChangeSetV2 {
        coins: Default::default(),
        spent: Default::default(),
        restored: Default::default(),
    };
    staged.coins.insert(coin.output_id, v2_coin);
    {
        let mut store = Store::<ChangeSetV2>::create(MWEB_STORE_MAGIC_V2, &path).unwrap();
        store.append(&staged).unwrap();
    }
    let (_store, aggregated) = Store::<ChangeSetV2>::load(MWEB_STORE_MAGIC_V2, &path).unwrap();
    let upgraded = aggregated.unwrap().upgrade();
    let loaded = MwebCoinDatabase::from_changeset(upgraded);
    assert_eq!(
        loaded.get(&coin.output_id).unwrap().spend_keychain,
        bdk_mweb::SpendKeychain::External
    );
    assert_eq!(loaded.internal_next_change(), 2);
}
