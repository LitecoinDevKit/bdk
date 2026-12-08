//! Seed and descriptor parity with litecoind.
//!
//! `LITECOIN_CORE_LANE=24` (binary `LITECOIND_24_EXE`) creates a blank descriptor
//! wallet and imports canonical `mweb(...)` strings. It does not call `sethdseed`.
//! The 0.21 lane keeps the legacy HD wallet and calls `sethdseed` before any
//! MWEB address is generated, with `descriptors` set to false.
//!
//! Skips when the lane's binary is unset.

use bdk_mweb::keys::{MasterKeyScheme, MasterKeys};
use bdk_testenv::{core_lane, try_node_from_env, CoreLane};
use bitcoin::bip32::Xpriv;
use bitcoin::key::Secp256k1;
use bitcoin::mweb_descriptor::MwebDescriptor;
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Network, NetworkKind, PrivateKey};
use hex_conservative::FromHex;
use serde_json::{json, Value};

const SEED_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

#[test]
fn core_mweb_addresses_match_bdk_after_sethdseed() {
    let Some(env) = try_node_from_env().expect("node harness") else {
        return;
    };
    match core_lane() {
        CoreLane::V021 => legacy_lane(&env),
        CoreLane::V24 => core24_lane(&env),
    }
}

fn legacy_lane(env: &bdk_testenv::LitecoinNodeEnv) {
    let seed = <Vec<u8>>::from_hex(SEED_HEX).unwrap();
    let secp = Secp256k1::new();
    let keys = MasterKeys::from_seed(
        &seed,
        Network::Regtest,
        MasterKeyScheme::LitecoinCore,
        &secp,
    )
    .unwrap();

    let seed_sk = SecretKey::from_slice(&seed).expect("seed is valid secret");
    let wif = PrivateKey::new(seed_sk, Network::Regtest).to_string();

    let _ = env.rpc.call("unloadwallet", json!(["bdk"]));
    // descriptors=false, and sethdseed runs before any MWEB address exists.
    env.rpc
        .call(
            "createwallet",
            json!(["mwebkeys", false, false, "", false, false]),
        )
        .expect("createwallet descriptors=false");
    env.rpc
        .call("sethdseed", json!([true, wif]))
        .expect("sethdseed before an MWEB keychain is used");

    for index in 2u32..6 {
        let expected = keys
            .address(index, NetworkKind::Test, &secp)
            .unwrap()
            .to_string();
        let got = env
            .rpc
            .call("getnewaddress", json!(["", "mweb"]))
            .expect("getnewaddress mweb")
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(got, expected, "0.21 getnewaddress mweb at index {index}");
    }
}

fn core24_lane(env: &bdk_testenv::LitecoinNodeEnv) {
    let seed = <Vec<u8>>::from_hex(SEED_HEX).unwrap();
    let secp = Secp256k1::new();
    let keys = MasterKeys::from_seed_core24(&seed, Network::Regtest, &secp).unwrap();
    let master = Xpriv::new_master(Network::Regtest, &seed).unwrap();
    let xprv = master.to_string();
    let external = canonical(&format!("mweb({xprv}/0'/100'/0',{xprv}/0'/100'/1',*)"));
    let internal = canonical(&format!("mweb({xprv}/0'/100'/0',{xprv}/0'/100'/2',*)"));

    env.rpc
        .call(
            "createwallet",
            json!(["mweb24", false, true, "", false, true]),
        )
        .expect("blank descriptor wallet");
    let imported = env
        .rpc
        .call_wallet(
            "mweb24",
            "importdescriptors",
            json!([[
                {
                    "desc": external,
                    "active": true,
                    "internal": false,
                    "timestamp": "now",
                    "range": [0, 1000],
                    "next_index": 2
                },
                {
                    "desc": internal,
                    "active": true,
                    "internal": true,
                    "timestamp": "now",
                    "range": [0, 1000],
                    "next_index": 2
                }
            ]]),
        )
        .expect("importdescriptors");
    assert!(
        imported
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["success"].as_bool() == Some(true)),
        "importdescriptors failed: {imported}"
    );

    let listed = env
        .rpc
        .call_wallet("mweb24", "listdescriptors", json!([true]))
        .expect("listdescriptors true");
    let descs = mweb_descs(&listed);
    assert!(
        descs.iter().any(|d| d == &external),
        "listdescriptors missing external {external}, got {descs:?}"
    );
    assert!(
        descs.iter().any(|d| d == &internal),
        "listdescriptors missing internal {internal}, got {descs:?}"
    );
    let public = env
        .rpc
        .call_wallet("mweb24", "listdescriptors", json!([false]))
        .expect("listdescriptors false");
    let public_descs = mweb_descs(&public);
    assert_eq!(public_descs.len(), 2, "public listdescriptors: {public}");
    assert!(public_descs.iter().any(|d| d.contains("/100h/2h")));

    let derived = env
        .rpc
        .call_wallet("mweb24", "deriveaddresses", json!([external, [2, 5]]))
        .expect("deriveaddresses");
    let derived = derived.as_array().unwrap();
    for (offset, index) in (2u32..6).enumerate() {
        let expected = keys
            .address(index, Network::Regtest, &secp)
            .unwrap()
            .to_string();
        assert_eq!(derived[offset].as_str().unwrap(), expected);
        let got = env
            .rpc
            .call_wallet("mweb24", "getnewaddress", json!(["", "mweb"]))
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(got, expected, "getnewaddress mweb index {index}");
    }
}

#[test]
fn core24_change_output_is_detected_and_spent() {
    if !matches!(core_lane(), CoreLane::V24) {
        return;
    }
    let Some(env) = try_node_from_env().expect("node harness") else {
        return;
    };
    let seed = <Vec<u8>>::from_hex(SEED_HEX).unwrap();
    let secp = Secp256k1::new();
    let keys = MasterKeys::from_seed_core24(&seed, Network::Regtest, &secp).unwrap();
    let book = bdk_mweb::AddressBook::from_keys(&keys, bdk_mweb::DEFAULT_GAP_LIMIT, &secp).unwrap();
    let master = Xpriv::new_master(Network::Regtest, &seed).unwrap();
    let xprv = master.to_string();
    let external = canonical(&format!("mweb({xprv}/0'/100'/0',{xprv}/0'/100'/1',*)"));
    let internal = canonical(&format!("mweb({xprv}/0'/100'/0',{xprv}/0'/100'/2',*)"));

    let mining = env.mine_to_pre_mweb().expect("pre-mweb");
    env.rpc
        .call(
            "createwallet",
            json!(["mweb24", false, true, "", false, true]),
        )
        .unwrap();
    let imported = env
        .rpc
        .call_wallet(
            "mweb24",
            "importdescriptors",
            json!([[
                {"desc": external, "active": true, "internal": false, "timestamp": "now", "range": [0, 1000], "next_index": 2},
                {"desc": internal, "active": true, "internal": true, "timestamp": "now", "range": [0, 1000], "next_index": 2}
            ]]),
        )
        .unwrap();
    assert!(
        imported
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["success"].as_bool() == Some(true)),
        "{imported}"
    );

    let receive = keys.address(2, Network::Regtest, &secp).unwrap();
    let pegin = env
        .rpc
        .call_wallet("bdk", "sendtoaddress", json!([receive.to_string(), "1.0"]))
        .expect("fund mweb");
    env.mine_mweb_activation(&mining).unwrap();
    env.mine_blocks(bdk_testenv::MWEB_PEGIN_MATURITY, &mining)
        .unwrap();

    let payee = keys.address(3, Network::Regtest, &secp).unwrap();
    let spend_txid = env
        .rpc
        .call_wallet("mweb24", "sendtoaddress", json!([payee.to_string(), "0.2"]))
        .expect("core change spend")
        .as_str()
        .unwrap()
        .to_string();
    let hex = env
        .rpc
        .call_wallet("mweb24", "gettransaction", json!([spend_txid]))
        .expect("gettransaction")["hex"]
        .as_str()
        .unwrap()
        .to_string();
    let tx: bitcoin::Transaction = bitcoin::consensus::encode::deserialize_hex(&hex).unwrap();
    let mut db = bdk_mweb::MwebCoinDatabase::new();
    bdk_mweb::scan_litecoin_tx(&keys, &book, &tx, &mut db, &secp).unwrap();
    let change = db
        .unspent()
        .find(|c| c.spend_keychain == bdk_mweb::SpendKeychain::Internal)
        .cloned()
        .expect("Core 24 change on internal spend key");
    assert!(change.address_index >= 2, "reserved indices stay unused");

    let back = keys.address(4, Network::Regtest, &secp).unwrap();
    let finished = bdk_mweb::MwebTxBuilder::new()
        .add_input(change)
        .add_recipient(back, 50_000)
        .fee(20_000)
        .finish_on(
            &keys,
            bdk_mweb::SpendKeychain::Internal,
            db.allocate_internal_change(),
            NetworkKind::Test,
            &secp,
        )
        .expect("spend internal change");
    let (allowed, reason) = env.rpc.test_mempool_accept(&finished.tx).unwrap();
    assert!(allowed, "internal change spend rejected: {reason:?}");
    let _ = pegin;
}

fn canonical(body: &str) -> String {
    MwebDescriptor::parse(body)
        .unwrap_or_else(|e| panic!("parse {body}: {e}"))
        .to_canonical_string()
        .unwrap()
}

fn mweb_descs(listed: &Value) -> Vec<String> {
    listed["descriptors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["desc"].as_str())
        .filter(|d| d.starts_with("mweb("))
        .map(|d| d.to_string())
        .collect()
}
