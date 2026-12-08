//! Core 24 `walletcreatefundedpsbt` / `walletprocesspsbt` peg-in trust.
//!
//! The wallet that created the kernel signs. A second wallet that can sign the
//! same transparent input refuses until `trust_mweb_signer` is set. `decodepsbt`
//! reports `unverified` on the already-signed MWEB output.

use std::str::FromStr;

use bdk_testenv::{core_lane, try_node_from_env, CoreLane};
use bitcoin::bip32::Xpriv;
use bitcoin::psbt::Psbt;
use bitcoin::{Amount, Network};
use hex_conservative::FromHex;
use serde_json::json;

const SEED_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

#[test]
fn core24_walletprocesspsbt_refuses_foreign_pegin_kernel() {
    if !matches!(core_lane(), CoreLane::V24) {
        return;
    }
    let Some(env) = try_node_from_env().expect("node harness") else {
        return;
    };

    let seed = <Vec<u8>>::from_hex(SEED_HEX).unwrap();
    let master = Xpriv::new_master(Network::Regtest, &seed).unwrap();
    let external = checksummed(&format!("wpkh({master}/0/*)"));
    let change = checksummed(&format!("wpkh({master}/1/*)"));

    let mining = env.mine_to_pre_mweb().expect("pre-mweb");
    let warmup = env.rpc.get_new_mweb_address().expect("warmup mweb");
    env.finalize_mweb_pegin(&warmup, Amount::from_btc(1.0).unwrap())
        .expect("warmup peg-in");
    env.mine_mweb_activation(&mining).expect("activate");

    for name in ["psbt-creator", "psbt-payer"] {
        env.rpc
            .call("createwallet", json!([name, false, true, "", false, true]))
            .expect("blank descriptor wallet");
        let imported = env
            .rpc
            .call_wallet(
                name,
                "importdescriptors",
                json!([[
                    {
                        "desc": external,
                        "active": true,
                        "internal": false,
                        "timestamp": "now",
                        "range": [0, 100]
                    },
                    {
                        "desc": change,
                        "active": true,
                        "internal": true,
                        "timestamp": "now",
                        "range": [0, 100]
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
            "{name} importdescriptors: {imported}"
        );
    }

    let receive = env
        .rpc
        .call_wallet("psbt-creator", "deriveaddresses", json!([external, [0, 0]]))
        .expect("deriveaddresses");
    let receive = receive.as_array().unwrap()[0].as_str().unwrap();
    let change_addr = env
        .rpc
        .call_wallet("psbt-creator", "deriveaddresses", json!([change, [0, 0]]))
        .expect("change address");
    let change_addr = change_addr.as_array().unwrap()[0].as_str().unwrap();
    env.rpc
        .call_wallet("bdk", "sendtoaddress", json!([receive, "2.0"]))
        .expect("fund creator");
    env.mine_blocks(1, &mining).expect("confirm funding");

    let mweb = env
        .rpc
        .call_wallet("bdk", "getnewaddress", json!(["", "mweb"]))
        .expect("mweb destination")
        .as_str()
        .unwrap()
        .to_string();
    let funded = env
        .rpc
        .call_wallet(
            "psbt-creator",
            "walletcreatefundedpsbt",
            json!([
                [],
                [{ &mweb: "1.0" }],
                0,
                { "fee_rate": 50, "replaceable": false, "changeAddress": change_addr }
            ]),
        )
        .expect("walletcreatefundedpsbt");
    let created = funded["psbt"].as_str().expect("funded psbt").to_string();

    let signed = env
        .rpc
        .call_wallet(
            "psbt-creator",
            "walletprocesspsbt",
            json!([created, true, "ALL", true, true, false]),
        )
        .expect("creator walletprocesspsbt");
    assert_eq!(
        signed["complete"].as_bool(),
        Some(true),
        "creator owns the kernel it just signed: {signed}"
    );

    let decoded = env
        .rpc
        .call("decodepsbt", json!([signed["psbt"].as_str().unwrap()]))
        .expect("decodepsbt");
    let unverified = decoded["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|output| output["mweb"]["unverified"].as_bool() == Some(true));
    assert!(
        unverified,
        "signed MWEB output must be unverified: {decoded}"
    );

    let unsigned_scripts = strip_transparent_signatures(signed["psbt"].as_str().unwrap());
    let own_again = env
        .rpc
        .call_wallet(
            "psbt-creator",
            "walletprocesspsbt",
            json!([&unsigned_scripts, true, "ALL", true, true, false]),
        )
        .expect("creator signs its own kernel again");
    assert_eq!(own_again["complete"].as_bool(), Some(true), "{own_again}");

    let refused = env.rpc.call_wallet(
        "psbt-payer",
        "walletprocesspsbt",
        json!([&unsigned_scripts, true, "ALL", true, true, false]),
    );
    let refused = refused.expect_err("payer must refuse a foreign peg-in kernel");
    let refused = refused.to_string();
    assert!(
        refused.contains("trust_mweb_signer"),
        "expected MWEB_SIGNER_NOT_TRUSTED, got {refused}"
    );

    let trusted = env
        .rpc
        .call_wallet(
            "psbt-payer",
            "walletprocesspsbt",
            json!([&unsigned_scripts, true, "ALL", true, true, true]),
        )
        .expect("explicit trust signs");
    assert_eq!(
        trusted["complete"].as_bool(),
        Some(true),
        "trust_mweb_signer opts in: {trusted}"
    );
}

fn checksummed(body: &str) -> String {
    let checksum = bitcoin::mweb_descriptor::descriptor_checksum(body).expect("checksum");
    format!("{body}#{checksum}")
}

fn strip_transparent_signatures(psbt_b64: &str) -> String {
    let mut psbt = Psbt::from_str(psbt_b64).expect("psbt");
    // The v2 decoder keeps BIP-370 canonical keys in `unknown`, and the
    // serializer writes them again from the unsigned tx. Drop the copies
    // before re-encoding or Core rejects the packet as a duplicate key.
    drop_empty_keys(&mut psbt.unknown, &[0x02, 0x03, 0x04, 0x05, 0xFB]);
    for input in &mut psbt.inputs {
        input.partial_sigs.clear();
        input.final_script_sig = None;
        input.final_script_witness = None;
        input.tap_key_sig = None;
        input.tap_script_sigs.clear();
        drop_empty_keys(&mut input.unknown, &[0x0e, 0x0f]);
    }
    for output in &mut psbt.outputs {
        drop_empty_keys(&mut output.unknown, &[0x03, 0x04]);
    }
    psbt.to_string()
}

fn drop_empty_keys(
    unknown: &mut std::collections::BTreeMap<bitcoin::psbt::raw::Key, Vec<u8>>,
    types: &[u8],
) {
    unknown.retain(|key, _| !(key.key.is_empty() && types.contains(&key.type_value)));
}
