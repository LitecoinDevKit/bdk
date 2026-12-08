//! JSON shapes from Litecoin Core 0.21 and Core 24.
//!
//! 0.21 `getblockchaininfo` includes `softforks`. Core 24 omits that key and
//! serves deployments from `getdeploymentinfo`. 0.21 mempool entries send a
//! `fees` object plus the older top-level fee fields. Core 24 sends only
//! `fees`. A node that predates the object has only the top-level fields.

use bitcoincore_rpc::json::{
    GetBlockchainInfoResult, GetDeploymentInfoResult, GetMempoolEntryResult, SoftforkType,
};

fn mempool_entry(extra: &str) -> String {
    format!(
        r#"{{
            "vsize": 110,
            "weight": 440,
            "time": 1700000000,
            "height": 100,
            "descendantcount": 1,
            "descendantsize": 110,
            "ancestorcount": 1,
            "ancestorsize": 110,
            "wtxid": "0000000000000000000000000000000000000000000000000000000000000001",
            "depends": [],
            "spentby": [],
            "bip125-replaceable": false
            {extra}
        }}"#
    )
}

#[test]
fn blockchain_info_without_softforks_is_core_24() {
    let raw = r#"{
        "chain": "regtest",
        "blocks": 0,
        "headers": 0,
        "bestblockhash": "530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9",
        "difficulty": 1.0,
        "time": 1296688602,
        "mediantime": 1296688602,
        "verificationprogress": 1.0,
        "initialblockdownload": false,
        "chainwork": "0000000000000000000000000000000000000000000000000000000000000002",
        "size_on_disk": 293,
        "pruned": false,
        "warnings": ""
    }"#;
    let info: GetBlockchainInfoResult = serde_json::from_str(raw).unwrap();
    assert!(info.softforks.is_empty());
    assert_eq!(info.blocks, 0);
}

#[test]
fn blockchain_info_keeps_0_21_softforks() {
    let raw = r#"{
        "chain": "regtest",
        "blocks": 1,
        "headers": 1,
        "bestblockhash": "530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9",
        "difficulty": 1.0,
        "mediantime": 1296688602,
        "verificationprogress": 1.0,
        "initialblockdownload": false,
        "chainwork": "0000000000000000000000000000000000000000000000000000000000000002",
        "size_on_disk": 293,
        "pruned": false,
        "warnings": "",
        "softforks": {
            "mweb": { "type": "bip9", "active": false, "bip9": {
                "status": "defined", "start_time": 0, "timeout": 9223372036854775807, "since": 0
            }}
        }
    }"#;
    let info: GetBlockchainInfoResult = serde_json::from_str(raw).unwrap();
    assert!(info.softforks.contains_key("mweb"));
    assert!(!info.softforks["mweb"].active);
}

#[test]
fn deployment_info_accepts_core_24_bip9_extras() {
    let raw = r#"{
        "hash": "530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9",
        "height": 0,
        "deployments": {
            "buried": { "type": "buried", "active": true, "height": 0 },
            "taproot": { "type": "bip9", "active": true, "height": 0, "bip9": {
                "status": "active",
                "start_time": 0,
                "timeout": 9223372036854775807,
                "since": 0,
                "status_next": "active",
                "signalling": ""
            }}
        }
    }"#;
    let info: GetDeploymentInfoResult = serde_json::from_str(raw).unwrap();
    assert_eq!(info.height, 0);
    assert!(info.deployments["buried"].active);
    assert_eq!(info.deployments["taproot"].type_, SoftforkType::Bip9);
}

#[test]
fn mempool_entry_fees_object_is_core_24() {
    let raw = mempool_entry(
        r#", "fees": {"base": 0.0001, "modified": 0.0001, "ancestor": 0.0001, "descendant": 0.0002}"#,
    );
    let entry: GetMempoolEntryResult = serde_json::from_str(&raw).unwrap();
    assert_eq!(entry.fees.base.to_sat(), 10_000);
    assert_eq!(entry.fees.descendant.to_sat(), 20_000);
}

#[test]
fn mempool_entry_nested_fees_win_over_0_21_top_level() {
    // 0.21 sends both. `descendantfees` here is a raw litoshi count, which
    // must not be read once `fees` is present.
    let raw = mempool_entry(
        r#", "fee": 0.0001, "modifiedfee": 0.0001, "ancestorfees": 10000, "descendantfees": 20000,
           "fees": {"base": 0.0001, "modified": 0.0001, "ancestor": 0.0001, "descendant": 0.0001}"#,
    );
    let entry: GetMempoolEntryResult = serde_json::from_str(&raw).unwrap();
    assert_eq!(entry.fees.descendant.to_sat(), 10_000);
}

#[test]
fn mempool_entry_top_level_fees_when_object_is_absent() {
    let raw = mempool_entry(
        r#", "fee": 0.0001, "modifiedfee": 0.0002, "ancestorfees": 0.0003, "descendantfees": 0.0004"#,
    );
    let entry: GetMempoolEntryResult = serde_json::from_str(&raw).unwrap();
    assert_eq!(entry.fees.base.to_sat(), 10_000);
    assert_eq!(entry.fees.modified.to_sat(), 20_000);
    assert_eq!(entry.fees.ancestor.to_sat(), 30_000);
    assert_eq!(entry.fees.descendant.to_sat(), 40_000);
}
