//! Append-friendly MWEB coin changeset for parallel persistence.
//!
//! Enabled with feature `persist`. Compatible with `bdk_file_store::Store`.

use alloc::collections::{BTreeMap, BTreeSet};

use bdk_core::Merge;
use serde::{Deserialize, Serialize};

use crate::coin_db::MwebCoin;

/// Delta applied to an [`crate::MwebCoinDatabase`].
///
/// - `coins`: upsert unspent entries by `output_id`
/// - `spent`: move those ids from unspent → spent (value is the coin at spend time)
///
/// - `restored`: ids whose earlier spend is undone (the spend never confirmed)
///
/// On merge conflict for the same id, `spent` wins over `coins` unless the
/// newer changeset lists the id in `restored`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeSet {
    /// Upsert unspent coins by output id.
    #[serde(default)]
    pub coins: BTreeMap<[u8; 32], MwebCoin>,
    /// Spent coin snapshots by output id.
    #[serde(default)]
    pub spent: BTreeMap<[u8; 32], MwebCoin>,
    /// Coins moved back from spent to unspent; their snapshot is in `coins`.
    #[serde(default)]
    pub restored: BTreeSet<[u8; 32]>,
    /// Next Core 24 internal change index after this delta. `None` means this
    /// delta does not move the counter. The stored value is the next index to
    /// allocate, and it is always `>= 2` once the wallet has created a Core 24
    /// change address.
    #[serde(default)]
    pub internal_next_change: Option<u32>,
}

impl Merge for ChangeSet {
    fn merge(&mut self, other: Self) {
        for id in &other.restored {
            self.spent.remove(id);
        }
        for (id, coin) in other.coins {
            if self.spent.contains_key(&id) {
                // Already spent in self; ignore a later unspent upsert for the same id.
                continue;
            }
            self.coins.insert(id, coin);
        }
        for (id, coin) in other.spent {
            self.coins.remove(&id);
            self.spent.insert(id, coin);
        }
        self.restored.extend(other.restored);
        let spent = &self.spent;
        self.restored.retain(|id| !spent.contains_key(id));
        self.internal_next_change = match (self.internal_next_change, other.internal_next_change) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, b) => b,
        };
    }

    fn is_empty(&self) -> bool {
        self.coins.is_empty()
            && self.spent.is_empty()
            && self.restored.is_empty()
            && self.internal_next_change.is_none()
    }
}

/// Bincode layout of `bdk_mweb_v2` changesets, before `spend_keychain`.
///
/// New stores use [`ChangeSet`] and magic `bdk_mweb_v3`. Load a v2 file with
/// this type, then [`ChangeSetV2::upgrade`].
#[cfg(feature = "persist")]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChangeSetV2 {
    /// Upsert unspent coins by output id.
    #[serde(default)]
    pub coins: BTreeMap<[u8; 32], MwebCoinV2>,
    /// Spent coin snapshots by output id.
    #[serde(default)]
    pub spent: BTreeMap<[u8; 32], MwebCoinV2>,
    /// Output ids whose spend was undone.
    #[serde(default)]
    pub restored: BTreeSet<[u8; 32]>,
}

/// Coin record written by `bdk_mweb_v2`.
#[cfg(feature = "persist")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MwebCoinV2 {
    /// Output id.
    pub output_id: [u8; 32],
    /// Output commitment.
    #[serde(with = "crate::serde_util::bytes33")]
    pub commitment: [u8; 33],
    /// Value in litoshis.
    pub amount: u64,
    /// Address index on the external spend key.
    pub address_index: u32,
    /// Output blind.
    pub blind: [u8; 32],
    /// Shared secret used to rewind the output.
    pub shared_secret: [u8; 32],
    /// Spend scalar, when the wallet can spend this coin.
    pub spend_key: Option<[u8; 32]>,
    /// Confirming block height, if known.
    #[serde(default)]
    pub block_height: Option<u32>,
    /// Created by a peg-in kernel.
    #[serde(default)]
    pub is_pegin: bool,
    /// Leaf index in the output PMMR, if known.
    #[serde(default)]
    pub leaf_index: Option<u64>,
}

#[cfg(feature = "persist")]
impl MwebCoinV2 {
    fn upgrade(self) -> crate::coin_db::MwebCoin {
        crate::coin_db::MwebCoin {
            output_id: self.output_id,
            commitment: self.commitment,
            amount: self.amount,
            address_index: self.address_index,
            blind: self.blind,
            shared_secret: self.shared_secret,
            spend_key: self.spend_key,
            block_height: self.block_height,
            is_pegin: self.is_pegin,
            leaf_index: self.leaf_index,
            spend_keychain: crate::keys::SpendKeychain::External,
        }
    }
}

#[cfg(feature = "persist")]
impl Merge for ChangeSetV2 {
    fn merge(&mut self, other: Self) {
        self.coins.extend(other.coins);
        self.spent.extend(other.spent);
        self.restored.extend(other.restored);
    }

    fn is_empty(&self) -> bool {
        self.coins.is_empty() && self.spent.is_empty() && self.restored.is_empty()
    }
}

#[cfg(feature = "persist")]
impl ChangeSetV2 {
    /// Coins become external (`…/1'`). The internal change counter is unset.
    pub fn upgrade(self) -> ChangeSet {
        ChangeSet {
            coins: self
                .coins
                .into_iter()
                .map(|(id, c)| (id, c.upgrade()))
                .collect(),
            spent: self
                .spent
                .into_iter()
                .map(|(id, c)| (id, c.upgrade()))
                .collect(),
            restored: self.restored,
            internal_next_change: None,
        }
    }
}

/// File-store magic for changesets that include `spend_keychain` and the
/// internal change counter.
pub const MWEB_STORE_MAGIC_V3: &[u8] = b"bdk_mweb_v3";
/// File-store magic for the previous coin layout. Decode with [`ChangeSetV2`].
pub const MWEB_STORE_MAGIC_V2: &[u8] = b"bdk_mweb_v2";

#[cfg(test)]
mod tests {
    use super::*;

    fn coin(id_byte: u8, amount: u64) -> MwebCoin {
        MwebCoin {
            output_id: [id_byte; 32],
            commitment: [1; 33],
            amount,
            address_index: 0,
            blind: [2; 32],
            shared_secret: [3; 32],
            spend_key: Some([4; 32]),
            block_height: None,
            is_pegin: false,
            leaf_index: None,
            spend_keychain: crate::keys::SpendKeychain::External,
        }
    }

    #[test]
    fn merge_spent_wins_over_coins() {
        let mut a = ChangeSet::default();
        a.coins.insert([1; 32], coin(1, 100));

        let mut b = ChangeSet::default();
        b.spent.insert([1; 32], coin(1, 100));

        a.merge(b);
        assert!(a.coins.is_empty());
        assert!(a.spent.contains_key(&[1; 32]));
    }

    #[test]
    fn merge_ignores_coin_after_spent_in_self() {
        let mut a = ChangeSet::default();
        a.spent.insert([1; 32], coin(1, 100));

        let mut b = ChangeSet::default();
        b.coins.insert([1; 32], coin(1, 200));

        a.merge(b);
        assert!(a.coins.is_empty());
        assert_eq!(a.spent[&[1; 32]].amount, 100);
    }

    #[test]
    fn merge_restored_undoes_an_earlier_spend() {
        let mut a = ChangeSet::default();
        a.spent.insert([1; 32], coin(1, 100));

        let mut b = ChangeSet::default();
        b.coins.insert([1; 32], coin(1, 100));
        b.restored.insert([1; 32]);

        a.merge(b);
        assert!(a.spent.is_empty());
        assert_eq!(a.coins[&[1; 32]].amount, 100);

        let mut c = ChangeSet::default();
        c.spent.insert([1; 32], coin(1, 100));
        a.merge(c);
        assert!(a.coins.is_empty());
        assert!(
            a.restored.is_empty(),
            "a later spend supersedes the restore"
        );
    }
}
