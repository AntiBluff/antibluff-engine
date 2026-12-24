//! Deterministic key-sharded wrapper around [`ResultCache`].
//!
//! Each shard is backed by its own `redb` database file (`<prefix>-shard-XX.redb`),
//! allowing parallel writers in a multi-worker batch run to commit concurrently without
//! serializing on a single `redb` write transaction lock. When `shards <= 1`, this
//! opens `<prefix>.redb` directly so single-file layouts remain fully compatible.

use super::ResultCache;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::path::Path;

/// A fixed-shard pool of [`ResultCache`] instances routed by deterministic key hash.
pub struct ShardedResultCache {
    shards: Vec<ResultCache>,
}

impl ShardedResultCache {
    /// Open `shards` independent cache files under `dir` with file prefix `prefix`.
    ///
    /// - `shards <= 1`: opens `dir/{prefix}.redb`.
    /// - `shards > 1`: opens `dir/{prefix}-shard-00.redb`, `dir/{prefix}-shard-01.redb`, ...
    #[must_use]
    pub fn open(
        dir: impl AsRef<Path>,
        prefix: &str,
        shards: usize,
        total_memory_cap: usize,
    ) -> Self {
        let dir = dir.as_ref();
        let shard_count = shards.max(1);
        let per_shard_cap = (total_memory_cap / shard_count).max(1);
        let opened = if shard_count == 1 {
            vec![ResultCache::open(
                dir.join(format!("{prefix}.redb")),
                per_shard_cap,
            )]
        } else {
            (0..shard_count)
                .map(|idx| {
                    ResultCache::open(
                        dir.join(format!("{prefix}-shard-{idx:02}.redb")),
                        per_shard_cap,
                    )
                })
                .collect()
        };
        Self { shards: opened }
    }

    #[must_use]
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// True when every shard has a persistent on-disk `redb` database handle.
    #[must_use]
    pub fn is_persistent(&self) -> bool {
        self.shards.iter().all(ResultCache::is_persistent)
    }

    #[must_use]
    pub fn get_json<T: DeserializeOwned>(&self, key: &str) -> Option<T> {
        self.shard_for(key).get_json(key)
    }

    pub fn insert_json<T: Serialize>(&self, key: &str, value: &T) {
        self.shard_for(key).insert_json(key, value);
    }

    fn shard_for(&self, key: &str) -> &ResultCache {
        let idx = (fnv1a64(key.as_bytes()) as usize) % self.shards.len();
        &self.shards[idx]
    }
}

/// Stable 64-bit FNV-1a hash for deterministic cross-run shard routing.
fn fnv1a64(bytes: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}
