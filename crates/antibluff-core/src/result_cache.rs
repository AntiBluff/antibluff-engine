//! Two-tier result cache: a bounded in-memory map plus an on-disk redb file.
//!
//! Entries are opaque bytes (usually JSON). A deserialize failure is a miss, so a rules change
//! that alters the stored shape falls through to a fresh computation instead of returning garbage.
//!
//! redb takes an exclusive lock on the file, so only one handle can have it open. Every
//! `ResultCache` for the same path in this process shares that one handle. A file held by
//! another process is left untouched and this process caches in memory only.

mod disk;
mod sharded;
#[cfg(test)]
mod tests;

use dashmap::DashMap;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub use disk::default_cache_dir;
pub use sharded::ShardedResultCache;

const TABLE: redb::TableDefinition<&str, &[u8]> = redb::TableDefinition::new("entries");

struct Slot {
    bytes: Arc<Vec<u8>>,
    tick: AtomicU64,
}

/// Content-addressed blob cache shared by detection stages.
pub struct ResultCache {
    memory: DashMap<String, Slot>,
    memory_cap: usize,
    clock: AtomicU64,
    disk: Option<Arc<redb::Database>>,
}

impl ResultCache {
    /// Open `path` as a redb file, creating parent directories as needed. If the file cannot be
    /// opened, the cache still works in memory for this process.
    ///
    /// Opening a path this process already has open returns a cache backed by the same database.
    #[must_use]
    pub fn open(path: impl AsRef<Path>, memory_cap: usize) -> Self {
        let disk = disk::open_disk(path.as_ref());
        Self {
            memory: DashMap::new(),
            memory_cap: memory_cap.max(1),
            clock: AtomicU64::new(1),
            disk,
        }
    }

    /// False when entries live only in this process's memory and are lost when it exits.
    #[must_use]
    pub fn is_persistent(&self) -> bool {
        self.disk.is_some()
    }

    #[must_use]
    pub fn get_json<T: DeserializeOwned>(&self, key: &str) -> Option<T> {
        let bytes = self.get_bytes(key)?;
        match serde_json::from_slice(&bytes) {
            Ok(value) => Some(value),
            Err(_) => {
                self.remove(key);
                None
            }
        }
    }

    pub fn insert_json<T: Serialize>(&self, key: &str, value: &T) {
        if let Ok(bytes) = serde_json::to_vec(value) {
            self.insert_bytes(key, &bytes);
        }
    }

    fn get_bytes(&self, key: &str) -> Option<Arc<Vec<u8>>> {
        if let Some(slot) = self.memory.get(key) {
            slot.tick.store(
                self.clock.fetch_add(1, Ordering::Relaxed),
                Ordering::Relaxed,
            );
            return Some(Arc::clone(&slot.bytes));
        }
        let db = self.disk.as_ref()?;
        let txn = db.begin_read().ok()?;
        let table = txn.open_table(TABLE).ok()?;
        let guard = table.get(key).ok()??;
        let bytes = Arc::new(guard.value().to_vec());
        self.remember(key.to_string(), Arc::clone(&bytes));
        Some(bytes)
    }

    fn insert_bytes(&self, key: &str, bytes: &[u8]) {
        let stored = Arc::new(bytes.to_vec());
        self.remember(key.to_string(), stored);
        let Some(db) = self.disk.as_ref() else {
            return;
        };
        let Ok(write) = db.begin_write() else {
            return;
        };
        {
            let Ok(mut table) = write.open_table(TABLE) else {
                return;
            };
            if table.insert(key, bytes).is_err() {
                return;
            }
        }
        let _ = write.commit();
    }

    fn remember(&self, key: String, bytes: Arc<Vec<u8>>) {
        while self.memory.len() >= self.memory_cap {
            self.evict_one();
        }
        let tick = self.clock.fetch_add(1, Ordering::Relaxed);
        self.memory.insert(
            key,
            Slot {
                bytes,
                tick: AtomicU64::new(tick),
            },
        );
    }

    fn evict_one(&self) {
        let mut victim: Option<(String, u64)> = None;
        for entry in self.memory.iter() {
            let tick = entry.tick.load(Ordering::Relaxed);
            let replace = match &victim {
                Some((_, best)) => tick < *best,
                None => true,
            };
            if replace {
                victim = Some((entry.key().clone(), tick));
            }
        }
        if let Some((key, _)) = victim {
            self.memory.remove(&key);
        }
    }

    fn remove(&self, key: &str) {
        self.memory.remove(key);
        let Some(db) = self.disk.as_ref() else {
            return;
        };
        if let Ok(write) = db.begin_write() {
            if let Ok(mut table) = write.open_table(TABLE) {
                let _ = table.remove(key);
            }
            let _ = write.commit();
        }
    }
}
