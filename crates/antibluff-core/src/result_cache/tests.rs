use super::{ResultCache, ShardedResultCache, TABLE};
use std::path::Path;

#[cfg(unix)]
fn file_id(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).expect("cache file exists").ino()
}

#[cfg(not(unix))]
fn file_id(path: &Path) -> u64 {
    std::fs::metadata(path).expect("cache file exists");
    0
}

#[test]
fn entries_survive_closing_and_reopening() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.redb");
    {
        let cache = ResultCache::open(&path, 8);
        assert!(cache.is_persistent());
        cache.insert_json("key", &41u32);
    }
    let reopened = ResultCache::open(&path, 8);
    assert_eq!(reopened.get_json::<u32>("key"), Some(41));
}

/// A stage that opens its cache a second time (the release-diff triage analyzer, the LLM
/// auditor's `set_cache_dir`) must get the same database, not a fresh file in its place.
#[test]
fn second_open_of_a_path_shares_the_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.redb");
    let first = ResultCache::open(&path, 8);
    first.insert_json("from-first", &1u32);
    let original_file = file_id(&path);

    // A different spelling of the same path.
    let second = ResultCache::open(dir.path().join(".").join("cache.redb"), 8);
    assert!(second.is_persistent());
    assert_eq!(second.get_json::<u32>("from-first"), Some(1));
    second.insert_json("from-second", &2u32);
    assert_eq!(file_id(&path), original_file, "cache file was replaced");

    // The first handle is still writing to the file on disk.
    first.insert_json("after-second-open", &3u32);
    drop(first);
    drop(second);
    let reopened = ResultCache::open(&path, 8);
    assert_eq!(reopened.get_json::<u32>("from-first"), Some(1));
    assert_eq!(reopened.get_json::<u32>("from-second"), Some(2));
    assert_eq!(reopened.get_json::<u32>("after-second-open"), Some(3));
}

/// A handle opened outside the registry holds redb's file lock the way another process
/// (the service while the CLI or a test run starts) does.
#[test]
fn file_held_elsewhere_is_left_intact() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.redb");
    let holder = redb::Database::create(&path).unwrap();
    let write = holder.begin_write().unwrap();
    write
        .open_table(TABLE)
        .unwrap()
        .insert("held", b"7".as_slice())
        .unwrap();
    write.commit().unwrap();
    let original_file = file_id(&path);

    let cache = ResultCache::open(&path, 8);
    assert!(!cache.is_persistent());
    cache.insert_json("memory-only", &9u32);
    assert_eq!(cache.get_json::<u32>("memory-only"), Some(9));
    assert_eq!(file_id(&path), original_file, "cache file was replaced");
    drop(cache);

    // The holder's file is the one on disk and keeps its entries.
    let write = holder.begin_write().unwrap();
    write
        .open_table(TABLE)
        .unwrap()
        .insert("held-later", b"8".as_slice())
        .unwrap();
    write.commit().unwrap();
    drop(holder);
    let reopened = ResultCache::open(&path, 8);
    assert!(reopened.is_persistent());
    assert_eq!(reopened.get_json::<u32>("held"), Some(7));
    assert_eq!(reopened.get_json::<u32>("held-later"), Some(8));
    assert_eq!(reopened.get_json::<u32>("memory-only"), None);
}

#[test]
fn unreadable_file_is_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.redb");
    std::fs::write(&path, vec![0x5a; 16 * 1024]).unwrap();

    let cache = ResultCache::open(&path, 8);
    assert!(cache.is_persistent());
    cache.insert_json("key", &5u32);
    drop(cache);
    let reopened = ResultCache::open(&path, 8);
    assert_eq!(reopened.get_json::<u32>("key"), Some(5));
}

#[test]
fn sharded_cache_single_shard_matches_single_file_layout() {
    let dir = tempfile::tempdir().unwrap();
    let cache = ShardedResultCache::open(dir.path(), "report-cache", 1, 64);
    assert_eq!(cache.shard_count(), 1);
    assert!(cache.is_persistent());
    cache.insert_json("pkg-a", &101u32);
    drop(cache);

    assert!(dir.path().join("report-cache.redb").exists());
    let single = ResultCache::open(dir.path().join("report-cache.redb"), 64);
    assert_eq!(single.get_json::<u32>("pkg-a"), Some(101));
}

#[test]
fn sharded_cache_routes_deterministically_and_handles_concurrent_writes() {
    let dir = tempfile::tempdir().unwrap();
    {
        let cache =
            std::sync::Arc::new(ShardedResultCache::open(dir.path(), "report-cache", 4, 256));
        assert_eq!(cache.shard_count(), 4);
        assert!(cache.is_persistent());

        let handles: Vec<_> = (0..4)
            .map(|worker| {
                let cache = std::sync::Arc::clone(&cache);
                std::thread::spawn(move || {
                    for i in 0..25u32 {
                        let key = format!("worker-{worker}-item-{i}");
                        cache.insert_json(&key, &(worker * 100 + i));
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
    }

    for idx in 0..4 {
        assert!(dir
            .path()
            .join(format!("report-cache-shard-{idx:02}.redb"))
            .exists());
    }

    let reopened = ShardedResultCache::open(dir.path(), "report-cache", 4, 256);
    for worker in 0..4u32 {
        for i in 0..25u32 {
            let key = format!("worker-{worker}-item-{i}");
            assert_eq!(reopened.get_json::<u32>(&key), Some(worker * 100 + i));
        }
    }
}
