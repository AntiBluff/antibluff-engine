//! Process-wide redb handle registry, on-disk opening, and default cache directory resolution.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, Weak};

#[derive(Default)]
struct OpenDatabases {
    by_path: HashMap<PathBuf, Weak<redb::Database>>,
    /// Paths already reported as held elsewhere, so the warning is logged once per process.
    reported_busy: HashSet<PathBuf>,
}

static OPEN_DATABASES: LazyLock<Mutex<OpenDatabases>> = LazyLock::new(Mutex::default);

pub(super) fn open_disk(path: &Path) -> Option<Arc<redb::Database>> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).ok()?;
    }
    let key = registry_key(path);
    let mut open = OPEN_DATABASES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(shared) = open.by_path.get(&key).and_then(Weak::upgrade) {
        return Some(shared);
    }
    open.by_path.retain(|_, db| db.strong_count() > 0);

    let db = match redb::Database::create(path) {
        Ok(db) => db,
        // Another process has the file open. It is in use, not broken: deleting it would leave
        // that process writing to an unlinked file and lose everything it stores.
        Err(redb::DatabaseError::DatabaseAlreadyOpen) => {
            if open.reported_busy.insert(key) {
                tracing::warn!(
                    "Cache file {} is open in another process; caching in memory only, results from this process will not be saved",
                    path.display()
                );
            }
            return None;
        }
        // Entries can be recomputed, so a file redb cannot read is replaced with a new one.
        Err(err) if is_unreadable_file(&err) => {
            tracing::warn!(
                "Cache file {} is not a readable cache database ({err}); replacing it",
                path.display()
            );
            let _ = std::fs::remove_file(path);
            redb::Database::create(path).ok()?
        }
        Err(err) => {
            tracing::warn!(
                "Cache file {} could not be opened ({err}); caching in memory only",
                path.display()
            );
            return None;
        }
    };
    let db = Arc::new(db);
    open.by_path.insert(key, Arc::downgrade(&db));
    Some(db)
}

/// True when the file's contents are the problem (corrupted, written by an older redb, or not a
/// redb file), as opposed to the file being locked or inaccessible.
fn is_unreadable_file(err: &redb::DatabaseError) -> bool {
    match err {
        redb::DatabaseError::UpgradeRequired(_) => true,
        redb::DatabaseError::Storage(redb::StorageError::Corrupted(_)) => true,
        redb::DatabaseError::Storage(redb::StorageError::Io(io)) => {
            io.kind() == std::io::ErrorKind::InvalidData
        }
        _ => false,
    }
}

/// Same key for every spelling of `path`. The file may not exist yet, so the parent directory
/// is resolved and the file name appended.
fn registry_key(path: &Path) -> PathBuf {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    match (std::fs::canonicalize(parent), path.file_name()) {
        (Ok(dir), Some(name)) => dir.join(name),
        _ => path.to_path_buf(),
    }
}

/// Directory detection stages use for on-disk caches. `ANTIBLUFF_CACHE_DIR` wins; otherwise the
/// OS cache dir, falling back to a temp directory when that is not writable.
#[must_use]
pub fn default_cache_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("ANTIBLUFF_CACHE_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let preferred = dirs::cache_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("antibluff")
        .join("artifacts");
    if std::fs::create_dir_all(&preferred).is_ok() {
        preferred
    } else {
        let fallback = std::env::temp_dir().join("antibluff").join("artifacts");
        let _ = std::fs::create_dir_all(&fallback);
        fallback
    }
}
