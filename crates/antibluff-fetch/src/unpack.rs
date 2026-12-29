//! Archive unpacking: Zip-Slip/tar sanitization, nested archives, password-protected
//! dataset zips, and the npm integrity cache.

mod index;
mod nested;
mod tar_gz;
mod zip_archive;

use sha2::{Digest, Sha256};
use std::path::{Component, Path, PathBuf};

pub(crate) use index::{find_npm_extract_by_integrity, remember_npm_extract};
pub use nested::unpack_nested_archives;
pub use tar_gz::{safe_unpack_tar_gz, safe_unpack_tar_gz_with_limit};
pub use zip_archive::{
    safe_unpack_zip, safe_unpack_zip_with_candidates, safe_unpack_zip_with_candidates_and_limit,
};

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Sanitize a relative archive entry path to prevent Zip-Slip / Tar path traversal.
pub fn sanitize_relative_path(path: &Path) -> Option<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if clean.as_os_str().is_empty() {
        None
    } else {
        Some(clean)
    }
}
