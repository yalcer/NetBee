// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Crash-safe atomic file persistence helpers for flash/SD-card longevity.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Resolves symlinks when `path` already exists as a symlink so atomic
/// temp+rename updates the real target file instead of replacing the symlink.
fn resolve_target_path(path: &Path) -> PathBuf {
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        if let Ok(real) = fs::canonicalize(path) {
            return real;
        }
    }
    path.to_path_buf()
}

/// Atomically writes `data` to `path` via a unique sibling temporary file,
/// setting initial permissions at creation time (`O_EXCL`) and fsyncing both
/// the file contents and the parent directory before finalizing the rename.
///
/// Ensures power loss on Raspberry Pi SD cards cannot leave truncated JSON
/// configs or lease tables behind, and prevents concurrent-thread temp-file
/// collisions or world-readable TOCTOU windows.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let target_buf = resolve_target_path(path);
    let target = target_buf.as_path();

    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid target path"))?;
    let pid = std::process::id();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = target.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp_path)?;
    // Re-apply explicit mode so process umask cannot weaken e.g. 0644 when desired,
    // while secret 0600 files were already created with <= 0600 from inception.
    if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = file.write_all(data).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
    Ok(())
}

/// Applies strict Unix permissions (`0600` for root-only control sockets).
pub fn chmod_path(path: &Path, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn atomic_write_creates_and_replaces_with_mode() {
        let dir = std::env::temp_dir().join(format!("netbee_atomic_{}", std::process::id()));
        let target = dir.join("config.json");
        write_atomic(&target, b"{\"v\":1}\n", 0o600).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"{\"v\":1}\n");
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o600);

        write_atomic(&target, b"{\"v\":2}\n", 0o644).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"{\"v\":2}\n");
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o644);

        // Symlink preservation test (e.g., /etc/netbee -> /data/persist/...)
        let link = dir.join("config.link.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        write_atomic(&link, b"{\"v\":3}\n", 0o600).unwrap();
        assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&target).unwrap(), b"{\"v\":3}\n");

        let _ = fs::remove_dir_all(&dir);
    }
}
