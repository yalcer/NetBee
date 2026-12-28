// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Crash-safe atomic file persistence helpers for flash/SD-card longevity.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Atomically writes `data` to `path` via a sibling temporary file, fsyncing
/// both the file contents and the parent directory before finalizing the rename.
///
/// Ensures power loss on Raspberry Pi SD cards cannot leave truncated JSON
/// configs or lease tables behind.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid target path"))?;
    let pid = std::process::id();
    let tmp_path = path.with_file_name(format!(".{file_name}.{pid}.tmp"));

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)?;
    if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = file.write_all(data).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Some(parent) = path.parent() {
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
        let _ = fs::remove_dir_all(&dir);
    }
}
