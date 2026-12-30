//! Reparse-point-safe filesystem deletion and atomic file writes.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, Metadata, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(windows)]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Policy controlling how directory removal handles symlinks, NTFS junctions,
/// and other reparse points.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReparsePolicy {
    /// Fail closed with `WIN_OPS_REPARSE_POINT_REJECTED` before deleting any
    /// entry when the target or any descendant is a reparse point.
    #[default]
    Reject,
    /// Unlink the symlink/junction entry itself without traversing into its
    /// target directory or file.
    UnlinkLink,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveReport {
    pub removed_files: usize,
    pub removed_dirs: usize,
    pub unlinked_reparse_points: usize,
}

fn is_reparse_metadata(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use crate::win_util::FILE_ATTRIBUTE_REPARSE_POINT;
        use std::os::windows::fs::MetadataExt;
        metadata.file_type().is_symlink()
            || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

/// Returns `Ok(true)` if `path` exists and is a symlink, NTFS junction, or
/// other reparse point; returns `Ok(false)` when missing or ordinary.
pub fn is_reparse_point(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(is_reparse_metadata(&meta)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => {
            Err(err).with_context(|| format!("WIN_OPS_METADATA_FAILED path={}", path.display()))
        }
    }
}

/// Rejects an existing symlink, NTFS junction, or reparse point at `path`.
/// Missing paths are permitted.
pub fn reject_reparse_target(path: &Path) -> Result<()> {
    if is_reparse_point(path)? {
        bail!("WIN_OPS_REPARSE_POINT_REJECTED path={}", path.display());
    }
    Ok(())
}

/// Walks `path` and its existing ancestors (stopping inclusively at `stop_at`
/// when provided) and fails if any component is a symlink or reparse point.
pub fn ensure_no_reparse_ancestors(path: &Path, stop_at: Option<&Path>) -> Result<()> {
    let mut current = Some(path);
    while let Some(candidate) = current {
        reject_reparse_target(candidate)?;
        if stop_at.is_some_and(|root| candidate == root) {
            break;
        }
        current = candidate.parent();
    }
    Ok(())
}

fn unlink_reparse_entry(path: &Path, metadata: &Metadata) -> Result<()> {
    #[cfg(windows)]
    let is_dir_reparse = {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
        (metadata.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0
    };
    #[cfg(not(windows))]
    let is_dir_reparse = metadata.is_dir();

    let result = if is_dir_reparse {
        fs::remove_dir(path)
    } else {
        fs::remove_file(path)
    };
    result.with_context(|| format!("WIN_OPS_UNLINK_REPARSE_FAILED path={}", path.display()))
}

/// Removes a single ordinary file without following symlinks or reparse points.
/// Returns `Ok(false)` if the path does not exist.
pub fn safe_remove_file(path: &Path) -> Result<bool> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("WIN_OPS_METADATA_FAILED path={}", path.display()));
        }
    };
    if is_reparse_metadata(&metadata) {
        bail!("WIN_OPS_REPARSE_POINT_REJECTED path={}", path.display());
    }
    if metadata.is_dir() {
        bail!("WIN_OPS_EXPECTED_FILE path={}", path.display());
    }
    fs::remove_file(path)
        .with_context(|| format!("WIN_OPS_REMOVE_FILE_FAILED path={}", path.display()))?;
    Ok(true)
}

/// Strictly removes a directory tree without following symlinks or NTFS
/// junctions. Fails closed before deleting any entry if any reparse point is
/// found anywhere under `path`.
pub fn safe_remove_dir_all(path: &Path) -> Result<bool> {
    let report = safe_remove_dir_all_with_policy(path, ReparsePolicy::Reject)?;
    Ok(report.removed_files > 0 || report.removed_dirs > 0 || report.unlinked_reparse_points > 0)
}

/// Removes a directory tree iteratively according to `policy`.
///
/// Under `ReparsePolicy::Reject`, a pre-flight scan rejects any reparse point
/// before modifying the tree. Under `ReparsePolicy::UnlinkLink`, symlink or
/// junction entries are unlinked directly without descending into their targets.
pub fn safe_remove_dir_all_with_policy(path: &Path, policy: ReparsePolicy) -> Result<RemoveReport> {
    let root_meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(RemoveReport::default()),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("WIN_OPS_METADATA_FAILED path={}", path.display()));
        }
    };
    if is_reparse_metadata(&root_meta) {
        return match policy {
            ReparsePolicy::Reject => {
                bail!("WIN_OPS_REPARSE_POINT_REJECTED path={}", path.display())
            }
            ReparsePolicy::UnlinkLink => {
                unlink_reparse_entry(path, &root_meta)?;
                Ok(RemoveReport {
                    unlinked_reparse_points: 1,
                    ..RemoveReport::default()
                })
            }
        };
    }
    if !root_meta.is_dir() {
        bail!("WIN_OPS_EXPECTED_DIRECTORY path={}", path.display());
    }
    if policy == ReparsePolicy::Reject {
        reject_reparse_descendants(path)?;
    }

    let mut report = RemoveReport::default();
    let mut stack = vec![(path.to_path_buf(), false)];
    while let Some((dir, expanded)) = stack.pop() {
        if expanded {
            fs::remove_dir(&dir)
                .with_context(|| format!("WIN_OPS_REMOVE_DIR_FAILED path={}", dir.display()))?;
            report.removed_dirs += 1;
            continue;
        }
        stack.push((dir.clone(), true));
        let entries = fs::read_dir(&dir)
            .with_context(|| format!("WIN_OPS_READ_DIR_FAILED path={}", dir.display()))?;
        for entry in entries {
            let entry =
                entry.with_context(|| format!("WIN_OPS_READ_DIR_FAILED path={}", dir.display()))?;
            let child = entry.path();
            let meta = fs::symlink_metadata(&child)
                .with_context(|| format!("WIN_OPS_METADATA_FAILED path={}", child.display()))?;
            if is_reparse_metadata(&meta) {
                if policy == ReparsePolicy::Reject {
                    bail!("WIN_OPS_REPARSE_POINT_REJECTED path={}", child.display());
                }
                unlink_reparse_entry(&child, &meta)?;
                report.unlinked_reparse_points += 1;
            } else if meta.is_dir() {
                stack.push((child, false));
            } else {
                fs::remove_file(&child).with_context(|| {
                    format!("WIN_OPS_REMOVE_FILE_FAILED path={}", child.display())
                })?;
                report.removed_files += 1;
            }
        }
    }
    Ok(report)
}

fn reject_reparse_descendants(root: &Path) -> Result<()> {
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let entries = fs::read_dir(&dir)
            .with_context(|| format!("WIN_OPS_READ_DIR_FAILED path={}", dir.display()))?;
        for entry in entries {
            let entry =
                entry.with_context(|| format!("WIN_OPS_READ_DIR_FAILED path={}", dir.display()))?;
            let child = entry.path();
            let meta = fs::symlink_metadata(&child)
                .with_context(|| format!("WIN_OPS_METADATA_FAILED path={}", child.display()))?;
            if is_reparse_metadata(&meta) {
                bail!("WIN_OPS_REPARSE_POINT_REJECTED path={}", child.display());
            }
            if meta.is_dir() {
                pending.push(child);
            }
        }
    }
    Ok(())
}

/// Atomically writes `contents` to `path` via a sibling temporary file,
/// `sync_all`, and atomic replace (`MoveFileExW` on Windows with extended
/// `\\?\` long-path support).
pub fn atomic_write(path: &Path, contents: &[u8]) -> Result<()> {
    write_via_temporary(path, contents, replace)
}

/// Atomically installs `contents` at `path` only when `path` does not exist.
pub fn atomic_write_new(path: &Path, contents: &[u8]) -> Result<()> {
    write_via_temporary(path, contents, install_new)
}

fn write_via_temporary(
    path: &Path,
    contents: &[u8],
    commit: fn(&Path, &Path) -> Result<()>,
) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow::anyhow!("WIN_OPS_ATOMIC_NO_PARENT path={}", path.display()))?;
    fs::create_dir_all(parent)
        .with_context(|| format!("WIN_OPS_CREATE_DIR_FAILED path={}", parent.display()))?;
    reject_reparse_target(path)?;

    let temporary = temporary_path(path);
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .with_context(|| format!("WIN_OPS_TEMP_CREATE_FAILED path={}", temporary.display()))?;
        file.write_all(contents)
            .with_context(|| format!("WIN_OPS_TEMP_WRITE_FAILED path={}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("WIN_OPS_TEMP_SYNC_FAILED path={}", temporary.display()))?;
        drop(file);
        commit(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn unique_suffix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{}-{nanos}-{seq}", std::process::id())
}

fn temporary_path(path: &Path) -> PathBuf {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("win-ops-state");
    path.with_file_name(format!(".{file_name}.tmp-{}", unique_suffix()))
}

#[cfg(windows)]
fn replace(source: &Path, target: &Path) -> Result<()> {
    move_file_with_wait(source, target, true, std::thread::sleep)
}

#[cfg(windows)]
fn install_new(source: &Path, target: &Path) -> Result<()> {
    move_file_with_wait(source, target, false, std::thread::sleep)
}

#[cfg(windows)]
fn move_file_with_wait(
    source_path: &Path,
    target_path: &Path,
    replace_existing: bool,
    mut wait: impl FnMut(Duration),
) -> Result<()> {
    use crate::win_util::to_extended_wide_path;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let source = to_extended_wide_path(source_path)?;
    let target = to_extended_wide_path(target_path)?;
    let flags = MOVEFILE_WRITE_THROUGH
        | if replace_existing {
            MOVEFILE_REPLACE_EXISTING
        } else {
            0
        };
    let mut attempt = 0u32;
    loop {
        reject_reparse_target(target_path)?;
        if unsafe { MoveFileExW(source.as_ptr(), target.as_ptr(), flags) } != 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        let existing = fs::symlink_metadata(target_path).ok();
        let immutable_target = existing
            .as_ref()
            .is_some_and(|m| m.is_dir() || m.permissions().readonly() || !replace_existing);
        if !immutable_target {
            if let Some(delay) = rename_retry_delay(&error, attempt) {
                attempt += 1;
                wait(delay);
                continue;
            }
        }
        return Err(error).context(if replace_existing {
            "WIN_OPS_ATOMIC_REPLACE_FAILED"
        } else {
            "WIN_OPS_ATOMIC_CREATE_NEW_FAILED"
        });
    }
}

#[cfg(windows)]
fn rename_retry_delay(error: &std::io::Error, attempt: u32) -> Option<Duration> {
    (attempt < 6 && matches!(error.raw_os_error(), Some(5 | 32 | 33)))
        .then(|| Duration::from_millis(10 << attempt))
}

#[cfg(not(windows))]
fn replace(source: &Path, target: &Path) -> Result<()> {
    fs::rename(source, target)
        .with_context(|| format!("WIN_OPS_ATOMIC_REPLACE_FAILED path={}", target.display()))
}

#[cfg(not(windows))]
fn install_new(source: &Path, target: &Path) -> Result<()> {
    fs::hard_link(source, target)
        .with_context(|| format!("WIN_OPS_ATOMIC_CREATE_NEW_FAILED path={}", target.display()))?;
    let _ = fs::remove_file(source);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_new_never_replaces_existing_file() {
        let root = std::env::temp_dir().join(format!("win-ops-atomic-{}", unique_suffix()));
        let path = root.join("owner.json");
        atomic_write_new(&path, b"first").unwrap();
        let err = atomic_write_new(&path, b"second").unwrap_err();
        assert!(err.to_string().contains("WIN_OPS_ATOMIC_CREATE_NEW_FAILED"));
        assert_eq!(fs::read(&path).unwrap(), b"first");
        assert!(safe_remove_dir_all(&root).unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn atomic_write_and_safe_remove_handle_long_unicode_paths() {
        let root = std::env::temp_dir().join(format!("win-ops-long-{}", unique_suffix()));
        let mut parent = root.clone();
        for idx in 0..8 {
            parent = parent.join(format!("nested_unicode_αβγ_éèê_{idx}_0123456789abcdef"));
        }
        fs::create_dir_all(&parent).unwrap();
        let path = parent.join("state.json");
        assert!(temporary_path(&path).as_os_str().len() > 260);
        atomic_write(&path, b"v1").unwrap();
        atomic_write(&path, b"v2").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"v2");
        assert!(safe_remove_dir_all(&root).unwrap());
        assert!(!root.exists());
    }

    #[cfg(windows)]
    #[test]
    fn reparse_policy_rejects_and_unlinks_ntfs_junction_without_touching_target() {
        let root = std::env::temp_dir().join(format!("win-ops-junction-{}", unique_suffix()));
        let target = root.join("target");
        let keep = target.join("keep.txt");
        let tree = root.join("tree");
        let sibling = tree.join("sibling.txt");
        let link = tree.join("link");
        fs::create_dir_all(&target).unwrap();
        fs::create_dir_all(&tree).unwrap();
        fs::write(&keep, b"preserve").unwrap();
        fs::write(&sibling, b"sibling").unwrap();

        let output = crate::process::command_no_window("cmd.exe")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "mklink /J failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(is_reparse_point(&link).unwrap());

        let err = safe_remove_dir_all_with_policy(&tree, ReparsePolicy::Reject).unwrap_err();
        assert!(err.to_string().contains("WIN_OPS_REPARSE_POINT_REJECTED"));
        assert!(sibling.exists());
        assert!(keep.exists());
        assert!(is_reparse_point(&link).unwrap());

        let report = safe_remove_dir_all_with_policy(&tree, ReparsePolicy::UnlinkLink).unwrap();
        assert_eq!(report.unlinked_reparse_points, 1);
        assert_eq!(report.removed_files, 1);
        assert_eq!(report.removed_dirs, 1);
        assert!(!tree.exists());
        assert!(!is_reparse_point(&link).unwrap());
        assert_eq!(fs::read(&keep).unwrap(), b"preserve");

        assert!(safe_remove_dir_all(&root).unwrap());
        assert!(!root.exists());
    }
}
