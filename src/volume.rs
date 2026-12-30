//! Native Windows volume capacity and same-volume probes.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeSpace {
    pub available_bytes: u64,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

impl VolumeSpace {
    /// Returns bytes currently occupied on the volume.
    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.free_bytes)
    }

    /// Returns caller-available capacity as a fraction in `[0.0, 1.0]`.
    pub fn available_ratio(&self) -> f64 {
        if self.total_bytes == 0 {
            0.0
        } else {
            (self.available_bytes as f64 / self.total_bytes as f64).clamp(0.0, 1.0)
        }
    }

    /// Returns `true` if caller-available bytes meet or exceed `required_bytes`.
    pub fn has_available(&self, required_bytes: u64) -> bool {
        self.available_bytes >= required_bytes
    }
}

/// Queries free, available, and total bytes for an existing local or UNC path
/// using `GetDiskFreeSpaceExW`.
pub fn volume_space(path: &Path) -> Result<VolumeSpace> {
    #[cfg(windows)]
    {
        win::volume_space(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        bail!("WIN_OPS_VOLUME_WINDOWS_ONLY")
    }
}

/// Walks upward from `path` until an existing ancestor directory is found, then
/// queries its volume capacity. Ideal for pre-flight checks before creating a
/// new directory or worktree.
pub fn volume_space_for_target(path: &Path) -> Result<VolumeSpace> {
    let mut current = Some(path);
    while let Some(candidate) = current {
        if candidate.exists() {
            let probe = if candidate.is_file() {
                candidate.parent().unwrap_or(candidate)
            } else {
                candidate
            };
            return volume_space(probe);
        }
        current = candidate.parent().filter(|p| !p.as_os_str().is_empty());
    }
    bail!("WIN_OPS_VOLUME_ANCESTOR_NOT_FOUND path={}", path.display())
}

/// Convenience pre-flight check verifying `path`'s volume has at least
/// `required_bytes` available to the current caller.
pub fn has_free_space(path: &Path, required_bytes: u64) -> Result<bool> {
    Ok(volume_space_for_target(path)?.has_available(required_bytes))
}

/// Resolves the mount point / volume root path for `path` using
/// `GetVolumePathNameW`.
pub fn volume_root_path(path: &Path) -> Result<Option<PathBuf>> {
    #[cfg(windows)]
    {
        win::volume_root_path(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        bail!("WIN_OPS_VOLUME_WINDOWS_ONLY")
    }
}

/// Returns `Ok(true)` when both paths resolve to the same volume root
/// (case-insensitive comparison).
pub fn same_volume(a: &Path, b: &Path) -> Result<bool> {
    let (Some(root_a), Some(root_b)) = (volume_root_path(a)?, volume_root_path(b)?) else {
        return Ok(false);
    };
    let norm_a = crate::process::normalize_windows_path(&root_a.to_string_lossy());
    let norm_b = crate::process::normalize_windows_path(&root_b.to_string_lossy());
    Ok(!norm_a.is_empty() && norm_a.eq_ignore_ascii_case(&norm_b))
}

#[cfg(windows)]
mod win {
    use super::VolumeSpace;
    use crate::win_util::wide_null;
    use anyhow::{ensure, Result};
    use std::path::{Path, PathBuf};
    use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetVolumePathNameW};

    pub(super) fn volume_space(path: &Path) -> Result<VolumeSpace> {
        let wide = wide_null(&path.to_string_lossy());
        let (mut available, mut total, mut free) = (0u64, 0u64, 0u64);
        let ok =
            unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut available, &mut total, &mut free) };
        ensure!(ok != 0 && total > 0, "WIN_OPS_VOLUME_QUERY_FAILED");
        Ok(VolumeSpace {
            available_bytes: available,
            total_bytes: total,
            free_bytes: free,
        })
    }

    pub(super) fn volume_root_path(path: &Path) -> Result<Option<PathBuf>> {
        let probe = existing_probe_path(path);
        let wide = wide_null(&probe.to_string_lossy());
        let mut buf = vec![0u16; 1024];
        let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if ok == 0 {
            return Ok(None);
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        if len == 0 {
            return Ok(None);
        }
        Ok(Some(PathBuf::from(String::from_utf16_lossy(&buf[..len]))))
    }

    fn existing_probe_path(path: &Path) -> &Path {
        let mut current = Some(path);
        while let Some(candidate) = current {
            if candidate.exists() {
                return candidate;
            }
            current = candidate.parent().filter(|p| !p.as_os_str().is_empty());
        }
        path
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_space_helpers_compute_usage_and_ratio() {
        let space = VolumeSpace {
            available_bytes: 25,
            total_bytes: 100,
            free_bytes: 40,
        };
        assert_eq!(space.used_bytes(), 60);
        assert!((space.available_ratio() - 0.25).abs() < 1e-9);
        assert!(space.has_available(25));
        assert!(!space.has_available(26));
        assert_eq!(
            VolumeSpace {
                available_bytes: 0,
                total_bytes: 0,
                free_bytes: 0,
            }
            .available_ratio(),
            0.0
        );
    }

    #[cfg(windows)]
    #[test]
    fn volume_queries_succeed_for_temp_dir_and_future_child() {
        let temp = std::env::temp_dir();
        let space = volume_space(&temp).unwrap();
        assert!(space.total_bytes > 0);
        assert!(space.available_bytes <= space.total_bytes);
        let future = temp.join("nonexistent-win-ops-dir-probe").join("leaf");
        assert!(has_free_space(&future, 1).unwrap());
        let root = volume_root_path(&temp).unwrap().expect("volume root");
        assert!(!root.as_os_str().is_empty());
        assert!(same_volume(&temp, &future).unwrap());
    }
}
