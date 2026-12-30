//! Zero-popup Windows native operations primitives.
//!
//! Provides mechanism-only helpers for:
//! - Race-free process inspection with RFC 3339 UTC start times (`process_start_time_utc`)
//!   to guard against Windows PID reuse false-aliveness.
//! - Hidden subprocess construction (`command_no_window` with `CREATE_NO_WINDOW`).
//! - Reparse-point / NTFS-junction safe file & directory deletion and atomic file writes.
//! - Native volume space and same-volume probes via Win32 APIs.
//!
//! Non-Windows targets compile cleanly and return explicit `WIN_OPS_*_WINDOWS_ONLY`
//! errors for Win32-only runtime calls.

pub mod filesystem;
pub mod process;
pub mod volume;

pub use filesystem::{
    atomic_write, atomic_write_new, ensure_no_reparse_ancestors, is_reparse_point,
    reject_reparse_target, safe_remove_dir_all, safe_remove_dir_all_with_policy, safe_remove_file,
    RemoveReport, ReparsePolicy,
};
pub use process::{
    command_no_window, current_user_sid, descendants_from_records, exe_path_matches,
    filetime_100ns_to_utc_rfc3339, inspect_running_process, is_same_process_instance,
    matches_process_start_time_utc, normalize_windows_path, process_start_time_utc,
    process_tree_descendants, query_process_executable_path, snapshot_processes, terminate_pid,
    terminate_pid_and_wait, terminate_pid_if_matches, verify_same_user_and_session,
    ProcessIdentity, ProcessRecord, SnapshotOptions, CREATE_NO_WINDOW,
};
pub use volume::{
    has_free_space, same_volume, volume_root_path, volume_space, volume_space_for_target,
    VolumeSpace,
};

#[cfg(windows)]
pub(crate) mod win_util {
    use anyhow::{Context, Result};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};

    pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

    pub struct OwnedHandle(pub HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub fn wide_null(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn wide_ptr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        unsafe {
            while *ptr.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
        }
    }

    /// Converts a path into a NUL-terminated UTF-16 Windows extended-length path
    /// (`\\?\...` or `\\?\UNC\...`) without double-prefixing.
    pub fn to_extended_wide_path(path: &Path) -> Result<Vec<u16>> {
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .context("WIN_OPS_ABSOLUTE_PATH_FAILED")?
                .join(path)
        };
        let mut units: Vec<u16> = absolute.as_os_str().encode_wide().collect();
        let already_extended =
            units.starts_with(&[b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16])
                || units.starts_with(&[b'\\' as u16, b'\\' as u16, b'.' as u16, b'\\' as u16]);
        if !already_extended {
            for unit in &mut units {
                if *unit == b'/' as u16 {
                    *unit = b'\\' as u16;
                }
            }
            let mut extended: Vec<u16> = r"\\?\".encode_utf16().collect();
            if units.starts_with(&[b'\\' as u16, b'\\' as u16]) {
                extended.extend("UNC\\".encode_utf16());
                extended.extend_from_slice(&units[2..]);
            } else {
                extended.extend_from_slice(&units);
            }
            units = extended;
        }
        units.push(0);
        Ok(units)
    }
}
