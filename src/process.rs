//! Windows process snapshots, PID-reuse-safe UTC start times, hidden commands,
//! same-user/session verification, and bounded descendant traversal.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

/// Win32 process creation flag that suppresses console window allocation.
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const TICKS_PER_SECOND: u64 = 10_000_000;
const SECONDS_PER_DAY: u64 = 86_400;
const DAYS_1601_TO_1970: i64 = 134_774;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRecord {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub executable_path: Option<String>,
    pub command_line: Option<String>,
    pub creation_time_100ns: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub created_100ns: u64,
    pub start_time_utc: String,
    pub executable_path: String,
}

#[derive(Debug, Clone, Default)]
pub struct SnapshotOptions {
    pub include_executable_path: bool,
    pub include_command_line: bool,
    pub include_creation_time: bool,
    /// Optional case-insensitive executable base names (e.g. `["app.exe"]`).
    pub names_ci: Option<Vec<String>>,
}

impl SnapshotOptions {
    pub fn names_only() -> Self {
        Self::default()
    }

    pub fn full_metadata() -> Self {
        Self {
            include_executable_path: true,
            include_command_line: true,
            include_creation_time: true,
            names_ci: None,
        }
    }
}

/// Builds a `std::process::Command` configured with `CREATE_NO_WINDOW` on Windows.
pub fn command_no_window<S: AsRef<OsStr>>(program: S) -> Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new(program);
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }
    #[cfg(not(windows))]
    {
        Command::new(program)
    }
}

/// Converts a Windows `FILETIME` (100-ns intervals since `1601-01-01T00:00:00Z`)
/// into a fixed-precision RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS.fffffffZ`).
///
/// Uses pure integer arithmetic (Howard Hinnant's civil-from-days algorithm) so
/// no external date/time crate is required. Returns `None` for `0` or years
/// outside `1601..=9999`.
pub fn filetime_100ns_to_utc_rfc3339(created_100ns: u64) -> Option<String> {
    if created_100ns == 0 {
        return None;
    }
    let total_secs = created_100ns / TICKS_PER_SECOND;
    let frac_100ns = created_100ns % TICKS_PER_SECOND;
    let days_since_1601 = i64::try_from(total_secs / SECONDS_PER_DAY).ok()?;
    let secs_of_day = total_secs % SECONDS_PER_DAY;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days_since_1601
        .checked_sub(DAYS_1601_TO_1970)?
        .checked_add(719_468)?;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).ok()?;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).ok()? + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    if !(1601..=9999).contains(&year) {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{frac_100ns:07}Z"
    ))
}

/// Normalizes a Windows path for case-insensitive comparison.
pub fn normalize_windows_path(raw: &str) -> String {
    let trimmed = raw.trim().replace('/', "\\");
    let stripped = trimmed
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| trimmed.strip_prefix(r"\\?\").map(ToOwned::to_owned))
        .unwrap_or(trimmed);
    stripped.trim_end_matches('\\').to_string()
}

/// Compares an observed process executable path against an expected path.
pub fn exe_path_matches(actual: &str, expected: &Path) -> bool {
    let left = normalize_windows_path(actual);
    let right = normalize_windows_path(&expected.to_string_lossy());
    !left.is_empty() && left.eq_ignore_ascii_case(&right)
}

/// Collects bounded descendant PIDs for `root_pid` using BFS, skipping cycles
/// and `exclude_pid`.
pub fn descendants_from_records(
    records: &[ProcessRecord],
    root_pid: u32,
    exclude_pid: u32,
    max_depth: usize,
    max_count: usize,
) -> Vec<u32> {
    if root_pid == 0 || max_depth == 0 || max_count == 0 {
        return Vec::new();
    }
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for rec in records {
        if rec.pid > 0 && rec.parent_pid > 0 {
            children.entry(rec.parent_pid).or_default().push(rec.pid);
        }
    }
    let mut out = Vec::new();
    let mut seen = HashSet::from([root_pid]);
    if exclude_pid > 0 {
        seen.insert(exclude_pid);
    }
    let mut queue = VecDeque::from([(root_pid, 0usize)]);
    while let Some((parent, depth)) = queue.pop_front() {
        if depth >= max_depth || out.len() >= max_count {
            break;
        }
        if let Some(kids) = children.get(&parent) {
            for &kid in kids {
                if seen.insert(kid) {
                    out.push(kid);
                    queue.push_back((kid, depth + 1));
                    if out.len() >= max_count {
                        break;
                    }
                }
            }
        }
    }
    out
}

pub fn process_tree_descendants(
    root_pid: u32,
    max_depth: usize,
    max_count: usize,
) -> Result<Vec<u32>> {
    let records = snapshot_processes(&SnapshotOptions::names_only())?;
    Ok(descendants_from_records(
        &records,
        root_pid,
        std::process::id(),
        max_depth,
        max_count,
    ))
}

pub fn snapshot_processes(options: &SnapshotOptions) -> Result<Vec<ProcessRecord>> {
    #[cfg(windows)]
    {
        win::snapshot_processes(options)
    }
    #[cfg(not(windows))]
    {
        let _ = options;
        anyhow::bail!("WIN_OPS_PROCESS_WINDOWS_ONLY")
    }
}

/// Inspects a running process by PID, returning its creation time and executable
/// path only if the process stayed alive throughout the entire query.
pub fn inspect_running_process(pid: u32) -> Result<Option<ProcessIdentity>> {
    #[cfg(windows)]
    {
        win::inspect_running_process(pid)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        anyhow::bail!("WIN_OPS_PROCESS_WINDOWS_ONLY")
    }
}

/// Returns the RFC 3339 UTC creation timestamp for a running process, or `Ok(None)`
/// if the PID does not exist, has exited, or cannot be opened for limited query.
pub fn process_start_time_utc(pid: u32) -> Result<Option<String>> {
    #[cfg(windows)]
    {
        win::process_start_time_utc(pid)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        anyhow::bail!("WIN_OPS_PROCESS_WINDOWS_ONLY")
    }
}

/// Returns `Ok(true)` only when `pid` is still alive and its `FILETIME` creation
/// stamp matches `expected_created_100ns` verbatim.
pub fn is_same_process_instance(pid: u32, expected_created_100ns: u64) -> Result<bool> {
    if pid == 0 || expected_created_100ns == 0 {
        return Ok(false);
    }
    Ok(inspect_running_process(pid)?
        .is_some_and(|identity| identity.created_100ns == expected_created_100ns))
}

/// Returns `Ok(true)` only when `pid` is still alive and its RFC 3339 UTC start
/// time equals `expected_utc`.
pub fn matches_process_start_time_utc(pid: u32, expected_utc: &str) -> Result<bool> {
    if pid == 0 || expected_utc.trim().is_empty() {
        return Ok(false);
    }
    Ok(process_start_time_utc(pid)?.as_deref() == Some(expected_utc.trim()))
}

pub fn query_process_executable_path(pid: u32) -> Result<Option<String>> {
    #[cfg(windows)]
    {
        win::query_process_executable_path(pid)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        anyhow::bail!("WIN_OPS_PROCESS_WINDOWS_ONLY")
    }
}

pub fn verify_same_user_and_session(pid: u32) -> Result<bool> {
    #[cfg(windows)]
    {
        win::verify_same_user_and_session(pid)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        anyhow::bail!("WIN_OPS_PROCESS_WINDOWS_ONLY")
    }
}

/// Returns the current Windows process user SID string (e.g. `S-1-5-21-...`).
pub fn current_user_sid() -> Result<String> {
    #[cfg(windows)]
    {
        win::current_user_sid()
    }
    #[cfg(not(windows))]
    {
        anyhow::bail!("WIN_OPS_PROCESS_WINDOWS_ONLY")
    }
}

pub fn terminate_pid(pid: u32, wait_timeout: Duration) -> Result<bool> {
    #[cfg(windows)]
    {
        win::terminate_pid(pid, wait_timeout)
    }
    #[cfg(not(windows))]
    {
        let _ = (pid, wait_timeout);
        anyhow::bail!("WIN_OPS_PROCESS_WINDOWS_ONLY")
    }
}

/// Terminates a process by PID and returns `Ok(true)` only if it signaled exit
/// within `wait_timeout`.
pub fn terminate_pid_and_wait(pid: u32, wait_timeout: Duration) -> Result<bool> {
    #[cfg(windows)]
    {
        win::terminate_pid_and_wait(pid, wait_timeout)
    }
    #[cfg(not(windows))]
    {
        let _ = (pid, wait_timeout);
        anyhow::bail!("WIN_OPS_PROCESS_WINDOWS_ONLY")
    }
}

/// Terminates `identity.pid` only after confirming on the same open process
/// handle that its creation timestamp still matches `identity.created_100ns`,
/// eliminating PID-reuse kill races.
pub fn terminate_pid_if_matches(
    identity: &ProcessIdentity,
    wait_timeout: Duration,
) -> Result<bool> {
    #[cfg(windows)]
    {
        win::terminate_pid_if_matches(identity, wait_timeout)
    }
    #[cfg(not(windows))]
    {
        let _ = (identity, wait_timeout);
        anyhow::bail!("WIN_OPS_PROCESS_WINDOWS_ONLY")
    }
}

#[cfg(windows)]
mod win {
    use super::{filetime_100ns_to_utc_rfc3339, ProcessIdentity, ProcessRecord, SnapshotOptions};
    use crate::win_util::{wide_ptr_to_string, OwnedHandle};
    use anyhow::{bail, ensure, Result};
    use std::ffi::{c_void, OsString};
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStringExt;
    use std::ptr::null_mut;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        GetLastError, LocalFree, ERROR_NO_MORE_FILES, FILETIME, HANDLE, INVALID_HANDLE_VALUE,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        EqualSid, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetProcessTimes, OpenProcess, OpenProcessToken,
        QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    #[link(name = "kernel32")]
    extern "system" {
        fn ProcessIdToSessionId(dw_process_id: u32, p_session_id: *mut u32) -> i32;
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            process: *mut c_void,
            kind: u32,
            buffer: *mut c_void,
            len: u32,
            written: *mut u32,
        ) -> i32;
    }

    fn open_query_handle(pid: u32) -> Option<OwnedHandle> {
        if pid == 0 {
            return None;
        }
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        (!raw.is_null()).then_some(OwnedHandle(raw))
    }

    fn is_alive(handle: HANDLE) -> bool {
        unsafe { WaitForSingleObject(handle, 0) == WAIT_TIMEOUT }
    }

    fn query_image_path(handle: HANDLE) -> Option<String> {
        let mut buf = vec![0u16; 32_768];
        let mut len = buf.len() as u32;
        if unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) } == 0
            || len == 0
        {
            return None;
        }
        Some(
            OsString::from_wide(&buf[..len as usize])
                .to_string_lossy()
                .into_owned(),
        )
    }

    fn query_creation_time(handle: HANDLE) -> Option<u64> {
        let zero = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut created, mut exit, mut kernel, mut user) = (zero, zero, zero, zero);
        if unsafe { GetProcessTimes(handle, &mut created, &mut exit, &mut kernel, &mut user) } == 0
        {
            return None;
        }
        Some((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
    }

    fn query_command_line(handle: HANDLE) -> Option<String> {
        #[repr(C)]
        struct UnicodeString {
            length: u16,
            capacity: u16,
            buffer: *const u16,
        }
        let mut buf = vec![0usize; 66_000 / size_of::<usize>()];
        let mut written = 0u32;
        let status = unsafe {
            NtQueryInformationProcess(
                handle,
                60,
                buf.as_mut_ptr().cast(),
                (buf.len() * size_of::<usize>()) as u32,
                &mut written,
            )
        };
        if status != 0
            || (written as usize) < size_of::<UnicodeString>()
            || (written as usize) > buf.len() * size_of::<usize>()
        {
            return None;
        }
        let raw = unsafe { &*buf.as_ptr().cast::<UnicodeString>() };
        let offset = (raw.buffer as usize).checked_sub(buf.as_ptr() as usize)?;
        if raw.length > raw.capacity
            || raw.length % 2 != 0
            || offset % 2 != 0
            || offset < size_of::<UnicodeString>()
            || offset > written as usize
            || usize::from(raw.length) > (written as usize) - offset
        {
            return None;
        }
        let units = unsafe {
            std::slice::from_raw_parts(
                buf.as_ptr().cast::<u16>().add(offset / 2),
                usize::from(raw.length / 2),
            )
        };
        String::from_utf16(units).ok()
    }

    pub(super) fn snapshot_processes(options: &SnapshotOptions) -> Result<Vec<ProcessRecord>> {
        let raw_snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        ensure!(
            raw_snap != INVALID_HANDLE_VALUE,
            "WIN_OPS_PROCESS_SNAPSHOT_FAILED"
        );
        let snap = OwnedHandle(raw_snap);
        let name_filter: Option<Vec<String>> = options
            .names_ci
            .as_ref()
            .map(|names| names.iter().map(|n| n.to_ascii_lowercase()).collect());
        let need_handle = options.include_executable_path
            || options.include_command_line
            || options.include_creation_time;

        let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut records = Vec::new();
        let mut ok = unsafe { Process32FirstW(snap.0, &mut entry) };
        while ok != 0 {
            let name_len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = OsString::from_wide(&entry.szExeFile[..name_len])
                .to_string_lossy()
                .into_owned();
            let matched = name_filter.as_ref().map_or(true, |list| {
                list.iter().any(|n| n == &name.to_ascii_lowercase())
            });
            if matched {
                let mut record = ProcessRecord {
                    pid: entry.th32ProcessID,
                    parent_pid: entry.th32ParentProcessID,
                    name,
                    executable_path: None,
                    command_line: None,
                    creation_time_100ns: None,
                };
                if need_handle && record.pid != 0 {
                    if let Some(handle) = open_query_handle(record.pid) {
                        if is_alive(handle.0) {
                            if options.include_executable_path {
                                record.executable_path = query_image_path(handle.0);
                            }
                            if options.include_creation_time {
                                record.creation_time_100ns = query_creation_time(handle.0);
                            }
                            if options.include_command_line {
                                record.command_line = query_command_line(handle.0);
                            }
                        }
                    }
                }
                records.push(record);
            }
            ok = unsafe { Process32NextW(snap.0, &mut entry) };
        }
        ensure!(
            unsafe { GetLastError() } == ERROR_NO_MORE_FILES,
            "WIN_OPS_PROCESS_SNAPSHOT_INCOMPLETE"
        );
        Ok(records)
    }

    pub(super) fn inspect_running_process(pid: u32) -> Result<Option<ProcessIdentity>> {
        let Some(handle) = open_query_handle(pid) else {
            return Ok(None);
        };
        if !is_alive(handle.0) {
            return Ok(None);
        }
        let created_100ns = query_creation_time(handle.0).filter(|&t| t > 0);
        let executable_path = query_image_path(handle.0).filter(|p| !p.is_empty());
        if !is_alive(handle.0) {
            return Ok(None);
        }
        let (Some(created_100ns), Some(executable_path)) = (created_100ns, executable_path) else {
            return Ok(None);
        };
        let Some(start_time_utc) = filetime_100ns_to_utc_rfc3339(created_100ns) else {
            return Ok(None);
        };
        Ok(Some(ProcessIdentity {
            pid,
            created_100ns,
            start_time_utc,
            executable_path,
        }))
    }

    pub(super) fn process_start_time_utc(pid: u32) -> Result<Option<String>> {
        let Some(handle) = open_query_handle(pid) else {
            return Ok(None);
        };
        if !is_alive(handle.0) {
            return Ok(None);
        }
        let created_100ns = query_creation_time(handle.0).filter(|&t| t > 0);
        if !is_alive(handle.0) {
            return Ok(None);
        }
        Ok(created_100ns.and_then(filetime_100ns_to_utc_rfc3339))
    }

    pub(super) fn query_process_executable_path(pid: u32) -> Result<Option<String>> {
        let Some(handle) = open_query_handle(pid) else {
            return Ok(None);
        };
        if !is_alive(handle.0) {
            return Ok(None);
        }
        Ok(query_image_path(handle.0))
    }

    fn token_user_sid_bytes(process_handle: HANDLE) -> Result<Vec<u8>> {
        let mut raw_token: HANDLE = null_mut();
        ensure!(
            unsafe { OpenProcessToken(process_handle, TOKEN_QUERY, &mut raw_token) } != 0,
            "WIN_OPS_TOKEN_OPEN_FAILED"
        );
        let token = OwnedHandle(raw_token);
        let mut needed = 0u32;
        unsafe {
            GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut needed);
        }
        ensure!(needed > 0, "WIN_OPS_TOKEN_SIZE_FAILED");
        let mut buf = vec![0u8; needed as usize];
        ensure!(
            unsafe {
                GetTokenInformation(
                    token.0,
                    TokenUser,
                    buf.as_mut_ptr().cast(),
                    needed,
                    &mut needed,
                )
            } != 0,
            "WIN_OPS_TOKEN_QUERY_FAILED"
        );
        Ok(buf)
    }

    pub(super) fn current_user_sid() -> Result<String> {
        let buf = token_user_sid_bytes(unsafe { GetCurrentProcess() })?;
        let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        let mut raw_sid: *mut u16 = null_mut();
        ensure!(
            unsafe { ConvertSidToStringSidW(user.User.Sid, &mut raw_sid) } != 0
                && !raw_sid.is_null(),
            "WIN_OPS_SID_CONVERT_FAILED"
        );
        let sid = wide_ptr_to_string(raw_sid);
        unsafe { LocalFree(raw_sid.cast()) };
        Ok(sid)
    }

    pub(super) fn verify_same_user_and_session(pid: u32) -> Result<bool> {
        let (mut peer_session, mut self_session) = (0u32, 0u32);
        let self_pid = unsafe { GetCurrentProcessId() };
        if unsafe { ProcessIdToSessionId(pid, &mut peer_session) } == 0
            || unsafe { ProcessIdToSessionId(self_pid, &mut self_session) } == 0
            || peer_session != self_session
        {
            return Ok(false);
        }
        let raw_peer = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if raw_peer.is_null() {
            return Ok(false);
        }
        let peer = OwnedHandle(raw_peer);
        let peer_buf = token_user_sid_bytes(peer.0)?;
        let self_buf = token_user_sid_bytes(unsafe { GetCurrentProcess() })?;
        let peer_user = unsafe { &*(peer_buf.as_ptr() as *const TOKEN_USER) };
        let self_user = unsafe { &*(self_buf.as_ptr() as *const TOKEN_USER) };
        Ok(unsafe { EqualSid(peer_user.User.Sid, self_user.User.Sid) } != 0)
    }

    pub(super) fn terminate_pid(pid: u32, wait_timeout: Duration) -> Result<bool> {
        if pid == 0 {
            bail!("WIN_OPS_TERMINATE_INVALID_PID");
        }
        let raw = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid) };
        if raw.is_null() {
            return Ok(false);
        }
        let handle = OwnedHandle(raw);
        if unsafe { WaitForSingleObject(handle.0, 0) } == WAIT_OBJECT_0 {
            return Ok(false);
        }
        if unsafe { TerminateProcess(handle.0, 1) } == 0 {
            if unsafe { WaitForSingleObject(handle.0, 0) } == WAIT_OBJECT_0 {
                return Ok(false);
            }
            bail!("WIN_OPS_TERMINATE_FAILED pid={pid}");
        }
        let ms = wait_timeout.as_millis().min(u32::MAX as u128) as u32;
        let _ = unsafe { WaitForSingleObject(handle.0, ms) };
        Ok(true)
    }

    pub(super) fn terminate_pid_and_wait(pid: u32, wait_timeout: Duration) -> Result<bool> {
        if pid == 0 {
            return Ok(false);
        }
        let raw = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid) };
        if raw.is_null() {
            return Ok(false);
        }
        let handle = OwnedHandle(raw);
        let _ = unsafe { TerminateProcess(handle.0, 1) };
        let ms = wait_timeout.as_millis().min(u32::MAX as u128) as u32;
        Ok(unsafe { WaitForSingleObject(handle.0, ms) } == WAIT_OBJECT_0)
    }

    pub(super) fn terminate_pid_if_matches(
        identity: &ProcessIdentity,
        wait_timeout: Duration,
    ) -> Result<bool> {
        if identity.pid == 0 || identity.created_100ns == 0 {
            return Ok(false);
        }
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
                0,
                identity.pid,
            )
        };
        if raw.is_null() {
            return Ok(false);
        }
        let handle = OwnedHandle(raw);
        if !is_alive(handle.0) {
            return Ok(false);
        }
        if query_creation_time(handle.0) != Some(identity.created_100ns) {
            return Ok(false);
        }
        if unsafe { TerminateProcess(handle.0, 1) } == 0 {
            return Ok(unsafe { WaitForSingleObject(handle.0, 0) } == WAIT_OBJECT_0);
        }
        let ms = wait_timeout.as_millis().min(u32::MAX as u128) as u32;
        Ok(unsafe { WaitForSingleObject(handle.0, ms) } == WAIT_OBJECT_0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_conversion_handles_epoch_leap_day_and_invalid_values() {
        assert_eq!(filetime_100ns_to_utc_rfc3339(0), None);
        assert_eq!(
            filetime_100ns_to_utc_rfc3339(116_444_736_000_000_000).as_deref(),
            Some("1970-01-01T00:00:00.0000000Z")
        );
        // 2024-02-29T12:34:56.7890123Z = 1_709_210_096s after Unix epoch.
        let leap = 116_444_736_000_000_000u64 + 1_709_210_096u64 * 10_000_000 + 7_890_123;
        assert_eq!(
            filetime_100ns_to_utc_rfc3339(leap).as_deref(),
            Some("2024-02-29T12:34:56.7890123Z")
        );
        assert_eq!(filetime_100ns_to_utc_rfc3339(u64::MAX), None);
    }

    #[test]
    fn descendants_and_path_normalization_handle_edge_cases() {
        let rec = |pid, parent_pid| ProcessRecord {
            pid,
            parent_pid,
            name: String::new(),
            executable_path: None,
            command_line: None,
            creation_time_100ns: None,
        };
        let records = vec![
            rec(10, 1),
            rec(20, 10),
            rec(21, 10),
            rec(30, 20),
            rec(10, 30),
            rec(99, 21),
        ];
        assert_eq!(
            descendants_from_records(&records, 10, 99, 2, 10),
            vec![20, 21, 30]
        );
        assert!(exe_path_matches(
            r"\\?\c:/Example/app.exe",
            Path::new(r"C:\Example\app.exe")
        ));
        assert!(!exe_path_matches(
            r"C:\Other\app.exe",
            Path::new(r"C:\Example\app.exe")
        ));
    }

    #[cfg(windows)]
    #[test]
    fn inspect_and_start_time_utc_match_current_process() {
        let me = std::process::id();
        let identity = inspect_running_process(me)
            .unwrap()
            .expect("current process identity");
        assert_eq!(identity.pid, me);
        assert!(identity.created_100ns > 0);
        assert_eq!(identity.start_time_utc.len(), 28);
        assert!(identity.start_time_utc.ends_with('Z'));
        assert!(is_same_process_instance(me, identity.created_100ns).unwrap());
        assert!(!is_same_process_instance(me, identity.created_100ns.wrapping_add(1)).unwrap());
        assert!(matches_process_start_time_utc(me, &identity.start_time_utc).unwrap());
        assert!(verify_same_user_and_session(me).unwrap());
        assert!(current_user_sid().unwrap().starts_with("S-1-"));
    }
}
