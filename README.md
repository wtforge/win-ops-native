English | [简体中文](./README.zh-CN.md)

# win-ops-native

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![MSRV: 1.78](https://img.shields.io/badge/MSRV-1.78-orange.svg)](Cargo.toml)

Zero-popup Windows native operations primitives for Rust automation tools, build agents, and worktree supervisors.

- **Repository**: [https://github.com/wtforge/win-ops-native](https://github.com/wtforge/win-ops-native) *(private incubation pending final Clean-Room review)*
- **Origin**: Open-source Windows native primitives extracted from **Yilong Studio** (by Elon Qian)
- **License**: `MIT OR Apache-2.0`
- **Toolkit**: Part of the **`wtforge`** open-source engineering suite

---

## Why `win-ops-native`?

Windows automation tools routinely suffer from four failure modes:

1. **Console flash popups** when spawning helper processes (instead of passing `CREATE_NO_WINDOW`).
2. **PID-reuse false-aliveness** when tracking long-lived workers by bare `u32` PID without verifying process start time.
3. **Reparse-point / NTFS junction traversal** where naive recursive deletion walks through a junction and destroys files outside the target directory.
4. **Slow or brittle shell calls** for basic volume capacity and same-volume checks.

`win-ops-native` provides small, mechanism-only Win32 primitives with only generic dependencies (`anyhow`, `serde`, `serde_json`, and `windows-sys` on Windows). Non-Windows targets compile cleanly and return explicit `WIN_OPS_*_WINDOWS_ONLY` errors for Win32-only runtime calls.

## Quick Start

```toml
[dependencies]
win-ops-native = "0.1"
```

```rust
use std::path::Path;
use std::time::Duration;
use win_ops_native::{
    atomic_write, command_no_window, has_free_space, inspect_running_process,
    process_start_time_utc, safe_remove_dir_all, safe_remove_dir_all_with_policy,
    same_volume, terminate_pid_if_matches, ReparsePolicy,
};

fn main() -> anyhow::Result<()> {
    // 1. PID-reuse-safe identity with RFC 3339 UTC start time (100-ns precision)
    let pid = std::process::id();
    let start_utc = process_start_time_utc(pid)?;
    let identity = inspect_running_process(pid)?;
    println!("pid={pid} start_utc={start_utc:?} ok={}", identity.is_some());

    // 2. Hidden subprocess (no console window flash)
    let _cmd = command_no_window("cmd.exe");

    // 3. Volume capacity & same-volume checks without spawning PowerShell
    let temp = std::env::temp_dir();
    let has_1mb = has_free_space(&temp, 1024 * 1024)?;
    let same = same_volume(&temp, Path::new(&temp))?;
    println!("has_1mb={has_1mb} same_volume={same}");

    // 4. Atomic write & reparse-point-safe recursive removal
    let scratch = temp.join("win-ops-native-example");
    atomic_write(&scratch.join("state.json"), br#"{"ok":true}"#)?;
    safe_remove_dir_all(&scratch)?; // default: ReparsePolicy::Reject
    let _report = safe_remove_dir_all_with_policy(&scratch, ReparsePolicy::UnlinkLink)?;

    // 5. Terminate only if PID still matches captured FILETIME creation stamp
    if let Some(id) = identity {
        let _stopped = if id.pid != pid {
            terminate_pid_if_matches(&id, Duration::from_secs(2))?
        } else {
            false
        };
    }
    Ok(())
}
```

## API Overview

| Module | Key Exports | Purpose |
|---|---|---|
| `process` | `CREATE_NO_WINDOW`, `command_no_window`, `filetime_100ns_to_utc_rfc3339`, `process_start_time_utc`, `inspect_running_process`, `is_same_process_instance`, `matches_process_start_time_utc`, `terminate_pid`, `terminate_pid_and_wait`, `terminate_pid_if_matches`, `snapshot_processes`, `descendants_from_records`, `process_tree_descendants`, `query_process_executable_path`, `verify_same_user_and_session`, `current_user_sid`, `normalize_windows_path`, `exe_path_matches` | Race-free process identity, hidden command creation, same-user/session checks, bounded tree traversal |
| `filesystem` | `ReparsePolicy`, `RemoveReport`, `is_reparse_point`, `reject_reparse_target`, `ensure_no_reparse_ancestors`, `safe_remove_file`, `safe_remove_dir_all`, `safe_remove_dir_all_with_policy`, `atomic_write`, `atomic_write_new` | Symlink/junction-safe deletion (fail-closed `Reject` or `UnlinkLink`) and long-path Unicode atomic writes |
| `volume` | `VolumeSpace`, `volume_space`, `volume_space_for_target`, `has_free_space`, `volume_root_path`, `same_volume` | Native `GetDiskFreeSpaceExW` / `GetVolumePathNameW` probes with upward ancestor fallback |

## Safety Invariants

- **Zero extra date/time dependencies**: `filetime_100ns_to_utc_rfc3339` uses pure integer Howard Hinnant calendar conversion (valid for years `1601..=9999`, exact 100-ns fractional digits).
- **TOCTOU-resistant process inspection**: opens `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE` and verifies `WaitForSingleObject(handle, 0) == WAIT_TIMEOUT` both before and after querying metadata.
- **Fail-closed reparse handling**: `safe_remove_dir_all` runs a pre-flight scan before deleting any file; if any symlink or NTFS junction exists in the tree, it returns `WIN_OPS_REPARSE_POINT_REJECTED` without partial deletion.
- **Directory reparse-point unlinking**: `ReparsePolicy::UnlinkLink` inspects `FILE_ATTRIBUTE_DIRECTORY` directly so NTFS junctions are unlinked via `remove_dir` without traversing their targets or failing with `ERROR_ACCESS_DENIED`.
- **Windows extended-length paths**: `atomic_write` and `atomic_write_new` automatically normalize paths to `\\?\...` or `\\?\UNC\...` without double-prefixing and retry transient sharing violations up to 6 times.
- **Cross-platform compilation**: all Win32-only runtime functions compile cleanly on Linux/macOS and fail explicitly with `WIN_OPS_*_WINDOWS_ONLY`.

## SemVer & Error Codes

During `0.x`, breaking changes bump the minor version (`0.1 -> 0.2`) and compatible fixes bump the patch version (`0.1.0 -> 0.1.1`). Stable runtime error codes use the `WIN_OPS_` prefix (for example `WIN_OPS_PROCESS_WINDOWS_ONLY`, `WIN_OPS_VOLUME_WINDOWS_ONLY`, `WIN_OPS_REPARSE_POINT_REJECTED`, `WIN_OPS_ATOMIC_CREATE_NEW_FAILED`, `WIN_OPS_ATOMIC_REPLACE_FAILED`, `WIN_OPS_VOLUME_QUERY_FAILED`, `WIN_OPS_VOLUME_ANCESTOR_NOT_FOUND`).

## Non-Goals

- No GUI dialogs, tray notifications, shortcut editors, or hardware probes.
- No async runtime (`tokio`) or heavy date/time crates (`chrono` / `time`).
- No policy opinions (callers decide which PIDs to terminate or which directories to remove).

## `wtforge` Ecosystem

| Repository | Role |
|---|---|
| `wtforge/win-ops-native` | This crate — zero-popup Windows native operations primitives |
| `wtforge/worktree-pool` | Sub-second warm Git worktree slot pool and PID-reuse-safe reaper |
| `wtforge/cargo-wtcache` | Multi-session Rust worktree build cache coordinator and hardlink CAS |
| `wtforge/agent-swarm` | Single-machine SQLite coordinator, no-self-review gates, and local merge train |
| `wtforge/swarm-ui` | Embeddable 2D real-time swimlane UI shell |

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
