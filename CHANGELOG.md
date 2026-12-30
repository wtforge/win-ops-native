# Changelog

All notable changes to `win-ops-native` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-30

### Added
- `process` module:
  - `CREATE_NO_WINDOW` and `command_no_window` for zero-popup subprocess spawning.
  - Pure-integer `filetime_100ns_to_utc_rfc3339` (zero date/time crate dependencies, exact 100-ns RFC 3339 UTC formatting for years `1601..=9999`).
  - Race-free `inspect_running_process`, `process_start_time_utc`, `is_same_process_instance`, `matches_process_start_time_utc`, and same-handle `terminate_pid_if_matches`.
  - Process snapshots (`snapshot_processes`, `SnapshotOptions`, `ProcessRecord`), bounded BFS tree traversal (`descendants_from_records`, `process_tree_descendants`), path normalization (`normalize_windows_path`, `exe_path_matches`), same-user/session verification, and `current_user_sid`.
- `filesystem` module:
  - `is_reparse_point`, `reject_reparse_target`, and `ensure_no_reparse_ancestors`.
  - `safe_remove_file`, `safe_remove_dir_all` (fail-closed pre-flight scan), and `safe_remove_dir_all_with_policy` (`ReparsePolicy::Reject` / `ReparsePolicy::UnlinkLink`, returning `RemoveReport`).
  - `atomic_write` and exclusive-create `atomic_write_new` with extended `\\?\` / `\\?\UNC\` long Unicode path handling and bounded sharing-violation retries.
- `volume` module:
  - `VolumeSpace` (`used_bytes`, `available_ratio`, `has_available`), `volume_space`, `volume_space_for_target`, `has_free_space`, `volume_root_path`, and `same_volume`.
- Dual licensing (`MIT OR Apache-2.0`), pure-English `README.md`, standalone `README.zh-CN.md`, pure-English `llms.txt`, and cross-platform GitHub Actions CI workflow.
- Explicit `WIN_OPS_*_WINDOWS_ONLY` errors on non-Windows targets.
