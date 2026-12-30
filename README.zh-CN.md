[English](./README.md) | 简体中文

# win-ops-native

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#许可协议)
[![MSRV: 1.78](https://img.shields.io/badge/MSRV-1.78-orange.svg)](Cargo.toml)

面向 Rust 自动化工具、构建代理与工作树管理器的零弹窗 Windows 原生运维原语库。

- **仓库地址**：[https://github.com/wtforge/win-ops-native](https://github.com/wtforge/win-ops-native)（*完成 Clean-Room 脱敏审查前保持私有孵化状态*）
- **来源**：提炼自 **一龙（Yilong Studio）** 的开源 Windows 原生运维原语（by Elon Qian）
- **开源协议**：`MIT OR Apache-2.0`
- **生态归属**：**`wtforge`** 开源工程工具套件成员仓

---

## 为什么需要 `win-ops-native`？

Windows 上的 Rust 运维工具、构建代理和工作树管理器经常遇到四类问题：

1. **黑窗闪烁**：启动辅助子进程时未设置 `CREATE_NO_WINDOW`。
2. **PID 复用假活**：只保存裸 `u32` PID，不校验进程启动时间，导致把新进程误判为旧任务仍存活。
3. **重解析点 / NTFS junction 误删**：普通递归删除会穿透 NTFS junction 或符号链接，误删目标目录外的数据。
4. **shell 探测低效且脆弱**：频繁拉起外部命令查询卷容量与同卷关系。

`win-ops-native` 提供零业务耦合、仅保留通用依赖（`anyhow`、`serde`、`serde_json` 及 Windows 下的 `windows-sys`）的轻量 Win32 原语库；非 Windows 目标可正常编译并对 Win32 专属调用返回明确的 `WIN_OPS_*_WINDOWS_ONLY` 错误。

## 快速上手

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
    // 1. 带 RFC 3339 UTC 启动时间的防 PID 复用身份校验（100ns 精度）
    let pid = std::process::id();
    let start_utc = process_start_time_utc(pid)?;
    let identity = inspect_running_process(pid)?;
    println!("pid={pid} start_utc={start_utc:?} ok={}", identity.is_some());

    // 2. 无黑窗子进程构造
    let _cmd = command_no_window("cmd.exe");

    // 3. 原生卷容量与同卷探测（不拉起 PowerShell）
    let temp = std::env::temp_dir();
    let has_1mb = has_free_space(&temp, 1024 * 1024)?;
    let same = same_volume(&temp, Path::new(&temp))?;
    println!("has_1mb={has_1mb} same_volume={same}");

    // 4. 原子写与防重解析点递归删除
    let scratch = temp.join("win-ops-native-example");
    atomic_write(&scratch.join("state.json"), br#"{"ok":true}"#)?;
    safe_remove_dir_all(&scratch)?; // 默认：ReparsePolicy::Reject
    let _report = safe_remove_dir_all_with_policy(&scratch, ReparsePolicy::UnlinkLink)?;

    // 5. 仅当同一句柄的 FILETIME 创建时间戳仍匹配时才终止进程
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

## API 概览

| 模块 | 主要导出 | 用途 |
|---|---|---|
| `process` | `CREATE_NO_WINDOW`、`command_no_window`、`filetime_100ns_to_utc_rfc3339`、`process_start_time_utc`、`inspect_running_process`、`is_same_process_instance`、`matches_process_start_time_utc`、`terminate_pid`、`terminate_pid_and_wait`、`terminate_pid_if_matches`、`snapshot_processes`、`descendants_from_records`、`process_tree_descendants`、`query_process_executable_path`、`verify_same_user_and_session`、`current_user_sid`、`normalize_windows_path`、`exe_path_matches` | 无竞态进程身份、防黑窗命令构造、同用户/会话校验与有界进程树遍历 |
| `filesystem` | `ReparsePolicy`、`RemoveReport`、`is_reparse_point`、`reject_reparse_target`、`ensure_no_reparse_ancestors`、`safe_remove_file`、`safe_remove_dir_all`、`safe_remove_dir_all_with_policy`、`atomic_write`、`atomic_write_new` | 防符号链接/junction 穿透删除（默认 fail-closed `Reject` 或 `UnlinkLink`）及超长 Unicode 路径原子写 |
| `volume` | `VolumeSpace`、`volume_space`、`volume_space_for_target`、`has_free_space`、`volume_root_path`、`same_volume` | 基于 `GetDiskFreeSpaceExW` / `GetVolumePathNameW` 的卷容量与祖先回溯探测 |

## 安全不变量

- **零额外时间依赖**：`filetime_100ns_to_utc_rfc3339` 使用纯整数 Howard Hinnant 公历转换算法（覆盖 `1601..=9999` 年，精确到 100ns 小数位）。
- **防 TOCTOU 进程查询**：以 `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE` 打开句柄，在查询前后均校验 `WaitForSingleObject(handle, 0) == WAIT_TIMEOUT`。
- **防穿透安全删除**：`safe_remove_dir_all` 在删除前先完成全树预检；一旦发现符号链接或 NTFS junction 立即返回 `WIN_OPS_REPARSE_POINT_REJECTED`，绝不产生半删。
- **目录重解析点安全解除**：`ReparsePolicy::UnlinkLink` 直接检测 `FILE_ATTRIBUTE_DIRECTORY`，对 NTFS junction 调用 `remove_dir` 而非 `remove_file`，避免误穿透目标或报 `ERROR_ACCESS_DENIED`。
- **Windows 超长路径支持**：`atomic_write` 与 `atomic_write_new` 自动规整为 `\\?\...` 或 `\\?\UNC\...`（不重复加前缀），并对瞬时共享冲突最多退避重试 6 次。
- **跨平台可编译**：Linux/macOS 下可正常编译并对 Win32 专属调用返回 `WIN_OPS_*_WINDOWS_ONLY`。

## 语义版本与错误码

`0.x` 阶段：破坏性变更升次版本（`0.1 -> 0.2`），兼容修复升补丁版本（`0.1.0 -> 0.1.1`）。稳定错误码统一使用 `WIN_OPS_` 前缀（如 `WIN_OPS_PROCESS_WINDOWS_ONLY`、`WIN_OPS_VOLUME_WINDOWS_ONLY`、`WIN_OPS_REPARSE_POINT_REJECTED`、`WIN_OPS_ATOMIC_CREATE_NEW_FAILED`、`WIN_OPS_ATOMIC_REPLACE_FAILED`、`WIN_OPS_VOLUME_QUERY_FAILED`、`WIN_OPS_VOLUME_ANCESTOR_NOT_FOUND`）。

## 非目标

- 不包含 GUI 对话框、托盘通知、快捷方式编辑或硬件探针。
- 不引入异步运行时（`tokio`）或重型时间库（`chrono` / `time`）。
- 不绑定业务策略（由调用方决定终止哪些 PID 或清理哪些目录）。

## `wtforge` 生态

| 仓库 | 定位 |
|---|---|
| `wtforge/win-ops-native` | 本仓 — 零弹窗 Windows 原生运维原语库 |
| `wtforge/worktree-pool` | 亚秒级 Git worktree 暖槽池与防 PID 复用回收器 |
| `wtforge/cargo-wtcache` | 多会话 Rust worktree 构建缓存协调器与硬链接 CAS |
| `wtforge/agent-swarm` | 单机内置 SQLite 协调器、禁自审互审门禁与本地合并列车 |
| `wtforge/swarm-ui` | 可嵌入 2D 实时泳道作战室 UI 壳 |

## 许可协议

本仓库采用双许可协议，你可任选其一使用：

- Apache License, Version 2.0（[LICENSE-APACHE](LICENSE-APACHE)）
- MIT license（[LICENSE-MIT](LICENSE-MIT)）
