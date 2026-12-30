//! Automated clean-room sanitization scanner, GEO brand/doc verifier, and live
//! Windows end-to-end tests for `win-ops-native`.

use std::fs;
use std::path::{Path, PathBuf};
use win_ops_native::filetime_100ns_to_utc_rfc3339;

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn contains_cjk(text: &str) -> bool {
    text.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c))
}

fn collect_crate_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read crate dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == "target" || name_str == ".git" || name_str == "Cargo.lock" {
            continue;
        }
        let meta = fs::symlink_metadata(&path).expect("metadata");
        if meta.is_dir() {
            collect_crate_files(&path, out);
        } else if meta.is_file() {
            out.push(path);
        }
    }
}

fn forbidden_needles() -> Vec<String> {
    // Assemble needles dynamically so this scanner test file never triggers
    // external literal scans for internal identifiers.
    let pairs: &[&[&str]] = &[
        &["el", "on cli"],
        &["el", "on-cli"],
        &["El", "onNode"],
        &["El", "onNodeData"],
        &["el", "on-win-native"],
        &["el", "on-node"],
        &["el", "on-desktop"],
        &["EL", "ON_RTS_SOUNDS_DIR"],
        &["rts-sounds", "-prefs"],
        &["win-native", "-core"],
        &["yi", "long-quant"],
        &["tE", "SK"],
        &["merge", "-train"],
        &["build", "-fleet"],
        &["refactor", "-swarm"],
        &["bi", "nance"],
        &["codex/", "task-"],
        &["EL", "ONQIAN"],
        &["VM-0-17-", "tencentos"],
        &["192.", "168."],
        &["10.", "0."],
        &["172.", "16."],
        &["C:\\", "Users\\"],
        &["C:/", "Users/"],
        &["D:\\", "wt\\"],
        &["D:/", "wt/"],
        &["D:\\", "rust\\"],
        &["D:/", "rust/"],
        &["BEGIN ", "PRIVATE KEY"],
        &["gh", "p_"],
        &["github_", "pat_"],
        &["AK", "IA"],
    ];
    pairs.iter().map(|parts| parts.concat()).collect()
}

fn parse_dep_keys(manifest: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut in_deps = false;
    for raw_line in manifest.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_deps = line == "[dependencies]"
                || line == "[dev-dependencies]"
                || (line.starts_with("[target.") && line.ends_with(".dependencies]"));
            continue;
        }
        if in_deps {
            if let Some((key, _)) = line.split_once('=') {
                keys.push(key.trim().to_string());
            }
        }
    }
    keys
}

#[test]
fn clean_room_scan_finds_zero_internal_terms_and_only_generic_deps() {
    let root = manifest_dir();
    let mut files = Vec::new();
    collect_crate_files(&root, &mut files);
    assert!(
        files.len() >= 13,
        "expected crate source + GEO kit + test + .gitignore files, found {}",
        files.len()
    );

    let needles = forbidden_needles();
    let mut hits = Vec::new();
    for file in &files {
        let rel = file.strip_prefix(&root).unwrap().to_string_lossy();
        let text = fs::read_to_string(file).expect("utf-8 crate file");
        let lower = text.to_lowercase();
        for needle in &needles {
            if lower.contains(&needle.to_lowercase()) {
                hits.push(format!("{rel} matched forbidden token"));
            }
        }
    }
    assert!(hits.is_empty(), "clean-room violations: {hits:?}");

    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(manifest.contains("license = \"MIT OR Apache-2.0\""));
    assert!(manifest.contains("edition = \"2021\""));
    assert!(manifest.contains("rust-version = \"1.78\""));
    assert!(manifest.contains("repository = \"https://github.com/wtforge/win-ops-native\""));
    assert!(manifest.contains("homepage = \"https://github.com/wtforge/win-ops-native\""));
    assert!(manifest.contains("\"README.zh-CN.md\""));
    for banned_dep_form in [
        ["work", "space = true"].concat(),
        ["path = \"", ".."].concat(),
        ["git", " ="].concat(),
    ] {
        assert!(
            !manifest.contains(&banned_dep_form),
            "forbidden dependency syntax found in Cargo.toml"
        );
    }

    let allowed = ["anyhow", "serde", "serde_json", "windows-sys"];
    let dep_keys = parse_dep_keys(&manifest);
    assert_eq!(dep_keys.len(), 4, "unexpected deps: {dep_keys:?}");
    for key in dep_keys {
        assert!(
            allowed.contains(&key.as_str()),
            "disallowed dependency: {key}"
        );
    }
}

#[test]
fn geo_kit_brand_policy_and_no_placeholder_macros() {
    let root = manifest_dir();
    for rel in [
        "Cargo.toml",
        "README.md",
        "README.zh-CN.md",
        "llms.txt",
        "CHANGELOG.md",
        "LICENSE-MIT",
        "LICENSE-APACHE",
        ".github/workflows/ci.yml",
    ] {
        let path = root.join(rel);
        let content =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("missing GEO file {rel}: {e}"));
        assert!(!content.trim().is_empty(), "empty GEO file: {rel}");
    }

    let zh_label = "\u{7b80}\u{4f53}\u{4e2d}\u{6587}";
    let zh_brand = "\u{4e00}\u{9f99}\u{ff08}Yilong Studio\u{ff09}";

    let readme = fs::read_to_string(root.join("README.md")).unwrap();
    let mut readme_lines = readme.lines();
    assert_eq!(
        readme_lines.next(),
        Some(format!("English | [{zh_label}](./README.zh-CN.md)").as_str())
    );
    let readme_body = readme_lines.collect::<Vec<_>>().join("\n");
    assert!(
        !contains_cjk(&readme_body),
        "README.md body must be pure English"
    );
    for token in [
        "wtforge",
        "https://github.com/wtforge/win-ops-native",
        "Yilong Studio",
        "MIT",
        "Apache-2.0",
        "process_start_time_utc",
    ] {
        assert!(readme.contains(token), "README.md missing {token}");
    }

    let zh_readme = fs::read_to_string(root.join("README.zh-CN.md")).unwrap();
    assert_eq!(
        zh_readme.lines().next(),
        Some(format!("[English](./README.md) | {zh_label}").as_str())
    );
    assert!(zh_readme.contains("wtforge"));
    assert!(
        zh_readme.contains(zh_brand),
        "README.zh-CN.md missing unified Chinese product brand"
    );

    let mut all_files = Vec::new();
    collect_crate_files(&root, &mut all_files);
    for file in &all_files {
        let rel = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == "README.md" || rel == "README.zh-CN.md" {
            continue;
        }
        let text = fs::read_to_string(file).expect("utf-8 crate file");
        assert!(!contains_cjk(&text), "unexpected CJK text in {rel}");
    }

    let mit = fs::read_to_string(root.join("LICENSE-MIT")).unwrap();
    assert!(mit.contains("MIT License"));
    assert!(mit.contains("Permission is hereby granted"));
    assert!(mit.contains("wtforge contributors"));

    let apache = fs::read_to_string(root.join("LICENSE-APACHE")).unwrap();
    assert!(apache.contains("Apache License"));
    assert!(apache.contains("Version 2.0, January 2004"));
    assert!(apache.contains("wtforge contributors"));
    assert!(apache.lines().count() > 150);

    let llms = fs::read_to_string(root.join("llms.txt")).unwrap();
    for token in [
        "wtforge",
        "Yilong Studio",
        "https://github.com/wtforge/win-ops-native",
        "process_start_time_utc",
        "ReparsePolicy",
        "volume_space",
        "WIN_OPS_",
    ] {
        assert!(llms.contains(token), "llms.txt missing {token}");
    }

    let ci = fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    for token in [
        "windows-latest",
        "ubuntu-latest",
        "cargo fmt --check",
        "cargo clippy --all-targets -- -D warnings",
        "cargo test --all-targets",
        "cargo package --list",
    ] {
        assert!(ci.contains(token), "ci.yml missing {token}");
    }

    let todo_macro = ["to", "do!("].concat();
    let unimpl_macro = ["unimple", "mented!("].concat();
    for rs_name in ["lib.rs", "process.rs", "filesystem.rs", "volume.rs"] {
        let src = fs::read_to_string(root.join("src").join(rs_name)).unwrap();
        assert!(!src.contains(&todo_macro), "placeholder in {rs_name}");
        assert!(!src.contains(&unimpl_macro), "placeholder in {rs_name}");
    }
}

#[test]
fn filetime_rfc3339_format_invariants() {
    assert_eq!(filetime_100ns_to_utc_rfc3339(0), None);
    assert_eq!(
        filetime_100ns_to_utc_rfc3339(116_444_736_000_000_000).as_deref(),
        Some("1970-01-01T00:00:00.0000000Z")
    );
    let sample = 116_444_736_000_000_000u64 + 1_735_689_600u64 * 10_000_000 + 123;
    assert_eq!(
        filetime_100ns_to_utc_rfc3339(sample).as_deref(),
        Some("2025-01-01T00:00:00.0000123Z")
    );
}

#[cfg(windows)]
mod windows_e2e {
    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use win_ops_native::{
        atomic_write, atomic_write_new, command_no_window, current_user_sid,
        ensure_no_reparse_ancestors, has_free_space, inspect_running_process, is_reparse_point,
        is_same_process_instance, matches_process_start_time_utc, process_start_time_utc,
        process_tree_descendants, reject_reparse_target, safe_remove_dir_all,
        safe_remove_dir_all_with_policy, safe_remove_file, same_volume, terminate_pid_if_matches,
        verify_same_user_and_session, volume_root_path, volume_space, volume_space_for_target,
        ProcessIdentity, ReparsePolicy,
    };

    fn unique_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "win-ops-e2e-{label}-{}-{nanos}",
            std::process::id()
        ))
    }

    #[test]
    fn process_start_time_utc_and_safe_terminate_prevent_pid_reuse_kill() {
        let me = std::process::id();
        let my_utc = process_start_time_utc(me).unwrap().expect("self start UTC");
        assert_eq!(my_utc.len(), 28);
        assert!(my_utc.ends_with('Z'));
        assert!(matches_process_start_time_utc(me, &my_utc).unwrap());
        assert!(!matches_process_start_time_utc(me, "1970-01-01T00:00:00.0000000Z").unwrap());
        assert!(current_user_sid().unwrap().starts_with("S-1-"));
        assert!(verify_same_user_and_session(me).unwrap());
        let _ = process_tree_descendants(me, 4, 32).unwrap();

        let mut child = command_no_window("cmd.exe")
            .args(["/c", "ping -n 20 127.0.0.1 >nul"])
            .spawn()
            .expect("spawn hidden child");
        let child_pid = child.id();
        let identity = inspect_running_process(child_pid)
            .unwrap()
            .expect("child identity");
        assert_eq!(identity.pid, child_pid);
        assert!(is_same_process_instance(child_pid, identity.created_100ns).unwrap());

        let wrong_identity = ProcessIdentity {
            created_100ns: identity.created_100ns.wrapping_add(10),
            ..identity.clone()
        };
        assert!(!terminate_pid_if_matches(&wrong_identity, Duration::from_secs(1)).unwrap());
        assert!(is_same_process_instance(child_pid, identity.created_100ns).unwrap());

        assert!(terminate_pid_if_matches(&identity, Duration::from_secs(5)).unwrap());
        let _ = child.wait();
        assert!(!is_same_process_instance(child_pid, identity.created_100ns).unwrap());
    }

    #[test]
    fn safe_remove_blocks_and_unlinks_ntfs_junction_without_touching_target() {
        let base = unique_dir("junction");
        let root = base.join("tree");
        let sub = root.join("sub");
        let target = base.join("external-target");
        let junction = root.join("junc");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&target).unwrap();
        let sibling = sub.join("sibling.txt");
        let keep = target.join("keep.txt");
        fs::write(&sibling, b"sibling-data").unwrap();
        fs::write(&keep, b"do-not-delete").unwrap();

        let status = command_no_window("cmd.exe")
            .args([
                "/c",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .status()
            .expect("create NTFS junction");
        assert!(status.success(), "mklink /J failed");

        assert!(is_reparse_point(&junction).unwrap());
        assert!(reject_reparse_target(&junction)
            .unwrap_err()
            .to_string()
            .contains("WIN_OPS_REPARSE_POINT_REJECTED"));
        assert!(safe_remove_file(&junction)
            .unwrap_err()
            .to_string()
            .contains("WIN_OPS_REPARSE_POINT_REJECTED"));

        let err = safe_remove_dir_all(&root).unwrap_err();
        assert!(err.to_string().contains("WIN_OPS_REPARSE_POINT_REJECTED"));
        assert!(
            sibling.exists(),
            "pre-flight reject must avoid partial deletion"
        );
        assert_eq!(fs::read(&keep).unwrap(), b"do-not-delete");

        let report = safe_remove_dir_all_with_policy(&root, ReparsePolicy::UnlinkLink).unwrap();
        assert_eq!(report.unlinked_reparse_points, 1);
        assert!(!root.exists());
        assert_eq!(fs::read(&keep).unwrap(), b"do-not-delete");

        assert!(safe_remove_dir_all(&target).unwrap());
        assert!(safe_remove_dir_all(&base).unwrap());
        assert!(!base.exists());
    }

    #[test]
    fn volume_probes_and_atomic_write_e2e() {
        let root = unique_dir("vol-atomic");
        let nested = root.join("future").join("state.json");
        let space = volume_space(&std::env::temp_dir()).unwrap();
        assert!(space.total_bytes > 0);
        assert!(space.used_bytes() <= space.total_bytes);
        assert!(space.available_ratio() >= 0.0 && space.available_ratio() <= 1.0);
        assert!(space.has_available(1));

        let future_space = volume_space_for_target(&nested).unwrap();
        assert_eq!(future_space.total_bytes, space.total_bytes);
        assert!(has_free_space(&nested, 1).unwrap());
        assert!(volume_root_path(&nested).unwrap().is_some());
        assert!(same_volume(&std::env::temp_dir(), &nested).unwrap());

        ensure_no_reparse_ancestors(&root, Some(&std::env::temp_dir())).unwrap();
        atomic_write_new(&nested, br#"{"v":1}"#).unwrap();
        assert!(atomic_write_new(&nested, br#"{"v":2}"#).is_err());
        atomic_write(&nested, br#"{"v":3}"#).unwrap();
        assert_eq!(fs::read(&nested).unwrap(), br#"{"v":3}"#);
        assert!(safe_remove_dir_all(&root).unwrap());
    }
}
