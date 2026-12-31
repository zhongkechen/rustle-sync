// SPDX-License-Identifier: MPL-2.0

//! The installed executable's platform-independent inspection contract.

use std::fs;
use std::process::{Command, Output};

fn run(root: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rustle-sync"))
        .current_dir(root)
        .args(args)
        .output()
        .expect("launch Rustle Sync CLI")
}

#[test]
fn version_and_shared_subcommand_help() {
    let work = tempfile::tempdir().unwrap();
    let result = run(work.path(), &["--version"]);
    assert!(result.status.success());
    assert_eq!(
        String::from_utf8(result.stdout).unwrap().trim(),
        concat!("rustle-sync ", env!("CARGO_PKG_VERSION"))
    );
    let result = run(work.path(), &["--help"]);
    assert!(result.status.success());
    let help = String::from_utf8(result.stdout).unwrap();
    for command in ["serve", "hub", "cli", "migrate", "decrypt"] {
        assert!(help.contains(command), "missing {command} subcommand");
        let output = run(work.path(), &[command, "--help"]);
        assert!(
            output.status.success(),
            "{command}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8(output.stdout)
                .unwrap()
                .replace("rustle-sync.exe", "rustle-sync")
                .contains(&format!("rustle-sync {command}")),
            "missing {command} usage"
        );
    }
    let output = run(work.path(), &["cli", "--help"]);
    let help = String::from_utf8(output.stdout).unwrap();
    for operation in ["list", "pull", "resume", "publish", "delete"] {
        assert!(
            help.contains(operation),
            "missing {operation} CLI operation"
        );
    }
    let output = run(work.path(), &["serve", "--help"]);
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .contains("--print-config"));
    assert!(fs::read_dir(work.path()).unwrap().next().is_none());
}

#[test]
fn startup_config_inspection_is_non_mutating_and_validated() {
    let work = tempfile::tempdir().unwrap();
    let output = run(work.path(), &["serve", "--dump-sample-config"]);
    assert!(output.status.success());
    fs::write(work.path().join("sample.json"), output.stdout).unwrap();
    let output = run(
        work.path(),
        &["serve", "--config", "sample.json", "--print-config"],
    );
    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        serde_json::json!({})
    );
    fs::write(
        work.path().join("config.json"),
        b"// comment\n{\"storage_path\": \"absent-state\", /* comment */\"listening_port\": 41000}",
    )
    .unwrap();
    let output = run(
        work.path(),
        &["serve", "--config", "config.json", "--print-config"],
    );
    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        serde_json::json!({"storage_path": "absent-state", "listening_port": 41000})
    );
    assert!(!work.path().join("absent-state").exists());

    fs::write(
        work.path().join("invalid.json"),
        b"{\"listening_port\": \"oops\"}",
    )
    .unwrap();
    let output = run(
        work.path(),
        &["serve", "--config", "invalid.json", "--print-config"],
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("listening_port"));
    assert!(output.stdout.is_empty());
    assert_eq!(fs::read_dir(work.path()).unwrap().count(), 3);
}

#[test]
fn storage_protection_options_are_available_for_inspection() {
    let work = tempfile::tempdir().unwrap();
    let output = run(work.path(), &["serve", "--help"]);
    assert!(output.status.success());
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .contains("--storage-protection"));
    for mode in ["auto", "plain", "encrypted"] {
        let output = run(
            work.path(),
            &[
                "serve",
                "--storage",
                "absent-state",
                "--storage-protection",
                mode,
                "--print-config",
            ],
        );
        assert!(output.status.success(), "{mode}: {:?}", output.stderr);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
            serde_json::json!({})
        );
        assert!(fs::read_dir(work.path()).unwrap().next().is_none());
    }
}

#[cfg(windows)]
#[test]
fn windows_runtime_operations_refuse_before_accessing_state_keys_or_listeners() {
    let work = tempfile::tempdir().unwrap();
    let commands: &[&[&str]] = &[
        &["serve", "--storage", "state", "--config", "missing.json"],
        &[
            "serve",
            "--storage",
            "state",
            "--storage-protection",
            "encrypted",
        ],
        &["hub"],
        &[
            "cli",
            "--peer",
            "127.0.0.1:1",
            "--key-file",
            "missing.key",
            "list",
        ],
        &[
            "decrypt",
            "--key-file",
            "missing.key",
            "db",
            "folder",
            "output",
        ],
        &["migrate", "source", "output"],
    ];
    for args in commands {
        let output = run(work.path(), args);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr)
            .contains("Native Windows sync operations are not supported yet"));
        assert!(fs::read_dir(work.path()).unwrap().next().is_none());
    }
}
