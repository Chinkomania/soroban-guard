//! End-to-end tests that exercise the compiled `soroban-guard` binary.

use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_soroban-guard"))
}

fn fixture_dir() -> String {
    format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"))
}

fn vulnerable_fixture() -> String {
    format!("{}/vulnerable_token.rs", fixture_dir())
}

#[test]
fn list_rules_prints_all_rules() {
    let output = bin().arg("--list-rules").output().expect("run binary");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    for id in ["SG001", "SG007", "SG101", "SG106"] {
        assert!(stdout.contains(id), "missing {id} in --list-rules output");
    }
}

#[test]
fn sarif_output_has_expected_shape() {
    let output = bin()
        .args([
            vulnerable_fixture().as_str(),
            "--format",
            "sarif",
            "--fail-on",
            "none",
        ])
        .output()
        .expect("run binary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"version\":\"2.1.0\""));
    assert!(stdout.contains("\"runs\":["));
    assert!(stdout.contains("\"results\":["));
    assert!(stdout.contains("soroban-guard"));
    assert!(stdout.ends_with("]}"));
}

#[test]
fn sarif_uses_relative_forward_slash_uris() {
    let output = bin()
        .args([
            vulnerable_fixture().as_str(),
            "--format",
            "sarif",
            "--fail-on",
            "none",
        ])
        .output()
        .expect("run binary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"uriBaseId\":\"%SRCROOT%\""));
    assert!(stdout.contains("\"originalUriBaseIds\":{\"%SRCROOT%\""));
    assert!(
        stdout.contains("\"uri\":\"tests/fixtures/vulnerable_token.rs\""),
        "expected relative POSIX uri: {stdout}"
    );
    assert!(!stdout.contains("\\\\"), "backslash in SARIF uri: {stdout}");
    assert!(
        !stdout.contains("C:"),
        "drive letter in SARIF uri: {stdout}"
    );
}

#[test]
fn exclude_skips_matching_paths() {
    let output = bin()
        .args([
            fixture_dir().as_str(),
            "--exclude",
            "fixtures",
            "--format",
            "json",
            "--fail-on",
            "none",
        ])
        .output()
        .expect("run binary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("\"total\":0"),
        "expected everything excluded: {stdout}"
    );
}

#[test]
fn baseline_roundtrip_suppresses_findings() {
    let baseline = std::env::temp_dir().join(format!("sg-baseline-{}.txt", std::process::id()));
    let baseline = baseline.to_string_lossy().to_string();

    let write = bin()
        .args([
            fixture_dir().as_str(),
            "--write-baseline",
            baseline.as_str(),
            "--fail-on",
            "none",
        ])
        .output()
        .expect("run binary");
    assert!(write.status.success());

    let scan = bin()
        .args([
            fixture_dir().as_str(),
            "--baseline",
            baseline.as_str(),
            "--format",
            "json",
        ])
        .output()
        .expect("run binary");
    let stdout = String::from_utf8_lossy(&scan.stdout);
    assert!(
        stdout.contains("\"total\":0"),
        "baseline should suppress all: {stdout}"
    );

    let _ = std::fs::remove_file(&baseline);
}

#[test]
fn default_fail_on_high_exits_nonzero() {
    let output = bin()
        .arg(vulnerable_fixture().as_str())
        .output()
        .expect("run binary");
    assert_eq!(output.status.code(), Some(1));
}
