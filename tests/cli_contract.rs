//! CLI 契约测试：稳定 JSON envelope、退出码、stdout 隔离、新子命令与 UTC 日志。
//!
//! 这些测试通过真实二进制进程验证 CLI 边界；不依赖文本日志判断结果。

mod common;

use std::process::{Command, Output, Stdio};

use common::{
    build_zip_bytes, make_clean_zip_bytes, make_png_with_zip_tail, TempGuard, ZipEntrySpec,
};
use serde_json::Value;

fn misckiller() -> Command {
    Command::new(env!("CARGO_BIN_EXE_misckiller"))
}

fn run(args: &[&str]) -> Output {
    misckiller()
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn misckiller")
}

fn parse_json_stdout(output: &Output) -> Value {
    let stdout = String::from_utf8(output.stdout.clone()).expect("stdout must be UTF-8 JSON");
    serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("stdout is not one JSON value: {e}\n{stdout}"))
}

fn assert_envelope(value: &Value, command: &str, ok: bool) {
    assert_eq!(value["schema_version"].as_u64(), Some(1));
    assert_eq!(value["command"].as_str(), Some(command));
    assert_eq!(value["ok"].as_bool(), Some(ok));
    assert!(value["summary"].is_object());
    assert!(value["items"].is_array());
    assert!(value["errors"].is_array());
    if ok {
        assert!(value["errors"].as_array().unwrap().is_empty());
    } else {
        assert!(!value["errors"].as_array().unwrap().is_empty());
    }
    assert!(value["duration_ms"].as_u64().is_some());
    // 兼容字段必须保留，即使为空。
    assert!(value["entries"].is_array());
    assert!(value["results"].is_array());
}

#[test]
fn help_and_version_exit_zero() {
    let help = run(&["--help"]);
    assert!(
        help.status.success(),
        "help stderr: {}",
        String::from_utf8_lossy(&help.stderr)
    );

    let version = run(&["--version"]);
    assert!(
        version.status.success(),
        "version stderr: {}",
        String::from_utf8_lossy(&version.stderr)
    );
}

#[test]
fn help_lists_new_commands_and_shared_options() {
    let auto = run(&["auto", "--help"]);
    assert!(auto.status.success());
    let text = String::from_utf8_lossy(&auto.stdout);
    for flag in [
        "--dict",
        "--threads",
        "--max-depth",
        "--max-output-mb",
        "--max-entries",
    ] {
        assert!(text.contains(flag), "auto help missing {flag}");
    }

    let unwrap = run(&["unwrap", "--help"]);
    assert!(unwrap.status.success());
    let text = String::from_utf8_lossy(&unwrap.stdout);
    for flag in [
        "--dict",
        "--threads",
        "--max-depth",
        "--max-output-mb",
        "--max-entries",
    ] {
        assert!(text.contains(flag), "unwrap help missing {flag}");
    }

    let crack = run(&["crack", "--help"]);
    assert!(crack.status.success());
    let text = String::from_utf8_lossy(&crack.stdout);
    assert!(text.contains("--dict"));
    assert!(text.contains("--threads"));

    let root = run(&["--help"]);
    assert!(root.status.success());
    let text = String::from_utf8_lossy(&root.stdout);
    assert!(text.contains("unwrap"));
    assert!(text.contains("search"));
}

#[test]
fn json_help_and_version_remain_json_and_exit_zero() {
    let help = run(&["--json", "--help"]);
    assert!(help.status.success());
    let help = parse_json_stdout(&help);
    assert_envelope(&help, "cli", true);
    assert!(help["summary"]["message"]
        .as_str()
        .unwrap()
        .contains("Usage"));

    let version = run(&["--json", "--version"]);
    assert!(version.status.success());
    let version = parse_json_stdout(&version);
    assert_envelope(&version, "cli", true);
    assert!(version["summary"]["message"]
        .as_str()
        .unwrap()
        .contains("misckiller"));
}

#[test]
fn json_parse_error_is_machine_readable_and_exits_four() {
    let output = run(&["--json", "definitely-not-a-command"]);
    assert_eq!(output.status.code(), Some(4));
    assert!(
        !output.stderr.is_empty(),
        "parse errors must also be logged to stderr"
    );
    let value = parse_json_stdout(&output);
    assert_envelope(&value, "cli", false);
    assert_eq!(value["errors"].as_array().unwrap().len(), 1);
    assert_eq!(value["errors"][0]["code"], "invalid_arguments");
    assert!(value["errors"][0]["message"].as_str().is_some());
}

#[test]
fn scan_json_has_stable_envelope_and_legacy_arrays() {
    let g = TempGuard::new("cli_scan");
    g.write(
        "a.zip",
        &make_clean_zip_bytes(&[("readme.txt", b"flag{cli_scan}")]),
    );
    let log = g.path().join("logs").join("scan.log");

    let output = run(&[
        "--json",
        "--log",
        log.to_str().unwrap(),
        "scan",
        g.path().to_str().unwrap(),
    ]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value = parse_json_stdout(&output);
    assert_envelope(&value, "scan", true);
    assert_eq!(value["summary"]["found"].as_u64(), Some(1));
    assert_eq!(value["entries"].as_array().unwrap().len(), 1);
    assert_eq!(value["items"].as_array().unwrap().len(), 1);
    assert!(value["errors"].as_array().unwrap().is_empty());
}

#[test]
fn no_archive_is_exit_one_and_ok_false() {
    let g = TempGuard::new("cli_empty_scan");
    let output = run(&[
        "--json",
        "--log",
        g.path().join("scan.log").to_str().unwrap(),
        "scan",
        g.path().to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1));
    let value = parse_json_stdout(&output);
    assert_envelope(&value, "scan", false);
    assert_eq!(value["summary"]["found"].as_u64(), Some(0));
    assert!(value["items"].as_array().unwrap().is_empty());
}

#[test]
fn no_arguments_defaults_to_auto_current_directory() {
    let g = TempGuard::new("cli_default_auto");
    let output = misckiller()
        .arg("--json")
        .current_dir(g.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn default auto");
    assert_eq!(output.status.code(), Some(1));
    let value = parse_json_stdout(&output);
    assert_envelope(&value, "auto", false);
    assert_eq!(value["summary"]["found"].as_u64(), Some(0));
}

#[test]
fn no_arguments_without_json_prints_help_then_processes_current_directory() {
    let g = TempGuard::new("cli_default_auto_plain");
    std::fs::write(g.path().join("note.txt"), b"plain text without archives").unwrap();
    let output = misckiller()
        .current_dir(g.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn default auto plain");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Usage:"),
        "无子命令非 JSON 模式应先打印帮助，stderr: {stderr}"
    );
    // 帮助打印后仍执行 auto：目录无归档返回 1，而非参数错误 4。
    assert_eq!(output.status.code(), Some(1));
    // stdout 保持干净（非 JSON 模式无 envelope，也不应有帮助文本混入 stdout）。
    assert!(String::from_utf8_lossy(&output.stdout).trim().is_empty());
}

#[test]
fn search_recurses_and_returns_keyword_hits() {
    let g = TempGuard::new("cli_search");
    let nested = g.path().join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(
        nested.join("note.txt"),
        b"prefix flag{recursive_search} suffix",
    )
    .unwrap();

    let output = run(&[
        "--json",
        "--log",
        g.path().join("search.log").to_str().unwrap(),
        "search",
        g.path().to_str().unwrap(),
    ]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value = parse_json_stdout(&output);
    assert_envelope(&value, "search", true);
    assert!(value["summary"]["hits"].as_u64().unwrap() >= 1);
    assert!(value["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(|hit| { hit["kind"] == "keyword_hit" && hit["value"] == "flag{recursive_search}" }));
    assert!(
        value["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|hit| { hit["file"].as_str().unwrap().ends_with("note.txt") }),
        "search must not scan its active log: {value}"
    );
    assert_eq!(
        value["items"].as_array().unwrap().len(),
        value["results"].as_array().unwrap().len()
    );
}

#[test]
fn invalid_pattern_is_configuration_error_four() {
    let g = TempGuard::new("cli_bad_pattern");
    let output = run(&[
        "--json",
        "--log",
        g.path().join("search.log").to_str().unwrap(),
        "search",
        g.path().to_str().unwrap(),
        "--pattern",
        "[",
    ]);
    assert_eq!(output.status.code(), Some(4));
    let value = parse_json_stdout(&output);
    assert_envelope(&value, "search", false);
    assert_eq!(value["errors"][0]["code"], "configuration_error");
}

#[test]
fn unwrap_uses_zip_fallback_and_accepts_limit_flags() {
    let g = TempGuard::new("cli_unwrap");
    let zip = g.write(
        "sample.zip",
        &make_clean_zip_bytes(&[("hello.txt", b"flag{unwrap_ok}")]),
    );
    let dict = g.write("dict.txt", b"# empty fixture\n");

    let output = run(&[
        "--json",
        "--log",
        g.path().join("unwrap.log").to_str().unwrap(),
        "unwrap",
        zip.to_str().unwrap(),
        "--dict",
        dict.to_str().unwrap(),
        "--threads",
        "0",
        "--max-depth",
        "2",
        "--max-output-mb",
        "1",
        "--max-entries",
        "10",
    ]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value = parse_json_stdout(&output);
    assert_envelope(&value, "unwrap", true);
    assert_eq!(value["summary"]["archives"].as_u64(), Some(1));
    assert!(g.path().join("sample_extracted/hello.txt").is_file());
}

#[test]
fn corrupt_zip_is_operation_failure_two() {
    let g = TempGuard::new("cli_corrupt_unwrap");
    let zip = g.write("broken.zip", b"PK\x03\x04not-a-valid-zip");
    let output = run(&[
        "--json",
        "--log",
        g.path().join("unwrap.log").to_str().unwrap(),
        "unwrap",
        zip.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(2));
    let value = parse_json_stdout(&output);
    assert_envelope(&value, "unwrap", false);
    assert_eq!(value["errors"][0]["code"], "operation_failed");
}

#[test]
fn unwrap_nested_corruption_is_operation_failure_two() {
    let g = TempGuard::new("cli_nested_corrupt_unwrap");
    let inner = b"PK\x03\x04not-a-valid-zip";
    let zip = g.write("outer.zip", &make_clean_zip_bytes(&[("inner.zip", inner)]));
    let output = run(&[
        "--json",
        "--log",
        g.path().join("unwrap.log").to_str().unwrap(),
        "unwrap",
        zip.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(2));
    let value = parse_json_stdout(&output);
    assert_envelope(&value, "unwrap", false);
    assert_eq!(value["errors"][0]["code"], "operation_failed");
    assert!(value["summary"]["errors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|error| error
            .as_str()
            .is_some_and(|message| message.contains("inner.zip"))));
}

#[test]
fn unwrap_does_not_reuse_root_password_for_nested_archive() {
    let g = TempGuard::new("cli_nested_password_scope");
    let inner = build_zip_bytes(&[ZipEntrySpec::encrypted(
        "secret.txt",
        b"flag{nested_password_scope}",
        "ctf2026",
    )]);
    let outer = build_zip_bytes(&[ZipEntrySpec::encrypted("inner.zip", &inner, "ctf2026")]);
    let zip = g.write("outer.zip", &outer);
    let output = run(&[
        "--json",
        "--log",
        g.path().join("unwrap.log").to_str().unwrap(),
        "unwrap",
        zip.to_str().unwrap(),
        "--threads",
        "1",
    ]);
    assert_eq!(output.status.code(), Some(3));
    let value = parse_json_stdout(&output);
    assert_envelope(&value, "unwrap", false);
    assert_eq!(value["errors"][0]["code"], "password_not_found");
    assert!(value["summary"]["errors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|error| error.as_str().is_some_and(
            |message| message.contains("inner.zip") && message.contains("无可用密码")
        )));
    assert!(!g
        .path()
        .join("outer_extracted/inner_extracted/secret.txt")
        .exists());
}

#[test]
fn carve_nested_corruption_is_operation_failure_two() {
    let g = TempGuard::new("cli_carve_nested_corrupt");
    let outer = make_clean_zip_bytes(&[("inner.zip", b"PK\x03\x04not-a-valid-zip")]);
    let carrier = g.write("carrier.png", &make_png_with_zip_tail(&outer));
    let output = run(&[
        "--json",
        "--log",
        g.path().join("carve.log").to_str().unwrap(),
        "carve",
        carrier.to_str().unwrap(),
        "--deep",
    ]);

    assert_eq!(output.status.code(), Some(2));
    let value = parse_json_stdout(&output);
    assert_envelope(&value, "carve", false);
    assert_eq!(value["errors"][0]["code"], "operation_failed");
    assert!(value["summary"]["errors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|error| error
            .as_str()
            .is_some_and(|message| message.contains("inner.zip"))));
}

#[test]
fn carve_nested_missing_password_is_exit_three() {
    let g = TempGuard::new("cli_carve_nested_password");
    let locked = build_zip_bytes(&[ZipEntrySpec::encrypted(
        "secret.txt",
        b"flag{carve_locked}",
        "zzz_carve_contract_missing_password",
    )]);
    let carrier = g.write("carrier.png", &make_png_with_zip_tail(&locked));
    let output = run(&[
        "--json",
        "--log",
        g.path().join("carve.log").to_str().unwrap(),
        "carve",
        carrier.to_str().unwrap(),
        "--deep",
    ]);

    assert_eq!(output.status.code(), Some(3));
    let value = parse_json_stdout(&output);
    assert_envelope(&value, "carve", false);
    assert_eq!(value["errors"][0]["code"], "password_not_found");
    assert!(value["summary"]["errors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|error| error
            .as_str()
            .is_some_and(|message| message.contains("无可用密码"))));
}

#[test]
fn crack_missing_password_is_exit_three() {
    let g = TempGuard::new("cli_crack_miss");
    let zip = g.write(
        "locked.zip",
        &build_zip_bytes(&[ZipEntrySpec::encrypted(
            "secret.txt",
            b"flag{not_in_dict}",
            "zzz_cli_contract_missing_password",
        )]),
    );
    let dict = g.write("tiny.txt", b"aaa\nbbb\n");
    let output = run(&[
        "--json",
        "--log",
        g.path().join("crack.log").to_str().unwrap(),
        "crack",
        zip.to_str().unwrap(),
        "--dict",
        dict.to_str().unwrap(),
        "--threads",
        "1",
    ]);
    assert_eq!(
        output.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value = parse_json_stdout(&output);
    assert_envelope(&value, "crack", false);
    assert!(value["summary"]["password"].is_null());
    assert_eq!(value["errors"][0]["code"], "password_not_found");
}

#[test]
fn default_log_filename_and_timestamp_are_explicitly_utc() {
    let g = TempGuard::new("cli_utc_log");
    let output = misckiller()
        .args(["--json", "scan"])
        .arg(g.path())
        .current_dir(g.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn scan");
    assert_eq!(output.status.code(), Some(1));
    let value = parse_json_stdout(&output);
    assert_envelope(&value, "scan", false);

    let logs = g.path().join(".zco_logs");
    let entry = std::fs::read_dir(logs)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with("-UTC.log")
        })
        .expect("UTC log file");
    let body = std::fs::read_to_string(entry).unwrap();
    assert!(
        body.lines().next().unwrap().contains('Z'),
        "log timestamp must be UTC: {body}"
    );
}

#[test]
fn stdout_contains_only_json_when_requested() {
    let g = TempGuard::new("cli_stdout_json");
    g.write("a.zip", &make_clean_zip_bytes(&[("a.txt", b"a")]));
    let output = run(&[
        "--json",
        "--log",
        g.path().join("scan.log").to_str().unwrap(),
        "scan",
        g.path().to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0));
    let value = parse_json_stdout(&output);
    assert_envelope(&value, "scan", true);
    assert!(
        !String::from_utf8_lossy(&output.stderr).is_empty(),
        "logs must go to stderr"
    );
}
