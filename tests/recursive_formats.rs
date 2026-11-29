//! 跨格式递归、共享限额与 auto 七阶段流水线集成测试。
//!
//! 所有 ZIP/RAR/7z fixture 均在运行时生成；不依赖外部样本或 ignored 占位。
//!
//! 本 crate 通过 `#[path]` 直接包含 src 模块（与库入口相同的错误契约下编译）；
//! 源模块中未被本测试使用的项在测试 crate 上下文会触发 dead_code，
//! 故整体放行该 lint，不掩盖测试自身代码的其他告警。

#![allow(dead_code)]

#[path = "../src/archive.rs"]
mod archive;
#[path = "../src/auto.rs"]
mod auto;
#[path = "../src/carve.rs"]
mod carve;
#[path = "../src/crack.rs"]
mod crack;
#[path = "../src/keywords.rs"]
mod keywords;
#[path = "../src/limits.rs"]
mod limits;
#[path = "../src/pseudo.rs"]
mod pseudo;
#[path = "../src/rar.rs"]
mod rar;
#[path = "../src/scanner.rs"]
mod scanner;
#[path = "../src/sevenz.rs"]
mod sevenz;
#[path = "../src/zipinfo.rs"]
mod zipinfo;

mod common;

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use common::{
    build_zip_bytes, make_base64_zip_text, make_clean_zip_bytes, make_png_with_zip_tail,
    make_reversed_zip_bytes, TempGuard, ZipEntrySpec,
};
use limits::{UnwrapLimits, UnwrapState};
use sevenz_rust2::encoder_options::AesEncoderOptions;
use sevenz_rust2::{ArchiveEntry, ArchiveWriter, EncoderMethod, Password};

// lib.rs 的模块接线属于其他集成部分；本测试 crate 提供相同的最小错误/报告契约。
#[derive(Debug, thiserror::Error)]
enum KitError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("zip error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("{0}")]
    Other(String),
}

impl KitError {
    fn msg(value: impl Into<String>) -> Self {
        Self::Other(value.into())
    }
}

type KitResult<T> = Result<T, KitError>;

#[derive(Debug)]
struct CmdOutcome {
    report: Report,
    exit_code: i32,
}

impl CmdOutcome {
    fn new(report: Report, exit_code: i32) -> Self {
        Self { report, exit_code }
    }
}

#[derive(Debug, serde::Serialize)]
struct Report {
    command: String,
    summary: serde_json::Value,
    entries: Vec<serde_json::Value>,
    results: Vec<serde_json::Value>,
}

impl Report {
    fn new(command: &str) -> Self {
        Self {
            command: command.to_string(),
            summary: serde_json::json!({}),
            entries: Vec::new(),
            results: Vec::new(),
        }
    }

    fn push_entry(&mut self, value: serde_json::Value) {
        self.entries.push(value);
    }

    fn push_result(&mut self, value: serde_json::Value) {
        self.results.push(value);
    }

    fn with_summary(mut self, summary: serde_json::Value) -> Self {
        self.summary = summary;
        self
    }
}

const EXIT_OK: i32 = 0;
const EXIT_NO_ARCHIVE: i32 = 1;
const EXIT_FIX_FAILED: i32 = 2;
const EXIT_CRACK_FAILED: i32 = 3;
const VERDICT_CLEAN: &str = "clean";
const VERDICT_PSEUDO: &str = "pseudo-encrypted";
const VERDICT_REAL: &str = "real-encrypted";
const VERDICT_INCONSISTENT: &str = "inconsistent";

// #[path] 包含的 src 模块在 lib 上下文调用 `crate::suggestion_for`（lib.rs）；
// 测试 crate 的 crate root 是本文件，必须提供同名函数供其解析。
// 该引用源自自身已 dead 的调用者时会被判 dead_code，由文件级 allow 放行。
fn suggestion_for(verdict: &str) -> &'static str {
    match verdict {
        VERDICT_CLEAN => "无需处理",
        VERDICT_PSEUDO => "fix 修复（misckiller fix <FILE>）",
        VERDICT_INCONSISTENT => "fix 修复（统一清除 bit0）",
        VERDICT_REAL => "crack 爆破（misckiller crack <FILE>）",
        _ => "人工分析",
    }
}

fn zip_with_file(name: &str, data: &[u8]) -> Vec<u8> {
    build_zip_bytes(&[ZipEntrySpec::stored(name, data)])
}

fn rar_bytes(entries: &[(&str, &[u8])], password: Option<&str>) -> Vec<u8> {
    let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar50);
    for (name, data) in entries {
        builder
            .add_bytes((*name).as_bytes().to_vec(), data.to_vec(), None, None)
            .unwrap();
    }
    builder
        .password(password.map(|value| value.as_bytes().to_vec()))
        .to_bytes()
        .unwrap()
}

fn sevenz_bytes(entries: &[(&str, &[u8])], password: Option<&str>) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    if let Some(password) = password {
        writer.set_content_methods(vec![
            AesEncoderOptions::new(Password::new(password)).into(),
            EncoderMethod::LZMA2.into(),
        ]);
        // 内容加密、头部保持可见：scanner 需要在无密码下读到条目与加密状态。
        writer.set_encrypt_header(false);
    }
    for (name, data) in entries {
        writer
            .push_archive_entry(
                ArchiveEntry::new_file(name),
                Some(Cursor::new(data.to_vec())),
            )
            .unwrap();
    }
    writer.finish().unwrap().into_inner()
}

/// ZIP → RAR → 7z → ZIP，每一层恰好一个文件条目。
fn cross_format_chain() -> Vec<u8> {
    let flag_zip = zip_with_file("flag.txt", b"flag{cross_format_recursive}");
    let inner_7z = sevenz_bytes(&[("flag.zip", &flag_zip)], None);
    let middle_rar = rar_bytes(&[("inner.7z", &inner_7z)], None);
    zip_with_file("payload.rar", &middle_rar)
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let reader =
        fs::read_dir(dir).unwrap_or_else(|error| panic!("read_dir {}: {error}", dir.display()));
    for entry in reader {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn assert_flag_under(roots: &[PathBuf], expected: &[u8]) {
    let mut files = Vec::new();
    for root in roots {
        collect_files(root, &mut files);
    }
    assert!(
        files.iter().any(|path| {
            path.file_name().and_then(|name| name.to_str()) == Some("flag.txt")
                && fs::read(path).ok().as_deref() == Some(expected)
        }),
        "递归产物中未找到 flag.txt；files={files:?}"
    );
}

#[test]
fn recursive_zip_rar_sevenz_share_state_and_allocate_unique_directories() {
    let temp = TempGuard::new("recursive_cross_format");
    let outer = temp.write("outer.zip", &cross_format_chain());
    let limits = UnwrapLimits::default();
    let mut state = UnwrapState::default();
    let mut hits = Vec::new();

    let first = carve::unwrap_recursive(&outer, None, &limits, 0, &mut state, &mut hits)
        .expect("first recursive unwrap");
    assert!(first.errors.is_empty(), "errors={:?}", first.errors);
    assert_eq!(first.archives, 4, "ZIP/RAR/7z/ZIP 四层都应解包");
    assert_eq!(first.nested_zips, 1, "仅最内层 ZIP 属于嵌套 ZIP");
    assert_eq!(state.total_entries, 4, "四层各输出一个文件条目");
    assert_eq!(first.state, state, "outcome 必须返回共享状态快照");
    assert_flag_under(&first.extracted_roots, b"flag{cross_format_recursive}");
    assert_eq!(
        first.extracted_roots[0],
        outer.parent().unwrap().join("outer_extracted")
    );

    let second = carve::unwrap_recursive(&outer, None, &limits, 0, &mut state, &mut hits)
        .expect("second recursive unwrap");
    assert!(second.errors.is_empty(), "errors={:?}", second.errors);
    assert_eq!(second.archives, 4);
    assert_eq!(state.total_entries, 8, "第二次调用必须累计而非重置");
    assert_eq!(
        second.extracted_roots[0],
        outer.parent().unwrap().join("outer_extracted.1"),
        "重复解包必须使用唯一目录，避免 create_new 冲突"
    );
}

#[test]
fn recursive_depth_limit_stops_before_next_format() {
    let temp = TempGuard::new("recursive_depth");
    let outer = temp.write("outer.zip", &cross_format_chain());
    let limits = UnwrapLimits {
        max_depth: 2,
        ..UnwrapLimits::default()
    };
    let mut state = UnwrapState::default();
    let outcome = carve::unwrap_recursive(&outer, None, &limits, 0, &mut state, &mut Vec::new())
        .expect("depth-limited unwrap");

    assert_eq!(outcome.archives, 2, "只解外层 ZIP 与中层 RAR");
    assert!(
        !state.truncated,
        "深度上限只停止当前分支，不污染其他顶层归档"
    );
    assert!(outcome
        .errors
        .iter()
        .any(|error| error.contains("max-depth")));
    assert!(!outer
        .parent()
        .unwrap()
        .join("outer_extracted")
        .join("payload_extracted")
        .join("inner_extracted")
        .exists());
}

#[test]
fn recursive_entry_limit_is_shared_across_formats_and_stops_queue() {
    let temp = TempGuard::new("recursive_entry_limit");
    let outer = temp.write("outer.zip", &cross_format_chain());
    let limits = UnwrapLimits {
        max_entries: 2,
        ..UnwrapLimits::default()
    };
    let mut state = UnwrapState::default();
    let outcome = carve::unwrap_recursive(&outer, None, &limits, 0, &mut state, &mut Vec::new())
        .expect("entry-limited unwrap");

    assert_eq!(outcome.archives, 2, "前两个格式共享条目预算");
    assert_eq!(state.total_entries, 2);
    assert!(state.truncated, "第三个格式必须触发共享限额");
    assert!(outcome
        .errors
        .iter()
        .any(|error| error.contains("limit exceeded")));
    assert!(!outer
        .parent()
        .unwrap()
        .join("outer_extracted")
        .join("payload_extracted")
        .join("inner_extracted")
        .exists());
}

#[test]
fn recursive_byte_limit_stops_before_writing_oversized_archive() {
    let temp = TempGuard::new("recursive_byte_limit");
    let outer = temp.write("outer.zip", &cross_format_chain());
    let limits = UnwrapLimits {
        max_total_bytes: 1,
        max_entries: 100,
        ..UnwrapLimits::default()
    };
    let mut state = UnwrapState::default();
    let outcome = carve::unwrap_recursive(&outer, None, &limits, 0, &mut state, &mut Vec::new())
        .expect("byte-limited unwrap");

    assert_eq!(outcome.archives, 0);
    assert_eq!(state.total_bytes, 0, "预检失败不得写出超额条目");
    assert!(state.truncated);
    assert!(outcome
        .errors
        .iter()
        .any(|error| error.contains("limit exceeded")));
}

#[test]
fn recursive_unsupported_format_is_reported() {
    let temp = TempGuard::new("recursive_unsupported");
    let plain = temp.write("plain.bin", b"not an archive");
    let mut state = UnwrapState::default();
    let outcome = carve::unwrap_recursive(
        &plain,
        None,
        &UnwrapLimits::default(),
        0,
        &mut state,
        &mut Vec::new(),
    )
    .expect("unsupported outcome");

    assert_eq!(outcome.archives, 0);
    assert!(outcome
        .errors
        .iter()
        .any(|error| error.starts_with("unsupported:")));
}

#[test]
fn recursive_missing_password_is_reported_in_outcome_errors() {
    let temp = TempGuard::new("recursive_missing_password");
    let archive = temp.write(
        "encrypted.zip",
        &build_zip_bytes(&[ZipEntrySpec::encrypted(
            "secret.txt",
            b"flag{not_extracted}",
            "ctf2026",
        )]),
    );
    let mut state = UnwrapState::default();
    let outcome = carve::unwrap_recursive(
        &archive,
        None,
        &UnwrapLimits::default(),
        0,
        &mut state,
        &mut Vec::new(),
    )
    .expect("missing-password outcome");

    assert_eq!(state.skipped_encrypted, 1);
    assert!(outcome
        .errors
        .iter()
        .any(|error| { error.contains("secret.txt") && error.contains("无可用密码") }));
}

#[test]
fn recursive_symlink_warning_is_not_an_operation_error() {
    let temp = TempGuard::new("recursive_symlink_warning");
    let archive = temp.write(
        "links.zip",
        &build_zip_bytes(&[
            ZipEntrySpec::stored("plain.txt", b"plain"),
            ZipEntrySpec::symlink("link", "../outside"),
        ]),
    );
    let mut state = UnwrapState::default();
    let outcome = carve::unwrap_recursive(
        &archive,
        None,
        &UnwrapLimits::default(),
        0,
        &mut state,
        &mut Vec::new(),
    )
    .expect("symlink-limited unwrap");

    assert_eq!(state.skipped_symlinks, 1);
    assert!(outcome.errors.is_empty(), "errors={:?}", outcome.errors);
    assert!(temp.path().join("links_extracted/plain.txt").is_file());
    assert!(!temp.path().join("links_extracted/link").exists());
}

#[test]
fn keyword_hits_keep_optional_context_for_plain_files() {
    let mut searcher = keywords::KeywordSearcher::new(&[]).expect("keyword searcher");
    let hits = searcher.search(b"flag{plain_context}", Path::new("plain.txt"));
    let hit = hits
        .iter()
        .find(|hit| hit.value == "flag{plain_context}")
        .expect("plain keyword hit");
    assert!(hit.archive.is_none());
    assert!(hit.entry.is_none());
    assert!(hit.output_path.is_none());
    assert!(hit.elapsed_ms.is_none());
}

#[test]
fn scanner_reports_rar_and_sevenz_entries_and_encryption() {
    let temp = TempGuard::new("scanner_native_formats");
    let plain_rar = temp.write("plain.rar", &rar_bytes(&[("one.txt", b"one")], None));
    let plain_7z = temp.write("plain.7z", &sevenz_bytes(&[("two.txt", b"two")], None));
    let encrypted_rar = temp.write(
        "encrypted.rar",
        &rar_bytes(&[("secret.txt", b"secret")], Some("password")),
    );
    let encrypted_7z = temp.write(
        "encrypted.7z",
        &sevenz_bytes(&[("secret.txt", b"secret")], Some("123456")),
    );

    for path in [&plain_rar, &plain_7z] {
        let entry = scanner::inspect_file(path, scanner::DEFAULT_MAX_SIZE).expect("scan entry");
        assert_eq!(entry.entries, Some(1));
        assert_eq!(entry.encrypted_state, "none");
        assert_eq!(entry.verdict, VERDICT_CLEAN);
    }
    for path in [&encrypted_rar, &encrypted_7z] {
        let entry = scanner::inspect_file(path, scanner::DEFAULT_MAX_SIZE).expect("scan entry");
        assert_eq!(entry.entries, Some(1));
        assert_eq!(entry.encrypted_state, VERDICT_REAL);
        assert_eq!(entry.verdict, VERDICT_REAL);
    }
}

#[test]
fn scanner_and_auto_preserve_native_inspection_errors() {
    let temp = TempGuard::new("scanner_native_error");
    let broken = temp.write("broken.rar", b"Rar!\x1a\x07\x00truncated");

    let (entries, errors) = scanner::scan_dir_with_errors(temp.path(), scanner::DEFAULT_MAX_SIZE)
        .expect("scan broken RAR");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, broken);
    assert_eq!(entries[0].entries, None);
    assert_eq!(entries[0].encrypted_state, "unreadable");
    assert!(errors
        .iter()
        .any(|error| { error.contains("broken.rar") && error.starts_with("inspect ") }));

    let scan = scanner::scan_cmd(temp.path(), Some(scanner::DEFAULT_MAX_SIZE))
        .expect("scan command broken RAR");
    assert_eq!(scan.exit_code, EXIT_FIX_FAILED);

    let outcome = auto::auto_run(temp.path(), None, &[]).expect("auto broken RAR");
    assert_eq!(outcome.exit_code, EXIT_FIX_FAILED);
    assert!(outcome.report.summary["errors"]
        .as_array()
        .expect("errors array")
        .iter()
        .any(|error| {
            error.as_str().is_some_and(|message| {
                message.contains("broken.rar") && message.starts_with("inspect ")
            })
        }));
}

#[test]
fn auto_recurses_across_formats_and_annotates_keyword_context() {
    let temp = TempGuard::new("auto_cross_format");
    temp.write("outer.zip", &cross_format_chain());
    let outcome = auto::auto_run_with_options(temp.path(), None, &[], 2, &UnwrapLimits::default())
        .expect("auto cross-format");

    assert_eq!(
        outcome.exit_code, EXIT_OK,
        "errors={:?}",
        outcome.report.summary["errors"]
    );
    assert_eq!(outcome.report.summary["processed_archives"], 4);
    assert_eq!(outcome.report.summary["unwrapped_entries"], 4);
    assert_eq!(outcome.report.summary["threads"], 2);
    let outer = temp.path().join("outer.zip").display().to_string();
    assert!(
        !outcome.report.results.iter().any(|result| {
            result["kind"] == "carve" && result["file"].as_str() == Some(outer.as_str())
        }),
        "已成功解包的归档本体不得把正常 Stored 条目重复 carve 成新归档"
    );
    assert_eq!(
        outcome
            .report
            .results
            .iter()
            .filter(|result| result["kind"] == "stage")
            .count(),
        7,
        "auto 必须固定记录七阶段"
    );
    let hit = outcome
        .report
        .results
        .iter()
        .find(|result| {
            result["kind"] == "keyword_hit"
                && result["value"].as_str() == Some("flag{cross_format_recursive}")
                && result["archive"].is_string()
        })
        .expect("带归档上下文的关键字命中");
    assert_eq!(hit["entry"], "flag.txt");
    assert!(hit["output_path"].is_string());
    assert!(hit["line"].is_u64());
    assert!(hit["elapsed_ms"].is_u64());
}

#[test]
fn auto_without_direct_archive_still_runs_seven_stages_and_carves_hidden_zip() {
    let temp = TempGuard::new("auto_hidden_only");
    temp.write(
        "carrier.png",
        &make_png_with_zip_tail(&zip_with_file("flag.txt", b"flag{hidden_only}")),
    );

    let outcome = auto::auto_run_with_options(temp.path(), None, &[], 0, &UnwrapLimits::default())
        .expect("auto hidden-only carrier");

    assert_eq!(
        outcome.exit_code, EXIT_OK,
        "errors={:?}",
        outcome.report.summary["errors"]
    );
    assert_eq!(outcome.report.summary["found"], 0);
    assert_eq!(outcome.report.summary["processed_archives"], 1);
    assert!(outcome.report.summary["threads"].as_u64().unwrap() >= 1);
    assert_eq!(
        outcome
            .report
            .results
            .iter()
            .filter(|result| result["kind"] == "stage")
            .count(),
        7
    );
    assert!(outcome.report.results.iter().any(|result| {
        result["kind"] == "keyword_hit" && result["value"].as_str() == Some("flag{hidden_only}")
    }));
}

#[test]
fn auto_repairs_pseudo_entry_in_mixed_zip_and_cracks_real_entry() {
    let temp = TempGuard::new("auto_mixed_zip");
    let mut pseudo = ZipEntrySpec::stored("pseudo.txt", b"flag{mixed_pseudo}");
    pseudo.central_flags = 0x0001;
    let real = ZipEntrySpec::encrypted("secret.txt", b"flag{mixed_real}", "ctf2026");
    temp.write("mixed.zip", &build_zip_bytes(&[pseudo, real]));

    let outcome = auto::auto_run(temp.path(), None, &[]).expect("auto mixed zip");
    assert_eq!(
        outcome.exit_code, EXIT_OK,
        "errors={:?}",
        outcome.report.summary["errors"]
    );
    assert_eq!(outcome.report.summary["fixed"], 1);
    assert_eq!(outcome.report.summary["cracked"], 1);
    for value in ["flag{mixed_pseudo}", "flag{mixed_real}"] {
        assert!(outcome.report.results.iter().any(|result| {
            result["kind"] == "keyword_hit" && result["value"].as_str() == Some(value)
        }));
    }
}

#[test]
fn auto_maps_distinct_passwords_for_entries_in_one_zip() {
    let temp = TempGuard::new("auto_multi_password");
    temp.write(
        "multi.zip",
        &build_zip_bytes(&[
            ZipEntrySpec::encrypted("first.txt", b"flag{first_password}", "ctf2026"),
            ZipEntrySpec::encrypted("second.txt", b"flag{second_password}", "password"),
        ]),
    );

    let outcome = auto::auto_run(temp.path(), None, &[]).expect("auto multi-password ZIP");
    assert_eq!(
        outcome.exit_code, EXIT_OK,
        "errors={:?}",
        outcome.report.summary["errors"]
    );
    assert_eq!(outcome.report.summary["cracked"], 1);
    assert_eq!(outcome.report.summary["processed_archives"], 1);
    let passwords = outcome.report.summary["passwords"].as_array().unwrap();
    assert_eq!(passwords.len(), 2, "每个加密条目必须保留独立密码映射");
    for (entry, password) in [("first.txt", "ctf2026"), ("second.txt", "password")] {
        assert!(passwords.iter().any(|record| {
            record["entry"].as_str() == Some(entry) && record["password"].as_str() == Some(password)
        }));
    }
    for value in ["flag{first_password}", "flag{second_password}"] {
        assert!(outcome.report.results.iter().any(|result| {
            result["kind"] == "keyword_hit" && result["value"].as_str() == Some(value)
        }));
    }
}

#[test]
fn auto_cracks_encrypted_rar_and_sevenz_before_safe_unwrap() {
    let temp = TempGuard::new("auto_encrypted_native");
    temp.write(
        "encrypted.rar",
        &rar_bytes(&[("rar.txt", b"flag{auto_rar}")], Some("password")),
    );
    temp.write(
        "encrypted.7z",
        &sevenz_bytes(&[("seven.txt", b"flag{auto_7z}")], Some("123456")),
    );

    let outcome = auto::auto_run_with_options(temp.path(), None, &[], 1, &UnwrapLimits::default())
        .expect("auto encrypted RAR/7z");
    assert_eq!(
        outcome.exit_code, EXIT_OK,
        "errors={:?}",
        outcome.report.summary["errors"]
    );
    assert_eq!(outcome.report.summary["cracked"], 2);
    assert_eq!(outcome.report.summary["processed_archives"], 2);
    for value in ["flag{auto_rar}", "flag{auto_7z}"] {
        assert!(outcome.report.results.iter().any(|result| {
            result["kind"] == "keyword_hit" && result["value"].as_str() == Some(value)
        }));
    }
}

#[test]
fn auto_carve_embedded_reversed_decoded_products_share_recursive_state() {
    let temp = TempGuard::new("auto_carve_shared");
    temp.write(
        "anchor.zip",
        &make_clean_zip_bytes(&[("anchor.txt", b"anchor")]),
    );
    temp.write(
        "hidden.png",
        &make_png_with_zip_tail(&zip_with_file("zip.txt", b"flag{carve_zip}")),
    );
    temp.write(
        "reversed.bin",
        &make_reversed_zip_bytes(&rar_bytes(&[("rar.txt", b"flag{carve_rar}")], None)),
    );
    let seven = sevenz_bytes(&[("seven.txt", b"flag{carve_7z}")], None);
    temp.write("payload.txt", make_base64_zip_text(&seven).as_bytes());

    let outcome = auto::auto_run(temp.path(), None, &[]).expect("auto carve products");
    assert_eq!(
        outcome.exit_code, EXIT_OK,
        "errors={:?}",
        outcome.report.summary["errors"]
    );
    assert_eq!(
        outcome.report.summary["processed_archives"], 4,
        "anchor + 三种 carve 产物"
    );
    assert_eq!(
        outcome.report.summary["unwrapped_entries"], 4,
        "所有产物共享同一状态"
    );
    assert!(!outcome.report.summary["truncated"].as_bool().unwrap());
    for value in ["flag{carve_zip}", "flag{carve_rar}", "flag{carve_7z}"] {
        assert!(outcome.report.results.iter().any(|result| {
            result["kind"] == "keyword_hit" && result["value"].as_str() == Some(value)
        }));
    }
}

#[test]
fn auto_carve_product_discovers_nested_carve_payload() {
    let temp = TempGuard::new("auto_nested_carve");
    let flag_zip = zip_with_file("flag.txt", b"flag{nested_carve}");
    let hidden = make_png_with_zip_tail(&flag_zip);
    // 中层 ZIP 使用 Deflated，避免内层 ZIP 签名直接暴露在载体字节中。
    let middle = make_clean_zip_bytes(&[("hidden.png", &hidden)]);
    temp.write("carrier.png", &make_png_with_zip_tail(&middle));

    let outcome = auto::auto_run(temp.path(), None, &[]).expect("auto nested carve");
    assert_eq!(
        outcome.exit_code, EXIT_OK,
        "errors={:?}",
        outcome.report.summary["errors"]
    );
    assert_eq!(outcome.report.summary["processed_archives"], 2);
    assert_eq!(outcome.report.summary["unwrapped_entries"], 2);
    assert!(outcome.report.results.iter().any(|result| {
        result["kind"] == "keyword_hit"
            && result["value"].as_str() == Some("flag{nested_carve}")
            && result["archive"].is_string()
            && result["entry"].as_str() == Some("flag.txt")
    }));
}

#[test]
fn auto_shared_limit_stops_carve_product_recursion() {
    let temp = TempGuard::new("auto_carve_limit");
    temp.write(
        "anchor.zip",
        &make_clean_zip_bytes(&[("anchor.txt", b"anchor")]),
    );
    temp.write(
        "a-hidden.png",
        &make_png_with_zip_tail(&zip_with_file("zip.txt", b"flag{first}")),
    );
    temp.write(
        "z-reversed.bin",
        &make_reversed_zip_bytes(&rar_bytes(&[("rar.txt", b"flag{second}")], None)),
    );
    let limits = UnwrapLimits {
        max_entries: 2,
        ..UnwrapLimits::default()
    };
    let outcome =
        auto::auto_run_with_options(temp.path(), None, &[], 0, &limits).expect("auto carve limit");

    assert_eq!(outcome.report.summary["unwrapped_entries"], 2);
    assert!(outcome.report.summary["truncated"].as_bool().unwrap());
    assert_eq!(outcome.exit_code, EXIT_FIX_FAILED);
    assert!(outcome.report.summary["errors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|error| error
            .as_str()
            .unwrap_or_default()
            .contains("limit exceeded")));
    assert!(outcome
        .report
        .results
        .iter()
        .any(|result| result["kind"] == "unwrap"));
}
