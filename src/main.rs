//! 二进制薄壳：clap 解析 + UTC 日志初始化 + 子命令分发 + 稳定 JSON envelope + 退出码映射。
//!
//! 退出码：0 成功 / 1 未发现归档 / 2 操作失败 / 3 未找到密码 / 4 参数或配置错误。

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use clap::{error::ErrorKind, CommandFactory, Parser};
use serde_json::{json, Value};

use misckiller_archive_kit::archive::{self, ArchiveKind, EntryPassword, EntryPasswordStatus};
use misckiller_archive_kit::carve::{
    is_password_error, unwrap_recursive_with_passwords, UnwrapLimits, UnwrapState,
};
use misckiller_archive_kit::cli::{
    Cli, Command, DEFAULT_MAX_DEPTH, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_OUTPUT_MB,
};
use misckiller_archive_kit::keywords::{KeywordHit, KeywordSearcher};
use misckiller_archive_kit::logging;
use misckiller_archive_kit::scanner::DEFAULT_MAX_SIZE;
use misckiller_archive_kit::JsonReport as Report;
use misckiller_archive_kit::{
    auto, carve, crack, pseudo, scanner, CmdOutcome, KitError, KitResult, Report as LegacyReport,
    EXIT_CRACK_FAILED, EXIT_FIX_FAILED, EXIT_NO_ARCHIVE, EXIT_OK,
};

const EXIT_OPERATION_FAILED: i32 = EXIT_FIX_FAILED;
const EXIT_CONFIG_ERROR: i32 = 4;
const SEARCH_MAX_DEPTH: usize = 24;
const SEARCH_SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    ".cargo",
    "node_modules",
    "__pycache__",
    ".zco_logs",
    "_misckiller_work",
];

fn main() -> ExitCode {
    let started = Instant::now();
    let json_requested = std::env::args_os().any(|arg| arg == "--json");

    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let is_control = matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            );
            if is_control {
                if json_requested {
                    let mut envelope = Report::error("cli", "", "", started.elapsed());
                    envelope.ok = true;
                    envelope.errors.clear();
                    envelope.summary = json!({ "message": error.to_string() });
                    if let Err(e) = emit_json(&envelope) {
                        eprintln!("JSON 输出失败: {e}");
                        return ExitCode::from(EXIT_OPERATION_FAILED as u8);
                    }
                } else if let Err(e) = error.print() {
                    eprintln!("无法输出帮助/版本信息: {e}");
                    return ExitCode::from(EXIT_OPERATION_FAILED as u8);
                }
                return ExitCode::SUCCESS;
            }

            if json_requested {
                eprintln!("{error}");
                let envelope = Report::error(
                    "cli",
                    "invalid_arguments",
                    error.to_string(),
                    started.elapsed(),
                );
                if let Err(e) = emit_json(&envelope) {
                    eprintln!("JSON 输出失败: {e}");
                    return ExitCode::from(EXIT_OPERATION_FAILED as u8);
                }
            } else if let Err(e) = error.print() {
                eprintln!("无法输出参数错误: {e}");
            }
            return ExitCode::from(EXIT_CONFIG_ERROR as u8);
        }
    };

    // 无子命令（如 Windows 双击）等价于对当前目录执行 auto；非 JSON 模式先打印
    // 帮助让用户看到用法与子命令列表，再进入处理。JSON 模式保持 stdout 纯净，
    // 只输出 envelope。
    let command = match cli.command.clone() {
        Some(command) => command,
        None => {
            if !json_requested {
                // StyledStr 实现 Display；帮助文本自带结尾换行。
                eprint!("{}", Cli::command().render_help());
            }
            default_auto_command()
        }
    };
    let command_name = command.name().to_string();

    let log_path = match logging::init(cli.log.as_deref()) {
        Ok(path) => path,
        Err(error) => {
            let message = format!("日志初始化失败: {error}");
            eprintln!("{message}");
            if cli.json {
                let envelope = Report::error(
                    &command_name,
                    "configuration_error",
                    message,
                    started.elapsed(),
                );
                if let Err(e) = emit_json(&envelope) {
                    eprintln!("JSON 输出失败: {e}");
                }
            }
            return ExitCode::from(EXIT_CONFIG_ERROR as u8);
        }
    };

    if let Err(message) = validate_command(&command, &cli.pattern) {
        tracing::error!("参数或配置错误: {message}");
        if cli.json {
            let envelope = Report::error(
                &command_name,
                "configuration_error",
                message,
                started.elapsed(),
            );
            if let Err(e) = emit_json(&envelope) {
                eprintln!("JSON 输出失败: {e}");
                return ExitCode::from(EXIT_OPERATION_FAILED as u8);
            }
        }
        return ExitCode::from(EXIT_CONFIG_ERROR as u8);
    }

    match run_command(&command, &cli, Some(&log_path)) {
        Ok(outcome) => {
            let LegacyReport {
                summary,
                entries,
                results,
                ..
            } = outcome.report;
            let envelope = Report::from_parts(
                &command_name,
                summary,
                entries,
                results,
                outcome.exit_code,
                started.elapsed(),
            );
            if cli.json {
                if let Err(e) = emit_json(&envelope) {
                    tracing::error!("JSON 序列化失败: {e}");
                    return ExitCode::from(EXIT_OPERATION_FAILED as u8);
                }
            }
            ExitCode::from(outcome.exit_code as u8)
        }
        Err(error) => {
            tracing::error!("操作失败: {error}");
            if cli.json {
                let envelope = Report::error(
                    &command_name,
                    "operation_failed",
                    error.to_string(),
                    started.elapsed(),
                );
                if let Err(e) = emit_json(&envelope) {
                    eprintln!("JSON 输出失败: {e}");
                    return ExitCode::from(EXIT_OPERATION_FAILED as u8);
                }
            }
            ExitCode::from(EXIT_OPERATION_FAILED as u8)
        }
    }
}

fn default_auto_command() -> Command {
    Command::Auto {
        dir: None,
        dict: None,
        threads: 0,
        max_depth: DEFAULT_MAX_DEPTH,
        max_output_mb: DEFAULT_MAX_OUTPUT_MB,
        max_entries: DEFAULT_MAX_ENTRIES,
    }
}

fn emit_json(report: &Report) -> Result<(), Box<dyn std::error::Error>> {
    let stdout = std::io::stdout();
    let mut stdout = stdout.lock();
    serde_json::to_writer_pretty(&mut stdout, report)?;
    writeln!(stdout)?;
    Ok(())
}

/// 在产生副作用前验证路径、正则与数值护栏，确保配置错误稳定映射为退出码 4。
fn validate_command(command: &Command, patterns: &[String]) -> Result<(), String> {
    match command {
        Command::Scan { dir, .. } => require_dir(dir)?,
        Command::Detect { file }
        | Command::Fix { file, .. }
        | Command::Fake { file, .. }
        | Command::Crack { file, .. }
        | Command::Carve { file, .. }
        | Command::Unwrap { file, .. } => require_file(file)?,
        Command::Auto { dir, .. } => {
            let root = dir.clone().unwrap_or_else(current_dir);
            require_dir(&root)?;
        }
        Command::Search { dir } => {
            let root = dir
                .as_deref()
                .map(Path::to_path_buf)
                .unwrap_or_else(current_dir);
            require_dir(&root)?;
        }
    }

    let dict = match command {
        Command::Crack { dict, .. } | Command::Auto { dict, .. } | Command::Unwrap { dict, .. } => {
            dict.as_deref()
        }
        _ => None,
    };
    if let Some(path) = dict {
        require_file(path).map_err(|e| format!("字典参数无效: {e}"))?;
    }

    if matches!(command, Command::Auto { .. } | Command::Search { .. }) && !patterns.is_empty() {
        KeywordSearcher::new(patterns).map_err(|e| format!("关键字正则无效: {e}"))?;
    }

    if let Command::Auto {
        max_depth,
        max_output_mb,
        max_entries,
        ..
    }
    | Command::Unwrap {
        max_depth,
        max_output_mb,
        max_entries,
        ..
    } = command
    {
        validate_unwrap_limits(*max_depth, *max_output_mb, *max_entries)?;
    }

    Ok(())
}

fn validate_unwrap_limits(
    max_depth: u32,
    max_output_mb: u64,
    max_entries: u64,
) -> Result<(), String> {
    if max_depth == 0 {
        return Err("--max-depth 必须大于 0".to_string());
    }
    if max_output_mb == 0 {
        return Err("--max-output-mb 必须大于 0".to_string());
    }
    if max_entries == 0 {
        return Err("--max-entries 必须大于 0".to_string());
    }
    max_output_mb
        .checked_mul(1024 * 1024)
        .ok_or_else(|| "--max-output-mb 换算为字节时溢出".to_string())?;
    Ok(())
}

fn require_dir(path: &Path) -> Result<(), String> {
    if path.is_dir() {
        Ok(())
    } else {
        Err(format!("{} 不是目录", path.display()))
    }
}

fn require_file(path: &Path) -> Result<(), String> {
    if path.is_file() {
        Ok(())
    } else {
        Err(format!("{} 不是常规文件", path.display()))
    }
}

fn current_dir() -> PathBuf {
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// 子命令分发。
fn run_command(command: &Command, cli: &Cli, active_log: Option<&Path>) -> KitResult<CmdOutcome> {
    match command {
        Command::Scan { dir, max_size } => scanner::scan_cmd(dir, *max_size),
        Command::Detect { file } => pseudo::detect_cmd(file),
        Command::Fix { file, in_place } => pseudo::fix_cmd(file, *in_place),
        Command::Fake { file, in_place } => pseudo::fake_cmd(file, *in_place),
        Command::Crack {
            file,
            dict,
            threads,
        } => crack::crack_cmd(file, dict.as_deref(), *threads),
        Command::Carve { file, out, deep } => {
            let (report, _outcome, code) = carve::carve_cmd(file, out.as_deref(), *deep)?;
            Ok(CmdOutcome::new(report, code))
        }
        Command::Auto {
            dir,
            dict,
            threads,
            max_depth,
            max_output_mb,
            max_entries,
        } => {
            let root = dir.clone().unwrap_or_else(current_dir);
            let limits = command_limits(*max_depth, *max_output_mb, *max_entries)?;
            auto::auto_run_with_options(&root, dict.as_deref(), &cli.pattern, *threads, &limits)
        }
        Command::Unwrap {
            file,
            dict,
            threads,
            max_depth,
            max_output_mb,
            max_entries,
        } => run_unwrap(
            file,
            dict.as_deref(),
            *threads,
            *max_depth,
            *max_output_mb,
            *max_entries,
        ),
        Command::Search { dir } => {
            let root = dir.clone().unwrap_or_else(current_dir);
            run_search(&root, &cli.pattern, active_log)
        }
    }
}

/// 统一 ZIP/RAR/7z 解包：先验证字典，再把逐条目密码映射交给递归解包器。
fn run_unwrap(
    file: &Path,
    dict: Option<&Path>,
    threads: usize,
    max_depth: u32,
    max_output_mb: u64,
    max_entries: u64,
) -> KitResult<CmdOutcome> {
    let kind = archive::detect_archive(file)?;
    if kind == ArchiveKind::Other {
        let mut report = LegacyReport::new("unwrap");
        report.summary = json!({
            "file": file.display().to_string(),
            "verdict": "not-an-archive",
        });
        return Ok(CmdOutcome::new(report, EXIT_NO_ARCHIVE));
    }

    let threads = if threads == 0 {
        std::thread::available_parallelism()
            .map(|value| value.get())
            .unwrap_or(1)
    } else {
        threads
    };
    let crack = archive::crack_archive(file, dict, threads)?;
    let mut passwords = Vec::new();
    let mut missing_password = crack
        .warnings
        .iter()
        .any(|warning| warning.starts_with("unsupported:"));
    for entry in &crack.entries {
        match entry.status {
            EntryPasswordStatus::Plaintext => {}
            EntryPasswordStatus::Cracked => {
                let Some(password) = &entry.password else {
                    return Err(KitError::msg(format!(
                        "{} 的条目 {} 标记为已爆破但缺少密码",
                        file.display(),
                        entry.entry
                    )));
                };
                if kind == ArchiveKind::SevenZ {
                    if crack.archive_password.is_none() {
                        passwords.push(EntryPassword::Archive(password.clone()));
                    }
                } else {
                    passwords.push(EntryPassword::Entry {
                        name: entry.entry.clone(),
                        password: password.clone(),
                    });
                }
            }
            EntryPasswordStatus::NotFound | EntryPasswordStatus::Unsupported => {
                missing_password = true;
            }
        }
    }
    if let Some(password) = &crack.archive_password {
        passwords.push(EntryPassword::Archive(password.clone()));
    }
    if missing_password && passwords.is_empty() {
        let mut report = LegacyReport::new("unwrap");
        report.summary = json!({
            "file": file.display().to_string(),
            "password": null,
            "entries": crack.entries,
            "warnings": crack.warnings,
        });
        return Ok(CmdOutcome::new(report, EXIT_CRACK_FAILED));
    }

    let limits = command_limits(max_depth, max_output_mb, max_entries)?;
    let mut state = UnwrapState::default();
    let mut hits = Vec::new();
    let outcome =
        unwrap_recursive_with_passwords(file, &passwords, &limits, 0, &mut state, &mut hits)?;

    let mut report = LegacyReport::new("unwrap");
    report.summary = json!({
        "file": file.display().to_string(),
        "kind": format!("{kind:?}"),
        "crack_warnings": crack.warnings,
        "archives": outcome.archives,
        "nested": outcome.nested_zips,
        "total_bytes": state.total_bytes,
        "total_entries": state.total_entries,
        "truncated": state.truncated,
        "skipped_encrypted": state.skipped_encrypted,
        "skipped_symlinks": state.skipped_symlinks,
        "errors": outcome.errors,
        "external_tools": outcome.external_tools,
        "extracted_roots": outcome
            .extracted_roots
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>(),
        "passwords": passwords.iter().map(|value| match value {
            EntryPassword::Archive(password) => json!({"scope": "archive", "password": password}),
            EntryPassword::Entry { name, password } => json!({"scope": "entry", "entry": name, "password": password}),
        }).collect::<Vec<_>>(),
    });
    report.push_result(json!({
        "kind": "unwrap",
        "archive": file.display().to_string(),
        "archives": outcome.archives,
        "nested": outcome.nested_zips,
        "total_bytes": state.total_bytes,
        "total_entries": state.total_entries,
    }));
    let exit_code = unwrap_exit_code(missing_password, &state, &outcome.errors);
    Ok(CmdOutcome::new(report, exit_code))
}

fn unwrap_exit_code(missing_password: bool, state: &UnwrapState, errors: &[String]) -> i32 {
    let password_missing = missing_password || errors.iter().any(|error| is_password_error(error));
    if state.truncated || errors.iter().any(|error| !is_password_error(error)) {
        EXIT_OPERATION_FAILED
    } else if password_missing {
        EXIT_CRACK_FAILED
    } else {
        EXIT_OK
    }
}

fn command_limits(max_depth: u32, max_output_mb: u64, max_entries: u64) -> KitResult<UnwrapLimits> {
    Ok(UnwrapLimits {
        max_depth,
        max_total_bytes: max_output_mb
            .checked_mul(1024 * 1024)
            .ok_or_else(|| KitError::msg("--max-output-mb 换算为字节时溢出"))?,
        max_entries,
    })
}

/// 目录递归关键字搜索；跳过产物目录、符号链接与超过扫描阈值的文件。
fn run_search(
    root: &Path,
    patterns: &[String],
    active_log: Option<&Path>,
) -> KitResult<CmdOutcome> {
    let mut searcher = KeywordSearcher::new(patterns)?;
    let active_log = active_log.and_then(|path| std::fs::canonicalize(path).ok());
    let mut files = Vec::new();
    collect_search_files(root, 0, &mut files, true, active_log.as_deref())?;
    files.sort();
    files.dedup();

    let mut hits = Vec::new();
    let mut files_scanned = 0u64;
    let mut files_skipped = 0u64;
    for file in files {
        let metadata = match std::fs::metadata(&file) {
            Ok(metadata) => metadata,
            Err(error) => {
                files_skipped += 1;
                tracing::warn!("跳过无法读取元数据的文件 {}: {}", file.display(), error);
                continue;
            }
        };
        if metadata.len() > DEFAULT_MAX_SIZE {
            files_skipped += 1;
            tracing::debug!("跳过大文件 {}（{} 字节）", file.display(), metadata.len());
            continue;
        }
        let data = match std::fs::read(&file) {
            Ok(data) => data,
            Err(error) => {
                files_skipped += 1;
                tracing::warn!("跳过无法读取的文件 {}: {}", file.display(), error);
                continue;
            }
        };
        if data.is_empty() {
            continue;
        }
        files_scanned += 1;
        hits.extend(searcher.search(&data, &file));
    }

    let mut report = LegacyReport::new("search");
    report.summary = json!({
        "root": root.display().to_string(),
        "files_scanned": files_scanned,
        "files_skipped": files_skipped,
        "hits": hits.len(),
    });
    for hit in &hits {
        report.push_result(keyword_hit_json(hit));
    }
    Ok(CmdOutcome::new(report, EXIT_OK))
}

fn collect_search_files(
    dir: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
    is_root: bool,
    active_log: Option<&Path>,
) -> KitResult<()> {
    if depth > SEARCH_MAX_DEPTH {
        return Ok(());
    }
    let read_dir = match std::fs::read_dir(dir) {
        Ok(read_dir) => read_dir,
        Err(error) if is_root => return Err(KitError::Io(error)),
        Err(error) => {
            tracing::warn!("跳过无法读取的目录 {}: {}", dir.display(), error);
            return Ok(());
        }
    };

    for entry in read_dir {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                tracing::warn!("跳过目录项 {}: {}", dir.display(), error);
                continue;
            }
        };
        let path = entry.path();
        if active_log.is_some_and(|log| {
            path.as_path() == log || std::fs::canonicalize(&path).ok().as_deref() == Some(log)
        }) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if SEARCH_SKIP_DIRS.contains(&name.as_str()) {
            continue;
        }
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(_) => continue,
        };
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            collect_search_files(&path, depth + 1, out, false, active_log)?;
        } else if file_type.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

fn keyword_hit_json(hit: &KeywordHit) -> Value {
    json!({
        "kind": "keyword_hit",
        "channel": hit.channel,
        "pattern": hit.pattern,
        "value": hit.value,
        "file": hit.file.display().to_string(),
        "offset": hit.offset,
        "source_offset": hit.source_offset,
        "archive": hit.archive.as_ref().map(|path| path.display().to_string()),
        "entry": hit.entry,
        "output_path": hit.output_path.as_ref().map(|path| path.display().to_string()),
        "elapsed_ms": hit.elapsed_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_encrypted_headers_are_password_failures() {
        assert!(is_password_error(
            "unwrap inner.7z: unsupported: sevenz-header-encryption: 无密码无法检查"
        ));
        assert!(is_password_error(
            "unwrap inner.rar: unsupported: rar-header-encryption: 无密码无法检查"
        ));
    }

    #[test]
    fn cracked_result_without_password_is_an_operation_failure() {
        let error = "password inner.zip: 条目 secret.txt 标记为已解密但缺少密码";
        assert!(!is_password_error(error));
        assert_eq!(
            unwrap_exit_code(false, &UnwrapState::default(), &[error.to_string()]),
            EXIT_OPERATION_FAILED
        );
    }
}
