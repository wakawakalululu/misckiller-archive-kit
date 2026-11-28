//! 目录递归扫描：魔数优先 + 扩展名辅助识别压缩包。
//! 输出 `路径|类型|条目数|加密状态|判定`；`--max-size` 默认 200MB 跳过大文件。

use std::path::{Path, PathBuf};

use crate::pseudo::{classify_entry, classify_zip};
use crate::zipinfo::{map_or_read, parse_zip_bytes, sniff_head};
use crate::{CmdOutcome, KitError, KitResult, Report};

/// 默认大文件跳过阈值：200MB。
pub const DEFAULT_MAX_SIZE: u64 = 200 * 1024 * 1024;

/// 递归深度上限。
const MAX_DEPTH: usize = 24;

/// 扫描时跳过的目录名（产物自扫描防护）。
const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    ".zco_logs",
    "_misckiller_work",
    "node_modules",
    "__pycache__",
    ".cargo",
];

/// 单条扫描记录。
#[derive(Debug, Clone)]
pub struct ScanEntry {
    /// 文件路径。
    pub path: PathBuf,
    /// 类型名（zip/jar/.../unknown）。
    pub kind: String,
    /// ZIP/RAR/7z 可解析时的条目数；其他容器或解析失败为 None。
    pub entries: Option<usize>,
    /// ZIP/RAR/7z 的加密状态；其他容器为 n/a。
    pub encrypted_state: String,
    /// 整体判定。
    pub verdict: String,
    /// 文件大小。
    pub size: u64,
    /// 识别依据：magic / extension。
    pub by: String,
}

impl ScanEntry {
    /// 是否识别为压缩包/容器。
    pub fn is_archive(&self) -> bool {
        self.kind != "unknown"
    }
}

/// 扩展名辅助映射（魔数不可见时的兜底）。
fn extension_kind(path: &Path) -> Option<&'static str> {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let kind = match ext.as_str() {
        "zip" | "jar" | "apk" | "ipa" | "war" | "docx" | "xlsx" | "pptx" | "epub" | "odt"
        | "ods" | "odp" | "kmz" | "xpi" | "whl" | "nupkg" => "zip",
        "rar" => "rar4/5",
        "7z" => "7z",
        "gz" | "tgz" => "gzip",
        "bz2" | "tbz2" => "bzip2",
        "xz" | "txz" => "xz",
        "zst" => "zstd",
        "tar" => "tar(ustar)",
        "cab" => "cab",
        "msi" | "doc" | "xls" | "ppt" => "ole2",
        _ => return None,
    };
    Some(kind)
}

/// 递归遍历目录（跳过 SKIP_DIRS 与产物目录），并收集读取错误。
fn walk(
    dir: &Path,
    max_size: u64,
    out: &mut Vec<ScanEntry>,
    errors: &mut Vec<String>,
    depth: usize,
) {
    if depth > MAX_DEPTH {
        errors.push(format!("遍历深度超过 {MAX_DEPTH}: {}", dir.display()));
        return;
    }
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(error) => {
            errors.push(format!("read_dir {}: {error}", dir.display()));
            return;
        }
    };
    for entry in rd {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                errors.push(format!("read_dir {}: {error}", dir.display()));
                continue;
            }
        };
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if SKIP_DIRS.contains(&name.as_str())
            || name.ends_with("_carved")
            || name.ends_with("_extracted")
        {
            continue;
        }
        match entry.file_type() {
            Ok(ft) if ft.is_dir() => walk(&p, max_size, out, errors, depth + 1),
            Ok(ft) if ft.is_file() => match inspect_file_checked(&p, max_size) {
                Ok((Some(entry), inspect_errors)) => {
                    out.push(entry);
                    errors.extend(inspect_errors);
                }
                Ok((None, inspect_errors)) => errors.extend(inspect_errors),
                Err(error) => errors.push(format!("inspect {}: {error}", p.display())),
            },
            Ok(_) => {}
            Err(error) => errors.push(format!("file_type {}: {error}", p.display())),
        }
    }
}

/// 检查单个文件（超限跳过返回 None）；读取/解析失败保持旧签名并记录日志。
pub fn inspect_file(path: &Path, max_size: u64) -> Option<ScanEntry> {
    match inspect_file_checked(path, max_size) {
        Ok((entry, inspect_errors)) => {
            for error in inspect_errors {
                tracing::debug!("{error}");
            }
            entry
        }
        Err(error) => {
            tracing::debug!("检查文件 {} 失败: {error}", path.display());
            None
        }
    }
}

/// 检查单个文件并保留读取/解析错误，供 auto 等调用方写入报告。
fn inspect_file_checked(path: &Path, max_size: u64) -> KitResult<(Option<ScanEntry>, Vec<String>)> {
    let meta = std::fs::metadata(path)?;
    let size = meta.len();
    if size > max_size {
        tracing::debug!(
            "跳过大文件 {}（{} 字节 > {}）",
            path.display(),
            size,
            max_size
        );
        return Ok((None, Vec::new()));
    }
    let mapped = map_or_read(path)?;
    let data = mapped.as_slice();
    let head = &data[..data.len().min(1024)];

    let magic = sniff_head(head);
    let (kind, by) = match magic {
        Some(m) => (m.name.to_string(), "magic".to_string()),
        None => match extension_kind(path) {
            Some(k) => (k.to_string(), "extension".to_string()),
            None => return Ok((None, Vec::new())),
        },
    };

    // RAR/7z 与 ZIP 一样输出条目数、加密状态和判定，不再退化为 n/a。
    if kind == "rar4/5" || kind == "rar4" || kind == "rar5" {
        let result = inspect_rar(path, size, kind.clone(), by.clone());
        return Ok(inspect_native(path, size, kind, by, result));
    }
    if kind == "7z" {
        let result = inspect_sevenz(path, size, kind.clone(), by.clone());
        return Ok(inspect_native(path, size, kind, by, result));
    }

    // zip 族进一步解析条目数与加密状态。
    if kind == "zip" && size >= 22 {
        match parse_zip_bytes(data, &PathBuf::from(path)) {
            Ok(info) => {
                let verdict = classify_zip(&info);
                let encrypted_count = info
                    .entries
                    .iter()
                    .filter(|e| classify_entry(e) != crate::VERDICT_CLEAN)
                    .count();
                let state = if encrypted_count == 0 {
                    "none".to_string()
                } else {
                    verdict.to_string()
                };
                return Ok((
                    Some(ScanEntry {
                        path: path.to_path_buf(),
                        kind,
                        entries: Some(info.entry_count()),
                        encrypted_state: state,
                        verdict: verdict.to_string(),
                        size,
                        by,
                    }),
                    Vec::new(),
                ));
            }
            Err(e) => {
                let message = format!("zip 解析失败 {}: {e}", path.display());
                tracing::debug!("{message}");
                return Ok((
                    Some(ScanEntry {
                        path: path.to_path_buf(),
                        kind,
                        entries: None,
                        encrypted_state: "unreadable".to_string(),
                        verdict: "unknown".to_string(),
                        size,
                        by,
                    }),
                    vec![message],
                ));
            }
        }
    }

    Ok((
        Some(ScanEntry {
            path: path.to_path_buf(),
            kind,
            entries: None,
            encrypted_state: "n/a".to_string(),
            verdict: "n/a".to_string(),
            size,
            by,
        }),
        Vec::new(),
    ))
}

fn inspect_rar(path: &Path, size: u64, kind: String, by: String) -> KitResult<ScanEntry> {
    crate::rar::inspect(path).map(|info| ScanEntry {
        path: path.to_path_buf(),
        entries: Some(info.entries.len()),
        encrypted_state: if info.header_encrypted {
            "header-encrypted".into()
        } else if info.encrypted_entry_count == 0 {
            "none".into()
        } else {
            crate::VERDICT_REAL.into()
        },
        verdict: if info.header_encrypted || info.encrypted_entry_count != 0 {
            crate::VERDICT_REAL.into()
        } else {
            crate::VERDICT_CLEAN.into()
        },
        kind,
        size,
        by,
    })
}

fn inspect_sevenz(path: &Path, size: u64, kind: String, by: String) -> KitResult<ScanEntry> {
    crate::sevenz::inspect(path).map(|info| ScanEntry {
        path: path.to_path_buf(),
        entries: Some(info.entries.len()),
        encrypted_state: if info.header_encrypted {
            "header-encrypted".into()
        } else if info.encrypted_entry_count == 0 {
            "none".into()
        } else {
            crate::VERDICT_REAL.into()
        },
        verdict: if info.header_encrypted || info.encrypted_entry_count != 0 {
            crate::VERDICT_REAL.into()
        } else {
            crate::VERDICT_CLEAN.into()
        },
        kind,
        size,
        by,
    })
}

/// 原生 inspect 失败仍保留一条可展示记录，同时把具体错误返回给调用方。
fn inspect_native(
    path: &Path,
    size: u64,
    kind: String,
    by: String,
    result: KitResult<ScanEntry>,
) -> (Option<ScanEntry>, Vec<String>) {
    match result {
        Ok(entry) => (Some(entry), Vec::new()),
        Err(error) => {
            let message = format!("inspect {}: {error}", path.display());
            let entry = ScanEntry {
                path: path.to_path_buf(),
                kind,
                entries: None,
                encrypted_state: if error.to_string().contains("header-encryption") {
                    "header-encrypted".into()
                } else {
                    "unreadable".into()
                },
                verdict: if error.to_string().starts_with("unsupported:") {
                    "unsupported".into()
                } else {
                    "unknown".into()
                },
                size,
                by,
            };
            (Some(entry), vec![message])
        }
    }
}

/// 扫描目录，返回全部压缩包/容器记录；读取/解析错误写入日志。
pub fn scan_dir(dir: &Path, max_size: u64) -> KitResult<Vec<ScanEntry>> {
    let (entries, errors) = scan_dir_with_errors(dir, max_size)?;
    for error in errors {
        tracing::warn!("{error}");
    }
    Ok(entries)
}

/// 扫描目录并返回遍历/读取/解析错误，避免 auto 静默丢失失败原因。
pub fn scan_dir_with_errors(dir: &Path, max_size: u64) -> KitResult<(Vec<ScanEntry>, Vec<String>)> {
    if !dir.is_dir() {
        return Err(KitError::msg(format!("{} 不是目录", dir.display())));
    }
    let mut out = Vec::new();
    let mut errors = Vec::new();
    walk(dir, max_size, &mut out, &mut errors, 0);
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((out, errors))
}

/// 扫描结果表格：路径|类型|条目数|加密状态|判定。
pub fn format_scan_table(entries: &[ScanEntry]) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "{:<42} | {:<12} | {:<6} | {:<16} | {}",
        "路径", "类型", "条目数", "加密状态", "判定"
    ));
    lines.push(format!("{:-<100}", ""));
    for e in entries {
        lines.push(format!(
            "{:<42} | {:<12} | {:<6} | {:<16} | {}",
            e.path
                .display()
                .to_string()
                .chars()
                .take(42)
                .collect::<String>(),
            e.kind,
            e.entries
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".to_string()),
            e.encrypted_state,
            e.verdict
        ));
    }
    lines.join("\n")
}

/// scan 子命令实现。
pub fn scan_cmd(dir: &Path, max_size: Option<u64>) -> KitResult<CmdOutcome> {
    let limit = max_size.unwrap_or(DEFAULT_MAX_SIZE);
    let (entries, errors) = scan_dir_with_errors(dir, limit)?;
    let operation_failed = !errors.is_empty();
    if entries.is_empty() {
        tracing::warn!(
            "目录 {} 未发现任何压缩包（max_size={}）",
            dir.display(),
            limit
        );
        return Ok(CmdOutcome::new(
            Report::new("scan").with_summary(serde_json::json!({
                "dir": dir.display().to_string(),
                "found": 0,
                "errors": errors,
            })),
            if operation_failed {
                crate::EXIT_FIX_FAILED
            } else {
                crate::EXIT_NO_ARCHIVE
            },
        ));
    }

    let table = format_scan_table(&entries);
    tracing::info!("{}", table);
    let archives = entries.iter().filter(|e| e.is_archive()).count();
    let pseudo = entries
        .iter()
        .filter(|e| e.verdict == crate::VERDICT_PSEUDO)
        .count();
    let real = entries
        .iter()
        .filter(|e| e.verdict == crate::VERDICT_REAL)
        .count();

    let mut report = Report::new("scan");
    report.summary = serde_json::json!({
        "dir": dir.display().to_string(),
        "found": entries.len(),
        "archives": archives,
        "pseudo_encrypted": pseudo,
        "real_encrypted": real,
        "max_size": limit,
        "errors": errors,
    });
    for e in &entries {
        report.push_entry(serde_json::json!({
            "path": e.path.display().to_string(),
            "kind": e.kind,
            "entries": e.entries,
            "encrypted_state": e.encrypted_state,
            "verdict": e.verdict,
            "size": e.size,
            "by": e.by,
        }));
    }
    Ok(CmdOutcome::new(
        report,
        if operation_failed {
            crate::EXIT_FIX_FAILED
        } else {
            crate::EXIT_OK
        },
    ))
}
