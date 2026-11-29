//! 原生 7z 检查、AES 密码验证和安全限额解包。
//!
//! 所有候选密码和正式提取都经过真实解码；`try_password` 的 callback 将明文
//! 流式丢弃到 `io::sink()`，不创建候选输出文件，也不缓冲完整条目。

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use sevenz_rust2::{
    decompress_with_extract_fn_password_and_limits, ArchiveEntry, ArchiveReader,
    Error as SevenZError, ExtractLimits, Password,
};

use crate::archive::{
    prepare_destination, safe_relative_path, ArchiveKind, BudgetedWriter, EntryPasswordResult,
    EntryPasswordStatus, UnwrapReport,
};
use crate::limits::{UnwrapLimits, UnwrapState};
use crate::{KitError, KitResult};

const DEFAULT_OUTPUT_BUDGET: u64 = 512 * 1024 * 1024;
const DEFAULT_ENTRY_BUDGET: usize = 10_000;
const MAX_DECODER_MEMORY_KB: usize = 256 * 1024;

/// 单个 7z 条目的结构化元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SevenZEntryInfo {
    pub name: String,
    pub size: u64,
    pub compressed_size: u64,
    pub encrypted: bool,
    pub directory: bool,
    pub anti_item: bool,
    pub symlink: bool,
    pub special_file: bool,
}

/// 7z 检查结果。成功打开时头部必然未加密。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SevenZInfo {
    pub entries: Vec<SevenZEntryInfo>,
    pub encrypted: bool,
    pub encrypted_entry_count: usize,
    pub header_encrypted: bool,
    pub solid: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    Regular,
    Directory,
    Symlink,
    Special,
    Anti,
}

#[derive(Debug)]
struct EntryPlan {
    name: String,
    size: u64,
    directory: bool,
    symlink: bool,
    encrypted: bool,
}

/// 无密码检查 7z 元数据。加密头部返回明确的 `unsupported:` 错误。
pub fn inspect(path: &Path) -> KitResult<SevenZInfo> {
    let reader = open_metadata(path)?;
    let archive = reader.archive();
    let mut entries = Vec::with_capacity(archive.files.len());
    let mut encrypted_entry_count = 0;
    for (index, entry) in archive.files.iter().enumerate() {
        let encrypted = archive.is_file_encrypted(index);
        if encrypted {
            encrypted_entry_count += 1;
        }
        let kind = classify_entry(entry);
        entries.push(SevenZEntryInfo {
            name: entry.name.clone(),
            size: entry.size,
            compressed_size: entry.compressed_size,
            encrypted,
            directory: kind == EntryKind::Directory,
            anti_item: entry.is_anti_item,
            symlink: kind == EntryKind::Symlink,
            special_file: kind == EntryKind::Special,
        });
    }
    Ok(SevenZInfo {
        entries,
        encrypted: encrypted_entry_count != 0,
        encrypted_entry_count,
        header_encrypted: false,
        solid: archive.is_solid,
    })
}

/// 用真实 AES/编解码与完整性校验验证候选密码，不落完整候选输出。
pub fn try_password(path: &Path, password: &str) -> KitResult<bool> {
    match verify_password(path, password, DEFAULT_OUTPUT_BUDGET, DEFAULT_ENTRY_BUDGET) {
        Ok(()) => Ok(true),
        Err(error) if is_bad_password_error(&error) => Ok(false),
        Err(error) => Err(map_sevenz_error(error, false)),
    }
}

/// 使用默认限额解包 7z。
pub fn extract(
    path: &Path,
    dest: &Path,
    password: Option<&str>,
    state: &mut UnwrapState,
) -> KitResult<UnwrapReport> {
    extract_with_limits(path, dest, password, state, &UnwrapLimits::default())
}

/// 使用显式共享限额解包 7z。逐条目不同密码由统一层明确拒绝。
pub fn extract_with_limits(
    path: &Path,
    dest: &Path,
    password: Option<&str>,
    state: &mut UnwrapState,
    limits: &UnwrapLimits,
) -> KitResult<UnwrapReport> {
    state.reserve(0, 0, limits)?;
    // 提供了密码（auto 先破解后解包）时用于读取加密头部；无密码则按原样尝试。
    let reader = match open_metadata_with_password(path, password) {
        Ok(reader) => reader,
        Err(error) if error.to_string().starts_with("limit exceeded:") => {
            state.truncated = true;
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    let archive = reader.archive();
    let before = state.clone();
    let plans = build_plans(archive)?;
    let mut warnings = Vec::new();
    let mut password_results = Vec::with_capacity(plans.len());
    let mut skipped_encrypted = 0usize;

    for plan in &plans {
        if plan.symlink {
            state.skipped_symlinks += 1;
            warnings.push(format!("跳过符号链接: {}", plan.name));
            // 库在调用 callback 前仍需解码加密 block；不能把加密符号链接
            // 当成无需密码的普通跳过项，否则正式解压会在稍后意外失败。
            if plan.encrypted && password.is_none() {
                skipped_encrypted += 1;
                warnings.push(format!("加密条目 {} 无可用密码，已跳过", plan.name));
            }
            continue;
        }
        let status = if plan.encrypted && password.is_none() {
            skipped_encrypted += 1;
            warnings.push(format!("加密条目 {} 无可用密码，已跳过", plan.name));
            EntryPasswordStatus::NotFound
        } else if plan.encrypted {
            EntryPasswordStatus::Cracked
        } else {
            EntryPasswordStatus::Plaintext
        };
        password_results.push(EntryPasswordResult {
            entry: plan.name.clone(),
            password: if plan.encrypted {
                password.map(str::to_string)
            } else {
                None
            },
            status,
            detail: None,
        });
    }
    state.skipped_encrypted += skipped_encrypted;

    // 7z 的密码作用于加密 block。没有密码时无法可靠绕过加密 block 同时提取
    // 同包明文 block，因此保守地跳过整个归档，并明确报告加密条目。
    if skipped_encrypted != 0 {
        warnings.push("存在加密条目且无可用密码，跳过整个归档".to_string());
        let mut report = UnwrapReport::new(ArchiveKind::SevenZ, dest, &before, state);
        report.warnings = warnings;
        report.password_results = password_results;
        return Ok(report);
    }

    // 只有确定会提取的条目才参与输出预检；缺密码时上面已整包跳过。
    let mut planned = state.clone();
    for plan in plans.iter().filter(|plan| !plan.symlink) {
        let size = if plan.directory { 0 } else { plan.size };
        planned
            .account(size, 1, limits)
            .inspect_err(|_| state.truncated = true)?;
    }

    // sevenz-rust2 在头部按所有条目声明值预检，callback 跳过的符号链接也计入。
    // 项目预算仍只计实际输出；库预算额外容纳不会落盘的符号链接/目录声明值。
    let skipped_bytes = plans
        .iter()
        .filter(|plan| plan.symlink || plan.directory)
        .fold(0u64, |total, plan| total.saturating_add(plan.size));
    let skipped_entries = plans.iter().filter(|plan| plan.symlink).count();
    let output_budget = remaining_bytes(state, limits).saturating_add(skipped_bytes);
    let entry_budget = remaining_entries(state, limits).saturating_add(skipped_entries);
    // 先真实解码并丢弃，避免错误密码在 callback 创建文件后才暴露。
    if let Some(password) = password.filter(|_| plans.iter().any(|plan| plan.encrypted)) {
        if let Err(error) = verify_password(path, password, output_budget, entry_budget) {
            if is_sevenz_limit_error(&error) {
                state.truncated = true;
            }
            return Err(map_sevenz_error(error, false));
        }
    }
    let extract_limits = ExtractLimits::new()
        .max_total_size(output_budget)
        .max_entries(entry_budget)
        .max_memory_kb(MAX_DECODER_MEMORY_KB);
    // 防止归档在元数据预检与正式解压之间被替换，或 callback 元数据与预检计划不一致。
    let expected_entries: HashMap<&str, &EntryPlan> = plans
        .iter()
        .map(|plan| (plan.name.as_str(), plan))
        .collect();
    let mut callback_names = HashSet::new();
    let source = File::open(path)?;
    let result = decompress_with_extract_fn_password_and_limits(
        source,
        dest,
        password.map(Password::new).unwrap_or_else(Password::empty),
        extract_limits,
        |entry, input, _library_path| {
            let name = entry.name();
            if !callback_names.insert(name.to_string()) {
                return Err(callback_error(KitError::msg(format!(
                    "unsupported: sevenz-duplicate-name: callback 重复条目: {name}"
                ))));
            }
            let Some(plan) = expected_entries.get(name).copied() else {
                return Err(callback_error(KitError::msg(format!(
                    "unsupported: sevenz-metadata-mismatch: callback 条目未通过预检: {name}"
                ))));
            };
            let kind = classify_entry(entry);
            if plan.size != entry.size
                || plan.directory != (kind == EntryKind::Directory)
                || plan.symlink != (kind == EntryKind::Symlink)
            {
                return Err(callback_error(KitError::msg(format!(
                    "unsupported: sevenz-metadata-mismatch: callback 元数据与预检不一致: {name}"
                ))));
            }
            match kind {
                EntryKind::Symlink => {
                    io::copy(input, &mut io::sink())?;
                    Ok(true)
                }
                EntryKind::Directory => {
                    prepare_destination(dest, entry.name(), true).map_err(callback_error)?;
                    state.account(0, 1, limits).map_err(callback_error)?;
                    Ok(true)
                }
                EntryKind::Regular => {
                    let target =
                        prepare_destination(dest, entry.name(), false).map_err(callback_error)?;
                    let output = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(target)?;
                    state.account(0, 1, limits).map_err(callback_error)?;
                    let mut writer = BudgetedWriter::new(output, entry.size, state, limits);
                    io::copy(input, &mut writer)?;
                    writer.flush()?;
                    if writer.written() != entry.size {
                        return Err(callback_error(KitError::msg(format!(
                            "sevenz-entry-size: {} 声明 {} 字节，实际 {} 字节",
                            entry.name(),
                            entry.size,
                            writer.written()
                        ))));
                    }
                    drop(writer);
                    Ok(true)
                }
                EntryKind::Special => Err(callback_error(KitError::msg(format!(
                    "unsupported: sevenz-special-file: {}",
                    entry.name()
                )))),
                EntryKind::Anti => Err(callback_error(KitError::msg(format!(
                    "unsupported: sevenz-anti-item: {}",
                    entry.name()
                )))),
            }
        },
    );
    if let Err(error) = result {
        if is_sevenz_limit_error(&error) {
            state.truncated = true;
        }
        if state.truncated {
            return Err(KitError::msg(format!("limit exceeded: sevenz: {error}")));
        }
        return Err(map_sevenz_error(error, true));
    }

    let mut report = UnwrapReport::new(ArchiveKind::SevenZ, dest, &before, state);
    report.warnings = warnings;
    report.password_results = password_results;
    Ok(report)
}

fn verify_password(
    path: &Path,
    password: &str,
    output_budget: u64,
    entry_budget: usize,
) -> Result<(), SevenZError> {
    let limits = ExtractLimits::new()
        .max_total_size(output_budget)
        .max_entries(entry_budget)
        .max_memory_kb(MAX_DECODER_MEMORY_KB);
    decompress_with_extract_fn_password_and_limits(
        File::open(path)?,
        std::env::temp_dir(),
        Password::new(password),
        limits,
        |_entry, input, _path| {
            io::copy(input, &mut io::sink())?;
            Ok(true)
        },
    )
}

fn open_metadata(path: &Path) -> KitResult<ArchiveReader<File>> {
    open_metadata_with_password(path, None)
}

/// 打开 7z 元数据。password 非空时用于解密加密头部——auto 流水线先破解后
/// 解包，正式提取必须能在已爆出密码的情况下读取头部加密的归档。
fn open_metadata_with_password(
    path: &Path,
    password: Option<&str>,
) -> KitResult<ArchiveReader<File>> {
    let pw = password.map(Password::new).unwrap_or_else(Password::empty);
    match ArchiveReader::new_with_memory_limit(File::open(path)?, pw, MAX_DECODER_MEMORY_KB) {
        Ok(reader) => Ok(reader),
        Err(SevenZError::PasswordRequired) => Err(KitError::msg(
            "unsupported: sevenz-header-encryption: 7z 头部已加密，无密码无法检查；正式提取接口也不会自动猜测密码",
        )),
        Err(SevenZError::MaxMemLimited { .. }) => Err(KitError::msg(
            "limit exceeded: sevenz-header-memory: 7z 头部超过内存护栏",
        )),
        Err(error) => Err(map_sevenz_error(error, false)),
    }
}

fn build_plans(archive: &sevenz_rust2::Archive) -> KitResult<Vec<EntryPlan>> {
    let mut plans = Vec::with_capacity(archive.files.len());
    let mut names = HashSet::new();
    let mut output_paths = HashSet::<PathBuf>::new();
    for (index, entry) in archive.files.iter().enumerate() {
        if !names.insert(entry.name()) {
            return Err(KitError::msg(format!(
                "unsupported: sevenz-duplicate-name: 多个条目具有同一名称: {}",
                entry.name()
            )));
        }
        let relative = safe_relative_path(entry.name())?;
        let kind = classify_entry(entry);
        let directory = kind == EntryKind::Directory;
        let symlink = kind == EntryKind::Symlink;
        if relative.as_os_str().is_empty() && !directory {
            return Err(KitError::msg(
                "unsafe archive path: 7z 文件条目名为空或仅指向归档根目录",
            ));
        }
        if kind == EntryKind::Special {
            return Err(KitError::msg(format!(
                "unsupported: sevenz-special-file: {}",
                entry.name()
            )));
        }
        if kind == EntryKind::Anti {
            return Err(KitError::msg(format!(
                "unsupported: sevenz-anti-item: {}",
                entry.name()
            )));
        }
        if !symlink && !output_paths.insert(relative) {
            return Err(KitError::msg(format!(
                "unsupported: sevenz-duplicate-name: 多个条目映射到同一目标: {}",
                entry.name()
            )));
        }
        let encrypted = archive.is_file_encrypted(index);
        plans.push(EntryPlan {
            name: entry.name.clone(),
            size: entry.size,
            directory,
            symlink,
            encrypted,
        });
    }
    Ok(plans)
}

fn classify_entry(entry: &ArchiveEntry) -> EntryKind {
    if entry.is_anti_item {
        return EntryKind::Anti;
    }
    let mut unix_directory = false;
    if entry.has_windows_attributes {
        let attributes = entry.windows_attributes;
        let unix_mode = attributes >> 16;
        let file_type = unix_mode & 0o170000;
        if file_type == 0o120000 {
            return EntryKind::Symlink;
        }
        if file_type != 0 && file_type != 0o100000 && file_type != 0o040000 {
            return EntryKind::Special;
        }
        unix_directory = file_type == 0o040000;
        if attributes & (0x40 | 0x400) != 0 {
            return EntryKind::Special;
        }
    }
    if entry.is_directory || unix_directory {
        EntryKind::Directory
    } else {
        EntryKind::Regular
    }
}

fn callback_error(error: KitError) -> SevenZError {
    SevenZError::Other(Cow::Owned(error.to_string()))
}

fn remaining_bytes(state: &UnwrapState, limits: &UnwrapLimits) -> u64 {
    limits.max_total_bytes.saturating_sub(state.total_bytes)
}

fn remaining_entries(state: &UnwrapState, limits: &UnwrapLimits) -> usize {
    limits
        .max_entries
        .saturating_sub(state.total_entries)
        .min(usize::MAX as u64) as usize
}

fn is_sevenz_limit_error(error: &SevenZError) -> bool {
    matches!(
        error,
        SevenZError::TotalSizeLimitExceeded { .. }
            | SevenZError::EntryLimitExceeded { .. }
            | SevenZError::MaxMemLimited { .. }
    )
}

fn is_bad_password_error(error: &SevenZError) -> bool {
    matches!(
        error,
        SevenZError::MaybeBadPassword(_) | SevenZError::PasswordRequired
    )
}

fn map_sevenz_error(error: SevenZError, extraction: bool) -> KitError {
    let message = error.to_string();
    if message.starts_with("unsafe archive path:") {
        return KitError::msg(message);
    }
    if message.starts_with("unsupported:") {
        return KitError::msg(message);
    }
    match error {
        SevenZError::MaybeBadPassword(_) | SevenZError::PasswordRequired => {
            KitError::msg(format!("bad password: sevenz: {message}"))
        }
        SevenZError::TotalSizeLimitExceeded { .. }
        | SevenZError::EntryLimitExceeded { .. }
        | SevenZError::MaxMemLimited { .. } => {
            KitError::msg(format!("limit exceeded: sevenz: {message}"))
        }
        SevenZError::Unsupported(_)
        | SevenZError::ExternalUnsupported
        | SevenZError::UnsupportedCompressionMethod(_)
        | SevenZError::UnsupportedVersion { .. } => {
            KitError::msg(format!("unsupported: sevenz: {message}"))
        }
        SevenZError::Io(_, _) if extraction => KitError::msg(format!("sevenz IO error: {message}")),
        _ => KitError::msg(format!("sevenz error: {message}")),
    }
}
