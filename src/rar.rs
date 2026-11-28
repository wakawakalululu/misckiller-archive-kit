//! 原生 RAR 检查、密码验证和安全限额解包。
//!
//! RAR 的常规提取 API 每次只接受一个归档级密码。因此：
//! - 未提供逐条目映射时使用 `Archive::extract_to_with_options` 流式提取；
//! - 提供逐条目映射时使用 `Archive::read_member_at_with_options` 分别验证并提取，
//!   库级单成员限额先限制其 `Vec<u8>` 大小，项目级 writer 再次记账。

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use rars::{
    Archive, ArchiveFamily, ArchiveMember, ArchiveReadOptions, ArchiveReader, AttrSource,
    ErrorKind as RarErrorKind,
};

use crate::archive::{
    prepare_destination, safe_relative_path, ArchiveKind, BudgetedWriter, EntryPasswordResult,
    EntryPasswordStatus, UnwrapReport,
};
use crate::limits::{UnwrapLimits, UnwrapState};
use crate::{KitError, KitResult};

const DEFAULT_OUTPUT_BUDGET: u64 = 512 * 1024 * 1024;
const DEFAULT_ENTRY_BUDGET: usize = 10_000;
const MAX_HEADER_BYTES: u64 = 16 * 1024 * 1024;
const MAX_HEADER_COUNT: u64 = 100_000;
const MAX_READER_WORKSPACE: u64 = 256 * 1024 * 1024;
const MAX_RAR_DICTIONARY: u64 = 256 * 1024 * 1024;

/// RAR 归档族；用于区分 RAR4 与 RAR5/7。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RarFamily {
    Rar4,
    Rar5,
    Legacy,
}

/// 单个 RAR 条目的结构化元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RarEntryInfo {
    pub name: String,
    pub packed_size: u64,
    pub unpacked_size: u64,
    pub encrypted: bool,
    pub directory: bool,
    pub symlink: bool,
    pub redirection: bool,
    pub split_before: bool,
    pub split_after: bool,
}

/// RAR 检查结果。成功打开时头部必然未加密。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RarInfo {
    pub family: RarFamily,
    pub entries: Vec<RarEntryInfo>,
    pub encrypted_entries: bool,
    pub encrypted_entry_count: usize,
    pub header_encrypted: bool,
    pub volume: bool,
    pub solid: bool,
}

#[derive(Debug)]
struct MemberPlan {
    index: usize,
    raw_name: Vec<u8>,
    name: String,
    size: u64,
    directory: bool,
    symlink: bool,
    encrypted: bool,
    password: Option<String>,
}

/// `extract_to_with_options` 要求 `Box<dyn Write + 'static>`，因此流式 callback
/// 不能直接借用调用方的 `UnwrapState`。这里让 writer 持有共享计数单元的克隆，
/// 提取结束后再把实际计数合并回调用方。
struct CallbackBudgetedWriter {
    inner: File,
    state: Rc<RefCell<UnwrapState>>,
    limits: UnwrapLimits,
    entry_remaining: u64,
}

/// 无密码检查 RAR 元数据。多卷与加密头部返回明确的 `unsupported:` 错误。
pub fn inspect(path: &Path) -> KitResult<RarInfo> {
    let archive = open_archive(path, None, DEFAULT_OUTPUT_BUDGET)?;
    reject_volume(&archive)?;
    let members: Vec<ArchiveMember> = archive.members().collect();
    let mut entries = Vec::with_capacity(members.len());
    let mut encrypted_entry_count = 0;
    for member in &members {
        let encrypted = member.meta.is_encrypted;
        if encrypted {
            encrypted_entry_count += 1;
        }
        entries.push(RarEntryInfo {
            name: strict_member_name(member)?,
            packed_size: member.meta.packed_size,
            unpacked_size: member.meta.unpacked_size,
            encrypted,
            directory: member.meta.is_directory,
            symlink: is_symlink(member),
            redirection: member.meta.is_redirection,
            split_before: member.meta.is_split_before,
            split_after: member.meta.is_split_after,
        });
    }
    let family = match archive.family() {
        ArchiveFamily::Rar15To40 => RarFamily::Rar4,
        ArchiveFamily::Rar50Plus => RarFamily::Rar5,
        ArchiveFamily::Rar13 => RarFamily::Legacy,
        _ => RarFamily::Legacy,
    };
    Ok(RarInfo {
        family,
        entries,
        encrypted_entries: encrypted_entry_count != 0,
        encrypted_entry_count,
        header_encrypted: false,
        volume: false,
        solid: archive.is_solid(),
    })
}

/// 用真实解码和完整性校验验证候选密码；输出只丢弃，不写候选文件。
pub fn try_password(path: &Path, password: &str) -> KitResult<bool> {
    let archive = match open_archive(path, Some(password), DEFAULT_OUTPUT_BUDGET) {
        Ok(archive) => archive,
        Err(error) if is_bad_password(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    reject_volume(&archive)?;
    ensure_entry_budget(archive.members().count())?;
    let options = read_options(Some(password), DEFAULT_OUTPUT_BUDGET);
    match archive.test_with_options(options) {
        Ok(()) => Ok(true),
        Err(error) if is_bad_password_error(&error) => Ok(false),
        Err(error) => Err(map_rar_error(error)),
    }
}

/// 按归档顺序索引验证单个条目密码；仅解码目标与 solid 前序块，输出有界丢弃。
pub(crate) fn try_entry_password(path: &Path, index: usize, password: &str) -> KitResult<bool> {
    let archive = open_archive(path, None, DEFAULT_OUTPUT_BUDGET)?;
    reject_volume(&archive)?;
    ensure_entry_budget(index.saturating_add(1))?;
    match archive
        .read_member_at_with_options(index, read_options(Some(password), DEFAULT_OUTPUT_BUDGET))
    {
        Ok(Some(_)) => Ok(true),
        Ok(None) => Err(KitError::msg(format!(
            "unsupported: rar-entry-index: 索引 {index} 不是可读取的文件条目"
        ))),
        Err(error) if is_bad_password_error(&error) => Ok(false),
        Err(error) => Err(map_rar_error(error)),
    }
}

/// 使用默认限额解包 RAR。
pub fn extract(
    path: &Path,
    dest: &Path,
    password: Option<&str>,
    state: &mut UnwrapState,
) -> KitResult<UnwrapReport> {
    extract_with_limits(path, dest, password, state, &UnwrapLimits::default())
}

/// 使用显式共享限额解包 RAR。
pub fn extract_with_limits(
    path: &Path,
    dest: &Path,
    password: Option<&str>,
    state: &mut UnwrapState,
    limits: &UnwrapLimits,
) -> KitResult<UnwrapReport> {
    extract_with_password_map(path, dest, password, &[], state, limits)
}

/// 统一层入口：支持归档级密码与精确条目名密码映射。
pub(crate) fn extract_with_password_map(
    path: &Path,
    dest: &Path,
    archive_password: Option<&str>,
    entry_passwords: &[(&str, &str)],
    state: &mut UnwrapState,
    limits: &UnwrapLimits,
) -> KitResult<UnwrapReport> {
    state.reserve(0, 0, limits)?;
    // 先尝试无密码打开；若头部加密，则即使调用方提供密码也明确拒绝正式提取。
    let archive = match open_archive(path, None, remaining_bytes(state, limits)) {
        Ok(archive) => archive,
        Err(error) if error.to_string().starts_with("limit exceeded:") => {
            state.truncated = true;
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    reject_volume(&archive)?;
    let before = state.clone();
    let members: Vec<ArchiveMember> = archive.members().collect();
    let plans = build_plans(&members, archive_password, entry_passwords)?;
    let mut warnings = Vec::new();
    let mut password_results = Vec::with_capacity(plans.len());

    for plan in &plans {
        let status = if plan.symlink {
            state.skipped_symlinks += 1;
            warnings.push(format!("跳过符号链接: {}", plan.name));
            continue;
        } else if plan.encrypted && plan.password.is_none() {
            state.skipped_encrypted += 1;
            warnings.push(format!("加密条目 {} 无可用密码，已跳过", plan.name));
            EntryPasswordStatus::NotFound
        } else if plan.encrypted {
            EntryPasswordStatus::Cracked
        } else {
            EntryPasswordStatus::Plaintext
        };
        password_results.push(EntryPasswordResult {
            entry: plan.name.clone(),
            password: plan.password.clone(),
            status,
            detail: None,
        });
    }

    // 统一提取 API 无法在不提供密码的情况下跳过加密成员；solid 归档也不能
    // 可靠绕过缺失密码的历史数据。因此只要存在无密码加密条目，就保守跳过整包。
    let missing_encrypted = plans
        .iter()
        .any(|plan| plan.encrypted && plan.password.is_none());
    if missing_encrypted {
        warnings.push("RAR 含无密码加密条目，已保守跳过整个归档".into());
        let mut report = UnwrapReport::new(ArchiveKind::Rar, dest, &before, state);
        report.warnings = warnings;
        report.password_results = password_results;
        return Ok(report);
    }

    // `read_member_at_with_options` 对 solid 前序块与目标块使用同一个密码。
    // 多个不同密码无法由该 API 表达，必须在写出任何条目前明确拒绝。
    let solid = archive.is_solid();
    if solid && !entry_passwords.is_empty() {
        let mut distinct = HashSet::new();
        for plan in plans.iter().filter(|plan| plan.encrypted) {
            if let Some(password) = &plan.password {
                distinct.insert(password.as_str());
            }
        }
        if distinct.len() > 1 {
            return Err(KitError::msg(
                "unsupported: rar-solid-per-entry-password: solid RAR 的不同加密块需要不同密码，\
                 当前逐成员 API 只接受一个密码",
            ));
        }
    }

    // 只有确定会提取的条目才参与输出预检；缺密码时上面已整包跳过。
    let mut planned = state.clone();
    for plan in plans.iter().filter(|plan| !plan.symlink) {
        let size = if plan.directory { 0 } else { plan.size };
        planned.account(size, 1, limits).map_err(|error| {
            state.truncated = true;
            error
        })?;
    }

    if entry_passwords.is_empty() {
        if archive_password.is_some() && plans.iter().any(|plan| plan.encrypted) {
            validate_uniform_password(&archive, archive_password, state, limits)?;
        }
        extract_uniform(&archive, &plans, archive_password, dest, state, limits)?;
    } else {
        extract_per_entry(&archive, &plans, dest, solid, state, limits)?;
    }

    let mut report = UnwrapReport::new(ArchiveKind::Rar, dest, &before, state);
    report.warnings = warnings;
    report.password_results = password_results;
    Ok(report)
}

fn build_plans(
    members: &[ArchiveMember],
    archive_password: Option<&str>,
    entry_passwords: &[(&str, &str)],
) -> KitResult<Vec<MemberPlan>> {
    let mut plans = Vec::with_capacity(members.len());
    let mut output_paths = HashSet::<PathBuf>::new();
    let mut raw_names = HashSet::<Vec<u8>>::new();
    for (index, member) in members.iter().enumerate() {
        let name = strict_member_name(member)?;
        // 流式回调只携带原始名称；重复原始名可能对应不同 Unicode 名称，
        // 无法在回调中可靠区分，必须在写出任何条目前拒绝。
        if !raw_names.insert(member.meta.name.clone()) {
            return Err(KitError::msg(format!(
                "unsupported: rar-duplicate-name: 多个条目具有同一原始名称: {name}"
            )));
        }
        let symlink = is_symlink(member);
        if member.meta.is_redirection && !symlink {
            return Err(KitError::msg(format!(
                "unsupported: rar-redirection: 不支持 RAR5 重定向条目 {name}"
            )));
        }
        let directory = member.meta.is_directory;
        // 符号链接虽不落盘，其名称仍必须满足统一路径契约。
        let relative = safe_relative_path(&name)?;
        reject_special_attributes(member, &name)?;
        if !symlink {
            if relative.as_os_str().is_empty() && !directory {
                return Err(KitError::msg(
                    "unsafe archive path: RAR 文件条目名为空或仅指向归档根目录",
                ));
            }
            if !output_paths.insert(relative) {
                return Err(KitError::msg(format!(
                    "unsupported: rar-duplicate-name: 多个条目映射到同一目标: {name}"
                )));
            }
        }
        let encrypted = member.meta.is_encrypted;
        let password = if encrypted && !symlink {
            entry_passwords
                .iter()
                .find(|(entry, _)| *entry == name)
                .map(|(_, password)| (*password).to_string())
                .or_else(|| archive_password.map(str::to_string))
        } else {
            None
        };
        plans.push(MemberPlan {
            index,
            raw_name: member.meta.name.clone(),
            name,
            size: member.meta.unpacked_size,
            directory,
            symlink,
            encrypted,
            password,
        });
    }
    Ok(plans)
}

fn extract_uniform(
    archive: &Archive,
    plans: &[MemberPlan],
    password: Option<&str>,
    dest: &Path,
    state: &mut UnwrapState,
    limits: &UnwrapLimits,
) -> KitResult<()> {
    let budget = remaining_bytes(state, limits);
    let shared_state = Rc::new(RefCell::new(state.clone()));
    // 回调只提供原始名称字节；RAR4 的 Unicode 名称可能同时有 legacy 名称。
    // 用原始字节定位已检查计划，再使用 decoded_name 的严格 UTF-8 名称写目标。
    let declared_entries: HashMap<&[u8], (&str, u64, bool)> = plans
        .iter()
        .filter(|plan| !plan.symlink)
        .map(|plan| {
            (
                plan.raw_name.as_slice(),
                (plan.name.as_str(), plan.size, plan.directory),
            )
        })
        .collect();
    let symlink_names: HashSet<&[u8]> = plans
        .iter()
        .filter(|plan| plan.symlink)
        .map(|plan| plan.raw_name.as_slice())
        .collect();
    let mut callback_error = None;
    let result = archive.extract_to_with_options(read_options(password, budget), |meta| {
        let raw_name = meta.name_bytes();
        if symlink_names.contains(&raw_name) {
            return Ok(Box::new(io::sink()) as Box<dyn Write>);
        }
        let Some((name, declared, directory)) = declared_entries.get(&raw_name).copied() else {
            callback_error = Some(KitError::msg(format!(
                "unsupported: rar-metadata-mismatch: 回调条目未通过检查: {}",
                meta.name_lossy()
            )));
            return Err(rars::Error::WriterFailure("RAR callback metadata mismatch"));
        };
        if directory != meta.is_directory {
            callback_error = Some(KitError::msg(format!(
                "unsupported: rar-metadata-mismatch: 回调目录属性不一致: {name}"
            )));
            return Err(rars::Error::WriterFailure("RAR callback metadata mismatch"));
        }
        match prepare_callback_output(dest, name, directory, declared, &shared_state, limits) {
            Ok(output) => Ok(output),
            Err(error) => {
                callback_error = Some(error);
                Err(rars::Error::WriterFailure(
                    "RAR destination preparation failed",
                ))
            }
        }
    });
    *state = shared_state.borrow().clone();
    if let Some(error) = callback_error {
        return Err(error);
    }
    result.map_err(|error| map_uniform_extract_error(error, state))?;
    Ok(())
}

/// callback writer 的项目级限额错误可能被 rars 包装成 `WriterFailure`。
/// 共享状态已经置位时，必须统一报告为限额错误，供递归调用方停止。
pub(crate) fn map_uniform_extract_error(error: rars::Error, state: &mut UnwrapState) -> KitError {
    if state.truncated || error.kind() == RarErrorKind::ResourceLimit {
        state.truncated = true;
        KitError::msg(format!("limit exceeded: rar: {error}"))
    } else {
        map_rar_error(error)
    }
}

fn validate_uniform_password(
    archive: &Archive,
    password: Option<&str>,
    state: &mut UnwrapState,
    limits: &UnwrapLimits,
) -> KitResult<()> {
    let result = archive.test_with_options(read_options(password, remaining_bytes(state, limits)));
    result.map_err(|error| {
        if error.kind() == RarErrorKind::ResourceLimit {
            state.truncated = true;
            KitError::msg(format!("limit exceeded: rar: {error}"))
        } else {
            map_rar_error(error)
        }
    })
}

fn prepare_callback_output(
    dest: &Path,
    name: &str,
    directory: bool,
    declared: u64,
    shared_state: &Rc<RefCell<UnwrapState>>,
    limits: &UnwrapLimits,
) -> KitResult<Box<dyn Write>> {
    shared_state
        .borrow_mut()
        .reserve(if directory { 0 } else { declared }, 1, limits)?;
    if directory {
        prepare_destination(dest, name, true)?;
        shared_state.borrow_mut().account(0, 1, limits)?;
        return Ok(Box::new(io::sink()));
    }
    let target = prepare_destination(dest, name, false)?;
    let output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)?;
    shared_state.borrow_mut().account(0, 1, limits)?;
    Ok(Box::new(CallbackBudgetedWriter::new(
        output,
        declared,
        Rc::clone(shared_state),
        *limits,
    )))
}

impl CallbackBudgetedWriter {
    fn new(
        inner: File,
        declared: u64,
        state: Rc<RefCell<UnwrapState>>,
        limits: UnwrapLimits,
    ) -> Self {
        Self {
            inner,
            state,
            limits,
            entry_remaining: declared,
        }
    }
}

impl Write for CallbackBudgetedWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let size = buffer.len() as u64;
        let mut state = self.state.borrow_mut();
        let total_remaining = self
            .limits
            .max_total_bytes
            .saturating_sub(state.total_bytes);
        if size > self.entry_remaining || size > total_remaining {
            state.truncated = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "解包输出超过限额",
            ));
        }
        let written = self.inner.write(buffer)?;
        self.entry_remaining -= written as u64;
        if let Err(error) = state.account(written as u64, 0, &self.limits) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, error));
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn extract_per_entry(
    archive: &Archive,
    plans: &[MemberPlan],
    dest: &Path,
    solid: bool,
    state: &mut UnwrapState,
    limits: &UnwrapLimits,
) -> KitResult<()> {
    // solid 明文块也可能需要解密前序加密块；守卫已保证至多一个密码。
    let solid_password = if solid {
        plans.iter().find_map(|plan| plan.password.as_deref())
    } else {
        None
    };
    for plan in plans {
        if plan.symlink || (plan.encrypted && plan.password.is_none()) {
            continue;
        }
        if plan.directory {
            state.reserve(0, 1, limits)?;
            prepare_destination(dest, &plan.name, true)?;
            state.account(0, 1, limits)?;
            continue;
        }
        state.reserve(plan.size, 1, limits)?;
        // 每次 read_member_at 都会从头解码 solid 前序块，并把它们计入本次
        // 逻辑输出预算。这里不能只给目标条目大小，否则合法 solid 归档会被误拒；
        // 真正落盘的累计量仍由上面的 reserve 和下面的 BudgetedWriter 限制。
        let (total_budget, member_budget) = if solid {
            let mut total = 0u64;
            let mut largest = 0u64;
            for member in archive
                .members()
                .take(plan.index + 1)
                .filter(|member| !member.meta.is_directory && !member.meta.is_redirection)
            {
                total = total
                    .checked_add(member.meta.unpacked_size)
                    .ok_or_else(|| {
                        state.truncated = true;
                        KitError::msg("limit exceeded: rar-solid-output-size: 前序块总量溢出")
                    })?;
                largest = largest.max(member.meta.unpacked_size);
            }
            (total, largest)
        } else {
            (plan.size, plan.size)
        };
        let password = plan.password.as_deref().or(solid_password);
        let data = match archive.read_member_at_with_options(
            plan.index,
            read_options_with_limits(password, total_budget, member_budget),
        ) {
            Ok(Some(data)) => data,
            Ok(None) => {
                return Err(KitError::msg(format!(
                    "rar 条目 #{} 没有可读取的数据: {}",
                    plan.index, plan.name
                )))
            }
            Err(error) => {
                if error.kind() == RarErrorKind::ResourceLimit {
                    state.truncated = true;
                    return Err(KitError::msg(format!("limit exceeded: rar: {error}")));
                }
                return Err(map_rar_error(error));
            }
        };
        if data.len() as u64 != plan.size {
            return Err(KitError::msg(format!(
                "rar-entry-size: {} 声明 {} 字节，实际 {} 字节",
                plan.name,
                plan.size,
                data.len()
            )));
        }
        let target = prepare_destination(dest, &plan.name, false)?;
        let output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(target)?;
        let mut writer = BudgetedWriter::new(output, plan.size, state, limits);
        io::copy(&mut &data[..], &mut writer)?;
        writer.flush()?;
        drop(writer);
        state.account(0, 1, limits)?;
    }
    Ok(())
}

fn open_archive(path: &Path, password: Option<&str>, budget: u64) -> KitResult<Archive> {
    let file = File::open(path)?;
    ArchiveReader::read_reader_with_options(file, read_options(password, budget)).map_err(|error| {
        if error.kind() == RarErrorKind::PasswordRequired && password.is_none() {
            KitError::msg(format!(
                "unsupported: rar-header-encryption: 检查或正式提取加密头部前必须先验证密码；本接口不自动猜密码: {error}"
            ))
        } else {
            map_rar_error(error)
        }
    })
}

fn read_options(password: Option<&str>, budget: u64) -> ArchiveReadOptions<'_> {
    read_options_with_limits(password, budget, budget)
}

fn read_options_with_limits(
    password: Option<&str>,
    total_budget: u64,
    member_budget: u64,
) -> ArchiveReadOptions<'_> {
    ArchiveReadOptions::with_optional_password(password.map(str::as_bytes))
        .with_max_header_count(MAX_HEADER_COUNT)
        .with_max_header_bytes(MAX_HEADER_BYTES)
        .with_max_member_output_bytes(member_budget)
        .with_max_total_output_bytes(total_budget)
        .with_solid_skip_budget(total_budget)
        .with_max_reader_workspace_bytes(MAX_READER_WORKSPACE)
        .with_rar50_dictionary_size_limit(MAX_RAR_DICTIONARY)
        // 归档层只对低内存的 ZIP 候选做有界并行；RAR 解码始终保持单线程，
        // 避免库内并行与字典/工作区预算叠加放大内存。
        .with_threads(1)
        .with_rar50_decode_workers(0)
        .with_strict_member_sizes(true)
}

fn remaining_bytes(state: &UnwrapState, limits: &UnwrapLimits) -> u64 {
    limits.max_total_bytes.saturating_sub(state.total_bytes)
}

fn ensure_entry_budget(entries: usize) -> KitResult<()> {
    if entries > DEFAULT_ENTRY_BUDGET {
        return Err(KitError::msg(format!(
            "limit exceeded: rar-entry-count: {entries}/{DEFAULT_ENTRY_BUDGET}"
        )));
    }
    Ok(())
}

fn reject_volume(archive: &Archive) -> KitResult<()> {
    if archive.is_volume() {
        return Err(KitError::msg(format!(
            "unsupported: rar-multivolume: 当前只接受完整单卷 RAR，不自动发现或拼接兄弟分卷 (volume_index={:?})",
            archive.volume_index()
        )));
    }
    if archive
        .members()
        .any(|member| member.meta.is_split_before || member.meta.is_split_after)
    {
        return Err(KitError::msg(
            "unsupported: rar-multivolume: 条目跨卷，缺少分卷数据",
        ));
    }
    Ok(())
}

fn is_symlink(member: &ArchiveMember) -> bool {
    member.is_legacy_unix_symlink() || member.unix_symlink().is_some()
}

fn strict_member_name(member: &ArchiveMember) -> KitResult<String> {
    let display = member.meta.name_lossy();
    let decoded = member.decoded_name(None).map_err(|error| {
        KitError::msg(format!(
            "unsupported: rar-entry-name: 无法解码条目名 {display:?}: {error}"
        ))
    })?;
    std::str::from_utf8(&decoded)
        .map(str::to_owned)
        .map_err(|_| {
            KitError::msg(format!(
                "unsupported: rar-entry-name: 条目名不是有效 UTF-8: {display:?}"
            ))
        })
}

pub(crate) fn reject_special_attributes(member: &ArchiveMember, name: &str) -> KitResult<()> {
    match member.meta.attr_source() {
        AttrSource::Unix => {
            let mode = member.meta.file_attr;
            let kind = mode & 0o170000;
            if kind != 0 && kind != 0o100000 && kind != 0o040000 && kind != 0o120000 {
                return Err(KitError::msg(format!(
                    "unsupported: rar-special-file: {name}"
                )));
            }
        }
        AttrSource::Dos => {
            if member.meta.file_attr & (0x40 | 0x400) != 0 {
                return Err(KitError::msg(format!(
                    "unsupported: rar-special-file: {name}"
                )));
            }
        }
        _ => {}
    }
    Ok(())
}

fn is_bad_password(error: &KitError) -> bool {
    error.to_string().starts_with("bad password:")
}

fn is_bad_password_error(error: &rars::Error) -> bool {
    matches!(error.kind(), RarErrorKind::BadPassword)
}

fn map_rar_error(error: rars::Error) -> KitError {
    let kind = error.kind();
    let message = error.to_string();
    if message.contains("volume is missing") || message.contains("volume is out of order") {
        return KitError::msg(format!("unsupported: rar-multivolume: {message}"));
    }
    match kind {
        RarErrorKind::UnsupportedFormat | RarErrorKind::UnsupportedFeature => {
            KitError::msg(format!("unsupported: rar: {}: {error}", kind.code()))
        }
        RarErrorKind::PasswordRequired => KitError::msg(format!("bad password: rar: {error}")),
        RarErrorKind::BadPassword => KitError::msg(format!("bad password: rar: {error}")),
        RarErrorKind::ChecksumMismatch => {
            KitError::msg(format!("rar checksum error {}: {error}", kind.code()))
        }
        RarErrorKind::ResourceLimit => KitError::msg(format!("limit exceeded: rar: {error}")),
        RarErrorKind::UnsafePath => KitError::msg(format!("unsafe archive path: rar: {error}")),
        _ => KitError::msg(format!("rar error {}: {error}", kind.code())),
    }
}
