//! ZIP/RAR/7z 统一识别、密码结果与安全限额解包入口。

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use rayon::prelude::*;
use rayon::{ThreadPool, ThreadPoolBuilder};

use crate::rar;
use crate::sevenz;
use crate::{KitError, KitResult};

pub use crate::limits::{UnwrapLimits, UnwrapState};

// ZIP 解码器内存远小于 RAR/7z，但仍限制并发候选数，避免字典爆破时无限放大内存。
const MAX_ZIP_CANDIDATE_WORKERS: usize = 4;
const CANDIDATE_CHUNK_MULTIPLIER: usize = 4;

/// 统一归档类型；未知文件不会被静默交给某个解码器。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveKind {
    Zip,
    Rar,
    SevenZ,
    Other,
}

/// 密码映射：归档级候选或精确条目名候选。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryPassword {
    /// 适用于归档内加密条目的密码。
    Archive(String),
    /// 按归档原始条目名精确匹配；匹配候选优先，其余密码仍按顺序真实验证。
    Entry { name: String, password: String },
}

impl EntryPassword {
    /// 归档级密码文本。
    pub fn archive_password(&self) -> Option<&str> {
        match self {
            Self::Archive(password) => Some(password),
            Self::Entry { .. } => None,
        }
    }

    /// 条目级密码文本。
    pub fn entry_password(&self) -> Option<(&str, &str)> {
        match self {
            Self::Archive(_) => None,
            Self::Entry { name, password } => Some((name, password)),
        }
    }
}

/// 单条目密码结果状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum EntryPasswordStatus {
    Plaintext,
    Cracked,
    NotFound,
    Unsupported,
}

/// 单条目密码验证结果。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EntryPasswordResult {
    pub entry: String,
    pub password: Option<String>,
    pub status: EntryPasswordStatus,
    pub detail: Option<String>,
}

/// 统一字典爆破结果。
#[derive(Debug, Clone)]
pub struct ArchiveCrackResult {
    /// 归档类型元数据；lib 内由 auto 消费，#[path] 测试 crate 可能未读取。
    #[allow(dead_code)]
    pub kind: ArchiveKind,
    pub archive_password: Option<String>,
    pub entries: Vec<EntryPasswordResult>,
    pub warnings: Vec<String>,
}

impl Default for ArchiveCrackResult {
    fn default() -> Self {
        Self {
            kind: ArchiveKind::Other,
            archive_password: None,
            entries: Vec::new(),
            warnings: Vec::new(),
        }
    }
}

/// 单归档安全解包报告。
#[derive(Debug, Clone)]
pub struct UnwrapReport {
    pub kind: ArchiveKind,
    /// 解包目标目录；lib 内由 auto 消费，#[path] 测试 crate 可能未读取。
    #[allow(dead_code)]
    pub destination: PathBuf,
    pub extracted_entries: u64,
    pub extracted_bytes: u64,
    pub warnings: Vec<String>,
    pub password_results: Vec<EntryPasswordResult>,
}

impl UnwrapReport {
    pub(crate) fn new(
        kind: ArchiveKind,
        destination: &Path,
        before: &UnwrapState,
        state: &UnwrapState,
    ) -> Self {
        Self {
            kind,
            destination: destination.to_path_buf(),
            extracted_entries: state.total_entries.saturating_sub(before.total_entries),
            extracted_bytes: state.total_bytes.saturating_sub(before.total_bytes),
            warnings: Vec::new(),
            password_results: Vec::new(),
        }
    }
}

/// 魔数优先、扩展名兜底识别归档。
pub fn detect_archive(path: &Path) -> KitResult<ArchiveKind> {
    let mut magic = [0u8; 8];
    let read = File::open(path)?.read(&mut magic)?;
    let magic = &magic[..read];
    if magic.starts_with(b"PK\x03\x04")
        || magic.starts_with(b"PK\x05\x06")
        || magic.starts_with(b"PK\x07\x08")
    {
        return Ok(ArchiveKind::Zip);
    }
    if magic.starts_with(b"Rar!\x1a\x07\x00") || magic.starts_with(b"Rar!\x1a\x07\x01\x00") {
        return Ok(ArchiveKind::Rar);
    }
    if magic.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Ok(ArchiveKind::SevenZ);
    }

    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    Ok(match extension.as_str() {
        "zip" => ArchiveKind::Zip,
        "rar" => ArchiveKind::Rar,
        "7z" => ArchiveKind::SevenZ,
        _ => ArchiveKind::Other,
    })
}

/// 使用默认限额解包；递归调用方应复用传入的 [`UnwrapState`]。
pub fn unwrap_archive(
    path: &Path,
    dest: &Path,
    passwords: &[EntryPassword],
    state: &mut UnwrapState,
) -> KitResult<UnwrapReport> {
    unwrap_archive_with_limits(path, dest, passwords, state, &UnwrapLimits::default())
}

/// 使用显式限额解包，便于递归调用方控制深度、总字节和条目数。
pub fn unwrap_archive_with_limits(
    path: &Path,
    dest: &Path,
    passwords: &[EntryPassword],
    state: &mut UnwrapState,
    limits: &UnwrapLimits,
) -> KitResult<UnwrapReport> {
    let kind = detect_archive(path)?;
    if kind == ArchiveKind::Other {
        return Err(KitError::msg("unsupported: format: 未知归档格式"));
    }
    state.reserve(0, 0, limits)?;
    let result: KitResult<UnwrapReport> = match kind {
        ArchiveKind::Zip => unwrap_zip(path, dest, passwords, state, limits),
        ArchiveKind::Rar => {
            let archive_password = passwords.iter().find_map(EntryPassword::archive_password);
            let entries = password_entries(passwords);
            rar::extract_with_password_map(path, dest, archive_password, &entries, state, limits)
        }
        ArchiveKind::SevenZ => {
            if passwords
                .iter()
                .any(|value| value.entry_password().is_some())
            {
                return Err(KitError::msg(
                    "unsupported: sevenz-per-entry-password: 7z 使用归档级密码，不支持逐条目不同密码",
                ));
            }
            let password = passwords.iter().find_map(EntryPassword::archive_password);
            sevenz::extract_with_limits(path, dest, password, state, limits)
        }
        ArchiveKind::Other => unreachable!(),
    };
    let mut report = result.inspect_err(|error| {
        if error.to_string().starts_with("limit exceeded:") {
            state.truncated = true;
        }
    })?;
    report.kind = kind;
    Ok(report)
}

fn password_entries(passwords: &[EntryPassword]) -> Vec<(&str, &str)> {
    passwords
        .iter()
        .filter_map(EntryPassword::entry_password)
        .collect()
}

fn dictionary(dict: Option<&Path>) -> KitResult<Vec<String>> {
    let mut values = Vec::new();
    let mut seen = HashSet::new();
    let external = match dict {
        Some(path) => fs::read_to_string(path)?,
        None => String::new(),
    };
    for text in [include_str!("dicts/ctf_passwords.txt"), external.as_str()] {
        for line in text.lines() {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if !line.is_empty() && !line.starts_with('#') && seen.insert(line.to_string()) {
                values.push(line.to_string());
            }
        }
    }
    Ok(values)
}

/// 统一字典爆破。RAR/7z 为归档级模型；ZIP 按条目独立验证。
///
/// `threads` 为零会被拒绝。ZIP 候选验证使用有界 Rayon 并行，并按字典顺序归并结果；
/// RAR/7z 候选验证保持串行，因为其内存限额约束单次解码器而非进程总内存，并行会
/// 成倍放大 dictionary/workspace 预算。
pub fn crack_archive(
    path: &Path,
    dict: Option<&Path>,
    threads: usize,
) -> KitResult<ArchiveCrackResult> {
    if threads == 0 {
        return Err(KitError::msg("threads 必须大于 0"));
    }
    let kind = detect_archive(path)?;
    let candidates = dictionary(dict)?;
    let candidate_pool = match kind {
        ArchiveKind::Zip if threads > 1 && candidates.len() > 1 => Some(
            ThreadPoolBuilder::new()
                .num_threads(threads.min(MAX_ZIP_CANDIDATE_WORKERS).min(candidates.len()))
                .build()
                .map_err(|error| KitError::msg(error.to_string()))?,
        ),
        _ => None,
    };
    let mut result = ArchiveCrackResult {
        kind,
        ..ArchiveCrackResult::default()
    };
    match kind {
        ArchiveKind::Zip => crack_zip(path, &candidates, &mut result, candidate_pool.as_ref())?,
        ArchiveKind::Rar => crack_rar(path, &candidates, &mut result, candidate_pool.as_ref())?,
        ArchiveKind::SevenZ => match sevenz::inspect(path) {
            Ok(info) => {
                if info.encrypted {
                    if let Some(candidate) =
                        find_candidate(candidate_pool.as_ref(), &candidates, |candidate| {
                            sevenz::try_password(path, candidate).map_err(CandidateError::Fatal)
                        })?
                    {
                        result.archive_password = Some(candidate);
                    }
                }
                for entry in info.entries {
                    result.entries.push(EntryPasswordResult {
                        entry: entry.name,
                        password: if entry.encrypted {
                            result.archive_password.clone()
                        } else {
                            None
                        },
                        status: if entry.encrypted {
                            if result.archive_password.is_some() {
                                EntryPasswordStatus::Cracked
                            } else {
                                EntryPasswordStatus::NotFound
                            }
                        } else {
                            EntryPasswordStatus::Plaintext
                        },
                        detail: None,
                    });
                }
            }
            Err(error)
                if error
                    .to_string()
                    .starts_with("unsupported: sevenz-header-encryption") =>
            {
                if let Some(candidate) =
                    find_candidate(candidate_pool.as_ref(), &candidates, |candidate| {
                        sevenz::try_password(path, candidate).map_err(CandidateError::Fatal)
                    })?
                {
                    result.archive_password = Some(candidate);
                    result
                        .warnings
                        .push("头部加密 7z 已验证密码，但条目名不可见".into());
                    return Ok(result);
                }
                result
                    .warnings
                    .push("unsupported: sevenz-header-encryption: 无可用密码".into());
            }
            Err(error) => return Err(error),
        },
        ArchiveKind::Other => return Err(KitError::msg("unsupported: format: 未知归档格式")),
    }
    Ok(result)
}

fn crack_rar(
    path: &Path,
    candidates: &[String],
    result: &mut ArchiveCrackResult,
    candidate_pool: Option<&ThreadPool>,
) -> KitResult<()> {
    let info = match rar::inspect(path) {
        Ok(info) => info,
        Err(error)
            if error
                .to_string()
                .starts_with("unsupported: rar-header-encryption") =>
        {
            if let Some(candidate) = find_candidate(candidate_pool, candidates, |candidate| {
                rar::try_password(path, candidate).map_err(CandidateError::Fatal)
            })? {
                result.archive_password = Some(candidate);
                result
                    .warnings
                    .push("头部加密 RAR 已验证密码，但条目名不可见".into());
                return Ok(());
            }
            result
                .warnings
                .push("unsupported: rar-header-encryption: 无可用密码".into());
            return Ok(());
        }
        Err(error) => return Err(error),
    };

    let encrypted_count = info.encrypted_entry_count;
    let mut uniform_password = None;
    if encrypted_count != 0 {
        uniform_password = find_candidate(candidate_pool, candidates, |candidate| {
            rar::try_password(path, candidate).map_err(CandidateError::Fatal)
        })?;
    }

    let solid_mixed_unsupported = uniform_password.is_none() && info.solid && encrypted_count > 1;
    if solid_mixed_unsupported {
        result.warnings.push(
            "unsupported: rar-solid-per-entry-password: solid RAR 多个加密块无法逐条目使用不同密码验证".into(),
        );
    }

    let mut found = Vec::with_capacity(info.entries.len());
    for (index, entry) in info.entries.iter().enumerate() {
        if !entry.encrypted {
            found.push(None);
            continue;
        }
        if let Some(password) = &uniform_password {
            found.push(Some(password.clone()));
            continue;
        }
        if solid_mixed_unsupported {
            found.push(None);
            continue;
        }
        let selected = find_candidate(candidate_pool, candidates, |candidate| {
            rar::try_entry_password(path, index, candidate).map_err(CandidateError::Fatal)
        })?;
        found.push(selected);
    }

    let encrypted_found: Vec<&String> = info
        .entries
        .iter()
        .zip(&found)
        .filter(|(entry, _)| entry.encrypted)
        .filter_map(|(_, password)| password.as_ref())
        .collect();
    if encrypted_count != 0
        && encrypted_found.len() == encrypted_count
        && encrypted_found
            .iter()
            .all(|password| *password == encrypted_found[0])
    {
        result.archive_password = encrypted_found.first().copied().cloned();
    }

    for (entry, password) in info.entries.into_iter().zip(found) {
        let status = if !entry.encrypted {
            EntryPasswordStatus::Plaintext
        } else if password.is_some() {
            EntryPasswordStatus::Cracked
        } else if solid_mixed_unsupported {
            EntryPasswordStatus::Unsupported
        } else {
            EntryPasswordStatus::NotFound
        };
        result.entries.push(EntryPasswordResult {
            entry: entry.name,
            password,
            status,
            detail: solid_mixed_unsupported
                .then(|| "solid RAR 的逐成员 API 只接受一个密码，无法验证不同加密块".into()),
        });
    }
    Ok(())
}

fn crack_zip(
    path: &Path,
    candidates: &[String],
    result: &mut ArchiveCrackResult,
    candidate_pool: Option<&ThreadPool>,
) -> KitResult<()> {
    let archive = zip::ZipArchive::new(File::open(path)?)?;
    let mut found_passwords = Vec::new();
    for index in 0..archive.len() {
        // 中央目录元数据读取不要求密码；不能把 by_index 的密码错误当成名称不可读。
        let meta = archive.by_index_data(index).map_err(map_zip_error)?;
        let name = meta
            .name()
            .map(|name| name.into_owned())
            .map_err(|_| KitError::msg("unsupported: zip-entry-name: ZIP 条目名称编码不可读"))?;
        if !meta.encrypted() {
            result.entries.push(EntryPasswordResult {
                entry: name,
                password: None,
                status: EntryPasswordStatus::Plaintext,
                detail: None,
            });
            continue;
        }

        let found = find_candidate(candidate_pool, candidates, |candidate| {
            verify_zip_candidate(path, index, candidate, &UnwrapLimits::default())
        })?;
        // 聚合规则见 find_candidate：有校验字节拒绝的候选时，假阳性乱码按未找到
        // 处理；全部候选通过校验字节却仍失败（数据损坏）才升级为错误。
        result.entries.push(EntryPasswordResult {
            entry: name,
            password: found.clone(),
            status: if found.is_some() {
                EntryPasswordStatus::Cracked
            } else {
                EntryPasswordStatus::NotFound
            },
            detail: None,
        });
        if let Some(password) = found {
            found_passwords.push(password);
        }
    }
    // 只有所有加密条目都命中同一密码时，归档级字段才有意义。
    if !found_passwords.is_empty()
        && found_passwords
            .iter()
            .all(|value| value == &found_passwords[0])
        && result
            .entries
            .iter()
            .filter(|entry| entry.status != EntryPasswordStatus::Plaintext)
            .all(|entry| entry.password.is_some())
    {
        result.archive_password = found_passwords.first().cloned();
    }
    Ok(())
}

/// 候选验证失败分类。
enum CandidateError {
    /// 结构性/环境错误，直接终止候选验证。
    Fatal(KitError),
    /// 校验字节已通过（by_index_decrypt 成功）但流 CRC 或解码失败。两种可能：
    /// 真密码+损坏数据，或校验字节假阳性（1/256~1/512）。二者逐候选不可区分，
    /// 由调用方聚合判定：字典中存在被校验字节明确拒绝的候选时按假阳性淘汰；
    /// 所有候选都通过校验字节却仍失败时判定为数据损坏并升级为错误。
    PlausibleMismatch(KitError),
}

/// 按字典顺序选择首个成功候选；并行仅发生在有界 chunk 内，且不会让后续 chunk
/// 在已得到确定性结果后继续执行。聚合规则见 [`CandidateError::PlausibleMismatch`]。
fn find_candidate<F>(
    pool: Option<&ThreadPool>,
    candidates: &[String],
    verify: F,
) -> KitResult<Option<String>>
where
    F: Fn(&str) -> Result<bool, CandidateError> + Sync,
{
    let chunk_size = pool
        .map(|pool| {
            pool.current_num_threads()
                .saturating_mul(CANDIDATE_CHUNK_MULTIPLIER)
        })
        .unwrap_or(1)
        .max(1);
    let mut plausible_mismatch: Option<KitError> = None;
    let mut header_rejected = false;
    for chunk in candidates.chunks(chunk_size) {
        let outcomes: Vec<(&String, Result<bool, CandidateError>)> = match pool {
            Some(pool) => pool.install(|| {
                chunk
                    .par_iter()
                    .map(|candidate| (candidate, verify(candidate)))
                    .collect()
            }),
            None => chunk
                .iter()
                .map(|candidate| (candidate, verify(candidate)))
                .collect(),
        };
        for (candidate, outcome) in outcomes {
            match outcome {
                Ok(true) => return Ok(Some(candidate.clone())),
                // 校验字节拒绝：确凿的错误密码。
                Ok(false) => header_rejected = true,
                Err(CandidateError::Fatal(error)) => return Err(error),
                Err(CandidateError::PlausibleMismatch(error)) => {
                    if plausible_mismatch.is_none() {
                        plausible_mismatch = Some(error);
                    }
                }
            }
        }
    }
    match (plausible_mismatch, header_rejected) {
        // 存在被校验字节明确拒绝的候选：EOF 乱码是假阳性噪声，按未找到处理。
        (Some(_), true) => Ok(None),
        // 所有候选都通过校验字节却仍失败：数据损坏，升级为错误。
        (Some(error), false) => Err(error),
        (None, _) => Ok(None),
    }
}

fn verify_zip_candidate(
    path: &Path,
    index: usize,
    password: &str,
    limits: &UnwrapLimits,
) -> Result<bool, CandidateError> {
    let file = File::open(path).map_err(|error| CandidateError::Fatal(error.into()))?;
    let mut archive =
        zip::ZipArchive::new(file).map_err(|error| CandidateError::Fatal(map_zip_error(error)))?;
    let mut file = match archive.by_index_decrypt(index, password.as_bytes()) {
        Ok(file) => file,
        // 校验字节不匹配：确凿的错误密码（zip 9.x 返回 InvalidPassword）。
        Err(error) if is_zip_wrong_password_error(&error) => return Ok(false),
        Err(error) => return Err(CandidateError::Fatal(map_zip_error(error))),
    };
    let crc = file.crc32();
    // WinZip AES AE2 条目的 CRC 字段定义为 0（认证解密兜底）；非 AES 条目真实
    // CRC32==0 的概率可忽略且仍有输出大小校验，统一以 0 表示"无期望 CRC"。
    let expected_crc = if crc == 0 { None } else { Some(crc) };
    let expected_size = file.size();
    let mut state = UnwrapState::default();
    state
        .reserve(expected_size, 1, limits)
        .map_err(CandidateError::Fatal)?;
    let mut writer = BudgetedWriter::new(io::sink(), expected_size, &mut state, limits);
    if let Err(error) = io::copy(&mut file, &mut writer) {
        if state.truncated {
            return Err(CandidateError::Fatal(KitError::msg(format!(
                "limit exceeded during ZIP password verification: {error}"
            ))));
        }
        // 校验字节已通过才走到这里：zip 9.x 的 Crc32Reader 在流尾校验 CRC，
        // 错误密码的假阳性或损坏数据都会在 EOF 抛出
        // InvalidData("Invalid checksum")。归入 PlausibleMismatch 交由聚合判定。
        return Err(CandidateError::PlausibleMismatch(error.into()));
    }
    writer
        .flush()
        .map_err(|error| CandidateError::Fatal(error.into()))?;
    if writer.written() == expected_size && expected_crc.is_none_or(|crc| writer.crc32() == crc) {
        Ok(true)
    } else {
        Err(CandidateError::PlausibleMismatch(KitError::msg(
            "zip-entry-size: 候选密码解码输出或 CRC32 与声明不一致",
        )))
    }
}

/// zip 9.x 的 ZipCrypto 校验字节不匹配返回
/// `ZipError::Io(InvalidData("Invalid checksum"))` 而不是 `InvalidPassword`；
/// Crc32Reader 在流尾校验 CRC 失败时抛出同签名的 io::Error。
/// 两者都等同于"密码错误"，按候选淘汰处理，不得升级为致命错误。
/// 校验字节不匹配（zip 9.x 返回 InvalidPassword）：确凿的错误密码。
fn is_zip_wrong_password_error(error: &zip::result::ZipError) -> bool {
    match error {
        zip::result::ZipError::InvalidPassword => true,
        zip::result::ZipError::Io(io_error) => {
            io_error.kind() == std::io::ErrorKind::InvalidData
                && io_error.to_string().contains("Invalid checksum")
        }
        _ => false,
    }
}

fn unwrap_zip(
    path: &Path,
    dest: &Path,
    passwords: &[EntryPassword],
    state: &mut UnwrapState,
    limits: &UnwrapLimits,
) -> KitResult<UnwrapReport> {
    let before = state.clone();
    let mut archive = zip::ZipArchive::new(File::open(path)?)?;
    let candidates: Vec<&EntryPassword> = passwords.iter().collect();
    let mut warnings = Vec::new();
    let mut password_results = Vec::new();

    for index in 0..archive.len() {
        let meta = archive.by_index_data(index).map_err(map_zip_error)?;
        let name = meta
            .name()
            .map(|name| name.into_owned())
            .map_err(|_| KitError::msg("unsupported: zip-entry-name: ZIP 条目名称编码不可读"))?;
        // 即使条目最终会被跳过，也不能让符号链接名称绕过路径契约。
        safe_relative_path(&name)?;
        reject_special_zip(
            meta.unix_mode(),
            meta.system(),
            meta.external_attributes(),
            &name,
        )?;
        if meta.is_symlink() {
            state.skipped_symlinks += 1;
            warnings.push(format!("跳过符号链接: {name}"));
            continue;
        }
        if !meta.encrypted() {
            if meta.is_dir() {
                state.reserve(0, 1, limits)?;
                prepare_destination(dest, &name, true)?;
                state.account(0, 1, limits)?;
                password_results.push(EntryPasswordResult {
                    entry: name,
                    password: None,
                    status: EntryPasswordStatus::Plaintext,
                    detail: None,
                });
                continue;
            }
            let size = meta.size();
            let expected_crc = meta.crc32();
            state.reserve(size, 1, limits)?;
            let target = prepare_destination(dest, &name, false)?;
            write_zip_entry(
                &mut archive.by_index(index).map_err(map_zip_error)?,
                &target,
                &name,
                size,
                Some(expected_crc),
                state,
                limits,
            )?;
            password_results.push(EntryPasswordResult {
                entry: name,
                password: None,
                status: EntryPasswordStatus::Plaintext,
                detail: None,
            });
            continue;
        }

        let mut ordered_candidates: Vec<&EntryPassword> = candidates.to_vec();
        ordered_candidates.sort_by_key(|mapping| match mapping {
            EntryPassword::Entry { name: mapped, .. } if mapped == &name => 0,
            EntryPassword::Archive(_) => 1,
            EntryPassword::Entry { .. } => 2,
        });
        let mut selected = None;
        let mut plausible_mismatch: Option<KitError> = None;
        let mut header_rejected = false;
        for mapping in ordered_candidates {
            let password = match mapping {
                EntryPassword::Archive(password) | EntryPassword::Entry { password, .. } => {
                    password.as_str()
                }
            };
            // 每个候选都按当前累计输出重新计算预算，包含同一 ZIP 中先前已写入的条目。
            let candidate_limits = UnwrapLimits {
                max_total_bytes: limits.max_total_bytes.saturating_sub(state.total_bytes),
                max_entries: limits.max_entries.saturating_sub(state.total_entries),
                ..*limits
            };
            match verify_zip_candidate(path, index, password, &candidate_limits) {
                Ok(true) => {
                    selected = Some(password);
                    break;
                }
                Ok(false) => header_rejected = true,
                Err(CandidateError::Fatal(error)) => return Err(error),
                Err(CandidateError::PlausibleMismatch(error)) => {
                    if plausible_mismatch.is_none() {
                        plausible_mismatch = Some(error);
                    }
                }
            }
        }
        let Some(password) = selected else {
            // 与 find_candidate 相同的聚合规则：有校验字节拒绝的候选时，EOF 乱码
            // 视为假阳性噪声按未找到处理；所有候选都通过校验字节却仍失败，
            // 判定为数据损坏并升级为错误（不得误报为缺密码）。
            if !header_rejected {
                if let Some(error) = plausible_mismatch {
                    return Err(error);
                }
            }
            state.skipped_encrypted += 1;
            warnings.push(format!("加密条目 {name} 无可用密码，已跳过"));
            password_results.push(EntryPasswordResult {
                entry: name,
                password: None,
                status: EntryPasswordStatus::NotFound,
                detail: None,
            });
            continue;
        };
        let mut file = archive
            .by_index_decrypt(index, password.as_bytes())
            .map_err(map_zip_error)?;
        let name = file.name()?.into_owned();
        safe_relative_path(&name)?;
        reject_special_zip(
            file.unix_mode(),
            file.entry().system(),
            file.entry().external_attributes(),
            &name,
        )?;
        if file.is_symlink() {
            state.skipped_symlinks += 1;
            warnings.push(format!("跳过符号链接: {name}"));
            continue;
        }
        if file.is_dir() {
            state.reserve(0, 1, limits)?;
            prepare_destination(dest, &name, true)?;
            state.account(0, 1, limits)?;
            password_results.push(EntryPasswordResult {
                entry: name,
                password: Some(password.to_string()),
                status: EntryPasswordStatus::Cracked,
                detail: None,
            });
            continue;
        }
        let size = file.size();
        let crc = file.crc32();
        // 与 verify_zip_candidate 相同：CRC 字段为 0（AES AE2）时不做 CRC 比对。
        let expected_crc = if crc == 0 { None } else { Some(crc) };
        state.reserve(size, 1, limits)?;
        let target = prepare_destination(dest, &name, false)?;
        write_zip_entry(&mut file, &target, &name, size, expected_crc, state, limits)?;
        password_results.push(EntryPasswordResult {
            entry: name,
            password: Some(password.to_string()),
            status: EntryPasswordStatus::Cracked,
            detail: None,
        });
    }

    let mut report = UnwrapReport::new(ArchiveKind::Zip, dest, &before, state);
    report.warnings = warnings;
    report.password_results = password_results;
    Ok(report)
}

fn write_zip_entry<R: Read>(
    reader: &mut R,
    target: &Path,
    name: &str,
    size: u64,
    expected_crc: Option<u32>,
    state: &mut UnwrapState,
    limits: &UnwrapLimits,
) -> KitResult<()> {
    let output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)?;
    let result = (|| -> KitResult<()> {
        let mut writer = BudgetedWriter::new(output, size, state, limits);
        io::copy(reader, &mut writer)?;
        writer.flush()?;
        if writer.written() != size || expected_crc.is_some_and(|crc| writer.crc32() != crc) {
            return Err(KitError::msg(format!(
                "zip-entry-size: {name} 实际输出或 CRC32 与声明不一致"
            )));
        }
        drop(writer);
        state.account(0, 1, limits)
    })();
    if let Err(error) = result {
        if let Err(cleanup_error) = fs::remove_file(target) {
            return Err(KitError::msg(format!(
                "{error}; 清理失败条目 {name} 时发生错误: {cleanup_error}"
            )));
        }
        return Err(error);
    }
    Ok(())
}

fn reject_special_zip(
    mode: Option<u32>,
    system: zip::System,
    attributes: u32,
    name: &str,
) -> KitResult<()> {
    if let Some(mode) = mode {
        let kind = mode & 0o170000;
        if kind != 0 && kind != 0o100000 && kind != 0o040000 && kind != 0o120000 {
            return Err(KitError::msg(format!(
                "unsupported: zip-special-file: {name}"
            )));
        }
    }
    if matches!(
        system,
        zip::System::Dos | zip::System::WindowsNTFS | zip::System::VFAT
    ) && attributes & (0x40 | 0x400) != 0
    {
        return Err(KitError::msg(format!(
            "unsupported: zip-special-file: {name}"
        )));
    }
    Ok(())
}

fn map_zip_error(error: zip::result::ZipError) -> KitError {
    match &error {
        zip::result::ZipError::UnsupportedArchive(message)
            if *message != zip::result::ZipError::PASSWORD_REQUIRED =>
        {
            KitError::msg(format!("unsupported: zip: {error}"))
        }
        zip::result::ZipError::CompressionMethodNotSupported(_) => {
            KitError::msg(format!("unsupported: zip: {error}"))
        }
        zip::result::ZipError::InvalidPassword => {
            KitError::msg(format!("bad password: zip: {error}"))
        }
        _ => error.into(),
    }
}

/// 将归档名称严格转换为相对路径；拒绝绝对路径、盘符、UNC 和 `..`。
pub(crate) fn safe_relative_path(name: &str) -> KitResult<PathBuf> {
    if name.as_bytes().contains(&0) || name.starts_with('/') || name.starts_with('\\') {
        return Err(KitError::msg(format!("unsafe archive path: {name:?}")));
    }
    let normalized = name.replace('\\', "/");
    let mut output = PathBuf::new();
    for part in normalized.split('/') {
        match part {
            "" | "." => {}
            ".." => return Err(KitError::msg(format!("unsafe archive path: {name:?}"))),
            value if value.contains(':') => {
                return Err(KitError::msg(format!("unsafe archive path: {name:?}")))
            }
            // Windows 会移除末尾空格/点，并把 NUL、CON、AUX 等名称解释为设备。
            // 跨平台保守拒绝，避免不同条目在目标文件系统上别名到同一对象。
            value if value.ends_with('.') || value.ends_with(' ') => {
                return Err(KitError::msg(format!("unsafe archive path: {name:?}")));
            }
            value if is_windows_device_name(value) => {
                return Err(KitError::msg(format!("unsafe archive path: {name:?}")));
            }
            value => output.push(value),
        }
    }
    // `.\`、重复分隔符等可表示归档根目录；是否允许空相对路径由目标类型决定。
    Ok(output)
}

fn is_windows_device_name(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    // Windows 还把 COM¹/COM²/COM³ 与 LPT¹/LPT²/LPT³ 视为设备名。
    let normalized: String = stem
        .chars()
        .map(|value| match value {
            '¹' => '1',
            '²' => '2',
            '³' => '3',
            other => other,
        })
        .collect();
    matches!(
        normalized.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// 创建安全目标；逐段拒绝已存在的符号链接，文件使用 `create_new` 防覆盖。
pub(crate) fn prepare_destination(root: &Path, name: &str, directory: bool) -> KitResult<PathBuf> {
    let relative = safe_relative_path(name)?;
    match fs::symlink_metadata(root) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(KitError::msg("unsafe destination: 根目录是符号链接"));
        }
        Ok(metadata) if !metadata.is_dir() => {
            return Err(KitError::msg("unsafe destination: 根路径不是目录"));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::create_dir_all(root)?,
        Err(error) => return Err(error.into()),
    }
    if relative.as_os_str().is_empty() {
        return if directory {
            Ok(root.to_path_buf())
        } else {
            Err(KitError::msg(
                "unsafe archive path: 文件条目名为空或仅指向归档根目录",
            ))
        };
    }
    let mut current = root.to_path_buf();
    let components: Vec<Component<'_>> = relative.components().collect();
    for (index, component) in components.iter().enumerate() {
        current.push(component.as_os_str());
        let is_last = index + 1 == components.len();
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(KitError::msg(format!(
                    "unsafe destination: {} 是符号链接",
                    current.display()
                )));
            }
            Ok(metadata) if is_last && directory && !metadata.is_dir() => {
                return Err(KitError::msg(
                    "unsafe destination: 目录目标已存在且不是目录",
                ));
            }
            Ok(metadata) if is_last && !directory && metadata.is_dir() => {
                return Err(KitError::msg("unsafe destination: 文件目标已存在且是目录"));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if is_last && !directory {
                    // 文件由调用方以 create_new 打开。
                } else {
                    fs::create_dir(&current)?;
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(current)
}

/// 按声明大小预留、按实际写入记账的流式 writer。
pub(crate) struct BudgetedWriter<'a, W: Write> {
    inner: W,
    state: &'a mut UnwrapState,
    limits: &'a UnwrapLimits,
    entry_remaining: u64,
    written: u64,
    crc: u32,
}

impl<'a, W: Write> BudgetedWriter<'a, W> {
    pub(crate) fn new(
        inner: W,
        declared: u64,
        state: &'a mut UnwrapState,
        limits: &'a UnwrapLimits,
    ) -> Self {
        Self {
            inner,
            state,
            limits,
            entry_remaining: declared,
            written: 0,
            crc: 0xffff_ffff,
        }
    }

    pub(crate) fn written(&self) -> u64 {
        self.written
    }

    pub(crate) fn crc32(&self) -> u32 {
        self.crc ^ 0xffff_ffff
    }
}

impl<W: Write> Write for BudgetedWriter<'_, W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let size = buffer.len() as u64;
        let state = &mut *self.state;
        let limits = self.limits;
        let total_remaining = limits.max_total_bytes.saturating_sub(state.total_bytes);
        if size > self.entry_remaining || size > total_remaining {
            state.truncated = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "解包输出超过限额",
            ));
        }
        let written = self.inner.write(buffer)?;
        self.entry_remaining -= written as u64;
        self.written += written as u64;
        for &byte in &buffer[..written] {
            self.crc = (self.crc >> 8) ^ CRC_TABLE[((self.crc ^ byte as u32) & 0xff) as usize];
        }
        if let Err(error) = state.account(written as u64, 0, limits) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, error));
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

const CRC_TABLE: [u32; 256] = crc_table();

const fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut index = 0usize;
    while index < 256 {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 != 0 {
                0xedb8_8320 ^ (value >> 1)
            } else {
                value >> 1
            };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
}
