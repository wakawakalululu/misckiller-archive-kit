//! 伪加密判定与按位修复/制造。
//!
//! 判定规则（bit0）：
//! - 本地=0 中央=1 → `pseudo-encrypted`（经典 ZipCenOp 形态）
//! - 本地=1 中央=0 → `inconsistent`
//! - 两处=1 且 ZipCrypto/AES 数据结构成立 → `real-encrypted`
//! - 两处=0 → `clean`
//!
//! fix：按位清 bit0（`flag & !0x0001`，本地+中央两处都清保持一致），
//! 不破坏 bit3(0x0008)/bit11(0x0800) 等其他位；默认写 `*.fixed.zip` 副本。
//! fake：按位置位中央目录 bit0（`flag | 0x0001`），本地不动。

use std::fs;
use std::io::Write as IoWrite;
use std::path::{Path, PathBuf};

use colored::Colorize;

use crate::zipinfo::{
    map_or_read, parse_zip_bytes, EntryInfo, MappedData, ZipInfo, FLAG_ENCRYPTED,
};
use crate::{
    CmdOutcome, KitError, KitResult, Report, VERDICT_CLEAN, VERDICT_INCONSISTENT, VERDICT_PSEUDO,
    VERDICT_REAL,
};

/// 对单条目做 bit0 判定（含真加密数据结构成立检查）。
pub fn classify_entry(e: &EntryInfo) -> &'static str {
    let local = e.local_flags & FLAG_ENCRYPTED != 0;
    let central = e.central_flags & FLAG_ENCRYPTED != 0;
    match (local, central) {
        (false, false) => VERDICT_CLEAN,
        (false, true) => VERDICT_PSEUDO,
        (true, true) => {
            // 真加密结构成立：AES(method=99) 或 ZipCrypto 至少含 12 字节加密头。
            if e.is_aes() || e.compressed_size >= 12 {
                VERDICT_REAL
            } else {
                VERDICT_INCONSISTENT
            }
        }
        (true, false) => VERDICT_INCONSISTENT,
    }
}

/// 整文件判定：real > inconsistent > pseudo > clean。
pub fn classify_zip(info: &ZipInfo) -> &'static str {
    let mut has_pseudo = false;
    let mut has_inconsistent = false;
    let mut has_real = false;
    for e in &info.entries {
        match classify_entry(e) {
            VERDICT_REAL => has_real = true,
            VERDICT_INCONSISTENT => has_inconsistent = true,
            VERDICT_PSEUDO => has_pseudo = true,
            _ => {}
        }
    }
    if has_real {
        VERDICT_REAL
    } else if has_inconsistent {
        VERDICT_INCONSISTENT
    } else if has_pseudo {
        VERDICT_PSEUDO
    } else {
        VERDICT_CLEAN
    }
}

/// 判定染色输出。
pub fn paint_verdict(verdict: &str) -> colored::ColoredString {
    match verdict {
        VERDICT_CLEAN => verdict.green(),
        VERDICT_PSEUDO => verdict.yellow(),
        VERDICT_REAL => verdict.red().bold(),
        VERDICT_INCONSISTENT => verdict.magenta(),
        _ => verdict.normal(),
    }
}

/// 签名容器（jar/apk/docx 等）警告。
pub fn warn_signed_container(path: &Path) {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let signed = [
        "jar", "apk", "docx", "xlsx", "pptx", "epub", "odt", "ods", "odp", "ipa",
    ];
    if signed.contains(&ext.as_str()) {
        tracing::warn!(
            "{} 是签名容器（{}），修改通用标志位可能破坏签名校验（MANIFEST.MF / APK v2 / OOXML）",
            path.display(),
            ext
        );
    }
}

/// 由源路径派生输出路径：<stem>.<tag>.zip。
pub fn derived_path(src: &Path, tag: &str) -> PathBuf {
    let stem = src
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "archive".to_string());
    let parent = src.parent().filter(|p| !p.as_os_str().is_empty());
    match parent {
        Some(p) => p.join(format!("{stem}.{tag}.zip")),
        None => PathBuf::from(format!("{stem}.{tag}.zip")),
    }
}

/// 对字节做按位清 bit0 补丁，返回修复条目数与跳过的真加密条目数。
/// 只改 pseudo-encrypted / inconsistent 条目的本地+中央两处 bit0。
///
/// 盲写防护：写入前先验证目标位置确为目标结构——
/// - 本地侧：仅当本地头真实存在（local_found + PK\x03\x04 签名验证）才写；
/// - 中央侧：先验证 central_offset 处确为 PK\x01\x02 再写（EOCD 存在但中央
///   目录不可用时兜底条目 central_offset=0，`central_flags_offset()` 会落在
///   第一个本地头中部（compression method）上，盲写会损坏文件）。
pub fn patch_clear_bit0(data: &mut [u8], info: &ZipInfo) -> (usize, usize) {
    if !info.layout_certain {
        tracing::warn!("ZIP 偏移布局不唯一，拒绝按偏移清 bit0");
        return (0, 0);
    }
    let mut fixed = 0usize;
    let mut skipped_real = 0usize;
    for e in &info.entries {
        match classify_entry(e) {
            VERDICT_PSEUDO | VERDICT_INCONSISTENT => {
                let lo = e.local_flags_offset() as usize;
                let co = e.central_flags_offset() as usize;
                let mut wrote_any = false;
                // 本地侧：lfh_offset 处验证 PK\x03\x04 签名后再写。
                if e.local_found
                    && crate::zipinfo::rd_u32(data, e.lfh_offset as usize)
                        == Some(crate::zipinfo::SIG_LFH)
                {
                    if let Some(v) = crate::zipinfo::rd_u16(data, lo) {
                        let nv = v & !FLAG_ENCRYPTED;
                        data[lo..lo + 2].copy_from_slice(&nv.to_le_bytes());
                        wrote_any = true;
                    }
                } else {
                    tracing::warn!("条目 {} 本地头未定位/签名不符，跳过本地侧清位", e.name);
                }
                // 中央侧：central_offset 处验证 PK\x01\x02 签名后再写。
                if e.central_offset != 0
                    && crate::zipinfo::rd_u32(data, e.central_offset as usize)
                        == Some(crate::zipinfo::SIG_CDH)
                {
                    if let Some(v) = crate::zipinfo::rd_u16(data, co) {
                        let nv = v & !FLAG_ENCRYPTED;
                        data[co..co + 2].copy_from_slice(&nv.to_le_bytes());
                        wrote_any = true;
                    }
                } else {
                    tracing::warn!("条目 {} 中央目录头未定位/签名不符，跳过中央侧清位", e.name);
                }
                if wrote_any {
                    fixed += 1;
                }
            }
            VERDICT_REAL => skipped_real += 1,
            _ => {}
        }
    }
    (fixed, skipped_real)
}

/// 修复摘要。
#[derive(Debug)]
pub struct FixSummary {
    /// 源文件。
    pub source: PathBuf,
    /// 产物路径（in_place 时同源）。
    pub output: PathBuf,
    /// 修复条目数。
    pub fixed_entries: usize,
    /// 跳过的真加密条目数。
    pub skipped_real: usize,
    /// 原本就是 clean（无事可做）。
    pub already_clean: bool,
    /// zip crate 读取验证结果。
    pub crate_verified: bool,
}

fn ensure_layout_writable(info: &ZipInfo) -> KitResult<()> {
    if info.layout_certain {
        Ok(())
    } else {
        Err(KitError::msg(
            "ZIP 偏移布局不能唯一确定，拒绝 fix/fake 危险写入",
        ))
    }
}

/// 核心 fix：读入 → 解析 → 按位清 bit0 → 写盘 → 验证。
pub fn fix_zip_file(
    file: &Path,
    in_place: bool,
    forced_out: Option<&Path>,
) -> KitResult<FixSummary> {
    let data = std::fs::read(file)?;
    if data.is_empty() {
        return Err(KitError::msg("空文件，无法解析 ZIP"));
    }
    let info = parse_zip_bytes(&data, &PathBuf::from(file))?;
    ensure_layout_writable(&info)?;
    let verdict = classify_zip(&info);
    warn_signed_container(file);

    let mut patched = data.clone();
    let (fixed, skipped_real) = patch_clear_bit0(&mut patched, &info);

    let already_clean = fixed == 0 && skipped_real == 0 && verdict == VERDICT_CLEAN;
    // 无事可做（already_clean）或全部条目为真加密（fixed==0 且 skipped_real>0）
    // 时不写出产物：前者避免 IO 错误产物路径不存在，后者避免写出与源相同的
    // 无意义副本（真加密需先 crack 出密码再 fix）。
    let write_output = !already_clean && !(fixed == 0 && skipped_real > 0);
    let output = if in_place {
        file.to_path_buf()
    } else if write_output {
        forced_out
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| derived_path(file, "fixed"))
    } else {
        file.to_path_buf()
    };
    if write_output {
        let mut f = fs::File::create(&output)?;
        f.write_all(&patched)?;
        f.flush()?;
    }

    // zip crate 读取验证（附加；损坏但可位修复的文件允许仅警告）。
    let crate_verified = verify_with_zip_crate(&output);

    tracing::info!(
        "fix {}: 判定 {}，修复条目 {}，跳过真加密 {}，产物 {}（zip crate 验证: {}）",
        file.display(),
        verdict,
        fixed,
        skipped_real,
        output.display(),
        crate_verified
    );

    Ok(FixSummary {
        source: file.to_path_buf(),
        output,
        fixed_entries: fixed,
        skipped_real,
        already_clean,
        crate_verified,
    })
}

/// 用 zip crate 打开验证产物可读。
pub fn verify_with_zip_crate(path: &Path) -> bool {
    let f = match fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    match zip::ZipArchive::new(f) {
        Ok(ar) => {
            tracing::debug!("zip crate 打开成功，条目数 {}", ar.len());
            true
        }
        Err(e) => {
            tracing::warn!("zip crate 打开失败（结构可能另有损坏）: {}", e);
            false
        }
    }
}

/// 核心 fake：中央目录 bit0 置位（经典形态），默认写 *.fake.zip。
pub fn fake_zip_file(file: &Path, in_place: bool) -> KitResult<FixSummary> {
    let mut data = std::fs::read(file)?;
    if data.is_empty() {
        return Err(KitError::msg("空文件，无法解析 ZIP"));
    }
    let info = parse_zip_bytes(&data, &PathBuf::from(file))?;
    ensure_layout_writable(&info)?;
    warn_signed_container(file);

    let mut faked = 0usize;
    for e in &info.entries {
        // 盲写防护：先验证 central_offset 处确为中央目录头（PK\x01\x02）。
        // EOCD 存在但中央目录不可用时兜底条目 central_offset=0，
        // central_flags_offset() 落在第一个本地头中部（compression method），
        // 盲写会损坏文件。
        if e.central_offset == 0
            || crate::zipinfo::rd_u32(&data, e.central_offset as usize)
                != Some(crate::zipinfo::SIG_CDH)
        {
            tracing::warn!("条目 {} 中央目录头未定位/签名不符，跳过 fake 置位", e.name);
            continue;
        }
        let co = e.central_flags_offset() as usize;
        if let Some(v) = crate::zipinfo::rd_u16(&data, co) {
            if v & FLAG_ENCRYPTED == 0 {
                let nv = v | FLAG_ENCRYPTED;
                data[co..co + 2].copy_from_slice(&nv.to_le_bytes());
                faked += 1;
            }
        }
    }

    let output = if in_place {
        file.to_path_buf()
    } else {
        derived_path(file, "fake")
    };
    let mut f = fs::File::create(&output)?;
    f.write_all(&data)?;
    f.flush()?;
    tracing::info!(
        "fake {}: 置位中央目录 bit0 的条目 {} 个，产物 {}（本地头保持原样，经典 ZipCenOp 形态）",
        file.display(),
        faked,
        output.display()
    );

    Ok(FixSummary {
        source: file.to_path_buf(),
        output,
        fixed_entries: faked,
        skipped_real: 0,
        already_clean: faked == 0,
        crate_verified: false,
    })
}

/// detect 逐条目对照表（条目名 | 本地flag | 中央flag | 判定 | 建议动作）。
pub fn format_detect_table(info: &ZipInfo) -> String {
    let mut name_w = "条目名".len();
    for e in &info.entries {
        name_w = name_w.max(e.name.chars().count());
    }
    let mut lines = Vec::new();
    lines.push(format!(
        "{:<w$} | {:<9} | {:<9} | {:<16} | 建议动作",
        "条目名",
        "本地flag",
        "中央flag",
        "判定",
        w = name_w
    ));
    lines.push(format!("{:-<1$}", "", name_w + 52));
    for e in &info.entries {
        let verdict = classify_entry(e);
        let action = crate::suggestion_for(verdict);
        lines.push(format!(
            "{:<w$} | 0x{:04X} | 0x{:04X} | {:<16} | {}",
            e.name,
            e.local_flags,
            e.central_flags,
            verdict,
            action,
            w = name_w
        ));
    }
    lines.join("\n")
}

/// detect 子命令实现。
pub fn detect_cmd(file: &Path) -> KitResult<CmdOutcome> {
    let meta = fs::metadata(file).map_err(KitError::Io)?;
    if !meta.is_file() {
        return Err(KitError::msg(format!("{} 不是常规文件", file.display())));
    }
    let mapped: MappedData = map_or_read(file)?;
    let data = mapped.as_slice();
    if data.is_empty() {
        return Err(KitError::msg(format!("{} 为空文件", file.display())));
    }

    let info = match parse_zip_bytes(data, &PathBuf::from(file)) {
        Ok(i) => i,
        Err(e) => {
            tracing::info!("{}: 未发现压缩包（{}）", file.display(), e);
            return Ok(CmdOutcome::new(
                Report::new("detect").with_summary(serde_json::json!({
                    "file": file.display().to_string(),
                    "verdict": "not-an-archive",
                    "reason": e.to_string(),
                })),
                crate::EXIT_NO_ARCHIVE,
            ));
        }
    };

    let verdict = classify_zip(&info);
    let table = format_detect_table(&info);
    tracing::info!(
        "文件: {}（{} 字节，ZIP64: {}）",
        file.display(),
        data.len(),
        info.zip64
    );
    for w in &info.warnings {
        tracing::warn!("{}", w);
    }
    if !info.comment.is_empty() {
        tracing::info!(
            "zip comment: {}",
            String::from_utf8_lossy(&info.comment).trim().to_string()
        );
    }
    tracing::info!("{}", table);

    let mut report = Report::new("detect");
    report.summary = serde_json::json!({
        "file": file.display().to_string(),
        "size": data.len(),
        "zip64": info.zip64,
        "verdict": verdict,
        "entries": info.entry_count(),
        "warnings": info.warnings,
    });
    for e in &info.entries {
        let v = classify_entry(e);
        report.push_entry(serde_json::json!({
            "name": e.name,
            "local_flags": format!("0x{:04X}", e.local_flags),
            "central_flags": format!("0x{:04X}", e.central_flags),
            "verdict": v,
            "action": crate::suggestion_for(v),
            "method": e.method,
            "compressed_size": e.compressed_size,
            "uncompressed_size": e.uncompressed_size,
            "lfh_offset": e.lfh_offset,
            "central_offset": e.central_offset,
        }));
    }

    Ok(CmdOutcome::new(report, crate::EXIT_OK))
}

/// fix 子命令实现。
pub fn fix_cmd(file: &Path, in_place: bool) -> KitResult<CmdOutcome> {
    let summary = fix_zip_file(file, in_place, None)?;
    let mut report = Report::new("fix");
    report.summary = serde_json::json!({
        "source": summary.source.display().to_string(),
        "output": summary.output.display().to_string(),
        "fixed_entries": summary.fixed_entries,
        "skipped_real": summary.skipped_real,
        "already_clean": summary.already_clean,
        "crate_verified": summary.crate_verified,
    });
    report.push_entry(serde_json::json!({
        "source": summary.source.display().to_string(),
        "output": summary.output.display().to_string(),
        "fixed_entries": summary.fixed_entries,
    }));

    // 退出码判定：只要本包存在可修复条目并已实际修复，即视为 fix 成功；
    // 残留真加密条目单独计入 skipped_real，不再让整包判失败。只有全真加密、
    // 没有任何条目被修复时才返回 EXIT_FIX_FAILED。
    let exit_code = if summary.fixed_entries > 0 || summary.already_clean {
        crate::EXIT_OK
    } else if summary.skipped_real > 0 {
        crate::EXIT_FIX_FAILED
    } else {
        let entries = {
            let mapped = map_or_read(&summary.output)?;
            parse_zip_bytes(mapped.as_slice(), &summary.output)?
        };
        if classify_zip(&entries) == VERDICT_REAL {
            crate::EXIT_FIX_FAILED
        } else {
            crate::EXIT_OK
        }
    };
    if exit_code == crate::EXIT_FIX_FAILED {
        tracing::error!("fix 失败：目标为真加密（real-encrypted），需先 crack 爆破密码");
    }
    Ok(CmdOutcome::new(report, exit_code))
}

/// fake 子命令实现。
pub fn fake_cmd(file: &Path, in_place: bool) -> KitResult<CmdOutcome> {
    let summary = fake_zip_file(file, in_place)?;
    let mut report = Report::new("fake");
    report.summary = serde_json::json!({
        "source": summary.source.display().to_string(),
        "output": summary.output.display().to_string(),
        "faked_entries": summary.fixed_entries,
    });
    Ok(CmdOutcome::new(report, crate::EXIT_OK))
}
