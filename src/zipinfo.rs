//! 手写 ZIP 结构解析：流式只读头部，不整包解压。
//!
//! - 本地文件头 `PK\x03\x04`（50 4B 03 04），通用标志位在偏移 +6（2 字节小端）；
//! - 中央目录头 `PK\x01\x02`，标志位在偏移 +8；
//! - EOCD `PK\x05\x06` 从文件尾向前搜，含 comment length 可定位；
//! - 支持基本 ZIP64（EOCD64/locator/extra field 0x0001）；
//! - EOCD 缺失/损坏时回退为全文件签名扫描（CTF 损坏样本友好）。

use std::fs::File;
use std::path::{Path, PathBuf};

use crate::{KitError, KitResult};

/// 大文件友好读取：优先 mmap，失败或空文件回退为整读内存。
pub enum MappedData {
    /// 内存映射。
    Mmap(memmap2::Mmap),
    /// 普通内存读取。
    Mem(Vec<u8>),
}

impl MappedData {
    /// 数据切片。
    pub fn as_slice(&self) -> &[u8] {
        match self {
            MappedData::Mmap(m) => m.as_ref(),
            MappedData::Mem(v) => v.as_slice(),
        }
    }
}

/// mmap 优先读取文件。
pub fn map_or_read(path: &std::path::Path) -> KitResult<MappedData> {
    let f = File::open(path)?;
    let len = f.metadata()?.len();
    if len == 0 {
        return Ok(MappedData::Mem(Vec::new()));
    }
    match unsafe { memmap2::Mmap::map(&f) } {
        Ok(m) => Ok(MappedData::Mmap(m)),
        Err(_) => {
            drop(f);
            Ok(MappedData::Mem(std::fs::read(path)?))
        }
    }
}

/// 本地文件头签名 PK\x03\x04。
pub const SIG_LFH: u32 = 0x0403_4B50;
/// 中央目录头签名 PK\x01\x02。
pub const SIG_CDH: u32 = 0x0201_4B50;
/// EOCD 签名 PK\x05\x06。
pub const SIG_EOCD: u32 = 0x0605_4B50;
/// ZIP64 EOCD 签名 PK\x06\x06。
pub const SIG_EOCD64: u32 = 0x0606_4B50;
/// ZIP64 EOCD locator 签名 PK\x06\x07。
pub const SIG_EOCD64_LOC: u32 = 0x0706_4B50;

/// 通用标志位 bit0：加密。
pub const FLAG_ENCRYPTED: u16 = 0x0001;
/// 通用标志位 bit3：数据描述符（csize/crc/usize 在数据之后）。
pub const FLAG_DATA_DESCRIPTOR: u16 = 0x0008;
/// 通用标志位 bit11：UTF-8 文件名。
pub const FLAG_UTF8: u16 = 0x0800;

/// 单条目信息（本地头与中央目录对照）。
#[derive(Debug, Clone)]
pub struct EntryInfo {
    /// 条目名（UTF-8 lossy 解码）。
    pub name: String,
    /// 本地头 flags（lfh_offset+6 处）。
    pub local_flags: u16,
    /// 中央目录 flags（central_offset+8 处）。
    pub central_flags: u16,
    /// 压缩方法（99 = AES）。
    pub method: u16,
    /// DOS 修改时间（ZipCrypto 校验双变体用）。
    pub mod_time: u16,
    /// 期望 CRC32（中央目录值）。
    pub crc32: u32,
    /// 压缩后大小（含 ZipCrypto 12 字节加密头）。
    pub compressed_size: u64,
    /// 解压后大小。
    pub uncompressed_size: u64,
    /// 本地文件头偏移。
    pub lfh_offset: u64,
    /// 中央目录头在文件中的偏移。
    pub central_offset: u64,
    /// 数据区起始（lfh_offset + 30 + name_len + extra_len）。
    pub data_start: u64,
    /// 是否目录条目。
    pub is_dir: bool,
    /// 本地头是否成功定位并验证。
    pub local_found: bool,
}

impl EntryInfo {
    /// 本地 flags 在文件中的字节偏移。
    pub fn local_flags_offset(&self) -> u64 {
        self.lfh_offset + 6
    }

    /// 中央 flags 在文件中的字节偏移。
    pub fn central_flags_offset(&self) -> u64 {
        self.central_offset + 8
    }

    /// bit0 判定：是否加密位两处都置位。
    pub fn both_encrypted(&self) -> bool {
        self.local_flags & FLAG_ENCRYPTED != 0 && self.central_flags & FLAG_ENCRYPTED != 0
    }

    /// 是否 AES 加密（method 99）。
    pub fn is_aes(&self) -> bool {
        self.method == 99
    }
}

/// ZIP 偏移布局：归档内记录的偏移相对此基址。
///
/// 普通 ZIP 为 0；SFX/prefix ZIP 通常为 prefix 长度。若 SFX 生成器把
/// prefix 长度写进中央目录/EOCD 偏移，则基址仍为 0，不能重复叠加。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ZipLayout {
    /// 归档基址（字节）。
    pub archive_base: u64,
}

/// 整个 ZIP 的解析结果。
#[derive(Debug, Clone)]
pub struct ZipInfo {
    /// 条目列表（保持中央目录顺序）。
    pub entries: Vec<EntryInfo>,
    /// 是否定位到 EOCD。
    pub has_eocd: bool,
    /// EOCD 偏移（has_eocd 时有效）。
    pub eocd_offset: u64,
    /// 是否 ZIP64。
    pub zip64: bool,
    /// zip comment 原始字节。
    pub comment: Vec<u8>,
    /// 解析告警（损坏容忍信息）。
    pub warnings: Vec<String>,
    /// 源文件路径（detect 展示用）。
    pub source: PathBuf,
    /// 解析出的偏移布局。
    pub layout: ZipLayout,
    /// 布局是否唯一确定；false 时禁止任何按偏移写入。
    pub layout_certain: bool,
}

impl ZipInfo {
    /// 总条目数。
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// 加密条目（bit0 两处任一置位即计入）。
    pub fn encrypted_entries(&self) -> Vec<&EntryInfo> {
        self.entries
            .iter()
            .filter(|e| {
                e.local_flags & FLAG_ENCRYPTED != 0 || e.central_flags & FLAG_ENCRYPTED != 0
            })
            .collect()
    }
}

/// 小端读 u16。
pub fn rd_u16(data: &[u8], off: usize) -> Option<u16> {
    if off + 2 <= data.len() {
        Some(u16::from_le_bytes([data[off], data[off + 1]]))
    } else {
        None
    }
}

/// 小端读 u32。
pub fn rd_u32(data: &[u8], off: usize) -> Option<u32> {
    if off + 4 <= data.len() {
        Some(u32::from_le_bytes([
            data[off],
            data[off + 1],
            data[off + 2],
            data[off + 3],
        ]))
    } else {
        None
    }
}

/// 小端读 u64。
pub fn rd_u64(data: &[u8], off: usize) -> Option<u64> {
    if off + 8 <= data.len() {
        let mut b = [0u8; 8];
        b.copy_from_slice(&data[off..off + 8]);
        Some(u64::from_le_bytes(b))
    } else {
        None
    }
}

/// 在 `data[start..]` 中查找 `needle[0]` 的绝对偏移。
fn find_byte_from(data: &[u8], start: usize, byte: u8) -> Option<usize> {
    data[start..]
        .iter()
        .position(|&b| b == byte)
        .map(|p| p + start)
}

/// 找出 `data` 中所有 `needle` 出现位置（含重叠）。
pub fn find_all(data: &[u8], needle: &[u8]) -> Vec<u64> {
    let mut out = Vec::new();
    if data.len() < needle.len() {
        return out;
    }
    let mut start = 0usize;
    while let Some(pos) = find_byte_from(data, start, needle[0]) {
        if pos + needle.len() <= data.len() && &data[pos..pos + needle.len()] == needle {
            out.push(pos as u64);
        }
        start = pos + 1;
        if start >= data.len() {
            break;
        }
    }
    out
}

/// 从文件尾向前搜索 EOCD（PK\x05\x06），标准 comment 校验优先、宽松兜底。
pub fn find_eocd(data: &[u8]) -> Option<(u64, bool)> {
    // 返回 (eocd_offset, strict)。EOCD 至少 22 字节。
    if data.len() < 22 {
        return None;
    }
    let lo = data.len().saturating_sub(22 + 65_535);
    let mut strict = None;
    let mut loose = None;
    let mut i = data.len() - 22;
    loop {
        if rd_u32(data, i) == Some(SIG_EOCD) {
            let comment_len = rd_u16(data, i + 20).unwrap_or(0) as usize;
            if i + 22 + comment_len == data.len() && strict.is_none() {
                strict = Some(i);
            }
            if loose.is_none() {
                loose = Some(i);
            }
        }
        if i == lo {
            break;
        }
        i -= 1;
    }
    match strict {
        Some(p) => Some((p as u64, true)),
        None => loose.map(|p| (p as u64, false)),
    }
}

#[derive(Debug, Clone, Copy)]
struct Zip64Record {
    offset: u64,
    stored_offset: u64,
    entries_total: u64,
    cd_size: u64,
    cd_offset: u64,
}

fn zip64_record_at(data: &[u8], off: usize, locator_off: usize) -> Option<Zip64Record> {
    if off + 56 > data.len() || rd_u32(data, off) != Some(SIG_EOCD64) {
        return None;
    }
    let record_size = rd_u64(data, off + 4)? as usize;
    let record_end = off.checked_add(12)?.checked_add(record_size)?;
    if record_end > locator_off || record_end > data.len() {
        return None;
    }
    // APPNOTE ZIP64 EOCD 记录字段：entries@32、cd_size@40、cd_offset@48
    // （sig 4 + size 8 + version 2 + version 2 + disk 4 + cd disk 4）。
    Some(Zip64Record {
        offset: off as u64,
        stored_offset: 0,
        entries_total: rd_u64(data, off + 32)?,
        cd_size: rd_u64(data, off + 40)?,
        cd_offset: rd_u64(data, off + 48)?,
    })
}

/// 定位 ZIP64 EOCD：locator 位于文件尾 20 字节（APPNOTE 顺序
/// [CD][EOCD][ZIP64 EOCD][locator][EOF]），其偏移可能是绝对值、
/// 相对 prefix，或在 prefix 场景下因前移而失效——后者由
/// find_all 兜底扫描覆盖。
fn locate_zip64_record(
    data: &[u8],
    eocd_off: u64,
    warnings: &mut Vec<String>,
) -> Option<Zip64Record> {
    let _ = eocd_off;
    let locator_off = data.len().checked_sub(20)?;
    if rd_u32(data, locator_off) != Some(SIG_EOCD64_LOC) {
        return None;
    }
    let stored_offset = rd_u64(data, locator_off + 8)?;
    let mut candidates = Vec::new();
    if let Ok(off) = usize::try_from(stored_offset) {
        if let Some(mut record) = zip64_record_at(data, off, locator_off) {
            record.stored_offset = stored_offset;
            candidates.push(record);
        }
    }
    for off in find_all(data, &SIG_EOCD64.to_le_bytes())
        .into_iter()
        .rev()
        .filter_map(|off| usize::try_from(off).ok())
    {
        if off >= locator_off {
            continue;
        }
        if let Some(mut record) = zip64_record_at(data, off, locator_off) {
            record.stored_offset = stored_offset;
            candidates.push(record);
        }
    }
    candidates.sort_by_key(|record| std::cmp::Reverse(record.offset));
    candidates.dedup_by_key(|record| record.offset);
    let record = candidates.into_iter().next()?;
    if record.offset != stored_offset {
        warnings.push(format!(
            "ZIP64 locator 偏移 {} 与 EOCD64 实际偏移 {} 不一致，按实际结构修正",
            stored_offset, record.offset
        ));
    }
    Some(record)
}

fn candidate_is_valid(
    data: &[u8],
    base: u64,
    entries_total: u64,
    cd_size: u64,
    cd_offset: u64,
    trailer_start: u64,
) -> bool {
    let Some(cd_abs) = base.checked_add(cd_offset) else {
        return false;
    };
    let Some(cd_end) = cd_abs.checked_add(cd_size) else {
        return false;
    };
    if cd_end > trailer_start || cd_end > data.len() as u64 {
        return false;
    }
    if entries_total == 0 {
        return true;
    }
    if entries_total > (data.len() / 46) as u64 {
        return false;
    }

    let mut cur = cd_abs as usize;
    for _ in 0..entries_total {
        if cur + 46 > cd_end as usize || rd_u32(data, cur) != Some(SIG_CDH) {
            return false;
        }
        let fn_len = rd_u16(data, cur + 28).unwrap_or(0) as usize;
        let ex_len = rd_u16(data, cur + 30).unwrap_or(0) as usize;
        let cm_len = rd_u16(data, cur + 32).unwrap_or(0) as usize;
        let Some(next) = cur.checked_add(46 + fn_len + ex_len + cm_len) else {
            return false;
        };
        if next > cd_end as usize {
            return false;
        }

        let entry = parse_central_entry(data, cur, &mut Vec::new(), base);
        let Ok(lfh) = usize::try_from(entry.lfh_offset) else {
            return false;
        };
        if entry.lfh_offset >= cd_abs || lfh + 30 > data.len() || rd_u32(data, lfh) != Some(SIG_LFH)
        {
            return false;
        }
        let local_name_len = rd_u16(data, lfh + 26).unwrap_or(0) as usize;
        let Some(local_name) = data.get(lfh + 30..lfh + 30 + local_name_len) else {
            return false;
        };
        if String::from_utf8_lossy(local_name) != entry.name {
            return false;
        }
        cur = next;
    }
    true
}

fn resolve_layout(
    data: &[u8],
    eocd_off: u64,
    entries_total: u64,
    cd_size: u64,
    cd_offset: u64,
    zip64_record: Option<Zip64Record>,
    warnings: &mut Vec<String>,
) -> (ZipLayout, bool) {
    let trailer_start = zip64_record.map(|record| record.offset).unwrap_or(eocd_off);
    let mut candidates = Vec::new();
    let mut add_candidate = |candidate: Option<u64>| {
        if let Some(candidate) = candidate {
            if !candidates.contains(&candidate) {
                candidates.push(candidate);
            }
        }
    };

    if entries_total > 0 {
        if let Some(first_lfh) = find_all(data, &SIG_LFH.to_le_bytes()).first().copied() {
            add_candidate(Some(first_lfh));
        }
        if let Some(first_cdh) = find_all(data, &SIG_CDH.to_le_bytes()).first().copied() {
            add_candidate(first_cdh.checked_sub(cd_offset));
        }
    }
    add_candidate(
        trailer_start
            .checked_sub(cd_offset)
            .and_then(|offset| offset.checked_sub(cd_size)),
    );
    if let Some(record) = zip64_record {
        add_candidate(record.offset.checked_sub(record.stored_offset));
    }

    candidates.retain(|&base| {
        candidate_is_valid(data, base, entries_total, cd_size, cd_offset, trailer_start)
    });
    match candidates.as_slice() {
        [base] => {
            if *base != 0 {
                warnings.push(format!("检测到 SFX/prefix ZIP，archive_base={}", base));
            }
            (
                ZipLayout {
                    archive_base: *base,
                },
                true,
            )
        }
        [] => {
            warnings.push("ZIP 偏移布局无法唯一确定，拒绝按偏移写入".to_string());
            (ZipLayout::default(), false)
        }
        _ => {
            warnings.push(format!(
                "ZIP 偏移布局存在多个有效基址 {:?}，拒绝按偏移写入",
                candidates
            ));
            (ZipLayout::default(), false)
        }
    }
}

/// 解析 ZIP（字节切片 → 结构信息）。
pub fn parse_zip_bytes(data: &[u8], source: &Path) -> KitResult<ZipInfo> {
    let mut warnings = Vec::new();
    let (eocd_off, strict) = find_eocd(data)
        .ok_or_else(|| KitError::msg("未找到 EOCD（PK\\x05\\x06）：不是完整 ZIP 或已损坏"))?;
    if !strict {
        warnings.push("EOCD comment 校验不匹配，采用宽松定位".to_string());
    }

    let eocd = eocd_off as usize;
    let mut entries_total = rd_u16(data, eocd + 10).unwrap_or(0) as u64;
    let mut cd_size = rd_u32(data, eocd + 12).unwrap_or(0) as u64;
    let mut cd_offset = rd_u32(data, eocd + 16).unwrap_or(0) as u64;
    let saturated = cd_offset == 0xFFFF_FFFF || entries_total == 0xFFFF || cd_size == 0xFFFF_FFFF;
    // locator 位于文件尾 20 字节（APPNOTE），不在 classic EOCD 之前。
    let locator_present =
        data.len().checked_sub(20).and_then(|off| rd_u32(data, off)) == Some(SIG_EOCD64_LOC);
    let zip64_record = locate_zip64_record(data, eocd_off, &mut warnings);
    let zip64 = saturated || locator_present || zip64_record.is_some();
    if let Some(record) = zip64_record {
        entries_total = record.entries_total;
        cd_size = record.cd_size;
        cd_offset = record.cd_offset;
    } else if zip64 {
        warnings.push("ZIP64 字段饱和或 locator 存在，但未找到有效 EOCD64".to_string());
    }

    let comment_len = rd_u16(data, eocd + 20).unwrap_or(0) as usize;
    let comment_end = (eocd + 22 + comment_len).min(data.len());
    let comment = data[eocd + 22..comment_end].to_vec();

    let (layout, layout_certain) = resolve_layout(
        data,
        eocd_off,
        entries_total,
        cd_size,
        cd_offset,
        zip64_record,
        &mut warnings,
    );
    let archive_base = layout.archive_base;
    let mut entries = Vec::new();
    if layout_certain {
        let Some(cd_lo) = archive_base.checked_add(cd_offset) else {
            return Err(KitError::msg("中央目录偏移溢出"));
        };
        let Some(cd_hi) = cd_lo.checked_add(cd_size) else {
            return Err(KitError::msg("中央目录范围溢出"));
        };
        let mut cur = cd_lo as usize;
        let mut visited = 0u64;
        while cur + 46 <= data.len() && cur < cd_hi as usize && visited < entries_total {
            if rd_u32(data, cur) != Some(SIG_CDH) {
                break;
            }
            let entry = parse_central_entry(data, cur, &mut warnings, archive_base);
            entries.push(entry);
            visited += 1;
            let fn_len = rd_u16(data, cur + 28).unwrap_or(0) as usize;
            let ex_len = rd_u16(data, cur + 30).unwrap_or(0) as usize;
            let cm_len = rd_u16(data, cur + 32).unwrap_or(0) as usize;
            let Some(next) = cur.checked_add(46 + fn_len + ex_len + cm_len) else {
                break;
            };
            cur = next;
        }
    }

    if entries.is_empty() && entries_total > 0 {
        warnings.push("中央目录不可用，回退为全文件签名扫描".to_string());
        entries = fallback_scan(data, &mut warnings, archive_base);
    }

    for entry in entries.iter_mut() {
        let Ok(off) = usize::try_from(entry.lfh_offset) else {
            continue;
        };
        let Some(name_start) = off.checked_add(30) else {
            continue;
        };
        if name_start <= data.len() && rd_u32(data, off) == Some(SIG_LFH) {
            let fn_len = rd_u16(data, off + 26).unwrap_or(0) as usize;
            let Some(name_end) = name_start.checked_add(fn_len) else {
                continue;
            };
            let Some(local_name) = data.get(name_start..name_end) else {
                continue;
            };
            if String::from_utf8_lossy(local_name) != entry.name {
                continue;
            }
            let ex_len = rd_u16(data, off + 28).unwrap_or(0) as usize;
            entry.local_found = true;
            entry.local_flags = rd_u16(data, off + 6).unwrap_or(entry.local_flags);
            entry.data_start = entry
                .lfh_offset
                .checked_add(30)
                .and_then(|offset| offset.checked_add(fn_len as u64))
                .and_then(|offset| offset.checked_add(ex_len as u64))
                .unwrap_or(u64::MAX);
        }
        entry.is_dir = entry.name.ends_with('/');
    }

    Ok(ZipInfo {
        entries,
        has_eocd: true,
        eocd_offset: eocd_off,
        zip64,
        comment,
        warnings,
        source: source.to_path_buf(),
        layout,
        layout_certain,
    })
}

/// 解析单个中央目录条目（cur 指向签名处）。
fn parse_central_entry(
    data: &[u8],
    cur: usize,
    _warnings: &mut Vec<String>,
    archive_base: u64,
) -> EntryInfo {
    let central_flags = rd_u16(data, cur + 8).unwrap_or(0);
    let method = rd_u16(data, cur + 10).unwrap_or(0);
    let mod_time = rd_u16(data, cur + 12).unwrap_or(0);
    let crc = rd_u32(data, cur + 16).unwrap_or(0);
    let mut csize = rd_u32(data, cur + 20).unwrap_or(0) as u64;
    let mut usize_ = rd_u32(data, cur + 24).unwrap_or(0) as u64;
    let fn_len = rd_u16(data, cur + 28).unwrap_or(0) as usize;
    let ex_len = rd_u16(data, cur + 30).unwrap_or(0) as usize;
    let mut lfh_off = rd_u32(data, cur + 42).unwrap_or(0) as u64;

    let name_end = (cur + 46 + fn_len).min(data.len());
    let name_bytes = data.get(cur + 46..name_end).unwrap_or(&[]);
    let name = String::from_utf8_lossy(name_bytes).to_string();

    // ZIP64 extra field（0x0001）：usize → csize → lfh_offset 顺序。
    let extra_start = cur + 46 + fn_len;
    let extra_end = (extra_start + ex_len).min(data.len());
    if let Some(extra) = data.get(extra_start..extra_end) {
        let mut p = 0usize;
        while p + 4 <= extra.len() {
            let id = rd_u16(extra, p).unwrap_or(0);
            let sz = rd_u16(extra, p + 2).unwrap_or(0) as usize;
            let field = p + 4;
            if id == 0x0001 {
                let mut q = field;
                if usize_ == 0xFFFF_FFFF && q + 8 <= field + sz {
                    usize_ = rd_u64(extra, q).unwrap_or(usize_);
                    q += 8;
                }
                if csize == 0xFFFF_FFFF && q + 8 <= field + sz {
                    csize = rd_u64(extra, q).unwrap_or(csize);
                    q += 8;
                }
                if lfh_off == 0xFFFF_FFFF && q + 8 <= field + sz {
                    lfh_off = rd_u64(extra, q).unwrap_or(lfh_off);
                }
                break;
            }
            p = field + sz;
        }
    }

    EntryInfo {
        name,
        local_flags: central_flags,
        central_flags,
        method,
        mod_time,
        crc32: crc,
        compressed_size: csize,
        uncompressed_size: usize_,
        lfh_offset: archive_base.saturating_add(lfh_off),
        central_offset: cur as u64,
        data_start: archive_base
            .checked_add(lfh_off)
            .and_then(|offset| offset.checked_add(30))
            .and_then(|offset| offset.checked_add(fn_len as u64))
            .unwrap_or(u64::MAX),
        is_dir: false,
        local_found: false,
    }
}

/// 兕底：EOCD 缺失时全文件扫描 PK\x01\x02 / PK\x03\x04 配对。
fn fallback_scan(data: &[u8], warnings: &mut Vec<String>, archive_base: u64) -> Vec<EntryInfo> {
    let mut entries = Vec::new();
    let cdh_positions = find_all(data, &[0x50, 0x4B, 0x01, 0x02]);
    let lfh_positions = find_all(data, &[0x50, 0x4B, 0x03, 0x04]);
    warnings.push(format!(
        "兜底扫描：中央头 {} 处、本地头 {} 处",
        cdh_positions.len(),
        lfh_positions.len()
    ));

    for pos in cdh_positions {
        let cur = pos as usize;
        if cur + 46 > data.len() {
            continue;
        }
        let mut w = Vec::new();
        let mut e = parse_central_entry(data, cur, &mut w, archive_base);
        let Ok(off) = usize::try_from(e.lfh_offset) else {
            continue;
        };
        let Some(name_start) = off.checked_add(30) else {
            continue;
        };
        if name_start <= data.len() && rd_u32(data, off) == Some(SIG_LFH) {
            let fn_len = rd_u16(data, off + 26).unwrap_or(0) as usize;
            let ex_len = rd_u16(data, off + 28).unwrap_or(0) as usize;
            let Some(name_end) = name_start.checked_add(fn_len) else {
                continue;
            };
            let Some(local_name) = data.get(name_start..name_end) else {
                continue;
            };
            if String::from_utf8_lossy(local_name) != e.name {
                continue;
            }
            let Some(data_start) = e
                .lfh_offset
                .checked_add(30)
                .and_then(|offset| offset.checked_add(fn_len as u64))
                .and_then(|offset| offset.checked_add(ex_len as u64))
            else {
                continue;
            };
            e.local_found = true;
            e.local_flags = rd_u16(data, off + 6).unwrap_or(e.local_flags);
            e.data_start = data_start;
        }
        e.is_dir = e.name.ends_with('/');
        entries.push(e);
    }

    // 无中央头但有本地头：从本地头构造最小条目（flags 以本地为准）。
    if entries.is_empty() && !lfh_positions.is_empty() {
        warnings.push("仅存在本地头，生成最小条目表".to_string());
        for pos in lfh_positions {
            let off = pos as usize;
            if off + 30 > data.len() {
                continue;
            }
            let flags = rd_u16(data, off + 6).unwrap_or(0);
            let method = rd_u16(data, off + 8).unwrap_or(0);
            let mod_time = rd_u16(data, off + 10).unwrap_or(0);
            let crc = rd_u32(data, off + 14).unwrap_or(0);
            let csize = rd_u32(data, off + 18).unwrap_or(0) as u64;
            let usize_ = rd_u32(data, off + 22).unwrap_or(0) as u64;
            let fn_len = rd_u16(data, off + 26).unwrap_or(0) as usize;
            let ex_len = rd_u16(data, off + 28).unwrap_or(0) as usize;
            let Some(name_start) = off.checked_add(30) else {
                continue;
            };
            let Some(name_end) = name_start.checked_add(fn_len) else {
                continue;
            };
            let name = String::from_utf8_lossy(
                data.get(name_start..name_end.min(data.len()))
                    .unwrap_or(&[]),
            )
            .to_string();
            let Some(data_start) = (off as u64)
                .checked_add(30)
                .and_then(|offset| offset.checked_add(fn_len as u64))
                .and_then(|offset| offset.checked_add(ex_len as u64))
            else {
                continue;
            };
            entries.push(EntryInfo {
                is_dir: name.ends_with('/'),
                name,
                local_flags: flags,
                central_flags: flags,
                method,
                mod_time,
                crc32: crc,
                compressed_size: csize,
                uncompressed_size: usize_,
                lfh_offset: pos,
                central_offset: 0,
                data_start,
                local_found: true,
            });
        }
    }
    entries
}

/// 魔数定义（scanner/carve 共享）。
#[derive(Debug, Clone, Copy)]
pub struct MagicDef {
    /// 类型名（报告展示）。
    pub name: &'static str,
    /// 魔数字节序列。
    pub sig: &'static [u8],
    /// 产物推荐扩展名。
    pub ext: &'static str,
    /// 固定偏移（tar 的 ustar 在 257）。
    pub fixed_offset: Option<usize>,
}

/// 魔数表：zip 族 / EOCD / RAR4/5 / 7z / gzip / bzip2 / xz / zstd / tar / cab / OLE2。
pub static MAGIC_TABLE: &[MagicDef] = &[
    MagicDef {
        name: "zip",
        sig: b"PK\x03\x04",
        ext: "zip",
        fixed_offset: None,
    },
    MagicDef {
        name: "empty-zip(EOCD)",
        sig: b"PK\x05\x06",
        ext: "zip",
        fixed_offset: None,
    },
    MagicDef {
        name: "rar4",
        sig: b"Rar!\x1a\x07\x00",
        ext: "rar",
        fixed_offset: None,
    },
    MagicDef {
        name: "rar5",
        sig: b"Rar!\x1a\x07\x01\x00",
        ext: "rar",
        fixed_offset: None,
    },
    MagicDef {
        name: "7z",
        sig: &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C],
        ext: "7z",
        fixed_offset: None,
    },
    MagicDef {
        name: "gzip",
        sig: &[0x1F, 0x8B],
        ext: "gz",
        fixed_offset: None,
    },
    MagicDef {
        name: "bzip2",
        sig: &[0x42, 0x5A, 0x68],
        ext: "bz2",
        fixed_offset: None,
    },
    MagicDef {
        name: "xz",
        sig: &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00],
        ext: "xz",
        fixed_offset: None,
    },
    MagicDef {
        name: "zstd",
        sig: &[0x28, 0xB5, 0x2F, 0xFD],
        ext: "zst",
        fixed_offset: None,
    },
    MagicDef {
        name: "tar(ustar)",
        sig: b"ustar",
        ext: "tar",
        fixed_offset: Some(257),
    },
    MagicDef {
        name: "cab",
        sig: b"MSCF",
        ext: "cab",
        fixed_offset: None,
    },
    MagicDef {
        name: "ole2",
        sig: &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1],
        ext: "ole",
        fixed_offset: None,
    },
];

/// 在偏移 `off` 处匹配魔数（返回命中的 MagicDef）。
pub fn sniff_at(data: &[u8], off: usize) -> Option<&'static MagicDef> {
    for m in MAGIC_TABLE {
        if let Some(fixed) = m.fixed_offset {
            if off == 0
                && data.len() >= fixed + m.sig.len()
                && &data[fixed..fixed + m.sig.len()] == m.sig
            {
                return Some(m);
            }
            continue;
        }
        if data.len() >= off + m.sig.len() && &data[off..off + m.sig.len()] == m.sig {
            return Some(m);
        }
    }
    None
}

/// 偏移 0 处嗅探本体类型。
pub fn sniff_head(data: &[u8]) -> Option<&'static MagicDef> {
    sniff_at(data, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    /// 用 zip crate 写侧构造干净 zip 字节。
    pub fn make_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut w = ZipWriter::new(&mut buf);
            for (name, data) in entries {
                let opts =
                    SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
                w.start_file(*name, opts).expect("start_file");
                w.write_all(data).expect("write_all");
            }
            w.finish().expect("finish");
        }
        buf.into_inner()
    }

    #[test]
    fn parse_clean_zip() {
        let data = make_zip_bytes(&[("a.txt", b"hello"), ("dir/b.bin", b"world!")]);
        let info = parse_zip_bytes(&data, &PathBuf::from("t.zip")).expect("parse");
        assert_eq!(info.entry_count(), 2);
        assert!(info.has_eocd);
        assert_eq!(info.entries[0].name, "a.txt");
        assert_eq!(info.entries[0].central_flags & FLAG_ENCRYPTED, 0);
        assert_eq!(info.entries[0].local_flags & FLAG_ENCRYPTED, 0);
        assert!(info.entries[0].local_found);
        assert!(info.entries[1].is_dir || info.entries[1].name == "dir/b.bin");
    }
}
