//! 压缩包雕刻（carve）：binwalk 式嵌入扫描、自动分离、字节反向恢复、
//! hex/base64 解码恢复、递归解包 unwrap（zip bomb 护栏）。
//!
//! - 嵌入扫描：全文件扫描魔数表；偏移 0 = 本体类型，非 0 = 嵌入载荷候选；
//! - zip 嵌入用尾部 EOCD + 中央目录偏移验证精确界定归档跨度；其余格式切至
//!   下一签名或 EOF；产物写入 `<原名>_carved/`，命名 `<原名>.<offset>.<ext>`；
//! - 反向恢复：无嵌入命中时整文件字节反转后再嗅探，命中落盘 `*.rev`；
//! - 解码恢复：文本内容整段 hex/base64 解码后嗅探魔数，命中落盘 `*.decoded`；
//! - unwrap：ZIP/RAR/7z 递归解包，默认深度上限 8、总量上限 512MiB、条目上限
//!   10000；所有层级共享状态与限额，并拒绝符号链接逃逸。

use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::archive::{self, ArchiveKind, EntryPassword};
use crate::zipinfo::{find_all, rd_u16, rd_u32, sniff_head};
use crate::{KitError, KitResult};

// 兼容既有 `carve::{UnwrapLimits, UnwrapState}` 导入，类型与所有后端完全统一。
pub use crate::limits::{UnwrapLimits, UnwrapState};

/// 解包结果。
#[derive(Debug, Default)]
pub struct UnwrapOutcome {
    /// 各层解包目录。
    pub extracted_roots: Vec<PathBuf>,
    /// 处理过的归档数。
    pub archives: usize,
    /// 嵌套 zip 数。
    pub nested_zips: usize,
    /// 兼容旧调用方；原生 ZIP/RAR/7z 后端不再需要外部工具。
    pub external_tools: Vec<String>,
    /// 护栏状态快照。
    pub state: UnwrapState,
    /// 不支持的格式、密码失败、读取/解包错误与限额停止原因；非致命告警不计入错误。
    pub errors: Vec<String>,
}

/// carve 命中记录。
#[derive(Debug, Clone)]
pub struct CarveHit {
    /// 命中偏移。
    pub offset: u64,
    /// 类型名。
    pub kind: String,
    /// 建议动作。
    pub action: String,
    /// 归档跨度（界定成功时）。
    pub span: Option<(u64, u64)>,
    /// 产物路径。
    pub extracted: Option<PathBuf>,
}

/// carve 结果。
#[derive(Debug, Default)]
pub struct CarveOutcome {
    /// 命中列表。
    pub hits: Vec<CarveHit>,
    /// 切出的产物。
    pub carved_files: Vec<PathBuf>,
    /// 反向恢复产物。
    pub reversed: Option<PathBuf>,
    /// 解码恢复产物。
    pub decoded: Vec<PathBuf>,
    /// 递归解包/读取产物时的密码失败、操作错误与限额停止原因。
    pub errors: Vec<String>,
    /// 递归解包是否触发共享输出限额。
    pub truncated: bool,
}

impl CarveOutcome {
    /// 是否发现任何内容。
    pub fn is_empty(&self) -> bool {
        self.carved_files.is_empty() && self.reversed.is_none() && self.decoded.is_empty()
    }

    fn absorb_unwrap(&mut self, unwrap: &UnwrapOutcome) {
        self.errors.extend(unwrap.errors.iter().cloned());
        self.truncated |= unwrap.state.truncated;
    }
}

/// 产物目录默认位置：`<原名>_carved/`。
pub fn default_carve_dir(src: &Path) -> PathBuf {
    let name = src
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "archive".to_string());
    let parent = src.parent().filter(|p| !p.as_os_str().is_empty());
    match parent {
        Some(p) => p.join(format!("{name}_carved")),
        None => PathBuf::from(format!("{name}_carved")),
    }
}

/// 产物命名：`<原名>.<offset>.<ext>`。
fn carve_name(out_dir: &Path, src_name: &str, offset: u64, ext: &str) -> PathBuf {
    out_dir.join(format!("{src_name}.{offset}.{ext}"))
}

/// 魔数命中的次级合理性校验（压缩 2 字节级误报）。
fn plausible(m: &crate::zipinfo::MagicDef, data: &[u8], off: usize) -> bool {
    match m.name {
        "gzip" => data.get(off + 2).copied().unwrap_or(0) == 0x08, // CM=deflate
        "bzip2" => matches!(data.get(off + 3), Some(b'1'..=b'9')),
        _ => true,
    }
}

/// zip 跨度界定：从 start 向后找最后一个结构匹配的 EOCD。
/// EOCD 判定：cd_offset 相对 start 处为 PK\x01\x02（或 entries==0 空 zip）。
pub fn zip_span(data: &[u8], start: usize) -> Option<(u64, u64)> {
    if start >= data.len() {
        return None;
    }
    let positions = find_all(&data[start..], b"PK\x05\x06");
    for p in positions.iter().rev() {
        let abs = start + *p as usize;
        if abs + 22 > data.len() {
            continue;
        }
        let comment_len = rd_u16(data, abs + 20).unwrap_or(0) as u64;
        let end = abs as u64 + 22 + comment_len;
        let entries = rd_u16(data, abs + 10).unwrap_or(0);
        if entries == 0 {
            return Some((start as u64, end.min(data.len() as u64)));
        }
        let cd_off = rd_u32(data, abs + 16).unwrap_or(0) as usize;
        let cd_abs = start + cd_off;
        if cd_abs + 4 <= data.len() && &data[cd_abs..cd_abs + 4] == b"PK\x01\x02" {
            return Some((start as u64, end.min(data.len() as u64)));
        }
    }
    None
}

/// 偏移是否落在排除区间（本文件自身 zip 结构）内。
fn excluded(exclude: &[(u64, u64)], off: usize) -> bool {
    let off = off as u64;
    exclude.iter().any(|&(lo, hi)| off >= lo && off < hi)
}

/// 计算本文件自身 zip 结构的排除区间（条目本地头、中央目录头、EOCD）。
/// 本体是多条目 zip 时，第 2 个条目起的本地头、中央目录头与 EOCD 的字节
/// 签名会被嵌入扫描误当载荷（span=None 时切至文件尾 → 巨型垃圾副本），
/// 必须跳过。本体不是 zip 或解析失败时返回空表（嵌入扫描照常）。
///
/// 判定"本体是 zip"的依据：第一个条目的本地头位于绝对偏移 0
/// （ZipInfo.lfh_offset 含 archive_base）。PNG/JPG 等载体尾部粘着的完整
/// zip 同样能被 parse_zip_bytes 成功解析，但其首个 LFH 位于载体长度处——
/// 那是嵌入载荷而非本体结构，必须照常切出。
fn self_zip_exclude(data: &[u8]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let Ok(info) = crate::zipinfo::parse_zip_bytes(data, &PathBuf::from("self.zip")) else {
        return out;
    };
    let body_is_zip = info
        .entries
        .first()
        .is_some_and(|entry| entry.local_found && entry.lfh_offset == 0);
    if !body_is_zip {
        return out;
    }
    for e in &info.entries {
        if e.local_found {
            out.push((e.lfh_offset, e.lfh_offset + 30));
        }
        if e.central_offset > 0 {
            out.push((e.central_offset, e.central_offset + 46));
        }
    }
    if info.eocd_offset > 0 {
        out.push((info.eocd_offset, info.eocd_offset + 22));
    }
    out
}

/// 全文件嵌入扫描：返回所有魔数命中（按偏移排序）。
///
/// `exclude`：属于本文件正常 zip 结构的偏移区间（见 `self_zip_exclude`），
/// 这些位置的字节签名是 zip 自身结构而非嵌入载荷。
pub fn scan_embedded(data: &[u8], exclude: &[(u64, u64)]) -> Vec<CarveHit> {
    let mut hits: Vec<CarveHit> = Vec::new();
    let mut push = |offset: u64, kind: &str, action: String, span: Option<(u64, u64)>| {
        hits.push(CarveHit {
            offset,
            kind: kind.to_string(),
            action,
            span,
            extracted: None,
        });
    };

    for m in crate::zipinfo::MAGIC_TABLE {
        let sig = m.sig;
        if m.fixed_offset.is_some() {
            // tar(ustar)：嵌入命中在 pos → tar 起点 = pos - 257。
            for p in find_all(data, sig) {
                let abs = p as usize;
                if abs >= m.fixed_offset.unwrap_or(257) {
                    let tar_start = abs - m.fixed_offset.unwrap_or(257);
                    if excluded(exclude, tar_start) {
                        continue;
                    }
                    push(
                        tar_start as u64,
                        m.name,
                        "嵌入 tar，按 ustar 位置回溯起点，切至下一签名/EOF".to_string(),
                        None,
                    );
                }
            }
            continue;
        }
        for p in find_all(data, sig) {
            let abs = p as usize;
            if excluded(exclude, abs) {
                continue;
            }
            if !plausible(m, data, abs) {
                continue;
            }
            if abs == 0 {
                push(0, m.name, "本体类型".to_string(), None);
                continue;
            }
            match m.name {
                "zip" | "empty-zip(EOCD)" => {
                    let span = zip_span(data, abs);
                    let action = if span.is_some() {
                        "嵌入 zip，EOCD 已界定，建议切出".to_string()
                    } else {
                        "嵌入 zip 签名，未定位 EOCD，切至下一签名/EOF".to_string()
                    };
                    // kind 保留原值：EOCD 命中标记为 empty-zip(EOCD)，
                    // 切出阶段据此跳过（正常 zip 尾部的 PK\x05\x06 非嵌入载荷）。
                    push(abs as u64, m.name, action, span);
                }
                "rar4" | "rar5" | "7z" => {
                    push(
                        abs as u64,
                        m.name,
                        "嵌入 ZIP/RAR/7z，切出后进入统一递归解包".to_string(),
                        None,
                    );
                }
                _ => {
                    push(
                        abs as u64,
                        m.name,
                        "嵌入压缩包，切至下一签名/EOF".to_string(),
                        None,
                    );
                }
            }
        }
    }

    hits.sort_by_key(|h| h.offset);
    // 去重：同偏移同类型去重。
    hits.dedup_by(|a, b| a.offset == b.offset && a.kind == b.kind);
    hits
}

/// 从数据切出字节段并写盘。
fn write_slice(
    data: &[u8],
    span: (u64, u64),
    out_dir: &Path,
    src_name: &str,
    offset: u64,
    ext: &str,
) -> KitResult<PathBuf> {
    let s = (span.0 as usize).min(data.len());
    let e = (span.1 as usize).clamp(s, data.len());
    let buf = &data[s..e];
    std::fs::create_dir_all(out_dir)?;
    let out = carve_name(out_dir, src_name, offset, ext);
    std::fs::write(&out, buf)?;
    Ok(out)
}

/// 反向恢复：整文件字节反转后再嗅探；命中落盘 `<原名>.rev`。
pub fn try_reverse(data: &[u8], src_path: &Path, out_dir: &Path) -> KitResult<Option<PathBuf>> {
    let rev: Vec<u8> = data.iter().rev().copied().collect();
    let found = sniff_head(&rev);
    let nested = find_all(&rev, b"PK\x03\x04");
    if found.is_none() && nested.is_empty() {
        return Ok(None);
    }
    std::fs::create_dir_all(out_dir)?;
    let name = src_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "archive".to_string());
    let out = out_dir.join(format!("{name}.rev"));
    std::fs::write(&out, &rev)?;
    tracing::info!(
        "反向恢复：{} 字节反转后命中 {:?}（zip 签名 {} 处），产物 {}",
        data.len(),
        found.map(|m| m.name),
        nested.len(),
        out.display()
    );
    Ok(Some(out))
}

/// 文本判定：前 8KB 可打印比例 ≥ 90%。
fn is_texty(data: &[u8]) -> bool {
    let head = &data[..data.len().min(8192)];
    if head.is_empty() {
        return false;
    }
    let printable = head
        .iter()
        .filter(|&&b| (0x20..0x7f).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t')
        .count();
    printable * 10 >= head.len() * 9
}

/// 解码恢复：整段 hex/base64 解码后嗅探魔数，命中落盘。
pub fn try_decode(data: &[u8], src_path: &Path, out_dir: &Path) -> KitResult<Vec<PathBuf>> {
    let mut out = Vec::new();
    if !is_texty(data) {
        return Ok(out);
    }
    let text: String = String::from_utf8_lossy(data)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let name = src_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "archive".to_string());
    std::fs::create_dir_all(out_dir)?;

    // hex 通道
    if text.len() >= 16 && text.len().is_multiple_of(2) {
        let hexok = text.chars().all(|c| c.is_ascii_hexdigit());
        if hexok {
            if let Some(decoded) = crate::keywords::hex_decode(&text) {
                if sniff_head(&decoded).is_some() || !find_all(&decoded, b"PK\x03\x04").is_empty() {
                    let p = out_dir.join(format!("{name}.hex.decoded"));
                    std::fs::write(&p, &decoded)?;
                    tracing::info!(
                        "解码恢复：hex 整段解码 {} 字节，命中压缩包，产物 {}",
                        decoded.len(),
                        p.display()
                    );
                    out.push(p);
                }
            }
        }
    }

    // base64 通道
    if text.len() >= 16 {
        let b64ok = text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=');
        if b64ok && text.len().is_multiple_of(4) {
            if let Some(decoded) = crate::keywords::base64_decode(&text) {
                if sniff_head(&decoded).is_some() || !find_all(&decoded, b"PK\x03\x04").is_empty() {
                    let p = out_dir.join(format!("{name}.b64.decoded"));
                    std::fs::write(&p, &decoded)?;
                    tracing::info!(
                        "解码恢复：base64 整段解码 {} 字节，命中压缩包，产物 {}",
                        decoded.len(),
                        p.display()
                    );
                    out.push(p);
                }
            }
        }
    }
    Ok(out)
}

/// 单文件 carve 主流程。
pub fn carve_file(path: &Path, out_dir: Option<&Path>, deep: bool) -> KitResult<CarveOutcome> {
    let data = std::fs::read(path)?;
    if data.is_empty() {
        return Err(KitError::msg(format!("{} 为空文件", path.display())));
    }
    let dir = out_dir
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| default_carve_dir(path));
    let src_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "archive".to_string());

    let mut outcome = carve_bytes(&data, &src_name, &dir, deep, 0)?;
    let limits = UnwrapLimits::default();
    let mut state = UnwrapState::default();
    let mut processed = HashSet::new();

    // 反向与解码恢复的三种归档格式共用同一递归状态和限额。
    if outcome.carved_files.is_empty() && outcome.reversed.is_none() {
        if let Some(rev) = try_reverse(&data, path, &dir)? {
            outcome.reversed = Some(rev.clone());
            if !deep && !matches!(archive::detect_archive(&rev)?, ArchiveKind::Other) {
                let o = unwrap_recursive(&rev, None, &limits, 0, &mut state, &mut outcome.hits)?;
                log_unwrap_errors(&rev, &o);
                outcome.absorb_unwrap(&o);
                outcome.carved_files.extend(o.extracted_roots);
            }
        }
    }

    let decoded = try_decode(&data, path, &dir)?;
    for p in decoded {
        outcome.decoded.push(p.clone());
        if !deep && !matches!(archive::detect_archive(&p)?, ArchiveKind::Other) {
            let o = unwrap_recursive(&p, None, &limits, 0, &mut state, &mut outcome.hits)?;
            log_unwrap_errors(&p, &o);
            outcome.absorb_unwrap(&o);
            outcome.carved_files.extend(o.extracted_roots);
        }
    }

    // --deep：对每个产物继续完整 carve 流程；所有解包继续复用同一状态与限额。
    if deep {
        let mut products: Vec<PathBuf> = outcome.carved_files.clone();
        if let Some(r) = outcome.reversed.clone() {
            products.push(r);
        }
        products.extend(outcome.decoded.clone());
        products.retain(|path| path.is_file());
        for p in products {
            deep_carve_step(&p, 1, &limits, &mut state, &mut processed, &mut outcome)?;
        }
    }

    // 输出报告。
    for h in &outcome.hits {
        tracing::info!(
            "carve 命中 偏移={} 类型={} 建议={} {}",
            h.offset,
            h.kind,
            h.action,
            h.extracted
                .as_ref()
                .map(|p| format!("产物={}", p.display()))
                .unwrap_or_default()
        );
    }
    tracing::info!(
        "carve 完成：切出 {}，反向 {:?}，解码 {}",
        outcome.carved_files.len(),
        outcome.reversed.as_ref().map(|p| p.display().to_string()),
        outcome.decoded.len()
    );
    Ok(outcome)
}

/// 记录递归解包报告中的错误/警告，避免调用方静默丢弃。
fn log_unwrap_errors(path: &Path, outcome: &UnwrapOutcome) {
    for error in &outcome.errors {
        tracing::error!("递归解包 {}: {error}", path.display());
    }
}

/// 对单个产物继续完整 carve 流程（嵌入 + 反向 + 解码）；所有归档格式解包后
/// 对解出条目继续递归。深度与输出限额沿用调用方的统一配置。
fn deep_carve_step(
    product: &Path,
    depth: u32,
    limits: &UnwrapLimits,
    state: &mut UnwrapState,
    processed: &mut HashSet<PathBuf>,
    outcome: &mut CarveOutcome,
) -> KitResult<()> {
    if state.truncated {
        outcome.truncated = true;
        tracing::warn!("--deep 共享限额已触发，停止：{}", product.display());
        return Ok(());
    }
    if depth >= limits.max_depth {
        tracing::warn!(
            "--deep 达到递归深度上限 {}，停止：{}",
            limits.max_depth,
            product.display()
        );
        return Ok(());
    }
    if !processed.insert(product.to_path_buf()) {
        return Ok(());
    }
    let data = std::fs::read(product)?;
    if data.is_empty() {
        return Ok(());
    }
    let src_name = product
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let sub_out = product
        .parent()
        .map(|d| d.join(format!("{src_name}_deep")))
        .unwrap_or_else(|| PathBuf::from(format!("{src_name}_deep")));

    // 嵌入 + 切出。
    let sub = carve_bytes(&data, &src_name, &sub_out, true, depth as usize)?;
    outcome.hits.extend(sub.hits);
    let carved = sub.carved_files.clone();
    outcome.carved_files.extend(carved.iter().cloned());
    for p in carved {
        deep_carve_step(&p, depth + 1, limits, state, processed, outcome)?;
    }
    // 反向恢复。
    if let Some(rev) = try_reverse(&data, product, &sub_out)? {
        outcome.reversed = Some(rev.clone());
        deep_carve_step(&rev, depth + 1, limits, state, processed, outcome)?;
    }
    // 解码恢复。
    for p in try_decode(&data, product, &sub_out)? {
        outcome.decoded.push(p.clone());
        deep_carve_step(&p, depth + 1, limits, state, processed, outcome)?;
    }
    // ZIP/RAR/7z 产物递归解包，解出的条目文件继续递归。
    if !matches!(archive::detect_archive(product)?, ArchiveKind::Other) && !state.truncated {
        let mut sub_hits: Vec<CarveHit> = Vec::new();
        let o = unwrap_recursive(product, None, limits, depth, state, &mut sub_hits)?;
        log_unwrap_errors(product, &o);
        outcome.absorb_unwrap(&o);
        outcome.hits.extend(sub_hits);
        outcome
            .carved_files
            .extend(o.extracted_roots.iter().cloned());
        for root_dir in o.extracted_roots {
            let mut children = Vec::new();
            let mut collect_errors = Vec::new();
            collect_archive_files(&root_dir, &mut children, &mut collect_errors);
            for error in collect_errors {
                tracing::error!("读取解包产物 {}: {error}", root_dir.display());
                outcome.errors.push(error);
            }
            children.sort();
            for c in children {
                if !c.is_file() {
                    continue;
                }
                match archive::detect_archive(&c)? {
                    // unwrap_recursive 已递归处理这些归档；再次解包会重复记账。
                    ArchiveKind::Zip | ArchiveKind::Rar | ArchiveKind::SevenZ => {}
                    ArchiveKind::Other => {
                        deep_carve_step(&c, depth + 1, limits, state, processed, outcome)?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// 对字节执行嵌入扫描与切出（deep 递归入口）。
pub fn carve_bytes(
    data: &[u8],
    src_name: &str,
    out_dir: &Path,
    _deep: bool,
    _depth: usize,
) -> KitResult<CarveOutcome> {
    let mut outcome = CarveOutcome::default();
    // 排除本体自身 zip 结构：多条目 zip 的第 2+ 个本地头/中央头是本体结构，
    // 不排除会被误当嵌入切出（span=None 时切至文件尾 → 产物按条目数平方膨胀）。
    let exclude = self_zip_exclude(data);
    let hits = scan_embedded(data, &exclude);
    for h in hits {
        let mut hit = h.clone();
        if h.offset > 0 {
            // EOCD 签名（PK\x05\x06）在正常 zip 尾部自然存在，非嵌入载荷，不切出。
            if h.kind == "empty-zip(EOCD)" {
                outcome.hits.push(hit);
                continue;
            }
            let kind_ext = if h.kind.starts_with("zip") {
                "zip"
            } else {
                crate::zipinfo::MAGIC_TABLE
                    .iter()
                    .find(|m| m.name == h.kind)
                    .map(|m| m.ext)
                    .unwrap_or("bin")
            };
            // zip 命中未定位 EOCD 时只记录不切出（切至 EOF 会产出覆盖文件尾
            // 的垃圾副本）；其余格式保持切至下一签名/EOF。
            let span = match h.span {
                Some(s) => s,
                None if h.kind == "zip" || h.kind == "empty-zip(EOCD)" => {
                    outcome.hits.push(hit);
                    continue;
                }
                None => (h.offset, data.len() as u64),
            };
            if span.1 > span.0 {
                match write_slice(data, span, out_dir, src_name, h.offset, kind_ext) {
                    Ok(p) => {
                        tracing::info!("切出 {} → {}", h.kind, p.display());
                        hit.extracted = Some(p.clone());
                        outcome.carved_files.push(p);
                    }
                    Err(error) => {
                        return Err(KitError::msg(format!("切出失败 @{}: {error}", h.offset)));
                    }
                }
            }
            outcome.hits.push(hit);
        } else {
            // 本体类型：只记录，不切。
            outcome.hits.push(hit);
        }
    }
    Ok(outcome)
}

/// 安全化 zip 条目路径（防 zip slip）。
pub fn sanitize_zip_path(name: &str) -> String {
    let replaced = name.replace('\\', "/");
    let mut safe: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        match seg {
            "" | "." | ".." => continue,
            s if s.contains(':') => continue, // 盘符段
            s => safe.push(s),
        }
    }
    safe.join("/")
}

/// 解包单个 ZIP（不含递归）；实现、路径检查与记账统一委托给 archive 层。
pub fn unwrap_zip(
    archive_path: &Path,
    out_dir: &Path,
    password: Option<&str>,
    limits: &UnwrapLimits,
    state: &mut UnwrapState,
) -> KitResult<usize> {
    let passwords = password.map(|value| vec![EntryPassword::Archive(value.to_string())]);
    let report = archive::unwrap_archive_with_limits(
        archive_path,
        out_dir,
        passwords.as_deref().unwrap_or(&[]),
        state,
        limits,
    )?;
    Ok(report.extracted_entries as usize)
}

/// 原子创建唯一输出目录，避免重复处理同名归档时与 `create_new` 文件冲突。
fn unique_extract_dir(archive_path: &Path) -> KitResult<PathBuf> {
    let parent = archive_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let stem = archive_path
        .file_stem()
        .map(|value| value.to_string_lossy().to_string())
        .unwrap_or_else(|| "archive".to_string());
    for suffix in 0u64.. {
        let name = if suffix == 0 {
            format!("{stem}_extracted")
        } else {
            format!("{stem}_extracted.{suffix}")
        };
        match fs::create_dir(parent.join(&name)) {
            Ok(()) => return Ok(parent.join(name)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(KitError::msg("无法分配唯一解包目录"))
}

fn collect_archive_files(dir: &Path, out: &mut Vec<PathBuf>, errors: &mut Vec<String>) {
    let reader = match fs::read_dir(dir) {
        Ok(reader) => reader,
        Err(error) => {
            errors.push(format!("read_dir {}: {error}", dir.display()));
            return;
        }
    };
    for entry in reader {
        match entry {
            Ok(entry) => match entry.file_type() {
                Ok(kind) if kind.is_file() => out.push(entry.path()),
                Ok(kind) if kind.is_dir() => {
                    collect_archive_files(&entry.path(), out, errors);
                }
                Ok(_) => {}
                Err(error) => errors.push(format!("file_type {}: {error}", entry.path().display())),
            },
            Err(error) => errors.push(format!("read_dir {}: {error}", dir.display())),
        }
    }
}

fn recursive_unwrap(
    archive_path: &Path,
    passwords: &[EntryPassword],
    limits: &UnwrapLimits,
    depth: u32,
    state: &mut UnwrapState,
    hits_out: &mut Vec<CarveHit>,
    outcome: &mut UnwrapOutcome,
) {
    if state.truncated
        || state.total_entries >= limits.max_entries
        || state.total_bytes >= limits.max_total_bytes
    {
        // 预算恰好用满时 truncated 尚未置位（reserve 只在超额时置位），
        // 必须在此先行停止：解包目录不能在预算检查之前创建。
        state.truncated = true;
        outcome.errors.push(format!(
            "limit exceeded: 共享预算已满（entries={}/{}, bytes={}/{}），跳过 {}",
            state.total_entries,
            limits.max_entries,
            state.total_bytes,
            limits.max_total_bytes,
            archive_path.display()
        ));
        return;
    }
    if depth >= limits.max_depth {
        let error = format!(
            "limit exceeded: max-depth {}/{}，跳过 {}",
            depth,
            limits.max_depth,
            archive_path.display()
        );
        tracing::warn!("{error}");
        outcome.errors.push(error);
        return;
    }

    let kind = match archive::detect_archive(archive_path) {
        Ok(kind) => kind,
        Err(error) => {
            outcome
                .errors
                .push(format!("detect {}: {error}", archive_path.display()));
            return;
        }
    };
    if kind == ArchiveKind::Other {
        outcome.errors.push(format!(
            "unsupported: format: 未知归档格式 {}",
            archive_path.display()
        ));
        return;
    }

    let out_dir = match unique_extract_dir(archive_path) {
        Ok(path) => path,
        Err(error) => {
            outcome
                .errors
                .push(format!("destination {}: {error}", archive_path.display()));
            return;
        }
    };
    let report =
        match archive::unwrap_archive_with_limits(archive_path, &out_dir, passwords, state, limits)
        {
            Ok(report) => report,
            Err(error) => {
                let message = format!("unwrap {}: {error}", archive_path.display());
                tracing::error!("{message}");
                outcome.errors.push(message);
                return;
            }
        };
    outcome.archives += 1;
    outcome.extracted_roots.push(out_dir.clone());
    for result in &report.password_results {
        match result.status {
            crate::archive::EntryPasswordStatus::Plaintext
            | crate::archive::EntryPasswordStatus::Cracked => {
                if result.status == crate::archive::EntryPasswordStatus::Cracked
                    && result.password.is_none()
                {
                    outcome.errors.push(format!(
                        "password {}: 条目 {} 标记为已解密但缺少密码",
                        archive_path.display(),
                        result.entry
                    ));
                }
            }
            crate::archive::EntryPasswordStatus::NotFound => outcome.errors.push(format!(
                "password {}: 条目 {} 无可用密码{}",
                archive_path.display(),
                result.entry,
                result
                    .detail
                    .as_ref()
                    .map(|detail| format!(": {detail}"))
                    .unwrap_or_default()
            )),
            crate::archive::EntryPasswordStatus::Unsupported => outcome.errors.push(format!(
                "unsupported: password {}: 条目 {} 不支持当前密码模型{}",
                archive_path.display(),
                result.entry,
                result
                    .detail
                    .as_ref()
                    .map(|detail| format!(": {detail}"))
                    .unwrap_or_default()
            )),
        }
    }
    for warning in &report.warnings {
        // 符号链接跳过等非致命告警只记录日志；缺密码已由 password_results
        // 形成结构化错误，不能把普通 warning 混入 errors 而误判操作失败。
        tracing::warn!("{}: {warning}", archive_path.display());
    }
    if kind == ArchiveKind::Zip && depth > 0 {
        outcome.nested_zips += 1;
    }
    hits_out.push(CarveHit {
        offset: 0,
        kind: format!("{kind:?}").to_ascii_lowercase(),
        action: format!("递归解包 → {}", out_dir.display()),
        span: None,
        extracted: Some(out_dir.clone()),
    });
    tracing::info!(
        "解包 {} → {}（{} 个文件，深度 {}）",
        archive_path.display(),
        out_dir.display(),
        report.extracted_entries,
        depth
    );

    let mut children = Vec::new();
    collect_archive_files(&out_dir, &mut children, &mut outcome.errors);
    children.sort();
    for child in children {
        if state.truncated {
            outcome
                .errors
                .push("limit exceeded: 共享限额已触发，停止嵌套归档递归".into());
            break;
        }
        match archive::detect_archive(&child) {
            Ok(ArchiveKind::Zip | ArchiveKind::Rar | ArchiveKind::SevenZ) => {
                recursive_unwrap(&child, &[], limits, depth + 1, state, hits_out, outcome);
            }
            Ok(ArchiveKind::Other) => {}
            Err(error) => outcome
                .errors
                .push(format!("detect {}: {error}", child.display())),
        }
    }
}

/// ZIP/RAR/7z 递归解包；所有层级共享状态与限额，错误收集在 outcome.errors。
pub fn unwrap_recursive(
    archive_path: &Path,
    password: Option<&str>,
    limits: &UnwrapLimits,
    depth: u32,
    state: &mut UnwrapState,
    hits_out: &mut Vec<CarveHit>,
) -> KitResult<UnwrapOutcome> {
    let passwords = password.map(|value| vec![EntryPassword::Archive(value.to_string())]);
    unwrap_recursive_with_passwords(
        archive_path,
        passwords.as_deref().unwrap_or(&[]),
        limits,
        depth,
        state,
        hits_out,
    )
}

/// 带逐条目密码映射的递归解包入口；递归各层共享同一限额状态。
pub fn unwrap_recursive_with_passwords(
    archive_path: &Path,
    passwords: &[EntryPassword],
    limits: &UnwrapLimits,
    depth: u32,
    state: &mut UnwrapState,
    hits_out: &mut Vec<CarveHit>,
) -> KitResult<UnwrapOutcome> {
    let mut outcome = UnwrapOutcome::default();
    recursive_unwrap(
        archive_path,
        passwords,
        limits,
        depth,
        state,
        hits_out,
        &mut outcome,
    );
    outcome.state = state.clone();
    Ok(outcome)
}

/// 密码失败与操作失败使用同一分类规则，供 carve/unwrap 共享退出码语义。
pub fn is_password_error(error: &str) -> bool {
    if error.contains("标记为已解密但缺少密码") {
        return false;
    }
    error.starts_with("password ")
        || error.starts_with("unsupported: password ")
        || error.contains("无可用密码")
        || error.contains("不支持当前密码模型")
        || error.contains("unsupported: rar-header-encryption")
        || error.contains("unsupported: sevenz-header-encryption")
}

fn carve_exit_code(outcome: &CarveOutcome) -> i32 {
    if outcome.truncated || outcome.errors.iter().any(|error| !is_password_error(error)) {
        crate::EXIT_FIX_FAILED
    } else if outcome.errors.iter().any(|error| is_password_error(error)) {
        crate::EXIT_CRACK_FAILED
    } else if outcome.is_empty() {
        crate::EXIT_NO_ARCHIVE
    } else {
        crate::EXIT_OK
    }
}

/// carve 子命令实现（完整报告见 auto）。
pub fn carve_cmd(
    path: &Path,
    out_dir: Option<&Path>,
    deep: bool,
) -> KitResult<(crate::Report, CarveOutcome, i32)> {
    let outcome = carve_file(path, out_dir, deep)?;
    let mut report = crate::Report::new("carve");
    report.summary = serde_json::json!({
        "file": path.display().to_string(),
        "hits": outcome.hits.len(),
        "carved_files": outcome
            .carved_files
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>(),
        "reversed": outcome.reversed.as_ref().map(|p| p.display().to_string()),
        "decoded": outcome
            .decoded
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>(),
        "truncated": outcome.truncated,
        "errors": outcome.errors,
    });
    for error in &outcome.errors {
        report.push_result(serde_json::json!({
            "kind": "error",
            "message": error,
        }));
    }
    for h in &outcome.hits {
        report.push_result(serde_json::json!({
            "kind": "carve_hit",
            "offset": h.offset,
            "type": h.kind,
            "action": h.action,
            "span": h.span,
            "extracted": h.extracted.as_ref().map(|p| p.display().to_string()),
        }));
    }
    let exit_code = carve_exit_code(&outcome);
    Ok((report, outcome, exit_code))
}
