//! 密码爆破：rayon 并行字典攻击 + CRC32 二次校验。
//!
//! - 靶条目选择：真加密条目中压缩后最小优先、Stored 方法优先；
//! - 每个真加密条目独立遍历字典，支持同包不同密码；
//! - ZipCrypto+Stored 走手写解密快速通道（校验字节 + CRC32）；
//! - AES(method 99)/Deflated 走 zip crate `by_index_decrypt`（线程本地缓存归档）；
//! - AES AE2 的中央目录 CRC32 为 0，以认证解密成功作为密码验证依据；
//! - 字典：内嵌 CTF 高频密码（include_str!）+ `--dict` 外部合并去重。

use std::collections::HashSet;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use indicatif::{ProgressBar, ProgressStyle};
use rayon::iter::{IntoParallelRefIterator, ParallelIterator};

use crate::zipinfo::{parse_zip_bytes, EntryInfo};
use crate::{pseudo, CmdOutcome, KitError, KitResult, Report, VERDICT_REAL};

/// 内嵌 CTF 高频密码字典（src/dicts/ctf_passwords.txt）。
pub const BUILTIN_DICT: &str = include_str!("dicts/ctf_passwords.txt");

/// 标准 CRC32（多项式 0xEDB88320，表驱动）。
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = crc32_update(c, b);
    }
    c ^ 0xFFFF_FFFF
}

/// CRC32 流式单字节更新（输入/输出均为内部状态，ZipCrypto key0 亦用之）。
pub fn crc32_update(state: u32, byte: u8) -> u32 {
    (state >> 8) ^ crc_table()[((state ^ byte as u32) & 0xFF) as usize]
}

fn crc_table() -> &'static [u32; 256] {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for i in 0..256u32 {
            let mut c = i;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            t[i as usize] = c;
        }
        t
    })
}

/// ZipCrypto（PKZIP 传统加密）内部密钥状态。
#[derive(Debug, Clone)]
pub struct ZipCryptoKeys {
    key0: u32,
    key1: u32,
    key2: u32,
}

impl ZipCryptoKeys {
    /// 由密码初始化（逐字节 update）。
    pub fn new(password: &[u8]) -> Self {
        let mut k = ZipCryptoKeys {
            key0: 0x1234_5678,
            key1: 0x2345_6789,
            key2: 0x3456_7890,
        };
        for &b in password {
            k.update(b);
        }
        k
    }

    /// 用明文字节推进密钥。
    pub fn update(&mut self, c: u8) {
        self.key0 = crc32_update(self.key0, c);
        self.key1 = self.key1.wrapping_add(self.key0 & 0xff);
        self.key1 = self.key1.wrapping_mul(1_3477_5813).wrapping_add(1);
        self.key2 = crc32_update(self.key2, (self.key1 >> 24) as u8);
    }

    /// 生成密钥流字节。
    pub fn decrypt_byte(&self) -> u8 {
        let temp = ((self.key2 | 2) & 0xFFFF) as u16;
        ((temp.wrapping_mul(temp ^ 1) >> 8) & 0xFF) as u8
    }
}

/// ZipCrypto 加密（12 字节头：11 字节确定性填充 + crc 高字节校验）。
/// 主要供测试构造已知密码 fixture；密文结构完全符合 PKZIP 传统加密。
pub fn zipcrypto_encrypt(plain: &[u8], password: &[u8], expected_crc: u32) -> Vec<u8> {
    let mut keys = ZipCryptoKeys::new(password);
    let mut out = Vec::with_capacity(plain.len() + 12);
    let mut header = [0u8; 12];
    for (i, h) in header.iter_mut().enumerate().take(11) {
        *h = (i as u8) * 17 + 3;
    }
    header[11] = (expected_crc >> 24) as u8;
    for &b in header.iter().chain(plain.iter()) {
        let eb = b ^ keys.decrypt_byte();
        keys.update(b);
        out.push(eb);
    }
    out
}

/// ZipCrypto 解密 + 校验字节与 CRC32 双重验证；失败返回 None。
pub fn zipcrypto_decrypt_and_verify(
    data: &[u8],
    password: &[u8],
    expected_crc: u32,
    dos_time: u16,
) -> Option<Vec<u8>> {
    if data.len() < 12 {
        return None;
    }
    let mut keys = ZipCryptoKeys::new(password);
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        let pb = b ^ keys.decrypt_byte();
        keys.update(pb);
        out.push(pb);
    }
    // 12 字节头最后一位为校验字节：crc 高字节或 DOS time 高字节两变体。
    let check = out[11] as u32;
    if check != expected_crc >> 24 && check != ((dos_time >> 8) & 0xFF) as u32 {
        return None;
    }
    let body = out.split_off(12);
    if crc32(&body) == expected_crc {
        Some(body)
    } else {
        None
    }
}

/// 字典行解析：跳过空行与 `#` 注释。
fn dict_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

/// 加载密码集：内嵌字典 + 外部字典，合并去重（保持内嵌优先顺序）。
pub fn load_passwords(dict: Option<&Path>) -> KitResult<Vec<String>> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for line in dict_lines(BUILTIN_DICT) {
        if seen.insert(line.to_string()) {
            out.push(line.to_string());
        }
    }
    if let Some(p) = dict {
        let text = std::fs::read_to_string(p).map_err(KitError::Io)?;
        let mut ext = 0usize;
        for line in dict_lines(&text) {
            if seen.insert(line.to_string()) {
                out.push(line.to_string());
                ext += 1;
            }
        }
        tracing::info!("外部字典 {} 追加 {} 条去重后密码", p.display(), ext);
    }
    Ok(out)
}

/// 靶条目选择：加密条目按（Stored 优先，压缩后大小升序）取最小。
pub fn pick_target(info: &crate::zipinfo::ZipInfo) -> Option<&EntryInfo> {
    let encrypted: Vec<&EntryInfo> = info
        .entries
        .iter()
        .filter(|e| pseudo::classify_entry(e) == VERDICT_REAL && !e.is_dir)
        .collect();
    encrypted.into_iter().min_by_key(|e| {
        (
            if e.method == 0 { 0u8 } else { 1u8 },
            e.compressed_size,
            e.crc32,
        )
    })
}

/// 单条目爆破状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CrackStatus {
    /// 已找到通过完整验证的密码。
    Cracked,
    /// 字典遍历完成但未找到通过验证的密码。
    NotFound,
    /// 不进行字典攻击（例如加密目录条目）。
    Skipped,
}

impl CrackStatus {
    /// JSON 中使用的稳定小写字符串。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cracked => "cracked",
            Self::NotFound => "not_found",
            Self::Skipped => "skipped",
        }
    }
}

/// 单个加密条目的独立爆破结果。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EntryCrackResult {
    /// 条目名。
    pub entry: String,
    /// 该条目独立命中的密码。
    pub password: Option<String>,
    /// 爆破状态。
    pub status: CrackStatus,
}

/// 爆破结果。
#[derive(Debug)]
pub struct CrackResult {
    /// 命中密码（None = 未爆出）；兼容旧调用，始终对应 `target_entry`。
    pub password: Option<String>,
    /// 靶条目名；兼容旧调用。
    pub target_entry: String,
    /// 所有真加密条目的独立结果（含明确跳过的加密目录）。
    pub entries: Vec<EntryCrackResult>,
    /// 尝试次数（所有条目累计，近似）。
    pub attempts: u64,
    /// 耗时（秒）。
    pub elapsed_secs: f64,
    /// 字典规模（去重后，未乘条目数）。
    pub dict_size: usize,
}

type CrackArchiveSlot = Option<(
    usize,
    Arc<Vec<u8>>,
    Result<zip::ZipArchive<Cursor<Vec<u8>>>, String>,
)>;

thread_local! {
    static CRACK_ARCHIVE: std::cell::RefCell<CrackArchiveSlot> =
        const { std::cell::RefCell::new(None) };
}

/// 线程本地获取/复用 ZipArchive（初始化失败时传 None，不 panic）。
///
/// 缓存键 = `Arc::as_ptr(data)` 归档身份：同进程连续 crack 两个不同文件时
/// （auto 阶段 4 场景），身份不匹配即重建。缓存同时强持有该 Arc，防止旧
/// 数据释放后分配器复用同一地址，导致仅比较指针数值时误判为同一归档。
fn with_tls_archive<T>(
    data: &Arc<Vec<u8>>,
    f: impl FnOnce(Option<&mut zip::ZipArchive<Cursor<Vec<u8>>>>) -> T,
) -> T {
    let identity = Arc::as_ptr(data) as usize;
    CRACK_ARCHIVE.with(|cell| {
        let mut slot = cell.borrow_mut();
        let matches = matches!(&*slot, Some((ptr, _, _)) if *ptr == identity);
        if !matches {
            *slot = Some((
                identity,
                data.clone(),
                zip::ZipArchive::new(Cursor::new(data.as_ref().clone())).map_err(|e| e.to_string()),
            ));
        }
        let res = match slot.as_mut() {
            Some((_, _, res)) => res,
            None => return f(None),
        };
        match res {
            Ok(ar) => f(Some(ar)),
            Err(_) => f(None),
        }
    })
}

/// zip crate 路径验证：by_index_decrypt 整读条目并校验大小；有 CRC32 时再比对。
/// `expected_crc = None` 仅用于 AES AE2（其 CRC32 字段定义为 0，由 AES 认证验证）。
fn zip_crate_check(data: &Arc<Vec<u8>>, index: usize, expected_crc: Option<u32>, pw: &str) -> bool {
    with_tls_archive(data, |ar| {
        let ar = match ar {
            Some(ar) => ar,
            None => return false,
        };
        // zip 9.x 的 by_index_decrypt 返回单层 ZipResult<ZipFile>；密码错误时是
        // Err(InvalidPassword) 或 ZipError::Io(InvalidData("Invalid checksum"))，
        // 统一按 Err(_) => false 处理（真实 IO 错误同样淘汰候选，可安全容忍）。
        match ar.by_index_decrypt(index, pw.as_bytes()) {
            Ok(mut f) => {
                let expected_size = f.size();
                let mut buf = Vec::new();
                match f.read_to_end(&mut buf) {
                    Ok(_) => {
                        buf.len() as u64 == expected_size
                            && expected_crc.is_none_or(|crc| crc32(&buf) == crc)
                    }
                    Err(_) => false,
                }
            }
            Err(_) => false,
        }
    })
}

/// 快速通道：ZipCrypto + Stored，纯字节解密 + CRC32。
fn zipcrypto_fast_check(data: &[u8], e: &EntryInfo, pw: &str) -> bool {
    let (Ok(start), Ok(size)) = (
        usize::try_from(e.data_start),
        usize::try_from(e.compressed_size),
    ) else {
        return false;
    };
    let Some(end) = start.checked_add(size) else {
        return false;
    };
    if !e.local_found || end > data.len() {
        return false;
    }
    zipcrypto_decrypt_and_verify(&data[start..end], pw.as_bytes(), e.crc32, e.mod_time).is_some()
}

/// 单密码判定（依靶条目类型路由）。
fn check_password(
    raw: &[u8],
    target: &EntryInfo,
    index: usize,
    data: &Arc<Vec<u8>>,
    pw: &str,
) -> bool {
    if target.method == 0 && !target.is_aes() {
        zipcrypto_fast_check(raw, target, pw)
    } else {
        let expected_crc = if target.is_aes() && target.crc32 == 0 {
            None
        } else {
            Some(target.crc32)
        };
        zip_crate_check(data, index, expected_crc, pw)
    }
}

/// 核心 crack。
pub fn crack_file(file: &Path, dict: Option<&Path>, threads: usize) -> KitResult<CrackResult> {
    let start_t = Instant::now();
    let raw = std::fs::read(file)?;
    if raw.is_empty() {
        return Err(KitError::msg("空文件"));
    }
    let info = parse_zip_bytes(&raw, &PathBuf::from(file))?;
    let target = pick_target(&info)
        .ok_or_else(|| KitError::msg("没有真加密条目（real-encrypted），无需爆破"))?;
    let shared = Arc::new(raw);

    let passwords = load_passwords(dict)?;
    let dict_size = passwords.len();
    tracing::info!(
        "靶条目: {}（method={}, csize={}, crc=0x{:08X}），字典 {} 条，线程 {}",
        target.name,
        target.method,
        target.compressed_size,
        target.crc32,
        dict_size,
        if threads == 0 {
            "auto".to_string()
        } else {
            threads.to_string()
        }
    );

    let pool = if threads == 0 {
        rayon::ThreadPoolBuilder::new()
            .build()
            .map_err(|e| KitError::msg(e.to_string()))?
    } else {
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .map_err(|e| KitError::msg(e.to_string()))?
    };

    let mut entry_results = Vec::with_capacity(info.encrypted_entries().len());
    let mut target_password = None;
    let mut attempts = 0u64;
    for (entry_index, entry) in info.entries.iter().enumerate() {
        if pseudo::classify_entry(entry) != VERDICT_REAL {
            continue;
        }
        if entry.is_dir {
            entry_results.push(EntryCrackResult {
                entry: entry.name.clone(),
                password: None,
                status: CrackStatus::Skipped,
            });
            continue;
        }

        tracing::info!(
            "逐条目爆破: {}（method={}, csize={}, crc=0x{:08X}）",
            entry.name,
            entry.method,
            entry.compressed_size,
            entry.crc32
        );
        let pb = ProgressBar::new(dict_size as u64);
        pb.set_style(
            ProgressStyle::with_template(
                "cracking {pos}/{len} [{elapsed_precise}] {bar:30.cyan/blue} {percent}%",
            )
            .map_err(|e| KitError::msg(e.to_string()))?
            .progress_chars("=>-"),
        );
        let found: Option<String> = pool.install(|| {
            passwords
                .par_iter()
                .find_any(|pw| {
                    pb.inc(1);
                    check_password(shared.as_slice(), entry, entry_index, &shared, pw)
                })
                .cloned()
        });
        attempts = attempts.saturating_add(pb.position());
        pb.finish_and_clear();

        // 命中后在调用线程再完整验证一次：既防止仅凭读取成功误判，也覆盖
        // auto 连续处理多包时主线程 TLS 缓存的 Arc 身份隔离。
        let password =
            found.filter(|pw| check_password(shared.as_slice(), entry, entry_index, &shared, pw));
        let status = if password.is_some() {
            CrackStatus::Cracked
        } else {
            CrackStatus::NotFound
        };
        if std::ptr::eq(entry, target) {
            target_password = password.clone();
        }
        entry_results.push(EntryCrackResult {
            entry: entry.name.clone(),
            password,
            status,
        });
    }

    let elapsed = start_t.elapsed().as_secs_f64();
    let target_name = target.name.clone();
    // 旧 password/target_entry 字段继续对应 pick_target，不从其他条目的成功中
    // 借用密码；按引用身份回填也避免 ZIP 重名条目取错密码。新 entries 字段
    // 才是同包多密码的完整契约。
    let password = target_password;
    match &password {
        Some(pw) => tracing::info!(
            "命中！密码 = {}（靶条目 {}，尝试 {} 次，耗时 {:.2}s）",
            pw,
            target_name,
            attempts,
            elapsed
        ),
        None => tracing::warn!("未爆出密码（尝试 {} 次，耗时 {:.2}s）", attempts, elapsed),
    }

    Ok(CrackResult {
        password,
        target_entry: target_name,
        entries: entry_results,
        attempts,
        elapsed_secs: elapsed,
        dict_size,
    })
}

/// 用已知密码验证所有加密条目（auto/unwrap 使用）。
pub fn verify_all_entries(file: &Path, password: &str) -> KitResult<(usize, usize)> {
    let raw = std::fs::read(file)?;
    let info = parse_zip_bytes(&raw, &PathBuf::from(file))?;
    let shared = Arc::new(raw);
    let mut ok = 0usize;
    let mut bad = 0usize;
    for (i, e) in info.entries.iter().enumerate() {
        if e.is_dir || pseudo::classify_entry(e) != VERDICT_REAL {
            continue;
        }
        if check_password(shared.as_slice(), e, i, &shared, password) {
            ok += 1;
        } else {
            bad += 1;
        }
    }
    Ok((ok, bad))
}

/// crack 子命令实现。
pub fn crack_cmd(file: &Path, dict: Option<&Path>, threads: usize) -> KitResult<CmdOutcome> {
    let result = crack_file(file, dict, threads)?;
    let mut report = Report::new("crack");
    report.summary = serde_json::json!({
        "file": file.display().to_string(),
        "target_entry": result.target_entry,
        "password": result.password,
        "attempts": result.attempts,
        "elapsed_secs": result.elapsed_secs,
        "dict_size": result.dict_size,
        "entries": result.entries,
    });
    report.push_result(serde_json::json!({
        "kind": "crack",
        "file": file.display().to_string(),
        "target_entry": result.target_entry,
        "password": result.password,
        "elapsed_secs": result.elapsed_secs,
        "entries": result.entries,
    }));

    // 任一加密文件条目未爆出即视为整包爆破不完整；Skipped 的目录不阻塞成功。
    let exit_code = if result
        .entries
        .iter()
        .any(|entry| entry.status == CrackStatus::NotFound)
    {
        crate::EXIT_CRACK_FAILED
    } else {
        crate::EXIT_OK
    };
    Ok(CmdOutcome::new(report, exit_code))
}
