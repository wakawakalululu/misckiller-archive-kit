//! CTF 关键字段双通道搜索引擎。
//!
//! 双通道 = 原始直搜（raw）+ 解码后搜（hex/base64/base32/HTML 实体/十进制/二进制）。
//! 命中输出：命中值 + 解码通道 + 文件 + 偏移。
//!
//! 覆盖词表：
//! - 正则 `flag\{.*?\}`、`ctf\{.*?\}`
//! - 裸词 flag/ctf/key/pass（独立 token）
//! - leetspeak：f1ag、fl4g（含大写变体）
//! - hex 形态 666c6167、464C4147（并对内容 hex 解码后搜 flag）
//! - Base64 形态 Zmxh（解码后搜 flag）
//! - Base32 形态 MZWGC（解码后搜 flag）
//! - HTML 实体 &#102;lag 与 &#102;&#108;&#97;&#103;（解码后搜）
//! - 十进制 102 108 97 103（含无分隔 10210897103；解码通道变长分割）
//! - 二进制 1100110 起的 8 位分组序列（解码通道）
//! - 花括号兜底 {...}（仅上下文含关键词才报出）
//! - 品牌前缀 ctfshow/NSSCTF/DASCTF/SYCTF/ISCC/moectf/SUCTF/HUBUCTF
//! - --pattern 自定义追加正则

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use colored::Colorize;
use regex::bytes::Regex;

use crate::KitResult;

/// 关键字命中记录。
#[derive(Debug, Clone, serde::Serialize)]
pub struct KeywordHit {
    /// 解码通道：raw / hex / base64 / base32 / html-entity / decimal / binary / custom。
    pub channel: String,
    /// 命中的规则名。
    pub pattern: String,
    /// 命中值（可打印展示，超长截断）。
    pub value: String,
    /// 所在文件。
    pub file: PathBuf,
    /// 命中在该通道数据内的字节偏移。
    pub offset: u64,
    /// 命中所在编码段在原始文件中的偏移（raw 通道与 offset 相同）。
    pub source_offset: u64,
    /// 能精确关联时记录来源归档；普通目录扫描为 None。
    pub archive: Option<PathBuf>,
    /// 能精确关联时记录归档原始条目名；未知关联为 None。
    pub entry: Option<String>,
    /// 实际搜索/输出文件路径；与 file 相同，未知输出关联时为 None。
    pub output_path: Option<PathBuf>,
    /// 本次文件搜索耗时（毫秒）。
    pub elapsed_ms: Option<u64>,
}

/// 显示用截断。
fn clip(value: &str) -> String {
    if value.chars().count() > 200 {
        let mut s: String = value.chars().take(200).collect();
        s.push('…');
        s
    } else {
        value.to_string()
    }
}

// ---------- 编解码工具（无外部依赖） ----------

/// hex 解码（容忍空白；总长为偶数）。
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if !cleaned.len().is_multiple_of(2) || cleaned.is_empty() {
        return None;
    }
    let bytes: Vec<u8> = (0..cleaned.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).ok())
        .collect();
    (bytes.len() == cleaned.len() / 2).then_some(bytes)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// base64 编码（标准表，带 padding）。
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// base64 解码（容忍非法字符跳过；长度 %4==1 判无效）。
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut rev = [255u8; 256];
    for (i, &c) in B64.iter().enumerate() {
        rev[c as usize] = i as u8;
    }
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for c in s.bytes() {
        if c == b'=' || c.is_ascii_whitespace() {
            continue;
        }
        let v = rev[c as usize];
        if v == 255 {
            continue;
        }
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    (!out.is_empty() && bits < 6).then_some(out)
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// base32 解码（RFC4648，容忍小写与空白）。
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for c in s.bytes() {
        if c == b'=' || c.is_ascii_whitespace() {
            continue;
        }
        let c = c.to_ascii_uppercase();
        let v = B32.iter().position(|&b| b == c)? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    (!out.is_empty() && bits < 5).then_some(out)
}

/// HTML 实体解码（&#NN; 与 &#xHH;）。
pub fn html_entity_decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == '&' && i + 1 < bytes.len() && bytes[i + 1] == '#' {
            if let Some(end) = bytes[i..].iter().position(|&c| c == ';') {
                let body: String = bytes[i + 2..i + end].iter().collect();
                let parsed =
                    if let Some(hex) = body.strip_prefix('x').or_else(|| body.strip_prefix('X')) {
                        u32::from_str_radix(hex, 16).ok()
                    } else {
                        body.parse::<u32>().ok()
                    };
                if let Some(cp) = parsed.and_then(char::from_u32) {
                    out.push(cp);
                    i += end + 1;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// 十进制变长分割解码（3→2→1 位贪心回退，全部须为可打印 ASCII）。
pub fn decimal_decode(digits: &str) -> Option<Vec<u8>> {
    let d: Vec<u8> = digits.bytes().collect();
    if d.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < d.len() {
        let mut matched = false;
        for take in [3usize, 2, 1] {
            if i + take <= d.len() {
                let s = std::str::from_utf8(&d[i..i + take]).unwrap_or("");
                if let Ok(v) = s.parse::<u32>() {
                    if (32..127).contains(&v) {
                        out.push(v as u8);
                        i += take;
                        matched = true;
                        break;
                    }
                }
            }
        }
        if !matched {
            return None;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// 二进制解码候选：8 位标准分组 / 7 位前导零被吞分组 / 补零 8 位分组。
pub fn binary_decode_candidates(bits: &str) -> Vec<Vec<u8>> {
    let cleaned: String = bits.chars().filter(|c| *c == '0' || *c == '1').collect();
    let mut cands = Vec::new();
    if cleaned.len() < 7 {
        return cands;
    }
    let group = |size: usize, s: &str| -> Option<Vec<u8>> {
        let bytes = s.as_bytes();
        let mut out = Vec::new();
        for chunk in bytes.chunks(size) {
            if chunk.len() < size {
                break;
            }
            let str_chunk = std::str::from_utf8(chunk).ok()?;
            out.push(u8::from_str_radix(str_chunk, 2).ok()?);
        }
        (!out.is_empty()).then_some(out)
    };
    if cleaned.len().is_multiple_of(8) {
        if let Some(v) = group(8, &cleaned) {
            cands.push(v);
        }
    }
    if cleaned.len().is_multiple_of(7) {
        if let Some(v) = group(7, &cleaned) {
            cands.push(v);
        }
    }
    if !cleaned.len().is_multiple_of(8) {
        let padded = "0".repeat(8 - cleaned.len() % 8) + &cleaned;
        if let Some(v) = group(8, &padded) {
            cands.push(v);
        }
    }
    cands
}

// ---------- 搜索器 ----------

/// 关键字搜索引擎：raw 规则 + 解码规则 + 自定义规则。
pub struct KeywordSearcher {
    raw_rules: Vec<(String, Regex)>,
    decoded_rules: Vec<(String, Regex)>,
    braces_rule: Regex,
    custom_rules: Vec<(String, Regex)>,
    /// 解码通道分段正则（构造时预编译，避免每次 search 重复编译）。
    seg_hex: Regex,
    seg_b64: Regex,
    seg_b32: Regex,
    seg_decimal: Regex,
    seg_binary: Regex,
    dedup: HashSet<(String, String, String, u64, u64)>,
}

/// 解码通道统一命中的关键词规则（flag/ctf 花括号 + 品牌 + leet）。
fn decoded_channel_rules() -> Vec<(String, String)> {
    vec![
        (
            "flag_braces".into(),
            r"(?i)flag\{[^{}]{0,120}\}".to_string(),
        ),
        ("ctf_braces".into(), r"(?i)ctf\{[^{}]{0,120}\}".to_string()),
        (
            "brand".into(),
            r"(ctfshow|NSSCTF|DASCTF|SYCTF|ISCC|moectf|SUCTF|HUBUCTF)\{[^{}]{1,120}\}".to_string(),
        ),
        ("leet".into(), r"(?i)f1ag|fl4g".to_string()),
        ("bare".into(), r"(?i)\bflag\b".to_string()),
    ]
}

impl KeywordSearcher {
    /// 构建搜索器；`--pattern` 追加自定义正则（编译失败报参数错误）。
    pub fn new(custom_patterns: &[String]) -> KitResult<Self> {
        let raw_rules: Vec<(String, Regex)> = vec![
            ("flag_braces".into(), Regex::new(r"flag\{.*?\}").unwrap()),
            ("ctf_braces".into(), Regex::new(r"ctf\{.*?\}").unwrap()),
            (
                "brand".into(),
                Regex::new(
                    r"(ctfshow|NSSCTF|DASCTF|SYCTF|ISCC|moectf|SUCTF|HUBUCTF)\{[^{}]{1,120}\}",
                )
                .unwrap(),
            ),
            (
                "bare_words".into(),
                Regex::new(r"(?i)\b(flag|ctf|key|pass)\b").unwrap(),
            ),
            ("leet".into(), Regex::new(r"(?i)f1ag|fl4g").unwrap()),
            ("hex_flag".into(), Regex::new(r"666c6167|464C4147").unwrap()),
            ("base64_flag".into(), Regex::new(r"Zmxh").unwrap()),
            ("base32_flag".into(), Regex::new(r"MZWGC").unwrap()),
            (
                "html_flag".into(),
                Regex::new(r"&#102;lag|&#102;&#108;&#97;&#103;").unwrap(),
            ),
            (
                "decimal_flag".into(),
                Regex::new(r"10210897103|102\D{0,3}108\D{0,3}97\D{0,3}103").unwrap(),
            ),
            (
                "binary_flag".into(),
                Regex::new(r"1100110[01\s,]{0,2}1101100[01\s,]{0,2}1100001[01\s,]{0,2}1100111")
                    .unwrap(),
            ),
        ];
        let mut custom_rules = Vec::new();
        for (i, pat) in custom_patterns.iter().enumerate() {
            let re = Regex::new(pat)
                .map_err(|e| crate::KitError::msg(format!("--pattern[{}] 编译失败: {}", i, e)))?;
            custom_rules.push((format!("custom_{}", i), re));
        }
        // 去重规则名（防止同名覆盖）。
        Ok(Self {
            raw_rules,
            decoded_rules: decoded_channel_rules()
                .into_iter()
                .map(|(n, p)| (n, Regex::new(&p).unwrap()))
                .collect(),
            braces_rule: Regex::new(r"\{[^{}\n]{1,120}\}").unwrap(),
            custom_rules,
            seg_hex: Regex::new(r"[0-9a-fA-F\s]{16,}").unwrap(),
            seg_b64: Regex::new(r"[A-Za-z0-9+/]{12,}={0,2}").unwrap(),
            seg_b32: Regex::new(r"[A-Za-z2-7]{12,}={0,6}").unwrap(),
            seg_decimal: Regex::new(r"\d{12,}").unwrap(),
            seg_binary: Regex::new(r"[01]{14,}").unwrap(),
            dedup: HashSet::new(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn push_hit(
        &mut self,
        hits: &mut Vec<KeywordHit>,
        channel: &str,
        pattern: &str,
        raw_value: &[u8],
        file: &Path,
        offset: u64,
        source_offset: u64,
    ) {
        let value = clip(&String::from_utf8_lossy(raw_value));
        let key = (
            file.display().to_string(),
            channel.to_string(),
            value.clone(),
            offset,
            source_offset,
        );
        if self.dedup.insert(key) {
            tracing::info!(
                "命中 [{}] {} @ {} (file={}, src_off={})",
                channel,
                value.yellow().bold(),
                offset,
                file.display(),
                source_offset
            );
            hits.push(KeywordHit {
                channel: channel.to_string(),
                pattern: pattern.to_string(),
                value,
                file: file.to_path_buf(),
                offset,
                source_offset,
                archive: None,
                entry: None,
                output_path: None,
                elapsed_ms: None,
            });
        }
    }

    /// 在解码产物上搜索关键词（hex/base64/base32/html/decimal/binary 通道共用）。
    fn search_decoded_bytes(
        &mut self,
        hits: &mut Vec<KeywordHit>,
        channel: &str,
        decoded: &[u8],
        file: &Path,
        segment_offset: u64,
    ) {
        // 克隆规则列表，避免 &self 迭代与 &mut self.push_hit 的借用冲突（Regex 内部 Arc 共享，克隆廉价）。
        let decoded_rules = self.decoded_rules.clone();
        for (name, re) in &decoded_rules {
            for m in re.find_iter(decoded) {
                self.push_hit(
                    hits,
                    channel,
                    name,
                    m.as_bytes(),
                    file,
                    m.start() as u64,
                    segment_offset,
                );
            }
        }
    }

    /// 对一份文件数据执行全通道搜索，返回命中列表。
    pub fn search(&mut self, data: &[u8], file: &Path) -> Vec<KeywordHit> {
        let mut hits = Vec::new();

        // 克隆规则列表，避免 &self 迭代与 &mut self.push_hit 的借用冲突（Regex 内部 Arc 共享，克隆廉价）。
        let raw_rules = self.raw_rules.clone();
        let custom_rules = self.custom_rules.clone();
        let braces_rule = self.braces_rule.clone();

        // ---- 通道 1：raw 原始直搜 ----
        for (name, re) in &raw_rules {
            for m in re.find_iter(data) {
                let off = m.start() as u64;
                self.push_hit(&mut hits, "raw", name, m.as_bytes(), file, off, off);
            }
        }
        for (name, re) in &custom_rules {
            for m in re.find_iter(data) {
                let off = m.start() as u64;
                self.push_hit(&mut hits, "custom", name, m.as_bytes(), file, off, off);
            }
        }

        // ---- 花括号兑底：上下文含关键词才报 ----
        for m in braces_rule.find_iter(data) {
            let s = (m.start() as isize - 64).max(0) as usize;
            let e = (m.end() + 64).min(data.len());
            let ctx = String::from_utf8_lossy(&data[s..e]).to_lowercase();
            if ["flag", "ctf", "key", "pass", "f1ag", "fl4g"]
                .iter()
                .any(|k| ctx.contains(k))
            {
                let off = m.start() as u64;
                self.push_hit(
                    &mut hits,
                    "raw",
                    "braces_fallback",
                    m.as_bytes(),
                    file,
                    off,
                    off,
                );
            }
        }

        // ---- 通道 2：解码后搜（分段正则构造时预编译；克隆避免借用冲突）----

        // hex 段解码。
        {
            let re = self.seg_hex.clone();
            for m in re.find_iter(data) {
                let seg = String::from_utf8_lossy(m.as_bytes());
                if let Some(decoded) = hex_decode(&seg) {
                    let off = m.start() as u64;
                    self.search_decoded_bytes(&mut hits, "hex", &decoded, file, off);
                }
            }
        }

        // base64 段解码。
        {
            let re = self.seg_b64.clone();
            for m in re.find_iter(data) {
                let seg = String::from_utf8_lossy(m.as_bytes());
                if let Some(decoded) = base64_decode(&seg) {
                    let off = m.start() as u64;
                    self.search_decoded_bytes(&mut hits, "base64", &decoded, file, off);
                }
            }
        }

        // base32 段解码。
        {
            let re = self.seg_b32.clone();
            for m in re.find_iter(data) {
                let seg = String::from_utf8_lossy(m.as_bytes());
                if let Some(decoded) = base32_decode(&seg) {
                    let off = m.start() as u64;
                    self.search_decoded_bytes(&mut hits, "base32", &decoded, file, off);
                }
            }
        }

        // HTML 实体解码（出现 &# 才处理；Cow 惰性借用，避免整文件 to_string 双副本）。
        if data.windows(2).any(|w| w == b"&#") {
            let text = String::from_utf8_lossy(data);
            let decoded = html_entity_decode(&text);
            self.search_decoded_bytes(&mut hits, "html-entity", decoded.as_bytes(), file, 0);
        }

        // 十进制段解码（连续数字流，变长分割）。
        {
            let re = self.seg_decimal.clone();
            for m in re.find_iter(data) {
                let seg = String::from_utf8_lossy(m.as_bytes());
                if let Some(decoded) = decimal_decode(&seg) {
                    let off = m.start() as u64;
                    self.search_decoded_bytes(&mut hits, "decimal", &decoded, file, off);
                }
            }
        }

        // 二进制 8 位分组解码（含 7 位前导零被吞变体）。
        {
            let re = self.seg_binary.clone();
            for m in re.find_iter(data) {
                let seg = String::from_utf8_lossy(m.as_bytes());
                for decoded in binary_decode_candidates(&seg) {
                    let off = m.start() as u64;
                    self.search_decoded_bytes(&mut hits, "binary", &decoded, file, off);
                }
            }
        }

        hits
    }
}

/// 便捷函数：对文件搜索并返回命中。
pub fn search_file(searcher: &mut KeywordSearcher, path: &Path) -> KitResult<Vec<KeywordHit>> {
    let data = std::fs::read(path)?;
    Ok(searcher.search(&data, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codecs_roundtrip() {
        let flag = b"flag{test_123}";
        let b64 = base64_encode(flag);
        assert_eq!(b64, "ZmxhZ3t0ZXN0XzEyM30=");
        assert_eq!(base64_decode(&b64).unwrap(), flag);
        assert_eq!(hex_decode("666c6167").unwrap(), b"flag");
        // "flag" 的标准 RFC4648 base32（python3 base64.b32encode(b'flag') 验证）。
        assert_eq!(base32_decode("MZWGCZY=").unwrap(), b"flag");
        assert_eq!(html_entity_decode("&#102;&#108;&#97;&#103;"), "flag");
        assert_eq!(decimal_decode("10210897103").unwrap(), b"flag");
        // 7 位前导零被吞形态：f l a g
        let seven = "1100110110110011000011100111";
        assert!(binary_decode_candidates(seven).iter().any(|v| v == b"flag"));
        // 8 位标准形态：flag{
        let eight = "0110011001101100011000010110011101111011";
        assert!(binary_decode_candidates(eight)
            .iter()
            .any(|v| v == b"flag{"));
    }

    #[test]
    fn search_hits_channels() {
        let mut s = KeywordSearcher::new(&[]).unwrap();
        let bin_flag = "011001100110110001100001011001110111101101100010011010010110111001111101";
        let data_str = format!(
            "prefix flag{{plain_ok}} suffix\nZmxhZ3tiYXNlNjR9 xxx\n\
             666c61677b6865787d\n&#102;&#108;&#97;&#103;\n{bin_flag}\n"
        );
        let data = data_str.as_bytes();
        let hits = s.search(data, Path::new("t.bin"));
        let channels: HashSet<&str> = hits.iter().map(|h| h.channel.as_str()).collect();
        assert!(
            channels.contains("raw"),
            "raw 通道应有 flag{{plain_ok}} 命中"
        );
        assert!(channels.contains("base64"), "base64 通道应命中");
        assert!(channels.contains("hex"), "hex 通道应命中");
        assert!(channels.contains("html-entity"), "html 通道应命中");
        assert!(channels.contains("binary"), "binary 通道应命中");
        let values: Vec<&str> = hits.iter().map(|h| h.value.as_str()).collect();
        assert!(values.iter().any(|v| v.contains("flag{plain_ok}")));
        assert!(values.iter().any(|v| v.contains("flag{base64}")));
        assert!(values.iter().any(|v| v.contains("flag{hex}")));
        assert!(values.iter().any(|v| v.contains("flag{bin}")));
    }
}
