//! 测试共享 fixture 构造：全部用 Rust 代码构造，不依赖外部样本文件。
//!
//! - 干净 zip：zip crate 写侧构造（Deflated / Stored）；
//! - ZipCrypto 加密 zip：手写二进制构造器（lib 内置 zipcrypto_encrypt 生成密文），
//!   flags bit0 置位、method=Stored，与 zip crate 读侧完全兼容；
//! - 伪加密 zip：写完后对中央目录 bit0 二进制补丁；
//! - PNG 藏 zip / 字节反转 zip / base64 文本 zip / 嵌套 zip / symlink 条目：手拼字节。

#![allow(dead_code)]

use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use misckiller_archive_kit::crack::{crc32, zipcrypto_encrypt};
use misckiller_archive_kit::keywords::base64_encode;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// 手写构造器的条目规格。
pub struct ZipEntrySpec {
    /// 条目名。
    pub name: String,
    /// 条目数据（加密条目为含 12 字节头的密文）。
    pub data: Vec<u8>,
    /// 本地头 flags。
    pub local_flags: u16,
    /// 中央目录 flags。
    pub central_flags: u16,
    /// 压缩方法（0=Stored）。
    pub method: u16,
    /// 期望 CRC32（明文 CRC）。
    pub crc32: u32,
    /// 解压后大小（明文长度）。
    pub uncompressed_size: u64,
    /// 外部属性。
    pub external_attr: u32,
}

impl ZipEntrySpec {
    /// 普通 Stored 文件条目。
    pub fn stored(name: &str, data: &[u8]) -> Self {
        Self {
            name: name.to_string(),
            data: data.to_vec(),
            local_flags: 0,
            central_flags: 0,
            method: 0,
            crc32: crc32(data),
            uncompressed_size: data.len() as u64,
            external_attr: (0o100644 << 16),
        }
    }

    /// ZipCrypto 加密 Stored 条目（密文由 zipcrypto_encrypt 生成）。
    pub fn encrypted(name: &str, plain: &[u8], password: &str) -> Self {
        let crc = crc32(plain);
        let cipher = zipcrypto_encrypt(plain, password.as_bytes(), crc);
        Self {
            name: name.to_string(),
            data: cipher,
            local_flags: 0x0001,
            central_flags: 0x0001,
            method: 0,
            crc32: crc,
            uncompressed_size: plain.len() as u64,
            external_attr: (0o100644 << 16),
        }
    }

    /// symlink 条目（unix mode 0o120777）。
    pub fn symlink(name: &str, target: &str) -> Self {
        Self {
            name: name.to_string(),
            data: target.as_bytes().to_vec(),
            local_flags: 0,
            central_flags: 0,
            method: 0,
            crc32: crc32(target.as_bytes()),
            uncompressed_size: target.len() as u64,
            external_attr: (0o120777 << 16),
        }
    }
}

/// 手写二进制 zip 构造（LFH + CDH + EOCD，无 extra/comment）。
pub fn build_zip_bytes(entries: &[ZipEntrySpec]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut lfh_offsets: Vec<u32> = Vec::new();

    for e in entries {
        lfh_offsets.push(out.len() as u32);
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&e.local_flags.to_le_bytes());
        out.extend_from_slice(&e.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&e.crc32.to_le_bytes());
        out.extend_from_slice(&(e.data.len() as u32).to_le_bytes()); // csize
        out.extend_from_slice(&(e.uncompressed_size as u32).to_le_bytes()); // usize
        out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(e.name.as_bytes());
        out.extend_from_slice(&e.data);
    }

    let cd_off = out.len() as u32;
    for (i, e) in entries.iter().enumerate() {
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&0x0314u16.to_le_bytes()); // version made by (unix/2.0)
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&e.central_flags.to_le_bytes());
        out.extend_from_slice(&e.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&e.crc32.to_le_bytes());
        out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(e.uncompressed_size as u32).to_le_bytes());
        out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra
        out.extend_from_slice(&0u16.to_le_bytes()); // comment
        out.extend_from_slice(&0u16.to_le_bytes()); // disk start
        out.extend_from_slice(&0u16.to_le_bytes()); // internal attr
        out.extend_from_slice(&e.external_attr.to_le_bytes());
        out.extend_from_slice(&lfh_offsets[i].to_le_bytes());
        out.extend_from_slice(e.name.as_bytes());
    }
    let cd_size = out.len() as u32 - cd_off;

    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// zip crate 写侧干净 zip（Deflated）。
pub fn make_clean_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut buf);
        for (name, data) in entries {
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            w.start_file(*name, opts).expect("start_file");
            w.write_all(data).expect("write_all");
        }
        w.finish().expect("finish");
    }
    buf.into_inner()
}

/// 对中央目录所有条目置位 bit0（伪加密二进制补丁，仅改中央、本地保留）。
pub fn patch_central_bit0(data: &mut [u8]) {
    let mut i = 0usize;
    while i + 4 <= data.len() {
        if &data[i..i + 4] == b"PK\x01\x02" {
            let off = i + 8;
            if off + 2 <= data.len() {
                let v = u16::from_le_bytes([data[off], data[off + 1]]);
                let nv = v | 0x0001;
                data[off..off + 2].copy_from_slice(&nv.to_le_bytes());
            }
        }
        i += 1;
    }
}

/// 对中央目录所有条目清位 bit0。
pub fn patch_central_clear_bit0(data: &mut [u8]) {
    let mut i = 0usize;
    while i + 4 <= data.len() {
        if &data[i..i + 4] == b"PK\x01\x02" {
            let off = i + 8;
            if off + 2 <= data.len() {
                let v = u16::from_le_bytes([data[off], data[off + 1]]);
                let nv = v & !0x0001;
                data[off..off + 2].copy_from_slice(&nv.to_le_bytes());
            }
        }
        i += 1;
    }
}

/// 仅对本地头置位 bit0（构造 inconsistent：本地=1 中央=0）。
pub fn patch_local_bit0(data: &mut [u8]) {
    let mut i = 0usize;
    while i + 4 <= data.len() {
        if &data[i..i + 4] == b"PK\x03\x04" {
            let off = i + 6;
            if off + 2 <= data.len() {
                let v = u16::from_le_bytes([data[off], data[off + 1]]);
                let nv = v | 0x0001;
                data[off..off + 2].copy_from_slice(&nv.to_le_bytes());
            }
        }
        i += 1;
    }
}

/// 最小合法 PNG（手拼）+ 尾部藏 zip 字节。
pub fn make_png_with_zip_tail(zip_bytes: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    // IHDR：len=13, "IHDR", 宽1 高1 位深8 色彩2, crc 占位
    v.extend_from_slice(&[0x00, 0x00, 0x00, 0x0D]);
    v.extend_from_slice(b"IHDR");
    v.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00,
    ]);
    v.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    // IDAT：len=4
    v.extend_from_slice(&[0x00, 0x00, 0x00, 0x04]);
    v.extend_from_slice(b"IDAT");
    v.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    v.extend_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
    // IEND
    v.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    v.extend_from_slice(b"IEND");
    v.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
    v.extend_from_slice(zip_bytes);
    v
}

/// 字节反转的 zip（"压缩包反向"形态样本）。
pub fn make_reversed_zip_bytes(zip_bytes: &[u8]) -> Vec<u8> {
    zip_bytes.iter().rev().copied().collect()
}

/// base64 编码的 zip 文本文件内容。
pub fn make_base64_zip_text(zip_bytes: &[u8]) -> String {
    base64_encode(zip_bytes)
}

/// 嵌套 zip：外层（zip crate 写侧）条目内容为内层 zip 字节。
pub fn make_nested_zip_bytes(inner_zip_bytes: &[u8]) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        w.start_file("inner.zip", opts).expect("start_file");
        w.write_all(inner_zip_bytes).expect("write_all");
        w.finish().expect("finish");
    }
    buf.into_inner()
}

/// 测试临时目录（Drop 自动清理）。
pub struct TempGuard(PathBuf);

impl TempGuard {
    /// 创建唯一临时目录。
    pub fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let d = std::env::temp_dir().join(format!(
            "misckiller_test_{}_{}_{}",
            tag,
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&d).expect("create temp dir");
        TempGuard(d)
    }

    /// 目录路径。
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// 写文件。
    pub fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, bytes).expect("write fixture");
        p
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
