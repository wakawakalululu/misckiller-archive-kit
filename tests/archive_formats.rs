//! ZIP/RAR/7z 统一识别、密码验证与安全限额解包测试。
//!
//! fixture 全部在测试运行时由 Rust 生成；本地禁止编译，CI 使用 Rust 1.93+
//! 运行 `cargo test --test archive_formats`。

#[path = "../src/archive.rs"]
mod archive;
#[path = "../src/limits.rs"]
mod limits;
#[path = "../src/rar.rs"]
mod rar;
#[path = "../src/sevenz.rs"]
mod sevenz;

mod common;

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use archive::{ArchiveKind, EntryPassword, UnwrapLimits, UnwrapState};
use common::{build_zip_bytes, TempGuard, ZipEntrySpec};
use misckiller_archive_kit::crack::ZipCryptoKeys;
use sevenz_rust2::encoder_options::AesEncoderOptions;
use sevenz_rust2::{ArchiveEntry, ArchiveWriter, EncoderMethod, Password};

// 集成测试通过 #[path] 包含源模块，并在测试 crate 根提供与库入口相同的错误契约。
#[derive(Debug, thiserror::Error)]
enum KitError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("zip error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("{0}")]
    Other(String),
}

impl KitError {
    fn msg(value: impl Into<String>) -> Self {
        Self::Other(value.into())
    }
}

type KitResult<T> = Result<T, KitError>;

fn write_fixture(temp: &TempGuard, name: &str, bytes: &[u8]) -> PathBuf {
    temp.write(name, bytes)
}

fn rar_bytes(
    version: rars::ArchiveVersion,
    entries: &[(&str, &[u8])],
    password: Option<&str>,
) -> Vec<u8> {
    let mut builder = rars::Builder::new(version);
    for (name, data) in entries {
        builder
            .add_bytes((*name).as_bytes().to_vec(), data.to_vec(), None, None)
            .unwrap();
    }
    let builder = builder.password(password.map(|value| value.as_bytes().to_vec()));
    builder.to_bytes().unwrap()
}

fn mixed_rar_bytes() -> Vec<u8> {
    let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar50);
    builder
        .add_bytes(b"one.txt".to_vec(), b"one".to_vec(), None, None)
        .unwrap();
    builder
        .add_bytes(b"two.txt".to_vec(), b"two".to_vec(), None, None)
        .unwrap();
    builder
        .set_entry_encryption_by_id(0, Some(b"first".to_vec()), None)
        .unwrap();
    builder
        .set_entry_encryption_by_id(1, Some(b"second".to_vec()), None)
        .unwrap();
    builder.to_bytes().unwrap()
}

fn partially_encrypted_rar_bytes() -> Vec<u8> {
    let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar50);
    builder
        .add_bytes(b"plain.txt".to_vec(), b"plain".to_vec(), None, None)
        .unwrap();
    builder
        .add_bytes(b"secret.txt".to_vec(), b"secret".to_vec(), None, None)
        .unwrap();
    builder
        .set_entry_encryption_by_id(1, Some(b"rar-secret".to_vec()), None)
        .unwrap();
    builder.to_bytes().unwrap()
}

fn sevenz_bytes(entries: &[ArchiveEntry], encrypt_header: bool) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.set_encrypt_header(encrypt_header);
    for entry in entries {
        let data = if entry.has_stream {
            Some(b"seven-data".to_vec())
        } else {
            None
        };
        writer
            .push_archive_entry(entry.clone(), data.map(Cursor::new))
            .unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn encrypted_sevenz_bytes(header_encrypted: bool) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.set_content_methods(vec![
        AesEncoderOptions::new(Password::new("seven-secret")).into(),
        EncoderMethod::LZMA2.into(),
    ]);
    writer.set_encrypt_header(header_encrypted);
    writer
        .push_archive_entry(
            ArchiveEntry::new_file("flag.txt"),
            Some(Cursor::new(b"seven-data".to_vec())),
        )
        .unwrap();
    writer.finish().unwrap().into_inner()
}

fn encrypted_sevenz_symlink_bytes() -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.set_content_methods(vec![
        AesEncoderOptions::new(Password::new("seven-secret")).into(),
        EncoderMethod::LZMA2.into(),
    ]);
    // 测试目标是“头部可见、内容加密、无密码时跳过”，须显式关闭头部加密。
    writer.set_encrypt_header(false);
    let mut link = ArchiveEntry::new_file("link");
    link.has_windows_attributes = true;
    link.windows_attributes = 0x8000 | (0o120777_u32 << 16);
    writer
        .push_archive_entry(link, Some(Cursor::new(b"seven-data".to_vec())))
        .unwrap();
    writer.finish().unwrap().into_inner()
}

fn assert_unsupported(error: impl std::fmt::Display) {
    assert!(error.to_string().starts_with("unsupported:"), "{error}");
}

fn set_zip_host_system(bytes: &mut [u8], system: zip::System) {
    let host = match system {
        zip::System::Unix => 3,
        _ => 0,
    };
    let mut offset = 0;
    while offset + 6 <= bytes.len() {
        if &bytes[offset..offset + 4] == b"PK\x01\x02" {
            bytes[offset + 5] = host;
        }
        offset += 1;
    }
}

fn zip_header_collision_password(cipher: &[u8], correct: &str) -> String {
    let target_check = {
        let mut keys = ZipCryptoKeys::new(correct.as_bytes());
        let mut check = 0;
        for (index, &byte) in cipher.iter().take(12).enumerate() {
            let plain = byte ^ keys.decrypt_byte();
            keys.update(plain);
            if index == 11 {
                check = plain;
            }
        }
        check
    };
    for value in 0..100_000u32 {
        let candidate = format!("zip-header-collision-{value}");
        let mut keys = ZipCryptoKeys::new(candidate.as_bytes());
        let mut check = 0;
        for (index, &byte) in cipher.iter().take(12).enumerate() {
            let plain = byte ^ keys.decrypt_byte();
            keys.update(plain);
            if index == 11 {
                check = plain;
            }
        }
        if check == target_check {
            return candidate;
        }
    }
    panic!("failed to construct a ZipCrypto header-check collision");
}

fn invalidate_zip_utf8_name(bytes: &mut [u8]) {
    let mut offset = 0;
    while offset + 47 <= bytes.len() {
        if &bytes[offset..offset + 4] == b"PK\x03\x04" {
            let flags = u16::from_le_bytes([bytes[offset + 6], bytes[offset + 7]]);
            bytes[offset + 6..offset + 8].copy_from_slice(&(flags | 0x0800).to_le_bytes());
            let name_len = u16::from_le_bytes([bytes[offset + 26], bytes[offset + 27]]);
            if name_len != 0 {
                bytes[offset + 30] = 0xff;
            }
        } else if &bytes[offset..offset + 4] == b"PK\x01\x02" {
            let flags = u16::from_le_bytes([bytes[offset + 8], bytes[offset + 9]]);
            bytes[offset + 8..offset + 10].copy_from_slice(&(flags | 0x0800).to_le_bytes());
            let name_len = u16::from_le_bytes([bytes[offset + 28], bytes[offset + 29]]);
            if name_len != 0 {
                bytes[offset + 46] = 0xff;
            }
        }
        offset += 1;
    }
}

fn read_rar5_vint(bytes: &[u8], offset: &mut usize) -> u64 {
    let mut value = 0u64;
    let mut shift = 0;
    for _ in 0..10 {
        let byte = bytes[*offset];
        *offset += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
        shift += 7;
    }
    panic!("invalid RAR5 vint in generated fixture");
}

/// rars 0.13.1 的 Builder 拒绝危险名称，因此先生成合法 RAR5，再按
/// RAR5 块结构同长度改写文件名并重算该块 CRC，模拟外部恶意归档。
fn patch_rar5_name(bytes: &mut [u8], original: &[u8], replacement: &[u8]) {
    assert_eq!(original.len(), replacement.len());
    assert_eq!(&bytes[..8], b"Rar!\x1a\x07\x01\x00");

    let mut block_start = 8;
    loop {
        assert!(block_start + 4 <= bytes.len(), "truncated RAR5 header");
        let mut cursor = block_start + 4;
        let header_size = read_rar5_vint(bytes, &mut cursor);
        let header_size = usize::try_from(header_size).unwrap();
        let header_end = cursor.checked_add(header_size).unwrap();
        assert!(header_end <= bytes.len(), "RAR5 header exceeds fixture");

        let header_type = read_rar5_vint(bytes, &mut cursor);
        let flags = read_rar5_vint(bytes, &mut cursor);
        if flags & 0x0001 != 0 {
            read_rar5_vint(bytes, &mut cursor);
        }
        let data_size = if flags & 0x0002 != 0 {
            read_rar5_vint(bytes, &mut cursor)
        } else {
            0
        };

        if let Some(relative_name) = bytes[block_start + 4..header_end]
            .windows(original.len())
            .position(|window| window == original)
        {
            let name_start = block_start + 4 + relative_name;
            bytes[name_start..name_start + replacement.len()].copy_from_slice(replacement);
            let crc = misckiller_archive_kit::crack::crc32(&bytes[block_start + 4..header_end]);
            bytes[block_start..block_start + 4].copy_from_slice(&crc.to_le_bytes());
            return;
        }

        if header_type == 5 {
            break;
        }
        let data_size = usize::try_from(data_size).unwrap();
        block_start = header_end.checked_add(data_size).unwrap();
    }
    panic!(
        "generated RAR5 fixture did not contain {:?}",
        String::from_utf8_lossy(original)
    );
}

fn rar5_traversal_bytes() -> Vec<u8> {
    let mut bytes = rar_bytes(rars::ArchiveVersion::Rar50, &[("safe.txt", b"bad")], None);
    patch_rar5_name(&mut bytes, b"safe.txt", b"../x.txt");
    bytes
}

#[test]
fn detection_prefers_magic_over_extension() {
    let temp = TempGuard::new("detect");
    let zip = write_fixture(&temp, "actually.rar", &build_zip_bytes(&[]));
    assert_eq!(archive::detect_archive(&zip).unwrap(), ArchiveKind::Zip);

    let rar = write_fixture(
        &temp,
        "actually.zip",
        &rar_bytes(rars::ArchiveVersion::Rar40, &[("flag", b"rar")], None),
    );
    assert_eq!(archive::detect_archive(&rar).unwrap(), ArchiveKind::Rar);

    let seven = write_fixture(&temp, "actually.bin", &sevenz_bytes(&[], false));
    assert_eq!(
        archive::detect_archive(&seven).unwrap(),
        ArchiveKind::SevenZ
    );

    let fallback = write_fixture(&temp, "not-really.zip", b"not an archive");
    assert_eq!(
        archive::detect_archive(&fallback).unwrap(),
        ArchiveKind::Zip
    );
    assert!(archive::unwrap_archive(
        &fallback,
        &temp.path().join("invalid-out"),
        &[],
        &mut UnwrapState::default(),
    )
    .is_err());

    let unknown = write_fixture(&temp, "unknown.bin", b"not an archive");
    assert_eq!(
        archive::detect_archive(&unknown).unwrap(),
        ArchiveKind::Other
    );
}

#[test]
fn detection_uses_extension_only_when_magic_is_absent() {
    let temp = TempGuard::new("extension");
    for (name, expected) in [
        ("sample.ZIP", ArchiveKind::Zip),
        ("sample.RAR", ArchiveKind::Rar),
        ("sample.7Z", ArchiveKind::SevenZ),
    ] {
        let path = write_fixture(&temp, name, b"");
        assert_eq!(archive::detect_archive(&path).unwrap(), expected);
    }
}

#[test]
fn limits_reserve_without_mutation_and_account_marks_truncation() {
    let defaults = UnwrapLimits::default();
    assert_eq!(defaults.max_depth, 8);
    assert_eq!(defaults.max_total_bytes, 512 * 1024 * 1024);
    assert_eq!(defaults.max_entries, 10_000);
    let limits = UnwrapLimits {
        max_total_bytes: 5,
        max_entries: 1,
        ..defaults
    };
    let mut state = UnwrapState::default();
    state.reserve(5, 1, &limits).unwrap();
    assert_eq!((state.total_bytes, state.total_entries), (0, 0));
    assert!(state.reserve(6, 1, &limits).is_err());
    assert!(state.truncated);
    assert!(state.reserve(u64::MAX, 1, &limits).is_err());

    let mut overflow = UnwrapState {
        total_bytes: u64::MAX,
        ..UnwrapState::default()
    };
    assert!(overflow.account(1, 0, &limits).is_err());
    assert!(overflow.truncated);
    assert_eq!(overflow.total_bytes, u64::MAX);

    let mut state = UnwrapState::default();
    state.account(5, 1, &limits).unwrap();
    assert!(state.account(1, 0, &limits).is_err());
    assert_eq!(state.total_bytes, 6);
    assert!(state.truncated);
    assert!(state.account(0, 0, &limits).is_err());
    assert_eq!((state.total_bytes, state.total_entries), (6, 1));
}

#[test]
fn zip_extracts_different_entry_passwords_and_skips_symlink() {
    let temp = TempGuard::new("zip-mixed");
    let bytes = build_zip_bytes(&[
        ZipEntrySpec::encrypted("one.txt", b"one", "first"),
        ZipEntrySpec::encrypted("two.txt", b"two", "second"),
        ZipEntrySpec::symlink("link", "/etc/passwd"),
    ]);
    let path = write_fixture(&temp, "mixed.zip", &bytes);
    let dest = temp.path().join("out");
    let passwords = vec![
        EntryPassword::Entry {
            name: "one.txt".into(),
            password: "first".into(),
        },
        EntryPassword::Entry {
            name: "two.txt".into(),
            password: "second".into(),
        },
    ];
    let mut state = UnwrapState::default();
    let report = archive::unwrap_archive(&path, &dest, &passwords, &mut state).unwrap();
    assert_eq!(fs::read(dest.join("one.txt")).unwrap(), b"one");
    assert_eq!(fs::read(dest.join("two.txt")).unwrap(), b"two");
    assert_eq!(state.skipped_symlinks, 1);
    assert_eq!(report.extracted_entries, 2);
    assert_eq!(state.total_bytes, 6);
}

#[test]
fn archive_root_directory_entries_are_allowed() {
    let temp = TempGuard::new("zip-root");
    let path = write_fixture(
        &temp,
        "root.zip",
        &build_zip_bytes(&[ZipEntrySpec::stored("./", b"")]),
    );
    let dest = temp.path().join("out");
    let mut state = UnwrapState::default();
    archive::unwrap_archive(&path, &dest, &[], &mut state).unwrap();
    assert!(dest.is_dir());
    assert_eq!(state.total_entries, 1);

    for name in [".", "./", ".\\"] {
        assert!(archive::safe_relative_path(name)
            .unwrap()
            .as_os_str()
            .is_empty());
    }

    let temp = TempGuard::new("seven-root");
    let mut root = ArchiveEntry::new_file(".");
    root.is_directory = true;
    root.has_stream = false;
    let path = write_fixture(&temp, "root.7z", &sevenz_bytes(&[root], false));
    let dest = temp.path().join("out");
    let mut state = UnwrapState::default();
    sevenz::extract(&path, &dest, None, &mut state).unwrap();
    assert!(dest.is_dir());
    assert_eq!(state.total_entries, 1);
}

#[test]
fn zip_rejects_traversal_absolute_and_drive_paths() {
    for name in [
        "../escape.txt",
        "/absolute.txt",
        "C:/drive.txt",
        "..\\windows.txt",
        "NUL.txt",
        "NUL .txt",
        "COM¹.txt",
        "LPT²",
        "folder./file.txt",
    ] {
        let temp = TempGuard::new("zip-path");
        let bytes = build_zip_bytes(&[ZipEntrySpec::stored(name, b"bad")]);
        let path = write_fixture(&temp, "unsafe.zip", &bytes);
        let result = archive::unwrap_archive(
            &path,
            &temp.path().join("out"),
            &[],
            &mut UnwrapState::default(),
        );
        assert!(result.is_err(), "accepted unsafe path {name}");
        assert!(!temp.path().join("escape.txt").exists());
    }
}

#[test]
fn zip_rejects_unsafe_symlink_names_instead_of_skipping_them() {
    for name in ["../link", "/link", "C:/link"] {
        let temp = TempGuard::new("zip-unsafe-link");
        let path = write_fixture(
            &temp,
            "unsafe-link.zip",
            &build_zip_bytes(&[ZipEntrySpec::symlink(name, "/etc/passwd")]),
        );
        let mut state = UnwrapState::default();
        let error =
            archive::unwrap_archive(&path, &temp.path().join("out"), &[], &mut state).unwrap_err();
        assert!(error.to_string().contains("unsafe archive path"), "{error}");
        assert_eq!(state.skipped_symlinks, 0);
        assert!(!temp.path().join("out").exists());
    }
}

#[test]
fn zip_invalid_utf8_name_is_not_misreported_as_encryption() {
    let temp = TempGuard::new("zip-name");
    let mut bytes = build_zip_bytes(&[ZipEntrySpec::stored("a", b"data")]);
    invalidate_zip_utf8_name(&mut bytes);
    let path = write_fixture(&temp, "invalid-name.zip", &bytes);
    // zip 9.x 对 bit11 + 非法 UTF-8 名称回退 OEM 解码而不是返回错误；
    // 契约重点是名称问题绝不误报为加密/密码问题。
    let report = archive::unwrap_archive(
        &path,
        &temp.path().join("out"),
        &[],
        &mut UnwrapState::default(),
    )
    .expect("回退解码后应正常解包");
    assert_eq!(report.password_results.len(), 1);
    assert_eq!(
        report.password_results[0].status,
        archive::EntryPasswordStatus::Plaintext
    );
}

#[test]
fn zip_rejects_unix_and_dos_special_files() {
    for (name, mode, system, attributes) in [
        ("fifo", Some(0o010644), zip::System::Unix, 0),
        ("device", None, zip::System::Dos, 0x40),
    ] {
        let temp = TempGuard::new("zip-special");
        let mut entry = ZipEntrySpec::stored(name, b"");
        entry.external_attr = attributes | mode.unwrap_or(0) << 16;
        let mut bytes = build_zip_bytes(&[entry]);
        set_zip_host_system(&mut bytes, system);
        let path = write_fixture(&temp, "special.zip", &bytes);
        assert_unsupported(
            archive::unwrap_archive(
                &path,
                &temp.path().join("out"),
                &[],
                &mut UnwrapState::default(),
            )
            .unwrap_err(),
        );
        assert!(!temp.path().join("out").join(name).exists());
    }
}

#[test]
fn shared_limits_accumulate_across_zip_and_sevenz() {
    let temp = TempGuard::new("shared-limit");
    let zip = write_fixture(
        &temp,
        "a.zip",
        &build_zip_bytes(&[ZipEntrySpec::stored("a", b"1234")]),
    );
    let seven = write_fixture(
        &temp,
        "b.7z",
        &sevenz_bytes(&[ArchiveEntry::new_file("b")], false),
    );
    let limits = UnwrapLimits {
        max_total_bytes: 13,
        max_entries: 8,
        ..UnwrapLimits::default()
    };
    let mut state = UnwrapState::default();
    archive::unwrap_archive_with_limits(
        &zip,
        &temp.path().join("zip-out"),
        &[],
        &mut state,
        &limits,
    )
    .unwrap();
    let result = archive::unwrap_archive_with_limits(
        &seven,
        &temp.path().join("seven-out"),
        &[],
        &mut state,
        &limits,
    );
    assert!(result.is_err());
    assert!(state.truncated);
    assert_eq!(state.total_bytes, 4);
}

#[test]
fn zip_password_verification_limit_marks_shared_state_truncated() {
    let temp = TempGuard::new("zip-candidate-limit");
    let limits = UnwrapLimits {
        max_total_bytes: 4,
        max_entries: 8,
        ..UnwrapLimits::default()
    };
    let mut state = UnwrapState::default();
    let plain = write_fixture(
        &temp,
        "plain.zip",
        &build_zip_bytes(&[ZipEntrySpec::stored("a", b"1234")]),
    );
    archive::unwrap_archive_with_limits(
        &plain,
        &temp.path().join("plain-out"),
        &[],
        &mut state,
        &limits,
    )
    .unwrap();

    let encrypted = write_fixture(
        &temp,
        "encrypted.zip",
        &build_zip_bytes(&[ZipEntrySpec::encrypted("b", b"5678", "secret")]),
    );
    let result = archive::unwrap_archive_with_limits(
        &encrypted,
        &temp.path().join("encrypted-out"),
        &[EntryPassword::Archive("secret".into())],
        &mut state,
        &limits,
    );
    assert!(result.is_err());
    assert!(state.truncated);
    assert_eq!(state.total_bytes, 4);
}

#[test]
fn zip_corrupt_encrypted_entry_is_not_reported_as_missing_password() {
    let temp = TempGuard::new("zip-corrupt-encrypted");
    let mut bytes = build_zip_bytes(&[ZipEntrySpec::encrypted("secret", b"payload", "secret")]);
    let name_len = u16::from_le_bytes([bytes[26], bytes[27]]) as usize;
    let extra_len = u16::from_le_bytes([bytes[28], bytes[29]]) as usize;
    let data_start = 30 + name_len + extra_len;
    let data_len = u32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]) as usize;
    assert!(data_len > 0);
    let last = data_start + data_len - 1;
    bytes[last] ^= 0x01;
    let path = write_fixture(&temp, "corrupt.zip", &bytes);

    let error = archive::unwrap_archive(
        &path,
        &temp.path().join("out"),
        &[EntryPassword::Archive("secret".into())],
        &mut UnwrapState::default(),
    )
    .unwrap_err();
    assert!(!error.to_string().contains("无可用密码"), "{error}");
    assert!(!temp.path().join("out/secret").exists());

    let dict = temp.path().join("dict.txt");
    fs::write(&dict, "secret\n").unwrap();
    // crack_archive 与内建字典合并：内建候选几乎必然存在被校验字节拒绝者，
    // 而真密码+损坏数据与校验字节假阳性在 crate 层面逐候选不可区分（均为
    // 校验字节通过 + 流尾 CRC 失败），聚合规则按未找到处理。可实现的契约是：
    // 损坏数据不得被误报为已破解；authoritative 密码下的升级已由上方
    // unwrap 路径覆盖。
    let result = archive::crack_archive(&path, Some(&dict), 1).unwrap();
    assert_eq!(
        result.entries[0].status,
        archive::EntryPasswordStatus::NotFound
    );
    assert_eq!(result.archive_password, None);
}

#[test]
fn zip_candidate_header_collision_does_not_hide_the_correct_password() {
    let temp = TempGuard::new("zip-header-collision");
    let correct = "correct-password-7f3c9a";
    let spec = ZipEntrySpec::encrypted("secret", b"payload", correct);
    let collision = zip_header_collision_password(&spec.data, correct);
    assert_ne!(collision, correct);
    let path = write_fixture(&temp, "collision.zip", &build_zip_bytes(&[spec]));

    let dest = temp.path().join("out");
    let mut state = UnwrapState::default();
    archive::unwrap_archive(
        &path,
        &dest,
        &[
            EntryPassword::Archive(collision.clone()),
            EntryPassword::Archive(correct.into()),
        ],
        &mut state,
    )
    .unwrap();
    assert_eq!(fs::read(dest.join("secret")).unwrap(), b"payload");

    let dict = temp.path().join("dict.txt");
    fs::write(&dict, format!("{collision}\n{correct}\n")).unwrap();
    let result = archive::crack_archive(&path, Some(&dict), 2).unwrap();
    assert_eq!(result.archive_password.as_deref(), Some(correct));
}

#[test]
fn zip_shared_budget_stops_before_second_entry_output() {
    let temp = TempGuard::new("zip-candidate-budget");
    let limits = UnwrapLimits {
        max_total_bytes: 4,
        max_entries: 8,
        ..UnwrapLimits::default()
    };
    let path = write_fixture(
        &temp,
        "mixed.zip",
        &build_zip_bytes(&[
            ZipEntrySpec::stored("plain", b"1234"),
            ZipEntrySpec::encrypted("secret", b"5678", "secret"),
        ]),
    );
    let mut state = UnwrapState::default();
    let result = archive::unwrap_archive_with_limits(
        &path,
        &temp.path().join("out"),
        &[EntryPassword::Archive("secret".into())],
        &mut state,
        &limits,
    );
    assert!(result.is_err());
    assert!(state.truncated);
    assert_eq!(state.total_bytes, 4);
    assert!(!temp.path().join("out/secret").exists());
}

#[test]
fn rar4_and_rar5_plain_archives_inspect_and_extract() {
    for version in [rars::ArchiveVersion::Rar40, rars::ArchiveVersion::Rar50] {
        let temp = TempGuard::new("rar-plain");
        let path = write_fixture(
            &temp,
            "plain.rar",
            &rar_bytes(version, &[("flag.txt", b"rar-data")], None),
        );
        let info = rar::inspect(&path).unwrap();
        assert_eq!(info.entries.len(), 1);
        assert!(!info.encrypted_entries);
        assert!(!info.header_encrypted);
        let dest = temp.path().join("out");
        rar::extract(&path, &dest, None, &mut UnwrapState::default()).unwrap();
        assert_eq!(fs::read(dest.join("flag.txt")).unwrap(), b"rar-data");
    }
}

#[test]
fn empty_rar5_inspection_uses_archive_family_not_first_member() {
    let temp = TempGuard::new("rar-empty-family");
    let path = write_fixture(
        &temp,
        "empty.rar",
        &rar_bytes(rars::ArchiveVersion::Rar50, &[], None),
    );
    let info = rar::inspect(&path).unwrap();
    assert!(info.entries.is_empty());
    assert_eq!(info.family, rar::RarFamily::Rar5);
}

#[test]
fn rar_password_validation_uses_real_decode() {
    for version in [rars::ArchiveVersion::Rar40, rars::ArchiveVersion::Rar50] {
        let temp = TempGuard::new("rar-password");
        let path = write_fixture(
            &temp,
            "encrypted.rar",
            &rar_bytes(version, &[("flag.txt", b"rar-data")], Some("rar-secret")),
        );
        assert!(!rar::try_password(&path, "wrong").unwrap());
        assert!(rar::try_password(&path, "rar-secret").unwrap());
        let dest = temp.path().join("out");
        assert!(rar::extract(&path, &dest, Some("wrong"), &mut UnwrapState::default(),).is_err());
        assert!(!dest.exists(), "错误密码不应创建空输出目录或文件");
        rar::extract(
            &path,
            &dest,
            Some("rar-secret"),
            &mut UnwrapState::default(),
        )
        .unwrap();
        assert_eq!(fs::read(dest.join("flag.txt")).unwrap(), b"rar-data");
    }
}

#[test]
fn rar_password_validation_enforces_default_entry_budget() {
    let temp = TempGuard::new("rar-candidate-entry-limit");
    let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar50);
    for index in 0..10_001 {
        builder
            .add_bytes(
                format!("entry-{index}").into_bytes(),
                Vec::new(),
                None,
                None,
            )
            .unwrap();
    }
    let builder = builder.password(Some(b"secret".to_vec()));
    let path = write_fixture(&temp, "many.rar", &builder.to_bytes().unwrap());

    // 错误密码在 open_archive 阶段即被 rars 判定失败并短路为 Ok(false)，
    // 只有正确密码才会走完条目预算检查；预算契约在正确密码下验证。
    let error = rar::try_password(&path, "secret").unwrap_err();
    assert!(error.to_string().starts_with("limit exceeded:"), "{error}");
    let error = rar::try_entry_password(&path, 10_000, "wrong").unwrap_err();
    assert!(error.to_string().starts_with("limit exceeded:"), "{error}");
}

#[test]
fn rar_header_encryption_is_explicitly_unsupported_for_inspection() {
    let temp = TempGuard::new("rar-header");
    let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar50);
    builder
        .add_bytes(b"flag.txt".to_vec(), b"rar-data".to_vec(), None, None)
        .unwrap();
    let builder = builder
        .password(Some(b"rar-secret".to_vec()))
        .header_encryption(true);
    let path = write_fixture(&temp, "header.rar", &builder.to_bytes().unwrap());
    assert_unsupported(rar::inspect(&path).unwrap_err());
    assert!(rar::try_password(&path, "rar-secret").unwrap());
    assert_unsupported(
        rar::extract(
            &path,
            &temp.path().join("out"),
            Some("rar-secret"),
            &mut UnwrapState::default(),
        )
        .unwrap_err(),
    );
}

#[test]
fn rar_supports_different_passwords_per_entry() {
    let temp = TempGuard::new("rar-mixed");
    let path = write_fixture(&temp, "mixed.rar", &mixed_rar_bytes());
    let info = rar::inspect(&path).unwrap();
    assert!(!info.solid, "逐条目不同密码 fixture 必须是非 solid RAR");
    let dest = temp.path().join("out");
    let passwords = vec![
        EntryPassword::Entry {
            name: "one.txt".into(),
            password: "first".into(),
        },
        EntryPassword::Entry {
            name: "two.txt".into(),
            password: "second".into(),
        },
    ];
    archive::unwrap_archive(&path, &dest, &passwords, &mut UnwrapState::default()).unwrap();
    assert_eq!(fs::read(dest.join("one.txt")).unwrap(), b"one");
    assert_eq!(fs::read(dest.join("two.txt")).unwrap(), b"two");
}

#[test]
fn rar_skips_whole_archive_when_one_encrypted_entry_has_no_password() {
    let temp = TempGuard::new("rar-missing-one");
    let path = write_fixture(&temp, "partial.rar", &partially_encrypted_rar_bytes());
    let dest = temp.path().join("out");
    let mut state = UnwrapState::default();
    let report = archive::unwrap_archive(&path, &dest, &[], &mut state).unwrap();
    assert_eq!(report.extracted_entries, 0);
    assert_eq!(state.skipped_encrypted, 1);
    assert!(report
        .warnings
        .iter()
        .any(|value| value.contains("跳过整个归档")));
    assert!(!dest.join("plain.txt").exists());
}

#[test]
fn rar_rejects_traversal_and_skips_unix_symlink() {
    let temp = TempGuard::new("rar-path");
    let path = write_fixture(&temp, "unsafe.rar", &rar5_traversal_bytes());
    let error = rar::extract(
        &path,
        &temp.path().join("out"),
        None,
        &mut UnwrapState::default(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("unsafe archive path"), "{error}");
    assert!(!temp.path().join("escape.txt").exists());

    let temp = TempGuard::new("rar-link");
    let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar50);
    builder
        .add_unix_symlink(
            b"link".to_vec(),
            b"/etc/passwd".to_vec(),
            false,
            None,
            Some(0o120777),
        )
        .unwrap();
    let path = write_fixture(&temp, "link.rar", &builder.to_bytes().unwrap());
    let mut state = UnwrapState::default();
    rar::extract(&path, &temp.path().join("out"), None, &mut state).unwrap();
    assert_eq!(state.skipped_symlinks, 1);
    assert!(!temp.path().join("out/link").exists());
}

#[test]
fn rar_rejects_unsafe_symlink_names_instead_of_skipping_them() {
    let temp = TempGuard::new("rar-unsafe-link");
    let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar50);
    builder
        .add_unix_symlink(
            b"link1".to_vec(),
            b"/etc/passwd".to_vec(),
            false,
            None,
            Some(0o120777),
        )
        .unwrap();
    let mut bytes = builder.to_bytes().unwrap();
    patch_rar5_name(&mut bytes, b"link1", b"../xx");
    let path = write_fixture(&temp, "unsafe-link.rar", &bytes);
    let mut state = UnwrapState::default();
    let error = rar::extract(&path, &temp.path().join("out"), None, &mut state).unwrap_err();
    assert!(error.to_string().contains("unsafe archive path"), "{error}");
    assert_eq!(state.skipped_symlinks, 0);
    assert!(!temp.path().join("out").exists());
}

#[test]
fn rar_rejects_duplicate_names_before_extraction() {
    let temp = TempGuard::new("rar-duplicate");
    // `allow_duplicate_names` 必须在添加重复条目前设置。
    let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar50).allow_duplicate_names(true);
    builder
        .add_bytes(b"same.txt".to_vec(), b"first".to_vec(), None, None)
        .unwrap();
    builder
        .add_bytes(b"same.txt".to_vec(), b"second".to_vec(), None, None)
        .unwrap();
    let path = write_fixture(&temp, "duplicate.rar", &builder.to_bytes().unwrap());

    let info = rar::inspect(&path).unwrap();
    assert_eq!(info.entries.len(), 2);
    let error = rar::extract(
        &path,
        &temp.path().join("out"),
        None,
        &mut UnwrapState::default(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("rar-duplicate-name"), "{error}");
    assert!(!temp.path().join("out/same.txt").exists());
}

#[test]
fn rar_rejects_non_utf8_names_instead_of_using_lossy_display_names() {
    let temp = TempGuard::new("rar-name");
    let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar40);
    builder
        .add_bytes(b"bad-\xff.txt".to_vec(), b"data".to_vec(), None, None)
        .unwrap();
    let path = write_fixture(&temp, "name.rar", &builder.to_bytes().unwrap());

    assert_unsupported(rar::inspect(&path).unwrap_err());
    let error = rar::extract(
        &path,
        &temp.path().join("out"),
        None,
        &mut UnwrapState::default(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("rar-entry-name"), "{error}");
    assert!(!temp.path().join("out").exists());
}

#[test]
fn rar4_unicode_name_is_used_for_output_while_callback_matches_raw_name() {
    let temp = TempGuard::new("rar-unicode-name");
    let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar40);
    // rars 0.13.1 要求 unicode 记录解码结果与条目名一致（validate_unicode_name），
    // 因此条目名即 UTF-8 目标名，legacy 名与 unicode 记录同源。
    builder
        .add_bytes(
            "flag-✓.txt".as_bytes().to_vec(),
            b"unicode-data".to_vec(),
            None,
            None,
        )
        .unwrap();
    builder
        .set_legacy_unicode_name_by_id(0, "flag-✓.txt".as_bytes().to_vec())
        .unwrap();
    let path = write_fixture(&temp, "unicode.rar", &builder.to_bytes().unwrap());

    let info = rar::inspect(&path).unwrap();
    assert_eq!(info.entries[0].name, "flag-✓.txt");
    let dest = temp.path().join("out");
    rar::extract(&path, &dest, None, &mut UnwrapState::default()).unwrap();
    assert_eq!(fs::read(dest.join("flag-✓.txt")).unwrap(), b"unicode-data");
    assert!(!dest.join("legacy.txt").exists());
}

#[test]
fn rar_special_file_attributes_use_family_specific_host_numbering() {
    for version in [rars::ArchiveVersion::Rar40, rars::ArchiveVersion::Rar50] {
        let bytes = rar_bytes(version, &[("entry", b"data")], None);
        let archive = rars::ArchiveReader::read_reader_with_options(
            Cursor::new(bytes),
            rars::ArchiveReadOptions::new(),
        )
        .unwrap();
        let mut member = archive.members().next().unwrap().clone();

        if version == rars::ArchiveVersion::Rar40 {
            // RAR4 host 1 是 OS/2，属性按 DOS 解释；0x400 是设备属性。
            member.meta.host_os = Some(1);
            member.meta.file_attr = 0x400;
        } else {
            // RAR5 host 1 才是 Unix；FIFO 模式必须拒绝。
            member.meta.host_os = Some(1);
            member.meta.file_attr = 0o010644;
        }
        assert_unsupported(rar::reject_special_attributes(&member, "entry").unwrap_err());

        member.meta.file_attr = if version == rars::ArchiveVersion::Rar40 {
            0x20 // 普通 DOS archive 属性
        } else {
            0o100644
        };
        rar::reject_special_attributes(&member, "entry").unwrap();
    }
}

#[test]
fn rar_rejects_solid_archives_with_different_entry_passwords() {
    let temp = TempGuard::new("rar-solid-mixed");
    let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar50).solid(true);
    builder
        .add_bytes(b"one.txt".to_vec(), b"one".to_vec(), None, None)
        .unwrap();
    builder
        .add_bytes(b"two.txt".to_vec(), b"two".to_vec(), None, None)
        .unwrap();
    builder
        .set_entry_encryption_by_id(0, Some(b"first".to_vec()), None)
        .unwrap();
    builder
        .set_entry_encryption_by_id(1, Some(b"second".to_vec()), None)
        .unwrap();
    let path = write_fixture(&temp, "solid.rar", &builder.to_bytes().unwrap());
    let passwords = vec![
        EntryPassword::Entry {
            name: "one.txt".into(),
            password: "first".into(),
        },
        EntryPassword::Entry {
            name: "two.txt".into(),
            password: "second".into(),
        },
    ];
    let error = archive::unwrap_archive(
        &path,
        &temp.path().join("out"),
        &passwords,
        &mut UnwrapState::default(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("rar-solid-per-entry-password"));
    assert_unsupported(error);
    assert!(!temp.path().join("out").exists());
}

#[test]
fn rar_solid_plaintext_after_encrypted_member_reuses_chain_password() {
    let temp = TempGuard::new("rar-solid-plain-after-encrypted");
    let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar50).solid(true);
    builder
        .add_bytes(b"secret.txt".to_vec(), b"secret".to_vec(), None, None)
        .unwrap();
    builder
        .add_bytes(b"plain.txt".to_vec(), b"plain".to_vec(), None, None)
        .unwrap();
    builder
        .set_entry_encryption_by_id(0, Some(b"same-password".to_vec()), None)
        .unwrap();
    let path = write_fixture(&temp, "solid.rar", &builder.to_bytes().unwrap());
    assert!(rar::inspect(&path).unwrap().solid);

    let dest = temp.path().join("out");
    archive::unwrap_archive(
        &path,
        &dest,
        &[EntryPassword::Entry {
            name: "secret.txt".into(),
            password: "same-password".into(),
        }],
        &mut UnwrapState::default(),
    )
    .unwrap();
    assert_eq!(fs::read(dest.join("secret.txt")).unwrap(), b"secret");
    assert_eq!(fs::read(dest.join("plain.txt")).unwrap(), b"plain");
}

#[test]
fn rar_extract_rejects_unix_special_files() {
    for version in [rars::ArchiveVersion::Rar40, rars::ArchiveVersion::Rar50] {
        let temp = TempGuard::new("rar-special");
        let mut builder = rars::Builder::new(version);
        builder
            .add_bytes(b"fifo".to_vec(), b"data".to_vec(), None, Some(0o010644))
            .unwrap();
        let path = write_fixture(&temp, "special.rar", &builder.to_bytes().unwrap());
        assert_unsupported(
            rar::extract(
                &path,
                &temp.path().join("out"),
                None,
                &mut UnwrapState::default(),
            )
            .unwrap_err(),
        );
        assert!(!temp.path().join("out/fifo").exists());
    }
}

#[test]
fn rar_multivolume_is_rejected_without_sibling_autodiscovery() {
    let temp = TempGuard::new("rar-volume");
    let mut builder = rars::Builder::new(rars::ArchiveVersion::Rar50);
    builder
        .add_bytes(b"large.txt".to_vec(), vec![7u8; 300_000], None, None)
        .unwrap();
    let volumes = builder
        .store(true)
        .volume_size(Some(64 * 1024))
        .build_volumes(None)
        .unwrap();
    assert!(volumes.len() > 1, "expected a split, got {}", volumes.len());
    let path = write_fixture(&temp, "set.rar", &volumes[0]);
    assert_unsupported(rar::inspect(&path).unwrap_err());
}

#[test]
fn sevenz_plain_archive_inspects_and_extracts() {
    let temp = TempGuard::new("seven-plain");
    let path = write_fixture(
        &temp,
        "plain.7z",
        &sevenz_bytes(&[ArchiveEntry::new_file("flag.txt")], false),
    );
    let info = sevenz::inspect(&path).unwrap();
    assert_eq!(info.entries.len(), 1);
    assert!(!info.encrypted);
    let dest = temp.path().join("out");
    sevenz::extract(&path, &dest, None, &mut UnwrapState::default()).unwrap();
    assert_eq!(fs::read(dest.join("flag.txt")).unwrap(), b"seven-data");
}

#[test]
fn sevenz_password_validation_and_extraction_use_aes() {
    let temp = TempGuard::new("seven-password");
    let path = write_fixture(&temp, "encrypted.7z", &encrypted_sevenz_bytes(false));
    assert!(!sevenz::try_password(&path, "wrong").unwrap());
    assert!(sevenz::try_password(&path, "seven-secret").unwrap());
    let dest = temp.path().join("out");
    assert!(sevenz::extract(&path, &dest, Some("wrong"), &mut UnwrapState::default(),).is_err());
    assert!(!dest.exists(), "错误密码不应创建空输出目录或文件");
    sevenz::extract(
        &path,
        &dest,
        Some("seven-secret"),
        &mut UnwrapState::default(),
    )
    .unwrap();
    assert_eq!(fs::read(dest.join("flag.txt")).unwrap(), b"seven-data");
}

#[test]
fn sevenz_header_encryption_is_explicitly_unsupported_for_inspection() {
    let temp = TempGuard::new("seven-header");
    let path = write_fixture(&temp, "header.7z", &encrypted_sevenz_bytes(true));
    assert_unsupported(sevenz::inspect(&path).unwrap_err());
    assert!(sevenz::try_password(&path, "seven-secret").unwrap());
    assert_unsupported(
        sevenz::extract(
            &path,
            &temp.path().join("out"),
            Some("seven-secret"),
            &mut UnwrapState::default(),
        )
        .unwrap_err(),
    );
}

#[test]
fn sevenz_per_entry_password_mapping_is_explicitly_unsupported() {
    let temp = TempGuard::new("seven-entry-password");
    let path = write_fixture(&temp, "encrypted.7z", &encrypted_sevenz_bytes(false));
    let error = archive::unwrap_archive(
        &path,
        &temp.path().join("out"),
        &[EntryPassword::Entry {
            name: "flag.txt".into(),
            password: "seven-secret".into(),
        }],
        &mut UnwrapState::default(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("sevenz-per-entry-password"));
    assert_unsupported(error);
    assert!(!temp.path().join("out").exists());
}

#[test]
fn sevenz_rejects_traversal_and_anti_items() {
    let temp = TempGuard::new("seven-path");
    let path = write_fixture(
        &temp,
        "unsafe.7z",
        &sevenz_bytes(&[ArchiveEntry::new_file("../escape.txt")], false),
    );
    assert!(sevenz::extract(
        &path,
        &temp.path().join("out"),
        None,
        &mut UnwrapState::default(),
    )
    .is_err());

    let temp = TempGuard::new("seven-anti");
    let mut anti = ArchiveEntry::new_file("delete-me");
    anti.is_anti_item = true;
    // 反条目不携带数据流；携带流会被写入为普通文件而丢失 anti 位。
    anti.has_stream = false;
    let path = write_fixture(&temp, "anti.7z", &sevenz_bytes(&[anti], false));
    let info = sevenz::inspect(&path).unwrap();
    assert_eq!(info.entries.len(), 1);
    assert!(info.entries[0].anti_item);
    assert_unsupported(
        sevenz::extract(
            &path,
            &temp.path().join("out"),
            None,
            &mut UnwrapState::default(),
        )
        .unwrap_err(),
    );
}

#[test]
fn sevenz_skipped_symlinks_do_not_consume_project_output_or_entry_budget() {
    let temp = TempGuard::new("seven-link-budget");
    let mut link = ArchiveEntry::new_file("link");
    link.has_windows_attributes = true;
    link.windows_attributes = 0x8000 | (0o120777_u32 << 16);
    let path = write_fixture(&temp, "link.7z", &sevenz_bytes(&[link], false));
    let limits = UnwrapLimits {
        max_total_bytes: 0,
        max_entries: 0,
        ..UnwrapLimits::default()
    };
    let mut state = UnwrapState::default();
    let report =
        sevenz::extract_with_limits(&path, &temp.path().join("out"), None, &mut state, &limits)
            .unwrap();
    assert_eq!(report.extracted_entries, 0);
    assert_eq!(report.extracted_bytes, 0);
    assert_eq!(state.total_entries, 0);
    assert_eq!(state.total_bytes, 0);
    assert_eq!(state.skipped_symlinks, 1);
    assert!(!state.truncated);
    assert!(!temp.path().join("out/link").exists());
}

#[test]
fn sevenz_encrypted_symlink_without_password_skips_whole_archive() {
    let temp = TempGuard::new("seven-encrypted-link");
    let path = write_fixture(
        &temp,
        "encrypted-link.7z",
        &encrypted_sevenz_symlink_bytes(),
    );
    let mut state = UnwrapState::default();
    let report = sevenz::extract(&path, &temp.path().join("out"), None, &mut state).unwrap();
    assert_eq!(report.extracted_entries, 0);
    assert_eq!(state.skipped_symlinks, 1);
    assert_eq!(state.skipped_encrypted, 1);
    assert!(report
        .warnings
        .iter()
        .any(|value| value.contains("跳过整个归档")));
    assert!(!temp.path().join("out/link").exists());
}

#[test]
fn sevenz_duplicate_targets_are_rejected_before_extraction() {
    let temp = TempGuard::new("seven-duplicate");
    let path = write_fixture(
        &temp,
        "duplicate.7z",
        &sevenz_bytes(
            &[
                ArchiveEntry::new_file("same.txt"),
                ArchiveEntry::new_file("same.txt"),
            ],
            false,
        ),
    );
    let error = sevenz::extract(
        &path,
        &temp.path().join("out"),
        None,
        &mut UnwrapState::default(),
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("sevenz-duplicate-name"),
        "{error}"
    );
    assert!(!temp.path().join("out/same.txt").exists());
}

#[test]
fn sevenz_skips_symlink_and_rejects_special_files() {
    let temp = TempGuard::new("seven-link");
    let mut link = ArchiveEntry::new_file("link");
    link.has_windows_attributes = true;
    link.windows_attributes = 0x8000 | (0o120777_u32 << 16);
    let path = write_fixture(&temp, "link.7z", &sevenz_bytes(&[link], false));
    let mut state = UnwrapState::default();
    sevenz::extract(&path, &temp.path().join("out"), None, &mut state).unwrap();
    assert_eq!(state.skipped_symlinks, 1);
    assert!(!temp.path().join("out/link").exists());

    let temp = TempGuard::new("seven-special");
    let mut special = ArchiveEntry::new_file("device");
    special.has_windows_attributes = true;
    special.windows_attributes = 0x40; // FILE_ATTRIBUTE_DEVICE
    let path = write_fixture(&temp, "device.7z", &sevenz_bytes(&[special], false));
    assert_unsupported(
        sevenz::extract(
            &path,
            &temp.path().join("out"),
            None,
            &mut UnwrapState::default(),
        )
        .unwrap_err(),
    );
}

#[test]
fn entry_count_limit_marks_shared_state_truncated() {
    let temp = TempGuard::new("entry-limit");
    let limits = UnwrapLimits {
        max_entries: 1,
        ..UnwrapLimits::default()
    };
    let rar = write_fixture(
        &temp,
        "two.rar",
        &rar_bytes(
            rars::ArchiveVersion::Rar50,
            &[("a", b"a"), ("b", b"b")],
            None,
        ),
    );
    let mut state = UnwrapState::default();
    assert!(rar::extract_with_limits(
        &rar,
        &temp.path().join("rar-out"),
        None,
        &mut state,
        &limits,
    )
    .is_err());
    assert!(state.truncated);

    let seven = write_fixture(
        &temp,
        "two.7z",
        &sevenz_bytes(
            &[ArchiveEntry::new_file("a"), ArchiveEntry::new_file("b")],
            false,
        ),
    );
    let mut state = UnwrapState::default();
    assert!(sevenz::extract_with_limits(
        &seven,
        &temp.path().join("seven-out"),
        None,
        &mut state,
        &limits,
    )
    .is_err());
    assert!(state.truncated);
}

#[test]
fn rar_writer_failure_after_budget_exhaustion_is_reported_as_limit() {
    let mut state = UnwrapState {
        truncated: true,
        ..UnwrapState::default()
    };
    let error = rar::map_uniform_extract_error(
        rars::Error::WriterFailure("output budget exhausted"),
        &mut state,
    );
    assert!(
        error.to_string().starts_with("limit exceeded: rar:"),
        "{error}"
    );
}

#[test]
fn missing_passwords_are_skipped_and_reported() {
    let temp = TempGuard::new("missing-password");
    let rar = write_fixture(
        &temp,
        "encrypted.rar",
        &rar_bytes(
            rars::ArchiveVersion::Rar50,
            &[("flag", b"secret")],
            Some("rar-secret"),
        ),
    );
    let mut state = UnwrapState::default();
    let report = rar::extract(&rar, &temp.path().join("out"), None, &mut state).unwrap();
    assert_eq!(state.skipped_encrypted, 1);
    assert_eq!(report.extracted_entries, 0);
    assert_eq!(report.password_results.len(), 1);

    // 整包已因缺密码跳过，不应再对不会输出的明文条目误触发字节限额。
    let partial = write_fixture(&temp, "partial.rar", &partially_encrypted_rar_bytes());
    let strict = UnwrapLimits {
        max_total_bytes: 0,
        ..UnwrapLimits::default()
    };
    let mut strict_state = UnwrapState::default();
    let skipped = rar::extract_with_limits(
        &partial,
        &temp.path().join("skipped-out"),
        None,
        &mut strict_state,
        &strict,
    )
    .unwrap();
    assert_eq!(skipped.extracted_entries, 0);
    assert!(!strict_state.truncated);

    let temp = TempGuard::new("seven-missing-password");
    let seven = write_fixture(&temp, "encrypted.7z", &encrypted_sevenz_bytes(false));
    let mut state = UnwrapState::default();
    let report = sevenz::extract(&seven, &temp.path().join("out"), None, &mut state).unwrap();
    assert_eq!(state.skipped_encrypted, 1);
    assert_eq!(report.extracted_entries, 0);
    assert_eq!(report.password_results.len(), 1);
}

#[test]
fn crack_archive_verifies_zip_entry_passwords_without_writing_candidates() {
    let temp = TempGuard::new("crack-zip");
    let path = write_fixture(
        &temp,
        "mixed.zip",
        &build_zip_bytes(&[
            ZipEntrySpec::encrypted("one", b"one", "first"),
            ZipEntrySpec::encrypted("two", b"two", "second"),
        ]),
    );
    let dict = temp.path().join("dict.txt");
    fs::write(&dict, "wrong\nfirst\nsecond\n").unwrap();
    let result = archive::crack_archive(&path, Some(&dict), 1).unwrap();
    assert_eq!(result.entries.len(), 2);
    assert_eq!(result.entries[0].entry, "one");
    assert_eq!(result.entries[1].entry, "two");
    assert_eq!(result.entries[0].password.as_deref(), Some("first"));
    assert_eq!(result.entries[1].password.as_deref(), Some("second"));
    assert!(!temp.path().join("one").exists());
    assert!(!temp.path().join("two").exists());
}

#[test]
fn crack_archive_verifies_mixed_rar_entry_passwords_without_writing_candidates() {
    let temp = TempGuard::new("crack-rar-mixed");
    let path = write_fixture(&temp, "mixed.rar", &mixed_rar_bytes());
    let dict = temp.path().join("dict.txt");
    fs::write(&dict, "wrong\nfirst\nsecond\n").unwrap();
    let result = archive::crack_archive(&path, Some(&dict), 1).unwrap();
    assert_eq!(result.archive_password, None);
    assert_eq!(result.entries.len(), 2);
    assert_eq!(result.entries[0].password.as_deref(), Some("first"));
    assert_eq!(result.entries[1].password.as_deref(), Some("second"));
    assert!(result
        .entries
        .iter()
        .all(|entry| entry.status == archive::EntryPasswordStatus::Cracked));
    assert!(!temp.path().join("one.txt").exists());
    assert!(!temp.path().join("two.txt").exists());
}

#[test]
fn crack_archive_verifies_rar_and_sevenz_without_writing_candidates() {
    let temp = TempGuard::new("crack-native");
    let dict = temp.path().join("dict.txt");
    fs::write(&dict, "wrong\nrar-secret\nseven-secret\n").unwrap();

    let rar = write_fixture(
        &temp,
        "encrypted.rar",
        &rar_bytes(
            rars::ArchiveVersion::Rar50,
            &[("flag", b"secret")],
            Some("rar-secret"),
        ),
    );
    let result = archive::crack_archive(&rar, Some(&dict), 2).unwrap();
    assert_eq!(result.archive_password.as_deref(), Some("rar-secret"));
    assert_eq!(
        result.entries[0].status,
        archive::EntryPasswordStatus::Cracked
    );

    let seven = write_fixture(&temp, "encrypted.7z", &encrypted_sevenz_bytes(false));
    let result = archive::crack_archive(&seven, Some(&dict), 2).unwrap();
    assert_eq!(result.archive_password.as_deref(), Some("seven-secret"));
    assert_eq!(
        result.entries[0].status,
        archive::EntryPasswordStatus::Cracked
    );
    assert!(!temp.path().join("flag").exists());
}

#[test]
fn crack_archive_does_not_assign_rar_password_to_plaintext_entries() {
    let temp = TempGuard::new("crack-rar-partial");
    let path = write_fixture(&temp, "partial.rar", &partially_encrypted_rar_bytes());
    let dict = temp.path().join("dict.txt");
    fs::write(&dict, "rar-secret\n").unwrap();
    let result = archive::crack_archive(&path, Some(&dict), 1).unwrap();
    let plaintext = result
        .entries
        .iter()
        .find(|entry| entry.entry == "plain.txt")
        .unwrap();
    assert_eq!(plaintext.status, archive::EntryPasswordStatus::Plaintext);
    assert_eq!(plaintext.password, None);
}

#[test]
fn output_limit_marks_shared_state_truncated_for_native_formats() {
    let temp = TempGuard::new("native-limit");
    let limits = UnwrapLimits {
        max_total_bytes: 3,
        max_entries: 8,
        ..UnwrapLimits::default()
    };
    let rar = write_fixture(
        &temp,
        "a.rar",
        &rar_bytes(rars::ArchiveVersion::Rar50, &[("a", b"1234")], None),
    );
    let mut state = UnwrapState::default();
    assert!(rar::extract_with_limits(
        &rar,
        &temp.path().join("rar-out"),
        None,
        &mut state,
        &limits,
    )
    .is_err());
    assert!(state.truncated);

    let temp = TempGuard::new("seven-limit");
    let seven = write_fixture(
        &temp,
        "a.7z",
        &sevenz_bytes(&[ArchiveEntry::new_file("a")], false),
    );
    let mut state = UnwrapState::default();
    assert!(sevenz::extract_with_limits(
        &seven,
        &temp.path().join("out"),
        None,
        &mut state,
        &limits,
    )
    .is_err());
    assert!(state.truncated);
}

#[test]
fn damaged_archives_fail_instead_of_reporting_success() {
    let temp = TempGuard::new("damaged");
    let rar = write_fixture(&temp, "bad.rar", b"Rar!\x1a\x07\x01\x00broken");
    assert!(rar::inspect(&rar).is_err());
    let seven = write_fixture(&temp, "bad.7z", b"7z\xbc\xaf\x27\x1cbroken");
    assert!(sevenz::inspect(&seven).is_err());
}
