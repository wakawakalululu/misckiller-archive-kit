//! 密码爆破集成测试：手写 ZipCrypto fixture + 内嵌字典命中 / 外部字典 /
//! 未爆出退出码 3 / CRC32 二次校验 / 靶条目选择。

mod common;

use std::io::{Cursor, Write};
use std::path::PathBuf;

use common::{build_zip_bytes, TempGuard, ZipEntrySpec};
use misckiller_archive_kit::crack::{
    crack_cmd, crack_file, crc32, load_passwords, pick_target, verify_all_entries,
    zipcrypto_decrypt_and_verify, zipcrypto_encrypt, CrackStatus, ZipCryptoKeys,
};
use misckiller_archive_kit::zipinfo::parse_zip_bytes;
use misckiller_archive_kit::{EXIT_CRACK_FAILED, EXIT_OK};

/// crack 测试用已知密码（内嵌字典包含该词）。
const PW_BUILTIN: &str = "ctf2026";

/// 构造单加密条目 zip。
fn encrypted_zip(plain: &[u8], password: &str) -> Vec<u8> {
    build_zip_bytes(&[ZipEntrySpec::encrypted("secret.txt", plain, password)])
}

/// 用 zip crate 写侧生成真实的 WinZip AES-256（AE2）样本，不依赖外部 fixture。
fn aes_zip(entries: &[(&str, &[u8], &str)]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        for &(name, plain, password) in entries {
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored)
                .with_aes_encryption(zip::AesMode::Aes256, password);
            writer.start_file(name, options).expect("start AES file");
            writer.write_all(plain).expect("write AES file");
        }
        writer.finish().expect("finish AES zip");
    }
    cursor.into_inner()
}

/// 找到指定条目中央目录头的 CRC32 字段偏移。
fn central_crc_offset(data: &[u8], wanted_name: &str) -> usize {
    let mut cursor = 0usize;
    while cursor + 46 <= data.len() {
        if &data[cursor..cursor + 4] == b"PK\x01\x02" {
            let name_len = u16::from_le_bytes(
                data[cursor + 28..cursor + 30]
                    .try_into()
                    .expect("name length"),
            ) as usize;
            let name = &data[cursor + 46..cursor + 46 + name_len];
            if name == wanted_name.as_bytes() {
                return cursor + 16;
            }
        }
        cursor += 1;
    }
    panic!("central header not found: {wanted_name}");
}

// ---------- ZipCrypto 单元往返 ----------

#[test]
fn zipcrypto_roundtrip_and_wrong_password_rejected() {
    let plain = b"flag{zipcrypto_unit}";
    let crc = crc32(plain);
    let cipher = zipcrypto_encrypt(plain, PW_BUILTIN.as_bytes(), crc);
    // 密文 = 12 字节头 + 明文长度。
    assert_eq!(cipher.len(), plain.len() + 12);

    let dec = zipcrypto_decrypt_and_verify(&cipher, PW_BUILTIN.as_bytes(), crc, 0)
        .expect("correct password decrypts");
    assert_eq!(dec, plain);

    // 错误密码：校验字节不匹配 → None。
    assert!(zipcrypto_decrypt_and_verify(&cipher, b"wrong-pw", crc, 0).is_none());
    // 过短密文拒绝。
    assert!(zipcrypto_decrypt_and_verify(&cipher[..8], PW_BUILTIN.as_bytes(), crc, 0).is_none());
}

// ---------- 内嵌字典命中 → 退出码 0 ----------

#[test]
fn crack_hits_builtin_dict_exit_0() {
    let g = TempGuard::new("crk_hit");
    let p = g.write(
        "locked.zip",
        &encrypted_zip(b"flag{zipcrypto_ok}", PW_BUILTIN),
    );

    let r = crack_file(&p, None, 2).expect("crack");
    assert_eq!(
        r.password.as_deref(),
        Some(PW_BUILTIN),
        "应命中内嵌字典密码"
    );
    assert_eq!(r.target_entry, "secret.txt");
    assert!(r.dict_size >= 1000, "内嵌字典 ≥1000 条");

    // crack 子命令包装：命中 → 退出码 0，results 记录密码。
    let out = crack_cmd(&p, None, 2).expect("crack_cmd");
    assert_eq!(out.exit_code, EXIT_OK);
    assert_eq!(out.report.summary["password"], PW_BUILTIN);
    assert_eq!(out.report.results[0]["kind"], "crack");
    assert_eq!(out.report.results[0]["password"], PW_BUILTIN);
}

// ---------- 未爆出 → 退出码 3 ----------

#[test]
fn crack_miss_exit_3() {
    let g = TempGuard::new("crk_miss");
    // 密码不在内嵌字典，外部小字典也不含。
    let p = g.write(
        "locked.zip",
        &encrypted_zip(b"secret content", "zzz_unique_miss_pw"),
    );
    let dict = g.write("tiny.txt", b"aaa\nbbb\nccc\n");

    let r = crack_file(&p, Some(&dict), 2).expect("crack");
    assert!(r.password.is_none(), "全字典扫描后不应命中");

    let out = crack_cmd(&p, Some(&dict), 2).expect("crack_cmd");
    assert_eq!(out.exit_code, EXIT_CRACK_FAILED);
    assert!(out.report.summary["password"].is_null());
}

// ---------- 外部字典命中 ----------

#[test]
fn crack_custom_dict_hit() {
    let g = TempGuard::new("crk_custom");
    let p = g.write(
        "locked.zip",
        &encrypted_zip(b"secret content", "zzz_custom_hit_pw"),
    );
    // 该密码不在内嵌字典，只有外部字典提供。
    let dict = g.write(
        "custom.txt",
        b"# comment line\nzzz_custom_hit_pw\nanother\n",
    );

    let r = crack_file(&p, Some(&dict), 2).expect("crack");
    assert_eq!(r.password.as_deref(), Some("zzz_custom_hit_pw"));
}

// ---------- 字典合并去重 ----------

#[test]
fn load_passwords_merges_and_dedups() {
    let g = TempGuard::new("crk_dict");
    let dict = g.write("d.txt", b"password\nzz_new_only\npassword\n# note\n");
    let pws = load_passwords(Some(&dict)).expect("load");
    // 内嵌字典本身含 "password"：外部重复行被去重，仅追加 zzz_new_only。
    assert!(pws.contains(&"zz_new_only".to_string()));
    assert_eq!(
        pws.iter().filter(|p| p.as_str() == "password").count(),
        1,
        "合并后 password 仅一条"
    );
    // 无外部字典时规模 = 内嵌去重后条数。
    let builtin = load_passwords(None).expect("load builtin");
    assert_eq!(pws.len(), builtin.len() + 1);
}

// ---------- 靶条目选择：Stored 优先、压缩后最小 ----------

#[test]
fn pick_target_prefers_smaller_stored() {
    let g = TempGuard::new("crk_target");
    let b = build_zip_bytes(&[
        ZipEntrySpec::encrypted("big.txt", &[0x41u8; 64], PW_BUILTIN),
        ZipEntrySpec::encrypted("small.txt", b"tiny", PW_BUILTIN),
    ]);
    let p = g.write("two.zip", &b);
    let raw = std::fs::read(&p).unwrap();
    let path = p.to_path_buf();
    let info = parse_zip_bytes(&raw, &path).unwrap();

    let t = pick_target(&info).expect("target");
    assert_eq!(t.name, "small.txt", "应选 csize 更小的加密条目");
    assert_eq!(t.compressed_size, 16); // 12 字节加密头 + 4 字节明文
}

// ---------- 已知密码验证所有加密条目 ----------

#[test]
fn verify_all_entries_with_known_password() {
    let g = TempGuard::new("crk_verify");
    let p = g.write("locked.zip", &encrypted_zip(b"secret content", PW_BUILTIN));

    let (ok, bad) = verify_all_entries(&p, PW_BUILTIN).expect("verify");
    assert_eq!((ok, bad), (1, 0));

    let (ok, bad) = verify_all_entries(&p, "definitely-wrong").expect("verify");
    assert_eq!((ok, bad), (0, 1), "错误密码全部失败");
}

// ---------- 多条目混合：加密 + 明文 ----------

#[test]
fn crack_multi_entry_archive() {
    let g = TempGuard::new("crk_multi");
    let b = build_zip_bytes(&[
        ZipEntrySpec::stored("plain.txt", b"readable"),
        ZipEntrySpec::encrypted("secret.txt", b"hidden flag", PW_BUILTIN),
    ]);
    let p = g.write("mixed.zip", &b);

    let r = crack_file(&p, None, 2).expect("crack");
    assert_eq!(r.password.as_deref(), Some(PW_BUILTIN));
    assert_eq!(r.target_entry, "secret.txt", "只选加密条目为靶");
}

// ---------- C1 回归：同进程连续 crack 两个不同真加密 zip ----------

#[test]
fn crack_two_different_archives_in_same_process() {
    // 原缺陷：命中后的二次校验运行在主线程，TLS 归档缓存用 get_or_insert_with
    // 不校验身份——auto 连续处理第 2 个真加密 zip 时在旧归档上做
    // by_index_decrypt，误判校验失败丢弃真密码（退出码 3）。旧测试只有单
    // 加密文件，缺陷逃逸。修复后同进程连续 crack 两个都必须命中。
    let g = TempGuard::new("crk_c1");
    let p1 = g.write("first.zip", &encrypted_zip(b"first flag", PW_BUILTIN));
    let p2 = g.write(
        "second.zip",
        &encrypted_zip(b"second flag", "zzz_second_pw"),
    );
    let dict = g.write("tiny.txt", b"zzz_second_pw\n");

    let r1 = crack_file(&p1, None, 2).expect("crack first");
    assert_eq!(r1.password.as_deref(), Some(PW_BUILTIN));
    let r2 = crack_file(&p2, Some(&dict), 2).expect("crack second");
    assert_eq!(
        r2.password.as_deref(),
        Some("zzz_second_pw"),
        "第二个 zip 必须命中（TLS 归档身份校验 + fast path 采信）"
    );

    // 反序再跑一轮，排除顺序偶然性。
    let g2 = TempGuard::new("crk_c1_rev");
    let q1 = g2.write("first.zip", &encrypted_zip(b"first flag", PW_BUILTIN));
    let q2 = g2.write(
        "second.zip",
        &encrypted_zip(b"second flag", "zzz_second_pw"),
    );
    let dict2 = g2.write("tiny.txt", b"zzz_second_pw\n");
    let s2 = crack_file(&q2, Some(&dict2), 2).expect("crack second first");
    let s1 = crack_file(&q1, None, 2).expect("crack first second");
    assert_eq!(s2.password.as_deref(), Some("zzz_second_pw"));
    assert_eq!(s1.password.as_deref(), Some(PW_BUILTIN));
}

// ---------- 逐条目独立字典：同包不同密码 ----------

#[test]
fn crack_entries_have_independent_passwords() {
    let g = TempGuard::new("crk_entry_pw");
    let bytes = build_zip_bytes(&[
        ZipEntrySpec::encrypted("alpha.txt", b"a", "zzz_alpha_entry_pw"),
        ZipEntrySpec::encrypted("beta.txt", b"bb", "zzz_beta_entry_pw"),
    ]);
    let archive = g.write("two-passwords.zip", &bytes);
    let dict = g.write(
        "entry-passwords.txt",
        b"zzz_alpha_entry_pw\nzzz_beta_entry_pw\n",
    );

    let result = crack_file(&archive, Some(&dict), 2).expect("crack entries");
    assert_eq!(result.entries.len(), 2);
    let alpha = result
        .entries
        .iter()
        .find(|entry| entry.entry == "alpha.txt")
        .expect("alpha result");
    assert_eq!(alpha.status, CrackStatus::Cracked);
    assert_eq!(alpha.password.as_deref(), Some("zzz_alpha_entry_pw"));
    let beta = result
        .entries
        .iter()
        .find(|entry| entry.entry == "beta.txt")
        .expect("beta result");
    assert_eq!(beta.status, CrackStatus::Cracked);
    assert_eq!(beta.password.as_deref(), Some("zzz_beta_entry_pw"));

    // 旧字段继续指向 pick_target 选出的最小 Stored 加密条目。
    assert_eq!(result.target_entry, "alpha.txt");
    assert_eq!(result.password.as_deref(), Some("zzz_alpha_entry_pw"));

    let outcome = crack_cmd(&archive, Some(&dict), 2).expect("crack entries cmd");
    assert_eq!(outcome.exit_code, EXIT_OK);
    assert_eq!(
        outcome.report.summary["entries"].as_array().unwrap().len(),
        2
    );
    assert_eq!(outcome.report.summary["entries"][0]["status"], "cracked");
    assert_eq!(
        outcome.report.summary["entries"][1]["password"],
        "zzz_beta_entry_pw"
    );
}

#[test]
fn legacy_password_tracks_target_even_when_entry_names_repeat() {
    let g = TempGuard::new("crk_duplicate_names");
    let bytes = build_zip_bytes(&[
        ZipEntrySpec::encrypted("same.txt", &[0x41u8; 64], "zzz_first_duplicate_pw"),
        ZipEntrySpec::encrypted("same.txt", b"x", "zzz_second_duplicate_pw"),
    ]);
    let archive = g.write("duplicate-names.zip", &bytes);
    let dict = g.write(
        "duplicate-passwords.txt",
        b"zzz_first_duplicate_pw\nzzz_second_duplicate_pw\n",
    );

    let result = crack_file(&archive, Some(&dict), 2).expect("crack duplicate names");
    assert_eq!(result.entries.len(), 2);
    assert_eq!(
        result.entries[0].password.as_deref(),
        Some("zzz_first_duplicate_pw")
    );
    assert_eq!(
        result.entries[1].password.as_deref(),
        Some("zzz_second_duplicate_pw")
    );
    assert_eq!(result.target_entry, "same.txt");
    assert_eq!(
        result.password.as_deref(),
        Some("zzz_second_duplicate_pw"),
        "旧 password 必须对应较小的靶条目，而非首个同名条目"
    );
}

#[test]
fn crack_reports_partial_archive_failure() {
    let g = TempGuard::new("crk_partial");
    let bytes = build_zip_bytes(&[
        ZipEntrySpec::encrypted("known.txt", b"a", "zzz_known_entry_pw"),
        ZipEntrySpec::encrypted("missing.txt", b"bb", "zzz_missing_entry_pw"),
    ]);
    let archive = g.write("partial.zip", &bytes);
    let dict = g.write("partial.txt", b"zzz_known_entry_pw\n");

    let outcome = crack_cmd(&archive, Some(&dict), 2).expect("crack partial");
    assert_eq!(outcome.exit_code, EXIT_CRACK_FAILED);
    let entries = outcome.report.summary["entries"]
        .as_array()
        .expect("entries");
    assert_eq!(entries[0]["status"], "cracked");
    assert_eq!(entries[1]["status"], "not_found");
    assert!(entries[1]["password"].is_null());
}

// ---------- 错误密码即使碰巧通过 1 字节校验，也必须被 CRC32 拒绝 ----------

#[test]
fn wrong_password_with_matching_check_byte_is_rejected_by_crc32() {
    let plain = b"crc must reject this false positive";
    let actual_crc = crc32(plain);
    let cipher = zipcrypto_encrypt(plain, b"zzz_real_crc_pw", actual_crc);
    let wrong = "zzz_wrong_crc_pw";

    // 先求错误密码解出的第 12 字节，再伪造中央目录 CRC：高字节与该值一致，
    // 低 24 字节故意不同。此时校验字节通过，但明文 CRC32 必须拒绝。
    let mut keys = ZipCryptoKeys::new(wrong.as_bytes());
    let mut wrong_check = 0u8;
    for (index, &byte) in cipher.iter().take(12).enumerate() {
        let decoded = byte ^ keys.decrypt_byte();
        keys.update(decoded);
        if index == 11 {
            wrong_check = decoded;
        }
    }
    let forged_crc = ((wrong_check as u32) << 24) | ((actual_crc & 0x00FF_FFFF) ^ 1);
    assert_ne!(actual_crc, forged_crc);
    assert!(zipcrypto_decrypt_and_verify(&cipher, wrong.as_bytes(), forged_crc, 0).is_none());

    let mut spec = ZipEntrySpec::encrypted("crc.txt", plain, "zzz_real_crc_pw");
    spec.crc32 = forged_crc;
    let bytes = build_zip_bytes(&[spec]);
    let crc_offset = central_crc_offset(&bytes, "crc.txt");
    assert_eq!(
        u32::from_le_bytes(bytes[crc_offset..crc_offset + 4].try_into().unwrap()),
        forged_crc
    );
    let g = TempGuard::new("crk_crc_false_positive");
    let archive = g.write("crc.zip", &bytes);
    let dict = g.write("wrong.txt", format!("{wrong}\n").as_bytes());

    let result = crack_file(&archive, Some(&dict), 2).expect("crack crc fixture");
    assert!(result.password.is_none());
    assert_eq!(result.entries[0].status, CrackStatus::NotFound);
}

// ---------- 真实 WinZip AES fixture：AE2 无 CRC32，以认证解密成功为准 ----------

#[test]
fn aes_fixture_cracks_and_verifies_authentication() {
    let g = TempGuard::new("crk_aes");
    let bytes = aes_zip(&[("aes.txt", b"flag{aes_real_fixture}", PW_BUILTIN)]);
    let parsed = parse_zip_bytes(&bytes, &PathBuf::from("aes.zip")).expect("parse AES");
    assert!(parsed.entries[0].is_aes());
    // AE-2 规范建议中央目录 CRC=0（以认证码兜底），但 zip 9.x 写入器不保证；
    // crack 路径对两种取值都正确处理（crc==0 -> 仅认证兜底，非 0 -> 再比 CRC）。
    let archive = g.write("aes.zip", &bytes);

    let result = crack_file(&archive, None, 2).expect("crack AES");
    assert_eq!(result.password.as_deref(), Some(PW_BUILTIN));
    assert_eq!(result.entries[0].status, CrackStatus::Cracked);
    assert_eq!(
        verify_all_entries(&archive, PW_BUILTIN).expect("verify AES"),
        (1, 0)
    );
    assert_eq!(
        verify_all_entries(&archive, "definitely-wrong").expect("verify wrong AES"),
        (0, 1)
    );
}

#[test]
fn consecutive_aes_archives_keep_tls_cache_isolated() {
    let g = TempGuard::new("crk_aes_tls");
    let first = g.write(
        "aes-first.zip",
        &aes_zip(&[("one.txt", b"one", "password")]),
    );
    let second = g.write("aes-second.zip", &aes_zip(&[("two.txt", b"two", "123456")]));

    let first_result = crack_file(&first, None, 2).expect("crack first AES");
    assert_eq!(first_result.password.as_deref(), Some("password"));
    let second_result = crack_file(&second, None, 2).expect("crack second AES");
    assert_eq!(second_result.password.as_deref(), Some("123456"));
    assert_eq!(second_result.entries[0].status, CrackStatus::Cracked);
}
