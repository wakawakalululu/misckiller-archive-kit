//! auto 全链路集成测试：扫描 → 识别判定 → 伪加密自动修复 → 真加密自动爆破 →
//! 解包与递归 unwrap → carve → 关键字搜索。
//!
//! 场景覆盖明文 flag（raw 通道）、hex/base64 编码形态（解码通道）、品牌前缀、
//! 爆破解包明文与嵌套解包明文，并断言退出码 0 与流水线阶段记录。

mod common;

use std::io::{Cursor, Write};

use common::{
    build_zip_bytes, make_clean_zip_bytes, make_nested_zip_bytes, patch_central_bit0, TempGuard,
    ZipEntrySpec,
};
use misckiller_archive_kit::auto::auto_run;
use misckiller_archive_kit::{EXIT_CRACK_FAILED, EXIT_NO_ARCHIVE, EXIT_OK};

/// 真加密 zip 的密码（内嵌字典包含）。
const PW: &str = "ctf2026";

/// 真实 WinZip AES-256（AE2）单条目 fixture。
fn aes_zip(name: &str, plain: &[u8], password: &str) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)
            .with_aes_encryption(zip::AesMode::Aes256, password);
        writer.start_file(name, options).expect("start AES file");
        writer.write_all(plain).expect("write AES file");
        writer.finish().expect("finish AES zip");
    }
    cursor.into_inner()
}

/// 搭建多形态题目目录。
fn setup_scene(tag: &str) -> TempGuard {
    let g = TempGuard::new(tag);

    // ① 干净 zip：明文 flag（Deflated，解包后可 raw 命中）。
    g.write(
        "a.zip",
        &make_clean_zip_bytes(&[("readme.txt", b"the flag is flag{plain_auto_ok} end")]),
    );

    // ② 伪加密 zip：条目文本同时含 hex 与 base64 编码形态的 flag。
    //    hex "666c61677b6865785f6175746f7d" = "flag{hex_auto}"；
    //    base64 "ZmxhZ3tiNjRfYXV0b30=" = "flag{b64_auto}"。
    let mut b = build_zip_bytes(&[ZipEntrySpec::stored(
        "notes.txt",
        b"HEX:666c61677b6865785f6175746f7d:END B64:ZmxhZ3tiNjRfYXV0b30=:END",
    )]);
    patch_central_bit0(&mut b);
    g.write("b.zip", &b);

    // ③ 普通文本：品牌前缀 flag。
    g.write("c.txt", b"brand: ctfshow{brand_auto_hit}");

    // ④ ZipCrypto 真加密 zip：密码 ctf2026 在内嵌字典。
    g.write(
        "e.zip",
        &build_zip_bytes(&[ZipEntrySpec::encrypted(
            "flag.txt",
            b"flag{cracked_auto}",
            PW,
        )]),
    );

    // ⑤ 嵌套 zip：外层（zip crate 写侧 Stored）条目内容为内层 zip。
    let inner = build_zip_bytes(&[ZipEntrySpec::stored("flag.txt", b"flag{nested_auto}")]);
    g.write("f.zip", &make_nested_zip_bytes(&inner));

    g
}

/// 在 results 中查找指定 value 的 keyword_hit。
fn keyword_hit_value(results: &[serde_json::Value], value: &str) -> bool {
    results
        .iter()
        .any(|r| r["kind"] == "keyword_hit" && r["value"].as_str() == Some(value))
}

// ---------- 全链路：六类命中 + 流水线记录 + 退出码 0 ----------

#[test]
fn auto_full_pipeline_all_channels() {
    let g = setup_scene("auto_full");
    let outcome = auto_run(g.path(), None, &[]).expect("auto");

    assert_eq!(outcome.exit_code, EXIT_OK);

    let s = &outcome.report.summary;
    assert_eq!(
        s["zips"].as_u64(),
        Some(4),
        "a/b/e/f 四个 zip（c.txt 非压缩包）"
    );
    assert_eq!(s["fixed"].as_u64(), Some(1), "b.zip 伪加密自动修复");
    assert_eq!(s["cracked"].as_u64(), Some(1), "e.zip 自动爆破");
    assert_eq!(s["passwords"][0]["password"], PW, "爆出密码记录");
    assert!(s["unwrapped_entries"].as_u64().unwrap() >= 4, "解包条目数");

    let results = &outcome.report.results;
    // 明文 raw 通道（解包后的 readme.txt）。
    assert!(
        keyword_hit_value(results, "flag{plain_auto_ok}"),
        "raw 通道应命中明文 flag"
    );
    // hex 解码通道。
    assert!(
        keyword_hit_value(results, "flag{hex_auto}"),
        "hex 通道应解码命中 flag{{hex_auto}}"
    );
    // base64 解码通道。
    assert!(
        keyword_hit_value(results, "flag{b64_auto}"),
        "base64 通道应解码命中 flag{{b64_auto}}"
    );
    // 品牌前缀（原始文本直搜）。
    assert!(
        keyword_hit_value(results, "ctfshow{brand_auto_hit}"),
        "brand 前缀应命中"
    );
    // 爆破 + 解密解包后的明文。
    assert!(
        keyword_hit_value(results, "flag{cracked_auto}"),
        "crack+unwrap 产物应命中"
    );
    // 嵌套解包后的明文。
    assert!(
        keyword_hit_value(results, "flag{nested_auto}"),
        "嵌套 unwrap 产物应命中"
    );

    // 流水线阶段记录。
    assert!(results.iter().any(|r| r["kind"] == "fix"), "fix 记录");
    assert!(results.iter().any(|r| r["kind"] == "crack"), "crack 记录");
    assert!(results.iter().any(|r| r["kind"] == "unwrap"), "unwrap 记录");
    // keyword_hit 记录的 file/offset 字段齐全。
    let any_hit = results
        .iter()
        .find(|r| r["kind"] == "keyword_hit")
        .expect("at least one hit");
    assert!(any_hit["file"].as_str().is_some());
    assert!(any_hit["offset"].is_u64());
    assert!(any_hit["channel"].as_str().is_some());
}

// ---------- 空目录 → 退出码 1 ----------

#[test]
fn auto_empty_dir_exit_1() {
    let g = TempGuard::new("auto_empty");
    let outcome = auto_run(g.path(), None, &[]).expect("auto");
    assert_eq!(outcome.exit_code, EXIT_NO_ARCHIVE);
    assert_eq!(outcome.report.summary["found"], 0);
}

// ---------- --pattern 自定义正则通道 ----------

#[test]
fn auto_custom_pattern_channel() {
    let g = TempGuard::new("auto_custom");
    // 必须存在压缩包，流水线才会推进到关键字搜索阶段。
    g.write(
        "a.zip",
        &make_clean_zip_bytes(&[("data.txt", b"plain data")]),
    );
    g.write("note.txt", b"SECRET-TOKEN: MISC-2026-XYZ");

    let patterns = vec!["MISC-\\d{4}-[A-Z]+".to_string()];
    let outcome = auto_run(g.path(), None, &patterns).expect("auto");
    assert_eq!(outcome.exit_code, EXIT_OK);

    let results = &outcome.report.results;
    assert!(
        results.iter().any(|r| r["kind"] == "keyword_hit"
            && r["channel"] == "custom"
            && r["value"].as_str() == Some("MISC-2026-XYZ")),
        "custom 正则通道应命中 MISC-2026-XYZ"
    );
}

// ---------- 冒烟等价：目录内两个不同密码的真加密 zip 都爆出 → 退出码 0 ----------

/// 对应 C1 修复的冒烟场景：auto 依次处理第 2 个真加密 zip 时不得复用
/// 第 1 个的 TLS 归档缓存（修复前会在旧归档上解密 → 真密码被丢弃 → 退出码 3）。
/// 两个密码（password / 123456）均在内嵌字典前 40 行。
#[test]
fn auto_two_real_encrypted_zips_both_cracked_exit_0() {
    let g = TempGuard::new("auto_two_pw");
    g.write(
        "alpha.zip",
        &build_zip_bytes(&[ZipEntrySpec::encrypted(
            "flag1.txt",
            b"flag{zip_one_smoke}",
            "password",
        )]),
    );
    g.write(
        "beta.zip",
        &build_zip_bytes(&[ZipEntrySpec::encrypted(
            "flag2.txt",
            b"flag{zip_two_smoke}",
            "123456",
        )]),
    );

    let outcome = auto_run(g.path(), None, &[]).expect("auto");
    assert_eq!(outcome.exit_code, EXIT_OK);

    let s = &outcome.report.summary;
    assert_eq!(s["cracked"].as_u64(), Some(2), "两个真加密 zip 都要爆出");

    let mut pws: Vec<&str> = s["passwords"]
        .as_array()
        .expect("passwords 数组")
        .iter()
        .filter_map(|p| p["password"].as_str())
        .collect();
    pws.sort_unstable();
    assert_eq!(pws, vec!["123456", "password"], "两个密码都要报出");

    let results = &outcome.report.results;
    assert!(
        keyword_hit_value(results, "flag{zip_one_smoke}"),
        "alpha 解密产物应命中"
    );
    assert!(
        keyword_hit_value(results, "flag{zip_two_smoke}"),
        "beta 解密产物应命中"
    );
}

// ---------- AES 多包缓存：必须走 ZipArchive/TLS 路径且不串档 ----------

#[test]
fn auto_two_aes_archives_keep_tls_cache_isolated() {
    let g = TempGuard::new("auto_aes_tls");
    g.write(
        "alpha-aes.zip",
        &aes_zip("flag1.txt", b"flag{aes_zip_one}", "password"),
    );
    g.write(
        "beta-aes.zip",
        &aes_zip("flag2.txt", b"flag{aes_zip_two}", "123456"),
    );

    let outcome = auto_run(g.path(), None, &[]).expect("auto AES archives");
    assert_eq!(outcome.exit_code, EXIT_OK);
    assert_eq!(outcome.report.summary["cracked"], 2);

    let mut passwords: Vec<&str> = outcome.report.summary["passwords"]
        .as_array()
        .expect("passwords array")
        .iter()
        .filter_map(|entry| entry["password"].as_str())
        .collect();
    passwords.sort_unstable();
    assert_eq!(passwords, vec!["123456", "password"]);
    assert!(keyword_hit_value(
        &outcome.report.results,
        "flag{aes_zip_one}"
    ));
    assert!(keyword_hit_value(
        &outcome.report.results,
        "flag{aes_zip_two}"
    ));
}

// ---------- 爆破失败场景：退出码 3 ----------

#[test]
fn auto_crack_missing_exit_3() {
    let g = TempGuard::new("auto_miss");
    // 密码不在内嵌字典 → crack 失败 → crack_missing → 退出码 3。
    g.write(
        "hard.zip",
        &build_zip_bytes(&[ZipEntrySpec::encrypted(
            "flag.txt",
            b"flag{unreachable}",
            "zzz_pw_never_in_dict",
        )]),
    );
    let outcome = auto_run(g.path(), None, &[]).expect("auto");
    let mut error_messages = Vec::new();
    for value in &outcome.report.results {
        if value["kind"].as_str() == Some("error") {
            error_messages.push(value["message"].as_str().unwrap_or("").to_string());
        }
    }
    assert_eq!(
        outcome.exit_code, EXIT_CRACK_FAILED,
        "crack 失败映射退出码 3；error 记录: {error_messages:?}"
    );
    // 关键字搜索仍会执行（unreachable 明文不在任何产物中）。
    let results = &outcome.report.results;
    assert!(
        !keyword_hit_value(results, "flag{unreachable}"),
        "未解包不应搜到加密明文"
    );
}
