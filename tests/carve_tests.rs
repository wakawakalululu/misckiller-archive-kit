//! carve 集成测试：嵌入扫描/自动分离、字节反向恢复、hex/base64 解码恢复、
//! 递归 unwrap、zip bomb 护栏、符号链接逃逸拒绝与路径安全化。

mod common;

use std::io::Read;

use common::{
    build_zip_bytes, make_base64_zip_text, make_clean_zip_bytes, make_nested_zip_bytes,
    make_png_with_zip_tail, make_reversed_zip_bytes, TempGuard, ZipEntrySpec,
};
use misckiller_archive_kit::carve::{
    carve_cmd, carve_file, sanitize_zip_path, scan_embedded, unwrap_recursive, unwrap_zip,
    zip_span, UnwrapLimits, UnwrapState,
};
use misckiller_archive_kit::crack::{crc32, zipcrypto_encrypt};
use misckiller_archive_kit::{EXIT_NO_ARCHIVE, EXIT_OK};

/// 样本 zip：zip crate 写侧，单条目 flag.txt。
fn sample_zip() -> Vec<u8> {
    make_clean_zip_bytes(&[("flag.txt", b"flag{carved_ok}".as_slice())])
}

// ---------- 嵌入扫描（binwalk 式） ----------

#[test]
fn scan_embedded_finds_zip_tail_in_png() {
    let png = make_png_with_zip_tail(&sample_zip());
    let hits = scan_embedded(&png, &[]);
    let zip_hits: Vec<_> = hits.iter().filter(|h| h.kind == "zip").collect();
    assert!(
        zip_hits.iter().any(|h| h.offset > 0 && h.span.is_some()),
        "PNG 尾部 zip 应以非零偏移命中且 EOCD 界定跨度"
    );
    // 偏移 0 无本体命中（PNG 魔数不在表内）。
    assert!(!hits.iter().any(|h| h.offset == 0));
}

#[test]
fn scan_embedded_marks_body_type_at_offset_zero() {
    let hits = scan_embedded(&sample_zip(), &[]);
    assert!(
        hits.iter().any(|h| h.offset == 0 && h.kind == "zip"),
        "zip 本体在偏移 0 标记为本体类型"
    );
}

#[test]
fn zip_span_bounds_embedded_zip() {
    let png = make_png_with_zip_tail(&sample_zip());
    let zip_start = png.len() - sample_zip().len();
    let span = zip_span(&png, zip_start).expect("span");
    assert_eq!(span, (zip_start as u64, png.len() as u64));
}

// ---------- 自动分离：PNG 藏 zip → 切出可读产物 ----------

#[test]
fn carve_extracts_embedded_zip_from_png() {
    let png = make_png_with_zip_tail(&sample_zip());
    let g = TempGuard::new("crv_png");
    let p = g.write("hidden.png", &png);

    let out = carve_file(&p, None, false).expect("carve");
    assert_eq!(out.carved_files.len(), 1);
    assert!(out.reversed.is_none(), "已有嵌入切出时不应触发反向");

    // 产物是合法 zip 且内容可读。
    let carved = out.carved_files[0].clone();
    let name = carved.file_name().unwrap().to_string_lossy().to_string();
    assert!(
        name.starts_with("hidden.png."),
        "命名 <原名>.<offset>.<ext>"
    );
    assert!(name.ends_with(".zip"));
    let f = std::fs::File::open(&carved).unwrap();
    let mut ar = zip::ZipArchive::new(f).expect("carved is valid zip");
    let mut buf = Vec::new();
    ar.by_name("flag.txt")
        .expect("entry")
        .read_to_end(&mut buf)
        .expect("read");
    assert_eq!(buf, b"flag{carved_ok}");
}

// ---------- 反向恢复（"压缩包反向"） ----------

#[test]
fn carve_reverse_recovers_zip() {
    let reversed = make_reversed_zip_bytes(&sample_zip());
    let g = TempGuard::new("crv_rev");
    let p = g.write("reversed.bin", &reversed);

    let out = carve_file(&p, None, false).expect("carve");
    let rev_path = out.reversed.expect("反向恢复应命中");
    // 产物内容 = 反转回去的原始 zip。
    assert_eq!(std::fs::read(&rev_path).unwrap(), sample_zip());
    assert!(rev_path.to_string_lossy().ends_with("reversed.bin.rev"));
}

// ---------- 解码恢复：base64 与 hex ----------

#[test]
fn carve_decodes_base64_text_zip() {
    let b64_text = make_base64_zip_text(&sample_zip());
    let g = TempGuard::new("crv_b64");
    let p = g.write("payload.txt", b64_text.as_bytes());

    let out = carve_file(&p, None, false).expect("carve");
    assert_eq!(out.decoded.len(), 1, "base64 通道应恢复出 zip");
    let decoded = out.decoded[0].clone();
    assert!(decoded.to_string_lossy().ends_with(".b64.decoded"));
    assert_eq!(std::fs::read(&decoded).unwrap(), sample_zip());
}

#[test]
fn carve_decodes_hex_text_zip() {
    let hex_text: String = sample_zip().iter().map(|b| format!("{:02x}", b)).collect();
    let g = TempGuard::new("crv_hex");
    let p = g.write("payload.txt", hex_text.as_bytes());

    let out = carve_file(&p, None, false).expect("carve");
    assert_eq!(out.decoded.len(), 1, "hex 通道应恢复出 zip");
    let decoded = out.decoded[0].clone();
    assert!(decoded.to_string_lossy().ends_with(".hex.decoded"));
    assert_eq!(std::fs::read(&decoded).unwrap(), sample_zip());
}

// ---------- 纯 zip 本体不产生误报切出 ----------

#[test]
fn carve_pure_zip_no_false_carve() {
    let g = TempGuard::new("crv_pure");
    let p = g.write("plain.zip", &sample_zip());
    let out = carve_file(&p, None, false).expect("carve");
    assert!(out.is_empty(), "zip 本体（EOCD 尾签自然存在）不应切出垃圾");
}

#[test]
fn carve_cmd_exit_codes() {
    let g = TempGuard::new("crv_cmd");
    // 有嵌入 zip → 退出码 0。
    let png = g.write("hidden.png", &make_png_with_zip_tail(&sample_zip()));
    let (_, _, code) = carve_cmd(&png, None, false).expect("carve_cmd");
    assert_eq!(code, EXIT_OK);

    // 纯 zip 本体无嵌入 → 退出码 1。
    let plain = g.write("plain.zip", &sample_zip());
    let (_, _, code) = carve_cmd(&plain, None, false).expect("carve_cmd");
    assert_eq!(code, EXIT_NO_ARCHIVE);
}

// ---------- 递归 unwrap ----------

#[test]
fn unwrap_nested_zip_recursive() {
    let inner = build_zip_bytes(&[ZipEntrySpec::stored("flag.txt", b"flag{nested_unwrap}")]);
    let outer = make_nested_zip_bytes(&inner);
    let g = TempGuard::new("crv_nest");
    let p = g.write("outer.zip", &outer);

    let mut state = UnwrapState::default();
    let mut hits = Vec::new();
    let o = unwrap_recursive(&p, None, &UnwrapLimits::default(), 0, &mut state, &mut hits)
        .expect("unwrap");
    assert!(o.nested_zips >= 1, "应发现并递归解包 inner.zip");
    assert!(o.archives >= 2, "外层 + 内层两次解包");

    let flag = p
        .parent()
        .unwrap()
        .join("outer_extracted")
        .join("inner_extracted")
        .join("flag.txt");
    assert_eq!(std::fs::read(&flag).unwrap(), b"flag{nested_unwrap}");
}

// ---------- zip bomb 护栏：触发返回 Err 且不 panic ----------

#[test]
fn unwrap_zip_bomb_guard_triggers() {
    let bomb = build_zip_bytes(&[ZipEntrySpec::stored("big.bin", &[0x41u8; 100])]);
    let g = TempGuard::new("crv_bomb");
    let p = g.write("bomb.zip", &bomb);

    let limits = UnwrapLimits {
        max_depth: 2,
        max_total_bytes: 10,
        max_entries: 100,
    };
    let mut state = UnwrapState::default();
    let r = unwrap_zip(&p, &g.path().join("out"), None, &limits, &mut state);
    assert!(r.is_err(), "总量护栏触发应返回 Err");
    assert!(state.truncated, "护栏状态应标记 truncated");
}

#[test]
fn unwrap_depth_limit_stops_recursion() {
    // 三层嵌套，深度上限 1：只解外层，不再深入。
    let l3 = build_zip_bytes(&[ZipEntrySpec::stored("deepest.txt", b"deep")]);
    let l2 = make_nested_zip_bytes(&l3);
    let l1 = make_nested_zip_bytes(&l2);
    let g = TempGuard::new("crv_depth");
    let p = g.write("l1.zip", &l1);

    let limits = UnwrapLimits {
        max_depth: 1,
        max_total_bytes: 512 * 1024 * 1024,
        max_entries: 10000,
    };
    let mut state = UnwrapState::default();
    let mut hits = Vec::new();
    let o = unwrap_recursive(&p, None, &limits, 0, &mut state, &mut hits).expect("unwrap");
    // 外层解出 inner.zip，但深度 1 达上限不再递归（无第三层产物）。
    let inner_zip = p.parent().unwrap().join("l1_extracted").join("inner.zip");
    assert!(inner_zip.exists(), "第二层 inner.zip 已解出");
    let inner_extracted = p
        .parent()
        .unwrap()
        .join("l1_extracted")
        .join("inner_extracted");
    assert!(!inner_extracted.exists(), "深度上限内不再递归第三层");
    assert_eq!(o.archives, 1, "只解包了外层");
}

// ---------- 符号链接逃逸拒绝 ----------

#[test]
fn unwrap_symlink_rejected() {
    let b = build_zip_bytes(&[
        ZipEntrySpec::symlink("evil", "/etc/passwd"),
        ZipEntrySpec::stored("ok.txt", b"fine"),
    ]);
    let g = TempGuard::new("crv_symlink");
    let p = g.write("evil.zip", &b);
    let out_dir = g.path().join("out");

    let mut state = UnwrapState::default();
    let n = unwrap_zip(&p, &out_dir, None, &UnwrapLimits::default(), &mut state).expect("unwrap");
    assert_eq!(n, 1, "仅 ok.txt 落盘");
    assert_eq!(state.skipped_symlinks, 1);
    assert!(!out_dir.join("evil").exists(), "符号链接不得落盘");
    assert_eq!(std::fs::read(out_dir.join("ok.txt")).unwrap(), b"fine");
}

// ---------- 加密条目：无密码跳过 / 有密码解出 ----------

fn encrypted_zip_bytes() -> Vec<u8> {
    let plain = b"secret data";
    let cipher = zipcrypto_encrypt(plain, b"pw123", crc32(plain));
    build_zip_bytes(&[ZipEntrySpec {
        name: "sec.txt".to_string(),
        data: cipher,
        local_flags: 0x0001,
        central_flags: 0x0001,
        method: 0,
        crc32: crc32(plain),
        uncompressed_size: plain.len() as u64,
        external_attr: (0o100644 << 16),
    }])
}

#[test]
fn unwrap_encrypted_without_password_skipped() {
    let g = TempGuard::new("crv_enc_nopw");
    let p = g.write("enc.zip", &encrypted_zip_bytes());
    let out_dir = g.path().join("out");

    let mut state = UnwrapState::default();
    let n = unwrap_zip(&p, &out_dir, None, &UnwrapLimits::default(), &mut state).expect("unwrap");
    assert_eq!(n, 0);
    assert_eq!(state.skipped_encrypted, 1);
    assert!(!out_dir.join("sec.txt").exists());
}

#[test]
fn unwrap_encrypted_with_password_extracts() {
    let g = TempGuard::new("crv_enc_pw");
    let p = g.write("enc.zip", &encrypted_zip_bytes());
    let out_dir = g.path().join("out");

    let mut state = UnwrapState::default();
    let n = unwrap_zip(
        &p,
        &out_dir,
        Some("pw123"),
        &UnwrapLimits::default(),
        &mut state,
    )
    .expect("unwrap");
    assert_eq!(n, 1);
    assert_eq!(
        std::fs::read(out_dir.join("sec.txt")).unwrap(),
        b"secret data"
    );
}

// ---------- zip slip 路径安全化（单元） ----------

#[test]
fn sanitize_zip_path_strips_escape_segments() {
    assert_eq!(sanitize_zip_path("../../etc/passwd"), "etc/passwd");
    assert_eq!(sanitize_zip_path("C:\\evil\\x"), "evil/x");
    assert_eq!(sanitize_zip_path("a/./b"), "a/b");
    assert_eq!(sanitize_zip_path("/abs/path"), "abs/path");
    assert_eq!(sanitize_zip_path("..\\..\\win.ini"), "win.ini");
}

// ---------- M3 回归：多条目 zip 本体条目不得被误当嵌入切出 ----------

#[test]
fn carve_multi_entry_zip_no_self_carving() {
    // ≥3 条目的 zip：第 2+ 个条目的本地头/中央头是本体结构。修复前被嵌入
    // 扫描误当载荷（span=None 时切至文件尾 → 巨型副本，auto 阶段 6 对
    // _misckiller_work 产物再来一轮会按条目数平方膨胀）。
    let b = build_zip_bytes(&[
        ZipEntrySpec::stored("a.txt", b"alpha"),
        ZipEntrySpec::stored("b.txt", b"beta"),
        ZipEntrySpec::stored("c.txt", b"gamma"),
    ]);
    let g = TempGuard::new("crv_multi");
    let p = g.write("multi.zip", &b);

    let out = carve_file(&p, None, false).expect("carve");
    assert!(
        out.carved_files.is_empty(),
        "zip 本体条目不得被切出，实际切出 {:?}",
        out.carved_files
    );
}

// ---------- M2 回归：谎报 uncompressed_size 的炸弹被限流读拦截 ----------

/// 把全部 LFH(+22)/CDH(+24) 的 uncompressed_size 字段补丁为 10
///（csize/crc 保持真实：zip crate 可正常解压，仅声明值谎言，声明预检拦不住）。
fn patch_declared_usize(data: &mut [u8]) {
    let mut i = 0usize;
    while i + 4 <= data.len() {
        if &data[i..i + 4] == b"PK\x03\x04" {
            data[i + 22..i + 26].copy_from_slice(&10u32.to_le_bytes());
            i += 4;
        } else if &data[i..i + 4] == b"PK\x01\x02" {
            data[i + 24..i + 28].copy_from_slice(&10u32.to_le_bytes());
            i += 4;
        } else {
            i += 1;
        }
    }
}

#[test]
fn unwrap_zip_bomb_lying_declared_size_blocked() {
    // 实际 2000 字节 Stored 条目、声明 uncompressed_size=10：声明预检放行
    //（10 < 1000），限流读只读「护栏余额 + 1」字节，实际解压 2000 字节
    // 超出余额 → 必须拦截（修复前 read_to_end 无上限读入内存）。
    let mut b = build_zip_bytes(&[ZipEntrySpec::stored("big.bin", &[0x41u8; 2000])]);
    patch_declared_usize(&mut b);
    let g = TempGuard::new("crv_bomb2");
    let p = g.write("lying.zip", &b);

    let limits = UnwrapLimits {
        max_depth: 2,
        max_total_bytes: 1000,
        max_entries: 100,
    };
    let mut state = UnwrapState::default();
    let r = unwrap_zip(&p, &g.path().join("out"), None, &limits, &mut state);
    // 双保险：zip crate 9.x 对「实际解压 > 声明 uncompressed_size」内建拦截
    //（实测报 IO error: File is larger than its declared uncompressed size），
    // 本地限流读护栏（take(budget+1)）在其行为变化时兜底；任一触发均 Err。
    assert!(
        r.is_err(),
        "谎报尺寸的炸弹必须被拦截（zip crate 内建防护或本地限流读护栏）"
    );
    assert_eq!(state.total_entries, 0, "被拦炸弹不得有条目落盘");
    assert!(
        !g.path().join("out").join("big.bin").exists(),
        "炸弹条目不得落盘"
    );
}

// ---------- M4 回归：--deep 递归挖出产物中的产物 ----------

#[test]
fn carve_deep_recurses_into_products() {
    // 三层链：PNG 尾藏 zip1 → zip1 条目 content.txt = base64(zip2) 文本
    // → zip2 条目 flag.txt。--deep 须沿链挖出 zip2；非 deep 只切出 zip1。
    let inner = build_zip_bytes(&[ZipEntrySpec::stored("flag.txt", b"flag{deep_dug}")]);
    let mid = build_zip_bytes(&[ZipEntrySpec::stored(
        "content.txt",
        make_base64_zip_text(&inner).as_bytes(),
    )]);
    let png_bytes = make_png_with_zip_tail(&mid);
    let g = TempGuard::new("crv_deep");
    let p = g.write("deep.png", &png_bytes);

    // 非 deep：只切出嵌入 zip1（content.txt 未落盘，无解码产物）。
    let shallow = carve_file(&p, None, false).expect("carve shallow");
    assert_eq!(shallow.carved_files.len(), 1, "非 deep 只切出嵌入 zip1");
    assert!(shallow.decoded.is_empty(), "非 deep 无解码产物");

    // --deep：zip1 解包出 content.txt → base64 通道解码出 zip2 → 读出 flag。
    let deep = carve_file(&p, None, true).expect("carve deep");
    assert!(!deep.decoded.is_empty(), "--deep 应沿链解码出 zip2");
    let z2 = deep
        .decoded
        .iter()
        .find(|q| {
            std::fs::read(q)
                .map(|d| misckiller_archive_kit::zipinfo::sniff_head(&d).is_some())
                .unwrap_or(false)
        })
        .expect("解码产物中应含可嗅探的 zip2");
    let f = std::fs::File::open(z2).unwrap();
    let mut ar = zip::ZipArchive::new(f).expect("解码产物应为合法 zip");
    let mut buf = Vec::new();
    ar.by_name("flag.txt")
        .expect("entry")
        .read_to_end(&mut buf)
        .expect("read");
    assert_eq!(buf, b"flag{deep_dug}", "--deep 挖出了产物中的产物");
}
