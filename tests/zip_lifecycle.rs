//! ZIP 生命周期集成测试：detect 判定词表（clean / pseudo-encrypted /
//! real-encrypted / inconsistent）、fix/fake 按位操作与其他位保护、往返与退出码。

mod common;

use std::path::PathBuf;

use common::{
    build_zip_bytes, make_clean_zip_bytes, patch_central_bit0, patch_local_bit0, TempGuard,
    ZipEntrySpec,
};
use misckiller_archive_kit::pseudo::{
    classify_zip, detect_cmd, fake_zip_file, fix_cmd, fix_zip_file,
};
use misckiller_archive_kit::zipinfo::{find_eocd, parse_zip_bytes};
use misckiller_archive_kit::{
    EXIT_FIX_FAILED, EXIT_NO_ARCHIVE, EXIT_OK, VERDICT_CLEAN, VERDICT_INCONSISTENT, VERDICT_PSEUDO,
    VERDICT_REAL,
};

/// 手写构造器产物：单 Stored 条目 hello.txt（内容 "hello world"）。
fn hello_zip_bytes() -> Vec<u8> {
    build_zip_bytes(&[ZipEntrySpec::stored("hello.txt", b"hello world")])
}

/// 内存 zip 的整体判定。
fn verdict_of(bytes: &[u8]) -> &'static str {
    let path = PathBuf::from("mem.zip");
    let info = parse_zip_bytes(bytes, &path).expect("parse zip");
    classify_zip(&info)
}

// ---------- fixture 1：干净 zip ----------

#[test]
fn detect_clean_zipcrate_built_zip() {
    let g = TempGuard::new("lc_clean");
    let p = g.write("clean.zip", &make_clean_zip_bytes(&[("a.txt", b"data")]));
    let out = detect_cmd(&p).expect("detect");
    assert_eq!(out.exit_code, EXIT_OK);
    assert_eq!(out.report.summary["verdict"], VERDICT_CLEAN);
    assert_eq!(out.report.summary["entries"], 1);
}

#[test]
fn detect_handbuilt_clean_zip() {
    let g = TempGuard::new("lc_clean2");
    let p = g.write("clean2.zip", &hello_zip_bytes());
    let out = detect_cmd(&p).expect("detect");
    assert_eq!(out.exit_code, EXIT_OK);
    assert_eq!(out.report.summary["verdict"], VERDICT_CLEAN);
}

// ---------- fixture 2：伪加密（仅中央头置位，写完二进制补丁） ----------

#[test]
fn detect_pseudo_zip() {
    let mut b = hello_zip_bytes();
    patch_central_bit0(&mut b);
    assert_eq!(verdict_of(&b), VERDICT_PSEUDO);

    let g = TempGuard::new("lc_pseudo");
    let p = g.write("pseudo.zip", &b);
    let out = detect_cmd(&p).expect("detect");
    assert_eq!(out.exit_code, EXIT_OK);
    assert_eq!(out.report.summary["verdict"], VERDICT_PSEUDO);

    // 逐条目报告：条目名 | 本地flag | 中央flag | 判定 | 建议动作。
    let e = &out.report.entries[0];
    assert_eq!(e["name"], "hello.txt");
    assert_eq!(e["local_flags"], "0x0000");
    assert_eq!(e["central_flags"], "0x0001");
    assert_eq!(e["verdict"], VERDICT_PSEUDO);
    assert!(e["action"].as_str().unwrap().contains("fix"));
}

// ---------- inconsistent（本地=1 中央=0） ----------

#[test]
fn detect_inconsistent_zip() {
    let mut b = hello_zip_bytes();
    patch_local_bit0(&mut b);
    assert_eq!(verdict_of(&b), VERDICT_INCONSISTENT);

    let g = TempGuard::new("lc_incons");
    let p = g.write("incons.zip", &b);
    let out = detect_cmd(&p).expect("detect");
    assert_eq!(out.exit_code, EXIT_OK);
    assert_eq!(out.report.summary["verdict"], VERDICT_INCONSISTENT);
}

// ---------- fixture 3：ZipCrypto 真加密（手写加密器，密码已知） ----------

#[test]
fn detect_real_encrypted_zip() {
    let b = build_zip_bytes(&[ZipEntrySpec::encrypted("sec.txt", &[0x41u8; 32], "pw123")]);
    assert_eq!(verdict_of(&b), VERDICT_REAL);

    let g = TempGuard::new("lc_real");
    let p = g.write("real.zip", &b);
    let out = detect_cmd(&p).expect("detect");
    assert_eq!(out.report.summary["verdict"], VERDICT_REAL);
    assert_eq!(out.report.entries[0]["verdict"], VERDICT_REAL);
}

// ---------- 非 zip 文件 → 退出码 1 ----------

#[test]
fn detect_non_zip_exit_1() {
    let g = TempGuard::new("lc_nonzip");
    let p = g.write("plain.txt", b"just some text without any archive magic");
    let out = detect_cmd(&p).expect("detect");
    assert_eq!(out.exit_code, EXIT_NO_ARCHIVE);
    assert_eq!(out.report.summary["verdict"], "not-an-archive");
}

// ---------- fix：默认写 *.fixed.zip 副本且产物可被 zip crate 打开 ----------

#[test]
fn fix_pseudo_writes_fixed_copy_readable() {
    let mut b = hello_zip_bytes();
    patch_central_bit0(&mut b);
    let g = TempGuard::new("lc_fix");
    let p = g.write("pseudo.zip", &b);

    let summary = fix_zip_file(&p, false, None).expect("fix");
    assert_eq!(summary.fixed_entries, 1);
    assert_eq!(summary.skipped_real, 0);
    assert!(summary
        .output
        .to_string_lossy()
        .ends_with("pseudo.fixed.zip"));
    assert!(summary.output.exists());

    // 产物判定 clean。
    let fixed_bytes = std::fs::read(&summary.output).unwrap();
    assert_eq!(verdict_of(&fixed_bytes), VERDICT_CLEAN);

    // 产物可被 zip crate 打开并读取原始内容。
    let f = std::fs::File::open(&summary.output).unwrap();
    let mut ar = zip::ZipArchive::new(f).expect("zip crate open fixed");
    let mut buf = Vec::new();
    ar.by_name("hello.txt")
        .expect("by_name")
        .read_to_end(&mut buf)
        .expect("read entry");
    assert_eq!(buf, b"hello world");
}

// ---------- fix --in-place：原地清位（本地+中央一致） ----------

#[test]
fn fix_in_place_clears_both_headers() {
    let mut b = hello_zip_bytes();
    patch_central_bit0(&mut b);
    let g = TempGuard::new("lc_fixip");
    let p = g.write("pseudo.zip", &b);

    let summary = fix_zip_file(&p, true, None).expect("fix");
    assert_eq!(summary.output, p);

    let raw = std::fs::read(&p).unwrap();
    let path = p.to_path_buf();
    let info = parse_zip_bytes(&raw, &path).unwrap();
    assert_eq!(classify_zip(&info), VERDICT_CLEAN);
    for e in &info.entries {
        assert_eq!(e.local_flags & 0x0001, 0, "local bit0");
        assert_eq!(e.central_flags & 0x0001, 0, "central bit0");
    }
}

// ---------- fix 真加密 → 退出码 2 ----------

#[test]
fn fix_real_encrypted_exit_code_2() {
    let b = build_zip_bytes(&[ZipEntrySpec::encrypted("sec.txt", &[0x41u8; 32], "pw123")]);
    let g = TempGuard::new("lc_fixreal");
    let p = g.write("real.zip", &b);
    let out = fix_cmd(&p, false).expect("fix_cmd");
    assert_eq!(out.exit_code, EXIT_FIX_FAILED);
    assert_eq!(out.report.summary["skipped_real"], 1);
    assert_eq!(out.report.summary["fixed_entries"], 0);
}

// ---------- fix 按位操作：不破坏 bit3(0x0008)/bit11(0x0800) ----------

#[test]
fn fix_preserves_other_flag_bits() {
    let mut e = ZipEntrySpec::stored("u.txt", b"utf8 data");
    e.local_flags = 0x0008; // bit3 数据描述符
    e.central_flags = 0x0801; // bit11 UTF-8 + bit0
    let b = build_zip_bytes(&[e]);
    let g = TempGuard::new("lc_bits");
    let p = g.write("bits.zip", &b);

    let summary = fix_zip_file(&p, false, None).expect("fix");
    let raw = std::fs::read(&summary.output).unwrap();
    let info = parse_zip_bytes(&raw, &summary.output.clone()).unwrap();
    let e2 = &info.entries[0];
    // bit0 已清除，其余位原样保留。
    assert_eq!(e2.local_flags, 0x0008, "local bit3 必须保留");
    assert_eq!(
        e2.central_flags, 0x0800,
        "central bit11 必须保留、bit0 已清"
    );
}

// ---------- fake → detect → fix 往返 ----------

#[test]
fn fake_then_fix_roundtrip() {
    let b = hello_zip_bytes();
    let g = TempGuard::new("lc_fake");
    let p = g.write("clean.zip", &b);

    // fake：仅中央目录 bit0 置位（经典 ZipCenOp 形态），默认写 *.fake.zip。
    let fake = fake_zip_file(&p, false).expect("fake");
    assert_eq!(fake.fixed_entries, 1);
    assert!(fake.output.to_string_lossy().ends_with("clean.fake.zip"));

    let faked_bytes = std::fs::read(&fake.output).unwrap();
    assert_eq!(verdict_of(&faked_bytes), VERDICT_PSEUDO);
    let path = fake.output.clone();
    let info = parse_zip_bytes(&faked_bytes, &path).unwrap();
    assert_eq!(info.entries[0].local_flags & 0x0001, 0, "本地头保持原样");
    assert_eq!(info.entries[0].central_flags & 0x0001, 0x0001);

    // fix 往返：伪加密 → clean。
    let fixed = fix_zip_file(&fake.output, false, None).expect("fix");
    let fixed_bytes = std::fs::read(&fixed.output).unwrap();
    assert_eq!(verdict_of(&fixed_bytes), VERDICT_CLEAN);
}

// ---------- H1 回归：fix clean / 全 real 不写产物、退出码正确 ----------

#[test]
fn fix_cmd_clean_file_exit_0_no_output_written() {
    // 原缺陷：already_clean 时跳过写文件但 output 仍取 derived_path（不存在），
    // fix_cmd 无条件 map_or_read 产物 → NotFound → 退出 4。修复后退出 0。
    let g = TempGuard::new("lc_fixclean");
    let p = g.write("clean.zip", &hello_zip_bytes());

    let out = fix_cmd(&p, false).expect("fix_cmd");
    assert_eq!(
        out.exit_code, EXIT_OK,
        "already_clean 应退出 0（原缺陷报 IO 错退出 4）"
    );
    assert_eq!(out.report.summary["already_clean"], true);
    assert_eq!(out.report.summary["fixed_entries"], 0);
    let mut names: Vec<String> = std::fs::read_dir(g.path())
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().to_string()))
        .collect();
    names.sort();
    assert_eq!(names, vec!["clean.zip"], "already_clean 不得写出副本");
}

#[test]
fn fix_cmd_all_real_no_meaningless_copy() {
    // 全部条目为真加密时无可修复内容：不写出与源相同的无意义副本。
    let b = build_zip_bytes(&[ZipEntrySpec::encrypted("sec.txt", &[0x41u8; 32], "pw123")]);
    let g = TempGuard::new("lc_fixreal2");
    let p = g.write("real.zip", &b);

    let out = fix_cmd(&p, false).expect("fix_cmd");
    assert_eq!(out.exit_code, EXIT_FIX_FAILED);
    assert_eq!(out.report.summary["skipped_real"], 1);
    assert_eq!(out.report.summary["fixed_entries"], 0);
    let mut names: Vec<String> = std::fs::read_dir(g.path())
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().to_string()))
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["real.zip"],
        "全 real 不得写出 *.fixed.zip 无意义副本"
    );
}

// ---------- SFX / prefix：偏移以 ZIP 本体为基准 ----------

#[test]
fn parse_and_fix_prefixed_zip_uses_archive_base() {
    let mut zip = hello_zip_bytes();
    patch_central_bit0(&mut zip);
    let prefix = b"MZ fake SFX stub\x00\x01\x02\x03";
    let mut bytes = prefix.to_vec();
    bytes.extend_from_slice(&zip);

    let path = PathBuf::from("prefixed.zip");
    let info = parse_zip_bytes(&bytes, &path).expect("parse prefixed zip");
    assert!(info.layout_certain, "前缀布局必须唯一");
    assert_eq!(info.layout.archive_base, prefix.len() as u64);
    assert_eq!(info.entries[0].lfh_offset, prefix.len() as u64);
    assert!(info.entries[0].central_offset > prefix.len() as u64);
    assert!(info.entries[0].data_start > info.entries[0].lfh_offset);

    let g = TempGuard::new("lc_sfx");
    let source = g.write("prefixed.zip", &bytes);
    let summary = fix_zip_file(&source, false, None).expect("fix prefixed zip");
    let fixed = std::fs::read(&summary.output).expect("read fixed");
    assert_eq!(
        &fixed[..prefix.len()],
        prefix,
        "SFX/prefix 字节必须原样保留"
    );

    let fixed_info = parse_zip_bytes(&fixed, &summary.output).expect("parse fixed");
    assert_eq!(fixed_info.layout.archive_base, prefix.len() as u64);
    assert_eq!(classify_zip(&fixed_info), VERDICT_CLEAN);
    assert_eq!(std::fs::read(&source).expect("read source"), bytes);
}

#[test]
fn parse_prefixed_zip_with_absolute_offsets_does_not_double_apply_base() {
    let mut zip = hello_zip_bytes();
    patch_central_bit0(&mut zip);
    let prefix = b"ABSOLUTE-OFFSET-SFX";
    let base = prefix.len() as u32;

    // 某些 SFX 生成器把 prefix 长度写进 CDH/EOCD 偏移；此时 archive_base=0，
    // 不能因为文件不以 LFH 开头就再次叠加 prefix。
    let mut cursor = 0usize;
    while cursor + 4 <= zip.len() {
        if &zip[cursor..cursor + 4] == b"PK\x01\x02" {
            let off = cursor + 42;
            let value = u32::from_le_bytes(zip[off..off + 4].try_into().expect("lfh offset"));
            zip[off..off + 4].copy_from_slice(&(value + base).to_le_bytes());
        }
        cursor += 1;
    }
    let eocd = find_eocd(&zip).expect("find eocd").0 as usize;
    let cd_off = eocd + 16;
    let value = u32::from_le_bytes(zip[cd_off..cd_off + 4].try_into().expect("cd offset"));
    zip[cd_off..cd_off + 4].copy_from_slice(&(value + base).to_le_bytes());

    let mut bytes = prefix.to_vec();
    bytes.extend_from_slice(&zip);
    let info = parse_zip_bytes(&bytes, &PathBuf::from("absolute.zip")).expect("parse absolute sfx");
    assert!(info.layout_certain);
    assert_eq!(info.layout.archive_base, 0);
    assert_eq!(info.entries[0].lfh_offset, prefix.len() as u64);

    let g = TempGuard::new("lc_sfxabs");
    let source = g.write("absolute.zip", &bytes);
    let summary = fix_zip_file(&source, false, None).expect("fix absolute sfx");
    let fixed = std::fs::read(&summary.output).expect("read fixed absolute sfx");
    let fixed_info = parse_zip_bytes(&fixed, &summary.output).expect("parse fixed absolute sfx");
    assert_eq!(fixed_info.layout.archive_base, 0);
    assert_eq!(classify_zip(&fixed_info), VERDICT_CLEAN);
}

#[test]
fn parse_and_fix_prefixed_zip64_uses_zip64_offsets() {
    // zip 9.x 写入器对 小文件 不再生成 ZIP64 结构（large_file 只在超过
    // 4GiB 阈值时生效），因此手工构造最小 ZIP64 fixture：zip64 extra
    // （0x0001）占位尺寸 + 经典 EOCD 满值 + ZIP64 EOCD/locator。
    let name = b"zip64.txt";
    let payload = b"zip64 payload";
    let crc: u32 = 0xf400_ecd6; // crc32("zip64 payload")

    let mut zip = Vec::new();
    // LFH：真实 32 位尺寸（解析器只校验 LFH 签名与位置）。
    zip.extend_from_slice(b"PK\x03\x04");
    zip.extend_from_slice(&45u16.to_le_bytes()); // version needed
    zip.extend_from_slice(&0u16.to_le_bytes()); // flags
    zip.extend_from_slice(&0u16.to_le_bytes()); // method = stored
    zip.extend_from_slice(&0u16.to_le_bytes()); // mod time
    zip.extend_from_slice(&0u16.to_le_bytes()); // mod date
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // csize
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // usize
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
    zip.extend_from_slice(name);
    zip.extend_from_slice(payload);

    // CDH：占位 0xFFFFFFFF + zip64 extra（usize -> csize -> lfh_offset）。
    let cd_offset = zip.len() as u64;
    let cdh_start = zip.len();
    zip.extend_from_slice(b"PK\x01\x02");
    zip.extend_from_slice(&45u16.to_le_bytes()); // version made by
    zip.extend_from_slice(&45u16.to_le_bytes()); // version needed
    zip.extend_from_slice(&0u16.to_le_bytes()); // flags（稍后置位 bit0）
    zip.extend_from_slice(&0u16.to_le_bytes()); // method
    zip.extend_from_slice(&0u16.to_le_bytes()); // mod time
    zip.extend_from_slice(&0u16.to_le_bytes()); // mod date
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // csize 占位
    zip.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // usize 占位
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&(24u16 + 4).to_le_bytes()); // extra len
    zip.extend_from_slice(&0u16.to_le_bytes()); // comment len
    zip.extend_from_slice(&0xFFFFu16.to_le_bytes()); // disk start
    zip.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    zip.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    zip.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // lfh offset 占位
    zip.extend_from_slice(name);
    // zip64 extra：usize -> csize -> lfh_offset。
    zip.extend_from_slice(&0x0001u16.to_le_bytes());
    zip.extend_from_slice(&24u16.to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    zip.extend_from_slice(&0u64.to_le_bytes());
    let cd_size = (zip.len() - cdh_start) as u64;

    // 经典 EOCD：满值占位，迫使解析器走 ZIP64 路径。
    let eocd_offset = zip.len() as u64;
    zip.extend_from_slice(b"PK\x05\x06");
    zip.extend_from_slice(&0xFFFFu16.to_le_bytes()); // disk
    zip.extend_from_slice(&0xFFFFu16.to_le_bytes()); // cd disk
    zip.extend_from_slice(&0xFFFFu16.to_le_bytes()); // entries (disk)
    zip.extend_from_slice(&0xFFFFu16.to_le_bytes()); // entries total
    zip.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // cd size
    zip.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // cd offset
    zip.extend_from_slice(&0u16.to_le_bytes()); // comment len

    // ZIP64 EOCD 记录 + locator。
    let zip64_eocd_offset = zip.len() as u64;
    zip.extend_from_slice(b"PK\x06\x06");
    zip.extend_from_slice(&44u64.to_le_bytes()); // record size
    zip.extend_from_slice(&45u16.to_le_bytes()); // version made by
    zip.extend_from_slice(&45u16.to_le_bytes()); // version needed
    zip.extend_from_slice(&0u32.to_le_bytes()); // disk
    zip.extend_from_slice(&0u32.to_le_bytes()); // cd disk
    zip.extend_from_slice(&1u64.to_le_bytes()); // entries (disk)
    zip.extend_from_slice(&1u64.to_le_bytes()); // entries total
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(b"PK\x06\x07");
    zip.extend_from_slice(&0u32.to_le_bytes()); // eocd64 disk
    zip.extend_from_slice(&zip64_eocd_offset.to_le_bytes());
    zip.extend_from_slice(&1u32.to_le_bytes()); // total disks
    let zip64_info = parse_zip_bytes(&zip, &PathBuf::from("zip64.zip")).expect("parse zip64");
    assert!(zip64_info.zip64, "large_file(true) 必须生成 ZIP64 结构");
    patch_central_bit0(&mut zip);

    let prefix = b"PREFIX-ZIP64\x00\xff";
    let mut bytes = prefix.to_vec();
    bytes.extend_from_slice(&zip);
    let info =
        parse_zip_bytes(&bytes, &PathBuf::from("prefixed64.zip")).expect("parse prefixed zip64");
    assert!(info.layout_certain);
    assert_eq!(info.layout.archive_base, prefix.len() as u64);
    assert_eq!(info.entries[0].lfh_offset, prefix.len() as u64);

    let g = TempGuard::new("lc_sfx64");
    let source = g.write("prefixed64.zip", &bytes);
    let summary = fix_zip_file(&source, false, None).expect("fix prefixed zip64");
    let fixed = std::fs::read(&summary.output).expect("read fixed zip64");
    assert_eq!(&fixed[..prefix.len()], prefix);
    let fixed_info = parse_zip_bytes(&fixed, &summary.output).expect("parse fixed zip64");
    assert_eq!(fixed_info.layout.archive_base, prefix.len() as u64);
    assert_eq!(classify_zip(&fixed_info), VERDICT_CLEAN);
}

#[test]
fn ambiguous_prefix_layout_refuses_fix_and_fake_writes() {
    let mut zip = hello_zip_bytes();
    patch_central_bit0(&mut zip);
    let clean = parse_zip_bytes(&zip, &PathBuf::from("ambiguous.zip")).expect("parse seed");
    let cd_offset = clean.entries[0].central_offset as usize;
    let eocd_offset = find_eocd(&zip).expect("find eocd").0 as usize;
    let prefix_len = 256usize;
    assert!(prefix_len > cd_offset + (eocd_offset - cd_offset));

    // 在 prefix 中同时放一套可解析的假 LFH/CDH，使 base=0 与 base=prefix
    // 都通过结构校验；真实 ZIP 仍以相对偏移存放在 prefix 之后。
    let mut ambiguous = vec![b'X'; prefix_len];
    ambiguous[..cd_offset].copy_from_slice(&zip[..cd_offset]);
    ambiguous[cd_offset..cd_offset + (eocd_offset - cd_offset)]
        .copy_from_slice(&zip[cd_offset..eocd_offset]);
    ambiguous.extend_from_slice(&zip);

    let info =
        parse_zip_bytes(&ambiguous, &PathBuf::from("ambiguous.zip")).expect("parse ambiguous");
    assert!(!info.layout_certain, "两个候选 base 均有效时必须标记为歧义");

    let g = TempGuard::new("lc_ambig");
    let source = g.write("ambiguous.zip", &ambiguous);
    assert!(
        fix_zip_file(&source, false, None).is_err(),
        "歧义布局不得 fix 写入"
    );
    assert!(
        fake_zip_file(&source, false).is_err(),
        "歧义布局不得 fake 写入"
    );
    assert_eq!(std::fs::read(&source).expect("read source"), ambiguous);
    assert!(!source.with_file_name("ambiguous.fixed.zip").exists());
    assert!(!source.with_file_name("ambiguous.fake.zip").exists());
}

// ---------- 混合 pseudo + real：逐条目修复，不清真加密 ----------

#[test]
fn fix_mixed_pseudo_and_real_entries_independently() {
    let mut pseudo = ZipEntrySpec::stored("pseudo.txt", b"not really encrypted");
    pseudo.local_flags = 0x0008;
    pseudo.central_flags = 0x0801;

    let mut real = ZipEntrySpec::encrypted("real.txt", b"really encrypted", "pw123");
    real.local_flags = 0x0801;
    real.central_flags = 0x0801;

    let mut clean = ZipEntrySpec::stored("clean.txt", b"plain");
    clean.local_flags = 0x0008;
    clean.central_flags = 0x0800;

    let bytes = build_zip_bytes(&[pseudo, real, clean]);
    let g = TempGuard::new("lc_mixedfix");
    let source = g.write("mixed.zip", &bytes);
    let summary = fix_zip_file(&source, false, None).expect("fix mixed");
    assert_eq!(summary.fixed_entries, 1);
    assert_eq!(summary.skipped_real, 1);

    let fixed = std::fs::read(&summary.output).expect("read mixed fixed");
    let info = parse_zip_bytes(&fixed, &summary.output).expect("parse mixed fixed");
    assert_eq!(info.entries[0].local_flags, 0x0008);
    assert_eq!(info.entries[0].central_flags, 0x0800);
    assert_eq!(
        info.entries[1].local_flags, 0x0801,
        "真加密条目的其他 flags 必须保留"
    );
    assert_eq!(info.entries[1].central_flags, 0x0801);
    assert_eq!(info.entries[2].local_flags, 0x0008);
    assert_eq!(info.entries[2].central_flags, 0x0800);

    let outcome = fix_cmd(&source, false).expect("fix mixed cmd");
    assert_eq!(
        outcome.exit_code, EXIT_OK,
        "已修复 pseudo 条目的混合包不得整包判失败"
    );
    assert_eq!(outcome.report.summary["fixed_entries"], 1);
    assert_eq!(outcome.report.summary["skipped_real"], 1);
}

// ---------- scanner：目录扫描识别 zip 与判定 ----------

#[test]
fn scan_dir_reports_zip_kind_and_verdict() {
    let g = TempGuard::new("lc_scan");
    g.write("one.zip", &hello_zip_bytes());
    g.write("two.txt", b"not archive");

    let entries = misckiller_archive_kit::scanner::scan_dir(g.path(), 1024 * 1024).expect("scan");
    let zips: Vec<_> = entries.iter().filter(|e| e.kind == "zip").collect();
    assert_eq!(zips.len(), 1, "txt 不应计入压缩包");
    assert_eq!(zips[0].verdict, VERDICT_CLEAN);
    assert_eq!(zips[0].entries, Some(1));
    assert_eq!(zips[0].by, "magic");
}
