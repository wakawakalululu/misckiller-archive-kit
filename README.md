# MiscKiller-archive-kit

**MiscKiller** 是面向 CTF Misc 的 Rust 压缩包工具：ZIP 伪加密检测/按位修复、ZipCrypto/WinZip AES 字典爆破、嵌入载荷雕刻、递归解包与关键字多编码搜索。

Cargo 包名为 `misckiller-archive-kit`，二进制名为 `misckiller`，使用 Rust 2021。统一归档层与原生 RAR/7z 后端已接入库入口和 CLI 的 `unwrap`/`auto`/`carve` 路径；整个 0.2.0 行为仍为 **CI 待验证**，本地严禁执行 `cargo check/clippy/test/build`。

## 五分钟上手

### 使用 CI 产物

1. 打开仓库的 GitHub Releases 页面，选择与系统匹配的 zip。
2. 校验 Release 上的 `<资产名>.zip.sha256`，再解压。
3. 查看包内 `CLI.txt`，运行二进制。

| 通道 | 平台 | 资产 |
| --- | --- | --- |
| 正式 Release | Windows x86_64 | `misckiller-windows-x86_64.zip` |
| 正式 Release | Linux x86_64 | `misckiller-linux-x86_64.zip` |
| 正式 Release | macOS Apple Silicon | `misckiller-macos-aarch64.zip` |
| 正式 Release | macOS Intel | `misckiller-macos-x86_64.zip` |
| `dev-latest` 预发布 | Windows x86_64 | `misckiller-dev-windows-x86_64.zip` |
| `dev-latest` 预发布 | Linux x86_64 | `misckiller-dev-linux-x86_64.zip` |

每个 zip 内含二进制、`README.md`、`USAGE.md`、由 `--help` 生成的 `CLI.txt` 和包内 `SHA256SUMS`。正式 Release 另有覆盖全部 zip 与外部校验文件的聚合 `SHA256SUMS`。资产命名、上传、备份回滚和四平台发布流水线已经配置，但尚未经过真实 CI 运行验证。

Windows 下可把 `misckiller.exe` 放进题目目录后双击：无子命令先在 stderr 打印帮助，再对当前目录执行 `auto`（`--json` 模式不打印帮助，stdout 保持纯 JSON）。更推荐在副本上操作，以便保留原始证据。

### 从源码安装

仅在你已获得独立授权、且不在本项目的零本地编译约束下时，才可自行执行：

```bash
cargo install --path . --locked
```

本项目的标准流程是：本地改码与静态预检 → GitHub Actions 构建/测试 → 下载并校验 CI 产物 → 本地受控运行。详见 [推送与发布指引](docs/PUSH-GUIDE.md)。

## 常用命令

```bash
misckiller --help
misckiller scan D:\ctf\misc1
misckiller detect demo.zip
misckiller fix demo.zip
misckiller fake clean.zip
misckiller crack secret.zip --dict wordlist.txt
misckiller carve payload.png --deep
misckiller unwrap nested.zip --max-depth 8 --max-output-mb 512 --max-entries 10000
misckiller search . --pattern 'NSSCTF\{.*?\}'
misckiller --json auto D:\ctf\misc1 > report.json 2> run.stderr.log
```

无子命令时默认执行 `auto` 当前目录。`auto` 按扫描→修复→字典爆破→原生解包→carve→关键字搜索串联 ZIP/RAR/7z：伪加密修复仍是 ZIP 专属，RAR/7z 走归档级密码模型；嵌套产物三种格式均继续递归解包。整条链路 CI 待验证。

## 子命令速查

| 子命令 | 用途 | 关键参数 |
| --- | --- | --- |
| `scan <DIR>` | 魔数优先递归识别归档/容器 | `--max-size BYTES`，默认 200 MiB |
| `detect <FILE>` | ZIP 本地头/中央目录 bit0 对照 | 无 |
| `fix <FILE>` | 按位清伪加密 bit0，默认写副本 | `--in-place` |
| `fake <FILE>` | 中央目录 bit0 置位，默认写副本 | `--in-place` |
| `crack <FILE>` | ZIP 逐条目字典爆破与验证 | `--dict PATH`、`--threads N` |
| `carve <FILE>` | 嵌入分离、字节反向、hex/base64 恢复 | `--out DIR`、`--deep` |
| `auto [DIR]` | 扫描→修复→爆破→解包→carve→搜索 | `--dict PATH`、`--threads N`、深度/输出 MiB/条目数护栏 |
| `unwrap <FILE>` | 递归解包 ZIP/RAR/7z | 字典、线程、深度、输出 MiB、条目数 |
| `search [DIR]` | 目录关键字 raw/解码搜索 | 全局 `--pattern REGEX` |

全局参数：`--json`、`--log PATH`、可重复的 `--pattern REGEX`。完整契约见 [USAGE](docs/USAGE.md) 与 [CLI 集成](docs/CLI.md)。

## 能力矩阵

“已接入”表示当前 CLI 有可达实现，不代表已经通过本地编译或 CI 测试；“已接线”表示代码路径已连通、等待 CI 验证。

| 能力 | ZIP | RAR | 7z | 当前状态/边界 |
| --- | --- | --- | --- | --- |
| 魔数/扩展名识别 | 已接入 | 已接入 | 已接入 | `scan`/`carve` 可识别；ZIP 可进一步解析条目 |
| 伪加密检测/修复/制造 | 已接入 | 不适用 | 不适用 | 仅 ZIP bit0；布局不唯一时拒绝写偏移 |
| 真实加密字典爆破 | 已接入 | 已接线 | 已接线 | 独立 `crack` 仅 ZIP 逐条目；RAR/7z 归档级密码在 `unwrap`/`auto` 生效；任一文件条目 `not_found` 返回 3 |
| WinZip AES | 已实现路径 | 不适用 | 不适用 | 依赖 zip crate 路径，CI 待验证 |
| 递归解包 | 已接入 | 已接线 | 已接线 | `unwrap`/`auto` 原生解包三种格式，CI 待验证 |
| 统一限额后端 | 已接入 | 已接入 | 已接入 | `archive.rs`/`limits.rs` 已由 `lib.rs` 导出，`unwrap`/`auto`/`carve` 共享限额 |
| 嵌入 carve | 已接入 | 已接线 | 已接线 | 切出后 ZIP/RAR/7z 均继续递归解包 |
| 多卷归档 | 未实现 | 未实现 | 未实现 | 必须使用外部工具或等待后续实现 |
| 原生 RAR/7z 解包 | 不适用 | 已接线 | 已接线 | 依赖 `rars`/`sevenz-rust2`，不调用外部工具；CI 待验证 |

## JSON、stdout/stderr 与退出码

`--json` 时 stdout 只输出 schema version 1 的 pretty JSON，核心字段为：

```text
schema_version / command / ok / summary / items / errors / duration_ms
```

为兼容旧调用方，同时保留 `entries` 与 `results`；`items = entries + results`。人类可读日志与进度条只写 stderr 和日志文件，不污染 stdout。

| 退出码 | 约定 |
| --- | --- |
| `0` | 成功 |
| `1` | 未发现归档或可用产物 |
| `2` | 操作失败（包括修复失败、运行时错误） |
| `3` | 未找到可用密码 |
| `4` | 参数或配置错误 |

当前 `crack_cmd` 在任一加密文件条目为 `not_found` 时返回 3；所有文件条目均已爆出或仅跳过加密目录时返回 0。调用方仍应检查 `summary.entries[].status`，因为兼容字段 `password` 只对应选出的单个靶条目，不能代表整包全部条目。

日志默认写入当前工作目录的 `.zco_logs/<YYYYMMDD-HHMMSS>-UTC.log`，时间戳显式使用 UTC；`--log PATH` 可覆盖。`RUST_LOG` 默认 `info`，可设为 `debug`。Windows 下可用 `2>nul`，bash 下可用 `2>/dev/null` 抑制终端日志，但文件日志仍可能生成。

## 安全限制

- `fix`/`fake` 默认写 `.fixed.zip`/`.fake.zip` 副本；`--in-place` 才会修改原文件。签名容器（APK/JAR/OOXML 等）修改后可能失去签名有效性。
- ZIP 写偏移前要求布局唯一，并验证 `PK\x03\x04`/`PK\x01\x02` 签名；SFX/prefix ZIP 会计算归档基址。无法唯一确定时拒绝危险写入。
- 当前递归解包（ZIP/RAR/7z）默认限制深度 8、累计输出 512 MiB、条目 10000；路径会移除 `..`、盘符等危险段，并跳过符号链接。该实现不是完整沙箱，仍应只在隔离副本目录处理不可信样本。
- `scan`、`search` 和 `auto` 默认跳过超过 200 MiB 的文件；目录遍历深度受限。大文件、特殊文件、编码异常或损坏结构可能被跳过或报告失败。
- 字典爆破不保证成功，复杂密码需要外部字典与时间预算；AES 和普通压缩路径不等同于 ZipCrypto 快速通道。
- 关键字搜索会产生误报/漏报；hex/base64/decimal/binary 等解码是启发式恢复，不保证还原任意编码。
- 本工具不自动执行外部 `unrar`/`7z`，不绕过密码，不修复所有损坏 ZIP，也不保证恢复多卷归档。

## 与 ZipCenOp 的行为差异

| 行为 | ZipCenOp.jar | MiscKiller |
| --- | --- | --- |
| 定位条目 | 全文件盲扫中央目录头 | EOCD/ZIP64 解析优先，损坏时才签名扫描 |
| 修复 flags | 以整字段覆写为主 | 只清 bit0，保留 bit3、bit11 等其他位 |
| 写入保护 | 依赖扫描命中位置 | 验证 LFH/CDH 签名与唯一归档基址，否则拒绝写入 |
| SFX/prefix ZIP | 易受前缀偏移影响 | 计算 `archive_base` 并修正条目偏移 |
| 结构化输出 | 以 Java 工具交互为主 | JSON envelope、退出码、UTC 日志与脚本示例 |

详细对照见 [REFERENCE-ZIPCENOP](docs/REFERENCE-ZIPCENOP.md)。

## 架构与文档

- [USAGE：命令、JSON、退出码、日志与多 shell 示例](docs/USAGE.md)
- [CLI：面向调用方的稳定契约](docs/CLI.md)
- [ARCHITECTURE：模块、数据流、能力与安全边界](docs/ARCHITECTURE.md)
- [REFERENCE-ZIPCENOP：上游行为与重写策略](docs/REFERENCE-ZIPCENOP.md)
- [PUSH-GUIDE：quality、dev-latest、正式 Release 与 skill](docs/PUSH-GUIDE.md)

## 常见问题

**RAR/7z 的支持到什么程度？** `unwrap`/`auto` 已原生接入 RAR/7z 解包与归档级密码爆破，不调用外部 `unrar`/`7z`；伪加密修复仍是 ZIP 专属。该链路为 CI 待验证，多卷、损坏包与头部加密混合场景不保证支持。

**为什么 `PRECHECK OK` 不是测试通过？** precheck 只做分支保护、diff、`cargo fmt --check` 和 Python 静态检查。编译、Clippy、测试只在 GitHub Actions 的 quality job 执行。

**为什么发布要求 verified commit？** 正式 Release 只接受 GitHub API 返回 `verified=true` 的 tag 目标提交，防止手动误发未验证源码。

**为什么 `dev-latest` 不随提交移动 tag？** 它是固定发布标签，资产按提交覆盖更新；发布队列串行，上传失败尝试恢复上一批资产并保存备份 artifact。
