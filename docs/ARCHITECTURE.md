# MiscKiller 架构与能力边界

本文说明当前源码的模块关系、数据流、报告契约、安全边界和未接线部分。命令行细节见 [CLI.md](CLI.md)，上游 ZipCenOp 对照见 [REFERENCE-ZIPCENOP.md](REFERENCE-ZIPCENOP.md)。

> **验证状态**：这是静态源码架构说明，不表示编译、Clippy、测试或 CI 发布已经通过。ZIP/RAR/7z 统一后端已接入 `unwrap`/`auto`/`carve` 链路；全部行为仍为 **CI 待验证**。

## 1. 总体结构

```text
                           ┌──────────────────────┐
命令行参数 ──clap──────────►│ src/main.rs          │
                           │ 解析/配置校验/日志    │
                           │ 命令分发/退出码       │
                           └──────────┬───────────┘
                                      │
                 ┌────────────────────┼────────────────────┐
                 ▼                    ▼                    ▼
          ┌─────────────┐      ┌─────────────┐      ┌─────────────┐
          │ scanner     │      │ pseudo      │      │ crack       │
          │ 目录识别     │      │ ZIP bit0    │      │ 逐条目爆破   │
          └──────┬──────┘      └──────┬──────┘      └──────┬──────┘
                 │                    │                    │
                 └──────────────┬─────┴────────────┬───────┘
                                ▼                  ▼
                         ┌─────────────┐    ┌─────────────┐
                         │ zipinfo     │    │ carve       │
                         │ ZIP/ZIP64   │    │ 载荷恢复     │
                         │ 布局/签名    │    │ 递归解包     │
                         └─────────────┘    └──────┬──────┘
                                                  │
                                        ┌─────────▼────────┐
                                        │ keywords        │
                                        │ raw + 多编码搜索 │
                                        └─────────────────┘
```

`src/main.rs` 是二进制薄壳：先扫描参数中是否出现 `--json`，再用 `Cli::try_parse()` 处理帮助、版本和参数错误；随后初始化日志、校验路径/正则/护栏，最后调用库模块。普通业务日志走 stderr 与文件，JSON envelope 只写 stdout。

## 2. 模块职责

| 模块 | 当前职责 | 关键边界 |
| --- | --- | --- |
| `cli.rs` | clap 4 命令、全局参数、默认护栏 | `auto` 护栏参数已接入，语义与 `unwrap` 一致 |
| `main.rs` | 配置校验、命令分发、JSON/退出码、独立 `search` | `unwrap` 走统一归档后端（ZIP/RAR/7z） |
| `report.rs` | schema v1 envelope、兼容 `entries/results` | 由 `lib.rs` 以 `JsonReport` 别名导出 |
| `logging.rs` | tracing 终端层与文件层、UTC 时间 | 日志文件追加写，不是逐次隔离 |
| `scanner.rs` | 递归魔数识别、扩展名兜底、ZIP 摘要 | 默认 200 MiB 扫描阈值与目录排除 |
| `zipinfo.rs` | ZIP/EOCD/ZIP64 解析、签名扫描、布局与基址 | 损坏回退解析可能不能唯一定位，禁止危险写入 |
| `pseudo.rs` | ZIP 判定、按位 fix/fake、zip crate 复验 | 只处理 bit0；签名容器可能失效 |
| `crack.rs` | 字典合并、逐条目密码验证、CRC32/解压校验 | 独立 `crack` 子命令仍仅支持 ZIP |
| `carve.rs` | 嵌入分离、反向、hex/base64 恢复、递归 ZIP/RAR/7z 解包 | 单文件路径没有统一扫描阈值 |
| `keywords.rs` | 默认规则、自定义正则、raw 与解码通道 | 启发式搜索存在误报/漏报 |
| `auto.rs` | 扫描→判定→修复→爆破→解包→carve→搜索 | RAR/7z 跳过修复阶段，走归档级密码 |
| `archive.rs`、`limits.rs` | 统一归档 API 与共享限额类型 | `lib.rs` 已导出；RAR/7z 后端依赖 `rars`/`sevenz-rust2` |

### 依赖关系

Cargo 包名为 `misckiller-archive-kit`，库名为 `misckiller_archive_kit`，二进制名为 `misckiller`。当前 manifest 已声明 `zip 9.8.2`、`rars 0.13.1`、`sevenz-rust2 0.27.0`、clap 4、rayon、tracing、serde_json、regex 等依赖。

`lib.rs` 导出 `archive/auto/carve/cli/crack/keywords/limits/logging/pseudo/rar/report/scanner/sevenz/zipinfo` 全部模块。依赖锁定、跨平台链接与 MSRV 兼容性仍需真实 CI 证据，不能据静态接线宣称行为已验证。

## 3. ZIP 解析、判定与写入

### 3.1 结构解析

`zipinfo.rs` 优先从文件尾寻找 EOCD，并处理基本 ZIP64 EOCD、locator 与 extra field。中央目录不可用时，会回退到全文件 LFH/CDH 签名扫描，以便处理部分 CTF 损坏样本。

`ZipLayout { archive_base }` 用于 SFX/prefix ZIP：ZIP 内记录的位置可能相对于归档起点，而文件实际位置需要叠加前缀长度。解析器会比较 LFH、CDH、EOCD 的位置，避免把已经包含前缀的偏移再次叠加。

`ZipInfo.layout_certain=false` 表示布局不能唯一确定。此时 `fix`/`fake` 必须拒绝按偏移写入。

### 3.2 bit0 判定

通用标志位 bit0 表示加密：

| 本地 bit0 | 中央 bit0 | 结构条件 | 判定 |
| --- | --- | --- | --- |
| 0 | 0 | — | `clean` |
| 0 | 1 | — | `pseudo-encrypted` |
| 1 | 1 | method=99（AES）或 ZipCrypto 压缩数据至少 12 字节 | `real-encrypted` |
| 1 | 1 | 上述结构不成立 | `inconsistent` |
| 1 | 0 | — | `inconsistent` |

整包取 `real > inconsistent > pseudo > clean`，便于 auto 决定下一步，但逐条目信息仍保留在 `entries[]`。

### 3.3 按位修改

- fix 对伪加密/不一致条目执行 `flags & !0x0001`，只清 bit0。
- fake 对中央目录执行 `flags | 0x0001`，本地头不变。
- bit3（数据描述符）、bit11（UTF-8 名称）等其他位不被覆盖。
- 本地写入前验证 `PK\x03\x04`，中央写入前验证 `PK\x01\x02`。
- 默认写副本；只有显式 `--in-place` 才修改原文件。

修复后还会尝试用 zip crate 打开产物，结果记录为 `crate_verified`。该附加验证失败不等于可以忽略结构错误，调用方应同时检查退出码与摘要。

## 4. 密码验证与报告

`crack.rs` 合并内嵌 CTF 字典与 UTF-8 外部字典，跳过空行和 `#` 注释并去重。每个 `real-encrypted` 文件条目独立验证候选密码：

- ZipCrypto+Stored 可使用快速校验路径。
- AES/Deflated 使用 zip crate 的解码路径。
- 候选命中后再次验证，避免仅凭读取成功误判。
- 加密目录记录为 `skipped`，不阻塞整包成功。

`CrackResult.entries` 是逐条目状态；兼容 `password` 字段只对应 `pick_target` 选出的靶条目。独立 `crack` 子命令仍使用该 ZIP 专用路径；`unwrap`/`auto` 走统一 `archive::crack_archive`，ZIP 为逐条目密码，RAR/7z 为归档级密码。

退出码由 `crack_cmd` 根据 `not_found` 决定：任一加密文件条目未爆出返回 3，否则返回 0。调用方仍应读取 `summary.entries[].status`。

## 5. carve 与递归 ZIP/RAR/7z 解包

`carve.rs` 支持识别 zip/EOCD、RAR4/5、7z、gzip、bzip2、xz、zstd、tar、cab、OLE2 等载荷特征；在无嵌入命中时尝试整文件字节反转，对文本尝试 hex/base64 解码。`--deep` 继续处理派生产物，深度上限为 8。

递归解包统一使用 `crate::limits` 的 `UnwrapLimits`/`UnwrapState`（`carve` 模块按兼容路径 re-export）：

- 深度：默认 8。
- 累计解压字节：默认 512 MiB。
- 累计文件条目：默认 10000。
- 写盘前按声明大小预检，读取时按剩余预算限流，防止谎报大小绕过限制。
- 达到上限会设置 `truncated`，可能留下已经写出的部分产物。

路径处理将反斜杠统一为 `/`，丢弃空段、`.`、`..` 和含 `:` 的段，再检查目标仍位于输出目录内；zip crate 识别的符号链接被跳过。该逻辑降低 zip-slip 风险，但不是完整操作系统沙箱。

当前递归逻辑原生解包 ZIP/RAR/7z：ZIP 为逐条目密码模型，RAR/7z 为归档级密码模型，均不调用系统 `unrar`/`7z`。

## 6. auto 数据流与产物

```text
scan
  → ZIP/RAR/7z 判定入队
  → 伪加密/不一致 ZIP 修复（仅 ZIP）
  → 统一爆破（ZIP 逐条目；RAR/7z 归档级）
  → 递归 ZIP/RAR/7z 解包
  → carve
  → 关键字搜索
```

默认产物根为 `<目标目录>/_misckiller_work`：

| 产物 | 位置 |
| --- | --- |
| 修复副本 | `_misckiller_work/fixed/` |
| carve 文件 | `_misckiller_work/carved/` |
| 解包目录 | `_misckiller_work/run-<id>/unwrapped/<归档 stem>/` |
| 日志 | `.zco_logs/` 或 `--log PATH` |

原始归档默认保留。auto 的扫描与 carve 会排除工作目录以避免重复处理，关键字搜索又包含工作目录，以搜索修复、carve 与解包产物。

auto 的 `--threads/--max-depth/--max-output-mb/--max-entries` 已接入，与独立 `unwrap` 共享同一护栏语义（`command_limits` 统一校验）。

### 已知未完成点

1. 独立 `crack` 子命令尚未接入 RAR/7z 统一爆破路径。
2. RAR/7z 多卷、深度损坏与全部编码情形没有当前 CLI 保证。
3. ZIP 候选爆破的有界并行（Rayon，≤4 worker）与 RAR/7z 串行验证的内存预算约束待 CI 实测。

## 7. JSON、日志与退出码

稳定 envelope 定义在 `report.rs`：

```text
schema_version / command / ok / summary / items / errors / duration_ms
entries / results
```

`items` 是 `entries` 后接 `results` 的合并数组；`ok` 仅表示退出码为 0。通用错误码由退出码映射，参数解析与运行时抛错另有固定错误码。详细字段见 [CLI.md](CLI.md)。

日志由 tracing 的终端层与文件层组成，两者都输出 UTC `Z` 时间。默认文件为 `.zco_logs/<YYYYMMDD-HHMMSS>-UTC.log`；`--log` 可覆盖并追加写入。`RUST_LOG` 默认 `info`，可设 `debug`。

退出码统一为：0 成功、1 未发现归档/产物、2 操作失败、3 未找到密码、4 参数或配置错误。脚本必须分别捕获 stdout 与 stderr，不能合并日志后解析 JSON。

## 8. 能力矩阵与安全限制

| 能力 | ZIP | RAR | 7z | 结论 |
| --- | --- | --- | --- | --- |
| 识别 | CLI 已接入 | CLI 已接入 | CLI 已接入 | 识别不等于解包 |
| 伪加密 fix/fake | 已接入 | 不适用 | 不适用 | 仅 ZIP bit0 |
| 真实加密爆破 | 已接入 | 已接线 | 已接线 | ZIP 逐条目；RAR/7z 归档级，CI 待验证 |
| AES | 代码路径存在 | 不适用 | 不适用 | 真实 fixture 与跨平台结果待 CI |
| 递归解包 | 已接入 | 已接线 | 已接线 | ZIP/RAR/7z 统一后端，CI 待验证 |
| carve | 已接入 | 已接线 | 已接线 | 切出后三种格式均继续解包 |
| 多卷 | 未实现 | 未实现 | 未实现 | 不宣称支持 |

安全限制：

- 不可信样本只在隔离副本目录运行；本工具不是完整沙箱。
- 修改 APK/JAR/OOXML 等签名容器可能破坏签名，必须备份并复核。
- 资源护栏可能留下部分产物；单文件 carve/crack 没有与 scan 相同的 200 MiB 入口阈值。
- 关键字与多编码恢复是启发式算法，存在误报漏报。
- JSON/日志可能包含密码与 flag，分享前需要脱敏。
- 不绕过密码，不自动执行外部解包器，不保证修复所有损坏包。

## 9. CI 与文档同步

`build-loop.yml` 与 `release.yml` 是质量门禁和构建来源；本地 `precheck` 只做分支保护、diff、`cargo fmt --check` 与静态检查。本地严禁 `cargo check/clippy/test/build`。

当前所有编译、测试、四平台打包、GitHub verified commit 校验和 Release 上传结果均为 **CI 待验证**。新增能力时必须同步 `cli.rs`、JSON 报告、README、USAGE、CLI、本架构文档、固定 fixture 和自动化测试。
