# MiscKiller 使用文档（USAGE）

本文以当前源码为准，说明可执行 CLI、JSON/stdout/stderr/退出码/日志契约与安全边界。快速上手见 [../README.md](../README.md)，发布与 skill 见 [PUSH-GUIDE.md](PUSH-GUIDE.md)，模块设计见 [ARCHITECTURE.md](ARCHITECTURE.md)。

> **验证状态**：本文描述已接入源码的行为，不等于已通过编译或测试。按项目约束，本地不运行 `cargo check/clippy/test/build`；quality job 与端到端结果均为 **CI 待验证**。RAR/7z 统一后端已接入 CLI 的 `unwrap`/`auto`/`carve` 路径，链路行为同样为 CI 待验证。

目录：

- [1. 运行前提与能力边界](#1-运行前提与能力边界)
- [2. 全局参数与命令总表](#2-全局参数与命令总表)
- [3. 子命令详解](#3-子命令详解)
- [4. auto 流程与产物](#4-auto-流程与产物)
- [5. JSON 契约](#5-json-契约)
- [6. 退出码](#6-退出码)
- [7. stdout、stderr 与日志](#7-stoutstderr-与日志)
- [8. cmd / PowerShell / bash / Python / jq 调用](#8-cmd--powershell--bash--python--jq-调用)
- [9. 安全限制与故障边界](#9-安全限制与故障边界)
- [10. CI 与发布](#10-ci-与发布)

## 1. 运行前提与能力边界

- 二进制名：`misckiller`；Windows 为 `misckiller.exe`。
- 无子命令时默认对当前目录执行 `auto`；非 JSON 模式会先在 stderr 打印帮助，`--json` 模式保持 stdout 纯 JSON。
- 伪加密修复仍是 ZIP 专属；`unwrap`/`auto`/`carve` 已原生递归解包 ZIP/RAR/7z（RAR/7z 走归档级密码模型）。
- `src/archive.rs`、`src/limits.rs` 的统一归档 API 已由 `lib.rs` 导出，RAR/7z 依赖（`rars`/`sevenz-rust2`）与 CLI 接线完成；正确性 CI 待验证。
- 文件路径必须是已存在的目录或常规文件；配置错误在产生副作用前校验。
- `--pattern` 只由 `auto` 与 `search` 消费；其他命令接受该全局参数但不使用。
- 所有构建、测试、Clippy 与正式打包由 GitHub Actions 执行；本地只用已校验 SHA256 的 CI 产物。

能力矩阵见 [README 能力矩阵](../README.md#能力矩阵)。

## 2. 全局参数与命令总表

### 2.1 全局参数

全局参数可放在子命令前或后。

| 参数 | 默认值 | 行为 |
| --- | --- | --- |
| `--json` | 关闭 | stdout 输出稳定 JSON envelope；日志仍走 stderr/文件 |
| `--log PATH` | `.zco_logs/<UTC时间戳>-UTC.log` | 覆盖日志文件，自动创建父目录，追加写入 |
| `--pattern REGEX` | 无 | 追加自定义正则，可重复；仅 `auto`/`search` 使用 |
| `--help` | — | 普通模式向 stdout 打印帮助并返回 0；与 `--json` 同用会输出 JSON 帮助 envelope |
| `--version` | — | 普通模式向 stdout 打印版本并返回 0；与 `--json` 同用会输出 JSON envelope |

### 2.2 命令总表

| 命令 | 位置参数 | 专属参数 |
| --- | --- | --- |
| `scan` | `<DIR>` | `--max-size BYTES` |
| `detect` | `<FILE>` | 无 |
| `fix` | `<FILE>` | `--in-place` |
| `fake` | `<FILE>` | `--in-place` |
| `crack` | `<FILE>` | `--dict PATH`、`--threads N` |
| `carve` | `<FILE>` | `--out DIR`、`--deep` |
| `auto` | `[DIR]` | `--dict PATH`、`--threads N`、`--max-depth N`、`--max-output-mb MiB`、`--max-entries N` |
| `unwrap` | `<FILE>` | `--dict PATH`、`--threads N`、`--max-depth N`、`--max-output-mb MiB`、`--max-entries N` |
| `search` | `[DIR]` | 全局 `--pattern REGEX` |

默认值：

- `scan --max-size`：209715200 字节（200 MiB）。
- `crack/unwrap --threads`：0，表示自动线程数。
- `auto/unwrap --max-depth`：8。
- `auto/unwrap --max-output-mb`：512。
- `auto/unwrap --max-entries`：10000。

**重要**：`auto` 已接收自定义线程与护栏参数，语义与 `unwrap` 一致。

## 3. 子命令详解

### 3.1 scan：递归识别

```bash
misckiller scan .
misckiller scan ./attachments --max-size 52428800
misckiller --json scan D:\ctf\misc1 > scan.json
```

行为：

- 魔数优先，扩展名兜底；识别 zip 族、RAR4/5、7z、gzip、bzip2、xz、zstd、tar、cab、OLE2。
- ZIP 进一步解析条目数、加密状态与四类判定；解析失败记录为 `unknown/unreadable`。
- 默认跳过大于 200 MiB 的文件、目录 `.git/target/.zco_logs/_misckiller_work/node_modules/__pycache__/.cargo`，以及 `*_carved`、`*_extracted` 结尾目录。
- 目录无发现时退出码 1。

成功时 `summary` 包含 `dir/found/archives/pseudo_encrypted/real_encrypted/max_size`；`entries[]` 包含 `path/kind/entries/encrypted_state/verdict/size/by`。`entries` 中的条目数对非 ZIP 可为 `null`，`by` 为 `magic` 或 `extension`。

### 3.2 detect：ZIP bit0 对照

```bash
misckiller detect demo.zip
misckiller --json detect fake.zip > detect.json
```

| 判定 | 条件 | 建议 |
| --- | --- | --- |
| `clean` | 本地 bit0=0，中央 bit0=0 | 无需处理 |
| `pseudo-encrypted` | 本地=0，中央=1 | `fix` |
| `real-encrypted` | 两处=1，且 AES(method=99) 或 ZipCrypto 压缩数据至少 12 字节 | `crack` |
| `inconsistent` | 本地=1、中央=0；或两处=1 但结构不成立 | `fix` 或人工分析 |

整包取最严重档：`real > inconsistent > pseudo > clean`。`summary` 包含 `file/size/zip64/verdict/entries/warnings`；`entries[]` 包含 `name/local_flags/central_flags/verdict/action/method/compressed_size/uncompressed_size/lfh_offset/central_offset`。

非 ZIP 或无法解析时返回 `summary.verdict="not-an-archive"` 与退出码 1；正常检测完成返回 0，即使检测到真加密也不自动爆破。

### 3.3 fix：按位修复

```bash
misckiller fix demo.zip
misckiller fix demo.zip --in-place
misckiller --json fix demo.zip > fix.json
```

- 只对 `pseudo-encrypted`/`inconsistent` 条目清 bit0。
- 默认输出 `<stem>.fixed.zip`；`--in-place` 修改原文件。
- 布局不能唯一确定时拒绝按偏移写入；本地/中央写入前验证对应 LFH/CDH 签名。
- `real-encrypted` 条目跳过并计入 `skipped_real`。
- 整包 `clean` 时不写新文件；全部为真加密且没有可修复内容时不写无意义副本。
- 修复后尝试用 zip crate 打开验证；失败记录为 `crate_verified=false`，不把所有结构损坏都误称为修复成功。

`summary`：`source/output/fixed_entries/skipped_real/already_clean/crate_verified`。

退出码：实际修复成功或原本 clean 为 0；全真加密、无可修复内容为 2；运行时 IO/解析错误通常为 2，路径或参数配置错误为 4。混合包只要实际修复了伪加密条目，当前按成功返回 0，同时保留 `skipped_real`。

### 3.4 fake：制造伪加密

```bash
misckiller fake clean.zip
misckiller fake clean.zip --in-place
```

仅置位中央目录 bit0，本地头保持原样；默认写 `<stem>.fake.zip`。写入前要求唯一布局并验证中央目录头签名。`summary` 为 `source/output/faked_entries`，成功返回 0。

### 3.5 crack：ZIP 逐条目字典爆破

```bash
misckiller crack secret.zip
misckiller crack secret.zip --dict rockyou_top1000.txt --threads 8
misckiller --json crack secret.zip > crack.json
```

- 内嵌 CTF 字典与 UTF-8 外部字典合并去重；空行和 `#` 注释跳过。
- 对每个 `real-encrypted` 文件条目独立尝试字典，因此同包不同密码可分别记录。
- ZipCrypto+Stored 使用快速校验通道；AES/Deflated 使用 zip crate 解密路径；候选命中后再次完整验证。
- 加密目录条目标记为 `skipped`，不阻塞成功。
- 没有真加密条目时是操作错误，JSON 中为 `operation_failed`，退出码 2。

`summary`：`file/target_entry/password/attempts/elapsed_secs/dict_size/entries`。`entries[]` 每项为 `entry/password/status`，状态为 `cracked/not_found/skipped`。兼容字段 `target_entry/password` 只对应 `pick_target` 选出的靶条目，不代表整包所有条目都已爆出。

当前退出码契约：任一加密文件条目为 `not_found` 时返回 3；所有文件条目均已爆出或仅跳过加密目录时返回 0。调用方仍应读取 `summary.entries[].status` 判断完整性，兼容字段 `password` 只对应选出的靶条目。

### 3.6 carve：嵌入分离与恢复

```bash
misckiller carve payload.png
misckiller carve payload.png --out extracted/
misckiller carve weird.bin --deep
```

功能：

1. 按 zip/EOCD/RAR/7z/gzip/bzip2/xz/zstd/tar/cab/OLE2 魔数扫描嵌入载荷。
2. ZIP 尾部存在自然 EOCD 时不重复切出；嵌入 ZIP 尽量用 EOCD 与中央目录回验跨度。
3. 无嵌入命中时尝试整文件字节反转恢复 `*.rev`。
4. 文本文件尝试 hex/base64 整段解码，只有结果呈归档特征才写 `*.decoded`。
5. `--deep` 对切出产物继续雕刻，深度上限 8。
6. 切出的 ZIP/RAR/7z 均可继续递归解包。

独立命令默认输出到源文件同目录的 `<原名>_carved/`。`summary` 为 `file/hits/carved_files/reversed/decoded/truncated/errors`；有产物返回 0，无产物返回 1，解包/读取失败的密码类错误返回 3，其他错误返回 2。

### 3.7 unwrap：单归档递归解包（ZIP/RAR/7z）

```bash
misckiller unwrap nested.zip
misckiller unwrap secret.rar --dict wordlist.txt --threads 8
misckiller unwrap nested.7z --max-depth 4 --max-output-mb 128 --max-entries 2000
misckiller --json unwrap nested.zip > unwrap.json
```

- 接受 ZIP/RAR/7z；其他格式返回 `verdict="not-an-archive"` 与退出码 1。
- 真加密归档先经统一 `crack_archive`：ZIP 为逐条目独立密码，RAR/7z 为归档级密码；全部条目未爆出密码时返回 3。
- 使用共享 `UnwrapState` 递归处理嵌套 ZIP/RAR/7z；默认深度 8、累计输出 512 MiB、条目 10000。
- 路径危险段会被移除，符号链接被跳过；输出目录为压缩包同目录 `<stem>_extracted/`。
- 密码类错误返回退出码 3；损坏、限额等操作失败返回 2。

`summary` 包含 `file/kind/crack_warnings/archives/nested/total_bytes/total_entries/truncated/skipped_encrypted/skipped_symlinks/errors/external_tools/extracted_roots/passwords`；失败时另有 `reason`。

### 3.8 search：目录关键字搜索

```bash
misckiller search .
misckiller search ./extracted --pattern 'NSSCTF\{.*?\}'
misckiller --json search . > search.json
```

- raw 直搜与 hex/base64/base32/HTML 实体/十进制/二进制解码后复搜。
- 默认规则覆盖 `flag{}`、`ctf{}`、8 个品牌前缀、裸词、leetspeak 与常见编码前缀。
- `--pattern` 追加自定义正则；编译失败返回配置错误 4。
- 跳过 `.git/target/.cargo/node_modules/__pycache__/.zco_logs/_misckiller_work`、符号链接和超过 200 MiB 的文件。
- 与 `auto` 不同，独立 `search` 会跳过 `_misckiller_work`；要搜索 auto 的全部产物，应使用 auto 的关键字阶段或自行复制产物。

`summary` 为 `root/files_scanned/files_skipped/hits`，`results[]` 为 `keyword_hit` 记录。搜索成功即使无命中也返回 0。

### 3.9 auto：全链路

```bash
misckiller auto
misckiller auto D:\ctf\misc1
misckiller --json auto . --pattern 'DASCTF\{.*?\}' > auto.json
```

流程与边界见下一节。`auto` 的 `--threads/--max-depth/--max-output-mb/--max-entries` 已接入，语义与 `unwrap` 一致。

## 4. auto 流程与产物

```text
1. scan：识别目录内归档/容器
2. 判定：ZIP/RAR/7z 全部进入队列；RAR/7z 跳过修复阶段
3. fix：伪加密/不一致 ZIP 写修复副本
4. crack：对加密归档统一爆破（ZIP 逐条目；RAR/7z 归档级）
5. unwrap：修复副本优先，递归处理新发现的 ZIP/RAR/7z，最多 8 轮
6. carve：对原文件与工作目录之外的文件做嵌入/反向/解码
7. search：对包含产物的最终文件集执行 raw + 解码搜索
```

| 产物 | 默认位置 |
| --- | --- |
| 修复副本 | `_misckiller_work/fixed/<扁平化相对路径>.fixed.zip` |
| carve 产物 | `_misckiller_work/carved/` |
| 解包目录 | `_misckiller_work/run-<id>/unwrapped/<归档 stem>/` |
| 日志 | `.zco_logs/<UTC时间戳>-UTC.log` 或 `--log PATH` |

- carve 阶段排除 `_misckiller_work`，避免重复处理；搜索阶段包含该目录，确保产物中的 flag 可被搜到。
- 原始归档默认保留；只有显式 `fix/fake --in-place` 才原地修改。
- RAR/7z 与 ZIP 同队递归解包；RAR/7z 密码为归档级模型，未爆出时计为密码失败而非操作失败。
- `summary` 包含 `root/found/archives/zips/fixed/cracked/unwrap_rounds/processed_archives/unwrapped_bytes/unwrapped_entries/truncated/keyword_hits/passwords/threads/limits`。
- `results[].kind` 包括 `stage/fix_checked/fix/crack_checked/crack/unwrap/carve/keyword_hit`，错误与告警分别以 `error`/`warning` 记录。

退出码优先级：操作失败（修复失败、解包错误、限额截断）2 > 存在未爆出密码 3 > 无归档 1 > 成功 0。auto 为每个条目保存独立密码记录（`scope=archive/entry`），ZIP 多密码包按条目密码解包。

## 5. JSON 契约

### 5.1 稳定 envelope

`--json` 时 stdout 输出一份 pretty JSON，核心 schema version 为 1：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `schema_version` | number | 当前为 1 |
| `command` | string | 子命令名；参数解析阶段为 `cli` |
| `ok` | boolean | 仅退出码 0 为 true |
| `summary` | object | 子命令自由结构摘要 |
| `items` | array | `entries` 后接 `results` 的合并数组 |
| `errors` | array | `{code,message}`；成功时为空 |
| `duration_ms` | number | 本次 CLI 调用耗时 |
| `entries` | array | 兼容旧调用方的逐条目记录 |
| `results` | array | 兼容旧调用方的结果记录 |

示例（字段值随输入变化）：

```json
{
  "schema_version": 1,
  "command": "auto",
  "ok": true,
  "summary": {
    "root": ".",
    "archives": 1,
    "zips": 1,
    "fixed": 0,
    "cracked": 0,
    "keyword_hits": 1
  },
  "items": [
    {
      "kind": "keyword_hit",
      "channel": "raw",
      "pattern": "flag_braces",
      "value": "flag{example}",
      "file": "note.txt",
      "offset": 0,
      "source_offset": 0
    }
  ],
  "errors": [],
  "duration_ms": 12,
  "entries": [],
  "results": [
    {
      "kind": "keyword_hit",
      "channel": "raw",
      "pattern": "flag_braces",
      "value": "flag{example}",
      "file": "note.txt",
      "offset": 0,
      "source_offset": 0
    }
  ]
}
```

### 5.2 错误 envelope

参数错误：

```json
{
  "schema_version": 1,
  "command": "cli",
  "ok": false,
  "summary": {},
  "items": [],
  "errors": [
    {"code": "invalid_arguments", "message": "clap 参数错误文本"}
  ],
  "duration_ms": 0,
  "entries": [],
  "results": []
}
```

运行时 IO/操作错误使用 `command=<子命令>`、`errors[0].code="operation_failed"`，退出码 2。路径、正则或护栏配置错误使用 `configuration_error`，退出码 4。普通命令结果中的 1/2/3 会分别映射 `no_archive/operation_failed/password_not_found`。

调用方应优先使用 `schema_version`、`ok`、`errors` 与子命令 `summary`；不要把人类可读 `message` 当作稳定错误码。

## 6. 退出码

| 退出码 | 约定 | 常见场景 |
| --- | --- | --- |
| 0 | 成功 | help/version、检测完成、搜索完成、有产物 |
| 1 | 未发现归档/产物 | scan 空目录、auto 无归档、carve 无产物、unwrap/detect 非归档 |
| 2 | 操作失败 | IO/运行时错误、fix 全真加密、unwrap 损坏或限额截断 |
| 3 | 未找到密码 | crack 任一加密文件条目 `not_found`；auto/unwrap 密码阶段失败 |
| 4 | 参数/配置错误 | clap 参数、路径、正则、日志初始化 |

`--json --help` 与 `--json --version` 返回 0。普通 help/version 不初始化运行日志。

脚本应以退出码和 JSON 为准，不解析终端表格或进度条。

## 7. stdout、stderr 与日志

### 7.1 输出分流

| 输出 | 普通模式 | `--json` 模式 |
| --- | --- | --- |
| 程序结果/帮助 | 人类可读日志主要走 stderr；help/version 走 stdout | stdout 仅 JSON；help/version 也封装为 JSON |
| tracing 日志 | stderr + 日志文件 | stderr + 日志文件 |
| 进度条 | stderr | stderr |
| 参数/运行时错误 | stderr | stdout 的错误 JSON，同时 stderr 可有诊断日志 |

因此 Python 调用可安全执行 `json.loads(proc.stdout)`；不要合并 stderr 后再解析 JSON。

### 7.2 文件日志

- 默认：当前工作目录 `.zco_logs/<YYYYMMDD-HHMMSS>-UTC.log`。
- 时间戳与日志行时间显式为 UTC（`Z` 后缀），不是系统本地时间。
- `--log PATH` 可指定任意路径；父目录自动创建，文件追加写入。
- `RUST_LOG` 使用 tracing EnvFilter；默认 `info`，调试用 `RUST_LOG=debug`。
- 同一秒多次运行可能追加到同一文件；需要逐次隔离时显式指定 `--log`。
- `.zco_logs` 在扫描与搜索时被跳过。

Windows cmd：

```bat
misckiller --json auto . > report.json 2>nul
```

bash：

```bash
misckiller --json auto . > report.json 2>/dev/null
```

PowerShell：

```powershell
misckiller --json auto . 1> report.json 2> $null
```

## 8. cmd / PowerShell / bash / Python / jq 调用

### 8.1 cmd

```bat
@echo off
misckiller --json detect demo.zip > detect.json 2>nul
if errorlevel 4 goto argerr
if errorlevel 2 goto failed
if errorlevel 1 goto nozip
echo [ok] JSON: detect.json
goto :eof

:argerr
echo [x] IO or argument error
goto :eof

:failed
echo [x] operation failed
goto :eof

:nozip
echo [!] not a ZIP archive
goto :eof
```

`if errorlevel N` 表示“退出码大于等于 N”，因此必须从大到小判断。

### 8.2 PowerShell

```powershell
misckiller --json auto . 1> report.json 2> $null
$code = $LASTEXITCODE
$report = Get-Content report.json -Raw | ConvertFrom-Json
"exit=$code ok=$($report.ok) fixed=$($report.summary.fixed)"
$report.results |
  Where-Object { $_.kind -eq 'keyword_hit' } |
  ForEach-Object { "$($_.file) [$($_.channel)] $($_.value)" }
```

PowerShell 7 支持 `&&`；Windows PowerShell 5.1 请用 `if ($LASTEXITCODE -eq 0) { ... }`。

### 8.3 bash

```bash
set +e
misckiller --json auto . > report.json 2> run.stderr.log
code=$?
set -e
case "$code" in
  0) echo "ok" ;;
  1) echo "no archive" ;;
  2) echo "operation failed" ;;
  3) echo "password not found" ;;
  4) echo "argument/config error" ;;
  *) echo "unexpected exit: $code" ;;
esac

jq -e '.schema_version == 1 and (.items | type == "array")' report.json
```

### 8.4 Python subprocess

```python
import json
import subprocess

proc = subprocess.run(
    ["misckiller", "--json", "auto", "."],
    capture_output=True,
    text=True,
    encoding="utf-8",
)
report = json.loads(proc.stdout)  # stdout 只有 JSON
print("exit:", proc.returncode, "ok:", report["ok"])
for line in proc.stderr.splitlines():
    print("[log]", line)

if report["ok"]:
    for item in report["items"]:
        if item.get("kind") == "keyword_hit":
            print(item["file"], item["channel"], item["value"], item["offset"])
```

### 8.5 jq

```bash
# 摘要
jq '.summary' report.json

# 所有关键字命中
jq -r '.items[] | select(.kind == "keyword_hit") |
  "\(.file)\t\(.channel)\t\(.value)"' report.json

# 自定义正则命中
jq -r '.items[] | select(.kind == "keyword_hit" and .channel == "custom") |
  .value' report.json

# ZIP 逐条目爆破状态（不要只看兼容 password 字段）
jq -r '.summary.entries[] |
  "\(.entry)\t\(.status)\t\(.password // "-")"' crack.json

# 错误码
jq -r '.errors[] | "\(.code): \(.message)"' report.json
```

### 8.6 管道注意事项

```bash
misckiller --json auto . 2>auto.stderr.log |
  jq -r '.items[] | select(.kind == "keyword_hit") | .file' |
  sort -u > hits.txt
```

bash 默认管道只返回最后一个命令的状态。需要保留 MiscKiller 退出码时启用 `set -o pipefail`，或像上文一样先写文件再解析。

## 9. 安全限制与故障边界

1. **不可信样本**：只在隔离副本目录运行；工具不是完整沙箱，不能防御所有资源耗尽、并发替换或恶意文件系统行为。
2. **路径安全**：当前解包后端（ZIP/RAR/7z）会移除 `..`、盘符等段并跳过符号链接；该实现不是完整沙箱。
3. **资源限额**：深度 8、输出 512 MiB、条目 10000 是默认护栏，不是无限处理承诺；超限可能留下已写出的部分产物。
4. **大文件**：scan/search/auto 默认跳过超过 200 MiB 文件；carve、crack 等单文件路径不能假定有同一扫描阈值保护。
5. **损坏/多卷/头部加密**：可能报告失败或 `unsupported`；当前 CLI 不保证支持 RAR/7z 多卷、损坏包或所有编码。
6. **签名容器**：APK/JAR/OOXML 等修改 flags 后可能破坏签名；先备份并复核。
7. **密码泄露**：JSON 与日志会包含爆出的密码和 flag；分享报告前先脱敏。
8. **启发式搜索**：关键字与多编码解码存在误报漏报；结果需要人工复核。
9. **已知未完成**：独立 `crack` 子命令的 RAR/7z 接入、RAR/7z 多卷与深度损坏恢复；上述项不能视为已实现。

## 10. CI 与发布

- `build-loop.yml`：quality 执行 fmt/check/clippy/test；Windows/Linux 构建 dev-release，运行固定 fixture 冒烟并发布 `dev-latest`。
- `release.yml`：校验 `v*` tag 与 verified commit，quality 通过后构建四平台并生成聚合 SHA256。
- 本地 `loop_driver.sh precheck` 只做分支保护、diff、`cargo fmt --check`、Cargo/workflow/docs 静态检查；明确禁止 check/clippy/test/build。
- `watch` 只选择当前分支和 HEAD SHA 对应的 run；`fetch_run` 按架构下载、校验 SHA、安全解包、超时运行并生成摘要。

详细命令、资产校验和故障处理见 [PUSH-GUIDE.md](PUSH-GUIDE.md)。上述 CI 行为均为 **CI 待验证**，不能以静态配置存在替代真实运行结果。
