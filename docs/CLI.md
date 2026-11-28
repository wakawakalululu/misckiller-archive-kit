# MiscKiller CLI 契约

本文面向脚本、Agent 与 CI 调用方，说明当前 `misckiller` 的命令行、JSON、退出码和输出分流。完整操作示例见 [USAGE.md](USAGE.md)，模块边界见 [ARCHITECTURE.md](ARCHITECTURE.md)。

> **验证状态**：以下内容来自当前源码静态核对，未在本地编译或运行。真实帮助文本、跨平台行为和质量门禁均为 **CI 待验证**。发行包中的 `CLI.txt` 由目标平台二进制执行 `--help` 生成，是某一构建的实际帮助快照。

## 1. 命令形式

```text
misckiller [全局参数] [子命令] [子命令参数]
```

Windows 使用 `misckiller.exe`。不写子命令时先在 stderr 打印帮助（`--json` 模式跳过），再等价于：

```bash
misckiller auto .
```

全局参数可放在子命令前或后：

| 参数 | 取值 | 当前行为 |
| --- | --- | --- |
| `--json` | 无值 | stdout 输出 schema version 1 的 JSON；日志仍写 stderr/文件 |
| `--log PATH` | 文件路径 | 覆盖默认日志路径，自动创建父目录并追加写入 |
| `--pattern REGEX` | 正则文本 | 可重复；仅 `auto` 与 `search` 消费 |
| `--help` | 无值 | 普通模式向 stdout 打印帮助并退出 0；`--json` 模式输出帮助 JSON |
| `--version` | 无值 | 普通模式向 stdout 打印版本并退出 0；`--json` 模式输出版本 JSON |

参数语法由 clap 4 校验。未知参数、缺少必填位置参数或值解析失败时：普通模式向 stderr 打印错误并退出 4；`--json` 模式额外向 stdout 输出 `command="cli"`、`errors[0].code="invalid_arguments"` 的 envelope。

## 2. 子命令与参数

| 命令 | 位置参数 | 专属参数 | 默认/限制 |
| --- | --- | --- | --- |
| `scan` | `<DIR>` | `--max-size BYTES` | 默认跳过大于 209715200 字节的文件 |
| `detect` | `<FILE>` | 无 | 当前解析 ZIP |
| `fix` | `<FILE>` | `--in-place` | 默认写 `<stem>.fixed.zip` |
| `fake` | `<FILE>` | `--in-place` | 默认写 `<stem>.fake.zip` |
| `crack` | `<FILE>` | `--dict PATH`、`--threads N` | `--threads 0` 为自动线程数 |
| `carve` | `<FILE>` | `--out DIR`、`--deep` | 默认输出 `<原名>_carved/` |
| `auto` | `[DIR]` | `--dict PATH`、`--threads N`、`--max-depth N`、`--max-output-mb MiB`、`--max-entries N` | 默认目录 `.`；线程与护栏已接入，语义同 `unwrap` |
| `unwrap` | `<FILE>` | `--dict PATH`、`--threads N`、`--max-depth N`、`--max-output-mb MiB`、`--max-entries N` | 递归解包 ZIP/RAR/7z |
| `search` | `[DIR]` | 使用全局 `--pattern REGEX` | 默认目录 `.` |

默认护栏：深度 `8`、累计输出 `512 MiB`、条目数 `10000`。`unwrap`/`auto` 的三个数值必须大于 0，MiB 换算不得溢出。`auto` 与 `unwrap` 共享同一套护栏语义，非默认值已接入后端。

`crack`、`auto`、`unwrap` 的外部字典必须是常规 UTF-8 文本文件，与内嵌 CTF 字典合并去重。`--pattern` 只对 `auto`/`search` 生效；其他子命令可以解析该全局参数，但不消费它。

## 3. 子命令输出摘要

`summary` 是子命令私有结构，调用方应同时检查 `schema_version`、`ok`、`errors` 和退出码，不应把某个摘要字段永久视为跨版本稳定。

| 命令 | 主要 `summary` 字段 | 主要记录位置 |
| --- | --- | --- |
| `scan` | `dir/found/archives/pseudo_encrypted/real_encrypted/max_size` | `entries[]`：`path/kind/entries/encrypted_state/verdict/size/by` |
| `detect` | `file/size/zip64/verdict/entries/warnings` | `entries[]`：`name/local_flags/central_flags/verdict/action/method/...` |
| `fix` | `source/output/fixed_entries/skipped_real/already_clean/crate_verified` | `entries[]`：修复摘要 |
| `fake` | `source/output/faked_entries` | 无独立逐条目记录 |
| `crack` | `file/target_entry/password/attempts/elapsed_secs/dict_size/entries` | `summary.entries[]` 与 `results[]`：`entry/password/status` |
| `carve` | `file/hits/carved_files/reversed/decoded/truncated/errors` | `results[]`：`kind="carve_hit"` 与 `kind="error"` |
| `auto` | `root/found/archives/zips/fixed/cracked/unwrap_rounds/processed_archives/unwrapped_bytes/unwrapped_entries/truncated/keyword_hits/passwords/threads/limits` | `entries[]` 扫描记录；`results[]` 各阶段结果与 `error`/`warning` 记录 |
| `unwrap` | `file/kind/crack_warnings/archives/nested/total_bytes/total_entries/truncated/skipped_encrypted/skipped_symlinks/errors/external_tools/extracted_roots/passwords` | `results[]`：`kind="unwrap"` |
| `search` | `root/files_scanned/files_skipped/hits` | `results[]`：`keyword_hit` |

### ZIP 判定词

- `clean`：本地与中央目录 bit0 都为 0。
- `pseudo-encrypted`：本地 bit0=0、中央 bit0=1。
- `real-encrypted`：本地与中央 bit0=1，且结构满足 ZipCrypto 或 AES 的真实加密判定。
- `inconsistent`：本地 bit0=1、中央 bit0=0，或两处均为 1 但结构不成立。
- `not-an-archive`：`detect`/`unwrap` 无法把输入解析为当前支持的 ZIP。

整包取最严重档：`real > inconsistent > pseudo > clean`。检测到真加密本身不会自动爆破，`detect` 正常完成仍返回 0。

### crack 逐条目状态

`summary.entries[]` 的状态为：

- `cracked`：该文件条目已找到并通过验证的密码。
- `not_found`：该加密文件条目未在字典中找到密码。
- `skipped`：当前为加密目录等不参与独立文件爆破的条目。

兼容字段 `target_entry`/`password` 只表示选出的单个靶条目，不是整包统一密码，也不表示其他文件条目都已成功。判断整包是否完整必须遍历 `summary.entries[].status`。

## 4. 稳定 JSON envelope

```json
{
  "schema_version": 1,
  "command": "detect",
  "ok": true,
  "summary": {
    "file": "demo.zip",
    "verdict": "pseudo-encrypted"
  },
  "items": [],
  "errors": [],
  "duration_ms": 7,
  "entries": [],
  "results": []
}
```

| 字段 | 类型 | 契约 |
| --- | --- | --- |
| `schema_version` | number | 当前为 `1` |
| `command` | string | 子命令名；参数解析阶段为 `cli` |
| `ok` | boolean | 仅退出码 0 为 `true` |
| `summary` | object | 子命令摘要 |
| `items` | array | 按 `entries` 后接 `results` 的顺序合并 |
| `errors` | array | `{code,message}`；退出码 0 时为空 |
| `duration_ms` | number | 从进程开始到 envelope 生成的毫秒数 |
| `entries` | array | 兼容旧调用方的逐条目记录 |
| `results` | array | 兼容旧调用方的结果记录 |

退出码会映射到通用错误码：`1 → no_archive`，`2 → operation_failed`，`3 → password_not_found`，`4 → configuration_error`。参数解析失败使用 `invalid_arguments`；运行时抛错使用 `operation_failed`。`message` 是诊断文本，不应作为程序化判断依据。

`--json --help` 与 `--json --version` 返回 0，stdout 为 `ok=true` 的 envelope，帮助/版本文本位于 `summary.message`。普通 help/version 不初始化运行日志。

## 5. 退出码

| 退出码 | 含义 | 典型场景 |
| --- | --- | --- |
| `0` | 成功 | help/version、ZIP 检测完成、搜索完成、carve 有产物 |
| `1` | 未发现归档或可用产物 | scan 空目录、auto 无归档、carve 无产物、detect/unwrap 非归档 |
| `2` | 操作失败 | 运行时 IO/解析错误、fix 全真加密、unwrap 损坏或限额截断 |
| `3` | 未找到密码 | crack 有文件条目 `not_found`；auto/unwrap 密码阶段失败 |
| `4` | 参数或配置错误 | clap 错误、路径错误、无效正则、日志初始化失败 |

cmd 的 `if errorlevel N` 是“大于等于 N”，必须按 4、3、2、1、0 的顺序判断。bash 使用管道时应启用 `pipefail`，否则可能只看到最后一个命令的状态。

## 6. stdout、stderr 与日志

| 输出 | 普通模式 | `--json` 模式 |
| --- | --- | --- |
| 业务结果、进度、tracing 日志 | stderr | stderr |
| help/version | stdout | stdout 的 JSON envelope |
| 正常业务 envelope | 不输出 | stdout |
| 参数错误 | stderr | stderr 诊断 + stdout 错误 JSON |
| 运行时错误 | stderr | stderr 诊断 + stdout 错误 JSON |

默认日志路径为当前工作目录下：

```text
.zco_logs/<YYYYMMDD-HHMMSS>-UTC.log
```

日志行时间和文件名均显式使用 UTC，文件追加写入。`--log PATH` 可覆盖，父目录自动创建。`RUST_LOG` 默认 `info`，调试时可设 `debug`。自动化调用应分别捕获 stdout 与 stderr，不能合并后直接解析 JSON。

## 7. 最小调用示例

cmd：

```bat
misckiller.exe --json detect demo.zip > detect.json 2>nul
if errorlevel 4 exit /b 4
if errorlevel 3 exit /b 3
if errorlevel 2 exit /b 2
if errorlevel 1 exit /b 1
```

PowerShell：

```powershell
misckiller.exe --json auto . 1> report.json 2> $null
$code = $LASTEXITCODE
$report = Get-Content report.json -Raw | ConvertFrom-Json
"exit=$code ok=$($report.ok)"
```

bash：

```bash
set +e
misckiller --json auto . > report.json 2> run.stderr.log
code=$?
set -e
jq -e '.schema_version == 1 and (.items | type == "array")' report.json
```

Python：

```python
import json
import subprocess

proc = subprocess.run(
    ["misckiller", "--json", "detect", "demo.zip"],
    capture_output=True,
    text=True,
    encoding="utf-8",
)
report = json.loads(proc.stdout)
assert proc.returncode == 0 and report["ok"] is True
print(report["summary"]["verdict"])
```

jq：

```bash
jq -r '.summary.entries[] | "\(.entry)\t\(.status)\t\(.password // "-")"' crack.json
jq -r '.items[] | select(.kind == "keyword_hit") | "\(.file)\t\(.value)"' auto.json
```

## 8. 兼容性与未完成边界

- `unwrap`/`auto`/`carve` 已原生接入 ZIP/RAR/7z；独立 `crack` 子命令仍仅支持 ZIP 逐条目。
- RAR/7z 密码为归档级模型；ZIP 支持同包多密码逐条目解包（`scope=archive/entry`）。
- 多卷归档、所有损坏/编码情形和外部工具调用均不属于当前已实现能力。
- 文档与 JSON 结构以当前源码为准；新增能力必须同步修改帮助、文档、测试和 schema 版本策略。
