# MiscKiller 推送、云端构建与发布指南

本指南说明当前工作流和 `rust-ci-dev-loop` skill 的实际用法。核心原则：**本地只做静态/格式检查，编译、Clippy、测试和打包只在 GitHub Actions 执行；本地只运行已校验 SHA256 的 CI 产物。**

> **状态说明**：工作流与脚本已完成静态实现，但尚未在本任务中真实运行 GitHub Actions 或发布 Release。以下质量门禁、跨平台构建、verified commit 校验与资产上传均为 **CI 待验证**。本指南不授权提交、推送、打 tag 或发布；这些操作必须得到用户明确许可。

## 1. 前提与仓库设置

需要：

- Git、Bash、Python 3.11+、GNU `timeout`。
- 可用的 Rust 工具链与 `cargo fmt`；precheck 只需要 rustfmt，不需要 Clippy 或编译。
- GitHub CLI `gh` 与已登录凭据。
- 仓库允许 Actions 读取源码；发布 job 需要 `contents: write`。若仓库策略覆盖工作流权限，请在管理员允许时调整 Workflow permissions。

```bash
gh auth status
rustc --version
cargo fmt --version
python3 --version
```

`gh` 不在 PATH 时，可设置 `GH_BIN`。脚本也会检查常见 Windows 安装位置：

- `/mnt/c/Program Files/GitHub CLI/gh.exe`
- `/mnt/c/Program Files (x86)/GitHub CLI/gh.exe`
- `%PROGRAMFILES%/GitHub CLI/gh.exe`
- `%LOCALAPPDATA%/Programs/GitHub CLI/gh.exe`

WSL 回退到 `gh.exe` 时，`fetch_run` 会用 `wslpath -w` 转换下载目录；Python 校验与解包仍使用 POSIX 路径。建议在 WSL 中安装原生 Linux 版 `gh`。

Windows 注意：Microsoft Store 的 `python3` 执行别名能通过 `command -v` 但无法运行；`find_python` 会逐个真实探测 `python3`/`python`/`py -3`，取第一个可执行者。也可用 `PYTHON_BIN` 显式指定。

无法从 `origin` 解析仓库时设置：

```bash
export GH_REPO=OWNER/REPO
```

计划中的默认仓库设置为私有，名称为 `misckiller-archive-kit`，正式版本 `v0.2.0`。仓库已由用户授权创建；提交、推送、打 tag 或发布仍须遵循当次明确授权。

## 2. 本地目录与忽略规则

`.gitignore` 当前忽略：

```gitignore
/target
.zco_logs/
.local-logs/
.agent-loop/
_misckiller_work/
*_carved/
*_extracted/
*.fixed.zip
*.fake.zip
*.rev
*.hex.decoded
*.b64.decoded
```

用途：

- `.zco_logs/`：MiscKiller 运行日志。
- `.local-logs/`：`fetch_run` 的运行日志与结构化摘要。
- `.agent-loop/`：每轮 CI/根因分析历史。
- `_misckiller_work/` 等：工具派生文件，不应作为源码提交。

当前工作区可能没有已提交基线，`git diff --check` 不能覆盖未跟踪文件。首次提交前必须人工检查 `git status --short`，确认没有把样本、日志、字典或构建产物加入暂存区。

## 3. 零编译 precheck

在项目根执行：

```bash
bash .claude/skills/rust-ci-dev-loop/scripts/loop_driver.sh precheck
```

precheck 只做：

1. 要求处于 Git 工作树；禁止 detached HEAD 与 `main`/`master`，允许 `dev`/`agent/*`。
2. `git -c core.whitespace=cr-at-eol diff --check` 与暂存区 diff；保留仓库既有 CRLF 行尾，同时拒绝真正的前后空格。
3. `cargo fmt --check`。
4. Python 静态检查 `Cargo.toml`、两个 workflow、必需文档、Markdown 链接与 `.gitignore`。

**明确禁止**在 precheck 或本地开发流程中执行：

```text
cargo check
cargo clippy
cargo test
cargo build
```

没有 rustfmt 时 precheck 会失败，不会降级为本地编译门禁。应安装/修复 rustfmt，或在获得用户同意后把格式修复交给 CI；不得为了通过而运行被禁止的 Cargo 子命令。

`PRECHECK OK` 只代表静态/格式契约通过，不代表编译、Clippy 或测试通过。

## 4. 开发分支与 build-loop

`build-loop.yml` 的触发条件：

- push 到 `dev`。
- push 到 `agent/**`。
- GitHub Actions 页面手动 `workflow_dispatch`。

quality job 在 Ubuntu 上依次执行：

```bash
cargo fmt --check
cargo check --all-targets --locked
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
```

quality 通过后，Windows/Linux x86_64 矩阵构建 `[profile.dev-release]`，运行：

- `--help`。
- `auto <固定 fixture 目录>`。
- `--json auto <固定 fixture 目录>`。
- JSON 断言：命令为 auto、发现 ZIP、修复伪加密、命中 `flag{ci_fixed_fixture}`。

固定 fixture 使用 Python `zipfile` 生成，时间戳固定为 2020-01-01，仅给唯一中央目录 flags 置 bit0，避免依赖网络或随机样本。

### 开发资产

| 平台 | 资产 |
| --- | --- |
| Windows x86_64 | `misckiller-dev-windows-x86_64.zip` |
| Linux x86_64 | `misckiller-dev-linux-x86_64.zip` |

每个 zip 包含：

```text
misckiller / misckiller.exe
README.md
USAGE.md
CLI.txt
SHA256SUMS
```

`CLI.txt` 是目标二进制实际生成的 `--help`。`SHA256SUMS` 覆盖包内文件；Release 同时提供 `<资产名>.zip.sha256` 校验整个 zip。

## 5. watch：只监控当前分支与 HEAD

获得推送授权并推送后执行：

```bash
bash .claude/skills/rust-ci-dev-loop/scripts/loop_driver.sh watch
```

脚本同时匹配：

```text
git symbolic-ref --short HEAD
git rev-parse HEAD
```

只查询 `build-loop.yml` 中 `headBranch + headSha` 完全一致的 run，优先选择运行中/排队任务，避免误看同分支旧提交或其他分支。

- 成功：打印 run id、SHA 与开发资产名称。
- 失败：调用 `gh run view --log-failed`，最多提取 50 条含 `error/panic/failed` 的核心行，并计入一次熔断轮次。
- 失败计数按分支与 HEAD 保存到 `.agent-loop/circuit-*.count`；成功清零，第 4 次调用拒绝执行。人工诊断后可用 `LOOP_RESET=1 bash ... watch` 显式重置。
- 单次用户指令最多 3 轮完整云端循环；第 3 轮仍失败必须暂停并汇报。
- 不一次性读取超过 500 行原始日志；优先使用摘要与关键词检索。

## 6. fetch_run：下载、验 SHA、安全解包与超时运行

```bash
bash .claude/skills/rust-ci-dev-loop/scripts/loop_driver.sh \
  fetch_run dev-latest misckiller 60 --help
```

参数：

```text
fetch_run <tag> <binary-name> <timeout-seconds> [program args...]
```

Windows 可传 `misckiller` 或 `misckiller.exe`；脚本会自动补 `.exe` 并定位唯一文件。开发资产只有 Windows/Linux x86_64；macOS 应使用正式 `v*` Release。

脚本会：

1. 自动发现 `gh`，按 `uname` 选择 Windows/Linux/macOS 与 x86_64/aarch64。
2. 为 `dev-latest` 选择 `misckiller-dev-<platform>-<arch>.zip`，正式 tag 选择 `misckiller-<platform>-<arch>.zip`。
3. 强制要求同名 `.zip.sha256`，校验文件名与 SHA256；缺失或不匹配立即拒绝运行，不降级为裸二进制。
4. 在 `timeout` 保护下解包，拒绝路径穿越、绝对路径、反斜杠、盘符、符号链接、特殊文件、加密条目、重复条目、超过 10000 条目或声明总量超过 512 MiB 的归档。
5. 在非 Windows 上赋执行权限，并注入 `RUST_LOG=debug`、`RUST_BACKTRACE=1`。
6. 在超时保护下运行，保留程序真实退出码，输出日志和结构化摘要。

产物：

```text
.local-logs/run_<timestamp>.log
.local-logs/run_<timestamp>.summary.json
```

摘要包含 tag、资产、平台/架构、SHA 验证、二进制、超时秒数、退出码、耗时、超时标记、错误摘录与日志尾部。退出码 `124` 表示 timeout 强杀；`125`/`126`/`127` 通常表示 timeout 自身或程序启动失败。

### 手动校验与运行

bash：

```bash
gh release download dev-latest \
  --pattern 'misckiller-dev-linux-x86_64.zip*' --clobber
sha256sum -c misckiller-dev-linux-x86_64.zip.sha256
unzip misckiller-dev-linux-x86_64.zip
cd <独立解压目录>
sha256sum -c SHA256SUMS
chmod +x misckiller
./misckiller --help
```

PowerShell：

```powershell
gh release download dev-latest --pattern 'misckiller-dev-windows-x86_64.zip*' --clobber
$zip = 'misckiller-dev-windows-x86_64.zip'
$expected = ((Get-Content "$zip.sha256" -Raw).Trim() -split '\s+')[0]
$actual = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected.ToLower()) { throw 'SHA256 mismatch' }
Expand-Archive $zip -DestinationPath .\misckiller-dev
\.\misckiller-dev\misckiller.exe --help
```

cmd：

```bat
gh release download dev-latest --pattern "misckiller-dev-windows-x86_64.zip*" --clobber
certutil -hashfile misckiller-dev-windows-x86_64.zip SHA256
tar -xf misckiller-dev-windows-x86_64.zip -C misckiller-dev
misckiller-dev\misckiller.exe --help
```

cmd 的 `certutil` 只显示哈希，需人工或脚本与 `.sha256` 比较；`tar -xf` 仅适用于可信且已校验的资产。

## 7. dev-latest 幂等发布与失败保护

`build-loop.yml` 对整个工作流使用：

```yaml
concurrency:
  group: dev-latest-publish-${{ github.repository }}
  cancel-in-progress: false
```

因此开发发布串行执行，新任务不会取消正在运行的任务。

发布 job 在 quality 和双平台构建全部成功后：

1. 下载并严格校验两平台 zip 与外部 SHA。
2. 若 `dev-latest` 已存在，先把旧资产下载到 runner 临时备份目录。
3. 使用 `gh release upload --clobber` 覆盖同名资产；不存在时创建固定 tag 的 prerelease。
4. 后续只编辑标题/说明，不删除、不移动 `dev-latest` tag。
5. 上传失败时删除本次新增/覆盖资产，再从备份恢复发布前资产集合，并上传保留 7 天的 rollback artifact。

这是尽力回滚机制，不是跨多次 GitHub API 调用的事务。若自动恢复也失败，应保留日志和备份 artifact，由维护者人工恢复；不能通过删除 tag 或清空 Release 来“重建”。

## 8. 正式 Release

`release.yml` 支持：

- push `v*` tag。
- Actions 页面手动 dispatch，必须填写已存在的 `v*` tag。

手动输入会经过严格 SemVer 校验（例如 `v0.2.0`），并且必须与 tag 对应提交中的 `Cargo.toml` 版本完全一致。然后：

1. 从 `origin` fetch 指定 tag，并解析其 commit SHA。
2. 调用 GitHub API 检查该 commit 的 `verified == true`。
3. 若未验证，拒绝构建和发布。
4. quality 与四平台 build 都 checkout 同一已验证 SHA，避免运行中分支移动造成偏差。
5. 四平台全部成功后生成聚合 `SHA256SUMS`；发布前再次 fetch tag 并比较 SHA，防止构建期间 tag 被移动。
6. 新 Release 先创建为 draft；上传后重新下载全部资产，校验聚合 SHA256 与 9 个文件数量，通过后才发布。更新失败时恢复旧资产集合并留存 rollback artifact。

四平台资产：

| 运行器 | target | 资产 |
| --- | --- | --- |
| windows-latest | `x86_64-pc-windows-msvc` | `misckiller-windows-x86_64.zip` |
| ubuntu-latest | `x86_64-unknown-linux-gnu` | `misckiller-linux-x86_64.zip` |
| macos-latest | `aarch64-apple-darwin` | `misckiller-macos-aarch64.zip` |
| macos-latest | `x86_64-apple-darwin` | `misckiller-macos-x86_64.zip` |

聚合清单覆盖四个 zip 和四个 `.zip.sha256`，生成后立即 `sha256sum -c`。正式 Release 同时上传每个 zip 的外部校验文件和聚合清单。

### 推荐发布顺序

仅在用户授权后：

1. 确认 dev/agent 的 quality、双平台 smoke 与本地 `fetch_run` 证据充分。
2. 将已验证提交合并到默认分支，形成 GitHub 可标记为 verified 的提交。
3. 创建并推送新的 `v*` tag；不要复用已发布版本号。
4. 在 Actions 页面选择 `release` workflow，填写该 tag 并 dispatch。
5. 核验四平台资产、外部 SHA、聚合 SHA、包内 `CLI.txt` 与文档。

若 tag 打错，不要删除已发布 tag 或 Release。应新建一个递增版本，保留旧资产供追溯；确需补救时由仓库维护者评估并人工处理。

## 9. 每轮历史记录

每次真实云端循环后，向 `.agent-loop/history.md` 追加：

```markdown
### Iteration #<N> - <UTC Timestamp>
- **Commit**: <sha>
- **分支**: <branch>
- **改动要点**: ...
- **CI 状态**: 成功 / 失败（run id）
- **本地运行结果**: Exit Code <X>, 耗时 <Y>s, 资产 <name>, SHA256 通过
- **日志与摘要**: `.local-logs/run_<timestamp>.log` / `.summary.json`
- **根因诊断**: ...
- **下一步行动**: [继续修复 / 达成目标结束 / 熔断请求人工介入]
```

不要仅记录“CI 绿了”；必须保留 commit、run、退出码、耗时、日志和可验证结论。

## 10. 常见问题

**precheck 报 rustfmt 缺失怎么办？** 安装或修复 rustfmt；不要用本地 check/clippy/test/build 替代。precheck 不会把缺少格式组件当成通过。

**watch 找不到 run？** 确认已推送当前分支与当前 HEAD，并等待 Actions 入队。脚本不会选择旧 SHA 或其他分支的 run。

**fetch_run 拒绝裸二进制？** 这是预期安全行为。只接受带同名 `.zip.sha256` 的 zip 资产。

**GitHub 拒绝 verified commit？** 检查 tag 目标 SHA、签名状态或受信任网页合并记录。不要绕过校验直接发布。

**dev-latest 上传失败？** 查看发布 job 与 rollback artifact。不要删除 tag，也不要先清空旧 Release。

**文档说支持但实际没有？** 以当前 CLI、JSON 与 CI 证据为准。静态实现完成不等于运行时验证通过；RAR/7z、AES、递归限额和跨平台行为必须以真实 CI 与本地产物结果为准。
