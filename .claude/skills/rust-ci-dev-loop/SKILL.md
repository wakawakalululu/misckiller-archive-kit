---
name: rust-ci-dev-loop
description: Use when a Rust project needs a static-only local precheck, branch-and-HEAD-matched GitHub Actions monitoring, or checksum-verified cloud artifact execution. 当用户要求初始化 Rust 云端构建闭环、监控 dev/agent 分支 CI、拉取 Release 产物验证或自主迭代修复运行期问题时触发。
---

# Rust 云端构建与产物验证闭环

核心原则：**本地只做静态/格式预检，编译、Clippy 与测试只在 GitHub Actions 执行；本地只运行已校验 SHA256 的 CI 产物。**

## 适用判断

- **初始化**：缺少 `.github/workflows/build-loop.yml`、`release.yml` 或 `[profile.dev-release]` 时，先阅读项目计划与 `templates/build-loop.yml`，确认目标平台后再搭建。
- **迭代**：流水线已存在时，按下面五步推进。
- 不代替用户授权：提交、推送、打 tag、发布必须得到用户明确许可。

## 硬性约束

1. **主分支保护**：`main` / `master` 禁止循环提交；detached HEAD 先切分支。本项目只有 `dev` 与 `agent/**` 会触发开发流水线。
2. **本地禁止编译**：`precheck` 严禁执行 `cargo check`、`cargo clippy`、`cargo test`、`cargo build`。唯一允许的 Cargo 命令是 `cargo fmt --check`。
3. **推送门禁**：未得到用户授权，不提交、不推送；`precheck` 未通过也不得推送。
4. **熔断**：单次用户指令最多自主执行 3 轮完整云端循环；第 3 轮仍失败必须停机汇报。
5. **日志纪律**：优先读取脚本结构化摘要；原始日志按关键词检索，不一次性倾倒超过 500 行。
6. **产物信任**：没有 `.zip.sha256` 或校验失败的资产一律拒绝运行，不降级为未校验裸二进制。

## 环境

- Git、Bash、`cargo fmt`、Python 3.11+、GNU `timeout`。
- GitHub CLI `gh` 与登录凭据；脚本会查找 PATH、`GH_BIN`、Windows `Program Files` / `Program Files (x86)` / `LOCALAPPDATA` 下的 GitHub CLI。WSL 回退到 `gh.exe` 时，下载目录会通过 `wslpath` 转换。
- 仓库无法从 `origin` 解析时设置 `GH_REPO=OWNER/REPO`；全局 skill 从当前 Git 工作树定位项目根。

## Step 1：开发与静态预检

修改代码后执行：

```bash
bash .claude/skills/rust-ci-dev-loop/scripts/loop_driver.sh precheck
```

`precheck` 只检查：

- 当前分支保护；
- `git diff --check` 与暂存区 diff；
- `cargo fmt --check`；
- `Cargo.toml` 的 TOML 与 `[profile.dev-release]`；
- workflow 的 quality、矩阵、tag、并发、SHA 与禁止删 tag 等静态契约；
- 文档存在性、CLI 约定、Markdown 链接与 `.gitignore`。

输出 `PRECHECK OK` 只代表静态/格式通过，**不代表编译、Clippy 或测试通过**。这些由云端 `quality` job 执行。

## Step 2：推送并监控精确提交

仅在用户授权提交/推送后执行：

```bash
bash .claude/skills/rust-ci-dev-loop/scripts/loop_driver.sh watch
```

`watch` 同时匹配当前分支与完整 `git rev-parse HEAD`，不会误看其他分支或其他提交的 run。优先运行中/排队 run；成功列出资产，失败输出 `--log-failed` 的核心错误并计入一轮熔断。失败计数按分支与 HEAD 持久化在 `.agent-loop/circuit-*.count`；成功清零，第 4 次调用直接拒绝。人工完成诊断后，以 `LOOP_RESET=1` 显式重置，不能自动绕过。

## Step 3：拉取、验签、超时运行

```bash
bash .claude/skills/rust-ci-dev-loop/scripts/loop_driver.sh fetch_run dev-latest misckiller 60 --help
```

参数：`fetch_run <tag> <binary-name> <timeout-seconds> [program args...]`。

脚本会：

1. 按 `uname` 选择 `windows/linux/macos` 与 `x86_64/aarch64`，只下载唯一匹配资产；
2. 严格读取同名 `.zip.sha256` 并重算 SHA256；
3. 在同样的超时保护下安全解包，拒绝路径穿越、绝对路径、反斜杠路径、符号链接、特殊文件、加密条目、重复条目、超过 10000 条目或 512MiB 解压总量；
4. 自动补 `.exe`、定位唯一二进制，在非 Windows 上赋执行权限；
5. 注入 `RUST_LOG=debug`、`RUST_BACKTRACE=1`，超时运行并把合并输出写入 `.local-logs/run_<timestamp>.log`；
6. 输出 `.local-logs/run_<timestamp>.summary.json`，包含资产、架构、SHA 验证、退出码、耗时、超时标记、错误摘录与日志尾部。

开发资产当前只有 Windows/Linux x86_64；macOS 应使用正式 `v*` Release。程序退出码原样返回；`124` 表示 `timeout` 强杀，`125`/`126`/`127` 表示 timeout 自身或程序启动失败。

## Step 4：根因与历史

结合结构化摘要、日志和 `dev-release` 调试信息分析。向 `.agent-loop/history.md` 追加：

```markdown
### Iteration #<N> - <Timestamp>
- **Commit**: <full_or_short_sha>
- **分支**: <branch>
- **改动要点**: ...
- **CI 状态**: 成功 / 失败（run id）
- **本地运行结果**: Exit Code <X>, 耗时 <Y>s, 资产 <name>, SHA256 通过
- **日志与摘要**: `.local-logs/run_<timestamp>.log` / `.summary.json`
- **根因诊断**: ...
- **下一步行动**: [继续修复 / 达成目标结束 / 熔断请求人工介入]
```

## Step 5：闭环决策

- 达成目标：汇报行为、退出码、耗时、日志位置与改动摘要。
- 未达成且少于 3 轮：带着可验证假设返回 Step 1。
- 已满 3 轮：停止推送，列出已排除假设、证据与阻塞点，请求用户决策。

## 常见错误

- 把 `PRECHECK OK` 当作测试通过：错误，它明确不运行编译/测试。
- 监控到旧 run：检查当前分支与 HEAD SHA，等待精确提交入队后再看。
- 资产校验失败：停止运行，核对 Release 的 zip 与 `.zip.sha256`，不要手动跳过。
- 上传失败：`dev-latest` 不删 tag；发布 job 先备份旧资产，失败时恢复发布前资产集合并留存备份 artifact。正式 Release 同样在远端复核 SHA256 与资产数量后才取消 draft。
