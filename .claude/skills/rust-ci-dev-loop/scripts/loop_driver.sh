#!/usr/bin/env bash
# ============================================================================
# loop_driver.sh —— rust-ci-dev-loop 三动词驱动（项目级/全局副本保持一致）
#
# precheck
#   仅做分支保护、git diff --check、cargo fmt --check，以及 Cargo/workflow/docs
#   静态检查。严格禁止调用 cargo check / clippy / test / build。
# watch
#   只选择当前 HEAD SHA 与当前分支完全匹配的 build-loop run。
# fetch_run <tag> <binary> <timeout-seconds> [args...]
#   自动发现 gh、按宿主架构选择资产、严格校验 SHA256、安全解包、超时运行，
#   并输出结构化摘要。资产缺失校验和时拒绝运行，不降级为未校验裸二进制。
#
# 项目根解析：优先 PROJECT_ROOT；其次项目内脚本向上定位；全局副本从当前
# Git 工作树解析。Windows 可设置 GH_BIN / PYTHON_BIN，或使用常见安装目录。
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -n "${PROJECT_ROOT:-}" ]]; then
  PROJECT_ROOT="$(cd "$PROJECT_ROOT" && pwd)"
elif [[ -f "$SCRIPT_DIR/../../../../Cargo.toml" ]]; then
  PROJECT_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"
else
  PROJECT_ROOT="$(git -C "$PWD" rev-parse --show-toplevel 2>/dev/null || pwd)"
fi
cd "$PROJECT_ROOT"

fail() {
  echo "[错误] $*" >&2
  exit 1
}

find_python() {
  local probe='import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'
  if [[ -n "${PYTHON_BIN:-}" ]]; then
    PYTHON_CMD=("$PYTHON_BIN")
    "${PYTHON_CMD[@]}" --version >/dev/null 2>&1 || fail "Python 命令不可用：${PYTHON_CMD[*]}"
    "${PYTHON_CMD[@]}" -c "$probe" || \
      fail "需要 Python 3.11+（tomllib 与安全解包依赖标准库）。"
    return
  fi
  # 逐个真实探测候选命令：Windows 的 Microsoft Store python3 别名能通过
  # command -v 但无法执行，必须以可运行性而不是存在性判定。
  PYTHON_CMD=()
  local candidate
  for candidate in python3 python; do
    command -v "$candidate" >/dev/null 2>&1 || continue
    "$candidate" --version >/dev/null 2>&1 || continue
    "$candidate" -c "$probe" >/dev/null 2>&1 || continue
    PYTHON_CMD=("$candidate")
    break
  done
  if [ ${#PYTHON_CMD[@]} -eq 0 ] && command -v py >/dev/null 2>&1 && \
     py -3 -c "$probe" >/dev/null 2>&1; then
    PYTHON_CMD=(py -3)
  fi
  [ ${#PYTHON_CMD[@]} -gt 0 ] || \
    fail "未找到可用的 Python 3；请安装 Python 3.11+、禁用 Microsoft Store 的 python3 别名，或设置 PYTHON_BIN。"
}

find_gh() {
  if [[ -n "${GH_BIN:-}" ]]; then
    GH_BIN="$(command -v "$GH_BIN" 2>/dev/null || true)"
    [[ -n "$GH_BIN" && -x "$GH_BIN" ]] || fail "GH_BIN 指向不可执行文件。"
    return
  fi

  local candidates=(
    gh gh.exe
    "/mnt/c/Program Files/GitHub CLI/gh.exe"
    "/mnt/c/Program Files (x86)/GitHub CLI/gh.exe"
    "/c/Program Files/GitHub CLI/gh.exe"
    "/c/Program Files (x86)/GitHub CLI/gh.exe"
  )
  if [[ -n "${PROGRAMFILES:-}" ]]; then
    candidates+=("$PROGRAMFILES/GitHub CLI/gh.exe" "$PROGRAMFILES/GitHub CLI/gh")
  fi
  if [[ -n "${LOCALAPPDATA:-}" ]]; then
    candidates+=("$LOCALAPPDATA/Programs/GitHub CLI/gh.exe")
  fi
  local candidate
  for candidate in "${candidates[@]}"; do
    if command -v "$candidate" >/dev/null 2>&1; then
      GH_BIN="$(command -v "$candidate")"
      return
    fi
    if [[ -f "$candidate" && -x "$candidate" ]]; then
      GH_BIN="$candidate"
      return
    fi
  done
  fail "未找到 gh；请安装 GitHub CLI，或设置 GH_BIN（支持 Windows 常见安装目录）。"
}

resolve_repo() {
  if [[ -z "${GH_REPO:-}" ]]; then
    GH_REPO="$("$GH_BIN" repo view --json nameWithOwner --jq '.nameWithOwner')" || \
      fail "无法从 origin 解析仓库；请设置 GH_REPO=OWNER/REPO。"
  fi
  [[ "$GH_REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || fail "GH_REPO 格式必须为 OWNER/REPO。"
}

require_git_repo() {
  git rev-parse --is-inside-work-tree >/dev/null 2>&1 || fail "项目根不是 Git 工作树：$PROJECT_ROOT"
}

# ============================ precheck：只允许静态/格式检查 ============================
do_precheck() {
  require_git_repo
  echo "[precheck] 项目根: $PROJECT_ROOT"

  local branch
  branch="$(git symbolic-ref --quiet --short HEAD || true)"
  if [[ -z "$branch" ]]; then
    fail "当前为 detached HEAD；请先切出开发分支再执行 precheck。"
  fi
  case "$branch" in
    main|master)
      fail "当前分支为 $branch；严禁在主分支执行循环提交，请先切出 dev 或 agent/<task>。"
      ;;
    dev|agent/*)
      echo "[precheck] 分支保护: $branch（允许）"
      ;;
    *)
      echo "[precheck][警告] 分支 $branch 不会触发 dev/agent/** 的 build-loop；主分支仍被禁止。" >&2
      ;;
  esac

  echo "[precheck] git diff --check（工作区与暂存区；允许仓库既有 CRLF 行尾）"
  git -c core.whitespace=cr-at-eol diff --check
  git -c core.whitespace=cr-at-eol diff --cached --check

  command -v cargo >/dev/null 2>&1 || fail "未找到 cargo；precheck 需要 rustfmt，但不需要编译工具链组件。"
  echo "[precheck] cargo fmt --check（唯一允许的 Cargo 命令）"
  cargo fmt --check || fail "格式检查失败；请修复 rustfmt 差异后重跑。"

  find_python
  echo "[precheck] Cargo / workflow / docs 静态检查（不执行 YAML 中命令）"
  "${PYTHON_CMD[@]}" - <<'PY'
import re
import sys
import tomllib
from pathlib import Path

root = Path.cwd()
errors = []

def require(condition, message):
    if not condition:
        errors.append(message)

try:
    manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
except (OSError, tomllib.TOMLDecodeError) as exc:
    manifest = {}
    errors.append(f"Cargo.toml 不可解析: {exc}")
require("package" in manifest, "Cargo.toml 缺少 [package]。")
require("dev-release" in manifest.get("profile", {}), "Cargo.toml 缺少 [profile.dev-release]。")

build_path = root / ".github/workflows/build-loop.yml"
release_path = root / ".github/workflows/release.yml"
require(build_path.is_file(), "缺少 .github/workflows/build-loop.yml。")
require(release_path.is_file(), "缺少 .github/workflows/release.yml。")
build = build_path.read_text(encoding="utf-8") if build_path.is_file() else ""
release = release_path.read_text(encoding="utf-8") if release_path.is_file() else ""

for token in (
    "  quality:", "cargo fmt --check", "cargo check --all-targets",
    "cargo clippy --all-targets", "cargo test --all-targets",
    "needs: quality", "x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu",
    "concurrency:", "cancel-in-progress: false", "dev-latest",
    "开发分支门禁", "gh release delete-asset", "rollback-",
):
    require(token in build, f"build-loop 缺少静态契约: {token}")
require(re.search(r"gh release delete(?:\s|$)", build) is None, "build-loop 不得删除 dev-latest Release。")
require("--cleanup-tag" not in build, "build-loop 不得删除 dev-latest tag。")
for token in (
    "workflow_dispatch:", "required: true", "  validate:", "verified",
    "refs/tags/", "needs: [validate, quality]", "needs: [validate, build]",
    "x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu",
    "aarch64-apple-darwin", "x86_64-apple-darwin", "SHA256SUMS",
    "package_version", "current_sha", "release-rollback",
    "concurrency:", "cancel-in-progress: false",
):
    require(token in release, f"release 缺少静态契约: {token}")

# PyYAML 可用时额外验证语法；缺失时仍执行上述无依赖契约检查。
try:
    import yaml
except ImportError:
    pass
else:
    for path, text in ((build_path, build), (release_path, release)):
        try:
            yaml.safe_load(text)
        except yaml.YAMLError as exc:
            errors.append(f"{path.relative_to(root)} YAML 语法错误: {exc}")

required_docs = [
    root / "README.md",
    root / "docs/USAGE.md",
    root / "docs/CLI.md",
    root / "docs/PUSH-GUIDE.md",
    root / "docs/ARCHITECTURE.md",
    root / "docs/REFERENCE-ZIPCENOP.md",
]
for path in required_docs:
    require(path.is_file(), f"缺少文档: {path.relative_to(root)}")
usage = (root / "docs/USAGE.md").read_text(encoding="utf-8") if (root / "docs/USAGE.md").is_file() else ""
for token in ("--json", "stdout", "stderr", "退出码", "PowerShell", "jq", "Python", "日志"):
    require(token in usage, f"USAGE 缺少 CLI 契约说明: {token}")
architecture = (root / "docs/ARCHITECTURE.md").read_text(encoding="utf-8") if (root / "docs/ARCHITECTURE.md").is_file() else ""
for token in ("ZipCenOp", "架构", "安全", "能力", "CI 待验证"):
    require(token in architecture, f"ARCHITECTURE 缺少说明: {token}")

link_pattern = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
for doc in required_docs:
    if not doc.is_file():
        continue
    text = doc.read_text(encoding="utf-8")
    for line_number, line in enumerate(text.splitlines(), 1):
        require(line == line.rstrip(), f"{doc.relative_to(root)}:{line_number} 存在行尾空白")
    for target in link_pattern.findall(text):
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        target = target.split("#", 1)[0]
        if not target or not target.lower().endswith(".md"):
            continue
        require((doc.parent / target).resolve().is_file(), f"{doc.relative_to(root)} 链接目标不存在: {target}")

ignore = (root / ".gitignore").read_text(encoding="utf-8") if (root / ".gitignore").is_file() else ""
for entry in (".local-logs/", ".agent-loop/"):
    require(entry in ignore, f".gitignore 未忽略 {entry}")

if errors:
    for error in errors:
        print(f"[precheck][错误] {error}", file=sys.stderr)
    raise SystemExit(1)
print("[precheck] Cargo/workflow/docs 静态契约通过。")
PY

  echo "PRECHECK OK（仅分支保护/diff/fmt/Cargo/workflow/docs 静态检查）"
  echo "[precheck] 未运行 cargo check / clippy / test / build；这些门禁只在 GitHub Actions 执行。"
}

# ============================ watch：当前分支 + 当前 HEAD SHA ============================
circuit_file() {
  local key
  key="$(printf '%s/%s' "$1" "$2" | sha256sum | cut -d' ' -f1)"
  printf '.agent-loop/circuit-%s.count\n' "$key"
}

circuit_check() {
  local file count
  file="$(circuit_file "$1" "$2")"
  count=0
  [ -f "$file" ] && count="$(cat "$file")"
  [[ "$count" =~ ^[0-9]+$ ]] || count=0
  if [ "$count" -ge 3 ]; then
    fail "当前分支/HEAD 已失败 3 轮，熔断阻止第 4 轮；请人工诊断后设置 LOOP_RESET=1 重试。"
  fi
}

circuit_record_failure() {
  local file count
  file="$(circuit_file "$1" "$2")"
  count=0
  [ -f "$file" ] && count="$(cat "$file")"
  [[ "$count" =~ ^[0-9]+$ ]] || count=0
  count=$((count + 1))
  mkdir -p .agent-loop
  printf '%s\n' "$count" > "$file"
  echo "[watch][熔断] 当前分支/HEAD 失败计数: $count/3" >&2
}

do_watch() {
  require_git_repo
  find_gh
  resolve_repo

  local branch head_sha run_info run_id run_branch run_status run_conclusion run_title run_sha
  branch="$(git symbolic-ref --quiet --short HEAD || true)"
  [[ -n "$branch" ]] || fail "detached HEAD 无法按分支监控；请先切出开发分支。"
  head_sha="$(git rev-parse HEAD)"
  if [ "${LOOP_RESET:-0}" != "1" ]; then
    circuit_check "$branch" "$head_sha"
  else
    mkdir -p .agent-loop
    printf '0\n' > "$(circuit_file "$branch" "$head_sha")"
  fi
  echo "[watch] 仓库=$GH_REPO 分支=$branch HEAD=$head_sha"
  echo "[watch] 只查询 headBranch + headSha 完全匹配的 build-loop 运行..."

  run_info="$("$GH_BIN" run list --repo "$GH_REPO" --workflow=build-loop.yml --limit 50 \
    --branch "$branch" --commit "$head_sha" \
    --json databaseId,headSha,headBranch,status,conclusion,displayTitle \
    --jq '(sort_by(if .status == "in_progress" then 0 elif .status == "queued" then 1 else 2 end)
           | .[0] // empty
           | [.databaseId, .headBranch, .headSha, .status, .conclusion, .displayTitle]
           | @tsv)')"
  if [[ -z "$run_info" ]]; then
    fail "未找到分支 $branch / HEAD $head_sha 的 build-loop 运行；请先推送该提交并等待 Actions 入队。"
  fi

  IFS=$'\t' read -r run_id run_branch run_sha run_status run_conclusion run_title <<EOF
$run_info
EOF
  echo "[watch] 选中 run #$run_id | 分支: $run_branch | SHA: $run_sha | 状态: $run_status | 结论: ${run_conclusion:-无} | 标题: $run_title"
  echo "[watch] 监控中（--interval 10；Ctrl+C 只中断本地监控）。"

  if "$GH_BIN" run watch "$run_id" --repo "$GH_REPO" --exit-status --interval 10; then
    echo "[watch] 云端构建成功: run_id=$run_id sha=$run_sha"
    mkdir -p .agent-loop
    printf '0\n' > "$(circuit_file "$branch" "$head_sha")"
    echo "[watch] 当前开发资产: misckiller-dev-windows-x86_64 / misckiller-dev-linux-x86_64"
    echo "[watch] Release Tag: dev-latest（tag 固定，不随提交移动）"
    return 0
  fi

  echo "[watch] 云端构建失败: run_id=$run_id；--log-failed 核心报错:" >&2
  "$GH_BIN" run view "$run_id" --repo "$GH_REPO" --log-failed 2>/dev/null | \
    grep -Ei -m 50 "error|panic|failed" || true
  echo "[watch][熔断提醒] 本轮失败计为 1 次；单次用户指令最多 3 轮完整云端循环。" >&2
  circuit_record_failure "$branch" "$head_sha"
  return 1
}

# ============================ fetch_run：架构选择 + SHA + 安全解包 + 超时 ============================
do_fetch_run() {
  if [[ $# -lt 3 ]]; then
    echo "用法: loop_driver.sh fetch_run <tag> <binary> <timeout-seconds> [args...]" >&2
    exit 2
  fi

  local tag="$1" bin_name="$2" timeout_sec="$3"
  shift 3
  [[ "$tag" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || fail "tag 含非法字符。"
  [[ "$bin_name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || fail "二进制名必须是纯文件名，不得包含路径。"
  [[ "$timeout_sec" =~ ^[0-9]+$ ]] || fail "超时秒数必须是 1..86400 的整数。"
  timeout_sec=$((10#$timeout_sec))
  [[ "$timeout_sec" -ge 1 && "$timeout_sec" -le 86400 ]] || \
    fail "超时秒数必须是 1..86400 的整数。"

  require_git_repo
  find_gh
  resolve_repo
  find_python
  command -v timeout >/dev/null 2>&1 || fail "未找到 timeout；无法实施解包/运行超时保护。"

  local platform arch uname_s uname_m
  uname_s="$(uname -s)"
  uname_m="$(uname -m)"
  case "$uname_s" in
    MINGW*|MSYS*|CYGWIN*) platform=windows ;;
    Darwin) platform=macos ;;
    Linux) platform=linux ;;
    *) fail "不支持的宿主系统: $uname_s" ;;
  esac
  case "$uname_m" in
    x86_64|amd64) arch=x86_64 ;;
    aarch64|arm64) arch=aarch64 ;;
    *) fail "不支持的宿主架构: $uname_m" ;;
  esac

  local asset_names asset preferred checksum_asset candidate
  local candidates=()
  asset_names="$("$GH_BIN" release view "$tag" --repo "$GH_REPO" --json assets --jq '.assets[].name')"
  if [[ "$tag" == "dev-latest" ]]; then
    preferred="misckiller-dev-${platform}-${arch}.zip"
  else
    preferred="misckiller-${platform}-${arch}.zip"
  fi
  while IFS= read -r candidate; do
    [[ "$candidate" == "$preferred" ]] && asset="$candidate" && break
  done <<< "$asset_names"
  if [[ -z "${asset:-}" ]]; then
    while IFS= read -r candidate; do
      [[ "$candidate" == *"-${platform}-${arch}.zip" ]] && candidates+=("$candidate")
    done <<< "$asset_names"
    if [[ ${#candidates[@]} -ne 1 ]]; then
      fail "Release $tag 没有唯一的 ${platform}-${arch} 资产；可用资产: ${asset_names//$'\n'/, }"
    fi
    asset="${candidates[0]}"
  fi
  checksum_asset="${asset}.sha256"
  if ! grep -Fxq "$checksum_asset" <<< "$asset_names"; then
    fail "Release $tag 缺少 $checksum_asset；拒绝运行未校验资产。"
  fi

  mkdir -p .local-logs
  local timestamp tmp_dir download_dir extract_dir log_file summary_file
  timestamp="$(date +%Y%m%d_%H%M%S)_$$"
  tmp_dir="$(mktemp -d)"
  download_dir="$tmp_dir/download"
  extract_dir="$tmp_dir/extracted"
  mkdir -p "$download_dir" "$extract_dir"
  log_file=".local-logs/run_${timestamp}.log"
  summary_file=".local-logs/run_${timestamp}.summary.json"
  trap 'rm -rf "$tmp_dir"' EXIT

  echo "[fetch_run] 仓库=$GH_REPO tag=$tag 平台=$platform 架构=$arch"
  echo "[fetch_run] 选择资产: $asset（校验文件: $checksum_asset）"
  local gh_download_dir="$download_dir"
  if [[ "$GH_BIN" == *.exe ]] && command -v wslpath >/dev/null 2>&1; then
    gh_download_dir="$(wslpath -w "$download_dir")"
  fi
  "$GH_BIN" release download "$tag" --repo "$GH_REPO" --pattern "$asset" --clobber --dir "$gh_download_dir"
  "$GH_BIN" release download "$tag" --repo "$GH_REPO" --pattern "$checksum_asset" --clobber --dir "$gh_download_dir"

  echo "[fetch_run] 严格校验 SHA256..."
  "${PYTHON_CMD[@]}" - "$download_dir/$asset" "$download_dir/$checksum_asset" <<'PY'
import hashlib
import re
import sys
from pathlib import Path

asset = Path(sys.argv[1])
checksum = Path(sys.argv[2])
lines = [line for line in checksum.read_text(encoding="utf-8").splitlines() if line.strip()]
if len(lines) != 1:
    raise SystemExit("校验文件必须且只能包含一行非空记录")
parts = lines[0].split(None, 1)
if len(parts) != 2:
    raise SystemExit("校验文件格式错误")
expected, filename = parts
filename = filename.lstrip("*")
if not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
    raise SystemExit("SHA256 格式错误")
if filename != asset.name:
    raise SystemExit(f"校验文件名不匹配: {filename} != {asset.name}")
actual = hashlib.sha256(asset.read_bytes()).hexdigest()
if actual.lower() != expected.lower():
    raise SystemExit(f"SHA256 不匹配: expected={expected} actual={actual}")
print(f"[fetch_run] SHA256 通过: {actual}")
PY

  echo "[fetch_run] 安全解包（超时 ${timeout_sec}s，拒绝路径穿越/符号链接/超限归档）..."
  local extract_code
  set +e
  timeout --kill-after=5s "$timeout_sec" "${PYTHON_CMD[@]}" - \
    "$download_dir/$asset" "$extract_dir" <<'PY'
import re
import stat
import sys
import zipfile
from pathlib import Path, PurePosixPath

archive_path = Path(sys.argv[1])
out = Path(sys.argv[2])
with zipfile.ZipFile(archive_path) as archive:
    infos = archive.infolist()
    if len(infos) > 10000:
        raise SystemExit("归档条目数超过 10000")
    total = sum(info.file_size for info in infos if not info.is_dir())
    if total > 512 * 1024 * 1024:
        raise SystemExit("归档解压总量超过 512MiB")
    seen = set()
    for info in infos:
        name = info.filename
        if "\\" in name or re.match(r"^[A-Za-z]:", name):
            raise SystemExit(f"拒绝跨平台路径: {name}")
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts:
            raise SystemExit(f"拒绝路径穿越: {name}")
        mode = info.external_attr >> 16
        if stat.S_ISLNK(mode):
            raise SystemExit(f"拒绝符号链接: {name}")
        if not info.is_dir() and not stat.S_ISREG(mode) and mode != 0:
            raise SystemExit(f"拒绝特殊文件: {name}")
        normalized = str(path)
        if normalized in seen:
            raise SystemExit(f"拒绝重复条目: {name}")
        seen.add(normalized)
        if info.flag_bits & 0x1:
            raise SystemExit(f"拒绝加密归档条目: {name}")
    archive.extractall(out)
PY
  extract_code=$?
  set -e
  if [[ "$extract_code" -ne 0 ]]; then
    fail "安全解包失败或被超时终止（timeout 退出码 $extract_code）。"
  fi

  local bin_path
  bin_path="$("${PYTHON_CMD[@]}" - "$extract_dir" "$bin_name" "$platform" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1])
name = sys.argv[2]
platform = sys.argv[3]
if platform == "windows" and not name.lower().endswith(".exe"):
    name += ".exe"
matches = [p for p in root.rglob(name) if p.is_file() and not p.is_symlink()]
if len(matches) != 1:
    raise SystemExit(f"二进制定位失败: 期望唯一 {name}，实际 {len(matches)} 个")
print(matches[0])
PY
)" || fail "解包后未定位到唯一二进制 $bin_name。"
  if [[ "$platform" != "windows" ]]; then
    chmod +x "$bin_path"
  fi

  echo "[fetch_run] 注入 RUST_LOG=debug / RUST_BACKTRACE=1；超时 ${timeout_sec}s"
  echo "[fetch_run] 日志: $log_file；摘要: $summary_file"
  export RUST_LOG=debug
  export RUST_BACKTRACE=1

  local start_ts end_ts duration exit_code timed_out
  start_ts="$(date +%s)"
  set +e
  timeout --kill-after=5s "$timeout_sec" "$bin_path" "$@" 2>&1 | tee "$log_file"
  exit_code="${PIPESTATUS[0]}"
  set -e
  end_ts="$(date +%s)"
  duration=$((end_ts - start_ts))
  timed_out=false
  [[ "$exit_code" -eq 124 ]] && timed_out=true

  FETCH_TAG="$tag" FETCH_ASSET="$asset" FETCH_PLATFORM="$platform" FETCH_ARCH="$arch" \
  FETCH_BIN="$bin_path" FETCH_TIMEOUT="$timeout_sec" FETCH_EXIT="$exit_code" \
  FETCH_DURATION="$duration" FETCH_TIMED_OUT="$timed_out" FETCH_LOG="$log_file" \
    "${PYTHON_CMD[@]}" - "$summary_file" <<'PY'
import json
import os
import sys
from pathlib import Path

log = Path(os.environ["FETCH_LOG"])
lines = log.read_text(encoding="utf-8", errors="replace").splitlines()
errors = [line for line in lines if any(token in line.lower() for token in ("panic", "error", "failed"))][:20]
summary = {
    "tag": os.environ["FETCH_TAG"],
    "asset": os.environ["FETCH_ASSET"],
    "platform": os.environ["FETCH_PLATFORM"],
    "arch": os.environ["FETCH_ARCH"],
    "sha256_verified": True,
    "binary": os.environ["FETCH_BIN"],
    "timeout_sec": int(os.environ["FETCH_TIMEOUT"]),
    "exit_code": int(os.environ["FETCH_EXIT"]),
    "duration_sec": int(os.environ["FETCH_DURATION"]),
    "timed_out": os.environ["FETCH_TIMED_OUT"] == "true",
    "log_file": os.environ["FETCH_LOG"],
    "error_excerpt": errors,
    "log_tail": lines[-30:],
}
Path(sys.argv[1]).write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PY

  echo ""
  echo "===== fetch_run 结构化摘要 ====="
  cat "$summary_file"
  if [[ "$exit_code" -eq 124 ]]; then
    echo "[fetch_run] 退出码 124 表示 timeout 超时强杀，不是程序自身退出码。" >&2
  fi
  if [[ "$exit_code" -ne 0 ]]; then
    echo "[fetch_run] 产物未以退出码 0 结束；请依据摘要与日志进入根因分析。" >&2
  fi
  exit "$exit_code"
}

# ============================ 入口 ============================
case "${1:-}" in
  precheck)
    shift
    do_precheck "$@"
    ;;
  watch)
    shift
    do_watch "$@"
    ;;
  fetch_run)
    shift
    do_fetch_run "$@"
    ;;
  *)
    echo "用法: loop_driver.sh <precheck|watch|fetch_run> [参数...]"
    echo "  precheck   分支保护/diff/fmt/Cargo/workflow/docs 静态检查；禁止 check/clippy/test/build"
    echo "  watch      监控当前分支 + 当前 HEAD SHA 的 build-loop 运行"
    echo "  fetch_run <tag> <bin> <timeout> [args...]"
    echo "             自动选架构、验 SHA、安全解包、超时运行并输出结构化摘要"
    exit 2
    ;;
esac
