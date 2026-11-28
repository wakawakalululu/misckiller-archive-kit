//! CLI 定义：clap 4 derive。
//!
//! 子命令：`scan`、`detect`、`fix`、`fake`、`crack`、`carve`、`auto`、
//! `unwrap`、`search`。无参数时默认执行 `auto` 当前目录。

use std::path::PathBuf;

use clap::{Parser, Subcommand};

/// 默认递归解包深度。
pub const DEFAULT_MAX_DEPTH: u32 = 8;
/// 默认解包输出总量（MiB）。
pub const DEFAULT_MAX_OUTPUT_MB: u64 = 512;
/// 默认解包条目总数。
pub const DEFAULT_MAX_ENTRIES: u64 = 10_000;

/// 全局可选参数（通过 `global = true` 对子命令生效）。
#[derive(Parser, Debug, Clone)]
#[command(
    name = "misckiller",
    version,
    about = "MiscKiller —— CTF 压缩包杀器（伪加密检测/修复、爆破、雕刻、关键字搜索）",
    long_about = "MiscKiller Archive Kit\n\n\
        ZIP 伪加密检测与按位修复、ZipCrypto 密码爆破（CRC32 二次校验）、\n\
        嵌入压缩包雕刻（carve）、字节反转/编码恢复、递归解包与 CTF 关键字双通道搜索。\n\n\
        无子命令时默认对当前目录执行 auto 全链路。\n\n\
        退出码：0 成功 / 1 未发现归档 / 2 操作失败 / 3 未找到密码 / 4 参数或配置错误"
)]
pub struct Cli {
    /// 稳定 JSON envelope 输出到 stdout；日志仍只写 stderr 和日志文件。
    #[arg(long, global = true)]
    pub json: bool,

    /// 日志文件路径（默认 `.zco_logs/<UTC时间戳>.log`）。
    #[arg(long, global = true, value_name = "PATH")]
    pub log: Option<PathBuf>,

    /// 追加自定义关键字正则（可多次传入；auto/search 消费）。
    #[arg(long, global = true, value_name = "REGEX")]
    pub pattern: Vec<String>,

    #[command(subcommand)]
    pub command: Option<Command>,
}

/// 子命令定义。
#[derive(Subcommand, Debug, Clone)]
pub enum Command {
    /// 递归扫描目录，魔数优先 + 扩展名辅助识别压缩包。
    Scan {
        /// 目标目录。
        dir: PathBuf,
        /// 跳过大于该值的文件（字节），默认 200MB。
        #[arg(long, value_name = "BYTES")]
        max_size: Option<u64>,
    },

    /// 检测单个 ZIP：逐条目输出本地 flag、中央 flag、判定与建议动作。
    Detect {
        /// 目标文件。
        file: PathBuf,
    },

    /// 修复伪加密（按位清 bit0，默认写 `*.fixed.zip` 副本）。
    Fix {
        /// 目标文件。
        file: PathBuf,
        /// 原地修复（默认写副本）。
        #[arg(long)]
        in_place: bool,
    },

    /// 制造伪加密（置位中央目录 bit0，默认写 `*.fake.zip` 副本）。
    Fake {
        /// 目标文件。
        file: PathBuf,
        /// 原地修改（默认写副本）。
        #[arg(long)]
        in_place: bool,
    },

    /// 爆破 ZipCrypto/AES 密码（rayon 并行 + CRC32 二次校验）。
    Crack {
        /// 目标文件。
        file: PathBuf,
        /// 追加外部字典（与内嵌 CTF 字典合并去重）。
        #[arg(long, value_name = "PATH")]
        dict: Option<PathBuf>,
        /// 并行线程数（0 = 自动）。
        #[arg(long, value_name = "N", default_value_t = 0)]
        threads: usize,
    },

    /// 雕刻：嵌入压缩包分离、字节反向恢复、hex/base64 解码恢复。
    Carve {
        /// 目标文件。
        file: PathBuf,
        /// 产物输出目录（默认 `<原名>_carved/`）。
        #[arg(long, value_name = "DIR")]
        out: Option<PathBuf>,
        /// 深度雕刻：对每个产物继续反向/解码/嵌入递归。
        #[arg(long)]
        deep: bool,
    },

    /// 全链路：扫描 → 修复 → 爆破 → 解包 → carve → 递归 unwrap → 关键字搜索。
    Auto {
        /// 目标目录（默认当前目录）。
        dir: Option<PathBuf>,
        /// 追加外部字典（供 crack 阶段）。
        #[arg(long, value_name = "PATH")]
        dict: Option<PathBuf>,
        /// 爆破线程数（0 = 自动）。
        #[arg(long, value_name = "N", default_value_t = 0)]
        threads: usize,
        /// 递归解包深度上限。
        #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_DEPTH)]
        max_depth: u32,
        /// 解包输出总量上限（MiB）。
        #[arg(long, value_name = "MiB", default_value_t = DEFAULT_MAX_OUTPUT_MB)]
        max_output_mb: u64,
        /// 解包条目总数上限。
        #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_ENTRIES)]
        max_entries: u64,
    },

    /// 解包 ZIP；真加密归档先按字典爆破，再递归解包嵌套 ZIP。
    Unwrap {
        /// 目标 ZIP 文件。
        file: PathBuf,
        /// 追加外部密码字典。
        #[arg(long, value_name = "PATH")]
        dict: Option<PathBuf>,
        /// 爆破线程数（0 = 自动）。
        #[arg(long, value_name = "N", default_value_t = 0)]
        threads: usize,
        /// 递归解包深度上限。
        #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_DEPTH)]
        max_depth: u32,
        /// 解包输出总量上限（MiB）。
        #[arg(long, value_name = "MiB", default_value_t = DEFAULT_MAX_OUTPUT_MB)]
        max_output_mb: u64,
        /// 解包条目总数上限。
        #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_ENTRIES)]
        max_entries: u64,
    },

    /// 递归搜索目录中的 CTF 关键字（raw + 多编码解码通道）。
    Search {
        /// 目标目录（默认当前目录）。
        dir: Option<PathBuf>,
    },
}

impl Command {
    /// 稳定命令名，用于 JSON envelope 与错误报告。
    pub fn name(&self) -> &'static str {
        match self {
            Self::Scan { .. } => "scan",
            Self::Detect { .. } => "detect",
            Self::Fix { .. } => "fix",
            Self::Fake { .. } => "fake",
            Self::Crack { .. } => "crack",
            Self::Carve { .. } => "carve",
            Self::Auto { .. } => "auto",
            Self::Unwrap { .. } => "unwrap",
            Self::Search { .. } => "search",
        }
    }
}
