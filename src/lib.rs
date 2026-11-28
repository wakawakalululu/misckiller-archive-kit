//! MiscKiller Archive Kit —— CTF 杂项压缩包杀器。
//!
//! 提供 ZIP 伪加密检测/修复、ZipCrypto 密码爆破、压缩包雕刻（carve）、
//! 关键字双通道搜索与一条龙 auto 流水线。库入口 `misckiller_archive_kit`，
//! 二进制薄壳 `misckiller` 见 `src/main.rs`。
//!
//! 退出码约定：
//! - 0 成功
//! - 1 未发现压缩包
//! - 2 操作失败
//! - 3 未爆出密码
//! - 4 参数或配置错误

pub mod archive;
pub mod auto;
pub mod carve;
pub mod cli;
pub mod crack;
pub mod keywords;
pub mod limits;
pub mod logging;
pub mod pseudo;
pub mod rar;
pub mod report;
pub mod scanner;
pub mod sevenz;
pub mod zipinfo;

pub use archive::{ArchiveKind, EntryPassword, EntryPasswordStatus};
pub use limits::{UnwrapLimits, UnwrapState};
pub use report::{Envelope, Report as JsonReport, ReportError};

/// 退出码：成功。
pub const EXIT_OK: i32 = 0;
/// 退出码：未发现压缩包。
pub const EXIT_NO_ARCHIVE: i32 = 1;
/// 退出码：操作失败。
pub const EXIT_FIX_FAILED: i32 = 2;
/// 退出码：未爆出密码。
pub const EXIT_CRACK_FAILED: i32 = 3;
/// 退出码：参数或配置错误。
pub const EXIT_IO_OR_ARG: i32 = 4;

/// 判定词表（逐字契约）。
pub const VERDICT_CLEAN: &str = "clean";
pub const VERDICT_PSEUDO: &str = "pseudo-encrypted";
pub const VERDICT_REAL: &str = "real-encrypted";
pub const VERDICT_INCONSISTENT: &str = "inconsistent";

/// 命令执行结果：结构化报告 + 退出码，`main.rs` 据此映射进程退出码。
#[derive(Debug)]
pub struct CmdOutcome {
    /// 结构化 JSON 报告（--json 时打印到 stdout）。
    pub report: Report,
    /// 进程退出码。
    pub exit_code: i32,
}

impl CmdOutcome {
    pub fn new(report: Report, exit_code: i32) -> Self {
        Self { report, exit_code }
    }
}

/// 顶层 JSON 报告：恒含 `command`、`summary`、`entries`、`results` 四键。
#[derive(Debug, serde::Serialize)]
pub struct Report {
    /// 执行的子命令名。
    pub command: String,
    /// 摘要（自由结构）。
    pub summary: serde_json::Value,
    /// 逐条目记录（scan/detect/fix/fake 等）。
    pub entries: Vec<serde_json::Value>,
    /// 结果记录（crack/carve/auto/keyword 命中等）。
    pub results: Vec<serde_json::Value>,
}

impl Report {
    pub fn new(command: &str) -> Self {
        Self {
            command: command.to_string(),
            summary: serde_json::json!({}),
            entries: Vec::new(),
            results: Vec::new(),
        }
    }

    /// 设置摘要（serde_json::json! 宏构造）。
    pub fn with_summary(mut self, summary: serde_json::Value) -> Self {
        self.summary = summary;
        self
    }

    /// 推入一条 entry 记录。
    pub fn push_entry(&mut self, value: serde_json::Value) {
        self.entries.push(value);
    }

    /// 推入一条 result 记录。
    pub fn push_result(&mut self, value: serde_json::Value) {
        self.results.push(value);
    }
}

/// 判定建议动作文本。
pub fn suggestion_for(verdict: &str) -> &'static str {
    match verdict {
        VERDICT_CLEAN => "无需处理",
        VERDICT_PSEUDO => "fix 修复（misckiller fix <FILE>）",
        VERDICT_INCONSISTENT => "fix 修复（统一清除 bit0）",
        VERDICT_REAL => "crack 爆破（misckiller crack <FILE>）",
        _ => "人工分析",
    }
}

/// 通用错误类型。
#[derive(Debug, thiserror::Error)]
pub enum KitError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("zip error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("{0}")]
    Other(String),
}

impl KitError {
    /// 便捷构造 Other 错误。
    pub fn msg<S: Into<String>>(s: S) -> Self {
        KitError::Other(s.into())
    }
}

pub type KitResult<T> = Result<T, KitError>;
