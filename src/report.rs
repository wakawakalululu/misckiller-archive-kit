//! 稳定 JSON envelope。
//!
//! `main.rs` 暂时以二进制内部模块加载本文件；待库入口完成迁移后可由 `lib.rs`
//! 执行 `pub mod report;`，并以别名 `JsonReport` 重导出，避免与旧 `crate::Report`
//! 冲突。`entries` / `results` 为兼容字段，始终序列化；`items` 按 entries、results
//! 顺序合并，供新调用方稳定消费。

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 当前 envelope schema 版本。
pub const SCHEMA_VERSION: u32 = 1;

/// 机器可读错误记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportError {
    /// 稳定错误码，例如 `invalid_arguments`、`operation_failed`。
    pub code: String,
    /// 面向诊断的人类可读信息。
    pub message: String,
}

/// 稳定 JSON envelope；`Report` 别名便于未来库重导出。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    /// Schema 版本。
    pub schema_version: u32,
    /// 子命令名；参数解析失败时为 `cli`。
    pub command: String,
    /// 仅退出码 0 视为成功。
    pub ok: bool,
    /// 各子命令自由结构的摘要。
    pub summary: Value,
    /// 统一条目数组（旧 entries 后接旧 results）。
    pub items: Vec<Value>,
    /// 机器可读错误数组。
    pub errors: Vec<ReportError>,
    /// 本次 CLI 调用耗时，毫秒。
    pub duration_ms: u64,
    /// 兼容旧调用方：逐条目记录。
    pub entries: Vec<Value>,
    /// 兼容旧调用方：结果记录。
    pub results: Vec<Value>,
}

/// 新报告类型别名。库重导出时应使用 `JsonReport` 别名，直至旧 `Report` 移除。
pub type Report = Envelope;

impl Report {
    /// 将旧库报告的各部分转换为稳定 envelope，并根据退出码补齐通用错误记录。
    ///
    /// 不依赖旧 `Report` 类型，便于本模块未来被 `lib.rs` 直接重导出。
    pub fn from_parts(
        command: &str,
        summary: Value,
        entries: Vec<Value>,
        results: Vec<Value>,
        exit_code: i32,
        duration: Duration,
    ) -> Self {
        let errors = match exit_code {
            0 => Vec::new(),
            1 => vec![ReportError {
                code: "no_archive".to_string(),
                message: "未发现压缩包或可用产物".to_string(),
            }],
            2 => vec![ReportError {
                code: "operation_failed".to_string(),
                message: "操作失败".to_string(),
            }],
            3 => vec![ReportError {
                code: "password_not_found".to_string(),
                message: "未找到可用密码".to_string(),
            }],
            4 => vec![ReportError {
                code: "configuration_error".to_string(),
                message: "参数或配置错误".to_string(),
            }],
            _ => vec![ReportError {
                code: "operation_failed".to_string(),
                message: "操作失败".to_string(),
            }],
        };
        let mut items = entries.clone();
        items.extend(results.iter().cloned());

        Self {
            schema_version: SCHEMA_VERSION,
            command: command.to_string(),
            ok: exit_code == 0,
            summary,
            items,
            errors,
            duration_ms: duration_ms(duration),
            entries,
            results,
        }
    }

    /// 构造参数、配置或运行时错误 envelope。
    pub fn error(
        command: &str,
        code: &str,
        message: impl Into<String>,
        duration: Duration,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            command: command.to_string(),
            ok: false,
            summary: serde_json::json!({}),
            items: Vec::new(),
            errors: vec![ReportError {
                code: code.to_string(),
                message: message.into(),
            }],
            duration_ms: duration_ms(duration),
            entries: Vec::new(),
            results: Vec::new(),
        }
    }
}

fn duration_ms(duration: Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}
