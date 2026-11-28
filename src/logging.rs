//! 日志：tracing 双层订阅——终端层（tty 彩色、非 tty 纯文本，stderr）+
//! 文件层（纯文本，`.zco_logs/<UTC时间戳>-UTC.log` 或 `--log PATH`）。
//! 两层时间戳均显式使用 UTC（`Z` 后缀），不依赖操作系统本地时区。
//! 手写文件 MakeWriter，不引入 tracing-appender。

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::FormatTime;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

/// UTC 时间格式化器，确保终端与文件日志都带明确 `Z` 时区标记。
struct UtcTimer;

impl FormatTime for UtcTimer {
    fn format_time(&self, w: &mut Writer<'_>) -> std::fmt::Result {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let (year, month, day, hour, minute, second) = civil_from_unix(secs as i64);
        write!(
            w,
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        )
    }
}

/// 共享文件句柄（Arc<Mutex<Option<File>>>），日志层按需写入。
struct SharedLogFile {
    file: Arc<Mutex<Option<File>>>,
}

/// MakeWriter 的 Writer 句柄。
struct SharedLogFileWriter<'a> {
    file: &'a Mutex<Option<File>>,
}

impl<'a> MakeWriter<'a> for SharedLogFile {
    type Writer = SharedLogFileWriter<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        SharedLogFileWriter { file: &self.file }
    }
}

impl std::io::Write for SharedLogFileWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut guard = self
            .file
            .lock()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
        match guard.as_mut() {
            Some(f) => f.write(buf),
            None => Ok(buf.len()),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut guard = self
            .file
            .lock()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
        match guard.as_mut() {
            Some(f) => f.flush(),
            None => Ok(()),
        }
    }
}

/// 初始化日志：返回日志文件路径。终端层 stderr（tty 时 ANSI 彩色），
/// 文件层恒纯文本。非 tty 环境下终端层自动纯文本。
pub fn init(log_path: Option<&Path>) -> anyhow::Result<PathBuf> {
    let path: PathBuf = match log_path {
        Some(p) => {
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            p.to_path_buf()
        }
        None => {
            let dir = PathBuf::from(".zco_logs");
            fs::create_dir_all(&dir)?;
            dir.join(format!("{}-UTC.log", utc_timestamp_compact()))
        }
    };

    let file = OpenOptions::new().create(true).append(true).open(&path)?;
    let shared = Arc::new(Mutex::new(Some(file)));

    let tty = std::io::IsTerminal::is_terminal(&std::io::stderr());
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::registry()
        .with(filter)
        .with(
            tracing_subscriber::fmt::layer()
                .with_timer(UtcTimer)
                .with_ansi(tty)
                .with_writer(std::io::stderr),
        )
        .with(
            tracing_subscriber::fmt::layer()
                .with_timer(UtcTimer)
                .with_ansi(false)
                .with_writer(SharedLogFile { file: shared }),
        )
        .init();

    tracing::info!("日志文件: {}", path.display());
    Ok(path)
}

/// UTC 时间戳（紧凑格式 YYYYMMDD-HHMMSS），无外部依赖。
pub fn utc_timestamp_compact() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (year, month, day, hour, minute, second) = civil_from_unix(secs as i64);
    format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}")
}

/// 兼容旧函数名；返回值明确为 UTC，而非操作系统本地时间。
#[deprecated(note = "use utc_timestamp_compact instead")]
pub fn local_timestamp_compact() -> String {
    utc_timestamp_compact()
}

/// Unix 秒 → (Y, M, D, h, m, s)。基于 Howard Hinnant 的 civil_from_days 算法。
pub fn civil_from_unix(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = (rem / 3600) as u32;
    let minute = ((rem % 3600) / 60) as u32;
    let second = (rem % 60) as u32;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let m = month as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d, hour, minute, second)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_roundtrip() {
        // 2026-01-01 00:00:00 UTC = 1_767_225_600；+330 天 = 2026-11-27。
        let (y, m, d, hh, mm, ss) = civil_from_unix(1_767_225_600 + 330 * 86_400);
        assert_eq!((y, m, d, hh, mm, ss), (2026, 11, 27, 0, 0, 0));
        let (y2, _m2, _d2, _h2, _mi2, _s2) = civil_from_unix(0);
        assert_eq!(y2, 1970);
    }
}
