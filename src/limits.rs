//! 跨归档共享的解包限额与累计状态。
//!
//! `reserve` 是写入前的只读容量预检，`account` 记录实际输出。所有后端串行调用
//! 这两个方法；递归解包必须复用同一个 [`UnwrapState`]，不能为每个归档重置。

use crate::{KitError, KitResult};

/// 递归解包护栏。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnwrapLimits {
    /// 最大递归深度。
    pub max_depth: u32,
    /// 所有归档累计最大输出字节数。
    pub max_total_bytes: u64,
    /// 所有归档累计最大条目数（包括目录）。
    pub max_entries: u64,
}

impl Default for UnwrapLimits {
    fn default() -> Self {
        Self {
            max_depth: 8,
            max_total_bytes: 512 * 1024 * 1024,
            max_entries: 10_000,
        }
    }
}

/// 跨 ZIP、RAR、7z 及递归解包共享的累计状态。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UnwrapState {
    /// 已实际写出的字节数。
    pub total_bytes: u64,
    /// 已实际处理的条目数。
    pub total_entries: u64,
    /// 任一限额被触发后置位；后续解包应停止。
    pub truncated: bool,
    /// 因安全策略跳过的符号链接数。
    pub skipped_symlinks: usize,
    /// 因缺少密码而跳过的加密条目数。
    pub skipped_encrypted: usize,
}

impl UnwrapState {
    /// 写入前检查新增输出能否容纳，不改变累计值。
    ///
    /// 超限或加法溢出会设置 [`Self::truncated`] 并返回错误。
    pub fn reserve(&mut self, bytes: u64, entries: u64, limits: &UnwrapLimits) -> KitResult<()> {
        if self.truncated {
            return Err(KitError::msg("limit exceeded: 解包状态已因限额停止"));
        }
        let bytes_ok = self
            .total_bytes
            .checked_add(bytes)
            .is_some_and(|total| total <= limits.max_total_bytes);
        let entries_ok = self
            .total_entries
            .checked_add(entries)
            .is_some_and(|total| total <= limits.max_entries);
        if bytes_ok && entries_ok {
            return Ok(());
        }

        self.truncated = true;
        Err(KitError::msg(format!(
            "limit exceeded: bytes={}/{} entries={}/{}",
            self.total_bytes, limits.max_total_bytes, self.total_entries, limits.max_entries
        )))
    }

    /// 记录实际输出的字节与条目，并在超限时设置 [`Self::truncated`]。
    ///
    /// 正常超限会保留实际累计值，便于报告已写出的数据；加法溢出则不修改计数器。
    pub fn account(&mut self, bytes: u64, entries: u64, limits: &UnwrapLimits) -> KitResult<()> {
        if self.truncated {
            return Err(KitError::msg("limit exceeded: 解包状态已因限额停止"));
        }
        let Some(total_bytes) = self.total_bytes.checked_add(bytes) else {
            self.truncated = true;
            return Err(KitError::msg("limit exceeded: byte counter overflow"));
        };
        let Some(total_entries) = self.total_entries.checked_add(entries) else {
            self.truncated = true;
            return Err(KitError::msg("limit exceeded: entry counter overflow"));
        };

        self.total_bytes = total_bytes;
        self.total_entries = total_entries;
        if total_bytes > limits.max_total_bytes || total_entries > limits.max_entries {
            self.truncated = true;
            return Err(KitError::msg(format!(
                "limit exceeded: bytes={total_bytes}/{} entries={total_entries}/{}",
                limits.max_total_bytes, limits.max_entries
            )));
        }
        Ok(())
    }
}
