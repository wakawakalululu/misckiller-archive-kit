//! auto 七阶段流水线：扫描 → 识别 → ZIP 逐条目修复 → 统一爆破 →
//! 安全递归解包 → carve（嵌入/反向/解码）→ 关键字搜索与上下文回显。
//!
//! 所有归档（包括 carve 产物）都进入同一个任务队列，共享深度、条目数、
//! 输出字节限额和 [`UnwrapState`]。错误同时进入结构化结果与 summary.errors。

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::archive::{self, ArchiveKind, EntryPassword, EntryPasswordStatus};
use crate::carve::{carve_bytes, try_decode, try_reverse, UnwrapLimits, UnwrapState};
use crate::keywords::{KeywordHit, KeywordSearcher};
use crate::pseudo::{classify_entry, classify_zip, fix_zip_file};
use crate::scanner::{scan_dir_with_errors, DEFAULT_MAX_SIZE};
use crate::zipinfo::{map_or_read, parse_zip_bytes};
use crate::{CmdOutcome, KitError, KitResult, Report};

/// 扫描与关键字搜索跳过的目录名。
const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    ".cargo",
    "node_modules",
    "__pycache__",
    ".zco_logs",
    "_misckiller_work",
];

/// 文件遍历的独立保护深度；归档递归深度由 `UnwrapLimits` 控制。
const MAX_WALK_DEPTH: usize = 24;

#[derive(Debug, Clone)]
struct Provenance {
    archive: PathBuf,
    entry: Option<String>,
    depth: u32,
}

#[derive(Debug)]
struct ArchiveTask {
    path: PathBuf,
    depth: u32,
    /// 关键字回显使用的来源归档；ZIP 修复后仍指向原始归档。
    archive: PathBuf,
}

struct Pipeline {
    root: PathBuf,
    run_dir: PathBuf,
    dict: Option<PathBuf>,
    threads: usize,
    limits: UnwrapLimits,
    state: UnwrapState,
    report: Report,
    errors: Vec<String>,
    operation_failed: bool,
    fix_failed: bool,
    crack_missing: bool,
    fixed: usize,
    cracked: usize,
    processed_archives: usize,
    unwrap_rounds: usize,
    sequence: usize,
    passwords: Vec<serde_json::Value>,
    password_map: HashMap<PathBuf, Vec<EntryPassword>>,
    provenance: HashMap<PathBuf, Provenance>,
    all_files: HashSet<PathBuf>,
    processed: HashSet<PathBuf>,
    carved: HashSet<PathBuf>,
    /// 已成功解包的归档本体；其正常条目已进入递归队列，不再重复 carve。
    carve_excluded: HashSet<PathBuf>,
    prepared: HashSet<PathBuf>,
    queued: HashSet<PathBuf>,
    nested: VecDeque<ArchiveTask>,
}

impl Pipeline {
    fn new(
        root: &Path,
        run_dir: PathBuf,
        dict: Option<&Path>,
        threads: usize,
        limits: &UnwrapLimits,
    ) -> Self {
        Self {
            root: root.to_path_buf(),
            run_dir,
            dict: dict.map(Path::to_path_buf),
            threads,
            limits: *limits,
            state: UnwrapState::default(),
            report: Report::new("auto"),
            errors: Vec::new(),
            operation_failed: false,
            fix_failed: false,
            crack_missing: false,
            fixed: 0,
            cracked: 0,
            processed_archives: 0,
            unwrap_rounds: 0,
            sequence: 0,
            passwords: Vec::new(),
            password_map: HashMap::new(),
            provenance: HashMap::new(),
            all_files: HashSet::new(),
            processed: HashSet::new(),
            carved: HashSet::new(),
            carve_excluded: HashSet::new(),
            prepared: HashSet::new(),
            queued: HashSet::new(),
            nested: VecDeque::new(),
        }
    }

    fn stage(&mut self, number: usize, name: &str) {
        tracing::info!("=== [阶段 {number}/7] {name} ===");
        self.report.push_result(serde_json::json!({
            "kind": "stage",
            "number": number,
            "name": name,
        }));
    }

    fn error(&mut self, stage: &str, message: impl Into<String>) {
        self.operation_failed = true;
        self.record_error(stage, message);
    }

    fn password_error(&mut self, stage: &str, message: impl Into<String>) {
        self.record_error(stage, message);
    }

    fn record_error(&mut self, stage: &str, message: impl Into<String>) {
        let message = message.into();
        tracing::error!("[{stage}] {message}");
        self.errors.push(message.clone());
        self.report.push_result(serde_json::json!({
            "kind": "error",
            "stage": stage,
            "message": message,
        }));
    }

    fn warning(&mut self, stage: &str, message: impl Into<String>) {
        let message = message.into();
        tracing::warn!("[{stage}] {message}");
        self.report.push_result(serde_json::json!({
            "kind": "warning",
            "stage": stage,
            "message": message,
        }));
    }

    fn next_sequence(&mut self) -> usize {
        self.sequence += 1;
        self.sequence
    }

    /// 修复 ZIP 的 pseudo/inconsistent 条目；即使整包判定为 real 也继续修复。
    fn fix_zip(&mut self, task: &mut ArchiveTask) {
        let mapped = match map_or_read(&task.path) {
            Ok(data) => data,
            Err(error) => {
                self.fix_failed = true;
                self.error("fix", format!("读取 ZIP {}: {error}", task.path.display()));
                return;
            }
        };
        let info = match parse_zip_bytes(mapped.as_slice(), &task.path) {
            Ok(info) => info,
            Err(error) => {
                self.fix_failed = true;
                self.error("fix", format!("解析 ZIP {}: {error}", task.path.display()));
                return;
            }
        };
        let needs_fix = info.entries.iter().any(|entry| {
            matches!(
                classify_entry(entry),
                crate::VERDICT_PSEUDO | crate::VERDICT_INCONSISTENT
            )
        });
        if !needs_fix {
            self.report.push_result(serde_json::json!({
                "kind": "fix_checked",
                "file": task.path.display().to_string(),
                "verdict": classify_zip(&info),
            }));
            return;
        }

        let fixed_dir = self.run_dir.join("fixed");
        if let Err(error) = fs::create_dir_all(&fixed_dir) {
            self.fix_failed = true;
            self.error(
                "fix",
                format!("创建修复目录 {}: {error}", fixed_dir.display()),
            );
            return;
        }
        let source_name = task
            .path
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| "archive.zip".to_string())
            .replace(['\\', '/'], "_");
        let name = format!("{:06}-{source_name}.fixed.zip", self.next_sequence());
        let output = fixed_dir.join(name);
        match fix_zip_file(&task.path, false, Some(&output)) {
            Ok(summary) if summary.fixed_entries > 0 => {
                tracing::info!(
                    "修复 {} → {}（{} 条目，跳过真加密 {}）",
                    task.path.display(),
                    summary.output.display(),
                    summary.fixed_entries,
                    summary.skipped_real
                );
                self.fixed += 1;
                self.report.push_result(serde_json::json!({
                    "kind": "fix",
                    "source": task.path.display().to_string(),
                    "output": summary.output.display().to_string(),
                    "fixed_entries": summary.fixed_entries,
                    "skipped_real": summary.skipped_real,
                    "crate_verified": summary.crate_verified,
                }));
                task.path = summary.output;
            }
            Ok(summary) => {
                self.fix_failed = true;
                self.error(
                    "fix",
                    format!(
                        "ZIP {} 存在可修复条目但实际修复数为 0（布局可能不确定）",
                        task.path.display()
                    ),
                );
                if !summary.crate_verified {
                    self.warning(
                        "fix",
                        format!(
                            "修复产物无法通过 zip crate 验证: {}",
                            summary.output.display()
                        ),
                    );
                }
            }
            Err(error) => {
                self.fix_failed = true;
                self.error("fix", format!("修复 ZIP {}: {error}", task.path.display()));
            }
        }
    }

    /// 调用统一爆破后端，并把条目状态转换为解包层密码映射。
    fn crack(&mut self, task: &ArchiveTask) -> Vec<EntryPassword> {
        let started = Instant::now();
        let result = match archive::crack_archive(&task.path, self.dict.as_deref(), self.threads) {
            Ok(result) => result,
            Err(error) => {
                self.error("crack", format!("爆破 {}: {error}", task.path.display()));
                return Vec::new();
            }
        };
        for warning in &result.warnings {
            if warning.starts_with("unsupported:") {
                self.crack_missing = true;
                self.password_error("crack", format!("{}: {warning}", task.path.display()));
            } else {
                self.warning("crack", format!("{}: {warning}", task.path.display()));
            }
        }

        let mut passwords = Vec::new();
        if let Some(password) = &result.archive_password {
            passwords.push(EntryPassword::Archive(password.clone()));
        }
        let mut any_cracked = result.archive_password.is_some();
        let mut entry_records = Vec::new();
        for entry in &result.entries {
            match entry.status {
                EntryPasswordStatus::Plaintext => {}
                EntryPasswordStatus::Cracked => {
                    let Some(password) = &entry.password else {
                        self.error(
                            "crack",
                            format!(
                                "{} 的条目 {} 标记为已爆破但缺少密码",
                                task.path.display(),
                                entry.entry
                            ),
                        );
                        continue;
                    };
                    any_cracked = true;
                    if result.kind == ArchiveKind::SevenZ {
                        if result.archive_password.is_none() {
                            passwords.push(EntryPassword::Archive(password.clone()));
                        }
                    } else {
                        passwords.push(EntryPassword::Entry {
                            name: entry.entry.clone(),
                            password: password.clone(),
                        });
                    }
                    entry_records.push(serde_json::json!({
                        "file": task.archive.display().to_string(),
                        "entry": entry.entry,
                        "password": password,
                    }));
                }
                EntryPasswordStatus::NotFound => {
                    self.crack_missing = true;
                    self.password_error(
                        "crack",
                        format!(
                            "{} 的条目 {} 未找到密码{}",
                            task.path.display(),
                            entry.entry,
                            entry
                                .detail
                                .as_ref()
                                .map(|d| format!(": {d}"))
                                .unwrap_or_default()
                        ),
                    );
                }
                EntryPasswordStatus::Unsupported => {
                    self.crack_missing = true;
                    self.password_error(
                        "crack",
                        format!(
                            "{} 的条目 {} 不支持当前密码模型{}",
                            task.path.display(),
                            entry.entry,
                            entry
                                .detail
                                .as_ref()
                                .map(|d| format!(": {d}"))
                                .unwrap_or_default()
                        ),
                    );
                }
            }
        }
        if entry_records.is_empty() {
            if let Some(password) = &result.archive_password {
                entry_records.push(serde_json::json!({
                    "file": task.archive.display().to_string(),
                    "password": password,
                }));
            }
        }
        self.passwords.extend(entry_records);

        if any_cracked {
            self.cracked += 1;
            self.report.push_result(serde_json::json!({
                "kind": "crack",
                "file": task.archive.display().to_string(),
                "working_file": task.path.display().to_string(),
                "status": "cracked",
                "elapsed_ms": started.elapsed().as_millis(),
            }));
        } else {
            self.report.push_result(serde_json::json!({
                "kind": "crack_checked",
                "file": task.path.display().to_string(),
                "status": if result.entries.is_empty() { "unknown" } else { "plaintext" },
                "elapsed_ms": started.elapsed().as_millis(),
            }));
        }
        passwords
    }

    fn record_unwrap_error(&mut self, task: &ArchiveTask, error: String) {
        let message = format!("解包 {}: {error}", task.path.display());
        if is_header_password_inspection_error(&error) {
            self.crack_missing = true;
            self.password_error("unwrap", message);
        } else {
            self.error("unwrap", message);
        }
    }

    fn unwrap_task(&mut self, task: &ArchiveTask, passwords: &[EntryPassword]) {
        if task.depth >= self.limits.max_depth {
            self.error(
                "unwrap",
                format!(
                    "limit exceeded: max-depth {}/{}，跳过 {}",
                    task.depth,
                    self.limits.max_depth,
                    task.path.display()
                ),
            );
            return;
        }
        if self.state.truncated {
            self.error(
                "unwrap",
                format!(
                    "limit exceeded: 共享状态已停止，跳过 {}",
                    task.path.display()
                ),
            );
            return;
        }
        let destination = match unique_dir(&self.run_dir.join("unwrapped"), &task.path) {
            Ok(path) => path,
            Err(error) => {
                self.error(
                    "unwrap",
                    format!("创建解包目录 {}: {error}", task.path.display()),
                );
                return;
            }
        };
        let report = match archive::unwrap_archive_with_limits(
            &task.path,
            &destination,
            passwords,
            &mut self.state,
            &self.limits,
        ) {
            Ok(report) => report,
            Err(error) => {
                self.record_unwrap_error(task, error.to_string());
                return;
            }
        };
        self.processed_archives += 1;
        let unresolved_password = report.password_results.iter().any(|result| {
            matches!(
                result.status,
                EntryPasswordStatus::NotFound | EntryPasswordStatus::Unsupported
            )
        });
        if !unresolved_password {
            // 正常条目已经由 archive 层解出并进入同一递归队列。若再扫描归档
            // 原始字节，Stored 条目中的 RAR/7z/ZIP 签名会被重复切出、解包和记账。
            self.carve_excluded.insert(task.path.clone());
            self.carve_excluded.insert(task.archive.clone());
        }
        for result in &report.password_results {
            match result.status {
                EntryPasswordStatus::Plaintext | EntryPasswordStatus::Cracked => {
                    if result.status == EntryPasswordStatus::Cracked && result.password.is_none() {
                        self.error(
                            "unwrap",
                            format!(
                                "{} 的条目 {} 标记为已解密但缺少密码",
                                task.path.display(),
                                result.entry
                            ),
                        );
                    }
                }
                EntryPasswordStatus::NotFound => {
                    self.crack_missing = true;
                    self.password_error(
                        "unwrap",
                        format!(
                            "{} 的条目 {} 解包时无可用密码{}",
                            task.path.display(),
                            result.entry,
                            result
                                .detail
                                .as_ref()
                                .map(|detail| format!(": {detail}"))
                                .unwrap_or_default()
                        ),
                    );
                }
                EntryPasswordStatus::Unsupported => {
                    self.crack_missing = true;
                    self.password_error(
                        "unwrap",
                        format!(
                            "{} 的条目 {} 不支持当前密码模型{}",
                            task.path.display(),
                            result.entry,
                            result
                                .detail
                                .as_ref()
                                .map(|detail| format!(": {detail}"))
                                .unwrap_or_default()
                        ),
                    );
                }
            }
        }
        for warning in &report.warnings {
            let message = format!("{}: {warning}", task.path.display());
            if warning.contains("无可用密码") {
                self.crack_missing = true;
                self.password_error("unwrap", message);
            } else {
                self.warning("unwrap", message);
            }
        }
        self.report.push_result(serde_json::json!({
            "kind": "unwrap",
            "archive": task.archive.display().to_string(),
            "working_file": task.path.display().to_string(),
            "output": report.destination.display().to_string(),
            "extracted_entries": report.extracted_entries,
            "extracted_bytes": report.extracted_bytes,
            "total_bytes": self.state.total_bytes,
            "total_entries": self.state.total_entries,
            "truncated": self.state.truncated,
        }));

        let mut children = Vec::new();
        let mut collect_errors = Vec::new();
        collect_files(&report.destination, &mut children, &mut collect_errors, 0);
        for error in collect_errors {
            self.error("unwrap", error);
        }
        children.sort();
        for child in children {
            self.all_files.insert(child.clone());
            let entry = child
                .strip_prefix(&report.destination)
                .ok()
                .map(|path| path.to_string_lossy().replace('\\', "/"));
            self.provenance.insert(
                child.clone(),
                Provenance {
                    archive: task.archive.clone(),
                    entry,
                    depth: task.depth,
                },
            );
            match archive::detect_archive(&child) {
                Ok(ArchiveKind::Zip | ArchiveKind::Rar | ArchiveKind::SevenZ) => {
                    if !self.processed.contains(&child) && self.queued.insert(child.clone()) {
                        self.nested.push_back(ArchiveTask {
                            path: child.clone(),
                            depth: task.depth.saturating_add(1),
                            archive: child,
                        });
                    }
                }
                Ok(ArchiveKind::Other) => {}
                Err(error) => self.error(
                    "unwrap",
                    format!("识别解包产物 {}: {error}", child.display()),
                ),
            }
        }
    }

    /// 阶段 3 先修复初始 ZIP；嵌套 ZIP 在进入队列后使用同一规则修复。
    fn prepare_zips(&mut self, queue: &mut VecDeque<ArchiveTask>) {
        for task in queue.iter_mut() {
            if self.prepared.contains(&task.path) {
                continue;
            }
            match archive::detect_archive(&task.path) {
                Ok(ArchiveKind::Zip) => {
                    self.fix_zip(task);
                    self.prepared.insert(task.path.clone());
                }
                Ok(_) => {}
                Err(error) => self.error("detect", format!("{}: {error}", task.path.display())),
            }
        }
    }

    fn process_queue(&mut self, queue: &mut VecDeque<ArchiveTask>) {
        self.unwrap_rounds += 1;
        while let Some(mut task) = queue.pop_front().or_else(|| self.nested.pop_front()) {
            if self.processed.contains(&task.path) {
                continue;
            }
            if self.state.truncated {
                self.error(
                    "unwrap",
                    format!(
                        "limit exceeded: 共享限额已触发，停止剩余 {} 个归档任务",
                        queue.len() + self.nested.len() + 1
                    ),
                );
                queue.clear();
                self.nested.clear();
                break;
            }
            let kind = match archive::detect_archive(&task.path) {
                Ok(kind) => kind,
                Err(error) => {
                    self.error("detect", format!("{}: {error}", task.path.display()));
                    continue;
                }
            };
            self.processed.insert(task.path.clone());
            if kind == ArchiveKind::Zip && !self.prepared.contains(&task.path) {
                self.fix_zip(&mut task);
                self.prepared.insert(task.path.clone());
                self.processed.insert(task.path.clone());
            }
            let passwords = self
                .password_map
                .remove(&task.path)
                .unwrap_or_else(|| self.crack(&task));
            self.unwrap_task(&task, &passwords);
        }
    }

    fn carve_files(&mut self) {
        let mut targets: Vec<PathBuf> = self.all_files.iter().cloned().collect();
        targets.sort();
        for target in targets {
            if !self.carved.insert(target.clone()) {
                continue;
            }
            if self.carve_excluded.contains(&target) {
                continue;
            }
            let metadata = match fs::metadata(&target) {
                Ok(metadata) => metadata,
                Err(error) => {
                    self.error("carve", format!("读取元数据 {}: {error}", target.display()));
                    continue;
                }
            };
            if !metadata.is_file() {
                continue;
            }
            if metadata.len() > DEFAULT_MAX_SIZE {
                self.warning(
                    "carve",
                    format!("跳过大文件 {}（{} 字节）", target.display(), metadata.len()),
                );
                continue;
            }
            let data = match fs::read(&target) {
                Ok(data) => data,
                Err(error) => {
                    self.error("carve", format!("读取 {}: {error}", target.display()));
                    continue;
                }
            };
            if data.is_empty() {
                continue;
            }
            let out_dir = match unique_dir(&self.run_dir.join("carved"), &target) {
                Ok(path) => path,
                Err(error) => {
                    self.error(
                        "carve",
                        format!("创建 carve 目录 {}: {error}", target.display()),
                    );
                    continue;
                }
            };
            let source_name = target
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_else(|| "payload".to_string());
            let carved = match carve_bytes(&data, &source_name, &out_dir, false, 0) {
                Ok(outcome) => outcome,
                Err(error) => {
                    self.error("carve", format!("carve {}: {error}", target.display()));
                    continue;
                }
            };
            let mut products = carved.carved_files;
            if products.is_empty() {
                match try_reverse(&data, &target, &out_dir) {
                    Ok(Some(path)) => products.push(path),
                    Ok(None) => {}
                    Err(error) => {
                        self.error("carve", format!("反向恢复 {}: {error}", target.display()));
                    }
                }
            }
            match try_decode(&data, &target, &out_dir) {
                Ok(decoded) => products.extend(decoded),
                Err(error) => {
                    self.error("carve", format!("解码恢复 {}: {error}", target.display()));
                }
            }
            if products.is_empty() {
                continue;
            }
            self.report.push_result(serde_json::json!({
                "kind": "carve",
                "file": target.display().to_string(),
                "hits": carved.hits.len(),
                "carved": products.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            }));
            let source = self.provenance.get(&target).cloned();
            for product in products {
                self.all_files.insert(product.clone());
                if let Some(source) = &source {
                    self.provenance.insert(
                        product.clone(),
                        Provenance {
                            archive: source.archive.clone(),
                            entry: source.entry.clone(),
                            depth: source.depth.saturating_add(1),
                        },
                    );
                }
                match archive::detect_archive(&product) {
                    Ok(ArchiveKind::Zip | ArchiveKind::Rar | ArchiveKind::SevenZ) => {
                        if !self.processed.contains(&product) && self.queued.insert(product.clone())
                        {
                            let depth = source
                                .as_ref()
                                .map(|source| source.depth.saturating_add(1))
                                .unwrap_or(0);
                            self.nested.push_back(ArchiveTask {
                                path: product.clone(),
                                depth,
                                archive: product,
                            });
                        }
                    }
                    Ok(ArchiveKind::Other) => {}
                    Err(error) => self.error(
                        "carve",
                        format!("识别 carve 产物 {}: {error}", product.display()),
                    ),
                }
            }
        }
    }

    fn search_keywords(&mut self, patterns: &[String]) -> Vec<KeywordHit> {
        let mut searcher = match KeywordSearcher::new(patterns) {
            Ok(searcher) => searcher,
            Err(error) => {
                self.error("search", format!("关键字规则无效: {error}"));
                return Vec::new();
            }
        };
        let mut files: Vec<PathBuf> = self.all_files.iter().cloned().collect();
        files.sort();
        let mut hits = Vec::new();
        for file in files {
            let started = Instant::now();
            let metadata = match fs::metadata(&file) {
                Ok(metadata) => metadata,
                Err(error) => {
                    self.error("search", format!("读取元数据 {}: {error}", file.display()));
                    continue;
                }
            };
            if metadata.len() > DEFAULT_MAX_SIZE {
                self.warning(
                    "search",
                    format!("跳过大文件 {}（{} 字节）", file.display(), metadata.len()),
                );
                continue;
            }
            let data = match fs::read(&file) {
                Ok(data) => data,
                Err(error) => {
                    self.error("search", format!("读取 {}: {error}", file.display()));
                    continue;
                }
            };
            let mut file_hits = searcher.search(&data, &file);
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let context = self.provenance.get(&file).cloned();
            for hit in &mut file_hits {
                hit.archive = context.as_ref().map(|context| context.archive.clone());
                hit.entry = context.as_ref().and_then(|context| context.entry.clone());
                hit.output_path = Some(file.clone());
                hit.elapsed_ms = Some(elapsed_ms);
                let line = line_number(&data, hit.source_offset);
                if let Some(context) = &context {
                    tracing::info!(
                        "关键字命中 archive={} entry={} channel={} pattern={} value={} line={} output={} elapsed_ms={}",
                        context.archive.display(),
                        context.entry.as_deref().unwrap_or("-"),
                        hit.channel,
                        hit.pattern,
                        hit.value,
                        line,
                        file.display(),
                        elapsed_ms
                    );
                } else {
                    tracing::info!(
                        "关键字命中（无法精确关联） file={} offset={} source_offset={} channel={} pattern={} value={} line={} output={} elapsed_ms={}",
                        file.display(),
                        hit.offset,
                        hit.source_offset,
                        hit.channel,
                        hit.pattern,
                        hit.value,
                        line,
                        file.display(),
                        elapsed_ms
                    );
                }
                self.report.push_result(serde_json::json!({
                    "kind": "keyword_hit",
                    "channel": hit.channel,
                    "pattern": hit.pattern,
                    "value": hit.value,
                    "file": hit.file,
                    "offset": hit.offset,
                    "source_offset": hit.source_offset,
                    "line": line,
                    "archive": hit.archive,
                    "entry": hit.entry,
                    "output_path": hit.output_path,
                    "elapsed_ms": hit.elapsed_ms,
                }));
            }
            hits.extend(file_hits);
        }
        hits
    }
}

/// 自动线程数：0 使用可用并行度，非 0 原样传给统一爆破层。
fn effective_threads(threads: usize) -> usize {
    if threads == 0 {
        std::thread::available_parallelism()
            .map(|value| value.get())
            .unwrap_or(1)
    } else {
        threads
    }
}

/// 无密码 inspect 对加密头部的限制可由后续字典爆破恢复，不应提前判失败。
fn is_header_password_inspection_error(error: &str) -> bool {
    error.contains("unsupported: rar-header-encryption")
        || error.contains("unsupported: sevenz-header-encryption")
}

/// 每次运行使用独立工作目录，避免历史产物被再次扫描或覆盖。
fn unique_run_dir(root: &Path) -> KitResult<PathBuf> {
    let work = root.join("_misckiller_work");
    fs::create_dir_all(&work)?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    for suffix in 0u64.. {
        let path = work.join(format!("run-{}-{nanos}-{suffix}", std::process::id()));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(KitError::msg("无法分配唯一 auto 工作目录"))
}

/// 原子创建唯一输出目录；ZIP 后端的 `create_new` 不再与历史产物冲突。
fn unique_dir(parent: &Path, source: &Path) -> KitResult<PathBuf> {
    fs::create_dir_all(parent)?;
    let stem = source
        .file_stem()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "archive".to_string());
    for suffix in 0u64.. {
        let name = if suffix == 0 {
            stem.clone()
        } else {
            format!("{stem}.{suffix}")
        };
        let path = parent.join(name);
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(KitError::msg(format!(
        "无法为 {} 分配唯一目录",
        source.display()
    )))
}

/// 收集文件并记录目录/元数据错误，不静默跳过。
fn collect_files(dir: &Path, out: &mut Vec<PathBuf>, errors: &mut Vec<String>, depth: usize) {
    if depth > MAX_WALK_DEPTH {
        errors.push(format!("遍历深度超过 {MAX_WALK_DEPTH}: {}", dir.display()));
        return;
    }
    let reader = match fs::read_dir(dir) {
        Ok(reader) => reader,
        Err(error) => {
            errors.push(format!("read_dir {}: {error}", dir.display()));
            return;
        }
    };
    for entry in reader {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                errors.push(format!("read_dir {}: {error}", dir.display()));
                continue;
            }
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if SKIP_DIRS.contains(&name.as_str()) {
            continue;
        }
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => collect_files(&path, out, errors, depth + 1),
            Ok(kind) if kind.is_file() => out.push(path),
            Ok(_) => {}
            Err(error) => errors.push(format!("file_type {}: {error}", path.display())),
        }
    }
}

fn line_number(data: &[u8], offset: u64) -> usize {
    let end = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(data.len());
    1 + data[..end].iter().filter(|byte| **byte == b'\n').count()
}

/// 带显式线程数与共享限额的 auto 入口。
pub fn auto_run_with_options(
    root: &Path,
    dict: Option<&Path>,
    patterns: &[String],
    threads: usize,
    limits: &UnwrapLimits,
) -> KitResult<CmdOutcome> {
    if !root.is_dir() {
        return Err(KitError::msg(format!("{} 不是目录", root.display())));
    }
    if limits.max_total_bytes == 0 || limits.max_entries == 0 {
        return Err(KitError::msg("max_total_bytes 与 max_entries 必须大于 0"));
    }
    let run_dir = unique_run_dir(root)?;
    let mut pipeline = Pipeline::new(root, run_dir, dict, effective_threads(threads), limits);
    let mut queue = VecDeque::new();

    // ---------- 阶段 1：扫描 ----------
    pipeline.stage(1, "扫描目录");
    let (entries, scan_errors) = match scan_dir_with_errors(root, DEFAULT_MAX_SIZE) {
        Ok(result) => result,
        Err(error) => {
            pipeline.error("scan", format!("扫描 {}: {error}", root.display()));
            let mut report = pipeline.report;
            report.summary = serde_json::json!({
                "root": root.display().to_string(),
                "found": 0,
                "errors": pipeline.errors,
            });
            return Ok(CmdOutcome::new(report, crate::EXIT_FIX_FAILED));
        }
    };
    for error in scan_errors {
        // 加密头部必须先在阶段 4 验证密码；扫描阶段的预期限制不是致命错误。
        if is_header_password_inspection_error(&error) {
            pipeline.warning("scan", error);
        } else {
            pipeline.error("scan", error);
        }
    }
    let mut archives = Vec::new();
    for entry in entries {
        let kind = match archive::detect_archive(&entry.path) {
            Ok(kind) => kind,
            Err(error) => {
                pipeline.error("scan", format!("识别 {}: {error}", entry.path.display()));
                continue;
            }
        };
        if !matches!(
            kind,
            ArchiveKind::Zip | ArchiveKind::Rar | ArchiveKind::SevenZ
        ) {
            continue;
        }
        pipeline.report.push_entry(serde_json::json!({
            "path": entry.path,
            "kind": entry.kind,
            "entries": entry.entries,
            "encrypted_state": entry.encrypted_state,
            "verdict": entry.verdict,
            "size": entry.size,
            "by": entry.by,
        }));
        archives.push(entry.path);
    }
    archives.sort();
    archives.dedup();
    let initial_archives = archives.len();
    let initial_zips = archives
        .iter()
        .filter(|path| matches!(archive::detect_archive(path), Ok(ArchiveKind::Zip)))
        .count();
    for path in &archives {
        pipeline.all_files.insert(path.clone());
        if pipeline.queued.insert(path.clone()) {
            queue.push_back(ArchiveTask {
                path: path.clone(),
                depth: 0,
                archive: path.clone(),
            });
        }
    }

    // ---------- 阶段 2：识别与判定 ----------
    pipeline.stage(2, "格式判定");
    for path in &archives {
        match archive::detect_archive(path) {
            Ok(kind) => tracing::info!("{} → {kind:?}", path.display()),
            Err(error) => pipeline.error("detect", format!("{}: {error}", path.display())),
        }
    }

    // ---------- 阶段 3：ZIP 逐条目修复 ----------
    pipeline.stage(3, "ZIP 逐条目伪加密修复");
    // 初始 ZIP 先修复；嵌套 ZIP 在入队后、爆破前执行同一逐条目规则。
    pipeline.prepare_zips(&mut queue);
    tracing::info!(
        "已登记 {} 个 ZIP/RAR/7z，初始 ZIP 修复完成",
        initial_archives
    );

    // ---------- 阶段 4：统一爆破 ----------
    pipeline.stage(4, "ZIP/RAR/7z 统一字典爆破");
    tracing::info!(
        "统一爆破线程参数 {}（0 已解析为自动线程数）",
        pipeline.threads
    );
    for task in queue.iter() {
        let passwords = pipeline.crack(task);
        pipeline.password_map.insert(task.path.clone(), passwords);
    }

    // ---------- 阶段 5：安全递归解包 ----------
    pipeline.stage(5, "安全解包与跨格式递归");
    let mut input_files = Vec::new();
    let mut scan_errors = Vec::new();
    collect_files(root, &mut input_files, &mut scan_errors, 0);
    for error in scan_errors {
        pipeline.error("scan", error);
    }
    pipeline.all_files.extend(input_files);
    pipeline.process_queue(&mut queue);

    // ---------- 阶段 6：carve 三通道并回灌同一递归状态 ----------
    pipeline.stage(6, "carve 嵌入/反向/解码");
    loop {
        if pipeline.state.truncated {
            break;
        }
        let carve_pending = pipeline
            .all_files
            .iter()
            .any(|path| !pipeline.carved.contains(path));
        let archive_pending = !queue.is_empty() || !pipeline.nested.is_empty();
        if !carve_pending && !archive_pending {
            break;
        }
        pipeline.carve_files();
        pipeline.process_queue(&mut queue);
    }

    // ---------- 阶段 7：关键字搜索与上下文回显 ----------
    pipeline.stage(7, "关键字搜索");
    let hits = pipeline.search_keywords(patterns);

    let exit_code = if pipeline.fix_failed || pipeline.operation_failed || pipeline.state.truncated
    {
        crate::EXIT_FIX_FAILED
    } else if pipeline.crack_missing {
        crate::EXIT_CRACK_FAILED
    } else if initial_archives == 0 && pipeline.processed_archives == 0 {
        crate::EXIT_NO_ARCHIVE
    } else {
        crate::EXIT_OK
    };
    pipeline.report.summary = serde_json::json!({
        "root": pipeline.root,
        "found": initial_archives,
        "archives": initial_archives,
        "zips": initial_zips,
        "fixed": pipeline.fixed,
        "cracked": pipeline.cracked,
        "unwrap_rounds": pipeline.unwrap_rounds,
        "processed_archives": pipeline.processed_archives,
        "unwrapped_bytes": pipeline.state.total_bytes,
        "unwrapped_entries": pipeline.state.total_entries,
        "truncated": pipeline.state.truncated,
        "keyword_hits": hits.len(),
        "passwords": pipeline.passwords,
        "threads": pipeline.threads,
        "limits": {
            "max_depth": pipeline.limits.max_depth,
            "max_total_bytes": pipeline.limits.max_total_bytes,
            "max_entries": pipeline.limits.max_entries,
        },
        "errors": pipeline.errors,
    });
    tracing::info!(
        "=== auto 完成：归档 {}，修复 {}，爆破 {}，解包 {} 字节 / {} 条目，关键字命中 {}（退出码 {}） ===",
        initial_archives,
        pipeline.fixed,
        pipeline.cracked,
        pipeline.state.total_bytes,
        pipeline.state.total_entries,
        hits.len(),
        exit_code
    );
    Ok(CmdOutcome::new(pipeline.report, exit_code))
}

/// 兼容旧 auto 入口：默认线程数与默认共享限额。
pub fn auto_run(root: &Path, dict: Option<&Path>, patterns: &[String]) -> KitResult<CmdOutcome> {
    auto_run_with_options(root, dict, patterns, 0, &UnwrapLimits::default())
}

/// 兼容旧 auto 子命令包装；无 root 时扫描当前目录。
pub fn auto_cmd(
    root: Option<&Path>,
    dict: Option<&Path>,
    patterns: &[String],
) -> KitResult<CmdOutcome> {
    let root = match root {
        Some(path) => path.to_path_buf(),
        None => std::env::current_dir()?,
    };
    if !root.is_dir() {
        return Err(KitError::msg(format!("{} 不是目录", root.display())));
    }
    auto_run(&root, dict, patterns)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_header_unwrap_errors_remain_password_failures() {
        let limits = UnwrapLimits::default();
        let mut pipeline = Pipeline::new(Path::new("."), PathBuf::from("."), None, 1, &limits);
        let task = ArchiveTask {
            path: PathBuf::from("inner.7z"),
            depth: 1,
            archive: PathBuf::from("inner.7z"),
        };

        pipeline.record_unwrap_error(
            &task,
            "unsupported: sevenz-header-encryption: 无可用密码".to_string(),
        );

        assert!(!pipeline.operation_failed);
        assert!(pipeline.crack_missing);
        assert_eq!(pipeline.errors.len(), 1);
        assert!(pipeline.errors[0].contains("inner.7z"));
    }

    #[test]
    fn malformed_nested_archive_unwrap_errors_are_operation_failures() {
        let limits = UnwrapLimits::default();
        let mut pipeline = Pipeline::new(Path::new("."), PathBuf::from("."), None, 1, &limits);
        let task = ArchiveTask {
            path: PathBuf::from("inner.zip"),
            depth: 1,
            archive: PathBuf::from("inner.zip"),
        };

        pipeline.record_unwrap_error(&task, "zip 解析失败".to_string());

        assert!(pipeline.operation_failed);
        assert!(!pipeline.crack_missing);
    }
}
