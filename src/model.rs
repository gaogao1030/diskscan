use crate::{GB, MB, cli::Options, scanner::Inventory, system::Snapshot};
use chrono::{Local, TimeZone};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Instant,
};

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    Safe,
    Review,
    Info,
}
pub use Risk::*;
impl Risk {
    pub fn label(self) -> &'static str {
        match self {
            Safe => "🟢 可复核缓存",
            Review => "🟡 需要确认",
            Info => "⚪ 仅提示",
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Cache,
    Build,
    Temporary,
    Download,
    Archive,
    Duplicate,
    Job,
    CodeSign,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Action {
    pub kind: Kind,
    pub targets: Vec<PathBuf>,
    pub keep: Option<PathBuf>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub section: String,
    pub title: String,
    pub size: u64,
    pub risk: Risk,
    pub reason: String,
    #[serde(default)]
    pub paths: Vec<PathBuf>,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub in_use: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holders: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<PathBuf>,
    #[serde(skip)]
    pub guards: Vec<crate::projects::Guard>,
    // File identity recorded when an age-based rule accepted the target. The plan must match it.
    #[serde(skip)]
    pub judged: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<Action>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocated_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_size: Option<u64>,
}
impl Finding {
    pub fn new(
        section: &str,
        title: impl Into<String>,
        size: u64,
        risk: Risk,
        reason: impl Into<String>,
        paths: Vec<PathBuf>,
    ) -> Self {
        Self {
            section: section.into(),
            title: title.into(),
            size,
            risk,
            reason: reason.into(),
            paths,
            command: String::new(),
            in_use: false,
            holders: vec![],
            project: None,
            guards: vec![],
            judged: None,
            action: None,
            logical_size: None,
            allocated_size: None,
            private_size: None,
        }
    }
    pub fn trash(mut self, kind: Kind) -> Self {
        self.action = Some(Action {
            kind,
            targets: self.paths.clone(),
            keep: None,
        });
        self
    }
    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.command = hint.into();
        self
    }
    pub fn busy(mut self, b: bool) -> Self {
        self.in_use = b;
        self
    }
    pub fn amounts(mut self, logical: u64, alloc: u64, private: Option<u64>) -> Self {
        self.logical_size = Some(logical);
        self.allocated_size = Some(alloc);
        self.private_size = private;
        self
    }
    pub fn block(&mut self, reason: &str) {
        self.risk = Info;
        self.action = None;
        self.command.clear();
        if !reason.is_empty() {
            self.reason.push('，');
            self.reason.push_str(reason)
        }
    }
}
#[derive(Default, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Metrics {
    pub stages_ms: BTreeMap<String, u64>,
    pub scanned_files: u64,
    pub scanned_dirs: u64,
    pub skipped_entries: u64,
    pub cloud_skipped: u64,
    pub hash_candidates: u64,
    pub clone_hits: u64,
    pub cache_hits: u64,
    pub bytes_hashed: u64,
    pub hash_errors: u64,
    pub fallback_dirs: u64,
    pub elapsed_ms: u64,
}
pub struct Scan {
    pub opt: Options,
    pub snap: Snapshot,
    pub inv: Inventory,
    pub findings: Vec<Finding>,
    pub metrics: Metrics,
    pub warnings: Vec<String>,
    pub now: i64,
}
impl Scan {
    pub fn new(opt: Options) -> Self {
        Self {
            opt,
            snap: Snapshot::default(),
            inv: Inventory::default(),
            findings: vec![],
            metrics: Metrics::default(),
            warnings: vec![],
            now: Local::now().timestamp(),
        }
    }
    pub fn age(&self, ts: i64) -> i64 {
        self.now.saturating_sub(ts) / 86400
    }
    pub fn add(&mut self, mut f: Finding) {
        if f.paths.iter().any(|p| p.to_str().is_none()) {
            self.metrics.skipped_entries += 1;
            return;
        }
        let relevant = f
            .action
            .as_ref()
            .map(|a| a.targets.as_slice())
            .unwrap_or(&f.paths);
        let busy = f.in_use || relevant.iter().any(|p| self.snap.busy(p));
        if busy {
            f.holders = relevant
                .iter()
                .flat_map(|p| self.snap.holders(p))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .take(5)
                .collect();
        }
        if busy && f.risk != Info {
            f.block("有进程正在使用")
        }
        f.in_use = busy;
        if f.action.is_some() {
            if f.action
                .as_ref()
                .is_some_and(|a| a.targets.iter().any(|p| crate::inspect::protected(p)))
            {
                f.block("备份、数据库或受保护数据，仅提示")
            } else if f.risk == Info || busy {
                f.block("")
            } else if !self.snap.reliable {
                f.block("进程占用检查不完整，已禁用清理")
            } else if f.action.as_ref().is_some_and(|a| {
                a.kind == Kind::Build && a.targets.iter().any(|p| !p.starts_with(&self.opt.home))
            }) {
                f.block("家目录外的构建目录只作提示")
            } else if f.action.as_ref().unwrap().targets.iter().any(|p| {
                !self.inv.complete(p)
                    || p.to_str().is_none()
                    || p.canonicalize().as_ref().ok() != Some(p)
            }) {
                f.block("扫描不完整或路径发生变化，已禁用清理")
            } else {
                f.command = "通过 --script 复核后移到废纸篓".into()
            }
        }
        // Age-based decisions describe the file as it is now. Later stages can take minutes,
        // so the plan must refer to this exact state, not to whatever is there when it is written.
        if self.opt.script.is_some()
            && let Some(a) = &f.action
            && crate::cleanup::judged_by_age(a)
        {
            match crate::cleanup::stamps(a) {
                Ok(v) => f.judged = Some(v),
                Err(_) => f.block("无法记录文件状态，已禁用清理"),
            }
        }
        self.findings.push(f)
    }
    pub fn size(&mut self, p: &Path) -> u64 {
        self.inv.stats(p).bytes
    }
    pub fn total(&mut self, ps: &[PathBuf]) -> u64 {
        ps.iter().map(|p| self.size(p)).sum()
    }
    pub fn log(&self, text: impl AsRef<str>) {
        if !self.opt.quiet {
            eprintln!("  · {}", clean(text.as_ref()))
        }
    }
    pub fn timed(&mut self, name: &str, start: Instant) {
        let ms = start.elapsed().as_millis() as u64;
        self.metrics.stages_ms.insert(name.to_owned(), ms);
        self.log(format!("{name} 完成，用时 {:.2} 秒", ms as f64 / 1000.));
    }
    pub fn warn(&mut self, s: impl Into<String>) {
        let s = s.into();
        if !self.warnings.contains(&s) {
            self.warnings.push(s)
        }
    }
}
pub fn clean(s: &str) -> String {
    s.chars()
        .flat_map(|c| {
            if c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}') {
                c.escape_default().to_string().chars().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}
pub fn short(home: &Path, p: &Path) -> String {
    if let Ok(rel) = p.strip_prefix(home) {
        Path::new("~").join(rel).display().to_string()
    } else {
        p.display().to_string()
    }
}
pub fn human(n: u64) -> String {
    for (factor, suffix) in [(1024 * GB, "TiB"), (GB, "GiB"), (MB, "MiB"), (1024, "KiB")] {
        if n >= factor {
            return format!("{:.1} {suffix}", n as f64 / factor as f64);
        }
    }
    format!("{n} B")
}
pub fn date(ts: i64) -> String {
    if ts > 0
        && let Some(t) = Local.timestamp_opt(ts, 0).single()
    {
        return t.format("%Y-%m-%d").to_string();
    }
    "未知".into()
}
pub fn name(p: &Path) -> &str {
    p.file_name().and_then(|s| s.to_str()).unwrap_or("")
}
pub fn children(p: &Path) -> Vec<PathBuf> {
    let mut out = fs::read_dir(p)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.to_str().is_some())
        .collect::<Vec<_>>();
    out.sort();
    out
}
pub fn dirs(p: &Path) -> Vec<PathBuf> {
    children(p).into_iter().filter(|d| real_dir(d)).collect()
}
pub fn real_dir(p: &Path) -> bool {
    p.symlink_metadata()
        .is_ok_and(|m| m.is_dir() && !dataless(&m))
}
pub fn dataless(meta: &fs::Metadata) -> bool {
    use std::os::macos::fs::MetadataExt;
    meta.st_flags() & 0x40000000 != 0
}
pub fn regular(p: &Path) -> std::io::Result<fs::File> {
    let meta = p.symlink_metadata()?;
    if !meta.is_file() || dataless(&meta) {
        return Err(std::io::Error::other("非本地普通文件"));
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK)
        .open(p)?;
    let opened = file.metadata()?;
    if !opened.is_file()
        || opened.dev() != meta.dev()
        || opened.ino() != meta.ino()
        || dataless(&opened)
    {
        return Err(std::io::Error::other("文件已变化"));
    }
    Ok(file)
}
pub fn read_text(p: &Path, limit: u64) -> String {
    let mut data = vec![];
    if let Ok(f) = regular(p) {
        let _ = f.take(limit).read_to_end(&mut data);
    }
    String::from_utf8_lossy(&data).into_owned()
}
pub fn first_line(p: &Path) -> String {
    read_text(p, 8192)
        .lines()
        .map(str::trim)
        .find(|s| !s.is_empty() && !s.starts_with('#'))
        .unwrap_or("")
        .to_owned()
}
pub fn modified(p: &Path) -> i64 {
    p.symlink_metadata().map_or(0, |m| m.mtime())
}
pub fn suffix(s: &str, ext: &[&str]) -> bool {
    ext.iter().any(|e| s.ends_with(e))
}
pub fn uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}
