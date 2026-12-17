use crate::{GB, MB, cli::Options, locs::Locs};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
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
            Safe => "🟢 可直接清理",
            Review => "🟡 需要确认",
            Info => "⚪ 仅提示",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Temp,
    Crash,
    Cache,
    Build,
    Download,
}
impl Kind {
    // Everything except caches was judged by age, so the plan must refer to that exact state.
    pub fn needs_stamp(self) -> bool {
        self != Kind::Cache
    }
    pub fn verb(self) -> &'static str {
        match self {
            Kind::Download => "移到回收站",
            Kind::Cache => "清空",
            _ => "删除",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stamp: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Finding {
    pub section: String,
    pub title: String,
    pub size: u64,
    pub risk: Risk,
    pub reason: String,
    #[serde(default)]
    pub paths: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hint: String,
    #[serde(default)]
    pub in_use: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holders: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<Kind>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<Target>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub procs: Vec<String>,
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
            hint: String::new(),
            in_use: false,
            holders: vec![],
            kind: None,
            targets: vec![],
            procs: vec![],
        }
    }
    pub fn act(mut self, kind: Kind, targets: Vec<Target>) -> Self {
        self.kind = Some(kind);
        self.targets = targets;
        self
    }
    pub fn hint(mut self, h: impl Into<String>) -> Self {
        self.hint = h.into();
        self
    }
    pub fn procs(mut self, names: &[&str]) -> Self {
        self.procs = names.iter().map(|s| s.to_string()).collect();
        self
    }
    pub fn block(&mut self, why: &str) {
        self.kind = None;
        self.targets.clear();
        self.risk = Info;
        if !why.is_empty() {
            self.reason.push('，');
            self.reason.push_str(why);
        }
    }
}

pub struct Scan {
    pub opt: Options,
    pub locs: Locs,
    pub admin: bool,
    pub procs: Option<BTreeSet<String>>,
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
    pub stages: Vec<(String, u64)>,
    // Directory sizes of the whole drive, when the overview was requested. Reused by other parts.
    pub tree: Option<crate::walk::Tree>,
    pub now: i64,
}
impl Scan {
    pub fn new(opt: Options, locs: Locs) -> Self {
        Self {
            opt,
            locs,
            admin: false,
            procs: None,
            findings: vec![],
            warnings: vec![],
            stages: vec![],
            tree: None,
            now: now(),
        }
    }
    pub fn age(&self, ts: i64) -> i64 {
        (self.now - ts).max(0) / 86400
    }
    pub fn running(&self, names: &[String]) -> Vec<String> {
        names
            .iter()
            .filter(|n| self.procs.as_ref().is_some_and(|s| s.contains(*n)))
            .cloned()
            .collect()
    }
    pub fn add(&mut self, mut f: Finding) {
        let running = self.running(&f.procs);
        if !running.is_empty() {
            f.in_use = true;
            f.holders = running;
            if f.kind.is_some() {
                f.block("相关程序正在运行，关掉后再扫描")
            }
        } else if !f.procs.is_empty() && self.procs.is_none() && f.kind.is_some() {
            f.block("无法读取进程列表")
        }
        if f.targets.is_empty() {
            f.kind = None;
        }
        self.findings.push(f)
    }
    pub fn warn(&mut self, s: impl Into<String>) {
        let s = s.into();
        if !self.warnings.contains(&s) {
            self.warnings.push(s)
        }
    }
    pub fn log(&self, s: &str) {
        if !self.opt.quiet {
            eprintln!("  · {s}")
        }
    }
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}
pub fn human(n: u64) -> String {
    for (factor, suffix) in [(1024 * GB, "TiB"), (GB, "GiB"), (MB, "MiB"), (1024, "KiB")] {
        if n >= factor {
            return format!("{:.1} {suffix}", n as f64 / factor as f64);
        }
    }
    format!("{n} B")
}
// UTC calendar date of a Unix timestamp.
pub fn date(ts: i64) -> String {
    if ts <= 0 {
        return "未知".into();
    }
    let z = ts.div_euclid(86400) + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}
pub fn name(p: &Path) -> &str {
    p.file_name().and_then(|s| s.to_str()).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dates_and_sizes() {
        assert_eq!(date(1641600000), "2022-01-08");
        assert_eq!(date(951782400), "2000-02-29");
        assert_eq!(date(0), "未知");
        assert_eq!(human(1536), "1.5 KiB");
        assert_eq!(human(3 * GB), "3.0 GiB");
    }
}
