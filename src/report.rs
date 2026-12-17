use crate::{
    GB, MB, cleanup,
    cli::{Options, SECTIONS},
    model::*,
    system::run,
};
use anyhow::{Context, Result, ensure};
use chrono::Local;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

#[derive(Default, Serialize, Deserialize, Clone, Debug)]
pub struct Disk {
    total: u64,
    used: u64,
    free: u64,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub generated: String,
    pub disk: Disk,
    pub finder_free: u64,
    pub sections: BTreeSet<String>,
    pub findings: Vec<Finding>,
    pub tree_roots: Vec<PathBuf>,
    pub tree: BTreeMap<PathBuf, u64>,
    pub coverage: Option<Value>,
    pub metrics: Metrics,
    pub warnings: Vec<String>,
    pub version: String,
    pub scope: Vec<PathBuf>,
    pub project_scope: Vec<PathBuf>,
    pub project_totals: BTreeMap<PathBuf, ProjectTotal>,
    pub comparison: Option<Value>,
    pub scan_limits: Option<(u64, i64)>,
}
#[derive(Default, Serialize, Deserialize)]
pub struct ProjectTotal {
    allocated: u64,
    candidates: u64,
    entries: u64,
    change: Option<i128>,
}
fn comparable(r: &Report, opt: &Options) -> bool {
    r.sections == opt.sections
        && r.scope == opt.roots
        && r.project_scope == opt.projects
        && r.scan_limits == Some((opt.min, opt.dormant))
}
fn summarize(r: &mut Report, prev: Option<&Report>, opt: &Options) {
    for f in &r.findings {
        if let Some(p) = &f.project {
            let row = r.project_totals.entry(p.clone()).or_default();
            row.entries += 1;
            row.allocated += f.allocated_size.unwrap_or(f.size);
            if f.action.is_some() {
                row.candidates += f.size;
            }
        }
    }
    if let Some(old) = prev {
        let same = comparable(old, opt);
        r.comparison = Some(
            json!({"baseline":old.generated,"free_change":r.disk.free as i128-old.disk.free as i128,"same_scope":same}),
        );
        if same {
            for (p, row) in &mut r.project_totals {
                if let Some(before) = old.project_totals.get(p) {
                    row.change = Some(row.allocated as i128 - before.allocated as i128)
                }
            }
        }
    }
}
fn disk() -> Result<Disk> {
    let raw = run("/bin/df", &["-k", "/System/Volumes/Data"], 10).context("无法读取数据卷空间")?;
    let mut fields = raw
        .lines()
        .nth(1)
        .context("数据卷信息缺失")?
        .split_whitespace()
        .skip(1);
    let mut num = || -> Result<u64> {
        Ok(fields.next().context("磁盘容量缺失")?.parse::<u64>()? * 1024)
    };
    Ok(Disk {
        total: num()?,
        used: num()?,
        free: num()?,
    })
}
fn finder_free() -> u64 {
    let js = "ObjC.import('Foundation');var u=$.NSURL.fileURLWithPath('/');var r=Ref();u.getResourceValueForKeyError(r,$.NSURLVolumeAvailableCapacityForImportantUsageKey,null);String(ObjC.unwrap(r[0]))";
    run("/usr/bin/osascript", &["-l", "JavaScript", "-e", js], 10)
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}
fn explain(
    values: &BTreeMap<PathBuf, i128>,
    roots: &[PathBuf],
    min: u64,
) -> Vec<(PathBuf, i128, bool)> {
    let mut children = BTreeMap::<&Path, Vec<&Path>>::new();
    for p in values.keys() {
        if let Some(parent) = p.parent() {
            children.entry(parent).or_default().push(p)
        }
    }
    fn parts(
        p: &Path,
        values: &BTreeMap<PathBuf, i128>,
        children: &BTreeMap<&Path, Vec<&Path>>,
        min: i128,
        out: &mut Vec<(PathBuf, i128, bool)>,
    ) {
        let mut rest = *values.get(p).unwrap_or(&0);
        let mut split = false;
        if !suffix(
            name(p),
            &[
                ".app",
                ".photoslibrary",
                ".musiclibrary",
                ".tvlibrary",
                ".imovielibrary",
                ".fcpbundle",
                ".xcodeproj",
                ".framework",
                ".bundle",
                ".xcresult",
                ".vmwarevm",
                ".pvm",
                ".utm",
                ".sparsebundle",
            ],
        ) {
            for &child in children.get(p).into_iter().flatten() {
                let v = values[child];
                if v.abs() >= min {
                    parts(child, values, children, min, out);
                    rest -= v;
                    split = true
                }
            }
        }
        if rest.abs() >= min {
            out.push((p.to_owned(), rest, split))
        }
    }
    let mut out = vec![];
    for root in roots {
        parts(root, values, &children, min as i128, &mut out)
    }
    out.sort_by_key(|(_, n, _)| std::cmp::Reverse(n.abs()));
    out
}
fn hint(home: &Path, p: &Path) -> &'static str {
    let v = p.to_string_lossy();
    if p == home {
        "家目录和小目录"
    } else if v.contains(".photoslibrary") {
        "照片图库，请在照片应用中管理"
    } else if v.ends_with(".app") {
        "应用"
    } else if v.contains("/Library/") || p.starts_with("/private/var") {
        "应用或系统数据"
    } else {
        "未归类"
    }
}
fn coverage(s: &mut Scan, d: &Disk) -> Value {
    let mut claimed = BTreeSet::new();
    for p in s.findings.iter().flat_map(|f| &f.paths) {
        if !p.ancestors().any(|a| claimed.contains(a)) {
            claimed.insert(p.clone());
        }
    }
    let mut under = BTreeMap::<PathBuf, u64>::new();
    for p in &claimed {
        if p.ancestors().skip(1).any(|a| claimed.contains(a)) {
            continue;
        }
        let bytes = s.inv.tree.get(p).copied().unwrap_or_else(|| s.size(p));
        for a in p.ancestors() {
            if s.inv.tree.contains_key(a) {
                *under.entry(a.to_owned()).or_default() += bytes
            }
        }
    }
    let mut vals = BTreeMap::new();
    for (p, &size) in &s.inv.tree {
        let value = if p.ancestors().any(|a| claimed.contains(a)) {
            0
        } else {
            size.saturating_sub(*under.get(p).unwrap_or(&0))
        };
        vals.insert(p.clone(), value as i128);
    }
    let roots=s.inv.roots.iter().map(|r|{
 let size=*s.inv.tree.get(r).unwrap_or(&0);json!({"path":r,"size":size,"claimed":size.saturating_sub(*vals.get(r).unwrap_or(&0) as u64)})
 }).collect::<Vec<_>>();
    let areas=explain(&vals,&s.inv.roots,s.opt.cover_min).into_iter().take(s.opt.top).map(|(p,n,rest)|{
 json!({"path":p,"size":n as u64,"rest":rest,"hint":hint(&s.opt.home,&p),"newest":s.inv.sizes.get(&p).map_or(0,|st|st.latest)})
 }).collect::<Vec<_>>();
    json!({"used":d.used,"roots":roots,"unclaimed":areas})
}
fn history_dir(home: &Path) -> PathBuf {
    home.join(".cache/diskscan/history")
}
fn history_files(home: &Path) -> Vec<PathBuf> {
    let dir = history_dir(home);
    if dir.canonicalize().as_ref().ok() != Some(&dir) {
        return vec![];
    }
    children(&dir)
        .into_iter()
        .filter(|p| {
            let n = name(p);
            let Some(stem) = n.strip_suffix(".json") else {
                return false;
            };
            matches!(stem.len(), 15 | 22)
                && stem.as_bytes().get(8) == Some(&b'-')
                && stem.chars().all(|c| c == '-' || c.is_ascii_digit())
                && p.symlink_metadata()
                    .is_ok_and(|m| m.is_file() && m.uid() == uid() && m.len() < 128 * MB)
        })
        .collect()
}
pub fn previous(opt: &Options) -> Option<Report> {
    let mut first = None;
    for p in history_files(&opt.home).into_iter().rev() {
        if let Some(r) = regular(&p)
            .ok()
            .and_then(|f| serde_json::from_reader::<_, Report>(std::io::BufReader::new(f)).ok())
        {
            if opt.diff {
                if comparable(&r, opt) {
                    return Some(r);
                }
                if first.is_none() {
                    first = Some(r)
                }
                continue;
            }
            if !opt.wants("cover") || !r.tree.is_empty() {
                return Some(r);
            }
            if first.is_none() {
                first = Some(r)
            }
        }
    }
    first
}
fn save(home: &Path, report: &Report) -> Result<PathBuf> {
    let dir = history_dir(home);
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&dir)?;
    ensure!(
        dir.canonicalize()? == dir
            && dir.metadata()?.uid() == uid()
            && dir.metadata()?.mode() & 0o022 == 0,
        "历史目录权限不安全"
    );
    let file = dir.join(Local::now().format("%Y%m%d-%H%M%S-%6f.json").to_string());
    cleanup::export(&file, &serde_json::to_vec(report)?, 0o600)?;
    let list = history_files(home);
    for old in list.iter().take(list.len().saturating_sub(60)) {
        if let Ok(f) = regular(old)
            && let Ok(v) = serde_json::from_reader::<_, Value>(f)
            && v.get("generated").is_some()
            && v.get("disk").is_some()
            && v.get("findings").is_some()
        {
            fs::remove_file(old)?
        }
    }
    Ok(file)
}
fn signed(n: i128) -> String {
    format!(
        "{}{}",
        if n < 0 { "−" } else { "+" },
        human(n.unsigned_abs() as u64)
    )
}
fn diff(opt: &Options, prev: &Report, current: &Report) {
    println!(
        "与 {} 相比，可用空间 {}",
        clean(&prev.generated),
        signed(current.disk.free as i128 - prev.disk.free as i128)
    );
    let roots = current
        .tree_roots
        .iter()
        .filter(|r| prev.tree_roots.contains(r))
        .cloned()
        .collect::<Vec<_>>();
    let mut pairs = vec![];
    if !roots.is_empty() {
        let mut vals = BTreeMap::new();
        for (k, v) in &prev.tree {
            vals.insert(k.clone(), -(*v as i128));
        }
        for (k, v) in &current.tree {
            *vals.entry(k.clone()).or_default() += *v as i128
        }
        for (p, n, rest) in explain(&vals, &roots, GB) {
            pairs.push((
                format!(
                    "{}{}",
                    short(&opt.home, &p),
                    if rest { " 的其余部分" } else { "" }
                ),
                n,
            ));
        }
    } else if comparable(prev, opt) {
        let mut delta = BTreeMap::new();
        for (r, sign) in [(prev, -1i128), (current, 1i128)] {
            for f in &r.findings {
                let k = (
                    &f.section,
                    &f.paths,
                    if f.paths.is_empty() {
                        f.title.as_str()
                    } else {
                        ""
                    },
                );
                let e = delta.entry(k).or_insert((f.title.clone(), 0));
                e.1 += sign * f.size as i128;
            }
        }
        pairs.extend(delta.into_values().filter(|(_, n)| n.abs() >= GB as i128));
        pairs.sort_by_key(|(_, n)| std::cmp::Reverse(n.abs()));
    }
    for (title, n) in pairs.iter().take(opt.top) {
        println!("  {:>12}  {}", signed(*n), clean(title))
    }
}
fn display(opt: &Options, r: &Report, prev: Option<&Report>) {
    println!(
        "\n数据卷已用 {} / {}，可用 {}，耗时 {:.2} 秒",
        human(r.disk.used),
        human(r.disk.total),
        human(r.disk.free),
        r.metrics.elapsed_ms as f64 / 1000.
    );
    if r.finder_free > 0 {
        println!(
            "访达可用约 {:.1} GB，含可清除空间",
            r.finder_free as f64 / 1e9
        )
    }
    if let Some(prev) = prev {
        diff(opt, prev, r);
        if opt.diff && !comparable(prev, opt) {
            println!("  没有同范围历史，项目变化暂不可比")
        }
    } else if opt.diff {
        println!("  没有可用历史，当前结果可作为基准")
    }
    if !r.project_totals.is_empty() && opt.top > 0 {
        println!("\n━━ 项目构建汇总（仅已列出的构建项）");
        let mut rows: Vec<_> = r.project_totals.iter().collect();
        rows.sort_by_key(|(_, t)| {
            std::cmp::Reverse(if opt.diff {
                t.change.unwrap_or(0)
            } else {
                t.allocated as i128
            })
        });
        for (p, t) in rows.into_iter().take(opt.top) {
            let delta = t
                .change
                .map(|v| format!("，变化 {}", signed(v)))
                .unwrap_or_default();
            println!(
                "  {}  分配 {}，候选约 {}{delta}",
                clean(&short(&opt.home, p)),
                human(t.allocated),
                human(t.candidates)
            )
        }
    }
    // Sections with cleanup candidates first, then by reported size; ties keep the fixed order.
    let mut groups: Vec<_> = SECTIONS
        .iter()
        .map(|(key, title)| {
            let fs: Vec<_> = r.findings.iter().filter(|f| f.section == *key).collect();
            let eligible: u64 = fs
                .iter()
                .filter(|f| f.action.is_some())
                .map(|f| f.size)
                .sum();
            let total: u64 = fs.iter().map(|f| f.size).sum();
            (title, fs, eligible, total)
        })
        .filter(|(_, fs, _, _)| !fs.is_empty())
        .collect();
    groups.sort_by_key(|(_, _, eligible, total)| std::cmp::Reverse((*eligible, *total)));
    for (title, fs, eligible, _) in groups {
        let extra = if eligible > 0 {
            format!("  ·  候选约 {}", human(eligible))
        } else {
            String::new()
        };
        println!("\n━━ {title}  ·  {} 项{extra}", fs.len());
        // Path-bearing advice that frees nothing (e.g. duplicates whose copies are all kept)
        // is folded into one line; the JSON keeps every entry.
        let (fs, empty): (Vec<_>, Vec<_>) = fs
            .into_iter()
            .partition(|f| f.size > 0 || f.paths.is_empty() || f.action.is_some());
        for f in fs.iter().take(opt.top) {
            println!(
                "  {}  {:>11}  {}",
                if f.in_use {
                    "🔵 正在使用"
                } else {
                    f.risk.label()
                },
                if f.paths.is_empty() && f.size == 0 {
                    "—".into()
                } else {
                    human(f.size)
                },
                clean(&f.title)
            );
            if !f.reason.is_empty() {
                println!("        {}", clean(&f.reason))
            }
            if !f.holders.is_empty() {
                println!("        占用进程  {}", clean(&f.holders.join("、")))
            }
            if opt.verbose {
                for p in f.paths.iter().take(8) {
                    let role = match &f.action {
                        Some(a) if a.targets.contains(p) => "候选",
                        Some(_) => "保留",
                        _ => "路径",
                    };
                    println!("        {role}  {}", clean(&short(&opt.home, p)))
                }
                if f.paths.len() > 8 {
                    println!("        其余 {} 条路径请查看 JSON", f.paths.len() - 8)
                }
                if let Some(alloc) = f.allocated_size {
                    println!(
                        "        逻辑 {}，占用 {}，独占 {}",
                        human(f.logical_size.unwrap_or_default()),
                        human(alloc),
                        f.private_size.map(human).unwrap_or_else(|| "未知".into())
                    )
                }
                if !f.command.is_empty() {
                    println!("        {}", clean(&f.command))
                }
            }
        }
        if fs.len() > opt.top {
            println!("  另有 {} 项，使用 --top 展开", fs.len() - opt.top)
        }
        if !empty.is_empty() {
            println!(
                "  另有 {} 项不能单独腾出空间，完整列表见 --json",
                empty.len()
            )
        }
    }
    if let Some(c) = &r.coverage {
        println!("\n━━ 对账  ·  已归类包含仅提示项");
        for x in c["roots"].as_array().into_iter().flatten() {
            println!(
                "  {:>11}  已归类 {:>11}  {}",
                human(x["size"].as_u64().unwrap_or(0)),
                human(x["claimed"].as_u64().unwrap_or(0)),
                clean(x["path"].as_str().unwrap_or(""))
            )
        }
        for x in c["unclaimed"].as_array().into_iter().flatten() {
            println!(
                "  未归类 {:>11}  {}{}  {}",
                human(x["size"].as_u64().unwrap_or(0)),
                clean(&short(
                    &opt.home,
                    Path::new(x["path"].as_str().unwrap_or(""))
                )),
                if x["rest"] == true {
                    " 的其余部分"
                } else {
                    ""
                },
                x["hint"].as_str().unwrap_or("")
            )
        }
    }
    let actions: Vec<_> = r.findings.iter().filter(|f| f.action.is_some()).collect();
    let safe = actions.iter().filter(|f| f.risk == Safe).count();
    println!(
        "\n━━ 共 {} 条发现，可生成 {} 项清理操作，其中白名单缓存 {safe} 项",
        r.findings.len(),
        actions.len()
    );
    println!(
        "候选占用估算 {}。共享块、快照和硬链接会影响结果，移到废纸篓后不会立即释放空间。",
        human(actions.iter().map(|f| f.size).sum())
    );
    for w in &r.warnings {
        println!("  注意  {}", clean(w))
    }
}
pub fn finish(mut s: Scan, prev: Option<Report>, start: std::time::Instant) -> Result<()> {
    let d = disk()?;
    let finder = finder_free();
    let cov = if s.opt.wants("cover") {
        let t = std::time::Instant::now();
        let result = coverage(&mut s, &d);
        s.timed("cover", t);
        Some(result)
    } else {
        None
    };
    cleanup::resolve(&mut s.findings);
    if let Some(p) = s.opt.script.clone() {
        let count = cleanup::generate(&mut s, &p)?;
        eprintln!(
            "已生成清理脚本 {}，共 {count} 项。可先运行 bash 脚本路径 --dry-run",
            clean(&p.display().to_string())
        )
    }
    crate::scanner::finish_counts(&mut s);
    s.findings.sort_by(|a, b| {
        a.section
            .cmp(&b.section)
            .then(a.risk.cmp(&b.risk))
            .then(b.size.cmp(&a.size))
            .then(a.title.cmp(&b.title))
    });
    s.metrics.elapsed_ms = start.elapsed().as_millis() as u64;
    let opt = s.opt;
    let mut r = Report {
        version: env!("CARGO_PKG_VERSION").into(),
        generated: Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
        disk: d,
        finder_free: finder,
        sections: opt.sections.clone(),
        findings: s.findings,
        tree_roots: s.inv.roots,
        tree: s
            .inv
            .tree
            .into_iter()
            .filter(|(_, v)| *v >= 100 * MB)
            .collect(),
        coverage: cov,
        metrics: s.metrics,
        warnings: s.warnings,
        scope: opt.roots.clone(),
        project_scope: opt.projects.clone(),
        scan_limits: Some((opt.min, opt.dormant)),
        project_totals: BTreeMap::new(),
        comparison: None,
    };
    summarize(&mut r, prev.as_ref(), &opt);
    let stdout = opt.json.as_deref() == Some(Path::new("-"));
    if !stdout {
        display(&opt, &r, prev.as_ref())
    }
    if opt.profile {
        let m = &r.metrics;
        eprintln!(
            "遍历 {} 文件 / {} 目录，回退 {} 个目录，同尺寸候选 {}，克隆复用 {}，指纹命中 {}，查重读取 {}，总耗时 {} ms",
            m.scanned_files,
            m.scanned_dirs,
            m.fallback_dirs,
            m.hash_candidates,
            m.clone_hits,
            m.cache_hits,
            human(m.bytes_hashed),
            m.elapsed_ms
        );
        for (k, ms) in &m.stages_ms {
            eprintln!("  {k:<14} {ms:>8} ms")
        }
    }
    if opt.history {
        match save(&opt.home, &r) {
            Ok(p) if !opt.quiet => eprintln!("历史已保存到 {}", short(&opt.home, &p)),
            Err(e) => eprintln!("保存历史失败 {e}"),
            _ => {}
        }
    }
    if let Some(p) = opt.json {
        if stdout {
            let mut out = std::io::stdout().lock();
            serde_json::to_writer(&mut out, &r)?;
            writeln!(out)?
        } else {
            cleanup::export(&p, &serde_json::to_vec_pretty(&r)?, 0o600)?;
            eprintln!("JSON 已写入 {}", clean(&p.display().to_string()))
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy() {
        let v = json!({"generated":"2026-12-15T23:07:54","disk":{"total":9,"used":1,"free":8},"sections":["dup"],"tree":{},"coverage":null,"findings":[{"section":"dup","title":"test","size":33,"risk":"review","paths":[],"reason":"","in_use":false,"command":"old"}]});
        let report: Report = serde_json::from_value(v).unwrap();
        assert!(report.findings[0].action.is_none());
    }
    #[test]
    fn avoid_double_count() {
        let d = BTreeMap::from([
            (PathBuf::from("/home"), 500),
            (PathBuf::from("/home/a"), 300),
            (PathBuf::from("/home/a/b"), 300),
        ]);
        let rows = explain(&d, &["/home".into()], 100);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].1 + rows[1].1, 500)
    }
}
