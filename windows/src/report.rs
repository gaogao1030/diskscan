use crate::{cli::SECTIONS, cover::Cover, model::*, plan};
use anyhow::Result;
use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Serialize)]
struct Report<'a> {
    tool: &'static str,
    version: &'static str,
    generated: i64,
    drive: &'a Path,
    total: Option<u64>,
    free: Option<u64>,
    admin: bool,
    elapsed_ms: u64,
    findings: &'a [Finding],
    cover: Option<&'a Cover>,
    warnings: &'a [String],
    planned: Option<usize>,
    stages_ms: &'a [(String, u64)],
}

fn display(s: &Scan, r: &Report, cover: Option<&Cover>) {
    let o = &s.opt;
    match (r.total, r.free) {
        (Some(t), Some(f)) => println!(
            "\n{} 已用 {} / {}，可用 {}，耗时 {:.1} 秒",
            r.drive.display(),
            human(t.saturating_sub(f)),
            human(t),
            human(f),
            r.elapsed_ms as f64 / 1000.
        ),
        _ => println!("\n耗时 {:.1} 秒", r.elapsed_ms as f64 / 1000.),
    }
    println!(
        "{}",
        if s.admin {
            "以管理员身份运行"
        } else {
            "未以管理员身份运行，部分系统位置无法检查"
        }
    );
    // Sections with cleanup candidates first, then by size.
    let mut groups: Vec<_> = SECTIONS
        .iter()
        .map(|(key, title)| {
            let fs: Vec<&Finding> = s.findings.iter().filter(|f| f.section == *key).collect();
            let cand: u64 = fs.iter().filter(|f| f.kind.is_some()).map(|f| f.size).sum();
            let total: u64 = fs.iter().map(|f| f.size).sum();
            (title, fs, cand, total)
        })
        .filter(|(_, fs, _, _)| !fs.is_empty())
        .collect();
    groups.sort_by_key(|(_, _, c, t)| std::cmp::Reverse((*c, *t)));
    for (title, mut fs, cand, _) in groups {
        fs.sort_by(|a, b| a.risk.cmp(&b.risk).then(b.size.cmp(&a.size)));
        let extra = if cand > 0 {
            format!("  ·  可清理约 {}", human(cand))
        } else {
            String::new()
        };
        println!("\n━━ {title}  ·  {} 项{extra}", fs.len());
        let (shown, empty): (Vec<_>, Vec<_>) = fs.into_iter().partition(|f| f.size > 0);
        for f in shown.iter().take(o.top) {
            println!(
                "  {}  {:>11}  {}",
                if f.in_use {
                    "🔵 正在使用"
                } else {
                    f.risk.label()
                },
                human(f.size),
                f.title
            );
            if !f.reason.is_empty() {
                println!("        {}", f.reason)
            }
            if !f.holders.is_empty() {
                println!("        运行中  {}", f.holders.join("、"))
            }
            if !f.hint.is_empty() {
                println!("        建议  {}", f.hint)
            }
            if o.verbose {
                for p in f.paths.iter().take(8) {
                    println!("        路径  {}", s.locs.short(p))
                }
                if f.targets.len() > 1 {
                    println!(
                        "        清理目标 {} 项，完整列表见 --json 或 --plan",
                        f.targets.len()
                    )
                }
            }
        }
        if shown.len() > o.top {
            println!("  另有 {} 项，使用 --top 展开", shown.len() - o.top)
        }
        for f in &empty {
            println!("  {}  {}：{}", f.risk.label(), f.title, f.reason)
        }
    }
    if let Some(c) = cover {
        println!("\n━━ 占用概览  ·  共统计 {}", human(c.scanned));
        if r.total
            .zip(r.free)
            .is_some_and(|(t, f)| c.scanned > t.saturating_sub(f))
        {
            println!(
                "  按文件长度统计：硬链接（例如 WinSxS）和压缩文件被重复或按原大小计算，所以多于已用空间"
            );
        }
        for (p, n) in &c.top {
            println!("  {:>11}  {}", human(*n), p.display())
        }
        if !c.unexplained.is_empty() {
            println!("  上面各部分没有覆盖的大目录：");
            for (p, n, rest) in &c.unexplained {
                println!(
                    "  {:>11}  {}{}",
                    human(*n),
                    s.locs.short(p),
                    if *rest { " 的其余部分" } else { "" }
                )
            }
        }
        if c.unreadable > 0 {
            println!("  {} 个目录无法读取，统计偏小", c.unreadable)
        }
    }
    let actions: Vec<_> = s.findings.iter().filter(|f| f.kind.is_some()).collect();
    println!(
        "\n━━ 共 {} 条发现，{} 项可清理，约 {}",
        s.findings.len(),
        actions.len(),
        human(actions.iter().map(|f| f.size).sum())
    );
    for w in &s.warnings {
        println!("  注意  {w}")
    }
    if o.verbose && !r.stages_ms.is_empty() {
        let parts: Vec<_> = r
            .stages_ms
            .iter()
            .map(|(k, ms)| format!("{k} {:.1} 秒", *ms as f64 / 1000.))
            .collect();
        println!("  各部分耗时  {}", parts.join("、"))
    }
    match r.planned {
        Some(0) => println!("  没有可清理的项目，清理计划是空的。"),
        Some(n) => println!(
            "  已写出清理计划（{n} 项）。先运行 diskscan --apply 计划文件 --dry-run 预演，再去掉 --dry-run 逐项确认。"
        ),
        None if !actions.is_empty() => {
            println!("  要清理，运行 diskscan --plan plan.json 生成计划，再用 --apply 执行。")
        }
        None => {}
    }
    if let Some(p) = o.json.as_deref().filter(|p| *p != Path::new("-")) {
        println!("  JSON 已写入 {}", p.display())
    }
}

pub fn finish(
    s: Scan,
    cover: Option<Cover>,
    elapsed_ms: u64,
    planned: Option<usize>,
) -> Result<i32> {
    let space = crate::sys::space(&s.locs.drive);
    let r = Report {
        tool: "diskscan-windows",
        version: env!("CARGO_PKG_VERSION"),
        generated: s.now,
        drive: &s.locs.drive,
        total: space.map(|v| v.0),
        free: space.map(|v| v.1),
        admin: s.admin,
        elapsed_ms,
        findings: &s.findings,
        cover: cover.as_ref(),
        warnings: &s.warnings,
        planned,
        stages_ms: &s.stages,
    };
    let stdout = s.opt.json.as_deref() == Some(Path::new("-"));
    if stdout {
        println!("{}", serde_json::to_string(&r)?);
    } else {
        if let Some(p) = &s.opt.json {
            plan::create(p, &serde_json::to_vec_pretty(&r)?)?;
        }
        display(&s, &r, cover.as_ref());
    }
    Ok(0)
}

pub fn check_outputs(paths: &[&PathBuf]) -> Result<()> {
    for p in paths {
        if p.as_os_str() == "-" {
            continue;
        }
        anyhow::ensure!(!p.exists(), "输出已存在 {}，请另选文件名", p.display());
        let dir = p
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        anyhow::ensure!(dir.is_dir(), "输出目录不存在 {}", dir.display());
    }
    Ok(())
}
