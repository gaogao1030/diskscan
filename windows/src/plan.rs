// Cleanup plans: written after a scan, re-validated item by item before anything is removed.
use crate::{
    build,
    cli::Options,
    locs::Locs,
    model::*,
    rules, sys,
    walk::{linkish, walk},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, BufRead, Write},
    path::{Component, Path},
};

const TOOL: &str = "diskscan-windows";

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub tool: String,
    pub version: u32,
    pub created: i64,
    pub user: String,
    pub computer: String,
    pub locs: Locs,
    pub temp_days: i64,
    pub build_days: i64,
    pub items: Vec<Item>,
}
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Item {
    pub title: String,
    pub size: u64,
    pub risk: Risk,
    pub kind: Kind,
    pub targets: Vec<Target>,
    #[serde(default)]
    pub procs: Vec<String>,
}

fn identity() -> (String, String) {
    let get = |k: &str| std::env::var(k).unwrap_or_default();
    (get("USERNAME"), get("COMPUTERNAME"))
}
// Refuses to overwrite and creates the file in one step.
pub fn create(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("无法新建 {}，不会覆盖已有文件", path.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}
pub fn write(s: &Scan, path: &Path) -> Result<usize> {
    let (user, computer) = identity();
    let items: Vec<Item> = s
        .findings
        .iter()
        .filter(|f| f.risk != Info && !f.targets.is_empty())
        .filter_map(|f| {
            Some(Item {
                title: f.title.clone(),
                size: f.size,
                risk: f.risk,
                kind: f.kind?,
                targets: f.targets.clone(),
                procs: f.procs.clone(),
            })
        })
        .collect();
    let n = items.len();
    let plan = Plan {
        tool: TOOL.into(),
        version: 1,
        created: s.now,
        user,
        computer,
        locs: s.locs.clone(),
        temp_days: s.opt.temp_days,
        build_days: s.opt.build_days,
        items,
    };
    create(path, &serde_json::to_vec_pretty(&plan)?)?;
    Ok(n)
}

// Every folder on the way must be a real folder: a junction anywhere could redirect the removal.
fn plain_path(p: &Path) -> bool {
    p.is_absolute()
        && !p
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        && p.ancestors()
            .all(|a| fs::symlink_metadata(a).is_ok_and(|m| !linkish(&m) && (a == p || m.is_dir())))
}
fn check(plan: &Plan, item: &Item, t: &Target, now: i64) -> Result<(), &'static str> {
    let (p, l) = (&t.path, &plan.locs);
    if !plain_path(p) {
        return Err("路径不存在或含链接");
    }
    let in_scope = match item.kind {
        Kind::Temp => rules::temp_allowed(l, p),
        Kind::Crash => rules::crash_allowed(l, p),
        Kind::Cache => rules::cache_allowed(l, p).is_some(),
        Kind::Build => build::allowed(l, p),
        Kind::Download => rules::download_allowed(l, p, now),
    };
    if !in_scope {
        return Err("不再符合清理规则");
    }
    if item.kind.needs_stamp() {
        let w = walk(p, true);
        if w.incomplete {
            return Err("无法完整读取");
        }
        if t.stamp.is_none() || w.stamp != t.stamp {
            return Err("生成计划后有变化");
        }
        let days = match item.kind {
            Kind::Build => plan.build_days,
            Kind::Temp | Kind::Crash => plan.temp_days,
            _ => 0,
        };
        if (now - w.latest) / 86400 < days {
            return Err("最近有改动");
        }
    }
    Ok(())
}
// On Windows set_readonly(false) only clears the read-only attribute; nothing becomes
// writable by other users, which is what the lint guards against on Unix.
#[allow(clippy::permissions_set_readonly_false)]
fn remove(p: &Path) -> io::Result<()> {
    let m = fs::symlink_metadata(p)?;
    if linkish(&m) {
        // Remove the link itself, never what it points to.
        return fs::remove_dir(p).or_else(|_| fs::remove_file(p));
    }
    if m.is_dir() {
        return fs::remove_dir_all(p);
    }
    match fs::remove_file(p) {
        #[cfg(windows)]
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied && m.permissions().readonly() => {
            let mut perm = m.permissions();
            perm.set_readonly(false);
            fs::set_permissions(p, perm)?;
            fs::remove_file(p)
        }
        r => r,
    }
}
// Returns how many entries could not be removed.
fn execute(kind: Kind, p: &Path) -> Result<usize> {
    Ok(match kind {
        Kind::Download => {
            sys::recycle(p)?;
            0
        }
        Kind::Cache => rules::children(p)
            .iter()
            .filter(|c| remove(c).is_err())
            .count(),
        _ => usize::from(remove(p).is_err()),
    })
}
fn confirm(question: &str) -> bool {
    print!("  {question}[y/N] ");
    let _ = io::stdout().flush();
    let mut s = String::new();
    io::stdin().lock().read_line(&mut s).is_ok()
        && matches!(s.trim().to_lowercase().as_str(), "y" | "yes" | "是")
}

pub fn load(path: &Path, locs: &Locs, now: i64) -> Result<Plan> {
    let data = fs::read(path).with_context(|| format!("无法读取 {}", path.display()))?;
    let plan: Plan = serde_json::from_slice(&data).context("清理计划格式不对")?;
    ensure!(
        plan.tool == TOOL && plan.version == 1,
        "不是这个版本生成的清理计划"
    );
    ensure!(
        (0..86400).contains(&(now - plan.created)),
        "清理计划已超过 24 小时或时间不对，请重新扫描"
    );
    let (user, computer) = identity();
    ensure!(
        plan.user == user && plan.computer == computer,
        "清理计划不是当前用户在这台电脑上生成的"
    );
    ensure!(plan.locs == *locs, "系统目录和生成计划时不同，请重新扫描");
    Ok(plan)
}
pub fn apply(opt: &Options, path: &Path, locs: &Locs) -> Result<i32> {
    let now = now();
    let plan = load(path, locs, now)?;
    if plan.items.is_empty() {
        println!("清理计划里没有项目。");
        return Ok(0);
    }
    let procs = sys::processes();
    let (mut failed, mut freed) = (false, 0u64);
    let total = plan.items.len();
    for (i, item) in plan.items.iter().enumerate() {
        println!(
            "\n[{}/{total}] {}  {}  {}  {} 项",
            i + 1,
            item.risk.label(),
            item.title,
            human(item.size),
            item.targets.len()
        );
        let running: Vec<_> = item
            .procs
            .iter()
            .filter(|p| procs.as_ref().is_none_or(|s| s.contains(*p)))
            .collect();
        if !running.is_empty() {
            let names: Vec<&str> = running.iter().map(|s| s.as_str()).collect();
            println!("  跳过：相关程序正在运行或无法确认（{}）", names.join("、"));
            failed = true;
            continue;
        }
        let mut ok = vec![];
        for t in &item.targets {
            match check(&plan, item, t, now) {
                Ok(()) => ok.push(t),
                Err(why) => {
                    failed = true;
                    if opt.verbose || item.targets.len() == 1 {
                        println!("  跳过 {}：{why}", t.path.display())
                    }
                }
            }
        }
        let skipped = item.targets.len() - ok.len();
        if skipped > 0 && item.targets.len() > 1 {
            println!("  {skipped} 项复核未通过，跳过");
        }
        if ok.is_empty() {
            continue;
        }
        if opt.dry_run {
            println!("  复核通过 {} 项", ok.len());
            continue;
        }
        let go = if opt.yes {
            item.risk == Safe
        } else {
            confirm(&format!("{}这 {} 项？", item.kind.verb(), ok.len()))
        };
        if !go {
            println!(
                "  未处理{}",
                if opt.yes {
                    "（需要逐项确认的项目不会自动处理）"
                } else {
                    ""
                }
            );
            continue;
        }
        let mut errors = 0;
        for t in ok {
            let before = walk(&t.path, false).bytes;
            match execute(item.kind, &t.path) {
                Ok(0) => freed += before,
                Ok(n) => {
                    errors += n;
                    freed += before.saturating_sub(walk(&t.path, false).bytes)
                }
                Err(e) => {
                    errors += 1;
                    println!("  失败 {}：{e:#}", t.path.display())
                }
            }
        }
        if errors > 0 {
            failed = true;
            println!("  完成，{errors} 项未能处理（可能正在使用或没有权限）");
        } else {
            println!("  完成");
        }
    }
    if opt.dry_run {
        println!("\n预演结束，没有做任何改动。");
    } else {
        println!(
            "\n约腾出 {}。移到回收站的文件要清空回收站后才释放空间。",
            human(freed)
        );
    }
    Ok(i32::from(failed))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan(locs: Locs, created: i64) -> Plan {
        let (user, computer) = identity();
        Plan {
            tool: TOOL.into(),
            version: 1,
            created,
            user,
            computer,
            locs,
            temp_days: 7,
            build_days: 14,
            items: vec![],
        }
    }
    #[test]
    fn stale_foreign_or_moved_plans_are_refused() {
        let t = tempfile::tempdir().unwrap();
        let l = Locs::under(t.path());
        let save = |p: &Plan, n: &str| {
            let f = t.path().join(n);
            fs::write(&f, serde_json::to_vec(p).unwrap()).unwrap();
            f
        };
        let now = now();
        assert!(load(&save(&plan(l.clone(), now - 10), "ok"), &l, now).is_ok());
        assert!(load(&save(&plan(l.clone(), now - 90000), "old"), &l, now).is_err());
        let mut other = plan(l.clone(), now);
        other.user.push('x');
        assert!(load(&save(&other, "user"), &l, now).is_err());
        let moved = Locs::under(&t.path().join("elsewhere"));
        assert!(load(&save(&plan(moved, now), "locs"), &l, now).is_err());
        fs::write(t.path().join("extra"), br#"{"tool":"x","extra":1}"#).unwrap();
        assert!(load(&t.path().join("extra"), &l, now).is_err());
    }
    #[test]
    fn checks_scope_stamp_and_age() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let l = Locs::under(&root);
        fs::create_dir_all(&l.temp).unwrap();
        let f = l.temp.join("old.log");
        fs::write(&f, b"x").unwrap();
        let p = plan(l.clone(), now());
        let item = |kind| Item {
            title: "t".into(),
            size: 1,
            risk: Safe,
            kind,
            targets: vec![],
            procs: vec![],
        };
        let stamp = walk(&f, true).stamp;
        let target = Target {
            path: f.clone(),
            stamp: stamp.clone(),
        };
        // Fresh file: in scope and unchanged, but too recent.
        assert_eq!(
            check(&p, &item(Kind::Temp), &target, now()),
            Err("最近有改动")
        );
        assert_eq!(
            check(&p, &item(Kind::Temp), &target, now() + 8 * 86400),
            Ok(())
        );
        // Wrong rule for this path.
        assert!(check(&p, &item(Kind::Crash), &target, now() + 8 * 86400).is_err());
        // Missing or different fingerprint.
        let bare = Target {
            path: f.clone(),
            stamp: None,
        };
        assert!(check(&p, &item(Kind::Temp), &bare, now() + 8 * 86400).is_err());
        fs::write(&f, b"changed").unwrap();
        assert_eq!(
            check(&p, &item(Kind::Temp), &target, now() + 8 * 86400),
            Err("生成计划后有变化")
        );
        let outside = Target {
            path: root.join("elsewhere.txt"),
            stamp,
        };
        fs::write(&outside.path, b"x").unwrap();
        assert!(check(&p, &item(Kind::Temp), &outside, now() + 8 * 86400).is_err());
    }
}
