mod build;
mod cli;
mod cover;
mod locs;
mod model;
mod plan;
mod report;
mod rules;
mod sys;
mod walk;

use anyhow::Result;
use cli::{Mode, Options};
use std::time::Instant;

pub const MB: u64 = 1024 * 1024;
pub const GB: u64 = 1024 * MB;

fn main() {
    // Deep folder trees (node_modules) recurse far; give the work a generous stack.
    let worker = std::thread::Builder::new()
        .stack_size(64 * MB as usize)
        .spawn(|| run(std::env::args().skip(1).collect()));
    let code = match worker.map(|h| h.join()) {
        Ok(Ok(Ok(code))) => code,
        Ok(Ok(Err(e))) => {
            eprintln!("diskscan  {e:#}");
            2
        }
        _ => 3,
    };
    std::process::exit(code)
}

fn run(args: Vec<String>) -> Result<i32> {
    let opt = Options::parse(args)?;
    match &opt.mode {
        Mode::Help => {
            print!("{}", cli::HELP);
            return Ok(0);
        }
        Mode::Version => {
            println!("diskscan {} (Rust, Windows)", env!("CARGO_PKG_VERSION"));
            return Ok(0);
        }
        Mode::Apply(path) => {
            let locs = locs::Locs::from_env()?;
            return plan::apply(&opt, path, &locs);
        }
        Mode::Scan => {}
    }
    let outputs: Vec<_> = opt.json.iter().chain(opt.plan.iter()).collect();
    report::check_outputs(&outputs)?;
    let start = Instant::now();
    let mut s = model::Scan::new(opt.clone(), locs::Locs::from_env()?);
    s.admin = sys::is_admin();
    s.procs = sys::processes();
    if s.procs.is_none() {
        s.warn("无法读取进程列表，和运行中程序有关的缓存不会进入清理计划")
    }
    if !s.admin {
        s.warn("未以管理员身份运行：Windows 临时文件夹、系统转储等位置可能无法检查")
    }
    type Step = fn(&mut model::Scan);
    let steps: [(&str, &str, Step); 6] = [
        ("temp", "检查临时文件", rules::temp),
        ("crash", "检查崩溃转储", rules::crash),
        ("cache", "检查缓存", rules::cache),
        ("build", "查找构建产物", build::builds),
        ("downloads", "检查下载目录", rules::downloads),
        ("system", "检查系统组件", rules::system),
    ];
    // The whole-drive walk goes first so the other parts can reuse its directory sizes.
    let cover_wanted = s.opt.wants("cover");
    let mut steps: Vec<(&str, &str, Step)> = steps.into();
    if cover_wanted {
        steps.insert(0, ("cover", "统计全盘占用", cover::measure));
    }
    for (key, label, step) in steps {
        if key == "cover" || s.opt.wants(key) {
            s.log(&format!("{label}…"));
            let t = Instant::now();
            step(&mut s);
            s.stages.push((key.into(), t.elapsed().as_millis() as u64))
        }
    }
    let cover = cover_wanted.then(|| cover::run(&s));
    let planned = match &s.opt.plan {
        Some(p) => Some(plan::write(&s, p)?),
        None => None,
    };
    let elapsed = start.elapsed().as_millis() as u64;
    report::finish(s, cover, elapsed, planned)
}
