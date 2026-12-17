mod apps;
mod archive;
mod cleanup;
mod cli;
mod darwin;
mod duplicates;
mod inspect;
mod model;
mod prefetch;
mod projects;
mod report;
mod runtime;
mod scanner;
mod storage;
mod system;

use anyhow::{Context, Result, ensure};
use model::Scan;
use std::{
    path::{Path, PathBuf},
    time::Instant,
};
pub const MB: u64 = 1024 * 1024;
pub const GB: u64 = 1024 * MB;

fn run(args: Vec<String>) -> Result<()> {
    if args.iter().any(|s| matches!(s.as_str(), "--help" | "-h")) {
        print!("{}", cli::HELP);
        return Ok(());
    }
    if args
        .iter()
        .any(|s| matches!(s.as_str(), "--version" | "-V"))
    {
        println!("diskscan {} (Rust, macOS)", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let home = PathBuf::from(std::env::var_os("HOME").context("无法读取 HOME")?).canonicalize()?;
    ensure!(home.is_dir() && home.parent().is_some(), "无效家目录");
    if args.first().is_some_and(|s| s == "--apply-plan") {
        return cleanup::apply(&home, &args[1..]);
    }
    let opt = cli::Options::parse(home, args)?;
    ensure!(
        opt.script.as_deref() != Some(Path::new("-")),
        "--script 需要文件路径，不能写到标准输出"
    );
    // Check outputs before scanning, so a bad path does not cost a full scan.
    for p in opt.json.iter().chain(opt.script.iter()) {
        if p.as_os_str() == "-" {
            continue;
        }
        ensure!(!p.try_exists()?, "输出已存在 {}，请另选文件名", p.display());
        let dir = p
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        ensure!(dir.is_dir(), "输出目录不存在 {}", dir.display())
    }
    let start = Instant::now();
    let previous = report::previous(&opt);
    let mut s = Scan::new(opt);
    if s.opt.wants("dup") || s.opt.wants("archive") || s.opt.wants("cover") {
        scanner::inventory(&mut s)
    }
    let t = Instant::now();
    if s.opt.sections.iter().any(|k| k != "cover") {
        s.snap = system::Snapshot::load();
        if !s.snap.reliable {
            s.warn("系统未返回完整的文件占用和进程快照，清理计划已禁用")
        }
        s.timed("snapshot", t)
    }
    if ["projects", "build", "runtime", "xcode"]
        .iter()
        .any(|k| s.opt.wants(k))
    {
        let t = Instant::now();
        let idx = projects::Index::make(&mut s);
        s.timed("index", t);
        if s.opt.wants("build") {
            let t = Instant::now();
            projects::builds(&mut s, &idx);
            s.timed("build", t)
        }
        if s.opt.wants("xcode") {
            let now = Instant::now();
            inspect::xcode(&mut s, &idx);
            s.timed("xcode", now);
        }
        if s.opt.wants("projects") {
            let t = Instant::now();
            projects::dormant(&mut s, &idx);
            s.timed("projects", t)
        }
        if s.opt.wants("runtime") {
            let t = Instant::now();
            runtime::scan(&mut s, &idx);
            s.timed("runtime", t)
        }
    }
    if s.opt.wants("apps") || s.opt.wants("downloads") {
        let t = Instant::now();
        let apps = apps::Apps::load(&s.opt.home);
        s.timed("app_index", t);
        if s.opt.wants("apps") {
            let t = Instant::now();
            apps::scan(&mut s, &apps);
            s.timed("apps", t)
        }
        if s.opt.wants("downloads") {
            let t = Instant::now();
            storage::downloads(&mut s, &apps);
            s.timed("downloads", t)
        }
    }
    type Stage = (&'static str, fn(&mut Scan));
    let stages: [Stage; 10] = [
        ("system", inspect::system),
        ("docker", inspect::docker),
        ("ai", inspect::ai),
        ("backup", inspect::backup),
        ("residue", inspect::residue),
        ("cache", storage::caches),
        ("tmp", storage::temporary),
        ("jobs", storage::jobs),
        ("dup", duplicates::scan),
        ("archive", archive::scan),
    ];
    for (key, f) in stages {
        if s.opt.wants(key) {
            let t = Instant::now();
            f(&mut s);
            s.timed(key, t)
        }
    }
    report::finish(s, previous, start)
}
fn main() {
    // libarchive converts archive member names through the active character set.
    // SAFETY: initialize it once, before any worker threads or library calls.
    unsafe {
        libc::setlocale(libc::LC_CTYPE, c"UTF-8".as_ptr());
    }
    // A closed stdout pipe is a normal CLI termination, including when piped to head.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    if let Err(e) = run(std::env::args().skip(1).collect()) {
        eprintln!("diskscan  {}", model::clean(&format!("{e:#}")));
        std::process::exit(2)
    }
}
