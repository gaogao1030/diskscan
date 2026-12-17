use crate::{
    MB, archive, duplicates,
    model::*,
    projects, storage,
    system::{Snapshot, temp_root},
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::CString,
    fs,
    io::{self, BufRead, Read, Write},
    os::fd::AsRawFd,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Plan {
    version: u8,
    created: i64,
    owner: u32,
    home: PathBuf,
    items: Vec<Item>,
}
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Item {
    title: String,
    reason: String,
    action: Action,
    stamps: Vec<String>,
    #[serde(default)]
    guards: Vec<projects::Guard>,
    auto: bool,
}

fn related(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}
fn protected(action: &Action) -> Vec<PathBuf> {
    let mut paths: Vec<_> = action.keep.iter().cloned().collect();
    if action.kind == Kind::Archive {
        paths.extend(action.targets.iter().filter_map(|p| archive::folder(p)))
    }
    paths
}
pub fn resolve(findings: &mut [Finding]) {
    let keep: Vec<_> = findings
        .iter()
        .filter_map(|f| f.action.as_ref())
        .flat_map(protected)
        .collect();
    let mut reserved = Vec::<PathBuf>::new();
    // Prefer a verified duplicate decision to a generic large-download recommendation.
    let mut order: Vec<_> = (0..findings.len()).collect();
    order.sort_by_key(|&i| match findings[i].action.as_ref().map(|a| &a.kind) {
        Some(Kind::Duplicate) => 0,
        Some(Kind::Archive) => 1,
        _ => 2,
    });
    for i in order {
        let f = &mut findings[i];
        let Some(a) = &f.action else { continue };
        if a.targets.is_empty()
            || a.targets
                .iter()
                .any(|p| keep.iter().chain(&reserved).any(|q| related(p, q)))
        {
            f.block("与保留项或另一处清理目标重叠，已排除");
            continue;
        }
        reserved.extend(a.targets.iter().cloned());
    }
}
fn stamp(root: &Path) -> Result<String> {
    let meta = root.symlink_metadata()?;
    ensure!(
        root.is_absolute()
            && root.canonicalize()? == root
            && meta.uid() == uid()
            && (meta.is_file() || meta.is_dir()),
        "路径、所有者或文件类型不符"
    );
    let mut stack = vec![root.to_owned()];
    let mut h = Sha256::new();
    while let Some(p) = stack.pop() {
        let m = p.symlink_metadata()?;
        ensure!(
            m.dev() == meta.dev() && !dataless(&m) && m.uid() == uid(),
            "存在跨卷、云端或其他用户的条目"
        );
        ensure!(
            !matches!(name(&p), ".git" | ".hg" | ".svn")
                && !suffix(name(&p), &[".photoslibrary", ".musiclibrary", ".fcpbundle"]),
            "存在仓库或受保护资料库"
        );
        ensure!(m.is_dir() || m.is_file() || m.is_symlink(), "存在特殊文件");
        let bytes = p.as_os_str().as_bytes();
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(bytes);
        for n in [
            m.dev(),
            m.ino(),
            m.mode() as u64,
            m.len(),
            m.nlink(),
            m.mtime() as u64,
            m.mtime_nsec() as u64,
            m.ctime() as u64,
            m.ctime_nsec() as u64,
        ] {
            h.update(n.to_le_bytes())
        }
        if m.is_dir() {
            let mut kids = fs::read_dir(&p)?
                .map(|e| e.map(|v| v.path()))
                .collect::<io::Result<Vec<_>>>()?;
            kids.sort();
            stack.extend(kids);
        }
    }
    Ok(format!("{:x}", h.finalize()))
}
pub fn judged_by_age(a: &Action) -> bool {
    matches!(a.kind, Kind::Download | Kind::Temporary)
}
pub fn stamps(a: &Action) -> Result<Vec<String>> {
    a.targets
        .iter()
        .chain(a.keep.iter())
        .map(|p| stamp(p))
        .collect()
}
fn allowed(home: &Path, a: &Action, tmp: Option<&Path>) -> bool {
    if a.targets.is_empty() || (a.kind == Kind::Duplicate) != a.keep.is_some() {
        return false;
    }
    if a.kind == Kind::Duplicate
        && !a.keep.as_ref().is_some_and(|p| {
            p.starts_with(home) && p.is_file() && duplicates::keep_allowed(home, p)
        })
    {
        return false;
    }
    a.targets.iter().all(|p| {
        if !p.is_absolute()
            || crate::inspect::protected(p)
            || p == home
            || p.parent().is_none()
            || p.starts_with(home.join(".Trash"))
            || p.starts_with(home.join(".cache/diskscan"))
        {
            return false;
        }
        match a.kind {
            Kind::Cache => storage::cache_allowed(home, p) && real_dir(p),
            Kind::Build => {
                p.starts_with(home)
                    && real_dir(p)
                    && projects::build_allowed(p)
                    && projects::untracked(p)
            }
            Kind::Temporary => {
                tmp.is_some_and(|t| p.parent() == Some(t))
                    && !name(p).starts_with("com.apple.")
                    && name(p) != "TemporaryItems"
            }
            Kind::Download => storage::download_file(home, p),
            Kind::Archive => {
                duplicates::personal(home, p) && archive::folder(p).is_some() && p.is_file()
            }
            Kind::Duplicate => duplicates::personal(home, p) && p.is_file(),
            Kind::Job => {
                p.ends_with("tmp")
                    && p.parent().is_some_and(|job| {
                        job.parent() == Some(home.join(".claude/jobs").as_path())
                            && storage::finished(job)
                    })
            }
            Kind::CodeSign => tmp.is_some_and(|t| {
                p.parent().is_some_and(|base| {
                    name(base).ends_with(".code_sign_clone")
                        && base.parent() == Some(t.with_file_name("X").as_path())
                })
            }),
        }
    })
}
fn auto_ok(home: &Path, a: &Action) -> bool {
    a.kind == Kind::Cache && a.targets.len() == 1 && storage::auto_cache(home, &a.targets[0])
}
fn recheck(home: &Path, item: &Item, snap: &Snapshot, tmp: Option<&Path>) -> Result<()> {
    ensure!(snap.reliable, "进程占用检查失败");
    let a = &item.action;
    ensure!(allowed(home, a, tmp), "目标范围或 Git 状态不再符合规则");
    if a.kind == Kind::Build {
        ensure!(
            !item.guards.is_empty() && item.guards.iter().all(|g| g.valid(snap)),
            "工作区提交、合并关系、源码状态或占用已变化，请重新扫描"
        );
    }
    ensure!(!item.auto || auto_ok(home, a), "不在自动处理白名单");
    for p in &a.targets {
        ensure!(!snap.busy(p), "路径正在使用");
        if a.kind == Kind::Cache {
            ensure!(!storage::cache_tool_running(p, snap), "相应工具正在运行")
        }
    }
    if a.kind == Kind::Archive {
        for p in &a.targets {
            archive::verify(p)?;
        }
    }
    if let Some(keep) = &a.keep {
        let expected = duplicates::fresh(keep)?;
        for p in &a.targets {
            ensure!(duplicates::fresh(p)? == expected, "保留文件和副本内容不同");
        }
    }
    ensure!(stamps(a)? == item.stamps, "文件身份或目录内容已变化");
    Ok(())
}
fn check_overlap(items: &[Item]) -> Result<()> {
    let keep: Vec<_> = items.iter().flat_map(|i| protected(&i.action)).collect();
    let mut targets = BTreeSet::<PathBuf>::new();
    for p in items.iter().flat_map(|i| i.action.targets.iter()) {
        ensure!(
            !keep.iter().any(|k| related(k, p))
                && !p.ancestors().any(|q| targets.contains(q))
                && !targets
                    .range(p.clone()..)
                    .next()
                    .is_some_and(|q| q.starts_with(p)),
            "清理计划有重复或相互依赖的路径"
        );
        targets.insert(p.clone());
    }
    Ok(())
}
pub fn export(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)
        .with_context(|| format!("无法写入 {}，不会覆盖已有文件", path.display()))?;
    Ok(())
}
fn render(exe: &Path, plan: &Plan) -> Result<String> {
    let path = exe
        .to_str()
        .context("程序路径不是 UTF-8")?
        .replace('\'', "'\\''");
    let payload = serde_json::to_string(plan)?;
    let digest = format!("{:x}", Sha256::digest(payload.as_bytes()));
    Ok(format!(
        "#!/bin/bash\n# diskscan 清理计划。用 --dry-run 复核，--yes 仅自动移动白名单缓存。\nset -eu\nexec '{path}' --apply-plan {digest} \"$@\" <<'DISKSCAN_JSON'\n{payload}\nDISKSCAN_JSON\n"
    ))
}
pub fn generate(s: &mut Scan, path: &Path) -> Result<usize> {
    let tmp = temp_root();
    let mut items = vec![];
    for f in &mut s.findings {
        let Some(a) = f.action.clone() else { continue };
        if !s.snap.reliable || !allowed(&s.opt.home, &a, tmp.as_deref()) {
            f.block("未通过清理计划范围校验");
            continue;
        }
        if a.kind == Kind::Build
            && (f.guards.is_empty() || !f.guards.iter().all(|g| g.valid(&s.snap)))
        {
            f.block("工作区发生变化，已取消本组构建清理");
            continue;
        }
        let Ok(stamps) = stamps(&a) else {
            f.block("无法安全记录目录或含受保护项目");
            continue;
        };
        if judged_by_age(&a) && f.judged.as_ref() != Some(&stamps) {
            f.block("判定之后文件已变化，请重新扫描");
            continue;
        }
        let auto = f.risk == Safe && auto_ok(&s.opt.home, &a);
        items.push(Item {
            title: f.title.clone(),
            reason: f.reason.clone(),
            action: a,
            stamps,
            guards: f.guards.clone(),
            auto,
        })
    }
    items.sort_by_key(|i| !i.auto);
    check_overlap(&items)?;
    let n = items.len();
    let plan = Plan {
        version: 2,
        created: s.now,
        owner: uid(),
        home: s.opt.home.clone(),
        items,
    };
    let script = render(&std::env::current_exe()?, &plan)?;
    ensure!(script.len() < 64 * MB as usize, "计划过大，请缩小扫描范围");
    export(path, script.as_bytes(), 0o700)?;
    Ok(n)
}
fn open_dir(p: &Path) -> Result<fs::File> {
    Ok(fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW_ANY | libc::O_DIRECTORY)
        .open(p)?)
}
fn move_to_trash(home: &Path, p: &Path, expected: &str) -> Result<PathBuf> {
    let trash = home.join(".Trash");
    let base = p.parent().context("缺少父目录")?;
    let src = open_dir(base)?;
    let dst = open_dir(&trash)?;
    let tm = dst.metadata()?;
    ensure!(
        tm.uid() == uid() && tm.mode() & 0o022 == 0 && tm.dev() == src.metadata()?.dev(),
        "废纸篓权限或卷不符"
    );
    let leaf = CString::new(name(p))?;
    ensure!(!name(p).is_empty(), "无效文件名");
    ensure!(stamp(p)? == expected, "移动前文件已变化");
    let src_meta = src.metadata()?;
    let check = base.symlink_metadata()?;
    ensure!(
        (src_meta.dev(), src_meta.ino()) == (check.dev(), check.ino()),
        "父目录发生变化"
    );
    for n in 0..100 {
        let target = if n == 0 {
            name(p).to_owned()
        } else {
            format!("diskscan-{}-{n}-{}", std::process::id(), name(p))
        };
        let key = CString::new(target.as_str())?;
        // SAFETY: pinned source/destination directories and NUL-terminated single names.
        // RENAME_EXCL forbids replacing existing trash, including symlinks.
        let r = unsafe {
            libc::renameatx_np(
                src.as_raw_fd(),
                leaf.as_ptr(),
                dst.as_raw_fd(),
                key.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        if r == 0 {
            return Ok(trash.join(target));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error.into());
        }
    }
    bail!("废纸篓存在过多同名项目")
}
fn ask() -> Result<bool> {
    io::stdout().flush()?;
    let mut tty = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")?;
    write!(tty, "移动上面列出的目标到废纸篓？[y/N] ")?;
    tty.flush()?;
    let mut line = String::new();
    io::BufReader::new(tty).read_line(&mut line)?;
    Ok(line.trim().eq_ignore_ascii_case("y"))
}
fn parse_plan(home: &Path, payload: &str, hash: &str, now: i64) -> Result<Plan> {
    ensure!(
        hash == format!("{:x}", Sha256::digest(payload.as_bytes())),
        "计划校验失败，请重新生成"
    );
    let plan: Plan = serde_json::from_str(payload)?;
    ensure!(
        plan.version == 2 && plan.owner == uid() && plan.home == home,
        "计划版本、用户或家目录不符，请用当前版本重新生成"
    );
    ensure!(
        (0..=86400).contains(&now.saturating_sub(plan.created)),
        "计划已过期或时间异常，请重新扫描"
    );
    check_overlap(&plan.items)?;
    Ok(plan)
}
pub fn apply(home: &Path, args: &[String]) -> Result<()> {
    let hash = args.first().context("缺少计划校验值")?;
    let flags = &args[1..];
    ensure!(
        flags
            .iter()
            .all(|s| matches!(s.as_str(), "--yes" | "--dry-run")),
        "清理脚本只接受 --yes 和 --dry-run"
    );
    let dry = flags.iter().any(|v| v == "--dry-run");
    let yes = flags.iter().any(|v| v == "--yes");
    ensure!(uid() != 0, "拒绝使用 root 执行清理");
    let mut text = String::new();
    io::stdin().take(64 * MB + 1).read_to_string(&mut text)?;
    ensure!(text.len() <= 64 * MB as usize, "计划过大");
    let plan = parse_plan(
        home,
        text.trim_end_matches('\n'),
        hash,
        chrono::Local::now().timestamp(),
    )?;
    let tmp = temp_root();
    let mut moved = 0;
    let mut failed = 0;
    let preview = dry.then(Snapshot::load);
    for (idx, item) in plan.items.iter().enumerate() {
        println!(
            "\n[{}/{}] {}  {}",
            idx + 1,
            plan.items.len(),
            clean(&item.title),
            clean(&item.reason)
        );
        if let Some(p) = &item.action.keep {
            println!("  保留 {}", clean(&p.display().to_string()))
        }
        for p in &item.action.targets {
            println!("  待移动 {}", clean(&p.display().to_string()))
        }
        if !(dry || yes && item.auto && auto_ok(home, &item.action) || ask()?) {
            continue;
        }
        let fresh;
        let snap = if let Some(v) = preview.as_ref() {
            v
        } else {
            fresh = Snapshot::load();
            &fresh
        };
        if let Err(e) = recheck(home, item, snap, tmp.as_deref()) {
            eprintln!("  跳过，{}", clean(&e.to_string()));
            failed += 1;
            continue;
        }
        if dry {
            println!("  复核通过，仅预览");
            continue;
        }
        for (p, stamp) in item.action.targets.iter().zip(&item.stamps) {
            match move_to_trash(home, p, stamp) {
                Ok(dst) => {
                    println!("  已移到 {}", clean(&dst.display().to_string()));
                    moved += 1
                }
                Err(err) => {
                    eprintln!("  移动失败，{}", clean(&err.to_string()));
                    failed += 1;
                    break;
                }
            }
        }
    }
    println!("共移动 {moved} 个目标，废纸篓清空前不会释放相应空间。");
    ensure!(failed == 0, "{failed} 项未通过复核或执行失败");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nested_change_invalidates() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().canonicalize().unwrap();
        let sub = p.join("deep");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("x"), "old").unwrap();
        let old = stamp(&p).unwrap();
        fs::write(sub.join("x"), "changed").unwrap();
        assert_ne!(old, stamp(&p).unwrap());
        fs::create_dir(sub.join(".git")).unwrap();
        assert!(stamp(&p).is_err())
    }
    #[test]
    fn no_overwrite_no_symlinks() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().canonicalize().unwrap();
        let trash = home.join(".Trash");
        fs::create_dir(&trash).unwrap();
        fs::set_permissions(&trash, fs::Permissions::from_mode(0o700)).unwrap();
        let p = home.join("foo");
        fs::write(&p, b"new").unwrap();
        fs::write(trash.join("foo"), b"old").unwrap();
        let dst = move_to_trash(&home, &p, &stamp(&p).unwrap()).unwrap();
        assert_eq!(fs::read(dst).unwrap(), b"new");
        assert_eq!(fs::read(trash.join("foo")).unwrap(), b"old");
        std::os::unix::fs::symlink(trash.join("foo"), &p).unwrap();
        assert!(stamp(&p).is_err())
    }
    #[test]
    fn plan_matches_the_file_that_was_judged() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().canonicalize().unwrap();
        fs::create_dir(home.join("Downloads")).unwrap();
        let (same, swapped) = (home.join("Downloads/a.mov"), home.join("Downloads/b.mov"));
        for p in [&same, &swapped] {
            fs::write(p, vec![7u8; 4096]).unwrap()
        }
        let opt =
            crate::cli::Options::parse(home.clone(), vec!["--script".into(), "x".into()]).unwrap();
        let mut s = Scan::new(opt);
        s.snap.reliable = true;
        for p in [&same, &swapped] {
            s.add(
                Finding::new("downloads", "old", 4096, Review, "", vec![p.clone()])
                    .trash(Kind::Download),
            )
        }
        assert!(s.findings.iter().all(|f| f.judged.is_some()));
        // Replaced by a different file after the age rule accepted it.
        fs::remove_file(&swapped).unwrap();
        fs::write(&swapped, b"fresh").unwrap();
        let n = generate(&mut s, &home.join("plan.sh")).unwrap();
        assert_eq!(n, 1);
        assert!(s.findings[0].action.is_some());
        assert!(s.findings[1].action.is_none());
        assert!(s.findings[1].reason.contains("判定之后文件已变化"));
    }
    #[test]
    fn anchor_is_protected() {
        let f = |p: &str| {
            Finding::new("downloads", "download", 1, Review, "", vec![p.into()])
                .trash(Kind::Download)
        };
        let mut dup = f("/a");
        dup.action.as_mut().unwrap().kind = Kind::Duplicate;
        dup.action.as_mut().unwrap().keep = Some("/b".into());
        let mut fs = [f("/b"), f("/a"), dup];
        resolve(&mut fs);
        assert!(fs[0].action.is_none() && fs[1].action.is_none() && fs[2].action.is_some())
    }
    #[test]
    fn script_quotes_data_and_expires() {
        let plan = Plan {
            version: 2,
            owner: uid(),
            home: "/Users/test".into(),
            created: 100,
            items: vec![Item {
                title: "\nDISKSCAN_JSON\n$(echo x)".into(),
                reason: "a\nb".into(),
                auto: false,
                action: Action {
                    kind: Kind::Download,
                    targets: vec!["/tmp/test".into()],
                    keep: None,
                },
                stamps: vec![],
                guards: vec![],
            }],
        };
        let script = render(Path::new("/a'b"), &plan).unwrap();
        assert_eq!(script.lines().filter(|x| *x == "DISKSCAN_JSON").count(), 1);
        let payload = serde_json::to_string(&plan).unwrap();
        let h = format!("{:x}", Sha256::digest(&payload));
        assert!(parse_plan(&plan.home, &payload, &h, 111).is_ok());
        assert!(parse_plan(&plan.home, &payload, &h, 100000).is_err());
        assert!(parse_plan(&plan.home, &payload, "bad", 100).is_err())
    }
}
