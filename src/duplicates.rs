use crate::{MB, model::*, scanner::usage};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::{Read, Seek, SeekFrom},
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

fn identity(m: &fs::Metadata) -> String {
    format!(
        "{}:{}:{}:{}:{}:{}:{}",
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec()
    )
}
fn digest(p: &Path, key: &str, quick: bool) -> Result<([u8; 32], u64)> {
    let mut input = regular(p)?;
    let m = input.metadata()?;
    ensure!(identity(&m) == key, "核对前文件已变化");
    let mut h = Sha256::new();
    let mut count = 0;
    if quick && m.len() > 131072 {
        let mut buf = [0; 65536];
        input.read_exact(&mut buf)?;
        h.update(buf);
        input.seek(SeekFrom::End(-65536))?;
        input.read_exact(&mut buf)?;
        h.update(buf);
        count = 131072;
    } else {
        let mut buf = vec![0; MB as usize];
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            count += n as u64;
            ensure!(count <= m.len(), "核对期间文件增长");
            h.update(&buf[..n]);
        }
        ensure!(count == m.len(), "核对期间文件缩短");
    }
    ensure!(
        identity(&input.metadata()?) == key && identity(&p.symlink_metadata()?) == key,
        "核对期间文件已变化"
    );
    Ok((h.finalize().into(), count))
}
pub fn fresh(p: &Path) -> Result<[u8; 32]> {
    Ok(digest(p, &identity(&p.symlink_metadata()?), false)?.0)
}
fn open_cache(home: &Path) -> Result<Connection> {
    let dir = home.join(".cache/diskscan");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    ensure!(
        dir.canonicalize()? == dir
            && dir.metadata()?.uid() == uid()
            && dir.metadata()?.mode() & 0o022 == 0,
        "缓存目录权限不安全"
    );
    let p = dir.join("hashes-v1.sqlite3");
    if p.symlink_metadata().is_ok() {
        let m = p.symlink_metadata()?;
        ensure!(
            m.is_file() && m.uid() == uid() && m.nlink() == 1,
            "无效缓存文件"
        )
    } else {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&p)?;
    }
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
    let c = Connection::open(p)?;
    c.busy_timeout(std::time::Duration::from_millis(1200))?;
    c.execute_batch("PRAGMA trusted_schema=OFF; CREATE TABLE IF NOT EXISTS hashes(id TEXT PRIMARY KEY, digest BLOB NOT NULL, seen INTEGER NOT NULL) WITHOUT ROWID;")?;
    Ok(c)
}
#[derive(Clone)]
struct Candidate {
    path: PathBuf,
    id: String,
    len: u64,
}
type Hashed = ([u8; 32], Candidate);
fn batch(
    scan: &mut Scan,
    db: Option<&Connection>,
    files: Vec<Candidate>,
    quick: bool,
) -> Vec<Hashed> {
    let mut out = vec![];
    let mut work = vec![];
    let stage = if quick { "q" } else { "f" };
    let mut query = db.and_then(|c| {
        c.prepare_cached("SELECT digest FROM hashes WHERE id=?")
            .ok()
    });
    for f in files {
        let hash = if !scan.opt.full {
            query
                .as_mut()
                .and_then(|q| {
                    q.query_row([format!("{stage}{}", f.id)], |r| r.get::<_, Vec<u8>>(0))
                        .optional()
                        .ok()
                        .flatten()
                })
                .and_then(|v| v.try_into().ok())
        } else {
            None
        };
        if let Some(h) = hash {
            out.push((h, f));
            scan.metrics.cache_hits += 1
        } else {
            work.push(f)
        }
    }
    drop(query);
    let cursor = AtomicUsize::new(0);
    let results = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..scan.opt.threads.min(work.len()) {
            scope.spawn(|| {
                while let Some(f) = work.get(cursor.fetch_add(1, Ordering::Relaxed)) {
                    let hit = digest(&f.path, &f.id, quick).ok();
                    results.lock().unwrap().push((f, hit));
                }
            });
        }
    });
    let tx = db.and_then(|c| c.unchecked_transaction().ok());
    let mut write_failed = db.is_some() && tx.is_none();
    let mut stmt = tx.as_ref().and_then(|c| {
        c.prepare_cached("INSERT OR REPLACE INTO hashes(id,digest,seen) VALUES (?,?,?)")
            .ok()
    });
    for (f, item) in results.into_inner().unwrap() {
        if let Some((hash, bytes)) = item {
            scan.metrics.bytes_hashed += bytes;
            if let Some(q) = stmt.as_mut() {
                write_failed |= q
                    .execute(params![
                        format!("{stage}{}", f.id),
                        hash.as_slice(),
                        scan.now
                    ])
                    .is_err();
            }
            out.push((hash, f.clone()));
        } else {
            scan.metrics.hash_errors += 1;
        }
    }
    drop(stmt);
    if let Some(tx) = tx {
        let _ = tx.execute("DELETE FROM hashes WHERE seen<?", [scan.now - 90 * 86400]);
        write_failed |= tx.commit().is_err();
    }
    if write_failed {
        scan.warn("指纹缓存写入不完整，本次结果仍可使用")
    }
    out
}

#[derive(PartialEq, Eq, Debug, Copy, Clone)]
enum Area {
    Personal,
    Photo,
    Managed,
    Other,
}
const MANAGED: [&str; 29] = [
    "node_modules",
    "site-packages",
    "vendor",
    ".git",
    "target",
    ".venv",
    "venv",
    "DerivedData",
    "build",
    "dist",
    ".cache",
    ".cargo",
    ".npm",
    ".nvm",
    ".bun",
    "pnpm",
    "miniconda3",
    "anaconda3",
    "miniforge3",
    ".rustup",
    ".local",
    ".codex",
    ".claude",
    ".gradle",
    ".rbenv",
    ".pyenv",
    ".next",
    "Library",
    "bower_components",
];
fn area(home: &Path, p: &Path) -> Area {
    if crate::inspect::protected(p) {
        return Area::Managed;
    }
    if photo_original(home, p) {
        return Area::Photo;
    }
    let low = p.to_string_lossy().to_lowercase();
    // Other library content (derivatives, shared or system-managed libraries such as
    // ~/Library/Photos/Libraries/Syndication.photoslibrary) is neither moved nor kept.
    if low.contains(".photoslibrary/") {
        return Area::Managed;
    }
    if p.ancestors().any(|a| {
        MANAGED.contains(&name(a))
            || suffix(
                &name(a).to_lowercase(),
                &[
                    ".app",
                    ".bundle",
                    ".framework",
                    ".musiclibrary",
                    ".imovielibrary",
                    ".fcpbundle",
                    ".vmwarevm",
                    ".pvm",
                    ".utm",
                    ".sparsebundle",
                    ".xcodeproj",
                    ".tvlibrary",
                ],
            )
            || name(a).starts_with("DerivedData")
    }) || suffix(
        &low,
        &[
            ".ibd", ".sqlite", ".sqlite3", ".db", ".ldb", ".wal", ".shm", ".bin", ".idx", ".pack",
            ".parquet", "-wal", "-shm",
        ],
    ) {
        return Area::Managed;
    }
    if ![
        "Downloads",
        "Desktop",
        "Documents",
        "Movies",
        "Music",
        "Pictures",
    ]
    .iter()
    .any(|d| p.starts_with(home.join(d)))
    {
        return Area::Other;
    }
    if p.ancestors().skip(1).take_while(|a| *a != home).any(|a| {
        name(a).starts_with('.')
            || [
                ".git",
                "Cargo.toml",
                "package.json",
                "pyproject.toml",
                "go.mod",
                "Gemfile",
                "pom.xml",
                "CMakeLists.txt",
            ]
            .iter()
            .any(|n| !matches!(a.join(n).symlink_metadata(), Err(e) if e.kind()==std::io::ErrorKind::NotFound))
    }) {
        return Area::Other;
    }
    Area::Personal
}
pub fn personal(home: &Path, p: &Path) -> bool {
    area(home, p) == Area::Personal
}
// Copies cloned from one another share blocks only among themselves, so each reports no
// private bytes. When every member of such a clone group is a target, moving them all frees
// one copy. Groups that include a kept file, or members with private blocks, add nothing.
fn clone_bonus(all: &[PathBuf], targets: &[PathBuf]) -> u64 {
    let mut groups = HashMap::<(u64, u64), (usize, usize, bool, u64)>::new();
    for p in all {
        let Ok(m) = p.symlink_metadata() else {
            continue;
        };
        let Some(id) = crate::darwin::clone_id(p) else {
            continue;
        };
        let g = groups.entry((m.dev(), id)).or_insert((0, 0, true, 0));
        g.0 += 1;
        if targets.contains(p) {
            g.1 += 1;
            g.2 &= crate::darwin::private_bytes(p) == Some(0);
            g.3 = g.3.max(m.blocks() * 512);
        }
    }
    groups
        .values()
        .filter(|(members, targeted, unshared, _)| *members > 1 && members == targeted && *unshared)
        .map(|g| g.3)
        .sum()
}
// Originals inside a Photos library in ~/Pictures. Only these may stand in for a personal copy.
fn photo_original(home: &Path, p: &Path) -> bool {
    let Ok(rel) = p.strip_prefix(home.join("Pictures")) else {
        return false;
    };
    let mut parts = rel.components().map(|c| c.as_os_str().to_string_lossy());
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(lib), Some(sub), Some(_))
            if lib.to_lowercase().ends_with(".photoslibrary")
                && matches!(sub.as_ref(), "originals" | "Masters")
    )
}
// What a duplicate plan may keep: a personal copy or a Photos original.
pub fn keep_allowed(home: &Path, p: &Path) -> bool {
    matches!(area(home, p), Area::Personal | Area::Photo)
}
fn score(p: &Path) -> (usize, i64, &Path) {
    let s = p.to_string_lossy().to_lowercase();
    let n = [
        "副本",
        " copy",
        "(1)",
        "(2)",
        "backup",
        ".bak",
        "_old",
        "/downloads/",
        "/output/",
        "/archive/",
    ]
    .iter()
    .filter(|w| s.contains(*w))
    .count();
    (n, modified(p), p)
}
pub fn scan(scan: &mut Scan) {
    let groups = std::mem::take(&mut scan.inv.big);
    let mut files = vec![];
    let mut aliases = HashMap::<String, Vec<Candidate>>::new();
    let mut shared = 0;
    for (len, paths) in groups.into_iter().filter(|(_, v)| v.len() > 1) {
        let mut streams = HashMap::<(u64, u64), String>::new();
        let start = files.len();
        for path in paths {
            match path.symlink_metadata() {
                Ok(m) if m.is_file() && m.len() == len && !dataless(&m) => {
                    scan.metrics.hash_candidates += 1;
                    let file = Candidate {
                        path,
                        id: identity(&m),
                        len,
                    };
                    if let Some(id) = crate::darwin::clone_id(&file.path) {
                        let key = (m.dev(), id);
                        if let Some(first) = streams.get(&key) {
                            aliases.entry(first.clone()).or_default().push(file);
                            scan.metrics.clone_hits += 1;
                            continue;
                        }
                        streams.insert(key, file.id.clone());
                    }
                    files.push(file)
                }
                _ => scan.metrics.hash_errors += 1,
            }
        }
        if files.len() == start + 1 {
            let f = files.pop().unwrap();
            if aliases.remove(&f.id).is_some() {
                shared += 1;
            }
        }
    }
    scan.log(format!(
        "{} 个同尺寸候选，复用 {} 个相同 APFS 数据流，需取样 {} 个文件…",
        scan.metrics.hash_candidates,
        scan.metrics.clone_hits,
        files.len()
    ));
    let cache = if scan.opt.cache && !files.is_empty() {
        match open_cache(&scan.opt.home) {
            Ok(c) => Some(c),
            Err(_) => {
                scan.warn("无法打开指纹缓存，继续实时校验");
                None
            }
        }
    } else {
        None
    };
    let mut quick = HashMap::<_, Vec<_>>::new();
    for (hash, f) in batch(scan, cache.as_ref(), files, true) {
        quick.entry((f.len, hash)).or_default().push(f)
    }
    let candidates = quick
        .into_values()
        .filter(|v| v.len() > 1)
        .flatten()
        .collect();
    let mut full = BTreeMap::<_, Vec<_>>::new();
    for (hash, f) in batch(scan, cache.as_ref(), candidates, false) {
        if f.path
            .symlink_metadata()
            .is_ok_and(|m| identity(&m) == f.id)
        {
            let group = full.entry((f.len, hash)).or_default();
            for sibling in aliases.remove(&f.id).unwrap_or_default() {
                if sibling
                    .path
                    .symlink_metadata()
                    .is_ok_and(|m| identity(&m) == sibling.id)
                {
                    group.push(sibling.path)
                } else {
                    scan.metrics.hash_errors += 1
                }
            }
            group.push(f.path)
        } else {
            scan.metrics.hash_errors += 1
        }
    }
    let mut managed = 0;
    let mut managed_bytes = 0;
    for ((len, _), mut paths) in full.into_iter().filter(|(_, ps)| ps.len() > 1) {
        paths.sort();
        let mut users = paths
            .iter()
            .filter(|p| personal(&scan.opt.home, p))
            .cloned()
            .collect::<Vec<_>>();
        let photos = paths
            .iter()
            .find(|p| area(&scan.opt.home, p) == Area::Photo)
            .cloned();
        let title = format!("{}  ×{}", name(&paths[0]), paths.len());
        if users.is_empty()
            && paths
                .iter()
                .all(|p| area(&scan.opt.home, p) == Area::Managed)
        {
            managed += 1;
            managed_bytes += len * (paths.len() - 1) as u64;
            continue;
        }
        users.sort_by(|a, b| score(a).cmp(&score(b)));
        let keep = photos.or_else(|| (!users.is_empty()).then(|| users.remove(0)));
        if users.is_empty() {
            scan.add(Finding::new(
                "dup",
                title,
                0,
                Info,
                "保留个人副本，项目、缓存和应用内文件不作为唯一备份",
                paths,
            ));
            continue;
        }
        let u = usage(&users);
        let bonus = clone_bonus(&paths, &users);
        if u.private == Some(0) && bonus == 0 {
            shared += 1;
            continue;
        }
        let keep = keep.unwrap();
        let mut reason = format!(
            "保留 {}，操作前重新比较全部内容",
            short(&scan.opt.home, &keep)
        );
        if bonus > 0 {
            reason.push_str("。部分副本互为克隆，全部移走才能腾出这部分空间");
        }
        let mut f = Finding::new("dup", title, u.estimate + bonus, Review, reason, paths).amounts(
            u.logical,
            u.alloc,
            if bonus > 0 { None } else { u.private },
        );
        f.action = Some(Action {
            kind: Kind::Duplicate,
            targets: users,
            keep: Some(keep),
        });
        if !u.complete {
            f.block("无法完整读取所有副本")
        }
        scan.add(f)
    }
    if managed > 0 {
        scan.add(Finding::new(
            "dup",
            format!("依赖、应用或缓存内部重复 {managed} 组"),
            0,
            Info,
            format!("逻辑重复量 {}，不计入预计释放空间", human(managed_bytes)),
            vec![],
        ))
    }
    if shared > 0 {
        scan.add(Finding::new(
            "dup",
            format!("{shared} 组文件共享存储块或另有硬链接"),
            0,
            Info,
            "未检测到可独立释放的空间",
            vec![],
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identical_ends_are_not_enough() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap();
        let a = dir.join("a");
        let b = dir.join("b");
        let mut data = vec![1; 180000];
        fs::write(&a, &data).unwrap();
        data[90000] = 7;
        fs::write(&b, &data).unwrap();
        let q = |p: &Path| {
            digest(p, &identity(&p.metadata().unwrap()), true)
                .unwrap()
                .0
        };
        assert_eq!(q(&a), q(&b));
        assert_ne!(fresh(&a).unwrap(), fresh(&b).unwrap())
    }
    #[test]
    fn cache_invalidation() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().canonicalize().unwrap();
        let p = home.join("f");
        fs::write(&p, b"abcd").unwrap();
        let c = open_cache(&home).unwrap();
        let mut s = Scan::new(crate::cli::Options::parse(home, vec![]).unwrap());
        let file = || Candidate {
            path: p.clone(),
            id: identity(&p.metadata().unwrap()),
            len: 4,
        };
        let first = batch(&mut s, Some(&c), vec![file()], false)[0].0;
        assert_eq!(first, batch(&mut s, Some(&c), vec![file()], false)[0].0);
        assert_eq!(s.metrics.cache_hits, 1);
        fs::write(&p, b"efgh").unwrap();
        assert_ne!(first, batch(&mut s, Some(&c), vec![file()], false)[0].0);
    }
    #[test]
    fn nested_projects_are_not_personal() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("Documents/app");
        fs::create_dir_all(p.join(".git")).unwrap();
        assert!(!personal(td.path(), &p.join("asset.png")));
        assert!(!personal(td.path(), &td.path().join("Downloads/db.sqlite")));
    }
}
