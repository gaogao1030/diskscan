use crate::{
    cli::Options,
    darwin::{self, Entry},
    model::*,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Instant,
};

pub const SYSTEM_ROOTS: [(&str, usize); 6] = [
    ("/Applications", 3),
    ("/Library", 3),
    ("/opt", 3),
    ("/usr/local", 3),
    ("/private/var", 4),
    ("/Users/Shared", 2),
];
pub const ARCHIVES: [&str; 9] = [
    ".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst", ".tgz", ".zip", ".tar", ".7z", ".rar",
];
#[derive(Default, Clone, Copy, Debug)]
pub struct Stats {
    pub bytes: u64,
    pub logical: u64,
    pub latest: i64,
    pub source: i64,
    pub incomplete: bool,
}
impl Stats {
    fn merge(&mut self, child: Stats, source: bool) {
        self.bytes += child.bytes;
        self.logical += child.logical;
        self.latest = self.latest.max(child.latest);
        if source {
            self.source = self.source.max(child.source)
        }
        self.incomplete |= child.incomplete;
    }
}
#[derive(Default)]
pub struct Inventory {
    pub sizes: HashMap<PathBuf, Stats>,
    pub tree: BTreeMap<PathBuf, u64>,
    pub roots: Vec<PathBuf>,
    pub big: HashMap<u64, Vec<PathBuf>>,
    pub archives: Vec<PathBuf>,
    pub counts: Metrics,
    links: HashSet<(u64, u64)>,
    pool: Option<crate::prefetch::Pool>,
}
#[derive(Clone, Copy)]
struct Mode {
    dev: u64,
    depth: usize,
    cover: Option<usize>,
    find: bool,
    dup: u64,
    archive: u64,
    record: bool,
    source_only: bool,
}
fn source_name(n: &str) -> bool {
    !matches!(
        n,
        "node_modules"
            | ".git"
            | "target"
            | ".venv"
            | "venv"
            | "env"
            | ".next"
            | "build"
            | "dist"
            | "__pycache__"
            | "tmp"
            | "log"
            | "logs"
            | "bower_components"
            | ".bundle"
            | ".gradle"
            | "Pods"
            | "DerivedData"
            | ".cache"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".turbo"
            | "coverage"
            | ".DS_Store"
    )
}
impl Inventory {
    // A build-only scan needs project activity, not another recursive walk of target/ and dependencies.
    pub fn source_stats(&mut self, p: &Path) -> Stats {
        if let Some(s) = self.sizes.get(p) {
            return *s;
        }
        let Ok(meta) = p.symlink_metadata() else {
            return Stats {
                incomplete: true,
                ..Default::default()
            };
        };
        let mut partial = Self::default();
        let st = partial.walk(
            p,
            Mode {
                dev: meta.dev(),
                depth: 0,
                cover: None,
                find: false,
                dup: 0,
                archive: 0,
                record: false,
                source_only: true,
            },
            &mut vec![0; 65536],
        );
        self.absorb(&partial.counts);
        st
    }
    pub fn complete(&self, p: &Path) -> bool {
        self.sizes.get(p).is_none_or(|s| !s.incomplete)
    }
    pub fn stats(&mut self, p: &Path) -> Stats {
        if let Some(s) = self.sizes.get(p) {
            return *s;
        }
        let Ok(m) = p.symlink_metadata() else {
            return Stats {
                incomplete: true,
                ..Stats::default()
            };
        };
        if dataless(&m) || m.is_symlink() {
            return Stats {
                incomplete: true,
                ..Stats::default()
            };
        }
        let s = if m.is_dir() {
            let mut temporary = Self::default();
            let s = temporary.walk(
                p,
                Mode {
                    dev: m.dev(),
                    depth: 0,
                    cover: None,
                    find: false,
                    dup: 0,
                    archive: 0,
                    record: false,
                    source_only: false,
                },
                &mut vec![0; 64 * 1024],
            );
            self.absorb(&temporary.counts);
            s
        } else {
            Stats {
                bytes: m.blocks() * 512,
                logical: m.len(),
                latest: m.mtime(),
                source: m.mtime(),
                incomplete: false,
            }
        };
        self.sizes.insert(p.to_owned(), s);
        s
    }
    fn absorb(&mut self, c: &Metrics) {
        self.counts.skipped_entries += c.skipped_entries;
        self.counts.cloud_skipped += c.cloud_skipped;
        self.counts.scanned_dirs += c.scanned_dirs;
        self.counts.scanned_files += c.scanned_files;
        self.counts.fallback_dirs += c.fallback_dirs;
    }
    fn walk(&mut self, p: &Path, m: Mode, buf: &mut [u8]) -> Stats {
        self.walk_ready(p, m, buf, None)
    }
    fn walk_ready(
        &mut self,
        p: &Path,
        m: Mode,
        buf: &mut [u8],
        ready: Option<crate::prefetch::Pending>,
    ) -> Stats {
        let mut s = Stats::default();
        self.counts.scanned_dirs += 1;
        if m.depth > 256 {
            self.counts.skipped_entries += 1;
            s.incomplete = true;
            return s;
        }
        let listing = ready
            .and_then(|rx| rx.recv().ok())
            .unwrap_or_else(|| darwin::bulk(p, buf));
        let mut entries = match listing {
            Ok(v) => v,
            Err(_) => {
                self.counts.fallback_dirs += 1;
                let mut out = vec![];
                if real_dir(p)
                    && p.canonicalize().is_ok_and(|v| v == p)
                    && let Ok(iter) = fs::read_dir(p)
                {
                    for e in iter {
                        let raw =
                            e.and_then(|e| e.metadata().map(|meta| Entry::stat(e.path(), &meta)));
                        if let Ok(e) = raw {
                            out.push(e)
                        } else {
                            s.incomplete = true;
                            self.counts.skipped_entries += 1;
                        }
                    }
                } else {
                    s.incomplete = true;
                    self.counts.skipped_entries += 1;
                }
                out
            }
        };
        // A deterministic owner for a hard link keeps directory history stable.
        entries.sort_unstable_by(|a, b| a.path.as_os_str().cmp(b.path.as_os_str()));
        let eligible = |e: &&Entry| {
            e.dir
                && e.dev == m.dev
                && !e.offline
                && e.path.to_str().is_some()
                && !(m.find && m.cover.is_none() && matches!(name(&e.path), ".git" | ".Trash"))
                && (!m.source_only || source_name(name(&e.path)))
        };
        let mut siblings = entries.iter().filter(eligible);
        let width = self.pool.as_ref().map_or(0, |q| q.width());
        let mut queue = std::collections::VecDeque::new();
        if width > 0 {
            siblings.next();
        }
        for e in &entries {
            if e.dev != m.dev || e.path.to_str().is_none() {
                s.incomplete = true;
                self.counts.skipped_entries += 1;
                continue;
            }
            let n = name(&e.path);
            if e.offline {
                s.incomplete = true;
                self.counts.cloud_skipped += 1;
                continue;
            }
            s.latest = s.latest.max(e.mtime);
            if e.dir {
                if m.source_only && !source_name(n) {
                    continue;
                }
                let find = m.find && !matches!(n, ".git" | ".Trash");
                if m.find && !find && m.cover.is_none() {
                    continue;
                }
                let ready = queue.pop_front().flatten();
                if width > 0 && m.depth < 48 {
                    while queue.len() < width {
                        let Some(next) = siblings.next() else { break };
                        queue.push_back(self.pool.as_ref().and_then(|q| q.schedule(&next.path)));
                    }
                }
                let sub = self.walk_ready(
                    &e.path,
                    Mode {
                        depth: m.depth + 1,
                        find,
                        ..m
                    },
                    buf,
                    ready,
                );
                s.merge(sub, source_name(n));
                continue;
            }
            self.counts.scanned_files += 1;
            if source_name(n) {
                s.source = s.source.max(e.mtime)
            }
            if e.links > 1 && !self.links.insert((e.dev, e.ino)) {
                continue;
            }
            s.bytes += e.alloc;
            s.logical += e.len;
            if m.find && e.file {
                if m.archive > 0 && e.len >= m.archive && suffix(&n.to_ascii_lowercase(), &ARCHIVES)
                {
                    self.archives.push(e.path.clone());
                }
                if m.dup > 0 && e.len >= m.dup {
                    self.big.entry(e.len).or_default().push(e.path.clone())
                }
            }
        }
        if m.cover.is_some_and(|max| m.depth <= max) {
            self.tree.insert(p.to_owned(), s.bytes);
        }
        if m.record && (m.depth <= 5 || !source_name(name(p)) || marker(p)) {
            self.sizes.insert(p.to_owned(), s);
        }
        s
    }
    fn root(&mut self, p: &Path, cover: Option<usize>, find: bool, opt: &Options) {
        let Ok(meta) = p.symlink_metadata() else {
            self.counts.skipped_entries += 1;
            return;
        };
        if !meta.is_dir() || dataless(&meta) {
            self.counts.skipped_entries += 1;
            return;
        }
        if cover.is_some() {
            self.roots.push(p.to_owned())
        }
        let mode = Mode {
            dev: meta.dev(),
            depth: 0,
            cover,
            find,
            dup: if opt.wants("dup") { opt.dup_min } else { 0 },
            archive: if opt.wants("archive") {
                opt.archive_min
            } else {
                0
            },
            record: cover.is_some(),
            source_only: false,
        };
        self.walk(p, mode, &mut vec![0; 128 * 1024]);
    }
    pub fn ingest(&mut self, opt: &Options) {
        if opt.threads > 1 {
            self.pool = Some(crate::prefetch::Pool::new(opt.threads - 1))
        }
        let find = opt.wants("dup") || opt.wants("archive");
        let cover = opt.wants("cover");
        let shared = find && opt.roots == std::slice::from_ref(&opt.home);
        if find {
            for p in &opt.roots {
                self.root(p, (cover && shared).then_some(5), true, opt)
            }
        }
        if cover {
            if !shared {
                self.links.clear();
                self.root(&opt.home, Some(5), false, opt)
            }
            for (r, depth) in SYSTEM_ROOTS {
                let p = Path::new(r);
                if real_dir(p) && !p.starts_with(&opt.home) && !opt.home.starts_with(p) {
                    self.root(p, Some(depth), false, opt)
                }
            }
        }
        self.links.clear();
        self.pool = None;
    }
}
fn marker(p: &Path) -> bool {
    name(p).ends_with(".app")
        || name(p).starts_with("DerivedData")
        || matches!(
            name(p),
            "debug" | "release" | "deps" | "node_modules" | "pkgs"
        )
}

// For targeted estimates, count a hard-linked inode only if all of its names
// are inside the selected roots. Never claim that removing one clone frees all.
#[derive(Default, Debug)]
pub struct Usage {
    pub logical: u64,
    pub alloc: u64,
    pub private: Option<u64>,
    pub estimate: u64,
    pub complete: bool,
}
pub fn usage(paths: &[PathBuf]) -> Usage {
    let mut out = Usage {
        private: Some(0),
        complete: true,
        ..Default::default()
    };
    let mut hard = HashMap::<(u64, u64), (u64, u64, u64, u64, PathBuf)>::new();
    let mut buf = vec![0; 65536];
    let mut files = |e: Entry| {
        if !e.file || e.offline {
            return;
        }
        if e.links > 1 {
            let link = hard
                .entry((e.dev, e.ino))
                .or_insert((e.links, 0, e.alloc, e.len, e.path));
            link.1 += 1;
        } else {
            accumulate(&mut out, &e.path, e.alloc, e.len, true)
        }
    };
    let mut complete = true;
    for root in paths {
        let Ok(m) = root.symlink_metadata() else {
            complete = false;
            continue;
        };
        if m.is_file() {
            files(Entry::stat(root.clone(), &m));
            continue;
        }
        if !m.is_dir() || dataless(&m) {
            complete = false;
            continue;
        }
        let mut stack = vec![root.clone()];
        while let Some(dir) = stack.pop() {
            let entries = darwin::bulk(&dir, &mut buf).or_else(|_| -> std::io::Result<Vec<_>> {
                fs::read_dir(&dir)?
                    .map(|e| {
                        let e = e?;
                        Ok(Entry::stat(e.path(), &e.metadata()?))
                    })
                    .collect()
            });
            let Ok(entries) = entries else {
                complete = false;
                continue;
            };
            for e in entries {
                if e.dev != m.dev() || e.offline {
                    complete = false;
                    continue;
                }
                if e.dir { stack.push(e.path) } else { files(e) }
            }
        }
    }
    for (_, (links, hits, alloc, len, path)) in hard {
        accumulate(&mut out, &path, alloc, len, links == hits);
    }
    out.complete = complete;
    if !complete {
        out.private = None
    }
    out
}
fn accumulate(u: &mut Usage, p: &Path, alloc: u64, len: u64, exclusive: bool) {
    u.logical += len;
    u.alloc += alloc;
    if !exclusive || alloc == 0 {
        return;
    }
    let private = darwin::private_bytes(p).filter(|&v| v <= alloc);
    u.private = u.private.zip(private).map(|(a, b)| a + b);
    u.estimate += private.unwrap_or(alloc)
}
pub fn inventory(scan: &mut Scan) {
    let t = Instant::now();
    scan.log("读取目录元数据，跳过未下载的云端文件…");
    scan.inv.ingest(&scan.opt);
    scan.timed("walk", t);
}
pub fn finish_counts(s: &mut Scan) {
    let a = &s.inv.counts;
    s.metrics.scanned_files = a.scanned_files;
    s.metrics.scanned_dirs = a.scanned_dirs;
    s.metrics.skipped_entries += a.skipped_entries;
    s.metrics.cloud_skipped = a.cloud_skipped;
    s.metrics.fallback_dirs = a.fallback_dirs;
    if s.metrics.skipped_entries > 0 {
        s.warn(format!(
            "{} 个目录或条目不可访问、已变化或跨卷，统计可能不完整",
            s.metrics.skipped_entries
        ))
    }
    if s.metrics.cloud_skipped > 0 {
        s.warn(format!(
            "跳过 {} 个未下载的云端条目",
            s.metrics.cloud_skipped
        ))
    }
    if s.metrics.hash_errors > 0 {
        s.warn(format!(
            "有 {} 次读取失败或文件变化，已从查重中排除",
            s.metrics.hash_errors
        ))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::MB;
    #[test]
    fn no_symlink_and_hardlink_once() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().canonicalize().unwrap();
        fs::create_dir(p.join("a")).unwrap();
        fs::write(p.join("a/blob"), vec![7; MB as usize]).unwrap();
        fs::hard_link(p.join("a/blob"), p.join("b")).unwrap();
        std::os::unix::fs::symlink(&p, p.join("link")).unwrap();
        let opts = Options::parse(
            p.clone(),
            vec!["--only=dup".into(), "--min-dup-mb=1".into()],
        )
        .unwrap();
        let mut inv = Inventory::default();
        inv.ingest(&opts);
        assert_eq!(inv.big[&MB].len(), 1);
        assert_eq!(usage(&[p.join("a")]).estimate, 0);
        let stats = inv.stats(&p);
        assert!(stats.bytes < 2 * MB && stats.bytes >= MB);
        assert_eq!(inv.counts.scanned_dirs, 4);
    }
}
