// Directory walking that never follows links and never touches cloud-only files.
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const REPARSE_POINT: u32 = 0x400;
const OFFLINE: u32 = 0x1000;
const RECALL_ON_OPEN: u32 = 0x40000;
const RECALL_ON_DATA_ACCESS: u32 = 0x400000;

#[cfg(windows)]
fn attrs(m: &fs::Metadata) -> u32 {
    use std::os::windows::fs::MetadataExt;
    m.file_attributes()
}
#[cfg(not(windows))]
fn attrs(_: &fs::Metadata) -> u32 {
    0
}
// Symbolic links, junctions and every other reparse point. They are never followed.
pub fn linkish(m: &fs::Metadata) -> bool {
    m.file_type().is_symlink() || attrs(m) & REPARSE_POINT != 0
}
// OneDrive and other cloud placeholders: reading them would trigger a download.
pub fn cloud(m: &fs::Metadata) -> bool {
    attrs(m) & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0
}
fn nanos(t: std::io::Result<SystemTime>) -> u128 {
    t.ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos())
}
// Copied or extracted files keep an old modification time; creation time shows when they arrived.
pub fn touched(m: &fs::Metadata) -> i64 {
    (nanos(m.modified()).max(nanos(m.created())) / 1_000_000_000) as i64
}

#[derive(Default, Debug, Clone)]
pub struct Walk {
    pub bytes: u64,
    pub files: u64,
    pub latest: i64,
    pub incomplete: bool,
    pub stamp: Option<String>,
}
fn feed(h: &mut Sha256, rel: &Path, m: &fs::Metadata) {
    let s = rel.to_string_lossy();
    h.update((s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
    let kind: u8 = if linkish(m) {
        2
    } else if m.is_dir() {
        1
    } else {
        0
    };
    h.update([kind]);
    // A folder's times as listed by its parent are a copy NTFS refreshes lazily, for example
    // after the folder was last opened, which this walk itself does. Its contents are covered by
    // the entries below it, so folders inside the walk contribute only their name.
    if kind == 1 && !rel.as_os_str().is_empty() {
        return;
    }
    h.update(m.len().to_le_bytes());
    h.update(nanos(m.modified()).to_le_bytes());
    h.update(nanos(m.created()).to_le_bytes());
}
// Size, newest write and (optionally) a fingerprint of every entry below root.
// Links are neither followed nor counted. Unreadable entries mark the result incomplete.
pub fn walk(root: &Path, stamp: bool) -> Walk {
    let mut w = Walk::default();
    let mut h = stamp.then(Sha256::new);
    let Ok(m) = fs::symlink_metadata(root) else {
        w.incomplete = true;
        return w;
    };
    if linkish(&m) || cloud(&m) {
        w.incomplete = true;
        return w;
    }
    w.latest = touched(&m);
    if let Some(h) = h.as_mut() {
        feed(h, Path::new(""), &m)
    }
    if !m.is_dir() {
        w.bytes = m.len();
        w.files = 1;
        w.stamp = h.map(|h| format!("{:x}", h.finalize()));
        return w;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(read) = fs::read_dir(&dir) else {
            w.incomplete = true;
            continue;
        };
        let mut kids = vec![];
        for e in read {
            match e.and_then(|e| e.metadata().map(|m| (e.path(), m))) {
                Ok(x) => kids.push(x),
                Err(_) => w.incomplete = true,
            }
        }
        kids.sort_by(|a, b| a.0.cmp(&b.0));
        for (p, m) in kids {
            if let Some(h) = h.as_mut() {
                feed(h, p.strip_prefix(root).unwrap_or(&p), &m)
            }
            if linkish(&m) {
                continue;
            }
            if cloud(&m) {
                w.incomplete = true;
                continue;
            }
            w.latest = w.latest.max(touched(&m));
            if m.is_dir() {
                stack.push(p)
            } else {
                w.bytes += m.len();
                w.files += 1;
            }
        }
    }
    w.stamp = h.map(|h| format!("{:x}", h.finalize()));
    w
}

#[derive(Default, Debug)]
pub struct Tree {
    // Size of each directory of at least `keep` bytes, and whether part of it was unreadable.
    pub sizes: BTreeMap<PathBuf, (u64, bool)>,
    pub unreadable: u64,
}
impl Tree {
    pub fn get(&self, p: &Path) -> Option<(u64, bool)> {
        self.sizes.get(p).copied()
    }
}
struct Node {
    path: PathBuf,
    parent: usize,
    own: u64,
    unreadable: bool,
}
// Sizes of every directory of at least `keep` bytes below root (root itself always included).
// One thread, depth first, in listing order, without recursion so deep trees cannot exhaust
// the stack. A multi-threaded version showed no clear gain: on GitHub's Windows runners the same
// walk took between 411 s and 1545 s from run to run, so the simpler form is kept.
pub fn tree(root: &Path, keep: u64) -> Tree {
    let mut nodes = vec![Node {
        path: root.to_owned(),
        parent: usize::MAX,
        own: 0,
        unreadable: false,
    }];
    let mut stack = vec![0usize];
    while let Some(idx) = stack.pop() {
        let (mut own, mut bad, mut dirs) = (0u64, false, vec![]);
        match fs::read_dir(&nodes[idx].path) {
            Err(_) => bad = true,
            Ok(read) => {
                for e in read {
                    let Ok((p, m)) = e.and_then(|e| e.metadata().map(|m| (e.path(), m))) else {
                        bad = true;
                        continue;
                    };
                    if linkish(&m) || cloud(&m) {
                        continue;
                    }
                    if m.is_dir() {
                        dirs.push(p)
                    } else {
                        own += m.len()
                    }
                }
            }
        }
        nodes[idx].own = own;
        nodes[idx].unreadable = bad;
        // Pushed in reverse so the first listed child is visited first.
        for path in dirs.into_iter().rev() {
            nodes.push(Node {
                path,
                parent: idx,
                own: 0,
                unreadable: false,
            });
            stack.push(nodes.len() - 1)
        }
    }
    // Children always come after their parent, so one backward pass adds everything up.
    let mut total: Vec<(u64, bool)> = nodes.iter().map(|n| (n.own, n.unreadable)).collect();
    for i in (1..nodes.len()).rev() {
        let (bytes, bad) = total[i];
        let p = nodes[i].parent;
        total[p].0 += bytes;
        total[p].1 |= bad;
    }
    let unreadable = nodes.iter().filter(|n| n.unreadable).count() as u64;
    let sizes = nodes
        .into_iter()
        .zip(total)
        .enumerate()
        .filter(|(i, (_, t))| *i == 0 || t.0 >= keep)
        .map(|(_, (n, t))| (n.path, t))
        .collect();
    Tree { sizes, unreadable }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stamp_follows_content_and_skips_links() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("d");
        fs::create_dir_all(d.join("sub")).unwrap();
        fs::write(d.join("sub/a"), b"1234").unwrap();
        let first = walk(&d, true);
        assert_eq!((first.bytes, first.files, first.incomplete), (4, 1, false));
        assert_eq!(walk(&d, true).stamp, first.stamp);
        fs::write(d.join("sub/a"), b"12345").unwrap();
        assert_ne!(walk(&d, true).stamp, first.stamp);
        #[cfg(unix)]
        {
            let outside = t.path().join("outside");
            fs::create_dir(&outside).unwrap();
            fs::write(outside.join("big"), vec![0u8; 1000]).unwrap();
            std::os::unix::fs::symlink(&outside, d.join("link")).unwrap();
            assert_eq!(walk(&d, false).bytes, 5);
            assert!(walk(&d.join("link"), false).incomplete);
        }
    }
    #[test]
    fn tree_keeps_large_directories() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        fs::create_dir_all(r.join("a/b")).unwrap();
        fs::write(r.join("a/b/f"), vec![0u8; 300]).unwrap();
        fs::write(r.join("small"), vec![0u8; 10]).unwrap();
        let tr = tree(r, 100);
        assert_eq!(tr.get(&r.join("a")), Some((300, false)));
        assert_eq!(tr.get(&r.join("a/b")), Some((300, false)));
        assert_eq!(tr.get(r), Some((310, false)));
    }
    #[test]
    fn parallel_tree_matches_a_plain_walk() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        for i in 0..40 {
            let d = r
                .join(format!("d{}", i % 7))
                .join(format!("e{i}"))
                .join("f");
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("x"), vec![0u8; 100 + i]).unwrap();
        }
        let tr = tree(r, 0);
        assert_eq!(tr.get(r).unwrap().0, walk(r, false).bytes);
        for i in 0..7 {
            let d = r.join(format!("d{i}"));
            assert_eq!(tr.get(&d).unwrap().0, walk(&d, false).bytes);
        }
    }
}
