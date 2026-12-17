// Where the space on the system drive goes, and which large folders no finding explains.
use crate::{GB, MB, model::*, walk};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

#[derive(Serialize, Debug, Default)]
pub struct Cover {
    pub scanned: u64,
    pub top: Vec<(PathBuf, u64)>,
    pub unexplained: Vec<(PathBuf, u64, bool)>,
    pub unreadable: u64,
}
// Splits large folders into large children; what remains is reported against the parent.
fn explain(vals: &BTreeMap<PathBuf, i128>, root: &Path, min: i128) -> Vec<(PathBuf, u64, bool)> {
    let mut kids = BTreeMap::<&Path, Vec<&Path>>::new();
    for p in vals.keys() {
        if let Some(parent) = p.parent() {
            kids.entry(parent).or_default().push(p)
        }
    }
    fn parts(
        p: &Path,
        vals: &BTreeMap<PathBuf, i128>,
        kids: &BTreeMap<&Path, Vec<&Path>>,
        min: i128,
        out: &mut Vec<(PathBuf, u64, bool)>,
    ) {
        let mut rest = *vals.get(p).unwrap_or(&0);
        let mut split = false;
        for &c in kids.get(p).into_iter().flatten() {
            let v = vals[c];
            if v >= min {
                parts(c, vals, kids, min, out);
                rest -= v;
                split = true
            }
        }
        if rest >= min {
            out.push((p.to_owned(), rest as u64, split))
        }
    }
    let mut out = vec![];
    parts(root, vals, &kids, min, &mut out);
    out.sort_by_key(|(_, n, _)| std::cmp::Reverse(*n));
    out
}
// The whole-drive walk. Runs before the other parts so they can reuse its directory sizes.
pub fn measure(s: &mut Scan) {
    s.tree = Some(walk::tree(&s.locs.drive, 256 * MB));
}
pub fn run(s: &Scan) -> Cover {
    let root = s.locs.drive.clone();
    let Some(t) = &s.tree else {
        return Cover::default();
    };
    let mut top: Vec<_> = t
        .sizes
        .iter()
        .filter(|(p, _)| p.parent() == Some(root.as_path()))
        .map(|(p, n)| (p.clone(), n.0))
        .collect();
    top.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    // Remove what findings already explain: their folders and everything below them.
    let mut vals: BTreeMap<PathBuf, i128> = t
        .sizes
        .iter()
        .map(|(p, n)| (p.clone(), n.0 as i128))
        .collect();
    let mut claimed: Vec<(PathBuf, u64)> = vec![];
    for f in &s.findings {
        for p in &f.paths {
            let size = t
                .get(p)
                .map(|v| v.0)
                .unwrap_or(if f.paths.len() == 1 { f.size } else { 0 });
            claimed.push((p.clone(), size))
        }
    }
    claimed.sort();
    claimed.dedup_by(|b, a| b.0.starts_with(&a.0));
    for (p, size) in claimed {
        for a in p.ancestors().skip(1) {
            if let Some(v) = vals.get_mut(a) {
                *v -= size as i128
            }
        }
        let below: Vec<_> = vals
            .range(p.clone()..)
            .take_while(|(q, _)| q.starts_with(&p))
            .map(|(q, _)| q.clone())
            .collect();
        for q in below {
            vals.insert(q, 0);
        }
    }
    let unexplained = explain(&vals, &root, GB as i128)
        .into_iter()
        .take(s.opt.top)
        .collect();
    Cover {
        scanned: t.get(&root).map_or(0, |v| v.0),
        top: top.into_iter().take(s.opt.top).collect(),
        unexplained,
        unreadable: t.unreadable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explain_does_not_double_count() {
        let v = BTreeMap::from([
            (PathBuf::from("/r"), 500),
            (PathBuf::from("/r/a"), 300),
            (PathBuf::from("/r/a/b"), 300),
        ]);
        let rows = explain(&v, Path::new("/r"), 100);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].1 + rows[1].1, 500);
    }
}
