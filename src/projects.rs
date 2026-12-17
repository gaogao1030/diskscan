use crate::{MB, model::*, scanner::usage, system::git};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
};
const MARKERS: &[&str] = &[
    ".git",
    "package.json",
    "Cargo.toml",
    "Gemfile",
    "pyproject.toml",
    "requirements.txt",
    "go.mod",
    "setup.py",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "CMakeLists.txt",
];
const PINS: &[&str] = &[
    ".nvmrc",
    ".node-version",
    ".ruby-version",
    ".python-version",
    "rust-toolchain",
    "rust-toolchain.toml",
    "go.mod",
    ".tool-versions",
];
const SKIP: &[&str] = &[
    "Library",
    "Movies",
    "Music",
    "Pictures",
    "Public",
    "Applications",
    "Downloads",
    "Desktop",
    "Documents",
    "go",
    "miniconda3",
    "anaconda3",
    "miniforge3",
    "nltk_data",
    "Sites",
];
fn prune(n: &str) -> bool {
    n.starts_with('.')
        || matches!(
            n,
            "node_modules"
                | "bower_components"
                | "__pycache__"
                | "site-packages"
                | "Library"
                | "target"
        )
}
fn discover(p: &Path, depth: u8) -> bool {
    let entries = children(p);
    entries.iter().any(|e| MARKERS.contains(&name(e)))
        || (depth > 0
            && entries
                .iter()
                .any(|e| !prune(name(e)) && real_dir(e) && discover(e, depth - 1)))
}

#[derive(Clone, Default)]
struct Worktree {
    main: PathBuf,
    path: PathBuf,
    head: String,
    branch: String,
}
fn worktrees(p: &Path) -> Option<Vec<Worktree>> {
    let s = git(p, &["worktree", "list", "--porcelain", "-z"])?;
    let mut trees = Vec::new();
    for line in s.split('\0') {
        if let Some(path) = line.strip_prefix("worktree ") {
            trees.push(Worktree {
                main: p.to_owned(),
                path: path.into(),
                ..Default::default()
            })
        } else if let Some(w) = trees.last_mut() {
            if let Some(head) = line.strip_prefix("HEAD ") {
                w.head = head.into()
            }
            if let Some(branch) = line.strip_prefix("branch refs/heads/") {
                w.branch = branch.into()
            }
        }
    }
    (!trees.is_empty()).then_some(trees)
}
// Only a mainline reference is evidence of integration. No network calls.
fn merged(w: &Worktree) -> Option<String> {
    if w.branch.is_empty()
        || matches!(w.branch.as_str(), "main" | "master")
        || !matches!(w.head.len(), 40 | 64)
        || !w.head.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let refs = git(
        &w.main,
        &[
            "for-each-ref",
            "--contains",
            &w.head,
            "--format=%(refname)",
            "refs/heads",
            "refs/remotes/origin",
        ],
    )?;
    [
        "refs/heads/main",
        "refs/heads/master",
        "refs/remotes/origin/main",
        "refs/remotes/origin/master",
    ]
    .into_iter()
    .find(|r| refs.lines().any(|l| l == *r))
    .map(|r| {
        r.trim_start_matches("refs/heads/")
            .trim_start_matches("refs/remotes/")
            .into()
    })
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Guard {
    Merged {
        main: PathBuf,
        root: PathBuf,
        head: String,
        branch: String,
        base: String,
    },
    Dormant {
        project: PathBuf,
        head: String,
        days: i64,
    },
}
fn clean_tree(root: &Path) -> bool {
    git(
        root,
        &[
            "status",
            "--porcelain",
            "--untracked-files=normal",
            "--ignore-submodules=none",
        ],
    )
    .is_some_and(|x| x.is_empty())
}
impl Guard {
    pub fn valid(&self, snap: &crate::system::Snapshot) -> bool {
        match self {
            Self::Merged {
                main,
                root,
                head,
                branch,
                base,
            } => {
                !snap.cwd.values().any(|p| p.starts_with(root))
                    && worktrees(main).is_some_and(|ws| {
                        ws.iter().skip(1).any(|w| {
                            w.path == *root
                                && w.head == *head
                                && w.branch == *branch
                                && merged(w).as_ref() == Some(base)
                        })
                    })
                    && clean_tree(root)
            }
            Self::Dormant {
                project,
                head,
                days,
            } => {
                let stat = crate::scanner::Inventory::default().source_stats(project);
                let ts = stat.source.max(modified(&project.join(".git/HEAD")));
                !stat.incomplete
                    && ts > 0
                    && chrono::Local::now().timestamp().saturating_sub(ts) / 86400 >= *days
                    && git(project, &["rev-parse", "HEAD"]).as_ref() == Some(head)
                    && clean_tree(project)
            }
        }
    }
}
#[derive(Default)]
pub struct Index {
    pub roots: Vec<PathBuf>,
    pub pins: HashMap<String, BTreeSet<String>>,
    repos: BTreeSet<PathBuf>,
    work: BTreeMap<PathBuf, Worktree>,
    pub(crate) artifacts: BTreeMap<PathBuf, &'static str>,
    pub incomplete: bool,
}
impl Index {
    pub fn make(s: &mut Scan) -> Self {
        let roots = if !s.opt.projects.is_empty() {
            s.opt.projects.clone()
        } else {
            dirs(&s.opt.home)
                .into_iter()
                .filter(|p| !prune(name(p)) && !SKIP.contains(&name(p)) && discover(p, 3))
                .collect()
        };
        let mut i = Self {
            roots,
            ..Default::default()
        };
        for p in i.roots.clone() {
            i.walk(&p, 7)
        }
        for repo in i.repos.clone() {
            if !real_dir(&repo.join(".git")) {
                continue;
            }
            // Git records linked checkouts here. Avoid spawning a process for every ordinary repo.
            if !repo.join(".git/worktrees").exists() {
                continue;
            }
            if let Some(list) = worktrees(&repo) {
                for mut w in list.into_iter().skip(1) {
                    let Ok(path) = w.path.canonicalize() else {
                        continue;
                    };
                    if !real_dir(&path) || !path.join(".git").is_file() {
                        continue;
                    }
                    w.path = path.clone();
                    if !i.repos.contains(&path) {
                        i.walk(&path, 7)
                    }
                    i.work.insert(path, w);
                }
            } else {
                i.incomplete = true
            }
        }
        if i.incomplete {
            s.warn("部分项目或 worktree 无法读取，环境引用和构建判断可能不完整")
        }
        s.log(format!(
            "发现 {} 个仓库、{} 个附属 worktree、{} 个构建目录",
            i.repos.len(),
            i.work.len(),
            i.artifacts.len()
        ));
        i
    }
    fn walk(&mut self, p: &Path, depth: u8) {
        let Ok(read) = fs::read_dir(p) else {
            self.incomplete = true;
            return;
        };
        let mut paths = vec![];
        for e in read {
            match e {
                Ok(e) => paths.push(e.path()),
                Err(_) => self.incomplete = true,
            }
        }
        let names: HashSet<_> = paths.iter().map(|x| name(x)).collect();
        if names.contains(".git") {
            self.repos.insert(p.into());
        }
        for pin in PINS {
            if names.contains(pin) {
                self.add_pin(pin, &read_text(&p.join(pin), 8192))
            }
        }
        for path in &paths {
            if !real_dir(path) {
                continue;
            }
            if let Some(kind) = classify(path, |n| names.contains(n)) {
                self.artifacts.insert(path.clone(), kind);
            } else if depth > 0 && !prune(name(path)) {
                self.walk(path, depth - 1)
            }
        }
    }
    fn add_pin(&mut self, file: &str, text: &str) {
        let mut add = |lang: &str, v: &str| {
            let v = v.trim().trim_matches(['"', '\'']).trim_start_matches('v');
            if !v.is_empty() {
                self.pins
                    .entry(lang.to_owned())
                    .or_default()
                    .insert(v.to_owned());
            }
        };
        for line in text
            .lines()
            .map(|s| s.split('#').next().unwrap_or("").trim())
            .filter(|s| !s.is_empty())
        {
            match file {
                ".nvmrc" | ".node-version" => add("node", line),
                ".ruby-version" => add("ruby", line.trim_start_matches("ruby-")),
                ".python-version" => add("python", line),
                "go.mod" => {
                    if let Some((lang, v)) = line.split_once(char::is_whitespace)
                        && matches!(lang, "toolchain" | "go")
                    {
                        add("go", v.trim().trim_start_matches("go"))
                    }
                }
                ".tool-versions" => {
                    let mut parts = line.split_whitespace();
                    let lang = match parts.next() {
                        Some("nodejs") => "node",
                        Some("golang") => "go",
                        Some(other) => other,
                        None => continue,
                    };
                    for v in parts {
                        add(lang, v)
                    }
                }
                _ => {
                    if let Some(("channel", v)) = line.split_once('=').map(|(k, v)| (k.trim(), v)) {
                        add("rust", v)
                    } else if file == "rust-toolchain" && !line.contains(['[', '=']) {
                        add("rust", line)
                    }
                }
            }
        }
    }
    pub fn pinned(&self, lang: &str, ver: &str) -> bool {
        self.pins
            .get(lang)
            .is_some_and(|v| v.iter().any(|spec| matches_version(ver, spec)))
    }
}
pub fn matches_version(v: &str, s: &str) -> bool {
    let v = v.trim_start_matches('v');
    let s = s.trim_start_matches('v');
    !s.is_empty() && (v == s || v.strip_prefix(s).is_some_and(|r| r.starts_with('.')))
}
const RUST: &str = "Rust 编译产物";
fn classify(p: &Path, has: impl Fn(&str) -> bool) -> Option<&'static str> {
    Some(match name(p) {
        "target" if has("Cargo.toml") || p.join("CACHEDIR.TAG").is_file() => RUST,
        ".next" if has("package.json") => "Next.js 构建缓存",
        "build" | "dist" | "out" | ".nuxt" | ".output" | ".svelte-kit" | ".turbo"
        | ".parcel-cache"
            if has("package.json") =>
        {
            "前端构建产物"
        }
        "build" if has("CMakeLists.txt") => "CMake 构建目录",
        "build" | "dist" if has("pyproject.toml") || has("setup.py") => "Python 打包产物",
        "build" | ".gradle"
            if [
                "build.gradle",
                "build.gradle.kts",
                "settings.gradle",
                "settings.gradle.kts",
            ]
            .into_iter()
            .any(&has) =>
        {
            "Gradle 构建产物"
        }
        "log" | "tmp" if has("Gemfile") => "Rails 临时文件和日志",
        "env" | ".env" | "venv" | ".venv" if p.join("pyvenv.cfg").is_file() => "Python 虚拟环境",
        "node_modules" if has("package.json") => "node_modules 依赖",
        "bower_components" => "Bower 依赖",
        "Pods" if has("Podfile") => "CocoaPods 依赖",
        ".mypy_cache" | ".ruff_cache" | ".pytest_cache" => "Python 工具缓存",
        n if n.starts_with("DerivedData") => "Xcode DerivedData",
        n if n.ends_with(".xcresult") => "Xcode 测试结果",
        _ => return None,
    })
}
fn cargo_parts(p: &Path) -> Vec<PathBuf> {
    let mut parts = vec![];
    for q in dirs(p) {
        if q.join(".git").try_exists().unwrap_or(true) {
            continue;
        }
        if matches!(
            name(&q),
            "debug"
                | "release"
                | "doc"
                | "package"
                | "tmp"
                | "nextest"
                | "llvm-cov-target"
                | "criterion"
        ) {
            parts.push(q);
        } else if matches!(
            name(&q),
            "aarch64-unknown-linux-musl"
                | "aarch64-unknown-linux-gnu"
                | "x86_64-unknown-linux-gnu"
                | "x86_64-unknown-linux-musl"
                | "x86_64-pc-windows-gnu"
                | "x86_64-pc-windows-msvc"
                | "aarch64-pc-windows-msvc"
                | "x86_64-apple-darwin"
                | "aarch64-apple-darwin"
                | "wasm32-unknown-unknown"
                | "wasm32-wasip1"
        ) {
            for profile in ["debug", "release"] {
                let d = q.join(profile);
                if real_dir(&d)
                    && real_dir(&d.join(".fingerprint"))
                    && real_dir(&d.join("deps"))
                    && !d.join(".git").try_exists().unwrap_or(true)
                {
                    parts.push(d)
                }
            }
        }
    }
    parts
}
pub fn build_allowed(p: &Path) -> bool {
    let Some(parent) = p.parent() else {
        return false;
    };
    if let Some(parent) = [Some(parent), parent.parent()]
        .into_iter()
        .flatten()
        .find(|d| name(d) == "target")
    {
        return cargo_parts(parent).contains(&p.to_owned())
            && parent.parent().is_some_and(|r| {
                r.join("Cargo.toml").is_file() || parent.join("CACHEDIR.TAG").is_file()
            });
    }
    classify(p, |s| parent.join(s).is_file()).is_some_and(|k| k != RUST && k != "Bower 依赖")
}
pub fn untracked(p: &Path) -> bool {
    let Some(root) = p.parent() else { return false };
    git(root, &["ls-files", "-z", "--", name(p)]).is_some_and(|s| s.is_empty())
}
pub fn builds(s: &mut Scan, idx: &Index) {
    let mut finished = BTreeMap::<PathBuf, Vec<(PathBuf, Guard)>>::new();
    for (dir, &kind) in &idx.artifacts {
        if s.opt.wants("xcode") && kind.starts_with("Xcode ") {
            continue;
        }
        let Some(proj) = dir.parent() else { continue };
        let paths = if kind == RUST {
            cargo_parts(dir)
        } else {
            vec![dir.clone()]
        };
        if paths.is_empty() {
            continue;
        }
        let size = s.total(&paths);
        if size < s.opt.min {
            continue;
        }
        let status = git(proj, &["ls-files", "-z", "--", name(dir)]);
        if status.as_ref().is_some_and(|v| !v.is_empty()) {
            continue;
        }
        let repo_stat = s.inv.source_stats(proj);
        let ts = repo_stat.source.max(modified(&proj.join(".git/HEAD")));
        let age = s.age(ts);
        let dormant = ts > 0 && age >= s.opt.dormant;
        let busy = paths.iter().any(|p| s.snap.busy(p));
        let mut reason = if dormant {
            format!("源码约 {age} 天未改动")
        } else {
            "项目仍活跃或最近改动时间不明".into()
        };
        let checked = status.is_some() && !busy && !repo_stat.incomplete && !idx.incomplete;
        let linked = proj.ancestors().find_map(|p| idx.work.get(p));
        let project = linked
            .map(|w| w.main.clone())
            .or_else(|| {
                proj.ancestors()
                    .find(|p| p.join(".git").exists())
                    .map(Path::to_path_buf)
            })
            .unwrap_or_else(|| proj.to_owned());
        if kind == RUST {
            reason.push_str("，保留 target 根目录、未知文件和 worktree");
            if checked && let Some(w) = linked {
                if s.snap.cwd.values().any(|p| p.starts_with(&w.path)) {
                    reason.push_str("，有进程在此工作区运行")
                } else if !clean_tree(&w.path) {
                    reason.push_str("，工作区有改动或 Git 状态不可用")
                } else if let Some(base) = merged(w) {
                    if paths.iter().any(|p| s.now - s.inv.stats(p).latest < 7200) {
                        reason.push_str("，两小时内有构建")
                    } else {
                        let guard = Guard::Merged {
                            main: w.main.clone(),
                            root: w.path.clone(),
                            head: w.head.clone(),
                            branch: w.branch.clone(),
                            base,
                        };
                        for p in paths {
                            finished
                                .entry(w.main.clone())
                                .or_default()
                                .push((p, guard.clone()));
                        }
                        continue;
                    }
                } else {
                    reason.push_str("，未确认提交已进入主分支")
                }
            }
        }
        if !dormant && size < 500 * MB && !busy {
            continue;
        }
        let guard = if checked
            && dormant
            && linked.is_none()
            && !proj.ancestors().any(|p| p.join(".git").is_file())
            && kind != "Bower 依赖"
            && clean_tree(proj)
        {
            git(proj, &["rev-parse", "HEAD"]).map(|head| Guard::Dormant {
                project: proj.to_owned(),
                head,
                days: s.opt.dormant,
            })
        } else {
            None
        };
        let allowed = guard.is_some();
        if busy {
            reason.push_str("，构建目录正在使用")
        }
        if status.is_none() {
            reason.push_str("，无法确认 Git 跟踪状态")
        }
        if repo_stat.incomplete || idx.incomplete {
            reason.push_str("，项目目录读取不完整")
        }
        if dormant && !allowed && checked {
            reason.push_str("，未通过工作区保护检查")
        }
        let mut f = Finding::new(
            "build",
            format!("{kind}  {}", short(&s.opt.home, dir)),
            size,
            if allowed { Review } else { Info },
            reason,
            paths,
        );
        f.project = Some(project);
        if let Some(g) = guard {
            f.guards.push(g);
            f = f.trash(Kind::Build)
        }
        if kind == RUST {
            let u = usage(&f.paths);
            f.size = u.estimate;
            f = f.amounts(u.logical, u.alloc, u.private);
            if !u.complete {
                f.block("目录读取不完整")
            }
        }
        s.add(f)
    }
    for (main, items) in finished {
        let (paths, branches): (Vec<_>, BTreeSet<_>) = items.into_iter().unzip();
        let u = usage(&paths);
        if u.alloc < s.opt.min {
            continue;
        }
        let mut f = Finding::new(
            "build",
            format!("{} 已合并 worktree 的构建产物", name(&main)),
            u.estimate,
            Review,
            format!(
                "按本地 Git 记录，以下主分支包含对应提交 {}。仅选中构建子目录，分配空间 {}",
                branches
                    .iter()
                    .filter_map(|g| match g {
                        Guard::Merged { branch, base, .. } => Some(format!("{base}（{branch}）")),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("、"),
                human(u.alloc)
            ),
            paths,
        )
        .trash(Kind::Build)
        .amounts(u.logical, u.alloc, u.private);
        f.project = Some(main);
        f.guards = branches.into_iter().collect();
        if !u.complete {
            f.block("目录读取不完整")
        }
        s.add(f)
    }
}
fn public_remote(url: &str) -> bool {
    let u = url.trim();
    let Some((scheme, rest)) = u
        .split_once("://")
        .or_else(|| u.strip_prefix("git@").map(|t| ("ssh", t)))
    else {
        return false;
    };
    if !matches!(scheme, "ssh" | "https" | "git") {
        return false;
    }
    let host = rest
        .split('/')
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("");
    matches!(
        host,
        "github.com" | "gitlab.com" | "gitee.com" | "bitbucket.org" | "codeberg.org"
    )
}
pub fn dormant(s: &mut Scan, i: &Index) {
    for repo in &i.repos {
        if i.work.contains_key(repo) || !real_dir(&repo.join(".git")) {
            continue;
        }
        let activity = s.inv.source_stats(repo);
        if activity.source == 0 || s.age(activity.source) < s.opt.dormant {
            continue;
        }
        let st = s.inv.stats(repo);
        if st.bytes < s.opt.min {
            continue;
        }
        let mut reasons = vec![];
        if st.incomplete {
            reasons.push("目录读取不完整")
        }
        if !git(repo, &["remote", "get-url", "origin"]).is_some_and(|v| public_remote(&v)) {
            reasons.push("未发现常用托管平台的 origin")
        }
        for (cmd, why) in [
            (
                &[
                    "status",
                    "--porcelain",
                    "--ignored=matching",
                    "--untracked-files=normal",
                ][..],
                "含本地改动、未跟踪或被忽略的内容",
            ),
            (
                &[
                    "log",
                    "--branches",
                    "HEAD",
                    "--not",
                    "--remotes",
                    "--oneline",
                    "-1",
                ][..],
                "有本地提交未被远端跟踪分支覆盖",
            ),
            (&["stash", "list", "--format=%H", "-1"][..], "存在 stash"),
        ] {
            match git(repo, cmd) {
                None => reasons.push("Git 检查失败"),
                Some(v) if !v.is_empty() => reasons.push(why),
                _ => {}
            }
        }
        if worktrees(repo).is_none_or(|w| w.len() != 1) {
            reasons.push("有附属 worktree 或状态不明")
        }
        if s.snap.busy(repo) {
            reasons.push("有进程在用")
        }
        let risk = if reasons.is_empty() {
            reasons.push("本地检查未发现改动，未联网核实远端是否可恢复");
            Review
        } else {
            Info
        };
        s.add(Finding::new(
            "projects",
            short(&s.opt.home, repo),
            st.bytes,
            risk,
            format!(
                "源码约 {} 天未改动（{}），{}。整仓不进入清理计划",
                s.age(st.source),
                date(st.source),
                reasons.join("、")
            ),
            vec![repo.clone()],
        ))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn target_is_never_returned() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("target");
        assert!(cargo_parts(&p).is_empty());
        for d in ["debug", "release/.git", "my-data", "worktree/.git"] {
            fs::create_dir_all(p.join(d)).unwrap()
        }
        fs::write(p.join("private.txt"), b"mine").unwrap();
        assert_eq!(cargo_parts(&p), vec![p.join("debug")]);
        assert!(!build_allowed(&p))
    }
    #[test]
    fn pins() {
        let mut i = Index::default();
        i.add_pin("rust-toolchain.toml", "[toolchain]\nchannel = \"1.82\"");
        i.add_pin("go.mod", "go 1.22\ntoolchain go1.23.1");
        i.add_pin(".tool-versions", "nodejs 20 22");
        assert!(
            i.pinned("rust", "1.82.1") && i.pinned("go", "1.23.1") && i.pinned("node", "v22.1.0")
        );
        assert!(!i.pinned("node", "v220"))
    }
    #[test]
    fn host() {
        assert!(public_remote("git@github.com:user/repo"));
        assert!(!public_remote("https://github.com.example.org/repo"));
        assert!(!public_remote("/tmp/github.com"))
    }
}
