use crate::{
    model::*,
    projects::{Index, matches_version},
    system::*,
};
use regex::Regex;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
fn versions(v: &str) -> Vec<u64> {
    v.split(|c: char| !c.is_ascii_digit())
        .filter_map(|s| s.parse().ok())
        .collect()
}
fn packages(base: &Path) -> Vec<String> {
    let mut out = vec![];
    for p in children(base) {
        let n = name(&p);
        if n.starts_with('.') || matches!(n, "npm" | "corepack") {
            continue;
        }
        if n.starts_with('@') {
            out.extend(children(&p).iter().map(|s| format!("{n}/{}", name(s))))
        } else {
            out.push(n.to_string())
        }
    }
    out
}
fn env_dir(key: &str, default: PathBuf) -> PathBuf {
    std::env::var_os(key)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or(default)
}
fn note(s: &mut Scan, p: PathBuf, title: String, why: impl Into<String>, hint: impl Into<String>) {
    let size = s.size(&p);
    s.add(Finding::new("runtime", title, size, Review, why, vec![p]).hint(hint))
}
fn tools(s: &mut Scan, i: &Index, nvm: &Path) {
    let h = s.opt.home.clone();
    for (lang, tool, base, alias) in [
        (
            "node",
            "nvm",
            nvm.join("versions/node"),
            nvm.join("alias/default"),
        ),
        (
            "ruby",
            "rbenv",
            h.join(".rbenv/versions"),
            h.join(".rbenv/version"),
        ),
        (
            "python",
            "pyenv",
            h.join(".pyenv/versions"),
            h.join(".pyenv/version"),
        ),
    ] {
        let vs = dirs(&base);
        if vs.is_empty() || lang == "node" && vs.len() < 2 {
            continue;
        }
        let latest = vs.iter().max_by_key(|p| versions(name(p))).cloned();
        let default = first_line(&alias);
        for p in vs {
            let v = name(&p).to_owned();
            if i.pinned(lang, &v)
                || matches_version(&v, &default)
                || s.snap.busy(&p)
                || latest.as_ref() == Some(&p) && !default.chars().any(|c| c.is_ascii_digit())
            {
                continue;
            }
            note(
                s,
                p,
                format!("{tool} 的 {lang} {v}"),
                format!("未匹配已扫描项目和全局设置（{default}），使用别名或脚本时请另行确认"),
                format!("请用 {tool} 检查并卸载指定版本"),
            )
        }
    }
    let rust = env_dir("RUSTUP_HOME", h.join(".rustup"));
    if let Some(text) = run("rustup", &["toolchain", "list"], 20) {
        let arch = Regex::new(r"-(?:aarch64|x86_64|armv7|i686|arm)-.*").unwrap();
        for l in text.lines() {
            let Some(v) = l.split_whitespace().next() else {
                continue;
            };
            let p = rust.join("toolchains").join(v);
            if l.contains("default")
                || l.contains("active")
                || v.contains('/')
                || i.pinned("rust", &arch.replace(v, ""))
                || !real_dir(&p)
                || s.snap.busy(&p)
            {
                continue;
            }
            note(
                s,
                p,
                format!("rustup 工具链 {v}"),
                "未匹配默认、活跃或项目指定版本，确认其他 override 后再卸载",
                "rustup override list",
            )
        }
    }
    let re = Regex::new(r"^toolchain@v0\.0\.1-go([\d.]+(?:rc\d+)?)\.").unwrap();
    for p in dirs(&go_cache(&h).join("golang.org")) {
        if let Some(c) = re.captures(name(&p))
            && !i.pinned("go", &c[1])
        {
            let title = format!("Go 自动下载的工具链 go{}", &c[1]);
            note(
                s,
                p,
                title,
                "扫描范围内未发现对应 go.mod 声明",
                "用 go env 检查 GOTOOLCHAIN 和 GOMODCACHE",
            )
        }
    }
    let current = h.join(".local/bin/claude").canonicalize().ok();
    let base = h.join(".local/share/claude/versions");
    for p in children(&base) {
        if current.as_ref() == Some(&p) || !p.is_file() || p.is_symlink() {
            continue;
        }
        let size = s.size(&p);
        let known = current.as_ref().is_some_and(|c| c.starts_with(&base));
        s.add(Finding::new(
            "runtime",
            format!("Claude Code 版本 {}", name(&p)),
            size,
            if known { Review } else { Info },
            if known {
                "不在当前版本链接上，检查回退需求"
            } else {
                "无法确认当前版本，保留文件"
            },
            vec![p],
        ))
    }
}
fn npm(s: &mut Scan, nvm: &Path) {
    let mut roots = vec![
        PathBuf::from("/opt/homebrew/lib/node_modules"),
        PathBuf::from("/usr/local/lib/node_modules"),
    ];
    roots.extend(
        dirs(&nvm.join("versions/node"))
            .into_iter()
            .map(|p| p.join("lib/node_modules")),
    );
    let mut locations = BTreeMap::<String, Vec<PathBuf>>::new();
    for base in roots {
        for pkg in packages(&base) {
            locations
                .entry(pkg.clone())
                .or_default()
                .push(base.join(pkg));
        }
    }
    for (pkg, paths) in locations.into_iter().filter(|(_, paths)| paths.len() > 1) {
        let sizes = paths.iter().map(|p| s.size(p)).collect::<Vec<_>>();
        let size = sizes.iter().sum::<u64>() - sizes.iter().max().unwrap();
        s.add(
            Finding::new(
                "runtime",
                format!("全局 npm 包 {pkg} 安装了 {} 份", paths.len()),
                size,
                Review,
                "版本或使用环境可能不同，请保留实际使用的版本",
                paths,
            )
            .hint("npm list -g --depth=0"),
        )
    }
}
fn brew_dupes(s: &mut Scan) {
    let Some(bin) = brew() else { return };
    let Some(packages_text) = run(bin, &["list", "--formula", "-1"], 60) else {
        return;
    };
    let Some(prefix) = run(bin, &["--prefix"], 20)
        .map(|v| PathBuf::from(v.trim()))
        .filter(|p| p.is_absolute())
    else {
        return;
    };
    let h = s.opt.home.clone();
    let has = |rels: &[&str]| rels.iter().any(|r| h.join(r).exists());
    for package in packages_text.lines() {
        let mgr = match package {
            "rust" if has(&[".rustup/toolchains"]) => "rustup",
            "ruby" if has(&[".rbenv/versions", ".rvm"]) => "rbenv/rvm",
            "node" if has(&[".nvm/versions/node", ".volta", ".local/share/fnm"]) => "nvm/fnm/volta",
            py if py.starts_with("python@")
                && (conda(&h).is_some() || has(&[".pyenv/versions", ".local/share/uv/python"])) =>
            {
                "conda/pyenv/uv"
            }
            _ => continue,
        };
        if !run(bin, &["uses", "--installed", package], 90).is_some_and(|v| v.trim().is_empty()) {
            continue;
        }
        let mut why = format!("也检测到 {mgr}，未发现已安装的 Homebrew 包依赖它");
        if package == "node" {
            let pk = packages(&prefix.join("lib/node_modules"));
            if !pk.is_empty() {
                why += &format!("，另有 {} 个全局包", pk.len())
            }
        }
        note(
            s,
            prefix.join("Cellar").join(package),
            format!("Homebrew 的 {package}"),
            why,
            format!("brew uses --installed {package}"),
        )
    }
}
fn envs(s: &mut Scan, i: &Index) {
    let Some(base) = conda(&s.opt.home) else {
        return;
    };
    let paths: Vec<_> = dirs(&base.join("envs"))
        .into_iter()
        .filter(|p| real_dir(&p.join("conda-meta")))
        .collect();
    if paths.is_empty() {
        return;
    }
    let names = paths.iter().map(|p| name(p).to_owned()).collect::<Vec<_>>();
    let mut roots = i.roots.clone();
    roots.extend(
        [
            ".zshrc",
            ".zshenv",
            ".zprofile",
            ".bashrc",
            ".bash_profile",
            "Library/Jupyter/kernels",
            "Library/LaunchAgents",
        ]
        .map(|r| s.opt.home.join(r))
        .into_iter()
        .filter(|p| p.exists()),
    );
    let refs = referenced_envs(&roots, &names).ok();
    let active = s.snap.envs();
    if refs.is_none() {
        s.warn("无法完整检查 conda 引用，未知环境只作提示")
    }
    for p in paths {
        let n = name(&p).to_owned();
        let busy = active.contains(&p)
            || s.snap.running(&format!("/envs/{n}/"))
            || s.snap.cwd.values().any(|d| d.starts_with(&p));
        if !busy && refs.as_ref().is_some_and(|v| v.contains(&n)) {
            continue;
        }
        let size = s.size(&p);
        let changed = date(modified(&p.join("conda-meta/history")));
        let known = refs.is_some() && s.snap.reliable && !i.incomplete;
        let (risk, reason) = if busy {
            (Info, "有进程在用该环境")
        } else if !known {
            (Info, "引用或进程检查不完整")
        } else {
            (Review, "在扫描范围内未发现项目、脚本或 Jupyter 引用")
        };
        let mut f = Finding::new(
            "runtime",
            format!("conda 环境 {n}"),
            size,
            risk,
            format!("{reason}，最后装包记录 {changed}"),
            vec![p],
        )
        .busy(busy);
        if risk == Review {
            f = f.hint("conda env list")
        }
        // A shared library hard link reported by lsof alone does not identify a Python environment.
        s.findings.push(f)
    }
}
pub fn scan(s: &mut Scan, i: &Index) {
    let nvm = env_dir("NVM_DIR", s.opt.home.join(".nvm"));
    tools(s, i, &nvm);
    npm(s, &nvm);
    brew_dupes(s);
    envs(s, i)
}
