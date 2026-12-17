// What counts as reclaimable, and the matching checks repeated right before anything is removed.
use crate::{
    GB, MB,
    locs::Locs,
    model::*,
    walk::{self, linkish, touched, walk},
};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub fn join(base: &Path, parts: &[&str]) -> PathBuf {
    let mut p = base.to_path_buf();
    for x in parts {
        p.push(x)
    }
    p
}
pub fn children(p: &Path) -> Vec<PathBuf> {
    let mut v: Vec<_> = fs::read_dir(p)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .collect();
    v.sort();
    v
}
// Children together with the metadata the directory listing already carries. On Windows this
// needs no extra file opens, unlike symlink_metadata on each path, so use it in every hot loop.
pub fn entries(p: &Path) -> Vec<(PathBuf, fs::Metadata)> {
    let mut v: Vec<_> = fs::read_dir(p)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.metadata().ok().map(|m| (e.path(), m)))
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}
pub fn plain_dir(m: &fs::Metadata) -> bool {
    m.is_dir() && !linkish(m) && !walk::cloud(m)
}
fn meta(p: &Path) -> Option<fs::Metadata> {
    fs::symlink_metadata(p).ok()
}
pub fn real_dir(p: &Path) -> bool {
    meta(p).is_some_and(|m| m.is_dir() && !linkish(&m))
}
pub fn real_file(p: &Path) -> bool {
    meta(p).is_some_and(|m| m.is_file() && !linkish(&m) && !walk::cloud(&m))
}
fn ext(p: &Path) -> String {
    p.extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default()
}
fn denied(s: &Scan) -> &'static str {
    if s.admin {
        "部分内容无法读取"
    } else {
        "部分内容要以管理员身份运行才能读取"
    }
}

// ---------- temporary files ----------

pub fn temp(s: &mut Scan) {
    for root in s.locs.temp_roots() {
        let label = if root == s.locs.temp {
            "用户临时文件夹"
        } else {
            "Windows 临时文件夹"
        };
        let Ok(read) = fs::read_dir(&root) else {
            if root.exists() {
                let why = denied(s);
                s.add(Finding::new("temp", label, 0, Info, why, vec![root]));
            }
            continue;
        };
        let (mut targets, mut size) = (vec![], 0);
        let (mut recent, mut recent_bytes, mut skipped) = (0, 0, 0);
        for e in read.flatten() {
            let p = e.path();
            let Ok(m) = e.metadata() else {
                skipped += 1;
                continue;
            };
            if linkish(&m) {
                skipped += 1;
                continue;
            }
            let w = walk(&p, true);
            if w.incomplete {
                skipped += 1;
                continue;
            }
            if s.age(w.latest) < s.opt.temp_days {
                recent += 1;
                recent_bytes += w.bytes;
                continue;
            }
            size += w.bytes;
            targets.push(Target {
                path: p,
                stamp: w.stamp,
            });
        }
        let mut reason = format!("{} 项超过 {} 天没有改动", targets.len(), s.opt.temp_days);
        if recent > 0 {
            reason.push_str(&format!(
                "；{recent} 项（{}）是近期的，保留",
                human(recent_bytes)
            ));
        }
        if skipped > 0 {
            reason.push_str(&format!(
                "；{skipped} 项是链接、正在使用或无法完整读取，跳过"
            ));
        }
        if size < s.opt.min.max(1) {
            continue;
        }
        let f = Finding::new("temp", label, size, Safe, reason, vec![root]);
        s.add(f.act(Kind::Temp, targets))
    }
}
pub fn temp_allowed(l: &Locs, p: &Path) -> bool {
    p.parent()
        .is_some_and(|d| l.temp_roots().iter().any(|r| r == d))
        && meta(p).is_some_and(|m| !linkish(&m))
}

// ---------- crash dumps and error reports ----------

struct CrashRoot {
    label: &'static str,
    dir: PathBuf,
    dumps_only: bool,
    nested: bool,
}
fn crash_roots(l: &Locs) -> Vec<CrashRoot> {
    let root = |label, dir: PathBuf, dumps_only, nested| CrashRoot {
        label,
        dir,
        dumps_only,
        nested,
    };
    let wer = |base: &Path, last| join(base, &["Microsoft", "Windows", "WER", last]);
    vec![
        root("应用崩溃转储", l.local.join("CrashDumps"), true, false),
        root("系统小型转储", l.windows.join("Minidump"), true, false),
        root(
            "内核实时转储",
            l.windows.join("LiveKernelReports"),
            true,
            true,
        ),
        root(
            "错误报告存档",
            wer(&l.program_data, "ReportArchive"),
            false,
            false,
        ),
        root(
            "错误报告队列",
            wer(&l.program_data, "ReportQueue"),
            false,
            false,
        ),
        root(
            "用户错误报告存档",
            wer(&l.local, "ReportArchive"),
            false,
            false,
        ),
        root(
            "用户错误报告队列",
            wer(&l.local, "ReportQueue"),
            false,
            false,
        ),
    ]
}
fn crash_entries(r: &CrashRoot) -> Vec<PathBuf> {
    let dump = |p: &Path| real_file(p) && ext(p) == "dmp";
    let mut out = vec![];
    for p in children(&r.dir) {
        let Some(m) = meta(&p) else { continue };
        if linkish(&m) {
            continue;
        }
        if m.is_dir() {
            if r.nested {
                out.extend(children(&p).into_iter().filter(|q| dump(q)))
            } else if !r.dumps_only {
                out.push(p)
            }
        } else if m.is_file() && (!r.dumps_only || dump(&p)) {
            out.push(p)
        }
    }
    out
}
pub fn crash(s: &mut Scan) {
    let l = s.locs.clone();
    for r in crash_roots(&l) {
        if !r.dir.exists() {
            continue;
        }
        if fs::read_dir(&r.dir).is_err() {
            let why = denied(s);
            s.add(Finding::new("crash", r.label, 0, Info, why, vec![r.dir]));
            continue;
        }
        let (mut targets, mut size, mut recent) = (vec![], 0, 0);
        for p in crash_entries(&r) {
            let w = walk(&p, true);
            if w.incomplete {
                continue;
            }
            if s.age(w.latest) < s.opt.temp_days {
                recent += 1;
                continue;
            }
            size += w.bytes;
            targets.push(Target {
                path: p,
                stamp: w.stamp,
            });
        }
        if size < s.opt.min.max(1) {
            continue;
        }
        let mut reason = format!(
            "{} 项超过 {} 天，只用于排查崩溃原因",
            targets.len(),
            s.opt.temp_days
        );
        if recent > 0 {
            reason.push_str(&format!("；{recent} 项是近期的，保留"));
        }
        let f = Finding::new("crash", r.label, size, Safe, reason, vec![r.dir]);
        s.add(f.act(Kind::Crash, targets))
    }
    let mem = l.windows.join("MEMORY.DMP");
    if real_file(&mem) {
        let w = walk(&mem, true);
        if !w.incomplete && s.age(w.latest) >= s.opt.temp_days && w.bytes >= s.opt.min {
            let reason = format!("生成于 {}，只用于排查蓝屏原因", date(w.latest));
            let f = Finding::new(
                "crash",
                "完整内存转储",
                w.bytes,
                Safe,
                reason,
                vec![mem.clone()],
            );
            s.add(f.act(
                Kind::Crash,
                vec![Target {
                    path: mem,
                    stamp: w.stamp,
                }],
            ))
        }
    }
}
pub fn crash_allowed(l: &Locs, p: &Path) -> bool {
    if p == l.windows.join("MEMORY.DMP") {
        return real_file(p);
    }
    crash_roots(l)
        .iter()
        .any(|r| p.starts_with(&r.dir) && crash_entries(r).iter().any(|q| q == p))
}

// ---------- caches ----------

#[derive(Clone, Copy)]
enum Base {
    Local,
    Roaming,
    Home,
}
struct Cache {
    base: Base,
    rel: &'static [&'static str],
    label: &'static str,
    procs: &'static [&'static str],
    // None: removable after confirmation. Some(hint): only reported, with the proper way to clean it.
    advice: Option<&'static str>,
}
const fn c(
    base: Base,
    rel: &'static [&'static str],
    label: &'static str,
    procs: &'static [&'static str],
    advice: Option<&'static str>,
) -> Cache {
    Cache {
        base,
        rel,
        label,
        procs,
        advice,
    }
}
use Base::*;
const NUGET: &[&str] = &["dotnet.exe", "msbuild.exe", "nuget.exe", "devenv.exe"];
const CODE: &[&str] = &["code.exe"];
const CACHES: &[Cache] = &[
    c(Local, &["npm-cache", "_cacache"], "npm 下载缓存", &[], None),
    c(Local, &["npm-cache", "_npx"], "npx 临时安装", &[], None),
    c(
        Local,
        &["pip", "Cache"],
        "pip 缓存",
        &["pip.exe", "pip3.exe"],
        None,
    ),
    c(Local, &["uv", "cache"], "uv 缓存", &["uv.exe"], None),
    c(Local, &["Yarn", "Cache"], "Yarn 缓存", &[], None),
    c(Local, &["go-build"], "Go 编译缓存", &["go.exe"], None),
    c(Local, &["node-gyp", "Cache"], "node-gyp 头文件", &[], None),
    c(
        Local,
        &["electron", "Cache"],
        "Electron 下载缓存",
        &[],
        None,
    ),
    c(
        Local,
        &["electron-builder", "Cache"],
        "electron-builder 缓存",
        &[],
        None,
    ),
    c(Local, &["ms-playwright"], "Playwright 浏览器", &[], None),
    c(
        Local,
        &["NuGet", "v3-cache"],
        "NuGet HTTP 缓存",
        NUGET,
        None,
    ),
    c(Local, &["NuGet", "Cache"], "NuGet 旧版缓存", NUGET, None),
    c(Home, &[".nuget", "packages"], "NuGet 全局包", NUGET, None),
    c(
        Home,
        &[".gradle", "caches"],
        "Gradle 缓存",
        &["java.exe", "gradle.exe"],
        None,
    ),
    c(Local, &["D3DSCache"], "DirectX 着色器缓存", &[], None),
    c(
        Local,
        &["NVIDIA", "DXCache"],
        "NVIDIA 着色器缓存",
        &[],
        None,
    ),
    c(
        Local,
        &["NVIDIA", "GLCache"],
        "NVIDIA OpenGL 缓存",
        &[],
        None,
    ),
    c(
        Local,
        &["Microsoft", "Windows", "INetCache"],
        "Internet 临时文件",
        &[],
        None,
    ),
    c(Roaming, &["Code", "Cache"], "VS Code 缓存", CODE, None),
    c(
        Roaming,
        &["Code", "CachedData"],
        "VS Code 编译缓存",
        CODE,
        None,
    ),
    c(
        Roaming,
        &["Code", "CachedExtensionVSIXs"],
        "VS Code 扩展安装包",
        CODE,
        None,
    ),
    c(
        Roaming,
        &["Code", "Code Cache"],
        "VS Code 脚本缓存",
        CODE,
        None,
    ),
    c(
        Roaming,
        &["Slack", "Cache"],
        "Slack 缓存",
        &["slack.exe"],
        None,
    ),
    c(
        Roaming,
        &["Slack", "Code Cache"],
        "Slack 脚本缓存",
        &["slack.exe"],
        None,
    ),
    c(
        Roaming,
        &["discord", "Cache"],
        "Discord 缓存",
        &["discord.exe"],
        None,
    ),
    c(
        Roaming,
        &["discord", "Code Cache"],
        "Discord 脚本缓存",
        &["discord.exe"],
        None,
    ),
    c(
        Roaming,
        &["Microsoft", "Teams", "Cache"],
        "Teams（经典版）缓存",
        &["teams.exe"],
        None,
    ),
    c(
        Local,
        &["pnpm", "store"],
        "pnpm 存储",
        &[],
        Some("用 pnpm store prune 清掉没有项目引用的包"),
    ),
    c(
        Home,
        &[".cargo", "registry"],
        "Cargo 注册表",
        &[],
        Some("可能有离线依赖；可用 cargo install cargo-cache 后运行 cargo cache -a"),
    ),
    c(
        Home,
        &[".m2", "repository"],
        "Maven 本地仓库",
        &[],
        Some("可能有本地 install 的构件，确认后再删"),
    ),
    c(
        Home,
        &[".rustup", "toolchains"],
        "Rust 工具链",
        &[],
        Some("用 rustup toolchain list 查看，rustup toolchain uninstall 卸载不用的版本"),
    ),
    c(
        Home,
        &["miniconda3", "pkgs"],
        "conda 安装包缓存",
        &[],
        Some("运行 conda clean -a"),
    ),
    c(
        Home,
        &["anaconda3", "pkgs"],
        "conda 安装包缓存",
        &[],
        Some("运行 conda clean -a"),
    ),
];
const CHROMIUM: &[(&str, &[&str], &str)] = &[
    ("Chrome", &["Google", "Chrome", "User Data"], "chrome.exe"),
    ("Edge", &["Microsoft", "Edge", "User Data"], "msedge.exe"),
    (
        "Brave",
        &["BraveSoftware", "Brave-Browser", "User Data"],
        "brave.exe",
    ),
];

pub struct CacheSet {
    pub label: String,
    pub paths: Vec<PathBuf>,
    pub procs: Vec<&'static str>,
    pub advice: Option<&'static str>,
}
fn chromium_caches(user_data: &Path) -> Vec<PathBuf> {
    let mut v = vec![];
    for prof in children(user_data) {
        let n = name(&prof);
        if !(n == "Default" || n.starts_with("Profile ") || n == "Guest Profile")
            || !real_dir(&prof)
        {
            continue;
        }
        for parts in [&["Cache", "Cache_Data"][..], &["Code Cache"], &["GPUCache"]] {
            let p = join(&prof, parts);
            if real_dir(&p) {
                v.push(p)
            }
        }
    }
    for n in ["ShaderCache", "GrShaderCache", "GraphiteDawnCache"] {
        let p = user_data.join(n);
        if real_dir(&p) {
            v.push(p)
        }
    }
    v
}
pub fn cache_sets(l: &Locs) -> Vec<CacheSet> {
    let mut out: Vec<CacheSet> = CACHES
        .iter()
        .map(|c| {
            let base = match c.base {
                Local => &l.local,
                Roaming => &l.roaming,
                Home => &l.home,
            };
            CacheSet {
                label: c.label.into(),
                paths: vec![join(base, c.rel)],
                procs: c.procs.to_vec(),
                advice: c.advice,
            }
        })
        .filter(|c| real_dir(&c.paths[0]))
        .collect();
    for (label, rel, exe) in CHROMIUM {
        let paths = chromium_caches(&join(&l.local, rel));
        if !paths.is_empty() {
            out.push(CacheSet {
                label: format!("{label} 浏览器缓存"),
                paths,
                procs: vec![exe],
                advice: None,
            })
        }
    }
    let firefox: Vec<_> = children(&join(&l.local, &["Mozilla", "Firefox", "Profiles"]))
        .into_iter()
        .map(|p| p.join("cache2"))
        .filter(|p| real_dir(p))
        .collect();
    if !firefox.is_empty() {
        out.push(CacheSet {
            label: "Firefox 浏览器缓存".into(),
            paths: firefox,
            procs: vec!["firefox.exe"],
            advice: None,
        })
    }
    out
}
pub fn cache(s: &mut Scan) {
    for set in cache_sets(&s.locs.clone()) {
        let walks: Vec<_> = set.paths.iter().map(|p| walk(p, false)).collect();
        let size: u64 = walks.iter().map(|w| w.bytes).sum();
        if size < s.opt.min.max(1) {
            continue;
        }
        let mut f = Finding::new("cache", &set.label, size, Review, "", set.paths.clone())
            .procs(&set.procs);
        match set.advice {
            Some(hint) => {
                f.risk = Info;
                f.reason = "可能含有无法重新下载的内容，不直接删除".into();
                f = f.hint(hint)
            }
            None => {
                f.reason = "清空目录内容，用到时会重新下载或生成".into();
                if walks.iter().any(|w| w.incomplete) {
                    f.reason.push_str("；部分文件正在使用或无法读取，会跳过");
                }
                let targets = set
                    .paths
                    .iter()
                    .map(|p| Target {
                        path: p.clone(),
                        stamp: None,
                    })
                    .collect();
                f = f.act(Kind::Cache, targets)
            }
        }
        s.add(f)
    }
}
pub fn cache_allowed(l: &Locs, p: &Path) -> Option<Vec<&'static str>> {
    cache_sets(l)
        .into_iter()
        .find(|c| c.advice.is_none() && c.paths.iter().any(|q| q == p))
        .map(|c| c.procs)
        .filter(|_| real_dir(p))
}

// ---------- downloads and personal files ----------

const INSTALLERS: &[&str] = &[
    "exe",
    "msi",
    "msix",
    "msixbundle",
    "appx",
    "appxbundle",
    "iso",
];
pub fn download_reason(p: &Path, m: &fs::Metadata, now: i64) -> Option<String> {
    let (size, age) = (m.len(), (now - touched(m)).max(0) / 86400);
    if INSTALLERS.contains(&ext(p).as_str()) && size >= MB && age >= 30 {
        Some(format!("安装包，约 {age} 天前下载"))
    } else if size >= 200 * MB && age >= 180 {
        Some(format!("大文件，约 {age} 天未改动"))
    } else {
        None
    }
}
fn files(root: &Path, depth: u8, out: &mut Vec<(PathBuf, fs::Metadata)>) {
    for (p, m) in entries(root) {
        if linkish(&m) || walk::cloud(&m) {
            continue;
        }
        if m.is_dir() {
            if depth > 0 {
                files(&p, depth - 1, out)
            }
        } else if m.is_file() {
            out.push((p, m))
        }
    }
}
pub fn downloads(s: &mut Scan) {
    let mut found = vec![];
    files(&s.locs.downloads(), 3, &mut found);
    for (p, m) in found {
        let Some(why) = download_reason(&p, &m, s.now) else {
            continue;
        };
        let w = walk(&p, true);
        if w.incomplete || w.bytes < s.opt.min.max(1) {
            continue;
        }
        let f = Finding::new(
            "downloads",
            s.locs.short(&p),
            w.bytes,
            Review,
            why,
            vec![p.clone()],
        );
        s.add(f.act(
            Kind::Download,
            vec![Target {
                path: p,
                stamp: w.stamp,
            }],
        ))
    }
    for dir in ["Desktop", "Documents", "Videos", "Pictures", "Music"] {
        let mut found = vec![];
        files(&s.locs.home.join(dir), 4, &mut found);
        for (p, m) in found.into_iter().filter(|(_, m)| m.len() >= GB) {
            let reason = format!("个人大文件，最后改动于 {}", date(touched(&m)));
            s.add(Finding::new(
                "downloads",
                s.locs.short(&p),
                m.len(),
                Info,
                reason,
                vec![p],
            ))
        }
    }
}
pub fn download_allowed(l: &Locs, p: &Path, now: i64) -> bool {
    let dl = l.downloads();
    p.starts_with(&dl)
        && p != dl
        && real_file(p)
        && meta(p).is_some_and(|m| download_reason(p, &m, now).is_some())
}

// ---------- Windows components: advice only ----------

const UPGRADE: &str = "设置 → 系统 → 存储 → 临时文件，勾选「以前的 Windows 安装」或「Windows 升级日志文件」；系统也会在 10 天后自动删除";
pub fn system(s: &mut Scan) {
    let l = s.locs.clone();
    let wsl = "虚拟磁盘不会自动缩小：先在里面清理（例如 docker system prune），再运行 wsl --shutdown，然后用 Optimize-VHD 或 diskpart 的 compact vdisk 压缩";
    let mut items: Vec<(&str, PathBuf, &str)> = vec![
        (
            "Windows 更新下载缓存",
            join(&l.windows, &["SoftwareDistribution", "Download"]),
            "设置 → 系统 → 存储 → 临时文件，勾选「Windows 更新清理」；或运行 cleanmgr",
        ),
        (
            "传递优化缓存",
            join(
                &l.windows,
                &[
                    "ServiceProfiles",
                    "NetworkService",
                    "AppData",
                    "Local",
                    "Microsoft",
                    "Windows",
                    "DeliveryOptimization",
                    "Cache",
                ],
            ),
            "设置 → 系统 → 存储 → 临时文件，勾选「传递优化文件」；或在 PowerShell 运行 Delete-DeliveryOptimizationCache",
        ),
        ("以前的 Windows 安装", l.drive.join("Windows.old"), UPGRADE),
        (
            "Windows 升级临时文件",
            l.drive.join("$Windows.~BT"),
            UPGRADE,
        ),
        (
            "Windows 升级临时文件",
            l.drive.join("$Windows.~WS"),
            UPGRADE,
        ),
        ("恢复环境更新临时文件", l.drive.join("$WinREAgent"), UPGRADE),
        (
            "组件存储 WinSxS",
            l.windows.join("WinSxS"),
            "其中大量文件是硬链接，这里的大小偏大。以管理员身份运行 DISM /Online /Cleanup-Image /AnalyzeComponentStore 查看可回收量，再用 /StartComponentCleanup 清理",
        ),
        (
            "Windows Installer 缓存",
            l.windows.join("Installer"),
            "修复和卸载软件时要用，不要手动删除",
        ),
        (
            "安装程序包缓存",
            l.program_data.join("Package Cache"),
            "Visual Studio 等安装程序要用，删除会导致修复、卸载失败",
        ),
        ("回收站", l.drive.join("$Recycle.Bin"), "在回收站里清空"),
        (
            "Docker Desktop 数据",
            join(&l.local, &["Docker", "wsl"]),
            wsl,
        ),
        (
            "Docker Desktop 数据",
            join(&l.program_data, &["DockerDesktop", "vm-data"]),
            wsl,
        ),
    ];
    for p in children(&l.local.join("Packages")) {
        let state = p.join("LocalState");
        if children(&state).iter().any(|f| ext(f) == "vhdx") {
            items.push(("WSL 发行版虚拟磁盘", state, wsl))
        }
    }
    for (label, p, hint) in items {
        if !p.exists() {
            continue;
        }
        // Large folders were already measured by the whole-drive walk.
        let (bytes, incomplete) = match s.tree.as_ref().and_then(|t| t.get(&p)) {
            Some(v) => v,
            None => {
                let w = walk(&p, false);
                (w.bytes, w.incomplete)
            }
        };
        if bytes < s.opt.min.max(1) {
            continue;
        }
        let reason = if incomplete {
            format!("由 Windows 或应用管理，{}，实际可能更大", denied(s))
        } else {
            "由 Windows 或应用管理".into()
        };
        s.add(Finding::new("system", label, bytes, Info, reason, vec![p]).hint(hint))
    }
    let files: [(&str, &str, &str); 3] = [
        (
            "hiberfil.sys",
            "休眠文件",
            "不用休眠和快速启动时，以管理员身份运行 powercfg /h off 可删除",
        ),
        (
            "pagefile.sys",
            "分页文件",
            "由系统管理；如需调整，在「高级系统设置 → 性能 → 虚拟内存」中设置",
        ),
        ("swapfile.sys", "应用交换文件", "由系统管理"),
    ];
    // The directory listing carries the size even for files the system keeps open.
    if let Ok(read) = fs::read_dir(&l.drive) {
        for e in read.flatten() {
            let n = e.file_name().to_string_lossy().to_lowercase();
            let Some((_, label, hint)) = files.iter().find(|(f, _, _)| *f == n) else {
                continue;
            };
            let Ok(m) = e.metadata() else { continue };
            if m.len() >= s.opt.min.max(1) {
                let f = Finding::new(
                    "system",
                    *label,
                    m.len(),
                    Info,
                    "由 Windows 管理",
                    vec![e.path()],
                );
                s.add(f.hint(*hint))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rules_follow_locations() {
        let t = tempfile::tempdir().unwrap();
        let l = Locs::under(t.path());
        fs::create_dir_all(&l.temp).unwrap();
        fs::write(l.temp.join("a.tmp"), b"x").unwrap();
        fs::create_dir_all(l.temp.join("d/e")).unwrap();
        assert!(temp_allowed(&l, &l.temp.join("a.tmp")));
        assert!(!temp_allowed(&l, &l.temp.join("d/e")));
        assert!(!temp_allowed(&l, &l.temp));
        let dumps = l.local.join("CrashDumps");
        fs::create_dir_all(&dumps).unwrap();
        fs::write(dumps.join("app.dmp"), b"x").unwrap();
        fs::write(dumps.join("notes.txt"), b"x").unwrap();
        assert!(crash_allowed(&l, &dumps.join("app.dmp")));
        assert!(!crash_allowed(&l, &dumps.join("notes.txt")));
        let pip = join(&l.local, &["pip", "Cache"]);
        fs::create_dir_all(&pip).unwrap();
        assert!(cache_allowed(&l, &pip).is_some());
        assert!(cache_allowed(&l, &l.local.join("pip")).is_none());
        let cargo = join(&l.home, &[".cargo", "registry"]);
        fs::create_dir_all(&cargo).unwrap();
        assert!(cache_allowed(&l, &cargo).is_none());
        let profile = join(
            &l.local,
            &["Google", "Chrome", "User Data", "Profile 1", "Code Cache"],
        );
        fs::create_dir_all(&profile).unwrap();
        assert_eq!(cache_allowed(&l, &profile), Some(vec!["chrome.exe"]));
    }
}
