use crate::{
    MB,
    apps::{Apps, last_used},
    duplicates::personal,
    model::*,
    scanner::usage,
    system::*,
};
use regex::Regex;
use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::LazyLock,
};

// Only these exact cache roots can use --yes. Generic caches may hold offline data.
const CACHES: &[(&str, &str, bool)] = &[
    (".npm/_cacache", "npm 下载缓存", true),
    (".npm/_npx", "npx 临时安装", false),
    ("Library/Caches/pip", "pip 缓存", true),
    (".cache/pip", "pip 缓存", true),
    (".cache/uv", "uv 缓存", false),
    (".bun/install/cache", "bun 缓存", false),
    ("Library/Caches/bun", "bun 缓存", false),
    ("Library/Caches/pnpm", "pnpm 缓存", false),
    ("Library/pnpm/store", "pnpm store", false),
    (".local/share/pnpm/store", "pnpm store", false),
    ("Library/Caches/Yarn", "Yarn 缓存", true),
    (".yarn/berry/cache", "Yarn 缓存", false),
    (".cache/yarn", "Yarn 缓存", true),
    ("Library/Caches/go-build", "Go 编译缓存", true),
    (".cargo/registry", "Cargo 注册表和依赖", false),
    (".cargo/git", "Cargo Git 依赖", false),
    ("Library/Caches/node-gyp", "node-gyp 头文件", true),
    (".cache/node-gyp", "node-gyp 头文件", true),
    (".gradle/caches", "Gradle 缓存", false),
    ("Library/Caches/CocoaPods", "CocoaPods 缓存", false),
    (".cache/puppeteer", "Puppeteer 浏览器", false),
    (
        "Library/Developer/Xcode/DerivedData",
        "Xcode DerivedData",
        false,
    ),
    (
        "Library/Developer/Xcode/iOS DeviceSupport",
        "iOS 设备调试符号",
        false,
    ),
    (
        "Library/Developer/Xcode/watchOS DeviceSupport",
        "watchOS 调试符号",
        false,
    ),
    (".cache/huggingface", "Hugging Face 模型和数据集", false),
    (".cache/torch", "Torch 模型缓存", false),
    (".cache/whisper", "Whisper 模型缓存", false),
];
pub fn auto_cache(home: &Path, p: &Path) -> bool {
    CACHES
        .iter()
        .any(|(rel, _, auto)| *auto && home.join(rel) == p)
}
pub fn cache_allowed(home: &Path, p: &Path) -> bool {
    CACHES.iter().any(|(rel, _, _)| home.join(rel) == p)
        || p.parent() == Some(home.join("Library/Caches/ms-playwright").as_path())
}
pub fn cache_tool_running(p: &Path, s: &Snapshot) -> bool {
    let path = p.to_string_lossy();
    if path.contains("/go-build") {
        s.tool(&["go", "gopls", "compile", "link"])
    } else if path.contains("/pip") {
        s.tool(&["pip", "pip3", "uv"]) || s.running(" -m pip")
    } else if path.contains("/.cargo/") {
        s.tool(&["cargo", "rustc", "rustup"])
    } else if path.contains("/Xcode/") {
        s.tool(&["xcodebuild", "Xcode", "swift", "swiftc"])
    } else {
        s.tool(&["npm", "yarn", "pnpm", "bun", "node", "npx", "node-gyp"])
    }
}
pub fn caches(s: &mut Scan) {
    let h = s.opt.home.clone();
    let mut covered = BTreeSet::new();
    for &(rel, label, auto) in CACHES {
        let p = h.join(rel);
        covered.insert(p.clone());
        if (s.opt.wants("xcode") && rel.starts_with("Library/Developer/Xcode/"))
            || (s.opt.wants("ai") && crate::inspect::ai_path(&h, &p))
        {
            continue;
        }
        if !real_dir(&p) {
            continue;
        }
        let size = s.size(&p);
        if size < 50 * MB {
            continue;
        }
        let hint = if rel.ends_with("pnpm/store") {
            "用 pnpm store prune 检查无引用的包"
        } else if rel.starts_with(".cargo/") {
            "其中可能有离线依赖或 Git 仓库，建议先检查"
        } else if rel.contains("huggingface") || rel.contains("whisper") || rel.contains("torch") {
            "可能包含仅存于本机的模型，请在对应工具中管理"
        } else {
            "移动后可能需要重新下载或编译"
        };
        let mut f = Finding::new(
            "cache",
            label,
            size,
            if auto { Safe } else { Review },
            hint,
            vec![p.clone()],
        );
        if !rel.starts_with(".cargo/")
            && !rel.ends_with("pnpm/store")
            && !rel.contains("huggingface")
            && !rel.contains("torch")
            && !rel.contains("whisper")
        {
            // Candidates count only what moving them frees: hard links and clones stay behind.
            let u = crate::scanner::usage(std::slice::from_ref(&p));
            f.size = u.estimate;
            f = f.trash(Kind::Cache).amounts(u.logical, u.alloc, u.private);
        }
        s.add(f.busy(cache_tool_running(&p, &s.snap)))
    }
    let gm = go_cache(&h);
    if real_dir(&gm) {
        let size = s.size(&gm);
        if size >= 50 * MB {
            s.add(
                Finding::new(
                    "cache",
                    "Go 模块缓存",
                    size,
                    Review,
                    "先检查离线模块和自动下载的工具链",
                    vec![gm],
                )
                .hint("go clean -modcache"),
            );
        }
    }
    if let Some(bin) = brew()
        && h.join("Library/Caches/Homebrew").is_dir()
    {
        covered.insert(h.join("Library/Caches/Homebrew"));
        if let Some(text) = run(bin, &["cleanup", "-n"], 30)
            && let Some(m) = Regex::new(r"free approximately ([\d.]+)\s*([KMGT])B")
                .unwrap()
                .captures(&text)
            && let Some(size) = parse_size(&m[1], &m[2])
            && size >= 50 * MB
        {
            s.add(
                Finding::new(
                    "cache",
                    "Homebrew 旧版本和下载缓存",
                    size,
                    Review,
                    "以 brew cleanup -n 的预览为准",
                    vec![],
                )
                .hint("brew cleanup"),
            )
        }
    }
    if let Some(base) = conda(&h) {
        let pkgs = base.join("pkgs");
        if real_dir(&pkgs) {
            let u = usage(std::slice::from_ref(&pkgs));
            if u.estimate >= 50 * MB {
                s.add(
                    Finding::new(
                        "cache",
                        "conda 安装包缓存",
                        u.estimate,
                        Review,
                        "排除仍有其他硬链接的文件，建议先预览",
                        vec![pkgs],
                    )
                    .amounts(u.logical, u.alloc, u.private)
                    .hint("conda clean -a --dry-run"),
                )
            }
        }
    }
    let pw = h.join("Library/Caches/ms-playwright");
    covered.insert(pw.clone());
    let mut groups: BTreeMap<String, Vec<(u64, PathBuf)>> = BTreeMap::new();
    for p in dirs(&pw) {
        if let Some((tool, v)) = name(&p).rsplit_once('-')
            && let Ok(v) = v.parse()
        {
            groups.entry(tool.to_string()).or_default().push((v, p))
        }
    }
    for (tool, mut versions) in groups {
        versions.sort();
        versions.pop();
        let old = versions.into_iter().map(|v| v.1).collect::<Vec<_>>();
        let size = s.total(&old);
        if size >= 50 * MB {
            s.add(
                Finding::new(
                    "cache",
                    format!("Playwright 旧版 {tool}"),
                    size,
                    Review,
                    "旧项目可能依赖特定版本，保留最新的一份",
                    old,
                )
                .trash(Kind::Cache),
            )
        }
    }
    for root in [h.join("Library/Caches"), h.join(".cache")] {
        for p in dirs(&root) {
            if (s.opt.wants("ai") && crate::inspect::ai_path(&h, &p))
                || name(&p).starts_with("com.apple.")
                || matches!(
                    name(&p),
                    "diskscan"
                        | "CloudKit"
                        | "GeoServices"
                        | "Metadata"
                        | "familycircled"
                        | "SiriTTS"
                        | "PassKit"
                        | "FamilyCircle"
                        | "com.crashlytics.data"
                        | "icloudmailagent"
                )
                || covered.iter().any(|q| q.starts_with(&p))
            {
                continue;
            }
            let size = s.size(&p);
            if size >= 100 * MB {
                s.add(Finding::new(
                    "cache",
                    short(&h, &p),
                    size,
                    Review,
                    "未明确识别用途，请在对应应用中检查",
                    vec![p],
                ))
            }
        }
    }
}
fn group(n: &str) -> String {
    static TAIL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[-_.][A-Za-z0-9]{6,}$").unwrap());
    static NUM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+").unwrap());
    NUM.replace_all(&TAIL.replace(n, ""), "#").to_string()
}
pub fn temporary(s: &mut Scan) {
    let Some(t) = temp_root() else {
        s.warn("未能确认当前用户的系统临时目录，已跳过 tmp");
        return;
    };
    let mut grouped = BTreeMap::<String, (u64, Vec<PathBuf>)>::new();
    for p in children(&t) {
        if name(&p).starts_with("com.apple.")
            || name(&p) == "TemporaryItems"
            || s.snap.busy(&p)
            || !p
                .symlink_metadata()
                .is_ok_and(|m| m.uid() == uid() && (m.is_dir() || m.is_file()))
        {
            continue;
        }
        let st = s.inv.stats(&p);
        // Extracted or copied files keep old mtimes; the entry's ctime shows when it arrived.
        let touched = st.latest.max(modified(&p)).max(changed(&p));
        if st.incomplete || s.age(touched) < s.opt.tmp_days {
            continue;
        }
        let g = grouped.entry(group(name(&p))).or_default();
        g.0 += st.bytes;
        g.1.push(p);
    }
    for (n, (size, paths)) in grouped {
        if size >= MB {
            let hint = if paths.len() >= 100 {
                "，同一来源积累很多文件，建议检查生成程序"
            } else {
                ""
            };
            s.add(
                Finding::new(
                    "tmp",
                    format!("{n} ×{}", paths.len()),
                    size,
                    Review,
                    format!("至少 {} 天未改动{hint}", s.opt.tmp_days),
                    paths,
                )
                .trash(Kind::Temporary),
            )
        }
    }
}

pub fn finished(job: &Path) -> bool {
    let state = read_text(&job.join("state.json"), MB);
    serde_json::from_str::<serde_json::Value>(&state)
        .ok()
        .and_then(|v| v.get("state")?.as_str().map(str::to_owned))
        .is_some_and(|state| {
            matches!(
                state.as_str(),
                "done"
                    | "failed"
                    | "error"
                    | "stopped"
                    | "cancelled"
                    | "canceled"
                    | "killed"
                    | "completed"
            )
        })
}
pub fn jobs(s: &mut Scan) {
    let base = s.opt.home.join(".claude/jobs");
    for job in dirs(&base) {
        let p = job.join("tmp");
        if !real_dir(&p) {
            continue;
        }
        let size = s.size(&p);
        if size < s.opt.min {
            continue;
        }
        let done = finished(&job);
        let mut f = Finding::new(
            "jobs",
            format!("Claude 后台任务 {} 的临时目录", name(&job)),
            size,
            if done { Review } else { Info },
            if done {
                "任务已结束，保留状态和时间线"
            } else {
                "仍在执行或状态未知"
            },
            vec![p],
        );
        if done {
            f = f.trash(Kind::Job)
        }
        s.add(f)
    }
    let tmp = temp_root();
    let mut findings = vec![];
    for (&pid, (parent, elapsed, cmd)) in &s.snap.procs {
        if *parent != 1
            || pid == std::process::id()
            || [
                "/System/",
                "/usr/libexec/",
                "/usr/sbin/",
                "/sbin/",
                "/Library/Apple/",
            ]
            .iter()
            .any(|p| cmd.starts_with(p))
            || cmd.contains(".app/Contents/")
        {
            continue;
        }
        let cwd = s.snap.cwd.get(&pid);
        let tail = cmd
            .split_whitespace()
            .next()
            .is_some_and(|bin| bin.ends_with("tail"))
            && (cmd.contains(" -f") || cmd.contains(" -F"));
        if !tail
            && !cwd.is_some_and(|d| {
                d.starts_with(&base)
                    || tmp.as_ref().is_some_and(|t| d.starts_with(t))
                    || matches!(d.try_exists(), Ok(false))
            })
        {
            continue;
        }
        let ports = run(
            "/usr/sbin/lsof",
            &[
                "-nP",
                "-a",
                "-p",
                &pid.to_string(),
                "-iTCP",
                "-sTCP:LISTEN",
                "-Fn",
            ],
            5,
        )
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.strip_prefix('n')?.rsplit_once(':')?.1.parse::<u16>().ok())
        .collect::<BTreeSet<_>>();
        let exe = cmd
            .split_whitespace()
            .next()
            .and_then(|c| Path::new(c).file_name())
            .unwrap_or_default()
            .to_string_lossy();
        let listening = if ports.is_empty() {
            String::new()
        } else {
            format!("，监听端口 {ports:?}")
        };
        findings.push(Finding::new(
            "jobs",
            format!("待核实进程 {exe}（PID {pid}）"),
            0,
            Info,
            format!("父进程为 1，已运行 {elapsed}{listening}，也可能是正常后台服务"),
            vec![],
        ))
    }
    for f in findings {
        s.add(f)
    }
}
const INSTALLERS: &[&str] = &[".dmg", ".pkg", ".mpkg", ".xip", ".iso"];
// Encrypted disk images (version 2 header) are often used as vaults, not installers.
fn encrypted_image(p: &Path) -> bool {
    use std::io::Read;
    let mut head = [0u8; 8];
    regular(p).and_then(|mut f| f.read_exact(&mut head)).is_ok() && &head == b"encrcdsa"
}
fn changed(p: &Path) -> i64 {
    p.symlink_metadata().map_or(0, |m| m.ctime())
}
pub fn download_file(home: &Path, p: &Path) -> bool {
    (p.starts_with(home.join("Downloads")) || p.starts_with(home.join("Desktop")))
        && personal(home, p)
        && p.is_file()
}
pub fn downloads(s: &mut Scan, apps: &Apps) {
    let h = s.opt.home.clone();
    for base in ["Downloads", "Desktop", "Documents", "Movies", "Music"] {
        let root = h.join(base);
        if !real_dir(&root) {
            continue;
        }
        let download = matches!(base, "Downloads" | "Desktop");
        let mut stack = vec![(root, 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            for p in children(&dir) {
                let Ok(m) = p.symlink_metadata() else {
                    continue;
                };
                if dataless(&m) || m.is_symlink() || name(&p).starts_with('.') {
                    continue;
                }
                let low = name(&p).to_lowercase();
                if m.is_dir() {
                    if download && low.ends_with(".app") {
                        let size = s.size(&p);
                        s.add(Finding::new(
                            "downloads",
                            short(&h, &p),
                            size,
                            Info,
                            "应用仍在下载或桌面目录，可按需移到 /Applications",
                            vec![p],
                        ))
                    } else if (!download || depth < 2)
                        && !suffix(
                            &low,
                            &[
                                ".app",
                                ".photoslibrary",
                                ".musiclibrary",
                                ".tvlibrary",
                                ".imovielibrary",
                                ".fcpbundle",
                                ".theater",
                                ".bundle",
                            ],
                        )
                    {
                        stack.push((p, depth + 1))
                    }
                    continue;
                }
                if !m.is_file() {
                    continue;
                }
                let size = m.blocks() * 512;
                // Extracted or copied files keep old mtimes; ctime shows when they arrived here.
                let touched = m.mtime().max(m.ctime());
                let vault = low.ends_with(".dmg") && encrypted_image(&p);
                let why = if download && vault && size >= MB {
                    "加密磁盘映像，可能存有个人资料，请自行确认".to_owned()
                } else if download && suffix(&low, INSTALLERS) && size >= MB {
                    apps.match_file(&low)
                        .map(|a| format!("文件名与已安装的 {a} 相似，请核对安装包版本"))
                        .unwrap_or_else(|| format!("安装包，修改于 {}", date(m.mtime())))
                } else if download && size >= 200 * MB && s.age(touched) >= 180 {
                    format!("大文件，约 {} 天未改动", s.age(touched))
                } else if !download && size >= 500 * MB {
                    format!(
                        "个人大文件，最后打开或改动于 {}",
                        date(last_used(&p).max(m.mtime()))
                    )
                } else {
                    continue;
                };
                // Another hard link keeps the data alive, and clones free only their private blocks.
                let linked = m.nlink() > 1;
                let can = download
                    && !linked
                    && !vault
                    && download_file(&h, &p)
                    && !suffix(&low, &crate::scanner::ARCHIVES);
                let why = if linked {
                    format!("{why}，另有硬链接，移走这一个不会腾出空间")
                } else {
                    why
                };
                let u = crate::scanner::usage(std::slice::from_ref(&p));
                let mut f = Finding::new(
                    "downloads",
                    short(&h, &p),
                    u.estimate,
                    if can { Review } else { Info },
                    why,
                    vec![p],
                )
                .amounts(u.logical, u.alloc, u.private);
                if can {
                    f = f.trash(Kind::Download)
                }
                s.add(f)
            }
        }
    }
}
