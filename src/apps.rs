use crate::{GB, MB, model::*, scanner::usage, system::*};
use regex::Regex;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::LazyLock,
};

struct App {
    path: PathBuf,
    id: String,
    names: Vec<String>,
}
#[derive(Default)]
pub struct Apps {
    list: Vec<App>,
    ids: BTreeSet<String>,
    names: BTreeSet<String>,
}
fn norm(s: &str) -> String {
    s.to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect()
}
fn info(path: &Path) -> plist::Dictionary {
    let file = path.join("Contents/Info.plist");
    if !file.metadata().is_ok_and(|m| m.len() <= 16 * MB) {
        return Default::default();
    }
    regular(&file)
        .ok()
        .and_then(|f| plist::Value::from_reader(f).ok())
        .and_then(plist::Value::into_dictionary)
        .unwrap_or_default()
}
fn string(d: &plist::Dictionary, k: &str) -> String {
    d.get(k)
        .and_then(|s| s.as_string())
        .unwrap_or("")
        .to_owned()
}
fn clean_id(s: &str) -> String {
    static TEAM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Z0-9]{10}\.").unwrap());
    TEAM.replace(s.strip_prefix("group.").unwrap_or(s), "")
        .to_lowercase()
}
impl Apps {
    pub fn load(home: &Path) -> Self {
        let mut apps = Self::default();
        let mut paths = BTreeSet::new();
        for base in [
            "/Applications",
            "/System/Applications",
            "/System/Applications/Utilities",
            "Applications",
            "Downloads",
            "Desktop",
        ] {
            for dir in dirs(&home.join(base)) {
                if name(&dir).ends_with(".app") {
                    paths.insert(dir);
                } else if base == "/Applications" && !name(&dir).starts_with('.') {
                    paths.extend(dirs(&dir).into_iter().filter(|p| name(p).ends_with(".app")))
                }
            }
        }
        for path in paths {
            let d = info(&path);
            let id = string(&d, "CFBundleIdentifier");
            let mut names = vec![name(&path).trim_end_matches(".app").to_owned()];
            for k in ["CFBundleName", "CFBundleDisplayName", "CFBundleExecutable"] {
                let n = string(&d, k);
                if !n.is_empty() && !n.contains('/') && n != "." && n != ".." && !names.contains(&n)
                {
                    names.push(n)
                }
            }
            for sub in [
                "Library/LoginItems",
                "Helpers",
                "PlugIns",
                "XPCServices",
                "Frameworks",
                "MacOS",
                "Resources",
                "Library/LaunchServices",
            ] {
                for p in dirs(&path.join("Contents").join(sub)) {
                    if suffix(name(&p), &[".app", ".appex", ".xpc"]) {
                        let sid = string(&info(&p), "CFBundleIdentifier");
                        if !sid.is_empty() {
                            apps.ids.insert(clean_id(&sid));
                        }
                    }
                }
            }
            if !id.is_empty() {
                apps.ids.insert(clean_id(&id));
            }
            apps.names
                .extend(names.iter().map(|n| norm(n)).filter(|n| !n.is_empty()));
            apps.list.push(App { path, id, names });
        }
        apps
    }
    pub fn match_file(&self, file: &str) -> Option<&str> {
        let tokens = file
            .split(|c: char| !c.is_alphanumeric())
            .filter(|t| {
                t.len() >= 3
                    && !t.chars().all(|x| x.is_numeric())
                    && !matches!(
                        *t,
                        "desktop"
                            | "latest"
                            | "public"
                            | "apple"
                            | "silicon"
                            | "arm64"
                            | "aarch64"
                            | "x64"
                            | "x86"
                            | "amd64"
                            | "mac"
                            | "macos"
                            | "osx"
                            | "darwin"
                            | "universal"
                            | "setup"
                            | "installer"
                            | "install"
                            | "release"
                            | "stable"
                            | "beta"
                            | "app"
                            | "intel"
                            | "arm"
                            | "dmg"
                            | "pkg"
                            | "iso"
                            | "mpkg"
                            | "xip"
                    )
            })
            .collect::<Vec<_>>();
        self.list
            .iter()
            .find(|a| {
                a.names.iter().any(|n| {
                    tokens
                        .iter()
                        .any(|t| norm(n) == *t || t.len() >= 4 && norm(n).starts_with(*t))
                })
            })
            .map(|a| name(&a.path))
    }
    fn installed(&self, key: &str) -> bool {
        let n = norm(key);
        n.len() < 3
            || self.ids.iter().any(|id| {
                id == key
                    || id.starts_with(&format!("{key}."))
                    || key.starts_with(&format!("{id}."))
                    || id.split('.').any(|t| t == n)
            })
            || self
                .names
                .iter()
                .any(|v| v == &n || v.len() >= 4 && n.contains(v) || n.len() >= 4 && v.contains(&n))
    }
}
pub fn last_used(p: &Path) -> i64 {
    p.to_str()
        .and_then(|s| {
            run(
                "/usr/bin/mdls",
                &["-raw", "-name", "kMDItemLastUsedDate", s],
                10,
            )
        })
        .and_then(|s| chrono::DateTime::parse_from_str(s.trim(), "%Y-%m-%d %H:%M:%S %z").ok())
        .map_or(0, |d| d.timestamp())
}
fn versions(s: &mut Scan, apps: &Apps) {
    for a in &apps.list {
        if !a.path.starts_with("/Applications") {
            continue;
        }
        for fw in dirs(&a.path.join("Contents/Frameworks")) {
            if !name(&fw).ends_with(".framework") {
                continue;
            }
            let base = fw.join("Versions");
            let Ok(cur) = base.join("Current").canonicalize() else {
                continue;
            };
            let old = dirs(&base)
                .into_iter()
                .filter(|p| {
                    p != &cur
                        && name(p).contains('.')
                        && name(p).chars().all(|c| c.is_ascii_digit() || c == '.')
                })
                .collect::<Vec<_>>();
            if !old.is_empty() {
                let size = s.total(&old);
                s.add(Finding::new(
                    "apps",
                    format!("{} 旧版组件", name(&a.path)),
                    size,
                    Info,
                    format!("当前版本 {}，请通过应用自身更新，避免破坏签名", name(&cur)),
                    old,
                ))
            }
        }
        if a.id == "com.apple.Safari" || s.snap.busy(&a.path) {
            continue;
        }
        let size = s.size(&a.path);
        if size < 300 * MB {
            continue;
        }
        let used = last_used(&a.path);
        let lib = s.opt.home.join("Library");
        let mut paths = vec![];
        if !a.id.is_empty() && !a.id.contains('/') && a.id != ".." && a.id != "." {
            paths.extend(
                [
                    "Containers",
                    "Application Support",
                    "Caches",
                    "HTTPStorages",
                ]
                .map(|n| lib.join(n).join(&a.id)),
            )
        }
        paths.extend(
            a.names
                .iter()
                .map(|n| lib.join("Application Support").join(n)),
        );
        let latest = paths
            .iter()
            .filter(|p| real_dir(p))
            .map(|p| s.inv.stats(p).latest)
            .max()
            .unwrap_or(0);
        let last = latest.max(used);
        if last > 0 && s.age(last) < s.opt.app_days {
            continue;
        }
        let title = if last == 0 {
            "缺少使用记录"
        } else {
            "长期未用的应用"
        };
        s.add(Finding::new(
            "apps",
            format!("{title}  {}", name(&a.path)),
            size,
            if last > 0 { Review } else { Info },
            format!(
                "上次打开 {}，数据更新 {}，卸载前请确认应用和数据是否需要保留",
                date(used),
                date(latest)
            ),
            vec![a.path.clone()],
        ))
    }
}
fn sign_clones(s: &mut Scan) {
    let Some(t) = temp_root() else { return };
    for dir in dirs(&t.with_file_name("X")) {
        let Some(id) = name(&dir).strip_suffix(".code_sign_clone") else {
            continue;
        };
        let (busy, idle): (Vec<_>, Vec<_>) =
            children(&dir).into_iter().partition(|p| s.snap.busy(p));
        for (paths, in_use) in [(busy, true), (idle, false)] {
            if paths.is_empty() {
                continue;
            }
            let u = usage(&paths);
            let mut f = Finding::new(
                "apps",
                format!("{id} 的代码签名副本 ×{}", paths.len()),
                u.estimate,
                if in_use { Info } else { Review },
                format!("表面占用 {}，共享块可能使可回收量更小", human(u.alloc)),
                paths,
            )
            .amounts(u.logical, u.alloc, u.private)
            .busy(in_use);
            if !in_use && u.complete && u.estimate > 0 {
                f = f.trash(Kind::CodeSign)
            }
            s.add(f)
        }
    }
}
fn chrome(s: &mut Scan, base: &Path) -> String {
    let web = Regex::new(r"https?://([a-zA-Z0-9.-]+)").unwrap();
    let idb = Regex::new(r"^https?_(.+?)_\d+\.indexeddb\.(?:leveldb|blob)$").unwrap();
    let mut sites = BTreeMap::<String, u64>::new();
    for profile in dirs(&base.join("Chrome")) {
        if !profile.join("Preferences").is_file() {
            continue;
        }
        for d in dirs(&profile.join("Service Worker/CacheStorage")) {
            if let Some(m) = web.captures(&read_text(&d.join("index.txt"), 65536)) {
                *sites.entry(m[1].to_owned()).or_default() += s.size(&d)
            }
        }
        for d in dirs(&profile.join("IndexedDB")) {
            if let Some(m) = idb.captures(name(&d)) {
                *sites.entry(m[1].to_owned()).or_default() += s.size(&d)
            }
        }
    }
    let mut sorted = sites
        .into_iter()
        .filter(|(_, n)| *n >= 100 * MB)
        .collect::<Vec<_>>();
    sorted.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    sorted
        .into_iter()
        .take(5)
        .map(|(k, v)| format!("{k} {}", human(v)))
        .collect::<Vec<_>>()
        .join("、")
}
fn data(s: &mut Scan, apps: &Apps) {
    let lib = s.opt.home.join("Library");
    let system = "AddressBook CallHistoryDB CallHistoryTransactions CloudDocs Knowledge Animoji CrashReporter CloudKit FileProvider Dock Notifications NotificationCenter Shortcuts AppleMediaServices Containers Safari Mail Messages Photos Apple SystemConfiguration Calendar TCC Contacts CoreData ApplicationScripts Assistants MobileSync Spotlight Caches Metadata Keychains Calendars Siri Music Books Podcasts TV WebKit Logs FaceTime Reminders Notes Maps Homebrew pip pnpm bun node-gyp go-build yarn cocoapods puppeteer npm uv selenium huggingface ms-playwright node JetBrains";
    for sub in [
        "Application Support",
        "Containers",
        "Group Containers",
        "HTTPStorages",
        "WebKit",
        "Logs",
        "Saved Application State",
    ] {
        for dir in dirs(&lib.join(sub)) {
            let n = name(&dir);
            if s.opt.wants("docker")
                && matches!(
                    n,
                    "com.docker.docker" | "Docker Desktop" | "group.com.docker"
                )
            {
                continue;
            }
            let key = clean_id(n);
            if key.contains("com.apple.")
                || n.starts_with('.')
                || system.split_whitespace().any(|a| a == n)
            {
                continue;
            }
            let size = s.size(&dir);
            if size < s.opt.min {
                continue;
            }
            let big = size >= GB
                && matches!(
                    sub,
                    "Application Support" | "Containers" | "Group Containers"
                );
            let mut reason = if big {
                match n {
                    "com.tencent.xinWeChat" | "com.tencent.WeWorkMac" => {
                        "聊天记录和附件请在微信或企业微信的存储管理中处理".to_string()
                    }
                    "com.docker.docker" => "检查 Docker 镜像和卷，可运行 docker system df".into(),
                    "Google" => format!(
                        "通过 chrome://settings/content/all 管理网站数据  {}",
                        chrome(s, &dir)
                    ),
                    "Code" | "Cursor" => "编辑器用户数据，检查日志和扩展缓存，保留配置".into(),
                    "com.tinyspeck.slackmacgap"
                    | "ru.keepcoder.Telegram"
                    | "com.tencent.meeting" => "请从应用的设置中管理缓存和下载".into(),
                    _ => "大型应用数据，请从应用内部管理".into(),
                }
            } else {
                String::new()
            };
            let installed = apps.installed(&key) || s.snap.running(n);
            if installed && !big {
                continue;
            }
            let mut risk = Info;
            if !installed {
                if !reason.is_empty() {
                    reason.push('。')
                }
                let vendor = key.split('.').take(2).collect::<Vec<_>>().join(".") + ".";
                if key.matches('.').count() >= 2
                    && apps.ids.iter().any(|id| id.starts_with(&vendor))
                {
                    reason.push_str("同一开发者的其他应用仍在，可能是共享组件")
                } else {
                    risk = Review;
                    reason += &format!(
                        "未匹配已装应用，可能仍包含个人数据，最后更新 {}",
                        date(s.inv.stats(&dir).latest)
                    )
                }
            }
            s.add(Finding::new(
                "apps",
                format!("{n}（{sub}）"),
                size,
                risk,
                reason,
                vec![dir],
            ))
        }
    }
}
pub fn simulators(s: &mut Scan) {
    let section = if s.opt.wants("xcode") {
        "xcode"
    } else {
        "apps"
    };
    if !Path::new("/Library/Developer/CoreSimulator").is_dir() {
        return;
    }
    let list = run("/usr/bin/xcrun", &["simctl", "list", "devices", "-j"], 45)
        .and_then(|j| serde_json::from_str::<serde_json::Value>(&j).ok());
    if let Some(devices) = list.as_ref().and_then(|v| v["devices"].as_object()) {
        for (rt, rows) in devices {
            for d in rows.as_array().into_iter().flatten() {
                let Some(dir) = d["dataPath"].as_str().and_then(|v| Path::new(v).parent()) else {
                    continue;
                };
                if !dir.starts_with(s.opt.home.join("Library/Developer/CoreSimulator/Devices"))
                    || !real_dir(dir)
                {
                    continue;
                }
                let size = s.size(dir);
                let avail = d["isAvailable"].as_bool().unwrap_or(true);
                if avail && size < 500 * MB {
                    continue;
                }
                let booted = d["state"] == "Booted";
                let last = d["lastBootedAt"]
                    .as_str()
                    .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
                    .map_or(0, |v| v.timestamp());
                let why = if booted {
                    "正在运行".into()
                } else if !avail {
                    "运行时不可用，请确认是否保留设备数据".into()
                } else {
                    format!("上次启动 {}，抹除设备会清除应用与数据", date(last))
                };
                let risk = if booted || last > 0 && s.age(last) < 30 {
                    Info
                } else {
                    Review
                };
                let title = format!(
                    "模拟器 {}（{}）",
                    d["name"].as_str().unwrap_or("?"),
                    rt.trim_start_matches("com.apple.CoreSimulator.SimRuntime.")
                );
                s.add(
                    Finding::new(section, title, size, risk, why, vec![dir.to_owned()])
                        .busy(booted)
                        .hint("xcrun simctl list devices"),
                )
            }
        }
    } else {
        s.warn("无法获取模拟器设备列表")
    }
    if let Some(rt) = run("/usr/bin/xcrun", &["simctl", "runtime", "list"], 40)
        && let Some(m) = Regex::new(r"Total Disk Images:\s*(\d+)\s*\(([\d.]+)\s*([KMGT])")
            .unwrap()
            .captures(&rt)
        && let Some(bytes) = parse_size(&m[2], &m[3])
    {
        let names = Regex::new(r"(?m)^((?:iOS|watchOS|tvOS|visionOS|xrOS) [\d.]+)")
            .unwrap()
            .find_iter(&rt)
            .map(|v| v.as_str())
            .collect::<Vec<_>>()
            .join("、");
        s.add(
            Finding::new(
                section,
                format!("模拟器运行时 ×{}  {names}", &m[1]),
                bytes,
                Info,
                "在 Xcode 的组件设置中管理运行时",
                vec![],
            )
            .hint("xcrun simctl runtime list"),
        )
    }
    if s.opt.wants("xcode") {
        return;
    }
    let cache = PathBuf::from("/Library/Developer/CoreSimulator/Caches");
    if cache.is_dir() {
        let size = s.size(&cache);
        if size >= 500 * MB {
            s.add(Finding::new(
                "apps",
                "模拟器系统缓存",
                size,
                Info,
                "通过 Xcode 管理对应运行时",
                vec![cache],
            ))
        }
    }
}
pub fn scan(s: &mut Scan, apps: &Apps) {
    versions(s, apps);
    sign_clones(s);
    data(s, apps);
    if !s.opt.wants("xcode") {
        simulators(s)
    }
}
