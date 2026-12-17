//! Advisory inventory. None of these probes creates a cleanup action.
use crate::{apps, model::*, projects::Index, system::run};
use std::{
    fs,
    io::Cursor,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
};
fn record(s: &mut Scan, section: &str, title: &str, p: &Path, why: &str) {
    let Ok(m) = p.symlink_metadata() else { return };
    if (!m.is_file() && !m.is_dir()) || dataless(&m) || p.canonicalize().as_deref().ok() != Some(p)
    {
        return;
    }
    if s.findings.iter().any(|f| f.paths.iter().any(|q| q == p)) {
        return;
    }
    let stats = s.inv.stats(p);
    let mut f = Finding::new(section, title, stats.bytes, Info, why, vec![p.to_owned()]);
    if m.is_file() {
        f = f.amounts(m.len(), m.blocks() * 512, None)
    }
    if stats.incomplete {
        f.block("部分内容无法读取，容量可能偏小")
    }
    s.add(f)
}
fn note(s: &mut Scan, section: &str, title: &str, why: &str) {
    s.add(Finding::new(section, title, 0, Info, why, vec![]))
}
fn snapshot_counts(data: &str) -> Option<(usize, usize)> {
    let v = plist::Value::from_reader(Cursor::new(data.as_bytes())).ok()?;
    let rows = v.as_dictionary()?.get("Snapshots")?.as_array()?;
    let updates = rows
        .iter()
        .filter(|r| {
            r.as_dictionary()
                .and_then(|d| d.get("SnapshotName").or_else(|| d.get("Name")))
                .and_then(|v| v.as_string())
                .is_some_and(|n| n.starts_with("com.apple.os.update"))
        })
        .count();
    Some((rows.len(), updates))
}
pub fn system(s: &mut Scan) {
    for (mount, label) in [("/", "系统卷"), ("/System/Volumes/Data", "数据卷")] {
        if let Some((n, u)) = run(
            "/usr/sbin/diskutil",
            &["apfs", "listSnapshots", mount, "-plist"],
            15,
        )
        .and_then(|v| snapshot_counts(&v))
        {
            note(
                s,
                "system",
                &format!("{label} APFS 快照 ×{n}"),
                &format!("其中 {u} 个系统更新快照。由系统管理，未计入候选空间"),
            )
        } else {
            s.warn(format!("无法核实{label}快照，数量未知"))
        }
    }
    for (p, t) in [
        (
            "/System/Volumes/Data/.PreviousSystemInformation",
            "旧系统信息",
        ),
        ("/System/Volumes/Data/macOS Install Data", "macOS 安装数据"),
        ("/System/Volumes/Data/MobileSoftwareUpdate", "系统更新暂存"),
        ("/System/Volumes/Update", "系统更新卷"),
    ] {
        record(s, "system", t, Path::new(p), "由 macOS 管理，保留")
    }
    for d in dirs(Path::new("/Library/Updates")) {
        let tools = children(&d).iter().any(|p| name(p).starts_with("CLTools_"));
        record(
            s,
            "system",
            if tools {
                "Xcode 命令行工具安装包"
            } else {
                "软件更新下载"
            },
            &d,
            "可能正在等待安装，请在系统设置中检查软件更新",
        )
    }
    let mut moved = vec![];
    for d in dirs(Path::new("/Users/Shared")) {
        if name(&d).contains("Relocated Items") {
            moved.push(d);
        }
    }
    if !moved.is_empty() {
        let size = s.total(&moved);
        s.add(Finding::new(
            "system",
            format!("系统迁移目录 ×{}", moved.len()),
            size,
            Info,
            "可能含升级迁移的配置或文件，人工核对",
            moved,
        ))
    }
    for d in dirs(Path::new("/Applications")) {
        if name(&d).starts_with("Install macOS") && name(&d).ends_with(".app") {
            record(s, "system", name(&d), &d, "完整安装器，确认是否仍需使用")
        }
    }
}
fn docker_counts(data: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(data).ok()?;
    let count = |k: &str| match v.get(k)? {
        serde_json::Value::Null => Some(0),
        x => x.as_array().map(Vec::len),
    };
    Some(format!(
        "容器 {}，镜像 {}，数据卷 {}。共享数据不重复计入磁盘占用",
        count("Containers")?,
        count("Images")?,
        count("Volumes")?
    ))
}
pub fn docker(s: &mut Scan) {
    let h = s.opt.home.clone();
    let socket = h.join(".docker/run/docker.sock");
    if socket
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_socket() && m.uid() == uid())
    {
        let count = socket
            .to_str()
            .and_then(|p| {
                run(
                    "/usr/bin/curl",
                    &[
                        "-q",
                        "--silent",
                        "--fail",
                        "--noproxy",
                        "*",
                        "--max-time",
                        "6",
                        "--unix-socket",
                        p,
                        "http://localhost/system/df",
                    ],
                    8,
                )
            })
            .and_then(|v| docker_counts(&v));
        note(
            s,
            "docker",
            "Docker 本地引擎",
            count
                .as_deref()
                .unwrap_or("本地接口未返回完整统计，容器、镜像和卷数量未知"),
        )
    } else {
        note(
            s,
            "docker",
            "Docker Desktop",
            "未发现当前用户的本地引擎套接字，未启动引擎或查询远程环境",
        )
    }
    for d in dirs(&h.join("Library/Containers/com.docker.docker/Data/vms")) {
        for file in ["Docker.raw", "Docker.qcow2"] {
            let p = d.join("data").join(file);
            record(
                s,
                "docker",
                file,
                &p,
                "虚拟磁盘可能包含容器、镜像和持久卷，按分配空间统计",
            )
        }
    }
    for rel in [
        ".docker",
        "Library/Group Containers/group.com.docker",
        "Library/Application Support/Docker Desktop",
        "Library/Caches/Docker Desktop",
    ] {
        record(
            s,
            "docker",
            rel,
            &h.join(rel),
            "可能含连接配置或用户数据，请核实后处理",
        )
    }
    for d in ["/Library/LaunchDaemons", "/Library/PrivilegedHelperTools"] {
        for p in children(Path::new(d)) {
            if name(&p).starts_with("com.docker.") {
                record(
                    s,
                    "docker",
                    name(&p),
                    &p,
                    "Docker 后台组件，使用官方卸载工具管理",
                )
            }
        }
    }
}
const AI: &[&str] = &[
    ".ollama/models",
    ".cache/huggingface",
    ".cache/torch",
    ".cache/whisper",
    ".cache/codex-runtimes",
    ".lmstudio/models",
    ".cache/lm-studio/models",
    "Library/Caches/huggingface",
    "Library/Application Support/Jan/data/models",
];
pub fn ai_path(h: &Path, p: &Path) -> bool {
    AI.iter().any(|d| p.starts_with(h.join(d)))
}
pub fn ai(s: &mut Scan) {
    let h = s.opt.home.clone();
    for rel in AI {
        record(
            s,
            "ai",
            rel,
            &h.join(rel),
            "可能包含仅存于本机的模型或运行环境，请在对应工具中管理",
        )
    }
}
pub fn protected(p: &Path) -> bool {
    p.ancestors().any(|q| {
        let n = name(q).to_ascii_lowercase();
        n.contains("backup")
            || n.contains("备份")
            || n.starts_with(".before-")
            || suffix(
                &n,
                &[
                    ".bak",
                    ".dump",
                    ".sql",
                    ".sql.gz",
                    ".sql.zst",
                    ".sql.bz2",
                    ".safetensors",
                    ".gguf",
                    ".ckpt",
                    ".xcarchive",
                    ".xcresult",
                    ".raw",
                    ".qcow2",
                    ".mlmodel",
                    ".pt",
                    ".pth",
                    ".db",
                    ".sqlite",
                    ".sqlite3",
                    ".db.gz",
                    ".db.zst",
                    ".rdb",
                ],
            )
    })
}
pub fn backup(s: &mut Scan) {
    let h = s.opt.home.clone();
    for root in [
        h.clone(),
        h.join("Documents"),
        h.join("Downloads"),
        h.join("Desktop"),
    ] {
        for p in children(&root) {
            if protected(&p)
                && !suffix(
                    &name(&p).to_lowercase(),
                    &[
                        ".gguf",
                        ".safetensors",
                        ".pt",
                        ".pth",
                        ".ckpt",
                        ".mlmodel",
                        ".xcresult",
                        ".xcarchive",
                    ],
                )
            {
                record(
                    s,
                    "backup",
                    name(&p),
                    &p,
                    "按名称或扩展名识别，可能是唯一副本，未验证恢复能力",
                )
            }
        }
    }
    record(
        s,
        "backup",
        "iPhone 和 iPad 本机备份",
        &h.join("Library/Application Support/MobileSync/Backup"),
        "通过访达管理设备备份",
    )
}
fn missing(p: &Path) -> bool {
    matches!(fs::metadata(p),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
}
pub fn residue(s: &mut Scan) {
    let h = s.opt.home.clone();
    for root in [
        h.join("bin"),
        h.join(".local/bin"),
        "/usr/local/bin".into(),
        "/opt/homebrew/bin".into(),
    ] {
        for p in children(&root) {
            if let Ok(dst) = fs::read_link(&p)
                && missing(&p)
            {
                note(
                    s,
                    "residue",
                    &format!("失效链接 {}", short(&h, &p)),
                    &format!("指向 {}，可能依赖尚未挂载的卷", dst.display()),
                )
            }
        }
    }
    for root in [
        h.join("Library/LaunchAgents"),
        "/Library/LaunchAgents".into(),
        "/Library/LaunchDaemons".into(),
    ] {
        for p in children(&root) {
            if p.extension().is_none_or(|e| e != "plist")
                || !p.symlink_metadata().is_ok_and(|m| m.len() < 1024 * 1024)
            {
                continue;
            }
            let Some(d) = regular(&p)
                .ok()
                .and_then(|f| plist::Value::from_reader(f).ok())
                .and_then(plist::Value::into_dictionary)
            else {
                continue;
            };
            if let Some(exe) = d
                .get("Program")
                .or_else(|| d.get("ProgramArguments")?.as_array()?.first())
                .and_then(|v| v.as_string())
                .map(Path::new)
                && exe.is_absolute()
                && !exe.starts_with("/System")
                && !exe.starts_with("/usr/bin")
                && missing(exe)
            {
                record(
                    s,
                    "residue",
                    name(&p),
                    &p,
                    &format!("启动项指向缺失的程序 {}，请核实来源", exe.display()),
                )
            }
        }
    }
}
pub fn xcode(s: &mut Scan, idx: &Index) {
    apps::simulators(s);
    let h = s.opt.home.clone();
    let build = run("/usr/bin/sw_vers", &["-buildVersion"], 5).map(|v| v.trim().to_owned());
    for d in dirs(Path::new("/Library/Developer/CoreSimulator/Caches/dyld")) {
        let reason = match &build {
            Some(b) if b == name(&d) => "当前系统版本的模拟器缓存，建议保留",
            Some(_) => "与当前系统构建号不同，使用 Xcode 核对运行时",
            None => "系统版本未知，未判定是否过期",
        };
        record(
            s,
            "xcode",
            &format!("模拟器 dyld 缓存 {}", name(&d)),
            &d,
            reason,
        )
    }
    for rel in [
        "DerivedData",
        "Archives",
        "iOS DeviceSupport",
        "watchOS DeviceSupport",
        "tvOS DeviceSupport",
    ] {
        record(
            s,
            "xcode",
            rel,
            &h.join("Library/Developer/Xcode").join(rel),
            "请在 Xcode 中核实用途，保留归档和调试符号",
        )
    }
    let mut groups = std::collections::BTreeMap::new();
    for (p, k) in &idx.artifacts {
        if !k.starts_with("Xcode ") {
            continue;
        }
        let Some(project) = p.ancestors().find(|q| q.join(".git").exists()).or_else(|| {
            idx.roots
                .iter()
                .find(|q| p.starts_with(q))
                .map(|q| q.as_path())
        }) else {
            continue;
        };
        groups
            .entry((project, *k))
            .or_insert_with(Vec::new)
            .push(p.clone());
    }
    for ((project, kind), paths) in groups {
        let size = s.total(&paths);
        let mut f = Finding::new(
            "xcode",
            format!("{}  {kind} ×{}", name(project), paths.len()),
            size,
            Info,
            if kind.contains("测试") {
                "可能含日志与截图，按需归档"
            } else {
                "项目构建索引和缓存，重新构建可能耗时"
            },
            paths,
        );
        f.project = Some(project.to_owned());
        s.add(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn snapshots_separate_system_updates() {
        let xml = r#"<?xml version="1.0"?><plist version="1.0"><dict><key>Snapshots</key><array><dict><key>SnapshotName</key><string>com.apple.os.update-ABC</string></dict><dict><key>SnapshotName</key><string>local-backup</string></dict></array></dict></plist>"#;
        assert_eq!(snapshot_counts(xml), Some((2, 1)));
        assert_eq!(snapshot_counts("invalid"), None);
    }
    #[test]
    fn engine_counts_do_not_assume_missing_fields_are_empty() {
        assert_eq!(docker_counts("{}"), None);
        assert!(
            docker_counts(r#"{"Containers":[{}],"Images":null,"Volumes":[{},{}]}"#)
                .unwrap()
                .contains("容器 1，镜像 0，数据卷 2")
        );
    }
    #[test]
    fn protect_backup_descendants_and_models() {
        assert!(protected(Path::new(
            "/Users/a/Downloads/Docker-backup-1/data"
        )));
        assert!(protected(Path::new("/Users/a/Downloads/model.GGUF")));
        assert!(!protected(Path::new("/Users/a/Downloads/test.zip")));
    }
}
