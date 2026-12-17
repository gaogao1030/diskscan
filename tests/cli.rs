#![cfg(target_os = "macos")]
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
};
use tempfile::TempDir;

fn sandbox() -> (TempDir, PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let home = t.path().canonicalize().unwrap();
    fs::create_dir(home.join("Downloads")).unwrap();
    fs::create_dir(home.join(".Trash")).unwrap();
    fs::set_permissions(home.join(".Trash"), fs::Permissions::from_mode(0o700)).unwrap();
    (t, home)
}
fn cli(home: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_diskscan"));
    c.current_dir(home)
        .env("HOME", home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(["--quiet", "--no-history"]);
    c
}
fn json(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
fn bash(home: &Path, p: &Path) -> Output {
    Command::new("/bin/bash")
        .current_dir(home)
        .env("HOME", home)
        .arg(p)
        .arg("--dry-run")
        .output()
        .unwrap()
}
#[test]
fn end_to_end_plan_and_revalidation() {
    let (_temp, h) = sandbox();
    let download = h.join("Downloads");
    let a = download.join("keep.txt");
    let b = download.join("copy ' $(echo test)\nDISKSCAN_JSON.txt");
    let body = vec![13u8; 300000];
    fs::write(&a, &body).unwrap();
    fs::write(&b, &body).unwrap();
    let plan = h.join("plan '1.sh");
    let report = json(
        cli(&h)
            .args([
                "--only",
                "dup",
                "--min-dup-mb",
                "0.01",
                "--roots",
                "Downloads",
                "Downloads",
                "--json",
                "-",
                "--script",
            ])
            .arg(&plan)
            .output()
            .unwrap(),
    );
    assert_eq!(report["metrics"]["hash_candidates"], 2);
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert!(!h.join(".cache/diskscan/history").exists());
    assert_eq!(plan.metadata().unwrap().permissions().mode() & 0o777, 0o700);
    let check = bash(&h, &plan);
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    if report["findings"][0]["action"].is_null() {
        assert!(
            report["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str().unwrap().contains("快照"))
        );
        return;
    }
    assert_eq!(report["findings"][0]["risk"], "review");
    assert_eq!(
        report["findings"][0]["action"]["targets"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(String::from_utf8_lossy(&check.stdout).contains("复核通过"));
    fs::write(&b, vec![123u8; body.len()]).unwrap();
    let changed = bash(&h, &plan);
    assert!(!changed.status.success());
    assert!(a.exists() && b.exists());
    assert_eq!(fs::read_dir(h.join(".Trash")).unwrap().count(), 0);
}
#[test]
fn archived_content_and_same_size_changes() {
    let (_temp, h) = sandbox();
    let download = h.join("Downloads");
    let files = download.join("sample");
    fs::create_dir(&files).unwrap();
    let p = files.join("记录 notes.txt");
    fs::write(&p, b"test data").unwrap();
    assert!(
        Command::new("/usr/bin/tar")
            .current_dir(&download)
            .args(["-czf", "sample.tar.gz", "sample"])
            .status()
            .unwrap()
            .success()
    );
    let run = || {
        json(
            cli(&h)
                .args([
                    "--only",
                    "archive",
                    "--min-archive-mb",
                    "0",
                    "--roots",
                    "Downloads",
                    "--no-cache",
                    "--json",
                    "-",
                ])
                .output()
                .unwrap(),
        )
    };
    let ok = run();
    assert!(
        ok["findings"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("逐字节一致"),
        "{ok}"
    );
    fs::write(&p, b"xxxxxxxxx").unwrap();
    let edited = run();
    assert_eq!(edited["findings"][0]["risk"], "info");
    assert!(edited["findings"][0]["action"].is_null());
    assert!(!h.join(".cache/diskscan").exists());
}
#[test]
fn do_not_clobber_reports_or_symlinks() {
    let (_temp, h) = sandbox();
    let existing = h.join("valuable");
    fs::write(&existing, "valuable").unwrap();
    let link = h.join("report.json");
    symlink(&existing, &link).unwrap();
    for p in [&existing, &link] {
        assert!(
            !cli(&h)
                .args(["--only", "dup", "--json"])
                .arg(p)
                .output()
                .unwrap()
                .status
                .success()
        )
    }
    assert_eq!(fs::read_to_string(&existing).unwrap(), "valuable")
}
#[test]
fn history_has_restricted_permissions_and_can_be_reused() {
    let (_temp, h) = sandbox();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_diskscan"))
            .current_dir(&h)
            .env("HOME", &h)
            .args(["--only", "archive", "--roots", "Downloads", "--quiet"])
            .output()
            .unwrap()
    };
    let first = run();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let again = run();
    assert!(String::from_utf8_lossy(&again.stdout).contains("相比"));
    let files: Vec<_> = fs::read_dir(h.join(".cache/diskscan/history"))
        .unwrap()
        .map(|p| p.unwrap().path())
        .collect();
    assert_eq!(files.len(), 2);
    for p in files {
        assert_eq!(p.metadata().unwrap().permissions().mode() & 0o777, 0o600)
    }
}
#[test]
fn nested_hardlinks_and_parallel_inventory_agree() {
    let (_temp, h) = sandbox();
    let d = h.join("Downloads");
    for n in 0..15 {
        let p = d.join(n.to_string());
        fs::create_dir_all(p.join("a/b")).unwrap();
        fs::write(p.join("a/image"), vec![n; 10000 + n as usize]).unwrap();
        fs::hard_link(p.join("a/image"), p.join("a/b/linked")).unwrap();
        fs::write(p.join("another"), vec![n; 10000 + n as usize]).unwrap();
    }
    symlink(&d, d.join("loop")).unwrap();
    let scan = |n| {
        json(
            cli(&h)
                .args([
                    "--only",
                    "dup",
                    "--roots",
                    "Downloads",
                    "--json",
                    "-",
                    "--min-dup-mb",
                    "0",
                    "--no-cache",
                    "--threads",
                    n,
                ])
                .output()
                .unwrap(),
        )
    };
    let a = scan("1");
    let b = scan("4");
    assert_eq!(a["findings"], b["findings"]);
    assert_eq!(b["metrics"]["hash_candidates"], 30);
    assert_eq!(b["metrics"]["scanned_dirs"], 46);
}

#[test]
fn cargo_target_and_tracked_output() {
    let (_temp, h) = sandbox();
    let repo = h.join("repo");
    fs::create_dir(&repo).unwrap();
    for n in ["target/debug", "target/work/.git", "target/unknown", "dist"] {
        fs::create_dir_all(repo.join(n)).unwrap()
    }
    for n in [
        "Cargo.toml",
        "package.json",
        "target/private.txt",
        "target/debug/object",
        "dist/tracked",
    ] {
        fs::write(repo.join(n), "keep").unwrap()
    }
    let git = |args: &[&str]| {
        Command::new("/usr/bin/git")
            .current_dir(&repo)
            .env("HOME", &h)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(git(&["init", "-q"]));
    assert!(git(&["add", "dist/tracked"]));
    let report = json(
        cli(&h)
            .args([
                "--only",
                "build",
                "--min-mb",
                "0",
                "--dormant-days",
                "0",
                "--projects",
                "repo",
                "--json",
                "-",
            ])
            .output()
            .unwrap(),
    );
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{report}");
    assert_eq!(
        findings[0]["paths"],
        serde_json::json!([repo.join("target/debug")])
    );
    assert!(repo.join("target/private.txt").is_file() && repo.join("target/work/.git").is_dir());
}

#[test]
fn manifest_rejects_an_edited_cache_even_with_yes() {
    let (_temp, h) = sandbox();
    let cache = h.join("Library/Caches/pip");
    fs::create_dir_all(&cache).unwrap();
    let saved = cache.join("artifact");
    fs::write(&saved, vec![35u8; 51 * 1024 * 1024]).unwrap();
    let plan = h.join("cache.sh");
    let report = json(
        cli(&h)
            .args(["--only", "cache", "--json", "-", "--script", "cache.sh"])
            .output()
            .unwrap(),
    );
    let rows = report["findings"].as_array().unwrap();
    let pip = rows.iter().find(|v| v["title"] == "pip 缓存").unwrap();
    if pip["action"].is_null() {
        assert_eq!(pip["risk"], "info");
        return;
    }
    assert_eq!(pip["risk"], "safe");
    fs::write(&saved, b"new").unwrap();
    let out = Command::new("/bin/bash")
        .env("HOME", &h)
        .current_dir(&h)
        .arg(plan)
        .arg("--yes")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(fs::read(&saved).unwrap(), b"new");
    assert!(h.join(".Trash").read_dir().unwrap().next().is_none())
}

#[test]
fn mainline_and_dirty_worktree_are_rechecked() {
    let (_tmp, h) = sandbox();
    let repo = h.join("repo");
    let feature = h.join("feature");
    fs::create_dir(&repo).unwrap();
    let git = |p: &Path, args: &[&str]| {
        let result = Command::new("/usr/bin/git")
            .current_dir(p)
            .env("HOME", &h)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args([
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "user.name=Test",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "{:?}", result.stderr)
    };
    git(&repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("Cargo.toml"), "[workspace]\n").unwrap();
    fs::write(repo.join(".gitignore"), "target/\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "base"]);
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-qb",
            "feature",
            feature.to_str().unwrap(),
        ],
    );
    fs::write(feature.join("source.rs"), "fn main(){}").unwrap();
    git(&feature, &["add", "."]);
    git(&feature, &["commit", "-qm", "unmerged"]);
    git(&repo, &["switch", "-qc", "other", "feature"]);
    git(&repo, &["commit", "--allow-empty", "-qm", "other"]);
    git(&repo, &["switch", "-q", "main"]);
    let d = feature.join("target/x86_64-unknown-linux-musl/release");
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(10800);
    for part in [".fingerprint", "deps"] {
        fs::create_dir_all(d.join(part)).unwrap()
    }
    fs::write(d.join("object"), [42; 65536]).unwrap();
    for f in ["object", "deps", ".fingerprint", ""] {
        fs::File::open(d.join(f))
            .unwrap()
            .set_modified(past)
            .unwrap()
    }
    let scan = |p: &str| {
        json(
            cli(&h)
                .args([
                    "--only",
                    "build",
                    "--projects",
                    "repo",
                    "--min-mb",
                    "0",
                    "--script",
                    p,
                    "--json",
                    "-",
                ])
                .output()
                .unwrap(),
        )
    };
    assert!(
        scan("a.sh")["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["action"].is_null())
    );
    git(&repo, &["merge", "--ff-only", "feature"]);
    let r = scan("b.sh");
    assert_eq!(
        r["findings"][0]["action"]["targets"],
        serde_json::json!([d]),
        "{r}"
    );
    let script = h.join("b.sh");
    let ok = bash(&h, &script);
    assert!(ok.status.success(), "{ok:?}");
    fs::write(feature.join("source.rs"), "changed").unwrap();
    assert!(!bash(&h, &script).status.success());
    assert!(d.join("object").exists());
    git(&feature, &["restore", "source.rs"]);
    git(&repo, &["reset", "--soft", "HEAD~1"]);
    assert!(!bash(&h, &script).status.success());
}
#[test]
fn detached_worktrees_and_nested_targets() {
    let (_tmp, h) = sandbox();
    let repo = h.join("repo");
    fs::create_dir(&repo).unwrap();
    let git = |p: &Path, args: &[&str]| {
        let out = Command::new("/usr/bin/git")
            .current_dir(p)
            .env("HOME", &h)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args([
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "user.name=Test",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{:?}", out.stderr);
        String::from_utf8(out.stdout).unwrap()
    };
    git(&repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("Cargo.toml"), "[workspace]\n").unwrap();
    fs::write(repo.join(".gitignore"), "target/\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "base"]);
    // Worktrees kept inside target/, as release and deploy scripts often do.
    let detached = repo.join("target/deploy");
    let feature = repo.join("target/feature");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            detached.to_str().unwrap(),
        ],
    );
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-qb",
            "feature",
            feature.to_str().unwrap(),
        ],
    );
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 86400);
    fn age(p: &Path, t: std::time::SystemTime) {
        if p.symlink_metadata().unwrap().is_dir() {
            for e in fs::read_dir(p).unwrap() {
                age(&e.unwrap().path(), t)
            }
        }
        fs::File::open(p).unwrap().set_modified(t).unwrap()
    }
    let build = |d: &Path| {
        for part in [".fingerprint", "deps"] {
            fs::create_dir_all(d.join(part)).unwrap()
        }
        fs::write(d.join("object"), [42; 65536]).unwrap();
        for f in ["object", "deps", ".fingerprint", ""] {
            fs::File::open(d.join(f))
                .unwrap()
                .set_modified(past)
                .unwrap()
        }
    };
    // A separate CARGO_TARGET_DIR inside the main target directory.
    let check = repo.join("target/check");
    fs::create_dir_all(&check).unwrap();
    fs::write(
        check.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n",
    )
    .unwrap();
    build(&check.join("debug"));
    let release = detached.join("target/release");
    build(&release);
    age(&detached, past);
    age(&feature, past);
    // Created just now: no commits of its own, so it looks merged, but it is not idle.
    let fresh = repo.join("target/fresh");
    git(
        &repo,
        &["worktree", "add", "-q", "--detach", fresh.to_str().unwrap()],
    );
    let scan = |p: &str| {
        json(
            cli(&h)
                .args([
                    "--only",
                    "build",
                    "--projects",
                    "repo",
                    "--min-mb",
                    "0",
                    "--dormant-days",
                    "0",
                    "--script",
                    p,
                    "--json",
                    "-",
                ])
                .output()
                .unwrap(),
        )
    };
    let r = scan("a.sh");
    let rows = r["findings"].as_array().unwrap();
    let find = |needle: &str| {
        rows.iter()
            .find(|f| f["title"].as_str().unwrap().contains(needle))
            .unwrap_or_else(|| panic!("{needle}: {r}"))
    };
    let merged = find("已合并 worktree 的构建产物");
    assert_eq!(merged["action"]["targets"], serde_json::json!([release]));
    assert!(merged["reason"].as_str().unwrap().contains("分离 HEAD"));
    let nested = find("target/check");
    assert_eq!(nested["paths"], serde_json::json!([check.join("debug")]));
    assert!(!nested["action"].is_null(), "{r}");
    let hint = find("个已合并的 worktree");
    assert!(hint["action"].is_null());
    assert_eq!(
        hint["paths"],
        serde_json::json!([detached, feature]),
        "{hint}"
    );
    let script = h.join("a.sh");
    let ok = bash(&h, &script);
    assert!(ok.status.success(), "{ok:?}");
    // A rebase in progress also detaches HEAD; that worktree is not finished.
    let dir = git(&detached, &["rev-parse", "--absolute-git-dir"]);
    fs::create_dir(Path::new(dir.trim()).join("rebase-merge")).unwrap();
    assert!(!bash(&h, &script).status.success());
    let again = scan("b.sh");
    assert!(
        again["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| !f["title"]
                .as_str()
                .unwrap()
                .contains("已合并 worktree 的构建产物")),
        "{again}"
    );
    assert!(release.join("object").exists() && check.join("debug/object").exists());
}
fn dup_scan(h: &Path) -> Value {
    json(
        cli(h)
            .args([
                "--only",
                "dup",
                "--min-dup-mb",
                "0.01",
                "--no-cache",
                "--roots",
                "Library",
                "Documents",
                "Downloads",
                "Pictures",
                "--json",
                "-",
            ])
            .output()
            .unwrap(),
    )
}
fn planned(r: &Value) -> Vec<&Value> {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| !f["action"].is_null())
        .collect()
}
#[test]
fn only_real_photo_originals_replace_personal_copies() {
    let (_tmp, h) = sandbox();
    let body = vec![9u8; 300000];
    let synced = h.join("Library/Photos/Libraries/Syndication.photoslibrary/originals/A/p.jpg");
    let docs = h.join("Documents/p.jpg");
    let down = h.join("Downloads/p.jpg");
    for p in [&synced, &docs, &down] {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, &body).unwrap();
    }
    fs::create_dir(h.join("Pictures")).unwrap();
    // A system-managed shared library must not stand in for personal copies.
    let r = dup_scan(&h);
    let rows = planned(&r);
    assert_eq!(rows.len(), 1, "{r}");
    assert_eq!(rows[0]["action"]["keep"], serde_json::json!(docs));
    assert_eq!(rows[0]["action"]["targets"], serde_json::json!([down]));
    // An original in the user's own Photos library may.
    let original = h.join("Pictures/Photos Library.photoslibrary/originals/B/p.jpg");
    fs::create_dir_all(original.parent().unwrap()).unwrap();
    fs::write(&original, &body).unwrap();
    let r = dup_scan(&h);
    let rows = planned(&r);
    assert_eq!(rows.len(), 1, "{r}");
    assert_eq!(rows[0]["action"]["keep"], serde_json::json!(original));
    assert_eq!(
        rows[0]["action"]["targets"],
        serde_json::json!([docs, down])
    );
}
#[test]
fn copies_cloned_from_each_other_still_count() {
    let (_tmp, h) = sandbox();
    let body: Vec<u8> = (0..400000u32).map(|i| (i % 251) as u8).collect();
    let keep = h.join("Documents/movie.mp4");
    let a = h.join("Downloads/x/movie.mp4");
    let b = h.join("Downloads/x/movie2.mp4");
    for p in [&keep, &a] {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, &body).unwrap();
    }
    assert!(
        Command::new("/bin/cp")
            .arg("-c")
            .args([&a, &b])
            .status()
            .unwrap()
            .success()
    );
    for d in ["Pictures", "Library"] {
        fs::create_dir(h.join(d)).unwrap();
    }
    let r = dup_scan(&h);
    let rows = planned(&r);
    assert_eq!(rows.len(), 1, "{r}");
    assert_eq!(rows[0]["action"]["keep"], serde_json::json!(keep));
    assert_eq!(rows[0]["action"]["targets"], serde_json::json!([a, b]));
    assert!(
        rows[0]["size"].as_u64().unwrap() >= body.len() as u64,
        "{r}"
    );
}
#[test]
fn hard_linked_download_is_not_a_candidate() {
    let (_tmp, h) = sandbox();
    let p = h.join("Downloads/tool.dmg");
    fs::write(&p, vec![1u8; 2 * 1024 * 1024]).unwrap();
    fs::create_dir(h.join("Documents")).unwrap();
    fs::hard_link(&p, h.join("Documents/tool.dmg")).unwrap();
    let r = json(
        cli(&h)
            .args(["--only", "downloads", "--json", "-"])
            .output()
            .unwrap(),
    );
    let f = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["paths"] == serde_json::json!([p]))
        .unwrap_or_else(|| panic!("{r}"));
    assert!(f["action"].is_null(), "{f}");
    assert_eq!(f["size"], 0);
    assert!(f["reason"].as_str().unwrap().contains("硬链接"));
}
#[test]
fn encrypted_disk_image_is_not_an_installer() {
    let (_tmp, h) = sandbox();
    let p = h.join("Downloads/vault.dmg");
    let mut body = b"encrcdsa".to_vec();
    body.resize(2 * 1024 * 1024, 3);
    fs::write(&p, body).unwrap();
    let r = json(
        cli(&h)
            .args(["--only", "downloads", "--json", "-"])
            .output()
            .unwrap(),
    );
    let f = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["paths"] == serde_json::json!([p]))
        .unwrap_or_else(|| panic!("{r}"));
    assert!(f["action"].is_null(), "{f}");
    assert!(f["reason"].as_str().unwrap().contains("加密磁盘映像"));
}
#[test]
fn output_paths_are_checked_before_scanning() {
    let (_tmp, h) = sandbox();
    let out = cli(&h)
        .args(["--only", "backup", "--script", "-"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!h.join("-").exists());
    let out = cli(&h)
        .args(["--only", "backup", "--json", "missing/r.json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("输出目录不存在"));
}
#[test]
fn advisory_items_never_become_cleanup_targets() {
    let (_tmp, h) = sandbox();
    let b = h.join("Downloads/database-backup.sql");
    fs::write(&b, vec![42; 65536]).unwrap();
    fs::copy(&b, h.join("Downloads/copy.sql")).unwrap();
    let old = h.join("bin");
    fs::create_dir(&old).unwrap();
    symlink(
        "/Applications/Nonexistent-Test-Diskscan.app/Contents/broken",
        old.join("dangling"),
    )
    .unwrap();
    let r = json(
        cli(&h)
            .args([
                "--only",
                "backup,dup,residue",
                "--roots",
                "Downloads",
                "--min-dup-mb",
                "0",
                "--json",
                "-",
            ])
            .output()
            .unwrap(),
    );
    let rows = r["findings"].as_array().unwrap();
    assert!(rows.iter().any(|f| f["section"] == "backup"));
    assert!(
        rows.iter()
            .any(|f| f["title"].as_str().unwrap().contains("dangling"))
    );
    assert!(rows.iter().all(|f| f["action"].is_null()));
}

#[test]
fn quick_and_diff_use_matching_history() {
    let (_t, h) = sandbox();
    let scan = |scope: &str| {
        json(
            Command::new(env!("CARGO_BIN_EXE_diskscan"))
                .current_dir(&h)
                .env("HOME", &h)
                .args(["--only", scope, "--diff", "--no-cache", "--json", "-", "-q"])
                .output()
                .unwrap(),
        )
    };
    let orig = scan("backup");
    scan("ai");
    let latest = scan("backup");
    assert_eq!(latest["comparison"]["same_scope"], true);
    assert_eq!(latest["comparison"]["baseline"], orig["generated"]);
    let bad = cli(&h).args(["--quick", "--only", "ai"]).output().unwrap();
    assert!(!bad.status.success());
}
