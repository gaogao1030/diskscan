#![cfg(windows)]
// End-to-end tests in a sandbox: every Windows location the tool reads is redirected into a
// temporary folder through environment variables, so nothing outside it is touched.
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    os::windows::fs::{FileTimesExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{Duration, SystemTime},
};

struct Sandbox {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    local: PathBuf,
    temp: PathBuf,
}
// Long, non-verbatim form: the tool expands 8.3 names such as RUNNER~1 the same way.
fn real(p: &Path) -> PathBuf {
    let c = fs::canonicalize(p).unwrap();
    let s = c.to_string_lossy().to_string();
    PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s))
}
fn sandbox() -> Sandbox {
    let tmp = tempfile::tempdir().unwrap();
    let root = real(tmp.path());
    let home = root.join("Users").join("me");
    let local = home.join("AppData").join("Local");
    let temp = local.join("Temp");
    for d in [
        home.join("Downloads"),
        home.join("AppData").join("Roaming"),
        temp.clone(),
        root.join("Windows").join("Temp"),
        root.join("ProgramData"),
    ] {
        fs::create_dir_all(d).unwrap()
    }
    Sandbox {
        _tmp: tmp,
        root,
        home,
        local,
        temp,
    }
}
fn cli(s: &Sandbox) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_diskscan"));
    c.current_dir(&s.root)
        .env("USERPROFILE", &s.home)
        .env("LOCALAPPDATA", &s.local)
        .env("APPDATA", s.home.join("AppData").join("Roaming"))
        .env("TEMP", &s.temp)
        .env("TMP", &s.temp)
        .env("DISKSCAN_SYSTEMROOT", s.root.join("Windows"))
        .env("DISKSCAN_PROGRAMDATA", s.root.join("ProgramData"))
        .env("DISKSCAN_DRIVE", &s.root)
        .arg("--quiet");
    c
}
fn json(out: Output) -> Value {
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}
fn scan(s: &Sandbox, only: &str, plan: &str) -> Value {
    json(
        cli(s)
            .args([
                "--only", only, "--min-mb", "0", "--plan", plan, "--json", "-",
            ])
            .output()
            .unwrap(),
    )
}
fn find<'a>(r: &'a Value, title: &str) -> &'a Value {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["title"].as_str().unwrap().contains(title))
        .unwrap_or_else(|| panic!("{title}: {r}"))
}
fn targets(f: &Value) -> BTreeSet<String> {
    f["targets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["path"].as_str().unwrap().to_owned())
        .collect()
}
fn set(paths: &[&Path]) -> BTreeSet<String> {
    paths.iter().map(|p| p.display().to_string()).collect()
}
// Runs --apply and answers every confirmation with `answer`.
fn apply(s: &Sandbox, plan: &str, extra: &[&str], answer: &str) -> Output {
    let mut child = cli(s)
        .args(["--apply", plan])
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(answer.as_bytes());
    child.wait_with_output().unwrap()
}
fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}
// Pushes creation, modification and access times into the past, folders included.
fn age(p: &Path, days: u64) {
    let t = SystemTime::now() - Duration::from_secs(days * 86400);
    let m = fs::symlink_metadata(p).unwrap();
    if m.is_dir() {
        for e in fs::read_dir(p).unwrap() {
            age(&e.unwrap().path(), days)
        }
    }
    let f = fs::OpenOptions::new()
        .access_mode(0x100) // FILE_WRITE_ATTRIBUTES
        .custom_flags(0x0200_0000 | 0x0020_0000) // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
        .open(p)
        .unwrap();
    f.set_times(
        fs::FileTimes::new()
            .set_modified(t)
            .set_accessed(t)
            .set_created(t),
    )
    .unwrap();
}

#[test]
fn old_temp_entries_are_planned_previewed_and_removed() {
    let s = sandbox();
    let old = s.temp.join("old.log");
    fs::write(&old, vec![1u8; 4096]).unwrap();
    let dir = s.temp.join("olddir");
    fs::create_dir_all(dir.join("x")).unwrap();
    fs::write(dir.join("x").join("f"), b"1").unwrap();
    age(&old, 30);
    age(&dir, 30);
    let fresh = s.temp.join("fresh.log");
    fs::write(&fresh, b"new").unwrap();
    let r = scan(&s, "temp", "p.json");
    let f = find(&r, "用户临时文件夹");
    assert_eq!(f["risk"], "safe");
    assert_eq!(targets(f), set(&[&old, &dir]));
    let dry = apply(&s, "p.json", &["--dry-run"], "");
    assert!(dry.status.success(), "{}", text(&dry));
    assert!(old.exists() && dir.exists());
    let done = apply(&s, "p.json", &["--yes"], "");
    assert!(done.status.success(), "{}", text(&done));
    assert!(!old.exists() && !dir.exists() && fresh.exists());
}

#[test]
fn a_file_changed_after_planning_is_kept() {
    let s = sandbox();
    let f = s.temp.join("report.txt");
    fs::write(&f, b"old").unwrap();
    age(&f, 30);
    scan(&s, "temp", "p.json");
    fs::write(&f, b"replaced").unwrap();
    let out = apply(&s, "p.json", &["--yes"], "");
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("生成计划后有变化"));
    assert_eq!(fs::read(&f).unwrap(), b"replaced");
}

#[test]
fn caches_need_confirmation_and_keep_their_folder() {
    let s = sandbox();
    let pip = s.local.join("pip").join("Cache");
    fs::create_dir_all(pip.join("http")).unwrap();
    fs::write(pip.join("http").join("a"), vec![0u8; 2048]).unwrap();
    let r = scan(&s, "cache", "p.json");
    let f = find(&r, "pip 缓存");
    assert_eq!(f["risk"], "review");
    assert_eq!(f["kind"], "cache");
    let auto = apply(&s, "p.json", &["--yes"], "");
    assert!(auto.status.success(), "{}", text(&auto));
    assert!(pip.join("http").join("a").exists());
    let no = apply(&s, "p.json", &[], "n\n");
    assert!(no.status.success());
    assert!(pip.join("http").join("a").exists());
    let yes = apply(&s, "p.json", &[], "y\n");
    assert!(yes.status.success(), "{}", text(&yes));
    assert!(pip.is_dir() && fs::read_dir(&pip).unwrap().next().is_none());
}

#[test]
fn build_output_goes_but_the_project_stays() {
    let s = sandbox();
    let proj = s.home.join("src").join("app");
    fs::create_dir_all(proj.join("src")).unwrap();
    fs::write(proj.join("Cargo.toml"), "[package]\n").unwrap();
    fs::write(proj.join("src").join("main.rs"), "fn main() {}\n").unwrap();
    let debug = proj.join("target").join("debug");
    fs::create_dir_all(debug.join("deps")).unwrap();
    fs::write(debug.join("deps").join("app.exe"), vec![0u8; 4096]).unwrap();
    // Recently built output is reported but not planned.
    let fresh = s.home.join("src").join("busy");
    fs::create_dir_all(fresh.join("target").join("debug")).unwrap();
    fs::write(fresh.join("Cargo.toml"), "").unwrap();
    fs::write(fresh.join("target").join("debug").join("x"), b"1").unwrap();
    age(&proj.join("target"), 30);
    let r = scan(&s, "build", "p.json");
    let f = find(&r, "app");
    assert_eq!(f["kind"], "build");
    assert_eq!(targets(f), set(&[&debug]));
    assert!(
        r["findings"].as_array().unwrap().iter().all(|f| !f["title"]
            .as_str()
            .unwrap()
            .contains("busy")
            || f["kind"].is_null())
    );
    let out = apply(&s, "p.json", &[], "y\n");
    assert!(out.status.success(), "{}", text(&out));
    assert!(!debug.exists());
    assert!(proj.join("target").is_dir() && proj.join("Cargo.toml").exists());
}

#[test]
fn old_installers_go_to_the_recycle_bin() {
    let s = sandbox();
    let setup = s.home.join("Downloads").join("setup.exe");
    fs::write(&setup, vec![7u8; 2 * 1024 * 1024]).unwrap();
    age(&setup, 60);
    let r = scan(&s, "downloads", "p.json");
    let f = find(&r, "setup.exe");
    assert_eq!(f["kind"], "download");
    let out = apply(&s, "p.json", &[], "y\n");
    assert!(out.status.success(), "{}", text(&out));
    assert!(!setup.exists());
}

#[test]
fn junctions_are_never_followed() {
    let s = sandbox();
    let precious = s.root.join("precious");
    fs::create_dir(&precious).unwrap();
    fs::write(precious.join("keep.txt"), b"mine").unwrap();
    let dir = s.temp.join("olddir");
    fs::create_dir(&dir).unwrap();
    let mklink = |link: &Path| {
        let ok = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(&precious)
            .output()
            .unwrap();
        assert!(ok.status.success(), "{}", text(&ok));
    };
    mklink(&dir.join("inner"));
    mklink(&s.temp.join("top"));
    fs::write(dir.join("f"), b"1").unwrap();
    age(&dir, 30);
    age(&precious, 30);
    let r = scan(&s, "temp", "p.json");
    assert_eq!(targets(find(&r, "用户临时文件夹")), set(&[&dir]));
    let out = apply(&s, "p.json", &["--yes"], "");
    assert!(out.status.success(), "{}", text(&out));
    assert!(!dir.exists());
    assert_eq!(fs::read(precious.join("keep.txt")).unwrap(), b"mine");
}

#[test]
fn edited_or_foreign_plans_are_refused() {
    let s = sandbox();
    let f = s.temp.join("old.log");
    fs::write(&f, b"x").unwrap();
    age(&f, 30);
    let precious = s.root.join("precious.txt");
    fs::write(&precious, b"mine").unwrap();
    age(&precious, 30);
    scan(&s, "temp", "p.json");
    let mut plan: Value =
        serde_json::from_slice(&fs::read(s.root.join("p.json")).unwrap()).unwrap();
    // A target outside the rules is skipped even with a matching fingerprint.
    let stamp = plan["items"][0]["targets"][0]["stamp"].clone();
    plan["items"][0]["targets"] = json!([{"path": precious, "stamp": stamp}]);
    fs::write(
        s.root.join("edited.json"),
        serde_json::to_vec(&plan).unwrap(),
    )
    .unwrap();
    let out = apply(&s, "edited.json", &["--yes"], "");
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(precious.exists());
    plan["user"] = json!("someone-else");
    fs::write(
        s.root.join("foreign.json"),
        serde_json::to_vec(&plan).unwrap(),
    )
    .unwrap();
    let out = apply(&s, "foreign.json", &["--yes"], "");
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(precious.exists() && f.exists());
}

#[test]
fn outputs_are_never_overwritten() {
    let s = sandbox();
    fs::write(s.root.join("taken.json"), b"keep").unwrap();
    let out = cli(&s)
        .args(["--only", "temp", "--json", "taken.json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(fs::read(s.root.join("taken.json")).unwrap(), b"keep");
}
