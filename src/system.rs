use crate::{GB, MB};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs,
    io::{self, Read},
    os::fd::AsRawFd,
    os::unix::{ffi::OsStrExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

// 只返回正常退出且完整读完的结果。超时、输出被截断和工具不可用都不是“查无结果”。
pub fn capture(cmd: &mut Command, secs: u64, allow_empty_match: bool) -> Result<Vec<u8>> {
    cmd.env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("HOMEBREW_NO_AUTO_UPDATE", "1")
        .env("HOMEBREW_NO_ANALYTICS", "1")
        .env("HOMEBREW_NO_ENV_HINTS", "1")
        .env("GOTOOLCHAIN", "local")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .process_group(0);
    let mut child = cmd.spawn()?;
    let mut stdout = child.stdout.take().context("读取子进程输出失败")?;
    let fd = stdout.as_raw_fd();
    let until = Instant::now() + Duration::from_secs(secs);
    let read = || -> Result<Vec<u8>> {
        // SAFETY: fd is owned by stdout throughout the polling loop.
        ensure!(
            unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } != -1,
            "无法初始化管道"
        );
        let mut result = Vec::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            ensure!(Instant::now() < until, "外部命令超时");
            match stdout.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    ensure!(result.len() + n < 128 * MB as usize, "外部命令输出超限");
                    result.extend_from_slice(&buf[..n])
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    let mut pollfd = libc::pollfd {
                        fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: pollfd is a valid writable array of one descriptor.
                    unsafe {
                        libc::poll(&mut pollfd, 1, 100);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err.into()),
            }
        }
        loop {
            if let Some(st) = child.try_wait()? {
                ensure!(
                    st.success()
                        || (allow_empty_match && st.code() == Some(1) && result.is_empty()),
                    "外部命令返回 {st}"
                );
                return Ok(result);
            }
            ensure!(Instant::now() < until, "外部命令超时");
            std::thread::sleep(Duration::from_millis(2));
        }
    };
    let res = {
        let mut read = read;
        read()
    };
    if res.is_err() && child.try_wait().ok().flatten().is_none() {
        // SAFETY: only the isolated process group of our own still-unreaped child.
        unsafe {
            libc::kill(-(child.id() as i32), libc::SIGKILL);
        }
        let _ = child.wait();
    }
    res
}
pub fn run(bin: &str, args: &[&str], secs: u64) -> Option<String> {
    String::from_utf8(capture(Command::new(bin).args(args), secs, false).ok()?).ok()
}
pub fn git(root: &Path, args: &[&str]) -> Option<String> {
    let mut cmd = Command::new("/usr/bin/git");
    for k in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
    ] {
        cmd.env_remove(k);
    }
    let out = capture(
        cmd.arg("-C")
            .arg(root)
            .args([
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.untrackedCache=false",
                "--literal-pathspecs",
            ])
            .args(args),
        45,
        false,
    )
    .ok()?;
    String::from_utf8(out).ok()
}
pub fn temp_root() -> Option<PathBuf> {
    let dir = run("/usr/bin/getconf", &["DARWIN_USER_TEMP_DIR"], 5)?;
    let p = fs::canonicalize(dir.trim()).ok()?;
    // Do not treat /tmp, HOME or a caller-supplied TMPDIR as a cleanup scope.
    (p.starts_with("/private/var/folders") && p.ends_with("T") && p.is_dir()).then_some(p)
}
pub fn go_cache(home: &Path) -> PathBuf {
    run("go", &["env", "GOMODCACHE"], 10)
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| p.is_absolute() && p.ends_with("mod"))
        .unwrap_or_else(|| home.join("go/pkg/mod"))
}
pub fn conda(home: &Path) -> Option<PathBuf> {
    let mut bases = vec![];
    if let Some(p) =
        std::env::var_os("CONDA_EXE").and_then(|v| PathBuf::from(v).canonicalize().ok())
        && let Some(p) = p.ancestors().nth(2)
    {
        bases.push(p.to_owned());
    }
    bases.extend(
        [
            "miniconda3",
            "anaconda3",
            "miniforge3",
            "mambaforge",
            "/opt/miniconda3",
            "/opt/anaconda3",
            "/opt/homebrew/Caskroom/miniconda/base",
        ]
        .map(|s| home.join(s)),
    );
    bases.into_iter().find(|d| d.join("conda-meta").is_dir())
}
pub fn brew() -> Option<&'static str> {
    ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
}
pub fn parse_size(s: &str, unit: &str) -> Option<u64> {
    let factor = match unit.to_ascii_uppercase().as_str() {
        "T" => GB * 1024,
        "G" => GB,
        "M" => MB,
        "K" => 1024,
        "B" => 1,
        _ => return None,
    };
    let n = s.parse::<f64>().ok()?;
    (n.is_finite() && n >= 0.).then_some((n * factor as f64) as u64)
}

#[derive(Default)]
pub struct Snapshot {
    pub reliable: bool,
    open: BTreeSet<PathBuf>,
    // Directories holding an open file whose name lsof printed with escapes. The exact
    // path is unknown, so everything inside such a directory counts as in use.
    fuzzy: BTreeSet<PathBuf>,
    owners: BTreeMap<PathBuf, BTreeSet<u32>>,
    pub cwd: BTreeMap<u32, PathBuf>,
    fuzzy_cwd: BTreeSet<PathBuf>,
    pub procs: BTreeMap<u32, (u32, String, String)>,
}
// lsof escapes control characters, backslashes, invisible and (outside a UTF-8 locale)
// all non-ASCII characters as \n, \xNN or ^X. Keep only the components before the first
// escape; the caller treats that prefix as ambiguous.
fn unescaped_prefix(raw: &[u8]) -> Option<PathBuf> {
    if !raw.iter().any(|&b| b == b'\\' || b == b'^') {
        return None;
    }
    let mut prefix = PathBuf::from("/");
    for part in raw.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
        if part.iter().any(|&b| b == b'\\' || b == b'^') {
            break;
        }
        prefix.push(OsStr::from_bytes(part));
    }
    Some(prefix)
}
impl Snapshot {
    pub fn load() -> Self {
        let mut s = Self::default();
        // A fixed UTF-8 locale keeps non-ASCII names as raw bytes instead of \xNN escapes.
        let Ok(data) = capture(
            Command::new("/usr/sbin/lsof")
                .env("LC_ALL", "en_US.UTF-8")
                .args(["-n", "-P", "-F0pfn"]),
            120,
            false,
        ) else {
            return s;
        };
        s.parse_open(&data);
        let Some(ps) = run(
            "/bin/ps",
            &["-axww", "-o", "pid=,ppid=,etime=,command="],
            20,
        ) else {
            return s;
        };
        for line in ps.lines() {
            let mut parts = line.split_whitespace();
            let (Some(pid), Some(parent), Some(elapsed)) = (
                parts.next().and_then(|v| v.parse::<u32>().ok()),
                parts.next().and_then(|v| v.parse().ok()),
                parts.next(),
            ) else {
                continue;
            };
            s.procs.insert(
                pid,
                (
                    parent,
                    elapsed.to_owned(),
                    parts.collect::<Vec<_>>().join(" "),
                ),
            );
        }
        s.reliable = !s.open.is_empty()
            && s.cwd.contains_key(&std::process::id())
            && s.procs.contains_key(&std::process::id());
        s
    }
    fn parse_open(&mut self, bytes: &[u8]) {
        let (mut pid, mut cwd) = (None, false);
        for part in bytes.split(|&b| b == 0) {
            let field = part.strip_prefix(b"\n").unwrap_or(part);
            let Some((&tag, val)) = field.split_first() else {
                continue;
            };
            match tag {
                b'p' => {
                    pid = std::str::from_utf8(val).ok().and_then(|v| v.parse().ok());
                    cwd = false
                }
                b'f' => cwd = val == b"cwd",
                b'n' if val.starts_with(b"/") => {
                    let fuzzy = unescaped_prefix(val);
                    let path = fuzzy
                        .clone()
                        .unwrap_or_else(|| PathBuf::from(OsStr::from_bytes(val)));
                    if let Some(dir) = fuzzy {
                        if cwd {
                            self.fuzzy_cwd.insert(dir.clone());
                        }
                        self.fuzzy.insert(dir);
                    }
                    if cwd && let Some(p) = pid {
                        self.cwd.insert(p, path.clone());
                    }
                    if let Some(id) = pid {
                        self.owners.entry(path.clone()).or_default().insert(id);
                    }
                    self.open.insert(path);
                }
                _ => {}
            }
        }
    }
    pub fn holders(&self, p: &Path) -> BTreeSet<String> {
        self.owners
            .range(p.to_path_buf()..)
            .take_while(|(q, _)| q.starts_with(p))
            .flat_map(|(_, ids)| ids)
            .map(|id| {
                let n = self
                    .procs
                    .get(id)
                    .and_then(|(_, _, cmd)| cmd.split_whitespace().next())
                    .and_then(|v| Path::new(v).file_name())
                    .and_then(OsStr::to_str)
                    .unwrap_or("进程");
                format!("{n} (PID {id})")
            })
            .collect()
    }
    pub fn busy(&self, p: &Path) -> bool {
        self.open
            .range(p.to_path_buf()..)
            .next()
            .is_some_and(|x| x.starts_with(p))
            || self.fuzzy.iter().any(|d| p.starts_with(d))
    }
    // Whether some process runs with its working directory inside root.
    pub fn cwd_within(&self, root: &Path) -> bool {
        self.cwd.values().any(|p| p.starts_with(root))
            || self.fuzzy_cwd.iter().any(|d| root.starts_with(d))
    }
    pub fn running(&self, name: &str) -> bool {
        self.procs
            .iter()
            .any(|(&pid, (_, _, cmd))| pid != std::process::id() && cmd.contains(name))
    }
    pub fn tool(&self, names: &[&str]) -> bool {
        self.procs.values().any(|(_, _, cmd)| {
            cmd.split_whitespace()
                .next()
                .and_then(|s| Path::new(s).file_name())
                .and_then(OsStr::to_str)
                .is_some_and(|n| names.contains(&n))
        })
    }
    pub fn envs(&self) -> BTreeSet<PathBuf> {
        let mut paths = BTreeSet::new();
        for (pid, (_, _, cmd)) in &self.procs {
            if ![
                "python",
                "jupyter",
                "celery",
                "uvicorn",
                "gunicorn",
                "streamlit",
            ]
            .iter()
            .any(|x| cmd.to_lowercase().contains(x))
            {
                continue;
            }
            if let Some(data) = run(
                "/bin/ps",
                &["eww", "-o", "command=", "-p", &pid.to_string()],
                5,
            ) {
                for token in data.split_whitespace() {
                    if let Some(p) = token
                        .strip_prefix("CONDA_PREFIX=")
                        .or_else(|| token.strip_prefix("VIRTUAL_ENV="))
                    {
                        paths.insert(PathBuf::from(p));
                    }
                }
            }
        }
        paths
    }
}
pub fn referenced_envs(roots: &[PathBuf], names: &[String]) -> Result<BTreeSet<String>> {
    if roots.is_empty() || names.is_empty() {
        bail!("缺少环境或项目范围")
    }
    let names = names
        .iter()
        .map(|s| regex::escape(s))
        .collect::<Vec<_>>()
        .join("|");
    let pattern = format!(r"(?:envs/|activate\s+|-n[ =]|--name[ =])({names})(?:$|[^A-Za-z0-9_.-])");
    let re = regex::Regex::new(&pattern)?;
    let data = capture(
        Command::new("rg")
            .args([
                "--no-config",
                "--hidden",
                "--no-ignore",
                "-o",
                "--no-filename",
                "-N",
                "--max-filesize",
                "2M",
                "-g",
                "!node_modules",
                "-g",
                "!.git",
                "-g",
                "!target",
                "-g",
                "!*.jsonl",
                "-g",
                "!*.log",
                "-e",
                &pattern,
                "--",
            ])
            .args(roots.iter().map(OsString::from)),
        150,
        true,
    )?;
    Ok(re
        .captures_iter(&String::from_utf8(data)?)
        .map(|m| m[1].to_owned())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nonzero_is_not_empty() {
        assert!(run("/usr/bin/false", &[], 3).is_none());
        assert_eq!(run("/usr/bin/true", &[], 3).as_deref(), Some(""));
    }
    #[test]
    fn timeout() {
        assert!(run("/bin/sleep", &["2"], 0).is_none())
    }
    #[test]
    fn paths_are_component_aware() {
        let mut s = Snapshot::default();
        s.parse_open(b"p44\0\nfcwd\0n/a/b/c\0\nf2\0n/a/ba\0");
        assert!(s.busy(Path::new("/a/b")));
        assert!(!s.busy(Path::new("/a/bb")));
        assert_eq!(s.cwd[&44], Path::new("/a/b/c"))
    }
    #[test]
    fn escaped_names_mark_their_directory() {
        let mut s = Snapshot::default();
        s.parse_open(
            b"p7\0\nfcwd\0n/w/r\\x\xe5/x\0\nf3\0n/d/nl\\nx.dmg\0\nf4\0n/e/\\xe5\\xae.dmg\0",
        );
        // The real names are unknown; anything in those directories counts as in use.
        assert!(s.busy(Path::new("/d/nl\nx.dmg")));
        assert!(s.busy(Path::new("/d/other.dmg")));
        assert!(s.busy(Path::new("/e/安装.dmg")));
        assert!(!s.busy(Path::new("/f/file")));
        assert!(s.cwd_within(Path::new("/w")));
        assert!(s.cwd_within(Path::new("/w/r\u{e5}/x")));
        assert!(!s.cwd_within(Path::new("/v")));
    }
}
