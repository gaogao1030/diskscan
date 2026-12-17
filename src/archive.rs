use crate::{
    GB,
    duplicates::personal,
    model::*,
    scanner::{ARCHIVES, usage},
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::HashSet,
    ffi::{CStr, c_char, c_void},
    io::Read,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

type Handle = *mut c_void;
#[link(name = "archive")]
unsafe extern "C" {
    fn archive_read_new() -> Handle;
    fn archive_read_support_filter_gzip(a: Handle) -> i32;
    fn archive_read_support_filter_xz(a: Handle) -> i32;
    fn archive_read_support_filter_bzip2(a: Handle) -> i32;
    fn archive_read_support_filter_zstd(a: Handle) -> i32;
    fn archive_read_support_format_zip(a: Handle) -> i32;
    fn archive_read_support_format_tar(a: Handle) -> i32;
    fn archive_read_support_format_7zip(a: Handle) -> i32;
    fn archive_read_support_format_rar(a: Handle) -> i32;
    fn archive_read_open_fd(a: Handle, fd: i32, size: usize) -> i32;
    fn archive_read_next_header(a: Handle, e: *mut Handle) -> i32;
    fn archive_read_data(a: Handle, data: Handle, n: usize) -> isize;
    fn archive_read_free(a: Handle) -> i32;
    fn archive_entry_pathname_utf8(e: Handle) -> *const c_char;
    fn archive_entry_filetype(e: Handle) -> u32;
    fn archive_entry_size(e: Handle) -> i64;
    fn archive_entry_is_encrypted(e: Handle) -> i32;
    fn archive_entry_hardlink(e: Handle) -> *const c_char;
    fn archive_entry_symlink(e: Handle) -> *const c_char;
}
struct Reader(Handle);
impl Drop for Reader {
    fn drop(&mut self) {
        // SAFETY: Reader owns the live libarchive reader and drops it exactly once.
        unsafe {
            archive_read_free(self.0);
        }
    }
}
pub fn folder(path: &Path) -> Option<PathBuf> {
    let n = name(path);
    let lower = n.to_ascii_lowercase();
    let ext = ARCHIVES.iter().find(|e| lower.ends_with(**e))?;
    let stem = n.get(..n.len() - ext.len())?;
    if matches!(stem, "" | "." | "..") {
        return None;
    }
    Some(path.with_file_name(stem))
}
fn member(root: &Path, item: &str) -> Result<PathBuf> {
    let p = Path::new(item);
    ensure!(
        !item.contains('\\') && !item.contains(':') && !item.is_empty(),
        "成员路径不受支持"
    );
    let mut pieces = p
        .components()
        .filter(|c| !matches!(c, Component::CurDir))
        .peekable();
    let mut result = root.to_owned();
    if pieces
        .peek()
        .is_some_and(|c| c.as_os_str() == root.file_name().unwrap_or_default())
    {
        pieces.next();
    }
    for piece in pieces {
        let Component::Normal(n) = piece else {
            bail!("路径超出解压目录")
        };
        result.push(n);
    }
    ensure!(result != root, "缺少文件路径");
    Ok(result)
}
pub fn verify(path: &Path) -> Result<usize> {
    let root = folder(path).context("不能识别解压目录")?;
    ensure!(
        real_dir(&root) && root.canonicalize()? == root,
        "解压目录不是本地实体目录"
    );
    let input = regular(path)?;
    let before = input.metadata()?;
    ensure!(before.len() <= 8 * GB, "压缩包超过核对上限");
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut count = 0;
    let mut headers = 0usize;
    let mut total = 0u64;
    let mut seen = HashSet::new();
    let (mut a, mut b) = (vec![0u8; 131072], vec![0u8; 131072]);
    // SAFETY: the input fd outlives reader. All entry pointers are borrowed until
    // next_header, strings are checked for null, and only owned buffers are passed to C.
    unsafe {
        let arc = archive_read_new();
        ensure!(!arc.is_null(), "无法创建归档读取器");
        let _reader = Reader(arc);
        let low = name(path).to_ascii_lowercase();
        let status = if low.ends_with(".zip") {
            archive_read_support_format_zip(arc)
        } else if low.ends_with(".7z") {
            archive_read_support_format_7zip(arc)
        } else if low.ends_with(".rar") {
            archive_read_support_format_rar(arc)
        } else {
            let filter = if suffix(&low, &[".gz", ".tgz"]) {
                archive_read_support_filter_gzip(arc)
            } else if low.ends_with(".xz") {
                archive_read_support_filter_xz(arc)
            } else if low.ends_with(".bz2") {
                archive_read_support_filter_bzip2(arc)
            } else if low.ends_with(".zst") {
                archive_read_support_filter_zstd(arc)
            } else {
                0
            };
            ensure!(filter == 0, "系统缺少内置解码器");
            archive_read_support_format_tar(arc)
        };
        ensure!(
            status == 0 && archive_read_open_fd(arc, input.as_raw_fd(), 65536) == 0,
            "格式不支持或归档损坏"
        );
        loop {
            ensure!(
                Instant::now() < deadline && headers <= 100000,
                "超过核对上限"
            );
            let mut e = std::ptr::null_mut();
            let r = archive_read_next_header(arc, &mut e);
            if r == 1 {
                break;
            }
            ensure!(r == 0 && !e.is_null(), "归档损坏或文件名编码无法识别");
            headers += 1;
            ensure!(
                archive_entry_hardlink(e).is_null()
                    && archive_entry_symlink(e).is_null()
                    && archive_entry_is_encrypted(e) == 0,
                "包含链接或加密成员"
            );
            let ty = archive_entry_filetype(e);
            if ty == 0o040000 {
                continue;
            }
            ensure!(ty == 0o100000, "包含特殊成员");
            let raw = archive_entry_pathname_utf8(e);
            ensure!(!raw.is_null(), "无法识别文件名");
            let rel = CStr::from_ptr(raw).to_str()?;
            let target = member(&root, rel)?;
            let mut f = regular(&target).context("成员缺失或路径含链接")?;
            let m = f.metadata()?;
            ensure!(m.dev() == before.dev(), "成员跨越文件系统");
            ensure!(seen.insert((m.dev(), m.ino())), "多个成员指向同一文件");
            let size = archive_entry_size(e);
            ensure!(size >= 0 && m.len() == size as u64, "成员大小不符");
            total = total.checked_add(m.len()).context("成员长度溢出")?;
            ensure!(total <= 16 * GB, "解压后数据超过核对上限");
            let mut left = m.len();
            loop {
                ensure!(Instant::now() < deadline, "核对超时");
                let n = archive_read_data(arc, a.as_mut_ptr().cast(), a.len());
                ensure!(
                    n >= 0 && n as usize <= a.len() && n as u64 <= left,
                    "成员读取或校验失败"
                );
                if n == 0 {
                    break;
                }
                f.read_exact(&mut b[..n as usize])?;
                ensure!(a[..n as usize] == b[..n as usize], "成员内容有差异");
                left -= n as u64;
            }
            ensure!(left == 0 && f.read(&mut b[..1])? == 0, "成员长度不一致");
            let finish = target.symlink_metadata()?;
            ensure!(
                (m.dev(), m.ino(), m.ctime(), m.ctime_nsec())
                    == (
                        finish.dev(),
                        finish.ino(),
                        finish.ctime(),
                        finish.ctime_nsec()
                    ),
                "核对期间成员发生变化"
            );
            count += 1;
        }
    }
    let after = input.metadata()?;
    ensure!(
        count > 0 && (before.ctime(), before.ctime_nsec()) == (after.ctime(), after.ctime_nsec()),
        "空归档或文件已变化"
    );
    Ok(count)
}
pub fn scan(s: &mut Scan) {
    for path in std::mem::take(&mut s.inv.archives) {
        if !folder(&path).is_some_and(|p| p.is_dir())
            || path.ancestors().any(|p| {
                matches!(
                    name(p),
                    "node_modules"
                        | ".cache"
                        | ".cargo"
                        | ".git"
                        | "Library"
                        | "site-packages"
                        | "target"
                        | ".venv"
                )
            })
        {
            continue;
        }
        let u = usage(std::slice::from_ref(&path));
        if u.alloc < s.opt.archive_min {
            continue;
        }
        let (ok, reason) = match verify(&path) {
            Ok(n) => (
                true,
                format!("{n} 个普通文件逐字节一致，压缩包仍可能包含独有的权限或元数据"),
            ),
            Err(e) => (false, format!("未能完整核对，保留原包（{e}）")),
        };
        let mut f = Finding::new(
            "archive",
            short(&s.opt.home, &path),
            u.estimate,
            if ok { Review } else { Info },
            reason,
            vec![path.clone()],
        )
        .amounts(u.logical, u.alloc, u.private);
        if ok && personal(&s.opt.home, &path) {
            f = f.trash(Kind::Archive)
        }
        s.add(f)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, process::Command};
    #[test]
    fn traversal() {
        for n in ["../x", "/x", "d/../../x", "a\\b", "c:/x"] {
            assert!(member(Path::new("/tmp/d"), n).is_err())
        }
    }
    #[test]
    fn check_real_archive() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().canonicalize().unwrap();
        for n in ["one", "two"] {
            fs::create_dir_all(p.join(n)).unwrap();
            fs::write(p.join(n).join("file"), n).unwrap();
        }
        let zip = p.join("sample.zip");
        assert!(
            Command::new("/usr/bin/zip")
                .current_dir(&p)
                .args(["-qr", "sample.zip", "one", "two"])
                .status()
                .unwrap()
                .success()
        );
        let folder = p.join("sample");
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("file"), b"ABC").unwrap();
        assert!(verify(&zip).is_err());
        for n in ["one", "two"] {
            fs::rename(p.join(n), folder.join(n)).unwrap()
        }
        assert_eq!(verify(&zip).unwrap(), 2);
        fs::write(folder.join("one/file"), b"XXX").unwrap();
        assert!(verify(&zip).is_err());
        fs::remove_file(folder.join("one/file")).unwrap();
        std::os::unix::fs::symlink("../two/file", folder.join("one/file")).unwrap();
        assert!(verify(&zip).is_err());
    }
}
