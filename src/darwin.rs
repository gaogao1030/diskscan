use crate::model::dataless;
use std::{
    ffi::{CString, OsStr},
    fs::{self, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
};

pub struct Entry {
    pub path: PathBuf,
    pub dir: bool,
    pub file: bool,
    pub offline: bool,
    pub dev: u64,
    pub ino: u64,
    pub links: u64,
    pub mtime: i64,
    pub alloc: u64,
    pub len: u64,
}
impl Entry {
    pub fn stat(path: PathBuf, m: &fs::Metadata) -> Self {
        Self {
            path,
            dir: m.is_dir(),
            file: m.is_file(),
            offline: dataless(m),
            dev: m.dev(),
            ino: m.ino(),
            links: m.nlink(),
            mtime: m.mtime(),
            alloc: m.blocks() * 512,
            len: m.len(),
        }
    }
}
fn attrs(common: u32, file: u32, fork: u32) -> libc::attrlist {
    libc::attrlist {
        bitmapcount: 5,
        reserved: 0,
        commonattr: common | libc::ATTR_CMN_RETURNED_ATTRS,
        volattr: 0,
        dirattr: 0,
        fileattr: file,
        forkattr: fork,
    }
}
fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(i..i + 4)?.try_into().ok()?))
}
fn u64_at(b: &[u8], i: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(b.get(i..i + 8)?.try_into().ok()?))
}

// Apple getattrlist(2), FSOPT_ATTR_CMN_EXTENDED. Validate the returned mask before
// reading an off_t. Unsupported and unknown must not be represented as zero.
pub fn private_bytes(p: &Path) -> Option<u64> {
    extended(p, libc::ATTR_CMNEXT_PRIVATESIZE).filter(|v| *v <= i64::MAX as u64)
}

pub fn clone_id(p: &Path) -> Option<u64> {
    extended(p, libc::ATTR_CMNEXT_CLONEID).filter(|v| *v != 0 && *v != u64::MAX)
}

fn extended(p: &Path, attr: u32) -> Option<u64> {
    let path = CString::new(p.as_os_str().as_bytes()).ok()?;
    let mut a = attrs(0, 0, attr);
    let mut data = [0u8; 32];
    // SAFETY: path is NUL-terminated; attribute and output sizes match their allocations.
    let r = unsafe {
        libc::getattrlist(
            path.as_ptr(),
            std::ptr::from_mut(&mut a).cast(),
            data.as_mut_ptr().cast(),
            data.len(),
            libc::FSOPT_NOFOLLOW | libc::FSOPT_ATTR_CMN_EXTENDED,
        )
    };
    if r != 0 || u32_at(&data, 0)? != 32 || u32_at(&data, 20)? & a.forkattr == 0 {
        return None;
    }
    u64_at(&data, 24)
}

const COMMON: u32 = libc::ATTR_CMN_NAME
    | libc::ATTR_CMN_DEVID
    | libc::ATTR_CMN_OBJTYPE
    | libc::ATTR_CMN_MODTIME
    | libc::ATTR_CMN_FLAGS
    | libc::ATTR_CMN_FILEID;
const FILE: u32 =
    libc::ATTR_FILE_LINKCOUNT | libc::ATTR_FILE_ALLOCSIZE | libc::ATTR_FILE_DATALENGTH;

// Fixed fields follow the Darwin 64-bit ABI, packed to 4-byte alignment. Fail back to
// lstat for an entire directory if the filesystem returns a different layout.
fn decode(dir: &Path, b: &[u8]) -> Option<Entry> {
    if u32_at(b, 4)? & COMMON != COMMON {
        return None;
    }
    let off = 24usize.checked_add(u32_at(b, 24)? as usize)?;
    let len = u32_at(b, 28)? as usize;
    let raw = b.get(off..off.checked_add(len)?)?.strip_suffix(&[0])?;
    if raw.is_empty() || raw == b"." || raw == b".." || raw.contains(&b'/') || raw.contains(&0) {
        return None;
    }
    let ty = u32_at(b, 36)?;
    let (links, alloc, len) = if ty == 2 {
        (1, 0, 0)
    } else {
        if u32_at(b, 16)? & FILE != FILE {
            return None;
        }
        (u32_at(b, 68)? as u64, u64_at(b, 72)?, u64_at(b, 80)?)
    };
    Some(Entry {
        path: dir.join(OsStr::from_bytes(raw)),
        dir: ty == 2,
        file: ty == 1,
        offline: u32_at(b, 56)? & 0x40000000 != 0,
        dev: u32_at(b, 32)? as u64,
        ino: u64_at(b, 60)?,
        mtime: u64_at(b, 40)? as i64,
        links,
        alloc,
        len,
    })
}
pub fn bulk(dir: &Path, buf: &mut [u8]) -> io::Result<Vec<Entry>> {
    let fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW_ANY)
        .open(dir)?;
    let mut a = attrs(COMMON, FILE, 0);
    let mut out = vec![];
    loop {
        // SAFETY: fd stays open, the attribute layout is declared by libc, and buf is writable.
        let n = unsafe {
            libc::getattrlistbulk(
                fd.as_raw_fd(),
                std::ptr::from_mut(&mut a).cast(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            return Ok(out);
        }
        let mut rest = &buf[..];
        for _ in 0..n {
            let invalid = || io::Error::other("无法读取批量文件属性");
            let len = u32_at(rest, 0).ok_or_else(invalid)? as usize;
            let record = rest.get(..len).ok_or_else(invalid)?;
            out.push(decode(dir, record).ok_or_else(invalid)?);
            rest = &rest[len..];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clone_id_changes_after_copy_on_write() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("original");
        let q = td.path().join("copy");
        fs::write(&p, vec![5; 1024 * 1024]).unwrap();
        let src = CString::new(p.as_os_str().as_bytes()).unwrap();
        let dst = CString::new(q.as_os_str().as_bytes()).unwrap();
        // SAFETY: both paths are local to this temporary test directory.
        if unsafe { libc::clonefile(src.as_ptr(), dst.as_ptr(), 0) } != 0 {
            return;
        }
        if let Some(id) = clone_id(&p) {
            assert_eq!(clone_id(&q), Some(id));
            use std::os::unix::fs::FileExt;
            OpenOptions::new()
                .write(true)
                .open(&q)
                .unwrap()
                .write_at(&[3], 500000)
                .unwrap();
            assert_ne!(clone_id(&q), Some(id));
        }
    }
    #[test]
    fn bulk_matches_lstat() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().canonicalize().unwrap();
        fs::create_dir(root.join("dir")).unwrap();
        fs::write(root.join("文件"), vec![3; 9876]).unwrap();
        fs::hard_link(root.join("文件"), root.join("hard")).unwrap();
        std::os::unix::fs::symlink("dir", root.join("sym")).unwrap();
        let entries = bulk(&root, &mut vec![0; 65536]).unwrap();
        assert_eq!(entries.len(), 4);
        for e in entries {
            let m = e.path.symlink_metadata().unwrap();
            assert_eq!(
                (e.dir, e.file, e.dev, e.ino, e.mtime),
                (m.is_dir(), m.is_file(), m.dev(), m.ino(), m.mtime())
            );
            if !e.dir {
                assert_eq!(
                    (e.alloc, e.links, e.len),
                    (m.blocks() * 512, m.nlink(), m.len())
                );
            }
        }
    }
    #[test]
    fn short_records_fall_back() {
        for n in 0..200 {
            assert!(decode(Path::new("/"), &vec![0; n]).is_none())
        }
    }
}
