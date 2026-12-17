// Thin wrappers over the few Windows APIs this tool needs. Other platforms get inert stand-ins
// so the platform-independent logic can be unit-tested anywhere.
#[cfg(windows)]
mod imp {
    use anyhow::{Result, ensure};
    use std::{
        collections::BTreeSet,
        ffi::OsString,
        os::windows::ffi::{OsStrExt, OsStringExt},
        path::{Path, PathBuf},
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
        Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
        Storage::FileSystem::{GetDiskFreeSpaceExW, GetLongPathNameW},
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                TH32CS_SNAPPROCESS,
            },
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
        UI::Shell::{
            FO_DELETE, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT,
            FOF_WANTNUKEWARNING, SHFILEOPSTRUCTW, SHFileOperationW,
        },
    };

    fn wide(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain([0]).collect()
    }
    pub fn is_admin() -> bool {
        // SAFETY: the token handle is checked before use and closed afterwards; the output
        // buffer is a TOKEN_ELEVATION of the size passed in.
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&mut e as *mut TOKEN_ELEVATION).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            );
            CloseHandle(token);
            ok != 0 && e.TokenIsElevated != 0
        }
    }
    // Lower-case executable names of all running processes.
    pub fn processes() -> Option<BTreeSet<String>> {
        // SAFETY: the snapshot handle is validated and closed; dwSize is set as the API requires.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return None;
            }
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            let mut names = BTreeSet::new();
            let mut ok = Process32FirstW(snap, &mut e);
            while ok != 0 {
                let n = e
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(e.szExeFile.len());
                names.insert(
                    OsString::from_wide(&e.szExeFile[..n])
                        .to_string_lossy()
                        .to_lowercase(),
                );
                ok = Process32NextW(snap, &mut e);
            }
            CloseHandle(snap);
            (!names.is_empty()).then_some(names)
        }
    }
    // (total, free) bytes of the volume holding root.
    pub fn space(root: &Path) -> Option<(u64, u64)> {
        let w = wide(root);
        let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
        // SAFETY: w is NUL-terminated and the out pointers are valid u64s.
        let ok = unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut avail, &mut total, &mut free) };
        (ok != 0).then_some((total, free))
    }
    // Expands 8.3 short names such as RUNNER~1 so paths compare reliably.
    pub fn long_path(p: &Path) -> PathBuf {
        let w = wide(p);
        let mut buf = vec![0u16; 4096];
        // SAFETY: both buffers are valid and the length passed matches buf.
        let n =
            unsafe { GetLongPathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 || n >= buf.len() {
            return p.to_owned();
        }
        PathBuf::from(OsString::from_wide(&buf[..n]))
    }
    // Moves one file or folder to the Recycle Bin. Windows asks before deleting anything
    // permanently (for example when the item is too large for the bin).
    pub fn recycle(p: &Path) -> Result<()> {
        let mut from = wide(p);
        from.push(0);
        let mut op = SHFILEOPSTRUCTW {
            hwnd: std::ptr::null_mut(),
            wFunc: FO_DELETE,
            pFrom: from.as_ptr(),
            pTo: std::ptr::null(),
            fFlags: (FOF_ALLOWUNDO
                | FOF_NOCONFIRMATION
                | FOF_SILENT
                | FOF_NOERRORUI
                | FOF_WANTNUKEWARNING) as u16,
            fAnyOperationsAborted: 0,
            hNameMappings: std::ptr::null_mut(),
            lpszProgressTitle: std::ptr::null(),
        };
        // SAFETY: pFrom is a double-NUL-terminated wide string that outlives the call.
        let rc = unsafe { SHFileOperationW(&mut op) };
        ensure!(
            rc == 0 && op.fAnyOperationsAborted == 0 && p.symlink_metadata().is_err(),
            "移到回收站失败（代码 {rc}）"
        );
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use anyhow::{Result, bail};
    use std::{
        collections::BTreeSet,
        path::{Path, PathBuf},
    };
    pub fn is_admin() -> bool {
        false
    }
    pub fn processes() -> Option<BTreeSet<String>> {
        Some(BTreeSet::new())
    }
    pub fn space(_: &Path) -> Option<(u64, u64)> {
        None
    }
    pub fn long_path(p: &Path) -> PathBuf {
        p.to_owned()
    }
    pub fn recycle(_: &Path) -> Result<()> {
        bail!("回收站只在 Windows 上可用")
    }
}

pub use imp::*;
