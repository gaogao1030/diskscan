// Well-known Windows locations, read from the environment so tests can point them elsewhere.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Locs {
    pub home: PathBuf,
    pub local: PathBuf,
    pub roaming: PathBuf,
    pub temp: PathBuf,
    pub windows: PathBuf,
    pub program_data: PathBuf,
    pub drive: PathBuf,
}
fn var(keys: &[&str]) -> Option<PathBuf> {
    keys.iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .find(|p| p.is_absolute())
}
impl Locs {
    pub fn from_env() -> Result<Self> {
        let get = |keys: &[&str], what: &str| -> Result<PathBuf> {
            let p = var(keys).with_context(|| format!("无法确定{what}（环境变量 {}）", keys[0]))?;
            Ok(crate::sys::long_path(&p))
        };
        let drive = match var(&["DISKSCAN_DRIVE"]) {
            Some(p) => p,
            None => {
                let d = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
                PathBuf::from(format!("{}\\", d.trim_end_matches('\\')))
            }
        };
        let l = Self {
            home: get(&["USERPROFILE"], "用户目录")?,
            local: get(&["LOCALAPPDATA"], "本地应用数据目录")?,
            roaming: get(&["APPDATA"], "漫游应用数据目录")?,
            temp: get(&["TEMP", "TMP"], "临时目录")?,
            windows: get(
                &["DISKSCAN_SYSTEMROOT", "SystemRoot", "windir"],
                "Windows 目录",
            )?,
            program_data: get(&["DISKSCAN_PROGRAMDATA", "ProgramData"], "ProgramData 目录")?,
            drive: crate::sys::long_path(&drive),
        };
        ensure!(l.home.parent().is_some(), "无效的用户目录");
        Ok(l)
    }
    pub fn downloads(&self) -> PathBuf {
        self.home.join("Downloads")
    }
    pub fn temp_roots(&self) -> Vec<PathBuf> {
        let mut v = vec![self.temp.clone()];
        let w = self.windows.join("Temp");
        if w != self.temp {
            v.push(w)
        }
        v
    }
    // Areas owned by Windows and installed programs. Build output found there is never removed.
    pub fn system_dirs(&self) -> Vec<PathBuf> {
        vec![
            self.windows.clone(),
            self.program_data.clone(),
            self.drive.join("Program Files"),
            self.drive.join("Program Files (x86)"),
            self.local.join("Programs"),
        ]
    }
    pub fn short(&self, p: &Path) -> String {
        match p.strip_prefix(&self.home) {
            Ok(rel) if !rel.as_os_str().is_empty() => {
                format!("~{}{}", std::path::MAIN_SEPARATOR, rel.display())
            }
            _ => p.display().to_string(),
        }
    }
    #[cfg(test)]
    pub fn under(root: &Path) -> Self {
        let home = root.join("Users/me");
        Self {
            local: home.join("AppData/Local"),
            roaming: home.join("AppData/Roaming"),
            temp: home.join("AppData/Local/Temp"),
            windows: root.join("Windows"),
            program_data: root.join("ProgramData"),
            drive: root.to_owned(),
            home,
        }
    }
}
