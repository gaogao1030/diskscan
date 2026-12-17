use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

pub const SECTIONS: [(&str, &str); 17] = [
    ("dup", "重复文件"),
    ("archive", "压缩包与解压目录"),
    ("build", "构建产物与依赖"),
    ("cache", "包管理器与工具缓存"),
    ("tmp", "临时文件"),
    ("apps", "应用、残留与模拟器"),
    ("runtime", "运行时与版本管理器"),
    ("projects", "长期没动的项目"),
    ("jobs", "后台任务与进程"),
    ("downloads", "下载、桌面与个人大文件"),
    ("system", "macOS 更新与快照"),
    ("docker", "Docker 本地数据"),
    ("xcode", "Xcode 与模拟器"),
    ("ai", "模型与 AI 工具"),
    ("backup", "备份与数据库导出"),
    ("residue", "应用残留线索"),
    ("cover", "磁盘空间对账"),
];

pub const HELP: &str = r#"diskscan — macOS 磁盘分析工具
用法  diskscan [选项]
默认只扫描。清理脚本须另行运行，文件移入废纸篓。--yes 只适用于通过复核的白名单缓存。

  --only 部分,...     只扫描指定部分
  --skip 部分,...     跳过指定部分
      dup archive build cache tmp apps runtime projects jobs downloads cover
      system docker xcode ai backup residue
  --quick             扫描系统、Docker、AI、备份和残留线索，不能搭配 --only
  --diff              优先对比同范围历史，显示项目变化和可用空间差值
  --explain           展示路径、占用进程和估算依据
  --roots 目录...     查重和压缩包范围，默认家目录
  --projects 目录...  项目范围，默认自动发现
  --min-mb N          通用报告阈值，默认 20 MiB
  --min-dup-mb N      查重阈值，默认 5 MiB
  --min-archive-mb N  压缩包阈值，默认 5 MiB
  --dormant-days N    项目闲置天数，默认 365
  --tmp-days N        临时文件过期天数，默认 7
  --app-unused-days N 应用闲置天数，默认 180
  --cover-min-gb N    未归类目录阈值，默认 1 GiB
  --top N             每部分最多显示 N 条，默认 12，不影响 JSON 和脚本
  --json 文件         导出 JSON，使用 - 仅向标准输出写 JSON
  --script 文件       生成清理脚本。bash 脚本 --dry-run 可验证计划
  --no-history        不保存本次历史
  --no-cache          禁用指纹缓存
  --full              忽略已有指纹并重新计算
  --profile           输出分阶段耗时、文件数和缓存命中
  --threads N         目录预读和并行哈希线程数，默认 3，范围 1 到 16
  -v, --verbose       展示路径与操作
  -q, --quiet         隐藏进度
  -V, --version       版本号
  -h, --help          使用说明

例子
  diskscan --only build,projects --projects ~/Projects -v
  diskscan --only dup,archive --roots ~/Downloads --profile
  diskscan --no-history --no-cache --json -
"#;

#[derive(Clone, Debug)]
pub struct Options {
    pub home: PathBuf,
    pub sections: BTreeSet<String>,
    pub roots: Vec<PathBuf>,
    pub projects: Vec<PathBuf>,
    pub min: u64,
    pub dup_min: u64,
    pub archive_min: u64,
    pub dormant: i64,
    pub tmp_days: i64,
    pub app_days: i64,
    pub top: usize,
    pub cover_min: u64,
    pub verbose: bool,
    pub diff: bool,
    pub quiet: bool,
    pub history: bool,
    pub cache: bool,
    pub full: bool,
    pub profile: bool,
    pub threads: usize,
    pub json: Option<PathBuf>,
    pub script: Option<PathBuf>,
}
impl Options {
    pub fn wants(&self, key: &str) -> bool {
        self.sections.contains(key)
    }
    pub fn parse(home: PathBuf, args: Vec<String>) -> Result<Self> {
        let mut opt = Self {
            home: home.clone(),
            sections: SECTIONS.iter().map(|s| s.0.to_owned()).collect(),
            roots: vec![],
            projects: vec![],
            min: 20 * crate::MB,
            dup_min: 5 * crate::MB,
            archive_min: 5 * crate::MB,
            dormant: 365,
            tmp_days: 7,
            app_days: 180,
            top: 12,
            cover_min: crate::GB,
            verbose: false,
            diff: false,
            quiet: false,
            history: true,
            cache: true,
            full: false,
            profile: false,
            threads: 3,
            json: None,
            script: None,
        };
        let (mut quick, mut only) = (false, false);
        let mut skip = BTreeSet::<String>::new();
        let mut args = args.into_iter().peekable();
        while let Some(flag) = args.next() {
            let (name, inline) = flag
                .split_once('=')
                .map_or((flag.as_str(), None), |(n, v)| (n, Some(v.to_owned())));
            let mut value = || {
                inline
                    .clone()
                    .or_else(|| args.next())
                    .filter(|s| !s.is_empty() && (!s.starts_with('-') || s == "-"))
                    .with_context(|| format!("{name} 缺少有效参数"))
            };
            match name {
                "--only" | "--skip" => {
                    let mut set = BTreeSet::new();
                    for s in value()?.split(',').map(str::trim) {
                        ensure!(
                            SECTIONS.iter().any(|x| x.0 == s),
                            "不认识的部分 {s}，见 --help"
                        );
                        set.insert(s.to_string());
                    }
                    if name == "--only" {
                        only = true;
                        opt.sections = set
                    } else {
                        skip.extend(set)
                    }
                }
                "--roots" | "--projects" => {
                    let dest = if name == "--roots" {
                        &mut opt.roots
                    } else {
                        &mut opt.projects
                    };
                    let mut paths = vec![value()?];
                    while args.peek().is_some_and(|v| !v.starts_with('-')) {
                        paths.push(args.next().unwrap())
                    }
                    for s in paths {
                        let p = expand(&home, &s)
                            .canonicalize()
                            .with_context(|| format!("无法打开目录 {s}"))?;
                        ensure!(p.is_dir(), "不是目录 {s}");
                        if !dest.iter().any(|r| p.starts_with(r)) {
                            dest.retain(|r| !r.starts_with(&p));
                            dest.push(p);
                        }
                    }
                }
                "--min-mb" | "--min-dup-mb" | "--min-archive-mb" | "--cover-min-gb" => {
                    let n = value()?.parse::<f64>()?;
                    ensure!((0.0..=1e9).contains(&n), "无效大小 {n}");
                    let bytes = (n * crate::MB as f64).ceil() as u64;
                    match name {
                        "--min-mb" => opt.min = bytes,
                        "--min-dup-mb" => opt.dup_min = bytes.max(1),
                        "--min-archive-mb" => opt.archive_min = bytes.max(1),
                        _ => opt.cover_min = ((n * crate::GB as f64).ceil() as u64).max(1),
                    }
                }
                "--dormant-days" | "--tmp-days" | "--app-unused-days" => {
                    let n = value()?.parse::<u32>()? as i64;
                    match name {
                        "--dormant-days" => opt.dormant = n,
                        "--tmp-days" => opt.tmp_days = n,
                        _ => opt.app_days = n,
                    }
                }
                "--top" => opt.top = value()?.parse()?,
                "--threads" => {
                    opt.threads = value()?.parse()?;
                    ensure!((1..=16).contains(&opt.threads), "线程数应为 1 到 16");
                }
                "--json" => opt.json = Some(expand(&home, &value()?)),
                "--script" => opt.script = Some(expand(&home, &value()?)),
                _ if inline.is_some() => bail!("未知选项 {flag}"),
                "-q" | "--quiet" => opt.quiet = true,
                "--quick" => quick = true,
                "--diff" => opt.diff = true,
                "-v" | "--verbose" | "--explain" => opt.verbose = true,
                "-qv" | "-vq" => {
                    opt.quiet = true;
                    opt.verbose = true
                }
                "--no-history" => opt.history = false,
                "--no-cache" => opt.cache = false,
                "--profile" => opt.profile = true,
                "--full" => opt.full = true,
                _ => bail!("不认识的参数 {flag}，见 --help"),
            }
        }
        if quick {
            ensure!(!only, "--quick 与 --only 请选用其一");
            opt.sections = ["system", "docker", "ai", "backup", "residue"]
                .into_iter()
                .map(String::from)
                .collect();
        }
        opt.sections.retain(|k| !skip.contains(k));
        ensure!(!opt.sections.is_empty(), "至少选择一个扫描部分");
        if opt.roots.is_empty() {
            opt.roots.push(home)
        }
        ensure!(
            opt.json.is_none() || opt.json != opt.script,
            "JSON 和脚本需要使用不同文件"
        );
        Ok(opt)
    }
}
pub fn expand(home: &Path, v: &str) -> PathBuf {
    if v == "~" {
        home.to_owned()
    } else if let Some(s) = v.strip_prefix("~/") {
        home.join(s)
    } else {
        v.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_typos_and_empty_scope() {
        for s in [
            "--skip foo",
            "--roots",
            "--only build --skip build",
            "--threads 0",
            "--min-mb NaN",
            "--tmp-days -1",
            "--no-cache=1",
        ] {
            assert!(
                Options::parse("/".into(), s.split(' ').map(String::from).collect()).is_err(),
                "{s}"
            );
        }
    }
    #[test]
    fn subset() {
        let o = Options::parse(
            "/".into(),
            vec!["--only=dup,cache".into(), "--skip".into(), "cache".into()],
        )
        .unwrap();
        assert!(o.wants("dup") && !o.wants("cache"))
    }
}
